use fort_crypto::{
    blake3_hash, compute_note_commitment, sha3_256, verify_signature, Address, EncryptedNote,
    PqFuelSchedule, ShieldedPaymentAddress, SigAlg, NATIVE_FORT_ASSET_ID,
};
use fort_state::{StateFuelSchedule, TxOverlay};
use solid_core::{consume_host_fuel, HostExtension, WorkerState};
use wasmtime::component::Linker;

pub const MAX_STORAGE_KEY_BYTES: usize = 256;
pub const MAX_STORAGE_VALUE_BYTES: usize = 65_536;
pub const MAX_RETURN_DATA_BYTES: usize = 65_536;

/// Deterministic, privacy-preserving execution context for a single contract call.
/// Never contains the caller's real `fort1...` address or static public key!
#[derive(Debug, Clone)]
pub struct ChainCallContext {
    pub block_height: u64,
    pub block_timestamp: u64,
    /// Anonymous 32-byte pseudonym (one-time unlinkable or contract-scoped).
    pub caller_tag: [u8; 32],
    pub contract_address: Address,
    /// Hiding commitment to shielded value attached to this call.
    pub attached_value_commitment: [u8; 32],
    /// Present only if the caller explicitly opted into disclosing attached value.
    pub disclosed_value: Option<u128>,
}

/// Per-transaction state stored inside `WorkerState`'s typed extension map.
pub struct ContractCallState {
    pub ctx: ChainCallContext,
    pub overlay: TxOverlay,
}

/// Registers `solid:chain-state/kv@0.1.0`, `solid:crypto-pq/primitives@0.1.0`, and
/// `solid:chain-ctx/context@0.1.0` onto a zero-ambient-authority `solid-core` `Linker`.
#[derive(Clone)]
pub struct FortHostExtension {
    pub state_fuel: StateFuelSchedule,
    pub pq_fuel: PqFuelSchedule,
}

impl Default for FortHostExtension {
    fn default() -> Self {
        Self {
            state_fuel: StateFuelSchedule::default(),
            pq_fuel: PqFuelSchedule::default(),
        }
    }
}

impl HostExtension for FortHostExtension {
    fn add_to_linker(&self, linker: &mut Linker<WorkerState>) -> anyhow::Result<()> {
        // 1. solid:chain-state/kv@0.1.0
        {
            let mut inst = linker.instance("solid:chain-state/kv@0.1.0")?;

            let sf = self.state_fuel.clone();
            inst.func_wrap(
                "get",
                move |mut store, (key,): (Vec<u8>,)| -> wasmtime::Result<(Option<Vec<u8>>,)> {
                    if key.len() > MAX_STORAGE_KEY_BYTES {
                        return Err(wasmtime::Error::msg(format!(
                            "storage key length {} exceeds limit {}",
                            key.len(),
                            MAX_STORAGE_KEY_BYTES
                        )));
                    }
                    // Charge base + key read fuel BEFORE performing the storage lookup (`[M-03]`).
                    let base_cost = sf.read_cost(key.len(), 0);
                    consume_host_fuel(&mut store, base_cost)?;

                    let val = {
                        let st = store
                            .data()
                            .get_extension::<ContractCallState>()
                            .ok_or_else(|| wasmtime::Error::msg("missing ContractCallState"))?;
                        st.overlay
                            .get(&key)
                            .map_err(|e| wasmtime::Error::msg(e.to_string()))?
                    };
                    if let Some(ref v) = val {
                        let extra = (v.len() as u64).saturating_mul(sf.read_per_byte);
                        consume_host_fuel(&mut store, extra)?;
                    }
                    Ok((val,))
                },
            )?;

            let sf = self.state_fuel.clone();
            inst.func_wrap(
                "set",
                move |mut store, (key, value): (Vec<u8>, Vec<u8>)| -> wasmtime::Result<()> {
                    if key.len() > MAX_STORAGE_KEY_BYTES {
                        return Err(wasmtime::Error::msg(format!(
                            "storage key length {} exceeds limit {}",
                            key.len(),
                            MAX_STORAGE_KEY_BYTES
                        )));
                    }
                    if value.len() > MAX_STORAGE_VALUE_BYTES {
                        return Err(wasmtime::Error::msg(format!(
                            "storage value length {} exceeds limit {}",
                            value.len(),
                            MAX_STORAGE_VALUE_BYTES
                        )));
                    }
                    consume_host_fuel(&mut store, sf.write_cost(key.len(), value.len()))?;
                    let st = store
                        .data_mut()
                        .get_extension_mut::<ContractCallState>()
                        .ok_or_else(|| wasmtime::Error::msg("missing ContractCallState"))?;
                    st.overlay
                        .set(key, value)
                        .map_err(|e| wasmtime::Error::msg(e.to_string()))?;
                    Ok(())
                },
            )?;

            let sf = self.state_fuel.clone();
            inst.func_wrap(
                "delete",
                move |mut store, (key,): (Vec<u8>,)| -> wasmtime::Result<()> {
                    if key.len() > MAX_STORAGE_KEY_BYTES {
                        return Err(wasmtime::Error::msg(format!(
                            "storage key length {} exceeds limit {}",
                            key.len(),
                            MAX_STORAGE_KEY_BYTES
                        )));
                    }
                    consume_host_fuel(&mut store, sf.delete_base)?;
                    let st = store
                        .data_mut()
                        .get_extension_mut::<ContractCallState>()
                        .ok_or_else(|| wasmtime::Error::msg("missing ContractCallState"))?;
                    st.overlay
                        .delete(key)
                        .map_err(|e| wasmtime::Error::msg(e.to_string()))?;
                    Ok(())
                },
            )?;
        }

        // 2. solid:crypto-pq/primitives@0.1.0
        {
            let mut inst = linker.instance("solid:crypto-pq/primitives@0.1.0")?;

            let pf = self.pq_fuel.clone();
            inst.func_wrap(
                "sha3256",
                move |mut store, (data,): (Vec<u8>,)| -> wasmtime::Result<(Vec<u8>,)> {
                    consume_host_fuel(&mut store, pf.sha3_256_cost(data.len()))?;
                    Ok((sha3_256(&data).to_vec(),))
                },
            )?;

            let pf = self.pq_fuel.clone();
            inst.func_wrap(
                "blake3",
                move |mut store, (data,): (Vec<u8>,)| -> wasmtime::Result<(Vec<u8>,)> {
                    consume_host_fuel(&mut store, pf.blake3_cost(data.len()))?;
                    Ok((blake3_hash(&data).to_vec(),))
                },
            )?;

            let pf = self.pq_fuel.clone();
            inst.func_wrap(
                "mldsa65-verify",
                move |mut store,
                      (pk, msg, sig): (Vec<u8>, Vec<u8>, Vec<u8>)|
                      -> wasmtime::Result<(bool,)> {
                    consume_host_fuel(&mut store, pf.ml_dsa_65_verify)?;
                    Ok((verify_signature(SigAlg::MlDsa65, &pk, &msg, &sig),))
                },
            )?;

            let pf = self.pq_fuel.clone();
            inst.func_wrap(
                "mldsa87-verify",
                move |mut store,
                      (pk, msg, sig): (Vec<u8>, Vec<u8>, Vec<u8>)|
                      -> wasmtime::Result<(bool,)> {
                    consume_host_fuel(&mut store, pf.ml_dsa_87_verify)?;
                    Ok((verify_signature(SigAlg::MlDsa87, &pk, &msg, &sig),))
                },
            )?;

            let pf = self.pq_fuel.clone();
            inst.func_wrap(
                "slh-dsa-verify",
                move |mut store,
                      (pk, msg, sig): (Vec<u8>, Vec<u8>, Vec<u8>)|
                      -> wasmtime::Result<(bool,)> {
                    consume_host_fuel(&mut store, pf.slh_dsa_verify)?;
                    Ok((verify_signature(SigAlg::SlhDsaShake128f, &pk, &msg, &sig),))
                },
            )?;

            let pf = self.pq_fuel.clone();
            inst.func_wrap(
                "verify-note-commitment",
                move |mut store,
                      (cm, val_le, stealth, asset, blinding): (
                    Vec<u8>,
                    Vec<u8>,
                    Vec<u8>,
                    Vec<u8>,
                    Vec<u8>,
                )|
                      -> wasmtime::Result<(bool,)> {
                    consume_host_fuel(&mut store, pf.verify_note_commitment)?;
                    let ok = (|| -> Option<bool> {
                        let cm_arr: [u8; 32] = cm.try_into().ok()?;
                        let val = u128::from_le_bytes(val_le.try_into().ok()?);
                        let stealth_arr: [u8; 32] = stealth.try_into().ok()?;
                        let asset_arr: [u8; 32] = asset.try_into().ok()?;
                        let blind_arr: [u8; 32] = blinding.try_into().ok()?;
                        Some(
                            compute_note_commitment(val, &stealth_arr, &asset_arr, &blind_arr)
                                == cm_arr,
                        )
                    })()
                    .unwrap_or(false);
                    Ok((ok,))
                },
            )?;
        }

        // 3. solid:chain-ctx/context@0.1.0
        {
            let mut inst = linker.instance("solid:chain-ctx/context@0.1.0")?;

            inst.func_wrap(
                "block-height",
                |mut store, (): ()| -> wasmtime::Result<(u64,)> {
                    consume_host_fuel(&mut store, 50)?;
                    let st = store
                        .data()
                        .get_extension::<ContractCallState>()
                        .ok_or_else(|| wasmtime::Error::msg("missing ContractCallState"))?;
                    Ok((st.ctx.block_height,))
                },
            )?;

            inst.func_wrap(
                "block-timestamp",
                |mut store, (): ()| -> wasmtime::Result<(u64,)> {
                    consume_host_fuel(&mut store, 50)?;
                    let st = store
                        .data()
                        .get_extension::<ContractCallState>()
                        .ok_or_else(|| wasmtime::Error::msg("missing ContractCallState"))?;
                    Ok((st.ctx.block_timestamp,))
                },
            )?;

            inst.func_wrap(
                "caller-tag",
                |mut store, (): ()| -> wasmtime::Result<(Vec<u8>,)> {
                    consume_host_fuel(&mut store, 50)?;
                    let st = store
                        .data()
                        .get_extension::<ContractCallState>()
                        .ok_or_else(|| wasmtime::Error::msg("missing ContractCallState"))?;
                    Ok((st.ctx.caller_tag.to_vec(),))
                },
            )?;

            inst.func_wrap(
                "contract-address",
                |mut store, (): ()| -> wasmtime::Result<(Vec<u8>,)> {
                    consume_host_fuel(&mut store, 50)?;
                    let st = store
                        .data()
                        .get_extension::<ContractCallState>()
                        .ok_or_else(|| wasmtime::Error::msg("missing ContractCallState"))?;
                    Ok((st.ctx.contract_address.as_bytes().to_vec(),))
                },
            )?;

            inst.func_wrap(
                "attached-value-commitment",
                |mut store, (): ()| -> wasmtime::Result<(Vec<u8>,)> {
                    consume_host_fuel(&mut store, 50)?;
                    let st = store
                        .data()
                        .get_extension::<ContractCallState>()
                        .ok_or_else(|| wasmtime::Error::msg("missing ContractCallState"))?;
                    Ok((st.ctx.attached_value_commitment.to_vec(),))
                },
            )?;

            inst.func_wrap(
                "disclosed-value-le",
                |mut store, (): ()| -> wasmtime::Result<(Option<Vec<u8>>,)> {
                    consume_host_fuel(&mut store, 50)?;
                    let st = store
                        .data()
                        .get_extension::<ContractCallState>()
                        .ok_or_else(|| wasmtime::Error::msg("missing ContractCallState"))?;
                    Ok((st.ctx.disclosed_value.map(|v| v.to_le_bytes().to_vec()),))
                },
            )?;

            inst.func_wrap(
                "gas-remaining",
                |mut store, (): ()| -> wasmtime::Result<(u64,)> {
                    consume_host_fuel(&mut store, 50)?;
                    let rem = store.get_fuel().unwrap_or(0);
                    Ok((rem,))
                },
            )?;

            // Host-enforced, balance-checked shielded payout (`[C-02]`).
            let sf = self.state_fuel.clone();
            inst.func_wrap(
                "emit-shielded-output",
                move |mut store,
                      (recipient_ek, spend_pk_bytes, value_le, memo): (
                    Vec<u8>,
                    Vec<u8>,
                    Vec<u8>,
                    Vec<u8>,
                )|
                      -> wasmtime::Result<(Result<Vec<u8>, String>,)> {
                    consume_host_fuel(&mut store, sf.emit_note_cost)?;
                    let Ok(spend_pk) = <[u8; 32]>::try_from(spend_pk_bytes) else {
                        return Ok((Err("spend_pk must be 32 bytes".to_string()),));
                    };
                    let Ok(val_arr) = <[u8; 16]>::try_from(value_le) else {
                        return Ok((Err("value_le must be 16 bytes (u128 LE)".to_string()),));
                    };
                    let value = u128::from_le_bytes(val_arr);
                    if value == 0 {
                        return Ok((Err("shielded payout value must be > 0".to_string()),));
                    }
                    let recipient = ShieldedPaymentAddress {
                        display_id: Address::ZERO,
                        spend_pk,
                        viewing_ek: recipient_ek,
                    };
                    let (note, enc) = match EncryptedNote::seal(
                        &recipient,
                        value,
                        NATIVE_FORT_ASSET_ID,
                        &memo,
                    ) {
                        Ok(pair) => pair,
                        Err(e) => return Ok((Err(format!("invalid recipient viewing_ek: {e}")),)),
                    };
                    let cm = note.commitment();
                    let st = store
                        .data_mut()
                        .get_extension_mut::<ContractCallState>()
                        .ok_or_else(|| wasmtime::Error::msg("missing ContractCallState"))?;
                    match st.overlay.emit_shielded_output(value, cm, enc) {
                        Ok(()) => Ok((Ok(cm.to_vec()),)),
                        Err(e) => Ok((Err(e.to_string()),)),
                    }
                },
            )?;
        }

        Ok(())
    }
}
