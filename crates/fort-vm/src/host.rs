use crate::proxy::{
    is_immutable_vesting_contract, MAX_DELEGATE_DEPTH, MAX_DELEGATE_PAYLOAD_BYTES,
};
use crate::slots;
use fort_crypto::{
    blake3_hash, compute_note_commitment, hash_bytes_to_koala_bytes32,
    koala_merkle_hash_bytes32_strict, peek_l2_proof_weight, sha3_256, verify_host_stark_with_l2,
    verify_signature, Address, EncryptedNote, PqFuelSchedule, ShieldedPaymentAddress, SigAlg,
    L2_STMT_MAGIC, NATIVE_FORT_ASSET_ID,
};
use fort_state::{AccessScope, StateFuelSchedule, TxOverlay};
use solid_core::{consume_host_fuel, HostExtension, WorkerState};
use wasmtime::component::Linker;

pub const MAX_STORAGE_KEY_BYTES: usize = 256;
pub const MAX_STORAGE_VALUE_BYTES: usize = 65_536;
pub const MAX_RETURN_DATA_BYTES: usize = 65_536;
/// Hard per-call caps on host crypto primitives (`[S-01]`, `FIP-114` Level 1).
pub const MAX_CRYPTO_INPUT_BYTES: usize = 65_536;
/// Matches `MAX_OUTER_SEAL_BYTES = 256 KiB` plus small framing headroom (`[VM-H03]`, `[SPEC-H03]`).
pub const MAX_STARK_PROOF_BYTES: usize = 256 * 1024 + 256;
pub const MAX_PUBKEY_BYTES: usize = 4_096;
pub const MAX_SIG_BYTES: usize = 20_000;
pub const MAX_MEMO_BYTES: usize = 64;

/// Deterministic per-byte host copy fuel charged for Component-Model `Vec<u8>` arguments
/// before any non-trapping early return (`[VM-02]`).
#[inline]
pub(crate) fn host_copy_fuel(total_bytes: usize) -> u64 {
    (total_bytes as u64).div_ceil(32).saturating_mul(16)
}

/// Storage interface mode imported by a compiled contract component (`[VM-C02]`).
/// Cross-mode `delegate-call` (`Kv` <-> `Slots`) is deterministically rejected to prevent
/// storage namespace and EIP-2200 journal corruption.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StorageMode {
    #[default]
    None,
    Kv,
    Slots,
}

/// Deterministic, privacy-preserving execution context for a single contract call.
/// Never contains the caller's real `fort1...` address or static public key!
#[derive(Debug, Clone)]
pub struct ChainCallContext {
    pub block_height: u64,
    pub block_timestamp: u64,
    /// Canonical transaction hash used solely for deterministic consensus domain separation (`[S-02]`).
    pub tx_hash: [u8; 32],
    /// Anonymous 32-byte pseudonym (one-time unlinkable or contract-scoped).
    pub caller_tag: [u8; 32],
    pub contract_address: Address,
    /// Hiding commitment to shielded value attached to this call.
    pub attached_value_commitment: [u8; 32],
    /// Present only if the caller explicitly opted into disclosing attached value.
    pub disclosed_value: Option<u128>,
    /// Explicit FIP-115 Mode B hidden-amount deposit flag proven in `FortV05KoalaAir` (`[CRIT-2]`).
    pub has_mode_b_deposit: bool,
}

/// Per-transaction state stored inside `WorkerState`'s typed extension map.
pub struct ContractCallState {
    pub ctx: ChainCallContext,
    pub overlay: TxOverlay,
    /// Current `FIP-1967` `delegate-call` nesting depth (`0` for top-level call).
    pub delegate_depth: u8,
    /// Whether Protocol V8 (`v0.5.0`: `FIP-114` Level 1 + `FIP-1967`) host primitives are active.
    pub v8_features: bool,
    /// Whether Protocol V9 (`v0.5.3`: `FIP-114` Level 2 programmable circuit verification) is active.
    pub v9_fip114_l2: bool,
    /// Whether Protocol V11 (`v0.7.0`: `FIP-115` general shielded custody & exclusive buckets) is active.
    pub v11_fip115: bool,
    /// Whether Protocol V12 (`v0.7.1`: contract code-copying & creator/copier-only init) is active.
    pub v12_clone_init: bool,
    /// Whether Protocol V13 (`v0.8.0`: FIP-114 L3 cross-contract calls & FIP-115 Mode B) is active.
    pub v13_l3_composability: bool,
    /// `true` only when the active execution frame is an authorized `0x00000000` (`init`) call
    /// (top-level creator init or `clone-contract` / `init-cloned` copier init).
    pub is_init_frame: bool,
    /// Handle to the active `FortVm` used to compile/instantiate nested `FIP-1967` delegate frames.
    pub vm_handle: Option<crate::FortVm>,
    /// Storage mode (`None`, `Kv`, or `Slots`) of the active call chain (`[VM-C02]`).
    pub storage_mode: StorageMode,
}

/// Registers `solid:chain-state/kv@0.1.0`, `solid:crypto-pq/primitives@0.1.0`, and
/// `solid:chain-ctx/context@0.1.0` onto a zero-ambient-authority `solid-core` `Linker`.
#[derive(Clone)]
pub struct FortHostExtension {
    pub state_fuel: StateFuelSchedule,
    pub pq_fuel: PqFuelSchedule,
    /// When `true` (Protocol V13+), registers `FIP-114` Level 3 `call-contract` and `static-call`
    /// on `solid:chain-ctx/context@0.1.0`. Kept `false` for `V1..=V12` so historical pre-V13
    /// deployment pre-instantiation matches `v0.7.6` byte-for-byte!
    pub v13_l3_composability: bool,
}

impl Default for FortHostExtension {
    fn default() -> Self {
        Self {
            state_fuel: StateFuelSchedule::default(),
            pq_fuel: PqFuelSchedule::default(),
            v13_l3_composability: false,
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
                    if data.len() > MAX_CRYPTO_INPUT_BYTES {
                        return Err(wasmtime::Error::msg(format!(
                            "sha3256 input size {} exceeds limit {}",
                            data.len(),
                            MAX_CRYPTO_INPUT_BYTES
                        )));
                    }
                    consume_host_fuel(&mut store, pf.sha3_256_cost(data.len()))?;
                    Ok((sha3_256(&data).to_vec(),))
                },
            )?;

            let pf = self.pq_fuel.clone();
            inst.func_wrap(
                "blake3",
                move |mut store, (data,): (Vec<u8>,)| -> wasmtime::Result<(Vec<u8>,)> {
                    if data.len() > MAX_CRYPTO_INPUT_BYTES {
                        return Err(wasmtime::Error::msg(format!(
                            "blake3 input size {} exceeds limit {}",
                            data.len(),
                            MAX_CRYPTO_INPUT_BYTES
                        )));
                    }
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
                    if pk.len() > MAX_PUBKEY_BYTES
                        || msg.len() > MAX_CRYPTO_INPUT_BYTES
                        || sig.len() > MAX_SIG_BYTES
                    {
                        return Err(wasmtime::Error::msg(
                            "mldsa65-verify input exceeds host size limits",
                        ));
                    }
                    let fuel = pf
                        .ml_dsa_65_verify
                        .saturating_add(pf.sha3_256_cost(msg.len()));
                    consume_host_fuel(&mut store, fuel)?;
                    Ok((verify_signature(SigAlg::MlDsa65, &pk, &msg, &sig),))
                },
            )?;

            let pf = self.pq_fuel.clone();
            inst.func_wrap(
                "mldsa87-verify",
                move |mut store,
                      (pk, msg, sig): (Vec<u8>, Vec<u8>, Vec<u8>)|
                      -> wasmtime::Result<(bool,)> {
                    if pk.len() > MAX_PUBKEY_BYTES
                        || msg.len() > MAX_CRYPTO_INPUT_BYTES
                        || sig.len() > MAX_SIG_BYTES
                    {
                        return Err(wasmtime::Error::msg(
                            "mldsa87-verify input exceeds host size limits",
                        ));
                    }
                    let fuel = pf
                        .ml_dsa_87_verify
                        .saturating_add(pf.sha3_256_cost(msg.len()));
                    consume_host_fuel(&mut store, fuel)?;
                    Ok((verify_signature(SigAlg::MlDsa87, &pk, &msg, &sig),))
                },
            )?;

            let pf = self.pq_fuel.clone();
            inst.func_wrap(
                "slh-dsa-verify",
                move |mut store,
                      (pk, msg, sig): (Vec<u8>, Vec<u8>, Vec<u8>)|
                      -> wasmtime::Result<(bool,)> {
                    if pk.len() > MAX_PUBKEY_BYTES
                        || msg.len() > MAX_CRYPTO_INPUT_BYTES
                        || sig.len() > MAX_SIG_BYTES
                    {
                        return Err(wasmtime::Error::msg(
                            "slh-dsa-verify input exceeds host size limits",
                        ));
                    }
                    let fuel = pf
                        .slh_dsa_verify
                        .saturating_add(pf.sha3_256_cost(msg.len()));
                    consume_host_fuel(&mut store, fuel)?;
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
                    if cm.len() > 32
                        || val_le.len() > 16
                        || stealth.len() > 32
                        || asset.len() > 32
                        || blinding.len() > 32
                    {
                        return Err(wasmtime::Error::msg(
                            "verify-note-commitment input exceeds host size limits",
                        ));
                    }
                    let total_bytes = cm
                        .len()
                        .saturating_add(val_le.len())
                        .saturating_add(stealth.len())
                        .saturating_add(asset.len())
                        .saturating_add(blinding.len());
                    consume_host_fuel(
                        &mut store,
                        pf.verify_note_commitment
                            .saturating_add(host_copy_fuel(total_bytes)),
                    )?;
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

            // FIP-114 Level 1: KoalaBear width-16 Poseidon2 algebraic sponge hash.
            let pf = self.pq_fuel.clone();
            inst.func_wrap(
                "poseidon2-hash",
                move |mut store, (data,): (Vec<u8>,)| -> wasmtime::Result<(Vec<u8>,)> {
                    let v8 = store
                        .data()
                        .get_extension::<ContractCallState>()
                        .map(|s| s.v8_features)
                        .unwrap_or(false);
                    if !v8 {
                        return Err(wasmtime::Error::msg(
                            "poseidon2-hash requires protocol version >= 8 (FIP-114 Level 1)",
                        ));
                    }
                    if data.len() > MAX_CRYPTO_INPUT_BYTES {
                        return Err(wasmtime::Error::msg(format!(
                            "poseidon2-hash input size {} exceeds limit {}",
                            data.len(),
                            MAX_CRYPTO_INPUT_BYTES
                        )));
                    }
                    consume_host_fuel(&mut store, pf.poseidon2_hash_cost(data.len()))?;
                    Ok((hash_bytes_to_koala_bytes32(&data).to_vec(),))
                },
            )?;

            // FIP-114 Level 1: Strict KoalaBear width-16 Poseidon2 2-to-1 Merkle compression.
            let pf = self.pq_fuel.clone();
            inst.func_wrap(
                "poseidon2-compress",
                move |mut store,
                      (left, right): (Vec<u8>, Vec<u8>)|
                      -> wasmtime::Result<(Result<Vec<u8>, String>,)> {
                    let v8 = store
                        .data()
                        .get_extension::<ContractCallState>()
                        .map(|s| s.v8_features)
                        .unwrap_or(false);
                    if !v8 {
                        return Err(wasmtime::Error::msg(
                            "poseidon2-compress requires protocol version >= 8 (FIP-114 Level 1)",
                        ));
                    }
                    if left.len() > 32 || right.len() > 32 {
                        return Err(wasmtime::Error::msg(
                            "poseidon2-compress input exceeds 32-byte host size limit",
                        ));
                    }
                    let total_bytes = left.len().saturating_add(right.len());
                    consume_host_fuel(
                        &mut store,
                        pf.poseidon2_compress_cost()
                            .saturating_add(host_copy_fuel(total_bytes)),
                    )?;
                    let Ok(l) = <[u8; 32]>::try_from(left) else {
                        return Ok((Err("left must be 32 bytes".to_string()),));
                    };
                    let Ok(r) = <[u8; 32]>::try_from(right) else {
                        return Ok((Err("right must be 32 bytes".to_string()),));
                    };
                    match koala_merkle_hash_bytes32_strict(&l, &r) {
                        Ok(out) => Ok((Ok(out.to_vec()),)),
                        Err(e) => Ok((Err(e),)),
                    }
                },
            )?;

            // FIP-114 Level 1 & Level 2: Fuel-metered post-quantum Plonky3 STARK verification (`zk.verify`).
            let pf = self.pq_fuel.clone();
            inst.func_wrap(
                "verify-stark",
                move |mut store,
                      (verifier_id, proof, public_inputs): (Vec<u8>, Vec<u8>, Vec<u8>)|
                      -> wasmtime::Result<(bool,)> {
                    let (v8, v9_l2) = store
                        .data()
                        .get_extension::<ContractCallState>()
                        .map(|s| (s.v8_features, s.v9_fip114_l2))
                        .unwrap_or((false, false));
                    if !v8 {
                        return Err(wasmtime::Error::msg(
                            "verify-stark requires protocol version >= 8 (FIP-114 Level 1)",
                        ));
                    }
                    // Enforce hard input caps BEFORE any non-trapping early return (`[VM-02]`).
                    if verifier_id.len() > 32
                        || proof.len() > MAX_STARK_PROOF_BYTES
                        || public_inputs.len() > MAX_CRYPTO_INPUT_BYTES
                    {
                        return Err(wasmtime::Error::msg(
                            "verify-stark input exceeds host size limits",
                        ));
                    }
                    let total_bytes = verifier_id
                        .len()
                        .saturating_add(proof.len())
                        .saturating_add(public_inputs.len());
                    // Charge copy fuel proportional to total lifted byte length before returning (`[VM-02]`).
                    if verifier_id.len() != 32 {
                        consume_host_fuel(
                            &mut store,
                            50u64.saturating_add(host_copy_fuel(total_bytes)),
                        )?;
                        return Ok((false,));
                    }
                    let vid: [u8; 32] = verifier_id.try_into().expect("checked 32 bytes");
                    // Preserve exact v0.5.2 Protocol V8 behavior (`[AUDIT-CRIT-01]`): never trap
                    // before charging fuel on V8, and guard against 2^-64 magic collision with
                    // koala_leaf_verifier_id() (`[AUDIT-INFO-05]`).
                    let is_l2_stmt = v9_l2
                        && vid != fort_crypto::koala_leaf_verifier_id()
                        && public_inputs.starts_with(L2_STMT_MAGIC);
                    let fuel = if is_l2_stmt {
                        let weight = peek_l2_proof_weight(&public_inputs).unwrap_or(1);
                        pf.verify_l2_stark_cost(
                            weight,
                            proof.len().saturating_add(public_inputs.len()),
                        )
                    } else {
                        pf.verify_stark_cost(proof.len().saturating_add(public_inputs.len()))
                    };
                    consume_host_fuel(&mut store, fuel)?;
                    Ok((verify_host_stark_with_l2(
                        &vid,
                        &proof,
                        &public_inputs,
                        v9_l2,
                    ),))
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

            // Host-enforced, balance-checked, BIT-FOR-BIT DETERMINISTIC shielded payout (`[C-02]`, `[S-02]`).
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
                    if recipient_ek.len() > MAX_PUBKEY_BYTES
                        || spend_pk_bytes.len() > 32
                        || value_le.len() > 16
                        || memo.len() > MAX_MEMO_BYTES
                    {
                        return Err(wasmtime::Error::msg(
                            "emit-shielded-output input exceeds host size limits",
                        ));
                    }
                    let total_bytes = recipient_ek
                        .len()
                        .saturating_add(spend_pk_bytes.len())
                        .saturating_add(value_le.len())
                        .saturating_add(memo.len());
                    consume_host_fuel(
                        &mut store,
                        sf.emit_note_cost
                            .saturating_add(host_copy_fuel(total_bytes)),
                    )?;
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
                    let (tx_hash, contract_addr, seq, can_emit, remaining_budget, is_ro) = {
                        let st = store
                            .data()
                            .get_extension::<ContractCallState>()
                            .ok_or_else(|| wasmtime::Error::msg("missing ContractCallState"))?;
                        (
                            st.ctx.tx_hash,
                            st.ctx.contract_address,
                            st.overlay.peek_emit_seq(),
                            st.overlay.can_emit_value(value),
                            st.overlay.payout_budget_remaining(),
                            st.overlay.is_read_only(),
                        )
                    };
                    if is_ro {
                        return Ok((Err(
                            "static-call: emit-shielded-output forbidden in read-only context".to_string(),
                        ),));
                    }
                    // Verify payout budget BEFORE running expensive ML-KEM-768 encapsulation (`[VM-L01]`),
                    // and only advance `emit_seq` on successful emission!
                    if !can_emit {
                        return Ok((Err(format!(
                            "insufficient contract balance for shielded payout: requested {value}, remaining {remaining_budget}"
                        )),));
                    }
                    // Derive deterministic FIPS 203 ML-KEM-768 seed & blinding strictly from consensus
                    // inputs so every validator & block replay produces identical note_root (`[S-02]`).
                    let mut kem_buf = Vec::with_capacity(88);
                    kem_buf.extend_from_slice(b"fort:emit:kem:v1:");
                    kem_buf.extend_from_slice(&tx_hash);
                    kem_buf.extend_from_slice(contract_addr.as_bytes());
                    kem_buf.extend_from_slice(&seq.to_le_bytes());
                    let kem_seed = sha3_256(&kem_buf);

                    let mut blind_buf = Vec::with_capacity(90);
                    blind_buf.extend_from_slice(b"fort:emit:blind:v1:");
                    blind_buf.extend_from_slice(&tx_hash);
                    blind_buf.extend_from_slice(contract_addr.as_bytes());
                    blind_buf.extend_from_slice(&seq.to_le_bytes());
                    let blinding = sha3_256(&blind_buf);

                    let recipient = ShieldedPaymentAddress {
                        display_id: Address::ZERO,
                        spend_pk,
                        viewing_ek: recipient_ek,
                    };
                    let (note, enc) = match EncryptedNote::seal_deterministic(
                        &recipient,
                        value,
                        NATIVE_FORT_ASSET_ID,
                        &memo,
                        &kem_seed,
                        blinding,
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
                        Ok(()) => {
                            st.overlay.advance_emit_seq();
                            Ok((Ok(cm.to_vec()),))
                        }
                        Err(e) => Ok((Err(e.to_string()),)),
                    }
                },
            )?;

            // FIP-1967: Deterministic, bounded-depth (`<= 8`), fuel-metered `delegate-call`.
            let pf = self.pq_fuel.clone();
            inst.func_wrap_async(
                "delegate-call",
                move |mut store, (impl_addr_bytes, payload): (Vec<u8>, Vec<u8>)| {
                    let pf = pf.clone();
                    Box::new(async move {
                        let (v8, depth, ctx, vm_handle, caller_storage_mode) = {
                            let st = store
                                .data()
                                .get_extension::<ContractCallState>()
                                .ok_or_else(|| wasmtime::Error::msg("missing ContractCallState"))?;
                            (
                                st.v8_features,
                                st.delegate_depth,
                                st.ctx.clone(),
                                st.vm_handle.clone(),
                                st.storage_mode,
                            )
                        };
                        if !v8 {
                            return Err(wasmtime::Error::msg(
                                "delegate-call requires protocol version >= 8 (FIP-1967)",
                            ));
                        }
                        if impl_addr_bytes.len() > 32 || payload.len() > MAX_DELEGATE_PAYLOAD_BYTES
                        {
                            return Err(wasmtime::Error::msg(
                                "delegate-call input exceeds host size limits",
                            ));
                        }
                        let total_bytes =
                            impl_addr_bytes.len().saturating_add(payload.len());
                        consume_host_fuel(
                            &mut store,
                            pf.delegate_call_base
                                .saturating_add(host_copy_fuel(total_bytes)),
                        )?;
                        let Ok(impl_raw) = <[u8; 32]>::try_from(impl_addr_bytes) else {
                            return Ok((Err("impl_addr must be 32 bytes".to_string()),));
                        };
                        let impl_addr = Address(impl_raw);
                        if depth >= MAX_DELEGATE_DEPTH {
                            return Ok((Err(format!(
                                "delegate-call depth limit {MAX_DELEGATE_DEPTH} exceeded"
                            )),));
                        }
                        if is_immutable_vesting_contract(&ctx.contract_address)
                            || is_immutable_vesting_contract(&impl_addr)
                        {
                            return Ok((Err(
                                "FIP-101 vesting contracts are permanently immutable and cannot delegate-call"
                                    .to_string(),
                            ),));
                        }
                        let Some(vm) = vm_handle else {
                            return Ok((Err("VM handle unavailable for delegate-call".to_string()),));
                        };

                        // Protocol V12: disallow re-entering reserved `init` (0x00000000) via
                        // `delegate-call` from a non-init outer frame (protects FIP-1967 proxies
                        // whose implementation relies on V12 creator/single-use init enforcement).
                        let (is_v12, is_init_frame) = {
                            let st = store
                                .data()
                                .get_extension::<ContractCallState>()
                                .ok_or_else(|| wasmtime::Error::msg("missing ContractCallState"))?;
                            (st.v12_clone_init, st.is_init_frame)
                        };
                        if is_v12
                            && !is_init_frame
                            && payload.len() >= 4
                            && payload[..4] == fort_crypto::INIT_SELECTOR
                        {
                            return Ok((Err(
                                "delegate-call cannot invoke reserved init opcode 0x00000000 outside an authorized init frame"
                                    .to_string(),
                            ),));
                        }

                        // Enforce AccessScope check when running in a restricted parallel wave (`[VM-L01]`)
                        // and resolve deployed implementation code from overlay/snapshot.
                        let (impl_code_hash, impl_component) = {
                            let st = store
                                .data()
                                .get_extension::<ContractCallState>()
                                .ok_or_else(|| wasmtime::Error::msg("missing ContractCallState"))?;
                            if impl_addr != ctx.contract_address
                                && !st.overlay.access_scope().allows_delegate(&impl_addr)
                            {
                                return Ok((Err(
                                    "delegate-call target impl_addr not declared in restricted AccessScope"
                                        .to_string(),
                                ),));
                            }
                            let acct = match st.overlay.get_account_with_overlay(&impl_addr) {
                                Ok(a) => a,
                                Err(e) => return Ok((Err(format!("impl account lookup failed: {e}")),)),
                            };
                            let Some(code_hash) = acct.code_hash else {
                                return Ok((Err("delegate-call target has no deployed code".to_string()),));
                            };
                            let Some(code) = st.overlay.snapshot().get_code(&code_hash).ok().flatten() else {
                                return Ok((Err("delegate-call target code bytes missing".to_string()),));
                            };
                            (code_hash, code)
                        };

                        // Save atomic savepoints for both TxOverlay and slots::Journal.
                        let (overlay_cp, child_overlay) = {
                            let st = store
                                .data_mut()
                                .get_extension_mut::<ContractCallState>()
                                .ok_or_else(|| wasmtime::Error::msg("missing ContractCallState"))?;
                            let cp = st.overlay.checkpoint();
                            let dummy = TxOverlay::new(
                                ctx.contract_address,
                                st.overlay.snapshot().clone(),
                            );
                            let owned = std::mem::replace(&mut st.overlay, dummy);
                            (cp, owned)
                        };
                        let journal_cp = store.data().get_extension::<slots::Journal>().cloned();
                        let child_journal = journal_cp.clone();

                        let remaining_fuel = store.get_fuel().unwrap_or(0);
                        let (res, mut returned_overlay, returned_journal, child_fuel_used, child_oof, returned_storage_mode) = vm
                            .execute_delegate_frame(
                                impl_code_hash,
                                &impl_component,
                                ctx,
                                payload,
                                remaining_fuel,
                                child_overlay,
                                child_journal,
                                depth + 1,
                                caller_storage_mode,
                                is_init_frame,
                            )
                            .await
                            .map_err(|e| wasmtime::Error::msg(e.to_string()))?;

                        // Restore overlay & journal on revert/trap; commit mutations on success!
                        let succeeded = matches!(res, Ok(ref out) if out.len() <= MAX_RETURN_DATA_BYTES);
                        if !succeeded {
                            returned_overlay.rollback(overlay_cp);
                        }
                        {
                            let st = store
                                .data_mut()
                                .get_extension_mut::<ContractCallState>()
                                .ok_or_else(|| wasmtime::Error::msg("missing ContractCallState"))?;
                            st.overlay = returned_overlay;
                            // Latch `StorageMode` on a `None` caller once a nested frame touches
                            // `Kv` or `Slots` so `None -> Kv -> Slots` trampolines are blocked (`[VM-C02]`).
                            if succeeded
                                && st.storage_mode == crate::StorageMode::None
                                && returned_storage_mode != crate::StorageMode::None
                            {
                                st.storage_mode = returned_storage_mode;
                            }
                        }
                        if succeeded {
                            if let Some(j) = returned_journal {
                                if let Some(slot_j) =
                                    store.data_mut().get_extension_mut::<slots::Journal>()
                                {
                                    *slot_j = j;
                                }
                            }
                        } else if let Some(orig_j) = journal_cp {
                            if let Some(slot_j) =
                                store.data_mut().get_extension_mut::<slots::Journal>()
                            {
                                *slot_j = orig_j;
                            }
                        }

                        let ret_bytes_len = match &res {
                            Ok(out) => out.len(),
                            Err(reason) => reason.len().min(1_024),
                        };
                        if child_oof {
                            let _ = consume_host_fuel(&mut store, remaining_fuel.saturating_add(1));
                            store.data_mut().out_of_fuel = true;
                            return Err(wasmtime::Error::from(wasmtime::Trap::OutOfFuel));
                        }
                        consume_host_fuel(
                            &mut store,
                            child_fuel_used.saturating_add(host_copy_fuel(ret_bytes_len)),
                        )?;

                        match res {
                            Ok(out) if out.len() > MAX_RETURN_DATA_BYTES => Ok((Err(format!(
                                "delegate-call return data {} exceeds limit {}",
                                out.len(),
                                MAX_RETURN_DATA_BYTES
                            )),)),
                            Ok(out) => Ok((Ok(out),)),
                            Err(mut msg) => {
                                if msg.len() > 1_024 {
                                    let mut end = 1_024;
                                    while !msg.is_char_boundary(end) {
                                        end = end.saturating_sub(1);
                                    }
                                    msg.truncate(end);
                                }
                                Ok((Err(msg),))
                            }
                        }
                    })
                },
            )?;

            // Protocol V12: Contract-to-contract code-copying (`clone-contract`) with copier-only `init`.
            let pf = self.pq_fuel.clone();
            inst.func_wrap_async(
                "clone-contract",
                move |mut store, (source_bytes, salt_bytes, init_payload): (Vec<u8>, Vec<u8>, Vec<u8>)| {
                    let pf = pf.clone();
                    Box::new(async move {
                        let (v12, depth, ctx, vm_handle) = {
                            let st = store
                                .data()
                                .get_extension::<ContractCallState>()
                                .ok_or_else(|| wasmtime::Error::msg("missing ContractCallState"))?;
                            (st.v12_clone_init, st.delegate_depth, st.ctx.clone(), st.vm_handle.clone())
                        };
                        if !v12 {
                            return Err(wasmtime::Error::msg(
                                "clone-contract requires protocol version >= 12",
                            ));
                        }
                        if source_bytes.len() > 32
                            || salt_bytes.len() > 32
                            || init_payload.len() > MAX_DELEGATE_PAYLOAD_BYTES
                        {
                            return Err(wasmtime::Error::msg(
                                "clone-contract input exceeds host size limits",
                            ));
                        }
                        let total_bytes = source_bytes
                            .len()
                            .saturating_add(salt_bytes.len())
                            .saturating_add(init_payload.len());
                        // `[VM-AUD-07]` State-creation fuel floor (32,000) matching permanent account + init-slot creation.
                        const CLONE_CONTRACT_BASE_FUEL: u64 = 32_000;
                        const MAX_CLONES_PER_TX: usize = 64;
                        consume_host_fuel(
                            &mut store,
                            CLONE_CONTRACT_BASE_FUEL
                                .max(pf.delegate_call_base)
                                .saturating_add(host_copy_fuel(total_bytes)),
                        )?;
                        let Ok(source_raw) = <[u8; 32]>::try_from(source_bytes) else {
                            return Ok((Err("source_addr must be 32 bytes".to_string()),));
                        };
                        let Ok(salt) = <[u8; 32]>::try_from(salt_bytes) else {
                            return Ok((Err("salt must be 32 bytes".to_string()),));
                        };
                        let source_addr = Address(source_raw);
                        if source_addr == Address::ZERO {
                            return Ok((Err("cannot clone code from zero address".to_string()),));
                        }
                        if is_immutable_vesting_contract(&source_addr) {
                            return Ok((Err(
                                "cannot clone code from immutable FIP-101 vesting contract"
                                    .to_string(),
                            ),));
                        }
                        if depth >= MAX_DELEGATE_DEPTH {
                            return Ok((Err(format!(
                                "clone-contract depth limit {MAX_DELEGATE_DEPTH} exceeded"
                            )),));
                        }
                        let Some(vm) = vm_handle else {
                            return Ok((Err("VM handle unavailable for clone-contract".to_string()),));
                        };

                        let (code_hash, code_bytes, new_addr, existing) = {
                            let st = store
                                .data()
                                .get_extension::<ContractCallState>()
                                .ok_or_else(|| wasmtime::Error::msg("missing ContractCallState"))?;
                            if st.overlay.is_read_only() {
                                return Ok((Err(
                                    "static-call: clone-contract forbidden in read-only context"
                                        .to_string(),
                                ),));
                            }
                            if st.overlay.is_in_cloned_init() {
                                return Ok((Err(
                                    "clone-contract forbidden inside cloned init frame".to_string(),
                                ),));
                            }
                            if !matches!(st.overlay.access_scope(), AccessScope::Unrestricted) {
                                return Ok((Err(
                                    "clone-contract requires unrestricted execution scope"
                                        .to_string(),
                                ),));
                            }
                            if st.overlay.cloned_account_count() >= MAX_CLONES_PER_TX {
                                return Ok((Err(format!(
                                    "clone-contract per-tx limit ({MAX_CLONES_PER_TX}) exceeded"
                                )),));
                            }
                            let src_acct = match st.overlay.get_account_with_overlay(&source_addr) {
                                Ok(a) => a,
                                Err(e) => return Ok((Err(format!("source lookup failed: {e}")),)),
                            };
                            let Some(code_hash) = src_acct.code_hash else {
                                return Ok((Err("clone source has no deployed code".to_string()),));
                            };
                            let Some(code_bytes) = st.overlay.snapshot().get_code(&code_hash).ok().flatten() else {
                                return Ok((Err("clone source code bytes missing".to_string()),));
                            };
                            let new_addr = Address::derive_contract(
                                ctx.contract_address.as_bytes(),
                                &salt,
                                &code_hash,
                            );
                            let existing = match st.overlay.get_account_with_overlay(&new_addr) {
                                Ok(a) => a,
                                Err(e) => return Ok((Err(format!("target lookup failed: {e}")),)),
                            };
                            if existing.code_hash.is_some() {
                                return Ok((Err("cloned contract address already deployed".to_string()),));
                            }
                            (code_hash, code_bytes, new_addr, existing)
                        };

                        let mut new_acct = existing;
                        new_acct.code_hash = Some(code_hash);
                        let (sys_addr, sys_key) = fort_state::pending_creator_init_key(&new_addr);

                        if init_payload.is_empty() {
                            // Lock copied contract so ONLY the copying contract (`ctx.contract_address`)
                            // can initialize it via `init-cloned`!
                            let st = store
                                .data_mut()
                                .get_extension_mut::<ContractCallState>()
                                .ok_or_else(|| wasmtime::Error::msg("missing ContractCallState"))?;
                            st.overlay.insert_cloned_account(new_addr, new_acct);
                            st.overlay.insert_extra_storage(
                                sys_addr,
                                sys_key,
                                Some(ctx.contract_address.0.to_vec()),
                            );
                            return Ok((Ok(new_addr.0.to_vec()),));
                        }

                        // Atomic clone + copier-only `init` (opcode 0x00000000) in the same frame (`caller_tag == copying contract`).
                        if init_payload.len() < 4 || init_payload[..4] != fort_crypto::INIT_SELECTOR {
                            return Ok((Err(
                                "clone-contract init_payload must start with reserved init opcode 0x00000000"
                                    .to_string(),
                            ),));
                        }
                        // `[HIGH-1]` Expose `new_acct` inside `snap` during its own `init` frame,
                        // rolling back immediately if `init` reverts or traps.
                        let snap = {
                            let st = store
                                .data_mut()
                                .get_extension_mut::<ContractCallState>()
                                .ok_or_else(|| wasmtime::Error::msg("missing ContractCallState"))?;
                            let cp = st.overlay.checkpoint();
                            st.overlay.insert_cloned_account(new_addr, new_acct.clone());
                            let s = st.overlay.snapshot_with_clones();
                            st.overlay.rollback(cp);
                            s
                        };
                        let remaining_fuel = store.get_fuel().unwrap_or(0);
                        let child_ctx = ChainCallContext {
                            block_height: ctx.block_height,
                            block_timestamp: ctx.block_timestamp,
                            tx_hash: ctx.tx_hash,
                            caller_tag: ctx.contract_address.0,
                            contract_address: new_addr,
                            attached_value_commitment: [0u8; 32],
                            disclosed_value: None,
                            has_mode_b_deposit: false,
                        };
                        let (res, maybe_batch, child_events, child_fuel_used, child_oof) = vm
                            .execute_cloned_init_frame(
                                code_hash,
                                &code_bytes,
                                child_ctx,
                                init_payload,
                                remaining_fuel,
                                snap,
                                depth + 1,
                            )
                            .await
                            .map_err(|e| wasmtime::Error::msg(e.to_string()))?;

                        if child_oof {
                            let _ = consume_host_fuel(&mut store, remaining_fuel.saturating_add(1));
                            store.data_mut().out_of_fuel = true;
                            return Err(wasmtime::Error::from(wasmtime::Trap::OutOfFuel));
                        }
                        consume_host_fuel(&mut store, child_fuel_used)?;

                        match (res, maybe_batch) {
                            (Ok(_), Some(child_batch)) => {
                                {
                                    let st = store
                                        .data_mut()
                                        .get_extension_mut::<ContractCallState>()
                                        .ok_or_else(|| wasmtime::Error::msg("missing ContractCallState"))?;
                                    st.overlay.insert_cloned_account(new_addr, new_acct);
                                    st.overlay.merge_child_clone_batch(child_batch);
                                    // Init succeeded atomically as copying contract -> unlocked!
                                    st.overlay.insert_extra_storage(sys_addr, sys_key, None);
                                }
                                if !child_events.is_empty() {
                                    if let Some(j) = store.data_mut().get_extension_mut::<slots::Journal>() {
                                        j.merge_child_events_from(new_addr, child_events);
                                    }
                                }
                                Ok((Ok(new_addr.0.to_vec()),))
                            }
                            (Err(msg), _) => Ok((Err(msg),)),
                            (Ok(_), None) => Ok((Err("cloned init produced no state batch".to_string()),)),
                        }
                    })
                },
            )?;

            // Protocol V12: Delayed copier-only initialization (`init-cloned`) for a contract
            // previously copied via `clone-contract` with empty `init-payload`.
            let pf = self.pq_fuel.clone();
            inst.func_wrap_async(
                "init-cloned",
                move |mut store, (cloned_bytes, init_payload): (Vec<u8>, Vec<u8>)| {
                    let pf = pf.clone();
                    Box::new(async move {
                        let (v12, depth, ctx, vm_handle) = {
                            let st = store
                                .data()
                                .get_extension::<ContractCallState>()
                                .ok_or_else(|| wasmtime::Error::msg("missing ContractCallState"))?;
                            (st.v12_clone_init, st.delegate_depth, st.ctx.clone(), st.vm_handle.clone())
                        };
                        if !v12 {
                            return Err(wasmtime::Error::msg(
                                "init-cloned requires protocol version >= 12",
                            ));
                        }
                        if cloned_bytes.len() > 32 || init_payload.len() > MAX_DELEGATE_PAYLOAD_BYTES
                        {
                            return Err(wasmtime::Error::msg(
                                "init-cloned input exceeds host size limits",
                            ));
                        }
                        let total_bytes = cloned_bytes.len().saturating_add(init_payload.len());
                        consume_host_fuel(
                            &mut store,
                            pf.delegate_call_base
                                .saturating_add(host_copy_fuel(total_bytes)),
                        )?;
                        if init_payload.len() < 4 || init_payload[..4] != fort_crypto::INIT_SELECTOR {
                            return Ok((Err(
                                "init-cloned payload must start with reserved init opcode 0x00000000"
                                    .to_string(),
                            ),));
                        }
                        let Ok(cloned_raw) = <[u8; 32]>::try_from(cloned_bytes) else {
                            return Ok((Err("cloned_addr must be 32 bytes".to_string()),));
                        };
                        let cloned_addr = Address(cloned_raw);
                        if depth >= MAX_DELEGATE_DEPTH {
                            return Ok((Err(format!(
                                "init-cloned depth limit {MAX_DELEGATE_DEPTH} exceeded"
                            )),));
                        }
                        let Some(vm) = vm_handle else {
                            return Ok((Err("VM handle unavailable for init-cloned".to_string()),));
                        };

                        let (sys_addr, sys_key) = fort_state::pending_creator_init_key(&cloned_addr);
                        let (code_hash, code_bytes, snap) = {
                            let st = store
                                .data()
                                .get_extension::<ContractCallState>()
                                .ok_or_else(|| wasmtime::Error::msg("missing ContractCallState"))?;
                            if st.overlay.is_read_only() {
                                return Ok((Err(
                                    "static-call: init-cloned forbidden in read-only context"
                                        .to_string(),
                                ),));
                            }
                            if st.overlay.is_in_cloned_init() {
                                return Ok((Err(
                                    "init-cloned forbidden inside cloned init frame".to_string(),
                                ),));
                            }
                            if !matches!(st.overlay.access_scope(), AccessScope::Unrestricted) {
                                return Ok((Err(
                                    "init-cloned requires unrestricted execution scope".to_string(),
                                ),));
                            }
                            let pending = match st.overlay.get_extra_storage(&sys_addr, &sys_key) {
                                Ok(v) => v,
                                Err(e) => return Ok((Err(format!("pending init lookup failed: {e}")),)),
                            };
                            let Some(expected_copier) = pending else {
                                return Ok((Err(
                                    "contract is not awaiting copier initialization".to_string(),
                                ),));
                            };
                            if expected_copier.as_slice() != ctx.contract_address.as_bytes() {
                                return Ok((Err(
                                    "init for a copied contract may only be called by the copying contract"
                                        .to_string(),
                                ),));
                            }
                            let acct = match st.overlay.get_account_with_overlay(&cloned_addr) {
                                Ok(a) => a,
                                Err(e) => return Ok((Err(format!("cloned account lookup failed: {e}")),)),
                            };
                            let Some(code_hash) = acct.code_hash else {
                                return Ok((Err("cloned contract has no deployed code".to_string()),));
                            };
                            let Some(code_bytes) = st.overlay.snapshot().get_code(&code_hash).ok().flatten() else {
                                return Ok((Err("cloned contract code bytes missing".to_string()),));
                            };
                            (code_hash, code_bytes, st.overlay.snapshot_with_clones())
                        };

                        let remaining_fuel = store.get_fuel().unwrap_or(0);
                        let child_ctx = ChainCallContext {
                            block_height: ctx.block_height,
                            block_timestamp: ctx.block_timestamp,
                            tx_hash: ctx.tx_hash,
                            caller_tag: ctx.contract_address.0,
                            contract_address: cloned_addr,
                            attached_value_commitment: [0u8; 32],
                            disclosed_value: None,
                            has_mode_b_deposit: false,
                        };
                        let (res, maybe_batch, child_events, child_fuel_used, child_oof) = vm
                            .execute_cloned_init_frame(
                                code_hash,
                                &code_bytes,
                                child_ctx,
                                init_payload,
                                remaining_fuel,
                                snap,
                                depth + 1,
                            )
                            .await
                            .map_err(|e| wasmtime::Error::msg(e.to_string()))?;

                        if child_oof {
                            let _ = consume_host_fuel(&mut store, remaining_fuel.saturating_add(1));
                            store.data_mut().out_of_fuel = true;
                            return Err(wasmtime::Error::from(wasmtime::Trap::OutOfFuel));
                        }
                        consume_host_fuel(&mut store, child_fuel_used)?;

                        match (res, maybe_batch) {
                            (Ok(out), Some(child_batch)) => {
                                {
                                    let st = store
                                        .data_mut()
                                        .get_extension_mut::<ContractCallState>()
                                        .ok_or_else(|| wasmtime::Error::msg("missing ContractCallState"))?;
                                    st.overlay.merge_child_clone_batch(child_batch);
                                    st.overlay.insert_extra_storage(sys_addr, sys_key, None);
                                }
                                if !child_events.is_empty() {
                                    if let Some(j) = store.data_mut().get_extension_mut::<slots::Journal>() {
                                        j.merge_child_events_from(cloned_addr, child_events);
                                    }
                                }
                                Ok((Ok(out),))
                            }
                            (Err(msg), _) => Ok((Err(msg),)),
                            (Ok(_), None) => Ok((Err("init-cloned produced no state batch".to_string()),)),
                        }
                    })
                },
            )?;

            if self.v13_l3_composability {
            // Protocol V13 (FIP-114 Level 3): Mutable cross-contract call with optional Mode A value forwarding.
            let pf = self.pq_fuel.clone();
            inst.func_wrap_async(
                "call-contract",
                move |mut store,
                      (target_bytes, payload, value_le): (Vec<u8>, Vec<u8>, Vec<u8>)| {
                    let pf = pf.clone();
                    Box::new(async move {
                        let base_fuel = pf
                            .delegate_call_base
                            .saturating_add(host_copy_fuel(payload.len()));
                        consume_host_fuel(&mut store, base_fuel)?;

                        let (v13_active, depth, ctx, vm_opt, is_ro, in_cloned_init) = {
                            let st = store
                                .data()
                                .get_extension::<ContractCallState>()
                                .ok_or_else(|| wasmtime::Error::msg("missing ContractCallState"))?;
                            (
                                st.v13_l3_composability,
                                st.delegate_depth,
                                st.ctx.clone(),
                                st.vm_handle.clone(),
                                st.overlay.is_read_only(),
                                st.overlay.is_in_cloned_init(),
                            )
                        };
                        if !v13_active {
                            return Err(wasmtime::Error::msg(
                                "call-contract requires Protocol V13 (FIP-114 Level 3)",
                            ));
                        }
                        let arg_copy_fuel = host_copy_fuel(
                            target_bytes
                                .len()
                                .saturating_add(value_le.len()),
                        );
                        consume_host_fuel(&mut store, arg_copy_fuel)?;
                        if is_ro {
                            return Ok((Err(
                                "static-call: call-contract forbidden in read-only context".to_string(),
                            ),));
                        }
                        if in_cloned_init {
                            return Ok((Err(
                                "call-contract forbidden inside isolated cloned-init frame".to_string(),
                            ),));
                        }
                        let Some(vm) = vm_opt else {
                            return Ok((Err("VM handle unavailable for call-contract".to_string()),));
                        };
                        if depth >= MAX_DELEGATE_DEPTH {
                            return Ok((Err(format!(
                                "call-contract nesting depth exceeds MAX_DELEGATE_DEPTH ({MAX_DELEGATE_DEPTH})"
                            )),));
                        }
                        if payload.len() > MAX_DELEGATE_PAYLOAD_BYTES {
                            return Ok((Err(format!(
                                "call-contract payload {} exceeds limit {}",
                                payload.len(),
                                MAX_DELEGATE_PAYLOAD_BYTES
                            )),));
                        }
                        if payload.len() >= 4 && payload[..4] == fort_crypto::INIT_SELECTOR {
                            return Ok((Err(
                                "call-contract cannot invoke reserved init opcode 0x00000000".to_string(),
                            ),));
                        }
                        let Ok(target_arr) = <[u8; 32]>::try_from(target_bytes) else {
                            return Ok((Err("call-contract target_addr must be 32 bytes".to_string()),));
                        };
                        let target_addr = Address(target_arr);
                        let forwarded_value: u128 = if value_le.is_empty() {
                            0
                        } else if let Ok(v_arr) = <[u8; 16]>::try_from(value_le) {
                            u128::from_le_bytes(v_arr)
                        } else {
                            return Ok((Err(
                                "call-contract value_le must be empty or 16 bytes (u128 LE)".to_string(),
                            ),));
                        };
                        // `[CRIT-03]` Unconditionally forbid FIP-101 vesting contracts as call-contract targets
                        if fort_state::is_fip101_vesting_contract(&target_addr) {
                            return Ok((Err(
                                "FIP-101 vesting contracts are forbidden as call-contract targets"
                                    .to_string(),
                            ),));
                        }

                        let (target_code_hash, target_component, pre_debit_cp) = {
                            let st = store
                                .data_mut()
                                .get_extension_mut::<ContractCallState>()
                                .ok_or_else(|| wasmtime::Error::msg("missing ContractCallState"))?;
                            if !st.overlay.access_scope().allows_call(&target_addr) {
                                return Ok((Err(
                                    "call-contract target not declared in restricted AccessScope".to_string(),
                                ),));
                            }
                            let (sys_addr, sys_key) = fort_state::pending_creator_init_key(&target_addr);
                            if st
                                .overlay
                                .get_extra_storage(&sys_addr, &sys_key)
                                .ok()
                                .flatten()
                                .is_some()
                            {
                                return Ok((Err(
                                    "call-contract target is awaiting creator initialization".to_string(),
                                ),));
                            }
                            let acct = match st.overlay.get_account_with_overlay(&target_addr) {
                                Ok(a) => a,
                                Err(e) => return Ok((Err(format!("target account lookup failed: {e}")),)),
                            };
                            let Some(code_hash) = acct.code_hash else {
                                return Ok((Err("call-contract target has no deployed code".to_string()),));
                            };
                            let Some(code) = st.overlay.snapshot().get_code(&code_hash).ok().flatten() else {
                                return Ok((Err("call-contract target code bytes missing".to_string()),));
                            };
                            let cp = st.overlay.checkpoint();
                            if forwarded_value > 0 {
                                if let Err(e) = st.overlay.debit_for_forward(forwarded_value) {
                                    st.overlay.rollback(cp);
                                    return Ok((Err(e.to_string()),));
                                }
                            }
                            (code_hash, code, cp)
                        };

                        let dummy_snap = fort_state::StateSnapshot::from_provider(
                            std::sync::Arc::new(fort_state::MemoryStateProvider::new()),
                        );
                        let parent_overlay = {
                            let st = store
                                .data_mut()
                                .get_extension_mut::<ContractCallState>()
                                .ok_or_else(|| wasmtime::Error::msg("missing ContractCallState"))?;
                            std::mem::replace(
                                &mut st.overlay,
                                TxOverlay::new(ctx.contract_address, dummy_snap),
                            )
                        };
                        let journal_cp = store.data().get_extension::<crate::slots::Journal>().cloned();
                        let parent_journal = journal_cp.clone();
                        let remaining_fuel = store.get_fuel().unwrap_or(0);

                        let child_ctx = ChainCallContext {
                            block_height: ctx.block_height,
                            block_timestamp: ctx.block_timestamp,
                            tx_hash: ctx.tx_hash,
                            caller_tag: ctx.contract_address.0,
                            contract_address: target_addr,
                            attached_value_commitment: [0u8; 32],
                            disclosed_value: if forwarded_value > 0 {
                                Some(forwarded_value)
                            } else {
                                None
                            },
                            has_mode_b_deposit: false,
                        };

                        let (res, mut returned_overlay, returned_journal, child_fuel_used, child_oof) = vm
                            .execute_call_frame(
                                target_code_hash,
                                &target_component,
                                child_ctx,
                                payload,
                                remaining_fuel,
                                parent_overlay,
                                parent_journal,
                                depth + 1,
                                forwarded_value,
                                None,
                                false,
                            )
                            .await
                            .map_err(|e| wasmtime::Error::msg(e.to_string()))?;

                        let ret_bytes_len = match &res {
                            Ok(out) => out.len(),
                            Err(reason) => reason.len(),
                        };
                        let succeeded = matches!(res, Ok(ref out) if out.len() <= MAX_RETURN_DATA_BYTES);
                        let final_res = match res {
                            Ok(out) if out.len() > MAX_RETURN_DATA_BYTES => Err(format!(
                                "call-contract return data {} exceeds limit {}",
                                out.len(),
                                MAX_RETURN_DATA_BYTES
                            )),
                            Err(mut reason) => {
                                if reason.len() > 1_024 {
                                    let mut end = 1_024;
                                    while !reason.is_char_boundary(end) {
                                        end = end.saturating_sub(1);
                                    }
                                    reason.truncate(end);
                                }
                                Err(reason)
                            }
                            other => other,
                        };
                        if !succeeded {
                            returned_overlay.rollback(pre_debit_cp);
                        }
                        {
                            let st = store
                                .data_mut()
                                .get_extension_mut::<ContractCallState>()
                                .ok_or_else(|| wasmtime::Error::msg("missing ContractCallState"))?;
                            st.overlay = returned_overlay;
                        }
                        if succeeded {
                            if let Some(j) = returned_journal {
                                if let Some(slot_j) =
                                    store.data_mut().get_extension_mut::<crate::slots::Journal>()
                                {
                                    *slot_j = j;
                                }
                            }
                        } else if let Some(orig_j) = journal_cp {
                            if let Some(slot_j) =
                                store.data_mut().get_extension_mut::<crate::slots::Journal>()
                            {
                                *slot_j = orig_j;
                            }
                        }

                        if child_oof {
                            let _ = consume_host_fuel(&mut store, remaining_fuel.saturating_add(1));
                            store.data_mut().out_of_fuel = true;
                            return Err(wasmtime::Error::from(wasmtime::Trap::OutOfFuel));
                        }
                        consume_host_fuel(
                            &mut store,
                            child_fuel_used.saturating_add(host_copy_fuel(ret_bytes_len)),
                        )?;
                        Ok((final_res,))
                    })
                },
            )?;

            // Protocol V13 (FIP-114 Level 3): Read-only cross-contract call (`static-call`).
            let pf = self.pq_fuel.clone();
            inst.func_wrap_async(
                "static-call",
                move |mut store, (target_bytes, payload): (Vec<u8>, Vec<u8>)| {
                    let pf = pf.clone();
                    Box::new(async move {
                        let (v13_active, depth, ctx, vm_opt) = {
                            let st = store
                                .data()
                                .get_extension::<ContractCallState>()
                                .ok_or_else(|| wasmtime::Error::msg("missing ContractCallState"))?;
                            (
                                st.v13_l3_composability,
                                st.delegate_depth,
                                st.ctx.clone(),
                                st.vm_handle.clone(),
                            )
                        };
                        if !v13_active {
                            return Err(wasmtime::Error::msg(
                                "static-call requires Protocol V13 (FIP-114 Level 3)",
                            ));
                        }
                        let base_fuel = pf
                            .delegate_call_base
                            .saturating_add(host_copy_fuel(
                                payload.len().saturating_add(target_bytes.len()),
                            ));
                        consume_host_fuel(&mut store, base_fuel)?;
                        let Some(vm) = vm_opt else {
                            return Ok((Err("VM handle unavailable for static-call".to_string()),));
                        };
                        if depth >= MAX_DELEGATE_DEPTH {
                            return Ok((Err(format!(
                                "static-call nesting depth exceeds MAX_DELEGATE_DEPTH ({MAX_DELEGATE_DEPTH})"
                            )),));
                        }
                        if payload.len() > MAX_DELEGATE_PAYLOAD_BYTES {
                            return Ok((Err(format!(
                                "static-call payload {} exceeds limit {}",
                                payload.len(),
                                MAX_DELEGATE_PAYLOAD_BYTES
                            )),));
                        }
                        if payload.len() >= 4 && payload[..4] == fort_crypto::INIT_SELECTOR {
                            return Ok((Err(
                                "static-call cannot invoke reserved init opcode 0x00000000".to_string(),
                            ),));
                        }
                        let Ok(target_arr) = <[u8; 32]>::try_from(target_bytes) else {
                            return Ok((Err("static-call target_addr must be 32 bytes".to_string()),));
                        };
                        let target_addr = Address(target_arr);

                        let (target_code_hash, target_component) = {
                            let st = store
                                .data()
                                .get_extension::<ContractCallState>()
                                .ok_or_else(|| wasmtime::Error::msg("missing ContractCallState"))?;
                            if !st.overlay.access_scope().allows_static_call(&target_addr) {
                                return Ok((Err(
                                    "static-call target not declared in restricted AccessScope".to_string(),
                                ),));
                            }
                            let (sys_addr, sys_key) = fort_state::pending_creator_init_key(&target_addr);
                            if st
                                .overlay
                                .get_extra_storage(&sys_addr, &sys_key)
                                .ok()
                                .flatten()
                                .is_some()
                            {
                                return Ok((Err(
                                    "static-call target is awaiting creator initialization".to_string(),
                                ),));
                            }
                            let acct = match st.overlay.get_account_with_overlay(&target_addr) {
                                Ok(a) => a,
                                Err(e) => return Ok((Err(format!("target account lookup failed: {e}")),)),
                            };
                            let Some(code_hash) = acct.code_hash else {
                                return Ok((Err("static-call target has no deployed code".to_string()),));
                            };
                            let Some(code) = st.overlay.snapshot().get_code(&code_hash).ok().flatten() else {
                                return Ok((Err("static-call target code bytes missing".to_string()),));
                            };
                            (code_hash, code)
                        };

                        let dummy_snap = fort_state::StateSnapshot::from_provider(
                            std::sync::Arc::new(fort_state::MemoryStateProvider::new()),
                        );
                        // `[HIGH-02]` static-call is strictly read-only: skip deep-cloning TxOverlay checkpoint!
                        let parent_overlay = {
                            let st = store
                                .data_mut()
                                .get_extension_mut::<ContractCallState>()
                                .ok_or_else(|| wasmtime::Error::msg("missing ContractCallState"))?;
                            std::mem::replace(
                                &mut st.overlay,
                                TxOverlay::new(ctx.contract_address, dummy_snap),
                            )
                        };
                        let journal_cp = store.data().get_extension::<crate::slots::Journal>().cloned();
                        let parent_journal = journal_cp.clone();
                        let remaining_fuel = store.get_fuel().unwrap_or(0);

                        let child_ctx = ChainCallContext {
                            block_height: ctx.block_height,
                            block_timestamp: ctx.block_timestamp,
                            tx_hash: ctx.tx_hash,
                            caller_tag: ctx.contract_address.0,
                            contract_address: target_addr,
                            attached_value_commitment: [0u8; 32],
                            disclosed_value: None,
                            has_mode_b_deposit: false,
                        };

                        let (res, returned_overlay, _returned_journal, child_fuel_used, child_oof) = vm
                            .execute_call_frame(
                                target_code_hash,
                                &target_component,
                                child_ctx,
                                payload,
                                remaining_fuel,
                                parent_overlay,
                                parent_journal,
                                depth + 1,
                                0,
                                None,
                                true,
                            )
                            .await
                            .map_err(|e| wasmtime::Error::msg(e.to_string()))?;

                        let ret_bytes_len = match &res {
                            Ok(out) => out.len(),
                            Err(reason) => reason.len(),
                        };
                        let final_res = match res {
                            Ok(out) if out.len() > MAX_RETURN_DATA_BYTES => Err(format!(
                                "static-call return data {} exceeds limit {}",
                                out.len(),
                                MAX_RETURN_DATA_BYTES
                            )),
                            Err(mut reason) => {
                                if reason.len() > 1_024 {
                                    let mut end = 1_024;
                                    while !reason.is_char_boundary(end) {
                                        end = end.saturating_sub(1);
                                    }
                                    reason.truncate(end);
                                }
                                Err(reason)
                            }
                            other => other,
                        };
                        {
                            let st = store
                                .data_mut()
                                .get_extension_mut::<ContractCallState>()
                                .ok_or_else(|| wasmtime::Error::msg("missing ContractCallState"))?;
                            st.overlay = returned_overlay;
                        }
                        if let Some(orig_j) = journal_cp {
                            if let Some(slot_j) =
                                store.data_mut().get_extension_mut::<crate::slots::Journal>()
                            {
                                *slot_j = orig_j;
                            }
                        }

                        if child_oof {
                            let _ = consume_host_fuel(&mut store, remaining_fuel.saturating_add(1));
                            store.data_mut().out_of_fuel = true;
                            return Err(wasmtime::Error::from(wasmtime::Trap::OutOfFuel));
                        }
                        consume_host_fuel(
                            &mut store,
                            child_fuel_used.saturating_add(host_copy_fuel(ret_bytes_len)),
                        )?;
                        Ok((final_res,))
                    })
                },
            )?;
            }
        }

        Ok(())
    }
}
