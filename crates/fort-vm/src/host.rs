use crate::proxy::{
    is_immutable_vesting_contract, MAX_DELEGATE_DEPTH, MAX_DELEGATE_PAYLOAD_BYTES,
};
use crate::{map_nested_vm_err, slots, HostTrapCode, HostTrapError, StorageIoError};
use fort_crypto::{
    blake3_hash, compute_note_commitment, hash_bytes_to_koala_bytes32,
    koala_merkle_hash_bytes32_strict, peek_l2_proof_weight, sha3_256,
    validate_stealth_pk_hash_distinct_from_spend_pk, verify_fip103_sponsor_pop,
    koala_leaf_verifier_id_for_protocol, verify_host_stark_with_l2_and_context_for_protocol,
    verify_signature, Address, EncryptedNote, KemAlg, PqFuelSchedule, ShieldedPaymentAddress,
    SigAlg, KEM_ALG_ML_KEM_1024, KEM_ALG_ML_KEM_768, L2_STMT_MAGIC, L2_STMT_MAGIC_V2,
    ML_KEM_1024_EK_LEN, ML_KEM_768_EK_LEN, NATIVE_FORT_ASSET_ID,
};
use fort_state::{AccessScope, StateFuelSchedule, TxOverlay};
use solid_core::{consume_host_fuel, HostExtension, WorkerState};
use wasmtime::component::Linker;

/// Computes the EIP-150 63/64 child fuel budget (`FORLICA-014`), reserving at least `1/64`
/// of the parent's remaining fuel so the caller can survive child out-of-fuel and execute
/// `try/catch` or fallback cleanup deterministically.
#[inline]
pub(crate) fn eip150_child_fuel(remaining: u64, gas_cap: Option<u64>) -> u64 {
    let max_forward = remaining.saturating_sub(remaining / 64);
    match gas_cap {
        Some(cap) => max_forward.min(cap),
        None => max_forward,
    }
}

/// Truncates a guest-visible revert reason to `1_024` UTF-8 bytes without splitting code points.
#[inline]
pub(crate) fn clamp_revert_reason(mut reason: String) -> String {
    const MAX_REASON: usize = 1_024;
    if reason.len() > MAX_REASON {
        let mut end = MAX_REASON;
        while !reason.is_char_boundary(end) {
            end = end.saturating_sub(1);
        }
        reason.truncate(end);
    }
    reason
}

pub const MAX_STORAGE_KEY_BYTES: usize = 256;
pub const MAX_STORAGE_VALUE_BYTES: usize = 65_536;
pub const MAX_RETURN_DATA_BYTES: usize = 65_536;
/// Hard per-call caps on host crypto primitives (`[S-01]`, `FIP-114` Level 1).
pub const MAX_CRYPTO_INPUT_BYTES: usize = 65_536;
/// Matches `MAX_OUTER_SEAL_BYTES = 512 KiB` plus small framing headroom (`[VM-H03]`, `[SPEC-H03]`).
pub const MAX_STARK_PROOF_BYTES: usize = 512 * 1024 + 256;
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
    /// Whether Protocol V15 (`v0.8.7`: FTL2ST02 required, Mode B v2 ctx hash) is active.
    pub v15_features: bool,
    /// Whether Protocol V16 (`v0.8.9`: FIP-117 inline gasLimit cap, MONETARY-008, CONSENSUS-010) is active.
    pub v16_features: bool,
    /// Whether Protocol V17 (`v0.9.0`: audit remediation hardening) is active.
    pub v17_features: bool,
    /// Active protocol version (`0` for unversioned test defaults).
    pub protocol_version: u32,
    /// Consensus chain ID bound into `verify-stark` (`ZK-010`), `chain-id()`, Mode B v2 (`ZK-005`), and `FORT103F` PoP.
    pub chain_id: u64,
    /// Consensus genesis hash bound into Mode B v2 (`ZK-005`) and `FORT103F` PoP (`MONETARY-008`).
    pub genesis_hash: [u8; 32],
    /// `true` only when the active execution frame is an authorized `0x00000000` (`init`) call
    /// (top-level creator init or `clone-contract` / `init-cloned` copier init).
    pub is_init_frame: bool,
    /// Handle to the active `FortVm` used to compile/instantiate nested `FIP-1967` delegate frames.
    pub vm_handle: Option<crate::FortVm>,
    /// Storage mode (`None`, `Kv`, or `Slots`) of the active call chain (`[VM-C02]`).
    pub storage_mode: StorageMode,
    /// `true` iff this frame executes inside the VM's internal `FIP-117` deferred dispatcher
    /// (Phase 0 consensus slot dispatch or inline `timestamp <= block.timestamp`).
    pub in_deferred_context: bool,
    /// `true` throughout an entire Phase 0 deferred execution tree (including child `call-contract`
    /// and `delegate-call` frames) so any nested future `defer(...)` funds directly from the
    /// effective contract's `FIP-115` free custody balance rather than a non-existent wallet tx.
    pub deferred_phase_funding: bool,
    /// Single-use authorized continuation opcode for the active deferred dispatch frame (`None`
    /// for all external txs, `call-contract`, `static-call`, `clone-contract`, and post-entry `delegate-call`).
    pub deferred_authorized_opcode: Option<u32>,
    /// Flips to `true` once `enter-deferred-opcode` succeeds or once the single-use passthrough
    /// token is handed off via `delegate-call` (preventing double-entry or sub-delegate replay).
    pub deferred_opcode_entered: bool,
    /// Nesting depth of inline `defer(timestamp <= block.timestamp)` dispatches (`<= MAX_DEFERRED_INLINE_DEPTH`).
    pub deferred_inline_depth: u8,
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
                    let upfront_copy = host_copy_fuel(key.len());
                    consume_host_fuel(&mut store, upfront_copy)?;
                    if key.len() > MAX_STORAGE_KEY_BYTES {
                        return Err(wasmtime::Error::msg(format!(
                            "storage key length {} exceeds limit {}",
                            key.len(),
                            MAX_STORAGE_KEY_BYTES
                        )));
                    }
                    // Charge remaining base + key read fuel BEFORE performing the storage lookup (`[M-03]`).
                    let base_cost = sf.read_cost(key.len(), 0).saturating_sub(upfront_copy);
                    consume_host_fuel(&mut store, base_cost)?;

                    let val = {
                        let st = store
                            .data()
                            .get_extension::<ContractCallState>()
                            .ok_or_else(|| {
                                wasmtime::Error::new(HostTrapError::new(
                                    HostTrapCode::HostError,
                                    "missing ContractCallState",
                                ))
                            })?;
                        st.overlay.get(&key).map_err(|e| {
                            let msg = e.to_string();
                            if msg.contains("undeclared storage read") {
                                wasmtime::Error::new(HostTrapError::new(
                                    HostTrapCode::UndeclaredStorageAccess,
                                    "undeclared storage read outside transaction read_set/write_set",
                                ))
                            } else {
                                wasmtime::Error::new(StorageIoError(msg))
                            }
                        })?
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
                    let upfront_copy = host_copy_fuel(key.len().saturating_add(value.len()));
                    consume_host_fuel(&mut store, upfront_copy)?;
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
                    consume_host_fuel(
                        &mut store,
                        sf.write_cost(key.len(), value.len())
                            .saturating_sub(upfront_copy),
                    )?;
                    let st = store
                        .data_mut()
                        .get_extension_mut::<ContractCallState>()
                        .ok_or_else(|| {
                            wasmtime::Error::new(HostTrapError::new(
                                HostTrapCode::HostError,
                                "missing ContractCallState",
                            ))
                        })?;
                    if st.overlay.is_read_only() {
                        return Err(wasmtime::Error::new(HostTrapError::read_only_write()));
                    }
                    st.overlay.set(key, value).map_err(|_| {
                        wasmtime::Error::new(HostTrapError::new(
                            HostTrapCode::UndeclaredStorageAccess,
                            "undeclared storage write outside transaction write_set",
                        ))
                    })?;
                    Ok(())
                },
            )?;

            let sf = self.state_fuel.clone();
            inst.func_wrap(
                "delete",
                move |mut store, (key,): (Vec<u8>,)| -> wasmtime::Result<()> {
                    let upfront_copy = host_copy_fuel(key.len());
                    consume_host_fuel(&mut store, upfront_copy)?;
                    if key.len() > MAX_STORAGE_KEY_BYTES {
                        return Err(wasmtime::Error::msg(format!(
                            "storage key length {} exceeds limit {}",
                            key.len(),
                            MAX_STORAGE_KEY_BYTES
                        )));
                    }
                    consume_host_fuel(&mut store, sf.delete_base.saturating_sub(upfront_copy))?;
                    let st = store
                        .data_mut()
                        .get_extension_mut::<ContractCallState>()
                        .ok_or_else(|| {
                            wasmtime::Error::new(HostTrapError::new(
                                HostTrapCode::HostError,
                                "missing ContractCallState",
                            ))
                        })?;
                    if st.overlay.is_read_only() {
                        return Err(wasmtime::Error::new(HostTrapError::read_only_write()));
                    }
                    st.overlay.delete(key).map_err(|_| {
                        wasmtime::Error::new(HostTrapError::new(
                            HostTrapCode::UndeclaredStorageAccess,
                            "undeclared storage write outside transaction write_set",
                        ))
                    })?;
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
                    let upfront_copy = host_copy_fuel(data.len());
                    consume_host_fuel(&mut store, upfront_copy)?;
                    if data.len() > MAX_CRYPTO_INPUT_BYTES {
                        return Err(wasmtime::Error::msg(format!(
                            "sha3256 input size {} exceeds limit {}",
                            data.len(),
                            MAX_CRYPTO_INPUT_BYTES
                        )));
                    }
                    consume_host_fuel(
                        &mut store,
                        pf.sha3_256_cost(data.len()).saturating_sub(upfront_copy),
                    )?;
                    Ok((sha3_256(&data).to_vec(),))
                },
            )?;

            let pf = self.pq_fuel.clone();
            inst.func_wrap(
                "blake3",
                move |mut store, (data,): (Vec<u8>,)| -> wasmtime::Result<(Vec<u8>,)> {
                    let upfront_copy = host_copy_fuel(data.len());
                    consume_host_fuel(&mut store, upfront_copy)?;
                    if data.len() > MAX_CRYPTO_INPUT_BYTES {
                        return Err(wasmtime::Error::msg(format!(
                            "blake3 input size {} exceeds limit {}",
                            data.len(),
                            MAX_CRYPTO_INPUT_BYTES
                        )));
                    }
                    consume_host_fuel(
                        &mut store,
                        pf.blake3_cost(data.len()).saturating_sub(upfront_copy),
                    )?;
                    Ok((blake3_hash(&data).to_vec(),))
                },
            )?;

            let pf = self.pq_fuel.clone();
            inst.func_wrap(
                "mldsa65-verify",
                move |mut store,
                      (pk, msg, sig): (Vec<u8>, Vec<u8>, Vec<u8>)|
                      -> wasmtime::Result<(bool,)> {
                    let upfront_copy = host_copy_fuel(
                        pk.len().saturating_add(msg.len()).saturating_add(sig.len()),
                    );
                    consume_host_fuel(&mut store, upfront_copy)?;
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
                    consume_host_fuel(&mut store, fuel.saturating_sub(upfront_copy))?;
                    Ok((verify_signature(SigAlg::MlDsa65, &pk, &msg, &sig),))
                },
            )?;

            let pf = self.pq_fuel.clone();
            inst.func_wrap(
                "mldsa87-verify",
                move |mut store,
                      (pk, msg, sig): (Vec<u8>, Vec<u8>, Vec<u8>)|
                      -> wasmtime::Result<(bool,)> {
                    let upfront_copy = host_copy_fuel(
                        pk.len().saturating_add(msg.len()).saturating_add(sig.len()),
                    );
                    consume_host_fuel(&mut store, upfront_copy)?;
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
                    consume_host_fuel(&mut store, fuel.saturating_sub(upfront_copy))?;
                    Ok((verify_signature(SigAlg::MlDsa87, &pk, &msg, &sig),))
                },
            )?;

            let pf = self.pq_fuel.clone();
            inst.func_wrap(
                "slh-dsa-verify",
                move |mut store,
                      (pk, msg, sig): (Vec<u8>, Vec<u8>, Vec<u8>)|
                      -> wasmtime::Result<(bool,)> {
                    let upfront_copy = host_copy_fuel(
                        pk.len().saturating_add(msg.len()).saturating_add(sig.len()),
                    );
                    consume_host_fuel(&mut store, upfront_copy)?;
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
                    consume_host_fuel(&mut store, fuel.saturating_sub(upfront_copy))?;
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
                    let total_bytes = cm
                        .len()
                        .saturating_add(val_le.len())
                        .saturating_add(stealth.len())
                        .saturating_add(asset.len())
                        .saturating_add(blinding.len());
                    consume_host_fuel(&mut store, host_copy_fuel(total_bytes))?;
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

            // FIP-114 Level 1: KoalaBear width-16 Poseidon2 algebraic sponge hash.
            let pf = self.pq_fuel.clone();
            inst.func_wrap(
                "poseidon2-hash",
                move |mut store, (data,): (Vec<u8>,)| -> wasmtime::Result<(Vec<u8>,)> {
                    let upfront_copy = host_copy_fuel(data.len());
                    consume_host_fuel(&mut store, upfront_copy)?;
                    let v8 = store
                        .data()
                        .get_extension::<ContractCallState>()
                        .map(|s| s.v8_features)
                        .unwrap_or(false);
                    if !v8 {
                        return Err(wasmtime::Error::new(HostTrapError::new(
                            HostTrapCode::ProtocolVersionRequired,
                            "poseidon2-hash requires protocol version >= 8 (FIP-114 Level 1)",
                        )));
                    }
                    if data.len() > MAX_CRYPTO_INPUT_BYTES {
                        return Err(wasmtime::Error::msg(format!(
                            "poseidon2-hash input size {} exceeds limit {}",
                            data.len(),
                            MAX_CRYPTO_INPUT_BYTES
                        )));
                    }
                    consume_host_fuel(
                        &mut store,
                        pf.poseidon2_hash_cost(data.len()).saturating_sub(upfront_copy),
                    )?;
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
                    let total_bytes = left.len().saturating_add(right.len());
                    consume_host_fuel(&mut store, host_copy_fuel(total_bytes))?;
                    let v8 = store
                        .data()
                        .get_extension::<ContractCallState>()
                        .map(|s| s.v8_features)
                        .unwrap_or(false);
                    if !v8 {
                        return Err(wasmtime::Error::new(HostTrapError::new(
                            HostTrapCode::ProtocolVersionRequired,
                            "poseidon2-compress requires protocol version >= 8 (FIP-114 Level 1)",
                        )));
                    }
                    if left.len() > 32 || right.len() > 32 {
                        return Err(wasmtime::Error::msg(
                            "poseidon2-compress input exceeds 32-byte host size limit",
                        ));
                    }
                    consume_host_fuel(&mut store, pf.poseidon2_compress_cost())?;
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
                    let total_bytes = verifier_id
                        .len()
                        .saturating_add(proof.len())
                        .saturating_add(public_inputs.len());
                    let upfront_copy = host_copy_fuel(total_bytes);
                    consume_host_fuel(&mut store, upfront_copy)?;
                    let (v8, v9_l2, v15, effective_proto, chain_id, contract_addr) = {
                        let st = store
                            .data()
                            .get_extension::<ContractCallState>()
                            .ok_or_else(|| {
                                wasmtime::Error::new(HostTrapError::new(
                                    HostTrapCode::HostError,
                                    "missing ContractCallState",
                                ))
                            })?;
                        let eff_proto = if st.protocol_version != 0 {
                            st.protocol_version
                        } else if st.v17_features {
                            17
                        } else {
                            16
                        };
                        (
                            st.v8_features,
                            st.v9_fip114_l2,
                            st.v15_features,
                            eff_proto,
                            st.chain_id,
                            st.ctx.contract_address,
                        )
                    };
                    if !v8 {
                        return Err(wasmtime::Error::new(HostTrapError::new(
                            HostTrapCode::ProtocolVersionRequired,
                            "verify-stark requires protocol version >= 8 (FIP-114 Level 1)",
                        )));
                    }
                    // Enforce hard input caps BEFORE any non-trapping early return (`[VM-02]`).
                    if verifier_id.len() > 32
                        || proof.len() > MAX_STARK_PROOF_BYTES
                        || public_inputs.len() > MAX_CRYPTO_INPUT_BYTES
                    {
                        return Err(wasmtime::Error::new(HostTrapError::new(
                            HostTrapCode::SizeLimit,
                            "verify-stark input exceeds host size limits",
                        )));
                    }
                    if verifier_id.len() != 32 {
                        consume_host_fuel(&mut store, 50)?;
                        return Ok((false,));
                    }
                    let vid: [u8; 32] = verifier_id.try_into().expect("checked 32 bytes");
                    // Recognize both legacy `FTL2ST01` (V9..V14) and domain-bound `FTL2ST02` (`ZK-010`)
                    // while guarding against 2^-64 magic collision with `koala_leaf_verifier_id_for_protocol`.
                    let is_l2_stmt = v9_l2
                        && vid != koala_leaf_verifier_id_for_protocol(effective_proto)
                        && (public_inputs.starts_with(L2_STMT_MAGIC)
                            || public_inputs.starts_with(L2_STMT_MAGIC_V2));
                    let fuel = if is_l2_stmt {
                        let weight = peek_l2_proof_weight(&public_inputs).unwrap_or(1);
                        pf.verify_l2_stark_cost(
                            weight,
                            proof.len().saturating_add(public_inputs.len()),
                        )
                    } else {
                        pf.verify_stark_cost(proof.len().saturating_add(public_inputs.len()))
                    };
                    consume_host_fuel(&mut store, fuel.saturating_sub(upfront_copy))?;
                    Ok((verify_host_stark_with_l2_and_context_for_protocol(
                        &vid,
                        &proof,
                        &public_inputs,
                        v9_l2,
                        chain_id,
                        contract_addr.as_bytes(),
                        v15,
                        effective_proto,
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
                "caller-tag40",
                |mut store, (): ()| -> wasmtime::Result<(Vec<u8>,)> {
                    consume_host_fuel(&mut store, 100)?;
                    let st = store
                        .data()
                        .get_extension::<ContractCallState>()
                        .ok_or_else(|| wasmtime::Error::msg("missing ContractCallState"))?;
                    let tag40 = fort_crypto::derive_tag40(
                        st.ctx.caller_tag,
                        st.chain_id,
                        st.ctx.contract_address,
                    );
                    Ok((tag40.to_vec(),))
                },
            )?;

            inst.func_wrap(
                "verify-tag40",
                |mut store,
                 (tag, target_contract): (Vec<u8>, Vec<u8>)|
                 -> wasmtime::Result<(bool,)> {
                    let upfront = host_copy_fuel(tag.len().saturating_add(target_contract.len()));
                    consume_host_fuel(&mut store, upfront.saturating_add(100))?;
                    let Ok(tag40): Result<[u8; 40], _> = tag.try_into() else {
                        return Ok((false,));
                    };
                    let st = store
                        .data()
                        .get_extension::<ContractCallState>()
                        .ok_or_else(|| wasmtime::Error::msg("missing ContractCallState"))?;
                    let target = if target_contract.is_empty() {
                        st.ctx.contract_address
                    } else if let Ok(arr) = <[u8; 32]>::try_from(target_contract) {
                        Address(arr)
                    } else {
                        return Ok((false,));
                    };
                    Ok((fort_crypto::verify_tag40(&tag40, st.chain_id, target),))
                },
            )?;

            inst.func_wrap(
                "derive-tag40",
                |mut store,
                 (raw_tag, target_contract): (Vec<u8>, Vec<u8>)|
                 -> wasmtime::Result<(Vec<u8>,)> {
                    let upfront =
                        host_copy_fuel(raw_tag.len().saturating_add(target_contract.len()));
                    consume_host_fuel(&mut store, upfront.saturating_add(100))?;
                    let raw32: [u8; 32] = raw_tag.try_into().map_err(|_| {
                        wasmtime::Error::msg("derive-tag40: raw-tag must be exactly 32 bytes")
                    })?;
                    let st = store
                        .data()
                        .get_extension::<ContractCallState>()
                        .ok_or_else(|| wasmtime::Error::msg("missing ContractCallState"))?;
                    let target = if target_contract.is_empty() {
                        st.ctx.contract_address
                    } else if let Ok(arr) = <[u8; 32]>::try_from(target_contract) {
                        Address(arr)
                    } else {
                        return Err(wasmtime::Error::msg(
                            "derive-tag40: target-contract must be empty or 32 bytes",
                        ));
                    };
                    Ok((fort_crypto::derive_tag40(raw32, st.chain_id, target).to_vec(),))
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

            inst.func_wrap(
                "chain-id",
                |mut store, (): ()| -> wasmtime::Result<(u64,)> {
                    consume_host_fuel(&mut store, 50)?;
                    let st = store
                        .data()
                        .get_extension::<ContractCallState>()
                        .ok_or_else(|| {
                            wasmtime::Error::new(HostTrapError::new(
                                HostTrapCode::HostError,
                                "missing ContractCallState",
                            ))
                        })?;
                    Ok((st.chain_id,))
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
                    let total_bytes = recipient_ek
                        .len()
                        .saturating_add(spend_pk_bytes.len())
                        .saturating_add(value_le.len())
                        .saturating_add(memo.len());
                    consume_host_fuel(&mut store, host_copy_fuel(total_bytes))?;
                    if recipient_ek.len() > MAX_PUBKEY_BYTES
                        || spend_pk_bytes.len() > 32
                        || value_le.len() > 16
                        || memo.len() > MAX_MEMO_BYTES
                    {
                        return Err(wasmtime::Error::msg(
                            "emit-shielded-output input exceeds host size limits",
                        ));
                    }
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
                    let (tx_hash, contract_addr, seq, can_emit, remaining_budget, is_ro, protocol_version) = {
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
                            st.protocol_version,
                        )
                    };
                    if is_ro {
                        return Ok((Err(
                            "static-call: emit-shielded-output forbidden in read-only context".to_string(),
                        ),));
                    }
                    // Verify payout budget BEFORE running expensive ML-KEM encapsulation (`[VM-L01]`),
                    // and only advance `emit_seq` on successful emission!
                    if !can_emit {
                        return Ok((Err(format!(
                            "insufficient contract balance for shielded payout: requested {value}, remaining {remaining_budget}"
                        )),));
                    }
                    // PRIVACY-001 boundary & `PQ-003`: `emit-shielded-output` is the deterministic
                    // consensus-push fallback (used strictly by immutable FIP-101 vesting contracts
                    // and legacy 1-arg push callers); gate KEM selection on
                    // `KemAlg::active_for_protocol(protocol_version)` so historical `< V16` replay
                    // uses `ML-KEM-768` (`v1` domains) while `>= V16` strictly enforces `ML-KEM-1024`
                    // (`v2` domains).
                    let active_kem = KemAlg::active_for_protocol(protocol_version);
                    let (viewing_ek, kem_seed, blinding) = match active_kem {
                        KemAlg::MlKem1024 => {
                            let ek = if recipient_ek.len() == 1 + ML_KEM_1024_EK_LEN {
                                if recipient_ek[0] != KEM_ALG_ML_KEM_1024 {
                                    return Ok((Err(format!(
                                        "FIP-118: emit-shielded-output kem_alg 0x{:02x} != active ML-KEM-1024 (0x02)",
                                        recipient_ek[0]
                                    )),));
                                }
                                recipient_ek[1..].to_vec()
                            } else if recipient_ek.len() == ML_KEM_1024_EK_LEN {
                                recipient_ek
                            } else {
                                return Ok((Err(format!(
                                    "FIP-118: invalid recipient viewing_ek length {} (expected 1569 tagged 0x02||ek or 1568 ML-KEM-1024 ek)",
                                    recipient_ek.len()
                                )),));
                            };
                            let mut kem_buf = Vec::with_capacity(89);
                            kem_buf.extend_from_slice(b"fort:emit:kem:v2:");
                            kem_buf.push(KEM_ALG_ML_KEM_1024);
                            kem_buf.extend_from_slice(&tx_hash);
                            kem_buf.extend_from_slice(contract_addr.as_bytes());
                            kem_buf.extend_from_slice(&seq.to_le_bytes());

                            let mut blind_buf = Vec::with_capacity(91);
                            blind_buf.extend_from_slice(b"fort:emit:blind:v2:");
                            blind_buf.push(KEM_ALG_ML_KEM_1024);
                            blind_buf.extend_from_slice(&tx_hash);
                            blind_buf.extend_from_slice(contract_addr.as_bytes());
                            blind_buf.extend_from_slice(&seq.to_le_bytes());
                            (ek, sha3_256(&kem_buf), sha3_256(&blind_buf))
                        }
                        KemAlg::MlKem768 => {
                            let ek = if recipient_ek.len() == 1 + ML_KEM_768_EK_LEN {
                                if recipient_ek[0] != KEM_ALG_ML_KEM_768 {
                                    return Ok((Err(format!(
                                        "FIP-118: emit-shielded-output kem_alg 0x{:02x} != active ML-KEM-768 (0x01) for protocol v{protocol_version}",
                                        recipient_ek[0]
                                    )),));
                                }
                                recipient_ek[1..].to_vec()
                            } else if recipient_ek.len() == ML_KEM_768_EK_LEN {
                                recipient_ek
                            } else {
                                return Ok((Err(format!(
                                    "FIP-118: invalid recipient viewing_ek length {} (expected 1185 tagged 0x01||ek or 1184 ML-KEM-768 ek for protocol v{protocol_version})",
                                    recipient_ek.len()
                                )),));
                            };
                            let mut kem_buf = Vec::with_capacity(88);
                            kem_buf.extend_from_slice(b"fort:emit:kem:v1:");
                            kem_buf.extend_from_slice(&tx_hash);
                            kem_buf.extend_from_slice(contract_addr.as_bytes());
                            kem_buf.extend_from_slice(&seq.to_le_bytes());

                            let mut blind_buf = Vec::with_capacity(90);
                            blind_buf.extend_from_slice(b"fort:emit:blind:v1:");
                            blind_buf.extend_from_slice(&tx_hash);
                            blind_buf.extend_from_slice(contract_addr.as_bytes());
                            blind_buf.extend_from_slice(&seq.to_le_bytes());
                            (ek, sha3_256(&kem_buf), sha3_256(&blind_buf))
                        }
                    };

                    let recipient = ShieldedPaymentAddress {
                        kem_alg: active_kem,
                        display_id: Address::ZERO,
                        spend_pk,
                        viewing_ek,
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
                    if let Err(e) = validate_stealth_pk_hash_distinct_from_spend_pk(
                        &note.stealth_pk_hash,
                        &spend_pk,
                    ) {
                        return Ok((Err(e.to_string()),));
                    }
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
                        Err(e) => {
                            if let Some(io) = fort_state::find_fatal_storage_io_error(&e) {
                                return Err(wasmtime::Error::new(StorageIoError(io.0.clone())));
                            }
                            Ok((Err(e.to_string()),))
                        }
                    }
                },
            )?;

            // FIP-1967: Deterministic, bounded-depth (`<= 8`), fuel-metered `delegate-call`
            // & gas-capped `delegate-call-gas` (`FORLICA-014`).
            let pf = self.pq_fuel.clone();
            inst.func_wrap_async(
                "delegate-call",
                move |store, (impl_addr_bytes, payload): (Vec<u8>, Vec<u8>)| {
                    let pf = pf.clone();
                    Box::new(exec_delegate_call_host(store, pf, impl_addr_bytes, payload, None))
                },
            )?;

            let pf = self.pq_fuel.clone();
            inst.func_wrap_async(
                "delegate-call-gas",
                move |store, (impl_addr_bytes, payload, gas_cap): (Vec<u8>, Vec<u8>, u64)| {
                    let pf = pf.clone();
                    Box::new(exec_delegate_call_host(
                        store,
                        pf,
                        impl_addr_bytes,
                        payload,
                        Some(gas_cap),
                    ))
                },
            )?;

            // Protocol V12: Contract-to-contract code-copying (`clone-contract`) with copier-only `init`.
            let pf = self.pq_fuel.clone();
            inst.func_wrap_async(
                "clone-contract",
                move |mut store, (source_bytes, salt_bytes, init_payload): (Vec<u8>, Vec<u8>, Vec<u8>)| {
                    let pf = pf.clone();
                    Box::new(async move {
                        let total_bytes = source_bytes
                            .len()
                            .saturating_add(salt_bytes.len())
                            .saturating_add(init_payload.len());
                        consume_host_fuel(&mut store, host_copy_fuel(total_bytes))?;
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
                        // `[VM-AUD-07]` State-creation fuel floor (32,000) matching permanent account + init-slot creation.
                        const CLONE_CONTRACT_BASE_FUEL: u64 = 32_000;
                        const MAX_CLONES_PER_TX: usize = 64;
                        consume_host_fuel(
                            &mut store,
                            CLONE_CONTRACT_BASE_FUEL.max(pf.delegate_call_base),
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
                            let src_acct = st
                                .overlay
                                .get_account_with_overlay(&source_addr)
                                .map_err(|e| {
                                    wasmtime::Error::new(StorageIoError(format!(
                                        "source lookup failed: {e}"
                                    )))
                                })?;
                            let Some(code_hash) = src_acct.code_hash else {
                                return Ok((Err("clone source has no deployed code".to_string()),));
                            };
                            let Some(code_bytes) = st
                                .overlay
                                .snapshot()
                                .get_code(&code_hash)
                                .map_err(|e| {
                                    wasmtime::Error::new(StorageIoError(format!(
                                        "clone source code lookup failed: {e}"
                                    )))
                                })?
                            else {
                                return Ok((Err("clone source code bytes missing".to_string()),));
                            };
                            let new_addr = Address::derive_contract(
                                ctx.contract_address.as_bytes(),
                                &salt,
                                &code_hash,
                            );
                            let existing = st
                                .overlay
                                .get_account_with_overlay(&new_addr)
                                .map_err(|e| {
                                    wasmtime::Error::new(StorageIoError(format!(
                                        "target lookup failed: {e}"
                                    )))
                                })?;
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
                        let child_gas = eip150_child_fuel(remaining_fuel, None);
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
                                child_gas,
                                snap,
                                depth + 1,
                            )
                            .await
                            .map_err(map_nested_vm_err)?;

                        if child_oof {
                            consume_host_fuel(
                                &mut store,
                                child_fuel_used.saturating_add(host_copy_fuel("out of fuel".len())),
                            )?;
                            return Ok((Err("out of fuel".to_string()),));
                        }
                        let ret_bytes_len = match &res {
                            Ok(out) => out.len(),
                            Err(reason) => reason.len(),
                        };
                        consume_host_fuel(
                            &mut store,
                            child_fuel_used.saturating_add(host_copy_fuel(ret_bytes_len)),
                        )?;

                        let res = match res {
                            Ok(out) if out.len() > crate::MAX_RETURN_DATA_BYTES => Err(format!(
                                "cloned init return data {} exceeds limit {}",
                                out.len(),
                                crate::MAX_RETURN_DATA_BYTES
                            )),
                            other => other,
                        };
                        match (res, maybe_batch) {
                            (Ok(_), Some(child_batch)) => {
                                if !child_events.is_empty() {
                                    if let Some(j) =
                                        store.data_mut().get_extension_mut::<slots::Journal>()
                                    {
                                        if let Err(e) =
                                            j.merge_child_events_from(new_addr, child_events)
                                        {
                                            return Ok((Err(e),));
                                        }
                                    }
                                }
                                let st = store
                                    .data_mut()
                                    .get_extension_mut::<ContractCallState>()
                                    .ok_or_else(|| {
                                        wasmtime::Error::new(HostTrapError::new(
                                            HostTrapCode::HostError,
                                            "missing ContractCallState",
                                        ))
                                    })?;
                                st.overlay.insert_cloned_account(new_addr, new_acct);
                                st.overlay.merge_child_clone_batch(child_batch);
                                // Init succeeded atomically as copying contract -> unlocked!
                                st.overlay.insert_extra_storage(sys_addr, sys_key, None);
                                Ok((Ok(new_addr.0.to_vec()),))
                            }
                            (Err(msg), _) => Ok((Err(clamp_revert_reason(msg)),)),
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
                        let total_bytes = cloned_bytes.len().saturating_add(init_payload.len());
                        consume_host_fuel(&mut store, host_copy_fuel(total_bytes))?;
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
                        consume_host_fuel(&mut store, pf.delegate_call_base)?;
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
                            let pending = st
                                .overlay
                                .get_extra_storage(&sys_addr, &sys_key)
                                .map_err(|e| {
                                    wasmtime::Error::new(StorageIoError(format!(
                                        "pending init lookup failed: {e}"
                                    )))
                                })?;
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
                            let acct = st
                                .overlay
                                .get_account_with_overlay(&cloned_addr)
                                .map_err(|e| {
                                    wasmtime::Error::new(StorageIoError(format!(
                                        "cloned account lookup failed: {e}"
                                    )))
                                })?;
                            let Some(code_hash) = acct.code_hash else {
                                return Ok((Err("cloned contract has no deployed code".to_string()),));
                            };
                            let Some(code_bytes) = st
                                .overlay
                                .snapshot()
                                .get_code(&code_hash)
                                .map_err(|e| {
                                    wasmtime::Error::new(StorageIoError(format!(
                                        "cloned contract code lookup failed: {e}"
                                    )))
                                })?
                            else {
                                return Ok((Err("cloned contract code bytes missing".to_string()),));
                            };
                            (code_hash, code_bytes, st.overlay.snapshot_with_clones())
                        };

                        let remaining_fuel = store.get_fuel().unwrap_or(0);
                        let child_gas = eip150_child_fuel(remaining_fuel, None);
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
                                child_gas,
                                snap,
                                depth + 1,
                            )
                            .await
                            .map_err(map_nested_vm_err)?;

                        if child_oof {
                            consume_host_fuel(
                                &mut store,
                                child_fuel_used.saturating_add(host_copy_fuel("out of fuel".len())),
                            )?;
                            return Ok((Err("out of fuel".to_string()),));
                        }
                        let ret_bytes_len = match &res {
                            Ok(out) => out.len(),
                            Err(reason) => reason.len(),
                        };
                        consume_host_fuel(
                            &mut store,
                            child_fuel_used.saturating_add(host_copy_fuel(ret_bytes_len)),
                        )?;

                        let res = match res {
                            Ok(out) if out.len() > crate::MAX_RETURN_DATA_BYTES => Err(format!(
                                "cloned init return data {} exceeds limit {}",
                                out.len(),
                                crate::MAX_RETURN_DATA_BYTES
                            )),
                            other => other,
                        };
                        match (res, maybe_batch) {
                            (Ok(out), Some(child_batch)) => {
                                if !child_events.is_empty() {
                                    if let Some(j) =
                                        store.data_mut().get_extension_mut::<slots::Journal>()
                                    {
                                        if let Err(e) =
                                            j.merge_child_events_from(cloned_addr, child_events)
                                        {
                                            return Ok((Err(e),));
                                        }
                                    }
                                }
                                let st = store
                                    .data_mut()
                                    .get_extension_mut::<ContractCallState>()
                                    .ok_or_else(|| {
                                        wasmtime::Error::new(HostTrapError::new(
                                            HostTrapCode::HostError,
                                            "missing ContractCallState",
                                        ))
                                    })?;
                                st.overlay.merge_child_clone_batch(child_batch);
                                st.overlay.insert_extra_storage(sys_addr, sys_key, None);
                                Ok((Ok(out),))
                            }
                            (Err(msg), _) => Ok((Err(clamp_revert_reason(msg)),)),
                            (Ok(_), None) => Ok((Err("init-cloned produced no state batch".to_string()),)),
                        }
                    })
                },
            )?;

            if self.v13_l3_composability {
                // Protocol V13 (FIP-114 Level 3): Mutable cross-contract call with optional Mode A
                // value forwarding, L1 `FORT103F`/`FORT103R` sponsor precompile bridge (`DAO-001`),
                // EIP-150 63/64 reserve & optional `gas_cap` (`FORLICA-014`).
                let pf = self.pq_fuel.clone();
                inst.func_wrap_async(
                    "call-contract",
                    move |store,
                          (target_bytes, payload, value_le): (Vec<u8>, Vec<u8>, Vec<u8>)| {
                        let pf = pf.clone();
                        Box::new(exec_call_contract_host(
                            store,
                            pf,
                            target_bytes,
                            payload,
                            value_le,
                            None,
                        ))
                    },
                )?;

                let pf = self.pq_fuel.clone();
                inst.func_wrap_async(
                    "call-contract-gas",
                    move |store,
                          (target_bytes, payload, value_le, gas_cap): (
                        Vec<u8>,
                        Vec<u8>,
                        Vec<u8>,
                        u64,
                    )| {
                        let pf = pf.clone();
                        Box::new(exec_call_contract_host(
                            store,
                            pf,
                            target_bytes,
                            payload,
                            value_le,
                            Some(gas_cap),
                        ))
                    },
                )?;

                // Protocol V13 (FIP-114 Level 3): Read-only cross-contract call (`static-call` / `static-call-gas`).
                let pf = self.pq_fuel.clone();
                inst.func_wrap_async(
                    "static-call",
                    move |store, (target_bytes, payload): (Vec<u8>, Vec<u8>)| {
                        let pf = pf.clone();
                        Box::new(exec_static_call_host(store, pf, target_bytes, payload, None))
                    },
                )?;

                let pf = self.pq_fuel.clone();
                inst.func_wrap_async(
                    "static-call-gas",
                    move |store, (target_bytes, payload, gas_cap): (Vec<u8>, Vec<u8>, u64)| {
                        let pf = pf.clone();
                        Box::new(exec_static_call_host(
                            store,
                            pf,
                            target_bytes,
                            payload,
                            Some(gas_cap),
                        ))
                    },
                )?;
            }
        }

        Ok(())
    }
}

async fn exec_delegate_call_host(
    mut store: wasmtime::StoreContextMut<'_, WorkerState>,
    pf: PqFuelSchedule,
    impl_addr_bytes: Vec<u8>,
    payload: Vec<u8>,
    gas_cap: Option<u64>,
) -> wasmtime::Result<(Result<Vec<u8>, String>,)> {
    let total_bytes = impl_addr_bytes.len().saturating_add(payload.len());
    consume_host_fuel(&mut store, host_copy_fuel(total_bytes))?;
    let (v8, depth, ctx, vm_handle, caller_storage_mode) = {
        let st = store
            .data()
            .get_extension::<ContractCallState>()
            .ok_or_else(|| {
                wasmtime::Error::new(HostTrapError::new(
                    HostTrapCode::HostError,
                    "missing ContractCallState",
                ))
            })?;
        (
            st.v8_features,
            st.delegate_depth,
            st.ctx.clone(),
            st.vm_handle.clone(),
            st.storage_mode,
        )
    };
    if !v8 {
        return Err(wasmtime::Error::new(HostTrapError::new(
            HostTrapCode::ProtocolVersionRequired,
            "delegate-call requires protocol version >= 8 (FIP-1967)",
        )));
    }
    if impl_addr_bytes.len() > 32 || payload.len() > MAX_DELEGATE_PAYLOAD_BYTES {
        return Err(wasmtime::Error::new(HostTrapError::new(
            HostTrapCode::SizeLimit,
            "delegate-call input exceeds host size limits",
        )));
    }
    consume_host_fuel(&mut store, pf.delegate_call_base)?;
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

    let (is_v12, is_init_frame) = {
        let st = store
            .data()
            .get_extension::<ContractCallState>()
            .ok_or_else(|| {
                wasmtime::Error::new(HostTrapError::new(
                    HostTrapCode::HostError,
                    "missing ContractCallState",
                ))
            })?;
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

    let (impl_code_hash, impl_component) = {
        let st = store
            .data()
            .get_extension::<ContractCallState>()
            .ok_or_else(|| {
                wasmtime::Error::new(HostTrapError::new(
                    HostTrapCode::HostError,
                    "missing ContractCallState",
                ))
            })?;
        if impl_addr != ctx.contract_address
            && !st.overlay.access_scope().allows_delegate(&impl_addr)
        {
            return Ok((Err(
                "delegate-call target impl_addr not declared in restricted AccessScope".to_string(),
            ),));
        }
        let acct = st
            .overlay
            .get_account_with_overlay(&impl_addr)
            .map_err(|e| wasmtime::Error::new(StorageIoError(e.to_string())))?;
        let Some(code_hash) = acct.code_hash else {
            return Ok((Err("delegate-call target has no deployed code".to_string()),));
        };
        let Some(code) = st
            .overlay
            .snapshot()
            .get_code(&code_hash)
            .map_err(|e| wasmtime::Error::new(StorageIoError(e.to_string())))?
        else {
            return Ok((Err("delegate-call target code bytes missing".to_string()),));
        };
        (code_hash, code)
    };

    let (
        overlay_cp,
        child_overlay,
        child_in_deferred,
        child_deferred_phase_funding,
        child_deferred_authorized_opcode,
        child_deferred_inline_depth,
    ) = {
        let st = store
            .data_mut()
            .get_extension_mut::<ContractCallState>()
            .ok_or_else(|| {
                wasmtime::Error::new(HostTrapError::new(
                    HostTrapCode::HostError,
                    "missing ContractCallState",
                ))
            })?;
        // FIP-117 Single-Entry Proxy Passthrough Token:
        // Propagate `deferred_authorized_opcode` into a `delegate-call` ONLY before the
        // continuation opcode has been entered AND ONLY when `payload[0..4]` matches the
        // authorized opcode (enabling `FIP-1967` proxy forwarding while unconditionally blocking
        // post-entry or arbitrary continuation opcode invocation).
        let payload_sel = if payload.len() >= 4 {
            Some(u32::from_be_bytes([
                payload[0], payload[1], payload[2], payload[3],
            ]))
        } else {
            None
        };
        let passthrough_opcode = if st.in_deferred_context
            && !st.deferred_opcode_entered
            && st.deferred_authorized_opcode.is_some()
            && st.deferred_authorized_opcode == payload_sel
        {
            // Consume single-entry token on parent frame immediately so proxy cannot replay it twice.
            st.deferred_opcode_entered = true;
            st.deferred_authorized_opcode
        } else {
            None
        };
        // FIP-117-06: Confine `in-deferred-context() == true` strictly to the authorized
        // deferred frame and its single-entry FIP-1967 proxy passthrough chain (matching foundry-fortitude).
        let child_in_deferred = passthrough_opcode.is_some();
        let child_phase_funding = st.deferred_phase_funding;
        let child_inline_depth = st.deferred_inline_depth;
        let cp = st.overlay.checkpoint();
        let dummy = TxOverlay::new(ctx.contract_address, st.overlay.snapshot().clone());
        let owned = std::mem::replace(&mut st.overlay, dummy);
        (
            cp,
            owned,
            child_in_deferred,
            child_phase_funding,
            passthrough_opcode,
            child_inline_depth,
        )
    };
    let journal_cp = store.data().get_extension::<slots::Journal>().cloned();
    let child_journal = journal_cp.clone();

    let remaining_fuel = store.get_fuel().unwrap_or(0);
    let child_gas = eip150_child_fuel(remaining_fuel, gas_cap);
    let (res, mut returned_overlay, returned_journal, child_fuel_used, child_oof, returned_storage_mode) =
        vm.execute_delegate_frame(
            impl_code_hash,
            &impl_component,
            ctx,
            payload,
            child_gas,
            child_overlay,
            child_journal,
            depth + 1,
            caller_storage_mode,
            is_init_frame,
            child_in_deferred,
            child_deferred_phase_funding,
            child_deferred_authorized_opcode,
            child_deferred_inline_depth,
        )
        .await
        .map_err(map_nested_vm_err)?;

    let succeeded = !child_oof && matches!(res, Ok(ref out) if out.len() <= MAX_RETURN_DATA_BYTES);
    if !succeeded {
        returned_overlay.rollback(overlay_cp);
    }
    {
        let st = store
            .data_mut()
            .get_extension_mut::<ContractCallState>()
            .ok_or_else(|| {
                wasmtime::Error::new(HostTrapError::new(
                    HostTrapCode::HostError,
                    "missing ContractCallState",
                ))
            })?;
        st.overlay = returned_overlay;
        if succeeded
            && st.storage_mode == crate::StorageMode::None
            && returned_storage_mode != crate::StorageMode::None
        {
            st.storage_mode = returned_storage_mode;
        }
    }
    if succeeded {
        if let Some(j) = returned_journal {
            if let Some(slot_j) = store.data_mut().get_extension_mut::<slots::Journal>() {
                *slot_j = j;
            }
        }
    } else if let Some(orig_j) = journal_cp {
        if let Some(slot_j) = store.data_mut().get_extension_mut::<slots::Journal>() {
            *slot_j = orig_j;
        }
    }

    // `[FORLICA-014]` EIP-150: child OOF rolls back child mutations and returns `Err("out of fuel")`
    // while leaving the parent's `1/64` fuel reserve intact!
    if child_oof {
        consume_host_fuel(
            &mut store,
            child_fuel_used.saturating_add(host_copy_fuel("out of fuel".len())),
        )?;
        return Ok((Err("out of fuel".to_string()),));
    }
    // `[FORLICA-017]` Measure full unclamped reason length for host_copy_fuel BEFORE truncating!
    let ret_bytes_len = match &res {
        Ok(out) => out.len(),
        Err(reason) => reason.len(),
    };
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
        Err(msg) => Ok((Err(clamp_revert_reason(msg)),)),
    }
}

async fn exec_call_contract_host(
    mut store: wasmtime::StoreContextMut<'_, WorkerState>,
    pf: PqFuelSchedule,
    target_bytes: Vec<u8>,
    payload: Vec<u8>,
    value_le: Vec<u8>,
    gas_cap: Option<u64>,
) -> wasmtime::Result<(Result<Vec<u8>, String>,)> {
    let upfront_copy = host_copy_fuel(
        target_bytes
            .len()
            .saturating_add(payload.len())
            .saturating_add(value_le.len()),
    );
    consume_host_fuel(&mut store, upfront_copy)?;

    let (v13_active, depth, ctx, vm_opt, is_ro, in_cloned_init, chain_id, genesis_hash) = {
        let st = store
            .data()
            .get_extension::<ContractCallState>()
            .ok_or_else(|| {
                wasmtime::Error::new(HostTrapError::new(
                    HostTrapCode::HostError,
                    "missing ContractCallState",
                ))
            })?;
        (
            st.v13_l3_composability,
            st.delegate_depth,
            st.ctx.clone(),
            st.vm_handle.clone(),
            st.overlay.is_read_only(),
            st.overlay.is_in_cloned_init(),
            st.chain_id,
            st.genesis_hash,
        )
    };
    if !v13_active {
        return Err(wasmtime::Error::new(HostTrapError::new(
            HostTrapCode::ProtocolVersionRequired,
            "call-contract requires Protocol V13 (FIP-114 Level 3)",
        )));
    }
    consume_host_fuel(&mut store, pf.delegate_call_base)?;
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
    // `[CRIT-03]` Unconditionally forbid FIP-101 vesting contracts as call-contract targets.
    if fort_state::is_fip101_vesting_contract(&target_addr) {
        return Ok((Err(
            "FIP-101 vesting contracts are forbidden as call-contract targets".to_string(),
        ),));
    }

    // `[DAO-001]` `[MONETARY-008]` Native L1 `FIP-103` Sponsor Registry Precompile Intercept:
    // `L1_SPONSOR_REG = sha3_256(b"fort:fip103:sponsor-registry:v1:")` bridges Mode A contract
    // custody atomically into / out of L1 `FeeSponsorBudget`s (`FORT103F` / `FORT103R`).
    if fort_state::is_fip103_sponsor_registry(&target_addr) {
        {
            let st = store
                .data()
                .get_extension::<ContractCallState>()
                .ok_or_else(|| {
                    wasmtime::Error::new(HostTrapError::new(
                        HostTrapCode::HostError,
                        "missing ContractCallState",
                    ))
                })?;
            if !st.overlay.access_scope().allows_call(&target_addr) {
                return Ok((Err(
                    "call-contract target not declared in restricted AccessScope".to_string(),
                ),));
            }
        }
        if payload.starts_with(fort_state::FIP103_SPONSOR_FUND_MAGIC) {
            let parsed = match fort_state::parse_fip103_sponsor_fund_payload_v2(&payload) {
                Ok(p) => p,
                Err(e) => return Ok((Err(e),)),
            };
            let (existing_budget, existing_meta) = {
                let st = store
                    .data()
                    .get_extension::<ContractCallState>()
                    .ok_or_else(|| {
                        wasmtime::Error::new(HostTrapError::new(
                            HostTrapCode::HostError,
                            "missing ContractCallState",
                        ))
                    })?;
                let bud = st
                    .overlay
                    .get_sponsor_budget(&parsed.sponsor_id)
                    .map_err(|e| {
                        wasmtime::Error::new(StorageIoError(format!(
                            "sponsor budget lookup failed: {e}"
                        )))
                    })?;
                let meta = st
                    .overlay
                    .get_sponsor_budget_meta(&parsed.sponsor_id)
                    .map_err(|e| {
                        wasmtime::Error::new(StorageIoError(format!(
                            "sponsor budget meta lookup failed: {e}"
                        )))
                    })?;
                (bud, meta)
            };
            let pop_verified = if let Some((ref sponsor_pk, ref pop_sig)) = parsed.pop {
                consume_host_fuel(&mut store, pf.ml_dsa_65_verify)?;
                if let Err(e) = verify_fip103_sponsor_pop(
                    chain_id,
                    &genesis_hash,
                    &parsed.sponsor_id,
                    sponsor_pk,
                    ctx.contract_address.as_bytes(),
                    parsed.max_fee_per_tx,
                    parsed.max_spend_per_epoch,
                    parsed.target_contract,
                    pop_sig,
                ) {
                    return Ok((Err(e.to_string()),));
                }
                true
            } else {
                // `MONETARY-008` & `DAO-001`: First creation (or re-opening of a closed/reclaimed
                // `remaining_budget == 0` pool) without an ML-DSA-65 Proof-of-Possession is
                // restricted strictly to the canonical FIP-116 FortitudeGrantsDAO contract for
                // target-scoped, expiring sponsorship grants.
                let is_closed_reopen = existing_budget
                    .as_ref()
                    .zip(existing_meta.as_ref())
                    .is_some_and(|(b, m)| b.remaining_budget == 0 && m.funder_contract.is_none());
                if existing_budget.is_none() || is_closed_reopen {
                    let is_canonical_dao =
                        fort_state::is_fip116_grants_dao_address(chain_id, &ctx.contract_address);
                    if !is_canonical_dao
                        || parsed.target_contract.is_none()
                        || parsed.expires_at_ms <= ctx.block_timestamp
                    {
                        return Ok((Err(
                            "FORT103F: creating or re-opening a sponsor_id requires ML-DSA-65 PoP (only canonical FIP-116 Grants DAO may initialize target-scoped expiring pools without PoP)"
                                .to_string(),
                        ),));
                    }
                }
                false
            };
            consume_host_fuel(&mut store, fort_state::FUEL_CUSTODY_MUTATE)?;
            let st = store
                .data_mut()
                .get_extension_mut::<ContractCallState>()
                .ok_or_else(|| {
                    wasmtime::Error::new(HostTrapError::new(
                        HostTrapCode::HostError,
                        "missing ContractCallState",
                    ))
                })?;
            return match st.overlay.fund_sponsor_budget_from_custody_with_pop(
                parsed.sponsor_id,
                forwarded_value,
                parsed.max_fee_per_tx,
                parsed.max_spend_per_epoch,
                parsed.target_contract,
                parsed.expires_at_ms,
                ctx.block_timestamp,
                pop_verified,
            ) {
                Ok(_) => Ok((Ok(Vec::new()),)),
                Err(e) => {
                    if let Some(io) = fort_state::find_fatal_storage_io_error(&e) {
                        return Err(wasmtime::Error::new(StorageIoError(io.0.clone())));
                    }
                    Ok((Err(e.to_string()),))
                }
            };
        }
        if payload.starts_with(fort_state::FIP103_SPONSOR_RECLAIM_MAGIC) {
            if forwarded_value != 0 {
                return Ok((Err(
                    "FORT103R sponsor reclaim must not attach value".to_string(),
                ),));
            }
            let parsed = match fort_state::parse_fip103_sponsor_reclaim_payload(&payload) {
                Ok(p) => p,
                Err(e) => return Ok((Err(e),)),
            };
            consume_host_fuel(&mut store, fort_state::FUEL_CUSTODY_MUTATE)?;
            let st = store
                .data_mut()
                .get_extension_mut::<ContractCallState>()
                .ok_or_else(|| {
                    wasmtime::Error::new(HostTrapError::new(
                        HostTrapCode::HostError,
                        "missing ContractCallState",
                    ))
                })?;
            return match st.overlay.reclaim_sponsor_budget_to_custody(
                parsed.sponsor_id,
                parsed.target_contract,
                ctx.block_timestamp,
                true,
            ) {
                Ok(reclaimed) => Ok((Ok(fort_state::encode_fip103_reclaim_return(reclaimed).to_vec()),)),
                Err(e) => {
                    if let Some(io) = fort_state::find_fatal_storage_io_error(&e) {
                        return Err(wasmtime::Error::new(StorageIoError(io.0.clone())));
                    }
                    Ok((Err(e.to_string()),))
                }
            };
        }
        if payload.len() == 9 && payload.starts_with(b"FORT101V") {
            if forwarded_value != 0 {
                return Ok((Err(
                    "FORT101V vesting pull must not attach value".to_string(),
                ),));
            }
            let role = payload[8];
            if !(1..=4).contains(&role) {
                return Ok((Err(
                    "FORT101V vesting pull restricted to DAO pool roles 1..=4".to_string(),
                ),));
            }
            if !fort_state::treasury::is_monetary_policy_chain(chain_id)
                || !fort_state::is_fip116_grants_dao_address(chain_id, &ctx.contract_address)
            {
                return Ok((Ok(0u128.to_le_bytes().to_vec()),));
            }
            consume_host_fuel(&mut store, fort_state::FUEL_CUSTODY_MUTATE)?;
            let st = store
                .data_mut()
                .get_extension_mut::<ContractCallState>()
                .ok_or_else(|| {
                    wasmtime::Error::new(HostTrapError::new(
                        HostTrapCode::HostError,
                        "missing ContractCallState",
                    ))
                })?;
            return match st
                .overlay
                .claim_fip101_dao_vesting(chain_id, role, ctx.block_timestamp)
            {
                Ok(claimed) => Ok((Ok(claimed.to_le_bytes().to_vec()),)),
                Err(e) => {
                    if let Some(io) = fort_state::find_fatal_storage_io_error(&e) {
                        return Err(wasmtime::Error::new(StorageIoError(io.0.clone())));
                    }
                    Ok((Err(e.to_string()),))
                }
            };
        }
        return Ok((Err("unknown L1 sponsor registry opcode".to_string()),));
    }

    let (target_code_hash, target_component, pre_debit_cp) = {
        let st = store
            .data_mut()
            .get_extension_mut::<ContractCallState>()
            .ok_or_else(|| {
                wasmtime::Error::new(HostTrapError::new(
                    HostTrapCode::HostError,
                    "missing ContractCallState",
                ))
            })?;
        if !st.overlay.access_scope().allows_call(&target_addr) {
            return Ok((Err(
                "call-contract target not declared in restricted AccessScope".to_string(),
            ),));
        }
        let (sys_addr, sys_key) = fort_state::pending_creator_init_key(&target_addr);
        if st
            .overlay
            .get_extra_storage(&sys_addr, &sys_key)
            .map_err(|e| wasmtime::Error::new(StorageIoError(e.to_string())))?
            .is_some()
        {
            return Ok((Err(
                "call-contract target is awaiting creator initialization".to_string(),
            ),));
        }
        let acct = st
            .overlay
            .get_account_with_overlay(&target_addr)
            .map_err(|e| wasmtime::Error::new(StorageIoError(e.to_string())))?;
        let Some(code_hash) = acct.code_hash else {
            return Ok((Err("call-contract target has no deployed code".to_string()),));
        };
        let Some(code) = st
            .overlay
            .snapshot()
            .get_code(&code_hash)
            .map_err(|e| wasmtime::Error::new(StorageIoError(e.to_string())))?
        else {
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

    let dummy_snap = fort_state::StateSnapshot::from_provider(std::sync::Arc::new(
        fort_state::MemoryStateProvider::new(),
    ));
    let (parent_overlay, parent_deferred_phase_funding, parent_deferred_inline_depth) = {
        let st = store
            .data_mut()
            .get_extension_mut::<ContractCallState>()
            .ok_or_else(|| {
                wasmtime::Error::new(HostTrapError::new(
                    HostTrapCode::HostError,
                    "missing ContractCallState",
                ))
            })?;
        let phase_funding = st.deferred_phase_funding;
        let inline_depth = st.deferred_inline_depth;
        let ov = std::mem::replace(
            &mut st.overlay,
            TxOverlay::new(ctx.contract_address, dummy_snap),
        );
        (ov, phase_funding, inline_depth)
    };
    let journal_cp = store.data().get_extension::<crate::slots::Journal>().cloned();
    let parent_journal = journal_cp.clone();
    let remaining_fuel = store.get_fuel().unwrap_or(0);
    let child_gas = eip150_child_fuel(remaining_fuel, gas_cap);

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
            child_gas,
            parent_overlay,
            parent_journal,
            depth + 1,
            forwarded_value,
            None,
            false,
            parent_deferred_phase_funding,
            parent_deferred_inline_depth,
        )
        .await
        .map_err(map_nested_vm_err)?;

    let ret_bytes_len = match &res {
        Ok(out) => out.len(),
        Err(reason) => reason.len(),
    };
    let succeeded = !child_oof && matches!(res, Ok(ref out) if out.len() <= MAX_RETURN_DATA_BYTES);
    let final_res = if child_oof {
        Err("out of fuel".to_string())
    } else {
        match res {
            Ok(out) if out.len() > MAX_RETURN_DATA_BYTES => Err(format!(
                "call-contract return data {} exceeds limit {}",
                out.len(),
                MAX_RETURN_DATA_BYTES
            )),
            Err(reason) => Err(clamp_revert_reason(reason)),
            other => other,
        }
    };
    if !succeeded {
        returned_overlay.rollback(pre_debit_cp);
    }
    {
        let st = store
            .data_mut()
            .get_extension_mut::<ContractCallState>()
            .ok_or_else(|| {
                wasmtime::Error::new(HostTrapError::new(
                    HostTrapCode::HostError,
                    "missing ContractCallState",
                ))
            })?;
        st.overlay = returned_overlay;
    }
    if succeeded {
        if let Some(j) = returned_journal {
            if let Some(slot_j) = store.data_mut().get_extension_mut::<crate::slots::Journal>() {
                *slot_j = j;
            }
        }
    } else if let Some(orig_j) = journal_cp {
        if let Some(slot_j) = store.data_mut().get_extension_mut::<crate::slots::Journal>() {
            *slot_j = orig_j;
        }
    }

    let copy_len = if child_oof {
        "out of fuel".len()
    } else {
        ret_bytes_len
    };
    consume_host_fuel(
        &mut store,
        child_fuel_used.saturating_add(host_copy_fuel(copy_len)),
    )?;
    Ok((final_res,))
}

async fn exec_static_call_host(
    mut store: wasmtime::StoreContextMut<'_, WorkerState>,
    pf: PqFuelSchedule,
    target_bytes: Vec<u8>,
    payload: Vec<u8>,
    gas_cap: Option<u64>,
) -> wasmtime::Result<(Result<Vec<u8>, String>,)> {
    let upfront_copy = host_copy_fuel(payload.len().saturating_add(target_bytes.len()));
    consume_host_fuel(&mut store, upfront_copy)?;
    let (v13_active, depth, ctx, vm_opt) = {
        let st = store
            .data()
            .get_extension::<ContractCallState>()
            .ok_or_else(|| {
                wasmtime::Error::new(HostTrapError::new(
                    HostTrapCode::HostError,
                    "missing ContractCallState",
                ))
            })?;
        (
            st.v13_l3_composability,
            st.delegate_depth,
            st.ctx.clone(),
            st.vm_handle.clone(),
        )
    };
    if !v13_active {
        return Err(wasmtime::Error::new(HostTrapError::new(
            HostTrapCode::ProtocolVersionRequired,
            "static-call requires Protocol V13 (FIP-114 Level 3)",
        )));
    }
    consume_host_fuel(&mut store, pf.delegate_call_base)?;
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
    if fort_state::is_fip103_sponsor_registry(&target_addr) {
        return Ok((Err(
            "static-call: L1 sponsor registry mutation forbidden in read-only context".to_string(),
        ),));
    }

    let (target_code_hash, target_component) = {
        let st = store
            .data()
            .get_extension::<ContractCallState>()
            .ok_or_else(|| {
                wasmtime::Error::new(HostTrapError::new(
                    HostTrapCode::HostError,
                    "missing ContractCallState",
                ))
            })?;
        if !st.overlay.access_scope().allows_static_call(&target_addr) {
            return Ok((Err(
                "static-call target not declared in restricted AccessScope".to_string(),
            ),));
        }
        let (sys_addr, sys_key) = fort_state::pending_creator_init_key(&target_addr);
        if st
            .overlay
            .get_extra_storage(&sys_addr, &sys_key)
            .map_err(|e| wasmtime::Error::new(StorageIoError(e.to_string())))?
            .is_some()
        {
            return Ok((Err(
                "static-call target is awaiting creator initialization".to_string(),
            ),));
        }
        let acct = st
            .overlay
            .get_account_with_overlay(&target_addr)
            .map_err(|e| wasmtime::Error::new(StorageIoError(e.to_string())))?;
        let Some(code_hash) = acct.code_hash else {
            return Ok((Err("static-call target has no deployed code".to_string()),));
        };
        let Some(code) = st
            .overlay
            .snapshot()
            .get_code(&code_hash)
            .map_err(|e| wasmtime::Error::new(StorageIoError(e.to_string())))?
        else {
            return Ok((Err("static-call target code bytes missing".to_string()),));
        };
        (code_hash, code)
    };

    let dummy_snap = fort_state::StateSnapshot::from_provider(std::sync::Arc::new(
        fort_state::MemoryStateProvider::new(),
    ));
    let (parent_overlay, parent_deferred_phase_funding, parent_deferred_inline_depth) = {
        let st = store
            .data_mut()
            .get_extension_mut::<ContractCallState>()
            .ok_or_else(|| {
                wasmtime::Error::new(HostTrapError::new(
                    HostTrapCode::HostError,
                    "missing ContractCallState",
                ))
            })?;
        let phase_funding = st.deferred_phase_funding;
        let inline_depth = st.deferred_inline_depth;
        let ov = std::mem::replace(
            &mut st.overlay,
            TxOverlay::new(ctx.contract_address, dummy_snap),
        );
        (ov, phase_funding, inline_depth)
    };
    let journal_cp = store.data().get_extension::<crate::slots::Journal>().cloned();
    let parent_journal = journal_cp.clone();
    let remaining_fuel = store.get_fuel().unwrap_or(0);
    let child_gas = eip150_child_fuel(remaining_fuel, gas_cap);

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

    let (res, returned_overlay, returned_journal, child_fuel_used, child_oof) = vm
        .execute_call_frame(
            target_code_hash,
            &target_component,
            child_ctx,
            payload,
            child_gas,
            parent_overlay,
            parent_journal,
            depth + 1,
            0,
            None,
            true,
            parent_deferred_phase_funding,
            parent_deferred_inline_depth,
        )
        .await
        .map_err(map_nested_vm_err)?;

    let ret_bytes_len = match &res {
        Ok(out) => out.len(),
        Err(reason) => reason.len(),
    };
    let succeeded = !child_oof && matches!(res, Ok(ref out) if out.len() <= MAX_RETURN_DATA_BYTES);
    let final_res = if child_oof {
        Err("out of fuel".to_string())
    } else {
        match res {
            Ok(out) if out.len() > MAX_RETURN_DATA_BYTES => Err(format!(
                "static-call return data {} exceeds limit {}",
                out.len(),
                MAX_RETURN_DATA_BYTES
            )),
            Err(reason) => Err(clamp_revert_reason(reason)),
            other => other,
        }
    };
    {
        let st = store
            .data_mut()
            .get_extension_mut::<ContractCallState>()
            .ok_or_else(|| {
                wasmtime::Error::new(HostTrapError::new(
                    HostTrapCode::HostError,
                    "missing ContractCallState",
                ))
            })?;
        st.overlay = returned_overlay;
    }
    if let Some(mut orig_j) = journal_cp {
        if succeeded {
            if let Some(ref ret_j) = returned_journal {
                orig_j.merge_warm_slots_from(ret_j);
            }
        }
        if let Some(slot_j) = store.data_mut().get_extension_mut::<crate::slots::Journal>() {
            *slot_j = orig_j;
        }
    }

    let copy_len = if child_oof {
        "out of fuel".len()
    } else {
        ret_bytes_len
    };
    consume_host_fuel(
        &mut store,
        child_fuel_used.saturating_add(host_copy_fuel(copy_len)),
    )?;
    Ok((final_res,))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FortVm;
    use fort_state::{AccessScope, MemoryStateProvider, StateSnapshot};
    use std::sync::Arc;

    #[tokio::test]
    async fn solid_002_oversized_host_copy_deducts_fuel_before_trapping() {
        let vm = FortVm::with_v17_defaults().unwrap();
        let big_bytes: usize = 1_048_576; // 1 MiB
        let expected_min_fuel = host_copy_fuel(big_bytes);
        let provider = Arc::new(MemoryStateProvider::new());
        let cases: &[(&str, &str)] = &[
            (
                "sha3256",
                r#"
                (component
                  (import "solid:crypto-pq/primitives@0.1.0"
                    (instance $pq
                      (export "sha3256" (func (param "data" (list u8)) (result (list u8))))
                    )
                  )
                  (alias export $pq "sha3256" (func $sha))
                  (core module $mem_mod
                    (memory (export "memory") 20 32)
                    (global $bump (mut i32) (i32.const 65536))
                    (func (export "cabi_realloc") (param i32 i32 i32 i32) (result i32)
                      (local $ptr i32)
                      (local.set $ptr (global.get $bump))
                      (global.set $bump (i32.add (local.get $ptr) (local.get 3)))
                      (local.get $ptr)
                    )
                  )
                  (core instance $mem_inst (instantiate $mem_mod))
                  (alias core export $mem_inst "memory" (core memory $mem))
                  (alias core export $mem_inst "cabi_realloc" (core func $realloc))
                  (core func $c_sha (canon lower (func $sha) (memory $mem) (realloc $realloc)))
                  (core module $logic
                    (import "env" "memory" (memory 20 32))
                    (import "env" "cabi_realloc" (func $realloc (param i32 i32 i32 i32) (result i32)))
                    (import "host" "sha3256" (func $sha (param i32 i32 i32)))
                    (func (export "execute") (param i32 i32) (result i32)
                      (call $sha (i32.const 1024) (i32.const 1048576) (i32.const 2048))
                      (i32.store (i32.const 4096) (i32.const 0))
                      (i32.store (i32.const 4100) (i32.const 0))
                      (i32.store (i32.const 4104) (i32.const 0))
                      (i32.const 4096)
                    )
                  )
                  (core instance $logic_inst (instantiate $logic
                    (with "env" (instance (export "memory" (memory $mem)) (export "cabi_realloc" (func $realloc))))
                    (with "host" (instance (export "sha3256" (func $c_sha))))
                  ))
                  (func $exec (param "payload" (list u8)) (result (result (list u8) (error string)))
                    (canon lift (core func $logic_inst "execute") (memory $mem) (realloc $realloc))
                  )
                  (export "execute" (func $exec))
                )"#,
            ),
            (
                "kv::set",
                r#"
                (component
                  (import "solid:chain-state/kv@0.1.0"
                    (instance $kv
                      (export "set" (func (param "key" (list u8)) (param "value" (list u8))))
                    )
                  )
                  (alias export $kv "set" (func $set))
                  (core module $mem_mod
                    (memory (export "memory") 20 32)
                    (global $bump (mut i32) (i32.const 65536))
                    (func (export "cabi_realloc") (param i32 i32 i32 i32) (result i32)
                      (local $ptr i32)
                      (local.set $ptr (global.get $bump))
                      (global.set $bump (i32.add (local.get $ptr) (local.get 3)))
                      (local.get $ptr)
                    )
                  )
                  (core instance $mem_inst (instantiate $mem_mod))
                  (alias core export $mem_inst "memory" (core memory $mem))
                  (alias core export $mem_inst "cabi_realloc" (core func $realloc))
                  (core func $c_set (canon lower (func $set) (memory $mem)))
                  (core module $logic
                    (import "env" "memory" (memory 20 32))
                    (import "host" "set" (func $set (param i32 i32 i32 i32)))
                    (func (export "execute") (param i32 i32) (result i32)
                      (call $set (i32.const 0) (i32.const 32) (i32.const 1024) (i32.const 1048576))
                      (i32.store (i32.const 4096) (i32.const 0))
                      (i32.store (i32.const 4100) (i32.const 0))
                      (i32.store (i32.const 4104) (i32.const 0))
                      (i32.const 4096)
                    )
                  )
                  (core instance $logic_inst (instantiate $logic
                    (with "env" (instance (export "memory" (memory $mem))))
                    (with "host" (instance (export "set" (func $c_set))))
                  ))
                  (func $exec (param "payload" (list u8)) (result (result (list u8) (error string)))
                    (canon lift (core func $logic_inst "execute") (memory $mem) (realloc $realloc))
                  )
                  (export "execute" (func $exec))
                )"#,
            ),
            (
                "slots::store-bytes",
                r#"
                (component
                  (import "solid:chain-state/slots@0.1.0"
                    (instance $slots
                      (export "store-bytes" (func (param "slot" (list u8)) (param "data" (list u8))))
                    )
                  )
                  (alias export $slots "store-bytes" (func $store_bytes))
                  (core module $mem_mod
                    (memory (export "memory") 20 32)
                    (global $bump (mut i32) (i32.const 65536))
                    (func (export "cabi_realloc") (param i32 i32 i32 i32) (result i32)
                      (local $ptr i32)
                      (local.set $ptr (global.get $bump))
                      (global.set $bump (i32.add (local.get $ptr) (local.get 3)))
                      (local.get $ptr)
                    )
                  )
                  (core instance $mem_inst (instantiate $mem_mod))
                  (alias core export $mem_inst "memory" (core memory $mem))
                  (alias core export $mem_inst "cabi_realloc" (core func $realloc))
                  (core func $c_sb (canon lower (func $store_bytes) (memory $mem)))
                  (core module $logic
                    (import "env" "memory" (memory 20 32))
                    (import "host" "store-bytes" (func $sb (param i32 i32 i32 i32)))
                    (func (export "execute") (param i32 i32) (result i32)
                      (call $sb (i32.const 0) (i32.const 32) (i32.const 1024) (i32.const 1048576))
                      (i32.store (i32.const 4096) (i32.const 0))
                      (i32.store (i32.const 4100) (i32.const 0))
                      (i32.store (i32.const 4104) (i32.const 0))
                      (i32.const 4096)
                    )
                  )
                  (core instance $logic_inst (instantiate $logic
                    (with "env" (instance (export "memory" (memory $mem))))
                    (with "host" (instance (export "store-bytes" (func $c_sb))))
                  ))
                  (func $exec (param "payload" (list u8)) (result (result (list u8) (error string)))
                    (canon lift (core func $logic_inst "execute") (memory $mem) (realloc $realloc))
                  )
                  (export "execute" (func $exec))
                )"#,
            ),
        ];

        for (label, wat) in cases {
            let prepared = vm.prepare_contract(wat.as_bytes()).unwrap();
            let ctx = ChainCallContext {
                block_height: 1,
                block_timestamp: 1_700_000_000_000,
                tx_hash: [0x11; 32],
                caller_tag: [0x22; 32],
                contract_address: Address([0x33; 32]),
                attached_value_commitment: [0u8; 32],
                disclosed_value: None,
                has_mode_b_deposit: false,
            };
            let res = vm
                .execute_contract(
                    prepared.code_hash,
                    &prepared.component_bytes,
                    ctx,
                    vec![],
                    5_000_000,
                    StateSnapshot::from_provider(provider.clone()),
                    AccessScope::Unrestricted,
                    0,
                )
                .await
                .unwrap();
            assert!(
                !res.status.is_success(),
                "SOLID-002 {label}: 1 MiB host arg must trap on size limit"
            );
            assert!(
                res.fuel_consumed >= expected_min_fuel,
                "SOLID-002 {label}: trapped call must charge >= {expected_min_fuel} host_copy_fuel, got {}",
                res.fuel_consumed
            );
        }
    }
}
