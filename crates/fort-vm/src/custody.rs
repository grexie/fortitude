//! FIP-115: Host implementation of `solid:chain-ctx/custody@0.1.0` (`v0.7.0`, Protocol V11).
//!
//! Links exclusively when Protocol V11+ (`v11_fip115 == true`) is active so historical V1–V10
//! replay can never instantiate custody-importing bytecode.

use crate::proxy::{is_immutable_vesting_contract, MAX_DELEGATE_DEPTH, MAX_DELEGATE_PAYLOAD_BYTES};
use crate::{map_nested_vm_err, ContractCallState, HostTrapCode, HostTrapError, StorageIoError, MAX_RETURN_DATA_BYTES};
use fort_crypto::{
    compute_note_commitment, sha3_256, try_koala_compute_custody_note_commitment_bytes,
    validate_stealth_pk_hash_distinct_from_spend_pk, verify_custody_transform_for_protocol, Address,
    CustodyTransformPublic, EncryptedNote, KemAlg, ShieldedPaymentAddress, KOALABEAR_MODULUS,
    MAX_CUSTODY_TRANSFORM_PROOF_BYTES, NATIVE_FORT_ASSET_ID,
};
use fort_state::{
    BucketState, CustodyNoteRecord, RebalanceOp, TxOverlay, FUEL_CUSTODY_MUTATE,
    FUEL_CUSTODY_NOTE_ACCEPT, FUEL_CUSTODY_NOTE_READ, FUEL_CUSTODY_PUSH_PAYOUT, FUEL_CUSTODY_READ,
    FUEL_CUSTODY_REBALANCE_BASE, FUEL_CUSTODY_REBALANCE_PER_OP, FUEL_CUSTODY_RESERVE_NEW,
    FUEL_CUSTODY_RESIZE_RECYCLE, FUEL_CUSTODY_SEALED_PAYOUT, FUEL_CUSTODY_TRANSFORM_BASE,
    FUEL_CUSTODY_TRANSFORM_PER_KIB, MAX_REBALANCE_OPS, MAX_SEALED_AEAD_BYTES,
};
use solid_core::{consume_host_fuel, WorkerState};
use wasmtime::component::{ComponentType, Lift, Linker, Lower, WasmList};

pub const INTERFACE: &str = "solid:chain-ctx/custody@0.1.0";
pub const NOTES_INTERFACE: &str = "solid:chain-ctx/custody-notes@0.1.0";
/// Canonical fixed-size Fortitude `EncryptedNote` AEAD framing: `ephemeral_tag(4) || mac(32) || ciphertext(144)`.
pub const CANONICAL_SEALED_AEAD_BYTES: usize = 4 + 32 + 144;

#[inline]
fn copy_fuel(bytes: usize) -> u64 {
    (bytes as u64).div_ceil(32).saturating_mul(16)
}

#[inline]
fn missing_call_state() -> wasmtime::Error {
    wasmtime::Error::new(HostTrapError::new(
        HostTrapCode::HostError,
        "missing ContractCallState",
    ))
}

/// Propagates `fort_state::FatalStorageIoError` as a fatal `StorageIoError` aborting block execution,
/// while preserving deterministic policy errors as guest-visible `Result::Err(String)` (`Grok SOLID-002`).
#[inline]
fn map_overlay_custody_err(e: anyhow::Error) -> wasmtime::Result<String> {
    if let Some(io) = fort_state::find_fatal_storage_io_error(&e) {
        return Err(wasmtime::Error::new(StorageIoError(io.0.clone())));
    }
    Ok(e.to_string())
}

/// Propagates `fort_state::FatalStorageIoError` as `StorageIoError` and maps non-IO overlay read
/// failures to a deterministic typed `HostTrapError` (`Grok SOLID-002`).
#[inline]
fn map_overlay_read_trap(e: anyhow::Error) -> wasmtime::Error {
    if let Some(io) = fort_state::find_fatal_storage_io_error(&e) {
        return wasmtime::Error::new(StorageIoError(io.0.clone()));
    }
    wasmtime::Error::new(HostTrapError::new(
        HostTrapCode::HostError,
        "trap:custody-read",
    ))
}

#[inline]
fn guard_fixed_slice(raw: &[u8]) -> wasmtime::Result<()> {
    guard_fixed_slice_len(raw.len())
}

#[inline]
fn guard_fixed_slice_len(len: usize) -> wasmtime::Result<()> {
    if len > 64 {
        return Err(wasmtime::Error::new(HostTrapError::new(
            HostTrapCode::SizeLimit,
            "trap:custody-arg-size-limit",
        )));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ComponentType, Lift, Lower)]
#[component(enum)]
#[repr(u8)]
pub enum WitBucketState {
    #[component(name = "active")]
    Active,
    #[component(name = "draining")]
    Draining,
    #[component(name = "closed")]
    Closed,
}

impl From<BucketState> for WitBucketState {
    fn from(s: BucketState) -> Self {
        match s {
            BucketState::Active => Self::Active,
            BucketState::Draining => Self::Draining,
            BucketState::Closed => Self::Closed,
        }
    }
}

#[derive(Debug, Clone, ComponentType, Lift, Lower)]
#[component(record)]
pub struct WitBucketInfo {
    #[component(name = "bucket-id")]
    pub bucket_id: Vec<u8>,
    #[component(name = "epoch")]
    pub epoch: u64,
    #[component(name = "owner-id")]
    pub owner_id: Vec<u8>,
    #[component(name = "beneficiary-id")]
    pub beneficiary_id: Vec<u8>,
    #[component(name = "balance-le")]
    pub balance_le: Vec<u8>,
    #[component(name = "encumbered-balance-le")]
    pub encumbered_balance_le: Vec<u8>,
    #[component(name = "acceptance-expiry")]
    pub acceptance_expiry: u64,
    #[component(name = "final-reclaim-height")]
    pub final_reclaim_height: u64,
    #[component(name = "state")]
    pub state: WitBucketState,
}

#[derive(Debug, Clone, ComponentType, Lift, Lower)]
#[component(record)]
pub struct WitRebalanceOp {
    #[component(name = "bucket-id")]
    pub bucket_id: Vec<u8>,
    #[component(name = "is-expand")]
    pub is_expand: bool,
    #[component(name = "delta-le")]
    pub delta_le: Vec<u8>,
    #[component(name = "new-acceptance-expiry")]
    pub new_acceptance_expiry: Option<u64>,
}

/// Zero-allocation lazy lift descriptor for `WitRebalanceOp` (`SOLID-001`):
/// binary-ABI identical to `WitRebalanceOp`, but lifts only `(ptr, len)` descriptors from guest
/// linear memory without allocating host `Vec<u8>`s until outer count, fuel, and length caps pass.
#[derive(ComponentType, Lift)]
#[component(record)]
struct LazyWitRebalanceOp {
    #[component(name = "bucket-id")]
    bucket_id: WasmList<u8>,
    #[component(name = "is-expand")]
    is_expand: bool,
    #[component(name = "delta-le")]
    delta_le: WasmList<u8>,
    #[component(name = "new-acceptance-expiry")]
    new_acceptance_expiry: Option<u64>,
}

/// Caller-sealed `FIP-115` Mode A note envelope (`PQ-005`).
///
/// **CRITICAL (`PQ-005`):** The WIT field named `spend-pk` MUST carry the derived one-time
/// `stealth_pk_hash = P2Sponge(DOM_STEALTH_PK, [recipient_spend_pk, stealth_tweak])`, NEVER the
/// recipient's raw static `spend_pk` (passing raw `spend_pk` produces an unspendable note that
/// fails `EncryptedNote::try_open` and `FortV05KoalaAir`!).
#[derive(Debug, Clone, ComponentType, Lift, Lower)]
#[component(record)]
pub struct WitSealedNoteEnvelope {
    /// Derived 32-byte `stealth_pk_hash` (named `spend-pk` in WIT `v0.1.0` for ABI stability; see `PQ-005`).
    #[component(name = "spend-pk")]
    pub spend_pk: Vec<u8>,
    #[component(name = "blinding")]
    pub blinding: Vec<u8>,
    #[component(name = "kem-ciphertext")]
    pub kem_ciphertext: Vec<u8>,
    #[component(name = "aead-ciphertext")]
    pub aead_ciphertext: Vec<u8>,
}

/// Defense-in-depth `PQ-005` guard ensuring a sealed note's `stealth_pk_hash` is distinct from
/// a known raw recipient `spend_pk` (which would otherwise permanently burn funds).
pub fn verify_sealed_envelope_stealth_distinct(
    stealth_pk_hash: &[u8; 32],
    recipient_spend_pk: &[u8; 32],
) -> Result<(), String> {
    validate_stealth_pk_hash_distinct_from_spend_pk(stealth_pk_hash, recipient_spend_pk)
        .map_err(|e| e.to_string())
}

fn parse_bytes32(raw: &[u8], label: &str) -> Result<[u8; 32], String> {
    raw.try_into()
        .map_err(|_| format!("{label} must be 32 bytes, got {}", raw.len()))
}

fn parse_u128_le(raw: &[u8], label: &str) -> Result<u128, String> {
    let arr: [u8; 16] = raw
        .try_into()
        .map_err(|_| format!("{label} must be 16-byte u128 LE, got {}", raw.len()))?;
    Ok(u128::from_le_bytes(arr))
}

fn validate_koala_spend_pk(spend_pk: &[u8; 32]) -> Result<(), String> {
    if spend_pk.iter().all(|&b| b == 0) {
        return Err("spend_pk cannot be all-zero".to_string());
    }
    for chunk in spend_pk.chunks_exact(4) {
        let limb = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        if limb >= KOALABEAR_MODULUS {
            return Err("spend_pk contains non-canonical KoalaBear limb".to_string());
        }
    }
    Ok(())
}

/// Verifies a caller-sealed off-chain CSPRNG `WitSealedNoteEnvelope` (`FIP-115` §3.1, `FIP-118`) and
/// computes its exact deterministic note commitment bound to `value` and `NATIVE_FORT_ASSET_ID`.
///
/// Requires the explicit FIP-118 KEM algorithm tag prefix (`0x02` = ML-KEM-1024) followed by the
/// Validates a caller-sealed shielded note envelope matching `protocol_version`'s active KEM
/// (`PQ-006` / `FIP-118`: `ML-KEM-768` for `< 16`, `ML-KEM-1024` for `>= 16`).
fn verify_and_build_sealed_note(
    value: u128,
    env: WitSealedNoteEnvelope,
    protocol_version: u32,
) -> Result<([u8; 32], EncryptedNote), String> {
    let expected_alg = KemAlg::active_for_protocol(protocol_version);
    let expected_hdr_ct_bytes = 1 + expected_alg.ct_len();
    let spend_pk = parse_bytes32(&env.spend_pk, "envelope.spend-pk")?;
    validate_koala_spend_pk(&spend_pk)?;
    let blinding = parse_bytes32(&env.blinding, "envelope.blinding")?;
    if env.kem_ciphertext.len() != expected_hdr_ct_bytes {
        return Err(format!(
            "envelope.kem-ciphertext must be {} bytes (kem_alg=0x{:02x} || {}_ct[{}]), got {}",
            expected_hdr_ct_bytes,
            expected_alg.to_byte(),
            expected_alg.as_str(),
            expected_alg.ct_len(),
            env.kem_ciphertext.len()
        ));
    }
    let kem_alg = env.kem_ciphertext[0];
    if kem_alg != expected_alg.to_byte() {
        return Err(format!(
            "FIP-118: envelope kem_alg 0x{kem_alg:02x} != active {} (0x{:02x}) for protocol v{protocol_version}",
            expected_alg.as_str(),
            expected_alg.to_byte()
        ));
    }
    if env.aead_ciphertext.len() != CANONICAL_SEALED_AEAD_BYTES
        || env.aead_ciphertext.len() > MAX_SEALED_AEAD_BYTES
    {
        return Err(format!(
            "envelope.aead-ciphertext must be {} bytes (tag4 || mac32 || ct144), got {}",
            CANONICAL_SEALED_AEAD_BYTES,
            env.aead_ciphertext.len()
        ));
    }
    let ephemeral_tag: [u8; 4] = env.aead_ciphertext[0..4].try_into().unwrap();
    let mac: [u8; 32] = env.aead_ciphertext[4..36].try_into().unwrap();
    let ciphertext = env.aead_ciphertext[36..].to_vec();
    let cm = compute_note_commitment(value, &spend_pk, &NATIVE_FORT_ASSET_ID, &blinding);
    let enc = EncryptedNote {
        kem_alg,
        kem_ciphertext: env.kem_ciphertext[1..].to_vec(),
        ephemeral_tag,
        ciphertext,
        mac,
    };
    enc.validate_canonical_wire_sizes_for_protocol(protocol_version)
        .map_err(|e| e.to_string())?;
    Ok((cm, enc))
}

/// Deterministic fallback push payout (`FIP-115` §3.1 `payout-from-bucket-push`).
/// Provides spend-key authorization & consensus determinism ONLY (NOT ciphertext confidentiality).
fn build_deterministic_push_note(
    value: u128,
    tx_hash: [u8; 32],
    contract_addr: Address,
    seq: u32,
    recipient_ek: Vec<u8>,
    spend_pk_bytes: Vec<u8>,
    memo: Vec<u8>,
    protocol_version: u32,
) -> Result<([u8; 32], EncryptedNote), String> {
    let expected_alg = KemAlg::active_for_protocol(protocol_version);
    let expected_ek_len = expected_alg.ek_len();
    let spend_pk = parse_bytes32(&spend_pk_bytes, "spend-pk")?;
    validate_koala_spend_pk(&spend_pk)?;
    let viewing_ek = if recipient_ek.len() == 1 + expected_ek_len {
        if recipient_ek[0] != expected_alg.to_byte() {
            return Err(format!(
                "FIP-118: recipient-ek kem_alg 0x{:02x} != active {} (0x{:02x}) for protocol v{protocol_version}",
                recipient_ek[0],
                expected_alg.as_str(),
                expected_alg.to_byte()
            ));
        }
        recipient_ek[1..].to_vec()
    } else if recipient_ek.len() == expected_ek_len {
        recipient_ek
    } else {
        return Err(format!(
            "recipient-ek must be {}-byte {} key (or {}-byte tagged 0x{:02x} || ek), got {}",
            expected_ek_len,
            expected_alg.as_str(),
            1 + expected_ek_len,
            expected_alg.to_byte(),
            recipient_ek.len()
        ));
    };
    if memo.len() > 64 {
        return Err(format!("memo exceeds 64 bytes (got {})", memo.len()));
    }
    let mut kem_buf = Vec::with_capacity(96);
    kem_buf.extend_from_slice(b"fort:fip115:push:kem:v2:");
    kem_buf.push(expected_alg.to_byte());
    kem_buf.extend_from_slice(&tx_hash);
    kem_buf.extend_from_slice(contract_addr.as_bytes());
    kem_buf.extend_from_slice(&seq.to_le_bytes());
    let kem_seed = sha3_256(&kem_buf);

    let mut blind_buf = Vec::with_capacity(98);
    blind_buf.extend_from_slice(b"fort:fip115:push:blind:v2:");
    blind_buf.push(expected_alg.to_byte());
    blind_buf.extend_from_slice(&tx_hash);
    blind_buf.extend_from_slice(contract_addr.as_bytes());
    blind_buf.extend_from_slice(&seq.to_le_bytes());
    let blinding = sha3_256(&blind_buf);

    let recipient = ShieldedPaymentAddress {
        kem_alg: expected_alg,
        display_id: Address::ZERO,
        spend_pk,
        viewing_ek,
    };
    let (note, enc) = EncryptedNote::seal_deterministic(
        &recipient,
        value,
        NATIVE_FORT_ASSET_ID,
        &memo,
        &kem_seed,
        blinding,
    )
    .map_err(|e| format!("invalid recipient viewing_ek: {e}"))?;
    enc.validate_canonical_wire_sizes_for_protocol(protocol_version)
        .map_err(|e| e.to_string())?;
    validate_stealth_pk_hash_distinct_from_spend_pk(&note.stealth_pk_hash, &spend_pk)
        .map_err(|e| e.to_string())?;
    Ok((note.commitment(), enc))
}

fn ensure_v11(store: &wasmtime::StoreContextMut<'_, WorkerState>) -> wasmtime::Result<()> {
    let v11 = store
        .data()
        .get_extension::<ContractCallState>()
        .ok_or_else(missing_call_state)?
        .v11_fip115;
    if !v11 {
        return Err(wasmtime::Error::new(HostTrapError::new(
            HostTrapCode::ProtocolVersionRequired,
            "FIP-115 custody requires protocol version >= 11",
        )));
    }
    Ok(())
}

/// Registers all `solid:chain-ctx/custody@0.1.0` host functions on `linker`.
pub(crate) fn link(linker: &mut Linker<WorkerState>) -> anyhow::Result<()> {
    let mut inst = linker.instance(INTERFACE)?;

    // 1. accept-custody() -> result<list<u8>, string>
    inst.func_wrap(
        "accept-custody",
        |mut store, (): ()| -> wasmtime::Result<(Result<Vec<u8>, String>,)> {
            ensure_v11(&store)?;
            consume_host_fuel(&mut store, FUEL_CUSTODY_MUTATE)?;
            let st = store
                .data_mut()
                .get_extension_mut::<ContractCallState>()
                .ok_or_else(missing_call_state)?;
            match st.overlay.accept_custody() {
                Ok(amt) => Ok((Ok(amt.to_le_bytes().to_vec()),)),
                Err(e) => Ok((Err(map_overlay_custody_err(e)?),)),
            }
        },
    )?;

    // 2. custody-balances() -> tuple<list<u8>, list<u8>, list<u8>>
    inst.func_wrap(
        "custody-balances",
        |mut store, (): ()| -> wasmtime::Result<((Vec<u8>, Vec<u8>, Vec<u8>),)> {
            ensure_v11(&store)?;
            consume_host_fuel(&mut store, FUEL_CUSTODY_READ)?;
            let st = store
                .data()
                .get_extension::<ContractCallState>()
                .ok_or_else(missing_call_state)?;
            let (total, reserved, free) = st
                .overlay
                .custody_balances()
                .map_err(map_overlay_read_trap)?;
            Ok(((
                total.to_le_bytes().to_vec(),
                reserved.to_le_bytes().to_vec(),
                free.to_le_bytes().to_vec(),
            ),))
        },
    )?;

    // 3. emit-sealed-output(value-le, envelope) -> result<list<u8>, string>
    inst.func_wrap(
        "emit-sealed-output",
        |mut store,
         (value_le, envelope): (Vec<u8>, WitSealedNoteEnvelope)|
         -> wasmtime::Result<(Result<Vec<u8>, String>,)> {
            let bytes = value_le
                .len()
                .saturating_add(envelope.spend_pk.len())
                .saturating_add(envelope.blinding.len())
                .saturating_add(envelope.kem_ciphertext.len())
                .saturating_add(envelope.aead_ciphertext.len());
            consume_host_fuel(&mut store, copy_fuel(bytes))?;
            ensure_v11(&store)?;
            consume_host_fuel(&mut store, FUEL_CUSTODY_SEALED_PAYOUT)?;
            let value = match parse_u128_le(&value_le, "value-le") {
                Ok(v) => v,
                Err(e) => return Ok((Err(e),)),
            };
            let protocol_version = store
                .data()
                .get_extension::<ContractCallState>()
                .ok_or_else(missing_call_state)?
                .protocol_version;
            let (cm, enc) = match verify_and_build_sealed_note(value, envelope, protocol_version) {
                Ok(pair) => pair,
                Err(e) => return Ok((Err(e),)),
            };
            let st = store
                .data_mut()
                .get_extension_mut::<ContractCallState>()
                .ok_or_else(missing_call_state)?;
            match st.overlay.emit_from_free_custody(value, cm, enc) {
                Ok(()) => {
                    st.overlay.advance_emit_seq();
                    Ok((Ok(cm.to_vec()),))
                }
                Err(e) => Ok((Err(map_overlay_custody_err(e)?),)),
            }
        },
    )?;

    // 4. burn-custody(value-le) -> result<_, string>
    inst.func_wrap(
        "burn-custody",
        |mut store, (value_le,): (Vec<u8>,)| -> wasmtime::Result<(Result<(), String>,)> {
            consume_host_fuel(&mut store, copy_fuel(value_le.len()))?;
            ensure_v11(&store)?;
            guard_fixed_slice(&value_le)?;
            consume_host_fuel(&mut store, FUEL_CUSTODY_MUTATE)?;
            let value = match parse_u128_le(&value_le, "value-le") {
                Ok(v) => v,
                Err(e) => return Ok((Err(e),)),
            };
            let st = store
                .data_mut()
                .get_extension_mut::<ContractCallState>()
                .ok_or_else(missing_call_state)?;
            match st.overlay.burn_custody(value) {
                Ok(()) => Ok((Ok(()),)),
                Err(e) => Ok((Err(map_overlay_custody_err(e)?),)),
            }
        },
    )?;

    // 5. reserve-bucket(bucket-id, owner-id, beneficiary-id, amount-le, acceptance-expiry) -> result<u64, string>
    inst.func_wrap(
        "reserve-bucket",
        |mut store,
         (bucket_id, owner_id, beneficiary_id, amount_le, acceptance_expiry): (
            Vec<u8>,
            Vec<u8>,
            Vec<u8>,
            Vec<u8>,
            u64,
        )|
         -> wasmtime::Result<(Result<u64, String>,)> {
            let total_bytes = bucket_id
                .len()
                .saturating_add(owner_id.len())
                .saturating_add(beneficiary_id.len())
                .saturating_add(amount_le.len());
            consume_host_fuel(&mut store, copy_fuel(total_bytes))?;
            ensure_v11(&store)?;
            guard_fixed_slice(&bucket_id)?;
            guard_fixed_slice(&owner_id)?;
            guard_fixed_slice(&beneficiary_id)?;
            guard_fixed_slice(&amount_le)?;
            consume_host_fuel(&mut store, FUEL_CUSTODY_RESERVE_NEW)?;
            let bid = match parse_bytes32(&bucket_id, "bucket-id") {
                Ok(v) => v,
                Err(e) => return Ok((Err(e),)),
            };
            let oid = match parse_bytes32(&owner_id, "owner-id") {
                Ok(v) => v,
                Err(e) => return Ok((Err(e),)),
            };
            let ben = match parse_bytes32(&beneficiary_id, "beneficiary-id") {
                Ok(v) => v,
                Err(e) => return Ok((Err(e),)),
            };
            let amt = match parse_u128_le(&amount_le, "amount-le") {
                Ok(v) => v,
                Err(e) => return Ok((Err(e),)),
            };
            let st = store
                .data_mut()
                .get_extension_mut::<ContractCallState>()
                .ok_or_else(missing_call_state)?;
            let h = st.ctx.block_height;
            match st
                .overlay
                .reserve_bucket(bid, oid, ben, amt, acceptance_expiry, h)
            {
                Ok(ep) => Ok((Ok(ep),)),
                Err(e) => Ok((Err(map_overlay_custody_err(e)?),)),
            }
        },
    )?;

    // 6. get-bucket(bucket-id) -> option<bucket-info>
    inst.func_wrap(
        "get-bucket",
        |mut store, (bucket_id,): (Vec<u8>,)| -> wasmtime::Result<(Option<WitBucketInfo>,)> {
            consume_host_fuel(&mut store, copy_fuel(bucket_id.len()))?;
            ensure_v11(&store)?;
            guard_fixed_slice(&bucket_id)?;
            consume_host_fuel(&mut store, FUEL_CUSTODY_READ)?;
            let Ok(bid) = parse_bytes32(&bucket_id, "bucket-id") else {
                return Ok((None,));
            };
            let st = store
                .data()
                .get_extension::<ContractCallState>()
                .ok_or_else(missing_call_state)?;
            let h = st.ctx.block_height;
            let info = st
                .overlay
                .get_bucket(&bid)
                .map_err(map_overlay_read_trap)?
                .map(|b| WitBucketInfo {
                    bucket_id: b.bucket_id.to_vec(),
                    epoch: b.epoch,
                    owner_id: b.owner_id.to_vec(),
                    beneficiary_id: b.beneficiary_id.to_vec(),
                    balance_le: b.balance.to_le_bytes().to_vec(),
                    encumbered_balance_le: b.encumbered_balance.to_le_bytes().to_vec(),
                    acceptance_expiry: b.acceptance_expiry,
                    final_reclaim_height: b.final_reclaim_height,
                    state: b.effective_state(h).into(),
                });
            Ok((info,))
        },
    )?;

    // 7. resize-bucket(bucket-id, new-amount-le, new-acceptance-expiry) -> result<_, string>
    inst.func_wrap(
        "resize-bucket",
        |mut store,
         (bucket_id, new_amount_le, new_acceptance_expiry): (Vec<u8>, Vec<u8>, Option<u64>)|
         -> wasmtime::Result<(Result<(), String>,)> {
            consume_host_fuel(
                &mut store,
                copy_fuel(bucket_id.len().saturating_add(new_amount_le.len())),
            )?;
            ensure_v11(&store)?;
            guard_fixed_slice(&bucket_id)?;
            guard_fixed_slice(&new_amount_le)?;
            consume_host_fuel(&mut store, FUEL_CUSTODY_RESIZE_RECYCLE)?;
            let bid = match parse_bytes32(&bucket_id, "bucket-id") {
                Ok(v) => v,
                Err(e) => return Ok((Err(e),)),
            };
            let amt = match parse_u128_le(&new_amount_le, "new-amount-le") {
                Ok(v) => v,
                Err(e) => return Ok((Err(e),)),
            };
            let st = store
                .data_mut()
                .get_extension_mut::<ContractCallState>()
                .ok_or_else(missing_call_state)?;
            let h = st.ctx.block_height;
            match st
                .overlay
                .resize_bucket(bid, amt, new_acceptance_expiry, h)
            {
                Ok(()) => Ok((Ok(()),)),
                Err(e) => Ok((Err(map_overlay_custody_err(e)?),)),
            }
        },
    )?;

    // 8. encumber-bucket(bucket-id, add-encumbered-le, new-final-reclaim) -> result<_, string>
    inst.func_wrap(
        "encumber-bucket",
        |mut store,
         (bucket_id, add_encumbered_le, new_final_reclaim): (Vec<u8>, Vec<u8>, u64)|
         -> wasmtime::Result<(Result<(), String>,)> {
            consume_host_fuel(
                &mut store,
                copy_fuel(bucket_id.len().saturating_add(add_encumbered_le.len())),
            )?;
            ensure_v11(&store)?;
            guard_fixed_slice(&bucket_id)?;
            guard_fixed_slice(&add_encumbered_le)?;
            consume_host_fuel(&mut store, FUEL_CUSTODY_MUTATE)?;
            let bid = match parse_bytes32(&bucket_id, "bucket-id") {
                Ok(v) => v,
                Err(e) => return Ok((Err(e),)),
            };
            let add_enc = match parse_u128_le(&add_encumbered_le, "add-encumbered-le") {
                Ok(v) => v,
                Err(e) => return Ok((Err(e),)),
            };
            let st = store
                .data_mut()
                .get_extension_mut::<ContractCallState>()
                .ok_or_else(missing_call_state)?;
            let h = st.ctx.block_height;
            match st
                .overlay
                .encumber_bucket(bid, add_enc, new_final_reclaim, h)
            {
                Ok(()) => Ok((Ok(()),)),
                Err(e) => Ok((Err(map_overlay_custody_err(e)?),)),
            }
        },
    )?;

    // 9. unencumber-bucket(bucket-id, sub-encumbered-le) -> result<_, string>
    inst.func_wrap(
        "unencumber-bucket",
        |mut store,
         (bucket_id, sub_encumbered_le): (Vec<u8>, Vec<u8>)|
         -> wasmtime::Result<(Result<(), String>,)> {
            consume_host_fuel(
                &mut store,
                copy_fuel(bucket_id.len().saturating_add(sub_encumbered_le.len())),
            )?;
            ensure_v11(&store)?;
            guard_fixed_slice(&bucket_id)?;
            guard_fixed_slice(&sub_encumbered_le)?;
            consume_host_fuel(&mut store, FUEL_CUSTODY_MUTATE)?;
            let bid = match parse_bytes32(&bucket_id, "bucket-id") {
                Ok(v) => v,
                Err(e) => return Ok((Err(e),)),
            };
            let sub_enc = match parse_u128_le(&sub_encumbered_le, "sub-encumbered-le") {
                Ok(v) => v,
                Err(e) => return Ok((Err(e),)),
            };
            let st = store
                .data_mut()
                .get_extension_mut::<ContractCallState>()
                .ok_or_else(missing_call_state)?;
            match st.overlay.unencumber_bucket(bid, sub_enc) {
                Ok(()) => Ok((Ok(()),)),
                Err(e) => Ok((Err(map_overlay_custody_err(e)?),)),
            }
        },
    )?;

    // 10. expire-encumbrance(bucket-id) -> result<list<u8>, string>
    inst.func_wrap(
        "expire-encumbrance",
        |mut store, (bucket_id,): (Vec<u8>,)| -> wasmtime::Result<(Result<Vec<u8>, String>,)> {
            consume_host_fuel(&mut store, copy_fuel(bucket_id.len()))?;
            ensure_v11(&store)?;
            guard_fixed_slice(&bucket_id)?;
            consume_host_fuel(&mut store, FUEL_CUSTODY_MUTATE)?;
            let bid = match parse_bytes32(&bucket_id, "bucket-id") {
                Ok(v) => v,
                Err(e) => return Ok((Err(e),)),
            };
            let st = store
                .data_mut()
                .get_extension_mut::<ContractCallState>()
                .ok_or_else(missing_call_state)?;
            let h = st.ctx.block_height;
            match st.overlay.expire_encumbrance(bid, h) {
                Ok(cleared) => Ok((Ok(cleared.to_le_bytes().to_vec()),)),
                Err(e) => Ok((Err(map_overlay_custody_err(e)?),)),
            }
        },
    )?;

    // 11. payout-from-bucket-sealed(bucket-id, value-le, from-encumbered-le, envelope) -> result<list<u8>, string>
    inst.func_wrap(
        "payout-from-bucket-sealed",
        |mut store,
         (bucket_id, value_le, from_encumbered_le, envelope): (
            Vec<u8>,
            Vec<u8>,
            Vec<u8>,
            WitSealedNoteEnvelope,
        )|
         -> wasmtime::Result<(Result<Vec<u8>, String>,)> {
            let bytes = bucket_id
                .len()
                .saturating_add(value_le.len())
                .saturating_add(from_encumbered_le.len())
                .saturating_add(envelope.spend_pk.len())
                .saturating_add(envelope.blinding.len())
                .saturating_add(envelope.kem_ciphertext.len())
                .saturating_add(envelope.aead_ciphertext.len());
            consume_host_fuel(&mut store, copy_fuel(bytes))?;
            ensure_v11(&store)?;
            consume_host_fuel(&mut store, FUEL_CUSTODY_SEALED_PAYOUT)?;
            let bid = match parse_bytes32(&bucket_id, "bucket-id") {
                Ok(v) => v,
                Err(e) => return Ok((Err(e),)),
            };
            let value = match parse_u128_le(&value_le, "value-le") {
                Ok(v) => v,
                Err(e) => return Ok((Err(e),)),
            };
            let from_enc = match parse_u128_le(&from_encumbered_le, "from-encumbered-le") {
                Ok(v) => v,
                Err(e) => return Ok((Err(e),)),
            };
            let protocol_version = store
                .data()
                .get_extension::<ContractCallState>()
                .ok_or_else(missing_call_state)?
                .protocol_version;
            let (cm, enc) = match verify_and_build_sealed_note(value, envelope, protocol_version) {
                Ok(pair) => pair,
                Err(e) => return Ok((Err(e),)),
            };
            let st = store
                .data_mut()
                .get_extension_mut::<ContractCallState>()
                .ok_or_else(missing_call_state)?;
            match st
                .overlay
                .payout_from_bucket(bid, value, from_enc, cm, enc)
            {
                Ok(()) => {
                    st.overlay.advance_emit_seq();
                    Ok((Ok(cm.to_vec()),))
                }
                Err(e) => Ok((Err(map_overlay_custody_err(e)?),)),
            }
        },
    )?;

    // 12. payout-from-bucket-push(bucket-id, value-le, from-encumbered-le, recipient-ek, spend-pk, memo) -> result<list<u8>, string>
    inst.func_wrap(
        "payout-from-bucket-push",
        |mut store,
         (bucket_id, value_le, from_encumbered_le, recipient_ek, spend_pk, memo): (
            Vec<u8>,
            Vec<u8>,
            Vec<u8>,
            Vec<u8>,
            Vec<u8>,
            Vec<u8>,
        )|
         -> wasmtime::Result<(Result<Vec<u8>, String>,)> {
            let bytes = bucket_id
                .len()
                .saturating_add(value_le.len())
                .saturating_add(from_encumbered_le.len())
                .saturating_add(recipient_ek.len())
                .saturating_add(spend_pk.len())
                .saturating_add(memo.len());
            consume_host_fuel(&mut store, copy_fuel(bytes))?;
            ensure_v11(&store)?;
            consume_host_fuel(&mut store, FUEL_CUSTODY_PUSH_PAYOUT)?;
            let bid = match parse_bytes32(&bucket_id, "bucket-id") {
                Ok(v) => v,
                Err(e) => return Ok((Err(e),)),
            };
            let value = match parse_u128_le(&value_le, "value-le") {
                Ok(v) => v,
                Err(e) => return Ok((Err(e),)),
            };
            let from_enc = match parse_u128_le(&from_encumbered_le, "from-encumbered-le") {
                Ok(v) => v,
                Err(e) => return Ok((Err(e),)),
            };
            let (tx_hash, contract_addr, seq, protocol_version) = {
                let st = store
                    .data()
                    .get_extension::<ContractCallState>()
                    .ok_or_else(missing_call_state)?;
                (
                    st.ctx.tx_hash,
                    st.ctx.contract_address,
                    st.overlay.peek_emit_seq(),
                    st.protocol_version,
                )
            };
            let (cm, enc) = match build_deterministic_push_note(
                value,
                tx_hash,
                contract_addr,
                seq,
                recipient_ek,
                spend_pk,
                memo,
                protocol_version,
            ) {
                Ok(pair) => pair,
                Err(e) => return Ok((Err(e),)),
            };
            let st = store
                .data_mut()
                .get_extension_mut::<ContractCallState>()
                .ok_or_else(missing_call_state)?;
            match st
                .overlay
                .payout_from_bucket(bid, value, from_enc, cm, enc)
            {
                Ok(()) => {
                    st.overlay.advance_emit_seq();
                    Ok((Ok(cm.to_vec()),))
                }
                Err(e) => Ok((Err(map_overlay_custody_err(e)?),)),
            }
        },
    )?;

    // 13. burn-from-bucket(bucket-id, value-le, from-encumbered-le) -> result<_, string>
    inst.func_wrap(
        "burn-from-bucket",
        |mut store,
         (bucket_id, value_le, from_encumbered_le): (Vec<u8>, Vec<u8>, Vec<u8>)|
         -> wasmtime::Result<(Result<(), String>,)> {
            let total_bytes = bucket_id
                .len()
                .saturating_add(value_le.len())
                .saturating_add(from_encumbered_le.len());
            consume_host_fuel(&mut store, copy_fuel(total_bytes))?;
            ensure_v11(&store)?;
            guard_fixed_slice(&bucket_id)?;
            guard_fixed_slice(&value_le)?;
            guard_fixed_slice(&from_encumbered_le)?;
            consume_host_fuel(&mut store, FUEL_CUSTODY_MUTATE)?;
            let bid = match parse_bytes32(&bucket_id, "bucket-id") {
                Ok(v) => v,
                Err(e) => return Ok((Err(e),)),
            };
            let value = match parse_u128_le(&value_le, "value-le") {
                Ok(v) => v,
                Err(e) => return Ok((Err(e),)),
            };
            let from_enc = match parse_u128_le(&from_encumbered_le, "from-encumbered-le") {
                Ok(v) => v,
                Err(e) => return Ok((Err(e),)),
            };
            let st = store
                .data_mut()
                .get_extension_mut::<ContractCallState>()
                .ok_or_else(missing_call_state)?;
            match st.overlay.burn_from_bucket(bid, value, from_enc) {
                Ok(()) => Ok((Ok(()),)),
                Err(e) => Ok((Err(map_overlay_custody_err(e)?),)),
            }
        },
    )?;

    // 14. release-bucket-to-free(bucket-id, value-le) -> result<_, string>
    inst.func_wrap(
        "release-bucket-to-free",
        |mut store,
         (bucket_id, value_le): (Vec<u8>, Vec<u8>)|
         -> wasmtime::Result<(Result<(), String>,)> {
            consume_host_fuel(
                &mut store,
                copy_fuel(bucket_id.len().saturating_add(value_le.len())),
            )?;
            ensure_v11(&store)?;
            guard_fixed_slice(&bucket_id)?;
            guard_fixed_slice(&value_le)?;
            consume_host_fuel(&mut store, FUEL_CUSTODY_MUTATE)?;
            let bid = match parse_bytes32(&bucket_id, "bucket-id") {
                Ok(v) => v,
                Err(e) => return Ok((Err(e),)),
            };
            let value = match parse_u128_le(&value_le, "value-le") {
                Ok(v) => v,
                Err(e) => return Ok((Err(e),)),
            };
            let st = store
                .data_mut()
                .get_extension_mut::<ContractCallState>()
                .ok_or_else(missing_call_state)?;
            match st.overlay.release_bucket_to_free(bid, value) {
                Ok(()) => Ok((Ok(()),)),
                Err(e) => Ok((Err(map_overlay_custody_err(e)?),)),
            }
        },
    )?;

    // 15. rebalance-buckets-batch(ops) -> result<_, string>
    // `SOLID-001`: Use lazy `WasmList<LazyWitRebalanceOp>` so aliased nested lists NEVER eagerly
    // allocate host RAM during Wasmtime `Lift::lift` before count/size bounds and fuel metering!
    inst.func_wrap(
        "rebalance-buckets-batch",
        |mut store, (ops,): (WasmList<LazyWitRebalanceOp>,)| -> wasmtime::Result<(Result<(), String>,)> {
            let op_count = ops.len();
            if op_count > MAX_REBALANCE_OPS {
                let outer_bytes = op_count.saturating_mul(std::mem::size_of::<WitRebalanceOp>());
                consume_host_fuel(&mut store, copy_fuel(outer_bytes))?;
                ensure_v11(&store)?;
                consume_host_fuel(&mut store, FUEL_CUSTODY_REBALANCE_BASE)?;
                return Err(wasmtime::Error::new(HostTrapError::new(
                    HostTrapCode::SizeLimit,
                    "trap:rebalance-ops-limit",
                )));
            }
            let mut lazy_ops = Vec::with_capacity(op_count);
            for item in ops.iter(&mut store)? {
                lazy_ops.push(item?);
            }
            let extra_bytes: usize = op_count
                .saturating_mul(std::mem::size_of::<WitRebalanceOp>())
                .saturating_add(
                    lazy_ops
                        .iter()
                        .map(|o| o.bucket_id.len().saturating_add(o.delta_le.len()))
                        .fold(0usize, usize::saturating_add),
                );
            consume_host_fuel(&mut store, copy_fuel(extra_bytes))?;
            ensure_v11(&store)?;
            for op in &lazy_ops {
                guard_fixed_slice_len(op.bucket_id.len())?;
                guard_fixed_slice_len(op.delta_le.len())?;
            }
            let fuel = FUEL_CUSTODY_REBALANCE_BASE
                .saturating_add((op_count as u64).saturating_mul(FUEL_CUSTODY_REBALANCE_PER_OP));
            consume_host_fuel(&mut store, fuel)?;
            let mut parsed = Vec::with_capacity(op_count);
            for op in &lazy_ops {
                let bid = match parse_bytes32(op.bucket_id.as_le_slice(&store), "op.bucket-id") {
                    Ok(v) => v,
                    Err(e) => return Ok((Err(e),)),
                };
                let delta = match parse_u128_le(op.delta_le.as_le_slice(&store), "op.delta-le") {
                    Ok(v) => v,
                    Err(e) => return Ok((Err(e),)),
                };
                parsed.push(RebalanceOp {
                    bucket_id: bid,
                    is_expand: op.is_expand,
                    delta,
                    new_acceptance_expiry: op.new_acceptance_expiry,
                });
            }
            let st = store
                .data_mut()
                .get_extension_mut::<ContractCallState>()
                .ok_or_else(missing_call_state)?;
            let h = st.ctx.block_height;
            match st.overlay.rebalance_buckets_batch(&parsed, h) {
                Ok(()) => Ok((Ok(()),)),
                Err(e) => Ok((Err(map_overlay_custody_err(e)?),)),
            }
        },
    )?;

    // 16. close-bucket(bucket-id) -> result<_, string>
    inst.func_wrap(
        "close-bucket",
        |mut store, (bucket_id,): (Vec<u8>,)| -> wasmtime::Result<(Result<(), String>,)> {
            consume_host_fuel(&mut store, copy_fuel(bucket_id.len()))?;
            ensure_v11(&store)?;
            guard_fixed_slice(&bucket_id)?;
            consume_host_fuel(&mut store, FUEL_CUSTODY_MUTATE)?;
            let bid = match parse_bytes32(&bucket_id, "bucket-id") {
                Ok(v) => v,
                Err(e) => return Ok((Err(e),)),
            };
            let st = store
                .data_mut()
                .get_extension_mut::<ContractCallState>()
                .ok_or_else(missing_call_state)?;
            match st.overlay.close_bucket(bid) {
                Ok(()) => Ok((Ok(()),)),
                Err(e) => Ok((Err(map_overlay_custody_err(e)?),)),
            }
        },
    )?;

    // 17. recycle-bucket(bucket-id, owner-id, beneficiary-id, amount-le, acceptance-expiry) -> result<u64, string>
    inst.func_wrap(
        "recycle-bucket",
        |mut store,
         (bucket_id, owner_id, beneficiary_id, amount_le, acceptance_expiry): (
            Vec<u8>,
            Vec<u8>,
            Vec<u8>,
            Vec<u8>,
            u64,
        )|
         -> wasmtime::Result<(Result<u64, String>,)> {
            let total_bytes = bucket_id
                .len()
                .saturating_add(owner_id.len())
                .saturating_add(beneficiary_id.len())
                .saturating_add(amount_le.len());
            consume_host_fuel(&mut store, copy_fuel(total_bytes))?;
            ensure_v11(&store)?;
            guard_fixed_slice(&bucket_id)?;
            guard_fixed_slice(&owner_id)?;
            guard_fixed_slice(&beneficiary_id)?;
            guard_fixed_slice(&amount_le)?;
            consume_host_fuel(&mut store, FUEL_CUSTODY_RESIZE_RECYCLE)?;
            let bid = match parse_bytes32(&bucket_id, "bucket-id") {
                Ok(v) => v,
                Err(e) => return Ok((Err(e),)),
            };
            let oid = match parse_bytes32(&owner_id, "owner-id") {
                Ok(v) => v,
                Err(e) => return Ok((Err(e),)),
            };
            let ben = match parse_bytes32(&beneficiary_id, "beneficiary-id") {
                Ok(v) => v,
                Err(e) => return Ok((Err(e),)),
            };
            let amt = match parse_u128_le(&amount_le, "amount-le") {
                Ok(v) => v,
                Err(e) => return Ok((Err(e),)),
            };
            let st = store
                .data_mut()
                .get_extension_mut::<ContractCallState>()
                .ok_or_else(missing_call_state)?;
            let h = st.ctx.block_height;
            match st
                .overlay
                .recycle_bucket(bid, oid, ben, amt, acceptance_expiry, h)
            {
                Ok(ep) => Ok((Ok(ep),)),
                Err(e) => Ok((Err(map_overlay_custody_err(e)?),)),
            }
        },
    )?;

    Ok(())
}

// ---------------------------------------------------------------------------
// FIP-115 Mode B / Level 3: Hidden-Amount `CustodyNote` Host (`v0.8.0`, Protocol V13)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, ComponentType, Lift, Lower)]
#[component(record)]
pub struct WitSealedHiddenOutput {
    #[component(name = "note-commitment")]
    pub note_commitment: Vec<u8>,
    #[component(name = "kem-ciphertext")]
    pub kem_ciphertext: Vec<u8>,
    #[component(name = "aead-ciphertext")]
    pub aead_ciphertext: Vec<u8>,
}

/// Zero-allocation lazy lift descriptor for `WitSealedHiddenOutput` (`SOLID-001`).
#[derive(ComponentType, Lift)]
#[component(record)]
struct LazyWitSealedHiddenOutput {
    #[component(name = "note-commitment")]
    note_commitment: WasmList<u8>,
    #[component(name = "kem-ciphertext")]
    kem_ciphertext: WasmList<u8>,
    #[component(name = "aead-ciphertext")]
    aead_ciphertext: WasmList<u8>,
}

#[derive(Debug, Clone, ComponentType, Lift, Lower)]
#[component(record)]
pub struct WitCustodyNoteInfo {
    #[component(name = "note-cm")]
    pub note_cm: Vec<u8>,
    #[component(name = "val-cm")]
    pub val_cm: Vec<u8>,
    #[component(name = "created-height")]
    pub created_height: u64,
}

/// Computes the `PQ-010` V17+ `v3` cryptographic context hash for `FIP-115` Mode B
/// `CustodyTransformAir` (`FTCSTY01`) proofs unconditionally binding `enc.kem_alg`.
#[allow(clippy::too_many_arguments)]
pub fn compute_custody_transform_context_hash_v3(
    chain_id: u64,
    genesis_hash: &[u8; 32],
    contract: &Address,
    in_cms: &[[u8; 32]],
    consume_attached: bool,
    out_val_cms: &[[u8; 32]],
    out_user_notes: &[([u8; 32], EncryptedNote)],
    burn_amount: u128,
) -> Result<[u8; 32], String> {
    let refs: Vec<([u8; 32], &EncryptedNote)> = out_user_notes
        .iter()
        .map(|(cm, enc)| (*cm, enc))
        .collect();
    fort_crypto::compute_custody_transform_context_hash_v3(
        chain_id,
        genesis_hash,
        contract,
        in_cms,
        consume_attached,
        out_val_cms,
        &refs,
        burn_amount,
    )
    .map_err(|e| e.to_string())
}

/// Deterministic `ZK-005` v2 context hash binding `(chain_id, genesis_hash)` into Mode B
/// `CustodyTransformAir` (`FTCSTY01`) proofs under `b"fort:fip115:modeb:ctx:v2:"` (Protocol V15+).
#[allow(clippy::too_many_arguments)]
pub fn compute_custody_transform_context_hash_v2(
    chain_id: u64,
    genesis_hash: &[u8; 32],
    contract: &Address,
    in_cms: &[[u8; 32]],
    consume_attached: bool,
    out_val_cms: &[[u8; 32]],
    out_user_notes: &[([u8; 32], EncryptedNote)],
    burn_amount: u128,
) -> Result<[u8; 32], String> {
    let refs: Vec<([u8; 32], &EncryptedNote)> = out_user_notes
        .iter()
        .map(|(cm, enc)| (*cm, enc))
        .collect();
    fort_crypto::compute_custody_transform_context_hash_v2(
        chain_id,
        genesis_hash,
        contract,
        in_cms,
        consume_attached,
        out_val_cms,
        &refs,
        burn_amount,
    )
    .map_err(|e| e.to_string())
}

/// Legacy V13–V14 deterministic context hash (preserved for historical replay prior to V15).
pub fn compute_custody_transform_context_hash(
    contract: &Address,
    in_cms: &[[u8; 32]],
    consume_attached: bool,
    out_val_cms: &[[u8; 32]],
    out_user_notes: &[([u8; 32], EncryptedNote)],
    burn_amount: u128,
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(b"fort:fip115:modeb:ctx:v1:");
    buf.extend_from_slice(contract.as_bytes());
    buf.push(in_cms.len() as u8);
    for cm in in_cms {
        buf.extend_from_slice(cm);
    }
    buf.push(if consume_attached { 1 } else { 0 });
    buf.push(out_val_cms.len() as u8);
    for vc in out_val_cms {
        buf.extend_from_slice(vc);
    }
    buf.push(out_user_notes.len() as u8);
    for (cm, enc) in out_user_notes {
        buf.extend_from_slice(cm);
        buf.extend_from_slice(&(enc.kem_ciphertext.len() as u16).to_le_bytes());
        buf.extend_from_slice(&enc.kem_ciphertext);
        buf.extend_from_slice(&enc.ephemeral_tag);
        buf.extend_from_slice(&enc.mac);
        buf.extend_from_slice(&(enc.ciphertext.len() as u16).to_le_bytes());
        buf.extend_from_slice(&enc.ciphertext);
    }
    buf.extend_from_slice(&burn_amount.to_le_bytes());
    sha3_256(&buf)
}

fn ensure_v13(store: &wasmtime::StoreContextMut<'_, WorkerState>) -> wasmtime::Result<()> {
    let v13 = store
        .data()
        .get_extension::<ContractCallState>()
        .ok_or_else(missing_call_state)?
        .v13_l3_composability;
    if !v13 {
        return Err(wasmtime::Error::new(HostTrapError::new(
            HostTrapCode::ProtocolVersionRequired,
            "FIP-115 Mode B custody-notes requires protocol version >= 13",
        )));
    }
    Ok(())
}

fn parse_hidden_user_output(
    out: WitSealedHiddenOutput,
    protocol_version: u32,
) -> Result<([u8; 32], EncryptedNote), String> {
    let expected_alg = KemAlg::active_for_protocol(protocol_version);
    let expected_hdr_ct_bytes = 1 + expected_alg.ct_len();
    let cm = parse_bytes32(&out.note_commitment, "out-user-note.note-commitment")?;
    if out.kem_ciphertext.len() != expected_hdr_ct_bytes {
        return Err(format!(
            "out-user-note.kem-ciphertext must be {} bytes (kem_alg=0x{:02x} || {}_ct[{}]), got {}",
            expected_hdr_ct_bytes,
            expected_alg.to_byte(),
            expected_alg.as_str(),
            expected_alg.ct_len(),
            out.kem_ciphertext.len()
        ));
    }
    let kem_alg = out.kem_ciphertext[0];
    if kem_alg != expected_alg.to_byte() {
        return Err(format!(
            "FIP-118: out-user-note kem_alg 0x{kem_alg:02x} != active {} (0x{:02x}) for protocol v{protocol_version}",
            expected_alg.as_str(),
            expected_alg.to_byte()
        ));
    }
    if out.aead_ciphertext.len() != CANONICAL_SEALED_AEAD_BYTES
        || out.aead_ciphertext.len() > MAX_SEALED_AEAD_BYTES
    {
        return Err(format!(
            "out-user-note.aead-ciphertext must be {} bytes (tag4 || mac32 || ct144), got {}",
            CANONICAL_SEALED_AEAD_BYTES,
            out.aead_ciphertext.len()
        ));
    }
    let ephemeral_tag: [u8; 4] = out.aead_ciphertext[0..4].try_into().unwrap();
    let mac: [u8; 32] = out.aead_ciphertext[4..36].try_into().unwrap();
    let ciphertext = out.aead_ciphertext[36..].to_vec();
    let enc = EncryptedNote {
        kem_alg,
        kem_ciphertext: out.kem_ciphertext[1..].to_vec(),
        ephemeral_tag,
        ciphertext,
        mac,
    };
    enc.validate_canonical_wire_sizes_for_protocol(protocol_version)
        .map_err(|e| e.to_string())?;
    Ok((cm, enc))
}

/// Registers `solid:chain-ctx/custody-notes@0.1.0` (`FIP-115` Mode B / Level 3) on `linker`.
pub(crate) fn link_custody_notes(linker: &mut Linker<WorkerState>) -> anyhow::Result<()> {
    let mut inst = linker.instance(NOTES_INTERFACE)?;

    // 1. accept-custody-note() -> result<list<u8>, string>
    inst.func_wrap(
        "accept-custody-note",
        |mut store, (): ()| -> wasmtime::Result<(Result<Vec<u8>, String>,)> {
            ensure_v13(&store)?;
            consume_host_fuel(&mut store, FUEL_CUSTODY_NOTE_ACCEPT)?;
            let st = store
                .data_mut()
                .get_extension_mut::<ContractCallState>()
                .ok_or_else(missing_call_state)?;
            let Some(val_cm) = st.overlay.attached_custody_val_cm() else {
                return Ok((Err(
                    "no hidden Mode B attached_value_commitment on this frame".to_string(),
                ),));
            };
            let contract = st.overlay.contract();
            let note_cm =
                match try_koala_compute_custody_note_commitment_bytes(contract.as_bytes(), &val_cm)
                {
                    Ok(cm) => cm,
                    Err(e) => return Ok((Err(e),)),
                };
            let h = st.ctx.block_height;
            match st.overlay.accept_custody_note(note_cm, h) {
                Ok(rec) => Ok((Ok(rec.note_cm.to_vec()),)),
                Err(e) => Ok((Err(map_overlay_custody_err(e)?),)),
            }
        },
    )?;

    // 2. get-custody-note(note-cm) -> option<custody-note-info>
    inst.func_wrap(
        "get-custody-note",
        |mut store, (note_cm_bytes,): (Vec<u8>,)| -> wasmtime::Result<(Option<WitCustodyNoteInfo>,)> {
            consume_host_fuel(&mut store, copy_fuel(note_cm_bytes.len()))?;
            ensure_v13(&store)?;
            guard_fixed_slice(&note_cm_bytes)?;
            consume_host_fuel(&mut store, FUEL_CUSTODY_NOTE_READ)?;
            let Ok(note_cm) = <[u8; 32]>::try_from(note_cm_bytes) else {
                return Ok((None,));
            };
            let st = store
                .data()
                .get_extension::<ContractCallState>()
                .ok_or_else(missing_call_state)?;
            let rec = st
                .overlay
                .get_custody_note(&note_cm)
                .map_err(map_overlay_read_trap)?;
            Ok((rec.map(|r| WitCustodyNoteInfo {
                note_cm: r.note_cm.to_vec(),
                val_cm: r.val_cm.to_vec(),
                created_height: r.created_height,
            }),))
        },
    )?;

    // 3. transform-custody-notes(in-note-cms, consume-attached, out-val-cms, out-user-notes, burn-amount-le, stark-proof) -> result<list<list<u8>>, string>
    // `SOLID-001`: Use lazy `WasmList` descriptors so aliased nested lists NEVER eagerly allocate
    // host RAM during Wasmtime `Lift::lift` before count caps, byte caps, and fuel metering!
    inst.func_wrap(
        "transform-custody-notes",
        |mut store,
         (in_note_cms_raw, consume_attached, out_val_cms_raw, out_user_notes_raw, burn_amount_le_raw, stark_proof_raw): (
            WasmList<WasmList<u8>>,
            bool,
            WasmList<WasmList<u8>>,
            WasmList<LazyWitSealedHiddenOutput>,
            WasmList<u8>,
            WasmList<u8>,
        )|
         -> wasmtime::Result<(Result<Vec<Vec<u8>>, String>,)> {
            let in_len = in_note_cms_raw.len();
            let out_val_len = out_val_cms_raw.len();
            let out_user_len = out_user_notes_raw.len();
            let proof_len = stark_proof_raw.len();
            let burn_len = burn_amount_le_raw.len();

            // Reject excessive outer list cardinalities BEFORE iterating or reading any inner slice!
            if in_len > 2 || out_val_len > 2 || out_user_len > 2 {
                let outer_bytes = proof_len
                    .saturating_add(burn_len)
                    .saturating_add(in_len.saturating_mul(8))
                    .saturating_add(out_val_len.saturating_mul(8))
                    .saturating_add(out_user_len.saturating_mul(32));
                consume_host_fuel(&mut store, copy_fuel(outer_bytes))?;
                ensure_v13(&store)?;
                if in_len > 16 || out_val_len > 16 || out_user_len > 16 {
                    return Err(wasmtime::Error::new(HostTrapError::new(
                        HostTrapCode::SizeLimit,
                        "trap:custody-transform-list-limit",
                    )));
                }
                let proof_kib = (proof_len as u64).div_ceil(1024);
                let fuel = FUEL_CUSTODY_TRANSFORM_BASE
                    .saturating_add(proof_kib.saturating_mul(FUEL_CUSTODY_TRANSFORM_PER_KIB));
                consume_host_fuel(&mut store, fuel)?;
                if proof_len > MAX_CUSTODY_TRANSFORM_PROOF_BYTES {
                    return Err(wasmtime::Error::new(HostTrapError::new(
                        HostTrapCode::SizeLimit,
                        "trap:custody-transform-proof-limit",
                    )));
                }
                return Ok((Err(
                    "transform-custody-notes supports at most 2 input notes, 2 output custody notes, and 2 user notes"
                        .to_string(),
                ),));
            }

            let mut lazy_in_cms = Vec::with_capacity(in_len);
            for item in in_note_cms_raw.iter(&mut store)? {
                lazy_in_cms.push(item?);
            }
            let mut lazy_out_val_cms = Vec::with_capacity(out_val_len);
            for item in out_val_cms_raw.iter(&mut store)? {
                lazy_out_val_cms.push(item?);
            }
            let mut lazy_out_user_notes = Vec::with_capacity(out_user_len);
            for item in out_user_notes_raw.iter(&mut store)? {
                lazy_out_user_notes.push(item?);
            }

            // `SOLID-001` & `SOLID-002`: Meter copy fuel over ALL argument byte lengths BEFORE
            // copying a single byte out of guest linear memory!
            let total_arg_bytes: usize = proof_len
                .saturating_add(burn_len)
                .saturating_add(
                    lazy_in_cms
                        .iter()
                        .map(|v| v.len().saturating_add(8))
                        .fold(0usize, usize::saturating_add),
                )
                .saturating_add(
                    lazy_out_val_cms
                        .iter()
                        .map(|v| v.len().saturating_add(8))
                        .fold(0usize, usize::saturating_add),
                )
                .saturating_add(
                    lazy_out_user_notes
                        .iter()
                        .map(|u| {
                            u.note_commitment
                                .len()
                                .saturating_add(u.kem_ciphertext.len())
                                .saturating_add(u.aead_ciphertext.len())
                                .saturating_add(32)
                        })
                        .fold(0usize, usize::saturating_add),
                );
            consume_host_fuel(&mut store, copy_fuel(total_arg_bytes))?;
            ensure_v13(&store)?;
            let proof_kib = (proof_len as u64).div_ceil(1024);
            let fuel = FUEL_CUSTODY_TRANSFORM_BASE
                .saturating_add(proof_kib.saturating_mul(FUEL_CUSTODY_TRANSFORM_PER_KIB));
            consume_host_fuel(&mut store, fuel)?;
            if proof_len > MAX_CUSTODY_TRANSFORM_PROOF_BYTES {
                return Err(wasmtime::Error::new(HostTrapError::new(
                    HostTrapCode::SizeLimit,
                    "trap:custody-transform-proof-limit",
                )));
            }
            // Enforce per-field caps BEFORE copying any nested slice onto the host heap.
            const MAX_KEM_CT_ARG_BYTES: usize = 4_096;
            const MAX_AEAD_CT_ARG_BYTES: usize = MAX_SEALED_AEAD_BYTES + 64;
            guard_fixed_slice_len(burn_len)?;
            for raw in &lazy_in_cms {
                guard_fixed_slice_len(raw.len())?;
            }
            for raw in &lazy_out_val_cms {
                guard_fixed_slice_len(raw.len())?;
            }
            for uo in &lazy_out_user_notes {
                guard_fixed_slice_len(uo.note_commitment.len())?;
                if uo.kem_ciphertext.len() > MAX_KEM_CT_ARG_BYTES
                    || uo.aead_ciphertext.len() > MAX_AEAD_CT_ARG_BYTES
                {
                    return Err(wasmtime::Error::new(HostTrapError::new(
                        HostTrapCode::SizeLimit,
                        "trap:custody-arg-size-limit",
                    )));
                }
            }

            let mut in_cms = Vec::with_capacity(lazy_in_cms.len());
            for (i, raw) in lazy_in_cms.iter().enumerate() {
                match parse_bytes32(raw.as_le_slice(&store), &format!("in-note-cms[{i}]")) {
                    Ok(cm) => in_cms.push(cm),
                    Err(e) => return Ok((Err(e),)),
                }
            }
            let mut out_val_cms = Vec::with_capacity(lazy_out_val_cms.len());
            for (i, raw) in lazy_out_val_cms.iter().enumerate() {
                match parse_bytes32(raw.as_le_slice(&store), &format!("out-val-cms[{i}]")) {
                    Ok(vc) => out_val_cms.push(vc),
                    Err(e) => return Ok((Err(e),)),
                }
            }
            let protocol_version = store
                .data()
                .get_extension::<ContractCallState>()
                .ok_or_else(missing_call_state)?
                .protocol_version;
            let mut out_user_notes = Vec::with_capacity(lazy_out_user_notes.len());
            let mut user_cms = Vec::with_capacity(lazy_out_user_notes.len());
            for uo in &lazy_out_user_notes {
                let owned = WitSealedHiddenOutput {
                    note_commitment: uo.note_commitment.as_le_slice(&store).to_vec(),
                    kem_ciphertext: uo.kem_ciphertext.as_le_slice(&store).to_vec(),
                    aead_ciphertext: uo.aead_ciphertext.as_le_slice(&store).to_vec(),
                };
                match parse_hidden_user_output(owned, protocol_version) {
                    Ok((cm, enc)) => {
                        user_cms.push(cm);
                        out_user_notes.push((cm, enc));
                    }
                    Err(e) => return Ok((Err(e),)),
                }
            }
            let burn_amount = if burn_len == 0 {
                0u128
            } else {
                match parse_u128_le(burn_amount_le_raw.as_le_slice(&store), "burn-amount-le") {
                    Ok(v) => v,
                    Err(e) => return Ok((Err(e),)),
                }
            };
            let stark_proof = stark_proof_raw.as_le_slice(&store).to_vec();

            let (
                contract,
                block_height,
                att_val_cm,
                v15_features,
                v17_features,
                chain_id,
                genesis_hash,
            ) = {
                let st = store
                    .data()
                    .get_extension::<ContractCallState>()
                    .ok_or_else(|| {
                        wasmtime::Error::new(HostTrapError::new(
                            HostTrapCode::HostError,
                            "missing ContractCallState",
                        ))
                    })?;
                if st.overlay.is_read_only() {
                    return Ok((Err(
                        "static-call: transform-custody-notes forbidden in read-only context"
                            .to_string(),
                    ),));
                }
                if st.overlay.is_in_cloned_init() {
                    return Ok((Err(
                        "transform-custody-notes forbidden inside isolated cloned-init frame"
                            .to_string(),
                    ),));
                }
                // `[LOW-01]` Cheap overlay pre-checks BEFORE expensive STARK verification
                if in_cms.len() == 2 && in_cms[0] == in_cms[1] {
                    return Ok((Err("duplicate input CustodyNote commitment".to_string()),));
                }
                for cm in &in_cms {
                    if st
                        .overlay
                        .has_spent_custody_note(cm)
                        .map_err(|e| {
                            wasmtime::Error::new(StorageIoError(format!(
                                "spent custody note lookup failed: {e}"
                            )))
                        })?
                    {
                        return Ok((Err("input CustodyNote already spent".to_string()),));
                    }
                    if st
                        .overlay
                        .get_custody_note(cm)
                        .map_err(|e| {
                            wasmtime::Error::new(StorageIoError(format!(
                                "custody note lookup failed: {e}"
                            )))
                        })?
                        .is_none()
                    {
                        return Ok((Err("input CustodyNote not found".to_string()),));
                    }
                }
                if consume_attached && st.overlay.custody_note_consumed() {
                    return Ok((Err("attached CustodyNote already consumed in this frame".to_string()),));
                }
                let att = if consume_attached {
                    match st.overlay.attached_custody_val_cm() {
                        Some(v) => Some(v),
                        None => {
                            return Ok((Err(
                                "consume_attached=true but no hidden Mode B attached_value_commitment on frame"
                                    .to_string(),
                            ),));
                        }
                    }
                } else {
                    None
                };
                (
                    st.overlay.contract(),
                    st.ctx.block_height,
                    att,
                    st.v15_features,
                    st.v17_features,
                    st.chain_id,
                    st.genesis_hash,
                )
            };

            let ctx_hash = if v17_features {
                match compute_custody_transform_context_hash_v3(
                    chain_id,
                    &genesis_hash,
                    &contract,
                    &in_cms,
                    consume_attached,
                    &out_val_cms,
                    &out_user_notes,
                    burn_amount,
                ) {
                    Ok(h) => h,
                    Err(e) => return Ok((Err(e),)),
                }
            } else if v15_features {
                match compute_custody_transform_context_hash_v2(
                    chain_id,
                    &genesis_hash,
                    &contract,
                    &in_cms,
                    consume_attached,
                    &out_val_cms,
                    &out_user_notes,
                    burn_amount,
                ) {
                    Ok(h) => h,
                    Err(e) => return Ok((Err(e),)),
                }
            } else {
                compute_custody_transform_context_hash(
                    &contract,
                    &in_cms,
                    consume_attached,
                    &out_val_cms,
                    &out_user_notes,
                    burn_amount,
                )
            };
            let pub_in = match CustodyTransformPublic::from_host_bytes(
                contract.as_bytes(),
                &in_cms,
                att_val_cm,
                &out_val_cms,
                &user_cms,
                burn_amount,
                &ctx_hash,
            ) {
                Ok(p) => p,
                Err(e) => return Ok((Err(e),)),
            };
            let eff_proto = if protocol_version != 0 {
                protocol_version
            } else if v17_features {
                17
            } else {
                16
            };
            if let Err(e) =
                verify_custody_transform_for_protocol(&stark_proof, &pub_in, eff_proto)
            {
                return Ok((Err(e),));
            }

            let out_note_cms = pub_in.out_note_cms_bytes();
            let out_records: Vec<CustodyNoteRecord> = out_note_cms
                .iter()
                .zip(out_val_cms.iter())
                .map(|(&note_cm, &val_cm)| CustodyNoteRecord {
                    note_cm,
                    contract,
                    val_cm,
                    created_height: block_height,
                })
                .collect();

            let st = store
                .data_mut()
                .get_extension_mut::<ContractCallState>()
                .ok_or_else(missing_call_state)?;
            match st.overlay.apply_custody_note_transform(
                &in_cms,
                consume_attached,
                out_records,
                out_user_notes,
                burn_amount,
            ) {
                Ok(()) => Ok((Ok(out_note_cms.into_iter().map(|c| c.to_vec()).collect()),)),
                Err(e) => Ok((Err(map_overlay_custody_err(e)?),)),
            }
        },
    )?;

    // 4. forward-custody-note(note-cm, target-addr, payload) -> result<list<u8>, string>
    inst.func_wrap_async(
        "forward-custody-note",
        move |mut store, (note_cm_bytes, target_bytes, payload): (Vec<u8>, Vec<u8>, Vec<u8>)| {
            Box::new(async move {
                let total_arg_bytes = note_cm_bytes
                    .len()
                    .saturating_add(target_bytes.len())
                    .saturating_add(payload.len());
                consume_host_fuel(&mut store, copy_fuel(total_arg_bytes))?;
                ensure_v13(&store)?;
                consume_host_fuel(&mut store, FUEL_CUSTODY_NOTE_ACCEPT.saturating_add(2_600))?;
                let (depth, ctx, vm_opt, is_ro, in_cloned_init) = {
                    let st = store
                        .data()
                        .get_extension::<ContractCallState>()
                        .ok_or_else(missing_call_state)?;
                    (
                        st.delegate_depth,
                        st.ctx.clone(),
                        st.vm_handle.clone(),
                        st.overlay.is_read_only(),
                        st.overlay.is_in_cloned_init(),
                    )
                };
                if is_ro {
                    return Ok((Err(
                        "static-call: forward-custody-note forbidden in read-only context"
                            .to_string(),
                    ),));
                }
                if in_cloned_init {
                    return Ok((Err(
                        "forward-custody-note forbidden inside isolated cloned-init frame"
                            .to_string(),
                    ),));
                }
                let Some(vm) = vm_opt else {
                    return Ok((Err(
                        "VM handle unavailable for forward-custody-note".to_string(),
                    ),));
                };
                if depth >= MAX_DELEGATE_DEPTH {
                    return Ok((Err(format!(
                        "forward-custody-note nesting depth exceeds MAX_DELEGATE_DEPTH ({MAX_DELEGATE_DEPTH})"
                    )),));
                }
                if payload.len() > MAX_DELEGATE_PAYLOAD_BYTES {
                    return Ok((Err(format!(
                        "forward-custody-note payload {} exceeds limit {}",
                        payload.len(),
                        MAX_DELEGATE_PAYLOAD_BYTES
                    )),));
                }
                if payload.len() >= 4 && payload[..4] == fort_crypto::INIT_SELECTOR {
                    return Ok((Err(
                        "forward-custody-note cannot invoke reserved init opcode 0x00000000"
                            .to_string(),
                    ),));
                }
                let note_cm = match parse_bytes32(&note_cm_bytes, "note-cm") {
                    Ok(v) => v,
                    Err(e) => return Ok((Err(e),)),
                };
                let target_arr = match parse_bytes32(&target_bytes, "target-addr") {
                    Ok(v) => v,
                    Err(e) => return Ok((Err(e),)),
                };
                let target_addr = Address(target_arr);
                if is_immutable_vesting_contract(&target_addr) {
                    return Ok((Err(
                        "FIP-101 vesting contracts are forbidden as FIP-115 custody targets"
                            .to_string(),
                    ),));
                }

                let (target_code_hash, target_component, forwarded_val_cm, pre_cp) = {
                    let st = store
                        .data_mut()
                        .get_extension_mut::<ContractCallState>()
                        .ok_or_else(missing_call_state)?;
                    if !st.overlay.access_scope().allows_call(&target_addr) {
                        return Ok((Err(
                            "forward-custody-note target not declared in restricted AccessScope"
                                .to_string(),
                        ),));
                    }
                    let (sys_addr, sys_key) = fort_state::pending_creator_init_key(&target_addr);
                    if st
                        .overlay
                        .get_extra_storage(&sys_addr, &sys_key)
                        .map_err(|e| {
                            wasmtime::Error::new(StorageIoError(format!(
                                "pending init lookup failed: {e}"
                            )))
                        })?
                        .is_some()
                    {
                        return Ok((Err(
                            "forward-custody-note target is awaiting creator initialization"
                                .to_string(),
                        ),));
                    }
                    let acct = st
                        .overlay
                        .get_account_with_overlay(&target_addr)
                        .map_err(|e| wasmtime::Error::new(StorageIoError(e.to_string())))?;
                    let Some(code_hash) = acct.code_hash else {
                        return Ok((Err(
                            "forward-custody-note target has no deployed code".to_string(),
                        ),));
                    };
                    let Some(code) = st
                        .overlay
                        .snapshot()
                        .get_code(&code_hash)
                        .map_err(|e| wasmtime::Error::new(StorageIoError(e.to_string())))?
                    else {
                        return Ok((Err(
                            "forward-custody-note target code bytes missing".to_string(),
                        ),));
                    };
                    let cp = st.overlay.checkpoint();
                    let rec = match st.overlay.consume_custody_note(&note_cm) {
                        Ok(r) => r,
                        Err(e) => {
                            st.overlay.rollback(cp);
                            return Ok((Err(map_overlay_custody_err(e)?),));
                        }
                    };
                    (code_hash, code, rec.val_cm, cp)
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
                let child_gas = crate::host::eip150_child_fuel(remaining_fuel, None);

                let child_ctx = crate::ChainCallContext {
                    block_height: ctx.block_height,
                    block_timestamp: ctx.block_timestamp,
                    tx_hash: ctx.tx_hash,
                    caller_tag: ctx.contract_address.0,
                    contract_address: target_addr,
                    attached_value_commitment: forwarded_val_cm,
                    disclosed_value: None,
                    has_mode_b_deposit: true,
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
                        0,
                        Some(forwarded_val_cm),
                        false,
                        parent_deferred_phase_funding,
                        parent_deferred_inline_depth,
                    )
                    .await
                    .map_err(map_nested_vm_err)?;

                // `[FORLICA-017]` Charge host copy fuel for full unclamped reason length BEFORE truncating!
                let ret_bytes_len = match &res {
                    Ok(out) => out.len(),
                    Err(reason) => reason.len(),
                };
                let succeeded =
                    !child_oof && matches!(res, Ok(ref out) if out.len() <= MAX_RETURN_DATA_BYTES);
                let final_res = if child_oof {
                    Err("out of fuel".to_string())
                } else {
                    match res {
                        Ok(out) if out.len() > MAX_RETURN_DATA_BYTES => Err(format!(
                            "forward-custody-note return data {} exceeds limit {}",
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
                    }
                };
                if !succeeded {
                    returned_overlay.rollback(pre_cp);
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

                let copy_len = if child_oof {
                    "out of fuel".len()
                } else {
                    ret_bytes_len
                };
                consume_host_fuel(
                    &mut store,
                    child_fuel_used.saturating_add(crate::host::host_copy_fuel(copy_len)),
                )?;
                Ok((final_res,))
            })
        },
    )?;

    Ok(())
}
