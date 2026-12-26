//! FIP-115: Host implementation of `solid:chain-ctx/custody@0.1.0` (`v0.7.0`, Protocol V11).
//!
//! Links exclusively when Protocol V11+ (`v11_fip115 == true`) is active so historical V1–V10
//! replay can never instantiate custody-importing bytecode.

use crate::ContractCallState;
use fort_crypto::{
    compute_note_commitment, sha3_256, Address, EncryptedNote, ShieldedPaymentAddress,
    KOALABEAR_MODULUS, NATIVE_FORT_ASSET_ID,
};
use fort_state::{
    BucketState, RebalanceOp, FUEL_CUSTODY_MUTATE, FUEL_CUSTODY_PUSH_PAYOUT, FUEL_CUSTODY_READ,
    FUEL_CUSTODY_REBALANCE_BASE, FUEL_CUSTODY_REBALANCE_PER_OP, FUEL_CUSTODY_RESERVE_NEW,
    FUEL_CUSTODY_RESIZE_RECYCLE, FUEL_CUSTODY_SEALED_PAYOUT, MAX_REBALANCE_OPS,
    MAX_SEALED_AEAD_BYTES, ML_KEM_768_CT_BYTES,
};
use solid_core::{consume_host_fuel, WorkerState};
use wasmtime::component::{ComponentType, Lift, Linker, Lower};

pub const INTERFACE: &str = "solid:chain-ctx/custody@0.1.0";
/// Canonical fixed-size Fortitude `EncryptedNote` AEAD framing: `ephemeral_tag(4) || mac(32) || ciphertext(144)`.
pub const CANONICAL_SEALED_AEAD_BYTES: usize = 4 + 32 + 144;

#[inline]
fn copy_fuel(bytes: usize) -> u64 {
    (bytes as u64).div_ceil(32).saturating_mul(16)
}

#[inline]
fn guard_fixed_slice(
    store: &mut wasmtime::StoreContextMut<'_, WorkerState>,
    raw: &[u8],
    label: &str,
) -> wasmtime::Result<()> {
    if raw.len() > 64 {
        let _ = consume_host_fuel(store, copy_fuel(raw.len()));
        return Err(wasmtime::Error::msg(format!(
            "{label} length {} exceeds host fixed-argument cap (64 bytes)",
            raw.len()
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

#[derive(Debug, Clone, ComponentType, Lift, Lower)]
#[component(record)]
pub struct WitSealedNoteEnvelope {
    #[component(name = "spend-pk")]
    pub spend_pk: Vec<u8>,
    #[component(name = "blinding")]
    pub blinding: Vec<u8>,
    #[component(name = "kem-ciphertext")]
    pub kem_ciphertext: Vec<u8>,
    #[component(name = "aead-ciphertext")]
    pub aead_ciphertext: Vec<u8>,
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

/// Verifies a caller-sealed off-chain CSPRNG `WitSealedNoteEnvelope` (`FIP-115` §3.1) and
/// computes its exact deterministic note commitment bound to `value` and `NATIVE_FORT_ASSET_ID`.
fn verify_and_build_sealed_note(
    value: u128,
    env: WitSealedNoteEnvelope,
) -> Result<([u8; 32], EncryptedNote), String> {
    let spend_pk = parse_bytes32(&env.spend_pk, "envelope.spend-pk")?;
    validate_koala_spend_pk(&spend_pk)?;
    let blinding = parse_bytes32(&env.blinding, "envelope.blinding")?;
    if env.kem_ciphertext.len() != ML_KEM_768_CT_BYTES {
        return Err(format!(
            "envelope.kem-ciphertext must be {} bytes, got {}",
            ML_KEM_768_CT_BYTES,
            env.kem_ciphertext.len()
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
        kem_ciphertext: env.kem_ciphertext,
        ephemeral_tag,
        ciphertext,
        mac,
    };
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
) -> Result<([u8; 32], EncryptedNote), String> {
    let spend_pk = parse_bytes32(&spend_pk_bytes, "spend-pk")?;
    validate_koala_spend_pk(&spend_pk)?;
    if recipient_ek.len() != 1184 {
        return Err(format!(
            "recipient-ek must be 1184-byte ML-KEM-768 key, got {}",
            recipient_ek.len()
        ));
    }
    if memo.len() > 64 {
        return Err(format!("memo exceeds 64 bytes (got {})", memo.len()));
    }
    let mut kem_buf = Vec::with_capacity(96);
    kem_buf.extend_from_slice(b"fort:fip115:push:kem:v1:");
    kem_buf.extend_from_slice(&tx_hash);
    kem_buf.extend_from_slice(contract_addr.as_bytes());
    kem_buf.extend_from_slice(&seq.to_le_bytes());
    let kem_seed = sha3_256(&kem_buf);

    let mut blind_buf = Vec::with_capacity(98);
    blind_buf.extend_from_slice(b"fort:fip115:push:blind:v1:");
    blind_buf.extend_from_slice(&tx_hash);
    blind_buf.extend_from_slice(contract_addr.as_bytes());
    blind_buf.extend_from_slice(&seq.to_le_bytes());
    let blinding = sha3_256(&blind_buf);

    let recipient = ShieldedPaymentAddress {
        display_id: Address::ZERO,
        spend_pk,
        viewing_ek: recipient_ek,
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
    Ok((note.commitment(), enc))
}

fn ensure_v11(store: &wasmtime::StoreContextMut<'_, WorkerState>) -> wasmtime::Result<()> {
    let v11 = store
        .data()
        .get_extension::<ContractCallState>()
        .ok_or_else(|| wasmtime::Error::msg("missing ContractCallState"))?
        .v11_fip115;
    if !v11 {
        return Err(wasmtime::Error::msg(
            "FIP-115 custody requires protocol version >= 11",
        ));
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
                .ok_or_else(|| wasmtime::Error::msg("missing ContractCallState"))?;
            match st.overlay.accept_custody() {
                Ok(amt) => Ok((Ok(amt.to_le_bytes().to_vec()),)),
                Err(e) => Ok((Err(e.to_string()),)),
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
                .ok_or_else(|| wasmtime::Error::msg("missing ContractCallState"))?;
            let (total, reserved, free) = st
                .overlay
                .custody_balances()
                .map_err(|e| wasmtime::Error::msg(e.to_string()))?;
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
            ensure_v11(&store)?;
            let bytes = value_le
                .len()
                .saturating_add(envelope.spend_pk.len())
                .saturating_add(envelope.blinding.len())
                .saturating_add(envelope.kem_ciphertext.len())
                .saturating_add(envelope.aead_ciphertext.len());
            consume_host_fuel(
                &mut store,
                FUEL_CUSTODY_SEALED_PAYOUT.saturating_add(copy_fuel(bytes)),
            )?;
            let value = match parse_u128_le(&value_le, "value-le") {
                Ok(v) => v,
                Err(e) => return Ok((Err(e),)),
            };
            let (cm, enc) = match verify_and_build_sealed_note(value, envelope) {
                Ok(pair) => pair,
                Err(e) => return Ok((Err(e),)),
            };
            let st = store
                .data_mut()
                .get_extension_mut::<ContractCallState>()
                .ok_or_else(|| wasmtime::Error::msg("missing ContractCallState"))?;
            match st.overlay.emit_from_free_custody(value, cm, enc) {
                Ok(()) => {
                    st.overlay.advance_emit_seq();
                    Ok((Ok(cm.to_vec()),))
                }
                Err(e) => Ok((Err(e.to_string()),)),
            }
        },
    )?;

    // 4. burn-custody(value-le) -> result<_, string>
    inst.func_wrap(
        "burn-custody",
        |mut store, (value_le,): (Vec<u8>,)| -> wasmtime::Result<(Result<(), String>,)> {
            ensure_v11(&store)?;
            guard_fixed_slice(&mut store, &value_le, "value-le")?;
            consume_host_fuel(&mut store, FUEL_CUSTODY_MUTATE)?;
            let value = match parse_u128_le(&value_le, "value-le") {
                Ok(v) => v,
                Err(e) => return Ok((Err(e),)),
            };
            let st = store
                .data_mut()
                .get_extension_mut::<ContractCallState>()
                .ok_or_else(|| wasmtime::Error::msg("missing ContractCallState"))?;
            match st.overlay.burn_custody(value) {
                Ok(()) => Ok((Ok(()),)),
                Err(e) => Ok((Err(e.to_string()),)),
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
            ensure_v11(&store)?;
            guard_fixed_slice(&mut store, &bucket_id, "bucket-id")?;
            guard_fixed_slice(&mut store, &owner_id, "owner-id")?;
            guard_fixed_slice(&mut store, &beneficiary_id, "beneficiary-id")?;
            guard_fixed_slice(&mut store, &amount_le, "amount-le")?;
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
                .ok_or_else(|| wasmtime::Error::msg("missing ContractCallState"))?;
            let h = st.ctx.block_height;
            match st
                .overlay
                .reserve_bucket(bid, oid, ben, amt, acceptance_expiry, h)
            {
                Ok(ep) => Ok((Ok(ep),)),
                Err(e) => Ok((Err(e.to_string()),)),
            }
        },
    )?;

    // 6. get-bucket(bucket-id) -> option<bucket-info>
    inst.func_wrap(
        "get-bucket",
        |mut store, (bucket_id,): (Vec<u8>,)| -> wasmtime::Result<(Option<WitBucketInfo>,)> {
            ensure_v11(&store)?;
            guard_fixed_slice(&mut store, &bucket_id, "bucket-id")?;
            consume_host_fuel(&mut store, FUEL_CUSTODY_READ)?;
            let Ok(bid) = parse_bytes32(&bucket_id, "bucket-id") else {
                return Ok((None,));
            };
            let st = store
                .data()
                .get_extension::<ContractCallState>()
                .ok_or_else(|| wasmtime::Error::msg("missing ContractCallState"))?;
            let h = st.ctx.block_height;
            let info = st
                .overlay
                .get_bucket(&bid)
                .map_err(|e| wasmtime::Error::msg(e.to_string()))?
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
            ensure_v11(&store)?;
            guard_fixed_slice(&mut store, &bucket_id, "bucket-id")?;
            guard_fixed_slice(&mut store, &new_amount_le, "new-amount-le")?;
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
                .ok_or_else(|| wasmtime::Error::msg("missing ContractCallState"))?;
            let h = st.ctx.block_height;
            match st
                .overlay
                .resize_bucket(bid, amt, new_acceptance_expiry, h)
            {
                Ok(()) => Ok((Ok(()),)),
                Err(e) => Ok((Err(e.to_string()),)),
            }
        },
    )?;

    // 8. encumber-bucket(bucket-id, add-encumbered-le, new-final-reclaim) -> result<_, string>
    inst.func_wrap(
        "encumber-bucket",
        |mut store,
         (bucket_id, add_encumbered_le, new_final_reclaim): (Vec<u8>, Vec<u8>, u64)|
         -> wasmtime::Result<(Result<(), String>,)> {
            ensure_v11(&store)?;
            guard_fixed_slice(&mut store, &bucket_id, "bucket-id")?;
            guard_fixed_slice(&mut store, &add_encumbered_le, "add-encumbered-le")?;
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
                .ok_or_else(|| wasmtime::Error::msg("missing ContractCallState"))?;
            let h = st.ctx.block_height;
            match st
                .overlay
                .encumber_bucket(bid, add_enc, new_final_reclaim, h)
            {
                Ok(()) => Ok((Ok(()),)),
                Err(e) => Ok((Err(e.to_string()),)),
            }
        },
    )?;

    // 9. unencumber-bucket(bucket-id, sub-encumbered-le) -> result<_, string>
    inst.func_wrap(
        "unencumber-bucket",
        |mut store,
         (bucket_id, sub_encumbered_le): (Vec<u8>, Vec<u8>)|
         -> wasmtime::Result<(Result<(), String>,)> {
            ensure_v11(&store)?;
            guard_fixed_slice(&mut store, &bucket_id, "bucket-id")?;
            guard_fixed_slice(&mut store, &sub_encumbered_le, "sub-encumbered-le")?;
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
                .ok_or_else(|| wasmtime::Error::msg("missing ContractCallState"))?;
            match st.overlay.unencumber_bucket(bid, sub_enc) {
                Ok(()) => Ok((Ok(()),)),
                Err(e) => Ok((Err(e.to_string()),)),
            }
        },
    )?;

    // 10. expire-encumbrance(bucket-id) -> result<list<u8>, string>
    inst.func_wrap(
        "expire-encumbrance",
        |mut store, (bucket_id,): (Vec<u8>,)| -> wasmtime::Result<(Result<Vec<u8>, String>,)> {
            ensure_v11(&store)?;
            guard_fixed_slice(&mut store, &bucket_id, "bucket-id")?;
            consume_host_fuel(&mut store, FUEL_CUSTODY_MUTATE)?;
            let bid = match parse_bytes32(&bucket_id, "bucket-id") {
                Ok(v) => v,
                Err(e) => return Ok((Err(e),)),
            };
            let st = store
                .data_mut()
                .get_extension_mut::<ContractCallState>()
                .ok_or_else(|| wasmtime::Error::msg("missing ContractCallState"))?;
            let h = st.ctx.block_height;
            match st.overlay.expire_encumbrance(bid, h) {
                Ok(cleared) => Ok((Ok(cleared.to_le_bytes().to_vec()),)),
                Err(e) => Ok((Err(e.to_string()),)),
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
            ensure_v11(&store)?;
            let bytes = bucket_id
                .len()
                .saturating_add(value_le.len())
                .saturating_add(from_encumbered_le.len())
                .saturating_add(envelope.spend_pk.len())
                .saturating_add(envelope.blinding.len())
                .saturating_add(envelope.kem_ciphertext.len())
                .saturating_add(envelope.aead_ciphertext.len());
            consume_host_fuel(
                &mut store,
                FUEL_CUSTODY_SEALED_PAYOUT.saturating_add(copy_fuel(bytes)),
            )?;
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
            let (cm, enc) = match verify_and_build_sealed_note(value, envelope) {
                Ok(pair) => pair,
                Err(e) => return Ok((Err(e),)),
            };
            let st = store
                .data_mut()
                .get_extension_mut::<ContractCallState>()
                .ok_or_else(|| wasmtime::Error::msg("missing ContractCallState"))?;
            match st
                .overlay
                .payout_from_bucket(bid, value, from_enc, cm, enc)
            {
                Ok(()) => {
                    st.overlay.advance_emit_seq();
                    Ok((Ok(cm.to_vec()),))
                }
                Err(e) => Ok((Err(e.to_string()),)),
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
            ensure_v11(&store)?;
            let bytes = bucket_id
                .len()
                .saturating_add(value_le.len())
                .saturating_add(from_encumbered_le.len())
                .saturating_add(recipient_ek.len())
                .saturating_add(spend_pk.len())
                .saturating_add(memo.len());
            consume_host_fuel(
                &mut store,
                FUEL_CUSTODY_PUSH_PAYOUT.saturating_add(copy_fuel(bytes)),
            )?;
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
            let (tx_hash, contract_addr, seq) = {
                let st = store
                    .data()
                    .get_extension::<ContractCallState>()
                    .ok_or_else(|| wasmtime::Error::msg("missing ContractCallState"))?;
                (st.ctx.tx_hash, st.ctx.contract_address, st.overlay.peek_emit_seq())
            };
            let (cm, enc) = match build_deterministic_push_note(
                value,
                tx_hash,
                contract_addr,
                seq,
                recipient_ek,
                spend_pk,
                memo,
            ) {
                Ok(pair) => pair,
                Err(e) => return Ok((Err(e),)),
            };
            let st = store
                .data_mut()
                .get_extension_mut::<ContractCallState>()
                .ok_or_else(|| wasmtime::Error::msg("missing ContractCallState"))?;
            match st
                .overlay
                .payout_from_bucket(bid, value, from_enc, cm, enc)
            {
                Ok(()) => {
                    st.overlay.advance_emit_seq();
                    Ok((Ok(cm.to_vec()),))
                }
                Err(e) => Ok((Err(e.to_string()),)),
            }
        },
    )?;

    // 13. burn-from-bucket(bucket-id, value-le, from-encumbered-le) -> result<_, string>
    inst.func_wrap(
        "burn-from-bucket",
        |mut store,
         (bucket_id, value_le, from_encumbered_le): (Vec<u8>, Vec<u8>, Vec<u8>)|
         -> wasmtime::Result<(Result<(), String>,)> {
            ensure_v11(&store)?;
            guard_fixed_slice(&mut store, &bucket_id, "bucket-id")?;
            guard_fixed_slice(&mut store, &value_le, "value-le")?;
            guard_fixed_slice(&mut store, &from_encumbered_le, "from-encumbered-le")?;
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
                .ok_or_else(|| wasmtime::Error::msg("missing ContractCallState"))?;
            match st.overlay.burn_from_bucket(bid, value, from_enc) {
                Ok(()) => Ok((Ok(()),)),
                Err(e) => Ok((Err(e.to_string()),)),
            }
        },
    )?;

    // 14. release-bucket-to-free(bucket-id, value-le) -> result<_, string>
    inst.func_wrap(
        "release-bucket-to-free",
        |mut store,
         (bucket_id, value_le): (Vec<u8>, Vec<u8>)|
         -> wasmtime::Result<(Result<(), String>,)> {
            ensure_v11(&store)?;
            guard_fixed_slice(&mut store, &bucket_id, "bucket-id")?;
            guard_fixed_slice(&mut store, &value_le, "value-le")?;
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
                .ok_or_else(|| wasmtime::Error::msg("missing ContractCallState"))?;
            match st.overlay.release_bucket_to_free(bid, value) {
                Ok(()) => Ok((Ok(()),)),
                Err(e) => Ok((Err(e.to_string()),)),
            }
        },
    )?;

    // 15. rebalance-buckets-batch(ops) -> result<_, string>
    inst.func_wrap(
        "rebalance-buckets-batch",
        |mut store, (ops,): (Vec<WitRebalanceOp>,)| -> wasmtime::Result<(Result<(), String>,)> {
            ensure_v11(&store)?;
            if ops.len() > MAX_REBALANCE_OPS {
                // `[VM-AUD-05]` Charge for the lifted `Vec<WitRebalanceOp>` struct footprint too!
                let extra_bytes: usize = ops
                    .len()
                    .saturating_mul(std::mem::size_of::<WitRebalanceOp>())
                    .saturating_add(
                        ops.iter()
                            .map(|o| o.bucket_id.len().saturating_add(o.delta_le.len()))
                            .fold(0usize, usize::saturating_add),
                    );
                consume_host_fuel(
                    &mut store,
                    FUEL_CUSTODY_REBALANCE_BASE.saturating_add(copy_fuel(extra_bytes)),
                )?;
                return Err(wasmtime::Error::msg(format!(
                    "rebalance-buckets-batch op count {} exceeds MAX_REBALANCE_OPS ({MAX_REBALANCE_OPS})",
                    ops.len()
                )));
            }
            for op in &ops {
                guard_fixed_slice(&mut store, &op.bucket_id, "op.bucket-id")?;
                guard_fixed_slice(&mut store, &op.delta_le, "op.delta-le")?;
            }
            let fuel = FUEL_CUSTODY_REBALANCE_BASE
                .saturating_add((ops.len() as u64).saturating_mul(FUEL_CUSTODY_REBALANCE_PER_OP));
            consume_host_fuel(&mut store, fuel)?;
            let mut parsed = Vec::with_capacity(ops.len());
            for op in ops {
                let bid = match parse_bytes32(&op.bucket_id, "op.bucket-id") {
                    Ok(v) => v,
                    Err(e) => return Ok((Err(e),)),
                };
                let delta = match parse_u128_le(&op.delta_le, "op.delta-le") {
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
                .ok_or_else(|| wasmtime::Error::msg("missing ContractCallState"))?;
            let h = st.ctx.block_height;
            match st.overlay.rebalance_buckets_batch(&parsed, h) {
                Ok(()) => Ok((Ok(()),)),
                Err(e) => Ok((Err(e.to_string()),)),
            }
        },
    )?;

    // 16. close-bucket(bucket-id) -> result<_, string>
    inst.func_wrap(
        "close-bucket",
        |mut store, (bucket_id,): (Vec<u8>,)| -> wasmtime::Result<(Result<(), String>,)> {
            ensure_v11(&store)?;
            guard_fixed_slice(&mut store, &bucket_id, "bucket-id")?;
            consume_host_fuel(&mut store, FUEL_CUSTODY_MUTATE)?;
            let bid = match parse_bytes32(&bucket_id, "bucket-id") {
                Ok(v) => v,
                Err(e) => return Ok((Err(e),)),
            };
            let st = store
                .data_mut()
                .get_extension_mut::<ContractCallState>()
                .ok_or_else(|| wasmtime::Error::msg("missing ContractCallState"))?;
            match st.overlay.close_bucket(bid) {
                Ok(()) => Ok((Ok(()),)),
                Err(e) => Ok((Err(e.to_string()),)),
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
            ensure_v11(&store)?;
            guard_fixed_slice(&mut store, &bucket_id, "bucket-id")?;
            guard_fixed_slice(&mut store, &owner_id, "owner-id")?;
            guard_fixed_slice(&mut store, &beneficiary_id, "beneficiary-id")?;
            guard_fixed_slice(&mut store, &amount_le, "amount-le")?;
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
                .ok_or_else(|| wasmtime::Error::msg("missing ContractCallState"))?;
            let h = st.ctx.block_height;
            match st
                .overlay
                .recycle_bucket(bid, oid, ben, amt, acceptance_expiry, h)
            {
                Ok(ep) => Ok((Ok(ep),)),
                Err(e) => Ok((Err(e.to_string()),)),
            }
        },
    )?;

    Ok(())
}
