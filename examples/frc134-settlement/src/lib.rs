//! Reference `FRC-134` Decentralised Service Settlement & Credit Routing contract
//! built on `FIP-115` General Shielded Custody (`fort:contract/contract-custody@0.1.0`).
//!
//! Strictly `no_std`, integer-only (zero floating-point ops), `FIP-4` 4-byte SHA3-256
//! selectors + Protocol V12 reserved `0x00000000` creator-only `init()` + `FRC-165`.
#![no_std]
extern crate alloc;

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;

#[repr(align(16))]
struct BumpAlloc {
    buf: UnsafeCell<[u8; 256 * 1024]>,
    pos: UnsafeCell<usize>,
}
unsafe impl Sync for BumpAlloc {}

#[global_allocator]
static ALLOC: BumpAlloc = BumpAlloc {
    buf: UnsafeCell::new([0u8; 256 * 1024]),
    pos: UnsafeCell::new(0),
};

unsafe impl GlobalAlloc for BumpAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let p = self.pos.get();
        let align = layout.align().max(8);
        let start = (*p).saturating_add(align - 1) & !(align - 1);
        let end = start.saturating_add(layout.size());
        if end > 256 * 1024 {
            return core::ptr::null_mut();
        }
        *p = end;
        (self.buf.get() as *mut u8).add(start)
    }
    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {}
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}

#[no_mangle]
pub unsafe extern "C" fn cabi_realloc(
    old_ptr: *mut u8,
    old_len: usize,
    align: usize,
    new_len: usize,
) -> *mut u8 {
    let eff_align = align.max(1);
    if !eff_align.is_power_of_two() {
        core::arch::wasm32::unreachable();
    }
    let layout = Layout::from_size_align_unchecked(new_len.max(1), eff_align);
    let new_ptr = ALLOC.alloc(layout);
    if new_ptr.is_null() {
        core::arch::wasm32::unreachable();
    }
    if !old_ptr.is_null() && old_len > 0 {
        core::ptr::copy_nonoverlapping(old_ptr, new_ptr, old_len.min(new_len));
    }
    new_ptr
}

wit_bindgen::generate!({
    path: "../../wit",
    world: "fort:contract/contract-custody@0.1.0",
    generate_all,
});

use solid::chain_ctx::context;
use solid::chain_ctx::custody::{self, SealedNoteEnvelope};
use solid::chain_state::slots;
use solid::crypto_pq::primitives;

// Canonical Protocol V12 + FRC-165 + FRC-134 FIP-4 4-byte selectors.
const SEL_INIT: [u8; 4] = [0x00, 0x00, 0x00, 0x00];
const SEL_SUPPORTS_INTERFACE: [u8; 4] = [0x80, 0xad, 0xa4, 0x1b];
const IFRC165_ID: [u8; 4] = [0x80, 0xad, 0xa4, 0x1b];
const IFRC134_ID: [u8; 4] = [0x23, 0x51, 0x69, 0xae];

const SEL_REGISTER_KEY: [u8; 4] = [0x90, 0x99, 0xf5, 0x19];
const SEL_CREATE_VAULT: [u8; 4] = [0x91, 0xb5, 0xb0, 0x42];
const SEL_DEPOSIT_VAULT: [u8; 4] = [0xe0, 0xcc, 0x90, 0x9b];
const SEL_REQUEST_WITHDRAW: [u8; 4] = [0xeb, 0x99, 0xcf, 0x94];
const SEL_FINALIZE_WITHDRAW: [u8; 4] = [0x47, 0x27, 0x19, 0xbd];
const SEL_OPEN_BUCKET: [u8; 4] = [0x37, 0xc1, 0xee, 0xd0];
const SEL_REGISTER_CLAIM: [u8; 4] = [0x11, 0xa0, 0x58, 0xfc];
const SEL_VETO_TICKET: [u8; 4] = [0xdb, 0xa9, 0xe9, 0x67];
const SEL_RECLAIM_EXPIRED: [u8; 4] = [0xd4, 0xe0, 0x2c, 0xb1];

const ML_DSA_65_PK_LEN: usize = 1952;
const ML_DSA_65_SIG_LEN: usize = 3309;
const TICKET_PREIMAGE_LEN: usize = 286;
const MIN_GRACE_BLOCKS: u64 = 2;
const DEFAULT_CHAIN_ID: u64 = 4314;

fn slot_const(id: u8) -> [u8; 32] {
    let mut s = [0u8; 32];
    s[31] = id;
    s
}

const SLOT_INIT: u8 = 1;
const SLOT_CREATOR: u8 = 2;
const SLOT_CHAIN_ID: u8 = 3;
const SLOT_GENESIS_HASH: u8 = 4;
const SLOT_KEYS: u8 = 10;
const SLOT_VAULT_OWNER: u8 = 20;
const SLOT_VAULT_TICKET: u8 = 21;
const SLOT_VAULT_BAL: u8 = 22;
const SLOT_VAULT_META: u8 = 23;
const SLOT_BUCKET_OWNER: u8 = 30;
const SLOT_BUCKET_BEN: u8 = 31;
const SLOT_BUCKET_META: u8 = 32;
const SLOT_VETOED: u8 = 40;
const SLOT_CONSUMED_CLAIMS: u8 = 41;

fn is_zero32(b: &[u8]) -> bool {
    b.len() != 32 || b.iter().all(|&x| x == 0)
}

fn eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    let mut i = 0usize;
    while i < a.len() {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}

fn read_slice<'a>(inp: &'a [u8], off: &mut usize, n: usize) -> Result<&'a [u8], String> {
    let end = off.checked_add(n).ok_or("input overflow")?;
    if end > inp.len() {
        return Err("truncated input".into());
    }
    let s = &inp[*off..end];
    *off = end;
    Ok(s)
}

fn read_u16(inp: &[u8], off: &mut usize) -> Result<u16, String> {
    let b = read_slice(inp, off, 2)?;
    Ok(u16::from_le_bytes([b[0], b[1]]))
}

fn read_u64(inp: &[u8], off: &mut usize) -> Result<u64, String> {
    let b = read_slice(inp, off, 8)?;
    Ok(u64::from_le_bytes(b.try_into().unwrap()))
}

fn read_u128(inp: &[u8], off: &mut usize) -> Result<u128, String> {
    let b = read_slice(inp, off, 16)?;
    Ok(u128::from_le_bytes(b.try_into().unwrap()))
}

fn read_bytes_prefixed<'a>(inp: &'a [u8], off: &mut usize) -> Result<&'a [u8], String> {
    let len = read_u16(inp, off)? as usize;
    read_slice(inp, off, len)
}

fn read_sealed_envelope(inp: &[u8], off: &mut usize) -> Result<SealedNoteEnvelope, String> {
    let spend_pk = read_slice(inp, off, 32)?.to_vec();
    let blinding = read_slice(inp, off, 32)?.to_vec();
    let kem_len = read_u16(inp, off)? as usize;
    let kem_ciphertext = read_slice(inp, off, kem_len)?.to_vec();
    let aead_len = read_u16(inp, off)? as usize;
    let aead_ciphertext = read_slice(inp, off, aead_len)?.to_vec();
    Ok(SealedNoteEnvelope {
        spend_pk,
        blinding,
        kem_ciphertext,
        aead_ciphertext,
    })
}

fn pack_u128_pair(a: u128, b: u128) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0..16].copy_from_slice(&a.to_le_bytes());
    out[16..32].copy_from_slice(&b.to_le_bytes());
    out
}

fn unpack_u128_pair(slot: &[u8]) -> (u128, u128) {
    if slot.len() < 32 {
        return (0, 0);
    }
    let a = u128::from_le_bytes(slot[0..16].try_into().unwrap());
    let b = u128::from_le_bytes(slot[16..32].try_into().unwrap());
    (a, b)
}

fn pack_u64_quad(a: u64, b: u64, c: u64, d: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&a.to_le_bytes());
    out[8..16].copy_from_slice(&b.to_le_bytes());
    out[16..24].copy_from_slice(&c.to_le_bytes());
    out[24..32].copy_from_slice(&d.to_le_bytes());
    out
}

fn unpack_u64_quad(slot: &[u8]) -> (u64, u64, u64, u64) {
    if slot.len() < 32 {
        return (0, 0, 0, 0);
    }
    (
        u64::from_le_bytes(slot[0..8].try_into().unwrap()),
        u64::from_le_bytes(slot[8..16].try_into().unwrap()),
        u64::from_le_bytes(slot[16..24].try_into().unwrap()),
        u64::from_le_bytes(slot[24..32].try_into().unwrap()),
    )
}

fn require_initialized() -> Result<(), String> {
    let init = slots::load(&slot_const(SLOT_INIT));
    if init.len() != 32 || init[31] != 1 {
        return Err("FRC-134 settlement contract not initialized".into());
    }
    Ok(())
}

fn load_chain_domain() -> ([u8; 8], Vec<u8>) {
    let cid_slot = slots::load(&slot_const(SLOT_CHAIN_ID));
    let mut cid_le = [0u8; 8];
    if cid_slot.len() >= 8 {
        cid_le.copy_from_slice(&cid_slot[0..8]);
    }
    let genesis = slots::load(&slot_const(SLOT_GENESIS_HASH));
    (cid_le, genesis)
}

fn load_registered_key(pk_hash: &[u8]) -> Result<Vec<u8>, String> {
    let kslot = slots::mapping_slot(pk_hash, &slot_const(SLOT_KEYS));
    let pk = slots::load_bytes(&kslot);
    if pk.len() != ML_DSA_65_PK_LEN {
        return Err("key not registered in FRC-134 registry".into());
    }
    Ok(pk)
}

fn hash_with_domain(domain: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut len = domain.len();
    for p in parts {
        len += p.len();
    }
    let mut buf = Vec::with_capacity(len);
    buf.extend_from_slice(domain);
    for p in parts {
        buf.extend_from_slice(p);
    }
    primitives::sha3256(&buf)
}

struct Frc134Settlement;

impl Guest for Frc134Settlement {
    fn execute(input: Vec<u8>) -> Result<Vec<u8>, String> {
        if input.len() < 4 {
            return Err("missing 4-byte FIP-4 selector".into());
        }
        let sel: [u8; 4] = [input[0], input[1], input[2], input[3]];
        let mut off = 4usize;

        match sel {
            // Protocol V12 reserved creator-only one-time init([chain_id_le(8), genesis_hash(32)])
            SEL_INIT => {
                let init = slots::load(&slot_const(SLOT_INIT));
                if init.len() == 32 && init[31] == 1 {
                    return Err("already initialized".into());
                }
                let (chain_id, genesis_hash) = if input.len() == 4 {
                    let cid = DEFAULT_CHAIN_ID;
                    let gen = hash_with_domain(b"fort:genesis:v1:", &[&cid.to_le_bytes()]);
                    (cid, gen)
                } else {
                    let cid = read_u64(&input, &mut off)?;
                    let gen = read_slice(&input, &mut off, 32)?.to_vec();
                    (cid, gen)
                };
                let mut one = [0u8; 32];
                one[31] = 1;
                slots::store(&slot_const(SLOT_INIT), &one);
                let mut cid_slot = [0u8; 32];
                cid_slot[0..8].copy_from_slice(&chain_id.to_le_bytes());
                slots::store(&slot_const(SLOT_CHAIN_ID), &cid_slot);
                slots::store(&slot_const(SLOT_GENESIS_HASH), &genesis_hash);
                let caller = context::caller_tag();
                if caller.len() == 32 {
                    slots::store(&slot_const(SLOT_CREATOR), &caller);
                }
                let mut ev = Vec::with_capacity(36);
                ev.extend_from_slice(b"INIT");
                ev.extend_from_slice(&caller);
                slots::emit_event(&ev);
                Ok(vec![1])
            }

            // FRC-165 supportsInterface(bytes4)
            SEL_SUPPORTS_INTERFACE => {
                let iid = read_slice(&input, &mut off, 4)?;
                let supported = iid == IFRC165_ID || iid == IFRC134_ID;
                Ok(vec![u8::from(supported)])
            }

            // registerKey(bytes pk) -> bytes32 pk_hash
            SEL_REGISTER_KEY => {
                require_initialized()?;
                let pk = if input.len() == 4 + ML_DSA_65_PK_LEN {
                    read_slice(&input, &mut off, ML_DSA_65_PK_LEN)?
                } else {
                    read_bytes_prefixed(&input, &mut off)?
                };
                if pk.len() != ML_DSA_65_PK_LEN {
                    return Err("ML-DSA-65 public key must be 1952 bytes".into());
                }
                let pk_hash = hash_with_domain(b"fort:frc134:pk:v1:", &[pk]);
                let kslot = slots::mapping_slot(&pk_hash, &slot_const(SLOT_KEYS));
                if slots::load_bytes(&kslot).is_empty() {
                    slots::store_bytes(&kslot, pk);
                    let mut ev = Vec::with_capacity(36);
                    ev.extend_from_slice(b"KEYR");
                    ev.extend_from_slice(&pk_hash);
                    slots::emit_event(&ev);
                }
                Ok(pk_hash)
            }

            // createVault(bytes32 vaultId, bytes32 ownerPkHash, bytes32 ticketPkHash, u64 withdrawalDelay, uint128 bondAmount)
            SEL_CREATE_VAULT => {
                require_initialized()?;
                let vault_id = read_slice(&input, &mut off, 32)?;
                let owner_pk_hash = read_slice(&input, &mut off, 32)?;
                let ticket_pk_hash = read_slice(&input, &mut off, 32)?;
                let withdrawal_delay = read_u64(&input, &mut off)?;
                let bond_amount = read_u128(&input, &mut off)?;
                // `[FRC134-H02]` Bound withdrawal delay to <= 2,016,000 blocks (~7 days) preventing u64::MAX permanent lockup!
                const MAX_WITHDRAWAL_DELAY: u64 = 2_016_000;
                if withdrawal_delay > MAX_WITHDRAWAL_DELAY {
                    return Err("withdrawalDelay exceeds maximum (2,016,000 blocks)".into());
                }

                let oslot = slots::mapping_slot(vault_id, &slot_const(SLOT_VAULT_OWNER));
                if !is_zero32(&slots::load(&oslot)) {
                    return Err("vault already exists".into());
                }
                let _ = load_registered_key(owner_pk_hash)?;
                let _ = load_registered_key(ticket_pk_hash)?;

                let accepted = if context::disclosed_value_le().is_some() {
                    let b = custody::accept_custody()?;
                    if b.len() != 16 {
                        return Err("invalid custody return".into());
                    }
                    u128::from_le_bytes(b.try_into().unwrap())
                } else {
                    0u128
                };
                if accepted < bond_amount {
                    return Err("attached custody below required bondAmount".into());
                }

                slots::store(&oslot, owner_pk_hash);
                let tslot = slots::mapping_slot(vault_id, &slot_const(SLOT_VAULT_TICKET));
                slots::store(&tslot, ticket_pk_hash);
                let bslot = slots::mapping_slot(vault_id, &slot_const(SLOT_VAULT_BAL));
                slots::store(&bslot, &pack_u128_pair(accepted, bond_amount));
                let mslot = slots::mapping_slot(vault_id, &slot_const(SLOT_VAULT_META));
                slots::store(&mslot, &pack_u64_quad(withdrawal_delay, 0, 1, 0));

                let mut ev = Vec::with_capacity(52);
                ev.extend_from_slice(b"VCRT");
                ev.extend_from_slice(vault_id);
                ev.extend_from_slice(&accepted.to_le_bytes());
                slots::emit_event(&ev);
                Ok(vault_id.to_vec())
            }

            // depositVault(bytes32 vaultId) -> uint128 newBalance
            SEL_DEPOSIT_VAULT => {
                require_initialized()?;
                let vault_id = read_slice(&input, &mut off, 32)?;
                let oslot = slots::mapping_slot(vault_id, &slot_const(SLOT_VAULT_OWNER));
                if is_zero32(&slots::load(&oslot)) {
                    return Err("vault does not exist".into());
                }
                let b = custody::accept_custody()?;
                if b.len() != 16 {
                    return Err("invalid custody return".into());
                }
                let added = u128::from_le_bytes(b.try_into().unwrap());
                if added == 0 {
                    return Err("zero deposit".into());
                }
                let bslot = slots::mapping_slot(vault_id, &slot_const(SLOT_VAULT_BAL));
                let (bal, bond) = unpack_u128_pair(&slots::load(&bslot));
                let new_bal = bal.checked_add(added).ok_or("vault balance overflow")?;
                slots::store(&bslot, &pack_u128_pair(new_bal, bond));
                Ok(new_bal.to_le_bytes().to_vec())
            }

            // requestWithdraw(bytes32 vaultId) (+ trailing u16-prefixed owner ML-DSA-65 sig) -> u64 unlockHeight
            SEL_REQUEST_WITHDRAW => {
                require_initialized()?;
                let vault_id = read_slice(&input, &mut off, 32)?;
                let oslot = slots::mapping_slot(vault_id, &slot_const(SLOT_VAULT_OWNER));
                let owner_pk_hash = slots::load(&oslot);
                if is_zero32(&owner_pk_hash) {
                    return Err("vault does not exist".into());
                }
                let mslot = slots::mapping_slot(vault_id, &slot_const(SLOT_VAULT_META));
                let (delay, prev_unlock, epoch, _) = unpack_u64_quad(&slots::load(&mslot));
                if prev_unlock != 0 {
                    return Err("withdrawal already pending".into());
                }
                let sig = read_bytes_prefixed(&input, &mut off)?;
                if sig.len() != ML_DSA_65_SIG_LEN {
                    return Err("ML-DSA-65 signature required for requestWithdraw".into());
                }
                let owner_pk = load_registered_key(&owner_pk_hash)?;
                let (cid_le, genesis) = load_chain_domain();
                let caddr = context::contract_address();
                let digest = hash_with_domain(
                    b"fort:frc134:sig:withdraw:v1:",
                    &[&cid_le, &genesis, &caddr, vault_id, &epoch.to_le_bytes()],
                );
                if !primitives::mldsa65_verify(&owner_pk, &digest, sig) {
                    return Err("invalid owner ML-DSA-65 signature".into());
                }
                let unlock_h = context::block_height().saturating_add(delay).max(1);
                let next_epoch = epoch.checked_add(1).ok_or("vault epoch overflow")?;
                slots::store(&mslot, &pack_u64_quad(delay, unlock_h, next_epoch, 0));
                Ok(unlock_h.to_le_bytes().to_vec())
            }

            // finalizeWithdraw(bytes32 vaultId, bytes ownerSigAndAmountAndSealedEnv) -> uint128 withdrawnAmount
            SEL_FINALIZE_WITHDRAW => {
                require_initialized()?;
                let vault_id = read_slice(&input, &mut off, 32)?;
                let payload = read_bytes_prefixed(&input, &mut off)?;
                if payload.len() <= ML_DSA_65_SIG_LEN + 16 {
                    return Err("owner signature, expected amount, and sealed envelope required".into());
                }
                let owner_sig = &payload[..ML_DSA_65_SIG_LEN];
                let expected_amt = u128::from_le_bytes(
                    payload[ML_DSA_65_SIG_LEN..ML_DSA_65_SIG_LEN + 16]
                        .try_into()
                        .unwrap(),
                );
                let env_bytes = &payload[ML_DSA_65_SIG_LEN + 16..];

                let oslot = slots::mapping_slot(vault_id, &slot_const(SLOT_VAULT_OWNER));
                let owner_pk_hash = slots::load(&oslot);
                if is_zero32(&owner_pk_hash) {
                    return Err("vault does not exist".into());
                }
                let mslot = slots::mapping_slot(vault_id, &slot_const(SLOT_VAULT_META));
                let (delay, unlock_h, epoch, _) = unpack_u64_quad(&slots::load(&mslot));
                if unlock_h == 0 || context::block_height() < unlock_h {
                    return Err("vault withdrawal delay not elapsed".into());
                }
                let bslot = slots::mapping_slot(vault_id, &slot_const(SLOT_VAULT_BAL));
                let (bal, bond) = unpack_u128_pair(&slots::load(&bslot));
                // `[FRC134-H01]` Allow withdrawing `expected_amt <= bal` so 1-wei `depositVault`
                // front-running can NEVER permanently DoS `finalizeWithdraw`!
                if expected_amt == 0 || expected_amt > bal {
                    return Err("invalid expectedAmount for finalizeWithdraw".into());
                }

                let owner_pk = load_registered_key(&owner_pk_hash)?;
                let (cid_le, genesis) = load_chain_domain();
                let caddr = context::contract_address();
                let env_hash = primitives::sha3256(env_bytes);
                let digest = hash_with_domain(
                    b"fort:frc134:sig:finalize-withdraw:v1:",
                    &[
                        &cid_le,
                        &genesis,
                        &caddr,
                        vault_id,
                        &epoch.to_le_bytes(),
                        &expected_amt.to_le_bytes(),
                        &env_hash,
                    ],
                );
                if !primitives::mldsa65_verify(&owner_pk, &digest, owner_sig) {
                    return Err("invalid owner ML-DSA-65 signature for finalizeWithdraw".into());
                }

                let mut eoff = 0usize;
                let env = read_sealed_envelope(env_bytes, &mut eoff)?;
                if eoff != env_bytes.len() {
                    return Err("trailing bytes in sealed envelope".into());
                }
                let remaining_bal = bal.checked_sub(expected_amt).ok_or("vault underflow")?;
                let next_bond = if remaining_bal == 0 { 0 } else { bond };
                let next_epoch = epoch.checked_add(1).ok_or("vault epoch overflow")?;
                slots::store(&bslot, &pack_u128_pair(remaining_bal, next_bond));
                slots::store(&mslot, &pack_u64_quad(delay, 0, next_epoch, 0));
                let _ = custody::emit_sealed_output(&expected_amt.to_le_bytes(), &env)?;
                Ok(expected_amt.to_le_bytes().to_vec())
            }

            // openBucket(bytes32 bucketId, bytes32 ownerPkHash, bytes32 beneficiaryPkHash, uint128 amount, u64 acceptanceExpiry, u64 graceBlocks) -> u64 epoch
            SEL_OPEN_BUCKET => {
                require_initialized()?;
                let bucket_id = read_slice(&input, &mut off, 32)?;
                let owner_pk_hash = read_slice(&input, &mut off, 32)?;
                let beneficiary_pk_hash = read_slice(&input, &mut off, 32)?;
                let amount = read_u128(&input, &mut off)?;
                let acceptance_expiry = read_u64(&input, &mut off)?;
                let grace_blocks = read_u64(&input, &mut off)?;

                if amount == 0 {
                    return Err("bucket amount must be > 0".into());
                }
                // `[FRC134-M01]` Enforce upper bound on graceBlocks (< MAX_EXTENSION_WINDOW) and checked_add!
                const MAX_GRACE_BLOCKS: u64 = 1_008_000;
                if grace_blocks < MIN_GRACE_BLOCKS || grace_blocks > MAX_GRACE_BLOCKS {
                    return Err("graceBlocks out of allowed range [2, 1_008_000]".into());
                }
                if acceptance_expiry.checked_add(grace_blocks).is_none() {
                    return Err("acceptanceExpiry + graceBlocks overflow".into());
                }
                if acceptance_expiry <= context::block_height() {
                    return Err("acceptanceExpiry must be in the future".into());
                }
                let _ = load_registered_key(owner_pk_hash)?;
                let _ = load_registered_key(beneficiary_pk_hash)?;

                let accepted_bytes = custody::accept_custody()?;
                if accepted_bytes.len() != 16 {
                    return Err("invalid custody return".into());
                }
                let accepted = u128::from_le_bytes(accepted_bytes.try_into().unwrap());
                if accepted != amount {
                    return Err("attached custody must equal bucket amount".into());
                }

                let owner_cm = hash_with_domain(b"fort:frc134:owner:v1:", &[bucket_id, owner_pk_hash]);
                let ben_cm = hash_with_domain(
                    b"fort:frc134:beneficiary:v1:",
                    &[bucket_id, beneficiary_pk_hash],
                );
                let epoch = custody::reserve_bucket(
                    bucket_id,
                    &owner_cm,
                    &ben_cm,
                    &amount.to_le_bytes(),
                    acceptance_expiry,
                )?;

                let oslot = slots::mapping_slot(bucket_id, &slot_const(SLOT_BUCKET_OWNER));
                slots::store(&oslot, owner_pk_hash);
                let bslot = slots::mapping_slot(bucket_id, &slot_const(SLOT_BUCKET_BEN));
                slots::store(&bslot, beneficiary_pk_hash);
                // word 0 = grace_blocks, word 1 = epoch, word 2 = acceptance_expiry, word 3 = reclaim_nonce
                let mslot = slots::mapping_slot(bucket_id, &slot_const(SLOT_BUCKET_META));
                slots::store(&mslot, &pack_u64_quad(grace_blocks, epoch, acceptance_expiry, 0));

                let mut ev = Vec::with_capacity(60);
                ev.extend_from_slice(b"BKOP");
                ev.extend_from_slice(bucket_id);
                ev.extend_from_slice(&epoch.to_le_bytes());
                ev.extend_from_slice(&amount.to_le_bytes());
                slots::emit_event(&ev);
                Ok(epoch.to_le_bytes().to_vec())
            }

            // registerClaim(bytes32 bucketId, u64 epoch, u64 ticketCount, uint128 totalAmount, u64 maxClaimEligibleHeight, bytes beneficiarySig)
            SEL_REGISTER_CLAIM => {
                require_initialized()?;
                let bucket_id = read_slice(&input, &mut off, 32)?;
                let epoch = read_u64(&input, &mut off)?;
                let ticket_count = read_u64(&input, &mut off)?;
                let total_amount = read_u128(&input, &mut off)?;
                let max_claim_h = read_u64(&input, &mut off)?;
                let sig = read_bytes_prefixed(&input, &mut off)?;

                if ticket_count == 0 || total_amount == 0 {
                    return Err("claim ticketCount and totalAmount must be > 0".into());
                }
                if sig.len() != ML_DSA_65_SIG_LEN {
                    return Err("invalid ML-DSA-65 signature length".into());
                }
                let bslot = slots::mapping_slot(bucket_id, &slot_const(SLOT_BUCKET_BEN));
                let ben_pk_hash = slots::load(&bslot);
                if is_zero32(&ben_pk_hash) {
                    return Err("bucket not registered in FRC-134".into());
                }
                let mslot = slots::mapping_slot(bucket_id, &slot_const(SLOT_BUCKET_META));
                let (grace_blocks, stored_epoch, _, _) = unpack_u64_quad(&slots::load(&mslot));
                if stored_epoch != epoch {
                    return Err("bucket epoch mismatch".into());
                }
                let info = custody::get_bucket(bucket_id).ok_or("FIP-115 bucket missing")?;
                let grace_deadline = info.acceptance_expiry.saturating_add(grace_blocks);
                if context::block_height() >= grace_deadline {
                    return Err("past acceptance_expiry + delta_encumber_grace window".into());
                }

                let ben_pk = load_registered_key(&ben_pk_hash)?;
                let (cid_le, genesis) = load_chain_domain();
                let caddr = context::contract_address();
                let digest = hash_with_domain(
                    b"fort:frc134:sig:claim:v1:",
                    &[
                        &cid_le,
                        &genesis,
                        &caddr,
                        bucket_id,
                        &epoch.to_le_bytes(),
                        &ticket_count.to_le_bytes(),
                        &total_amount.to_le_bytes(),
                        &max_claim_h.to_le_bytes(),
                    ],
                );
                // Block replay of an already-applied registerClaim digest (encumber_bucket is additive!).
                let cslot = slots::mapping_slot(&digest, &slot_const(SLOT_CONSUMED_CLAIMS));
                let used = slots::load(&cslot);
                if used.len() == 32 && used[31] != 0 {
                    return Err("registerClaim digest already consumed".into());
                }
                if !primitives::mldsa65_verify(&ben_pk, &digest, sig) {
                    return Err("invalid beneficiary ML-DSA-65 signature".into());
                }
                let mut one = [0u8; 32];
                one[31] = 1;
                slots::store(&cslot, &one);

                custody::encumber_bucket(bucket_id, &total_amount.to_le_bytes(), max_claim_h)?;
                Ok(vec![1])
            }

            // vetoTicket(bytes32 ticketId, bytes consumerVetoPk, bytes consumerVetoSig, bytes32 upstreamBucketId, bytes32 downstreamBucketId)
            // + trailing u16-prefixed canonical 286-byte `ticket_id` preimage binding `consumerVetoPk`, chain, contract, and veto deadline!
            SEL_VETO_TICKET => {
                require_initialized()?;
                let ticket_id = read_slice(&input, &mut off, 32)?;
                let consumer_pk = read_bytes_prefixed(&input, &mut off)?;
                let consumer_sig = read_bytes_prefixed(&input, &mut off)?;
                let upstream_bucket = read_slice(&input, &mut off, 32)?;
                let downstream_bucket = read_slice(&input, &mut off, 32)?;
                let preimage = read_bytes_prefixed(&input, &mut off)?;

                if consumer_pk.len() != ML_DSA_65_PK_LEN || consumer_sig.len() != ML_DSA_65_SIG_LEN {
                    return Err("invalid consumer ML-DSA-65 key or signature length".into());
                }
                if preimage.len() != TICKET_PREIMAGE_LEN {
                    return Err("canonical 286-byte ticket preimage required for vetoTicket".into());
                }
                let recomputed_tid = hash_with_domain(b"fort:frc134:ticket:v1:", &[preimage]);
                if !eq_bytes(&recomputed_tid, ticket_id) {
                    return Err("ticket preimage does not match ticketId".into());
                }
                let (cid_le, genesis) = load_chain_domain();
                let caddr = context::contract_address();
                if !eq_bytes(&preimage[0..8], &cid_le)
                    || !eq_bytes(&preimage[8..40], &genesis)
                    || !eq_bytes(&preimage[40..72], &caddr)
                {
                    return Err("ticket preimage chain/genesis/contract mismatch".into());
                }
                // `[FRC134-H03]` Bind upstream_bucket to canonical `source_id` (`preimage[73..105]`)
                // so a front-runner cannot spoof bucket IDs in the emitted VETO event!
                if !eq_bytes(&preimage[73..105], upstream_bucket) {
                    return Err("upstreamBucketId does not match ticket preimage source_id".into());
                }
                let committed_veto_pk_hash = &preimage[185..217];
                let supplied_pk_hash = hash_with_domain(b"fort:frc134:pk:v1:", &[consumer_pk]);
                if !eq_bytes(&supplied_pk_hash, committed_veto_pk_hash) {
                    return Err("consumerVetoPk does not match ticket consumer_veto_pk_hash".into());
                }
                let delivery_deadline = u64::from_le_bytes(preimage[249..257].try_into().unwrap());
                let satisfaction_blocks = u64::from_le_bytes(preimage[257..265].try_into().unwrap());
                let delta_relay_blocks = u64::from_le_bytes(preimage[265..273].try_into().unwrap());
                let max_veto_height = delivery_deadline
                    .saturating_add(satisfaction_blocks)
                    .saturating_add(delta_relay_blocks);
                if context::block_height() > max_veto_height {
                    return Err("past T_veto_router cutoff height".into());
                }

                let vslot = slots::mapping_slot(ticket_id, &slot_const(SLOT_VETOED));
                let cur = slots::load(&vslot);
                if cur.len() == 32 && cur[31] != 0 {
                    return Err("ticket already vetoed".into());
                }
                let digest = hash_with_domain(b"fort:frc134:sig:veto:v1:", &[ticket_id]);
                if !primitives::mldsa65_verify(consumer_pk, &digest, consumer_sig) {
                    return Err("invalid consumer veto ML-DSA-65 signature".into());
                }

                let mut marked = [0u8; 32];
                marked[31] = 1;
                slots::store(&vslot, &marked);

                let mut ev = Vec::with_capacity(100);
                ev.extend_from_slice(b"VETO");
                ev.extend_from_slice(ticket_id);
                ev.extend_from_slice(upstream_bucket);
                ev.extend_from_slice(downstream_bucket);
                slots::emit_event(&ev);
                Ok(vec![1])
            }

            // reclaimExpired(bytes32 bucketId, bytes ownerSigAndExpectedAmtAndSealedEnv) -> uint128 releasedAmount
            // Payload encodes: `owner_sig(3309 B) || expected_amount_u128_le(16 B) || sealed_envelope(bytes)`
            // Monotonic `reclaim_nonce` + exact `expected_amount == releasable` binding prevent replay & note mismatch!
            SEL_RECLAIM_EXPIRED => {
                require_initialized()?;
                let bucket_id = read_slice(&input, &mut off, 32)?;
                let payload = read_bytes_prefixed(&input, &mut off)?;
                if payload.len() < ML_DSA_65_SIG_LEN + 16 {
                    return Err("owner ML-DSA-65 signature and expectedAmount required for reclaimExpired".into());
                }
                let owner_sig = &payload[..ML_DSA_65_SIG_LEN];
                let expected_amt = u128::from_le_bytes(
                    payload[ML_DSA_65_SIG_LEN..ML_DSA_65_SIG_LEN + 16]
                        .try_into()
                        .unwrap(),
                );
                let env_bytes = &payload[ML_DSA_65_SIG_LEN + 16..];

                let oslot = slots::mapping_slot(bucket_id, &slot_const(SLOT_BUCKET_OWNER));
                let owner_pk_hash = slots::load(&oslot);
                if is_zero32(&owner_pk_hash) {
                    return Err("bucket not registered in FRC-134".into());
                }
                let mslot = slots::mapping_slot(bucket_id, &slot_const(SLOT_BUCKET_META));
                let (grace_blocks, stored_epoch, stored_expiry, reclaim_nonce) =
                    unpack_u64_quad(&slots::load(&mslot));
                let info = custody::get_bucket(bucket_id).ok_or("FIP-115 bucket missing")?;
                let now = context::block_height();
                let grace_deadline = info.acceptance_expiry.saturating_add(grace_blocks);
                if now < grace_deadline {
                    return Err("bucket still within acceptance_expiry + delta_encumber_grace".into());
                }

                let mut encumbered = u128::from_le_bytes(
                    info.encumbered_balance_le
                        .as_slice()
                        .try_into()
                        .map_err(|_| "invalid encumbered balance")?,
                );
                if encumbered > 0 && info.final_reclaim_height > 0 && now >= info.final_reclaim_height {
                    let _ = custody::expire_encumbrance(bucket_id)?;
                    encumbered = 0;
                }
                let balance = u128::from_le_bytes(
                    info.balance_le
                        .as_slice()
                        .try_into()
                        .map_err(|_| "invalid bucket balance")?,
                );
                let releasable = balance.saturating_sub(encumbered);
                if releasable != expected_amt {
                    return Err("releasable bucket balance does not match signed expectedAmount".into());
                }

                let owner_pk = load_registered_key(&owner_pk_hash)?;
                let (cid_le, genesis) = load_chain_domain();
                let caddr = context::contract_address();
                let env_hash = primitives::sha3256(env_bytes);
                let digest = hash_with_domain(
                    b"fort:frc134:sig:reclaim:v1:",
                    &[
                        &cid_le,
                        &genesis,
                        &caddr,
                        bucket_id,
                        &stored_epoch.to_le_bytes(),
                        &reclaim_nonce.to_le_bytes(),
                        &expected_amt.to_le_bytes(),
                        &env_hash,
                    ],
                );
                if !primitives::mldsa65_verify(&owner_pk, &digest, owner_sig) {
                    return Err("invalid owner ML-DSA-65 signature for reclaimExpired".into());
                }

                let next_nonce = reclaim_nonce.checked_add(1).ok_or("reclaim nonce overflow")?;
                slots::store(
                    &mslot,
                    &pack_u64_quad(grace_blocks, stored_epoch, stored_expiry, next_nonce),
                );

                if releasable > 0 {
                    if env_bytes.is_empty() {
                        return Err("sealed payout envelope required when releasable > 0".into());
                    }
                    let mut eoff = 0usize;
                    let env = read_sealed_envelope(env_bytes, &mut eoff)?;
                    custody::release_bucket_to_free(bucket_id, &releasable.to_le_bytes())?;
                    let _ = custody::emit_sealed_output(&releasable.to_le_bytes(), &env)?;
                }
                if encumbered == 0 && balance == releasable {
                    let _ = custody::close_bucket(bucket_id);
                }
                Ok(releasable.to_le_bytes().to_vec())
            }

            _ => Err("unknown FRC-134 selector".into()),
        }
    }
}

export!(Frc134Settlement);
