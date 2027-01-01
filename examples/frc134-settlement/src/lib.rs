//! Reference `FRC-134` Decentralised Service Settlement & Credit Routing contract
//! built on `FIP-115` General Shielded Custody (`fort:contract/contract-custody@0.1.0`).
//!
//! Strictly `no_std`, integer-only (zero floating-point ops), full 16-method `IFRC134Settlement`
//! dispatch with canonical `FIP-4` 4-byte SHA3-256 selectors + Protocol V12 reserved `0x00000000`
//! creator-only `init()` + `FRC-165` (`IFRC134_ID = 0xb198c790`).
#![cfg_attr(not(test), no_std)]
extern crate alloc;

#[cfg(not(test))]
use alloc::string::String;
#[cfg(not(test))]
use alloc::vec;
#[cfg(not(test))]
use alloc::vec::Vec;
#[cfg(not(test))]
use core::alloc::{GlobalAlloc, Layout};
#[cfg(not(test))]
use core::cell::UnsafeCell;

#[cfg(test)]
use std::{string::String, vec, vec::Vec};

#[cfg(not(test))]
#[repr(align(16))]
struct BumpAlloc {
    buf: UnsafeCell<[u8; 256 * 1024]>,
    pos: UnsafeCell<usize>,
}
#[cfg(not(test))]
const _: () = assert!(core::mem::align_of::<BumpAlloc>() >= 16);
#[cfg(not(test))]
unsafe impl Sync for BumpAlloc {}

#[cfg(not(test))]
#[global_allocator]
static ALLOC: BumpAlloc = BumpAlloc {
    buf: UnsafeCell::new([0u8; 256 * 1024]),
    pos: UnsafeCell::new(0),
};

#[cfg(not(test))]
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

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}

#[cfg(not(test))]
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

#[cfg(not(test))]
wit_bindgen::generate!({
    path: "../../wit",
    world: "fort:contract/contract-custody@0.1.0",
    generate_all,
});

#[cfg(test)]
mod host_mock;

#[cfg(not(test))]
use solid::chain_ctx::context;
#[cfg(not(test))]
use solid::chain_ctx::custody::{self, RebalanceOp, SealedNoteEnvelope};
#[cfg(not(test))]
use solid::chain_state::slots;
#[cfg(not(test))]
use solid::crypto_pq::primitives;

#[cfg(test)]
use host_mock::solid::chain_ctx::context;
#[cfg(test)]
use host_mock::solid::chain_ctx::custody::{self, RebalanceOp, SealedNoteEnvelope};
#[cfg(test)]
use host_mock::solid::chain_state::slots;
#[cfg(test)]
use host_mock::solid::crypto_pq::primitives;
#[cfg(test)]
use host_mock::Guest;

type Res<T> = Result<T, &'static str>;

// Canonical Protocol V12 + FRC-165 + full 16-method FRC-134 FIP-4 4-byte selectors.
const SEL_INIT: [u8; 4] = [0x00, 0x00, 0x00, 0x00];
const SEL_SUPPORTS_INTERFACE: [u8; 4] = [0x80, 0xad, 0xa4, 0x1b];
const IFRC165_ID: [u8; 4] = [0x80, 0xad, 0xa4, 0x1b];

const SEL_REGISTER_KEY: [u8; 4] = [0x90, 0x99, 0xf5, 0x19];
const SEL_CREATE_VAULT: [u8; 4] = [0x91, 0xb5, 0xb0, 0x42];
const SEL_DEPOSIT_VAULT: [u8; 4] = [0xe0, 0xcc, 0x90, 0x9b];
const SEL_REQUEST_WITHDRAW: [u8; 4] = [0xeb, 0x99, 0xcf, 0x94];
const SEL_FINALIZE_WITHDRAW: [u8; 4] = [0x47, 0x27, 0x19, 0xbd];
const SEL_OPEN_BUCKET: [u8; 4] = [0x37, 0xc1, 0xee, 0xd0];
const SEL_RESIZE_BUCKET_COSIGNED: [u8; 4] = [0xf5, 0x68, 0x2a, 0x30];
const SEL_REBALANCE_BUCKETS: [u8; 4] = [0xa0, 0xfb, 0xf1, 0x57];
const SEL_REGISTER_CLAIM: [u8; 4] = [0x11, 0xa0, 0x58, 0xfc];
const SEL_SUBMIT_COMPLETION_CLAIM: [u8; 4] = [0x9b, 0xec, 0xdd, 0xb9];
const SEL_VETO_TICKET: [u8; 4] = [0xdb, 0xa9, 0xe9, 0x67];
const SEL_SETTLE_BATCH_TIER1: [u8; 4] = [0x67, 0x05, 0x90, 0x07];
const SEL_SETTLE_CHECKPOINT_TIER2: [u8; 4] = [0x12, 0x5e, 0x14, 0xd6];
const SEL_RECLAIM_EXPIRED: [u8; 4] = [0xd4, 0xe0, 0x2c, 0xb1];
const SEL_SLASH_EQUIVOCATION: [u8; 4] = [0x02, 0x15, 0x05, 0xc0];
const SEL_CLAIM_INSOLVENCY_PRO_RATA: [u8; 4] = [0x6c, 0xdf, 0x30, 0x4c];

const fn xor_selectors(list: &[[u8; 4]]) -> [u8; 4] {
    let mut out = [0u8; 4];
    let mut i = 0;
    while i < list.len() {
        out[0] ^= list[i][0];
        out[1] ^= list[i][1];
        out[2] ^= list[i][2];
        out[3] ^= list[i][3];
        i += 1;
    }
    out
}

/// Canonical full 16-method `IFRC134Settlement` interface ID (`0xb198c790`).
const IFRC134_ID: [u8; 4] = xor_selectors(&[
    SEL_REGISTER_KEY,
    SEL_CREATE_VAULT,
    SEL_DEPOSIT_VAULT,
    SEL_REQUEST_WITHDRAW,
    SEL_FINALIZE_WITHDRAW,
    SEL_OPEN_BUCKET,
    SEL_RESIZE_BUCKET_COSIGNED,
    SEL_REBALANCE_BUCKETS,
    SEL_REGISTER_CLAIM,
    SEL_SUBMIT_COMPLETION_CLAIM,
    SEL_VETO_TICKET,
    SEL_SETTLE_BATCH_TIER1,
    SEL_SETTLE_CHECKPOINT_TIER2,
    SEL_RECLAIM_EXPIRED,
    SEL_SLASH_EQUIVOCATION,
    SEL_CLAIM_INSOLVENCY_PRO_RATA,
]);
const _: () = assert!(
    IFRC134_ID[0] == 0xb1
        && IFRC134_ID[1] == 0x98
        && IFRC134_ID[2] == 0xc7
        && IFRC134_ID[3] == 0x90
);

const PK_LEN: usize = 1952;
const SIG_LEN: usize = 3309;
const PRE_LEN: usize = 286;
const HELD_LEN: usize = PRE_LEN + 16 + SIG_LEN;
const DACK_LEN: usize = 32 + 8 + PK_LEN + SIG_LEN;
const MIN_GRACE: u64 = 2;
const MAX_GRACE: u64 = 1_008_000;
const MAX_DELAY: u64 = 2_016_000;
const MIN_INSOLV_WINDOW: u64 = 10;
const MAX_REBAL: usize = 16;
const MAX_T1: usize = 64;
const DEFAULT_CHAIN_ID: u64 = 4314;
const FLAG_SLASHED: u64 = 1;

const SLOT_INIT: u8 = 1;
const SLOT_CREATOR: u8 = 2;
const SLOT_CHAIN_ID: u8 = 3;
const SLOT_GENESIS: u8 = 4;
const SLOT_KEYS: u8 = 10;
const SLOT_VAULT_OWNER: u8 = 20;
const SLOT_VAULT_TICKET: u8 = 21;
const SLOT_VAULT_BAL: u8 = 22;
const SLOT_VAULT_META: u8 = 23;
const SLOT_VAULT_WITHDRAW_NONCE: u8 = 24;
const SLOT_VAULT_INSOLV_WIN: u8 = 25;
const SLOT_VAULT_INSOLV_BAL: u8 = 26;
const SLOT_INSOLV_BEN_CLAIM: u8 = 27;
const SLOT_INSOLV_REG: u8 = 28;
const SLOT_VAULT_OPEN_H: u8 = 29;
const SLOT_BUCKET_OWNER: u8 = 30;
const SLOT_BUCKET_BEN: u8 = 31;
const SLOT_BUCKET_META: u8 = 32;
const SLOT_BUCKET_WM: u8 = 33;
const SLOT_BUCKET_T2: u8 = 34;
const SLOT_BUCKET_VETO_AMT: u8 = 35;
const SLOT_BUCKET_OPEN_H: u8 = 36;
const SLOT_BUCKET_T1_AMT: u8 = 37;
const SLOT_VETOED: u8 = 40;
const SLOT_CLAIMS: u8 = 41;
const SLOT_SETTLED: u8 = 42;
const SLOT_COMPLETION: u8 = 43;
const SLOT_REBAL_USED: u8 = 44;

#[inline(never)]
fn slot_const(id: u8) -> [u8; 32] {
    let mut s = [0u8; 32];
    s[31] = id;
    s
}

#[inline(never)]
fn map_load(ns: u8, key: &[u8]) -> Vec<u8> {
    let s = slots::mapping_slot(key, &slot_const(ns));
    slots::load(&s)
}

#[inline(never)]
fn map_store(ns: u8, key: &[u8], val: &[u8]) {
    let s = slots::mapping_slot(key, &slot_const(ns));
    slots::store(&s, val);
}

#[inline(never)]
fn is_zero32(b: &[u8]) -> bool {
    b.len() != 32 || b.iter().all(|&x| x == 0)
}

#[inline(never)]
fn eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut d = 0u8;
    let mut i = 0;
    while i < a.len() {
        d |= a[i] ^ b[i];
        i += 1;
    }
    d == 0
}

#[inline(never)]
fn require_end(inp: &[u8], off: usize) -> Res<()> {
    if off != inp.len() {
        return Err("trailing calldata");
    }
    Ok(())
}

#[inline(never)]
fn read_slice<'a>(inp: &'a [u8], off: &mut usize, n: usize) -> Res<&'a [u8]> {
    let end = off.checked_add(n).ok_or("overflow")?;
    if end > inp.len() {
        return Err("truncated");
    }
    let s = &inp[*off..end];
    *off = end;
    Ok(s)
}

#[inline(never)]
fn read_u8(inp: &[u8], off: &mut usize) -> Res<u8> {
    Ok(read_slice(inp, off, 1)?[0])
}

#[inline(never)]
fn read_u16(inp: &[u8], off: &mut usize) -> Res<u16> {
    let b = read_slice(inp, off, 2)?;
    Ok(u16::from_le_bytes([b[0], b[1]]))
}

#[inline(never)]
fn read_u64(inp: &[u8], off: &mut usize) -> Res<u64> {
    let b = read_slice(inp, off, 8)?;
    Ok(u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
}

#[inline(never)]
fn read_u128(inp: &[u8], off: &mut usize) -> Res<u128> {
    let b = read_slice(inp, off, 16)?;
    parse_u128(b)
}

#[inline(never)]
fn read_prefixed<'a>(inp: &'a [u8], off: &mut usize) -> Res<&'a [u8]> {
    let len = read_u16(inp, off)? as usize;
    read_slice(inp, off, len)
}

#[inline(never)]
fn parse_u128(b: &[u8]) -> Res<u128> {
    if b.len() != 16 {
        return Err("bad u128");
    }
    let mut a = [0u8; 16];
    a.copy_from_slice(b);
    Ok(u128::from_le_bytes(a))
}

#[inline(never)]
fn parse_u64_at(b: &[u8], off: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[off..off + 8]);
    u64::from_le_bytes(a)
}

#[inline(never)]
fn read_env_exact(env_bytes: &[u8]) -> Res<SealedNoteEnvelope> {
    let mut off = 0usize;
    let spend_pk = read_slice(env_bytes, &mut off, 32)?.to_vec();
    let blinding = read_slice(env_bytes, &mut off, 32)?.to_vec();
    let kem_ciphertext = read_prefixed(env_bytes, &mut off)?.to_vec();
    let aead_ciphertext = read_prefixed(env_bytes, &mut off)?.to_vec();
    if off != env_bytes.len() {
        return Err("trailing envelope bytes");
    }
    Ok(SealedNoteEnvelope {
        spend_pk,
        blinding,
        kem_ciphertext,
        aead_ciphertext,
    })
}

#[inline(never)]
fn pack_u128x2(a: u128, b: u128) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0..16].copy_from_slice(&a.to_le_bytes());
    out[16..32].copy_from_slice(&b.to_le_bytes());
    out
}

#[inline(never)]
fn unpack_u128x2(slot: &[u8]) -> (u128, u128) {
    if slot.len() < 32 {
        return (0, 0);
    }
    let mut a = [0u8; 16];
    let mut b = [0u8; 16];
    a.copy_from_slice(&slot[0..16]);
    b.copy_from_slice(&slot[16..32]);
    (u128::from_le_bytes(a), u128::from_le_bytes(b))
}

#[inline(never)]
fn pack_u64x4(a: u64, b: u64, c: u64, d: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&a.to_le_bytes());
    out[8..16].copy_from_slice(&b.to_le_bytes());
    out[16..24].copy_from_slice(&c.to_le_bytes());
    out[24..32].copy_from_slice(&d.to_le_bytes());
    out
}

#[inline(never)]
fn unpack_u64x4(slot: &[u8]) -> (u64, u64, u64, u64) {
    if slot.len() < 32 {
        return (0, 0, 0, 0);
    }
    (
        parse_u64_at(slot, 0),
        parse_u64_at(slot, 8),
        parse_u64_at(slot, 16),
        parse_u64_at(slot, 24),
    )
}

#[inline(never)]
fn accept_u128() -> Res<u128> {
    let b = custody::accept_custody().map_err(|_| "accept_custody failed")?;
    parse_u128(&b)
}

#[inline(never)]
fn is_flag(ns: u8, key: &[u8]) -> bool {
    let v = map_load(ns, key);
    v.len() == 32 && v[31] != 0
}

#[inline(never)]
fn set_flag(ns: u8, key: &[u8]) {
    let mut m = [0u8; 32];
    m[31] = 1;
    map_store(ns, key, &m);
}

#[inline(never)]
fn require_init() -> Res<()> {
    let v = slots::load(&slot_const(SLOT_INIT));
    if v.len() != 32 || v[31] != 1 {
        return Err("not initialized");
    }
    Ok(())
}

#[inline(never)]
fn load_domain() -> ([u8; 8], Vec<u8>, Vec<u8>) {
    let cs = slots::load(&slot_const(SLOT_CHAIN_ID));
    let mut cid = [0u8; 8];
    if cs.len() >= 8 {
        cid.copy_from_slice(&cs[0..8]);
    }
    (cid, slots::load(&slot_const(SLOT_GENESIS)), context::contract_address())
}

#[inline(never)]
fn load_pk(pk_hash: &[u8]) -> Res<Vec<u8>> {
    if is_zero32(pk_hash) {
        return Err("zero pk_hash");
    }
    let s = slots::mapping_slot(pk_hash, &slot_const(SLOT_KEYS));
    let pk = slots::load_bytes(&s);
    if pk.len() != PK_LEN {
        return Err("key not registered");
    }
    Ok(pk)
}

#[inline(never)]
fn hdom(domain: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut n = domain.len();
    for p in parts {
        n += p.len();
    }
    let mut buf = Vec::with_capacity(n);
    buf.extend_from_slice(domain);
    for p in parts {
        buf.extend_from_slice(p);
    }
    primitives::sha3256(&buf)
}

#[inline(never)]
fn verify_sig(pk: &[u8], digest: &[u8], sig: &[u8]) -> Res<()> {
    if sig.len() != SIG_LEN || !primitives::mldsa65_verify(pk, digest, sig) {
        return Err("invalid ML-DSA-65 sig");
    }
    Ok(())
}

#[inline(never)]
fn emit_ev(tag: &[u8; 4], parts: &[&[u8]]) {
    let mut n = 4;
    for p in parts {
        n += p.len();
    }
    let mut ev = Vec::with_capacity(n);
    ev.extend_from_slice(tag);
    for p in parts {
        ev.extend_from_slice(p);
    }
    slots::emit_event(&ev);
}

#[inline(never)]
fn be_key(bucket_id: &[u8], epoch: u64) -> Vec<u8> {
    hdom(b"fort:frc134:be:v1:", &[bucket_id, &epoch.to_le_bytes()])
}

#[inline(never)]
fn mul_div_bps(gross: u128, bps: u16) -> u128 {
    let b = bps as u128;
    (gross / 10_000)
        .saturating_mul(b)
        .saturating_add(((gross % 10_000).saturating_mul(b)) / 10_000)
}

#[inline(never)]
fn mul_div_u128(a: u128, b: u128, d: u128) -> Res<u128> {
    if d == 0 {
        return Err("div by zero");
    }
    if a == 0 || b == 0 {
        return Ok(0);
    }
    let a0 = a & 0xFFFF_FFFF_FFFF_FFFF;
    let a1 = a >> 64;
    let b0 = b & 0xFFFF_FFFF_FFFF_FFFF;
    let b1 = b >> 64;

    let p0 = a0 * b0;
    let p1 = a0 * b1;
    let p2 = a1 * b0;
    let p3 = a1 * b1;

    let mid = (p0 >> 64) + (p1 & 0xFFFF_FFFF_FFFF_FFFF) + (p2 & 0xFFFF_FFFF_FFFF_FFFF);
    let lo = (p0 & 0xFFFF_FFFF_FFFF_FFFF) | (mid << 64);
    let hi = p3 + (p1 >> 64) + (p2 >> 64) + (mid >> 64);

    if hi >= d {
        return Err("mul_div overflow");
    }
    let mut rem = hi;
    let mut quot = lo;
    let mut i = 0;
    while i < 128 {
        let top = rem >> 127;
        rem = (rem << 1) | (quot >> 127);
        quot <<= 1;
        if top != 0 || rem >= d {
            rem = rem.wrapping_sub(d);
            quot |= 1;
        }
        i += 1;
    }
    Ok(quot)
}

#[inline(never)]
fn insolv_ben_key(vid: &[u8], ben_h: &[u8]) -> Vec<u8> {
    hdom(b"fort:frc134:insolv-ben:v1:", &[vid, ben_h])
}

#[inline(never)]
fn resize_digest(
    cid: &[u8],
    gen: &[u8],
    caddr: &[u8],
    bid: &[u8],
    epoch: u64,
    new_bal: u128,
    new_exp: u64,
    seq_wm: u64,
) -> Vec<u8> {
    hdom(
        b"fort:frc134:sig:resize:v1:",
        &[
            cid,
            gen,
            caddr,
            bid,
            &epoch.to_le_bytes(),
            &new_bal.to_le_bytes(),
            &new_exp.to_le_bytes(),
            &seq_wm.to_le_bytes(),
        ],
    )
}

struct Ticket<'a> {
    tid: Vec<u8>,
    class: u8,
    src: &'a [u8],
    epoch: u64,
    seq: u64,
    payer: &'a [u8],
    ben: &'a [u8],
    veto_pk: &'a [u8],
    gross: u128,
    deadline: u64,
    sat: u64,
    relay: u64,
    fin: u64,
    vmode: u8,
    sbps: u16,
    tpol: u8,
}

#[inline(never)]
fn parse_ticket<'a>(pre: &'a [u8], cid: &[u8], gen: &[u8], caddr: &[u8]) -> Res<Ticket<'a>> {
    if pre.len() != PRE_LEN {
        return Err("bad ticket preimage len");
    }
    if !eq_bytes(&pre[0..8], cid) || !eq_bytes(&pre[8..40], gen) || !eq_bytes(&pre[40..72], caddr) {
        return Err("ticket domain mismatch");
    }
    let class = pre[72];
    let vmode = pre[281];
    let sbps = u16::from_le_bytes([pre[282], pre[283]]);
    let tpol = pre[284];
    if class > 4 || vmode > 2 || sbps > 10_000 || (vmode != 2 && sbps != 0) || tpol > 1 {
        return Err("invalid ticket flags");
    }
    let tid = hdom(b"fort:frc134:ticket:v1:", &[pre]);
    Ok(Ticket {
        tid,
        class,
        src: &pre[73..105],
        epoch: parse_u64_at(pre, 105),
        seq: parse_u64_at(pre, 113),
        payer: &pre[121..153],
        ben: &pre[153..185],
        veto_pk: &pre[185..217],
        gross: parse_u128(&pre[217..233])?,
        deadline: parse_u64_at(pre, 249),
        sat: parse_u64_at(pre, 257),
        relay: parse_u64_at(pre, 265),
        fin: parse_u64_at(pre, 273),
        vmode,
        sbps,
        tpol,
    })
}

#[inline(never)]
fn delivery_base(tid: &[u8], deadline: u64) -> u64 {
    let (dh, _, _, anc) = unpack_u64x4(&map_load(SLOT_COMPLETION, tid));
    if anc == 1 {
        dh.min(deadline)
    } else {
        deadline
    }
}

#[inline(never)]
fn verify_ticket_sig(pk: &[u8], tid: &[u8], cum: &[u8], sig: &[u8]) -> Res<()> {
    let d = hdom(b"fort:frc134:sig:ticket:v1:", &[tid, cum]);
    verify_sig(pk, &d, sig)
}

#[inline(never)]
fn handle_init(input: &[u8], off: &mut usize) -> Res<Vec<u8>> {
    let init = slots::load(&slot_const(SLOT_INIT));
    if init.len() == 32 && init[31] == 1 {
        return Err("already initialized");
    }
    let (cid, gen) = if input.len() == 4 {
        let c = DEFAULT_CHAIN_ID;
        (c, hdom(b"fort:genesis:v1:", &[&c.to_le_bytes()]))
    } else {
        let c = read_u64(input, off)?;
        let g = read_slice(input, off, 32)?.to_vec();
        require_end(input, *off)?;
        if is_zero32(&g) {
            return Err("zero genesis");
        }
        (c, g)
    };
    let mut one = [0u8; 32];
    one[31] = 1;
    slots::store(&slot_const(SLOT_INIT), &one);
    let mut cs = [0u8; 32];
    cs[0..8].copy_from_slice(&cid.to_le_bytes());
    slots::store(&slot_const(SLOT_CHAIN_ID), &cs);
    slots::store(&slot_const(SLOT_GENESIS), &gen);
    let caller = context::caller_tag();
    if caller.len() == 32 {
        slots::store(&slot_const(SLOT_CREATOR), &caller);
    }
    emit_ev(b"INIT", &[&caller]);
    Ok(vec![1])
}

#[inline(never)]
fn handle_register_key(input: &[u8], off: &mut usize) -> Res<Vec<u8>> {
    let pk = if input.len() == 4 + PK_LEN {
        read_slice(input, off, PK_LEN)?
    } else {
        read_prefixed(input, off)?
    };
    require_end(input, *off)?;
    if pk.len() != PK_LEN {
        return Err("bad pk len");
    }
    let h = hdom(b"fort:frc134:pk:v1:", &[pk]);
    let s = slots::mapping_slot(&h, &slot_const(SLOT_KEYS));
    if slots::load_bytes(&s).is_empty() {
        slots::store_bytes(&s, pk);
        emit_ev(b"KEYR", &[&h]);
    }
    Ok(h)
}

#[inline(never)]
fn handle_create_vault(input: &[u8], off: &mut usize) -> Res<Vec<u8>> {
    let vid = read_slice(input, off, 32)?;
    let opk_h = read_slice(input, off, 32)?;
    let tpk_h = read_slice(input, off, 32)?;
    let delay = read_u64(input, off)?;
    let bond = read_u128(input, off)?;
    let pop_sig = read_prefixed(input, off)?;
    require_end(input, *off)?;

    if is_zero32(vid) || delay > MAX_DELAY {
        return Err("bad vault params");
    }
    if !is_zero32(&map_load(SLOT_VAULT_OWNER, vid)) {
        return Err("vault exists");
    }
    let opk = load_pk(opk_h)?;
    let _ = load_pk(tpk_h)?;
    let (cid, gen, caddr) = load_domain();
    let d = hdom(
        b"fort:frc134:sig:create-vault:v1:",
        &[&cid, &gen, &caddr, vid, opk_h, tpk_h, &delay.to_le_bytes(), &bond.to_le_bytes()],
    );
    verify_sig(&opk, &d, pop_sig)?;

    let acc = if context::disclosed_value_le().is_some() {
        accept_u128()?
    } else {
        0
    };
    if acc < bond {
        return Err("custody < bond");
    }
    map_store(SLOT_VAULT_OWNER, vid, opk_h);
    map_store(SLOT_VAULT_TICKET, vid, tpk_h);
    map_store(SLOT_VAULT_BAL, vid, &pack_u128x2(acc, bond));
    map_store(SLOT_VAULT_META, vid, &pack_u64x4(delay, 0, 1, 0));
    map_store(SLOT_VAULT_OPEN_H, vid, &pack_u64x4(context::block_height(), 0, 0, 0));
    emit_ev(b"VCRT", &[vid, &acc.to_le_bytes()]);
    Ok(vid.to_vec())
}

#[inline(never)]
fn handle_deposit_vault(input: &[u8], off: &mut usize) -> Res<Vec<u8>> {
    let vid = read_slice(input, off, 32)?;
    require_end(input, *off)?;
    if is_zero32(&map_load(SLOT_VAULT_OWNER, vid)) {
        return Err("no vault");
    }
    let (_, _, _, flags) = unpack_u64x4(&map_load(SLOT_VAULT_META, vid));
    if (flags & FLAG_SLASHED) != 0 {
        return Err("vault slashed");
    }
    let added = accept_u128()?;
    if added == 0 {
        return Err("zero deposit");
    }
    let (bal, bond) = unpack_u128x2(&map_load(SLOT_VAULT_BAL, vid));
    let nb = bal.checked_add(added).ok_or("overflow")?;
    map_store(SLOT_VAULT_BAL, vid, &pack_u128x2(nb, bond));
    Ok(nb.to_le_bytes().to_vec())
}

#[inline(never)]
fn handle_request_withdraw(input: &[u8], off: &mut usize) -> Res<Vec<u8>> {
    let vid = read_slice(input, off, 32)?;
    let sig = read_prefixed(input, off)?;
    require_end(input, *off)?;
    let opk_h = map_load(SLOT_VAULT_OWNER, vid);
    if is_zero32(&opk_h) {
        return Err("no vault");
    }
    let (delay, prev_u, ep, flags) = unpack_u64x4(&map_load(SLOT_VAULT_META, vid));
    if (flags & FLAG_SLASHED) != 0 || prev_u != 0 {
        return Err("vault frozen or pending");
    }
    // `[FRC-002]` Track withdrawal replay via dedicated `withdraw_nonce` WITHOUT incrementing
    // `vault.epoch` before `withdrawalDelay` elapses so equivocation slashing stays live!
    let (wnonce, _, _, _) = unpack_u64x4(&map_load(SLOT_VAULT_WITHDRAW_NONCE, vid));
    let opk = load_pk(&opk_h)?;
    let (cid, gen, caddr) = load_domain();
    let d = hdom(
        b"fort:frc134:sig:withdraw:v1:",
        &[&cid, &gen, &caddr, vid, &ep.to_le_bytes(), &wnonce.to_le_bytes()],
    );
    verify_sig(&opk, &d, sig)?;
    let unlock = context::block_height().saturating_add(delay).max(1);
    let nwn = wnonce.checked_add(1).ok_or("withdraw nonce overflow")?;
    map_store(SLOT_VAULT_WITHDRAW_NONCE, vid, &pack_u64x4(nwn, 0, 0, 0));
    map_store(SLOT_VAULT_META, vid, &pack_u64x4(delay, unlock, ep, flags));
    Ok(unlock.to_le_bytes().to_vec())
}

#[inline(never)]
fn handle_finalize_withdraw(input: &[u8], off: &mut usize) -> Res<Vec<u8>> {
    let vid = read_slice(input, off, 32)?;
    let pl = read_prefixed(input, off)?;
    require_end(input, *off)?;
    if pl.len() <= SIG_LEN + 16 {
        return Err("short finalize payload");
    }
    let sig = &pl[..SIG_LEN];
    let amt = parse_u128(&pl[SIG_LEN..SIG_LEN + 16])?;
    let env_b = &pl[SIG_LEN + 16..];

    let opk_h = map_load(SLOT_VAULT_OWNER, vid);
    if is_zero32(&opk_h) {
        return Err("no vault");
    }
    let (delay, unlock, ep, flags) = unpack_u64x4(&map_load(SLOT_VAULT_META, vid));
    if (flags & FLAG_SLASHED) != 0 || unlock == 0 || context::block_height() < unlock {
        return Err("withdraw locked");
    }
    let (bal, bond) = unpack_u128x2(&map_load(SLOT_VAULT_BAL, vid));
    if amt == 0 || amt > bal {
        return Err("bad withdraw amt");
    }
    let rem = bal - amt;
    if rem > 0 && rem < bond {
        return Err("partial withdraw breaks bond");
    }
    let (wnonce, _, _, _) = unpack_u64x4(&map_load(SLOT_VAULT_WITHDRAW_NONCE, vid));
    let opk = load_pk(&opk_h)?;
    let (cid, gen, caddr) = load_domain();
    let eh = primitives::sha3256(env_b);
    let d = hdom(
        b"fort:frc134:sig:finalize-withdraw:v1:",
        &[&cid, &gen, &caddr, vid, &ep.to_le_bytes(), &wnonce.to_le_bytes(), &amt.to_le_bytes(), &eh],
    );
    verify_sig(&opk, &d, sig)?;
    let env = read_env_exact(env_b)?;
    let nbond = if rem == 0 { 0 } else { bond };
    let nwn = wnonce.checked_add(1).ok_or("withdraw nonce overflow")?;
    let nep = ep.checked_add(1).ok_or("epoch overflow")?;
    map_store(SLOT_VAULT_WITHDRAW_NONCE, vid, &pack_u64x4(nwn, 0, 0, 0));
    map_store(SLOT_VAULT_BAL, vid, &pack_u128x2(rem, nbond));
    map_store(SLOT_VAULT_META, vid, &pack_u64x4(delay, 0, nep, flags));
    custody::emit_sealed_output(&amt.to_le_bytes(), &env).map_err(|_| "emit_sealed failed")?;
    Ok(amt.to_le_bytes().to_vec())
}

#[inline(never)]
fn handle_open_bucket(input: &[u8], off: &mut usize) -> Res<Vec<u8>> {
    let bid = read_slice(input, off, 32)?;
    let opk_h = read_slice(input, off, 32)?;
    let bpk_h = read_slice(input, off, 32)?;
    let amt = read_u128(input, off)?;
    let exp = read_u64(input, off)?;
    let grace = read_u64(input, off)?;
    let pop_sig = read_prefixed(input, off)?;
    require_end(input, *off)?;

    let now = context::block_height();
    if is_zero32(bid) || amt == 0 || grace < MIN_GRACE || grace > MAX_GRACE
        || exp.checked_add(grace).is_none() || exp <= now
    {
        return Err("bad openBucket params");
    }
    let opk = load_pk(opk_h)?;
    let _ = load_pk(bpk_h)?;
    // `[FRC-004]` Require owner ML-DSA-65 Proof-of-Possession on `openBucket` to block deterministic `bucket_id` squatting.
    let (cid, gen, caddr) = load_domain();
    let d = hdom(
        b"fort:frc134:sig:open-bucket:v1:",
        &[
            &cid,
            &gen,
            &caddr,
            bid,
            opk_h,
            bpk_h,
            &amt.to_le_bytes(),
            &exp.to_le_bytes(),
            &grace.to_le_bytes(),
        ],
    );
    verify_sig(&opk, &d, pop_sig)?;

    if accept_u128()? != amt {
        return Err("custody != amt");
    }
    let ocm = hdom(b"fort:frc134:owner:v1:", &[bid, opk_h]);
    let bcm = hdom(b"fort:frc134:beneficiary:v1:", &[bid, bpk_h]);
    let ep = custody::reserve_bucket(bid, &ocm, &bcm, &amt.to_le_bytes(), exp)
        .map_err(|_| "reserve_bucket failed")?;

    map_store(SLOT_BUCKET_OWNER, bid, opk_h);
    map_store(SLOT_BUCKET_BEN, bid, bpk_h);
    map_store(SLOT_BUCKET_META, bid, &pack_u64x4(grace, ep, exp, 0));
    map_store(SLOT_BUCKET_OPEN_H, bid, &pack_u64x4(now, 0, 0, 0));
    emit_ev(b"BKOP", &[bid, &ep.to_le_bytes(), &amt.to_le_bytes()]);
    Ok(ep.to_le_bytes().to_vec())
}

#[inline(never)]
fn handle_resize_cosigned(input: &[u8], off: &mut usize) -> Res<Vec<u8>> {
    let bid = read_slice(input, off, 32)?;
    let ep = read_u64(input, off)?;
    let nbal = read_u128(input, off)?;
    let nexp = read_u64(input, off)?;
    let wm = read_u64(input, off)?;
    let bsig = read_prefixed(input, off)?;
    let opl = read_prefixed(input, off)?;
    require_end(input, *off)?;

    if opl.len() < SIG_LEN {
        return Err("short owner resize payload");
    }
    let osig = &opl[..SIG_LEN];
    let env_b = &opl[SIG_LEN..];

    let opk_h = map_load(SLOT_BUCKET_OWNER, bid);
    if is_zero32(&opk_h) {
        return Err("no bucket");
    }
    let bpk_h = map_load(SLOT_BUCKET_BEN, bid);
    let (grace, sep, sexp, rnonce) = unpack_u64x4(&map_load(SLOT_BUCKET_META, bid));
    if sep != ep {
        return Err("epoch mismatch");
    }
    let nexp_opt = if nexp == 0 {
        None
    } else {
        if nexp.checked_add(grace).is_none() {
            return Err("expiry overflow");
        }
        Some(nexp)
    };
    let bek = be_key(bid, ep);
    let (rseq, t2seq, _, _) = unpack_u64x4(&map_load(SLOT_BUCKET_WM, &bek));
    if wm <= rseq {
        return Err("stale resize seq");
    }

    let info = custody::get_bucket(bid).ok_or("bucket missing")?;
    let obal = parse_u128(&info.balance_le)?;
    let (cid, gen, caddr) = load_domain();
    let rd = resize_digest(&cid, &gen, &caddr, bid, ep, nbal, nexp, wm);
    verify_sig(&load_pk(&bpk_h)?, &rd, bsig)?;
    let eh = primitives::sha3256(env_b);
    let od = hdom(b"fort:frc134:sig:resize-owner:v1:", &[&rd, &eh]);
    verify_sig(&load_pk(&opk_h)?, &od, osig)?;

    if nbal > obal {
        if !env_b.is_empty() || accept_u128()? != nbal - obal {
            return Err("bad expand custody");
        }
        custody::resize_bucket(bid, &nbal.to_le_bytes(), nexp_opt).map_err(|_| "resize failed")?;
    } else if nbal < obal {
        if context::disclosed_value_le().is_some() || env_b.is_empty() {
            return Err("bad contract envelope");
        }
        let env = read_env_exact(env_b)?;
        custody::resize_bucket(bid, &nbal.to_le_bytes(), nexp_opt).map_err(|_| "resize failed")?;
        custody::emit_sealed_output(&(obal - nbal).to_le_bytes(), &env)
            .map_err(|_| "emit_sealed failed")?;
    } else {
        if context::disclosed_value_le().is_some() || !env_b.is_empty() {
            return Err("unexpected custody/env");
        }
        custody::resize_bucket(bid, &nbal.to_le_bytes(), nexp_opt).map_err(|_| "resize failed")?;
    }

    map_store(SLOT_BUCKET_WM, &bek, &pack_u64x4(wm, t2seq, 0, 0));
    map_store(SLOT_BUCKET_META, bid, &pack_u64x4(grace, sep, nexp_opt.unwrap_or(sexp), rnonce));
    emit_ev(b"BKRS", &[bid, &ep.to_le_bytes(), &nbal.to_le_bytes()]);
    Ok(vec![1])
}

#[inline(never)]
fn handle_rebalance(input: &[u8], off: &mut usize) -> Res<Vec<u8>> {
    let ops_b = read_prefixed(input, off)?;
    let opl = read_prefixed(input, off)?;
    require_end(input, *off)?;

    if opl.len() < 32 + SIG_LEN {
        return Err("short rebalance auth");
    }
    let opk_h = &opl[..32];
    let osig = &opl[32..32 + SIG_LEN];
    let env_b = &opl[32 + SIG_LEN..];

    let (cid, gen, caddr) = load_domain();
    let opk = load_pk(opk_h)?;
    let oh = primitives::sha3256(ops_b);
    let eh = primitives::sha3256(env_b);
    let od = hdom(b"fort:frc134:sig:rebalance:v1:", &[&cid, &gen, &caddr, opk_h, &oh, &eh]);
    if is_flag(SLOT_REBAL_USED, &od) {
        return Err("rebalance replayed");
    }
    verify_sig(&opk, &od, osig)?;

    let mut oo = 0usize;
    let cnt = read_u16(ops_b, &mut oo)? as usize;
    if cnt == 0 || cnt > MAX_REBAL {
        return Err("bad rebalance count");
    }
    let mut wops: Vec<RebalanceOp> = Vec::with_capacity(cnt);
    let mut seen: Vec<&[u8]> = Vec::with_capacity(cnt);
    let mut upd: Vec<(&[u8], u64, u64, u64, u64, u64, u64)> = Vec::with_capacity(cnt);
    let mut tot_exp: u128 = 0;
    let mut tot_con: u128 = 0;

    for _ in 0..cnt {
        let bid = read_slice(ops_b, &mut oo, 32)?;
        let ep = read_u64(ops_b, &mut oo)?;
        let is_exp_u8 = read_u8(ops_b, &mut oo)?;
        if is_exp_u8 > 1 {
            return Err("bad is_expand");
        }
        let is_exp = is_exp_u8 == 1;
        let delta = read_u128(ops_b, &mut oo)?;
        let nexp = read_u64(ops_b, &mut oo)?;
        let wm = read_u64(ops_b, &mut oo)?;
        let bsig = read_prefixed(ops_b, &mut oo)?;
        if delta == 0 {
            return Err("zero delta");
        }
        for s in &seen {
            if eq_bytes(s, bid) {
                return Err("dup bucketId");
            }
        }
        seen.push(bid);

        if !eq_bytes(&map_load(SLOT_BUCKET_OWNER, bid), opk_h) {
            return Err("bucket owner mismatch");
        }
        let (grace, sep, sexp, rnonce) = unpack_u64x4(&map_load(SLOT_BUCKET_META, bid));
        if sep != ep {
            return Err("epoch mismatch");
        }
        let nexp_opt = if nexp == 0 {
            None
        } else {
            if nexp.checked_add(grace).is_none() {
                return Err("expiry overflow");
            }
            Some(nexp)
        };
        let info = custody::get_bucket(bid).ok_or("bucket missing")?;
        let obal = parse_u128(&info.balance_le)?;
        let nbal = if is_exp {
            tot_exp = tot_exp.checked_add(delta).ok_or("overflow")?;
            obal.checked_add(delta).ok_or("overflow")?
        } else {
            tot_con = tot_con.checked_add(delta).ok_or("overflow")?;
            obal.checked_sub(delta).ok_or("underflow")?
        };
        let bek = be_key(bid, ep);
        let (rseq, t2seq, _, _) = unpack_u64x4(&map_load(SLOT_BUCKET_WM, &bek));
        // Enforce monotonic per-bucket `seq_watermark` on BOTH contractions and expansions
        // (alongside single-use batch digest `SLOT_REBAL_USED[od]`) so expand-only rebalances
        // cannot be replayed (`FRC-005`).
        if wm <= rseq {
            return Err("stale resize seq");
        }
        if !is_exp {
            let bpk = load_pk(&map_load(SLOT_BUCKET_BEN, bid))?;
            let rd = resize_digest(&cid, &gen, &caddr, bid, ep, nbal, nexp, wm);
            verify_sig(&bpk, &rd, bsig)?;
        } else if !bsig.is_empty() {
            return Err("unexpected bsig");
        }
        upd.push((bid, ep, wm, t2seq, grace, nexp_opt.unwrap_or(sexp), rnonce));
        wops.push(RebalanceOp {
            bucket_id: bid.to_vec(),
            is_expand: is_exp,
            delta_le: delta.to_le_bytes().to_vec(),
            new_acceptance_expiry: nexp_opt,
        });
    }
    require_end(ops_b, oo)?;

    let att = if context::disclosed_value_le().is_some() {
        accept_u128()?
    } else {
        0
    };
    let inflow = tot_con.checked_add(att).ok_or("overflow")?;
    if inflow < tot_exp {
        return Err("insufficient rebalance funding");
    }
    let net_out = inflow - tot_exp;
    let penv = if net_out > 0 {
        if env_b.is_empty() {
            return Err("missing net_out env");
        }
        Some(read_env_exact(env_b)?)
    } else {
        if !env_b.is_empty() {
            return Err("unexpected env");
        }
        None
    };

    custody::rebalance_buckets_batch(&wops).map_err(|_| "rebalance_batch failed")?;
    set_flag(SLOT_REBAL_USED, &od);
    for (bid, ep, nrseq, t2seq, grace, ne, rn) in upd {
        map_store(SLOT_BUCKET_WM, &be_key(bid, ep), &pack_u64x4(nrseq, t2seq, 0, 0));
        map_store(SLOT_BUCKET_META, bid, &pack_u64x4(grace, ep, ne, rn));
    }
    if let Some(env) = penv {
        custody::emit_sealed_output(&net_out.to_le_bytes(), &env)
            .map_err(|_| "emit_sealed failed")?;
    }
    emit_ev(b"BKRB", &[opk_h, &(cnt as u16).to_le_bytes()]);
    Ok(vec![1])
}

#[inline(never)]
fn handle_register_claim(input: &[u8], off: &mut usize) -> Res<Vec<u8>> {
    let bid = read_slice(input, off, 32)?;
    let ep = read_u64(input, off)?;
    let tcnt = read_u64(input, off)?;
    let amt = read_u128(input, off)?;
    let max_h = read_u64(input, off)?;
    let sig = read_prefixed(input, off)?;
    require_end(input, *off)?;

    if tcnt == 0 || amt == 0 {
        return Err("zero claim");
    }
    let bpk_h = map_load(SLOT_BUCKET_BEN, bid);
    if is_zero32(&bpk_h) {
        return Err("no bucket");
    }
    let (grace, sep, _, _) = unpack_u64x4(&map_load(SLOT_BUCKET_META, bid));
    if sep != ep {
        return Err("epoch mismatch");
    }
    let info = custody::get_bucket(bid).ok_or("bucket missing")?;
    if context::block_height() >= info.acceptance_expiry.saturating_add(grace) {
        return Err("past grace window");
    }
    let (cid, gen, caddr) = load_domain();
    let d = hdom(
        b"fort:frc134:sig:claim:v1:",
        &[
            &cid,
            &gen,
            &caddr,
            bid,
            &ep.to_le_bytes(),
            &tcnt.to_le_bytes(),
            &amt.to_le_bytes(),
            &max_h.to_le_bytes(),
        ],
    );
    if is_flag(SLOT_CLAIMS, &d) {
        return Err("claim replayed");
    }
    verify_sig(&load_pk(&bpk_h)?, &d, sig)?;
    set_flag(SLOT_CLAIMS, &d);
    custody::encumber_bucket(bid, &amt.to_le_bytes(), max_h).map_err(|_| "encumber failed")?;
    Ok(vec![1])
}

#[inline(never)]
fn verify_ticket_source_binding(p: &Ticket<'_>) -> Res<u64> {
    if p.class >= 3 {
        let opk_h = map_load(SLOT_BUCKET_OWNER, p.src);
        let bpk_h = map_load(SLOT_BUCKET_BEN, p.src);
        if is_zero32(&opk_h) || is_zero32(&bpk_h) {
            return Err("no bucket");
        }
        let (_, sep, _, _) = unpack_u64x4(&map_load(SLOT_BUCKET_META, p.src));
        if !eq_bytes(p.payer, &opk_h) || !eq_bytes(p.ben, &bpk_h) || p.epoch != sep {
            return Err("ticket/bucket mismatch");
        }
        let (open_h, _, _, _) = unpack_u64x4(&map_load(SLOT_BUCKET_OPEN_H, p.src));
        Ok(open_h)
    } else {
        let vowner_h = map_load(SLOT_VAULT_OWNER, p.src);
        let tpk_h = map_load(SLOT_VAULT_TICKET, p.src);
        if is_zero32(&vowner_h) || is_zero32(&tpk_h) {
            return Err("no vault");
        }
        let (_, _, vep, _) = unpack_u64x4(&map_load(SLOT_VAULT_META, p.src));
        if !eq_bytes(p.payer, &tpk_h) || p.epoch != vep {
            return Err("ticket/vault mismatch");
        }
        let _ = load_pk(p.ben)?;
        let (open_h, _, _, _) = unpack_u64x4(&map_load(SLOT_VAULT_OPEN_H, p.src));
        Ok(open_h)
    }
}

#[inline(never)]
fn handle_completion_claim(input: &[u8], off: &mut usize) -> Res<Vec<u8>> {
    let tid = read_slice(input, off, 32)?;
    let dh = read_u64(input, off)?;
    let ek = read_u8(input, off)?;
    let eb = read_prefixed(input, off)?;
    let bsig = read_prefixed(input, off)?;
    require_end(input, *off)?;

    // `[FRC-003]` Require full HeldTicket (pre || cum || payer_sig) + consumer-signed DeliveryAck
    // (`output_hash[32] || dack_height[8] || cpk[1952] || csig[3309]`).
    if ek > 1 || eb.len() != HELD_LEN + DACK_LEN {
        return Err("bad completion claim");
    }
    let (cid, gen, caddr) = load_domain();
    let p = parse_ticket(&eb[..PRE_LEN], &cid, &gen, &caddr)?;
    if !eq_bytes(&p.tid, tid) {
        return Err("tid mismatch");
    }
    let open_h = verify_ticket_source_binding(&p)?;
    if p.class >= 3 {
        let (_, lseq, _, _) = unpack_u64x4(&map_load(SLOT_BUCKET_WM, &be_key(p.src, p.epoch)));
        if p.seq <= lseq {
            return Err("already settled via Tier 2");
        }
    }
    let now = context::block_height();
    // Anchor `T_delivered` strictly to on-chain submission height `now` (reject caller-backdated `dh < now` or `< open_h`).
    if dh != now || dh < open_h || dh > p.deadline || is_flag(SLOT_VETOED, tid) || is_flag(SLOT_SETTLED, tid) {
        return Err("invalid completion state");
    }
    let (_, _, _, anc) = unpack_u64x4(&map_load(SLOT_COMPLETION, tid));
    if anc == 1 {
        return Err("already anchored");
    }
    verify_ticket_sig(
        &load_pk(p.payer)?,
        &p.tid,
        &eb[PRE_LEN..PRE_LEN + 16],
        &eb[PRE_LEN + 16..HELD_LEN],
    )?;

    let dack = &eb[HELD_LEN..];
    let out_h = &dack[0..32];
    let dack_h = parse_u64_at(dack, 32);
    let cpk = &dack[40..40 + PK_LEN];
    let csig = &dack[40 + PK_LEN..];
    if dack_h < open_h || dack_h > now {
        return Err("bad DeliveryAck height");
    }
    if !eq_bytes(&hdom(b"fort:frc134:pk:v1:", &[cpk]), p.veto_pk) {
        return Err("DeliveryAck pk mismatch");
    }
    let dack_d = hdom(b"fort:frc134:sig:dack:v1:", &[tid, out_h, &dack_h.to_le_bytes()]);
    verify_sig(cpk, &dack_d, csig)?;

    let evh = primitives::sha3256(&eb[PRE_LEN..]);
    let d = hdom(
        b"fort:frc134:sig:completion:v1:",
        &[&cid, &gen, &caddr, tid, &dh.to_le_bytes(), &[ek], &evh],
    );
    verify_sig(&load_pk(p.ben)?, &d, bsig)?;
    map_store(SLOT_COMPLETION, tid, &pack_u64x4(now, ek as u64, now, 1));
    emit_ev(b"CCLM", &[tid, &now.to_le_bytes(), &[ek]]);
    Ok(vec![1])
}

#[inline(never)]
fn veto_amounts(gross: u128, vmode: u8, sbps: u16) -> (u128, u128) {
    let bshare = if vmode == 2 {
        mul_div_bps(gross, sbps)
    } else {
        0
    };
    let deduct = gross.saturating_sub(bshare);
    let burn = match vmode {
        0 => gross,
        2 => deduct,
        _ => 0,
    };
    (deduct, burn)
}

#[inline(never)]
fn add_veto_amt(bid: &[u8], ep: u64, deduct: u128, burn: u128) -> Res<()> {
    let bek = be_key(bid, ep);
    let (pd, pb) = unpack_u128x2(&map_load(SLOT_BUCKET_VETO_AMT, &bek));
    let nd = pd.checked_add(deduct).ok_or("overflow")?;
    let nb = pb.checked_add(burn).ok_or("overflow")?;
    map_store(SLOT_BUCKET_VETO_AMT, &bek, &pack_u128x2(nd, nb));
    Ok(())
}

#[inline(never)]
fn burn_bucket_cap(bid: &[u8], ep: u64, want: u128) -> Res<u128> {
    if want == 0 {
        return Ok(0);
    }
    if let Some(info) = custody::get_bucket(bid) {
        if info.epoch == ep {
            let bal = parse_u128(&info.balance_le)?;
            let enc = parse_u128(&info.encumbered_balance_le)?;
            let ab = want.min(bal);
            if ab > 0 {
                let fe = ab.min(enc);
                custody::burn_from_bucket(bid, &ab.to_le_bytes(), &fe.to_le_bytes())
                    .map_err(|_| "burn failed")?;
                return Ok(ab);
            }
        }
    }
    Ok(0)
}

#[inline(never)]
fn handle_veto(input: &[u8], off: &mut usize) -> Res<Vec<u8>> {
    let tid = read_slice(input, off, 32)?;
    let cpk = read_prefixed(input, off)?;
    let csig = read_prefixed(input, off)?;
    let up = read_slice(input, off, 32)?;
    let dn = read_slice(input, off, 32)?;
    let held = read_prefixed(input, off)?;
    // `[FRC-001]` When propagating a veto to a downstream router bucket `dn != 0`, require explicit
    // router linkage commitment `(dn_max_gross: u128, dn_router_sig: prefixed ML-DSA-65 sig)`.
    let dn_link = if !is_zero32(dn) {
        let max_gross = read_u128(input, off)?;
        let rsig = read_prefixed(input, off)?;
        Some((max_gross, rsig))
    } else {
        None
    };
    require_end(input, *off)?;

    if cpk.len() != PK_LEN || held.len() != HELD_LEN {
        return Err("bad veto input");
    }
    let pre = &held[..PRE_LEN];
    let cum = &held[PRE_LEN..PRE_LEN + 16];
    let psig = &held[PRE_LEN + 16..];

    let (cid, gen, caddr) = load_domain();
    let p = parse_ticket(pre, &cid, &gen, &caddr)?;
    if !eq_bytes(&p.tid, tid) || !eq_bytes(p.src, up) {
        return Err("veto preimage mismatch");
    }
    let _ = verify_ticket_source_binding(&p)?;
    verify_ticket_sig(&load_pk(p.payer)?, &p.tid, cum, psig)?;

    if !eq_bytes(&hdom(b"fort:frc134:pk:v1:", &[cpk]), p.veto_pk) {
        return Err("veto pk mismatch");
    }
    let max_vh = delivery_base(tid, p.deadline)
        .saturating_add(p.sat)
        .saturating_add(p.relay);
    if context::block_height() > max_vh {
        return Err("past veto cutoff");
    }
    if is_flag(SLOT_VETOED, tid) || is_flag(SLOT_SETTLED, tid) || is_flag(SLOT_INSOLV_REG, tid) {
        return Err("already vetoed/settled");
    }
    if p.class >= 3 {
        let (_, lseq, _, _) = unpack_u64x4(&map_load(SLOT_BUCKET_WM, &be_key(up, p.epoch)));
        if p.seq <= lseq {
            return Err("already settled via Tier 2");
        }
    }

    let (deduct, burn) = veto_amounts(p.gross, p.vmode, p.sbps);

    // `[FRC-002]` Reject vault burns during insolvency freeze so `frozen_bal` stays immutable and
    // Phase 2 pro-rata payouts remain 100% solvent and fair. Also snapshot actual upstream collateral.
    let up_collateral = if p.class >= 3 {
        match custody::get_bucket(up) {
            Some(info) if info.epoch == p.epoch => parse_u128(&info.balance_le)?,
            _ => 0,
        }
    } else {
        let (_, _, _, vflags) = unpack_u64x4(&map_load(SLOT_VAULT_META, up));
        if (vflags & FLAG_SLASHED) != 0 && burn > 0 {
            return Err("vault frozen");
        }
        unpack_u128x2(&map_load(SLOT_VAULT_BAL, up)).0
    };

    let mut dn_sep = 0u64;
    let mut dn_max_gross = 0u128;
    if let Some((max_gross, rsig)) = dn_link {
        if eq_bytes(dn, up) || !eq_bytes(&map_load(SLOT_BUCKET_OWNER, dn), p.ben) {
            return Err("bad downstream bucket");
        }
        let dn_info = custody::get_bucket(dn).ok_or("no downstream bucket")?;
        let (_, dsep, _, _) = unpack_u64x4(&map_load(SLOT_BUCKET_META, dn));
        if dn_info.epoch != dsep || max_gross == 0 {
            return Err("bad downstream params");
        }
        // `[FRC-001]` Reject 0-collateral upstream vetoes from burning or poisoning downstream buckets.
        if up_collateral == 0 || p.gross == 0 {
            return Err("uncollateralized upstream");
        }
        // `[FRC-001]` Require explicit downstream router (`p.ben`) ML-DSA-65 countersignature
        // committing `(chain_id, genesis, contract, upstream_tid, up, dn, dn_sep, max_gross)`.
        let dn_d = hdom(
            b"fort:frc134:sig:dn-link:v1:",
            &[
                &cid,
                &gen,
                &caddr,
                tid,
                up,
                dn,
                &dsep.to_le_bytes(),
                &max_gross.to_le_bytes(),
            ],
        );
        verify_sig(&load_pk(p.ben)?, &dn_d, rsig)?;
        dn_sep = dsep;
        dn_max_gross = max_gross;
    }

    // `[FRC-005]` Bind chain, genesis, contract, ticketId, upstreamBucketId, AND downstreamBucketId!
    let d = hdom(b"fort:frc134:sig:veto:v2:", &[&cid, &gen, &caddr, tid, up, dn]);
    verify_sig(cpk, &d, csig)?;
    set_flag(SLOT_VETOED, tid);

    add_veto_amt(up, p.epoch, deduct, burn)?;
    let up_burned = if p.class >= 3 {
        burn_bucket_cap(up, p.epoch, burn)?
    } else if burn > 0 && !is_zero32(&map_load(SLOT_VAULT_OWNER, up)) {
        let (vb, vbond) = unpack_u128x2(&map_load(SLOT_VAULT_BAL, up));
        let ab = burn.min(vb);
        if ab > 0 {
            let rem = vb - ab;
            map_store(SLOT_VAULT_BAL, up, &pack_u128x2(rem, vbond.min(rem)));
            custody::burn_custody(&ab.to_le_bytes()).map_err(|_| "burn failed")?;
        }
        ab
    } else {
        0
    };

    // `[FRC-001]` / `[FRC-004]` Atomically propagate router-countersigned `veto_mode` to downstream
    // router bucket `dn`, strictly capped to `min(p.gross, dn_max_gross, up_collateral)` (and
    // downstream burn capped to actual collateralized upstream burn `up_burned`).
    if !is_zero32(dn) {
        let dn_eff_gross = p.gross.min(dn_max_gross).min(up_collateral);
        let (dn_deduct, dn_raw_burn) = veto_amounts(dn_eff_gross, p.vmode, p.sbps);
        let dn_burn = dn_raw_burn.min(up_burned);
        add_veto_amt(dn, dn_sep, dn_deduct, dn_burn)?;
        let _ = burn_bucket_cap(dn, dn_sep, dn_burn)?;
    }

    emit_ev(b"VETO", &[tid, up, dn]);
    Ok(vec![1])
}

#[inline(never)]
fn handle_settle_t1(input: &[u8], off: &mut usize) -> Res<Vec<u8>> {
    let bid = read_slice(input, off, 32)?;
    let tb = read_prefixed(input, off)?;
    let bsig = read_prefixed(input, off)?;
    let env_b = read_prefixed(input, off)?;
    require_end(input, *off)?;

    let opk_h = map_load(SLOT_BUCKET_OWNER, bid);
    if is_zero32(&opk_h) {
        return Err("no bucket");
    }
    let bpk_h = map_load(SLOT_BUCKET_BEN, bid);
    let (_, sep, _, _) = unpack_u64x4(&map_load(SLOT_BUCKET_META, bid));
    let bek = be_key(bid, sep);
    let (_, lseq, _, _) = unpack_u64x4(&map_load(SLOT_BUCKET_WM, &bek));
    let info = custody::get_bucket(bid).ok_or("bucket missing")?;
    let bal = parse_u128(&info.balance_le)?;
    let enc = parse_u128(&info.encumbered_balance_le)?;
    let opk = load_pk(&opk_h)?;
    let bpk = load_pk(&bpk_h)?;
    let (cid, gen, caddr) = load_domain();
    let now = context::block_height();

    let mut to = 0usize;
    let cnt = read_u16(tb, &mut to)? as usize;
    if cnt == 0 || cnt > MAX_T1 {
        return Err("bad T1 count");
    }
    let mut tot: u128 = 0;

    for _ in 0..cnt {
        let pre = read_slice(tb, &mut to, PRE_LEN)?;
        let cum = read_slice(tb, &mut to, 16)?;
        let psig = read_slice(tb, &mut to, SIG_LEN)?;
        let has_acc = read_u8(tb, &mut to)?;

        let p = parse_ticket(pre, &cid, &gen, &caddr)?;
        if p.class < 3
            || !eq_bytes(p.src, bid)
            || p.epoch != sep
            || !eq_bytes(p.payer, &opk_h)
            || !eq_bytes(p.ben, &bpk_h)
        {
            return Err("ticket mismatch");
        }
        if is_flag(SLOT_SETTLED, &p.tid) {
            return Err("already settled");
        }
        if p.seq <= lseq {
            return Err("already settled via Tier 2");
        }
        verify_ticket_sig(&opk, &p.tid, cum, psig)?;

        if has_acc == 1 {
            let cpk = read_slice(tb, &mut to, PK_LEN)?;
            let asig = read_slice(tb, &mut to, SIG_LEN)?;
            if !eq_bytes(&hdom(b"fort:frc134:pk:v1:", &[cpk]), p.veto_pk) {
                return Err("accept pk mismatch");
            }
            verify_sig(cpk, &hdom(b"fort:frc134:sig:accept:v1:", &[&p.tid]), asig)?;
        } else if has_acc != 0 {
            return Err("bad has_accept");
        } else {
            if p.tpol == 1 {
                return Err("ExplicitAccept needs AcceptAck");
            }
            let eligible = delivery_base(&p.tid, p.deadline)
                .saturating_add(p.sat)
                .saturating_add(p.relay)
                .saturating_add(p.fin);
            if now < eligible {
                return Err("before T_claim_eligible");
            }
        }

        let pay_i = if is_flag(SLOT_VETOED, &p.tid) {
            if p.vmode == 2 {
                mul_div_bps(p.gross, p.sbps)
            } else {
                return Err("ticket vetoed");
            }
        } else {
            p.gross
        };
        set_flag(SLOT_SETTLED, &p.tid);
        tot = tot.checked_add(pay_i).ok_or("overflow")?;
    }
    require_end(tb, to)?;
    if tot == 0 || tot > bal {
        return Err("bad T1 payable");
    }

    let th = primitives::sha3256(tb);
    let eh = primitives::sha3256(env_b);
    let bd = hdom(
        b"fort:frc134:sig:settle-t1:v1:",
        &[&cid, &gen, &caddr, bid, &sep.to_le_bytes(), &th, &tot.to_le_bytes(), &eh],
    );
    verify_sig(&bpk, &bd, bsig)?;
    let env = read_env_exact(env_b)?;
    let fe = tot.min(enc);
    let (t1_tot, acc_t1) = unpack_u128x2(&map_load(SLOT_BUCKET_T1_AMT, &bek));
    let new_t1_tot = t1_tot.checked_add(tot).ok_or("overflow")?;
    map_store(SLOT_BUCKET_T1_AMT, &bek, &pack_u128x2(new_t1_tot, acc_t1));
    custody::payout_from_bucket_sealed(bid, &tot.to_le_bytes(), &fe.to_le_bytes(), &env)
        .map_err(|_| "payout_sealed failed")?;
    emit_ev(b"ST1P", &[bid, &sep.to_le_bytes(), &tot.to_le_bytes()]);
    Ok(tot.to_le_bytes().to_vec())
}

#[inline(never)]
fn handle_settle_t2(input: &[u8], off: &mut usize) -> Res<Vec<u8>> {
    let bid = read_slice(input, off, 32)?;
    let ep = read_u64(input, off)?;
    let mseq = read_u64(input, off)?;
    let cum = read_u128(input, off)?;
    let mch = read_u64(input, off)?;
    let psig = read_prefixed(input, off)?;
    let bsig = read_prefixed(input, off)?;
    let env_b = read_prefixed(input, off)?;
    require_end(input, *off)?;

    if context::block_height() < mch {
        return Err("before maxClaimEligibleHeight");
    }
    let opk_h = map_load(SLOT_BUCKET_OWNER, bid);
    if is_zero32(&opk_h) {
        return Err("no bucket");
    }
    let bpk_h = map_load(SLOT_BUCKET_BEN, bid);
    let (_, sep, _, _) = unpack_u64x4(&map_load(SLOT_BUCKET_META, bid));
    if sep != ep {
        return Err("epoch mismatch");
    }
    let bek = be_key(bid, ep);
    let (rseq, lseq, _, _) = unpack_u64x4(&map_load(SLOT_BUCKET_WM, &bek));
    if mseq <= lseq {
        return Err("stale T2 seq");
    }
    let (lcum, acc_v) = unpack_u128x2(&map_load(SLOT_BUCKET_T2, &bek));
    if cum <= lcum {
        return Err("stale T2 cum");
    }
    let (vtot, _) = unpack_u128x2(&map_load(SLOT_BUCKET_VETO_AMT, &bek));
    let (t1_tot, acc_t1) = unpack_u128x2(&map_load(SLOT_BUCKET_T1_AMT, &bek));
    // `[FRC-004]` Deduct both newly vetoed tickets AND newly Tier-1-settled payouts (`t1_settled_total`).
    let unacc_v = vtot.saturating_sub(acc_v);
    let unacc_t1 = t1_tot.saturating_sub(acc_t1);
    let deduct_tot = unacc_v.checked_add(unacc_t1).ok_or("overflow")?;
    let pay = (cum - lcum)
        .checked_sub(deduct_tot)
        .ok_or("veto+t1 > T2 delta")?;
    if pay == 0 {
        return Err("zero T2 payable");
    }

    let info = custody::get_bucket(bid).ok_or("bucket missing")?;
    let bal = parse_u128(&info.balance_le)?;
    let enc = parse_u128(&info.encumbered_balance_le)?;
    if pay > bal {
        return Err("T2 payable > balance");
    }

    let (cid, gen, caddr) = load_domain();
    let cpd = hdom(
        b"fort:frc134:sig:tier2:v1:",
        &[
            &cid,
            &gen,
            &caddr,
            bid,
            &ep.to_le_bytes(),
            &mseq.to_le_bytes(),
            &cum.to_le_bytes(),
            &mch.to_le_bytes(),
        ],
    );
    verify_sig(&load_pk(&opk_h)?, &cpd, psig)?;
    let eh = primitives::sha3256(env_b);
    let bd = hdom(b"fort:frc134:sig:tier2-ben:v1:", &[&cpd, &pay.to_le_bytes(), &eh]);
    verify_sig(&load_pk(&bpk_h)?, &bd, bsig)?;

    let env = read_env_exact(env_b)?;
    map_store(SLOT_BUCKET_WM, &bek, &pack_u64x4(rseq, mseq, 0, 0));
    map_store(SLOT_BUCKET_T2, &bek, &pack_u128x2(cum, vtot));
    map_store(SLOT_BUCKET_T1_AMT, &bek, &pack_u128x2(t1_tot, t1_tot));
    let fe = pay.min(enc);
    custody::payout_from_bucket_sealed(bid, &pay.to_le_bytes(), &fe.to_le_bytes(), &env)
        .map_err(|_| "payout_sealed failed")?;
    emit_ev(b"ST2P", &[bid, &ep.to_le_bytes(), &mseq.to_le_bytes(), &pay.to_le_bytes()]);
    Ok(pay.to_le_bytes().to_vec())
}

#[inline(never)]
fn handle_reclaim(input: &[u8], off: &mut usize) -> Res<Vec<u8>> {
    let bid = read_slice(input, off, 32)?;
    let pl = read_prefixed(input, off)?;
    require_end(input, *off)?;
    if pl.len() < SIG_LEN + 16 {
        return Err("short reclaim payload");
    }
    let sig = &pl[..SIG_LEN];
    let exp_amt = parse_u128(&pl[SIG_LEN..SIG_LEN + 16])?;
    let env_b = &pl[SIG_LEN + 16..];

    let opk_h = map_load(SLOT_BUCKET_OWNER, bid);
    if is_zero32(&opk_h) {
        return Err("no bucket");
    }
    let (grace, sep, sexp, rnonce) = unpack_u64x4(&map_load(SLOT_BUCKET_META, bid));
    let info = custody::get_bucket(bid).ok_or("bucket missing")?;
    let now = context::block_height();
    if now < info.acceptance_expiry.saturating_add(grace) {
        return Err("inside grace window");
    }
    let mut enc = parse_u128(&info.encumbered_balance_le)?;
    if enc > 0 && info.final_reclaim_height > 0 && now >= info.final_reclaim_height {
        let _ = custody::expire_encumbrance(bid).map_err(|_| "expire_encumbrance failed")?;
        enc = 0;
    }
    let bal = parse_u128(&info.balance_le)?;
    let rel = bal.saturating_sub(enc);
    if rel != exp_amt {
        return Err("expectedAmount mismatch");
    }

    let (cid, gen, caddr) = load_domain();
    let eh = primitives::sha3256(env_b);
    let d = hdom(
        b"fort:frc134:sig:reclaim:v1:",
        &[
            &cid,
            &gen,
            &caddr,
            bid,
            &sep.to_le_bytes(),
            &rnonce.to_le_bytes(),
            &exp_amt.to_le_bytes(),
            &eh,
        ],
    );
    verify_sig(&load_pk(&opk_h)?, &d, sig)?;
    let nn = rnonce.checked_add(1).ok_or("nonce overflow")?;
    map_store(SLOT_BUCKET_META, bid, &pack_u64x4(grace, sep, sexp, nn));

    if rel > 0 {
        if env_b.is_empty() {
            return Err("missing reclaim env");
        }
        let env = read_env_exact(env_b)?;
        custody::release_bucket_to_free(bid, &rel.to_le_bytes()).map_err(|_| "release failed")?;
        custody::emit_sealed_output(&rel.to_le_bytes(), &env).map_err(|_| "emit_sealed failed")?;
    } else if !env_b.is_empty() {
        return Err("unexpected reclaim env");
    }
    if enc == 0 && bal == rel {
        let _ = custody::close_bucket(bid);
    }
    Ok(rel.to_le_bytes().to_vec())
}

#[inline(never)]
fn handle_slash(input: &[u8], off: &mut usize) -> Res<Vec<u8>> {
    let t1 = read_prefixed(input, off)?;
    let t2 = read_prefixed(input, off)?;
    require_end(input, *off)?;
    if t1.len() != HELD_LEN || t2.len() != HELD_LEN {
        return Err("bad HeldTicket len");
    }
    let (cid, gen, caddr) = load_domain();
    let p1 = parse_ticket(&t1[..PRE_LEN], &cid, &gen, &caddr)?;
    let p2 = parse_ticket(&t2[..PRE_LEN], &cid, &gen, &caddr)?;
    let c1 = &t1[PRE_LEN..PRE_LEN + 16];
    let c2 = &t2[PRE_LEN..PRE_LEN + 16];

    if p1.class > 2 || p2.class > 2
        || !eq_bytes(p1.src, p2.src)
        || p1.epoch != p2.epoch
        || p1.seq != p2.seq
    {
        return Err("not vault equivocation");
    }
    if eq_bytes(&p1.tid, &p2.tid) && eq_bytes(c1, c2) {
        return Err("identical tickets");
    }

    let vid = p1.src;
    if is_zero32(&map_load(SLOT_VAULT_OWNER, vid)) {
        return Err("no vault");
    }
    let tpk_h = map_load(SLOT_VAULT_TICKET, vid);
    if !eq_bytes(p1.payer, &tpk_h) || !eq_bytes(p2.payer, &tpk_h) {
        return Err("payer != ticketPk");
    }
    let (delay, _, vep, flags) = unpack_u64x4(&map_load(SLOT_VAULT_META, vid));
    // `[FRC-002]` Permit equivocation slashing for `p1.epoch <= vep` within dispute windows
    // regardless of pending withdrawal state.
    if p1.epoch == 0 || p1.epoch > vep || (flags & FLAG_SLASHED) != 0 {
        return Err("bad vault epoch/state");
    }
    let now = context::block_height();
    if p1.epoch < vep {
        let w1 = delivery_base(&p1.tid, p1.deadline)
            .saturating_add(p1.sat)
            .saturating_add(p1.relay)
            .saturating_add(p1.fin)
            .saturating_add(delay);
        let w2 = delivery_base(&p2.tid, p2.deadline)
            .saturating_add(p2.sat)
            .saturating_add(p2.relay)
            .saturating_add(p2.fin)
            .saturating_add(delay);
        if now > w1.max(w2) {
            return Err("past vault dispute window");
        }
    }
    let tpk = load_pk(&tpk_h)?;
    verify_ticket_sig(&tpk, &p1.tid, c1, &t1[PRE_LEN + 16..])?;
    verify_ticket_sig(&tpk, &p2.tid, c2, &t2[PRE_LEN + 16..])?;

    let (bal, bond) = unpack_u128x2(&map_load(SLOT_VAULT_BAL, vid));
    let slash = bond.min(bal);
    let rem_bal = bal - slash;
    map_store(SLOT_VAULT_BAL, vid, &pack_u128x2(rem_bal, 0));
    map_store(SLOT_VAULT_META, vid, &pack_u64x4(delay, 0, vep, flags | FLAG_SLASHED));
    let close_h = now.saturating_add(delay.max(MIN_INSOLV_WINDOW));
    map_store(SLOT_VAULT_INSOLV_WIN, vid, &pack_u64x4(now, close_h, 0, 0));
    map_store(SLOT_VAULT_INSOLV_BAL, vid, &pack_u128x2(rem_bal, 0));
    if slash > 0 {
        custody::burn_custody(&slash.to_le_bytes()).map_err(|_| "burn_custody failed")?;
    }
    emit_ev(b"SLSH", &[vid, &slash.to_le_bytes()]);
    Ok(slash.to_le_bytes().to_vec())
}

/// `claimInsolvencyProRata(bytes32 vaultId, bytes ticketsOrBen, bytes beneficiarySig, bytes payoutEnvBytes) -> uint128`
///
/// `[FRC-002]` / `[FRC-004]` Two-phase pro-rata insolvency distribution on slashed vaults with full
/// `ExplicitAccept` (`AcceptAck`) enforcement:
/// - **Phase 1 (`payoutEnvBytes` empty, `now < close_height`):** Creditors register all valid,
///   non-vetoed, unsettled pre-freeze tickets (enforcing `AcceptAck` on `tpol == 1`, and admitting
///   all valid `tpol == 0` pre-freeze tickets regardless of whether `T_claim_eligible > close_h`),
///   accumulating `total_claims` and per-beneficiary claims.
/// - **Phase 2 (`payoutEnvBytes` non-empty, `now >= close_height`):** Registered creditors claim
///   their exact proportional pro-rata share `floor(ben_claim * frozen_bal / total_claims)` via
///   `custody::emit_sealed_output` (pass `ticketsOrBen = ben_pk_hash[32]` or registered tickets blob).
#[inline(never)]
fn handle_insolvency(input: &[u8], off: &mut usize) -> Res<Vec<u8>> {
    let vid = read_slice(input, off, 32)?;
    let tb = read_prefixed(input, off)?;
    let bsig = read_prefixed(input, off)?;
    let env_b = read_prefixed(input, off)?;
    require_end(input, *off)?;

    if is_zero32(&map_load(SLOT_VAULT_OWNER, vid)) {
        return Err("no vault");
    }
    let (_, _, vep, flags) = unpack_u64x4(&map_load(SLOT_VAULT_META, vid));
    if (flags & FLAG_SLASHED) == 0 {
        return Err("vault not slashed");
    }
    let (bal, bond) = unpack_u128x2(&map_load(SLOT_VAULT_BAL, vid));
    if bal == 0 {
        return Err("vault empty");
    }
    let (_, close_h, _, _) = unpack_u64x4(&map_load(SLOT_VAULT_INSOLV_WIN, vid));
    let (frozen_bal, total_claims) = unpack_u128x2(&map_load(SLOT_VAULT_INSOLV_BAL, vid));
    let (cid, gen, caddr) = load_domain();
    let now = context::block_height();

    if env_b.is_empty() {
        // Phase 1: Register creditor claims before `close_h`.
        if now >= close_h {
            return Err("insolvency registration closed");
        }
        let tpk_h = map_load(SLOT_VAULT_TICKET, vid);
        let tpk = load_pk(&tpk_h)?;

        let mut to = 0usize;
        let cnt = read_u16(tb, &mut to)? as usize;
        if cnt == 0 || cnt > MAX_T1 {
            return Err("bad claim count");
        }
        let mut tot: u128 = 0;
        let mut ben_h: Option<[u8; 32]> = None;

        for _ in 0..cnt {
            let pre = read_slice(tb, &mut to, PRE_LEN)?;
            let cum = read_slice(tb, &mut to, 16)?;
            let psig = read_slice(tb, &mut to, SIG_LEN)?;
            let has_acc = read_u8(tb, &mut to)?;

            let p = parse_ticket(pre, &cid, &gen, &caddr)?;
            if p.class > 2 || !eq_bytes(p.src, vid) || p.epoch > vep || !eq_bytes(p.payer, &tpk_h) {
                return Err("insolvency ticket mismatch");
            }
            if let Some(ref eb) = ben_h {
                if !eq_bytes(p.ben, eb) {
                    return Err("mixed beneficiaries");
                }
            } else {
                let mut b = [0u8; 32];
                b.copy_from_slice(p.ben);
                ben_h = Some(b);
            }
            if is_flag(SLOT_VETOED, &p.tid)
                || is_flag(SLOT_SETTLED, &p.tid)
                || is_flag(SLOT_INSOLV_REG, &p.tid)
            {
                return Err("vetoed, settled, or already registered");
            }
            verify_ticket_sig(&tpk, &p.tid, cum, psig)?;
            if has_acc == 1 {
                let cpk = read_slice(tb, &mut to, PK_LEN)?;
                let asig = read_slice(tb, &mut to, SIG_LEN)?;
                if !eq_bytes(&hdom(b"fort:frc134:pk:v1:", &[cpk]), p.veto_pk) {
                    return Err("accept pk mismatch");
                }
                verify_sig(cpk, &hdom(b"fort:frc134:sig:accept:v1:", &[&p.tid]), asig)?;
            } else if has_acc != 0 {
                return Err("bad has_accept");
            } else if p.tpol == 1 {
                return Err("ExplicitAccept needs AcceptAck");
            }
            // `[FRC-002]` Admit all valid pre-freeze AutoRelease (`tpol == 0`) tickets during
            // Phase 1 registration regardless of whether `T_claim_eligible > close_h`.
            set_flag(SLOT_INSOLV_REG, &p.tid);
            tot = tot.checked_add(p.gross).ok_or("overflow")?;
        }
        require_end(tb, to)?;
        if tot == 0 {
            return Err("zero claim");
        }
        let bh = ben_h.ok_or("no beneficiary")?;
        let th = primitives::sha3256(tb);
        let bd = hdom(
            b"fort:frc134:sig:insolvency-reg:v1:",
            &[&cid, &gen, &caddr, vid, &vep.to_le_bytes(), &th, &tot.to_le_bytes()],
        );
        verify_sig(&load_pk(&bh)?, &bd, bsig)?;

        let ibk = insolv_ben_key(vid, &bh);
        let (prev_ben, paid_flag) = unpack_u128x2(&map_load(SLOT_INSOLV_BEN_CLAIM, &ibk));
        if paid_flag != 0 {
            return Err("already paid");
        }
        let new_ben = prev_ben.checked_add(tot).ok_or("overflow")?;
        let new_tot = total_claims.checked_add(tot).ok_or("overflow")?;
        map_store(SLOT_INSOLV_BEN_CLAIM, &ibk, &pack_u128x2(new_ben, 0));
        map_store(SLOT_VAULT_INSOLV_BAL, vid, &pack_u128x2(frozen_bal, new_tot));
        emit_ev(b"INSR", &[vid, &bh, &tot.to_le_bytes()]);
        Ok(tot.to_le_bytes().to_vec())
    } else {
        // Phase 2: Pro-rata distribution after `close_h`.
        if now < close_h {
            return Err("before insolvency claim close");
        }
        if total_claims == 0 || tb.len() != 32 {
            return Err("bad Phase 2 claim payload");
        }
        let bh = tb;
        let ibk = insolv_ben_key(vid, bh);
        let (reg_amt, paid_flag) = unpack_u128x2(&map_load(SLOT_INSOLV_BEN_CLAIM, &ibk));
        if reg_amt == 0 || paid_flag != 0 {
            return Err("no unpaid insolvency claim");
        }
        let pr = if total_claims <= frozen_bal {
            reg_amt
        } else {
            mul_div_u128(reg_amt, frozen_bal, total_claims)?
        };
        let pay = pr.min(bal);
        if pay == 0 {
            return Err("zero payout");
        }
        let th = primitives::sha3256(tb);
        let eh = primitives::sha3256(env_b);
        let bd = hdom(
            b"fort:frc134:sig:insolvency:v1:",
            &[&cid, &gen, &caddr, vid, &vep.to_le_bytes(), &th, &pay.to_le_bytes(), &eh],
        );
        verify_sig(&load_pk(bh)?, &bd, bsig)?;
        let env = read_env_exact(env_b)?;
        map_store(SLOT_INSOLV_BEN_CLAIM, &ibk, &pack_u128x2(reg_amt, 1));
        map_store(SLOT_VAULT_BAL, vid, &pack_u128x2(bal - pay, bond));
        custody::emit_sealed_output(&pay.to_le_bytes(), &env).map_err(|_| "emit_sealed failed")?;
        emit_ev(b"INSP", &[vid, &pay.to_le_bytes()]);
        Ok(pay.to_le_bytes().to_vec())
    }
}

fn execute_inner(input: &[u8]) -> Res<Vec<u8>> {
    if input.len() < 4 {
        return Err("missing selector");
    }
    let sel = [input[0], input[1], input[2], input[3]];
    let mut off = 4usize;

    if sel == SEL_INIT {
        return handle_init(input, &mut off);
    }
    if sel == SEL_SUPPORTS_INTERFACE {
        let iid = read_slice(input, &mut off, 4)?;
        require_end(input, off)?;
        return Ok(vec![u8::from(iid == IFRC165_ID || iid == IFRC134_ID)]);
    }

    require_init()?;
    match sel {
        SEL_REGISTER_KEY => handle_register_key(input, &mut off),
        SEL_CREATE_VAULT => handle_create_vault(input, &mut off),
        SEL_DEPOSIT_VAULT => handle_deposit_vault(input, &mut off),
        SEL_REQUEST_WITHDRAW => handle_request_withdraw(input, &mut off),
        SEL_FINALIZE_WITHDRAW => handle_finalize_withdraw(input, &mut off),
        SEL_OPEN_BUCKET => handle_open_bucket(input, &mut off),
        SEL_RESIZE_BUCKET_COSIGNED => handle_resize_cosigned(input, &mut off),
        SEL_REBALANCE_BUCKETS => handle_rebalance(input, &mut off),
        SEL_REGISTER_CLAIM => handle_register_claim(input, &mut off),
        SEL_SUBMIT_COMPLETION_CLAIM => handle_completion_claim(input, &mut off),
        SEL_VETO_TICKET => handle_veto(input, &mut off),
        SEL_SETTLE_BATCH_TIER1 => handle_settle_t1(input, &mut off),
        SEL_SETTLE_CHECKPOINT_TIER2 => handle_settle_t2(input, &mut off),
        SEL_RECLAIM_EXPIRED => handle_reclaim(input, &mut off),
        SEL_SLASH_EQUIVOCATION => handle_slash(input, &mut off),
        SEL_CLAIM_INSOLVENCY_PRO_RATA => handle_insolvency(input, &mut off),
        _ => Err("unknown selector"),
    }
}

struct Frc134Settlement;

impl Guest for Frc134Settlement {
    fn execute(input: Vec<u8>) -> Result<Vec<u8>, String> {
        execute_inner(&input).map_err(String::from)
    }
}

#[cfg(not(test))]
export!(Frc134Settlement);

#[cfg(test)]
mod tests;
