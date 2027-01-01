//! Reference FIP-115 General Shielded Custody & Exclusive Reservation Bucket test contract
//! exercising every `solid:chain-ctx/custody@0.1.0` host primitive for `v0.7.0` adversarial testing.
#![cfg_attr(not(test), no_std)]
extern crate alloc;

#[cfg(not(test))]
use alloc::string::{String, ToString};
#[cfg(not(test))]
use alloc::vec::Vec;
#[cfg(not(test))]
use core::alloc::{GlobalAlloc, Layout};
#[cfg(not(test))]
use core::cell::UnsafeCell;

#[cfg(test)]
use std::{string::String, string::ToString, vec::Vec};

#[cfg(not(test))]
#[repr(align(16))]
struct BumpAlloc {
    buf: UnsafeCell<[u8; 256 * 1024]>,
    pos: UnsafeCell<usize>,
}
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
#[allow(dead_code)]
mod host_mock {
    use std::cell::RefCell;

    thread_local! {
        pub static LAST_EMITTED_EK_LEN: RefCell<usize> = const { RefCell::new(0) };
    }

    pub trait Guest {
        fn execute(input: Vec<u8>) -> Result<Vec<u8>, String>;
    }

    pub mod solid {
        pub mod chain_ctx {
            pub mod context {
                pub fn delegate_call(_impl_addr: &[u8], _payload: &[u8]) -> Result<Vec<u8>, String> {
                    Err("mock".into())
                }
                pub fn emit_shielded_output(
                    ek: &[u8],
                    _spk: &[u8],
                    _val: &[u8],
                    _memo: &[u8],
                ) -> Result<Vec<u8>, String> {
                    if ek.len() != 1569 || ek.first().copied() != Some(0x02) {
                        return Err("host expects 1569-byte 0x02 || ML-KEM-1024 ek".into());
                    }
                    crate::host_mock::LAST_EMITTED_EK_LEN.with(|l| *l.borrow_mut() = ek.len());
                    Ok(vec![0xAAu8; 32])
                }
            }
            pub mod custody {
                pub struct RebalanceOp {
                    pub bucket_id: Vec<u8>,
                    pub is_expand: bool,
                    pub delta_le: Vec<u8>,
                    pub new_acceptance_expiry: Option<u64>,
                }
                pub struct SealedNoteEnvelope {
                    pub spend_pk: Vec<u8>,
                    pub blinding: Vec<u8>,
                    pub kem_ciphertext: Vec<u8>,
                    pub aead_ciphertext: Vec<u8>,
                }
                pub fn accept_custody() -> Result<Vec<u8>, String> { Ok(0u128.to_le_bytes().to_vec()) }
                pub fn custody_balances() -> (Vec<u8>, Vec<u8>, Vec<u8>) { (vec![0;16], vec![0;16], vec![0;16]) }
                pub fn reserve_bucket(_b: &[u8], _o: &[u8], _ben: &[u8], _a: &[u8], _e: u64) -> Result<u64, String> { Ok(1) }
                pub fn encumber_bucket(_b: &[u8], _a: &[u8], _f: u64) -> Result<(), String> { Ok(()) }
                pub fn release_bucket_to_free(_b: &[u8], _v: &[u8]) -> Result<(), String> { Ok(()) }
                pub fn expire_encumbrance(_b: &[u8]) -> Result<Vec<u8>, String> { Ok(vec![0;16]) }
                pub fn close_bucket(_b: &[u8]) -> Result<(), String> { Ok(()) }
                pub fn recycle_bucket(_b: &[u8], _o: &[u8], _ben: &[u8], _a: &[u8], _e: u64) -> Result<u64, String> { Ok(2) }
                pub fn payout_from_bucket_sealed(_b: &[u8], _v: &[u8], _fe: &[u8], _env: &SealedNoteEnvelope) -> Result<Vec<u8>, String> { Ok(vec![0;32]) }
                pub fn burn_from_bucket(_b: &[u8], _v: &[u8], _fe: &[u8]) -> Result<(), String> { Ok(()) }
                pub fn burn_custody(_v: &[u8]) -> Result<(), String> { Ok(()) }
                pub fn emit_sealed_output(_v: &[u8], _env: &SealedNoteEnvelope) -> Result<Vec<u8>, String> { Ok(vec![0;32]) }
                pub fn rebalance_buckets_batch(_ops: &[RebalanceOp]) -> Result<(), String> { Ok(()) }
            }
        }
    }
}

#[cfg(not(test))]
use solid::chain_ctx::context;
#[cfg(not(test))]
use solid::chain_ctx::custody::{self, RebalanceOp, SealedNoteEnvelope};

#[cfg(test)]
use host_mock::solid::chain_ctx::context;
#[cfg(test)]
use host_mock::solid::chain_ctx::custody::{self, RebalanceOp, SealedNoteEnvelope};
#[cfg(test)]
use host_mock::Guest;

fn read_slice<'a>(inp: &'a [u8], off: &mut usize, n: usize) -> Result<&'a [u8], String> {
    let end = off.checked_add(n).ok_or("input overflow")?;
    if end > inp.len() {
        return Err("truncated input".into());
    }
    let s = &inp[*off..end];
    *off = end;
    Ok(s)
}

fn require_end(inp: &[u8], off: usize) -> Result<(), String> {
    if off != inp.len() {
        return Err("trailing input".into());
    }
    Ok(())
}

fn read_u64(inp: &[u8], off: &mut usize) -> Result<u64, String> {
    let b = read_slice(inp, off, 8)?;
    Ok(u64::from_le_bytes(b.try_into().unwrap()))
}

fn read_sealed_envelope(inp: &[u8], off: &mut usize) -> Result<SealedNoteEnvelope, String> {
    let spend_pk = read_slice(inp, off, 32)?.to_vec();
    let blinding = read_slice(inp, off, 32)?.to_vec();
    let kem_len = u16::from_le_bytes(read_slice(inp, off, 2)?.try_into().unwrap()) as usize;
    let kem_ciphertext = read_slice(inp, off, kem_len)?.to_vec();
    let aead_len = u16::from_le_bytes(read_slice(inp, off, 2)?.try_into().unwrap()) as usize;
    let aead_ciphertext = read_slice(inp, off, aead_len)?.to_vec();
    Ok(SealedNoteEnvelope {
        spend_pk,
        blinding,
        kem_ciphertext,
        aead_ciphertext,
    })
}

struct CustodyVault;

impl Guest for CustodyVault {
    fn execute(input: Vec<u8>) -> Result<Vec<u8>, String> {
        if input.is_empty() {
            return Err("empty opcode".into());
        }
        let op = input[0];
        let mut off = 1usize;
        match op {
            // 0x01: accept-custody() -> returns accepted u128 LE
            0x01 => {
                require_end(&input, off)?;
                custody::accept_custody()
            }
            // 0x02: ignore attached value (returns Ok WITHOUT calling accept-custody — host MUST revert!)
            0x02 => {
                require_end(&input, off)?;
                Ok(Vec::new())
            }
            // 0x03: double accept-custody() -> second call MUST fail!
            0x03 => {
                require_end(&input, off)?;
                let _ = custody::accept_custody()?;
                custody::accept_custody()
            }
            // 0x04: delegate-call child that accepts & reverts, then parent accepts cleanly!
            0x04 => {
                let impl_addr = read_slice(&input, &mut off, 32)?;
                require_end(&input, off)?;
                let child_res = context::delegate_call(impl_addr, &[0x05]);
                if child_res.is_ok() {
                    return Err("expected child delegate to revert".into());
                }
                custody::accept_custody()
            }
            // 0x05: helper for 0x04 — calls accept-custody() then explicitly reverts!
            0x05 => {
                require_end(&input, off)?;
                let _ = custody::accept_custody()?;
                Err("intentional child revert after accept".into())
            }
            // 0x06: custody-balances() -> 48 bytes (total || reserved || free)
            0x06 => {
                require_end(&input, off)?;
                let (t, r, f) = custody::custody_balances();
                let mut out = Vec::with_capacity(48);
                out.extend_from_slice(&t);
                out.extend_from_slice(&r);
                out.extend_from_slice(&f);
                Ok(out)
            }
            // 0x07: accept-custody() + reserve-bucket(bucket_id, owner_id, beneficiary_id, amount_le, expiry)
            0x07 => {
                let bid = read_slice(&input, &mut off, 32)?;
                let oid = read_slice(&input, &mut off, 32)?;
                let ben = read_slice(&input, &mut off, 32)?;
                let amt = read_slice(&input, &mut off, 16)?;
                let exp = read_u64(&input, &mut off)?;
                require_end(&input, off)?;
                let _ = custody::accept_custody()?;
                let ep = custody::reserve_bucket(bid, oid, ben, amt, exp)?;
                Ok(ep.to_le_bytes().to_vec())
            }
            // 0x08: reserve-bucket only (no accept)
            0x08 => {
                let bid = read_slice(&input, &mut off, 32)?;
                let oid = read_slice(&input, &mut off, 32)?;
                let ben = read_slice(&input, &mut off, 32)?;
                let amt = read_slice(&input, &mut off, 16)?;
                let exp = read_u64(&input, &mut off)?;
                require_end(&input, off)?;
                let ep = custody::reserve_bucket(bid, oid, ben, amt, exp)?;
                Ok(ep.to_le_bytes().to_vec())
            }
            // 0x09: encumber-bucket(bucket_id, add_le, new_final_reclaim)
            0x09 => {
                let bid = read_slice(&input, &mut off, 32)?;
                let add = read_slice(&input, &mut off, 16)?;
                let final_h = read_u64(&input, &mut off)?;
                require_end(&input, off)?;
                custody::encumber_bucket(bid, add, final_h)?;
                Ok(Vec::new())
            }
            // 0x0A: release-bucket-to-free(bucket_id, val_le)
            0x0A => {
                let bid = read_slice(&input, &mut off, 32)?;
                let val = read_slice(&input, &mut off, 16)?;
                require_end(&input, off)?;
                custody::release_bucket_to_free(bid, val)?;
                Ok(Vec::new())
            }
            // 0x0B: expire-encumbrance(bucket_id) -> returns cleared u128 LE
            0x0B => {
                let bid = read_slice(&input, &mut off, 32)?;
                require_end(&input, off)?;
                custody::expire_encumbrance(bid)
            }
            // 0x0C: close-bucket(bucket_id)
            0x0C => {
                let bid = read_slice(&input, &mut off, 32)?;
                require_end(&input, off)?;
                custody::close_bucket(bid)?;
                Ok(Vec::new())
            }
            // 0x0D: recycle-bucket(bucket_id, owner_id, beneficiary_id, amount_le, expiry) -> epoch u64 LE
            0x0D => {
                let bid = read_slice(&input, &mut off, 32)?;
                let oid = read_slice(&input, &mut off, 32)?;
                let ben = read_slice(&input, &mut off, 32)?;
                let amt = read_slice(&input, &mut off, 16)?;
                let exp = read_u64(&input, &mut off)?;
                require_end(&input, off)?;
                let ep = custody::recycle_bucket(bid, oid, ben, amt, exp)?;
                Ok(ep.to_le_bytes().to_vec())
            }
            // 0x0E: payout-from-bucket-sealed(bucket_id, val_le, from_enc_le, envelope) -> cm
            0x0E => {
                let bid = read_slice(&input, &mut off, 32)?;
                let val = read_slice(&input, &mut off, 16)?;
                let from_enc = read_slice(&input, &mut off, 16)?;
                let env = read_sealed_envelope(&input, &mut off)?;
                require_end(&input, off)?;
                custody::payout_from_bucket_sealed(bid, val, from_enc, &env)
            }
            // 0x0F: burn-from-bucket(bucket_id, val_le, from_enc_le)
            0x0F => {
                let bid = read_slice(&input, &mut off, 32)?;
                let val = read_slice(&input, &mut off, 16)?;
                let from_enc = read_slice(&input, &mut off, 16)?;
                require_end(&input, off)?;
                custody::burn_from_bucket(bid, val, from_enc)?;
                Ok(Vec::new())
            }
            // 0x10: burn-custody(val_le)
            0x10 => {
                let val = read_slice(&input, &mut off, 16)?;
                require_end(&input, off)?;
                custody::burn_custody(val)?;
                Ok(Vec::new())
            }
            // 0x11: emit-sealed-output(val_le, envelope)
            0x11 => {
                let val = read_slice(&input, &mut off, 16)?;
                let env = read_sealed_envelope(&input, &mut off)?;
                require_end(&input, off)?;
                custody::emit_sealed_output(val, &env)
            }
            // 0x12: legacy emit-shielded-output(ek, spk, val_le) — must NEVER spend reserved_total!
            // `[FRC-009]` Updated for FIP-118: requires 1,569-byte `0x02 || ML-KEM-1024 ek`
            // and rejects retired 1,184-byte ML-KEM-768 keys.
            0x12 => {
                let ek = read_slice(&input, &mut off, 1569)?;
                if ek[0] != 0x02 {
                    return Err("unsupported kem_alg (expected 0x02 ML-KEM-1024)".into());
                }
                let spk = read_slice(&input, &mut off, 32)?;
                let val = read_slice(&input, &mut off, 16)?;
                require_end(&input, off)?;
                context::emit_shielded_output(ek, spk, val, b"legacy")
            }
            // 0x13: rebalance-buckets-batch(count: u8, [bid(32), is_expand(1), delta(16)]...)
            0x13 => {
                let count = read_slice(&input, &mut off, 1)?[0] as usize;
                let mut ops = Vec::with_capacity(count);
                for _ in 0..count {
                    let bid = read_slice(&input, &mut off, 32)?.to_vec();
                    let is_expand = read_slice(&input, &mut off, 1)?[0] != 0;
                    let delta = read_slice(&input, &mut off, 16)?.to_vec();
                    ops.push(RebalanceOp {
                        bucket_id: bid,
                        is_expand,
                        delta_le: delta,
                        new_acceptance_expiry: None,
                    });
                }
                require_end(&input, off)?;
                custody::rebalance_buckets_batch(&ops)?;
                Ok(Vec::new())
            }
            // 0x14: full V11 flow in one tx: accept -> reserve -> payout-from-bucket-sealed -> burn-from-bucket
            0x14 => {
                let bid = read_slice(&input, &mut off, 32)?;
                let oid = read_slice(&input, &mut off, 32)?;
                let ben = read_slice(&input, &mut off, 32)?;
                let reserve_amt = read_slice(&input, &mut off, 16)?;
                let exp = read_u64(&input, &mut off)?;
                let payout_amt = read_slice(&input, &mut off, 16)?;
                let burn_amt = read_slice(&input, &mut off, 16)?;
                let env = read_sealed_envelope(&input, &mut off)?;
                require_end(&input, off)?;
                let _ = custody::accept_custody()?;
                let _ = custody::reserve_bucket(bid, oid, ben, reserve_amt, exp)?;
                let cm = custody::payout_from_bucket_sealed(bid, payout_amt, &[0u8; 16], &env)?;
                custody::burn_from_bucket(bid, burn_amt, &[0u8; 16])?;
                Ok(cm)
            }
            _ => Err("unknown opcode".to_string()),
        }
    }
}

#[cfg(not(test))]
export!(CustodyVault);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frc009_op12_rejects_1184_and_accepts_1569_mlkem1024() {
        let mut legacy = vec![0x12u8];
        legacy.extend_from_slice(&vec![0xAAu8; 1184]);
        legacy.extend_from_slice(&[0x11u8; 32]);
        legacy.extend_from_slice(&100u128.to_le_bytes());
        assert!(CustodyVault::execute(legacy).is_err(), "1,184-byte ML-KEM-768 ek must be rejected");

        let mut bad_alg = vec![0x12u8];
        bad_alg.push(0x01);
        bad_alg.extend_from_slice(&vec![0xBBu8; 1568]);
        bad_alg.extend_from_slice(&[0x11u8; 32]);
        bad_alg.extend_from_slice(&100u128.to_le_bytes());
        assert!(CustodyVault::execute(bad_alg).is_err(), "non-0x02 kem_alg must be rejected");

        let mut valid = vec![0x12u8];
        valid.push(0x02);
        valid.extend_from_slice(&vec![0xCCu8; 1568]);
        valid.extend_from_slice(&[0x11u8; 32]);
        valid.extend_from_slice(&100u128.to_le_bytes());
        let res = CustodyVault::execute(valid).expect("1,569-byte 0x02 ML-KEM-1024 ek must succeed");
        assert_eq!(res.len(), 32);
        assert_eq!(host_mock::LAST_EMITTED_EK_LEN.with(|l| *l.borrow()), 1569);
    }

    fn dummy_env_bytes() -> Vec<u8> {
        let mut e = Vec::new();
        e.extend_from_slice(&[0x11u8; 32]); // spend_pk
        e.extend_from_slice(&[0x22u8; 32]); // blinding
        e.extend_from_slice(&4u16.to_le_bytes());
        e.extend_from_slice(&[0x33u8; 4]); // kem_ct
        e.extend_from_slice(&4u16.to_le_bytes());
        e.extend_from_slice(&[0x44u8; 4]); // aead_ct
        e
    }

    #[test]
    fn frc004_all_opcodes_reject_trailing_calldata() {
        let env = dummy_env_bytes();
        let mut op12 = vec![0x12u8, 0x02];
        op12.extend_from_slice(&vec![0xCCu8; 1568]);
        op12.extend_from_slice(&[0x11u8; 32]);
        op12.extend_from_slice(&100u128.to_le_bytes());

        let mut op13 = vec![0x13u8, 1];
        op13.extend_from_slice(&[0xAAu8; 32]);
        op13.push(1);
        op13.extend_from_slice(&10u128.to_le_bytes());

        let mut op14 = vec![0x14u8];
        op14.extend_from_slice(&[0xAAu8; 32]);
        op14.extend_from_slice(&[0xBBu8; 32]);
        op14.extend_from_slice(&[0xCCu8; 32]);
        op14.extend_from_slice(&100u128.to_le_bytes());
        op14.extend_from_slice(&500u64.to_le_bytes());
        op14.extend_from_slice(&40u128.to_le_bytes());
        op14.extend_from_slice(&10u128.to_le_bytes());
        op14.extend_from_slice(&env);

        let cases: Vec<(u8, Vec<u8>, bool)> = vec![
            (0x01, vec![0x01], true),
            (0x02, vec![0x02], true),
            (0x03, vec![0x03], true),
            (0x04, [&[0x04][..], &[0xAAu8; 32]].concat(), true),
            (0x05, vec![0x05], false), // 0x05 intentionally reverts after accept
            (0x06, vec![0x06], true),
            (0x07, [&[0x07][..], &[1u8; 32], &[2u8; 32], &[3u8; 32], &10u128.to_le_bytes(), &50u64.to_le_bytes()].concat(), true),
            (0x08, [&[0x08][..], &[1u8; 32], &[2u8; 32], &[3u8; 32], &10u128.to_le_bytes(), &50u64.to_le_bytes()].concat(), true),
            (0x09, [&[0x09][..], &[1u8; 32], &10u128.to_le_bytes(), &50u64.to_le_bytes()].concat(), true),
            (0x0A, [&[0x0A][..], &[1u8; 32], &10u128.to_le_bytes()].concat(), true),
            (0x0B, [&[0x0B][..], &[1u8; 32]].concat(), true),
            (0x0C, [&[0x0C][..], &[1u8; 32]].concat(), true),
            (0x0D, [&[0x0D][..], &[1u8; 32], &[2u8; 32], &[3u8; 32], &10u128.to_le_bytes(), &50u64.to_le_bytes()].concat(), true),
            (0x0E, [&[0x0E][..], &[1u8; 32], &10u128.to_le_bytes(), &0u128.to_le_bytes(), &env].concat(), true),
            (0x0F, [&[0x0F][..], &[1u8; 32], &10u128.to_le_bytes(), &0u128.to_le_bytes()].concat(), true),
            (0x10, [&[0x10][..], &10u128.to_le_bytes()].concat(), true),
            (0x11, [&[0x11][..], &10u128.to_le_bytes(), &env].concat(), true),
            (0x12, op12, true),
            (0x13, op13, true),
            (0x14, op14, true),
        ];

        for (op, exact, expect_ok) in cases {
            if expect_ok {
                assert!(
                    CustodyVault::execute(exact.clone()).is_ok(),
                    "opcode 0x{op:02X} exact calldata must succeed"
                );
            } else {
                let err = CustodyVault::execute(exact.clone()).unwrap_err();
                assert!(
                    err.contains("intentional child revert"),
                    "opcode 0x{op:02X} exact calldata unexpected err: {err}"
                );
            }
            let mut with_trailing = exact;
            with_trailing.push(0xFF);
            let err = CustodyVault::execute(with_trailing).unwrap_err();
            assert!(
                err.contains("trailing input"),
                "FRC-004: opcode 0x{op:02X} MUST reject trailing bytes (got: {err})"
            );
        }
    }
}
