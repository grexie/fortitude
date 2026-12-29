#![no_std]

extern crate alloc;

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;

/// Minimal deterministic bump allocator inside bounded Wasm linear memory (zero WASI imports!).
/// `[FRC-009]` Explicitly 16-byte aligned so 8- and 16-byte allocations inside `heap` never cause UB.
#[repr(align(16))]
struct BumpAlloc<const N: usize> {
    heap: UnsafeCell<[u8; N]>,
    offset: UnsafeCell<usize>,
}
const _: () = assert!(core::mem::align_of::<BumpAlloc<16>>() >= 16);

unsafe impl<const N: usize> Sync for BumpAlloc<N> {}

unsafe impl<const N: usize> GlobalAlloc for BumpAlloc<N> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let off = &mut *self.offset.get();
        let align = layout.align().max(8);
        let start = (*off).saturating_add(align - 1) & !(align - 1);
        let end = start.saturating_add(layout.size());
        if end > N {
            return core::ptr::null_mut();
        }
        *off = end;
        (*self.heap.get()).as_mut_ptr().add(start)
    }

    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {}
}

#[global_allocator]
static ALLOC: BumpAlloc<{ 256 * 1024 }> = BumpAlloc {
    heap: UnsafeCell::new([0u8; 256 * 1024]),
    offset: UnsafeCell::new(0),
};

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}

#[no_mangle]
pub unsafe extern "C" fn cabi_realloc(
    old_ptr: *mut u8,
    old_size: usize,
    align: usize,
    new_size: usize,
) -> *mut u8 {
    // `[FRC-009]` Validate power-of-two alignment and trap on OOM instead of returning null.
    let eff_align = align.max(1);
    if !eff_align.is_power_of_two() {
        core::arch::wasm32::unreachable();
    }
    let layout = Layout::from_size_align_unchecked(new_size.max(1), eff_align);
    let new_ptr = ALLOC.alloc(layout);
    if new_ptr.is_null() {
        core::arch::wasm32::unreachable();
    }
    if !old_ptr.is_null() && old_size > 0 {
        core::ptr::copy_nonoverlapping(old_ptr, new_ptr, old_size.min(new_size));
    }
    new_ptr
}

wit_bindgen::generate!({
    path: "../../wit",
    world: "contract",
    generate_all,
});

struct CounterContract;

impl Guest for CounterContract {
    fn execute(payload: Vec<u8>) -> Result<Vec<u8>, String> {
        if payload.is_empty() {
            return Err("empty payload".to_string());
        }

        match payload[0] {
            // 0x01 || key_len(1) || key || delta(u64 LE)
            // Integer-only counter increment + anonymous caller-tag hash recorded in state.
            0x01 => {
                if payload.len() < 2 {
                    return Err("truncated increment payload".to_string());
                }
                let klen = payload[1] as usize;
                // Enforce `klen <= 251` so `b"last:" || key` never exceeds `MAX_STORAGE_KEY_BYTES` (256) (`[VM-L01]`).
                if klen > 251 {
                    return Err("key length exceeds 251-byte limit".to_string());
                }
                if payload.len() < 2 + klen + 8 {
                    return Err("truncated key/delta".to_string());
                }
                let key = &payload[2..2 + klen];
                let delta_bytes: [u8; 8] = payload[2 + klen..2 + klen + 8]
                    .try_into()
                    .map_err(|_| "bad delta".to_string())?;
                let delta = u64::from_le_bytes(delta_bytes);

                let cur = match solid::chain_state::kv::get(key) {
                    Some(bytes) if bytes.len() == 8 => {
                        u64::from_le_bytes(bytes.as_slice().try_into().unwrap())
                    }
                    _ => 0u64,
                };
                let next = cur.checked_add(delta).ok_or_else(|| "overflow".to_string())?;
                solid::chain_state::kv::set(key, &next.to_le_bytes());

                // Record hash of anonymous caller_tag (zero real user address ever exposed!).
                let caller_tag = solid::chain_ctx::context::caller_tag();
                let tag_digest = solid::crypto_pq::primitives::sha3256(&caller_tag);
                let mut tag_key = Vec::with_capacity(5 + klen);
                tag_key.extend_from_slice(b"last:");
                tag_key.extend_from_slice(key);
                solid::chain_state::kv::set(&tag_key, &tag_digest);

                Ok(next.to_le_bytes().to_vec())
            }

            // 0x02 || key_len(1) || key — writes dirty state then intentionally TRAPS!
            0x02 => {
                if payload.len() < 2 {
                    return Err("truncated trap payload".to_string());
                }
                let klen = payload[1] as usize;
                if payload.len() < 2 + klen {
                    return Err("truncated key".to_string());
                }
                let key = &payload[2..2 + klen];
                solid::chain_state::kv::set(key, &[0xDE, 0xAD, 0xBE, 0xEF]);
                core::arch::wasm32::unreachable();
            }

            // 0x03 || key_len(1) || key — writes dirty state then burns fuel until OutOfFuel!
            0x03 => {
                if payload.len() < 2 {
                    return Err("truncated oof payload".to_string());
                }
                let klen = payload[1] as usize;
                if payload.len() < 2 + klen {
                    return Err("truncated key".to_string());
                }
                let key = &payload[2..2 + klen];
                solid::chain_state::kv::set(key, &[0xBA, 0xAD, 0xF0, 0x0D]);
                let mut acc: u64 = 1;
                loop {
                    acc = acc.wrapping_mul(6364136223846793005).wrapping_add(1);
                    core::hint::black_box(acc);
                }
            }

            // 0x04 || pk_len(u16 LE) || pk || msg_len(u16 LE) || msg || sig
            // Verifies ML-DSA-65 signature via fuel-metered `solid:crypto-pq` host primitive!
            0x04 => {
                if payload.len() < 5 {
                    return Err("truncated verify payload".to_string());
                }
                let pk_len = u16::from_le_bytes([payload[1], payload[2]]) as usize;
                let msg_off = 3 + pk_len;
                if payload.len() < msg_off + 2 {
                    return Err("truncated pk".to_string());
                }
                let pk = &payload[3..msg_off];
                let msg_len = u16::from_le_bytes([payload[msg_off], payload[msg_off + 1]]) as usize;
                let sig_off = msg_off + 2 + msg_len;
                if payload.len() < sig_off {
                    return Err("truncated msg".to_string());
                }
                let msg = &payload[msg_off + 2..sig_off];
                let sig = &payload[sig_off..];

                let ok = solid::crypto_pq::primitives::mldsa65_verify(pk, msg, sig);
                Ok(alloc::vec![if ok { 1 } else { 0 }])
            }

            // 0x05 || ek_len(u16 LE) || recipient_ek || spend_pk(32) || value_le(16) || memo
            // TEST-ONLY HARNESS FIXTURE (`[VM-L01]`): Emits a balance-checked shielded payout note
            // atomically for VM/acceptance payout-budget tests. NOT for production deployment!
            0x05 => {
                if payload.len() < 3 {
                    return Err("truncated shielded payout payload".to_string());
                }
                let ek_len = u16::from_le_bytes([payload[1], payload[2]]) as usize;
                if ek_len == 0 {
                    return Err("empty recipient_ek".to_string());
                }
                let pk_off = 3 + ek_len;
                let val_off = pk_off + 32;
                let memo_off = val_off + 16;
                if payload.len() < memo_off {
                    return Err("truncated payout fields".to_string());
                }
                let recipient_ek = &payload[3..pk_off];
                let spend_pk = &payload[pk_off..val_off];
                let value_le = &payload[val_off..memo_off];
                let memo = &payload[memo_off..];
                if memo.len() > 64 {
                    return Err("memo exceeds 64-byte limit".to_string());
                }
                solid::chain_ctx::context::emit_shielded_output(
                    recipient_ek,
                    spend_pk,
                    value_le,
                    memo,
                )
            }

            _ => Err("unknown opcode".to_string()),
        }
    }
}

export!(CounterContract);
