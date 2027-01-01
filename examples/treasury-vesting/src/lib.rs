//! FIP-101 / FIP-116 immutable genesis vesting contract.
//! No constructor, admin entry point, or caller-supplied recipient.
//!
//! Supported immutable genesis `CONFIG` layouts:
//! - Role `0` (`grexie_treasury`, 8.0M FORT: 350K genesis + 7.65M 10-year linear): 1610 bytes
//!   `role(1) || genesis_ms(8) || spend_pk(32) || kem_alg(1 = 0x02) || viewing_ek(1568)` (`FIP-118` ML-KEM-1024)
//!   -> releases via `context::emit_shielded_output(..., b"FIP-101")`.
//! - Roles `1..=4` (Fortitude Grants DAO pools: 15M / 6M / 7M / 2M FORT, 20-year linear): 42 bytes
//!   `role(1) || genesis_ms(8) || dao_contract(32) || pool_id(1)`
//!   -> releases atomically via `context::call_contract(dao_contract, fundPool(pool_id), due)`.
#![no_std]
extern crate alloc;

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;

#[repr(align(16))]
struct BumpAlloc {
    buf: UnsafeCell<[u8; 256 * 1024]>,
    pos: UnsafeCell<usize>,
}
const _: () = assert!(core::mem::align_of::<BumpAlloc>() >= 16);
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
    // `[RUST-H01]` Trap on invalid alignment or OOM instead of returning null (`0x00000000`)!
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
    world: "fort:contract/contract@0.1.0",
    generate_all,
});

use solid::chain_ctx::context;
use solid::chain_state::kv;

#[allow(dead_code)]
#[path = "../../../crates/fort-state/src/vesting.rs"]
mod vesting;

/// Minimum non-final release floor (1e12 base units = 0.000001 FORT) preventing sub-dust
/// note-tree spam while still permitting 1ms granularity and full final settlement (`[VM-L01]`).
const MIN_RELEASE_DUST: u128 = 1_000_000_000_000;

/// Exact FIP-4 selector for `FortitudeGrantsDAO.fundPool(u8)` (`sha3_256("fundPool(u8)")[0..4]`).
const FUND_POOL_SELECTOR: [u8; 4] = [0x8d, 0x08, 0xd7, 0x39];

struct Treasury;
impl Guest for Treasury {
    fn execute(input: Vec<u8>) -> Result<Vec<u8>, String> {
        // Genesis is the sole writer of configuration. A copy deployed by a
        // regular user has no treasury allocation or initialized state.
        let config = kv::get(vesting::CONFIG).ok_or("missing genesis configuration")?;
        let is_shielded_cfg = config.len() == 1610;
        let is_dao_feed_cfg = config.len() == 42;
        if !is_shielded_cfg && !is_dao_feed_cfg {
            return Err("invalid vesting configuration".into());
        }
        let role = config[0];
        let cap = *vesting::CAPS.get(usize::from(role)).ok_or("invalid treasury")?;
        if is_dao_feed_cfg && (role == 0 || config[41] != role) {
            return Err("invalid DAO pool vesting configuration".into());
        }
        let genesis = u64::from_le_bytes(config[1..9].try_into().unwrap());
        let paid = u128::from_le_bytes(
            kv::get(vesting::RELEASED)
                .ok_or("missing counter")?
                .try_into()
                .map_err(|_| "invalid counter")?,
        );
        let vested =
            vesting::vested(role, genesis, context::block_timestamp()).ok_or("invalid treasury")?;
        let due = vested
            .checked_sub(paid)
            .ok_or("inconsistent timestamp or counter")?;
        // `[VEST-C01]` Reject any positive disclosed deposit while permitting standard shielded
        // zero-value transactions (whose Poseidon2 hiding `attached_value_commitment` is non-zero!).
        // L1 consensus (`fort-node` / `fort-state`) additionally forbids FIP-115 custody targeting
        // immutable FIP-101 vesting contracts.
        if context::disclosed_value_le().is_some_and(|v| v.iter().any(|&b| b != 0)) {
            return Err("treasury does not take deposits".into());
        }
        match input.as_slice() {
            [0x30, 0x79, 0x26, 0x62] => Ok(due.to_le_bytes().to_vec()),
            [0x21, 0xad, 0x03, 0x09] => {
                if due > 0 {
                    if due < MIN_RELEASE_DUST && vested < cap {
                        return Err("release amount below minimum dust floor".into());
                    }
                    // Effects before interactions (CEI) to prevent any reentrant double-release.
                    kv::set(vesting::RELEASED, &vested.to_le_bytes());
                    if is_shielded_cfg {
                        context::emit_shielded_output(
                            &config[41..],
                            &config[9..41],
                            &due.to_le_bytes(),
                            b"FIP-101",
                        )?;
                    } else {
                        let dao_addr = &config[9..41];
                        let pool_id = config[41];
                        let mut payload = Vec::with_capacity(5);
                        payload.extend_from_slice(&FUND_POOL_SELECTOR);
                        payload.push(pool_id);
                        context::call_contract(dao_addr, &payload, &due.to_le_bytes())?;
                    }
                }
                Ok(due.to_le_bytes().to_vec())
            }
            _ => Err("expected claimable() or release() with no arguments".to_string()),
        }
    }
}
export!(Treasury);
