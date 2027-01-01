//! FRC-20 (`uint256`) — Fortitude Fungible Token Reference Implementation (+ FRC-165 + Testnet Faucet Ext).
//!
//! Strictly `#![no_std]` integer-only WASI Preview 2 (`wasm32-wasip2`) component passing
//! `fort-vm`'s zero-float validation gate (`f32.*` / `f64.*` forbidden).
//!
//! All token balances, supplies, and allowances use exact **32-byte little-endian `uint256`**
//! arithmetic (`U256([u64; 4])`) with default **18 decimals**, and every method dispatches on its
//! **1-for-1 reproducible 4-byte FIP-4 selector** (`SHA3-256(canonical_signature)[0..4]`):
//!
//! ### Core FRC-20 (`interfaceId = 0x4b0d7034`, `tag40`-native)
//! - `0x07ba2a17` `name() -> string`
//! - `0x231782d8` `symbol() -> string`
//! - `0x5d1fb5f9` `decimals() -> u8`
//! - `0x2ad397d8` `iconUrl() -> string` (SVG token icon URL)
//! - `0x1f1881f8` `totalSupply() -> uint256`
//! - `0x900a5b6b` `balanceOf(tag40) -> uint256`
//! - `0x0983a48d` `transfer(tag40,uint256) -> bool`
//! - `0x3ae532dd` `approve(tag40,uint256) -> bool`
//! - `0xc6a48dc1` `allowance(tag40,tag40) -> uint256`
//! - `0x62bc3bd8` `transferFrom(tag40,tag40,uint256) -> bool`
//!
//! ### FRC-165 (`interfaceId = 0x80ada41b`)
//! - `0x80ada41b` `supportsInterface(bytes4) -> bool`
//!
//! ### Constructor (Protocol V12 reserved `init` opcode `0x00000000`)
//! - `0x00000000` `init(string,string,u8,string,uint256,tag40) -> bool`
//!
//! ### Optional Non-Standard Testnet Faucet Extension (NOT part of FRC-20 interface ID)
//! - `0x052d988e` `configureFaucet(uint256,u64)` (+ optional trailing `uint256 globalCap`, admin-only)
//! - `0xa731138a` `faucetDrip(tag40) -> uint256` (rate-limited by caller AND recipient + global mint cap)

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
use std::{string::String, string::ToString, vec, vec::Vec};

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
    world: "fort:contract/contract@0.1.0",
    generate_all,
});

#[cfg(test)]
mod host_mock {
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    thread_local! {
        pub static KV: RefCell<BTreeMap<Vec<u8>, Vec<u8>>> = const { RefCell::new(BTreeMap::new()) };
        pub static CALLER: RefCell<Vec<u8>> = RefCell::new(vec![0x11u8; 32]);
        pub static HEIGHT: RefCell<u64> = const { RefCell::new(100) };
        pub static CALL_LOG: RefCell<Vec<([u8; 32], Vec<u8>)>> = const { RefCell::new(Vec::new()) };
        pub static NEXT_CALL_RET: RefCell<Result<Vec<u8>, String>> = RefCell::new(Ok(vec![0x15, 0x0b, 0x7a, 0x02]));
    }

    pub fn reset(caller: [u8; 32]) {
        KV.with(|k| k.borrow_mut().clear());
        CALLER.with(|c| *c.borrow_mut() = caller.to_vec());
        HEIGHT.with(|h| *h.borrow_mut() = 100);
        CALL_LOG.with(|l| l.borrow_mut().clear());
        NEXT_CALL_RET.with(|r| *r.borrow_mut() = Ok(vec![0x15, 0x0b, 0x7a, 0x02]));
    }

    pub trait Guest {
        fn execute(payload: Vec<u8>) -> Result<Vec<u8>, String>;
    }

    pub mod solid {
        pub mod chain_ctx {
            pub mod context {
                pub fn caller_tag() -> Vec<u8> {
                    crate::host_mock::CALLER.with(|c| c.borrow().clone())
                }
                pub fn caller_tag40() -> Vec<u8> {
                    derive_tag40(&caller_tag(), &[])
                }
                pub fn verify_tag40(tag: &[u8], target_contract: &[u8]) -> bool {
                    if tag.len() != 40 {
                        return false;
                    }
                    let expected = derive_tag40(&tag[..32], target_contract);
                    expected.as_slice() == tag
                }
                pub fn derive_tag40(raw_tag: &[u8], target_contract: &[u8]) -> Vec<u8> {
                    let mut out = vec![0u8; 40];
                    if raw_tag.len() != 32 || raw_tag == [0u8; 32] {
                        return out;
                    }
                    out[..32].copy_from_slice(raw_tag);
                    let mut acc: u64 = 0x5441_4734_3056_3101;
                    for &b in target_contract {
                        acc = acc.wrapping_mul(1099511628211).wrapping_add(b as u64);
                    }
                    for &b in raw_tag {
                        acc = acc.wrapping_mul(1099511628211).wrapping_add(b as u64);
                    }
                    out[32..40].copy_from_slice(&acc.to_le_bytes());
                    out
                }
                pub fn block_height() -> u64 {
                    crate::host_mock::HEIGHT.with(|h| *h.borrow())
                }
                pub fn call_contract(
                    target: &[u8],
                    payload: &[u8],
                    _value_le: &[u8],
                ) -> Result<Vec<u8>, String> {
                    let mut addr = [0u8; 32];
                    addr.copy_from_slice(target);
                    crate::host_mock::CALL_LOG.with(|l| l.borrow_mut().push((addr, payload.to_vec())));
                    crate::host_mock::NEXT_CALL_RET.with(|r| r.borrow().clone())
                }
            }
        }
        pub mod chain_state {
            pub mod kv {
                pub fn get(key: &[u8]) -> Option<Vec<u8>> {
                    crate::host_mock::KV.with(|k| k.borrow().get(key).cloned())
                }
                pub fn set(key: &[u8], val: &[u8]) {
                    crate::host_mock::KV.with(|k| {
                        k.borrow_mut().insert(key.to_vec(), val.to_vec());
                    });
                }
            }
        }
    }
}

#[cfg(not(test))]
use solid::chain_ctx::context;
#[cfg(not(test))]
use solid::chain_state::kv;

#[cfg(test)]
use host_mock::solid::chain_ctx::context;
#[cfg(test)]
use host_mock::solid::chain_state::kv;
#[cfg(test)]
use host_mock::Guest;

/// Deterministic `#![no_std]` unsigned 256-bit integer (4 little-endian `u64` limbs).
#[derive(Clone, Copy, PartialEq, Eq)]
struct U256([u64; 4]);

impl U256 {
    const ZERO: Self = Self([0, 0, 0, 0]);
    const MAX: Self = Self([u64::MAX, u64::MAX, u64::MAX, u64::MAX]);

    fn is_zero(&self) -> bool {
        self.0[0] == 0 && self.0[1] == 0 && self.0[2] == 0 && self.0[3] == 0
    }

    fn gt(self, rhs: Self) -> bool {
        let mut i = 4usize;
        while i > 0 {
            i -= 1;
            if self.0[i] != rhs.0[i] {
                return self.0[i] > rhs.0[i];
            }
        }
        false
    }

    fn from_le_bytes(b: [u8; 32]) -> Self {
        Self([
            u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
            u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]),
            u64::from_le_bytes([b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23]]),
            u64::from_le_bytes([b[24], b[25], b[26], b[27], b[28], b[29], b[30], b[31]]),
        ])
    }

    fn to_le_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&self.0[0].to_le_bytes());
        out[8..16].copy_from_slice(&self.0[1].to_le_bytes());
        out[16..24].copy_from_slice(&self.0[2].to_le_bytes());
        out[24..32].copy_from_slice(&self.0[3].to_le_bytes());
        out
    }

    fn checked_add(self, rhs: Self) -> Option<Self> {
        let mut res = [0u64; 4];
        let mut carry = 0u64;
        let mut i = 0;
        while i < 4 {
            let (s1, c1) = self.0[i].overflowing_add(rhs.0[i]);
            let (s2, c2) = s1.overflowing_add(carry);
            res[i] = s2;
            carry = (c1 as u64) + (c2 as u64);
            i += 1;
        }
        if carry != 0 {
            None
        } else {
            Some(Self(res))
        }
    }

    fn checked_sub(self, rhs: Self) -> Option<Self> {
        let mut res = [0u64; 4];
        let mut borrow = 0u64;
        let mut i = 0;
        while i < 4 {
            let (d1, b1) = self.0[i].overflowing_sub(rhs.0[i]);
            let (d2, b2) = d1.overflowing_sub(borrow);
            res[i] = d2;
            borrow = (b1 as u64) + (b2 as u64);
            i += 1;
        }
        if borrow != 0 {
            None
        } else {
            Some(Self(res))
        }
    }

    fn saturating_mul_u64(self, rhs: u64) -> Self {
        let mut res = [0u64; 4];
        let mut carry: u128 = 0;
        let m = rhs as u128;
        let mut i = 0;
        while i < 4 {
            let prod = (self.0[i] as u128) * m + carry;
            res[i] = prod as u64;
            carry = prod >> 64;
            i += 1;
        }
        if carry != 0 {
            Self::MAX
        } else {
            Self(res)
        }
    }
}

struct Frc20Token;

// Canonical FIP-4 4-byte SHA3-256 method selectors (`SHA3-256(signature)[0..4]`)
const SEL_SUPPORTS_INTERFACE: [u8; 4] = [0x80, 0xad, 0xa4, 0x1b]; // supportsInterface(bytes4)
const SEL_NAME: [u8; 4] = [0x07, 0xba, 0x2a, 0x17]; // name()
const SEL_SYMBOL: [u8; 4] = [0x23, 0x17, 0x82, 0xd8]; // symbol()
const SEL_DECIMALS: [u8; 4] = [0x5d, 0x1f, 0xb5, 0xf9]; // decimals()
const SEL_ICON_URL: [u8; 4] = [0x2a, 0xd3, 0x97, 0xd8]; // iconUrl()
const SEL_TOTAL_SUPPLY: [u8; 4] = [0x1f, 0x18, 0x81, 0xf8]; // totalSupply()
const SEL_BALANCE_OF: [u8; 4] = [0x90, 0x0a, 0x5b, 0x6b]; // balanceOf(tag40)
const SEL_TRANSFER: [u8; 4] = [0x09, 0x83, 0xa4, 0x8d]; // transfer(tag40,uint256)
const SEL_APPROVE: [u8; 4] = [0x3a, 0xe5, 0x32, 0xdd]; // approve(tag40,uint256)
const SEL_ALLOWANCE: [u8; 4] = [0xc6, 0xa4, 0x8d, 0xc1]; // allowance(tag40,tag40)
const SEL_TRANSFER_FROM: [u8; 4] = [0x62, 0xbc, 0x3b, 0xd8]; // transferFrom(tag40,tag40,uint256)
const SEL_TRANSFER_AND_CALL: [u8; 4] = [0x5c, 0x76, 0x62, 0x78]; // transferAndCall(address,uint256,bytes)
const SEL_ON_FRC20_RECEIVED: [u8; 4] = [0xad, 0x53, 0x7f, 0xe0]; // onFRC20Received(bytes40,uint256,bytes)
const FRC20_RECEIVER_OK: [u8; 4] = [0x15, 0x0b, 0x7a, 0x02];
const SEL_INIT: [u8; 4] = [0x00, 0x00, 0x00, 0x00]; // Protocol V12 reserved init opcode (FIP-4)

// Separate non-standard Testnet Faucet extension selectors (excluded from FRC-20 interface ID)
const SEL_CONFIGURE_FAUCET: [u8; 4] = [0x05, 0x2d, 0x98, 0x8e]; // configureFaucet(uint256,u64) [+ optional uint256 globalCap]
const SEL_FAUCET_DRIP: [u8; 4] = [0xa7, 0x31, 0x13, 0x8a]; // faucetDrip(tag40)

// Canonical FRC-165 Interface IDs (XOR of core method selectors)
const IFACE_FRC165: [u8; 4] = [0x80, 0xad, 0xa4, 0x1b];
const IFACE_FRC20: [u8; 4] = [0x4b, 0x0d, 0x70, 0x34];
const IFACE_FRC20_PUSH: [u8; 4] = [0x5c, 0x76, 0x62, 0x78];

// Default global faucet mint cap multiplier when caller uses the 40-byte `configureFaucet(drip, cooldown)` form.
const DEFAULT_FAUCET_CAP_DRIPS: u64 = 10_000;
// `[FRC-003]` Default per-window global drip rate cap preventing ephemeral `tag_salt` pairs from
// draining 100% of `f:cap` within a single block or cooldown window.
const DEFAULT_FAUCET_WINDOW_BLOCKS: u64 = 100;
const DEFAULT_FAUCET_WINDOW_MAX_DRIPS: u64 = 10;

// Canonical SHA3-256 event topics for deterministic KV event logs (`e:<u64_le>`, `e:len`).
// SHA3-256("Transfer(tag40,tag40,uint256)")
const TOPIC_TRANSFER: [u8; 32] = [
    0x52, 0x84, 0xcf, 0x02, 0xc6, 0xa7, 0x62, 0xd0, 0x44, 0x34, 0x37, 0xf0, 0x6b, 0x06, 0xa8, 0x1f,
    0x5f, 0x9a, 0xa1, 0xef, 0xb0, 0x5e, 0xbd, 0x3b, 0x04, 0xd3, 0x0c, 0xfc, 0x6c, 0x78, 0x65, 0x28,
];
// SHA3-256("Approval(tag40,tag40,uint256)")
const TOPIC_APPROVAL: [u8; 32] = [
    0x3b, 0xd2, 0x02, 0x4f, 0x31, 0x53, 0x34, 0x13, 0x3f, 0x72, 0x56, 0xa9, 0x60, 0x49, 0x98, 0x07,
    0x03, 0xbe, 0xd2, 0xd1, 0xa8, 0x8b, 0xa2, 0x2f, 0x01, 0x68, 0x37, 0xdc, 0x0b, 0x6d, 0x49, 0x96,
];

fn bal_key(owner: &[u8; 32]) -> Vec<u8> {
    let mut k = Vec::with_capacity(34);
    k.extend_from_slice(b"b:");
    k.extend_from_slice(owner);
    k
}

fn allow_key(owner: &[u8; 32], spender: &[u8; 32]) -> Vec<u8> {
    let mut k = Vec::with_capacity(66);
    k.extend_from_slice(b"a:");
    k.extend_from_slice(owner);
    k.extend_from_slice(spender);
    k
}

fn faucet_caller_key(caller: &[u8; 32]) -> Vec<u8> {
    let mut k = Vec::with_capacity(36);
    k.extend_from_slice(b"f:c:");
    k.extend_from_slice(caller);
    k
}

fn faucet_recipient_key(recipient: &[u8; 32]) -> Vec<u8> {
    let mut k = Vec::with_capacity(36);
    k.extend_from_slice(b"f:r:");
    k.extend_from_slice(recipient);
    k
}

fn faucet_window_key(window: u64) -> [u8; 12] {
    let mut k = [0u8; 12];
    k[0..4].copy_from_slice(b"f:w:");
    k[4..12].copy_from_slice(&window.to_le_bytes());
    k
}

fn emit_kv_event(topic: &[u8; 32], a: &[u8; 32], b: &[u8; 32], amount: U256) {
    let idx = read_u64(b"e:len");
    let mut ek = [0u8; 10];
    ek[0] = b'e';
    ek[1] = b':';
    ek[2..10].copy_from_slice(&idx.to_le_bytes());
    let mut rec = [0u8; 128];
    rec[0..32].copy_from_slice(topic);
    rec[32..64].copy_from_slice(a);
    rec[64..96].copy_from_slice(b);
    rec[96..128].copy_from_slice(&amount.to_le_bytes());
    kv::set(&ek, &rec);
    write_u64(b"e:len", idx.saturating_add(1));
}

fn require_initialized() -> Result<(), String> {
    if kv::get(b"m:init").is_none() {
        return Err("FRC20: contract not initialized".to_string());
    }
    Ok(())
}

fn read_u256(key: &[u8]) -> U256 {
    match kv::get(key) {
        Some(v) if v.len() == 32 => U256::from_le_bytes(v.try_into().unwrap()),
        _ => U256::ZERO,
    }
}

fn write_u256(key: &[u8], val: U256) {
    kv::set(key, &val.to_le_bytes());
}

fn read_u64(key: &[u8]) -> u64 {
    match kv::get(key) {
        Some(v) if v.len() == 8 => u64::from_le_bytes(v.try_into().unwrap()),
        _ => 0,
    }
}

fn write_u64(key: &[u8], val: u64) {
    kv::set(key, &val.to_le_bytes());
}

/// Reads an optional `u64` stored with an explicit `0x01` initialized prefix (`[EX-H07]`),
/// distinguishing an unset key from a recorded block height of `0`.
fn read_opt_u64(key: &[u8]) -> Option<u64> {
    match kv::get(key) {
        Some(v) if v.len() == 9 && v[0] == 1 => {
            Some(u64::from_le_bytes(v[1..9].try_into().unwrap()))
        }
        Some(v) if v.len() == 8 => Some(u64::from_le_bytes(v.try_into().unwrap())),
        _ => None,
    }
}

fn write_opt_u64(key: &[u8], val: u64) {
    let mut buf = [0u8; 9];
    buf[0] = 1;
    buf[1..9].copy_from_slice(&val.to_le_bytes());
    kv::set(key, &buf);
}

fn caller_tag_32() -> Result<[u8; 32], String> {
    let raw = context::caller_tag();
    let tag: [u8; 32] = raw
        .try_into()
        .map_err(|_| "FRC20: invalid caller_tag length".to_string())?;
    if tag == [0u8; 32] {
        return Err("FRC20: zero caller_tag".to_string());
    }
    Ok(tag)
}

fn parse_tag40(slice: &[u8]) -> Result<[u8; 32], String> {
    if slice.len() != 40 {
        return Err("FRC20: expected 40-byte tag40".to_string());
    }
    if !context::verify_tag40(slice, &[]) {
        return Err("FRC20: invalid tag40 checksum".to_string());
    }
    let mut raw = [0u8; 32];
    raw.copy_from_slice(&slice[..32]);
    Ok(raw)
}

fn parse_nonzero_tag40(slice: &[u8], err: &str) -> Result<[u8; 32], String> {
    let raw = parse_tag40(slice)?;
    if raw == [0u8; 32] {
        return Err(err.to_string());
    }
    Ok(raw)
}

fn parse_nonzero_address(slice: &[u8], err: &str) -> Result<[u8; 32], String> {
    let addr: [u8; 32] = slice
        .try_into()
        .map_err(|_| "FRC20: expected 32-byte address".to_string())?;
    if addr == [0u8; 32] {
        return Err(err.to_string());
    }
    Ok(addr)
}

fn parse_u256(slice: &[u8]) -> Result<U256, String> {
    let arr: [u8; 32] = slice
        .try_into()
        .map_err(|_| "FRC20: expected 32-byte uint256 LE".to_string())?;
    Ok(U256::from_le_bytes(arr))
}

fn parse_u64(slice: &[u8]) -> Result<u64, String> {
    let arr: [u8; 8] = slice
        .try_into()
        .map_err(|_| "FRC20: expected 8-byte u64 LE".to_string())?;
    Ok(u64::from_le_bytes(arr))
}

fn read_fip4_str<'a>(args: &'a [u8], pos: &mut usize, max_len: usize) -> Result<&'a [u8], String> {
    if *pos + 2 > args.len() {
        return Err("FRC20: truncated string length".to_string());
    }
    let len = u16::from_le_bytes([args[*pos], args[*pos + 1]]) as usize;
    *pos += 2;
    if len > max_len || *pos + len > args.len() {
        return Err("FRC20: invalid or out-of-bounds string".to_string());
    }
    let out = &args[*pos..*pos + len];
    *pos += len;
    Ok(out)
}

fn encode_fip4_str(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + bytes.len());
    out.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
    out.extend_from_slice(bytes);
    out
}

impl Guest for Frc20Token {
    fn execute(payload: Vec<u8>) -> Result<Vec<u8>, String> {
        if payload.len() < 4 {
            return Err("FRC20: missing 4-byte FIP-4 method selector".to_string());
        }
        let sel: [u8; 4] = [payload[0], payload[1], payload[2], payload[3]];
        let args = &payload[4..];

        match sel {
            // FRC-165: supportsInterface(bytes4) -> bool
            SEL_SUPPORTS_INTERFACE => {
                if args.len() != 4 {
                    return Err("FRC165: supportsInterface expects 4-byte interfaceId".to_string());
                }
                let id = [args[0], args[1], args[2], args[3]];
                let supported =
                    id == IFACE_FRC165 || id == IFACE_FRC20 || id == IFACE_FRC20_PUSH;
                #[cfg(not(test))]
                let out = alloc::vec![if supported { 1u8 } else { 0u8 }];
                #[cfg(test)]
                let out = vec![if supported { 1u8 } else { 0u8 }];
                Ok(out)
            }

            // init(string name, string symbol, u8 decimals, string iconUrl, uint256 initialSupply, tag32 holder)
            // SECURITY: Deployers MUST invoke `init()` atomically in the deployment bundle so no
            // third party can front-run initialization and claim `m:admin`. Once `m:init` is set,
            // subsequent `init()` calls always revert (`[EX-H07]`).
            SEL_INIT => {
                if kv::get(b"m:init").is_some() {
                    return Err("FRC20: already initialized".to_string());
                }
                let admin = caller_tag_32()?;
                let mut pos = 0usize;
                let name = read_fip4_str(args, &mut pos, 64)?;
                if name.is_empty() {
                    return Err("FRC20: name cannot be empty".to_string());
                }
                let sym = read_fip4_str(args, &mut pos, 16)?;
                if sym.is_empty() {
                    return Err("FRC20: symbol cannot be empty".to_string());
                }
                if pos >= args.len() {
                    return Err("FRC20: missing decimals".to_string());
                }
                let decimals = args[pos];
                pos += 1;
                if decimals > 36 {
                    return Err("FRC20: decimals > 36".to_string());
                }
                let icon_url = read_fip4_str(args, &mut pos, 512)?;
                if pos + 72 != args.len() {
                    return Err("FRC20: invalid init trailer length (expected uint256 + tag40)".to_string());
                }
                let initial_supply = parse_u256(&args[pos..pos + 32])?;
                let holder = parse_tag40(&args[pos + 32..pos + 72])?;
                if !initial_supply.is_zero() && holder == [0u8; 32] {
                    return Err("FRC20: zero initial holder".to_string());
                }

                kv::set(b"m:init", &[1u8]);
                kv::set(b"m:name", name);
                kv::set(b"m:sym", sym);
                kv::set(b"m:dec", &[decimals]);
                kv::set(b"m:icon", icon_url);
                kv::set(b"m:admin", &admin);
                write_u256(b"m:supply", initial_supply);
                if !initial_supply.is_zero() {
                    write_u256(&bal_key(&holder), initial_supply);
                    emit_kv_event(&TOPIC_TRANSFER, &[0u8; 32], &holder, initial_supply);
                }
                Ok(alloc::vec![1u8])
            }

            // FRC-20: name() -> string
            SEL_NAME => {
                if !args.is_empty() {
                    return Err("FRC20: name() takes no arguments".to_string());
                }
                let bytes = kv::get(b"m:name").unwrap_or_default();
                Ok(encode_fip4_str(&bytes))
            }

            // FRC-20: symbol() -> string
            SEL_SYMBOL => {
                if !args.is_empty() {
                    return Err("FRC20: symbol() takes no arguments".to_string());
                }
                let bytes = kv::get(b"m:sym").unwrap_or_default();
                Ok(encode_fip4_str(&bytes))
            }

            // FRC-20: decimals() -> u8
            SEL_DECIMALS => {
                if !args.is_empty() {
                    return Err("FRC20: decimals() takes no arguments".to_string());
                }
                let dec = kv::get(b"m:dec")
                    .and_then(|v| v.first().copied())
                    .unwrap_or(18);
                Ok(alloc::vec![dec])
            }

            // FRC-20: iconUrl() -> string (SVG token icon URL)
            SEL_ICON_URL => {
                if !args.is_empty() {
                    return Err("FRC20: iconUrl() takes no arguments".to_string());
                }
                let bytes = kv::get(b"m:icon").unwrap_or_default();
                Ok(encode_fip4_str(&bytes))
            }

            // FRC-20: totalSupply() -> uint256
            SEL_TOTAL_SUPPLY => {
                if !args.is_empty() {
                    return Err("FRC20: totalSupply() takes no arguments".to_string());
                }
                Ok(read_u256(b"m:supply").to_le_bytes().to_vec())
            }

            // FRC-20: balanceOf(tag40) -> uint256
            SEL_BALANCE_OF => {
                if args.len() != 40 {
                    return Err("FRC20: balanceOf expects tag40".to_string());
                }
                let owner = parse_tag40(args)?;
                Ok(read_u256(&bal_key(&owner)).to_le_bytes().to_vec())
            }

            // FRC-20: transfer(tag40 to, uint256 amount) -> bool
            SEL_TRANSFER => {
                require_initialized()?;
                if args.len() != 72 {
                    return Err("FRC20: transfer expects (tag40, uint256)".to_string());
                }
                let from = caller_tag_32()?;
                let to = parse_nonzero_tag40(&args[0..40], "FRC20: zero recipient tag40")?;
                let amount = parse_u256(&args[40..72])?;
                if !amount.is_zero() {
                    // Always verify `balanceOf[from] >= amount`, even on self-transfer (`from == to`) (`[EX-H07]`).
                    let fk = bal_key(&from);
                    let from_bal = read_u256(&fk);
                    let new_from = from_bal
                        .checked_sub(amount)
                        .ok_or_else(|| "FRC20: insufficient balance".to_string())?;
                    if from != to {
                        let tk = bal_key(&to);
                        let to_bal = read_u256(&tk);
                        let new_to = to_bal
                            .checked_add(amount)
                            .ok_or_else(|| "FRC20: recipient balance overflow".to_string())?;
                        write_u256(&fk, new_from);
                        write_u256(&tk, new_to);
                    }
                }
                emit_kv_event(&TOPIC_TRANSFER, &from, &to, amount);
                Ok(vec_1u8())
            }

            // IFRC20Push: transferAndCall(address to, uint256 amount, bytes data) -> bool (`0x5c766278`)
            // `[FRC-009]` Transfers `amount` to `to` in CEI order and atomically invokes
            // `IFRC20Receiver(to).onFRC20Received(bytes40(msg.sender), amount, data)` expecting `0x150b7a02`.
            SEL_TRANSFER_AND_CALL => {
                require_initialized()?;
                if args.len() < 66 {
                    return Err("FRC20: transferAndCall expects (address, uint256, bytes)".to_string());
                }
                let from = caller_tag_32()?;
                let from_tag40 = context::caller_tag40();
                if from_tag40.len() != 40 {
                    return Err("FRC20: invalid caller_tag40".to_string());
                }
                let to = parse_nonzero_address(&args[0..32], "FRC20: zero recipient address")?;
                let amount = parse_u256(&args[32..64])?;
                let mut pos = 64usize;
                let data = read_fip4_str(args, &mut pos, 65_535)?;
                if pos != args.len() {
                    return Err("FRC20: trailing calldata in transferAndCall".to_string());
                }
                if !amount.is_zero() {
                    let fk = bal_key(&from);
                    let from_bal = read_u256(&fk);
                    let new_from = from_bal
                        .checked_sub(amount)
                        .ok_or_else(|| "FRC20: insufficient balance".to_string())?;
                    if from != to {
                        let tk = bal_key(&to);
                        let to_bal = read_u256(&tk);
                        let new_to = to_bal
                            .checked_add(amount)
                            .ok_or_else(|| "FRC20: recipient balance overflow".to_string())?;
                        write_u256(&fk, new_from);
                        write_u256(&tk, new_to);
                    }
                }
                emit_kv_event(&TOPIC_TRANSFER, &from, &to, amount);

                let mut cb = Vec::with_capacity(4 + 40 + 32 + 2 + data.len());
                cb.extend_from_slice(&SEL_ON_FRC20_RECEIVED);
                cb.extend_from_slice(&from_tag40);
                cb.extend_from_slice(&amount.to_le_bytes());
                cb.extend_from_slice(&(data.len() as u16).to_le_bytes());
                cb.extend_from_slice(data);
                let ret = context::call_contract(&to, &cb, &[])
                    .map_err(|_| "FRC20: onFRC20Received callback failed".to_string())?;
                if ret.as_slice() != FRC20_RECEIVER_OK {
                    return Err("FRC20: receiver rejected".to_string());
                }
                Ok(vec_1u8())
            }

            // FRC-20: approve(tag40 spender, uint256 amount) -> bool
            SEL_APPROVE => {
                require_initialized()?;
                if args.len() != 72 {
                    return Err("FRC20: approve expects (tag40, uint256)".to_string());
                }
                let owner = caller_tag_32()?;
                let spender = parse_nonzero_tag40(&args[0..40], "FRC20: zero spender tag40")?;
                let amount = parse_u256(&args[40..72])?;
                write_u256(&allow_key(&owner, &spender), amount);
                emit_kv_event(&TOPIC_APPROVAL, &owner, &spender, amount);
                Ok(alloc::vec![1u8])
            }

            // FRC-20: allowance(tag40 owner, tag40 spender) -> uint256
            SEL_ALLOWANCE => {
                if args.len() != 80 {
                    return Err("FRC20: allowance expects (tag40, tag40)".to_string());
                }
                let owner = parse_tag40(&args[0..40])?;
                let spender = parse_tag40(&args[40..80])?;
                Ok(read_u256(&allow_key(&owner, &spender)).to_le_bytes().to_vec())
            }

            // FRC-20: transferFrom(tag40 from, tag40 to, uint256 amount) -> bool
            SEL_TRANSFER_FROM => {
                require_initialized()?;
                if args.len() != 112 {
                    return Err("FRC20: transferFrom expects (tag40, tag40, uint256)".to_string());
                }
                let spender = caller_tag_32()?;
                let from = parse_nonzero_tag40(&args[0..40], "FRC20: zero sender tag40")?;
                let to = parse_nonzero_tag40(&args[40..80], "FRC20: zero recipient tag40")?;
                let amount = parse_u256(&args[80..112])?;
                if !amount.is_zero() {
                    let ak = allow_key(&from, &spender);
                    let cur_allow = read_u256(&ak);
                    let new_allow = cur_allow
                        .checked_sub(amount)
                        .ok_or_else(|| "FRC20: insufficient allowance".to_string())?;
                    // Always verify `balanceOf[from] >= amount`, even when `from == to` (`[EX-H07]`).
                    let fk = bal_key(&from);
                    let from_bal = read_u256(&fk);
                    let new_from = from_bal
                        .checked_sub(amount)
                        .ok_or_else(|| "FRC20: insufficient balance".to_string())?;
                    write_u256(&ak, new_allow);

                    if from != to {
                        let tk = bal_key(&to);
                        let to_bal = read_u256(&tk);
                        let new_to = to_bal
                            .checked_add(amount)
                            .ok_or_else(|| "FRC20: recipient balance overflow".to_string())?;
                        write_u256(&fk, new_from);
                        write_u256(&tk, new_to);
                    }
                }
                emit_kv_event(&TOPIC_TRANSFER, &from, &to, amount);
                Ok(vec_1u8())
            }

            // Non-Standard Testnet Faucet Extension:
            // configureFaucet(uint256 dripAmount, u64 cooldownBlocks [, uint256 globalCap [, u64 windowBlocks, uint256 windowCap]])
            SEL_CONFIGURE_FAUCET => {
                require_initialized()?;
                if args.len() != 40 && args.len() != 72 && args.len() != 112 {
                    return Err("TestnetFaucet: configureFaucet expects (uint256, u64[, uint256[, u64, uint256]])".to_string());
                }
                let caller = caller_tag_32()?;
                let admin = kv::get(b"m:admin").unwrap_or_default();
                if admin.len() != 32 || admin.as_slice() != caller.as_slice() {
                    return Err("TestnetFaucet: caller is not token admin".to_string());
                }
                let drip = parse_u256(&args[0..32])?;
                let cooldown = parse_u64(&args[32..40])?;
                let minted = read_u256(b"f:minted");
                let cap = if args.len() >= 72 {
                    parse_u256(&args[40..72])?
                } else if drip.is_zero() {
                    minted
                } else {
                    let default_budget = drip.saturating_mul_u64(DEFAULT_FAUCET_CAP_DRIPS);
                    minted.checked_add(default_budget).unwrap_or(U256::MAX)
                };
                if !drip.is_zero() && minted.gt(cap) {
                    return Err("TestnetFaucet: globalCap below already minted total".to_string());
                }
                let (window_blocks, window_cap) = if args.len() == 112 {
                    let wb = parse_u64(&args[72..80])?;
                    let wc = parse_u256(&args[80..112])?;
                    if !drip.is_zero() && (wb == 0 || wc.is_zero()) {
                        return Err("TestnetFaucet: windowBlocks and windowCap must be non-zero".to_string());
                    }
                    (wb, wc)
                } else if drip.is_zero() {
                    (0, U256::ZERO)
                } else {
                    let wb = if cooldown > 0 {
                        cooldown
                    } else {
                        DEFAULT_FAUCET_WINDOW_BLOCKS
                    };
                    let default_wc = drip.saturating_mul_u64(DEFAULT_FAUCET_WINDOW_MAX_DRIPS);
                    let wc = if default_wc.gt(cap) { cap } else { default_wc };
                    (wb, wc)
                };
                write_u256(b"f:amt", drip);
                write_u64(b"f:cd", cooldown);
                write_u256(b"f:cap", cap);
                write_u64(b"f:wlen", window_blocks);
                write_u256(b"f:wcap", window_cap);
                Ok(vec_1u8())
            }

            // Non-Standard Testnet Faucet Extension: faucetDrip(tag40 to) -> uint256
            SEL_FAUCET_DRIP => {
                require_initialized()?;
                if args.len() != 40 {
                    return Err("TestnetFaucet: faucetDrip expects tag40".to_string());
                }
                let drip = read_u256(b"f:amt");
                if drip.is_zero() {
                    return Err("TestnetFaucet: faucet is disabled on this contract".to_string());
                }
                let caller = caller_tag_32()?;
                let recipient = parse_nonzero_tag40(args, "TestnetFaucet: zero recipient tag40")?;
                let now_h = context::block_height();
                let cooldown = read_u64(b"f:cd");

                let c_fk = faucet_caller_key(&caller);
                if let Some(last_h) = read_opt_u64(&c_fk) {
                    if now_h < last_h.saturating_add(cooldown) {
                        return Err("TestnetFaucet: cooldown active for caller".to_string());
                    }
                }
                let r_fk = faucet_recipient_key(&recipient);
                if let Some(last_h) = read_opt_u64(&r_fk) {
                    if now_h < last_h.saturating_add(cooldown) {
                        return Err("TestnetFaucet: cooldown active for recipient".to_string());
                    }
                }

                // `[FRC-003]` Enforce global per-window rate cap alongside lifetime `f:cap`.
                let wlen = {
                    let stored = read_u64(b"f:wlen");
                    if stored > 0 {
                        stored
                    } else if cooldown > 0 {
                        cooldown
                    } else {
                        DEFAULT_FAUCET_WINDOW_BLOCKS
                    }
                };
                let wcap = {
                    let stored = read_u256(b"f:wcap");
                    if !stored.is_zero() {
                        stored
                    } else {
                        drip.saturating_mul_u64(DEFAULT_FAUCET_WINDOW_MAX_DRIPS)
                    }
                };
                let wk = faucet_window_key(now_h / wlen);
                let new_win_minted = read_u256(&wk)
                    .checked_add(drip)
                    .ok_or_else(|| "TestnetFaucet: window minted counter overflow".to_string())?;
                if new_win_minted.gt(wcap) {
                    return Err("TestnetFaucet: global faucet window rate cap reached".to_string());
                }

                let cap = read_u256(b"f:cap");
                let minted = read_u256(b"f:minted");
                let new_minted = minted
                    .checked_add(drip)
                    .ok_or_else(|| "TestnetFaucet: minted counter overflow".to_string())?;
                if new_minted.gt(cap) {
                    return Err("TestnetFaucet: global faucet mint cap reached".to_string());
                }

                let supply = read_u256(b"m:supply");
                let new_supply = supply
                    .checked_add(drip)
                    .ok_or_else(|| "FRC20: total supply overflow".to_string())?;
                let bk = bal_key(&recipient);
                let new_bal = read_u256(&bk)
                    .checked_add(drip)
                    .ok_or_else(|| "FRC20: recipient balance overflow".to_string())?;
                write_u256(b"m:supply", new_supply);
                write_u256(b"f:minted", new_minted);
                write_u256(&wk, new_win_minted);
                write_u256(&bk, new_bal);
                write_opt_u64(&c_fk, now_h);
                write_opt_u64(&r_fk, now_h);
                emit_kv_event(&TOPIC_TRANSFER, &[0u8; 32], &recipient, drip);
                Ok(drip.to_le_bytes().to_vec())
            }

            _ => Err("FRC20: unknown 4-byte FIP-4 method selector".to_string()),
        }
    }
}

#[cfg(not(test))]
export!(Frc20Token);

fn vec_1u8() -> Vec<u8> {
    let mut v = Vec::with_capacity(1);
    v.push(1u8);
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mock_tag40(raw: [u8; 32]) -> Vec<u8> {
        context::derive_tag40(&raw, &[])
    }

    fn init_token(admin: [u8; 32], supply: u128) {
        host_mock::reset(admin);
        let mut pl = SEL_INIT.to_vec();
        pl.extend_from_slice(&encode_fip4_str(b"Test FIR1"));
        pl.extend_from_slice(&encode_fip4_str(b"FIR1"));
        pl.push(18);
        pl.extend_from_slice(&encode_fip4_str(b"https://fortitude.grexie.com/fir1.svg"));
        let mut sup = [0u8; 32];
        sup[0..16].copy_from_slice(&supply.to_le_bytes());
        pl.extend_from_slice(&sup);
        pl.extend_from_slice(&mock_tag40(admin));
        assert_eq!(Frc20Token::execute(pl).unwrap(), vec![1]);
    }

    #[test]
    fn frc009_faucet_disabled_by_default() {
        let admin = [0x11u8; 32];
        init_token(admin, 1_000_000);
        let mut drip = SEL_FAUCET_DRIP.to_vec();
        drip.extend_from_slice(&mock_tag40([0x22u8; 32]));
        let err = Frc20Token::execute(drip).unwrap_err();
        assert!(err.contains("disabled"), "unexpected error: {err}");
    }

    #[test]
    fn frc009_transfer_and_call_supports_iface_and_invokes_receiver() {
        let alice = [0x11u8; 32];
        let vault = [0x46u8; 32];
        init_token(alice, 1_000);

        let mut si = SEL_SUPPORTS_INTERFACE.to_vec();
        si.extend_from_slice(&SEL_TRANSFER_AND_CALL);
        assert_eq!(Frc20Token::execute(si).unwrap(), vec![1]);

        let mut pl = SEL_TRANSFER_AND_CALL.to_vec();
        pl.extend_from_slice(&vault);
        let mut amt = [0u8; 32];
        amt[0..16].copy_from_slice(&250u128.to_le_bytes());
        pl.extend_from_slice(&amt);
        pl.extend_from_slice(&encode_fip4_str(b"vault-deposit"));
        assert_eq!(Frc20Token::execute(pl.clone()).unwrap(), vec![1]);

        // Verify balances moved and callback payload matched onFRC20Received(bytes40,uint256,bytes)
        let mut bal_v = SEL_BALANCE_OF.to_vec();
        bal_v.extend_from_slice(&mock_tag40(vault));
        let got_v = parse_u256(&Frc20Token::execute(bal_v).unwrap()).unwrap();
        assert_eq!(got_v.0, [250, 0, 0, 0]);

        let alice_tag40 = mock_tag40(alice);
        host_mock::CALL_LOG.with(|log| {
            let log = log.borrow();
            assert_eq!(log.len(), 1);
            assert_eq!(log[0].0, vault);
            assert_eq!(&log[0].1[0..4], &SEL_ON_FRC20_RECEIVED);
            assert_eq!(&log[0].1[4..44], alice_tag40.as_slice());
            assert_eq!(&log[0].1[44..76], &amt);
            assert_eq!(&log[0].1[76..78], &(13u16.to_le_bytes()));
            assert_eq!(&log[0].1[78..], b"vault-deposit");
        });

        // Wrong receiver magic MUST revert!
        host_mock::NEXT_CALL_RET.with(|r| *r.borrow_mut() = Ok(vec![0xde, 0xad, 0xbe, 0xef]));
        let err = Frc20Token::execute(pl).unwrap_err();
        assert!(err.contains("rejected"), "expected receiver rejection, got {err}");
    }

    fn u256_bytes(v: u128) -> [u8; 32] {
        let mut b = [0u8; 32];
        b[0..16].copy_from_slice(&v.to_le_bytes());
        b
    }

    #[test]
    fn frc003_faucet_window_rate_cap_blocks_ephemeral_tag_salt_single_block_drain() {
        let admin = [0x11u8; 32];
        init_token(admin, 1_000_000);

        // Configure faucet: drip = 100, cooldown = 20 blocks, lifetime globalCap = 10_000 (100 drips).
        // Default per-window global rate cap is 10 drips (1_000) per 20-block window.
        let mut cfg = SEL_CONFIGURE_FAUCET.to_vec();
        cfg.extend_from_slice(&u256_bytes(100));
        cfg.extend_from_slice(&20u64.to_le_bytes());
        cfg.extend_from_slice(&u256_bytes(10_000));
        assert_eq!(Frc20Token::execute(cfg).unwrap(), vec![1]);

        // Attacker spins up fresh ephemeral `(caller_i, recipient_i)` pairs in the same block (height 100).
        // First 10 succeed (= 1_000 tokens); 11th MUST fail window rate cap rather than draining 100% of f:cap!
        for i in 1u8..=10 {
            let caller = [0xA0u8.wrapping_add(i); 32];
            let recip = [0xB0u8.wrapping_add(i); 32];
            host_mock::CALLER.with(|c| *c.borrow_mut() = caller.to_vec());
            let mut drip = SEL_FAUCET_DRIP.to_vec();
            drip.extend_from_slice(&mock_tag40(recip));
            let out = Frc20Token::execute(drip).expect("within window rate cap");
            assert_eq!(parse_u256(&out).unwrap().0, [100, 0, 0, 0]);
        }

        // 11th ephemeral pair in block 100 MUST revert!
        let caller11 = [0xE1u8; 32];
        let recip11 = [0xF1u8; 32];
        host_mock::CALLER.with(|c| *c.borrow_mut() = caller11.to_vec());
        let mut drip11 = SEL_FAUCET_DRIP.to_vec();
        drip11.extend_from_slice(&mock_tag40(recip11));
        let err = Frc20Token::execute(drip11.clone()).unwrap_err();
        assert!(
            err.contains("window rate cap"),
            "FRC-003: 11th ephemeral drip in same block MUST hit window cap (got: {err})"
        );

        // Still inside the same 20-block window (block 119: 119/20 == 5 == 100/20) -> MUST still revert!
        host_mock::HEIGHT.with(|h| *h.borrow_mut() = 119);
        assert!(Frc20Token::execute(drip11.clone()).is_err());

        // Advance to next window (block 120: 120/20 == 6) -> fresh pair succeeds cleanly!
        host_mock::HEIGHT.with(|h| *h.borrow_mut() = 120);
        let out = Frc20Token::execute(drip11).expect("new window must allow dripping again");
        assert_eq!(parse_u256(&out).unwrap().0, [100, 0, 0, 0]);

        // Lifetime supply grew by 1_100, NOT drained to 10_000 in block 100.
        let sup = parse_u256(&Frc20Token::execute(SEL_TOTAL_SUPPLY.to_vec()).unwrap()).unwrap();
        assert_eq!(sup.0, [1_001_100, 0, 0, 0]);
    }

    #[test]
    fn frc003_faucet_explicit_window_cap_and_validation() {
        let admin = [0x11u8; 32];
        init_token(admin, 0);

        // Zero windowBlocks with non-zero drip MUST revert.
        let mut bad_cfg = SEL_CONFIGURE_FAUCET.to_vec();
        bad_cfg.extend_from_slice(&u256_bytes(50));
        bad_cfg.extend_from_slice(&10u64.to_le_bytes());
        bad_cfg.extend_from_slice(&u256_bytes(1_000));
        bad_cfg.extend_from_slice(&0u64.to_le_bytes());
        bad_cfg.extend_from_slice(&u256_bytes(100));
        assert!(Frc20Token::execute(bad_cfg).is_err());

        // Explicit window: 5 blocks, max 100 (= 2 drips per 5 blocks), lifetime cap 250 (= 5 drips).
        let mut cfg = SEL_CONFIGURE_FAUCET.to_vec();
        cfg.extend_from_slice(&u256_bytes(50));
        cfg.extend_from_slice(&10u64.to_le_bytes());
        cfg.extend_from_slice(&u256_bytes(250));
        cfg.extend_from_slice(&5u64.to_le_bytes());
        cfg.extend_from_slice(&u256_bytes(100));
        assert_eq!(Frc20Token::execute(cfg).unwrap(), vec![1]);

        let drip_pair = |tag: u8| {
            host_mock::CALLER.with(|c| *c.borrow_mut() = vec![tag; 32]);
            let mut pl = SEL_FAUCET_DRIP.to_vec();
            pl.extend_from_slice(&mock_tag40([tag.wrapping_add(100); 32]));
            Frc20Token::execute(pl)
        };

        // Window 20 (height 100): 2 drips pass, 3rd reverts
        assert!(drip_pair(1).is_ok());
        assert!(drip_pair(2).is_ok());
        assert!(drip_pair(3).unwrap_err().contains("window rate cap"));

        // Window 21 (height 105): 2 more drips pass (minted = 200), 3rd reverts
        host_mock::HEIGHT.with(|h| *h.borrow_mut() = 105);
        assert!(drip_pair(3).is_ok());
        assert!(drip_pair(4).is_ok());
        assert!(drip_pair(5).unwrap_err().contains("window rate cap"));

        // Window 22 (height 110): 1 more drip passes (minted = 250 == f:cap), next hits lifetime global cap!
        host_mock::HEIGHT.with(|h| *h.borrow_mut() = 110);
        assert!(drip_pair(5).is_ok());
        assert!(drip_pair(6).unwrap_err().contains("global faucet mint cap"));
    }
}
