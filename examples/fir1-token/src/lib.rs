//! FRC-20 (`uint256`) — Fortitude Fungible Token Reference Implementation (+ FRC-165 + Testnet Faucet Ext).
//!
//! Strictly `#![no_std]` integer-only WASI Preview 2 (`wasm32-wasip2`) component passing
//! `fort-vm`'s zero-float validation gate (`f32.*` / `f64.*` forbidden).
//!
//! All token balances, supplies, and allowances use exact **32-byte little-endian `uint256`**
//! arithmetic (`U256([u64; 4])`) with default **18 decimals**, and every method dispatches on its
//! **1-for-1 reproducible 4-byte FIP-4 selector** (`SHA3-256(canonical_signature)[0..4]`):
//!
//! ### Core FRC-20 (`interfaceId = 0xb03c3088`)
//! - `0x07ba2a17` `name() -> string`
//! - `0x231782d8` `symbol() -> string`
//! - `0x5d1fb5f9` `decimals() -> u8`
//! - `0x2ad397d8` `iconUrl() -> string` (SVG token icon URL)
//! - `0x1f1881f8` `totalSupply() -> uint256`
//! - `0x8dfff6ad` `balanceOf(tag32) -> uint256`
//! - `0x3b1f033a` `transfer(tag32,uint256) -> bool`
//! - `0x6572bdbb` `approve(tag32,uint256) -> bool`
//! - `0x9078e1e9` `allowance(tag32,tag32) -> uint256`
//! - `0xbfaf925b` `transferFrom(tag32,tag32,uint256) -> bool`
//!
//! ### FRC-165 (`interfaceId = 0x80ada41b`)
//! - `0x80ada41b` `supportsInterface(bytes4) -> bool`
//!
//! ### Constructor (Protocol V12 reserved `init` opcode `0x00000000`)
//! - `0x00000000` `init(string,string,u8,string,uint256,tag32) -> bool`
//!
//! ### Optional Non-Standard Testnet Faucet Extension (NOT part of FRC-20 interface ID)
//! - `0x052d988e` `configureFaucet(uint256,u64) -> bool` (admin-only)
//! - `0x786bbb90` `faucetDrip(tag32) -> uint256` (mints configured testnet drip)

#![no_std]
extern crate alloc;

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;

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
    world: "fort:contract/contract@0.1.0",
    generate_all,
});

use solid::chain_ctx::context;
use solid::chain_state::kv;

/// Deterministic `#![no_std]` unsigned 256-bit integer (4 little-endian `u64` limbs).
#[derive(Clone, Copy, PartialEq, Eq)]
struct U256([u64; 4]);

impl U256 {
    const ZERO: Self = Self([0, 0, 0, 0]);

    fn is_zero(&self) -> bool {
        self.0[0] == 0 && self.0[1] == 0 && self.0[2] == 0 && self.0[3] == 0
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
}

struct Frc20Token;

// Canonical FIP-4 4-byte SHA3-256 method selectors (`SHA3-256(signature)[0..4]`)
const SEL_SUPPORTS_INTERFACE: [u8; 4] = [0x80, 0xad, 0xa4, 0x1b]; // supportsInterface(bytes4)
const SEL_NAME: [u8; 4] = [0x07, 0xba, 0x2a, 0x17]; // name()
const SEL_SYMBOL: [u8; 4] = [0x23, 0x17, 0x82, 0xd8]; // symbol()
const SEL_DECIMALS: [u8; 4] = [0x5d, 0x1f, 0xb5, 0xf9]; // decimals()
const SEL_ICON_URL: [u8; 4] = [0x2a, 0xd3, 0x97, 0xd8]; // iconUrl()
const SEL_TOTAL_SUPPLY: [u8; 4] = [0x1f, 0x18, 0x81, 0xf8]; // totalSupply()
const SEL_BALANCE_OF: [u8; 4] = [0x8d, 0xff, 0xf6, 0xad]; // balanceOf(tag32)
const SEL_TRANSFER: [u8; 4] = [0x3b, 0x1f, 0x03, 0x3a]; // transfer(tag32,uint256)
const SEL_APPROVE: [u8; 4] = [0x65, 0x72, 0xbd, 0xbb]; // approve(tag32,uint256)
const SEL_ALLOWANCE: [u8; 4] = [0x90, 0x78, 0xe1, 0xe9]; // allowance(tag32,tag32)
const SEL_TRANSFER_FROM: [u8; 4] = [0xbf, 0xaf, 0x92, 0x5b]; // transferFrom(tag32,tag32,uint256)
const SEL_INIT: [u8; 4] = [0x00, 0x00, 0x00, 0x00]; // Protocol V12 reserved init opcode (FIP-4)

// Separate non-standard Testnet Faucet extension selectors (excluded from FRC-20 interface ID)
const SEL_CONFIGURE_FAUCET: [u8; 4] = [0x05, 0x2d, 0x98, 0x8e]; // configureFaucet(uint256,u64)
const SEL_FAUCET_DRIP: [u8; 4] = [0x78, 0x6b, 0xbb, 0x90]; // faucetDrip(tag32)

// Canonical FRC-165 Interface IDs (XOR of core method selectors)
const IFACE_FRC165: [u8; 4] = [0x80, 0xad, 0xa4, 0x1b];
const IFACE_FRC20: [u8; 4] = [0xb0, 0x3c, 0x30, 0x88];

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

fn faucet_last_key(recipient: &[u8; 32]) -> Vec<u8> {
    let mut k = Vec::with_capacity(34);
    k.extend_from_slice(b"f:");
    k.extend_from_slice(recipient);
    k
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
    raw.try_into()
        .map_err(|_| "FRC20: invalid caller_tag length".to_string())
}

fn parse_tag(slice: &[u8]) -> Result<[u8; 32], String> {
    slice
        .try_into()
        .map_err(|_| "FRC20: expected 32-byte tag32".to_string())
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
                let supported = id == IFACE_FRC165 || id == IFACE_FRC20;
                Ok(alloc::vec![if supported { 1u8 } else { 0u8 }])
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
                if admin == [0u8; 32] {
                    return Err("FRC20: zero admin caller_tag".to_string());
                }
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
                if pos + 64 != args.len() {
                    return Err("FRC20: invalid init trailer length (expected uint256 + tag32)".to_string());
                }
                let initial_supply = parse_u256(&args[pos..pos + 32])?;
                let holder = parse_tag(&args[pos + 32..pos + 64])?;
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

            // FRC-20: balanceOf(tag32) -> uint256
            SEL_BALANCE_OF => {
                if args.len() != 32 {
                    return Err("FRC20: balanceOf expects tag32".to_string());
                }
                let owner = parse_tag(args)?;
                Ok(read_u256(&bal_key(&owner)).to_le_bytes().to_vec())
            }

            // FRC-20: transfer(tag32 to, uint256 amount) -> bool
            SEL_TRANSFER => {
                if args.len() != 64 {
                    return Err("FRC20: transfer expects (tag32, uint256)".to_string());
                }
                let from = caller_tag_32()?;
                let to = parse_tag(&args[0..32])?;
                let amount = parse_u256(&args[32..64])?;
                if amount.is_zero() {
                    return Ok(alloc::vec![1u8]);
                }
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
                Ok(alloc::vec![1u8])
            }

            // FRC-20: approve(tag32 spender, uint256 amount) -> bool
            SEL_APPROVE => {
                if args.len() != 64 {
                    return Err("FRC20: approve expects (tag32, uint256)".to_string());
                }
                let owner = caller_tag_32()?;
                let spender = parse_tag(&args[0..32])?;
                let amount = parse_u256(&args[32..64])?;
                write_u256(&allow_key(&owner, &spender), amount);
                Ok(alloc::vec![1u8])
            }

            // FRC-20: allowance(tag32 owner, tag32 spender) -> uint256
            SEL_ALLOWANCE => {
                if args.len() != 64 {
                    return Err("FRC20: allowance expects (tag32, tag32)".to_string());
                }
                let owner = parse_tag(&args[0..32])?;
                let spender = parse_tag(&args[32..64])?;
                Ok(read_u256(&allow_key(&owner, &spender)).to_le_bytes().to_vec())
            }

            // FRC-20: transferFrom(tag32 from, tag32 to, uint256 amount) -> bool
            SEL_TRANSFER_FROM => {
                if args.len() != 96 {
                    return Err("FRC20: transferFrom expects (tag32, tag32, uint256)".to_string());
                }
                let spender = caller_tag_32()?;
                let from = parse_tag(&args[0..32])?;
                let to = parse_tag(&args[32..64])?;
                let amount = parse_u256(&args[64..96])?;
                if amount.is_zero() {
                    return Ok(alloc::vec![1u8]);
                }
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
                Ok(alloc::vec![1u8])
            }

            // Non-Standard Testnet Faucet Extension: configureFaucet(uint256 dripAmount, u64 cooldownBlocks)
            SEL_CONFIGURE_FAUCET => {
                if args.len() != 40 {
                    return Err("TestnetFaucet: configureFaucet expects (uint256, u64)".to_string());
                }
                let caller = caller_tag_32()?;
                let admin = kv::get(b"m:admin").unwrap_or_default();
                if admin.as_slice() != caller.as_slice() {
                    return Err("TestnetFaucet: caller is not token admin".to_string());
                }
                let drip = parse_u256(&args[0..32])?;
                let cooldown = parse_u64(&args[32..40])?;
                write_u256(b"f:amt", drip);
                write_u64(b"f:cd", cooldown);
                Ok(alloc::vec![1u8])
            }

            // Non-Standard Testnet Faucet Extension: faucetDrip(tag32 to) -> uint256
            SEL_FAUCET_DRIP => {
                if args.len() != 32 {
                    return Err("TestnetFaucet: faucetDrip expects tag32".to_string());
                }
                let drip = read_u256(b"f:amt");
                if drip.is_zero() {
                    return Err("TestnetFaucet: faucet is disabled on this contract".to_string());
                }
                let caller = caller_tag_32()?;
                let recipient = parse_tag(args)?;
                let now_h = context::block_height();
                let cooldown = read_u64(b"f:cd");
                // Rate-limit strictly by `caller_tag` using an explicit initialized flag (`[EX-H07]`),
                // preventing Sybil recipient-rotation and block-0 (`last_h == 0`) cooldown bypasses.
                let fk = faucet_last_key(&caller);
                if let Some(last_h) = read_opt_u64(&fk) {
                    if now_h < last_h.saturating_add(cooldown) {
                        return Err("TestnetFaucet: cooldown active for caller".to_string());
                    }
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
                write_u256(&bk, new_bal);
                write_opt_u64(&fk, now_h);
                Ok(drip.to_le_bytes().to_vec())
            }

            _ => Err("FRC20: unknown 4-byte FIP-4 method selector".to_string()),
        }
    }
}

export!(Frc20Token);
