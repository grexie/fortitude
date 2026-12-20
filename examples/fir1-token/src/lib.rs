//! FRC-20 — Fortitude Fungible Token Reference Implementation (+ FRC-165 + Testnet Faucet Ext).
//!
//! Strictly `#![no_std]` integer-only WASI Preview 2 (`wasm32-wasip2`) component passing
//! `fort-vm`'s zero-float validation gate (`f32.*` / `f64.*` forbidden).
//!
//! Every method dispatches on its **1-for-1 reproducible 4-byte FIP-4 selector**
//! (`SHA3-256(canonical_signature)[0..4]`):
//!
//! ### Core FRC-20 (`interfaceId = 0x786fdb69`)
//! - `0x07ba2a17` `name() -> string`
//! - `0x231782d8` `symbol() -> string`
//! - `0x5d1fb5f9` `decimals() -> u8`
//! - `0x2ad397d8` `iconUrl() -> string` (SVG token icon URL)
//! - `0x1f1881f8` `totalSupply() -> u128`
//! - `0x8dfff6ad` `balanceOf(tag32) -> u128`
//! - `0x83aac79f` `transfer(tag32,u128) -> bool`
//! - `0x7334354d` `approve(tag32,u128) -> bool`
//! - `0x9078e1e9` `allowance(tag32,tag32) -> u128`
//! - `0xd90f35e9` `transferFrom(tag32,tag32,u128) -> bool`
//!
//! ### FRC-165 (`interfaceId = 0x80ada41b`)
//! - `0x80ada41b` `supportsInterface(bytes4) -> bool`
//!
//! ### Constructor
//! - `0x889e6831` `init(string,string,u8,string,u128,tag32) -> bool`
//!
//! ### Optional Non-Standard Testnet Faucet Extension (NOT part of FRC-20 interface ID)
//! - `0xd434e8e8` `configureFaucet(u128,u64) -> bool` (admin-only)
//! - `0x786bbb90` `faucetDrip(tag32) -> u128` (mints configured testnet drip)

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
        let start = (*p + align - 1) & !(align - 1);
        let end = start + layout.size();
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
    let layout = Layout::from_size_align_unchecked(new_len.max(1), align.max(1));
    let new_ptr = ALLOC.alloc(layout);
    if !old_ptr.is_null() && old_len > 0 && !new_ptr.is_null() {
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

struct Frc20Token;

// Canonical FIP-4 4-byte SHA3-256 method selectors (`SHA3-256(signature)[0..4]`)
const SEL_SUPPORTS_INTERFACE: [u8; 4] = [0x80, 0xad, 0xa4, 0x1b]; // supportsInterface(bytes4)
const SEL_NAME: [u8; 4] = [0x07, 0xba, 0x2a, 0x17]; // name()
const SEL_SYMBOL: [u8; 4] = [0x23, 0x17, 0x82, 0xd8]; // symbol()
const SEL_DECIMALS: [u8; 4] = [0x5d, 0x1f, 0xb5, 0xf9]; // decimals()
const SEL_ICON_URL: [u8; 4] = [0x2a, 0xd3, 0x97, 0xd8]; // iconUrl()
const SEL_TOTAL_SUPPLY: [u8; 4] = [0x1f, 0x18, 0x81, 0xf8]; // totalSupply()
const SEL_BALANCE_OF: [u8; 4] = [0x8d, 0xff, 0xf6, 0xad]; // balanceOf(tag32)
const SEL_TRANSFER: [u8; 4] = [0x83, 0xaa, 0xc7, 0x9f]; // transfer(tag32,u128)
const SEL_APPROVE: [u8; 4] = [0x73, 0x34, 0x35, 0x4d]; // approve(tag32,u128)
const SEL_ALLOWANCE: [u8; 4] = [0x90, 0x78, 0xe1, 0xe9]; // allowance(tag32,tag32)
const SEL_TRANSFER_FROM: [u8; 4] = [0xd9, 0x0f, 0x35, 0xe9]; // transferFrom(tag32,tag32,u128)
const SEL_INIT: [u8; 4] = [0x88, 0x9e, 0x68, 0x31]; // init(string,string,u8,string,u128,tag32)

// Separate non-standard Testnet Faucet extension selectors (excluded from FRC-20 interface ID)
const SEL_CONFIGURE_FAUCET: [u8; 4] = [0xd4, 0x34, 0xe8, 0xe8]; // configureFaucet(u128,u64)
const SEL_FAUCET_DRIP: [u8; 4] = [0x78, 0x6b, 0xbb, 0x90]; // faucetDrip(tag32)

// Canonical FRC-165 Interface IDs (XOR of core method selectors)
const IFACE_FRC165: [u8; 4] = [0x80, 0xad, 0xa4, 0x1b];
const IFACE_FRC20: [u8; 4] = [0x78, 0x6f, 0xdb, 0x69];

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

fn read_u128(key: &[u8]) -> u128 {
    match kv::get(key) {
        Some(v) if v.len() == 16 => u128::from_le_bytes(v.try_into().unwrap()),
        _ => 0,
    }
}

fn write_u128(key: &[u8], val: u128) {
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

fn parse_u128(slice: &[u8]) -> Result<u128, String> {
    let arr: [u8; 16] = slice
        .try_into()
        .map_err(|_| "FRC20: expected 16-byte u128 LE".to_string())?;
    Ok(u128::from_le_bytes(arr))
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

            // init(string name, string symbol, u8 decimals, string iconUrl, u128 initialSupply, tag32 holder)
            SEL_INIT => {
                if kv::get(b"m:init").is_some() {
                    return Err("FRC20: already initialized".to_string());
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
                if pos + 48 != args.len() {
                    return Err("FRC20: invalid init trailer length".to_string());
                }
                let initial_supply = parse_u128(&args[pos..pos + 16])?;
                let holder = parse_tag(&args[pos + 16..pos + 48])?;
                let admin = caller_tag_32()?;

                kv::set(b"m:init", &[1u8]);
                kv::set(b"m:name", name);
                kv::set(b"m:sym", sym);
                kv::set(b"m:dec", &[decimals]);
                kv::set(b"m:icon", icon_url);
                kv::set(b"m:admin", &admin);
                write_u128(b"m:supply", initial_supply);
                if initial_supply > 0 {
                    write_u128(&bal_key(&holder), initial_supply);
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

            // FRC-20: totalSupply() -> u128
            SEL_TOTAL_SUPPLY => {
                if !args.is_empty() {
                    return Err("FRC20: totalSupply() takes no arguments".to_string());
                }
                Ok(read_u128(b"m:supply").to_le_bytes().to_vec())
            }

            // FRC-20: balanceOf(tag32) -> u128
            SEL_BALANCE_OF => {
                if args.len() != 32 {
                    return Err("FRC20: balanceOf expects tag32".to_string());
                }
                let owner = parse_tag(args)?;
                Ok(read_u128(&bal_key(&owner)).to_le_bytes().to_vec())
            }

            // FRC-20: transfer(tag32 to, u128 amount) -> bool
            SEL_TRANSFER => {
                if args.len() != 48 {
                    return Err("FRC20: transfer expects (tag32, u128)".to_string());
                }
                let from = caller_tag_32()?;
                let to = parse_tag(&args[0..32])?;
                let amount = parse_u128(&args[32..48])?;
                if amount == 0 || from == to {
                    return Ok(alloc::vec![1u8]);
                }
                let fk = bal_key(&from);
                let tk = bal_key(&to);
                let from_bal = read_u128(&fk);
                let new_from = from_bal
                    .checked_sub(amount)
                    .ok_or_else(|| "FRC20: insufficient balance".to_string())?;
                let to_bal = read_u128(&tk);
                let new_to = to_bal
                    .checked_add(amount)
                    .ok_or_else(|| "FRC20: recipient balance overflow".to_string())?;
                write_u128(&fk, new_from);
                write_u128(&tk, new_to);
                Ok(alloc::vec![1u8])
            }

            // FRC-20: approve(tag32 spender, u128 amount) -> bool
            SEL_APPROVE => {
                if args.len() != 48 {
                    return Err("FRC20: approve expects (tag32, u128)".to_string());
                }
                let owner = caller_tag_32()?;
                let spender = parse_tag(&args[0..32])?;
                let amount = parse_u128(&args[32..48])?;
                write_u128(&allow_key(&owner, &spender), amount);
                Ok(alloc::vec![1u8])
            }

            // FRC-20: allowance(tag32 owner, tag32 spender) -> u128
            SEL_ALLOWANCE => {
                if args.len() != 64 {
                    return Err("FRC20: allowance expects (tag32, tag32)".to_string());
                }
                let owner = parse_tag(&args[0..32])?;
                let spender = parse_tag(&args[32..64])?;
                Ok(read_u128(&allow_key(&owner, &spender)).to_le_bytes().to_vec())
            }

            // FRC-20: transferFrom(tag32 from, tag32 to, u128 amount) -> bool
            SEL_TRANSFER_FROM => {
                if args.len() != 80 {
                    return Err("FRC20: transferFrom expects (tag32, tag32, u128)".to_string());
                }
                let spender = caller_tag_32()?;
                let from = parse_tag(&args[0..32])?;
                let to = parse_tag(&args[32..64])?;
                let amount = parse_u128(&args[64..80])?;
                if amount == 0 {
                    return Ok(alloc::vec![1u8]);
                }
                let ak = allow_key(&from, &spender);
                let cur_allow = read_u128(&ak);
                let new_allow = cur_allow
                    .checked_sub(amount)
                    .ok_or_else(|| "FRC20: insufficient allowance".to_string())?;
                write_u128(&ak, new_allow);

                if from != to {
                    let fk = bal_key(&from);
                    let tk = bal_key(&to);
                    let from_bal = read_u128(&fk);
                    let new_from = from_bal
                        .checked_sub(amount)
                        .ok_or_else(|| "FRC20: insufficient balance".to_string())?;
                    let to_bal = read_u128(&tk);
                    let new_to = to_bal
                        .checked_add(amount)
                        .ok_or_else(|| "FRC20: recipient balance overflow".to_string())?;
                    write_u128(&fk, new_from);
                    write_u128(&tk, new_to);
                }
                Ok(alloc::vec![1u8])
            }

            // Non-Standard Testnet Faucet Extension: configureFaucet(u128 dripAmount, u64 cooldownBlocks)
            SEL_CONFIGURE_FAUCET => {
                if args.len() != 24 {
                    return Err("TestnetFaucet: configureFaucet expects (u128, u64)".to_string());
                }
                let caller = caller_tag_32()?;
                let admin = kv::get(b"m:admin").unwrap_or_default();
                if admin.as_slice() != caller.as_slice() {
                    return Err("TestnetFaucet: caller is not token admin".to_string());
                }
                let drip = parse_u128(&args[0..16])?;
                let cooldown = parse_u64(&args[16..24])?;
                write_u128(b"f:amt", drip);
                write_u64(b"f:cd", cooldown);
                Ok(alloc::vec![1u8])
            }

            // Non-Standard Testnet Faucet Extension: faucetDrip(tag32 to) -> u128
            SEL_FAUCET_DRIP => {
                if args.len() != 32 {
                    return Err("TestnetFaucet: faucetDrip expects tag32".to_string());
                }
                let drip = read_u128(b"f:amt");
                if drip == 0 {
                    return Err("TestnetFaucet: faucet is disabled on this contract".to_string());
                }
                let recipient = parse_tag(args)?;
                let now_h = context::block_height();
                let cooldown = read_u64(b"f:cd");
                let fk = faucet_last_key(&recipient);
                let last_h = read_u64(&fk);
                if last_h > 0 && now_h < last_h.saturating_add(cooldown) {
                    return Err("TestnetFaucet: cooldown active for recipient".to_string());
                }
                let supply = read_u128(b"m:supply");
                let new_supply = supply
                    .checked_add(drip)
                    .ok_or_else(|| "FRC20: total supply overflow".to_string())?;
                let bk = bal_key(&recipient);
                let new_bal = read_u128(&bk)
                    .checked_add(drip)
                    .ok_or_else(|| "FRC20: recipient balance overflow".to_string())?;
                write_u128(b"m:supply", new_supply);
                write_u128(&bk, new_bal);
                write_u64(&fk, now_h);
                Ok(drip.to_le_bytes().to_vec())
            }

            _ => Err("FRC20: unknown 4-byte FIP-4 method selector".to_string()),
        }
    }
}

export!(Frc20Token);
