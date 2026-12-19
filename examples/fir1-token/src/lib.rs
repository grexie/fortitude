#![no_std]

//! FIR1 — Fortitude Implementation Reference 1 (ERC-20 Equivalent Private Token Contract).
//!
//! Zero-ambient-authority `#![no_std]` WASI Preview 2 component compiled strictly for
//! Fortitude's integer-only Chain Mode (`u128` checked math, anonymous 32-byte `owner_tag`
//! balances, approvals, delegated transfers, and rate-limited testnet `faucet_drip`).

extern crate alloc;

use alloc::alloc::{GlobalAlloc, Layout};
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::cell::UnsafeCell;

struct BumpAlloc<const N: usize> {
    heap: UnsafeCell<[u8; N]>,
    offset: UnsafeCell<usize>,
}

unsafe impl<const N: usize> Sync for BumpAlloc<N> {}

unsafe impl<const N: usize> GlobalAlloc for BumpAlloc<N> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let off = &mut *self.offset.get();
        let align = layout.align().max(8);
        let start = (*off + align - 1) & !(align - 1);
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
static ALLOC: BumpAlloc<{ 512 * 1024 }> = BumpAlloc {
    heap: UnsafeCell::new([0u8; 512 * 1024]),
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
    use alloc::alloc::{alloc, realloc};
    if new_size == 0 {
        return align as *mut u8;
    }
    let layout = Layout::from_size_align_unchecked(new_size, align.max(1));
    if old_size == 0 {
        alloc(layout)
    } else {
        let old_layout = Layout::from_size_align_unchecked(old_size, align.max(1));
        realloc(old_ptr, old_layout, new_size)
    }
}

wit_bindgen::generate!({
    path: "../../wit",
    world: "fort:contract/contract@0.1.0",
    generate_all,
});

use solid::chain_ctx::context;
use solid::chain_state::kv;

struct Fir1Token;

fn bal_key(tag: &[u8; 32]) -> Vec<u8> {
    let mut k = Vec::with_capacity(34);
    k.extend_from_slice(b"b:");
    k.extend_from_slice(tag);
    k
}

fn allow_key(owner: &[u8; 32], spender: &[u8; 32]) -> Vec<u8> {
    let mut k = Vec::with_capacity(66);
    k.extend_from_slice(b"a:");
    k.extend_from_slice(owner);
    k.extend_from_slice(spender);
    k
}

fn faucet_key(tag: &[u8; 32]) -> Vec<u8> {
    let mut k = Vec::with_capacity(34);
    k.extend_from_slice(b"f:");
    k.extend_from_slice(tag);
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
        .map_err(|_| "FIR1: invalid caller_tag length".to_string())
}

fn parse_tag(slice: &[u8]) -> Result<[u8; 32], String> {
    slice
        .try_into()
        .map_err(|_| "FIR1: expected 32-byte owner_tag".to_string())
}

fn parse_u128(slice: &[u8]) -> Result<u128, String> {
    let arr: [u8; 16] = slice
        .try_into()
        .map_err(|_| "FIR1: expected 16-byte u128 LE".to_string())?;
    Ok(u128::from_le_bytes(arr))
}

fn parse_u64(slice: &[u8]) -> Result<u64, String> {
    let arr: [u8; 8] = slice
        .try_into()
        .map_err(|_| "FIR1: expected 8-byte u64 LE".to_string())?;
    Ok(u64::from_le_bytes(arr))
}

impl Guest for Fir1Token {
    fn execute(payload: Vec<u8>) -> Result<Vec<u8>, String> {
        if payload.is_empty() {
            return Err("FIR1: empty calldata".to_string());
        }

        match payload[0] {
            // 0x00: init(name, symbol, decimals, initial_supply, holder_tag, faucet_amt, faucet_cd)
            0x00 => {
                if kv::get(b"m:init").is_some() {
                    return Err("FIR1: already initialized".to_string());
                }
                if payload.len() < 4 {
                    return Err("FIR1: truncated init payload".to_string());
                }
                let mut pos = 1usize;
                let name_len = payload[pos] as usize;
                pos += 1;
                if name_len == 0 || name_len > 64 || pos + name_len >= payload.len() {
                    return Err("FIR1: invalid name".to_string());
                }
                let name = &payload[pos..pos + name_len];
                pos += name_len;

                let sym_len = payload[pos] as usize;
                pos += 1;
                if sym_len == 0 || sym_len > 16 || pos + sym_len + 1 + 16 + 32 + 16 + 8 > payload.len() {
                    return Err("FIR1: invalid symbol or truncated init tail".to_string());
                }
                let sym = &payload[pos..pos + sym_len];
                pos += sym_len;

                let decimals = payload[pos];
                pos += 1;
                let initial_supply = parse_u128(&payload[pos..pos + 16])?;
                pos += 16;
                let holder_tag = parse_tag(&payload[pos..pos + 32])?;
                pos += 32;
                let faucet_amt = parse_u128(&payload[pos..pos + 16])?;
                pos += 16;
                let faucet_cd = parse_u64(&payload[pos..pos + 8])?;

                kv::set(b"m:init", &[1u8]);
                kv::set(b"m:name", name);
                kv::set(b"m:sym", sym);
                kv::set(b"m:dec", &[decimals]);
                write_u128(b"m:sup", initial_supply);
                write_u128(b"m:famt", faucet_amt);
                write_u64(b"m:fcd", faucet_cd);
                if initial_supply > 0 {
                    write_u128(&bal_key(&holder_tag), initial_supply);
                }
                Ok(alloc::vec![1u8])
            }

            // 0x01: metadata() -> [decimals, total_supply_le, name_len, name.., sym_len, sym..]
            0x01 => {
                let dec = kv::get(b"m:dec").and_then(|v| v.first().copied()).unwrap_or(18);
                let sup = read_u128(b"m:sup");
                let name = kv::get(b"m:name").unwrap_or_default();
                let sym = kv::get(b"m:sym").unwrap_or_default();
                let mut out = Vec::with_capacity(1 + 16 + 1 + name.len() + 1 + sym.len());
                out.push(dec);
                out.extend_from_slice(&sup.to_le_bytes());
                out.push(name.len() as u8);
                out.extend_from_slice(&name);
                out.push(sym.len() as u8);
                out.extend_from_slice(&sym);
                Ok(out)
            }

            // 0x02: balance_of(owner_tag[32]) -> u128 LE
            0x02 => {
                if payload.len() < 33 {
                    return Err("FIR1: balance_of requires 32-byte owner_tag".to_string());
                }
                let owner = parse_tag(&payload[1..33])?;
                Ok(read_u128(&bal_key(&owner)).to_le_bytes().to_vec())
            }

            // 0x03: transfer(to_tag[32], amount: u128) -> new_sender_balance
            0x03 => {
                if payload.len() < 49 {
                    return Err("FIR1: transfer requires to_tag[32] + amount[16]".to_string());
                }
                let from = caller_tag_32()?;
                let to = parse_tag(&payload[1..33])?;
                let amount = parse_u128(&payload[33..49])?;
                let fk = bal_key(&from);
                let from_bal = read_u128(&fk);
                let new_from = from_bal
                    .checked_sub(amount)
                    .ok_or_else(|| "FIR1: insufficient balance".to_string())?;
                write_u128(&fk, new_from);
                if to == from {
                    let restored = new_from
                        .checked_add(amount)
                        .ok_or_else(|| "FIR1: balance overflow".to_string())?;
                    write_u128(&fk, restored);
                    return Ok(restored.to_le_bytes().to_vec());
                }
                let tk = bal_key(&to);
                let new_to = read_u128(&tk)
                    .checked_add(amount)
                    .ok_or_else(|| "FIR1: recipient balance overflow".to_string())?;
                write_u128(&tk, new_to);
                Ok(new_from.to_le_bytes().to_vec())
            }

            // 0x04: approve(spender_tag[32], amount: u128) -> approved_amount
            0x04 => {
                if payload.len() < 49 {
                    return Err("FIR1: approve requires spender_tag[32] + amount[16]".to_string());
                }
                let owner = caller_tag_32()?;
                let spender = parse_tag(&payload[1..33])?;
                let amount = parse_u128(&payload[33..49])?;
                write_u128(&allow_key(&owner, &spender), amount);
                Ok(amount.to_le_bytes().to_vec())
            }

            // 0x05: allowance(owner_tag[32], spender_tag[32]) -> u128 LE
            0x05 => {
                if payload.len() < 65 {
                    return Err("FIR1: allowance requires owner_tag[32] + spender_tag[32]".to_string());
                }
                let owner = parse_tag(&payload[1..33])?;
                let spender = parse_tag(&payload[33..65])?;
                Ok(read_u128(&allow_key(&owner, &spender)).to_le_bytes().to_vec())
            }

            // 0x06: transfer_from(from_tag[32], to_tag[32], amount: u128) -> remaining_allowance
            0x06 => {
                if payload.len() < 81 {
                    return Err("FIR1: transfer_from requires from[32] + to[32] + amount[16]".to_string());
                }
                let spender = caller_tag_32()?;
                let from = parse_tag(&payload[1..33])?;
                let to = parse_tag(&payload[33..65])?;
                let amount = parse_u128(&payload[65..81])?;

                let ak = allow_key(&from, &spender);
                let cur_allow = read_u128(&ak);
                let rem_allow = cur_allow
                    .checked_sub(amount)
                    .ok_or_else(|| "FIR1: insufficient allowance".to_string())?;
                write_u128(&ak, rem_allow);

                let fk = bal_key(&from);
                let new_from = read_u128(&fk)
                    .checked_sub(amount)
                    .ok_or_else(|| "FIR1: insufficient balance".to_string())?;
                write_u128(&fk, new_from);

                let tk = bal_key(&to);
                let new_to = read_u128(&tk)
                    .checked_add(amount)
                    .ok_or_else(|| "FIR1: recipient balance overflow".to_string())?;
                write_u128(&tk, new_to);

                Ok(rem_allow.to_le_bytes().to_vec())
            }

            // 0x07: faucet_drip(to_tag[32]) -> new_balance (rate-limited testnet faucet!)
            0x07 => {
                if payload.len() < 33 {
                    return Err("FIR1: faucet_drip requires 32-byte to_tag".to_string());
                }
                let drip = read_u128(b"m:famt");
                if drip == 0 {
                    return Err("FIR1: faucet is disabled on this token".to_string());
                }
                let to = parse_tag(&payload[1..33])?;
                let cd = read_u64(b"m:fcd");
                let now_h = context::block_height();
                let fk = faucet_key(&to);
                let last_h = read_u64(&fk);
                if last_h > 0 && now_h.saturating_sub(last_h) < cd {
                    return Err("FIR1: faucet cooldown active for tag".to_string());
                }
                write_u64(&fk, now_h);

                let sup = read_u128(b"m:sup")
                    .checked_add(drip)
                    .ok_or_else(|| "FIR1: supply overflow".to_string())?;
                write_u128(b"m:sup", sup);

                let tk = bal_key(&to);
                let new_bal = read_u128(&tk)
                    .checked_add(drip)
                    .ok_or_else(|| "FIR1: balance overflow".to_string())?;
                write_u128(&tk, new_bal);
                Ok(new_bal.to_le_bytes().to_vec())
            }

            _ => Err("FIR1: unknown opcode".to_string()),
        }
    }
}

export!(Fir1Token);
