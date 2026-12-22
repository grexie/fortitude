//! V7 word storage for Wasm. EIP-2200 original/current/new accounting,
//! EIP-2929 transaction-local warm slots and EIP-3529 refund limits.
use crate::ContractCallState;
use sha3::{Digest, Keccak256};
use solid_core::{consume_host_fuel, WorkerState};
use std::collections::BTreeMap;
use wasmtime::{component::Linker, StoreContextMut};

pub const INTERFACE: &str = "solid:chain-state/slots@0.1.0";
pub type Word = [u8; 32];
const ZERO: Word = [0; 32];
const COLD: u64 = 2100;
const WARM: u64 = 100;
const SET: u64 = 20000;
const RESET: u64 = 5000 - COLD;
const CLEAR: i64 = 4800;

/// Input must already be the Solidity 32-byte representation of a fixed key.
/// Apply recursively for nested mappings. This is Keccak, not FIP-4 SHA3.
pub fn mapping_slot(key: Word, parent: Word) -> Word {
    Keccak256::new()
        .chain_update(key)
        .chain_update(parent)
        .finalize()
        .into()
}

#[derive(Default)]
pub(crate) struct Journal {
    // A Fortitude transaction currently has a single contract call frame.
    original: BTreeMap<Word, Word>,
    credits: i64,
}

impl Journal {
    pub(crate) fn refund(&self, gross: u64) -> u64 {
        (self.credits.max(0) as u64).min(gross / 5)
    }
}

// Returns the additional charge (after any cold surcharge) and the signed
// refund delta. Execution must pay the full charge before touching the overlay.
fn transition(original: Word, current: Word, new: Word) -> (u64, i64) {
    if current == new {
        return (WARM, 0);
    }
    if current == original {
        return if original == ZERO {
            (SET, 0)
        } else {
            (RESET, if new == ZERO { CLEAR } else { 0 })
        };
    }
    let mut refund = 0;
    if original != ZERO {
        if current == ZERO {
            refund -= CLEAR;
        }
        if new == ZERO {
            refund += CLEAR;
        }
    }
    if original == new {
        refund += (if original == ZERO { SET } else { RESET } - WARM) as i64;
    }
    (WARM, refund)
}

type Store<'a> = StoreContextMut<'a, WorkerState>;
fn word(data: Vec<u8>) -> wasmtime::Result<Word> {
    data.try_into()
        .map_err(|_| wasmtime::Error::msg("expected a 32-byte slot word"))
}
fn journal<'a>(store: &'a mut Store<'_>) -> wasmtime::Result<&'a mut Journal> {
    store
        .data_mut()
        .get_extension_mut::<Journal>()
        .ok_or_else(|| wasmtime::Error::msg("slot journal unavailable"))
}
fn call<'a>(store: &'a mut Store<'_>) -> wasmtime::Result<&'a mut ContractCallState> {
    store
        .data_mut()
        .get_extension_mut::<ContractCallState>()
        .ok_or_else(|| wasmtime::Error::msg("missing call frame"))
}
fn read_slot(store: &mut Store<'_>, key: Word, write: bool) -> wasmtime::Result<(Word, Word)> {
    let cold = !journal(store)?.original.contains_key(&key);
    consume_host_fuel(
        store,
        if cold {
            COLD
        } else if write {
            0
        } else {
            WARM
        },
    )?;
    let overlay = &call(store)?.overlay;
    if write {
        overlay
            .check_write_allowed(&key)
            .map_err(|e| wasmtime::Error::msg(e.to_string()))?;
    }
    let current = match overlay
        .get(&key)
        .map_err(|e| wasmtime::Error::msg(e.to_string()))?
    {
        Some(data) => word(data)?,
        None => ZERO,
    };
    let original = *journal(store)?.original.entry(key).or_insert(current);
    Ok((original, current))
}

pub(crate) fn link(linker: &mut Linker<WorkerState>) -> anyhow::Result<()> {
    let mut slots = linker.instance(INTERFACE)?;
    slots.func_wrap(
        "mapping-slot",
        |mut store, (key, parent): (Vec<u8>, Vec<u8>)| -> wasmtime::Result<(Vec<u8>,)> {
            consume_host_fuel(&mut store, 42)?;
            Ok((mapping_slot(word(key)?, word(parent)?).to_vec(),))
        },
    )?;
    slots.func_wrap(
        "load",
        |mut store, (key,): (Vec<u8>,)| -> wasmtime::Result<(Vec<u8>,)> {
            let (_, current) = read_slot(&mut store, word(key)?, false)?;
            Ok((current.to_vec(),))
        },
    )?;
    slots.func_wrap(
        "store",
        |mut store, (key, value): (Vec<u8>, Vec<u8>)| -> wasmtime::Result<()> {
            let key = word(key)?;
            let new = word(value)?;
            consume_host_fuel(&mut store, 0)?;
            if store.get_fuel()? <= 2300 {
                return consume_host_fuel(&mut store, 2301);
            }
            let (original, current) = read_slot(&mut store, key, true)?;
            let (charge, refund) = transition(original, current, new);
            consume_host_fuel(&mut store, charge)?;
            if new == current {
                return Ok(());
            }
            let overlay = &mut call(&mut store)?.overlay;
            if new == original {
                overlay.discard_write(&key)
            } else if new == ZERO {
                overlay.delete(key.to_vec())
            } else {
                overlay.set(key.to_vec(), new.to_vec())
            }
            .map_err(|e| wasmtime::Error::msg(e.to_string()))?;
            journal(&mut store)?.credits += refund;
            Ok(())
        },
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn original_current_new_and_capped_refunds() {
        let a = [1; 32];
        let b = [2; 32];
        for (original, current, new, cost, refund) in [
            (ZERO, ZERO, ZERO, 100, 0),
            (ZERO, ZERO, a, 20000, 0),
            (ZERO, a, ZERO, 100, 19900),
            (ZERO, a, b, 100, 0),
            (a, a, a, 100, 0),
            (a, a, b, 2900, 0),
            (a, a, ZERO, 2900, 4800),
            (a, b, ZERO, 100, 4800),
            (a, b, a, 100, 2800),
            (a, ZERO, b, 100, -4800),
            (a, ZERO, a, 100, -2000),
            (a, ZERO, ZERO, 100, 0),
        ] {
            assert_eq!(transition(original, current, new), (cost, refund));
        }
        let meter = Journal {
            credits: 4800,
            ..Default::default()
        };
        assert_eq!(meter.refund(5000), 1000);
        assert_eq!(meter.refund(100000), 4800);
        assert!(word(vec![0; 31]).is_err() && word(vec![0; 33]).is_err());
        // Solidity mapping(bytes32 => uint256) at base 0, key 0.
        assert_eq!(
            mapping_slot(ZERO, ZERO),
            [
                0xad, 0x32, 0x28, 0xb6, 0x76, 0xf7, 0xd3, 0xcd, 0x42, 0x84, 0xa5, 0x44, 0x3f, 0x17,
                0xf1, 0x96, 0x2b, 0x36, 0xe4, 0x91, 0xb3, 0x0a, 0x40, 0xb2, 0x40, 0x58, 0x49, 0xe5,
                0x97, 0xba, 0x5f, 0xb5
            ]
        );
    }
}
