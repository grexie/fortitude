//! V7 word storage for Wasm. EIP-2200 original/current/new accounting,
//! EIP-2929 transaction-local warm slots, EIP-3529 refund limits, and
//! EIP-1153 host-backed transient storage (`FORLICA-002`).
use crate::{ContractCallState, HostTrapCode, HostTrapError, StorageIoError};
use fort_crypto::Address;
use sha3::{Digest, Keccak256};
use solid_core::{consume_host_fuel, WorkerState};
use std::collections::BTreeMap;
use wasmtime::{component::Linker, StoreContextMut};

pub const INTERFACE: &str = "solid:chain-state/slots@0.1.0";
/// Two-byte zero prefix identifying a child-contract event envelope `[0x00, 0x00] || emitter[32] || record`.
/// Backwards-compatible with all legacy/top-level Forlica events, whose `u16_le(name_len)` is always `1..=128`.
pub const CHILD_EVENT_MAGIC: [u8; 2] = [0x00, 0x00];
pub type Word = [u8; 32];

/// Unwraps a child-contract event envelope if present, returning `(Some(emitter), inner_record)`,
/// or `(None, raw)` for top-level / delegate-call events emitted by the transaction target itself.
pub fn unwrap_event_emitter(raw: &[u8]) -> (Option<Address>, &[u8]) {
    if raw.len() >= 34 && raw[0] == CHILD_EVENT_MAGIC[0] && raw[1] == CHILD_EVENT_MAGIC[1] {
        let mut addr = [0u8; 32];
        addr.copy_from_slice(&raw[2..34]);
        (Some(Address(addr)), &raw[34..])
    } else {
        (None, raw)
    }
}

/// Wraps `record` with `[0x00, 0x00] || emitter[32]` unless already wrapped by a deeper child frame.
pub fn wrap_child_event(emitter: Address, record: Vec<u8>) -> Vec<u8> {
    if record.len() >= 34 && record[0] == CHILD_EVENT_MAGIC[0] && record[1] == CHILD_EVENT_MAGIC[1] {
        return record;
    }
    let mut wrapped = Vec::with_capacity(2 + 32 + record.len());
    wrapped.extend_from_slice(&CHILD_EVENT_MAGIC);
    wrapped.extend_from_slice(emitter.as_bytes());
    wrapped.extend_from_slice(&record);
    wrapped
}
const ZERO: Word = [0; 32];
const COLD: u64 = 2100;
const WARM: u64 = 100;
const SET: u64 = 20000;
const RESET: u64 = 5000 - COLD;
const CLEAR: i64 = 4800;
/// Maximum distinct non-zero transient storage slots per transaction (`FORLICA-002` DoS bound).
const MAX_TRANSIENT_SLOTS: usize = 4_096;

/// Input must already be the Solidity 32-byte representation of a fixed key.
/// Apply recursively for nested mappings. This is Keccak, not FIP-4 SHA3.
pub fn mapping_slot(key: Word, parent: Word) -> Word {
    Keccak256::new()
        .chain_update(key)
        .chain_update(parent)
        .finalize()
        .into()
}

#[derive(Clone, Default)]
pub(crate) struct Journal {
    // Shared across nested delegate-call & V13 call-contract frames keyed by `(Address, Word)`
    // with atomic savepoint rollback on child revert.
    original: BTreeMap<(Address, Word), Word>,
    /// Transaction-local EIP-1153 transient storage scoped per `(contract_address, slot)` (`FORLICA-002`).
    /// Automatically checkpointed and rolled back on child revert/trap alongside `Journal::clone()`.
    transient: BTreeMap<(Address, Word), Word>,
    credits: i64,
    root_contract: Option<Address>,
    pub(crate) events: Vec<Vec<u8>>,
    event_bytes: usize,
}

impl Journal {
    pub(crate) fn with_root(root: Address) -> Self {
        Self {
            root_contract: Some(root),
            ..Self::default()
        }
    }

    pub(crate) fn refund(&self, gross: u64) -> u64 {
        (self.credits.max(0) as u64).min(gross / 5)
    }

    /// Merges warm-slot cache entries (`original`) discovered during a successful `static-call`
    /// without importing any mutations to `transient`, `credits`, or `events` (`FORLICA-017`).
    pub(crate) fn merge_warm_slots_from(&mut self, other: &Journal) {
        for (&k, &v) in &other.original {
            self.original.entry(k).or_insert(v);
        }
    }

    /// Atomically merges child events into this journal, returning `Err("receipt event limit")`
    /// instead of silently dropping events when the 64-event or 4,096-byte cap is exceeded (`FORLICA-017`).
    pub(crate) fn merge_child_events_from(
        &mut self,
        child_addr: Address,
        child_events: Vec<Vec<u8>>,
    ) -> Result<(), String> {
        let mut prepared = Vec::with_capacity(child_events.len());
        let mut add_bytes = 0usize;
        for ev in child_events {
            let stored = if self.root_contract.is_some_and(|root| root != child_addr) {
                wrap_child_event(child_addr, ev)
            } else {
                ev
            };
            add_bytes = add_bytes.saturating_add(stored.len());
            prepared.push(stored);
        }
        if self.events.len().saturating_add(prepared.len()) > 64
            || self.event_bytes.saturating_add(add_bytes) > 4096
        {
            return Err("receipt event limit".to_string());
        }
        self.event_bytes += add_bytes;
        self.events.extend(prepared);
        Ok(())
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
        .map_err(|_| wasmtime::Error::new(HostTrapError::new(HostTrapCode::InvalidWord, "expected a 32-byte slot word")))
}
fn journal<'a>(store: &'a mut Store<'_>) -> wasmtime::Result<&'a mut Journal> {
    store
        .data_mut()
        .get_extension_mut::<Journal>()
        .ok_or_else(|| wasmtime::Error::new(HostTrapError::new(HostTrapCode::HostError, "slot journal unavailable")))
}
fn call<'a>(store: &'a mut Store<'_>) -> wasmtime::Result<&'a mut ContractCallState> {
    store
        .data_mut()
        .get_extension_mut::<ContractCallState>()
        .ok_or_else(|| wasmtime::Error::new(HostTrapError::new(HostTrapCode::HostError, "missing call frame")))
}
fn read_slot_with_prepaid(
    store: &mut Store<'_>,
    key: Word,
    write: bool,
    prepaid_fuel: &mut u64,
) -> wasmtime::Result<(Word, Word)> {
    let contract = call(store)?.overlay.contract();
    let slot_key = (contract, key);
    let cold = !journal(store)?.original.contains_key(&slot_key);
    let read_cost = if cold {
        COLD
    } else if write {
        0
    } else {
        WARM
    };
    let used_prepaid = read_cost.min(*prepaid_fuel);
    *prepaid_fuel -= used_prepaid;
    consume_host_fuel(store, read_cost - used_prepaid)?;
    let overlay = &call(store)?.overlay;
    if write {
        if overlay.is_read_only() {
            return Err(wasmtime::Error::new(HostTrapError::read_only_write()));
        }
        if overlay.check_write_allowed(&key).is_err() {
            return Err(wasmtime::Error::new(HostTrapError::new(
                HostTrapCode::UndeclaredStorageAccess,
                "undeclared storage write outside transaction write_set",
            )));
        }
    }
    let root = journal(store)?.root_contract.unwrap_or(contract);
    let overlay = &call(store)?.overlay;
    if !overlay.access_scope().allows_read(&root, &contract, &key) {
        return Err(wasmtime::Error::new(HostTrapError::new(
            HostTrapCode::UndeclaredStorageAccess,
            "undeclared storage read outside transaction read_set/write_set",
        )));
    }
    let current = match overlay
        .get(&key)
        .map_err(|e| wasmtime::Error::new(StorageIoError(e.to_string())))?
    {
        Some(data) => word(data)?,
        None => ZERO,
    };
    let original = if let Some(&orig) = journal(store)?.original.get(&slot_key) {
        orig
    } else {
        // Initialize EIP-2200 `original` strictly from the pre-transaction committed snapshot
        // (`[VM-C02]`), never from dirty writes in `overlay.get()`.
        let snapshot = call(store)?.overlay.snapshot().clone();
        let snap_val = match snapshot
            .get_storage(&contract, &key)
            .map_err(|e| wasmtime::Error::new(StorageIoError(e.to_string())))?
        {
            Some(data) => word(data)?,
            None => ZERO,
        };
        journal(store)?.original.insert(slot_key, snap_val);
        snap_val
    };
    Ok((original, current))
}

#[allow(dead_code)]
fn read_slot(store: &mut Store<'_>, key: Word, write: bool) -> wasmtime::Result<(Word, Word)> {
    let mut zero = 0;
    read_slot_with_prepaid(store, key, write, &mut zero)
}

fn write_slot_with_prepaid(
    store: &mut Store<'_>,
    key: Word,
    new: Word,
    prepaid_fuel: &mut u64,
) -> wasmtime::Result<()> {
    consume_host_fuel(store, 0)?;
    if call(store)?.overlay.is_read_only() {
        return Err(wasmtime::Error::new(HostTrapError::read_only_write()));
    }
    if store.get_fuel()? <= 2300 {
        return consume_host_fuel(store, 2301);
    }
    let (original, current) = read_slot_with_prepaid(store, key, true, prepaid_fuel)?;
    let (charge, refund) = transition(original, current, new);
    let used_prepaid = charge.min(*prepaid_fuel);
    *prepaid_fuel -= used_prepaid;
    consume_host_fuel(store, charge - used_prepaid)?;
    if new == current {
        return Ok(());
    }
    {
        let st = call(store)?;
        crate::host::enforce_genesis_proxy_slot_guard(
            st,
            &key,
            if new == ZERO { None } else { Some(&new) },
        )?;
    }
    let overlay = &mut call(store)?.overlay;
    if new == original {
        overlay.discard_write(&key)
    } else if new == ZERO {
        overlay.delete(key.to_vec())
    } else {
        overlay.set(key.to_vec(), new.to_vec())
    }
    .map_err(|_| {
        wasmtime::Error::new(HostTrapError::new(
            HostTrapCode::UndeclaredStorageAccess,
            "undeclared storage write outside transaction write_set",
        ))
    })?;
    journal(store)?.credits += refund;
    Ok(())
}

#[allow(dead_code)]
fn write_slot(store: &mut Store<'_>, key: Word, new: Word) -> wasmtime::Result<()> {
    let mut zero = 0;
    write_slot_with_prepaid(store, key, new, &mut zero)
}

fn byte_length(head: Word) -> wasmtime::Result<usize> {
    if head[31] & 1 == 0 && head[31] < 64 {
        let len = (head[31] / 2) as usize;
        if head[len..31].iter().any(|&b| b != 0) {
            return Err(wasmtime::Error::new(HostTrapError::new(
                HostTrapCode::InvalidFip4Header,
                "invalid FIP-4 short bytes non-zero padding",
            )));
        }
        return Ok(len);
    }
    let n = u32::from_be_bytes(head[28..].try_into().unwrap()) >> 1;
    if head[31] & 1 == 1 && head[..28] == [0; 28] && (32..=65535).contains(&n) {
        return Ok(n as usize);
    }
    Err(wasmtime::Error::new(HostTrapError::new(
        HostTrapCode::InvalidFip4Header,
        "invalid FIP-4 bytes header",
    )))
}

fn data_base(store: &mut Store<'_>, key: Word) -> wasmtime::Result<Word> {
    consume_host_fuel(store, 36)?;
    Ok(Keccak256::digest(key).into())
}

fn increment(at: &mut Word) {
    for byte in at.iter_mut().rev() {
        *byte = byte.wrapping_add(1);
        if *byte != 0 {
            break;
        }
    }
}

pub(crate) fn link(linker: &mut Linker<WorkerState>) -> anyhow::Result<()> {
    let mut slots = linker.instance(INTERFACE)?;
    slots.func_wrap(
        "emit-event",
        |mut store, (record,): (Vec<u8>,)| -> wasmtime::Result<()> {
            consume_host_fuel(&mut store, 375 + 8 * record.len() as u64)?;
            let emitter = {
                let c = call(&mut store)?;
                if c.overlay.is_read_only() {
                    return Err(wasmtime::Error::new(HostTrapError::new(
                        HostTrapCode::ReadOnlyWrite,
                        "static-call: emit-event forbidden in read-only context",
                    )));
                }
                c.overlay.contract()
            };
            // `[FORLICA-013]` Reject empty records and any guest payload starting with the
            // reserved child-event envelope prefix `[0x00, 0x00]` so a top-level or malicious
            // contract can NEVER forge a child contract's emitter address!
            if record.is_empty() || record.starts_with(&CHILD_EVENT_MAGIC) {
                return Err(wasmtime::Error::new(HostTrapError::new(
                    HostTrapCode::EventLimit,
                    "invalid event record (empty or reserved [0x00, 0x00] child-event prefix)",
                )));
            }
            let j = journal(&mut store)?;
            let stored = if j.root_contract.is_some_and(|root| root != emitter) {
                wrap_child_event(emitter, record)
            } else {
                record
            };
            if j.events.len() >= 64 || stored.len() > 4096 - j.event_bytes {
                return Err(wasmtime::Error::new(HostTrapError::new(
                    HostTrapCode::EventLimit,
                    "receipt event limit",
                )));
            }
            j.event_bytes += stored.len();
            j.events.push(stored);
            Ok(())
        },
    )?;
    slots.func_wrap(
        "mapping-slot",
        |mut store, (key, parent): (Vec<u8>, Vec<u8>)| -> wasmtime::Result<(Vec<u8>,)> {
            let copy = crate::host::host_copy_fuel(key.len().saturating_add(parent.len()));
            consume_host_fuel(&mut store, 42u64.max(copy))?;
            Ok((mapping_slot(word(key)?, word(parent)?).to_vec(),))
        },
    )?;
    slots.func_wrap(
        "load",
        |mut store, (key,): (Vec<u8>,)| -> wasmtime::Result<(Vec<u8>,)> {
            let mut prepaid = crate::host::host_copy_fuel(key.len());
            consume_host_fuel(&mut store, prepaid)?;
            let (_, current) = read_slot_with_prepaid(&mut store, word(key)?, false, &mut prepaid)?;
            Ok((current.to_vec(),))
        },
    )?;
    slots.func_wrap(
        "store",
        |mut store, (key, value): (Vec<u8>, Vec<u8>)| -> wasmtime::Result<()> {
            let mut prepaid = crate::host::host_copy_fuel(key.len().saturating_add(value.len()));
            consume_host_fuel(&mut store, prepaid)?;
            let key = word(key)?;
            let new = word(value)?;
            write_slot_with_prepaid(&mut store, key, new, &mut prepaid)
        },
    )?;
    slots.func_wrap(
        "tload",
        |mut store, (key,): (Vec<u8>,)| -> wasmtime::Result<(Vec<u8>,)> {
            let copy = crate::host::host_copy_fuel(key.len());
            consume_host_fuel(&mut store, WARM.max(copy))?;
            let key = word(key)?;
            let contract = call(&mut store)?.overlay.contract();
            let val = journal(&mut store)?
                .transient
                .get(&(contract, key))
                .copied()
                .unwrap_or(ZERO);
            Ok((val.to_vec(),))
        },
    )?;
    slots.func_wrap(
        "tstore",
        |mut store, (key, value): (Vec<u8>, Vec<u8>)| -> wasmtime::Result<()> {
            let copy = crate::host::host_copy_fuel(key.len().saturating_add(value.len()));
            consume_host_fuel(&mut store, WARM.max(copy))?;
            let contract = {
                let c = call(&mut store)?;
                if c.overlay.is_read_only() {
                    return Err(wasmtime::Error::new(HostTrapError::read_only_write()));
                }
                c.overlay.contract()
            };
            if store.get_fuel().unwrap_or(0) <= 2300 {
                return consume_host_fuel(&mut store, 2301);
            }
            let key = word(key)?;
            let new = word(value)?;
            let j = journal(&mut store)?;
            if new == ZERO {
                j.transient.remove(&(contract, key));
            } else {
                if !j.transient.contains_key(&(contract, key))
                    && j.transient.len() >= MAX_TRANSIENT_SLOTS
                {
                    return Err(wasmtime::Error::new(HostTrapError::new(
                        HostTrapCode::SizeLimit,
                        "transient storage slot limit exceeded",
                    )));
                }
                j.transient.insert((contract, key), new);
            }
            Ok(())
        },
    )?;
    slots.func_wrap(
        "load-bytes",
        |mut store, (key,): (Vec<u8>,)| -> wasmtime::Result<(Vec<u8>,)> {
            let mut prepaid = crate::host::host_copy_fuel(key.len());
            consume_host_fuel(&mut store, prepaid)?;
            let key = word(key)?;
            let (_, head) = read_slot_with_prepaid(&mut store, key, false, &mut prepaid)?;
            let len = byte_length(head)?;
            if len <= 31 {
                return Ok((head[..len].to_vec(),));
            }
            let mut data = Vec::with_capacity(len);
            let mut at = data_base(&mut store, key)?;
            while data.len() < len {
                let (_, chunk) = read_slot_with_prepaid(&mut store, at, false, &mut prepaid)?;
                data.extend_from_slice(&chunk[..32.min(len - data.len())]);
                increment(&mut at);
            }
            Ok((data,))
        },
    )?;
    slots.func_wrap(
        "store-bytes",
        |mut store, (key, data): (Vec<u8>, Vec<u8>)| -> wasmtime::Result<()> {
            let mut prepaid = crate::host::host_copy_fuel(key.len().saturating_add(data.len()));
            consume_host_fuel(&mut store, prepaid)?;
            let key = word(key)?;
            let n = data.len();
            if n > u16::MAX as usize {
                return Err(wasmtime::Error::new(HostTrapError::new(
                    HostTrapCode::SizeLimit,
                    "FIP-4 bytes too long",
                )));
            }
            // `[LOW-1]` Enforce read-only context and EIP-2200 2,300-gas stipend guard BEFORE
            // charging COLD read gas or touching the head slot.
            if call(&mut store)?.overlay.is_read_only() {
                return Err(wasmtime::Error::new(HostTrapError::read_only_write()));
            }
            // `[FORLICA-017]` Drain remaining fuel identically to `write_slot` instead of leaving
            // `<= 2300` fuel unconsumed on stipend OOF.
            if store.get_fuel().unwrap_or(0) <= 2300 {
                return consume_host_fuel(&mut store, 2301);
            }
            // Pass `write = true` so warming/checking the head slot does not double-charge
            // `WARM` (100 gas) before `write_slot` immediately writes it (`[VM-L01]`).
            let old = byte_length(read_slot_with_prepaid(&mut store, key, true, &mut prepaid)?.1)?;
            let mut head = ZERO;
            if n <= 31 {
                head[..n].copy_from_slice(&data);
                head[31] = (n * 2) as u8;
            } else {
                head[28..].copy_from_slice(&(2 * n as u32 + 1).to_be_bytes());
            }
            write_slot_with_prepaid(&mut store, key, head, &mut prepaid)?;
            // Zero trailing bytes and release every obsolete long-data word.
            if old.max(n) >= 32 {
                let mut at = data_base(&mut store, key)?;
                for i in (0..old.max(n)).step_by(32) {
                    let mut chunk = ZERO;
                    if n >= 32 && i < n {
                        let count = 32.min(n - i);
                        chunk[..count].copy_from_slice(&data[i..i + count]);
                    }
                    write_slot_with_prepaid(&mut store, at, chunk, &mut prepaid)?;
                    increment(&mut at);
                }
            }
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
        // Short FIP-4 bytes header MUST reject non-zero trailing padding bytes (`[VM-L01]`).
        let mut valid_short = ZERO;
        valid_short[0] = 0x41;
        valid_short[31] = 2; // len = 1
        assert_eq!(byte_length(valid_short).unwrap(), 1);
        let mut bad_short = valid_short;
        bad_short[10] = 0x01; // non-zero trailing padding
        assert!(byte_length(bad_short).is_err());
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
