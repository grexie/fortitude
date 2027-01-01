//! FIP-117: Native Consensus Deferred Execution (`v0.8.8`, Protocol V15).
//!
//! Defines reserved consensus execution slots, deterministic `(target_slot, seq)` ordering,
//! `FIP-100` linear fuel-to-FORT escrow accounting, canonical state-root commitment, and
//! snapshot/queue invariant validators.

use crate::trie::SparseMerkleTrie;
use anyhow::{bail, ensure, Result};
use fort_crypto::{sha3_256, Address};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// Typed error returned by `TxOverlay::schedule_deferred`, strictly separating deterministic
/// consensus/policy rejections (guest-visible `Result::Err`) from fatal storage I/O faults
/// (`Grok SOLID-002` -> abort block staging / `StorageIoError`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScheduleDeferredError {
    Policy(String),
    StorageIo(String),
}

impl std::fmt::Display for ScheduleDeferredError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Policy(s) => f.write_str(s),
            Self::StorageIo(s) => write!(f, "storage I/O error: {s}"),
        }
    }
}

impl std::error::Error for ScheduleDeferredError {}

/// Consensus execution slot granularity in milliseconds (1 second per slot).
pub const DEFERRED_SLOT_INTERVAL_MS: u64 = 1_000;
/// Minimum instruction fuel budget per deferred execution entry.
pub const MIN_DEFERRED_GAS_LIMIT: u64 = 50_000;
/// Default instruction fuel budget when omitted or `0` in Forlica `defer(timestamp)`.
pub const DEFAULT_DEFERRED_GAS_LIMIT: u64 = 500_000;
/// Maximum instruction fuel budget per single deferred execution entry.
pub const MAX_DEFERRED_GAS_LIMIT: u64 = 8_000_000;
/// Upfront scheduling fuel overhead deducted immediately from the scheduling frame's gas meter.
pub const DEFERRED_SCHEDULE_OVERHEAD_FUEL: u64 = 25_000;
/// Exact `FIP-100` (`fixed-fort-v1`) linear fee per instruction fuel: `CALL / SIMPLE_CALL_FUEL = 10^6` atomic FORT.
pub const DEFERRED_FEE_PER_FUEL: u128 = 1_000_000;
/// Maximum serialized captured local-variable parameter payload (bytes).
pub const MAX_DEFERRED_PARAMS_BYTES: usize = 4_096;
/// Reserved entry capacity per consensus slot (1s).
pub const MAX_DEFERRED_PER_SLOT: usize = 32;
/// Reserved instruction fuel capacity per consensus slot (1s).
pub const MAX_DEFERRED_GAS_PER_SLOT: u64 = 16_000_000;
/// Bounded batch catch-up entry ceiling per block (2 full slots).
pub const MAX_DEFERRED_PER_BLOCK: usize = 64;
/// Bounded batch catch-up fuel ceiling per block (2 full slots).
pub const MAX_DEFERRED_GAS_PER_BLOCK: u64 = 32_000_000;
/// Maximum future scheduling horizon in slots (~365 days).
pub const MAX_DEFERRED_HORIZON_SLOTS: u64 = 31_536_000;
/// Bounded forward overflow window (slots) when the requested target slot is at capacity (`CONSENSUS-010`).
pub const MAX_DEFERRED_OVERFLOW_SLOTS: u64 = 60;
/// Non-refundable holding-horizon fuel surcharge per hour of future scheduling (`CONSENSUS-010`).
pub const DEFERRED_HORIZON_FUEL_PER_HOUR: u64 = 500;
/// Global queue occupancy percentage above which quadratic congestion surcharges activate (`CONSENSUS-010`).
pub const DEFERRED_OCCUPANCY_CONGESTION_START_PCT: usize = 25;
/// Quadratic occupancy congestion surcharge unit in non-refundable fuel (`CONSENSUS-010`).
pub const DEFERRED_OCCUPANCY_FUEL_QUAD_UNIT: u64 = 1_000;
/// Global anti-state-bloat ceiling on simultaneously pending deferred entries.
pub const MAX_TOTAL_PENDING_DEFERRED: usize = 65_536;
/// Per-contract ceiling on simultaneously pending deferred entries.
pub const MAX_PENDING_DEFERRED_PER_CONTRACT: usize = 256;
/// Maximum nested inline `defer(ts <= block.timestamp)` depth within a single transaction.
pub const MAX_DEFERRED_INLINE_DEPTH: u8 = 4;
/// Fuel cost of `enter-deferred-opcode(op)` prologue check.
pub const FUEL_DEFERRED_ENTER_OPCODE: u64 = 1_000;
/// Fuel cost of `in-deferred-context()` check.
pub const FUEL_DEFERRED_IN_CONTEXT: u64 = 200;
/// Fuel cost of `cancel-deferred(defer-id)` (`timer.cancel()`).
pub const FUEL_DEFERRED_CANCEL: u64 = 5_000;
/// Fuel cost of read-only `is-deferred-pending(defer-id)` (`if (_timer)`).
pub const FUEL_DEFERRED_IS_PENDING: u64 = 1_500;

/// Deterministic non-refundable scheduling surcharge fuel (`CONSENSUS-010`) pricing both
/// holding horizon (`delta_slots = assigned_slot - current_slot`) and global queue occupancy
/// so long-horizon or queue-filling DoS reservations cannot be cheaply refunded.
#[inline]
pub fn deferred_scheduling_surcharge_fuel(delta_slots: u64, total_pending: usize) -> u64 {
    let horizon_hours = delta_slots / 3_600;
    let horizon_fuel = horizon_hours.saturating_mul(DEFERRED_HORIZON_FUEL_PER_HOUR);
    let occ_pct = total_pending
        .saturating_mul(100)
        / MAX_TOTAL_PENDING_DEFERRED.max(1);
    let excess_pct = occ_pct.saturating_sub(DEFERRED_OCCUPANCY_CONGESTION_START_PCT) as u64;
    let occupancy_fuel = excess_pct
        .saturating_mul(excess_pct)
        .saturating_mul(DEFERRED_OCCUPANCY_FUEL_QUAD_UNIT);
    horizon_fuel.saturating_add(occupancy_fuel)
}

/// Converts a requested target timestamp (ms) into its reserved consensus execution slot.
///
/// Uses ceiling division so `target_slot * DEFERRED_SLOT_INTERVAL_MS >= timestamp_ms`, guaranteeing
/// no deferred execution ever fires earlier than its requested timestamp.
#[inline]
pub const fn timestamp_to_target_slot(timestamp_ms: u64) -> u64 {
    timestamp_ms.div_ceil(DEFERRED_SLOT_INTERVAL_MS)
}

/// Converts a block timestamp (ms) into the highest due consensus slot eligible for execution.
#[inline]
pub const fn block_timestamp_to_due_slot(block_timestamp_ms: u64) -> u64 {
    block_timestamp_ms / DEFERRED_SLOT_INTERVAL_MS
}

/// Computes the exact `FIP-100` prepaid atomic FORT amount required for `gas_limit`.
pub fn deferred_prepaid_fort_for_gas(gas_limit: u64) -> Result<u128> {
    u128::from(gas_limit)
        .checked_mul(DEFERRED_FEE_PER_FUEL)
        .ok_or_else(|| anyhow::anyhow!("deferred prepaid_fort overflow"))
}

/// Deterministically derives the unique 32-byte `defer_id` for a scheduled deferred execution.
pub fn derive_defer_id(
    chain_id: u64,
    origin_hash: &[u8; 32],
    effective_contract: &Address,
    seq: u64,
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(18 + 8 + 32 + 32 + 8);
    buf.extend_from_slice(b"fort:fip117:id:v1:");
    buf.extend_from_slice(&chain_id.to_le_bytes());
    buf.extend_from_slice(origin_hash);
    buf.extend_from_slice(effective_contract.as_bytes());
    buf.extend_from_slice(&seq.to_le_bytes());
    sha3_256(&buf)
}

/// Consensus-committed deferred execution entry stored under key `(target_slot, seq)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeferredExecution {
    /// Assigned reserved consensus slot (`timestamp_ms.div_ceil(1_000)`).
    pub target_slot: u64,
    /// Protocol-assigned strictly monotonic sequence number for deterministic ordering within a slot.
    pub seq: u64,
    /// Deterministic unique identifier `SHA3-256("fort:fip117:id:v1:" || chain_id || origin_hash || effective_contract || seq)`.
    #[serde(with = "fort_crypto::hex_serde::bytes32")]
    pub defer_id: [u8; 32],
    /// Original Forlica `defer(timestamp)` value in ms since Unix epoch.
    pub scheduled_timestamp_ms: u64,
    /// Effective contract scope (`this` — proxy address for proxied contracts, never implementation).
    pub effective_contract: Address,
    /// Optional 4-byte compiler-generated guard continuation opcode (evaluated in VM `view` context).
    #[serde(default)]
    pub guard_opcode: Option<u32>,
    /// Mandatory 4-byte compiler-generated body continuation opcode (evaluated in `external` context).
    pub body_opcode: u32,
    /// ABI-serialized local variables captured by value at scheduling time (`<= 4096` bytes).
    #[serde(default, with = "fort_crypto::hex_serde::bytes")]
    pub parameters: Vec<u8>,
    /// Reserved instruction fuel budget covering both guard evaluation and body execution.
    pub gas_limit: u64,
    /// Escrowed atomic FORT (`gas_limit * DEFERRED_FEE_PER_FUEL`) locked in `SupplyStateExt.deferred_escrow_total`.
    pub prepaid_fort: u128,
    /// Block height at which this entry was scheduled.
    pub scheduled_height: u64,
    /// `DEFERRED-001` Option 1 (`v0.9.0`, Protocol V17): `true` iff funded from contract `FIP-115`
    /// custody (nested timer scheduled during Phase 0), `false` for outer wallet/sponsor-funded timers.
    #[serde(default)]
    pub funded_from_custody: bool,
    /// `DEFERRED-001` (`v0.9.0`, Protocol V17): stamped `true` at scheduling time when scheduled
    /// under V17+ so pre-V17 queued entries crossing `H_v17` preserve their `v1` `entry_commitment()`.
    #[serde(default)]
    pub v17_entry: bool,
}

impl DeferredExecution {
    #[inline]
    pub fn key(&self) -> (u64, u64) {
        (self.target_slot, self.seq)
    }

    /// Validates all per-entry structural & economic invariants.
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.body_opcode != 0,
            "FIP-117: deferred body_opcode must be non-zero (never init 0x00000000)"
        );
        ensure!(
            self.guard_opcode != Some(0),
            "FIP-117: deferred guard_opcode must be non-zero when present"
        );
        ensure!(
            self.guard_opcode != Some(self.body_opcode),
            "FIP-117: deferred guard_opcode and body_opcode must be distinct"
        );
        ensure!(
            self.parameters.len() <= MAX_DEFERRED_PARAMS_BYTES,
            "FIP-117: deferred parameters ({}) exceed MAX_DEFERRED_PARAMS_BYTES ({MAX_DEFERRED_PARAMS_BYTES})",
            self.parameters.len()
        );
        ensure!(
            (MIN_DEFERRED_GAS_LIMIT..=MAX_DEFERRED_GAS_LIMIT).contains(&self.gas_limit),
            "FIP-117: deferred gas_limit ({}) outside [{MIN_DEFERRED_GAS_LIMIT}, {MAX_DEFERRED_GAS_LIMIT}]",
            self.gas_limit
        );
        let expected_prepaid = deferred_prepaid_fort_for_gas(self.gas_limit)?;
        ensure!(
            self.prepaid_fort == expected_prepaid,
            "FIP-117: deferred prepaid_fort ({}) != gas_limit * DEFERRED_FEE_PER_FUEL ({expected_prepaid})",
            self.prepaid_fort
        );
        ensure!(
            self.scheduled_timestamp_ms > 0 && self.target_slot > 0,
            "FIP-117: scheduled_timestamp_ms and target_slot must be > 0"
        );
        let base_slot = timestamp_to_target_slot(self.scheduled_timestamp_ms);
        ensure!(
            self.target_slot >= base_slot
                && self.target_slot <= base_slot.saturating_add(MAX_DEFERRED_OVERFLOW_SLOTS),
            "FIP-117: target_slot ({}) outside allowed overflow window [{base_slot}, {}] for scheduled_timestamp_ms ({})",
            self.target_slot,
            base_slot.saturating_add(MAX_DEFERRED_OVERFLOW_SLOTS),
            self.scheduled_timestamp_ms
        );
        ensure!(
            !(!self.v17_entry && self.funded_from_custody),
            "FIP-117: pre-V17 deferred entry (!v17_entry) cannot carry funded_from_custody=true"
        );
        Ok(())
    }

    /// Deterministic SMT leaf value committing all consensus fields of this entry.
    ///
    /// Preserves `b"fort:fip117:entry:v1:"` bit-for-bit for pre-V17 entries (`!self.v17_entry`,
    /// including entries queued before `H_v17` and still pending across upgrade activation) and
    /// uses `b"fort:fip117:entry:v2:"` absorbing `funded_from_custody` for V17+ entries.
    pub fn entry_commitment(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(145 + self.parameters.len());
        if self.v17_entry {
            buf.extend_from_slice(b"fort:fip117:entry:v2:");
        } else {
            buf.extend_from_slice(b"fort:fip117:entry:v1:");
        }
        buf.extend_from_slice(&self.target_slot.to_le_bytes());
        buf.extend_from_slice(&self.seq.to_le_bytes());
        buf.extend_from_slice(&self.defer_id);
        buf.extend_from_slice(&self.scheduled_timestamp_ms.to_le_bytes());
        buf.extend_from_slice(self.effective_contract.as_bytes());
        match self.guard_opcode {
            Some(op) => {
                buf.push(1);
                buf.extend_from_slice(&op.to_be_bytes());
            }
            None => {
                buf.push(0);
                buf.extend_from_slice(&0u32.to_be_bytes());
            }
        }
        buf.extend_from_slice(&self.body_opcode.to_be_bytes());
        buf.extend_from_slice(&(self.parameters.len() as u32).to_le_bytes());
        buf.extend_from_slice(&self.parameters);
        buf.extend_from_slice(&self.gas_limit.to_le_bytes());
        buf.extend_from_slice(&self.prepaid_fort.to_le_bytes());
        buf.extend_from_slice(&self.scheduled_height.to_le_bytes());
        if self.v17_entry {
            buf.push(u8::from(self.funded_from_custody));
        }
        sha3_256(&buf)
    }
}

/// Deterministic 32-byte SMT leaf key for a deferred queue entry `(target_slot, seq)`.
pub fn deferred_leaf_key(target_slot: u64, seq: u64) -> [u8; 32] {
    let mut pre = [0u8; 35];
    pre[..19].copy_from_slice(b"fort:fip117:key:v1:");
    pre[19..27].copy_from_slice(&target_slot.to_be_bytes());
    pre[27..35].copy_from_slice(&seq.to_be_bytes());
    sha3_256(&pre)
}

/// Deterministic event record emitted during a Phase 0 deferred execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeferredEventLog {
    pub contract: Address,
    pub topic: String,
    pub data: Vec<u8>,
}

/// Deterministic Phase 0 execution receipt for a consumed `DeferredExecution` entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeferredExecutionReceipt {
    #[serde(with = "fort_crypto::hex_serde::bytes32")]
    pub defer_id: [u8; 32],
    pub target_slot: u64,
    pub seq: u64,
    pub effective_contract: Address,
    pub guard_executed: bool,
    pub guard_passed: bool,
    pub body_executed: bool,
    pub body_succeeded: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revert_reason: Option<String>,
    pub fuel_consumed: u64,
    pub fee_burned: u128,
    pub unused_credited_custody: u128,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub events: Vec<DeferredEventLog>,
}

/// Computes the canonical `FIP-117` deferred queue commitment in O(1) from `(next_seq, count, trie_root)`.
///
/// Returns `None` iff `next_seq == 0 && count == 0`, ensuring `fold_deferred_into_state_root`
/// is the exact identity function on all historical `V1..=V14` blocks and chains without deferred state.
pub fn compute_deferred_commitment_from_trie(
    next_seq: u64,
    count: usize,
    trie_root: [u8; 32],
) -> Option<[u8; 32]> {
    if next_seq == 0 && count == 0 {
        return None;
    }
    let mut buf = Vec::with_capacity(20 + 8 + 4 + 32);
    buf.extend_from_slice(b"fort:fip117:root:v2:");
    buf.extend_from_slice(&next_seq.to_le_bytes());
    buf.extend_from_slice(&(count as u32).to_le_bytes());
    buf.extend_from_slice(&trie_root);
    Some(sha3_256(&buf))
}

/// Computes the canonical `FIP-117` deferred queue commitment over `(next_seq, entries)` via a
/// deterministic `SparseMerkleTrie` over `(deferred_leaf_key(slot, seq) -> entry_commitment())`.
pub fn compute_deferred_commitment(
    next_seq: u64,
    entries: &BTreeMap<(u64, u64), DeferredExecution>,
) -> Option<[u8; 32]> {
    if next_seq == 0 && entries.is_empty() {
        return None;
    }
    let mut trie = SparseMerkleTrie::default();
    for (&(slot, seq), entry) in entries {
        debug_assert_eq!((slot, seq), entry.key());
        trie.insert_hashed(
            deferred_leaf_key(entry.target_slot, entry.seq),
            entry.entry_commitment(),
        );
    }
    compute_deferred_commitment_from_trie(next_seq, entries.len(), trie.root())
}

/// Folds `deferred_root` into `state_root` when any `FIP-117` deferred queue state exists.
/// Identity function when `None` (preserving all pre-FIP-117 historical state roots bit-for-bit).
pub fn fold_deferred_into_state_root(
    state_root: [u8; 32],
    deferred_root: Option<[u8; 32]>,
) -> [u8; 32] {
    match deferred_root {
        None => state_root,
        Some(dr) => {
            let mut buf = Vec::with_capacity(23 + 64);
            buf.extend_from_slice(b"fort:state:v4:deferred:");
            buf.extend_from_slice(&state_root);
            buf.extend_from_slice(&dr);
            sha3_256(&buf)
        }
    }
}

/// Verifies all global, per-slot, per-contract, uniqueness, and sequence invariants across a
/// snapshot or loaded SQLite deferred queue, returning the exact reconciled `deferred_escrow_total`.
pub fn validate_deferred_snapshot_invariants(
    next_seq: u64,
    entries: &BTreeMap<(u64, u64), DeferredExecution>,
) -> Result<u128> {
    validate_deferred_snapshot_invariants_iter(next_seq, entries.iter().map(|(&k, v)| (k, v)))
}

/// Variant over `Arc<DeferredExecution>` maps used by `MemoryStateInner`.
pub fn validate_deferred_snapshot_invariants_arc(
    next_seq: u64,
    entries: &BTreeMap<(u64, u64), Arc<DeferredExecution>>,
) -> Result<u128> {
    validate_deferred_snapshot_invariants_iter(
        next_seq,
        entries.iter().map(|(&k, v)| (k, v.as_ref())),
    )
}

pub fn validate_deferred_snapshot_invariants_iter<'a>(
    next_seq: u64,
    entries: impl IntoIterator<Item = ((u64, u64), &'a DeferredExecution)>,
) -> Result<u128> {
    let _ = i64::try_from(next_seq)
        .map_err(|_| anyhow::anyhow!("FIP-117: deferred_next_seq ({next_seq}) exceeds i64"))?;
    let entries_vec: Vec<((u64, u64), &'a DeferredExecution)> = entries.into_iter().collect();
    ensure!(
        entries_vec.len() <= MAX_TOTAL_PENDING_DEFERRED,
        "FIP-117: pending deferred count ({}) exceeds MAX_TOTAL_PENDING_DEFERRED ({MAX_TOTAL_PENDING_DEFERRED})",
        entries_vec.len()
    );
    let mut seen_ids: BTreeSet<[u8; 32]> = BTreeSet::new();
    let mut seen_seqs: BTreeSet<u64> = BTreeSet::new();
    let mut slot_counts: BTreeMap<u64, (usize, u64)> = BTreeMap::new();
    let mut contract_counts: BTreeMap<Address, usize> = BTreeMap::new();
    let mut total_escrow: u128 = 0;

    for ((k_slot, k_seq), entry) in entries_vec {
        ensure!(
            k_slot == entry.target_slot && k_seq == entry.seq,
            "FIP-117: deferred map key ({k_slot}, {k_seq}) disagrees with entry ({}, {})",
            entry.target_slot,
            entry.seq
        );
        ensure!(
            entry.seq < next_seq,
            "FIP-117: deferred entry seq {} >= deferred_next_seq {next_seq}",
            entry.seq
        );
        entry.validate()?;
        if !seen_ids.insert(entry.defer_id) {
            bail!(
                "FIP-117: duplicate defer_id 0x{} in deferred queue",
                hex::encode(entry.defer_id)
            );
        }
        if !seen_seqs.insert(entry.seq) {
            bail!("FIP-117: duplicate seq {} in deferred queue", entry.seq);
        }
        let slot_entry = slot_counts.entry(entry.target_slot).or_insert((0, 0));
        slot_entry.0 += 1;
        slot_entry.1 = slot_entry
            .1
            .checked_add(entry.gas_limit)
            .ok_or_else(|| anyhow::anyhow!("FIP-117: slot gas overflow"))?;
        ensure!(
            slot_entry.0 <= MAX_DEFERRED_PER_SLOT,
            "FIP-117: slot {} entry count ({}) exceeds MAX_DEFERRED_PER_SLOT ({MAX_DEFERRED_PER_SLOT})",
            entry.target_slot,
            slot_entry.0
        );
        ensure!(
            slot_entry.1 <= MAX_DEFERRED_GAS_PER_SLOT,
            "FIP-117: slot {} reserved gas ({}) exceeds MAX_DEFERRED_GAS_PER_SLOT ({MAX_DEFERRED_GAS_PER_SLOT})",
            entry.target_slot,
            slot_entry.1
        );
        let c_cnt = contract_counts.entry(entry.effective_contract).or_insert(0);
        *c_cnt += 1;
        ensure!(
            *c_cnt <= MAX_PENDING_DEFERRED_PER_CONTRACT,
            "FIP-117: contract {} pending count ({}) exceeds MAX_PENDING_DEFERRED_PER_CONTRACT ({MAX_PENDING_DEFERRED_PER_CONTRACT})",
            entry.effective_contract,
            *c_cnt
        );
        total_escrow = total_escrow
            .checked_add(entry.prepaid_fort)
            .ok_or_else(|| anyhow::anyhow!("FIP-117: deferred_escrow_total overflow"))?;
    }

    Ok(total_escrow)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slot_rounding_never_fires_early() {
        assert_eq!(timestamp_to_target_slot(0), 0);
        assert_eq!(timestamp_to_target_slot(1), 1);
        assert_eq!(timestamp_to_target_slot(1_000), 1);
        assert_eq!(timestamp_to_target_slot(1_001), 2);
        assert_eq!(block_timestamp_to_due_slot(999), 0);
        assert_eq!(block_timestamp_to_due_slot(1_000), 1);
        assert_eq!(block_timestamp_to_due_slot(1_999), 1);
        assert_eq!(block_timestamp_to_due_slot(2_000), 2);
        // Entry scheduled at 1_001 ms targets slot 2 -> NOT due at 1_999 ms, DUE at 2_000 ms!
        assert!(timestamp_to_target_slot(1_001) > block_timestamp_to_due_slot(1_999));
        assert!(timestamp_to_target_slot(1_001) <= block_timestamp_to_due_slot(2_000));
    }

    #[test]
    fn empty_deferred_folding_is_identity() {
        let base = [0x42u8; 32];
        assert_eq!(compute_deferred_commitment(0, &BTreeMap::new()), None);
        assert_eq!(fold_deferred_into_state_root(base, None), base);
    }

    #[test]
    fn validates_invariants_and_reconciles_escrow() {
        let contract = Address([0x11u8; 32]);
        let id = derive_defer_id(4314, &[0xAAu8; 32], &contract, 0);
        let entry = DeferredExecution {
            target_slot: timestamp_to_target_slot(5_500),
            seq: 0,
            defer_id: id,
            scheduled_timestamp_ms: 5_500,
            effective_contract: contract,
            guard_opcode: Some(0x11223344),
            body_opcode: 0x55667788,
            parameters: vec![1, 2, 3, 4],
            gas_limit: DEFAULT_DEFERRED_GAS_LIMIT,
            prepaid_fort: deferred_prepaid_fort_for_gas(DEFAULT_DEFERRED_GAS_LIMIT).unwrap(),
            scheduled_height: 10,
            funded_from_custody: false,
            v17_entry: false,
        };
        let mut map = BTreeMap::new();
        map.insert(entry.key(), entry.clone());
        let total = validate_deferred_snapshot_invariants(1, &map).unwrap();
        assert_eq!(total, u128::from(DEFAULT_DEFERRED_GAS_LIMIT) * DEFERRED_FEE_PER_FUEL);
        assert!(compute_deferred_commitment(1, &map).is_some());

        // DEFERRED-001: v17_entry=false preserves v1 commitment; v17_entry=true binds funded_from_custody.
        let mut v17_wallet = entry.clone();
        v17_wallet.v17_entry = true;
        let mut v17_custody = v17_wallet.clone();
        v17_custody.funded_from_custody = true;
        assert_ne!(entry.entry_commitment(), v17_wallet.entry_commitment());
        assert_ne!(v17_wallet.entry_commitment(), v17_custody.entry_commitment());
    }

    #[test]
    fn sqlite_deferred_commit_reload_snapshot_and_rollback() {
        use crate::{
            BlockOverlay, MemoryStateProvider, SqliteStateProvider, StateProvider,
            StateWriteBatch, TxOverlay,
        };
        use std::sync::Arc;

        let tmp = std::env::temp_dir().join(format!(
            "fort-state-deferred-{}.sqlite",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let contract = Address([0x33u8; 32]);
        let (roots1, id1) = {
            let db = Arc::new(SqliteStateProvider::open(&tmp).unwrap());
            let mut block = BlockOverlay::new(db.clone());
            let snap = block.snapshot();

            // Schedule + rollback test
            let mut tx = TxOverlay::new(contract, snap.clone())
                .with_deferred_context(4314, [0x99u8; 32], 1);
            let cp = tx.checkpoint();
            let _rolled_back = tx
                .schedule_deferred(5_500, 1_000, Some(0x11111111), 0x22222222, vec![7], 100_000, false)
                .unwrap();
            assert!(tx.touched_deferred_queue());
            tx.rollback(cp);
            assert!(tx.touched_deferred_queue()); // sticky flag stays true across rollback

            // Schedule committed entry
            let id = tx
                .schedule_deferred(5_500, 1_000, Some(0x11111111), 0x22222222, vec![1, 2, 3], 200_000, false)
                .unwrap();
            let commit = tx.into_write_batch_with_custody();
            assert_eq!(commit.scheduled_deferred_count, 1);
            assert_eq!(commit.deferred_wallet_prepaid_fort, 200_000 * DEFERRED_FEE_PER_FUEL);
            block.apply_tx_batch(commit.batch);
            let roots = block.commit().unwrap();
            assert_eq!(db.deferred_next_seq().unwrap(), 1);
            assert_eq!(db.deferred_total_pending().unwrap(), 1);
            assert_eq!(db.deferred_slot_stats(6).unwrap(), (1, 200_000));
            assert_eq!(db.total_deferred_escrow().unwrap(), 200_000 * DEFERRED_FEE_PER_FUEL);
            assert!(db.list_due_deferred(5, 64, 32_000_000).unwrap().is_empty());
            assert_eq!(db.list_due_deferred(6, 64, 32_000_000).unwrap().len(), 1);
            assert_eq!(db.get_deferred_by_id(&id).unwrap().unwrap().defer_id, id);
            (roots, id)
        };

        // Reopen from disk -> exact bit-for-bit roots, queue, and escrow!
        let db2 = SqliteStateProvider::open(&tmp).unwrap();
        assert_eq!(db2.state_roots().unwrap(), roots1);
        assert_eq!(db2.deferred_next_seq().unwrap(), 1);
        assert_eq!(db2.total_deferred_escrow().unwrap(), 200_000 * DEFERRED_FEE_PER_FUEL);
        assert_eq!(db2.get_deferred_by_id(&id1).unwrap().unwrap().parameters, vec![1, 2, 3]);

        // Snapshot export & import into fresh MemoryStateProvider preserves exact manifest & roots!
        let (snap_full, snap_roots) = db2.export_snapshot_with_roots().unwrap();
        let manifest = snap_full.compute_manifest_hash(&snap_roots);
        let mem = MemoryStateProvider::new();
        let imported_roots = mem
            .import_snapshot_verified(snap_full, snap_roots, Some(manifest))
            .unwrap();
        assert_eq!(imported_roots, roots1);
        assert_eq!(mem.deferred_next_seq().unwrap(), 1);
        assert_eq!(mem.total_deferred_escrow().unwrap(), 200_000 * DEFERRED_FEE_PER_FUEL);

        // Consume entry in next batch -> escrow drops back to 0 while next_seq stays 1!
        let mut consume = StateWriteBatch::default();
        consume.deferred_updates.insert((6, 0), None);
        mem.commit_batch(consume).unwrap();
        assert_eq!(mem.deferred_total_pending().unwrap(), 0);
        assert_eq!(mem.deferred_next_seq().unwrap(), 1);
        assert_eq!(mem.total_deferred_escrow().unwrap(), 0);

        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn fip117_state_pass1_audit_regressions() {
        use crate::snapshot_stream::{decode_base_shell_chunk, encode_base_shell_chunk};
        use crate::{
            BlockOverlay, ChainedStateOverlay, MemoryStateProvider, SnapshotChunkKind,
            SqliteStateProvider, StateProvider, StateWriteBatch, SupplyStateExt, TxOverlay,
        };
        use std::sync::Arc;

        let tmp_dir = std::env::temp_dir().join(format!(
            "fort-state-fip117-aud-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let db_path = tmp_dir.join("src.sqlite");
        let dst_path = tmp_dir.join("dst.sqlite");
        let bad_dst_path = tmp_dir.join("bad_dst.sqlite");

        let contract = Address([0x77; 32]);
        let db = Arc::new(SqliteStateProvider::open(&db_path).unwrap());

        // 1. [MEDIUM-01] Atomic TxOverlay::schedule_deferred leaves zero partial mutations on Policy error.
        {
            let mut blk = BlockOverlay::new(db.clone());
            let mut tx = TxOverlay::new(contract, blk.snapshot())
                .with_deferred_context(4314, [0x11; 32], 1);
            for i in 0..MAX_DEFERRED_PER_SLOT {
                tx.schedule_deferred(
                    10_000,
                    1_000,
                    None,
                    0xAABBCC00 + i as u32,
                    vec![i as u8; 8],
                    100_000,
                    false,
                )
                .unwrap();
            }
            let err = tx
                .schedule_deferred(10_000, 1_000, None, 0xDEAD, vec![1], 100_000, false)
                .unwrap_err();
            assert!(matches!(err, ScheduleDeferredError::Policy(_)));
            let commit = tx.into_write_batch_with_custody();
            assert_eq!(commit.scheduled_deferred_count, MAX_DEFERRED_PER_SLOT);
            assert_eq!(commit.batch.deferred_updates.len(), MAX_DEFERRED_PER_SLOT);
            blk.apply_tx_batch(commit.batch);
            blk.commit().unwrap();
            assert_eq!(db.deferred_next_seq().unwrap(), MAX_DEFERRED_PER_SLOT as u64);
        }

        // 2. [HIGH-03] commit_supply_ext reconciles deferred_escrow_total against live queue.
        let expected_escrow = (MAX_DEFERRED_PER_SLOT as u128) * 100_000 * DEFERRED_FEE_PER_FUEL;
        db.commit_supply_ext(SupplyStateExt::default()).unwrap();
        assert_eq!(db.total_deferred_escrow().unwrap(), expected_escrow);
        assert_eq!(db.get_supply_ext().unwrap().deferred_escrow_total, expected_escrow);

        // 3. [CRITICAL-01] ChainedStateOverlay reconciles escrow drain-to-zero even when ancestor batch has `supply_ext: None`!
        let mut drain_batch = StateWriteBatch::default();
        for seq in 0..MAX_DEFERRED_PER_SLOT as u64 {
            drain_batch.deferred_updates.insert((10, seq), None);
        }
        drain_batch.supply_ext = None;
        let drain_roots = db.preview_batch_roots(&drain_batch).unwrap();
        let chained = ChainedStateOverlay::new(db.clone(), vec![(Arc::new(drain_batch), drain_roots)])
            .unwrap();
        assert_eq!(chained.deferred_total_pending().unwrap(), 0);
        assert_eq!(chained.total_deferred_escrow().unwrap(), 0);
        assert_eq!(chained.get_supply_ext().unwrap().deferred_escrow_total, 0);

        // 4. [HIGH-01] FORTSS02 streaming snapshot moves deferred entries out of BaseShell into compact chunks!
        //    Add 2 entries with max 4096-byte parameters first.
        {
            let mut blk = BlockOverlay::new(db.clone());
            let mut tx = TxOverlay::new(contract, blk.snapshot())
                .with_deferred_context(4314, [0x22; 32], 2);
            for k in 0..2u8 {
                tx.schedule_deferred(
                    20_000,
                    1_000,
                    Some(0x11110000 + k as u32),
                    0x22220000 + k as u32,
                    vec![0xA5 ^ k; MAX_DEFERRED_PARAMS_BYTES],
                    200_000,
                    false,
                )
                .unwrap();
            }
            blk.apply_tx_batch(tx.into_write_batch_with_custody().batch);
            blk.commit().unwrap();
        }
        let src_roots = db.state_roots().unwrap();
        let mut chunk_payloads: Vec<Vec<u8>> = Vec::new();
        let stream_manifest = db
            .export_snapshot_streaming(4314, 128, 128, |_desc, bytes| {
                chunk_payloads.push(bytes);
                Ok(())
            })
            .unwrap();
        assert!(
            stream_manifest
                .chunks
                .iter()
                .any(|c| matches!(c.kind, SnapshotChunkKind::DeferredExecutions { .. })),
            "FORTSS02 stream must emit DeferredExecutions chunks"
        );
        // Verify BaseShell has empty `deferred_executions`!
        let mut shell = decode_base_shell_chunk(&chunk_payloads[0]).unwrap();
        assert!(
            shell.deferred_executions.is_empty(),
            "FORTSS02 BaseShell must NOT inline deferred_executions"
        );
        let dst_db = SqliteStateProvider::open(&dst_path).unwrap();
        let imported_roots = dst_db
            .import_snapshot_streaming_verified(&stream_manifest, |idx, _desc| {
                Ok(chunk_payloads[idx].clone())
            })
            .unwrap();
        assert_eq!(imported_roots, src_roots);
        assert_eq!(
            dst_db.deferred_total_pending().unwrap(),
            MAX_DEFERRED_PER_SLOT + 2
        );
        assert_eq!(
            dst_db.total_deferred_escrow().unwrap(),
            db.total_deferred_escrow().unwrap()
        );

        // Tampered BaseShell inlining a deferred entry MUST be rejected by BOTH encoder AND streaming importer!
        let some_entry = db.list_pending_deferred(None, 1).unwrap().pop().unwrap();
        shell.deferred_executions.push(some_entry.clone());
        assert!(
            encode_base_shell_chunk(&shell).is_err(),
            "encoder must reject BaseShell with inlined deferred_executions"
        );
        let mut bad_shell_bytes = Vec::new();
        bad_shell_bytes.extend_from_slice(crate::snapshot_stream::FORTSS02_STREAM_MAGIC);
        bad_shell_bytes.push(0u8); // CHUNK_TAG_BASE_SHELL
        bad_shell_bytes.extend_from_slice(&serde_json::to_vec(&shell).unwrap());
        let mut tampered_manifest = stream_manifest.clone();
        tampered_manifest.chunks[0].byte_len = bad_shell_bytes.len() as u64;
        tampered_manifest.chunks[0].sha3_256 = fort_crypto::sha3_256(&bad_shell_bytes);
        let mut tampered_payloads = chunk_payloads.clone();
        tampered_payloads[0] = bad_shell_bytes;
        let bad_dst_db = SqliteStateProvider::open(&bad_dst_path).unwrap();
        assert!(
            bad_dst_db
                .import_snapshot_streaming_verified(&tampered_manifest, |idx, _desc| {
                    Ok(tampered_payloads[idx].clone())
                })
                .is_err(),
            "streaming importer must reject BaseShell with inlined deferred_executions"
        );

        // 5. [HIGH-04] Commit-time invariant rejection: overwrite existing key, duplicate defer_id, duplicate seq.
        let mem = MemoryStateProvider::new();
        let mut b1 = StateWriteBatch::default();
        b1.deferred_updates.insert(some_entry.key(), Some(some_entry.clone()));
        mem.commit_batch(b1).unwrap();
        // Overwriting an existing key MUST fail!
        let mut dup_key = StateWriteBatch::default();
        dup_key.deferred_updates.insert(some_entry.key(), Some(some_entry.clone()));
        assert!(mem.commit_batch(dup_key).is_err());
        // Duplicate defer_id under a different key MUST fail!
        let mut dup_id = StateWriteBatch::default();
        let mut e_dup_id = some_entry.clone();
        e_dup_id.seq += 100;
        dup_id.deferred_updates.insert(e_dup_id.key(), Some(e_dup_id));
        assert!(mem.commit_batch(dup_id).is_err());
        // Duplicate seq under a different slot MUST fail!
        let mut dup_seq = StateWriteBatch::default();
        let mut e_dup_seq = some_entry.clone();
        e_dup_seq.target_slot += 1;
        e_dup_seq.scheduled_timestamp_ms += 1_000;
        e_dup_seq.defer_id = derive_defer_id(4314, &[0xEE; 32], &contract, 999);
        dup_seq.deferred_updates.insert(e_dup_seq.key(), Some(e_dup_seq));
        assert!(mem.commit_batch(dup_seq).is_err());

        // 6. [MEDIUM-02] Snapshot import with mismatched `deferred_escrow_total == 0` AND `[C-M6]` no-manifest guard!
        let (mut bad_snap, bad_roots) = db.export_snapshot_with_roots().unwrap();
        assert!(
            MemoryStateProvider::new()
                .import_snapshot_verified(bad_snap.clone(), bad_roots, None)
                .is_err(),
            "[C-M6] must reject non-empty deferred_executions without manifest hash"
        );
        bad_snap.supply_ext.deferred_escrow_total = 0;
        let bad_manifest = bad_snap.compute_manifest_hash(&bad_roots);
        assert!(
            MemoryStateProvider::new()
                .import_snapshot_verified(bad_snap, bad_roots, Some(bad_manifest))
                .is_err(),
            "import_snapshot_verified must unconditionally reject supply_ext.deferred_escrow_total == 0 mismatch"
        );

        // 7. [LOW-01] Corrupt SQLite `deferred_meta` missing `next_seq` while queue is non-empty MUST fail closed!
        drop(db);
        {
            let conn = rusqlite::Connection::open(&db_path).unwrap();
            conn.execute("DELETE FROM deferred_meta", []).unwrap();
        }
        assert!(
            SqliteStateProvider::open(&db_path).is_err(),
            "SqliteStateProvider::open must fail closed when deferred_meta next_seq is missing on non-empty queue"
        );

        // 8. [Pass 2 NEW-01 & NEW-02] MemoryStateProvider::commit_batch is 100% atomic on FIP-117 error
        //    and rejects out-of-i64 next_seq & deletion keys!
        let roots_before = mem.state_roots().unwrap();
        let escrow_before = mem.total_deferred_escrow().unwrap();
        let mut poison_batch = StateWriteBatch::default();
        poison_batch.accounts.insert(
            Address([0x99; 32]),
            crate::Account {
                nonce: 42,
                balance: 999,
                code_hash: None,
                storage_root: [0; 32],
            },
        );
        // Delete existing live entry AND insert two conflicting entries sharing the same defer_id!
        poison_batch.deferred_updates.insert(some_entry.key(), None);
        let mut e_a = some_entry.clone();
        e_a.seq = 1000;
        e_a.defer_id = [0xDE; 32];
        let mut e_b = some_entry.clone();
        e_b.seq = 1001;
        e_b.defer_id = [0xDE; 32]; // duplicate defer_id!
        poison_batch.deferred_updates.insert(e_a.key(), Some(e_a));
        poison_batch.deferred_updates.insert(e_b.key(), Some(e_b));
        assert!(
            mem.commit_batch(poison_batch).is_err(),
            "[Pass 2 NEW-01] duplicate defer_id batch must fail"
        );
        assert_eq!(
            mem.state_roots().unwrap(),
            roots_before,
            "[Pass 2 NEW-01] failed commit_batch must leave state_roots untouched"
        );
        assert_eq!(
            mem.total_deferred_escrow().unwrap(),
            escrow_before,
            "[Pass 2 NEW-01] failed commit_batch must leave deferred escrow untouched"
        );
        assert!(
            mem.get_account(&Address([0x99; 32])).unwrap().is_none(),
            "[Pass 2 NEW-01] failed commit_batch must NOT partially mutate accounts"
        );
        assert!(
            mem.get_deferred_entry(&some_entry.key()).unwrap().is_some(),
            "[Pass 2 NEW-01] failed commit_batch must NOT partially delete existing deferred entries"
        );

        // [Pass 2 NEW-02] i64 bounds on snapshot next_seq and None-deletion keys
        assert!(
            validate_deferred_snapshot_invariants((i64::MAX as u64) + 1, &BTreeMap::new()).is_err(),
            "[Pass 2 NEW-02] next_seq > i64::MAX must be rejected"
        );
        let mut bad_del = StateWriteBatch::default();
        bad_del
            .deferred_updates
            .insert(((i64::MAX as u64) + 1, 0), None);
        assert!(
            mem.commit_batch(bad_del).is_err(),
            "[Pass 2 NEW-02] deletion key with slot > i64::MAX must be rejected"
        );

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
