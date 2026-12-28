use crate::custody::{
    compute_custody_commitment, compute_custody_notes_commitment, fold_custody_into_state_root,
    fold_custody_notes_into_state_root, validate_custody_notes_snapshot_invariants,
    validate_custody_snapshot_invariants, ContractCustodyState, CustodyNoteRecord, ReservedBucket,
};
use crate::trie::{
    compute_unified_state_root, smt_key_hash, smt_value_hash, Account, NoteCommitmentTree,
    ShieldedNoteRecord, SmtPageLoader, SparseMerkleTrie, NOTE_TREE_DEPTH,
};
use anyhow::{bail, ensure, Context, Result};
use fort_crypto::{sha3_256, Address, EncryptedNote, NoteMerklePath};
use rayon::prelude::*;
use rusqlite::{params, types::Value as SqlValue, Connection, OpenFlags, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex, RwLock};

/// Rolling retention window for historical `note_root` anchors (`[L-03]` bounded state memory).
pub const MAX_RETAINED_NOTE_ROOTS: usize = 1024;
/// Default depth-20 shielded note-tree leaf capacity before deterministic automatic epoch rollover (`[A07]`).
pub const DEFAULT_NOTE_TREE_EPOCH_CAPACITY: u64 = 1u64 << 20;
/// Maximum finality certificates kept in hot RAM cache (SQLite retains full unbounded history `[A02]`, `[A07]`).
const MAX_RAM_FINALITY_CERTS: usize = 256;
/// Safe upper bound on SQLite query `LIMIT` clauses so `limit as i64` never wraps negative (`[VM-M01]`).
const MAX_QUERY_LIMIT: usize = 100_000;
/// Binary storage header for compact `postcard`-encoded shielded notes (`FORTNT01`, backward-compatible with legacy JSON `TEXT`).
const NOTE_STORAGE_BIN_MAGIC: &[u8; 8] = b"FORTNT01";

fn encode_encrypted_note_storage(enc: &EncryptedNote) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(NOTE_STORAGE_BIN_MAGIC.len() + enc.kem_ciphertext.len() + enc.ciphertext.len() + 64);
    out.extend_from_slice(NOTE_STORAGE_BIN_MAGIC);
    let bin = postcard::to_allocvec(enc)?;
    out.extend_from_slice(&bin);
    Ok(out)
}

fn decode_encrypted_note_sql_value(val: SqlValue) -> Result<EncryptedNote> {
    match val {
        SqlValue::Blob(bytes) if bytes.starts_with(NOTE_STORAGE_BIN_MAGIC) => {
            postcard::from_bytes(&bytes[NOTE_STORAGE_BIN_MAGIC.len()..])
                .map_err(|e| anyhow::anyhow!("corrupt FORTNT01 encrypted note in SQLite: {e}"))
        }
        SqlValue::Text(s) => Ok(serde_json::from_str(&s)?),
        _ => bail!("corrupt encrypted_note column type in SQLite"),
    }
}

/// Cached post-validation state transition attached to a `StateWriteBatch` during
/// `preview_batch_roots_staged`, keyed cryptographically by base roots so `commit_batch` reuses
/// the already-validated `nullifier_trie` and `note_root` in O(1) without redundant hashing.
#[derive(Debug, Clone)]
pub struct PrecomputedStateTransition {
    pub base_nullifier_root: [u8; 32],
    pub nullifiers_len: usize,
    pub updated_nullifier_trie: SparseMerkleTrie,
    pub base_note_root: [u8; 32],
    pub base_note_len: usize,
    pub new_notes_len: usize,
    pub updated_note_root: [u8; 32],
}

/// Calibrated deterministic fuel costs for `solid:chain-state` KV operations.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateFuelSchedule {
    pub read_base: u64,
    pub read_per_byte: u64,
    pub write_base: u64,
    pub write_per_byte: u64,
    pub delete_base: u64,
    pub emit_note_cost: u64,
}

impl Default for StateFuelSchedule {
    fn default() -> Self {
        Self {
            read_base: 200,
            read_per_byte: 2,
            write_base: 800,
            write_per_byte: 10,
            delete_base: 300,
            emit_note_cost: 40_000,
        }
    }
}

impl StateFuelSchedule {
    pub fn read_cost(&self, key_len: usize, val_len: usize) -> u64 {
        self.read_base
            .saturating_add((key_len as u64 + val_len as u64).saturating_mul(self.read_per_byte))
    }

    pub fn write_cost(&self, key_len: usize, val_len: usize) -> u64 {
        self.write_base
            .saturating_add((key_len as u64 + val_len as u64).saturating_mul(self.write_per_byte))
    }
}

/// Complete committed snapshot of state roots returned after committing a block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct StateRoots {
    #[serde(with = "fort_crypto::hex_serde::bytes32")]
    pub state_root: [u8; 32],
    #[serde(with = "fort_crypto::hex_serde::bytes32")]
    pub accounts_root: [u8; 32],
    #[serde(with = "fort_crypto::hex_serde::bytes32")]
    pub note_root: [u8; 32],
    #[serde(with = "fort_crypto::hex_serde::bytes32")]
    pub nullifier_root: [u8; 32],
}

/// Durable chain-head, fee-market, protocol-activation, and finality metadata committed atomically
/// with every block and verified inside every snapshot manifest (`[P0-03]`, `[P0-04]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainMeta {
    pub height: u64,
    #[serde(with = "fort_crypto::hex_serde::bytes32")]
    pub last_block_hash: [u8; 32],
    pub last_timestamp_ms: Option<u64>,
    pub active_protocol_version: u32,
    pub min_base_fee: u128,
    pub hotspot_base_fees: BTreeMap<Address, u128>,
    pub activated_upgrades: BTreeMap<u32, u64>,
    pub finalized_height: u64,
    #[serde(with = "fort_crypto::hex_serde::bytes32")]
    pub finalized_block_hash: [u8; 32],
    /// Serialized `SignedReadinessVote` JSON strings persisted durably across restarts (`[P1-10]`).
    #[serde(default)]
    pub pending_upgrade_votes_json: Vec<String>,
    /// Local history backfill cursor (`[P1-06]`, `[P1-13]`): `0` or `1` means blocks `1..=height`
    /// are locally verified & present; `k > 1` means blocks `k..=height` are verified while
    /// `1..k` are still being backfilled in reverse from peers/archive.
    #[serde(default)]
    pub history_synced_floor: u64,
    /// Local durable anti-equivocation map (`height -> block_hash`) recording checkpoints already
    /// signed by this validator so it refuses to double-sign conflicting histories (`[P0-02]`).
    #[serde(default)]
    pub signed_checkpoint_hashes: BTreeMap<u64, [u8; 32]>,
    /// Current shielded note-tree epoch (`0` initially, incremented on depth-20 capacity rollover `[A07]`).
    #[serde(default)]
    pub note_tree_epoch: u64,
    /// Permanently retained finalized `note_root` anchors from filled prior note-tree epochs (`[A07]`),
    /// ensuring notes created in earlier epochs remain spendable after rollover.
    #[serde(default, with = "fort_crypto::hex_serde::vec_bytes32")]
    pub retained_epoch_note_roots: Vec<[u8; 32]>,
    /// Local-only durable historical certificate sync watermark (highest verified contiguous sweep height).
    /// Intentionally excluded from `ChainMeta::commitment()` so cross-validator `manifest_hash` is unchanged (`[A07]`).
    #[serde(default)]
    pub cert_sync_cursor: u64,
    /// Local-only per-peer durable certificate sync cursors keyed by normalized peer base URL (`[A07]`).
    /// Intentionally excluded from `ChainMeta::commitment()`.
    #[serde(default)]
    pub cert_sync_peer_cursors: BTreeMap<String, u64>,
    /// Local-only per-peer rotating reconciliation cursors keyed by normalized peer base URL (`[A07]`).
    /// Intentionally excluded from `ChainMeta::commitment()` so archives of any size are periodically rechecked.
    #[serde(default)]
    pub cert_reconcile_peer_cursors: BTreeMap<String, u64>,
    /// Deterministically excluded equivocating validators (`v0.6.0` BFT / `FIP-111`).
    /// Committed in `ChainMeta::commitment()` ONLY when non-empty so V1–V9 manifests remain identical.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub excluded_validators: Vec<Address>,
    /// Local-only durable `QuorumCertificate::statement_hash()` of the most recently committed V10+ BFT
    /// block (`[A-H05]`). Intentionally excluded from `ChainMeta::commitment()` (just like
    /// `finalized_height` / `finalized_block_hash`) so `manifest_hash` has zero circularity while
    /// zero-retention (`max_retained_blocks == 0`) nodes recover `parent_qc_hash` across restarts.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "fort_crypto::hex_serde::opt_bytes32")]
    pub last_bft_qc_statement_hash: Option<[u8; 32]>,
    /// Persisted `FIP-104` aggregate supply state (`v0.7.0`, Protocol V11+).
    /// Committed in `ChainMeta::commitment()` ONLY when `Some(...)` so V1–V10 manifests stay identical.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supply_snapshot: Option<SupplyState>,
}

/// Persisted canonical `FIP-104` aggregate supply counters committed in `BlockHeader.supply_root` (V11+).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupplyState {
    pub genesis_initial_minted: u128,
    pub validator_rewards_emitted: u128,
    pub validator_pending_liabilities: u128,
    pub ecosystem_grants_emitted: u128,
    pub community_adoption_emitted: u128,
    pub grexie_treasury_emitted: u128,
    pub security_research_emitted: u128,
    #[serde(default)]
    pub sponsored_transactions_emitted: u128,
    pub total_base_fee_burned: u128,
    #[serde(default)]
    pub total_contract_burned: u128,
    #[serde(default)]
    pub total_contract_custody: u128,
    pub total_priority_tips_paid: u128,
    pub legacy_v5_frozen_public_tips: u128,
    pub total_emitted: u128,
    pub issued_net_of_burns: u128,
}

impl SupplyState {
    /// Canonical `FIP-104` `supply_root`:
    /// - Preserves `fort:supply:v1:` bit-for-bit whenever `sponsored_transactions_emitted == 0`
    ///   (existing Chain `4314` V11–V14 block replay compatibility).
    /// - Uses `fort:supply:v2:` over all 15 `u128` fields once `sponsored_transactions_emitted > 0`.
    pub fn supply_root(&self) -> [u8; 32] {
        if self.sponsored_transactions_emitted > 0 {
            return self.supply_root_v2();
        }
        let mut buf = Vec::with_capacity(15 + 14 * 16);
        buf.extend_from_slice(b"fort:supply:v1:");
        for v in [
            self.genesis_initial_minted,
            self.validator_rewards_emitted,
            self.validator_pending_liabilities,
            self.ecosystem_grants_emitted,
            self.community_adoption_emitted,
            self.grexie_treasury_emitted,
            self.security_research_emitted,
            self.total_base_fee_burned,
            self.total_contract_burned,
            self.total_contract_custody,
            self.total_priority_tips_paid,
            self.legacy_v5_frozen_public_tips,
            self.total_emitted,
            self.issued_net_of_burns,
        ] {
            buf.extend_from_slice(&v.to_le_bytes());
        }
        sha3_256(&buf)
    }

    /// Explicit `FIP-104` v2 `supply_root = SHA3-256("fort:supply:v2:" || canonical_le_encode_15)`.
    pub fn supply_root_v2(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(15 + 15 * 16);
        buf.extend_from_slice(b"fort:supply:v2:");
        for v in [
            self.genesis_initial_minted,
            self.validator_rewards_emitted,
            self.validator_pending_liabilities,
            self.ecosystem_grants_emitted,
            self.community_adoption_emitted,
            self.grexie_treasury_emitted,
            self.security_research_emitted,
            self.sponsored_transactions_emitted,
            self.total_base_fee_burned,
            self.total_contract_burned,
            self.total_contract_custody,
            self.total_priority_tips_paid,
            self.legacy_v5_frozen_public_tips,
            self.total_emitted,
            self.issued_net_of_burns,
        ] {
            buf.extend_from_slice(&v.to_le_bytes());
        }
        sha3_256(&buf)
    }
}

/// Durable BFT validator lock state persisted & fsynced before transmitting consensus votes (`v0.6.0`, `FIP-109`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BftLockState {
    pub height: u64,
    pub highest_round: u32,
    pub locked_round: Option<u32>,
    pub locked_block_hash: Option<[u8; 32]>,
    pub valid_round: Option<u32>,
    pub valid_block_hash: Option<[u8; 32]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub high_qc_json: Option<String>,
    /// Serialized candidate `Block` matching `valid_block_hash` / `locked_block_hash` so a validator
    /// can re-propose or finalize its locked value cleanly after a crash/restart (`[A-C07]`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locked_block_json: Option<String>,
    /// Serialized latest `TimeoutCertificate` for `height` so view-change recovery survives restart (`[A-H02]`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_tc_json: Option<String>,
}

/// Validates monotonic BFT lock-state transitions at the storage layer (`[A-C02]`).
fn validate_bft_lock_transition(prev: Option<&BftLockState>, next: &BftLockState) -> Result<()> {
    let Some(p) = prev else {
        return Ok(());
    };
    if next.height < p.height {
        bail!(
            "bft lock monotonicity guard: cannot regress height from {} to {}",
            p.height,
            next.height
        );
    }
    if next.height == p.height {
        if next.highest_round < p.highest_round {
            bail!(
                "bft lock monotonicity guard: cannot regress highest_round at height {} from {} to {}",
                next.height,
                p.highest_round,
                next.highest_round
            );
        }
        if let Some(prev_lr) = p.locked_round {
            match next.locked_round {
                None => bail!(
                    "bft lock monotonicity guard: cannot clear locked_round={} at height {}",
                    prev_lr,
                    next.height
                ),
                Some(next_lr) if next_lr < prev_lr => bail!(
                    "bft lock monotonicity guard: cannot regress locked_round at height {} from {} to {}",
                    next.height,
                    prev_lr,
                    next_lr
                ),
                Some(next_lr) if next_lr == prev_lr && next.locked_block_hash != p.locked_block_hash => {
                    bail!(
                        "bft lock monotonicity guard: conflicting locked_block_hash at height {} locked_round {}",
                        next.height,
                        next_lr
                    );
                }
                _ => {}
            }
        }
        if let Some(prev_vr) = p.valid_round {
            match next.valid_round {
                None => bail!(
                    "bft lock monotonicity guard: cannot clear valid_round={} at height {}",
                    prev_vr,
                    next.height
                ),
                Some(next_vr) if next_vr < prev_vr => bail!(
                    "bft lock monotonicity guard: cannot regress valid_round at height {} from {} to {}",
                    next.height,
                    prev_vr,
                    next_vr
                ),
                Some(next_vr) if next_vr == prev_vr && next.valid_block_hash != p.valid_block_hash => {
                    bail!(
                        "bft lock monotonicity guard: conflicting valid_block_hash at height {} valid_round {}",
                        next.height,
                        next_vr
                    );
                }
                _ => {}
            }
        }
    }
    Ok(())
}

/// Progress ordering key for reconciling WAL vs SQLite `BftLockState` on startup (`[A-C03]`).
/// Compares `Option<u32>` directly so `Some(0) > None` and round-0 locks are never silently dropped!
fn bft_lock_progress_key(l: &BftLockState) -> (u64, u32, Option<u32>, Option<u32>, bool, bool, bool) {
    (
        l.height,
        l.highest_round,
        l.locked_round,
        l.valid_round,
        l.high_qc_json.is_some(),
        l.locked_block_json.is_some(),
        l.last_tc_json.is_some(),
    )
}

/// Archived historical shielded note-tree epoch carried in portable snapshots (`v0.6.0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchivedEpochSnapshot {
    pub epoch: u64,
    pub root: [u8; 32],
    pub notes: Vec<ShieldedNoteRecord>,
}

impl Default for ChainMeta {
    fn default() -> Self {
        Self {
            height: 0,
            last_block_hash: [0u8; 32],
            last_timestamp_ms: None,
            active_protocol_version: 1,
            min_base_fee: 10,
            hotspot_base_fees: BTreeMap::new(),
            activated_upgrades: BTreeMap::new(),
            finalized_height: 0,
            finalized_block_hash: [0u8; 32],
            pending_upgrade_votes_json: Vec::new(),
            history_synced_floor: 0,
            signed_checkpoint_hashes: BTreeMap::new(),
            note_tree_epoch: 0,
            retained_epoch_note_roots: Vec::new(),
            cert_sync_cursor: 0,
            cert_sync_peer_cursors: BTreeMap::new(),
            cert_reconcile_peer_cursors: BTreeMap::new(),
            excluded_validators: Vec::new(),
            last_bft_qc_statement_hash: None,
            supply_snapshot: None,
        }
    }
}

impl ChainMeta {
    /// Canonical binary SHA3-256 commitment over all execution-affecting metadata (`[P0-03]`).
    pub fn commitment(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(256 + self.hotspot_base_fees.len() * 48);
        buf.extend_from_slice(b"fort:meta:v2:");
        buf.extend_from_slice(&self.height.to_le_bytes());
        buf.extend_from_slice(&self.last_block_hash);
        match self.last_timestamp_ms {
            Some(ts) => {
                buf.push(1);
                buf.extend_from_slice(&ts.to_le_bytes());
            }
            None => buf.push(0),
        }
        buf.extend_from_slice(&self.active_protocol_version.to_le_bytes());
        buf.extend_from_slice(&self.min_base_fee.to_le_bytes());
        buf.extend_from_slice(&(self.hotspot_base_fees.len() as u32).to_le_bytes());
        for (addr, fee) in &self.hotspot_base_fees {
            buf.extend_from_slice(addr.as_bytes());
            buf.extend_from_slice(&fee.to_le_bytes());
        }
        buf.extend_from_slice(&(self.activated_upgrades.len() as u32).to_le_bytes());
        for (ver, h) in &self.activated_upgrades {
            buf.extend_from_slice(&ver.to_le_bytes());
            buf.extend_from_slice(&h.to_le_bytes());
        }
        // Note: `finalized_height` / `finalized_block_hash` are local finality watermarks and
        // intentionally excluded from the cross-validator deterministic state manifest commitment!
        // Bind versioned note-tree rollover state only once rollover has occurred so Chain 4080
        // epoch-0 manifest hashes remain bit-for-bit identical (`[A07]`).
        if self.note_tree_epoch > 0 || !self.retained_epoch_note_roots.is_empty() {
            buf.extend_from_slice(b"fort:note-epoch:v1:");
            buf.extend_from_slice(&self.note_tree_epoch.to_le_bytes());
            buf.extend_from_slice(&(self.retained_epoch_note_roots.len() as u32).to_le_bytes());
            for r in &self.retained_epoch_note_roots {
                buf.extend_from_slice(r);
            }
        }
        if !self.excluded_validators.is_empty() {
            buf.extend_from_slice(b"fort:bft:excluded:v1:");
            let mut sorted = self.excluded_validators.clone();
            sorted.sort();
            sorted.dedup();
            buf.extend_from_slice(&(sorted.len() as u32).to_le_bytes());
            for addr in &sorted {
                buf.extend_from_slice(addr.as_bytes());
            }
        }
        if let Some(ref supply) = self.supply_snapshot {
            buf.extend_from_slice(b"fort:snap:supply:v1:");
            buf.extend_from_slice(&supply.supply_root());
        }
        sha3_256(&buf)
    }
}

/// Complete portable state snapshot exchanged during consensus quorum bootstrap (`[U-03]`, `[P0-04]`)
/// with full cryptographic manifest covering code blobs, note encryption, history, and fee metadata.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FullStateSnapshot {
    pub accounts: Vec<(Address, Account)>,
    pub storage: Vec<(Address, Vec<u8>, Vec<u8>)>,
    pub code: Vec<([u8; 32], Vec<u8>)>,
    pub nullifiers: Vec<[u8; 32]>,
    pub notes: Vec<ShieldedNoteRecord>,
    pub known_note_roots: Vec<[u8; 32]>,
    #[serde(default)]
    pub meta: ChainMeta,
    /// Authenticated FIP-103 sponsor budgets carried in portable V7 snapshots (`[A15]`).
    /// Empty & omitted on wire for V1–V6 so existing Chain 4080 manifest hashes stay identical.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sponsor_budgets: Vec<SponsorBudget>,
    /// Authenticated FIP-103 consumed sponsor nonces carried in portable V7 snapshots (`[A15]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sponsor_used_nonces: Vec<([u8; 32], u64)>,
    /// Authenticated FIP-103 sponsor epoch watermarks carried in portable V7 snapshots (`[A15]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sponsor_budget_epochs: Vec<([u8; 32], u64)>,
    /// Rolled-over historical note-tree epochs preserved across portable snapshots (`v0.6.0`).
    /// Empty & omitted for epoch-0 chains so existing V1–V9 manifest hashes stay bit-for-bit identical.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub historical_epochs: Vec<ArchivedEpochSnapshot>,
    /// Authenticated `FIP-115` per-contract custody records (`v0.7.0`, Protocol V11+).
    /// Empty & omitted for V1–V10 so historical manifest hashes stay bit-for-bit identical.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custody_states: Vec<(Address, ContractCustodyState)>,
    /// Authenticated `FIP-115` exclusive reservation buckets (`v0.7.0`, Protocol V11+).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custody_buckets: Vec<(Address, ReservedBucket)>,
    /// Authenticated `FIP-115` Mode B live hidden-amount `CustodyNote`s (`v0.8.0`, Protocol V13+).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custody_notes: Vec<CustodyNoteRecord>,
    /// Authenticated `FIP-115` Mode B spent `CustodyNote` commitments (`v0.8.0`, Protocol V13+).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub spent_custody_notes: Vec<[u8; 32]>,
}

impl FullStateSnapshot {
    /// Computes the canonical immutable manifest hash binding every field of this snapshot
    /// (tries + code blobs + encrypted note payloads + ordered note-root history + fee/chain meta).
    pub fn compute_manifest_hash(&self, roots: &StateRoots) -> [u8; 32] {
        let mut buf = Vec::with_capacity(512);
        buf.extend_from_slice(b"fort:snap:manifest:v2:");
        buf.extend_from_slice(&roots.state_root);
        buf.extend_from_slice(&roots.accounts_root);
        buf.extend_from_slice(&roots.note_root);
        buf.extend_from_slice(&roots.nullifier_root);

        // Code map commitment (sorted deterministically by code_hash)
        let mut sorted_code: Vec<([u8; 32], [u8; 32])> = self
            .code
            .iter()
            .map(|(h, bytes)| (*h, sha3_256(bytes)))
            .collect();
        sorted_code.sort_by_key(|(h, _)| *h);
        buf.extend_from_slice(&(sorted_code.len() as u32).to_le_bytes());
        for (h, actual) in sorted_code {
            buf.extend_from_slice(&h);
            buf.extend_from_slice(&actual);
        }

        // Encrypted note records commitment (strict leaf_index order)
        buf.extend_from_slice(&(self.notes.len() as u32).to_le_bytes());
        for rec in &self.notes {
            buf.extend_from_slice(&rec.leaf_index.to_le_bytes());
            buf.extend_from_slice(&rec.commitment);
            let mut enc_buf = Vec::with_capacity(
                36 + rec.encrypted_note.kem_ciphertext.len() + rec.encrypted_note.ciphertext.len(),
            );
            enc_buf.extend_from_slice(&rec.encrypted_note.ephemeral_tag);
            enc_buf.extend_from_slice(&(rec.encrypted_note.kem_ciphertext.len() as u32).to_le_bytes());
            enc_buf.extend_from_slice(&rec.encrypted_note.kem_ciphertext);
            enc_buf.extend_from_slice(&rec.encrypted_note.mac);
            enc_buf.extend_from_slice(&(rec.encrypted_note.ciphertext.len() as u32).to_le_bytes());
            enc_buf.extend_from_slice(&rec.encrypted_note.ciphertext);
            buf.extend_from_slice(&sha3_256(&enc_buf));
        }

        // Ordered note-root history commitment
        buf.extend_from_slice(&(self.known_note_roots.len() as u32).to_le_bytes());
        for r in &self.known_note_roots {
            buf.extend_from_slice(r);
        }

        // Execution metadata commitment (tip, fee map, activation state, finality)
        buf.extend_from_slice(&self.meta.commitment());

        // Bind FIP-103 sponsor state ONLY when present so Chain 4080 V1–V6 manifest hashes stay unchanged (`[A15]`).
        if !self.sponsor_budgets.is_empty()
            || !self.sponsor_used_nonces.is_empty()
            || !self.sponsor_budget_epochs.is_empty()
        {
            buf.extend_from_slice(b"fort:snap:sponsors:v1:");
            let mut sb = self.sponsor_budgets.clone();
            sb.sort_by_key(|b| b.sponsor_id);
            buf.extend_from_slice(&(sb.len() as u32).to_le_bytes());
            for b in &sb {
                buf.extend_from_slice(&b.sponsor_id);
                buf.extend_from_slice(&b.remaining_budget.to_le_bytes());
                buf.extend_from_slice(&b.max_fee_per_tx.to_le_bytes());
                buf.extend_from_slice(&b.max_spend_per_epoch.to_le_bytes());
                buf.extend_from_slice(&b.epoch_spent.to_le_bytes());
            }
            let mut sn = self.sponsor_used_nonces.clone();
            sn.sort();
            buf.extend_from_slice(&(sn.len() as u32).to_le_bytes());
            for (id, nonce) in &sn {
                buf.extend_from_slice(id);
                buf.extend_from_slice(&nonce.to_le_bytes());
            }
            let mut se = self.sponsor_budget_epochs.clone();
            se.sort();
            buf.extend_from_slice(&(se.len() as u32).to_le_bytes());
            for (id, ep) in &se {
                buf.extend_from_slice(id);
                buf.extend_from_slice(&ep.to_le_bytes());
            }
        }
        if !self.historical_epochs.is_empty() {
            buf.extend_from_slice(b"fort:snap:hist-epochs:v1:");
            let mut epochs = self.historical_epochs.clone();
            epochs.sort_by_key(|e| e.epoch);
            buf.extend_from_slice(&(epochs.len() as u32).to_le_bytes());
            for ep in &epochs {
                let item_digest = compute_archived_epoch_digest(ep.epoch, &ep.root, &ep.notes);
                buf.extend_from_slice(&ep.epoch.to_le_bytes());
                buf.extend_from_slice(&ep.root);
                buf.extend_from_slice(&item_digest);
            }
        }
        if !self.custody_states.is_empty() || !self.custody_buckets.is_empty() {
            let cs_map: BTreeMap<Address, ContractCustodyState> =
                self.custody_states.iter().cloned().collect();
            let cb_map: BTreeMap<(Address, [u8; 32]), ReservedBucket> = self
                .custody_buckets
                .iter()
                .map(|(a, b)| ((*a, b.bucket_id), b.clone()))
                .collect();
            if let Some(cr) = compute_custody_commitment(&cs_map, &cb_map) {
                buf.extend_from_slice(b"fort:snap:custody:v1:");
                buf.extend_from_slice(&cr);
            }
        }
        if !self.custody_notes.is_empty() || !self.spent_custody_notes.is_empty() {
            let cn_map: BTreeMap<(Address, [u8; 32]), CustodyNoteRecord> = self
                .custody_notes
                .iter()
                .map(|r| ((r.contract, r.note_cm), r.clone()))
                .collect();
            let spent_set: BTreeSet<[u8; 32]> = self.spent_custody_notes.iter().copied().collect();
            if let Some(mr) = compute_custody_notes_commitment(&cn_map, &spent_set) {
                buf.extend_from_slice(b"fort:snap:modeb:v1:");
                buf.extend_from_slice(&mr);
            }
        }
        sha3_256(&buf)
    }
}

/// Computes the immutable per-epoch cryptographic commitment over `(epoch, root, notes)` so
/// manifest hashing stays `O(num_epochs)` instead of `O(total_historical_notes)` (`[C-H10]`).
fn compute_archived_epoch_digest(
    epoch: u64,
    root: &[u8; 32],
    notes: &[ShieldedNoteRecord],
) -> [u8; 32] {
    use sha3::{Digest, Sha3_256};
    let mut hasher = Sha3_256::new();
    hasher.update(b"fort:snap:hist-epoch-item:v1:");
    hasher.update(epoch.to_le_bytes());
    hasher.update(root);
    hasher.update((notes.len() as u32).to_le_bytes());
    for rec in notes {
        hasher.update(rec.leaf_index.to_le_bytes());
        hasher.update(rec.commitment);
        hasher.update(hash_encrypted_note(&rec.encrypted_note));
    }
    hasher.finalize().into()
}

/// Zero-clone streaming equivalent of `compute_archived_epoch_digest` using the precomputed
/// packed 72-byte `cached_notes_manifest` prefix plus any in-batch top-up notes (`[CRIT-02]`).
fn compute_archived_epoch_digest_from_packed(
    epoch: u64,
    root: &[u8; 32],
    total_count: usize,
    packed_prefix_72b: &[u8],
    extra_notes: &[ShieldedNoteRecord],
) -> [u8; 32] {
    use sha3::{Digest, Sha3_256};
    debug_assert_eq!(packed_prefix_72b.len() / 72 + extra_notes.len(), total_count);
    let mut hasher = Sha3_256::new();
    hasher.update(b"fort:snap:hist-epoch-item:v1:");
    hasher.update(epoch.to_le_bytes());
    hasher.update(root);
    hasher.update((total_count as u32).to_le_bytes());
    hasher.update(packed_prefix_72b);
    for rec in extra_notes {
        hasher.update(rec.leaf_index.to_le_bytes());
        hasher.update(rec.commitment);
        hasher.update(hash_encrypted_note(&rec.encrypted_note));
    }
    hasher.finalize().into()
}

/// Streams a legacy archived epoch's notes directly from SQLite into `Sha3_256` without
/// materializing a multi-GiB `Vec<ShieldedNoteRecord>` in RAM (`[CRIT-02]`).
fn stream_sqlite_epoch_digest(conn: &Connection, epoch: u64, root: &[u8; 32]) -> Result<[u8; 32]> {
    use sha3::{Digest, Sha3_256};
    let count: u64 = conn.query_row(
        "SELECT COUNT(*) FROM historical_epoch_notes WHERE epoch = ?1",
        params![i64::try_from(epoch)?],
        |r| Ok(r.get::<_, i64>(0)? as u64),
    )?;
    let mut hasher = Sha3_256::new();
    hasher.update(b"fort:snap:hist-epoch-item:v1:");
    hasher.update(epoch.to_le_bytes());
    hasher.update(root);
    hasher.update((count as u32).to_le_bytes());
    let mut stmt = conn.prepare(
        "SELECT local_index, commitment, encrypted_json FROM historical_epoch_notes WHERE epoch = ?1 ORDER BY local_index ASC",
    )?;
    let rows = stmt.query_map(params![i64::try_from(epoch)?], |r| {
        Ok((
            r.get::<_, i64>(0)? as u64,
            r.get::<_, Vec<u8>>(1)?,
            r.get::<_, SqlValue>(2)?,
        ))
    })?;
    for row in rows {
        let (local_index, cm_vec, enc_raw) = row?;
        let cm: [u8; 32] = cm_vec
            .try_into()
            .map_err(|_| anyhow::anyhow!("corrupt historical note commitment in SQLite"))?;
        let enc = decode_encrypted_note_sql_value(enc_raw)?;
        hasher.update(local_index.to_le_bytes());
        hasher.update(cm);
        hasher.update(hash_encrypted_note(&enc));
    }
    Ok(hasher.finalize().into())
}

fn hash_encrypted_note(enc: &EncryptedNote) -> [u8; 32] {
    let mut enc_buf = Vec::with_capacity(36 + enc.kem_ciphertext.len() + enc.ciphertext.len());
    enc_buf.extend_from_slice(&enc.ephemeral_tag);
    enc_buf.extend_from_slice(&(enc.kem_ciphertext.len() as u32).to_le_bytes());
    enc_buf.extend_from_slice(&enc.kem_ciphertext);
    enc_buf.extend_from_slice(&enc.mac);
    enc_buf.extend_from_slice(&(enc.ciphertext.len() as u32).to_le_bytes());
    enc_buf.extend_from_slice(&enc.ciphertext);
    sha3_256(&enc_buf)
}

/// Registered FIP-103 fee-sponsor budget stored durably in ledger state (`[A15]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SponsorBudget {
    pub sponsor_id: [u8; 32],
    pub remaining_budget: u128,
    pub max_fee_per_tx: u128,
    pub max_spend_per_epoch: u128,
    pub epoch_spent: u128,
}

/// Atomic changeset produced by a single transaction or block.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StateWriteBatch {
    pub accounts: BTreeMap<Address, Account>,
    /// `Some(bytes)` = insert/update; `None` = delete.
    pub storage: BTreeMap<(Address, Vec<u8>), Option<Vec<u8>>>,
    /// Newly deployed contract portable component bytes keyed by `code_hash`.
    pub code: BTreeMap<[u8; 32], Vec<u8>>,
    /// Newly spent shielded note nullifiers.
    pub nullifiers: Vec<[u8; 32]>,
    /// Newly created shielded notes `(commitment, encrypted_note)`.
    pub new_notes: Vec<([u8; 32], EncryptedNote)>,
    /// Optional FIP-103 sponsor budget updates committed atomically with the block (`[A15]`).
    #[serde(default)]
    pub sponsor_updates: BTreeMap<[u8; 32], SponsorBudget>,
    /// Newly consumed FIP-103 sponsor nonces `(sponsor_id, nonce)` committed atomically (`[A15]`).
    #[serde(default)]
    pub sponsor_nonces: Vec<([u8; 32], u64)>,
    /// Optional FIP-103 sponsor epoch watermark updates committed atomically (`[A15]`).
    #[serde(default)]
    pub sponsor_epoch_updates: BTreeMap<[u8; 32], u64>,
    /// Optional `FIP-115` per-contract host custody state updates committed atomically (`v0.7.0`).
    #[serde(default)]
    pub custody_updates: BTreeMap<Address, ContractCustodyState>,
    /// Optional `FIP-115` exclusive `ReservedBucket` updates committed atomically (`v0.7.0`).
    #[serde(default)]
    pub bucket_updates: BTreeMap<(Address, [u8; 32]), ReservedBucket>,
    /// Optional `FIP-115` Mode B hidden-amount `CustodyNote` inserts (`Some`) / spends (`None`) (`v0.8.0`).
    #[serde(default)]
    pub custody_note_updates: BTreeMap<(Address, [u8; 32]), Option<CustodyNoteRecord>>,
    /// Newly spent `FIP-115` Mode B `CustodyNote` commitments committed atomically (`v0.8.0`).
    #[serde(default)]
    pub spent_custody_notes: Vec<[u8; 32]>,
    /// Optional updated durable chain metadata committed in the SAME atomic transaction (`[P0-03]`).
    pub meta: Option<ChainMeta>,
    /// Optional serialized `(height, block_json, Vec<(tx_hash, receipt_json)>)` committed in the
    /// EXACT SAME atomic SQLite transaction as ledger state & `chain_meta` (`[P0-03]`).
    #[serde(default)]
    pub block_record: Option<(u64, String, Vec<([u8; 32], String)>)>,
    /// Optional serialized `(height, cert_json)` finality certificate committed in the EXACT SAME
    /// atomic SQLite transaction as the finalized BFT block (`v0.6.0`, guarantees `certificates_complete: true` from Block 1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finality_cert_record: Option<(u64, String)>,
    /// Optional cryptographically keyed precomputed trie/root transition reused across staging & commit.
    #[serde(skip)]
    pub precomputed_transition: Option<PrecomputedStateTransition>,
}

impl StateWriteBatch {
    pub fn merge(&mut self, other: StateWriteBatch) {
        if !other.nullifiers.is_empty() || !other.new_notes.is_empty() {
            self.precomputed_transition = None;
        }
        for (addr, acct) in other.accounts {
            self.accounts.insert(addr, acct);
        }
        for (k, v) in other.storage {
            self.storage.insert(k, v);
        }
        for (h, bytes) in other.code {
            self.code.insert(h, bytes);
        }
        self.nullifiers.extend(other.nullifiers);
        self.new_notes.extend(other.new_notes);
        for (id, b) in other.sponsor_updates {
            self.sponsor_updates.insert(id, b);
        }
        self.sponsor_nonces.extend(other.sponsor_nonces);
        for (id, ep) in other.sponsor_epoch_updates {
            self.sponsor_epoch_updates.insert(id, ep);
        }
        for (addr, cs) in other.custody_updates {
            self.custody_updates.insert(addr, cs);
        }
        for (k, b) in other.bucket_updates {
            self.bucket_updates.insert(k, b);
        }
        for (k, v) in other.custody_note_updates {
            self.custody_note_updates.insert(k, v);
        }
        self.spent_custody_notes.extend(other.spent_custody_notes);
        if let Some(m) = other.meta {
            self.meta = Some(m);
        }
        if let Some(br) = other.block_record {
            self.block_record = Some(br);
        }
        if let Some(fc) = other.finality_cert_record {
            self.finality_cert_record = Some(fc);
        }
    }
}

/// Local index snapshot. Reconciliation tracks the greatest peer page endpoint
/// actually checked. It does not assert continuous coverage or peer agreement.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CertificateIndex {
    pub first: Option<u64>,
    pub last: Option<u64>,
    pub count: u64,
    pub reconciled: u64,
}

/// Pluggable storage backend trait (following the same provider abstraction pattern as `solid-db`).
pub trait StateProvider: Send + Sync {
    fn get_account(&self, addr: &Address) -> Result<Option<Account>>;
    fn get_storage(&self, contract: &Address, key: &[u8]) -> Result<Option<Vec<u8>>>;
    fn get_code(&self, code_hash: &[u8; 32]) -> Result<Option<Vec<u8>>>;
    fn has_nullifier(&self, nullifier: &[u8; 32]) -> Result<bool>;
    fn is_known_note_root(&self, root: &[u8; 32]) -> Result<bool>;
    fn note_merkle_path(&self, leaf_index: u64) -> Result<Option<NoteMerklePath>>;
    fn list_notes(&self, from_index: u64, limit: usize) -> Result<Vec<ShieldedNoteRecord>>;
    fn state_roots(&self) -> Result<StateRoots>;
    fn get_chain_meta(&self) -> Result<ChainMeta>;
    fn commit_chain_meta(&self, meta: ChainMeta) -> Result<()>;
    /// Computes the exact `StateRoots` that `batch` would produce WITHOUT mutating live RAM or SQLite (`[P0-03]`).
    fn preview_batch_roots(&self, batch: &StateWriteBatch) -> Result<StateRoots>;
    /// Computes `preview_batch_roots` AND caches the validated `nullifier_trie` + `note_root`
    /// transition on `batch` (keyed by base roots) so subsequent staging passes and `commit_batch`
    /// reuse the exact transition without redundant hashing.
    fn preview_batch_roots_staged(&self, batch: &mut StateWriteBatch) -> Result<StateRoots> {
        self.preview_batch_roots(batch)
    }
    /// Chained HotStuff (`v0.8.3`): computes exact `StateRoots` for `batch` layered on top of
    /// 0..=K uncommitted ancestor `(StateWriteBatch, StateRoots)` frames WITHOUT mutating live
    /// RAM or SQLite, automatically skipping any ancestor already committed (`anc_height <= committed_height`).
    fn preview_chained_batch_roots_staged(
        &self,
        ancestors: &[(&StateWriteBatch, StateRoots)],
        batch: &mut StateWriteBatch,
    ) -> Result<StateRoots> {
        if ancestors.is_empty() {
            self.preview_batch_roots_staged(batch)
        } else {
            bail!("preview_chained_batch_roots_staged unsupported by this state provider")
        }
    }
    fn commit_batch(&self, batch: StateWriteBatch) -> Result<StateRoots>;
    /// Persists a serialized block JSON & receipt JSONs alongside the ledger (no-op if stateless).
    fn persist_block_and_receipts(
        &self,
        _height: u64,
        _block_json: &str,
        _receipts: &[([u8; 32], String)],
    ) -> Result<()> {
        Ok(())
    }
    fn load_persisted_block_json(&self, _height: u64) -> Result<Option<String>> {
        Ok(None)
    }
    fn load_persisted_receipt_json(&self, _tx_hash: &[u8; 32]) -> Result<Option<String>> {
        Ok(None)
    }
    /// Indexes `block_hash -> height` for O(log N) lookup by hash (`v0.5.2`).
    fn persist_block_hash_index(&self, height: u64, block_hash: [u8; 32]) -> Result<()> {
        let _ = (height, block_hash);
        Ok(())
    }
    /// Looks up persisted block height by 32-byte block hash (`v0.5.2`).
    fn load_block_height_by_hash(&self, block_hash: &[u8; 32]) -> Result<Option<u64>> {
        let _ = block_hash;
        Ok(None)
    }
    /// Single-lock atomic snapshot reading `(height, roots, account, account_smt_proof, storage_values_and_smt_proofs)` (`v0.5.2`).
    #[allow(clippy::type_complexity)]
    fn snapshot_account_proof(
        &self,
        addr: &Address,
        storage_keys: &[Vec<u8>],
    ) -> Result<(
        u64,
        StateRoots,
        Account,
        Option<Vec<(bool, [u8; 32])>>,
        Vec<(Vec<u8>, Option<Vec<u8>>, Option<Vec<(bool, [u8; 32])>>)>,
    )> {
        let height = self.get_chain_meta()?.height;
        let roots = self.state_roots()?;
        let account = self.get_account(addr)?.unwrap_or_default();
        let account_proof = self.prove_account_smt(addr)?;
        let mut storage_proofs = Vec::with_capacity(storage_keys.len());
        for key in storage_keys {
            let val = self.get_storage(addr, key)?;
            let proof = self.prove_storage_smt(addr, key)?;
            storage_proofs.push((key.clone(), val, proof));
        }
        Ok((height, roots, account, account_proof, storage_proofs))
    }
    /// Single-lock atomic snapshot reading `(height, note_root, merkle_path)` (`v0.5.2`).
    fn snapshot_note_merkle_path(
        &self,
        leaf_index: u64,
    ) -> Result<(u64, [u8; 32], Option<NoteMerklePath>)> {
        let height = self.get_chain_meta()?.height;
        let note_root = self.state_roots()?.note_root;
        let path = self.note_merkle_path(leaf_index)?;
        Ok((height, note_root, path))
    }
    /// Single-lock atomic snapshot reading `(height, roots, storage_value)` without computing SMT proofs (`[RPC-04]`).
    fn snapshot_storage_slot(
        &self,
        addr: &Address,
        key: &[u8],
    ) -> Result<(u64, StateRoots, Option<Vec<u8>>)> {
        let height = self.get_chain_meta()?.height;
        let roots = self.state_roots()?;
        let val = self.get_storage(addr, key)?;
        Ok((height, roots, val))
    }
    /// Single-lock atomic snapshot reading `(height, roots, account, code_bytes, storage_slots)` (`[RPC-04]`).
    #[allow(clippy::type_complexity)]
    fn snapshot_code_info(
        &self,
        addr: &Address,
        storage_keys: &[&[u8]],
    ) -> Result<(u64, StateRoots, Account, Option<Vec<u8>>, Vec<Option<Vec<u8>>>)> {
        let height = self.get_chain_meta()?.height;
        let roots = self.state_roots()?;
        let account = self.get_account(addr)?.unwrap_or_default();
        let code = match account.code_hash {
            Some(ch) => self.get_code(&ch)?,
            None => None,
        };
        let mut slots = Vec::with_capacity(storage_keys.len());
        for key in storage_keys {
            slots.push(self.get_storage(addr, key)?);
        }
        Ok((height, roots, account, code, slots))
    }
    /// Persists a locally verified `FinalityCertificate` by height so restarts retain verifiable proof (`[P0-02]`, `[P0-04]`).
    fn persist_finality_certificate(&self, _height: u64, _cert_json: &str) -> Result<()> {
        Ok(())
    }
    /// Conditional repair of a verified historical row. Never change chain
    /// metadata, height, signer state or a concurrently replaced certificate.
    fn repair_finality_row(&self, _height: u64, _old: &str, _new: &str) -> Result<bool> {
        Ok(false)
    }
    fn load_finality_certificate_json(&self, _height: u64) -> Result<Option<String>> {
        Ok(None)
    }
    fn load_latest_finality_certificate_json(&self) -> Result<Option<String>> {
        Ok(None)
    }
    /// Returns the persisted `FinalityCertificate` at the smallest height `>= min_height` (`[P1-06]`),
    /// enabling clients to verify historical receipts far behind the current chain tip!
    fn load_nearest_finality_certificate_json(&self, _min_height: u64) -> Result<Option<String>> {
        Ok(None)
    }
    /// Bounded lookup for startup archive pins, without COUNT(*) on the full table.
    fn first_certificate_heights(&self, limit: usize) -> Result<Vec<u64>> {
        Ok(self.list_finality_certificate_heights_paged(0, limit)?.0)
    }
    fn certificate_index(&self) -> Result<CertificateIndex>;
    fn mark_reconciled(&self, height: u64) -> Result<()>;
    /// Lists ALL persisted `(height, cert_json)` finality certificates in ascending height order (`[A02]`).
    fn list_finality_certificate_jsons(&self) -> Result<Vec<(u64, String)>> {
        Ok(Vec::new())
    }
    /// Returns a bounded page of finality certificate heights strictly greater than `after_height`,
    /// along with the total indexed count (`[A07]`).
    fn list_finality_certificate_heights_paged(
        &self,
        _after_height: u64,
        _limit: usize,
    ) -> Result<(Vec<u64>, u64)> {
        Ok((Vec::new(), 0))
    }
    /// Returns a bounded page of `(height, cert_json)` strictly greater than `after_height` (`[A07]`).
    fn list_finality_certificate_jsons_paged(
        &self,
        _after_height: u64,
        _limit: usize,
    ) -> Result<Vec<(u64, String)>> {
        Ok(Vec::new())
    }
    /// Returns `true` if a durable signer initialization sentinel has been persisted for `(chain_id, validator)` (`[A01]`).
    fn is_signer_initialized(&self, _chain_id: u64, _validator: &Address) -> Result<bool> {
        Ok(false)
    }
    /// Persists the one-time durable signer initialization sentinel for `(chain_id, validator)` (`[A01]`).
    fn mark_signer_initialized(&self, _chain_id: u64, _validator: &Address) -> Result<()> {
        Ok(())
    }
    /// Durably records that local `validator` signed `block_hash` at `(chain_id, height)` in an
    /// isolated watermark store preserved across snapshot import, restart, and DB replacement (`[P0-02]`).
    /// Fails if a conflicting `block_hash` was already signed at `(chain_id, validator, height)`.
    fn record_signed_checkpoint(
        &self,
        _chain_id: u64,
        _validator: &Address,
        _height: u64,
        _block_hash: [u8; 32],
    ) -> Result<()> {
        Ok(())
    }
    /// Returns ALL locally recorded `(height -> block_hash)` watermarks for `(chain_id, validator)` (`[P0-02]`).
    fn get_signed_checkpoint_hashes(
        &self,
        _chain_id: u64,
        _validator: &Address,
    ) -> Result<BTreeMap<u64, [u8; 32]>> {
        Ok(BTreeMap::new())
    }
    /// Durably records a BFT consensus vote `(height, round, vote_type) -> block_hash` under the
    /// cross-host signer lease & WAL BEFORE transmitting over P2P (`v0.6.0`, `FIP-109`).
    /// Fails closed if a conflicting `block_hash` was already signed for the same `(height, round, vote_type)`.
    fn record_bft_vote(
        &self,
        _chain_id: u64,
        _validator: &Address,
        _height: u64,
        _round: u32,
        _vote_type: &str,
        _block_hash: [u8; 32],
    ) -> Result<()> {
        Ok(())
    }
    /// Returns locally recorded BFT votes `(height, round, vote_type) -> block_hash` for `(chain_id, validator)`.
    #[allow(clippy::type_complexity)]
    fn get_bft_votes(
        &self,
        _chain_id: u64,
        _validator: &Address,
    ) -> Result<BTreeMap<(u64, u32, String), [u8; 32]>> {
        Ok(BTreeMap::new())
    }
    /// Loads the durable BFT lock state (`locked_round`, `locked_block_hash`, `high_qc`) for `(chain_id, validator)`.
    fn load_bft_lock_state(
        &self,
        _chain_id: u64,
        _validator: &Address,
    ) -> Result<Option<BftLockState>> {
        Ok(None)
    }
    /// Durably persists & fsyncs updated BFT lock state under the cross-host signer lease.
    fn save_bft_lock_state(
        &self,
        _chain_id: u64,
        _validator: &Address,
        _lock: &BftLockState,
    ) -> Result<()> {
        Ok(())
    }
    /// Computes the canonical `FullStateSnapshot` manifest hash directly in-place without cloning full state (`v0.6.0`).
    fn compute_manifest_hash(&self) -> Result<[u8; 32]> {
        let roots = self.state_roots()?;
        let snap = self.export_snapshot()?;
        Ok(snap.compute_manifest_hash(&roots))
    }
    /// Atomically returns `(height, last_block_hash, roots, manifest_hash)` under a single lock without cloning full state (`v0.6.0`).
    fn compute_manifest_snapshot_header(&self) -> Result<(u64, [u8; 32], StateRoots, [u8; 32])> {
        let roots = self.state_roots()?;
        let snap = self.export_snapshot()?;
        let manifest = snap.compute_manifest_hash(&roots);
        Ok((snap.meta.height, snap.meta.last_block_hash, roots, manifest))
    }
    /// Computes the exact post-commit `manifest_hash` that `commit_batch(batch)` will produce
    /// WITHOUT mutating live state or cloning accounts/storage (`v0.6.0` BFT pre-commit signing).
    fn preview_batch_manifest_hash(
        &self,
        batch: &StateWriteBatch,
        preview_roots: &StateRoots,
    ) -> Result<[u8; 32]> {
        let _ = (batch, preview_roots);
        self.compute_manifest_hash()
    }
    /// Chained HotStuff (`v0.8.3`): computes the exact post-commit `manifest_hash` for `batch`
    /// layered on top of uncommitted `ancestors`, automatically skipping any ancestor already committed.
    fn preview_chained_batch_manifest_hash(
        &self,
        ancestors: &[(&StateWriteBatch, StateRoots)],
        batch: &StateWriteBatch,
        preview_roots: &StateRoots,
    ) -> Result<[u8; 32]> {
        if ancestors.is_empty() {
            self.preview_batch_manifest_hash(batch, preview_roots)
        } else {
            bail!("preview_chained_batch_manifest_hash unsupported by this state provider")
        }
    }
    /// Returns `true` when this provider is backed by a durable on-disk fenced signer watermark store (`[A01]`).
    fn is_durable_signer(&self) -> bool {
        false
    }
    /// Returns `(holder_id, fencing_token)` when a cross-host fencing lease is active (`[A01]`).
    fn signer_fencing_info(&self) -> Option<(String, u64)> {
        None
    }
    /// Renews the cross-host signer fencing lease and returns the active `fencing_token`,
    /// failing closed if another writer superseded this lease (`[A01]`).
    fn refresh_signer_lease(&self) -> Result<u64> {
        Ok(0)
    }
    /// Explicitly and idempotently releases the cross-host signer fencing lease on graceful
    /// shutdown AFTER all signing loops have stopped (`[D-HIGH-02]`).
    fn release_signer_lease(&self) -> Result<()> {
        Ok(())
    }
    /// Returns the registered FIP-103 fee-sponsor budget, if any (`[A15]`).
    fn get_sponsor_budget(&self, _sponsor_id: &[u8; 32]) -> Result<Option<SponsorBudget>> {
        Ok(None)
    }
    /// Returns `true` if `(sponsor_id, nonce)` has already been consumed (`[A15]`).
    fn has_sponsor_nonce(&self, _sponsor_id: &[u8; 32], _nonce: u64) -> Result<bool> {
        Ok(false)
    }
    /// Returns the last persisted spending epoch watermark for `sponsor_id` (`[A15]`).
    fn get_sponsor_epoch(&self, _sponsor_id: &[u8; 32]) -> Result<u64> {
        Ok(0)
    }
    /// Registers or replaces a FIP-103 fee-sponsor budget durably (`[A15]`).
    fn register_sponsor_budget(&self, _budget: SponsorBudget) -> Result<()> {
        bail!("sponsor budgets unsupported by this provider")
    }
    /// Returns the host-owned `FIP-115` custody state for `contract`, if present (`v0.7.0`).
    fn get_custody_state(&self, _contract: &Address) -> Result<Option<ContractCustodyState>> {
        Ok(None)
    }
    /// Returns the host-owned `FIP-115` `ReservedBucket` for `(contract, bucket_id)`, if present (`v0.7.0`).
    fn get_custody_bucket(
        &self,
        _contract: &Address,
        _bucket_id: &[u8; 32],
    ) -> Result<Option<ReservedBucket>> {
        Ok(None)
    }
    /// Returns a live `FIP-115` Mode B `CustodyNoteRecord` for `(contract, note_cm)`, if present (`v0.8.0`).
    fn get_custody_note(
        &self,
        _contract: &Address,
        _note_cm: &[u8; 32],
    ) -> Result<Option<CustodyNoteRecord>> {
        Ok(None)
    }
    /// Returns `true` iff Mode B `note_cm` has already been spent (`v0.8.0`).
    fn has_spent_custody_note(&self, _note_cm: &[u8; 32]) -> Result<bool> {
        Ok(false)
    }
    /// Returns a live bottom-up SMT inclusion proof for `addr` inside `accounts_root` (`[A11]`).
    fn prove_account_smt(&self, _addr: &Address) -> Result<Option<Vec<(bool, [u8; 32])>>> {
        Ok(None)
    }
    /// Returns a live bottom-up SMT inclusion proof for `(contract, key)` inside `contract.storage_root` (`[A11]`).
    fn prove_storage_smt(
        &self,
        _contract: &Address,
        _key: &[u8],
    ) -> Result<Option<Vec<(bool, [u8; 32])>>> {
        Ok(None)
    }
    /// Current versioned note-tree epoch (`[A07]`).
    fn note_tree_epoch(&self) -> u64 {
        self.get_chain_meta().map(|m| m.note_tree_epoch).unwrap_or(0)
    }
    /// Configures the per-epoch shielded note capacity that triggers deterministic automatic rollover (`[A07]`).
    fn set_note_tree_epoch_capacity(&self, _capacity: u64) {}
    /// Returns the configured per-epoch note capacity (`[A07]`).
    fn note_tree_epoch_capacity(&self) -> u64 {
        DEFAULT_NOTE_TREE_EPOCH_CAPACITY
    }
    /// Lists shielded notes archived inside a prior `epoch` for historical witness recovery (`[A07]`).
    fn list_epoch_notes(
        &self,
        _epoch: u64,
        _from_index: u64,
        _limit: usize,
    ) -> Result<Vec<ShieldedNoteRecord>> {
        Ok(Vec::new())
    }
    /// Reconstructs the exact `(NoteMerklePath, archived_epoch_root)` for a shielded note from any
    /// prior `epoch` (or the current active epoch) so historical notes remain spendable after rollover & restart (`[A07]`).
    fn historical_note_merkle_path(
        &self,
        _epoch: u64,
        _local_index: u64,
    ) -> Result<Option<(NoteMerklePath, [u8; 32])>> {
        Ok(None)
    }
    /// Archives the current note-tree root into `retained_epoch_note_roots`, increments `note_tree_epoch`,
    /// and resets the active depth-20 tree for new leaves while preserving spendability of prior-epoch notes (`[A07]`).
    fn rollover_note_tree_epoch(&self) -> Result<(u64, [u8; 32])> {
        bail!("note-tree epoch rollover unsupported by this provider")
    }
    /// Exports complete live state + execution metadata for quorum checkpoint sync.
    fn export_snapshot(&self) -> Result<FullStateSnapshot>;
    /// Hydrates live state from `snapshot` and cryptographically validates ALL 4 Merkle roots,
    /// every code blob's hash & account reference, strict note ordering, historical note roots,
    /// and (when provided) the immutable `expected_manifest_hash` BEFORE a single atomic swap (`[P0-04]`).
    fn import_snapshot_verified(
        &self,
        snapshot: FullStateSnapshot,
        expected_roots: StateRoots,
        expected_manifest_hash: Option<[u8; 32]>,
    ) -> Result<StateRoots>;
    /// Earliest block height at which this provider has indexed historical account/storage/custody state.
    /// `Some(0)` on full genesis/archive nodes; `Some(H)` on snapshot-synced nodes; `None` if unsupported.
    fn earliest_historical_state_height(&self) -> Result<Option<u64>> {
        Ok(None)
    }
    /// Reads the historical `Account` state as of finalized block `height` (`O(log N)` indexed lookup).
    fn get_account_at(&self, _addr: &Address, _height: u64) -> Result<Option<Account>> {
        bail!("historical state queries are not supported by this state provider")
    }
    /// Reads a historical contract storage slot as of finalized block `height` (`O(log N)` indexed lookup).
    fn get_storage_at(
        &self,
        _contract: &Address,
        _key: &[u8],
        _height: u64,
    ) -> Result<Option<Vec<u8>>> {
        bail!("historical state queries are not supported by this state provider")
    }
    /// Reads the historical `FIP-115` `ContractCustodyState` as of finalized block `height`.
    fn get_custody_state_at(
        &self,
        _contract: &Address,
        _height: u64,
    ) -> Result<Option<ContractCustodyState>> {
        bail!("historical state queries are not supported by this state provider")
    }
    /// Reads a historical `FIP-115` `ReservedBucket` as of finalized block `height`.
    fn get_custody_bucket_at(
        &self,
        _contract: &Address,
        _bucket_id: &[u8; 32],
        _height: u64,
    ) -> Result<Option<ReservedBucket>> {
        bail!("historical state queries are not supported by this state provider")
    }
}

/// Read-only `StateProvider` projection pinned to a specific historical block height `H`.
/// Wraps any archive-capable `StateProvider` so `FortVm` + `BlockOverlay` can execute arbitrary
/// read-only contract calls (`fort_call` / `POST /call`), cross-contract calls, and `FIP-115`
/// custody reads against exact state as of block `H` with zero state cloning.
pub struct HistoricalStateView {
    inner: Arc<dyn StateProvider>,
    height: u64,
}

impl HistoricalStateView {
    pub fn new(inner: Arc<dyn StateProvider>, height: u64) -> Self {
        Self { inner, height }
    }

    pub fn height(&self) -> u64 {
        self.height
    }
}

impl StateProvider for HistoricalStateView {
    fn get_account(&self, addr: &Address) -> Result<Option<Account>> {
        self.inner.get_account_at(addr, self.height)
    }
    fn get_storage(&self, contract: &Address, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.inner.get_storage_at(contract, key, self.height)
    }
    fn get_code(&self, code_hash: &[u8; 32]) -> Result<Option<Vec<u8>>> {
        self.inner.get_code(code_hash)
    }
    fn has_nullifier(&self, nullifier: &[u8; 32]) -> Result<bool> {
        self.inner.has_nullifier(nullifier)
    }
    fn is_known_note_root(&self, root: &[u8; 32]) -> Result<bool> {
        self.inner.is_known_note_root(root)
    }
    fn note_merkle_path(&self, leaf_index: u64) -> Result<Option<NoteMerklePath>> {
        self.inner.note_merkle_path(leaf_index)
    }
    fn list_notes(&self, from_index: u64, limit: usize) -> Result<Vec<ShieldedNoteRecord>> {
        self.inner.list_notes(from_index, limit)
    }
    fn state_roots(&self) -> Result<StateRoots> {
        self.inner.state_roots()
    }
    fn get_chain_meta(&self) -> Result<ChainMeta> {
        let mut m = self.inner.get_chain_meta()?;
        m.height = self.height;
        Ok(m)
    }
    fn get_custody_state(&self, contract: &Address) -> Result<Option<ContractCustodyState>> {
        self.inner.get_custody_state_at(contract, self.height)
    }
    fn get_custody_bucket(
        &self,
        contract: &Address,
        bucket_id: &[u8; 32],
    ) -> Result<Option<ReservedBucket>> {
        self.inner.get_custody_bucket_at(contract, bucket_id, self.height)
    }
    fn get_custody_note(
        &self,
        contract: &Address,
        note_cm: &[u8; 32],
    ) -> Result<Option<CustodyNoteRecord>> {
        self.inner.get_custody_note(contract, note_cm)
    }
    fn has_spent_custody_note(&self, note_cm: &[u8; 32]) -> Result<bool> {
        self.inner.has_spent_custody_note(note_cm)
    }
    fn get_sponsor_budget(&self, sponsor_id: &[u8; 32]) -> Result<Option<SponsorBudget>> {
        self.inner.get_sponsor_budget(sponsor_id)
    }
    fn has_sponsor_nonce(&self, sponsor_id: &[u8; 32], nonce: u64) -> Result<bool> {
        self.inner.has_sponsor_nonce(sponsor_id, nonce)
    }
    fn commit_chain_meta(&self, _meta: ChainMeta) -> Result<()> {
        bail!("HistoricalStateView is strictly read-only")
    }
    fn preview_batch_roots(&self, _batch: &StateWriteBatch) -> Result<StateRoots> {
        bail!("HistoricalStateView is strictly read-only")
    }
    fn certificate_index(&self) -> Result<CertificateIndex> {
        self.inner.certificate_index()
    }
    fn mark_reconciled(&self, _height: u64) -> Result<()> {
        bail!("HistoricalStateView is strictly read-only")
    }
    fn commit_batch(&self, _batch: StateWriteBatch) -> Result<StateRoots> {
        bail!("HistoricalStateView is strictly read-only")
    }
    fn export_snapshot(&self) -> Result<FullStateSnapshot> {
        bail!("HistoricalStateView does not support export_snapshot")
    }
    fn import_snapshot_verified(
        &self,
        _snapshot: FullStateSnapshot,
        _expected_roots: StateRoots,
        _expected_manifest_hash: Option<[u8; 32]>,
    ) -> Result<StateRoots> {
        bail!("HistoricalStateView is strictly read-only")
    }
}

/// Read-only speculative `StateProvider` layering 1..=K uncommitted QC-certified ancestor blocks
/// on top of a committed `StateProvider` for Protocol V14 Chained HotStuff (`v0.8.3`).
pub struct ChainedStateOverlay {
    base: Arc<dyn StateProvider>,
    ancestors: Vec<(Arc<StateWriteBatch>, StateRoots)>,
    ancestor_nullifiers: std::collections::HashSet<[u8; 32]>,
    ancestor_note_roots: std::collections::HashSet<[u8; 32]>,
    ancestor_accounts: std::collections::HashMap<Address, Account>,
    ancestor_storage: std::collections::HashMap<(Address, Vec<u8>), Option<Vec<u8>>>,
    ancestor_code: std::collections::HashMap<[u8; 32], Vec<u8>>,
    ancestor_sponsor_budgets: std::collections::HashMap<[u8; 32], SponsorBudget>,
    ancestor_sponsor_nonces: std::collections::HashSet<([u8; 32], u64)>,
    ancestor_sponsor_epochs: std::collections::HashMap<[u8; 32], u64>,
    ancestor_custody_states: std::collections::HashMap<Address, ContractCustodyState>,
    ancestor_custody_buckets: std::collections::HashMap<(Address, [u8; 32]), ReservedBucket>,
    ancestor_custody_notes: std::collections::HashMap<(Address, [u8; 32]), Option<CustodyNoteRecord>>,
    ancestor_spent_custody_notes: std::collections::HashSet<[u8; 32]>,
    top_roots: StateRoots,
    top_meta: ChainMeta,
}

impl ChainedStateOverlay {
    pub fn new(
        base: Arc<dyn StateProvider>,
        ancestors: Vec<(Arc<StateWriteBatch>, StateRoots)>,
    ) -> Result<Self> {
        let mut ancestor_nullifiers = std::collections::HashSet::new();
        let mut ancestor_note_roots = std::collections::HashSet::new();
        let mut ancestor_accounts = std::collections::HashMap::new();
        let mut ancestor_storage = std::collections::HashMap::new();
        let mut ancestor_code = std::collections::HashMap::new();
        let mut ancestor_sponsor_budgets = std::collections::HashMap::new();
        let mut ancestor_sponsor_nonces = std::collections::HashSet::new();
        let mut ancestor_sponsor_epochs = std::collections::HashMap::new();
        let mut ancestor_custody_states = std::collections::HashMap::new();
        let mut ancestor_custody_buckets = std::collections::HashMap::new();
        let mut ancestor_custody_notes = std::collections::HashMap::new();
        let mut ancestor_spent_custody_notes = std::collections::HashSet::new();

        for (batch, roots) in &ancestors {
            ancestor_note_roots.insert(roots.note_root);
            for nf in &batch.nullifiers {
                ancestor_nullifiers.insert(*nf);
            }
            for (addr, acct) in &batch.accounts {
                ancestor_accounts.insert(*addr, acct.clone());
            }
            for (k, v) in &batch.storage {
                ancestor_storage.insert(k.clone(), v.clone());
            }
            for (h, code) in &batch.code {
                ancestor_code.insert(*h, code.clone());
            }
            for (id, b) in &batch.sponsor_updates {
                ancestor_sponsor_budgets.insert(*id, b.clone());
            }
            for &(id, n) in &batch.sponsor_nonces {
                ancestor_sponsor_nonces.insert((id, n));
            }
            for (id, ep) in &batch.sponsor_epoch_updates {
                ancestor_sponsor_epochs.insert(*id, *ep);
            }
            for (addr, cs) in &batch.custody_updates {
                ancestor_custody_states.insert(*addr, cs.clone());
            }
            for (k, b) in &batch.bucket_updates {
                ancestor_custody_buckets.insert(*k, b.clone());
            }
            for (k, v) in &batch.custody_note_updates {
                ancestor_custody_notes.insert(*k, v.clone());
            }
            for cm in &batch.spent_custody_notes {
                ancestor_spent_custody_notes.insert(*cm);
            }
        }

        let top_roots = ancestors
            .last()
            .map(|(_, r)| *r)
            .unwrap_or(base.state_roots()?);
        let top_meta = ancestors
            .iter()
            .rev()
            .find_map(|(b, _)| b.meta.clone())
            .unwrap_or(base.get_chain_meta()?);

        Ok(Self {
            base,
            ancestors,
            ancestor_nullifiers,
            ancestor_note_roots,
            ancestor_accounts,
            ancestor_storage,
            ancestor_code,
            ancestor_sponsor_budgets,
            ancestor_sponsor_nonces,
            ancestor_sponsor_epochs,
            ancestor_custody_states,
            ancestor_custody_buckets,
            ancestor_custody_notes,
            ancestor_spent_custody_notes,
            top_roots,
            top_meta,
        })
    }

    fn ancestor_refs(&self) -> Vec<(&StateWriteBatch, StateRoots)> {
        self.ancestors
            .iter()
            .map(|(b, r)| (b.as_ref(), *r))
            .collect()
    }
}

impl StateProvider for ChainedStateOverlay {
    fn get_account(&self, addr: &Address) -> Result<Option<Account>> {
        if let Some(acct) = self.ancestor_accounts.get(addr) {
            return Ok(Some(acct.clone()));
        }
        self.base.get_account(addr)
    }
    fn get_storage(&self, contract: &Address, key: &[u8]) -> Result<Option<Vec<u8>>> {
        if let Some(val) = self.ancestor_storage.get(&(*contract, key.to_vec())) {
            return Ok(val.clone());
        }
        self.base.get_storage(contract, key)
    }
    fn get_code(&self, code_hash: &[u8; 32]) -> Result<Option<Vec<u8>>> {
        if let Some(code) = self.ancestor_code.get(code_hash) {
            return Ok(Some(code.clone()));
        }
        self.base.get_code(code_hash)
    }
    fn has_nullifier(&self, nullifier: &[u8; 32]) -> Result<bool> {
        if self.ancestor_nullifiers.contains(nullifier) {
            return Ok(true);
        }
        self.base.has_nullifier(nullifier)
    }
    fn is_known_note_root(&self, root: &[u8; 32]) -> Result<bool> {
        if self.ancestor_note_roots.contains(root) {
            return Ok(true);
        }
        self.base.is_known_note_root(root)
    }
    fn note_merkle_path(&self, leaf_index: u64) -> Result<Option<NoteMerklePath>> {
        self.base.note_merkle_path(leaf_index)
    }
    fn list_notes(&self, from_index: u64, limit: usize) -> Result<Vec<ShieldedNoteRecord>> {
        self.base.list_notes(from_index, limit)
    }
    fn state_roots(&self) -> Result<StateRoots> {
        Ok(self.top_roots)
    }
    fn get_chain_meta(&self) -> Result<ChainMeta> {
        Ok(self.top_meta.clone())
    }
    fn commit_chain_meta(&self, _meta: ChainMeta) -> Result<()> {
        bail!("ChainedStateOverlay is strictly read-only")
    }
    fn preview_batch_roots(&self, batch: &StateWriteBatch) -> Result<StateRoots> {
        let mut copy = batch.clone();
        self.preview_batch_roots_staged(&mut copy)
    }
    fn preview_batch_roots_staged(&self, batch: &mut StateWriteBatch) -> Result<StateRoots> {
        let refs = self.ancestor_refs();
        self.base.preview_chained_batch_roots_staged(&refs, batch)
    }
    fn preview_batch_manifest_hash(
        &self,
        batch: &StateWriteBatch,
        preview_roots: &StateRoots,
    ) -> Result<[u8; 32]> {
        let refs = self.ancestor_refs();
        self.base
            .preview_chained_batch_manifest_hash(&refs, batch, preview_roots)
    }
    fn get_sponsor_budget(&self, sponsor_id: &[u8; 32]) -> Result<Option<SponsorBudget>> {
        if let Some(b) = self.ancestor_sponsor_budgets.get(sponsor_id) {
            return Ok(Some(b.clone()));
        }
        self.base.get_sponsor_budget(sponsor_id)
    }
    fn has_sponsor_nonce(&self, sponsor_id: &[u8; 32], nonce: u64) -> Result<bool> {
        if self.ancestor_sponsor_nonces.contains(&(*sponsor_id, nonce)) {
            return Ok(true);
        }
        self.base.has_sponsor_nonce(sponsor_id, nonce)
    }
    fn get_sponsor_epoch(&self, sponsor_id: &[u8; 32]) -> Result<u64> {
        if let Some(&ep) = self.ancestor_sponsor_epochs.get(sponsor_id) {
            return Ok(ep);
        }
        self.base.get_sponsor_epoch(sponsor_id)
    }
    fn get_custody_state(&self, contract: &Address) -> Result<Option<ContractCustodyState>> {
        if let Some(cs) = self.ancestor_custody_states.get(contract) {
            return Ok(Some(cs.clone()));
        }
        self.base.get_custody_state(contract)
    }
    fn get_custody_bucket(
        &self,
        contract: &Address,
        bucket_id: &[u8; 32],
    ) -> Result<Option<ReservedBucket>> {
        if let Some(b) = self.ancestor_custody_buckets.get(&(*contract, *bucket_id)) {
            return Ok(Some(b.clone()));
        }
        self.base.get_custody_bucket(contract, bucket_id)
    }
    fn get_custody_note(
        &self,
        contract: &Address,
        note_cm: &[u8; 32],
    ) -> Result<Option<CustodyNoteRecord>> {
        if let Some(opt) = self.ancestor_custody_notes.get(&(*contract, *note_cm)) {
            return Ok(opt.clone());
        }
        self.base.get_custody_note(contract, note_cm)
    }
    fn has_spent_custody_note(&self, note_cm: &[u8; 32]) -> Result<bool> {
        if self.ancestor_spent_custody_notes.contains(note_cm) {
            return Ok(true);
        }
        self.base.has_spent_custody_note(note_cm)
    }
    fn certificate_index(&self) -> Result<CertificateIndex> {
        self.base.certificate_index()
    }
    fn mark_reconciled(&self, _height: u64) -> Result<()> {
        bail!("ChainedStateOverlay is strictly read-only")
    }
    fn commit_batch(&self, _batch: StateWriteBatch) -> Result<StateRoots> {
        bail!("ChainedStateOverlay is strictly read-only")
    }
    fn export_snapshot(&self) -> Result<FullStateSnapshot> {
        bail!("ChainedStateOverlay does not support export_snapshot")
    }
    fn import_snapshot_verified(
        &self,
        _snapshot: FullStateSnapshot,
        _expected_roots: StateRoots,
        _expected_manifest_hash: Option<[u8; 32]>,
    ) -> Result<StateRoots> {
        bail!("ChainedStateOverlay does not support import_snapshot_verified")
    }
}

struct MemoryStateInner {
    accounts: BTreeMap<Address, Account>,
    storage: BTreeMap<Address, BTreeMap<Vec<u8>, Vec<u8>>>,
    storage_tries: BTreeMap<Address, SparseMerkleTrie>,
    accounts_trie: SparseMerkleTrie,
    code: BTreeMap<[u8; 32], Vec<u8>>,
    nullifiers: BTreeSet<[u8; 32]>,
    /// True on `SqliteStateProvider` when nullifiers & SMT subtrees are paged on disk (`[CRIT-01]`),
    /// keeping `self.nullifiers` empty so RAM stays strictly O(1).
    paged_nullifiers: bool,
    nullifier_trie: SparseMerkleTrie,
    note_tree: NoteCommitmentTree,
    notes: Vec<ShieldedNoteRecord>,
    /// Historical epoch notes archived during deterministic automatic rollover (RAM provider `[A07]`).
    historical_epoch_notes: BTreeMap<u64, Vec<ShieldedNoteRecord>>,
    /// Cached Merkle trees for archived RAM epochs for `O(depth)` witness recovery (`[A07]`).
    historical_epoch_trees: BTreeMap<u64, NoteCommitmentTree>,
    /// Precomputed immutable `(root, epoch_digest)` per archived epoch so `compute_manifest_hash`
    /// and `preview_batch_manifest_hash` run in `O(num_epochs)` without scanning SQLite (`[C-H10]`).
    cached_historical_epoch_digests: BTreeMap<u64, ([u8; 32], [u8; 32])>,
    /// Registered FIP-103 fee-sponsor budgets (`[A15]`).
    sponsor_budgets: BTreeMap<[u8; 32], SponsorBudget>,
    /// Consumed FIP-103 sponsor nonces `(sponsor_id, nonce)` (`[A15]`).
    sponsor_used_nonces: BTreeSet<([u8; 32], u64)>,
    /// Last persisted FIP-103 spending epoch watermark per `sponsor_id` (`[A15]`).
    sponsor_budget_epochs: BTreeMap<[u8; 32], u64>,
    /// Host-owned `FIP-115` per-contract custody records (`v0.7.0`).
    custody_states: BTreeMap<Address, ContractCustodyState>,
    /// Host-owned `FIP-115` exclusive reservation buckets (`v0.7.0`).
    custody_buckets: BTreeMap<(Address, [u8; 32]), ReservedBucket>,
    /// Host-owned `FIP-115` Mode B live hidden-amount `CustodyNote`s (`v0.8.0`).
    custody_notes: BTreeMap<(Address, [u8; 32]), CustodyNoteRecord>,
    /// Host-owned `FIP-115` Mode B spent `CustodyNote` commitments (`v0.8.0`).
    spent_custody_notes: BTreeSet<[u8; 32]>,
    /// Deterministic note-tree capacity per epoch (`DEFAULT_NOTE_TREE_EPOCH_CAPACITY = 2^20`, `[A07]`).
    note_tree_epoch_capacity: u64,
    known_note_roots: BTreeSet<[u8; 32]>,
    note_root_history: VecDeque<[u8; 32]>,
    roots: StateRoots,
    meta: ChainMeta,
    finality_certs: BTreeMap<u64, String>,
    /// Local validator signing watermarks keyed by `(chain_id, validator_addr)` -> `(height -> block_hash)`.
    /// Stored strictly independently of imported ledger snapshots so `import_snapshot_verified` NEVER erases
    /// a validator's local signing history (`[P0-02]`).
    local_signer_watermarks: BTreeMap<(u64, Address), BTreeMap<u64, [u8; 32]>>,
    /// Monotonic compacted signer watermark floor per `(chain_id, validator)` (`[STATE-02]`).
    /// Signing any height `<= floor_height` is refused unless matching a retained watermark entry.
    signer_watermark_floors: BTreeMap<(u64, Address), u64>,
    /// Durable first-startup identity sentinels distinguishing fresh genesis from wiped WAL (`[A01]`).
    initialized_signers: BTreeSet<(u64, Address)>,
    /// Durable BFT vote watermarks keyed by `(chain_id, validator)` -> `(height, round, vote_type) -> block_hash` (`v0.6.0`).
    #[allow(clippy::type_complexity)]
    local_bft_votes: BTreeMap<(u64, Address), BTreeMap<(u64, u32, String), [u8; 32]>>,
    /// Durable BFT validator lock states keyed by `(chain_id, validator)` (`v0.6.0`).
    local_bft_locks: BTreeMap<(u64, Address), BftLockState>,
    /// Lazy self-synchronizing cache of `(note_tree_epoch, notes_len, serialized_72B_records)` so
    /// `compute_manifest_hash_in_place` and `preview_batch_manifest_hash_in_place` never re-hash
    /// 250,000+ immutable `EncryptedNote`s on every block proposal/validation!
    cached_notes_manifest: Arc<Mutex<(u64, usize, Vec<u8>)>>,
    /// Earliest block height at which historical account/storage/custody queries are available.
    earliest_historical_state_height: u64,
    /// Height-versioned history maps (populated in RAM `MemoryStateProvider`; `SqliteStateProvider`
    /// keeps these empty and queries indexed SQLite `*_history` tables directly!).
    account_history: BTreeMap<Address, BTreeMap<u64, Option<Account>>>,
    storage_history: BTreeMap<(Address, Vec<u8>), BTreeMap<u64, Option<Vec<u8>>>>,
    custody_history: BTreeMap<Address, BTreeMap<u64, ContractCustodyState>>,
    custody_bucket_history: BTreeMap<(Address, [u8; 32]), BTreeMap<u64, ReservedBucket>>,
}

impl Default for MemoryStateInner {
    fn default() -> Self {
        Self {
            accounts: BTreeMap::new(),
            storage: BTreeMap::new(),
            storage_tries: BTreeMap::new(),
            accounts_trie: SparseMerkleTrie::default(),
            code: BTreeMap::new(),
            nullifiers: BTreeSet::new(),
            paged_nullifiers: false,
            nullifier_trie: SparseMerkleTrie::default(),
            note_tree: NoteCommitmentTree::default(),
            notes: Vec::new(),
            historical_epoch_notes: BTreeMap::new(),
            historical_epoch_trees: BTreeMap::new(),
            cached_historical_epoch_digests: BTreeMap::new(),
            sponsor_budgets: BTreeMap::new(),
            sponsor_used_nonces: BTreeSet::new(),
            sponsor_budget_epochs: BTreeMap::new(),
            custody_states: BTreeMap::new(),
            custody_buckets: BTreeMap::new(),
            custody_notes: BTreeMap::new(),
            spent_custody_notes: BTreeSet::new(),
            note_tree_epoch_capacity: DEFAULT_NOTE_TREE_EPOCH_CAPACITY,
            known_note_roots: BTreeSet::new(),
            note_root_history: VecDeque::new(),
            roots: StateRoots::default(),
            meta: ChainMeta::default(),
            finality_certs: BTreeMap::new(),
            local_signer_watermarks: BTreeMap::new(),
            signer_watermark_floors: BTreeMap::new(),
            initialized_signers: BTreeSet::new(),
            local_bft_votes: BTreeMap::new(),
            local_bft_locks: BTreeMap::new(),
            cached_notes_manifest: Arc::new(Mutex::new((0, 0, Vec::new()))),
            earliest_historical_state_height: 0,
            account_history: BTreeMap::new(),
            storage_history: BTreeMap::new(),
            custody_history: BTreeMap::new(),
            custody_bucket_history: BTreeMap::new(),
        }
    }
}

struct ArchivedEpochRollover {
    epoch: u64,
    root: [u8; 32],
    leaf_count: u64,
    epoch_digest: [u8; 32],
    /// When true (`SqliteStateProvider` zero-clone rollover `[CRIT-02]`), existing active notes
    /// are archived directly via SQLite `INSERT ... SELECT FROM shielded_notes`, and `notes`
    /// contains ONLY any in-batch top-up notes appended before the rollover boundary.
    sql_migrated_from_active: bool,
    notes: Vec<ShieldedNoteRecord>,
    /// Internal Merkle levels (`depth = 1..=NOTE_TREE_DEPTH`) captured before resetting the active tree (`[A07]`).
    internal_levels: Vec<Vec<[u8; 32]>>,
}

struct AppliedBatchOutput {
    roots: StateRoots,
    updated_accounts: Vec<(Address, Account)>,
    /// Archived rollovers generated by deterministic automatic epoch rollover (`[A07]`).
    rollovers: Vec<ArchivedEpochRollover>,
    /// Active epoch notes appended AFTER the final rollover in this batch (for atomic SQLite persist).
    appended_active_notes: Vec<ShieldedNoteRecord>,
}

impl MemoryStateInner {
    fn to_full_snapshot(&self) -> FullStateSnapshot {
        let accounts = self
            .accounts
            .iter()
            .map(|(a, acct)| (*a, acct.clone()))
            .collect();
        let mut storage = Vec::new();
        for (addr, kv) in &self.storage {
            for (k, v) in kv {
                storage.push((*addr, k.clone(), v.clone()));
            }
        }
        let code = self.code.iter().map(|(h, b)| (*h, b.clone())).collect();
        let nullifiers = self.nullifiers.iter().copied().collect();
        let notes = self.notes.clone();
        let known_note_roots = self.note_root_history.iter().copied().collect();
        let sponsor_budgets: Vec<SponsorBudget> = self.sponsor_budgets.values().cloned().collect();
        let sponsor_used_nonces: Vec<([u8; 32], u64)> =
            self.sponsor_used_nonces.iter().copied().collect();
        let sponsor_budget_epochs: Vec<([u8; 32], u64)> = self
            .sponsor_budget_epochs
            .iter()
            .map(|(k, v)| (*k, *v))
            .collect();
        let mut historical_epochs = Vec::with_capacity(self.historical_epoch_notes.len());
        for (&epoch, ep_notes) in &self.historical_epoch_notes {
            let root = self
                .historical_epoch_trees
                .get(&epoch)
                .map(|t| t.root())
                .unwrap_or_else(|| {
                    NoteCommitmentTree::from_leaves_fast(
                        ep_notes.iter().map(|n| n.commitment).collect(),
                    )
                    .root()
                });
            historical_epochs.push(ArchivedEpochSnapshot {
                epoch,
                root,
                notes: ep_notes.clone(),
            });
        }
        let custody_states: Vec<(Address, ContractCustodyState)> = self
            .custody_states
            .iter()
            .map(|(a, cs)| (*a, cs.clone()))
            .collect();
        let custody_buckets: Vec<(Address, ReservedBucket)> = self
            .custody_buckets
            .iter()
            .map(|((a, _), b)| (*a, b.clone()))
            .collect();
        let custody_notes: Vec<CustodyNoteRecord> = self.custody_notes.values().cloned().collect();
        let spent_custody_notes: Vec<[u8; 32]> = self.spent_custody_notes.iter().copied().collect();
        FullStateSnapshot {
            accounts,
            storage,
            code,
            nullifiers,
            notes,
            known_note_roots,
            meta: self.meta.clone(),
            sponsor_budgets,
            sponsor_used_nonces,
            sponsor_budget_epochs,
            historical_epochs,
            custody_states,
            custody_buckets,
            custody_notes,
            spent_custody_notes,
        }
    }

    /// Appends any newly-added `self.notes` entries into `self.cached_notes_manifest` in `O(delta)`
    /// (zero re-hashing of existing notes!), resetting automatically on epoch rollover/import.
    fn sync_notes_manifest_cache(&self) -> std::sync::MutexGuard<'_, (u64, usize, Vec<u8>)> {
        let mut cache = self.cached_notes_manifest.lock().unwrap();
        let epoch = self.meta.note_tree_epoch;
        if cache.0 != epoch || cache.1 > self.notes.len() {
            cache.0 = epoch;
            cache.1 = 0;
            cache.2.clear();
            cache.2.reserve(self.notes.len() * 72);
        }
        if cache.1 < self.notes.len() {
            let add = self.notes.len() - cache.1;
            cache.2.reserve(add * 72);
            for rec in &self.notes[cache.1..] {
                cache.2.extend_from_slice(&rec.leaf_index.to_le_bytes());
                cache.2.extend_from_slice(&rec.commitment);
                cache.2.extend_from_slice(&hash_encrypted_note(&rec.encrypted_note));
            }
            cache.1 = self.notes.len();
        }
        cache
    }

    /// Computes the exact same `b"fort:snap:manifest:v2:"` digest as `FullStateSnapshot::compute_manifest_hash`
    /// directly in-place using incremental `cached_notes_manifest` + streaming SHA3-256 (`[C-H10]`).
    fn compute_manifest_hash_in_place(&self) -> [u8; 32] {
        use sha3::{Digest, Sha3_256};
        let mut hasher = Sha3_256::new();
        hasher.update(b"fort:snap:manifest:v2:");
        hasher.update(self.roots.state_root);
        hasher.update(self.roots.accounts_root);
        hasher.update(self.roots.note_root);
        hasher.update(self.roots.nullifier_root);

        // `self.code` is already a BTreeMap sorted by `code_hash`!
        hasher.update((self.code.len() as u32).to_le_bytes());
        for (h, bytes) in &self.code {
            hasher.update(h);
            hasher.update(sha3_256(bytes));
        }

        hasher.update((self.notes.len() as u32).to_le_bytes());
        {
            let cache = self.sync_notes_manifest_cache();
            hasher.update(&cache.2);
        }

        let mut buf = Vec::with_capacity(512);
        buf.extend_from_slice(&(self.note_root_history.len() as u32).to_le_bytes());
        for r in &self.note_root_history {
            buf.extend_from_slice(r);
        }

        buf.extend_from_slice(&self.meta.commitment());

        if !self.sponsor_budgets.is_empty()
            || !self.sponsor_used_nonces.is_empty()
            || !self.sponsor_budget_epochs.is_empty()
        {
            buf.extend_from_slice(b"fort:snap:sponsors:v1:");
            buf.extend_from_slice(&(self.sponsor_budgets.len() as u32).to_le_bytes());
            for b in self.sponsor_budgets.values() {
                buf.extend_from_slice(&b.sponsor_id);
                buf.extend_from_slice(&b.remaining_budget.to_le_bytes());
                buf.extend_from_slice(&b.max_fee_per_tx.to_le_bytes());
                buf.extend_from_slice(&b.max_spend_per_epoch.to_le_bytes());
                buf.extend_from_slice(&b.epoch_spent.to_le_bytes());
            }
            buf.extend_from_slice(&(self.sponsor_used_nonces.len() as u32).to_le_bytes());
            for (id, nonce) in &self.sponsor_used_nonces {
                buf.extend_from_slice(id);
                buf.extend_from_slice(&nonce.to_le_bytes());
            }
            buf.extend_from_slice(&(self.sponsor_budget_epochs.len() as u32).to_le_bytes());
            for (id, ep) in &self.sponsor_budget_epochs {
                buf.extend_from_slice(id);
                buf.extend_from_slice(&ep.to_le_bytes());
            }
        }
        if !self.cached_historical_epoch_digests.is_empty() {
            buf.extend_from_slice(b"fort:snap:hist-epochs:v1:");
            buf.extend_from_slice(&(self.cached_historical_epoch_digests.len() as u32).to_le_bytes());
            for (&epoch, &(root, item_digest)) in &self.cached_historical_epoch_digests {
                buf.extend_from_slice(&epoch.to_le_bytes());
                buf.extend_from_slice(&root);
                buf.extend_from_slice(&item_digest);
            }
        }
        if let Some(cr) = compute_custody_commitment(&self.custody_states, &self.custody_buckets) {
            buf.extend_from_slice(b"fort:snap:custody:v1:");
            buf.extend_from_slice(&cr);
        }
        if let Some(mr) =
            compute_custody_notes_commitment(&self.custody_notes, &self.spent_custody_notes)
        {
            buf.extend_from_slice(b"fort:snap:modeb:v1:");
            buf.extend_from_slice(&mr);
        }
        hasher.update(&buf);
        hasher.finalize().into()
    }

    /// Computes the exact post-commit `manifest_hash` for `batch` WITHOUT mutating `self`
    /// or cloning accounts/storage/tries (`v0.6.0` BFT Commit-vote `StateCheckpoint` binding, `[C-H10]`).
    /// Delegates to streaming `preview_chained_batch_manifest_hash_in_place` to avoid copying `cached_notes_manifest` (`[HIGH-03]`).
    fn preview_batch_manifest_hash_in_place(
        &self,
        batch: &StateWriteBatch,
        preview_roots: &StateRoots,
    ) -> [u8; 32] {
        self.preview_chained_batch_manifest_hash_in_place(&[], batch, preview_roots)
    }

    /// Chained HotStuff (`v0.8.3`): streaming `b"fort:snap:manifest:v2:"` computation for `batch`
    /// layered on top of 0..=K uncommitted `ancestors`, producing the exact bit-for-bit manifest hash
    /// of committing `ancestors[0]..ancestors[k-1]` followed by `batch` sequentially.
    fn preview_chained_batch_manifest_hash_in_place(
        &self,
        ancestors: &[(&StateWriteBatch, StateRoots)],
        batch: &StateWriteBatch,
        preview_roots: &StateRoots,
    ) -> [u8; 32] {
        use sha3::{Digest, Sha3_256};
        let mut hasher = Sha3_256::new();
        hasher.update(b"fort:snap:manifest:v2:");
        hasher.update(preview_roots.state_root);
        hasher.update(preview_roots.accounts_root);
        hasher.update(preview_roots.note_root);
        hasher.update(preview_roots.nullifier_root);

        let any_code = ancestors.iter().any(|(b, _)| !b.code.is_empty()) || !batch.code.is_empty();
        if !any_code {
            hasher.update((self.code.len() as u32).to_le_bytes());
            for (h, bytes) in &self.code {
                hasher.update(h);
                hasher.update(sha3_256(bytes));
            }
        } else {
            let mut merged_code: BTreeMap<[u8; 32], &[u8]> = self
                .code
                .iter()
                .map(|(h, b)| (*h, b.as_slice()))
                .collect();
            for (anc, _) in ancestors {
                for (h, b) in &anc.code {
                    merged_code.insert(*h, b.as_slice());
                }
            }
            for (h, b) in &batch.code {
                merged_code.insert(*h, b.as_slice());
            }
            hasher.update((merged_code.len() as u32).to_le_bytes());
            for (h, bytes) in &merged_code {
                hasher.update(h);
                hasher.update(sha3_256(bytes));
            }
        }

        let cap = self
            .note_tree_epoch_capacity
            .clamp(1, 1u64 << NOTE_TREE_DEPTH);
        let total_added_notes: usize = ancestors
            .iter()
            .map(|(b, _)| b.new_notes.len())
            .sum::<usize>()
            + batch.new_notes.len();
        let will_rollover = total_added_notes > 0
            && ((self.note_tree.len() as u64).saturating_add(total_added_notes as u64) > cap
                || (self.note_tree.len() as u64) >= cap);

        let mut sim_meta = batch.meta.clone().unwrap_or_else(|| {
            ancestors
                .iter()
                .rev()
                .find_map(|(b, _)| b.meta.clone())
                .unwrap_or_else(|| self.meta.clone())
        });
        if self.meta.note_tree_epoch > sim_meta.note_tree_epoch {
            sim_meta.note_tree_epoch = self.meta.note_tree_epoch;
        }
        for r in &self.meta.retained_epoch_note_roots {
            if !sim_meta.retained_epoch_note_roots.contains(r) {
                sim_meta.retained_epoch_note_roots.push(*r);
            }
        }

        let mut sim_root_history = self.note_root_history.clone();
        let mut sim_known_roots = self.known_note_roots.clone();
        let mut record_root = |r: [u8; 32]| {
            if sim_known_roots.insert(r) {
                sim_root_history.push_back(r);
                while sim_root_history.len() > MAX_RETAINED_NOTE_ROOTS {
                    if let Some(ev) = sim_root_history.pop_front() {
                        sim_known_roots.remove(&ev);
                    }
                }
            }
        };

        let mut new_rollover_digests: Vec<(u64, [u8; 32], [u8; 32])> = Vec::new();
        if !will_rollover {
            let total_notes = self.notes.len() + total_added_notes;
            hasher.update((total_notes as u32).to_le_bytes());
            {
                let cache = self.sync_notes_manifest_cache();
                hasher.update(&cache.2);
            }
            let mut cur_idx = self.note_tree.len() as u64;
            for (anc, anc_roots) in ancestors {
                for (cm, enc) in &anc.new_notes {
                    hasher.update(cur_idx.to_le_bytes());
                    hasher.update(cm);
                    hasher.update(hash_encrypted_note(enc));
                    cur_idx += 1;
                }
                record_root(anc_roots.note_root);
            }
            for (cm, enc) in &batch.new_notes {
                hasher.update(cur_idx.to_le_bytes());
                hasher.update(cm);
                hasher.update(hash_encrypted_note(enc));
                cur_idx += 1;
            }
        } else {
            // `[CRIT-02]` Zero-clone rollover manifest preview: stream the existing active epoch's
            // packed 72-byte `cached_notes_manifest` instead of cloning `self.notes` (~1.57 GiB)!
            let mut sim_tree = self.note_tree.clone();
            let mut first_rollover_done = false;
            let mut sim_notes: Vec<ShieldedNoteRecord> = Vec::new();
            let mut sim_epoch = self.meta.note_tree_epoch;
            let all_batches = ancestors
                .iter()
                .map(|(b, _)| *b)
                .chain(std::iter::once(batch));
            for b in all_batches {
                for (cm, enc) in &b.new_notes {
                    if (sim_tree.len() as u64) >= cap {
                        let archived_root = sim_tree.root();
                        let leaf_count = sim_tree.len();
                        if !sim_meta.retained_epoch_note_roots.contains(&archived_root) {
                            sim_meta.retained_epoch_note_roots.push(archived_root);
                        }
                        record_root(archived_root);
                        let archived_notes = std::mem::take(&mut sim_notes);
                        let item_digest = if !first_rollover_done {
                            first_rollover_done = true;
                            let cache = self.sync_notes_manifest_cache();
                            compute_archived_epoch_digest_from_packed(
                                sim_epoch,
                                &archived_root,
                                leaf_count,
                                &cache.2,
                                &archived_notes,
                            )
                        } else {
                            compute_archived_epoch_digest(sim_epoch, &archived_root, &archived_notes)
                        };
                        sim_tree = NoteCommitmentTree::default();
                        new_rollover_digests.push((sim_epoch, archived_root, item_digest));
                        sim_epoch = sim_epoch.saturating_add(1);
                        record_root(sim_tree.root());
                    }
                    let leaf_index = sim_tree.append(*cm);
                    sim_notes.push(ShieldedNoteRecord {
                        leaf_index,
                        commitment: *cm,
                        encrypted_note: enc.clone(),
                    });
                }
                record_root(sim_tree.root());
            }
            if sim_epoch > sim_meta.note_tree_epoch {
                sim_meta.note_tree_epoch = sim_epoch;
            }
            hasher.update((sim_notes.len() as u32).to_le_bytes());
            for rec in &sim_notes {
                hasher.update(rec.leaf_index.to_le_bytes());
                hasher.update(rec.commitment);
                hasher.update(hash_encrypted_note(&rec.encrypted_note));
            }
        }

        record_root(preview_roots.note_root);
        let mut buf = Vec::with_capacity(512);
        buf.extend_from_slice(&(sim_root_history.len() as u32).to_le_bytes());
        for r in &sim_root_history {
            buf.extend_from_slice(r);
        }
        buf.extend_from_slice(&sim_meta.commitment());

        let has_sponsors = !self.sponsor_budgets.is_empty()
            || !self.sponsor_used_nonces.is_empty()
            || !self.sponsor_budget_epochs.is_empty()
            || ancestors.iter().any(|(b, _)| {
                !b.sponsor_updates.is_empty()
                    || !b.sponsor_nonces.is_empty()
                    || !b.sponsor_epoch_updates.is_empty()
            })
            || !batch.sponsor_updates.is_empty()
            || !batch.sponsor_nonces.is_empty()
            || !batch.sponsor_epoch_updates.is_empty();
        if has_sponsors {
            let mut sb = self.sponsor_budgets.clone();
            let mut sn = self.sponsor_used_nonces.clone();
            let mut se = self.sponsor_budget_epochs.clone();
            for b in ancestors.iter().map(|(b, _)| *b).chain(std::iter::once(batch)) {
                for (id, bud) in &b.sponsor_updates {
                    sb.insert(*id, bud.clone());
                }
                for &(id, nonce) in &b.sponsor_nonces {
                    sn.insert((id, nonce));
                }
                for (id, ep) in &b.sponsor_epoch_updates {
                    se.insert(*id, *ep);
                }
            }
            buf.extend_from_slice(b"fort:snap:sponsors:v1:");
            buf.extend_from_slice(&(sb.len() as u32).to_le_bytes());
            for b in sb.values() {
                buf.extend_from_slice(&b.sponsor_id);
                buf.extend_from_slice(&b.remaining_budget.to_le_bytes());
                buf.extend_from_slice(&b.max_fee_per_tx.to_le_bytes());
                buf.extend_from_slice(&b.max_spend_per_epoch.to_le_bytes());
                buf.extend_from_slice(&b.epoch_spent.to_le_bytes());
            }
            buf.extend_from_slice(&(sn.len() as u32).to_le_bytes());
            for (id, nonce) in &sn {
                buf.extend_from_slice(id);
                buf.extend_from_slice(&nonce.to_le_bytes());
            }
            buf.extend_from_slice(&(se.len() as u32).to_le_bytes());
            for (id, ep) in &se {
                buf.extend_from_slice(id);
                buf.extend_from_slice(&ep.to_le_bytes());
            }
        }

        if !self.cached_historical_epoch_digests.is_empty() || !new_rollover_digests.is_empty() {
            let mut merged_digests = self.cached_historical_epoch_digests.clone();
            for &(epoch, root, item_digest) in &new_rollover_digests {
                merged_digests.insert(epoch, (root, item_digest));
            }
            buf.extend_from_slice(b"fort:snap:hist-epochs:v1:");
            buf.extend_from_slice(&(merged_digests.len() as u32).to_le_bytes());
            for (&epoch, &(root, item_digest)) in &merged_digests {
                buf.extend_from_slice(&epoch.to_le_bytes());
                buf.extend_from_slice(&root);
                buf.extend_from_slice(&item_digest);
            }
        }

        let has_custody = !self.custody_states.is_empty()
            || !self.custody_buckets.is_empty()
            || ancestors
                .iter()
                .any(|(b, _)| !b.custody_updates.is_empty() || !b.bucket_updates.is_empty())
            || !batch.custody_updates.is_empty()
            || !batch.bucket_updates.is_empty();
        if has_custody {
            let mut cs = self.custody_states.clone();
            let mut cb = self.custody_buckets.clone();
            for b in ancestors.iter().map(|(b, _)| *b).chain(std::iter::once(batch)) {
                for (addr, st) in &b.custody_updates {
                    cs.insert(*addr, st.clone());
                }
                for (k, bkt) in &b.bucket_updates {
                    cb.insert(*k, bkt.clone());
                }
            }
            if let Some(cr) = compute_custody_commitment(&cs, &cb) {
                buf.extend_from_slice(b"fort:snap:custody:v1:");
                buf.extend_from_slice(&cr);
            }
        }

        let has_mode_b = !self.custody_notes.is_empty()
            || !self.spent_custody_notes.is_empty()
            || ancestors.iter().any(|(b, _)| {
                !b.custody_note_updates.is_empty() || !b.spent_custody_notes.is_empty()
            })
            || !batch.custody_note_updates.is_empty()
            || !batch.spent_custody_notes.is_empty();
        if has_mode_b {
            let mut cn = self.custody_notes.clone();
            let mut sp = self.spent_custody_notes.clone();
            for b in ancestors.iter().map(|(b, _)| *b).chain(std::iter::once(batch)) {
                for (k, v) in &b.custody_note_updates {
                    match v {
                        Some(rec) => {
                            cn.insert(*k, rec.clone());
                        }
                        None => {
                            cn.remove(k);
                        }
                    }
                }
                for cm in &b.spent_custody_notes {
                    sp.insert(*cm);
                }
            }
            if let Some(mr) = compute_custody_notes_commitment(&cn, &sp) {
                buf.extend_from_slice(b"fort:snap:modeb:v1:");
                buf.extend_from_slice(&mr);
            }
        }
        hasher.update(&buf);
        hasher.finalize().into()
    }

    fn record_note_root(&mut self, root: [u8; 32]) {
        if self.known_note_roots.insert(root) {
            self.note_root_history.push_back(root);
            while self.note_root_history.len() > MAX_RETAINED_NOTE_ROOTS {
                if let Some(evicted) = self.note_root_history.pop_front() {
                    self.known_note_roots.remove(&evicted);
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_batch_incremental_with_base(
        &mut self,
        batch: &StateWriteBatch,
        retain_historical_in_ram: bool,
        base_note_tree: Option<&NoteCommitmentTree>,
        base_nullifiers: Option<&BTreeSet<[u8; 32]>>,
        build_note_records: bool,
        smt_loader: Option<&dyn SmtPageLoader>,
        sql_rollover_packed_prefix: Option<&[u8]>,
    ) -> Result<AppliedBatchOutput> {
        let mut dirty_accounts: BTreeSet<Address> = BTreeSet::new();

        for (addr, acct) in &batch.accounts {
            let prev_storage_root = self
                .storage_tries
                .get(addr)
                .map(|t| t.root())
                .unwrap_or([0u8; 32]);
            let mut updated = acct.clone();
            updated.storage_root = prev_storage_root;
            self.accounts.insert(*addr, updated);
            dirty_accounts.insert(*addr);
        }

        for ((contract, key), val) in &batch.storage {
            let contract_kv = self.storage.entry(*contract).or_default();
            let contract_trie = self.storage_tries.entry(*contract).or_default();
            match val {
                Some(bytes) => {
                    contract_kv.insert(key.clone(), bytes.clone());
                    contract_trie.insert_kv(key, bytes);
                }
                None => {
                    contract_kv.remove(key);
                    contract_trie.remove_kv(key);
                }
            }
            dirty_accounts.insert(*contract);
        }

        for (h, bytes) in &batch.code {
            self.code.insert(*h, bytes.clone());
        }

        let present_val = smt_value_hash(&[1u8]);
        let reused_nf_trie = batch.precomputed_transition.as_ref().and_then(|pt| {
            if pt.base_nullifier_root == self.nullifier_trie.root()
                && pt.nullifiers_len == batch.nullifiers.len()
            {
                Some(pt.updated_nullifier_trie.clone())
            } else {
                None
            }
        });
        if let Some(trie) = reused_nf_trie {
            self.nullifier_trie = trie;
            // `[C-04]` When applying in-place to `MemoryStateProvider::commit_batch` (`base_nullifiers.is_none()`),
            // we MUST still record all spent nullifiers in `self.nullifiers` so `has_nullifier` and
            // `export_snapshot` stay 100% consistent!
            if base_nullifiers.is_none() && !self.paged_nullifiers {
                self.nullifiers.extend(batch.nullifiers.iter().copied());
            }
        } else {
            let mut new_nfs: Vec<([u8; 32], [u8; 32])> = Vec::with_capacity(batch.nullifiers.len());
            for nf in &batch.nullifiers {
                let already = base_nullifiers.map_or(false, |b| b.contains(nf));
                if self.paged_nullifiers {
                    if !already {
                        new_nfs.push((*nf, present_val));
                    }
                } else if !already && self.nullifiers.insert(*nf) {
                    new_nfs.push((*nf, present_val));
                }
            }
            if !new_nfs.is_empty() {
                self.nullifier_trie
                    .insert_batch_hashed_paged(new_nfs, smt_loader)?;
            }
        }

        let cap = self
            .note_tree_epoch_capacity
            .clamp(1, 1u64 << NOTE_TREE_DEPTH);
        for (id, b) in &batch.sponsor_updates {
            self.sponsor_budgets.insert(*id, b.clone());
        }
        for &(id, nonce) in &batch.sponsor_nonces {
            self.sponsor_used_nonces.insert((id, nonce));
        }
        for (id, ep) in &batch.sponsor_epoch_updates {
            self.sponsor_budget_epochs.insert(*id, *ep);
        }
        for (addr, cs) in &batch.custody_updates {
            self.custody_states.insert(*addr, cs.clone());
        }
        for (k, b) in &batch.bucket_updates {
            self.custody_buckets.insert(*k, b.clone());
        }
        for (k, v) in &batch.custody_note_updates {
            match v {
                Some(rec) => {
                    self.custody_notes.insert(*k, rec.clone());
                }
                None => {
                    self.custody_notes.remove(k);
                }
            }
        }
        for cm in &batch.spent_custody_notes {
            self.spent_custody_notes.insert(*cm);
        }
        let mut rollovers: Vec<ArchivedEpochRollover> = Vec::new();
        let mut appended_active_notes: Vec<ShieldedNoteRecord> = Vec::new();
        let note_root = if let Some(base_tree) = base_note_tree {
            if build_note_records {
                let start_leaf = base_tree.len() as u64;
                appended_active_notes.reserve(batch.new_notes.len());
                for (offset, (cm, enc)) in batch.new_notes.iter().enumerate() {
                    appended_active_notes.push(ShieldedNoteRecord {
                        leaf_index: start_leaf + offset as u64,
                        commitment: *cm,
                        encrypted_note: enc.clone(),
                    });
                }
            }
            let reused_note_root = batch.precomputed_transition.as_ref().and_then(|pt| {
                if pt.base_note_root == base_tree.root()
                    && pt.base_note_len == base_tree.len()
                    && pt.new_notes_len == batch.new_notes.len()
                {
                    Some(pt.updated_note_root)
                } else {
                    None
                }
            });
            if let Some(r) = reused_note_root {
                r
            } else {
                let cms: Vec<[u8; 32]> = batch.new_notes.iter().map(|(cm, _)| *cm).collect();
                base_tree.preview_root_with_appends(&cms)
            }
        } else {
            if batch.new_notes.len() >= 64
                && (self.note_tree.len() as u64).saturating_add(batch.new_notes.len() as u64) <= cap
            {
                let cms: Vec<[u8; 32]> = batch.new_notes.iter().map(|(cm, _)| *cm).collect();
                let start_leaf = self.note_tree.append_bulk(&cms);
                self.notes.reserve(batch.new_notes.len());
                appended_active_notes.reserve(batch.new_notes.len());
                for (offset, (cm, enc)) in batch.new_notes.iter().enumerate() {
                    let rec = ShieldedNoteRecord {
                        leaf_index: start_leaf + offset as u64,
                        commitment: *cm,
                        encrypted_note: enc.clone(),
                    };
                    self.notes.push(rec.clone());
                    appended_active_notes.push(rec);
                }
            } else {
                let mut sql_prefix_opt = sql_rollover_packed_prefix;
                for (cm, enc) in &batch.new_notes {
                    // Deterministic automatic note-tree epoch rollover when active tree reaches capacity (`[A07]`)!
                    if (self.note_tree.len() as u64) >= cap {
                        let archived_epoch = self.meta.note_tree_epoch;
                        let archived_root = self.note_tree.root();
                        let leaf_count = self.note_tree.len() as u64;
                        let internal_levels = self.note_tree.levels()[1..].to_vec();
                        if !self.meta.retained_epoch_note_roots.contains(&archived_root) {
                            self.meta.retained_epoch_note_roots.push(archived_root);
                        }
                        self.record_note_root(archived_root);
                        let archived_notes = std::mem::take(&mut self.notes);
                        let archived_tree =
                            std::mem::replace(&mut self.note_tree, NoteCommitmentTree::default());
                        let (epoch_digest, sql_migrated) = if let Some(prefix) = sql_prefix_opt.take() {
                            (
                                compute_archived_epoch_digest_from_packed(
                                    archived_epoch,
                                    &archived_root,
                                    leaf_count as usize,
                                    prefix,
                                    &archived_notes,
                                ),
                                true,
                            )
                        } else {
                            (
                                compute_archived_epoch_digest(
                                    archived_epoch,
                                    &archived_root,
                                    &archived_notes,
                                ),
                                false,
                            )
                        };
                        self.cached_historical_epoch_digests
                            .insert(archived_epoch, (archived_root, epoch_digest));
                        if retain_historical_in_ram {
                            self.historical_epoch_notes
                                .insert(archived_epoch, archived_notes.clone());
                            self.historical_epoch_trees
                                .insert(archived_epoch, archived_tree);
                        }
                        rollovers.push(ArchivedEpochRollover {
                            epoch: archived_epoch,
                            root: archived_root,
                            leaf_count,
                            epoch_digest,
                            sql_migrated_from_active: sql_migrated,
                            notes: archived_notes,
                            internal_levels,
                        });
                        self.meta.note_tree_epoch = self.meta.note_tree_epoch.saturating_add(1);
                        let fresh_root = self.note_tree.root();
                        self.record_note_root(fresh_root);
                        appended_active_notes.clear();
                    }
                    let leaf_index = self.note_tree.append(*cm);
                    let rec = ShieldedNoteRecord {
                        leaf_index,
                        commitment: *cm,
                        encrypted_note: enc.clone(),
                    };
                    self.notes.push(rec.clone());
                    appended_active_notes.push(rec);
                }
            }
            self.note_tree.root()
        };

        let mut updated_accounts = Vec::with_capacity(dirty_accounts.len());
        for addr in dirty_accounts {
            let sroot = self
                .storage_tries
                .get(&addr)
                .map(|t| t.root())
                .unwrap_or([0u8; 32]);
            let acct = self.accounts.entry(addr).or_default();
            acct.storage_root = sroot;
            let commitment = acct.commitment();
            updated_accounts.push((addr, acct.clone()));
            self.accounts_trie
                .insert_hashed(smt_key_hash(addr.as_bytes()), commitment);
        }

        let accounts_root = self.accounts_trie.root();
        self.record_note_root(note_root);
        let nullifier_root = self.nullifier_trie.root();
        let base_state_root = compute_unified_state_root(&accounts_root, &note_root, &nullifier_root);
        let state_root = fold_custody_notes_into_state_root(
            fold_custody_into_state_root(
                base_state_root,
                compute_custody_commitment(&self.custody_states, &self.custody_buckets),
            ),
            compute_custody_notes_commitment(&self.custody_notes, &self.spent_custody_notes),
        );

        self.roots = StateRoots {
            state_root,
            accounts_root,
            note_root,
            nullifier_root,
        };
        if let Some(ref m) = batch.meta {
            let mut merged = m.clone();
            // Preserve automatic epoch rollover state produced during this batch (`[A07]`)!
            if self.meta.note_tree_epoch > merged.note_tree_epoch {
                merged.note_tree_epoch = self.meta.note_tree_epoch;
            }
            for r in &self.meta.retained_epoch_note_roots {
                if !merged.retained_epoch_note_roots.contains(r) {
                    merged.retained_epoch_note_roots.push(*r);
                }
            }
            self.meta = merged;
        }
        Ok(AppliedBatchOutput {
            roots: self.roots,
            updated_accounts,
            rollovers,
            appended_active_notes,
        })
    }

    fn apply_batch_incremental(
        &mut self,
        batch: &StateWriteBatch,
        retain_historical_in_ram: bool,
    ) -> Result<AppliedBatchOutput> {
        self.apply_batch_incremental_with_base(
            batch,
            retain_historical_in_ram,
            None,
            None,
            true,
            None,
            None,
        )
    }

    /// Validates every field of `snapshot` into an isolated `MemoryStateInner` BEFORE any swap (`[P0-04]`).
    fn build_and_verify_snapshot(
        snapshot: &FullStateSnapshot,
        expected_roots: StateRoots,
        expected_manifest_hash: Option<[u8; 32]>,
    ) -> Result<(Self, StateRoots)> {
        // 1. Verify every code blob's SHA3-256 hash matches its declared key (no code tampering!).
        let mut next = MemoryStateInner::default();
        for (declared_hash, bytes) in &snapshot.code {
            let actual_hash = sha3_256(bytes);
            if actual_hash != *declared_hash {
                bail!(
                    "snapshot code blob hash mismatch: key {} != actual sha3_256 {}",
                    hex::encode(declared_hash),
                    hex::encode(actual_hash)
                );
            }
            if next.code.insert(*declared_hash, bytes.clone()).is_some() {
                bail!(
                    "duplicate code hash {} in snapshot",
                    hex::encode(declared_hash)
                );
            }
        }

        // 2. Load accounts and ensure every referenced `code_hash` is present & verified in `code`.
        for (addr, acct) in &snapshot.accounts {
            if let Some(ch) = acct.code_hash {
                if !next.code.contains_key(&ch) {
                    bail!(
                        "snapshot account {} references missing code_hash {}",
                        addr.to_bech32m(),
                        hex::encode(ch)
                    );
                }
            }
            if next.accounts.insert(*addr, acct.clone()).is_some() {
                bail!("duplicate account {} in snapshot", addr.to_bech32m());
            }
        }

        // 3. Load storage & rebuild per-contract SMTs (reject duplicate `(addr, key)` entries `[VM-H02]`).
        for (addr, k, v) in &snapshot.storage {
            if next
                .storage
                .entry(*addr)
                .or_default()
                .insert(k.clone(), v.clone())
                .is_some()
            {
                bail!(
                    "duplicate storage entry ({}, 0x{}) in snapshot",
                    addr.to_bech32m(),
                    hex::encode(k)
                );
            }
            next.storage_tries.entry(*addr).or_default().insert_kv(k, v);
        }

        // 4. Load nullifiers & rebuild nullifier SMT in parallel (reject duplicate nullifiers `[VM-H02]`).
        let present = smt_value_hash(&[1u8]);
        let mut nf_entries: Vec<([u8; 32], [u8; 32])> = Vec::with_capacity(snapshot.nullifiers.len());
        for nf in &snapshot.nullifiers {
            if !next.nullifiers.insert(*nf) {
                bail!("duplicate nullifier {} in snapshot", hex::encode(nf));
            }
            nf_entries.push((*nf, present));
        }
        next.nullifier_trie.insert_batch_hashed(nf_entries);

        // 5. Verify notes are strictly ordered `0..N`, bounded by depth-20 capacity, with zero gaps or duplicates!
        if snapshot.notes.len() > (1usize << NOTE_TREE_DEPTH) {
            bail!(
                "snapshot notes length {} exceeds note tree capacity {}",
                snapshot.notes.len(),
                1usize << NOTE_TREE_DEPTH
            );
        }
        let mut leaves = Vec::with_capacity(snapshot.notes.len());
        for (expected_idx, rec) in snapshot.notes.iter().enumerate() {
            if rec.leaf_index != expected_idx as u64 {
                bail!(
                    "snapshot note order invalid at position {expected_idx}: got leaf_index {}",
                    rec.leaf_index
                );
            }
            leaves.push(rec.commitment);
        }
        next.note_tree = NoteCommitmentTree::from_leaves(leaves);
        next.notes = snapshot.notes.clone();

        // 6. Verify historical note-root window is bounded, non-empty, and terminates at current `note_root`.
        let note_root = next.note_tree.root();
        if snapshot.known_note_roots.len() > MAX_RETAINED_NOTE_ROOTS {
            bail!(
                "snapshot known_note_roots length {} exceeds cap {}",
                snapshot.known_note_roots.len(),
                MAX_RETAINED_NOTE_ROOTS
            );
        }
        if !snapshot.known_note_roots.is_empty()
            && snapshot.known_note_roots.last().copied() != Some(note_root)
        {
            bail!(
                "snapshot historical note-root sequence does not end at computed note_root {}",
                hex::encode(note_root)
            );
        }
        for r in &snapshot.known_note_roots {
            next.record_note_root(*r);
        }
        next.record_note_root(note_root);

        // 7. Recompute per-account storage roots & global accounts SMT.
        let mut all_addrs: BTreeSet<Address> = next.accounts.keys().copied().collect();
        for addr in next.storage_tries.keys() {
            all_addrs.insert(*addr);
        }
        for addr in all_addrs {
            let sroot = next
                .storage_tries
                .get(&addr)
                .map(|t| t.root())
                .unwrap_or([0u8; 32]);
            let acct = next.accounts.entry(addr).or_default();
            acct.storage_root = sroot;
            let cm = acct.commitment();
            next.accounts_trie
                .insert_hashed(smt_key_hash(addr.as_bytes()), cm);
        }

        let accounts_root = next.accounts_trie.root();
        let nullifier_root = next.nullifier_trie.root();
        // Restore & validate authenticated FIP-115 custody records BEFORE computing state_root (`v0.7.0`).
        for (addr, cs) in &snapshot.custody_states {
            if next.custody_states.insert(*addr, cs.clone()).is_some() {
                bail!("duplicate custody_state {} in snapshot", addr.to_bech32m());
            }
        }
        for (addr, b) in &snapshot.custody_buckets {
            if next
                .custody_buckets
                .insert((*addr, b.bucket_id), b.clone())
                .is_some()
            {
                bail!(
                    "duplicate custody_bucket ({}, {}) in snapshot",
                    addr.to_bech32m(),
                    hex::encode(b.bucket_id)
                );
            }
        }
        validate_custody_snapshot_invariants(&next.custody_states, &next.custody_buckets)?;
        for (addr, cs) in &next.custody_states {
            let acct_bal = next.accounts.get(addr).map(|a| a.balance).unwrap_or(0);
            if acct_bal != cs.custody_balance {
                bail!(
                    "snapshot custody_balance ({}) != Account.balance ({acct_bal}) for {}",
                    cs.custody_balance,
                    addr.to_bech32m()
                );
            }
        }
        for rec in &snapshot.custody_notes {
            if next
                .custody_notes
                .insert((rec.contract, rec.note_cm), rec.clone())
                .is_some()
            {
                bail!(
                    "duplicate custody_note ({}, {}) in snapshot",
                    rec.contract.to_bech32m(),
                    hex::encode(rec.note_cm)
                );
            }
        }
        for cm in &snapshot.spent_custody_notes {
            if !next.spent_custody_notes.insert(*cm) {
                bail!("duplicate spent_custody_note {} in snapshot", hex::encode(cm));
            }
        }
        validate_custody_notes_snapshot_invariants(&next.custody_notes, &next.spent_custody_notes)?;
        let base_state_root = compute_unified_state_root(&accounts_root, &note_root, &nullifier_root);
        let state_root = fold_custody_notes_into_state_root(
            fold_custody_into_state_root(
                base_state_root,
                compute_custody_commitment(&next.custody_states, &next.custody_buckets),
            ),
            compute_custody_notes_commitment(&next.custody_notes, &next.spent_custody_notes),
        );
        let computed = StateRoots {
            state_root,
            accounts_root,
            note_root,
            nullifier_root,
        };

        if computed != expected_roots {
            bail!(
                "state snapshot verification failed: computed state_root {} != expected {}",
                hex::encode(computed.state_root),
                hex::encode(expected_roots.state_root)
            );
        }

        // 8. Verify immutable snapshot manifest hash (binds code, encrypted notes, note-root history & fee/chain meta!).
        if let Some(expected_manifest) = expected_manifest_hash {
            let computed_manifest = snapshot.compute_manifest_hash(&computed);
            if computed_manifest != expected_manifest {
                bail!(
                    "snapshot manifest hash mismatch: computed {} != checkpoint {}",
                    hex::encode(computed_manifest),
                    hex::encode(expected_manifest)
                );
            }
        } else {
            // [C-M6] Legacy pre-manifest snapshots (without `expected_manifest_hash`) MUST NOT carry
            // unauthenticated V7+/V10+ extension state (sponsors, rolled-over epochs, BFT exclusions, or QC hashes).
            if snapshot.meta.note_tree_epoch > 0
                || !snapshot.meta.retained_epoch_note_roots.is_empty()
                || !snapshot.historical_epochs.is_empty()
                || !snapshot.meta.excluded_validators.is_empty()
                || snapshot.meta.last_bft_qc_statement_hash.is_some()
                || snapshot.meta.supply_snapshot.is_some()
                || !snapshot.sponsor_budgets.is_empty()
                || !snapshot.sponsor_used_nonces.is_empty()
                || !snapshot.sponsor_budget_epochs.is_empty()
                || !snapshot.custody_states.is_empty()
                || !snapshot.custody_buckets.is_empty()
                || !snapshot.custody_notes.is_empty()
                || !snapshot.spent_custody_notes.is_empty()
            {
                bail!(
                    "snapshot containing V7+/V10+ extension state requires verified expected_manifest_hash"
                );
            }
        }

        next.roots = computed;
        // Restore authenticated FIP-103 sponsor state from portable snapshot (`[A15]`).
        for b in &snapshot.sponsor_budgets {
            if next.sponsor_budgets.insert(b.sponsor_id, b.clone()).is_some() {
                bail!("duplicate sponsor_budget {} in snapshot", hex::encode(b.sponsor_id));
            }
        }
        for &(id, nonce) in &snapshot.sponsor_used_nonces {
            if !next.sponsor_used_nonces.insert((id, nonce)) {
                bail!("duplicate sponsor_used_nonce ({}, {}) in snapshot", hex::encode(id), nonce);
            }
        }
        for &(id, ep) in &snapshot.sponsor_budget_epochs {
            if next.sponsor_budget_epochs.insert(id, ep).is_some() {
                bail!("duplicate sponsor_budget_epoch {} in snapshot", hex::encode(id));
            }
        }
        // Verify and restore any archived historical note-tree epochs carried in `FORTSS01` snapshots (`v0.6.0`, `[C-H9]`).
        if !snapshot.historical_epochs.is_empty() {
            if snapshot.historical_epochs.len() as u64 != snapshot.meta.note_tree_epoch {
                bail!(
                    "snapshot historical_epochs count {} != meta.note_tree_epoch {}",
                    snapshot.historical_epochs.len(),
                    snapshot.meta.note_tree_epoch
                );
            }
        }
        for ep in &snapshot.historical_epochs {
            if ep.epoch >= snapshot.meta.note_tree_epoch {
                bail!(
                    "snapshot historical epoch {} is out of range for note_tree_epoch {}",
                    ep.epoch,
                    snapshot.meta.note_tree_epoch
                );
            }
            let _ = i64::try_from(ep.epoch)
                .map_err(|_| anyhow::anyhow!("snapshot historical epoch {} overflows i64", ep.epoch))?;
            if ep.notes.len() > (1usize << NOTE_TREE_DEPTH) {
                bail!(
                    "snapshot historical epoch {} notes length {} exceeds depth-{} capacity",
                    ep.epoch,
                    ep.notes.len(),
                    NOTE_TREE_DEPTH
                );
            }
            let mut ep_leaves = Vec::with_capacity(ep.notes.len());
            for (expected_idx, rec) in ep.notes.iter().enumerate() {
                if rec.leaf_index != expected_idx as u64 {
                    bail!(
                        "snapshot historical epoch {} note order invalid at {expected_idx}: got {}",
                        ep.epoch,
                        rec.leaf_index
                    );
                }
                ep_leaves.push(rec.commitment);
            }
            let ep_tree = NoteCommitmentTree::from_leaves_fast(ep_leaves);
            if ep_tree.root() != ep.root {
                bail!(
                    "snapshot historical epoch {} root mismatch: computed {} != declared {}",
                    ep.epoch,
                    hex::encode(ep_tree.root()),
                    hex::encode(ep.root)
                );
            }
            if !snapshot.meta.retained_epoch_note_roots.contains(&ep.root) {
                bail!(
                    "snapshot historical epoch {} root {} not present in meta.retained_epoch_note_roots",
                    ep.epoch,
                    hex::encode(ep.root)
                );
            }
            if next.historical_epoch_trees.insert(ep.epoch, ep_tree).is_some() {
                bail!("duplicate historical epoch {} in snapshot", ep.epoch);
            }
            let item_digest = compute_archived_epoch_digest(ep.epoch, &ep.root, &ep.notes);
            next.cached_historical_epoch_digests
                .insert(ep.epoch, (ep.root, item_digest));
            next.historical_epoch_notes.insert(ep.epoch, ep.notes.clone());
        }
        if !snapshot.historical_epochs.is_empty() {
            for expected_ep in 0..snapshot.meta.note_tree_epoch {
                if !next.historical_epoch_trees.contains_key(&expected_ep) {
                    bail!(
                        "snapshot historical_epochs missing required epoch {} (0..{})",
                        expected_ep,
                        snapshot.meta.note_tree_epoch
                    );
                }
            }
        }
        // Separate verified state from finality (`[P0-04]`): NEVER import untrusted `finalized_height`
        // or `finalized_block_hash` from a remote snapshot; local finality is set strictly afterward
        // from a locally verified `FinalityCertificate` + verified block history!
        let mut clean_meta = snapshot.meta.clone();
        clean_meta.finalized_height = 0;
        clean_meta.finalized_block_hash = [0u8; 32];
        clean_meta.signed_checkpoint_hashes.clear();
        clean_meta.history_synced_floor = if clean_meta.height > 0 {
            clean_meta.height + 1
        } else {
            0
        };
        next.meta = clean_meta;
        Ok((next, computed))
    }
}

/// Maximum recent block hashes cached in hot RAM by `SqliteStateProvider` (`[RPC-02]`).
/// Historical hashes beyond this window are served directly from SQLite `idx_blocks_hash` in O(log N).
const MAX_RAM_BLOCK_HASH_CACHE: usize = 4_096;

#[derive(Default)]
struct BlockHashIndexCache {
    map: BTreeMap<[u8; 32], u64>,
    order: Option<VecDeque<[u8; 32]>>,
    cap: usize,
}

impl BlockHashIndexCache {
    fn bounded(cap: usize) -> Self {
        Self {
            map: BTreeMap::new(),
            order: Some(VecDeque::with_capacity(cap.min(1024))),
            cap,
        }
    }

    fn insert(&mut self, hash: [u8; 32], height: u64) {
        let existed = self.map.insert(hash, height).is_some();
        if let Some(ref mut order) = self.order {
            if !existed {
                order.push_back(hash);
                while order.len() > self.cap {
                    if let Some(evicted) = order.pop_front() {
                        self.map.remove(&evicted);
                    }
                }
            }
        }
    }

    fn get(&self, hash: &[u8; 32]) -> Option<u64> {
        self.map.get(hash).copied()
    }
}

/// Fast in-memory `StateProvider` with `O(K log N)` incremental Sparse Merkle Tries (`[P-01]`).
#[derive(Clone)]
pub struct MemoryStateProvider {
    reconciled: Arc<RwLock<u64>>,
    inner: Arc<RwLock<MemoryStateInner>>,
    /// Dedicated lock for `block_hash -> height` lookups so block staging/commits never clone it (`[RPC-02]`).
    block_hash_index: Arc<RwLock<BlockHashIndexCache>>,
    /// Optional disk-backed SMT page loader attached by `SqliteStateProvider` (`[CRIT-01]`).
    smt_page_loader: Option<Arc<dyn SmtPageLoader>>,
}

impl Default for MemoryStateProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryStateProvider {
    pub fn new() -> Self {
        let mut inner = MemoryStateInner::default();
        let note_root = inner.note_tree.root();
        inner.record_note_root(note_root);
        inner.roots = StateRoots {
            state_root: compute_unified_state_root(&[0u8; 32], &note_root, &[0u8; 32]),
            accounts_root: [0u8; 32],
            note_root,
            nullifier_root: [0u8; 32],
        };
        Self {
            inner: Arc::new(RwLock::new(inner)),
            reconciled: Default::default(),
            block_hash_index: Arc::new(RwLock::new(BlockHashIndexCache::default())),
            smt_page_loader: None,
        }
    }

    fn set_smt_page_loader(&mut self, loader: Arc<dyn SmtPageLoader>) {
        self.smt_page_loader = Some(loader);
    }
}

impl StateProvider for MemoryStateProvider {
    fn get_account(&self, addr: &Address) -> Result<Option<Account>> {
        Ok(self.inner.read().unwrap().accounts.get(addr).cloned())
    }

    fn get_storage(&self, contract: &Address, key: &[u8]) -> Result<Option<Vec<u8>>> {
        Ok(self
            .inner
            .read()
            .unwrap()
            .storage
            .get(contract)
            .and_then(|m| m.get(key))
            .cloned())
    }

    fn get_code(&self, code_hash: &[u8; 32]) -> Result<Option<Vec<u8>>> {
        Ok(self.inner.read().unwrap().code.get(code_hash).cloned())
    }

    fn has_nullifier(&self, nullifier: &[u8; 32]) -> Result<bool> {
        Ok(self.inner.read().unwrap().nullifiers.contains(nullifier))
    }

    fn is_known_note_root(&self, root: &[u8; 32]) -> Result<bool> {
        let guard = self.inner.read().unwrap();
        Ok(guard.known_note_roots.contains(root)
            || guard.meta.retained_epoch_note_roots.contains(root))
    }

    fn note_merkle_path(&self, leaf_index: u64) -> Result<Option<NoteMerklePath>> {
        Ok(self.inner.read().unwrap().note_tree.merkle_path(leaf_index))
    }

    fn list_notes(&self, from_index: u64, limit: usize) -> Result<Vec<ShieldedNoteRecord>> {
        let guard = self.inner.read().unwrap();
        let Ok(start) = usize::try_from(from_index) else {
            return Ok(Vec::new());
        };
        if start >= guard.notes.len() {
            return Ok(Vec::new());
        }
        let end = start.saturating_add(limit).min(guard.notes.len());
        Ok(guard.notes[start..end].to_vec())
    }

    fn state_roots(&self) -> Result<StateRoots> {
        Ok(self.inner.read().unwrap().roots)
    }

    fn get_chain_meta(&self) -> Result<ChainMeta> {
        Ok(self.inner.read().unwrap().meta.clone())
    }

    fn commit_chain_meta(&self, meta: ChainMeta) -> Result<()> {
        self.inner.write().unwrap().meta = meta;
        Ok(())
    }

    fn persist_block_hash_index(&self, height: u64, block_hash: [u8; 32]) -> Result<()> {
        self.block_hash_index
            .write()
            .unwrap()
            .insert(block_hash, height);
        Ok(())
    }

    fn load_block_height_by_hash(&self, block_hash: &[u8; 32]) -> Result<Option<u64>> {
        Ok(self.block_hash_index.read().unwrap().get(block_hash))
    }

    #[allow(clippy::type_complexity)]
    fn snapshot_account_proof(
        &self,
        addr: &Address,
        storage_keys: &[Vec<u8>],
    ) -> Result<(
        u64,
        StateRoots,
        Account,
        Option<Vec<(bool, [u8; 32])>>,
        Vec<(Vec<u8>, Option<Vec<u8>>, Option<Vec<(bool, [u8; 32])>>)>,
    )> {
        let guard = self.inner.read().unwrap();
        let height = guard.meta.height;
        let roots = guard.roots;
        let account = guard.accounts.get(addr).cloned().unwrap_or_default();
        let account_proof = if guard.accounts.contains_key(addr) {
            guard
                .accounts_trie
                .prove_hashed(&smt_key_hash(addr.as_bytes()))
        } else {
            None
        };
        let storage_map = guard.storage.get(addr);
        let storage_trie = guard.storage_tries.get(addr);
        let mut storage_proofs = Vec::with_capacity(storage_keys.len());
        for key in storage_keys {
            let val = storage_map.and_then(|m| m.get(key)).cloned();
            let proof = storage_trie.and_then(|t| t.prove_kv(key));
            storage_proofs.push((key.clone(), val, proof));
        }
        Ok((height, roots, account, account_proof, storage_proofs))
    }

    fn snapshot_note_merkle_path(
        &self,
        leaf_index: u64,
    ) -> Result<(u64, [u8; 32], Option<NoteMerklePath>)> {
        let guard = self.inner.read().unwrap();
        Ok((
            guard.meta.height,
            guard.roots.note_root,
            guard.note_tree.merkle_path(leaf_index),
        ))
    }

    fn snapshot_storage_slot(
        &self,
        addr: &Address,
        key: &[u8],
    ) -> Result<(u64, StateRoots, Option<Vec<u8>>)> {
        let guard = self.inner.read().unwrap();
        let val = guard
            .storage
            .get(addr)
            .and_then(|m| m.get(key))
            .cloned();
        Ok((guard.meta.height, guard.roots, val))
    }

    #[allow(clippy::type_complexity)]
    fn snapshot_code_info(
        &self,
        addr: &Address,
        storage_keys: &[&[u8]],
    ) -> Result<(u64, StateRoots, Account, Option<Vec<u8>>, Vec<Option<Vec<u8>>>)> {
        let guard = self.inner.read().unwrap();
        let height = guard.meta.height;
        let roots = guard.roots;
        let account = guard.accounts.get(addr).cloned().unwrap_or_default();
        let code = account
            .code_hash
            .and_then(|ch| guard.code.get(&ch).cloned());
        let storage_map = guard.storage.get(addr);
        let mut slots = Vec::with_capacity(storage_keys.len());
        for key in storage_keys {
            slots.push(storage_map.and_then(|m| m.get(*key)).cloned());
        }
        Ok((height, roots, account, code, slots))
    }

    fn persist_finality_certificate(&self, height: u64, cert_json: &str) -> Result<()> {
        self.inner
            .write()
            .unwrap()
            .finality_certs
            .insert(height, cert_json.to_string());
        Ok(())
    }

    fn repair_finality_row(&self, height: u64, old: &str, new: &str) -> Result<bool> {
        let mut inner = self.inner.write().unwrap();
        if inner.finality_certs.get(&height).map(String::as_str) != Some(old) {
            return Ok(false);
        }
        inner.finality_certs.insert(height, new.to_owned());
        Ok(true)
    }

    fn load_finality_certificate_json(&self, height: u64) -> Result<Option<String>> {
        Ok(self.inner.read().unwrap().finality_certs.get(&height).cloned())
    }

    fn load_latest_finality_certificate_json(&self) -> Result<Option<String>> {
        Ok(self
            .inner
            .read()
            .unwrap()
            .finality_certs
            .values()
            .next_back()
            .cloned())
    }

    fn load_nearest_finality_certificate_json(&self, min_height: u64) -> Result<Option<String>> {
        Ok(self
            .inner
            .read()
            .unwrap()
            .finality_certs
            .range(min_height..)
            .next()
            .map(|(_, v)| v.clone()))
    }

    fn certificate_index(&self) -> Result<CertificateIndex> {
        let guard = self.inner.read().unwrap();
        let certs = &guard.finality_certs;
        Ok(CertificateIndex {
            first: certs.keys().next().copied(),
            last: certs.keys().next_back().copied(),
            count: certs.len() as u64,
            reconciled: *self.reconciled.read().unwrap(),
        })
    }

    fn mark_reconciled(&self, height: u64) -> Result<()> {
        let guard = self.inner.read().unwrap();
        if !guard.finality_certs.contains_key(&height) {
            bail!("reconciliation endpoint absent from index");
        }
        let mut checked = self.reconciled.write().unwrap();
        *checked = (*checked).max(height);
        Ok(())
    }

    fn list_finality_certificate_jsons(&self) -> Result<Vec<(u64, String)>> {
        Ok(self
            .inner
            .read()
            .unwrap()
            .finality_certs
            .iter()
            .map(|(h, j)| (*h, j.clone()))
            .collect())
    }

    fn list_finality_certificate_heights_paged(
        &self,
        after_height: u64,
        limit: usize,
    ) -> Result<(Vec<u64>, u64)> {
        let guard = self.inner.read().unwrap();
        let total = guard.finality_certs.len() as u64;
        let start = after_height.saturating_add(1);
        let page = if after_height == u64::MAX {
            Vec::new()
        } else {
            guard
                .finality_certs
                .range(start..)
                .take(limit)
                .map(|(h, _)| *h)
                .collect()
        };
        Ok((page, total))
    }

    fn list_finality_certificate_jsons_paged(
        &self,
        after_height: u64,
        limit: usize,
    ) -> Result<Vec<(u64, String)>> {
        if after_height == u64::MAX {
            return Ok(Vec::new());
        }
        let guard = self.inner.read().unwrap();
        let start = after_height.saturating_add(1);
        Ok(guard
            .finality_certs
            .range(start..)
            .take(limit)
            .map(|(h, j)| (*h, j.clone()))
            .collect())
    }

    fn is_signer_initialized(&self, chain_id: u64, validator: &Address) -> Result<bool> {
        let guard = self.inner.read().unwrap();
        Ok(guard.initialized_signers.contains(&(chain_id, *validator))
            || guard
                .local_signer_watermarks
                .get(&(chain_id, *validator))
                .map(|m| !m.is_empty())
                .unwrap_or(false))
    }

    fn mark_signer_initialized(&self, chain_id: u64, validator: &Address) -> Result<()> {
        self.inner
            .write()
            .unwrap()
            .initialized_signers
            .insert((chain_id, *validator));
        Ok(())
    }

    fn record_signed_checkpoint(
        &self,
        chain_id: u64,
        validator: &Address,
        height: u64,
        block_hash: [u8; 32],
    ) -> Result<()> {
        let mut guard = self.inner.write().unwrap();
        if let Some(existing_map) = guard.local_signer_watermarks.get(&(chain_id, *validator)) {
            if let Some(&prev) = existing_map.get(&height) {
                if prev != block_hash {
                    bail!(
                        "equivocation guard: validator {} already signed block {} at height {}, refusing conflicting block {}",
                        validator.to_bech32m(),
                        hex::encode(prev),
                        height,
                        hex::encode(block_hash)
                    );
                }
                return Ok(());
            }
        }
        if let Some(&floor) = guard.signer_watermark_floors.get(&(chain_id, *validator)) {
            if height <= floor {
                bail!(
                    "equivocation guard: height {height} is at or below compacted signer watermark floor {floor} for validator {}",
                    validator.to_bech32m()
                );
            }
        }
        guard
            .local_signer_watermarks
            .entry((chain_id, *validator))
            .or_default()
            .insert(height, block_hash);
        guard.meta.signed_checkpoint_hashes.insert(height, block_hash);
        Ok(())
    }

    fn get_signed_checkpoint_hashes(
        &self,
        chain_id: u64,
        validator: &Address,
    ) -> Result<BTreeMap<u64, [u8; 32]>> {
        Ok(self
            .inner
            .read()
            .unwrap()
            .local_signer_watermarks
            .get(&(chain_id, *validator))
            .cloned()
            .unwrap_or_default())
    }

    fn record_bft_vote(
        &self,
        chain_id: u64,
        validator: &Address,
        height: u64,
        round: u32,
        vote_type: &str,
        block_hash: [u8; 32],
    ) -> Result<()> {
        let mut guard = self.inner.write().unwrap();
        let key = (height, round, vote_type.to_string());
        // [A-L02] Check idempotent match BEFORE floor check (parity with SqliteStateProvider).
        if let Some(existing_map) = guard.local_bft_votes.get(&(chain_id, *validator)) {
            if let Some(&prev) = existing_map.get(&key) {
                if prev != block_hash {
                    bail!(
                        "bft equivocation guard: validator {} already signed {vote_type} for {} at ({height}, r={round}), refusing {}",
                        validator.to_bech32m(),
                        hex::encode(prev),
                        hex::encode(block_hash)
                    );
                }
                return Ok(());
            }
        }
        if let Some(&floor) = guard.signer_watermark_floors.get(&(chain_id, *validator)) {
            if height <= floor {
                bail!(
                    "bft equivocation guard: height {height} is at or below compacted signer floor {floor} for validator {}",
                    validator.to_bech32m()
                );
            }
        }
        guard
            .local_bft_votes
            .entry((chain_id, *validator))
            .or_default()
            .insert(key, block_hash);
        guard.initialized_signers.insert((chain_id, *validator));
        Ok(())
    }

    fn get_bft_votes(
        &self,
        chain_id: u64,
        validator: &Address,
    ) -> Result<BTreeMap<(u64, u32, String), [u8; 32]>> {
        Ok(self
            .inner
            .read()
            .unwrap()
            .local_bft_votes
            .get(&(chain_id, *validator))
            .cloned()
            .unwrap_or_default())
    }

    fn load_bft_lock_state(
        &self,
        chain_id: u64,
        validator: &Address,
    ) -> Result<Option<BftLockState>> {
        Ok(self
            .inner
            .read()
            .unwrap()
            .local_bft_locks
            .get(&(chain_id, *validator))
            .cloned())
    }

    fn save_bft_lock_state(
        &self,
        chain_id: u64,
        validator: &Address,
        lock: &BftLockState,
    ) -> Result<()> {
        let mut guard = self.inner.write().unwrap();
        validate_bft_lock_transition(guard.local_bft_locks.get(&(chain_id, *validator)), lock)?;
        guard
            .local_bft_locks
            .insert((chain_id, *validator), lock.clone());
        guard.initialized_signers.insert((chain_id, *validator));
        Ok(())
    }

    fn compute_manifest_hash(&self) -> Result<[u8; 32]> {
        Ok(self.inner.read().unwrap().compute_manifest_hash_in_place())
    }

    fn compute_manifest_snapshot_header(&self) -> Result<(u64, [u8; 32], StateRoots, [u8; 32])> {
        let guard = self.inner.read().unwrap();
        let roots = guard.roots;
        let manifest = guard.compute_manifest_hash_in_place();
        Ok((guard.meta.height, guard.meta.last_block_hash, roots, manifest))
    }

    fn preview_batch_manifest_hash(
        &self,
        batch: &StateWriteBatch,
        preview_roots: &StateRoots,
    ) -> Result<[u8; 32]> {
        let guard = self.inner.read().unwrap();
        Ok(guard.preview_batch_manifest_hash_in_place(batch, preview_roots))
    }

    fn get_sponsor_budget(&self, sponsor_id: &[u8; 32]) -> Result<Option<SponsorBudget>> {
        Ok(self.inner.read().unwrap().sponsor_budgets.get(sponsor_id).cloned())
    }

    fn has_sponsor_nonce(&self, sponsor_id: &[u8; 32], nonce: u64) -> Result<bool> {
        Ok(self.inner.read().unwrap().sponsor_used_nonces.contains(&(*sponsor_id, nonce)))
    }

    fn get_sponsor_epoch(&self, sponsor_id: &[u8; 32]) -> Result<u64> {
        Ok(self.inner.read().unwrap().sponsor_budget_epochs.get(sponsor_id).copied().unwrap_or(0))
    }

    fn register_sponsor_budget(&self, budget: SponsorBudget) -> Result<()> {
        self.inner.write().unwrap().sponsor_budgets.insert(budget.sponsor_id, budget);
        Ok(())
    }

    fn get_custody_state(&self, contract: &Address) -> Result<Option<ContractCustodyState>> {
        Ok(self.inner.read().unwrap().custody_states.get(contract).cloned())
    }

    fn get_custody_bucket(
        &self,
        contract: &Address,
        bucket_id: &[u8; 32],
    ) -> Result<Option<ReservedBucket>> {
        Ok(self
            .inner
            .read()
            .unwrap()
            .custody_buckets
            .get(&(*contract, *bucket_id))
            .cloned())
    }

    fn get_custody_note(
        &self,
        contract: &Address,
        note_cm: &[u8; 32],
    ) -> Result<Option<CustodyNoteRecord>> {
        Ok(self
            .inner
            .read()
            .unwrap()
            .custody_notes
            .get(&(*contract, *note_cm))
            .cloned())
    }

    fn has_spent_custody_note(&self, note_cm: &[u8; 32]) -> Result<bool> {
        Ok(self.inner.read().unwrap().spent_custody_notes.contains(note_cm))
    }

    fn prove_account_smt(&self, addr: &Address) -> Result<Option<Vec<(bool, [u8; 32])>>> {
        let guard = self.inner.read().unwrap();
        if !guard.accounts.contains_key(addr) {
            return Ok(None);
        }
        Ok(guard.accounts_trie.prove_hashed(&smt_key_hash(addr.as_bytes())))
    }

    fn prove_storage_smt(
        &self,
        contract: &Address,
        key: &[u8],
    ) -> Result<Option<Vec<(bool, [u8; 32])>>> {
        let guard = self.inner.read().unwrap();
        let Some(trie) = guard.storage_tries.get(contract) else {
            return Ok(None);
        };
        Ok(trie.prove_kv(key))
    }

    fn preview_batch_roots(&self, batch: &StateWriteBatch) -> Result<StateRoots> {
        let guard = self.inner.read().unwrap();
        let cap = guard
            .note_tree_epoch_capacity
            .clamp(1, 1u64 << NOTE_TREE_DEPTH);
        let will_rollover = !batch.new_notes.is_empty()
            && ((guard.note_tree.len() as u64).saturating_add(batch.new_notes.len() as u64) > cap
                || (guard.note_tree.len() as u64) >= cap);
        let mut cloned = MemoryStateInner {
            accounts: guard.accounts.clone(),
            // Roots depend on the tries. No staging pass reads the raw value map.
            storage: BTreeMap::new(),
            storage_tries: guard.storage_tries.clone(),
            accounts_trie: guard.accounts_trie.clone(),
            code: BTreeMap::new(),
            nullifiers: BTreeSet::new(),
            paged_nullifiers: guard.paged_nullifiers,
            nullifier_trie: guard.nullifier_trie.clone(),
            note_tree: if will_rollover {
                guard.note_tree.clone()
            } else {
                NoteCommitmentTree::default()
            },
            notes: Vec::new(),
            historical_epoch_notes: BTreeMap::new(),
            historical_epoch_trees: BTreeMap::new(),
            cached_historical_epoch_digests: BTreeMap::new(),
            sponsor_budgets: BTreeMap::new(),
            sponsor_used_nonces: BTreeSet::new(),
            sponsor_budget_epochs: BTreeMap::new(),
            custody_states: guard.custody_states.clone(),
            custody_buckets: guard.custody_buckets.clone(),
            custody_notes: guard.custody_notes.clone(),
            spent_custody_notes: guard.spent_custody_notes.clone(),
            note_tree_epoch_capacity: guard.note_tree_epoch_capacity,
            known_note_roots: BTreeSet::new(),
            note_root_history: VecDeque::new(),
            roots: guard.roots,
            meta: guard.meta.clone(),
            finality_certs: BTreeMap::new(),
            local_signer_watermarks: BTreeMap::new(),
            signer_watermark_floors: BTreeMap::new(),
            initialized_signers: BTreeSet::new(),
            local_bft_votes: BTreeMap::new(),
            local_bft_locks: BTreeMap::new(),
            cached_notes_manifest: Arc::new(Mutex::new((0, 0, Vec::new()))),
            earliest_historical_state_height: guard.earliest_historical_state_height,
            account_history: BTreeMap::new(),
            storage_history: BTreeMap::new(),
            custody_history: BTreeMap::new(),
            custody_bucket_history: BTreeMap::new(),
        };
        let out = cloned.apply_batch_incremental_with_base(
            batch,
            false,
            if will_rollover { None } else { Some(&guard.note_tree) },
            Some(&guard.nullifiers),
            false,
            self.smt_page_loader.as_deref(),
            None,
        )?;
        Ok(out.roots)
    }

    fn preview_batch_roots_staged(&self, batch: &mut StateWriteBatch) -> Result<StateRoots> {
        let guard = self.inner.read().unwrap();
        let cap = guard
            .note_tree_epoch_capacity
            .clamp(1, 1u64 << NOTE_TREE_DEPTH);
        let will_rollover = !batch.new_notes.is_empty()
            && ((guard.note_tree.len() as u64).saturating_add(batch.new_notes.len() as u64) > cap
                || (guard.note_tree.len() as u64) >= cap);
        let base_nf_root = guard.nullifier_trie.root();
        let base_note_root = guard.note_tree.root();
        let base_note_len = guard.note_tree.len();
        let mut cloned = MemoryStateInner {
            accounts: guard.accounts.clone(),
            storage: BTreeMap::new(),
            storage_tries: guard.storage_tries.clone(),
            accounts_trie: guard.accounts_trie.clone(),
            code: BTreeMap::new(),
            nullifiers: BTreeSet::new(),
            paged_nullifiers: guard.paged_nullifiers,
            nullifier_trie: guard.nullifier_trie.clone(),
            note_tree: if will_rollover {
                guard.note_tree.clone()
            } else {
                NoteCommitmentTree::default()
            },
            notes: Vec::new(),
            historical_epoch_notes: BTreeMap::new(),
            historical_epoch_trees: BTreeMap::new(),
            cached_historical_epoch_digests: BTreeMap::new(),
            sponsor_budgets: BTreeMap::new(),
            sponsor_used_nonces: BTreeSet::new(),
            sponsor_budget_epochs: BTreeMap::new(),
            custody_states: guard.custody_states.clone(),
            custody_buckets: guard.custody_buckets.clone(),
            custody_notes: guard.custody_notes.clone(),
            spent_custody_notes: guard.spent_custody_notes.clone(),
            note_tree_epoch_capacity: guard.note_tree_epoch_capacity,
            known_note_roots: BTreeSet::new(),
            note_root_history: VecDeque::new(),
            roots: guard.roots,
            meta: guard.meta.clone(),
            finality_certs: BTreeMap::new(),
            local_signer_watermarks: BTreeMap::new(),
            signer_watermark_floors: BTreeMap::new(),
            initialized_signers: BTreeSet::new(),
            local_bft_votes: BTreeMap::new(),
            local_bft_locks: BTreeMap::new(),
            cached_notes_manifest: Arc::new(Mutex::new((0, 0, Vec::new()))),
            earliest_historical_state_height: guard.earliest_historical_state_height,
            account_history: BTreeMap::new(),
            storage_history: BTreeMap::new(),
            custody_history: BTreeMap::new(),
            custody_bucket_history: BTreeMap::new(),
        };
        let out = cloned.apply_batch_incremental_with_base(
            batch,
            false,
            if will_rollover { None } else { Some(&guard.note_tree) },
            Some(&guard.nullifiers),
            false,
            self.smt_page_loader.as_deref(),
            None,
        )?;
        if !will_rollover && (batch.nullifiers.len() >= 16 || batch.new_notes.len() >= 16) {
            batch.precomputed_transition = Some(PrecomputedStateTransition {
                base_nullifier_root: base_nf_root,
                nullifiers_len: batch.nullifiers.len(),
                updated_nullifier_trie: cloned.nullifier_trie,
                base_note_root,
                base_note_len,
                new_notes_len: batch.new_notes.len(),
                updated_note_root: out.roots.note_root,
            });
        }
        Ok(out.roots)
    }

    fn preview_chained_batch_roots_staged(
        &self,
        ancestors: &[(&StateWriteBatch, StateRoots)],
        batch: &mut StateWriteBatch,
    ) -> Result<StateRoots> {
        let guard = self.inner.read().unwrap();
        let active: Vec<(&StateWriteBatch, StateRoots)> = ancestors
            .iter()
            .copied()
            .filter(|(b, _)| {
                b.meta
                    .as_ref()
                    .map(|m| m.height)
                    .unwrap_or(u64::MAX)
                    > guard.meta.height
            })
            .collect();
        if active.is_empty() {
            drop(guard);
            return self.preview_batch_roots_staged(batch);
        }

        let cap = guard
            .note_tree_epoch_capacity
            .clamp(1, 1u64 << NOTE_TREE_DEPTH);
        let anc_note_count: u64 = active.iter().map(|(b, _)| b.new_notes.len() as u64).sum();
        let total_new_notes = anc_note_count.saturating_add(batch.new_notes.len() as u64);
        let will_rollover = total_new_notes > 0
            && ((guard.note_tree.len() as u64).saturating_add(total_new_notes) > cap
                || (guard.note_tree.len() as u64) >= cap);

        let mut cloned = MemoryStateInner {
            accounts: guard.accounts.clone(),
            storage: BTreeMap::new(),
            storage_tries: guard.storage_tries.clone(),
            accounts_trie: guard.accounts_trie.clone(),
            code: BTreeMap::new(),
            nullifiers: BTreeSet::new(),
            paged_nullifiers: guard.paged_nullifiers,
            nullifier_trie: guard.nullifier_trie.clone(),
            note_tree: if will_rollover {
                guard.note_tree.clone()
            } else {
                NoteCommitmentTree::default()
            },
            notes: Vec::new(),
            historical_epoch_notes: BTreeMap::new(),
            historical_epoch_trees: BTreeMap::new(),
            cached_historical_epoch_digests: BTreeMap::new(),
            sponsor_budgets: BTreeMap::new(),
            sponsor_used_nonces: BTreeSet::new(),
            sponsor_budget_epochs: BTreeMap::new(),
            custody_states: guard.custody_states.clone(),
            custody_buckets: guard.custody_buckets.clone(),
            custody_notes: guard.custody_notes.clone(),
            spent_custody_notes: guard.spent_custody_notes.clone(),
            note_tree_epoch_capacity: guard.note_tree_epoch_capacity,
            known_note_roots: BTreeSet::new(),
            note_root_history: VecDeque::new(),
            roots: guard.roots,
            meta: guard.meta.clone(),
            finality_certs: BTreeMap::new(),
            local_signer_watermarks: BTreeMap::new(),
            signer_watermark_floors: BTreeMap::new(),
            initialized_signers: BTreeSet::new(),
            local_bft_votes: BTreeMap::new(),
            local_bft_locks: BTreeMap::new(),
            cached_notes_manifest: Arc::new(Mutex::new((0, 0, Vec::new()))),
            earliest_historical_state_height: guard.earliest_historical_state_height,
            account_history: BTreeMap::new(),
            storage_history: BTreeMap::new(),
            custody_history: BTreeMap::new(),
            custody_bucket_history: BTreeMap::new(),
        };

        if will_rollover {
            for (anc, _) in &active {
                let _ = cloned.apply_batch_incremental_with_base(
                    anc,
                    false,
                    None,
                    Some(&guard.nullifiers),
                    false,
                    self.smt_page_loader.as_deref(),
                    None,
                )?;
                if !cloned.paged_nullifiers {
                    for nf in &anc.nullifiers {
                        cloned.nullifiers.insert(*nf);
                    }
                }
            }
            let out = cloned.apply_batch_incremental_with_base(
                batch,
                false,
                None,
                Some(&guard.nullifiers),
                false,
                self.smt_page_loader.as_deref(),
                None,
            )?;
            return Ok(out.roots);
        }

        for (anc, _) in &active {
            let _ = cloned.apply_batch_incremental_with_base(
                anc,
                false,
                Some(&guard.note_tree),
                Some(&guard.nullifiers),
                false,
                self.smt_page_loader.as_deref(),
                None,
            )?;
            if !cloned.paged_nullifiers {
                for nf in &anc.nullifiers {
                    cloned.nullifiers.insert(*nf);
                }
            }
        }
        let base_nf_root = cloned.nullifier_trie.root();
        let out = cloned.apply_batch_incremental_with_base(
            batch,
            false,
            Some(&guard.note_tree),
            Some(&guard.nullifiers),
            false,
            self.smt_page_loader.as_deref(),
            None,
        )?;

        let mut all_cms: Vec<[u8; 32]> = Vec::with_capacity(total_new_notes as usize);
        for (anc, _) in &active {
            all_cms.extend(anc.new_notes.iter().map(|(cm, _)| *cm));
        }
        let base_note_len = guard.note_tree.len() + all_cms.len();
        let base_note_root = active
            .last()
            .map(|(_, r)| r.note_root)
            .unwrap_or_else(|| guard.note_tree.root());
        all_cms.extend(batch.new_notes.iter().map(|(cm, _)| *cm));
        let updated_note_root = guard.note_tree.preview_root_with_appends(&all_cms);

        let base_state_root = compute_unified_state_root(
            &out.roots.accounts_root,
            &updated_note_root,
            &out.roots.nullifier_root,
        );
        let state_root = fold_custody_notes_into_state_root(
            fold_custody_into_state_root(
                base_state_root,
                compute_custody_commitment(&cloned.custody_states, &cloned.custody_buckets),
            ),
            compute_custody_notes_commitment(&cloned.custody_notes, &cloned.spent_custody_notes),
        );
        let final_roots = StateRoots {
            state_root,
            accounts_root: out.roots.accounts_root,
            note_root: updated_note_root,
            nullifier_root: out.roots.nullifier_root,
        };
        if batch.nullifiers.len() >= 16 || batch.new_notes.len() >= 16 {
            batch.precomputed_transition = Some(PrecomputedStateTransition {
                base_nullifier_root: base_nf_root,
                nullifiers_len: batch.nullifiers.len(),
                updated_nullifier_trie: cloned.nullifier_trie,
                base_note_root,
                base_note_len,
                new_notes_len: batch.new_notes.len(),
                updated_note_root,
            });
        }
        Ok(final_roots)
    }

    fn preview_chained_batch_manifest_hash(
        &self,
        ancestors: &[(&StateWriteBatch, StateRoots)],
        batch: &StateWriteBatch,
        preview_roots: &StateRoots,
    ) -> Result<[u8; 32]> {
        let guard = self.inner.read().unwrap();
        let active: Vec<(&StateWriteBatch, StateRoots)> = ancestors
            .iter()
            .copied()
            .filter(|(b, _)| {
                b.meta
                    .as_ref()
                    .map(|m| m.height)
                    .unwrap_or(u64::MAX)
                    > guard.meta.height
            })
            .collect();
        Ok(guard.preview_chained_batch_manifest_hash_in_place(&active, batch, preview_roots))
    }

    fn commit_batch(&self, batch: StateWriteBatch) -> Result<StateRoots> {
        let mut guard = self.inner.write().unwrap();
        let out = guard.apply_batch_incremental(&batch, true)?;
        let hist_h = guard.meta.height;
        for (addr, acct) in &out.updated_accounts {
            guard
                .account_history
                .entry(*addr)
                .or_default()
                .insert(hist_h, Some(acct.clone()));
        }
        for ((contract, key), val) in &batch.storage {
            guard
                .storage_history
                .entry((*contract, key.clone()))
                .or_default()
                .insert(hist_h, val.clone());
        }
        for (contract, cs) in &batch.custody_updates {
            guard
                .custody_history
                .entry(*contract)
                .or_default()
                .insert(hist_h, cs.clone());
        }
        for ((contract, bid), b) in &batch.bucket_updates {
            guard
                .custody_bucket_history
                .entry((*contract, *bid))
                .or_default()
                .insert(hist_h, b.clone());
        }
        if let Some((h, cert_json)) = batch.finality_cert_record {
            guard.finality_certs.insert(h, cert_json);
        }
        Ok(out.roots)
    }

    fn set_note_tree_epoch_capacity(&self, capacity: u64) {
        self.inner.write().unwrap().note_tree_epoch_capacity =
            capacity.clamp(1, 1u64 << NOTE_TREE_DEPTH);
    }

    fn note_tree_epoch_capacity(&self) -> u64 {
        self.inner.read().unwrap().note_tree_epoch_capacity
    }

    fn list_epoch_notes(
        &self,
        epoch: u64,
        from_index: u64,
        limit: usize,
    ) -> Result<Vec<ShieldedNoteRecord>> {
        let guard = self.inner.read().unwrap();
        let slice: &[ShieldedNoteRecord] = if epoch == guard.meta.note_tree_epoch {
            &guard.notes
        } else if let Some(v) = guard.historical_epoch_notes.get(&epoch) {
            v
        } else {
            return Ok(Vec::new());
        };
        let Ok(start) = usize::try_from(from_index) else {
            return Ok(Vec::new());
        };
        if start >= slice.len() {
            return Ok(Vec::new());
        }
        let end = start.saturating_add(limit).min(slice.len());
        Ok(slice[start..end].to_vec())
    }

    fn historical_note_merkle_path(
        &self,
        epoch: u64,
        local_index: u64,
    ) -> Result<Option<(NoteMerklePath, [u8; 32])>> {
        let guard = self.inner.read().unwrap();
        if epoch == guard.meta.note_tree_epoch {
            return Ok(guard
                .note_tree
                .merkle_path(local_index)
                .map(|p| (p, guard.note_tree.root())));
        }
        if let Some(tree) = guard.historical_epoch_trees.get(&epoch) {
            let root = tree.root();
            return Ok(tree.merkle_path(local_index).map(|p| (p, root)));
        }
        let Some(notes) = guard.historical_epoch_notes.get(&epoch) else {
            return Ok(None);
        };
        let leaves: Vec<[u8; 32]> = notes.iter().map(|n| n.commitment).collect();
        let tree = NoteCommitmentTree::from_leaves_fast(leaves);
        let root = tree.root();
        Ok(tree.merkle_path(local_index).map(|p| (p, root)))
    }

    fn rollover_note_tree_epoch(&self) -> Result<(u64, [u8; 32])> {
        let mut guard = self.inner.write().unwrap();
        let archived_epoch = guard.meta.note_tree_epoch;
        let archived_root = guard.note_tree.root();
        if !guard.meta.retained_epoch_note_roots.contains(&archived_root) {
            guard.meta.retained_epoch_note_roots.push(archived_root);
        }
        let archived_notes = std::mem::take(&mut guard.notes);
        let archived_tree = std::mem::replace(&mut guard.note_tree, NoteCommitmentTree::default());
        let epoch_digest =
            compute_archived_epoch_digest(archived_epoch, &archived_root, &archived_notes);
        guard
            .cached_historical_epoch_digests
            .insert(archived_epoch, (archived_root, epoch_digest));
        guard
            .historical_epoch_notes
            .insert(archived_epoch, archived_notes);
        guard
            .historical_epoch_trees
            .insert(archived_epoch, archived_tree);
        guard.meta.note_tree_epoch = guard.meta.note_tree_epoch.saturating_add(1);
        let new_root = guard.note_tree.root();
        guard.record_note_root(archived_root);
        guard.record_note_root(new_root);
        guard.roots.note_root = new_root;
        guard.roots.state_root = fold_custody_notes_into_state_root(
            fold_custody_into_state_root(
                compute_unified_state_root(
                    &guard.roots.accounts_root,
                    &guard.roots.note_root,
                    &guard.roots.nullifier_root,
                ),
                compute_custody_commitment(&guard.custody_states, &guard.custody_buckets),
            ),
            compute_custody_notes_commitment(&guard.custody_notes, &guard.spent_custody_notes),
        );
        Ok((guard.meta.note_tree_epoch, archived_root))
    }

    fn export_snapshot(&self) -> Result<FullStateSnapshot> {
        Ok(self.inner.read().unwrap().to_full_snapshot())
    }

    fn import_snapshot_verified(
        &self,
        snapshot: FullStateSnapshot,
        expected_roots: StateRoots,
        expected_manifest_hash: Option<[u8; 32]>,
    ) -> Result<StateRoots> {
        let (mut next, computed) = MemoryStateInner::build_and_verify_snapshot(
            &snapshot,
            expected_roots,
            expected_manifest_hash,
        )?;
        // Preserve local validator signing history, init sentinels, epoch capacity & locally verified finality certs
        // independently of imported ledger snapshots (`[P0-02]`, `[A01]`, `[A07]`)!
        let mut guard = self.inner.write().unwrap();
        next.local_signer_watermarks = guard.local_signer_watermarks.clone();
        next.signer_watermark_floors = guard.signer_watermark_floors.clone();
        next.initialized_signers = guard.initialized_signers.clone();
        next.local_bft_votes = guard.local_bft_votes.clone();
        next.local_bft_locks = guard.local_bft_locks.clone();
        next.finality_certs = guard.finality_certs.clone();
        // [C-H9] When the verified snapshot carries `historical_epochs`, `next` already holds them;
        // never overwrite them with stale local epochs! Otherwise retain only local epochs with
        // `ep < next.meta.note_tree_epoch` whose root is in `retained_epoch_note_roots`.
        if snapshot.historical_epochs.is_empty() {
            let retained_roots: BTreeSet<[u8; 32]> =
                next.meta.retained_epoch_note_roots.iter().copied().collect();
            for (&ep, tree) in &guard.historical_epoch_trees {
                if ep < next.meta.note_tree_epoch && retained_roots.contains(&tree.root()) {
                    next.historical_epoch_trees.insert(ep, tree.clone());
                    if let Some(notes) = guard.historical_epoch_notes.get(&ep) {
                        next.historical_epoch_notes.insert(ep, notes.clone());
                        if let Some(&cached) = guard.cached_historical_epoch_digests.get(&ep) {
                            next.cached_historical_epoch_digests.insert(ep, cached);
                        } else {
                            let d = compute_archived_epoch_digest(ep, &tree.root(), notes);
                            next.cached_historical_epoch_digests
                                .insert(ep, (tree.root(), d));
                        }
                    }
                }
            }
        }
        next.note_tree_epoch_capacity = guard.note_tree_epoch_capacity;
        next.meta.signed_checkpoint_hashes = guard.meta.signed_checkpoint_hashes.clone();
        next.meta.cert_sync_cursor = guard.meta.cert_sync_cursor;
        next.meta.cert_sync_peer_cursors = guard.meta.cert_sync_peer_cursors.clone();
        next.meta.cert_reconcile_peer_cursors = guard.meta.cert_reconcile_peer_cursors.clone();
        let snap_h = next.meta.height;
        next.earliest_historical_state_height = snap_h;
        for (addr, acct) in &next.accounts {
            next.account_history
                .entry(*addr)
                .or_default()
                .insert(snap_h, Some(acct.clone()));
        }
        for (contract, kvs) in &next.storage {
            for (k, v) in kvs {
                next.storage_history
                    .entry((*contract, k.clone()))
                    .or_default()
                    .insert(snap_h, Some(v.clone()));
            }
        }
        for (contract, cs) in &next.custody_states {
            next.custody_history
                .entry(*contract)
                .or_default()
                .insert(snap_h, cs.clone());
        }
        for ((contract, bid), b) in &next.custody_buckets {
            next.custody_bucket_history
                .entry((*contract, *bid))
                .or_default()
                .insert(snap_h, b.clone());
        }
        *guard = next;
        Ok(computed)
    }

    fn earliest_historical_state_height(&self) -> Result<Option<u64>> {
        Ok(Some(self.inner.read().unwrap().earliest_historical_state_height))
    }

    fn get_account_at(&self, addr: &Address, height: u64) -> Result<Option<Account>> {
        let guard = self.inner.read().unwrap();
        ensure!(
            height >= guard.earliest_historical_state_height,
            "historical state at height {height} is before earliest available height {}",
            guard.earliest_historical_state_height
        );
        ensure!(
            height <= guard.meta.height,
            "requested height {height} exceeds latest finalized height {}",
            guard.meta.height
        );
        if height == guard.meta.height {
            return Ok(guard.accounts.get(addr).cloned());
        }
        Ok(guard
            .account_history
            .get(addr)
            .and_then(|m| m.range(..=height).next_back())
            .and_then(|(_, v)| v.clone()))
    }

    fn get_storage_at(
        &self,
        contract: &Address,
        key: &[u8],
        height: u64,
    ) -> Result<Option<Vec<u8>>> {
        let guard = self.inner.read().unwrap();
        ensure!(
            height >= guard.earliest_historical_state_height,
            "historical state at height {height} is before earliest available height {}",
            guard.earliest_historical_state_height
        );
        ensure!(
            height <= guard.meta.height,
            "requested height {height} exceeds latest finalized height {}",
            guard.meta.height
        );
        if height == guard.meta.height {
            return Ok(guard
                .storage
                .get(contract)
                .and_then(|m| m.get(key))
                .cloned());
        }
        Ok(guard
            .storage_history
            .get(&(*contract, key.to_vec()))
            .and_then(|m| m.range(..=height).next_back())
            .and_then(|(_, v)| v.clone()))
    }

    fn get_custody_state_at(
        &self,
        contract: &Address,
        height: u64,
    ) -> Result<Option<ContractCustodyState>> {
        let guard = self.inner.read().unwrap();
        ensure!(
            height >= guard.earliest_historical_state_height,
            "historical state at height {height} is before earliest available height {}",
            guard.earliest_historical_state_height
        );
        ensure!(
            height <= guard.meta.height,
            "requested height {height} exceeds latest finalized height {}",
            guard.meta.height
        );
        if height == guard.meta.height {
            return Ok(guard.custody_states.get(contract).cloned());
        }
        Ok(guard
            .custody_history
            .get(contract)
            .and_then(|m| m.range(..=height).next_back())
            .map(|(_, v)| v.clone()))
    }

    fn get_custody_bucket_at(
        &self,
        contract: &Address,
        bucket_id: &[u8; 32],
        height: u64,
    ) -> Result<Option<ReservedBucket>> {
        let guard = self.inner.read().unwrap();
        ensure!(
            height >= guard.earliest_historical_state_height,
            "historical state at height {height} is before earliest available height {}",
            guard.earliest_historical_state_height
        );
        ensure!(
            height <= guard.meta.height,
            "requested height {height} exceeds latest finalized height {}",
            guard.meta.height
        );
        if height == guard.meta.height {
            return Ok(guard.custody_buckets.get(&(*contract, *bucket_id)).cloned());
        }
        Ok(guard
            .custody_bucket_history
            .get(&(*contract, *bucket_id))
            .and_then(|m| m.range(..=height).next_back())
            .map(|(_, v)| v.clone()))
    }
}

/// Maximum lines appended to the durable signer WAL before atomic compaction (`[A01]`, `[A07]`).
const SIGNER_WAL_COMPACT_THRESHOLD: usize = 4_096;
/// Number of latest heights per `(chain_id, validator)` retained during signer WAL compaction (`[A07]`).
const SIGNER_WAL_RETAIN_PER_VALIDATOR: usize = 1_024;
/// Number of latest distinct BFT heights per `(chain_id, validator)` retained during compaction (`[A-H03]`).
const SIGNER_WAL_RETAIN_BFT_HEIGHTS: usize = 256;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct LegacySignerWatermarkSidecar {
    /// Keyed by `"{chain_id}:{validator_bech32m}"` -> `height -> hex_block_hash`.
    entries: BTreeMap<String, BTreeMap<u64, String>>,
}

/// Compact O(1) append-only NDJSON record for durable validator signing decisions (`[A01]`, `[A07]`, `[A13]`).
/// Supports height-level checkpoints (`e=0, r=0, t="checkpoint"`), multi-round BFT votes (`v0.6.0`),
/// and durable BFT lock states (`t="bft_lock"`).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct SignerWalEntry {
    v: u8,
    c: u64,
    a: String,
    #[serde(default)]
    e: u64,
    h: u64,
    #[serde(default)]
    r: u32,
    #[serde(default = "default_vote_type")]
    t: String,
    b: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    lock: Option<BftLockState>,
}

struct LoadedSignerWal {
    checkpoints: BTreeMap<(u64, Address), BTreeMap<u64, [u8; 32]>>,
    #[allow(clippy::type_complexity)]
    bft_votes: BTreeMap<(u64, Address), BTreeMap<(u64, u32, String), [u8; 32]>>,
    bft_locks: BTreeMap<(u64, Address), BftLockState>,
    inits: BTreeSet<(u64, Address)>,
    floors: BTreeMap<(u64, Address), u64>,
    line_count: usize,
}

fn default_vote_type() -> String {
    "checkpoint".to_string()
}

fn sync_parent_dir(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        let dir_path = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        let dir = std::fs::File::open(dir_path).with_context(|| {
            format!(
                "failed to open parent directory {} for fsync",
                dir_path.display()
            )
        })?;
        dir.sync_all().with_context(|| {
            format!("failed to fsync parent directory {}", dir_path.display())
        })?;
    }
    Ok(())
}

struct SignerWatermarkSidecar;

impl SignerWatermarkSidecar {
    /// Loads durable signer watermarks, BFT votes, BFT lock states, identity init sentinels, and
    /// monotonic compaction floors from either the v2 append-only NDJSON WAL or the legacy JSON map.
    fn load(path: &Path) -> Result<LoadedSignerWal> {
        let mut out: BTreeMap<(u64, Address), BTreeMap<u64, [u8; 32]>> = BTreeMap::new();
        let mut bft_votes: BTreeMap<(u64, Address), BTreeMap<(u64, u32, String), [u8; 32]>> =
            BTreeMap::new();
        let mut bft_locks: BTreeMap<(u64, Address), BftLockState> = BTreeMap::new();
        let mut inits: BTreeSet<(u64, Address)> = BTreeSet::new();
        let mut floors: BTreeMap<(u64, Address), u64> = BTreeMap::new();
        if !path.exists() {
            return Ok(LoadedSignerWal {
                checkpoints: out,
                bft_votes,
                bft_locks,
                inits,
                floors,
                line_count: 0,
            });
        }
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read signer watermark sidecar {}", path.display()))?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(LoadedSignerWal {
                checkpoints: out,
                bft_votes,
                bft_locks,
                inits,
                floors,
                line_count: 0,
            });
        }
        // Backward compatibility with legacy pretty-printed JSON map (`{"entries": ...}`).
        if trimmed.contains("\"entries\"") && serde_json::from_str::<LegacySignerWatermarkSidecar>(trimmed).is_ok() {
            let parsed: LegacySignerWatermarkSidecar = serde_json::from_str(trimmed)
                .with_context(|| format!("corrupt legacy signer sidecar {}", path.display()))?;
            let mut count = 0usize;
            for (k, heights) in parsed.entries {
                let Some((cid_s, addr_s)) = k.split_once(':') else {
                    continue;
                };
                let cid: u64 = cid_s.parse().context("invalid chain_id in signer sidecar")?;
                let addr = Address::parse(addr_s).context("invalid validator address in signer sidecar")?;
                inits.insert((cid, addr));
                let slot = out.entry((cid, addr)).or_default();
                for (h, hash_hex) in heights {
                    let bytes = hex::decode(&hash_hex).context("invalid hash hex in signer sidecar")?;
                    let arr: [u8; 32] = bytes
                        .try_into()
                        .map_err(|_| anyhow::anyhow!("invalid 32-byte hash in signer sidecar"))?;
                    slot.insert(h, arr);
                    count += 1;
                }
            }
            return Ok(LoadedSignerWal {
                checkpoints: out,
                bft_votes,
                bft_locks,
                inits,
                floors,
                line_count: count,
            });
        }

        // v2 append-only NDJSON WAL
        let mut lines = 0usize;
        for (idx, line) in raw.lines().enumerate() {
            let l = line.trim();
            if l.is_empty() {
                continue;
            }
            let entry: SignerWalEntry = serde_json::from_str(l).with_context(|| {
                format!(
                    "corrupt signer WAL entry at line {} in {}",
                    idx + 1,
                    path.display()
                )
            })?;
            let addr = Address::parse(&entry.a).context("invalid validator address in signer WAL")?;
            inits.insert((entry.c, addr));
            if entry.t == "init" {
                lines += 1;
                continue;
            }
            if entry.t == "floor" {
                floors
                    .entry((entry.c, addr))
                    .and_modify(|cur| *cur = (*cur).max(entry.h))
                    .or_insert(entry.h);
                lines += 1;
                continue;
            }
            if entry.t == "bft_lock" {
                if let Some(lock_state) = entry.lock {
                    validate_bft_lock_transition(bft_locks.get(&(entry.c, addr)), &lock_state)
                        .with_context(|| {
                            format!(
                                "invalid BFT lock regression at line {} in {}",
                                idx + 1,
                                path.display()
                            )
                        })?;
                    bft_locks.insert((entry.c, addr), lock_state);
                }
                lines += 1;
                continue;
            }
            let bytes = hex::decode(&entry.b).context("invalid block hash hex in signer WAL")?;
            let arr: [u8; 32] = bytes
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid 32-byte hash in signer WAL"))?;
            if entry.t == "checkpoint" {
                let slot = out.entry((entry.c, addr)).or_default();
                if let Some(&prev) = slot.get(&entry.h) {
                    if prev != arr {
                        bail!(
                            "conflicting signer WAL entries for validator {} at chain {} height {}",
                            entry.a,
                            entry.c,
                            entry.h
                        );
                    }
                }
                slot.insert(entry.h, arr);
            } else {
                let key = (entry.h, entry.r, entry.t.clone());
                let slot = bft_votes.entry((entry.c, addr)).or_default();
                if let Some(&prev) = slot.get(&key) {
                    if prev != arr {
                        bail!(
                            "conflicting BFT WAL entries for validator {} at chain {} height {} round {} type {}",
                            entry.a,
                            entry.c,
                            entry.h,
                            entry.r,
                            entry.t
                        );
                    }
                }
                slot.insert(key, arr);
            }
            lines += 1;
        }
        Ok(LoadedSignerWal {
            checkpoints: out,
            bft_votes,
            bft_locks,
            inits,
            floors,
            line_count: lines,
        })
    }

    fn append_entry(path: &Path, entry: &SignerWalEntry) -> Result<usize> {
        use std::io::Write;
        let mut line = serde_json::to_string(entry)?;
        line.push('\n');
        let created = !path.exists();
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .with_context(|| format!("failed to open signer WAL {}", path.display()))?;
        f.write_all(line.as_bytes())
            .with_context(|| format!("failed to append signer WAL {}", path.display()))?;
        f.sync_data()
            .with_context(|| format!("failed to fsync signer WAL {}", path.display()))?;
        if created {
            sync_parent_dir(path)?;
        }
        Ok(line.len())
    }

    /// Writes a durable identity initialization sentinel into `<db>.signer.json` (`[A01]`).
    fn append_init(path: &Path, chain_id: u64, validator: &Address) -> Result<usize> {
        Self::append_entry(
            path,
            &SignerWalEntry {
                v: 2,
                c: chain_id,
                a: validator.to_bech32m(),
                e: 0,
                h: 0,
                r: 0,
                t: "init".to_string(),
                b: hex::encode([0u8; 32]),
                lock: None,
            },
        )
    }

    /// O(1) durable append of a single signed checkpoint to `<db>.signer.json` (`[A01]`, `[A07]`).
    fn append(
        path: &Path,
        chain_id: u64,
        validator: &Address,
        height: u64,
        block_hash: [u8; 32],
    ) -> Result<usize> {
        Self::append_entry(
            path,
            &SignerWalEntry {
                v: 2,
                c: chain_id,
                a: validator.to_bech32m(),
                e: 0,
                h: height,
                r: 0,
                t: "checkpoint".to_string(),
                b: hex::encode(block_hash),
                lock: None,
            },
        )
    }

    /// O(1) durable append of a BFT consensus vote `(height, round, vote_type) -> block_hash` (`v0.6.0`).
    fn append_bft_vote(
        path: &Path,
        chain_id: u64,
        validator: &Address,
        height: u64,
        round: u32,
        vote_type: &str,
        block_hash: [u8; 32],
    ) -> Result<usize> {
        Self::append_entry(
            path,
            &SignerWalEntry {
                v: 2,
                c: chain_id,
                a: validator.to_bech32m(),
                e: 0,
                h: height,
                r: round,
                t: vote_type.to_string(),
                b: hex::encode(block_hash),
                lock: None,
            },
        )
    }

    /// O(1) durable append of the validator's BFT lock state (`v0.6.0`).
    fn append_bft_lock(
        path: &Path,
        chain_id: u64,
        validator: &Address,
        lock: &BftLockState,
    ) -> Result<usize> {
        Self::append_entry(
            path,
            &SignerWalEntry {
                v: 2,
                c: chain_id,
                a: validator.to_bech32m(),
                e: 0,
                h: lock.height,
                r: lock.highest_round,
                t: "bft_lock".to_string(),
                b: hex::encode(lock.locked_block_hash.unwrap_or([0u8; 32])),
                lock: Some(lock.clone()),
            },
        )
    }

    /// Crash-safe atomic compaction retaining the latest `SIGNER_WAL_RETAIN_PER_VALIDATOR` checkpoint
    /// heights and `SIGNER_WAL_RETAIN_BFT_HEIGHTS` BFT vote heights per `(chain_id, validator)`, latest
    /// BFT lock states, monotonic `floor_height` records strictly below any active lock height, and
    /// init sentinels (`[A07]`, `[STATE-02]`, `[A-H03]`, `v0.6.0`).
    #[allow(clippy::type_complexity)]
    fn compact(
        path: &Path,
        map: &BTreeMap<(u64, Address), BTreeMap<u64, [u8; 32]>>,
        bft_votes: &BTreeMap<(u64, Address), BTreeMap<(u64, u32, String), [u8; 32]>>,
        bft_locks: &BTreeMap<(u64, Address), BftLockState>,
        inits: &BTreeSet<(u64, Address)>,
        existing_floors: &BTreeMap<(u64, Address), u64>,
    ) -> Result<(usize, BTreeMap<(u64, Address), u64>)> {
        use std::io::Write;
        let tmp = std::path::PathBuf::from(format!("{}.tmp", path.display()));
        let mut count = 0usize;
        let mut next_floors = existing_floors.clone();
        // Helper: never advance floor to >= active lock height (`[A-H03]`).
        let clamp_for_active_lock = |cid: u64, addr: Address, candidate: u64| -> Option<u64> {
            match bft_locks.get(&(cid, addr)) {
                Some(lock) if lock.height == 0 => None,
                Some(lock) => Some(candidate.min(lock.height.saturating_sub(1))),
                None => Some(candidate),
            }
        };
        for (&(cid, addr), heights) in map {
            let skip = heights.len().saturating_sub(SIGNER_WAL_RETAIN_PER_VALIDATOR);
            if skip > 0 {
                if let Some(&highest_pruned) = heights.keys().nth(skip - 1) {
                    if let Some(clamped) = clamp_for_active_lock(cid, addr, highest_pruned) {
                        next_floors
                            .entry((cid, addr))
                            .and_modify(|cur| *cur = (*cur).max(clamped))
                            .or_insert(clamped);
                    }
                }
            }
        }
        // [A-H03] Advance monotonic floor from BFT vote heights too so BFT WAL never triggers a compaction storm!
        for (&(cid, addr), votes) in bft_votes {
            let distinct_heights: BTreeSet<u64> = votes.keys().map(|(h, _, _)| *h).collect();
            let skip = distinct_heights
                .len()
                .saturating_sub(SIGNER_WAL_RETAIN_BFT_HEIGHTS);
            if skip > 0 {
                if let Some(&highest_pruned) = distinct_heights.iter().nth(skip - 1) {
                    if let Some(clamped) = clamp_for_active_lock(cid, addr, highest_pruned) {
                        next_floors
                            .entry((cid, addr))
                            .and_modify(|cur| *cur = (*cur).max(clamped))
                            .or_insert(clamped);
                    }
                }
            }
        }
        {
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&tmp)
                .with_context(|| format!("failed to open temp compacted signer WAL {}", tmp.display()))?;
            for (cid, addr) in inits {
                let entry = SignerWalEntry {
                    v: 2,
                    c: *cid,
                    a: addr.to_bech32m(),
                    e: 0,
                    h: 0,
                    r: 0,
                    t: "init".to_string(),
                    b: hex::encode([0u8; 32]),
                    lock: None,
                };
                let mut line = serde_json::to_string(&entry)?;
                line.push('\n');
                f.write_all(line.as_bytes())?;
                count += 1;
            }
            for (&(cid, addr), &floor) in &next_floors {
                let entry = SignerWalEntry {
                    v: 2,
                    c: cid,
                    a: addr.to_bech32m(),
                    e: 0,
                    h: floor,
                    r: 0,
                    t: "floor".to_string(),
                    b: hex::encode([0u8; 32]),
                    lock: None,
                };
                let mut line = serde_json::to_string(&entry)?;
                line.push('\n');
                f.write_all(line.as_bytes())?;
                count += 1;
            }
            for ((cid, addr), heights) in map {
                let floor_opt = next_floors.get(&(*cid, *addr)).copied();
                let addr_str = addr.to_bech32m();
                for (&h, &hash) in heights {
                    if let Some(floor) = floor_opt {
                        if h <= floor {
                            continue;
                        }
                    }
                    let entry = SignerWalEntry {
                        v: 2,
                        c: *cid,
                        a: addr_str.clone(),
                        e: 0,
                        h,
                        r: 0,
                        t: "checkpoint".to_string(),
                        b: hex::encode(hash),
                        lock: None,
                    };
                    let mut line = serde_json::to_string(&entry)?;
                    line.push('\n');
                    f.write_all(line.as_bytes())?;
                    count += 1;
                }
            }
            for ((cid, addr), votes) in bft_votes {
                let floor_opt = next_floors.get(&(*cid, *addr)).copied();
                let addr_str = addr.to_bech32m();
                for ((h, r, t), hash) in votes {
                    if let Some(floor) = floor_opt {
                        if *h <= floor {
                            continue;
                        }
                    }
                    let entry = SignerWalEntry {
                        v: 2,
                        c: *cid,
                        a: addr_str.clone(),
                        e: 0,
                        h: *h,
                        r: *r,
                        t: t.clone(),
                        b: hex::encode(hash),
                        lock: None,
                    };
                    let mut line = serde_json::to_string(&entry)?;
                    line.push('\n');
                    f.write_all(line.as_bytes())?;
                    count += 1;
                }
            }
            for ((cid, addr), lock) in bft_locks {
                let entry = SignerWalEntry {
                    v: 2,
                    c: *cid,
                    a: addr.to_bech32m(),
                    e: 0,
                    h: lock.height,
                    r: lock.highest_round,
                    t: "bft_lock".to_string(),
                    b: hex::encode(lock.locked_block_hash.unwrap_or([0u8; 32])),
                    lock: Some(lock.clone()),
                };
                let mut line = serde_json::to_string(&entry)?;
                line.push('\n');
                f.write_all(line.as_bytes())?;
                count += 1;
            }
            f.sync_all()?;
        }
        std::fs::rename(&tmp, path)
            .with_context(|| format!("failed to atomically compact signer WAL {}", path.display()))?;
        sync_parent_dir(path)?;
        Ok((count, next_floors))
    }
}

/// Embedded SQLite-backed `StateProvider` for persistent validators, RPC nodes, and local devnets.
///
/// Commits accounts, storage, code, nullifiers, shielded notes, ordered note-root history,
/// chain metadata (height, parent hash, timestamp, fee map, protocol activation), blocks, and
/// receipts durably BEFORE exposing replacement caches (`[P0-03]`, `[P0-04]`).
///
/// Maintains an independent, single-writer-fenced (`<db>.signer.lock`) durable signer watermark
/// store (dedicated untouched SQLite table + O(1) append-only NDJSON WAL `<db>.signer.json` with
/// crash-safe compaction) that survives snapshot import, restart, AND ledger database replacement (`[A01]`, `[A07]`).
/// Number of 32-byte Merkle hashes packed per SQLite row in `historical_epoch_node_chunks` (`[A07]`).
/// `4096 * 32 = 128 KiB` keeps a full `2^20 = 1,048,576`-note epoch to ~512 rows total!
const HISTORICAL_EPOCH_CHUNK_NODES: usize = 4_096;
/// Local persistence codec. The ledger and network always see full JSON.
pub trait HistoryTier: Send + Sync {
    fn id(&self) -> String;
    fn encode(&self, height: u64, json: &str) -> Result<Vec<u8>>;
    fn decode(&self, height: u64, record: &[u8]) -> Result<String>;
}


/// Default cross-host signer fencing lease TTL (`15s`, overridable via `FORT_SIGNER_LEASE_TTL_MS`, `[A01]`).
const DEFAULT_SIGNER_LEASE_TTL_MS: u64 = 15_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SignerLeaseRecord {
    holder_id: String,
    fencing_token: u64,
    acquired_ms: u64,
    heartbeat_ms: u64,
    ttl_ms: u64,
}

fn unix_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn read_lease_file(path: &Path) -> Result<Option<SignerLeaseRecord>> {
    if !path.exists() {
        return Ok(None);
    }
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read signer lease {}", path.display()))?;
    if raw.trim().is_empty() {
        return Ok(None);
    }
    let rec: SignerLeaseRecord = serde_json::from_str(&raw)
        .with_context(|| format!("corrupt signer lease JSON at {}", path.display()))?;
    Ok(Some(rec))
}

fn write_lease_file_atomic(path: &Path, rec: &SignerLeaseRecord) -> Result<()> {
    use std::io::Write;
    let tmp = std::path::PathBuf::from(format!("{}.tmp.{}", path.display(), std::process::id()));
    let bytes = serde_json::to_vec(rec)?;
    {
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&tmp)
            .with_context(|| format!("failed to open temp signer lease {}", tmp.display()))?;
        f.write_all(&bytes)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)
        .with_context(|| format!("failed to atomically replace signer lease {}", path.display()))?;
    sync_parent_dir(path)?;
    Ok(())
}

fn default_holder_id() -> String {
    if let Ok(custom) = std::env::var("FORT_SIGNER_HOLDER_ID") {
        let t = custom.trim();
        if !t.is_empty() {
            return t.to_string();
        }
    }
    let host = std::env::var("HOSTNAME")
        .or_else(|_| std::fs::read_to_string("/etc/hostname").map(|s| s.trim().to_string()))
        .unwrap_or_else(|_| "local".to_string());
    let nonce = fort_crypto::random_bytes::<6>().unwrap_or([0u8; 6]);
    format!("{host}:{}:{}", std::process::id(), hex::encode(nonce))
}

fn configured_lease_ttl_ms() -> u64 {
    std::env::var("FORT_SIGNER_LEASE_TTL_MS")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|v| *v >= 500)
        .unwrap_or(DEFAULT_SIGNER_LEASE_TTL_MS)
}

fn write_chunked_epoch_levels(
    tx: &rusqlite::Transaction<'_>,
    epoch: u64,
    all_levels: &[Vec<[u8; 32]>],
) -> Result<()> {
    let mut stmt = tx.prepare_cached(
        "INSERT OR REPLACE INTO historical_epoch_node_chunks (epoch, depth, chunk_idx, hashes) VALUES (?1, ?2, ?3, ?4)",
    )?;
    for depth in 0..NOTE_TREE_DEPTH {
        let Some(level) = all_levels.get(depth) else {
            break;
        };
        if level.is_empty() {
            continue;
        }
        for (chunk_idx, chunk) in level.chunks(HISTORICAL_EPOCH_CHUNK_NODES).enumerate() {
            let mut blob = Vec::with_capacity(chunk.len() * 32);
            for h in chunk {
                blob.extend_from_slice(h);
            }
            stmt.execute(params![
                i64::try_from(epoch)?,
                i64::try_from(depth)?,
                i64::try_from(chunk_idx)?,
                blob
            ])?;
        }
    }
    Ok(())
}

/// Bounded in-memory hot ring of recently spent nullifiers (`[CRIT-01]`) so immediate
/// double-spend checks resolve in O(1) RAM while older nullifiers are queried from SQLite PK.
const MAX_HOT_NULLIFIERS: usize = 262_144;
/// Bounded LRU capacity (in pages) for disk-backed nullifier SMT subtrees (~16–32 MiB RAM max).
const MAX_CACHED_SMT_PAGES: usize = 16_384;
/// Delay (in committed blocks) before deleting superseded immutable CoW SMT pages so concurrent
/// Chained HotStuff previews never observe a deleted `page_id` (`[CRIT-01]`).
const SMT_PAGE_GC_GRACE_BLOCKS: u64 = 8;

struct HotNullifierRing {
    set: HashSet<[u8; 32]>,
    order: VecDeque<[u8; 32]>,
    cap: usize,
}

impl HotNullifierRing {
    fn new(cap: usize) -> Self {
        Self {
            set: HashSet::with_capacity(cap.min(4096)),
            order: VecDeque::with_capacity(cap.min(4096)),
            cap,
        }
    }

    fn contains(&self, nf: &[u8; 32]) -> bool {
        self.set.contains(nf)
    }

    fn insert(&mut self, nf: [u8; 32]) {
        if self.set.insert(nf) {
            self.order.push_back(nf);
            while self.order.len() > self.cap {
                if let Some(ev) = self.order.pop_front() {
                    self.set.remove(&ev);
                }
            }
        }
    }

    fn clear(&mut self) {
        self.set.clear();
        self.order.clear();
    }
}

/// Bounded LRU + read-only SQLite connection pool serving paged nullifier SMT subtrees and
/// cold nullifier PK lookups without contending with `writer_lock` / `commit_batch` (`[CRIT-01]`).
struct SqlitePageStore {
    lru: Mutex<(HashMap<u64, Vec<u8>>, VecDeque<u64>)>,
    ro_conns: Vec<Mutex<Connection>>,
    ro_rr: AtomicUsize,
    fallback_conn: Option<Arc<Mutex<Connection>>>,
}

impl SqlitePageStore {
    fn new(db_path: Option<&Path>, use_wal: bool, rw_conn: Arc<Mutex<Connection>>) -> Self {
        let mut ro_conns = Vec::new();
        if let (Some(p), true) = (db_path, use_wal) {
            for _ in 0..4 {
                if let Ok(c) = Connection::open_with_flags(
                    p,
                    OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
                ) {
                    let _ = c.execute_batch(
                        "PRAGMA busy_timeout = 10000;\n\
                         PRAGMA cache_size = -32768;\n\
                         PRAGMA temp_store = MEMORY;",
                    );
                    ro_conns.push(Mutex::new(c));
                }
            }
        }
        let fallback_conn = if ro_conns.is_empty() {
            Some(rw_conn)
        } else {
            None
        };
        Self {
            lru: Mutex::new((
                HashMap::with_capacity(1024),
                VecDeque::with_capacity(1024),
            )),
            ro_conns,
            ro_rr: AtomicUsize::new(0),
            fallback_conn,
        }
    }

    fn put_pages(&self, pages: &[(u64, Vec<u8>)]) {
        if pages.is_empty() {
            return;
        }
        let mut g = self.lru.lock().unwrap();
        let (map, order) = &mut *g;
        for (pid, blob) in pages {
            if !map.contains_key(pid) {
                order.push_back(*pid);
            }
            map.insert(*pid, blob.clone());
            while map.len() > MAX_CACHED_SMT_PAGES {
                if let Some(ev) = order.pop_front() {
                    map.remove(&ev);
                } else {
                    break;
                }
            }
        }
    }

    fn clear_lru(&self) {
        let mut g = self.lru.lock().unwrap();
        g.0.clear();
        g.1.clear();
    }

    fn with_ro_conn<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        if !self.ro_conns.is_empty() {
            let idx = self.ro_rr.fetch_add(1, AtomicOrdering::Relaxed) % self.ro_conns.len();
            let c = self.ro_conns[idx].lock().unwrap();
            f(&c)
        } else {
            let c = self
                .fallback_conn
                .as_ref()
                .expect("SqlitePageStore fallback conn present")
                .lock()
                .unwrap();
            f(&c)
        }
    }

    fn has_nullifier_in_db(&self, nf: &[u8; 32]) -> Result<bool> {
        self.with_ro_conn(|conn| {
            let mut stmt = conn.prepare_cached(
                "SELECT 1 FROM nullifiers WHERE nullifier = ?1 LIMIT 1",
            )?;
            Ok(stmt
                .query_row(params![nf.as_slice()], |_| Ok(()))
                .optional()?
                .is_some())
        })
    }
}

impl SmtPageLoader for SqlitePageStore {
    fn load_page_bytes(&self, page_id: u64) -> Result<Vec<u8>> {
        {
            let g = self.lru.lock().unwrap();
            if let Some(bytes) = g.0.get(&page_id) {
                return Ok(bytes.clone());
            }
        }
        let blob: Vec<u8> = self.with_ro_conn(|conn| {
            let mut stmt = conn.prepare_cached(
                "SELECT node_blob FROM nullifier_smt_pages WHERE page_id = ?1",
            )?;
            stmt.query_row(params![i64::try_from(page_id)?], |r| r.get::<_, Vec<u8>>(0))
                .optional()?
                .ok_or_else(|| anyhow::anyhow!("missing nullifier SMT page {page_id} in SQLite"))
        })?;
        {
            let mut g = self.lru.lock().unwrap();
            let (map, order) = &mut *g;
            if !map.contains_key(&page_id) {
                order.push_back(page_id);
            }
            map.insert(page_id, blob.clone());
            while map.len() > MAX_CACHED_SMT_PAGES {
                if let Some(ev) = order.pop_front() {
                    map.remove(&ev);
                } else {
                    break;
                }
            }
        }
        Ok(blob)
    }
}

pub struct SqliteStateProvider {
    history_tier: Option<Arc<dyn HistoryTier>>,
    /// Serializes all SQLite + RAM cache mutators so `commit_batch` can stage under a shared
    /// `cache.inner.read()` lock and execute SQLite I/O + `fsync()` without holding
    /// `cache.inner.write()` — keeping `/status`, `/prover/status`, `/supply`, and `fort_call`
    /// sub-millisecond even during max-capacity block commits.
    /// Strict lock hierarchy: `writer_lock` -> `cache.inner` -> `conn` (never reversed).
    writer_lock: Mutex<()>,
    conn: Arc<Mutex<Connection>>,
    cache: MemoryStateProvider,
    /// Disk-backed paged nullifier SMT store + read-only WAL connection pool (`[CRIT-01]`).
    page_store: Arc<SqlitePageStore>,
    /// Next monotonic CoW `page_id` for `nullifier_smt_pages` (`[CRIT-01]`).
    next_smt_page_id: Mutex<u64>,
    /// Bounded hot RAM ring of recently spent nullifiers (`[CRIT-01]`).
    hot_nullifiers: RwLock<HotNullifierRing>,
    /// Whether `account_history`/`storage_history`/`custody_*_history` are written (`[CRIT-03]`).
    /// Controlled via `FORT_HISTORICAL_STATE=0|1` (default `true` for full archive/RPC parity).
    history_enabled: bool,
    /// Optional sliding retention window for `*_history` rows (`FORT_HISTORICAL_STATE_RETENTION_BLOCKS`).
    history_retention_blocks: Option<u64>,
    /// Bounded hot RAM cache of recent `block_hash -> height` mappings (`[RPC-02]`),
    /// kept outside `MemoryStateInner` so block commits never clone it. Historical
    /// heights beyond `MAX_RAM_BLOCK_HASH_CACHE` are served via SQLite `idx_blocks_hash`.
    block_hash_cache: RwLock<BlockHashIndexCache>,
    /// O(1) RAM cache of `finality_certificates` index (`MIN`, `MAX`, `COUNT`, `reconciled`)
    /// backed by the durable 1-row `certificate_index_meta` table so `GET /status` and paged
    /// certificate queries never scan the full `finality_certificates` table on EFS/disk.
    cert_index_cache: RwLock<CertificateIndex>,
    signer_sidecar_path: Option<std::path::PathBuf>,
    signer_lease_path: Option<std::path::PathBuf>,
    lease_holder_id: Option<String>,
    lease_fencing_token: Mutex<u64>,
    lease_acquired_ms: u64,
    lease_ttl_ms: u64,
    /// Number of WAL appends since last compaction (reset to 0 after compaction to prevent storms `[A-H03]`).
    signer_wal_appends_since_compact: Mutex<usize>,
    /// Exclusive OS file lock fencing a single active writer per validator DB (`[A01]`).
    _signer_lock: Option<std::fs::File>,
}

impl Drop for SqliteStateProvider {
    fn drop(&mut self) {
        let _ = self.release_signer_lease_inner();
    }
}

impl SqliteStateProvider {
    /// Idempotently releases cross-host lease heartbeat in BOTH SQLite and atomic lease file
    /// while preserving monotonic `fencing_token` (`[A01]`, `[D-HIGH-02]`).
    fn release_signer_lease_inner(&self) -> Result<()> {
        if let (Some(ref path), Some(ref holder)) = (&self.signer_lease_path, &self.lease_holder_id)
        {
            let token = *self.lease_fencing_token.lock().unwrap();
            if token == 0 {
                return Ok(());
            }
            if let (Ok(conn), Ok(token_i64)) = (self.conn.lock(), i64::try_from(token)) {
                let _ = conn.execute(
                    "UPDATE validator_signer_lease SET heartbeat_ms = 0 WHERE id = 1 AND holder_id = ?1 AND fencing_token = ?2",
                    params![holder, token_i64],
                );
            }
            if let Ok(Some(cur)) = read_lease_file(path) {
                if cur.holder_id == *holder && cur.fencing_token == token && cur.heartbeat_ms != 0 {
                    let released = SignerLeaseRecord {
                        holder_id: holder.clone(),
                        fencing_token: token,
                        acquired_ms: cur.acquired_ms,
                        heartbeat_ms: 0,
                        ttl_ms: cur.ttl_ms,
                    };
                    let _ = write_lease_file_atomic(path, &released);
                }
            }
        }
        Ok(())
    }

    /// Periodic bounded crash-safe WAL compaction resetting append counter to `0` so steady-state
    /// disk & RAM usage stay O(1) without compaction storms (`[A07]`, `[STATE-02]`, `[A-H03]`).
    fn maybe_compact_signer_wal_locked(&self, guard: &mut MemoryStateInner) -> Result<()> {
        let Some(ref sidecar_path) = self.signer_sidecar_path else {
            return Ok(());
        };
        let mut appends = self.signer_wal_appends_since_compact.lock().unwrap();
        *appends += 1;
        if *appends < SIGNER_WAL_COMPACT_THRESHOLD {
            return Ok(());
        }
        let (_compacted, next_floors) = SignerWatermarkSidecar::compact(
            sidecar_path,
            &guard.local_signer_watermarks,
            &guard.local_bft_votes,
            &guard.local_bft_locks,
            &guard.initialized_signers,
            &guard.signer_watermark_floors,
        )?;
        {
            let conn = self.conn.lock().unwrap();
            let mut stmt = conn.prepare_cached(
                "INSERT INTO validator_signer_floors (chain_id, validator, floor_height) VALUES (?1, ?2, ?3) ON CONFLICT(chain_id, validator) DO UPDATE SET floor_height = MAX(floor_height, excluded.floor_height)",
            )?;
            for (&(cid, addr), &floor_h) in &next_floors {
                stmt.execute(params![
                    i64::try_from(cid)?,
                    addr.as_bytes().as_slice(),
                    i64::try_from(floor_h)?
                ])?;
            }
        }
        // Also prune RAM vote & watermark maps below the persisted floor so RAM stays bounded (`[A-H03]`).
        for (&key, &floor_h) in &next_floors {
            if let Some(votes) = guard.local_bft_votes.get_mut(&key) {
                votes.retain(|(h, _, _), _| *h > floor_h);
            }
            if let Some(ckpts) = guard.local_signer_watermarks.get_mut(&key) {
                ckpts.retain(|h, _| *h > floor_h);
            }
        }
        guard.signer_watermark_floors = next_floors;
        *appends = 0;
        Ok(())
    }
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Self::open_with_history(path, None)
    }

    pub fn open_with_history(path: impl AsRef<Path>, tier: Option<Arc<dyn HistoryTier>>) -> Result<Self> {
        let p = path.as_ref();
        if let Some(parent) = p.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).with_context(|| {
                    format!("failed to create state directory {}", parent.display())
                })?;
            }
        }
        // Acquire exclusive single-writer OS lock BEFORE opening SQLite or signer WAL (`[A01]`).
        let lock_path = std::path::PathBuf::from(format!("{}.signer.lock", p.display()));
        let lock_file = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(&lock_path)
            .with_context(|| format!("failed to open signer lockfile {}", lock_path.display()))?;
        lock_file.try_lock().map_err(|e| {
            anyhow::anyhow!(
                "fenced signer lock already held by another active writer at {}: {e}",
                lock_path.display()
            )
        })?;
        // Check cross-host lease file BEFORE opening SQLite (`[A01]`).
        let lease_path = std::path::PathBuf::from(format!("{}.signer.lease.json", p.display()));
        let holder_id = default_holder_id();
        let ttl_ms = configured_lease_ttl_ms();
        let now_ms = unix_now_ms();
        let mut prev_token = 0u64;
        if let Some(existing) = read_lease_file(&lease_path)? {
            prev_token = prev_token.max(existing.fencing_token);
            let active_until = existing
                .heartbeat_ms
                .saturating_add(existing.ttl_ms.max(ttl_ms));
            if existing.heartbeat_ms > 0
                && existing.holder_id != holder_id
                && now_ms < active_until
            {
                bail!(
                    "cross-host signer lease held by '{}' (token={}, expires in {}ms)",
                    existing.holder_id,
                    existing.fencing_token,
                    active_until.saturating_sub(now_ms)
                );
            }
        }
        let conn = Connection::open(p).context("failed to open SQLite state DB")?;
        let sidecar = std::path::PathBuf::from(format!("{}.signer.json", p.display()));
        let mut db = Self::init_with_conn_and_lease(
            conn,
            Some(p),
            Some(sidecar),
            Some(lock_file),
            Some((lease_path, holder_id, prev_token, ttl_ms, now_ms)),
        )?;
        db.history_tier = tier;
        let last = {
            let conn = db.conn.lock().unwrap();
            if db.history_tier.is_some() {
                conn.execute_batch("CREATE TABLE IF NOT EXISTS history_tier (id INTEGER PRIMARY KEY CHECK(id=1), last_height INTEGER NOT NULL CHECK(last_height>=0), codec TEXT NOT NULL);
                    INSERT OR IGNORE INTO history_tier VALUES(1,0,'');")?;
            }
            if conn.table_exists(None, "history_tier")? {
                let (h, codec): (i64, String) = conn.query_row("SELECT last_height, codec FROM history_tier WHERE id=1", [], |r| Ok((r.get(0)?,r.get(1)?)))?;
                if let Some(t) = &db.history_tier {
                    if h == 0 { conn.execute("UPDATE history_tier SET codec=?1 WHERE id=1", [t.id()])?; }
                    else if codec != t.id() { bail!("database history codec or network changed"); }
                }
                u64::try_from(h)?
            } else { 0 }
        };
        if last > 0 {
            db.history_tier.as_ref().context("database requires configured history tier")?;
            db.load_persisted_block_json(last)?.context("missing history boundary")?;
        }
        db.backfill_block_hashes()?;
        Ok(db)
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory().context("failed to open in-memory SQLite DB")?;
        let db = Self::init_with_conn_and_lease(conn, None, None, None, None)?;
        db.backfill_block_hashes()?;
        Ok(db)
    }

    fn decode_block_sql_value(&self, height: u64, raw: SqlValue) -> Result<String> {
        match raw {
            SqlValue::Blob(record) => self
                .history_tier
                .as_ref()
                .context("history tier unavailable")?
                .decode(height, &record),
            SqlValue::Text(text) => Ok(text),
            _ => bail!("invalid history record type"),
        }
    }

    fn extract_parent_hash_from_block_json(bjson: &str) -> Option<[u8; 32]> {
        let val = serde_json::from_str::<serde_json::Value>(bjson).ok()?;
        let ph = val.get("header")?.get("parent_hash")?;
        if let Some(arr) = ph.as_array() {
            if arr.len() != 32 {
                return None;
            }
            let mut parent = [0u8; 32];
            for (i, item) in arr.iter().enumerate() {
                parent[i] = u8::try_from(item.as_u64()?).ok()?;
            }
            return (parent != [0u8; 32]).then_some(parent);
        }
        if let Some(hex_s) = ph.as_str() {
            let trimmed = hex_s.strip_prefix("0x").unwrap_or(hex_s);
            let bytes = hex::decode(trimmed).ok()?;
            let parent: [u8; 32] = bytes.try_into().ok()?;
            return (parent != [0u8; 32]).then_some(parent);
        }
        None
    }

    /// Backfills `blocks.block_hash` for existing rows migrated from pre-v0.5.2 DBs (`[STATE-03]`, `[RPC-02]`):
    /// - Decodes BOTH hot `'text'` rows and cooled `'blob'` rows via `decode_block_sql_value`
    ///   (runs after `history_tier` is configured & validated).
    /// - Wraps all `UPDATE` statements inside a single `BEGIN IMMEDIATE ... COMMIT` transaction
    ///   to avoid per-row fsync storms on EFS/networked disks.
    fn backfill_block_hashes(&self) -> Result<()> {
        let (meta_height, meta_last_hash) = {
            let inner = self.cache.inner.read().unwrap();
            (inner.meta.height, inner.meta.last_block_hash)
        };
        let mut conn = self.conn.lock().unwrap();
        let needs_backfill: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM blocks WHERE block_hash IS NULL)",
            [],
            |r| r.get::<_, i64>(0),
        )? != 0;
        if !needs_backfill {
            return Ok(());
        }
        let mut to_update: Vec<(u64, [u8; 32])> = Vec::new();
        if meta_height > 0 && meta_last_hash != [0u8; 32] {
            to_update.push((meta_height, meta_last_hash));
        }
        {
            let mut stmt = conn.prepare(
                "SELECT b.height, b.block_json \
                 FROM blocks b \
                 JOIN blocks prev ON prev.height = b.height - 1 \
                 WHERE prev.block_hash IS NULL",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, SqlValue>(1)?))
            })?;
            for row in rows {
                let (h_i64, raw) = row?;
                if h_i64 <= 1 {
                    continue;
                }
                let h = h_i64 as u64;
                let bjson = self.decode_block_sql_value(h, raw)?;
                if let Some(parent) = Self::extract_parent_hash_from_block_json(&bjson) {
                    to_update.push((h - 1, parent));
                }
            }
        }
        if !to_update.is_empty() {
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            {
                let mut upd = tx.prepare_cached(
                    "UPDATE blocks SET block_hash = ?1 WHERE height = ?2 AND block_hash IS NULL",
                )?;
                for (h, bh) in to_update {
                    if let Ok(h_i64) = i64::try_from(h) {
                        upd.execute(params![bh.as_slice(), h_i64])?;
                    }
                }
            }
            tx.commit()?;
        }
        Ok(())
    }

    /// Move one finalized block at a time, outside the ledger write path.
    /// Only the final conditional switch needs a SQLite writer. Check the
    /// original serialized bytes exactly before allowing that switch.
    pub fn cool_history(&self, keep: u64) -> Result<Option<u64>> {
        let tier = self.history_tier.as_ref().context("history tier unavailable")?;
        let meta = self.get_chain_meta()?;
        let through = meta.finalized_height.min(meta.height.saturating_sub(keep));
        if meta.history_synced_floor > 1 || through == 0 { return Ok(None); }
        let (height, json) = {
            let conn = self.conn.lock().unwrap();
            let last: u64 = conn.query_row("SELECT last_height FROM history_tier WHERE id=1", [], |r| r.get::<_, i64>(0))? as u64;
            if last >= through { return Ok(None); }
            let height = last + 1;
            let json: String = conn.query_row("SELECT block_json FROM blocks WHERE height=?1", [i64::try_from(height)?], |r| r.get(0))?;
            (height, json)
        };
        let reference = tier.encode(height, &json)?;
        if tier.decode(height, &reference)? != json {
            bail!("history round trip changed block at {height}");
        }
        self.replace_history(height, &SqlValue::Text(json), &SqlValue::Blob(reference), height-1, height)?;
        Ok(Some(height))
    }

    fn replace_history(&self, h: u64, old: &SqlValue, new: &SqlValue, from: u64, to: u64) -> Result<()> {
        let mut conn = self.conn.lock().unwrap();
        self.verify_and_renew_lease_locked(&conn)?;
        let tx = conn.transaction()?;
        if tx.execute("UPDATE blocks SET block_json=?1 WHERE height=?2 AND block_json=?3", params![new, i64::try_from(h)?, old])? != 1
            || tx.execute("UPDATE history_tier SET last_height=?1 WHERE id=1 AND last_height=?2", params![i64::try_from(to)?, i64::try_from(from)?])? != 1 {
            bail!("history moved during conversion");
        }
        tx.commit()?;
        Ok(())
    }

    /// Offline rollback. Reconstruct in descending order. Interruptions are
    /// resumable and never remove an immutable shard shared by other readers.
    pub fn rehydrate_history(&self) -> Result<u64> {
        let tier = self.history_tier.as_ref().context("missing history tier")?;
        let mut restored = 0;
        loop {
            let h: u64 = self.conn.lock().unwrap().query_row(
                "SELECT last_height FROM history_tier WHERE id=1", [], |r| r.get::<_, i64>(0))? as u64;
            if h == 0 { return Ok(restored); }
            let raw: SqlValue = self.conn.lock().unwrap().query_row(
                "SELECT block_json FROM blocks WHERE height=?1", [i64::try_from(h)?], |r| r.get(0))?;
            let json = match &raw {
                SqlValue::Blob(reference) => tier.decode(h, reference)?,
                SqlValue::Text(text) => text.clone(), // a verified backfill already restored this row
                _ => bail!("invalid history record type"),
            };
            self.replace_history(h, &raw, &SqlValue::Text(json), h, h-1)?;
            restored += 1;
        }
    }

    /// Fast bottom-up seeding & atomic chunked rollover of an entire note-tree epoch (used for
    /// full `2^20 = 1,048,576`-note rollover, cold reopen, and witness tail benchmarks — `[A07]`).
    pub fn seed_and_rollover_epoch_fast(&self, leaves: Vec<[u8; 32]>) -> Result<(u64, [u8; 32])> {
        if leaves.len() > (1usize << NOTE_TREE_DEPTH) {
            bail!(
                "seed_and_rollover_epoch_fast leaf count {} exceeds tree capacity {}",
                leaves.len(),
                1usize << NOTE_TREE_DEPTH
            );
        }
        let leaf_count = leaves.len() as u64;
        let tree = NoteCommitmentTree::from_leaves_fast(leaves);
        let archived_root = tree.root();
        let _writer = self.writer_lock.lock().unwrap();
        let mut guard = self.cache.inner.write().unwrap();
        let archived_epoch = guard.meta.note_tree_epoch;
        let mut next_meta = guard.meta.clone();
        if !next_meta.retained_epoch_note_roots.contains(&archived_root) {
            next_meta.retained_epoch_note_roots.push(archived_root);
        }
        next_meta.note_tree_epoch = next_meta.note_tree_epoch.saturating_add(1);
        let new_tree = NoteCommitmentTree::default();
        let new_root = new_tree.root();
        let mut next_known = guard.known_note_roots.clone();
        let mut next_history = guard.note_root_history.clone();
        for r in [archived_root, new_root] {
            if next_known.insert(r) {
                next_history.push_back(r);
                while next_history.len() > MAX_RETAINED_NOTE_ROOTS {
                    if let Some(evicted) = next_history.pop_front() {
                        next_known.remove(&evicted);
                    }
                }
            }
        }
        let epoch_digest = {
            let cache = guard.sync_notes_manifest_cache();
            compute_archived_epoch_digest_from_packed(
                archived_epoch,
                &archived_root,
                guard.notes.len(),
                &cache.2,
                &[],
            )
        };
        let meta_json = serde_json::to_string(&next_meta)?;
        {
            let mut conn = self.conn.lock().unwrap();
            let tx = conn.transaction()?;
            tx.execute(
                "INSERT OR REPLACE INTO historical_epoch_roots (epoch, leaf_count, root, epoch_digest) VALUES (?1, ?2, ?3, ?4)",
                params![
                    i64::try_from(archived_epoch)?,
                    i64::try_from(leaf_count)?,
                    archived_root.as_slice(),
                    epoch_digest.as_slice()
                ],
            )?;
            write_chunked_epoch_levels(&tx, archived_epoch, tree.levels())?;
            tx.execute("DELETE FROM shielded_notes", [])?;
            tx.execute("DELETE FROM note_roots", [])?;
            {
                let mut root_stmt = tx.prepare_cached("INSERT INTO note_roots (root) VALUES (?1)")?;
                for r in &next_history {
                    root_stmt.execute(params![r.as_slice()])?;
                }
            }
            tx.execute(
                "INSERT OR REPLACE INTO chain_meta (id, meta_json) VALUES (1, ?1)",
                params![meta_json],
            )?;
            tx.commit()?;
        }
        guard
            .cached_historical_epoch_digests
            .insert(archived_epoch, (archived_root, epoch_digest));
        guard.meta = next_meta;
        guard.notes.clear();
        guard.note_tree = new_tree;
        guard.known_note_roots = next_known;
        guard.note_root_history = next_history;
        guard.roots.note_root = new_root;
        guard.roots.state_root = fold_custody_notes_into_state_root(
            fold_custody_into_state_root(
                compute_unified_state_root(
                    &guard.roots.accounts_root,
                    &guard.roots.note_root,
                    &guard.roots.nullifier_root,
                ),
                compute_custody_commitment(&guard.custody_states, &guard.custody_buckets),
            ),
            compute_custody_notes_commitment(&guard.custody_notes, &guard.spent_custody_notes),
        );
        Ok((guard.meta.note_tree_epoch, archived_root))
    }

    fn init_with_conn_and_lease(
        conn: Connection,
        db_path: Option<&Path>,
        signer_sidecar_path: Option<std::path::PathBuf>,
        signer_lock: Option<std::fs::File>,
        lease_init: Option<(std::path::PathBuf, String, u64, u64, u64)>,
    ) -> Result<Self> {
        let use_wal = db_path.is_some()
            && std::env::var("FORT_SQLITE_WAL").ok().as_deref() != Some("0");
        let history_enabled = std::env::var("FORT_HISTORICAL_STATE").ok().as_deref() != Some("0");
        let history_retention_blocks = std::env::var("FORT_HISTORICAL_STATE_RETENTION_BLOCKS")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .filter(|v| *v > 0);
        if use_wal {
            // `[M-03]` Always enforce `synchronous = FULL` for crash-safe durability of BFT signer
            // watermarks, locks, and finalized state across sudden host power loss.
            conn.execute_batch(
                "PRAGMA journal_mode = WAL;\n\
                 PRAGMA synchronous = FULL;\n\
                 PRAGMA busy_timeout = 10000;\n\
                 PRAGMA cache_size = -131072;\n\
                 PRAGMA temp_store = MEMORY;\n\
                 PRAGMA wal_autocheckpoint = 10000;"
            )?;
        } else {
            conn.execute_batch(
                "PRAGMA journal_mode = DELETE;\n\
                 PRAGMA synchronous = FULL;\n\
                 PRAGMA busy_timeout = 10000;\n\
                 PRAGMA locking_mode = EXCLUSIVE;",
            )?;
        }
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS accounts (
                address BLOB PRIMARY KEY,
                account_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS storage (
                contract BLOB NOT NULL,
                key BLOB NOT NULL,
                value BLOB NOT NULL,
                PRIMARY KEY (contract, key)
            );
            CREATE TABLE IF NOT EXISTS account_history (
                address BLOB NOT NULL,
                height INTEGER NOT NULL,
                account_json TEXT,
                PRIMARY KEY (address, height)
            );
            CREATE TABLE IF NOT EXISTS storage_history (
                contract BLOB NOT NULL,
                key BLOB NOT NULL,
                height INTEGER NOT NULL,
                value BLOB,
                PRIMARY KEY (contract, key, height)
            );
            CREATE TABLE IF NOT EXISTS custody_history (
                contract BLOB NOT NULL,
                height INTEGER NOT NULL,
                state_json TEXT NOT NULL,
                PRIMARY KEY (contract, height)
            );
            CREATE TABLE IF NOT EXISTS custody_bucket_history (
                contract BLOB NOT NULL,
                bucket_id BLOB NOT NULL,
                height INTEGER NOT NULL,
                bucket_json TEXT NOT NULL,
                PRIMARY KEY (contract, bucket_id, height)
            );
            CREATE TABLE IF NOT EXISTS historical_state_meta (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                earliest_height INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS code (
                code_hash BLOB PRIMARY KEY,
                bytecode BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS nullifiers (
                nullifier BLOB PRIMARY KEY
            );
            CREATE TABLE IF NOT EXISTS nullifier_smt_pages (
                page_id INTEGER PRIMARY KEY,
                node_blob BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS nullifier_smt_meta (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                root_blob BLOB NOT NULL,
                next_page_id INTEGER NOT NULL,
                root_hash BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS nullifier_smt_gc (
                retire_height INTEGER NOT NULL,
                page_id INTEGER NOT NULL,
                PRIMARY KEY (retire_height, page_id)
            );
            CREATE TABLE IF NOT EXISTS shielded_notes (
                leaf_index INTEGER PRIMARY KEY,
                commitment BLOB NOT NULL,
                encrypted_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS note_roots (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                root BLOB UNIQUE NOT NULL
            );
            CREATE TABLE IF NOT EXISTS chain_meta (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                meta_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS blocks (
                height INTEGER PRIMARY KEY,
                block_json TEXT NOT NULL,
                block_hash BLOB
            );
            CREATE TABLE IF NOT EXISTS receipts (
                tx_hash BLOB PRIMARY KEY,
                block_height INTEGER NOT NULL,
                receipt_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS local_reconciliation (
                id INTEGER PRIMARY KEY CHECK(id = 1), checked_height INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS finality_certificates (
                height INTEGER PRIMARY KEY,
                cert_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS certificate_index_meta (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                first_height INTEGER,
                last_height INTEGER,
                cert_count INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS validator_signer_watermarks (
                chain_id INTEGER NOT NULL,
                validator BLOB NOT NULL,
                height INTEGER NOT NULL,
                block_hash BLOB NOT NULL,
                PRIMARY KEY (chain_id, validator, height)
            );
            CREATE TABLE IF NOT EXISTS validator_signer_identities (
                chain_id INTEGER NOT NULL,
                validator BLOB NOT NULL,
                PRIMARY KEY (chain_id, validator)
            );
            CREATE TABLE IF NOT EXISTS validator_signer_floors (
                chain_id INTEGER NOT NULL,
                validator BLOB NOT NULL,
                floor_height INTEGER NOT NULL,
                PRIMARY KEY (chain_id, validator)
            );
            CREATE TABLE IF NOT EXISTS validator_bft_votes (
                chain_id INTEGER NOT NULL,
                validator BLOB NOT NULL,
                height INTEGER NOT NULL,
                round INTEGER NOT NULL,
                vote_type TEXT NOT NULL,
                block_hash BLOB NOT NULL,
                PRIMARY KEY (chain_id, validator, height, round, vote_type)
            );
            CREATE TABLE IF NOT EXISTS validator_bft_locks (
                chain_id INTEGER NOT NULL,
                validator BLOB NOT NULL,
                lock_json TEXT NOT NULL,
                PRIMARY KEY (chain_id, validator)
            );
            CREATE TABLE IF NOT EXISTS historical_epoch_notes (
                epoch INTEGER NOT NULL,
                local_index INTEGER NOT NULL,
                commitment BLOB NOT NULL,
                encrypted_json TEXT NOT NULL,
                PRIMARY KEY (epoch, local_index)
            );
            CREATE TABLE IF NOT EXISTS historical_epoch_roots (
                epoch INTEGER PRIMARY KEY,
                leaf_count INTEGER NOT NULL,
                root BLOB NOT NULL,
                epoch_digest BLOB
            );
            CREATE TABLE IF NOT EXISTS historical_epoch_nodes (
                epoch INTEGER NOT NULL,
                depth INTEGER NOT NULL,
                node_index INTEGER NOT NULL,
                hash BLOB NOT NULL,
                PRIMARY KEY (epoch, depth, node_index)
            );
            CREATE TABLE IF NOT EXISTS historical_epoch_node_chunks (
                epoch INTEGER NOT NULL,
                depth INTEGER NOT NULL,
                chunk_idx INTEGER NOT NULL,
                hashes BLOB NOT NULL,
                PRIMARY KEY (epoch, depth, chunk_idx)
            );
            CREATE TABLE IF NOT EXISTS validator_signer_lease (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                holder_id TEXT NOT NULL,
                fencing_token INTEGER NOT NULL,
                acquired_ms INTEGER NOT NULL,
                heartbeat_ms INTEGER NOT NULL,
                ttl_ms INTEGER NOT NULL DEFAULT 15000
            );
            CREATE TABLE IF NOT EXISTS sponsor_budgets (
                sponsor_id BLOB PRIMARY KEY,
                budget_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sponsor_used_nonces (
                sponsor_id BLOB NOT NULL,
                nonce INTEGER NOT NULL,
                PRIMARY KEY (sponsor_id, nonce)
            );
            CREATE TABLE IF NOT EXISTS sponsor_budget_epochs (
                sponsor_id BLOB PRIMARY KEY,
                epoch INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS custody_states (
                contract BLOB PRIMARY KEY,
                custody_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS custody_buckets (
                contract BLOB NOT NULL,
                bucket_id BLOB NOT NULL,
                bucket_json TEXT NOT NULL,
                PRIMARY KEY (contract, bucket_id)
            );
            CREATE TABLE IF NOT EXISTS custody_notes (
                contract BLOB NOT NULL,
                note_cm BLOB NOT NULL,
                note_json TEXT NOT NULL,
                PRIMARY KEY (contract, note_cm)
            );
            CREATE TABLE IF NOT EXISTS custody_note_spent (
                note_cm BLOB PRIMARY KEY
            );
            "#,
        )
        .context("failed to initialize SQLite state tables")?;

        // Idempotent schema migrations for pre-v0.5.2 databases (`[STATE-01]`, `blocks.block_hash`).
        {
            let has_col = |table: &str, col: &str| -> Result<bool> {
                let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
                let cols = stmt
                    .query_map([], |r| r.get::<_, String>(1))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok(cols.iter().any(|c| c == col))
            };
            if !has_col("blocks", "block_hash")? {
                conn.execute("ALTER TABLE blocks ADD COLUMN block_hash BLOB", [])?;
            }
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_blocks_hash ON blocks(block_hash)",
                [],
            )?;
            if !has_col("validator_signer_lease", "ttl_ms")? {
                conn.execute(
                    "ALTER TABLE validator_signer_lease ADD COLUMN ttl_ms INTEGER NOT NULL DEFAULT 15000",
                    [],
                )?;
            }
            if !has_col("historical_epoch_roots", "epoch_digest")? {
                conn.execute(
                    "ALTER TABLE historical_epoch_roots ADD COLUMN epoch_digest BLOB",
                    [],
                )?;
            }
        }

        let mut cache = MemoryStateProvider::new();
        let mut loaded_wal_lines = 0usize;
        let mut init_next_smt_page_id: u64 = 1;
        let mut init_smt_pages_for_lru: Vec<(u64, Vec<u8>)> = Vec::new();
        let mut init_hot_nullifiers = HotNullifierRing::new(MAX_HOT_NULLIFIERS);
        {
            let mut inner = cache.inner.write().unwrap();

            let mut stmt = conn.prepare("SELECT address, account_json FROM accounts")?;
            let rows = stmt.query_map([], |row| {
                Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, String>(1)?))
            })?;
            for row in rows {
                let (addr_bytes, json) = row?;
                let arr: [u8; 32] = addr_bytes
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("corrupt account address length in SQLite"))?;
                let acct: Account = serde_json::from_str(&json)?;
                inner.accounts.insert(Address(arr), acct);
            }

            let mut stmt = conn.prepare("SELECT contract, key, value FROM storage")?;
            let rows = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                ))
            })?;
            for row in rows {
                let (c, k, v) = row?;
                let arr: [u8; 32] = c
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("corrupt storage contract address length in SQLite"))?;
                let addr = Address(arr);
                inner
                    .storage_tries
                    .entry(addr)
                    .or_default()
                    .insert_kv(&k, &v);
                inner.storage.entry(addr).or_default().insert(k, v);
            }

            let mut stmt = conn.prepare("SELECT code_hash, bytecode FROM code")?;
            let rows = stmt.query_map([], |row| {
                Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
            })?;
            for row in rows {
                let (h, b) = row?;
                let arr: [u8; 32] = h
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("corrupt code_hash length in SQLite"))?;
                if sha3_256(&b) != arr {
                    bail!("corrupt code blob in SQLite for {}", hex::encode(arr));
                }
                inner.code.insert(arr, b);
            }

            // `[CRIT-01]` Disk-backed paged nullifier SMT hydration: O(1) cold startup from
            // `nullifier_smt_meta` (NEVER scans `SELECT nullifier FROM nullifiers` into RAM!).
            inner.paged_nullifiers = true;
            let smt_meta_row: Option<(Vec<u8>, i64, Vec<u8>)> = conn
                .query_row(
                    "SELECT root_blob, next_page_id, root_hash FROM nullifier_smt_meta WHERE id = 1",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            if let Some((root_blob, next_pid_i64, root_hash_vec)) = smt_meta_row {
                let expected_root: [u8; 32] = root_hash_vec
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("corrupt nullifier_smt_meta root_hash"))?;
                let trie = SparseMerkleTrie::from_root_blob(&root_blob)?;
                ensure!(
                    trie.root() == expected_root,
                    "nullifier_smt_meta root_hash mismatch on open"
                );
                inner.nullifier_trie = trie;
                init_next_smt_page_id = u64::try_from(next_pid_i64)?.max(1);
            } else {
                // One-time migration for pre-v0.9 DBs that have rows in `nullifiers` without `nullifier_smt_meta`.
                let present_val = smt_value_hash(&[1u8]);
                let mut loaded_nfs: Vec<([u8; 32], [u8; 32])> = Vec::new();
                {
                    let mut stmt = conn.prepare("SELECT nullifier FROM nullifiers")?;
                    let rows = stmt.query_map([], |row| row.get::<_, Vec<u8>>(0))?;
                    for row in rows {
                        let arr: [u8; 32] = row?
                            .try_into()
                            .map_err(|_| anyhow::anyhow!("corrupt nullifier length in SQLite"))?;
                        init_hot_nullifiers.insert(arr);
                        loaded_nfs.push((arr, present_val));
                    }
                }
                if !loaded_nfs.is_empty() {
                    inner.nullifier_trie.insert_batch_hashed(loaded_nfs);
                    let mut next_id = init_next_smt_page_id;
                    let (root_blob, new_pages) = inner.nullifier_trie.flush_to_pages(&mut || {
                        let id = next_id;
                        next_id += 1;
                        id
                    });
                    init_next_smt_page_id = next_id;
                    let root_hash = inner.nullifier_trie.root();
                    conn.execute_batch("BEGIN IMMEDIATE")?;
                    let mig_res: Result<()> = (|| {
                        let mut pstmt = conn.prepare_cached(
                            "INSERT OR REPLACE INTO nullifier_smt_pages (page_id, node_blob) VALUES (?1, ?2)",
                        )?;
                        for (pid, blob) in &new_pages {
                            pstmt.execute(params![i64::try_from(*pid)?, blob.as_slice()])?;
                        }
                        conn.execute(
                            "INSERT OR REPLACE INTO nullifier_smt_meta (id, root_blob, next_page_id, root_hash) VALUES (1, ?1, ?2, ?3)",
                            params![
                                root_blob.as_slice(),
                                i64::try_from(init_next_smt_page_id)?,
                                root_hash.as_slice()
                            ],
                        )?;
                        Ok(())
                    })();
                    match mig_res {
                        Ok(()) => conn.execute_batch("COMMIT")?,
                        Err(e) => {
                            let _ = conn.execute_batch("ROLLBACK");
                            return Err(e);
                        }
                    }
                    init_smt_pages_for_lru = new_pages;
                }
            }

            let mut stmt = conn.prepare(
                "SELECT leaf_index, commitment, encrypted_json FROM shielded_notes ORDER BY leaf_index ASC",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, i64>(0)? as u64,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, SqlValue>(2)?,
                ))
            })?;
            let mut leaves = Vec::new();
            for row in rows {
                let (leaf_index, cm_vec, enc_raw) = row?;
                let cm: [u8; 32] = cm_vec
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("corrupt note commitment in SQLite"))?;
                let encrypted_note = decode_encrypted_note_sql_value(enc_raw)?;
                leaves.push(cm);
                inner.notes.push(ShieldedNoteRecord {
                    leaf_index,
                    commitment: cm,
                    encrypted_note,
                });
            }
            if leaves.len() > (1usize << NOTE_TREE_DEPTH) {
                bail!(
                    "corrupt shielded_notes table in SQLite: {} rows exceed depth-{} capacity {}",
                    leaves.len(),
                    NOTE_TREE_DEPTH,
                    1usize << NOTE_TREE_DEPTH
                );
            }
            inner.note_tree = NoteCommitmentTree::from_leaves_fast(leaves);

            // Preserve chronological insertion order for `note_roots`!
            inner.known_note_roots.clear();
            inner.note_root_history.clear();
            let mut stmt = conn.prepare("SELECT root FROM note_roots ORDER BY rowid ASC")?;
            let rows = stmt.query_map([], |row| row.get::<_, Vec<u8>>(0))?;
            for row in rows {
                let arr: [u8; 32] = row?
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("corrupt note_root length in SQLite"))?;
                inner.record_note_root(arr);
            }

            // Load persisted ChainMeta (height, parent_hash, timestamp, fee map, protocol activation!)
            let meta_opt: Option<String> = conn
                .query_row("SELECT meta_json FROM chain_meta WHERE id = 1", [], |r| {
                    r.get(0)
                })
                .optional()?;
            if let Some(mjson) = meta_opt {
                inner.meta = serde_json::from_str(&mjson)?;
            }

            // Load ONLY the latest `MAX_RAM_FINALITY_CERTS` into hot RAM cache on open (`[A07]` bounded
            // restart memory), while SQLite retains the full unbounded historical certificate index (`[A02]`).
            {
                let mut stmt = conn.prepare(
                    "SELECT height, cert_json FROM finality_certificates ORDER BY height DESC LIMIT ?1",
                )?;
                let rows = stmt.query_map(params![MAX_RAM_FINALITY_CERTS as i64], |r| {
                    Ok((r.get::<_, i64>(0)? as u64, r.get::<_, String>(1)?))
                })?;
                for row in rows {
                    let (h, cj) = row?;
                    inner.finality_certs.insert(h, cj);
                }
            }

            // Load durable signer identity init sentinels (`[A01]`).
            {
                let mut stmt = conn.prepare(
                    "SELECT chain_id, validator FROM validator_signer_identities",
                )?;
                let rows = stmt.query_map([], |r| {
                    Ok((r.get::<_, i64>(0)? as u64, r.get::<_, Vec<u8>>(1)?))
                })?;
                for row in rows {
                    let (cid, val_b) = row?;
                    let val_arr: [u8; 32] = val_b.try_into().map_err(|_| {
                        anyhow::anyhow!("corrupt validator address in validator_signer_identities")
                    })?;
                    inner.initialized_signers.insert((cid, Address(val_arr)));
                }
            }

            // Load independent durable signer watermarks from BOTH dedicated SQLite table AND sidecar file
            // (`[P0-02]`): preserved across snapshot import, restart, AND ledger database replacement!
            {
                let mut stmt = conn.prepare(
                    "SELECT chain_id, validator, height, block_hash FROM validator_signer_watermarks",
                )?;
                let rows = stmt.query_map([], |r| {
                    Ok((
                        r.get::<_, i64>(0)? as u64,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, i64>(2)? as u64,
                        r.get::<_, Vec<u8>>(3)?,
                    ))
                })?;
                for row in rows {
                    let (cid, val_b, h, hash_b) = row?;
                    let val_arr: [u8; 32] = val_b.try_into().map_err(|_| {
                        anyhow::anyhow!("corrupt validator address in validator_signer_watermarks")
                    })?;
                    let hash_arr: [u8; 32] = hash_b.try_into().map_err(|_| {
                        anyhow::anyhow!("corrupt block_hash in validator_signer_watermarks")
                    })?;
                    inner.initialized_signers.insert((cid, Address(val_arr)));
                    inner
                        .local_signer_watermarks
                        .entry((cid, Address(val_arr)))
                        .or_default()
                        .insert(h, hash_arr);
                    inner.meta.signed_checkpoint_hashes.insert(h, hash_arr);
                }
            }
            // Load durable signer compaction floors (`[STATE-02]`).
            {
                let mut stmt = conn.prepare(
                    "SELECT chain_id, validator, floor_height FROM validator_signer_floors",
                )?;
                let rows = stmt.query_map([], |r| {
                    Ok((
                        r.get::<_, i64>(0)? as u64,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, i64>(2)? as u64,
                    ))
                })?;
                for row in rows {
                    let (cid, val_b, floor_h) = row?;
                    let val_arr: [u8; 32] = val_b.try_into().map_err(|_| {
                        anyhow::anyhow!("corrupt validator address in validator_signer_floors")
                    })?;
                    inner
                        .signer_watermark_floors
                        .entry((cid, Address(val_arr)))
                        .and_modify(|cur| *cur = (*cur).max(floor_h))
                        .or_insert(floor_h);
                }
            }
            // Load durable BFT consensus votes & lock states (`v0.6.0`).
            {
                let mut stmt = conn.prepare(
                    "SELECT chain_id, validator, height, round, vote_type, block_hash FROM validator_bft_votes",
                )?;
                let rows = stmt.query_map([], |r| {
                    Ok((
                        r.get::<_, i64>(0)? as u64,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, i64>(2)? as u64,
                        r.get::<_, i64>(3)? as u32,
                        r.get::<_, String>(4)?,
                        r.get::<_, Vec<u8>>(5)?,
                    ))
                })?;
                for row in rows {
                    let (cid, val_b, h, r, vt, hash_b) = row?;
                    let val_arr: [u8; 32] = val_b.try_into().map_err(|_| {
                        anyhow::anyhow!("corrupt validator address in validator_bft_votes")
                    })?;
                    let hash_arr: [u8; 32] = hash_b.try_into().map_err(|_| {
                        anyhow::anyhow!("corrupt block_hash in validator_bft_votes")
                    })?;
                    inner.initialized_signers.insert((cid, Address(val_arr)));
                    inner
                        .local_bft_votes
                        .entry((cid, Address(val_arr)))
                        .or_default()
                        .insert((h, r, vt), hash_arr);
                }
            }
            {
                let mut stmt = conn.prepare(
                    "SELECT chain_id, validator, lock_json FROM validator_bft_locks",
                )?;
                let rows = stmt.query_map([], |r| {
                    Ok((
                        r.get::<_, i64>(0)? as u64,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                })?;
                for row in rows {
                    let (cid, val_b, ljson) = row?;
                    let val_arr: [u8; 32] = val_b.try_into().map_err(|_| {
                        anyhow::anyhow!("corrupt validator address in validator_bft_locks")
                    })?;
                    let lock: BftLockState = serde_json::from_str(&ljson)
                        .context("corrupt BftLockState JSON in validator_bft_locks")?;
                    inner.initialized_signers.insert((cid, Address(val_arr)));
                    inner.local_bft_locks.insert((cid, Address(val_arr)), lock);
                }
            }
            if let Some(ref sidecar_path) = signer_sidecar_path {
                let loaded_wal = SignerWatermarkSidecar::load(sidecar_path)?;
                loaded_wal_lines = loaded_wal.line_count;
                for (cid, addr) in loaded_wal.inits {
                    inner.initialized_signers.insert((cid, addr));
                    conn.execute(
                        "INSERT OR IGNORE INTO validator_signer_identities (chain_id, validator) VALUES (?1, ?2)",
                        params![i64::try_from(cid)?, addr.as_bytes().as_slice()],
                    )?;
                }
                for ((cid, addr), floor_h) in loaded_wal.floors {
                    let merged_floor = *inner
                        .signer_watermark_floors
                        .entry((cid, addr))
                        .and_modify(|cur| *cur = (*cur).max(floor_h))
                        .or_insert(floor_h);
                    conn.execute(
                        "INSERT INTO validator_signer_floors (chain_id, validator, floor_height) VALUES (?1, ?2, ?3) ON CONFLICT(chain_id, validator) DO UPDATE SET floor_height = MAX(floor_height, excluded.floor_height)",
                        params![
                            i64::try_from(cid)?,
                            addr.as_bytes().as_slice(),
                            i64::try_from(merged_floor)?
                        ],
                    )?;
                }
                for ((cid, addr), heights) in loaded_wal.checkpoints {
                    {
                        let slot = inner.local_signer_watermarks.entry((cid, addr)).or_default();
                        for (&h, &hash) in &heights {
                            if let Some(&existing) = slot.get(&h) {
                                if existing != hash {
                                    bail!(
                                        "signer watermark conflict between SQLite and sidecar at chain {cid} height {h}"
                                    );
                                }
                            } else {
                                slot.insert(h, hash);
                                conn.execute(
                                    "INSERT OR IGNORE INTO validator_signer_watermarks (chain_id, validator, height, block_hash) VALUES (?1, ?2, ?3, ?4)",
                                    params![
                                        i64::try_from(cid)?,
                                        addr.as_bytes().as_slice(),
                                        i64::try_from(h)?,
                                        hash.as_slice()
                                    ],
                                )?;
                            }
                        }
                    }
                    for (h, hash) in heights {
                        inner.meta.signed_checkpoint_hashes.insert(h, hash);
                    }
                }
                for ((cid, addr), votes) in loaded_wal.bft_votes {
                    let slot = inner.local_bft_votes.entry((cid, addr)).or_default();
                    for ((h, r, vt), hash) in votes {
                        let key = (h, r, vt.clone());
                        if let Some(&existing) = slot.get(&key) {
                            if existing != hash {
                                bail!(
                                    "BFT vote conflict between SQLite and sidecar at chain {cid} height {h} round {r} type {vt}"
                                );
                            }
                        } else {
                            slot.insert(key, hash);
                            conn.execute(
                                "INSERT OR IGNORE INTO validator_bft_votes (chain_id, validator, height, round, vote_type, block_hash) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                                params![
                                    i64::try_from(cid)?,
                                    addr.as_bytes().as_slice(),
                                    i64::try_from(h)?,
                                    i64::from(r),
                                    vt,
                                    hash.as_slice()
                                ],
                            )?;
                        }
                    }
                }
                for ((cid, addr), wal_lock) in loaded_wal.bft_locks {
                    let use_wal = match inner.local_bft_locks.get(&(cid, addr)) {
                        None => true,
                        Some(db_lock) => {
                            // [A-C03] Fail closed on conflicting lock hashes or regressed locks at the same height!
                            if wal_lock.height == db_lock.height {
                                if let (Some(wlr), Some(dlr)) =
                                    (wal_lock.locked_round, db_lock.locked_round)
                                {
                                    if wlr == dlr
                                        && wal_lock.locked_block_hash != db_lock.locked_block_hash
                                    {
                                        bail!(
                                            "BFT lock conflict between SQLite and sidecar at chain {cid} height {} locked_round {wlr}",
                                            wal_lock.height
                                        );
                                    }
                                }
                                if (wal_lock.highest_round > db_lock.highest_round
                                    && wal_lock.locked_round < db_lock.locked_round)
                                    || (db_lock.highest_round > wal_lock.highest_round
                                        && db_lock.locked_round < wal_lock.locked_round)
                                {
                                    bail!(
                                        "divergent BFT lock state between SQLite and sidecar at chain {cid} height {}",
                                        wal_lock.height
                                    );
                                }
                            }
                            bft_lock_progress_key(&wal_lock) > bft_lock_progress_key(db_lock)
                        }
                    };
                    if use_wal {
                        let ljson = serde_json::to_string(&wal_lock)?;
                        conn.execute(
                            "INSERT OR REPLACE INTO validator_bft_locks (chain_id, validator, lock_json) VALUES (?1, ?2, ?3)",
                            params![i64::try_from(cid)?, addr.as_bytes().as_slice(), ljson],
                        )?;
                        inner.local_bft_locks.insert((cid, addr), wal_lock);
                    }
                }
            }

            // `[CRIT-02]` O(num_epochs) startup: load persisted `epoch_digest` directly from
            // `historical_epoch_roots` instead of loading multi-GiB `historical_epoch_notes` into RAM!
            if !inner.meta.retained_epoch_note_roots.is_empty() {
                let mut rows_meta: Vec<(u64, [u8; 32], Option<[u8; 32]>)> = Vec::new();
                {
                    let mut stmt = conn.prepare(
                        "SELECT epoch, root, epoch_digest FROM historical_epoch_roots ORDER BY epoch ASC",
                    )?;
                    let rows = stmt.query_map([], |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            r.get::<_, Vec<u8>>(1)?,
                            r.get::<_, Option<Vec<u8>>>(2)?,
                        ))
                    })?;
                    for row in rows {
                        let (ep_raw, root_v, dig_opt) = row?;
                        let ep = u64::try_from(ep_raw)
                            .map_err(|_| anyhow::anyhow!("negative historical epoch {ep_raw}"))?;
                        let root: [u8; 32] = root_v
                            .try_into()
                            .map_err(|_| anyhow::anyhow!("corrupt historical_epoch_roots root"))?;
                        let dig = match dig_opt {
                            Some(v) => Some(v.try_into().map_err(|_| {
                                anyhow::anyhow!("corrupt historical_epoch_roots epoch_digest")
                            })?),
                            None => None,
                        };
                        rows_meta.push((ep, root, dig));
                    }
                }
                for (ep, root, dig_opt) in rows_meta {
                    let digest = match dig_opt {
                        Some(d) => d,
                        None => {
                            let d = stream_sqlite_epoch_digest(&conn, ep, &root)?;
                            conn.execute(
                                "UPDATE historical_epoch_roots SET epoch_digest = ?1 WHERE epoch = ?2",
                                params![d.as_slice(), i64::try_from(ep)?],
                            )?;
                            d
                        }
                    };
                    inner
                        .cached_historical_epoch_digests
                        .insert(ep, (root, digest));
                }
            }

            // Load durable FIP-103 fee-sponsor budgets and consumed nonces (`[A15]`).
            {
                let mut stmt = conn.prepare("SELECT sponsor_id, budget_json FROM sponsor_budgets")?;
                let rows = stmt.query_map([], |r| {
                    Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, String>(1)?))
                })?;
                for row in rows {
                    let (id_b, bjson) = row?;
                    let id: [u8; 32] = id_b
                        .try_into()
                        .map_err(|_| anyhow::anyhow!("corrupt sponsor_id length in sponsor_budgets"))?;
                    let budget: SponsorBudget = serde_json::from_str(&bjson)
                        .with_context(|| format!("corrupt SponsorBudget JSON in SQLite for {}", hex::encode(id)))?;
                    inner.sponsor_budgets.insert(id, budget);
                }
            }
            {
                let mut stmt = conn.prepare("SELECT sponsor_id, nonce FROM sponsor_used_nonces")?;
                let rows = stmt.query_map([], |r| {
                    Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)? as u64))
                })?;
                for row in rows {
                    let (id_b, nonce) = row?;
                    let id: [u8; 32] = id_b.try_into().map_err(|_| {
                        anyhow::anyhow!("corrupt sponsor_id length in sponsor_used_nonces")
                    })?;
                    inner.sponsor_used_nonces.insert((id, nonce));
                }
            }
            {
                let mut stmt = conn.prepare("SELECT sponsor_id, epoch FROM sponsor_budget_epochs")?;
                let rows = stmt.query_map([], |r| {
                    Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)? as u64))
                })?;
                for row in rows {
                    let (id_b, ep) = row?;
                    let id: [u8; 32] = id_b.try_into().map_err(|_| {
                        anyhow::anyhow!("corrupt sponsor_id length in sponsor_budget_epochs")
                    })?;
                    inner.sponsor_budget_epochs.insert(id, ep);
                }
            }
            // Load durable FIP-115 host custody states and exclusive buckets (`v0.7.0`).
            {
                let mut stmt =
                    conn.prepare("SELECT contract, custody_json FROM custody_states")?;
                let rows = stmt.query_map([], |r| {
                    Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, String>(1)?))
                })?;
                for row in rows {
                    let (addr_b, cjson) = row?;
                    let addr_arr: [u8; 32] = addr_b
                        .try_into()
                        .map_err(|_| anyhow::anyhow!("corrupt contract length in custody_states"))?;
                    let cs: ContractCustodyState = serde_json::from_str(&cjson).with_context(
                        || format!("corrupt ContractCustodyState JSON in SQLite for {}", hex::encode(addr_arr)),
                    )?;
                    inner.custody_states.insert(Address(addr_arr), cs);
                }
            }
            {
                let mut stmt = conn
                    .prepare("SELECT contract, bucket_id, bucket_json FROM custody_buckets")?;
                let rows = stmt.query_map([], |r| {
                    Ok((
                        r.get::<_, Vec<u8>>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                })?;
                for row in rows {
                    let (addr_b, bid_b, bjson) = row?;
                    let addr_arr: [u8; 32] = addr_b
                        .try_into()
                        .map_err(|_| anyhow::anyhow!("corrupt contract length in custody_buckets"))?;
                    let bid_arr: [u8; 32] = bid_b
                        .try_into()
                        .map_err(|_| anyhow::anyhow!("corrupt bucket_id length in custody_buckets"))?;
                    let bucket: ReservedBucket = serde_json::from_str(&bjson).with_context(|| {
                        format!(
                            "corrupt ReservedBucket JSON in SQLite for ({}, {})",
                            hex::encode(addr_arr),
                            hex::encode(bid_arr)
                        )
                    })?;
                    inner
                        .custody_buckets
                        .insert((Address(addr_arr), bid_arr), bucket);
                }
            }
            validate_custody_snapshot_invariants(&inner.custody_states, &inner.custody_buckets)?;
            {
                let mut stmt =
                    conn.prepare("SELECT contract, note_cm, note_json FROM custody_notes")?;
                let rows = stmt.query_map([], |r| {
                    Ok((
                        r.get::<_, Vec<u8>>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                })?;
                for row in rows {
                    let (addr_b, cm_b, njson) = row?;
                    let addr_arr: [u8; 32] = addr_b
                        .try_into()
                        .map_err(|_| anyhow::anyhow!("corrupt contract length in custody_notes"))?;
                    let cm_arr: [u8; 32] = cm_b
                        .try_into()
                        .map_err(|_| anyhow::anyhow!("corrupt note_cm length in custody_notes"))?;
                    let rec: CustodyNoteRecord = serde_json::from_str(&njson).with_context(|| {
                        format!("corrupt CustodyNoteRecord JSON in SQLite for {}", hex::encode(cm_arr))
                    })?;
                    anyhow::ensure!(
                        rec.contract == Address(addr_arr) && rec.note_cm == cm_arr,
                        "SQLite custody_notes PK mismatch for {}",
                        hex::encode(cm_arr)
                    );
                    inner.custody_notes.insert((Address(addr_arr), cm_arr), rec);
                }
            }
            {
                let mut stmt = conn.prepare("SELECT note_cm FROM custody_note_spent")?;
                let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
                for row in rows {
                    let cm_b = row?;
                    let cm_arr: [u8; 32] = cm_b
                        .try_into()
                        .map_err(|_| anyhow::anyhow!("corrupt note_cm length in custody_note_spent"))?;
                    inner.spent_custody_notes.insert(cm_arr);
                }
            }
            validate_custody_notes_snapshot_invariants(
                &inner.custody_notes,
                &inner.spent_custody_notes,
            )?;

            let mut all_addrs: BTreeSet<Address> = inner.accounts.keys().copied().collect();
            for addr in inner.storage_tries.keys() {
                all_addrs.insert(*addr);
            }
            for addr in all_addrs {
                let sroot = inner
                    .storage_tries
                    .get(&addr)
                    .map(|t| t.root())
                    .unwrap_or([0u8; 32]);
                let acct = inner.accounts.entry(addr).or_default();
                acct.storage_root = sroot;
                let cm = acct.commitment();
                inner
                    .accounts_trie
                    .insert_hashed(smt_key_hash(addr.as_bytes()), cm);
            }

            let accounts_root = inner.accounts_trie.root();
            let note_root = inner.note_tree.root();
            inner.record_note_root(note_root);
            let nullifier_root = inner.nullifier_trie.root();
            let state_root = fold_custody_notes_into_state_root(
                fold_custody_into_state_root(
                    compute_unified_state_root(&accounts_root, &note_root, &nullifier_root),
                    compute_custody_commitment(&inner.custody_states, &inner.custody_buckets),
                ),
                compute_custody_notes_commitment(&inner.custody_notes, &inner.spent_custody_notes),
            );
            inner.roots = StateRoots {
                state_root,
                accounts_root,
                note_root,
                nullifier_root,
            };

            let initial_note_root = inner.roots.note_root;
            let cur_h = inner.meta.height;
            let earliest_hist: Option<i64> = conn
                .query_row(
                    "SELECT earliest_height FROM historical_state_meta WHERE id = 1",
                    [],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(eh) = earliest_hist {
                inner.earliest_historical_state_height = eh.max(0) as u64;
            } else {
                // First open with historical state indexing: fresh DBs start at height 0; already-populated
                // DBs seed a baseline at `cur_h` so heights >= cur_h are immediately queryable while
                // older heights honestly report unavailability.
                let base_h = if cur_h == 0 && inner.accounts.is_empty() && inner.storage.is_empty() {
                    0u64
                } else {
                    cur_h
                };
                inner.earliest_historical_state_height = base_h;
                let base_h_i64 = i64::try_from(base_h)?;
                conn.execute_batch("BEGIN IMMEDIATE")?;
                let seed_res: Result<()> = (|| {
                    conn.execute(
                        "INSERT OR REPLACE INTO historical_state_meta (id, earliest_height) VALUES (1, ?1)",
                        params![base_h_i64],
                    )?;
                    if !inner.accounts.is_empty() {
                        let mut st = conn.prepare_cached(
                            "INSERT OR IGNORE INTO account_history (address, height, account_json) VALUES (?1, ?2, ?3)",
                        )?;
                        for (addr, acct) in &inner.accounts {
                            let json = serde_json::to_string(acct)?;
                            st.execute(params![addr.as_bytes().as_slice(), base_h_i64, json])?;
                        }
                    }
                    if !inner.storage.is_empty() {
                        let mut st = conn.prepare_cached(
                            "INSERT OR IGNORE INTO storage_history (contract, key, height, value) VALUES (?1, ?2, ?3, ?4)",
                        )?;
                        for (contract, kvs) in &inner.storage {
                            for (k, v) in kvs {
                                st.execute(params![
                                    contract.as_bytes().as_slice(),
                                    k.as_slice(),
                                    base_h_i64,
                                    v.as_slice()
                                ])?;
                            }
                        }
                    }
                    if !inner.custody_states.is_empty() {
                        let mut st = conn.prepare_cached(
                            "INSERT OR IGNORE INTO custody_history (contract, height, state_json) VALUES (?1, ?2, ?3)",
                        )?;
                        for (contract, cs) in &inner.custody_states {
                            let json = serde_json::to_string(cs)?;
                            st.execute(params![contract.as_bytes().as_slice(), base_h_i64, json])?;
                        }
                    }
                    if !inner.custody_buckets.is_empty() {
                        let mut st = conn.prepare_cached(
                            "INSERT OR IGNORE INTO custody_bucket_history (contract, bucket_id, height, bucket_json) VALUES (?1, ?2, ?3, ?4)",
                        )?;
                        for ((contract, bid), b) in &inner.custody_buckets {
                            let json = serde_json::to_string(b)?;
                            st.execute(params![
                                contract.as_bytes().as_slice(),
                                bid.as_slice(),
                                base_h_i64,
                                json
                            ])?;
                        }
                    }
                    Ok(())
                })();
                match seed_res {
                    Ok(()) => conn.execute_batch("COMMIT")?,
                    Err(e) => {
                        let _ = conn.execute_batch("ROLLBACK");
                        return Err(e);
                    }
                }
            }
            drop(inner);
            conn.execute(
                "INSERT OR IGNORE INTO note_roots (root) VALUES (?1)",
                params![initial_note_root.as_slice()],
            )?;
        }

        // Claim monotonic cross-host fencing lease in BOTH SQLite and atomic lease file (`[A01]`, `[STATE-01]`).
        let (signer_lease_path, lease_holder_id, lease_fencing_token, lease_acquired_ms, lease_ttl_ms) =
            if let Some((lease_path, holder_id, file_prev_token, ttl_ms, now_ms)) = lease_init {
                let db_row: Option<(String, u64, u64, u64)> = conn
                    .query_row(
                        "SELECT holder_id, fencing_token, heartbeat_ms, ttl_ms FROM validator_signer_lease WHERE id = 1",
                        [],
                        |r| {
                            Ok((
                                r.get::<_, String>(0)?,
                                r.get::<_, i64>(1)? as u64,
                                r.get::<_, i64>(2)? as u64,
                                r.get::<_, i64>(3)? as u64,
                            ))
                        },
                    )
                    .optional()?;
                let mut prev_token = file_prev_token;
                if let Some((db_holder, db_token, db_hb, db_ttl_ms)) = db_row {
                    prev_token = prev_token.max(db_token);
                    let active_until = db_hb.saturating_add(db_ttl_ms.max(ttl_ms));
                    if db_hb > 0 && db_holder != holder_id && now_ms < active_until {
                        bail!(
                            "cross-host SQLite signer lease held by '{}' (token={}, expires in {}ms)",
                            db_holder,
                            db_token,
                            active_until.saturating_sub(now_ms)
                        );
                    }
                }
                let next_token = prev_token.saturating_add(1);
                conn.execute(
                    "INSERT OR REPLACE INTO validator_signer_lease (id, holder_id, fencing_token, acquired_ms, heartbeat_ms, ttl_ms) VALUES (1, ?1, ?2, ?3, ?4, ?5)",
                    params![
                        holder_id,
                        i64::try_from(next_token)?,
                        i64::try_from(now_ms)?,
                        i64::try_from(now_ms)?,
                        i64::try_from(ttl_ms)?
                    ],
                )?;
                let rec = SignerLeaseRecord {
                    holder_id: holder_id.clone(),
                    fencing_token: next_token,
                    acquired_ms: now_ms,
                    heartbeat_ms: now_ms,
                    ttl_ms,
                };
                write_lease_file_atomic(&lease_path, &rec)?;
                (Some(lease_path), Some(holder_id), next_token, now_ms, ttl_ms)
            } else {
                (None, None, 0, 0, DEFAULT_SIGNER_LEASE_TTL_MS)
            };

        // Hydrate O(1) `CertificateIndex` cache from durable 1-row `certificate_index_meta`.
        // Verify `(first, last)` against O(log N) PK seeks; only fall back to a one-time
        // `COUNT(*)` scan on legacy pre-migration DBs where `certificate_index_meta` is absent
        // or out of sync with the table bounds.
        let cert_index_init = {
            let (actual_first, actual_last, reconciled): (Option<u64>, Option<u64>, u64) = conn
                .query_row(
                    "SELECT (SELECT MIN(height) FROM finality_certificates),
                            (SELECT MAX(height) FROM finality_certificates),
                            COALESCE((SELECT checked_height FROM local_reconciliation WHERE id=1), 0)",
                    [],
                    |r| {
                        Ok((
                            r.get::<_, Option<i64>>(0)?.map(|n| n as u64),
                            r.get::<_, Option<i64>>(1)?.map(|n| n as u64),
                            r.get::<_, i64>(2)? as u64,
                        ))
                    },
                )?;
            let meta_row: Option<(Option<u64>, Option<u64>, u64)> = conn
                .query_row(
                    "SELECT first_height, last_height, cert_count FROM certificate_index_meta WHERE id = 1",
                    [],
                    |r| {
                        Ok((
                            r.get::<_, Option<i64>>(0)?.map(|n| n as u64),
                            r.get::<_, Option<i64>>(1)?.map(|n| n as u64),
                            r.get::<_, i64>(2)? as u64,
                        ))
                    },
                )
                .optional()?;
            let count = match meta_row {
                Some((mf, ml, mc))
                    if mf == actual_first
                        && ml == actual_last
                        && (actual_first.is_none() || mc > 0) =>
                {
                    mc
                }
                _ => {
                    let computed: u64 = if actual_first.is_none() {
                        0
                    } else {
                        conn.query_row(
                            "SELECT COUNT(*) FROM finality_certificates",
                            [],
                            |r| Ok(r.get::<_, i64>(0)? as u64),
                        )?
                    };
                    conn.execute(
                        "INSERT OR REPLACE INTO certificate_index_meta (id, first_height, last_height, cert_count) VALUES (1, ?1, ?2, ?3)",
                        params![
                            actual_first.map(|h| i64::try_from(h)).transpose()?,
                            actual_last.map(|h| i64::try_from(h)).transpose()?,
                            i64::try_from(computed)?,
                        ],
                    )?;
                    computed
                }
            };
            CertificateIndex {
                first: actual_first,
                last: actual_last,
                count,
                reconciled,
            }
        };

        let conn_arc = Arc::new(Mutex::new(conn));
        let page_store = Arc::new(SqlitePageStore::new(db_path, use_wal, conn_arc.clone()));
        if !init_smt_pages_for_lru.is_empty() {
            page_store.put_pages(&init_smt_pages_for_lru);
        }
        cache.set_smt_page_loader(page_store.clone());

        Ok(Self {
            history_tier: None,
            writer_lock: Mutex::new(()),
            conn: conn_arc,
            cache,
            page_store,
            next_smt_page_id: Mutex::new(init_next_smt_page_id),
            hot_nullifiers: RwLock::new(init_hot_nullifiers),
            history_enabled,
            history_retention_blocks,
            block_hash_cache: RwLock::new(BlockHashIndexCache::bounded(MAX_RAM_BLOCK_HASH_CACHE)),
            cert_index_cache: RwLock::new(cert_index_init),
            signer_sidecar_path,
            signer_lease_path,
            lease_holder_id,
            lease_fencing_token: Mutex::new(lease_fencing_token),
            lease_acquired_ms,
            lease_ttl_ms,
            signer_wal_appends_since_compact: Mutex::new(loaded_wal_lines),
            _signer_lock: signer_lock,
        })
    }

    fn verify_and_renew_lease_locked(&self, conn: &Connection) -> Result<u64> {
        let (Some(ref lease_path), Some(ref holder_id)) =
            (&self.signer_lease_path, &self.lease_holder_id)
        else {
            return Ok(0);
        };
        let expected_token = *self.lease_fencing_token.lock().unwrap();
        // [STATE-01] Fail closed if lease file or SQLite lease row is missing/deleted!
        let Some(file_rec) = read_lease_file(lease_path)? else {
            bail!(
                "fenced stale writer: signer lease file {} missing or empty",
                lease_path.display()
            );
        };
        if file_rec.holder_id != *holder_id || file_rec.fencing_token != expected_token {
            bail!(
                "fenced stale writer: lease file owned by '{}' token={}, expected '{}' token={}",
                file_rec.holder_id,
                file_rec.fencing_token,
                holder_id,
                expected_token
            );
        }
        let db_row: Option<(String, u64)> = conn
            .query_row(
                "SELECT holder_id, fencing_token FROM validator_signer_lease WHERE id = 1",
                [],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as u64)),
            )
            .optional()?;
        let Some((db_holder, db_token)) = db_row else {
            bail!("fenced stale writer: SQLite validator_signer_lease row missing");
        };
        if db_holder != *holder_id || db_token != expected_token {
            bail!(
                "fenced stale writer: SQLite lease owned by '{}' token={}, expected '{}' token={}",
                db_holder,
                db_token,
                holder_id,
                expected_token
            );
        }
        let now_ms = unix_now_ms();
        let updated = conn.execute(
            "UPDATE validator_signer_lease SET heartbeat_ms = ?1, ttl_ms = ?2 WHERE id = 1 AND holder_id = ?3 AND fencing_token = ?4",
            params![
                i64::try_from(now_ms)?,
                i64::try_from(self.lease_ttl_ms)?,
                holder_id,
                i64::try_from(expected_token)?
            ],
        )?;
        if updated != 1 {
            bail!(
                "fenced stale writer: SQLite lease renewal affected {} rows (expected 1)",
                updated
            );
        }
        let rec = SignerLeaseRecord {
            holder_id: holder_id.clone(),
            fencing_token: expected_token,
            acquired_ms: self.lease_acquired_ms,
            heartbeat_ms: now_ms,
            ttl_ms: self.lease_ttl_ms,
        };
        write_lease_file_atomic(lease_path, &rec)?;
        Ok(expected_token)
    }
}

impl StateProvider for SqliteStateProvider {
    fn get_account(&self, addr: &Address) -> Result<Option<Account>> {
        self.cache.get_account(addr)
    }

    fn get_storage(&self, contract: &Address, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.cache.get_storage(contract, key)
    }

    fn get_code(&self, code_hash: &[u8; 32]) -> Result<Option<Vec<u8>>> {
        self.cache.get_code(code_hash)
    }

    fn has_nullifier(&self, nullifier: &[u8; 32]) -> Result<bool> {
        if self.hot_nullifiers.read().unwrap().contains(nullifier) {
            return Ok(true);
        }
        self.page_store.has_nullifier_in_db(nullifier)
    }

    fn is_known_note_root(&self, root: &[u8; 32]) -> Result<bool> {
        self.cache.is_known_note_root(root)
    }

    fn note_merkle_path(&self, leaf_index: u64) -> Result<Option<NoteMerklePath>> {
        self.cache.note_merkle_path(leaf_index)
    }

    fn list_notes(&self, from_index: u64, limit: usize) -> Result<Vec<ShieldedNoteRecord>> {
        self.cache.list_notes(from_index, limit)
    }

    fn state_roots(&self) -> Result<StateRoots> {
        self.cache.state_roots()
    }

    fn get_chain_meta(&self) -> Result<ChainMeta> {
        self.cache.get_chain_meta()
    }

    fn commit_chain_meta(&self, meta: ChainMeta) -> Result<()> {
        let json = serde_json::to_string(&meta)?;
        let _writer = self.writer_lock.lock().unwrap();
        {
            let conn = self.conn.lock().unwrap();
            conn.execute(
                "INSERT OR REPLACE INTO chain_meta (id, meta_json) VALUES (1, ?1)",
                params![json],
            )?;
        }
        let mut guard = self.cache.inner.write().unwrap();
        guard.meta = meta;
        Ok(())
    }

    fn persist_block_and_receipts(
        &self,
        height: u64,
        block_json: &str,
        receipts: &[([u8; 32], String)],
    ) -> Result<()> {
        let height_i64 = i64::try_from(height)?;
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO blocks (height, block_json) VALUES (?1, ?2) ON CONFLICT(height) DO UPDATE SET block_json = excluded.block_json",
            params![height_i64, block_json],
        )?;
        {
            let mut stmt = tx.prepare_cached(
                "INSERT OR REPLACE INTO receipts (tx_hash, block_height, receipt_json) VALUES (?1, ?2, ?3)",
            )?;
            for (h, rj) in receipts {
                stmt.execute(params![h.as_slice(), height_i64, rj])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    fn persist_block_hash_index(&self, height: u64, block_hash: [u8; 32]) -> Result<()> {
        let height_i64 = i64::try_from(height)?;
        {
            let conn = self.conn.lock().unwrap();
            conn.execute(
                "UPDATE blocks SET block_hash = ?1 WHERE height = ?2",
                params![block_hash.as_slice(), height_i64],
            )?;
        }
        self.block_hash_cache
            .write()
            .unwrap()
            .insert(block_hash, height);
        Ok(())
    }

    fn load_block_height_by_hash(&self, block_hash: &[u8; 32]) -> Result<Option<u64>> {
        if let Some(h) = self.block_hash_cache.read().unwrap().get(block_hash) {
            return Ok(Some(h));
        }
        let db_hit: Option<i64> = {
            let conn = self.conn.lock().unwrap();
            conn.query_row(
                "SELECT height FROM blocks WHERE block_hash = ?1 LIMIT 1",
                params![block_hash.as_slice()],
                |r| r.get(0),
            )
            .optional()?
        };
        if let Some(h) = db_hit {
            let height = u64::try_from(h)?;
            self.block_hash_cache
                .write()
                .unwrap()
                .insert(*block_hash, height);
            return Ok(Some(height));
        }
        Ok(None)
    }

    #[allow(clippy::type_complexity)]
    fn snapshot_account_proof(
        &self,
        addr: &Address,
        storage_keys: &[Vec<u8>],
    ) -> Result<(
        u64,
        StateRoots,
        Account,
        Option<Vec<(bool, [u8; 32])>>,
        Vec<(Vec<u8>, Option<Vec<u8>>, Option<Vec<(bool, [u8; 32])>>)>,
    )> {
        self.cache.snapshot_account_proof(addr, storage_keys)
    }

    fn snapshot_note_merkle_path(
        &self,
        leaf_index: u64,
    ) -> Result<(u64, [u8; 32], Option<NoteMerklePath>)> {
        self.cache.snapshot_note_merkle_path(leaf_index)
    }

    fn snapshot_storage_slot(
        &self,
        addr: &Address,
        key: &[u8],
    ) -> Result<(u64, StateRoots, Option<Vec<u8>>)> {
        self.cache.snapshot_storage_slot(addr, key)
    }

    #[allow(clippy::type_complexity)]
    fn snapshot_code_info(
        &self,
        addr: &Address,
        storage_keys: &[&[u8]],
    ) -> Result<(u64, StateRoots, Account, Option<Vec<u8>>, Vec<Option<Vec<u8>>>)> {
        self.cache.snapshot_code_info(addr, storage_keys)
    }

    fn load_persisted_block_json(&self, height: u64) -> Result<Option<String>> {
        if height > i64::MAX as u64 {
            return Ok(None);
        }
        let row: Option<SqlValue> = self.conn.lock().unwrap().query_row(
            "SELECT block_json FROM blocks WHERE height = ?1",
            params![height as i64], |r| r.get(0),
        ).optional()?;
        match row {
            Some(raw) => Ok(Some(self.decode_block_sql_value(height, raw)?)),
            None => Ok(None),
        }
    }

    fn load_persisted_receipt_json(&self, tx_hash: &[u8; 32]) -> Result<Option<String>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT receipt_json FROM receipts WHERE tx_hash = ?1",
            params![tx_hash.as_slice()],
            |r| r.get(0),
        )
        .optional()
        .map_err(Into::into)
    }

    fn persist_finality_certificate(&self, height: u64, cert_json: &str) -> Result<()> {
        let height_i64 = i64::try_from(height)?;
        let _writer = self.writer_lock.lock().unwrap();
        let inserted_new = {
            let mut conn = self.conn.lock().unwrap();
            let tx = conn.transaction()?;
            let existed: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM finality_certificates WHERE height = ?1)",
                params![height_i64],
                |r| r.get::<_, i64>(0),
            )? != 0;
            tx.execute(
                "INSERT INTO finality_certificates (height, cert_json) VALUES (?1, ?2) ON CONFLICT(height) DO UPDATE SET cert_json = excluded.cert_json",
                params![height_i64, cert_json],
            )?;
            if !existed {
                tx.execute(
                    "INSERT INTO certificate_index_meta (id, first_height, last_height, cert_count)
                     VALUES (1, ?1, ?1, 1)
                     ON CONFLICT(id) DO UPDATE SET
                         first_height = CASE WHEN first_height IS NULL OR excluded.first_height < first_height THEN excluded.first_height ELSE first_height END,
                         last_height = CASE WHEN last_height IS NULL OR excluded.last_height > last_height THEN excluded.last_height ELSE last_height END,
                         cert_count = cert_count + 1",
                    params![height_i64],
                )?;
            }
            tx.commit()?;
            !existed
        };
        if inserted_new {
            let mut idx = self.cert_index_cache.write().unwrap();
            idx.first = Some(idx.first.map_or(height, |f| f.min(height)));
            idx.last = Some(idx.last.map_or(height, |l| l.max(height)));
            idx.count = idx.count.saturating_add(1);
        }
        {
            let mut guard = self.cache.inner.write().unwrap();
            guard.finality_certs.insert(height, cert_json.to_string());
            while guard.finality_certs.len() > MAX_RAM_FINALITY_CERTS {
                if let Some(oldest) = guard.finality_certs.keys().next().copied() {
                    guard.finality_certs.remove(&oldest);
                } else {
                    break;
                }
            }
        }
        Ok(())
    }

    fn repair_finality_row(&self, height: u64, old: &str, new: &str) -> Result<bool> {
        let _writer = self.writer_lock.lock().unwrap();
        {
            let mut conn = self.conn.lock().unwrap();
            let tx = conn.transaction()?;
            let changed = tx.execute(
                "UPDATE finality_certificates SET cert_json=?1 WHERE height=?2 AND cert_json=?3",
                params![new, i64::try_from(height)?, old],
            )?;
            if changed != 1 { return Ok(false); }
            // Keep a local audit copy, outside all exported history indices.
            tx.execute_batch("CREATE TABLE IF NOT EXISTS replaced_finality_certificates (
                height INTEGER PRIMARY KEY, previous_json TEXT NOT NULL)")?;
            tx.execute("INSERT OR IGNORE INTO replaced_finality_certificates VALUES (?1, ?2)",
                       params![i64::try_from(height)?, old])?;
            tx.commit()?;
        }
        let mut cache = self.cache.inner.write().unwrap();
        if let Some(row) = cache.finality_certs.get_mut(&height) {
            *row = new.to_owned();
        }
        Ok(true)
    }

    fn load_finality_certificate_json(&self, height: u64) -> Result<Option<String>> {
        if height > i64::MAX as u64 {
            return Ok(None);
        }
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT cert_json FROM finality_certificates WHERE height = ?1",
            params![height as i64],
            |r| r.get(0),
        )
        .optional()
        .map_err(Into::into)
    }

    fn load_latest_finality_certificate_json(&self) -> Result<Option<String>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT cert_json FROM finality_certificates ORDER BY height DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(Into::into)
    }

    fn load_nearest_finality_certificate_json(&self, min_height: u64) -> Result<Option<String>> {
        if min_height > i64::MAX as u64 {
            return Ok(None);
        }
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT cert_json FROM finality_certificates WHERE height >= ?1 ORDER BY height ASC LIMIT 1",
            params![min_height as i64],
            |r| r.get(0),
        )
        .optional()
        .map_err(Into::into)
    }

    fn first_certificate_heights(&self, limit: usize) -> Result<Vec<u64>> {
        let safe_limit = limit.min(MAX_QUERY_LIMIT);
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare_cached(
            "SELECT height FROM finality_certificates WHERE height > 0 ORDER BY height LIMIT ?1",
        )?;
        let rows = stmt.query_map([safe_limit as i64], |r| r.get::<_, i64>(0).map(|h| h as u64))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    fn certificate_index(&self) -> Result<CertificateIndex> {
        Ok(*self.cert_index_cache.read().unwrap())
    }

    fn mark_reconciled(&self, height: u64) -> Result<()> {
        {
            let conn = self.conn.lock().unwrap();
            if conn.execute(
                "INSERT INTO local_reconciliation (id, checked_height)
                 SELECT 1, height FROM finality_certificates WHERE height=?1
                 ON CONFLICT(id) DO UPDATE SET checked_height=MAX(checked_height,excluded.checked_height)",
                params![i64::try_from(height)?],
            )? != 1 {
                bail!("reconciliation endpoint absent from index");
            }
        }
        let mut idx = self.cert_index_cache.write().unwrap();
        idx.reconciled = idx.reconciled.max(height);
        Ok(())
    }

    fn list_finality_certificate_jsons(&self) -> Result<Vec<(u64, String)>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT height, cert_json FROM finality_certificates ORDER BY height ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((r.get::<_, i64>(0)? as u64, r.get::<_, String>(1)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    fn list_finality_certificate_heights_paged(
        &self,
        after_height: u64,
        limit: usize,
    ) -> Result<(Vec<u64>, u64)> {
        let total = self.cert_index_cache.read().unwrap().count;
        if after_height > i64::MAX as u64 {
            return Ok((Vec::new(), total));
        }
        let conn = self.conn.lock().unwrap();
        let safe_limit = limit.min(MAX_QUERY_LIMIT);
        let mut stmt = conn.prepare_cached(
            "SELECT height FROM finality_certificates WHERE height > ?1 ORDER BY height ASC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![after_height as i64, safe_limit as i64], |r| {
            Ok(r.get::<_, i64>(0)? as u64)
        })?;
        let mut out = Vec::with_capacity(safe_limit.min(1024));
        for row in rows {
            out.push(row?);
        }
        Ok((out, total))
    }

    fn list_finality_certificate_jsons_paged(
        &self,
        after_height: u64,
        limit: usize,
    ) -> Result<Vec<(u64, String)>> {
        if after_height > i64::MAX as u64 {
            return Ok(Vec::new());
        }
        let safe_limit = limit.min(MAX_QUERY_LIMIT);
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare_cached(
            "SELECT height, cert_json FROM finality_certificates WHERE height > ?1 ORDER BY height ASC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![after_height as i64, safe_limit as i64], |r| {
            Ok((r.get::<_, i64>(0)? as u64, r.get::<_, String>(1)?))
        })?;
        let mut out = Vec::with_capacity(safe_limit.min(256));
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    fn is_signer_initialized(&self, chain_id: u64, validator: &Address) -> Result<bool> {
        self.cache.is_signer_initialized(chain_id, validator)
    }

    fn mark_signer_initialized(&self, chain_id: u64, validator: &Address) -> Result<()> {
        let _writer = self.writer_lock.lock().unwrap();
        let mut guard = self.cache.inner.write().unwrap();
        if guard.initialized_signers.contains(&(chain_id, *validator)) {
            return Ok(());
        }
        let chain_id_i64 = i64::try_from(chain_id)?;
        if let Some(ref sidecar_path) = self.signer_sidecar_path {
            SignerWatermarkSidecar::append_init(sidecar_path, chain_id, validator)?;
            guard.initialized_signers.insert((chain_id, *validator));
            *self.signer_wal_appends_since_compact.lock().unwrap() += 1;
        }
        {
            let conn = self.conn.lock().unwrap();
            conn.execute(
                "INSERT OR IGNORE INTO validator_signer_identities (chain_id, validator) VALUES (?1, ?2)",
                params![chain_id_i64, validator.as_bytes().as_slice()],
            )?;
        }
        guard.initialized_signers.insert((chain_id, *validator));
        Ok(())
    }

    fn record_signed_checkpoint(
        &self,
        chain_id: u64,
        validator: &Address,
        height: u64,
        block_hash: [u8; 32],
    ) -> Result<()> {
        let chain_id_i64 = i64::try_from(chain_id)?;
        let height_i64 = i64::try_from(height)?;
        let _writer = self.writer_lock.lock().unwrap();
        let mut guard = self.cache.inner.write().unwrap();
        // Check existing local watermark BEFORE mutating disk or RAM (`[P0-02]`)!
        if let Some(existing_map) = guard.local_signer_watermarks.get(&(chain_id, *validator)) {
            if let Some(&prev) = existing_map.get(&height) {
                if prev != block_hash {
                    bail!(
                        "equivocation guard: validator {} already signed block {} at height {}, refusing conflicting block {}",
                        validator.to_bech32m(),
                        hex::encode(prev),
                        height,
                        hex::encode(block_hash)
                    );
                }
                return Ok(());
            }
        }
        // [STATE-02] Refuse signing any height `<= floor_height` unless matched by a retained entry above!
        if let Some(&floor) = guard.signer_watermark_floors.get(&(chain_id, *validator)) {
            if height <= floor {
                bail!(
                    "equivocation guard: height {height} is at or below compacted signer watermark floor {floor} for validator {}",
                    validator.to_bech32m()
                );
            }
        }
        // Enforce cross-host fencing lease BEFORE appending to WAL or SQLite (`[A01]`)!
        {
            let conn = self.conn.lock().unwrap();
            self.verify_and_renew_lease_locked(&conn)?;
        }
        // O(1) durable append to WAL FIRST, then immediately reflect durable WAL entry in RAM (`[A-L02]`)
        // so even a subsequent SQLite error leaves RAM refusing any conflicting height!
        if let Some(ref sidecar_path) = self.signer_sidecar_path {
            SignerWatermarkSidecar::append(sidecar_path, chain_id, validator, height, block_hash)?;
            guard.initialized_signers.insert((chain_id, *validator));
            guard
                .local_signer_watermarks
                .entry((chain_id, *validator))
                .or_default()
                .insert(height, block_hash);
            guard.meta.signed_checkpoint_hashes.insert(height, block_hash);
        }
        {
            let conn = self.conn.lock().unwrap();
            conn.execute(
                "INSERT INTO validator_signer_watermarks (chain_id, validator, height, block_hash) VALUES (?1, ?2, ?3, ?4)",
                params![
                    chain_id_i64,
                    validator.as_bytes().as_slice(),
                    height_i64,
                    block_hash.as_slice()
                ],
            )?;
        }
        guard.initialized_signers.insert((chain_id, *validator));
        guard
            .local_signer_watermarks
            .entry((chain_id, *validator))
            .or_default()
            .insert(height, block_hash);
        guard.meta.signed_checkpoint_hashes.insert(height, block_hash);

        self.maybe_compact_signer_wal_locked(&mut guard)?;
        Ok(())
    }

    fn is_durable_signer(&self) -> bool {
        self.signer_sidecar_path.is_some() && self._signer_lock.is_some()
    }

    fn signer_fencing_info(&self) -> Option<(String, u64)> {
        let holder = self.lease_holder_id.as_ref()?.clone();
        let token = *self.lease_fencing_token.lock().unwrap();
        if token == 0 {
            None
        } else {
            Some((holder, token))
        }
    }

    fn refresh_signer_lease(&self) -> Result<u64> {
        let conn = self.conn.lock().unwrap();
        self.verify_and_renew_lease_locked(&conn)
    }

    fn release_signer_lease(&self) -> Result<()> {
        self.release_signer_lease_inner()
    }

    fn get_sponsor_budget(&self, sponsor_id: &[u8; 32]) -> Result<Option<SponsorBudget>> {
        self.cache.get_sponsor_budget(sponsor_id)
    }

    fn has_sponsor_nonce(&self, sponsor_id: &[u8; 32], nonce: u64) -> Result<bool> {
        self.cache.has_sponsor_nonce(sponsor_id, nonce)
    }

    fn get_sponsor_epoch(&self, sponsor_id: &[u8; 32]) -> Result<u64> {
        self.cache.get_sponsor_epoch(sponsor_id)
    }

    fn register_sponsor_budget(&self, budget: SponsorBudget) -> Result<()> {
        let json = serde_json::to_string(&budget)?;
        let _writer = self.writer_lock.lock().unwrap();
        {
            let conn = self.conn.lock().unwrap();
            conn.execute(
                "INSERT OR REPLACE INTO sponsor_budgets (sponsor_id, budget_json) VALUES (?1, ?2)",
                params![budget.sponsor_id.as_slice(), json],
            )?;
        }
        let mut guard = self.cache.inner.write().unwrap();
        guard.sponsor_budgets.insert(budget.sponsor_id, budget);
        Ok(())
    }

    fn get_custody_state(&self, contract: &Address) -> Result<Option<ContractCustodyState>> {
        self.cache.get_custody_state(contract)
    }

    fn get_custody_bucket(
        &self,
        contract: &Address,
        bucket_id: &[u8; 32],
    ) -> Result<Option<ReservedBucket>> {
        self.cache.get_custody_bucket(contract, bucket_id)
    }

    fn get_custody_note(
        &self,
        contract: &Address,
        note_cm: &[u8; 32],
    ) -> Result<Option<CustodyNoteRecord>> {
        self.cache.get_custody_note(contract, note_cm)
    }

    fn has_spent_custody_note(&self, note_cm: &[u8; 32]) -> Result<bool> {
        self.cache.has_spent_custody_note(note_cm)
    }

    fn set_note_tree_epoch_capacity(&self, capacity: u64) {
        self.cache.set_note_tree_epoch_capacity(capacity);
    }

    fn note_tree_epoch_capacity(&self) -> u64 {
        self.cache.note_tree_epoch_capacity()
    }

    fn list_epoch_notes(
        &self,
        epoch: u64,
        from_index: u64,
        limit: usize,
    ) -> Result<Vec<ShieldedNoteRecord>> {
        if epoch == self.note_tree_epoch() {
            return self.list_notes(from_index, limit);
        }
        if epoch > i64::MAX as u64 || from_index > i64::MAX as u64 {
            return Ok(Vec::new());
        }
        let safe_limit = limit.min(MAX_QUERY_LIMIT);
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT local_index, commitment, encrypted_json FROM historical_epoch_notes WHERE epoch = ?1 AND local_index >= ?2 ORDER BY local_index ASC LIMIT ?3",
        )?;
        let rows = stmt.query_map(
            params![epoch as i64, from_index as i64, safe_limit as i64],
            |r| {
                Ok((
                    r.get::<_, i64>(0)? as u64,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, SqlValue>(2)?,
                ))
            },
        )?;
        let mut out = Vec::new();
        for row in rows {
            let (leaf_index, cm_vec, enc_raw) = row?;
            let cm: [u8; 32] = cm_vec
                .try_into()
                .map_err(|_| anyhow::anyhow!("corrupt historical note commitment in SQLite"))?;
            let encrypted_note = decode_encrypted_note_sql_value(enc_raw)?;
            out.push(ShieldedNoteRecord {
                leaf_index,
                commitment: cm,
                encrypted_note,
            });
        }
        Ok(out)
    }

    fn historical_note_merkle_path(
        &self,
        epoch: u64,
        local_index: u64,
    ) -> Result<Option<(NoteMerklePath, [u8; 32])>> {
        if epoch == self.note_tree_epoch() {
            return self.cache.historical_note_merkle_path(epoch, local_index);
        }
        if epoch > i64::MAX as u64 || local_index > i64::MAX as u64 {
            return Ok(None);
        }
        let conn = self.conn.lock().unwrap();
        // Fast O(depth) indexed lookup using persisted `historical_epoch_roots` + `historical_epoch_nodes` (`[A07]`)!
        let indexed_meta: Option<(u64, Vec<u8>)> = conn
            .query_row(
                "SELECT leaf_count, root FROM historical_epoch_roots WHERE epoch = ?1",
                params![epoch as i64],
                |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, Vec<u8>>(1)?)),
            )
            .optional()?;
        if let Some((leaf_count, root_vec)) = indexed_meta {
            if local_index >= leaf_count {
                return Ok(None);
            }
            let root: [u8; 32] = root_vec
                .try_into()
                .map_err(|_| anyhow::anyhow!("corrupt historical epoch root in SQLite"))?;
            let zero_hashes = NoteCommitmentTree::new().zero_hashes().to_vec();
            let mut siblings = Vec::with_capacity(NOTE_TREE_DEPTH);
            let mut cur_idx = local_index;
            let mut chunk_stmt = conn.prepare_cached(
                "SELECT SUBSTR(hashes, ?4, 32) FROM historical_epoch_node_chunks WHERE epoch = ?1 AND depth = ?2 AND chunk_idx = ?3",
            )?;
            let mut leaf_stmt = conn.prepare_cached(
                "SELECT commitment FROM historical_epoch_notes WHERE epoch = ?1 AND local_index = ?2",
            )?;
            let mut node_stmt = conn.prepare_cached(
                "SELECT hash FROM historical_epoch_nodes WHERE epoch = ?1 AND depth = ?2 AND node_index = ?3",
            )?;
            for depth in 0..NOTE_TREE_DEPTH {
                let is_right_sibling = (cur_idx & 1) == 0;
                let sibling_idx = if is_right_sibling {
                    cur_idx + 1
                } else {
                    cur_idx - 1
                };
                let chunk_idx = sibling_idx / (HISTORICAL_EPOCH_CHUNK_NODES as u64);
                let byte_offset = ((sibling_idx % (HISTORICAL_EPOCH_CHUNK_NODES as u64)) * 32 + 1) as i64;
                let chunk_bytes: Option<Vec<u8>> = chunk_stmt
                    .query_row(
                        params![epoch as i64, depth as i64, chunk_idx as i64, byte_offset],
                        |r| r.get(0),
                    )
                    .optional()?;
                let sib_bytes: Option<Vec<u8>> = if chunk_bytes.as_ref().map(|v| v.len() == 32).unwrap_or(false) {
                    chunk_bytes
                } else if depth == 0 {
                    leaf_stmt
                        .query_row(params![epoch as i64, sibling_idx as i64], |r| r.get(0))
                        .optional()?
                } else {
                    node_stmt
                        .query_row(
                            params![epoch as i64, depth as i64, sibling_idx as i64],
                            |r| r.get(0),
                        )
                        .optional()?
                };
                let sibling_hash: [u8; 32] = match sib_bytes {
                    Some(v) => v
                        .try_into()
                        .map_err(|_| anyhow::anyhow!("corrupt historical epoch node in SQLite"))?,
                    None => zero_hashes[depth],
                };
                siblings.push((is_right_sibling, sibling_hash));
                cur_idx /= 2;
            }
            return Ok(Some((NoteMerklePath { leaf_index: local_index, siblings }, root)));
        }
        // Legacy fallback for epochs persisted before `historical_epoch_roots` indexing existed.
        let mut stmt = conn.prepare(
            "SELECT commitment FROM historical_epoch_notes WHERE epoch = ?1 ORDER BY local_index ASC",
        )?;
        let rows = stmt.query_map(params![epoch as i64], |r| r.get::<_, Vec<u8>>(0))?;
        let mut leaves = Vec::new();
        for row in rows {
            let cm: [u8; 32] = row?
                .try_into()
                .map_err(|_| anyhow::anyhow!("corrupt historical note commitment in SQLite"))?;
            leaves.push(cm);
        }
        if leaves.is_empty() {
            return Ok(None);
        }
        let tree = NoteCommitmentTree::from_leaves(leaves);
        let root = tree.root();
        Ok(tree.merkle_path(local_index).map(|p| (p, root)))
    }

    fn rollover_note_tree_epoch(&self) -> Result<(u64, [u8; 32])> {
        // `[CRIT-02]` Zero-clone SQLite-side rollover: read metadata + precomputed packed manifest
        // under shared read lock, archive via atomic SQL `INSERT ... SELECT` without cloning
        // `guard.notes` (~1.57 GiB) or holding `cache.inner.write()` during SQLite I/O!
        let _writer = self.writer_lock.lock().unwrap();
        let (
            archived_epoch,
            archived_root,
            archived_leaf_count,
            archived_all_levels,
            epoch_digest,
            next_meta,
            new_tree,
            new_root,
            next_known,
            next_history,
        ) = {
            let guard = self.cache.inner.read().unwrap();
            let archived_epoch = guard.meta.note_tree_epoch;
            let archived_root = guard.note_tree.root();
            let archived_leaf_count = guard.note_tree.len() as u64;
            let archived_all_levels = guard.note_tree.levels().to_vec();
            let epoch_digest = {
                let cache = guard.sync_notes_manifest_cache();
                compute_archived_epoch_digest_from_packed(
                    archived_epoch,
                    &archived_root,
                    guard.notes.len(),
                    &cache.2,
                    &[],
                )
            };
            let mut next_meta = guard.meta.clone();
            if !next_meta.retained_epoch_note_roots.contains(&archived_root) {
                next_meta.retained_epoch_note_roots.push(archived_root);
            }
            next_meta.note_tree_epoch = next_meta.note_tree_epoch.saturating_add(1);
            let new_tree = NoteCommitmentTree::default();
            let new_root = new_tree.root();
            let mut next_known = guard.known_note_roots.clone();
            let mut next_history = guard.note_root_history.clone();
            for r in [archived_root, new_root] {
                if next_known.insert(r) {
                    next_history.push_back(r);
                    while next_history.len() > MAX_RETAINED_NOTE_ROOTS {
                        if let Some(evicted) = next_history.pop_front() {
                            next_known.remove(&evicted);
                        }
                    }
                }
            }
            (
                archived_epoch,
                archived_root,
                archived_leaf_count,
                archived_all_levels,
                epoch_digest,
                next_meta,
                new_tree,
                new_root,
                next_known,
                next_history,
            )
        };
        let meta_json = serde_json::to_string(&next_meta)?;
        {
            let mut conn = self.conn.lock().unwrap();
            let tx = conn.transaction()?;
            tx.execute(
                "INSERT OR REPLACE INTO historical_epoch_notes (epoch, local_index, commitment, encrypted_json) \
                 SELECT ?1, leaf_index, commitment, encrypted_json FROM shielded_notes",
                params![i64::try_from(archived_epoch)?],
            )?;
            tx.execute(
                "INSERT OR REPLACE INTO historical_epoch_roots (epoch, leaf_count, root, epoch_digest) VALUES (?1, ?2, ?3, ?4)",
                params![
                    i64::try_from(archived_epoch)?,
                    i64::try_from(archived_leaf_count)?,
                    archived_root.as_slice(),
                    epoch_digest.as_slice()
                ],
            )?;
            write_chunked_epoch_levels(&tx, archived_epoch, &archived_all_levels)?;
            tx.execute("DELETE FROM shielded_notes", [])?;
            tx.execute("DELETE FROM note_roots", [])?;
            {
                let mut root_stmt = tx.prepare_cached("INSERT INTO note_roots (root) VALUES (?1)")?;
                for r in &next_history {
                    root_stmt.execute(params![r.as_slice()])?;
                }
            }
            tx.execute(
                "INSERT OR REPLACE INTO chain_meta (id, meta_json) VALUES (1, ?1)",
                params![meta_json],
            )?;
            tx.commit()?;
        }
        let mut guard = self.cache.inner.write().unwrap();
        guard
            .cached_historical_epoch_digests
            .insert(archived_epoch, (archived_root, epoch_digest));
        guard.meta = next_meta;
        guard.notes.clear();
        guard.note_tree = new_tree;
        guard.known_note_roots = next_known;
        guard.note_root_history = next_history;
        guard.roots.note_root = new_root;
        guard.roots.state_root = fold_custody_notes_into_state_root(
            fold_custody_into_state_root(
                compute_unified_state_root(
                    &guard.roots.accounts_root,
                    &guard.roots.note_root,
                    &guard.roots.nullifier_root,
                ),
                compute_custody_commitment(&guard.custody_states, &guard.custody_buckets),
            ),
            compute_custody_notes_commitment(&guard.custody_notes, &guard.spent_custody_notes),
        );
        Ok((guard.meta.note_tree_epoch, archived_root))
    }

    fn get_signed_checkpoint_hashes(
        &self,
        chain_id: u64,
        validator: &Address,
    ) -> Result<BTreeMap<u64, [u8; 32]>> {
        self.cache.get_signed_checkpoint_hashes(chain_id, validator)
    }

    fn record_bft_vote(
        &self,
        chain_id: u64,
        validator: &Address,
        height: u64,
        round: u32,
        vote_type: &str,
        block_hash: [u8; 32],
    ) -> Result<()> {
        let chain_id_i64 = i64::try_from(chain_id)?;
        let height_i64 = i64::try_from(height)?;
        let round_i64 = i64::from(round);
        let _writer = self.writer_lock.lock().unwrap();
        let mut guard = self.cache.inner.write().unwrap();
        let key = (height, round, vote_type.to_string());
        if let Some(existing_map) = guard.local_bft_votes.get(&(chain_id, *validator)) {
            if let Some(&prev) = existing_map.get(&key) {
                if prev != block_hash {
                    bail!(
                        "bft equivocation guard: validator {} already signed {vote_type} for {} at ({height}, r={round}), refusing {}",
                        validator.to_bech32m(),
                        hex::encode(prev),
                        hex::encode(block_hash)
                    );
                }
                return Ok(());
            }
        }
        if let Some(&floor) = guard.signer_watermark_floors.get(&(chain_id, *validator)) {
            if height <= floor {
                bail!(
                    "bft equivocation guard: height {height} is at or below compacted signer floor {floor} for validator {}",
                    validator.to_bech32m()
                );
            }
        }
        {
            let conn = self.conn.lock().unwrap();
            self.verify_and_renew_lease_locked(&conn)?;
        }
        if let Some(ref sidecar_path) = self.signer_sidecar_path {
            SignerWatermarkSidecar::append_bft_vote(
                sidecar_path,
                chain_id,
                validator,
                height,
                round,
                vote_type,
                block_hash,
            )?;
            // [A-L02] Reflect durable WAL append in RAM immediately so any subsequent SQLite error
            // still leaves RAM refusing conflicting votes at `(height, round, vote_type)`.
            guard.initialized_signers.insert((chain_id, *validator));
            guard
                .local_bft_votes
                .entry((chain_id, *validator))
                .or_default()
                .insert(key.clone(), block_hash);
        }
        {
            let conn = self.conn.lock().unwrap();
            conn.execute(
                "INSERT INTO validator_bft_votes (chain_id, validator, height, round, vote_type, block_hash) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    chain_id_i64,
                    validator.as_bytes().as_slice(),
                    height_i64,
                    round_i64,
                    vote_type,
                    block_hash.as_slice()
                ],
            )?;
        }
        guard.initialized_signers.insert((chain_id, *validator));
        guard
            .local_bft_votes
            .entry((chain_id, *validator))
            .or_default()
            .insert(key, block_hash);

        self.maybe_compact_signer_wal_locked(&mut guard)?;
        Ok(())
    }

    fn get_bft_votes(
        &self,
        chain_id: u64,
        validator: &Address,
    ) -> Result<BTreeMap<(u64, u32, String), [u8; 32]>> {
        self.cache.get_bft_votes(chain_id, validator)
    }

    fn load_bft_lock_state(
        &self,
        chain_id: u64,
        validator: &Address,
    ) -> Result<Option<BftLockState>> {
        self.cache.load_bft_lock_state(chain_id, validator)
    }

    fn save_bft_lock_state(
        &self,
        chain_id: u64,
        validator: &Address,
        lock: &BftLockState,
    ) -> Result<()> {
        let chain_id_i64 = i64::try_from(chain_id)?;
        let _writer = self.writer_lock.lock().unwrap();
        let mut guard = self.cache.inner.write().unwrap();
        // [A-C02] Enforce monotonic lock transition at the storage layer BEFORE touching WAL or SQLite!
        validate_bft_lock_transition(guard.local_bft_locks.get(&(chain_id, *validator)), lock)?;
        {
            let conn = self.conn.lock().unwrap();
            self.verify_and_renew_lease_locked(&conn)?;
        }
        if let Some(ref sidecar_path) = self.signer_sidecar_path {
            SignerWatermarkSidecar::append_bft_lock(sidecar_path, chain_id, validator, lock)?;
            guard.initialized_signers.insert((chain_id, *validator));
            guard
                .local_bft_locks
                .insert((chain_id, *validator), lock.clone());
        }
        let ljson = serde_json::to_string(lock)?;
        {
            let conn = self.conn.lock().unwrap();
            conn.execute(
                "INSERT OR REPLACE INTO validator_bft_locks (chain_id, validator, lock_json) VALUES (?1, ?2, ?3)",
                params![chain_id_i64, validator.as_bytes().as_slice(), ljson],
            )?;
        }
        guard.initialized_signers.insert((chain_id, *validator));
        guard
            .local_bft_locks
            .insert((chain_id, *validator), lock.clone());
        self.maybe_compact_signer_wal_locked(&mut guard)?;
        Ok(())
    }

    fn compute_manifest_hash(&self) -> Result<[u8; 32]> {
        self.cache.compute_manifest_hash()
    }

    fn compute_manifest_snapshot_header(&self) -> Result<(u64, [u8; 32], StateRoots, [u8; 32])> {
        self.cache.compute_manifest_snapshot_header()
    }

    fn preview_batch_manifest_hash(
        &self,
        batch: &StateWriteBatch,
        preview_roots: &StateRoots,
    ) -> Result<[u8; 32]> {
        self.cache.preview_batch_manifest_hash(batch, preview_roots)
    }

    fn preview_chained_batch_manifest_hash(
        &self,
        ancestors: &[(&StateWriteBatch, StateRoots)],
        batch: &StateWriteBatch,
        preview_roots: &StateRoots,
    ) -> Result<[u8; 32]> {
        self.cache
            .preview_chained_batch_manifest_hash(ancestors, batch, preview_roots)
    }

    fn prove_account_smt(&self, addr: &Address) -> Result<Option<Vec<(bool, [u8; 32])>>> {
        self.cache.prove_account_smt(addr)
    }

    fn prove_storage_smt(
        &self,
        contract: &Address,
        key: &[u8],
    ) -> Result<Option<Vec<(bool, [u8; 32])>>> {
        self.cache.prove_storage_smt(contract, key)
    }

    fn preview_batch_roots(&self, batch: &StateWriteBatch) -> Result<StateRoots> {
        self.cache.preview_batch_roots(batch)
    }

    fn preview_batch_roots_staged(&self, batch: &mut StateWriteBatch) -> Result<StateRoots> {
        self.cache.preview_batch_roots_staged(batch)
    }

    fn preview_chained_batch_roots_staged(
        &self,
        ancestors: &[(&StateWriteBatch, StateRoots)],
        batch: &mut StateWriteBatch,
    ) -> Result<StateRoots> {
        self.cache
            .preview_chained_batch_roots_staged(ancestors, batch)
    }

    fn commit_batch(&self, batch: StateWriteBatch) -> Result<StateRoots> {
        // Serialize all mutators via `writer_lock` FIRST, then stage under a SHARED
        // `cache.inner.read()` lock and drop it completely BEFORE SQLite I/O + `fsync()`!
        // Crash-safety (`[P0-03]`) is strictly preserved because SQLite `tx.commit()?` completes
        // before acquiring the brief `cache.inner.write()` lock for the fast in-memory swap, while
        // concurrent RPC readers (`/status`, `/prover/status`, `/supply`, `fort_call`) NEVER stall
        // behind multi-megabyte SQLite commits.
        let _writer = self.writer_lock.lock().unwrap();
        let (
            will_rollover,
            prev_nf_trie,
            prev_active_leaf_commitments,
            mut staged,
            applied,
            note_root_history_changed,
            prev_note_root_history_len,
        ) = {
            let guard = self.cache.inner.read().unwrap();
            let cap = guard
                .note_tree_epoch_capacity
                .clamp(1, 1u64 << NOTE_TREE_DEPTH);
            let will_rollover = !batch.new_notes.is_empty()
                && ((guard.note_tree.len() as u64).saturating_add(batch.new_notes.len() as u64)
                    > cap
                    || (guard.note_tree.len() as u64) >= cap);
            let prev_nf_trie = guard.nullifier_trie.clone();
            let prev_active_leaf_commitments = if will_rollover {
                guard.note_tree.levels().first().cloned().unwrap_or_default()
            } else {
                Vec::new()
            };
            let sql_rollover_prefix: Option<Vec<u8>> = if will_rollover {
                Some(guard.sync_notes_manifest_cache().2.clone())
            } else {
                None
            };
            let mut staged = MemoryStateInner {
                accounts: guard.accounts.clone(),
                // Roots depend on the tries. No staging pass reads the raw value map.
                storage: BTreeMap::new(),
                storage_tries: guard.storage_tries.clone(),
                accounts_trie: guard.accounts_trie.clone(),
                code: BTreeMap::new(),
                nullifiers: BTreeSet::new(),
                paged_nullifiers: guard.paged_nullifiers,
                nullifier_trie: guard.nullifier_trie.clone(),
                note_tree: if will_rollover {
                    guard.note_tree.clone()
                } else {
                    NoteCommitmentTree::default()
                },
                // `[CRIT-02]` Zero-clone SQLite rollover: NEVER clone `guard.notes` (~1.57 GiB)!
                notes: Vec::new(),
                historical_epoch_notes: BTreeMap::new(),
                historical_epoch_trees: BTreeMap::new(),
                cached_historical_epoch_digests: guard.cached_historical_epoch_digests.clone(),
                sponsor_budgets: guard.sponsor_budgets.clone(),
                sponsor_used_nonces: guard.sponsor_used_nonces.clone(),
                sponsor_budget_epochs: guard.sponsor_budget_epochs.clone(),
                custody_states: guard.custody_states.clone(),
                custody_buckets: guard.custody_buckets.clone(),
                custody_notes: guard.custody_notes.clone(),
                spent_custody_notes: guard.spent_custody_notes.clone(),
                note_tree_epoch_capacity: guard.note_tree_epoch_capacity,
                known_note_roots: guard.known_note_roots.clone(),
                note_root_history: guard.note_root_history.clone(),
                roots: guard.roots,
                meta: guard.meta.clone(),
                finality_certs: BTreeMap::new(),
                local_signer_watermarks: BTreeMap::new(),
                signer_watermark_floors: BTreeMap::new(),
                initialized_signers: BTreeSet::new(),
                local_bft_votes: BTreeMap::new(),
                local_bft_locks: BTreeMap::new(),
                cached_notes_manifest: Arc::new(Mutex::new((0, 0, Vec::new()))),
                earliest_historical_state_height: guard.earliest_historical_state_height,
                account_history: BTreeMap::new(),
                storage_history: BTreeMap::new(),
                custody_history: BTreeMap::new(),
                custody_bucket_history: BTreeMap::new(),
            };
            let applied = staged.apply_batch_incremental_with_base(
                &batch,
                false,
                if will_rollover {
                    None
                } else {
                    Some(&guard.note_tree)
                },
                Some(&guard.nullifiers),
                true,
                Some(self.page_store.as_ref()),
                sql_rollover_prefix.as_deref(),
            )?;
            let note_root_history_changed = staged.note_root_history != guard.note_root_history;
            let prev_note_root_history_len = guard.note_root_history.len();
            (
                will_rollover,
                prev_nf_trie,
                prev_active_leaf_commitments,
                staged,
                applied,
                note_root_history_changed,
                prev_note_root_history_len,
            )
        };
        let roots = applied.roots;
        let hist_h_i64 = i64::try_from(staged.meta.height)?;

        // `[CRIT-01]` Flush modified nullifier SMT subtrees into immutable CoW pages BEFORE locking
        // SQLite so RAM stays strictly O(1) (`<= 255` top-level nodes).
        let (smt_root_blob, smt_new_pages, smt_retired_pages, smt_next_page_id) =
            if !batch.nullifiers.is_empty() {
                let retired = prev_nf_trie
                    .collect_replaced_pages(&staged.nullifier_trie, self.page_store.as_ref())?;
                let next_pid_guard = self.next_smt_page_id.lock().unwrap();
                let mut next_pid = *next_pid_guard;
                let (root_blob, new_pages) = staged.nullifier_trie.flush_to_pages(&mut || {
                    let id = next_pid;
                    next_pid += 1;
                    id
                });
                debug_assert_eq!(staged.nullifier_trie.root(), roots.nullifier_root);
                (Some(root_blob), new_pages, retired, Some(next_pid))
            } else {
                (None, Vec::new(), Vec::new(), None)
            };

        // Pre-encode shielded notes in parallel as compact binary `FORTNT01` BLOBs BEFORE locking SQLite.
        let encoded_active_notes: Vec<(i64, [u8; 32], Vec<u8>)> = applied
            .appended_active_notes
            .par_iter()
            .map(|rec| -> Result<(i64, [u8; 32], Vec<u8>)> {
                Ok((
                    i64::try_from(rec.leaf_index)?,
                    rec.commitment,
                    encode_encrypted_note_storage(&rec.encrypted_note)?,
                ))
            })
            .collect::<Result<Vec<_>>>()?;

        let (committed_block_hash, inserted_cert_height, pruned_earliest_height) = {
            let mut conn = self.conn.lock().unwrap();
            let tx = conn.transaction()?;

        {
            let mut acct_stmt = tx.prepare_cached(
                "INSERT OR REPLACE INTO accounts (address, account_json) VALUES (?1, ?2)",
            )?;
            let mut acct_hist_stmt = if self.history_enabled {
                Some(tx.prepare_cached(
                    "INSERT OR REPLACE INTO account_history (address, height, account_json) VALUES (?1, ?2, ?3)",
                )?)
            } else {
                None
            };
            for (addr, acct) in &applied.updated_accounts {
                let json = serde_json::to_string(acct)?;
                acct_stmt.execute(params![addr.as_bytes().as_slice(), json])?;
                if let Some(ref mut hstmt) = acct_hist_stmt {
                    hstmt.execute(params![addr.as_bytes().as_slice(), hist_h_i64, json])?;
                }
            }
        }
        {
            let mut put_stmt = tx.prepare_cached(
                "INSERT OR REPLACE INTO storage (contract, key, value) VALUES (?1, ?2, ?3)",
            )?;
            let mut del_stmt =
                tx.prepare_cached("DELETE FROM storage WHERE contract = ?1 AND key = ?2")?;
            let mut hist_stmt = if self.history_enabled {
                Some(tx.prepare_cached(
                    "INSERT OR REPLACE INTO storage_history (contract, key, height, value) VALUES (?1, ?2, ?3, ?4)",
                )?)
            } else {
                None
            };
            for ((contract, key), val) in &batch.storage {
                match val {
                    Some(bytes) => {
                        put_stmt.execute(params![
                            contract.as_bytes().as_slice(),
                            key.as_slice(),
                            bytes.as_slice()
                        ])?;
                        if let Some(ref mut hstmt) = hist_stmt {
                            hstmt.execute(params![
                                contract.as_bytes().as_slice(),
                                key.as_slice(),
                                hist_h_i64,
                                bytes.as_slice()
                            ])?;
                        }
                    }
                    None => {
                        del_stmt
                            .execute(params![contract.as_bytes().as_slice(), key.as_slice()])?;
                        if let Some(ref mut hstmt) = hist_stmt {
                            hstmt.execute(params![
                                contract.as_bytes().as_slice(),
                                key.as_slice(),
                                hist_h_i64,
                                Option::<&[u8]>::None
                            ])?;
                        }
                    }
                }
            }
        }
        {
            let mut code_stmt = tx.prepare_cached(
                "INSERT OR IGNORE INTO code (code_hash, bytecode) VALUES (?1, ?2)",
            )?;
            for (h, bytes) in &batch.code {
                code_stmt.execute(params![h.as_slice(), bytes.as_slice()])?;
            }
        }
        if !batch.nullifiers.is_empty() {
            const NF_CHUNK: usize = 256;
            let mut full_chunks = batch.nullifiers.chunks_exact(NF_CHUNK);
            if full_chunks.len() > 0 {
                let mut sql = String::from("INSERT OR IGNORE INTO nullifiers (nullifier) VALUES ");
                for i in 0..NF_CHUNK {
                    if i > 0 {
                        sql.push(',');
                    }
                    sql.push_str(&format!("(?{})", i + 1));
                }
                let mut stmt = tx.prepare_cached(&sql)?;
                for chunk in &mut full_chunks {
                    let params_vec: Vec<&dyn rusqlite::ToSql> =
                        chunk.iter().map(|nf| nf as &dyn rusqlite::ToSql).collect();
                    stmt.execute(params_vec.as_slice())?;
                }
            }
            let rem = full_chunks.remainder();
            if !rem.is_empty() {
                let mut nf_stmt =
                    tx.prepare_cached("INSERT OR IGNORE INTO nullifiers (nullifier) VALUES (?1)")?;
                for nf in rem {
                    nf_stmt.execute(params![nf.as_slice()])?;
                }
            }
            if !smt_new_pages.is_empty() {
                let mut page_stmt = tx.prepare_cached(
                    "INSERT OR REPLACE INTO nullifier_smt_pages (page_id, node_blob) VALUES (?1, ?2)",
                )?;
                for (pid, blob) in &smt_new_pages {
                    page_stmt.execute(params![i64::try_from(*pid)?, blob.as_slice()])?;
                }
            }
            if let (Some(ref root_blob), Some(next_pid)) = (&smt_root_blob, smt_next_page_id) {
                tx.execute(
                    "INSERT OR REPLACE INTO nullifier_smt_meta (id, root_blob, next_page_id, root_hash) VALUES (1, ?1, ?2, ?3)",
                    params![
                        root_blob.as_slice(),
                        i64::try_from(next_pid)?,
                        roots.nullifier_root.as_slice()
                    ],
                )?;
            }
            if !smt_retired_pages.is_empty() {
                let retire_h = i64::try_from(staged.meta.height.saturating_add(SMT_PAGE_GC_GRACE_BLOCKS))?;
                let mut gc_stmt = tx.prepare_cached(
                    "INSERT OR IGNORE INTO nullifier_smt_gc (retire_height, page_id) VALUES (?1, ?2)",
                )?;
                for &pid in &smt_retired_pages {
                    gc_stmt.execute(params![retire_h, i64::try_from(pid)?])?;
                }
            }
            tx.execute(
                "DELETE FROM nullifier_smt_pages WHERE page_id IN (SELECT page_id FROM nullifier_smt_gc WHERE retire_height <= ?1)",
                params![hist_h_i64],
            )?;
            tx.execute(
                "DELETE FROM nullifier_smt_gc WHERE retire_height <= ?1",
                params![hist_h_i64],
            )?;
        }
        if !applied.rollovers.is_empty() {
            let mut hist_stmt = tx.prepare_cached(
                "INSERT OR REPLACE INTO historical_epoch_notes (epoch, local_index, commitment, encrypted_json) VALUES (?1, ?2, ?3, ?4)",
            )?;
            let mut epoch_root_stmt = tx.prepare_cached(
                "INSERT OR REPLACE INTO historical_epoch_roots (epoch, leaf_count, root, epoch_digest) VALUES (?1, ?2, ?3, ?4)",
            )?;
            for rollover in &applied.rollovers {
                let ep_i64 = i64::try_from(rollover.epoch)?;
                if rollover.sql_migrated_from_active {
                    // `[CRIT-02]` Zero-clone SQLite-side archival of all active notes already on disk!
                    tx.execute(
                        "INSERT OR REPLACE INTO historical_epoch_notes (epoch, local_index, commitment, encrypted_json) \
                         SELECT ?1, leaf_index, commitment, encrypted_json FROM shielded_notes",
                        params![ep_i64],
                    )?;
                }
                for rec in &rollover.notes {
                    let enc_bin = encode_encrypted_note_storage(&rec.encrypted_note)?;
                    hist_stmt.execute(params![
                        ep_i64,
                        i64::try_from(rec.leaf_index)?,
                        rec.commitment.as_slice(),
                        enc_bin.as_slice()
                    ])?;
                }
                epoch_root_stmt.execute(params![
                    ep_i64,
                    i64::try_from(rollover.leaf_count)?,
                    rollover.root.as_slice(),
                    rollover.epoch_digest.as_slice()
                ])?;
                let mut all_levels = Vec::with_capacity(rollover.internal_levels.len() + 1);
                if rollover.sql_migrated_from_active {
                    let mut depth0 = prev_active_leaf_commitments.clone();
                    depth0.extend(rollover.notes.iter().map(|r| r.commitment));
                    all_levels.push(depth0);
                } else {
                    all_levels.push(rollover.notes.iter().map(|r| r.commitment).collect());
                }
                all_levels.extend(rollover.internal_levels.iter().cloned());
                write_chunked_epoch_levels(&tx, rollover.epoch, &all_levels)?;
            }
            tx.execute("DELETE FROM shielded_notes", [])?;
        }
        if !encoded_active_notes.is_empty() {
            const NOTE_CHUNK: usize = 256;
            let mut full_chunks = encoded_active_notes.chunks_exact(NOTE_CHUNK);
            if full_chunks.len() > 0 {
                let mut sql = String::from(
                    "INSERT OR REPLACE INTO shielded_notes (leaf_index, commitment, encrypted_json) VALUES ",
                );
                for i in 0..NOTE_CHUNK {
                    if i > 0 {
                        sql.push(',');
                    }
                    let b = i * 3 + 1;
                    sql.push_str(&format!("(?{b},?{},?{})", b + 1, b + 2));
                }
                let mut stmt = tx.prepare_cached(&sql)?;
                for chunk in &mut full_chunks {
                    let mut p: Vec<&dyn rusqlite::ToSql> = Vec::with_capacity(NOTE_CHUNK * 3);
                    for (idx, cm, enc) in chunk {
                        p.push(idx);
                        p.push(cm);
                        p.push(enc);
                    }
                    stmt.execute(p.as_slice())?;
                }
            }
            let rem = full_chunks.remainder();
            if !rem.is_empty() {
                let mut note_stmt = tx.prepare_cached(
                    "INSERT OR REPLACE INTO shielded_notes (leaf_index, commitment, encrypted_json) VALUES (?1, ?2, ?3)",
                )?;
                for (idx, cm, enc) in rem {
                    note_stmt.execute(params![idx, cm.as_slice(), enc.as_slice()])?;
                }
            }
        }
        // `[MED-03]` Incremental `note_roots` append + rolling window trim (avoids 1,024-row full
        // table delete/rewrite on every block while preserving exact FIFO window!).
        if note_root_history_changed {
            let simple_single_append = applied.rollovers.is_empty()
                && staged.note_root_history.len() <= MAX_RETAINED_NOTE_ROOTS
                && (staged.note_root_history.len() == prev_note_root_history_len + 1
                    || prev_note_root_history_len == MAX_RETAINED_NOTE_ROOTS);
            if simple_single_append {
                if let Some(latest_root) = staged.note_root_history.back() {
                    tx.execute(
                        "INSERT OR IGNORE INTO note_roots (root) VALUES (?1)",
                        params![latest_root.as_slice()],
                    )?;
                    tx.execute(
                        "DELETE FROM note_roots WHERE seq <= (SELECT COALESCE(MAX(seq), 0) - ?1 FROM note_roots)",
                        params![MAX_RETAINED_NOTE_ROOTS as i64],
                    )?;
                }
            } else {
                tx.execute("DELETE FROM note_roots", [])?;
                let mut root_stmt = tx.prepare_cached("INSERT INTO note_roots (root) VALUES (?1)")?;
                for r in &staged.note_root_history {
                    root_stmt.execute(params![r.as_slice()])?;
                }
            }
        }
        if batch.meta.is_some() || !applied.rollovers.is_empty() {
            let meta_json = serde_json::to_string(&staged.meta)?;
            tx.execute(
                "INSERT OR REPLACE INTO chain_meta (id, meta_json) VALUES (1, ?1)",
                params![meta_json],
            )?;
        }
        if !batch.sponsor_updates.is_empty() {
            let mut stmt = tx.prepare_cached(
                "INSERT OR REPLACE INTO sponsor_budgets (sponsor_id, budget_json) VALUES (?1, ?2)",
            )?;
            for (id, budget) in &batch.sponsor_updates {
                let bjson = serde_json::to_string(budget)?;
                stmt.execute(params![id.as_slice(), bjson])?;
            }
        }
        if !batch.sponsor_nonces.is_empty() {
            let mut stmt = tx.prepare_cached(
                "INSERT OR IGNORE INTO sponsor_used_nonces (sponsor_id, nonce) VALUES (?1, ?2)",
            )?;
            for &(id, nonce) in &batch.sponsor_nonces {
                stmt.execute(params![id.as_slice(), i64::try_from(nonce)?])?;
            }
        }
        if !batch.sponsor_epoch_updates.is_empty() {
            let mut stmt = tx.prepare_cached(
                "INSERT OR REPLACE INTO sponsor_budget_epochs (sponsor_id, epoch) VALUES (?1, ?2)",
            )?;
            for (id, ep) in &batch.sponsor_epoch_updates {
                stmt.execute(params![id.as_slice(), i64::try_from(*ep)?])?;
            }
        }
        if !batch.custody_updates.is_empty() {
            let mut stmt = tx.prepare_cached(
                "INSERT OR REPLACE INTO custody_states (contract, custody_json) VALUES (?1, ?2)",
            )?;
            let mut hstmt = if self.history_enabled {
                Some(tx.prepare_cached(
                    "INSERT OR REPLACE INTO custody_history (contract, height, state_json) VALUES (?1, ?2, ?3)",
                )?)
            } else {
                None
            };
            for (addr, cs) in &batch.custody_updates {
                let cjson = serde_json::to_string(cs)?;
                stmt.execute(params![addr.as_bytes().as_slice(), cjson])?;
                if let Some(ref mut hs) = hstmt {
                    hs.execute(params![addr.as_bytes().as_slice(), hist_h_i64, cjson])?;
                }
            }
        }
        if !batch.bucket_updates.is_empty() {
            let mut stmt = tx.prepare_cached(
                "INSERT OR REPLACE INTO custody_buckets (contract, bucket_id, bucket_json) VALUES (?1, ?2, ?3)",
            )?;
            let mut hstmt = if self.history_enabled {
                Some(tx.prepare_cached(
                    "INSERT OR REPLACE INTO custody_bucket_history (contract, bucket_id, height, bucket_json) VALUES (?1, ?2, ?3, ?4)",
                )?)
            } else {
                None
            };
            for ((addr, bid), bucket) in &batch.bucket_updates {
                let bjson = serde_json::to_string(bucket)?;
                stmt.execute(params![addr.as_bytes().as_slice(), bid.as_slice(), bjson])?;
                if let Some(ref mut hs) = hstmt {
                    hs.execute(params![addr.as_bytes().as_slice(), bid.as_slice(), hist_h_i64, bjson])?;
                }
            }
        }
        let mut pruned_earliest_height: Option<u64> = None;
        if self.history_enabled {
            if let Some(retain) = self.history_retention_blocks {
                if staged.meta.height > retain && staged.meta.height % 64 == 0 {
                    let cutoff = staged.meta.height.saturating_sub(retain);
                    if cutoff > staged.earliest_historical_state_height {
                        let cutoff_i64 = i64::try_from(cutoff)?;
                        tx.execute("DELETE FROM account_history WHERE height < ?1", params![cutoff_i64])?;
                        tx.execute("DELETE FROM storage_history WHERE height < ?1", params![cutoff_i64])?;
                        tx.execute("DELETE FROM custody_history WHERE height < ?1", params![cutoff_i64])?;
                        tx.execute("DELETE FROM custody_bucket_history WHERE height < ?1", params![cutoff_i64])?;
                        tx.execute(
                            "INSERT OR REPLACE INTO historical_state_meta (id, earliest_height) VALUES (1, ?1)",
                            params![cutoff_i64],
                        )?;
                        pruned_earliest_height = Some(cutoff);
                    }
                }
            }
        }
        if !batch.custody_note_updates.is_empty() {
            let mut ins = tx.prepare_cached(
                "INSERT OR REPLACE INTO custody_notes (contract, note_cm, note_json) VALUES (?1, ?2, ?3)",
            )?;
            let mut del = tx.prepare_cached(
                "DELETE FROM custody_notes WHERE contract = ?1 AND note_cm = ?2",
            )?;
            for ((addr, cm), rec_opt) in &batch.custody_note_updates {
                match rec_opt {
                    Some(rec) => {
                        let njson = serde_json::to_string(rec)?;
                        ins.execute(params![addr.as_bytes().as_slice(), cm.as_slice(), njson])?;
                    }
                    None => {
                        del.execute(params![addr.as_bytes().as_slice(), cm.as_slice()])?;
                    }
                }
            }
        }
        if !batch.spent_custody_notes.is_empty() {
            let mut stmt = tx.prepare_cached(
                "INSERT OR IGNORE INTO custody_note_spent (note_cm) VALUES (?1)",
            )?;
            for cm in &batch.spent_custody_notes {
                stmt.execute(params![cm.as_slice()])?;
            }
        }
        let mut committed_block_hash: Option<(u64, [u8; 32])> = None;
        if let Some((height, ref block_json, ref receipts)) = batch.block_record {
            let height_i64 = i64::try_from(height)?;
            let block_hash_opt: Option<[u8; 32]> =
                if staged.meta.height == height && staged.meta.last_block_hash != [0u8; 32] {
                    Some(staged.meta.last_block_hash)
                } else {
                    None
                };
            tx.execute(
                "INSERT INTO blocks (height, block_json, block_hash) VALUES (?1, ?2, ?3) ON CONFLICT(height) DO UPDATE SET block_json = excluded.block_json, block_hash = COALESCE(excluded.block_hash, blocks.block_hash)",
                params![
                    height_i64,
                    block_json,
                    block_hash_opt.as_ref().map(|h| h.as_slice())
                ],
            )?;
            if let Some(bh) = block_hash_opt {
                committed_block_hash = Some((height, bh));
            }
            if !receipts.is_empty() {
                const RCPT_CHUNK: usize = 256;
                let mut full_chunks = receipts.chunks_exact(RCPT_CHUNK);
                if full_chunks.len() > 0 {
                    let mut sql = String::from(
                        "INSERT OR REPLACE INTO receipts (tx_hash, block_height, receipt_json) VALUES ",
                    );
                    for i in 0..RCPT_CHUNK {
                        if i > 0 {
                            sql.push(',');
                        }
                        let b = i * 3 + 1;
                        sql.push_str(&format!("(?{b},?{},?{})", b + 1, b + 2));
                    }
                    let mut stmt = tx.prepare_cached(&sql)?;
                    for chunk in &mut full_chunks {
                        let mut p: Vec<&dyn rusqlite::ToSql> = Vec::with_capacity(RCPT_CHUNK * 3);
                        for (tx_hash, rec_json) in chunk {
                            p.push(tx_hash);
                            p.push(&height_i64);
                            p.push(rec_json);
                        }
                        stmt.execute(p.as_slice())?;
                    }
                }
                let rem = full_chunks.remainder();
                if !rem.is_empty() {
                    let mut rec_stmt = tx.prepare_cached(
                        "INSERT OR REPLACE INTO receipts (tx_hash, block_height, receipt_json) VALUES (?1, ?2, ?3)",
                    )?;
                    for (tx_hash, rec_json) in rem {
                        rec_stmt.execute(params![tx_hash.as_slice(), height_i64, rec_json])?;
                    }
                }
            }
        }
        let mut inserted_cert_height: Option<u64> = None;
        if let Some((cert_h, ref cert_json)) = batch.finality_cert_record {
            let cert_h_i64 = i64::try_from(cert_h)?;
            let existed: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM finality_certificates WHERE height = ?1)",
                params![cert_h_i64],
                |r| r.get::<_, i64>(0),
            )? != 0;
            tx.execute(
                "INSERT INTO finality_certificates (height, cert_json) VALUES (?1, ?2) ON CONFLICT(height) DO UPDATE SET cert_json = excluded.cert_json",
                params![cert_h_i64, cert_json],
            )?;
            if !existed {
                tx.execute(
                    "INSERT INTO certificate_index_meta (id, first_height, last_height, cert_count)
                     VALUES (1, ?1, ?1, 1)
                     ON CONFLICT(id) DO UPDATE SET
                         first_height = CASE WHEN first_height IS NULL OR excluded.first_height < first_height THEN excluded.first_height ELSE first_height END,
                         last_height = CASE WHEN last_height IS NULL OR excluded.last_height > last_height THEN excluded.last_height ELSE last_height END,
                         cert_count = cert_count + 1",
                    params![cert_h_i64],
                )?;
                inserted_cert_height = Some(cert_h);
            }
            // Certificate RAM cache updated post-commit below (zero full-map clone!)
        }

        tx.commit()?;
        (committed_block_hash, inserted_cert_height, pruned_earliest_height)
        };
        if let Some(next_pid) = smt_next_page_id {
            *self.next_smt_page_id.lock().unwrap() = next_pid;
        }
        if !smt_new_pages.is_empty() {
            self.page_store.put_pages(&smt_new_pages);
        }
        if !batch.nullifiers.is_empty() {
            let mut hot = self.hot_nullifiers.write().unwrap();
            for &nf in &batch.nullifiers {
                hot.insert(nf);
            }
        }
        if let Some(ch) = inserted_cert_height {
            let mut idx = self.cert_index_cache.write().unwrap();
            idx.first = Some(idx.first.map_or(ch, |f| f.min(ch)));
            idx.last = Some(idx.last.map_or(ch, |l| l.max(ch)));
            idx.count = idx.count.saturating_add(1);
        }
        if let Some((height, bh)) = committed_block_hash {
            self.block_hash_cache.write().unwrap().insert(bh, height);
        }
        if let Some(eh) = pruned_earliest_height {
            staged.earliest_historical_state_height = eh;
        }
        // The SQLite transaction committed durably on disk. Acquire `cache.inner.write()`
        // ONLY for the fast O(batch) pointer-swap & in-memory update!
        let mut guard = self.cache.inner.write().unwrap();
        staged.storage = std::mem::take(&mut guard.storage);
        for ((contract, key), value) in batch.storage {
            let entries = staged.storage.entry(contract).or_default();
            if let Some(bytes) = value {
                entries.insert(key, bytes);
            } else {
                entries.remove(&key);
                if entries.is_empty() { staged.storage.remove(&contract); }
            }
        }
        staged.code = std::mem::take(&mut guard.code);
        for (h, bytes) in batch.code {
            staged.code.insert(h, bytes);
        }
        // `[CRIT-01]` Keep `staged.nullifiers` EMPTY when paged on disk (RAM stays O(1)!).
        if !staged.paged_nullifiers {
            staged.nullifiers = std::mem::take(&mut guard.nullifiers);
            staged.nullifiers.extend(batch.nullifiers.iter().copied());
        }
        if !will_rollover {
            staged.note_tree = std::mem::take(&mut guard.note_tree);
            if !batch.new_notes.is_empty() {
                let cms: Vec<[u8; 32]> = batch.new_notes.iter().map(|(cm, _)| *cm).collect();
                if cms.len() >= 64 {
                    staged.note_tree.append_bulk(&cms);
                } else {
                    for cm in cms {
                        staged.note_tree.append(cm);
                    }
                }
            }
            debug_assert_eq!(staged.note_tree.root(), roots.note_root);
            staged.notes = std::mem::take(&mut guard.notes);
            staged.notes.extend(applied.appended_active_notes);
        }
        staged.finality_certs = std::mem::take(&mut guard.finality_certs);
        if let Some((cert_h, cert_json)) = batch.finality_cert_record {
            staged.finality_certs.insert(cert_h, cert_json);
            while staged.finality_certs.len() > MAX_RAM_FINALITY_CERTS {
                if let Some((&oldest, _)) = staged.finality_certs.iter().next() {
                    staged.finality_certs.remove(&oldest);
                } else {
                    break;
                }
            }
        }
        staged.local_signer_watermarks = std::mem::take(&mut guard.local_signer_watermarks);
        staged.signer_watermark_floors = std::mem::take(&mut guard.signer_watermark_floors);
        staged.initialized_signers = std::mem::take(&mut guard.initialized_signers);
        staged.local_bft_votes = std::mem::take(&mut guard.local_bft_votes);
        staged.local_bft_locks = std::mem::take(&mut guard.local_bft_locks);
        staged.cached_notes_manifest = guard.cached_notes_manifest.clone();
        *guard = staged;
        Ok(roots)
    }

    fn export_snapshot(&self) -> Result<FullStateSnapshot> {
        // [C-M4] Hold `self.cache.inner.read()` continuously across both RAM snapshot extraction
        // AND SQLite nullifier / historical epoch load so no concurrent commit/rollover can tear the export.
        let guard = self.cache.inner.read().unwrap();
        let mut snap = guard.to_full_snapshot();
        if guard.paged_nullifiers {
            let conn = self.conn.lock().unwrap();
            let mut stmt = conn.prepare("SELECT nullifier FROM nullifiers ORDER BY nullifier ASC")?;
            let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
            let mut nfs = Vec::new();
            for row in rows {
                let arr: [u8; 32] = row?
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("corrupt nullifier in SQLite during snapshot export"))?;
                nfs.push(arr);
            }
            snap.nullifiers = nfs;
        }
        if snap.historical_epochs.is_empty() && !snap.meta.retained_epoch_note_roots.is_empty() {
            let conn = self.conn.lock().unwrap();
            snap.historical_epochs = load_sqlite_historical_epochs(&conn)?;
        }
        Ok(snap)
    }

    fn import_snapshot_verified(
        &self,
        snapshot: FullStateSnapshot,
        expected_roots: StateRoots,
        expected_manifest_hash: Option<[u8; 32]>,
    ) -> Result<StateRoots> {
        // 1. Validate EVERY code hash, account ref, note order, root history, trie root, and manifest
        //    into an isolated candidate cache FIRST without touching either live cache or SQLite (`[P0-04]`).
        let (mut next_inner, roots) = MemoryStateInner::build_and_verify_snapshot(
            &snapshot,
            expected_roots,
            expected_manifest_hash,
        )?;

        // Pre-encode all shielded notes in parallel as compact binary `FORTNT01` BLOBs BEFORE locking SQLite!
        let encoded_snap_notes: Vec<(i64, [u8; 32], Vec<u8>)> = next_inner
            .notes
            .par_iter()
            .map(|rec| -> Result<(i64, [u8; 32], Vec<u8>)> {
                Ok((
                    i64::try_from(rec.leaf_index)?,
                    rec.commitment,
                    encode_encrypted_note_storage(&rec.encrypted_note)?,
                ))
            })
            .collect::<Result<Vec<_>>>()?;

        // Hold `writer_lock` across watermark preservation, SQLite durable commit, and atomic RAM
        // swap (`[VM-H02]`) so concurrent `record_signed_checkpoint` / `persist_finality_certificate`
        // writes can NEVER be erased during snapshot import!
        let _writer = self.writer_lock.lock().unwrap();
        let mut guard = self.cache.inner.write().unwrap();

        // Preserve local validator signing history & locally verified finality certificates INDEPENDENTLY
        // of imported ledger snapshots (`[P0-02]`): NEVER erase `validator_signer_watermarks` or sidecar!
        next_inner.local_signer_watermarks = guard.local_signer_watermarks.clone();
        next_inner.signer_watermark_floors = guard.signer_watermark_floors.clone();
        next_inner.initialized_signers = guard.initialized_signers.clone();
        next_inner.local_bft_votes = guard.local_bft_votes.clone();
        next_inner.local_bft_locks = guard.local_bft_locks.clone();
        next_inner.finality_certs = guard.finality_certs.clone();
        next_inner.note_tree_epoch_capacity = guard.note_tree_epoch_capacity;
        next_inner.meta.cert_sync_cursor = guard.meta.cert_sync_cursor;
        next_inner.meta.cert_sync_peer_cursors = guard.meta.cert_sync_peer_cursors.clone();
        next_inner.meta.cert_reconcile_peer_cursors = guard.meta.cert_reconcile_peer_cursors.clone();
        let mut merged_signed = BTreeMap::new();
        for heights in guard.local_signer_watermarks.values() {
            for (h, bh) in heights {
                merged_signed.insert(*h, *bh);
            }
        }
        next_inner.meta.signed_checkpoint_hashes = merged_signed;

        // 2. Commit durably to SQLite in ONE atomic transaction from the deduplicated `next_inner` maps
        //    BEFORE exposing replacement cache (`[P0-03]`, `[VM-H02]`)!
        let mut import_next_pid: u64 = 1;
        let (import_smt_root_blob, import_smt_pages) =
            next_inner.nullifier_trie.flush_to_pages(&mut || {
                let id = import_next_pid;
                import_next_pid += 1;
                id
            });
        let import_nfs: Vec<[u8; 32]> = next_inner.nullifiers.iter().copied().collect();
        next_inner.nullifiers.clear();
        next_inner.paged_nullifiers = true;
        {
            let mut conn = self.conn.lock().unwrap();
            let tx = conn.transaction()?;
            tx.execute_batch(
                "DELETE FROM accounts; DELETE FROM storage; DELETE FROM account_history; DELETE FROM storage_history; DELETE FROM custody_history; DELETE FROM custody_bucket_history; DELETE FROM code; DELETE FROM nullifiers; DELETE FROM nullifier_smt_pages; DELETE FROM nullifier_smt_meta; DELETE FROM nullifier_smt_gc; DELETE FROM shielded_notes; DELETE FROM note_roots; DELETE FROM chain_meta; DELETE FROM sponsor_budgets; DELETE FROM sponsor_used_nonces; DELETE FROM sponsor_budget_epochs; DELETE FROM custody_states; DELETE FROM custody_buckets; DELETE FROM custody_notes; DELETE FROM custody_note_spent;",
            )?;
            let snap_h = next_inner.meta.height;
            let snap_h_i64 = i64::try_from(snap_h)?;
            next_inner.earliest_historical_state_height = snap_h;
            tx.execute(
                "INSERT OR REPLACE INTO historical_state_meta (id, earliest_height) VALUES (1, ?1)",
                params![snap_h_i64],
            )?;
            {
                let mut stmt = tx.prepare_cached(
                    "INSERT INTO accounts (address, account_json) VALUES (?1, ?2)",
                )?;
                let mut hstmt = tx.prepare_cached(
                    "INSERT OR REPLACE INTO account_history (address, height, account_json) VALUES (?1, ?2, ?3)",
                )?;
                for (addr, acct) in &next_inner.accounts {
                    let json = serde_json::to_string(acct)?;
                    stmt.execute(params![addr.as_bytes().as_slice(), json])?;
                    hstmt.execute(params![addr.as_bytes().as_slice(), snap_h_i64, json])?;
                }
            }
            {
                let mut stmt = tx.prepare_cached(
                    "INSERT INTO storage (contract, key, value) VALUES (?1, ?2, ?3)",
                )?;
                let mut hstmt = tx.prepare_cached(
                    "INSERT OR REPLACE INTO storage_history (contract, key, height, value) VALUES (?1, ?2, ?3, ?4)",
                )?;
                for (addr, kv) in &next_inner.storage {
                    for (k, v) in kv {
                        stmt.execute(params![
                            addr.as_bytes().as_slice(),
                            k.as_slice(),
                            v.as_slice()
                        ])?;
                        hstmt.execute(params![
                            addr.as_bytes().as_slice(),
                            k.as_slice(),
                            snap_h_i64,
                            v.as_slice()
                        ])?;
                    }
                }
            }
            {
                let mut stmt =
                    tx.prepare_cached("INSERT INTO code (code_hash, bytecode) VALUES (?1, ?2)")?;
                for (h, b) in &next_inner.code {
                    stmt.execute(params![h.as_slice(), b.as_slice()])?;
                }
            }
            if !import_nfs.is_empty() {
                const NF_CHUNK: usize = 256;
                let mut full_chunks = import_nfs.chunks_exact(NF_CHUNK);
                if full_chunks.len() > 0 {
                    let mut sql = String::from("INSERT INTO nullifiers (nullifier) VALUES ");
                    for i in 0..NF_CHUNK {
                        if i > 0 {
                            sql.push(',');
                        }
                        sql.push_str(&format!("(?{})", i + 1));
                    }
                    let mut stmt = tx.prepare_cached(&sql)?;
                    for chunk in &mut full_chunks {
                        let params_vec: Vec<&dyn rusqlite::ToSql> =
                            chunk.iter().map(|nf| nf as &dyn rusqlite::ToSql).collect();
                        stmt.execute(params_vec.as_slice())?;
                    }
                }
                let rem = full_chunks.remainder();
                if !rem.is_empty() {
                    let mut stmt =
                        tx.prepare_cached("INSERT INTO nullifiers (nullifier) VALUES (?1)")?;
                    for nf in rem {
                        stmt.execute(params![nf.as_slice()])?;
                    }
                }
            }
            {
                let mut pstmt = tx.prepare_cached(
                    "INSERT INTO nullifier_smt_pages (page_id, node_blob) VALUES (?1, ?2)",
                )?;
                for (pid, blob) in &import_smt_pages {
                    pstmt.execute(params![i64::try_from(*pid)?, blob.as_slice()])?;
                }
                tx.execute(
                    "INSERT OR REPLACE INTO nullifier_smt_meta (id, root_blob, next_page_id, root_hash) VALUES (1, ?1, ?2, ?3)",
                    params![
                        import_smt_root_blob.as_slice(),
                        i64::try_from(import_next_pid)?,
                        roots.nullifier_root.as_slice()
                    ],
                )?;
            }
            if !encoded_snap_notes.is_empty() {
                const NOTE_CHUNK: usize = 256;
                let mut full_chunks = encoded_snap_notes.chunks_exact(NOTE_CHUNK);
                if full_chunks.len() > 0 {
                    let mut sql = String::from(
                        "INSERT INTO shielded_notes (leaf_index, commitment, encrypted_json) VALUES ",
                    );
                    for i in 0..NOTE_CHUNK {
                        if i > 0 {
                            sql.push(',');
                        }
                        let b = i * 3;
                        sql.push_str(&format!("(?{}, ?{}, ?{})", b + 1, b + 2, b + 3));
                    }
                    let mut stmt = tx.prepare_cached(&sql)?;
                    for chunk in &mut full_chunks {
                        let mut params_vec: Vec<&dyn rusqlite::ToSql> =
                            Vec::with_capacity(NOTE_CHUNK * 3);
                        for (idx, cm, enc) in chunk {
                            params_vec.push(idx);
                            params_vec.push(cm);
                            params_vec.push(enc);
                        }
                        stmt.execute(params_vec.as_slice())?;
                    }
                }
                let rem = full_chunks.remainder();
                if !rem.is_empty() {
                    let mut stmt = tx.prepare_cached(
                        "INSERT INTO shielded_notes (leaf_index, commitment, encrypted_json) VALUES (?1, ?2, ?3)",
                    )?;
                    for (idx, cm, enc) in rem {
                        stmt.execute(params![idx, cm.as_slice(), enc.as_slice()])?;
                    }
                }
            }
            {
                let mut stmt =
                    tx.prepare_cached("INSERT INTO note_roots (root) VALUES (?1)")?;
                for r in &next_inner.note_root_history {
                    stmt.execute(params![r.as_slice()])?;
                }
            }
            {
                let meta_json = serde_json::to_string(&next_inner.meta)?;
                tx.execute(
                    "INSERT OR REPLACE INTO chain_meta (id, meta_json) VALUES (1, ?1)",
                    params![meta_json],
                )?;
            }
            {
                let mut stmt = tx.prepare_cached(
                    "INSERT INTO sponsor_budgets (sponsor_id, budget_json) VALUES (?1, ?2)",
                )?;
                for (id, budget) in &next_inner.sponsor_budgets {
                    let bjson = serde_json::to_string(budget)?;
                    stmt.execute(params![id.as_slice(), bjson])?;
                }
            }
            {
                let mut stmt = tx.prepare_cached(
                    "INSERT INTO sponsor_used_nonces (sponsor_id, nonce) VALUES (?1, ?2)",
                )?;
                for &(id, nonce) in &next_inner.sponsor_used_nonces {
                    stmt.execute(params![id.as_slice(), i64::try_from(nonce)?])?;
                }
            }
            {
                let mut stmt = tx.prepare_cached(
                    "INSERT INTO sponsor_budget_epochs (sponsor_id, epoch) VALUES (?1, ?2)",
                )?;
                for (id, ep) in &next_inner.sponsor_budget_epochs {
                    stmt.execute(params![id.as_slice(), i64::try_from(*ep)?])?;
                }
            }
            {
                let mut stmt = tx.prepare_cached(
                    "INSERT INTO custody_states (contract, custody_json) VALUES (?1, ?2)",
                )?;
                let mut hstmt = tx.prepare_cached(
                    "INSERT OR REPLACE INTO custody_history (contract, height, state_json) VALUES (?1, ?2, ?3)",
                )?;
                for (addr, cs) in &next_inner.custody_states {
                    let cjson = serde_json::to_string(cs)?;
                    stmt.execute(params![addr.as_bytes().as_slice(), cjson])?;
                    hstmt.execute(params![addr.as_bytes().as_slice(), snap_h_i64, cjson])?;
                }
            }
            {
                let mut stmt = tx.prepare_cached(
                    "INSERT INTO custody_buckets (contract, bucket_id, bucket_json) VALUES (?1, ?2, ?3)",
                )?;
                let mut hstmt = tx.prepare_cached(
                    "INSERT OR REPLACE INTO custody_bucket_history (contract, bucket_id, height, bucket_json) VALUES (?1, ?2, ?3, ?4)",
                )?;
                for ((addr, bid), bucket) in &next_inner.custody_buckets {
                    let bjson = serde_json::to_string(bucket)?;
                    stmt.execute(params![addr.as_bytes().as_slice(), bid.as_slice(), bjson])?;
                    hstmt.execute(params![addr.as_bytes().as_slice(), bid.as_slice(), snap_h_i64, bjson])?;
                }
            }
            {
                let mut stmt = tx.prepare_cached(
                    "INSERT INTO custody_notes (contract, note_cm, note_json) VALUES (?1, ?2, ?3)",
                )?;
                for ((addr, cm), rec) in &next_inner.custody_notes {
                    let njson = serde_json::to_string(rec)?;
                    stmt.execute(params![addr.as_bytes().as_slice(), cm.as_slice(), njson])?;
                }
            }
            {
                let mut stmt = tx.prepare_cached(
                    "INSERT INTO custody_note_spent (note_cm) VALUES (?1)",
                )?;
                for cm in &next_inner.spent_custody_notes {
                    stmt.execute(params![cm.as_slice()])?;
                }
            }
            // [C-H9] Replace historical epoch tables atomically when the snapshot carries verified
            // historical epochs; otherwise prune stale local epochs outside `0..note_tree_epoch` or
            // whose root is not in `retained_epoch_note_roots`.
            if !snapshot.historical_epochs.is_empty() {
                tx.execute_batch(
                    "DELETE FROM historical_epoch_roots; DELETE FROM historical_epoch_notes; DELETE FROM historical_epoch_nodes; DELETE FROM historical_epoch_node_chunks;",
                )?;
                let mut hist_stmt = tx.prepare_cached(
                    "INSERT OR REPLACE INTO historical_epoch_notes (epoch, local_index, commitment, encrypted_json) VALUES (?1, ?2, ?3, ?4)",
                )?;
                let mut epoch_root_stmt = tx.prepare_cached(
                    "INSERT OR REPLACE INTO historical_epoch_roots (epoch, leaf_count, root, epoch_digest) VALUES (?1, ?2, ?3, ?4)",
                )?;
                for ep in &snapshot.historical_epochs {
                    for rec in &ep.notes {
                        let enc_bin = encode_encrypted_note_storage(&rec.encrypted_note)?;
                        hist_stmt.execute(params![
                            i64::try_from(ep.epoch)?,
                            i64::try_from(rec.leaf_index)?,
                            rec.commitment.as_slice(),
                            enc_bin.as_slice()
                        ])?;
                    }
                    let ep_digest = next_inner
                        .cached_historical_epoch_digests
                        .get(&ep.epoch)
                        .map(|(_, d)| *d)
                        .unwrap_or_else(|| compute_archived_epoch_digest(ep.epoch, &ep.root, &ep.notes));
                    epoch_root_stmt.execute(params![
                        i64::try_from(ep.epoch)?,
                        i64::try_from(ep.notes.len() as u64)?,
                        ep.root.as_slice(),
                        ep_digest.as_slice()
                    ])?;
                    if let Some(tree) = next_inner.historical_epoch_trees.get(&ep.epoch) {
                        let mut all_levels = Vec::with_capacity(tree.levels().len());
                        all_levels.extend(tree.levels().iter().cloned());
                        write_chunked_epoch_levels(&tx, ep.epoch, &all_levels)?;
                    }
                }
                // SQLite stores historical epochs on disk; keep hot RAM bounded while preserving
                // `next_inner.cached_historical_epoch_digests` for O(num_epochs) manifest hashing!
                next_inner.historical_epoch_notes.clear();
                next_inner.historical_epoch_trees.clear();
            } else {
                let retained_roots: BTreeSet<[u8; 32]> = next_inner
                    .meta
                    .retained_epoch_note_roots
                    .iter()
                    .copied()
                    .collect();
                if retained_roots.is_empty() || next_inner.meta.note_tree_epoch == 0 {
                    tx.execute_batch(
                        "DELETE FROM historical_epoch_roots; DELETE FROM historical_epoch_notes; DELETE FROM historical_epoch_nodes; DELETE FROM historical_epoch_node_chunks;",
                    )?;
                    next_inner.cached_historical_epoch_digests.clear();
                } else {
                    let mut valid_epochs: BTreeSet<i64> = BTreeSet::new();
                    {
                        let mut stmt =
                            tx.prepare("SELECT epoch, root FROM historical_epoch_roots")?;
                        let rows = stmt.query_map([], |r| {
                            Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?))
                        })?;
                        for row in rows {
                            let (ep, root_vec) = row?;
                            if let (Ok(ep_u64), Ok(arr)) =
                                (u64::try_from(ep), <[u8; 32]>::try_from(root_vec))
                            {
                                if ep_u64 < next_inner.meta.note_tree_epoch
                                    && retained_roots.contains(&arr)
                                {
                                    valid_epochs.insert(ep);
                                }
                            }
                        }
                    }
                    let mut all_epochs: BTreeSet<i64> = BTreeSet::new();
                    for tbl in [
                        "historical_epoch_roots",
                        "historical_epoch_notes",
                        "historical_epoch_nodes",
                        "historical_epoch_node_chunks",
                    ] {
                        let mut stmt = tx.prepare(&format!("SELECT DISTINCT epoch FROM {tbl}"))?;
                        let rows = stmt.query_map([], |r| r.get::<_, i64>(0))?;
                        for row in rows {
                            all_epochs.insert(row?);
                        }
                    }
                    for ep in all_epochs {
                        if !valid_epochs.contains(&ep) {
                            tx.execute(
                                "DELETE FROM historical_epoch_roots WHERE epoch = ?1",
                                params![ep],
                            )?;
                            tx.execute(
                                "DELETE FROM historical_epoch_notes WHERE epoch = ?1",
                                params![ep],
                            )?;
                            tx.execute(
                                "DELETE FROM historical_epoch_nodes WHERE epoch = ?1",
                                params![ep],
                            )?;
                            tx.execute(
                                "DELETE FROM historical_epoch_node_chunks WHERE epoch = ?1",
                                params![ep],
                            )?;
                        }
                    }
                    // Retain cached digests only for surviving valid epochs.
                    next_inner.cached_historical_epoch_digests.clear();
                    for ep in load_sqlite_historical_epochs(&tx)? {
                        let d = compute_archived_epoch_digest(ep.epoch, &ep.root, &ep.notes);
                        next_inner
                            .cached_historical_epoch_digests
                            .insert(ep.epoch, (ep.root, d));
                    }
                }
            }
            tx.commit()?;
        }

        // 3. Only after durable SQLite commit succeeds, update paged SMT / hot nullifier caches
        //    and swap the live in-memory cache atomically!
        *self.next_smt_page_id.lock().unwrap() = import_next_pid;
        self.page_store.clear_lru();
        self.page_store.put_pages(&import_smt_pages);
        {
            let mut hot = self.hot_nullifiers.write().unwrap();
            hot.clear();
            for &nf in import_nfs.iter().rev().take(MAX_HOT_NULLIFIERS) {
                hot.insert(nf);
            }
        }
        *guard = next_inner;
        Ok(roots)
    }

    fn earliest_historical_state_height(&self) -> Result<Option<u64>> {
        Ok(Some(self.cache.inner.read().unwrap().earliest_historical_state_height))
    }

    fn get_account_at(&self, addr: &Address, height: u64) -> Result<Option<Account>> {
        let (earliest, latest) = {
            let g = self.cache.inner.read().unwrap();
            (g.earliest_historical_state_height, g.meta.height)
        };
        ensure!(
            height >= earliest,
            "historical state at height {height} is before earliest available height {earliest}"
        );
        ensure!(
            height <= latest,
            "requested height {height} exceeds latest finalized height {latest}"
        );
        if height == latest {
            return self.get_account(addr);
        }
        let h_i64 = i64::try_from(height)?;
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare_cached(
            "SELECT account_json FROM account_history WHERE address = ?1 AND height <= ?2 ORDER BY height DESC LIMIT 1",
        )?;
        let row: Option<Option<String>> = stmt
            .query_row(params![addr.as_bytes().as_slice(), h_i64], |r| r.get(0))
            .optional()?;
        match row.flatten() {
            Some(json) => Ok(Some(serde_json::from_str(&json)?)),
            None => Ok(None),
        }
    }

    fn get_storage_at(
        &self,
        contract: &Address,
        key: &[u8],
        height: u64,
    ) -> Result<Option<Vec<u8>>> {
        let (earliest, latest) = {
            let g = self.cache.inner.read().unwrap();
            (g.earliest_historical_state_height, g.meta.height)
        };
        ensure!(
            height >= earliest,
            "historical state at height {height} is before earliest available height {earliest}"
        );
        ensure!(
            height <= latest,
            "requested height {height} exceeds latest finalized height {latest}"
        );
        if height == latest {
            return self.get_storage(contract, key);
        }
        let h_i64 = i64::try_from(height)?;
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare_cached(
            "SELECT value FROM storage_history WHERE contract = ?1 AND key = ?2 AND height <= ?3 ORDER BY height DESC LIMIT 1",
        )?;
        let row: Option<Option<Vec<u8>>> = stmt
            .query_row(params![contract.as_bytes().as_slice(), key, h_i64], |r| r.get(0))
            .optional()?;
        Ok(row.flatten())
    }

    fn get_custody_state_at(
        &self,
        contract: &Address,
        height: u64,
    ) -> Result<Option<ContractCustodyState>> {
        let (earliest, latest) = {
            let g = self.cache.inner.read().unwrap();
            (g.earliest_historical_state_height, g.meta.height)
        };
        ensure!(
            height >= earliest,
            "historical state at height {height} is before earliest available height {earliest}"
        );
        ensure!(
            height <= latest,
            "requested height {height} exceeds latest finalized height {latest}"
        );
        if height == latest {
            return self.get_custody_state(contract);
        }
        let h_i64 = i64::try_from(height)?;
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare_cached(
            "SELECT state_json FROM custody_history WHERE contract = ?1 AND height <= ?2 ORDER BY height DESC LIMIT 1",
        )?;
        let row: Option<String> = stmt
            .query_row(params![contract.as_bytes().as_slice(), h_i64], |r| r.get(0))
            .optional()?;
        match row {
            Some(json) => Ok(Some(serde_json::from_str(&json)?)),
            None => Ok(None),
        }
    }

    fn get_custody_bucket_at(
        &self,
        contract: &Address,
        bucket_id: &[u8; 32],
        height: u64,
    ) -> Result<Option<ReservedBucket>> {
        let (earliest, latest) = {
            let g = self.cache.inner.read().unwrap();
            (g.earliest_historical_state_height, g.meta.height)
        };
        ensure!(
            height >= earliest,
            "historical state at height {height} is before earliest available height {earliest}"
        );
        ensure!(
            height <= latest,
            "requested height {height} exceeds latest finalized height {latest}"
        );
        if height == latest {
            return self.get_custody_bucket(contract, bucket_id);
        }
        let h_i64 = i64::try_from(height)?;
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare_cached(
            "SELECT bucket_json FROM custody_bucket_history WHERE contract = ?1 AND bucket_id = ?2 AND height <= ?3 ORDER BY height DESC LIMIT 1",
        )?;
        let row: Option<String> = stmt
            .query_row(
                params![contract.as_bytes().as_slice(), bucket_id.as_slice(), h_i64],
                |r| r.get(0),
            )
            .optional()?;
        match row {
            Some(json) => Ok(Some(serde_json::from_str(&json)?)),
            None => Ok(None),
        }
    }
}

fn load_sqlite_historical_epochs(conn: &Connection) -> Result<Vec<ArchivedEpochSnapshot>> {
    let mut epochs = Vec::new();
    let mut root_stmt =
        conn.prepare("SELECT epoch, root FROM historical_epoch_roots ORDER BY epoch ASC")?;
    let root_rows = root_stmt.query_map([], |r| {
        Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?))
    })?;
    let mut roots_vec = Vec::new();
    for row in root_rows {
        let (ep_raw, rb) = row?;
        let ep = u64::try_from(ep_raw)
            .map_err(|_| anyhow::anyhow!("negative historical_epoch_roots epoch {ep_raw}"))?;
        let arr: [u8; 32] = rb
            .try_into()
            .map_err(|_| anyhow::anyhow!("corrupt historical_epoch_roots root"))?;
        roots_vec.push((ep, arr));
    }
    let mut note_stmt = conn.prepare(
        "SELECT local_index, commitment, encrypted_json FROM historical_epoch_notes WHERE epoch = ?1 ORDER BY local_index ASC",
    )?;
    for (ep, root) in roots_vec {
        let rows = note_stmt.query_map(params![i64::try_from(ep)?], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, SqlValue>(2)?,
            ))
        })?;
        let mut notes = Vec::new();
        for row in rows {
            let (idx_raw, cm_vec, enc_raw) = row?;
            let leaf_index = u64::try_from(idx_raw)
                .map_err(|_| anyhow::anyhow!("negative historical note local_index {idx_raw}"))?;
            let commitment: [u8; 32] = cm_vec
                .try_into()
                .map_err(|_| anyhow::anyhow!("corrupt historical note commitment"))?;
            let encrypted_note = decode_encrypted_note_sql_value(enc_raw)?;
            notes.push(ShieldedNoteRecord {
                leaf_index,
                commitment,
                encrypted_note,
            });
        }
        epochs.push(ArchivedEpochSnapshot { epoch: ep, root, notes });
    }
    Ok(epochs)
}

#[cfg(test)]
mod storage_staging_tests {
    use super::*;

    #[test]
    fn preview_and_failed_sqlite_write_preserve_committed_slots_and_proofs() {
        let db = SqliteStateProvider::open_in_memory().unwrap();
        let reference = MemoryStateProvider::new();
        let addr = Address([9; 32]);
        let mut seed = StateWriteBatch::default();
        for id in 1..=256u32 {
            seed.storage.insert((addr, id.to_be_bytes().to_vec()), Some(vec![1; 32]));
        }
        let roots = db.commit_batch(seed.clone()).unwrap();
        assert_eq!(roots, reference.commit_batch(seed).unwrap());
        let before = db.export_snapshot().unwrap().storage;
        let proof = db.prove_storage_smt(&addr, &1u32.to_be_bytes()).unwrap();
        assert!(proof.is_some());
        let mut updates = StateWriteBatch::default();
        for (id, value) in [(1u32, None), (2, Some(vec![7; 32])), (257, Some(vec![8; 32]))] {
            updates.storage.insert((addr, id.to_be_bytes().to_vec()), value);
        }
        let preview = db.preview_batch_roots(&updates).unwrap();
        assert_ne!(preview, roots);
        assert_eq!(preview, reference.commit_batch(updates.clone()).unwrap());
        db.conn.lock().unwrap().execute_batch(
            "CREATE TEMP TRIGGER abort_insert BEFORE INSERT ON storage BEGIN SELECT RAISE(ABORT, 'test rollback'); END;"
        ).unwrap();
        assert!(db.commit_batch(updates.clone()).is_err());
        assert_eq!(db.state_roots().unwrap(), roots);
        assert_eq!(db.export_snapshot().unwrap().storage, before);
        assert_eq!(db.prove_storage_smt(&addr, &1u32.to_be_bytes()).unwrap(), proof);
        db.conn.lock().unwrap().execute_batch("DROP TRIGGER abort_insert").unwrap();
        assert_eq!(db.commit_batch(updates).unwrap(), preview);
        assert_eq!(db.export_snapshot().unwrap().storage, reference.export_snapshot().unwrap().storage);
        assert_eq!(db.get_storage(&addr, &1u32.to_be_bytes()).unwrap(), None);
        assert_eq!(db.get_storage(&addr, &256u32.to_be_bytes()).unwrap(), Some(vec![1; 32]));
    }

    fn dummy_encrypted_note() -> EncryptedNote {
        EncryptedNote {
            kem_ciphertext: vec![0u8; 32],
            ephemeral_tag: [0u8; 4],
            ciphertext: vec![0u8; 144],
            mac: [0u8; 32],
        }
    }

    #[test]
    fn vm_h01_sqlite_note_roots_rollover_and_bounded_window_parity_across_reopen() {
        let dir = std::env::temp_dir().join(format!(
            "fort-vm-h01-{}",
            hex::encode(fort_crypto::random_bytes::<8>().unwrap())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("state.sqlite");

        let ram_history = {
            let db = SqliteStateProvider::open(&db_path).unwrap();
            db.set_note_tree_epoch_capacity(2);
            // Commit 3 notes -> triggers automatic rollover after 2 notes (producing archived_root, fresh_root, new note_root)
            let mut b1 = StateWriteBatch::default();
            for i in 0..3u8 {
                b1.new_notes.push(([i + 1; 32], dummy_encrypted_note()));
            }
            db.commit_batch(b1).unwrap();
            let ram_snap = db.export_snapshot().unwrap();
            // Verify SQLite table matches RAM bit-for-bit immediately
            let mut db_roots: Vec<[u8; 32]> = Vec::new();
            {
                let conn = db.conn.lock().unwrap();
                let mut stmt = conn.prepare("SELECT root FROM note_roots ORDER BY rowid ASC").unwrap();
                for r in stmt.query_map([], |row| row.get::<_, Vec<u8>>(0)).unwrap() {
                    db_roots.push(r.unwrap().try_into().unwrap());
                }
            }
            assert_eq!(db_roots, ram_snap.known_note_roots);
            // Fresh empty root MUST be present in both RAM and SQLite after rollover
            let empty_root = NoteCommitmentTree::default().root();
            assert!(db_roots.contains(&empty_root));
            ram_snap.known_note_roots
        };

        // Cold reopen MUST reproduce the exact same FIFO `known_note_roots` window!
        let reopened = SqliteStateProvider::open(&db_path).unwrap();
        assert_eq!(reopened.export_snapshot().unwrap().known_note_roots, ram_history);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn vm_h02_import_snapshot_rejects_duplicates_and_preserves_watermarks() {
        let db = SqliteStateProvider::open_in_memory().unwrap();
        let addr = Address([0x42; 32]);
        let validator = Address([0x77; 32]);
        db.record_signed_checkpoint(4314, &validator, 10, [0xAA; 32]).unwrap();

        let mut b = StateWriteBatch::default();
        b.storage.insert((addr, b"k1".to_vec()), Some(b"v1".to_vec()));
        b.nullifiers.push([0x55; 32]);
        let roots = db.commit_batch(b).unwrap();

        let snap = db.export_snapshot().unwrap();

        // Duplicate storage entry MUST be rejected
        let mut dup_storage = snap.clone();
        dup_storage.storage.push((addr, b"k1".to_vec(), b"v1".to_vec()));
        assert!(db.import_snapshot_verified(dup_storage, roots, None).is_err());

        // Duplicate nullifier MUST be rejected
        let mut dup_nf = snap.clone();
        dup_nf.nullifiers.push([0x55; 32]);
        assert!(db.import_snapshot_verified(dup_nf, roots, None).is_err());

        // Valid snapshot import preserves local signer watermarks
        db.import_snapshot_verified(snap, roots, None).unwrap();
        let wms = db.get_signed_checkpoint_hashes(4314, &validator).unwrap();
        assert_eq!(wms.get(&10), Some(&[0xAA; 32]));
    }

    #[test]
    fn vm_m01_l01_bounds_pagination_overflow_and_corrupt_sqlite_fail_closed() {
        assert_eq!(StateFuelSchedule::default().emit_note_cost, 40_000);

        let mem = MemoryStateProvider::new();
        mem.set_note_tree_epoch_capacity(0);
        assert_eq!(mem.note_tree_epoch_capacity(), 1);
        mem.set_note_tree_epoch_capacity(u64::MAX);
        assert_eq!(mem.note_tree_epoch_capacity(), 1u64 << NOTE_TREE_DEPTH);

        let mut b = StateWriteBatch::default();
        b.new_notes.push(([1u8; 32], dummy_encrypted_note()));
        mem.commit_batch(b).unwrap();
        // Saturating arithmetic: no panic on start + usize::MAX or u64::MAX
        assert_eq!(mem.list_notes(0, usize::MAX).unwrap().len(), 1);
        assert!(mem.list_notes(u64::MAX, usize::MAX).unwrap().is_empty());
        assert_eq!(mem.list_epoch_notes(0, 0, usize::MAX).unwrap().len(), 1);
        assert!(mem.list_epoch_notes(0, u64::MAX, usize::MAX).unwrap().is_empty());

        // SQLite large u64 / usize::MAX pagination safety
        let dir = std::env::temp_dir().join(format!(
            "fort-vm-m01-{}",
            hex::encode(fort_crypto::random_bytes::<8>().unwrap())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("state.sqlite");
        {
            let db = SqliteStateProvider::open(&db_path).unwrap();
            db.persist_finality_certificate(5, r#"{"h":5}"#).unwrap();
            assert_eq!(db.load_finality_certificate_json(u64::MAX).unwrap(), None);
            assert_eq!(db.load_nearest_finality_certificate_json(u64::MAX).unwrap(), None);
            assert_eq!(db.load_persisted_block_json(u64::MAX).unwrap(), None);
            assert_eq!(db.first_certificate_heights(usize::MAX).unwrap(), vec![5]);
            let (heights, total) = db
                .list_finality_certificate_heights_paged(u64::MAX, usize::MAX)
                .unwrap();
            assert!(heights.is_empty());
            assert_eq!(total, 1);
            assert!(db
                .list_finality_certificate_jsons_paged(u64::MAX, usize::MAX)
                .unwrap()
                .is_empty());
            assert!(db.list_epoch_notes(99, u64::MAX, usize::MAX).unwrap().is_empty());
            assert_eq!(db.historical_note_merkle_path(99, u64::MAX).unwrap(), None);

            // Inject corrupt sponsor_budgets row -> reopen MUST fail closed!
            db.conn
                .lock()
                .unwrap()
                .execute(
                    "INSERT INTO sponsor_budgets (sponsor_id, budget_json) VALUES (?1, ?2)",
                    params![[0x11u8; 32].as_slice(), "not-valid-json"],
                )
                .unwrap();
        }
        assert!(
            SqliteStateProvider::open(&db_path).is_err(),
            "corrupt SponsorBudget JSON in SQLite must fail closed on open"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn state01_state02_state03_and_v052_cross_crate_interfaces() {
        let dir = std::env::temp_dir().join(format!(
            "fort-v052-state-{}",
            hex::encode(fort_crypto::random_bytes::<8>().unwrap())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("state.sqlite");

        // 1. [STATE-01] Fail-closed lease renewal when lease file or SQLite row is missing,
        //    and persisted `ttl_ms` enforced on takeover + idempotent migration.
        {
            let db = SqliteStateProvider::open(&db_path).unwrap();
            let lease_path = std::path::PathBuf::from(format!("{}.signer.lease.json", db_path.display()));
            assert!(db.refresh_signer_lease().is_ok());

            // Deleting lease file MUST fail closed!
            let saved_lease = std::fs::read(&lease_path).unwrap();
            std::fs::remove_file(&lease_path).unwrap();
            assert!(
                db.refresh_signer_lease().is_err(),
                "STATE-01: missing lease file must fail closed"
            );
            std::fs::write(&lease_path, &saved_lease).unwrap();
            assert!(db.refresh_signer_lease().is_ok());

            // Deleting SQLite lease row MUST fail closed!
            {
                let conn = db.conn.lock().unwrap();
                conn.execute("DELETE FROM validator_signer_lease WHERE id = 1", [])
                    .unwrap();
            }
            assert!(
                db.refresh_signer_lease().is_err(),
                "STATE-01: missing SQLite validator_signer_lease row must fail closed"
            );
        }

        // Verify persisted `ttl_ms` prevents premature takeover when active holder has longer ttl_ms
        let db_path2 = dir.join("state_ttl.sqlite");
        {
            let db = SqliteStateProvider::open(&db_path2).unwrap();
            let now = unix_now_ms();
            {
                let conn = db.conn.lock().unwrap();
                conn.execute(
                    "UPDATE validator_signer_lease SET holder_id = 'other-host', fencing_token = 5, heartbeat_ms = ?1, ttl_ms = 60000 WHERE id = 1",
                    params![now as i64],
                )
                .unwrap();
            }
            // Drop db (won't release 'other-host' since holder_id != self.lease_holder_id)
        }
        // Remove lease file so open_with_history checks SQLite `db_ttl_ms` directly
        let lease_path2 = std::path::PathBuf::from(format!("{}.signer.lease.json", db_path2.display()));
        let _ = std::fs::remove_file(&lease_path2);
        assert!(
            SqliteStateProvider::open(&db_path2).is_err(),
            "STATE-01: active SQLite lease with persisted ttl_ms must block takeover"
        );

        // 2. [STATE-02] Monotonic `floor_height` in SignerWatermarkSidecar::compact refuses
        //    signing any height <= floor_height unless matching a retained entry!
        let db_path3 = dir.join("state_wal.sqlite");
        let val = Address([0x44; 32]);
        let total_heights = (SIGNER_WAL_RETAIN_PER_VALIDATOR + 10) as u64;
        let mut h_map = BTreeMap::new();
        for h in 1..=total_heights {
            let mut bh = [0u8; 32];
            bh[..8].copy_from_slice(&h.to_le_bytes());
            h_map.insert(h, bh);
        }
        let sidecar = std::path::PathBuf::from(format!("{}.signer.json", db_path3.display()));
        let mut all_map = BTreeMap::new();
        all_map.insert((4314u64, val), h_map);
        let mut inits = BTreeSet::new();
        inits.insert((4314u64, val));
        let (_cnt, floors) = SignerWatermarkSidecar::compact(
            &sidecar,
            &all_map,
            &BTreeMap::new(),
            &BTreeMap::new(),
            &inits,
            &BTreeMap::new(),
        )
        .unwrap();
        assert_eq!(floors.get(&(4314u64, val)), Some(&10u64));

        // Open fresh SQLite DB against that compacted sidecar:
        // - Height 5 (<= floor 10, pruned) MUST be refused!
        // - Height 10 (== floor 10, pruned) MUST be refused!
        // - Height 11 (> floor 10, retained) with same hash MUST succeed; conflicting hash MUST fail!
        // - Height total_heights + 1 MUST succeed!
        {
            let db = SqliteStateProvider::open(&db_path3).unwrap();
            assert!(
                db.record_signed_checkpoint(4314, &val, 5, [0xEE; 32]).is_err(),
                "STATE-02: height below compacted floor must be refused"
            );
            assert!(
                db.record_signed_checkpoint(4314, &val, 10, [0xEE; 32]).is_err(),
                "STATE-02: height equal to compacted floor must be refused"
            );
            let mut h11 = [0u8; 32];
            h11[..8].copy_from_slice(&11u64.to_le_bytes());
            assert!(db.record_signed_checkpoint(4314, &val, 11, h11).is_ok());
            assert!(db.record_signed_checkpoint(4314, &val, 11, [0x99; 32]).is_err());
            assert!(db
                .record_signed_checkpoint(4314, &val, total_heights + 1, [0x77; 32])
                .is_ok());
        }

        // 3. [STATE-03] Checked i64::try_from rejects u64 > i64::MAX on SQLite writes,
        //    and import_snapshot_verified purges stale historical_epoch_* rows!
        let db_path4 = dir.join("state_epoch.sqlite");
        {
            let db = SqliteStateProvider::open(&db_path4).unwrap();
            assert!(db.persist_block_and_receipts(u64::MAX, "{}", &[]).is_err());
            assert!(db.persist_finality_certificate(u64::MAX, "{}").is_err());
            assert!(db.persist_block_hash_index(u64::MAX, [1u8; 32]).is_err());

            // Create two rolled-over historical epochs in SQLite
            db.set_note_tree_epoch_capacity(1);
            let mut b = StateWriteBatch::default();
            b.new_notes.push(([0x11; 32], dummy_encrypted_note()));
            b.new_notes.push(([0x22; 32], dummy_encrypted_note()));
            db.commit_batch(b).unwrap();
            assert!(db.historical_note_merkle_path(0, 0).unwrap().is_some());

            // Import a fresh empty snapshot (retained_epoch_note_roots = empty) -> must purge historical_epoch_*!
            let empty_mem = MemoryStateProvider::new();
            let empty_roots = empty_mem.state_roots().unwrap();
            let empty_snap = empty_mem.export_snapshot().unwrap();
            db.import_snapshot_verified(empty_snap, empty_roots, None).unwrap();
            assert!(
                db.historical_note_merkle_path(0, 0).unwrap().is_none(),
                "STATE-03: stale historical_epoch_* rows must be purged on snapshot import"
            );
            let hist_count: i64 = db
                .conn
                .lock()
                .unwrap()
                .query_row("SELECT COUNT(*) FROM historical_epoch_roots", [], |r| r.get(0))
                .unwrap();
            assert_eq!(hist_count, 0);
        }

        // 4. [v0.5.2 Cross-crate interfaces]: blocks.block_hash index + migration backfill +
        //    atomic snapshot_account_proof & snapshot_note_merkle_path!
        let db_path5 = dir.join("state_v052_ifaces.sqlite");
        let bh1 = [0xA1; 32];
        let bh2 = [0xB2; 32];
        {
            // Simulate pre-v0.5.2 SQLite DB without `block_hash` column on `blocks`
            let conn = Connection::open(&db_path5).unwrap();
            conn.execute_batch(
                "CREATE TABLE blocks (height INTEGER PRIMARY KEY, block_json TEXT NOT NULL);
                 CREATE TABLE chain_meta (id INTEGER PRIMARY KEY CHECK (id = 1), meta_json TEXT NOT NULL);",
            )
            .unwrap();
            let b1_json = serde_json::json!({"header": {"height": 1, "parent_hash": vec![0u8; 32]}}).to_string();
            let b2_json = serde_json::json!({"header": {"height": 2, "parent_hash": bh1.to_vec()}}).to_string();
            conn.execute("INSERT INTO blocks (height, block_json) VALUES (1, ?1)", params![b1_json]).unwrap();
            conn.execute("INSERT INTO blocks (height, block_json) VALUES (2, ?1)", params![b2_json]).unwrap();
            let mut m = ChainMeta::default();
            m.height = 2;
            m.last_block_hash = bh2;
            conn.execute(
                "INSERT INTO chain_meta (id, meta_json) VALUES (1, ?1)",
                params![serde_json::to_string(&m).unwrap()],
            )
            .unwrap();
        }
        {
            let db = SqliteStateProvider::open(&db_path5).unwrap();
            // Migration backfilled both block 1 (from block 2's parent_hash) and block 2 (from chain_meta.last_block_hash)!
            assert_eq!(db.load_block_height_by_hash(&bh1).unwrap(), Some(1));
            assert_eq!(db.load_block_height_by_hash(&bh2).unwrap(), Some(2));
            assert_eq!(db.load_block_height_by_hash(&[0xFF; 32]).unwrap(), None);

            // Explicit persist_block_hash_index updates index cleanly
            let bh3 = [0xC3; 32];
            db.persist_block_and_receipts(3, "{}", &[]).unwrap();
            db.persist_block_hash_index(3, bh3).unwrap();
            assert_eq!(db.load_block_height_by_hash(&bh3).unwrap(), Some(3));

            // Atomic snapshot_account_proof & snapshot_note_merkle_path
            let addr = Address([0x55; 32]);
            let mut batch = StateWriteBatch::default();
            batch.accounts.insert(addr, Account { balance: 999, nonce: 7, ..Default::default() });
            batch.storage.insert((addr, b"k1".to_vec()), Some(b"v1".to_vec()));
            batch.new_notes.push(([0x77; 32], dummy_encrypted_note()));
            let mut meta = db.get_chain_meta().unwrap();
            meta.height = 42;
            batch.meta = Some(meta);
            let roots = db.commit_batch(batch).unwrap();

            let (h, r, acct, acct_pf, st_pfs) = db
                .snapshot_account_proof(&addr, &[b"k1".to_vec(), b"missing".to_vec()])
                .unwrap();
            assert_eq!(h, 42);
            assert_eq!(r, roots);
            assert_eq!(acct.balance, 999);
            assert!(acct_pf.is_some());
            assert_eq!(st_pfs.len(), 2);
            assert_eq!(st_pfs[0].1, Some(b"v1".to_vec()));
            assert!(st_pfs[0].2.is_some());
            assert_eq!(st_pfs[1].1, None);

            let (nh, nroot, npath) = db.snapshot_note_merkle_path(0).unwrap();
            assert_eq!(nh, 42);
            assert_eq!(nroot, roots.note_root);
            assert!(npath.is_some());

            // [RPC-04] Atomic snapshot_storage_slot & snapshot_code_info
            let code_hash = [0x99; 32];
            let code_bytes = vec![0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00];
            let mut batch2 = StateWriteBatch::default();
            batch2.code.insert(code_hash, code_bytes.clone());
            batch2.accounts.insert(
                addr,
                Account {
                    balance: 1_234,
                    nonce: 8,
                    code_hash: Some(code_hash),
                    ..Default::default()
                },
            );
            batch2.storage.insert((addr, b"k2".to_vec()), Some(b"v2".to_vec()));
            let mut meta2 = db.get_chain_meta().unwrap();
            meta2.height = 43;
            batch2.meta = Some(meta2);
            let roots2 = db.commit_batch(batch2).unwrap();

            let (sh, sroots, sval) = db.snapshot_storage_slot(&addr, b"k2").unwrap();
            assert_eq!(sh, 43);
            assert_eq!(sroots, roots2);
            assert_eq!(sval, Some(b"v2".to_vec()));
            let (_, _, smissing) = db.snapshot_storage_slot(&addr, b"nope").unwrap();
            assert_eq!(smissing, None);

            let (ch, croots, cacct, ccode, cslots) = db
                .snapshot_code_info(&addr, &[b"k1".as_slice(), b"k2".as_slice(), b"missing".as_slice()])
                .unwrap();
            assert_eq!(ch, 43);
            assert_eq!(croots, roots2);
            assert_eq!(cacct.balance, 1_234);
            assert_eq!(cacct.code_hash, Some(code_hash));
            assert_eq!(ccode, Some(code_bytes));
            assert_eq!(cslots, vec![Some(b"v1".to_vec()), Some(b"v2".to_vec()), None]);
        }

        // 5. [STATE-02] floor == 0 MUST persist and refuse re-signing height 0 if height 0 was pruned!
        let db_path6 = dir.join("state_floor0.sqlite");
        let val0 = Address([0x45; 32]);
        let mut h0_map = BTreeMap::new();
        for h in 0..=(SIGNER_WAL_RETAIN_PER_VALIDATOR as u64) {
            let mut bh = [0u8; 32];
            bh[..8].copy_from_slice(&h.to_le_bytes());
            h0_map.insert(h, bh);
        }
        let sidecar0 = std::path::PathBuf::from(format!("{}.signer.json", db_path6.display()));
        let mut all0 = BTreeMap::new();
        all0.insert((4314u64, val0), h0_map);
        let mut inits0 = BTreeSet::new();
        inits0.insert((4314u64, val0));
        let (_cnt0, floors0) = SignerWatermarkSidecar::compact(
            &sidecar0,
            &all0,
            &BTreeMap::new(),
            &BTreeMap::new(),
            &inits0,
            &BTreeMap::new(),
        )
        .unwrap();
        assert_eq!(floors0.get(&(4314u64, val0)), Some(&0u64));
        {
            let db = SqliteStateProvider::open(&db_path6).unwrap();
            assert!(
                db.record_signed_checkpoint(4314, &val0, 0, [0xEE; 32]).is_err(),
                "STATE-02: pruned height 0 (floor == 0) must be refused on reopen"
            );
        }

        // 6. [STATE-03 / RPC-02] Startup block_hash migration decodes BOTH 'text' AND cooled 'blob' rows
        //    in a single transaction, and bounded RAM block_hash_cache falls back to SQLite idx_blocks_hash!
        struct PrefixHistoryTier;
        impl HistoryTier for PrefixHistoryTier {
            fn id(&self) -> String { "test-prefix-v1".to_string() }
            fn encode(&self, height: u64, json: &str) -> Result<Vec<u8>> {
                let mut out = height.to_le_bytes().to_vec();
                out.extend_from_slice(json.as_bytes());
                Ok(out)
            }
            fn decode(&self, height: u64, reference: &[u8]) -> Result<String> {
                anyhow::ensure!(reference.len() >= 8 && reference[..8] == height.to_le_bytes());
                Ok(String::from_utf8(reference[8..].to_vec())?)
            }
        }
        let db_path7 = dir.join("state_blob_backfill.sqlite");
        let tier = Arc::new(PrefixHistoryTier);
        let bbh1 = [0xD1; 32];
        let bbh2 = [0xD2; 32];
        let bbh3 = [0xD3; 32];
        {
            let conn = Connection::open(&db_path7).unwrap();
            conn.execute_batch(
                "CREATE TABLE blocks (height INTEGER PRIMARY KEY, block_json TEXT NOT NULL);
                 CREATE TABLE chain_meta (id INTEGER PRIMARY KEY CHECK (id = 1), meta_json TEXT NOT NULL);
                 CREATE TABLE history_tier (id INTEGER PRIMARY KEY CHECK(id=1), last_height INTEGER NOT NULL, codec TEXT NOT NULL);",
            )
            .unwrap();
            let b1 = serde_json::json!({"header": {"height": 1, "parent_hash": vec![0u8; 32]}}).to_string();
            let b2 = serde_json::json!({"header": {"height": 2, "parent_hash": bbh1.to_vec()}}).to_string();
            let b3 = serde_json::json!({"header": {"height": 3, "parent_hash": bbh2.to_vec()}}).to_string();
            let b1_blob = tier.encode(1, &b1).unwrap();
            let b2_blob = tier.encode(2, &b2).unwrap();
            conn.execute("INSERT INTO blocks (height, block_json) VALUES (1, ?1)", params![b1_blob]).unwrap();
            conn.execute("INSERT INTO blocks (height, block_json) VALUES (2, ?1)", params![b2_blob]).unwrap();
            conn.execute("INSERT INTO blocks (height, block_json) VALUES (3, ?1)", params![b3]).unwrap();
            conn.execute("INSERT INTO history_tier VALUES (1, 2, 'test-prefix-v1')", []).unwrap();
            let mut m = ChainMeta::default();
            m.height = 3;
            m.last_block_hash = bbh3;
            conn.execute(
                "INSERT INTO chain_meta (id, meta_json) VALUES (1, ?1)",
                params![serde_json::to_string(&m).unwrap()],
            )
            .unwrap();
        }
        {
            let db = SqliteStateProvider::open_with_history(&db_path7, Some(tier)).unwrap();
            // bbh1 came from cooled BLOB row at height 2, bbh2 from TEXT row at height 3, bbh3 from chain_meta!
            assert_eq!(db.load_block_height_by_hash(&bbh1).unwrap(), Some(1));
            assert_eq!(db.load_block_height_by_hash(&bbh2).unwrap(), Some(2));
            assert_eq!(db.load_block_height_by_hash(&bbh3).unwrap(), Some(3));
            // Verify RAM cache stays strictly bounded to MAX_RAM_BLOCK_HASH_CACHE and SQLite fallback still serves evicted hashes!
            {
                let mut cache = db.block_hash_cache.write().unwrap();
                for i in 0..(MAX_RAM_BLOCK_HASH_CACHE + 16) {
                    let mut h = [0u8; 32];
                    h[..8].copy_from_slice(&(i as u64).to_le_bytes());
                    h[31] = 0x77;
                    cache.insert(h, i as u64 + 100);
                }
                assert_eq!(cache.map.len(), MAX_RAM_BLOCK_HASH_CACHE);
                assert!(cache.get(&bbh1).is_none(), "evicted from bounded RAM cache");
            }
            assert_eq!(
                db.load_block_height_by_hash(&bbh1).unwrap(),
                Some(1),
                "SQLite idx_blocks_hash must still resolve evicted historical hash"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn v060_bft_wal_locks_manifest_hash_atomic_cert_and_historical_epochs() {
        let dir = std::env::temp_dir().join(format!(
            "fort_state_v060_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("bft_state.sqlite");
        let val = Address([0xA5; 32]);
        let h1_r0 = [0x10; 32];
        let h1_r1 = [0x11; 32];

        // 1. Multi-round BFT WAL + BftLockState persistence across restart
        {
            let db = SqliteStateProvider::open(&db_path).unwrap();
            db.record_bft_vote(4314, &val, 1, 0, "prepare", h1_r0).unwrap();
            db.record_bft_vote(4314, &val, 1, 0, "timeout", [0u8; 32]).unwrap();
            // Different round at the same height MUST succeed (fixing Landmine #3!)
            db.record_bft_vote(4314, &val, 1, 1, "prepare", h1_r1).unwrap();
            db.record_bft_vote(4314, &val, 1, 1, "precommit", h1_r1).unwrap();
            db.record_bft_vote(4314, &val, 1, 1, "commit", h1_r1).unwrap();
            // Idempotent re-record of exact same (h, r, vote_type, hash) succeeds
            db.record_bft_vote(4314, &val, 1, 1, "prepare", h1_r1).unwrap();
            // Conflicting hash for same (h, r, vote_type) MUST fail closed!
            assert!(db.record_bft_vote(4314, &val, 1, 1, "prepare", [0xFF; 32]).is_err());

            let lock = BftLockState {
                height: 1,
                highest_round: 1,
                locked_round: Some(1),
                locked_block_hash: Some(h1_r1),
                valid_round: Some(1),
                valid_block_hash: Some(h1_r1),
                high_qc_json: Some("{\"height\":1,\"round\":1}".into()),
                locked_block_json: Some("{\"height\":1}".into()),
                last_tc_json: None,
            };
            db.save_bft_lock_state(4314, &val, &lock).unwrap();
            assert_eq!(db.load_bft_lock_state(4314, &val).unwrap(), Some(lock));
        }
        // Reopen DB and verify BFT votes & lock state survived cleanly
        {
            let db = SqliteStateProvider::open(&db_path).unwrap();
            let votes = db.get_bft_votes(4314, &val).unwrap();
            assert_eq!(votes.get(&(1, 0, "prepare".into())), Some(&h1_r0));
            assert_eq!(votes.get(&(1, 1, "prepare".into())), Some(&h1_r1));
            assert_eq!(votes.get(&(1, 1, "commit".into())), Some(&h1_r1));
            // Conflicting vote MUST still fail after reopen
            assert!(db.record_bft_vote(4314, &val, 1, 1, "commit", [0xEE; 32]).is_err());
            let lock = db.load_bft_lock_state(4314, &val).unwrap().unwrap();
            assert_eq!(lock.height, 1);
            assert_eq!(lock.locked_round, Some(1));
            assert_eq!(lock.locked_block_hash, Some(h1_r1));
        }

        // 2. Zero-clone compute_manifest_hash parity, atomic finality_cert_record,
        //    excluded_validators, and historical_epochs snapshot round-trip!
        let db2_path = dir.join("bft_snap.sqlite");
        let db3_path = dir.join("bft_restore.sqlite");
        {
            let db = SqliteStateProvider::open(&db2_path).unwrap();
            db.set_note_tree_epoch_capacity(1);
            let addr = Address([0x51; 32]);
            let mut batch = StateWriteBatch::default();
            batch.accounts.insert(addr, Account { balance: 42, nonce: 1, ..Default::default() });
            batch.storage.insert((addr, b"k".to_vec()), Some(b"v".to_vec()));
            batch.new_notes.push(([0x21; 32], dummy_encrypted_note()));
            batch.new_notes.push(([0x22; 32], dummy_encrypted_note()));
            batch.finality_cert_record = Some((1, "{\"height\":1,\"ok\":true}".into()));
            let mut meta = db.get_chain_meta().unwrap();
            meta.height = 1;
            meta.finalized_height = 1;
            meta.excluded_validators = vec![Address([0xDE; 32])];
            batch.meta = Some(meta);
            let preview_roots = db.preview_batch_roots(&batch).unwrap();
            let preview_manifest = db.preview_batch_manifest_hash(&batch, &preview_roots).unwrap();
            let roots = db.commit_batch(batch).unwrap();
            assert_eq!(preview_roots, roots);

            assert_eq!(
                db.load_finality_certificate_json(1).unwrap().as_deref(),
                Some("{\"height\":1,\"ok\":true}")
            );

            // Verify zero-clone compute_manifest_hash AND preview_batch_manifest_hash match export_snapshot()!
            let (mh, _mbh, mroots, fast_manifest) = db.compute_manifest_snapshot_header().unwrap();
            assert_eq!(preview_manifest, fast_manifest);
            assert_eq!(db.compute_manifest_hash().unwrap(), fast_manifest);
            let snap = db.export_snapshot().unwrap();
            assert_eq!(mh, 1);
            assert_eq!(mroots, roots);
            assert_eq!(fast_manifest, snap.compute_manifest_hash(&roots));
            assert_eq!(snap.historical_epochs.len(), 1);
            assert_eq!(snap.meta.excluded_validators, vec![Address([0xDE; 32])]);

            // Import snapshot into fresh SQLite DB and verify historical epoch proof + excluded_validators!
            let db3 = SqliteStateProvider::open(&db3_path).unwrap();
            db3.import_snapshot_verified(snap.clone(), roots, Some(fast_manifest)).unwrap();
            let restored_manifest = db3.compute_manifest_hash().unwrap();
            assert_eq!(restored_manifest, fast_manifest);
            assert!(
                db3.historical_note_merkle_path(0, 0).unwrap().is_some(),
                "historical epoch note path must survive snapshot export/import round-trip"
            );
            assert_eq!(
                db3.get_chain_meta().unwrap().excluded_validators,
                vec![Address([0xDE; 32])]
            );

            // Also verify MemoryStateProvider zero-clone compute_manifest_hash & historical_epochs parity
            let mem = MemoryStateProvider::new();
            mem.import_snapshot_verified(snap, roots, Some(fast_manifest)).unwrap();
            let (mem_h, _mem_bh, mem_roots, mem_manifest) = mem.compute_manifest_snapshot_header().unwrap();
            assert_eq!(mem_h, 1);
            assert_eq!(mem_roots, roots);
            assert_eq!(mem_manifest, fast_manifest);
            assert_eq!(mem.compute_manifest_hash().unwrap(), fast_manifest);
            assert!(mem.historical_note_merkle_path(0, 0).unwrap().is_some());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn v060_pass1_audit_regressions_lock_wal_compaction_lease_and_epochs() {
        let dir = std::env::temp_dir().join(format!(
            "fort_state_pass1_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let val = Address([0xB7; 32]);

        // 1. [A-C02] Storage-layer monotonic BftLockState guard
        let db1_path = dir.join("mono_lock.sqlite");
        {
            let db = SqliteStateProvider::open(&db1_path).unwrap();
            let l0 = BftLockState {
                height: 5,
                highest_round: 0,
                locked_round: Some(0),
                locked_block_hash: Some([0x11; 32]),
                valid_round: Some(0),
                valid_block_hash: Some([0x11; 32]),
                ..Default::default()
            };
            db.save_bft_lock_state(4314, &val, &l0).unwrap();
            // Clearing locked_round at same height MUST fail!
            let mut bad_clear = l0.clone();
            bad_clear.locked_round = None;
            assert!(db.save_bft_lock_state(4314, &val, &bad_clear).is_err());
            // Conflicting locked_block_hash at same locked_round MUST fail!
            let mut bad_hash = l0.clone();
            bad_hash.locked_block_hash = Some([0x22; 32]);
            assert!(db.save_bft_lock_state(4314, &val, &bad_hash).is_err());
            // Regressing height MUST fail!
            let mut bad_h = l0.clone();
            bad_h.height = 4;
            assert!(db.save_bft_lock_state(4314, &val, &bad_h).is_err());
            // Advancing height resets lock cleanly
            let l_next = BftLockState {
                height: 6,
                highest_round: 0,
                ..Default::default()
            };
            db.save_bft_lock_state(4314, &val, &l_next).unwrap();
        }

        // 2. [A-C03] Startup WAL vs SQLite reconciliation: WAL round-0 lock (`Some(0)`) MUST beat SQLite `None`!
        let db2_path = dir.join("round0_wal.sqlite");
        {
            let db = SqliteStateProvider::open(&db2_path).unwrap();
            let unlocked = BftLockState {
                height: 10,
                highest_round: 0,
                locked_round: None,
                locked_block_hash: None,
                ..Default::default()
            };
            db.save_bft_lock_state(4314, &val, &unlocked).unwrap();
        }
        // Simulate crash AFTER WAL append of round-0 lock but BEFORE SQLite update
        let sidecar2 = std::path::PathBuf::from(format!("{}.signer.json", db2_path.display()));
        let locked_r0 = BftLockState {
            height: 10,
            highest_round: 0,
            locked_round: Some(0),
            locked_block_hash: Some([0xAA; 32]),
            valid_round: Some(0),
            valid_block_hash: Some([0xAA; 32]),
            locked_block_json: Some("{\"block\":10}".into()),
            ..Default::default()
        };
        SignerWatermarkSidecar::append_bft_lock(&sidecar2, 4314, &val, &locked_r0).unwrap();
        {
            let db = SqliteStateProvider::open(&db2_path).unwrap();
            let restored = db.load_bft_lock_state(4314, &val).unwrap().unwrap();
            assert_eq!(restored.locked_round, Some(0), "WAL Some(0) lock must not be dropped");
            assert_eq!(restored.locked_block_hash, Some([0xAA; 32]));
            assert_eq!(restored.locked_block_json.as_deref(), Some("{\"block\":10}"));
        }

        // 3. [A-H03] BFT WAL compaction advances floor below active lock and resets append counter (no compaction storm!)
        let db3_path = dir.join("bft_compact.sqlite");
        {
            let _db = SqliteStateProvider::open(&db3_path).unwrap();
            let mut votes = BTreeMap::new();
            for h in 1..=300u64 {
                votes.insert((h, 0u32, "prepare".to_string()), [h as u8; 32]);
                votes.insert((h, 0u32, "precommit".to_string()), [h as u8; 32]);
                votes.insert((h, 0u32, "commit".to_string()), [h as u8; 32]);
            }
            let mut all_votes = BTreeMap::new();
            all_votes.insert((4314u64, val), votes);
            let mut locks = BTreeMap::new();
            locks.insert(
                (4314u64, val),
                BftLockState {
                    height: 301,
                    highest_round: 0,
                    ..Default::default()
                },
            );
            let mut inits = BTreeSet::new();
            inits.insert((4314u64, val));
            let sidecar3 = std::path::PathBuf::from(format!("{}.signer.json", db3_path.display()));
            let (compacted_lines, next_floors) = SignerWatermarkSidecar::compact(
                &sidecar3,
                &BTreeMap::new(),
                &all_votes,
                &locks,
                &inits,
                &BTreeMap::new(),
            )
            .unwrap();
            // 300 - 256 = 44 pruned -> floor == 44 (< active lock 301)
            assert_eq!(next_floors.get(&(4314u64, val)), Some(&44u64));
            assert!(
                compacted_lines < 1_000,
                "compacted BFT WAL should stay compact, got {compacted_lines}"
            );
        }

        // 4. [D-HIGH-02] Explicit `release_signer_lease()` zeroes heartbeat cleanly while held
        let db4_path = dir.join("lease_release.sqlite");
        {
            let db = SqliteStateProvider::open(&db4_path).unwrap();
            assert!(db.signer_fencing_info().is_some());
            db.release_signer_lease().unwrap();
            let lease_path = std::path::PathBuf::from(format!("{}.signer.lease.json", db4_path.display()));
            let rec = read_lease_file(&lease_path).unwrap().unwrap();
            assert_eq!(rec.heartbeat_ms, 0, "explicit release must zero lease file heartbeat");
        }

        // 5. [C-H9 / C-M6] Reject V7+/V10+ extension state without expected_manifest_hash & reject out-of-range epochs
        let mem = MemoryStateProvider::new();
        let mut snap = mem.export_snapshot().unwrap();
        let roots = mem.state_roots().unwrap();
        snap.meta.excluded_validators = vec![Address([0x99; 32])];
        assert!(
            mem.import_snapshot_verified(snap.clone(), roots, None).is_err(),
            "C-M6: excluded_validators without expected_manifest_hash must fail"
        );
        let manifest = snap.compute_manifest_hash(&roots);
        mem.import_snapshot_verified(snap, roots, Some(manifest)).unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn certificate_index_meta_o1_cache_and_migration() {
        let dir = std::env::temp_dir().join(format!(
            "fort_cert_idx_meta_{}_{}",
            std::process::id(),
            unix_now_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("cert_idx.sqlite");

        {
            let db = SqliteStateProvider::open(&db_path).unwrap();
            assert_eq!(
                db.certificate_index().unwrap(),
                CertificateIndex {
                    first: None,
                    last: None,
                    count: 0,
                    reconciled: 0,
                }
            );
            db.persist_finality_certificate(5, r#"{"h":5}"#).unwrap();
            db.persist_finality_certificate(2, r#"{"h":2}"#).unwrap();
            // Duplicate overwrite must NOT increment count.
            db.persist_finality_certificate(5, r#"{"h":5,"v":2}"#).unwrap();
            // Insert via commit_batch finality_cert_record.
            let mut batch = StateWriteBatch::default();
            batch.finality_cert_record = Some((9, r#"{"h":9}"#.to_string()));
            db.commit_batch(batch).unwrap();
            db.mark_reconciled(5).unwrap();

            assert_eq!(
                db.certificate_index().unwrap(),
                CertificateIndex {
                    first: Some(2),
                    last: Some(9),
                    count: 3,
                    reconciled: 5,
                }
            );
            let (heights, total) = db.list_finality_certificate_heights_paged(0, 10).unwrap();
            assert_eq!(heights, vec![2, 5, 9]);
            assert_eq!(total, 3);
        }

        // Reopen: should hydrate directly from certificate_index_meta in O(1).
        {
            let db = SqliteStateProvider::open(&db_path).unwrap();
            assert_eq!(
                db.certificate_index().unwrap(),
                CertificateIndex {
                    first: Some(2),
                    last: Some(9),
                    count: 3,
                    reconciled: 5,
                }
            );
            // Simulate legacy pre-migration DB by deleting certificate_index_meta row.
            db.conn
                .lock()
                .unwrap()
                .execute("DELETE FROM certificate_index_meta", [])
                .unwrap();
        }

        // Reopen after simulated legacy migration: must compute exact count once & persist meta.
        {
            let db = SqliteStateProvider::open(&db_path).unwrap();
            assert_eq!(
                db.certificate_index().unwrap(),
                CertificateIndex {
                    first: Some(2),
                    last: Some(9),
                    count: 3,
                    reconciled: 5,
                }
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn commit_batch_never_blocks_concurrent_readers_during_sqlite_io() {
        let dir = std::env::temp_dir().join(format!(
            "fort-commit-read-concurrency-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("state.db");
        let db = Arc::new(SqliteStateProvider::open(&db_path).unwrap());

        // Seed initial storage key representing `/prover/status` or `/status` RAM read path.
        let contract = Address::from_pubkey(b"prover-status-contract");
        let mut init_batch = StateWriteBatch::default();
        init_batch
            .storage
            .insert((contract, b"prover_state".to_vec()), Some(vec![1u8; 256]));
        let mut meta = db.get_chain_meta().unwrap();
        meta.height = 1;
        init_batch.meta = Some(meta);
        db.commit_batch(init_batch).unwrap();

        // Build a heavy 4,096-nullifier + 4,096-note batch (equivalent to a full V14 Tier-4 block).
        let mut heavy = StateWriteBatch::default();
        for i in 0u32..4_096 {
            let mut nf = [0u8; 32];
            nf[0..4].copy_from_slice(&i.to_le_bytes());
            nf[31] = 0xAA;
            heavy.nullifiers.push(nf);

            let mut cm = [0u8; 32];
            cm[0..4].copy_from_slice(&i.to_le_bytes());
            cm[31] = 0x55;
            heavy.new_notes.push((cm, dummy_encrypted_note()));
        }
        let mut meta2 = db.get_chain_meta().unwrap();
        meta2.height = 2;
        heavy.meta = Some(meta2);

        let running = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let reader_db = db.clone();
        let reader_running = running.clone();
        let reader = std::thread::spawn(move || {
            let mut latencies_us = Vec::new();
            while reader_running.load(std::sync::atomic::Ordering::Relaxed) {
                let t0 = std::time::Instant::now();
                let _ = reader_db.get_chain_meta().unwrap();
                let _ = reader_db.state_roots().unwrap();
                let _ = reader_db.get_storage(&contract, b"prover_state").unwrap();
                latencies_us.push(t0.elapsed().as_micros() as u64);
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            latencies_us
        });

        // Give reader thread a brief head start, then execute heavy durable SQLite commit.
        std::thread::sleep(std::time::Duration::from_millis(5));
        let commit_t0 = std::time::Instant::now();
        let committed_roots = db.commit_batch(heavy).unwrap();
        let commit_ms = commit_t0.elapsed().as_millis();
        running.store(false, std::sync::atomic::Ordering::Relaxed);
        let mut latencies_us = reader.join().unwrap();
        assert!(!latencies_us.is_empty(), "reader must observe samples during commit");
        latencies_us.sort_unstable();
        let p95_us = latencies_us[(latencies_us.len() * 95 / 100).min(latencies_us.len() - 1)];
        let max_us = *latencies_us.last().unwrap();
        eprintln!(
            "heavy 4,096-tx SQLite commit={}ms, concurrent reader samples={}, p95={}us, max={}us",
            commit_ms,
            latencies_us.len(),
            p95_us,
            max_us
        );
        // Readers must remain responsive (p95 well under 50ms) even while SQLite commits 4,096 txs!
        assert!(
            p95_us < 50_000,
            "concurrent reader p95 {}us exceeded 50ms during {}ms SQLite commit (max={}us)",
            p95_us,
            commit_ms,
            max_us
        );

        // Verify crash-safe durability parity on reopen.
        drop(db);
        let reopened = SqliteStateProvider::open(&db_path).unwrap();
        assert_eq!(reopened.state_roots().unwrap(), committed_roots);
        assert_eq!(reopened.get_chain_meta().unwrap().height, 2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn planetary2_batch_smt_reuse_binary_notes_wal_and_crash_recovery() {
        let dir = std::env::temp_dir().join(format!(
            "fort-planetary2-wal-recovery-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_wal_path = dir.join("wal.db");
        let db_ref_path = dir.join("ref.db");

        // Enable WAL + FULL synchronous durability for the WAL provider.
        std::env::set_var("FORT_SQLITE_WAL", "1");
        let db_wal = SqliteStateProvider::open(&db_wal_path).unwrap();
        std::env::remove_var("FORT_SQLITE_WAL");
        let db_ref = SqliteStateProvider::open(&db_ref_path).unwrap();

        // Build a 16,384-tx batch (16,384 nullifiers + 32,768 output notes + 16,384 receipts + finality cert).
        let mut batch = StateWriteBatch::default();
        let mut rcpts = Vec::with_capacity(16_384);
        for i in 0u32..16_384 {
            let mut nf = [0u8; 32];
            nf[0..4].copy_from_slice(&i.to_le_bytes());
            nf[31] = 0xCC;
            batch.nullifiers.push(nf);

            for j in 0u8..2 {
                let mut cm = [0u8; 32];
                cm[0..4].copy_from_slice(&i.to_le_bytes());
                cm[4] = j;
                cm[31] = 0x77;
                batch.new_notes.push((cm, dummy_encrypted_note()));
            }
            let mut th = [0u8; 32];
            th[0..4].copy_from_slice(&i.to_le_bytes());
            th[31] = 0xEE;
            rcpts.push((th, format!("FORTRC01:deadbeef{i:08x}")));
        }
        let mut meta = db_wal.get_chain_meta().unwrap();
        meta.height = 1;
        meta.last_block_hash = [0x11; 32];
        batch.meta = Some(meta);
        batch.block_record = Some((1, "FORTBK01:aabbcc".to_string(), rcpts));
        batch.finality_cert_record = Some((1, r#"{"height":1,"ok":true}"#.to_string()));

        // 1. Validate state transition ONCE via `preview_batch_roots_staged`, then reuse in a second
        //    staging pass (simulating proposer/follower adding prover-escrow storage) AND on commit.
        let mut staged = batch.clone();
        let t_stage = std::time::Instant::now();
        let preview_roots = db_wal.preview_batch_roots_staged(&mut staged).unwrap();
        let stage_ms = t_stage.elapsed().as_millis();
        assert!(staged.precomputed_transition.is_some());

        // Simulate adding 1 prover escrow storage write after initial execution (must reuse SMT & note_root in O(1)!).
        let prover_addr = Address::from_pubkey(b"prover-network-escrow");
        staged
            .storage
            .insert((prover_addr, b"escrow".to_vec()), Some(vec![9u8; 32]));
        let t_restage = std::time::Instant::now();
        let restage_roots = db_wal.preview_batch_roots_staged(&mut staged).unwrap();
        let restage_ms = t_restage.elapsed().as_millis();
        assert_eq!(restage_roots.nullifier_root, preview_roots.nullifier_root);
        assert_eq!(restage_roots.note_root, preview_roots.note_root);

        // 2. Crash-recovery test BEFORE commit: inject an impossible negative-wrapping SQLite
        //    height failure so `commit_batch` aborts before SQLite commits; RAM & disk MUST stay at height 0!
        let mut failing = staged.clone();
        failing.finality_cert_record = Some((u64::MAX, "{}".to_string()));
        assert!(db_wal.commit_batch(failing).is_err());
        assert_eq!(db_wal.get_chain_meta().unwrap().height, 0);
        assert!(!db_wal.has_nullifier(&batch.nullifiers[0]).unwrap());
        assert_eq!(db_wal.certificate_index().unwrap().count, 0);

        // 3. Commit the validated staged batch to WAL DB (reusing precomputed transition) and the
        //    raw uncached batch (with same prover storage key) to the reference DELETE DB.
        let t_commit = std::time::Instant::now();
        let wal_roots = db_wal.commit_batch(staged).unwrap();
        let commit_ms = t_commit.elapsed().as_millis();

        let mut ref_batch = batch;
        ref_batch
            .storage
            .insert((prover_addr, b"escrow".to_vec()), Some(vec![9u8; 32]));
        let ref_roots = db_ref.commit_batch(ref_batch).unwrap();

        eprintln!(
            "Planetary II 16,384-tx (32,768 notes) benchmark: stage={}ms, restage(reused)={}ms, WAL+FULL commit(reused+batched)={}ms",
            stage_ms, restage_ms, commit_ms
        );

        // 4. Bit-for-bit deterministic state-root equivalence across WAL/reused vs reference.
        assert_eq!(wal_roots, restage_roots);
        assert_eq!(wal_roots, ref_roots);

        // 5. Cold reopen crash-recovery parity (WAL + FORTNT01 binary notes + FORTRC01 receipt + finality cert).
        drop(db_wal);
        std::env::set_var("FORT_SQLITE_WAL", "1");
        let reopened = SqliteStateProvider::open(&db_wal_path).unwrap();
        std::env::remove_var("FORT_SQLITE_WAL");
        assert_eq!(reopened.state_roots().unwrap(), wal_roots);
        assert_eq!(reopened.get_chain_meta().unwrap().height, 1);
        assert_eq!(reopened.list_notes(0, 5).unwrap().len(), 5);
        assert_eq!(reopened.list_notes(32_760, 20).unwrap().len(), 8);
        assert_eq!(reopened.certificate_index().unwrap().count, 1);
        assert!(reopened
            .load_persisted_receipt_json(&{
                let mut th = [0u8; 32];
                th[31] = 0xEE;
                th
            })
            .unwrap()
            .unwrap()
            .starts_with("FORTRC01:"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn chained_state_overlay_matches_sequential_commit_bit_for_bit() {
        let base: Arc<dyn StateProvider> = Arc::new(MemoryStateProvider::new());
        let ref_db: Arc<dyn StateProvider> = Arc::new(MemoryStateProvider::new());
        let contract = Address([0x44; 32]);
        let make_batch = |h: u64, count: u32| -> StateWriteBatch {
            let mut b = StateWriteBatch::default();
            for i in 0..count {
                let mut nf = [0u8; 32];
                nf[0..8].copy_from_slice(&h.to_le_bytes());
                nf[8..12].copy_from_slice(&i.to_le_bytes());
                b.nullifiers.push(nf);
                let mut cm = [0u8; 32];
                cm[0..8].copy_from_slice(&h.to_le_bytes());
                cm[8..12].copy_from_slice(&i.to_le_bytes());
                cm[31] = 0xAA;
                b.new_notes.push((
                    cm,
                    EncryptedNote {
                        ephemeral_tag: [(h as u8) ^ 1; 4],
                        kem_ciphertext: vec![(h as u8) ^ 2; 64],
                        ciphertext: vec![(i & 0xff) as u8; 48],
                        mac: [(h as u8) ^ 3; 32],
                    },
                ));
            }
            b.storage.insert(
                (contract, format!("seal:{h}").into_bytes()),
                Some(vec![h as u8; 16]),
            );
            let mut meta = ChainMeta::default();
            meta.height = h;
            meta.last_block_hash = [h as u8; 32];
            b.meta = Some(meta);
            b
        };

        let mut b1 = make_batch(1, 32);
        let mut b2 = make_batch(2, 32);
        let mut b3 = make_batch(3, 32);

        let r1 = base.preview_batch_roots_staged(&mut b1).unwrap();
        let m1 = base.preview_batch_manifest_hash(&b1, &r1).unwrap();

        let ov1 = Arc::new(
            ChainedStateOverlay::new(base.clone(), vec![(Arc::new(b1.clone()), r1)]).unwrap(),
        );
        assert!(ov1.has_nullifier(&b1.nullifiers[0]).unwrap());
        assert_eq!(
            ov1.get_storage(&contract, b"seal:1").unwrap(),
            Some(vec![1u8; 16])
        );
        let r2 = ov1.preview_batch_roots_staged(&mut b2).unwrap();
        let m2 = ov1.preview_batch_manifest_hash(&b2, &r2).unwrap();

        let ov2 = Arc::new(
            ChainedStateOverlay::new(
                base.clone(),
                vec![(Arc::new(b1.clone()), r1), (Arc::new(b2.clone()), r2)],
            )
            .unwrap(),
        );
        let r3 = ov2.preview_batch_roots_staged(&mut b3).unwrap();
        let m3 = ov2.preview_batch_manifest_hash(&b3, &r3).unwrap();

        let ref_r1 = ref_db.commit_batch(b1.clone()).unwrap();
        let ref_m1 = ref_db.compute_manifest_hash().unwrap();
        assert_eq!(r1, ref_r1);
        assert_eq!(m1, ref_m1);

        let ref_r2 = ref_db.commit_batch(b2.clone()).unwrap();
        let ref_m2 = ref_db.compute_manifest_hash().unwrap();
        assert_eq!(r2, ref_r2);
        assert_eq!(m2, ref_m2);

        let ref_r3 = ref_db.commit_batch(b3.clone()).unwrap();
        let ref_m3 = ref_db.compute_manifest_hash().unwrap();
        assert_eq!(r3, ref_r3);
        assert_eq!(m3, ref_m3);

        // Now commit B1 on `base` WHILE `ov2` still carries `[B1, B2]` — verify race-free auto-skip!
        let base_r1 = base.commit_batch(b1).unwrap();
        assert_eq!(base_r1, ref_r1);
        let mut b3_again = make_batch(3, 32);
        let r3_after_b1_commit = ov2.preview_batch_roots_staged(&mut b3_again).unwrap();
        let m3_after_b1_commit = ov2
            .preview_batch_manifest_hash(&b3_again, &r3_after_b1_commit)
            .unwrap();
        assert_eq!(r3_after_b1_commit, ref_r3);
        assert_eq!(m3_after_b1_commit, ref_m3);

        assert_eq!(base.commit_batch(b2).unwrap(), ref_r2);
        assert_eq!(base.commit_batch(b3).unwrap(), ref_r3);
    }

    #[test]
    fn sqlite_paged_nullifiers_and_zero_clone_rollover_match_memory_and_reopen() {
        let dir = std::env::temp_dir().join(format!(
            "fort_crit01_02_{}_{}",
            std::process::id(),
            unix_now_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("state.db");

        let ram = MemoryStateProvider::new();
        let sql = SqliteStateProvider::open(&db_path).unwrap();
        ram.set_note_tree_epoch_capacity(64);
        sql.set_note_tree_epoch_capacity(64);

        let dummy_note = |tag: u32| EncryptedNote {
            ephemeral_tag: tag.to_le_bytes(),
            kem_ciphertext: vec![0xAB; 64],
            mac: [0xCD; 32],
            ciphertext: vec![0xEF; 48],
        };

        let mut all_nfs = Vec::new();
        // Commit 12 blocks × (512 nullifiers + 30 notes) = 6,144 nullifiers + 360 notes across 5+ rollovers!
        for blk in 1u64..=12 {
            let mut b = StateWriteBatch::default();
            b.meta = Some(ChainMeta {
                height: blk,
                finalized_height: blk,
                last_block_hash: sha3_256(&blk.to_le_bytes()),
                ..ChainMeta::default()
            });
            for i in 0u32..512 {
                let mut pre = [0u8; 12];
                pre[0..8].copy_from_slice(&blk.to_le_bytes());
                pre[8..12].copy_from_slice(&i.to_le_bytes());
                let nf = sha3_256(&pre);
                all_nfs.push(nf);
                b.nullifiers.push(nf);
            }
            for i in 0u32..30 {
                let mut pre = [0u8; 12];
                pre[0..8].copy_from_slice(&blk.to_le_bytes());
                pre[8..12].copy_from_slice(&(10_000 + i).to_le_bytes());
                b.new_notes.push((sha3_256(&pre), dummy_note(i)));
            }
            // Preview staged roots & manifest BEFORE commit (exercises paged SMT + zero-clone rollover preview!)
            let mut b_ram = b.clone();
            let mut b_sql = b.clone();
            let pr_ram = ram.preview_batch_roots_staged(&mut b_ram).unwrap();
            let pr_sql = sql.preview_batch_roots_staged(&mut b_sql).unwrap();
            assert_eq!(pr_ram, pr_sql, "block {blk}: preview roots diverged");
            let pm_ram = ram.preview_batch_manifest_hash(&b_ram, &pr_ram).unwrap();
            let pm_sql = sql.preview_batch_manifest_hash(&b_sql, &pr_sql).unwrap();
            assert_eq!(pm_ram, pm_sql, "block {blk}: preview manifest diverged");

            let r_ram = ram.commit_batch(b_ram).unwrap();
            let r_sql = sql.commit_batch(b_sql).unwrap();
            assert_eq!(r_ram, r_sql, "block {blk}: committed roots diverged");
            assert_eq!(
                ram.compute_manifest_hash().unwrap(),
                sql.compute_manifest_hash().unwrap(),
                "block {blk}: committed manifest diverged"
            );
        }

        // Verify O(1) RAM nullifier bounds on SqliteStateProvider!
        {
            let g = sql.cache.inner.read().unwrap();
            assert!(g.nullifiers.is_empty(), "SqliteStateProvider must keep RAM nullifiers empty");
            assert!(
                g.nullifier_trie.in_memory_node_count() <= 512,
                "SqliteStateProvider nullifier_trie exceeded top-8-level RAM bound: {}",
                g.nullifier_trie.in_memory_node_count()
            );
        }
        // Verify has_nullifier works for hot AND cold (evicted from hot ring) nullifiers!
        sql.hot_nullifiers.write().unwrap().clear();
        assert!(sql.has_nullifier(&all_nfs[0]).unwrap());
        assert!(sql.has_nullifier(all_nfs.last().unwrap()).unwrap());
        assert!(!sql.has_nullifier(&[0xFF; 32]).unwrap());

        let expected_roots = ram.state_roots().unwrap();
        let expected_manifest = ram.compute_manifest_hash().unwrap();
        let snap = sql.export_snapshot().unwrap();
        assert_eq!(snap.nullifiers.len(), all_nfs.len());
        drop(sql);

        // Cold reopen: must hydrate nullifier SMT in O(1) and historical epochs in O(num_epochs)!
        let reopened = SqliteStateProvider::open(&db_path).unwrap();
        assert_eq!(reopened.state_roots().unwrap(), expected_roots);
        assert_eq!(reopened.compute_manifest_hash().unwrap(), expected_manifest);
        assert!(reopened.has_nullifier(&all_nfs[0]).unwrap());
        assert!(reopened.historical_note_merkle_path(0, 5).unwrap().is_some());
        {
            let g = reopened.cache.inner.read().unwrap();
            assert!(g.nullifiers.is_empty());
            assert!(g.nullifier_trie.in_memory_node_count() <= 512);
        }

        // Verify snapshot import into a fresh SQLite DB preserves paged SMT + epoch_digest!
        let db2_path = dir.join("state2.db");
        let sql2 = SqliteStateProvider::open(&db2_path).unwrap();
        let imported_roots = sql2
            .import_snapshot_verified(snap, expected_roots, Some(expected_manifest))
            .unwrap();
        assert_eq!(imported_roots, expected_roots);
        assert_eq!(sql2.compute_manifest_hash().unwrap(), expected_manifest);
        assert!(sql2.has_nullifier(&all_nfs[0]).unwrap());
        drop(reopened);
        drop(sql2);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
