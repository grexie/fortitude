//! Streaming content-addressed `FORTSS02` snapshot export/import and verified chunk caching
//! (`STORAGE-005`, `STORAGE-009`, `STORAGE-010`).
//!
//! Fixes:
//! - `STORAGE-005`: NEVER inlines `historical_epochs`, `notes`, or `nullifiers` inside JSON
//!   `meta_json`, and NEVER materializes multi-GiB historical epochs or full nullifier tables
//!   in RAM during export or import. Every historical epoch, active note range, and nullifier
//!   range is streamed as a bounded, content-addressed binary chunk directly from/to SQLite!
//! - `STORAGE-009`: Holds `SqliteStateProvider::snapshot_barrier.read()` across the entire
//!   multi-chunk streaming export so concurrent `commit_batch` / `rollover_note_tree_epoch`
//!   calls can NEVER produce torn snapshots.
//! - `STORAGE-010`: Enforces weighted active-committee ML-DSA-65 supermajority quorum
//!   (`signed_weight * 3 > total_weight * 2`, excluding `excluded_validators`) on the small
//!   `StreamingSnapshotManifest` BEFORE fetching, caching, or decoding any chunk, and enforces
//!   strict chunk byte-length caps + `sha3_256(bytes) == descriptor.sha3_256` BEFORE caching
//!   into `VerifiedSnapshotChunkCache` so 1 Byzantine validator can NEVER OOM-kill joiners or
//!   poison the chunk relay cache.

use crate::custody::{
    validate_custody_notes_snapshot_invariants, validate_custody_snapshot_invariants,
};
use crate::provider::{
    decode_encrypted_note_sql_value, encode_encrypted_note_storage,
    hash_encrypted_note_for_protocol, stream_sqlite_epoch_digest_for_protocol,
    validate_encrypted_note_kem_wire, write_chunked_epoch_levels, FullStateSnapshot,
    MemoryStateInner, SqliteStateProvider, StateRoots, MAX_HOT_NULLIFIERS,
    MAX_RETAINED_NOTE_ROOTS,
};
use crate::trie::{
    smt_key_hash, smt_value_hash, NoteCommitmentTree, ShieldedNoteRecord, NOTE_TREE_DEPTH,
};
use anyhow::{bail, ensure, Context, Result};
use fort_crypto::{sha3_256, verify_signature, Address, EncryptedNote, SigAlg};
use rusqlite::{params, types::Value as SqlValue};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::path::PathBuf;

/// 8-byte binary header for streaming `FORTSS02` snapshot chunks (`STORAGE-005`).
pub const FORTSS02_STREAM_MAGIC: &[u8; 8] = b"FORTSS02";
/// Streaming snapshot manifest schema version (`STORAGE-005`, `STORAGE-010`).
pub const FORTSS02_STREAM_VERSION: u32 = 2;
/// Default shielded notes emitted per streaming binary chunk (~12–16 MiB max).
pub const DEFAULT_STREAM_NOTES_PER_CHUNK: usize = 8_192;
/// Default 32-byte nullifiers emitted per streaming binary chunk (2 MiB raw).
pub const DEFAULT_STREAM_NULLIFIERS_PER_CHUNK: usize = 65_536;
/// Default `FIP-117` deferred executions emitted per streaming binary chunk (~2 MiB max raw).
pub const DEFAULT_STREAM_DEFERRED_PER_CHUNK: usize = 512;
/// Hard per-chunk byte limit enforced BEFORE hashing, caching, or decoding (`STORAGE-010`).
pub const MAX_STREAM_CHUNK_BYTES: usize = 64 * 1024 * 1024;
/// Hard serialized manifest byte cap enforced before deserialization (`STORAGE-010`).
pub const MAX_STREAM_MANIFEST_BYTES: usize = 16 * 1024 * 1024;
/// Domain separator for weighted committee attestations over `StreamingSnapshotManifest`.
pub const STREAM_MANIFEST_ATTEST_DOMAIN: &[u8] = b"fort:fortss02:manifest:v2:";

const CHUNK_TAG_BASE_SHELL: u8 = 0;
const CHUNK_TAG_ACTIVE_NOTES: u8 = 1;
const CHUNK_TAG_NULLIFIERS: u8 = 2;
const CHUNK_TAG_HISTORICAL_EPOCH_NOTES: u8 = 3;
const CHUNK_TAG_DEFERRED_EXECUTIONS: u8 = 4;
const CHUNK_TAG_DEFERRED_EXECUTIONS_V2: u8 = 5;

/// Identifies the semantic payload stored in each content-addressed `FORTSS02` chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum SnapshotChunkKind {
    /// Lightweight metadata/accounts/storage/code/custody/sponsor shell with EMPTY `notes`,
    /// `nullifiers`, `historical_epochs`, and `deferred_executions` (`STORAGE-005`, `FIP-117`).
    BaseShell,
    /// Binary slice of active-epoch shielded notes `[start_index .. start_index + count)`.
    ActiveNotes { start_index: u64, count: u32 },
    /// Binary slice of sorted 32-byte spent nullifiers in ascending lexicographic order.
    Nullifiers { chunk_seq: u32, count: u32 },
    /// Binary slice of archived historical epoch notes `[start_index .. start_index + count)`.
    HistoricalEpochNotes {
        epoch: u64,
        start_index: u64,
        count: u32,
    },
    /// Binary slice of `FIP-117` pending deferred executions in ascending `(target_slot, seq)` order.
    DeferredExecutions { chunk_seq: u32, count: u32 },
}

/// Content-addressed descriptor committed inside `StreamingSnapshotManifest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotChunkDescriptor {
    pub kind: SnapshotChunkKind,
    pub byte_len: u64,
    #[serde(with = "fort_crypto::hex_serde::bytes32")]
    pub sha3_256: [u8; 32],
}

/// Lightweight per-epoch integrity descriptor committed inside `StreamingSnapshotManifest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoricalEpochDescriptor {
    pub epoch: u64,
    #[serde(with = "fort_crypto::hex_serde::bytes32")]
    pub root: [u8; 32],
    pub leaf_count: u64,
    #[serde(with = "fort_crypto::hex_serde::bytes32")]
    pub epoch_digest: [u8; 32],
}

/// Small, quorum-signed manifest indexing every content-addressed `FORTSS02` chunk (`STORAGE-005`, `STORAGE-010`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamingSnapshotManifest {
    pub version: u32,
    pub chain_id: u64,
    pub height: u64,
    #[serde(with = "fort_crypto::hex_serde::bytes32")]
    pub block_hash: [u8; 32],
    pub roots: StateRoots,
    /// Canonical `FullStateSnapshot::compute_manifest_hash(&roots)` binding the entire state.
    #[serde(with = "fort_crypto::hex_serde::bytes32")]
    pub state_manifest_hash: [u8; 32],
    pub note_tree_epoch: u64,
    pub active_note_count: u64,
    pub nullifier_count: u64,
    pub historical_epochs: Vec<HistoricalEpochDescriptor>,
    pub chunks: Vec<SnapshotChunkDescriptor>,
}

impl StreamingSnapshotManifest {
    /// Deterministic domain-separated preimage signed by active committee members via
    /// `ValidatorSigner::sign_snapshot_manifest_preimage` (`PQ-007`, `STORAGE-010`).
    pub fn signing_preimage(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(512 + self.chunks.len() * 64);
        buf.extend_from_slice(STREAM_MANIFEST_ATTEST_DOMAIN);
        buf.extend_from_slice(&self.version.to_le_bytes());
        buf.extend_from_slice(&self.chain_id.to_le_bytes());
        buf.extend_from_slice(&self.height.to_le_bytes());
        buf.extend_from_slice(&self.block_hash);
        buf.extend_from_slice(&self.roots.state_root);
        buf.extend_from_slice(&self.roots.accounts_root);
        buf.extend_from_slice(&self.roots.note_root);
        buf.extend_from_slice(&self.roots.nullifier_root);
        buf.extend_from_slice(&self.state_manifest_hash);
        buf.extend_from_slice(&self.note_tree_epoch.to_le_bytes());
        buf.extend_from_slice(&self.active_note_count.to_le_bytes());
        buf.extend_from_slice(&self.nullifier_count.to_le_bytes());
        buf.extend_from_slice(&(self.historical_epochs.len() as u32).to_le_bytes());
        for ep in &self.historical_epochs {
            buf.extend_from_slice(&ep.epoch.to_le_bytes());
            buf.extend_from_slice(&ep.root);
            buf.extend_from_slice(&ep.leaf_count.to_le_bytes());
            buf.extend_from_slice(&ep.epoch_digest);
        }
        buf.extend_from_slice(&(self.chunks.len() as u32).to_le_bytes());
        for ch in &self.chunks {
            match ch.kind {
                SnapshotChunkKind::BaseShell => {
                    buf.push(CHUNK_TAG_BASE_SHELL);
                }
                SnapshotChunkKind::ActiveNotes { start_index, count } => {
                    buf.push(CHUNK_TAG_ACTIVE_NOTES);
                    buf.extend_from_slice(&start_index.to_le_bytes());
                    buf.extend_from_slice(&count.to_le_bytes());
                }
                SnapshotChunkKind::Nullifiers { chunk_seq, count } => {
                    buf.push(CHUNK_TAG_NULLIFIERS);
                    buf.extend_from_slice(&chunk_seq.to_le_bytes());
                    buf.extend_from_slice(&count.to_le_bytes());
                }
                SnapshotChunkKind::HistoricalEpochNotes {
                    epoch,
                    start_index,
                    count,
                } => {
                    buf.push(CHUNK_TAG_HISTORICAL_EPOCH_NOTES);
                    buf.extend_from_slice(&epoch.to_le_bytes());
                    buf.extend_from_slice(&start_index.to_le_bytes());
                    buf.extend_from_slice(&count.to_le_bytes());
                }
                SnapshotChunkKind::DeferredExecutions { chunk_seq, count } => {
                    buf.push(CHUNK_TAG_DEFERRED_EXECUTIONS);
                    buf.extend_from_slice(&chunk_seq.to_le_bytes());
                    buf.extend_from_slice(&count.to_le_bytes());
                }
            }
            buf.extend_from_slice(&ch.byte_len.to_le_bytes());
            buf.extend_from_slice(&ch.sha3_256);
        }
        buf
    }

    /// Deterministic domain-separated digest signed by active committee members (`STORAGE-010`).
    pub fn signing_digest(&self) -> [u8; 32] {
        sha3_256(&self.signing_preimage())
    }

    /// Validates manifest schema, chunk size bounds, and exact contiguous chunk coverage BEFORE
    /// any chunk download, caching, or decoding (`STORAGE-005`, `STORAGE-010`).
    pub fn validate_structure(&self) -> Result<()> {
        ensure!(
            self.version == FORTSS02_STREAM_VERSION,
            "unsupported FORTSS02 streaming manifest version {}",
            self.version
        );
        ensure!(
            !self.chunks.is_empty(),
            "streaming snapshot manifest has zero chunks"
        );
        ensure!(
            self.chunks[0].kind == SnapshotChunkKind::BaseShell,
            "chunk 0 of streaming snapshot manifest must be BaseShell"
        );
        ensure!(
            self.active_note_count <= (1u64 << NOTE_TREE_DEPTH),
            "active_note_count {} exceeds note tree capacity",
            self.active_note_count
        );
        ensure!(
            self.historical_epochs.len() as u64 == self.note_tree_epoch,
            "historical_epochs count {} != note_tree_epoch {}",
            self.historical_epochs.len(),
            self.note_tree_epoch
        );

        let mut expected_ep_counts: BTreeMap<u64, u64> = BTreeMap::new();
        for (i, ep) in self.historical_epochs.iter().enumerate() {
            ensure!(
                ep.epoch == i as u64,
                "historical_epochs out of order at position {i}: got epoch {}",
                ep.epoch
            );
            ensure!(
                ep.leaf_count <= (1u64 << NOTE_TREE_DEPTH),
                "historical epoch {} leaf_count {} exceeds capacity",
                ep.epoch,
                ep.leaf_count
            );
            expected_ep_counts.insert(ep.epoch, ep.leaf_count);
        }

        let mut base_shells = 0usize;
        let mut active_cursor = 0u64;
        let mut nf_seq = 0u32;
        let mut nf_total = 0u64;
        let mut def_seq = 0u32;
        let mut def_total = 0usize;
        let mut hist_cursors: BTreeMap<u64, u64> = BTreeMap::new();

        for (idx, desc) in self.chunks.iter().enumerate() {
            ensure!(
                desc.byte_len > 0 && desc.byte_len <= MAX_STREAM_CHUNK_BYTES as u64,
                "chunk {idx} byte_len {} outside (0, {MAX_STREAM_CHUNK_BYTES}]",
                desc.byte_len
            );
            match desc.kind {
                SnapshotChunkKind::BaseShell => {
                    ensure!(idx == 0, "duplicate BaseShell chunk at index {idx}");
                    base_shells += 1;
                }
                SnapshotChunkKind::ActiveNotes { start_index, count } => {
                    ensure!(count > 0, "empty ActiveNotes chunk at index {idx}");
                    ensure!(
                        start_index == active_cursor,
                        "non-contiguous ActiveNotes chunk at {idx}: expected start {active_cursor}, got {start_index}"
                    );
                    active_cursor = active_cursor
                        .checked_add(u64::from(count))
                        .ok_or_else(|| anyhow::anyhow!("ActiveNotes count overflow"))?;
                }
                SnapshotChunkKind::Nullifiers { chunk_seq, count } => {
                    ensure!(count > 0, "empty Nullifiers chunk at index {idx}");
                    ensure!(
                        chunk_seq == nf_seq,
                        "non-sequential Nullifiers chunk_seq at {idx}: expected {nf_seq}, got {chunk_seq}"
                    );
                    nf_seq = nf_seq
                        .checked_add(1)
                        .ok_or_else(|| anyhow::anyhow!("Nullifiers chunk_seq overflow"))?;
                    nf_total = nf_total
                        .checked_add(u64::from(count))
                        .ok_or_else(|| anyhow::anyhow!("Nullifiers count overflow"))?;
                }
                SnapshotChunkKind::HistoricalEpochNotes {
                    epoch,
                    start_index,
                    count,
                } => {
                    ensure!(count > 0, "empty HistoricalEpochNotes chunk at index {idx}");
                    ensure!(
                        expected_ep_counts.contains_key(&epoch),
                        "HistoricalEpochNotes chunk at {idx} references unknown epoch {epoch}"
                    );
                    let cur = hist_cursors.entry(epoch).or_insert(0);
                    ensure!(
                        start_index == *cur,
                        "non-contiguous HistoricalEpochNotes for epoch {epoch}: expected start {cur}, got {start_index}"
                    );
                    *cur = cur
                        .checked_add(u64::from(count))
                        .ok_or_else(|| anyhow::anyhow!("HistoricalEpochNotes count overflow"))?;
                }
                SnapshotChunkKind::DeferredExecutions { chunk_seq, count } => {
                    ensure!(count > 0, "empty DeferredExecutions chunk at index {idx}");
                    ensure!(
                        chunk_seq == def_seq,
                        "non-sequential DeferredExecutions chunk_seq at {idx}: expected {def_seq}, got {chunk_seq}"
                    );
                    def_seq = def_seq
                        .checked_add(1)
                        .ok_or_else(|| anyhow::anyhow!("DeferredExecutions chunk_seq overflow"))?;
                    def_total = def_total
                        .checked_add(count as usize)
                        .ok_or_else(|| anyhow::anyhow!("DeferredExecutions count overflow"))?;
                    ensure!(
                        def_total <= crate::MAX_TOTAL_PENDING_DEFERRED,
                        "DeferredExecutions total {def_total} exceeds MAX_TOTAL_PENDING_DEFERRED"
                    );
                }
            }
        }
        ensure!(base_shells == 1, "manifest must contain exactly 1 BaseShell chunk");
        ensure!(
            active_cursor == self.active_note_count,
            "ActiveNotes chunks cover {active_cursor} notes != manifest active_note_count {}",
            self.active_note_count
        );
        ensure!(
            nf_total == self.nullifier_count,
            "Nullifiers chunks cover {nf_total} items != manifest nullifier_count {}",
            self.nullifier_count
        );
        for (ep, expected) in expected_ep_counts {
            let covered = hist_cursors.get(&ep).copied().unwrap_or(0);
            ensure!(
                covered == expected,
                "HistoricalEpochNotes chunks for epoch {ep} cover {covered} != expected leaf_count {expected}"
            );
        }
        Ok(())
    }
}

/// Committee member entry for weighted quorum verification of `StreamingSnapshotManifest` (`STORAGE-010`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WeightedCommitteeMember {
    pub address: Address,
    pub pubkey: Vec<u8>,
    pub weight: u128,
}

/// ML-DSA-65 signature attesting to `StreamingSnapshotManifest::signing_digest()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestAttestation {
    pub validator: Address,
    pub signature: Vec<u8>,
}

/// Verifies that `attestations` achieve strict `> 2/3` **weighted** active-committee ML-DSA-65
/// supermajority over `manifest.signing_digest()`, excluding `excluded_validators` (`STORAGE-010`).
///
/// Returns the verified signing weight on success; fails closed on insufficient weight,
/// invalid signatures, excluded signers, duplicate signers, or structurally invalid manifests.
pub fn verify_manifest_quorum_weighted(
    manifest: &StreamingSnapshotManifest,
    attestations: &[ManifestAttestation],
    committee: &[WeightedCommitteeMember],
    excluded_validators: &[Address],
) -> Result<u128> {
    manifest.validate_structure()?;
    let excluded: HashSet<Address> = excluded_validators.iter().copied().collect();
    let mut active_members: BTreeMap<Address, (&[u8], u128)> = BTreeMap::new();
    let mut seen_members: HashSet<Address> = HashSet::with_capacity(committee.len());
    let mut total_weight = 0u128;
    for m in committee {
        if m.weight == 0 {
            continue;
        }
        ensure!(
            Address::from_pubkey(&m.pubkey) == m.address,
            "STORAGE-010: committee member {} pubkey does not derive its address",
            m.address.to_bech32m()
        );
        ensure!(
            seen_members.insert(m.address),
            "STORAGE-010: duplicate active committee member {}",
            m.address.to_bech32m()
        );
        // `STORAGE-002`: Sum ALL non-zero-weight committee seats (including excluded validators) into
        // `total_weight` so excluding >1/3 of validators can NEVER shrink the >2/3 quorum denominator!
        total_weight = total_weight
            .checked_add(m.weight)
            .ok_or_else(|| anyhow::anyhow!("committee total_weight overflow"))?;
        if excluded.contains(&m.address) {
            continue;
        }
        active_members.insert(m.address, (m.pubkey.as_slice(), m.weight));
    }
    ensure!(
        total_weight > 0,
        "STORAGE-010: active non-excluded committee has zero total weight"
    );

    let digest = manifest.signing_digest();
    let mut seen_signers: HashSet<Address> = HashSet::with_capacity(attestations.len());
    let mut signed_weight = 0u128;
    for att in attestations {
        ensure!(
            !excluded.contains(&att.validator),
            "STORAGE-010: manifest attestation from excluded validator {}",
            att.validator.to_bech32m()
        );
        if !seen_signers.insert(att.validator) {
            bail!(
                "STORAGE-010: duplicate manifest attestation from {}",
                att.validator.to_bech32m()
            );
        }
        let Some(&(pubkey, weight)) = active_members.get(&att.validator) else {
            bail!(
                "STORAGE-010: manifest attestation from unknown or zero-weight validator {}",
                att.validator.to_bech32m()
            );
        };
        ensure!(
            verify_signature(SigAlg::MlDsa65, pubkey, &digest, &att.signature),
            "STORAGE-010: invalid ML-DSA-65 manifest signature from {}",
            att.validator.to_bech32m()
        );
        signed_weight = signed_weight
            .checked_add(weight)
            .ok_or_else(|| anyhow::anyhow!("signed_weight overflow"))?;
    }
    let lhs = signed_weight
        .checked_mul(3)
        .ok_or_else(|| anyhow::anyhow!("quorum lhs overflow"))?;
    let rhs = total_weight
        .checked_mul(2)
        .ok_or_else(|| anyhow::anyhow!("quorum rhs overflow"))?;
    ensure!(
        lhs > rhs,
        "STORAGE-010: insufficient weighted manifest quorum ({signed_weight} / {total_weight}; require > 2/3)"
    );
    Ok(signed_weight)
}

/// Content-addressed snapshot chunk relay / download cache (`STORAGE-010`).
///
/// Guarantees:
/// 1. Only constructed after manifest structure & weighted quorum verification succeed.
/// 2. Rejects any chunk exceeding `max_chunk_bytes`, mismatching `desc.byte_len`, or failing
///    `sha3_256(raw_bytes) == desc.sha3_256` BEFORE caching or decoding — so 1 Byzantine peer
///    can NEVER poison a slot or trigger a decompression bomb, and honest peer fallback succeeds
///    cleanly at the exact same `(height, chunk_index)`.
#[derive(Debug, Clone)]
pub struct VerifiedSnapshotChunkCache {
    manifest: StreamingSnapshotManifest,
    max_chunk_bytes: usize,
    chunks: BTreeMap<usize, Vec<u8>>,
}

impl VerifiedSnapshotChunkCache {
    /// Constructs a cache ONLY after verifying weighted active-committee quorum on `manifest` (`STORAGE-010`).
    pub fn from_verified_quorum(
        manifest: StreamingSnapshotManifest,
        attestations: &[ManifestAttestation],
        committee: &[WeightedCommitteeMember],
        excluded_validators: &[Address],
    ) -> Result<Self> {
        let _weight =
            verify_manifest_quorum_weighted(&manifest, attestations, committee, excluded_validators)?;
        Ok(Self {
            manifest,
            max_chunk_bytes: MAX_STREAM_CHUNK_BYTES,
            chunks: BTreeMap::new(),
        })
    }

    /// Constructs a cache from an already-authenticated manifest (e.g., locally exported or
    /// verified via an external checkpoint proof), still enforcing structural validation and
    /// per-chunk byte-size + SHA3-256 verification before caching.
    pub fn from_trusted_manifest(manifest: StreamingSnapshotManifest) -> Result<Self> {
        manifest.validate_structure()?;
        Ok(Self {
            manifest,
            max_chunk_bytes: MAX_STREAM_CHUNK_BYTES,
            chunks: BTreeMap::new(),
        })
    }

    pub fn with_max_chunk_bytes(mut self, max_bytes: usize) -> Self {
        self.max_chunk_bytes = max_bytes.min(MAX_STREAM_CHUNK_BYTES).max(1);
        self
    }

    pub fn manifest(&self) -> &StreamingSnapshotManifest {
        &self.manifest
    }

    /// Verifies chunk bounds and exact `SHA3-256` digest against the signed manifest BEFORE
    /// storing into the cache (`STORAGE-010`). On failure, the cache is untouched so another
    /// peer can supply the honest chunk for `chunk_index`.
    pub fn put_verified_chunk(&mut self, chunk_index: usize, raw_bytes: Vec<u8>) -> Result<()> {
        let desc = self
            .manifest
            .chunks
            .get(chunk_index)
            .ok_or_else(|| anyhow::anyhow!("STORAGE-010: chunk_index {chunk_index} out of bounds"))?;
        ensure!(
            raw_bytes.len() <= self.max_chunk_bytes,
            "STORAGE-010: chunk {chunk_index} size {} exceeds cap {}",
            raw_bytes.len(),
            self.max_chunk_bytes
        );
        ensure!(
            raw_bytes.len() as u64 == desc.byte_len,
            "STORAGE-010: chunk {chunk_index} length {} != manifest byte_len {}",
            raw_bytes.len(),
            desc.byte_len
        );
        let actual_hash = sha3_256(&raw_bytes);
        ensure!(
            actual_hash == desc.sha3_256,
            "STORAGE-010: chunk {chunk_index} sha3_256 {} != manifest {}",
            hex::encode(actual_hash),
            hex::encode(desc.sha3_256)
        );
        self.chunks.insert(chunk_index, raw_bytes);
        Ok(())
    }

    pub fn get_chunk(&self, chunk_index: usize) -> Option<&[u8]> {
        self.chunks.get(&chunk_index).map(Vec::as_slice)
    }

    pub fn is_complete(&self) -> bool {
        self.chunks.len() == self.manifest.chunks.len()
    }

    pub fn missing_chunk_indices(&self) -> Vec<usize> {
        (0..self.manifest.chunks.len())
            .filter(|i| !self.chunks.contains_key(i))
            .collect()
    }
}

/// Encodes the lightweight `BaseShell` chunk (NEVER containing `notes`, `nullifiers`,
/// `historical_epochs`, or `deferred_executions`).
pub fn encode_base_shell_chunk(shell: &FullStateSnapshot) -> Result<Vec<u8>> {
    ensure!(
        shell.notes.is_empty()
            && shell.nullifiers.is_empty()
            && shell.historical_epochs.is_empty()
            && shell.deferred_executions.is_empty(),
        "STORAGE-005: BaseShell chunk must NOT inline notes, nullifiers, historical_epochs, or deferred_executions"
    );
    let json = serde_json::to_vec(shell)?;
    let mut out = Vec::with_capacity(FORTSS02_STREAM_MAGIC.len() + 1 + json.len());
    out.extend_from_slice(FORTSS02_STREAM_MAGIC);
    out.push(CHUNK_TAG_BASE_SHELL);
    out.extend_from_slice(&json);
    ensure!(
        out.len() <= MAX_STREAM_CHUNK_BYTES,
        "BaseShell chunk size {} exceeds cap {MAX_STREAM_CHUNK_BYTES}",
        out.len()
    );
    Ok(out)
}

/// Decodes a verified `BaseShell` chunk, rejecting any chunk that attempts to inline
/// `notes`, `nullifiers`, `historical_epochs`, or `deferred_executions` into JSON (`STORAGE-005`, `FIP-117`).
pub fn decode_base_shell_chunk(bytes: &[u8]) -> Result<FullStateSnapshot> {
    ensure!(
        bytes.len() > FORTSS02_STREAM_MAGIC.len() + 1
            && &bytes[..FORTSS02_STREAM_MAGIC.len()] == FORTSS02_STREAM_MAGIC
            && bytes[FORTSS02_STREAM_MAGIC.len()] == CHUNK_TAG_BASE_SHELL,
        "invalid FORTSS02 BaseShell chunk header"
    );
    let shell: FullStateSnapshot = serde_json::from_slice(&bytes[FORTSS02_STREAM_MAGIC.len() + 1..])
        .context("corrupt FORTSS02 BaseShell JSON")?;
    ensure!(
        shell.notes.is_empty()
            && shell.nullifiers.is_empty()
            && shell.historical_epochs.is_empty()
            && shell.deferred_executions.is_empty(),
        "STORAGE-005: BaseShell JSON must not inline notes, nullifiers, historical_epochs, or deferred_executions"
    );
    Ok(shell)
}

pub fn encode_deferred_chunk(
    chunk_seq: u32,
    entries: &[&crate::DeferredExecution],
) -> Result<Vec<u8>> {
    // Fixed binary layout per entry (135 + params.len() bytes, zero hex expansion, zero serde ambiguity):
    // target_slot(8) || seq(8) || defer_id(32) || scheduled_timestamp_ms(8) || effective_contract(32)
    // || has_guard(1) || guard_opcode(4) || body_opcode(4) || gas_limit(8) || prepaid_fort(16)
    // || scheduled_height(8) || funded_from_custody(1) || v17_entry(1) || params_len(4) || parameters(params_len)
    let count = u32::try_from(entries.len())?;
    let total_params: usize = entries.iter().map(|e| e.parameters.len()).sum();
    let mut out = Vec::with_capacity(17 + entries.len() * 135 + total_params);
    out.extend_from_slice(FORTSS02_STREAM_MAGIC);
    out.push(CHUNK_TAG_DEFERRED_EXECUTIONS_V2);
    out.extend_from_slice(&chunk_seq.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    for entry in entries {
        ensure!(
            entry.parameters.len() <= crate::MAX_DEFERRED_PARAMS_BYTES,
            "deferred entry parameters len {} exceeds cap {}",
            entry.parameters.len(),
            crate::MAX_DEFERRED_PARAMS_BYTES
        );
        out.extend_from_slice(&entry.target_slot.to_le_bytes());
        out.extend_from_slice(&entry.seq.to_le_bytes());
        out.extend_from_slice(&entry.defer_id);
        out.extend_from_slice(&entry.scheduled_timestamp_ms.to_le_bytes());
        out.extend_from_slice(entry.effective_contract.as_bytes());
        match entry.guard_opcode {
            Some(op) => {
                out.push(1);
                out.extend_from_slice(&op.to_le_bytes());
            }
            None => {
                out.push(0);
                out.extend_from_slice(&0u32.to_le_bytes());
            }
        }
        out.extend_from_slice(&entry.body_opcode.to_le_bytes());
        out.extend_from_slice(&entry.gas_limit.to_le_bytes());
        out.extend_from_slice(&entry.prepaid_fort.to_le_bytes());
        out.extend_from_slice(&entry.scheduled_height.to_le_bytes());
        out.push(u8::from(entry.funded_from_custody));
        out.push(u8::from(entry.v17_entry));
        let params_len = u32::try_from(entry.parameters.len())?;
        out.extend_from_slice(&params_len.to_le_bytes());
        out.extend_from_slice(&entry.parameters);
    }
    ensure!(
        out.len() <= MAX_STREAM_CHUNK_BYTES,
        "deferred executions chunk size {} exceeds cap {MAX_STREAM_CHUNK_BYTES}",
        out.len()
    );
    Ok(out)
}

pub fn decode_deferred_chunk(
    bytes: &[u8],
    expected_seq: u32,
    expected_count: u32,
) -> Result<Vec<crate::DeferredExecution>> {
    const HDR_LEN: usize = 8 + 1 + 4 + 4;
    const ENTRY_FIXED_V1_LEN: usize = 8 + 8 + 32 + 8 + 32 + 1 + 4 + 4 + 8 + 16 + 8 + 4;
    const ENTRY_FIXED_V2_LEN: usize = ENTRY_FIXED_V1_LEN + 2;
    ensure!(
        bytes.len() >= HDR_LEN
            && &bytes[..8] == FORTSS02_STREAM_MAGIC
            && (bytes[8] == CHUNK_TAG_DEFERRED_EXECUTIONS || bytes[8] == CHUNK_TAG_DEFERRED_EXECUTIONS_V2),
        "invalid FORTSS02 deferred executions chunk header"
    );
    let is_v2 = bytes[8] == CHUNK_TAG_DEFERRED_EXECUTIONS_V2;
    let entry_fixed_len = if is_v2 {
        ENTRY_FIXED_V2_LEN
    } else {
        ENTRY_FIXED_V1_LEN
    };
    let chunk_seq = u32::from_le_bytes(bytes[9..13].try_into().unwrap());
    let count = u32::from_le_bytes(bytes[13..17].try_into().unwrap());
    ensure!(
        chunk_seq == expected_seq && count == expected_count,
        "FORTSS02 deferred executions chunk header mismatch"
    );
    let mut off = HDR_LEN;
    let mut out = Vec::with_capacity((count as usize).min(4096));
    for i in 0..count {
        ensure!(
            off + entry_fixed_len <= bytes.len(),
            "truncated FORTSS02 deferred execution fixed header at {i}"
        );
        let target_slot = u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap());
        off += 8;
        let seq = u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap());
        off += 8;
        let defer_id: [u8; 32] = bytes[off..off + 32].try_into().unwrap();
        off += 32;
        let scheduled_timestamp_ms = u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap());
        off += 8;
        let contract_bytes: [u8; 32] = bytes[off..off + 32].try_into().unwrap();
        let effective_contract = Address(contract_bytes);
        off += 32;
        let has_guard = bytes[off];
        off += 1;
        let guard_raw = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap());
        off += 4;
        let guard_opcode = match has_guard {
            0 => {
                ensure!(
                    guard_raw == 0,
                    "non-zero guard_opcode payload with has_guard=0 at {i}"
                );
                None
            }
            1 => Some(guard_raw),
            other => bail!("invalid FORTSS02 deferred has_guard flag {other} at {i}"),
        };
        let body_opcode = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap());
        off += 4;
        let gas_limit = u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap());
        off += 8;
        let prepaid_fort = u128::from_le_bytes(bytes[off..off + 16].try_into().unwrap());
        off += 16;
        let scheduled_height = u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap());
        off += 8;
        let (funded_from_custody, v17_entry) = if is_v2 {
            let f_flag = bytes[off];
            let v_flag = bytes[off + 1];
            off += 2;
            let f = match f_flag {
                0 => false,
                1 => true,
                other => bail!("invalid FORTSS02 funded_from_custody flag {other} at {i}"),
            };
            let v = match v_flag {
                0 => false,
                1 => true,
                other => bail!("invalid FORTSS02 v17_entry flag {other} at {i}"),
            };
            (f, v)
        } else {
            (false, false)
        };
        let params_len = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap()) as usize;
        off += 4;
        ensure!(
            params_len <= crate::MAX_DEFERRED_PARAMS_BYTES,
            "FORTSS02 deferred parameters len {params_len} exceeds cap at {i}"
        );
        ensure!(
            off + params_len <= bytes.len(),
            "truncated FORTSS02 deferred execution parameters at {i}"
        );
        let parameters = bytes[off..off + params_len].to_vec();
        off += params_len;
        let entry = crate::DeferredExecution {
            target_slot,
            seq,
            defer_id,
            scheduled_timestamp_ms,
            effective_contract,
            guard_opcode,
            body_opcode,
            parameters,
            gas_limit,
            prepaid_fort,
            scheduled_height,
            funded_from_custody,
            v17_entry,
        };
        entry
            .validate()
            .with_context(|| format!("invalid FORTSS02 deferred execution entry at {i}"))?;
        out.push(entry);
    }
    ensure!(
        off == bytes.len(),
        "trailing bytes in FORTSS02 deferred executions chunk"
    );
    Ok(out)
}

fn encode_notes_chunk(
    tag: u8,
    epoch: u64,
    start_index: u64,
    notes: &[ShieldedNoteRecord],
) -> Result<Vec<u8>> {
    let count = u32::try_from(notes.len())?;
    let mut out = Vec::with_capacity(32 + notes.len() * 256);
    out.extend_from_slice(FORTSS02_STREAM_MAGIC);
    out.push(tag);
    out.extend_from_slice(&epoch.to_le_bytes());
    out.extend_from_slice(&start_index.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    for rec in notes {
        let enc_bin = postcard::to_allocvec(&rec.encrypted_note)?;
        let enc_len = u32::try_from(enc_bin.len())?;
        out.extend_from_slice(&rec.leaf_index.to_le_bytes());
        out.extend_from_slice(&rec.commitment);
        out.extend_from_slice(&enc_len.to_le_bytes());
        out.extend_from_slice(&enc_bin);
    }
    ensure!(
        out.len() <= MAX_STREAM_CHUNK_BYTES,
        "notes chunk size {} exceeds cap {MAX_STREAM_CHUNK_BYTES}",
        out.len()
    );
    Ok(out)
}

fn decode_notes_chunk(
    bytes: &[u8],
    expected_tag: u8,
    expected_epoch: u64,
    expected_start: u64,
    expected_count: u32,
    enforce_kem_wire: bool,
) -> Result<Vec<ShieldedNoteRecord>> {
    const HDR_LEN: usize = 8 + 1 + 8 + 8 + 4;
    ensure!(
        bytes.len() >= HDR_LEN
            && &bytes[..8] == FORTSS02_STREAM_MAGIC
            && bytes[8] == expected_tag,
        "invalid FORTSS02 notes chunk header"
    );
    let epoch = u64::from_le_bytes(bytes[9..17].try_into().unwrap());
    let start_index = u64::from_le_bytes(bytes[17..25].try_into().unwrap());
    let count = u32::from_le_bytes(bytes[25..29].try_into().unwrap());
    ensure!(
        epoch == expected_epoch && start_index == expected_start && count == expected_count,
        "FORTSS02 notes chunk header mismatch"
    );
    let mut off = HDR_LEN;
    let mut out = Vec::with_capacity(count as usize);
    for i in 0..count {
        ensure!(off + 44 <= bytes.len(), "truncated FORTSS02 note record {i}");
        let leaf_index = u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap());
        off += 8;
        let commitment: [u8; 32] = bytes[off..off + 32].try_into().unwrap();
        off += 32;
        let enc_len = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap()) as usize;
        off += 4;
        ensure!(
            off + enc_len <= bytes.len(),
            "truncated FORTSS02 encrypted note payload at {i}"
        );
        let encrypted_note: EncryptedNote = postcard::from_bytes(&bytes[off..off + enc_len])
            .with_context(|| format!("corrupt FORTSS02 encrypted note at {i}"))?;
        if enforce_kem_wire {
            validate_encrypted_note_kem_wire(&encrypted_note)
                .with_context(|| format!("invalid FORTSS02 encrypted note KEM framing at {i}"))?;
        }
        off += enc_len;
        ensure!(
            leaf_index == expected_start + u64::from(i),
            "FORTSS02 note leaf_index mismatch: got {leaf_index}, expected {}",
            expected_start + u64::from(i)
        );
        out.push(ShieldedNoteRecord {
            leaf_index,
            commitment,
            encrypted_note,
        });
    }
    ensure!(off == bytes.len(), "trailing bytes in FORTSS02 notes chunk");
    Ok(out)
}

fn encode_nullifiers_chunk(chunk_seq: u32, nfs: &[[u8; 32]]) -> Result<Vec<u8>> {
    let count = u32::try_from(nfs.len())?;
    let mut out = Vec::with_capacity(17 + nfs.len() * 32);
    out.extend_from_slice(FORTSS02_STREAM_MAGIC);
    out.push(CHUNK_TAG_NULLIFIERS);
    out.extend_from_slice(&chunk_seq.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    for nf in nfs {
        out.extend_from_slice(nf);
    }
    ensure!(
        out.len() <= MAX_STREAM_CHUNK_BYTES,
        "nullifiers chunk size {} exceeds cap {MAX_STREAM_CHUNK_BYTES}",
        out.len()
    );
    Ok(out)
}

fn decode_nullifiers_chunk(
    bytes: &[u8],
    expected_seq: u32,
    expected_count: u32,
) -> Result<Vec<[u8; 32]>> {
    const HDR_LEN: usize = 8 + 1 + 4 + 4;
    ensure!(
        bytes.len() == HDR_LEN + (expected_count as usize) * 32
            && &bytes[..8] == FORTSS02_STREAM_MAGIC
            && bytes[8] == CHUNK_TAG_NULLIFIERS,
        "invalid FORTSS02 nullifiers chunk header or length"
    );
    let seq = u32::from_le_bytes(bytes[9..13].try_into().unwrap());
    let count = u32::from_le_bytes(bytes[13..17].try_into().unwrap());
    ensure!(
        seq == expected_seq && count == expected_count,
        "FORTSS02 nullifiers chunk header mismatch"
    );
    let mut out = Vec::with_capacity(count as usize);
    let mut off = HDR_LEN;
    for _ in 0..count {
        let arr: [u8; 32] = bytes[off..off + 32].try_into().unwrap();
        off += 32;
        out.push(arr);
    }
    Ok(out)
}

/// RAII temporary local staging directory used by `import_snapshot_streaming_verified` so
/// network chunk fetching and cryptographic verification complete completely lock-free BEFORE
/// acquiring `writer_lock` / `snapshot_barrier` / SQLite write transaction (`STORAGE-005`).
struct TempChunkStage {
    dir: PathBuf,
}

impl TempChunkStage {
    fn new() -> Result<Self> {
        let nonce = fort_crypto::random_bytes::<8>().unwrap_or([0u8; 8]);
        let dir = std::env::temp_dir().join(format!(
            "fort-stream-stage-{}-{}",
            std::process::id(),
            hex::encode(nonce)
        ));
        std::fs::create_dir_all(&dir)
            .with_context(|| format!("failed to create snapshot stage dir {}", dir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        }
        Ok(Self { dir })
    }

    fn write_chunk(&self, name: &str, bytes: &[u8]) -> Result<PathBuf> {
        let path = self.dir.join(name);
        std::fs::write(&path, bytes)
            .with_context(|| format!("failed to stage verified chunk {}", path.display()))?;
        Ok(path)
    }
}

impl Drop for TempChunkStage {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl SqliteStateProvider {
    /// Exports an atomic, zero-OOM `FORTSS02` streaming snapshot directly from RAM + SQLite cursors
    /// (`STORAGE-005`, `STORAGE-009`).
    ///
    /// - Acquires `snapshot_barrier.read()` across the entire export so concurrent `commit_batch` /
    ///   `rollover_note_tree_epoch` calls NEVER produce torn roots or mismatched epochs.
    /// - Emits `BaseShell` (WITHOUT `notes`, `nullifiers`, or `historical_epochs`!), followed by
    ///   bounded binary `ActiveNotes`, cursor-streamed `Nullifiers`, and cursor-streamed
    ///   `HistoricalEpochNotes` chunks.
    pub fn export_snapshot_streaming<F>(
        &self,
        chain_id: u64,
        notes_per_chunk: usize,
        nullifiers_per_chunk: usize,
        mut sink: F,
    ) -> Result<StreamingSnapshotManifest>
    where
        F: FnMut(&SnapshotChunkDescriptor, Vec<u8>) -> Result<()>,
    {
        let notes_chunk_sz = notes_per_chunk.clamp(1, DEFAULT_STREAM_NOTES_PER_CHUNK * 4);
        let nf_chunk_sz = nullifiers_per_chunk.clamp(1, DEFAULT_STREAM_NULLIFIERS_PER_CHUNK * 4);

        let _snap_guard = self.snapshot_barrier.read().unwrap();
        let guard = self.cache.inner.read().unwrap();
        let height = guard.meta.height;
        let active_protocol_version = guard.meta.active_protocol_version;
        let block_hash = guard.meta.last_block_hash;
        let roots = guard.roots;
        let state_manifest_hash = guard.compute_manifest_hash_in_place();
        let note_tree_epoch = guard.meta.note_tree_epoch;
        let active_note_count = guard.notes.len() as u64;

        let mut chunks: Vec<SnapshotChunkDescriptor> = Vec::new();

        // 1. Emit BaseShell chunk (zero notes, zero nullifiers, zero historical_epochs in JSON!).
        let shell = guard.to_full_snapshot_shell();
        let shell_bytes = encode_base_shell_chunk(&shell)?;
        let shell_desc = SnapshotChunkDescriptor {
            kind: SnapshotChunkKind::BaseShell,
            byte_len: shell_bytes.len() as u64,
            sha3_256: sha3_256(&shell_bytes),
        };
        sink(&shell_desc, shell_bytes)?;
        chunks.push(shell_desc);

        // 2. Stream ActiveNotes chunks directly from `&guard.notes` without cloning the full vec!
        let mut active_offset = 0usize;
        while active_offset < guard.notes.len() {
            let end = (active_offset + notes_chunk_sz).min(guard.notes.len());
            let slice = &guard.notes[active_offset..end];
            let chunk_bytes = encode_notes_chunk(
                CHUNK_TAG_ACTIVE_NOTES,
                note_tree_epoch,
                active_offset as u64,
                slice,
            )?;
            let desc = SnapshotChunkDescriptor {
                kind: SnapshotChunkKind::ActiveNotes {
                    start_index: active_offset as u64,
                    count: slice.len() as u32,
                },
                byte_len: chunk_bytes.len() as u64,
                sha3_256: sha3_256(&chunk_bytes),
            };
            sink(&desc, chunk_bytes)?;
            chunks.push(desc);
            active_offset = end;
        }

        // 3. Stream Nullifiers chunks directly from SQLite keyset cursor (never loading all into RAM!).
        let mut nullifier_count = 0u64;
        let mut nf_seq = 0u32;
        if guard.paged_nullifiers {
            let conn = self.conn.lock().unwrap();
            let mut cursor: Option<[u8; 32]> = None;
            loop {
                let mut page: Vec<[u8; 32]> = Vec::with_capacity(nf_chunk_sz.min(8192));
                if let Some(prev) = cursor {
                    let mut stmt = conn.prepare_cached(
                        "SELECT nullifier FROM nullifiers WHERE nullifier > ?1 ORDER BY nullifier ASC LIMIT ?2",
                    )?;
                    let rows = stmt.query_map(params![prev.as_slice(), nf_chunk_sz as i64], |r| {
                        r.get::<_, Vec<u8>>(0)
                    })?;
                    for row in rows {
                        let arr: [u8; 32] = row?.try_into().map_err(|_| {
                            anyhow::anyhow!("corrupt nullifier length in SQLite during stream")
                        })?;
                        page.push(arr);
                    }
                } else {
                    let mut stmt = conn.prepare_cached(
                        "SELECT nullifier FROM nullifiers ORDER BY nullifier ASC LIMIT ?1",
                    )?;
                    let rows = stmt.query_map(params![nf_chunk_sz as i64], |r| {
                        r.get::<_, Vec<u8>>(0)
                    })?;
                    for row in rows {
                        let arr: [u8; 32] = row?.try_into().map_err(|_| {
                            anyhow::anyhow!("corrupt nullifier length in SQLite during stream")
                        })?;
                        page.push(arr);
                    }
                }
                if page.is_empty() {
                    break;
                }
                cursor = page.last().copied();
                nullifier_count = nullifier_count.saturating_add(page.len() as u64);
                let chunk_bytes = encode_nullifiers_chunk(nf_seq, &page)?;
                let desc = SnapshotChunkDescriptor {
                    kind: SnapshotChunkKind::Nullifiers {
                        chunk_seq: nf_seq,
                        count: page.len() as u32,
                    },
                    byte_len: chunk_bytes.len() as u64,
                    sha3_256: sha3_256(&chunk_bytes),
                };
                sink(&desc, chunk_bytes)?;
                chunks.push(desc);
                nf_seq = nf_seq
                    .checked_add(1)
                    .ok_or_else(|| anyhow::anyhow!("nullifier chunk_seq overflow"))?;
                if page.len() < nf_chunk_sz {
                    break;
                }
            }
        } else if !guard.nullifiers.is_empty() {
            let mut page: Vec<[u8; 32]> = Vec::with_capacity(nf_chunk_sz.min(guard.nullifiers.len()));
            for &nf in &guard.nullifiers {
                page.push(nf);
                if page.len() == nf_chunk_sz {
                    nullifier_count += page.len() as u64;
                    let chunk_bytes = encode_nullifiers_chunk(nf_seq, &page)?;
                    let desc = SnapshotChunkDescriptor {
                        kind: SnapshotChunkKind::Nullifiers {
                            chunk_seq: nf_seq,
                            count: page.len() as u32,
                        },
                        byte_len: chunk_bytes.len() as u64,
                        sha3_256: sha3_256(&chunk_bytes),
                    };
                    sink(&desc, chunk_bytes)?;
                    chunks.push(desc);
                    nf_seq += 1;
                    page.clear();
                }
            }
            if !page.is_empty() {
                nullifier_count += page.len() as u64;
                let chunk_bytes = encode_nullifiers_chunk(nf_seq, &page)?;
                let desc = SnapshotChunkDescriptor {
                    kind: SnapshotChunkKind::Nullifiers {
                        chunk_seq: nf_seq,
                        count: page.len() as u32,
                    },
                    byte_len: chunk_bytes.len() as u64,
                    sha3_256: sha3_256(&chunk_bytes),
                };
                sink(&desc, chunk_bytes)?;
                chunks.push(desc);
            }
        }

        // 4. Stream HistoricalEpochNotes one epoch & one bounded page at a time directly from SQLite!
        let mut historical_epochs: Vec<HistoricalEpochDescriptor> =
            Vec::with_capacity(note_tree_epoch as usize);
        if note_tree_epoch > 0 {
            let conn = self.conn.lock().unwrap();
            let mut ep_rows: Vec<(u64, [u8; 32], u64, [u8; 32])> = Vec::new();
            {
                let mut stmt = conn.prepare(
                    "SELECT epoch, root, leaf_count, epoch_digest FROM historical_epoch_roots ORDER BY epoch ASC",
                )?;
                let rows = stmt.query_map([], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, Option<Vec<u8>>>(3)?,
                    ))
                })?;
                for row in rows {
                    let (ep_raw, root_v, count_raw, dig_opt) = row?;
                    let ep = u64::try_from(ep_raw)?;
                    let root: [u8; 32] = root_v
                        .try_into()
                        .map_err(|_| anyhow::anyhow!("corrupt historical epoch root"))?;
                    let leaf_count = u64::try_from(count_raw)?;
                    let epoch_digest: [u8; 32] = match dig_opt {
                        Some(v) => v.try_into().map_err(|_| {
                            anyhow::anyhow!("corrupt historical epoch_digest")
                        })?,
                        None => stream_sqlite_epoch_digest_for_protocol(
                            &conn,
                            ep,
                            &root,
                            active_protocol_version,
                        )?,
                    };
                    ep_rows.push((ep, root, leaf_count, epoch_digest));
                }
            }
            for (ep, root, leaf_count, epoch_digest) in ep_rows {
                historical_epochs.push(HistoricalEpochDescriptor {
                    epoch: ep,
                    root,
                    leaf_count,
                    epoch_digest,
                });
                let ep_i64 = i64::try_from(ep)?;
                let mut next_local_idx = 0u64;
                let mut note_stmt = conn.prepare_cached(
                    "SELECT local_index, commitment, encrypted_json FROM historical_epoch_notes \
                     WHERE epoch = ?1 AND local_index >= ?2 ORDER BY local_index ASC LIMIT ?3",
                )?;
                while next_local_idx < leaf_count {
                    let rows = note_stmt.query_map(
                        params![ep_i64, i64::try_from(next_local_idx)?, notes_chunk_sz as i64],
                        |r| {
                            Ok((
                                r.get::<_, i64>(0)?,
                                r.get::<_, Vec<u8>>(1)?,
                                r.get::<_, SqlValue>(2)?,
                            ))
                        },
                    )?;
                    let mut page = Vec::new();
                    for row in rows {
                        let (idx_raw, cm_vec, enc_raw) = row?;
                        let leaf_index = u64::try_from(idx_raw)?;
                        let commitment: [u8; 32] = cm_vec.try_into().map_err(|_| {
                            anyhow::anyhow!("corrupt historical note commitment")
                        })?;
                        let encrypted_note = decode_encrypted_note_sql_value(enc_raw)?;
                        page.push(ShieldedNoteRecord {
                            leaf_index,
                            commitment,
                            encrypted_note,
                        });
                    }
                    ensure!(
                        !page.is_empty(),
                        "historical_epoch_notes truncated for epoch {ep} at {next_local_idx}/{leaf_count}"
                    );
                    let chunk_bytes = encode_notes_chunk(
                        CHUNK_TAG_HISTORICAL_EPOCH_NOTES,
                        ep,
                        next_local_idx,
                        &page,
                    )?;
                    let desc = SnapshotChunkDescriptor {
                        kind: SnapshotChunkKind::HistoricalEpochNotes {
                            epoch: ep,
                            start_index: next_local_idx,
                            count: page.len() as u32,
                        },
                        byte_len: chunk_bytes.len() as u64,
                        sha3_256: sha3_256(&chunk_bytes),
                    };
                    sink(&desc, chunk_bytes)?;
                    chunks.push(desc);
                    next_local_idx += page.len() as u64;
                }
            }
        }

        // 5. Stream FIP-117 DeferredExecutions in compact binary chunks (never inlining into BaseShell JSON!).
        if !guard.deferred_executions.is_empty() {
            let mut def_seq = 0u32;
            let mut page: Vec<&crate::DeferredExecution> =
                Vec::with_capacity(DEFAULT_STREAM_DEFERRED_PER_CHUNK);
            for entry in guard.deferred_executions.values() {
                page.push(entry.as_ref());
                if page.len() == DEFAULT_STREAM_DEFERRED_PER_CHUNK {
                    let chunk_bytes = encode_deferred_chunk(def_seq, &page)?;
                    let desc = SnapshotChunkDescriptor {
                        kind: SnapshotChunkKind::DeferredExecutions {
                            chunk_seq: def_seq,
                            count: page.len() as u32,
                        },
                        byte_len: chunk_bytes.len() as u64,
                        sha3_256: sha3_256(&chunk_bytes),
                    };
                    sink(&desc, chunk_bytes)?;
                    chunks.push(desc);
                    def_seq = def_seq
                        .checked_add(1)
                        .ok_or_else(|| anyhow::anyhow!("deferred chunk_seq overflow"))?;
                    page.clear();
                }
            }
            if !page.is_empty() {
                let chunk_bytes = encode_deferred_chunk(def_seq, &page)?;
                let desc = SnapshotChunkDescriptor {
                    kind: SnapshotChunkKind::DeferredExecutions {
                        chunk_seq: def_seq,
                        count: page.len() as u32,
                    },
                    byte_len: chunk_bytes.len() as u64,
                    sha3_256: sha3_256(&chunk_bytes),
                };
                sink(&desc, chunk_bytes)?;
                chunks.push(desc);
            }
        }

        let manifest = StreamingSnapshotManifest {
            version: FORTSS02_STREAM_VERSION,
            chain_id,
            height,
            block_hash,
            roots,
            state_manifest_hash,
            note_tree_epoch,
            active_note_count,
            nullifier_count,
            historical_epochs,
            chunks,
        };
        manifest.validate_structure()?;
        Ok(manifest)
    }

    /// Streams, cryptographically verifies, and atomically imports a `FORTSS02` snapshot
    /// (`STORAGE-005`, `STORAGE-009`, `STORAGE-010`).
    ///
    /// - **Lock-free network download & full cryptographic verification (Stage A)**:
    ///   Fetches and verifies EVERY chunk's `byte_len <= MAX_STREAM_CHUNK_BYTES` and
    ///   `sha3_256(bytes) == descriptor.sha3_256`, validates all accounts/storage/code/custody/
    ///   sponsor invariants, validates all active & historical note epochs (one epoch at a time
    ///   in RAM), builds & flushes paged nullifier SMT using an $O(1)$ `VecDeque` hot ring, and
    ///   verifies ALL 4 `StateRoots` + `manifest.state_manifest_hash` BEFORE acquiring
    ///   `writer_lock`, `snapshot_barrier`, `cache.inner`, or any SQLite lock!
    ///   Concurrent RPC readers on `cache.inner` are NEVER stalled by slow/blocking network I/O.
    /// - **Fast local-disk atomic commit (Stage B)**:
    ///   Streams the pre-verified local staged chunks into SQLite inside one `BEGIN IMMEDIATE`
    ///   transaction under `writer_lock` + `snapshot_barrier.write()` + cross-host lease, then
    ///   performs a brief atomic pointer swap on `cache.inner.write()`.
    pub fn import_snapshot_streaming_verified<F>(
        &self,
        manifest: &StreamingSnapshotManifest,
        fetch_chunk: F,
    ) -> Result<StateRoots>
    where
        F: FnMut(usize, &SnapshotChunkDescriptor) -> Result<Vec<u8>>,
    {
        self.import_snapshot_streaming_verified_with_qc_hash(manifest, None, fetch_chunk)
    }

    /// Streams, cryptographically verifies, and atomically imports a `FORTSS02` snapshot while
    /// persisting `last_bft_qc_statement_hash` inside the SAME atomic SQLite transaction & RAM swap
    /// (`STORAGE-005`, `STORAGE-009`, `STORAGE-010`).
    ///
    /// When `last_bft_qc_statement_hash` is `Some(h)`, overrides `meta.last_bft_qc_statement_hash`
    /// atomically; when `None`, preserves whatever `BaseShell.meta.last_bft_qc_statement_hash` held.
    pub fn import_snapshot_streaming_verified_with_qc_hash<F>(
        &self,
        manifest: &StreamingSnapshotManifest,
        last_bft_qc_statement_hash: Option<[u8; 32]>,
        mut fetch_chunk: F,
    ) -> Result<StateRoots>
    where
        F: FnMut(usize, &SnapshotChunkDescriptor) -> Result<Vec<u8>>,
    {
        manifest.validate_structure()?;
        let stage = TempChunkStage::new()?;

        let mut fetch_and_verify = |idx: usize| -> Result<Vec<u8>> {
            let desc = &manifest.chunks[idx];
            let raw = fetch_chunk(idx, desc)?;
            ensure!(
                raw.len() <= MAX_STREAM_CHUNK_BYTES && raw.len() as u64 == desc.byte_len,
                "STORAGE-010: fetched chunk {idx} length {} != manifest byte_len {}",
                raw.len(),
                desc.byte_len
            );
            let actual = sha3_256(&raw);
            ensure!(
                actual == desc.sha3_256,
                "STORAGE-010: fetched chunk {idx} sha3_256 {} != manifest {}",
                hex::encode(actual),
                hex::encode(desc.sha3_256)
            );
            Ok(raw)
        };

        // =====================================================================
        // Stage A: Lock-free network fetch, chunk staging & full verification
        // =====================================================================

        // 1. Fetch & decode BaseShell chunk 0 and validate accounts/storage/code/custody/sponsors.
        let shell_bytes = fetch_and_verify(0)?;
        let shell = decode_base_shell_chunk(&shell_bytes)?;
        ensure!(
            shell.meta.height == manifest.height
                && shell.meta.last_block_hash == manifest.block_hash
                && shell.meta.note_tree_epoch == manifest.note_tree_epoch,
            "BaseShell metadata does not match StreamingSnapshotManifest header"
        );

        let mut next_inner = MemoryStateInner::default();
        for (declared_hash, bytes) in &shell.code {
            let actual_hash = sha3_256(bytes);
            ensure!(
                actual_hash == *declared_hash,
                "streaming snapshot code hash mismatch for {}",
                hex::encode(declared_hash)
            );
            ensure!(
                next_inner.code.insert(*declared_hash, bytes.clone()).is_none(),
                "duplicate code hash {} in streaming snapshot",
                hex::encode(declared_hash)
            );
        }
        for (addr, acct) in &shell.accounts {
            if let Some(ch) = acct.code_hash {
                ensure!(
                    next_inner.code.contains_key(&ch),
                    "streaming snapshot account {} references missing code {}",
                    addr.to_bech32m(),
                    hex::encode(ch)
                );
            }
            ensure!(
                next_inner.accounts.insert(*addr, acct.clone()).is_none(),
                "duplicate account {} in streaming snapshot",
                addr.to_bech32m()
            );
        }
        for (addr, k, v) in &shell.storage {
            ensure!(
                next_inner
                    .storage
                    .entry(*addr)
                    .or_default()
                    .insert(k.clone(), v.clone())
                    .is_none(),
                "duplicate storage entry in streaming snapshot"
            );
            next_inner
                .storage_tries
                .entry(*addr)
                .or_default()
                .insert_kv(k, v);
        }
        let mut all_addrs: BTreeSet<Address> = next_inner.accounts.keys().copied().collect();
        for addr in next_inner.storage_tries.keys() {
            all_addrs.insert(*addr);
        }
        for addr in all_addrs {
            let sroot = next_inner
                .storage_tries
                .get(&addr)
                .map(|t| t.root())
                .unwrap_or([0u8; 32]);
            let acct = next_inner.accounts.entry(addr).or_default();
            acct.storage_root = sroot;
            let cm = acct.commitment();
            next_inner
                .accounts_trie
                .insert_hashed(smt_key_hash(addr.as_bytes()), cm);
        }

        for (addr, cs) in &shell.custody_states {
            ensure!(
                next_inner.custody_states.insert(*addr, cs.clone()).is_none(),
                "duplicate custody_state in streaming snapshot"
            );
        }
        for (addr, b) in &shell.custody_buckets {
            ensure!(
                next_inner
                    .custody_buckets
                    .insert((*addr, b.bucket_id), b.clone())
                    .is_none(),
                "duplicate custody_bucket in streaming snapshot"
            );
        }
        validate_custody_snapshot_invariants(&next_inner.custody_states, &next_inner.custody_buckets)?;
        for (addr, cs) in &next_inner.custody_states {
            let acct_bal = next_inner.accounts.get(addr).map(|a| a.balance).unwrap_or(0);
            ensure!(
                acct_bal == cs.custody_balance,
                "streaming snapshot custody_balance != Account.balance for {}",
                addr.to_bech32m()
            );
        }
        for rec in &shell.custody_notes {
            ensure!(
                next_inner
                    .custody_notes
                    .insert((rec.contract, rec.note_cm), rec.clone())
                    .is_none(),
                "duplicate custody_note in streaming snapshot"
            );
        }
        for cm in &shell.spent_custody_notes {
            ensure!(
                next_inner.spent_custody_notes.insert(*cm),
                "duplicate spent_custody_note in streaming snapshot"
            );
        }
        validate_custody_notes_snapshot_invariants(
            &next_inner.custody_notes,
            &next_inner.spent_custody_notes,
        )?;

        for b in &shell.sponsor_budgets {
            ensure!(
                next_inner
                    .sponsor_budgets
                    .insert(b.sponsor_id, b.clone())
                    .is_none(),
                "duplicate sponsor_budget in streaming snapshot"
            );
        }
        for (id, m) in &shell.sponsor_meta {
            if !m.is_default() {
                ensure!(
                    next_inner.sponsor_meta.insert(*id, m.clone()).is_none(),
                    "duplicate sponsor_meta in streaming snapshot"
                );
            }
        }
        for &(id, nonce) in &shell.sponsor_used_nonces {
            ensure!(
                next_inner.sponsor_used_nonces.insert((id, nonce)),
                "duplicate sponsor_used_nonce in streaming snapshot"
            );
        }
        for &(id, ep) in &shell.sponsor_budget_epochs {
            ensure!(
                next_inner.sponsor_budget_epochs.insert(id, ep).is_none(),
                "duplicate sponsor_budget_epoch in streaming snapshot"
            );
        }
        next_inner.chain_meta_ext = shell.chain_meta_ext.clone();
        next_inner.supply_ext = shell.supply_ext.clone();
        let computed_unspent: u128 = next_inner
            .sponsor_budgets
            .values()
            .try_fold(0u128, |acc, b| acc.checked_add(b.remaining_budget))
            .ok_or_else(|| anyhow::anyhow!("streaming snapshot sponsor sum overflow"))?;
        if shell.supply_ext.unspent_sponsor_budgets > 0 {
            ensure!(
                shell.supply_ext.unspent_sponsor_budgets == computed_unspent,
                "MONETARY-008: streaming snapshot unspent_sponsor_budgets mismatch"
            );
        }
        next_inner.supply_ext.unspent_sponsor_budgets = computed_unspent;

        next_inner.deferred_next_seq = shell.deferred_next_seq;
        // 1b. Fetch & verify streamed binary `DeferredExecutions` chunks in ascending `(target_slot, seq)` order!
        let mut prev_def_key: Option<(u64, u64)> = None;
        for (idx, desc) in manifest.chunks.iter().enumerate() {
            if let SnapshotChunkKind::DeferredExecutions { chunk_seq, count } = desc.kind {
                let raw = fetch_and_verify(idx)?;
                let entries = decode_deferred_chunk(&raw, chunk_seq, count)?;
                for entry in entries {
                    let key = entry.key();
                    if let Some(prev) = prev_def_key {
                        ensure!(
                            key > prev,
                            "FORTSS02 deferred execution keys out of strict ascending order"
                        );
                    }
                    prev_def_key = Some(key);
                    next_inner.insert_deferred_indexed_strict(entry, shell.deferred_next_seq)?;
                }
            }
        }
        let computed_deferred_escrow = crate::validate_deferred_snapshot_invariants_arc(
            next_inner.deferred_next_seq,
            &next_inner.deferred_executions,
        )?;
        ensure!(
            shell.supply_ext.deferred_escrow_total == computed_deferred_escrow,
            "FIP-117: streaming snapshot deferred_escrow_total ({}) != sum(prepaid_fort) ({computed_deferred_escrow})",
            shell.supply_ext.deferred_escrow_total
        );
        next_inner.supply_ext.deferred_escrow_total = computed_deferred_escrow;

        // 2. Fetch & verify ActiveNotes chunks (bounded by single epoch capacity).
        let mut active_leaves: Vec<[u8; 32]> = Vec::with_capacity(manifest.active_note_count as usize);
        let mut active_notes: Vec<ShieldedNoteRecord> =
            Vec::with_capacity(manifest.active_note_count as usize);
        let mut all_seen_commitments: HashSet<[u8; 32]> =
            HashSet::with_capacity(manifest.active_note_count as usize);
        for (idx, desc) in manifest.chunks.iter().enumerate() {
            if let SnapshotChunkKind::ActiveNotes { start_index, count } = desc.kind {
                let raw = fetch_and_verify(idx)?;
                let recs = decode_notes_chunk(
                    &raw,
                    CHUNK_TAG_ACTIVE_NOTES,
                    manifest.note_tree_epoch,
                    start_index,
                    count,
                    next_inner.meta.active_protocol_version >= 17,
                )?;
                for rec in recs {
                    ensure!(
                        all_seen_commitments.insert(rec.commitment),
                        "MONETARY-005: duplicate active note commitment {} in streaming snapshot",
                        hex::encode(rec.commitment)
                    );
                    active_leaves.push(rec.commitment);
                    active_notes.push(rec);
                }
            }
        }
        next_inner.note_tree = NoteCommitmentTree::from_leaves_fast(active_leaves);
        next_inner.note_commitments = active_notes.iter().map(|n| n.commitment).collect();
        next_inner.notes = active_notes;

        let note_root = next_inner.note_tree.root();
        ensure!(
            shell.known_note_roots.len() <= MAX_RETAINED_NOTE_ROOTS,
            "streaming snapshot known_note_roots exceeds cap"
        );
        if !shell.known_note_roots.is_empty() {
            ensure!(
                shell.known_note_roots.last().copied() == Some(note_root),
                "streaming snapshot known_note_roots does not end at computed note_root"
            );
        }
        for r in &shell.known_note_roots {
            next_inner.record_note_root(*r);
        }
        next_inner.record_note_root(note_root);

        // 3. Fetch, verify & locally stage Nullifiers chunks lock-free using O(1) VecDeque eviction!
        let present = smt_value_hash(&[1u8]);
        let mut prev_nf: Option<[u8; 32]> = None;
        let mut recent_hot_nfs: VecDeque<[u8; 32]> =
            VecDeque::with_capacity(MAX_HOT_NULLIFIERS.min(manifest.nullifier_count as usize));
        let mut staged_nf_chunks: Vec<(u32, u32, PathBuf)> = Vec::new();
        for (idx, desc) in manifest.chunks.iter().enumerate() {
            if let SnapshotChunkKind::Nullifiers { chunk_seq, count } = desc.kind {
                let raw = fetch_and_verify(idx)?;
                let nfs = decode_nullifiers_chunk(&raw, chunk_seq, count)?;
                let mut batch_entries = Vec::with_capacity(nfs.len());
                for nf in nfs {
                    if let Some(p) = prev_nf {
                        ensure!(
                            nf > p,
                            "streaming snapshot nullifiers not strictly ascending / duplicate"
                        );
                    }
                    prev_nf = Some(nf);
                    batch_entries.push((nf, present));
                    if recent_hot_nfs.len() >= MAX_HOT_NULLIFIERS {
                        recent_hot_nfs.pop_front();
                    }
                    recent_hot_nfs.push_back(nf);
                }
                next_inner.nullifier_trie.insert_batch_hashed(batch_entries);
                let path = stage.write_chunk(&format!("nf_{chunk_seq}.bin"), &raw)?;
                staged_nf_chunks.push((chunk_seq, count, path));
            }
        }
        let mut import_next_pid: u64 = 1;
        let (import_smt_root_blob, import_smt_pages) =
            next_inner.nullifier_trie.flush_to_pages(&mut || {
                let id = import_next_pid;
                import_next_pid += 1;
                id
            });
        let nullifier_root = next_inner.nullifier_trie.root();
        next_inner.paged_nullifiers = true;

        // 4. Fetch, verify & locally stage HistoricalEpochNotes ONE EPOCH AT A TIME (lock-free!).
        let mut staged_hist_epochs: Vec<(HistoricalEpochDescriptor, Vec<(u64, u32, PathBuf)>)> =
            Vec::with_capacity(manifest.historical_epochs.len());
        for ep_desc in &manifest.historical_epochs {
            let ep = ep_desc.epoch;
            let mut ep_leaves: Vec<[u8; 32]> = Vec::with_capacity(ep_desc.leaf_count as usize);
            let mut digest_hasher = Sha3_256::new();
            digest_hasher.update(b"fort:snap:hist-epoch-item:v1:");
            digest_hasher.update(ep.to_le_bytes());
            digest_hasher.update(ep_desc.root);
            digest_hasher.update((ep_desc.leaf_count as u32).to_le_bytes());
            let mut ep_staged_chunks: Vec<(u64, u32, PathBuf)> = Vec::new();

            for (idx, desc) in manifest.chunks.iter().enumerate() {
                if let SnapshotChunkKind::HistoricalEpochNotes {
                    epoch,
                    start_index,
                    count,
                } = desc.kind
                {
                    if epoch != ep {
                        continue;
                    }
                    let raw = fetch_and_verify(idx)?;
                    let recs = decode_notes_chunk(
                        &raw,
                        CHUNK_TAG_HISTORICAL_EPOCH_NOTES,
                        ep,
                        start_index,
                        count,
                        shell.meta.active_protocol_version >= 17,
                    )?;
                    for rec in recs {
                        ensure!(
                            all_seen_commitments.insert(rec.commitment),
                            "MONETARY-005: duplicate historical note commitment {} in epoch {ep}",
                            hex::encode(rec.commitment)
                        );
                        digest_hasher.update(rec.leaf_index.to_le_bytes());
                        digest_hasher.update(rec.commitment);
                        digest_hasher.update(hash_encrypted_note_for_protocol(
                            &rec.encrypted_note,
                            shell.meta.active_protocol_version,
                        ));
                        ep_leaves.push(rec.commitment);
                    }
                    let path = stage.write_chunk(&format!("hist_{ep}_{idx}.bin"), &raw)?;
                    ep_staged_chunks.push((start_index, count, path));
                }
            }
            ensure!(
                ep_leaves.len() as u64 == ep_desc.leaf_count,
                "historical epoch {ep} leaf count mismatch"
            );
            let ep_tree = NoteCommitmentTree::from_leaves_fast(ep_leaves);
            ensure!(
                ep_tree.root() == ep_desc.root,
                "historical epoch {ep} computed root {} != manifest {}",
                hex::encode(ep_tree.root()),
                hex::encode(ep_desc.root)
            );
            ensure!(
                shell.meta.retained_epoch_note_roots.contains(&ep_desc.root),
                "historical epoch {ep} root missing from meta.retained_epoch_note_roots"
            );
            let computed_digest: [u8; 32] = digest_hasher.finalize().into();
            ensure!(
                computed_digest == ep_desc.epoch_digest,
                "historical epoch {ep} computed epoch_digest {} != manifest {}",
                hex::encode(computed_digest),
                hex::encode(ep_desc.epoch_digest)
            );
            next_inner
                .cached_historical_epoch_digests
                .insert(ep, (ep_desc.root, computed_digest));
            staged_hist_epochs.push((ep_desc.clone(), ep_staged_chunks));
        }

        // 5. Verify ALL 4 StateRoots AND canonical state_manifest_hash COMPLETELY LOCK-FREE
        //    before acquiring writer_lock, snapshot_barrier, cache.inner, or SQLite!
        let mut clean_meta = shell.meta.clone();
        clean_meta.finalized_height = 0;
        clean_meta.finalized_block_hash = [0u8; 32];
        clean_meta.signed_checkpoint_hashes.clear();
        if let Some(qc_hash) = last_bft_qc_statement_hash {
            clean_meta.last_bft_qc_statement_hash = Some(qc_hash);
        }
        clean_meta.history_synced_floor = if clean_meta.height > 0 {
            clean_meta.height + 1
        } else {
            0
        };
        next_inner.meta = clean_meta;

        let accounts_root = next_inner.accounts_trie.root();
        let state_root = next_inner.compute_current_state_root(
            &accounts_root,
            &note_root,
            &nullifier_root,
        );
        let computed = StateRoots {
            state_root,
            accounts_root,
            note_root,
            nullifier_root,
        };
        ensure!(
            computed == manifest.roots,
            "streaming snapshot roots mismatch: computed {} != manifest {}",
            hex::encode(computed.state_root),
            hex::encode(manifest.roots.state_root)
        );
        next_inner.roots = computed;
        let computed_manifest_hash = next_inner.compute_manifest_hash_in_place();
        ensure!(
            computed_manifest_hash == manifest.state_manifest_hash,
            "streaming snapshot state_manifest_hash mismatch: computed {} != manifest {}",
            hex::encode(computed_manifest_hash),
            hex::encode(manifest.state_manifest_hash)
        );

        // Pre-encode active shielded notes to binary FORTNT01 lock-free before SQLite commit.
        let encoded_active_notes: Vec<(i64, [u8; 32], Vec<u8>)> = next_inner
            .notes
            .iter()
            .map(|rec| -> Result<(i64, [u8; 32], Vec<u8>)> {
                Ok((
                    i64::try_from(rec.leaf_index)?,
                    rec.commitment,
                    encode_encrypted_note_storage(&rec.encrypted_note)?,
                ))
            })
            .collect::<Result<Vec<_>>>()?;

        // =====================================================================
        // Stage B: Local-disk atomic SQLite commit & brief RAM pointer swap
        // =====================================================================
        // Hold `writer_lock` + `snapshot_barrier.write()` during local SQLite commit, keeping
        // `cache.inner` UNLOCKED during SQLite disk writes so concurrent RPC readers never stall!
        let _writer = self.writer_lock.lock().unwrap();
        let _snap_guard = self.snapshot_barrier.write().unwrap();

        // Preserve local validator signing history, locks, pending evidence, and finality certs
        // under a brief shared read lock (immediately released before SQLite I/O).
        {
            let guard = self.cache.inner.read().unwrap();
            next_inner.meta.cert_sync_cursor = guard.meta.cert_sync_cursor;
            next_inner.meta.cert_sync_peer_cursors = guard.meta.cert_sync_peer_cursors.clone();
            next_inner.meta.cert_reconcile_peer_cursors =
                guard.meta.cert_reconcile_peer_cursors.clone();
            next_inner.local_signer_watermarks = guard.local_signer_watermarks.clone();
            next_inner.signer_watermark_floors = guard.signer_watermark_floors.clone();
            next_inner.initialized_signers = guard.initialized_signers.clone();
            next_inner.local_bft_votes = guard.local_bft_votes.clone();
            next_inner.local_bft_locks = guard.local_bft_locks.clone();
            next_inner.local_bft_locks_by_height = guard.local_bft_locks_by_height.clone();
            next_inner.pending_evidence = guard.pending_evidence.clone();
            next_inner.finality_certs = guard.finality_certs.clone();
            next_inner.note_tree_epoch_capacity = guard.note_tree_epoch_capacity;
            let mut merged_signed = BTreeMap::new();
            for heights in guard.local_signer_watermarks.values() {
                for (h, bh) in heights {
                    merged_signed.insert(*h, *bh);
                }
            }
            next_inner.meta.signed_checkpoint_hashes = merged_signed;
        }

        {
            let mut conn = self.conn.lock().unwrap();
            self.verify_and_renew_lease_locked(&conn)?;
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            tx.execute_batch(
                "DELETE FROM accounts; DELETE FROM storage; DELETE FROM account_history; \
                 DELETE FROM storage_history; DELETE FROM custody_history; DELETE FROM custody_bucket_history; \
                 DELETE FROM code; DELETE FROM nullifiers; DELETE FROM nullifier_smt_pages; \
                 DELETE FROM nullifier_smt_meta; DELETE FROM nullifier_smt_gc; \
                 DELETE FROM shielded_notes; DELETE FROM note_roots; DELETE FROM chain_meta; \
                 DELETE FROM chain_meta_ext; DELETE FROM sponsor_budgets; DELETE FROM sponsor_budget_meta; \
                 DELETE FROM sponsor_used_nonces; DELETE FROM sponsor_budget_epochs; \
                 DELETE FROM custody_states; DELETE FROM custody_buckets; DELETE FROM custody_notes; \
                 DELETE FROM custody_note_spent; DELETE FROM deferred_executions; DELETE FROM deferred_meta; \
                 DELETE FROM historical_epoch_roots; \
                 DELETE FROM historical_epoch_notes; DELETE FROM historical_epoch_nodes; \
                 DELETE FROM historical_epoch_node_chunks;",
            )?;

            // Stream pre-verified local nullifier chunk files directly into SQLite (chunked INSERT).
            {
                const NF_CHUNK: usize = 256;
                let mut sql_256 = String::from("INSERT INTO nullifiers (nullifier) VALUES ");
                for i in 0..NF_CHUNK {
                    if i > 0 {
                        sql_256.push(',');
                    }
                    sql_256.push_str(&format!("(?{})", i + 1));
                }
                let mut stmt_256 = tx.prepare_cached(&sql_256)?;
                let mut stmt_1 =
                    tx.prepare_cached("INSERT INTO nullifiers (nullifier) VALUES (?1)")?;
                for (chunk_seq, count, path) in &staged_nf_chunks {
                    let raw = std::fs::read(path).with_context(|| {
                        format!("failed to read staged nullifiers chunk {}", path.display())
                    })?;
                    let nfs = decode_nullifiers_chunk(&raw, *chunk_seq, *count)?;
                    let mut full_chunks = nfs.chunks_exact(NF_CHUNK);
                    for chunk in &mut full_chunks {
                        let params_vec: Vec<&dyn rusqlite::ToSql> =
                            chunk.iter().map(|nf| nf as &dyn rusqlite::ToSql).collect();
                        stmt_256.execute(params_vec.as_slice())?;
                    }
                    for nf in full_chunks.remainder() {
                        stmt_1.execute(params![nf.as_slice()])?;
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
                        nullifier_root.as_slice()
                    ],
                )?;
            }

            // Stream pre-verified local HistoricalEpochNotes chunk files ONE EPOCH AT A TIME!
            if !staged_hist_epochs.is_empty() {
                let mut hist_stmt = tx.prepare_cached(
                    "INSERT INTO historical_epoch_notes (epoch, local_index, commitment, encrypted_json) VALUES (?1, ?2, ?3, ?4)",
                )?;
                let mut epoch_root_stmt = tx.prepare_cached(
                    "INSERT INTO historical_epoch_roots (epoch, leaf_count, root, epoch_digest) VALUES (?1, ?2, ?3, ?4)",
                )?;
                for (ep_desc, ep_chunks) in &staged_hist_epochs {
                    let ep = ep_desc.epoch;
                    let ep_i64 = i64::try_from(ep)?;
                    let mut ep_leaves: Vec<[u8; 32]> =
                        Vec::with_capacity(ep_desc.leaf_count as usize);
                    for (start_index, count, path) in ep_chunks {
                        let raw = std::fs::read(path).with_context(|| {
                            format!("failed to read staged historical chunk {}", path.display())
                        })?;
                        let recs = decode_notes_chunk(
                            &raw,
                            CHUNK_TAG_HISTORICAL_EPOCH_NOTES,
                            ep,
                            *start_index,
                            *count,
                            shell.meta.active_protocol_version >= 17,
                        )?;
                        for rec in recs {
                            ep_leaves.push(rec.commitment);
                            let enc_bin = encode_encrypted_note_storage(&rec.encrypted_note)?;
                            hist_stmt.execute(params![
                                ep_i64,
                                i64::try_from(rec.leaf_index)?,
                                rec.commitment.as_slice(),
                                enc_bin.as_slice()
                            ])?;
                        }
                    }
                    let ep_tree = NoteCommitmentTree::from_leaves_fast(ep_leaves);
                    epoch_root_stmt.execute(params![
                        ep_i64,
                        i64::try_from(ep_desc.leaf_count)?,
                        ep_desc.root.as_slice(),
                        ep_desc.epoch_digest.as_slice()
                    ])?;
                    write_chunked_epoch_levels(&tx, ep, ep_tree.levels())?;
                }
            }

            // Persist BaseShell + ActiveNotes tables into the SAME atomic SQLite transaction!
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
            {
                let mut stmt = tx.prepare_cached(
                    "INSERT INTO shielded_notes (leaf_index, commitment, encrypted_json) VALUES (?1, ?2, ?3)",
                )?;
                for (idx, cm, enc_bin) in &encoded_active_notes {
                    stmt.execute(params![idx, cm.as_slice(), enc_bin.as_slice()])?;
                }
            }
            {
                let mut stmt = tx.prepare_cached("INSERT INTO note_roots (root) VALUES (?1)")?;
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
                let ext_json = serde_json::to_string(&next_inner.chain_meta_ext)?;
                let supply_json = serde_json::to_string(&next_inner.supply_ext)?;
                tx.execute(
                    "INSERT OR REPLACE INTO chain_meta_ext (id, ext_json, supply_ext_json) VALUES (1, ?1, ?2)",
                    params![ext_json, supply_json],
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
                    "INSERT INTO sponsor_budget_meta (sponsor_id, meta_json) VALUES (?1, ?2)",
                )?;
                for (id, meta) in &next_inner.sponsor_meta {
                    if !meta.is_default() {
                        let mjson = serde_json::to_string(meta)?;
                        stmt.execute(params![id.as_slice(), mjson])?;
                    }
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
                    hstmt.execute(params![
                        addr.as_bytes().as_slice(),
                        bid.as_slice(),
                        snap_h_i64,
                        bjson
                    ])?;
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
            if next_inner.deferred_next_seq > 0 || !next_inner.deferred_executions.is_empty() {
                tx.execute(
                    "INSERT OR REPLACE INTO deferred_meta (id, next_seq) VALUES (1, ?1)",
                    params![i64::try_from(next_inner.deferred_next_seq)?],
                )?;
                let mut stmt = tx.prepare_cached(
                    "INSERT INTO deferred_executions (target_slot, seq, defer_id, contract, entry_json) VALUES (?1, ?2, ?3, ?4, ?5)",
                )?;
                for entry in next_inner.deferred_executions.values() {
                    let ejson = serde_json::to_string(entry.as_ref())?;
                    stmt.execute(params![
                        i64::try_from(entry.target_slot)?,
                        i64::try_from(entry.seq)?,
                        entry.defer_id.as_slice(),
                        entry.effective_contract.as_bytes().as_slice(),
                        ejson
                    ])?;
                }
            }
            tx.commit()?;
        }

        // 4. Only after durable SQLite commit succeeds, update paged SMT/hot nullifiers and
        //    acquire `cache.inner.write()` ONLY for the microsecond pointer swap!
        *self.next_smt_page_id.lock().unwrap() = import_next_pid;
        self.page_store.clear_lru();
        self.page_store.put_pages(&import_smt_pages);
        {
            let mut hot = self.hot_nullifiers.write().unwrap();
            hot.clear();
            for nf in recent_hot_nfs {
                hot.insert(nf);
            }
        }
        {
            let mut guard = self.cache.inner.write().unwrap();
            *guard = next_inner;
        }
        drop(stage);
        Ok(computed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::StateRoots;
    use fort_crypto::PqKeypair;

    #[test]
    fn storage_002_weighted_quorum_includes_excluded_validators_in_total_weight() {
        let mut committee = Vec::new();
        let mut kps = Vec::new();
        for _ in 0..5 {
            let kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
            let addr = kp.address();
            committee.push(WeightedCommitteeMember {
                address: addr,
                pubkey: kp.pubkey.clone(),
                weight: 100,
            });
            kps.push((addr, kp));
        }
        let manifest = StreamingSnapshotManifest {
            version: FORTSS02_STREAM_VERSION,
            chain_id: 4314,
            height: 10,
            block_hash: [0x11; 32],
            roots: StateRoots::default(),
            state_manifest_hash: [0x22; 32],
            note_tree_epoch: 0,
            active_note_count: 0,
            nullifier_count: 0,
            historical_epochs: Vec::new(),
            chunks: vec![SnapshotChunkDescriptor {
                kind: SnapshotChunkKind::BaseShell,
                byte_len: 10,
                sha3_256: [0x33; 32],
            }],
        };
        let digest = manifest.signing_digest();
        let excluded = vec![kps[4].0];
        // 3 out of 5 non-excluded weights = 300/500 = 60% (< 2/3 of full 500!). Must FAIL even with 1 excluded.
        let three_atts: Vec<ManifestAttestation> = kps[0..3]
            .iter()
            .map(|(addr, kp)| ManifestAttestation {
                validator: *addr,
                signature: kp.sign(&digest).unwrap(),
            })
            .collect();
        assert!(
            verify_manifest_quorum_weighted(&manifest, &three_atts, &committee, &excluded).is_err(),
            "STORAGE-002: 3/5 committee weight must NOT pass quorum when 1/5 validator is excluded"
        );
        // 4 out of 5 = 400/500 = 80% (> 2/3 of 500). Must PASS.
        let four_atts: Vec<ManifestAttestation> = kps[0..4]
            .iter()
            .map(|(addr, kp)| ManifestAttestation {
                validator: *addr,
                signature: kp.sign(&digest).unwrap(),
            })
            .collect();
        let weight =
            verify_manifest_quorum_weighted(&manifest, &four_atts, &committee, &excluded).unwrap();
        assert_eq!(weight, 400);
    }
}
