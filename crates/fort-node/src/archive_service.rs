//! Protocol V13 (`v0.8.0`) Distributed `6`-of-`10` Erasure-Coded Archive Automation (`FIP-108` / `FIP-113`).
//!
//! Packages finalized block ranges into deterministic `FIP-108` compressed segments,
//! encodes `6` data shards + `4` Cauchy RS parity shards (`cauchy_encode_6_10`),
//! commits every shard with `FIP-113` chunk Merkle roots (`fip113_merkle_root_chunks`),
//! enforces the hard **pruning-floor halt** (refusing to prune raw finalized blocks until
//! `>= 6` distinct shards are confirmed across providers), and supports peer-only cold
//! reconstruction from any `6` surviving shards.

use crate::archive::{
    build_fip108_manifest_v2, cauchy_decode_6_10, cauchy_encode_6_10,
    compress_fip108_deterministic_v1, compute_fip108_manifest_digest,
    decompress_fip108_deterministic_v1, fip113_merkle_root_chunks, Fip108ManifestParams,
};
use crate::types::Block;
use anyhow::{bail, ensure, Result};
use fort_crypto::{sha3_256, Address};
use fort_state::{StateProvider, StateWriteBatch};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// Default `FIP-113` chunk size for shard Merkle trees (4 KiB).
pub const DEFAULT_ARCHIVE_CHUNK_BYTES: usize = 4096;
/// Minimum confirmed shards required before raw finalized blocks may be pruned (`6`-of-`10`).
pub const ARCHIVE_DATA_SHARDS: usize = 6;
pub const ARCHIVE_TOTAL_SHARDS: usize = 10;
/// Maximum uncompressed segment payload accepted during reconstruction (64 MiB).
pub const MAX_RECONSTRUCTED_SEGMENT_BYTES: usize = 64 * 1024 * 1024;

/// Durable state namespace for V13 distributed archive segment manifests and shard confirmations.
pub fn archive_service_registry_address() -> Address {
    Address(sha3_256(b"fort:v13:archive-service:registry:v1"))
}

/// Canonical identifier for a finalized archive segment (`start_height..=end_height`).
pub fn compute_segment_id(
    chain_id: u64,
    start_height: u64,
    end_height: u64,
    manifest_hash: &[u8; 32],
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(b"fort:archive:seg:v1:");
    buf.extend_from_slice(&chain_id.to_le_bytes());
    buf.extend_from_slice(&start_height.to_le_bytes());
    buf.extend_from_slice(&end_height.to_le_bytes());
    buf.extend_from_slice(manifest_hash);
    sha3_256(&buf)
}

/// Packaged `6`-of-`10` erasure-coded segment produced from finalized blocks.
#[derive(Debug, Clone)]
pub struct PackagedArchiveSegment {
    pub record: ArchiveSegmentRecord,
    pub manifest_bytes: Vec<u8>,
    pub shards: [Vec<u8>; ARCHIVE_TOTAL_SHARDS],
    pub shard_leaf_hashes: [Vec<[u8; 32]>; ARCHIVE_TOTAL_SHARDS],
}

/// Durable registry metadata for one `6`-of-`10` erasure-coded finalized block segment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveSegmentRecord {
    pub segment_id: [u8; 32],
    pub chain_id: u64,
    pub start_height: u64,
    pub end_height: u64,
    pub compressed_len: u64,
    pub shard_len: u64,
    pub chunk_size: u32,
    pub chunks_per_shard: u32,
    pub manifest_hash: [u8; 32],
    pub shard_roots: [[u8; 32]; ARCHIVE_TOTAL_SHARDS],
    /// Confirmed provider IDs holding each shard (`shard_index_str -> hex provider_id`).
    pub confirmed_shards: BTreeMap<String, String>,
    /// Shards that have passed at least one verified `FIP-113` PoR audit (`STORAGE-006`).
    #[serde(default)]
    pub por_verified_shards: BTreeSet<String>,
    pub pruned_local: bool,
    /// SHA3-256 of the exact compressed segment payload (verified upon shard reconstruction!).
    #[serde(default)]
    pub segment_root: [u8; 32],
}

impl ArchiveSegmentRecord {
    pub fn confirmed_shard_count(&self) -> usize {
        self.confirmed_shards.len()
    }

    pub fn por_verified_shard_count(&self) -> usize {
        self.por_verified_shards
            .iter()
            .filter(|idx| self.confirmed_shards.contains_key(*idx))
            .count()
    }

    /// Counts distinct non-zero providers confirming shards for this segment (`[AUD-ARCH-01]`).
    pub fn distinct_confirmed_providers(&self) -> usize {
        let zero_hex = hex::encode([0u8; 32]);
        self.confirmed_shards
            .values()
            .filter(|pid| *pid != &zero_hex && !pid.is_empty())
            .collect::<std::collections::BTreeSet<_>>()
            .len()
    }

    /// Counts distinct non-zero providers holding shards that are BOTH confirmed AND PoR-verified (`STORAGE-006`).
    pub fn distinct_por_verified_providers(&self) -> usize {
        let zero_hex = hex::encode([0u8; 32]);
        self.confirmed_shards
            .iter()
            .filter(|(idx, pid)| {
                self.por_verified_shards.contains(*idx) && *pid != &zero_hex && !pid.is_empty()
            })
            .map(|(_, pid)| pid)
            .collect::<std::collections::BTreeSet<_>>()
            .len()
    }

    /// Pruning-floor safety invariant (`STORAGE-006`): NEVER prune local finalized blocks until
    /// `>= 6` distinct shards are confirmed across `>= 6` distinct non-zero providers AND
    /// verified via `FIP-113` Proof-of-Retrievability (`por_verified_shards`).
    pub fn is_safe_to_prune(&self) -> bool {
        self.confirmed_shards.len() >= ARCHIVE_DATA_SHARDS
            && self.distinct_confirmed_providers() >= ARCHIVE_DATA_SHARDS
            && self.por_verified_shard_count() >= ARCHIVE_DATA_SHARDS
            && self.distinct_por_verified_providers() >= ARCHIVE_DATA_SHARDS
    }

    /// Structural placement check (ignoring PoR verification) used for repair diagnostics.
    pub fn has_six_confirmed_placements(&self) -> bool {
        self.confirmed_shards.len() >= ARCHIVE_DATA_SHARDS
            && self.distinct_confirmed_providers() >= ARCHIVE_DATA_SHARDS
    }
}

/// Durable registry state persisted under `archive_service_registry_address()`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveRegistryState {
    /// Keyed by hex-encoded `segment_id`.
    pub segments: BTreeMap<String, ArchiveSegmentRecord>,
    pub highest_packaged_height: u64,
    pub highest_prunable_height: u64,
}

impl ArchiveRegistryState {
    /// Canonical SHA3-256 commitment placed in V13 `BlockHeader.archive_manifest_root`.
    pub fn archive_manifest_root(&self) -> [u8; 32] {
        if self.segments.is_empty() {
            return [0u8; 32];
        }
        let mut buf = Vec::with_capacity(64 + self.segments.len() * 80);
        buf.extend_from_slice(b"fort:archive:manifest-root:v1:");
        buf.extend_from_slice(&self.highest_packaged_height.to_le_bytes());
        buf.extend_from_slice(&self.highest_prunable_height.to_le_bytes());
        buf.extend_from_slice(&(self.segments.len() as u32).to_le_bytes());
        for seg in self.segments.values() {
            buf.extend_from_slice(&seg.segment_id);
            buf.extend_from_slice(&seg.start_height.to_le_bytes());
            buf.extend_from_slice(&seg.end_height.to_le_bytes());
            buf.extend_from_slice(&seg.manifest_hash);
            buf.extend_from_slice(&seg.segment_root);
            for sr in &seg.shard_roots {
                buf.extend_from_slice(sr);
            }
            buf.push(if seg.pruned_local { 1 } else { 0 });
            buf.extend_from_slice(&(seg.confirmed_shards.len() as u32).to_le_bytes());
            for (idx_s, pid_hex) in &seg.confirmed_shards {
                buf.extend_from_slice(&(idx_s.len() as u16).to_le_bytes());
                buf.extend_from_slice(idx_s.as_bytes());
                buf.extend_from_slice(&(pid_hex.len() as u16).to_le_bytes());
                buf.extend_from_slice(pid_hex.as_bytes());
            }
            buf.extend_from_slice(&(seg.por_verified_shards.len() as u32).to_le_bytes());
            for idx_s in &seg.por_verified_shards {
                buf.extend_from_slice(&(idx_s.len() as u16).to_le_bytes());
                buf.extend_from_slice(idx_s.as_bytes());
            }
        }
        sha3_256(&buf)
    }

    pub fn get_segment(&self, segment_id: &[u8; 32]) -> Option<&ArchiveSegmentRecord> {
        self.segments.get(&hex::encode(segment_id))
    }
}

/// Binary `postcard` payload header inside `FIP-108` erasure-coded segments (`[CRIT-05]`),
/// eliminating ~3.7× JSON decimal-integer expansion of `kem_ciphertext` and `seal_bytes`.
const FIP108_BIN_MAGIC: &[u8; 8] = b"FIP108B2";
/// Compact binary `postcard` storage prefix for `ArchiveRegistryState` (`[CRIT-03]`).
const ARCHIVE_REG_BIN_MAGIC: &[u8; 8] = b"FORTAS01";

/// Splits a contiguous slice of blocks into sub-ranges whose binary `FIP108B2` serialization
/// strictly fits within `MAX_RECONSTRUCTED_SEGMENT_BYTES`, preventing un-reconstructable segments (`[CRIT-05]`).
pub fn split_blocks_for_erasure_segments(blocks: &[Block]) -> Result<Vec<std::ops::Range<usize>>> {
    ensure!(!blocks.is_empty(), "cannot split empty block slice");
    let mut ranges = Vec::new();
    let mut start = 0usize;
    let mut cur_bytes = FIP108_BIN_MAGIC.len() + 8;
    for (idx, blk) in blocks.iter().enumerate() {
        let blk_sz = crate::packed::encode_blocks_postcard(std::slice::from_ref(blk))?
            .len()
            .saturating_add(8);
        ensure!(
            FIP108_BIN_MAGIC.len() + 8 + blk_sz <= MAX_RECONSTRUCTED_SEGMENT_BYTES,
            "single block at height {} binary size {} exceeds MAX_RECONSTRUCTED_SEGMENT_BYTES ({})",
            blk.header.height,
            blk_sz,
            MAX_RECONSTRUCTED_SEGMENT_BYTES
        );
        if idx > start && cur_bytes.saturating_add(blk_sz) > MAX_RECONSTRUCTED_SEGMENT_BYTES {
            ranges.push(start..idx);
            start = idx;
            cur_bytes = FIP108_BIN_MAGIC.len() + 8 + blk_sz;
        } else {
            cur_bytes = cur_bytes.saturating_add(blk_sz);
        }
    }
    ranges.push(start..blocks.len());
    Ok(ranges)
}

/// Encodes a contiguous slice of finalized blocks into a deterministic `6`-of-`10` erasure-coded segment.
pub fn package_blocks_to_erasure_segment(
    chain_id: u64,
    genesis_hash: [u8; 32],
    blocks: &[Block],
    chunk_size: usize,
) -> Result<PackagedArchiveSegment> {
    ensure!(!blocks.is_empty(), "cannot package empty block segment");
    ensure!(chunk_size >= 64, "chunk_size must be >= 64 bytes");
    let start_height = blocks.first().unwrap().header.height;
    let end_height = blocks.last().unwrap().header.height;
    for w in blocks.windows(2) {
        ensure!(
            w[1].header.height == w[0].header.height + 1,
            "archive segment blocks must be strictly contiguous"
        );
    }

    // `[CRIT-05]` Use compact binary `FIP108B2` + `postcard` and enforce `MAX_RECONSTRUCTED_SEGMENT_BYTES`
    // BEFORE registration so no un-reconstructable segment can ever be registered or pruned!
    let mut raw_bytes = Vec::with_capacity(FIP108_BIN_MAGIC.len() + 1024);
    raw_bytes.extend_from_slice(FIP108_BIN_MAGIC);
    raw_bytes.extend_from_slice(&crate::packed::encode_blocks_postcard(blocks)?);
    let uncompressed_len = raw_bytes.len() as u64;
    ensure!(
        raw_bytes.len() <= MAX_RECONSTRUCTED_SEGMENT_BYTES,
        "archive segment uncompressed size {} exceeds MAX_RECONSTRUCTED_SEGMENT_BYTES ({}); split with split_blocks_for_erasure_segments",
        raw_bytes.len(),
        MAX_RECONSTRUCTED_SEGMENT_BYTES
    );
    let compressed = compress_fip108_deterministic_v1(&raw_bytes)?;
    drop(raw_bytes); // Free raw buffer immediately to minimize peak memory (`[CRIT-05]`).
    let compressed_len = compressed.len() as u64;
    ensure!(
        compressed.len() <= MAX_RECONSTRUCTED_SEGMENT_BYTES,
        "archive segment compressed size {} exceeds MAX_RECONSTRUCTED_SEGMENT_BYTES ({})",
        compressed.len(),
        MAX_RECONSTRUCTED_SEGMENT_BYTES
    );

    // Split `compressed` into 6 equal-length data shards (padded with zero bytes to multiple of 6).
    let shard_len = compressed.len().div_ceil(ARCHIVE_DATA_SHARDS).max(1);
    let mut data_shards: [Vec<u8>; ARCHIVE_DATA_SHARDS] =
        std::array::from_fn(|_| vec![0u8; shard_len]);
    for i in 0..ARCHIVE_DATA_SHARDS {
        let off = i * shard_len;
        if off < compressed.len() {
            let end = (off + shard_len).min(compressed.len());
            data_shards[i][..(end - off)].copy_from_slice(&compressed[off..end]);
        }
    }
    let payload_sha = sha3_256(&compressed);
    drop(compressed);

    let shards = cauchy_encode_6_10(&data_shards);
    drop(data_shards);
    let mut shard_roots = [[0u8; 32]; ARCHIVE_TOTAL_SHARDS];
    let mut shard_leaf_hashes: [Vec<[u8; 32]>; ARCHIVE_TOTAL_SHARDS] =
        std::array::from_fn(|_| Vec::new());
    for i in 0..ARCHIVE_TOTAL_SHARDS {
        let (root, leaves) = fip113_merkle_root_chunks(&shards[i], chunk_size);
        shard_roots[i] = root;
        shard_leaf_hashes[i] = leaves;
    }
    let chunks_per_shard = shard_leaf_hashes[0].len() as u32;

    let first_hash = blocks.first().unwrap().header.block_hash();
    let last_blk = blocks.last().unwrap();
    let last_hash = last_blk.header.block_hash();
    let end_roots = fort_state::StateRoots {
        state_root: last_blk.header.state_root,
        accounts_root: last_blk.header.accounts_root,
        note_root: last_blk.header.note_root,
        nullifier_root: last_blk.header.nullifier_root,
    };
    let manifest_bytes = build_fip108_manifest_v2(&Fip108ManifestParams {
        chain_id,
        genesis_hash,
        codec_version: 2,
        compression_id: 1,
        start_height,
        end_height,
        first_block_hash: first_hash,
        last_block_hash: last_hash,
        end_roots,
        uncompressed_len,
        compressed_len,
        k: ARCHIVE_DATA_SHARDS as u16,
        n: ARCHIVE_TOTAL_SHARDS as u16,
        chunk_bytes: chunk_size as u32,
        certified_checkpoint_height: end_height,
        certified_checkpoint_hash: last_hash,
        segment_root: payload_sha,
        shard_roots,
        assigned_providers: [[0u8; 32]; ARCHIVE_TOTAL_SHARDS],
        sector_offsets: [0u64; ARCHIVE_TOTAL_SHARDS],
    });
    let manifest_hash = compute_fip108_manifest_digest(&manifest_bytes)?;
    let segment_id = compute_segment_id(chain_id, start_height, end_height, &manifest_hash);

    let record = ArchiveSegmentRecord {
        segment_id,
        chain_id,
        start_height,
        end_height,
        compressed_len,
        shard_len: shard_len as u64,
        chunk_size: chunk_size as u32,
        chunks_per_shard,
        manifest_hash,
        shard_roots,
        confirmed_shards: BTreeMap::new(),
        por_verified_shards: BTreeSet::new(),
        pruned_local: false,
        segment_root: payload_sha,
    };

    Ok(PackagedArchiveSegment {
        record,
        manifest_bytes,
        shards,
        shard_leaf_hashes,
    })
}

/// Reconstructs the exact finalized `Vec<Block>` from ANY `>= 6` surviving `(shard_index, shard_bytes)`
/// peers, verifying every shard's `FIP-113` chunk Merkle root (skipping corrupted/Byzantine shards
/// cleanly so 6 honest shards out of 10 always succeed!) and verifying payload root & chain linkage!
pub fn reconstruct_segment_from_shards(
    record: &ArchiveSegmentRecord,
    surviving_shards: &[(usize, Vec<u8>)],
) -> Result<Vec<Block>> {
    ensure!(
        record.chunk_size >= 64,
        "archive record chunk_size {} < 64",
        record.chunk_size
    );
    ensure!(
        record.compressed_len <= MAX_RECONSTRUCTED_SEGMENT_BYTES as u64
            && record.shard_len <= MAX_RECONSTRUCTED_SEGMENT_BYTES as u64,
        "archive record lengths exceed MAX_RECONSTRUCTED_SEGMENT_BYTES"
    );
    ensure!(
        surviving_shards.len() >= ARCHIVE_DATA_SHARDS,
        "need at least {ARCHIVE_DATA_SHARDS} surviving shards to reconstruct segment, got {}",
        surviving_shards.len()
    );
    let mut verified: Vec<(usize, Vec<u8>)> = Vec::with_capacity(ARCHIVE_DATA_SHARDS);
    for (idx, bytes) in surviving_shards {
        if *idx >= ARCHIVE_TOTAL_SHARDS {
            continue;
        }
        if bytes.len() as u64 != record.shard_len {
            continue;
        }
        let (root, _) = fip113_merkle_root_chunks(bytes, record.chunk_size as usize);
        if root != record.shard_roots[*idx] {
            // Skip corrupted / Byzantine peer shard so any 6 honest shards still reconstruct!
            continue;
        }
        if verified.iter().all(|(prev, _)| prev != idx) {
            verified.push((*idx, bytes.clone()));
        }
        if verified.len() == ARCHIVE_DATA_SHARDS {
            break;
        }
    }
    ensure!(
        verified.len() == ARCHIVE_DATA_SHARDS,
        "need {ARCHIVE_DATA_SHARDS} distinct verified shards (corrupted or Byzantine peer shards rejected)"
    );

    let decoded = cauchy_decode_6_10(&verified)?;
    let comp_len = usize::try_from(record.compressed_len)
        .map_err(|_| anyhow::anyhow!("compressed_len overflow"))?;
    let mut compressed = Vec::with_capacity(comp_len);
    for shard in &decoded {
        compressed.extend_from_slice(shard);
    }
    ensure!(
        compressed.len() >= comp_len,
        "reconstructed buffer shorter than recorded compressed_len"
    );
    compressed.truncate(comp_len);
    if record.segment_root != [0u8; 32] {
        ensure!(
            sha3_256(&compressed) == record.segment_root,
            "reconstructed compressed payload does not match recorded segment_root"
        );
    }

    let raw_payload =
        decompress_fip108_deterministic_v1(&compressed, MAX_RECONSTRUCTED_SEGMENT_BYTES)?;
    drop(compressed);
    let blocks: Vec<Block> = if let Some(bin) = raw_payload.strip_prefix(FIP108_BIN_MAGIC) {
        crate::packed::decode_blocks_postcard(bin)?
    } else {
        serde_json::from_slice(&raw_payload)?
    };
    drop(raw_payload);
    ensure!(!blocks.is_empty(), "reconstructed empty block list");
    ensure!(
        blocks.first().unwrap().header.height == record.start_height
            && blocks.last().unwrap().header.height == record.end_height,
        "reconstructed block height range does not match segment manifest"
    );
    for w in blocks.windows(2) {
        ensure!(
            w[1].header.height == w[0].header.height + 1
                && w[1].header.parent_hash == w[0].header.block_hash(),
            "reconstructed archive segment has broken block contiguity or parent_hash linkage"
        );
    }
    Ok(blocks)
}

/// Durable V13 Distributed Archive Service managing segment registration, shard confirmations,
/// and pruning-floor halt enforcement.
pub struct ArchiveService {
    provider: Arc<dyn StateProvider>,
    reg_addr: Address,
}

impl ArchiveService {
    pub fn new(provider: Arc<dyn StateProvider>) -> Self {
        Self {
            provider,
            reg_addr: archive_service_registry_address(),
        }
    }

    fn seg_key(segment_id: &[u8; 32]) -> Vec<u8> {
        let mut k = Vec::with_capacity(4 + 32);
        k.extend_from_slice(b"seg:");
        k.extend_from_slice(segment_id);
        k
    }

    pub fn get_segment(&self, segment_id: &[u8; 32]) -> Result<Option<ArchiveSegmentRecord>> {
        if let Some(raw) = self
            .provider
            .get_storage(&self.reg_addr, &Self::seg_key(segment_id))?
        {
            if let Some(bin) = raw.strip_prefix(ARCHIVE_REG_BIN_MAGIC) {
                return Ok(Some(postcard::from_bytes(bin)?));
            }
            return Ok(Some(serde_json::from_slice(&raw)?));
        }
        Ok(self.load_state()?.get_segment(segment_id).cloned())
    }

    pub fn load_state(&self) -> Result<ArchiveRegistryState> {
        let Some(raw) = self.provider.get_storage(&self.reg_addr, b"state")? else {
            return Ok(ArchiveRegistryState::default());
        };
        if let Some(bin) = raw.strip_prefix(ARCHIVE_REG_BIN_MAGIC) {
            return Ok(postcard::from_bytes(bin)?);
        }
        Ok(serde_json::from_slice(&raw)?)
    }

    fn build_state_batch(
        &self,
        st: &ArchiveRegistryState,
        updated_segment: Option<&ArchiveSegmentRecord>,
    ) -> Result<StateWriteBatch> {
        let mut batch = StateWriteBatch::default();
        let mut bin = Vec::with_capacity(ARCHIVE_REG_BIN_MAGIC.len() + 256);
        bin.extend_from_slice(ARCHIVE_REG_BIN_MAGIC);
        bin.extend_from_slice(&postcard::to_allocvec(st)?);
        batch.storage.insert((self.reg_addr, b"state".to_vec()), Some(bin));
        if let Some(seg) = updated_segment {
            let mut sbin = Vec::with_capacity(ARCHIVE_REG_BIN_MAGIC.len() + 256);
            sbin.extend_from_slice(ARCHIVE_REG_BIN_MAGIC);
            sbin.extend_from_slice(&postcard::to_allocvec(seg)?);
            batch
                .storage
                .insert((self.reg_addr, Self::seg_key(&seg.segment_id)), Some(sbin));
        }
        batch.storage.insert(
            (self.reg_addr, b"root".to_vec()),
            Some(st.archive_manifest_root().to_vec()),
        );
        Ok(batch)
    }

    pub fn archive_manifest_root(&self) -> Result<[u8; 32]> {
        // `[CRIT-03]` O(1) cached 32-byte root slot avoids per-block state deserialization!
        if let Some(raw) = self.provider.get_storage(&self.reg_addr, b"root")? {
            if let Ok(arr) = <[u8; 32]>::try_from(raw) {
                return Ok(arr);
            }
        }
        Ok(self.load_state()?.archive_manifest_root())
    }

    /// Stages registration of a newly packaged `6`-of-`10` segment into a `StateWriteBatch`.
    pub fn stage_register_segment(
        &self,
        record: ArchiveSegmentRecord,
    ) -> Result<(ArchiveRegistryState, StateWriteBatch)> {
        let mut st = self.load_state()?;
        let key = hex::encode(record.segment_id);
        if st.segments.contains_key(&key) {
            bail!("archive segment {key} already registered");
        }
        st.highest_packaged_height = st.highest_packaged_height.max(record.end_height);
        let seg_copy = record.clone();
        st.segments.insert(key, record);
        let batch = self.build_state_batch(&st, Some(&seg_copy))?;
        Ok((st, batch))
    }

    /// Registers a newly packaged `6`-of-`10` segment into durable state.
    pub fn register_segment(&self, record: ArchiveSegmentRecord) -> Result<ArchiveRegistryState> {
        let (st, batch) = self.stage_register_segment(record)?;
        self.provider.commit_batch(batch)?;
        Ok(st)
    }

    /// Stages verified shard placement confirmation (`STORAGE-006`):
    /// requires BOTH a registered non-equivocated provider in `EpochEngine` AND an active
    /// `FIP-106` Archive Capacity (`kind == 1`) sector in `Fip106AdmissionEngine` whose `comm_d == shard_root`.
    pub fn stage_confirm_shard_placement_verified(
        &self,
        segment_id: &[u8; 32],
        shard_index: u8,
        provider_id: &[u8; 32],
        shard_root: &[u8; 32],
        epoch_eng: &crate::epoch::EpochEngine,
        porep_eng: &crate::porep::Fip106AdmissionEngine,
    ) -> Result<(ArchiveSegmentRecord, StateWriteBatch)> {
        let ep_st = epoch_eng.load_state()?;
        let Some(prov) = ep_st.get_provider(provider_id) else {
            bail!("STORAGE-006: shard confirmation requires registered provider");
        };
        ensure!(
            !prov.equivocated,
            "STORAGE-006: equivocated provider cannot confirm archive shard placement"
        );
        ensure!(
            porep_eng.has_active_ac_sector_for_comm_d(provider_id, shard_root)?,
            "STORAGE-006: provider must hold an active FIP-106 AC sector with comm_d == shard_root"
        );
        self.stage_confirm_shard_placement_unchecked(segment_id, shard_index, provider_id, shard_root)
    }

    /// Verified shard placement confirmation committing atomically (`STORAGE-006`).
    pub fn confirm_shard_placement_verified(
        &self,
        segment_id: &[u8; 32],
        shard_index: u8,
        provider_id: &[u8; 32],
        shard_root: &[u8; 32],
        epoch_eng: &crate::epoch::EpochEngine,
        porep_eng: &crate::porep::Fip106AdmissionEngine,
    ) -> Result<ArchiveSegmentRecord> {
        let (seg, batch) = self.stage_confirm_shard_placement_verified(
            segment_id,
            shard_index,
            provider_id,
            shard_root,
            epoch_eng,
            porep_eng,
        )?;
        self.provider.commit_batch(batch)?;
        Ok(seg)
    }

    fn stage_confirm_shard_placement_unchecked(
        &self,
        segment_id: &[u8; 32],
        shard_index: u8,
        provider_id: &[u8; 32],
        shard_root: &[u8; 32],
    ) -> Result<(ArchiveSegmentRecord, StateWriteBatch)> {
        ensure!(
            (shard_index as usize) < ARCHIVE_TOTAL_SHARDS,
            "invalid shard_index {shard_index}"
        );
        ensure!(
            *provider_id != [0u8; 32],
            "shard confirmation provider_id must be non-zero"
        );
        let mut st = self.load_state()?;
        let key = hex::encode(segment_id);
        let Some(seg) = st.segments.get_mut(&key) else {
            bail!("unknown archive segment {key}");
        };
        ensure!(
            &seg.shard_roots[shard_index as usize] == shard_root,
            "confirmed shard_root mismatch for segment {key} shard {shard_index}"
        );
        let idx_key = shard_index.to_string();
        let pid_hex = hex::encode(provider_id);
        if let Some(existing) = seg.confirmed_shards.get(&idx_key) {
            if existing != &pid_hex {
                bail!(
                    "shard {shard_index} of segment {key} is already confirmed by another provider (use repair workflow to reassign)"
                );
            }
        }
        seg.confirmed_shards.insert(idx_key, pid_hex);
        let end_h = seg.end_height;
        let safe = seg.is_safe_to_prune();
        let out = seg.clone();
        if safe {
            st.highest_prunable_height = st.highest_prunable_height.max(end_h);
        }
        let batch = self.build_state_batch(&st, Some(&out))?;
        Ok((out, batch))
    }

    /// Confirms that `provider_id` holds and verified `shard_index` matching `expected_shard_root`.
    /// Note: Consensus `ConfirmShardRepair` transactions MUST use `stage_confirm_shard_placement_verified`
    /// (`STORAGE-006`) so unbacked AC claims cannot satisfy shard placement!
    pub fn confirm_shard_placement(
        &self,
        segment_id: &[u8; 32],
        shard_index: u8,
        provider_id: &[u8; 32],
        shard_root: &[u8; 32],
    ) -> Result<ArchiveSegmentRecord> {
        let (out, batch) = self.stage_confirm_shard_placement_unchecked(
            segment_id,
            shard_index,
            provider_id,
            shard_root,
        )?;
        self.provider.commit_batch(batch)?;
        Ok(out)
    }

    /// Stages a verified `FIP-113` PoR pass on `(segment_id, shard_index)` (`STORAGE-006`),
    /// unlocking pruning-floor eligibility once `>= 6` distinct shards across `>= 6` providers pass PoR.
    pub fn stage_record_por_verification(
        &self,
        segment_id: &[u8; 32],
        shard_index: u8,
        provider_id: &[u8; 32],
    ) -> Result<(ArchiveSegmentRecord, StateWriteBatch)> {
        ensure!(
            (shard_index as usize) < ARCHIVE_TOTAL_SHARDS,
            "invalid shard_index {shard_index}"
        );
        let mut st = self.load_state()?;
        let key = hex::encode(segment_id);
        let Some(seg) = st.segments.get_mut(&key) else {
            bail!("unknown archive segment {key}");
        };
        let idx_key = shard_index.to_string();
        let pid_hex = hex::encode(provider_id);
        ensure!(
            seg.confirmed_shards.get(&idx_key) == Some(&pid_hex),
            "STORAGE-006: cannot record PoR verification for unconfirmed shard {shard_index}"
        );
        seg.por_verified_shards.insert(idx_key);
        let end_h = seg.end_height;
        let safe = seg.is_safe_to_prune();
        let out = seg.clone();
        if safe {
            st.highest_prunable_height = st.highest_prunable_height.max(end_h);
        }
        let batch = self.build_state_batch(&st, Some(&out))?;
        Ok((out, batch))
    }

    /// Counts confirmed + PoR-verified archive shards per `provider_id` (feeds `FIP-110` 25%
    /// work-weighted Archive Preservation pillar, `MONETARY-002`).
    pub fn confirmed_shards_by_provider(&self) -> Result<BTreeMap<[u8; 32], u64>> {
        let st = self.load_state()?;
        let mut counts: BTreeMap<[u8; 32], u64> = BTreeMap::new();
        for seg in st.segments.values() {
            for (idx_key, pid_hex) in &seg.confirmed_shards {
                if !seg.por_verified_shards.contains(idx_key) {
                    continue;
                }
                if let Ok(raw) = hex::decode(pid_hex) {
                    if let Ok(pid) = <[u8; 32]>::try_from(raw) {
                        if pid != [0u8; 32] {
                            *counts.entry(pid).or_insert(0) += 1;
                        }
                    }
                }
            }
        }
        Ok(counts)
    }

    /// Attempts to authorize local pruning of `segment_id`; FAILS CLOSED (pruning-floor halt)
    /// unless `>= 6` distinct shards across `>= 6` distinct providers are BOTH confirmed AND
    /// verified via `FIP-113` PoR (`STORAGE-006`)!
    pub fn authorize_local_prune(&self, segment_id: &[u8; 32]) -> Result<()> {
        let mut st = self.load_state()?;
        let key = hex::encode(segment_id);
        let Some(seg) = st.segments.get_mut(&key) else {
            bail!("unknown archive segment {key}");
        };
        if !seg.is_safe_to_prune() {
            bail!(
                "pruning-floor halt (STORAGE-006): segment {key} has {}/{ARCHIVE_DATA_SHARDS} confirmed shards and {}/{ARCHIVE_DATA_SHARDS} PoR-verified shards",
                seg.confirmed_shard_count(),
                seg.por_verified_shard_count(),
            );
        }
        seg.pruned_local = true;
        st.highest_prunable_height = st.highest_prunable_height.max(seg.end_height);
        let seg_copy = seg.clone();
        let batch = self.build_state_batch(&st, Some(&seg_copy))?;
        self.provider.commit_batch(batch)?;
        Ok(())
    }

    /// True when at least one segment has `>= 6` confirmed + PoR-verified shards across `>= 6` providers
    /// (feeds `FIP-110` 25% Archive Preservation pillar).
    pub fn has_useful_archive_bytes(&self) -> Result<bool> {
        let st = self.load_state()?;
        Ok(st.segments.values().any(|s| s.is_safe_to_prune()))
    }
}
