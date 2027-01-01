//! `FIP-113` Chunked Merkle-Verified Snapshots (`FORTSS01`) & Zero-S3 Peer History Sync (`v0.6.0`).
//!
//! Replaces the monolithic 256 MiB JSON `/sync/snapshot` download (which suffered from `PEER_REQUEST_TIMEOUT = 5s`
//! over WAN links) with pinned deterministic binary `FORTSS01` streams split into `512 KiB` chunks committed via
//! `fip113_merkle_root_chunks` and verified leaf-by-leaf via `verify_fip113_chunk_proof` over both P2P (`ML-KEM-768`)
//! and HTTP (`/sync/snapshot/manifest`, `/sync/snapshot/chunk/{manifest}/{idx}`), with disk staging and
//! peer-served `FORTAR01` historical block + finality certificate backfill requiring zero AWS/S3 config.

use crate::archive::{
    compress_fip108_deterministic_v1, decompress_fip108_deterministic_v1,
    fip113_merkle_root_chunks, verify_fip113_chunk_proof,
};
use crate::node::FortNode;
use crate::p2p_net::{P2pHandle, SnapshotP2pResponder};
use crate::sync::{record_sync_certificate, FinalityCertificate, StateCheckpoint};
use anyhow::{anyhow, bail, ensure, Result};
use fort_crypto::{random_bytes, sha3_256, verify_signature, Address};
use fort_state::{FullStateSnapshot, StateRoots};
use futures::future::join_all;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

pub const SNAPSHOT_MAGIC: &str = "FORTSS01";
/// Compact binary snapshot magic (`v0.8.2`): packs shielded `notes`, `nullifiers`, `known_note_roots`,
/// `code`, and `storage` as raw binary sections instead of 3.6× bloated JSON integer arrays, enabling
/// 250,000+ shielded account cold-syncs over P2P & HTTP without hitting the 256 MiB JSON ceiling.
pub const SNAPSHOT_MAGIC_V2: &str = "FORTSS02";
/// Default chunk size (`512 KiB`) — fits easily in a single encrypted P2P frame and short per-chunk timeout.
pub const DEFAULT_SNAPSHOT_CHUNK_BYTES: usize = 512 * 1024;
/// Hard ceiling on uncompressed `FORTSS01` JSON `FullStateSnapshot` payload preventing decompression-bomb OOM.
pub const MAX_SNAPSHOT_UNCOMPRESSED_BYTES: usize = 256 * 1024 * 1024;
/// Hard ceiling on compressed `FORTSS01` payload (`128 MiB`).
pub const MAX_SNAPSHOT_COMPRESSED_BYTES: usize = 128 * 1024 * 1024;
/// Hard ceiling on uncompressed `FORTSS02` compact binary payload (`1 GiB`, supporting >750k shielded notes).
pub const MAX_SNAPSHOT_V2_UNCOMPRESSED_BYTES: usize = 1024 * 1024 * 1024;
/// Hard ceiling on compressed `FORTSS02` payload (`512 MiB`).
pub const MAX_SNAPSHOT_V2_COMPRESSED_BYTES: usize = 512 * 1024 * 1024;
const PER_CHUNK_HTTP_TIMEOUT: Duration = Duration::from_secs(10);

/// Signed manifest committing to an immutable, pinned `FORTSS01` chunked snapshot stream.
/// Certified epoch-handover link proving weighted supermajority > 2/3 continuity from
/// `prev_committee` to `next_committee` at `settlement_height` (`STORAGE-004`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EpochHandoverLink {
    pub epoch: u64,
    pub settlement_height: u64,
    pub prev_committee: Vec<crate::committee::WeightedSeat>,
    pub next_committee: Vec<crate::committee::WeightedSeat>,
    pub finality_cert: FinalityCertificate,
    /// Pre-`ChainMeta` folded state root (`fold_chain_meta_into_state_root(r, None)`) at `settlement_height` (`STORAGE-004`).
    pub pre_chain_meta_state_root: [u8; 32],
    /// Exact committed `ChainMeta` at `settlement_height` binding `chain_meta_ext` into `finality_cert.roots.state_root` (`STORAGE-004`).
    pub chain_meta: fort_state::ChainMeta,
    /// Active FIFO note root window at `settlement_height` (`STORAGE-004`).
    pub known_note_roots: Vec<[u8; 32]>,
    /// Historical epoch `(epoch, note_root, epoch_digest)` summaries at `settlement_height` (`STORAGE-004`).
    pub historical_epoch_digests: Vec<(u64, [u8; 32], [u8; 32])>,
    /// Exact committed `ChainMetaExt` at `settlement_height` carrying `active_committee` (`next_committee`) (`STORAGE-004`).
    pub chain_meta_ext: fort_state::ChainMetaExt,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChunkedSnapshotManifest {
    pub magic: String,
    pub chain_id: u64,
    pub genesis_hash: [u8; 32],
    pub height: u64,
    pub block_hash: [u8; 32],
    pub roots: StateRoots,
    pub manifest_hash: [u8; 32],
    pub total_bytes: u64,
    pub uncompressed_bytes: u64,
    pub chunk_size: u32,
    pub chunk_count: u32,
    pub merkle_depth: u8,
    pub chunks_merkle_root: [u8; 32],
    /// Signed validator checkpoint binding `(height, block_hash, roots, manifest_hash)`.
    pub checkpoint: StateCheckpoint,
    /// Optional multi-validator `FinalityCertificate` proving strict `> 2N/3` quorum on this snapshot height.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finality_cert: Option<FinalityCertificate>,
    /// Certified epoch-handover chain anchoring post-rotation committees back to genesis (`STORAGE-004`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub epoch_handover_chain: Vec<EpochHandoverLink>,
    /// Validator PQ signature authenticating the chunk metadata (`chunks_merkle_root`, sizes,
    /// `chunk_size`, `chunk_count`, `merkle_depth`) so an adversary cannot splice a valid checkpoint
    /// onto forged chunk parameters (`[C-C1]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub manifest_sig: Vec<u8>,
}

impl ChunkedSnapshotManifest {
    pub fn manifest_sig_preimage(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(200);
        if self.magic == SNAPSHOT_MAGIC_V2 {
            buf.extend_from_slice(b"fort:snap:fortss02:sig:v1:");
        } else {
            buf.extend_from_slice(b"fort:snap:fortss01:sig:v1:");
        }
        buf.extend_from_slice(&self.chain_id.to_le_bytes());
        buf.extend_from_slice(&self.genesis_hash);
        buf.extend_from_slice(&self.height.to_le_bytes());
        buf.extend_from_slice(&self.block_hash);
        buf.extend_from_slice(&self.manifest_hash);
        buf.extend_from_slice(&self.total_bytes.to_le_bytes());
        buf.extend_from_slice(&self.uncompressed_bytes.to_le_bytes());
        buf.extend_from_slice(&self.chunk_size.to_le_bytes());
        buf.extend_from_slice(&self.chunk_count.to_le_bytes());
        buf.push(self.merkle_depth);
        buf.extend_from_slice(&self.chunks_merkle_root);
        buf
    }

    pub fn verify(
        &self,
        expected_chain_id: u64,
        expected_genesis: [u8; 32],
        trusted_validators: Option<&[Address]>,
        min_quorum: usize,
    ) -> Result<()> {
        ensure!(min_quorum >= 1, "snapshot verify requires min_quorum >= 1");
        // `Grok STORAGE-004`: Public networks (Mainnet 4134, Maranaia 4314, Legacy 4080) MUST
        // supply a non-empty pinned `trusted_validators` roster — never accept arbitrary self-signed snapshots!
        let requires_pinned_roster = matches!(
            expected_chain_id,
            fort_state::treasury::MAINNET_CHAIN_ID | crate::FINAL_TESTNET_CHAIN_ID | 4080
        );
        if requires_pinned_roster {
            ensure!(
                trusted_validators.is_some_and(|v| !v.is_empty()),
                "snapshot verify on public chain {expected_chain_id} requires non-empty pinned trusted_validators roster (STORAGE-004)"
            );
        }
        ensure!(
            self.magic == SNAPSHOT_MAGIC || self.magic == SNAPSHOT_MAGIC_V2,
            "invalid snapshot magic"
        );
        let (max_comp, max_uncomp) = if self.magic == SNAPSHOT_MAGIC_V2 {
            (MAX_SNAPSHOT_V2_COMPRESSED_BYTES as u64, MAX_SNAPSHOT_V2_UNCOMPRESSED_BYTES as u64)
        } else {
            (MAX_SNAPSHOT_COMPRESSED_BYTES as u64, MAX_SNAPSHOT_UNCOMPRESSED_BYTES as u64)
        };
        ensure!(
            self.chain_id == expected_chain_id && self.genesis_hash == expected_genesis,
            "snapshot manifest network domain mismatch"
        );
        // [C-C1 / C-H2] Compare sizes in `u64`, require chunk_size >= 4096, and verify exact `merkle_depth`!
        ensure!(
            self.chunk_size >= 4096
                && (self.chunk_size as usize) <= 2 * 1024 * 1024
                && self.chunk_count > 0
                && self.total_bytes > 0
                && self.total_bytes <= max_comp
                && self.uncompressed_bytes > 0
                && self.uncompressed_bytes <= max_uncomp,
            "snapshot manifest bounds invalid"
        );
        let expected_chunks = self.total_bytes.div_ceil(self.chunk_size as u64);
        ensure!(
            expected_chunks == self.chunk_count as u64,
            "snapshot chunk_count {} != ceil({}/{})",
            self.chunk_count,
            self.total_bytes,
            self.chunk_size
        );
        let expected_depth = merkle_depth_for_leaves(self.chunk_count as usize);
        ensure!(
            self.merkle_depth == expected_depth,
            "snapshot merkle_depth {} != expected {expected_depth}",
            self.merkle_depth
        );
        ensure!(
            self.checkpoint.height == self.height
                && self.checkpoint.block_hash == self.block_hash
                && self.checkpoint.roots == self.roots
                && self.checkpoint.manifest_hash == self.manifest_hash
                && self.checkpoint.verify(expected_chain_id, expected_genesis),
            "snapshot manifest checkpoint invalid"
        );
        if let Some(vs) = trusted_validators.filter(|v| !v.is_empty()) {
            ensure!(
                vs.contains(&self.checkpoint.validator),
                "snapshot checkpoint signer not in trusted_validators"
            );
        }
        // [C-C1] Authenticate chunk metadata under the checkpoint signer's PQ key!
        ensure!(
            !self.manifest_sig.is_empty(),
            "snapshot manifest missing validator manifest_sig over chunk metadata"
        );
        let sig_digest = sha3_256(&self.manifest_sig_preimage());
        ensure!(
            verify_signature(
                self.checkpoint.sig_alg,
                &self.checkpoint.pubkey,
                &sig_digest,
                &self.manifest_sig
            ),
            "snapshot manifest_sig PQ signature invalid"
        );
        // [C-C1] Unconditionally verify `finality_cert` whenever present (even for `min_quorum == 1`)!
        if let Some(ref cert) = self.finality_cert {
            ensure!(
                cert.height == self.height
                    && cert.block_hash == self.block_hash
                    && cert.roots == self.roots
                    && cert.manifest_hash == self.manifest_hash,
                "snapshot manifest FinalityCertificate statement mismatch"
            );
            cert.check_quorum(
                expected_chain_id,
                expected_genesis,
                trusted_validators,
                min_quorum,
            )
            .map_err(|r| anyhow!("snapshot FinalityCertificate quorum failed: {r}"))?;
        } else if min_quorum >= 2 {
            bail!(
                "snapshot manifest missing required multi-validator FinalityCertificate (min_quorum={min_quorum})"
            );
        }
        Ok(())
    }

    /// Weighted V13/V14 `FIP-109` manifest verification honoring `excluded_validators` and exact
    /// integer `signed_weight * 3 > total_weight * 2` supermajority (`STORAGE-005`, `STORAGE-010`).
    pub fn verify_with_weighted_committee(
        &self,
        expected_chain_id: u64,
        expected_genesis: [u8; 32],
        seats: &[crate::committee::WeightedSeat],
        excluded_validators: &[Address],
        min_quorum: usize,
    ) -> Result<()> {
        let excluded_set: std::collections::HashSet<Address> =
            excluded_validators.iter().copied().collect();
        let active_seats: Vec<&crate::committee::WeightedSeat> = seats
            .iter()
            .filter(|s| !excluded_set.contains(&s.validator) && s.weight > 0)
            .collect();
        let active_addrs: Vec<Address> = active_seats.iter().map(|s| s.validator).collect();
        let requires_pinned_roster = matches!(
            expected_chain_id,
            fort_state::treasury::MAINNET_CHAIN_ID | crate::FINAL_TESTNET_CHAIN_ID | 4080
        );
        if requires_pinned_roster {
            ensure!(
                !active_seats.is_empty(),
                "weighted snapshot verify on public chain {expected_chain_id} requires non-empty active committee (STORAGE-004)"
            );
        }
        // Verify domain, bounds, chunk Merkle depth, checkpoint signature, and `manifest_sig`.
        self.verify(
            expected_chain_id,
            expected_genesis,
            if active_addrs.is_empty() {
                None
            } else {
                Some(&active_addrs)
            },
            1,
        )?;
        ensure!(
            !excluded_set.contains(&self.checkpoint.validator),
            "snapshot checkpoint signer is an excluded equivocator"
        );
        // STORAGE-002: Epoch denominator D(e) MUST remain immutable across ALL committee seats
        // (including `excluded_validators`), never shrinking D(e) by excluding equivocators!
        let total_weight: u128 = seats.iter().map(|s| u128::from(s.weight)).sum();
        let weight_by_val: std::collections::HashMap<Address, u128> = seats
            .iter()
            .filter(|s| !excluded_set.contains(&s.validator) && s.weight > 0)
            .map(|s| (s.validator, u128::from(s.weight)))
            .collect();
        if let Some(ref cert) = self.finality_cert {
            let mut seen = std::collections::HashSet::new();
            let mut signed_weight: u128 = 0;
            for att in &cert.attestations {
                ensure!(
                    att.height == self.height
                        && att.block_hash == self.block_hash
                        && att.roots == self.roots
                        && att.manifest_hash == self.manifest_hash
                        && att.verify(expected_chain_id, expected_genesis),
                    "weighted snapshot FinalityCertificate contains invalid attestation"
                );
                if excluded_set.contains(&att.validator) {
                    continue;
                }
                if seen.insert(att.validator) {
                    if let Some(&w) = weight_by_val.get(&att.validator) {
                        signed_weight = signed_weight.saturating_add(w);
                    }
                }
            }
            if !seats.is_empty() {
                ensure!(
                    crate::committee::has_weighted_supermajority(signed_weight, total_weight),
                    "weighted snapshot FinalityCertificate insufficient quorum ({signed_weight}/{total_weight})"
                );
            } else {
                ensure!(
                    seen.len() >= min_quorum.max(1),
                    "snapshot FinalityCertificate below min_quorum ({} < {min_quorum})",
                    seen.len()
                );
            }
        } else if min_quorum >= 2 || seats.len() > 1 {
            bail!(
                "weighted snapshot manifest missing required multi-validator FinalityCertificate (seats={}, active_seats={})",
                seats.len(),
                active_seats.len()
            );
        }
        Ok(())
    }
}

/// Wire JSON payload returned by `GET /sync/snapshot/chunk/{manifest_hex}/{idx}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotChunkPayload {
    pub manifest_hash: [u8; 32],
    pub chunk_index: u32,
    pub chunk_hex: String,
    pub proof_hashes: Vec<[u8; 32]>,
}

/// Reconstructs index-bound `(is_right_sibling, sibling_hash)` proof steps from raw sibling hashes.
pub fn proof_steps_from_hashes(chunk_index: u32, hashes: &[[u8; 32]]) -> Vec<(bool, [u8; 32])> {
    hashes
        .iter()
        .enumerate()
        .map(|(level, &h)| (((chunk_index >> level) & 1) == 0, h))
        .collect()
}

fn merkle_depth_for_leaves(leaf_count: usize) -> u8 {
    if leaf_count <= 1 {
        return 0;
    }
    let mut n = leaf_count;
    let mut d = 0u8;
    while n > 1 {
        n = n.div_ceil(2);
        d += 1;
    }
    d
}

fn build_merkle_levels(leaves: Vec<[u8; 32]>) -> Vec<Vec<[u8; 32]>> {
    if leaves.is_empty() {
        return Vec::new();
    }
    let mut levels = vec![leaves];
    while levels.last().unwrap().len() > 1 {
        let prev = levels.last().unwrap();
        let mut next = Vec::with_capacity(prev.len().div_ceil(2));
        let mut i = 0;
        while i < prev.len() {
            let l = prev[i];
            let r = if i + 1 < prev.len() { prev[i + 1] } else { l };
            let mut b = Vec::with_capacity(80);
            b.extend_from_slice(b"fort:fip113:nd1:");
            b.extend_from_slice(&l);
            b.extend_from_slice(&r);
            next.push(sha3_256(&b));
            i += 2;
        }
        levels.push(next);
    }
    levels
}

/// RAII temporary file guard that unlinks on drop unless explicitly committed/kept (`[C-H3]`).
struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }
    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.path {
            let _ = std::fs::remove_file(p);
        }
    }
}

fn create_unique_file(dir: &Path, prefix: &str, ext: &str) -> Result<(PathBuf, File)> {
    let nonce = hex::encode(random_bytes::<8>().unwrap_or([0u8; 8]));
    let p = dir.join(format!("{prefix}-{nonce}.{ext}"));
    let f = OpenOptions::new().create_new(true).write(true).read(true).open(&p)?;
    Ok((p, f))
}

enum PinnedBacking {
    /// Holds an open handle so eviction unlinks only on `Drop` after all in-flight readers finish (`[C-H3]`).
    Disk {
        path: PathBuf,
        file: Mutex<File>,
    },
    Memory(Vec<u8>),
}

struct PinnedSnapshotEntry {
    manifest: ChunkedSnapshotManifest,
    /// Precomputed Merkle tree levels enabling O(depth) proof lookup per chunk (`[C-H4]`).
    levels: Vec<Vec<[u8; 32]>>,
    backing: PinnedBacking,
}

impl Drop for PinnedSnapshotEntry {
    fn drop(&mut self) {
        if let PinnedBacking::Disk { ref path, .. } = self.backing {
            let _ = std::fs::remove_file(path);
        }
    }
}

impl PinnedSnapshotEntry {
    fn read_chunk(&self, idx: u32) -> Option<(Vec<u8>, Vec<[u8; 32]>)> {
        if idx >= self.manifest.chunk_count {
            return None;
        }
        let chunk_sz = self.manifest.chunk_size as u64;
        let offset = (idx as u64).checked_mul(chunk_sz)?;
        if offset >= self.manifest.total_bytes {
            return None;
        }
        let len = (self.manifest.total_bytes - offset).min(chunk_sz) as usize;
        let bytes = match &self.backing {
            PinnedBacking::Memory(buf) => buf.get(offset as usize..offset as usize + len)?.to_vec(),
            PinnedBacking::Disk { file, .. } => {
                let mut f = file.lock().ok()?;
                f.seek(SeekFrom::Start(offset)).ok()?;
                let mut buf = vec![0u8; len];
                f.read_exact(&mut buf).ok()?;
                buf
            }
        };
        // O(depth) proof extraction from precomputed levels (`[C-H4]`)
        let mut proof_hashes = Vec::with_capacity(self.levels.len().saturating_sub(1));
        let mut cur = idx as usize;
        for level in &self.levels {
            if level.len() <= 1 {
                break;
            }
            let sib = if (cur & 1) == 0 {
                if cur + 1 < level.len() {
                    level[cur + 1]
                } else {
                    level[cur]
                }
            } else {
                level[cur - 1]
            };
            proof_hashes.push(sib);
            cur /= 2;
        }
        Some((bytes, proof_hashes))
    }
}

fn push_u32_bytes(out: &mut Vec<u8>, b: &[u8]) -> Result<()> {
    let n = u32::try_from(b.len()).map_err(|_| anyhow!("FORTSS02 slice exceeds u32"))?;
    out.extend_from_slice(&n.to_le_bytes());
    out.extend_from_slice(b);
    Ok(())
}

fn read_u32_le(raw: &[u8], off: &mut usize) -> Result<u32> {
    ensure!(raw.len() >= *off + 4, "FORTSS02 truncated u32");
    let v = u32::from_le_bytes(raw[*off..*off + 4].try_into()?);
    *off += 4;
    Ok(v)
}

fn read_u64_le(raw: &[u8], off: &mut usize) -> Result<u64> {
    ensure!(raw.len() >= *off + 8, "FORTSS02 truncated u64");
    let v = u64::from_le_bytes(raw[*off..*off + 8].try_into()?);
    *off += 8;
    Ok(v)
}

fn read_fixed<const N: usize>(raw: &[u8], off: &mut usize) -> Result<[u8; N]> {
    ensure!(raw.len() >= *off + N, "FORTSS02 truncated fixed bytes");
    let mut arr = [0u8; N];
    arr.copy_from_slice(&raw[*off..*off + N]);
    *off += N;
    Ok(arr)
}

fn read_u32_bytes(raw: &[u8], off: &mut usize) -> Result<Vec<u8>> {
    let n = read_u32_le(raw, off)? as usize;
    let end = off.checked_add(n).ok_or_else(|| anyhow!("FORTSS02 offset overflow"))?;
    ensure!(raw.len() >= end, "FORTSS02 truncated byte slice");
    let v = raw[*off..end].to_vec();
    *off = end;
    Ok(v)
}

/// Encodes `FullStateSnapshot` into compact binary `FORTSS02` (raw binary shielded notes, nullifiers,
/// known roots, contract code, storage, AND `historical_epochs` + tiny JSON remainder) avoiding
/// 3.6× JSON integer-array bloat (`STORAGE-004`).
pub fn encode_fortss02_snapshot(mut snapshot: FullStateSnapshot) -> Result<Vec<u8>> {
    let notes = std::mem::take(&mut snapshot.notes);
    let nullifiers = std::mem::take(&mut snapshot.nullifiers);
    let known_roots = std::mem::take(&mut snapshot.known_note_roots);
    let code = std::mem::take(&mut snapshot.code);
    let storage = std::mem::take(&mut snapshot.storage);
    let historical_epochs = std::mem::take(&mut snapshot.historical_epochs);

    let meta_json = serde_json::to_vec(&snapshot)?;
    let hist_notes_total: usize = historical_epochs.iter().map(|e| e.notes.len()).sum();
    let est = 32
        + meta_json.len()
        + (notes.len().saturating_add(hist_notes_total)).saturating_mul(1_320)
        + nullifiers.len().saturating_mul(32)
        + known_roots.len().saturating_mul(32);
    let mut out = Vec::with_capacity(est.min(MAX_SNAPSHOT_V2_UNCOMPRESSED_BYTES));
    out.extend_from_slice(SNAPSHOT_MAGIC_V2.as_bytes());
    push_u32_bytes(&mut out, &meta_json)?;

    out.extend_from_slice(&(u32::try_from(notes.len())?).to_le_bytes());
    for rec in notes {
        out.extend_from_slice(&rec.leaf_index.to_le_bytes());
        out.extend_from_slice(&rec.commitment);
        out.push(rec.encrypted_note.kem_alg);
        out.extend_from_slice(&rec.encrypted_note.ephemeral_tag);
        out.extend_from_slice(&rec.encrypted_note.mac);
        push_u32_bytes(&mut out, &rec.encrypted_note.kem_ciphertext)?;
        push_u32_bytes(&mut out, &rec.encrypted_note.ciphertext)?;
    }

    out.extend_from_slice(&(u32::try_from(nullifiers.len())?).to_le_bytes());
    for nf in nullifiers {
        out.extend_from_slice(&nf);
    }

    out.extend_from_slice(&(u32::try_from(known_roots.len())?).to_le_bytes());
    for kr in known_roots {
        out.extend_from_slice(&kr);
    }

    out.extend_from_slice(&(u32::try_from(code.len())?).to_le_bytes());
    for (ch, bytes) in code {
        out.extend_from_slice(&ch);
        push_u32_bytes(&mut out, &bytes)?;
    }

    out.extend_from_slice(&(u32::try_from(storage.len())?).to_le_bytes());
    for (addr, k, v) in storage {
        out.extend_from_slice(addr.as_bytes());
        push_u32_bytes(&mut out, &k)?;
        push_u32_bytes(&mut out, &v)?;
    }

    // `STORAGE-004`: Trailing binary `historical_epochs` section (omitted when empty so legacy
    // epoch-0 `FORTSS02` payloads stay bit-for-bit identical!).
    if !historical_epochs.is_empty() {
        out.extend_from_slice(b"HIST");
        out.extend_from_slice(&(u32::try_from(historical_epochs.len())?).to_le_bytes());
        for ep in historical_epochs {
            out.extend_from_slice(&ep.epoch.to_le_bytes());
            out.extend_from_slice(&ep.root);
            out.extend_from_slice(&(u32::try_from(ep.notes.len())?).to_le_bytes());
            for rec in ep.notes {
                out.extend_from_slice(&rec.leaf_index.to_le_bytes());
                out.extend_from_slice(&rec.commitment);
                out.push(rec.encrypted_note.kem_alg);
                out.extend_from_slice(&rec.encrypted_note.ephemeral_tag);
                out.extend_from_slice(&rec.encrypted_note.mac);
                push_u32_bytes(&mut out, &rec.encrypted_note.kem_ciphertext)?;
                push_u32_bytes(&mut out, &rec.encrypted_note.ciphertext)?;
            }
        }
    }
    Ok(out)
}

fn validate_encrypted_note_kem_invariants(enc: &fort_crypto::EncryptedNote) -> Result<()> {
    let expected_kem_len = match enc.kem_alg {
        fort_crypto::KEM_ALG_ML_KEM_768 => fort_crypto::KemAlg::MlKem768.ct_len(),
        fort_crypto::KEM_ALG_ML_KEM_1024 => fort_crypto::KemAlg::MlKem1024.ct_len(),
        other => bail!(
            "STORAGE-006: invalid EncryptedNote kem_alg {other:#04x}"
        ),
    };
    ensure!(
        enc.kem_ciphertext.len() == expected_kem_len,
        "STORAGE-006: EncryptedNote kem_alg {:#04x} kem_ciphertext length {} != expected {}",
        enc.kem_alg,
        enc.kem_ciphertext.len(),
        expected_kem_len
    );
    ensure!(
        enc.ciphertext.len() == fort_crypto::FIXED_NOTE_PLAINTEXT_LEN,
        "STORAGE-006: EncryptedNote ciphertext length {} != expected {}",
        enc.ciphertext.len(),
        fort_crypto::FIXED_NOTE_PLAINTEXT_LEN
    );
    Ok(())
}

/// Decodes a compact binary `FORTSS02` payload back into a lossless `FullStateSnapshot`.
pub fn decode_fortss02_snapshot(raw: &[u8]) -> Result<FullStateSnapshot> {
    ensure!(
        raw.len() >= 12 && &raw[..8] == SNAPSHOT_MAGIC_V2.as_bytes(),
        "invalid FORTSS02 binary header"
    );
    let mut off = 8usize;
    let meta_json = read_u32_bytes(raw, &mut off)?;
    let mut snapshot: FullStateSnapshot = serde_json::from_slice(&meta_json)?;
    ensure!(
        snapshot.notes.is_empty()
            && snapshot.nullifiers.is_empty()
            && snapshot.known_note_roots.is_empty()
            && snapshot.code.is_empty()
            && snapshot.storage.is_empty(),
        "FORTSS02 JSON shell must not duplicate binary sections"
    );

    let notes_len = read_u32_le(raw, &mut off)? as usize;
    let mut notes = Vec::with_capacity(notes_len.min(1_000_000));
    for _ in 0..notes_len {
        let leaf_index = read_u64_le(raw, &mut off)?;
        let commitment = read_fixed::<32>(raw, &mut off)?;
        let kem_alg = read_fixed::<1>(raw, &mut off)?[0];
        let ephemeral_tag = read_fixed::<4>(raw, &mut off)?;
        let mac = read_fixed::<32>(raw, &mut off)?;
        let kem_ciphertext = read_u32_bytes(raw, &mut off)?;
        let ciphertext = read_u32_bytes(raw, &mut off)?;
        let encrypted_note = fort_crypto::EncryptedNote {
            kem_alg,
            kem_ciphertext,
            ephemeral_tag,
            ciphertext,
            mac,
        };
        validate_encrypted_note_kem_invariants(&encrypted_note)?;
        notes.push(fort_state::ShieldedNoteRecord {
            leaf_index,
            commitment,
            encrypted_note,
        });
    }
    snapshot.notes = notes;

    let nf_len = read_u32_le(raw, &mut off)? as usize;
    let mut nullifiers = Vec::with_capacity(nf_len.min(1_000_000));
    for _ in 0..nf_len {
        nullifiers.push(read_fixed::<32>(raw, &mut off)?);
    }
    snapshot.nullifiers = nullifiers;

    let kr_len = read_u32_le(raw, &mut off)? as usize;
    let mut known_roots = Vec::with_capacity(kr_len.min(1_000_000));
    for _ in 0..kr_len {
        known_roots.push(read_fixed::<32>(raw, &mut off)?);
    }
    snapshot.known_note_roots = known_roots;

    let code_len = read_u32_le(raw, &mut off)? as usize;
    let mut code = Vec::with_capacity(code_len.min(100_000));
    for _ in 0..code_len {
        let ch = read_fixed::<32>(raw, &mut off)?;
        let bytes = read_u32_bytes(raw, &mut off)?;
        code.push((ch, bytes));
    }
    snapshot.code = code;

    let st_len = read_u32_le(raw, &mut off)? as usize;
    let mut storage = Vec::with_capacity(st_len.min(1_000_000));
    for _ in 0..st_len {
        let addr_b = read_fixed::<32>(raw, &mut off)?;
        let k = read_u32_bytes(raw, &mut off)?;
        let v = read_u32_bytes(raw, &mut off)?;
        storage.push((Address(addr_b), k, v));
    }
    snapshot.storage = storage;

    if off < raw.len() {
        let tag = read_fixed::<4>(raw, &mut off)?;
        ensure!(&tag == b"HIST", "unexpected trailing section in FORTSS02 binary snapshot");
        ensure!(
            snapshot.historical_epochs.is_empty(),
            "FORTSS02 JSON shell must not duplicate binary historical_epochs"
        );
        let ep_len = read_u32_le(raw, &mut off)? as usize;
        let mut epochs = Vec::with_capacity(ep_len.min(4_096));
        for _ in 0..ep_len {
            let epoch = read_u64_le(raw, &mut off)?;
            let root = read_fixed::<32>(raw, &mut off)?;
            let ep_notes_len = read_u32_le(raw, &mut off)? as usize;
            let mut ep_notes = Vec::with_capacity(ep_notes_len.min(1_000_000));
            for _ in 0..ep_notes_len {
                let leaf_index = read_u64_le(raw, &mut off)?;
                let commitment = read_fixed::<32>(raw, &mut off)?;
                let kem_alg = read_fixed::<1>(raw, &mut off)?[0];
                let ephemeral_tag = read_fixed::<4>(raw, &mut off)?;
                let mac = read_fixed::<32>(raw, &mut off)?;
                let kem_ciphertext = read_u32_bytes(raw, &mut off)?;
                let ciphertext = read_u32_bytes(raw, &mut off)?;
                let encrypted_note = fort_crypto::EncryptedNote {
                    kem_alg,
                    kem_ciphertext,
                    ephemeral_tag,
                    ciphertext,
                    mac,
                };
                validate_encrypted_note_kem_invariants(&encrypted_note)?;
                ep_notes.push(fort_state::ShieldedNoteRecord {
                    leaf_index,
                    commitment,
                    encrypted_note,
                });
            }
            epochs.push(fort_state::ArchivedEpochSnapshot {
                epoch,
                root,
                notes: ep_notes,
            });
        }
        snapshot.historical_epochs = epochs;
    }

    ensure!(off == raw.len(), "trailing bytes in FORTSS02 binary snapshot");
    Ok(snapshot)
}

fn decode_snapshot_payload(
    magic: &str,
    compressed: &[u8],
    expected_uncomp: u64,
) -> Result<FullStateSnapshot> {
    let max_uncomp = if magic == SNAPSHOT_MAGIC_V2 {
        MAX_SNAPSHOT_V2_UNCOMPRESSED_BYTES
    } else {
        MAX_SNAPSHOT_UNCOMPRESSED_BYTES
    };
    let raw = decompress_fip108_deterministic_v1(compressed, max_uncomp)?;
    ensure!(
        raw.len() as u64 == expected_uncomp,
        "decompressed snapshot length {} != manifest {}",
        raw.len(),
        expected_uncomp
    );
    if magic == SNAPSHOT_MAGIC_V2 {
        decode_fortss02_snapshot(&raw)
    } else {
        let snap: FullStateSnapshot = serde_json::from_slice(&raw)?;
        for n in &snap.notes {
            validate_encrypted_note_kem_invariants(&n.encrypted_note)?;
        }
        for ep in &snap.historical_epochs {
            for n in &ep.notes {
                validate_encrypted_note_kem_invariants(&n.encrypted_note)?;
            }
        }
        Ok(snap)
    }
}

/// Immutable pinned snapshot cache serving `FORTSS01` / `FORTSS02` chunks over P2P and HTTP without mid-download drift.
/// Keeps the 2 most recent pinned manifests alive so peers finishing a download across a refresh boundary succeed.
pub struct PinnedSnapshotStore {
    node: FortNode,
    cache_dir: Option<PathBuf>,
    chunk_size: usize,
    refresh_every_blocks: u64,
    /// Single-flight mutex preventing concurrent `pin_now()` stampedes (`[C-H3]`).
    pin_lock: Mutex<()>,
    state: RwLock<PinnedStoreState>,
}

#[derive(Default)]
struct PinnedStoreState {
    latest_manifest_hash: Option<[u8; 32]>,
    latest_height: u64,
    entries: HashMap<[u8; 32], Arc<PinnedSnapshotEntry>>,
    order: Vec<[u8; 32]>,
}

impl PinnedSnapshotStore {
    pub fn new(
        node: FortNode,
        cache_dir: Option<PathBuf>,
        chunk_size: usize,
        refresh_every_blocks: u64,
    ) -> Arc<Self> {
        if let Some(ref dir) = cache_dir {
            let _ = std::fs::create_dir_all(dir);
        }
        Arc::new(Self {
            node,
            cache_dir,
            chunk_size: chunk_size.clamp(4096, 2 * 1024 * 1024),
            refresh_every_blocks: refresh_every_blocks.max(1),
            pin_lock: Mutex::new(()),
            state: RwLock::new(PinnedStoreState::default()),
        })
    }

    fn is_fresh_pin(
        cur_h: u64,
        guard: &PinnedStoreState,
        refresh_every_blocks: u64,
    ) -> Option<ChunkedSnapshotManifest> {
        let mh = guard.latest_manifest_hash?;
        let entry = guard.entries.get(&mh)?;
        // Never keep an uncertified height-0 (or pre-quorum) genesis pin cached across
        // `refresh_every_blocks` once Block 1+ has finalized (`v0.8.10` Maranaia boot fix).
        if (guard.latest_height == 0 || entry.manifest.finality_cert.is_none())
            && cur_h > guard.latest_height
        {
            return None;
        }
        if cur_h < guard.latest_height.saturating_add(refresh_every_blocks) {
            return Some(entry.manifest.clone());
        }
        None
    }

    /// Returns the currently pinned manifest, refreshing from `FortNode` if stale or empty (single-flight).
    pub fn get_or_pin_latest(&self) -> Result<ChunkedSnapshotManifest> {
        let cur_h = self.node.latest_height();
        {
            let guard = self.state.read().unwrap();
            if let Some(m) = Self::is_fresh_pin(cur_h, &guard, self.refresh_every_blocks) {
                return Ok(m);
            }
        }
        let _sf = self.pin_lock.lock().unwrap();
        // Double-check after acquiring single-flight lock
        let cur_h2 = self.node.latest_height();
        {
            let guard = self.state.read().unwrap();
            if let Some(m) = Self::is_fresh_pin(cur_h2, &guard, self.refresh_every_blocks) {
                return Ok(m);
            }
        }
        self.pin_now_locked()
    }

    /// Exports, deterministically compresses, pins to disk (if configured), and indexes a fresh snapshot.
    pub fn pin_now(&self) -> Result<ChunkedSnapshotManifest> {
        let _sf = self.pin_lock.lock().unwrap();
        self.pin_now_locked()
    }

    fn pin_now_locked(&self) -> Result<ChunkedSnapshotManifest> {
        let bundle = self.node.export_sync_bundle()?;
        let ckpt = bundle.checkpoint;
        let force_v2 = std::env::var("FORT_SNAPSHOT_BINARY")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        let use_v2 = force_v2 || bundle.snapshot.notes.len() > 10_000;
        let (magic_str, raw_bytes, max_comp) = if use_v2 {
            let bin = encode_fortss02_snapshot(bundle.snapshot)?;
            ensure!(
                bin.len() <= MAX_SNAPSHOT_V2_UNCOMPRESSED_BYTES,
                "FORTSS02 snapshot exceeds MAX_SNAPSHOT_V2_UNCOMPRESSED_BYTES"
            );
            (SNAPSHOT_MAGIC_V2, bin, MAX_SNAPSHOT_V2_COMPRESSED_BYTES)
        } else {
            let raw_json = serde_json::to_vec(&bundle.snapshot)?;
            if raw_json.len() > 32 * 1024 * 1024 {
                let bin = encode_fortss02_snapshot(bundle.snapshot)?;
                ensure!(
                    bin.len() <= MAX_SNAPSHOT_V2_UNCOMPRESSED_BYTES,
                    "FORTSS02 snapshot exceeds MAX_SNAPSHOT_V2_UNCOMPRESSED_BYTES"
                );
                (SNAPSHOT_MAGIC_V2, bin, MAX_SNAPSHOT_V2_COMPRESSED_BYTES)
            } else {
                ensure!(
                    raw_json.len() <= MAX_SNAPSHOT_UNCOMPRESSED_BYTES,
                    "snapshot exceeds MAX_SNAPSHOT_UNCOMPRESSED_BYTES"
                );
                (SNAPSHOT_MAGIC, raw_json, MAX_SNAPSHOT_COMPRESSED_BYTES)
            }
        };
        let uncompressed_bytes = raw_bytes.len() as u64;
        let compressed = compress_fip108_deterministic_v1(&raw_bytes)?;
        drop(raw_bytes);
        ensure!(
            compressed.len() <= max_comp,
            "compressed snapshot ({}) exceeds limit ({max_comp})",
            compressed.len()
        );
        let (chunks_merkle_root, leaves) = fip113_merkle_root_chunks(&compressed, self.chunk_size);
        let chunk_count = leaves.len() as u32;
        let merkle_depth = merkle_depth_for_leaves(leaves.len());
        let levels = build_merkle_levels(leaves);
        let finality_cert = self.node.get_finality_certificate(ckpt.height);
        let epoch_handover_chain = self.node.collect_epoch_handover_chain();

        let mut manifest = ChunkedSnapshotManifest {
            magic: magic_str.to_string(),
            chain_id: ckpt.chain_id,
            genesis_hash: ckpt.genesis_hash,
            height: ckpt.height,
            block_hash: ckpt.block_hash,
            roots: ckpt.roots,
            manifest_hash: ckpt.manifest_hash,
            total_bytes: compressed.len() as u64,
            uncompressed_bytes,
            chunk_size: self.chunk_size as u32,
            chunk_count,
            merkle_depth,
            chunks_merkle_root,
            checkpoint: ckpt,
            finality_cert,
            epoch_handover_chain,
            manifest_sig: Vec::new(),
        };
        let pre = manifest.manifest_sig_preimage();
        manifest.manifest_sig = self
            .node
            .validator_signer()
            .sign_snapshot_manifest_preimage(&pre)?;

        let backing = if let Some(ref dir) = self.cache_dir {
            std::fs::create_dir_all(dir)?;
            let prefix = format!(
                "fortss01-{}-{}",
                manifest.height,
                hex::encode(&manifest.manifest_hash[..8])
            );
            let (tmp_path, mut tmp_file) = create_unique_file(dir, &prefix, "tmp")?;
            let mut guard = TempFileGuard::new(tmp_path.clone());
            tmp_file.write_all(&compressed)?;
            tmp_file.sync_all()?;
            drop(tmp_file);
            let final_nonce = hex::encode(random_bytes::<4>().unwrap_or([0u8; 4]));
            let final_path = dir.join(format!("{prefix}-{final_nonce}.bin"));
            std::fs::rename(&tmp_path, &final_path)?;
            guard.disarm();
            let read_file = File::open(&final_path)?;
            PinnedBacking::Disk {
                path: final_path,
                file: Mutex::new(read_file),
            }
        } else {
            PinnedBacking::Memory(compressed)
        };

        let entry = Arc::new(PinnedSnapshotEntry {
            manifest: manifest.clone(),
            levels,
            backing,
        });

        let mut guard = self.state.write().unwrap();
        let mh = manifest.manifest_hash;
        guard.latest_manifest_hash = Some(mh);
        guard.latest_height = manifest.height;
        if !guard.entries.contains_key(&mh) {
            guard.order.push(mh);
        }
        guard.entries.insert(mh, entry);
        // Keep up to 2 pinned snapshots; evicted Arc unlinks its backing file only when last reader drops!
        while guard.order.len() > 2 {
            let oldest = guard.order.remove(0);
            if Some(oldest) != guard.latest_manifest_hash {
                guard.entries.remove(&oldest);
            }
        }
        Ok(manifest)
    }

    /// Streams a `FORTSS02` content-addressed snapshot directly from `SqliteStateProvider` to
    /// `out_dir` without materializing notes, nullifiers, or historical epochs in RAM (`STORAGE-005`),
    /// and signs a `ManifestAttestation` via `ValidatorSigner` (`PQ-007`).
    pub fn export_streaming_fortss02_to_dir(
        &self,
        sqlite: &fort_state::SqliteStateProvider,
        out_dir: &Path,
    ) -> Result<(
        fort_state::StreamingSnapshotManifest,
        fort_state::ManifestAttestation,
    )> {
        std::fs::create_dir_all(out_dir)?;
        let mut chunk_idx = 0usize;
        let manifest = sqlite.export_snapshot_streaming(
            self.node.chain_id(),
            fort_state::DEFAULT_STREAM_NOTES_PER_CHUNK,
            fort_state::DEFAULT_STREAM_NULLIFIERS_PER_CHUNK,
            |desc, bytes| {
                ensure!(
                    bytes.len() as u64 == desc.byte_len
                        && sha3_256(&bytes) == desc.sha3_256,
                    "FORTSS02 streaming export chunk {chunk_idx} integrity mismatch"
                );
                let chunk_path = out_dir.join(format!(
                    "chunk-{chunk_idx:06}-{}.fortss02",
                    hex::encode(&desc.sha3_256[..8])
                ));
                std::fs::write(&chunk_path, &bytes)?;
                chunk_idx += 1;
                Ok(())
            },
        )?;
        let signer = self.node.validator_signer();
        let signature = signer.sign_snapshot_manifest_preimage(&manifest.signing_preimage())?;
        let attestation = fort_state::ManifestAttestation {
            validator: signer.address(),
            signature,
        };
        let manifest_path = out_dir.join("manifest.fortss02.json");
        std::fs::write(&manifest_path, serde_json::to_vec(&manifest)?)?;
        Ok((manifest, attestation))
    }

    pub fn get_chunk_bytes_and_proof(
        &self,
        manifest_hash: &[u8; 32],
        chunk_index: u32,
    ) -> Option<(Vec<u8>, Vec<[u8; 32]>)> {
        let entry = self.state.read().unwrap().entries.get(manifest_hash).cloned()?;
        entry.read_chunk(chunk_index)
    }
}

impl SnapshotP2pResponder for PinnedSnapshotStore {
    fn get_manifest_json(&self) -> Option<Vec<u8>> {
        let m = self.get_or_pin_latest().ok()?;
        serde_json::to_vec(&m).ok()
    }

    fn get_chunk(
        &self,
        manifest_hash: &[u8; 32],
        chunk_index: u32,
    ) -> Option<(Vec<u8>, Vec<[u8; 32]>)> {
        self.get_chunk_bytes_and_proof(manifest_hash, chunk_index)
    }
}

/// Sentry / public-seed snapshot relay cache (`[NEW-H2]`): fetches verbatim validator-signed
/// `FORTSS01` manifests + Merkle-verified chunks from upstream validators over the private VPC,
/// verifies `ChunkedSnapshotManifest::verify` and every chunk proof, and serves them verbatim
/// to joining external RPC/observer peers without ever exposing private validator keys or IPs.
pub struct CachedSnapshotRelay {
    state: RwLock<CachedRelayState>,
    refresh_lock: tokio::sync::Mutex<()>,
}

#[derive(Default)]
struct CachedRelayState {
    latest_manifest_hash: Option<[u8; 32]>,
    latest_height: u64,
    entries: HashMap<[u8; 32], Arc<CachedRelayEntry>>,
    order: Vec<[u8; 32]>,
}

struct CachedRelayEntry {
    manifest_json: Vec<u8>,
    chunks: Vec<(Vec<u8>, Vec<[u8; 32]>)>,
}

impl CachedSnapshotRelay {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            state: RwLock::new(CachedRelayState::default()),
            refresh_lock: tokio::sync::Mutex::new(()),
        })
    }

    pub fn latest_height(&self) -> u64 {
        self.state.read().unwrap().latest_height
    }

    /// Pulls and cryptographically verifies the latest validator-signed `FORTSS01` snapshot
    /// strictly from connected `PeerPlane::Validator` peers (preventing follower stalls and
    /// 64 MiB JSON padding amplification), caching the canonical serialized manifest + chunks.
    pub async fn refresh_from_p2p(
        &self,
        node: &FortNode,
        p2p: &P2pHandle,
        trusted_validators: Option<&[Address]>,
        min_quorum: usize,
    ) -> Result<Option<u64>> {
        let Ok(_guard) = self.refresh_lock.try_lock() else {
            return Ok(None);
        };
        let cur_cached_h = self.latest_height();
        // Query ONLY authenticated Validator-plane peers concurrently (never untrusted PublicFollowers!)
        let manifests = p2p.request_validator_snapshot_manifests().await;
        let mut verified_candidates: Vec<(Address, ChunkedSnapshotManifest)> = Vec::new();
        for (peer_id, raw) in manifests {
            if raw.len() > 512 * 1024 {
                tracing::warn!(
                    peer = %peer_id.to_bech32m(),
                    bytes = raw.len(),
                    "CachedSnapshotRelay rejected oversized validator FORTSS01 manifest (>512 KiB)"
                );
                continue;
            }
            match serde_json::from_slice::<ChunkedSnapshotManifest>(&raw) {
                Ok(m) => {
                    if m.height <= cur_cached_h {
                        continue;
                    }
                    let verify_res = verify_manifest_for_node(
                        node,
                        &m,
                        trusted_validators,
                        min_quorum,
                    );
                    match verify_res {
                        Ok(_verified_committee) => {
                            verified_candidates.push((peer_id, m));
                        }
                        Err(e) => {
                            tracing::warn!(
                                peer = %peer_id.to_bech32m(),
                                height = m.height,
                                "CachedSnapshotRelay rejected validator FORTSS01 manifest: {e}"
                            );
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!(
                        peer = %peer_id.to_bech32m(),
                        bytes = raw.len(),
                        "CachedSnapshotRelay failed to parse validator FORTSS01 manifest JSON: {e}"
                    );
                }
            }
        }
        // `STORAGE-008`: Sort verified candidates descending by height and fall back across
        // alternative peers (including same-height peers!) if a preferred peer fails chunk proof checks!
        verified_candidates.sort_by(|a, b| b.1.height.cmp(&a.1.height));
        let mut last_err: Option<anyhow::Error> = None;
        for (preferred_peer, manifest) in verified_candidates {
            // Re-serialize canonically so unknown fields / whitespace padding can never enter cache!
            let manifest_json = serde_json::to_vec(&manifest)?;
            let mut chunks = Vec::with_capacity(manifest.chunk_count as usize);
            let mut all_ok = true;
            for idx in 0..manifest.chunk_count {
                match p2p
                    .request_verified_snapshot_chunk_from_validators(
                        Some(preferred_peer),
                        manifest.manifest_hash,
                        idx,
                        |b, p| verify_snapshot_chunk(&manifest, idx, b, p).is_ok(),
                    )
                    .await
                {
                    Some((bytes, proof)) => {
                        // Explicit defense-in-depth verify-before-cache (`STORAGE-008`)!
                        if verify_snapshot_chunk(&manifest, idx, &bytes, &proof).is_err() {
                            all_ok = false;
                            last_err = Some(anyhow!("chunk {idx} failed verify-before-cache"));
                            break;
                        }
                        chunks.push((bytes, proof));
                    }
                    None => {
                        all_ok = false;
                        last_err = Some(anyhow!(
                            "failed to fetch verified snapshot chunk {idx} for sentry cache"
                        ));
                        break;
                    }
                }
            }
            if !all_ok {
                continue;
            }
            let height = manifest.height;
            let mh = manifest.manifest_hash;
            let entry = Arc::new(CachedRelayEntry {
                manifest_json,
                chunks,
            });
            {
                let mut st = self.state.write().unwrap();
                st.entries.insert(mh, entry);
                st.order.retain(|x| x != &mh);
                st.order.push(mh);
                // `[SYNC-02]` Retain 2 snapshots on sentry/seed hosts so external peers downloading chunks
                // across a 30s refresh boundary never see mid-download chunk eviction!
                while st.order.len() > 2 {
                    let evicted = st.order.remove(0);
                    st.entries.remove(&evicted);
                }
                st.latest_manifest_hash = Some(mh);
                st.latest_height = height;
            }
            return Ok(Some(height));
        }
        if let Some(err) = last_err {
            return Err(err);
        }
        Ok(None)
    }
}

impl SnapshotP2pResponder for CachedSnapshotRelay {
    fn get_manifest_json(&self) -> Option<Vec<u8>> {
        let st = self.state.read().unwrap();
        let mh = st.latest_manifest_hash?;
        Some(st.entries.get(&mh)?.manifest_json.clone())
    }

    fn get_chunk(
        &self,
        manifest_hash: &[u8; 32],
        chunk_index: u32,
    ) -> Option<(Vec<u8>, Vec<[u8; 32]>)> {
        let st = self.state.read().unwrap();
        let entry = st.entries.get(manifest_hash)?;
        entry.chunks.get(chunk_index as usize).cloned()
    }
}

/// Verifies a single `FORTSS01` chunk against `manifest.chunks_merkle_root` using index-bound `FIP-113` Merkle proof.
pub fn verify_snapshot_chunk(
    manifest: &ChunkedSnapshotManifest,
    chunk_index: u32,
    chunk_bytes: &[u8],
    proof_hashes: &[[u8; 32]],
) -> Result<()> {
    ensure!(
        chunk_index < manifest.chunk_count,
        "chunk_index {chunk_index} >= chunk_count {}",
        manifest.chunk_count
    );
    let expected_len = if chunk_index + 1 == manifest.chunk_count {
        let rem = manifest.total_bytes % (manifest.chunk_size as u64);
        if rem == 0 {
            manifest.chunk_size as usize
        } else {
            rem as usize
        }
    } else {
        manifest.chunk_size as usize
    };
    ensure!(
        chunk_bytes.len() == expected_len,
        "chunk {chunk_index} byte length {} != expected {expected_len}",
        chunk_bytes.len()
    );
    let steps = proof_steps_from_hashes(chunk_index, proof_hashes);
    ensure!(
        verify_fip113_chunk_proof(
            chunk_index,
            chunk_bytes,
            &steps,
            Some(manifest.merkle_depth as usize),
            &manifest.chunks_merkle_root,
        ),
        "FIP-113 Merkle chunk proof failed for snapshot chunk {chunk_index}"
    );
    Ok(())
}

/// Cold-syncs a node directly over the encrypted `ML-KEM-768` P2P mesh using `FORTSS01` chunked snapshots
/// and disk staging (ZERO AWS/S3 required!). Queries all connected peers, selects the highest verified
/// manifest above local height, and falls back across healthy peers on chunk failure (`[C-C2]`, `[C-H2]`).
pub async fn sync_chunked_snapshot_from_p2p(
    node: &FortNode,
    p2p: &P2pHandle,
    trusted_validators: Option<&[Address]>,
    min_quorum: usize,
    staging_dir: Option<&Path>,
) -> Result<ChunkedSnapshotManifest> {
    let raw_manifests = p2p.request_all_snapshot_manifests().await;
    let mut best: Option<(Address, ChunkedSnapshotManifest)> = None;
    let mut reject_reasons: Vec<String> = Vec::new();
    for (peer_id, manifest_bytes) in raw_manifests {
        // `[SYNC-02]` Cap P2P manifest JSON at 512 KiB before parsing (matching `CachedSnapshotRelay`)!
        if manifest_bytes.len() > 512 * 1024 {
            let reason = format!(
                "{}: oversized manifest JSON ({} bytes > 512 KiB)",
                peer_id.to_bech32m(),
                manifest_bytes.len()
            );
            tracing::warn!("FORTSS01 manifest rejected from {reason}");
            reject_reasons.push(reason);
            continue;
        }
        let m = match serde_json::from_slice::<ChunkedSnapshotManifest>(&manifest_bytes) {
            Ok(m) => m,
            Err(e) => {
                let reason = format!("{}: invalid manifest JSON ({e})", peer_id.to_bech32m());
                tracing::warn!("FORTSS01 manifest rejected from {reason}");
                reject_reasons.push(reason);
                continue;
            }
        };
        if let Err(e) = verify_manifest_for_node(node, &m, trusted_validators, min_quorum) {
            let reason = format!(
                "{}: manifest height={} verify failed ({e})",
                peer_id.to_bech32m(),
                m.height
            );
            tracing::warn!("FORTSS01 manifest rejected from {reason}");
            reject_reasons.push(reason);
            continue;
        }
        if best.as_ref().map(|(_, cur)| m.height > cur.height).unwrap_or(true) {
            best = Some((peer_id, m));
        }
    }
    let (primary_peer, manifest) = best.ok_or_else(|| {
        if reject_reasons.is_empty() {
            anyhow!("no connected P2P peer served a verified FORTSS01 snapshot manifest")
        } else {
            anyhow!(
                "no connected P2P peer served a verified FORTSS01 snapshot manifest (rejections: {})",
                reject_reasons.join("; ")
            )
        }
    })?;
    let verified_target_seats =
        verify_manifest_for_node(node, &manifest, trusted_validators, min_quorum)?;
    ensure!(
        manifest.height > node.latest_height(),
        "remote snapshot height {} does not advance beyond local height {}",
        manifest.height,
        node.latest_height()
    );

    // Fetch & Merkle-verify chunks in parallel waves of 4 with automatic multi-peer fallback + RAII cleanup!
    let mut staged_guard: Option<TempFileGuard> = None;
    let mut staged_path: Option<PathBuf> = None;
    let mut mem_buf: Vec<u8> = Vec::new();
    let mut disk_file: Option<File> = if let Some(dir) = staging_dir {
        std::fs::create_dir_all(dir)?;
        let prefix = format!(
            "staging-{}-{}",
            manifest.height,
            hex::encode(&manifest.manifest_hash[..8])
        );
        let (p, f) = create_unique_file(dir, &prefix, "fortss01")?;
        staged_guard = Some(TempFileGuard::new(p.clone()));
        staged_path = Some(p);
        Some(f)
    } else {
        mem_buf.reserve(manifest.total_bytes as usize);
        None
    };

    let chunk_count = manifest.chunk_count;
    let mut idx = 0u32;
    while idx < chunk_count {
        let wave_end = (idx + 8).min(chunk_count);
        let futs = (idx..wave_end).map(|ci| {
            let p2p_c = p2p.clone();
            let manifest_c = manifest.clone();
            async move {
                let res = p2p_c
                    .request_verified_snapshot_chunk(
                        Some(primary_peer),
                        manifest_c.manifest_hash,
                        ci,
                        |bytes, proof| verify_snapshot_chunk(&manifest_c, ci, bytes, proof).is_ok(),
                    )
                    .await;
                (ci, res)
            }
        });
        let wave_res = join_all(futs).await;
        for (ci, maybe_chunk) in wave_res {
            let (chunk_bytes, proof_hashes) = maybe_chunk
                .ok_or_else(|| anyhow!("failed to fetch verified snapshot chunk {ci} over P2P"))?;
            verify_snapshot_chunk(&manifest, ci, &chunk_bytes, &proof_hashes)?;
            if let Some(ref mut f) = disk_file {
                f.write_all(&chunk_bytes)?;
            } else {
                mem_buf.extend_from_slice(&chunk_bytes);
            }
        }
        idx = wave_end;
    }

    let compressed = if let Some(ref p) = staged_path {
        drop(disk_file);
        std::fs::read(p)?
    } else {
        mem_buf
    };
    drop(staged_guard);
    ensure!(
        compressed.len() as u64 == manifest.total_bytes,
        "reassembled snapshot length {} != manifest {}",
        compressed.len(),
        manifest.total_bytes
    );

    let node_clone = node.clone();
    let manifest_clone = manifest.clone();
    let expected_uncomp = manifest.uncompressed_bytes;
    let magic_clone = manifest.magic.clone();
    let cert_opt = manifest.finality_cert.clone();
    let handover_chain = manifest.epoch_handover_chain.clone();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let snapshot = decode_snapshot_payload(&magic_clone, &compressed, expected_uncomp)?;
        drop(compressed);
        verify_decoded_snapshot_committee_binding(
            &node_clone,
            &manifest_clone,
            &snapshot,
            verified_target_seats.as_deref(),
            min_quorum,
        )?;
        let verified_addrs: Option<Vec<Address>> = verified_target_seats
            .as_ref()
            .map(|seats| seats.iter().map(|s| s.validator).collect());
        node_clone.hydrate_from_verified_snapshot_with_committee(
            snapshot,
            manifest_clone.checkpoint,
            verified_addrs.as_deref(),
        )?;
        if !handover_chain.is_empty() {
            node_clone.hydrate_epoch_handover_chain(handover_chain);
        }
        if let Some(cert) = cert_opt {
            // `STORAGE-005`: Never silently discard certificate recording failures!
            record_sync_certificate(&node_clone, cert)?;
        }
        Ok(())
    })
    .await
    .map_err(|e| anyhow!("snapshot hydrate task panicked: {e}"))??;
    Ok(manifest)
}

/// Cold-syncs a node over HTTP or TLS 1.3 HTTPS (`STORAGE-010`) using `GET /sync/snapshot/manifest`
/// and per-chunk `GET /sync/snapshot/chunk/{manifest_hex}/{idx}` with multi-peer selection & fallback.
pub async fn sync_chunked_snapshot_from_http(
    node: &FortNode,
    peer_urls: &[String],
    trusted_validators: Option<&[Address]>,
    min_quorum: usize,
    staging_dir: Option<&Path>,
) -> Result<ChunkedSnapshotManifest> {
    ensure!(!peer_urls.is_empty(), "no HTTP/HTTPS sync peers configured");

    // Query all peers over `sync::send_sync_http_request` (supports both `http://` and TLS 1.3 `https://`)
    // and pick the highest verified ChunkedSnapshotManifest (`[C-H2]`, `STORAGE-010`).
    let mut chosen: Option<(String, ChunkedSnapshotManifest)> = None;
    for base in peer_urls {
        let url = format!("{}/sync/snapshot/manifest", base.trim_end_matches('/'));
        if let Ok(Ok(resp)) = tokio::time::timeout(
            PER_CHUNK_HTTP_TIMEOUT,
            crate::sync::send_sync_http_request(http::Method::GET, &url, None, None),
        )
        .await
        {
            if !resp.status().is_success() {
                continue;
            }
            use http_body_util::BodyExt;
            if let Ok(Ok(col)) = tokio::time::timeout(
                PER_CHUNK_HTTP_TIMEOUT,
                http_body_util::Limited::new(resp.into_body(), 1024 * 1024).collect(),
            )
            .await
            {
                if let Ok(m) = serde_json::from_slice::<ChunkedSnapshotManifest>(&col.to_bytes()) {
                    if verify_manifest_for_node(node, &m, trusted_validators, min_quorum).is_ok()
                        && chosen.as_ref().map(|(_, cur)| m.height > cur.height).unwrap_or(true)
                    {
                        chosen = Some((base.clone(), m));
                    }
                }
            }
        }
    }
    let (primary_base, manifest) =
        chosen.ok_or_else(|| anyhow!("no HTTP/HTTPS peer served a verified FORTSS01 snapshot manifest"))?;
    let verified_target_seats =
        verify_manifest_for_node(node, &manifest, trusted_validators, min_quorum)?;
    ensure!(
        manifest.height > node.latest_height(),
        "remote HTTP snapshot height {} does not advance beyond local height {}",
        manifest.height,
        node.latest_height()
    );
    let mh_hex = hex::encode(manifest.manifest_hash);
    // [C-M3] Chunk JSON hex-encodes `chunk_bytes` (2x), so size limit scales with `2 * chunk_size + 64 KiB`!
    let chunk_body_limit = (manifest.chunk_size as usize)
        .saturating_mul(2)
        .saturating_add(64 * 1024);

    let mut ordered_peers: Vec<&String> = vec![&primary_base];
    for p in peer_urls {
        if p != &primary_base {
            ordered_peers.push(p);
        }
    }

    let mut staged_guard: Option<TempFileGuard> = None;
    let mut staged_path: Option<PathBuf> = None;
    let mut mem_buf: Vec<u8> = Vec::new();
    let mut disk_file: Option<File> = if let Some(dir) = staging_dir {
        std::fs::create_dir_all(dir)?;
        let prefix = format!("staging-{}-{}", manifest.height, &mh_hex[..16]);
        let (p, f) = create_unique_file(dir, &prefix, "fortss01")?;
        staged_guard = Some(TempFileGuard::new(p.clone()));
        staged_path = Some(p);
        Some(f)
    } else {
        mem_buf.reserve(manifest.total_bytes as usize);
        None
    };

    for ci in 0..manifest.chunk_count {
        let mut fetched_chunk: Option<Vec<u8>> = None;
        for base in &ordered_peers {
            let url = format!("{}/sync/snapshot/chunk/{mh_hex}/{ci}", base.trim_end_matches('/'));
            let Ok(Ok(resp)) = tokio::time::timeout(
                PER_CHUNK_HTTP_TIMEOUT,
                crate::sync::send_sync_http_request(http::Method::GET, &url, None, None),
            )
            .await
            else {
                continue;
            };
            if !resp.status().is_success() {
                continue;
            }
            use http_body_util::BodyExt;
            let Ok(Ok(col)) = tokio::time::timeout(
                PER_CHUNK_HTTP_TIMEOUT,
                http_body_util::Limited::new(resp.into_body(), chunk_body_limit).collect(),
            )
            .await
            else {
                continue;
            };
            let Ok(payload) = serde_json::from_slice::<SnapshotChunkPayload>(&col.to_bytes()) else {
                continue;
            };
            let Ok(chunk_bytes) = hex::decode(&payload.chunk_hex) else {
                continue;
            };
            if verify_snapshot_chunk(&manifest, ci, &chunk_bytes, &payload.proof_hashes).is_ok() {
                fetched_chunk = Some(chunk_bytes);
                break;
            }
        }
        let chunk_bytes = fetched_chunk
            .ok_or_else(|| anyhow!("no HTTP/HTTPS peer served valid FORTSS01 snapshot chunk {ci}"))?;
        if let Some(ref mut f) = disk_file {
            f.write_all(&chunk_bytes)?;
        } else {
            mem_buf.extend_from_slice(&chunk_bytes);
        }
    }

    let compressed = if let Some(ref p) = staged_path {
        drop(disk_file);
        std::fs::read(p)?
    } else {
        mem_buf
    };
    drop(staged_guard);
    ensure!(
        compressed.len() as u64 == manifest.total_bytes,
        "reassembled HTTP snapshot length {} != manifest {}",
        compressed.len(),
        manifest.total_bytes
    );
    let node_clone = node.clone();
    let manifest_clone = manifest.clone();
    let expected_uncomp = manifest.uncompressed_bytes;
    let magic_clone = manifest.magic.clone();
    let cert_opt = manifest.finality_cert.clone();
    let handover_chain = manifest.epoch_handover_chain.clone();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let snapshot = decode_snapshot_payload(&magic_clone, &compressed, expected_uncomp)?;
        drop(compressed);
        verify_decoded_snapshot_committee_binding(
            &node_clone,
            &manifest_clone,
            &snapshot,
            verified_target_seats.as_deref(),
            min_quorum,
        )?;
        let verified_addrs: Option<Vec<Address>> = verified_target_seats
            .as_ref()
            .map(|seats| seats.iter().map(|s| s.validator).collect());
        node_clone.hydrate_from_verified_snapshot_with_committee(
            snapshot,
            manifest_clone.checkpoint,
            verified_addrs.as_deref(),
        )?;
        if !handover_chain.is_empty() {
            node_clone.hydrate_epoch_handover_chain(handover_chain);
        }
        if let Some(cert) = cert_opt {
            // `STORAGE-005`: Propagate certificate persistence errors instead of swallowing them!
            record_sync_certificate(&node_clone, cert)?;
        }
        Ok(())
    })
    .await
    .map_err(|e| anyhow!("HTTP snapshot hydrate task panicked: {e}"))??;
    Ok(manifest)
}

#[cfg(test)]
pub(crate) fn verify_epoch_handover_chain_weighted(
    expected_chain_id: u64,
    expected_genesis: [u8; 32],
    manifest_height: u64,
    chain: &[EpochHandoverLink],
    anchor_validators: Option<&[Address]>,
    anchor_seats: Option<&[crate::committee::WeightedSeat]>,
) -> Result<Vec<crate::committee::WeightedSeat>> {
    verify_epoch_handover_chain_weighted_with_excluded(
        expected_chain_id,
        expected_genesis,
        manifest_height,
        chain,
        anchor_validators,
        anchor_seats,
        &[],
    )
    .map(|(seats, _)| seats)
}

/// Verifies a contiguous `EpochHandoverLink` chain (`STORAGE-003` & `STORAGE-004`), enforcing:
/// - Strict contiguous epoch progression (`link.epoch == prev_epoch + 1`),
/// - Monotonic accumulation & exclusion of `excluded_validators` on every link (never counting
///   equivocator weight while keeping immutable epoch denominator `D(e)`),
/// - Exact `> 2/3` weighted supermajority per link,
/// - Cryptographic binding of each link's `next_committee` into `finality_cert.roots.state_root`.
/// Returns `(terminal_target_seats, cumulative_excluded_validators)`.
pub(crate) fn verify_epoch_handover_chain_weighted_with_excluded(
    expected_chain_id: u64,
    expected_genesis: [u8; 32],
    manifest_height: u64,
    chain: &[EpochHandoverLink],
    anchor_validators: Option<&[Address]>,
    anchor_seats: Option<&[crate::committee::WeightedSeat]>,
    initial_excluded: &[Address],
) -> Result<(Vec<crate::committee::WeightedSeat>, Vec<Address>)> {
    ensure!(
        !chain.is_empty() && chain.len() <= 4096,
        "STORAGE-004: invalid epoch handover chain length {}",
        chain.len()
    );
    let mut prev_epoch: Option<u64> = None;
    let mut prev_height: u64 = 0;
    let mut current_seats: Vec<crate::committee::WeightedSeat> = Vec::new();
    let mut cumulative_excluded: std::collections::HashSet<Address> =
        initial_excluded.iter().copied().collect();
    let local_anchor_seats = anchor_seats.filter(|s| !s.is_empty());
    let mut saw_local_anchor_seats = local_anchor_seats.is_none();
    for (idx, link) in chain.iter().enumerate() {
        ensure!(
            !link.prev_committee.is_empty() && !link.next_committee.is_empty(),
            "STORAGE-004: epoch handover link {} has empty committee",
            idx
        );
        ensure!(
            link.known_note_roots.len() <= 4096 && link.historical_epoch_digests.len() <= 65_536,
            "STORAGE-004: epoch handover link {} state commitment witness exceeds bounds",
            idx
        );
        ensure!(
            link.settlement_height > prev_height && link.settlement_height <= manifest_height,
            "STORAGE-004: epoch handover link {} invalid settlement_height {} (prev {}, manifest {})",
            idx,
            link.settlement_height,
            prev_height,
            manifest_height
        );
        if let Some(pe) = prev_epoch {
            ensure!(
                link.epoch == pe.saturating_add(1),
                "STORAGE-003: epoch handover link {} non-contiguous epoch progression ({} -> {})",
                idx,
                pe,
                link.epoch
            );
            ensure!(
                link.prev_committee == current_seats,
                "STORAGE-004: epoch handover link {} prev_committee diverged from prior next_committee",
                idx
            );
        } else if let Some(seats) = local_anchor_seats {
            if link.prev_committee == seats {
                saw_local_anchor_seats = true;
            } else {
                // Allow a full genesis-anchored chain when catching up from an earlier epoch,
                // provided it starts from equal bootstrap weight=1 genesis seats and passes
                // through `seats` along the verified progression (`STORAGE-004`).
                let tv = anchor_validators.filter(|v| !v.is_empty()).ok_or_else(|| {
                    anyhow!(
                        "STORAGE-004: epoch handover link 0 prev_committee diverged from local anchor seats without genesis roster"
                    )
                })?;
                let tv_set: std::collections::HashSet<Address> = tv.iter().copied().collect();
                let prev_set: std::collections::HashSet<Address> =
                    link.prev_committee.iter().map(|s| s.validator).collect();
                ensure!(
                    link.prev_committee.iter().all(|s| s.weight == 1)
                        && prev_set.len() == link.prev_committee.len()
                        && prev_set == tv_set,
                    "STORAGE-004: epoch handover link 0 prev_committee diverged from local anchor seats and equal-weight genesis roster"
                );
            }
        } else if let Some(tv) = anchor_validators.filter(|v| !v.is_empty()) {
            let tv_set: std::collections::HashSet<Address> = tv.iter().copied().collect();
            let prev_set: std::collections::HashSet<Address> =
                link.prev_committee.iter().map(|s| s.validator).collect();
            ensure!(
                link.prev_committee.iter().all(|s| s.weight == 1)
                    && prev_set.len() == link.prev_committee.len()
                    && prev_set == tv_set,
                "STORAGE-004: epoch handover link 0 prev_committee must match full equal-weight (weight == 1) genesis roster"
            );
        } else {
            bail!(
                "STORAGE-004: cannot verify epoch handover chain without non-empty anchor committee or trusted_validators"
            );
        }
        if let Some(seats) = local_anchor_seats {
            if link.prev_committee == seats || link.next_committee == seats {
                saw_local_anchor_seats = true;
            }
        }
        ensure!(
            link.finality_cert.height == link.settlement_height,
            "STORAGE-004: epoch handover link {} cert height {} != settlement_height {}",
            idx,
            link.finality_cert.height,
            link.settlement_height
        );
        // Cryptographically bind `link.next_committee` (and `prev_committee` if populated) to
        // `link.finality_cert.roots.state_root` via `ChainMeta::execution_params_commitment` (`STORAGE-004`).
        let active_snap = link
            .chain_meta_ext
            .active_committee
            .as_ref()
            .ok_or_else(|| {
                anyhow!(
                    "STORAGE-004: epoch handover link {} missing committed ChainMetaExt.active_committee",
                    idx
                )
            })?;
        ensure!(
            active_snap.epoch == link.epoch,
            "STORAGE-004: epoch handover link {} epoch {} != ChainMetaExt.active_committee.epoch {}",
            idx,
            link.epoch,
            active_snap.epoch
        );
        let committed_next = crate::committee::SelectedCommittee::seats_from_persisted(active_snap);
        ensure!(
            committed_next == link.next_committee,
            "STORAGE-004: epoch handover link {} next_committee does not match committed ChainMetaExt.active_committee",
            idx
        );
        if let Some(ref prev_snap) = link.chain_meta_ext.prev_committee {
            let committed_prev = crate::committee::SelectedCommittee::seats_from_persisted(prev_snap);
            ensure!(
                committed_prev == link.prev_committee,
                "STORAGE-004: epoch handover link {} prev_committee does not match committed ChainMetaExt.prev_committee",
                idx
            );
        }
        let known_deque: std::collections::VecDeque<[u8; 32]> =
            link.known_note_roots.iter().copied().collect();
        let mut hist_map: std::collections::BTreeMap<u64, ([u8; 32], [u8; 32])> =
            std::collections::BTreeMap::new();
        for &(ep, root, digest) in &link.historical_epoch_digests {
            ensure!(
                hist_map.insert(ep, (root, digest)).is_none(),
                "STORAGE-004: epoch handover link {} duplicate historical epoch {}",
                idx,
                ep
            );
        }
        ensure!(
            link.chain_meta.active_protocol_version >= fort_state::STATE_ROOT_V2_PROTOCOL_VERSION
                || !link.chain_meta_ext.is_empty(),
            "STORAGE-004: epoch handover link {} lacks V2/ChainMetaExt commitment",
            idx
        );
        let chain_meta_root = link.chain_meta.execution_params_commitment(
            &known_deque,
            &hist_map,
            &link.chain_meta_ext,
        );
        let expected_state_root = fort_state::fold_chain_meta_into_state_root(
            link.pre_chain_meta_state_root,
            Some(chain_meta_root),
        );
        ensure!(
            expected_state_root == link.finality_cert.roots.state_root,
            "STORAGE-004: epoch handover link {} next_committee is not cryptographically bound to finality_cert.roots.state_root",
            idx
        );
        // `STORAGE-003`: Accumulate excluded equivocators from this link's committed ChainMeta
        // and refuse to count any excluded validator's attestation weight while keeping immutable D(e)!
        for &ex in &link.chain_meta.excluded_validators {
            cumulative_excluded.insert(ex);
        }
        let roster_addrs: Vec<Address> = link
            .prev_committee
            .iter()
            .filter(|s| !cumulative_excluded.contains(&s.validator))
            .map(|s| s.validator)
            .collect();
        let min_distinct_signers = if link.prev_committee.iter().all(|s| s.weight == 1) {
            crate::upgrade::strict_bft_quorum(link.prev_committee.len())
        } else {
            1
        };
        link.finality_cert
            .check_quorum(
                expected_chain_id,
                expected_genesis,
                Some(&roster_addrs),
                min_distinct_signers,
            )
            .map_err(|r| anyhow!("STORAGE-004: epoch handover link {} invalid finality_cert: {r}", idx))?;
        let total_weight: u128 = link
            .prev_committee
            .iter()
            .map(|s| u128::from(s.weight))
            .sum();
        let weight_by_val: std::collections::HashMap<Address, u128> = link
            .prev_committee
            .iter()
            .filter(|s| s.weight > 0 && !cumulative_excluded.contains(&s.validator))
            .map(|s| (s.validator, u128::from(s.weight)))
            .collect();
        let mut seen = std::collections::HashSet::new();
        let mut signed_weight: u128 = 0;
        for att in &link.finality_cert.attestations {
            if cumulative_excluded.contains(&att.validator) {
                continue;
            }
            if seen.insert(att.validator) {
                if let Some(&w) = weight_by_val.get(&att.validator) {
                    signed_weight = signed_weight.saturating_add(w);
                }
            }
        }
        ensure!(
            crate::committee::has_weighted_supermajority(signed_weight, total_weight),
            "STORAGE-004: epoch handover link {} insufficient weighted quorum ({signed_weight}/{total_weight})",
            idx
        );
        prev_epoch = Some(link.epoch);
        prev_height = link.settlement_height;
        current_seats = link.next_committee.clone();
    }
    ensure!(
        saw_local_anchor_seats,
        "STORAGE-004: epoch handover chain never passed through local anchor committee seats"
    );
    Ok((current_seats, cumulative_excluded.into_iter().collect()))
}

/// `STORAGE-003`: Verifies that the decoded snapshot's committed `chain_meta_ext.active_committee`
/// and `meta.excluded_validators` cryptographically bind to the verified terminal handover
/// committee (blocking retired-committee long-range snapshot forgery and excluded-equivocator
/// snapshot signing).
fn verify_decoded_snapshot_committee_binding(
    node: &FortNode,
    manifest: &ChunkedSnapshotManifest,
    snapshot: &fort_state::FullStateSnapshot,
    verified_target_seats: Option<&[crate::committee::WeightedSeat]>,
    min_quorum: usize,
) -> Result<()> {
    let snap_excluded: std::collections::HashSet<Address> =
        snapshot.meta.excluded_validators.iter().copied().collect();
    ensure!(
        !snap_excluded.contains(&manifest.checkpoint.validator),
        "STORAGE-003: snapshot checkpoint signer {} is listed in snapshot.meta.excluded_validators",
        manifest.checkpoint.validator.to_bech32m()
    );
    if let Some(target_seats) = verified_target_seats {
        // When a handover chain verified `target_seats`, the decoded snapshot MUST commit that
        // exact active committee (blocking retired-committee long-range forgery!).
        let snap_comm = snapshot
            .chain_meta_ext
            .active_committee
            .as_ref()
            .ok_or_else(|| {
                anyhow!(
                    "STORAGE-003: rotated snapshot at height {} missing ChainMetaExt.active_committee",
                    snapshot.meta.height
                )
            })?;
        let committed_seats = crate::committee::SelectedCommittee::seats_from_persisted(snap_comm);
        ensure!(
            committed_seats == target_seats,
            "STORAGE-003: snapshot ChainMetaExt.active_committee does not match verified terminal handover target_seats"
        );
        // Re-verify manifest quorum excluding any additional equivocators committed inside the snapshot itself.
        let mut combined_excluded = node.excluded_validators();
        for &ex in &snapshot.meta.excluded_validators {
            if !combined_excluded.contains(&ex) {
                combined_excluded.push(ex);
            }
        }
        manifest.verify_with_weighted_committee(
            node.chain_id(),
            node.genesis_hash(),
            target_seats,
            &combined_excluded,
            min_quorum,
        )?;
    } else if let Some(ref snap_comm) = snapshot.chain_meta_ext.active_committee {
        // No handover chain supplied: reject any non-bootstrap rotated snapshot whose committed
        // active committee diverges from this node's current local active committee!
        if !snap_comm.is_bootstrap_committee && !snap_comm.seats.is_empty() {
            let committed_seats =
                crate::committee::SelectedCommittee::seats_from_persisted(snap_comm);
            let local_sel = node.selected_weighted_committee();
            ensure!(
                !local_sel.is_bootstrap_committee && local_sel.seats == committed_seats,
                "STORAGE-003: snapshot commits rotated active_committee without verified contiguous epoch_handover_chain"
            );
        }
    }
    Ok(())
}

/// Unified manifest verification helper dispatching to weighted active-committee quorum
/// (honoring `excluded_validators` & V13/V14 weights) whenever weighted BFT is active (`STORAGE-005/010`).
/// Returns `Ok(Some(verified_target_seats))` when verified via an authenticated `epoch_handover_chain`.
fn verify_manifest_for_node(
    node: &FortNode,
    manifest: &ChunkedSnapshotManifest,
    trusted_validators: Option<&[Address]>,
    min_quorum: usize,
) -> Result<Option<Vec<crate::committee::WeightedSeat>>> {
    let excluded = node.excluded_validators();
    let params = node.active_protocol_params(manifest.height);
    if !manifest.epoch_handover_chain.is_empty() {
        let sel = node.selected_weighted_committee();
        let anchor_seats = if (!sel.frozen_fallback || !sel.is_bootstrap_committee) && !sel.seats.is_empty() {
            Some(sel.seats.as_slice())
        } else {
            None
        };
        let (target_seats, chain_excluded) = verify_epoch_handover_chain_weighted_with_excluded(
            node.chain_id(),
            node.genesis_hash(),
            manifest.height,
            &manifest.epoch_handover_chain,
            trusted_validators,
            anchor_seats,
            &excluded,
        )?;
        manifest.verify_with_weighted_committee(
            node.chain_id(),
            node.genesis_hash(),
            &target_seats,
            &chain_excluded,
            min_quorum,
        )?;
        return Ok(Some(target_seats));
    }
    if params.enable_weighted_bft_committee() {
        let sel = node.selected_weighted_committee();
        // CONSENSUS-003: Post-handover frozen committees (`!sel.is_bootstrap_committee`) are STILL
        // genuine weighted committees and must NOT fall back to bootstrap `trusted_validators`!
        if (!sel.frozen_fallback || !sel.is_bootstrap_committee) && !sel.seats.is_empty() {
            manifest.verify_with_weighted_committee(
                node.chain_id(),
                node.genesis_hash(),
                &sel.seats,
                &excluded,
                min_quorum,
            )?;
            return Ok(None);
        }
        if let Some(tv) = trusted_validators.filter(|v| !v.is_empty()) {
            let equal_seats: Vec<crate::committee::WeightedSeat> = tv
                .iter()
                .map(|&validator| crate::committee::WeightedSeat {
                    validator,
                    operator_id: validator.0,
                    weight: 1,
                })
                .collect();
            manifest.verify_with_weighted_committee(
                node.chain_id(),
                node.genesis_hash(),
                &equal_seats,
                &excluded,
                min_quorum,
            )?;
            return Ok(None);
        }
    }
    let filtered_tv: Option<Vec<Address>> = trusted_validators.map(|tv| {
        tv.iter()
            .copied()
            .filter(|a| !excluded.contains(a))
            .collect()
    });
    manifest.verify(
        node.chain_id(),
        node.genesis_hash(),
        filtered_tv.as_deref(),
        min_quorum,
    )?;
    Ok(None)
}

/// Verifies a `fort_state::StreamingSnapshotManifest` against the active weighted BFT committee
/// (`STORAGE-004`, `STORAGE-005`, `STORAGE-008`, `STORAGE-010`) BEFORE fetching or caching any streaming chunks!
pub fn verify_streaming_snapshot_manifest_for_node(
    node: &FortNode,
    manifest: &fort_state::StreamingSnapshotManifest,
    committee: &[fort_state::WeightedCommitteeMember],
    attestations: &[fort_state::ManifestAttestation],
) -> Result<u128> {
    ensure!(
        manifest.chain_id == node.chain_id(),
        "streaming snapshot manifest chain_id mismatch"
    );
    let requires_pinned_roster = matches!(
        node.chain_id(),
        fort_state::treasury::MAINNET_CHAIN_ID | crate::FINAL_TESTNET_CHAIN_ID | 4080
    );
    if requires_pinned_roster {
        ensure!(
            !committee.is_empty(),
            "streaming snapshot verify on public chain {} requires non-empty active committee (STORAGE-004)",
            node.chain_id()
        );
    }
    ensure!(
        !committee.is_empty(),
        "cannot verify streaming snapshot manifest with empty active committee"
    );
    let cur_h = node.latest_height();
    if cur_h > 0 {
        ensure!(
            manifest.height > cur_h,
            "streaming snapshot height {} does not advance beyond local height {cur_h}",
            manifest.height
        );
    }
    let excluded = node.excluded_validators();
    fort_state::verify_manifest_quorum_weighted(manifest, attestations, committee, &excluded)
}

/// Hydrates a `SqliteStateProvider` node atomically from a quorum-verified streaming `FORTSS02`
/// snapshot (`STORAGE-003`, `STORAGE-005`, `STORAGE-010`): verifies weighted committee quorum on
/// the manifest FIRST, then streams each verified chunk directly to an ephemeral staging directory
/// on disk (validating SHA3-256 & byte-length cap per chunk BEFORE writing so RAM usage stays O(1)
/// chunk regardless of snapshot size!) and commits state + `last_bft_qc_statement_hash` in ONE
/// atomic SQLite transaction!
pub fn hydrate_node_from_verified_streaming_fortss02<F>(
    node: &FortNode,
    sqlite: &fort_state::SqliteStateProvider,
    manifest: &fort_state::StreamingSnapshotManifest,
    committee: &[fort_state::WeightedCommitteeMember],
    attestations: &[fort_state::ManifestAttestation],
    checkpoint_for_qc: Option<&StateCheckpoint>,
    mut fetch_chunk: F,
) -> Result<StateRoots>
where
    F: FnMut(usize, &fort_state::SnapshotChunkDescriptor) -> Result<Vec<u8>>,
{
    verify_streaming_snapshot_manifest_for_node(node, manifest, committee, attestations)?;
    let excluded = node.excluded_validators();
    fort_state::verify_manifest_quorum_weighted(manifest, attestations, committee, &excluded)?;

    // STORAGE-003: Stream verified chunks to a unique temporary staging directory on disk instead
    // of buffering every chunk into an unbounded in-memory `BTreeMap`!
    struct TempDirGuard(PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let uniq = format!(
        "fort-fortss02-stream-{}-{}-{}",
        manifest.height,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    let stage_dir = std::env::temp_dir().join(uniq);
    std::fs::create_dir_all(&stage_dir)?;
    let _dir_guard = TempDirGuard(stage_dir.clone());

    for (idx, desc) in manifest.chunks.iter().enumerate() {
        let bytes = fetch_chunk(idx, desc)?;
        ensure!(
            bytes.len() as u64 == desc.byte_len
                && bytes.len() <= fort_state::MAX_STREAM_CHUNK_BYTES,
            "STORAGE-003: FORTSS02 chunk {idx} length {} violates descriptor ({}) or hard cap",
            bytes.len(),
            desc.byte_len
        );
        ensure!(
            sha3_256(&bytes) == desc.sha3_256,
            "STORAGE-003: FORTSS02 chunk {idx} SHA3-256 mismatch"
        );
        let chunk_path = stage_dir.join(format!("chunk-{idx:08}.bin"));
        std::fs::write(&chunk_path, &bytes)?;
    }
    let hydrated_qc_stmt_hash = match checkpoint_for_qc {
        Some(ckpt) => {
            let ckpt_authorized = committee
                .iter()
                .any(|m| m.address == ckpt.validator && m.pubkey == ckpt.pubkey && m.weight > 0)
                && !excluded.contains(&ckpt.validator);
            ensure!(
                ckpt_authorized
                    && ckpt.chain_id == node.chain_id()
                    && ckpt.genesis_hash == node.genesis_hash()
                    && ckpt.height == manifest.height
                    && ckpt.block_hash == manifest.block_hash
                    && ckpt.manifest_hash == manifest.state_manifest_hash
                    && ckpt.roots == manifest.roots
                    && ckpt.verify(node.chain_id(), node.genesis_hash()),
                "STORAGE-003: FORTSS02 checkpoint_for_qc failed authenticity, committee signer, or manifest binding check"
            );
            if ckpt.protocol_version >= crate::upgrade::PROTOCOL_VERSION_V10_BFT && ckpt.height > 0 {
                Some(crate::bft::QuorumCertificate::statement_hash_from_checkpoint(ckpt))
            } else {
                None
            }
        }
        None => None,
    };
    sqlite.import_snapshot_streaming_verified_with_qc_hash(
        manifest,
        hydrated_qc_stmt_hash,
        |idx, _desc| {
            let chunk_path = stage_dir.join(format!("chunk-{idx:08}.bin"));
            std::fs::read(&chunk_path)
                .map_err(|e| anyhow!("missing staged FORTSS02 chunk {idx} on disk: {e}"))
        },
    )
}

/// Backfills verified historical blocks (`FORTAR01`) AND `FinalityCertificate`s for `1..=tip_height`
/// directly from connected `ML-KEM-768` P2P peers with ZERO S3 configuration!
/// Walks backwards from `tip_height` down to `1` in bounded 32-block waves verifying exact
/// `block_hash == expected_hash` with multi-peer fallback (`[C-H1]`).
pub async fn backfill_history_and_certs_from_p2p(
    node: &FortNode,
    p2p: &P2pHandle,
    tip_height: u64,
    tip_block_hash: [u8; 32],
) -> Result<(usize, usize)> {
    if tip_height == 0 {
        return Ok((0, 0));
    }
    const BACKFILL_WAVE_SIZE: usize = 32;
    let mut cursor_h = tip_height;
    let mut expected_hash = tip_block_hash;
    let mut fetched_blocks = 0usize;

    while cursor_h >= 1 {
        // Fast-path: if `cursor_h` is already persisted locally and matches the verified reverse
        // hash-chain link `expected_hash`, walk local history directly without redundant P2P
        // requests or EFS SQLite re-writes!
        let mut skipped_local = false;
        while cursor_h >= 1 {
            let Some(local_blk) = node.get_block(cursor_h) else {
                break;
            };
            if local_blk.header.block_hash() != expected_hash {
                break;
            }
            let parent = local_blk.header.parent_hash;
            if cursor_h == 1 {
                ensure!(
                    parent == [0u8; 32] || parent == node.genesis_hash(),
                    "height-1 local block parent_hash does not link to genesis"
                );
                node.mark_history_synced_floor(0);
            }
            expected_hash = parent;
            cursor_h -= 1;
            skipped_local = true;
            if cursor_h % 256 == 0 {
                tokio::task::yield_now().await;
            }
        }
        if cursor_h == 0 {
            break;
        }
        if skipped_local {
            node.mark_history_synced_floor(cursor_h + 1);
        }

        let wave_tip_hash = expected_hash;
        let mut wave: Vec<crate::types::Block> = Vec::with_capacity(BACKFILL_WAVE_SIZE);
        for _ in 0..BACKFILL_WAVE_SIZE {
            if cursor_h == 0 {
                break;
            }
            if let Some(local_blk) = node.get_block(cursor_h) {
                if local_blk.header.block_hash() == expected_hash {
                    break;
                }
            }
            let blk = p2p
                .request_block_matching(cursor_h, Some(expected_hash))
                .await
                .ok_or_else(|| {
                    anyhow!(
                        "no P2P peer served verified FORTAR01 block at height {cursor_h} matching {}",
                        hex::encode(expected_hash)
                    )
                })?;
            expected_hash = blk.header.parent_hash;
            wave.push(blk);
            cursor_h -= 1;
        }
        if wave.is_empty() {
            continue;
        }
        wave.reverse();
        let expected_lowest = wave.first().unwrap().header.height;
        let wave_len = wave.len();
        let (lowest, lowest_parent) = node
            .import_verified_history_blocks(wave, wave_tip_hash)
            .ok_or_else(|| {
                anyhow!("P2P backfilled wave ending at {} failed hash-chain verification", expected_lowest)
            })?;
        ensure!(
            lowest == expected_lowest,
            "P2P backfilled wave truncated: imported down to {lowest}, expected {expected_lowest}"
        );
        fetched_blocks += wave_len;
        if lowest == 1 {
            ensure!(
                lowest_parent == [0u8; 32] || lowest_parent == node.genesis_hash(),
                "height-1 backfilled block parent_hash does not link to genesis"
            );
        }
    }
    let imported_blocks = fetched_blocks;

    let mut imported_certs = 0usize;
    for h in 1..=tip_height {
        if node.get_finality_certificate(h).is_some() {
            continue;
        }
        if let Some(cert_bytes) = p2p
            .request_finality_cert_checked(h, |raw| {
                serde_json::from_slice::<FinalityCertificate>(raw)
                    .ok()
                    .is_some_and(|c| c.height == h && node.validate_historical_statement(&c).is_ok())
            })
            .await
        {
            let cert: FinalityCertificate = serde_json::from_slice(&cert_bytes)?;
            if node.import_verified_finality_certificate(cert)? {
                imported_certs += 1;
            }
        }
    }
    Ok((imported_blocks, imported_certs))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bft_engine::BftEngineConfig;
    use crate::node::NodeConfig;
    use crate::p2p_net::{spawn_bft_p2p_runner, P2pConfig};
    use crate::upgrade::ProtocolSchedule;
    use fort_crypto::{PqKeypair, SigAlg};
    use fort_state::{MemoryStateProvider, SqliteStateProvider};
    use fort_vm::FortVm;

    fn make_bft_node(kp: PqKeypair, roster: Vec<Address>, db_path: Option<&Path>) -> FortNode {
        let mut cfg = NodeConfig::devnet_default().unwrap();
        cfg.validator_key = kp;
        cfg.trusted_validators = roster;
        cfg.protocol_schedule = ProtocolSchedule::v10_bft_genesis();
        cfg.slot_interval = Duration::from_millis(50);
        let provider: Arc<dyn fort_state::StateProvider> = match db_path {
            Some(p) => Arc::new(SqliteStateProvider::open(p).unwrap()),
            None => Arc::new(MemoryStateProvider::new()),
        };
        FortNode::new(cfg, provider, FortVm::with_v9_defaults().unwrap())
    }

    #[tokio::test]
    async fn zero_s3_cold_join_over_live_mlkem768_p2p_with_fortss01_and_fortar01() {
        let dir = std::env::temp_dir().join(format!(
            "fort_fortss01_test_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let kps: Vec<PqKeypair> = (0..4)
            .map(|_| PqKeypair::generate(SigAlg::MlDsa65).unwrap())
            .collect();
        let mut roster: Vec<Address> = kps.iter().map(|k| k.address()).collect();
        roster.sort();

        fn spawn_connect_with_retry(p2p: &P2pHandle, addr: &str) {
            let p2p_c = p2p.clone();
            let addr_s = addr.to_string();
            tokio::spawn(async move {
                for attempt in 0..10 {
                    if p2p_c.connect_peer(addr_s.clone()).await.is_ok() {
                        break;
                    }
                    if attempt + 1 < 10 {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            });
        }

        // Boot 4 BFT validators over live encrypted ML-KEM-768 TCP
        let mut nodes = Vec::new();
        let mut p2ps = Vec::new();
        let mut addrs = Vec::new();
        let mut stores = Vec::new();
        for (i, kp) in kps.iter().enumerate() {
            let n = make_bft_node(kp.clone(), roster.clone(), None);
            let mut cfg = P2pConfig::default_for_bind("127.0.0.1:0".parse().unwrap());
            cfg.validator_allowlist = Some(roster.clone());
            cfg.allow_public_followers = true;
            cfg.max_per_ip = 64;
            let p = P2pHandle::start(n.clone(), cfg).await.unwrap();
            // Attach pinned FORTSS01 snapshot responder with tiny 4 KiB chunks to exercise multi-chunk Merkle proofs!
            // Keep `refresh_every_blocks = 50` so rapid block ticks never evict a manifest mid-chunk-fetch.
            let store = PinnedSnapshotStore::new(n.clone(), Some(dir.join(format!("snap-{i}"))), 4096, 50);
            p.attach_snapshot_responder(store.clone());
            stores.push(store);
            addrs.push(p.local_addr().to_string());
            nodes.push(n);
            p2ps.push(p);
        }
        for i in 0..4 {
            for j in (i + 1)..4 {
                spawn_connect_with_retry(&p2ps[i], &addrs[j]);
            }
        }
        for _ in 0..100 {
            if p2ps.iter().all(|p| p.validator_peer_count() == 3) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            p2ps.iter().all(|p| p.validator_peer_count() == 3),
            "Grok NETWORK-002: expected full 4-validator mesh"
        );
        let mut runners = Vec::new();
        for i in 0..4 {
            runners.push(
                spawn_bft_p2p_runner(
                    nodes[i].clone(),
                    p2ps[i].clone(),
                    BftEngineConfig {
                        slot_interval: Duration::from_millis(120),
                        base_round_timeout: Duration::from_secs(6),
                        ..Default::default()
                    },
                )
                .unwrap(),
            );
        }
        for _ in 0..200 {
            if nodes.iter().all(|n| n.latest_height() >= 3) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(nodes[0].latest_height() >= 3);
        let _ = stores[0].get_or_pin_latest().unwrap();

        // Verify tamper detection on a FORTSS01 chunk proof AND manifest_sig directly!
        let store0 = PinnedSnapshotStore::new(nodes[0].clone(), None, 4096, 1);
        let m0 = store0.pin_now().unwrap();
        m0.verify(nodes[0].chain_id(), nodes[0].genesis_hash(), Some(&roster), 3)
            .unwrap();
        // [C-C1] Zero min_quorum and tampered chunk metadata / manifest_sig MUST fail closed!
        assert!(m0
            .verify(nodes[0].chain_id(), nodes[0].genesis_hash(), Some(&roster), 0)
            .is_err());
        let mut tampered_m = m0.clone();
        tampered_m.chunks_merkle_root[0] ^= 0xFF;
        assert!(
            tampered_m
                .verify(nodes[0].chain_id(), nodes[0].genesis_hash(), Some(&roster), 3)
                .is_err(),
            "C-C1: mutating chunks_merkle_root must invalidate manifest_sig"
        );
        let (mut c0, pf0) = store0.get_chunk_bytes_and_proof(&m0.manifest_hash, 0).unwrap();
        verify_snapshot_chunk(&m0, 0, &c0, &pf0).unwrap();
        c0[0] ^= 0xFF;
        assert!(
            verify_snapshot_chunk(&m0, 0, &c0, &pf0).is_err(),
            "tampered FORTSS01 snapshot chunk must fail FIP-113 Merkle verification"
        );

        // Now cold-join a 5th fresh SQLite-backed node with ZERO S3 config over public-follower P2P plane!
        let cold_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let cold_node = make_bft_node(cold_kp, roster.clone(), Some(&dir.join("cold.sqlite")));
        let mut cold_cfg = P2pConfig::default_for_bind("127.0.0.1:0".parse().unwrap());
        cold_cfg.validator_allowlist = Some(roster.clone());
        cold_cfg.max_per_ip = 64;
        let cold_p2p = P2pHandle::start(cold_node.clone(), cold_cfg).await.unwrap();
        spawn_connect_with_retry(&cold_p2p, &addrs[0]);
        spawn_connect_with_retry(&cold_p2p, &addrs[1]);
        for _ in 0..80 {
            if cold_p2p.peer_count() >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(cold_p2p.peer_count() >= 1);

        // Sync chunked FORTSS01 snapshot with strict 3-of-4 FinalityCertificate verification!
        let synced_m = sync_chunked_snapshot_from_p2p(
            &cold_node,
            &cold_p2p,
            Some(&roster),
            3,
            Some(&dir.join("staging")),
        )
        .await
        .unwrap();
        assert!(synced_m.height >= 3);
        assert_eq!(cold_node.latest_height(), synced_m.height);
        assert_eq!(cold_node.state_roots().unwrap(), synced_m.roots);

        // Backfill raw FORTAR01 blocks + FinalityCertificates 1..=synced_m.height with ZERO S3!
        let (blks, _certs) = backfill_history_and_certs_from_p2p(
            &cold_node,
            &cold_p2p,
            synced_m.height,
            synced_m.block_hash,
        )
        .await
        .unwrap();
        assert_eq!(blks as u64, synced_m.height);
        assert!(cold_node.is_history_complete());
        let cidx = cold_node.provider().certificate_index().unwrap();
        assert_eq!(cidx.first, Some(1));
        assert_eq!(cidx.last, Some(synced_m.height));
        assert_eq!(cidx.count, synced_m.height);

        // [V072-H1] Now verify a non-validator sentry (`CachedSnapshotRelay`) relays the verbatim
        // validator-signed FORTSS01 snapshot to an external PublicFollower connected ONLY to the sentry!
        let sentry_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let sentry_node = make_bft_node(sentry_kp, roster.clone(), Some(&dir.join("sentry.sqlite")));
        let mut sentry_cfg = P2pConfig::default_for_bind("127.0.0.1:0".parse().unwrap());
        sentry_cfg.validator_allowlist = Some(roster.clone());
        sentry_cfg.allow_public_followers = true;
        sentry_cfg.serve_history = true;
        sentry_cfg.max_per_ip = 64;
        let sentry_p2p = P2pHandle::start(sentry_node.clone(), sentry_cfg).await.unwrap();
        let relay = CachedSnapshotRelay::new();
        sentry_p2p.attach_snapshot_responder(relay.clone());
        let sentry_addr = sentry_p2p.local_addr().to_string();
        spawn_connect_with_retry(&sentry_p2p, &addrs[0]);
        for _ in 0..80 {
            if sentry_p2p.validator_peer_count() >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(sentry_p2p.validator_peer_count() >= 1);
        let relayed_h = relay
            .refresh_from_p2p(&sentry_node, &sentry_p2p, Some(&roster), 3)
            .await
            .unwrap()
            .expect("sentry CachedSnapshotRelay must cache validator-signed FORTSS01 snapshot");
        assert!(relayed_h >= 3);

        // External observer/RPC connects ONLY to the sentry (both classify each other as PublicFollower!)
        let ext_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let ext_node = make_bft_node(ext_kp, roster.clone(), Some(&dir.join("ext.sqlite")));
        let mut ext_cfg = P2pConfig::default_for_bind("127.0.0.1:0".parse().unwrap());
        ext_cfg.validator_allowlist = Some(roster.clone());
        ext_cfg.allow_public_followers = true;
        ext_cfg.max_per_ip = 64;
        let ext_p2p = P2pHandle::start(ext_node.clone(), ext_cfg).await.unwrap();
        spawn_connect_with_retry(&ext_p2p, &sentry_addr);
        for _ in 0..80 {
            if ext_p2p.peer_count() >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(ext_p2p.validator_peer_count(), 0);
        assert_eq!(ext_p2p.peer_count(), 1);
        let ext_m = sync_chunked_snapshot_from_p2p(
            &ext_node,
            &ext_p2p,
            Some(&roster),
            3,
            Some(&dir.join("ext_staging")),
        )
        .await
        .expect("external PublicFollower must cold-sync FORTSS01 snapshot through sentry relay");
        assert_eq!(ext_m.height, relayed_h);
        assert_eq!(ext_node.latest_height(), relayed_h);
        assert_eq!(ext_node.state_roots().unwrap(), ext_m.roots);

        ext_p2p.shutdown();
        sentry_p2p.shutdown();
        cold_p2p.shutdown();
        for r in runners {
            r.shutdown().await;
        }
        for p in p2ps {
            p.shutdown();
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fortss02_compact_binary_snapshot_shrinks_shielded_notes_and_roundtrips() {
        let mut notes = Vec::with_capacity(200);
        for i in 0u64..200 {
            notes.push(fort_state::ShieldedNoteRecord {
                leaf_index: i,
                commitment: [((i & 0xff) as u8); 32],
                encrypted_note: fort_crypto::EncryptedNote {
                    kem_alg: fort_crypto::KEM_ALG_ML_KEM_1024,
                    kem_ciphertext: vec![0x5Au8; 1568],
                    ephemeral_tag: [1, 2, 3, 4],
                    ciphertext: vec![0xA5u8; 144],
                    mac: [0x99u8; 32],
                },
            });
        }
        let snap = FullStateSnapshot {
            accounts: Vec::new(),
            storage: vec![(Address([7u8; 32]), b"k".to_vec(), b"val".to_vec())],
            code: vec![([8u8; 32], vec![0x00, 0x61, 0x73, 0x6d])],
            nullifiers: vec![[3u8; 32], [4u8; 32]],
            notes,
            known_note_roots: vec![[5u8; 32]],
            meta: fort_state::ChainMeta::default(),
            sponsor_budgets: Vec::new(),
            sponsor_used_nonces: Vec::new(),
            sponsor_budget_epochs: Vec::new(),
            historical_epochs: Vec::new(),
            custody_states: Vec::new(),
            custody_buckets: Vec::new(),
            custody_notes: Vec::new(),
            spent_custody_notes: Vec::new(),
            sponsor_meta: Vec::new(),
            chain_meta_ext: Default::default(),
            supply_ext: Default::default(),
            deferred_executions: Vec::new(),
            deferred_next_seq: 0,
        };
        let legacy_json = serde_json::to_vec(&snap).unwrap();
        let bin = encode_fortss02_snapshot(snap.clone()).unwrap();
        assert!(
            legacy_json.len() > bin.len() * 2,
            "expected >2x shrinkage on FORTSS02 vs hex FORTSS01 JSON: json={} bin={}",
            legacy_json.len(),
            bin.len()
        );
        let decoded = decode_fortss02_snapshot(&bin).unwrap();
        assert_eq!(decoded.notes.len(), 200);
        assert_eq!(decoded.notes[199].commitment, snap.notes[199].commitment);
        assert_eq!(decoded.notes[199].encrypted_note.kem_ciphertext, snap.notes[199].encrypted_note.kem_ciphertext);
        assert_eq!(decoded.nullifiers, snap.nullifiers);
        assert_eq!(decoded.known_note_roots, snap.known_note_roots);
        assert_eq!(decoded.code, snap.code);
        assert_eq!(decoded.storage, snap.storage);
    }

    #[tokio::test]
    async fn pinned_snapshot_store_refreshes_height_zero_pin_once_block_1_finalizes() {
        let kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let node = make_bft_node(kp.clone(), vec![kp.address()], None);
        let store = PinnedSnapshotStore::new(node.clone(), None, 4096, 50);

        // Pin during the genesis boot window (height 0, no FinalityCertificate yet).
        let m0 = store.get_or_pin_latest().unwrap();
        assert_eq!(m0.height, 0);
        assert!(m0.finality_cert.is_none());

        // Finalize Block 1 (far below refresh_every_blocks = 50).
        let mut eng = crate::BftEngine::new(
            node.clone(),
            BftEngineConfig {
                slot_interval: Duration::from_millis(0),
                ..Default::default()
            },
            Arc::new(crate::BftRuntimeStats::default()),
        )
        .unwrap();
        let _ = eng.tick().await.unwrap();
        assert_eq!(node.latest_height(), 1);

        // Store MUST immediately replace the uncertified height-0 pin with certified height-1!
        let m1 = store.get_or_pin_latest().unwrap();
        assert_eq!(m1.height, 1);
        assert!(m1.finality_cert.is_some());

        // Subsequent blocks within refresh_every_blocks = 50 keep the certified height-1 pin cached.
        let _ = eng.tick().await.unwrap();
        assert_eq!(node.latest_height(), 2);
        let m1_cached = store.get_or_pin_latest().unwrap();
        assert_eq!(m1_cached.height, 1);
        assert_eq!(m1_cached.manifest_hash, m1.manifest_hash);
    }

    #[test]
    fn storage_002_weighted_snapshot_verify_keeps_immutable_denominator_with_excluded_seat() {
        let kps: Vec<PqKeypair> = (0..5)
            .map(|_| PqKeypair::generate(SigAlg::MlDsa65).unwrap())
            .collect();
        let seats: Vec<crate::committee::WeightedSeat> = kps
            .iter()
            .map(|k| crate::committee::WeightedSeat {
                validator: k.address(),
                operator_id: k.address().0,
                weight: 100,
            })
            .collect();
        let excluded = vec![kps[4].address()];
        let chain_id = crate::FINAL_TESTNET_CHAIN_ID;
        let genesis = crate::default_genesis_hash(chain_id);
        let roots = StateRoots::default();
        let height = 25u64;
        let block_hash = [0x44u8; 32];
        let manifest_hash = [0x55u8; 32];

        let make_ckpt = |kp: &PqKeypair| {
            StateCheckpoint {
                chain_id,
                genesis_hash: genesis,
                protocol_version: crate::upgrade::PROTOCOL_VERSION_V16_089,
                height,
                timestamp_ms: 0,
                block_hash,
                roots,
                manifest_hash,
                validator: kp.address(),
                sig_alg: kp.alg,
                pubkey: kp.pubkey.clone(),
                signature: Vec::new(),
            }
            .sign(kp)
            .unwrap()
        };

        // 3 attestations out of 5 equal seats (60%): MUST fail even with 1 excluded seat (would be 3/4 = 75% if denominator shrunk!).
        let mut manifest = ChunkedSnapshotManifest {
            magic: SNAPSHOT_MAGIC_V2.to_string(),
            chain_id,
            genesis_hash: genesis,
            height,
            block_hash,
            roots,
            manifest_hash,
            total_bytes: 8192,
            uncompressed_bytes: 16384,
            chunk_size: 4096,
            chunk_count: 2,
            merkle_depth: 1,
            chunks_merkle_root: [0x77u8; 32],
            checkpoint: make_ckpt(&kps[0]),
            finality_cert: Some(FinalityCertificate {
                chain_id,
                genesis_hash: genesis,
                height,
                block_hash,
                roots,
                manifest_hash,
                attestations: vec![make_ckpt(&kps[0]), make_ckpt(&kps[1]), make_ckpt(&kps[2])],
            }),
            epoch_handover_chain: Vec::new(),
            manifest_sig: Vec::new(),
        };
        let pre = manifest.manifest_sig_preimage();
        manifest.manifest_sig =
            fort_crypto::ValidatorSigner::sign_snapshot_manifest_preimage(
                &fort_crypto::LocalKeypairSigner::new(kps[0].clone()),
                &pre,
            )
            .unwrap();
        assert!(
            manifest
                .verify_with_weighted_committee(chain_id, genesis, &seats, &excluded, 1)
                .is_err(),
            "STORAGE-002: 3/5 (60%) must fail against immutable D(e)=500 despite 1 excluded equivocator"
        );

        // Adding a 4th non-excluded signer (400/500 = 80% > 2/3) MUST pass.
        manifest.finality_cert.as_mut().unwrap().attestations.push(make_ckpt(&kps[3]));
        manifest
            .verify_with_weighted_committee(chain_id, genesis, &seats, &excluded, 1)
            .expect("STORAGE-002: 4/5 (80%) must pass against immutable D(e)=500");
    }

    #[test]
    fn storage_006_fortss02_rejects_mismatched_kem_alg_and_ciphertext_len() {
        let mut snap = FullStateSnapshot {
            accounts: Vec::new(),
            storage: Vec::new(),
            code: Vec::new(),
            nullifiers: Vec::new(),
            notes: vec![fort_state::ShieldedNoteRecord {
                leaf_index: 0,
                commitment: [0x11u8; 32],
                encrypted_note: fort_crypto::EncryptedNote {
                    kem_alg: fort_crypto::KEM_ALG_ML_KEM_1024,
                    kem_ciphertext: vec![0x5Au8; 1568],
                    ephemeral_tag: [1, 2, 3, 4],
                    ciphertext: vec![0xA5u8; 144],
                    mac: [0x99u8; 32],
                },
            }],
            known_note_roots: Vec::new(),
            meta: fort_state::ChainMeta::default(),
            sponsor_budgets: Vec::new(),
            sponsor_used_nonces: Vec::new(),
            sponsor_budget_epochs: Vec::new(),
            historical_epochs: Vec::new(),
            custody_states: Vec::new(),
            custody_buckets: Vec::new(),
            custody_notes: Vec::new(),
            spent_custody_notes: Vec::new(),
            sponsor_meta: Vec::new(),
            chain_meta_ext: Default::default(),
            supply_ext: Default::default(),
            deferred_executions: Vec::new(),
            deferred_next_seq: 0,
        };
        snap.notes[0].encrypted_note.kem_alg = fort_crypto::KEM_ALG_ML_KEM_768; // mismatch against 1568B CT!
        let bad_bin = encode_fortss02_snapshot(snap.clone()).unwrap();
        assert!(
            decode_fortss02_snapshot(&bad_bin).is_err(),
            "STORAGE-006: FORTSS02 must reject kem_alg 0x01 paired with 1568B ciphertext"
        );

        snap.notes[0].encrypted_note.kem_alg = 0x7F;
        let bad_alg_bin = encode_fortss02_snapshot(snap).unwrap();
        assert!(
            decode_fortss02_snapshot(&bad_alg_bin).is_err(),
            "STORAGE-006: FORTSS02 must reject unknown kem_alg byte"
        );
    }

    #[test]
    fn storage_004_epoch_handover_chain_verifies_rotated_committee_for_cold_join() {
        let gen_kps: Vec<PqKeypair> = (0..4)
            .map(|_| PqKeypair::generate(SigAlg::MlDsa65).unwrap())
            .collect();
        let gen_roster: Vec<Address> = gen_kps.iter().map(|k| k.address()).collect();
        let new_kps: Vec<PqKeypair> = (0..4)
            .map(|_| PqKeypair::generate(SigAlg::MlDsa65).unwrap())
            .collect();
        let gen_seats: Vec<crate::committee::WeightedSeat> = gen_kps
            .iter()
            .map(|k| crate::committee::WeightedSeat {
                validator: k.address(),
                operator_id: k.address().0,
                weight: 1,
            })
            .collect();
        let new_seats: Vec<crate::committee::WeightedSeat> = new_kps
            .iter()
            .map(|k| crate::committee::WeightedSeat {
                validator: k.address(),
                operator_id: k.address().0,
                weight: 250,
            })
            .collect();
        let chain_id = crate::FINAL_TESTNET_CHAIN_ID;
        let genesis = crate::default_genesis_hash(chain_id);
        let to_persisted = |ep: u64, seats: &[crate::committee::WeightedSeat]| {
            fort_state::PersistedCommitteeSnapshot {
                epoch: ep,
                total_weight: seats.iter().map(|s| s.weight).sum(),
                frozen_fallback: false,
                is_bootstrap_committee: false,
                seats: seats
                    .iter()
                    .map(|s| fort_state::PersistedCommitteeSeat {
                        validator: s.validator,
                        operator_id: Address(s.operator_id),
                        weight: s.weight,
                    })
                    .collect(),
            }
        };
        let mk_bound_link = |epoch: u64,
                             h: u64,
                             prev_seats: &[crate::committee::WeightedSeat],
                             next_seats: &[crate::committee::WeightedSeat],
                             signers: &[PqKeypair]| {
            let bh = [h as u8; 32];
            let mh = [(h + 1) as u8; 32];
            let pre_root = [7u8; 32];
            let mut chain_meta = fort_state::ChainMeta::default();
            chain_meta.height = h;
            chain_meta.active_protocol_version = crate::upgrade::PROTOCOL_VERSION_V16_089;
            let chain_meta_ext = fort_state::ChainMetaExt {
                signaling_voters: std::collections::BTreeMap::new(),
                prev_committee: Some(to_persisted(epoch.saturating_sub(1), prev_seats)),
                active_committee: Some(to_persisted(epoch, next_seats)),
            };
            let known = std::collections::VecDeque::new();
            let hist = std::collections::BTreeMap::new();
            let cm_root = chain_meta.execution_params_commitment(&known, &hist, &chain_meta_ext);
            let mut roots = StateRoots::default();
            roots.state_root = fort_state::fold_chain_meta_into_state_root(pre_root, Some(cm_root));
            let attestations = signers
                .iter()
                .map(|kp| {
                    StateCheckpoint {
                        chain_id,
                        genesis_hash: genesis,
                        protocol_version: crate::upgrade::PROTOCOL_VERSION_V16_089,
                        height: h,
                        timestamp_ms: 0,
                        block_hash: bh,
                        roots,
                        manifest_hash: mh,
                        validator: kp.address(),
                        sig_alg: kp.alg,
                        pubkey: kp.pubkey.clone(),
                        signature: Vec::new(),
                    }
                    .sign(kp)
                    .unwrap()
                })
                .collect();
            EpochHandoverLink {
                epoch,
                settlement_height: h,
                prev_committee: prev_seats.to_vec(),
                next_committee: next_seats.to_vec(),
                finality_cert: FinalityCertificate {
                    chain_id,
                    genesis_hash: genesis,
                    height: h,
                    block_hash: bh,
                    roots,
                    manifest_hash: mh,
                    attestations,
                },
                pre_chain_meta_state_root: pre_root,
                chain_meta,
                known_note_roots: Vec::new(),
                historical_epoch_digests: Vec::new(),
                chain_meta_ext,
            }
        };

        let handover = mk_bound_link(1, 10, &gen_seats, &new_seats, &gen_kps[..3]);
        let verified_seats = verify_epoch_handover_chain_weighted(
            chain_id,
            genesis,
            20,
            &[handover.clone()],
            Some(&gen_roster),
            None,
        )
        .expect("STORAGE-004: genesis roster certifies epoch-1 handover to non-bootstrap committee");
        assert_eq!(verified_seats, new_seats);

        // Forged `next_committee` attached to a real historical `FinalityCertificate` MUST FAIL!
        let attacker_kps: Vec<PqKeypair> = (0..4)
            .map(|_| PqKeypair::generate(SigAlg::MlDsa65).unwrap())
            .collect();
        let attacker_seats: Vec<crate::committee::WeightedSeat> = attacker_kps
            .iter()
            .map(|k| crate::committee::WeightedSeat {
                validator: k.address(),
                operator_id: k.address().0,
                weight: 250,
            })
            .collect();
        let mut forged_next_only = handover.clone();
        forged_next_only.next_committee = attacker_seats.clone();
        assert!(
            verify_epoch_handover_chain_weighted(
                chain_id,
                genesis,
                20,
                &[forged_next_only],
                Some(&gen_roster),
                None,
            )
            .is_err(),
            "STORAGE-004: forged next_committee attached to real FinalityCertificate must be rejected"
        );
        let mut forged_ext_and_next = handover.clone();
        forged_ext_and_next.next_committee = attacker_seats.clone();
        forged_ext_and_next.chain_meta_ext.active_committee = Some(to_persisted(1, &attacker_seats));
        assert!(
            verify_epoch_handover_chain_weighted(
                chain_id,
                genesis,
                20,
                &[forged_ext_and_next],
                Some(&gen_roster),
                None,
            )
            .is_err(),
            "STORAGE-004: mutated ChainMetaExt.active_committee diverging from finality_cert.roots.state_root must be rejected"
        );

        // 1-of-4 skewed weight forgery (`V0: weight 1_000_000`, `V1..V3: weight 1`, signed ONLY by V0)
        // MUST FAIL when `anchor_seats` is None (`STORAGE-004`)!
        let mut skewed_seats = gen_seats.clone();
        skewed_seats[0].weight = 1_000_000;
        let mut skewed_handover = mk_bound_link(1, 10, &skewed_seats, &attacker_seats, &gen_kps[..1]);
        skewed_handover.chain_meta_ext.prev_committee = None;
        let skewed_cm_root = skewed_handover.chain_meta.execution_params_commitment(
            &std::collections::VecDeque::new(),
            &std::collections::BTreeMap::new(),
            &skewed_handover.chain_meta_ext,
        );
        skewed_handover.finality_cert.roots.state_root = fort_state::fold_chain_meta_into_state_root(
            skewed_handover.pre_chain_meta_state_root,
            Some(skewed_cm_root),
        );
        skewed_handover.finality_cert.attestations = vec![StateCheckpoint {
            chain_id,
            genesis_hash: genesis,
            protocol_version: crate::upgrade::PROTOCOL_VERSION_V16_089,
            height: 10,
            timestamp_ms: 0,
            block_hash: skewed_handover.finality_cert.block_hash,
            roots: skewed_handover.finality_cert.roots,
            manifest_hash: skewed_handover.finality_cert.manifest_hash,
            validator: gen_kps[0].address(),
            sig_alg: gen_kps[0].alg,
            pubkey: gen_kps[0].pubkey.clone(),
            signature: Vec::new(),
        }
        .sign(&gen_kps[0])
        .unwrap()];
        assert!(
            verify_epoch_handover_chain_weighted(
                chain_id,
                genesis,
                20,
                &[skewed_handover],
                Some(&gen_roster),
                None,
            )
            .is_err(),
            "STORAGE-004: 1-of-N weight-skewed genesis handover (V0 weight=1_000_000 signed alone) must be rejected"
        );

        // 1-of-4 subset of `trusted_validators` MUST FAIL when `anchor_seats` is None!
        let subset_handover = mk_bound_link(1, 10, &gen_seats[..1], &attacker_seats, &gen_kps[..1]);
        assert!(
            verify_epoch_handover_chain_weighted(
                chain_id,
                genesis,
                20,
                &[subset_handover],
                Some(&gen_roster),
                None,
            )
            .is_err(),
            "STORAGE-004: 1-of-4 subset of trusted_validators must be rejected as genesis handover anchor"
        );

        // Empty/missing `trusted_validators` with `anchor_seats = None` MUST FAIL!
        assert!(
            verify_epoch_handover_chain_weighted(
                chain_id,
                genesis,
                20,
                &[handover],
                None,
                None,
            )
            .is_err(),
            "STORAGE-004: unanchored handover chain without trusted_validators or anchor_seats must fail"
        );

        // Tampered link signed only by untrusted new_kps without genesis handover MUST fail!
        let forged_handover = mk_bound_link(1, 10, &new_seats, &new_seats, &new_kps[..3]);
        assert!(
            verify_epoch_handover_chain_weighted(
                chain_id,
                genesis,
                20,
                &[forged_handover],
                Some(&gen_roster),
                None,
            )
            .is_err(),
            "STORAGE-004: unanchored handover from non-bootstrap keys must be rejected"
        );
    }
}
