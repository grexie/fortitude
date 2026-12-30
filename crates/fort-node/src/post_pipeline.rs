//! Asynchronous Off-Path FIP-107 Proof-of-Spacetime (PoSt) Verification Pipeline (`[A10]`).
//!
//! Keeps expensive `190,850`-byte PoSt payload parsing, `ML-DSA-65` signature verification,
//! and `32 × 26 = 832` octary Merkle path hashes completely OFF the user transaction finality
//! path:
//! - Bounded ingress queue (`MAX_QUEUE_ITEMS = 32`, `MAX_QUEUE_BYTES = 6 MiB`).
//! - Runs signature + octary opening verification on a dedicated consumer thread.
//! - Caches verified response digests (`O(1)` lookup on block inclusion).
//! - Explicitly classifies outcomes as `Accepted`, `LateRejected`, `Unassessed`, or `Invalid`
//!   so insufficient service opportunities never fabricate a provider fault.
//!
//! NOTE: This module is used strictly in observation/pilot mode; binding storage voting,
//! rewards, and penalties remain inactive on Chain `4080`.

use fort_crypto::{
    koala_merkle_hash_bytes32_strict, sha3_256, shake256_xof, verify_signature, PqKeypair, SigAlg,
};
use sha3::{Digest, Sha3_256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::sync::mpsc;

/// Exact byte length of one FIP-107 direct 4 KiB region opening:
/// `4,096` region bytes + `55 × 32` sibling hashes.
pub const FIP107_OPENING_BYTES: usize = 4096 + 55 * 32; // 5,856
/// Exact byte length of the signed FIP-107 response body:
/// `1` version + `8` chain_id + `32` genesis + `32` profile + `32` pc_id + `8` epoch + `4` cohort + `32` seed + `32 × 5,856`.
pub const FIP107_BODY_BYTES: usize = 149 + 32 * FIP107_OPENING_BYTES; // 187,541
/// Exact ML-DSA-65 signature length.
pub const FIP107_SIG_BYTES: usize = 3309;
/// Exact total FIP-107 direct response byte length (`187,541 + 3,309 = 190,850`).
pub const FIP107_RESPONSE_BYTES: usize = FIP107_BODY_BYTES + FIP107_SIG_BYTES;

pub const DEFAULT_MAX_QUEUE_ITEMS: usize = 32;
pub const DEFAULT_MAX_QUEUE_BYTES: usize = 6 * 1024 * 1024;
const DEFAULT_MAX_CACHE_ENTRIES: usize = 2048;

fn response_digest(body: &[u8]) -> [u8; 32] {
    Sha3_256::new()
        .chain_update(b"fort:post:response:v2:")
        .chain_update(body)
        .finalize()
        .into()
}

/// Domain tag for octary Merkle tree internal nodes (levels 1..=9).
pub const OCTARY_NODE_TAG: &[u8] = b"fort:oct:node:v2:";
/// Distinct domain tag for octary Merkle tree level-0 leaves (`STORAGE-014`), preventing
/// second-preimage ambiguity between 256-byte leaf chunks and 8×32-byte internal node tuples.
pub const OCTARY_LEAF_TAG: &[u8] = b"fort:oct:leaf:v2:";

#[inline]
pub fn octary_leaf_hash(leaf_chunk_256: &[u8]) -> [u8; 32] {
    Sha3_256::new()
        .chain_update(OCTARY_LEAF_TAG)
        .chain_update(leaf_chunk_256)
        .finalize()
        .into()
}

#[inline]
pub fn octary_hash8(children: &[[u8; 32]; 8]) -> [u8; 32] {
    let mut b = [0u8; 17 + 256];
    b[..17].copy_from_slice(OCTARY_NODE_TAG);
    for (i, c) in children.iter().enumerate() {
        b[17 + i * 32..17 + (i + 1) * 32].copy_from_slice(c);
    }
    sha3_256(&b)
}

/// Deterministic outcome classification per FIP-107 §4.3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PostAuditOutcome {
    Accepted,
    LateRejected,
    Unassessed,
    Invalid,
}

impl PostAuditOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Accepted => "Accepted",
            Self::LateRejected => "LateRejected",
            Self::Unassessed => "Unassessed",
            Self::Invalid => "Invalid",
        }
    }
}

/// Classifies an audit window according to FIP-107 §4.3 / §5.1 without faulting on shortages.
pub fn classify_post_audit_window(
    arrived_slot: u64,
    close_slot: u64,
    valid_opportunities: usize,
    required_opportunities: usize,
    proof_valid: bool,
) -> PostAuditOutcome {
    if valid_opportunities < required_opportunities {
        return PostAuditOutcome::Unassessed;
    }
    if !proof_valid {
        return PostAuditOutcome::Invalid;
    }
    if arrived_slot > close_slot {
        return PostAuditOutcome::LateRejected;
    }
    PostAuditOutcome::Accepted
}

/// Derives 32 strictly distinct region indices per FIP-107 §3.2 using
/// `SHAKE256("fort:post:indices:v2:" || seed)`, consuming up to 256 4-byte LE words masked by `mask`.
pub fn derive_fip107_region_indices(seed: &[u8; 32], mask: u32) -> Option<[u32; 32]> {
    let mut pre = Vec::with_capacity(21 + 32);
    pre.extend_from_slice(b"fort:post:indices:v2:");
    pre.extend_from_slice(seed);
    let words = shake256_xof(&pre, 256 * 4);
    let mut out = [0u32; 32];
    let mut count = 0usize;
    for w in words.chunks_exact(4) {
        let idx = u32::from_le_bytes([w[0], w[1], w[2], w[3]]) & mask;
        if out[..count].contains(&idx) {
            continue;
        }
        out[count] = idx;
        count += 1;
        if count == 32 {
            return Some(out);
        }
    }
    None
}

/// Pre-verified PoSt response context pinned by consensus schedule.
#[derive(Debug, Clone)]
pub struct PostVerifyJob {
    pub response_bytes: Vec<u8>,
    pub provider_pubkey: Vec<u8>,
    pub expected_comm_r: Option<[u8; 32]>,
    pub region_indices: Option<[u32; 32]>,
    pub arrived_slot: u64,
    pub close_slot: u64,
    pub valid_opportunities: usize,
    pub required_opportunities: usize,
    pub enqueued_at: Option<Instant>,
}

/// Fixed-width transport for isolated observations, separate from consensus.
/// The outer header is not a source of authority for any chain decision.
pub const OBSERVE_BYTES: usize = 4 + 1952 + 32 + 32 * 4 + 4 * 8 + FIP107_RESPONSE_BYTES;
const OBSERVE_MAGIC: &[u8; 4] = b"FPO1";

impl PostVerifyJob {
    pub fn encode_observation(&self) -> Result<Vec<u8>, &'static str> {
        validate_dimensions(self)?;
        let mut out = Vec::with_capacity(OBSERVE_BYTES);
        out.extend_from_slice(OBSERVE_MAGIC);
        out.extend_from_slice(&self.provider_pubkey);
        out.extend_from_slice(&self.expected_comm_r.unwrap());
        for index in self.region_indices.unwrap() {
            out.extend_from_slice(&index.to_le_bytes());
        }
        for n in [
            self.arrived_slot,
            self.close_slot,
            self.valid_opportunities as u64,
            self.required_opportunities as u64,
        ] {
            out.extend_from_slice(&n.to_le_bytes());
        }
        out.extend_from_slice(&self.response_bytes);
        Ok(out)
    }

    pub fn decode_observation(mut data: &[u8]) -> Result<Self, &'static str> {
        if data.len() != OBSERVE_BYTES || !data.starts_with(OBSERVE_MAGIC) {
            return Err("invalid observation frame");
        }
        // Fixed header lengths are checked before advancing the slice.
        fn take<const N: usize>(data: &mut &[u8]) -> [u8; N] {
            let (field, rest) = data.split_at(N);
            *data = rest;
            field.try_into().unwrap()
        }
        data = &data[4..];
        let provider_pubkey = take::<1952>(&mut data).to_vec();
        let root = take(&mut data);
        let indices = std::array::from_fn(|_| u32::from_le_bytes(take(&mut data)));
        let mut next = || u64::from_le_bytes(take(&mut data));
        let job = Self {
            provider_pubkey,
            expected_comm_r: Some(root),
            region_indices: Some(indices),
            arrived_slot: next(),
            close_slot: next(),
            valid_opportunities: usize::try_from(next()).map_err(|_| "count overflow")?,
            required_opportunities: usize::try_from(next()).map_err(|_| "count overflow")?,
            response_bytes: data.to_vec(),
            enqueued_at: None,
        };
        validate_dimensions(&job)?;
        Ok(job)
    }
}

#[test]
fn compact_observation_round_trip() {
    let job = PostVerifyJob {
        response_bytes: vec![31; FIP107_RESPONSE_BYTES],
        provider_pubkey: vec![18; 1952],
        expected_comm_r: Some([72; 32]),
        region_indices: Some(std::array::from_fn(|i| i as u32 + 19)),
        arrived_slot: 5,
        close_slot: 60,
        valid_opportunities: 23,
        required_opportunities: 18,
        enqueued_at: None,
    };
    let mut frame = job.encode_observation().unwrap();
    assert_eq!(frame.len(), 192_998);
    assert!(frame.len() < 192 * 1024);
    let decoded = PostVerifyJob::decode_observation(&frame).unwrap();
    assert_eq!(job_keys(&job).unwrap(), job_keys(&decoded).unwrap());
    let original = job_keys(&job).unwrap();
    let mut changed = decoded;
    changed.response_bytes[FIP107_BODY_BYTES] ^= 1;
    let other = job_keys(&changed).unwrap();
    assert_ne!(original.0, other.0);
    assert_ne!(original.1, other.1);
    assert_eq!(original.2, other.2);
    changed.response_bytes[148] ^= 1;
    let new_body = job_keys(&changed).unwrap();
    assert_ne!(other.0, new_body.0);
    assert_ne!(other.2, new_body.2);
    assert!(PostVerifyJob::decode_observation(&frame[1..]).is_err());
    frame.push(0);
    assert!(PostVerifyJob::decode_observation(&frame).is_err());
    frame.pop();
    frame[0] ^= 1;
    assert!(PostVerifyJob::decode_observation(&frame).is_err());
}

/// Snapshot of asynchronous PoSt pipeline metrics.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct PostPipelineStats {
    pub enqueued: u64,
    pub dropped_full: u64,
    pub accepted: u64,
    pub late_rejected: u64,
    pub unassessed: u64,
    pub invalid: u64,
    pub cache_hits: u64,
    pub in_flight_items: usize,
    pub in_flight_bytes: usize,
    pub max_queue_wait_us: u64,
    pub worst_verify_us: u64,
    pub p99_verify_us: u64,
    /// Actual verification work in the rolling latency sample, excluding cache hits.
    #[serde(default)]
    pub verification_samples: usize,
    #[serde(default)]
    pub max_end_to_end_us: u64,
}

struct PipelineShared {
    verified_digests: HashSet<[u8; 32]>,
    proof_order: VecDeque<[u8; 32]>,
    window_order: VecDeque<[u8; 32]>,
    outcomes: HashMap<[u8; 32], PostAuditOutcome>,
    verify_samples_us: VecDeque<u64>,
    stats: PostPipelineStats,
}

impl PipelineShared {
    // Bounded work on the mutex shared with the block importer. Never
    // flush unaffected accepted windows on proof or outcome cache rollover.
    fn record(&mut self, proof: [u8; 32], window: [u8; 32], valid: bool, outcome: PostAuditOutcome) {
        if valid && !self.verified_digests.contains(&proof) {
            if self.proof_order.len() == DEFAULT_MAX_CACHE_ENTRIES {
                let oldest = self.proof_order.pop_front().unwrap();
                self.verified_digests.remove(&oldest);
            }
            self.verified_digests.insert(proof);
            self.proof_order.push_back(proof);
        }
        if !self.outcomes.contains_key(&window) {
            if self.window_order.len() == DEFAULT_MAX_CACHE_ENTRIES {
                let oldest = self.window_order.pop_front().unwrap();
                self.outcomes.remove(&oldest);
            }
            self.window_order.push_back(window);
        }
        self.outcomes.insert(window, outcome);
    }
}

/// Verifies a raw `190,850`-byte FIP-107 response (signature + 32 binary Poseidon2-16 subtree
/// openings against `expected_comm_r` at production `sector_depth = 30`, `ZK-002`).
pub fn verify_fip107_response_bytes(
    bytes: &[u8],
    provider_pubkey: &[u8],
    expected_comm_r: Option<&[u8; 32]>,
    region_indices: Option<&[u32; 32]>,
) -> bool {
    verify_fip107_binary_poseidon2_response_bytes(
        bytes,
        provider_pubkey,
        expected_comm_r,
        region_indices,
        30,
    )
}

/// Verifies a raw `190,850`-byte `FIP-107` response against a `sector_depth`-level binary
/// Poseidon2-16 `comm_r` Merkle tree (`7` region levels for 128 × 32B leaves + `sector_depth - 7`
/// upper binary siblings, with trailing unused sibling slots strictly zero-padded, `ZK-002`).
pub fn verify_fip107_binary_poseidon2_response_bytes(
    bytes: &[u8],
    provider_pubkey: &[u8],
    expected_comm_r: Option<&[u8; 32]>,
    region_indices: Option<&[u32; 32]>,
    sector_depth: usize,
) -> bool {
    if expected_comm_r.is_none()
        || region_indices.is_none()
        || bytes.len() != FIP107_RESPONSE_BYTES
        || !(7..=30).contains(&sector_depth)
    {
        return false;
    }
    let digest = response_digest(&bytes[..FIP107_BODY_BYTES]);
    verify_openings_binary_poseidon2(
        bytes,
        provider_pubkey,
        expected_comm_r,
        region_indices,
        digest,
        sector_depth,
    )
}

/// Builds a canonical `190,850`-byte `FIP-107` PoSt response with binary Poseidon2-16 subtree
/// openings directly from a sealed sector's `tree_r` levels (`ZK-002`).
#[allow(clippy::too_many_arguments)]
pub fn build_fip107_binary_poseidon2_response(
    chain_id: u64,
    genesis_hash: [u8; 32],
    profile: [u8; 32],
    pc_id: [u8; 32],
    epoch: u64,
    cohort: u32,
    seed: [u8; 32],
    tree_r: &[Vec<[u8; 32]>],
    provider_kp: &PqKeypair,
) -> anyhow::Result<([u32; 32], Vec<u8>)> {
    anyhow::ensure!(
        tree_r.len() >= 8 && tree_r.len() <= 31,
        "ZK-002: tree_r depth {} must be in 7..=30",
        tree_r.len().saturating_sub(1)
    );
    let sector_depth = tree_r.len() - 1;
    let upper_depth = sector_depth - 7;
    let mask = ((1u64 << upper_depth) - 1) as u32;
    let region_indices = derive_fip107_region_indices(&seed, mask)
        .ok_or_else(|| anyhow::anyhow!("ZK-002: failed to derive 32 distinct PoSt region indices"))?;

    let mut body = Vec::with_capacity(FIP107_BODY_BYTES);
    body.push(0x01);
    body.extend_from_slice(&chain_id.to_le_bytes());
    body.extend_from_slice(&genesis_hash);
    body.extend_from_slice(&profile);
    body.extend_from_slice(&pc_id);
    body.extend_from_slice(&epoch.to_le_bytes());
    body.extend_from_slice(&cohort.to_le_bytes());
    body.extend_from_slice(&seed);
    for &ri in &region_indices {
        let leaf_start = (ri as usize) * 128;
        anyhow::ensure!(
            leaf_start + 128 <= tree_r[0].len(),
            "ZK-002: region index {ri} out of bounds for tree_r[0] len {}",
            tree_r[0].len()
        );
        for leaf in &tree_r[0][leaf_start..leaf_start + 128] {
            body.extend_from_slice(leaf);
        }
        let mut idx = ri as usize;
        for bit in 0..upper_depth {
            let level = &tree_r[7 + bit];
            let sib_idx = idx ^ 1;
            anyhow::ensure!(
                sib_idx < level.len(),
                "ZK-002: missing tree_r sibling at level {} idx {sib_idx}",
                7 + bit
            );
            body.extend_from_slice(&level[sib_idx]);
            idx >>= 1;
        }
        for _ in upper_depth..55 {
            body.extend_from_slice(&[0u8; 32]);
        }
    }
    debug_assert_eq!(body.len(), FIP107_BODY_BYTES);
    let digest = response_digest(&body);
    let sig = provider_kp.sign(&digest)?;
    anyhow::ensure!(
        sig.len() == FIP107_SIG_BYTES,
        "unexpected ML-DSA-65 sig len {}",
        sig.len()
    );
    let mut out = Vec::with_capacity(FIP107_RESPONSE_BYTES);
    out.extend_from_slice(&body);
    out.extend_from_slice(&sig);
    Ok((region_indices, out))
}

/// Verifies legacy <V17 octary `FIP-107` PoSt responses for historical compatibility.
pub fn verify_fip107_octary_response_bytes(
    bytes: &[u8],
    provider_pubkey: &[u8],
    expected_comm_r: Option<&[u8; 32]>,
    region_indices: Option<&[u32; 32]>,
) -> bool {
    if expected_comm_r.is_none() || region_indices.is_none() || bytes.len() != FIP107_RESPONSE_BYTES
    {
        return false;
    }
    let digest = response_digest(&bytes[..FIP107_BODY_BYTES]);
    verify_openings_octary(bytes, provider_pubkey, expected_comm_r, region_indices, digest)
}

pub fn verify_region_schedule_seed_masked(
    body: &[u8],
    region_indices: &[u32; 32],
    mask: u32,
) -> bool {
    if body.len() < 149 {
        return false;
    }
    let seed: [u8; 32] = body[117..149].try_into().unwrap();
    if seed == [0u8; 32] {
        return false;
    }
    derive_fip107_region_indices(&seed, mask).as_ref() == Some(region_indices)
}

/// Verifies that the 32-byte challenge seed committed in `body[117..149]` is non-zero and
/// cryptographically derives `region_indices` (`[NODE-M10]`).
pub fn verify_region_schedule_seed(body: &[u8], region_indices: &[u32; 32]) -> bool {
    if verify_region_schedule_seed_masked(body, region_indices, 0x7F_FFFF) {
        return true;
    }
    // `[ZK-08]` Reduced power-of-two fixture masks are strictly test-only; production builds enforce 0x7F_FFFF!
    #[cfg(test)]
    {
        if body.len() >= 149 {
            let seed: [u8; 32] = body[117..149].try_into().unwrap();
            if seed != [0u8; 32]
                && (6u32..23).any(|bits| {
                    let mask = (1u32 << bits) - 1;
                    region_indices.iter().all(|&ri| ri <= mask)
                        && derive_fip107_region_indices(&seed, mask).as_ref() == Some(region_indices)
                })
            {
                return true;
            }
        }
    }
    false
}

/// Verifies a `FIP-107` response against a binary Poseidon2-16 `comm_r` tree (`ZK-002`).
fn verify_openings_binary_poseidon2(
    bytes: &[u8],
    provider_pubkey: &[u8],
    expected_comm_r: Option<&[u8; 32]>,
    region_indices: Option<&[u32; 32]>,
    body_digest: [u8; 32],
    sector_depth: usize,
) -> bool {
    if !(7..=30).contains(&sector_depth) || bytes.len() != FIP107_RESPONSE_BYTES {
        return false;
    }
    let upper_depth = sector_depth - 7;
    let region_mask = ((1u64 << upper_depth) - 1) as u32;
    let body = &bytes[..FIP107_BODY_BYTES];
    let sig = &bytes[FIP107_BODY_BYTES..];
    if body[0] != 0x01 {
        return false;
    }
    if let Some(idxs) = region_indices {
        for (i, &ri) in idxs.iter().enumerate() {
            if u64::from(ri) >= (1u64 << upper_depth) || idxs[..i].contains(&ri) {
                return false;
            }
        }
        if !verify_region_schedule_seed_masked(body, idxs, region_mask) {
            return false;
        }
    }
    if !verify_signature(SigAlg::MlDsa65, provider_pubkey, &body_digest, sig) {
        return false;
    }

    let openings = &body[149..];
    for q in 0..32usize {
        let off = q * FIP107_OPENING_BYTES;
        let region = &openings[off..off + 4096];
        let sibs = &openings[off + 4096..off + FIP107_OPENING_BYTES];

        // Fold 128 canonical 32-byte leaves through 7 binary Poseidon2-16 levels to obtain region root.
        let mut nodes = [[0u8; 32]; 128];
        for (dst, chunk) in nodes.iter_mut().zip(region.chunks_exact(32)) {
            dst.copy_from_slice(chunk);
        }
        let mut width = 128usize;
        while width > 1 {
            let half = width / 2;
            for i in 0..half {
                let Ok(h) = koala_merkle_hash_bytes32_strict(&nodes[2 * i], &nodes[2 * i + 1]) else {
                    return false;
                };
                nodes[i] = h;
            }
            width = half;
        }
        let mut cur = nodes[0];

        let mut idx = region_indices.map(|a| a[q]).unwrap_or(0) as usize;
        for bit in 0..upper_depth {
            let sib_off = bit * 32;
            let sib: [u8; 32] = sibs[sib_off..sib_off + 32].try_into().unwrap();
            let next = if (idx & 1) == 1 {
                koala_merkle_hash_bytes32_strict(&sib, &cur)
            } else {
                koala_merkle_hash_bytes32_strict(&cur, &sib)
            };
            let Ok(h) = next else {
                return false;
            };
            cur = h;
            idx >>= 1;
        }
        // Require canonical zero-padding on all trailing unused sibling slots.
        if sibs[upper_depth * 32..].iter().any(|&b| b != 0) {
            return false;
        }

        if let Some(comm_r) = expected_comm_r {
            if &cur != comm_r {
                return false;
            }
        }
    }
    true
}

// Only called with the digest computed from this same immutable job.
fn verify_openings(
    bytes: &[u8],
    provider_pubkey: &[u8],
    expected_comm_r: Option<&[u8; 32]>,
    region_indices: Option<&[u32; 32]>,
    body_digest: [u8; 32],
) -> bool {
    verify_openings_binary_poseidon2(
        bytes,
        provider_pubkey,
        expected_comm_r,
        region_indices,
        body_digest,
        30,
    )
}

fn verify_openings_octary(
    bytes: &[u8],
    provider_pubkey: &[u8],
    expected_comm_r: Option<&[u8; 32]>,
    region_indices: Option<&[u32; 32]>,
    body_digest: [u8; 32],
) -> bool {
    let body = &bytes[..FIP107_BODY_BYTES];
    let sig = &bytes[FIP107_BODY_BYTES..];
    if body[0] != 0x01 {
        return false;
    }
    // Enforce FIP-107 §3.2: all 32 opening region indices MUST be strictly distinct AND derived
    // from the signed challenge seed committed at `body[117..149]` (`[NODE-M10]`)!
    if let Some(idxs) = region_indices {
        // Fixed 32-element set. Avoid a fresh allocation and hash seed per job.
        for (i, &ri) in idxs.iter().enumerate() {
            if ri >= (1 << 23) || idxs[..i].contains(&ri) {
                return false;
            }
        }
        if !verify_region_schedule_seed(body, idxs) {
            return false;
        }
    }
    if !verify_signature(SigAlg::MlDsa65, provider_pubkey, &body_digest, sig) {
        return false;
    }

    let openings = &body[149..];
    for q in 0..32usize {
        let off = q * FIP107_OPENING_BYTES;
        let region = &openings[off..off + 4096];
        let sibs = &openings[off + 4096..off + FIP107_OPENING_BYTES];

        // Level 0: 128 consecutive 32-byte leaves -> 16 groups of 8 (16 hashes) using distinct
        // `OCTARY_LEAF_TAG` (`STORAGE-014`) to eliminate leaf/internal-node second-preimage ambiguity.
        let mut lvl1 = [[0u8; 32]; 16];
        for (result, chunk) in lvl1.iter_mut().zip(region.chunks_exact(256)) {
            *result = octary_leaf_hash(chunk);
        }

        // Level 1: 16 nodes -> 2 groups of 8 (2 hashes).
        let mut sub0 = [[0u8; 32]; 8];
        let mut sub1 = [[0u8; 32]; 8];
        sub0.copy_from_slice(&lvl1[0..8]);
        sub1.copy_from_slice(&lvl1[8..16]);
        let r0 = octary_hash8(&sub0);
        let r1 = octary_hash8(&sub1);

        let reg_idx = region_indices.map(|a| a[q]).unwrap_or(0);
        let pair_pos = ((reg_idx % 4) * 2) as usize;
        // Level 2: parent has r0 at pair_pos, r1 at pair_pos+1, and 6 siblings (1 hash).
        let mut p_children = [[0u8; 32]; 8];
        let mut sib_cursor = 0usize;
        for c in 0..8usize {
            if c == pair_pos {
                p_children[c] = r0;
            } else if c == pair_pos + 1 {
                p_children[c] = r1;
            } else {
                p_children[c].copy_from_slice(&sibs[sib_cursor..sib_cursor + 32]);
                sib_cursor += 32;
            }
        }
        let mut cur = octary_hash8(&p_children);
        let mut idx = (reg_idx / 4) as usize;

        // Levels 3..=9: 7 levels of arity 8, consuming 7 siblings per level (7 hashes).
        for _ in 0..7 {
            let child_pos = idx % 8;
            let mut lvl_children = [[0u8; 32]; 8];
            for c in 0..8usize {
                if c == child_pos {
                    lvl_children[c] = cur;
                } else {
                    lvl_children[c].copy_from_slice(&sibs[sib_cursor..sib_cursor + 32]);
                    sib_cursor += 32;
                }
            }
            cur = octary_hash8(&lvl_children);
            idx /= 8;
        }
        debug_assert_eq!(sib_cursor, 55 * 32);

        if let Some(comm_r) = expected_comm_r {
            if &cur != comm_r {
                return false;
            }
        }
    }
    true
}

// Do not share a proof cache entry across keys, replicas or schedules.
// Keep the window verdict separate so a late duplicate cannot overwrite a pass.
fn validate_dimensions(job: &PostVerifyJob) -> Result<(), &'static str> {
    job.expected_comm_r.ok_or("missing replica root")?;
    job.region_indices.ok_or("missing region schedule")?;
    if job.provider_pubkey.len() != 1952 || job.response_bytes.len() != FIP107_RESPONSE_BYTES {
        return Err("invalid observation dimensions");
    }
    Ok(())
}

fn job_keys(job: &PostVerifyJob) -> Result<Keys, &'static str> {
    validate_dimensions(job)?;
    let root = job.expected_comm_r.unwrap();
    let indices = job.region_indices.unwrap();
    // One pass over the signed body for both verification and the local cache.
    // The signature is a separate fixed-length input. Never cache by message alone.
    let (body, signature) = job.response_bytes.split_at(FIP107_BODY_BYTES);
    let signed = response_digest(body);
    // Preserve the v2 byte layout while absorbing the common prefix once.
    let mut context = Sha3_256::new()
        .chain_update(b"fort:post:cache:v2:")
        .chain_update(signed)
        .chain_update(signature)
        .chain_update(&job.provider_pubkey)
        .chain_update(root);
    for i in indices {
        context.update(i.to_le_bytes());
    }
    let proof = context.clone().finalize().into();
    for n in [job.arrived_slot, job.close_slot, job.valid_opportunities as u64,
              job.required_opportunities as u64] {
        context.update(n.to_le_bytes());
    }
    Ok((proof, context.finalize().into(), signed))
}

type Keys = ([u8; 32], [u8; 32], [u8; 32]);
enum Ticket {
    Known(Keys),
    Deferred(tokio::sync::oneshot::Sender<([u8; 32], PostAuditOutcome)>),
}
type QueuedJob = (PostVerifyJob, Ticket, Instant);

/// Call only in a dedicated, non-reused audit thread. Scheduling is advisory.
/// Neither correctness nor deadlines depend on this hint succeeding.
pub fn background_audit_thread() {
    #[cfg(target_os = "macos")]
    {
        extern "C" {
            fn pthread_set_qos_class_self_np(class: u32, priority: i32) -> i32;
        }
        // SAFETY: Apple <sys/qos.h> QOS_CLASS_BACKGROUND, relative priority zero.
        // Keep audit CPU and disk work below both UI and utility-class clients.
        if unsafe { pthread_set_qos_class_self_np(0x09, 0) } != 0 {
            tracing::warn!("audit thread QoS unavailable");
        }
    }
    #[cfg(target_os = "linux")]
    {
        extern "C" {
            fn nice(increment: i32) -> i32;
        }
        // SAFETY: Linux nice(2) applies to the calling thread only.
        unsafe {
            nice(5);
        }
    }
}

/// Capture a due challenge before admitting a transaction. Release the disk
/// worker only once its receipt is certified. Deadlines include this delay.
/// A full or stopped worker is an explicit miss, never a blocking send.
#[must_use]
pub struct DueAudit {
    epoch: u64,
    due: Instant,
}

impl DueAudit {
    pub fn new(epoch: u64, due: Instant) -> Self {
        Self { epoch, due }
    }

    pub fn release(self, tx: &std::sync::mpsc::SyncSender<(u64, Instant)>) -> Result<(), &'static str> {
        use std::sync::mpsc::TrySendError;
        tx.try_send((self.epoch, self.due)).map_err(|e| match e {
            TrySendError::Full(_) => "audit feeder full",
            TrySendError::Disconnected(_) => "audit feeder stopped",
        })
    }
}

#[test]
fn audit_release_keeps_due_time_and_reports_overload() {
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let due = Instant::now();
    DueAudit::new(1, due).release(&tx).unwrap();
    assert_eq!(DueAudit::new(2, due).release(&tx), Err("audit feeder full"));
    assert_eq!(rx.recv().unwrap(), (1, due));
    drop(rx);
    assert_eq!(DueAudit::new(3, due).release(&tx), Err("audit feeder stopped"));
}

/// Bounded asynchronous off-path verifier pipeline for FIP-107 PoSt responses.
pub struct PostAuditPipeline {
    tx: mpsc::Sender<QueuedJob>,
    shared: Arc<Mutex<PipelineShared>>,
    max_queue_items: usize,
    max_queue_bytes: usize,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl PostAuditPipeline {
    pub fn start(max_queue_items: usize, max_queue_bytes: usize) -> Self {
        let cap = max_queue_items.clamp(1, DEFAULT_MAX_QUEUE_ITEMS);
        let (tx, mut rx) = mpsc::channel::<QueuedJob>(cap);
        let shared = Arc::new(Mutex::new(PipelineShared {
            verified_digests: HashSet::with_capacity(DEFAULT_MAX_CACHE_ENTRIES),
            proof_order: VecDeque::with_capacity(DEFAULT_MAX_CACHE_ENTRIES),
            window_order: VecDeque::with_capacity(DEFAULT_MAX_CACHE_ENTRIES),
            outcomes: HashMap::with_capacity(DEFAULT_MAX_CACHE_ENTRIES),
            verify_samples_us: VecDeque::with_capacity(1024),
            stats: PostPipelineStats::default(),
        }));
        let shared_w = shared.clone();
        let worker = std::thread::spawn(move || {
            background_audit_thread();
            while let Some((job, ticket, admitted)) = rx.blocking_recv() {
                let job_len = job.response_bytes.len();
                let queue_wait_us = admitted.elapsed().as_micros() as u64;
                let t_verify = Instant::now();
                let (digest, window, signed) = match &ticket {
                    Ticket::Known(keys) => *keys,
                    Ticket::Deferred(_) => job_keys(&job).expect("validated before enqueue"),
                };
                let cached_valid = {
                    let st = shared_w.lock().unwrap();
                    st.verified_digests.contains(&digest).then_some(true)
                };
                let proof_valid = cached_valid.unwrap_or_else(|| {
                    verify_openings(
                        &job.response_bytes,
                        &job.provider_pubkey,
                        job.expected_comm_r.as_ref(),
                        job.region_indices.as_ref(),
                        signed,
                    )
                });
                let verify_us = t_verify.elapsed().as_micros() as u64;
                let outcome = classify_post_audit_window(
                    job.arrived_slot,
                    job.close_slot,
                    job.valid_opportunities,
                    job.required_opportunities,
                    proof_valid,
                );
                let mut st = shared_w.lock().unwrap();
                st.stats.max_queue_wait_us = st.stats.max_queue_wait_us.max(queue_wait_us);
                st.stats.cache_hits += u64::from(cached_valid.is_some());
                st.stats.in_flight_items -= 1;
                st.stats.in_flight_bytes -= job_len;
                let elapsed = job
                    .enqueued_at
                    .map_or(0, |t| t.elapsed().as_micros() as u64);
                st.stats.max_end_to_end_us = st.stats.max_end_to_end_us.max(elapsed);
                st.record(digest, window, proof_valid, outcome);
                if cached_valid.is_none() {
                    st.stats.worst_verify_us = st.stats.worst_verify_us.max(verify_us);
                    if st.verify_samples_us.len() >= 1024 {
                        st.verify_samples_us.pop_front();
                    }
                    st.verify_samples_us.push_back(verify_us);
                    st.stats.verification_samples = st.verify_samples_us.len();
                }
                match outcome {
                    PostAuditOutcome::Accepted => st.stats.accepted += 1,
                    PostAuditOutcome::LateRejected => st.stats.late_rejected += 1,
                    PostAuditOutcome::Unassessed => st.stats.unassessed += 1,
                    PostAuditOutcome::Invalid => st.stats.invalid += 1,
                }
                drop(st);
                if let Ticket::Deferred(done) = ticket {
                    let _ = done.send((window, outcome));
                }
            }
        });
        Self {
            tx,
            shared,
            max_queue_items: cap,
            max_queue_bytes: max_queue_bytes.clamp(FIP107_RESPONSE_BYTES, DEFAULT_MAX_QUEUE_BYTES),
            worker: Some(worker),
        }
    }

    /// Only fixed-size dimension checks and admission run on the submitting thread.
    /// Dropping the receiver does not discard the audit or change accounting.
    pub fn try_submit(
        &self,
        job: PostVerifyJob,
    ) -> Result<tokio::sync::oneshot::Receiver<([u8; 32], PostAuditOutcome)>, &'static str> {
        validate_dimensions(&job)?;
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.admit(job, Ticket::Deferred(tx))?;
        Ok(rx)
    }

    /// Compatibility API for callers needing the window identifier immediately.
    pub fn try_enqueue(&self, mut job: PostVerifyJob) -> Result<[u8; 32], &'static str> {
        job.enqueued_at.get_or_insert_with(Instant::now);
        let keys = job_keys(&job)?;
        self.admit(job, Ticket::Known(keys))?;
        Ok(keys.1)
    }

    fn admit(&self, mut job: PostVerifyJob, ticket: Ticket) -> Result<(), &'static str> {
        job.enqueued_at.get_or_insert_with(Instant::now);
        let len = job.response_bytes.len();
        {
            let mut st = self.shared.lock().unwrap();
            if st.stats.in_flight_items >= self.max_queue_items {
                st.stats.dropped_full += 1;
                return Err("post pipeline item queue full");
            }
            if st.stats.in_flight_bytes.saturating_add(len) > self.max_queue_bytes {
                st.stats.dropped_full += 1;
                return Err("post pipeline byte queue full");
            }
            st.stats.in_flight_items += 1;
            st.stats.in_flight_bytes += len;
            st.stats.enqueued += 1;
        }
        match self.tx.try_send((job, ticket, Instant::now())) {
            Ok(()) => Ok(()),
            Err(_) => {
                let mut st = self.shared.lock().unwrap();
                st.stats.enqueued -= 1;
                st.stats.in_flight_items = st.stats.in_flight_items.saturating_sub(1);
                st.stats.in_flight_bytes = st.stats.in_flight_bytes.saturating_sub(len);
                st.stats.dropped_full += 1;
                Err("post pipeline item queue full")
            }
        }
    }

    /// O(1) lookup for already verified digest without touching the user finality path.
    pub fn lookup_outcome(&self, digest: &[u8; 32]) -> Option<PostAuditOutcome> {
        self.shared.lock().unwrap().outcomes.get(digest).copied()
    }

    /// The key is the window identifier returned by try_enqueue, never a bare payload hash.
    pub fn is_verified_cached(&self, window: &[u8; 32]) -> bool {
        self.lookup_outcome(window) == Some(PostAuditOutcome::Accepted)
    }

    pub fn stats(&self) -> PostPipelineStats {
        Self::snapshot(&self.shared)
    }

    fn snapshot(shared: &Mutex<PipelineShared>) -> PostPipelineStats {
        let (mut stats, mut samples) = {
            let st = shared.lock().unwrap();
            (
                st.stats.clone(),
                st.verify_samples_us.iter().copied().collect::<Vec<_>>(),
            )
        };
        if !samples.is_empty() {
            let rank = (samples.len() * 99).div_ceil(100) - 1;
            stats.p99_verify_us = *samples.select_nth_unstable(rank).1;
        }
        stats
    }

    pub async fn drain_and_shutdown(mut self) -> PostPipelineStats {
        drop(self.tx);
        if let Some(handle) = self.worker.take() {
            tokio::task::spawn_blocking(move || handle.join())
                .await
                .expect("failed to join observation worker")
                .expect("observation worker stopped unexpectedly");
        }
        Self::snapshot(&self.shared)
    }
}

#[tokio::test]
async fn smallest_queue_accepts_one_complete_response() {
    let pipe = PostAuditPipeline::start(0, 0);
    assert_eq!(pipe.max_queue_items, 1);
    assert_eq!(pipe.max_queue_bytes, FIP107_RESPONSE_BYTES);
    let pending = pipe
        .try_submit(PostVerifyJob {
            response_bytes: vec![0; FIP107_RESPONSE_BYTES],
            provider_pubkey: vec![0; 1952],
            expected_comm_r: Some([0; 32]),
            region_indices: Some(std::array::from_fn(|i| i as u32)),
            arrived_slot: 3,
            close_slot: 60,
            valid_opportunities: 24,
            required_opportunities: 18,
            enqueued_at: None,
        })
        .unwrap();
    assert_eq!(pending.await.unwrap().1, PostAuditOutcome::Invalid);
    let stats = pipe.drain_and_shutdown().await;
    assert_eq!(
        (stats.enqueued, stats.invalid, stats.in_flight_items),
        (1, 1, 0)
    );
}

#[tokio::test]
async fn rolling_caches_evict_one_entry_and_keep_verdicts_distinct() {
    let pipe = PostAuditPipeline::start(8, DEFAULT_MAX_QUEUE_BYTES);
    let key = |i: usize| sha3_256(&i.to_le_bytes());
    {
        let mut st = pipe.shared.lock().unwrap();
        for i in 0..=DEFAULT_MAX_CACHE_ENTRIES {
            for _ in 0..2 {
                st.record(key(i), key(i), true, PostAuditOutcome::Accepted);
            }
        }
        assert_eq!(st.proof_order.len(), DEFAULT_MAX_CACHE_ENTRIES);
        assert_eq!(st.window_order.len(), DEFAULT_MAX_CACHE_ENTRIES);
        assert!(!st.verified_digests.contains(&key(0)));
        assert!(st.verified_digests.contains(&key(1)));
        st.record(key(1), key(3000), false, PostAuditOutcome::Invalid);
        assert_eq!(st.verified_digests.len(), DEFAULT_MAX_CACHE_ENTRIES);
        assert_eq!(st.outcomes.len(), DEFAULT_MAX_CACHE_ENTRIES);
    }
    assert!(pipe.lookup_outcome(&key(1)).is_none());
    assert!(pipe.is_verified_cached(&key(2)));
    assert!(!pipe.is_verified_cached(&key(3000)));
    pipe.drain_and_shutdown().await;
}

#[test]
fn node_m10_verify_region_schedule_seed_rejects_unbound_indices() {
    let seed = sha3_256(b"fort:post:test-seed:v051");
    let valid_idxs = derive_fip107_region_indices(&seed, 0x7F_FFFF).unwrap();
    let mut body = vec![0u8; 149];
    body[0] = 1;
    body[117..149].copy_from_slice(&seed);
    assert!(verify_region_schedule_seed(&body, &valid_idxs));

    // Tampering any index MUST fail seed binding!
    let mut forged = valid_idxs;
    forged[0] ^= 1;
    assert!(!verify_region_schedule_seed(&body, &forged));

    // Zero seed MUST fail!
    body[117..149].fill(0);
    assert!(!verify_region_schedule_seed(&body, &valid_idxs));
}

#[test]
fn zk_002_binary_poseidon2_post_openings_verify_and_reject_tamper() {
    let depth = 14usize;
    let leaf_count = 1usize << depth; // 16,384 leaves -> 128 regions of 128 leaves
    let kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let leaves: Vec<[u8; 32]> = (0..leaf_count)
        .map(|i| fort_crypto::hash_bytes_to_koala_bytes32(&(i as u64).to_le_bytes()))
        .collect();
    let mut tree = Vec::with_capacity(depth + 1);
    tree.push(leaves);
    for d in 0..depth {
        let prev = &tree[d];
        let mut lvl = Vec::with_capacity(prev.len() / 2);
        for pair in prev.chunks_exact(2) {
            lvl.push(koala_merkle_hash_bytes32_strict(&pair[0], &pair[1]).unwrap());
        }
        tree.push(lvl);
    }
    let comm_r = tree.last().unwrap()[0];
    let seed = sha3_256(b"zk002-test-seed");
    let (idxs, mut resp) = build_fip107_binary_poseidon2_response(
        4314,
        [0x11; 32],
        [0x22; 32],
        [0x33; 32],
        1,
        0,
        seed,
        &tree,
        &kp,
    )
    .unwrap();
    assert!(verify_fip107_binary_poseidon2_response_bytes(
        &resp,
        &kp.pubkey,
        Some(&comm_r),
        Some(&idxs),
        depth,
    ));
    // Mutate trailing unused sibling zero-padding -> rejected
    resp[149 + 4096 + 32] = 1;
    assert!(!verify_fip107_binary_poseidon2_response_bytes(
        &resp,
        &kp.pubkey,
        Some(&comm_r),
        Some(&idxs),
        depth,
    ));
}
