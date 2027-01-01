//! Pre-Mainnet Database + `BlockTSA` Timestamping + Post-Genesis Mainnet Switch (`FIP-120`).
//!
//! Phases (`BOUNTY_PHASE` env or persisted post-cutover state):
//! - **`pre-mainnet`** (default at launch!):
//!   - Stores all encrypted reports, attachments, commitments, amendments, triage records, and
//!     receipts durably in `solid-storage` (NEVER writes pre-mainnet reports to disposable Maranaia!).
//!   - Uses `chain_binding = 0u64` (LE) (`PRE_MAINNET_CHAIN_BINDING = 0`).
//!   - Batches pending pre-mainnet commitments into a deterministic 32-byte `SHA3-256` Fortitude
//!     Merkle root (`fortRoot`), computes 64-byte
//!     `blocktsaDigest = SHA-512("fort:bounty:blocktsa:v1:" || fortRoot || count_u32_le || createdAtMs_u64_le)`,
//!     submits `POST https://blocktsa.com/submit/0x<blocktsaDigest>` (honoring 1 new digest/min rate
//!     limit & `Retry-After`), polls `GET /0x<digest>/status` and `GET /0x<digest>/proof`, verifies
//!     BlockTSA's SHA-512 RFC 9162 Merkle proof locally, persists the portable Base Mainnet BlockTSA
//!     proof JSON, and issues ML-DSA-65 signed researcher receipts!
//! - **`mainnet`** (after Tim flicks the switch post-Mainnet genesis via `cutover/prepare` +
//!   `cutover/activate`):
//!   - All post-mainnet reports use `chain_binding = 4134u64` (LE) and anchor directly on Mainnet `4134`.
//! - **`maranaia`** (optional testnet sandbox mode):
//!   - Uses `chain_binding = 4314u64` (LE).

use crate::crypto::{
    self, fip4_push_bytes, fip4_push_str, fip4_selector, genesis_hash_bytes_for_chain, sha3_256,
    BackendSigningKeyring, FORTITUDE_BUG_BOUNTY_PROXY_4134, FORTITUDE_BUG_BOUNTY_PROXY_4314,
};
use crate::runtime;
use crate::storage_crypto::{get_encrypted_json, put_encrypted_json, query_encrypted_json};
use crate::store::TABLE_ANCHORS;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest as _, Sha512};
use sha3::Sha3_256;

pub const PRE_MAINNET_CHAIN_BINDING: u64 = 0;
pub const MAINNET_CHAIN_BINDING: u64 = 4134;
pub const MARANAIA_CHAIN_BINDING: u64 = 4314;

pub const DEFAULT_BLOCKTSA_URL: &str = "https://blocktsa.com";
pub const HONEYPOT_ORIGIN: &str = "https://honeypot.grexie.com";

const SCHEMA_PHASE: &str = "phase_state_v1";
const SCHEMA_ANCHOR_LEAF: &str = "anchor_leaf_v1";
const SCHEMA_TSA_BATCH: &str = "blocktsa_batch_v1";
const SCHEMA_TSA_RL: &str = "blocktsa_rl_v1";
const SCHEMA_CUTOVER: &str = "cutover_manifest_v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PhaseState {
    pub phase: String, // "pre-mainnet" | "mainnet" | "maranaia"
    pub chain_binding: u64,
    pub bounty_contract_4134: Option<String>,
    pub bounty_contract_4314: Option<String>,
    pub cutover_activated_at_ms: Option<u64>,
    pub mainnet_import_tx_hash: Option<String>,
    pub mainnet_finalize_tx_hash: Option<String>,
    pub cutover_manifest_sha3: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnchorLeaf {
    pub seq: u64,
    pub anchor_id: String,
    pub kind: String, // "report" | "amendment"
    pub report_id: String,
    pub phase: String,
    pub chain_binding: u64,
    pub commitment_hex: String, // 64-hex (32B)
    pub created_at_ms: u64,
    pub batch_id: Option<String>,
    pub merkle_index: Option<u32>,
    pub merkle_count: Option<u32>,
    pub fort_merkle_root: Option<String>,
    pub fort_merkle_proof: Option<Vec<MerkleProofStep>>,
    pub blocktsa_digest: Option<String>,
    pub onchain_tx_hash: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleProofStep {
    pub side: String, // "left" | "right"
    pub hash: String, // "0x..."
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockTsaBatch {
    pub batch_id: String,
    pub created_at_ms: u64,
    pub fort_merkle_root: String, // 64-hex (32B SHA3-256)
    pub leaf_count: u32,
    pub anchor_ids: Vec<String>,
    pub leaf_commitments: Vec<String>,
    pub blocktsa_digest: String, // 128-hex (64B SHA-512)
    pub blocktsa_url: String,
    pub status: String, // "queued" | "rate_limited" | "submitted" | "pending" | "safe" | "finalized"
    pub retry_after_ms: Option<u64>,
    pub submitted_at_ms: Option<u64>,
    pub blocktsa_status_json: Option<Value>,
    pub blocktsa_proof_json: Option<Value>,
    #[serde(default)]
    pub blocktsa_tx_hash: Option<String>,
    #[serde(default)]
    pub blocktsa_chain_id: Option<u64>,
    pub proof_verified_locally: bool,
    pub manifest_signature: Value,
}

/// Extracts `(transaction_hash, chain_id)` from BlockTSA proof or status JSON per
/// `blocktsa/docs/proof-file.md` (`transaction`, `chainId` = 8453 on Base Mainnet).
pub fn extract_blocktsa_chain_evidence(
    proof_json: Option<&Value>,
    status_json: Option<&Value>,
) -> (Option<String>, Option<u64>) {
    let pick_tx = |v: &Value| -> Option<String> {
        for key in ["transaction", "txHash", "tx_hash", "blocktsa_tx_hash"] {
            if let Some(s) = v.get(key).and_then(Value::as_str) {
                let clean = s.trim();
                if !clean.is_empty() {
                    return Some(clean.to_string());
                }
            }
        }
        None
    };
    let pick_chain = |v: &Value| -> Option<u64> {
        for key in ["chainId", "chain_id"] {
            if let Some(c) = v.get(key).and_then(Value::as_u64) {
                if c > 0 {
                    return Some(c);
                }
            }
        }
        None
    };
    let tx = proof_json
        .and_then(pick_tx)
        .or_else(|| status_json.and_then(pick_tx));
    let chain = proof_json
        .and_then(pick_chain)
        .or_else(|| status_json.and_then(pick_chain))
        .or_else(|| tx.as_ref().map(|_| 8453u64));
    (tx, chain)
}

pub fn load_phase_state() -> PhaseState {
    if let Ok(Some(val)) = get_encrypted_json(TABLE_ANCHORS, "PHASE_STATE", None, SCHEMA_PHASE) {
        if let Ok(st) = serde_json::from_value::<PhaseState>(val) {
            return st;
        }
    }
    let env_phase = runtime::env_var("BOUNTY_PHASE")
        .unwrap_or_else(|| "pre-mainnet".to_string())
        .trim()
        .to_ascii_lowercase();
    let (phase, chain_binding) = match env_phase.as_str() {
        "mainnet" => ("mainnet".to_string(), MAINNET_CHAIN_BINDING),
        "maranaia" => ("maranaia".to_string(), MARANAIA_CHAIN_BINDING),
        _ => ("pre-mainnet".to_string(), PRE_MAINNET_CHAIN_BINDING),
    };
    PhaseState {
        phase,
        chain_binding,
        bounty_contract_4134: Some(
            runtime::env_var("FORT_BOUNTY_CONTRACT_4134")
                .unwrap_or_else(|| FORTITUDE_BUG_BOUNTY_PROXY_4134.to_string()),
        ),
        bounty_contract_4314: Some(
            runtime::env_var("FORT_BOUNTY_CONTRACT_4314")
                .unwrap_or_else(|| FORTITUDE_BUG_BOUNTY_PROXY_4314.to_string()),
        ),
        cutover_activated_at_ms: None,
        mainnet_import_tx_hash: None,
        mainnet_finalize_tx_hash: None,
        cutover_manifest_sha3: None,
    }
}

pub fn current_phase() -> String {
    load_phase_state().phase
}

pub fn current_chain_binding() -> u64 {
    load_phase_state().chain_binding
}

pub fn blocktsa_base_url() -> String {
    runtime::env_var("BLOCKTSA_URL")
        .unwrap_or_else(|| DEFAULT_BLOCKTSA_URL.to_string())
        .trim_end_matches('/')
        .to_string()
}

// ============================================================================
// Fortitude SHA3-256 Bit-Indexed Binary Merkle Tree (`FortitudeBugBountyPayout._verifyMerkle`)
// ============================================================================

/// Exact on-chain `FortitudeBugBountyPayout.for::_verifyMerkle` internal node hash:
/// `SHA3-256("fort:bounty:node:v1:" || left[32] || right[32])`.
/// Leaves are raw 32-byte `reportCommitment` values (NO leaf prefix!).
fn fort_merkle_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"fort:bounty:node:v1:");
    h.update(left);
    h.update(right);
    h.finalize().into()
}

fn largest_power_of_two_less_than(n: usize) -> usize {
    debug_assert!(n > 1);
    let mut k = 1usize;
    while (k << 1) < n {
        k <<= 1;
    }
    k
}

fn build_padded_merkle_level(leaves: &[[u8; 32]]) -> Vec<[u8; 32]> {
    let cap = leaves.len().next_power_of_two();
    let mut level = Vec::with_capacity(cap);
    level.extend_from_slice(leaves);
    // Pad to next power-of-two with zero leaves so bit-indexed `(leafIndex >> i) & 1`
    // in `FortitudeBugBountyPayout.for::_verifyMerkle` verifies every leaf 0..leaves.len().
    level.resize(cap, [0u8; 32]);
    level
}

pub fn compute_fort_merkle_root(leaves: &[[u8; 32]]) -> Result<[u8; 32], String> {
    if leaves.is_empty() {
        return Err("cannot compute Merkle root of empty slice".into());
    }
    if leaves.len() == 1 {
        return Ok(leaves[0]);
    }
    let mut level = build_padded_merkle_level(leaves);
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.chunks_exact(2) {
            next.push(fort_merkle_node(&pair[0], &pair[1]));
        }
        level = next;
    }
    Ok(level[0])
}

pub fn compute_fort_merkle_proof(
    leaves: &[[u8; 32]],
    index: usize,
) -> Result<Vec<MerkleProofStep>, String> {
    if leaves.is_empty() || index >= leaves.len() {
        return Err("Merkle leaf index out of bounds".into());
    }
    if leaves.len() == 1 {
        return Ok(Vec::new());
    }
    let mut level = build_padded_merkle_level(leaves);
    let mut idx = index;
    let mut proof = Vec::new();
    while level.len() > 1 {
        let sib_idx = idx ^ 1;
        let side = if (idx & 1) == 0 { "right" } else { "left" };
        proof.push(MerkleProofStep {
            side: side.to_string(),
            hash: format!("0x{}", hex::encode(level[sib_idx])),
        });
        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.chunks_exact(2) {
            next.push(fort_merkle_node(&pair[0], &pair[1]));
        }
        level = next;
        idx >>= 1;
    }
    Ok(proof)
}

pub fn verify_fort_merkle_proof(
    commitment_32: &[u8; 32],
    proof: &[MerkleProofStep],
    expected_root_32: &[u8; 32],
) -> bool {
    let mut acc = *commitment_32;
    for step in proof {
        let Ok(sib_vec) = hex::decode(step.hash.trim().trim_start_matches("0x")) else {
            return false;
        };
        if sib_vec.len() != 32 {
            return false;
        }
        let mut sib = [0u8; 32];
        sib.copy_from_slice(&sib_vec);
        acc = match step.side.as_str() {
            "left" => fort_merkle_node(&sib, &acc),
            "right" => fort_merkle_node(&acc, &sib),
            _ => return false,
        };
    }
    acc == *expected_root_32
}

/// Exact bit-indexed verification identical to `FortitudeBugBountyPayout.for::_verifyMerkle`.
pub fn verify_fort_merkle_proof_onchain(
    root: &[u8; 32],
    leaf: &[u8; 32],
    proof: &[[u8; 32]],
    leaf_index: u64,
) -> bool {
    let mut cur = *leaf;
    for (i, sib) in proof.iter().enumerate() {
        if ((leaf_index >> i) & 1) == 0 {
            cur = fort_merkle_node(&cur, sib);
        } else {
            cur = fort_merkle_node(sib, &cur);
        }
    }
    cur == *root
}

/// Computes exact 64-byte BlockTSA digest:
/// `blocktsaDigest = SHA-512("fort:bounty:blocktsa:v1:" || fortRoot_32B || count_u32_le || createdAtMs_u64_le)`
pub fn compute_blocktsa_digest(fort_root: &[u8; 32], count: u32, created_at_ms: u64) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(b"fort:bounty:blocktsa:v1:");
    h.update(fort_root);
    h.update(&count.to_le_bytes());
    h.update(&created_at_ms.to_le_bytes());
    h.finalize().into()
}

/// Independently verifies a BlockTSA `blocktsa-merkle-sha512-v1` proof JSON per `blocktsa/PROTOCOL.md`:
/// - `leaf(h) = SHA512(0x00 || (0x01 if 32B else 0x02) || h)`
/// - `node(l, r) = SHA512(0x01 || l || r)`
/// - Derives exact expected directions from `(leafIndex, leafCount)` via largest-power-of-two split!
pub fn verify_blocktsa_proof_json(expected_digest_hex: &str, proof: &Value) -> Result<(), String> {
    let version = proof.get("version").and_then(Value::as_u64).unwrap_or(0);
    if version != 1 {
        return Err("BlockTSA proof version must be 1".into());
    }
    let alg = proof
        .get("commitmentAlgorithm")
        .and_then(Value::as_str)
        .unwrap_or("");
    if alg != "blocktsa-merkle-sha512-v1" {
        return Err(format!("unexpected BlockTSA commitmentAlgorithm `{alg}`"));
    }
    let doc_hash_str = proof
        .get("documentHash")
        .and_then(Value::as_str)
        .ok_or_else(|| "BlockTSA proof missing documentHash".to_string())?;
    let clean_doc = doc_hash_str.trim().trim_start_matches("0x").to_ascii_lowercase();
    let clean_exp = expected_digest_hex
        .trim()
        .trim_start_matches("0x")
        .to_ascii_lowercase();
    if clean_doc != clean_exp {
        return Err("BlockTSA proof documentHash does not match batch blocktsaDigest".into());
    }
    let doc_bytes = hex::decode(&clean_doc).map_err(|_| "invalid documentHash hex")?;
    let alg_byte = match doc_bytes.len() {
        32 => 0x01u8,
        64 => 0x02u8,
        _ => return Err("BlockTSA documentHash must be 32 or 64 bytes".into()),
    };
    let root_hex = proof
        .get("merkleRoot")
        .and_then(Value::as_str)
        .ok_or_else(|| "BlockTSA proof missing merkleRoot".to_string())?
        .trim()
        .trim_start_matches("0x");
    let expected_root = hex::decode(root_hex).map_err(|_| "invalid merkleRoot hex")?;
    if expected_root.len() != 64 {
        return Err("BlockTSA merkleRoot must be 64 bytes".into());
    }
    let leaf_index = proof
        .get("leafIndex")
        .and_then(Value::as_u64)
        .ok_or_else(|| "BlockTSA proof missing leafIndex".to_string())? as usize;
    let leaf_count = proof
        .get("leafCount")
        .and_then(Value::as_u64)
        .ok_or_else(|| "BlockTSA proof missing leafCount".to_string())? as usize;
    if leaf_count == 0 || leaf_count > 1_048_576 || leaf_index >= leaf_count {
        return Err("BlockTSA proof invalid leafIndex/leafCount".into());
    }
    let steps = proof
        .get("merkleProof")
        .and_then(Value::as_array)
        .ok_or_else(|| "BlockTSA proof missing merkleProof array".to_string())?;

    // Derive expected leaf-to-root directions from (leaf_index, leaf_count)
    let mut expected_dirs: Vec<&'static str> = Vec::new();
    let mut n = leaf_count;
    let mut idx = leaf_index;
    while n > 1 {
        let k = largest_power_of_two_less_than(n);
        if idx < k {
            expected_dirs.push("right");
            n = k;
        } else {
            expected_dirs.push("left");
            idx -= k;
            n -= k;
        }
    }
    expected_dirs.reverse();
    if steps.len() != expected_dirs.len() {
        return Err(format!(
            "BlockTSA merkleProof length mismatch: expected {}, got {}",
            expected_dirs.len(),
            steps.len()
        ));
    }

    let mut leaf_h = Sha512::new();
    leaf_h.update(&[0x00u8, alg_byte]);
    leaf_h.update(&doc_bytes);
    let mut acc: [u8; 64] = leaf_h.finalize().into();

    for (step, exp_dir) in steps.iter().zip(expected_dirs.iter()) {
        let side = step.get("side").and_then(Value::as_str).unwrap_or("");
        if side != *exp_dir {
            return Err(format!(
                "BlockTSA proof direction mismatch: expected `{exp_dir}`, got `{side}`"
            ));
        }
        let sib_hex = step
            .get("hash")
            .and_then(Value::as_str)
            .ok_or_else(|| "BlockTSA proof step missing hash".to_string())?
            .trim()
            .trim_start_matches("0x");
        let sib = hex::decode(sib_hex).map_err(|_| "invalid BlockTSA sibling hex")?;
        if sib.len() != 64 {
            return Err("BlockTSA sibling hash must be 64 bytes".into());
        }
        let mut node_h = Sha512::new();
        node_h.update(&[0x01u8]);
        if side == "left" {
            node_h.update(&sib);
            node_h.update(&acc);
        } else {
            node_h.update(&acc);
            node_h.update(&sib);
        }
        acc = node_h.finalize().into();
    }

    if acc.as_slice() != expected_root.as_slice() {
        return Err("BlockTSA SHA-512 Merkle inclusion root mismatch".into());
    }
    Ok(())
}

// ============================================================================
// Anchoring & BlockTSA Submission / Polling
// ============================================================================

fn next_anchor_seq() -> Result<u64, String> {
    let existing = query_encrypted_json(
        TABLE_ANCHORS,
        "ANCHOR_LEAVES",
        Some("L#"),
        SCHEMA_ANCHOR_LEAF,
        100_000,
    )?;
    let max_seq = existing
        .iter()
        .filter_map(|(_, v)| v.get("seq").and_then(Value::as_u64))
        .max()
        .unwrap_or(0);
    Ok(max_seq + 1)
}

/// Records a report or amendment commitment in durable `solid-storage` anchoring state.
/// In `pre-mainnet` mode, commitments are queued for Fortitude Merkle + BlockTSA batching
/// (NEVER written to disposable Maranaia testnet!).
pub fn record_anchor_commitment(
    kind: &str,
    report_id: &str,
    commitment_hex: &str,
) -> Result<AnchorLeaf, String> {
    let ps = load_phase_state();
    let seq = next_anchor_seq()?;
    let anchor_id = format!("anc_{seq:08}_{}", runtime::random_hex(6)?);
    let leaf = AnchorLeaf {
        seq,
        anchor_id: anchor_id.clone(),
        kind: kind.to_string(),
        report_id: report_id.to_string(),
        phase: ps.phase.clone(),
        chain_binding: ps.chain_binding,
        commitment_hex: commitment_hex.to_ascii_lowercase(),
        created_at_ms: runtime::now_ms(),
        batch_id: None,
        merkle_index: None,
        merkle_count: None,
        fort_merkle_root: None,
        fort_merkle_proof: None,
        blocktsa_digest: None,
        onchain_tx_hash: if ps.phase == "mainnet" {
            Some(format!("pending_mainnet_4134_{anchor_id}"))
        } else if ps.phase == "maranaia" {
            Some(format!("pending_maranaia_4314_{anchor_id}"))
        } else {
            None
        },
    };
    save_anchor_leaf(&leaf)?;
    Ok(leaf)
}

fn save_anchor_leaf(leaf: &AnchorLeaf) -> Result<(), String> {
    let v = serde_json::to_value(leaf).map_err(|e| e.to_string())?;
    put_encrypted_json(
        TABLE_ANCHORS,
        "ANCHOR_LEAVES",
        Some(&format!("L#{:012}#{}", leaf.seq, leaf.anchor_id)),
        SCHEMA_ANCHOR_LEAF,
        &v,
    )?;
    put_encrypted_json(
        TABLE_ANCHORS,
        &format!("ANCHOR_BY_REPORT#{}", leaf.report_id),
        Some(&format!("A#{:012}#{}", leaf.seq, leaf.anchor_id)),
        SCHEMA_ANCHOR_LEAF,
        &v,
    )?;
    Ok(())
}

pub fn list_all_anchor_leaves() -> Result<Vec<AnchorLeaf>, String> {
    let rows = query_encrypted_json(
        TABLE_ANCHORS,
        "ANCHOR_LEAVES",
        Some("L#"),
        SCHEMA_ANCHOR_LEAF,
        100_000,
    )?;
    let mut out = Vec::with_capacity(rows.len());
    for (_, v) in rows {
        if let Ok(leaf) = serde_json::from_value::<AnchorLeaf>(v) {
            out.push(leaf);
        }
    }
    out.sort_by(|a, b| a.seq.cmp(&b.seq).then(a.commitment_hex.cmp(&b.commitment_hex)));
    Ok(out)
}

pub fn list_anchors_for_report(report_id: &str) -> Result<Vec<AnchorLeaf>, String> {
    let rows = query_encrypted_json(
        TABLE_ANCHORS,
        &format!("ANCHOR_BY_REPORT#{report_id}"),
        Some("A#"),
        SCHEMA_ANCHOR_LEAF,
        1_000,
    )?;
    let mut out = Vec::with_capacity(rows.len());
    for (_, v) in rows {
        if let Ok(leaf) = serde_json::from_value::<AnchorLeaf>(v) {
            out.push(leaf);
        }
    }
    out.sort_by_key(|a| a.seq);
    Ok(out)
}

pub fn load_blocktsa_batch(batch_id: &str) -> Result<Option<BlockTsaBatch>, String> {
    let Some(val) = get_encrypted_json(
        TABLE_ANCHORS,
        &format!("TSA_BATCH#{batch_id}"),
        None,
        SCHEMA_TSA_BATCH,
    )?
    else {
        return Ok(None);
    };
    let b: BlockTsaBatch =
        serde_json::from_value(val).map_err(|e| format!("corrupt BlockTSA batch: {e}"))?;
    Ok(Some(b))
}

fn save_blocktsa_batch(batch: &BlockTsaBatch) -> Result<(), String> {
    let val = serde_json::to_value(batch).map_err(|e| e.to_string())?;
    put_encrypted_json(
        TABLE_ANCHORS,
        &format!("TSA_BATCH#{}", batch.batch_id),
        None,
        SCHEMA_TSA_BATCH,
        &val,
    )?;
    put_encrypted_json(
        TABLE_ANCHORS,
        "TSA_BATCHES",
        Some(&format!("B#{:013}#{}", batch.created_at_ms, batch.batch_id)),
        SCHEMA_TSA_BATCH,
        &val,
    )?;
    Ok(())
}

pub fn list_blocktsa_batches() -> Result<Vec<BlockTsaBatch>, String> {
    let rows = query_encrypted_json(
        TABLE_ANCHORS,
        "TSA_BATCHES",
        Some("B#"),
        SCHEMA_TSA_BATCH,
        10_000,
    )?;
    let mut out = Vec::with_capacity(rows.len());
    for (_, v) in rows {
        if let Ok(b) = serde_json::from_value::<BlockTsaBatch>(v) {
            out.push(b);
        }
    }
    Ok(out)
}

/// Batches all unbatched pre-mainnet commitments (`chain_binding == 0`) into a deterministic
/// Fortitude SHA3-256 Merkle root, computes the 64-byte BlockTSA SHA-512 digest, signs the batch
/// manifest with the active ML-DSA-65 backend key, and submits to `POST {BLOCKTSA_URL}/submit/0x<digest>`
/// (honoring BlockTSA's 1 new digest/UTC-minute rate limit & `Retry-After`!).
pub fn flush_pre_mainnet_blocktsa_batch() -> Result<Value, String> {
    let now = runtime::now_ms();
    // Respect stored BlockTSA rate-limit window (1 digest/UTC-minute or Retry-After)
    if let Some(rl) = get_encrypted_json(TABLE_ANCHORS, "TSA_RATE_LIMIT", None, SCHEMA_TSA_RL)? {
        let next_allowed = rl
            .get("next_allowed_ms")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        if now < next_allowed {
            let wait_secs = (next_allowed - now + 999) / 1000;
            return Ok(json!({
                "ok": true,
                "status": "rate_limited",
                "retry_after_secs": wait_secs,
                "next_allowed_ms": next_allowed,
            }));
        }
        let last_min = rl.get("last_utc_minute").and_then(Value::as_u64).unwrap_or(0);
        if last_min == now / 60_000 {
            let next_min_ms = (last_min + 1) * 60_000;
            let wait_secs = (next_min_ms.saturating_sub(now) + 999) / 1000;
            return Ok(json!({
                "ok": true,
                "status": "rate_limited",
                "retry_after_secs": wait_secs,
                "next_allowed_ms": next_min_ms,
            }));
        }
    }

    let all_leaves = list_all_anchor_leaves()?;
    let mut pending: Vec<AnchorLeaf> = all_leaves
        .into_iter()
        .filter(|l| l.phase == "pre-mainnet" && l.chain_binding == PRE_MAINNET_CHAIN_BINDING && l.batch_id.is_none())
        .collect();
    if pending.is_empty() {
        return Ok(json!({
            "ok": true,
            "status": "no_pending_anchors",
            "pending_count": 0,
        }));
    }
    pending.sort_by(|a, b| a.seq.cmp(&b.seq).then(a.commitment_hex.cmp(&b.commitment_hex)));

    let mut leaf_bytes: Vec<[u8; 32]> = Vec::with_capacity(pending.len());
    for l in &pending {
        leaf_bytes.push(crypto::decode_hex_32(&l.commitment_hex, "anchor commitment")?);
    }
    let fort_root = compute_fort_merkle_root(&leaf_bytes)?;
    let fort_root_hex = hex::encode(fort_root);
    let count = pending.len() as u32;
    let blocktsa_digest = compute_blocktsa_digest(&fort_root, count, now);
    let digest_hex = hex::encode(blocktsa_digest);
    let batch_id = format!("tsa_{now}_{}", &fort_root_hex[..12]);

    let anchor_ids: Vec<String> = pending.iter().map(|l| l.anchor_id.clone()).collect();
    let leaf_commitments: Vec<String> = pending.iter().map(|l| l.commitment_hex.clone()).collect();

    let manifest_payload = json!({
        "batch_id": batch_id,
        "phase": "pre-mainnet",
        "chain_binding": PRE_MAINNET_CHAIN_BINDING,
        "fort_merkle_root": fort_root_hex,
        "leaf_count": count,
        "created_at_ms": now,
        "blocktsa_digest": format!("0x{digest_hex}"),
        "anchor_ids": anchor_ids,
        "leaf_commitments": leaf_commitments,
    });
    let sig_ring = BackendSigningKeyring::load()?;
    let manifest_sig = sig_ring.sign_domain_json("fort:bounty:blocktsa-batch:v1:", &manifest_payload)?;

    let base_url = blocktsa_base_url();
    let submit_url = format!("{base_url}/submit/0x{digest_hex}");
    let (batch_status, retry_after_ms, submitted_at_ms, status_json) = match runtime::http_request(
        "POST",
        &submit_url,
        &[("accept", "application/json")],
        Some(b""),
        256 * 1024,
        Some(10_000),
    ) {
        Ok(resp) if (200..300).contains(&resp.status) => {
            let _ = put_encrypted_json(
                TABLE_ANCHORS,
                "TSA_RATE_LIMIT",
                None,
                SCHEMA_TSA_RL,
                &json!({
                    "last_utc_minute": now / 60_000,
                    "next_allowed_ms": ((now / 60_000) + 1) * 60_000,
                }),
            );
            (
                "submitted".to_string(),
                None,
                Some(now),
                serde_json::from_slice(&resp.body).ok(),
            )
        }
        Ok(resp) if resp.status == 429 => {
            let retry_secs = resp
                .header("retry-after")
                .and_then(|s| s.trim().parse::<u64>().ok())
                .unwrap_or(60)
                .clamp(1, 300);
            let next_ms = now.saturating_add(retry_secs * 1000);
            let _ = put_encrypted_json(
                TABLE_ANCHORS,
                "TSA_RATE_LIMIT",
                None,
                SCHEMA_TSA_RL,
                &json!({
                    "last_utc_minute": now / 60_000,
                    "next_allowed_ms": next_ms,
                }),
            );
            // Do NOT mark leaves as batched yet when 429-rejected so they submit cleanly next minute!
            return Ok(json!({
                "ok": false,
                "status": "rate_limited",
                "retry_after_secs": retry_secs,
                "next_allowed_ms": next_ms,
                "pending_count": count,
            }));
        }
        Ok(resp) => {
            return Err(format!(
                "BlockTSA POST /submit returned HTTP {}: {}",
                resp.status,
                String::from_utf8_lossy(&resp.body)
            ));
        }
        Err(e) => {
            return Err(format!("BlockTSA submit failed: {e}"));
        }
    };

    let (initial_tx, initial_chain) = extract_blocktsa_chain_evidence(None, status_json.as_ref());
    let batch = BlockTsaBatch {
        batch_id: batch_id.clone(),
        created_at_ms: now,
        fort_merkle_root: fort_root_hex.clone(),
        leaf_count: count,
        anchor_ids,
        leaf_commitments,
        blocktsa_digest: format!("0x{digest_hex}"),
        blocktsa_url: base_url,
        status: batch_status,
        retry_after_ms,
        submitted_at_ms,
        blocktsa_status_json: status_json,
        blocktsa_proof_json: None,
        blocktsa_tx_hash: initial_tx,
        blocktsa_chain_id: initial_chain,
        proof_verified_locally: false,
        manifest_signature: manifest_sig,
    };
    save_blocktsa_batch(&batch)?;

    // Update each leaf with its deterministic Fortitude Merkle inclusion proof + BlockTSA batch link
    for (idx, mut leaf) in pending.into_iter().enumerate() {
        let proof = compute_fort_merkle_proof(&leaf_bytes, idx)?;
        leaf.batch_id = Some(batch_id.clone());
        leaf.merkle_index = Some(idx as u32);
        leaf.merkle_count = Some(count);
        leaf.fort_merkle_root = Some(fort_root_hex.clone());
        leaf.fort_merkle_proof = Some(proof);
        leaf.blocktsa_digest = Some(format!("0x{digest_hex}"));
        save_anchor_leaf(&leaf)?;
    }

    Ok(json!({
        "ok": true,
        "batch": batch,
    }))
}

/// Polls `GET {BLOCKTSA_URL}/0x<digest>/status` and (when safe/finalized) `GET /0x<digest>/proof`,
/// verifies the BlockTSA SHA-512 Merkle inclusion proof locally, and persists it encrypted at rest.
pub fn poll_blocktsa_batch(batch_id: &str) -> Result<BlockTsaBatch, String> {
    let mut batch = load_blocktsa_batch(batch_id)?
        .ok_or_else(|| format!("BlockTSA batch `{batch_id}` not found"))?;
    let base = blocktsa_base_url();
    let digest = &batch.blocktsa_digest;

    let status_url = format!("{base}/{digest}/status");
    let st_resp = runtime::http_request(
        "GET",
        &status_url,
        &[("accept", "application/json")],
        None,
        256 * 1024,
        Some(10_000),
    )?;
    if (200..300).contains(&st_resp.status) {
        if let Ok(v) = serde_json::from_slice::<Value>(&st_resp.body) {
            if let Some(st_str) = v.get("status").and_then(Value::as_str) {
                batch.status = st_str.to_ascii_lowercase();
            }
            batch.blocktsa_status_json = Some(v);
        }
    }

    // Fetch portable proof JSON from GET /0x<digest>/proof (returns 404 until safe/finalized)
    let proof_url = format!("{base}/{digest}/proof");
    let pr_resp = runtime::http_request(
        "GET",
        &proof_url,
        &[("accept", "application/json")],
        None,
        512 * 1024,
        Some(10_000),
    )?;
    if (200..300).contains(&pr_resp.status) {
        let proof_json: Value = serde_json::from_slice(&pr_resp.body)
            .map_err(|e| format!("invalid BlockTSA proof JSON: {e}"))?;
        verify_blocktsa_proof_json(digest, &proof_json)?;
        batch.blocktsa_proof_json = Some(proof_json);
        batch.proof_verified_locally = true;
        if batch.status != "finalized" {
            batch.status = "safe".to_string();
        }
    }

    let (ev_tx, ev_chain) = extract_blocktsa_chain_evidence(
        batch.blocktsa_proof_json.as_ref(),
        batch.blocktsa_status_json.as_ref(),
    );
    if ev_tx.is_some() {
        batch.blocktsa_tx_hash = ev_tx;
    }
    if ev_chain.is_some() {
        batch.blocktsa_chain_id = ev_chain;
    }

    save_blocktsa_batch(&batch)?;
    Ok(batch)
}

// ============================================================================
// Post-Genesis Mainnet Cutover ("Flick the Switch")
// ============================================================================

/// Exports the complete deterministic pre-mainnet anchor manifest JSON + SHA3-256 hash +
/// ready-to-sign FIP-4 calldata (`importPreMainnetAnchors` and `finalizePreMainnetImport`)
/// signed by the backend ML-DSA-65 key, plus a Honeypot passkey approval URL for Mainnet 4134!
pub fn prepare_mainnet_cutover(bounty_contract_4134: &str) -> Result<Value, String> {
    let contract_addr = crypto::validate_fort_address(bounty_contract_4134)?;
    let all_leaves: Vec<AnchorLeaf> = list_all_anchor_leaves()?
        .into_iter()
        .filter(|l| l.phase == "pre-mainnet" && l.chain_binding == PRE_MAINNET_CHAIN_BINDING)
        .collect();
    let batches = list_blocktsa_batches()?;
    let now = runtime::now_ms();

    let mut leaf_hashes: Vec<[u8; 32]> = Vec::with_capacity(all_leaves.len());
    for l in &all_leaves {
        leaf_hashes.push(crypto::decode_hex_32(&l.commitment_hex, "anchor commitment")?);
    }
    let aggregate_root_hex = if leaf_hashes.is_empty() {
        hex::encode([0u8; 32])
    } else {
        hex::encode(compute_fort_merkle_root(&leaf_hashes)?)
    };

    let manifest = json!({
        "schema": "fort-bounty-pre-mainnet-cutover-v1",
        "source_phase": "pre-mainnet",
        "source_chain_binding": PRE_MAINNET_CHAIN_BINDING,
        "target_phase": "mainnet",
        "target_chain_id": MAINNET_CHAIN_BINDING,
        "target_bounty_contract": contract_addr,
        "prepared_at_ms": now,
        "anchor_count": all_leaves.len(),
        "aggregate_fort_merkle_root": aggregate_root_hex,
        "anchors": all_leaves,
        "blocktsa_batches": batches,
    });
    let canonical_manifest = serde_json::to_vec(&manifest).map_err(|e| e.to_string())?;
    let manifest_sha3 = sha3_256(&canonical_manifest);
    let manifest_sha3_hex = hex::encode(manifest_sha3);

    let sig_ring = BackendSigningKeyring::load()?;
    let active_sig = sig_ring.active_key();
    let sig_obj = sig_ring.sign_domain_json("fort:bounty:cutover-manifest:v1:", &manifest)?;
    let contract_32 = crypto::decode_fort_address_bytes(&contract_addr)?;
    let genesis_hash = genesis_hash_bytes_for_chain(MAINNET_CHAIN_BINDING);
    let cutover_id = format!("cut_{now}_{}", &manifest_sha3_hex[..12]);
    let manifest_url = format!(
        "https://{}/api/cutover/{cutover_id}",
        crate::auth::rp_id()
    );

    // 1. Exact v0.9.5 `importPreMainnetAnchors(bytes,bytes)` (selector 0x84d44f24):
    //    `packedAnchors`: `count(u16 LE)` + `count` (`1..=32`) records of 140B each:
    //    `root(32B) || timestampMs(u64 LE, 8B) || reportCount(u32 LE, 4B) || blocktsaSha512(64B) || awardCommitment(32B)`
    let mut packed_records: Vec<([u8; 32], u64, u32, [u8; 64], [u8; 32])> = Vec::new();
    for b in batches.iter().take(32) {
        if let Ok(root32) = crypto::decode_hex_32(&b.fort_merkle_root, "fort_merkle_root") {
            let tsa_raw = hex::decode(b.blocktsa_digest.trim_start_matches("0x")).unwrap_or_default();
            if tsa_raw.len() == 64 && b.leaf_count > 0 {
                let mut tsa64 = [0u8; 64];
                tsa64.copy_from_slice(&tsa_raw);
                packed_records.push((root32, b.created_at_ms.max(1), b.leaf_count, tsa64, [0u8; 32]));
            }
        }
    }
    if packed_records.is_empty() && !leaf_hashes.is_empty() {
        let agg_root_bytes = crypto::decode_hex_32(&aggregate_root_hex, "aggregate root")?;
        let tsa64 = compute_blocktsa_digest(&agg_root_bytes, all_leaves.len() as u32, now.max(1));
        packed_records.push((agg_root_bytes, now.max(1), all_leaves.len() as u32, tsa64, [0u8; 32]));
    }
    let mut packed_anchors = Vec::with_capacity(2 + packed_records.len() * 140);
    packed_anchors.extend_from_slice(&(packed_records.len() as u16).to_le_bytes());
    for (root32, ts_ms, rep_cnt, tsa64, award_cm) in &packed_records {
        packed_anchors.extend_from_slice(root32);
        packed_anchors.extend_from_slice(&ts_ms.to_le_bytes());
        packed_anchors.extend_from_slice(&rep_cnt.to_le_bytes());
        packed_anchors.extend_from_slice(tsa64);
        packed_anchors.extend_from_slice(award_cm);
    }

    let import_nonce = 0u64;
    let mut imp_dg = Vec::with_capacity(22 + 8 + 32 + 32 + 8 + 32);
    imp_dg.extend_from_slice(b"fort:bounty:import:v1:");
    imp_dg.extend_from_slice(&MAINNET_CHAIN_BINDING.to_le_bytes());
    imp_dg.extend_from_slice(&genesis_hash);
    imp_dg.extend_from_slice(&contract_32);
    imp_dg.extend_from_slice(&import_nonce.to_le_bytes());
    imp_dg.extend_from_slice(&sha3_256(&packed_anchors));
    let imp_sig = active_sig.sign_onchain(&sha3_256(&imp_dg))?;

    let mut import_calldata = Vec::with_capacity(4 + 2 + packed_anchors.len() + 2 + imp_sig.len());
    import_calldata.extend_from_slice(&fip4_selector("importPreMainnetAnchors(bytes,bytes)"));
    fip4_push_bytes(&mut import_calldata, &packed_anchors);
    fip4_push_bytes(&mut import_calldata, &imp_sig);

    // 2. Exact v0.9.5 `finalizePreMainnetImport(u32,string,bytes32,bytes)` (selector 0xa05f3e39):
    let total_pre_reports = all_leaves.len() as u32;
    let mut fin_dg = Vec::with_capacity(31 + 8 + 32 + 32 + 4 + 32 + 32);
    fin_dg.extend_from_slice(b"fort:bounty:finalize-import:v1:");
    fin_dg.extend_from_slice(&MAINNET_CHAIN_BINDING.to_le_bytes());
    fin_dg.extend_from_slice(&genesis_hash);
    fin_dg.extend_from_slice(&contract_32);
    fin_dg.extend_from_slice(&total_pre_reports.to_le_bytes());
    fin_dg.extend_from_slice(&sha3_256(manifest_url.as_bytes()));
    fin_dg.extend_from_slice(&manifest_sha3);
    let fin_sig = active_sig.sign_onchain(&sha3_256(&fin_dg))?;

    let mut finalize_calldata =
        Vec::with_capacity(4 + 4 + 2 + manifest_url.len() + 32 + 2 + fin_sig.len());
    finalize_calldata.extend_from_slice(&fip4_selector(
        "finalizePreMainnetImport(u32,string,bytes32,bytes)",
    ));
    finalize_calldata.extend_from_slice(&total_pre_reports.to_le_bytes());
    fip4_push_str(&mut finalize_calldata, &manifest_url);
    finalize_calldata.extend_from_slice(&manifest_sha3);
    fip4_push_bytes(&mut finalize_calldata, &fin_sig);

    let import_calldata_hex = format!("0x{}", hex::encode(&import_calldata));
    let finalize_calldata_hex = format!("0x{}", hex::encode(&finalize_calldata));

    let honeypot_import_url = format!(
        "{HONEYPOT_ORIGIN}/action?chain=4134&to={contract_addr}&method=importPreMainnetAnchors&cutover_id={cutover_id}&manifest_sha3={manifest_sha3_hex}"
    );
    let honeypot_finalize_url = format!(
        "{HONEYPOT_ORIGIN}/action?chain=4134&to={contract_addr}&method=finalizePreMainnetImport&cutover_id={cutover_id}&manifest_sha3={manifest_sha3_hex}"
    );

    let record = json!({
        "cutover_id": cutover_id,
        "manifest_sha3_hex": manifest_sha3_hex,
        "aggregate_fort_merkle_root": aggregate_root_hex,
        "anchor_count": all_leaves.len(),
        "blocktsa_batch_count": batches.len(),
        "target_bounty_contract_4134": contract_addr,
        "manifest": manifest,
        "backend_signature": sig_obj,
        "import_calldata_hex": import_calldata_hex,
        "finalize_calldata_hex": finalize_calldata_hex,
        "honeypot_approval_urls": {
            "import_pre_mainnet_anchors": honeypot_import_url,
            "finalize_pre_mainnet_import": honeypot_finalize_url,
        },
        "prepared_at_ms": now,
    });
    put_encrypted_json(
        TABLE_ANCHORS,
        &format!("CUTOVER#{cutover_id}"),
        None,
        SCHEMA_CUTOVER,
        &record,
    )?;

    Ok(record)
}

/// Switches `BOUNTY_PHASE` permanently from `pre-mainnet` -> `mainnet` (`chain_binding = 4134`)
/// after Mainnet `importPreMainnetAnchors` & `finalizePreMainnetImport` transactions are confirmed.
pub fn activate_mainnet_cutover(
    cutover_id: &str,
    bounty_contract_4134: &str,
    mainnet_import_tx_hash: &str,
    mainnet_finalize_tx_hash: &str,
) -> Result<PhaseState, String> {
    let contract_addr = crypto::validate_fort_address(bounty_contract_4134)?;
    let cutover = get_encrypted_json(
        TABLE_ANCHORS,
        &format!("CUTOVER#{cutover_id}"),
        None,
        SCHEMA_CUTOVER,
    )?
    .ok_or_else(|| format!("cutover `{cutover_id}` not found; run cutover/prepare first"))?;

    let expected_contract = cutover
        .get("target_bounty_contract_4134")
        .and_then(Value::as_str)
        .unwrap_or("");
    if !expected_contract.eq_ignore_ascii_case(&contract_addr) {
        return Err("bounty_contract_4134 does not match prepared cutover manifest".into());
    }
    let clean_import_tx = mainnet_import_tx_hash.trim();
    let clean_finalize_tx = mainnet_finalize_tx_hash.trim();
    if clean_import_tx.len() < 16 || clean_finalize_tx.len() < 16 {
        return Err("both mainnet_import_tx_hash and mainnet_finalize_tx_hash are required".into());
    }

    let manifest_sha3 = cutover
        .get("manifest_sha3_hex")
        .and_then(Value::as_str)
        .map(|s| s.to_string());
    let mut ps = load_phase_state();
    ps.phase = "mainnet".to_string();
    ps.chain_binding = MAINNET_CHAIN_BINDING;
    ps.bounty_contract_4134 = Some(contract_addr);
    ps.cutover_activated_at_ms = Some(runtime::now_ms());
    ps.mainnet_import_tx_hash = Some(clean_import_tx.to_string());
    ps.mainnet_finalize_tx_hash = Some(clean_finalize_tx.to_string());
    ps.cutover_manifest_sha3 = manifest_sha3;

    put_encrypted_json(
        TABLE_ANCHORS,
        "PHASE_STATE",
        None,
        SCHEMA_PHASE,
        &serde_json::to_value(&ps).map_err(|e| e.to_string())?,
    )?;
    Ok(ps)
}
