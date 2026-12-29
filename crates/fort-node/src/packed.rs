//! Lossless storage and sync framing. All shielded witness bytes are retained.
//! The chain format, standard JSON API and validation rules do not change.
use crate::sync::DeltaSyncBundle;
use crate::types::{compute_list_root, Block, TxWitness, MAX_TX_SERIALIZED_BYTES};
use anyhow::{ensure, Context, Result};
use flate2::{bufread::GzDecoder, write::GzEncoder, Compression};
use serde::{de::DeserializeOwned, Serialize};
use std::io::{Read, Write};

pub const ARCHIVE_MAGIC: &[u8; 8] = b"FORTAR01";
pub const ARCHIVE_MAGIC_V2: &[u8; 8] = b"FORTAR02";
pub const DELTA_MAGIC: &[u8; 8] = b"FORTDL01";
pub const DELTA_MAGIC_V2: &[u8; 8] = b"FORTDL02";
pub const DELTA_LIMIT: usize = 128 << 20;
pub const ARCHIVE_LIMIT: usize = 256 << 20;
const META_LIMIT: usize = 384 << 20;
/// Tighter P2P proposal metadata ceiling (`NETWORK-001`): prevents single-frame decompression OOM.
pub const P2P_PROPOSAL_META_LIMIT: usize = 128 << 20;
/// Maximum gzip expansion ratio enforced on P2P `FORTAR01`/`FORTAR02` metadata (`NETWORK-001`).
pub const P2P_MAX_GZIP_EXPANSION_RATIO: usize = 64;

trait Packet: Serialize + DeserializeOwned {
    const MAGIC_V1: &'static [u8; 8];
    const MAGIC_V2: &'static [u8; 8];
    const LIMIT: usize;
    const GZIP_META: bool;
    fn blocks(&mut self) -> &mut [Block];
    fn encode_v2_meta(&self) -> Result<Vec<u8>>;
    fn decode_v2_meta(bytes: &[u8]) -> Result<Self>;
}

#[derive(serde::Serialize, serde::Deserialize)]
struct DeltaBundlePostcardWire {
    meta_json: Vec<u8>,
    blocks: Vec<BlockStorageEnvelope>,
}

impl Packet for Block {
    const MAGIC_V1: &'static [u8; 8] = ARCHIVE_MAGIC;
    const MAGIC_V2: &'static [u8; 8] = ARCHIVE_MAGIC_V2;
    const LIMIT: usize = ARCHIVE_LIMIT;
    const GZIP_META: bool = true;
    fn blocks(&mut self) -> &mut [Block] {
        std::slice::from_mut(self)
    }
    fn encode_v2_meta(&self) -> Result<Vec<u8>> {
        Ok(postcard::to_allocvec(&block_to_postcard_envelope(self)?)?)
    }
    fn decode_v2_meta(bytes: &[u8]) -> Result<Self> {
        let env: BlockStorageEnvelope = postcard::from_bytes(bytes)?;
        postcard_envelope_to_block(env)
    }
}

impl Packet for DeltaSyncBundle {
    const MAGIC_V1: &'static [u8; 8] = DELTA_MAGIC;
    const MAGIC_V2: &'static [u8; 8] = DELTA_MAGIC_V2;
    const LIMIT: usize = DELTA_LIMIT;
    const GZIP_META: bool = false;
    fn blocks(&mut self) -> &mut [Block] {
        &mut self.blocks
    }
    fn encode_v2_meta(&self) -> Result<Vec<u8>> {
        let mut shell = self.clone();
        shell.blocks.clear();
        let blocks = self
            .blocks
            .iter()
            .map(block_to_postcard_envelope)
            .collect::<Result<Vec<_>>>()?;
        let wire = DeltaBundlePostcardWire {
            meta_json: serde_json::to_vec(&shell)?,
            blocks,
        };
        Ok(postcard::to_allocvec(&wire)?)
    }
    fn decode_v2_meta(bytes: &[u8]) -> Result<Self> {
        let wire: DeltaBundlePostcardWire = postcard::from_bytes(bytes)?;
        let mut bundle: DeltaSyncBundle = serde_json::from_slice(&wire.meta_json)?;
        bundle.blocks = wire
            .blocks
            .into_iter()
            .map(postcard_envelope_to_block)
            .collect::<Result<Vec<_>>>()?;
        Ok(bundle)
    }
}

fn check_shape(block: &Block) -> Result<()> {
    ensure!(
        block.txs.len() == block.witnesses.len() && block.txs.len() == block.receipts.len(),
        "inconsistent block counts"
    );
    Ok(())
}

/// Measure a packed block without expanding proof or `EncryptedNote` bytes into JSON integers (`[CRIT-05]`).
/// The caller owns this page copy. Restore it even if serialization fails.
pub(crate) fn page_bytes(block: &mut Block) -> Result<usize> {
    let mut parts = Vec::new();
    for (i, witness) in block.witnesses.iter_mut().enumerate() {
        if let TxWitness::Shielded(proof) = witness {
            parts.push((i, std::mem::take(&mut proof.stark_proof)));
        }
    }
    let metadata = block.encode_v2_meta();
    let mut bytes = 1usize;
    for (i, proof) in parts {
        bytes = bytes.saturating_add(4).saturating_add(proof.len());
        if let TxWitness::Shielded(dst) = &mut block.witnesses[i] {
            dst.stark_proof = proof;
        }
    }
    Ok(bytes.saturating_add(metadata?.len()))
}

fn encode<P: Packet>(mut value: P) -> Result<Vec<u8>> {
    let mut proofs = Vec::new();
    let mut seal_blobs = Vec::new();
    let mut length = 12usize;
    ensure!(value.blocks().len() <= 64, "too many blocks");
    for block in value.blocks() {
        check_shape(block)?;
        for witness in &mut block.witnesses {
            if let TxWitness::Shielded(proof) = witness {
                let size = proof.stark_proof.len();
                ensure!(size <= MAX_TX_SERIALIZED_BYTES, "oversize proof");
                length = length.checked_add(4 + size).context("size overflow")?;
                ensure!(length <= P::LIMIT, "packet too large");
                proofs.push(std::mem::take(&mut proof.stark_proof));
            }
        }
        if let Some(ref mut seal) = block.batch_seal {
            let size = seal.seal_bytes.len();
            ensure!(size <= crate::prover_network::MAX_OUTER_SEAL_BYTES, "oversize seal");
            length = length.checked_add(4 + size).context("size overflow")?;
            ensure!(length <= P::LIMIT, "packet too large");
            seal_blobs.push(std::mem::take(&mut seal.seal_bytes));
        }
        for seal in &mut block.batch_seals {
            let size = seal.seal_bytes.len();
            ensure!(size <= crate::prover_network::MAX_OUTER_SEAL_BYTES, "oversize seal");
            length = length.checked_add(4 + size).context("size overflow")?;
            ensure!(length <= P::LIMIT, "packet too large");
            seal_blobs.push(std::mem::take(&mut seal.seal_bytes));
        }
    }
    // `[CRIT-05]` Use compact binary `postcard` (`FORTAR02`/`FORTDL02`) so `EncryptedNote.kem_ciphertext`
    // is never expanded ~3.7× into JSON decimal integer arrays!
    let raw = value.encode_v2_meta()?;
    ensure!(raw.len() <= META_LIMIT, "metadata too large");
    let meta = if P::GZIP_META {
        let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(&raw)?;
        enc.finish()?
    } else {
        raw
    };
    ensure!(meta.len() <= P::LIMIT - length, "packet too large");
    let mut out = Vec::with_capacity(length + meta.len());
    out.extend_from_slice(P::MAGIC_V2);
    out.extend_from_slice(&u32::try_from(meta.len())?.to_le_bytes());
    out.extend_from_slice(&meta);
    for proof in proofs {
        out.extend_from_slice(&u32::try_from(proof.len())?.to_le_bytes());
        out.extend_from_slice(&proof);
    }
    for blob in seal_blobs {
        out.extend_from_slice(&u32::try_from(blob.len())?.to_le_bytes());
        out.extend_from_slice(&blob);
    }
    Ok(out)
}

fn field<'a>(bytes: &mut &'a [u8], limit: usize) -> Result<&'a [u8]> {
    let mut len = [0; 4];
    bytes.read_exact(&mut len)?;
    let n = u32::from_le_bytes(len) as usize;
    ensure!(n <= limit && n <= bytes.len(), "invalid field size");
    let (data, rest) = bytes.split_at(n);
    *bytes = rest;
    Ok(data)
}

fn decode<P: Packet>(wire: &[u8]) -> Result<P> {
    decode_with_limits(wire, META_LIMIT, None)
}

fn decode_with_limits<P: Packet>(
    wire: &[u8],
    meta_limit: usize,
    max_expansion_ratio: Option<usize>,
) -> Result<P> {
    ensure!(wire.len() <= P::LIMIT, "packet too large");
    let (is_v2, mut remaining) = if let Some(rest) = wire.strip_prefix(P::MAGIC_V2) {
        (true, rest)
    } else if let Some(rest) = wire.strip_prefix(P::MAGIC_V1) {
        (false, rest)
    } else {
        anyhow::bail!("wrong packet version");
    };
    let meta = field(&mut remaining, P::LIMIT)?;
    let mut value: P = if P::GZIP_META {
        let effective_limit = match max_expansion_ratio {
            Some(ratio) => {
                // Allow modest overhead for tiny frames (<= 64 KiB floor) while blocking 1000× zero bombs (`NETWORK-001`).
                let ratio_cap = meta
                    .len()
                    .max(4096)
                    .saturating_mul(ratio)
                    .max(64 * 1024);
                meta_limit.min(ratio_cap)
            }
            None => meta_limit,
        };
        let mut gz = GzDecoder::new(meta);
        let mut raw = Vec::new();
        // Chunked bounded reads prevent geometric 256 MiB -> 512 MiB Vec doubling spikes (`NETWORK-001`).
        let mut chunk = [0u8; 64 * 1024];
        loop {
            let n = gz.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            let next_len = raw
                .len()
                .checked_add(n)
                .ok_or_else(|| anyhow::anyhow!("compressed metadata size overflow"))?;
            ensure!(
                next_len <= effective_limit,
                "NETWORK-001: compressed metadata exceeds safe bound {effective_limit} bytes"
            );
            raw.extend_from_slice(&chunk[..n]);
        }
        ensure!(
            gz.into_inner().is_empty(),
            "invalid compressed metadata"
        );
        if is_v2 {
            P::decode_v2_meta(&raw)?
        } else {
            serde_json::from_slice(&raw)?
        }
    } else if is_v2 {
        P::decode_v2_meta(meta)?
    } else {
        serde_json::from_slice(meta)?
    };
    ensure!(value.blocks().len() <= 64, "too many blocks");
    for block in value.blocks() {
        check_shape(block)?;
        for witness in &mut block.witnesses {
            if let TxWitness::Shielded(proof) = witness {
                ensure!(proof.stark_proof.is_empty(), "duplicated proof");
                proof.stark_proof = field(&mut remaining, MAX_TX_SERIALIZED_BYTES)?.to_vec();
            }
        }
        let hashes: Vec<_> = block.witnesses.iter().map(TxWitness::digest).collect();
        ensure!(
            compute_list_root(&hashes) == block.header.witness_root,
            "witness root mismatch"
        );
    }
    for block in value.blocks() {
        if let Some(ref mut seal) = block.batch_seal {
            if seal.seal_bytes.is_empty() {
                seal.seal_bytes =
                    field(&mut remaining, crate::prover_network::MAX_OUTER_SEAL_BYTES)?.to_vec();
            }
        }
        for seal in &mut block.batch_seals {
            if seal.seal_bytes.is_empty() {
                seal.seal_bytes =
                    field(&mut remaining, crate::prover_network::MAX_OUTER_SEAL_BYTES)?.to_vec();
            }
        }
    }
    ensure!(remaining.is_empty(), "trailing packet bytes");
    Ok(value)
}

/// Byte framing only. Verify the expected chain, parent, signatures and execution as usual.
pub fn encode_archive(block: Block) -> Result<Vec<u8>> {
    encode(block)
}
pub fn decode_archive(bytes: &[u8]) -> Result<Block> {
    decode(bytes)
}
/// Hardened P2P archive decoder enforcing a lower metadata ceiling and maximum gzip expansion
/// ratio to defeat decompression bombs (`NETWORK-001`).
pub fn decode_archive_p2p(bytes: &[u8]) -> Result<Block> {
    decode_with_limits(
        bytes,
        P2P_PROPOSAL_META_LIMIT,
        Some(P2P_MAX_GZIP_EXPANSION_RATIO),
    )
}
pub fn encode_delta(bundle: DeltaSyncBundle) -> Result<Vec<u8>> {
    encode(bundle)
}
pub fn decode_delta(bytes: &[u8]) -> Result<DeltaSyncBundle> {
    decode(bytes)
}

#[derive(serde::Serialize, serde::Deserialize)]
struct StorageReceiptWire {
    tx_hash: [u8; 32],
    block_height: u64,
    tx_index: u32,
    success: bool,
    status: String,
    fuel_consumed: u64,
    gas_paid: u128,
    base_fee_burned: u128,
    priority_tip: u128,
    deployed_contract: Option<fort_crypto::Address>,
    output: Vec<u8>,
    events: Vec<Vec<u8>>,
}

#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) struct BlockStorageEnvelope {
    header_json: Vec<u8>,
    txs: Vec<crate::types::TxBody>,
    witnesses: Vec<TxWitness>,
    receipts: Vec<StorageReceiptWire>,
    tip_note_json: Vec<u8>,
    batch_seal: Option<fort_crypto::KoalaBatchSeal>,
    batch_seals: Vec<fort_crypto::KoalaBatchSeal>,
    bft_qc_json: Vec<u8>,
    equivocation_json: Vec<u8>,
}

pub(crate) fn block_to_postcard_envelope(block: &Block) -> Result<BlockStorageEnvelope> {
    Ok(BlockStorageEnvelope {
        header_json: serde_json::to_vec(&block.header)?,
        txs: block.txs.clone(),
        witnesses: block.witnesses.clone(),
        receipts: block
            .receipts
            .iter()
            .map(|r| StorageReceiptWire {
                tx_hash: r.tx_hash,
                block_height: r.block_height,
                tx_index: r.tx_index,
                success: r.success,
                status: r.status.clone(),
                fuel_consumed: r.fuel_consumed,
                gas_paid: r.gas_paid,
                base_fee_burned: r.base_fee_burned,
                priority_tip: r.priority_tip,
                deployed_contract: r.deployed_contract,
                output: r.output.clone(),
                events: r.events.clone(),
            })
            .collect(),
        tip_note_json: serde_json::to_vec(&block.proposer_tip_note)?,
        batch_seal: block.batch_seal.clone(),
        batch_seals: block.batch_seals.clone(),
        bft_qc_json: serde_json::to_vec(&block.bft_qc)?,
        equivocation_json: serde_json::to_vec(&block.equivocation_evidence)?,
    })
}

pub(crate) fn postcard_envelope_to_block(env: BlockStorageEnvelope) -> Result<Block> {
    Ok(Block {
        header: serde_json::from_slice(&env.header_json)?,
        txs: env.txs,
        witnesses: env.witnesses,
        receipts: env
            .receipts
            .into_iter()
            .map(|w| crate::types::TxReceipt {
                tx_hash: w.tx_hash,
                block_height: w.block_height,
                tx_index: w.tx_index,
                success: w.success,
                status: w.status,
                fuel_consumed: w.fuel_consumed,
                gas_paid: w.gas_paid,
                base_fee_burned: w.base_fee_burned,
                priority_tip: w.priority_tip,
                deployed_contract: w.deployed_contract,
                output: w.output,
                events: w.events,
            })
            .collect(),
        proposer_tip_note: serde_json::from_slice(&env.tip_note_json)?,
        batch_seal: env.batch_seal,
        batch_seals: env.batch_seals,
        bft_qc: serde_json::from_slice(&env.bft_qc_json)?,
        equivocation_evidence: serde_json::from_slice(&env.equivocation_json)?,
    })
}

pub(crate) fn encode_blocks_postcard(blocks: &[Block]) -> Result<Vec<u8>> {
    let envs = blocks
        .iter()
        .map(block_to_postcard_envelope)
        .collect::<Result<Vec<_>>>()?;
    Ok(postcard::to_allocvec(&envs)?)
}

pub(crate) fn decode_blocks_postcard(bytes: &[u8]) -> Result<Vec<Block>> {
    let envs: Vec<BlockStorageEnvelope> = postcard::from_bytes(bytes)?;
    envs.into_iter().map(postcard_envelope_to_block).collect()
}

const BLOCK_STORAGE_BIN_PREFIX: &str = "FORTBK01:";
const BLOCK_STORAGE_COMPACT_PREFIX: &str = "FORTBK02:";
const BLOCK_STORAGE_COMPACT_V3_PREFIX: &str = "FORTBK03:";

#[derive(serde::Serialize, serde::Deserialize)]
struct CompactBlockStorageEnvelope {
    first_note_leaf_index: u64,
    total_stripped_notes: u64,
    inner: BlockStorageEnvelope,
}

/// Epoch- and per-note-index-addressed compact block storage (`STORAGE-003`), supporting
/// multi-wave blocks, interleaved contract/tip notes, AND note-tree epoch rollovers cleanly!
#[derive(serde::Serialize, serde::Deserialize)]
struct CompactBlockStorageEnvelopeV3 {
    note_tree_epoch: u64,
    /// Exact `(epoch, leaf_index)` per stripped encrypted note in deterministic `tx_index` order.
    note_positions: Vec<(u64, u64)>,
    inner: BlockStorageEnvelope,
}

/// Encodes a committed `Block` for durable SQLite storage (`FORTBK01:` full binary postcard).
pub fn encode_block_storage(block: &Block) -> Result<String> {
    encode_block_storage_with_note_layout(block, None, None)
}

/// Encodes a committed `Block` for durable SQLite storage. When `FORT_VALIDATOR_COMPACT_BLOCKS=1`
/// and `first_note_leaf_index` is provided for a multi-tx block (`>= 64` txs), stores a compact
/// record omitting duplicate `encrypted_notes` only when note positions are provably contiguous
/// within a single epoch (`STORAGE-003`).
pub fn encode_block_storage_with_note_offset(
    block: &Block,
    first_note_leaf_index: Option<u64>,
) -> Result<String> {
    encode_block_storage_with_note_layout(block, None, first_note_leaf_index.map(|idx| (0, idx)))
}

/// Epoch-aware compact block storage encoder (`STORAGE-003`, `BENCH-004`):
/// - When `FORT_VALIDATOR_COMPACT_BLOCKS=1` and `block.txs.len() >= 64`:
///   - If exact `per_note_positions` are provided (handling interleaved contract payouts, proposer tips,
///     and mid-block note-tree epoch rollovers), emits `FORTBK03:`.
///   - Otherwise, if `(note_tree_epoch, first_leaf_index)` is provided AND the block is a pure-shielded
///     single-epoch block without contract/tip interleaving or epoch overflow, emits `FORTBK03:` with
///     exact sequential `(epoch, first_leaf + i)` positions.
///   - Otherwise safely falls back to lossless `FORTBK01:` (NEVER corrupts stored blocks!).
pub fn encode_block_storage_with_note_layout(
    block: &Block,
    per_note_positions: Option<&[(u64, u64)]>,
    single_epoch_start: Option<(u64, u64)>,
) -> Result<String> {
    if block.txs.len() < 64 {
        return Ok(serde_json::to_string(block)?);
    }
    let compact_env_on = std::env::var("FORT_VALIDATOR_COMPACT_BLOCKS")
        .ok()
        .as_deref()
        == Some("1");
    let is_pure_shielded_no_interleave = block.proposer_tip_note.is_none()
        && block.receipts.iter().all(|r| r.success || r.gas_paid == 0)
        && block.txs.iter().all(|b| {
            matches!(
                &b.kind,
                crate::types::TxKind::Shielded(s)
                    if s.target_contract.is_none()
                        && s.deploy_salt.is_none()
                        && s.disclosed_value.unwrap_or(0) == 0
                        && !s.has_mode_b_deposit
            )
        });

    let mut candidate_stripped_count = 0usize;
    for (body, rcpt) in block.txs.iter().zip(block.receipts.iter()) {
        if rcpt.success {
            if let crate::types::TxKind::Shielded(ref s) = body.kind {
                candidate_stripped_count =
                    candidate_stripped_count.saturating_add(s.encrypted_notes.len());
            }
        }
    }

    let resolved_positions: Option<(u64, Vec<(u64, u64)>)> = if !compact_env_on
        || candidate_stripped_count == 0
    {
        None
    } else if let Some(pos) = per_note_positions {
        if pos.len() == candidate_stripped_count {
            Some((pos[0].0, pos.to_vec()))
        } else {
            None
        }
    } else if let Some((ep, first_leaf)) = single_epoch_start {
        let cap = fort_state::DEFAULT_NOTE_TREE_EPOCH_CAPACITY;
        if is_pure_shielded_no_interleave
            && first_leaf.saturating_add(candidate_stripped_count as u64) <= cap
        {
            let positions = (0..candidate_stripped_count as u64)
                .map(|i| (ep, first_leaf + i))
                .collect();
            Some((ep, positions))
        } else {
            None
        }
    } else {
        None
    };

    let txs_for_storage = if resolved_positions.is_some() {
        block
            .txs
            .iter()
            .zip(block.receipts.iter())
            .map(|(body, rcpt)| {
                let mut b = body.clone();
                if rcpt.success {
                    if let crate::types::TxKind::Shielded(ref mut s) = b.kind {
                        s.encrypted_notes.clear();
                    }
                }
                b
            })
            .collect()
    } else {
        block.txs.clone()
    };
    let env = BlockStorageEnvelope {
        header_json: serde_json::to_vec(&block.header)?,
        txs: txs_for_storage,
        witnesses: block.witnesses.clone(),
        receipts: block
            .receipts
            .iter()
            .map(|r| StorageReceiptWire {
                tx_hash: r.tx_hash,
                block_height: r.block_height,
                tx_index: r.tx_index,
                success: r.success,
                status: r.status.clone(),
                fuel_consumed: r.fuel_consumed,
                gas_paid: r.gas_paid,
                base_fee_burned: r.base_fee_burned,
                priority_tip: r.priority_tip,
                deployed_contract: r.deployed_contract,
                output: r.output.clone(),
                events: r.events.clone(),
            })
            .collect(),
        tip_note_json: serde_json::to_vec(&block.proposer_tip_note)?,
        batch_seal: block.batch_seal.clone(),
        batch_seals: block.batch_seals.clone(),
        bft_qc_json: serde_json::to_vec(&block.bft_qc)?,
        equivocation_json: serde_json::to_vec(&block.equivocation_evidence)?,
    };
    if let Some((note_tree_epoch, note_positions)) = resolved_positions {
        let cenv = CompactBlockStorageEnvelopeV3 {
            note_tree_epoch,
            note_positions,
            inner: env,
        };
        let bin = postcard::to_allocvec(&cenv)?;
        let mut out =
            String::with_capacity(BLOCK_STORAGE_COMPACT_V3_PREFIX.len() + bin.len() * 2);
        out.push_str(BLOCK_STORAGE_COMPACT_V3_PREFIX);
        out.push_str(&hex::encode(bin));
        return Ok(out);
    }
    let bin = postcard::to_allocvec(&env)?;
    let mut out = String::with_capacity(BLOCK_STORAGE_BIN_PREFIX.len() + bin.len() * 2);
    out.push_str(BLOCK_STORAGE_BIN_PREFIX);
    out.push_str(&hex::encode(bin));
    Ok(out)
}

/// Lightweight header + `bft_qc` extractor working identically on JSON, `FORTBK01:`, `FORTBK02:`,
/// AND `FORTBK03:` WITHOUT requiring note rehydration (`BENCH-004`, `STORAGE-003`).
pub fn decode_block_header_and_qc_storage(
    raw: &str,
) -> Result<(crate::types::BlockHeader, Option<crate::bft::QuorumCertificate>)> {
    if let Some(hex_body) = raw.strip_prefix(BLOCK_STORAGE_COMPACT_V3_PREFIX) {
        let bin = hex::decode(hex_body)?;
        let cenv: CompactBlockStorageEnvelopeV3 = postcard::from_bytes(&bin)
            .map_err(|e| anyhow::anyhow!("invalid FORTBK03 compact block storage postcard: {e}"))?;
        let header: crate::types::BlockHeader = serde_json::from_slice(&cenv.inner.header_json)?;
        let bft_qc = serde_json::from_slice(&cenv.inner.bft_qc_json)?;
        return Ok((header, bft_qc));
    }
    if let Some(hex_body) = raw.strip_prefix(BLOCK_STORAGE_COMPACT_PREFIX) {
        let bin = hex::decode(hex_body)?;
        let cenv: CompactBlockStorageEnvelope = postcard::from_bytes(&bin)
            .map_err(|e| anyhow::anyhow!("invalid FORTBK02 compact block storage postcard: {e}"))?;
        let header: crate::types::BlockHeader = serde_json::from_slice(&cenv.inner.header_json)?;
        let bft_qc = serde_json::from_slice(&cenv.inner.bft_qc_json)?;
        return Ok((header, bft_qc));
    }
    if let Some(hex_body) = raw.strip_prefix(BLOCK_STORAGE_BIN_PREFIX) {
        let bin = hex::decode(hex_body)?;
        let env: BlockStorageEnvelope = postcard::from_bytes(&bin)
            .map_err(|e| anyhow::anyhow!("invalid FORTBK01 block storage postcard: {e}"))?;
        let header: crate::types::BlockHeader = serde_json::from_slice(&env.header_json)?;
        let bft_qc = serde_json::from_slice(&env.bft_qc_json)?;
        return Ok((header, bft_qc));
    }
    let blk: Block = serde_json::from_str(raw)?;
    Ok((blk.header, blk.bft_qc))
}

const RECEIPT_STORAGE_BIN_PREFIX: &str = "FORTRC01:";

/// Encodes a `TxReceipt` as a compact binary `FORTRC01:` `postcard` record for SQLite persistence
/// (~4× smaller and ~10× faster than per-receipt JSON on 65,536-tx Tier-64 blocks).
pub fn encode_receipt_storage(r: &crate::types::TxReceipt) -> Result<String> {
    let wire = StorageReceiptWire {
        tx_hash: r.tx_hash,
        block_height: r.block_height,
        tx_index: r.tx_index,
        success: r.success,
        status: r.status.clone(),
        fuel_consumed: r.fuel_consumed,
        gas_paid: r.gas_paid,
        base_fee_burned: r.base_fee_burned,
        priority_tip: r.priority_tip,
        deployed_contract: r.deployed_contract,
        output: r.output.clone(),
        events: r.events.clone(),
    };
    let bin = postcard::to_allocvec(&wire)?;
    let mut out = String::with_capacity(RECEIPT_STORAGE_BIN_PREFIX.len() + bin.len() * 2);
    out.push_str(RECEIPT_STORAGE_BIN_PREFIX);
    out.push_str(&hex::encode(bin));
    Ok(out)
}

/// Decodes a persisted SQLite receipt record, transparently supporting both compact binary
/// `FORTRC01:` records and legacy JSON receipt records.
pub fn decode_receipt_storage(raw: &str) -> Result<crate::types::TxReceipt> {
    if let Some(hex_body) = raw.strip_prefix(RECEIPT_STORAGE_BIN_PREFIX) {
        let bin = hex::decode(hex_body)?;
        let r: StorageReceiptWire = postcard::from_bytes(&bin)
            .map_err(|e| anyhow::anyhow!("invalid FORTRC01 receipt storage postcard: {e}"))?;
        return Ok(crate::types::TxReceipt {
            tx_hash: r.tx_hash,
            block_height: r.block_height,
            tx_index: r.tx_index,
            success: r.success,
            status: r.status,
            fuel_consumed: r.fuel_consumed,
            gas_paid: r.gas_paid,
            base_fee_burned: r.base_fee_burned,
            priority_tip: r.priority_tip,
            deployed_contract: r.deployed_contract,
            output: r.output,
            events: r.events,
        });
    }
    Ok(serde_json::from_str(raw)?)
}

/// Decodes a persisted SQLite block record (`FORTBK01:` or JSON). Fails closed on `FORTBK02:`
/// compact records when no `StateProvider` is supplied to rehydrate stripped `encrypted_notes`.
pub fn decode_block_storage(raw: &str) -> Result<Block> {
    decode_block_storage_with_provider(raw, None)
}

/// Decodes a persisted SQLite block record, transparently rehydrating and commitment-verifying
/// stripped `encrypted_notes` on `FORTBK02:` / `FORTBK03:` compact blocks from `provider` (`STORAGE-003`).
pub fn decode_block_storage_with_provider(
    raw: &str,
    provider: Option<&dyn fort_state::StateProvider>,
) -> Result<Block> {
    if let Some(hex_body) = raw.strip_prefix(BLOCK_STORAGE_COMPACT_V3_PREFIX) {
        let bin = hex::decode(hex_body)?;
        let mut cenv: CompactBlockStorageEnvelopeV3 = postcard::from_bytes(&bin)
            .map_err(|e| anyhow::anyhow!("invalid FORTBK03 compact block storage postcard: {e}"))?;
        if !cenv.note_positions.is_empty() {
            let prov = provider.ok_or_else(|| {
                anyhow::anyhow!(
                    "FORTBK03 compact block requires StateProvider to rehydrate {} stripped encrypted_notes",
                    cenv.note_positions.len()
                )
            })?;
            // Group lookups by epoch while preserving exact original position order (`STORAGE-003`).
            let mut by_epoch: std::collections::BTreeMap<u64, Vec<u64>> =
                std::collections::BTreeMap::new();
            for &(ep, idx) in &cenv.note_positions {
                by_epoch.entry(ep).or_default().push(idx);
            }
            let mut fetched: std::collections::HashMap<(u64, u64), fort_state::ShieldedNoteRecord> =
                std::collections::HashMap::with_capacity(cenv.note_positions.len());
            for (ep, idxs) in by_epoch {
                let recs = prov.list_notes_by_epoch_and_indices(ep, &idxs)?;
                for rec in recs {
                    fetched.insert((ep, rec.leaf_index), rec);
                }
            }
            let mut cursor = 0usize;
            for (body, rcpt) in cenv.inner.txs.iter_mut().zip(cenv.inner.receipts.iter()) {
                if rcpt.success {
                    if let crate::types::TxKind::Shielded(ref mut s) = body.kind {
                        if s.encrypted_notes.is_empty() && !s.output_commitments.is_empty() {
                            let need = s.output_commitments.len();
                            anyhow::ensure!(
                                cursor + need <= cenv.note_positions.len(),
                                "FORTBK03 note rehydration cursor overflow"
                            );
                            let mut rehydrated = Vec::with_capacity(need);
                            for (j, expected_cm) in s.output_commitments.iter().enumerate() {
                                let pos = cenv.note_positions[cursor + j];
                                let rec = fetched.get(&pos).ok_or_else(|| {
                                    anyhow::anyhow!(
                                        "FORTBK03 missing note at epoch {} leaf {}",
                                        pos.0,
                                        pos.1
                                    )
                                })?;
                                anyhow::ensure!(
                                    &rec.commitment == expected_cm,
                                    "FORTBK03 rehydrated note commitment mismatch at epoch {} leaf {}",
                                    pos.0,
                                    pos.1
                                );
                                rehydrated.push(rec.encrypted_note.clone());
                            }
                            s.encrypted_notes = rehydrated;
                            cursor += need;
                        }
                    }
                }
            }
        }
        return postcard_envelope_to_block(cenv.inner);
    }
    if let Some(hex_body) = raw.strip_prefix(BLOCK_STORAGE_COMPACT_PREFIX) {
        let bin = hex::decode(hex_body)?;
        let mut cenv: CompactBlockStorageEnvelope = postcard::from_bytes(&bin)
            .map_err(|e| anyhow::anyhow!("invalid FORTBK02 compact block storage postcard: {e}"))?;
        if cenv.total_stripped_notes > 0 {
            let prov = provider.ok_or_else(|| {
                anyhow::anyhow!(
                    "FORTBK02 compact block requires StateProvider to rehydrate {} stripped encrypted_notes",
                    cenv.total_stripped_notes
                )
            })?;
            let notes = prov.list_notes(
                cenv.first_note_leaf_index,
                cenv.total_stripped_notes as usize,
            )?;
            anyhow::ensure!(
                notes.len() == cenv.total_stripped_notes as usize,
                "FORTBK02 note rehydration shortfall: got {} of {} notes at leaf {}",
                notes.len(),
                cenv.total_stripped_notes,
                cenv.first_note_leaf_index
            );
            let mut cursor = 0usize;
            for (body, rcpt) in cenv.inner.txs.iter_mut().zip(cenv.inner.receipts.iter()) {
                if rcpt.success {
                    if let crate::types::TxKind::Shielded(ref mut s) = body.kind {
                        if s.encrypted_notes.is_empty() && !s.output_commitments.is_empty() {
                            let need = s.output_commitments.len();
                            anyhow::ensure!(
                                cursor + need <= notes.len(),
                                "FORTBK02 note rehydration cursor overflow"
                            );
                            let mut rehydrated = Vec::with_capacity(need);
                            for (j, expected_cm) in s.output_commitments.iter().enumerate() {
                                let rec = &notes[cursor + j];
                                anyhow::ensure!(
                                    &rec.commitment == expected_cm,
                                    "FORTBK02 rehydrated note commitment mismatch at leaf {}",
                                    rec.leaf_index
                                );
                                rehydrated.push(rec.encrypted_note.clone());
                            }
                            s.encrypted_notes = rehydrated;
                            cursor += need;
                        }
                    }
                }
            }
        }
        let env = cenv.inner;
        let header: crate::types::BlockHeader = serde_json::from_slice(&env.header_json)?;
        let proposer_tip_note = serde_json::from_slice(&env.tip_note_json)?;
        let bft_qc = serde_json::from_slice(&env.bft_qc_json)?;
        let equivocation_evidence = serde_json::from_slice(&env.equivocation_json)?;
        let receipts = env
            .receipts
            .into_iter()
            .map(|r| crate::types::TxReceipt {
                tx_hash: r.tx_hash,
                block_height: r.block_height,
                tx_index: r.tx_index,
                success: r.success,
                status: r.status,
                fuel_consumed: r.fuel_consumed,
                gas_paid: r.gas_paid,
                base_fee_burned: r.base_fee_burned,
                priority_tip: r.priority_tip,
                deployed_contract: r.deployed_contract,
                output: r.output,
                events: r.events,
            })
            .collect();
        return Ok(Block {
            header,
            txs: env.txs,
            witnesses: env.witnesses,
            receipts,
            proposer_tip_note,
            batch_seal: env.batch_seal,
            batch_seals: env.batch_seals,
            bft_qc,
            equivocation_evidence,
        });
    }
    if let Some(hex_body) = raw.strip_prefix(BLOCK_STORAGE_BIN_PREFIX) {
        let bin = hex::decode(hex_body)?;
        let env: BlockStorageEnvelope = postcard::from_bytes(&bin)
            .map_err(|e| anyhow::anyhow!("invalid FORTBK01 block storage postcard: {e}"))?;
        let header: crate::types::BlockHeader = serde_json::from_slice(&env.header_json)?;
        let proposer_tip_note = serde_json::from_slice(&env.tip_note_json)?;
        let bft_qc = serde_json::from_slice(&env.bft_qc_json)?;
        let equivocation_evidence = serde_json::from_slice(&env.equivocation_json)?;
        let receipts = env
            .receipts
            .into_iter()
            .map(|r| crate::types::TxReceipt {
                tx_hash: r.tx_hash,
                block_height: r.block_height,
                tx_index: r.tx_index,
                success: r.success,
                status: r.status,
                fuel_consumed: r.fuel_consumed,
                gas_paid: r.gas_paid,
                base_fee_burned: r.base_fee_burned,
                priority_tip: r.priority_tip,
                deployed_contract: r.deployed_contract,
                output: r.output,
                events: r.events,
            })
            .collect();
        return Ok(Block {
            header,
            txs: env.txs,
            witnesses: env.witnesses,
            receipts,
            proposer_tip_note,
            batch_seal: env.batch_seal,
            batch_seals: env.batch_seals,
            bft_qc,
            equivocation_evidence,
        });
    }
    Ok(serde_json::from_str::<Block>(raw)?)
}
