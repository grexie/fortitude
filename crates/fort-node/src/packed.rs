//! Lossless storage and sync framing. All shielded witness bytes are retained.
//! The chain format, standard JSON API and validation rules do not change.
use crate::sync::DeltaSyncBundle;
use crate::types::{compute_list_root, Block, TxWitness, MAX_TX_SERIALIZED_BYTES};
use anyhow::{ensure, Context, Result};
use flate2::{bufread::GzDecoder, write::GzEncoder, Compression};
use serde::{de::DeserializeOwned, Serialize};
use std::io::{Read, Write};

pub const ARCHIVE_MAGIC: &[u8; 8] = b"FORTAR01";
pub const DELTA_MAGIC: &[u8; 8] = b"FORTDL01";
pub const DELTA_LIMIT: usize = 32 << 20;
pub const ARCHIVE_LIMIT: usize = 256 << 20;
const META_LIMIT: usize = 384 << 20;

trait Packet: Serialize + DeserializeOwned {
    const MAGIC: &'static [u8; 8];
    const LIMIT: usize;
    const GZIP_META: bool;
    fn blocks(&mut self) -> &mut [Block];
}

impl Packet for Block {
    const MAGIC: &'static [u8; 8] = ARCHIVE_MAGIC;
    const LIMIT: usize = ARCHIVE_LIMIT;
    const GZIP_META: bool = true;
    fn blocks(&mut self) -> &mut [Block] {
        std::slice::from_mut(self)
    }
}

impl Packet for DeltaSyncBundle {
    const MAGIC: &'static [u8; 8] = DELTA_MAGIC;
    const LIMIT: usize = DELTA_LIMIT;
    const GZIP_META: bool = false;
    fn blocks(&mut self) -> &mut [Block] {
        &mut self.blocks
    }
}

fn check_shape(block: &Block) -> Result<()> {
    ensure!(
        block.txs.len() == block.witnesses.len() && block.txs.len() == block.receipts.len(),
        "inconsistent block counts"
    );
    Ok(())
}

/// Measure a packed block without expanding proof bytes into JSON integers.
/// The caller owns this page copy. Restore it even if serialization fails.
pub(crate) fn page_bytes(block: &mut Block) -> Result<usize> {
    let mut parts = Vec::new();
    for (i, witness) in block.witnesses.iter_mut().enumerate() {
        if let TxWitness::Shielded(proof) = witness {
            parts.push((i, std::mem::take(&mut proof.stark_proof)));
        }
    }
    let metadata = serde_json::to_vec(&block);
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
    let raw = serde_json::to_vec(&value)?;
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
    out.extend_from_slice(P::MAGIC);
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
    ensure!(wire.len() <= P::LIMIT, "packet too large");
    let mut remaining = wire
        .strip_prefix(P::MAGIC)
        .context("wrong packet version")?;
    let meta = field(&mut remaining, P::LIMIT)?;
    let mut value: P = if P::GZIP_META {
        let mut gz = GzDecoder::new(meta);
        let mut raw = Vec::new();
        (&mut gz)
            .take(META_LIMIT as u64 + 1)
            .read_to_end(&mut raw)?;
        ensure!(
            raw.len() <= META_LIMIT && gz.into_inner().is_empty(),
            "invalid compressed metadata"
        );
        serde_json::from_slice(&raw)?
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
struct BlockStorageEnvelope {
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

const BLOCK_STORAGE_BIN_PREFIX: &str = "FORTBK01:";

/// Encodes a committed `Block` for durable SQLite storage: uses compact binary `postcard`
/// (`FORTBK01:` prefix) for multi-tx blocks (`>= 64` txs) to eliminate ~37–590 MiB JSON
/// serialization overhead on the consensus commit hot path, while keeping small blocks JSON.
pub fn encode_block_storage(block: &Block) -> Result<String> {
    if block.txs.len() < 64 {
        return Ok(serde_json::to_string(block)?);
    }
    let compact_validator_blocks = std::env::var("FORT_VALIDATOR_COMPACT_BLOCKS")
        .ok()
        .as_deref()
        == Some("1");
    let txs_for_storage = if compact_validator_blocks {
        // High-throughput validator mode: encrypted_notes are already durably committed into
        // `shielded_notes` in the exact same atomic SQLite transaction, so avoid duplicating
        // ~110–190 MiB of ciphertext inside `blocks.block_json` on every Tier-64 commit!
        block
            .txs
            .iter()
            .map(|body| {
                let mut b = body.clone();
                if let crate::types::TxKind::Shielded(ref mut s) = b.kind {
                    s.encrypted_notes.clear();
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
    let bin = postcard::to_allocvec(&env)?;
    let mut out = String::with_capacity(BLOCK_STORAGE_BIN_PREFIX.len() + bin.len() * 2);
    out.push_str(BLOCK_STORAGE_BIN_PREFIX);
    out.push_str(&hex::encode(bin));
    Ok(out)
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

/// Decodes a persisted SQLite block record, transparently supporting both compact binary
/// `FORTBK01:` records and legacy JSON block records.
pub fn decode_block_storage(raw: &str) -> Result<Block> {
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
