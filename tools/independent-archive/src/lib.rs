//! Offline chain 4099 only. No chain import, signing operation, raw deletion
//! or certificate-only fallback is available here. Retain every original.
#[cfg(test)]
mod cached;
#[cfg(feature = "prove")]
mod checkpoint;
pub mod direct;
pub mod genesis;
mod leaf;
mod statement;
pub mod tree;
use anyhow::{ensure, Context, Result};
use bincode::Options;
use fort_crypto::{Address, EncryptedNote, ShieldedProofVerifier, StarkShieldedEngine};
use fort_node::{
    compress_fip108_deterministic_v1 as compress, decompress_fip108_deterministic_v1 as decompress,
    default_genesis_hash, types::compute_list_root, Block, BlockHeader, FinalityCertificate,
    ShieldedTxBody, TxBody, TxKind, TxReceipt, TxWitness,
};
use risc0_zkvm::{Digest, InnerReceipt, Receipt};
pub use statement::MAX_ROWS;
use statement::*;
use std::{collections::HashSet, io::Read};
type Hash = [u8; 32];
const LAB: u64 = 4099;
const MAGIC: &[u8; 8] = b"FORTIW01";
const BODY: usize = 2808;
// Per segment charge the entire frontier, one amortized index branch,
// the independently supplied pin file (1 KiB cap), and image ID.
pub const PIN_LIMIT: usize = 1024;
pub const FRAME_OVERHEAD: usize = 2360 + 80 + PIN_LIMIT + 32;
const MAX_META: usize = 8 << 20;
const MAX_SEAL: usize = 2 << 20;
pub const MAX_SEGMENT: usize = MAX_ROWS * 5000;
pub const MAX_INPUT: usize = 80 << 20;
const MAX_BLOCKS: usize = 128;

/// Supply the authenticated preceding checkpoint and terminal statement separately.
/// The verifier program ID must be pinned by the reader, never the frame.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Trust {
    pub prior_height: u64,
    pub prior_block: Hash,
    pub prior_timestamp_ms: u64,
    pub end_height: u64,
    pub end_block: Hash,
    pub end_manifest: Hash,
    pub roster: [Address; 3],
    /// Authenticate the whole sequence of tip notes, including the delivery
    /// ciphertext, which is not committed by the tip value check alone.
    pub tip_pin: Hash,
}
pub fn pin_tips(verified: &[Block]) -> Result<Hash> {
    use sha2::{Digest as _, Sha256};
    ensure!((1..=MAX_BLOCKS).contains(&verified.len()));
    let mut h = Sha256::new();
    h.update(b"fort:archive:tip-pin:v1:");
    for b in verified {
        h.update(b.header.block_hash());
        let tip = serde_json::to_vec(&b.proposer_tip_note)?;
        h.update((tip.len() as u64).to_le_bytes());
        h.update(&tip);
    }
    Ok(h.finalize().into())
}
impl Trust {
    fn count(&self) -> Result<usize> {
        ensure!(serde_json::to_vec(self)?.len() <= PIN_LIMIT);
        let n = self
            .end_height
            .checked_sub(self.prior_height)
            .context("invalid range")?;
        ensure!((1..=MAX_BLOCKS as u64).contains(&n));
        ensure!(
            self.roster.iter().copied().collect::<HashSet<_>>().len() == 3
                && !self.roster.contains(&Address::ZERO)
        );
        if self.prior_height == 0 {
            ensure!(self.prior_block == [0; 32])
        }
        Ok(n as usize)
    }
}
pub struct CheckedRecord {
    pub header: BlockHeader,
    pub payments: Vec<TxBody>,
    pub receipts: Vec<TxReceipt>,
    pub tip: Option<fort_node::types::ProposerTipNote>,
    pub witness_hashes: Vec<Hash>,
}
pub struct CheckedHistory {
    pub blocks: Vec<CheckedRecord>,
    pub finality: FinalityCertificate,
}
/// All fields private so that a prepared payload cannot be substituted after verification.
pub struct Prepared {
    history: Vec<u8>,
    statements: Vec<u8>,
    journal: Hash,
    count: usize,
}
impl Prepared {
    pub fn count(&self) -> usize {
        self.count
    }
    pub fn history_bytes(&self) -> usize {
        self.history.len()
    }
    pub fn remaining_receipt_bytes(&self) -> usize {
        (5000 * self.count).saturating_sub(self.history.len() + FRAME_OVERHEAD + 1)
    }
    pub fn journal(&self) -> Hash {
        self.journal
    }
}
fn validate_record(t: &TxBody) -> Result<&ShieldedTxBody> {
    let TxKind::Shielded(s) = &t.kind else {
        anyhow::bail!("shielded payments only")
    };
    ensure!(
        t.chain_id == LAB
            && t.gas_limit > 0
            && t.gas_price > 0
            && t.read_set.is_empty()
            && t.write_set.is_empty()
    );
    ensure!(
        s.disclosed_value.is_none()
            && s.fee_sponsor.is_none()
            && s.deploy_salt.is_none()
            && s.target_contract.is_none()
            && s.payload.is_empty()
    );
    ensure!(
        s.output_commitments.len() == 2
            && s.nullifiers.len() == 2
            && s.encrypted_notes.len() == 2
            && s.nullifiers[0] != s.nullifiers[1]
    );
    ensure!(s
        .encrypted_notes
        .iter()
        .all(|n| n.kem_ciphertext.len() == 1088 && n.ciphertext.len() == 144));
    Ok(s)
}
fn pack(out: &mut Vec<u8>, tx: &TxBody) -> Result<()> {
    let s = validate_record(tx)?;
    out.extend(tx.chain_id.to_le_bytes());
    out.extend(tx.gas_limit.to_le_bytes());
    out.extend(tx.gas_price.to_le_bytes());
    out.extend(s.anchor_root);
    out.extend(s.fee.to_le_bytes());
    for x in s.nullifiers.iter().chain(&s.output_commitments) {
        out.extend(x)
    }
    out.extend(s.attached_value_commitment);
    out.extend(s.caller_tag);
    for n in &s.encrypted_notes {
        out.extend(&n.kem_ciphertext);
        out.extend(n.ephemeral_tag);
        out.extend(&n.ciphertext);
        out.extend(n.mac)
    }
    Ok(())
}
fn take<const N: usize>(src: &mut &[u8]) -> Result<[u8; N]> {
    let mut dst = [0; N];
    src.read_exact(&mut dst)?;
    Ok(dst)
}
fn unpack(src: &mut &[u8]) -> Result<TxBody> {
    let chain_id = u64::from_le_bytes(take(src)?);
    let gas_limit = u64::from_le_bytes(take(src)?);
    let gas_price = u128::from_le_bytes(take(src)?);
    let anchor_root = take(src)?;
    let fee = u128::from_le_bytes(take(src)?);
    let nullifiers = vec![take(src)?, take(src)?];
    let output_commitments = vec![take(src)?, take(src)?];
    let attached_value_commitment = take(src)?;
    let caller_tag = take(src)?;
    let mut encrypted_notes = vec![];
    for _ in 0..2 {
        encrypted_notes.push(EncryptedNote {
            kem_ciphertext: take::<1088>(src)?.to_vec(),
            ephemeral_tag: take(src)?,
            ciphertext: take::<144>(src)?.to_vec(),
            mac: take(src)?,
        });
    }
    Ok(TxBody {
        chain_id,
        gas_limit,
        gas_price,
        read_set: vec![],
        write_set: vec![],
        kind: TxKind::Shielded(ShieldedTxBody {
            anchor_root,
            fee,
            nullifiers,
            output_commitments,
            attached_value_commitment,
            caller_tag,
            encrypted_notes,
            fee_sponsor: None,
            disclosed_value: None,
            target_contract: None,
            deploy_salt: None,
            payload: vec![],
        }),
    })
}
fn inputs(t: &TxBody) -> Result<Encoded> {
    validate_record(t)?;
    let public = t
        .shielded_public_inputs(default_genesis_hash(LAB))
        .context("inputs")?;
    let v = public.to_stark_inputs()?;
    let bytes = encode(&v);
    ensure!(decode(&bytes).map_err(anyhow::Error::msg)? == v);
    Ok(bytes)
}
/// Only already verified, executed public blocks from the isolated chain are eligible.
/// Recheck every proof on the host before incurring any recursive proving cost.
pub fn prepare(trust: &Trust, blocks: &[Block], cert: &FinalityCertificate) -> Result<Prepared> {
    ensure!(trust.count()? == blocks.len());
    let count = blocks
        .iter()
        .try_fold(0usize, |n, b| n.checked_add(b.txs.len()))
        .context("count overflow")?;
    ensure!((1..=MAX_ROWS).contains(&count));
    let mut statements = (count as u32).to_le_bytes().to_vec();
    let mut meta = vec![];
    let mut data = vec![];
    let mut transcript = Transcript::new(count);
    for b in blocks {
        ensure!(
            !b.txs.is_empty()
                && b.txs.len() == b.receipts.len()
                && b.witnesses.len() == b.txs.len()
        );
        meta.push(Block {
            header: b.header.clone(),
            receipts: b.receipts.clone(),
            txs: vec![],
            witnesses: vec![],
            proposer_tip_note: b.proposer_tip_note.clone(),
        });
        for (tx, w) in b.txs.iter().zip(&b.witnesses) {
            let TxWitness::Shielded(p) = w else {
                anyhow::bail!("unexpected witness")
            };
            ensure!(p.version == 2 && (1..=MAX_PROOF).contains(&p.stark_proof.len()));
            let raw = inputs(tx)?;
            let public = tx
                .shielded_public_inputs(default_genesis_hash(LAB))
                .context("shielded")?;
            ensure!(
                StarkShieldedEngine.verify(&public, p),
                "wallet proof rejected"
            );
            ensure!(
                statements.len() + INPUT_LEN + 4 + p.stark_proof.len() <= MAX_INPUT,
                "split segment"
            );
            statements.extend(raw);
            statements.extend((p.stark_proof.len() as u32).to_le_bytes());
            statements.extend(&p.stark_proof);
            let hash = w.digest();
            ensure!(hash == witness_hash(&p.stark_proof));
            transcript.push(&raw, hash);
            pack(&mut data, tx)?;
            data.extend(hash);
        }
    }
    let json = serde_json::to_vec(&(&meta, cert))?;
    ensure!(json.len() <= MAX_META);
    let zipped = compress(&json)?;
    let mut history = MAGIC.to_vec();
    history.extend((count as u32).to_le_bytes());
    history.extend((zipped.len() as u32).to_le_bytes());
    history.extend(zipped);
    history.extend(data);
    let journal = transcript.finish();
    let (decoded, expected, rest) = inspect(trust, &history)?;
    ensure!(rest.is_empty() && journal == expected && decoded.finality == *cert);
    for (old, new) in blocks.iter().zip(decoded.blocks) {
        ensure!(
            old.txs == new.payments
                && old.receipts == new.receipts
                && old.header == new.header
                && old.proposer_tip_note == new.tip
        )
    }
    Ok(Prepared {
        history,
        statements,
        journal,
        count,
    })
}
/// Internal decoding is never exposed as successful archive verification.
fn inspect<'a>(trust: &Trust, bytes: &'a [u8]) -> Result<(CheckedHistory, Hash, &'a [u8])> {
    ensure!(bytes.len() <= MAX_SEGMENT);
    let mut src = bytes.strip_prefix(MAGIC).context("unknown format")?;
    let count = u32::from_le_bytes(take(&mut src)?) as usize;
    let n = u32::from_le_bytes(take(&mut src)?) as usize;
    ensure!((1..=MAX_ROWS).contains(&count) && n > 0 && n <= src.len());
    let (z, tail) = src.split_at(n);
    let raw = decompress(z, MAX_META)?;
    let (meta, cert): (Vec<Block>, FinalityCertificate) = serde_json::from_slice(&raw)?;
    ensure!(
        meta.len() == trust.count()?
            && raw == serde_json::to_vec(&(&meta, &cert))?
            && z == compress(&raw)?
    );
    ensure!(pin_tips(&meta)? == trust.tip_pin, "wrong tip delivery data");
    ensure!(
        cert.height == trust.end_height
            && cert.block_hash == trust.end_block
            && cert.manifest_hash == trust.end_manifest
    );
    ensure!(
        (2..=3).contains(&cert.attestations.len())
            && cert.attestations.iter().all(|a| a.protocol_version == 6)
    );
    ensure!(
        cert.attestations
            .iter()
            .map(|a| a.validator)
            .collect::<HashSet<_>>()
            .len()
            == cert.attestations.len()
    );
    ensure!(cert.verify(LAB, default_genesis_hash(LAB), Some(&trust.roster), 2));
    ensure!(meta.iter().map(|b| b.receipts.len()).sum::<usize>() == count);
    let size = count * (BODY + 32);
    ensure!(tail.len() >= size);
    let (mut items, rest) = tail.split_at(size);
    let mut parent = trust.prior_block;
    let mut ts = trust.prior_timestamp_ms;
    let mut transcript = Transcript::new(count);
    let mut spent = HashSet::new();
    let mut created = HashSet::new();
    let mut records = vec![];
    for (i, b) in meta.into_iter().enumerate() {
        let h = b.header;
        ensure!(b.txs.is_empty() && b.witnesses.is_empty() && !b.receipts.is_empty());
        ensure!(
            h.chain_id == LAB
                && h.height == trust.prior_height + i as u64 + 1
                && h.protocol_version == 6
                && h.parent_hash == parent
                && h.timestamp_ms > ts
        );
        ensure!(trust.roster.contains(&h.proposer) && h.verify_proposer_sig());
        if let Some(ref tip) = b.proposer_tip_note {
            ensure!(h.priority_tips > 0 && tip.verify_value(h.priority_tips));
        } else {
            ensure!(h.priority_tips == 0)
        }
        ts = h.timestamp_ms;
        parent = h.block_hash();
        let mut hashes = vec![];
        let mut txs = vec![];
        for (j, r) in b.receipts.iter().enumerate() {
            let tx = unpack(&mut items)?;
            let wh = take(&mut items)?;
            let s = validate_record(&tx)?;
            ensure!(
                s.nullifiers.iter().all(|v| spent.insert(*v))
                    && s.output_commitments.iter().all(|v| created.insert(*v))
            );
            ensure!(
                r.success
                    && r.tx_index == j as u32
                    && r.block_height == h.height
                    && r.tx_hash == tx.tx_hash()
            );
            transcript.push(&inputs(&tx)?, wh);
            hashes.push(wh);
            txs.push(tx);
        }
        ensure!(compute_list_root(&hashes) == h.witness_root);
        ensure!(
            compute_list_root(&txs.iter().map(TxBody::tx_hash).collect::<Vec<_>>()) == h.txs_root
        );
        ensure!(
            compute_list_root(&b.receipts.iter().map(TxReceipt::digest).collect::<Vec<_>>())
                == h.receipts_root
        );
        records.push(CheckedRecord {
            header: h,
            payments: txs,
            receipts: b.receipts,
            tip: b.proposer_tip_note,
            witness_hashes: hashes,
        });
    }
    let h = &records.last().context("empty range")?.header;
    ensure!(
        items.is_empty()
            && parent == trust.end_block
            && cert.roots.state_root == h.state_root
            && cert.roots.accounts_root == h.accounts_root
            && cert.roots.note_root == h.note_root
            && cert.roots.nullifier_root == h.nullifier_root
    );
    Ok((
        CheckedHistory {
            blocks: records,
            finality: cert,
        },
        transcript.finish(),
        rest,
    ))
}

/// A wallet can request an immutable segment by its authenticated index
/// without retaining earlier history. Match/decrypt only on the wallet device.
/// An archive error must never be interpreted as an empty wallet.
pub fn read_wallet_segment(
    reader: &mut fort_node::archive_reader::BoundedReader,
    index: u64,
    trust: &Trust,
    id: Digest,
) -> Result<CheckedHistory> {
    let bytes = reader.get(index)?;
    verify(trust, id, &bytes)
}

/// Recover wallet history from existing, independently executed V6 blocks
/// when no succinct receipt exists. This requires ALL individual proofs.
/// Raw pages are loaded one at a time and never enter the compact path.
pub fn read_originals(
    reader: &mut fort_node::archive_reader::BoundedReader,
    trust: &Trust,
    cert: &FinalityCertificate,
) -> Result<CheckedHistory> {
    let mut blocks = Vec::with_capacity(trust.count()?);
    let mut total = 0usize;
    let mut rows = 0usize;
    for h in trust.prior_height + 1..=trust.end_height {
        let frame = reader.get(h)?;
        total = total.checked_add(frame.len()).context("frame sum")?;
        ensure!(total <= MAX_INPUT);
        let b = fort_node::packed::decode_archive(&frame)?;
        rows += b.txs.len();
        ensure!(rows <= MAX_ROWS && !b.txs.is_empty());
        blocks.push(b);
    }
    let p = prepare(trust, &blocks, cert)?;
    let (records, journal, rest) = inspect(trust, &p.history)?;
    ensure!(journal == p.journal && rest.is_empty());
    Ok(records)
}

fn wire() -> impl Options {
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(MAX_SEAL as u64)
        .reject_trailing_bytes()
}
fn check_seal(id: Digest, journal: Hash, receipt: &Receipt) -> Result<()> {
    ensure!(
        id != Digest::ZERO && matches!(receipt.inner, InnerReceipt::Succinct(_)),
        "require pinned program and succinct STARK"
    );
    ensure!(receipt.journal.bytes == journal, "statement mismatch");
    receipt.verify(id)?;
    Ok(())
}
/// A verified public history projection only. This cannot produce replayable V6 blocks.
pub fn verify(trust: &Trust, id: Digest, frame: &[u8]) -> Result<CheckedHistory> {
    let (history, journal, proof) = inspect(trust, frame)?;
    let n: usize = history.blocks.iter().map(|b| b.payments.len()).sum();
    ensure!(
        frame.len() + FRAME_OVERHEAD < 5000 * n,
        "retain the originals, archive over budget"
    );
    ensure!(
        (1..=MAX_SEAL).contains(&proof.len()),
        "missing or excessive receipt"
    );
    let receipt: Receipt = wire().deserialize(proof)?;
    ensure!(wire().serialize(&receipt)? == proof);
    check_seal(id, journal, &receipt)?;
    Ok(history)
}
impl Prepared {
    /// Verify the entire frame again before returning any bytes to a publisher.
    pub fn finish(&self, trust: &Trust, id: Digest, receipt: &Receipt) -> Result<Vec<u8>> {
        check_seal(id, self.journal, receipt)?;
        let seal = wire().serialize(receipt)?;
        ensure!(
            seal.len() <= self.remaining_receipt_bytes(),
            "insufficient payments to amortize this receipt"
        );
        let mut frame = self.history.clone();
        frame.extend(seal);
        verify(trust, id, &frame)?;
        Ok(frame)
    }
    pub fn input_bytes(&self) -> usize {
        self.statements.len()
    }
}

/// Only a locally built guest may be paired with a separately authenticated image ID.
#[cfg(feature = "prove")]
pub mod local {
    use super::*;
    use risc0_zkvm::{Executor, ExecutorEnv, ExitCode, ExternalProver, Prover, ProverOpts};
    use std::path::Path;
    pub struct Runner {
        inner: ExternalProver,
        pub(super) segment_po2: u32,
        pub(super) path: std::path::PathBuf,
        pub(super) elf: Vec<u8>,
        pub(super) id: Digest,
    }
    pub fn image(user: &[u8]) -> Result<(Vec<u8>, Digest)> {
        let elf =
            risc0_binfmt::ProgramBinary::new(user, risc0_zkos_v1compat::V1COMPAT_ELF).encode();
        let id = risc0_binfmt::compute_image_id(&elf)?;
        Ok((elf, id))
    }
    impl Runner {
        pub fn new(executable: &Path, user: &[u8], approved: Digest) -> Result<Self> {
            ensure!(executable.is_absolute() && std::env::var_os("RISC0_DEV_MODE").is_none());
            let (elf, id) = image(user)?;
            ensure!(id == approved);
            Ok(Self {
                segment_po2: 17,
                path: executable.to_owned(),
                inner: ExternalProver::new("local", executable),
                elf,
                id,
            })
        }
        /// Change only the execution split. The approved program, proof
        /// options, global cycle cap and final receipt checks are unchanged.
        pub fn with_segment_limit(mut self, po2: u32) -> Result<Self> {
            ensure!((17..=20).contains(&po2), "segment exponent outside 17..20");
            self.segment_po2 = po2;
            Ok(self)
        }
        pub(super) fn env(&self, p: &Prepared) -> Result<ExecutorEnv<'static>> {
            ExecutorEnv::builder()
                .segment_limit_po2(self.segment_po2)
                .session_limit(Some((p.count as u64) << 30))
                .write_slice(&p.statements)
                .build()
        }
        /// Diagnostic only. An execution transcript can never authorize storage.
        pub fn execute(&self, p: &Prepared) -> Result<u64> {
            let session = self.inner.execute(self.env(p)?, &self.elf)?;
            ensure!(session.exit_code == ExitCode::Halted(0) && session.journal.bytes == p.journal);
            Ok(session.cycles())
        }
        pub fn prove(&self, p: &Prepared) -> Result<Receipt> {
            let receipt = self
                .inner
                .prove_with_opts(self.env(p)?, &self.elf, &ProverOpts::succinct())?
                .receipt;
            check_seal(self.id, p.journal, &receipt)?;
            Ok(receipt)
        }
    }
}
#[cfg(test)]
mod tests;
