//! Self-contained measurement control. Reverify BOTH the original V6 proofs
//! and the query AIR. No state export or pruned-reader fallback.
use super::*;
use crate::direct::{pool, Batch, Opening, MAX_ARTIFACT};

const HEADER: &[u8; 8] = b"FTDCTRL1";
const FOOTER: &[u8; 8] = b"FTDPROOF";
pub const CONTROL_LIMIT: usize = MAX_INPUT + LIMIT + MAX_ARTIFACT + 20;

impl Candidate {
    pub fn original_source(&self, p: &Prepared) -> Result<Vec<u8>> {
        ensure!(self.count == p.count && self.count >= 2);
        let mut src = p.statements.as_slice();
        ensure!(u32::from_le_bytes(take(&mut src)?) as usize == self.count);
        let mut out = HEADER.to_vec();
        out.extend(u32::try_from(self.bytes.len())?.to_le_bytes());
        out.extend(&self.bytes);
        let d = decode_bundle(self.pin, self.height, &self.bytes)?;
        ensure!(d.seal.is_empty() && d.journal == p.journal);
        for _ in 0..self.count {
            take::<INPUT_LEN>(&mut src)?;
            let proof = field(&mut src, MAX_PROOF)?;
            out.extend(u32::try_from(proof.len())?.to_le_bytes());
            out.extend(proof);
        }
        ensure!(src.is_empty() && out.len() <= CONTROL_LIMIT);
        Ok(out)
    }
}

struct Control<'a> {
    decoded: Decoded<'a>,
    batch: Batch,
    suffix: &'a [u8],
    count: usize,
    originals: usize,
}
fn open(pin: Hash, height: u64, bytes: &[u8]) -> Result<Control<'_>> {
    ensure!(bytes.len() <= CONTROL_LIMIT);
    let mut src = bytes
        .strip_prefix(HEADER)
        .context("direct control header")?;
    let decoded = decode_bundle(pin, height, field(&mut src, LIMIT)?)?;
    ensure!(decoded.seal.is_empty());
    let count = decoded
        .history
        .blocks
        .iter()
        .map(|b| b.payments.len())
        .sum::<usize>();
    ensure!((2..=MAX_ROWS).contains(&count));
    let mut jobs = Vec::with_capacity(count);
    let mut hashes = Vec::with_capacity(count);
    let before = src.len();
    for block in &decoded.history.blocks {
        ensure!(block.payments.len() == block.witness_hashes.len());
        for (tx, &hash) in block.payments.iter().zip(&block.witness_hashes) {
            let proof = field(&mut src, MAX_PROOF)?;
            hashes.push(hash);
            jobs.push(Opening {
                statement: inputs(tx)?,
                proof,
            });
        }
    }
    let batch = Batch::from_history(&jobs, &hashes)?;
    Ok(Control {
        decoded,
        batch,
        suffix: src,
        count,
        originals: before - src.len(),
    })
}

/// Build a research control only after both the original history and the
/// deterministic transitions pass. Strict readers reject its distinct magic.
pub fn build(pin: Hash, height: u64, mut source: Vec<u8>) -> Result<Vec<u8>> {
    let inner = open(pin, height, &source)?;
    ensure!(inner.suffix.is_empty());
    let (state, proof) = pool()?.install(|| {
        rayon::join(
            || transition(&inner.decoded).map(drop),
            || {
                let artifact = inner.batch.prove()?;
                inner.batch.verify(&artifact)?;
                Ok::<_, anyhow::Error>(artifact)
            },
        )
    });
    state?;
    let artifact = proof?;
    source.extend(FOOTER);
    source.extend(artifact);
    ensure!(source.len() <= CONTROL_LIMIT);
    Ok(source)
}

#[derive(serde::Serialize)]
pub struct Measurement {
    pub payments: usize,
    pub queries: usize,
    pub shards: usize,
    pub history_and_pins: usize,
    pub original_frames: usize,
    pub query_artifact: usize,
    pub control_framing: usize,
    pub total_bytes: usize,
    pub budget_met: bool,
    pub requires_originals: bool,
    pub state_commitment: String,
}
/// Cold control exposes only measurements, never a state for import.
pub fn measure(pin: Hash, height: u64, bytes: &[u8]) -> Result<Measurement> {
    let c = open(pin, height, bytes)?;
    let proof = c
        .suffix
        .strip_prefix(FOOTER)
        .context("query proof required")?;
    let (verification, state) =
        pool()?.install(|| rayon::join(|| c.batch.verify(proof), || transition(&c.decoded)));
    verification?;
    let state = state?;
    let total = bytes.len() + EXTRA;
    let framing = HEADER.len() + 4 + FOOTER.len();
    Ok(Measurement {
        payments: c.count,
        queries: c.batch.queries(),
        shards: c.batch.shard_count(),
        history_and_pins: total - framing - proof.len() - c.originals,
        original_frames: c.originals,
        query_artifact: proof.len(),
        control_framing: framing,
        total_bytes: total,
        budget_met: fits(bytes.len(), c.count),
        requires_originals: true,
        state_commitment: hex::encode(state.meta.commitment()),
    })
}
