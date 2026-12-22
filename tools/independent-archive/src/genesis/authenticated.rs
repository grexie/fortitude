//! Offline experiment. The cold path consumes only a funded history and
//! the new receipt. It cannot return importable state or discard originals.
use super::*;
const MAGIC: &[u8; 8] = b"FTAUTH01";
const MAX_RECEIPT: usize = 17 << 20;
pub const MAX_BYTES: usize = LIMIT + MAX_RECEIPT + 16;

fn statements(d: &Decoded<'_>) -> Result<Vec<fort_auth::Expected>> {
    ensure!(d.seal.is_empty());
    let mut out = Vec::new();
    for block in &d.history.blocks {
        ensure!(block.payments.len() == block.witness_hashes.len());
        for (tx, &hash) in block.payments.iter().zip(&block.witness_hashes) {
            ensure!(out.len() < 2);
            out.push((inputs(tx)?, hash));
        }
    }
    ensure!(out.len() == 2);
    Ok(out)
}

pub fn build(pin: Hash, height: u64, source: &[u8]) -> Result<Vec<u8>> {
    let mut src = source.strip_prefix(b"FTDCTRL1").context("source format")?;
    let history = field(&mut src, LIMIT)?;
    let d = decode_bundle(pin, height, history)?;
    let expected = statements(&d)?;
    let mut rows = vec![];
    for &(raw, digest) in &expected {
        let data = field(&mut src, 96 * 1024)?;
        ensure!(witness_hash(data) == digest);
        rows.push((raw, data.to_vec()));
    }
    ensure!(src.is_empty());
    transition(&d)?;
    let receipt = fort_auth::run(&rows, true, false)?;
    ensure!((1..=MAX_RECEIPT).contains(&receipt.len()));
    let mut output = MAGIC.to_vec();
    for frame in [history, &receipt] {
        output.extend(u32::try_from(frame.len())?.to_le_bytes());
        output.extend(frame);
    }
    Ok(output)
}

pub fn measure(pin: Hash, height: u64, bytes: &[u8]) -> Result<serde_json::Value> {
    ensure!(bytes.len() <= MAX_BYTES);
    let mut src = bytes
        .strip_prefix(MAGIC)
        .context("authenticated replay header")?;
    let history = field(&mut src, LIMIT)?;
    let receipt = field(&mut src, MAX_RECEIPT)?;
    ensure!(src.is_empty());
    let d = decode_bundle(pin, height, history)?;
    let expected = statements(&d)?;
    let state = transition(&d)?;
    fort_auth::verify(&expected, receipt)?;
    Ok(serde_json::json!({
        "state_commitment":hex::encode(state.meta.commitment()),
        "payments":expected.len(),"history_bytes":history.len(),"framing":16,
        "pins_frontier_index":EXTRA,"receipt_bytes":receipt.len(),
        "total_bytes":bytes.len()+EXTRA,"budget_met":fits(bytes.len(),expected.len()),
        "requires_originals":false
    }))
}
