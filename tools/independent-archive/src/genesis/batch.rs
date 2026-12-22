//! Experimental, measurement-only archives for 1..=1024 finalized payments.
//! A group has one ZK proof. Replay authenticates every group and never
//! accepts a partial result, checkpoint, original proof, or alternate reader.
use super::*;
use fort_auth::{
    batch::{self, HEADER_BYTES, MAX_RECEIPT},
    Expected,
};
use std::io::Write;
const SHARED: &[u8; 8] = b"FTAUTH03";
pub const SHARED_LIMIT: usize = LIMIT + 16 + batch::MAX_SHARED_RECEIPT;
const MAGIC: &[u8; 8] = b"FTAUTH02";
pub const MAX_SOURCE: usize = LIMIT + MAX_INPUT + 12;
pub const MAX_BYTES: usize = LIMIT + 16 + MAX_ROWS.div_ceil(4) * (MAX_RECEIPT + 4);

struct Plan {
    rows: Vec<Expected>,
    root: Hash,
    width: usize,
}
impl Plan {
    fn new(d: &Decoded<'_>, history: &[u8], pin: Hash, height: u64, width: usize) -> Result<Self> {
        ensure!(matches!(width, 4 | 8) && width <= batch::MAX_GROUP);
        Self::plan(d, history, pin, height, Some(width))
    }
    fn plan(
        d: &Decoded<'_>,
        history: &[u8],
        pin: Hash,
        height: u64,
        group: Option<usize>,
    ) -> Result<Self> {
        ensure!(d.seal.is_empty());
        let mut rows = vec![];
        for block in &d.history.blocks {
            ensure!(block.payments.len() == block.witness_hashes.len());
            for (tx, &hash) in block.payments.iter().zip(&block.witness_hashes) {
                ensure!(rows.len() < MAX_ROWS);
                rows.push((inputs(tx)?, hash));
            }
        }
        ensure!(!rows.is_empty());
        let width = group.unwrap_or(rows.len());
        let mut binding = if group.is_some() {
            b"fort:auth02:history:".to_vec()
        } else {
            ensure!(rows.len() <= batch::MAX_SHARED, "shared proof size limit");
            b"fort:auth03:history:".to_vec()
        };
        binding.extend(pin);
        binding.extend(height.to_le_bytes());
        binding.extend((rows.len() as u32).to_le_bytes());
        binding.extend((width as u32).to_le_bytes());
        binding.extend(sha3_256(history));
        Ok(Self {
            root: sha3_256(&binding),
            rows,
            width,
        })
    }
    fn context(&self, index: usize) -> Hash {
        let mut msg = b"fort:auth02:group:".to_vec();
        msg.extend(self.root);
        msg.extend((index as u32).to_le_bytes());
        sha3_256(&msg)
    }
    fn receipts<'a>(&self, mut src: &'a [u8]) -> Result<Vec<&'a [u8]>> {
        let mut out = Vec::new();
        for group in self.rows.chunks(self.width) {
            let data = field(&mut src, MAX_RECEIPT)?;
            ensure!(data.len() > group.len() * HEADER_BYTES);
            out.push(data);
        }
        ensure!(src.is_empty());
        Ok(out)
    }
}

// Bound and authenticate every source frame before constructing the first circuit.
fn originals<'a>(plan: &Plan, mut src: &'a [u8]) -> Result<Vec<&'a [u8]>> {
    let mut proofs = Vec::with_capacity(plan.rows.len());
    for &(_, digest) in &plan.rows {
        let proof = field(&mut src, 96 * 1024)?;
        ensure!(witness_hash(proof) == digest);
        proofs.push(proof);
    }
    ensure!(src.is_empty());
    Ok(proofs)
}

pub fn build(
    pin: Hash,
    height: u64,
    source: &[u8],
    width: usize,
    mut dest: impl Write,
) -> Result<usize> {
    ensure!(source.len() <= MAX_SOURCE);
    let mut src = source
        .strip_prefix(b"FTDCTRL1")
        .context("original source")?;
    let history = field(&mut src, LIMIT)?;
    let d = decode_bundle(pin, height, history)?;
    let plan = Plan::new(&d, history, pin, height, width)?;
    let proofs = originals(&plan, src)?;
    transition(&d)?;
    dest.write_all(MAGIC)?;
    dest.write_all(&(width as u32).to_le_bytes())?;
    dest.write_all(&u32::try_from(history.len())?.to_le_bytes())?;
    dest.write_all(history)?;
    for (i, rows) in plan.rows.chunks(width).enumerate() {
        let offset = i * width;
        let receipt = batch::prove(plan.context(i), rows, &proofs[offset..offset + rows.len()])?;
        dest.write_all(&u32::try_from(receipt.len())?.to_le_bytes())?;
        dest.write_all(&receipt)?;
    }
    Ok(plan.rows.len())
}

/// Authenticate all groups, including a short final group. All framing
/// is consumed before the first verifier setup. No live import path.
pub fn measure(pin: Hash, height: u64, bytes: &[u8]) -> Result<serde_json::Value> {
    ensure!(bytes.len() <= MAX_BYTES);
    let mut src = bytes.strip_prefix(MAGIC).context("expected FTAUTH02")?;
    let width = u32::from_le_bytes(take(&mut src)?) as usize;
    let history = field(&mut src, LIMIT)?;
    let d = decode_bundle(pin, height, history)?;
    let plan = Plan::new(&d, history, pin, height, width)?;
    let receipts = plan.receipts(src)?;
    let state = transition(&d)?;
    let count = plan.rows.len();
    let groups = count.div_ceil(width);
    ensure!(receipts.len() == groups);
    for (i, rows) in plan.rows.chunks(width).enumerate() {
        batch::verify(plan.context(i), rows, receipts[i])
            .with_context(|| format!("invalid group {i}"))?;
    }
    let receipt_bytes: usize = receipts.iter().map(|r| r.len()).sum();
    let framing = 16 + 4 * groups;
    ensure!(receipt_bytes + framing + history.len() == bytes.len());
    Ok(serde_json::json!({
        "state_commitment":hex::encode(state.meta.commitment()),"payments":count,
        "group_width":width,"groups":groups,"history_bytes":history.len(),"framing":framing,
        "pins_frontier_index":EXTRA,"receipt_bytes":receipt_bytes,
        "header_bytes":count*HEADER_BYTES,"seal_bytes":receipt_bytes-count*HEADER_BYTES,
        "total_bytes":bytes.len()+EXTRA,"budget_met":fits(bytes.len(),count),
        "requires_originals":false
    }))
}

/// This distinct format has no group width and no option to fall back to
/// concatenated seals. One joint opening covers every row of the history.
pub fn build_shared(pin: Hash, height: u64, source: &[u8], mut dest: impl Write) -> Result<usize> {
    ensure!(source.len() <= MAX_SOURCE);
    let mut src = source
        .strip_prefix(b"FTDCTRL1")
        .context("original source")?;
    let history = field(&mut src, LIMIT)?;
    let d = decode_bundle(pin, height, history)?;
    let plan = Plan::plan(&d, history, pin, height, None)?;
    let proofs = originals(&plan, src)?;
    transition(&d)?;
    let receipt = batch::prove_shared(plan.root, &plan.rows, &proofs)?;
    dest.write_all(SHARED)?;
    for field in [history, receipt.as_slice()] {
        dest.write_all(&u32::try_from(field.len())?.to_le_bytes())?;
        dest.write_all(field)?;
    }
    Ok(plan.rows.len())
}

pub fn measure_shared(pin: Hash, height: u64, bytes: &[u8]) -> Result<serde_json::Value> {
    ensure!(bytes.len() <= SHARED_LIMIT);
    let mut src = bytes.strip_prefix(SHARED).context("expected FTAUTH03")?;
    let history = field(&mut src, LIMIT)?;
    let receipt = field(&mut src, batch::MAX_SHARED_RECEIPT)?;
    ensure!(src.is_empty() && bytes.len() == 16 + history.len() + receipt.len());
    let d = decode_bundle(pin, height, history)?;
    let plan = Plan::plan(&d, history, pin, height, None)?;
    let count = plan.rows.len();
    let state = transition(&d)?;
    batch::verify_shared(plan.root, &plan.rows, receipt)?;
    Ok(serde_json::json!({
        "state_commitment":hex::encode(state.meta.commitment()),"payments":count,
        "history_bytes":history.len(),"framing":16,"groups":1,
        "pins_frontier_index":EXTRA,"receipt_bytes":receipt.len(),
        "header_bytes":count*HEADER_BYTES,"seal_bytes":receipt.len()-count*HEADER_BYTES,
        "total_bytes":bytes.len()+EXTRA,"budget_met":fits(bytes.len(),count),
        "requires_originals":false
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn plan(n: usize) -> Plan {
        Plan {
            rows: vec![([0; INPUT_LEN], [0; 32]); n],
            root: [1; 32],
            width: 4,
        }
    }
    fn frame(n: usize) -> Vec<u8> {
        let mut result = (n as u32).to_le_bytes().to_vec();
        result.resize(n + 4, 0);
        result
    }
    #[test]
    fn exact_cover_even_for_partial_final_groups() -> Result<()> {
        for n in [1, 3, 4, 5, 8, 16, 32, 128, 511, 512, 1023, 1024] {
            let p = plan(n);
            let mut data = vec![];
            for group in p.rows.chunks(4) {
                data.extend(frame(HEADER_BYTES * group.len() + 1));
            }
            assert_eq!(p.receipts(&data)?.len(), n.div_ceil(4));
            assert!(p.receipts(&data[..data.len() - 1]).is_err());
            data.push(1);
            assert!(p.receipts(&data).is_err());
        }
        Ok(())
    }
    #[test]
    fn reject_oversized_frames_and_distinguish_slots() {
        let p = plan(5);
        assert!(p.receipts(&u32::MAX.to_le_bytes()).is_err());
        assert!(p.receipts(&frame(4 * HEADER_BYTES)).is_err());
        assert_ne!(p.context(0), p.context(1));
        assert!(originals(&p, &[]).is_err());
    }
}
