//! Optional process separation for the lab. Only public history and fixed
//! length, blinded proofs cross this boundary. Never an archive format.
use super::*;
const MAGIC_IN: &[u8; 8] = b"FTNIN001";
const LEAF_BYTES: usize = 135_083;
pub const INPUT_CAP: usize = 12 + LIMIT + MAX_ROWS * LEAF_BYTES;

pub(super) fn encode_job(history: &[u8], proofs: Vec<Vec<u8>>) -> Result<Vec<u8>> {
    size(proofs.len())?;
    ensure!(history.len() <= LIMIT);
    let mut job = MAGIC_IN.to_vec();
    job.extend(u32::try_from(history.len())?.to_le_bytes());
    job.extend(history);
    for p in proofs {
        ensure!(p.len() == LEAF_BYTES);
        job.extend(p);
    }
    Ok(job)
}

pub fn assemble(pin: Hash, height: u64, job: &[u8]) -> Result<Vec<u8>> {
    ensure!(job.len() <= INPUT_CAP);
    let mut rest = job
        .strip_prefix(MAGIC_IN)
        .context("expected public builder input")?;
    let history = field_part(&mut rest, LIMIT)?;
    let d = decode_bundle(pin, height, history)?;
    let rows = rows(&d)?;
    ensure!(rest.len() == rows.len() * LEAF_BYTES);
    transition(&d)?;
    let proofs = rest.chunks_exact(LEAF_BYTES).map(<[u8]>::to_vec).collect();
    let key = wallet::Wallet::build().data.verifier_data();
    let seal = aggregate(key, proofs, &rows, context(pin, height, history))?;
    frame(history, &seal)
}
