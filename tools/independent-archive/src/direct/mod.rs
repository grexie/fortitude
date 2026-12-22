//! Offline direct verifier for the fixed V6 Winterfell profile.
//! The authenticated openings are PUBLIC circuit inputs derived from original
//! wallet proofs. This cannot verify a pruned archive. There is deliberately
//! no conversion from this experiment to an archive seal.
mod circuit;
mod inputs;

use super::{leaf, statement::*};
use anyhow::{ensure, Context, Result};
use fort_zk::{default_proof_options, MIN_CONJECTURED_SECURITY_BITS};
use rayon::prelude::*;
use sha2::{Digest as _, Sha256};
use std::sync::{Arc, OnceLock};
use winterfell::{
    crypto::{hashers::Blake3_256, DefaultRandomCoin, MerkleTree},
    math::{
        fields::{f64::BaseElement as F, QuadExtension},
        FieldElement, ToElements,
    },
    AcceptableOptions, Air, Proof, Prover, TraceInfo,
};
type Q = QuadExtension<F>;
type H = Blake3_256<F>;
type Coin = DefaultRandomCoin<H>;
type Tree = MerkleTree<H>;
pub const MAX_JOB: usize = 12 + INPUT_LEN + MAX_PROOF;
pub const MAX_ARTIFACT: usize = 512 * 1024;
// Bound peak periodic-column scratch space independently of the archive limit.
pub const MAX_BATCH: usize = 1024;
const FORMAT: &[u8; 8] = b"FTDQ0001";

#[derive(Clone)]
struct Public {
    rows: Arc<Vec<circuit::Row>>,
    digest: [u8; 32],
}
impl ToElements<F> for Public {
    fn to_elements(&self) -> Vec<F> {
        self.digest
            .chunks_exact(4)
            .map(|v| F::from(u32::from_le_bytes(v.try_into().unwrap())))
            .collect()
    }
}

// Keep the largest circuit at 8192 rows. Packing 224*36 queries leaves
// space for the mandatory last row, even without any duplicate queries.
// A shorter suffix uses smaller domains instead of doubling the padding.
const SHARD: usize = 224;
pub struct Batch {
    shards: Vec<Public>,
    digest: [u8; 32],
}
pub(crate) fn pool() -> Result<&'static rayon::ThreadPool> {
    static WORKERS: OnceLock<std::result::Result<rayon::ThreadPool, String>> = OnceLock::new();
    WORKERS
        .get_or_init(|| {
            rayon::ThreadPoolBuilder::new()
                .num_threads(4)
                .build()
                .map_err(|e| e.to_string())
        })
        .as_ref()
        .map_err(|e| anyhow::anyhow!("{e}"))
}

// Borrow proof bytes from the verified history or the public job frame.
pub(crate) struct Opening<'a> {
    pub statement: Encoded,
    pub proof: &'a [u8],
}
fn parse_job(job: &[u8], slot: usize, count: usize) -> Result<Opening<'_>> {
    ensure!((13 + INPUT_LEN..=MAX_JOB).contains(&job.len()));
    let word = |i| u32::from_le_bytes(job[i..i + 4].try_into().unwrap()) as usize;
    ensure!(word(0) == count && word(4) == slot, "wrong count or slot");
    let statement = job[8..8 + INPUT_LEN].try_into().unwrap();
    let proof = &job[12 + INPUT_LEN..];
    ensure!(word(8 + INPUT_LEN) == proof.len(), "wrong proof size");
    Ok(Opening { statement, proof })
}

impl Batch {
    /// Jobs must cover the exact ordered range, including the advertised count.
    pub fn new(jobs: &[Vec<u8>]) -> Result<Self> {
        ensure!((2..=MAX_BATCH).contains(&jobs.len()), "invalid batch size");
        ensure!(jobs.iter().map(Vec::len).sum::<usize>() <= crate::MAX_INPUT);
        let public = jobs
            .iter()
            .enumerate()
            .map(|(i, j)| parse_job(j, i, jobs.len()))
            .collect::<Result<Vec<_>>>()?;
        Self::derive(&public, None)
    }

    // The control path always requires authenticated original witness digests
    // AND an independent check with the unchanged transaction verifier.
    pub(crate) fn from_history(jobs: &[Opening<'_>], hashes: &[[u8; 32]]) -> Result<Self> {
        ensure!(hashes.len() == jobs.len());
        Self::derive(jobs, Some(hashes))
    }

    fn derive(jobs: &[Opening<'_>], expected: Option<&[[u8; 32]]>) -> Result<Self> {
        ensure!((2..=MAX_BATCH).contains(&jobs.len()));
        let mut seen = std::collections::HashSet::new();
        let mut hasher = Sha256::new();
        hasher.update(b"fort:4099:direct-query-air:v2:");
        hasher.update((jobs.len() as u32).to_le_bytes());
        // Collect in slot order regardless of worker scheduling.
        let decoded = pool()?.install(|| {
            jobs.par_iter()
                .enumerate()
                .map(|(slot, j)| {
                    ensure!((1..=MAX_PROOF).contains(&j.proof.len()));
                    let digest = witness_hash(j.proof);
                    let public = decode(&j.statement).map_err(anyhow::Error::msg)?;
                    let nfs = public.nullifiers;
                    if let Some(hashes) = expected {
                        ensure!(hashes[slot] == digest, "wrong witness digest");
                    }
                    let rows = std::panic::catch_unwind(|| {
                        let rows = inputs::derive(j.proof, public.clone())?;
                        if expected.is_some() {
                            fort_zk::verify_shielded_stark(j.proof, &public)
                                .map_err(anyhow::Error::msg)?;
                        }
                        Ok::<_, anyhow::Error>(rows)
                    })
                    .map_err(|_| anyhow::anyhow!("malformed proof"))?
                    .with_context(|| format!("slot {slot}"))?;
                    Ok((
                        leaf::journal(jobs.len(), slot, &j.statement, digest),
                        nfs,
                        rows,
                    ))
                })
                .collect::<Result<Vec<_>>>()
        })?;
        for (journal, nfs, _) in &decoded {
            for nf in nfs {
                ensure!(
                    seen.insert(fort_zk::felts_to_bytes32(nf)),
                    "duplicate nullifier"
                );
            }
            hasher.update(journal);
        }
        let digest: [u8; 32] = hasher.finalize().into();
        let mut jobs = decoded.into_iter();
        let mut shards = Vec::new();
        while !jobs.as_slice().is_empty() {
            let len = match jobs.len() {
                1..=112 => jobs.len(),
                113..=223 => 112,
                _ => SHARD,
            };
            let mut rows = Vec::with_capacity(36 * len);
            for (_, _, r) in jobs.by_ref().take(len) {
                rows.extend(r);
            }
            let mut h = Sha256::new();
            h.update(b"fort:4099:direct-shard:v1:");
            h.update(digest);
            h.update((shards.len() as u32).to_le_bytes());
            h.update((len as u32).to_le_bytes());
            shards.push(Public {
                rows: Arc::new(rows),
                digest: h.finalize().into(),
            });
        }
        Ok(Self { shards, digest })
    }
    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }
    pub fn queries(&self) -> usize {
        self.shards.iter().map(|p| p.rows.len()).sum()
    }
    pub fn shard_count(&self) -> usize {
        self.shards.len()
    }
    pub fn check(&self) -> Result<()> {
        for shard in &self.shards {
            for row in shard.rows.iter() {
                row.checked()?;
            }
        }
        Ok(())
    }
    pub fn prove(&self) -> Result<Vec<u8>> {
        let proofs = pool()?.install(|| {
            self.shards
                .par_iter()
                .map(|shard| {
                    let trace = circuit::trace(shard)?;
                    let prover = circuit::BatchProver::new(shard.clone());
                    let proof = prover.prove(trace).map_err(|e| anyhow::anyhow!("{e}"))?;
                    Ok(proof.to_bytes())
                })
                .collect::<Result<Vec<_>>>()
        })?;
        let mut artifact = FORMAT.to_vec();
        artifact.extend(self.digest());
        for proof in proofs {
            artifact.extend(u32::try_from(proof.len())?.to_le_bytes());
            artifact.extend(proof);
        }
        ensure!(artifact.len() <= MAX_ARTIFACT);
        Ok(artifact)
    }
    /// Derive the exact number and order of subproofs from the jobs.
    pub fn verify(&self, artifact: &[u8]) -> Result<()> {
        ensure!((41..=MAX_ARTIFACT).contains(&artifact.len()));
        ensure!(&artifact[..8] == FORMAT && artifact[8..40] == self.digest());
        let mut src = &artifact[40..];
        let mut slices = vec![];
        for shard in &self.shards {
            let len = u32::from_le_bytes(crate::take(&mut src)?) as usize;
            ensure!((1..=src.len()).contains(&len));
            let (part, rest) = src.split_at(len);
            slices.push((shard, part));
            src = rest;
        }
        ensure!(src.is_empty());
        pool()?.install(|| {
            slices
                .par_iter()
                .try_for_each(|&(s, proof)| verify_shard(s, proof))
        })
    }
}
fn verify_shard(expected: &Public, data: &[u8]) -> Result<()> {
    std::panic::catch_unwind(|| {
        let proof = Proof::from_bytes(data).map_err(|e| anyhow::anyhow!("{e}"))?;
        ensure!(proof.to_bytes() == data && proof.trace_info() == &circuit::info(expected));
        ensure!(proof.options() == &default_proof_options());
        ensure!(proof.context == circuit::context(expected));
        let policy = AcceptableOptions::MinConjecturedSecurity(MIN_CONJECTURED_SECURITY_BITS);
        winterfell::verify::<circuit::QueryAir, H, Coin, Tree>(proof, expected.clone(), &policy)
            .map_err(|e| anyhow::anyhow!("query proof: {e}"))
    })
    .map_err(|_| anyhow::anyhow!("malformed query proof"))?
}

#[cfg(all(test, feature = "prove"))]
pub(crate) fn exercise(jobs: &[Vec<u8>]) -> Result<()> {
    let b = Batch::new(jobs)?;

    b.check()?;
    let seal = b.prove()?;
    Batch::new(jobs)?.verify(&seal)?;
    ensure!(b.verify(&seal[..seal.len() - 1]).is_err());
    let mut extra = seal.clone();
    extra.push(1);
    ensure!(b.verify(&extra).is_err());
    for offset in [0, 8, 40, seal.len() - 1] {
        let mut bad = seal.clone();
        bad[offset] ^= 1;
        ensure!(b.verify(&bad).is_err());
    }
    let mut reversed = jobs.to_vec();
    reversed.swap(0, 1);
    ensure!(Batch::new(&reversed).is_err());
    let mut duplicate = jobs.to_vec();
    duplicate[1] = jobs[0].clone();
    duplicate[1][4..8].copy_from_slice(&1u32.to_le_bytes());
    ensure!(Batch::new(&duplicate).is_err());
    let mut changed = jobs.to_vec();
    changed[0][8] ^= 1;
    ensure!(Batch::new(&changed).and_then(|v| v.check()).is_err());
    let mut changed = jobs.to_vec();
    let last = changed[0].len() - 1;
    changed[0][last] ^= 1;
    ensure!(Batch::new(&changed).and_then(|v| v.check()).is_err());
    // Keep the transcript fixed and change public tape cells to exercise the
    // actual AIR rather than just the envelope or native preflight.
    let mut changed = Batch::new(jobs)?;
    let index = changed.shards[0].rows.len() - 1;
    for column in [0, 10, 26, 42, 58, 106] {
        let rows = Arc::get_mut(&mut changed.shards[0].rows).unwrap();
        rows[index].0[column] += F::ONE;
        ensure!(changed.check().is_err());
        ensure!(changed.verify(&seal).is_err());
        Arc::get_mut(&mut changed.shards[0].rows).unwrap()[index].0[column] -= F::ONE;
    }
    Ok(())
}
