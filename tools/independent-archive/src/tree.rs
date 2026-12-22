//! Native binary recursion over independently verified public wallet receipts.
//! An intermediate union, a segment prefix and a wallet receipt are distinct.
use super::*;
use risc0_zkvm::{
    sha::Digestible, Assumption, ReceiptClaim, SuccinctReceipt, SuccinctReceiptVerifierParameters,
    UnionClaim, Unknown,
};
#[cfg(feature = "prove")]
use risc0_zkvm::{ApiClient, Asset, AssetRequest, ProverOpts};
#[cfg(feature = "prove")]
use std::{path::Path, time::Instant};

type Node = SuccinctReceipt<Unknown>;

fn assumption(claim: Digest) -> Digest {
    Assumption {
        claim,
        control_root: SuccinctReceiptVerifierParameters::default().control_root,
    }
    .digest()
}

// The pinned native union program sorts assumptions. Position and length
// must therefore be bound at the leaves before any pair is combined.
fn parent(a: Digest, b: Digest) -> Digest {
    let (a, b) = (assumption(a), assumption(b));
    UnionClaim {
        left: a.min(b),
        right: a.max(b),
    }
    .digest()
}

fn verify_node(node: &Node, expected: Digest) -> Result<()> {
    ensure!(
        node.hashfn == "poseidon2" && node.claim.digest() == expected,
        "wrong recursion claim"
    );
    node.verify_integrity()?;
    Ok(())
}

#[cfg(feature = "prove")]
fn combine(vm: &Path, a: Node, b: Node) -> Result<Node> {
    ensure!(vm.is_absolute() && std::env::var_os("RISC0_DEV_MODE").is_none());
    let expected = parent(a.claim.digest(), b.claim.digest());
    let seal = ApiClient::new_sub_process(vm)?
        .union(
            &ProverOpts::succinct(),
            Asset::Inline(wire().serialize(&a)?.into()),
            Asset::Inline(wire().serialize(&b)?.into()),
            AssetRequest::Inline,
        )?
        .into_unknown();
    verify_node(&seal, expected)?;
    Ok(seal)
}

// Microbenchmark only. Accept exactly the local checkpoint encoding and
// refuse completed leaves. No execution claim here can authorize a payment.
#[cfg(feature = "prove")]
fn prefix(x: &[u8]) -> Result<Node> {
    let (_, n, part): (Hash, usize, SuccinctReceipt<ReceiptClaim>) = wire().deserialize(x)?;
    ensure!(n > 0 && part.claim.as_value()?.exit_code == risc0_zkvm::ExitCode::SystemSplit);
    part.verify_integrity()?;
    Ok(part.into_unknown())
}

#[cfg(feature = "prove")]
pub fn union_cost(vm: &Path, a: &[u8], b: &[u8]) -> Result<Vec<u8>> {
    let (a, b) = (prefix(a)?, prefix(b)?);
    ensure!(a.claim.digest() != b.claim.digest());
    let start = Instant::now();
    let receipt = combine(vm, a, b)?;
    let data = wire().serialize(&receipt)?;
    println!(
        "calibration only, two incomplete claims, native union and verification ms={} bytes={}",
        start.elapsed().as_millis(),
        data.len()
    );
    Ok(data)
}

#[cfg(feature = "prove")]
pub fn check_cost(a: &[u8], b: &[u8], data: &[u8]) -> Result<()> {
    let (a, b) = (prefix(a)?, prefix(b)?);
    let expected = parent(a.claim.digest(), b.claim.digest());
    ensure!(a.claim.digest() != b.claim.digest());
    let start = Instant::now();
    let node = parse(data)?;
    verify_node(&node, expected)?;
    println!(
        "verified incomplete union only, decode_and_verify_us={}",
        start.elapsed().as_micros()
    );
    Ok(())
}

const MAGIC: &[u8; 8] = b"FORTUN01";

// Split off the largest full subtree strictly smaller than the range.
// There is no identity/padding proof. For 3 payments this is ((0,1),2).
fn reduce<T>(
    start: usize,
    n: usize,
    load: &mut impl FnMut(usize) -> Result<T>,
    merge: &impl Fn(T, T) -> Result<T>,
) -> Result<T> {
    ensure!(n > 0 && start <= MAX_ROWS && n <= MAX_ROWS - start);
    if n == 1 {
        return load(start);
    }
    let width = n.next_power_of_two() / 2;
    let left = reduce(start, width, load, merge)?;
    let right = reduce(start + width, n - width, load, merge)?;
    merge(left, right)
}

fn expected_leaf(id: Digest, journal: Hash) -> Digest {
    // Always Halted(0), no unresolved assumptions, fixed journal, exact guest.
    ReceiptClaim::ok(id, journal.to_vec()).digest()
}

fn root(id: Digest, journals: &[Hash]) -> Result<Digest> {
    ensure!(id != Digest::ZERO && (2..=MAX_ROWS).contains(&journals.len()));
    reduce(
        0,
        journals.len(),
        &mut |i| Ok(expected_leaf(id, journals[i])),
        &|a, b| Ok(parent(a, b)),
    )
}

pub(super) fn from_history(history: &CheckedHistory) -> Result<Vec<Hash>> {
    let n = history
        .blocks
        .iter()
        .map(|b| b.payments.len())
        .sum::<usize>();
    ensure!((2..=MAX_ROWS).contains(&n));
    let mut journals = Vec::with_capacity(n);
    for b in &history.blocks {
        ensure!(b.payments.len() == b.witness_hashes.len());
        for (tx, w) in b.payments.iter().zip(&b.witness_hashes) {
            journals.push(leaf::journal(n, journals.len(), &inputs(tx)?, *w));
        }
    }
    Ok(journals)
}

fn parse(bytes: &[u8]) -> Result<Node> {
    ensure!(
        (1..=MAX_SEAL).contains(&bytes.len()),
        "missing or excessive recursive proof"
    );
    let node: Node = wire().deserialize(bytes)?;
    ensure!(
        wire().serialize(&node)? == bytes,
        "noncanonical recursive proof"
    );
    Ok(node)
}

pub(super) fn verify(id: Digest, journals: &[Hash], seal: &[u8]) -> Result<()> {
    ensure!(seal.len() <= MAX_SEAL);
    let proof = parse(
        seal.strip_prefix(MAGIC)
            .context("expected native wallet union")?,
    )?;
    verify_node(&proof, root(id, journals)?)
}

#[cfg(feature = "prove")]
impl Prepared {
    // Iterate the checked public stream once. Only one job is live at a time.
    pub fn visit_wallets(&self, mut visit: impl FnMut(usize, Self) -> Result<()>) -> Result<()> {
        ensure!((2..=MAX_ROWS).contains(&self.count));
        let mut src = self.statements.as_slice();
        ensure!(u32::from_le_bytes(take(&mut src)?) as usize == self.count);
        for slot in 0..self.count {
            let raw = take::<INPUT_LEN>(&mut src)?;
            let len = u32::from_le_bytes(take(&mut src)?) as usize;
            ensure!((1..=MAX_PROOF).contains(&len) && len <= src.len());
            let (proof, rest) = src.split_at(len);
            visit(slot, Self::one(self.count, slot, raw, proof))?;
            src = rest;
        }
        ensure!(src.is_empty());
        Ok(())
    }

    fn one(count: usize, slot: usize, raw: Encoded, proof: &[u8]) -> Self {
        let journal = leaf::journal(count, slot, &raw, witness_hash(proof));
        let mut statements = Vec::with_capacity(12 + INPUT_LEN + proof.len());
        statements.extend((count as u32).to_le_bytes());
        statements.extend((slot as u32).to_le_bytes());
        statements.extend(raw);
        statements.extend((proof.len() as u32).to_le_bytes());
        statements.extend(proof);
        Self {
            count: 1,
            journal,
            statements,
            history: Vec::new(),
        }
    }

    pub fn wallet_leaf(&self, target: usize) -> Result<Self> {
        ensure!(target < self.count);
        let mut result = None;
        self.visit_wallets(|i, job| {
            if i == target {
                result = Some(job);
            }
            Ok(())
        })?;
        result.context("missing wallet")
    }

    pub fn job_bytes(&self) -> Result<&[u8]> {
        ensure!(self.count == 1 && self.history.is_empty());
        Ok(&self.statements)
    }
}

#[cfg(feature = "prove")]
pub const JOB_LIMIT: usize = 12 + INPUT_LEN + MAX_PROOF;

/// The public job is untrusted. Verify natively before scheduling the guest.
/// Signed membership is checked separately when constructing the union.
#[cfg(feature = "prove")]
pub fn read_job(mut data: &[u8]) -> Result<(usize, Prepared)> {
    ensure!(data.len() <= JOB_LIMIT);
    let count = u32::from_le_bytes(take(&mut data)?) as usize;
    let slot = u32::from_le_bytes(take(&mut data)?) as usize;
    ensure!((2..=MAX_ROWS).contains(&count) && slot < count);
    let raw = take::<INPUT_LEN>(&mut data)?;
    let len = u32::from_le_bytes(take(&mut data)?) as usize;
    ensure!((1..=MAX_PROOF).contains(&len) && data.len() == len);
    let public = decode(&raw).map_err(anyhow::Error::msg)?;
    fort_zk::verify_shielded_stark(data, &public).map_err(anyhow::Error::msg)?;
    Ok((slot, Prepared::one(count, slot, raw, data)))
}

#[cfg(feature = "prove")]
pub fn encode_leaf(id: Digest, job: &Prepared, receipt: &Receipt) -> Result<Vec<u8>> {
    ensure!(job.count == 1 && job.history.is_empty());
    check_seal(id, job.journal, receipt)?;
    let node = receipt.inner.succinct()?.clone().into_unknown();
    verify_node(&node, expected_leaf(id, job.journal))?;
    Ok(wire().serialize(&node)?)
}

#[cfg(feature = "prove")]
pub(super) fn prove(
    vm: &Path,
    id: Digest,
    journals: &[Hash],
    mut read: impl FnMut(usize) -> Result<Vec<u8>>,
) -> Result<Vec<u8>> {
    let expected = root(id, journals)?;
    let mut load = |i: usize| -> Result<Node> {
        let part = parse(&read(i)?)?;
        verify_node(&part, expected_leaf(id, journals[i]))?;
        Ok(part)
    };
    // Reject a missing or bad last child before paying for any internal work.
    // Load and verify again while folding to bound memory and avoid stale data.
    for i in 0..journals.len() {
        load(i)?;
    }
    let aggregate = reduce(0, journals.len(), &mut load, &|a, b| combine(vm, a, b))?;
    verify_node(&aggregate, expected)?;
    let mut seal = MAGIC.to_vec();
    seal.extend(wire().serialize(&aggregate)?);
    ensure!(seal.len() <= MAX_SEAL);
    Ok(seal)
}

// Diagnostic only. No claim here constitutes an acceptance result.
pub fn measure_root(id: Digest, history: &CheckedHistory) -> Result<Digest> {
    root(id, &from_history(history)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn binds_order_length_digest_and_program() -> Result<()> {
        let id = Digest::from([5u8; 32]);
        let journal = |n, i, a| leaf::journal(n, i, &[a; INPUT_LEN], [8; 32]);
        let pair = [journal(2, 0, 1), journal(2, 1, 2)];
        let pin = root(id, &pair)?;
        assert_ne!(pin, root(id, &[journal(2, 0, 2), journal(2, 1, 1)])?);
        assert_ne!(pin, root(id, &[pair[0], pair[0]])?);
        assert_ne!(
            pin,
            root(
                id,
                &[pair[0], leaf::journal(2, 1, &[2; INPUT_LEN], [7; 32])]
            )?
        );
        assert_ne!(pin, root(Digest::from([6u8; 32]), &pair)?);
        assert_ne!(pin, root(id, &[journal(3, 0, 1), journal(3, 1, 2)])?);
        assert!(root(Digest::ZERO, &pair).is_err());
        assert!(root(id, &[]).is_err() && root(id, &pair[..1]).is_err());
        assert!(root(id, &vec![[0; 32]; MAX_ROWS + 1]).is_err());
        assert!(verify(id, &pair, MAGIC).is_err());
        assert!(verify(id, &pair, &[0; 32]).is_err());
        Ok(())
    }
    #[test]
    fn tree_covers_each_slot_once() -> Result<()> {
        for n in [2, 3, 4, 7, 16, 31, 32, 511, 512, 1023, 1024] {
            let mut next = 0;
            let sum = reduce(
                0,
                n,
                &mut |i| {
                    ensure!(i == next);
                    next += 1;
                    Ok(1)
                },
                &|l, r| Ok(l + r),
            )?;
            ensure!(sum == n && next == n);
        }
        Ok(())
    }
}

// Keep the circuit test independent of wallet acceptance. Four different
// verified partial executions exercise two levels of the actual union circuit.
#[cfg(all(test, feature = "prove"))]
#[test]
#[ignore = "requires four distinct interrupted executions and the local prover"]
fn two_level_calibration() -> Result<()> {
    let dir = std::path::PathBuf::from(std::env::var("FORT_TEST_PREFIXES")?);
    let vm = std::path::PathBuf::from(std::env::var("FORT_R0VM")?);
    let load = |i: usize| -> Result<Node> {
        let mut data = Vec::new();
        std::fs::File::open(dir.join(format!("{i}.prefix")))?
            .take(MAX_SEAL as u64 + 1)
            .read_to_end(&mut data)?;
        ensure!(data.len() <= MAX_SEAL);
        prefix(&data)
    };
    let mut digests = vec![];
    for i in 0..4 {
        let digest = load(i)?.claim.digest();
        ensure!(!digests.contains(&digest));
        digests.push(digest);
    }
    let expected = parent(
        parent(digests[0], digests[1]),
        parent(digests[2], digests[3]),
    );
    let t = Instant::now();
    let final_node = reduce(0, 4, &mut |i| load(i), &|a, b| combine(&vm, a, b))?;
    let data = wire().serialize(&final_node)?;
    let t_verify = Instant::now();
    let received = parse(&data)?;
    verify_node(&received, expected)?;
    let us = t_verify.elapsed().as_micros();
    let wrong = parent(
        parent(digests[0], digests[2]),
        parent(digests[1], digests[3]),
    );
    ensure!(verify_node(&received, wrong).is_err());
    let mut seal = MAGIC.to_vec();
    seal.extend(&data);
    ensure!(verify(Digest::from([1; 32]), &[[1; 32]; 4], &seal).is_err());
    eprintln!("incomplete checkpoints only, leaves=4 native_unions=3 elapsed_ms={} raw_bytes={} verify_us={us}",t.elapsed().as_millis(),data.len());
    Ok(())
}
