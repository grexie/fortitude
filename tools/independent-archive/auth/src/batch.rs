//! Assemble small independently compiled circuits into one ZK statement.
//! All indices are assigned by the reader. There is no table of offsets,
//! verification key or compilation artifact in the archive.
use super::*;
use binius_core::constraint_system::{
    ConstraintSystem as System, InoutSegment, ValueIndex, ValueSegment,
};
use binius_math::multilinear::sparse::SparseBitVector;
use binius_verifier::reduction::{log_constraint_point, LOG_OPERANDS};

pub const HEADER_BYTES: usize = HEADER;
pub const MAX_GROUP: usize = 8;
pub const MAX_RECEIPT: usize = (2 << 20) + MAX_GROUP * HEADER;
pub const MAX_SHARED: usize = 16;
pub const MAX_SHARED_RECEIPT: usize = (2 << 20) + MAX_SHARED * HEADER;
const SHARED_DOMAIN: &[u8] = b"fort:research:4099:v6:forest:rate2:v1:";
const DOMAIN: &[u8] = b"fort:research:4099:v6:joint:rate2:v1:";

pub(super) fn check_width(cs: &System) -> Result<()> {
    let bits =
        LOG_OPERANDS + 18 + cs.log_segment_words(InoutSegment::Public) + log_constraint_point(cs);
    let width = 8 * std::mem::size_of_val(&SparseBitVector::new(1, vec![0]).indices()[0]);
    ensure!(
        bits < width,
        "wiring requires {bits} bits. See AUTH.md for wide index build."
    );
    Ok(())
}

struct Compiled {
    cs: System,
    values: Vec<Word>,
    private: Vec<Word>,
    gates: usize,
}

fn compile(
    rows: &[Expected],
    headers: &[u8],
    proofs: Option<&[&[u8]]>,
    paired: bool,
) -> Result<Compiled> {
    let layout = Layout::specialize(rows, headers, true, paired)?;
    let private = match proofs {
        Some(bytes) => layout.fill(bytes)?.non_public().to_vec(),
        None => vec![],
    };
    let circuit = layout.circuit;
    let gates = circuit.n_gates();
    let cs = circuit.constraint_system().clone();
    drop(circuit);
    ensure!(
        cs.n_inout == layout.values.len() && (proofs.is_none() || cs.n_private == private.len())
    );
    Ok(Compiled {
        cs,
        values: layout.values,
        private,
        gates,
    })
}

fn append(cs: &mut System, mut other: System) -> Result<()> {
    let offsets = [cs.constants.len(), cs.n_inout, cs.n_private];
    let sizes = [other.constants.len(), other.n_inout, other.n_private];
    for (&a, &b) in offsets.iter().zip(&sizes) {
        ensure!(a
            .checked_add(b)
            .is_some_and(|n| n <= System::MAX_VALUES_PER_SEGMENT));
    }
    // A constraint references a segment-local index. Preserve both shifts
    // and all operation columns. No value can be redirected across wallets.
    macro_rules! join {
        ($kind:ident) => {{
            for gate in &mut other.$kind {
                for term in gate.0.iter_mut().flatten() {
                    let vi = term.value_index;
                    let seg = vi.segment();
                    let k = match seg {
                        ValueSegment::Constant => 0,
                        ValueSegment::InOut => 1,
                        ValueSegment::Private => 2,
                        _ => anyhow::bail!("unaddressable wire"),
                    };
                    let i = vi.index() as usize;
                    ensure!(i < sizes[k]);
                    term.value_index = ValueIndex::new(seg, u32::try_from(offsets[k] + i)?);
                }
            }
            cs.$kind.reserve_exact(other.$kind.len());
            cs.$kind.append(&mut other.$kind);
        }};
    }
    join!(zero_constraints);
    join!(and_constraints);
    join!(imul_constraints);
    join!(bmul_constraints);
    cs.constants.append(&mut other.constants);
    cs.n_inout += other.n_inout;
    cs.n_private += other.n_private;
    Ok(())
}

impl Compiled {
    fn extend(&mut self, mut next: Self) -> Result<()> {
        append(&mut self.cs, next.cs)?;
        self.values.append(&mut next.values);
        self.private.append(&mut next.private);
        self.gates += next.gates;
        Ok(())
    }
}

// Parallel construction is bounded even when the caller has a large thread
// pool. Both parties append in wallet order, independent of completion order.
fn assemble(
    rows: &[Expected],
    headers: &[u8],
    proofs: Option<&[&[u8]]>,
    shared: bool,
) -> Result<Compiled> {
    let limit = if shared { MAX_SHARED } else { MAX_GROUP };
    ensure!((1..=limit).contains(&rows.len()) && headers.len() == HEADER * rows.len());
    ensure!(proofs.is_none_or(|x| x.len() == rows.len()));
    let section = |i: usize, end: usize| {
        compile(
            &rows[i..end],
            &headers[i * HEADER..end * HEADER],
            proofs.map(|xs| &xs[i..end]),
            shared,
        )
    };
    let mut acc: Option<Compiled> = None;
    let mut add = |item: Compiled| -> Result<()> {
        if let Some(first) = &mut acc {
            first.extend(item)?;
        } else {
            acc = Some(item);
        }
        Ok(())
    };
    for i in (0..rows.len()).step_by(2) {
        if shared {
            // Compile one pair at a time, including an unpaired last wallet.
            add(section(i, (i + 2).min(rows.len()))?)?;
        } else if i + 1 < rows.len() {
            let (a, b) = rayon::join(|| section(i, i + 1), || section(i + 1, i + 2));
            add(a?)?;
            add(b?)?;
        } else {
            add(section(i, i + 1)?)?;
        }
    }
    let batch = acc.context("empty group")?;
    check_width(&batch.cs)?;
    ensure!(batch.cs.n_inout == batch.values.len());
    Ok(batch)
}

fn message(context: Hash, rows: &[Expected], headers: &[u8], shared: bool) -> Vec<u8> {
    let mut m = if shared { SHARED_DOMAIN } else { DOMAIN }.to_vec();
    m.extend(context);
    m.extend((rows.len() as u32).to_le_bytes());
    for (raw, digest) in rows {
        m.extend(raw);
        m.extend(digest);
    }
    m.extend(headers);
    m
}

pub fn prove(context: Hash, rows: &[Expected], proofs: &[&[u8]]) -> Result<Vec<u8>> {
    seal(context, rows, proofs, false)
}

/// One proof over the entire ordered history. No intermediate seals enter the transcript.
pub fn prove_shared(context: Hash, rows: &[Expected], proofs: &[&[u8]]) -> Result<Vec<u8>> {
    seal(context, rows, proofs, true)
}

fn seal(context: Hash, rows: &[Expected], proofs: &[&[u8]], shared: bool) -> Result<Vec<u8>> {
    let start = Instant::now();
    let limit = if shared { MAX_SHARED } else { MAX_GROUP };
    ensure!((1..=limit).contains(&rows.len()) && rows.len() == proofs.len());
    let mut receipt = Vec::with_capacity(rows.len() * HEADER);
    for ((raw, hash), &proof) in rows.iter().zip(proofs) {
        ensure!((1..=96 * 1024).contains(&proof.len()) && statement::witness_hash(proof) == *hash);
        receipt.extend(Header::extract(proof, raw)?.encode());
    }
    let msg = message(context, rows, &receipt, shared);
    let Compiled {
        cs,
        values,
        private,
        gates,
    } = assemble(rows, &receipt, Some(proofs), shared)?;
    ensure!(cs.n_private == private.len());
    let witness = cs.value_vec_from_data(&values, &private);
    drop(private);
    cs.validate()?;
    cs.verify(&witness)?;
    let assembled = start.elapsed().as_secs_f64();
    eprintln!(
        "group={} gates={} private_words={} assembled_s={:.4}",
        rows.len(),
        gates,
        cs.n_private,
        assembled
    );
    let verifier = ZKVerifier::<Sha256HashSuite>::setup(cs, LOG_INV_RATE)?;
    let prover = ZKProver::<OptimalPackedB128, Sha256HashSuite>::setup(&verifier)?;
    let setup = start.elapsed().as_secs_f64();
    let mut tr = ProverTranscript::new(StdChallenger::default());
    prover.prove_sig(&witness, &msg, &mut rand::rng(), &mut tr)?;
    drop(prover);
    drop(witness);
    let seal = tr.finalize();
    let proved = start.elapsed().as_secs_f64();
    ensure!(
        !seal.is_empty()
            && receipt.len() + seal.len()
                <= if shared {
                    MAX_SHARED_RECEIPT
                } else {
                    MAX_RECEIPT
                }
    );
    check(&verifier, &values, &msg, &seal)?;
    eprintln!(
        "setup_s={:.4} prove_s={:.4} check_s={:.4} seal_bytes={}",
        setup - assembled,
        proved - setup,
        start.elapsed().as_secs_f64() - proved,
        seal.len()
    );
    receipt.extend(seal);
    Ok(receipt)
}

pub fn verify(context: Hash, rows: &[Expected], receipt: &[u8]) -> Result<()> {
    verify_mode(context, rows, receipt, false)
}

pub fn verify_shared(context: Hash, rows: &[Expected], receipt: &[u8]) -> Result<()> {
    verify_mode(context, rows, receipt, true)
}

fn verify_mode(context: Hash, rows: &[Expected], receipt: &[u8], shared: bool) -> Result<()> {
    let limit = if shared { MAX_SHARED } else { MAX_GROUP };
    ensure!((1..=limit).contains(&rows.len()));
    let n = rows.len() * HEADER;
    ensure!(
        n < receipt.len()
            && receipt.len()
                <= if shared {
                    MAX_SHARED_RECEIPT
                } else {
                    MAX_RECEIPT
                }
    );
    let (headers, seal) = receipt.split_at(n);
    let msg = message(context, rows, headers, shared);
    let Compiled { cs, values, .. } = assemble(rows, headers, None, shared)?;
    let verifier = ZKVerifier::<Sha256HashSuite>::setup(cs, LOG_INV_RATE)?;
    check(&verifier, &values, &msg, seal)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn little(x: u64, k: u64) -> Result<Compiled> {
        let b = Builder::new();
        let public = b.add_inout();
        let a = b.add_witness();
        let key = b.add_constant_64(k);
        let (_, product) = b.imul(a, key);
        let masked = b.band(b.shl(a, 1), key);
        let result = b.bxor(product, masked);
        b.assert_eq("result", public, result);
        let circuit = b.try_build()?;
        let mut f = circuit.new_witness_filler();
        f[public] = Word(x.wrapping_mul(k) ^ ((x << 1) & k));
        f[a] = Word(x);
        circuit.populate_wire_witness(&mut f)?;
        let v = f.into_value_vec();
        circuit.constraint_system().verify(&v)?;
        Ok(Compiled {
            cs: circuit.constraint_system().clone(),
            values: v.inout().to_vec(),
            private: v.non_public().to_vec(),
            gates: circuit.n_gates(),
        })
    }
    #[test]
    fn every_wallet_stays_bound_after_relocation() -> Result<()> {
        let mut j = little(57, 43)?;
        for i in 1..MAX_GROUP {
            j.extend(little(16 + i as u64, 21 + 2 * i as u64)?)?;
        }
        j.cs.validate()?;
        let check = |words: &[Word]| j.cs.verify(&j.cs.value_vec_from_data(words, &j.private));
        check(&j.values)?;
        for i in 0..MAX_GROUP {
            let mut changed = j.values.clone();
            changed[i].0 ^= 1;
            assert!(check(&changed).is_err());
        }
        Ok(())
    }
    #[test]
    fn out_of_range_groups_rejected() {
        let row = ([0; statement::INPUT_LEN], [0; 32]);
        assert!(verify([0; 32], &[], &[]).is_err());
        assert!(verify([0; 32], &[row; MAX_GROUP + 1], &[]).is_err());
        assert!(verify([0; 32], &[row], &[0; HEADER]).is_err());
        assert!(verify_shared([0; 32], &[row; MAX_SHARED + 1], &[]).is_err());
        assert_ne!(
            message([0; 32], &[row], &[], false),
            message([0; 32], &[row], &[], true)
        );
        assert_ne!(
            message([0; 32], &[row], &[], true),
            message([1; 32], &[row], &[], true)
        );
    }
}
