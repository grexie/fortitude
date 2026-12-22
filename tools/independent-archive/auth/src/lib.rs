//! Experimental only. Offline V6 / chain 4099. No consensus entry point.
use anyhow::{ensure, Context, Result};
use binius_core::{constraint_system::ValueVec, word::Word};
use binius_frontend::{Circuit, CircuitBuilder as Builder, Wire};
use binius_hash::sha256::Sha256HashSuite;
use binius_prover::{zk_config::ZKProver, OptimalPackedB128};
use binius_verifier::{
    config::StdChallenger,
    transcript::{ProverTranscript, VerifierTranscript},
    zk_config::ZKVerifier,
};
use fort_zk::{
    default_proof_options, ShieldedStarkPublicInputs, ShieldedTxAir, TRACE_LEN, TRACE_WIDTH,
};
use std::time::Instant;
use winter_utils::Serializable;
use winterfell::{
    crypto::{hashers::Blake3_256, Digest, ElementHasher},
    math::{
        fields::{f64::BaseElement as F, QuadExtension},
        FieldElement, StarkField, ToElements,
    },
    Air, ConstraintCompositionCoefficients, Proof, ProofOptions, TraceInfo,
};
type Q = QuadExtension<F>;
type H = Blake3_256<F>;
mod auth;
mod field;
mod ood;
mod relation;
#[allow(dead_code)]
#[path = "../../src/statement.rs"]
mod statement;
mod transcript;
use auth::{Hash, Public, Tape};
use field::{Ext, Scalar};
use statement::Encoded;

const HEADER: usize = 236;
const MAX: usize = 2;
const LIMIT: usize = 16 * 1024 * 1024;
const LOG_INV_RATE: usize = 2;
const TAG: &[u8] = b"fort:research:4099:v6:auth:rate2:";
pub type Expected = (Encoded, Hash);
struct Header {
    len: usize,
    nonce: u64,
    roots: [Hash; 6],
    ood: Hash,
}
impl Header {
    fn encode(&self) -> Vec<u8> {
        let mut buf = (self.len as u32).to_le_bytes().to_vec();
        buf.extend(self.nonce.to_le_bytes());
        buf.extend(self.roots.concat());
        buf.extend(self.ood);
        buf
    }
    fn read(buf: &[u8]) -> Result<Self> {
        ensure!(buf.len() == HEADER);
        let len = u32::from_le_bytes(buf[..4].try_into()?) as usize;
        ensure!((1..=96 * 1024).contains(&len));
        Ok(Self {
            len,
            nonce: u64::from_le_bytes(buf[4..12].try_into()?),
            roots: std::array::from_fn(|i| buf[12 + i * 32..44 + i * 32].try_into().unwrap()),
            ood: buf[204..].try_into()?,
        })
    }
    fn extract(data: &[u8], raw: &Encoded) -> Result<Self> {
        let public = statement::decode(raw).map_err(anyhow::Error::msg)?;
        fort_zk::verify_shielded_stark(data, &public).map_err(anyhow::Error::msg)?;
        let proof = Proof::from_bytes(data).map_err(|e| anyhow::anyhow!("{e:?}"))?;
        let shape = TraceInfo::new(TRACE_WIDTH, TRACE_LEN);
        ensure!(
            proof.to_bytes() == data
                && proof.options() == &default_proof_options()
                && proof.trace_info() == &shape
        );
        ensure!(proof.fri_proof.num_partitions() == 1 && proof.fri_proof.num_layers() == 3);
        let air = ShieldedTxAir::new(shape, public, default_proof_options());
        let cols = air.context().num_constraint_composition_columns();
        let (trace, quotient, fri) = proof
            .commitments
            .parse::<H>(1, 3)
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        ensure!(trace.len() == 1 && fri.len() == 4);
        let roots = [trace[0], quotient, fri[0], fri[1], fri[2], fri[3]].map(|x| x.as_bytes());
        let (t, q) = proof
            .ood_frame
            .parse::<Q>(TRACE_WIDTH, 0, cols)
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        let ood = H::hash_elements(&winter_air::proof::merge_ood_evaluations(&t, &q)).as_bytes();
        Ok(Self {
            len: data.len(),
            nonce: proof.pow_nonce,
            roots,
            ood,
        })
    }
}

struct Layout {
    circuit: Circuit,
    values: Vec<Word>,
    inputs: Vec<(Vec<Wire>, Vec<u8>)>,
    checks: Vec<usize>,
    message: Vec<u8>,
}
impl Layout {
    fn new(expected: &[Expected], headers: &[u8]) -> Result<Self> {
        ensure!((1..=MAX).contains(&expected.len()) && headers.len() == expected.len() * HEADER);
        let b = Builder::new();
        let mut io = Public {
            b: &b,
            values: vec![],
        };
        let mut message = TAG.to_vec();
        message.extend((expected.len() as u32).to_le_bytes());
        let mut inputs = Vec::new();
        let mut checks = vec![];
        for (i, ((raw, hash), bytes)) in expected
            .iter()
            .zip(headers.chunks_exact(HEADER))
            .enumerate()
        {
            let public = statement::decode(raw).map_err(anyhow::Error::msg)?;
            let header = Header::read(bytes)?;
            message.extend((i as u32).to_le_bytes());
            message.extend(raw);
            message.extend(hash);
            message.extend(bytes);
            let tape = relation::constrain(&mut io, &public, *hash, &header)?;
            if i == 0 {
                checks = tape.checks;
            }
            inputs.push((tape.words, tape.prefix));
        }
        let values = io.values;
        let circuit = b.try_build()?;
        // Return an error before setup if the backend cannot index this circuit.
        use binius_core::constraint_system::InoutSegment;
        use binius_math::multilinear::sparse::SparseBitVector;
        use binius_verifier::reduction::{log_constraint_point, LOG_OPERANDS};
        let cs = circuit.constraint_system();
        let bits = LOG_OPERANDS
            + 18
            + cs.log_segment_words(InoutSegment::Public)
            + log_constraint_point(cs);
        let width = 8 * std::mem::size_of_val(&SparseBitVector::new(1, vec![0]).indices()[0]);
        ensure!(
            bits < width,
            "wiring requires {bits} bits. See AUTH.md for wide index build."
        );

        ensure!(circuit.inout().len() == values.len());
        Ok(Self {
            circuit,
            values,
            inputs,
            checks,
            message,
        })
    }
    fn fill(&self, proofs: &[&[u8]]) -> Result<ValueVec> {
        ensure!(proofs.len() == self.inputs.len());
        let mut f = self.circuit.new_witness_filler();
        for (&wire, &value) in self.circuit.inout().iter().zip(&self.values) {
            f[wire] = value;
        }
        for ((wires, prefix), &data) in self.inputs.iter().zip(proofs) {
            f.pack_bytes_le(wires, &[prefix.as_slice(), data].concat());
        }
        self.circuit.populate_wire_witness(&mut f)?;
        let witness = f.into_value_vec();
        self.circuit.constraint_system().verify(&witness)?;
        ensure!(witness.inout() == self.values);
        Ok(witness)
    }
}
pub fn run(rows: &[(Encoded, Vec<u8>)], prove: bool, negative: bool) -> Result<Vec<u8>> {
    let start = Instant::now();
    ensure!((1..=MAX).contains(&rows.len()));
    let mut expected = vec![];
    let mut headers = vec![];
    let mut proofs = vec![];
    for (raw, proof) in rows {
        ensure!((1..=96 * 1024).contains(&proof.len()));
        headers.extend(Header::extract(proof, raw)?.encode());
        expected.push((*raw, statement::witness_hash(proof)));
        proofs.push(proof.as_slice());
    }
    let mut layout = Layout::new(&expected, &headers)?;
    eprintln!(
        "wallets={} gates={} build_s={:.4}",
        rows.len(),
        layout.circuit.n_gates(),
        start.elapsed().as_secs_f64()
    );
    let witness = layout.fill(&proofs)?;
    eprintln!("constraints_ok_s={:.4}", start.elapsed().as_secs_f64());
    if negative {
        // Supply the matching changed SHA3 digest for each changed private
        // input. This tests the inner relation independently of SHA3 binding.
        let original = layout.values[..4].to_vec();
        let mut altered = proofs[0].to_vec();
        for &i in &layout.checks {
            altered[i] ^= 1;
            layout.values[..4]
                .copy_from_slice(&auth::words(statement::witness_hash(&altered)).map(Word));
            let mut changed = proofs.clone();
            changed[0] = &altered;
            ensure!(
                layout.fill(&changed).is_err(),
                "changed proof accepted at {i}"
            );
            altered[i] ^= 1;
        }
        layout.values[..4].copy_from_slice(&original);
        for i in [0, 4, 8, 12, 16, 20, 24, 28, 32] {
            layout.values[i].0 ^= 1;
            ensure!(
                layout.fill(&proofs).is_err(),
                "changed public input accepted at {i}"
            );
            layout.values[i].0 ^= 1;
        }
        eprintln!(
            "private_mutations={} public_mutations=9",
            layout.checks.len()
        );
    }
    if !prove {
        return Ok(vec![]);
    }
    let cs = layout.circuit.constraint_system().clone();
    drop(layout.circuit);
    let verifier = ZKVerifier::<Sha256HashSuite>::setup(cs, LOG_INV_RATE)?;
    let prover = ZKProver::<OptimalPackedB128, Sha256HashSuite>::setup(&verifier)?;
    let mut tr = ProverTranscript::new(StdChallenger::default());
    eprintln!("setup_s={:.4}", start.elapsed().as_secs_f64());
    prover.prove_sig(&witness, &layout.message, &mut rand::rng(), &mut tr)?;
    drop(prover);
    let seal = tr.finalize();
    ensure!(!seal.is_empty() && seal.len() <= LIMIT);
    eprintln!(
        "prover_total_s={:.4} seal_bytes={}",
        start.elapsed().as_secs_f64(),
        seal.len()
    );
    check(&verifier, &layout.values, &layout.message, &seal)?;
    headers.extend(seal);
    Ok(headers)
}
fn check(v: &ZKVerifier<Sha256HashSuite>, values: &[Word], msg: &[u8], seal: &[u8]) -> Result<()> {
    let mut tr = VerifierTranscript::new(StdChallenger::default(), seal.to_vec());
    v.verify_sig(values, msg, &mut tr)?;
    tr.finalize()?;
    Ok(())
}
/// No access to the original Winterfell proofs or a producer-generated circuit.
pub fn verify(expected: &[Expected], receipt: &[u8]) -> Result<()> {
    ensure!((1..=MAX).contains(&expected.len()));
    let n = HEADER * expected.len();
    ensure!(receipt.len() > n && receipt.len() <= n + LIMIT);
    let (headers, seal) = receipt.split_at(n);
    let layout = Layout::new(expected, headers)?;
    let cs = layout.circuit.constraint_system().clone();
    drop(layout.circuit);
    let verifier = ZKVerifier::<Sha256HashSuite>::setup(cs, LOG_INV_RATE)?;
    check(&verifier, &layout.values, &layout.message, seal)
}
