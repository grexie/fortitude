//! Winterfell carry constraints over direct, canonical reference openings.
use winterfell::crypto::hashers::Blake3_256;
use winterfell::crypto::{DefaultRandomCoin, MerkleTree};
use winterfell::math::fields::f64::BaseElement;
use winterfell::math::{FieldElement, ToElements};
use winterfell::matrix::ColMatrix;
use winterfell::{
    AcceptableOptions, Air, AirContext, Assertion, AuxRandElements, BatchingMethod,
    CompositionPoly, CompositionPolyTrace, ConstraintCompositionCoefficients,
    DefaultConstraintCommitment, DefaultConstraintEvaluator, DefaultTraceLde, EvaluationFrame,
    FieldExtension, PartitionOptions, Proof, ProofOptions, Prover, StarkDomain, TraceInfo,
    TracePolyTable, TraceTable, TransitionConstraintDegree,
};

pub fn storage_seal_proof_options() -> ProofOptions {
    // STORAGE-007: Raised from (28 queries, blowup 8, grinding 8 -> ~50-bit Johnson)
    // to (52 queries, blowup 16, grinding 16 -> 120-bit Johnson / 224-bit conjectured FRI soundness).
    ProofOptions::new(
        52, // num_queries
        16, // blowup_factor (degree-3 carry transition, rate 1/16)
        16, // grinding_factor
        FieldExtension::Quadratic,
        4,  // fri_folding_factor
        31, // fri_max_remainder_degree
        BatchingMethod::Linear,
        BatchingMethod::Linear,
    )
}

use super::{Node, COUNT};
use anyhow::{ensure, Result};

// BLS12-381 scalar modulus, least significant u32 first.
const MODULUS: [u32; 8] = [
    1, 0xffffffff, 0xfffe5bfe, 0x53bda402, 0x09a1d805, 0x3339d808, 0x299d7d48, 0x73eda753,
];
const ROWS: usize = 64;
const RADIX: i64 = 1 << 32;
type F = BaseElement;
const MAX_BYTES: usize = 256 * 1024;

#[derive(Clone)]
pub(super) struct Inputs {
    pub transcript: Node,
    // Directly authenticated, canonical Fr32 data, final label and encoded node.
    pub triples: [[Node; 3]; COUNT],
}
fn words(a: Node) -> [u32; 8] {
    std::array::from_fn(|i| u32::from_le_bytes(a[4 * i..4 * i + 4].try_into().unwrap()))
}
impl ToElements<F> for Inputs {
    fn to_elements(&self) -> Vec<F> {
        std::iter::once(&self.transcript)
            .chain(self.triples.iter().flatten())
            .flat_map(|a| words(*a))
            .map(F::from)
            .collect()
    }
}

impl Inputs {
    fn terms(&self) -> [i64; ROWS] {
        let mut terms = [0; ROWS];
        for (i, [data, label, encoded]) in self.triples.iter().enumerate() {
            // Both summands are 254-bit and canonical. At most one reduction.
            let reduce = encoded.iter().rev().cmp(data.iter().rev()).is_lt();
            for j in 0..8 {
                terms[8 * i + j] = words(*data)[j] as i64 + words(*label)[j] as i64
                    - words(*encoded)[j] as i64
                    - if reduce { MODULUS[j] as i64 } else { 0 };
            }
        }
        // Public padding *after* the asserted final sample boundary.
        // Encode (2^32 - 1) + 1 = [0, 1] in two limbs. Winterfell
        // requires a nonconstant trace even if every live limb has zero
        // carry (common for a partially filled or all-zero archive).
        // Prover and verifier derive exactly the same two fixed terms.
        terms[COUNT * 8] = RADIX;
        terms[COUNT * 8 + 1] = -1;
        terms
    }
}
fn signed(x: i64) -> F {
    if x < 0 {
        -F::new(x.unsigned_abs())
    } else {
        F::new(x as u64)
    }
}
struct EncodingAir {
    context: AirContext<F>,
    inputs: Inputs,
}
impl Air for EncodingAir {
    type BaseField = F;
    type PublicInputs = Inputs;
    fn new(info: TraceInfo, inputs: Inputs, options: ProofOptions) -> Self {
        let context = AirContext::new(
            info,
            vec![
                TransitionConstraintDegree::new(1),
                TransitionConstraintDegree::new(3),
            ],
            COUNT + 1,
            options,
        );
        Self { context, inputs }
    }
    fn context(&self) -> &AirContext<F> {
        &self.context
    }
    fn get_periodic_column_values(&self) -> Vec<Vec<F>> {
        vec![self.inputs.terms().into_iter().map(signed).collect()]
    }
    fn evaluate_transition<E: FieldElement + From<F>>(
        &self,
        f: &EvaluationFrame<E>,
        public: &[E],
        out: &mut [E],
    ) {
        let c = f.current()[0];
        out[0] = c + public[0] - f.next()[0] * E::from(F::new(RADIX as u64));
        out[1] = c * (c - E::ONE) * (c + E::ONE);
    }
    fn get_assertions(&self) -> Vec<Assertion<F>> {
        (0..=COUNT)
            .map(|i| Assertion::single(0, 8 * i, F::ZERO))
            .collect()
    }
}
struct EncodingProver {
    options: ProofOptions,
    pub_inputs: Inputs,
}

impl Prover for EncodingProver {
    type BaseField = BaseElement;
    type Air = EncodingAir;
    type Trace = TraceTable<BaseElement>;
    type HashFn = Blake3_256<BaseElement>;
    type RandomCoin = DefaultRandomCoin<Blake3_256<BaseElement>>;
    type VC = MerkleTree<Blake3_256<BaseElement>>;
    type TraceLde<E: FieldElement<BaseField = BaseElement>> =
        DefaultTraceLde<E, Self::HashFn, Self::VC>;
    type ConstraintEvaluator<'a, E: FieldElement<BaseField = BaseElement>> =
        DefaultConstraintEvaluator<'a, Self::Air, E>;
    type ConstraintCommitment<E: FieldElement<BaseField = BaseElement>> =
        DefaultConstraintCommitment<E, Self::HashFn, Self::VC>;

    fn get_pub_inputs(&self, _trace: &Self::Trace) -> Inputs {
        self.pub_inputs.clone()
    }

    fn options(&self) -> &ProofOptions {
        &self.options
    }

    fn new_trace_lde<E: FieldElement<BaseField = BaseElement>>(
        &self,
        trace_info: &TraceInfo,
        main_trace: &ColMatrix<BaseElement>,
        domain: &StarkDomain<BaseElement>,
        partition_option: PartitionOptions,
    ) -> (Self::TraceLde<E>, TracePolyTable<E>) {
        DefaultTraceLde::new(trace_info, main_trace, domain, partition_option)
    }

    fn build_constraint_commitment<E: FieldElement<BaseField = BaseElement>>(
        &self,
        composition_poly_trace: CompositionPolyTrace<E>,
        num_constraint_composition_columns: usize,
        domain: &StarkDomain<BaseElement>,
        partition_options: PartitionOptions,
    ) -> (Self::ConstraintCommitment<E>, CompositionPoly<E>) {
        DefaultConstraintCommitment::new(
            composition_poly_trace,
            num_constraint_composition_columns,
            domain,
            partition_options,
        )
    }

    fn new_evaluator<'a, E: FieldElement<BaseField = BaseElement>>(
        &self,
        air: &'a Self::Air,
        aux_rand_elements: Option<AuxRandElements<E>>,
        composition_coefficients: ConstraintCompositionCoefficients<E>,
    ) -> Self::ConstraintEvaluator<'a, E> {
        DefaultConstraintEvaluator::new(air, aux_rand_elements, composition_coefficients)
    }
}

pub(super) fn prove(inputs: Inputs) -> Result<Vec<u8>> {
    let mut trace = TraceTable::new(1, ROWS);
    let mut carry = 0;
    for (i, v) in inputs.terms().into_iter().enumerate() {
        ensure!(i % 8 != 0 || carry == 0, "carry escaped sample");
        trace.set(0, i, signed(carry));
        let sum = carry + v;
        ensure!(sum % RADIX == 0, "invalid replica encoding");
        carry = sum / RADIX;
        ensure!((-1..=1).contains(&carry), "non-canonical carry");
    }
    let prover = EncodingProver {
        options: storage_seal_proof_options(),
        pub_inputs: inputs,
    };
    let bytes = prover
        .prove(trace)
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .to_bytes();
    ensure!(bytes.len() <= MAX_BYTES, "oversized encoding proof");
    Ok(bytes)
}

pub(super) fn verify(bytes: &[u8], inputs: Inputs) -> Result<()> {
    ensure!(
        !bytes.is_empty() && bytes.len() <= MAX_BYTES,
        "invalid encoding proof size"
    );
    let proof = Proof::from_bytes(bytes).map_err(|_| anyhow::anyhow!("malformed proof"))?;
    ensure!(
        proof.to_bytes() == bytes && proof.trace_info() == &TraceInfo::new(1, ROWS),
        "unexpected proof shape or trailing data"
    );
    let acceptable = AcceptableOptions::OptionSet(vec![storage_seal_proof_options()]);
    winterfell::verify::<
        EncodingAir,
        Blake3_256<F>,
        DefaultRandomCoin<Blake3_256<F>>,
        MerkleTree<Blake3_256<F>>,
    >(proof, inputs, &acceptable)
    .map_err(|e| anyhow::anyhow!("encoding proof failed: {e}"))
}

#[test]
fn zero_carry_archive_roundtrip() -> Result<()> {
    let inputs = Inputs {
        transcript: [5; 32],
        triples: [[[0; 32], [1; 32], [1; 32]]; COUNT],
    };
    assert_eq!(inputs.terms()[..COUNT * 8], [0; COUNT * 8]);
    let bytes = prove(inputs.clone())?;
    verify(&bytes, inputs.clone())?;
    let mut changed = inputs.clone();
    changed.transcript[0] ^= 1;
    assert!(verify(&bytes, changed).is_err());
    let mut wrong = inputs;
    wrong.triples[COUNT - 1][2][0] ^= 1;
    assert!(prove(wrong.clone()).is_err());
    assert!(verify(&bytes, wrong).is_err());
    Ok(())
}
