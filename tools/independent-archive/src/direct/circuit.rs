//! Direct, degree-two constraints. Every occupied row is one sampled query.
//! The verifier, never the artifact, supplies the public periodic columns.
use super::*;
use fort_zk::TRACE_WIDTH;
use std::ops::{Add, Mul, Sub};
use winterfell::{
    matrix::ColMatrix, AirContext, Assertion, AuxRandElements, CompositionPoly,
    CompositionPolyTrace, ConstraintCompositionCoefficients, DefaultConstraintCommitment,
    DefaultConstraintEvaluator, DefaultTraceLde, EvaluationFrame, PartitionOptions, ProofOptions,
    StarkDomain, TracePolyTable, TraceTable, TransitionConstraintDegree,
};

const WIDTH: usize = 2; // two limbs of the projected opening
const CONSTRAINTS: usize = 10;
const REM: usize = 16;
pub(super) struct Row(pub(super) Vec<F>);

// The inner quadratic extension uses u^2 = u - 2. Keep the two limbs
// separate even when Winterfell itself is evaluating the outer AIR over Q.
#[derive(Copy, Clone, Debug, PartialEq)]
struct Pair<E>(E, E);
impl<E: FieldElement> Add for Pair<E> {
    type Output = Self;
    fn add(self, b: Self) -> Self {
        Self(self.0 + b.0, self.1 + b.1)
    }
}
impl<E: FieldElement> Sub for Pair<E> {
    type Output = Self;
    fn sub(self, b: Self) -> Self {
        Self(self.0 - b.0, self.1 - b.1)
    }
}
impl<E: FieldElement> Mul for Pair<E> {
    type Output = Self;
    fn mul(self, b: Self) -> Self {
        let a = self.0 * b.0;
        Self(
            a - (self.1 * b.1).double(),
            (self.0 + self.1) * (b.0 + b.1) - a,
        )
    }
}
fn pair<E: Copy>(s: &[E], i: usize) -> Pair<E> {
    Pair(s[i], s[i + 1])
}
fn dot<E: FieldElement>(terms: &[E]) -> Pair<E> {
    terms
        .chunks_exact(4)
        .fold(Pair(E::ZERO, E::ZERO), |acc, r| {
            acc + pair(r, 0) * pair(r, 2)
        })
}
fn projected<E: FieldElement>(openings: &[E]) -> Pair<E> {
    let (base, extension) = openings.split_at(TRACE_WIDTH * 3);
    let mut result = dot(extension);
    for r in base.chunks_exact(3) {
        result.0 += r[0] * r[1];
        result.1 += r[0] * r[2];
    }
    result
}
struct Gates<'a, E> {
    deep: &'a [E],  // A, B, x-z, x-zg, (x-z)(x-zg)
    folds: &'a [E], // each quartet starts at the selected lane
    remainder: &'a [E],
    openings: &'a [E],
}
impl<'a, E: FieldElement> Gates<'a, E> {
    fn new(row: &'a [E]) -> Self {
        let (deep, tail) = row.split_at(10);
        let (folds, tail) = tail.split_at(3 * 16);
        let (remainder, openings) = tail.split_at(3 * REM);
        Self {
            deep,
            folds,
            remainder,
            openings,
        }
    }
    fn check(&self, w: &[E], out: &mut [E]) {
        let s = pair(w, 0);
        let y = pair(self.folds, 0);
        let d = |i| pair(self.deep, i);
        let mut it = out.chunks_exact_mut(2);
        let mut constrain = |Pair(a, b)| it.next().unwrap().copy_from_slice(&[a, b]);
        constrain(s - projected(self.openings));
        // Both denominators are checked nonzero by the tape builder.
        constrain((s - d(0)) * d(6) + (s - d(2)) * d(4) - y * d(8));
        // Selected lanes are already authenticated public inputs.
        // Feed each fold directly to its successor without copy columns.
        constrain(dot(&self.folds[..16]) - pair(self.folds, 16));
        constrain(dot(&self.folds[16..32]) - pair(self.folds, 32));
        let mut rem = Pair(E::ZERO, E::ZERO);
        for r in self.remainder.chunks_exact(3) {
            rem.0 += r[0] * r[2];
            rem.1 += r[1] * r[2];
        }
        constrain(dot(&self.folds[32..]) - rem);
        debug_assert!(it.next().is_none());
    }
}

impl Row {
    pub(super) fn checked(&self) -> Result<[F; WIDTH]> {
        let g = Gates::new(&self.0);
        let Pair(a, b) = projected(g.openings);
        let w = [a, b];
        let mut residual = [F::ZERO; CONSTRAINTS];
        g.check(&w, &mut residual);
        ensure!(
            residual == [F::ZERO; CONSTRAINTS],
            "DEEP or FRI constraint failed"
        );
        Ok(w)
    }
}

pub(super) fn info(inputs: &Public) -> TraceInfo {
    // The last transition is exempt in Winterfell. Always reserve at least
    // one zero row, even when deduplication leaves a power of two queries.
    TraceInfo::new(WIDTH, (inputs.rows.len() + 1).next_power_of_two().max(8))
}
pub(super) fn context(inputs: &Public) -> winter_air::proof::Context {
    winter_air::proof::Context::new::<F>(info(inputs), default_proof_options(), CONSTRAINTS + WIDTH)
}
pub(super) fn trace(inputs: &Public) -> Result<TraceTable<F>> {
    let mut columns = vec![vec![F::ZERO; info(inputs).length()]; WIDTH];
    for (i, row) in inputs.rows.iter().enumerate() {
        for (col, value) in columns.iter_mut().zip(row.checked()?) {
            col[i] = value;
        }
    }
    Ok(TraceTable::init(columns))
}
pub(super) struct QueryAir {
    ctx: AirContext<F>,
    inputs: Public,
}
impl Air for QueryAir {
    type BaseField = F;
    type PublicInputs = Public;
    fn new(shape: TraceInfo, inputs: Public, options: ProofOptions) -> Self {
        assert_eq!(shape, info(&inputs));
        assert_eq!(options, default_proof_options());
        // All periodic columns have full length. A product of any two
        // columns (public or trace) has degree at most 2*(length-1).
        let degrees = (0..CONSTRAINTS)
            .map(|_| TransitionConstraintDegree::new(2))
            .collect();
        Self {
            ctx: AirContext::new(shape, degrees, WIDTH, options),
            inputs,
        }
    }
    fn context(&self) -> &AirContext<F> {
        &self.ctx
    }
    fn get_assertions(&self) -> Vec<Assertion<F>> {
        (0..WIDTH)
            .map(|col| Assertion::single(col, self.trace_length() - 1, F::ZERO))
            .collect()
    }
    fn get_periodic_column_values(&self) -> Vec<Vec<F>> {
        let rows = &self.inputs.rows;
        let mut table = vec![vec![F::ZERO; self.trace_length()]; rows[0].0.len()];
        for (i, row) in rows.iter().enumerate() {
            assert_eq!(row.0.len(), table.len());
            for (c, v) in table.iter_mut().zip(&row.0) {
                c[i] = *v;
            }
        }
        table
    }
    fn evaluate_transition<E: FieldElement<BaseField = F>>(
        &self,
        frame: &EvaluationFrame<E>,
        public: &[E],
        out: &mut [E],
    ) {
        Gates::new(public).check(frame.current(), out)
    }
}

pub(super) struct BatchProver {
    options: ProofOptions,
    pub_inputs: Public,
}
impl BatchProver {
    pub(super) fn new(pub_inputs: Public) -> Self {
        Self {
            options: default_proof_options(),
            pub_inputs,
        }
    }
}
impl Prover for BatchProver {
    type BaseField = F;
    type Air = QueryAir;
    type Trace = TraceTable<F>;
    type HashFn = Blake3_256<F>;
    type VC = MerkleTree<Self::HashFn>;
    type RandomCoin = DefaultRandomCoin<Self::HashFn>;
    type TraceLde<E: FieldElement<BaseField = F>> = DefaultTraceLde<E, Self::HashFn, Self::VC>;
    type ConstraintCommitment<E: FieldElement<BaseField = F>> =
        DefaultConstraintCommitment<E, Self::HashFn, Self::VC>;
    type ConstraintEvaluator<'a, E: FieldElement<BaseField = F>> =
        DefaultConstraintEvaluator<'a, Self::Air, E>;

    fn get_pub_inputs(&self, _trace: &Self::Trace) -> Public {
        self.pub_inputs.clone()
    }

    fn options(&self) -> &ProofOptions {
        &self.options
    }

    fn new_trace_lde<E: FieldElement<BaseField = F>>(
        &self,
        trace_info: &TraceInfo,
        main_trace: &ColMatrix<F>,
        domain: &StarkDomain<F>,
        partition_option: PartitionOptions,
    ) -> (Self::TraceLde<E>, TracePolyTable<E>) {
        DefaultTraceLde::new(trace_info, main_trace, domain, partition_option)
    }

    fn build_constraint_commitment<E: FieldElement<BaseField = F>>(
        &self,
        composition_poly_trace: CompositionPolyTrace<E>,
        num_constraint_composition_columns: usize,
        domain: &StarkDomain<F>,
        partition_options: PartitionOptions,
    ) -> (Self::ConstraintCommitment<E>, CompositionPoly<E>) {
        DefaultConstraintCommitment::new(
            composition_poly_trace,
            num_constraint_composition_columns,
            domain,
            partition_options,
        )
    }

    fn new_evaluator<'a, E: FieldElement<BaseField = F>>(
        &self,
        air: &'a Self::Air,
        aux_rand_elements: Option<AuxRandElements<E>>,
        composition_coefficients: ConstraintCompositionCoefficients<E>,
    ) -> Self::ConstraintEvaluator<'a, E> {
        DefaultConstraintEvaluator::new(air, aux_rand_elements, composition_coefficients)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn quadratic_products_agree() {
        for i in 1..64u64 {
            let a = Q::new(F::new(i), -F::new(i + 1));
            let b = Q::new(-F::new(i + 17), F::new(3 * i + 4));
            let p = pair(&a.to_base_elements(), 0) * pair(&b.to_base_elements(), 0);
            assert_eq!([p.0, p.1], (a * b).to_base_elements());
        }
    }
    #[test]
    fn last_query_is_always_constrained() {
        for n in [1, 7, 8, 9, 127, 128, 4095, 4096, 8064] {
            let public = Public {
                rows: Arc::new((0..n).map(|_| Row(Vec::new())).collect()),
                digest: [0; 32],
            };
            let length = info(&public).length();
            assert!(length > n && length <= 8192 && length.is_power_of_two());
        }
    }
}
