//! Isolated measurement only. The live transaction verifier does not accept this format.
//! Construct and prove one ordered, homogeneous batch locally on a single wallet.
//! Never ship private openings or spend keys to a block producer.
use crate::{
    air::*,
    prover::{
        build_shielded_trace, default_proof_options, ShieldedStarkWitness,
        MIN_CONJECTURED_SECURITY_BITS,
    },
};
use winterfell::crypto::hashers::Blake3_256;
use winterfell::crypto::{DefaultRandomCoin, MerkleTree};
use winterfell::math::fields::f64::BaseElement;
use winterfell::math::FieldElement;
use winterfell::math::ToElements;
use winterfell::matrix::ColMatrix;
use winterfell::{
    AcceptableOptions, AuxRandElements, CompositionPoly, CompositionPolyTrace,
    ConstraintCompositionCoefficients, DefaultConstraintCommitment, DefaultConstraintEvaluator,
    DefaultTraceLde, PartitionOptions, Proof, ProofOptions, Prover, StarkDomain, TraceInfo,
    TracePolyTable, TraceTable,
};
use winterfell::{Air, AirContext, Assertion, EvaluationFrame};

pub const PAYMENTS: usize = 128;
const ROWS: usize = TRACE_LEN * PAYMENTS;
#[derive(Clone)]
struct Group(Vec<ShieldedStarkPublicInputs>);
impl Group {
    fn checked(xs: &[ShieldedStarkPublicInputs]) -> Result<Self, String> {
        if xs.len() != PAYMENTS {
            return Err("expected exactly 128 payments".into());
        }
        let base = &xs[0];
        let mut nfs = std::collections::BTreeSet::new();
        let mut cms = std::collections::BTreeSet::new();
        for x in xs {
            if x.anchor_root != base.anchor_root
                || x.fee_limbs != base.fee_limbs
                || x.asset_id != base.asset_id
                || x.target_contract != base.target_contract
                || x.has_disclosed_value
                || x.disclosed_limbs != base.disclosed_limbs
            {
                return Err("incompatible payment context".into());
            }
            for nf in &x.nullifiers {
                if !nfs.insert(crate::felts_to_bytes32(nf)) {
                    return Err("duplicate spend".into());
                }
            }
            for cm in &x.output_commitments {
                if !cms.insert(crate::felts_to_bytes32(cm)) {
                    return Err("duplicate commitment".into());
                }
            }
        }
        Ok(Self(xs.to_vec()))
    }
}
impl ToElements<BaseElement> for Group {
    fn to_elements(&self) -> Vec<BaseElement> {
        let mut values = vec![
            BaseElement::new(u64::from_le_bytes(*b"FORTBG01")),
            BaseElement::new(PAYMENTS as u64),
        ];
        for x in &self.0 {
            values.extend(x.to_elements());
        }
        values
    }
}

struct WalletAir {
    inner: ShieldedTxAir,
    context: AirContext<BaseElement>,
    public: Group,
}
fn single(x: &ShieldedStarkPublicInputs) -> ShieldedTxAir {
    ShieldedTxAir::new(
        TraceInfo::new(TRACE_WIDTH, TRACE_LEN),
        x.clone(),
        default_proof_options(),
    )
}
impl Air for WalletAir {
    type BaseField = BaseElement;
    type PublicInputs = Group;
    fn new(info: TraceInfo, public: Group, options: ProofOptions) -> Self {
        let inner = single(&public.0[0]);
        let context = AirContext::new(
            info,
            transition_degrees(),
            inner.get_assertions().len(),
            options,
        );
        Self {
            inner,
            context,
            public,
        }
    }
    fn context(&self) -> &AirContext<BaseElement> {
        &self.context
    }
    fn get_periodic_column_values(&self) -> Vec<Vec<BaseElement>> {
        self.inner.get_periodic_column_values()
    }
    fn evaluate_transition<E: FieldElement<BaseField = BaseElement>>(
        &self,
        frame: &EvaluationFrame<E>,
        periodic: &[E],
        result: &mut [E],
    ) {
        // All transition inputs are common to the group. The existing selectors
        // repeat at 1024, including a separately randomized inactive tail per item.
        self.inner.evaluate_transition(frame, periodic, result)
    }
    fn get_assertions(&self) -> Vec<Assertion<BaseElement>> {
        let sets: Vec<_> = self
            .public
            .0
            .iter()
            .map(|x| single(x).get_assertions())
            .collect();
        sets[0]
            .iter()
            .enumerate()
            .map(|(i, a)| {
                let values = sets
                    .iter()
                    .map(|s| {
                        assert_eq!(
                            (a.column(), a.first_step(), 1),
                            (s[i].column(), s[i].first_step(), s[i].values().len())
                        );
                        s[i].values()[0]
                    })
                    .collect();
                Assertion::sequence(a.column(), a.first_step(), TRACE_LEN, values)
            })
            .collect()
    }
}
struct WalletProver {
    options: ProofOptions,
    pub_inputs: Group,
}

impl Prover for WalletProver {
    type BaseField = BaseElement;
    type Air = WalletAir;
    type Trace = TraceTable<BaseElement>;
    type HashFn = Blake3_256<BaseElement>;
    type VC = MerkleTree<Self::HashFn>;
    type RandomCoin = DefaultRandomCoin<Self::HashFn>;
    type TraceLde<E: FieldElement<BaseField = BaseElement>> =
        DefaultTraceLde<E, Self::HashFn, Self::VC>;
    type ConstraintCommitment<E: FieldElement<BaseField = BaseElement>> =
        DefaultConstraintCommitment<E, Self::HashFn, Self::VC>;
    type ConstraintEvaluator<'a, E: FieldElement<BaseField = BaseElement>> =
        DefaultConstraintEvaluator<'a, Self::Air, E>;

    fn get_pub_inputs(&self, _trace: &Self::Trace) -> Group {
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

pub fn prove(
    witnesses: &[ShieldedStarkWitness],
    public: &[ShieldedStarkPublicInputs],
) -> Result<Vec<u8>, String> {
    let group = Group::checked(public)?;
    if witnesses.len() != PAYMENTS {
        return Err("wrong witness count".into());
    }
    let mut columns: Vec<Vec<BaseElement>> =
        (0..TRACE_WIDTH).map(|_| Vec::with_capacity(ROWS)).collect();
    let mut seeds = std::collections::HashSet::new();
    for (x, w) in public.iter().zip(witnesses) {
        if !seeds.insert(w.zk_blinding_seed) {
            return Err("each payment needs fresh blinding".into());
        }
        let t = build_shielded_trace(w, x)?;
        for (i, col) in columns.iter_mut().enumerate() {
            col.extend_from_slice(t.get_column(i));
        }
    }
    let prover = WalletProver {
        options: default_proof_options(),
        pub_inputs: group,
    };
    prover
        .prove(TraceTable::init(columns))
        .map(|p| p.to_bytes())
        .map_err(|e| e.to_string())
}
pub fn verify(bytes: &[u8], public: &[ShieldedStarkPublicInputs]) -> Result<(), String> {
    let group = Group::checked(public)?;
    if bytes.is_empty() || bytes.len() > 512 * 1024 {
        return Err("bad proof size".into());
    }
    let proof = Proof::from_bytes(bytes).map_err(|_| "invalid proof")?;
    if proof.trace_info() != &TraceInfo::new(TRACE_WIDTH, ROWS)
        || proof.options() != &default_proof_options()
        || proof.to_bytes() != bytes
    {
        return Err("unexpected batch profile".into());
    }
    winterfell::verify::<
        WalletAir,
        Blake3_256<BaseElement>,
        DefaultRandomCoin<Blake3_256<BaseElement>>,
        MerkleTree<Blake3_256<BaseElement>>,
    >(
        proof,
        group,
        &AcceptableOptions::MinConjecturedSecurity(MIN_CONJECTURED_SECURITY_BITS),
    )
    .map_err(|e| e.to_string())
}
