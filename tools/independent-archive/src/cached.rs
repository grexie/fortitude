//! Guest-only memoization, also compiled into differential tests.
//! Keep the pinned Winterfell verifier, public inputs, AIR and acceptance policy.
//! Cache only public, deterministic periodic columns and their interpolation.
//! No proof result, challenge, opening or statement may be reused.
use fort_zk::{ShieldedStarkPublicInputs, ShieldedTxAir, MIN_CONJECTURED_SECURITY_BITS};
use std::sync::OnceLock;
use winterfell::{
    crypto::{hashers::Blake3_256, DefaultRandomCoin, MerkleTree},
    math::{fields::f64::BaseElement as F, FieldElement},
    AcceptableOptions, Air, AirContext, Assertion, EvaluationFrame, Proof, ProofOptions, TraceInfo,
};

struct Cached(ShieldedTxAir);
type Columns = Vec<Vec<F>>;
impl Air for Cached {
    type BaseField = F;
    type PublicInputs = ShieldedStarkPublicInputs;
    fn new(info: TraceInfo, inputs: Self::PublicInputs, options: ProofOptions) -> Self {
        Self(ShieldedTxAir::new(info, inputs, options))
    }
    fn context(&self) -> &AirContext<F> {
        self.0.context()
    }
    fn get_periodic_column_values(&self) -> Columns {
        self.0.get_periodic_column_values()
    }
    fn get_periodic_column_polys(&self) -> Columns {
        static TABLE: OnceLock<(Columns, Columns)> = OnceLock::new();
        let values = self.0.get_periodic_column_values();
        let (original, polys) =
            TABLE.get_or_init(|| (values.clone(), self.0.get_periodic_column_polys()));
        // Exact equality, including all lengths. Fall back to canonical
        // interpolation if another AIR configuration has different columns.
        if *original == values {
            polys.clone()
        } else {
            self.0.get_periodic_column_polys()
        }
    }
    fn evaluate_transition<E: FieldElement<BaseField = F>>(
        &self,
        frame: &EvaluationFrame<E>,
        p: &[E],
        out: &mut [E],
    ) {
        self.0.evaluate_transition(frame, p, out)
    }
    fn get_assertions(&self) -> Vec<Assertion<F>> {
        self.0.get_assertions()
    }
}

/// Mirrors fort_zk::verify_shielded_stark. Keep native preflight mandatory too.
pub fn verify(proof: &[u8], inputs: ShieldedStarkPublicInputs) -> bool {
    if !(1..=super::statement::MAX_PROOF).contains(&proof.len()) {
        return false;
    }
    let Ok(decoded) = Proof::from_bytes(proof) else {
        return false;
    };
    type H = Blake3_256<F>;
    winterfell::verify::<Cached, H, DefaultRandomCoin<H>, MerkleTree<H>>(
        decoded,
        inputs,
        &AcceptableOptions::MinConjecturedSecurity(MIN_CONJECTURED_SECURITY_BITS),
    )
    .is_ok()
}
