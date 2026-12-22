//! A single Rp64_256 round. Only the generator calls the legacy permutation.
//! Both verifiers enforce all twelve equations, including the capacity lanes.
use super::*;
use plonky2::{
    field::extension::Extendable,
    gates::gate::Gate,
    iop::{
        ext_target::ExtensionTarget,
        generator::{GeneratedValues, SimpleGenerator, WitnessGeneratorRef},
        witness::{PartitionWitness, Witness},
    },
    plonk::{
        circuit_data::CommonCircuitData,
        vars::{EvaluationTargets, EvaluationVars},
    },
    util::serialization::{Buffer, IoResult, Read, Write},
};
use winterfell::{crypto::hashers::Rp64_256 as Rp, math::fields::f64::BaseElement as W};
type E = <F as Extendable<2>>::Extension;
#[derive(Debug)]
struct Round;
#[derive(Debug)]
struct Fill(usize, usize);
fn f(x: W) -> F {
    F::from_canonical_u64(x.as_int())
}
impl Gate<F, 2> for Round {
    fn id(&self) -> String {
        "FortRescueRoundV1".into()
    }
    fn serialize(&self, _: &mut Vec<u8>, _: &CommonCircuitData<F, 2>) -> IoResult<()> {
        Ok(())
    }
    fn deserialize(_: &mut Buffer, _: &CommonCircuitData<F, 2>) -> IoResult<Self> {
        Ok(Self)
    }
    fn num_wires(&self) -> usize {
        48
    }
    fn num_constants(&self) -> usize {
        0
    }
    fn degree(&self) -> usize {
        7
    }
    fn num_constraints(&self) -> usize {
        12
    }
    fn generators(&self, _: usize, _: &[F]) -> Vec<WitnessGeneratorRef<F, 2>> {
        vec![]
    }
    // Columns: x, y, copied ARK1, copied ARK2.
    // MDS x^7 + ARK1 == (MDS^-1 (y - ARK2))^7.
    fn eval_unfiltered(&self, vars: EvaluationVars<F, 2>) -> Vec<E> {
        let w = vars.local_wires;
        let x: [_; 12] = std::array::from_fn(|j| w[j].exp_u64(7));
        (0..12)
            .map(|i| {
                let mut a = w[24 + i];
                let mut z = E::ZERO;
                for j in 0..12 {
                    a += E::from(f(Rp::MDS[i][j])) * x[j];
                    z += E::from(f(Rp::INV_MDS[i][j])) * (w[12 + j] - w[36 + j]);
                }
                a - z.exp_u64(7)
            })
            .collect()
    }
    fn eval_unfiltered_circuit(
        &self,
        b: &mut B,
        vars: EvaluationTargets<2>,
    ) -> Vec<ExtensionTarget<2>> {
        let w = vars.local_wires;
        let x: [_; 12] = std::array::from_fn(|j| b.exp_u64_extension(w[j], 7));
        let y: [_; 12] = std::array::from_fn(|j| b.sub_extension(w[12 + j], w[36 + j]));
        (0..12)
            .map(|i| {
                let mut a = w[24 + i];
                let mut z = b.zero_extension();
                for j in 0..12 {
                    a = b.mul_const_add_extension(f(Rp::MDS[i][j]), x[j], a);
                    z = b.mul_const_add_extension(f(Rp::INV_MDS[i][j]), y[j], z);
                }
                let right = b.exp_u64_extension(z, 7);
                b.sub_extension(a, right)
            })
            .collect()
    }
}
impl SimpleGenerator<F, 2> for Fill {
    fn id(&self) -> String {
        "FortRescueFillV1".into()
    }
    fn dependencies(&self) -> Vec<T> {
        (0..12).map(|i| T::wire(self.0, i)).collect()
    }
    fn run_once(&self, w: &PartitionWitness<F>, out: &mut GeneratedValues<F>) -> Result<()> {
        let mut state =
            std::array::from_fn(|i| W::new(w.get_target(T::wire(self.0, i)).to_canonical_u64()));
        Rp::apply_round(&mut state, self.1);
        for (i, v) in state.into_iter().enumerate() {
            out.set_target(T::wire(self.0, i + 12), f(v))?;
        }
        Ok(())
    }
    fn serialize(&self, d: &mut Vec<u8>, _: &CommonCircuitData<F, 2>) -> IoResult<()> {
        d.write_usize(self.0)?;
        d.write_usize(self.1)
    }
    fn deserialize(s: &mut Buffer, _: &CommonCircuitData<F, 2>) -> IoResult<Self> {
        Ok(Self(s.read_usize()?, s.read_usize()?))
    }
}
pub(super) fn hash(b: &mut B, domain: u64, x: Quad, y: Quad) -> Quad {
    let mut state = [b.zero(); 12];
    state[0] = b.constant(field(domain));
    state[4..8].copy_from_slice(&x);
    state[8..].copy_from_slice(&y);
    for r in 0..Rp::NUM_ROUNDS {
        let row = b.add_gate(Round, vec![]);
        for i in 0..12 {
            b.connect(T::wire(row, i), state[i]);
            let a = b.constant(f(Rp::ARK1[r][i]));
            let z = b.constant(f(Rp::ARK2[r][i]));
            b.connect(T::wire(row, 24 + i), a);
            b.connect(T::wire(row, 36 + i), z);
            state[i] = T::wire(row, 12 + i);
        }
        b.add_simple_generator(Fill(row, r));
    }
    state[4..8].try_into().unwrap()
}
