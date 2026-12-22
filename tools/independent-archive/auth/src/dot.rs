//! Exact delayed reduction for a public linear combination of opened
//! Goldilocks values. All three accumulator limbs are derived on wires.
use super::*;

pub(super) fn project<'a>(
    b: &'a Builder,
    trace: &[Wire],
    quotient: &[Ext<'a>],
    coeff: &[Q],
) -> Ext<'a> {
    assert_eq!(trace.len() + quotient.len(), coeff.len());
    let mut terms = Vec::with_capacity(trace.len() + 2 * quotient.len());
    for (&w, &k) in trace.iter().zip(coeff) {
        terms.push((Scalar::checked(b, w), k.to_base_elements()));
    }
    for (&x, &k) in quotient.iter().zip(&coeff[trace.len()..]) {
        let [a, d] = k.to_base_elements();
        // Winterfell's quadratic basis has u^2 = u - 2.
        terms.push((x.0, [a, d]));
        terms.push((x.1, [-d.double(), a + d]));
    }
    Ext(dot(b, &terms, 0), dot(b, &terms, 1))
}

fn dot<'a>(b: &'a Builder, terms: &[(Scalar<'a>, [F; 2])], lane: usize) -> Scalar<'a> {
    // A sum of at most 256 unsigned 64x64 products is below 2^136.
    // The third limb therefore fits in eight bits even at the last term.
    assert!(terms.len() <= 256);
    let zero = b.add_constant_64(0);
    let (mut lo, mut hi, mut top) = (zero, zero, zero);
    for &(x, k) in terms {
        let (p1, p0) = b.imul(x.1, b.add_constant_64(k[lane].as_int()));
        let (sum, carry) = b.iadd(lo, p0);
        lo = sum;
        // The API takes the MSB of carry as carry-in.
        let (sum, carry) = b.iadd_cin_cout(hi, p1, carry);
        hi = sum;
        top = b.iadd(top, b.shr(carry, 63)).0;
    }
    // 2^128 = -2^32 modulo p. top << 32 is already canonical.
    field::reduce_pair(b, hi, lo) - Scalar(b, b.shl(top, 32))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn agrees_with_native_quadratic_dot_and_rejects_bad_output() -> Result<()> {
        const P: u64 = 0xffff_ffff_0000_0001;
        let b = Builder::new();
        let v: Vec<_> = (0..256).map(|_| b.add_witness()).collect();
        let expected = [b.add_inout(), b.add_inout()];
        let coeff: Vec<_> = (0..240)
            .map(|i| Q::new(F::new(P - 1 - i), F::new(P - 1 - 3 * i)))
            .collect();
        let qt: Vec<_> = v[224..]
            .chunks_exact(2)
            .map(|pair| Ext::read(&b, pair))
            .collect();
        project(&b, &v[..224], &qt, &coeff).equal(Ext::read(&b, &expected), "delayed reduction");
        let circuit = b.try_build()?;
        for seed in 0..20u64 {
            let xs: Vec<_> = (0..256)
                .map(|i| match seed {
                    0 => F::ZERO,
                    1 => F::ONE,
                    2 => F::new(P - 1),
                    3 => F::new(1 << 32),
                    _ => F::new((seed * 256 + i).wrapping_mul(0x9e3779b97f4a7c15)),
                })
                .collect();
            let native = xs[..224]
                .iter()
                .copied()
                .map(Q::from)
                .chain(xs[224..].chunks_exact(2).map(|p| Q::new(p[0], p[1])))
                .zip(&coeff)
                .fold(Q::ZERO, |acc, (x, &c)| acc + x * c);
            let check = |bad: bool| -> Result<()> {
                let mut f = circuit.new_witness_filler();
                for (&w, x) in v.iter().zip(&xs) {
                    f[w] = Word(x.as_int());
                }
                for (w, x) in expected.iter().zip(native.to_base_elements()) {
                    f[*w] = Word(x.as_int());
                }
                if bad {
                    f[expected[seed as usize % 2]].0 ^= 1;
                }
                circuit.populate_wire_witness(&mut f)?;
                circuit.constraint_system().verify(&f.into_value_vec())?;
                Ok(())
            };
            check(false)?;
            assert!(check(true).is_err());
        }
        Ok(())
    }
}
