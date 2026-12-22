//! Word constraints for canonical Goldilocks elements and the Winterfell
//! quadratic extension. Intermediate values are never supplied by the host.
use super::{Builder, Wire, F, Q};
use std::ops::{Add, AddAssign, Mul, Sub};
const P: u64 = 0xffff_ffff_0000_0001;

#[derive(Clone, Copy)]
pub struct Scalar<'a>(pub &'a Builder, pub Wire);
impl<'a> Scalar<'a> {
    pub fn checked(b: &'a Builder, w: Wire) -> Self {
        b.assert_true("canonical limb", b.icmp_ult(w, b.add_constant_64(P)));
        Self(b, w)
    }
    fn reduced(b: &'a Builder, x: Wire) -> Self {
        let (d, borrow) = b.isub_bin_bout(x, b.add_constant_64(P), b.add_constant_64(0));
        Self(b, b.select(borrow, x, d))
    }
}
impl Add for Scalar<'_> {
    type Output = Self;
    fn add(self, r: Self) -> Self {
        let b = self.0;
        let (x, carry) = b.iadd(self.1, r.1);
        let (y, borrow) = b.isub_bin_bout(x, b.add_constant_64(P), b.add_constant_64(0));
        Self(b, b.select(b.bor(carry, b.bnot(borrow)), y, x))
    }
}
impl Sub for Scalar<'_> {
    type Output = Self;
    fn sub(self, r: Self) -> Self {
        let b = self.0;
        let (x, borrow) = b.isub_bin_bout(self.1, r.1, b.add_constant_64(0));
        Self(b, b.select(borrow, b.iadd(x, b.add_constant_64(P)).0, x))
    }
}
impl Mul for Scalar<'_> {
    type Output = Self;
    fn mul(self, r: Self) -> Self {
        // 2^64 = 2^32 - 1 and 2^96 = -1 in the field.
        let b = self.0;
        let (hi, lo) = b.imul(self.1, r.1);
        reduce_pair(b, hi, lo)
    }
}

pub(super) fn reduce_pair(b: &Builder, hi: Wire, lo: Wire) -> Scalar<'_> {
    let low32 = b.band(hi, b.add_constant_64(u32::MAX as u64));
    let scaled = b
        .isub_bin_bout(b.shl(low32, 32), low32, b.add_constant_64(0))
        .0;
    Scalar::reduced(b, lo) - Scalar(b, b.shr(hi, 32)) + Scalar(b, scaled)
}
#[derive(Clone, Copy)]
pub struct Ext<'a>(pub Scalar<'a>, pub Scalar<'a>);
impl<'a> Ext<'a> {
    pub fn constant(b: &'a Builder, x: impl Into<Q>) -> Self {
        let [a, c] = x
            .into()
            .to_base_elements()
            .map(|e| Scalar(b, b.add_constant_64(e.as_int())));
        Self(a, c)
    }
    pub fn read(b: &'a Builder, w: &[Wire]) -> Self {
        Self(Scalar::checked(b, w[0]), Scalar::checked(b, w[1]))
    }
    pub fn equal(self, r: Self, label: &str) {
        self.0 .0.assert_eq(label, self.0 .1, r.0 .1);
        self.0 .0.assert_eq(label, self.1 .1, r.1 .1);
    }
    pub fn scale(self, k: Scalar<'a>) -> Self {
        Self(self.0 * k, self.1 * k)
    }
}
impl Add for Ext<'_> {
    type Output = Self;
    fn add(self, r: Self) -> Self {
        Self(self.0 + r.0, self.1 + r.1)
    }
}
impl AddAssign for Ext<'_> {
    fn add_assign(&mut self, r: Self) {
        *self = *self + r;
    }
}
impl Sub for Ext<'_> {
    type Output = Self;
    fn sub(self, r: Self) -> Self {
        Self(self.0 - r.0, self.1 - r.1)
    }
}
impl Mul for Ext<'_> {
    type Output = Self;
    fn mul(self, r: Self) -> Self {
        let ac = self.0 * r.0;
        let bd = self.1 * r.1;
        Self(ac - bd - bd, (self.0 + self.1) * (r.0 + r.1) - ac)
    }
}
pub fn constant(b: &Builder, x: F) -> Scalar<'_> {
    Scalar(b, b.add_constant_64(x.as_int()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use binius_core::word::Word;
    #[test]
    fn arithmetic_agrees_with_winterfell() -> anyhow::Result<()> {
        let b = Builder::new();
        let inputs: [Wire; 10] = std::array::from_fn(|_| b.add_witness());
        let [a, c, add, sub, mul] = std::array::from_fn(|i| Ext::read(&b, &inputs[2 * i..]));
        (a + c).equal(add, "sum");
        (a - c).equal(sub, "difference");
        (a * c).equal(mul, "product");
        let circuit = b.try_build()?;
        let test = |words: [u64; 10]| -> anyhow::Result<()> {
            let mut f = circuit.new_witness_filler();
            for (w, x) in inputs.into_iter().zip(words) {
                f[w] = Word(x);
            }
            circuit.populate_wire_witness(&mut f)?;
            circuit.constraint_system().verify(&f.into_value_vec())?;
            Ok(())
        };
        let edges = [0, 1, 2, u32::MAX as u64, 1 << 32, P / 2, P - 2, P - 1];
        for &x in &edges {
            for &y in &edges {
                let a = Q::new(F::new(x), F::new(y));
                let c = Q::new(F::new(y), F::new(P - 1 - x));
                let vals =
                    [a, c, a + c, a - c, a * c].map(|q| q.to_base_elements().map(|f| f.as_int()));
                let mut words = std::array::from_fn(|i| vals[i / 2][i % 2]);
                test(words)?;
                words[8] ^= 1;
                assert!(test(words).is_err());
            }
        }
        let mut words = [0; 10];
        words[0] = P;
        assert!(test(words).is_err());
        Ok(())
    }
}
