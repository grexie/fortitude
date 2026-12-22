//! Private input boundary. The builder has no API accepting this witness.
use super::*;
use fort_zk::{hash::*, ShieldedStarkWitness};
use round::hash;

type Path = [(BoolTarget, Quad); SHIELDED_TREE_DEPTH];
struct Spend {
    active: BoolTarget,
    tweak: Quad,
    amount: Quad,
    blind: Quad,
    path: Path,
}
struct Output {
    owner: Quad,
    amount: Quad,
    blind: Quad,
}
pub(super) struct Wallet {
    pub data: Data,
    public: [T; 49],
    key: Quad,
    spends: [Spend; 2],
    outputs: [Output; 2],
    value_blind: Quad,
    salt: Quad,
}
fn quad(b: &mut B) -> Quad {
    std::array::from_fn(|_| b.add_virtual_target())
}
fn amount(b: &mut B) -> Quad {
    let v = quad(b);
    for x in v {
        b.range_check(x, 32);
    }
    v
}
fn note(b: &mut B, amount: Quad, owner: Quad, blind: Quad) -> Quad {
    let z = [b.zero(); 4];
    let body = hash(b, CAP_NOTE_BODY, amount, z);
    let ob = hash(b, CAP_NOTE_OWNER_BLIND, owner, blind);
    hash(b, CAP_NOTE_COMMITMENT, body, ob)
}
// Compare all 130 bits, including the final carries. Every summand has
// already been range checked, so intermediate sums are strictly below p.
fn conserve(b: &mut B, l: [Quad; 2], r: [Quad; 3]) {
    let (mut a, mut c) = (b.zero(), b.zero());
    for i in 0..4 {
        for x in l {
            a = b.add(a, x[i]);
        }
        for x in r {
            c = b.add(c, x[i]);
        }
        let (lo, hi) = b.split_low_high(a, 32, 34);
        let (ro, rhi) = b.split_low_high(c, 32, 34);
        b.connect(lo, ro);
        a = hi;
        c = rhi;
    }
    b.connect(a, c);
}
pub(super) fn fields(row: &Encoded) -> [F; 49] {
    // Called only on canonical values reconstructed from a checked body.
    std::array::from_fn(|i| {
        if i == 48 {
            field(row[384] as u64)
        } else {
            field(u64::from_le_bytes(
                row[i * 8..i * 8 + 8].try_into().unwrap(),
            ))
        }
    })
}
pub(super) fn digest(row: &Encoded) -> [F; 4] {
    let mut msg = vec![field(LEAF), field(LAB)];
    msg.extend(fields(row));
    H::hash_no_pad(&msg).elements
}
impl Wallet {
    pub fn build() -> Self {
        let mut b = B::new(config(true));
        let public: [T; 49] = std::array::from_fn(|_| b.add_virtual_target());
        let q = |i: usize| -> Quad { public[4 * i..4 * i + 4].try_into().unwrap() };
        let z = [b.zero(); 4];
        for i in [7, 8, 10] {
            b.connect_array(q(i), z);
        }
        b.assert_zero(public[48]);
        for x in q(6) {
            b.range_check(x, 32);
        }
        let key = quad(&mut b);
        let pk = hash(&mut b, CAP_SPEND_PK, key, z);
        let spends = std::array::from_fn(|i| {
            let active = b.add_virtual_bool_target_safe();
            if i == 0 {
                b.assert_one(active.target);
            }
            let tweak = quad(&mut b);
            let amount = amount(&mut b);
            let blind = quad(&mut b);
            for v in amount {
                let used = b.mul(active.target, v);
                b.connect(v, used);
            }
            let stealth = hash(&mut b, CAP_STEALTH_PK, pk, tweak);
            let cm = note(&mut b, amount, stealth, blind);
            let nf = hash(&mut b, CAP_NULLIFIER, key, cm);
            b.connect_array(nf, q(i + 1));
            let mut cur = cm;
            let path = std::array::from_fn(|_| {
                let right = b.add_virtual_bool_target_safe();
                let sib = quad(&mut b);
                let a = std::array::from_fn(|j| b.select(right, cur[j], sib[j]));
                let c = std::array::from_fn(|j| b.select(right, sib[j], cur[j]));
                cur = hash(&mut b, CAP_MERKLE_NODE, a, c);
                (right, sib)
            });
            for (a, v) in q(0).into_iter().zip(cur) {
                let check = b.select(active, v, a);
                b.connect(check, a);
            }
            Spend {
                active,
                tweak,
                amount,
                blind,
                path,
            }
        });
        let outputs = std::array::from_fn(|i| {
            let owner = quad(&mut b);
            let amount = amount(&mut b);
            let blind = quad(&mut b);
            let cm = note(&mut b, amount, owner, blind);
            b.connect_array(cm, q(i + 3));
            Output {
                owner,
                amount,
                blind,
            }
        });
        conserve(
            &mut b,
            [spends[0].amount, spends[1].amount],
            [outputs[0].amount, outputs[1].amount, q(6)],
        );
        let value_blind = quad(&mut b);
        let v = hash(&mut b, CAP_VALUE_COMMITMENT, z, value_blind);
        b.connect_array(v, q(5));
        let salt = quad(&mut b);
        let ctx = hash(&mut b, CAP_CALLER_TAG_CTX, z, salt);
        let tag = hash(&mut b, CAP_CALLER_TAG, key, ctx);
        b.connect_array(tag, q(9));
        let mut msg = vec![b.constant(field(LEAF)), b.constant(field(LAB))];
        msg.extend(public);
        let hash = b.hash_n_to_hash_no_pad_p2::<H>(msg);
        b.register_public_inputs(&hash.elements);
        let one = b.one();
        b.register_public_input(one);
        let data = b.build::<C>();
        assert!(data.common.config.zero_knowledge && data.common.fri_params.leaf_hiding);
        Self {
            data,
            public,
            key,
            spends,
            outputs,
            value_blind,
            salt,
        }
    }
    fn assign(&self, row: &Encoded, x: &ShieldedStarkWitness) -> Result<PartialWitness<F>> {
        let mut w = PartialWitness::new();
        for (t, v) in self.public.into_iter().zip(fields(row)) {
            w.set_target(t, v)?;
        }
        fn put(w: &mut PartialWitness<F>, q: Quad, v: Felt4) -> Result<()> {
            for (t, a) in q.into_iter().zip(v) {
                w.set_target(t, field(a.as_int()))?;
            }
            Ok(())
        }
        put(&mut w, self.key, x.inputs[0].spend_key)?;
        for (s, i) in self.spends.iter().zip(&x.inputs) {
            ensure!(i.spend_key == x.inputs[0].spend_key);
            w.set_bool_target(s.active, i.active)?;
            put(&mut w, s.tweak, i.stealth_tweak)?;
            put(&mut w, s.amount, u128_to_limbs(i.value))?;
            put(&mut w, s.blind, i.blinding)?;
            for ((t, q), (dir, v)) in s.path.into_iter().zip(i.merkle_siblings) {
                w.set_bool_target(t, dir)?;
                put(&mut w, q, v)?;
            }
        }
        for (s, o) in self.outputs.iter().zip(&x.outputs) {
            put(&mut w, s.amount, u128_to_limbs(o.value))?;
            put(&mut w, s.owner, o.stealth_pk_hash)?;
            put(&mut w, s.blind, o.blinding)?;
        }
        ensure!(x.attached_value == 0);
        put(&mut w, self.value_blind, x.attached_value_blinding)?;
        put(&mut w, self.salt, x.tag_salt)?;
        Ok(w)
    }
    pub fn prove(&self, row: &Encoded, x: &ShieldedStarkWitness) -> Result<Proof> {
        let p = self.data.prove(self.assign(row, x)?)?;
        ensure!(p.public_inputs == leaf(row));
        Ok(p)
    }
}
pub(super) fn leaf(row: &Encoded) -> Vec<F> {
    let mut v = digest(row).to_vec();
    v.push(F::ONE);
    v
}
