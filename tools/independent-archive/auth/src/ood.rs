//! OOD check for the V6 shielded AIR. Mirror the arithmetic expression in
//! fort-zk/src/air.rs with wire operators. Public periodic values and divisors
//! are evaluated at the verifier-derived challenge, never supplied as advice.
use super::*;
use fort_zk::air::*;
use winterfell::{crypto::hashers::Rp64_256, math::polynom, ConstraintCompositionCoefficients};
use F as BaseElement;

pub fn verify<'a>(
    b: &'a Builder,
    air: &ShieldedTxAir,
    public: &ShieldedStarkPublicInputs,
    z: Q,
    cc: ConstraintCompositionCoefficients<Q>,
    curr: &[Ext<'a>],
    next: &[Ext<'a>],
    quotient: &[Ext<'a>],
) -> Result<()> {
    let c = |x: Q| Ext::constant(b, x);
    let periodic: Vec<_> = air
        .get_periodic_column_polys()
        .iter()
        .map(|v| c(polynom::eval(v, z.exp((TRACE_LEN / v.len()) as u64))))
        .collect();
    let mut results = vec![c(Q::ZERO); cc.transition.len()];
    transition(b, public, curr, next, &periodic, &mut results);
    let transition = air.get_transition_constraints(&cc.transition);
    let div = transition.divisor().evaluate_at(z);
    ensure!(div != Q::ZERO);
    let mut acc = c(Q::ZERO);
    for (x, k) in results.iter().zip(&cc.transition) {
        acc += *x * c(*k);
    }
    acc = acc * c(div.inv());
    for group in air
        .get_boundary_constraints(None, &cc.boundary)
        .main_constraints()
    {
        let div = group.divisor().evaluate_at(z);
        ensure!(div != Q::ZERO);
        for bound in group.constraints() {
            let offset = bound.evaluate_at(z, Q::ZERO);
            acc += (curr[bound.column()] + c(offset)) * c(*bound.cc() / div);
        }
    }
    let x = c(z.exp(TRACE_LEN as u64));
    let got = quotient.iter().rev().fold(c(Q::ZERO), |v, &q| v * x + q);
    acc.equal(got, "OOD composition");
    Ok(())
}
fn exp7(x: Ext<'_>) -> Ext<'_> {
    let y = x * x;
    y * y * y * x
}
const P_ARK1_START: usize = 0; // 0..12   (period 8)
const P_ARK2_START: usize = 12; // 12..24  (period 8)
const P_HASH_ROUND: usize = 24; // period 1024
const P_SLOT_START: usize = 25; // period 1024
const P_CAP0_MASKED: usize = 26; // period 1024
const P_CONST_HOLD: usize = 27; // period 1024
const P_PREV_TO_LO: usize = 28; // period 1024
const P_PREV_TO_HI: usize = 29; // period 1024
const P_LA_SET: usize = 30; // period 1024
const P_LA_HOLD: usize = 31; // period 1024
const P_LB_SET: usize = 32; // period 1024
const P_LB_HOLD: usize = 33; // period 1024
const P_LA_TO_LO: usize = 34; // period 1024
const P_LB_TO_LO: usize = 35; // period 1024
const P_SK0_TO_LO: usize = 36; // period 1024
const P_SK1_TO_LO: usize = 37; // period 1024
const P_ZERO_TO_HI: usize = 38; // period 1024
const P_ASSET_TO_HI: usize = 39; // period 1024
const P_IN0_TO_LO: usize = 40; // period 1024
const P_IN1_TO_LO: usize = 41; // period 1024
const P_OUT0_TO_LO: usize = 42; // period 1024
const P_OUT1_TO_LO: usize = 43; // period 1024
const P_ATT_TO_LO: usize = 44; // period 1024
const P_TC_TO_LO: usize = 45; // period 1024
const P_ANY_VAL_LO: usize = 46; // period 1024
const P_MERKLE_L0: usize = 47; // period 1024
const P_MERKLE_STEP: usize = 48; // period 1024
const P_ROOT0_CHK: usize = 49; // period 1024
const P_ROOT1_CHK: usize = 50; // period 1024
const P_BIT_ACTIVE: usize = 51; // period 1024
const P_BIT_START: usize = 52; // period 1024
const P_BIT_STEP: usize = 53; // period 1024
const P_BIT_END0: usize = 54; // period 1024
const P_BIT_END1: usize = 55; // period 1024
const P_BIT_END2: usize = 56; // period 1024
const P_BIT_END3: usize = 57; // period 1024
const P_ROW0: usize = 58; // period 1024
fn transition<'a>(
    b: &'a Builder,
    public: &ShieldedStarkPublicInputs,
    curr: &[Ext<'a>],
    next: &[Ext<'a>],
    p: &[Ext<'a>],
    result: &mut [Ext<'a>],
) {
    let zero = Ext::constant(b, Q::ZERO);
    let mut idx = 0;

    // 1. Rescue-Prime Rp64_256 round transition (12 constraints)
    //    Forward half:  mid = MDS(curr[0..12]^7) + ark1
    //    Backward half: back = (INV_MDS(next[0..12] - ark2))^7
    //    Constraint:    p_hash_round * (mid[i] - back[i]) == 0
    let mut s7 = [zero; 12];
    let mut shifted_next = [zero; 12];
    for i in 0..12 {
        s7[i] = exp7(curr[COL_HASH + i]);
        shifted_next[i] = next[COL_HASH + i] - p[P_ARK2_START + i];
    }
    let p_round = p[P_HASH_ROUND];
    for i in 0..12 {
        let mut fwd = p[P_ARK1_START + i];
        let mut inv = zero;
        for j in 0..12 {
            fwd += Ext::constant(b, Rp64_256::MDS[i][j]) * s7[j];
            inv += Ext::constant(b, Rp64_256::INV_MDS[i][j]) * shifted_next[j];
        }
        result[idx] = p_round * (fwd - exp7(inv));
        idx += 1;
    }

    // 2. Slot capacity initialization (4 constraints)
    let p_start = p[P_SLOT_START];
    result[idx] = p_start * curr[COL_HASH] - p[P_CAP0_MASKED];
    idx += 1;
    for k in 1..4 {
        result[idx] = p_start * curr[COL_HASH + k];
        idx += 1;
    }

    // 3. Constant carry registers hold across 0..ACTIVE_ROWS (36 constraints)
    let p_hold = p[P_CONST_HOLD];
    for &col in &CONST_COLS {
        result[idx] = p_hold * (next[col] - curr[col]);
        idx += 1;
    }

    // 4. Cross-slot wiring (13 × 4 = 52 constraints)
    for k in 0..4 {
        result[idx] = p[P_PREV_TO_LO] * (next[COL_HASH + 4 + k] - curr[COL_HASH + 4 + k]);
        idx += 1;
    }
    for k in 0..4 {
        result[idx] = p[P_PREV_TO_HI] * (next[COL_HASH + 8 + k] - curr[COL_HASH + 4 + k]);
        idx += 1;
    }
    for k in 0..4 {
        result[idx] = p[P_LA_SET] * (curr[COL_LATCH_A + k] - curr[COL_HASH + 4 + k]);
        idx += 1;
    }
    for k in 0..4 {
        result[idx] = p[P_LA_HOLD] * (next[COL_LATCH_A + k] - curr[COL_LATCH_A + k]);
        idx += 1;
    }
    for k in 0..4 {
        result[idx] = p[P_LB_SET] * (curr[COL_LATCH_B + k] - curr[COL_HASH + 4 + k]);
        idx += 1;
    }
    for k in 0..4 {
        result[idx] = p[P_LB_HOLD] * (next[COL_LATCH_B + k] - curr[COL_LATCH_B + k]);
        idx += 1;
    }
    for k in 0..4 {
        result[idx] = p[P_LA_TO_LO] * (curr[COL_HASH + 4 + k] - curr[COL_LATCH_A + k]);
        idx += 1;
    }
    for k in 0..4 {
        result[idx] = p[P_LB_TO_LO] * (curr[COL_HASH + 4 + k] - curr[COL_LATCH_B + k]);
        idx += 1;
    }
    for k in 0..4 {
        result[idx] = p[P_SK0_TO_LO] * (curr[COL_HASH + 4 + k] - curr[COL_SK0 + k]);
        idx += 1;
    }
    for k in 0..4 {
        result[idx] = p[P_SK1_TO_LO] * (curr[COL_HASH + 4 + k] - curr[COL_SK1 + k]);
        idx += 1;
    }
    for k in 0..4 {
        result[idx] = p[P_ZERO_TO_HI] * curr[COL_HASH + 8 + k];
        idx += 1;
    }
    for k in 0..4 {
        result[idx] =
            p[P_ASSET_TO_HI] * (curr[COL_HASH + 8 + k] - Ext::constant(b, public.asset_id[k]));
        idx += 1;
    }
    for k in 0..4 {
        let expected = p[P_IN0_TO_LO] * curr[COL_IN0_L + k]
            + p[P_IN1_TO_LO] * curr[COL_IN1_L + k]
            + p[P_OUT0_TO_LO] * curr[COL_OUT0_L + k]
            + p[P_OUT1_TO_LO] * curr[COL_OUT1_L + k]
            + p[P_ATT_TO_LO] * curr[COL_ATT_L + k]
            + p[P_TC_TO_LO] * Ext::constant(b, public.target_contract[k]);
        result[idx] = p[P_ANY_VAL_LO] * curr[COL_HASH + 4 + k] - expected;
        idx += 1;
    }

    // 5. Merkle level 0 (rows 48, 256): latch_a + msib swapped by mdir (9 constraints)
    let d0 = curr[COL_MDIR];
    let one = Ext::constant(b, Q::ONE);
    result[idx] = p[P_MERKLE_L0] * d0 * (d0 - one);
    idx += 1;
    for k in 0..4 {
        let lo = (one - d0) * curr[COL_LATCH_A + k] + d0 * curr[COL_MSIB + k];
        result[idx] = p[P_MERKLE_L0] * (curr[COL_HASH + 4 + k] - lo);
        idx += 1;
    }
    for k in 0..4 {
        let hi = d0 * curr[COL_LATCH_A + k] + (one - d0) * curr[COL_MSIB + k];
        result[idx] = p[P_MERKLE_L0] * (curr[COL_HASH + 8 + k] - hi);
        idx += 1;
    }

    // 6. Merkle steps 1..19 (rows 55..199 & 263..407): prev_out + next_msib swapped by next_mdir (9 constraints)
    let dn = next[COL_MDIR];
    result[idx] = p[P_MERKLE_STEP] * dn * (dn - one);
    idx += 1;
    for k in 0..4 {
        let lo = (one - dn) * curr[COL_HASH + 4 + k] + dn * next[COL_MSIB + k];
        result[idx] = p[P_MERKLE_STEP] * (next[COL_HASH + 4 + k] - lo);
        idx += 1;
    }
    for k in 0..4 {
        let hi = dn * curr[COL_HASH + 4 + k] + (one - dn) * next[COL_MSIB + k];
        result[idx] = p[P_MERKLE_STEP] * (next[COL_HASH + 8 + k] - hi);
        idx += 1;
    }

    // 7. Active-gated Merkle root check at rows 207 & 415 (4 constraints)
    let root_gate = p[P_ROOT0_CHK] * curr[COL_ACT0] + p[P_ROOT1_CHK] * curr[COL_ACT1];
    for k in 0..4 {
        result[idx] =
            root_gate * (curr[COL_HASH + 4 + k] - Ext::constant(b, public.anchor_root[k]));
        idx += 1;
    }

    // 8. 128-bit range proof for 5 private u128 values (20 constraints)
    let val_base_cols = [COL_IN0_L, COL_IN1_L, COL_OUT0_L, COL_OUT1_L, COL_ATT_L];
    let two = Ext::constant(b, 2u32);
    // 8a. bit * (bit - 1) == 0 on rows 0..128 (5 constraints, degree 2)
    for v in 0..5 {
        let b = curr[COL_BITS + v * 2];
        result[idx] = p[P_BIT_ACTIVE] * b * (b - one);
        idx += 1;
    }
    // 8b. acc == bit at limb start rows 0, 32, 64, 96 (5 constraints, degree 1)
    for v in 0..5 {
        let b = curr[COL_BITS + v * 2];
        let acc = curr[COL_BITS + v * 2 + 1];
        result[idx] = p[P_BIT_START] * (acc - b);
        idx += 1;
    }
    // 8c. next_acc == 2 * curr_acc + next_bit on step rows (5 constraints, degree 1)
    for v in 0..5 {
        let next_b = next[COL_BITS + v * 2];
        let curr_acc = curr[COL_BITS + v * 2 + 1];
        let next_acc = next[COL_BITS + v * 2 + 1];
        result[idx] = p[P_BIT_STEP] * (next_acc - two * curr_acc - next_b);
        idx += 1;
    }
    // 8d. acc == val_l[k] at limb end rows 31, 63, 95, 127 (5 constraints, degree 1)
    for v in 0..5 {
        let acc = curr[COL_BITS + v * 2 + 1];
        let vc = val_base_cols[v];
        result[idx] = p[P_BIT_END0] * (acc - curr[vc])
            + p[P_BIT_END1] * (acc - curr[vc + 1])
            + p[P_BIT_END2] * (acc - curr[vc + 2])
            + p[P_BIT_END3] * (acc - curr[vc + 3]);
        idx += 1;
    }

    // 9. Row-0 booleanity, inactive-input zeroing, carry bounds & exact 128-bit conservation (20 constraints)
    let r0 = p[P_ROW0];
    let a0 = curr[COL_ACT0];
    let a1 = curr[COL_ACT1];
    result[idx] = r0 * a0 * (a0 - one);
    idx += 1;
    result[idx] = r0 * a1 * (a1 - one);
    idx += 1;
    for k in 0..4 {
        result[idx] = r0 * (one - a0) * curr[COL_IN0_L + k];
        idx += 1;
    }
    for k in 0..4 {
        result[idx] = r0 * (one - a1) * curr[COL_IN1_L + k];
        idx += 1;
    }
    for j in 0..3 {
        let ci = curr[COL_CIN + j];
        result[idx] = r0 * ci * (ci - one);
        idx += 1;
    }
    let three = Ext::constant(b, 3u32);
    for j in 0..3 {
        let co = curr[COL_COUT + j];
        result[idx] = r0 * co * (co - one) * (co - two) * (co - three);
        idx += 1;
    }
    let two32 = Ext::constant(b, BaseElement::new(1u64 << 32));
    for k in 0..4 {
        let cin_prev = if k == 0 { zero } else { curr[COL_CIN + k - 1] };
        let cin_curr = if k < 3 { curr[COL_CIN + k] } else { zero };
        let cout_prev = if k == 0 { zero } else { curr[COL_COUT + k - 1] };
        let cout_curr = if k < 3 { curr[COL_COUT + k] } else { zero };

        let lhs = curr[COL_OUT0_L + k]
            + curr[COL_OUT1_L + k]
            + Ext::constant(b, public.fee_limbs[k])
            + curr[COL_ATT_L + k]
            + cout_prev
            + two32 * cin_curr;
        let rhs = curr[COL_IN0_L + k] + curr[COL_IN1_L + k] + cin_prev + two32 * cout_curr;
        result[idx] = r0 * (lhs - rhs);
        idx += 1;
    }

    assert_eq!(idx, result.len());
}
