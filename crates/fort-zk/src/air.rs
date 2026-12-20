//! Algebraic Intermediate Representation (AIR) for Fortitude v0.3.0 Post-Quantum Shielded Transactions.
//!
//! Proves in zero knowledge (with statistical ZK blinding in rows `489..1023`):
//! 1. **Note Membership:** Every active spent input note opens along a depth-20 Rescue-Prime
//!    (`Rp64_256`) Merkle path to the public `anchor_root`.
//! 2. **Spend Ownership & Nullifier Integrity:** Knowledge of `spend_key` deriving `spend_pk`,
//!    `stealth_pk_hash`, `note_commitment`, and deterministic unlinkable `nullifier`.
//! 3. **Output Commitment Openings & 128-bit Range Proofs:** Every private `u128` value
//!    (`in0`, `in1`, `out0`, `out1`, `attached`) is bit-decomposed into 128 boolean bits,
//!    mathematically preventing field wrap-around or inflation.
//! 4. **Exact Integer Value Conservation:** `in0 + in1 == out0 + out1 + fee + attached` over `Z >= 0`
//!    via four 32-bit limbs with range-constrained carries.
//! 5. **Unforgeable Anonymous `caller_tag`:** `caller_tag = RpHash(sk0, RpHash(target_contract, tag_salt))`
//!    so contract invocations never expose any `fort1...` address and cannot spoof another user's tag.
//! 6. **Full Public-Input Binding:** All transaction fields (`ShieldedPublicInputs::digest()`) are
//!    bound into `StarkPublicInputs::to_elements()` (Fiat-Shamir transcript).

use crate::hash::{
    Felt4, CAP_CALLER_TAG, CAP_CALLER_TAG_CTX, CAP_MERKLE_NODE, CAP_NOTE_BODY,
    CAP_NOTE_COMMITMENT, CAP_NOTE_OWNER_BLIND, CAP_NULLIFIER, CAP_SPEND_PK, CAP_STEALTH_PK,
    CAP_VALUE_COMMITMENT, SHIELDED_TREE_DEPTH,
};
use winterfell::crypto::hashers::Rp64_256;
use winterfell::math::fields::f64::BaseElement;
use winterfell::math::{FieldElement, ToElements};
use winterfell::{
    Air, AirContext, Assertion, EvaluationFrame, ProofOptions, TraceInfo,
    TransitionConstraintDegree,
};

pub const TRACE_LEN: usize = 1024;
pub const TRACE_WIDTH: usize = 71;
pub const ACTIVE_SLOTS: usize = 61;
pub const ACTIVE_ROWS: usize = ACTIVE_SLOTS * 8; // 488 active rows; rows 488..1023 are ZK blinding!

// Trace column layout (71 columns total)
pub const COL_HASH: usize = 0; // 0..12  : Rescue-Prime Rp64_256 12-element state
pub const COL_SK0: usize = 12; // 12..16 : Input 0 spend_key (constant 0..488)
pub const COL_SK1: usize = 16; // 16..20 : Input 1 spend_key (constant 0..488)
pub const COL_LATCH_A: usize = 20; // 20..24 : Latched digest A (stealth / cm)
pub const COL_LATCH_B: usize = 24; // 24..28 : Latched digest B (body)
pub const COL_ACT0: usize = 28; // 28     : Input 0 active flag (0 or 1, constant)
pub const COL_ACT1: usize = 29; // 29     : Input 1 active flag (0 or 1, constant)
pub const COL_IN0_L: usize = 30; // 30..34 : Input 0 value 4×u32 limbs (constant)
pub const COL_IN1_L: usize = 34; // 34..38 : Input 1 value 4×u32 limbs (constant)
pub const COL_OUT0_L: usize = 38; // 38..42 : Output 0 value 4×u32 limbs (constant)
pub const COL_OUT1_L: usize = 42; // 42..46 : Output 1 value 4×u32 limbs (constant)
pub const COL_ATT_L: usize = 46; // 46..50 : Attached contract value 4×u32 limbs (constant)
pub const COL_CIN: usize = 50; // 50..53 : 3 input-sum carries in {0, 1} (constant)
pub const COL_COUT: usize = 53; // 53..56 : 3 output-sum carries in {0, 1, 2, 3} (constant)
pub const COL_BITS: usize = 56; // 56..66 : 5 × (bit, acc) pairs for 128-bit range checks
pub const COL_MDIR: usize = 66; // 66     : Merkle path direction bit (0 or 1)
pub const COL_MSIB: usize = 67; // 67..71 : Merkle path sibling digest (4 felts)

// Slot indices (61 slots, 8 rows per slot -> rows 0..488)
pub const SLOT_IN0_SPK: usize = 0;
pub const SLOT_IN0_STEALTH: usize = 1;
pub const SLOT_IN0_BODY: usize = 2;
pub const SLOT_IN0_OB: usize = 3;
pub const SLOT_IN0_CM: usize = 4;
pub const SLOT_IN0_NF: usize = 5;
pub const SLOT_IN0_MERKLE_START: usize = 6; // 6..26 (20 slots)

pub const SLOT_IN1_SPK: usize = 26;
pub const SLOT_IN1_STEALTH: usize = 27;
pub const SLOT_IN1_BODY: usize = 28;
pub const SLOT_IN1_OB: usize = 29;
pub const SLOT_IN1_CM: usize = 30;
pub const SLOT_IN1_NF: usize = 31;
pub const SLOT_IN1_MERKLE_START: usize = 32; // 32..52 (20 slots)

pub const SLOT_OUT0_BODY: usize = 52;
pub const SLOT_OUT0_OB: usize = 53;
pub const SLOT_OUT0_CM: usize = 54;

pub const SLOT_OUT1_BODY: usize = 55;
pub const SLOT_OUT1_OB: usize = 56;
pub const SLOT_OUT1_CM: usize = 57;

pub const SLOT_VAL_CM: usize = 58;
pub const SLOT_TAG_CTX: usize = 59;
pub const SLOT_CALLER_TAG: usize = 60;

// Periodic column indices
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

/// Public inputs committed into the STARK verifier & Fiat-Shamir transcript.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShieldedStarkPublicInputs {
    pub anchor_root: Felt4,
    pub nullifiers: [Felt4; 2],
    pub output_commitments: [Felt4; 2],
    pub attached_value_commitment: Felt4,
    pub fee_limbs: Felt4,
    pub asset_id: Felt4,
    pub target_contract: Felt4,
    pub caller_tag: Felt4,
    pub has_disclosed_value: bool,
    pub disclosed_limbs: Felt4,
    /// Full cryptographic digest of `ShieldedPublicInputs` (chain_id, genesis_hash,
    /// encrypted_notes_hash, gas_limit, gas_price, access_list_hash, deploy_salt, payload_hash).
    pub pub_inputs_digest: Felt4,
}

impl ToElements<BaseElement> for ShieldedStarkPublicInputs {
    fn to_elements(&self) -> Vec<BaseElement> {
        let mut out = Vec::with_capacity(49);
        out.extend_from_slice(&self.anchor_root);
        out.extend_from_slice(&self.nullifiers[0]);
        out.extend_from_slice(&self.nullifiers[1]);
        out.extend_from_slice(&self.output_commitments[0]);
        out.extend_from_slice(&self.output_commitments[1]);
        out.extend_from_slice(&self.attached_value_commitment);
        out.extend_from_slice(&self.fee_limbs);
        out.extend_from_slice(&self.asset_id);
        out.extend_from_slice(&self.target_contract);
        out.extend_from_slice(&self.caller_tag);
        out.push(if self.has_disclosed_value {
            BaseElement::ONE
        } else {
            BaseElement::ZERO
        });
        out.extend_from_slice(&self.disclosed_limbs);
        out.extend_from_slice(&self.pub_inputs_digest);
        out
    }
}

pub struct ShieldedTxAir {
    context: AirContext<BaseElement>,
    pub_inputs: ShieldedStarkPublicInputs,
}

/// Returns the canonical Rescue-Prime capacity domain tag `cap0` for each slot `0..61`.
pub fn slot_cap0(slot: usize) -> u64 {
    match slot {
        SLOT_IN0_SPK | SLOT_IN1_SPK => CAP_SPEND_PK,
        SLOT_IN0_STEALTH | SLOT_IN1_STEALTH => CAP_STEALTH_PK,
        SLOT_IN0_BODY | SLOT_IN1_BODY | SLOT_OUT0_BODY | SLOT_OUT1_BODY => CAP_NOTE_BODY,
        SLOT_IN0_OB | SLOT_IN1_OB | SLOT_OUT0_OB | SLOT_OUT1_OB => CAP_NOTE_OWNER_BLIND,
        SLOT_IN0_CM | SLOT_IN1_CM | SLOT_OUT0_CM | SLOT_OUT1_CM => CAP_NOTE_COMMITMENT,
        SLOT_IN0_NF | SLOT_IN1_NF => CAP_NULLIFIER,
        s if (SLOT_IN0_MERKLE_START..SLOT_IN0_MERKLE_START + SHIELDED_TREE_DEPTH).contains(&s) => {
            CAP_MERKLE_NODE
        }
        s if (SLOT_IN1_MERKLE_START..SLOT_IN1_MERKLE_START + SHIELDED_TREE_DEPTH).contains(&s) => {
            CAP_MERKLE_NODE
        }
        SLOT_VAL_CM => CAP_VALUE_COMMITMENT,
        SLOT_TAG_CTX => CAP_CALLER_TAG_CTX,
        SLOT_CALLER_TAG => CAP_CALLER_TAG,
        _ => 0,
    }
}

/// Constant carry columns held identical across rows `0..ACTIVE_ROWS`.
pub const CONST_COLS: [usize; 36] = [
    12, 13, 14, 15, // sk0
    16, 17, 18, 19, // sk1
    28, 29, // active0, active1
    30, 31, 32, 33, // in0_l
    34, 35, 36, 37, // in1_l
    38, 39, 40, 41, // out0_l
    42, 43, 44, 45, // out1_l
    46, 47, 48, 49, // att_l
    50, 51, 52, // c_in
    53, 54, 55, // c_out
];

impl Air for ShieldedTxAir {
    type BaseField = BaseElement;
    type PublicInputs = ShieldedStarkPublicInputs;

    fn new(
        trace_info: TraceInfo,
        pub_inputs: ShieldedStarkPublicInputs,
        options: ProofOptions,
    ) -> Self {
        assert_eq!(TRACE_WIDTH, trace_info.width());
        assert_eq!(TRACE_LEN, trace_info.length());

        let mut degrees = Vec::with_capacity(165);
        // 1. Rescue-Prime rounds: 12 constraints, degree 7 × period 1024
        for _ in 0..12 {
            degrees.push(TransitionConstraintDegree::with_cycles(7, vec![TRACE_LEN]));
        }
        // 2. Slot capacity initialization: 4 constraints, degree 1 × period 1024
        for _ in 0..4 {
            degrees.push(TransitionConstraintDegree::with_cycles(1, vec![TRACE_LEN]));
        }
        // 3. Constant carry registers hold: 36 constraints, degree 1 × period 1024
        for _ in 0..CONST_COLS.len() {
            degrees.push(TransitionConstraintDegree::with_cycles(1, vec![TRACE_LEN]));
        }
        // 4. Cross-slot wiring (13 groups × 4 cols = 52 constraints), degree 1 × period 1024
        //    groups: prev->lo, prev->hi, la_set, la_hold, lb_set, lb_hold, la->lo, lb->lo,
        //            sk0->lo, sk1->lo, zero->hi, asset->hi, val/tc->lo
        for _ in 0..(13 * 4) {
            degrees.push(TransitionConstraintDegree::with_cycles(1, vec![TRACE_LEN]));
        }
        // 5. Merkle level 0 (rows 48, 256): 1 boolean + 8 swap constraints, degree 2 × period 1024
        for _ in 0..9 {
            degrees.push(TransitionConstraintDegree::with_cycles(2, vec![TRACE_LEN]));
        }
        // 6. Merkle steps 1..19: 1 boolean + 8 swap constraints, degree 2 × period 1024
        for _ in 0..9 {
            degrees.push(TransitionConstraintDegree::with_cycles(2, vec![TRACE_LEN]));
        }
        // 7. Active-gated Merkle root checks (rows 207 & 415): 4 constraints, degree 2 × period 1024
        for _ in 0..4 {
            degrees.push(TransitionConstraintDegree::with_cycles(2, vec![TRACE_LEN]));
        }
        // 8. 128-bit range proof for 5 values:
        //    - 5 boolean bit constraints (degree 2 × period 1024)
        //    - 5 start constraints (degree 1 × period 1024)
        //    - 5 step constraints (degree 1 × period 1024)
        //    - 5 limb-end match constraints (degree 1 × period 1024)
        for _ in 0..5 {
            degrees.push(TransitionConstraintDegree::with_cycles(2, vec![TRACE_LEN]));
        }
        for _ in 0..15 {
            degrees.push(TransitionConstraintDegree::with_cycles(1, vec![TRACE_LEN]));
        }
        // 9. Row-0 conservation & validity constraints:
        //    - active0, active1 boolean (2 × degree 2)
        //    - (1 - active0)*in0_l[0..4], (1 - active1)*in1_l[0..4] (8 × degree 2)
        //    - c_in[0..3] boolean (3 × degree 2)
        //    - c_out[0..3] in {0,1,2,3} (3 × degree 4)
        //    - 4 exact limb conservation equations (4 × degree 1)
        for _ in 0..13 {
            degrees.push(TransitionConstraintDegree::with_cycles(2, vec![TRACE_LEN]));
        }
        for _ in 0..3 {
            degrees.push(TransitionConstraintDegree::with_cycles(4, vec![TRACE_LEN]));
        }
        for _ in 0..4 {
            degrees.push(TransitionConstraintDegree::with_cycles(1, vec![TRACE_LEN]));
        }

        // Assertions:
        // 6 digests × 4 felts = 24 assertions (nf0, nf1, out0_cm, out1_cm, val_cm, caller_tag)
        // + optional 4 disclosed_value limb assertions when `has_disclosed_value` is true.
        let num_assertions = 24 + if pub_inputs.has_disclosed_value { 4 } else { 0 };

        let context = AirContext::new(trace_info, degrees, num_assertions, options);
        Self {
            context,
            pub_inputs,
        }
    }

    fn context(&self) -> &AirContext<BaseElement> {
        &self.context
    }

    fn get_periodic_column_values(&self) -> Vec<Vec<BaseElement>> {
        let mut cols: Vec<Vec<BaseElement>> = Vec::with_capacity(59);

        // 0..12: ARK1 (period 8)
        for lane in 0..12 {
            let mut v = vec![BaseElement::ZERO; 8];
            for r in 0..Rp64_256::NUM_ROUNDS {
                v[r] = Rp64_256::ARK1[r][lane];
            }
            cols.push(v);
        }
        // 12..24: ARK2 (period 8)
        for lane in 0..12 {
            let mut v = vec![BaseElement::ZERO; 8];
            for r in 0..Rp64_256::NUM_ROUNDS {
                v[r] = Rp64_256::ARK2[r][lane];
            }
            cols.push(v);
        }

        let mk = |pred: &dyn Fn(usize) -> BaseElement| -> Vec<BaseElement> {
            (0..TRACE_LEN).map(pred).collect()
        };
        let one_if = |b: bool| {
            if b {
                BaseElement::ONE
            } else {
                BaseElement::ZERO
            }
        };

        // 24: P_HASH_ROUND (rows 8*s + r for s in 0..61, r in 0..7)
        cols.push(mk(&|row| one_if(row < ACTIVE_ROWS && (row % 8) < 7)));
        // 25: P_SLOT_START (rows 8*s for s in 0..61)
        cols.push(mk(&|row| one_if(row < ACTIVE_ROWS && (row % 8) == 0)));
        // 26: P_CAP0_MASKED
        cols.push(mk(&|row| {
            if row < ACTIVE_ROWS && (row % 8) == 0 {
                BaseElement::new(slot_cap0(row / 8))
            } else {
                BaseElement::ZERO
            }
        }));
        // 27: P_CONST_HOLD (rows 0..ACTIVE_ROWS - 1)
        cols.push(mk(&|row| one_if(row + 1 < ACTIVE_ROWS)));
        // 28: P_PREV_TO_LO (end of slots 0, 26 -> rows 7, 215)
        cols.push(mk(&|row| {
            one_if(row == SLOT_IN0_SPK * 8 + 7 || row == SLOT_IN1_SPK * 8 + 7)
        }));
        // 29: P_PREV_TO_HI (end of slots 3, 4, 29, 30, 53, 56, 59)
        cols.push(mk(&|row| {
            one_if(matches!(
                row,
                31 | 39 | 239 | 247 | 431 | 455 | 479
            ))
        }));
        // 30: P_LA_SET (end of slots 1, 4, 27, 30 -> rows 15, 39, 223, 247)
        cols.push(mk(&|row| one_if(matches!(row, 15 | 39 | 223 | 247))));
        // 31: P_LA_HOLD (15..24, 39..48, 223..232, 247..256)
        cols.push(mk(&|row| {
            one_if(
                (15..24).contains(&row)
                    || (39..48).contains(&row)
                    || (223..232).contains(&row)
                    || (247..256).contains(&row),
            )
        }));
        // 32: P_LB_SET (end of slots 2, 28, 52, 55 -> rows 23, 231, 423, 447)
        cols.push(mk(&|row| one_if(matches!(row, 23 | 231 | 423 | 447))));
        // 33: P_LB_HOLD (23..32, 231..240, 423..432, 447..456)
        cols.push(mk(&|row| {
            one_if(
                (23..32).contains(&row)
                    || (231..240).contains(&row)
                    || (423..432).contains(&row)
                    || (447..456).contains(&row),
            )
        }));
        // 34: P_LA_TO_LO (slots 3, 29 -> rows 24, 232)
        cols.push(mk(&|row| one_if(row == 24 || row == 232)));
        // 35: P_LB_TO_LO (slots 4, 30, 54, 57 -> rows 32, 240, 432, 456)
        cols.push(mk(&|row| one_if(matches!(row, 32 | 240 | 432 | 456))));
        // 36: P_SK0_TO_LO (slots 0, 5, 60 -> rows 0, 40, 480)
        cols.push(mk(&|row| one_if(matches!(row, 0 | 40 | 480))));
        // 37: P_SK1_TO_LO (slots 26, 31 -> rows 208, 248)
        cols.push(mk(&|row| one_if(row == 208 || row == 248)));
        // 38: P_ZERO_TO_HI (slots 0, 26 -> rows 0, 208)
        cols.push(mk(&|row| one_if(row == 0 || row == 208)));
        // 39: P_ASSET_TO_HI (slots 2, 28, 52, 55 -> rows 16, 224, 416, 440)
        cols.push(mk(&|row| one_if(matches!(row, 16 | 224 | 416 | 440))));
        // 40..46: value / target_contract -> lo selectors
        cols.push(mk(&|row| one_if(row == SLOT_IN0_BODY * 8))); // 40: row 16
        cols.push(mk(&|row| one_if(row == SLOT_IN1_BODY * 8))); // 41: row 224
        cols.push(mk(&|row| one_if(row == SLOT_OUT0_BODY * 8))); // 42: row 416
        cols.push(mk(&|row| one_if(row == SLOT_OUT1_BODY * 8))); // 43: row 440
        cols.push(mk(&|row| one_if(row == SLOT_VAL_CM * 8))); // 44: row 464
        cols.push(mk(&|row| one_if(row == SLOT_TAG_CTX * 8))); // 45: row 472
        cols.push(mk(&|row| {
            one_if(matches!(row, 16 | 224 | 416 | 440 | 464 | 472))
        })); // 46: P_ANY_VAL_LO
        // 47: P_MERKLE_L0 (slots 6, 32 -> rows 48, 256)
        cols.push(mk(&|row| one_if(row == 48 || row == 256)));
        // 48: P_MERKLE_STEP (end of slots 6..25 -> rows 55,63..199 and slots 32..51 -> rows 263,271..407)
        cols.push(mk(&|row| {
            let is_m0 = row >= 55 && row <= 199 && (row % 8) == 7;
            let is_m1 = row >= 263 && row <= 407 && (row % 8) == 7;
            one_if(is_m0 || is_m1)
        }));
        // 49: P_ROOT0_CHK (end of slot 25 -> row 207)
        cols.push(mk(&|row| one_if(row == 207)));
        // 50: P_ROOT1_CHK (end of slot 51 -> row 415)
        cols.push(mk(&|row| one_if(row == 415)));
        // 51: P_BIT_ACTIVE (rows 0..128)
        cols.push(mk(&|row| one_if(row < 128)));
        // 52: P_BIT_START (rows 0, 32, 64, 96)
        cols.push(mk(&|row| one_if(matches!(row, 0 | 32 | 64 | 96))));
        // 53: P_BIT_STEP (rows 0..128 excluding 31, 63, 95, 127)
        cols.push(mk(&|row| {
            one_if(row < 128 && !matches!(row, 31 | 63 | 95 | 127))
        }));
        // 54..57: P_BIT_END0..3 (rows 31, 63, 95, 127)
        cols.push(mk(&|row| one_if(row == 31)));
        cols.push(mk(&|row| one_if(row == 63)));
        cols.push(mk(&|row| one_if(row == 95)));
        cols.push(mk(&|row| one_if(row == 127)));
        // 58: P_ROW0 (row 0)
        cols.push(mk(&|row| one_if(row == 0)));

        cols
    }

    fn evaluate_transition<E: FieldElement<BaseField = BaseElement>>(
        &self,
        frame: &EvaluationFrame<E>,
        p: &[E],
        result: &mut [E],
    ) {
        let curr = frame.current();
        let next = frame.next();
        let mut idx = 0;

        // 1. Rescue-Prime Rp64_256 round transition (12 constraints)
        //    Forward half:  mid = MDS(curr[0..12]^7) + ark1
        //    Backward half: back = (INV_MDS(next[0..12] - ark2))^7
        //    Constraint:    p_hash_round * (mid[i] - back[i]) == 0
        let mut s7 = [E::ZERO; 12];
        let mut shifted_next = [E::ZERO; 12];
        for i in 0..12 {
            s7[i] = exp7(curr[COL_HASH + i]);
            shifted_next[i] = next[COL_HASH + i] - p[P_ARK2_START + i];
        }
        let p_round = p[P_HASH_ROUND];
        for i in 0..12 {
            let mut fwd = p[P_ARK1_START + i];
            let mut inv = E::ZERO;
            for j in 0..12 {
                fwd += E::from(Rp64_256::MDS[i][j]) * s7[j];
                inv += E::from(Rp64_256::INV_MDS[i][j]) * shifted_next[j];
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
                p[P_ASSET_TO_HI] * (curr[COL_HASH + 8 + k] - E::from(self.pub_inputs.asset_id[k]));
            idx += 1;
        }
        for k in 0..4 {
            let expected = p[P_IN0_TO_LO] * curr[COL_IN0_L + k]
                + p[P_IN1_TO_LO] * curr[COL_IN1_L + k]
                + p[P_OUT0_TO_LO] * curr[COL_OUT0_L + k]
                + p[P_OUT1_TO_LO] * curr[COL_OUT1_L + k]
                + p[P_ATT_TO_LO] * curr[COL_ATT_L + k]
                + p[P_TC_TO_LO] * E::from(self.pub_inputs.target_contract[k]);
            result[idx] = p[P_ANY_VAL_LO] * curr[COL_HASH + 4 + k] - expected;
            idx += 1;
        }

        // 5. Merkle level 0 (rows 48, 256): latch_a + msib swapped by mdir (9 constraints)
        let d0 = curr[COL_MDIR];
        let one = E::ONE;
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
            result[idx] = root_gate * (curr[COL_HASH + 4 + k] - E::from(self.pub_inputs.anchor_root[k]));
            idx += 1;
        }

        // 8. 128-bit range proof for 5 private u128 values (20 constraints)
        let val_base_cols = [COL_IN0_L, COL_IN1_L, COL_OUT0_L, COL_OUT1_L, COL_ATT_L];
        let two = E::from(2u32);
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
        let three = E::from(3u32);
        for j in 0..3 {
            let co = curr[COL_COUT + j];
            result[idx] = r0 * co * (co - one) * (co - two) * (co - three);
            idx += 1;
        }
        let two32 = E::from(BaseElement::new(1u64 << 32));
        for k in 0..4 {
            let cin_prev = if k == 0 { E::ZERO } else { curr[COL_CIN + k - 1] };
            let cin_curr = if k < 3 { curr[COL_CIN + k] } else { E::ZERO };
            let cout_prev = if k == 0 { E::ZERO } else { curr[COL_COUT + k - 1] };
            let cout_curr = if k < 3 { curr[COL_COUT + k] } else { E::ZERO };

            let lhs = curr[COL_OUT0_L + k]
                + curr[COL_OUT1_L + k]
                + E::from(self.pub_inputs.fee_limbs[k])
                + curr[COL_ATT_L + k]
                + cout_prev
                + two32 * cin_curr;
            let rhs = curr[COL_IN0_L + k]
                + curr[COL_IN1_L + k]
                + cin_prev
                + two32 * cout_curr;
            result[idx] = r0 * (lhs - rhs);
            idx += 1;
        }

        debug_assert_eq!(idx, result.len());
    }

    fn get_assertions(&self) -> Vec<Assertion<BaseElement>> {
        let mut out = Vec::with_capacity(28);
        // Nullifier 0 at end of slot 5 (row 47)
        for k in 0..4 {
            out.push(Assertion::single(
                COL_HASH + 4 + k,
                SLOT_IN0_NF * 8 + 7,
                self.pub_inputs.nullifiers[0][k],
            ));
        }
        // Nullifier 1 at end of slot 31 (row 255)
        for k in 0..4 {
            out.push(Assertion::single(
                COL_HASH + 4 + k,
                SLOT_IN1_NF * 8 + 7,
                self.pub_inputs.nullifiers[1][k],
            ));
        }
        // Output 0 commitment at end of slot 54 (row 439)
        for k in 0..4 {
            out.push(Assertion::single(
                COL_HASH + 4 + k,
                SLOT_OUT0_CM * 8 + 7,
                self.pub_inputs.output_commitments[0][k],
            ));
        }
        // Output 1 commitment at end of slot 57 (row 463)
        for k in 0..4 {
            out.push(Assertion::single(
                COL_HASH + 4 + k,
                SLOT_OUT1_CM * 8 + 7,
                self.pub_inputs.output_commitments[1][k],
            ));
        }
        // Attached value commitment at end of slot 58 (row 471)
        for k in 0..4 {
            out.push(Assertion::single(
                COL_HASH + 4 + k,
                SLOT_VAL_CM * 8 + 7,
                self.pub_inputs.attached_value_commitment[k],
            ));
        }
        // Caller tag at end of slot 60 (row 487)
        for k in 0..4 {
            out.push(Assertion::single(
                COL_HASH + 4 + k,
                SLOT_CALLER_TAG * 8 + 7,
                self.pub_inputs.caller_tag[k],
            ));
        }
        // Optional disclosed attached value limbs at row 0
        if self.pub_inputs.has_disclosed_value {
            for k in 0..4 {
                out.push(Assertion::single(
                    COL_ATT_L + k,
                    0,
                    self.pub_inputs.disclosed_limbs[k],
                ));
            }
        }
        out
    }
}

#[inline(always)]
fn exp7<E: FieldElement>(x: E) -> E {
    let x2 = x * x;
    let x4 = x2 * x2;
    let x3 = x2 * x;
    x4 * x3
}
