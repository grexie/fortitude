//! Fortitude v0.3.0 Post-Quantum FRI ZK-STARK Prover & Verifier (Winterfell 0.13).

use crate::air::{
    slot_cap0, ShieldedStarkPublicInputs, ShieldedTxAir, ACTIVE_ROWS, COL_ACT0, COL_ACT1,
    COL_ATT_L, COL_BITS, COL_CIN, COL_COUT, COL_HASH, COL_IN0_L, COL_IN1_L, COL_LATCH_A,
    COL_LATCH_B, COL_MDIR, COL_MSIB, COL_OUT0_L, COL_OUT1_L, COL_SK0, COL_SK1, SLOT_CALLER_TAG,
    SLOT_IN0_BODY, SLOT_IN0_CM, SLOT_IN0_MERKLE_START, SLOT_IN0_NF, SLOT_IN0_OB, SLOT_IN0_SPK,
    SLOT_IN0_STEALTH, SLOT_IN1_BODY, SLOT_IN1_CM, SLOT_IN1_MERKLE_START, SLOT_IN1_NF, SLOT_IN1_OB,
    SLOT_IN1_SPK, SLOT_IN1_STEALTH, SLOT_OUT0_BODY, SLOT_OUT0_CM, SLOT_OUT0_OB, SLOT_OUT1_BODY,
    SLOT_OUT1_CM, SLOT_OUT1_OB, SLOT_TAG_CTX, SLOT_VAL_CM, TRACE_LEN, TRACE_WIDTH,
};
use crate::hash::{
    concat_felt4, merkle_hash_felts, rp_hash_8, u128_to_limbs, Felt4, CAP_CALLER_TAG,
    CAP_CALLER_TAG_CTX, CAP_NOTE_BODY, CAP_NOTE_COMMITMENT, CAP_NOTE_OWNER_BLIND, CAP_NULLIFIER,
    CAP_SPEND_PK, CAP_STEALTH_PK, CAP_VALUE_COMMITMENT, SHIELDED_TREE_DEPTH,
};
use winterfell::crypto::hashers::{Blake3_256, Rp64_256};
use winterfell::crypto::{DefaultRandomCoin, MerkleTree};
use winterfell::math::fields::f64::BaseElement;
use winterfell::math::FieldElement;
use winterfell::matrix::ColMatrix;
use winterfell::{
    AcceptableOptions, AuxRandElements, BatchingMethod, CompositionPoly, CompositionPolyTrace,
    ConstraintCompositionCoefficients, DefaultConstraintCommitment, DefaultConstraintEvaluator,
    DefaultTraceLde, FieldExtension, PartitionOptions, Proof, ProofOptions, Prover, StarkDomain,
    TraceInfo, TracePolyTable, TraceTable,
};

/// Minimum post-quantum conjectured security level (bits) enforced by every Fortitude verifier.
pub const MIN_CONJECTURED_SECURITY_BITS: u32 = 96;

/// Private witness for a single spent input note (never leaves the user's device).
#[derive(Debug, Clone)]
pub struct SpendInputWitness {
    /// `true` for a real note in `anchor_root`; `false` for a zero-value dummy padding slot.
    pub active: bool,
    pub spend_key: Felt4,
    pub stealth_tweak: Felt4,
    pub value: u128,
    pub blinding: Felt4,
    /// Depth-20 Merkle path: `(sibling_is_right, sibling_hash)`.
    /// Note: in AIR `dir = 0` means `sibling_is_right = true` (cur on left, sib on right),
    /// `dir = 1` means `sibling_is_right = false` (sib on left, cur on right).
    pub merkle_siblings: [(bool, Felt4); SHIELDED_TREE_DEPTH],
}

/// Private witness for a single newly created output note.
#[derive(Debug, Clone)]
pub struct OutputNoteWitness {
    pub value: u128,
    pub stealth_pk_hash: Felt4,
    pub blinding: Felt4,
}

/// Complete private witness for a 2-in / 2-out Fortitude shielded transaction STARK.
#[derive(Debug, Clone)]
pub struct ShieldedStarkWitness {
    pub inputs: [SpendInputWitness; 2],
    pub outputs: [OutputNoteWitness; 2],
    pub attached_value: u128,
    pub attached_value_blinding: Felt4,
    pub tag_salt: Felt4,
    /// 32 bytes of cryptographically random entropy used to blind tail rows `488..1024`
    /// for statistical Zero-Knowledge against FRI query openings.
    pub zk_blinding_seed: [u8; 32],
}

/// Returns canonical Winterfell `ProofOptions` targeting >= 100 bits of post-quantum FRI security:
/// - Goldilocks `f64` base field + Quadratic extension (128-bit challenge field)
/// - Blowup factor = `8` (matches Rescue-Prime degree-7 transition constraints)
/// - `36` FRI queries (`36 * log2(8) = 108` bits) + `12` bits PoW grinding -> >100-bit security
/// - Blake3-256 commitments (128-bit post-quantum collision resistance, zero trusted setup)
#[deprecated(
    note = "Legacy v0.4 Goldilocks Winterfell shielded STARK; use fort_zk::koala (v0.5.1 KoalaBear + Poseidon2 Plonky3) instead"
)]
pub fn default_proof_options() -> ProofOptions {
    ProofOptions::new(
        36, // num_queries
        8,  // blowup_factor
        12, // grinding_factor (fast ~5ms PoW, lifts security comfortably > 100 bits)
        FieldExtension::Quadratic,
        4,  // fri_folding_factor
        31, // fri_max_remainder_degree
        BatchingMethod::Linear,
        BatchingMethod::Linear,
    )
}

/// Computes exact 4-limb carries `(c_in, c_out)` for `in0 + in1 == out0 + out1 + fee + attached`.
fn compute_conservation_carries(
    in0: u128,
    in1: u128,
    out0: u128,
    out1: u128,
    fee: u128,
    attached: u128,
) -> Result<([u64; 3], [u64; 3]), String> {
    let total_in = in0
        .checked_add(in1)
        .ok_or_else(|| "total shielded inputs overflow u128".to_string())?;
    let total_out = out0
        .checked_add(out1)
        .and_then(|v| v.checked_add(fee))
        .and_then(|v| v.checked_add(attached))
        .ok_or_else(|| "total shielded outputs + fee + attached overflow u128".to_string())?;
    if total_in != total_out {
        return Err(format!(
            "shielded value conservation violated: inputs={total_in} != outputs+fee+attached={total_out}"
        ));
    }

    let in0_l = u128_to_limbs(in0);
    let in1_l = u128_to_limbs(in1);
    let out0_l = u128_to_limbs(out0);
    let out1_l = u128_to_limbs(out1);
    let fee_l = u128_to_limbs(fee);
    let att_l = u128_to_limbs(attached);

    let mut c_in = [0u64; 3];
    let mut c_out = [0u64; 3];
    let mut cin_prev = 0u64;
    let mut cout_prev = 0u64;
    for k in 0..3 {
        let s_in = in0_l[k].as_int() + in1_l[k].as_int() + cin_prev;
        let ci = s_in >> 32;
        let s_out =
            out0_l[k].as_int() + out1_l[k].as_int() + fee_l[k].as_int() + att_l[k].as_int() + cout_prev;
        let co = s_out >> 32;
        debug_assert_eq!(s_in & 0xFFFF_FFFF, s_out & 0xFFFF_FFFF);
        c_in[k] = ci;
        c_out[k] = co;
        cin_prev = ci;
        cout_prev = co;
    }
    Ok((c_in, c_out))
}

/// Fills one 8-row Rescue-Prime `Rp64_256` slot at `slot_idx` and returns the 4-felt digest at row `8*s + 7`.
fn fill_rp_slot(
    cols: &mut [Vec<BaseElement>],
    slot_idx: usize,
    lo: &Felt4,
    hi: &Felt4,
) -> Felt4 {
    let base_row = slot_idx * 8;
    let mut state = [BaseElement::ZERO; Rp64_256::STATE_WIDTH];
    state[0] = BaseElement::new(slot_cap0(slot_idx));
    state[4..8].copy_from_slice(lo);
    state[8..12].copy_from_slice(hi);

    for i in 0..12 {
        cols[COL_HASH + i][base_row] = state[i];
    }
    for r in 0..Rp64_256::NUM_ROUNDS {
        Rp64_256::apply_round(&mut state, r);
        for i in 0..12 {
            cols[COL_HASH + i][base_row + r + 1] = state[i];
        }
    }
    [state[4], state[5], state[6], state[7]]
}

/// Builds the full 71 × 1024 execution trace for a Fortitude shielded transaction STARK.
#[deprecated(
    note = "Legacy v0.4 Goldilocks Winterfell shielded STARK; use fort_zk::koala instead"
)]
pub fn build_shielded_trace(
    witness: &ShieldedStarkWitness,
    pub_inputs: &ShieldedStarkPublicInputs,
) -> Result<TraceTable<BaseElement>, String> {
    for (i, limb) in pub_inputs.fee_limbs.iter().enumerate() {
        if limb.as_int() > u32::MAX as u64 {
            return Err(format!("fee_limbs[{i}] exceeds u32::MAX"));
        }
    }
    for (i, limb) in pub_inputs.disclosed_limbs.iter().enumerate() {
        if limb.as_int() > u32::MAX as u64 {
            return Err(format!("disclosed_limbs[{i}] exceeds u32::MAX"));
        }
    }
    let in0_val = if witness.inputs[0].active {
        witness.inputs[0].value
    } else {
        if witness.inputs[0].value != 0 {
            return Err("inactive input 0 must have zero value".into());
        }
        0
    };
    let in1_val = if witness.inputs[1].active {
        witness.inputs[1].value
    } else {
        if witness.inputs[1].value != 0 {
            return Err("inactive input 1 must have zero value".into());
        }
        0
    };

    let fee_val = crate::hash::limbs_to_u128(&pub_inputs.fee_limbs);
    let (c_in, c_out) = compute_conservation_carries(
        in0_val,
        in1_val,
        witness.outputs[0].value,
        witness.outputs[1].value,
        fee_val,
        witness.attached_value,
    )?;

    if pub_inputs.has_disclosed_value {
        let disc = crate::hash::limbs_to_u128(&pub_inputs.disclosed_limbs);
        if disc != witness.attached_value {
            return Err("disclosed_value does not match attached_value witness".into());
        }
    }

    let mut cols: Vec<Vec<BaseElement>> = vec![vec![BaseElement::ZERO; TRACE_LEN]; TRACE_WIDTH];

    // 1. Populate constant carry registers across all active rows `0..ACTIVE_ROWS`
    let in0_l = u128_to_limbs(in0_val);
    let in1_l = u128_to_limbs(in1_val);
    let out0_l = u128_to_limbs(witness.outputs[0].value);
    let out1_l = u128_to_limbs(witness.outputs[1].value);
    let att_l = u128_to_limbs(witness.attached_value);
    let act0 = if witness.inputs[0].active {
        BaseElement::ONE
    } else {
        BaseElement::ZERO
    };
    let act1 = if witness.inputs[1].active {
        BaseElement::ONE
    } else {
        BaseElement::ZERO
    };

    for row in 0..ACTIVE_ROWS {
        for k in 0..4 {
            cols[COL_SK0 + k][row] = witness.inputs[0].spend_key[k];
            cols[COL_SK1 + k][row] = witness.inputs[1].spend_key[k];
            cols[COL_IN0_L + k][row] = in0_l[k];
            cols[COL_IN1_L + k][row] = in1_l[k];
            cols[COL_OUT0_L + k][row] = out0_l[k];
            cols[COL_OUT1_L + k][row] = out1_l[k];
            cols[COL_ATT_L + k][row] = att_l[k];
        }
        cols[COL_ACT0][row] = act0;
        cols[COL_ACT1][row] = act1;
        for j in 0..3 {
            cols[COL_CIN + j][row] = BaseElement::new(c_in[j]);
            cols[COL_COUT + j][row] = BaseElement::new(c_out[j]);
        }
    }

    // 2. Populate 128-bit bit-decomposition range proofs in rows `0..128` for all 5 private values
    let all_limbs = [in0_l, in1_l, out0_l, out1_l, att_l];
    for (v_idx, limbs) in all_limbs.iter().enumerate() {
        let bit_col = COL_BITS + v_idx * 2;
        let acc_col = COL_BITS + v_idx * 2 + 1;
        for (limb_idx, limb_el) in limbs.iter().enumerate() {
            let limb_u32 = limb_el.as_int() as u32;
            let mut acc = 0u64;
            for bit_pos in 0..32 {
                let row = limb_idx * 32 + bit_pos;
                let bit = ((limb_u32 >> (31 - bit_pos)) & 1) as u64;
                acc = (acc << 1) | bit;
                cols[bit_col][row] = BaseElement::new(bit);
                cols[acc_col][row] = BaseElement::new(acc);
            }
        }
    }

    // 3. Helper to populate one spent input's 26 Rescue-Prime slots (0..26 or 26..52)
    let mut fill_input_slots = |inp: &SpendInputWitness,
                                val_limbs: &Felt4,
                                spk_slot: usize,
                                stealth_slot: usize,
                                body_slot: usize,
                                ob_slot: usize,
                                cm_slot: usize,
                                nf_slot: usize,
                                merkle_start: usize,
                                expected_nf: &Felt4|
     -> Result<(), String> {
        let spk = fill_rp_slot(&mut cols, spk_slot, &inp.spend_key, &[BaseElement::ZERO; 4]);
        let stealth = fill_rp_slot(&mut cols, stealth_slot, &spk, &inp.stealth_tweak);
        // Latch stealth in latch_a from row (stealth_slot*8 + 7) through (ob_slot*8)
        for row in (stealth_slot * 8 + 7)..=(ob_slot * 8) {
            for k in 0..4 {
                cols[COL_LATCH_A + k][row] = stealth[k];
            }
        }
        let body = fill_rp_slot(&mut cols, body_slot, val_limbs, &pub_inputs.asset_id);
        // Latch body in latch_b from row (body_slot*8 + 7) through (cm_slot*8)
        for row in (body_slot * 8 + 7)..=(cm_slot * 8) {
            for k in 0..4 {
                cols[COL_LATCH_B + k][row] = body[k];
            }
        }
        let ob = fill_rp_slot(&mut cols, ob_slot, &stealth, &inp.blinding);
        let cm = fill_rp_slot(&mut cols, cm_slot, &body, &ob);
        // Latch cm in latch_a from row (cm_slot*8 + 7) through (merkle_start*8)
        for row in (cm_slot * 8 + 7)..=(merkle_start * 8) {
            for k in 0..4 {
                cols[COL_LATCH_A + k][row] = cm[k];
            }
        }
        let nf = fill_rp_slot(&mut cols, nf_slot, &inp.spend_key, &cm);
        if nf != *expected_nf {
            return Err("computed input nullifier does not match public input nullifier".into());
        }

        // 20 Merkle levels
        let mut cur = cm;
        for lvl in 0..SHIELDED_TREE_DEPTH {
            let slot = merkle_start + lvl;
            let row = slot * 8;
            let (sib_is_right, sib) = inp.merkle_siblings[lvl];
            let dir = if sib_is_right {
                BaseElement::ZERO
            } else {
                BaseElement::ONE
            };
            cols[COL_MDIR][row] = dir;
            for k in 0..4 {
                cols[COL_MSIB + k][row] = sib[k];
            }
            let (lo, hi) = if sib_is_right {
                (&cur, &sib)
            } else {
                (&sib, &cur)
            };
            cur = fill_rp_slot(&mut cols, slot, lo, hi);
        }
        if inp.active && cur != pub_inputs.anchor_root {
            return Err("active input Merkle root does not match public anchor_root".into());
        }
        Ok(())
    };

    fill_input_slots(
        &witness.inputs[0],
        &in0_l,
        SLOT_IN0_SPK,
        SLOT_IN0_STEALTH,
        SLOT_IN0_BODY,
        SLOT_IN0_OB,
        SLOT_IN0_CM,
        SLOT_IN0_NF,
        SLOT_IN0_MERKLE_START,
        &pub_inputs.nullifiers[0],
    )?;
    fill_input_slots(
        &witness.inputs[1],
        &in1_l,
        SLOT_IN1_SPK,
        SLOT_IN1_STEALTH,
        SLOT_IN1_BODY,
        SLOT_IN1_OB,
        SLOT_IN1_CM,
        SLOT_IN1_NF,
        SLOT_IN1_MERKLE_START,
        &pub_inputs.nullifiers[1],
    )?;

    // 4. Populate Output 0 & Output 1 slots (52..58)
    let mut fill_output_slots = |out: &OutputNoteWitness,
                                 val_limbs: &Felt4,
                                 body_slot: usize,
                                 ob_slot: usize,
                                 cm_slot: usize,
                                 expected_cm: &Felt4|
     -> Result<(), String> {
        let body = fill_rp_slot(&mut cols, body_slot, val_limbs, &pub_inputs.asset_id);
        for row in (body_slot * 8 + 7)..=(cm_slot * 8) {
            for k in 0..4 {
                cols[COL_LATCH_B + k][row] = body[k];
            }
        }
        let ob = fill_rp_slot(&mut cols, ob_slot, &out.stealth_pk_hash, &out.blinding);
        let cm = fill_rp_slot(&mut cols, cm_slot, &body, &ob);
        if cm != *expected_cm {
            return Err("computed output commitment does not match public output_commitment".into());
        }
        Ok(())
    };

    fill_output_slots(
        &witness.outputs[0],
        &out0_l,
        SLOT_OUT0_BODY,
        SLOT_OUT0_OB,
        SLOT_OUT0_CM,
        &pub_inputs.output_commitments[0],
    )?;
    fill_output_slots(
        &witness.outputs[1],
        &out1_l,
        SLOT_OUT1_BODY,
        SLOT_OUT1_OB,
        SLOT_OUT1_CM,
        &pub_inputs.output_commitments[1],
    )?;

    // 5. Attached value commitment (slot 58)
    let val_cm = fill_rp_slot(
        &mut cols,
        SLOT_VAL_CM,
        &att_l,
        &witness.attached_value_blinding,
    );
    if val_cm != pub_inputs.attached_value_commitment {
        return Err("computed attached value commitment does not match public input".into());
    }

    // 6. Caller tag ownership (slots 59..61)
    let tag_ctx = fill_rp_slot(
        &mut cols,
        SLOT_TAG_CTX,
        &pub_inputs.target_contract,
        &witness.tag_salt,
    );
    let caller_tag = fill_rp_slot(
        &mut cols,
        SLOT_CALLER_TAG,
        &witness.inputs[0].spend_key,
        &tag_ctx,
    );
    if caller_tag != pub_inputs.caller_tag {
        return Err("computed caller_tag does not match public input".into());
    }

    // 7. Fill ALL unused tail rows `ACTIVE_ROWS..TRACE_LEN` (536 rows >> 36 FRI queries!)
    //    with cryptographically unpredictable Rescue-Prime PRG elements seeded from
    //    `witness.zk_blinding_seed` so FRI query openings achieve statistical Zero-Knowledge!
    let mut prg_state = [BaseElement::ZERO; Rp64_256::STATE_WIDTH];
    let seed_felts = crate::hash::hash_bytes_to_felts(&witness.zk_blinding_seed);
    prg_state[0] = BaseElement::new(0x5A4B_424C_494E_44); // "ZKBLIND"
    prg_state[4..8].copy_from_slice(&seed_felts);
    let mut prg_idx = 8usize;
    let mut next_rand = || -> BaseElement {
        if prg_idx >= 8 {
            Rp64_256::apply_permutation(&mut prg_state);
            prg_idx = 0;
        }
        let val = prg_state[4 + prg_idx];
        prg_idx += 1;
        val
    };
    for col in cols.iter_mut() {
        for cell in col.iter_mut().skip(ACTIVE_ROWS) {
            *cell = next_rand();
        }
    }

    Ok(TraceTable::init(cols))
}

struct ShieldedStarkProver {
    options: ProofOptions,
    pub_inputs: ShieldedStarkPublicInputs,
}

impl Prover for ShieldedStarkProver {
    type BaseField = BaseElement;
    type Air = ShieldedTxAir;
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

    fn get_pub_inputs(&self, _trace: &Self::Trace) -> ShieldedStarkPublicInputs {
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

/// Generates a real post-quantum Winterfell FRI ZK-STARK proof serialized to canonical bytes.
#[deprecated(
    note = "Legacy v0.4 Goldilocks Winterfell shielded STARK; use fort_zk::koala::prove_koala_shielded_leaf instead"
)]
#[allow(deprecated)]
pub fn prove_shielded_stark(
    witness: &ShieldedStarkWitness,
    pub_inputs: &ShieldedStarkPublicInputs,
) -> Result<Vec<u8>, String> {
    let trace = build_shielded_trace(witness, pub_inputs)?;
    let prover = ShieldedStarkProver {
        options: default_proof_options(),
        pub_inputs: pub_inputs.clone(),
    };
    let proof = prover
        .prove(trace)
        .map_err(|e| format!("STARK proof generation failed: {e}"))?;
    Ok(proof.to_bytes())
}

/// Deterministically verifies a serialized post-quantum Winterfell FRI ZK-STARK proof against
/// `pub_inputs`, pinning `AcceptableOptions::OptionSet(vec![default_proof_options()])`.
#[deprecated(
    note = "Legacy v0.4 Goldilocks Winterfell shielded STARK; use fort_zk::koala::verify_koala_shielded_leaf instead"
)]
#[allow(deprecated)]
pub fn verify_shielded_stark(
    proof_bytes: &[u8],
    pub_inputs: &ShieldedStarkPublicInputs,
) -> Result<(), String> {
    if proof_bytes.is_empty() || proof_bytes.len() > 512 * 1024 {
        return Err(format!("invalid STARK proof byte length: {}", proof_bytes.len()));
    }
    for (i, limb) in pub_inputs.fee_limbs.iter().enumerate() {
        if limb.as_int() > u32::MAX as u64 {
            return Err(format!("fee_limbs[{i}] exceeds u32::MAX"));
        }
    }
    for (i, limb) in pub_inputs.disclosed_limbs.iter().enumerate() {
        if limb.as_int() > u32::MAX as u64 {
            return Err(format!("disclosed_limbs[{i}] exceeds u32::MAX"));
        }
    }
    // `[ZK-10]` Reject duplicate nullifiers in legacy ShieldedTxAir verifier too!
    if pub_inputs.nullifiers[0] == pub_inputs.nullifiers[1] {
        return Err("duplicate nullifiers within shielded transaction".into());
    }
    // `[ZK-02]` Strictly reject trailing bytes / non-canonical encodings before inspecting `fri_proof.num_partitions()`!
    let proof = Proof::from_bytes(proof_bytes)
        .map_err(|e| format!("malformed STARK proof bytes: {e}"))?;
    if proof.to_bytes() != proof_bytes {
        return Err("malformed STARK proof: trailing or non-canonical bytes rejected".into());
    }
    let ti = proof.trace_info();
    if ti.is_multi_segment()
        || ti.main_trace_width() != TRACE_WIDTH
        || ti.width() != TRACE_WIDTH
        || ti.length() != TRACE_LEN
        || !ti.meta().is_empty()
    {
        return Err(format!(
            "invalid ShieldedTxAir trace geometry: width={} (main={}), length={}, multi_segment={}, meta_len={}",
            ti.width(),
            ti.main_trace_width(),
            ti.length(),
            ti.is_multi_segment(),
            ti.meta().len()
        ));
    }
    if proof.context.field_modulus_bytes()
        != <BaseElement as winterfell::math::StarkField>::get_modulus_le_bytes()
    {
        return Err("invalid ShieldedTxAir proof field modulus".into());
    }
    if proof.num_unique_queries == 0 {
        return Err("invalid ShieldedTxAir proof: num_unique_queries == 0".into());
    }
    if proof.trace_queries.len() != 1 {
        return Err(format!(
            "invalid ShieldedTxAir proof trace_queries segment count: {}",
            proof.trace_queries.len()
        ));
    }
    if proof_bytes.len() < 9 || proof_bytes[proof_bytes.len() - 9] >= 6 {
        return Err("invalid ShieldedTxAir proof FRI partition count".into());
    }
    let acceptable = AcceptableOptions::OptionSet(vec![default_proof_options()]);
    let pub_cloned = pub_inputs.clone();
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        if proof.fri_proof.num_partitions() >= 64 {
            return Err(format!(
                "invalid ShieldedTxAir proof FRI num_partitions: {}",
                proof.fri_proof.num_partitions()
            ));
        }
        winterfell::verify::<
            ShieldedTxAir,
            Blake3_256<BaseElement>,
            DefaultRandomCoin<Blake3_256<BaseElement>>,
            MerkleTree<Blake3_256<BaseElement>>,
        >(proof, pub_cloned, &acceptable)
        .map_err(|e| format!("STARK proof verification failed: {e}"))
    }))
    .map_err(|_| "STARK proof verification rejected malformed proof".to_string())?
}

/// Helper to compute expected public outputs (`nullifiers`, `out_cms`, `val_cm`, `caller_tag`)
/// directly from a witness + public context (useful for clients building transactions).
#[deprecated(
    note = "Legacy v0.4 Goldilocks Winterfell shielded STARK; use fort_zk::koala::derive_koala_public instead"
)]
pub fn derive_expected_public_outputs(
    witness: &ShieldedStarkWitness,
    asset_id: &Felt4,
    target_contract: &Felt4,
) -> ([Felt4; 2], [Felt4; 2], Felt4, Felt4) {
    let compute_in = |inp: &SpendInputWitness| -> Felt4 {
        let spk = rp_hash_8(CAP_SPEND_PK, concat_felt4(&inp.spend_key, &[BaseElement::ZERO; 4]));
        let stealth = rp_hash_8(CAP_STEALTH_PK, concat_felt4(&spk, &inp.stealth_tweak));
        let val = if inp.active { inp.value } else { 0 };
        let body = rp_hash_8(CAP_NOTE_BODY, concat_felt4(&u128_to_limbs(val), asset_id));
        let ob = rp_hash_8(CAP_NOTE_OWNER_BLIND, concat_felt4(&stealth, &inp.blinding));
        let cm = rp_hash_8(CAP_NOTE_COMMITMENT, concat_felt4(&body, &ob));
        rp_hash_8(CAP_NULLIFIER, concat_felt4(&inp.spend_key, &cm))
    };
    let compute_out = |out: &OutputNoteWitness| -> Felt4 {
        let body = rp_hash_8(
            CAP_NOTE_BODY,
            concat_felt4(&u128_to_limbs(out.value), asset_id),
        );
        let ob = rp_hash_8(
            CAP_NOTE_OWNER_BLIND,
            concat_felt4(&out.stealth_pk_hash, &out.blinding),
        );
        rp_hash_8(CAP_NOTE_COMMITMENT, concat_felt4(&body, &ob))
    };
    let nf0 = compute_in(&witness.inputs[0]);
    let nf1 = compute_in(&witness.inputs[1]);
    let out0_cm = compute_out(&witness.outputs[0]);
    let out1_cm = compute_out(&witness.outputs[1]);
    let val_cm = rp_hash_8(
        CAP_VALUE_COMMITMENT,
        concat_felt4(
            &u128_to_limbs(witness.attached_value),
            &witness.attached_value_blinding,
        ),
    );
    let tag_ctx = rp_hash_8(
        CAP_CALLER_TAG_CTX,
        concat_felt4(target_contract, &witness.tag_salt),
    );
    let caller_tag = rp_hash_8(
        CAP_CALLER_TAG,
        concat_felt4(&witness.inputs[0].spend_key, &tag_ctx),
    );
    ([nf0, nf1], [out0_cm, out1_cm], val_cm, caller_tag)
}

/// Computes the depth-20 Merkle root for a leaf & sibling path `(sibling_is_right, sibling)`.
#[deprecated(
    note = "Legacy v0.4 Goldilocks Merkle helper; use fort_zk::koala instead"
)]
pub fn compute_merkle_root_felts(
    leaf: &Felt4,
    siblings: &[(bool, Felt4); SHIELDED_TREE_DEPTH],
) -> Felt4 {
    let mut cur = *leaf;
    for &(sib_is_right, ref sib) in siblings.iter() {
        cur = if sib_is_right {
            merkle_hash_felts(&cur, sib)
        } else {
            merkle_hash_felts(sib, &cur)
        };
    }
    cur
}
