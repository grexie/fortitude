//! Fortitude v0.5.0 Unified Shielded Payment & Contract Invocation AIR (`FortV05KoalaAir`).
//!
//! Geometry: 512 rows (`2^9`), 88 main columns, 39 preprocessed columns, 92 public inputs, max degree 4.
//! Proves inside one compact KoalaBear + Poseidon2-16 trace:
//! - 73 exact `default_koalabear_poseidon2_16()` permutations (7 rows/slot = 511 <= 512 rows)
//! - 2-in / 2-out shielded spend with spend_key -> spend_pk -> stealth_pk_hash -> note_cm -> nullifier
//! - 2 × depth-20 Poseidon2 note Merkle authentication paths (`active1`-gated on input 1)
//! - Full contract invocation bindings: `asset_id`, `attached_value_commitment`,
//!   `has_disclosed_value` / `disclosed_value`, and unforgeable anonymous `caller_tag`
//! - 6 × 128-bit binary range proofs (4×26-bit + 1×24-bit limbs) + exact 128-bit conservation
//!   `in0 + in1 == out0 + out1 + fee + attached_value` with boolean carry chain
//! - Full Fiat-Shamir binding to `pub_inputs_digest` (chain_id, genesis_hash, encrypted_notes_hash,
//!   gas_limit, gas_price, access_list_hash, deploy_salt, payload_hash)

use super::hash::{
    koala_compute_note_commitment, koala_compute_nullifier, koala_compute_value_commitment,
    koala_derive_caller_tag, koala_derive_stealth_pk_hash, limbs5_pad8, p2_merkle, p2_sponge,
    u128_to_limbs5, KoalaDigest, DOM_CALLER_TAG, DOM_NOTE_CM, DOM_NULLIFIER, DOM_SPEND_PK,
    DOM_STEALTH_PK, DOM_TAG_CTX, DOM_VAL_CM, KOALA_TREE_DEPTH,
};
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_koala_bear::{
    GenericPoseidon2LinearLayersKoalaBear, KoalaBear as F,
    KOALABEAR_POSEIDON2_RC_16_EXTERNAL_FINAL as RC_FIN,
    KOALABEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL as RC_INIT,
    KOALABEAR_POSEIDON2_RC_16_INTERNAL as RC_INT,
};
use p3_matrix::dense::RowMajorMatrix;
use p3_poseidon2::GenericPoseidon2LinearLayers;
use zeroize::Zeroize;

pub const LOG_ROWS: usize = 9;
pub const ROWS: usize = 1 << LOG_ROWS; // 512 rows
pub const SLOTS: usize = 73;
pub const ROWS_PER_SLOT: usize = 7;
pub const ACTIVE_ROWS: usize = SLOTS * ROWS_PER_SLOT; // 511 <= 512
pub const MAIN_W: usize = 88;
pub const PREP_W: usize = 39;
/// 92 KoalaBear public inputs:
/// `anchor_root(8) || nf0(8) || nf1(8) || out_cm0(8) || out_cm1(8) || val_cm(8) || caller_tag(8)`
/// `|| asset_id(8) || target_contract(8) || fee_limbs(5) || has_disclosed(1) || disclosed_limbs(5)`
/// `|| pub_inputs_digest(8) || has_mode_b_deposit(1)`
pub const PUB_N: usize = 92;

// Main trace columns (88)
const C_ST: usize = 0; // 0..16  : Poseidon2-16 state
const C_MID: usize = 16; // 16..32 : Intermediate external round state OR 10 partial S-box outputs
const C_SK: usize = 32; // 32..40 : Constant shared spend_key
const C_LA: usize = 40; // 40..48 : Latched 8-felt digest (cm0 / cm1 / tag_ctx)
const C_ACT1: usize = 48; // 48     : Input 1 active boolean flag
const C_MDIR: usize = 49; // 49     : Merkle direction bit in {0, 1}
const C_IN0: usize = 50; // 50..55 : in0 5 limbs
const C_IN1: usize = 55; // 55..60 : in1 5 limbs
const C_OUT0: usize = 60; // 60..65 : out0 5 limbs
const C_OUT1: usize = 65; // 65..70 : out1 5 limbs
const C_ATT: usize = 70; // 70..75 : attached_value 5 limbs
const C_BITS: usize = 75; // 75..87 : 6 × (bit, acc) on rows 0..128; carry bits on row 128

// Preprocessed columns (39, single-row only)
const P_PH0: usize = 0; // 0..6 : Poseidon2 phases 0..5
const P_CAP_DOM: usize = 6;
const P_CAP_INIT: usize = 7;
const P_SPONGE_CAP: usize = 8;
const P_PREV_TO_LO: usize = 9;
const P_LA_SET: usize = 10;
const P_LA_TO_LO: usize = 11;
const P_SK_TO_LO: usize = 12;
const P_ASSET_TO_LO: usize = 13;
const P_TC_TO_LO: usize = 14;
const P_IN0_TO_LO: usize = 15;
const P_IN1_TO_LO: usize = 16;
const P_OUT0_TO_LO: usize = 17;
const P_OUT1_TO_LO: usize = 18;
const P_ATT_TO_LO: usize = 19;
const P_MERKLE_L0: usize = 20;
const P_MERKLE_STEP: usize = 21;
const P_ROOT0_CHK: usize = 22;
const P_ROOT1_CHK: usize = 23;
const P_NF0_CHK: usize = 24;
const P_NF1_CHK: usize = 25;
const P_OUT0_CHK: usize = 26;
const P_OUT1_CHK: usize = 27;
const P_VAL_CHK: usize = 28;
const P_TAG_CHK: usize = 29;
const P_CONST_HOLD: usize = 30;
const P_BIT_START: usize = 31;
const P_BIT_STEP: usize = 32;
const P_BIT_ACTIVE: usize = 33;
const P_LIMB_END0: usize = 34;
const P_LIMB_END1: usize = 35;
const P_LIMB_END2: usize = 36;
const P_LIMB_END3: usize = 37;
const P_LIMB_END4: usize = 38;

#[inline(never)]
fn zeroize_digest(d: &mut KoalaDigest) {
    for el in d.iter_mut() {
        // SAFETY: `el` is a valid, aligned mutable reference to a `Copy` field element.
        unsafe {
            core::ptr::write_volatile(el, F::ZERO);
        }
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Private spend input witness for `FortV05KoalaAir` (zeroized automatically on drop).
#[derive(Clone, Debug)]
pub struct KoalaSpendInput {
    pub active: bool,
    pub value: u128,
    pub tweak: KoalaDigest,
    pub blinding: KoalaDigest,
    /// Depth-20 Merkle path: `(sibling_is_left, sibling_digest)` — i.e., `false` => current node is on the left
    /// (sibling is on the right), `true` => current node is on the right (sibling is on the left).
    /// NOTE: `NoteMerklePath` stores `(sibling_is_right, sib)`, so `dir = !sibling_is_right`.
    pub merkle_siblings: [(bool, KoalaDigest); KOALA_TREE_DEPTH],
}

impl Drop for KoalaSpendInput {
    fn drop(&mut self) {
        self.active.zeroize();
        self.value.zeroize();
        zeroize_digest(&mut self.tweak);
        zeroize_digest(&mut self.blinding);
        for (dir, sib) in &mut self.merkle_siblings {
            dir.zeroize();
            zeroize_digest(sib);
        }
    }
}

/// Private output note witness for `FortV05KoalaAir` (zeroized automatically on drop).
#[derive(Clone, Debug)]
pub struct KoalaOutputNote {
    pub owner_pk: KoalaDigest,
    pub value: u128,
    pub blinding: KoalaDigest,
}

impl Drop for KoalaOutputNote {
    fn drop(&mut self) {
        zeroize_digest(&mut self.owner_pk);
        self.value.zeroize();
        zeroize_digest(&mut self.blinding);
    }
}

/// Complete private transaction witness (never leaves the user's wallet; zeroized automatically on drop).
#[derive(Clone, Debug)]
pub struct KoalaWitness {
    pub spend_key: KoalaDigest,
    pub inputs: [KoalaSpendInput; 2],
    pub outputs: [KoalaOutputNote; 2],
    pub fee: u128,
    pub attached_value: u128,
    pub attached_blinding: KoalaDigest,
    pub tag_salt: KoalaDigest,
}

impl Drop for KoalaWitness {
    fn drop(&mut self) {
        zeroize_digest(&mut self.spend_key);
        self.fee.zeroize();
        self.attached_value.zeroize();
        zeroize_digest(&mut self.attached_blinding);
        zeroize_digest(&mut self.tag_salt);
    }
}

/// Canonical public statement verified by `FortV05KoalaAir` and folded into recursive seals.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KoalaPublic {
    pub anchor_root: KoalaDigest,
    pub nf0: KoalaDigest,
    pub nf1: KoalaDigest,
    pub out_cm0: KoalaDigest,
    pub out_cm1: KoalaDigest,
    pub val_cm: KoalaDigest,
    pub caller_tag: KoalaDigest,
    pub asset_id: KoalaDigest,
    pub target_contract: KoalaDigest,
    pub fee_limbs: [F; 5],
    pub has_disclosed_value: F,
    pub disclosed_limbs: [F; 5],
    pub pub_inputs_digest: KoalaDigest,
    /// Explicit FIP-115 Mode B hidden-amount deposit bit (`[CRIT-2]`).
    /// Must be boolean, mutually exclusive with `has_disclosed_value`, and whenever BOTH
    /// `has_disclosed_value == 0` and `has_mode_b_deposit == 0`, the AIR enforces `attached_value == 0`.
    pub has_mode_b_deposit: F,
}

impl KoalaPublic {
    pub fn to_felts(&self) -> [F; PUB_N] {
        let mut out = [F::ZERO; PUB_N];
        out[0..8].copy_from_slice(&self.anchor_root);
        out[8..16].copy_from_slice(&self.nf0);
        out[16..24].copy_from_slice(&self.nf1);
        out[24..32].copy_from_slice(&self.out_cm0);
        out[32..40].copy_from_slice(&self.out_cm1);
        out[40..48].copy_from_slice(&self.val_cm);
        out[48..56].copy_from_slice(&self.caller_tag);
        out[56..64].copy_from_slice(&self.asset_id);
        out[64..72].copy_from_slice(&self.target_contract);
        out[72..77].copy_from_slice(&self.fee_limbs);
        out[77] = self.has_disclosed_value;
        out[78..83].copy_from_slice(&self.disclosed_limbs);
        out[83..91].copy_from_slice(&self.pub_inputs_digest);
        out[91] = self.has_mode_b_deposit;
        out
    }

    pub fn from_felts(f: &[F]) -> Result<Self, String> {
        if f.len() != PUB_N {
            return Err(format!("expected {PUB_N} KoalaBear public inputs, got {}", f.len()));
        }
        Ok(Self {
            anchor_root: f[0..8].try_into().unwrap(),
            nf0: f[8..16].try_into().unwrap(),
            nf1: f[16..24].try_into().unwrap(),
            out_cm0: f[24..32].try_into().unwrap(),
            out_cm1: f[32..40].try_into().unwrap(),
            val_cm: f[40..48].try_into().unwrap(),
            caller_tag: f[48..56].try_into().unwrap(),
            asset_id: f[56..64].try_into().unwrap(),
            target_contract: f[64..72].try_into().unwrap(),
            fee_limbs: f[72..77].try_into().unwrap(),
            has_disclosed_value: f[77],
            disclosed_limbs: f[78..83].try_into().unwrap(),
            pub_inputs_digest: f[83..91].try_into().unwrap(),
            has_mode_b_deposit: f[91],
        })
    }

    /// Encodes all 92 public inputs as 368 little-endian bytes (`92 × u32`, for `FIP-114` `zk.verify`).
    pub fn to_bytes(&self) -> Vec<u8> {
        let felts = self.to_felts();
        let mut out = Vec::with_capacity(PUB_N * 4);
        for el in felts {
            out.extend_from_slice(&el.as_canonical_u32().to_le_bytes());
        }
        out
    }

    /// Strictly decodes 368 little-endian bytes (`92 × u32`) into `KoalaPublic` (rejecting non-canonical lanes).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() != PUB_N * 4 {
            return Err(format!(
                "expected {} public input bytes, got {}",
                PUB_N * 4,
                bytes.len()
            ));
        }
        let mut felts = [F::ZERO; PUB_N];
        for i in 0..PUB_N {
            let v = u32::from_le_bytes([
                bytes[i * 4],
                bytes[i * 4 + 1],
                bytes[i * 4 + 2],
                bytes[i * 4 + 3],
            ]);
            if v >= super::hash::KOALABEAR_MODULUS {
                return Err(format!("non-canonical public input felt {i}: {v:#x}"));
            }
            felts[i] = F::from_u32(v);
        }
        Self::from_felts(&felts)
    }
}

/// Computes the expected public outputs from a `KoalaWitness` (useful for tests & witness validation).
pub fn derive_koala_public(
    w: &KoalaWitness,
    asset_id: KoalaDigest,
    target_contract: KoalaDigest,
    disclosed: Option<u128>,
    pub_inputs_digest: KoalaDigest,
) -> KoalaPublic {
    let spk = p2_sponge(DOM_SPEND_PK, &[w.spend_key]);
    let mut root0 = [F::ZERO; 8];
    let mut nfs = [[F::ZERO; 8]; 2];
    for (idx, inp) in w.inputs.iter().enumerate() {
        let stealth = koala_derive_stealth_pk_hash(&spk, &inp.tweak);
        let cm = koala_compute_note_commitment(inp.value, &stealth, &asset_id, &inp.blinding);
        nfs[idx] = koala_compute_nullifier(&w.spend_key, &cm);
        let mut cur = cm;
        for &(dir, sib) in &inp.merkle_siblings {
            cur = if !dir {
                p2_merkle(cur, sib)
            } else {
                p2_merkle(sib, cur)
            };
        }
        if idx == 0 {
            root0 = cur;
        }
    }
    let out_cm0 = koala_compute_note_commitment(
        w.outputs[0].value,
        &w.outputs[0].owner_pk,
        &asset_id,
        &w.outputs[0].blinding,
    );
    let out_cm1 = koala_compute_note_commitment(
        w.outputs[1].value,
        &w.outputs[1].owner_pk,
        &asset_id,
        &w.outputs[1].blinding,
    );
    let val_cm = koala_compute_value_commitment(&asset_id, w.attached_value, &w.attached_blinding);
    let (_, caller_tag) = koala_derive_caller_tag(&w.spend_key, &target_contract, &w.tag_salt);

    KoalaPublic {
        anchor_root: root0,
        nf0: nfs[0],
        nf1: nfs[1],
        out_cm0,
        out_cm1,
        val_cm,
        caller_tag,
        asset_id,
        target_contract,
        fee_limbs: u128_to_limbs5(w.fee),
        has_disclosed_value: if disclosed.is_some() { F::ONE } else { F::ZERO },
        disclosed_limbs: u128_to_limbs5(disclosed.unwrap_or(0)),
        pub_inputs_digest,
        has_mode_b_deposit: if disclosed.is_none() && w.attached_value > 0 {
            F::ONE
        } else {
            F::ZERO
        },
    }
}

/// Validates every semantic witness invariant before generating a STARK proof.
pub fn validate_koala_witness(w: &KoalaWitness, pub_in: &KoalaPublic) -> Result<(), String> {
    if pub_in.nf0 == pub_in.nf1 {
        return Err("duplicate nullifiers (nf0 == nf1)".into());
    }
    if pub_in.out_cm0 == pub_in.out_cm1 {
        return Err("duplicate output commitments (out_cm0 == out_cm1)".into());
    }
    if !w.inputs[0].active {
        return Err("input 0 must be active".into());
    }
    if !w.inputs[1].active && w.inputs[1].value != 0 {
        return Err("inactive input 1 must have value 0".into());
    }
    let lhs = w.inputs[0]
        .value
        .checked_add(w.inputs[1].value)
        .ok_or("input sum overflow")?;
    let rhs = w.outputs[0]
        .value
        .checked_add(w.outputs[1].value)
        .and_then(|s| s.checked_add(w.fee))
        .and_then(|s| s.checked_add(w.attached_value))
        .ok_or("output sum overflow")?;
    if lhs != rhs {
        return Err(format!("value conservation violated: inputs {lhs} != outputs+fee+attached {rhs}"));
    }
    if pub_in.fee_limbs != u128_to_limbs5(w.fee) {
        return Err("fee_limbs mismatch".into());
    }
    if pub_in.has_disclosed_value == F::ONE {
        if pub_in.disclosed_limbs != u128_to_limbs5(w.attached_value) {
            return Err("disclosed_value does not match attached_value".into());
        }
    } else if pub_in.has_disclosed_value != F::ZERO {
        return Err("has_disclosed_value must be boolean".into());
    }
    if pub_in.has_mode_b_deposit != F::ZERO && pub_in.has_mode_b_deposit != F::ONE {
        return Err("has_mode_b_deposit must be boolean".into());
    }
    if pub_in.has_disclosed_value == F::ONE && pub_in.has_mode_b_deposit == F::ONE {
        return Err("has_disclosed_value and has_mode_b_deposit are mutually exclusive".into());
    }
    if pub_in.has_disclosed_value == F::ZERO
        && pub_in.has_mode_b_deposit == F::ZERO
        && w.attached_value != 0
    {
        return Err("non-zero attached_value requires disclosed_value or has_mode_b_deposit".into());
    }

    let spk = p2_sponge(DOM_SPEND_PK, &[w.spend_key]);
    for (idx, inp) in w.inputs.iter().enumerate() {
        let stealth = koala_derive_stealth_pk_hash(&spk, &inp.tweak);
        let cm = koala_compute_note_commitment(inp.value, &stealth, &pub_in.asset_id, &inp.blinding);
        let nf = koala_compute_nullifier(&w.spend_key, &cm);
        let expected_nf = if idx == 0 { pub_in.nf0 } else { pub_in.nf1 };
        if nf != expected_nf {
            return Err(format!("nullifier {idx} mismatch"));
        }
        if inp.active {
            let mut cur = cm;
            for &(dir, sib) in &inp.merkle_siblings {
                cur = if !dir {
                    p2_merkle(cur, sib)
                } else {
                    p2_merkle(sib, cur)
                };
            }
            if cur != pub_in.anchor_root {
                return Err(format!("input {idx} Merkle root does not match anchor_root"));
            }
        }
    }
    let out0 = koala_compute_note_commitment(
        w.outputs[0].value,
        &w.outputs[0].owner_pk,
        &pub_in.asset_id,
        &w.outputs[0].blinding,
    );
    if out0 != pub_in.out_cm0 {
        return Err("output commitment 0 mismatch".into());
    }
    let out1 = koala_compute_note_commitment(
        w.outputs[1].value,
        &w.outputs[1].owner_pk,
        &pub_in.asset_id,
        &w.outputs[1].blinding,
    );
    if out1 != pub_in.out_cm1 {
        return Err("output commitment 1 mismatch".into());
    }
    let vc = koala_compute_value_commitment(
        &pub_in.asset_id,
        w.attached_value,
        &w.attached_blinding,
    );
    if vc != pub_in.val_cm {
        return Err("attached_value_commitment mismatch".into());
    }
    let (_, tag) = koala_derive_caller_tag(&w.spend_key, &pub_in.target_contract, &w.tag_salt);
    if tag != pub_in.caller_tag {
        return Err("caller_tag mismatch".into());
    }
    Ok(())
}

#[derive(Clone, Default)]
pub struct FortV05KoalaAir;

#[inline]
fn cube_expr<E: PrimeCharacteristicRing + Clone>(x: E) -> E {
    let x2 = x.clone() * x.clone();
    x2 * x
}

pub fn build_prep_trace() -> RowMajorMatrix<F> {
    let mut m = F::zero_vec(ROWS * PREP_W);
    for s in 0..SLOTS {
        let r0 = s * ROWS_PER_SLOT;
        for ph in 0..6 {
            m[(r0 + ph) * PREP_W + P_PH0 + ph] = F::ONE;
        }
    }
    for r in 0..(ACTIVE_ROWS - 1) {
        m[r * PREP_W + P_CONST_HOLD] = F::ONE;
    }

    macro_rules! set {
        ($r:expr, $c:expr, $v:expr) => {
            m[($r) * PREP_W + ($c)] = $v;
        };
    }
    macro_rules! init_cap {
        ($slot:expr, $dom:expr) => {
            let r = ($slot) * ROWS_PER_SLOT;
            set!(r, P_CAP_INIT, F::ONE);
            set!(r, P_CAP_DOM, F::from_u32($dom));
        };
    }
    macro_rules! end_flag {
        ($slot:expr, $col:expr) => {
            set!(($slot) * ROWS_PER_SLOT + 6, $col, F::ONE);
        };
    }
    macro_rules! start_flag {
        ($slot:expr, $col:expr) => {
            set!(($slot) * ROWS_PER_SLOT, $col, F::ONE);
        };
    }

    // Spend 0 (0..29)
    init_cap!(0, DOM_SPEND_PK);
    start_flag!(0, P_SK_TO_LO);
    end_flag!(0, P_PREV_TO_LO);

    init_cap!(1, DOM_STEALTH_PK);
    end_flag!(1, P_SPONGE_CAP);
    end_flag!(2, P_PREV_TO_LO);

    init_cap!(3, DOM_NOTE_CM);
    end_flag!(3, P_SPONGE_CAP);
    start_flag!(4, P_ASSET_TO_LO);
    end_flag!(4, P_SPONGE_CAP);
    start_flag!(5, P_IN0_TO_LO);
    end_flag!(5, P_SPONGE_CAP);
    end_flag!(6, P_LA_SET);

    init_cap!(7, DOM_NULLIFIER);
    start_flag!(7, P_SK_TO_LO);
    end_flag!(7, P_SPONGE_CAP);
    start_flag!(8, P_LA_TO_LO);
    end_flag!(8, P_NF0_CHK);

    start_flag!(9, P_MERKLE_L0);
    for lv in 0..(KOALA_TREE_DEPTH - 1) {
        end_flag!(9 + lv, P_MERKLE_STEP);
    }
    end_flag!(9 + KOALA_TREE_DEPTH - 1, P_ROOT0_CHK);

    // Spend 1 (29..58)
    init_cap!(29, DOM_SPEND_PK);
    start_flag!(29, P_SK_TO_LO);
    end_flag!(29, P_PREV_TO_LO);

    init_cap!(30, DOM_STEALTH_PK);
    end_flag!(30, P_SPONGE_CAP);
    end_flag!(31, P_PREV_TO_LO);

    init_cap!(32, DOM_NOTE_CM);
    end_flag!(32, P_SPONGE_CAP);
    start_flag!(33, P_ASSET_TO_LO);
    end_flag!(33, P_SPONGE_CAP);
    start_flag!(34, P_IN1_TO_LO);
    end_flag!(34, P_SPONGE_CAP);
    end_flag!(35, P_LA_SET);

    init_cap!(36, DOM_NULLIFIER);
    start_flag!(36, P_SK_TO_LO);
    end_flag!(36, P_SPONGE_CAP);
    start_flag!(37, P_LA_TO_LO);
    end_flag!(37, P_NF1_CHK);

    start_flag!(38, P_MERKLE_L0);
    for lv in 0..(KOALA_TREE_DEPTH - 1) {
        end_flag!(38 + lv, P_MERKLE_STEP);
    }
    end_flag!(38 + KOALA_TREE_DEPTH - 1, P_ROOT1_CHK);

    // Output 0 (58..62)
    init_cap!(58, DOM_NOTE_CM);
    end_flag!(58, P_SPONGE_CAP);
    start_flag!(59, P_ASSET_TO_LO);
    end_flag!(59, P_SPONGE_CAP);
    start_flag!(60, P_OUT0_TO_LO);
    end_flag!(60, P_SPONGE_CAP);
    end_flag!(61, P_OUT0_CHK);

    // Output 1 (62..66)
    init_cap!(62, DOM_NOTE_CM);
    end_flag!(62, P_SPONGE_CAP);
    start_flag!(63, P_ASSET_TO_LO);
    end_flag!(63, P_SPONGE_CAP);
    start_flag!(64, P_OUT1_TO_LO);
    end_flag!(64, P_SPONGE_CAP);
    end_flag!(65, P_OUT1_CHK);

    // Attached value commitment (66..69)
    init_cap!(66, DOM_VAL_CM);
    start_flag!(66, P_ASSET_TO_LO);
    end_flag!(66, P_SPONGE_CAP);
    start_flag!(67, P_ATT_TO_LO);
    end_flag!(67, P_SPONGE_CAP);
    end_flag!(68, P_VAL_CHK);

    // Anonymous caller_tag (69..73)
    init_cap!(69, DOM_TAG_CTX);
    start_flag!(69, P_TC_TO_LO);
    end_flag!(69, P_SPONGE_CAP);
    end_flag!(70, P_LA_SET);

    init_cap!(71, DOM_CALLER_TAG);
    start_flag!(71, P_SK_TO_LO);
    end_flag!(71, P_SPONGE_CAP);
    start_flag!(72, P_LA_TO_LO);
    end_flag!(72, P_TAG_CHK);

    // 128-bit range decomposition schedule on rows 0..128 (4 × 26-bit + 1 × 24-bit)
    let starts = [0usize, 26, 52, 78, 104];
    let ends = [25usize, 51, 77, 103, 127];
    for r in 0..128 {
        set!(r, P_BIT_ACTIVE, F::ONE);
        if starts.contains(&r) {
            set!(r, P_BIT_START, F::ONE);
        }
        if !ends.contains(&r) {
            set!(r, P_BIT_STEP, F::ONE);
        }
    }
    set!(25, P_LIMB_END0, F::ONE);
    set!(51, P_LIMB_END1, F::ONE);
    set!(77, P_LIMB_END2, F::ONE);
    set!(103, P_LIMB_END3, F::ONE);
    set!(127, P_LIMB_END4, F::ONE);

    RowMajorMatrix::new(m, PREP_W)
}

pub(crate) fn fill_poseidon2_slot(trace: &mut [F], slot: usize, init_state: [F; 16]) -> [F; 16] {
    let r0 = slot * ROWS_PER_SLOT;
    let mut set_row = |r: usize, st: &[F; 16], mid: &[F; 16]| {
        trace[r * MAIN_W + C_ST..r * MAIN_W + C_ST + 16].copy_from_slice(st);
        trace[r * MAIN_W + C_MID..r * MAIN_W + C_MID + 16].copy_from_slice(mid);
    };

    // Phase 0: initial ext_lin + ext round 0 + ext round 1
    let mut st0 = init_state;
    let mut cur = st0;
    GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut cur);
    for i in 0..16 {
        cur[i] = cube_expr(cur[i] + RC_INIT[0][i]);
    }
    GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut cur);
    let mid0 = cur;
    for i in 0..16 {
        cur[i] = cube_expr(cur[i] + RC_INIT[1][i]);
    }
    GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut cur);
    set_row(r0, &st0, &mid0);

    // Phase 1: ext round 2 + ext round 3
    st0 = cur;
    for i in 0..16 {
        cur[i] = cube_expr(cur[i] + RC_INIT[2][i]);
    }
    GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut cur);
    let mid1 = cur;
    for i in 0..16 {
        cur[i] = cube_expr(cur[i] + RC_INIT[3][i]);
    }
    GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut cur);
    set_row(r0 + 1, &st0, &mid1);

    // Phase 2: internal rounds 0..10
    st0 = cur;
    let mut mid2 = [F::ZERO; 16];
    for r in 0..10 {
        let y = cube_expr(cur[0] + RC_INT[r]);
        mid2[r] = y;
        cur[0] = y;
        GenericPoseidon2LinearLayersKoalaBear::internal_linear_layer(&mut cur);
    }
    set_row(r0 + 2, &st0, &mid2);

    // Phase 3: internal rounds 10..20
    st0 = cur;
    let mut mid3 = [F::ZERO; 16];
    for r in 0..10 {
        let y = cube_expr(cur[0] + RC_INT[10 + r]);
        mid3[r] = y;
        cur[0] = y;
        GenericPoseidon2LinearLayersKoalaBear::internal_linear_layer(&mut cur);
    }
    set_row(r0 + 3, &st0, &mid3);

    // Phase 4: final ext round 0 + 1
    st0 = cur;
    for i in 0..16 {
        cur[i] = cube_expr(cur[i] + RC_FIN[0][i]);
    }
    GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut cur);
    let mid4 = cur;
    for i in 0..16 {
        cur[i] = cube_expr(cur[i] + RC_FIN[1][i]);
    }
    GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut cur);
    set_row(r0 + 4, &st0, &mid4);

    // Phase 5: final ext round 2 + 3
    st0 = cur;
    for i in 0..16 {
        cur[i] = cube_expr(cur[i] + RC_FIN[2][i]);
    }
    GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut cur);
    let mid5 = cur;
    for i in 0..16 {
        cur[i] = cube_expr(cur[i] + RC_FIN[3][i]);
    }
    GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut cur);
    set_row(r0 + 5, &st0, &mid5);

    // Row r0 + 6: output row
    trace[(r0 + 6) * MAIN_W + C_ST..(r0 + 6) * MAIN_W + C_ST + 16].copy_from_slice(&cur);
    cur
}

pub fn build_main_trace_unchecked(w: &KoalaWitness, pub_in: &KoalaPublic) -> RowMajorMatrix<F> {
    let mut m = F::zero_vec(ROWS * MAIN_W);

    let in0_l = u128_to_limbs5(w.inputs[0].value);
    let in1_l = u128_to_limbs5(w.inputs[1].value);
    let out0_l = u128_to_limbs5(w.outputs[0].value);
    let out1_l = u128_to_limbs5(w.outputs[1].value);
    let att_l = u128_to_limbs5(w.attached_value);
    let act1 = if w.inputs[1].active { F::ONE } else { F::ZERO };

    for r in 0..ACTIVE_ROWS {
        m[r * MAIN_W + C_SK..r * MAIN_W + C_SK + 8].copy_from_slice(&w.spend_key);
        m[r * MAIN_W + C_ACT1] = act1;
        m[r * MAIN_W + C_IN0..r * MAIN_W + C_IN0 + 5].copy_from_slice(&in0_l);
        m[r * MAIN_W + C_IN1..r * MAIN_W + C_IN1 + 5].copy_from_slice(&in1_l);
        m[r * MAIN_W + C_OUT0..r * MAIN_W + C_OUT0 + 5].copy_from_slice(&out0_l);
        m[r * MAIN_W + C_OUT1..r * MAIN_W + C_OUT1 + 5].copy_from_slice(&out1_l);
        m[r * MAIN_W + C_ATT..r * MAIN_W + C_ATT + 5].copy_from_slice(&att_l);
    }

    let make_cap = |dom: u32| -> [F; 8] {
        [
            F::from_u32(dom),
            F::ZERO,
            F::ZERO,
            F::ZERO,
            F::ZERO,
            F::ZERO,
            F::ZERO,
            F::ZERO,
        ]
    };
    let concat16 = |lo: [F; 8], hi: [F; 8]| -> [F; 16] {
        let mut s = [F::ZERO; 16];
        s[0..8].copy_from_slice(&lo);
        s[8..16].copy_from_slice(&hi);
        s
    };
    let set_latch_range = |m: &mut [F], from_row: usize, to_row: usize, val: [F; 8]| {
        for r in from_row..to_row {
            m[r * MAIN_W + C_LA..r * MAIN_W + C_LA + 8].copy_from_slice(&val);
        }
    };

    // Spend 0 (0..29)
    let out = fill_poseidon2_slot(&mut m, 0, concat16(w.spend_key, make_cap(DOM_SPEND_PK)));
    let spk0: KoalaDigest = out[0..8].try_into().unwrap();
    let out = fill_poseidon2_slot(&mut m, 1, concat16(spk0, make_cap(DOM_STEALTH_PK)));
    let out = fill_poseidon2_slot(
        &mut m,
        2,
        concat16(w.inputs[0].tweak, out[8..16].try_into().unwrap()),
    );
    let stealth0: KoalaDigest = out[0..8].try_into().unwrap();
    let out = fill_poseidon2_slot(&mut m, 3, concat16(stealth0, make_cap(DOM_NOTE_CM)));
    let out = fill_poseidon2_slot(
        &mut m,
        4,
        concat16(pub_in.asset_id, out[8..16].try_into().unwrap()),
    );
    let out = fill_poseidon2_slot(
        &mut m,
        5,
        concat16(limbs5_pad8(in0_l), out[8..16].try_into().unwrap()),
    );
    let out = fill_poseidon2_slot(
        &mut m,
        6,
        concat16(w.inputs[0].blinding, out[8..16].try_into().unwrap()),
    );
    let cm0: KoalaDigest = out[0..8].try_into().unwrap();
    set_latch_range(&mut m, 7 * ROWS_PER_SLOT, 36 * ROWS_PER_SLOT, cm0);

    let out = fill_poseidon2_slot(&mut m, 7, concat16(w.spend_key, make_cap(DOM_NULLIFIER)));
    let _nf0 = fill_poseidon2_slot(&mut m, 8, concat16(cm0, out[8..16].try_into().unwrap()));

    let mut cur = cm0;
    for lv in 0..KOALA_TREE_DEPTH {
        let (dir, sib) = w.inputs[0].merkle_siblings[lv];
        let slot = 9 + lv;
        m[slot * ROWS_PER_SLOT * MAIN_W + C_MDIR] = if dir { F::ONE } else { F::ZERO };
        let init = if !dir {
            concat16(cur, sib)
        } else {
            concat16(sib, cur)
        };
        let out = fill_poseidon2_slot(&mut m, slot, init);
        cur = out[0..8].try_into().unwrap();
    }

    // Spend 1 (29..58)
    let out = fill_poseidon2_slot(&mut m, 29, concat16(w.spend_key, make_cap(DOM_SPEND_PK)));
    let spk1: KoalaDigest = out[0..8].try_into().unwrap();
    let out = fill_poseidon2_slot(&mut m, 30, concat16(spk1, make_cap(DOM_STEALTH_PK)));
    let out = fill_poseidon2_slot(
        &mut m,
        31,
        concat16(w.inputs[1].tweak, out[8..16].try_into().unwrap()),
    );
    let stealth1: KoalaDigest = out[0..8].try_into().unwrap();
    let out = fill_poseidon2_slot(&mut m, 32, concat16(stealth1, make_cap(DOM_NOTE_CM)));
    let out = fill_poseidon2_slot(
        &mut m,
        33,
        concat16(pub_in.asset_id, out[8..16].try_into().unwrap()),
    );
    let out = fill_poseidon2_slot(
        &mut m,
        34,
        concat16(limbs5_pad8(in1_l), out[8..16].try_into().unwrap()),
    );
    let out = fill_poseidon2_slot(
        &mut m,
        35,
        concat16(w.inputs[1].blinding, out[8..16].try_into().unwrap()),
    );
    let cm1: KoalaDigest = out[0..8].try_into().unwrap();
    set_latch_range(&mut m, 36 * ROWS_PER_SLOT, 71 * ROWS_PER_SLOT, cm1);

    let out = fill_poseidon2_slot(&mut m, 36, concat16(w.spend_key, make_cap(DOM_NULLIFIER)));
    let _nf1 = fill_poseidon2_slot(&mut m, 37, concat16(cm1, out[8..16].try_into().unwrap()));

    let mut cur = cm1;
    for lv in 0..KOALA_TREE_DEPTH {
        let (dir, sib) = w.inputs[1].merkle_siblings[lv];
        let slot = 38 + lv;
        m[slot * ROWS_PER_SLOT * MAIN_W + C_MDIR] = if dir { F::ONE } else { F::ZERO };
        let init = if !dir {
            concat16(cur, sib)
        } else {
            concat16(sib, cur)
        };
        let out = fill_poseidon2_slot(&mut m, slot, init);
        cur = out[0..8].try_into().unwrap();
    }

    // Output 0 (58..62)
    let out = fill_poseidon2_slot(
        &mut m,
        58,
        concat16(w.outputs[0].owner_pk, make_cap(DOM_NOTE_CM)),
    );
    let out = fill_poseidon2_slot(
        &mut m,
        59,
        concat16(pub_in.asset_id, out[8..16].try_into().unwrap()),
    );
    let out = fill_poseidon2_slot(
        &mut m,
        60,
        concat16(limbs5_pad8(out0_l), out[8..16].try_into().unwrap()),
    );
    let _out0 = fill_poseidon2_slot(
        &mut m,
        61,
        concat16(w.outputs[0].blinding, out[8..16].try_into().unwrap()),
    );

    // Output 1 (62..66)
    let out = fill_poseidon2_slot(
        &mut m,
        62,
        concat16(w.outputs[1].owner_pk, make_cap(DOM_NOTE_CM)),
    );
    let out = fill_poseidon2_slot(
        &mut m,
        63,
        concat16(pub_in.asset_id, out[8..16].try_into().unwrap()),
    );
    let out = fill_poseidon2_slot(
        &mut m,
        64,
        concat16(limbs5_pad8(out1_l), out[8..16].try_into().unwrap()),
    );
    let _out1 = fill_poseidon2_slot(
        &mut m,
        65,
        concat16(w.outputs[1].blinding, out[8..16].try_into().unwrap()),
    );

    // Attached value commitment (66..69)
    let out = fill_poseidon2_slot(
        &mut m,
        66,
        concat16(pub_in.asset_id, make_cap(DOM_VAL_CM)),
    );
    let out = fill_poseidon2_slot(
        &mut m,
        67,
        concat16(limbs5_pad8(att_l), out[8..16].try_into().unwrap()),
    );
    let _val = fill_poseidon2_slot(
        &mut m,
        68,
        concat16(w.attached_blinding, out[8..16].try_into().unwrap()),
    );

    // Caller tag (69..73)
    let out = fill_poseidon2_slot(
        &mut m,
        69,
        concat16(pub_in.target_contract, make_cap(DOM_TAG_CTX)),
    );
    let out = fill_poseidon2_slot(
        &mut m,
        70,
        concat16(w.tag_salt, out[8..16].try_into().unwrap()),
    );
    let tag_ctx: KoalaDigest = out[0..8].try_into().unwrap();
    set_latch_range(&mut m, 71 * ROWS_PER_SLOT, ACTIVE_ROWS, tag_ctx);

    let out = fill_poseidon2_slot(&mut m, 71, concat16(w.spend_key, make_cap(DOM_CALLER_TAG)));
    let _ctag = fill_poseidon2_slot(&mut m, 72, concat16(tag_ctx, out[8..16].try_into().unwrap()));

    // 6 × 128-bit binary decomposition on rows 0..128 (4 × 26-bit + 1 × 24-bit, MSB-first per limb)
    let vals = [
        w.inputs[0].value,
        w.inputs[1].value,
        w.outputs[0].value,
        w.outputs[1].value,
        w.fee,
        w.attached_value,
    ];
    let limb_specs = [
        (0usize, 26usize, 0usize),
        (26, 26, 26),
        (52, 26, 52),
        (78, 26, 78),
        (104, 24, 104),
    ];
    for &(row_start, bits, shift) in &limb_specs {
        for (vi, &val) in vals.iter().enumerate() {
            let limb = ((val >> shift) & ((1u128 << bits) - 1)) as u32;
            let mut acc = 0u32;
            for j in 0..bits {
                let bit = (limb >> (bits - 1 - j)) & 1;
                acc = (acc << 1) | bit;
                let r = row_start + j;
                m[r * MAIN_W + C_BITS + 2 * vi] = F::from_u32(bit);
                m[r * MAIN_W + C_BITS + 2 * vi + 1] = F::from_u32(acc);
            }
        }
    }

    // Row 128: exact carries for 128-bit conservation across 5 limbs (4 cin bits + 4 × 2 cout bits)
    let fee_l = pub_in.fee_limbs;
    let mut cin = 0u64;
    let mut cout = 0u64;
    for k in 0..4 {
        let lsum = in0_l[k].as_canonical_u32() as u64 + in1_l[k].as_canonical_u32() as u64 + cin;
        cin = lsum >> 26;
        let rsum = out0_l[k].as_canonical_u32() as u64
            + out1_l[k].as_canonical_u32() as u64
            + fee_l[k].as_canonical_u32() as u64
            + att_l[k].as_canonical_u32() as u64
            + cout;
        cout = rsum >> 26;
        m[128 * MAIN_W + C_BITS + k] = F::from_u32(cin as u32);
        m[128 * MAIN_W + C_BITS + 4 + 2 * k] = F::from_u32((cout & 1) as u32);
        m[128 * MAIN_W + C_BITS + 4 + 2 * k + 1] = F::from_u32(((cout >> 1) & 1) as u32);
    }

    RowMajorMatrix::new(m, MAIN_W)
}

impl BaseAir<F> for FortV05KoalaAir {
    fn width(&self) -> usize {
        MAIN_W
    }
    fn preprocessed_width(&self) -> usize {
        PREP_W
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        Some(build_prep_trace())
    }
    fn preprocessed_next_row_columns(&self) -> Vec<usize> {
        vec![]
    }
    fn num_public_values(&self) -> usize {
        PUB_N
    }
}

#[inline(never)]
fn eval_ext_phase<AB: AirBuilder<F = F>>(
    builder: &mut AB,
    local: &[AB::Expr],
    next: &[AB::Expr],
    sel: AB::Expr,
    rc0: &[F; 16],
    rc1: &[F; 16],
    initial_lin: bool,
) {
    let mut s: [AB::Expr; 16] = std::array::from_fn(|i| local[C_ST + i].clone());
    if initial_lin {
        GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut s);
    }
    for i in 0..16 {
        s[i] = cube_expr(s[i].clone() + AB::Expr::from(rc0[i]));
    }
    GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut s);
    for i in 0..16 {
        builder.assert_zero(sel.clone() * (s[i].clone() - local[C_MID + i].clone()));
    }
    let mut m: [AB::Expr; 16] = std::array::from_fn(|i| local[C_MID + i].clone());
    for i in 0..16 {
        m[i] = cube_expr(m[i].clone() + AB::Expr::from(rc1[i]));
    }
    GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut m);
    for i in 0..16 {
        builder.assert_zero(sel.clone() * (m[i].clone() - next[C_ST + i].clone()));
    }
}

#[inline(never)]
fn eval_int_phase<AB: AirBuilder<F = F>>(
    builder: &mut AB,
    local: &[AB::Expr],
    next: &[AB::Expr],
    sel: AB::Expr,
    rc: &[F],
) {
    let mut s: [AB::Expr; 16] = std::array::from_fn(|i| local[C_ST + i].clone());
    for r in 0..10 {
        let x = s[0].clone() + AB::Expr::from(rc[r]);
        let y = local[C_MID + r].clone();
        builder.assert_zero(sel.clone() * (cube_expr(x) - y.clone()));
        s[0] = y;
        GenericPoseidon2LinearLayersKoalaBear::internal_linear_layer(&mut s);
    }
    for i in 0..16 {
        builder.assert_zero(sel.clone() * (s[i].clone() - next[C_ST + i].clone()));
    }
}

#[inline(never)]
fn eval_wiring_and_merkle<AB: AirBuilder<F = F>>(
    builder: &mut AB,
    local: &[AB::Expr],
    next: &[AB::Expr],
    p: &[AB::Expr],
    pv: &[AB::Expr],
) {
    let one = AB::Expr::ONE;

    // --- 2. Constant witness & latch propagation ---
    let chold = p[P_CONST_HOLD].clone();
    for c in (C_SK..C_SK + 8)
        .chain(std::iter::once(C_ACT1))
        .chain(C_IN0..C_ATT + 5)
    {
        builder.assert_zero(chold.clone() * (next[c].clone() - local[c].clone()));
    }
    let la_hold = chold * (one.clone() - p[P_LA_SET].clone());
    for k in 0..8 {
        builder.assert_zero(la_hold.clone() * (next[C_LA + k].clone() - local[C_LA + k].clone()));
        builder.assert_zero(p[P_LA_SET].clone() * (next[C_LA + k].clone() - local[C_ST + k].clone()));
    }

    // --- 3. Slot input / output / sponge / Merkle wiring ---
    builder.assert_zero(p[P_CAP_INIT].clone() * (local[C_ST + 8].clone() - p[P_CAP_DOM].clone()));
    for k in 1..8 {
        builder.assert_zero(p[P_CAP_INIT].clone() * local[C_ST + 8 + k].clone());
    }
    for k in 0..8 {
        builder.assert_zero(
            p[P_SPONGE_CAP].clone() * (next[C_ST + 8 + k].clone() - local[C_ST + 8 + k].clone()),
        );
        builder.assert_zero(
            p[P_PREV_TO_LO].clone() * (next[C_ST + k].clone() - local[C_ST + k].clone()),
        );
        builder.assert_zero(
            p[P_LA_TO_LO].clone() * (local[C_ST + k].clone() - local[C_LA + k].clone()),
        );
        builder.assert_zero(
            p[P_SK_TO_LO].clone() * (local[C_ST + k].clone() - local[C_SK + k].clone()),
        );
        builder.assert_zero(
            p[P_ASSET_TO_LO].clone() * (local[C_ST + k].clone() - pv[56 + k].clone()),
        );
        builder.assert_zero(
            p[P_TC_TO_LO].clone() * (local[C_ST + k].clone() - pv[64 + k].clone()),
        );
    }
    for k in 0..8 {
        let v_in0 = if k < 5 { local[C_IN0 + k].clone() } else { AB::Expr::ZERO };
        let v_in1 = if k < 5 { local[C_IN1 + k].clone() } else { AB::Expr::ZERO };
        let v_out0 = if k < 5 { local[C_OUT0 + k].clone() } else { AB::Expr::ZERO };
        let v_out1 = if k < 5 { local[C_OUT1 + k].clone() } else { AB::Expr::ZERO };
        let v_att = if k < 5 { local[C_ATT + k].clone() } else { AB::Expr::ZERO };
        builder.assert_zero(p[P_IN0_TO_LO].clone() * (local[C_ST + k].clone() - v_in0));
        builder.assert_zero(p[P_IN1_TO_LO].clone() * (local[C_ST + k].clone() - v_in1));
        builder.assert_zero(p[P_OUT0_TO_LO].clone() * (local[C_ST + k].clone() - v_out0));
        builder.assert_zero(p[P_OUT1_TO_LO].clone() * (local[C_ST + k].clone() - v_out1));
        builder.assert_zero(p[P_ATT_TO_LO].clone() * (local[C_ST + k].clone() - v_att));
    }

    // Merkle L0 and steps
    let d0 = local[C_MDIR].clone();
    builder.assert_zero(p[P_MERKLE_L0].clone() * d0.clone() * (one.clone() - d0.clone()));
    let dn = next[C_MDIR].clone();
    builder.assert_zero(p[P_MERKLE_STEP].clone() * dn.clone() * (one.clone() - dn.clone()));
    for k in 0..8 {
        builder.assert_zero(
            p[P_MERKLE_L0].clone()
                * (one.clone() - d0.clone())
                * (local[C_ST + k].clone() - local[C_LA + k].clone()),
        );
        builder.assert_zero(
            p[P_MERKLE_L0].clone()
                * d0.clone()
                * (local[C_ST + 8 + k].clone() - local[C_LA + k].clone()),
        );
        builder.assert_zero(
            p[P_MERKLE_STEP].clone()
                * (one.clone() - dn.clone())
                * (next[C_ST + k].clone() - local[C_ST + k].clone()),
        );
        builder.assert_zero(
            p[P_MERKLE_STEP].clone()
                * dn.clone()
                * (next[C_ST + 8 + k].clone() - local[C_ST + k].clone()),
        );
    }

    // Public digest checks
    let act1 = local[C_ACT1].clone();
    for k in 0..8 {
        builder.assert_zero(p[P_ROOT0_CHK].clone() * (local[C_ST + k].clone() - pv[k].clone()));
        builder.assert_zero(
            p[P_ROOT1_CHK].clone() * act1.clone() * (local[C_ST + k].clone() - pv[k].clone()),
        );
        builder.assert_zero(p[P_NF0_CHK].clone() * (local[C_ST + k].clone() - pv[8 + k].clone()));
        builder.assert_zero(p[P_NF1_CHK].clone() * (local[C_ST + k].clone() - pv[16 + k].clone()));
        builder.assert_zero(p[P_OUT0_CHK].clone() * (local[C_ST + k].clone() - pv[24 + k].clone()));
        builder.assert_zero(p[P_OUT1_CHK].clone() * (local[C_ST + k].clone() - pv[32 + k].clone()));
        builder.assert_zero(p[P_VAL_CHK].clone() * (local[C_ST + k].clone() - pv[40 + k].clone()));
        builder.assert_zero(p[P_TAG_CHK].clone() * (local[C_ST + k].clone() - pv[48 + k].clone()));
    }
}

#[inline(never)]
fn eval_range_and_balance<AB: AirBuilder<F = F>>(
    builder: &mut AB,
    local: &[AB::Expr],
    next: &[AB::Expr],
    p: &[AB::Expr],
    pv: &[AB::Expr],
) {
    let one = AB::Expr::ONE;
    let two = AB::Expr::from_u32(2);
    let act1 = local[C_ACT1].clone();

    // --- 4. Row 0 invariants: active1 boolean, inactive in1 == 0, contract disclosed_value & Mode B deposit bit ---
    let mut r0b = builder.when_first_row();
    r0b.assert_bool(act1.clone());
    let has_disc = pv[77].clone();
    let has_mode_b = pv[91].clone();
    r0b.assert_bool(has_disc.clone());
    r0b.assert_bool(has_mode_b.clone());
    r0b.assert_zero(has_disc.clone() * has_mode_b.clone());
    let no_deposit = one.clone() - has_disc.clone() - has_mode_b;
    for k in 0..5 {
        r0b.assert_zero((one.clone() - act1.clone()) * local[C_IN1 + k].clone());
        r0b.assert_zero(has_disc.clone() * (local[C_ATT + k].clone() - pv[78 + k].clone()));
        // `[CRIT-2]` When neither Mode A disclosed nor Mode B hidden deposit is declared,
        // `attached_value` MUST be strictly zero so hidden deposits can never be silently burned.
        r0b.assert_zero(no_deposit.clone() * local[C_ATT + k].clone());
    }

    // --- 5. 6 × 128-bit binary range proofs (rows 0..128) ---
    for vi in 0..6 {
        let bit = local[C_BITS + 2 * vi].clone();
        let acc = local[C_BITS + 2 * vi + 1].clone();
        let nbit = next[C_BITS + 2 * vi].clone();
        let nacc = next[C_BITS + 2 * vi + 1].clone();
        builder.assert_zero(p[P_BIT_ACTIVE].clone() * bit.clone() * (one.clone() - bit.clone()));
        builder.assert_zero(p[P_BIT_START].clone() * (acc.clone() - bit));
        builder.assert_zero(p[P_BIT_STEP].clone() * (nacc - (two.clone() * acc + nbit)));
    }
    let end_cols = [
        P_LIMB_END0,
        P_LIMB_END1,
        P_LIMB_END2,
        P_LIMB_END3,
        P_LIMB_END4,
    ];
    for (k, &ec) in end_cols.iter().enumerate() {
        let sel = p[ec].clone();
        builder.assert_zero(sel.clone() * (local[C_BITS + 1].clone() - local[C_IN0 + k].clone()));
        builder.assert_zero(sel.clone() * (local[C_BITS + 3].clone() - local[C_IN1 + k].clone()));
        builder.assert_zero(sel.clone() * (local[C_BITS + 5].clone() - local[C_OUT0 + k].clone()));
        builder.assert_zero(sel.clone() * (local[C_BITS + 7].clone() - local[C_OUT1 + k].clone()));
        builder.assert_zero(sel.clone() * (local[C_BITS + 9].clone() - pv[72 + k].clone()));
        builder.assert_zero(sel * (local[C_BITS + 11].clone() - local[C_ATT + k].clone()));
    }

    // --- 6. Exact 128-bit integer value conservation (checked on row 128 via next of P_LIMB_END4) ---
    let csel = p[P_LIMB_END4].clone();
    let base26 = AB::Expr::from_u32(1 << 26);
    for i in 0..12 {
        let cb = next[C_BITS + i].clone();
        builder.assert_zero(csel.clone() * cb.clone() * (one.clone() - cb));
    }
    let cin = |k: usize| next[C_BITS + k].clone();
    let cout = |k: usize| {
        next[C_BITS + 4 + 2 * k].clone() + two.clone() * next[C_BITS + 4 + 2 * k + 1].clone()
    };
    for k in 0..5 {
        let prev_cin = if k == 0 { AB::Expr::ZERO } else { cin(k - 1) };
        let prev_cout = if k == 0 { AB::Expr::ZERO } else { cout(k - 1) };
        let next_cin = if k < 4 { cin(k) } else { AB::Expr::ZERO };
        let next_cout = if k < 4 { cout(k) } else { AB::Expr::ZERO };
        let lhs = local[C_IN0 + k].clone()
            + local[C_IN1 + k].clone()
            + prev_cin
            - base26.clone() * next_cin;
        let rhs = local[C_OUT0 + k].clone()
            + local[C_OUT1 + k].clone()
            + pv[72 + k].clone()
            + local[C_ATT + k].clone()
            + prev_cout
            - base26.clone() * next_cout;
        builder.assert_zero(csel.clone() * (lhs - rhs));
    }
}

impl<AB: AirBuilder<F = F>> Air<AB> for FortV05KoalaAir {
    fn eval(&self, builder: &mut AB) {
        let local: Vec<AB::Expr> = builder
            .main()
            .current_slice()
            .iter()
            .cloned()
            .map(Into::into)
            .collect();
        let next: Vec<AB::Expr> = builder
            .main()
            .next_slice()
            .iter()
            .cloned()
            .map(Into::into)
            .collect();
        let p: Vec<AB::Expr> = builder
            .preprocessed()
            .current_slice()
            .iter()
            .cloned()
            .map(Into::into)
            .collect();
        let pv: Vec<AB::Expr> = builder
            .public_values()
            .iter()
            .copied()
            .map(Into::into)
            .collect();
        assert_eq!(pv.len(), PUB_N);

        // --- 1. Real Poseidon2-16 (6-phase degree-4 transition) ---
        eval_ext_phase(builder, &local, &next, p[P_PH0].clone(), &RC_INIT[0], &RC_INIT[1], true);
        eval_ext_phase(builder, &local, &next, p[P_PH0 + 1].clone(), &RC_INIT[2], &RC_INIT[3], false);
        eval_int_phase(builder, &local, &next, p[P_PH0 + 2].clone(), &RC_INT[0..10]);
        eval_int_phase(builder, &local, &next, p[P_PH0 + 3].clone(), &RC_INT[10..20]);
        eval_ext_phase(builder, &local, &next, p[P_PH0 + 4].clone(), &RC_FIN[0], &RC_FIN[1], false);
        eval_ext_phase(builder, &local, &next, p[P_PH0 + 5].clone(), &RC_FIN[2], &RC_FIN[3], false);

        // --- 2-3. Witness, sponge, Merkle, and public digest wiring ---
        eval_wiring_and_merkle(builder, &local, &next, &p, &pv);

        // --- 4-6. Row-0 invariants, 6 × 128-bit range proofs, and exact 128-bit conservation ---
        eval_range_and_balance(builder, &local, &next, &p, &pv);
    }
}
