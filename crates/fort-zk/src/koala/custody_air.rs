//! Protocol V13 (`v0.8.0`) `FIP-115` Mode B Hidden-Amount `CustodyTransformAir` (`FTCSTY01`).
//!
//! Geometry: `256` rows (`2^8`), `95` main columns, `38` preprocessed columns, `100` public inputs,
//! max constraint degree `4`.
//!
//! Proves inside one ZK-blinded KoalaBear + Poseidon2-16 FRI STARK:
//! - Up to 2 spent contract-scoped `CustodyNote`s (`in_cm0`, `in_cm1`) + optional attached
//!   shielded `val_cm` (`att_val_cm`)
//! - Up to 2 created contract-scoped `CustodyNote`s (`out_val_cm0`/`out_cm0`, `out_val_cm1`/`out_cm1`)
//! - Up to 2 emitted shielded user notes (`user_cm0`, `user_cm1`, `NATIVE_FORT_ASSET_ID = 0`)
//! - Public `burn_amount: u128` (`FIP-104` `total_contract_burned`)
//! - 8 × 128-bit binary range proofs (4 × 26-bit + 1 × 24-bit limbs)
//! - Exact 128-bit integer value conservation:
//!     `in0 + in1 + att == out0 + out1 + user0 + user1 + burn`
//! - Full Fiat-Shamir binding to `contract_digest` and `context_digest` (chain/contract/tx/envelopes).

use super::hash::{
    bytes32_to_koala_hashed, bytes32_to_koala_strict, koala_compute_custody_note_commitment,
    koala_compute_note_commitment, koala_compute_value_commitment, koala_digest_to_bytes32,
    koala_target_contract_to_digest, limbs5_pad8, try_limbs5_to_u128, u128_to_limbs5, KoalaDigest,
    DOM_CUSTODY_NOTE, DOM_NOTE_CM, DOM_VAL_CM, KOALABEAR_MODULUS,
};
use super::prover::{
    make_standalone_stark_config_for_protocol, LeafCfg, LeafProof, LEAF_CAP_HEIGHT,
    LEAF_COMMIT_POW_BITS, LEAF_LOG_BLOWUP, LEAF_LOG_FINAL_POLY_LEN, LEAF_NUM_QUERIES,
    LEAF_NUM_QUERIES_V16, LEAF_NUM_RANDOM_CODEWORDS, LEAF_POW_BITS, LEAF_SALT,
    STANDALONE_BATCH_POW_BITS, STANDALONE_OOD_POW_BITS,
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
use p3_uni_stark::{
    prove_with_preprocessed, setup_preprocessed, verify_with_preprocessed, PreprocessedProverData,
    PreprocessedVerifierKey,
};
use sha3::{Digest as Sha3Digest, Sha3_256};
use std::sync::OnceLock;
use zeroize::Zeroize;

pub const CUSTODY_LOG_ROWS: usize = 8;
pub const CUSTODY_ROWS: usize = 1 << CUSTODY_LOG_ROWS; // 256 rows
pub const CUSTODY_SLOTS: usize = 31;
pub const CUSTODY_ROWS_PER_SLOT: usize = 7;
pub const CUSTODY_ACTIVE_ROWS: usize = CUSTODY_SLOTS * CUSTODY_ROWS_PER_SLOT; // 217 <= 256
pub const CUSTODY_MAIN_W: usize = 95;
pub const CUSTODY_PREP_W: usize = 38;
pub const CUSTODY_PUB_N: usize = 100;

/// Canonical wire magic for `FIP-115` Mode B `CustodyTransformAir` proofs.
pub const CUSTODY_PROOF_MAGIC: &[u8; 8] = b"FTCSTY01";
/// Maximum allowed serialized `FTCSTY01` proof size (256 KiB ceiling for hardened `q = 52`/`54` FRI).
pub const MAX_CUSTODY_TRANSFORM_PROOF_BYTES: usize = 262_144;
/// Protocol V15+ (`ZK-005`) chain- and genesis-bound Mode B custody transform context domain.
pub const CUSTODY_CONTEXT_DOMAIN_V2: &[u8] = b"fort:fip115:modeb:ctx:v2:";
/// Protocol V17+ (`PQ-010`) Mode B custody transform context domain unconditionally absorbing `kem_alg`.
pub const CUSTODY_CONTEXT_DOMAIN_V3: &[u8] = b"fort:fip115:modeb:ctx:v3:";

/// Computes the canonical `ZK-005` `v2` Mode B custody transform context hash binding
/// `(chain_id, genesis_hash, contract, in_cms, consume_attached, out_val_cms, out_user_envelopes, burn_amount)`
/// under `CUSTODY_CONTEXT_DOMAIN_V2` (`b"fort:fip115:modeb:ctx:v2:"`), preventing cross-chain
/// and post-fork replay of `FTCSTY01` proofs.
///
/// Each element of `out_user_envelopes` is `(commitment, kem_ciphertext, ephemeral_tag, mac, ciphertext)`.
#[allow(clippy::too_many_arguments)]
pub fn compute_custody_transform_context_hash_v2_raw(
    chain_id: u64,
    genesis_hash: &[u8; 32],
    contract: &[u8; 32],
    in_cms: &[[u8; 32]],
    consume_attached: bool,
    out_val_cms: &[[u8; 32]],
    out_user_envelopes: &[([u8; 32], &[u8], [u8; 4], [u8; 32], &[u8])],
    burn_amount: u128,
) -> Result<[u8; 32], String> {
    if in_cms.len() > 2 || out_val_cms.len() > 2 || out_user_envelopes.len() > 2 {
        return Err("Mode B custody transform supports at most 2 inputs, 2 custody outputs, and 2 user outputs".into());
    }
    let mut h = Sha3_256::new();
    h.update(CUSTODY_CONTEXT_DOMAIN_V2);
    h.update(chain_id.to_le_bytes());
    h.update(genesis_hash);
    h.update(contract);
    h.update([in_cms.len() as u8]);
    for cm in in_cms {
        h.update(cm);
    }
    h.update([if consume_attached { 1u8 } else { 0u8 }]);
    h.update([out_val_cms.len() as u8]);
    for vc in out_val_cms {
        h.update(vc);
    }
    h.update([out_user_envelopes.len() as u8]);
    for &(cm, kem_ct, eph_tag, mac, ct) in out_user_envelopes {
        let kem_len = u16::try_from(kem_ct.len())
            .map_err(|_| "Mode B user envelope kem_ciphertext exceeds u16::MAX".to_string())?;
        let ct_len = u16::try_from(ct.len())
            .map_err(|_| "Mode B user envelope ciphertext exceeds u16::MAX".to_string())?;
        h.update(cm);
        h.update(kem_len.to_le_bytes());
        h.update(kem_ct);
        h.update(eph_tag);
        h.update(mac);
        h.update(ct_len.to_le_bytes());
        h.update(ct);
    }
    h.update(burn_amount.to_le_bytes());
    Ok(h.finalize().into())
}

/// Computes the canonical `PQ-010` V17+ `v3` Mode B custody transform context hash binding
/// `(chain_id, genesis_hash, contract, in_cms, consume_attached, out_val_cms, out_user_envelopes, burn_amount)`
/// under `CUSTODY_CONTEXT_DOMAIN_V3` (`b"fort:fip115:modeb:ctx:v3:"`), unconditionally absorbing
/// `kem_alg` for every output user envelope.
///
/// Each element of `out_user_envelopes` is `(commitment, kem_alg, kem_ciphertext, ephemeral_tag, mac, ciphertext)`.
#[allow(clippy::too_many_arguments)]
pub fn compute_custody_transform_context_hash_v3_raw(
    chain_id: u64,
    genesis_hash: &[u8; 32],
    contract: &[u8; 32],
    in_cms: &[[u8; 32]],
    consume_attached: bool,
    out_val_cms: &[[u8; 32]],
    out_user_envelopes: &[([u8; 32], u8, &[u8], [u8; 4], [u8; 32], &[u8])],
    burn_amount: u128,
) -> Result<[u8; 32], String> {
    if in_cms.len() > 2 || out_val_cms.len() > 2 || out_user_envelopes.len() > 2 {
        return Err("Mode B custody transform supports at most 2 inputs, 2 custody outputs, and 2 user outputs".into());
    }
    if chain_id == 0 || *genesis_hash == [0u8; 32] {
        return Err("Mode B v3 context hash requires non-zero chain_id and genesis_hash".into());
    }
    let mut h = Sha3_256::new();
    h.update(CUSTODY_CONTEXT_DOMAIN_V3);
    h.update(chain_id.to_le_bytes());
    h.update(genesis_hash);
    h.update(contract);
    h.update((in_cms.len() as u32).to_le_bytes());
    for cm in in_cms {
        h.update(cm);
    }
    h.update([if consume_attached { 1 } else { 0 }]);
    h.update((out_val_cms.len() as u32).to_le_bytes());
    for vcm in out_val_cms {
        h.update(vcm);
    }
    h.update((out_user_envelopes.len() as u32).to_le_bytes());
    for (cm, kem_alg, kem_ct, etag, mac, ct) in out_user_envelopes {
        h.update(cm);
        h.update([*kem_alg]);
        h.update((kem_ct.len() as u32).to_le_bytes());
        h.update(kem_ct);
        h.update(etag);
        h.update(mac);
        h.update((ct.len() as u32).to_le_bytes());
        h.update(ct);
    }
    h.update(burn_amount.to_le_bytes());
    Ok(h.finalize().into())
}

// Main trace columns (95):
const C_ST: usize = 0; // 0..16  : Poseidon2-16 state
const C_MID: usize = 16; // 16..32 : Intermediate external round state OR 10 partial S-box outputs
const C_LA: usize = 32; // 32..40 : Latched 8-felt val_cm digest for custody-note sponge
const C_IN0: usize = 40; // 40..45 : in0 5 limbs
const C_IN1: usize = 45; // 45..50 : in1 5 limbs
const C_ATT: usize = 50; // 50..55 : attached 5 limbs
const C_OUT0: usize = 55; // 55..60 : out0 5 limbs
const C_OUT1: usize = 60; // 60..65 : out1 5 limbs
const C_USR0: usize = 65; // 65..70 : user0 5 limbs
const C_USR1: usize = 70; // 70..75 : user1 5 limbs
// 75..95 (20 cols):
//   rows 0..128 -> 8 × (bit, acc) in cols 75..91 (cols 91..95 unused)
//   row  128    -> 4×2 cin bits (cols 75..83) + 4×3 cout bits (cols 83..95)
const C_BITS: usize = 75;

// Preprocessed columns (37, single-row only):
const P_PH0: usize = 0; // 0..6 : Poseidon2 phases 0..5
const P_CAP_DOM: usize = 6;
const P_CAP_INIT: usize = 7;
const P_SPONGE_CAP: usize = 8;
const P_ZERO_TO_LO: usize = 9;
const P_CONTRACT_TO_LO: usize = 10;
const P_LA_SET: usize = 11;
const P_LA_TO_LO: usize = 12;
const P_IN0_TO_LO: usize = 13;
const P_IN1_TO_LO: usize = 14;
const P_ATT_TO_LO: usize = 15;
const P_OUT0_TO_LO: usize = 16;
const P_OUT1_TO_LO: usize = 17;
const P_USR0_TO_LO: usize = 18;
const P_USR1_TO_LO: usize = 19;
const P_IN0_CHK: usize = 20;
const P_IN1_CHK: usize = 21;
const P_ATT_CHK: usize = 22;
const P_OUT_VAL0_CHK: usize = 23;
const P_OUT0_CHK: usize = 24;
const P_OUT_VAL1_CHK: usize = 25;
const P_OUT1_CHK: usize = 26;
const P_USR0_CHK: usize = 27;
const P_USR1_CHK: usize = 28;
const P_CONST_HOLD: usize = 29;
const P_BIT_START: usize = 30;
const P_BIT_STEP: usize = 31;
const P_BIT_ACTIVE: usize = 32;
const P_LIMB_END0: usize = 33;
const P_LIMB_END1: usize = 34;
const P_LIMB_END2: usize = 35;
const P_LIMB_END3: usize = 36;
// Note: `P_LIMB_END4` is checked using `P_LIMB_END3`? No — let's include `P_LIMB_END4` cleanly!
// Let's make `CUSTODY_PREP_W = 38` and add `P_LIMB_END4 = 37`.

#[inline(never)]
fn zeroize_digest(d: &mut KoalaDigest) {
    for el in d.iter_mut() {
        unsafe {
            core::ptr::write_volatile(el, F::ZERO);
        }
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Private witness for a Mode B `CustodyNote` input or output.
#[derive(Clone, Debug, Default)]
pub struct CustodyNoteWitness {
    pub active: bool,
    pub value: u128,
    pub blinding: KoalaDigest,
}

impl Drop for CustodyNoteWitness {
    fn drop(&mut self) {
        self.active.zeroize();
        self.value.zeroize();
        zeroize_digest(&mut self.blinding);
    }
}

/// Private witness for a shielded user output note emitted by a Mode B transformation.
#[derive(Clone, Debug, Default)]
pub struct CustodyUserOutputWitness {
    pub active: bool,
    pub owner_pk: KoalaDigest,
    pub value: u128,
    pub blinding: KoalaDigest,
}

impl Drop for CustodyUserOutputWitness {
    fn drop(&mut self) {
        self.active.zeroize();
        zeroize_digest(&mut self.owner_pk);
        self.value.zeroize();
        zeroize_digest(&mut self.blinding);
    }
}

/// Complete private witness for `CustodyTransformAir`.
#[derive(Clone, Debug, Default)]
pub struct CustodyTransformWitness {
    pub in_notes: [CustodyNoteWitness; 2],
    pub attached: CustodyNoteWitness,
    pub out_notes: [CustodyNoteWitness; 2],
    pub user_outputs: [CustodyUserOutputWitness; 2],
    pub burn_amount: u128,
}

/// Public statement for `CustodyTransformAir` (`100` KoalaBear field elements).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustodyTransformPublic {
    pub contract_digest: KoalaDigest,
    pub in_cm0: KoalaDigest,
    pub in_cm1: KoalaDigest,
    pub att_val_cm: KoalaDigest,
    pub out_val_cm0: KoalaDigest,
    pub out_cm0: KoalaDigest,
    pub out_val_cm1: KoalaDigest,
    pub out_cm1: KoalaDigest,
    pub user_cm0: KoalaDigest,
    pub user_cm1: KoalaDigest,
    pub burn_limbs: [F; 5],
    pub has_in0: bool,
    pub has_in1: bool,
    pub has_att: bool,
    pub has_out0: bool,
    pub has_out1: bool,
    pub has_user0: bool,
    pub has_user1: bool,
    pub context_digest: KoalaDigest,
}

impl CustodyTransformPublic {
    pub fn to_felts(&self) -> Vec<F> {
        let mut out = Vec::with_capacity(CUSTODY_PUB_N);
        out.extend_from_slice(&self.contract_digest);
        out.extend_from_slice(&self.in_cm0);
        out.extend_from_slice(&self.in_cm1);
        out.extend_from_slice(&self.att_val_cm);
        out.extend_from_slice(&self.out_val_cm0);
        out.extend_from_slice(&self.out_cm0);
        out.extend_from_slice(&self.out_val_cm1);
        out.extend_from_slice(&self.out_cm1);
        out.extend_from_slice(&self.user_cm0);
        out.extend_from_slice(&self.user_cm1);
        out.extend_from_slice(&self.burn_limbs);
        for b in [
            self.has_in0,
            self.has_in1,
            self.has_att,
            self.has_out0,
            self.has_out1,
            self.has_user0,
            self.has_user1,
        ] {
            out.push(if b { F::ONE } else { F::ZERO });
        }
        out.extend_from_slice(&self.context_digest);
        debug_assert_eq!(out.len(), CUSTODY_PUB_N);
        out
    }

    pub fn validate_public_invariants(&self) -> Result<u128, String> {
        let burn = try_limbs5_to_u128(&self.burn_limbs)?;
        let zero = [F::ZERO; 8];
        if !self.has_in0 && self.in_cm0 != zero {
            return Err("inactive in_cm0 must be zero".into());
        }
        if !self.has_in1 && self.in_cm1 != zero {
            return Err("inactive in_cm1 must be zero".into());
        }
        if !self.has_att && self.att_val_cm != zero {
            return Err("inactive att_val_cm must be zero".into());
        }
        if !self.has_out0 && (self.out_val_cm0 != zero || self.out_cm0 != zero) {
            return Err("inactive out0 commitments must be zero".into());
        }
        if !self.has_out1 && (self.out_val_cm1 != zero || self.out_cm1 != zero) {
            return Err("inactive out1 commitments must be zero".into());
        }
        if !self.has_user0 && self.user_cm0 != zero {
            return Err("inactive user_cm0 must be zero".into());
        }
        if !self.has_user1 && self.user_cm1 != zero {
            return Err("inactive user_cm1 must be zero".into());
        }
        // Reject duplicate active input/output commitments before STARK verification (`[ZK-AUD-01]`)
        if self.has_in0 && self.has_in1 && self.in_cm0 == self.in_cm1 {
            return Err("duplicate active input custody note commitment (in_cm0 == in_cm1)".into());
        }
        if self.has_out0 && self.has_out1 && (self.out_cm0 == self.out_cm1 || self.out_val_cm0 == self.out_val_cm1) {
            return Err("duplicate active output custody note commitment".into());
        }
        if self.has_user0 && self.has_user1 && self.user_cm0 == self.user_cm1 {
            return Err("duplicate active user output commitment (user_cm0 == user_cm1)".into());
        }
        Ok(burn)
    }

    /// Computes canonical `CustodyTransformPublic` from raw 32-byte host arguments.
    #[allow(clippy::too_many_arguments)]
    pub fn from_host_bytes(
        contract_addr: &[u8; 32],
        in_cms: &[[u8; 32]],
        att_val_cm: Option<[u8; 32]>,
        out_val_cms: &[[u8; 32]],
        user_cms: &[[u8; 32]],
        burn_amount: u128,
        context_hash: &[u8; 32],
    ) -> Result<Self, String> {
        if in_cms.len() > 2 {
            return Err(format!("at most 2 input CustodyNotes supported, got {}", in_cms.len()));
        }
        if out_val_cms.len() > 2 {
            return Err(format!("at most 2 output CustodyNotes supported, got {}", out_val_cms.len()));
        }
        if user_cms.len() > 2 {
            return Err(format!("at most 2 user output notes supported, got {}", user_cms.len()));
        }
        let contract_digest = koala_target_contract_to_digest(contract_addr);
        let zero = [F::ZERO; 8];
        let (has_in0, in_cm0) = match in_cms.first() {
            Some(b) => (true, bytes32_to_koala_strict(b)?),
            None => (false, zero),
        };
        let (has_in1, in_cm1) = match in_cms.get(1) {
            Some(b) => (true, bytes32_to_koala_strict(b)?),
            None => (false, zero),
        };
        let (has_att, att_d) = match att_val_cm {
            Some(b) => (true, bytes32_to_koala_strict(&b)?),
            None => (false, zero),
        };
        let (has_out0, out_val_cm0, out_cm0) = match out_val_cms.first() {
            Some(b) => {
                let vc = bytes32_to_koala_strict(b)?;
                let nc = koala_compute_custody_note_commitment(&contract_digest, &vc);
                (true, vc, nc)
            }
            None => (false, zero, zero),
        };
        let (has_out1, out_val_cm1, out_cm1) = match out_val_cms.get(1) {
            Some(b) => {
                let vc = bytes32_to_koala_strict(b)?;
                let nc = koala_compute_custody_note_commitment(&contract_digest, &vc);
                (true, vc, nc)
            }
            None => (false, zero, zero),
        };
        let (has_user0, user_cm0) = match user_cms.first() {
            Some(b) => (true, bytes32_to_koala_strict(b)?),
            None => (false, zero),
        };
        let (has_user1, user_cm1) = match user_cms.get(1) {
            Some(b) => (true, bytes32_to_koala_strict(b)?),
            None => (false, zero),
        };
        Ok(Self {
            contract_digest,
            in_cm0,
            in_cm1,
            att_val_cm: att_d,
            out_val_cm0,
            out_cm0,
            out_val_cm1,
            out_cm1,
            user_cm0,
            user_cm1,
            burn_limbs: u128_to_limbs5(burn_amount),
            has_in0,
            has_in1,
            has_att,
            has_out0,
            has_out1,
            has_user0,
            has_user1,
            context_digest: bytes32_to_koala_hashed(context_hash),
        })
    }

    pub fn out_note_cms_bytes(&self) -> Vec<[u8; 32]> {
        let mut res = Vec::new();
        if self.has_out0 {
            res.push(koala_digest_to_bytes32(&self.out_cm0));
        }
        if self.has_out1 {
            res.push(koala_digest_to_bytes32(&self.out_cm1));
        }
        res
    }
}

/// Derives the canonical `CustodyTransformPublic` from a valid witness and contract/context hashes.
pub fn derive_custody_transform_public(
    w: &CustodyTransformWitness,
    contract_addr: &[u8; 32],
    context_hash: &[u8; 32],
) -> CustodyTransformPublic {
    let contract_digest = koala_target_contract_to_digest(contract_addr);
    let native = [F::ZERO; 8];
    let zero = [F::ZERO; 8];

    let in_cm0 = if w.in_notes[0].active {
        let vc = koala_compute_value_commitment(&native, w.in_notes[0].value, &w.in_notes[0].blinding);
        koala_compute_custody_note_commitment(&contract_digest, &vc)
    } else {
        zero
    };
    let in_cm1 = if w.in_notes[1].active {
        let vc = koala_compute_value_commitment(&native, w.in_notes[1].value, &w.in_notes[1].blinding);
        koala_compute_custody_note_commitment(&contract_digest, &vc)
    } else {
        zero
    };
    let att_val_cm = if w.attached.active {
        koala_compute_value_commitment(&native, w.attached.value, &w.attached.blinding)
    } else {
        zero
    };
    let (out_val_cm0, out_cm0) = if w.out_notes[0].active {
        let vc = koala_compute_value_commitment(&native, w.out_notes[0].value, &w.out_notes[0].blinding);
        let nc = koala_compute_custody_note_commitment(&contract_digest, &vc);
        (vc, nc)
    } else {
        (zero, zero)
    };
    let (out_val_cm1, out_cm1) = if w.out_notes[1].active {
        let vc = koala_compute_value_commitment(&native, w.out_notes[1].value, &w.out_notes[1].blinding);
        let nc = koala_compute_custody_note_commitment(&contract_digest, &vc);
        (vc, nc)
    } else {
        (zero, zero)
    };
    let user_cm0 = if w.user_outputs[0].active {
        koala_compute_note_commitment(
            w.user_outputs[0].value,
            &w.user_outputs[0].owner_pk,
            &native,
            &w.user_outputs[0].blinding,
        )
    } else {
        zero
    };
    let user_cm1 = if w.user_outputs[1].active {
        koala_compute_note_commitment(
            w.user_outputs[1].value,
            &w.user_outputs[1].owner_pk,
            &native,
            &w.user_outputs[1].blinding,
        )
    } else {
        zero
    };

    CustodyTransformPublic {
        contract_digest,
        in_cm0,
        in_cm1,
        att_val_cm,
        out_val_cm0,
        out_cm0,
        out_val_cm1,
        out_cm1,
        user_cm0,
        user_cm1,
        burn_limbs: u128_to_limbs5(w.burn_amount),
        has_in0: w.in_notes[0].active,
        has_in1: w.in_notes[1].active,
        has_att: w.attached.active,
        has_out0: w.out_notes[0].active,
        has_out1: w.out_notes[1].active,
        has_user0: w.user_outputs[0].active,
        has_user1: w.user_outputs[1].active,
        context_digest: bytes32_to_koala_hashed(context_hash),
    }
}

pub fn validate_custody_transform_witness(
    w: &CustodyTransformWitness,
    pub_in: &CustodyTransformPublic,
) -> Result<(), String> {
    let burn = pub_in.validate_public_invariants()?;
    if burn != w.burn_amount {
        return Err("burn_amount does not match public burn_limbs".into());
    }
    if w.in_notes[0].active != pub_in.has_in0
        || w.in_notes[1].active != pub_in.has_in1
        || w.attached.active != pub_in.has_att
        || w.out_notes[0].active != pub_in.has_out0
        || w.out_notes[1].active != pub_in.has_out1
        || w.user_outputs[0].active != pub_in.has_user0
        || w.user_outputs[1].active != pub_in.has_user1
    {
        return Err("witness active flags do not match public has_* flags".into());
    }
    if (!w.in_notes[0].active && w.in_notes[0].value != 0)
        || (!w.in_notes[1].active && w.in_notes[1].value != 0)
        || (!w.attached.active && w.attached.value != 0)
        || (!w.out_notes[0].active && w.out_notes[0].value != 0)
        || (!w.out_notes[1].active && w.out_notes[1].value != 0)
        || (!w.user_outputs[0].active && w.user_outputs[0].value != 0)
        || (!w.user_outputs[1].active && w.user_outputs[1].value != 0)
    {
        return Err("inactive CustodyTransformWitness slot must have value 0".into());
    }
    let lhs = w.in_notes[0]
        .value
        .checked_add(w.in_notes[1].value)
        .and_then(|s| s.checked_add(w.attached.value))
        .ok_or_else(|| "CustodyTransform input sum overflow".to_string())?;
    let rhs = w.out_notes[0]
        .value
        .checked_add(w.out_notes[1].value)
        .and_then(|s| s.checked_add(w.user_outputs[0].value))
        .and_then(|s| s.checked_add(w.user_outputs[1].value))
        .and_then(|s| s.checked_add(w.burn_amount))
        .ok_or_else(|| "CustodyTransform output sum overflow".to_string())?;
    if lhs != rhs {
        return Err(format!(
            "CustodyTransform conservation violation: inputs {lhs} != outputs {rhs}"
        ));
    }
    let native = [F::ZERO; 8];
    if pub_in.has_in0 {
        let vc = koala_compute_value_commitment(&native, w.in_notes[0].value, &w.in_notes[0].blinding);
        if koala_compute_custody_note_commitment(&pub_in.contract_digest, &vc) != pub_in.in_cm0 {
            return Err("in_cm0 commitment mismatch".into());
        }
    }
    if pub_in.has_in1 {
        let vc = koala_compute_value_commitment(&native, w.in_notes[1].value, &w.in_notes[1].blinding);
        if koala_compute_custody_note_commitment(&pub_in.contract_digest, &vc) != pub_in.in_cm1 {
            return Err("in_cm1 commitment mismatch".into());
        }
    }
    if pub_in.has_att {
        let vc = koala_compute_value_commitment(&native, w.attached.value, &w.attached.blinding);
        if vc != pub_in.att_val_cm {
            return Err("att_val_cm commitment mismatch".into());
        }
    }
    if pub_in.has_out0 {
        let vc = koala_compute_value_commitment(&native, w.out_notes[0].value, &w.out_notes[0].blinding);
        if vc != pub_in.out_val_cm0
            || koala_compute_custody_note_commitment(&pub_in.contract_digest, &vc) != pub_in.out_cm0
        {
            return Err("out0 commitment mismatch".into());
        }
    }
    if pub_in.has_out1 {
        let vc = koala_compute_value_commitment(&native, w.out_notes[1].value, &w.out_notes[1].blinding);
        if vc != pub_in.out_val_cm1
            || koala_compute_custody_note_commitment(&pub_in.contract_digest, &vc) != pub_in.out_cm1
        {
            return Err("out1 commitment mismatch".into());
        }
    }
    if pub_in.has_user0 {
        let cm = koala_compute_note_commitment(
            w.user_outputs[0].value,
            &w.user_outputs[0].owner_pk,
            &native,
            &w.user_outputs[0].blinding,
        );
        if cm != pub_in.user_cm0 {
            return Err("user_cm0 commitment mismatch".into());
        }
    }
    if pub_in.has_user1 {
        let cm = koala_compute_note_commitment(
            w.user_outputs[1].value,
            &w.user_outputs[1].owner_pk,
            &native,
            &w.user_outputs[1].blinding,
        );
        if cm != pub_in.user_cm1 {
            return Err("user_cm1 commitment mismatch".into());
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Preprocessed & Main Trace Builders
// ---------------------------------------------------------------------------

const PREP_W_ACTUAL: usize = CUSTODY_PREP_W;
const P_LIMB_END4: usize = 37;

#[inline]
fn cube_f(x: F) -> F {
    x * x * x
}

#[inline]
fn cube_expr<E: Clone + core::ops::Mul<Output = E>>(x: E) -> E {
    x.clone() * x.clone() * x
}

#[inline]
fn make_cap(dom: u32) -> KoalaDigest {
    debug_assert!(dom < KOALABEAR_MODULUS);
    let mut cap = [F::ZERO; 8];
    cap[0] = F::from_u32(dom);
    cap
}

#[inline]
fn concat16(lo: KoalaDigest, hi: KoalaDigest) -> [F; 16] {
    let mut st = [F::ZERO; 16];
    st[0..8].copy_from_slice(&lo);
    st[8..16].copy_from_slice(&hi);
    st
}

fn fill_poseidon2_slot(m: &mut [F], slot: usize, init: [F; 16]) -> [F; 16] {
    let base = slot * CUSTODY_ROWS_PER_SLOT;
    let mut st = init;
    m[base * CUSTODY_MAIN_W..base * CUSTODY_MAIN_W + 16].copy_from_slice(&st);

    // Phase 0: initial_lin + RC_INIT[0], RC_INIT[1]
    let mut s = st;
    GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut s);
    for i in 0..16 {
        s[i] = cube_f(s[i] + RC_INIT[0][i]);
    }
    GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut s);
    m[base * CUSTODY_MAIN_W + C_MID..base * CUSTODY_MAIN_W + C_MID + 16].copy_from_slice(&s);
    for i in 0..16 {
        s[i] = cube_f(s[i] + RC_INIT[1][i]);
    }
    GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut s);
    st = s;
    m[(base + 1) * CUSTODY_MAIN_W..(base + 1) * CUSTODY_MAIN_W + 16].copy_from_slice(&st);

    // Phase 1: RC_INIT[2], RC_INIT[3]
    let mut s = st;
    for i in 0..16 {
        s[i] = cube_f(s[i] + RC_INIT[2][i]);
    }
    GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut s);
    m[(base + 1) * CUSTODY_MAIN_W + C_MID..(base + 1) * CUSTODY_MAIN_W + C_MID + 16]
        .copy_from_slice(&s);
    for i in 0..16 {
        s[i] = cube_f(s[i] + RC_INIT[3][i]);
    }
    GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut s);
    st = s;
    m[(base + 2) * CUSTODY_MAIN_W..(base + 2) * CUSTODY_MAIN_W + 16].copy_from_slice(&st);

    // Phase 2: internal rounds 0..10
    let mut s = st;
    for r in 0..10 {
        let y = cube_f(s[0] + RC_INT[r]);
        m[(base + 2) * CUSTODY_MAIN_W + C_MID + r] = y;
        s[0] = y;
        GenericPoseidon2LinearLayersKoalaBear::internal_linear_layer(&mut s);
    }
    st = s;
    m[(base + 3) * CUSTODY_MAIN_W..(base + 3) * CUSTODY_MAIN_W + 16].copy_from_slice(&st);

    // Phase 3: internal rounds 10..20
    let mut s = st;
    for r in 0..10 {
        let y = cube_f(s[0] + RC_INT[10 + r]);
        m[(base + 3) * CUSTODY_MAIN_W + C_MID + r] = y;
        s[0] = y;
        GenericPoseidon2LinearLayersKoalaBear::internal_linear_layer(&mut s);
    }
    st = s;
    m[(base + 4) * CUSTODY_MAIN_W..(base + 4) * CUSTODY_MAIN_W + 16].copy_from_slice(&st);

    // Phase 4: RC_FIN[0], RC_FIN[1]
    let mut s = st;
    for i in 0..16 {
        s[i] = cube_f(s[i] + RC_FIN[0][i]);
    }
    GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut s);
    m[(base + 4) * CUSTODY_MAIN_W + C_MID..(base + 4) * CUSTODY_MAIN_W + C_MID + 16]
        .copy_from_slice(&s);
    for i in 0..16 {
        s[i] = cube_f(s[i] + RC_FIN[1][i]);
    }
    GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut s);
    st = s;
    m[(base + 5) * CUSTODY_MAIN_W..(base + 5) * CUSTODY_MAIN_W + 16].copy_from_slice(&st);

    // Phase 5: RC_FIN[2], RC_FIN[3]
    let mut s = st;
    for i in 0..16 {
        s[i] = cube_f(s[i] + RC_FIN[2][i]);
    }
    GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut s);
    m[(base + 5) * CUSTODY_MAIN_W + C_MID..(base + 5) * CUSTODY_MAIN_W + C_MID + 16]
        .copy_from_slice(&s);
    for i in 0..16 {
        s[i] = cube_f(s[i] + RC_FIN[3][i]);
    }
    GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut s);
    st = s;
    m[(base + 6) * CUSTODY_MAIN_W..(base + 6) * CUSTODY_MAIN_W + 16].copy_from_slice(&st);
    st
}

fn set_latch_range(m: &mut [F], start: usize, end: usize, d: KoalaDigest) {
    for r in start..end {
        m[r * CUSTODY_MAIN_W + C_LA..r * CUSTODY_MAIN_W + C_LA + 8].copy_from_slice(&d);
    }
}

pub fn build_custody_prep_trace() -> RowMajorMatrix<F> {
    let mut p = F::zero_vec(CUSTODY_ROWS * PREP_W_ACTUAL);
    let set = |p: &mut [F], r: usize, c: usize, v: F| {
        p[r * PREP_W_ACTUAL + c] = v;
    };

    for s in 0..CUSTODY_SLOTS {
        for ph in 0..6 {
            set(&mut p, s * CUSTODY_ROWS_PER_SLOT + ph, P_PH0 + ph, F::ONE);
        }
    }
    for r in 0..(CUSTODY_ROWS - 1) {
        set(&mut p, r, P_CONST_HOLD, F::ONE);
    }

    let set_cap_init = |p: &mut [F], slot: usize, dom: u32| {
        let r = slot * CUSTODY_ROWS_PER_SLOT;
        set(p, r, P_CAP_INIT, F::ONE);
        set(p, r, P_CAP_DOM, F::from_u32(dom));
    };
    let set_sponge_cont = |p: &mut [F], prev_slot: usize| {
        set(p, prev_slot * CUSTODY_ROWS_PER_SLOT + 6, P_SPONGE_CAP, F::ONE);
    };

    // in0 val_cm (0..3) + note_cm (3..5)
    set_cap_init(&mut p, 0, DOM_VAL_CM);
    set(&mut p, 0 * 7, P_ZERO_TO_LO, F::ONE);
    set_sponge_cont(&mut p, 0);
    set(&mut p, 1 * 7, P_IN0_TO_LO, F::ONE);
    set_sponge_cont(&mut p, 1);
    set(&mut p, 2 * 7 + 6, P_LA_SET, F::ONE);
    set_cap_init(&mut p, 3, DOM_CUSTODY_NOTE);
    set(&mut p, 3 * 7, P_CONTRACT_TO_LO, F::ONE);
    set_sponge_cont(&mut p, 3);
    set(&mut p, 4 * 7, P_LA_TO_LO, F::ONE);
    set(&mut p, 4 * 7 + 6, P_IN0_CHK, F::ONE);

    // in1 val_cm (5..8) + note_cm (8..10)
    set_cap_init(&mut p, 5, DOM_VAL_CM);
    set(&mut p, 5 * 7, P_ZERO_TO_LO, F::ONE);
    set_sponge_cont(&mut p, 5);
    set(&mut p, 6 * 7, P_IN1_TO_LO, F::ONE);
    set_sponge_cont(&mut p, 6);
    set(&mut p, 7 * 7 + 6, P_LA_SET, F::ONE);
    set_cap_init(&mut p, 8, DOM_CUSTODY_NOTE);
    set(&mut p, 8 * 7, P_CONTRACT_TO_LO, F::ONE);
    set_sponge_cont(&mut p, 8);
    set(&mut p, 9 * 7, P_LA_TO_LO, F::ONE);
    set(&mut p, 9 * 7 + 6, P_IN1_CHK, F::ONE);

    // att val_cm (10..13)
    set_cap_init(&mut p, 10, DOM_VAL_CM);
    set(&mut p, 10 * 7, P_ZERO_TO_LO, F::ONE);
    set_sponge_cont(&mut p, 10);
    set(&mut p, 11 * 7, P_ATT_TO_LO, F::ONE);
    set_sponge_cont(&mut p, 11);
    set(&mut p, 12 * 7 + 6, P_ATT_CHK, F::ONE);

    // out0 val_cm (13..16) + note_cm (16..18)
    set_cap_init(&mut p, 13, DOM_VAL_CM);
    set(&mut p, 13 * 7, P_ZERO_TO_LO, F::ONE);
    set_sponge_cont(&mut p, 13);
    set(&mut p, 14 * 7, P_OUT0_TO_LO, F::ONE);
    set_sponge_cont(&mut p, 14);
    set(&mut p, 15 * 7 + 6, P_OUT_VAL0_CHK, F::ONE);
    set(&mut p, 15 * 7 + 6, P_LA_SET, F::ONE);
    set_cap_init(&mut p, 16, DOM_CUSTODY_NOTE);
    set(&mut p, 16 * 7, P_CONTRACT_TO_LO, F::ONE);
    set_sponge_cont(&mut p, 16);
    set(&mut p, 17 * 7, P_LA_TO_LO, F::ONE);
    set(&mut p, 17 * 7 + 6, P_OUT0_CHK, F::ONE);

    // out1 val_cm (18..21) + note_cm (21..23)
    set_cap_init(&mut p, 18, DOM_VAL_CM);
    set(&mut p, 18 * 7, P_ZERO_TO_LO, F::ONE);
    set_sponge_cont(&mut p, 18);
    set(&mut p, 19 * 7, P_OUT1_TO_LO, F::ONE);
    set_sponge_cont(&mut p, 19);
    set(&mut p, 20 * 7 + 6, P_OUT_VAL1_CHK, F::ONE);
    set(&mut p, 20 * 7 + 6, P_LA_SET, F::ONE);
    set_cap_init(&mut p, 21, DOM_CUSTODY_NOTE);
    set(&mut p, 21 * 7, P_CONTRACT_TO_LO, F::ONE);
    set_sponge_cont(&mut p, 21);
    set(&mut p, 22 * 7, P_LA_TO_LO, F::ONE);
    set(&mut p, 22 * 7 + 6, P_OUT1_CHK, F::ONE);

    // user0 note_cm (23..27)
    set_cap_init(&mut p, 23, DOM_NOTE_CM);
    set_sponge_cont(&mut p, 23);
    set(&mut p, 24 * 7, P_ZERO_TO_LO, F::ONE);
    set_sponge_cont(&mut p, 24);
    set(&mut p, 25 * 7, P_USR0_TO_LO, F::ONE);
    set_sponge_cont(&mut p, 25);
    set(&mut p, 26 * 7 + 6, P_USR0_CHK, F::ONE);

    // user1 note_cm (27..31)
    set_cap_init(&mut p, 27, DOM_NOTE_CM);
    set_sponge_cont(&mut p, 27);
    set(&mut p, 28 * 7, P_ZERO_TO_LO, F::ONE);
    set_sponge_cont(&mut p, 28);
    set(&mut p, 29 * 7, P_USR1_TO_LO, F::ONE);
    set_sponge_cont(&mut p, 29);
    set(&mut p, 30 * 7 + 6, P_USR1_CHK, F::ONE);

    // 8 × 128-bit range proofs on rows 0..128 (4 × 26 + 1 × 24)
    let limb_specs = [
        (0usize, 26usize, P_LIMB_END0),
        (26, 26, P_LIMB_END1),
        (52, 26, P_LIMB_END2),
        (78, 26, P_LIMB_END3),
        (104, 24, P_LIMB_END4),
    ];
    for &(start, bits, end_col) in &limb_specs {
        set(&mut p, start, P_BIT_START, F::ONE);
        for j in 0..bits {
            set(&mut p, start + j, P_BIT_ACTIVE, F::ONE);
            if j + 1 < bits {
                set(&mut p, start + j, P_BIT_STEP, F::ONE);
            }
        }
        set(&mut p, start + bits - 1, end_col, F::ONE);
    }

    RowMajorMatrix::new(p, PREP_W_ACTUAL)
}

pub fn build_custody_main_trace_unchecked(
    w: &CustodyTransformWitness,
    pub_in: &CustodyTransformPublic,
) -> RowMajorMatrix<F> {
    let mut m = F::zero_vec(CUSTODY_ROWS * CUSTODY_MAIN_W);
    let in0_l = u128_to_limbs5(w.in_notes[0].value);
    let in1_l = u128_to_limbs5(w.in_notes[1].value);
    let att_l = u128_to_limbs5(w.attached.value);
    let out0_l = u128_to_limbs5(w.out_notes[0].value);
    let out1_l = u128_to_limbs5(w.out_notes[1].value);
    let usr0_l = u128_to_limbs5(w.user_outputs[0].value);
    let usr1_l = u128_to_limbs5(w.user_outputs[1].value);
    let native = [F::ZERO; 8];

    // Constant value limb columns across all 256 rows
    for r in 0..CUSTODY_ROWS {
        let base = r * CUSTODY_MAIN_W;
        m[base + C_IN0..base + C_IN0 + 5].copy_from_slice(&in0_l);
        m[base + C_IN1..base + C_IN1 + 5].copy_from_slice(&in1_l);
        m[base + C_ATT..base + C_ATT + 5].copy_from_slice(&att_l);
        m[base + C_OUT0..base + C_OUT0 + 5].copy_from_slice(&out0_l);
        m[base + C_OUT1..base + C_OUT1 + 5].copy_from_slice(&out1_l);
        m[base + C_USR0..base + C_USR0 + 5].copy_from_slice(&usr0_l);
        m[base + C_USR1..base + C_USR1 + 5].copy_from_slice(&usr1_l);
    }

    // in0 (0..5)
    let out = fill_poseidon2_slot(&mut m, 0, concat16(native, make_cap(DOM_VAL_CM)));
    let out = fill_poseidon2_slot(&mut m, 1, concat16(limbs5_pad8(in0_l), out[8..16].try_into().unwrap()));
    let out = fill_poseidon2_slot(&mut m, 2, concat16(w.in_notes[0].blinding, out[8..16].try_into().unwrap()));
    let in0_vc: KoalaDigest = out[0..8].try_into().unwrap();
    set_latch_range(&mut m, 3 * 7, 8 * 7, in0_vc);
    let out = fill_poseidon2_slot(&mut m, 3, concat16(pub_in.contract_digest, make_cap(DOM_CUSTODY_NOTE)));
    let _ = fill_poseidon2_slot(&mut m, 4, concat16(in0_vc, out[8..16].try_into().unwrap()));

    // in1 (5..10)
    let out = fill_poseidon2_slot(&mut m, 5, concat16(native, make_cap(DOM_VAL_CM)));
    let out = fill_poseidon2_slot(&mut m, 6, concat16(limbs5_pad8(in1_l), out[8..16].try_into().unwrap()));
    let out = fill_poseidon2_slot(&mut m, 7, concat16(w.in_notes[1].blinding, out[8..16].try_into().unwrap()));
    let in1_vc: KoalaDigest = out[0..8].try_into().unwrap();
    set_latch_range(&mut m, 8 * 7, 16 * 7, in1_vc);
    let out = fill_poseidon2_slot(&mut m, 8, concat16(pub_in.contract_digest, make_cap(DOM_CUSTODY_NOTE)));
    let _ = fill_poseidon2_slot(&mut m, 9, concat16(in1_vc, out[8..16].try_into().unwrap()));

    // att (10..13)
    let out = fill_poseidon2_slot(&mut m, 10, concat16(native, make_cap(DOM_VAL_CM)));
    let out = fill_poseidon2_slot(&mut m, 11, concat16(limbs5_pad8(att_l), out[8..16].try_into().unwrap()));
    let _ = fill_poseidon2_slot(&mut m, 12, concat16(w.attached.blinding, out[8..16].try_into().unwrap()));

    // out0 (13..18)
    let out = fill_poseidon2_slot(&mut m, 13, concat16(native, make_cap(DOM_VAL_CM)));
    let out = fill_poseidon2_slot(&mut m, 14, concat16(limbs5_pad8(out0_l), out[8..16].try_into().unwrap()));
    let out = fill_poseidon2_slot(&mut m, 15, concat16(w.out_notes[0].blinding, out[8..16].try_into().unwrap()));
    let out0_vc: KoalaDigest = out[0..8].try_into().unwrap();
    set_latch_range(&mut m, 16 * 7, 21 * 7, out0_vc);
    let out = fill_poseidon2_slot(&mut m, 16, concat16(pub_in.contract_digest, make_cap(DOM_CUSTODY_NOTE)));
    let _ = fill_poseidon2_slot(&mut m, 17, concat16(out0_vc, out[8..16].try_into().unwrap()));

    // out1 (18..23)
    let out = fill_poseidon2_slot(&mut m, 18, concat16(native, make_cap(DOM_VAL_CM)));
    let out = fill_poseidon2_slot(&mut m, 19, concat16(limbs5_pad8(out1_l), out[8..16].try_into().unwrap()));
    let out = fill_poseidon2_slot(&mut m, 20, concat16(w.out_notes[1].blinding, out[8..16].try_into().unwrap()));
    let out1_vc: KoalaDigest = out[0..8].try_into().unwrap();
    set_latch_range(&mut m, 21 * 7, CUSTODY_ROWS, out1_vc);
    let out = fill_poseidon2_slot(&mut m, 21, concat16(pub_in.contract_digest, make_cap(DOM_CUSTODY_NOTE)));
    let _ = fill_poseidon2_slot(&mut m, 22, concat16(out1_vc, out[8..16].try_into().unwrap()));

    // user0 (23..27)
    let out = fill_poseidon2_slot(&mut m, 23, concat16(w.user_outputs[0].owner_pk, make_cap(DOM_NOTE_CM)));
    let out = fill_poseidon2_slot(&mut m, 24, concat16(native, out[8..16].try_into().unwrap()));
    let out = fill_poseidon2_slot(&mut m, 25, concat16(limbs5_pad8(usr0_l), out[8..16].try_into().unwrap()));
    let _ = fill_poseidon2_slot(&mut m, 26, concat16(w.user_outputs[0].blinding, out[8..16].try_into().unwrap()));

    // user1 (27..31)
    let out = fill_poseidon2_slot(&mut m, 27, concat16(w.user_outputs[1].owner_pk, make_cap(DOM_NOTE_CM)));
    let out = fill_poseidon2_slot(&mut m, 28, concat16(native, out[8..16].try_into().unwrap()));
    let out = fill_poseidon2_slot(&mut m, 29, concat16(limbs5_pad8(usr1_l), out[8..16].try_into().unwrap()));
    let _ = fill_poseidon2_slot(&mut m, 30, concat16(w.user_outputs[1].blinding, out[8..16].try_into().unwrap()));

    // 8 × 128-bit binary decomposition on rows 0..128
    let vals = [
        w.in_notes[0].value,
        w.in_notes[1].value,
        w.attached.value,
        w.out_notes[0].value,
        w.out_notes[1].value,
        w.user_outputs[0].value,
        w.user_outputs[1].value,
        w.burn_amount,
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
                m[r * CUSTODY_MAIN_W + C_BITS + 2 * vi] = F::from_u32(bit);
                m[r * CUSTODY_MAIN_W + C_BITS + 2 * vi + 1] = F::from_u32(acc);
            }
        }
    }

    // Row 128: exact carries for 128-bit conservation:
    //   cin[k] in {0..2} -> 2 bits (cols C_BITS + 2*k, C_BITS + 2*k + 1)
    //   cout[k] in {0..4} -> 3 bits (cols C_BITS + 8 + 3*k .. +3)
    let burn_l = pub_in.burn_limbs;
    let mut cin = 0u64;
    let mut cout = 0u64;
    for k in 0..4 {
        let lsum = in0_l[k].as_canonical_u32() as u64
            + in1_l[k].as_canonical_u32() as u64
            + att_l[k].as_canonical_u32() as u64
            + cin;
        cin = lsum >> 26;
        let rsum = out0_l[k].as_canonical_u32() as u64
            + out1_l[k].as_canonical_u32() as u64
            + usr0_l[k].as_canonical_u32() as u64
            + usr1_l[k].as_canonical_u32() as u64
            + burn_l[k].as_canonical_u32() as u64
            + cout;
        cout = rsum >> 26;
        m[128 * CUSTODY_MAIN_W + C_BITS + 2 * k] = F::from_u32((cin & 1) as u32);
        m[128 * CUSTODY_MAIN_W + C_BITS + 2 * k + 1] = F::from_u32(((cin >> 1) & 1) as u32);
        m[128 * CUSTODY_MAIN_W + C_BITS + 8 + 3 * k] = F::from_u32((cout & 1) as u32);
        m[128 * CUSTODY_MAIN_W + C_BITS + 8 + 3 * k + 1] = F::from_u32(((cout >> 1) & 1) as u32);
        m[128 * CUSTODY_MAIN_W + C_BITS + 8 + 3 * k + 2] = F::from_u32(((cout >> 2) & 1) as u32);
    }

    RowMajorMatrix::new(m, CUSTODY_MAIN_W)
}

// ---------------------------------------------------------------------------
// AIR Definition
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Default)]
pub struct CustodyTransformAir;

impl BaseAir<F> for CustodyTransformAir {
    fn width(&self) -> usize {
        CUSTODY_MAIN_W
    }
    fn preprocessed_width(&self) -> usize {
        PREP_W_ACTUAL
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        Some(build_custody_prep_trace())
    }
    fn preprocessed_next_row_columns(&self) -> Vec<usize> {
        vec![]
    }
    fn num_public_values(&self) -> usize {
        CUSTODY_PUB_N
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

impl<AB: AirBuilder<F = F>> Air<AB> for CustodyTransformAir {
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
        assert_eq!(pv.len(), CUSTODY_PUB_N);

        // 1. Poseidon2-16 permutation (6-phase degree-4)
        eval_ext_phase(builder, &local, &next, p[P_PH0].clone(), &RC_INIT[0], &RC_INIT[1], true);
        eval_ext_phase(builder, &local, &next, p[P_PH0 + 1].clone(), &RC_INIT[2], &RC_INIT[3], false);
        eval_int_phase(builder, &local, &next, p[P_PH0 + 2].clone(), &RC_INT[0..10]);
        eval_int_phase(builder, &local, &next, p[P_PH0 + 3].clone(), &RC_INT[10..20]);
        eval_ext_phase(builder, &local, &next, p[P_PH0 + 4].clone(), &RC_FIN[0], &RC_FIN[1], false);
        eval_ext_phase(builder, &local, &next, p[P_PH0 + 5].clone(), &RC_FIN[2], &RC_FIN[3], false);

        let one = AB::Expr::ONE;
        let two = AB::Expr::from_u32(2);
        let four = AB::Expr::from_u32(4);

        // 2. Constant value columns & latch propagation
        let chold = p[P_CONST_HOLD].clone();
        for c in C_IN0..C_USR1 + 5 {
            builder.assert_zero(chold.clone() * (next[c].clone() - local[c].clone()));
        }
        let la_hold = chold * (one.clone() - p[P_LA_SET].clone());
        for k in 0..8 {
            builder.assert_zero(la_hold.clone() * (next[C_LA + k].clone() - local[C_LA + k].clone()));
            builder.assert_zero(p[P_LA_SET].clone() * (next[C_LA + k].clone() - local[C_ST + k].clone()));
        }

        // 3. Sponge capacity & rate wiring
        builder.assert_zero(p[P_CAP_INIT].clone() * (local[C_ST + 8].clone() - p[P_CAP_DOM].clone()));
        for k in 1..8 {
            builder.assert_zero(p[P_CAP_INIT].clone() * local[C_ST + 8 + k].clone());
        }
        for k in 0..8 {
            builder.assert_zero(
                p[P_SPONGE_CAP].clone() * (next[C_ST + 8 + k].clone() - local[C_ST + 8 + k].clone()),
            );
            builder.assert_zero(p[P_ZERO_TO_LO].clone() * local[C_ST + k].clone());
            builder.assert_zero(
                p[P_CONTRACT_TO_LO].clone() * (local[C_ST + k].clone() - pv[k].clone()),
            );
            builder.assert_zero(
                p[P_LA_TO_LO].clone() * (local[C_ST + k].clone() - local[C_LA + k].clone()),
            );
            let v_in0 = if k < 5 { local[C_IN0 + k].clone() } else { AB::Expr::ZERO };
            let v_in1 = if k < 5 { local[C_IN1 + k].clone() } else { AB::Expr::ZERO };
            let v_att = if k < 5 { local[C_ATT + k].clone() } else { AB::Expr::ZERO };
            let v_out0 = if k < 5 { local[C_OUT0 + k].clone() } else { AB::Expr::ZERO };
            let v_out1 = if k < 5 { local[C_OUT1 + k].clone() } else { AB::Expr::ZERO };
            let v_usr0 = if k < 5 { local[C_USR0 + k].clone() } else { AB::Expr::ZERO };
            let v_usr1 = if k < 5 { local[C_USR1 + k].clone() } else { AB::Expr::ZERO };
            builder.assert_zero(p[P_IN0_TO_LO].clone() * (local[C_ST + k].clone() - v_in0));
            builder.assert_zero(p[P_IN1_TO_LO].clone() * (local[C_ST + k].clone() - v_in1));
            builder.assert_zero(p[P_ATT_TO_LO].clone() * (local[C_ST + k].clone() - v_att));
            builder.assert_zero(p[P_OUT0_TO_LO].clone() * (local[C_ST + k].clone() - v_out0));
            builder.assert_zero(p[P_OUT1_TO_LO].clone() * (local[C_ST + k].clone() - v_out1));
            builder.assert_zero(p[P_USR0_TO_LO].clone() * (local[C_ST + k].clone() - v_usr0));
            builder.assert_zero(p[P_USR1_TO_LO].clone() * (local[C_ST + k].clone() - v_usr1));
        }

        // 4. Public commitment checks (gated by active flags pv[85..92])
        let has_in0 = pv[85].clone();
        let has_in1 = pv[86].clone();
        let has_att = pv[87].clone();
        let has_out0 = pv[88].clone();
        let has_out1 = pv[89].clone();
        let has_usr0 = pv[90].clone();
        let has_usr1 = pv[91].clone();
        for k in 0..8 {
            builder.assert_zero(p[P_IN0_CHK].clone() * has_in0.clone() * (local[C_ST + k].clone() - pv[8 + k].clone()));
            builder.assert_zero(p[P_IN1_CHK].clone() * has_in1.clone() * (local[C_ST + k].clone() - pv[16 + k].clone()));
            builder.assert_zero(p[P_ATT_CHK].clone() * has_att.clone() * (local[C_ST + k].clone() - pv[24 + k].clone()));
            builder.assert_zero(p[P_OUT_VAL0_CHK].clone() * has_out0.clone() * (local[C_ST + k].clone() - pv[32 + k].clone()));
            builder.assert_zero(p[P_OUT0_CHK].clone() * has_out0.clone() * (local[C_ST + k].clone() - pv[40 + k].clone()));
            builder.assert_zero(p[P_OUT_VAL1_CHK].clone() * has_out1.clone() * (local[C_ST + k].clone() - pv[48 + k].clone()));
            builder.assert_zero(p[P_OUT1_CHK].clone() * has_out1.clone() * (local[C_ST + k].clone() - pv[56 + k].clone()));
            builder.assert_zero(p[P_USR0_CHK].clone() * has_usr0.clone() * (local[C_ST + k].clone() - pv[64 + k].clone()));
            builder.assert_zero(p[P_USR1_CHK].clone() * has_usr1.clone() * (local[C_ST + k].clone() - pv[72 + k].clone()));
        }

        // 5. Row 0: active flags boolean & inactive values forced to 0
        {
            let mut r0 = builder.when_first_row();
            let flag_cols = [
                (has_in0.clone(), C_IN0),
                (has_in1.clone(), C_IN1),
                (has_att.clone(), C_ATT),
                (has_out0.clone(), C_OUT0),
                (has_out1.clone(), C_OUT1),
                (has_usr0.clone(), C_USR0),
                (has_usr1.clone(), C_USR1),
            ];
            for (fl, col) in flag_cols {
                r0.assert_bool(fl.clone());
                for k in 0..5 {
                    r0.assert_zero((one.clone() - fl.clone()) * local[col + k].clone());
                }
            }
        }

        // 6. 8 × 128-bit binary range proofs (rows 0..128)
        for vi in 0..8 {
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
            builder.assert_zero(sel.clone() * (local[C_BITS + 5].clone() - local[C_ATT + k].clone()));
            builder.assert_zero(sel.clone() * (local[C_BITS + 7].clone() - local[C_OUT0 + k].clone()));
            builder.assert_zero(sel.clone() * (local[C_BITS + 9].clone() - local[C_OUT1 + k].clone()));
            builder.assert_zero(sel.clone() * (local[C_BITS + 11].clone() - local[C_USR0 + k].clone()));
            builder.assert_zero(sel.clone() * (local[C_BITS + 13].clone() - local[C_USR1 + k].clone()));
            builder.assert_zero(sel * (local[C_BITS + 15].clone() - pv[80 + k].clone()));
        }

        // 7. Exact 128-bit integer value conservation on row 128 (via next of P_LIMB_END4)
        let csel = p[P_LIMB_END4].clone();
        let base26 = AB::Expr::from_u32(1 << 26);
        for i in 0..20 {
            let cb = next[C_BITS + i].clone();
            builder.assert_zero(csel.clone() * cb.clone() * (one.clone() - cb));
        }
        let cin = |k: usize| {
            next[C_BITS + 2 * k].clone() + two.clone() * next[C_BITS + 2 * k + 1].clone()
        };
        let cout = |k: usize| {
            next[C_BITS + 8 + 3 * k].clone()
                + two.clone() * next[C_BITS + 8 + 3 * k + 1].clone()
                + four.clone() * next[C_BITS + 8 + 3 * k + 2].clone()
        };
        for k in 0..5 {
            let prev_cin = if k == 0 { AB::Expr::ZERO } else { cin(k - 1) };
            let prev_cout = if k == 0 { AB::Expr::ZERO } else { cout(k - 1) };
            let next_cin = if k < 4 { cin(k) } else { AB::Expr::ZERO };
            let next_cout = if k < 4 { cout(k) } else { AB::Expr::ZERO };
            let lhs = local[C_IN0 + k].clone()
                + local[C_IN1 + k].clone()
                + local[C_ATT + k].clone()
                + prev_cin
                - base26.clone() * next_cin;
            let rhs = local[C_OUT0 + k].clone()
                + local[C_OUT1 + k].clone()
                + local[C_USR0 + k].clone()
                + local[C_USR1 + k].clone()
                + pv[80 + k].clone()
                + prev_cout
                - base26.clone() * next_cout;
            builder.assert_zero(csel.clone() * (lhs - rhs));
        }
    }
}

// ---------------------------------------------------------------------------
// Cached Preprocessed VK + Prover & Verifier
// ---------------------------------------------------------------------------

struct CachedCustodyPreprocessed {
    verify_cfg: LeafCfg,
    prover_data: PreprocessedProverData<LeafCfg>,
    verifier_key: PreprocessedVerifierKey<LeafCfg>,
    verifier_id: [u8; 32],
}

static CUSTODY_PREPROCESSED: OnceLock<CachedCustodyPreprocessed> = OnceLock::new();
static CUSTODY_PREPROCESSED_V16: OnceLock<CachedCustodyPreprocessed> = OnceLock::new();

fn build_custody_preprocessed(protocol_version: u32) -> CachedCustodyPreprocessed {
    let (cfg, _, _, _) = make_standalone_stark_config_for_protocol([0u8; 32], protocol_version);
    let air = CustodyTransformAir;
    let (prover_data, verifier_key) = setup_preprocessed(&cfg, &air, CUSTODY_LOG_ROWS)
        .expect("CustodyTransformAir preprocessed setup")
        .expect("CustodyTransformAir has preprocessed columns");

    let num_queries = if protocol_version >= 17 {
        LEAF_NUM_QUERIES
    } else {
        LEAF_NUM_QUERIES_V16
    };
    let mut hasher = Sha3_256::new();
    hasher.update(b"fort:v087:verifier:custody-transform:v2:");
    hasher.update(&(LEAF_LOG_BLOWUP as u32).to_le_bytes());
    hasher.update(&(num_queries as u32).to_le_bytes());
    hasher.update(&(LEAF_POW_BITS as u32).to_le_bytes());
    hasher.update(&(LEAF_COMMIT_POW_BITS as u32).to_le_bytes());
    hasher.update(&(STANDALONE_BATCH_POW_BITS as u32).to_le_bytes());
    hasher.update(&(STANDALONE_OOD_POW_BITS as u32).to_le_bytes());
    hasher.update(&(LEAF_CAP_HEIGHT as u32).to_le_bytes());
    hasher.update(&(LEAF_LOG_FINAL_POLY_LEN as u32).to_le_bytes());
    hasher.update(&(LEAF_NUM_RANDOM_CODEWORDS as u32).to_le_bytes());
    hasher.update(&(LEAF_SALT as u32).to_le_bytes());
    for root in verifier_key.commitment.roots() {
        for el in root {
            hasher.update(el.as_canonical_u32().to_le_bytes());
        }
    }
    let verifier_id: [u8; 32] = hasher.finalize().into();

    CachedCustodyPreprocessed {
        verify_cfg: cfg,
        prover_data,
        verifier_key,
        verifier_id,
    }
}

fn custody_preprocessed() -> &'static CachedCustodyPreprocessed {
    custody_preprocessed_for_protocol(17)
}

fn custody_preprocessed_for_protocol(protocol_version: u32) -> &'static CachedCustodyPreprocessed {
    if protocol_version >= 17 {
        CUSTODY_PREPROCESSED.get_or_init(|| build_custody_preprocessed(17))
    } else {
        CUSTODY_PREPROCESSED_V16.get_or_init(|| build_custody_preprocessed(16))
    }
}

/// Protocol-version-aware `CustodyTransformAir` verifier ID (`G2.1`: `< 17` pins `q = 52`, `>= 17` pins `q = 54`).
pub fn custody_transform_verifier_id_for_protocol(protocol_version: u32) -> [u8; 32] {
    custody_preprocessed_for_protocol(protocol_version).verifier_id
}

pub fn custody_transform_verifier_id() -> [u8; 32] {
    custody_transform_verifier_id_for_protocol(17)
}

pub fn encode_custody_transform_proof(proof: &LeafProof) -> Result<Vec<u8>, String> {
    let body = postcard::to_allocvec(proof)
        .map_err(|e| format!("encode custody transform proof: {e}"))?;
    let total = CUSTODY_PROOF_MAGIC.len() + body.len();
    if total > MAX_CUSTODY_TRANSFORM_PROOF_BYTES {
        return Err(format!(
            "custody transform proof size {total} exceeds MAX_CUSTODY_TRANSFORM_PROOF_BYTES {MAX_CUSTODY_TRANSFORM_PROOF_BYTES}"
        ));
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(CUSTODY_PROOF_MAGIC);
    out.extend_from_slice(&body);
    Ok(out)
}

pub fn decode_custody_transform_proof(bytes: &[u8]) -> Result<LeafProof, String> {
    if bytes.len() <= CUSTODY_PROOF_MAGIC.len()
        || bytes.len() > MAX_CUSTODY_TRANSFORM_PROOF_BYTES
    {
        return Err(format!(
            "invalid custody transform proof length {}",
            bytes.len()
        ));
    }
    let body = bytes
        .strip_prefix(CUSTODY_PROOF_MAGIC)
        .ok_or_else(|| "wrong custody transform proof magic (expected FTCSTY01)".to_string())?;
    let proof: LeafProof = postcard::from_bytes(body)
        .map_err(|e| format!("decode custody transform proof: {e}"))?;
    let canonical = postcard::to_allocvec(&proof)
        .map_err(|e| format!("re-encode custody transform proof: {e}"))?;
    if canonical != body {
        return Err("non-canonical custody transform proof encoding".into());
    }
    Ok(proof)
}

pub fn prove_custody_transform(
    witness: &CustodyTransformWitness,
    pub_in: &CustodyTransformPublic,
    zk_seed: [u8; 32],
) -> Result<Vec<u8>, String> {
    prove_custody_transform_for_protocol(witness, pub_in, zk_seed, 17)
}

/// Protocol-version-aware `CustodyTransformAir` prover (`G2.1`: `< 17` uses `q = 52`, `>= 17` uses `q = 54`).
pub fn prove_custody_transform_for_protocol(
    witness: &CustodyTransformWitness,
    pub_in: &CustodyTransformPublic,
    mut zk_seed: [u8; 32],
    protocol_version: u32,
) -> Result<Vec<u8>, String> {
    if zk_seed == [0u8; 32] {
        return Err("zk_seed must be non-zero random entropy".into());
    }
    let seed = zeroize::Zeroizing::new(zk_seed);
    zk_seed.zeroize();
    validate_custody_transform_witness(witness, pub_in)?;
    let trace = build_custody_main_trace_unchecked(witness, pub_in);
    let pvs = pub_in.to_felts();
    let (cfg, _, _, _) = make_standalone_stark_config_for_protocol(*seed, protocol_version);
    drop(seed);
    let prep = custody_preprocessed_for_protocol(protocol_version);
    let proof = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        prove_with_preprocessed(
            &cfg,
            &CustodyTransformAir,
            trace,
            &pvs,
            Some(&prep.prover_data),
        )
    })) {
        Ok(res) => res.map_err(|e| format!("CustodyTransformAir prove failed: {e:?}"))?,
        Err(_) => {
            return Err(
                "debug_assertions check_constraints rejected unsatisfied CustodyTransformAir trace"
                    .into(),
            );
        }
    };
    encode_custody_transform_proof(&proof)
}

#[cfg(test)]
pub fn prove_custody_transform_unchecked(
    witness: &CustodyTransformWitness,
    pub_in: &CustodyTransformPublic,
    zk_seed: [u8; 32],
) -> Result<Vec<u8>, String> {
    let trace = build_custody_main_trace_unchecked(witness, pub_in);
    let pvs = pub_in.to_felts();
    let (cfg, _, _, _) = make_standalone_stark_config_for_protocol(zk_seed, 17);
    let prep = custody_preprocessed();
    let proof = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        prove_with_preprocessed(
            &cfg,
            &CustodyTransformAir,
            trace,
            &pvs,
            Some(&prep.prover_data),
        )
    })) {
        Ok(res) => res.map_err(|e| format!("CustodyTransformAir prove failed: {e:?}"))?,
        Err(_) => {
            return Err(
                "debug_assertions check_constraints rejected unsatisfied CustodyTransformAir trace"
                    .into(),
            );
        }
    };
    encode_custody_transform_proof(&proof)
}

pub fn verify_custody_transform(
    proof_bytes: &[u8],
    pub_in: &CustodyTransformPublic,
) -> Result<(), String> {
    verify_custody_transform_for_protocol(proof_bytes, pub_in, 17)
}

/// Protocol-version-aware `CustodyTransformAir` verifier (`G2.1`: `< 17` enforces `q = 52`, `>= 17` enforces `q = 54`).
pub fn verify_custody_transform_for_protocol(
    proof_bytes: &[u8],
    pub_in: &CustodyTransformPublic,
    protocol_version: u32,
) -> Result<(), String> {
    pub_in.validate_public_invariants()?;
    let proof = decode_custody_transform_proof(proof_bytes)?;
    let pvs = pub_in.to_felts();
    let prep = custody_preprocessed_for_protocol(protocol_version);
    verify_with_preprocessed(
        &prep.verify_cfg,
        &CustodyTransformAir,
        &proof,
        &pvs,
        Some(&prep.verifier_key),
    )
    .map_err(|e| format!("CustodyTransformAir verification failed: {e:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_digest(seed: u32) -> KoalaDigest {
        std::array::from_fn(|i| F::from_u32(seed * 131 + i as u32 + 7))
    }

    #[test]
    fn custody_transform_air_proves_split_merge_payout_burn_and_rejects_inflation() {
        let contract = [0xC1u8; 32];
        let ctx_hash = [0x42u8; 32];
        let w = CustodyTransformWitness {
            in_notes: [
                CustodyNoteWitness {
                    active: true,
                    value: 5_000_000_000_000_000_000u128, // 5 FORT
                    blinding: sample_digest(1),
                },
                CustodyNoteWitness {
                    active: true,
                    value: 3_000_000_000_000_000_000u128, // 3 FORT
                    blinding: sample_digest(2),
                },
            ],
            attached: CustodyNoteWitness {
                active: true,
                value: 2_000_000_000_000_000_000u128, // 2 FORT
                blinding: sample_digest(3),
            },
            out_notes: [
                CustodyNoteWitness {
                    active: true,
                    value: 4_500_000_000_000_000_000u128, // 4.5 FORT
                    blinding: sample_digest(4),
                },
                CustodyNoteWitness {
                    active: true,
                    value: 1_500_000_000_000_000_000u128, // 1.5 FORT
                    blinding: sample_digest(5),
                },
            ],
            user_outputs: [
                CustodyUserOutputWitness {
                    active: true,
                    owner_pk: sample_digest(6),
                    value: 3_000_000_000_000_000_000u128, // 3 FORT
                    blinding: sample_digest(7),
                },
                CustodyUserOutputWitness {
                    active: true,
                    owner_pk: sample_digest(8),
                    value: 500_000_000_000_000_000u128, // 0.5 FORT
                    blinding: sample_digest(9),
                },
            ],
            burn_amount: 500_000_000_000_000_000u128, // 0.5 FORT
        };
        let pub_in = derive_custody_transform_public(&w, &contract, &ctx_hash);
        let proof = prove_custody_transform(&w, &pub_in, [0x99u8; 32]).expect("prove mode B");
        assert!(proof.starts_with(CUSTODY_PROOF_MAGIC));
        verify_custody_transform(&proof, &pub_in).expect("verify mode B");

        // 1. Cross-contract replay MUST fail!
        let mut wrong_contract = pub_in.clone();
        wrong_contract.contract_digest = koala_target_contract_to_digest(&[0xC2u8; 32]);
        assert!(verify_custody_transform(&proof, &wrong_contract).is_err());

        // 2. Context tampering MUST fail!
        let mut wrong_ctx = pub_in.clone();
        wrong_ctx.context_digest[0] += F::ONE;
        assert!(verify_custody_transform(&proof, &wrong_ctx).is_err());

        // 3. +1 base unit inflation MUST fail cryptographically even with unchecked prover!
        let mut inflated = w.clone();
        inflated.out_notes[0].value += 1;
        let inflated_pub = derive_custody_transform_public(&inflated, &contract, &ctx_hash);
        assert!(validate_custody_transform_witness(&inflated, &inflated_pub).is_err());
        if let Ok(bad_pf) = prove_custody_transform_unchecked(&inflated, &inflated_pub, [0x77u8; 32]) {
            assert!(verify_custody_transform(&bad_pf, &inflated_pub).is_err());
        } else {
            assert!(cfg!(debug_assertions));
        }

        // 4. Trailing byte malleability MUST fail!
        let mut trailing = proof.clone();
        trailing.push(0x00);
        assert!(verify_custody_transform(&trailing, &pub_in).is_err());
    }

    #[test]
    fn zk005_custody_transform_v2_context_blocks_cross_chain_and_cross_fork_replay() {
        let contract = [0xC1u8; 32];
        let gen_a = [0x11u8; 32];
        let gen_b = [0x22u8; 32];
        let w = CustodyTransformWitness {
            in_notes: [
                CustodyNoteWitness {
                    active: true,
                    value: 1_000,
                    blinding: sample_digest(11),
                },
                CustodyNoteWitness::default(),
            ],
            attached: CustodyNoteWitness::default(),
            out_notes: [
                CustodyNoteWitness {
                    active: true,
                    value: 1_000,
                    blinding: sample_digest(12),
                },
                CustodyNoteWitness::default(),
            ],
            user_outputs: [
                CustodyUserOutputWitness::default(),
                CustodyUserOutputWitness::default(),
            ],
            burn_amount: 0,
        };
        let tmp_pub = derive_custody_transform_public(&w, &contract, &[0u8; 32]);
        let in_cms = [koala_digest_to_bytes32(&tmp_pub.in_cm0)];
        let out_val_cms = [koala_digest_to_bytes32(&tmp_pub.out_val_cm0)];

        let ctx_4080_a = compute_custody_transform_context_hash_v2_raw(
            4080,
            &gen_a,
            &contract,
            &in_cms,
            false,
            &out_val_cms,
            &[],
            0,
        )
        .unwrap();
        let ctx_4081_a = compute_custody_transform_context_hash_v2_raw(
            4081,
            &gen_a,
            &contract,
            &in_cms,
            false,
            &out_val_cms,
            &[],
            0,
        )
        .unwrap();
        let ctx_4080_b = compute_custody_transform_context_hash_v2_raw(
            4080,
            &gen_b,
            &contract,
            &in_cms,
            false,
            &out_val_cms,
            &[],
            0,
        )
        .unwrap();
        assert_ne!(ctx_4080_a, ctx_4081_a);
        assert_ne!(ctx_4080_a, ctx_4080_b);

        let pub_4080_a = derive_custody_transform_public(&w, &contract, &ctx_4080_a);
        let pub_4081_a = derive_custody_transform_public(&w, &contract, &ctx_4081_a);
        let pub_4080_b = derive_custody_transform_public(&w, &contract, &ctx_4080_b);

        let proof = prove_custody_transform(&w, &pub_4080_a, [0xA5u8; 32]).unwrap();
        verify_custody_transform(&proof, &pub_4080_a).expect("matching chain & genesis must verify");
        assert!(
            verify_custody_transform(&proof, &pub_4081_a).is_err(),
            "cross-chain replay (4080 -> 4081) MUST fail"
        );
        assert!(
            verify_custody_transform(&proof, &pub_4080_b).is_err(),
            "cross-fork replay (gen_a -> gen_b) MUST fail"
        );
    }

    #[test]
    fn g2_1_custody_v16_vs_v17_protocol_isolation() {
        let contract = [0xC1u8; 32];
        let w = CustodyTransformWitness {
            in_notes: [
                CustodyNoteWitness {
                    active: true,
                    value: 1_000,
                    blinding: sample_digest(21),
                },
                CustodyNoteWitness::default(),
            ],
            attached: CustodyNoteWitness::default(),
            out_notes: [
                CustodyNoteWitness {
                    active: true,
                    value: 1_000,
                    blinding: sample_digest(22),
                },
                CustodyNoteWitness::default(),
            ],
            user_outputs: [
                CustodyUserOutputWitness::default(),
                CustodyUserOutputWitness::default(),
            ],
            burn_amount: 0,
        };
        let pub_in = derive_custody_transform_public(&w, &contract, &[0x23u8; 32]);
        assert_ne!(
            custody_transform_verifier_id_for_protocol(16),
            custody_transform_verifier_id_for_protocol(17)
        );
        let pf16 = prove_custody_transform_for_protocol(&w, &pub_in, [0x61; 32], 16).unwrap();
        verify_custody_transform_for_protocol(&pf16, &pub_in, 16)
            .expect("V16 custody proof must verify under protocol=16");
        assert!(
            verify_custody_transform_for_protocol(&pf16, &pub_in, 17).is_err(),
            "V16 q=52 custody proof MUST fail under protocol=17"
        );
        let pf17 = prove_custody_transform_for_protocol(&w, &pub_in, [0x62; 32], 17).unwrap();
        verify_custody_transform_for_protocol(&pf17, &pub_in, 17)
            .expect("V17 custody proof must verify under protocol=17");
        assert!(
            verify_custody_transform_for_protocol(&pf17, &pub_in, 16).is_err(),
            "V17 q=54 custody proof MUST fail under protocol=16"
        );
    }
}
