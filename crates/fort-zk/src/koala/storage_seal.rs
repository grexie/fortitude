//! Protocol V13 (`v0.8.0`) Unified Plonky3 KoalaBear + Poseidon2-16 `StorageSealAir` (`FTSEAL02`)
//! for `FIP-106` Proof-of-Replication (`PoRep`) admission screening and challenge verification.
//!
//! Migrates `FIP-106` `StorageSealAir` onto Fortitude's unified Plonky3 `KoalaBear` + `Poseidon2-16`
//! proving stack alongside wallet L1 (`FTKOAL01`), `FIP-114` L2 (`FTL2PF01`), `FIP-115` Mode B
//! (`FTCSTY01`), and Proof Network recursive aggregation (`FTSEAL01`).
//!
//! Geometry: `256` rows (`2^8`), `48` main columns, `36` preprocessed columns, `213` public inputs,
//! max constraint degree `4`.
//!
//! For each of `KOALA_SEAL_SAMPLES` (`4`) verifier-derived challenged indices:
//!   1. `label_0 = p2_sponge(DOM_SEAL_LABEL,  [replica_id_digest, index_digest])`
//!   2. `label_1 = p2_sponge(DOM_SEAL_LABEL,  [label_0, parent_col_digest])`
//!   3. `col_leaf = p2_sponge(DOM_SEAL_COLUMN, [label_0, label_1])`
//!   4. `replica_leaf = p2_sponge(DOM_SEAL_ENCODE, [data_digest, label_1])`
//!
//! And outside the AIR, `verify_koala_storage_seal_openings` enforces strict index-bound
//! Poseidon2-16 binary Merkle inclusion proofs (`p2_merkle`):
//!   - `col_leaf ∈ comm_c` at `index`
//!   - `replica_leaf ∈ comm_r` at `index`
//!   - `data_digest ∈ comm_d` at `index`
//!   - `parent_col_digest ∈ comm_c` at `parent_index` (`parent_index < index`)

use super::hash::{
    bytes32_to_koala_hashed, bytes32_to_koala_strict, koala_digest_to_bytes32, p2_merkle,
    p2_sponge, KoalaDigest, DOM_SEAL_COLUMN, DOM_SEAL_ENCODE, DOM_SEAL_LABEL, KOALABEAR_MODULUS,
};
use super::prover::{
    make_leaf_config, LeafCfg, LeafProof, LEAF_CAP_HEIGHT, LEAF_COMMIT_POW_BITS, LEAF_LOG_BLOWUP,
    LEAF_LOG_FINAL_POLY_LEN, LEAF_NUM_QUERIES, LEAF_NUM_RANDOM_CODEWORDS, LEAF_POW_BITS, LEAF_SALT,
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
use serde::{Deserialize, Serialize};
use sha3::{Digest as Sha3Digest, Sha3_256};
use std::sync::OnceLock;
use zeroize::Zeroize;

pub const KOALA_SEAL_SAMPLES: usize = 4;
pub const KOALA_SEAL_LOG_ROWS: usize = 8;
pub const KOALA_SEAL_ROWS: usize = 1 << KOALA_SEAL_LOG_ROWS; // 256 rows
pub const KOALA_SEAL_SLOTS: usize = KOALA_SEAL_SAMPLES * 8; // 32 Poseidon2-16 slots (224 <= 256 rows)
pub const KOALA_SEAL_MAIN_W: usize = 48;
pub const KOALA_SEAL_PREP_W: usize = 36;
pub const KOALA_SEAL_PUB_N: usize = 2 + 9 * 8 + 4 + KOALA_SEAL_SAMPLES * 34; // 214 (includes sector_depth)

/// Canonical deterministic DRG sequential parent function enforcing full chain depth `N`
/// (prevents star-graph collapse `parent_index = 0` — `[ZK-SEAL-C01]`).
#[inline]
pub fn expected_koala_drg_parent(index: u32) -> u32 {
    index.saturating_sub(1)
}

/// Canonical wire magic for unified KoalaBear `FIP-106` `StorageSealAir` proofs.
pub const KOALA_SEAL_PROOF_MAGIC: &[u8; 8] = b"FTSEAL02";
/// Maximum serialized `FTSEAL02` proof size (256 KiB).
pub const MAX_KOALA_STORAGE_SEAL_PROOF_BYTES: usize = 256 * 1024;
/// Maximum Merkle tree depth (`2^30` nodes = 32 GiB sector of 32-byte nodes).
pub const MAX_KOALA_STORAGE_MERKLE_DEPTH: usize = 30;

// Main columns (48):
const C_ST: usize = 0; // 0..16  : Poseidon2-16 state
const C_MID: usize = 16; // 16..32 : Intermediate round state / 10 partial S-box outputs
const C_L0: usize = 32; // 32..40 : Latched label_0 across sample slots 2..6
const C_L1: usize = 40; // 40..48 : Latched label_1 across sample slots 4..8

// Preprocessed columns (36, single-row only):
const P_PH0: usize = 0; // 0..6 : Poseidon2 phases 0..5
const P_CAP_DOM: usize = 6;
const P_CAP_INIT: usize = 7;
const P_SPONGE_CAP: usize = 8;
const P_L0_SET: usize = 9;
const P_L0_HOLD: usize = 10;
const P_L0_TO_LO: usize = 11;
const P_L1_SET: usize = 12;
const P_L1_HOLD: usize = 13;
const P_L1_TO_LO: usize = 14;
const P_REPLICA_TO_LO: usize = 15;
// Per-sample selectors: for s in 0..4, 5 columns each starting at 16 + 5*s:
//   +0: IDX_TO_LO, +1: PARENT_TO_LO, +2: COL_CHK, +3: DATA_TO_LO, +4: REP_CHK
const P_SAMPLE_BASE: usize = 16;

// Public input offsets (total = 214):
//   0:      stage (0 = precommit screen, 1 = provecommit challenge)
//   1:      sector_depth (1..=30, bound into Fiat-Shamir)
//   2..10:  profile_digest
//   10..18: pc_id_digest
//   18..26: ticket_digest
//   26..34: replica_id_digest
//   34..42: comm_d_digest
//   42..50: comm_c_digest
//   50..58: comm_r_digest
//   58..66: stage_seed_digest
//   66..74: beacon_digest
//   74..76: precommit_height (lo30, hi30)
//   76..78: challenge_height (lo30, hi30)
//   78 + 34*s:
//     +0:      index
//     +1:      parent_index
//     +2..10:  parent_col_digest (8 felts)
//     +10..18: data_digest (8 felts)
//     +18..26: col_leaf (8 felts)
//     +26..34: replica_leaf (8 felts)
const PV_REPLICA_ID: usize = 26;
const PV_SAMPLE_BASE: usize = 78;
const PV_SAMPLE_STRIDE: usize = 34;

#[inline]
fn index_to_koala_digest(index: u32) -> KoalaDigest {
    let mut d = [F::ZERO; 8];
    d[0] = F::from_u32(index);
    d
}

/// Index-bound KoalaBear Poseidon2-16 binary Merkle inclusion proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KoalaStorageMerkleProof {
    pub leaf_index: u32,
    #[serde(with = "crate::koala::hex_serde::vec_bytes32")]
    pub siblings: Vec<[u8; 32]>,
}

/// Computes the KoalaBear Poseidon2-16 binary Merkle root for `leaf` at `proof.leaf_index`.
pub fn compute_koala_storage_merkle_root(
    leaf: &[u8; 32],
    proof: &KoalaStorageMerkleProof,
) -> Result<[u8; 32], String> {
    let depth = proof.siblings.len();
    if depth == 0 || depth > MAX_KOALA_STORAGE_MERKLE_DEPTH {
        return Err(format!(
            "invalid Koala storage Merkle depth {depth} (expected 1..={MAX_KOALA_STORAGE_MERKLE_DEPTH})"
        ));
    }
    if (proof.leaf_index as u64) >= (1u64 << depth) {
        return Err(format!(
            "Koala storage Merkle leaf_index {} out of range for depth {depth}",
            proof.leaf_index
        ));
    }
    let mut cur = bytes32_to_koala_strict(leaf)?;
    for (lvl, sib_bytes) in proof.siblings.iter().enumerate() {
        let sib = bytes32_to_koala_strict(sib_bytes)?;
        let is_right = ((proof.leaf_index as u64) >> lvl) & 1 == 1;
        cur = if is_right {
            p2_merkle(sib, cur)
        } else {
            p2_merkle(cur, sib)
        };
    }
    Ok(koala_digest_to_bytes32(&cur))
}

/// Verifies an index-bound KoalaBear Poseidon2-16 Merkle proof against `expected_root`.
pub fn verify_koala_storage_merkle_proof(
    leaf: &[u8; 32],
    proof: &KoalaStorageMerkleProof,
    expected_root: &[u8; 32],
) -> Result<(), String> {
    let root = compute_koala_storage_merkle_root(leaf, proof)?;
    if &root != expected_root {
        return Err("Koala storage Merkle inclusion root mismatch".into());
    }
    Ok(())
}

/// Per-sample witness for `KoalaStorageSealAir`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KoalaStorageSealSampleWitness {
    pub index: u32,
    #[serde(with = "crate::koala::hex_serde::bytes32")]
    pub parent_col_digest: [u8; 32],
    #[serde(with = "crate::koala::hex_serde::bytes32")]
    pub data_digest: [u8; 32],
}

/// Public sample opening & Merkle inclusion proofs for `KoalaStorageSealAir`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KoalaStorageSealSampleOpening {
    pub index: u32,
    pub parent_index: u32,
    /// Canonical 32-byte KoalaBear `col_leaf` of DRG parent at `parent_index`.
    #[serde(with = "crate::koala::hex_serde::bytes32")]
    pub parent_col_digest: [u8; 32],
    /// Canonical 32-byte KoalaBear leaf digest of unsealed data node at `index`.
    #[serde(with = "crate::koala::hex_serde::bytes32")]
    pub data_digest: [u8; 32],
    /// Canonical 32-byte KoalaBear column leaf (`col_leaf ∈ comm_c`).
    #[serde(with = "crate::koala::hex_serde::bytes32")]
    pub col_leaf: [u8; 32],
    /// Canonical 32-byte KoalaBear encoded replica leaf (`replica_leaf ∈ comm_r`).
    #[serde(with = "crate::koala::hex_serde::bytes32")]
    pub replica_leaf: [u8; 32],
    pub col_merkle_proof: KoalaStorageMerkleProof,
    pub replica_merkle_proof: KoalaStorageMerkleProof,
    pub data_merkle_proof: KoalaStorageMerkleProof,
    pub parent_merkle_proof: KoalaStorageMerkleProof,
}

/// Public inputs committed to the `KoalaStorageSealAir` Fiat-Shamir transcript.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KoalaStorageSealPublicInputs {
    /// `0` = `PreCommitSector` screen, `1` = `ProveCommitSector` challenge.
    pub stage: u8,
    #[serde(with = "crate::koala::hex_serde::bytes32")]
    pub profile: [u8; 32],
    #[serde(with = "crate::koala::hex_serde::bytes32")]
    pub pc_id: [u8; 32],
    #[serde(with = "crate::koala::hex_serde::bytes32")]
    pub ticket: [u8; 32],
    #[serde(with = "crate::koala::hex_serde::bytes32")]
    pub replica_id: [u8; 32],
    #[serde(with = "crate::koala::hex_serde::bytes32")]
    pub comm_d: [u8; 32],
    #[serde(with = "crate::koala::hex_serde::bytes32")]
    pub comm_c: [u8; 32],
    #[serde(with = "crate::koala::hex_serde::bytes32")]
    pub comm_r: [u8; 32],
    #[serde(with = "crate::koala::hex_serde::bytes32")]
    pub stage_seed: [u8; 32],
    #[serde(with = "crate::koala::hex_serde::bytes32")]
    pub beacon: [u8; 32],
    pub precommit_height: u64,
    pub challenge_height: u64,
    pub indices: [u32; KOALA_SEAL_SAMPLES],
    pub openings: [KoalaStorageSealSampleOpening; KOALA_SEAL_SAMPLES],
}

impl KoalaStorageSealPublicInputs {
    pub fn to_felts(&self) -> Result<Vec<F>, String> {
        let mut out = Vec::with_capacity(KOALA_SEAL_PUB_N);
        out.push(F::from_u32(self.stage as u32));
        let depth = self.openings[0].col_merkle_proof.siblings.len() as u32;
        if depth == 0 || depth as usize > MAX_KOALA_STORAGE_MERKLE_DEPTH {
            return Err(format!("invalid sector_depth {depth}"));
        }
        out.push(F::from_u32(depth));
        for d in [
            &self.profile,
            &self.pc_id,
            &self.ticket,
            &self.replica_id,
            &self.comm_d,
            &self.comm_c,
            &self.comm_r,
            &self.stage_seed,
            &self.beacon,
        ] {
            out.extend_from_slice(&bytes32_to_koala_hashed(d));
        }
        // Encode u64 heights as two canonical 30-bit / 31-bit safe limbs (each < KOALABEAR_MODULUS)
        //Wait: split u64 into (lo30, mid30) — Wait: u64 height fits in 2 × 30-bit limbs for 2^60 blocks (>10^10 years).
        let push_u64 = |out: &mut Vec<F>, v: u64| -> Result<(), String> {
            let lo = (v & 0x3FFF_FFFF) as u32;
            let hi = ((v >> 30) & 0x3FFF_FFFF) as u32;
            if (v >> 60) != 0 {
                return Err(format!("height {v} exceeds 60-bit KoalaBear limb range"));
            }
            out.push(F::from_u32(lo));
            out.push(F::from_u32(hi));
            Ok(())
        };
        push_u64(&mut out, self.precommit_height)?;
        push_u64(&mut out, self.challenge_height)?;
        for op in &self.openings {
            if op.index >= KOALABEAR_MODULUS || op.parent_index >= KOALABEAR_MODULUS {
                return Err("sample index exceeds KOALABEAR_MODULUS".into());
            }
            out.push(F::from_u32(op.index));
            out.push(F::from_u32(op.parent_index));
            out.extend_from_slice(&bytes32_to_koala_strict(&op.parent_col_digest)?);
            out.extend_from_slice(&bytes32_to_koala_strict(&op.data_digest)?);
            out.extend_from_slice(&bytes32_to_koala_strict(&op.col_leaf)?);
            out.extend_from_slice(&bytes32_to_koala_strict(&op.replica_leaf)?);
        }
        debug_assert_eq!(out.len(), KOALA_SEAL_PUB_N);
        Ok(out)
    }
}

/// Computes exact KoalaBear Poseidon2-16 `(label0, label1, col_leaf, replica_leaf)` for one sample.
pub fn compute_koala_storage_seal_sample(
    replica_id: &[u8; 32],
    w: &KoalaStorageSealSampleWitness,
) -> Result<(KoalaDigest, KoalaDigest, [u8; 32], [u8; 32]), String> {
    if w.index == 0 || w.index >= KOALABEAR_MODULUS {
        return Err(format!("invalid sample index {}", w.index));
    }
    let rid = bytes32_to_koala_hashed(replica_id);
    let idx_d = index_to_koala_digest(w.index);
    let parent_d = bytes32_to_koala_strict(&w.parent_col_digest)?;
    let data_d = bytes32_to_koala_strict(&w.data_digest)?;

    let l0 = p2_sponge(DOM_SEAL_LABEL, &[rid, idx_d]);
    let l1 = p2_sponge(DOM_SEAL_LABEL, &[l0, parent_d]);
    let col_leaf = p2_sponge(DOM_SEAL_COLUMN, &[l0, l1]);
    let replica_leaf = p2_sponge(DOM_SEAL_ENCODE, &[data_d, l1]);
    Ok((
        l0,
        l1,
        koala_digest_to_bytes32(&col_leaf),
        koala_digest_to_bytes32(&replica_leaf),
    ))
}

/// Verifies all 4 sample openings and index-bound Poseidon2-16 Merkle proofs against `(comm_d, comm_c, comm_r)`.
pub fn verify_koala_storage_seal_openings(
    pub_in: &KoalaStorageSealPublicInputs,
) -> Result<(), String> {
    if pub_in.stage > 1 {
        return Err(format!("invalid KoalaStorageSeal stage {}", pub_in.stage));
    }
    if pub_in.comm_d == [0u8; 32] || pub_in.comm_c == [0u8; 32] || pub_in.comm_r == [0u8; 32] {
        return Err("comm_d, comm_c, comm_r must be non-zero".into());
    }
    if pub_in.challenge_height <= pub_in.precommit_height {
        return Err("challenge_height must be strictly > precommit_height".into());
    }
    // Enforce pairwise distinctness of all challenged indices (`[ZK-SEAL-H01]`)
    for i in 0..KOALA_SEAL_SAMPLES {
        for j in (i + 1)..KOALA_SEAL_SAMPLES {
            if pub_in.indices[i] == pub_in.indices[j] {
                return Err(format!(
                    "duplicate challenged sample index {} at positions {i} and {j}",
                    pub_in.indices[i]
                ));
            }
        }
    }
    let mut expected_depth: Option<usize> = None;
    for s in 0..KOALA_SEAL_SAMPLES {
        let op = &pub_in.openings[s];
        if op.index != pub_in.indices[s] {
            return Err(format!(
                "sample {s} opening index {} != public index {}",
                op.index, pub_in.indices[s]
            ));
        }
        if op.index == 0 {
            return Err(format!("sample {s} index must be non-zero"));
        }
        let exp_parent = expected_koala_drg_parent(op.index);
        if op.parent_index != exp_parent {
            return Err(format!(
                "sample {s} DRG parent_index {} != deterministic sequential parent {exp_parent}",
                op.parent_index
            ));
        }
        let d_col = op.col_merkle_proof.siblings.len();
        let d_rep = op.replica_merkle_proof.siblings.len();
        let d_dat = op.data_merkle_proof.siblings.len();
        let d_par = op.parent_merkle_proof.siblings.len();
        if d_col == 0 || d_col != d_rep || d_col != d_dat || d_col != d_par {
            return Err(format!(
                "sample {s} inconsistent Merkle proof depths ({d_col}/{d_rep}/{d_dat}/{d_par})"
            ));
        }
        match expected_depth {
            Some(prev) if prev != d_col => {
                return Err(format!(
                    "sample {s} Merkle depth {d_col} differs from sector depth {prev}"
                ));
            }
            None => expected_depth = Some(d_col),
            _ => {}
        }
        if op.col_merkle_proof.leaf_index != op.index
            || op.replica_merkle_proof.leaf_index != op.index
            || op.data_merkle_proof.leaf_index != op.index
            || op.parent_merkle_proof.leaf_index != op.parent_index
        {
            return Err(format!("sample {s} Merkle leaf_index binding mismatch"));
        }
        verify_koala_storage_merkle_proof(&op.col_leaf, &op.col_merkle_proof, &pub_in.comm_c)
            .map_err(|e| format!("sample {s} col_leaf not in comm_c: {e}"))?;
        verify_koala_storage_merkle_proof(
            &op.replica_leaf,
            &op.replica_merkle_proof,
            &pub_in.comm_r,
        )
        .map_err(|e| format!("sample {s} replica_leaf not in comm_r: {e}"))?;
        verify_koala_storage_merkle_proof(&op.data_digest, &op.data_merkle_proof, &pub_in.comm_d)
            .map_err(|e| format!("sample {s} data_digest not in comm_d: {e}"))?;
        verify_koala_storage_merkle_proof(
            &op.parent_col_digest,
            &op.parent_merkle_proof,
            &pub_in.comm_c,
        )
        .map_err(|e| format!("sample {s} parent_col_digest not in comm_c: {e}"))?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Poseidon2-16 Trace Construction Helpers
// ---------------------------------------------------------------------------

#[inline]
fn cube_f(x: F) -> F {
    x * x * x
}

#[inline]
fn cube_expr<E: PrimeCharacteristicRing + Clone>(x: E) -> E {
    let x2 = x.clone() * x.clone();
    x2 * x
}

fn fill_poseidon2_slot(m: &mut [F], slot: usize, init: [F; 16]) -> [F; 16] {
    let base_row = slot * 7;
    let mut st = init;

    // Phase 0: initial linear + 2 external rounds
    m[base_row * KOALA_SEAL_MAIN_W + C_ST..base_row * KOALA_SEAL_MAIN_W + C_ST + 16]
        .copy_from_slice(&st);
    GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut st);
    for i in 0..16 {
        st[i] = cube_f(st[i] + RC_INIT[0][i]);
    }
    GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut st);
    m[base_row * KOALA_SEAL_MAIN_W + C_MID..base_row * KOALA_SEAL_MAIN_W + C_MID + 16]
        .copy_from_slice(&st);
    for i in 0..16 {
        st[i] = cube_f(st[i] + RC_INIT[1][i]);
    }
    GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut st);

    // Phase 1: 2 external rounds
    let r1 = base_row + 1;
    m[r1 * KOALA_SEAL_MAIN_W + C_ST..r1 * KOALA_SEAL_MAIN_W + C_ST + 16].copy_from_slice(&st);
    for i in 0..16 {
        st[i] = cube_f(st[i] + RC_INIT[2][i]);
    }
    GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut st);
    m[r1 * KOALA_SEAL_MAIN_W + C_MID..r1 * KOALA_SEAL_MAIN_W + C_MID + 16].copy_from_slice(&st);
    for i in 0..16 {
        st[i] = cube_f(st[i] + RC_INIT[3][i]);
    }
    GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut st);

    // Phase 2: 10 internal rounds (0..10)
    let r2 = base_row + 2;
    m[r2 * KOALA_SEAL_MAIN_W + C_ST..r2 * KOALA_SEAL_MAIN_W + C_ST + 16].copy_from_slice(&st);
    for round in 0..10 {
        let y = cube_f(st[0] + RC_INT[round]);
        m[r2 * KOALA_SEAL_MAIN_W + C_MID + round] = y;
        st[0] = y;
        GenericPoseidon2LinearLayersKoalaBear::internal_linear_layer(&mut st);
    }

    // Phase 3: 10 internal rounds (10..20)
    let r3 = base_row + 3;
    m[r3 * KOALA_SEAL_MAIN_W + C_ST..r3 * KOALA_SEAL_MAIN_W + C_ST + 16].copy_from_slice(&st);
    for round in 0..10 {
        let y = cube_f(st[0] + RC_INT[10 + round]);
        m[r3 * KOALA_SEAL_MAIN_W + C_MID + round] = y;
        st[0] = y;
        GenericPoseidon2LinearLayersKoalaBear::internal_linear_layer(&mut st);
    }

    // Phase 4: 2 final external rounds
    let r4 = base_row + 4;
    m[r4 * KOALA_SEAL_MAIN_W + C_ST..r4 * KOALA_SEAL_MAIN_W + C_ST + 16].copy_from_slice(&st);
    for i in 0..16 {
        st[i] = cube_f(st[i] + RC_FIN[0][i]);
    }
    GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut st);
    m[r4 * KOALA_SEAL_MAIN_W + C_MID..r4 * KOALA_SEAL_MAIN_W + C_MID + 16].copy_from_slice(&st);
    for i in 0..16 {
        st[i] = cube_f(st[i] + RC_FIN[1][i]);
    }
    GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut st);

    // Phase 5: 2 final external rounds
    let r5 = base_row + 5;
    m[r5 * KOALA_SEAL_MAIN_W + C_ST..r5 * KOALA_SEAL_MAIN_W + C_ST + 16].copy_from_slice(&st);
    for i in 0..16 {
        st[i] = cube_f(st[i] + RC_FIN[2][i]);
    }
    GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut st);
    m[r5 * KOALA_SEAL_MAIN_W + C_MID..r5 * KOALA_SEAL_MAIN_W + C_MID + 16].copy_from_slice(&st);
    for i in 0..16 {
        st[i] = cube_f(st[i] + RC_FIN[3][i]);
    }
    GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut st);

    // Output row
    let r6 = base_row + 6;
    m[r6 * KOALA_SEAL_MAIN_W + C_ST..r6 * KOALA_SEAL_MAIN_W + C_ST + 16].copy_from_slice(&st);
    st
}

#[inline]
fn make_cap(dom: u32) -> [F; 8] {
    let mut c = [F::ZERO; 8];
    c[0] = F::from_u32(dom);
    c
}

#[inline]
fn concat16(lo: [F; 8], hi: [F; 8]) -> [F; 16] {
    let mut s = [F::ZERO; 16];
    s[0..8].copy_from_slice(&lo);
    s[8..16].copy_from_slice(&hi);
    s
}

pub fn build_koala_storage_seal_prep_trace() -> RowMajorMatrix<F> {
    let mut p = F::zero_vec(KOALA_SEAL_ROWS * KOALA_SEAL_PREP_W);
    let set = |p: &mut [F], row: usize, col: usize, v: F| {
        p[row * KOALA_SEAL_PREP_W + col] = v;
    };

    for slot in 0..KOALA_SEAL_SLOTS {
        for ph in 0..6 {
            set(&mut p, slot * 7 + ph, P_PH0 + ph, F::ONE);
        }
    }

    for s in 0..KOALA_SEAL_SAMPLES {
        let b = s * 8; // 8 slots per sample
        let ps = P_SAMPLE_BASE + s * 5;

        // Hash 1 (slots b+0, b+1): l0 = p2_sponge(DOM_SEAL_LABEL, [replica_id, index])
        set(&mut p, (b) * 7, P_CAP_INIT, F::ONE);
        set(&mut p, (b) * 7, P_CAP_DOM, F::from_u32(DOM_SEAL_LABEL));
        set(&mut p, (b) * 7, P_REPLICA_TO_LO, F::ONE);
        set(&mut p, (b) * 7 + 6, P_SPONGE_CAP, F::ONE);
        set(&mut p, (b + 1) * 7, ps, F::ONE); // IDX_TO_LO
        set(&mut p, (b + 1) * 7 + 6, P_L0_SET, F::ONE); // latch C_L0 on next row = (b+2)*7

        // Hold C_L0 from row (b+2)*7 through (b+4)*7 (so it's ready at slot b+2 and slot b+4 starts)
        for r in (b + 2) * 7..(b + 4) * 7 {
            set(&mut p, r, P_L0_HOLD, F::ONE);
        }

        // Hash 2 (slots b+2, b+3): l1 = p2_sponge(DOM_SEAL_LABEL, [l0, parent_col_digest])
        set(&mut p, (b + 2) * 7, P_CAP_INIT, F::ONE);
        set(&mut p, (b + 2) * 7, P_CAP_DOM, F::from_u32(DOM_SEAL_LABEL));
        set(&mut p, (b + 2) * 7, P_L0_TO_LO, F::ONE);
        set(&mut p, (b + 2) * 7 + 6, P_SPONGE_CAP, F::ONE);
        set(&mut p, (b + 3) * 7, ps + 1, F::ONE); // PARENT_TO_LO
        set(&mut p, (b + 3) * 7 + 6, P_L1_SET, F::ONE); // latch C_L1 on next row = (b+4)*7

        // Hold C_L1 from row (b+4)*7 through (b+7)*7 (needed at slot b+5 start and slot b+7 start)
        for r in (b + 4) * 7..(b + 7) * 7 {
            set(&mut p, r, P_L1_HOLD, F::ONE);
        }

        // Hash 3 (slots b+4, b+5): col_leaf = p2_sponge(DOM_SEAL_COLUMN, [l0, l1])
        set(&mut p, (b + 4) * 7, P_CAP_INIT, F::ONE);
        set(&mut p, (b + 4) * 7, P_CAP_DOM, F::from_u32(DOM_SEAL_COLUMN));
        set(&mut p, (b + 4) * 7, P_L0_TO_LO, F::ONE);
        set(&mut p, (b + 4) * 7 + 6, P_SPONGE_CAP, F::ONE);
        set(&mut p, (b + 5) * 7, P_L1_TO_LO, F::ONE);
        set(&mut p, (b + 5) * 7 + 6, ps + 2, F::ONE); // COL_CHK

        // Hash 4 (slots b+6, b+7): replica_leaf = p2_sponge(DOM_SEAL_ENCODE, [data_digest, l1])
        set(&mut p, (b + 6) * 7, P_CAP_INIT, F::ONE);
        set(&mut p, (b + 6) * 7, P_CAP_DOM, F::from_u32(DOM_SEAL_ENCODE));
        set(&mut p, (b + 6) * 7, ps + 3, F::ONE); // DATA_TO_LO
        set(&mut p, (b + 6) * 7 + 6, P_SPONGE_CAP, F::ONE);
        set(&mut p, (b + 7) * 7, P_L1_TO_LO, F::ONE);
        set(&mut p, (b + 7) * 7 + 6, ps + 4, F::ONE); // REP_CHK
    }

    RowMajorMatrix::new(p, KOALA_SEAL_PREP_W)
}

pub fn build_koala_storage_seal_main_trace(
    pub_in: &KoalaStorageSealPublicInputs,
) -> Result<RowMajorMatrix<F>, String> {
    let mut m = F::zero_vec(KOALA_SEAL_ROWS * KOALA_SEAL_MAIN_W);
    let rid = bytes32_to_koala_hashed(&pub_in.replica_id);

    for s in 0..KOALA_SEAL_SAMPLES {
        let op = &pub_in.openings[s];
        let b = s * 8;
        let idx_d = index_to_koala_digest(op.index);
        let parent_d = bytes32_to_koala_strict(&op.parent_col_digest)?;
        let data_d = bytes32_to_koala_strict(&op.data_digest)?;

        // Hash 1: l0 = p2_sponge(DOM_SEAL_LABEL, [rid, idx_d])
        let out = fill_poseidon2_slot(&mut m, b, concat16(rid, make_cap(DOM_SEAL_LABEL)));
        let out = fill_poseidon2_slot(
            &mut m,
            b + 1,
            concat16(idx_d, out[8..16].try_into().unwrap()),
        );
        let l0: KoalaDigest = out[0..8].try_into().unwrap();
        for r in (b + 2) * 7..=(b + 4) * 7 {
            m[r * KOALA_SEAL_MAIN_W + C_L0..r * KOALA_SEAL_MAIN_W + C_L0 + 8].copy_from_slice(&l0);
        }

        // Hash 2: l1 = p2_sponge(DOM_SEAL_LABEL, [l0, parent_d])
        let out = fill_poseidon2_slot(&mut m, b + 2, concat16(l0, make_cap(DOM_SEAL_LABEL)));
        let out = fill_poseidon2_slot(
            &mut m,
            b + 3,
            concat16(parent_d, out[8..16].try_into().unwrap()),
        );
        let l1: KoalaDigest = out[0..8].try_into().unwrap();
        for r in (b + 4) * 7..=(b + 7) * 7 {
            m[r * KOALA_SEAL_MAIN_W + C_L1..r * KOALA_SEAL_MAIN_W + C_L1 + 8].copy_from_slice(&l1);
        }

        // Hash 3: col_leaf = p2_sponge(DOM_SEAL_COLUMN, [l0, l1])
        let out = fill_poseidon2_slot(&mut m, b + 4, concat16(l0, make_cap(DOM_SEAL_COLUMN)));
        let _ = fill_poseidon2_slot(&mut m, b + 5, concat16(l1, out[8..16].try_into().unwrap()));

        // Hash 4: replica_leaf = p2_sponge(DOM_SEAL_ENCODE, [data_d, l1])
        let out = fill_poseidon2_slot(&mut m, b + 6, concat16(data_d, make_cap(DOM_SEAL_ENCODE)));
        let _ = fill_poseidon2_slot(&mut m, b + 7, concat16(l1, out[8..16].try_into().unwrap()));
    }

    Ok(RowMajorMatrix::new(m, KOALA_SEAL_MAIN_W))
}

// ---------------------------------------------------------------------------
// AIR Definition
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Default)]
pub struct KoalaStorageSealAir;

impl BaseAir<F> for KoalaStorageSealAir {
    fn width(&self) -> usize {
        KOALA_SEAL_MAIN_W
    }
    fn preprocessed_width(&self) -> usize {
        KOALA_SEAL_PREP_W
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        Some(build_koala_storage_seal_prep_trace())
    }
    fn preprocessed_next_row_columns(&self) -> Vec<usize> {
        vec![]
    }
    fn num_public_values(&self) -> usize {
        KOALA_SEAL_PUB_N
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

impl<AB: AirBuilder<F = F>> Air<AB> for KoalaStorageSealAir {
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
        assert_eq!(pv.len(), KOALA_SEAL_PUB_N);

        // 1. Poseidon2-16 permutation (6-phase degree-4)
        eval_ext_phase(
            builder,
            &local,
            &next,
            p[P_PH0].clone(),
            &RC_INIT[0],
            &RC_INIT[1],
            true,
        );
        eval_ext_phase(
            builder,
            &local,
            &next,
            p[P_PH0 + 1].clone(),
            &RC_INIT[2],
            &RC_INIT[3],
            false,
        );
        eval_int_phase(builder, &local, &next, p[P_PH0 + 2].clone(), &RC_INT[0..10]);
        eval_int_phase(
            builder,
            &local,
            &next,
            p[P_PH0 + 3].clone(),
            &RC_INT[10..20],
        );
        eval_ext_phase(
            builder,
            &local,
            &next,
            p[P_PH0 + 4].clone(),
            &RC_FIN[0],
            &RC_FIN[1],
            false,
        );
        eval_ext_phase(
            builder,
            &local,
            &next,
            p[P_PH0 + 5].clone(),
            &RC_FIN[2],
            &RC_FIN[3],
            false,
        );

        // 2. Sponge capacity init & continuation
        builder.assert_zero(p[P_CAP_INIT].clone() * (local[C_ST + 8].clone() - p[P_CAP_DOM].clone()));
        for k in 1..8 {
            builder.assert_zero(p[P_CAP_INIT].clone() * local[C_ST + 8 + k].clone());
        }
        for k in 0..8 {
            builder.assert_zero(
                p[P_SPONGE_CAP].clone() * (next[C_ST + 8 + k].clone() - local[C_ST + 8 + k].clone()),
            );
            // L0 / L1 latch & hold
            builder.assert_zero(
                p[P_L0_SET].clone() * (next[C_L0 + k].clone() - local[C_ST + k].clone()),
            );
            builder.assert_zero(
                p[P_L0_HOLD].clone() * (next[C_L0 + k].clone() - local[C_L0 + k].clone()),
            );
            builder.assert_zero(
                p[P_L0_TO_LO].clone() * (local[C_ST + k].clone() - local[C_L0 + k].clone()),
            );
            builder.assert_zero(
                p[P_L1_SET].clone() * (next[C_L1 + k].clone() - local[C_ST + k].clone()),
            );
            builder.assert_zero(
                p[P_L1_HOLD].clone() * (next[C_L1 + k].clone() - local[C_L1 + k].clone()),
            );
            builder.assert_zero(
                p[P_L1_TO_LO].clone() * (local[C_ST + k].clone() - local[C_L1 + k].clone()),
            );
            // replica_id binding
            builder.assert_zero(
                p[P_REPLICA_TO_LO].clone()
                    * (local[C_ST + k].clone() - pv[PV_REPLICA_ID + k].clone()),
            );
        }

        // 3. Per-sample public input bindings & output assertions
        for s in 0..KOALA_SEAL_SAMPLES {
            let ps = P_SAMPLE_BASE + s * 5;
            let pvb = PV_SAMPLE_BASE + s * PV_SAMPLE_STRIDE;

            // IDX_TO_LO: lane 0 == index, lanes 1..8 == 0
            builder.assert_zero(p[ps].clone() * (local[C_ST].clone() - pv[pvb].clone()));
            for k in 1..8 {
                builder.assert_zero(p[ps].clone() * local[C_ST + k].clone());
            }
            for k in 0..8 {
                // PARENT_TO_LO
                builder.assert_zero(
                    p[ps + 1].clone() * (local[C_ST + k].clone() - pv[pvb + 2 + k].clone()),
                );
                // COL_CHK
                builder.assert_zero(
                    p[ps + 2].clone() * (local[C_ST + k].clone() - pv[pvb + 18 + k].clone()),
                );
                // DATA_TO_LO
                builder.assert_zero(
                    p[ps + 3].clone() * (local[C_ST + k].clone() - pv[pvb + 10 + k].clone()),
                );
                // REP_CHK
                builder.assert_zero(
                    p[ps + 4].clone() * (local[C_ST + k].clone() - pv[pvb + 26 + k].clone()),
                );
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Cached Preprocessed VK + Prover & Verifier
// ---------------------------------------------------------------------------

struct CachedKoalaSealPreprocessed {
    verify_cfg: LeafCfg,
    prover_data: PreprocessedProverData<LeafCfg>,
    verifier_key: PreprocessedVerifierKey<LeafCfg>,
    verifier_id: [u8; 32],
}

static KOALA_SEAL_PREPROCESSED: OnceLock<CachedKoalaSealPreprocessed> = OnceLock::new();

fn koala_seal_preprocessed() -> &'static CachedKoalaSealPreprocessed {
    KOALA_SEAL_PREPROCESSED.get_or_init(|| {
        let (cfg, _, _, _) = make_leaf_config([0u8; 32]);
        let air = KoalaStorageSealAir;
        let (prover_data, verifier_key) = setup_preprocessed(&cfg, &air, KOALA_SEAL_LOG_ROWS)
            .expect("KoalaStorageSealAir preprocessed setup")
            .expect("KoalaStorageSealAir has preprocessed columns");

        let mut hasher = Sha3_256::new();
        hasher.update(b"fort:v080:verifier:koala-storage-seal:v2:");
        hasher.update(&(LEAF_LOG_BLOWUP as u32).to_le_bytes());
        hasher.update(&(LEAF_NUM_QUERIES as u32).to_le_bytes());
        hasher.update(&(LEAF_POW_BITS as u32).to_le_bytes());
        hasher.update(&(LEAF_COMMIT_POW_BITS as u32).to_le_bytes());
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

        CachedKoalaSealPreprocessed {
            verify_cfg: cfg,
            prover_data,
            verifier_key,
            verifier_id,
        }
    })
}

pub fn koala_storage_seal_verifier_id() -> [u8; 32] {
    koala_seal_preprocessed().verifier_id
}

pub fn encode_koala_storage_seal_proof(proof: &LeafProof) -> Result<Vec<u8>, String> {
    let body = postcard::to_allocvec(proof)
        .map_err(|e| format!("encode koala storage seal proof: {e}"))?;
    let total = KOALA_SEAL_PROOF_MAGIC.len() + body.len();
    if total > MAX_KOALA_STORAGE_SEAL_PROOF_BYTES {
        return Err(format!(
            "koala storage seal proof size {total} exceeds MAX_KOALA_STORAGE_SEAL_PROOF_BYTES"
        ));
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(KOALA_SEAL_PROOF_MAGIC);
    out.extend_from_slice(&body);
    Ok(out)
}

pub fn decode_koala_storage_seal_proof(bytes: &[u8]) -> Result<LeafProof, String> {
    if bytes.len() <= KOALA_SEAL_PROOF_MAGIC.len()
        || bytes.len() > MAX_KOALA_STORAGE_SEAL_PROOF_BYTES
    {
        return Err(format!(
            "invalid koala storage seal proof length {}",
            bytes.len()
        ));
    }
    let body = bytes
        .strip_prefix(KOALA_SEAL_PROOF_MAGIC)
        .ok_or_else(|| "wrong koala storage seal proof magic (expected FTSEAL02)".to_string())?;
    let proof: LeafProof = postcard::from_bytes(body)
        .map_err(|e| format!("decode koala storage seal proof: {e}"))?;
    let canonical = postcard::to_allocvec(&proof)
        .map_err(|e| format!("re-encode koala storage seal proof: {e}"))?;
    if canonical != body {
        return Err("non-canonical koala storage seal proof encoding".into());
    }
    Ok(proof)
}

/// Proves a unified Plonky3 KoalaBear `FIP-106` `StorageSealAir` (`FTSEAL02`) proof.
pub fn prove_koala_storage_seal(
    pub_in: &KoalaStorageSealPublicInputs,
    mut zk_seed: [u8; 32],
) -> Result<Vec<u8>, String> {
    if zk_seed == [0u8; 32] {
        return Err("zk_seed must be non-zero random entropy".into());
    }
    let seed = zeroize::Zeroizing::new(zk_seed);
    zk_seed.zeroize();
    verify_koala_storage_seal_openings(pub_in)?;
    let trace = build_koala_storage_seal_main_trace(pub_in)?;
    let pvs = pub_in.to_felts()?;
    let (cfg, _, _, _) = make_leaf_config(*seed);
    drop(seed);
    let prep = koala_seal_preprocessed();
    let proof = prove_with_preprocessed(
        &cfg,
        &KoalaStorageSealAir,
        trace,
        &pvs,
        Some(&prep.prover_data),
    )
    .map_err(|e| format!("KoalaStorageSealAir prove failed: {e:?}"))?;
    encode_koala_storage_seal_proof(&proof)
}

/// Verifies a unified Plonky3 KoalaBear `FIP-106` `StorageSealAir` (`FTSEAL02`) proof and all 4 Merkle openings.
pub fn verify_koala_storage_seal(
    proof_bytes: &[u8],
    pub_in: &KoalaStorageSealPublicInputs,
) -> Result<(), String> {
    verify_koala_storage_seal_openings(pub_in)?;
    let proof = decode_koala_storage_seal_proof(proof_bytes)?;
    let pvs = pub_in.to_felts()?;
    let prep = koala_seal_preprocessed();
    verify_with_preprocessed(
        &prep.verify_cfg,
        &KoalaStorageSealAir,
        &proof,
        &pvs,
        Some(&prep.verifier_key),
    )
    .map_err(|e| format!("KoalaStorageSealAir verification failed: {e:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_merkle_tree(leaves: &[[u8; 32]]) -> Vec<Vec<[u8; 32]>> {
        assert!(leaves.len().is_power_of_two());
        let mut levels = vec![leaves.to_vec()];
        while levels.last().unwrap().len() > 1 {
            let prev = levels.last().unwrap();
            let mut next = Vec::with_capacity(prev.len() / 2);
            for pair in prev.chunks_exact(2) {
                let l = bytes32_to_koala_strict(&pair[0]).unwrap();
                let r = bytes32_to_koala_strict(&pair[1]).unwrap();
                next.push(koala_digest_to_bytes32(&p2_merkle(l, r)));
            }
            levels.push(next);
        }
        levels
    }

    fn merkle_proof(levels: &[Vec<[u8; 32]>], idx: u32) -> KoalaStorageMerkleProof {
        let mut cur = idx as usize;
        let mut siblings = Vec::with_capacity(levels.len() - 1);
        for lvl in 0..levels.len() - 1 {
            siblings.push(levels[lvl][cur ^ 1]);
            cur >>= 1;
        }
        KoalaStorageMerkleProof {
            leaf_index: idx,
            siblings,
        }
    }

    #[test]
    fn koala_storage_seal_air_prove_verify_and_tamper_reject() {
        let depth = 6usize;
        let n = 1usize << depth;
        let replica_id = [0x42u8; 32];
        let mut data_leaves = Vec::with_capacity(n);
        let mut col_leaves = Vec::with_capacity(n);
        let mut rep_leaves = Vec::with_capacity(n);

        // Node 0 genesis leaf
        let d0 = koala_digest_to_bytes32(&bytes32_to_koala_hashed(&[0x11; 32]));
        data_leaves.push(d0);
        col_leaves.push(koala_digest_to_bytes32(&bytes32_to_koala_hashed(&[0x22; 32])));
        rep_leaves.push(koala_digest_to_bytes32(&bytes32_to_koala_hashed(&[0x33; 32])));

        for i in 1..n {
            let mut raw = [0u8; 32];
            raw[0..4].copy_from_slice(&(i as u32).to_le_bytes());
            let d = koala_digest_to_bytes32(&bytes32_to_koala_hashed(&raw));
            let parent = i - 1;
            let w = KoalaStorageSealSampleWitness {
                index: i as u32,
                parent_col_digest: col_leaves[parent],
                data_digest: d,
            };
            let (_, _, col, rep) = compute_koala_storage_seal_sample(&replica_id, &w).unwrap();
            data_leaves.push(d);
            col_leaves.push(col);
            rep_leaves.push(rep);
        }

        let tree_d = build_merkle_tree(&data_leaves);
        let tree_c = build_merkle_tree(&col_leaves);
        let tree_r = build_merkle_tree(&rep_leaves);
        let comm_d = *tree_d.last().unwrap().first().unwrap();
        let comm_c = *tree_c.last().unwrap().first().unwrap();
        let comm_r = *tree_r.last().unwrap().first().unwrap();

        let indices = [3u32, 17, 41, 62];
        let openings: [KoalaStorageSealSampleOpening; KOALA_SEAL_SAMPLES] =
            std::array::from_fn(|s| {
                let idx = indices[s];
                let parent = idx - 1;
                KoalaStorageSealSampleOpening {
                    index: idx,
                    parent_index: parent,
                    parent_col_digest: col_leaves[parent as usize],
                    data_digest: data_leaves[idx as usize],
                    col_leaf: col_leaves[idx as usize],
                    replica_leaf: rep_leaves[idx as usize],
                    col_merkle_proof: merkle_proof(&tree_c, idx),
                    replica_merkle_proof: merkle_proof(&tree_r, idx),
                    data_merkle_proof: merkle_proof(&tree_d, idx),
                    parent_merkle_proof: merkle_proof(&tree_c, parent),
                }
            });

        let pub_in = KoalaStorageSealPublicInputs {
            stage: 1,
            profile: [0x01; 32],
            pc_id: [0x02; 32],
            ticket: [0x03; 32],
            replica_id,
            comm_d,
            comm_c,
            comm_r,
            stage_seed: [0x04; 32],
            beacon: [0x05; 32],
            precommit_height: 100,
            challenge_height: 110,
            indices,
            openings,
        };

        let proof = prove_koala_storage_seal(&pub_in, [0x77; 32]).unwrap();
        assert!(proof.starts_with(KOALA_SEAL_PROOF_MAGIC));
        verify_koala_storage_seal(&proof, &pub_in).unwrap();

        // Tamper beacon -> Fiat-Shamir rejection
        let mut bad_beacon = pub_in.clone();
        bad_beacon.beacon[0] ^= 1;
        assert!(verify_koala_storage_seal(&proof, &bad_beacon).is_err());

        // Tamper replica_leaf -> Merkle/AIR rejection
        let mut bad_leaf = pub_in.clone();
        bad_leaf.openings[0].replica_leaf[0] ^= 1;
        assert!(verify_koala_storage_seal(&proof, &bad_leaf).is_err());

        assert_ne!(koala_storage_seal_verifier_id(), [0u8; 32]);
    }
}
