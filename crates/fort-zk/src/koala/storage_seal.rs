//! Unified Plonky3 KoalaBear + Poseidon2-16 `FIP-106` Proof-of-Replication (`PoRep`) AIRs.
//!
//! - **Primary (`FTSEAL03`, `KoalaSdrSealAir`, `STORAGE-001` remediation):**
//!   Full 11-layer Stacked Depth-Robust Graph (`D_DRG = 6` Chung/BucketSample DRG parents +
//!   `D_EXP = 8` 4-round Feistel bipartite expander parents across the entire `2^depth` sector,
//!   distinct per-layer tags, and `>= 176` pairwise-distinct challenge samples in `KoalaSdrBatchProof`).
//!   Geometry: `2,048` rows (`2^11`), `120` main columns, `104` preprocessed columns, `530` public
//!   inputs, max constraint degree `4`, hardened standalone FRI (`q = 52`/`54`, `log_blowup = 4`,
//!   `query_pow = 18`, `commit_pow = 16`, `batch_pow = 20`, `ood_pow = 12`).
//! - **Legacy (`FTSEAL02`, `KoalaStorageSealAir`):**
//!   Geometry: `256` rows (`2^8`), `48` main columns, `36` preprocessed columns, `214` public inputs
//!   (`ZK-011` doc fix). Disabled (fails closed) by default under `STORAGE-001` because 2 layers +
//!   1D chain + 4 samples are vulnerable to checkpoint/recomputation attacks.

use super::hash::{
    bytes32_to_koala_hashed, bytes32_to_koala_strict, koala_digest_to_bytes32, p2_merkle,
    p2_sponge, KoalaDigest, DOM_SEAL_COLUMN, DOM_SEAL_COLUMN_V3, DOM_SEAL_ENCODE,
    DOM_SEAL_ENCODE_V3, DOM_SEAL_LABEL, DOM_SEAL_LABEL_V3, DOM_SEAL_PARENTS_V3, KOALABEAR_MODULUS,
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
use serde::{Deserialize, Serialize};
use sha3::{
    digest::{ExtendableOutput, XofReader},
    Digest as Sha3Digest, Sha3_256, Shake256,
};
use std::collections::HashSet;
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

/// Legacy 2-layer 1D-chain `FTSEAL02` opening verifier.
///
/// **SECURITY (`STORAGE-001`):** Disabled by default (fails closed). Migrate to
/// [`verify_koala_sdr_seal_openings`] (`FTSEAL03`, 11 layers, 6 DRG + 8 Expander parents).
#[deprecated(
    since = "0.8.7",
    note = "STORAGE-001: legacy 2-layer 1D FTSEAL02 is disabled; migrate to 11-layer Stacked DRG+Expander KoalaSdrSealAir (FTSEAL03)"
)]
pub fn verify_koala_storage_seal_openings(
    #[allow(unused_variables)] pub_in: &KoalaStorageSealPublicInputs,
) -> Result<(), String> {
    #[cfg(not(feature = "legacy-ftseal02"))]
    {
        return Err(
            "STORAGE-001: legacy 2-layer 1D-chain FTSEAL02 is disabled; use 11-layer Stacked DRG+Expander KoalaSdrSealAir (FTSEAL03)"
                .into(),
        );
    }
    #[cfg(feature = "legacy-ftseal02")]
    {
        if pub_in.stage > 1 {
            return Err(format!("invalid KoalaStorageSeal stage {}", pub_in.stage));
        }
        if pub_in.comm_d == [0u8; 32] || pub_in.comm_c == [0u8; 32] || pub_in.comm_r == [0u8; 32] {
            return Err("comm_d, comm_c, comm_r must be non-zero".into());
        }
        if pub_in.challenge_height <= pub_in.precommit_height {
            return Err("challenge_height must be strictly > precommit_height".into());
        }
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

#[allow(dead_code)]
struct CachedKoalaSealPreprocessed {
    verify_cfg: LeafCfg,
    prover_data: PreprocessedProverData<LeafCfg>,
    verifier_key: PreprocessedVerifierKey<LeafCfg>,
    verifier_id: [u8; 32],
}

static KOALA_SEAL_PREPROCESSED: OnceLock<CachedKoalaSealPreprocessed> = OnceLock::new();
static KOALA_SEAL_PREPROCESSED_V16: OnceLock<CachedKoalaSealPreprocessed> = OnceLock::new();

fn build_koala_seal_preprocessed(protocol_version: u32) -> CachedKoalaSealPreprocessed {
    let (cfg, _, _, _) = make_standalone_stark_config_for_protocol([0u8; 32], protocol_version);
    let air = KoalaStorageSealAir;
    let (prover_data, verifier_key) = setup_preprocessed(&cfg, &air, KOALA_SEAL_LOG_ROWS)
        .expect("KoalaStorageSealAir preprocessed setup")
        .expect("KoalaStorageSealAir has preprocessed columns");

    let num_queries = if protocol_version >= 17 {
        LEAF_NUM_QUERIES
    } else {
        LEAF_NUM_QUERIES_V16
    };
    let mut hasher = Sha3_256::new();
    hasher.update(b"fort:v080:verifier:koala-storage-seal:v2:");
    hasher.update(&(LEAF_LOG_BLOWUP as u32).to_le_bytes());
    hasher.update(&(num_queries as u32).to_le_bytes());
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
}

#[allow(dead_code)]
fn koala_seal_preprocessed() -> &'static CachedKoalaSealPreprocessed {
    koala_seal_preprocessed_for_protocol(17)
}

#[allow(dead_code)]
fn koala_seal_preprocessed_for_protocol(protocol_version: u32) -> &'static CachedKoalaSealPreprocessed {
    if protocol_version >= 17 {
        KOALA_SEAL_PREPROCESSED.get_or_init(|| build_koala_seal_preprocessed(17))
    } else {
        KOALA_SEAL_PREPROCESSED_V16.get_or_init(|| build_koala_seal_preprocessed(16))
    }
}

pub fn koala_storage_seal_verifier_id() -> [u8; 32] {
    koala_storage_seal_verifier_id_for_protocol(17)
}

/// Protocol-version-aware `FTSEAL02` verifier ID (`G2.1`).
pub fn koala_storage_seal_verifier_id_for_protocol(protocol_version: u32) -> [u8; 32] {
    koala_seal_preprocessed_for_protocol(protocol_version).verifier_id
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

/// Legacy 2-layer 1D-chain `FTSEAL02` prover (disabled by default under `STORAGE-001`).
#[deprecated(
    since = "0.8.7",
    note = "STORAGE-001: legacy 2-layer 1D FTSEAL02 is disabled; migrate to 11-layer Stacked DRG+Expander KoalaSdrSealAir (FTSEAL03)"
)]
pub fn prove_koala_storage_seal(
    #[allow(unused_variables)] pub_in: &KoalaStorageSealPublicInputs,
    #[allow(unused_variables)] mut zk_seed: [u8; 32],
) -> Result<Vec<u8>, String> {
    #[cfg(not(feature = "legacy-ftseal02"))]
    {
        zk_seed.zeroize();
        Err(
            "STORAGE-001: legacy 2-layer 1D-chain FTSEAL02 prover is disabled; use 11-layer Stacked DRG+Expander KoalaSdrSealAir (FTSEAL03)"
                .into(),
        )
    }
    #[cfg(feature = "legacy-ftseal02")]
    {
        let seed = zeroize::Zeroizing::new(zk_seed);
        zk_seed.zeroize();
        if *seed == [0u8; 32] {
            return Err("zk_seed must be non-zero random entropy".into());
        }
        #[allow(deprecated)]
        verify_koala_storage_seal_openings(pub_in)?;
        let trace = build_koala_storage_seal_main_trace(pub_in)?;
        let pvs = pub_in.to_felts()?;
        let (cfg, _, _, _) = make_standalone_stark_config_for_protocol(*seed, 17);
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
}

/// Legacy 2-layer 1D-chain `FTSEAL02` verifier (disabled by default under `STORAGE-001`).
#[deprecated(
    since = "0.8.7",
    note = "STORAGE-001: legacy 2-layer 1D FTSEAL02 is disabled; migrate to 11-layer Stacked DRG+Expander KoalaSdrSealAir (FTSEAL03)"
)]
pub fn verify_koala_storage_seal(
    proof_bytes: &[u8],
    pub_in: &KoalaStorageSealPublicInputs,
) -> Result<(), String> {
    #[allow(deprecated)]
    verify_koala_storage_seal_for_protocol(proof_bytes, pub_in, 17)
}

/// Protocol-version-aware legacy 2-layer 1D-chain `FTSEAL02` verifier (disabled by default under `STORAGE-001`).
#[deprecated(
    since = "0.8.7",
    note = "STORAGE-001: legacy 2-layer 1D FTSEAL02 is disabled; migrate to 11-layer Stacked DRG+Expander KoalaSdrSealAir (FTSEAL03)"
)]
pub fn verify_koala_storage_seal_for_protocol(
    #[allow(unused_variables)] proof_bytes: &[u8],
    #[allow(unused_variables)] pub_in: &KoalaStorageSealPublicInputs,
    #[allow(unused_variables)] protocol_version: u32,
) -> Result<(), String> {
    #[cfg(not(feature = "legacy-ftseal02"))]
    {
        Err(
            "STORAGE-001: legacy 2-layer 1D-chain FTSEAL02 verifier is disabled; use 11-layer Stacked DRG+Expander KoalaSdrSealAir (FTSEAL03)"
                .into(),
        )
    }
    #[cfg(feature = "legacy-ftseal02")]
    {
        #[allow(deprecated)]
        verify_koala_storage_seal_openings(pub_in)?;
        let proof = decode_koala_storage_seal_proof(proof_bytes)?;
        let pvs = pub_in.to_felts()?;
        let prep = koala_seal_preprocessed_for_protocol(protocol_version);
        verify_with_preprocessed(
            &prep.verify_cfg,
            &KoalaStorageSealAir,
            &proof,
            &pvs,
            Some(&prep.verifier_key),
        )
        .map_err(|e| format!("KoalaStorageSealAir verification failed: {e:?}"))
    }
}

// ===========================================================================
// Protocol V15+ (`STORAGE-001`): 11-Layer Stacked DRG (D=6) + Bipartite
// Expander (D=8) `KoalaSdrSealAir` (`FTSEAL03`) & >= 176-Sample Batch Proofs
// ===========================================================================

/// Number of stacked SDR layers (matches `FIP-106` §2.2).
pub const KOALA_SDR_LAYERS: usize = 11;
/// Base DRG in-degree per node within each layer (`D_DRG = 6`, matches `FIP-106` §2.2).
pub const KOALA_SDR_DRG_PARENTS: usize = 6;
/// Bipartite expander in-degree per node from previous layer `l - 1` (`D_EXP = 8`, matches `FIP-106` §2.2).
pub const KOALA_SDR_EXP_PARENTS: usize = 8;
/// Number of full 11-layer SDR samples proven inside each `FTSEAL03` STARK chunk.
pub const KOALA_SDR_SAMPLES_PER_PROOF: usize = 4;
/// Minimum total pairwise-distinct challenge samples required for mainnet PoRep admission (`STORAGE-001`).
pub const KOALA_SDR_MIN_ADMISSION_SAMPLES: usize = 176;
/// Trace height `2^11 = 2,048` rows (`4 × 46 = 184` Poseidon2-16 slots × 7 rows = `1,288 <= 2,048`).
pub const KOALA_SDR_LOG_ROWS: usize = 11;
pub const KOALA_SDR_ROWS: usize = 1 << KOALA_SDR_LOG_ROWS;
pub const KOALA_SDR_SLOTS_PER_SAMPLE: usize = KOALA_SDR_LAYERS * 3 + KOALA_SDR_LAYERS + 2; // 46
pub const KOALA_SDR_TOTAL_SLOTS: usize = KOALA_SDR_SAMPLES_PER_PROOF * KOALA_SDR_SLOTS_PER_SAMPLE; // 184
pub const KOALA_SDR_MAIN_W: usize = 32 + KOALA_SDR_LAYERS * 8; // 120
pub const KOALA_SDR_PREP_W: usize = 44 + KOALA_SDR_SAMPLES_PER_PROOF * (1 + KOALA_SDR_LAYERS + 3); // 104
pub const KOALA_SDR_SAMPLE_PV_STRIDE: usize = 1 + KOALA_SDR_LAYERS * 8 + 24; // 113
pub const KOALA_SDR_PUB_N: usize = 78 + KOALA_SDR_SAMPLES_PER_PROOF * KOALA_SDR_SAMPLE_PV_STRIDE; // 530

/// Canonical `FIP-106` §2.2 graph seed (`0x08` followed by 31 zero bytes).
pub const KOALA_SDR_GRAPH_SEED: [u8; 32] = {
    let mut s = [0u8; 32];
    s[0] = 8;
    s
};
/// Canonical wire magic for 11-layer Stacked DRG + Expander `KoalaSdrSealAir` proofs.
pub const KOALA_SDR_PROOF_MAGIC: &[u8; 8] = b"FTSEAL03";
/// Maximum serialized `FTSEAL03` single-chunk proof size (256 KiB).
pub const MAX_KOALA_SDR_SEAL_PROOF_BYTES: usize = 256 * 1024;
/// Minimum sector Merkle depth for bipartite Feistel expander (`2^2 = 4` nodes).
pub const MIN_KOALA_SDR_MERKLE_DEPTH: usize = 2;

// Main column offsets for KoalaSdrSealAir (120 cols):
const S_ST: usize = 0; // 0..16
const S_MID: usize = 16; // 16..32
const S_LBL: usize = 32; // 32..120 (11 × 8-felt latched layer labels)

// Preprocessed column offsets for KoalaSdrSealAir (104 cols):
const SP_PH0: usize = 0; // 0..6
const SP_CAP_DOM: usize = 6;
const SP_CAP_INIT: usize = 7;
const SP_SPONGE_CAP: usize = 8;
const SP_REPLICA_TO_LO: usize = 9;
const SP_LAYER_CONST: usize = 10;
const SP_LBL_SET: usize = 11; // 11..22 (11)
const SP_LBL_HOLD: usize = 22; // 22..33 (11)
const SP_LBL_TO_LO: usize = 33; // 33..44 (11)
// Per-sample selectors (15 cols per sample, starting at 44 + 15*s):
//   +0:      IDX_AND_LAYER_TO_LO (lane 0 == SP_LAYER_CONST, lane 1 == pv[pvb], lanes 2..8 == 0)
//   +1..12:  LAYER_PARENTS_TO_LO[0..11]
//   +12:     DATA_TO_LO
//   +13:     COL_CHK
//   +14:     REP_CHK
const SP_SAMPLE_BASE: usize = 44;
const SP_SAMPLE_STRIDE: usize = 1 + KOALA_SDR_LAYERS + 3; // 15

#[inline]
fn sdr_layer_node_digest(layer: usize, index: u32) -> KoalaDigest {
    let mut d = [F::ZERO; 8];
    d[0] = F::from_u32(layer as u32);
    d[1] = F::from_u32(index);
    d
}

/// Deterministic `FIP-106` Depth-Robust Graph (DRG) base parent function (`D_DRG = 6`).
///
/// Parent 0 is always `index - 1` (enforcing full sequential chain depth `N`), and parents `1..6`
/// are drawn via Chung/BucketSample exponential distance buckets strictly `< index` from
/// `SHAKE256("fort:sdr:drg:v3:" || graph_seed || index_le)`.
/// Rejects `index == 0` (the genesis boundary node has no predecessors).
pub fn expected_koala_sdr_drg_parents(
    index: u32,
    graph_seed: &[u8; 32],
) -> Result<[u32; KOALA_SDR_DRG_PARENTS], String> {
    if index == 0 || index >= KOALABEAR_MODULUS {
        return Err(format!("invalid SDR node index {index}"));
    }
    let mut parents = [0u32; KOALA_SDR_DRG_PARENTS];
    parents[0] = index - 1;
    if index == 1 {
        return Ok(parents);
    }
    let mut hasher = Shake256::default();
    sha3::digest::Update::update(&mut hasher, b"fort:sdr:drg:v3:");
    sha3::digest::Update::update(&mut hasher, graph_seed);
    sha3::digest::Update::update(&mut hasher, &index.to_le_bytes());
    let mut reader = hasher.finalize_xof();
    let mut raw = [0u8; (KOALA_SDR_DRG_PARENTS - 1) * 8];
    reader.read(&mut raw);

    // Number of exponential buckets covering 1..=index.
    let max_buckets = (32 - index.leading_zeros()).max(1);
    for p in 1..KOALA_SDR_DRG_PARENTS {
        let off = (p - 1) * 8;
        let w0 = u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]);
        let w1 = u32::from_le_bytes([raw[off + 4], raw[off + 5], raw[off + 6], raw[off + 7]]);
        let bucket = w0 % max_buckets;
        let span = (1u64 << bucket).min(index as u64);
        let dist = 1 + ((w1 as u64) % span);
        parents[p] = index - (dist as u32);
    }
    Ok(parents)
}

/// 4-round balanced Feistel bijection on `0..2^sector_depth`, forming an 8-regular bipartite
/// expander graph across layers `l - 1 -> l` (`D_EXP = 8`, `STORAGE-001`).
pub fn expected_koala_sdr_expander_parents(
    index: u32,
    sector_depth: usize,
    graph_seed: &[u8; 32],
) -> Result<[u32; KOALA_SDR_EXP_PARENTS], String> {
    if !(MIN_KOALA_SDR_MERKLE_DEPTH..=MAX_KOALA_STORAGE_MERKLE_DEPTH).contains(&sector_depth) {
        return Err(format!(
            "invalid SDR sector_depth {sector_depth} (expected {MIN_KOALA_SDR_MERKLE_DEPTH}..={MAX_KOALA_STORAGE_MERKLE_DEPTH})"
        ));
    }
    let total_nodes = 1u64 << sector_depth;
    if (index as u64) >= total_nodes {
        return Err(format!(
            "SDR node index {index} out of range for sector_depth {sector_depth}"
        ));
    }
    let left_bits = sector_depth / 2;
    let right_bits = sector_depth - left_bits;
    let left_mask = (1u32 << left_bits) - 1;
    let right_mask = (1u32 << right_bits) - 1;

    let mut out = [0u32; KOALA_SDR_EXP_PARENTS];
    for (edge, slot) in out.iter_mut().enumerate() {
        let mut l = (index >> right_bits) & left_mask;
        let mut r = index & right_mask;
        // 4-round unbalanced Feistel network:
        //   Half-step A: l <- l XOR F_A(r)  (invertible given r)
        //   Half-step B: r <- r XOR F_B(l)  (invertible given l)
        // Guarantees an exact bijection on 0..2^sector_depth for every edge 0..8.
        for round in 0u8..4 {
            let mut h = Sha3_256::new();
            h.update(b"fort:sdr:exp:v3:");
            h.update(graph_seed);
            h.update([edge as u8, round]);
            h.update(r.to_le_bytes());
            let d: [u8; 32] = h.finalize().into();
            let f_val = u32::from_le_bytes([d[0], d[1], d[2], d[3]]);
            l = (l ^ f_val) & left_mask;

            let mut h2 = Sha3_256::new();
            h2.update(b"fort:sdr:exp-mix:v3:");
            h2.update(graph_seed);
            h2.update([edge as u8, round]);
            h2.update(l.to_le_bytes());
            let d2: [u8; 32] = h2.finalize().into();
            let f2 = u32::from_le_bytes([d2[0], d2[1], d2[2], d2[3]]);
            r = (r ^ f2) & right_mask;
        }
        *slot = (l << right_bits) | r;
    }
    Ok(out)
}

/// Computes the deterministic parent-aggregation digest `layer_parents_digest[layer]` for node `index`:
/// - `layer == 0`: `p2_sponge(DOM_SEAL_PARENTS_V3, [layer_node(0, index), drg_l0[0..6]])`
/// - `layer >= 1`: `p2_sponge(DOM_SEAL_PARENTS_V3, [layer_node(layer, index), drg_l[0..6], exp_{l-1}[0..8]])`
pub fn compute_koala_sdr_layer_parents_digest(
    layer: usize,
    index: u32,
    drg_layer_labels: &[KoalaDigest; KOALA_SDR_DRG_PARENTS],
    exp_prev_layer_labels: Option<&[KoalaDigest; KOALA_SDR_EXP_PARENTS]>,
) -> Result<KoalaDigest, String> {
    if layer >= KOALA_SDR_LAYERS {
        return Err(format!("invalid SDR layer {layer} >= {KOALA_SDR_LAYERS}"));
    }
    let tag = sdr_layer_node_digest(layer, index);
    if layer == 0 {
        let mut blocks = Vec::with_capacity(1 + KOALA_SDR_DRG_PARENTS);
        blocks.push(tag);
        blocks.extend_from_slice(drg_layer_labels);
        Ok(p2_sponge(DOM_SEAL_PARENTS_V3, &blocks))
    } else {
        let exp = exp_prev_layer_labels
            .ok_or_else(|| format!("SDR layer {layer} requires {KOALA_SDR_EXP_PARENTS} expander parents"))?;
        let mut blocks = Vec::with_capacity(1 + KOALA_SDR_DRG_PARENTS + KOALA_SDR_EXP_PARENTS);
        blocks.push(tag);
        blocks.extend_from_slice(drg_layer_labels);
        blocks.extend_from_slice(exp);
        Ok(p2_sponge(DOM_SEAL_PARENTS_V3, &blocks))
    }
}

/// Computes one SDR layer label `label[layer]` for node `index` (distinct layer & replica binding).
pub fn compute_koala_sdr_layer_label(
    replica_id_digest: &KoalaDigest,
    layer: usize,
    index: u32,
    layer_parents_digest: &KoalaDigest,
) -> Result<KoalaDigest, String> {
    if layer >= KOALA_SDR_LAYERS {
        return Err(format!("invalid SDR layer {layer} >= {KOALA_SDR_LAYERS}"));
    }
    let tag = sdr_layer_node_digest(layer, index);
    Ok(p2_sponge(
        DOM_SEAL_LABEL_V3,
        &[*replica_id_digest, tag, *layer_parents_digest],
    ))
}

/// Computes the canonical 11-layer SDR column leaf `col_leaf = p2_sponge(DOM_SEAL_COLUMN_V3, [label[0..11]])`.
pub fn compute_koala_sdr_column_leaf(labels: &[KoalaDigest; KOALA_SDR_LAYERS]) -> KoalaDigest {
    p2_sponge(DOM_SEAL_COLUMN_V3, labels)
}

/// Computes the canonical encoded replica leaf `replica_leaf = p2_sponge(DOM_SEAL_ENCODE_V3, [data_digest, label[10]])`.
pub fn compute_koala_sdr_replica_leaf(
    data_digest: &KoalaDigest,
    final_layer_label: &KoalaDigest,
) -> KoalaDigest {
    p2_sponge(DOM_SEAL_ENCODE_V3, &[*data_digest, *final_layer_label])
}

/// Full 11-layer Stacked DRG + Expander opening for one challenged node in `KoalaSdrSealAir` (`FTSEAL03`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KoalaSdrSampleOpening {
    pub index: u32,
    /// Exact 6 DRG parent indices (`== expected_koala_sdr_drg_parents(index, &KOALA_SDR_GRAPH_SEED)`).
    pub drg_parent_indices: [u32; KOALA_SDR_DRG_PARENTS],
    /// Exact 8 bipartite expander parent indices (`== expected_koala_sdr_expander_parents(index, depth, &KOALA_SDR_GRAPH_SEED)`).
    pub expander_parent_indices: [u32; KOALA_SDR_EXP_PARENTS],
    /// Full 11-layer column labels for each of the 6 DRG parents (`6 × 11` canonical 32B KoalaBear digests).
    pub drg_parent_columns: [[[u8; 32]; KOALA_SDR_LAYERS]; KOALA_SDR_DRG_PARENTS],
    /// Full 11-layer column labels for each of the 8 expander parents (`8 × 11` canonical 32B KoalaBear digests).
    pub expander_parent_columns: [[[u8; 32]; KOALA_SDR_LAYERS]; KOALA_SDR_EXP_PARENTS],
    /// Index-bound Merkle proofs in `comm_c` for all 6 DRG parent columns.
    pub drg_parent_merkle_proofs: [KoalaStorageMerkleProof; KOALA_SDR_DRG_PARENTS],
    /// Index-bound Merkle proofs in `comm_c` for all 8 expander parent columns.
    pub expander_parent_merkle_proofs: [KoalaStorageMerkleProof; KOALA_SDR_EXP_PARENTS],
    /// Unsealed data leaf digest (`∈ comm_d` at `index`).
    #[serde(with = "crate::koala::hex_serde::bytes32")]
    pub data_digest: [u8; 32],
    /// Challenged node's 11-layer column leaf (`∈ comm_c` at `index`).
    #[serde(with = "crate::koala::hex_serde::bytes32")]
    pub col_leaf: [u8; 32],
    /// Challenged node's encoded replica leaf (`∈ comm_r` at `index`).
    #[serde(with = "crate::koala::hex_serde::bytes32")]
    pub replica_leaf: [u8; 32],
    pub col_merkle_proof: KoalaStorageMerkleProof,
    pub replica_merkle_proof: KoalaStorageMerkleProof,
    pub data_merkle_proof: KoalaStorageMerkleProof,
}

/// Public inputs for one 4-sample `FTSEAL03` `KoalaSdrSealAir` proof chunk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KoalaSdrPublicInputs {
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
    pub indices: [u32; KOALA_SDR_SAMPLES_PER_PROOF],
    pub openings: [KoalaSdrSampleOpening; KOALA_SDR_SAMPLES_PER_PROOF],
}

/// Full PoRep admission proof bundle enforcing `>= KOALA_SDR_MIN_ADMISSION_SAMPLES` (`176`)
/// pairwise-distinct challenged nodes across multiple `FTSEAL03` chunks (`STORAGE-001`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KoalaSdrBatchProof {
    pub chunks: Vec<(KoalaSdrPublicInputs, Vec<u8>)>,
}

/// Verified per-sample parent-aggregation digests derived from authenticated DRG & expander columns.
pub struct VerifiedSdrSampleParents {
    pub layer_parents: [[KoalaDigest; KOALA_SDR_LAYERS]; KOALA_SDR_SAMPLES_PER_PROOF],
    pub sector_depth: usize,
}

/// Strictly verifies ALL 11-layer Stacked DRG (`D_DRG = 6`) + Bipartite Expander (`D_EXP = 8`)
/// parent graph edges and Merkle inclusion proofs across `(comm_d, comm_c, comm_r)`.
///
/// Rejects 1D chains, star graphs, missing/substituted expander edges, wrong depths, duplicate
/// challenged indices, and non-canonical KoalaBear field encodings.
pub fn verify_koala_sdr_seal_openings(
    pub_in: &KoalaSdrPublicInputs,
) -> Result<VerifiedSdrSampleParents, String> {
    if pub_in.stage > 1 {
        return Err(format!("invalid KoalaSdrSeal stage {}", pub_in.stage));
    }
    if pub_in.comm_d == [0u8; 32] || pub_in.comm_c == [0u8; 32] || pub_in.comm_r == [0u8; 32] {
        return Err("comm_d, comm_c, comm_r must be non-zero".into());
    }
    if pub_in.challenge_height <= pub_in.precommit_height {
        return Err("challenge_height must be strictly > precommit_height".into());
    }
    for i in 0..KOALA_SDR_SAMPLES_PER_PROOF {
        for j in (i + 1)..KOALA_SDR_SAMPLES_PER_PROOF {
            if pub_in.indices[i] == pub_in.indices[j] {
                return Err(format!(
                    "duplicate SDR challenged index {} at slots {i} and {j}",
                    pub_in.indices[i]
                ));
            }
        }
    }

    let mut expected_depth: Option<usize> = None;
    let mut layer_parents_all = [[[F::ZERO; 8]; KOALA_SDR_LAYERS]; KOALA_SDR_SAMPLES_PER_PROOF];

    for s in 0..KOALA_SDR_SAMPLES_PER_PROOF {
        let op = &pub_in.openings[s];
        if op.index != pub_in.indices[s] {
            return Err(format!(
                "SDR sample {s} opening index {} != public index {}",
                op.index, pub_in.indices[s]
            ));
        }
        if op.index == 0 || op.index >= KOALABEAR_MODULUS {
            return Err(format!("SDR sample {s} invalid index {}", op.index));
        }
        let d_col = op.col_merkle_proof.siblings.len();
        let d_rep = op.replica_merkle_proof.siblings.len();
        let d_dat = op.data_merkle_proof.siblings.len();
        if !(MIN_KOALA_SDR_MERKLE_DEPTH..=MAX_KOALA_STORAGE_MERKLE_DEPTH).contains(&d_col)
            || d_col != d_rep
            || d_col != d_dat
        {
            return Err(format!(
                "SDR sample {s} invalid or inconsistent Merkle depths ({d_col}/{d_rep}/{d_dat})"
            ));
        }
        match expected_depth {
            Some(prev) if prev != d_col => {
                return Err(format!(
                    "SDR sample {s} Merkle depth {d_col} differs from sector depth {prev}"
                ));
            }
            None => expected_depth = Some(d_col),
            _ => {}
        }

        // 1. Enforce exact deterministic 6-DRG + 8-Expander parent graph topology!
        let exp_drg = expected_koala_sdr_drg_parents(op.index, &KOALA_SDR_GRAPH_SEED)?;
        if op.drg_parent_indices != exp_drg {
            return Err(format!(
                "SDR sample {s} drg_parent_indices {:?} != expected DRG parents {:?}",
                op.drg_parent_indices, exp_drg
            ));
        }
        let exp_expander =
            expected_koala_sdr_expander_parents(op.index, d_col, &KOALA_SDR_GRAPH_SEED)?;
        if op.expander_parent_indices != exp_expander {
            return Err(format!(
                "SDR sample {s} expander_parent_indices {:?} != expected expander parents {:?}",
                op.expander_parent_indices, exp_expander
            ));
        }

        // 2. Verify node's own col_leaf ∈ comm_c, replica_leaf ∈ comm_r, data_digest ∈ comm_d.
        if op.col_merkle_proof.leaf_index != op.index
            || op.replica_merkle_proof.leaf_index != op.index
            || op.data_merkle_proof.leaf_index != op.index
        {
            return Err(format!("SDR sample {s} Merkle leaf_index binding mismatch"));
        }
        verify_koala_storage_merkle_proof(&op.col_leaf, &op.col_merkle_proof, &pub_in.comm_c)
            .map_err(|e| format!("SDR sample {s} col_leaf not in comm_c: {e}"))?;
        verify_koala_storage_merkle_proof(
            &op.replica_leaf,
            &op.replica_merkle_proof,
            &pub_in.comm_r,
        )
        .map_err(|e| format!("SDR sample {s} replica_leaf not in comm_r: {e}"))?;
        verify_koala_storage_merkle_proof(&op.data_digest, &op.data_merkle_proof, &pub_in.comm_d)
            .map_err(|e| format!("SDR sample {s} data_digest not in comm_d: {e}"))?;

        // 3. Authenticate all 6 DRG parent columns against comm_c at their exact DRG indices!
        let mut drg_cols = [[[F::ZERO; 8]; KOALA_SDR_LAYERS]; KOALA_SDR_DRG_PARENTS];
        for p in 0..KOALA_SDR_DRG_PARENTS {
            let p_idx = op.drg_parent_indices[p];
            if p_idx >= op.index {
                return Err(format!(
                    "SDR sample {s} DRG parent {p} index {p_idx} must be strictly < {}",
                    op.index
                ));
            }
            let mp = &op.drg_parent_merkle_proofs[p];
            if mp.siblings.len() != d_col || mp.leaf_index != p_idx {
                return Err(format!(
                    "SDR sample {s} DRG parent {p} Merkle proof depth or leaf_index mismatch"
                ));
            }
            for l in 0..KOALA_SDR_LAYERS {
                drg_cols[p][l] = bytes32_to_koala_strict(&op.drg_parent_columns[p][l])?;
            }
            let p_col_leaf = koala_digest_to_bytes32(&compute_koala_sdr_column_leaf(&drg_cols[p]));
            verify_koala_storage_merkle_proof(&p_col_leaf, mp, &pub_in.comm_c)
                .map_err(|e| format!("SDR sample {s} DRG parent {p} column not in comm_c: {e}"))?;
        }

        // 4. Authenticate all 8 Expander parent columns against comm_c at their exact Feistel indices!
        let mut exp_cols = [[[F::ZERO; 8]; KOALA_SDR_LAYERS]; KOALA_SDR_EXP_PARENTS];
        for e in 0..KOALA_SDR_EXP_PARENTS {
            let e_idx = op.expander_parent_indices[e];
            let mp = &op.expander_parent_merkle_proofs[e];
            if mp.siblings.len() != d_col || mp.leaf_index != e_idx {
                return Err(format!(
                    "SDR sample {s} expander parent {e} Merkle proof depth or leaf_index mismatch"
                ));
            }
            for l in 0..KOALA_SDR_LAYERS {
                exp_cols[e][l] = bytes32_to_koala_strict(&op.expander_parent_columns[e][l])?;
            }
            let e_col_leaf = koala_digest_to_bytes32(&compute_koala_sdr_column_leaf(&exp_cols[e]));
            verify_koala_storage_merkle_proof(&e_col_leaf, mp, &pub_in.comm_c)
                .map_err(|err| format!("SDR sample {s} expander parent {e} column not in comm_c: {err}"))?;
        }

        // 5. Compute authenticated per-layer parent-aggregation digests for all 11 layers!
        for l in 0..KOALA_SDR_LAYERS {
            let drg_l: [KoalaDigest; KOALA_SDR_DRG_PARENTS] =
                std::array::from_fn(|p| drg_cols[p][l]);
            let lp = if l == 0 {
                compute_koala_sdr_layer_parents_digest(0, op.index, &drg_l, None)?
            } else {
                let exp_prev: [KoalaDigest; KOALA_SDR_EXP_PARENTS] =
                    std::array::from_fn(|e| exp_cols[e][l - 1]);
                compute_koala_sdr_layer_parents_digest(l, op.index, &drg_l, Some(&exp_prev))?
            };
            layer_parents_all[s][l] = lp;
        }
    }

    Ok(VerifiedSdrSampleParents {
        layer_parents: layer_parents_all,
        sector_depth: expected_depth.unwrap(),
    })
}

impl KoalaSdrPublicInputs {
    pub fn to_felts(&self, verified: &VerifiedSdrSampleParents) -> Result<Vec<F>, String> {
        let mut out = Vec::with_capacity(KOALA_SDR_PUB_N);
        out.push(F::from_u32(self.stage as u32));
        out.push(F::from_u32(verified.sector_depth as u32));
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
        for s in 0..KOALA_SDR_SAMPLES_PER_PROOF {
            let op = &self.openings[s];
            out.push(F::from_u32(op.index));
            for l in 0..KOALA_SDR_LAYERS {
                out.extend_from_slice(&verified.layer_parents[s][l]);
            }
            out.extend_from_slice(&bytes32_to_koala_strict(&op.data_digest)?);
            out.extend_from_slice(&bytes32_to_koala_strict(&op.col_leaf)?);
            out.extend_from_slice(&bytes32_to_koala_strict(&op.replica_leaf)?);
        }
        debug_assert_eq!(out.len(), KOALA_SDR_PUB_N);
        Ok(out)
    }
}

fn fill_sdr_poseidon2_slot(m: &mut [F], slot: usize, init: [F; 16]) -> [F; 16] {
    let base_row = slot * 7;
    let mut st = init;

    // Phase 0
    m[base_row * KOALA_SDR_MAIN_W + S_ST..base_row * KOALA_SDR_MAIN_W + S_ST + 16]
        .copy_from_slice(&st);
    GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut st);
    for i in 0..16 {
        st[i] = cube_f(st[i] + RC_INIT[0][i]);
    }
    GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut st);
    m[base_row * KOALA_SDR_MAIN_W + S_MID..base_row * KOALA_SDR_MAIN_W + S_MID + 16]
        .copy_from_slice(&st);
    for i in 0..16 {
        st[i] = cube_f(st[i] + RC_INIT[1][i]);
    }
    GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut st);

    // Phase 1
    let r1 = base_row + 1;
    m[r1 * KOALA_SDR_MAIN_W + S_ST..r1 * KOALA_SDR_MAIN_W + S_ST + 16].copy_from_slice(&st);
    for i in 0..16 {
        st[i] = cube_f(st[i] + RC_INIT[2][i]);
    }
    GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut st);
    m[r1 * KOALA_SDR_MAIN_W + S_MID..r1 * KOALA_SDR_MAIN_W + S_MID + 16].copy_from_slice(&st);
    for i in 0..16 {
        st[i] = cube_f(st[i] + RC_INIT[3][i]);
    }
    GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut st);

    // Phase 2
    let r2 = base_row + 2;
    m[r2 * KOALA_SDR_MAIN_W + S_ST..r2 * KOALA_SDR_MAIN_W + S_ST + 16].copy_from_slice(&st);
    for round in 0..10 {
        let y = cube_f(st[0] + RC_INT[round]);
        m[r2 * KOALA_SDR_MAIN_W + S_MID + round] = y;
        st[0] = y;
        GenericPoseidon2LinearLayersKoalaBear::internal_linear_layer(&mut st);
    }

    // Phase 3
    let r3 = base_row + 3;
    m[r3 * KOALA_SDR_MAIN_W + S_ST..r3 * KOALA_SDR_MAIN_W + S_ST + 16].copy_from_slice(&st);
    for round in 0..10 {
        let y = cube_f(st[0] + RC_INT[10 + round]);
        m[r3 * KOALA_SDR_MAIN_W + S_MID + round] = y;
        st[0] = y;
        GenericPoseidon2LinearLayersKoalaBear::internal_linear_layer(&mut st);
    }

    // Phase 4
    let r4 = base_row + 4;
    m[r4 * KOALA_SDR_MAIN_W + S_ST..r4 * KOALA_SDR_MAIN_W + S_ST + 16].copy_from_slice(&st);
    for i in 0..16 {
        st[i] = cube_f(st[i] + RC_FIN[0][i]);
    }
    GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut st);
    m[r4 * KOALA_SDR_MAIN_W + S_MID..r4 * KOALA_SDR_MAIN_W + S_MID + 16].copy_from_slice(&st);
    for i in 0..16 {
        st[i] = cube_f(st[i] + RC_FIN[1][i]);
    }
    GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut st);

    // Phase 5
    let r5 = base_row + 5;
    m[r5 * KOALA_SDR_MAIN_W + S_ST..r5 * KOALA_SDR_MAIN_W + S_ST + 16].copy_from_slice(&st);
    for i in 0..16 {
        st[i] = cube_f(st[i] + RC_FIN[2][i]);
    }
    GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut st);
    m[r5 * KOALA_SDR_MAIN_W + S_MID..r5 * KOALA_SDR_MAIN_W + S_MID + 16].copy_from_slice(&st);
    for i in 0..16 {
        st[i] = cube_f(st[i] + RC_FIN[3][i]);
    }
    GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut st);

    // Output row
    let r6 = base_row + 6;
    m[r6 * KOALA_SDR_MAIN_W + S_ST..r6 * KOALA_SDR_MAIN_W + S_ST + 16].copy_from_slice(&st);
    st
}

pub fn build_koala_sdr_seal_prep_trace() -> RowMajorMatrix<F> {
    let mut p = F::zero_vec(KOALA_SDR_ROWS * KOALA_SDR_PREP_W);
    let set = |p: &mut [F], row: usize, col: usize, v: F| {
        p[row * KOALA_SDR_PREP_W + col] = v;
    };

    for slot in 0..KOALA_SDR_TOTAL_SLOTS {
        for ph in 0..6 {
            set(&mut p, slot * 7 + ph, SP_PH0 + ph, F::ONE);
        }
    }

    for s in 0..KOALA_SDR_SAMPLES_PER_PROOF {
        let b = s * KOALA_SDR_SLOTS_PER_SAMPLE;
        let ps = SP_SAMPLE_BASE + s * SP_SAMPLE_STRIDE;

        // 11 layers × 3 slots each: label[l] = p2_sponge(DOM_SEAL_LABEL_V3, [replica_id, (l, idx), layer_parents[l]])
        for l in 0..KOALA_SDR_LAYERS {
            let sl = b + l * 3;
            set(&mut p, sl * 7, SP_CAP_INIT, F::ONE);
            set(&mut p, sl * 7, SP_CAP_DOM, F::from_u32(DOM_SEAL_LABEL_V3));
            set(&mut p, sl * 7, SP_REPLICA_TO_LO, F::ONE);
            set(&mut p, sl * 7 + 6, SP_SPONGE_CAP, F::ONE);

            set(&mut p, (sl + 1) * 7, ps, F::ONE); // IDX_AND_LAYER_TO_LO
            set(&mut p, (sl + 1) * 7, SP_LAYER_CONST, F::from_u32(l as u32));
            set(&mut p, (sl + 1) * 7 + 6, SP_SPONGE_CAP, F::ONE);

            set(&mut p, (sl + 2) * 7, ps + 1 + l, F::ONE); // LAYER_PARENTS_TO_LO[l]
            set(&mut p, (sl + 2) * 7 + 6, SP_LBL_SET + l, F::ONE);

            // Hold latched label[l] until its last consumption slot (col hash or replica encode).
            let target_slot = if l + 1 < KOALA_SDR_LAYERS {
                b + KOALA_SDR_LAYERS * 3 + l
            } else {
                b + KOALA_SDR_LAYERS * 4 + 1
            };
            for r in (sl + 3) * 7..target_slot * 7 {
                set(&mut p, r, SP_LBL_HOLD + l, F::ONE);
            }
        }

        // Column hash (11 slots: b+33 .. b+44): col_leaf = p2_sponge(DOM_SEAL_COLUMN_V3, [label[0..11]])
        let col_base = b + KOALA_SDR_LAYERS * 3;
        set(&mut p, col_base * 7, SP_CAP_INIT, F::ONE);
        set(
            &mut p,
            col_base * 7,
            SP_CAP_DOM,
            F::from_u32(DOM_SEAL_COLUMN_V3),
        );
        for l in 0..KOALA_SDR_LAYERS {
            let cs = col_base + l;
            set(&mut p, cs * 7, SP_LBL_TO_LO + l, F::ONE);
            if l + 1 < KOALA_SDR_LAYERS {
                set(&mut p, cs * 7 + 6, SP_SPONGE_CAP, F::ONE);
            } else {
                set(&mut p, cs * 7 + 6, ps + 1 + KOALA_SDR_LAYERS + 1, F::ONE); // COL_CHK
            }
        }

        // Replica encode (2 slots: b+44, b+45): replica_leaf = p2_sponge(DOM_SEAL_ENCODE_V3, [data_digest, label[10]])
        let enc_base = col_base + KOALA_SDR_LAYERS;
        set(&mut p, enc_base * 7, SP_CAP_INIT, F::ONE);
        set(
            &mut p,
            enc_base * 7,
            SP_CAP_DOM,
            F::from_u32(DOM_SEAL_ENCODE_V3),
        );
        set(&mut p, enc_base * 7, ps + 1 + KOALA_SDR_LAYERS, F::ONE); // DATA_TO_LO
        set(&mut p, enc_base * 7 + 6, SP_SPONGE_CAP, F::ONE);
        set(
            &mut p,
            (enc_base + 1) * 7,
            SP_LBL_TO_LO + (KOALA_SDR_LAYERS - 1),
            F::ONE,
        );
        set(
            &mut p,
            (enc_base + 1) * 7 + 6,
            ps + 1 + KOALA_SDR_LAYERS + 2,
            F::ONE,
        ); // REP_CHK
    }

    RowMajorMatrix::new(p, KOALA_SDR_PREP_W)
}

pub fn build_koala_sdr_seal_main_trace(
    pub_in: &KoalaSdrPublicInputs,
    verified: &VerifiedSdrSampleParents,
) -> Result<RowMajorMatrix<F>, String> {
    let mut m = F::zero_vec(KOALA_SDR_ROWS * KOALA_SDR_MAIN_W);
    let rid = bytes32_to_koala_hashed(&pub_in.replica_id);

    for s in 0..KOALA_SDR_SAMPLES_PER_PROOF {
        let op = &pub_in.openings[s];
        let b = s * KOALA_SDR_SLOTS_PER_SAMPLE;
        let data_d = bytes32_to_koala_strict(&op.data_digest)?;
        let mut labels = [[F::ZERO; 8]; KOALA_SDR_LAYERS];

        for l in 0..KOALA_SDR_LAYERS {
            let sl = b + l * 3;
            let tag = sdr_layer_node_digest(l, op.index);
            let lp = verified.layer_parents[s][l];

            let out = fill_sdr_poseidon2_slot(
                &mut m,
                sl,
                concat16(rid, make_cap(DOM_SEAL_LABEL_V3)),
            );
            let out = fill_sdr_poseidon2_slot(
                &mut m,
                sl + 1,
                concat16(tag, out[8..16].try_into().unwrap()),
            );
            let out = fill_sdr_poseidon2_slot(
                &mut m,
                sl + 2,
                concat16(lp, out[8..16].try_into().unwrap()),
            );
            let lbl: KoalaDigest = out[0..8].try_into().unwrap();
            labels[l] = lbl;

            let target_slot = if l + 1 < KOALA_SDR_LAYERS {
                b + KOALA_SDR_LAYERS * 3 + l
            } else {
                b + KOALA_SDR_LAYERS * 4 + 1
            };
            let col_off = S_LBL + l * 8;
            for r in (sl + 3) * 7..=target_slot * 7 {
                m[r * KOALA_SDR_MAIN_W + col_off..r * KOALA_SDR_MAIN_W + col_off + 8]
                    .copy_from_slice(&lbl);
            }
        }

        // Column hash
        let col_base = b + KOALA_SDR_LAYERS * 3;
        let mut out = fill_sdr_poseidon2_slot(
            &mut m,
            col_base,
            concat16(labels[0], make_cap(DOM_SEAL_COLUMN_V3)),
        );
        for l in 1..KOALA_SDR_LAYERS {
            out = fill_sdr_poseidon2_slot(
                &mut m,
                col_base + l,
                concat16(labels[l], out[8..16].try_into().unwrap()),
            );
        }
        let computed_col = koala_digest_to_bytes32(&out[0..8].try_into().unwrap());
        if computed_col != op.col_leaf {
            return Err(format!("SDR sample {s} computed col_leaf != opening col_leaf"));
        }

        // Replica encoding
        let enc_base = col_base + KOALA_SDR_LAYERS;
        let out = fill_sdr_poseidon2_slot(
            &mut m,
            enc_base,
            concat16(data_d, make_cap(DOM_SEAL_ENCODE_V3)),
        );
        let out = fill_sdr_poseidon2_slot(
            &mut m,
            enc_base + 1,
            concat16(labels[KOALA_SDR_LAYERS - 1], out[8..16].try_into().unwrap()),
        );
        let computed_rep = koala_digest_to_bytes32(&out[0..8].try_into().unwrap());
        if computed_rep != op.replica_leaf {
            return Err(format!(
                "SDR sample {s} computed replica_leaf != opening replica_leaf"
            ));
        }
    }

    Ok(RowMajorMatrix::new(m, KOALA_SDR_MAIN_W))
}

/// 11-layer Stacked DRG (`D_DRG = 6`) + Bipartite Expander (`D_EXP = 8`) `FIP-106` PoRep AIR (`FTSEAL03`).
#[derive(Clone, Copy, Debug, Default)]
pub struct KoalaSdrSealAir;

impl BaseAir<F> for KoalaSdrSealAir {
    fn width(&self) -> usize {
        KOALA_SDR_MAIN_W
    }
    fn preprocessed_width(&self) -> usize {
        KOALA_SDR_PREP_W
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        Some(build_koala_sdr_seal_prep_trace())
    }
    fn preprocessed_next_row_columns(&self) -> Vec<usize> {
        vec![]
    }
    fn num_public_values(&self) -> usize {
        KOALA_SDR_PUB_N
    }
}

impl<AB: AirBuilder<F = F>> Air<AB> for KoalaSdrSealAir {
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
        assert_eq!(pv.len(), KOALA_SDR_PUB_N);

        // 1. Poseidon2-16 permutation (6-phase degree-4)
        eval_ext_phase(
            builder,
            &local,
            &next,
            p[SP_PH0].clone(),
            &RC_INIT[0],
            &RC_INIT[1],
            true,
        );
        eval_ext_phase(
            builder,
            &local,
            &next,
            p[SP_PH0 + 1].clone(),
            &RC_INIT[2],
            &RC_INIT[3],
            false,
        );
        eval_int_phase(builder, &local, &next, p[SP_PH0 + 2].clone(), &RC_INT[0..10]);
        eval_int_phase(
            builder,
            &local,
            &next,
            p[SP_PH0 + 3].clone(),
            &RC_INT[10..20],
        );
        eval_ext_phase(
            builder,
            &local,
            &next,
            p[SP_PH0 + 4].clone(),
            &RC_FIN[0],
            &RC_FIN[1],
            false,
        );
        eval_ext_phase(
            builder,
            &local,
            &next,
            p[SP_PH0 + 5].clone(),
            &RC_FIN[2],
            &RC_FIN[3],
            false,
        );

        // 2. Sponge capacity init, continuation, replica_id binding, and 11-layer label latches
        builder.assert_zero(
            p[SP_CAP_INIT].clone() * (local[S_ST + 8].clone() - p[SP_CAP_DOM].clone()),
        );
        for k in 1..8 {
            builder.assert_zero(p[SP_CAP_INIT].clone() * local[S_ST + 8 + k].clone());
        }
        for k in 0..8 {
            builder.assert_zero(
                p[SP_SPONGE_CAP].clone()
                    * (next[S_ST + 8 + k].clone() - local[S_ST + 8 + k].clone()),
            );
            builder.assert_zero(
                p[SP_REPLICA_TO_LO].clone()
                    * (local[S_ST + k].clone() - pv[PV_REPLICA_ID + k].clone()),
            );
        }
        for l in 0..KOALA_SDR_LAYERS {
            let set_sel = p[SP_LBL_SET + l].clone();
            let hold_sel = p[SP_LBL_HOLD + l].clone();
            let to_lo_sel = p[SP_LBL_TO_LO + l].clone();
            let col_off = S_LBL + l * 8;
            for k in 0..8 {
                builder.assert_zero(
                    set_sel.clone() * (next[col_off + k].clone() - local[S_ST + k].clone()),
                );
                builder.assert_zero(
                    hold_sel.clone() * (next[col_off + k].clone() - local[col_off + k].clone()),
                );
                builder.assert_zero(
                    to_lo_sel.clone() * (local[S_ST + k].clone() - local[col_off + k].clone()),
                );
            }
        }

        // 3. Per-sample public input bindings (distinct layer index, node index, 11 layer_parents, data, col, rep)
        for s in 0..KOALA_SDR_SAMPLES_PER_PROOF {
            let ps = SP_SAMPLE_BASE + s * SP_SAMPLE_STRIDE;
            let pvb = PV_SAMPLE_BASE + s * KOALA_SDR_SAMPLE_PV_STRIDE;

            // IDX_AND_LAYER_TO_LO: lane 0 == layer_idx, lane 1 == node_index, lanes 2..8 == 0
            builder.assert_zero(
                p[ps].clone() * (local[S_ST].clone() - p[SP_LAYER_CONST].clone()),
            );
            builder.assert_zero(p[ps].clone() * (local[S_ST + 1].clone() - pv[pvb].clone()));
            for k in 2..8 {
                builder.assert_zero(p[ps].clone() * local[S_ST + k].clone());
            }

            for l in 0..KOALA_SDR_LAYERS {
                let lp_sel = p[ps + 1 + l].clone();
                let pv_lp = pvb + 1 + l * 8;
                for k in 0..8 {
                    builder.assert_zero(
                        lp_sel.clone() * (local[S_ST + k].clone() - pv[pv_lp + k].clone()),
                    );
                }
            }

            let data_sel = p[ps + 1 + KOALA_SDR_LAYERS].clone();
            let col_sel = p[ps + 1 + KOALA_SDR_LAYERS + 1].clone();
            let rep_sel = p[ps + 1 + KOALA_SDR_LAYERS + 2].clone();
            let pv_data = pvb + 1 + KOALA_SDR_LAYERS * 8;
            let pv_col = pv_data + 8;
            let pv_rep = pv_col + 8;
            for k in 0..8 {
                builder.assert_zero(
                    data_sel.clone() * (local[S_ST + k].clone() - pv[pv_data + k].clone()),
                );
                builder.assert_zero(
                    col_sel.clone() * (local[S_ST + k].clone() - pv[pv_col + k].clone()),
                );
                builder.assert_zero(
                    rep_sel.clone() * (local[S_ST + k].clone() - pv[pv_rep + k].clone()),
                );
            }
        }
    }
}

struct CachedKoalaSdrPreprocessed {
    verify_cfg: LeafCfg,
    prover_data: PreprocessedProverData<LeafCfg>,
    verifier_key: PreprocessedVerifierKey<LeafCfg>,
    verifier_id: [u8; 32],
}

static KOALA_SDR_PREPROCESSED: OnceLock<CachedKoalaSdrPreprocessed> = OnceLock::new();
static KOALA_SDR_PREPROCESSED_V16: OnceLock<CachedKoalaSdrPreprocessed> = OnceLock::new();

fn build_koala_sdr_preprocessed(protocol_version: u32) -> CachedKoalaSdrPreprocessed {
    let (cfg, _, _, _) = make_standalone_stark_config_for_protocol([0u8; 32], protocol_version);
    let air = KoalaSdrSealAir;
    let (prover_data, verifier_key) = setup_preprocessed(&cfg, &air, KOALA_SDR_LOG_ROWS)
        .expect("KoalaSdrSealAir preprocessed setup")
        .expect("KoalaSdrSealAir has preprocessed columns");

    let num_queries = if protocol_version >= 17 {
        LEAF_NUM_QUERIES
    } else {
        LEAF_NUM_QUERIES_V16
    };
    let mut hasher = Sha3_256::new();
    hasher.update(b"fort:v087:verifier:koala-sdr-seal:v3:");
    hasher.update(&(KOALA_SDR_LAYERS as u32).to_le_bytes());
    hasher.update(&(KOALA_SDR_DRG_PARENTS as u32).to_le_bytes());
    hasher.update(&(KOALA_SDR_EXP_PARENTS as u32).to_le_bytes());
    hasher.update(&(KOALA_SDR_SAMPLES_PER_PROOF as u32).to_le_bytes());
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

    CachedKoalaSdrPreprocessed {
        verify_cfg: cfg,
        prover_data,
        verifier_key,
        verifier_id,
    }
}

fn koala_sdr_preprocessed_for_protocol(protocol_version: u32) -> &'static CachedKoalaSdrPreprocessed {
    if protocol_version >= 17 {
        KOALA_SDR_PREPROCESSED.get_or_init(|| build_koala_sdr_preprocessed(17))
    } else {
        KOALA_SDR_PREPROCESSED_V16.get_or_init(|| build_koala_sdr_preprocessed(16))
    }
}

/// Returns the deterministic 32-byte verifier ID for 11-layer Stacked DRG + Expander `FTSEAL03`.
pub fn koala_sdr_seal_verifier_id() -> [u8; 32] {
    koala_sdr_seal_verifier_id_for_protocol(17)
}

/// Protocol-version-aware verifier ID for `FTSEAL03` (`G2.1`: `< 17` pins `q = 52`, `>= 17` pins `q = 54`).
pub fn koala_sdr_seal_verifier_id_for_protocol(protocol_version: u32) -> [u8; 32] {
    koala_sdr_preprocessed_for_protocol(protocol_version).verifier_id
}

pub fn encode_koala_sdr_seal_proof(proof: &LeafProof) -> Result<Vec<u8>, String> {
    let body = postcard::to_allocvec(proof)
        .map_err(|e| format!("encode koala SDR seal proof: {e}"))?;
    let total = KOALA_SDR_PROOF_MAGIC
        .len()
        .checked_add(body.len())
        .ok_or_else(|| "SDR seal proof length overflow".to_string())?;
    if total > MAX_KOALA_SDR_SEAL_PROOF_BYTES {
        return Err(format!(
            "koala SDR seal proof size {total} exceeds MAX_KOALA_SDR_SEAL_PROOF_BYTES"
        ));
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(KOALA_SDR_PROOF_MAGIC);
    out.extend_from_slice(&body);
    Ok(out)
}

pub fn decode_koala_sdr_seal_proof(bytes: &[u8]) -> Result<LeafProof, String> {
    if bytes.len() <= KOALA_SDR_PROOF_MAGIC.len() || bytes.len() > MAX_KOALA_SDR_SEAL_PROOF_BYTES {
        return Err(format!("invalid koala SDR seal proof length {}", bytes.len()));
    }
    let body = bytes
        .strip_prefix(KOALA_SDR_PROOF_MAGIC)
        .ok_or_else(|| "wrong koala SDR seal proof magic (expected FTSEAL03)".to_string())?;
    let proof: LeafProof = postcard::from_bytes(body)
        .map_err(|e| format!("decode koala SDR seal proof: {e}"))?;
    let canonical = postcard::to_allocvec(&proof)
        .map_err(|e| format!("re-encode koala SDR seal proof: {e}"))?;
    if canonical != body {
        return Err("non-canonical koala SDR seal proof encoding".into());
    }
    Ok(proof)
}

/// Proves one 4-sample 11-layer Stacked DRG + Expander `FTSEAL03` STARK chunk.
pub fn prove_koala_sdr_seal(
    pub_in: &KoalaSdrPublicInputs,
    zk_seed: [u8; 32],
) -> Result<Vec<u8>, String> {
    prove_koala_sdr_seal_for_protocol(pub_in, zk_seed, 17)
}

/// Protocol-version-aware `FTSEAL03` STARK prover (`G2.1`: `< 17` uses `q = 52`, `>= 17` uses `q = 54`).
pub fn prove_koala_sdr_seal_for_protocol(
    pub_in: &KoalaSdrPublicInputs,
    mut zk_seed: [u8; 32],
    protocol_version: u32,
) -> Result<Vec<u8>, String> {
    if zk_seed == [0u8; 32] {
        return Err("zk_seed must be non-zero random entropy".into());
    }
    let seed = zeroize::Zeroizing::new(zk_seed);
    zk_seed.zeroize();
    let verified = verify_koala_sdr_seal_openings(pub_in)?;
    let trace = build_koala_sdr_seal_main_trace(pub_in, &verified)?;
    let pvs = pub_in.to_felts(&verified)?;
    let (cfg, _, _, _) = make_standalone_stark_config_for_protocol(*seed, protocol_version);
    drop(seed);
    let prep = koala_sdr_preprocessed_for_protocol(protocol_version);
    let proof = prove_with_preprocessed(
        &cfg,
        &KoalaSdrSealAir,
        trace,
        &pvs,
        Some(&prep.prover_data),
    )
    .map_err(|e| format!("KoalaSdrSealAir prove failed: {e:?}"))?;
    encode_koala_sdr_seal_proof(&proof)
}

/// Verifies one 4-sample 11-layer Stacked DRG + Expander `FTSEAL03` STARK chunk and all
/// `4 × (6 + 8 + 3) = 68` Merkle inclusion proofs.
pub fn verify_koala_sdr_seal(
    proof_bytes: &[u8],
    pub_in: &KoalaSdrPublicInputs,
) -> Result<(), String> {
    verify_koala_sdr_seal_for_protocol(proof_bytes, pub_in, 17)
}

/// Protocol-version-aware `FTSEAL03` STARK chunk verifier (`G2.1`: `< 17` enforces `q = 52`, `>= 17` enforces `q = 54`).
pub fn verify_koala_sdr_seal_for_protocol(
    proof_bytes: &[u8],
    pub_in: &KoalaSdrPublicInputs,
    protocol_version: u32,
) -> Result<(), String> {
    let verified = verify_koala_sdr_seal_openings(pub_in)?;
    let proof = decode_koala_sdr_seal_proof(proof_bytes)?;
    let pvs = pub_in.to_felts(&verified)?;
    let prep = koala_sdr_preprocessed_for_protocol(protocol_version);
    verify_with_preprocessed(
        &prep.verify_cfg,
        &KoalaSdrSealAir,
        &proof,
        &pvs,
        Some(&prep.verifier_key),
    )
    .map_err(|e| format!("KoalaSdrSealAir verification failed: {e:?}"))
}

/// Derives `count` deterministic, pairwise-distinct non-zero challenge node indices in
/// `1..2^sector_depth` from `stage_seed` per `FIP-106` §3.2 (`SHAKE256("fort:porep:indices:v2:" || stage_seed)`),
/// preventing provers from cherry-picking challenged positions (`STORAGE-001`).
pub fn derive_koala_sdr_challenge_indices(
    stage_seed: &[u8; 32],
    sector_depth: usize,
    count: usize,
) -> Result<Vec<u32>, String> {
    if !(MIN_KOALA_SDR_MERKLE_DEPTH..=MAX_KOALA_STORAGE_MERKLE_DEPTH).contains(&sector_depth) {
        return Err(format!(
            "STORAGE-001: invalid SDR sector_depth {sector_depth} (expected {MIN_KOALA_SDR_MERKLE_DEPTH}..={MAX_KOALA_STORAGE_MERKLE_DEPTH})"
        ));
    }
    let max_nonzero = (1u64 << sector_depth) - 1;
    if count == 0 || (count as u64) > max_nonzero {
        return Err(format!(
            "STORAGE-001: requested {count} distinct SDR challenge indices exceeds non-zero nodes {max_nonzero} for depth {sector_depth}"
        ));
    }
    let mask = ((1u64 << sector_depth) - 1) as u32;
    let max_draws = count.saturating_mul(32).max(4096);

    let mut hasher = Shake256::default();
    sha3::digest::Update::update(&mut hasher, b"fort:porep:indices:v2:");
    sha3::digest::Update::update(&mut hasher, stage_seed);
    let mut reader = hasher.finalize_xof();

    let mut out = Vec::with_capacity(count);
    let mut seen = HashSet::with_capacity(count);
    let mut word = [0u8; 4];
    for _ in 0..max_draws {
        reader.read(&mut word);
        let idx = u32::from_le_bytes(word) & mask;
        if idx != 0 && seen.insert(idx) {
            out.push(idx);
            if out.len() == count {
                return Ok(out);
            }
        }
    }
    Err(format!(
        "STORAGE-001: SDR challenge index derivation exceeded max draws ({max_draws}) before reaching {count} distinct indices"
    ))
}

/// Verifies a full `FIP-106` PoRep admission batch (`>= KOALA_SDR_MIN_ADMISSION_SAMPLES = 176`
/// pairwise-distinct challenge samples across consistent `FTSEAL03` chunks, `STORAGE-001`),
/// enforcing uniform `sector_depth >= min_sector_depth` across all chunks AND verifying every
/// chunk's `indices` match the deterministic `FIP-106` §3.2 `stage_seed` derivation.
pub fn verify_koala_sdr_seal_batch_with_min_depth(
    batch: &KoalaSdrBatchProof,
    min_samples: usize,
    min_sector_depth: usize,
) -> Result<(), String> {
    verify_koala_sdr_seal_batch_with_min_depth_for_protocol(
        batch,
        min_samples,
        min_sector_depth,
        17,
    )
}

/// Protocol-version-aware `verify_koala_sdr_seal_batch_with_min_depth` (`G2.1`).
pub fn verify_koala_sdr_seal_batch_with_min_depth_for_protocol(
    batch: &KoalaSdrBatchProof,
    min_samples: usize,
    min_sector_depth: usize,
    protocol_version: u32,
) -> Result<(), String> {
    let required = min_samples.max(KOALA_SDR_MIN_ADMISSION_SAMPLES);
    let min_depth = min_sector_depth.max(MIN_KOALA_SDR_MERKLE_DEPTH);
    if min_depth > MAX_KOALA_STORAGE_MERKLE_DEPTH {
        return Err(format!(
            "STORAGE-001: min_sector_depth {min_depth} exceeds MAX_KOALA_STORAGE_MERKLE_DEPTH {MAX_KOALA_STORAGE_MERKLE_DEPTH}"
        ));
    }
    let expected_chunks = required.div_ceil(KOALA_SDR_SAMPLES_PER_PROOF);
    if batch.chunks.len() != expected_chunks {
        return Err(format!(
            "ZK-004: SDR batch chunk count {} != exact expected {expected_chunks} for {required} samples",
            batch.chunks.len()
        ));
    }
    let total_samples = batch
        .chunks
        .len()
        .checked_mul(KOALA_SDR_SAMPLES_PER_PROOF)
        .ok_or_else(|| "SDR batch sample count overflow".to_string())?;
    if total_samples < required {
        return Err(format!(
            "STORAGE-001: SDR batch has only {total_samples} samples, minimum required is {required}"
        ));
    }
    let first = &batch.chunks[0].0;
    let uniform_depth = first.openings[0].col_merkle_proof.siblings.len();
    if uniform_depth < min_depth || uniform_depth > MAX_KOALA_STORAGE_MERKLE_DEPTH {
        return Err(format!(
            "STORAGE-001: SDR batch sector_depth {uniform_depth} out of allowed bounds {min_depth}..={MAX_KOALA_STORAGE_MERKLE_DEPTH}"
        ));
    }
    let mut actual_indices = Vec::with_capacity(total_samples);
    let mut seen_indices = HashSet::with_capacity(total_samples);
    for (ci, (pi, _)) in batch.chunks.iter().enumerate() {
        if pi.stage != first.stage
            || pi.profile != first.profile
            || pi.pc_id != first.pc_id
            || pi.ticket != first.ticket
            || pi.replica_id != first.replica_id
            || pi.comm_d != first.comm_d
            || pi.comm_c != first.comm_c
            || pi.comm_r != first.comm_r
            || pi.stage_seed != first.stage_seed
            || pi.beacon != first.beacon
            || pi.precommit_height != first.precommit_height
            || pi.challenge_height != first.challenge_height
        {
            return Err(format!(
                "SDR batch chunk {ci} header fields do not match chunk 0"
            ));
        }
        for (s, op) in pi.openings.iter().enumerate() {
            if op.col_merkle_proof.siblings.len() != uniform_depth
                || op.replica_merkle_proof.siblings.len() != uniform_depth
                || op.data_merkle_proof.siblings.len() != uniform_depth
            {
                return Err(format!(
                    "STORAGE-001: SDR batch chunk {ci} sample {s} sector_depth mismatch (expected uniform depth {uniform_depth})"
                ));
            }
        }
        for &idx in &pi.indices {
            if !seen_indices.insert(idx) {
                return Err(format!(
                    "SDR batch duplicate challenged index {idx} across chunks"
                ));
            }
            actual_indices.push(idx);
        }
    }
    let expected_indices =
        derive_koala_sdr_challenge_indices(&first.stage_seed, uniform_depth, total_samples)?;
    if actual_indices != expected_indices {
        return Err(
            "STORAGE-001: SDR batch challenged indices do not match deterministic FIP-106 stage_seed derivation"
                .into(),
        );
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        use rayon::prelude::*;
        batch
            .chunks
            .par_iter()
            .enumerate()
            .try_for_each(|(ci, (pi, pf))| {
                verify_koala_sdr_seal_for_protocol(pf, pi, protocol_version)
                    .map_err(|e| format!("SDR batch chunk {ci} failed verification: {e}"))
            })?;
    }
    #[cfg(target_arch = "wasm32")]
    {
        for (ci, (pi, pf)) in batch.chunks.iter().enumerate() {
            verify_koala_sdr_seal_for_protocol(pf, pi, protocol_version)
                .map_err(|e| format!("SDR batch chunk {ci} failed verification: {e}"))?;
        }
    }
    Ok(())
}

/// Verifies a full `FIP-106` PoRep admission batch (`>= KOALA_SDR_MIN_ADMISSION_SAMPLES = 176`
/// pairwise-distinct `stage_seed`-derived challenge samples across uniform-depth `FTSEAL03` chunks, `STORAGE-001`).
pub fn verify_koala_sdr_seal_batch(
    batch: &KoalaSdrBatchProof,
    min_samples: usize,
) -> Result<(), String> {
    verify_koala_sdr_seal_batch_for_protocol(batch, min_samples, 17)
}

/// Protocol-version-aware `verify_koala_sdr_seal_batch` (`G2.1`).
pub fn verify_koala_sdr_seal_batch_for_protocol(
    batch: &KoalaSdrBatchProof,
    min_samples: usize,
    protocol_version: u32,
) -> Result<(), String> {
    verify_koala_sdr_seal_batch_with_min_depth_for_protocol(
        batch,
        min_samples,
        MIN_KOALA_SDR_MERKLE_DEPTH,
        protocol_version,
    )
}

/// Complete sealed small/test SDR sector artifacts produced by [`seal_koala_sdr_sector`].
#[derive(Debug, Clone)]
pub struct SealedKoalaSdrSector {
    pub depth: usize,
    pub replica_id: [u8; 32],
    pub comm_d: [u8; 32],
    pub comm_c: [u8; 32],
    pub comm_r: [u8; 32],
    pub data_leaves: Vec<[u8; 32]>,
    pub columns: Vec<[[u8; 32]; KOALA_SDR_LAYERS]>,
    pub col_leaves: Vec<[u8; 32]>,
    pub rep_leaves: Vec<[u8; 32]>,
    tree_d: Vec<Vec<[u8; 32]>>,
    tree_c: Vec<Vec<[u8; 32]>>,
    tree_r: Vec<Vec<[u8; 32]>>,
}

fn build_koala_merkle_tree(leaves: &[[u8; 32]]) -> Result<Vec<Vec<[u8; 32]>>, String> {
    if leaves.len() < 2 || !leaves.len().is_power_of_two() {
        return Err("Merkle tree leaf count must be a power of two >= 2".into());
    }
    let mut levels = vec![leaves.to_vec()];
    while levels.last().unwrap().len() > 1 {
        let prev = levels.last().unwrap();
        let mut next = Vec::with_capacity(prev.len() / 2);
        for pair in prev.chunks_exact(2) {
            let l = bytes32_to_koala_strict(&pair[0])?;
            let r = bytes32_to_koala_strict(&pair[1])?;
            next.push(koala_digest_to_bytes32(&p2_merkle(l, r)));
        }
        levels.push(next);
    }
    Ok(levels)
}

fn extract_koala_merkle_proof(levels: &[Vec<[u8; 32]>], idx: u32) -> KoalaStorageMerkleProof {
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

/// Seals a complete `2^depth`-node 11-layer Stacked DRG + Expander sector (useful for tests
/// and small-sector integration fixtures).
pub fn seal_koala_sdr_sector(
    replica_id: [u8; 32],
    data_leaves: Vec<[u8; 32]>,
) -> Result<SealedKoalaSdrSector, String> {
    let n = data_leaves.len();
    if n < (1 << MIN_KOALA_SDR_MERKLE_DEPTH) || !n.is_power_of_two() {
        return Err("sector node count must be a power of two >= 4".into());
    }
    let depth = n.trailing_zeros() as usize;
    if depth > MAX_KOALA_STORAGE_MERKLE_DEPTH {
        return Err(format!("sector depth {depth} exceeds {MAX_KOALA_STORAGE_MERKLE_DEPTH}"));
    }
    let rid = bytes32_to_koala_hashed(&replica_id);
    let mut data_digests = Vec::with_capacity(n);
    for d in &data_leaves {
        data_digests.push(bytes32_to_koala_strict(d)?);
    }

    // Layer-by-layer sequential sealing across all 11 layers.
    let mut layers_grid: Vec<Vec<KoalaDigest>> = vec![vec![[F::ZERO; 8]; n]; KOALA_SDR_LAYERS];
    for l in 0..KOALA_SDR_LAYERS {
        // Node 0 genesis label for layer l (no DRG predecessors; depends on replica_id, layer, and if l>0 expander parents).
        let tag0 = sdr_layer_node_digest(l, 0);
        let lp0 = if l == 0 {
            p2_sponge(DOM_SEAL_PARENTS_V3, &[tag0])
        } else {
            let exp0 = expected_koala_sdr_expander_parents(0, depth, &KOALA_SDR_GRAPH_SEED)?;
            let mut blocks = Vec::with_capacity(1 + KOALA_SDR_EXP_PARENTS);
            blocks.push(tag0);
            for &e_idx in &exp0 {
                blocks.push(layers_grid[l - 1][e_idx as usize]);
            }
            p2_sponge(DOM_SEAL_PARENTS_V3, &blocks)
        };
        layers_grid[l][0] = compute_koala_sdr_layer_label(&rid, l, 0, &lp0)?;

        for i in 1..n {
            let idx = i as u32;
            let drg_idx = expected_koala_sdr_drg_parents(idx, &KOALA_SDR_GRAPH_SEED)?;
            let drg_l: [KoalaDigest; KOALA_SDR_DRG_PARENTS] =
                std::array::from_fn(|p| layers_grid[l][drg_idx[p] as usize]);
            let lp = if l == 0 {
                compute_koala_sdr_layer_parents_digest(0, idx, &drg_l, None)?
            } else {
                let exp_idx =
                    expected_koala_sdr_expander_parents(idx, depth, &KOALA_SDR_GRAPH_SEED)?;
                let exp_prev: [KoalaDigest; KOALA_SDR_EXP_PARENTS] =
                    std::array::from_fn(|e| layers_grid[l - 1][exp_idx[e] as usize]);
                compute_koala_sdr_layer_parents_digest(l, idx, &drg_l, Some(&exp_prev))?
            };
            layers_grid[l][i] = compute_koala_sdr_layer_label(&rid, l, idx, &lp)?;
        }
    }

    let mut columns = Vec::with_capacity(n);
    let mut col_leaves = Vec::with_capacity(n);
    let mut rep_leaves = Vec::with_capacity(n);
    for i in 0..n {
        let col_digs: [KoalaDigest; KOALA_SDR_LAYERS] = std::array::from_fn(|l| layers_grid[l][i]);
        let col_bytes: [[u8; 32]; KOALA_SDR_LAYERS] =
            std::array::from_fn(|l| koala_digest_to_bytes32(&col_digs[l]));
        let cl = koala_digest_to_bytes32(&compute_koala_sdr_column_leaf(&col_digs));
        let rl = koala_digest_to_bytes32(&compute_koala_sdr_replica_leaf(
            &data_digests[i],
            &col_digs[KOALA_SDR_LAYERS - 1],
        ));
        columns.push(col_bytes);
        col_leaves.push(cl);
        rep_leaves.push(rl);
    }

    let tree_d = build_koala_merkle_tree(&data_leaves)?;
    let tree_c = build_koala_merkle_tree(&col_leaves)?;
    let tree_r = build_koala_merkle_tree(&rep_leaves)?;
    let comm_d = *tree_d.last().unwrap().first().unwrap();
    let comm_c = *tree_c.last().unwrap().first().unwrap();
    let comm_r = *tree_r.last().unwrap().first().unwrap();

    Ok(SealedKoalaSdrSector {
        depth,
        replica_id,
        comm_d,
        comm_c,
        comm_r,
        data_leaves,
        columns,
        col_leaves,
        rep_leaves,
        tree_d,
        tree_c,
        tree_r,
    })
}

impl SealedKoalaSdrSector {
    /// Extracts a complete 11-layer Stacked DRG + Expander opening for node `index >= 1`.
    pub fn opening_for(&self, index: u32) -> Result<KoalaSdrSampleOpening, String> {
        let drg_parent_indices = expected_koala_sdr_drg_parents(index, &KOALA_SDR_GRAPH_SEED)?;
        let expander_parent_indices =
            expected_koala_sdr_expander_parents(index, self.depth, &KOALA_SDR_GRAPH_SEED)?;
        let drg_parent_columns =
            std::array::from_fn(|p| self.columns[drg_parent_indices[p] as usize]);
        let expander_parent_columns =
            std::array::from_fn(|e| self.columns[expander_parent_indices[e] as usize]);
        let drg_parent_merkle_proofs =
            std::array::from_fn(|p| extract_koala_merkle_proof(&self.tree_c, drg_parent_indices[p]));
        let expander_parent_merkle_proofs = std::array::from_fn(|e| {
            extract_koala_merkle_proof(&self.tree_c, expander_parent_indices[e])
        });
        let idx = index as usize;
        Ok(KoalaSdrSampleOpening {
            index,
            drg_parent_indices,
            expander_parent_indices,
            drg_parent_columns,
            expander_parent_columns,
            drg_parent_merkle_proofs,
            expander_parent_merkle_proofs,
            data_digest: self.data_leaves[idx],
            col_leaf: self.col_leaves[idx],
            replica_leaf: self.rep_leaves[idx],
            col_merkle_proof: extract_koala_merkle_proof(&self.tree_c, index),
            replica_merkle_proof: extract_koala_merkle_proof(&self.tree_r, index),
            data_merkle_proof: extract_koala_merkle_proof(&self.tree_d, index),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "legacy-ftseal02")]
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

    #[cfg(feature = "legacy-ftseal02")]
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
    fn storage001_sdr_11layer_drg_expander_proves_verifies_and_rejects_1d_or_star_graph() {
        // 1. Seal a genuine 11-layer Stacked DRG (D=6) + Expander (D=8) depth-6 (64-node) sector.
        let depth = 6usize;
        let n = 1usize << depth;
        let replica_id = [0x42u8; 32];
        let data_leaves: Vec<[u8; 32]> = (0..n)
            .map(|i| {
                let mut raw = [0u8; 32];
                raw[0..4].copy_from_slice(&(i as u32).to_le_bytes());
                koala_digest_to_bytes32(&bytes32_to_koala_hashed(&raw))
            })
            .collect();
        let sector = seal_koala_sdr_sector(replica_id, data_leaves).expect("seal 11-layer SDR");

        // 0. Verify the 4-round Feistel expander parent function is an exact bijection on 0..64 for every edge 0..8.
        for edge in 0..KOALA_SDR_EXP_PARENTS {
            let mut seen = [false; 64];
            for idx in 0..64u32 {
                let exps = expected_koala_sdr_expander_parents(idx, depth, &KOALA_SDR_GRAPH_SEED)
                    .expect("expander parents");
                let dst = exps[edge] as usize;
                assert!(!seen[dst], "Feistel expander edge {edge} collided at dst={dst}");
                seen[dst] = true;
            }
            assert!(seen.iter().all(|&b| b));
        }

        let indices = [5u32, 19, 37, 61];
        let openings: [KoalaSdrSampleOpening; KOALA_SDR_SAMPLES_PER_PROOF] =
            std::array::from_fn(|s| sector.opening_for(indices[s]).unwrap());

        let pub_in = KoalaSdrPublicInputs {
            stage: 1,
            profile: [0x01; 32],
            pc_id: [0x02; 32],
            ticket: [0x03; 32],
            replica_id,
            comm_d: sector.comm_d,
            comm_c: sector.comm_c,
            comm_r: sector.comm_r,
            stage_seed: [0x04; 32],
            beacon: [0x05; 32],
            precommit_height: 100,
            challenge_height: 110,
            indices,
            openings,
        };

        let proof = prove_koala_sdr_seal(&pub_in, [0x77; 32]).expect("prove FTSEAL03");
        assert!(proof.starts_with(KOALA_SDR_PROOF_MAGIC));
        verify_koala_sdr_seal(&proof, &pub_in).expect("verify FTSEAL03");

        // 2. Tampering beacon MUST fail Fiat-Shamir verification.
        let mut bad_beacon = pub_in.clone();
        bad_beacon.beacon[0] ^= 1;
        assert!(verify_koala_sdr_seal(&proof, &bad_beacon).is_err());

        // 3. Star-graph collapse (all DRG parents set to 0) MUST fail opening verification!
        let mut star_graph = pub_in.clone();
        star_graph.openings[0].drg_parent_indices = [0; KOALA_SDR_DRG_PARENTS];
        assert!(verify_koala_sdr_seal_openings(&star_graph).is_err());

        // 4. 1D-chain collapse (all DRG parents set to index - 1) MUST fail opening verification!
        let mut chain_1d = pub_in.clone();
        chain_1d.openings[2].drg_parent_indices = [36; KOALA_SDR_DRG_PARENTS];
        assert!(verify_koala_sdr_seal_openings(&chain_1d).is_err());

        // 5. Forged expander parent index MUST fail opening verification!
        let mut bad_exp = pub_in.clone();
        bad_exp.openings[1].expander_parent_indices[0] ^= 1;
        assert!(verify_koala_sdr_seal_openings(&bad_exp).is_err());

        // 6. Tampered intermediate layer label inside a DRG parent column MUST fail Merkle check!
        let mut bad_layer = pub_in.clone();
        bad_layer.openings[0].drg_parent_columns[2][5][0] ^= 1;
        assert!(verify_koala_sdr_seal_openings(&bad_layer).is_err());

        // 7. Batch verification enforces >= 176 distinct samples, uniform sector_depth >= min_depth,
        //    AND exact deterministic FIP-106 §3.2 `stage_seed` challenge-index derivation!
        let too_small_batch = KoalaSdrBatchProof {
            chunks: vec![(pub_in.clone(), proof.clone())],
        };
        assert!(verify_koala_sdr_seal_batch(&too_small_batch, KOALA_SDR_MIN_ADMISSION_SAMPLES)
            .unwrap_err()
            .contains("ZK-004"));

        // 7b. Deterministic challenge derivation for depth=8 (256 nodes) produces 176 distinct non-zero indices.
        let derived_176 =
            derive_koala_sdr_challenge_indices(&pub_in.stage_seed, 8, KOALA_SDR_MIN_ADMISSION_SAMPLES)
                .expect("derive 176 indices at depth=8");
        assert_eq!(derived_176.len(), KOALA_SDR_MIN_ADMISSION_SAMPLES);
        assert!(derived_176.iter().all(|&x| (1..256).contains(&x)));
        assert_eq!(
            derived_176.iter().copied().collect::<HashSet<_>>().len(),
            KOALA_SDR_MIN_ADMISSION_SAMPLES
        );

        // 7c. Build a 44-chunk (176-sample) batch shell with depth=8 to test uniform depth &
        //     stage_seed challenge binding guards cleanly!
        let make_depth8_chunk = |idxs: [u32; KOALA_SDR_SAMPLES_PER_PROOF], d: usize| {
            let mut pi = pub_in.clone();
            pi.indices = idxs;
            for (s, op) in pi.openings.iter_mut().enumerate() {
                op.index = idxs[s];
                op.col_merkle_proof.siblings = vec![[0u8; 32]; d];
                op.replica_merkle_proof.siblings = vec![[0u8; 32]; d];
                op.data_merkle_proof.siblings = vec![[0u8; 32]; d];
            }
            (pi, Vec::new())
        };
        // Non-uniform sector_depth across chunks MUST fail closed!
        let mut mixed_depth_chunks: Vec<_> = derived_176
            .chunks_exact(KOALA_SDR_SAMPLES_PER_PROOF)
            .enumerate()
            .map(|(ci, sl)| {
                make_depth8_chunk([sl[0], sl[1], sl[2], sl[3]], if ci == 1 { 9 } else { 8 })
            })
            .collect();
        let err_depth = verify_koala_sdr_seal_batch(
            &KoalaSdrBatchProof {
                chunks: mixed_depth_chunks.clone(),
            },
            KOALA_SDR_MIN_ADMISSION_SAMPLES,
        )
        .unwrap_err();
        assert!(
            err_depth.contains("sector_depth mismatch"),
            "expected uniform sector_depth rejection, got: {err_depth}"
        );
        // Enforcing min_sector_depth > uniform_depth MUST fail closed!
        mixed_depth_chunks[1] = make_depth8_chunk(
            [derived_176[4], derived_176[5], derived_176[6], derived_176[7]],
            8,
        );
        let err_min_depth = verify_koala_sdr_seal_batch_with_min_depth(
            &KoalaSdrBatchProof {
                chunks: mixed_depth_chunks,
            },
            KOALA_SDR_MIN_ADMISSION_SAMPLES,
            10,
        )
        .unwrap_err();
        assert!(
            err_min_depth.contains("out of allowed bounds"),
            "expected min_sector_depth rejection, got: {err_min_depth}"
        );
        // Cherry-picked sequential indices (1..=176) not derived from `stage_seed` MUST fail closed!
        let cherry_picked: Vec<_> = (1u32..=176)
            .collect::<Vec<_>>()
            .chunks_exact(KOALA_SDR_SAMPLES_PER_PROOF)
            .map(|sl| make_depth8_chunk([sl[0], sl[1], sl[2], sl[3]], 8))
            .collect();
        let err_seed = verify_koala_sdr_seal_batch(
            &KoalaSdrBatchProof {
                chunks: cherry_picked,
            },
            KOALA_SDR_MIN_ADMISSION_SAMPLES,
        )
        .unwrap_err();
        assert!(
            err_seed.contains("stage_seed derivation"),
            "expected stage_seed index-binding rejection, got: {err_seed}"
        );

        // 8. Legacy 2-layer 1D FTSEAL02 fails closed by default!
        #[cfg(not(feature = "legacy-ftseal02"))]
        #[allow(deprecated)]
        {
            let legacy_openings: [KoalaStorageSealSampleOpening; KOALA_SEAL_SAMPLES] =
                std::array::from_fn(|s| KoalaStorageSealSampleOpening {
                    index: indices[s],
                    parent_index: indices[s] - 1,
                    parent_col_digest: [0u8; 32],
                    data_digest: [0u8; 32],
                    col_leaf: [0u8; 32],
                    replica_leaf: [0u8; 32],
                    col_merkle_proof: KoalaStorageMerkleProof {
                        leaf_index: indices[s],
                        siblings: vec![[0u8; 32]; depth],
                    },
                    replica_merkle_proof: KoalaStorageMerkleProof {
                        leaf_index: indices[s],
                        siblings: vec![[0u8; 32]; depth],
                    },
                    data_merkle_proof: KoalaStorageMerkleProof {
                        leaf_index: indices[s],
                        siblings: vec![[0u8; 32]; depth],
                    },
                    parent_merkle_proof: KoalaStorageMerkleProof {
                        leaf_index: indices[s] - 1,
                        siblings: vec![[0u8; 32]; depth],
                    },
                });
            let legacy_pi = KoalaStorageSealPublicInputs {
                stage: 1,
                profile: [0x01; 32],
                pc_id: [0x02; 32],
                ticket: [0x03; 32],
                replica_id,
                comm_d: sector.comm_d,
                comm_c: sector.comm_c,
                comm_r: sector.comm_r,
                stage_seed: [0x04; 32],
                beacon: [0x05; 32],
                precommit_height: 100,
                challenge_height: 110,
                indices,
                openings: legacy_openings,
            };
            assert!(verify_koala_storage_seal_openings(&legacy_pi)
                .unwrap_err()
                .contains("STORAGE-001"));
            assert!(prove_koala_storage_seal(&legacy_pi, [0x77; 32])
                .unwrap_err()
                .contains("STORAGE-001"));
            assert!(verify_koala_storage_seal(&proof, &legacy_pi)
                .unwrap_err()
                .contains("STORAGE-001"));
        }

        assert_ne!(koala_sdr_seal_verifier_id(), [0u8; 32]);
    }

    #[test]
    #[cfg(feature = "legacy-ftseal02")]
    #[allow(deprecated)]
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

    #[test]
    fn zk004_production_depth30_44_chunk_exact_count_and_size_bound() {
        let depth = 6usize;
        let replica_id = [0x42u8; 32];
        let mut data_leaves = Vec::with_capacity(1usize << depth);
        for i in 0..(1usize << depth) {
            let mut raw = [0u8; 32];
            raw[0..4].copy_from_slice(&(i as u32).to_le_bytes());
            data_leaves.push(koala_digest_to_bytes32(&bytes32_to_koala_hashed(&raw)));
        }
        let sector = seal_koala_sdr_sector(replica_id, data_leaves).unwrap();
        let indices = [3u32, 17, 41, 62];
        let openings: [KoalaSdrSampleOpening; KOALA_SDR_SAMPLES_PER_PROOF] =
            std::array::from_fn(|s| sector.opening_for(indices[s]).unwrap());
        let pub_in = KoalaSdrPublicInputs {
            stage: 1,
            profile: [0x01; 32],
            pc_id: [0x02; 32],
            ticket: [0x03; 32],
            replica_id,
            comm_d: sector.comm_d,
            comm_c: sector.comm_c,
            comm_r: sector.comm_r,
            stage_seed: [0x04; 32],
            beacon: [0x05; 32],
            precommit_height: 100,
            challenge_height: 110,
            indices,
            openings,
        };
        let single_proof = prove_koala_sdr_seal(&pub_in, [0x77; 32]).unwrap();
        let derived_176 = derive_koala_sdr_challenge_indices(
            &pub_in.stage_seed,
            30,
            KOALA_SDR_MIN_ADMISSION_SAMPLES,
        )
        .unwrap();
        let make_depth30_chunk = |idxs: [u32; KOALA_SDR_SAMPLES_PER_PROOF]| {
            let mut pi = pub_in.clone();
            pi.indices = idxs;
            for (s, op) in pi.openings.iter_mut().enumerate() {
                op.index = idxs[s];
                op.col_merkle_proof.siblings = vec![[0xAAu8; 32]; 30];
                op.replica_merkle_proof.siblings = vec![[0xBBu8; 32]; 30];
                op.data_merkle_proof.siblings = vec![[0xCCu8; 32]; 30];
                // `ZK-001`: Include all 14 DRG (6) + expander (8) depth-30 parent Merkle proofs
                // per sample so measured wire size reflects canonical 32 GiB PoRep proofs!
                for mp in &mut op.drg_parent_merkle_proofs {
                    mp.siblings = vec![[0xDDu8; 32]; 30];
                }
                for mp in &mut op.expander_parent_merkle_proofs {
                    mp.siblings = vec![[0xEEu8; 32]; 30];
                }
            }
            (pi, single_proof.clone())
        };
        let chunks_44: Vec<_> = derived_176
            .chunks_exact(KOALA_SDR_SAMPLES_PER_PROOF)
            .map(|sl| make_depth30_chunk([sl[0], sl[1], sl[2], sl[3]]))
            .collect();
        assert_eq!(chunks_44.len(), 44);

        // Enforce exact chunk count == 44 (45 chunks MUST fail).
        let mut chunks_45 = chunks_44.clone();
        chunks_45.push(make_depth30_chunk([1, 2, 3, 4]));
        let err_45 = verify_koala_sdr_seal_batch(
            &KoalaSdrBatchProof { chunks: chunks_45 },
            KOALA_SDR_MIN_ADMISSION_SAMPLES,
        )
        .unwrap_err();
        assert!(
            err_45.contains("ZK-004") && err_45.contains("45 != exact expected 44"),
            "expected exact 44-chunk enforcement, got: {err_45}"
        );

        let batch = KoalaSdrBatchProof { chunks: chunks_44 };
        let encoded_len = postcard::to_allocvec(&batch).unwrap().len();
        eprintln!(
            "ZK-004 depth=30 measurement: single_proof={} B, 44-chunk postcard_bytes={} B ({:.2} MiB)",
            single_proof.len(),
            encoded_len,
            encoded_len as f64 / (1024.0 * 1024.0)
        );
    }

    #[test]
    fn g2_1_sdr_seal_v16_vs_v17_protocol_isolation() {
        let depth = 6usize;
        let replica_id = [0x11; 32];
        let mut data_leaves = Vec::with_capacity(1usize << depth);
        for i in 0..(1usize << depth) {
            let mut raw = [0u8; 32];
            raw[0..4].copy_from_slice(&(i as u32).to_le_bytes());
            data_leaves.push(koala_digest_to_bytes32(&bytes32_to_koala_hashed(&raw)));
        }
        let sector = seal_koala_sdr_sector(replica_id, data_leaves).unwrap();
        let indices = [3u32, 17, 41, 62];
        let openings: [KoalaSdrSampleOpening; KOALA_SDR_SAMPLES_PER_PROOF] =
            std::array::from_fn(|s| sector.opening_for(indices[s]).unwrap());
        let pub_in = KoalaSdrPublicInputs {
            stage: 1,
            profile: [0x22; 32],
            pc_id: [0x33; 32],
            ticket: [0x44; 32],
            replica_id,
            comm_d: sector.comm_d,
            comm_c: sector.comm_c,
            comm_r: sector.comm_r,
            stage_seed: [0x55; 32],
            beacon: [0x66; 32],
            precommit_height: 1,
            challenge_height: 2,
            indices,
            openings,
        };
        assert_ne!(
            koala_sdr_seal_verifier_id_for_protocol(16),
            koala_sdr_seal_verifier_id_for_protocol(17)
        );
        let pf16 = prove_koala_sdr_seal_for_protocol(&pub_in, [0x81; 32], 16).unwrap();
        verify_koala_sdr_seal_for_protocol(&pf16, &pub_in, 16)
            .expect("V16 SDR seal proof must verify under protocol=16");
        assert!(
            verify_koala_sdr_seal_for_protocol(&pf16, &pub_in, 17).is_err(),
            "V16 q=52 SDR proof MUST fail under protocol=17"
        );
        let pf17 = prove_koala_sdr_seal_for_protocol(&pub_in, [0x82; 32], 17).unwrap();
        verify_koala_sdr_seal_for_protocol(&pf17, &pub_in, 17)
            .expect("V17 SDR seal proof must verify under protocol=17");
        assert!(
            verify_koala_sdr_seal_for_protocol(&pf17, &pub_in, 16).is_err(),
            "V17 q=54 SDR proof MUST fail under protocol=16"
        );
    }
}
