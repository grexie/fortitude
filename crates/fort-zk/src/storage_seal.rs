//! Dedicated Winterfell 0.13 FRI ZK-STARK AIR (`StorageSealAir`) for FIP-106 v2
//! Proof-of-Replication (`PoRep`) admission screening and challenge verification (`[A08]`).
//!
//! Design properties aligned with FIP-106 §3.2 & §4:
//! - Separate AIR from wallet `ShieldedTxAir` (a wallet proof is never a storage proof).
//! - Pins an exact `AcceptableOptions::OptionSet(vec![storage_seal_proof_options()])` so
//!   any mismatched proof options are rejected even at equal conjectured security.
//! - Encodes EVERY 256-bit digest (`profile`, `pc_id`, `ticket`, `replica_id`, `comm_d`,
//!   `comm_c`, `comm_r`, `stage_seed`, `beacon`) as **eight little-endian 32-bit Goldilocks
//!   limbs** in `ToElements::to_elements()` — never reducing a 256-bit digest into one felt.
//! - Proves `STORAGE_SEAL_SAMPLES` (`4`) verifier-derived challenged indices (via
//!   `SHAKE256("fort:porep:indices:v2:" || stage_seed)`, 30-bit mask, discarding `0` and
//!   duplicates per FIP-106 §3.2):
//!   1. `label_0 = RpHash(CAP_SEAL_LABEL, replica_id_felt || index_felt)`
//!   2. `label_1 = RpHash(CAP_SEAL_LABEL, label_0 || parent_col_digest)`
//!   3. `col_leaf = RpHash(CAP_SEAL_COLUMN, label_0 || label_1)`
//!   4. `replica_leaf = RpHash(CAP_SEAL_ENCODE, data_node || label_1)`
//! - No wallet secrets, note openings, or spend keys enter the trace.

use crate::hash::{
    bytes32_to_felts_strict, concat_felt4, felts_to_bytes32, hash_bytes_to_felts,
    merkle_hash_felts, rp_hash_8, Felt4,
};
use winterfell::crypto::hashers::{Blake3_256, Rp64_256};
use winterfell::crypto::{DefaultRandomCoin, MerkleTree};
use winterfell::math::fields::f64::BaseElement;
use winterfell::math::{FieldElement, ToElements};
use winterfell::matrix::ColMatrix;
#[cfg(feature = "legacy-winterfell-porep")]
use winterfell::{AcceptableOptions, Proof};
use winterfell::{
    Air, AirContext, Assertion, AuxRandElements, BatchingMethod, CompositionPoly,
    CompositionPolyTrace, ConstraintCompositionCoefficients, DefaultConstraintCommitment,
    DefaultConstraintEvaluator, DefaultTraceLde, EvaluationFrame, FieldExtension,
    PartitionOptions, ProofOptions, Prover, StarkDomain, TraceInfo, TracePolyTable, TraceTable,
    TransitionConstraintDegree,
};

pub const STORAGE_SEAL_SAMPLES: usize = 4;
pub const SEAL_SLOTS_PER_SAMPLE: usize = 4;
pub const SEAL_TOTAL_SLOTS: usize = STORAGE_SEAL_SAMPLES * SEAL_SLOTS_PER_SAMPLE; // 16 slots
pub const SEAL_TRACE_LEN: usize = SEAL_TOTAL_SLOTS * 8; // 128 rows (exact Rescue-Prime 8 rows/slot)
pub const SEAL_TRACE_WIDTH: usize = 20; // 0..12 RP state, 12..16 latched label_0, 16..20 latched label_1

pub const CAP_SEAL_LABEL: u64 = 0x201;
pub const CAP_SEAL_COLUMN: u64 = 0x202;
pub const CAP_SEAL_ENCODE: u64 = 0x203;

/// Maximum serialized `StorageSealAir` proof size (bytes).
pub const MAX_STORAGE_SEAL_PROOF_BYTES: usize = 256 * 1024;

/// Maximum SHAKE256 32-bit words read when drawing `STORAGE_SEAL_SAMPLES` indices.
pub const MAX_SEAL_INDEX_DRAWS: usize = 256;

/// Trace column offsets.
const COL_HASH: usize = 0; // 0..12
const COL_L0: usize = 12; // 12..16: latched label_0 across slots 1 & 2 of each sample
const COL_L1: usize = 16; // 16..20: latched label_1 across slots 2 & 3 of each sample

/// Periodic column indices.
const P_ARK1: usize = 0; // 0..12 (period 8)
const P_ARK2: usize = 12; // 12..24 (period 8)
const P_HASH_ROUND: usize = 24; // period 128: 1 on rows r % 8 != 7
const P_SLOT_START: usize = 25; // period 128: 1 on rows r % 8 == 0
const P_CAP0: usize = 26; // period 128: slot capacity tag on row r % 8 == 0 (pre-masked)
const P_CARRY_L0: usize = 27; // period 128: 1 on end of slot 0 (carries cur[4..8] -> next[4..8] AND next COL_L0)
const P_L0_HOLD: usize = 28; // period 128: 1 on rows of slot 1 (holds COL_L0 into slot 2 start)
const P_L0_TO_LO: usize = 29; // period 128: 1 on start of slot 2 (binds hash[4..8] == COL_L0)
const P_CARRY_L1_HI: usize = 30; // period 128: 1 on end of slot 1 (carries cur[4..8] -> next[8..12] AND next COL_L1)
const P_L1_HOLD: usize = 31; // period 128: 1 on rows of slot 2 and slot 3 except slot-3 end
const P_L1_TO_HI: usize = 32; // period 128: 1 on start of slot 3 (binds hash[8..12] == COL_L1)

/// Maximum allowed Rescue-Prime Merkle depth for `StorageSealAir` openings (up to `2^30` nodes).
pub const MAX_STORAGE_MERKLE_DEPTH: usize = 30;

/// Pinned exact Winterfell `ProofOptions` for `StorageSealAir` (`OptionSet` per FIP-106 §4):
/// `num_queries = 36, blowup_factor = 8, grinding_factor = 16`
/// (`36 * 3 + 16 = 124`-bit conjectured / `70`-bit Johnson, well above Fortitude's 96-bit minimum).
pub fn storage_seal_proof_options() -> ProofOptions {
    ProofOptions::new(
        36, // num_queries
        8,  // blowup_factor (degree-7 Rescue-Prime transition)
        16, // grinding_factor
        FieldExtension::Quadratic,
        4,  // fri_folding_factor
        31, // fri_max_remainder_degree
        BatchingMethod::Linear,
        BatchingMethod::Linear,
    )
}

/// Converts a 32-byte digest into eight canonical little-endian 32-bit Goldilocks limbs (FIP-106 §4).
#[inline]
pub fn digest32_to_u32_limbs(d: &[u8; 32]) -> [BaseElement; 8] {
    std::array::from_fn(|i| {
        let w = u32::from_le_bytes([d[i * 4], d[i * 4 + 1], d[i * 4 + 2], d[i * 4 + 3]]);
        BaseElement::new(w as u64)
    })
}

/// Per-sample witness for `StorageSealAir` (holds private unsealed/parent data only during proving).
#[derive(Debug, Clone)]
pub struct StorageSealSampleWitness {
    pub index: u32,
    pub parent_col_digest: [u8; 32],
    pub data_node: [u8; 32],
}

/// Index-bound Rescue-Prime Merkle inclusion proof binding a leaf at `leaf_index` into a commitment root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageSealMerkleProof {
    /// Leaf position in the binary Merkle tree; bit `lvl` of `leaf_index` fixes left (`0`) vs right (`1`).
    pub leaf_index: u32,
    /// Sibling digests from leaf level (`0`) upward to the root (`depth - 1`).
    pub siblings: Vec<Felt4>,
}

/// Computes the Rescue-Prime binary Merkle root for `leaf` at `proof.leaf_index` using index-bound directions.
pub fn compute_storage_merkle_root(
    leaf: &Felt4,
    proof: &StorageSealMerkleProof,
) -> Result<[u8; 32], String> {
    let depth = proof.siblings.len();
    if depth == 0 || depth > MAX_STORAGE_MERKLE_DEPTH {
        return Err(format!(
            "invalid storage Merkle proof depth {depth} (expected 1..={MAX_STORAGE_MERKLE_DEPTH})"
        ));
    }
    if (proof.leaf_index as u64) >= (1u64 << depth) {
        return Err(format!(
            "storage Merkle leaf_index {} out of range for depth {depth}",
            proof.leaf_index
        ));
    }
    let mut cur = *leaf;
    for (lvl, sib) in proof.siblings.iter().enumerate() {
        let is_right = ((proof.leaf_index as u64) >> lvl) & 1 == 1;
        cur = if is_right {
            merkle_hash_felts(sib, &cur)
        } else {
            merkle_hash_felts(&cur, sib)
        };
    }
    Ok(felts_to_bytes32(&cur))
}

/// Verifies an index-bound Rescue-Prime Merkle inclusion proof against `expected_root`.
pub fn verify_storage_merkle_proof(
    leaf: &Felt4,
    proof: &StorageSealMerkleProof,
    expected_root: &[u8; 32],
) -> Result<(), String> {
    let root = compute_storage_merkle_root(leaf, proof)?;
    if &root != expected_root {
        return Err("storage Merkle inclusion root mismatch".into());
    }
    Ok(())
}

/// Public outputs and Merkle inclusion proofs verified for each challenged index inside `StorageSealAir`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageSealSampleOpening {
    pub index: u32,
    /// DRG parent node index strictly `< index`.
    pub parent_index: u32,
    /// Committed parent column digest bound inside the AIR and into `comm_c` via `parent_merkle_proof`.
    pub parent_col_digest: [u8; 32],
    /// Committed unsealed data node bound inside the AIR and into `comm_d` via `data_merkle_proof`.
    pub data_node: [u8; 32],
    pub col_leaf: Felt4,
    pub replica_leaf: Felt4,
    /// Index-bound Rescue-Prime Merkle proof binding `col_leaf ∈ comm_c` at `index`.
    pub col_merkle_proof: StorageSealMerkleProof,
    /// Index-bound Rescue-Prime Merkle proof binding `replica_leaf ∈ comm_r` at `index`.
    pub replica_merkle_proof: StorageSealMerkleProof,
    /// Index-bound Rescue-Prime Merkle proof binding `hash_bytes_to_felts(&data_node) ∈ comm_d` at `index`.
    pub data_merkle_proof: StorageSealMerkleProof,
    /// Index-bound Rescue-Prime Merkle proof binding `bytes32_to_felts_strict(&parent_col_digest) ∈ comm_c` at `parent_index`.
    pub parent_merkle_proof: StorageSealMerkleProof,
}

/// Public inputs committed to the `StorageSealAir` Fiat-Shamir transcript.
/// Every 256-bit digest is encoded as eight range-bounded little-endian 32-bit limbs (FIP-106 §4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageSealPublicInputs {
    /// `0` = `PreCommitSector` screen, `1` = `ProveCommitSector` challenge.
    pub stage: u8,
    pub profile: [u8; 32],
    pub pc_id: [u8; 32],
    pub ticket: [u8; 32],
    pub replica_id: [u8; 32],
    pub comm_d: [u8; 32],
    pub comm_c: [u8; 32],
    pub comm_r: [u8; 32],
    pub stage_seed: [u8; 32],
    pub beacon: [u8; 32],
    pub precommit_height: u64,
    pub challenge_height: u64,
    pub indices: [u32; STORAGE_SEAL_SAMPLES],
    pub openings: [StorageSealSampleOpening; STORAGE_SEAL_SAMPLES],
}

impl ToElements<BaseElement> for StorageSealPublicInputs {
    fn to_elements(&self) -> Vec<BaseElement> {
        let mut out = Vec::with_capacity(1 + 9 * 8 + 4 + STORAGE_SEAL_SAMPLES * 26);
        out.push(BaseElement::new(self.stage as u64));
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
            out.extend_from_slice(&digest32_to_u32_limbs(d));
        }
        out.push(BaseElement::new(self.precommit_height & 0xFFFF_FFFF));
        out.push(BaseElement::new(self.precommit_height >> 32));
        out.push(BaseElement::new(self.challenge_height & 0xFFFF_FFFF));
        out.push(BaseElement::new(self.challenge_height >> 32));
        for &idx in &self.indices {
            out.push(BaseElement::new(idx as u64));
        }
        for op in &self.openings {
            out.push(BaseElement::new(op.index as u64));
            out.push(BaseElement::new(op.parent_index as u64));
            out.extend_from_slice(&digest32_to_u32_limbs(&op.parent_col_digest));
            out.extend_from_slice(&digest32_to_u32_limbs(&op.data_node));
            out.extend_from_slice(&op.col_leaf);
            out.extend_from_slice(&op.replica_leaf);
        }
        out
    }
}

#[inline]
fn index_to_felt4(index: u32) -> Felt4 {
    [
        BaseElement::new(index as u64),
        BaseElement::ZERO,
        BaseElement::ZERO,
        BaseElement::ZERO,
    ]
}

/// Computes the exact algebraic outputs `(label0, label1, col_leaf, replica_leaf)` for one sample.
/// `w.parent_col_digest` MUST be a canonical 32-byte little-endian encoding of the parent's `Felt4`
/// `col_leaf` (`felts_to_bytes32(&col_leaves[parent_index])`) so `col_leaf` and parent openings
/// share the exact same `comm_c` leaf domain (`[ZK-C02]`).
pub fn compute_storage_seal_sample(
    replica_id: &[u8; 32],
    w: &StorageSealSampleWitness,
) -> Result<(Felt4, Felt4, Felt4, Felt4), String> {
    let rid = hash_bytes_to_felts(replica_id);
    let idx_f = index_to_felt4(w.index);
    let parent_f = bytes32_to_felts_strict(&w.parent_col_digest)
        .map_err(|e| format!("non-canonical parent_col_digest: {e}"))?;
    let data_f = hash_bytes_to_felts(&w.data_node);

    let l0 = rp_hash_8(CAP_SEAL_LABEL, concat_felt4(&rid, &idx_f));
    let l1 = rp_hash_8(CAP_SEAL_LABEL, concat_felt4(&l0, &parent_f));
    let col_leaf = rp_hash_8(CAP_SEAL_COLUMN, concat_felt4(&l0, &l1));
    let replica_leaf = rp_hash_8(CAP_SEAL_ENCODE, concat_felt4(&data_f, &l1));
    Ok((l0, l1, col_leaf, replica_leaf))
}

#[inline]
fn exp7<E: FieldElement>(x: E) -> E {
    let x2 = x * x;
    let x4 = x2 * x2;
    x4 * x2 * x
}

pub struct StorageSealAir {
    context: AirContext<BaseElement>,
    pub_inputs: StorageSealPublicInputs,
}

impl Air for StorageSealAir {
    type BaseField = BaseElement;
    type PublicInputs = StorageSealPublicInputs;

    fn new(
        trace_info: TraceInfo,
        pub_inputs: StorageSealPublicInputs,
        options: ProofOptions,
    ) -> Self {
        assert_eq!(SEAL_TRACE_WIDTH, trace_info.width());
        assert_eq!(SEAL_TRACE_LEN, trace_info.length());

        let mut degrees = Vec::with_capacity(48);
        // 1. Rescue-Prime rounds (12 constraints, degree 7)
        for _ in 0..12 {
            degrees.push(TransitionConstraintDegree::with_cycles(7, vec![SEAL_TRACE_LEN]));
        }
        // 2. Slot capacity init (4 constraints, degree 1)
        for _ in 0..4 {
            degrees.push(TransitionConstraintDegree::with_cycles(1, vec![SEAL_TRACE_LEN]));
        }
        // 3. Carry l0 -> next[4..8] and latch into next COL_L0 (8 constraints, degree 1)
        for _ in 0..8 {
            degrees.push(TransitionConstraintDegree::with_cycles(1, vec![SEAL_TRACE_LEN]));
        }
        // 4. Hold COL_L0 across slot 1 (4 constraints, degree 1)
        for _ in 0..4 {
            degrees.push(TransitionConstraintDegree::with_cycles(1, vec![SEAL_TRACE_LEN]));
        }
        // 5. Bind slot 2 start hash[4..8] == COL_L0 (4 constraints, degree 1)
        for _ in 0..4 {
            degrees.push(TransitionConstraintDegree::with_cycles(1, vec![SEAL_TRACE_LEN]));
        }
        // 6. Carry label1 -> next[8..12] and latch into next COL_L1 (8 constraints, degree 1)
        for _ in 0..8 {
            degrees.push(TransitionConstraintDegree::with_cycles(1, vec![SEAL_TRACE_LEN]));
        }
        // 7. Hold COL_L1 across slots 2 & 3 (4 constraints, degree 1)
        for _ in 0..4 {
            degrees.push(TransitionConstraintDegree::with_cycles(1, vec![SEAL_TRACE_LEN]));
        }
        // 8. Bind slot 3 start hash[8..12] == COL_L1 (4 constraints, degree 1)
        for _ in 0..4 {
            degrees.push(TransitionConstraintDegree::with_cycles(1, vec![SEAL_TRACE_LEN]));
        }

        // Assertions per sample:
        //   slot 0 start: replica_id (4) + index (4) = 8
        //   slot 1 start: parent_col_digest (4)
        //   slot 2 end:   col_leaf (4)
        //   slot 3 start: data_node (4)
        //   slot 3 end:   replica_leaf (4)
        let num_assertions = STORAGE_SEAL_SAMPLES * 24;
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
        let mut cols = Vec::with_capacity(33);
        for lane in 0..12 {
            let mut v = vec![BaseElement::ZERO; 8];
            for r in 0..Rp64_256::NUM_ROUNDS {
                v[r] = Rp64_256::ARK1[r][lane];
            }
            cols.push(v);
        }
        for lane in 0..12 {
            let mut v = vec![BaseElement::ZERO; 8];
            for r in 0..Rp64_256::NUM_ROUNDS {
                v[r] = Rp64_256::ARK2[r][lane];
            }
            cols.push(v);
        }
        let mut p_round = vec![BaseElement::ZERO; SEAL_TRACE_LEN];
        let mut p_start = vec![BaseElement::ZERO; SEAL_TRACE_LEN];
        let mut p_cap0 = vec![BaseElement::ZERO; SEAL_TRACE_LEN];
        let mut p_carry_l0 = vec![BaseElement::ZERO; SEAL_TRACE_LEN];
        let mut p_l0_hold = vec![BaseElement::ZERO; SEAL_TRACE_LEN];
        let mut p_l0_to_lo = vec![BaseElement::ZERO; SEAL_TRACE_LEN];
        let mut p_carry_l1_hi = vec![BaseElement::ZERO; SEAL_TRACE_LEN];
        let mut p_l1_hold = vec![BaseElement::ZERO; SEAL_TRACE_LEN];
        let mut p_l1_to_hi = vec![BaseElement::ZERO; SEAL_TRACE_LEN];

        for slot in 0..SEAL_TOTAL_SLOTS {
            let base = slot * 8;
            let local = slot % SEAL_SLOTS_PER_SAMPLE;
            p_start[base] = BaseElement::ONE;
            p_cap0[base] = BaseElement::new(match local {
                0 | 1 => CAP_SEAL_LABEL,
                2 => CAP_SEAL_COLUMN,
                _ => CAP_SEAL_ENCODE,
            });
            for r in 0..7 {
                p_round[base + r] = BaseElement::ONE;
            }
            if local == 0 {
                p_carry_l0[base + 7] = BaseElement::ONE;
            }
            if local == 1 {
                for r in 0..8 {
                    p_l0_hold[base + r] = BaseElement::ONE;
                }
                p_carry_l1_hi[base + 7] = BaseElement::ONE;
            }
            if local == 2 {
                p_l0_to_lo[base] = BaseElement::ONE;
                for r in 0..8 {
                    p_l1_hold[base + r] = BaseElement::ONE;
                }
            }
            if local == 3 {
                p_l1_to_hi[base] = BaseElement::ONE;
                for r in 0..7 {
                    p_l1_hold[base + r] = BaseElement::ONE;
                }
            }
        }
        cols.push(p_round);
        cols.push(p_start);
        cols.push(p_cap0);
        cols.push(p_carry_l0);
        cols.push(p_l0_hold);
        cols.push(p_l0_to_lo);
        cols.push(p_carry_l1_hi);
        cols.push(p_l1_hold);
        cols.push(p_l1_to_hi);
        cols
    }

    fn evaluate_transition<E: FieldElement + From<BaseElement>>(
        &self,
        frame: &EvaluationFrame<E>,
        p: &[E],
        result: &mut [E],
    ) {
        let curr = frame.current();
        let next = frame.next();
        let mut idx = 0;

        // 1. Rescue-Prime rounds
        let mut s7 = [E::ZERO; 12];
        let mut shifted_next = [E::ZERO; 12];
        for i in 0..12 {
            s7[i] = exp7(curr[COL_HASH + i]);
            shifted_next[i] = next[COL_HASH + i] - p[P_ARK2 + i];
        }
        let p_round = p[P_HASH_ROUND];
        for i in 0..12 {
            let mut fwd = p[P_ARK1 + i];
            let mut inv = E::ZERO;
            for j in 0..12 {
                fwd += E::from(Rp64_256::MDS[i][j]) * s7[j];
                inv += E::from(Rp64_256::INV_MDS[i][j]) * shifted_next[j];
            }
            result[idx] = p_round * (fwd - exp7(inv));
            idx += 1;
        }

        // 2. Slot capacity init (P_CAP0 is pre-masked so degree stays 1)
        let p_start = p[P_SLOT_START];
        result[idx] = p_start * curr[COL_HASH] - p[P_CAP0];
        idx += 1;
        for k in 1..4 {
            result[idx] = p_start * curr[COL_HASH + k];
            idx += 1;
        }

        // 3. Carry l0 (end of slot 0) -> next[4..8] and latch into next COL_L0
        let p_cl0 = p[P_CARRY_L0];
        for k in 0..4 {
            result[idx] = p_cl0 * (next[COL_HASH + 4 + k] - curr[COL_HASH + 4 + k]);
            idx += 1;
        }
        for k in 0..4 {
            result[idx] = p_cl0 * (next[COL_L0 + k] - curr[COL_HASH + 4 + k]);
            idx += 1;
        }

        // 4. Hold COL_L0 across slot 1 into slot 2 start
        let p_l0_hold = p[P_L0_HOLD];
        for k in 0..4 {
            result[idx] = p_l0_hold * (next[COL_L0 + k] - curr[COL_L0 + k]);
            idx += 1;
        }

        // 5. Bind slot 2 start hash[4..8] == COL_L0
        let p_l0_lo = p[P_L0_TO_LO];
        for k in 0..4 {
            result[idx] = p_l0_lo * (curr[COL_HASH + 4 + k] - curr[COL_L0 + k]);
            idx += 1;
        }

        // 6. Carry l1 (end of slot 1) -> next[8..12] and latch into next COL_L1
        let p_hi = p[P_CARRY_L1_HI];
        for k in 0..4 {
            result[idx] = p_hi * (next[COL_HASH + 8 + k] - curr[COL_HASH + 4 + k]);
            idx += 1;
        }
        for k in 0..4 {
            result[idx] = p_hi * (next[COL_L1 + k] - curr[COL_HASH + 4 + k]);
            idx += 1;
        }

        // 7. Hold COL_L1 across slots 2 & 3
        let p_hold = p[P_L1_HOLD];
        for k in 0..4 {
            result[idx] = p_hold * (next[COL_L1 + k] - curr[COL_L1 + k]);
            idx += 1;
        }

        // 8. Bind slot 3 start hash[8..12] == COL_L1
        let p_l1h = p[P_L1_TO_HI];
        for k in 0..4 {
            result[idx] = p_l1h * (curr[COL_HASH + 8 + k] - curr[COL_L1 + k]);
            idx += 1;
        }
    }

    fn get_assertions(&self) -> Vec<Assertion<BaseElement>> {
        let mut a = Vec::with_capacity(STORAGE_SEAL_SAMPLES * 24);
        let rid = hash_bytes_to_felts(&self.pub_inputs.replica_id);
        for s in 0..STORAGE_SEAL_SAMPLES {
            let base = s * SEAL_SLOTS_PER_SAMPLE * 8;
            let idx_f = index_to_felt4(self.pub_inputs.indices[s]);
            let parent_f = bytes32_to_felts_strict(&self.pub_inputs.openings[s].parent_col_digest)
                .expect("parent_col_digest must be validated as canonical Goldilocks Felt4 before AIR verification");
            let data_f = hash_bytes_to_felts(&self.pub_inputs.openings[s].data_node);
            for k in 0..4 {
                a.push(Assertion::single(COL_HASH + 4 + k, base, rid[k]));
                a.push(Assertion::single(COL_HASH + 8 + k, base, idx_f[k]));
            }
            let slot1_start = base + 8;
            for k in 0..4 {
                a.push(Assertion::single(COL_HASH + 8 + k, slot1_start, parent_f[k]));
            }
            let col_end = base + 2 * 8 + 7;
            for k in 0..4 {
                a.push(Assertion::single(
                    COL_HASH + 4 + k,
                    col_end,
                    self.pub_inputs.openings[s].col_leaf[k],
                ));
            }
            let slot3_start = base + 3 * 8;
            for k in 0..4 {
                a.push(Assertion::single(COL_HASH + 4 + k, slot3_start, data_f[k]));
            }
            let enc_end = base + 3 * 8 + 7;
            for k in 0..4 {
                a.push(Assertion::single(
                    COL_HASH + 4 + k,
                    enc_end,
                    self.pub_inputs.openings[s].replica_leaf[k],
                ));
            }
        }
        a
    }
}

#[allow(dead_code)]
struct StorageSealProver {
    options: ProofOptions,
    pub_inputs: StorageSealPublicInputs,
}

impl Prover for StorageSealProver {
    type BaseField = BaseElement;
    type Air = StorageSealAir;
    type Trace = TraceTable<BaseElement>;
    type HashFn = Blake3_256<BaseElement>;
    type RandomCoin = DefaultRandomCoin<Blake3_256<BaseElement>>;
    type VC = MerkleTree<Blake3_256<BaseElement>>;
    type TraceLde<E: FieldElement<BaseField = BaseElement>> =
        DefaultTraceLde<E, Self::HashFn, Self::VC>;
    type ConstraintEvaluator<'a, E: FieldElement<BaseField = BaseElement>> =
        DefaultConstraintEvaluator<'a, Self::Air, E>;
    type ConstraintCommitment<E: FieldElement<BaseField = BaseElement>> =
        DefaultConstraintCommitment<E, Self::HashFn, Self::VC>;

    fn get_pub_inputs(&self, _trace: &Self::Trace) -> StorageSealPublicInputs {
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

#[allow(dead_code)]
fn fill_rp_slot(
    cols: &mut [Vec<BaseElement>],
    base: usize,
    cap0: u64,
    lo: &Felt4,
    hi: &Felt4,
    l0_latch: &Felt4,
    l1_latch: &Felt4,
) -> Felt4 {
    let mut state = [BaseElement::ZERO; Rp64_256::STATE_WIDTH];
    state[0] = BaseElement::new(cap0);
    state[4..8].copy_from_slice(lo);
    state[8..12].copy_from_slice(hi);
    for r in 0..8 {
        for c in 0..12 {
            cols[COL_HASH + c][base + r] = state[c];
        }
        for c in 0..4 {
            cols[COL_L0 + c][base + r] = l0_latch[c];
            cols[COL_L1 + c][base + r] = l1_latch[c];
        }
        if r < 7 {
            Rp64_256::apply_round(&mut state, r);
        }
    }
    [state[4], state[5], state[6], state[7]]
}

#[allow(dead_code)]
fn build_storage_seal_trace(
    witnesses: &[StorageSealSampleWitness; STORAGE_SEAL_SAMPLES],
    pub_inputs: &StorageSealPublicInputs,
) -> Result<TraceTable<BaseElement>, String> {
    let mut cols = vec![vec![BaseElement::ZERO; SEAL_TRACE_LEN]; SEAL_TRACE_WIDTH];
    let rid = hash_bytes_to_felts(&pub_inputs.replica_id);
    let zero4 = [BaseElement::ZERO; 4];

    for s in 0..STORAGE_SEAL_SAMPLES {
        let w = &witnesses[s];
        let op = &pub_inputs.openings[s];
        if w.index != pub_inputs.indices[s] || op.index != pub_inputs.indices[s] {
            return Err(format!(
                "sample {s} index mismatch (witness={}, opening={}, pub_input={})",
                w.index, op.index, pub_inputs.indices[s]
            ));
        }
        if w.parent_col_digest != op.parent_col_digest {
            return Err(format!("sample {s} parent_col_digest mismatch"));
        }
        if w.data_node != op.data_node {
            return Err(format!("sample {s} data_node mismatch"));
        }
        let base = s * SEAL_SLOTS_PER_SAMPLE * 8;
        let idx_f = index_to_felt4(w.index);
        let parent_f = bytes32_to_felts_strict(&w.parent_col_digest)
            .map_err(|e| format!("sample {s} non-canonical parent_col_digest: {e}"))?;
        let data_f = hash_bytes_to_felts(&w.data_node);

        let l0 = fill_rp_slot(&mut cols, base, CAP_SEAL_LABEL, &rid, &idx_f, &zero4, &zero4);
        let l1 = fill_rp_slot(&mut cols, base + 8, CAP_SEAL_LABEL, &l0, &parent_f, &l0, &zero4);
        let col_leaf = fill_rp_slot(&mut cols, base + 16, CAP_SEAL_COLUMN, &l0, &l1, &l0, &l1);
        let rep_leaf = fill_rp_slot(&mut cols, base + 24, CAP_SEAL_ENCODE, &data_f, &l1, &zero4, &l1);

        if col_leaf != pub_inputs.openings[s].col_leaf {
            return Err(format!("sample {s} col_leaf mismatch"));
        }
        if rep_leaf != pub_inputs.openings[s].replica_leaf {
            return Err(format!("sample {s} replica_leaf mismatch"));
        }
    }
    Ok(TraceTable::init(cols))
}

/// Generates a legacy Winterfell `StorageSealAir` FRI STARK proof.
///
/// **SECURITY (`STORAGE-001`):** Disabled by default (returns `Err`) because the legacy 2-layer
/// 4-sample Winterfell PoRep is cryptographically insufficient for 32 GiB storage consensus.
/// Migrate to the 11-layer Stacked DRG + Expander `KoalaSdrSealAir` (`FTSEAL03`).
#[deprecated(
    since = "0.8.7",
    note = "STORAGE-001: legacy Winterfell PoRep is disabled; migrate to 11-layer Stacked DRG+Expander KoalaSdrSealAir (FTSEAL03)"
)]
pub fn prove_storage_seal_stark(
    #[allow(unused_variables)] witnesses: &[StorageSealSampleWitness; STORAGE_SEAL_SAMPLES],
    #[allow(unused_variables)] pub_inputs: &StorageSealPublicInputs,
) -> Result<Vec<u8>, String> {
    #[cfg(not(feature = "legacy-winterfell-porep"))]
    {
        Err(
            "STORAGE-001: legacy star-graph Winterfell StorageSealAir prover is disabled; use multi-layer SDR KoalaSdrSealAir (FTSEAL03)"
                .into(),
        )
    }
    #[cfg(feature = "legacy-winterfell-porep")]
    {
        verify_storage_seal_openings(pub_inputs)?;
        let trace = build_storage_seal_trace(witnesses, pub_inputs)?;
        let prover = StorageSealProver {
            options: storage_seal_proof_options(),
            pub_inputs: pub_inputs.clone(),
        };
        let proof = prover
            .prove(trace)
            .map_err(|e| format!("StorageSealAir proof generation failed: {e}"))?;
        Ok(proof.to_bytes())
    }
}

/// Verifies legacy Winterfell `StorageSealAir` sample openings.
///
/// **SECURITY (`STORAGE-001`):** Disabled by default (returns `Err`). Even when compiled with
/// `legacy-winterfell-porep`, enforces strict sequential `parent_index == index - 1` (never
/// allowing star-graph collapse `parent_index = 0`).
#[deprecated(
    since = "0.8.7",
    note = "STORAGE-001: legacy Winterfell PoRep is disabled; migrate to 11-layer Stacked DRG+Expander KoalaSdrSealAir (FTSEAL03)"
)]
pub fn verify_storage_seal_openings(
    #[allow(unused_variables)] pub_inputs: &StorageSealPublicInputs,
) -> Result<(), String> {
    #[cfg(not(feature = "legacy-winterfell-porep"))]
    {
        return Err(
            "STORAGE-001: legacy star-graph Winterfell StorageSealAir is disabled; use multi-layer SDR KoalaSdrSealAir (FTSEAL03)"
                .into(),
        );
    }
    #[cfg(feature = "legacy-winterfell-porep")]
    {
        let mut expected_depth: Option<usize> = None;
        for s in 0..STORAGE_SEAL_SAMPLES {
            let idx = pub_inputs.indices[s];
            if idx == 0 {
                return Err(format!("sample {s} challenge index must be non-zero"));
            }
            for prev in 0..s {
                if pub_inputs.indices[prev] == idx {
                    return Err(format!("duplicate challenge index {idx}"));
                }
            }
            let op = &pub_inputs.openings[s];
            if op.index != idx {
                return Err(format!(
                    "sample {s} opening index {} != challenge index {idx}",
                    op.index
                ));
            }
            // Enforce deterministic sequential predecessor (eliminates star-graph parent_index == 0).
            if op.parent_index != op.index.saturating_sub(1) {
                return Err(format!(
                    "sample {s} parent_index {} != deterministic predecessor {}",
                    op.parent_index,
                    op.index.saturating_sub(1)
                ));
            }
            let d = op.col_merkle_proof.siblings.len();
            if op.replica_merkle_proof.siblings.len() != d
                || op.data_merkle_proof.siblings.len() != d
                || op.parent_merkle_proof.siblings.len() != d
            {
                return Err(format!(
                    "sample {s} inconsistent Merkle tree depths across comm_c/comm_r/comm_d"
                ));
            }
            match expected_depth {
                Some(prev_d) if prev_d != d => {
                    return Err(format!(
                        "sample {s} Merkle depth {d} != sector depth {prev_d}"
                    ));
                }
                None => expected_depth = Some(d),
                _ => {}
            }
            if op.col_merkle_proof.leaf_index != op.index {
                return Err(format!("sample {s} col_merkle_proof leaf_index mismatch"));
            }
            if op.replica_merkle_proof.leaf_index != op.index {
                return Err(format!("sample {s} replica_merkle_proof leaf_index mismatch"));
            }
            if op.data_merkle_proof.leaf_index != op.index {
                return Err(format!("sample {s} data_merkle_proof leaf_index mismatch"));
            }
            if op.parent_merkle_proof.leaf_index != op.parent_index {
                return Err(format!("sample {s} parent_merkle_proof leaf_index mismatch"));
            }

            verify_storage_merkle_proof(&op.col_leaf, &op.col_merkle_proof, &pub_inputs.comm_c)
                .map_err(|e| format!("sample {s} col_leaf ∉ comm_c: {e}"))?;
            verify_storage_merkle_proof(
                &op.replica_leaf,
                &op.replica_merkle_proof,
                &pub_inputs.comm_r,
            )
            .map_err(|e| format!("sample {s} replica_leaf ∉ comm_r: {e}"))?;
            let data_leaf = hash_bytes_to_felts(&op.data_node);
            verify_storage_merkle_proof(&data_leaf, &op.data_merkle_proof, &pub_inputs.comm_d)
                .map_err(|e| format!("sample {s} data_node ∉ comm_d: {e}"))?;
            let parent_leaf = bytes32_to_felts_strict(&op.parent_col_digest)
                .map_err(|e| format!("sample {s} non-canonical parent_col_digest: {e}"))?;
            verify_storage_merkle_proof(&parent_leaf, &op.parent_merkle_proof, &pub_inputs.comm_c)
                .map_err(|e| format!("sample {s} parent_col_digest ∉ comm_c: {e}"))?;
        }
        Ok(())
    }
}

/// Verifies a legacy Winterfell `StorageSealAir` proof.
///
/// **SECURITY (`STORAGE-001`):** Disabled by default (fails closed with `Err`).
#[deprecated(
    since = "0.8.7",
    note = "STORAGE-001: legacy Winterfell PoRep is disabled; migrate to 11-layer Stacked DRG+Expander KoalaSdrSealAir (FTSEAL03)"
)]
pub fn verify_storage_seal_stark(
    #[allow(unused_variables)] proof_bytes: &[u8],
    #[allow(unused_variables)] pub_inputs: &StorageSealPublicInputs,
) -> Result<(), String> {
    #[cfg(not(feature = "legacy-winterfell-porep"))]
    {
        return Err(
            "STORAGE-001: legacy star-graph Winterfell StorageSealAir verifier is disabled; use multi-layer SDR KoalaSdrSealAir (FTSEAL03)"
                .into(),
        );
    }
    #[cfg(feature = "legacy-winterfell-porep")]
    {
        if proof_bytes.is_empty() || proof_bytes.len() > MAX_STORAGE_SEAL_PROOF_BYTES {
            return Err(format!(
                "invalid StorageSealAir proof byte length: {}",
                proof_bytes.len()
            ));
        }
        #[allow(deprecated)]
        verify_storage_seal_openings(pub_inputs)?;
        let proof = Proof::from_bytes(proof_bytes)
            .map_err(|e| format!("malformed StorageSealAir proof bytes: {e}"))?;
        if proof.to_bytes() != proof_bytes {
            return Err("malformed StorageSealAir proof: trailing or non-canonical bytes rejected".into());
        }
        let ti = proof.trace_info();
        if ti.is_multi_segment()
            || ti.main_trace_width() != SEAL_TRACE_WIDTH
            || ti.width() != SEAL_TRACE_WIDTH
            || ti.length() != SEAL_TRACE_LEN
            || !ti.meta().is_empty()
        {
            return Err(format!(
                "invalid StorageSealAir trace geometry: width={} (main={}), length={}, multi_segment={}, meta_len={}",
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
            return Err("invalid StorageSealAir proof field modulus".into());
        }
        if proof.num_unique_queries == 0 {
            return Err("invalid StorageSealAir proof: num_unique_queries == 0".into());
        }
        if proof.trace_queries.len() != 1 {
            return Err(format!(
                "invalid StorageSealAir proof trace_queries segment count: {}",
                proof.trace_queries.len()
            ));
        }
        if proof_bytes.len() < 9 || proof_bytes[proof_bytes.len() - 9] >= 6 {
            return Err("invalid StorageSealAir proof FRI partition count".into());
        }
        let acceptable = AcceptableOptions::OptionSet(vec![storage_seal_proof_options()]);
        let pub_cloned = pub_inputs.clone();
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            if proof.fri_proof.num_partitions() >= 64 {
                return Err(format!(
                    "invalid StorageSealAir proof FRI num_partitions: {}",
                    proof.fri_proof.num_partitions()
                ));
            }
            winterfell::verify::<
                StorageSealAir,
                Blake3_256<BaseElement>,
                DefaultRandomCoin<Blake3_256<BaseElement>>,
                MerkleTree<Blake3_256<BaseElement>>,
            >(proof, pub_cloned, &acceptable)
            .map_err(|e| format!("StorageSealAir verification failed: {e}"))
        }))
        .map_err(|_| "StorageSealAir verification rejected malformed proof".to_string())?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_rp_tree(leaves: &[Felt4]) -> (Vec<Vec<Felt4>>, [u8; 32]) {
        assert!(leaves.len().is_power_of_two() && leaves.len() >= 2);
        let mut levels = vec![leaves.to_vec()];
        while levels.last().unwrap().len() > 1 {
            let prev = levels.last().unwrap();
            let mut next = Vec::with_capacity(prev.len() / 2);
            for pair in prev.chunks_exact(2) {
                next.push(merkle_hash_felts(&pair[0], &pair[1]));
            }
            levels.push(next);
        }
        let root = felts_to_bytes32(&levels.last().unwrap()[0]);
        (levels, root)
    }

    fn extract_proof(levels: &[Vec<Felt4>], leaf_index: u32) -> StorageSealMerkleProof {
        let depth = levels.len() - 1;
        let mut siblings = Vec::with_capacity(depth);
        let mut pos = leaf_index as usize;
        for lvl in 0..depth {
            siblings.push(levels[lvl][pos ^ 1]);
            pos >>= 1;
        }
        StorageSealMerkleProof {
            leaf_index,
            siblings,
        }
    }

    fn mk_fixture(
        stage: u8,
    ) -> (
        [StorageSealSampleWitness; STORAGE_SEAL_SAMPLES],
        StorageSealPublicInputs,
    ) {
        // Build a complete depth-4 (16-leaf) Rescue-Prime sector with valid comm_d, comm_c, comm_r.
        let replica_id = [0x33u8; 32];
        let n = 16usize;
        let data_nodes: Vec<[u8; 32]> = (0..n).map(|i| [0x80u8 + i as u8; 32]).collect();
        let data_leaves: Vec<Felt4> = data_nodes.iter().map(|d| hash_bytes_to_felts(d)).collect();
        let mut col_leaves = vec![[BaseElement::ZERO; 4]; n];
        let mut rep_leaves = vec![[BaseElement::ZERO; 4]; n];
        let mut parent_digests = vec![[0u8; 32]; n];

        // True chained DRG sector: node 0 is genesis column leaf, and every node i >= 1
        // depends on parent(i) = i - 1 (`parent_col_digest == felts_to_bytes32(&col_leaves[i - 1])`),
        // verified on adjacent indices [1, 2, 3, 4] (`[ZK-C02]`).
        col_leaves[0] = hash_bytes_to_felts(&[0x01u8; 32]);
        rep_leaves[0] = hash_bytes_to_felts(&[0x02u8; 32]);
        for i in 1..n {
            let p_dig = felts_to_bytes32(&col_leaves[i - 1]);
            parent_digests[i] = p_dig;
            let w = StorageSealSampleWitness {
                index: i as u32,
                parent_col_digest: p_dig,
                data_node: data_nodes[i],
            };
            let (_, _, col_leaf, replica_leaf) =
                compute_storage_seal_sample(&replica_id, &w).expect("canonical sample");
            col_leaves[i] = col_leaf;
            rep_leaves[i] = replica_leaf;
        }
        let challenged = [1u32, 2, 3, 4];
        let parents = [0u32, 1, 2, 3];
        let witnesses: [StorageSealSampleWitness; STORAGE_SEAL_SAMPLES] = std::array::from_fn(|s| {
            let idx = challenged[s] as usize;
            StorageSealSampleWitness {
                index: challenged[s],
                parent_col_digest: parent_digests[idx],
                data_node: data_nodes[idx],
            }
        });

        let (data_tree, comm_d) = build_rp_tree(&data_leaves);
        let (col_tree, comm_c) = build_rp_tree(&col_leaves);
        let (rep_tree, comm_r) = build_rp_tree(&rep_leaves);

        let indices: [u32; STORAGE_SEAL_SAMPLES] = challenged;
        let openings: [StorageSealSampleOpening; STORAGE_SEAL_SAMPLES] = std::array::from_fn(|s| {
            let idx = challenged[s];
            let p_idx = parents[s];
            let (_, _, col_leaf, replica_leaf) =
                compute_storage_seal_sample(&replica_id, &witnesses[s]).expect("canonical sample");
            StorageSealSampleOpening {
                index: idx,
                parent_index: p_idx,
                parent_col_digest: witnesses[s].parent_col_digest,
                data_node: witnesses[s].data_node,
                col_leaf,
                replica_leaf,
                col_merkle_proof: extract_proof(&col_tree, idx),
                replica_merkle_proof: extract_proof(&rep_tree, idx),
                data_merkle_proof: extract_proof(&data_tree, idx),
                parent_merkle_proof: extract_proof(&col_tree, p_idx),
            }
        });
        let pub_inputs = StorageSealPublicInputs {
            stage,
            profile: [0x11; 32],
            pc_id: [0x22; 32],
            ticket: [0x23; 32],
            replica_id,
            comm_d,
            comm_c,
            comm_r,
            stage_seed: [0x61; 32],
            beacon: [0x71; 32],
            precommit_height: 100,
            challenge_height: 110,
            indices,
            openings,
        };
        (witnesses, pub_inputs)
    }

    #[test]
    #[cfg(not(feature = "legacy-winterfell-porep"))]
    fn storage001_legacy_winterfell_porep_fails_closed_by_default() {
        let (w, pi) = mk_fixture(1);
        #[allow(deprecated)]
        {
            assert!(prove_storage_seal_stark(&w, &pi)
                .unwrap_err()
                .contains("STORAGE-001"));
            assert!(verify_storage_seal_openings(&pi)
                .unwrap_err()
                .contains("STORAGE-001"));
            assert!(verify_storage_seal_stark(&[0xAA; 64], &pi)
                .unwrap_err()
                .contains("STORAGE-001"));
        }
    }

    #[test]
    #[cfg(feature = "legacy-winterfell-porep")]
    #[allow(deprecated)]
    fn storage_seal_air_proves_verifies_and_pins_option_set() {
        for stage in [0u8, 1u8] {
            let (w, pi) = mk_fixture(stage);
            let proof = prove_storage_seal_stark(&w, &pi).expect("seal prove");
            verify_storage_seal_stark(&proof, &pi).expect("seal verify");

            // Tamper checks: pc_id, comm_r, comm_c, comm_d, stage, profile, flipped byte
            let mut bad = pi.clone();
            bad.pc_id[0] ^= 1;
            assert!(verify_storage_seal_stark(&proof, &bad).is_err());
            let mut bad = pi.clone();
            bad.comm_r[0] ^= 1;
            assert!(verify_storage_seal_stark(&proof, &bad).is_err());
            let mut bad = pi.clone();
            bad.comm_c[0] ^= 1;
            assert!(verify_storage_seal_stark(&proof, &bad).is_err());
            let mut bad = pi.clone();
            bad.comm_d[0] ^= 1;
            assert!(verify_storage_seal_stark(&proof, &bad).is_err());
            let mut bad = pi.clone();
            bad.stage ^= 1;
            assert!(verify_storage_seal_stark(&proof, &bad).is_err());
            let mut bad = pi.clone();
            bad.profile[0] ^= 1;
            assert!(verify_storage_seal_stark(&proof, &bad).is_err());
            let mut bad_p = proof.clone();
            let mid = bad_p.len() / 2;
            bad_p[mid] ^= 1;
            assert!(verify_storage_seal_stark(&bad_p, &pi).is_err());

            // ZK-C02 checks: mismatched opening index, parent_index >= index, forged Merkle siblings
            let mut bad = pi.clone();
            bad.openings[0].index += 1;
            assert!(verify_storage_seal_stark(&proof, &bad).is_err());
            let mut bad = pi.clone();
            bad.openings[0].parent_index = bad.openings[0].index;
            assert!(verify_storage_seal_stark(&proof, &bad).is_err());
            let mut bad = pi.clone();
            bad.openings[0].col_merkle_proof.siblings[0][0] += BaseElement::ONE;
            assert!(verify_storage_seal_stark(&proof, &bad).is_err());
            let mut bad = pi.clone();
            bad.openings[0].replica_merkle_proof.siblings[0][0] += BaseElement::ONE;
            assert!(verify_storage_seal_stark(&proof, &bad).is_err());
            let mut bad = pi.clone();
            bad.openings[0].data_merkle_proof.siblings[0][0] += BaseElement::ONE;
            assert!(verify_storage_seal_stark(&proof, &bad).is_err());
            let mut bad = pi.clone();
            bad.openings[0].parent_merkle_proof.siblings[0][0] += BaseElement::ONE;
            assert!(verify_storage_seal_stark(&proof, &bad).is_err());
        }

        // Wrong ProofOptions (even HIGHER security or legacy 28/8!) MUST be rejected by OptionSet pinning!
        let (w, pi) = mk_fixture(1);
        let trace = build_storage_seal_trace(&w, &pi).unwrap();
        let alt_opts = ProofOptions::new(
            40, // != pinned 36
            8,
            18, // != pinned 16
            FieldExtension::Quadratic,
            4,
            31,
            BatchingMethod::Linear,
            BatchingMethod::Linear,
        );
        let alt_prover = StorageSealProver {
            options: alt_opts,
            pub_inputs: pi.clone(),
        };
        let alt_proof = alt_prover.prove(trace).unwrap().to_bytes();
        assert!(
            verify_storage_seal_stark(&alt_proof, &pi).is_err(),
            "OptionSet must reject proof with non-pinned ProofOptions"
        );
    }

    #[test]
    #[cfg(feature = "legacy-winterfell-porep")]
    #[allow(deprecated)]
    fn zk01_zk03_trace_info_panic_guard_and_noncanonical_parent_digest() {
        // [ZK-03] compute_storage_seal_sample returns Err on non-canonical Goldilocks parent_col_digest
        let bad_w = StorageSealSampleWitness {
            index: 1,
            parent_col_digest: [0xFFu8; 32],
            data_node: [0x11u8; 32],
        };
        assert!(compute_storage_seal_sample(&[0x22u8; 32], &bad_w).is_err());

        // [ZK-01] Mutated TraceInfo wire bytes (wrong width, wrong length, multi-segment, non-empty meta)
        // MUST deserialize cleanly via Proof::from_bytes and return Err without panicking inside StorageSealAir::new!
        let (w, pi) = mk_fixture(0);
        let valid_bytes = prove_storage_seal_stark(&w, &pi).unwrap();
        let valid_proof = Proof::from_bytes(&valid_bytes).unwrap();
        assert_eq!(valid_proof.trace_info().width(), SEAL_TRACE_WIDTH);
        assert_eq!(valid_proof.trace_info().length(), SEAL_TRACE_LEN);

        // Proof wire prefix: [main_w (u8), aux_w (u8), aux_rands (u8), log2_len (u8), meta_len (u16 LE), meta...]
        let mut wrong_width = valid_bytes.clone();
        wrong_width[0] = (SEAL_TRACE_WIDTH + 1) as u8;
        assert!(Proof::from_bytes(&wrong_width).is_ok());
        assert!(verify_storage_seal_stark(&wrong_width, &pi).is_err());

        let mut wrong_len = valid_bytes.clone();
        wrong_len[3] += 1;
        assert!(Proof::from_bytes(&wrong_len).is_ok());
        assert!(verify_storage_seal_stark(&wrong_len, &pi).is_err());

        let mut multi_seg = valid_bytes.clone();
        multi_seg[1] = 1;
        multi_seg[2] = 1;
        assert!(verify_storage_seal_stark(&multi_seg, &pi).is_err());

        let mut with_meta = Vec::with_capacity(valid_bytes.len() + 1);
        with_meta.extend_from_slice(&valid_bytes[..4]);
        with_meta.extend_from_slice(&1u16.to_le_bytes());
        with_meta.push(0xAA);
        with_meta.extend_from_slice(&valid_bytes[6..]);
        assert!(Proof::from_bytes(&with_meta).is_ok());
        assert!(verify_storage_seal_stark(&with_meta, &pi).is_err());

        // [ZK-01] Malformed field_modulus_bytes (len >= 15 would panic Context::to_elements)
        // TraceInfo is bytes 0..6, then byte 6 is num_modulus_bytes (8 for Goldilocks), bytes 7..15 are modulus.
        assert_eq!(valid_bytes[6], 8);
        let mut bad_mod = Vec::with_capacity(valid_bytes.len() + 12);
        bad_mod.extend_from_slice(&valid_bytes[..6]);
        bad_mod.push(20);
        bad_mod.extend_from_slice(&[0x55u8; 20]);
        bad_mod.extend_from_slice(&valid_bytes[15..]);
        assert!(Proof::from_bytes(&bad_mod).is_ok());
        assert!(verify_storage_seal_stark(&bad_mod, &pi).is_err());

        // [ZK-01] num_unique_queries == 0
        let mut zero_q = valid_proof.clone();
        zero_q.num_unique_queries = 0;
        let zero_q_bytes = zero_q.to_bytes();
        assert!(Proof::from_bytes(&zero_q_bytes).is_ok());
        assert!(verify_storage_seal_stark(&zero_q_bytes, &pi).is_err());

        // [ZK-01] Overflowing fri_proof.num_partitions (>= 64 would overflow 2usize.pow)
        let mut bad_parts = valid_bytes.clone();
        let part_idx = bad_parts.len() - 9;
        bad_parts[part_idx] = 64;
        assert!(Proof::from_bytes(&bad_parts).is_ok());
        assert!(verify_storage_seal_stark(&bad_parts, &pi).is_err());

        // [ZK-01] Malformed ood_frame (default / wrong frame_size != 2 would panic OodFrame::parse)
        let mut bad_ood = valid_proof.clone();
        bad_ood.ood_frame = Default::default();
        let bad_ood_bytes = bad_ood.to_bytes();
        assert!(Proof::from_bytes(&bad_ood_bytes).is_ok());
        assert!(verify_storage_seal_stark(&bad_ood_bytes, &pi).is_err());
    }
}
