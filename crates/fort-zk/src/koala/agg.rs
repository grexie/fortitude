//! Fortitude v0.5.0 Permissionless Recursive Batch Aggregator (`KoalaBear` + `Poseidon2` -> `BLAKE3-256`).
//!
//! Implements:
//! - Multi-level Plonky3 recursive aggregation (`L1_quat -> L2_quat -> L3_bin -> BLAKE3-256 Outer Seal`)
//! - Anti-front-running `prover_payout` binding directly inside the outer statement hash
//! - Compact `<= 4,096 B` verifier descriptor (`encode_koala_descriptor` / `decode_koala_descriptor`)
//! - Non-malleable stripped `BatchProof<OutConfig>` outer seal codec (`encode_outer_seal` / `decode_outer_seal`)
//! - Supports `Compact2` (2-tx fast test/small block), `Standard16` (16-tx), `Batch256` (256-tx),
//!   and `Batch1024` (1,024-tx production Proof Network batch)

use super::air::{FortV05KoalaAir, KoalaPublic, PUB_N};
use super::hash::{bytes32_to_koala_hashed, KoalaDigest, KOALABEAR_MODULUS};
use super::prover::{
    decode_koala_leaf_proof, koala_leaf_preprocessed_vk, make_leaf_config, ChaCha12Rng, Challenge,
    Comp16, Dft, Hash16, LeafCfg, LeafProof, P2Challenger, PlainMmcs16, LEAF_COMMIT_POW_BITS,
    LEAF_LOG_BLOWUP, LEAF_LOG_FINAL_POLY_LEN, LEAF_NUM_QUERIES, LEAF_POW_BITS, LEAF_SALT,
};
use anyhow::{bail, ensure, Context, Result};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, OnceLock};
use p3_air::BaseAir;
use p3_batch_stark::common::{GlobalPreprocessed, PreprocessedInstanceMeta};
use p3_batch_stark::{CommonData, StarkGenericConfig};
use p3_blake3::Blake3;
use p3_challenger::{CanObserve, CanSample, HashChallenger, SerializingChallenger32};
use p3_circuit::ops::poseidon2_perm::generate_poseidon2_trace;
use p3_circuit::ops::recompose::generate_recompose_trace;
use p3_circuit::{
    Circuit, CircuitBuilder, NonPrimitiveOpId, StatementExport, StatementSchema,
};
use p3_circuit_prover::air::{
    AluAir, AluExtMulKind, ConstAir, PublicAir, RecomposeAir, StatementAir,
};
use p3_circuit_prover::batch_stark_prover::{
    lookups_for_circuit_table_air, poseidon2_air_builders_for_configs, DynamicAirEntry,
    PrimitiveTable, NUM_PRIMITIVE_TABLES,
};
use p3_circuit_prover::common::{CircuitTableAir, NpoPreprocessor};
use p3_circuit_prover::{
    AirVariant, BatchStarkProof, BatchStarkProver, CircuitVerifier, ConstraintProfile,
    Poseidon2Preprocessor, Poseidon2Prover, Poseidon2SharedPreprocessor, PreparedCircuitProver,
    RecomposeAirBuilder, RecomposePreprocessor, RecomposeProver, RowCounts, StatementAirBuilder,
    StatementPreprocessor, StatementProver, TablePacking,
};
use p3_commit::{ExtensionMmcs, PolynomialSpace};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_fri::{FriParameters, TwoAdicFriPcs};
use p3_koala_bear::{
    default_koalabear_poseidon2_16, default_koalabear_poseidon2_32, KoalaBear as F,
    Poseidon2KoalaBear,
};
use p3_lookup::logup::LogUpGadget;
use p3_merkle_tree::MerkleTreeMmcs;
use p3_poseidon2_circuit_air::{KoalaBearD4Width16, KoalaBearD4Width32};
use p3_recursion::builtin_config::{
    koala_bear_d4_poseidon2_binary, koala_bear_d4_poseidon2_quaternary, FriConfigV1,
    KoalaBearD4Poseidon2BinaryConfig, KoalaBearD4Poseidon2QuaternaryConfig, SuiteIdV1,
};
use p3_recursion::challenger::CircuitChallenger;
use p3_recursion::pcs::fri::{
    FriProofTargets, FriVerifierParams, HidingFriProofTargets, InputProofTargets,
    MerkleCapTargets, RecExtensionValMmcs, RecValHidingMmcs, RecValMmcs, RecValMmcsArity4,
};
use p3_recursion::pcs::{
    restore_fri_query_paths, restore_hiding_fri_query_paths, set_fri_mmcs_private_data,
    set_fri_mmcs_private_data_arity4,
};
use p3_recursion::public_inputs::{BatchStarkVerifierInputsBuilder, StarkVerifierInputsBuilder};
use p3_recursion::traits::{Recursive, RecursiveChallenger, RecursivePcs};
use p3_recursion::verifier::{trusted_batch_tables, verify_batch_circuit, CircuitTablesAir};
use p3_recursion::{
    merge_hiding_random_openings, observe_opened_values, replay_batch_stark_transcript,
    replay_uni_stark_transcript, verify_p3_uni_proof_circuit, BatchProofTargets,
    CommonDataTargets, OpeningTranscript, Poseidon2Config, Target as CTarget, VerifierLimits,
};
use p3_symmetric::{
    CompressionFunctionFromHasher, MerkleCap, PaddingFreeSponge, SerializingHasher,
    TruncatedPermutation,
};
use p3_uni_stark::StarkConfig;
use serde::{Deserialize, Serialize};
use sha3::{Digest as Sha3Digest, Sha3_256};

pub const LEAF_DOM: u32 = 0x4654_0201;
pub const NODE_DOM: u32 = 0x4654_0202;
pub const OUTER_DOM: u32 = 0x4654_0203;

/// Maximum compact verifier descriptor size (`<= 4,096 B` per FIP-114 / Proof Network spec).
pub const MAX_DESCRIPTOR_BYTES: usize = 4_096;
/// Maximum outer BLAKE3 batch seal size (256 KiB ceiling; actual seals are ~135–160 KiB).
pub const MAX_OUTER_SEAL_BYTES: usize = 256 * 1024;
pub const SEAL_WIRE_MAGIC: &[u8; 8] = b"FTSEAL01";
pub const DESC_WIRE_MAGIC: &[u8; 8] = b"FTDESC01";
/// Versioned statement-bound public-input envelope for `verify_host_stark`:
/// `[FTSTMT01 (8B) | desc_len (u32 LE) | desc | chain_id (u32 LE) | batch_size (u32 LE) | statements_root (32B) | context_hash (32B) | prover_payout (32B)]`.
pub const STMT_WIRE_MAGIC: &[u8; 8] = b"FTSTMT01";

const MAX_DESC_PUBLIC_LANES: usize = 64;
const MAX_DESC_ALU_LANES: usize = 64;
const MAX_DESC_HORNER_STEPS: usize = 16;
const MAX_DESC_NON_PRIMITIVES: usize = 16;
const MAX_DESC_RECOMPOSE_LANES: usize = 64;
const MAX_DESC_DEGREE_BITS: usize = 24;
const MAX_DESC_MIN_HEIGHT: usize = 1 << MAX_DESC_DEGREE_BITS;
const COLD_VERIFIER_CACHE_CAP: usize = 32;

type Perm32 = Poseidon2KoalaBear<32>;
type Hash32 = PaddingFreeSponge<Perm32, 32, 24, 8>;
type Comp32 = TruncatedPermutation<Perm32, 4, 8, 32>;
type PlainMmcs32 =
    MerkleTreeMmcs<<F as Field>::Packing, <F as Field>::Packing, Hash32, Comp32, 4, 8>;

type RecHiding = RecValHidingMmcs<F, 8, LEAF_SALT, Hash16, Comp16, ChaCha12Rng>;
type LeafFriTargets = HidingFriProofTargets<
    F,
    Challenge,
    RecExtensionValMmcs<F, Challenge, 8, RecHiding>,
    InputProofTargets<F, Challenge, RecHiding>,
    p3_recursion::pcs::fri::Witness<F>,
>;

type QuatCfg = KoalaBearD4Poseidon2QuaternaryConfig;
type BinCfg = KoalaBearD4Poseidon2BinaryConfig;
type RecQuatMmcs = RecValMmcsArity4<F, 8, Hash32, Comp32>;
type QuatFriTargets = FriProofTargets<
    F,
    Challenge,
    RecExtensionValMmcs<F, Challenge, 8, RecQuatMmcs>,
    InputProofTargets<F, Challenge, RecQuatMmcs>,
    p3_recursion::pcs::fri::Witness<F>,
>;
type RecBinMmcs = RecValMmcs<F, 8, Hash16, Comp16>;
type BinFriTargets = FriProofTargets<
    F,
    Challenge,
    RecExtensionValMmcs<F, Challenge, 8, RecBinMmcs>,
    InputProofTargets<F, Challenge, RecBinMmcs>,
    p3_recursion::pcs::fri::Witness<F>,
>;

type ByteHash = Blake3;
type FieldHash = SerializingHasher<ByteHash>;
type Compress = CompressionFunctionFromHasher<ByteHash, 2, 32>;
type OutMmcs = MerkleTreeMmcs<F, u8, FieldHash, Compress, 2, 32>;
type OutChallengeMmcs = ExtensionMmcs<F, Challenge, OutMmcs>;
type OutChallenger = SerializingChallenger32<F, HashChallenger<u8, ByteHash, 32>>;
pub type OutConfig =
    StarkConfig<TwoAdicFriPcs<F, Dft, OutMmcs, OutChallengeMmcs>, Challenge, OutChallenger>;
pub type OuterSealProof = BatchStarkProof<OutConfig>;
pub type OuterSealVerifier = CircuitVerifier<OutConfig>;

/// Outer BLAKE3 FRI parameters (120-bit Grover-adjusted conjectured security: `5 * 22 + 20/2 = 120`,
/// 130-bit classical conjectured + 8-bit commit PoW).
pub const OUTER_LOG_BLOWUP: usize = 5;
pub const OUTER_NUM_QUERIES: usize = 22;
pub const OUTER_POW_BITS: usize = 20;
pub const OUTER_COMMIT_POW_BITS: usize = 8;
pub const OUTER_CAP_HEIGHT: usize = 2;

/// Supported canonical recursive batch tree topologies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BatchTreeShape {
    /// 2-leaf compact tree: `L1_bin(2) -> Outer BLAKE3` (fast integration/small blocks).
    Compact2,
    /// 16-leaf single-shard tree: `L1_bin(16) -> Outer BLAKE3`.
    Standard16,
    /// 256-leaf 4-level tree: `16 × L1_quat(16) -> 2 × L2_quat(128) -> 1 × L3_bin(256) -> Outer BLAKE3`.
    Batch256,
    /// 1,024-leaf 4-level tree: `64 × L1_quat(16) -> 8 × L2_quat(128) -> 2 × L3_bin(512) -> Outer BLAKE3`.
    Batch1024,
}

impl BatchTreeShape {
    pub fn batch_size(self) -> usize {
        match self {
            Self::Compact2 => 2,
            Self::Standard16 => 16,
            Self::Batch256 => 256,
            Self::Batch1024 => 1024,
        }
    }
}

/// Complete compact outer batch seal artifact with bound `prover_payout` and `context`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KoalaBatchSeal {
    pub chain_id: u32,
    pub batch_size: u32,
    /// Ordered digest of all `batch_size` transaction public statements (`KoalaPublic`).
    #[serde(with = "crate::koala::hex_serde::bytes32")]
    pub statements_root: [u8; 32],
    /// Archive / block context digest bound into the outer seal transcript.
    #[serde(with = "crate::koala::hex_serde::bytes32")]
    pub context_hash: [u8; 32],
    /// Winning permissionless prover's shielded payout commitment (prevents front-running!).
    #[serde(with = "crate::koala::hex_serde::bytes32")]
    pub prover_payout: [u8; 32],
    /// Deterministic verifier descriptor ID (`SHA3-256` of compact descriptor bytes).
    #[serde(with = "crate::koala::hex_serde::bytes32")]
    pub verifier_id: [u8; 32],
    /// Non-malleable stripped `FTSEAL01 || postcard(BatchProof<OutConfig>)` bytes.
    #[serde(with = "crate::koala::hex_serde::bytes")]
    pub seal_bytes: Vec<u8>,
}

fn constrain_target_const(cb: &mut CircuitBuilder<Challenge>, t: CTarget, val: F) {
    let c = cb.define_const(Challenge::from(val));
    let diff = cb.sub(t, c);
    let zero_dyn = cb.sub(t, t);
    cb.connect(diff, zero_dyn);
}

fn pin_merkle_cap(
    cb: &mut CircuitBuilder<Challenge>,
    cap: &MerkleCapTargets<F, 8>,
    expected: &MerkleCap<F, [F; 8]>,
) {
    assert_eq!(cap.cap_targets.len(), expected.roots().len());
    for (ct, exp) in cap.cap_targets.iter().zip(expected.roots().iter()) {
        for (limb, &ev) in ct.iter().zip(exp.iter()) {
            constrain_target_const(cb, *limb, ev);
        }
    }
}

fn p2_hash_native(inputs: &[F]) -> [F; 8] {
    let mut ch = P2Challenger::new(default_koalabear_poseidon2_16());
    ch.observe_slice(inputs);
    std::array::from_fn(|_| ch.sample())
}

fn p2_hash_circuit(cb: &mut CircuitBuilder<Challenge>, inputs: &[CTarget]) -> [CTarget; 8] {
    let mut ch =
        CircuitChallenger::<16, 8, Poseidon2Config>::new(Poseidon2Config::KOALA_BEAR_D4_W16);
    ch.init::<F, Challenge>(cb);
    for &t in inputs {
        RecursiveChallenger::<F, Challenge>::observe(&mut ch, cb, t);
    }
    std::array::from_fn(|_| RecursiveChallenger::<F, Challenge>::sample(&mut ch, cb))
}

pub fn hash_leaf_statement_native(chain_id: u32, pvs: &[F]) -> [F; 8] {
    let mut m = Vec::with_capacity(2 + pvs.len());
    m.push(F::from_u32(LEAF_DOM));
    m.push(F::from_u32(chain_id));
    m.extend_from_slice(pvs);
    p2_hash_native(&m)
}

fn hash_leaf_statement_circuit(
    cb: &mut CircuitBuilder<Challenge>,
    chain_id: u32,
    pvs: &[CTarget],
) -> [CTarget; 8] {
    let mut m = Vec::with_capacity(2 + pvs.len());
    m.push(cb.define_const(Challenge::from(F::from_u32(LEAF_DOM))));
    m.push(cb.define_const(Challenge::from(F::from_u32(chain_id))));
    m.extend_from_slice(pvs);
    p2_hash_circuit(cb, &m)
}

pub fn hash_node_native(children: &[[F; 8]], span: usize) -> [F; 8] {
    if children.len() == 1 {
        return children[0];
    }
    let mut m = Vec::with_capacity(2 + children.len() * 8);
    m.push(F::from_u32(NODE_DOM));
    m.push(F::from_u32(span as u32));
    for c in children {
        m.extend_from_slice(c);
    }
    p2_hash_native(&m)
}

fn hash_node_circuit(
    cb: &mut CircuitBuilder<Challenge>,
    children: &[[CTarget; 8]],
    span: usize,
) -> [CTarget; 8] {
    if children.len() == 1 {
        return children[0];
    }
    let mut m = Vec::with_capacity(2 + children.len() * 8);
    m.push(cb.define_const(Challenge::from(F::from_u32(NODE_DOM))));
    m.push(cb.define_const(Challenge::from(F::from_u32(span as u32))));
    for c in children {
        m.extend_from_slice(c);
    }
    p2_hash_circuit(cb, &m)
}

/// Computes the canonical outer statement digest binding `chain_id`, `statements_root`,
/// `batch_size`, `context_hash`, AND `prover_payout` (anti-front-running!).
pub fn compute_outer_statement(
    chain_id: u32,
    root: KoalaDigest,
    batch_size: usize,
    ctx: KoalaDigest,
    prover_payout: KoalaDigest,
) -> [F; 8] {
    let mut m = Vec::with_capacity(27);
    m.push(F::from_u32(OUTER_DOM));
    m.push(F::from_u32(chain_id));
    m.extend_from_slice(&root);
    m.push(F::from_u32(batch_size as u32));
    m.extend_from_slice(&ctx);
    m.extend_from_slice(&prover_payout);
    p2_hash_native(&m)
}

fn hash_outer_circuit(
    cb: &mut CircuitBuilder<Challenge>,
    chain_id: u32,
    root: [CTarget; 8],
    batch_size: usize,
    ctx: &[CTarget; 8],
    prover_payout: &[CTarget; 8],
) -> [CTarget; 8] {
    let mut m = Vec::with_capacity(27);
    m.push(cb.define_const(Challenge::from(F::from_u32(OUTER_DOM))));
    m.push(cb.define_const(Challenge::from(F::from_u32(chain_id))));
    m.extend_from_slice(&root);
    m.push(cb.define_const(Challenge::from(F::from_u32(batch_size as u32))));
    m.extend_from_slice(ctx);
    m.extend_from_slice(prover_payout);
    p2_hash_circuit(cb, &m)
}

/// Computes the ordered `statements_root` digest matching the recursive tree topology for `shape`.
pub fn compute_batch_statements_root(
    chain_id: u32,
    shape: BatchTreeShape,
    publics: &[KoalaPublic],
) -> Result<KoalaDigest> {
    ensure!(
        chain_id < KOALABEAR_MODULUS,
        "chain_id {chain_id} >= KOALABEAR_MODULUS {KOALABEAR_MODULUS}"
    );
    ensure!(
        publics.len() == shape.batch_size(),
        "expected {} statements for {:?}, got {}",
        shape.batch_size(),
        shape,
        publics.len()
    );
    let leaf_digs: Vec<[F; 8]> = publics
        .iter()
        .map(|p| hash_leaf_statement_native(chain_id, &p.to_felts()))
        .collect();
    match shape {
        BatchTreeShape::Compact2 | BatchTreeShape::Standard16 => {
            Ok(hash_node_native(&leaf_digs, leaf_digs.len()))
        }
        BatchTreeShape::Batch256 => {
            let l1: Vec<[F; 8]> = leaf_digs
                .chunks_exact(16)
                .map(|c| hash_node_native(c, 16))
                .collect();
            let l2: Vec<[F; 8]> = l1
                .chunks_exact(8)
                .map(|c| hash_node_native(c, 128))
                .collect();
            Ok(hash_node_native(&l2, 256))
        }
        BatchTreeShape::Batch1024 => {
            let l1: Vec<[F; 8]> = leaf_digs
                .chunks_exact(16)
                .map(|c| hash_node_native(c, 16))
                .collect();
            let l2: Vec<[F; 8]> = l1
                .chunks_exact(8)
                .map(|c| hash_node_native(c, 128))
                .collect();
            let l3: Vec<[F; 8]> = l2
                .chunks_exact(4)
                .map(|c| hash_node_native(c, 512))
                .collect();
            Ok(hash_node_native(&l3, 1024))
        }
    }
}

fn make_quat_cfg(lb: u32, q: u32, commit_pow: u32, pow: u32, fin: u32) -> QuatCfg {
    let desc = FriConfigV1::new(
        SuiteIdV1::KoalaBearD4Poseidon2QuaternaryFri,
        lb,
        fin,
        2,
        q,
        commit_pow,
        pow,
        0,
        0,
        0,
        0,
    );
    koala_bear_d4_poseidon2_quaternary(&desc, &VerifierLimits::default()).unwrap()
}

fn make_bin_cfg(lb: u32, q: u32, commit_pow: u32, pow: u32, fin: u32) -> BinCfg {
    let desc = FriConfigV1::new(
        SuiteIdV1::KoalaBearD4Poseidon2BinaryFri,
        lb,
        fin,
        2,
        q,
        commit_pow,
        pow,
        0,
        0,
        0,
        0,
    );
    koala_bear_d4_poseidon2_binary(&desc, &VerifierLimits::default()).unwrap()
}

pub fn make_out_cfg() -> OutConfig {
    let bh = Blake3;
    let mmcs = OutMmcs::new(FieldHash::new(bh), Compress::new(bh), OUTER_CAP_HEIGHT);
    let fp = FriParameters {
        log_blowup: OUTER_LOG_BLOWUP,
        log_final_poly_len: 1,
        max_log_arity: 2,
        num_queries: OUTER_NUM_QUERIES,
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: OUTER_COMMIT_POW_BITS,
        query_proof_of_work_bits: OUTER_POW_BITS,
        mmcs: OutChallengeMmcs::new(mmcs.clone()),
    };
    OutConfig::new(
        TwoAdicFriPcs::new(Dft::default(), mmcs, fp),
        OutChallenger::from_hasher(vec![], bh),
    )
}

fn verify_pinned_batch_child<SC, InputProof, OpeningProof>(
    verifier: &CircuitVerifier<SC>,
    cb: &mut CircuitBuilder<Challenge>,
    proof: &BatchStarkProof<SC>,
    stmt: &[F],
    pcs_params: &FriVerifierParams,
) -> Result<(
    BatchStarkVerifierInputsBuilder<SC, MerkleCapTargets<F, 8>, OpeningProof>,
    Vec<p3_circuit::NonPrimitiveOpId>,
)>
where
    SC: p3_uni_stark::StarkGenericConfig<Challenge = Challenge> + 'static,
    SC::Challenger: p3_challenger::GrindingChallenger<Witness = F>,
    <SC::Pcs as p3_commit::Pcs<Challenge, SC::Challenger>>::Domain:
        PolynomialSpace<Val = F> + Clone,
    <SC::Pcs as p3_commit::Pcs<Challenge, SC::Challenger>>::Commitment:
        Into<MerkleCap<F, [F; 8]>> + Clone,
    MerkleCapTargets<F, 8>: Recursive<
        Challenge,
        Input = <SC::Pcs as p3_commit::Pcs<Challenge, SC::Challenger>>::Commitment,
    >,
    InputProof: Recursive<Challenge>,
    OpeningProof: Recursive<
        Challenge,
        Input = <SC::Pcs as p3_commit::Pcs<Challenge, SC::Challenger>>::Proof,
    >,
    SC::Pcs: RecursivePcs<
        SC,
        InputProof,
        OpeningProof,
        MerkleCapTargets<F, 8>,
        <SC::Pcs as p3_commit::Pcs<Challenge, SC::Challenger>>::Domain,
        VerifierParams = FriVerifierParams,
    >,
{
    let tables = trusted_batch_tables::<SC, 4>(verifier, stmt)
        .map_err(|e| anyhow::anyhow!("trusted_batch_tables: {e:?}"))?;
    let air_public_targets: Vec<Vec<CTarget>> = tables
        .public_values
        .iter()
        .map(|pv| (0..pv.len()).map(|_| cb.public_input()).collect())
        .collect();
    let proof_targets =
        BatchProofTargets::<SC, MerkleCapTargets<F, 8>, OpeningProof>::new(cb, &proof.proof);

    let st0 = air_public_targets
        .iter()
        .flatten()
        .copied()
        .next()
        .context("child statement target missing")?;
    let pre_pi_count = cb.public_input_count();
    let marker_before = cb.add(st0, st0);
    let common_data =
        CommonDataTargets::<SC, MerkleCapTargets<F, 8>>::new(cb, verifier.common_data());
    let marker_after = cb.mul(st0, st0);
    let post_pi_count = cb.public_input_count();

    let expected_cap: MerkleCap<F, [F; 8]> = verifier
        .common_data()
        .preprocessed
        .as_ref()
        .context("child missing preprocessed commitment")?
        .commitment
        .clone()
        .into();
    let expected_roots = expected_cap.roots();
    let expected_elems = expected_roots.len() * 8;
    let allocated_exprs = (marker_after.0 - marker_before.0 - 1) as usize;
    let allocated_pis = post_pi_count - pre_pi_count;
    ensure!(
        allocated_exprs == expected_elems && allocated_pis == expected_elems,
        "preprocessed target pin count mismatch"
    );
    let mut idx = 0usize;
    for root in expected_roots {
        for &val in root {
            let t = p3_circuit::ExprId(marker_before.0 + 1 + idx as u32);
            constrain_target_const(cb, t, val);
            idx += 1;
        }
    }

    let ops = verify_batch_circuit::<
        CircuitTablesAir<SC, 4>,
        SC,
        MerkleCapTargets<F, 8>,
        InputProof,
        OpeningProof,
        LogUpGadget,
        Poseidon2Config,
        16,
        8,
    >(
        verifier.config(),
        &tables.airs,
        cb,
        &proof_targets,
        &air_public_targets,
        pcs_params,
        &common_data,
        &LogUpGadget::new(),
        Poseidon2Config::KOALA_BEAR_D4_W16,
    )
    .map_err(|e| anyhow::anyhow!("verify_batch_circuit: {e:?}"))?;

    let vi = BatchStarkVerifierInputsBuilder {
        air_public_targets,
        proof_targets,
        common_data,
    };
    Ok((vi, ops))
}

// -----------------------------------------------------------------------------
// Compact Verifier Descriptor (<= 4,096 B) & Non-Malleable Outer Seal Codecs
// -----------------------------------------------------------------------------

#[derive(Clone, Serialize, Deserialize)]
enum NpoWire {
    Poseidon2W16Shared { rows: usize, lanes: usize },
    RecomposeCoeff { rows: usize, lanes: usize },
    Statement { public_width: usize },
}

#[derive(Serialize, Deserialize)]
struct PreprocessedMetaWire {
    matrix_index: usize,
    width: usize,
    degree_bits: usize,
}

#[derive(Serialize, Deserialize)]
struct GlobalPrepWire {
    roots: Vec<[u8; 32]>,
    instances: Vec<Option<PreprocessedMetaWire>>,
    matrix_to_instance: Vec<usize>,
}

#[derive(Serialize, Deserialize)]
struct CompactKoalaDescriptor {
    chain_id: u32,
    batch_size: u32,
    table_packing: TablePacking,
    rows: RowCounts,
    trace_degree_bits: Vec<usize>,
    non_primitives: Vec<NpoWire>,
    statement_table_instance: usize,
    preprocessed: GlobalPrepWire,
}

/// Computes the deterministic 32-byte verifier ID for a compact descriptor.
pub fn descriptor_verifier_id(descriptor_bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"fort:v05:verifier:koala-seal:v1:");
    h.update(descriptor_bytes);
    h.finalize().into()
}

/// Encodes an outer `CircuitVerifier<OutConfig>` into a compact `<= 4,096 B` `FTDESC01` descriptor.
pub fn encode_koala_descriptor(
    chain_id: u32,
    batch_size: u32,
    v: &OuterSealVerifier,
) -> Result<Vec<u8>> {
    ensure!(
        chain_id < KOALABEAR_MODULUS,
        "chain_id {chain_id} >= KOALABEAR_MODULUS {KOALABEAR_MODULUS}"
    );
    ensure!(
        matches!(batch_size, 2 | 16 | 256 | 1024),
        "unsupported batch_size {batch_size}"
    );
    let rel = v.relation();
    let p2_w16_shared = Poseidon2Config::KOALA_BEAR_D4_W16.for_shared_challenger_table();
    let mut non_primitives = Vec::with_capacity(rel.non_primitives().len());
    for npo in rel.non_primitives() {
        let op = npo.op_type();
        if *op == p3_circuit::NpoTypeId::statement() {
            non_primitives.push(NpoWire::Statement {
                public_width: rel.statement_layout().schema().base_len(),
            });
        } else if op.as_str() == "recompose/coeff" {
            non_primitives.push(NpoWire::RecomposeCoeff {
                rows: npo.rows(),
                lanes: npo.lanes(),
            });
        } else if *op == p3_circuit::NpoTypeId::poseidon2_perm(p2_w16_shared) {
            non_primitives.push(NpoWire::Poseidon2W16Shared {
                rows: npo.rows(),
                lanes: npo.lanes(),
            });
        } else {
            bail!("unexpected NPO in outer seal descriptor: {op:?}");
        }
    }
    let gp = v
        .common_data()
        .preprocessed
        .as_ref()
        .context("outer seal missing preprocessed commitment")?;
    let prep = GlobalPrepWire {
        roots: gp.commitment.roots().to_vec(),
        instances: gp
            .instances
            .iter()
            .map(|opt| {
                opt.as_ref().map(|m| PreprocessedInstanceMeta {
                    matrix_index: m.matrix_index,
                    width: m.width,
                    degree_bits: m.degree_bits,
                })
            })
            .map(|opt| {
                opt.map(|m| PreprocessedMetaWire {
                    matrix_index: m.matrix_index,
                    width: m.width,
                    degree_bits: m.degree_bits,
                })
            })
            .collect(),
        matrix_to_instance: gp.matrix_to_instance.clone(),
    };
    let desc = CompactKoalaDescriptor {
        chain_id,
        batch_size,
        table_packing: rel.table_packing().clone(),
        rows: *rel.rows(),
        trace_degree_bits: rel.trace_degree_bits().to_vec(),
        non_primitives,
        statement_table_instance: rel
            .statement_layout()
            .table_instance()
            .context("outer seal missing statement table instance")?,
        preprocessed: prep,
    };
    let body = postcard::to_allocvec(&desc).context("encode koala verifier descriptor")?;
    let mut out = Vec::with_capacity(DESC_WIRE_MAGIC.len() + body.len());
    out.extend_from_slice(DESC_WIRE_MAGIC);
    out.extend_from_slice(&body);
    ensure!(
        out.len() <= MAX_DESCRIPTOR_BYTES,
        "descriptor size {} exceeds MAX_DESCRIPTOR_BYTES {}",
        out.len(),
        MAX_DESCRIPTOR_BYTES
    );
    Ok(out)
}

/// Cold verifier reconstructed strictly at `D = 4` from a compact `<= 4,096 B` `FTDESC01`
/// descriptor without monomorphizing unused `D != 4` or Keccak/BLAKE3/Poseidon1 circuit AIRs.
pub struct ColdOuterSealVerifier {
    config: OutConfig,
    airs: Vec<CircuitTableAir<OutConfig, 4>>,
    trace_degree_bits: Vec<usize>,
    statement_table_instance: usize,
    common: CommonData<OutConfig>,
}

impl ColdOuterSealVerifier {
    /// Verifies a decoded canonical `BatchProof<OutConfig>` against the pinned `D = 4` circuit
    /// geometry, preprocessed commitment, and expected 8-felt outer statement.
    pub fn verify(
        &self,
        batch: &p3_batch_stark::BatchProof<OutConfig>,
        expected_statement: &[F; 8],
    ) -> Result<()> {
        ensure!(
            batch.degree_bits == self.trace_degree_bits,
            "outer seal degree_bits mismatch against descriptor"
        );
        ensure!(
            batch.opened_values.instances.len() == self.airs.len(),
            "outer seal opened instance count {} != expected {}",
            batch.opened_values.instances.len(),
            self.airs.len()
        );
        for (table, (opened, air)) in batch
            .opened_values
            .instances
            .iter()
            .zip(&self.airs)
            .enumerate()
        {
            let base = &opened.base_opened_values;
            ensure!(
                !(BaseAir::<F>::width(air) > 0 && base.trace_next.as_ref().is_some_and(Vec::is_empty)),
                "outer seal table {table} has unsupported empty trace_next opening"
            );
            ensure!(
                !(BaseAir::<F>::preprocessed_width(air) > 0
                    && base.preprocessed_next().is_some_and(<[_]>::is_empty)),
                "outer seal table {table} has unsupported empty preprocessed_next opening"
            );
        }
        let mut table_public_values = vec![Vec::new(); self.airs.len()];
        table_public_values[self.statement_table_instance] = expected_statement.to_vec();
        p3_batch_stark::verify_batch(
            &self.config,
            &self.airs,
            batch,
            &table_public_values,
            &self.common,
        )
        .map_err(|e| anyhow::anyhow!("outer batch seal verification failed: {e:?}"))?;
        Ok(())
    }
}

/// Reconstructs a cold `ColdOuterSealVerifier` directly from a compact `<= 4,096 B` `FTDESC01`
/// descriptor in sub-millisecond time without rebuilding any circuit!
pub fn decode_koala_descriptor(bytes: &[u8]) -> Result<(u32, u32, ColdOuterSealVerifier)> {
    ensure!(
        bytes.len() > DESC_WIRE_MAGIC.len() && bytes.len() <= MAX_DESCRIPTOR_BYTES,
        "invalid descriptor length {}",
        bytes.len()
    );
    let body = bytes
        .strip_prefix(DESC_WIRE_MAGIC)
        .context("wrong descriptor magic (expected FTDESC01)")?;
    let desc: CompactKoalaDescriptor =
        postcard::from_bytes(body).context("decode koala verifier descriptor")?;
    let canonical = postcard::to_allocvec(&desc).context("re-encode koala verifier descriptor")?;
    ensure!(canonical == body, "non-canonical koala verifier descriptor encoding");

    ensure!(
        desc.chain_id < KOALABEAR_MODULUS,
        "descriptor chain_id {} >= KOALABEAR_MODULUS {}",
        desc.chain_id,
        KOALABEAR_MODULUS
    );
    ensure!(
        matches!(desc.batch_size, 2 | 16 | 256 | 1024),
        "descriptor unsupported batch_size {}",
        desc.batch_size
    );
    desc.table_packing
        .validate()
        .map_err(|e| anyhow::anyhow!("invalid table packing: {e:?}"))?;
    desc.rows
        .validate()
        .map_err(|e| anyhow::anyhow!("invalid row counts: {e:?}"))?;

    let packing = &desc.table_packing;
    ensure!(
        (1..=MAX_DESC_PUBLIC_LANES).contains(&packing.public_lanes()),
        "public_lanes {} out of bounds 1..={MAX_DESC_PUBLIC_LANES}",
        packing.public_lanes()
    );
    ensure!(
        (1..=MAX_DESC_ALU_LANES).contains(&packing.alu_lanes()),
        "alu_lanes {} out of bounds 1..={MAX_DESC_ALU_LANES}",
        packing.alu_lanes()
    );
    ensure!(
        (1..=MAX_DESC_HORNER_STEPS).contains(&packing.horner_packed_steps()),
        "horner_packed_steps {} out of bounds 1..={MAX_DESC_HORNER_STEPS}",
        packing.horner_packed_steps()
    );
    ensure!(
        desc.non_primitives.len() <= MAX_DESC_NON_PRIMITIVES,
        "non_primitives count {} exceeds ceiling {MAX_DESC_NON_PRIMITIVES}",
        desc.non_primitives.len()
    );

    let global_min_height = packing.min_trace_height();
    ensure!(
        global_min_height <= MAX_DESC_MIN_HEIGHT,
        "min_trace_height {global_min_height} exceeds ceiling {MAX_DESC_MIN_HEIGHT}"
    );
    let const_min = packing.const_min_height().unwrap_or(global_min_height);
    let public_min = packing.public_min_height().unwrap_or(global_min_height);
    let alu_min = packing.alu_min_height().unwrap_or(global_min_height);
    ensure!(
        const_min <= MAX_DESC_MIN_HEIGHT
            && public_min <= MAX_DESC_MIN_HEIGHT
            && alu_min <= MAX_DESC_MIN_HEIGHT,
        "primitive table min_height exceeds ceiling {MAX_DESC_MIN_HEIGHT}"
    );
    ensure!(
        desc.rows[PrimitiveTable::Const] <= MAX_DESC_MIN_HEIGHT
            && desc.rows[PrimitiveTable::Public] <= MAX_DESC_MIN_HEIGHT
            && desc.rows[PrimitiveTable::Alu] <= MAX_DESC_MIN_HEIGHT,
        "primitive table row count exceeds ceiling {MAX_DESC_MIN_HEIGHT}"
    );

    let expected_roots = 1usize << OUTER_CAP_HEIGHT;
    ensure!(
        desc.preprocessed.roots.len() == expected_roots,
        "preprocessed cap root count {} != expected {expected_roots}",
        desc.preprocessed.roots.len()
    );

    for &degree_bits in &desc.trace_degree_bits {
        let bits = u32::try_from(degree_bits)
            .map_err(|_| anyhow::anyhow!("trace degree_bits {degree_bits} exceeds u32"))?;
        ensure!(
            bits <= MAX_DESC_DEGREE_BITS as u32,
            "trace degree_bits {bits} exceeds ceiling {MAX_DESC_DEGREE_BITS}"
        );
        ensure!(
            1usize.checked_shl(bits).is_some(),
            "trace degree_bits {bits} shift overflow"
        );
    }

    let p2_w16_shared = Poseidon2Config::KOALA_BEAR_D4_W16.for_shared_challenger_table();

    let mut airs: Vec<CircuitTableAir<OutConfig, 4>> =
        Vec::with_capacity(NUM_PRIMITIVE_TABLES + desc.non_primitives.len());
    airs.push(CircuitTableAir::Const(
        ConstAir::<F, 4>::new(desc.rows[PrimitiveTable::Const]).with_min_height(const_min),
    ));
    airs.push(CircuitTableAir::Public(
        PublicAir::<F, 4>::new(desc.rows[PrimitiveTable::Public], packing.public_lanes())
            .with_min_height(public_min),
    ));
    airs.push(CircuitTableAir::Alu(
        AluAir::<F, 4>::from_reduction(
            desc.rows[PrimitiveTable::Alu],
            packing.alu_lanes(),
            AluExtMulKind::Binomial {
                w: F::from_u32(3),
            },
        )
        .with_horner_pack_k(packing.horner_packed_steps())
        .with_min_height(alu_min),
    ));

    let statement_index = desc
        .statement_table_instance
        .checked_sub(NUM_PRIMITIVE_TABLES)
        .context("statement_table_instance out of range")?;
    let mut saw_statement = false;
    for (idx, npo) in desc.non_primitives.iter().enumerate() {
        let dyn_air: DynamicAirEntry<OutConfig> = match *npo {
            NpoWire::Poseidon2W16Shared { rows, lanes } => {
                ensure!(lanes == 1, "Poseidon2 artifact AIR must use 1 lane");
                ensure!(
                    rows <= MAX_DESC_MIN_HEIGHT,
                    "Poseidon2 row count {rows} exceeds ceiling {MAX_DESC_MIN_HEIGHT}"
                );
                let op_type = p3_circuit::NpoTypeId::poseidon2_perm(p2_w16_shared);
                if let Some(packed) = packing.npo_lanes(&op_type) {
                    ensure!(packed == lanes, "Poseidon2 lane metadata mismatch");
                }
                let min_height = packing.npo_min_height(&op_type).unwrap_or(global_min_height);
                ensure!(
                    min_height <= MAX_DESC_MIN_HEIGHT,
                    "Poseidon2 min_height {min_height} exceeds ceiling {MAX_DESC_MIN_HEIGHT}"
                );
                Poseidon2Prover::new(p2_w16_shared, ConstraintProfile::Standard)
                    .wrapper_from_config_with_preprocessed::<OutConfig>(Vec::new(), min_height, 4)
                    .context("construct Poseidon2 W16 shared verifier AIR")?
            }
            NpoWire::RecomposeCoeff { rows, lanes } => {
                ensure!(
                    (1..=MAX_DESC_RECOMPOSE_LANES).contains(&lanes),
                    "RecomposeCoeff lanes {lanes} out of bounds 1..={MAX_DESC_RECOMPOSE_LANES}"
                );
                ensure!(
                    rows <= MAX_DESC_MIN_HEIGHT,
                    "RecomposeCoeff row count {rows} exceeds ceiling {MAX_DESC_MIN_HEIGHT}"
                );
                let op_type = p3_circuit::NpoTypeId::recompose_with_coeff_lookups();
                if let Some(packed) = packing.npo_lanes(&op_type) {
                    ensure!(packed == lanes, "Recompose lane metadata mismatch");
                }
                let min_height = packing.npo_min_height(&op_type).unwrap_or(global_min_height);
                ensure!(
                    min_height <= MAX_DESC_MIN_HEIGHT,
                    "RecomposeCoeff min_height {min_height} exceeds ceiling {MAX_DESC_MIN_HEIGHT}"
                );
                DynamicAirEntry::new(Box::new(RecomposeAir::<F, 4>::new_with_preprocessed(
                    lanes,
                    Vec::new(),
                    min_height,
                    true,
                )))
            }
            NpoWire::Statement { public_width } => {
                ensure!(!saw_statement, "duplicate Statement table in descriptor");
                ensure!(
                    idx == statement_index && public_width == 8,
                    "outer seal statement table index or width mismatch"
                );
                saw_statement = true;
                let op_type = p3_circuit::NpoTypeId::statement();
                let min_height = packing.npo_min_height(&op_type).unwrap_or(global_min_height);
                ensure!(
                    min_height <= MAX_DESC_MIN_HEIGHT,
                    "Statement min_height {min_height} exceeds ceiling {MAX_DESC_MIN_HEIGHT}"
                );
                DynamicAirEntry::new(Box::new(StatementAir::<F, 4>::new_with_preprocessed(
                    public_width,
                    Vec::new(),
                    min_height,
                )))
            }
        };
        airs.push(CircuitTableAir::Dynamic(dyn_air));
    }
    ensure!(saw_statement, "outer seal descriptor missing Statement table");
    ensure!(
        desc.trace_degree_bits.len() == airs.len(),
        "trace_degree_bits length mismatch against AIR count"
    );

    let prep = GlobalPreprocessed {
        commitment: MerkleCap::new(desc.preprocessed.roots),
        instances: desc
            .preprocessed
            .instances
            .into_iter()
            .map(|opt| {
                opt.map(|m| PreprocessedInstanceMeta {
                    matrix_index: m.matrix_index,
                    width: m.width,
                    degree_bits: m.degree_bits,
                })
            })
            .collect(),
        matrix_to_instance: desc.preprocessed.matrix_to_instance,
    };

    // Validate preprocessed metadata geometry identically to p3-circuit-prover::validate_artifact_common
    let expected_prep = airs
        .iter()
        .filter(|air| BaseAir::<F>::preprocessed_width(*air) != 0)
        .count();
    ensure!(
        prep.instances.len() == airs.len() && prep.matrix_to_instance.len() == expected_prep,
        "preprocessed instance or routing count mismatch"
    );
    let mut matrix_index = 0usize;
    for (instance, ((air, &degree_bits), meta)) in airs
        .iter()
        .zip(&desc.trace_degree_bits)
        .zip(&prep.instances)
        .enumerate()
    {
        let width = BaseAir::<F>::preprocessed_width(air);
        match (width, meta) {
            (0, None) => {}
            (_, Some(m)) if width != 0 => {
                ensure!(
                    m.matrix_index == matrix_index
                        && m.width == width
                        && m.degree_bits == degree_bits
                        && prep.matrix_to_instance.get(matrix_index) == Some(&instance),
                    "preprocessed width, degree, matrix index, or routing mismatch"
                );
                matrix_index += 1;
            }
            _ => bail!("preprocessed presence does not match AIR width"),
        }
    }

    let config = make_out_cfg();
    let lookups = airs
        .iter()
        .zip(&desc.trace_degree_bits)
        .map(|(air, &degree_bits)| {
            let bits = u32::try_from(degree_bits).context("trace degree overflow")?;
            let trace_len = 1usize
                .checked_shl(bits)
                .context("trace degree overflow")?;
            Ok(lookups_for_circuit_table_air::<OutConfig, 4>(
                air,
                trace_len,
                config.is_zk(),
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    let common = CommonData::new(Some(prep), lookups);

    Ok((
        desc.chain_id,
        desc.batch_size,
        ColdOuterSealVerifier {
            config,
            airs,
            trace_degree_bits: desc.trace_degree_bits,
            statement_table_instance: desc.statement_table_instance,
            common,
        },
    ))
}

struct ColdVerifierCache {
    map: HashMap<[u8; 32], (u32, u32, Arc<ColdOuterSealVerifier>)>,
    order: VecDeque<[u8; 32]>,
}

static COLD_VERIFIER_CACHE: OnceLock<Mutex<ColdVerifierCache>> = OnceLock::new();

/// Looks up a cached `ColdOuterSealVerifier` in the 32-entry LRU cache (`[ZK-06]`).
fn lookup_cached_koala_descriptor(vid: &[u8; 32]) -> Option<(u32, u32, Arc<ColdOuterSealVerifier>)> {
    let cache = COLD_VERIFIER_CACHE.get_or_init(|| {
        Mutex::new(ColdVerifierCache {
            map: HashMap::with_capacity(COLD_VERIFIER_CACHE_CAP),
            order: VecDeque::with_capacity(COLD_VERIFIER_CACHE_CAP),
        })
    });
    let mut guard = cache.lock().ok()?;
    let entry = guard.map.get(vid)?.clone();
    // Promote on LRU hit
    guard.order.retain(|k| k != vid);
    guard.order.push_back(*vid);
    Some(entry)
}

/// Inserts a verified `ColdOuterSealVerifier` into the bounded 32-entry LRU cache (`[ZK-06]`).
fn insert_cached_koala_descriptor(vid: [u8; 32], entry: (u32, u32, Arc<ColdOuterSealVerifier>)) {
    let cache = COLD_VERIFIER_CACHE.get_or_init(|| {
        Mutex::new(ColdVerifierCache {
            map: HashMap::with_capacity(COLD_VERIFIER_CACHE_CAP),
            order: VecDeque::with_capacity(COLD_VERIFIER_CACHE_CAP),
        })
    });
    if let Ok(mut guard) = cache.lock() {
        if guard.map.contains_key(&vid) {
            guard.order.retain(|k| k != &vid);
            guard.order.push_back(vid);
            return;
        }
        if guard.order.len() >= COLD_VERIFIER_CACHE_CAP {
            if let Some(evict) = guard.order.pop_front() {
                guard.map.remove(&evict);
            }
        }
        guard.order.push_back(vid);
        guard.map.insert(vid, entry);
    }
}

/// Returns a cached (bounded, 32-entry LRU) `ColdOuterSealVerifier` for `descriptor_bytes`.
pub fn get_or_decode_koala_descriptor(
    descriptor_bytes: &[u8],
) -> Result<(u32, u32, Arc<ColdOuterSealVerifier>)> {
    let vid = descriptor_verifier_id(descriptor_bytes);
    if let Some(entry) = lookup_cached_koala_descriptor(&vid) {
        return Ok(entry);
    }
    let (chain_id, batch_size, verifier) = decode_koala_descriptor(descriptor_bytes)?;
    let entry = (chain_id, batch_size, Arc::new(verifier));
    insert_cached_koala_descriptor(vid, entry.clone());
    Ok(entry)
}

/// Encodes a statement-bound `FTSTMT01` public-input envelope for `verify_host_stark` (`ZK-C01`):
/// `[FTSTMT01 (8B) | desc_len (u32 LE) | desc | chain_id (u32 LE) | batch_size (u32 LE) | statements_root (32B) | context_hash (32B) | prover_payout (32B)]`.
pub fn encode_host_stark_seal_public_inputs(
    descriptor_bytes: &[u8],
    chain_id: u32,
    batch_size: u32,
    statements_root: [u8; 32],
    context_hash: [u8; 32],
    prover_payout: [u8; 32],
) -> Result<Vec<u8>> {
    ensure!(
        descriptor_bytes.len() > DESC_WIRE_MAGIC.len()
            && descriptor_bytes.len() <= MAX_DESCRIPTOR_BYTES
            && descriptor_bytes.starts_with(DESC_WIRE_MAGIC),
        "invalid FTDESC01 descriptor for FTSTMT01 envelope"
    );
    ensure!(
        chain_id < KOALABEAR_MODULUS,
        "chain_id {chain_id} >= KOALABEAR_MODULUS"
    );
    ensure!(
        matches!(batch_size, 2 | 16 | 256 | 1024),
        "unsupported batch_size {batch_size}"
    );
    let mut out = Vec::with_capacity(STMT_WIRE_MAGIC.len() + 4 + descriptor_bytes.len() + 104);
    out.extend_from_slice(STMT_WIRE_MAGIC);
    out.extend_from_slice(&(descriptor_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(descriptor_bytes);
    out.extend_from_slice(&chain_id.to_le_bytes());
    out.extend_from_slice(&batch_size.to_le_bytes());
    out.extend_from_slice(&statements_root);
    out.extend_from_slice(&context_hash);
    out.extend_from_slice(&prover_payout);
    Ok(out)
}

/// Strictly decodes a statement-bound `FTSTMT01` public-input envelope.
pub fn decode_host_stark_seal_public_inputs(
    bytes: &[u8],
) -> Result<(&[u8], u32, u32, [u8; 32], [u8; 32], [u8; 32])> {
    let rest = bytes
        .strip_prefix(STMT_WIRE_MAGIC)
        .context("wrong host STARK statement magic (expected FTSTMT01)")?;
    ensure!(rest.len() >= 4 + 104, "truncated FTSTMT01 envelope");
    let desc_len = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
    ensure!(
        desc_len > DESC_WIRE_MAGIC.len() && desc_len <= MAX_DESCRIPTOR_BYTES,
        "FTSTMT01 descriptor length {desc_len} out of bounds"
    );
    ensure!(
        rest.len() == 4 + desc_len + 104,
        "FTSTMT01 trailing or missing bytes: got {}, expected {}",
        rest.len(),
        4 + desc_len + 104
    );
    let desc = &rest[4..4 + desc_len];
    ensure!(
        desc.starts_with(DESC_WIRE_MAGIC),
        "FTSTMT01 embedded descriptor missing FTDESC01 magic"
    );
    let tail = &rest[4 + desc_len..];
    let chain_id = u32::from_le_bytes([tail[0], tail[1], tail[2], tail[3]]);
    let batch_size = u32::from_le_bytes([tail[4], tail[5], tail[6], tail[7]]);
    let statements_root: [u8; 32] = tail[8..40].try_into().unwrap();
    let context_hash: [u8; 32] = tail[40..72].try_into().unwrap();
    let prover_payout: [u8; 32] = tail[72..104].try_into().unwrap();
    Ok((
        desc,
        chain_id,
        batch_size,
        statements_root,
        context_hash,
        prover_payout,
    ))
}

/// Encodes an outer `OuterSealProof` strictly as non-malleable `FTSEAL01 || postcard(BatchProof)`.
pub fn encode_outer_seal(proof: &OuterSealProof) -> Result<Vec<u8>> {
    let raw = postcard::to_allocvec(&proof.proof).context("encode outer seal")?;
    let total = SEAL_WIRE_MAGIC.len() + raw.len();
    ensure!(
        total <= MAX_OUTER_SEAL_BYTES,
        "outer seal size {total} exceeds MAX_OUTER_SEAL_BYTES {MAX_OUTER_SEAL_BYTES}"
    );
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(SEAL_WIRE_MAGIC);
    out.extend_from_slice(&raw);
    Ok(out)
}

/// Decodes a canonical `FTSEAL01` outer seal strictly (rejecting trailing/malleable bytes).
pub fn decode_outer_seal(bytes: &[u8]) -> Result<p3_batch_stark::BatchProof<OutConfig>> {
    ensure!(
        bytes.len() > SEAL_WIRE_MAGIC.len() && bytes.len() <= MAX_OUTER_SEAL_BYTES,
        "outer seal size out of bounds: {}",
        bytes.len()
    );
    let raw = bytes
        .strip_prefix(SEAL_WIRE_MAGIC)
        .context("wrong outer seal magic (expected FTSEAL01)")?;
    let batch: p3_batch_stark::BatchProof<OutConfig> =
        postcard::from_bytes(raw).context("decode outer seal")?;
    let canonical = postcard::to_allocvec(&batch).context("re-encode outer seal")?;
    ensure!(canonical == raw, "non-canonical outer seal encoding");
    Ok(batch)
}

/// Cold-verifies a `KoalaBatchSeal` against its compact `<= 4,096 B` `FTDESC01` descriptor.
pub fn verify_koala_batch_seal(descriptor_bytes: &[u8], seal: &KoalaBatchSeal) -> Result<()> {
    let expected_vid = descriptor_verifier_id(descriptor_bytes);
    ensure!(
        seal.verifier_id == expected_vid,
        "batch seal verifier_id mismatch"
    );
    // `[ZK-06]` Validate statement root & decode outer seal BEFORE descriptor decoding,
    // and only insert into `COLD_VERIFIER_CACHE` AFTER cryptographic verification succeeds!
    let root = super::hash::bytes32_to_koala_strict(&seal.statements_root)
        .map_err(|e| anyhow::anyhow!("invalid statements_root: {e}"))?;
    let batch = decode_outer_seal(&seal.seal_bytes)?;
    let (chain_id, batch_size, verifier, was_cached) =
        if let Some((cid, bs, v)) = lookup_cached_koala_descriptor(&expected_vid) {
            (cid, bs, v, true)
        } else {
            let (cid, bs, v) = decode_koala_descriptor(descriptor_bytes)?;
            (cid, bs, Arc::new(v), false)
        };
    ensure!(
        chain_id == seal.chain_id && batch_size == seal.batch_size,
        "batch seal chain_id/batch_size mismatch against descriptor"
    );
    let ctx = bytes32_to_koala_hashed(&seal.context_hash);
    let payout = bytes32_to_koala_hashed(&seal.prover_payout);
    let expected = compute_outer_statement(chain_id, root, batch_size as usize, ctx, payout);
    verifier.verify(&batch, &expected)?;
    if !was_cached {
        insert_cached_koala_descriptor(expected_vid, (chain_id, batch_size, verifier));
    }
    Ok(())
}

// -----------------------------------------------------------------------------
// End-to-End Recursive Aggregator (Builds Descriptor + Outer BLAKE3 Batch Seal)
// -----------------------------------------------------------------------------

#[inline(never)]
fn set_bin_priv(
    cfg: &BinCfg,
    v: &CircuitVerifier<BinCfg>,
    pf: &BatchStarkProof<BinCfg>,
    st: &[F],
    runner: &mut p3_circuit::CircuitRunner<'_, Challenge>,
    ops: &[p3_circuit::NonPrimitiveOpId],
) -> Result<()> {
    let perm16 = default_koalabear_poseidon2_16();
    let hash16 = Hash16::new(perm16.clone());
    let comp16 = Comp16::new(perm16);
    let d = cfg.descriptor();
    let in_mmcs = PlainMmcs16::new(hash16.clone(), comp16.clone(), d.input_cap_height() as usize);
    let cm_mmcs = PlainMmcs16::new(hash16, comp16, d.commit_cap_height() as usize);
    let fp = FriParameters {
        max_log_arity: d.max_log_arity() as usize,
        log_blowup: d.log_blowup() as usize,
        log_final_poly_len: d.log_final_poly_len() as usize,
        num_queries: d.num_queries() as usize,
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: d.commit_pow_bits() as usize,
        query_proof_of_work_bits: d.query_pow_bits() as usize,
        mmcs: ExtensionMmcs::new(cm_mmcs.clone()),
    };
    let tables = trusted_batch_tables::<BinCfg, 4>(v, st)
        .map_err(|e| anyhow::anyhow!("trusted_batch_tables(bin): {e:?}"))?;
    let (
        OpeningTranscript {
            mut challenger,
            commitments_with_opening_points,
        },
        _,
    ) = replay_batch_stark_transcript(
        &tables.airs,
        cfg,
        &pf.proof,
        &tables.public_values,
        v.common_data(),
        &LogUpGadget::new(),
    )
    .map_err(|e| anyhow::anyhow!("replay_batch_stark_transcript(bin): {e:?}"))?;
    observe_opened_values::<BinCfg>(&mut challenger, &commitments_with_opening_points, 0);
    let claims: Vec<_> = commitments_with_opening_points
        .into_iter()
        .map(Into::into)
        .collect();
    let qpaths = restore_fri_query_paths(
        &fp,
        &in_mmcs,
        &cm_mmcs,
        &pf.proof.opening_proof,
        &mut challenger,
        &claims,
    )
    .map_err(|e| anyhow::anyhow!("restore_fri_query_paths(bin): {e:?}"))?;
    set_fri_mmcs_private_data::<F, Challenge, 8>(
        runner,
        ops,
        &qpaths,
        Poseidon2Config::KOALA_BEAR_D4_W16,
    )
    .map_err(|e| anyhow::anyhow!("set_fri_mmcs_private_data(bin): {e:?}"))?;
    Ok(())
}

#[inline(never)]
fn set_quat_priv(
    cfg: &QuatCfg,
    v: &CircuitVerifier<QuatCfg>,
    pf: &BatchStarkProof<QuatCfg>,
    st: &[F],
    runner: &mut p3_circuit::CircuitRunner<'_, Challenge>,
    ops: &[p3_circuit::NonPrimitiveOpId],
) -> Result<()> {
    let perm32 = default_koalabear_poseidon2_32();
    let hash32 = Hash32::new(perm32.clone());
    let comp32 = Comp32::new(perm32);
    let d = cfg.descriptor();
    let in_mmcs = PlainMmcs32::new(hash32.clone(), comp32.clone(), d.input_cap_height() as usize);
    let cm_mmcs = PlainMmcs32::new(hash32, comp32, d.commit_cap_height() as usize);
    let fp = FriParameters {
        max_log_arity: d.max_log_arity() as usize,
        log_blowup: d.log_blowup() as usize,
        log_final_poly_len: d.log_final_poly_len() as usize,
        num_queries: d.num_queries() as usize,
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: d.commit_pow_bits() as usize,
        query_proof_of_work_bits: d.query_pow_bits() as usize,
        mmcs: ExtensionMmcs::new(cm_mmcs.clone()),
    };
    let tables = trusted_batch_tables::<QuatCfg, 4>(v, st)
        .map_err(|e| anyhow::anyhow!("trusted_batch_tables(quat): {e:?}"))?;
    let (
        OpeningTranscript {
            mut challenger,
            commitments_with_opening_points,
        },
        _,
    ) = replay_batch_stark_transcript(
        &tables.airs,
        cfg,
        &pf.proof,
        &tables.public_values,
        v.common_data(),
        &LogUpGadget::new(),
    )
    .map_err(|e| anyhow::anyhow!("replay_batch_stark_transcript(quat): {e:?}"))?;
    observe_opened_values::<QuatCfg>(&mut challenger, &commitments_with_opening_points, 0);
    let claims: Vec<_> = commitments_with_opening_points
        .into_iter()
        .map(Into::into)
        .collect();
    let qpaths = restore_fri_query_paths(
        &fp,
        &in_mmcs,
        &cm_mmcs,
        &pf.proof.opening_proof,
        &mut challenger,
        &claims,
    )
    .map_err(|e| anyhow::anyhow!("restore_fri_query_paths(quat): {e:?}"))?;
    set_fri_mmcs_private_data_arity4::<F, Challenge, 8>(
        runner,
        ops,
        &qpaths,
        Poseidon2Config::KOALA_BEAR_D4_W32,
    )
    .map_err(|e| anyhow::anyhow!("set_fri_mmcs_private_data_arity4: {e:?}"))?;
    Ok(())
}

type LeafVis = StarkVerifierInputsBuilder<LeafCfg, MerkleCapTargets<F, 8>, LeafFriTargets>;
type QuatVis = BatchStarkVerifierInputsBuilder<QuatCfg, MerkleCapTargets<F, 8>, QuatFriTargets>;
type BinVis = BatchStarkVerifierInputsBuilder<BinCfg, MerkleCapTargets<F, 8>, BinFriTargets>;

#[inline(never)]
fn set_leaf_priv(
    leaf_cfg: &LeafCfg,
    h_mmcs: &super::prover::HidingMmcs,
    plain_leaf_mmcs: &PlainMmcs16,
    leaf_fri: &FriParameters<ExtensionMmcs<F, Challenge, super::prover::HidingMmcs>>,
    lp: &LeafProof,
    pvs: &[F; PUB_N],
    runner: &mut p3_circuit::CircuitRunner<'_, Challenge>,
    ops: &[NonPrimitiveOpId],
) -> Result<()> {
    let air = FortV05KoalaAir;
    let prep_vk = koala_leaf_preprocessed_vk();
    let OpeningTranscript {
        mut challenger,
        mut commitments_with_opening_points,
    } = replay_uni_stark_transcript(leaf_cfg, &air, lp, pvs, Some(&prep_vk.commitment))
        .map_err(|e| anyhow::anyhow!("replay leaf: {e:?}"))?;
    merge_hiding_random_openings::<LeafCfg>(
        &mut commitments_with_opening_points,
        &lp.opening_proof.0,
    )
    .map_err(|e| anyhow::anyhow!("merge hiding: {e:?}"))?;
    observe_opened_values::<LeafCfg>(&mut challenger, &commitments_with_opening_points, 0);
    let claims: Vec<_> = commitments_with_opening_points
        .iter()
        .cloned()
        .map(Into::into)
        .collect();
    let qpaths = restore_hiding_fri_query_paths(
        leaf_fri,
        h_mmcs,
        plain_leaf_mmcs,
        plain_leaf_mmcs,
        &lp.opening_proof.1,
        &mut challenger,
        &claims,
    )
    .map_err(|e| anyhow::anyhow!("restore hiding query paths: {e:?}"))?;
    set_fri_mmcs_private_data::<F, Challenge, 8>(
        runner,
        ops,
        &qpaths,
        Poseidon2Config::KOALA_BEAR_D4_W16,
    )
    .map_err(|e| anyhow::anyhow!("set leaf private mmcs: {e:?}"))?;
    Ok(())
}

#[inline(never)]
fn build_leaf_agg_circuit(
    chain_id: u32,
    arity: usize,
    sample_leaf: &LeafProof,
) -> Result<(Circuit<Challenge>, StatementSchema, Vec<LeafVis>, Vec<Vec<NonPrimitiveOpId>>)> {
    let (leaf_cfg, _, _, _) = make_leaf_config([0u8; 32]);
    let air = FortV05KoalaAir;
    let prep_vk = koala_leaf_preprocessed_vk();
    let leaf_vparams = FriVerifierParams::with_mmcs(
        LEAF_LOG_BLOWUP,
        LEAF_LOG_FINAL_POLY_LEN,
        2,
        LEAF_COMMIT_POW_BITS,
        LEAF_POW_BITS,
        LEAF_NUM_QUERIES,
        Poseidon2Config::KOALA_BEAR_D4_W16,
    );
    let mut cb = CircuitBuilder::<Challenge>::new();
    cb.enable_poseidon2_perm::<KoalaBearD4Width16, _>(
        generate_poseidon2_trace::<Challenge, KoalaBearD4Width16>,
        default_koalabear_poseidon2_16(),
    );
    cb.enable_recompose::<F>(generate_recompose_trace::<F, Challenge>);
    let mut vis = Vec::with_capacity(arity);
    let mut ops_all = Vec::with_capacity(arity);
    let mut digests = Vec::with_capacity(arity);
    for _ in 0..arity {
        let vi = LeafVis::allocate(&mut cb, sample_leaf, Some(&prep_vk.commitment), PUB_N);
        pin_merkle_cap(&mut cb, vi.preprocessed_commit.as_ref().unwrap(), &prep_vk.commitment);
        let ops = verify_p3_uni_proof_circuit::<
            FortV05KoalaAir,
            LeafCfg,
            MerkleCapTargets<F, 8>,
            InputProofTargets<F, Challenge, RecHiding>,
            LeafFriTargets,
            _,
            16,
            8,
        >(
            &leaf_cfg,
            &air,
            &mut cb,
            &vi.proof_targets,
            &vi.air_public_targets,
            &vi.preprocessed_commit,
            &leaf_vparams,
            Poseidon2Config::KOALA_BEAR_D4_W16,
        )
        .map_err(|e| anyhow::anyhow!("L1 circuit build: {e:?}"))?;
        digests.push(hash_leaf_statement_circuit(&mut cb, chain_id, &vi.air_public_targets));
        vis.push(vi);
        ops_all.push(ops);
    }
    // [ZK-02] Enforce `nf0 != nf1` inside the L1 recursive circuit for every aggregated leaf
    // using an exact zero-soundness-error private inverse witness: `sum_k (nf0[k] - nf1[k]) * w[k] == 1`.
    for vi in &vis {
        let inv_w = cb.alloc_private_input_array::<8>("nf_diff_inv");
        let d0 = cb.sub(vi.air_public_targets[8], vi.air_public_targets[16]);
        let mut acc = cb.mul(d0, inv_w[0]);
        for k in 1..8 {
            let diff = cb.sub(vi.air_public_targets[8 + k], vi.air_public_targets[16 + k]);
            acc = cb.mul_add(diff, inv_w[k], acc);
        }
        constrain_target_const(&mut cb, acc, F::ONE);
    }
    let root = hash_node_circuit(&mut cb, &digests, arity);
    let cnt = cb.define_const(Challenge::from(F::from_u32(arity as u32)));
    let mut exp: Vec<_> = root.into_iter().map(StatementExport::Base).collect();
    exp.push(StatementExport::Base(cnt));
    let schema = cb
        .set_statement_exports::<F>(&exp)
        .map_err(|e| anyhow::anyhow!("L1 schema: {e:?}"))?;
    let circ = cb.build().map_err(|e| anyhow::anyhow!("L1 build: {e:?}"))?;
    Ok((circ, schema, vis, ops_all))
}

struct PreparedL1Bin {
    cfg: BinCfg,
    circ: Circuit<Challenge>,
    vis: Vec<LeafVis>,
    ops: Vec<Vec<NonPrimitiveOpId>>,
    prep: PreparedCircuitProver<BinCfg>,
    verifier: CircuitVerifier<BinCfg>,
}

#[inline(never)]
fn prepare_l1_bin(chain_id: u32, arity: usize, sample_leaf: &LeafProof) -> Result<PreparedL1Bin> {
    let (circ, schema, vis, ops) = build_leaf_agg_circuit(chain_id, arity, sample_leaf)?;
    let cfg = make_bin_cfg(3, 37, 0, 20, 5);
    let p2_w16_sh = Poseidon2Config::KOALA_BEAR_D4_W16.for_shared_challenger_table();
    let preps: Vec<Box<dyn NpoPreprocessor<F>>> = vec![
        Box::new(Poseidon2SharedPreprocessor::new(vec![p2_w16_sh])),
        Box::new(RecomposePreprocessor::new(true)),
        Box::new(StatementPreprocessor::new(schema.clone())),
    ];
    let mut ab = poseidon2_air_builders_for_configs::<BinCfg, 4>(vec![p2_w16_sh]);
    ab.push(Box::new(RecomposeAirBuilder::<4>::new(1, true)));
    ab.push(Box::new(StatementAirBuilder::<4>::new(schema.clone())));
    let mut p = BatchStarkProver::new(cfg.clone())
        .with_table_packing(TablePacking::new(2, 4).with_fri_params(3, 0).with_min_trace_height(64))
        .with_alu_variant(AirVariant::Optimized);
    p.register_table_prover(Box::new(Poseidon2Prover::new(
        p2_w16_sh,
        ConstraintProfile::RecursionOptimized,
    )));
    p.register_table_prover(Box::new(RecomposeProver::<4>::new(1, true)));
    p.register_table_prover(Box::new(StatementProver::<4>::new(schema)));
    let prep = p
        .prepare_circuit::<Challenge, 4>(&circ, &preps, &ab, ConstraintProfile::RecursionOptimized)
        .map_err(|e| anyhow::anyhow!("L1(bin) prepare: {e:?}"))?;
    let verifier = prep.verifier();
    Ok(PreparedL1Bin { cfg, circ, vis, ops, prep, verifier })
}

struct PreparedL1Quat {
    cfg: QuatCfg,
    circ: Circuit<Challenge>,
    vis: Vec<LeafVis>,
    ops: Vec<Vec<NonPrimitiveOpId>>,
    prep: PreparedCircuitProver<QuatCfg>,
    verifier: CircuitVerifier<QuatCfg>,
}

#[inline(never)]
fn prepare_l1_quat(chain_id: u32, sample_leaf: &LeafProof) -> Result<PreparedL1Quat> {
    let (circ, schema, vis, ops) = build_leaf_agg_circuit(chain_id, 16, sample_leaf)?;
    let cfg = make_quat_cfg(1, 100, 0, 20, 5);
    let p2_w16_sh = Poseidon2Config::KOALA_BEAR_D4_W16.for_shared_challenger_table();
    let preps: Vec<Box<dyn NpoPreprocessor<F>>> = vec![
        Box::new(Poseidon2SharedPreprocessor::new(vec![p2_w16_sh])),
        Box::new(RecomposePreprocessor::new(true)),
        Box::new(StatementPreprocessor::new(schema.clone())),
    ];
    let mut ab = poseidon2_air_builders_for_configs::<QuatCfg, 4>(vec![p2_w16_sh]);
    ab.push(Box::new(RecomposeAirBuilder::<4>::new(1, true)));
    ab.push(Box::new(StatementAirBuilder::<4>::new(schema.clone())));
    let mut p = BatchStarkProver::new(cfg.clone())
        .with_table_packing(TablePacking::new(2, 4).with_fri_params(1, 0).with_min_trace_height(64))
        .with_alu_variant(AirVariant::Optimized);
    p.register_table_prover(Box::new(Poseidon2Prover::new(
        p2_w16_sh,
        ConstraintProfile::RecursionOptimized,
    )));
    p.register_table_prover(Box::new(RecomposeProver::<4>::new(1, true)));
    p.register_table_prover(Box::new(StatementProver::<4>::new(schema)));
    let prep = p
        .prepare_circuit::<Challenge, 4>(&circ, &preps, &ab, ConstraintProfile::RecursionOptimized)
        .map_err(|e| anyhow::anyhow!("L1(quat) prepare: {e:?}"))?;
    let verifier = prep.verifier();
    Ok(PreparedL1Quat { cfg, circ, vis, ops, prep, verifier })
}

#[inline(never)]
fn run_leaf_traces(
    chain_id: u32,
    circ: &Circuit<Challenge>,
    vis: &[LeafVis],
    ops: &[Vec<NonPrimitiveOpId>],
    chunk: &[(LeafProof, [F; PUB_N])],
) -> Result<(p3_circuit::Traces<Challenge>, Vec<F>)> {
    let (leaf_cfg, h_mmcs, plain_leaf_mmcs, leaf_fri) = make_leaf_config([0u8; 32]);
    let prep_vk = koala_leaf_preprocessed_vk();
    let digs: Vec<[F; 8]> = chunk
        .iter()
        .map(|(_, pvs)| hash_leaf_statement_native(chain_id, pvs))
        .collect();
    let mut stmt = hash_node_native(&digs, chunk.len()).to_vec();
    stmt.push(F::from_u32(chunk.len() as u32));
    let mut pis = Vec::new();
    let mut privs = Vec::new();
    for (vi, (lp, pvs)) in vis.iter().zip(chunk.iter()) {
        let (pi, pr) = vi.pack_values(pvs, lp, &Some(prep_vk.commitment.clone()));
        pis.extend(pi);
        privs.extend(pr);
    }
    // [ZK-02] Provide exact inverse witnesses proving `nf0 != nf1` for every leaf in the chunk.
    for (idx, (_, pvs)) in chunk.iter().enumerate() {
        let mut inv_w = [Challenge::ZERO; 8];
        let Some(k) = (0..8).find(|&k| pvs[8 + k] != pvs[16 + k]) else {
            bail!("leaf {idx} has duplicate nullifiers (nf0 == nf1)");
        };
        inv_w[k] = Challenge::from((pvs[8 + k] - pvs[16 + k]).inverse());
        privs.extend(inv_w);
    }
    let mut runner = circ.runner();
    runner.set_public_inputs(&pis).map_err(|e| anyhow::anyhow!("L1 pub: {e:?}"))?;
    runner.set_private_inputs(&privs).map_err(|e| anyhow::anyhow!("L1 priv: {e:?}"))?;
    for (op, (lp, pvs)) in ops.iter().zip(chunk.iter()) {
        set_leaf_priv(&leaf_cfg, &h_mmcs, &plain_leaf_mmcs, &leaf_fri, lp, pvs, &mut runner, op)?;
    }
    let traces = runner.run().map_err(|e| anyhow::anyhow!("L1 run: {e:?}"))?;
    Ok((traces, stmt))
}

#[inline(never)]
fn prove_l1_bin(
    st: &PreparedL1Bin,
    chain_id: u32,
    chunk: &[(LeafProof, [F; PUB_N])],
) -> Result<(BatchStarkProof<BinCfg>, Vec<F>)> {
    let (traces, stmt) = run_leaf_traces(chain_id, &st.circ, &st.vis, &st.ops, chunk)?;
    let pf = st.prep.prove(&traces).map_err(|e| anyhow::anyhow!("L1(bin) prove: {e:?}"))?;
    Ok((pf, stmt))
}

#[inline(never)]
fn prove_l1_quat(
    st: &PreparedL1Quat,
    chain_id: u32,
    chunk: &[(LeafProof, [F; PUB_N])],
) -> Result<(BatchStarkProof<QuatCfg>, Vec<F>)> {
    let (traces, stmt) = run_leaf_traces(chain_id, &st.circ, &st.vis, &st.ops, chunk)?;
    let pf = st.prep.prove(&traces).map_err(|e| anyhow::anyhow!("L1(quat) prove: {e:?}"))?;
    Ok((pf, stmt))
}

#[inline(never)]
fn build_quat_children_circuit(
    child_cfg: &QuatCfg,
    child_v: &CircuitVerifier<QuatCfg>,
    sample_pf: &BatchStarkProof<QuatCfg>,
    sample_st: &[F],
    arity: usize,
    child_span: usize,
) -> Result<(Circuit<Challenge>, StatementSchema, Vec<QuatVis>, Vec<Vec<NonPrimitiveOpId>>)> {
    let d = child_cfg.descriptor();
    let vp = FriVerifierParams::with_mmcs(
        d.log_blowup() as usize,
        d.log_final_poly_len() as usize,
        d.max_log_arity() as usize,
        d.commit_pow_bits() as usize,
        d.query_pow_bits() as usize,
        d.num_queries() as usize,
        Poseidon2Config::KOALA_BEAR_D4_W32,
    );
    let mut cb = CircuitBuilder::<Challenge>::new();
    cb.enable_poseidon2_perm::<KoalaBearD4Width16, _>(
        generate_poseidon2_trace::<Challenge, KoalaBearD4Width16>,
        default_koalabear_poseidon2_16(),
    );
    cb.enable_poseidon2_perm_width_32::<KoalaBearD4Width32, _>(
        generate_poseidon2_trace::<Challenge, KoalaBearD4Width32>,
        default_koalabear_poseidon2_32(),
    );
    cb.enable_recompose::<F>(generate_recompose_trace::<F, Challenge>);
    let stmt_idx = child_v.statement_layout().table_instance().unwrap();
    let mut vis = Vec::with_capacity(arity);
    let mut ops_all = Vec::with_capacity(arity);
    let mut d_list = Vec::with_capacity(arity);
    for _ in 0..arity {
        let (vi, ops) = verify_pinned_batch_child::<
            QuatCfg,
            InputProofTargets<F, Challenge, RecQuatMmcs>,
            QuatFriTargets,
        >(child_v, &mut cb, sample_pf, sample_st, &vp)?;
        let st = &vi.air_public_targets[stmt_idx];
        constrain_target_const(&mut cb, st[8], F::from_u32(child_span as u32));
        d_list.push(std::array::from_fn(|k| st[k]));
        vis.push(vi);
        ops_all.push(ops);
    }
    let span = arity * child_span;
    let root = hash_node_circuit(&mut cb, &d_list, span);
    let cnt = cb.define_const(Challenge::from(F::from_u32(span as u32)));
    let mut exp: Vec<_> = root.into_iter().map(StatementExport::Base).collect();
    exp.push(StatementExport::Base(cnt));
    let schema = cb
        .set_statement_exports::<F>(&exp)
        .map_err(|e| anyhow::anyhow!("node schema: {e:?}"))?;
    let circ = cb.build().map_err(|e| anyhow::anyhow!("node build: {e:?}"))?;
    Ok((circ, schema, vis, ops_all))
}

#[inline(never)]
fn run_quat_children_traces(
    child_cfg: &QuatCfg,
    child_v: &CircuitVerifier<QuatCfg>,
    circ: &Circuit<Challenge>,
    vis: &[QuatVis],
    ops: &[Vec<NonPrimitiveOpId>],
    child_pfs: &[&BatchStarkProof<QuatCfg>],
    child_sts: &[&[F]],
    span: usize,
) -> Result<(p3_circuit::Traces<Challenge>, Vec<F>)> {
    let digs: Vec<[F; 8]> = child_sts.iter().map(|s| s[0..8].try_into().unwrap()).collect();
    let mut stmt = hash_node_native(&digs, span).to_vec();
    stmt.push(F::from_u32(span as u32));
    let mut pis = Vec::new();
    let mut privs = Vec::new();
    for (j, vi) in vis.iter().enumerate() {
        let tpis = child_v
            .table_public_values(child_sts[j])
            .map_err(|e| anyhow::anyhow!("child tpis: {e:?}"))?;
        let (pi, pr) = vi.pack_values(&tpis, &child_pfs[j].proof, child_v.common_data());
        pis.extend(pi);
        privs.extend(pr);
    }
    let mut runner = circ.runner();
    runner.set_public_inputs(&pis).map_err(|e| anyhow::anyhow!("node pub: {e:?}"))?;
    runner.set_private_inputs(&privs).map_err(|e| anyhow::anyhow!("node priv: {e:?}"))?;
    for (j, op) in ops.iter().enumerate() {
        set_quat_priv(child_cfg, child_v, child_pfs[j], child_sts[j], &mut runner, op)?;
    }
    let traces = runner.run().map_err(|e| anyhow::anyhow!("node run: {e:?}"))?;
    Ok((traces, stmt))
}

struct PreparedL2Quat {
    cfg: QuatCfg,
    circ: Circuit<Challenge>,
    vis: Vec<QuatVis>,
    ops: Vec<Vec<NonPrimitiveOpId>>,
    prep: PreparedCircuitProver<QuatCfg>,
    verifier: CircuitVerifier<QuatCfg>,
}

#[inline(never)]
fn prepare_l2_quat(
    l1_cfg: &QuatCfg,
    l1_v: &CircuitVerifier<QuatCfg>,
    sample_pf: &BatchStarkProof<QuatCfg>,
    sample_st: &[F],
) -> Result<PreparedL2Quat> {
    let (circ, schema, vis, ops) = build_quat_children_circuit(l1_cfg, l1_v, sample_pf, sample_st, 8, 16)?;
    let cfg = make_quat_cfg(2, 55, 0, 20, 5);
    let p2_q_cfgs = vec![
        Poseidon2Config::KOALA_BEAR_D4_W16.for_challenger(),
        Poseidon2Config::KOALA_BEAR_D4_W32,
    ];
    let preps: Vec<Box<dyn NpoPreprocessor<F>>> = vec![
        Box::new(Poseidon2Preprocessor),
        Box::new(RecomposePreprocessor::new(true)),
        Box::new(StatementPreprocessor::new(schema.clone())),
    ];
    let mut ab = poseidon2_air_builders_for_configs::<QuatCfg, 4>(p2_q_cfgs.clone());
    ab.push(Box::new(RecomposeAirBuilder::<4>::new(1, true)));
    ab.push(Box::new(StatementAirBuilder::<4>::new(schema.clone())));
    let mut p = BatchStarkProver::new(cfg.clone())
        .with_table_packing(TablePacking::new(2, 4).with_fri_params(2, 0).with_min_trace_height(64))
        .with_alu_variant(AirVariant::Optimized);
    for &c in &p2_q_cfgs {
        p.register_table_prover(Box::new(Poseidon2Prover::new(c, ConstraintProfile::RecursionOptimized)));
    }
    p.register_table_prover(Box::new(RecomposeProver::<4>::new(1, true)));
    p.register_table_prover(Box::new(StatementProver::<4>::new(schema)));
    let prep = p
        .prepare_circuit::<Challenge, 4>(&circ, &preps, &ab, ConstraintProfile::RecursionOptimized)
        .map_err(|e| anyhow::anyhow!("L2 prepare: {e:?}"))?;
    let verifier = prep.verifier();
    Ok(PreparedL2Quat { cfg, circ, vis, ops, prep, verifier })
}

#[inline(never)]
fn prove_l2_quat(
    st: &PreparedL2Quat,
    l1_cfg: &QuatCfg,
    l1_v: &CircuitVerifier<QuatCfg>,
    pfs: &[&BatchStarkProof<QuatCfg>],
    sts: &[&[F]],
) -> Result<(BatchStarkProof<QuatCfg>, Vec<F>)> {
    let (traces, stmt) = run_quat_children_traces(l1_cfg, l1_v, &st.circ, &st.vis, &st.ops, pfs, sts, 128)?;
    let pf = st.prep.prove(&traces).map_err(|e| anyhow::anyhow!("L2 prove: {e:?}"))?;
    Ok((pf, stmt))
}

struct PreparedL3Bin {
    cfg: BinCfg,
    circ: Circuit<Challenge>,
    vis: Vec<QuatVis>,
    ops: Vec<Vec<NonPrimitiveOpId>>,
    prep: PreparedCircuitProver<BinCfg>,
    verifier: CircuitVerifier<BinCfg>,
    span: usize,
}

#[inline(never)]
fn prepare_l3_bin(
    l2_cfg: &QuatCfg,
    l2_v: &CircuitVerifier<QuatCfg>,
    sample_pf: &BatchStarkProof<QuatCfg>,
    sample_st: &[F],
    arity: usize,
) -> Result<PreparedL3Bin> {
    let span = arity * 128;
    let (circ, schema, vis, ops) =
        build_quat_children_circuit(l2_cfg, l2_v, sample_pf, sample_st, arity, 128)?;
    let cfg = make_bin_cfg(3, 37, 0, 20, 5);
    let p2_q_cfgs = vec![
        Poseidon2Config::KOALA_BEAR_D4_W16.for_challenger(),
        Poseidon2Config::KOALA_BEAR_D4_W32,
    ];
    let preps: Vec<Box<dyn NpoPreprocessor<F>>> = vec![
        Box::new(Poseidon2Preprocessor),
        Box::new(RecomposePreprocessor::new(true)),
        Box::new(StatementPreprocessor::new(schema.clone())),
    ];
    let mut ab = poseidon2_air_builders_for_configs::<BinCfg, 4>(p2_q_cfgs.clone());
    ab.push(Box::new(RecomposeAirBuilder::<4>::new(1, true)));
    ab.push(Box::new(StatementAirBuilder::<4>::new(schema.clone())));
    let mut p = BatchStarkProver::new(cfg.clone())
        .with_table_packing(TablePacking::new(2, 4).with_fri_params(3, 0).with_min_trace_height(64))
        .with_alu_variant(AirVariant::Optimized);
    for &c in &p2_q_cfgs {
        p.register_table_prover(Box::new(Poseidon2Prover::new(c, ConstraintProfile::RecursionOptimized)));
    }
    p.register_table_prover(Box::new(RecomposeProver::<4>::new(1, true)));
    p.register_table_prover(Box::new(StatementProver::<4>::new(schema)));
    let prep = p
        .prepare_circuit::<Challenge, 4>(&circ, &preps, &ab, ConstraintProfile::RecursionOptimized)
        .map_err(|e| anyhow::anyhow!("L3 prepare: {e:?}"))?;
    let verifier = prep.verifier();
    Ok(PreparedL3Bin { cfg, circ, vis, ops, prep, verifier, span })
}

#[inline(never)]
fn prove_l3_bin(
    st: &PreparedL3Bin,
    l2_cfg: &QuatCfg,
    l2_v: &CircuitVerifier<QuatCfg>,
    pfs: &[&BatchStarkProof<QuatCfg>],
    sts: &[&[F]],
) -> Result<(BatchStarkProof<BinCfg>, Vec<F>)> {
    let (traces, stmt) =
        run_quat_children_traces(l2_cfg, l2_v, &st.circ, &st.vis, &st.ops, pfs, sts, st.span)?;
    let pf = st.prep.prove(&traces).map_err(|e| anyhow::anyhow!("L3 prove: {e:?}"))?;
    Ok((pf, stmt))
}

struct PreparedOuterSeal {
    circ: Circuit<Challenge>,
    vis: Vec<BinVis>,
    ops: Vec<Vec<NonPrimitiveOpId>>,
    prep: PreparedCircuitProver<OutConfig>,
    verifier: OuterSealVerifier,
    chain_id: u32,
    total_n: usize,
}

#[inline(never)]
fn prepare_outer_seal(
    chain_id: u32,
    total_n: usize,
    bridge_cfg: &BinCfg,
    bridge_v: &CircuitVerifier<BinCfg>,
    sample_pf: &BatchStarkProof<BinCfg>,
    sample_st: &[F],
    out_arity: usize,
    bridge_span: usize,
) -> Result<PreparedOuterSeal> {
    let p2_w16_sh = Poseidon2Config::KOALA_BEAR_D4_W16.for_shared_challenger_table();
    let d3 = bridge_cfg.descriptor();
    let vp3 = FriVerifierParams::with_mmcs(
        d3.log_blowup() as usize,
        d3.log_final_poly_len() as usize,
        d3.max_log_arity() as usize,
        d3.commit_pow_bits() as usize,
        d3.query_pow_bits() as usize,
        d3.num_queries() as usize,
        Poseidon2Config::KOALA_BEAR_D4_W16,
    );
    let mut cbo = CircuitBuilder::<Challenge>::new();
    cbo.enable_poseidon2_perm::<KoalaBearD4Width16, _>(
        generate_poseidon2_trace::<Challenge, KoalaBearD4Width16>,
        default_koalabear_poseidon2_16(),
    );
    cbo.enable_recompose::<F>(generate_recompose_trace::<F, Challenge>);
    let stmt_idx3 = bridge_v.statement_layout().table_instance().unwrap();
    let mut vis = Vec::with_capacity(out_arity);
    let mut ops = Vec::with_capacity(out_arity);
    let mut do_list = Vec::with_capacity(out_arity);
    for _ in 0..out_arity {
        let (vi, op) = verify_pinned_batch_child::<
            BinCfg,
            InputProofTargets<F, Challenge, RecBinMmcs>,
            BinFriTargets,
        >(bridge_v, &mut cbo, sample_pf, sample_st, &vp3)?;
        let st = &vi.air_public_targets[stmt_idx3];
        constrain_target_const(&mut cbo, st[8], F::from_u32(bridge_span as u32));
        do_list.push(std::array::from_fn(|k| st[k]));
        vis.push(vi);
        ops.push(op);
    }
    let rooto = hash_node_circuit(&mut cbo, &do_list, total_n);
    let ctx_t: [CTarget; 8] = std::array::from_fn(|_| cbo.public_input());
    let payout_t: [CTarget; 8] = std::array::from_fn(|_| cbo.public_input());
    let final_d = hash_outer_circuit(&mut cbo, chain_id, rooto, total_n, &ctx_t, &payout_t);
    let expo: Vec<_> = final_d.into_iter().map(StatementExport::Base).collect();
    let schemao = cbo
        .set_statement_exports::<F>(&expo)
        .map_err(|e| anyhow::anyhow!("outer schema: {e:?}"))?;
    let circ = cbo.build().map_err(|e| anyhow::anyhow!("outer build: {e:?}"))?;
    let prepso: Vec<Box<dyn NpoPreprocessor<F>>> = vec![
        Box::new(Poseidon2SharedPreprocessor::new(vec![p2_w16_sh])),
        Box::new(RecomposePreprocessor::new(true)),
        Box::new(StatementPreprocessor::new(schemao.clone())),
    ];
    let mut abo = poseidon2_air_builders_for_configs::<OutConfig, 4>(vec![p2_w16_sh]);
    abo.push(Box::new(RecomposeAirBuilder::<4>::new(1, true)));
    abo.push(Box::new(StatementAirBuilder::<4>::new(schemao.clone())));
    let mut po = BatchStarkProver::new(make_out_cfg())
        .with_table_packing(TablePacking::new(1, 2).with_fri_params(OUTER_LOG_BLOWUP, OUTER_CAP_HEIGHT))
        .with_alu_variant(AirVariant::Baseline);
    po.register_table_prover(Box::new(Poseidon2Prover::new(p2_w16_sh, ConstraintProfile::Standard)));
    po.register_table_prover(Box::new(RecomposeProver::<4>::new(1, true)));
    po.register_table_prover(Box::new(StatementProver::<4>::new(schemao)));
    let prep = po
        .prepare_circuit::<Challenge, 4>(&circ, &prepso, &abo, ConstraintProfile::Standard)
        .map_err(|e| anyhow::anyhow!("outer prepare: {e:?}"))?;
    let verifier = prep.verifier();
    Ok(PreparedOuterSeal { circ, vis, ops, prep, verifier, chain_id, total_n })
}

#[inline(never)]
fn prove_outer_seal(
    st: &PreparedOuterSeal,
    bridge_cfg: &BinCfg,
    bridge_v: &CircuitVerifier<BinCfg>,
    pfs: &[&BatchStarkProof<BinCfg>],
    sts: &[&[F]],
    context_hash: [u8; 32],
    prover_payout: [u8; 32],
) -> Result<(OuterSealProof, KoalaDigest)> {
    let ctx_koala = bytes32_to_koala_hashed(&context_hash);
    let payout_koala = bytes32_to_koala_hashed(&prover_payout);
    let s3_digs: Vec<[F; 8]> = sts.iter().map(|s| s[0..8].try_into().unwrap()).collect();
    let root_val = hash_node_native(&s3_digs, st.total_n);
    let out_stmt = compute_outer_statement(st.chain_id, root_val, st.total_n, ctx_koala, payout_koala);
    let mut pis = Vec::new();
    let mut privs = Vec::new();
    for (j, vi) in st.vis.iter().enumerate() {
        let tpis3 = bridge_v
            .table_public_values(sts[j])
            .map_err(|e| anyhow::anyhow!("bridge tpis: {e:?}"))?;
        let (pi, pr) = vi.pack_values(&tpis3, &pfs[j].proof, bridge_v.common_data());
        pis.extend(pi);
        privs.extend(pr);
    }
    for x in ctx_koala {
        pis.push(Challenge::from(x));
    }
    for x in payout_koala {
        pis.push(Challenge::from(x));
    }
    let mut runnero = st.circ.runner();
    runnero.set_public_inputs(&pis).map_err(|e| anyhow::anyhow!("outer pub: {e:?}"))?;
    runnero.set_private_inputs(&privs).map_err(|e| anyhow::anyhow!("outer priv: {e:?}"))?;
    for (j, op) in st.ops.iter().enumerate() {
        set_bin_priv(bridge_cfg, bridge_v, pfs[j], sts[j], &mut runnero, op)?;
    }
    let traceso = runnero.run().map_err(|e| anyhow::anyhow!("outer run: {e:?}"))?;
    let proofo = st.prep.prove(&traceso).map_err(|e| anyhow::anyhow!("outer prove: {e:?}"))?;
    // Outer seal is cryptographically cold-verified via `verify_koala_batch_seal` (`ColdOuterSealVerifier`).
    let _ = out_stmt;
    Ok((proofo, root_val))
}

/// Aggregates `shape.batch_size()` independent blinded KoalaBear wallet leaf proofs into one
/// compact `BLAKE3-256` outer batch seal (`KoalaBatchSeal`) and its `<= 4,096 B` verifier descriptor,
/// binding `context_hash` and the winning worker's `prover_payout` commitment inside the seal.
///
/// The aggregator sees ONLY public wallet leaf proofs and public statements — zero private traces!
enum CachedStages {
    Small {
        st1: PreparedL1Bin,
        sto: PreparedOuterSeal,
        descriptor_bytes: Vec<u8>,
    },
    Large {
        st1: PreparedL1Quat,
        st2: PreparedL2Quat,
        st3: PreparedL3Bin,
        sto: PreparedOuterSeal,
        descriptor_bytes: Vec<u8>,
    },
}

fn cached_stages_map() -> &'static Mutex<HashMap<(u32, u32), Arc<CachedStages>>> {
    static CACHE: OnceLock<Mutex<HashMap<(u32, u32), Arc<CachedStages>>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn get_or_build_stages(
    chain_id: u32,
    shape: BatchTreeShape,
    sample_raw: Option<(&[u8], [F; PUB_N])>,
) -> Result<Arc<CachedStages>> {
    let key = (chain_id, shape.batch_size() as u32);
    if let Some(cached) = cached_stages_map().lock().unwrap().get(&key).cloned() {
        return Ok(cached);
    }
    let owned_sample: (Vec<u8>, [F; PUB_N]);
    let (raw_leaf, pvs) = match sample_raw {
        Some(s) => s,
        None => {
            let (raw, pub_in) = make_bench_leaf_pair(1, false)?;
            owned_sample = (raw, pub_in.to_felts());
            (owned_sample.0.as_slice(), owned_sample.1)
        }
    };
    let decode_one = || -> Result<(LeafProof, [F; PUB_N])> {
        let lp = decode_koala_leaf_proof(raw_leaf)
            .map_err(|e| anyhow::anyhow!("decode sample leaf: {e}"))?;
        Ok((lp, pvs))
    };
    let n = shape.batch_size();
    let built = match shape {
        BatchTreeShape::Compact2 | BatchTreeShape::Standard16 => {
            let dummy_leaves: Vec<(LeafProof, [F; PUB_N])> = (0..n)
                .map(|_| decode_one())
                .collect::<Result<Vec<_>>>()?;
            let st1 = prepare_l1_bin(chain_id, n, &dummy_leaves[0].0)?;
            let (pf1, stmt1) = prove_l1_bin(&st1, chain_id, &dummy_leaves)?;
            let sto = prepare_outer_seal(
                chain_id,
                n,
                &st1.cfg,
                &st1.verifier,
                &pf1,
                &stmt1,
                1,
                n,
            )?;
            let descriptor_bytes = encode_koala_descriptor(chain_id, n as u32, &sto.verifier)?;
            Arc::new(CachedStages::Small {
                st1,
                sto,
                descriptor_bytes,
            })
        }
        BatchTreeShape::Batch256 | BatchTreeShape::Batch1024 => {
            let dummy_l1: Vec<(LeafProof, [F; PUB_N])> = (0..16)
                .map(|_| decode_one())
                .collect::<Result<Vec<_>>>()?;
            let st1 = prepare_l1_quat(chain_id, &dummy_l1[0].0)?;
            let (pf1, stmt1) = prove_l1_quat(&st1, chain_id, &dummy_l1)?;
            let st2 = prepare_l2_quat(&st1.cfg, &st1.verifier, &pf1, &stmt1)?;
            let l1_p_refs = vec![&pf1; 8];
            let l1_s_refs = vec![stmt1.as_slice(); 8];
            let (pf2, stmt2) =
                prove_l2_quat(&st2, &st1.cfg, &st1.verifier, &l1_p_refs, &l1_s_refs)?;
            let (l3_arity, num_l3) = match shape {
                BatchTreeShape::Batch256 => (2usize, 1usize),
                BatchTreeShape::Batch1024 => (4usize, 2usize),
                _ => unreachable!(),
            };
            let st3 = prepare_l3_bin(&st2.cfg, &st2.verifier, &pf2, &stmt2, l3_arity)?;
            let l2_p_refs = vec![&pf2; l3_arity];
            let l2_s_refs = vec![stmt2.as_slice(); l3_arity];
            let (pf3, stmt3) =
                prove_l3_bin(&st3, &st2.cfg, &st2.verifier, &l2_p_refs, &l2_s_refs)?;
            let sto = prepare_outer_seal(
                chain_id,
                n,
                &st3.cfg,
                &st3.verifier,
                &pf3,
                &stmt3,
                num_l3,
                st3.span,
            )?;
            let descriptor_bytes = encode_koala_descriptor(chain_id, n as u32, &sto.verifier)?;
            Arc::new(CachedStages::Large {
                st1,
                st2,
                st3,
                sto,
                descriptor_bytes,
            })
        }
    };
    let mut map = cached_stages_map().lock().unwrap();
    Ok(map.entry(key).or_insert_with(|| built.clone()).clone())
}

/// Returns the deterministic canonical `FTDESC01` verifier descriptor bytes for `(chain_id, shape)`,
/// cached in RAM across all subsequent verifications and aggregations.
pub fn canonical_koala_descriptor(chain_id: u32, shape: BatchTreeShape) -> Result<Vec<u8>> {
    ensure!(
        chain_id < KOALABEAR_MODULUS,
        "chain_id {chain_id} >= KOALABEAR_MODULUS {KOALABEAR_MODULUS}"
    );
    let stages = get_or_build_stages(chain_id, shape, None)?;
    Ok(match stages.as_ref() {
        CachedStages::Small {
            descriptor_bytes, ..
        }
        | CachedStages::Large {
            descriptor_bytes, ..
        } => descriptor_bytes.clone(),
    })
}

/// Aggregates `shape.batch_size()` real shielded wallet leaf proofs into a single compact
/// `BLAKE3-256` outer `KoalaBatchSeal` + canonical `FTDESC01` verifier descriptor (`<= 4,096 B`).
///
/// Uses cached stage provers and Rayon shard parallelism across leaf verification, L1, L2, and L3
/// so multi-core AVX-512/NEON prover workers saturate every physical core cleanly.
pub fn aggregate_koala_batch(
    chain_id: u32,
    shape: BatchTreeShape,
    leaves: &[(&[u8], &KoalaPublic)],
    context_hash: [u8; 32],
    prover_payout: [u8; 32],
) -> Result<(KoalaBatchSeal, Vec<u8>)> {
    use rayon::prelude::*;

    ensure!(
        chain_id < KOALABEAR_MODULUS,
        "chain_id {chain_id} >= KOALABEAR_MODULUS {KOALABEAR_MODULUS}"
    );
    let n = shape.batch_size();
    ensure!(
        leaves.len() == n,
        "expected {n} leaf proofs for {shape:?}, got {}",
        leaves.len()
    );

    let air = FortV05KoalaAir;
    let prep_vk = koala_leaf_preprocessed_vk();
    let decoded_leaves: Vec<(LeafProof, [F; PUB_N])> = leaves
        .par_iter()
        .enumerate()
        .map(|(i, (raw, pub_in))| -> Result<(LeafProof, [F; PUB_N])> {
            ensure!(
                pub_in.nf0 != pub_in.nf1,
                "leaf {i} has duplicate nullifiers (nf0 == nf1)"
            );
            let lp = decode_koala_leaf_proof(raw)
                .map_err(|e| anyhow::anyhow!("leaf {i} decode failed: {e}"))?;
            let pvs = pub_in.to_felts();
            let (leaf_cfg, _, _, _) = make_leaf_config([0u8; 32]);
            p3_uni_stark::verify_with_preprocessed(&leaf_cfg, &air, &lp, &pvs, Some(prep_vk))
                .map_err(|e| anyhow::anyhow!("leaf {i} verification failed: {e:?}"))?;
            Ok((lp, pvs))
        })
        .collect::<Result<Vec<_>>>()?;

    let stages = get_or_build_stages(chain_id, shape, Some((leaves[0].0, decoded_leaves[0].1)))?;

    let (proofo, root_val, descriptor_bytes) = match stages.as_ref() {
        CachedStages::Small {
            st1,
            sto,
            descriptor_bytes,
        } => {
            let (pf1, stmt1) = prove_l1_bin(st1, chain_id, &decoded_leaves)?;
            let bp_refs = vec![&pf1];
            let bs_refs = vec![stmt1.as_slice()];
            let (proofo, root_val) = prove_outer_seal(
                sto,
                &st1.cfg,
                &st1.verifier,
                &bp_refs,
                &bs_refs,
                context_hash,
                prover_payout,
            )?;
            (proofo, root_val, descriptor_bytes.clone())
        }
        CachedStages::Large {
            st1,
            st2,
            st3,
            sto,
            descriptor_bytes,
        } => {
            let l1_results: Vec<_> = decoded_leaves
                .par_chunks_exact(16)
                .map(|chunk| prove_l1_quat(st1, chain_id, chunk))
                .collect::<Result<Vec<_>>>()?;
            let (l1_pfs, l1_sts): (Vec<_>, Vec<_>) = l1_results.into_iter().unzip();

            let num_l2 = l1_pfs.len() / 8;
            let l2_results: Vec<_> = (0..num_l2)
                .into_par_iter()
                .map(|g| {
                    let p_refs: Vec<_> = (0..8).map(|j| &l1_pfs[g * 8 + j]).collect();
                    let s_refs: Vec<_> = (0..8).map(|j| l1_sts[g * 8 + j].as_slice()).collect();
                    prove_l2_quat(st2, &st1.cfg, &st1.verifier, &p_refs, &s_refs)
                })
                .collect::<Result<Vec<_>>>()?;
            let (l2_pfs, l2_sts): (Vec<_>, Vec<_>) = l2_results.into_iter().unzip();

            let (l3_arity, num_l3) = match shape {
                BatchTreeShape::Batch256 => (2usize, 1usize),
                BatchTreeShape::Batch1024 => (4usize, 2usize),
                _ => unreachable!(),
            };
            let l3_results: Vec<_> = (0..num_l3)
                .into_par_iter()
                .map(|g| {
                    let p_refs: Vec<_> = (0..l3_arity).map(|j| &l2_pfs[g * l3_arity + j]).collect();
                    let s_refs: Vec<_> = (0..l3_arity)
                        .map(|j| l2_sts[g * l3_arity + j].as_slice())
                        .collect();
                    prove_l3_bin(st3, &st2.cfg, &st2.verifier, &p_refs, &s_refs)
                })
                .collect::<Result<Vec<_>>>()?;
            let (l3_pfs, l3_sts): (Vec<_>, Vec<_>) = l3_results.into_iter().unzip();

            let bp_refs: Vec<_> = l3_pfs.iter().collect();
            let bs_refs: Vec<_> = l3_sts.iter().map(Vec::as_slice).collect();
            let (proofo, root_val) = prove_outer_seal(
                sto,
                &st3.cfg,
                &st3.verifier,
                &bp_refs,
                &bs_refs,
                context_hash,
                prover_payout,
            )?;
            (proofo, root_val, descriptor_bytes.clone())
        }
    };

    let verifier_id = descriptor_verifier_id(&descriptor_bytes);
    let seal_bytes = encode_outer_seal(&proofo)?;
    let seal = KoalaBatchSeal {
        chain_id,
        batch_size: n as u32,
        statements_root: super::hash::koala_digest_to_bytes32(&root_val),
        context_hash,
        prover_payout,
        verifier_id,
        seal_bytes,
    };
    verify_koala_batch_seal(&descriptor_bytes, &seal)?;
    Ok((seal, descriptor_bytes))
}

/// Exact per-stage timing and byte-budget measurements for a production 4-level `Batch1024`
/// (`L1(16) -> L2(128) -> L3(512) -> Outer BLAKE3-256(1024)`) proof tree.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KoalaStageEconomics {
    pub leaf_bytes: usize,
    pub wallet_payment_ms: f64,
    pub wallet_contract_ms: f64,
    pub wallet_verify_ms: f64,
    pub l1_16_ms: f64,
    pub l2_128_ms: f64,
    pub l3_512_ms: f64,
    pub outer_1024_ms: f64,
    pub agg_ms_per_tx: f64,
    pub l1_share_fraction: f64,
    pub seal_bytes: usize,
    pub descriptor_bytes: usize,
    pub cold_verify_ms: f64,
    pub verifier_id_hex: String,
}

#[inline(never)]
fn make_bench_leaf_pair(seed: u8, is_contract: bool) -> Result<(Vec<u8>, KoalaPublic)> {
    use super::air::{derive_koala_public, KoalaOutputNote, KoalaSpendInput, KoalaWitness};
    use super::hash::{
        bytes32_to_koala_hashed, koala_asset_id_to_digest, koala_derive_spend_pk,
        koala_derive_stealth_pk_hash, koala_derive_stealth_tweak, koala_tag_salt_to_digest,
        koala_target_contract_to_digest, KOALA_TREE_DEPTH,
    };
    use super::prover::prove_koala_shielded_leaf;
    use p3_koala_bear::KoalaBear;

    let sk_raw = [seed.wrapping_add(0x11); 32];
    let (sk, spk) = koala_derive_spend_pk(&sk_raw);
    let ss_raw = [seed.wrapping_add(0x22); 32];
    let blind_raw = [seed.wrapping_add(0x33); 32];
    let tweak = koala_derive_stealth_tweak(&ss_raw, &blind_raw);
    let blind = bytes32_to_koala_hashed(&blind_raw);
    let stealth = koala_derive_stealth_pk_hash(&spk, &tweak);
    let asset = koala_asset_id_to_digest(&[0u8; 32]);
    let in_val = 5_000_000_000_000u128;

    let mut siblings = [(false, [KoalaBear::ZERO; 8]); KOALA_TREE_DEPTH];
    for (lvl, slot) in siblings.iter_mut().enumerate() {
        let dir = ((seed as usize + lvl) & 1) == 1;
        let sib = bytes32_to_koala_hashed(&[(lvl as u8).wrapping_add(seed); 32]);
        *slot = (dir, sib);
    }

    let dummy_tweak =
        koala_derive_stealth_tweak(&[seed.wrapping_add(0x44); 32], &[seed.wrapping_add(0x55); 32]);
    let dummy_blind = bytes32_to_koala_hashed(&[seed.wrapping_add(0x66); 32]);
    let (target_raw, salt_opt, attached_val, disc_opt, fee) = if is_contract {
        ([0xAB; 32], None, 250_000_000u128, Some(250_000_000u128), 10_000_000u128)
    } else {
        ([0u8; 32], Some([seed.wrapping_add(0x77); 32]), 0u128, None, 5_000_000u128)
    };
    let send_val = if is_contract { 0u128 } else { 1_000_000_000_000u128 };
    let change_val = in_val - send_val - attached_val - fee;

    let w = KoalaWitness {
        spend_key: sk,
        inputs: [
            KoalaSpendInput {
                active: true,
                value: in_val,
                tweak,
                blinding: blind,
                merkle_siblings: siblings,
            },
            KoalaSpendInput {
                active: false,
                value: 0,
                tweak: dummy_tweak,
                blinding: dummy_blind,
                merkle_siblings: [(false, [KoalaBear::ZERO; 8]); KOALA_TREE_DEPTH],
            },
        ],
        outputs: [
            KoalaOutputNote {
                owner_pk: bytes32_to_koala_hashed(&[seed.wrapping_add(0x88); 32]),
                value: send_val,
                blinding: bytes32_to_koala_hashed(&[seed.wrapping_add(0x89); 32]),
            },
            KoalaOutputNote {
                owner_pk: stealth,
                value: change_val,
                blinding: bytes32_to_koala_hashed(&[seed.wrapping_add(0x8A); 32]),
            },
        ],
        fee,
        attached_value: attached_val,
        attached_blinding: bytes32_to_koala_hashed(&[seed.wrapping_add(0x99); 32]),
        tag_salt: koala_tag_salt_to_digest(salt_opt.as_ref()),
    };
    let pub_in = derive_koala_public(
        &w,
        asset,
        koala_target_contract_to_digest(&target_raw),
        disc_opt,
        bytes32_to_koala_hashed(&[seed.wrapping_add(0xA1); 32]),
    );
    let proof = prove_koala_shielded_leaf(&w, &pub_in, [seed.wrapping_add(0xC3); 32])
        .map_err(|e| anyhow::anyhow!("bench leaf prove: {e}"))?;
    Ok((proof, pub_in))
}

/// Benchmarks every stage of the production v0.5.0 `Batch1024` 4-level recursive pipeline.
/// Run with `RAYON_NUM_THREADS=1` for exact uncontended per-core `core-ms/tx`.
pub fn benchmark_koala_1024_stages() -> Result<KoalaStageEconomics> {
    use std::time::Instant;

    let chain_id = 4314u32;
    let mut leaves: Vec<(Vec<u8>, KoalaPublic)> = Vec::with_capacity(16);
    let mut pay_ms = Vec::new();
    let mut ctl_ms = Vec::new();
    let mut vfy_ms = Vec::new();

    let _ = make_bench_leaf_pair(0xFE, false)?;
    for i in 0..16u8 {
        let is_contract = (i & 1) == 1;
        let t0 = Instant::now();
        let (pf, pub_in) = make_bench_leaf_pair(i.wrapping_add(1), is_contract)?;
        let dt = t0.elapsed().as_secs_f64() * 1000.0;
        if is_contract {
            ctl_ms.push(dt);
        } else {
            pay_ms.push(dt);
        }
        let tv = Instant::now();
        super::prover::verify_koala_shielded_leaf(&pf, &pub_in)
            .map_err(|e| anyhow::anyhow!("bench leaf verify: {e}"))?;
        vfy_ms.push(tv.elapsed().as_secs_f64() * 1000.0);
        leaves.push((pf, pub_in));
    }
    let leaf_bytes = leaves[0].0.len();
    let avg = |xs: &[f64]| xs.iter().sum::<f64>() / xs.len() as f64;
    let wallet_payment_ms = avg(&pay_ms);
    let wallet_contract_ms = avg(&ctl_ms);
    let wallet_verify_ms = avg(&vfy_ms);

    let decoded_leaves: Vec<(LeafProof, [F; PUB_N])> = leaves
        .iter()
        .map(|(b, p)| Ok((decode_koala_leaf_proof(b).map_err(|e| anyhow::anyhow!(e))?, p.to_felts())))
        .collect::<Result<Vec<_>>>()?;

    let st1 = prepare_l1_quat(chain_id, &decoded_leaves[0].0)?;
    let (pf1, stmt1) = prove_l1_quat(&st1, chain_id, &decoded_leaves)?;
    let mut l1_times = Vec::new();
    for _ in 0..3 {
        let t0 = Instant::now();
        let _ = prove_l1_quat(&st1, chain_id, &decoded_leaves)?;
        l1_times.push(t0.elapsed().as_secs_f64() * 1000.0);
    }
    let l1_16_ms = avg(&l1_times);

    let st2 = prepare_l2_quat(&st1.cfg, &st1.verifier, &pf1, &stmt1)?;
    let l1_prefs = vec![&pf1; 8];
    let l1_srefs = vec![stmt1.as_slice(); 8];
    let (pf2, stmt2) = prove_l2_quat(&st2, &st1.cfg, &st1.verifier, &l1_prefs, &l1_srefs)?;
    let mut l2_times = Vec::new();
    for _ in 0..2 {
        let t0 = Instant::now();
        let _ = prove_l2_quat(&st2, &st1.cfg, &st1.verifier, &l1_prefs, &l1_srefs)?;
        l2_times.push(t0.elapsed().as_secs_f64() * 1000.0);
    }
    let l2_128_ms = avg(&l2_times);

    let st3 = prepare_l3_bin(&st2.cfg, &st2.verifier, &pf2, &stmt2, 4)?;
    let l2_prefs = vec![&pf2; 4];
    let l2_srefs = vec![stmt2.as_slice(); 4];
    let (pf3, stmt3) = prove_l3_bin(&st3, &st2.cfg, &st2.verifier, &l2_prefs, &l2_srefs)?;
    let mut l3_times = Vec::new();
    for _ in 0..2 {
        let t0 = Instant::now();
        let _ = prove_l3_bin(&st3, &st2.cfg, &st2.verifier, &l2_prefs, &l2_srefs)?;
        l3_times.push(t0.elapsed().as_secs_f64() * 1000.0);
    }
    let l3_512_ms = avg(&l3_times);

    let sto = prepare_outer_seal(chain_id, 1024, &st3.cfg, &st3.verifier, &pf3, &stmt3, 2, 512)?;
    let l3_prefs = vec![&pf3; 2];
    let l3_srefs = vec![stmt3.as_slice(); 2];
    let context_hash = [0x42u8; 32];
    let prover_payout = [0x77u8; 32];
    let (proofo, root_val) = prove_outer_seal(
        &sto,
        &st3.cfg,
        &st3.verifier,
        &l3_prefs,
        &l3_srefs,
        context_hash,
        prover_payout,
    )?;
    let mut out_times = Vec::new();
    for _ in 0..2 {
        let t0 = Instant::now();
        let _ = prove_outer_seal(
            &sto,
            &st3.cfg,
            &st3.verifier,
            &l3_prefs,
            &l3_srefs,
            context_hash,
            prover_payout,
        )?;
        out_times.push(t0.elapsed().as_secs_f64() * 1000.0);
    }
    let outer_1024_ms = avg(&out_times);

    let descriptor_bytes = encode_koala_descriptor(chain_id, 1024, &sto.verifier)?;
    let verifier_id = descriptor_verifier_id(&descriptor_bytes);
    let seal_bytes = encode_outer_seal(&proofo)?;
    let seal = KoalaBatchSeal {
        chain_id,
        batch_size: 1024,
        statements_root: super::hash::koala_digest_to_bytes32(&root_val),
        context_hash,
        prover_payout,
        verifier_id,
        seal_bytes: seal_bytes.clone(),
    };
    verify_koala_batch_seal(&descriptor_bytes, &seal)?;
    let mut cv_times = Vec::new();
    for _ in 0..10 {
        let t0 = Instant::now();
        verify_koala_batch_seal(&descriptor_bytes, &seal)?;
        cv_times.push(t0.elapsed().as_secs_f64() * 1000.0);
    }
    let cold_verify_ms = avg(&cv_times);

    let l1_per_tx = l1_16_ms / 16.0;
    let agg_ms_per_tx = l1_per_tx + l2_128_ms / 128.0 + l3_512_ms / 512.0 + outer_1024_ms / 1024.0;
    let l1_share_fraction = l1_per_tx / agg_ms_per_tx;

    Ok(KoalaStageEconomics {
        leaf_bytes,
        wallet_payment_ms,
        wallet_contract_ms,
        wallet_verify_ms,
        l1_16_ms,
        l2_128_ms,
        l3_512_ms,
        outer_1024_ms,
        agg_ms_per_tx,
        l1_share_fraction,
        seal_bytes: seal_bytes.len(),
        descriptor_bytes: descriptor_bytes.len(),
        cold_verify_ms,
        verifier_id_hex: hex::encode(verifier_id),
    })
}

/// Prepares the real `L1(16)` aggregation circuit once, synchronizes sibling worker processes
/// via `ready_file`/`go_file`, and runs `iters` real `L1(16)` prove+verify iterations.
pub fn benchmark_l1_worker_loop(
    iters: usize,
    ready_file: Option<&std::path::Path>,
    go_file: Option<&std::path::Path>,
) -> Result<f64> {
    use std::time::{Duration, Instant};

    let chain_id = 4314u32;
    let mut decoded_leaves: Vec<(LeafProof, [F; PUB_N])> = Vec::with_capacity(16);
    for i in 0..16u8 {
        let (pf, pub_in) = make_bench_leaf_pair(i.wrapping_add(1), (i & 1) == 1)?;
        decoded_leaves.push((
            decode_koala_leaf_proof(&pf).map_err(|e| anyhow::anyhow!(e))?,
            pub_in.to_felts(),
        ));
    }
    let st1 = prepare_l1_quat(chain_id, &decoded_leaves[0].0)?;
    let _ = prove_l1_quat(&st1, chain_id, &decoded_leaves)?;
    if let Some(rf) = ready_file {
        std::fs::write(rf, b"ready")?;
    }
    if let Some(gf) = go_file {
        while !gf.exists() {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    let t0 = Instant::now();
    for _ in 0..iters {
        let _ = prove_l1_quat(&st1, chain_id, &decoded_leaves)?;
    }
    Ok(t0.elapsed().as_secs_f64() * 1000.0)
}

#[cfg(test)]
mod descriptor_audit_tests {
    use super::*;

    fn encode_raw_desc(desc: &CompactKoalaDescriptor) -> Vec<u8> {
        let mut out = DESC_WIRE_MAGIC.to_vec();
        out.extend_from_slice(&postcard::to_allocvec(desc).unwrap());
        out
    }

    fn base_desc() -> CompactKoalaDescriptor {
        CompactKoalaDescriptor {
            chain_id: 4314,
            batch_size: 2,
            table_packing: TablePacking::new(1, 2)
                .with_fri_params(OUTER_LOG_BLOWUP, OUTER_CAP_HEIGHT),
            rows: RowCounts::new([16, 16, 16]),
            trace_degree_bits: vec![8, 8, 8, 8],
            non_primitives: vec![NpoWire::Statement { public_width: 8 }],
            statement_table_instance: 3,
            preprocessed: GlobalPrepWire {
                roots: vec![[0u8; 32]; 1 << OUTER_CAP_HEIGHT],
                instances: vec![None, None, None, None],
                matrix_to_instance: vec![],
            },
        }
    }

    fn mutated_packing(field: &str, val: usize) -> TablePacking {
        let mut v = serde_json::to_value(
            TablePacking::new(1, 2).with_fri_params(OUTER_LOG_BLOWUP, OUTER_CAP_HEIGHT),
        )
        .unwrap();
        v[field] = serde_json::json!(val);
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn malformed_descriptors_return_err_with_zero_panics() {
        // 1. public_lanes = 0 and 65 (exceeds ceiling 64)
        let mut d = base_desc();
        d.table_packing = mutated_packing("public_lanes", 0);
        assert!(decode_koala_descriptor(&encode_raw_desc(&d)).is_err());
        let mut d = base_desc();
        d.table_packing = mutated_packing("public_lanes", 65);
        assert!(decode_koala_descriptor(&encode_raw_desc(&d)).is_err());

        // 2. alu_lanes = 0 and 65
        let mut d = base_desc();
        d.table_packing = mutated_packing("alu_lanes", 0);
        assert!(decode_koala_descriptor(&encode_raw_desc(&d)).is_err());
        let mut d = base_desc();
        d.table_packing = mutated_packing("alu_lanes", 65);
        assert!(decode_koala_descriptor(&encode_raw_desc(&d)).is_err());

        // 3. horner_packed_steps = 0 and 17
        let mut d = base_desc();
        d.table_packing = mutated_packing("horner_packed_steps", 0);
        assert!(decode_koala_descriptor(&encode_raw_desc(&d)).is_err());
        let mut d = base_desc();
        d.table_packing = mutated_packing("horner_packed_steps", 17);
        assert!(decode_koala_descriptor(&encode_raw_desc(&d)).is_err());

        // 5. preprocessed.roots.len() = 3 (non-power-of-two -> would panic MerkleCap::new!) and 0
        let mut d = base_desc();
        d.preprocessed.roots = vec![[1u8; 32]; 3];
        assert!(decode_koala_descriptor(&encode_raw_desc(&d)).is_err());
        let mut d = base_desc();
        d.preprocessed.roots = vec![];
        assert!(decode_koala_descriptor(&encode_raw_desc(&d)).is_err());

        // 6. degree_bits = 1usize << 32 (on 64-bit) and 25 (> 24 ceiling)
        let mut d = base_desc();
        d.trace_degree_bits[0] = 25;
        assert!(decode_koala_descriptor(&encode_raw_desc(&d)).is_err());
        #[cfg(target_pointer_width = "64")]
        {
            let mut d = base_desc();
            d.trace_degree_bits[0] = 1usize << 32;
            assert!(decode_koala_descriptor(&encode_raw_desc(&d)).is_err());
        }

        // 7. RecomposeCoeff lanes = 0 and 65
        let mut d = base_desc();
        d.non_primitives = vec![
            NpoWire::RecomposeCoeff { rows: 16, lanes: 0 },
            NpoWire::Statement { public_width: 8 },
        ];
        d.statement_table_instance = 4;
        d.trace_degree_bits = vec![8, 8, 8, 8, 8];
        assert!(decode_koala_descriptor(&encode_raw_desc(&d)).is_err());
        let mut d = base_desc();
        d.non_primitives = vec![
            NpoWire::RecomposeCoeff { rows: 16, lanes: 65 },
            NpoWire::Statement { public_width: 8 },
        ];
        d.statement_table_instance = 4;
        d.trace_degree_bits = vec![8, 8, 8, 8, 8];
        assert!(decode_koala_descriptor(&encode_raw_desc(&d)).is_err());

        // 8. non_primitives.len() > 16
        let mut d = base_desc();
        d.non_primitives = vec![NpoWire::RecomposeCoeff { rows: 16, lanes: 1 }; 17];
        assert!(decode_koala_descriptor(&encode_raw_desc(&d)).is_err());

        // 9. unsupported batch_size and chain_id >= KOALABEAR_MODULUS
        let mut d = base_desc();
        d.batch_size = 3;
        assert!(decode_koala_descriptor(&encode_raw_desc(&d)).is_err());
        let mut d = base_desc();
        d.chain_id = KOALABEAR_MODULUS;
        assert!(decode_koala_descriptor(&encode_raw_desc(&d)).is_err());

        // 10. Trailing garbage bytes on descriptor
        let mut raw = encode_raw_desc(&base_desc());
        raw.push(0x42);
        assert!(decode_koala_descriptor(&raw).is_err());

        // 11. verify_host_stark with oversized proof and malformed FTSTMT01 never panics
        let oversized = vec![0u8; MAX_OUTER_SEAL_BYTES + 257];
        assert!(!super::super::verify_host_stark(&[0x55; 32], &oversized, &raw));
        let bad_stmt = encode_host_stark_seal_public_inputs(
            &encode_raw_desc(&base_desc()),
            4314,
            2,
            [0x11; 32],
            [0x22; 32],
            [0x33; 32],
        )
        .unwrap();
        let vid = descriptor_verifier_id(&encode_raw_desc(&base_desc()));
        assert!(!super::super::verify_host_stark(&vid, b"not-a-seal", &bad_stmt));
    }

    #[test]
    fn aggregate_rejects_noncanonical_chain_id() {
        assert!(aggregate_koala_batch(
            KOALABEAR_MODULUS,
            BatchTreeShape::Compact2,
            &[],
            [0u8; 32],
            [0u8; 32]
        )
        .is_err());
    }

    #[test]
    fn zk02_rejects_duplicate_nullifiers_in_aggregator_and_l1_circuit_and_preserves_l1_deg() {
        let (pf0, p0) = make_bench_leaf_pair(0x21, false).unwrap();
        let (pf1, p1) = make_bench_leaf_pair(0x22, true).unwrap();

        // 1. aggregate_koala_batch rejects pub_in.nf0 == pub_in.nf1 immediately.
        let mut dup_p1 = p1.clone();
        dup_p1.nf1 = dup_p1.nf0;
        assert!(aggregate_koala_batch(
            4314,
            BatchTreeShape::Compact2,
            &[(&pf0, &p0), (&pf1, &dup_p1)],
            [0x11; 32],
            [0x22; 32]
        )
        .is_err());

        // 2. Even bypassing aggregate_koala_batch, the L1 recursive circuit itself enforces nf0 != nf1
        //    and cannot be satisfied by any private inverse witness when nf0 == nf1.
        let lp0 = decode_koala_leaf_proof(&pf0).unwrap();
        let lp1 = decode_koala_leaf_proof(&pf1).unwrap();
        let (circ, _schema, vis, ops) = build_leaf_agg_circuit(4314, 2, &lp0).unwrap();
        let chunk = [(lp0, p0.to_felts()), (lp1, dup_p1.to_felts())];
        assert!(run_leaf_traces(4314, &circ, &vis, &ops, &chunk).is_err());

        // Manually feed arbitrary private inverse witness for the duplicate-nullifier leaf:
        // circuit runner MUST reject because `sum_k (nf0[k] - nf1[k]) * w[k] == 0 != 1`.
        let prep_vk = koala_leaf_preprocessed_vk();
        let mut pis = Vec::new();
        let mut privs = Vec::new();
        for (vi, (lp, pvs)) in vis.iter().zip(chunk.iter()) {
            let (pi, pr) = vi.pack_values(pvs, lp, &Some(prep_vk.commitment.clone()));
            pis.extend(pi);
            privs.extend(pr);
        }
        // Valid witness for leaf 0, arbitrary witness for leaf 1 (where nf0 == nf1).
        let pvs0 = p0.to_felts();
        let mut inv0 = [Challenge::ZERO; 8];
        let k0 = (0..8).find(|&k| pvs0[8 + k] != pvs0[16 + k]).unwrap();
        inv0[k0] = Challenge::from((pvs0[8 + k0] - pvs0[16 + k0]).inverse());
        privs.extend(inv0);
        privs.extend([Challenge::ONE; 8]);
        let mut runner = circ.runner();
        runner.set_public_inputs(&pis).unwrap();
        runner.set_private_inputs(&privs).unwrap();
        assert!(
            runner.run().is_err(),
            "L1 circuit must fail satisfaction when nf0 == nf1 regardless of private witness"
        );

        // 3. Verify L1_quat trace degree remains <= 16 (no FRI degree regression!).
        let st1 = prepare_l1_quat(4314, &chunk[0].0).unwrap();
        let l1_max_deg = st1
            .verifier
            .relation()
            .trace_degree_bits()
            .iter()
            .copied()
            .max()
            .unwrap_or(0);
        assert_eq!(
            l1_max_deg, 16,
            "L1_quat max trace degree regressed from 16 to {l1_max_deg}"
        );
    }
}
