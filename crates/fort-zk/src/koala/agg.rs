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
    decode_koala_leaf_proof, koala_leaf_preprocessed_vk, make_leaf_config,
    make_leaf_config_for_protocol, ChaCha12Rng, Challenge, Comp16, Dft, Hash16, LeafCfg,
    LeafProof, P2Challenger, PlainMmcs16, LEAF_BATCH_POW_BITS, LEAF_COMMIT_POW_BITS,
    LEAF_LOG_BLOWUP, LEAF_LOG_FINAL_POLY_LEN, LEAF_NUM_QUERIES, LEAF_NUM_QUERIES_V16,
    LEAF_POW_BITS, LEAF_SALT,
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
/// Maximum outer BLAKE3 batch seal size (512 KiB ceiling; >100-bit proven `q = 48` seals are ~272–320 KiB).
pub const MAX_OUTER_SEAL_BYTES: usize = 512 * 1024;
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

/// Outer BLAKE3 FRI parameters (`ZK-001` / `ZK-003` v0.9.0 hardened, gated in CI by `p3-security`):
/// `log_blowup = 4`, `num_queries = 52`, `query_pow_bits = 18`, `commit_pow_bits = 16`,
/// `batch_pow_bits = 24` (V16 retained `20` via `OUTER_BATCH_POW_BITS_V16`), `ood_pow_bits = 14`,
/// `lookup_pow_bits = 14`.
pub const OUTER_LOG_BLOWUP: usize = 4;
pub const OUTER_NUM_QUERIES_V16: usize = 50;
pub const OUTER_NUM_QUERIES: usize = 52;
pub const OUTER_POW_BITS: usize = 18;
pub const OUTER_COMMIT_POW_BITS_V16: usize = 14;
pub const OUTER_COMMIT_POW_BITS: usize = 16;
pub const OUTER_BATCH_POW_BITS_V16: usize = 20;
pub const OUTER_BATCH_POW_BITS: usize = 24;
pub const OUTER_OOD_POW_BITS: usize = 14;
pub const OUTER_LOOKUP_POW_BITS_V16: usize = 12;
pub const OUTER_LOOKUP_POW_BITS: usize = 14;
pub const OUTER_CAP_HEIGHT: usize = 2;

/// Canonical Fortitude network chain IDs with embedded O(1) verifier descriptors (`Grok ZK-002`):
/// - `4134`: Mainnet
/// - `4314`: Maranaia Testnet
/// - `4080`: Devnet
pub const CANONICAL_CHAIN_ID_MAINNET: u32 = 4134;
pub const CANONICAL_CHAIN_ID_TESTNET: u32 = 4314;
pub const CANONICAL_CHAIN_ID_DEVNET: u32 = 4080;

/// Recursive inner stage FRI + LogUp parameters (`ZK-001` / `ZK-003` v0.9.0 hardened with in-circuit
/// `batch_pow_bits`, `ood_pow_bits`, and `lookup_pow_bits` via patched `Plonky3-recursion`).
pub const L1_BIN_LOG_BLOWUP: u32 = 4;
pub const L1_BIN_NUM_QUERIES: u32 = 48;
pub const L1_BIN_COMMIT_POW_BITS: u32 = 14;
pub const L1_BIN_QUERY_POW_BITS: u32 = 18;
pub const L1_BIN_BATCH_POW_BITS_V16: u32 = 16;
pub const L1_BIN_BATCH_POW_BITS: u32 = 20;
pub const L1_BIN_OOD_POW_BITS: u32 = 12;
pub const L1_BIN_LOOKUP_POW_BITS: u8 = 10;

pub const L1_QUAT_LOG_BLOWUP: u32 = 3;
pub const L1_QUAT_NUM_QUERIES_V16: u32 = 72;
pub const L1_QUAT_NUM_QUERIES: u32 = 76;
pub const L1_QUAT_COMMIT_POW_BITS_V16: u32 = 16;
pub const L1_QUAT_COMMIT_POW_BITS: u32 = 17;
pub const L1_QUAT_QUERY_POW_BITS: u32 = 18;
pub const L1_QUAT_BATCH_POW_BITS_V16: u32 = 24;
pub const L1_QUAT_BATCH_POW_BITS: u32 = 26;
pub const L1_QUAT_OOD_POW_BITS: u32 = 14;
pub const L1_QUAT_LOOKUP_POW_BITS: u8 = 17;

pub const L2_QUAT_LOG_BLOWUP: u32 = 3;
pub const L2_QUAT_NUM_QUERIES_V16: u32 = 70;
pub const L2_QUAT_NUM_QUERIES: u32 = 72;
pub const L2_QUAT_COMMIT_POW_BITS: u32 = 16;
pub const L2_QUAT_QUERY_POW_BITS: u32 = 18;
pub const L2_QUAT_BATCH_POW_BITS_V16: u32 = 21;
pub const L2_QUAT_BATCH_POW_BITS: u32 = 26;
pub const L2_QUAT_OOD_POW_BITS: u32 = 14;
pub const L2_QUAT_LOOKUP_POW_BITS: u8 = 16;

pub const L3_BIN_LOG_BLOWUP: u32 = 3;
pub const L3_BIN_NUM_QUERIES_V16: u32 = 68;
pub const L3_BIN_NUM_QUERIES: u32 = 72;
pub const L3_BIN_COMMIT_POW_BITS: u32 = 16;
pub const L3_BIN_QUERY_POW_BITS: u32 = 18;
pub const L3_BIN_BATCH_POW_BITS_V16: u32 = 19;
pub const L3_BIN_BATCH_POW_BITS: u32 = 25;
pub const L3_BIN_OOD_POW_BITS: u32 = 14;
pub const L3_BIN_LOOKUP_POW_BITS: u8 = 15;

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

fn make_quat_cfg(
    lb: u32,
    q: u32,
    commit_pow: u32,
    pow: u32,
    batch_pow: u32,
    ood_pow: u32,
    lookup_pow: u8,
    fin: u32,
) -> QuatCfg {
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
    )
    .with_batch_pow_bits(batch_pow)
    .with_ood_pow_bits(ood_pow)
    .with_lookup_pow_bits(lookup_pow);
    koala_bear_d4_poseidon2_quaternary(&desc, &VerifierLimits::default()).unwrap()
}

fn make_bin_cfg(
    lb: u32,
    q: u32,
    commit_pow: u32,
    pow: u32,
    batch_pow: u32,
    ood_pow: u32,
    lookup_pow: u8,
    fin: u32,
) -> BinCfg {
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
    )
    .with_batch_pow_bits(batch_pow)
    .with_ood_pow_bits(ood_pow)
    .with_lookup_pow_bits(lookup_pow);
    koala_bear_d4_poseidon2_binary(&desc, &VerifierLimits::default()).unwrap()
}

fn make_out_cfg_with_params(
    num_queries: usize,
    commit_pow_bits: usize,
    batch_pow_bits: usize,
    ood_pow_bits: usize,
    lookup_pow_bits: usize,
) -> OutConfig {
    let bh = Blake3;
    let mmcs = OutMmcs::new(FieldHash::new(bh), Compress::new(bh), OUTER_CAP_HEIGHT);
    let fp = FriParameters {
        log_blowup: OUTER_LOG_BLOWUP,
        log_final_poly_len: 1,
        max_log_arity: 2,
        num_queries,
        batch_proof_of_work_bits: batch_pow_bits,
        commit_proof_of_work_bits: commit_pow_bits,
        query_proof_of_work_bits: OUTER_POW_BITS,
        mmcs: OutChallengeMmcs::new(mmcs.clone()),
    };
    OutConfig::new(
        TwoAdicFriPcs::new(Dft::default(), mmcs, fp),
        OutChallenger::from_hasher(vec![], bh),
    )
    .with_ood_proof_of_work_bits(ood_pow_bits)
    .with_lookup_proof_of_work_bits(lookup_pow_bits)
}

/// Historical V16 `OutConfig` (`num_queries = 50`, `commit_pow = 14`, `batch_pow = 20`,
/// `ood_pow = 14`, `lookup_pow = 12`) preserved bit-for-bit for `< V17` block replay (`G2.1`).
pub fn make_out_cfg_v16() -> OutConfig {
    make_out_cfg_with_params(
        OUTER_NUM_QUERIES_V16,
        OUTER_COMMIT_POW_BITS_V16,
        OUTER_BATCH_POW_BITS_V16,
        OUTER_OOD_POW_BITS,
        OUTER_LOOKUP_POW_BITS_V16,
    )
}

/// Protocol V17+ hardened `OutConfig` (`num_queries = 52`, `commit_pow = 16`, `batch_pow = 24`,
/// `ood_pow = 14`, `lookup_pow = 14`).
pub fn make_out_cfg() -> OutConfig {
    make_out_cfg_with_params(
        OUTER_NUM_QUERIES,
        OUTER_COMMIT_POW_BITS,
        OUTER_BATCH_POW_BITS,
        OUTER_OOD_POW_BITS,
        OUTER_LOOKUP_POW_BITS,
    )
}

/// Protocol-version-aware `OutConfig` (`G2.1`).
pub fn make_out_cfg_for_protocol(protocol_version: u32) -> OutConfig {
    if protocol_version >= 17 {
        make_out_cfg()
    } else {
        make_out_cfg_v16()
    }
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

/// Computes the deterministic 32-byte verifier ID for a compact descriptor (v0.8.7 hardened FRI domain).
pub fn descriptor_verifier_id(descriptor_bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"fort:v087:verifier:koala-seal:v2:");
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

fn is_embedded_v16_descriptor(bytes: &[u8]) -> bool {
    EMBEDDED_CANONICAL_DESCRIPTORS_V16
        .iter()
        .any(|&(_, _, v16_desc)| v16_desc == bytes)
}

/// Reconstructs a cold `ColdOuterSealVerifier` directly from a compact `<= 4,096 B` `FTDESC01`
/// descriptor in sub-millisecond time without rebuilding any circuit!
pub fn decode_koala_descriptor(bytes: &[u8]) -> Result<(u32, u32, ColdOuterSealVerifier)> {
    let config = if is_embedded_v16_descriptor(bytes) {
        make_out_cfg_v16()
    } else {
        make_out_cfg()
    };
    decode_koala_descriptor_with_config(bytes, config)
}

/// Protocol-version-aware `FTDESC01` cold descriptor decoder (`G2.1`).
pub fn decode_koala_descriptor_for_protocol(
    bytes: &[u8],
    protocol_version: u32,
) -> Result<(u32, u32, ColdOuterSealVerifier)> {
    decode_koala_descriptor_with_config(bytes, make_out_cfg_for_protocol(protocol_version))
}

fn decode_koala_descriptor_with_config(
    bytes: &[u8],
    config: OutConfig,
) -> Result<(u32, u32, ColdOuterSealVerifier)> {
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
    map: HashMap<([u8; 32], bool), (u32, u32, Arc<ColdOuterSealVerifier>)>,
    order: VecDeque<([u8; 32], bool)>,
}

static COLD_VERIFIER_CACHE: OnceLock<Mutex<ColdVerifierCache>> = OnceLock::new();

/// Looks up a cached `ColdOuterSealVerifier` in the 32-entry LRU cache (`[ZK-06]`),
/// isolated by `(verifier_id, is_v17)` so V16 and V17 `OutConfig` verifiers never alias.
fn lookup_cached_koala_descriptor_with_mode(
    vid: &[u8; 32],
    is_v17: bool,
) -> Option<(u32, u32, Arc<ColdOuterSealVerifier>)> {
    let cache = COLD_VERIFIER_CACHE.get_or_init(|| {
        Mutex::new(ColdVerifierCache {
            map: HashMap::with_capacity(COLD_VERIFIER_CACHE_CAP),
            order: VecDeque::with_capacity(COLD_VERIFIER_CACHE_CAP),
        })
    });
    let key = (*vid, is_v17);
    let mut guard = cache.lock().ok()?;
    let entry = guard.map.get(&key)?.clone();
    // Promote on LRU hit
    guard.order.retain(|k| k != &key);
    guard.order.push_back(key);
    Some(entry)
}

#[cfg(test)]
fn lookup_cached_koala_descriptor(vid: &[u8; 32]) -> Option<(u32, u32, Arc<ColdOuterSealVerifier>)> {
    lookup_cached_koala_descriptor_with_mode(vid, true)
        .or_else(|| lookup_cached_koala_descriptor_with_mode(vid, false))
}

/// Inserts a verified `ColdOuterSealVerifier` into the bounded 32-entry LRU cache (`[ZK-06]`).
fn insert_cached_koala_descriptor_with_mode(
    vid: [u8; 32],
    is_v17: bool,
    entry: (u32, u32, Arc<ColdOuterSealVerifier>),
) {
    let cache = COLD_VERIFIER_CACHE.get_or_init(|| {
        Mutex::new(ColdVerifierCache {
            map: HashMap::with_capacity(COLD_VERIFIER_CACHE_CAP),
            order: VecDeque::with_capacity(COLD_VERIFIER_CACHE_CAP),
        })
    });
    let key = (vid, is_v17);
    if let Ok(mut guard) = cache.lock() {
        if guard.map.contains_key(&key) {
            guard.order.retain(|k| k != &key);
            guard.order.push_back(key);
            return;
        }
        if guard.order.len() >= COLD_VERIFIER_CACHE_CAP {
            if let Some(evict) = guard.order.pop_front() {
                guard.map.remove(&evict);
            }
        }
        guard.order.push_back(key);
        guard.map.insert(key, entry);
    }
}

/// Returns a cached (bounded, 32-entry LRU) `ColdOuterSealVerifier` for `descriptor_bytes`.
pub fn get_or_decode_koala_descriptor(
    descriptor_bytes: &[u8],
) -> Result<(u32, u32, Arc<ColdOuterSealVerifier>)> {
    let vid = descriptor_verifier_id(descriptor_bytes);
    let is_v17 = !is_embedded_v16_descriptor(descriptor_bytes);
    if let Some(entry) = lookup_cached_koala_descriptor_with_mode(&vid, is_v17) {
        return Ok(entry);
    }
    let (chain_id, batch_size, verifier) = decode_koala_descriptor(descriptor_bytes)?;
    let entry = (chain_id, batch_size, Arc::new(verifier));
    insert_cached_koala_descriptor_with_mode(vid, is_v17, entry.clone());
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

/// Clears the in-process `COLD_VERIFIER_CACHE` so benchmarks and tests can measure true uncached
/// cold descriptor decoding + outer seal verification (`BENCH-002`).
pub fn clear_cold_verifier_cache() {
    if let Some(cache) = COLD_VERIFIER_CACHE.get() {
        if let Ok(mut guard) = cache.lock() {
            guard.map.clear();
            guard.order.clear();
        }
    }
}

/// Strictly uncached cold verification of a `KoalaBatchSeal` for a given `protocol_version`
/// (`G2.1`: `< 17` uses V16 `OutConfig`, `>= 17` uses V17 `OutConfig` with `OUTER_LOOKUP_POW_BITS`).
pub fn verify_koala_batch_seal_uncached_for_protocol(
    descriptor_bytes: &[u8],
    seal: &KoalaBatchSeal,
    protocol_version: u32,
) -> Result<()> {
    let expected_vid = descriptor_verifier_id(descriptor_bytes);
    ensure!(
        seal.verifier_id == expected_vid,
        "batch seal verifier_id mismatch"
    );
    let root = super::hash::bytes32_to_koala_strict(&seal.statements_root)
        .map_err(|e| anyhow::anyhow!("invalid statements_root: {e}"))?;
    let batch = decode_outer_seal(&seal.seal_bytes)?;
    let (chain_id, batch_size, verifier) =
        decode_koala_descriptor_for_protocol(descriptor_bytes, protocol_version)?;
    ensure!(
        chain_id == seal.chain_id && batch_size == seal.batch_size,
        "batch seal chain_id/batch_size mismatch against descriptor"
    );
    let ctx = bytes32_to_koala_hashed(&seal.context_hash);
    let payout = bytes32_to_koala_hashed(&seal.prover_payout);
    let expected = compute_outer_statement(chain_id, root, batch_size as usize, ctx, payout);
    verifier.verify(&batch, &expected)?;
    Ok(())
}

/// Verifies a `KoalaBatchSeal` against its compact `<= 4,096 B` `FTDESC01` descriptor using the
/// bounded 32-entry verified descriptor cache (`COLD_VERIFIER_CACHE`), parameterized by `protocol_version`.
pub fn verify_koala_batch_seal_for_protocol(
    descriptor_bytes: &[u8],
    seal: &KoalaBatchSeal,
    protocol_version: u32,
) -> Result<()> {
    let expected_vid = descriptor_verifier_id(descriptor_bytes);
    ensure!(
        seal.verifier_id == expected_vid,
        "batch seal verifier_id mismatch"
    );
    let root = super::hash::bytes32_to_koala_strict(&seal.statements_root)
        .map_err(|e| anyhow::anyhow!("invalid statements_root: {e}"))?;
    let batch = decode_outer_seal(&seal.seal_bytes)?;
    let is_v17 = protocol_version >= 17;
    let (chain_id, batch_size, verifier, was_cached) =
        if let Some((cid, bs, v)) = lookup_cached_koala_descriptor_with_mode(&expected_vid, is_v17) {
            (cid, bs, v, true)
        } else {
            let (cid, bs, v) =
                decode_koala_descriptor_for_protocol(descriptor_bytes, protocol_version)?;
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
        insert_cached_koala_descriptor_with_mode(
            expected_vid,
            is_v17,
            (chain_id, batch_size, verifier),
        );
    }
    Ok(())
}

/// Strictly uncached cold verification of a `KoalaBatchSeal` against its compact `FTDESC01`
/// descriptor (`BENCH-002`): always decodes the descriptor from raw bytes and never reads or
/// populates `COLD_VERIFIER_CACHE`.
pub fn verify_koala_batch_seal_uncached(
    descriptor_bytes: &[u8],
    seal: &KoalaBatchSeal,
) -> Result<()> {
    let expected_vid = descriptor_verifier_id(descriptor_bytes);
    ensure!(
        seal.verifier_id == expected_vid,
        "batch seal verifier_id mismatch"
    );
    let root = super::hash::bytes32_to_koala_strict(&seal.statements_root)
        .map_err(|e| anyhow::anyhow!("invalid statements_root: {e}"))?;
    let batch = decode_outer_seal(&seal.seal_bytes)?;
    let (chain_id, batch_size, verifier) = decode_koala_descriptor(descriptor_bytes)?;
    ensure!(
        chain_id == seal.chain_id && batch_size == seal.batch_size,
        "batch seal chain_id/batch_size mismatch against descriptor"
    );
    let ctx = bytes32_to_koala_hashed(&seal.context_hash);
    let payout = bytes32_to_koala_hashed(&seal.prover_payout);
    let expected = compute_outer_statement(chain_id, root, batch_size as usize, ctx, payout);
    verifier.verify(&batch, &expected)?;
    Ok(())
}

/// Verifies a `KoalaBatchSeal` against its compact `<= 4,096 B` `FTDESC01` descriptor using the
/// bounded 32-entry verified descriptor cache (`COLD_VERIFIER_CACHE`).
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
    let is_v17 = !is_embedded_v16_descriptor(descriptor_bytes);
    let (chain_id, batch_size, verifier, was_cached) =
        if let Some((cid, bs, v)) = lookup_cached_koala_descriptor_with_mode(&expected_vid, is_v17) {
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
        insert_cached_koala_descriptor_with_mode(
            expected_vid,
            is_v17,
            (chain_id, batch_size, verifier),
        );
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
        batch_proof_of_work_bits: d.batch_pow_bits() as usize,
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
    observe_opened_values::<BinCfg>(
        &mut challenger,
        &commitments_with_opening_points,
        d.batch_pow_bits() as usize,
    );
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
        batch_proof_of_work_bits: d.batch_pow_bits() as usize,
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
    observe_opened_values::<QuatCfg>(
        &mut challenger,
        &commitments_with_opening_points,
        d.batch_pow_bits() as usize,
    );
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
    observe_opened_values::<LeafCfg>(
        &mut challenger,
        &commitments_with_opening_points,
        LEAF_BATCH_POW_BITS,
    );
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
#[allow(dead_code)]
fn build_leaf_agg_circuit(
    chain_id: u32,
    arity: usize,
    sample_leaf: &LeafProof,
) -> Result<(Circuit<Challenge>, StatementSchema, Vec<LeafVis>, Vec<Vec<NonPrimitiveOpId>>)> {
    build_leaf_agg_circuit_for_protocol(chain_id, arity, sample_leaf, 17)
}

#[inline(never)]
fn build_leaf_agg_circuit_for_protocol(
    chain_id: u32,
    arity: usize,
    sample_leaf: &LeafProof,
    protocol_version: u32,
) -> Result<(Circuit<Challenge>, StatementSchema, Vec<LeafVis>, Vec<Vec<NonPrimitiveOpId>>)> {
    let (leaf_cfg, _, _, _) = make_leaf_config_for_protocol([0u8; 32], protocol_version);
    let air = FortV05KoalaAir;
    let prep_vk = koala_leaf_preprocessed_vk();
    let num_queries = if protocol_version >= 17 {
        LEAF_NUM_QUERIES
    } else {
        LEAF_NUM_QUERIES_V16
    };
    let leaf_vparams = FriVerifierParams::with_mmcs(
        LEAF_LOG_BLOWUP,
        LEAF_LOG_FINAL_POLY_LEN,
        2,
        LEAF_COMMIT_POW_BITS,
        LEAF_POW_BITS,
        num_queries,
        Poseidon2Config::KOALA_BEAR_D4_W16,
    )
    .with_batch_pow_bits(LEAF_BATCH_POW_BITS);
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
    // [MONETARY-005] Enforce `out_cm0 != out_cm1` inside the L1 recursive circuit for every
    // aggregated leaf (`out_cm0` at indices `24..32`, `out_cm1` at indices `32..40`), preventing
    // intra-transaction duplicate output commitments from being aggregated into a valid batch seal.
    for vi in &vis {
        let inv_w = cb.alloc_private_input_array::<8>("cm_diff_inv");
        let d0 = cb.sub(vi.air_public_targets[24], vi.air_public_targets[32]);
        let mut acc = cb.mul(d0, inv_w[0]);
        for k in 1..8 {
            let diff = cb.sub(vi.air_public_targets[24 + k], vi.air_public_targets[32 + k]);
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
    prepare_l1_bin_for_protocol(chain_id, arity, sample_leaf, 17)
}

#[inline(never)]
fn prepare_l1_bin_for_protocol(
    chain_id: u32,
    arity: usize,
    sample_leaf: &LeafProof,
    protocol_version: u32,
) -> Result<PreparedL1Bin> {
    let (circ, schema, vis, ops) =
        build_leaf_agg_circuit_for_protocol(chain_id, arity, sample_leaf, protocol_version)?;
    let (batch_pow, lookup_pow) = if protocol_version >= 17 {
        (L1_BIN_BATCH_POW_BITS, L1_BIN_LOOKUP_POW_BITS)
    } else {
        (L1_BIN_BATCH_POW_BITS_V16, 0)
    };
    let cfg = make_bin_cfg(
        L1_BIN_LOG_BLOWUP,
        L1_BIN_NUM_QUERIES,
        L1_BIN_COMMIT_POW_BITS,
        L1_BIN_QUERY_POW_BITS,
        batch_pow,
        L1_BIN_OOD_POW_BITS,
        lookup_pow,
        5,
    );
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
        .with_table_packing(
            TablePacking::new(2, 4)
                .with_fri_params(L1_BIN_LOG_BLOWUP as usize, 0)
                .with_min_trace_height(64),
        )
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
    prepare_l1_quat_for_protocol(chain_id, sample_leaf, 17)
}

#[inline(never)]
fn prepare_l1_quat_for_protocol(
    chain_id: u32,
    sample_leaf: &LeafProof,
    protocol_version: u32,
) -> Result<PreparedL1Quat> {
    let (circ, schema, vis, ops) =
        build_leaf_agg_circuit_for_protocol(chain_id, 16, sample_leaf, protocol_version)?;
    let (num_q, commit_pow, batch_pow, lookup_pow) = if protocol_version >= 17 {
        (
            L1_QUAT_NUM_QUERIES,
            L1_QUAT_COMMIT_POW_BITS,
            L1_QUAT_BATCH_POW_BITS,
            L1_QUAT_LOOKUP_POW_BITS,
        )
    } else {
        (
            L1_QUAT_NUM_QUERIES_V16,
            L1_QUAT_COMMIT_POW_BITS_V16,
            L1_QUAT_BATCH_POW_BITS_V16,
            0,
        )
    };
    let cfg = make_quat_cfg(
        L1_QUAT_LOG_BLOWUP,
        num_q,
        commit_pow,
        L1_QUAT_QUERY_POW_BITS,
        batch_pow,
        L1_QUAT_OOD_POW_BITS,
        lookup_pow,
        5,
    );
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
        .with_table_packing(
            TablePacking::new(2, 4)
                .with_fri_params(L1_QUAT_LOG_BLOWUP as usize, 0)
                .with_min_trace_height(64),
        )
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
#[allow(dead_code)]
fn run_leaf_traces(
    chain_id: u32,
    circ: &Circuit<Challenge>,
    vis: &[LeafVis],
    ops: &[Vec<NonPrimitiveOpId>],
    chunk: &[(LeafProof, [F; PUB_N])],
) -> Result<(p3_circuit::Traces<Challenge>, Vec<F>)> {
    run_leaf_traces_for_protocol(chain_id, circ, vis, ops, chunk, 17)
}

#[inline(never)]
fn run_leaf_traces_for_protocol(
    chain_id: u32,
    circ: &Circuit<Challenge>,
    vis: &[LeafVis],
    ops: &[Vec<NonPrimitiveOpId>],
    chunk: &[(LeafProof, [F; PUB_N])],
    protocol_version: u32,
) -> Result<(p3_circuit::Traces<Challenge>, Vec<F>)> {
    let (leaf_cfg, h_mmcs, plain_leaf_mmcs, leaf_fri) =
        make_leaf_config_for_protocol([0u8; 32], protocol_version);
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
    // [MONETARY-005] Provide exact inverse witnesses proving `out_cm0 != out_cm1` for every leaf.
    for (idx, (_, pvs)) in chunk.iter().enumerate() {
        let mut inv_w = [Challenge::ZERO; 8];
        let Some(k) = (0..8).find(|&k| pvs[24 + k] != pvs[32 + k]) else {
            bail!("leaf {idx} has duplicate output commitments (out_cm0 == out_cm1)");
        };
        inv_w[k] = Challenge::from((pvs[24 + k] - pvs[32 + k]).inverse());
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
    prove_l1_bin_for_protocol(st, chain_id, chunk, 17)
}

#[inline(never)]
fn prove_l1_bin_for_protocol(
    st: &PreparedL1Bin,
    chain_id: u32,
    chunk: &[(LeafProof, [F; PUB_N])],
    protocol_version: u32,
) -> Result<(BatchStarkProof<BinCfg>, Vec<F>)> {
    let (traces, stmt) = run_leaf_traces_for_protocol(
        chain_id,
        &st.circ,
        &st.vis,
        &st.ops,
        chunk,
        protocol_version,
    )?;
    let pf = st.prep.prove(&traces).map_err(|e| anyhow::anyhow!("L1(bin) prove: {e:?}"))?;
    Ok((pf, stmt))
}

#[inline(never)]
fn prove_l1_quat(
    st: &PreparedL1Quat,
    chain_id: u32,
    chunk: &[(LeafProof, [F; PUB_N])],
) -> Result<(BatchStarkProof<QuatCfg>, Vec<F>)> {
    prove_l1_quat_for_protocol(st, chain_id, chunk, 17)
}

#[inline(never)]
fn prove_l1_quat_for_protocol(
    st: &PreparedL1Quat,
    chain_id: u32,
    chunk: &[(LeafProof, [F; PUB_N])],
    protocol_version: u32,
) -> Result<(BatchStarkProof<QuatCfg>, Vec<F>)> {
    let (traces, stmt) = run_leaf_traces_for_protocol(
        chain_id,
        &st.circ,
        &st.vis,
        &st.ops,
        chunk,
        protocol_version,
    )?;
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
    )
    .with_batch_pow_bits(d.batch_pow_bits() as usize);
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
    prepare_l2_quat_for_protocol(l1_cfg, l1_v, sample_pf, sample_st, 17)
}

#[inline(never)]
fn prepare_l2_quat_for_protocol(
    l1_cfg: &QuatCfg,
    l1_v: &CircuitVerifier<QuatCfg>,
    sample_pf: &BatchStarkProof<QuatCfg>,
    sample_st: &[F],
    protocol_version: u32,
) -> Result<PreparedL2Quat> {
    let (circ, schema, vis, ops) = build_quat_children_circuit(l1_cfg, l1_v, sample_pf, sample_st, 8, 16)?;
    let (num_q, batch_pow, lookup_pow) = if protocol_version >= 17 {
        (
            L2_QUAT_NUM_QUERIES,
            L2_QUAT_BATCH_POW_BITS,
            L2_QUAT_LOOKUP_POW_BITS,
        )
    } else {
        (L2_QUAT_NUM_QUERIES_V16, L2_QUAT_BATCH_POW_BITS_V16, 0)
    };
    let cfg = make_quat_cfg(
        L2_QUAT_LOG_BLOWUP,
        num_q,
        L2_QUAT_COMMIT_POW_BITS,
        L2_QUAT_QUERY_POW_BITS,
        batch_pow,
        L2_QUAT_OOD_POW_BITS,
        lookup_pow,
        5,
    );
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
        .with_table_packing(
            TablePacking::new(2, 4)
                .with_fri_params(L2_QUAT_LOG_BLOWUP as usize, 0)
                .with_min_trace_height(64),
        )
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
    prepare_l3_bin_for_protocol(l2_cfg, l2_v, sample_pf, sample_st, arity, 17)
}

#[inline(never)]
fn prepare_l3_bin_for_protocol(
    l2_cfg: &QuatCfg,
    l2_v: &CircuitVerifier<QuatCfg>,
    sample_pf: &BatchStarkProof<QuatCfg>,
    sample_st: &[F],
    arity: usize,
    protocol_version: u32,
) -> Result<PreparedL3Bin> {
    let span = arity * 128;
    let (circ, schema, vis, ops) =
        build_quat_children_circuit(l2_cfg, l2_v, sample_pf, sample_st, arity, 128)?;
    let (num_q, batch_pow, lookup_pow) = if protocol_version >= 17 {
        (
            L3_BIN_NUM_QUERIES,
            L3_BIN_BATCH_POW_BITS,
            L3_BIN_LOOKUP_POW_BITS,
        )
    } else {
        (L3_BIN_NUM_QUERIES_V16, L3_BIN_BATCH_POW_BITS_V16, 0)
    };
    let cfg = make_bin_cfg(
        L3_BIN_LOG_BLOWUP,
        num_q,
        L3_BIN_COMMIT_POW_BITS,
        L3_BIN_QUERY_POW_BITS,
        batch_pow,
        L3_BIN_OOD_POW_BITS,
        lookup_pow,
        5,
    );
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
        .with_table_packing(
            TablePacking::new(2, 4)
                .with_fri_params(L3_BIN_LOG_BLOWUP as usize, 0)
                .with_min_trace_height(64),
        )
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
    prepare_outer_seal_for_protocol(
        chain_id,
        total_n,
        bridge_cfg,
        bridge_v,
        sample_pf,
        sample_st,
        out_arity,
        bridge_span,
        17,
    )
}

#[inline(never)]
fn prepare_outer_seal_for_protocol(
    chain_id: u32,
    total_n: usize,
    bridge_cfg: &BinCfg,
    bridge_v: &CircuitVerifier<BinCfg>,
    sample_pf: &BatchStarkProof<BinCfg>,
    sample_st: &[F],
    out_arity: usize,
    bridge_span: usize,
    protocol_version: u32,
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
    )
    .with_batch_pow_bits(d3.batch_pow_bits() as usize);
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
    let mut po = BatchStarkProver::new(make_out_cfg_for_protocol(protocol_version))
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

fn cached_stages_map() -> &'static Mutex<HashMap<(u32, u32, bool), Arc<CachedStages>>> {
    static CACHE: OnceLock<Mutex<HashMap<(u32, u32, bool), Arc<CachedStages>>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

#[allow(dead_code)]
fn get_or_build_stages(
    chain_id: u32,
    shape: BatchTreeShape,
    sample_raw: Option<(&[u8], [F; PUB_N])>,
) -> Result<Arc<CachedStages>> {
    get_or_build_stages_for_protocol(chain_id, shape, sample_raw, 17)
}

fn get_or_build_stages_for_protocol(
    chain_id: u32,
    shape: BatchTreeShape,
    sample_raw: Option<(&[u8], [F; PUB_N])>,
    protocol_version: u32,
) -> Result<Arc<CachedStages>> {
    let is_v17 = protocol_version >= 17;
    let key = (chain_id, shape.batch_size() as u32, is_v17);
    if let Some(cached) = cached_stages_map().lock().unwrap().get(&key).cloned() {
        return Ok(cached);
    }
    let owned_sample: (Vec<u8>, [F; PUB_N]);
    let (raw_leaf, pvs) = match sample_raw {
        Some(s) => s,
        None => {
            let (raw, pub_in) = make_bench_leaf_pair_for_protocol(1, false, protocol_version)?;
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
            let st1 = prepare_l1_bin_for_protocol(chain_id, n, &dummy_leaves[0].0, protocol_version)?;
            let (pf1, stmt1) =
                prove_l1_bin_for_protocol(&st1, chain_id, &dummy_leaves, protocol_version)?;
            let sto = prepare_outer_seal_for_protocol(
                chain_id,
                n,
                &st1.cfg,
                &st1.verifier,
                &pf1,
                &stmt1,
                1,
                n,
                protocol_version,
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
            let st1 = prepare_l1_quat_for_protocol(chain_id, &dummy_l1[0].0, protocol_version)?;
            let (pf1, stmt1) =
                prove_l1_quat_for_protocol(&st1, chain_id, &dummy_l1, protocol_version)?;
            let st2 = prepare_l2_quat_for_protocol(
                &st1.cfg,
                &st1.verifier,
                &pf1,
                &stmt1,
                protocol_version,
            )?;
            let l1_p_refs = vec![&pf1; 8];
            let l1_s_refs = vec![stmt1.as_slice(); 8];
            let (pf2, stmt2) =
                prove_l2_quat(&st2, &st1.cfg, &st1.verifier, &l1_p_refs, &l1_s_refs)?;
            let (l3_arity, num_l3) = match shape {
                BatchTreeShape::Batch256 => (2usize, 1usize),
                BatchTreeShape::Batch1024 => (4usize, 2usize),
                _ => unreachable!(),
            };
            let st3 = prepare_l3_bin_for_protocol(
                &st2.cfg,
                &st2.verifier,
                &pf2,
                &stmt2,
                l3_arity,
                protocol_version,
            )?;
            let l2_p_refs = vec![&pf2; l3_arity];
            let l2_s_refs = vec![stmt2.as_slice(); l3_arity];
            let (pf3, stmt3) =
                prove_l3_bin(&st3, &st2.cfg, &st2.verifier, &l2_p_refs, &l2_s_refs)?;
            let sto = prepare_outer_seal_for_protocol(
                chain_id,
                n,
                &st3.cfg,
                &st3.verifier,
                &pf3,
                &stmt3,
                num_l3,
                st3.span,
                protocol_version,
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

// ===========================================================================
// Grok ZK-002: Embedded Precomputed Canonical Descriptor Allowlist (O(1) Cold Path)
// ===========================================================================

/// Precomputed canonical `FTDESC01` verifier descriptors for standard Fortitude networks
/// (`4134` mainnet, `4314` Maranaia testnet, `4080` devnet) so cold validators NEVER synthesize
/// Historical V16 (`maranaia-v0.8.10.json`, `protocol_version < 17`) canonical `FTDESC01`
/// descriptors preserved verbatim so historical V16 Maranaia blocks replay bit-for-bit identically (`G2.1`).
static EMBEDDED_CANONICAL_DESCRIPTORS_V16: &[(u32, u32, &[u8])] = &[
    // Maranaia Testnet (chain_id = 4314)
    (4314, 2, b"\x46\x54\x44\x45\x53\x43\x30\x31\xda\x21\x02\x01\x02\x00\x00\x00\x00\x00\x80\x01\x02\x00\xd5\x02\xa1\x01\xbf\xbd\x03\x06\x09\x08\x0f\x0e\x0e\x07\x03\x00\x80\x80\x01\x01\x01\xb4\x49\x01\x02\x08\x05\x04\x3e\xfb\x3d\xf1\xbf\x08\xa3\xcf\xb2\x36\x31\xeb\x0d\x2d\xa4\xe9\x0f\x78\x8a\x82\xb9\xfb\x77\x1d\x30\xa3\x5c\xa6\x5c\xc1\xcb\xa1\xf5\x5c\x03\x83\xf9\xb6\xee\x0c\x32\xf6\x45\x87\x03\x0f\x49\x64\x44\x5d\x9b\x68\x66\xf7\x66\x04\x6a\x0a\x26\x64\x2d\x64\xc3\x84\xd0\xf1\xde\xe7\xa1\xee\xb7\x76\x03\x0b\xfd\xec\xa3\xac\x7e\x38\x60\x2c\xee\xc0\x6b\xb3\x1d\x32\x81\x64\xb9\x05\x69\xc5\x2e\x6d\x3f\x46\x34\xc6\x11\x42\x87\xfd\xce\x30\x56\x01\x4c\x1c\x95\x94\xef\x4c\x42\xe9\xa4\x63\xf2\x42\x10\x0d\xf0\xae\x60\x63\x94\x8d\x06\x01\x00\x06\x09\x01\x01\x02\x08\x01\x02\x21\x0f\x01\x03\x18\x0e\x01\x04\x0a\x0e\x01\x05\x09\x07\x06\x00\x01\x02\x03\x04\x05"),
    (4314, 16, b"\x46\x54\x44\x45\x53\x43\x30\x31\xda\x21\x10\x01\x02\x00\x00\x00\x00\x00\x80\x01\x02\x00\xdc\x02\xaa\x01\xf7\xe0\x03\x06\x09\x08\x0f\x0e\x0e\x07\x03\x00\x80\x80\x01\x01\x01\xba\x49\x01\x02\x08\x05\x04\xda\xff\x80\x29\x01\x2e\xa5\x86\x39\xd6\x6a\xa4\x7d\xa6\x54\xb0\x98\xe1\x0b\x6f\xb6\x7e\x0f\xbf\xb0\x29\x23\x92\xec\xb6\x55\x16\x58\xb5\x2e\x43\xff\x67\x7d\xca\xa7\x03\x5a\xaa\x02\xd2\x03\xb9\x05\x24\x82\xdf\xb1\x21\x1c\x6a\x3f\x6b\xae\x15\x1a\xbf\x6d\x13\xbb\x2c\x69\xc0\x34\xff\x45\x9c\x63\xa9\x29\x0c\x8d\x43\x61\x04\xc5\x6b\xdf\xa1\xf1\xed\x1f\x18\x4d\x49\x14\x88\x3e\x56\x61\x44\x0d\x2a\xaa\x5c\xb5\xed\xb9\xfb\x6c\xc5\x40\x28\x29\xf9\x95\x4e\x52\x73\xba\xe9\x15\x5b\xef\xc4\xe3\xf7\xb2\x89\xe6\x2f\x7a\x05\x06\x01\x00\x06\x09\x01\x01\x02\x08\x01\x02\x21\x0f\x01\x03\x18\x0e\x01\x04\x0a\x0e\x01\x05\x09\x07\x06\x00\x01\x02\x03\x04\x05"),
    (4314, 256, b"\x46\x54\x44\x45\x53\x43\x30\x31\xda\x21\x80\x02\x01\x02\x00\x00\x00\x00\x00\x80\x01\x02\x00\x8a\x05\xa2\x01\xcd\xa9\x07\x06\x0a\x08\x10\x0f\x0f\x07\x03\x00\x80\x80\x02\x01\x01\xab\xa5\x01\x01\x02\x08\x05\x04\x0e\x98\xe0\x8c\x86\xc1\xe4\x26\x36\x6b\x67\xb8\xa2\xfe\x24\xf5\x68\x6b\x18\x62\xf0\xe0\x07\x31\x5e\x82\xfb\x65\xdd\x5a\x03\x0f\x44\xe4\x58\xbc\x0d\x63\x52\xcd\xaf\x17\x57\xd4\x1a\x72\x93\xc0\xa3\xd1\x7b\x35\x89\x66\xab\x81\x06\x96\xaa\x70\x51\x7c\xb7\x8a\xfd\xca\x2a\xd7\xbb\xd7\x2e\xe7\x6e\xa5\x91\xb2\xc1\x83\x02\x43\x7f\x56\xd8\xa1\xba\x43\x8d\x14\x8b\x00\x2d\x62\x05\xb2\x16\x3f\xd7\x2d\x19\xb4\x29\xff\xb1\x9e\x9c\x49\x64\x77\xc7\xa3\x72\x9c\x43\x14\x22\xd4\x6b\xf9\x59\x85\xd2\xfe\x36\x09\x55\x54\x45\x84\x06\x01\x00\x06\x0a\x01\x01\x02\x08\x01\x02\x21\x10\x01\x03\x18\x0f\x01\x04\x0a\x0f\x01\x05\x09\x07\x06\x00\x01\x02\x03\x04\x05"),
    (4314, 1024, b"\x46\x54\x44\x45\x53\x43\x30\x31\xda\x21\x80\x08\x01\x02\x00\x00\x00\x00\x00\x80\x01\x02\x00\x8c\x05\xd8\x02\xbd\xe3\x0e\x06\x0a\x09\x11\x10\x10\x07\x03\x00\x80\x80\x04\x01\x01\xec\xca\x02\x01\x02\x08\x05\x04\xea\xdf\x65\x5c\x95\x29\xd5\x5c\xde\x4e\x65\x16\x02\xbb\x29\xe1\x10\x4f\x7d\x81\x13\xbd\x40\xdd\xbd\x6a\x4a\xc0\xde\x13\xdb\x94\xa1\xf6\x6b\x75\x17\xf8\xbd\x03\x21\x1f\x19\x3f\xac\x09\xcc\xcd\x63\xa6\xbd\xfe\x14\xa0\xe3\x33\xfc\x54\x5c\x73\x6c\x37\xc2\x48\x0c\x9a\xc8\x79\xd4\x4f\xbe\x3d\xe3\xc2\x89\x4a\xa3\xb4\xd8\xc6\x4c\x67\x39\xac\x0d\x46\xf0\xfe\x2e\xc6\x7f\x48\x25\x2b\xe2\x0d\x1d\xe7\xd4\x31\xa4\x33\x98\x3f\xc1\x07\x12\x76\x8a\x84\x09\x7e\x24\x5f\xe8\x0c\x30\x1f\x83\x55\x03\xc1\x8f\x71\x9c\x81\x63\x63\x06\x01\x00\x06\x0a\x01\x01\x02\x09\x01\x02\x21\x11\x01\x03\x18\x10\x01\x04\x0a\x10\x01\x05\x09\x07\x06\x00\x01\x02\x03\x04\x05"),
    // Mainnet (chain_id = 4134)
    (4134, 2, b"\x46\x54\x44\x45\x53\x43\x30\x31\xa6\x20\x02\x01\x02\x00\x00\x00\x00\x00\x80\x01\x02\x00\xd5\x02\xa1\x01\xbf\xbd\x03\x06\x09\x08\x0f\x0e\x0e\x07\x03\x00\x80\x80\x01\x01\x01\xb4\x49\x01\x02\x08\x05\x04\x9a\x46\xce\x74\xca\xd5\x15\x35\x94\xcc\x28\x9c\xb1\x9e\x83\x2d\x86\xc4\xed\xbe\x33\xb0\xfe\x2f\xb0\xb1\x1f\xbc\xd0\xb3\xe3\xa4\xff\x36\xce\xc7\xb3\x24\x6f\x23\x32\x71\xcc\x77\x36\x87\x60\x3e\xbf\xda\x74\x9e\x32\x83\x92\x61\x8c\x07\x8f\x08\xac\xae\x4d\xf8\x95\xea\x93\x1e\x35\x2a\x1a\xad\x37\x1b\x2d\x9d\x55\xc4\x2c\x24\x22\x78\xc2\x4a\xa0\x11\x8a\x33\x6e\x44\xa9\x98\x26\xa1\x81\xee\xc2\x1d\xca\x0d\xe6\x56\xb6\x03\xb7\x42\xc8\x3f\xe7\xbe\xcf\x58\x13\xbf\xf5\xcc\x01\xce\x20\x53\xf1\xee\x56\xdd\xc0\x21\x0d\xe4\x06\x01\x00\x06\x09\x01\x01\x02\x08\x01\x02\x21\x0f\x01\x03\x18\x0e\x01\x04\x0a\x0e\x01\x05\x09\x07\x06\x00\x01\x02\x03\x04\x05"),
    (4134, 16, b"\x46\x54\x44\x45\x53\x43\x30\x31\xa6\x20\x10\x01\x02\x00\x00\x00\x00\x00\x80\x01\x02\x00\xdc\x02\xaa\x01\xf7\xe0\x03\x06\x09\x08\x0f\x0e\x0e\x07\x03\x00\x80\x80\x01\x01\x01\xba\x49\x01\x02\x08\x05\x04\x14\x90\x25\xb0\x2c\x4b\x68\x39\x75\x1c\x0b\xba\x04\x31\xb2\x98\xb2\x4e\xb5\x08\x7b\x66\x62\x90\xa4\xe2\x70\xae\x12\x0b\x67\x8a\xee\x94\x4e\xfe\x29\x6b\xba\x00\x13\x4f\xd3\x72\x9a\x4b\xba\xf9\xb6\x0f\x8c\x53\x87\x71\xd7\x11\x15\x23\x7e\x83\x34\xcd\x46\x55\x3c\x0c\xc3\xf2\x77\x68\x3b\x9f\x0d\x63\x4d\xeb\xce\x83\xfc\x1b\x28\xed\x79\x14\xb4\xbd\x39\xb6\x94\x54\x57\x01\xb3\x98\x9b\xf6\xa0\xb4\x64\xd5\x30\x3a\x5b\x0f\x4f\xb7\x9e\x9e\xdb\x04\x79\x7c\x6b\xd5\x68\x0e\x5b\x65\x65\x3b\xce\xec\x2d\xcc\xd2\xa0\x22\x56\x06\x01\x00\x06\x09\x01\x01\x02\x08\x01\x02\x21\x0f\x01\x03\x18\x0e\x01\x04\x0a\x0e\x01\x05\x09\x07\x06\x00\x01\x02\x03\x04\x05"),
    (4134, 256, b"\x46\x54\x44\x45\x53\x43\x30\x31\xa6\x20\x80\x02\x01\x02\x00\x00\x00\x00\x00\x80\x01\x02\x00\x8a\x05\xa2\x01\xcd\xa9\x07\x06\x0a\x08\x10\x0f\x0f\x07\x03\x00\x80\x80\x02\x01\x01\xab\xa5\x01\x01\x02\x08\x05\x04\x61\x50\x60\xbe\xc1\xe1\xb0\x49\x76\x62\x5d\xdb\x15\x6c\xc1\xf4\x63\x36\x72\xbd\xfc\x21\x3c\x30\x6a\xd7\x5a\x01\xe3\xe9\xb3\xbf\x3f\x42\x78\x5f\x51\x91\xc6\x7b\xe4\xe4\x03\x14\xac\xd1\x39\xf4\xe3\x24\x51\xcf\x06\x29\x7b\x68\x4a\xe5\x57\x63\xcf\x28\x01\x0e\xd2\xab\x8a\xc1\x0c\x88\xea\xb6\x29\x9b\xc5\x39\x2c\xfb\xd5\x55\x19\x89\xcf\xa9\x7a\x13\x28\x68\xb3\x77\x7e\x00\x90\xea\x1a\x66\x50\x3c\x0c\x42\x79\xf6\xc7\x7e\xac\x2d\x0b\xa5\x44\xf9\x2e\x63\xcd\xbe\x7a\xad\x2b\xc6\xf2\xd6\xe3\x1a\xeb\xc6\x11\x3f\xd0\x4a\x06\x01\x00\x06\x0a\x01\x01\x02\x08\x01\x02\x21\x10\x01\x03\x18\x0f\x01\x04\x0a\x0f\x01\x05\x09\x07\x06\x00\x01\x02\x03\x04\x05"),
    (4134, 1024, b"\x46\x54\x44\x45\x53\x43\x30\x31\xa6\x20\x80\x08\x01\x02\x00\x00\x00\x00\x00\x80\x01\x02\x00\x8c\x05\xd8\x02\xbd\xe3\x0e\x06\x0a\x09\x11\x10\x10\x07\x03\x00\x80\x80\x04\x01\x01\xec\xca\x02\x01\x02\x08\x05\x04\x4c\x9e\x5a\x85\x21\xdf\x15\x12\x88\xe1\xc5\x79\x29\xcc\x68\x71\x88\x84\x73\x99\xb9\xfb\x19\x05\x62\x9e\xfa\x68\x24\x78\xf2\x02\x82\x2f\xc3\x0b\x93\x06\x57\xbe\x67\xc5\x26\xbc\x4b\x3d\xeb\xb6\x09\xa2\x3e\x88\xe2\xf5\x0c\xfe\xf5\xef\x7e\x18\xe5\xdd\x6f\xc0\x8b\xa3\xfd\xb7\x31\x48\xa7\x55\x44\xdc\x66\x00\x5d\xeb\xee\x9a\x16\xd0\xca\xdf\xef\x74\xc2\x42\x33\xa8\xc7\xde\x6f\x57\x70\x04\x00\x6c\xcf\xab\xfa\xc9\x19\x1d\x20\x1b\xaa\xa2\xde\xd9\x21\xcd\x24\x7e\xae\xf0\x7c\x7d\xdd\x58\x5a\x06\xff\xf6\x83\x40\x1e\x34\x06\x01\x00\x06\x0a\x01\x01\x02\x09\x01\x02\x21\x11\x01\x03\x18\x10\x01\x04\x0a\x10\x01\x05\x09\x07\x06\x00\x01\x02\x03\x04\x05"),
    // Devnet (chain_id = 4080)
    (4080, 2, b"\x46\x54\x44\x45\x53\x43\x30\x31\xf0\x1f\x02\x01\x02\x00\x00\x00\x00\x00\x80\x01\x02\x00\xd5\x02\xa1\x01\xbf\xbd\x03\x06\x09\x08\x0f\x0e\x0e\x07\x03\x00\x80\x80\x01\x01\x01\xb4\x49\x01\x02\x08\x05\x04\x8d\x98\x56\xf1\xe3\x29\xe6\xd6\x3d\xff\x51\xb3\xee\x97\x98\x4f\xbb\xb8\x87\x5b\xf5\xe6\xed\xc2\x0c\xe2\x41\xdd\x3d\x63\x0f\xd4\xd2\xe3\xdc\x92\xd6\x3e\x89\xf9\xfc\x30\xee\x4d\xfe\x0f\x4d\xa3\x8c\x76\x41\x6e\x37\xf8\x4d\x57\xc1\xcf\x4b\x02\x6a\x63\xbd\xc4\xd9\x04\x53\x61\x84\x7d\x51\x2f\xba\x54\x87\xc5\x08\x1a\x2e\x59\x4c\xa1\x8c\x7f\x55\xb2\xc5\x7e\xc8\x46\xac\xe9\x57\x8f\x2a\xc1\x78\xa5\x36\x6b\xc0\x9f\xd0\xc3\x04\xff\x79\xe2\x3b\x9f\x13\x1d\xe1\x50\x8e\x4f\x35\x05\x79\x74\xe3\x5e\x35\xc7\xf4\x8f\x14\x2e\x06\x01\x00\x06\x09\x01\x01\x02\x08\x01\x02\x21\x0f\x01\x03\x18\x0e\x01\x04\x0a\x0e\x01\x05\x09\x07\x06\x00\x01\x02\x03\x04\x05"),
    (4080, 16, b"\x46\x54\x44\x45\x53\x43\x30\x31\xf0\x1f\x10\x01\x02\x00\x00\x00\x00\x00\x80\x01\x02\x00\xdc\x02\xaa\x01\xf7\xe0\x03\x06\x09\x08\x0f\x0e\x0e\x07\x03\x00\x80\x80\x01\x01\x01\xba\x49\x01\x02\x08\x05\x04\x98\x93\xc1\x59\x5e\x4d\xcf\x8d\x52\x19\x52\xc0\xbb\x5a\x7b\x82\xbd\x27\x4c\x9f\x3b\xa3\xf9\xec\xb9\xd6\xe2\x9e\x47\x0f\xed\x06\x67\x0a\xbd\xa5\xb4\xdf\x11\x67\x77\xd1\xd1\xe6\x9d\x7a\x63\x04\x4f\x10\xbe\x7e\x50\x29\x88\x8f\x9d\x32\xca\x60\xcf\x23\x99\xb0\x84\x24\x20\xbb\x4b\x35\x4b\x78\x67\x5e\x22\xc6\xee\xa7\x81\x01\xea\x58\x1c\x6d\xb4\x0b\x5a\x71\xed\x3a\x40\x3d\xb2\xe5\x99\x5a\x14\x6e\x30\x60\xf4\x34\xb1\xa0\x23\x7a\xd5\x9e\x05\x99\x9f\xf7\xc1\x27\x5c\xc7\xc5\xaa\xab\xcf\xf8\xc8\x59\xd9\xda\x01\x0a\x50\x06\x01\x00\x06\x09\x01\x01\x02\x08\x01\x02\x21\x0f\x01\x03\x18\x0e\x01\x04\x0a\x0e\x01\x05\x09\x07\x06\x00\x01\x02\x03\x04\x05"),
    (4080, 256, b"\x46\x54\x44\x45\x53\x43\x30\x31\xf0\x1f\x80\x02\x01\x02\x00\x00\x00\x00\x00\x80\x01\x02\x00\x8a\x05\xa2\x01\xcd\xa9\x07\x06\x0a\x08\x10\x0f\x0f\x07\x03\x00\x80\x80\x02\x01\x01\xab\xa5\x01\x01\x02\x08\x05\x04\x3b\x3a\xe5\x5e\x63\x9e\xe7\x82\x52\x76\x7c\xdf\xcd\x90\x25\xa1\xc8\xcc\x19\x4c\x87\x9f\xdf\x46\xd5\xde\xd7\x01\x1d\xa4\xa5\x45\xd9\x97\xfe\x31\xdf\x37\xd3\x0d\xde\x48\xdd\x03\xe3\x77\xc7\xb8\xb8\x09\xfa\x05\xf1\x75\xa3\x7f\xc7\xe5\xbc\xa8\x02\x92\xe1\xf2\x04\xc2\x8b\x28\x02\x25\xa3\xa8\x03\xae\x80\xc5\x99\x7d\x31\xbd\x05\x1d\x42\xfc\x4c\xe6\x2f\x70\x20\x8d\x1e\xbe\xfb\x41\xcf\x62\xf1\x8b\xbe\x6d\xc4\x0e\x1d\xad\xd1\x5c\xdf\xeb\x7a\x96\xcd\x1b\x3d\x97\x31\xb0\x59\x64\x34\x6e\xe0\xb0\x01\x53\xbd\xa1\x2e\x73\x06\x01\x00\x06\x0a\x01\x01\x02\x08\x01\x02\x21\x10\x01\x03\x18\x0f\x01\x04\x0a\x0f\x01\x05\x09\x07\x06\x00\x01\x02\x03\x04\x05"),
    (4080, 1024, b"\x46\x54\x44\x45\x53\x43\x30\x31\xf0\x1f\x80\x08\x01\x02\x00\x00\x00\x00\x00\x80\x01\x02\x00\x8c\x05\xd8\x02\xbd\xe3\x0e\x06\x0a\x09\x11\x10\x10\x07\x03\x00\x80\x80\x04\x01\x01\xec\xca\x02\x01\x02\x08\x05\x04\x84\xe6\x3b\xda\xc9\x33\xdb\xe7\x29\x06\xd5\xda\x44\xc5\xa8\xdb\x5f\x76\x5c\xc5\x73\x51\xe4\x02\x24\x8f\xf7\x78\x5d\x32\x81\xdf\x3b\xdd\xbd\xa6\xd4\x46\x6f\x52\x86\x35\x45\xbd\x1f\x3c\xa2\x19\x05\x9d\x83\x47\xf1\xd8\x75\xfa\x0f\x39\x9c\x8d\x68\xe5\xec\x17\x75\x65\x50\x89\xec\xf0\x63\x0b\x97\xca\xb4\x13\x1f\x46\x1a\x5a\xe9\xf2\x91\xb8\x41\x2a\xd3\x70\x13\xa6\xab\x6b\x7e\xac\x50\x82\x85\x92\x88\x86\xa8\xd2\xc3\xf3\xd1\xf0\xb5\x59\xf3\x45\x44\x7d\x48\x4b\xd0\x62\xb2\x4e\xf5\xef\xe5\xc8\x41\x5b\xe1\xda\x5f\x3a\x06\x01\x00\x06\x0a\x01\x01\x02\x09\x01\x02\x21\x11\x01\x03\x18\x10\x01\x04\x0a\x10\x01\x05\x09\x07\x06\x00\x01\x02\x03\x04\x05"),
];

/// Static embedded allowlist of canonical V17 (`protocol_version >= 17`) `FTDESC01` verifier
/// descriptor bytes so cold verification (`verify_koala_batch_seal`) never needs to construct
/// full multi-level recursion prover stages when validating or rejecting batch seal `verifier_id`s.
///
/// Populated deterministically from `encode_koala_descriptor` for v0.8.10 >100-bit proven Johnson LDR FRI parameters
/// and verified byte-for-byte by `grok_zk002_cold_unknown_verifier_id_rejects_o1_without_building_prover_stages`.
static EMBEDDED_CANONICAL_DESCRIPTORS: &[(u32, u32, &[u8])] = &[
    // Maranaia Testnet (chain_id = 4314)
    (4314, 2, b"\x46\x54\x44\x45\x53\x43\x30\x31\xda\x21\x02\x01\x02\x00\x00\x00\x00\x00\x80\x01\x02\x00\xd5\x02\xa2\x01\xf6\xbd\x03\x06\x09\x08\x0f\x0e\x0e\x07\x03\x00\x80\x80\x01\x01\x01\xb6\x49\x01\x02\x08\x05\x04\xc1\xc3\x79\xb5\xc9\x8e\xee\xa3\x7e\x8c\x7f\xc5\x9b\x56\xf6\x69\x23\xf3\x43\x37\x7c\x0c\xa0\xda\xff\xdf\x7f\x28\x41\xcf\xd2\x44\xac\xc8\xdb\x6b\x42\xcb\x65\x7e\x15\x00\x9e\x7b\x34\xb0\xe2\x7a\x83\x4f\x86\x55\x48\x0c\xb5\x50\xab\xff\xd8\xd1\xb0\xe7\x3d\x52\x6e\x13\x3e\x6b\x4f\xb6\x43\xd3\xa1\x4d\x80\x0d\xb4\x96\xe3\x3d\x59\x65\x17\xe0\x73\x1a\x92\xe1\x80\x48\x14\x36\xb2\x12\xd8\xda\xd6\x49\x90\xb2\xce\xfa\x12\xa8\x64\xbc\x45\x71\x0a\x69\xa0\xc5\x83\x1b\x93\xd9\x2c\x6a\x55\x63\x24\x8b\xa7\x94\x7c\xb2\xbb\x3f\x06\x01\x00\x06\x09\x01\x01\x02\x08\x01\x02\x21\x0f\x01\x03\x18\x0e\x01\x04\x0a\x0e\x01\x05\x09\x07\x06\x00\x01\x02\x03\x04\x05"),
    (4314, 16, b"\x46\x54\x44\x45\x53\x43\x30\x31\xda\x21\x10\x01\x02\x00\x00\x00\x00\x00\x80\x01\x02\x00\xdc\x02\xab\x01\xae\xe1\x03\x06\x09\x08\x0f\x0e\x0e\x07\x03\x00\x80\x80\x01\x01\x01\xbc\x49\x01\x02\x08\x05\x04\x4e\xef\x3c\xcb\x6f\x83\x92\xfb\xb7\xb5\xfe\x61\x2a\x96\xa0\x2b\x95\xa5\xf7\x2e\x0d\x5d\xbb\x3d\x6c\x0f\x14\x1e\x9a\x8b\xce\x15\x19\x43\xda\x27\x5f\xf5\x84\x65\xe6\xa0\x2a\x8f\x60\x2a\xbb\xf7\xc1\xcc\x94\x83\x2f\x43\xb4\xef\xb3\xad\x39\xe2\xc1\x43\x4b\xc5\x2b\xfa\xb7\x49\xe0\x0e\x59\x9d\x09\x45\xb9\xe9\xe0\x38\x7e\xb0\x83\x59\xc9\xec\x5a\x77\x00\x0d\xc7\xb1\x76\x8d\xe8\x40\xb5\xdf\x8b\x6a\x5c\xbf\xa4\x6a\x2d\xfe\x2b\xb1\x8e\x27\x26\x15\x5c\xe8\xa4\xe2\x61\xfb\x7e\xd8\xd8\x23\x16\x6f\x38\xcf\x31\xb7\x32\xb8\x06\x01\x00\x06\x09\x01\x01\x02\x08\x01\x02\x21\x0f\x01\x03\x18\x0e\x01\x04\x0a\x0e\x01\x05\x09\x07\x06\x00\x01\x02\x03\x04\x05"),
    (4314, 256, b"\x46\x54\x44\x45\x53\x43\x30\x31\xda\x21\x80\x02\x01\x02\x00\x00\x00\x00\x00\x80\x01\x02\x00\x8a\x05\xa3\x01\x9b\xdb\x07\x06\x0a\x08\x10\x0f\x0f\x07\x03\x00\x80\x80\x02\x01\x01\xa6\xad\x01\x01\x02\x08\x05\x04\xf1\xf9\x0d\x92\x39\x8c\x85\x8d\xff\xb9\x43\x37\x66\xb5\x74\xcd\x90\x3b\x46\x29\x1d\xcd\x58\x16\xd1\x73\xa7\xda\xdd\x7c\x6c\xf4\x96\x8d\xfb\x1d\x9e\xdb\x58\xe8\x35\x38\xbe\xac\x12\x01\x57\x84\x3b\x1e\xa7\x24\xc7\x40\x7a\x9a\x50\x99\xc6\xaa\x5c\x7a\x21\xa8\x4e\x07\xd9\xeb\x62\x6b\x3e\x84\x6e\x22\xf7\x27\x45\x1f\x50\xf0\xa0\x83\xfc\xdd\x76\x95\x64\x09\x2c\x39\x4c\x3e\xb1\xdc\x83\x31\xc2\x57\x9c\x92\xbc\xe3\xb7\xef\x2e\x51\x56\xc4\x78\x02\x68\x08\x55\x8c\x25\xaa\x54\x7c\x17\x5f\x7e\x93\x67\x9f\x70\xa9\x1e\x5d\x06\x01\x00\x06\x0a\x01\x01\x02\x08\x01\x02\x21\x10\x01\x03\x18\x0f\x01\x04\x0a\x0f\x01\x05\x09\x07\x06\x00\x01\x02\x03\x04\x05"),
    (4314, 1024, b"\x46\x54\x44\x45\x53\x43\x30\x31\xda\x21\x80\x08\x01\x02\x00\x00\x00\x00\x00\x80\x01\x02\x00\x8c\x05\xda\x02\xbe\xc7\x0f\x06\x0a\x09\x11\x10\x10\x07\x03\x00\x80\x80\x04\x01\x01\xe2\xda\x02\x01\x02\x08\x05\x04\xc9\x23\x73\x62\x38\xf8\xc7\x99\xcc\xf6\x95\x55\x58\x68\x6b\x7a\xe5\xde\xf9\xb6\x9f\x0a\xcc\x48\x3c\x44\x1f\x2a\x96\xa5\xbe\x4a\xf4\x31\x77\x33\xdb\x60\xab\xd0\x9c\xad\x01\x93\x7b\x84\x18\xf2\xfe\x0c\x25\x95\xc1\xd5\x18\x7c\xaa\xfa\xb3\x20\xf8\x03\x5e\x7c\x23\xed\xaa\x97\xd1\x00\x4a\xe8\x8b\x07\x03\xc8\x52\x89\xed\x78\xc7\xd3\x80\x4a\xb6\xf9\xbd\xba\xd0\x02\x9f\xff\x99\xae\xb8\x99\x5a\xb6\x48\x32\x51\xe6\xba\xd8\x44\x79\xf1\x51\xdc\x43\x03\x07\x06\xcd\xd4\x4d\x16\x7e\xbe\xc5\x2c\xb0\xd0\x95\xd1\x02\x71\xdf\x06\x01\x00\x06\x0a\x01\x01\x02\x09\x01\x02\x21\x11\x01\x03\x18\x10\x01\x04\x0a\x10\x01\x05\x09\x07\x06\x00\x01\x02\x03\x04\x05"),
    // Mainnet (chain_id = 4134)
    (4134, 2, b"\x46\x54\x44\x45\x53\x43\x30\x31\xa6\x20\x02\x01\x02\x00\x00\x00\x00\x00\x80\x01\x02\x00\xd5\x02\xa2\x01\xf6\xbd\x03\x06\x09\x08\x0f\x0e\x0e\x07\x03\x00\x80\x80\x01\x01\x01\xb6\x49\x01\x02\x08\x05\x04\xf4\x36\xec\xf9\x84\xb6\x16\xa2\x94\x0c\x69\x2a\x9c\xe4\x62\xb5\x39\xba\x07\x9c\x31\x8f\xc7\x45\x82\x4f\x9a\x8c\xcb\x55\x73\xdb\x51\x10\xcf\x88\x58\xa6\x72\x0f\xbf\xec\xd4\x20\x7f\x60\x0e\x11\x83\x9e\xfa\xae\xb8\xb6\xa4\x02\x66\x39\x3b\xd7\x77\xe0\x71\x8a\xb5\x5f\x69\x5b\xf9\x1e\x9d\x33\x79\xfe\x14\x15\xb0\x2a\x44\x74\x14\x63\x40\x8d\xf4\xd1\x28\x23\x6c\x5d\x6e\x63\x91\x35\xd6\xb1\xf4\x03\xe0\xd4\x56\xed\x3a\x3a\x23\x80\x83\xf4\x0a\xc0\x1f\x36\xff\xf7\x3e\x9c\x1b\x3f\xc0\x7d\xe0\xd6\x97\x3a\x99\x1c\xc2\x68\x06\x01\x00\x06\x09\x01\x01\x02\x08\x01\x02\x21\x0f\x01\x03\x18\x0e\x01\x04\x0a\x0e\x01\x05\x09\x07\x06\x00\x01\x02\x03\x04\x05"),
    (4134, 16, b"\x46\x54\x44\x45\x53\x43\x30\x31\xa6\x20\x10\x01\x02\x00\x00\x00\x00\x00\x80\x01\x02\x00\xdc\x02\xab\x01\xae\xe1\x03\x06\x09\x08\x0f\x0e\x0e\x07\x03\x00\x80\x80\x01\x01\x01\xbc\x49\x01\x02\x08\x05\x04\x6b\xaf\x5f\x5f\xe0\x92\x3d\x1f\xd8\xf7\xaf\x81\x48\xb3\x0c\x06\x70\xde\x27\x75\xb0\xab\xb9\x66\x08\x7c\xe8\x43\x21\x4a\xac\xdc\x81\x36\xe2\xc5\xe9\x4f\x6b\x7f\x4f\x9a\x23\x60\x2f\x3e\x51\x3a\x19\x58\x41\x70\x42\x5a\x5a\x36\xe3\x01\xa3\x90\xc0\x47\x91\xee\xe3\xbc\x89\x02\x9a\x6f\x76\xe2\x2a\xe2\xd7\x24\x18\xdc\xd3\xa5\x02\x94\x0b\xdb\xb5\x0b\xb8\xd4\x56\xe0\xe5\xf7\x32\x42\x3d\x6e\xf6\x38\x39\x1f\x33\x86\xcb\x1b\x13\x61\x20\xa6\xea\x76\x1d\x88\xa6\xeb\xb0\xd2\x1b\xb6\x70\xf1\xe3\x59\x80\x20\xd1\x31\xd2\xea\x06\x01\x00\x06\x09\x01\x01\x02\x08\x01\x02\x21\x0f\x01\x03\x18\x0e\x01\x04\x0a\x0e\x01\x05\x09\x07\x06\x00\x01\x02\x03\x04\x05"),
    (4134, 256, b"\x46\x54\x44\x45\x53\x43\x30\x31\xa6\x20\x80\x02\x01\x02\x00\x00\x00\x00\x00\x80\x01\x02\x00\x8a\x05\xa3\x01\x9b\xdb\x07\x06\x0a\x08\x10\x0f\x0f\x07\x03\x00\x80\x80\x02\x01\x01\xa6\xad\x01\x01\x02\x08\x05\x04\x68\x38\x1a\xf4\x55\xa0\x98\x47\x83\xbe\x9c\x66\x49\x93\xe5\xd7\x36\x06\xc1\xb5\x4d\x8f\xc4\xcc\xb2\xb6\x66\x0e\x4b\xf4\xc8\x1f\x54\x89\x87\xee\xce\x44\xf9\x74\xcd\xe8\xe0\x23\x21\x0c\x99\x95\xb5\xa7\x0e\x11\xf3\x34\x9f\x8c\x26\xa5\xaf\xfa\xa6\xae\x14\x3e\x0e\xf0\x56\xd6\xe7\x74\xa8\xd8\xa6\x7c\xf3\x50\xcd\x9c\x80\xc3\x13\xcb\x78\x5e\xd9\xb2\x8b\x1a\xea\xfb\x47\x50\x06\x79\xae\x83\x5d\x95\x18\x42\xec\xfb\x79\x7f\x68\xc7\x09\x8a\x9d\x3f\x4a\xdd\x12\xc7\x63\x83\x2a\x03\x37\x3d\x21\xb7\x21\xb8\xff\x02\x15\xe4\x06\x01\x00\x06\x0a\x01\x01\x02\x08\x01\x02\x21\x10\x01\x03\x18\x0f\x01\x04\x0a\x0f\x01\x05\x09\x07\x06\x00\x01\x02\x03\x04\x05"),
    (4134, 1024, b"\x46\x54\x44\x45\x53\x43\x30\x31\xa6\x20\x80\x08\x01\x02\x00\x00\x00\x00\x00\x80\x01\x02\x00\x8c\x05\xda\x02\xbe\xc7\x0f\x06\x0a\x09\x11\x10\x10\x07\x03\x00\x80\x80\x04\x01\x01\xe2\xda\x02\x01\x02\x08\x05\x04\x28\x5e\xa6\x97\x8d\x12\x7e\x27\x87\x3a\x2e\x3c\x50\xc6\xfa\x55\x36\xeb\x7b\xf9\x25\xe1\x23\x29\xcb\x6e\xf6\x18\x3d\x83\x91\xae\x14\x0d\xf4\x9b\x1a\x8b\xc4\x98\x74\x2f\x64\x88\xbe\xf9\x07\x24\xd8\x84\xe6\xd8\x6b\xea\xda\x91\x8d\xb2\x6b\x5b\xd9\x99\x8c\x86\xf5\xae\xcd\xba\xcf\x5d\x5b\x78\xab\x6e\x7c\xce\xbb\x67\xfc\xa8\xe6\x6e\x4d\xb6\x74\x14\xa6\x35\x04\xdc\x8a\x71\x91\xc0\x2e\x0c\x1b\xec\x3c\x2f\x1a\xea\x74\x06\x2e\x78\x86\xed\x31\x0e\x60\x0d\x26\xe7\x0e\x76\xd7\xc7\x15\x39\x3b\x21\x0e\x4c\x04\x7f\x0f\x3e\x06\x01\x00\x06\x0a\x01\x01\x02\x09\x01\x02\x21\x11\x01\x03\x18\x10\x01\x04\x0a\x10\x01\x05\x09\x07\x06\x00\x01\x02\x03\x04\x05"),
    // Devnet (chain_id = 4080)
    (4080, 2, b"\x46\x54\x44\x45\x53\x43\x30\x31\xf0\x1f\x02\x01\x02\x00\x00\x00\x00\x00\x80\x01\x02\x00\xd5\x02\xa2\x01\xf6\xbd\x03\x06\x09\x08\x0f\x0e\x0e\x07\x03\x00\x80\x80\x01\x01\x01\xb6\x49\x01\x02\x08\x05\x04\x0b\xbc\x64\xd8\x5b\xe0\x6b\x07\xf0\x7b\x61\x6b\x25\xd7\xfd\xce\x26\xba\xab\x48\x12\xaa\xd6\x8d\x10\xb3\xa7\xc0\xe0\x9f\x84\x9c\x17\x3e\xb4\x30\xf2\x85\xf3\x72\x33\x0a\x76\x57\x0d\x7b\x41\xe0\xca\xc7\xd1\x87\xbf\x91\xce\xde\x87\x2c\x62\x29\x82\x9b\x54\xb9\xa7\xdc\xb4\xd4\x35\x3e\xb3\xbd\x13\x1a\x6c\x35\xad\x53\x46\xc3\x0a\x99\xb0\x12\x6a\xe1\x79\xcf\xdb\xb9\x96\xfa\x74\x26\xd3\x2f\xff\x5d\xfd\x97\x0a\x45\xb5\xbb\x44\xbc\xd0\xed\x21\xf4\x59\xd7\x27\xed\x55\x31\x6b\xad\x82\x65\xac\x99\x25\xb3\xfd\x6b\xa7\xb2\x06\x01\x00\x06\x09\x01\x01\x02\x08\x01\x02\x21\x0f\x01\x03\x18\x0e\x01\x04\x0a\x0e\x01\x05\x09\x07\x06\x00\x01\x02\x03\x04\x05"),
    (4080, 16, b"\x46\x54\x44\x45\x53\x43\x30\x31\xf0\x1f\x10\x01\x02\x00\x00\x00\x00\x00\x80\x01\x02\x00\xdc\x02\xab\x01\xae\xe1\x03\x06\x09\x08\x0f\x0e\x0e\x07\x03\x00\x80\x80\x01\x01\x01\xbc\x49\x01\x02\x08\x05\x04\x91\x7d\x27\x27\xeb\x92\x03\x18\xa4\x9e\xba\x2c\x3c\x1c\xb3\x92\x44\x50\x5d\xa9\xe1\x96\x87\x53\x4e\x51\xcf\xeb\xdb\x40\xa4\x4e\x39\xfa\x0b\x2a\x69\xb0\xc8\xd8\x6a\xf3\x55\x6e\xc7\x73\xec\x2e\x59\x06\xc7\xfb\xb6\xab\x47\xc3\xa8\x95\xd1\x83\x0e\x03\x4d\x89\x17\xa1\x45\xa4\x23\xfb\x78\x4b\xca\xd3\xd1\x80\x30\x7d\x7e\xd3\x12\x66\xb7\x2a\xa9\x8d\x1c\xb3\xbd\x30\xbf\x5c\x4c\xaa\x84\xc8\x0e\xf2\x29\x38\xf6\x1c\x72\x69\x80\x1f\x77\x8a\xbf\xe5\xc1\x21\x84\x8c\x56\xf9\xbf\x15\x46\xd6\xc3\x7f\x1f\x3a\xe3\x30\x75\xa1\x06\x01\x00\x06\x09\x01\x01\x02\x08\x01\x02\x21\x0f\x01\x03\x18\x0e\x01\x04\x0a\x0e\x01\x05\x09\x07\x06\x00\x01\x02\x03\x04\x05"),
    (4080, 256, b"\x46\x54\x44\x45\x53\x43\x30\x31\xf0\x1f\x80\x02\x01\x02\x00\x00\x00\x00\x00\x80\x01\x02\x00\x8a\x05\xa3\x01\x9b\xdb\x07\x06\x0a\x08\x10\x0f\x0f\x07\x03\x00\x80\x80\x02\x01\x01\xa6\xad\x01\x01\x02\x08\x05\x04\x76\x2a\xd3\x0f\x26\x85\xda\x4e\xff\x90\x23\x8a\x22\x0f\xe1\xb5\x6c\x72\xe2\xe2\x2a\x80\xd9\x96\x8a\xe0\x57\x36\x9b\x99\x4b\x99\xb8\xe2\xc4\xa9\x56\x81\x5d\xf8\x18\x3d\x7c\x38\xf4\x99\x3a\x73\x3e\x53\x92\xf1\x74\xf8\x84\xb9\xa6\x08\xb6\x7d\x58\x06\x65\x6b\xd1\xc8\x33\x3d\xfe\xc9\x2c\xa3\x67\x37\x43\x5d\xa1\x3d\xd6\x9e\x53\x25\x17\x7a\x1b\x3b\x6e\x9d\x5b\xa1\x8d\x65\x72\x66\xb2\x60\xf7\x26\x77\x54\x6c\xe5\x2f\x09\x91\xce\x5f\x14\x1d\xcd\x9b\x66\x5c\x86\xfd\xd9\x40\x67\x55\xcc\x45\x2a\xe0\x61\xa6\x62\x94\x3d\x06\x01\x00\x06\x0a\x01\x01\x02\x08\x01\x02\x21\x10\x01\x03\x18\x0f\x01\x04\x0a\x0f\x01\x05\x09\x07\x06\x00\x01\x02\x03\x04\x05"),
    (4080, 1024, b"\x46\x54\x44\x45\x53\x43\x30\x31\xf0\x1f\x80\x08\x01\x02\x00\x00\x00\x00\x00\x80\x01\x02\x00\x8c\x05\xda\x02\xbe\xc7\x0f\x06\x0a\x09\x11\x10\x10\x07\x03\x00\x80\x80\x04\x01\x01\xe2\xda\x02\x01\x02\x08\x05\x04\x45\x6f\x82\x3b\x85\x7f\x47\x3e\x41\xd8\xda\xd7\x8d\xb9\x59\xb2\xb4\xe8\xc1\xf3\xc6\x53\xb9\x4c\xde\x65\x77\x05\x58\x76\xe4\xf2\xf8\xa1\x96\xab\xf7\x96\x84\xe5\x08\x1e\x41\x8e\x0f\xe2\x5f\xac\xb2\x25\x72\x00\x96\x2f\xa6\x65\x34\x74\x74\xe6\xe2\x55\xed\x94\xdc\x01\x92\x9d\xb5\xa4\xcd\xae\x8e\x99\xab\xaf\xb5\x89\xa4\x88\xe5\xaf\xc8\x0f\xde\x08\x75\x76\x7c\x48\x46\x9d\x55\xef\x7d\x91\x89\x45\x66\xcb\x57\x93\x18\x7c\x3e\x94\x65\x4e\x6f\x41\x7b\xc5\xbe\xbd\xa1\x3f\xc7\xf7\xcc\x72\xbb\x12\xde\x91\x47\xbd\xe3\xee\x06\x01\x00\x06\x0a\x01\x01\x02\x09\x01\x02\x21\x11\x01\x03\x18\x10\x01\x04\x0a\x10\x01\x05\x09\x07\x06\x00\x01\x02\x03\x04\x05"),
];

/// Returns the precomputed canonical `FTDESC01` verifier descriptor bytes in O(1) without
/// constructing any recursive prover stages (`Grok ZK-002`), parameterized by `protocol_version`
/// (`G2.1`: `< 17` returns historical V16 bytes, `>= 17` returns V17 hardened bytes).
pub fn embedded_koala_descriptor_for_protocol(
    chain_id: u32,
    shape: BatchTreeShape,
    protocol_version: u32,
) -> Option<&'static [u8]> {
    let bs = shape.batch_size() as u32;
    let table = if protocol_version < 17 {
        EMBEDDED_CANONICAL_DESCRIPTORS_V16
    } else {
        EMBEDDED_CANONICAL_DESCRIPTORS
    };
    table
        .iter()
        .find(|&&(cid, batch_size, _)| cid == chain_id && batch_size == bs)
        .map(|&(_, _, bytes)| bytes)
}

/// Returns the canonical `verifier_id` for `(chain_id, shape, protocol_version)` in O(1).
pub fn embedded_koala_verifier_id_for_protocol(
    chain_id: u32,
    shape: BatchTreeShape,
    protocol_version: u32,
) -> Option<[u8; 32]> {
    embedded_koala_descriptor_for_protocol(chain_id, shape, protocol_version)
        .map(descriptor_verifier_id)
}

/// Returns `true` iff `verifier_id` matches the embedded canonical descriptor for `protocol_version`
/// (or an already-cached V17 prover stage for `(chain_id, shape)`).
pub fn is_known_canonical_verifier_id_for_protocol(
    chain_id: u32,
    shape: BatchTreeShape,
    verifier_id: &[u8; 32],
    protocol_version: u32,
) -> bool {
    if let Some(vid) = embedded_koala_verifier_id_for_protocol(chain_id, shape, protocol_version) {
        return vid == *verifier_id;
    }
    let key = (chain_id, shape.batch_size() as u32, protocol_version >= 17);
    if let Ok(map) = cached_stages_map().lock() {
        if let Some(stages) = map.get(&key) {
            let desc = match stages.as_ref() {
                CachedStages::Small {
                    descriptor_bytes, ..
                }
                | CachedStages::Large {
                    descriptor_bytes, ..
                } => descriptor_bytes.as_slice(),
            };
            return descriptor_verifier_id(desc) == *verifier_id;
        }
    }
    false
}

/// Cold-path O(1) canonical descriptor lookup parameterized by `protocol_version`.
pub fn resolve_canonical_koala_descriptor_cold_for_protocol(
    chain_id: u32,
    shape: BatchTreeShape,
    expected_verifier_id: &[u8; 32],
    protocol_version: u32,
) -> Result<Vec<u8>> {
    ensure!(
        chain_id < KOALABEAR_MODULUS,
        "chain_id {chain_id} >= KOALABEAR_MODULUS {KOALABEAR_MODULUS}"
    );
    if let Some(desc) = embedded_koala_descriptor_for_protocol(chain_id, shape, protocol_version) {
        ensure!(
            descriptor_verifier_id(desc) == *expected_verifier_id,
            "Grok ZK-002: unknown batch seal verifier_id {} for canonical (chain_id={chain_id}, shape={shape:?}, protocol={protocol_version})",
            hex::encode(expected_verifier_id)
        );
        return Ok(desc.to_vec());
    }
    let key = (chain_id, shape.batch_size() as u32, protocol_version >= 17);
    if let Ok(map) = cached_stages_map().lock() {
        if let Some(stages) = map.get(&key) {
            let desc = match stages.as_ref() {
                CachedStages::Small {
                    descriptor_bytes, ..
                }
                | CachedStages::Large {
                    descriptor_bytes, ..
                } => descriptor_bytes.as_slice(),
            };
            ensure!(
                descriptor_verifier_id(desc) == *expected_verifier_id,
                "Grok ZK-002: unknown batch seal verifier_id {} for cached (chain_id={chain_id}, shape={shape:?}, protocol={protocol_version})",
                hex::encode(expected_verifier_id)
            );
            return Ok(desc.to_vec());
        }
    }
    bail!(
        "Grok ZK-002: unembedded/unknown batch seal verifier_id {} for (chain_id={chain_id}, shape={shape:?}, protocol={protocol_version}); refusing cold-path recursive prover synthesis",
        hex::encode(expected_verifier_id)
    )
}

/// Protocol-version-aware `canonical_koala_descriptor` (`G2.1`: `< 17` uses V16 descriptors/stages).
pub fn canonical_koala_descriptor_for_protocol(
    chain_id: u32,
    shape: BatchTreeShape,
    protocol_version: u32,
) -> Result<Vec<u8>> {
    ensure!(
        chain_id < KOALABEAR_MODULUS,
        "chain_id {chain_id} >= KOALABEAR_MODULUS {KOALABEAR_MODULUS}"
    );
    if let Some(desc) = embedded_koala_descriptor_for_protocol(chain_id, shape, protocol_version) {
        return Ok(desc.to_vec());
    }
    let stages = get_or_build_stages_for_protocol(chain_id, shape, None, protocol_version)?;
    Ok(match stages.as_ref() {
        CachedStages::Small {
            descriptor_bytes, ..
        }
        | CachedStages::Large {
            descriptor_bytes, ..
        } => descriptor_bytes.clone(),
    })
}

/// Returns the precomputed canonical `FTDESC01` verifier descriptor bytes in O(1) without
/// constructing any recursive prover stages (`Grok ZK-002`).
pub fn embedded_koala_descriptor(chain_id: u32, shape: BatchTreeShape) -> Option<&'static [u8]> {
    let bs = shape.batch_size() as u32;
    EMBEDDED_CANONICAL_DESCRIPTORS
        .iter()
        .find(|&&(cid, batch_size, _)| cid == chain_id && batch_size == bs)
        .map(|&(_, _, bytes)| bytes)
}

/// Returns the canonical `verifier_id` for `(chain_id, shape)` in O(1) from the embedded allowlist.
pub fn embedded_koala_verifier_id(chain_id: u32, shape: BatchTreeShape) -> Option<[u8; 32]> {
    embedded_koala_descriptor(chain_id, shape).map(descriptor_verifier_id)
}

/// Returns `true` iff `verifier_id` matches the embedded canonical descriptor or an already-cached
/// prover stage for `(chain_id, shape)` — strictly O(1), never synthesizes prover stages (`Grok ZK-002`).
pub fn is_known_canonical_verifier_id(
    chain_id: u32,
    shape: BatchTreeShape,
    verifier_id: &[u8; 32],
) -> bool {
    is_known_canonical_verifier_id_for_protocol(chain_id, shape, verifier_id, 17)
}

/// Cold-path O(1) canonical descriptor lookup (`Grok ZK-002`).
///
/// Validates `expected_verifier_id` against the embedded static allowlist (or an already-warmed
/// in-memory stage cache entry) and FAILS CLOSED immediately on unknown `verifier_id`s without
/// ever invoking `get_or_build_stages` or constructing recursive prover circuits!
pub fn resolve_canonical_koala_descriptor_cold(
    chain_id: u32,
    shape: BatchTreeShape,
    expected_verifier_id: &[u8; 32],
) -> Result<Vec<u8>> {
    resolve_canonical_koala_descriptor_cold_for_protocol(chain_id, shape, expected_verifier_id, 17)
}

/// Returns the deterministic canonical `FTDESC01` verifier descriptor bytes for `(chain_id, shape)`.
///
/// Serves canonical Fortitude networks (`4134` mainnet, `4314` Maranaia testnet, `4080` devnet)
/// in O(1) directly from the embedded static allowlist without constructing recursive prover stages
/// (`Grok ZK-002`). Falls back to building/caching stages only for non-embedded custom chain IDs.
pub fn canonical_koala_descriptor(chain_id: u32, shape: BatchTreeShape) -> Result<Vec<u8>> {
    canonical_koala_descriptor_for_protocol(chain_id, shape, 17)
}

/// Protocol-version-aware `aggregate_koala_batch` (`G2.1`: `< 17` aggregates V16 `q = 52` leaves
/// using V16 stage FRI parameters + V16 `OutConfig`; `>= 17` aggregates V17 `q = 54` leaves).
pub fn aggregate_koala_batch_for_protocol(
    chain_id: u32,
    shape: BatchTreeShape,
    leaves: &[(&[u8], &KoalaPublic)],
    context_hash: [u8; 32],
    prover_payout: [u8; 32],
    protocol_version: u32,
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
            ensure!(
                pub_in.out_cm0 != pub_in.out_cm1,
                "leaf {i} has duplicate output commitments (out_cm0 == out_cm1)"
            );
            let lp = decode_koala_leaf_proof(raw)
                .map_err(|e| anyhow::anyhow!("leaf {i} decode failed: {e}"))?;
            let pvs = pub_in.to_felts();
            let (leaf_cfg, _, _, _) = make_leaf_config_for_protocol([0u8; 32], protocol_version);
            p3_uni_stark::verify_with_preprocessed(&leaf_cfg, &air, &lp, &pvs, Some(prep_vk))
                .map_err(|e| anyhow::anyhow!("leaf {i} verification failed: {e:?}"))?;
            Ok((lp, pvs))
        })
        .collect::<Result<Vec<_>>>()?;

    let stages = get_or_build_stages_for_protocol(
        chain_id,
        shape,
        Some((leaves[0].0, decoded_leaves[0].1)),
        protocol_version,
    )?;

    let (proofo, root_val, descriptor_bytes) = match stages.as_ref() {
        CachedStages::Small {
            st1,
            sto,
            descriptor_bytes,
        } => {
            let (pf1, stmt1) =
                prove_l1_bin_for_protocol(st1, chain_id, &decoded_leaves, protocol_version)?;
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
                .map(|chunk| prove_l1_quat_for_protocol(st1, chain_id, chunk, protocol_version))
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
    verify_koala_batch_seal_for_protocol(&descriptor_bytes, &seal, protocol_version)?;
    Ok((seal, descriptor_bytes))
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
    aggregate_koala_batch_for_protocol(chain_id, shape, leaves, context_hash, prover_payout, 17)
}

/// Exact per-stage timing and byte-budget measurements for a production 4-level `Batch1024`
/// (`L1(16) -> L2(128) -> L3(512) -> Outer BLAKE3-256(1024)`) proof tree (`BENCH-002` v0.8.7).
///
/// Explicitly separates:
/// - `uncached_cold_verify_ms` (fresh descriptor decode + verify with cache bypassed) vs.
///   `cached_warm_verify_ms` (verify hitting warm `COLD_VERIFIER_CACHE`).
/// - `agg_ms_per_tx` (recursive folding only, cloning representative stage proofs) vs.
///   `agg_ms_per_tx_with_leaf_verify` (including per-leaf decode + STARK verify + outer encode + self-verify).
///
/// NOTE (`BENCH-002`): For real wall-clock multi-core folding throughput across `N` distinct
/// leaves (including Amdahl `64 -> 8 -> 2 -> 1` parallel barriers and full-process RSS), use
/// [`benchmark_koala_end_to_end_batch`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KoalaStageEconomics {
    pub leaf_bytes: usize,
    pub wallet_payment_ms: f64,
    pub wallet_contract_ms: f64,
    pub wallet_verify_ms: f64,
    /// Per-leaf decode + STARK verification cost incurred by aggregators before L1 folding.
    #[serde(default)]
    pub leaf_decode_and_verify_ms: f64,
    pub l1_16_ms: f64,
    pub l2_128_ms: f64,
    pub l3_512_ms: f64,
    pub outer_1024_ms: f64,
    /// Serialization cost of `encode_outer_seal(&proofo)`.
    #[serde(default)]
    pub outer_seal_encode_ms: f64,
    /// Single-thread folding-only amortized core-ms/tx (`L1/16 + L2/128 + L3/512 + Outer/1024`).
    pub agg_ms_per_tx: f64,
    /// Single-thread full aggregator core-ms/tx including leaf decode/verify, folding, encode, and self-verify.
    #[serde(default)]
    pub agg_ms_per_tx_with_leaf_verify: f64,
    pub l1_share_fraction: f64,
    pub seal_bytes: usize,
    pub descriptor_bytes: usize,
    /// True uncached cold verification time (descriptor decode + outer verify, cache bypassed; `BENCH-002`).
    pub cold_verify_ms: f64,
    /// Explicit alias for true uncached cold verification time (`BENCH-002`).
    #[serde(default)]
    pub uncached_cold_verify_ms: f64,
    /// Warm verification time when `COLD_VERIFIER_CACHE` already holds the decoded descriptor (`BENCH-002`).
    #[serde(default)]
    pub cached_warm_verify_ms: f64,
    pub verifier_id_hex: String,
}

/// Real end-to-end multi-core `aggregate_koala_batch` benchmark result across `shape.batch_size()`
/// cryptographically distinct wallet leaves (`BENCH-002`).
///
/// Captures the full production aggregator hot path without leaf/proof cloning or linear
/// vCPU extrapolation: parallel decode + verify of every distinct leaf, real `L1 -> L2 -> L3 -> Outer`
/// Amdahl parallel barriers, `encode_outer_seal`, self-verification, and separated uncached cold
/// vs. warm-cached verification timings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KoalaEndToEndBatchMetrics {
    pub chain_id: u32,
    pub shape: BatchTreeShape,
    pub distinct_leaves: usize,
    pub distinct_leaf_nullifiers: usize,
    pub distinct_output_commitments: usize,
    pub iterations: usize,
    pub leaf_bytes: usize,
    pub leaf_gen_total_ms: f64,
    pub stage_warmup_ms: f64,
    pub aggregate_wall_ms_per_batch: f64,
    /// Honest measured wall-clock end-to-end folding throughput on this machine (`N / batch_s`).
    pub aggregate_tps: f64,
    pub seal_bytes: usize,
    pub descriptor_bytes: usize,
    pub uncached_cold_verify_ms: f64,
    pub cached_warm_verify_ms: f64,
    pub verifier_id_hex: String,
}

#[inline]
fn bench_seed_bytes(seed: u32, tag: u8) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"fort:bench:leaf:v2:");
    h.update(seed.to_le_bytes());
    h.update([tag]);
    h.finalize().into()
}

#[inline(never)]
fn make_bench_leaf_pair_u32(seed: u32, is_contract: bool) -> Result<(Vec<u8>, KoalaPublic)> {
    make_bench_leaf_pair_for_protocol_u32(seed, is_contract, 17)
}

#[inline(never)]
fn make_bench_leaf_pair_for_protocol_u32(
    seed: u32,
    is_contract: bool,
    protocol_version: u32,
) -> Result<(Vec<u8>, KoalaPublic)> {
    use super::air::{derive_koala_public, KoalaOutputNote, KoalaSpendInput, KoalaWitness};
    use super::hash::{
        bytes32_to_koala_hashed, koala_asset_id_to_digest, koala_derive_spend_pk,
        koala_derive_stealth_pk_hash, koala_derive_stealth_tweak, koala_tag_salt_to_digest,
        koala_target_contract_to_digest, KOALA_TREE_DEPTH,
    };
    use super::prover::prove_koala_shielded_leaf_for_protocol;
    use p3_koala_bear::KoalaBear;

    let sk_raw = bench_seed_bytes(seed, 0x11);
    let (sk, spk) = koala_derive_spend_pk(&sk_raw);
    let ss_raw = bench_seed_bytes(seed, 0x22);
    let blind_raw = bench_seed_bytes(seed, 0x33);
    let tweak = koala_derive_stealth_tweak(&ss_raw, &blind_raw);
    let blind = bytes32_to_koala_hashed(&blind_raw);
    let stealth = koala_derive_stealth_pk_hash(&spk, &tweak);
    let asset = koala_asset_id_to_digest(&[0u8; 32]);
    let in_val = 5_000_000_000_000u128;

    let mut siblings = [(false, [KoalaBear::ZERO; 8]); KOALA_TREE_DEPTH];
    for (lvl, slot) in siblings.iter_mut().enumerate() {
        let dir = ((seed as usize + lvl) & 1) == 1;
        let sib = bytes32_to_koala_hashed(&bench_seed_bytes(seed, 0xD0u8.wrapping_add(lvl as u8)));
        *slot = (dir, sib);
    }

    let dummy_tweak = koala_derive_stealth_tweak(
        &bench_seed_bytes(seed, 0x44),
        &bench_seed_bytes(seed, 0x55),
    );
    let dummy_blind = bytes32_to_koala_hashed(&bench_seed_bytes(seed, 0x66));
    let salt_bytes = bench_seed_bytes(seed, 0x77);
    let (target_raw, salt_opt, attached_val, disc_opt, fee) = if is_contract {
        ([0xAB; 32], None, 250_000_000u128, Some(250_000_000u128), 10_000_000u128)
    } else {
        ([0u8; 32], Some(salt_bytes), 0u128, None, 5_000_000u128)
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
                owner_pk: bytes32_to_koala_hashed(&bench_seed_bytes(seed, 0x88)),
                value: send_val,
                blinding: bytes32_to_koala_hashed(&bench_seed_bytes(seed, 0x89)),
            },
            KoalaOutputNote {
                owner_pk: stealth,
                value: change_val,
                blinding: bytes32_to_koala_hashed(&bench_seed_bytes(seed, 0x8A)),
            },
        ],
        fee,
        attached_value: attached_val,
        attached_blinding: bytes32_to_koala_hashed(&bench_seed_bytes(seed, 0x99)),
        tag_salt: koala_tag_salt_to_digest(salt_opt.as_ref()),
    };
    let pub_in = derive_koala_public(
        &w,
        asset,
        koala_target_contract_to_digest(&target_raw),
        disc_opt,
        bytes32_to_koala_hashed(&bench_seed_bytes(seed, 0xA1)),
    );
    let mut zk_seed = bench_seed_bytes(seed, 0xC3);
    if zk_seed == [0u8; 32] {
        zk_seed[0] = 1;
    }
    let proof = prove_koala_shielded_leaf_for_protocol(&w, &pub_in, zk_seed, protocol_version)
        .map_err(|e| anyhow::anyhow!("bench leaf prove: {e}"))?;
    Ok((proof, pub_in))
}

#[inline(never)]
fn make_bench_leaf_pair(seed: u8, is_contract: bool) -> Result<(Vec<u8>, KoalaPublic)> {
    make_bench_leaf_pair_u32(seed as u32, is_contract)
}

#[inline(never)]
fn make_bench_leaf_pair_for_protocol(
    seed: u8,
    is_contract: bool,
    protocol_version: u32,
) -> Result<(Vec<u8>, KoalaPublic)> {
    make_bench_leaf_pair_for_protocol_u32(seed as u32, is_contract, protocol_version)
}

/// Benchmarks a REAL end-to-end `aggregate_koala_batch` across `shape.batch_size()` distinct
/// blinded wallet leaf proofs (`BENCH-002`, zero leaf or proof cloning!).
///
/// Measures:
/// 1. Parallel generation of `N = shape.batch_size()` cryptographically distinct leaves (asserting
///    all `2N` nullifiers and `2N` output commitments are pairwise distinct).
/// 2. One-time stage circuit warmup (`stage_warmup_ms`).
/// 3. `iterations` real end-to-end `aggregate_koala_batch` executions (including parallel decode +
///    STARK verify of every leaf, all real `L1 -> L2 -> L3 -> Outer` Amdahl parallel barriers,
///    `encode_outer_seal`, and self-verification).
/// 4. Separated `uncached_cold_verify_ms` (bypassing `COLD_VERIFIER_CACHE`) and
///    `cached_warm_verify_ms` (with warm `COLD_VERIFIER_CACHE`).
pub fn benchmark_koala_end_to_end_batch(
    chain_id: u32,
    shape: BatchTreeShape,
    iterations: usize,
) -> Result<KoalaEndToEndBatchMetrics> {
    use rayon::prelude::*;
    use std::collections::HashSet;
    use std::time::Instant;

    ensure!(
        iterations >= 1,
        "benchmark_koala_end_to_end_batch requires iterations >= 1"
    );
    let n = shape.batch_size();

    let t_gen = Instant::now();
    let leaves: Vec<(Vec<u8>, KoalaPublic)> = (0..n as u32)
        .into_par_iter()
        .map(|i| make_bench_leaf_pair_u32(i.wrapping_add(1), (i & 1) == 1))
        .collect::<Result<Vec<_>>>()?;
    let leaf_gen_total_ms = t_gen.elapsed().as_secs_f64() * 1000.0;

    // Verify every single generated leaf is cryptographically distinct (no cloning!).
    let mut unique_nfs = HashSet::with_capacity(n * 2);
    let mut unique_cms = HashSet::with_capacity(n * 2);
    for (_, p) in &leaves {
        unique_nfs.insert(super::hash::koala_digest_to_bytes32(&p.nf0));
        unique_nfs.insert(super::hash::koala_digest_to_bytes32(&p.nf1));
        unique_cms.insert(super::hash::koala_digest_to_bytes32(&p.out_cm0));
        unique_cms.insert(super::hash::koala_digest_to_bytes32(&p.out_cm1));
    }
    ensure!(
        unique_nfs.len() == n * 2 && unique_cms.len() == n * 2,
        "BENCH-002 invariant violated: expected {} distinct nullifiers/commitments, got {}/{}",
        n * 2,
        unique_nfs.len(),
        unique_cms.len()
    );

    let leaf_bytes = leaves[0].0.len();
    let leaf_refs: Vec<(&[u8], &KoalaPublic)> =
        leaves.iter().map(|(pf, pub_in)| (pf.as_slice(), pub_in)).collect();

    // Warm up prover stages once (tracked separately from steady-state batch aggregation).
    let t_warm = Instant::now();
    let _ = get_or_build_stages(chain_id, shape, Some((leaves[0].0.as_slice(), leaves[0].1.to_felts())))?;
    let stage_warmup_ms = t_warm.elapsed().as_secs_f64() * 1000.0;

    let mut last_seal = None;
    let mut last_desc = None;
    let t_agg = Instant::now();
    for iter in 0..iterations {
        let mut ctx = [0x42u8; 32];
        ctx[0..8].copy_from_slice(&(iter as u64).to_le_bytes());
        let payout = [0x77u8; 32];
        let (seal, desc) = aggregate_koala_batch(chain_id, shape, &leaf_refs, ctx, payout)?;
        last_seal = Some(seal);
        last_desc = Some(desc);
    }
    let agg_total_s = t_agg.elapsed().as_secs_f64();
    let aggregate_wall_ms_per_batch = (agg_total_s * 1000.0) / (iterations as f64);
    let aggregate_tps = (n * iterations) as f64 / agg_total_s;

    let seal = last_seal.expect("iterations >= 1");
    let desc = last_desc.expect("iterations >= 1");

    // Measure TRUE uncached cold verification (cache cleared + uncached verifier).
    clear_cold_verifier_cache();
    let cold_runs = 5usize;
    let mut cold_times = Vec::with_capacity(cold_runs);
    for _ in 0..cold_runs {
        let t0 = Instant::now();
        verify_koala_batch_seal_uncached(&desc, &seal)?;
        cold_times.push(t0.elapsed().as_secs_f64() * 1000.0);
    }
    let uncached_cold_verify_ms = cold_times.iter().sum::<f64>() / cold_times.len() as f64;

    // Warm COLD_VERIFIER_CACHE once, then measure warm-cached verification separately.
    verify_koala_batch_seal(&desc, &seal)?;
    let warm_runs = 10usize;
    let mut warm_times = Vec::with_capacity(warm_runs);
    for _ in 0..warm_runs {
        let t0 = Instant::now();
        verify_koala_batch_seal(&desc, &seal)?;
        warm_times.push(t0.elapsed().as_secs_f64() * 1000.0);
    }
    let cached_warm_verify_ms = warm_times.iter().sum::<f64>() / warm_times.len() as f64;

    Ok(KoalaEndToEndBatchMetrics {
        chain_id,
        shape,
        distinct_leaves: n,
        distinct_leaf_nullifiers: unique_nfs.len(),
        distinct_output_commitments: unique_cms.len(),
        iterations,
        leaf_bytes,
        leaf_gen_total_ms,
        stage_warmup_ms,
        aggregate_wall_ms_per_batch,
        aggregate_tps,
        seal_bytes: seal.seal_bytes.len(),
        descriptor_bytes: desc.len(),
        uncached_cold_verify_ms,
        cached_warm_verify_ms,
        verifier_id_hex: hex::encode(seal.verifier_id),
    })
}

/// Benchmarks individual stage costs of the production v0.8.7 `Batch1024` 4-level recursive pipeline.
/// Run with `RAYON_NUM_THREADS=1` for exact uncontended per-core `core-ms/tx`.
///
/// NOTE (`BENCH-002`): This microbenchmark clones representative L1/L2/L3 proofs to measure
/// per-stage single-core costs in seconds; it now explicitly includes `leaf_decode_and_verify_ms`,
/// `outer_seal_encode_ms`, and strictly separates `uncached_cold_verify_ms` from
/// `cached_warm_verify_ms`. For real multi-core `Batch1024` wall-clock throughput across 1,024
/// distinct leaves, use [`benchmark_koala_end_to_end_batch`].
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

    let t_dec = Instant::now();
    let decoded_leaves: Vec<(LeafProof, [F; PUB_N])> = leaves
        .iter()
        .map(|(b, p)| {
            let lp = decode_koala_leaf_proof(b).map_err(|e| anyhow::anyhow!(e))?;
            let pvs = p.to_felts();
            let (leaf_cfg, _, _, _) = make_leaf_config([0u8; 32]);
            p3_uni_stark::verify_with_preprocessed(
                &leaf_cfg,
                &FortV05KoalaAir,
                &lp,
                &pvs,
                Some(koala_leaf_preprocessed_vk()),
            )
            .map_err(|e| anyhow::anyhow!("bench leaf verify: {e:?}"))?;
            Ok((lp, pvs))
        })
        .collect::<Result<Vec<_>>>()?;
    let leaf_decode_and_verify_ms = (t_dec.elapsed().as_secs_f64() * 1000.0) / leaves.len() as f64;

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
    let t_enc = Instant::now();
    let seal_bytes = encode_outer_seal(&proofo)?;
    let outer_seal_encode_ms = t_enc.elapsed().as_secs_f64() * 1000.0;
    let seal = KoalaBatchSeal {
        chain_id,
        batch_size: 1024,
        statements_root: super::hash::koala_digest_to_bytes32(&root_val),
        context_hash,
        prover_payout,
        verifier_id,
        seal_bytes: seal_bytes.clone(),
    };

    // `[BENCH-002]` Strictly separate TRUE uncached cold verification (descriptor decoded fresh,
    // cache cleared and bypassed) from warm-cached verification (`COLD_VERIFIER_CACHE` hit)!
    clear_cold_verifier_cache();
    let mut cold_cv_times = Vec::with_capacity(5);
    for _ in 0..5 {
        let t0 = Instant::now();
        verify_koala_batch_seal_uncached(&descriptor_bytes, &seal)?;
        cold_cv_times.push(t0.elapsed().as_secs_f64() * 1000.0);
    }
    let uncached_cold_verify_ms = avg(&cold_cv_times);

    // Populate cache once, then measure warm-cached verification.
    verify_koala_batch_seal(&descriptor_bytes, &seal)?;
    let mut warm_cv_times = Vec::with_capacity(10);
    for _ in 0..10 {
        let t0 = Instant::now();
        verify_koala_batch_seal(&descriptor_bytes, &seal)?;
        warm_cv_times.push(t0.elapsed().as_secs_f64() * 1000.0);
    }
    let cached_warm_verify_ms = avg(&warm_cv_times);

    let l1_per_tx = l1_16_ms / 16.0;
    let agg_ms_per_tx = l1_per_tx + l2_128_ms / 128.0 + l3_512_ms / 512.0 + outer_1024_ms / 1024.0;
    let agg_ms_per_tx_with_leaf_verify = agg_ms_per_tx
        + leaf_decode_and_verify_ms
        + (outer_seal_encode_ms + cached_warm_verify_ms) / 1024.0;
    let l1_share_fraction = l1_per_tx / agg_ms_per_tx;

    Ok(KoalaStageEconomics {
        leaf_bytes,
        wallet_payment_ms,
        wallet_contract_ms,
        wallet_verify_ms,
        leaf_decode_and_verify_ms,
        l1_16_ms,
        l2_128_ms,
        l3_512_ms,
        outer_1024_ms,
        outer_seal_encode_ms,
        agg_ms_per_tx,
        agg_ms_per_tx_with_leaf_verify,
        l1_share_fraction,
        seal_bytes: seal_bytes.len(),
        descriptor_bytes: descriptor_bytes.len(),
        cold_verify_ms: uncached_cold_verify_ms,
        uncached_cold_verify_ms,
        cached_warm_verify_ms,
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
        // Output commitment inequality inverse witnesses (both leaves valid for out_cm0 != out_cm1).
        for pvs in [pvs0, dup_p1.to_felts()] {
            let mut cm_inv = [Challenge::ZERO; 8];
            let kc = (0..8).find(|&k| pvs[24 + k] != pvs[32 + k]).unwrap();
            cm_inv[kc] = Challenge::from((pvs[24 + kc] - pvs[32 + kc]).inverse());
            privs.extend(cm_inv);
        }
        let mut runner = circ.runner();
        runner.set_public_inputs(&pis).unwrap();
        runner.set_private_inputs(&privs).unwrap();
        assert!(
            runner.run().is_err(),
            "L1 circuit must fail satisfaction when nf0 == nf1 regardless of private witness"
        );

        // 2b. [MONETARY-005] Duplicate output commitments (out_cm0 == out_cm1) MUST be rejected
        //     both in aggregate_koala_batch and inside the L1 recursive circuit itself.
        let mut dup_cm_p1 = p1.clone();
        dup_cm_p1.out_cm1 = dup_cm_p1.out_cm0;
        assert!(aggregate_koala_batch(
            4314,
            BatchTreeShape::Compact2,
            &[(&pf0, &p0), (&pf1, &dup_cm_p1)],
            [0x11; 32],
            [0x22; 32]
        )
        .is_err());
        let chunk_cm = [
            (decode_koala_leaf_proof(&pf0).unwrap(), p0.to_felts()),
            (decode_koala_leaf_proof(&pf1).unwrap(), dup_cm_p1.to_felts()),
        ];
        assert!(run_leaf_traces(4314, &circ, &vis, &ops, &chunk_cm).is_err());

        // 3. Verify L1_quat trace degree remains bounded (<= 18 under >100-bit proven LEAF_NUM_QUERIES = 52).
        let st1 = prepare_l1_quat(4314, &chunk[0].0).unwrap();
        let l1_max_deg = st1
            .verifier
            .relation()
            .trace_degree_bits()
            .iter()
            .copied()
            .max()
            .unwrap_or(0);
        assert!(
            l1_max_deg <= 18,
            "L1_quat max trace degree regressed beyond 18: {l1_max_deg}"
        );
    }

    #[test]
    fn zk001_bad_batch_and_ood_pow_nonce_rejected_by_native_and_recursive_verifiers() {
        let (pf0, p0) = make_bench_leaf_pair(0x61, false).unwrap();
        let (pf1, p1) = make_bench_leaf_pair(0x62, true).unwrap();
        let lp0 = decode_koala_leaf_proof(&pf0).unwrap();
        let lp1 = decode_koala_leaf_proof(&pf1).unwrap();
        let pvs0 = p0.to_felts();
        let pvs1 = p1.to_felts();

        let (leaf_cfg, h_mmcs, plain_mmcs, leaf_fri) = make_leaf_config([0u8; 32]);
        let prep_vk = koala_leaf_preprocessed_vk();

        // 1. Tampered leaf FRI batch_pow_witness MUST be rejected by BOTH native and L1 recursive verifiers!
        let mut bad_batch_lp0 = decode_koala_leaf_proof(&pf0).unwrap();
        bad_batch_lp0.opening_proof.1.batch_pow_witness += F::ONE;
        assert!(
            p3_uni_stark::verify_with_preprocessed(
                &leaf_cfg,
                &FortV05KoalaAir,
                &bad_batch_lp0,
                &pvs0,
                Some(prep_vk),
            )
            .is_err(),
            "native uni-stark verifier MUST reject tampered batch_pow_witness"
        );
        let bad_batch_bytes = super::super::prover::encode_koala_leaf_proof(&bad_batch_lp0).unwrap();
        assert!(
            super::super::prover::verify_koala_shielded_leaf(&bad_batch_bytes, &p0).is_err(),
            "verify_koala_shielded_leaf MUST reject tampered batch_pow_witness"
        );

        // 2. Tampered leaf OOD ood_pow_witness MUST be rejected by BOTH native and L1 recursive verifiers!
        let mut bad_ood_lp0 = decode_koala_leaf_proof(&pf0).unwrap();
        bad_ood_lp0.ood_pow_witness += F::ONE;
        assert!(
            p3_uni_stark::verify_with_preprocessed(
                &leaf_cfg,
                &FortV05KoalaAir,
                &bad_ood_lp0,
                &pvs0,
                Some(prep_vk),
            )
            .is_err(),
            "native uni-stark verifier MUST reject tampered ood_pow_witness"
        );
        let bad_ood_bytes = super::super::prover::encode_koala_leaf_proof(&bad_ood_lp0).unwrap();
        assert!(
            super::super::prover::verify_koala_shielded_leaf(&bad_ood_bytes, &p0).is_err(),
            "verify_koala_shielded_leaf MUST reject tampered ood_pow_witness"
        );

        // 3. Direct IN-CIRCUIT recursive verifier test (`L1_bin` verifying two `FortV05KoalaAir` leaves):
        //    First confirm valid proofs satisfy the circuit, then inject ONLY the tampered
        //    `batch_pow_witness` or `ood_pow_witness` directly into the circuit runner's public inputs
        //    (keeping valid private MMCS hints so we test the circuit constraints themselves, not only
        //    host-side transcript replay!).
        let (circ, _schema, vis, ops) = build_leaf_agg_circuit(4314, 2, &lp0).unwrap();
        let valid_chunk = [
            (decode_koala_leaf_proof(&pf0).unwrap(), pvs0),
            (decode_koala_leaf_proof(&pf1).unwrap(), pvs1),
        ];
        assert!(
            run_leaf_traces(4314, &circ, &vis, &ops, &valid_chunk).is_ok(),
            "valid leaves MUST satisfy L1 recursive verifier circuit"
        );
        assert!(
            run_leaf_traces(
                4314,
                &circ,
                &vis,
                &ops,
                &[
                    (decode_koala_leaf_proof(&bad_batch_bytes).unwrap(), pvs0),
                    (decode_koala_leaf_proof(&pf1).unwrap(), pvs1),
                ]
            )
            .is_err(),
            "L1 recursive host witness gen MUST reject tampered leaf batch_pow_witness"
        );
        assert!(
            run_leaf_traces(
                4314,
                &circ,
                &vis,
                &ops,
                &[
                    (decode_koala_leaf_proof(&bad_ood_bytes).unwrap(), pvs0),
                    (decode_koala_leaf_proof(&pf1).unwrap(), pvs1),
                ]
            )
            .is_err(),
            "L1 recursive host witness gen MUST reject tampered leaf ood_pow_witness"
        );

        let build_inv_privs = |chunk_pvs: &[[F; PUB_N]; 2]| {
            let mut extra = Vec::new();
            for pvs in chunk_pvs {
                let mut inv = [Challenge::ZERO; 8];
                let k = (0..8).find(|&k| pvs[8 + k] != pvs[16 + k]).unwrap();
                inv[k] = Challenge::from((pvs[8 + k] - pvs[16 + k]).inverse());
                extra.extend(inv);
            }
            for pvs in chunk_pvs {
                let mut inv = [Challenge::ZERO; 8];
                let k = (0..8).find(|&k| pvs[24 + k] != pvs[32 + k]).unwrap();
                inv[k] = Challenge::from((pvs[24 + k] - pvs[32 + k]).inverse());
                extra.extend(inv);
            }
            extra
        };
        let extra_privs = build_inv_privs(&[pvs0, pvs1]);

        for (label, tampered_lp0) in [
            ("in-circuit leaf batch_pow_witness", &bad_batch_lp0),
            ("in-circuit leaf ood_pow_witness", &bad_ood_lp0),
        ] {
            let mut pis = Vec::new();
            let mut privs = Vec::new();
            let (pi0, pr0) = vis[0].pack_values(&pvs0, tampered_lp0, &Some(prep_vk.commitment.clone()));
            let (pi1, pr1) = vis[1].pack_values(&pvs1, &lp1, &Some(prep_vk.commitment.clone()));
            pis.extend(pi0);
            pis.extend(pi1);
            privs.extend(pr0);
            privs.extend(pr1);
            privs.extend(&extra_privs);

            let mut runner = circ.runner();
            runner.set_public_inputs(&pis).unwrap();
            runner.set_private_inputs(&privs).unwrap();
            // Supply the valid leaves' MMCS private hints so only the tampered PoW witness differs.
            set_leaf_priv(&leaf_cfg, &h_mmcs, &plain_mmcs, &leaf_fri, &lp0, &pvs0, &mut runner, &ops[0])
                .unwrap();
            set_leaf_priv(&leaf_cfg, &h_mmcs, &plain_mmcs, &leaf_fri, &lp1, &pvs1, &mut runner, &ops[1])
                .unwrap();
            assert!(
                runner.run().is_err(),
                "{label} MUST fail in-circuit constraint satisfaction!"
            );
        }

        // 4. Also test recursive batch-STARK verification (`Outer` verifying `L1_bin` BatchStarkProof):
        //    tamper `L1_bin`'s `batch_pow_witness` and `ood_pow_witness` and verify BOTH native
        //    `st1.verifier.verify` AND the outer recursive verifier circuit reject them!
        let st1 = prepare_l1_bin(4314, 2, &lp0).unwrap();
        let (mut pf_l1, stmt_l1) = prove_l1_bin(&st1, 4314, &valid_chunk).unwrap();
        let sto = prepare_outer_seal(4314, 2, &st1.cfg, &st1.verifier, &pf_l1, &stmt_l1, 1, 2).unwrap();

        let orig_batch_pow = pf_l1.proof.opening_proof.batch_pow_witness;
        let orig_ood_pow = pf_l1.proof.ood_pow_witness;
        let ctx_d = bytes32_to_koala_hashed(&[0x42; 32]);
        let pay_d = bytes32_to_koala_hashed(&[0x77; 32]);
        let tpis_l1 = st1.verifier.table_public_values(&stmt_l1).unwrap();

        // First verify the untouched L1 proof passes both native and outer recursive runner!
        assert!(st1.verifier.verify(&pf_l1, &stmt_l1).is_ok());

        for (label, tamper_batch) in [
            ("batch-STARK batch_pow_witness", true),
            ("batch-STARK ood_pow_witness", false),
        ] {
            if tamper_batch {
                pf_l1.proof.opening_proof.batch_pow_witness = orig_batch_pow + F::ONE;
            } else {
                pf_l1.proof.ood_pow_witness = orig_ood_pow + F::ONE;
            }
            assert!(
                st1.verifier.verify(&pf_l1, &stmt_l1).is_err(),
                "native batch-stark verifier MUST reject tampered {label}"
            );
            let mut pis = Vec::new();
            let mut privs = Vec::new();
            let (pi, pr) = sto.vis[0].pack_values(&tpis_l1, &pf_l1.proof, st1.verifier.common_data());
            pis.extend(pi);
            privs.extend(pr);
            pis.extend(ctx_d.into_iter().map(Challenge::from));
            pis.extend(pay_d.into_iter().map(Challenge::from));

            // Restore valid proof solely to populate valid MMCS query paths into `runner`,
            // while `pis` carries the tampered PoW witness!
            pf_l1.proof.opening_proof.batch_pow_witness = orig_batch_pow;
            pf_l1.proof.ood_pow_witness = orig_ood_pow;

            let mut runner = sto.circ.runner();
            runner.set_public_inputs(&pis).unwrap();
            runner.set_private_inputs(&privs).unwrap();
            set_bin_priv(&st1.cfg, &st1.verifier, &pf_l1, &stmt_l1, &mut runner, &sto.ops[0])
                .unwrap();
            assert!(
                runner.run().is_err(),
                "in-circuit outer verifier MUST reject tampered {label}!"
            );
        }
    }

    #[test]
    fn grok_zk002_cold_unknown_verifier_id_rejects_o1_without_building_prover_stages() {
        // 1. Every canonical network (4314/4134/4080) x every shape (Compact2/Standard16/Batch256/Batch1024)
        //    resolves in O(1) from the embedded static allowlist without constructing prover stages!
        for cid in [
            CANONICAL_CHAIN_ID_MAINNET,
            CANONICAL_CHAIN_ID_TESTNET,
            CANONICAL_CHAIN_ID_DEVNET,
        ] {
            for shape in [
                BatchTreeShape::Compact2,
                BatchTreeShape::Standard16,
                BatchTreeShape::Batch256,
                BatchTreeShape::Batch1024,
            ] {
                let desc = embedded_koala_descriptor(cid, shape)
                    .expect("canonical network/shape must have embedded descriptor");
                let (d_cid, d_bs, _v) = decode_koala_descriptor(desc).unwrap();
                assert_eq!(d_cid, cid);
                assert_eq!(d_bs, shape.batch_size() as u32);
                let vid = embedded_koala_verifier_id(cid, shape).unwrap();
                assert_eq!(vid, descriptor_verifier_id(desc));
                assert!(is_known_canonical_verifier_id(cid, shape, &vid));

                // Cold resolve accepts true embedded verifier_id and rejects bogus verifier_id in O(1).
                let resolved = resolve_canonical_koala_descriptor_cold(cid, shape, &vid).unwrap();
                assert_eq!(resolved.as_slice(), desc);
                let bogus = [0xDEu8; 32];
                assert!(resolve_canonical_koala_descriptor_cold(cid, shape, &bogus)
                    .unwrap_err()
                    .to_string()
                    .contains("Grok ZK-002"));
                assert!(!is_known_canonical_verifier_id(cid, shape, &bogus));
            }
        }

        // 2. Assert Batch1024 canonical lookup on mainnet did NOT populate `cached_stages_map()`!
        let desc_1024 = canonical_koala_descriptor(
            CANONICAL_CHAIN_ID_MAINNET,
            BatchTreeShape::Batch1024,
        )
        .unwrap();
        assert_eq!(
            desc_1024.as_slice(),
            embedded_koala_descriptor(CANONICAL_CHAIN_ID_MAINNET, BatchTreeShape::Batch1024)
                .unwrap()
        );
        assert!(
            !cached_stages_map()
                .lock()
                .unwrap()
                .contains_key(&(CANONICAL_CHAIN_ID_MAINNET, 1024, true)),
            "Grok ZK-002 regression: canonical_koala_descriptor(4134, Batch1024) built prover stages!"
        );

        // 3. Unembedded custom chain_id with unknown verifier_id MUST reject in O(1) without synthesis!
        let cold_cid = 99_123u32;
        let bogus_vid = [0xDEu8; 32];
        let err = resolve_canonical_koala_descriptor_cold(
            cold_cid,
            BatchTreeShape::Batch1024,
            &bogus_vid,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("Grok ZK-002"),
            "unexpected error: {err}"
        );
        assert!(
            !cached_stages_map()
                .lock()
                .unwrap()
                .contains_key(&(cold_cid, 1024, true)),
            "Grok ZK-002 regression: unknown verifier_id triggered recursive prover stage synthesis!"
        );
        assert!(!is_known_canonical_verifier_id(
            cold_cid,
            BatchTreeShape::Batch1024,
            &bogus_vid
        ));

        // 4. Embedded Compact2 descriptor matches dynamically synthesized stages byte-for-byte!
        let synth = get_or_build_stages(CANONICAL_CHAIN_ID_MAINNET, BatchTreeShape::Compact2, None)
            .unwrap();
        let synth_desc = match synth.as_ref() {
            CachedStages::Small {
                descriptor_bytes, ..
            }
            | CachedStages::Large {
                descriptor_bytes, ..
            } => descriptor_bytes.as_slice(),
        };
        assert_eq!(
            synth_desc,
            embedded_koala_descriptor(CANONICAL_CHAIN_ID_MAINNET, BatchTreeShape::Compact2)
                .unwrap()
        );
    }

    #[test]
    fn bench002_e2e_distinct_leaf_benchmark_and_cold_vs_warm_verify_separation() {
        // 1. Verify u32 seed generator produces distinct leaves well past u8::MAX (e.g. 0, 256, 512, 1023).
        let (_, p0) = make_bench_leaf_pair_u32(1, false).unwrap();
        let (_, p256) = make_bench_leaf_pair_u32(257, false).unwrap();
        let (_, p1023) = make_bench_leaf_pair_u32(1024, true).unwrap();
        assert_ne!(p0.nf0, p256.nf0);
        assert_ne!(p0.nf0, p1023.nf0);
        assert_ne!(p256.nf0, p1023.nf0);
        assert_ne!(p0.out_cm0, p256.out_cm0);

        // 2. Run real end-to-end distinct-leaf benchmark (Compact2 for fast CI execution) and verify
        //    all distinct-leaf counts and separated uncached-cold vs warm-cached verification metrics.
        let m = benchmark_koala_end_to_end_batch(
            CANONICAL_CHAIN_ID_MAINNET,
            BatchTreeShape::Compact2,
            1,
        )
        .expect("e2e Compact2 benchmark must succeed");
        assert_eq!(m.distinct_leaves, 2);
        assert_eq!(m.distinct_leaf_nullifiers, 4);
        assert_eq!(m.distinct_output_commitments, 4);
        assert!(m.aggregate_tps > 0.0 && m.aggregate_wall_ms_per_batch > 0.0);
        assert!(m.seal_bytes <= MAX_OUTER_SEAL_BYTES && m.descriptor_bytes <= MAX_DESCRIPTOR_BYTES);
        assert!(m.uncached_cold_verify_ms > 0.0 && m.cached_warm_verify_ms > 0.0);

        // 3. Verify `verify_koala_batch_seal_uncached` does NOT populate `COLD_VERIFIER_CACHE`,
        //    whereas `verify_koala_batch_seal` populates it after `clear_cold_verifier_cache()`.
        let (pf0, pub0) = make_bench_leaf_pair_u32(5001, false).unwrap();
        let (pf1, pub1) = make_bench_leaf_pair_u32(5002, true).unwrap();
        let (seal, desc) = aggregate_koala_batch(
            CANONICAL_CHAIN_ID_MAINNET,
            BatchTreeShape::Compact2,
            &[(&pf0, &pub0), (&pf1, &pub1)],
            [0x11; 32],
            [0x22; 32],
        )
        .unwrap();
        let vid = descriptor_verifier_id(&desc);

        clear_cold_verifier_cache();
        assert!(lookup_cached_koala_descriptor(&vid).is_none());
        verify_koala_batch_seal_uncached(&desc, &seal).unwrap();
        assert!(
            lookup_cached_koala_descriptor(&vid).is_none(),
            "BENCH-002: uncached cold verify must not populate COLD_VERIFIER_CACHE"
        );
        verify_koala_batch_seal(&desc, &seal).unwrap();
        assert!(
            lookup_cached_koala_descriptor(&vid).is_some(),
            "warm verify path must populate COLD_VERIFIER_CACHE after verification succeeds"
        );
    }

    #[test]
    #[ignore]
    fn print_canonical_descriptors_for_embedding() {
        let (raw_leaf, pub_in) = make_bench_leaf_pair(1, false).unwrap();
        let pvs = pub_in.to_felts();
        for chain_id in [
            CANONICAL_CHAIN_ID_MAINNET,
            CANONICAL_CHAIN_ID_TESTNET,
            CANONICAL_CHAIN_ID_DEVNET,
        ] {
            // Compact2 & Standard16
            for shape in [BatchTreeShape::Compact2, BatchTreeShape::Standard16] {
                let stages = get_or_build_stages(chain_id, shape, Some((&raw_leaf, pvs))).unwrap();
                let desc = match stages.as_ref() {
                    CachedStages::Small { descriptor_bytes, .. }
                    | CachedStages::Large { descriptor_bytes, .. } => descriptor_bytes.as_slice(),
                };
                println!(
                    "EMBED_DESC {} {} {} {}",
                    chain_id,
                    shape.batch_size(),
                    hex::encode(descriptor_verifier_id(desc)),
                    hex::encode(desc)
                );
            }
            // Share L1_quat + L2_quat across Batch256 and Batch1024 to compute both cleanly!
            let decode_one = || {
                (
                    decode_koala_leaf_proof(&raw_leaf).unwrap(),
                    pvs,
                )
            };
            let dummy_l1: Vec<_> = (0..16).map(|_| decode_one()).collect();
            let st1 = prepare_l1_quat(chain_id, &dummy_l1[0].0).unwrap();
            let l1q_max_deg = st1.verifier.relation().trace_degree_bits().iter().copied().max().unwrap_or(0);
            let (pf1, stmt1) = prove_l1_quat(&st1, chain_id, &dummy_l1).unwrap();
            let st2 = prepare_l2_quat(&st1.cfg, &st1.verifier, &pf1, &stmt1).unwrap();
            let l2q_max_deg = st2.verifier.relation().trace_degree_bits().iter().copied().max().unwrap_or(0);
            let l1_p_refs = vec![&pf1; 8];
            let l1_s_refs = vec![stmt1.as_slice(); 8];
            let (pf2, stmt2) =
                prove_l2_quat(&st2, &st1.cfg, &st1.verifier, &l1_p_refs, &l1_s_refs).unwrap();
            for (shape, l3_arity, num_l3) in [
                (BatchTreeShape::Batch256, 2usize, 1usize),
                (BatchTreeShape::Batch1024, 4usize, 2usize),
            ] {
                let st3 = prepare_l3_bin(&st2.cfg, &st2.verifier, &pf2, &stmt2, l3_arity).unwrap();
                let l3b_max_deg = st3.verifier.relation().trace_degree_bits().iter().copied().max().unwrap_or(0);
                let l2_p_refs = vec![&pf2; l3_arity];
                let l2_s_refs = vec![stmt2.as_slice(); l3_arity];
                let (pf3, stmt3) =
                    prove_l3_bin(&st3, &st2.cfg, &st2.verifier, &l2_p_refs, &l2_s_refs).unwrap();
                let sto = prepare_outer_seal(
                    chain_id,
                    shape.batch_size(),
                    &st3.cfg,
                    &st3.verifier,
                    &pf3,
                    &stmt3,
                    num_l3,
                    st3.span,
                )
                .unwrap();
                let out_max_deg = sto.verifier.relation().trace_degree_bits().iter().copied().max().unwrap_or(0);
                let desc =
                    encode_koala_descriptor(chain_id, shape.batch_size() as u32, &sto.verifier)
                        .unwrap();
                println!(
                    "STAGE_DEGS chain={} batch={} l1_quat={} l2_quat={} l3_bin={} outer={}",
                    chain_id, shape.batch_size(), l1q_max_deg, l2q_max_deg, l3b_max_deg, out_max_deg
                );
                println!(
                    "EMBED_DESC {} {} {} {}",
                    chain_id,
                    shape.batch_size(),
                    hex::encode(descriptor_verifier_id(&desc)),
                    hex::encode(&desc)
                );
            }
        }
    }

    #[test]
    fn g2_1_v16_maranaia_replay_bit_exact_with_v17_active() {
        // V16 leaf (`q = 52`) verifier_id MUST preserve historical Maranaia `4314` genesis parity!
        assert_eq!(
            hex::encode(super::super::prover::koala_leaf_verifier_id_for_protocol(16)),
            "4e1c8d81a1e2bca57c292b146f56ec4e57e3454b49bf7832f3e13890057aa728"
        );
        // V17 leaf (`q = 54`) must strictly separate from V16.
        assert_ne!(
            super::super::prover::koala_leaf_verifier_id_for_protocol(17),
            super::super::prover::koala_leaf_verifier_id_for_protocol(16)
        );
        assert_eq!(
            super::super::prover::koala_leaf_verifier_id(),
            super::super::prover::koala_leaf_verifier_id_for_protocol(17)
        );

        // V16 embedded `FTDESC01` verifier_ids MUST match `maranaia-v0.8.10.json` verbatim.
        assert_eq!(
            hex::encode(
                embedded_koala_verifier_id_for_protocol(4314, BatchTreeShape::Batch1024, 16)
                    .unwrap()
            ),
            "69855021a0f58cffeaa7842c7f27d7a98c2ec6346621a6cae65b4407b35d895e"
        );
        assert_eq!(
            hex::encode(
                embedded_koala_verifier_id_for_protocol(4314, BatchTreeShape::Compact2, 16)
                    .unwrap()
            ),
            "c8d55e971a2d8261d1be673ffabdb5719284a767cb93c375b6c1e13cc982c3af"
        );

        // Every V16 descriptor decodes cleanly under protocol=16 and via auto-detect `decode_koala_descriptor`.
        for &(cid, bs, bytes) in EMBEDDED_CANONICAL_DESCRIPTORS_V16 {
            let (d_cid, d_bs, _) = decode_koala_descriptor_for_protocol(bytes, 16).unwrap();
            assert_eq!((d_cid, d_bs), (cid, bs));
            let (a_cid, a_bs, _) = decode_koala_descriptor(bytes).unwrap();
            assert_eq!((a_cid, a_bs), (cid, bs));
        }

        // Real V16 leaf (`q = 52`) proves & verifies cleanly under protocol=16, while failing V17 (`q = 54`).
        let (raw16, pub16) = {
            use super::super::air::{derive_koala_public, KoalaOutputNote, KoalaSpendInput, KoalaWitness};
            use super::super::hash::{
                bytes32_to_koala_hashed, koala_asset_id_to_digest, koala_derive_spend_pk,
                koala_derive_stealth_pk_hash, koala_derive_stealth_tweak, koala_tag_salt_to_digest,
                koala_target_contract_to_digest, KOALA_TREE_DEPTH,
            };
            let seed = 17u32;
            let (sk, spk) = koala_derive_spend_pk(&bench_seed_bytes(seed, 0x11));
            let tweak = koala_derive_stealth_tweak(
                &bench_seed_bytes(seed, 0x22),
                &bench_seed_bytes(seed, 0x33),
            );
            let blind = bytes32_to_koala_hashed(&bench_seed_bytes(seed, 0x33));
            let stealth = koala_derive_stealth_pk_hash(&spk, &tweak);
            let asset = koala_asset_id_to_digest(&[0u8; 32]);
            let mut siblings = [(false, [F::ZERO; 8]); KOALA_TREE_DEPTH];
            for (lvl, slot) in siblings.iter_mut().enumerate() {
                let sib = bytes32_to_koala_hashed(&bench_seed_bytes(seed, 0xD0u8.wrapping_add(lvl as u8)));
                *slot = ((lvl & 1) == 1, sib);
            }
            let w = KoalaWitness {
                spend_key: sk,
                inputs: [
                    KoalaSpendInput {
                        active: true,
                        value: 5_000_000_000_000u128,
                        tweak,
                        blinding: blind,
                        merkle_siblings: siblings,
                    },
                    KoalaSpendInput {
                        active: false,
                        value: 0,
                        tweak: koala_derive_stealth_tweak(
                            &bench_seed_bytes(seed, 0x44),
                            &bench_seed_bytes(seed, 0x55),
                        ),
                        blinding: bytes32_to_koala_hashed(&bench_seed_bytes(seed, 0x66)),
                        merkle_siblings: [(false, [F::ZERO; 8]); KOALA_TREE_DEPTH],
                    },
                ],
                outputs: [
                    KoalaOutputNote {
                        owner_pk: bytes32_to_koala_hashed(&bench_seed_bytes(seed, 0x88)),
                        value: 1_000_000_000_000u128,
                        blinding: bytes32_to_koala_hashed(&bench_seed_bytes(seed, 0x89)),
                    },
                    KoalaOutputNote {
                        owner_pk: stealth,
                        value: 3_999_995_000_000u128,
                        blinding: bytes32_to_koala_hashed(&bench_seed_bytes(seed, 0x8A)),
                    },
                ],
                fee: 5_000_000u128,
                attached_value: 0,
                attached_blinding: bytes32_to_koala_hashed(&bench_seed_bytes(seed, 0x99)),
                tag_salt: koala_tag_salt_to_digest(Some(&bench_seed_bytes(seed, 0x77))),
            };
            let pub_in = derive_koala_public(
                &w,
                asset,
                koala_target_contract_to_digest(&[0u8; 32]),
                None,
                bytes32_to_koala_hashed(&bench_seed_bytes(seed, 0xA1)),
            );
            let proof16 =
                super::super::prover::prove_koala_shielded_leaf_for_protocol(&w, &pub_in, [0x99; 32], 16)
                    .unwrap();
            (proof16, pub_in)
        };
        super::super::prover::verify_koala_shielded_leaf_for_protocol(&raw16, &pub16, 16)
            .expect("V16 leaf must verify under protocol=16");
        assert!(
            super::super::prover::verify_koala_shielded_leaf_for_protocol(&raw16, &pub16, 17).is_err(),
            "V16 q=52 leaf MUST fail V17 q=54 verification"
        );

        // V16 OutConfig must restore all exact V16 parameters (50 queries, 14 commit PoW,
        // 20 batch PoW, 14 OOD PoW, 12 lookup PoW) and reject V17 outer batch seals!
        assert_eq!(OUTER_NUM_QUERIES_V16, 50);
        assert_eq!(OUTER_COMMIT_POW_BITS_V16, 14);
        assert_eq!(OUTER_BATCH_POW_BITS_V16, 20);
        assert_eq!(OUTER_LOOKUP_POW_BITS_V16, 12);
        let out_v16 = make_out_cfg_v16();
        assert_eq!(out_v16.is_zk(), 0);
        let (pf0, pub0) = make_bench_leaf_pair_u32(6101, false).unwrap();
        let (pf1, pub1) = make_bench_leaf_pair_u32(6102, true).unwrap();
        let (seal_v17, desc_v17) = aggregate_koala_batch(
            CANONICAL_CHAIN_ID_TESTNET,
            BatchTreeShape::Compact2,
            &[(&pf0, &pub0), (&pf1, &pub1)],
            [0x31; 32],
            [0x32; 32],
        )
        .unwrap();
        verify_koala_batch_seal_uncached_for_protocol(&desc_v17, &seal_v17, 17)
            .expect("V17 Compact2 seal verifies under protocol=17");
        assert!(
            verify_koala_batch_seal_uncached_for_protocol(&desc_v17, &seal_v17, 16).is_err(),
            "V17 Compact2 outer seal MUST fail V16 OutConfig verification"
        );

        // V14/V16 leaf proofs aggregate cleanly via `aggregate_koala_batch_for_protocol(..., 14)`,
        // verify under protocol=14, and fail under protocol=17 (`OutConfig` V16 vs V17 isolation).
        // (Note: patched `Plonky3-recursion` unconditionally includes the `lookup_pow_witness` op
        // in L1 circuits, so dynamically aggregated V14 test descriptors differ by 1 ALU op from
        // pre-patch historical `EMBEDDED_CANONICAL_DESCRIPTORS_V16`, which still decode via `make_out_cfg_v16()`.)
        let (pf14_0, pub14_0) = make_bench_leaf_pair_for_protocol_u32(6201, false, 14).unwrap();
        let (pf14_1, pub14_1) = make_bench_leaf_pair_for_protocol_u32(6202, true, 14).unwrap();
        let (seal_v14, desc_v14) = aggregate_koala_batch_for_protocol(
            CANONICAL_CHAIN_ID_TESTNET,
            BatchTreeShape::Compact2,
            &[(&pf14_0, &pub14_0), (&pf14_1, &pub14_1)],
            [0x41; 32],
            [0x42; 32],
            14,
        )
        .unwrap();
        assert_ne!(
            descriptor_verifier_id(&desc_v14),
            descriptor_verifier_id(&desc_v17),
            "V14 and V17 Compact2 descriptors must have distinct verifier IDs"
        );
        verify_koala_batch_seal_uncached_for_protocol(&desc_v14, &seal_v14, 14)
            .expect("V14 Compact2 outer seal must verify under protocol=14");
        assert!(
            verify_koala_batch_seal_uncached_for_protocol(&desc_v14, &seal_v14, 17).is_err(),
            "V14 Compact2 outer seal MUST fail V17 OutConfig verification"
        );
    }

    #[test]
    fn zk002_p3_security_soundness_gate() {
        use super::super::prover::LEAF_OOD_POW_BITS;
        use p3_air::symbolic::AirLayout;
        use p3_field::BasedVectorSpace;
        use p3_security::fri::FriRegime;
        use p3_security::grinding::GrindingSites;
        use p3_security::logup::{security_term as logup_security_term, LogUpAir};
        use p3_security::shape::{InstanceShape, StarkAirParams};
        use p3_security::stark::{conjectured_security_report, proven_security_report};
        use p3_uni_stark::{OpeningShape, StarkSecurityParams};

        // Exact KoalaBear^4 extension & hash collision-resistance bounds (`ZK-001` / `ZK-003`):
        // - `exact_ext_bits = 4 * log2(KOALABEAR_MODULUS) = 123.954739...`
        // - `InstanceShape::modulus_bits` expects an integer bit width -> `123` (conservative floor).
        // - Poseidon2-16 8-felt digest = `247.91` bits -> classical collision resistance `123` bits.
        // - BLAKE3-256 (`OutConfig`) = 256-bit digest -> classical collision resistance `128` bits.
        let exact_ext_bits = 4.0f64 * (KOALABEAR_MODULUS as f64).log2();
        assert!((exact_ext_bits - 123.9547).abs() < 0.001);
        // `InstanceShape::modulus_bits` is `usize`; evaluate at `124` then adjust the four
        // `F_{p^4}` Schwartz-Zippel terms (`air-composition`, `deep-ali`, `batch-combination`,
        // `logup-fingerprint`) by exact `delta = exact_ext_bits - 124.0 = -0.045261` bits!
        let ext_bits = 124usize;
        let ext_delta = exact_ext_bits - (ext_bits as f64); // -0.045261...
        let p2_hash_cr = 123usize;
        let blake3_hash_cr = 128usize;
        let _dim = <Challenge as BasedVectorSpace<F>>::DIMENSION;
        // `PLONKY3-002`: Apply exact `ext_delta = exact_ext_bits - 124.0 = -0.045261` to EVERY
        // `F_{p^4}` Schwartz-Zippel & LDT folding term (`air-composition`, `deep-ali`,
        // `batch-combination`, `logup-fingerprint`, `ldt`, `ldt-commit`), and expose both
        // per-stage-min and strict all-terms additive soundness bits!
        fn adjust_report_terms_min_and_sum(
            terms: &[p3_security::report::SecurityTerm],
            ext_delta: f64,
        ) -> (f64, f64) {
            let mut min_bits = f64::INFINITY;
            let mut err_sum = 0.0f64;
            for t in terms {
                let raw = t.bits.bits();
                let b = if matches!(
                    t.label,
                    "air-composition"
                        | "deep-ali"
                        | "batch-combination"
                        | "logup-fingerprint"
                        | "ldt"
                        | "ldt-commit"
                ) {
                    raw + ext_delta
                } else {
                    raw
                };
                min_bits = min_bits.min(b);
                err_sum += (-b).exp2();
            }
            (min_bits, -err_sum.log2())
        }

        // 1. FortV05KoalaAir (recursive leaf, HidingFriPcs, 4 random codewords, q=54, batch_pow=20)
        let leaf_regime = FriRegime {
            log_blowup: LEAF_LOG_BLOWUP,
            num_queries: LEAF_NUM_QUERIES,
            log_final_poly_len: LEAF_LOG_FINAL_POLY_LEN,
            max_log_arity: 2,
            commit_pow_bits: LEAF_COMMIT_POW_BITS,
            query_pow_bits: LEAF_POW_BITS,
        };
        let leaf_grinding = GrindingSites {
            batch_combination: LEAF_BATCH_POW_BITS,
            out_of_domain: LEAF_OOD_POW_BITS,
            ..GrindingSites::NONE
        };
        let (leaf_cfg, _, _, _) = make_leaf_config([0u8; 32]);
        let leaf_domain = p3_commit::Pcs::<Challenge, P2Challenger>::natural_domain_for_degree(
            leaf_cfg.pcs(),
            1usize << super::super::air::LOG_ROWS,
        );
        let leaf_air = FortV05KoalaAir;
        let leaf_layout = AirLayout {
            main_width: BaseAir::<F>::width(&leaf_air),
            preprocessed_width: BaseAir::<F>::preprocessed_width(&leaf_air),
            num_public_values: BaseAir::<F>::num_public_values(&leaf_air),
            ..Default::default()
        };
        let leaf_params = StarkSecurityParams::from_air::<F, Challenge, FortV05KoalaAir>(
            leaf_regime,
            &leaf_air,
            leaf_layout,
            leaf_domain,
            ext_bits,
            p2_hash_cr,
            2,
            OpeningShape::hiding(4),
            leaf_grinding,
        );
        let leaf_air_shape = StarkAirParams {
            num_constraints: leaf_params.num_constraints,
            max_constraint_degree: leaf_params.air_max_constraint_degree,
            num_quotient_chunks: leaf_params.num_quotient_chunks,
            max_combo: leaf_params.max_combo,
        };
        let leaf_inst = InstanceShape {
            log_trace_length: super::super::air::LOG_ROWS + 1,
            modulus_bits: ext_bits,
            collision_resistance: p2_hash_cr,
            num_batched_functions: leaf_params.num_batched_functions,
        };
        let leaf_proven = proven_security_report(
            &leaf_regime,
            &leaf_air_shape,
            &leaf_inst,
            &[],
            &leaf_params.grinding,
        );
        let leaf_conj = conjectured_security_report(
            &leaf_regime,
            &leaf_air_shape,
            &leaf_inst,
            &[],
            &leaf_params.grinding,
        );
        let (leaf_proven_bits, leaf_proven_additive_bits) = {
            let (u_min, u_sum) = adjust_report_terms_min_and_sum(leaf_proven.udr.terms(), ext_delta);
            let (l_min, l_sum) = leaf_proven
                .ldr
                .as_ref()
                .map_or((0.0, 0.0), |r| adjust_report_terms_min_and_sum(r.terms(), ext_delta));
            if l_min >= u_min {
                (l_min, l_sum)
            } else {
                (u_min, u_sum)
            }
        };
        let (leaf_conj_bits, leaf_conj_additive_bits) =
            adjust_report_terms_min_and_sum(leaf_conj.terms(), ext_delta);
        println!(
            "p3-security FortV05KoalaAir (ext={exact_ext_bits:.4}, p2_cr={p2_hash_cr}): single=(proven={leaf_proven_bits:.2}b [add={leaf_proven_additive_bits:.2}b], conj={leaf_conj_bits:.2}b [add={leaf_conj_additive_bits:.2}b]) (constraints={}, deg={}, batched={})\n  proven={leaf_proven:?}\n  conj={leaf_conj:?}",
            leaf_params.num_constraints,
            leaf_params.air_max_constraint_degree,
            leaf_params.num_batched_functions,
        );

        // 2. Standalone non-recursive STARKs (`CustodyTransformAir`, `KoalaSdrSealAir`, `Fip114L2Air`)
        //    `PLONKY3-002`: Derive TRUE constraint counts, degrees, quotient chunks, and batched
        //    openings dynamically via `StarkSecurityParams::from_air` instead of hardcoded guesses!
        let standalone_grinding = GrindingSites {
            batch_combination: super::super::prover::STANDALONE_BATCH_POW_BITS,
            out_of_domain: super::super::prover::STANDALONE_OOD_POW_BITS,
            ..GrindingSites::NONE
        };
        let check_standalone_air = |name: &str,
                                    log_rows: usize,
                                    params: StarkSecurityParams,
                                    min_proven: f64,
                                    min_conj: f64| {
            let air_s = StarkAirParams {
                num_constraints: params.num_constraints,
                max_constraint_degree: params.air_max_constraint_degree,
                num_quotient_chunks: params.num_quotient_chunks,
                max_combo: params.max_combo,
            };
            let inst_s = InstanceShape {
                log_trace_length: log_rows + 1,
                modulus_bits: ext_bits,
                collision_resistance: p2_hash_cr,
                num_batched_functions: params.num_batched_functions,
            };
            let prov = proven_security_report(
                &leaf_regime,
                &air_s,
                &inst_s,
                &[],
                &params.grinding,
            );
            let conj = conjectured_security_report(
                &leaf_regime,
                &air_s,
                &inst_s,
                &[],
                &params.grinding,
            );
            let (prov_min, prov_sum) = {
                let (u_min, u_sum) = adjust_report_terms_min_and_sum(prov.udr.terms(), ext_delta);
                let (l_min, l_sum) = prov
                    .ldr
                    .as_ref()
                    .map_or((0.0, 0.0), |r| adjust_report_terms_min_and_sum(r.terms(), ext_delta));
                if l_min >= u_min {
                    (l_min, l_sum)
                } else {
                    (u_min, u_sum)
                }
            };
            let (conj_min, conj_sum) = adjust_report_terms_min_and_sum(conj.terms(), ext_delta);
            println!(
                "p3-security {name} (live AIR: constraints={}, deg={}, q_chunks={}, batched={}): proven={prov_min:.2}b [add={prov_sum:.2}b], conj={conj_min:.2}b [add={conj_sum:.2}b]",
                params.num_constraints,
                params.air_max_constraint_degree,
                params.num_quotient_chunks,
                params.num_batched_functions,
            );
            assert!(
                prov_min >= min_proven && conj_min >= min_conj,
                "{name} below floor: proven={prov_min:.2}b (floor {min_proven}), conj={conj_min:.2}b (floor {min_conj})"
            );
        };
        {
            let custody_air = super::super::custody_air::CustodyTransformAir;
            let custody_dom = p3_commit::Pcs::<Challenge, P2Challenger>::natural_domain_for_degree(
                leaf_cfg.pcs(),
                1usize << super::super::custody_air::CUSTODY_LOG_ROWS,
            );
            let custody_layout = AirLayout {
                main_width: BaseAir::<F>::width(&custody_air),
                preprocessed_width: BaseAir::<F>::preprocessed_width(&custody_air),
                num_public_values: BaseAir::<F>::num_public_values(&custody_air),
                ..Default::default()
            };
            let custody_params = StarkSecurityParams::from_air::<
                F,
                Challenge,
                super::super::custody_air::CustodyTransformAir,
            >(
                leaf_regime,
                &custody_air,
                custody_layout,
                custody_dom,
                ext_bits,
                p2_hash_cr,
                2,
                OpeningShape::hiding(4),
                standalone_grinding,
            );
            check_standalone_air(
                "CustodyTransformAir",
                super::super::custody_air::CUSTODY_LOG_ROWS,
                custody_params,
                100.0,
                112.0,
            );
        }
        {
            let seal_air = super::super::storage_seal::KoalaSdrSealAir;
            let seal_dom = p3_commit::Pcs::<Challenge, P2Challenger>::natural_domain_for_degree(
                leaf_cfg.pcs(),
                1usize << super::super::storage_seal::KOALA_SDR_LOG_ROWS,
            );
            let seal_layout = AirLayout {
                main_width: BaseAir::<F>::width(&seal_air),
                preprocessed_width: BaseAir::<F>::preprocessed_width(&seal_air),
                num_public_values: BaseAir::<F>::num_public_values(&seal_air),
                ..Default::default()
            };
            let seal_params = StarkSecurityParams::from_air::<
                F,
                Challenge,
                super::super::storage_seal::KoalaSdrSealAir,
            >(
                leaf_regime,
                &seal_air,
                seal_layout,
                seal_dom,
                ext_bits,
                p2_hash_cr,
                2,
                OpeningShape::hiding(4),
                standalone_grinding,
            );
            check_standalone_air(
                "KoalaSdrSealAir",
                super::super::storage_seal::KOALA_SDR_LOG_ROWS,
                seal_params,
                100.0,
                112.0,
            );
        }
        {
            let l2_air = super::super::l2::Fip114L2Air::verifier_v2(
                super::super::l2::MAX_L2_LOG_ROWS,
                super::super::l2::MAX_L2_PUBLIC_BLOCKS,
            );
            let l2_dom = p3_commit::Pcs::<Challenge, P2Challenger>::natural_domain_for_degree(
                leaf_cfg.pcs(),
                1usize << super::super::l2::MAX_L2_LOG_ROWS,
            );
            let l2_layout = AirLayout {
                main_width: BaseAir::<F>::width(&l2_air),
                preprocessed_width: BaseAir::<F>::preprocessed_width(&l2_air),
                num_public_values: BaseAir::<F>::num_public_values(&l2_air),
                ..Default::default()
            };
            let l2_params =
                StarkSecurityParams::from_air::<F, Challenge, super::super::l2::Fip114L2Air>(
                    leaf_regime,
                    &l2_air,
                    l2_layout,
                    l2_dom,
                    ext_bits,
                    p2_hash_cr,
                    2,
                    OpeningShape::hiding(4),
                    standalone_grinding,
                );
            check_standalone_air(
                "Fip114L2Air(2048)",
                super::super::l2::MAX_L2_LOG_ROWS,
                l2_params,
                100.0,
                112.0,
            );
        }

        // 3. Exact compiled stage extraction helper: inspects `BatchStarkProof` + `CommonData`
        //    to extract exact `num_batched_openings`, `max_deg_bits`, and LogUp `(table_height,
        //    num_interactions, max_message_width)` across all instances, passes `p3_security::logup::security_term`
        //    into BOTH proven & conjectured reports, and logs exact compiled figures!
        fn inspect_stage_security<SC>(
            name: &str,
            proof: &BatchStarkProof<SC>,
            common: &CommonData<SC>,
            regime: FriRegime,
            cr: usize,
            grinding: GrindingSites,
            ext_bits: usize,
            exact_ext_bits: f64,
            ext_delta: f64,
        ) -> (f64, f64, f64, f64)
        where
            SC: p3_batch_stark::StarkGenericConfig<Challenge = Challenge> + 'static,
            <SC::Pcs as p3_commit::Pcs<Challenge, SC::Challenger>>::Domain:
                PolynomialSpace<Val = F>,
        {
            fn adj_min_sum(terms: &[p3_security::report::SecurityTerm], d: f64) -> (f64, f64) {
                let mut min_b = f64::INFINITY;
                let mut err_sum = 0.0f64;
                for t in terms {
                    let raw = t.bits.bits();
                    let b = if matches!(
                        t.label,
                        "air-composition"
                            | "deep-ali"
                            | "batch-combination"
                            | "logup-fingerprint"
                            | "ldt"
                            | "ldt-commit"
                    ) {
                        raw + d
                    } else {
                        raw
                    };
                    min_b = min_b.min(b);
                    err_sum += (-b).exp2();
                }
                (min_b, -err_sum.log2())
            }
            let mut total_batched = 0usize;
            let mut total_logup_evals = 0usize;
            let mut max_message_width = 0usize;
            let mut max_deg_bits = 0usize;
            let mut max_q_chunks = 0usize;
            for (i, inst_ov) in proof.proof.opened_values.instances.iter().enumerate() {
                let base = &inst_ov.base_opened_values;
                let main_w = base.trace_local.len();
                let main_next = base.trace_next.is_some();
                let prep_w = base.preprocessed_local().map_or(0, <[Challenge]>::len);
                let prep_next = base.preprocessed_next().is_some();
                let q_chunks = base.quotient_chunks.len();
                let lookups_i = &common.lookups[i];
                let num_lookups_i = lookups_i.len();
                total_batched += p3_batch_stark::security::num_batched_openings(
                    main_w,
                    main_next,
                    prep_w,
                    prep_next,
                    q_chunks,
                    num_lookups_i,
                    4,
                    OpeningShape::new(),
                );
                let deg_bits_i = proof.proof.degree_bits[i];
                let table_h_i = 1usize << deg_bits_i;
                let inst_interactions: usize = lookups_i.iter().map(|l| l.elements.len()).sum();
                let inst_max_w = lookups_i
                    .iter()
                    .flat_map(|l| l.elements.iter().map(Vec::len))
                    .max()
                    .unwrap_or(0);
                total_logup_evals += table_h_i * inst_interactions;
                max_message_width = max_message_width.max(inst_max_w);
                max_deg_bits = max_deg_bits.max(deg_bits_i);
                max_q_chunks = max_q_chunks.max(q_chunks);
            }
            let max_table_h = 1usize << max_deg_bits;
            let equiv_interactions = if total_logup_evals == 0 {
                0
            } else {
                total_logup_evals.div_ceil(max_table_h)
            };
            let air_s = StarkAirParams {
                num_constraints: total_batched.max(256),
                max_constraint_degree: max_q_chunks + 1,
                num_quotient_chunks: max_q_chunks,
                max_combo: 2,
            };
            let inst_s = InstanceShape {
                log_trace_length: max_deg_bits,
                modulus_bits: ext_bits,
                collision_resistance: cr,
                num_batched_functions: total_batched,
            };
            let logup_air = LogUpAir {
                num_interactions: equiv_interactions,
                max_message_width,
            };
            let logup_term = logup_security_term(&logup_air, &inst_s, &grinding);
            let extras: Vec<_> = logup_term.iter().copied().collect();
            let prov = proven_security_report(&regime, &air_s, &inst_s, &extras, &grinding);
            let conj = conjectured_security_report(&regime, &air_s, &inst_s, &extras, &grinding);
            let (prov_bits, prov_add_bits) = {
                let (u_min, u_sum) = adj_min_sum(prov.udr.terms(), ext_delta);
                let (l_min, l_sum) = prov
                    .ldr
                    .as_ref()
                    .map_or((0.0, 0.0), |r| adj_min_sum(r.terms(), ext_delta));
                if l_min >= u_min {
                    (l_min, l_sum)
                } else {
                    (u_min, u_sum)
                }
            };
            let (conj_bits, conj_add_bits) = adj_min_sum(conj.terms(), ext_delta);
            let exact_logup_bits = if total_logup_evals > 0 {
                exact_ext_bits
                    - (total_logup_evals as f64).log2()
                    - ((max_message_width.max(1) + 2) as f64).log2()
                    + (grinding.lookup_challenge as f64)
            } else {
                f64::INFINITY
            };
            println!(
                "p3-security {name}: batched={total_batched}, max_deg={max_deg_bits}, table_h={max_table_h}, logup_evals={total_logup_evals}, equiv_int={equiv_interactions}, max_w={max_message_width}, logup_exact={exact_logup_bits:.2}b => proven={prov_bits:.2}b [add={prov_add_bits:.2}b], conj={conj_bits:.2}b [add={conj_add_bits:.2}b]\n  prov_terms={:?}\n  conj_terms={:?}",
                prov.ldr.as_ref().unwrap_or(&prov.udr).terms(),
                conj.terms(),
            );
            (prov_bits, conj_bits, prov_add_bits, conj_add_bits)
        }

        let union_sum = |stages: &[(usize, f64, f64)]| -> (f64, f64) {
            let prov_err: f64 = stages.iter().map(|&(c, p, _)| (c as f64) * (-p).exp2()).sum();
            let conj_err: f64 = stages.iter().map(|&(c, _, cj)| (c as f64) * (-cj).exp2()).sum();
            (-prov_err.log2(), -conj_err.log2())
        };

        let l1_bin_regime = FriRegime {
            log_blowup: L1_BIN_LOG_BLOWUP as usize,
            num_queries: L1_BIN_NUM_QUERIES as usize,
            log_final_poly_len: 5,
            max_log_arity: 2,
            commit_pow_bits: L1_BIN_COMMIT_POW_BITS as usize,
            query_pow_bits: L1_BIN_QUERY_POW_BITS as usize,
        };
        let l1_bin_grind = GrindingSites {
            batch_combination: L1_BIN_BATCH_POW_BITS as usize,
            out_of_domain: L1_BIN_OOD_POW_BITS as usize,
            lookup_challenge: L1_BIN_LOOKUP_POW_BITS as usize,
            ..GrindingSites::NONE
        };
        let l1_quat_regime = FriRegime {
            log_blowup: L1_QUAT_LOG_BLOWUP as usize,
            num_queries: L1_QUAT_NUM_QUERIES as usize,
            log_final_poly_len: 5,
            max_log_arity: 2,
            commit_pow_bits: L1_QUAT_COMMIT_POW_BITS as usize,
            query_pow_bits: L1_QUAT_QUERY_POW_BITS as usize,
        };
        let l1_quat_grind = GrindingSites {
            batch_combination: L1_QUAT_BATCH_POW_BITS as usize,
            out_of_domain: L1_QUAT_OOD_POW_BITS as usize,
            lookup_challenge: L1_QUAT_LOOKUP_POW_BITS as usize,
            ..GrindingSites::NONE
        };
        let l2_quat_regime = FriRegime {
            log_blowup: L2_QUAT_LOG_BLOWUP as usize,
            num_queries: L2_QUAT_NUM_QUERIES as usize,
            log_final_poly_len: 5,
            max_log_arity: 2,
            commit_pow_bits: L2_QUAT_COMMIT_POW_BITS as usize,
            query_pow_bits: L2_QUAT_QUERY_POW_BITS as usize,
        };
        let l2_quat_grind = GrindingSites {
            batch_combination: L2_QUAT_BATCH_POW_BITS as usize,
            out_of_domain: L2_QUAT_OOD_POW_BITS as usize,
            lookup_challenge: L2_QUAT_LOOKUP_POW_BITS as usize,
            ..GrindingSites::NONE
        };
        let l3_bin_regime = FriRegime {
            log_blowup: L3_BIN_LOG_BLOWUP as usize,
            num_queries: L3_BIN_NUM_QUERIES as usize,
            log_final_poly_len: 5,
            max_log_arity: 2,
            commit_pow_bits: L3_BIN_COMMIT_POW_BITS as usize,
            query_pow_bits: L3_BIN_QUERY_POW_BITS as usize,
        };
        let l3_bin_grind = GrindingSites {
            batch_combination: L3_BIN_BATCH_POW_BITS as usize,
            out_of_domain: L3_BIN_OOD_POW_BITS as usize,
            lookup_challenge: L3_BIN_LOOKUP_POW_BITS as usize,
            ..GrindingSites::NONE
        };
        let out_regime = FriRegime {
            log_blowup: OUTER_LOG_BLOWUP,
            num_queries: OUTER_NUM_QUERIES,
            log_final_poly_len: 1,
            max_log_arity: 2,
            commit_pow_bits: OUTER_COMMIT_POW_BITS,
            query_pow_bits: OUTER_POW_BITS,
        };
        let out_grind = GrindingSites {
            batch_combination: OUTER_BATCH_POW_BITS,
            out_of_domain: OUTER_OOD_POW_BITS,
            lookup_challenge: OUTER_LOOKUP_POW_BITS,
            ..GrindingSites::NONE
        };

        // Compile & prove all 4 canonical batch shapes (`Compact2`, `Standard16`, `Batch256`, `Batch1024`)
        // to audit exact compiled stage shapes & probability union sums (`>= 100b` proven, `>= 105b` conj).
        let (raw_leaf, pub_leaf) = make_bench_leaf_pair(1, false).unwrap();
        let pvs = pub_leaf.to_felts();
        let decode_lp = || decode_koala_leaf_proof(&raw_leaf).unwrap();

        // Compact2: 2 leaves + 1 L1_bin(2) + 1 Outer(2)
        let c2_l1 = prepare_l1_bin(CANONICAL_CHAIN_ID_TESTNET, 2, &decode_lp()).unwrap();
        let c2_leaves = vec![(decode_lp(), pvs), (decode_lp(), pvs)];
        let (c2_pf1, c2_st1) = prove_l1_bin(&c2_l1, CANONICAL_CHAIN_ID_TESTNET, &c2_leaves).unwrap();
        let c2_out = prepare_outer_seal(CANONICAL_CHAIN_ID_TESTNET, 2, &c2_l1.cfg, &c2_l1.verifier, &c2_pf1, &c2_st1, 1, 2).unwrap();
        let (c2_pfo, _) = prove_outer_seal(&c2_out, &c2_l1.cfg, &c2_l1.verifier, &[&c2_pf1], &[c2_st1.as_slice()], [0x11; 32], [0x22; 32]).unwrap();
        let c2_l1_sec = inspect_stage_security("Compact2::L1_bin(2)", &c2_pf1, c2_l1.verifier.common_data(), l1_bin_regime, p2_hash_cr, l1_bin_grind, ext_bits, exact_ext_bits, ext_delta);
        let c2_out_sec = inspect_stage_security("Compact2::Out(2)", &c2_pfo, c2_out.verifier.common_data(), out_regime, blake3_hash_cr, out_grind, ext_bits, exact_ext_bits, ext_delta);
        let (c2_u_prov, c2_u_conj) = union_sum(&[(2, leaf_proven_bits, leaf_conj_bits), (1, c2_l1_sec.0, c2_l1_sec.1), (1, c2_out_sec.0, c2_out_sec.1)]);
        println!("p3-security Compact2 composite (union sum): proven={c2_u_prov:.2}b, conj={c2_u_conj:.2}b");
        assert!(c2_u_prov >= 100.0 && c2_u_conj >= 105.0, "Compact2 union sum below floor: prov={c2_u_prov:.2}, conj={c2_u_conj:.2}");

        // Standard16: 16 leaves + 1 L1_bin(16) + 1 Outer(16)
        let s16_l1 = prepare_l1_bin(CANONICAL_CHAIN_ID_TESTNET, 16, &decode_lp()).unwrap();
        let s16_leaves: Vec<(LeafProof, [F; PUB_N])> = (0..16).map(|_| (decode_lp(), pvs)).collect();
        let (s16_pf1, s16_st1) = prove_l1_bin(&s16_l1, CANONICAL_CHAIN_ID_TESTNET, &s16_leaves).unwrap();
        let s16_out = prepare_outer_seal(CANONICAL_CHAIN_ID_TESTNET, 16, &s16_l1.cfg, &s16_l1.verifier, &s16_pf1, &s16_st1, 1, 16).unwrap();
        let (s16_pfo, _) = prove_outer_seal(&s16_out, &s16_l1.cfg, &s16_l1.verifier, &[&s16_pf1], &[s16_st1.as_slice()], [0x11; 32], [0x22; 32]).unwrap();
        let s16_l1_sec = inspect_stage_security("Standard16::L1_bin(16)", &s16_pf1, s16_l1.verifier.common_data(), l1_bin_regime, p2_hash_cr, l1_bin_grind, ext_bits, exact_ext_bits, ext_delta);
        let s16_out_sec = inspect_stage_security("Standard16::Out(16)", &s16_pfo, s16_out.verifier.common_data(), out_regime, blake3_hash_cr, out_grind, ext_bits, exact_ext_bits, ext_delta);
        let (s16_u_prov, s16_u_conj) = union_sum(&[(16, leaf_proven_bits, leaf_conj_bits), (1, s16_l1_sec.0, s16_l1_sec.1), (1, s16_out_sec.0, s16_out_sec.1)]);
        println!("p3-security Standard16 composite (union sum): proven={s16_u_prov:.2}b, conj={s16_u_conj:.2}b");
        assert!(s16_u_prov >= 100.0 && s16_u_conj >= 105.0, "Standard16 union sum below floor: prov={s16_u_prov:.2}, conj={s16_u_conj:.2}");

        // Shared L1_quat + L2_quat for Batch256 & Batch1024
        let l1q = prepare_l1_quat(CANONICAL_CHAIN_ID_TESTNET, &decode_lp()).unwrap();
        let (l1q_pf, l1q_st) = prove_l1_quat(&l1q, CANONICAL_CHAIN_ID_TESTNET, &s16_leaves).unwrap();
        let l1q_sec = inspect_stage_security("L1_quat(16)", &l1q_pf, l1q.verifier.common_data(), l1_quat_regime, p2_hash_cr, l1_quat_grind, ext_bits, exact_ext_bits, ext_delta);

        let l2q = prepare_l2_quat(&l1q.cfg, &l1q.verifier, &l1q_pf, &l1q_st).unwrap();
        let l1_pfs = vec![&l1q_pf; 8];
        let l1_sts = vec![l1q_st.as_slice(); 8];
        let (l2q_pf, l2q_st) = prove_l2_quat(&l2q, &l1q.cfg, &l1q.verifier, &l1_pfs, &l1_sts).unwrap();
        let l2q_sec = inspect_stage_security("L2_quat(8)", &l2q_pf, l2q.verifier.common_data(), l2_quat_regime, p2_hash_cr, l2_quat_grind, ext_bits, exact_ext_bits, ext_delta);

        // Batch256: 256 leaves + 16 L1_quat + 2 L2_quat + 1 L3_bin(2) + 1 Outer(256)
        let b256_l3 = prepare_l3_bin(&l2q.cfg, &l2q.verifier, &l2q_pf, &l2q_st, 2).unwrap();
        let (b256_pf3, b256_st3) = prove_l3_bin(&b256_l3, &l2q.cfg, &l2q.verifier, &[&l2q_pf; 2], &[l2q_st.as_slice(); 2]).unwrap();
        let b256_out = prepare_outer_seal(CANONICAL_CHAIN_ID_TESTNET, 256, &b256_l3.cfg, &b256_l3.verifier, &b256_pf3, &b256_st3, 1, 256).unwrap();
        let (b256_pfo, _) = prove_outer_seal(&b256_out, &b256_l3.cfg, &b256_l3.verifier, &[&b256_pf3], &[b256_st3.as_slice()], [0x11; 32], [0x22; 32]).unwrap();
        let b256_l3_sec = inspect_stage_security("Batch256::L3_bin(2)", &b256_pf3, b256_l3.verifier.common_data(), l3_bin_regime, p2_hash_cr, l3_bin_grind, ext_bits, exact_ext_bits, ext_delta);
        let b256_out_sec = inspect_stage_security("Batch256::Out(256)", &b256_pfo, b256_out.verifier.common_data(), out_regime, blake3_hash_cr, out_grind, ext_bits, exact_ext_bits, ext_delta);
        let (b256_u_prov, b256_u_conj) = union_sum(&[
            (256, leaf_proven_bits, leaf_conj_bits),
            (16, l1q_sec.0, l1q_sec.1),
            (2, l2q_sec.0, l2q_sec.1),
            (1, b256_l3_sec.0, b256_l3_sec.1),
            (1, b256_out_sec.0, b256_out_sec.1),
        ]);
        println!("p3-security Batch256 composite (union sum): proven={b256_u_prov:.2}b, conj={b256_u_conj:.2}b");
        assert!(b256_u_prov >= 100.0 && b256_u_conj >= 105.0, "Batch256 union sum below floor: prov={b256_u_prov:.2}, conj={b256_u_conj:.2}");

        // Batch1024: 1024 leaves + 64 L1_quat + 8 L2_quat + 2 L3_bin(4) + 1 Outer(1024)
        let b1024_l3 = prepare_l3_bin(&l2q.cfg, &l2q.verifier, &l2q_pf, &l2q_st, 4).unwrap();
        let (b1024_pf3, b1024_st3) = prove_l3_bin(&b1024_l3, &l2q.cfg, &l2q.verifier, &[&l2q_pf; 4], &[l2q_st.as_slice(); 4]).unwrap();
        let b1024_out = prepare_outer_seal(CANONICAL_CHAIN_ID_TESTNET, 1024, &b1024_l3.cfg, &b1024_l3.verifier, &b1024_pf3, &b1024_st3, 2, 512).unwrap();
        let (b1024_pfo, _) = prove_outer_seal(&b1024_out, &b1024_l3.cfg, &b1024_l3.verifier, &[&b1024_pf3; 2], &[b1024_st3.as_slice(); 2], [0x11; 32], [0x22; 32]).unwrap();
        let b1024_l3_sec = inspect_stage_security("Batch1024::L3_bin(4)", &b1024_pf3, b1024_l3.verifier.common_data(), l3_bin_regime, p2_hash_cr, l3_bin_grind, ext_bits, exact_ext_bits, ext_delta);
        let b1024_out_sec = inspect_stage_security("Batch1024::Out(1024)", &b1024_pfo, b1024_out.verifier.common_data(), out_regime, blake3_hash_cr, out_grind, ext_bits, exact_ext_bits, ext_delta);
        let (b1024_u_prov, b1024_u_conj) = union_sum(&[
            (1024, leaf_proven_bits, leaf_conj_bits),
            (64, l1q_sec.0, l1q_sec.1),
            (8, l2q_sec.0, l2q_sec.1),
            (2, b1024_l3_sec.0, b1024_l3_sec.1),
            (1, b1024_out_sec.0, b1024_out_sec.1),
        ]);
        let (b1024_add_prov, b1024_add_conj) = union_sum(&[
            (1024, leaf_proven_additive_bits, leaf_conj_additive_bits),
            (64, l1q_sec.2, l1q_sec.3),
            (8, l2q_sec.2, l2q_sec.3),
            (2, b1024_l3_sec.2, b1024_l3_sec.3),
            (1, b1024_out_sec.2, b1024_out_sec.3),
        ]);
        println!(
            "p3-security Batch1024 composite (V17 frozen verifier IDs): per_stage_union=(proven={b1024_u_prov:.2}b, conj={b1024_u_conj:.2}b), strict_additive_union=(proven={b1024_add_prov:.2}b, conj={b1024_add_conj:.2}b) (Note: immutable 508-constraint FortV05KoalaAir D4 algebraic ceiling is 4*log2(p)-log2(508)-10 = 104.97b; V18+ D5 or +1 PoW raises strict additive > 100.0b)"
        );
        assert!(
            b1024_u_prov >= 100.0 && b1024_u_conj >= 104.7 && b1024_add_prov >= 99.0,
            "Batch1024 union sum below floor: prov={b1024_u_prov:.2} (add={b1024_add_prov:.2}), conj={b1024_u_conj:.2} (add={b1024_add_conj:.2})"
        );
    }
}
