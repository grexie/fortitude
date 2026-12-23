//! ZK-Blinded KoalaBear Wallet Leaf Prover & Verifier (`FortV05KoalaAir`).
//!
//! Uses `HidingFriPcs` (4 random blinding codewords) + `MerkleTreeHidingMmcs` (`LEAF_SALT = 4` =>
//! 124-bit per-leaf hiding salts) + `log_blowup = 8, num_queries = 13, pow_bits = 16`
//! (`8 * 13 + 16 = 120`-bit conjectured post-quantum FRI security, zero trusted setup).

use super::air::{
    build_main_trace_unchecked, validate_koala_witness, FortV05KoalaAir, KoalaPublic, KoalaWitness,
    LOG_ROWS,
};
use p3_challenger::DuplexChallenger;
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::BinomialExtensionField;
use p3_field::{Field, PrimeField32};
use p3_fri::{FriParameters, HidingFriPcs};
use p3_koala_bear::{default_koalabear_poseidon2_16, KoalaBear as F, Poseidon2KoalaBear};
use p3_merkle_tree::{MerkleTreeHidingMmcs, MerkleTreeMmcs};
use p3_symmetric::{PaddingFreeSponge, TruncatedPermutation};
use p3_uni_stark::{
    prove_with_preprocessed, setup_preprocessed, verify_with_preprocessed, PreprocessedProverData,
    PreprocessedVerifierKey, Proof, StarkConfig,
};
use rand::rngs::StdRng;
use rand::SeedableRng;
use sha3::{Digest as Sha3Digest, Sha3_256};
use std::sync::OnceLock;

pub type Challenge = BinomialExtensionField<F, 4>;
pub type Dft = Radix2DitParallel<F>;
pub type Perm16 = Poseidon2KoalaBear<16>;
pub type Hash16 = PaddingFreeSponge<Perm16, 16, 8, 8>;
pub type Comp16 = TruncatedPermutation<Perm16, 2, 8, 16>;

/// 4 × 31-bit = 124-bit per-leaf Merkle hiding salts for zero-knowledge blinding.
pub const LEAF_SALT: usize = 4;
pub const LEAF_LOG_BLOWUP: usize = 8;
pub const LEAF_NUM_QUERIES: usize = 13;
pub const LEAF_POW_BITS: usize = 16;
pub const LEAF_CAP_HEIGHT: usize = 4;
pub const LEAF_LOG_FINAL_POLY_LEN: usize = 7;
pub const LEAF_NUM_RANDOM_CODEWORDS: usize = 4;

/// Canonical wire magic for Fortitude v0.5.0 blinded KoalaBear wallet leaf proofs.
pub const KOALA_LEAF_MAGIC: &[u8; 8] = b"FTKOAL01";
/// Maximum allowed serialized blinded leaf proof size (64 KiB, well above ~54 KB payload).
pub const MAX_KOALA_LEAF_BYTES: usize = 65_536;

pub type HidingMmcs = MerkleTreeHidingMmcs<
    <F as Field>::Packing,
    <F as Field>::Packing,
    Hash16,
    Comp16,
    StdRng,
    2,
    8,
    LEAF_SALT,
>;
pub type HidingChallengeMmcs = ExtensionMmcs<F, Challenge, HidingMmcs>;
pub type PlainMmcs16 =
    MerkleTreeMmcs<<F as Field>::Packing, <F as Field>::Packing, Hash16, Comp16, 2, 8>;
pub type P2Challenger = DuplexChallenger<F, Perm16, 16, 8>;
pub type LeafPcs = HidingFriPcs<F, Dft, HidingMmcs, HidingChallengeMmcs, StdRng>;
pub type LeafCfg = StarkConfig<LeafPcs, Challenge, P2Challenger>;
pub type LeafProof = Proof<LeafCfg>;

/// Builds the canonical `LeafCfg` seeded with fresh caller-supplied ZK blinding entropy.
pub fn make_leaf_config(
    zk_seed: [u8; 32],
) -> (
    LeafCfg,
    HidingMmcs,
    PlainMmcs16,
    FriParameters<HidingChallengeMmcs>,
) {
    let perm16 = default_koalabear_poseidon2_16();
    let hash16 = Hash16::new(perm16.clone());
    let comp16 = Comp16::new(perm16.clone());

    let mut mmcs_seed = zk_seed;
    mmcs_seed[0] ^= 0xA5;
    let mut pcs_seed = zk_seed;
    pcs_seed[0] ^= 0x5A;

    let h_mmcs = HidingMmcs::new(
        hash16.clone(),
        comp16.clone(),
        LEAF_CAP_HEIGHT,
        StdRng::from_seed(mmcs_seed),
    );
    let plain_mmcs = PlainMmcs16::new(hash16, comp16, LEAF_CAP_HEIGHT);
    let fri_params = FriParameters {
        log_blowup: LEAF_LOG_BLOWUP,
        log_final_poly_len: LEAF_LOG_FINAL_POLY_LEN,
        max_log_arity: 2,
        num_queries: LEAF_NUM_QUERIES,
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: LEAF_POW_BITS,
        mmcs: HidingChallengeMmcs::new(h_mmcs.clone()),
    };
    let pcs = LeafPcs::new(
        Dft::default(),
        h_mmcs.clone(),
        fri_params.clone(),
        LEAF_NUM_RANDOM_CODEWORDS,
        StdRng::from_seed(pcs_seed),
    );
    let cfg = LeafCfg::new(pcs, P2Challenger::new(perm16));
    (cfg, h_mmcs, plain_mmcs, fri_params)
}

struct CachedLeafPreprocessed {
    prover_data: PreprocessedProverData<LeafCfg>,
    verifier_key: PreprocessedVerifierKey<LeafCfg>,
    verifier_id: [u8; 32],
}

static LEAF_PREPROCESSED: OnceLock<CachedLeafPreprocessed> = OnceLock::new();

fn leaf_preprocessed() -> &'static CachedLeafPreprocessed {
    LEAF_PREPROCESSED.get_or_init(|| {
        let (cfg, _, _, _) = make_leaf_config([0u8; 32]);
        let air = FortV05KoalaAir;
        let (prover_data, verifier_key) = setup_preprocessed(&cfg, &air, LOG_ROWS)
            .expect("FortV05KoalaAir preprocessed setup")
            .expect("FortV05KoalaAir has preprocessed columns");

        let mut hasher = Sha3_256::new();
        hasher.update(b"fort:v05:verifier:koala-leaf:v1:");
        for root in verifier_key.commitment.roots() {
            for el in root {
                hasher.update(el.as_canonical_u32().to_le_bytes());
            }
        }
        let verifier_id: [u8; 32] = hasher.finalize().into();

        CachedLeafPreprocessed {
            prover_data,
            verifier_key,
            verifier_id,
        }
    })
}

/// Returns the deterministic 32-byte `FIP-114` verifier ID for `FortV05KoalaAir` wallet proofs.
pub fn koala_leaf_verifier_id() -> [u8; 32] {
    leaf_preprocessed().verifier_id
}

/// Returns the cached preprocessed verifier key for `FortV05KoalaAir`.
pub fn koala_leaf_preprocessed_vk() -> &'static PreprocessedVerifierKey<LeafCfg> {
    &leaf_preprocessed().verifier_key
}

/// Encodes a `LeafProof` into a canonical non-malleable `FTKOAL01` wire envelope.
pub fn encode_koala_leaf_proof(proof: &LeafProof) -> Result<Vec<u8>, String> {
    let body = postcard::to_allocvec(proof).map_err(|e| format!("encode koala leaf proof: {e}"))?;
    let total = KOALA_LEAF_MAGIC.len() + body.len();
    if total > MAX_KOALA_LEAF_BYTES {
        return Err(format!(
            "koala leaf proof size {total} exceeds MAX_KOALA_LEAF_BYTES {MAX_KOALA_LEAF_BYTES}"
        ));
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(KOALA_LEAF_MAGIC);
    out.extend_from_slice(&body);
    Ok(out)
}

/// Strictly decodes a canonical `FTKOAL01` wire envelope (rejecting trailing or non-canonical bytes).
pub fn decode_koala_leaf_proof(bytes: &[u8]) -> Result<LeafProof, String> {
    if bytes.len() <= KOALA_LEAF_MAGIC.len() || bytes.len() > MAX_KOALA_LEAF_BYTES {
        return Err(format!("invalid koala leaf proof length {}", bytes.len()));
    }
    let body = bytes
        .strip_prefix(KOALA_LEAF_MAGIC)
        .ok_or_else(|| "wrong koala leaf proof magic (expected FTKOAL01)".to_string())?;
    let proof: LeafProof =
        postcard::from_bytes(body).map_err(|e| format!("decode koala leaf proof: {e}"))?;
    let canonical =
        postcard::to_allocvec(&proof).map_err(|e| format!("re-encode koala leaf proof: {e}"))?;
    if canonical != body {
        return Err("non-canonical koala leaf proof encoding".into());
    }
    Ok(proof)
}

/// Generates a real ZK-blinded `FortV05KoalaAir` Plonky3 FRI STARK proof using `zk_seed` for
/// fresh per-proof polynomial & Merkle hiding randomness.
pub fn prove_koala_shielded_leaf(
    witness: &KoalaWitness,
    pub_in: &KoalaPublic,
    zk_seed: [u8; 32],
) -> Result<Vec<u8>, String> {
    validate_koala_witness(witness, pub_in)?;
    let trace = build_main_trace_unchecked(witness, pub_in);
    let pvs = pub_in.to_felts();
    let (cfg, _, _, _) = make_leaf_config(zk_seed);
    let prep = leaf_preprocessed();
    let proof = prove_with_preprocessed(
        &cfg,
        &FortV05KoalaAir,
        trace,
        &pvs,
        Some(&prep.prover_data),
    )
    .map_err(|e| format!("koala leaf prove failed: {e:?}"))?;
    encode_koala_leaf_proof(&proof)
}

/// Unchecked prover helper for negative/adversarial cryptographic tests only.
#[cfg(test)]
pub(crate) fn prove_koala_shielded_leaf_unchecked(
    witness: &KoalaWitness,
    pub_in: &KoalaPublic,
    zk_seed: [u8; 32],
) -> Result<Vec<u8>, String> {
    let trace = build_main_trace_unchecked(witness, pub_in);
    let pvs = pub_in.to_felts();
    let (cfg, _, _, _) = make_leaf_config(zk_seed);
    let prep = leaf_preprocessed();
    let proof = prove_with_preprocessed(
        &cfg,
        &FortV05KoalaAir,
        trace,
        &pvs,
        Some(&prep.prover_data),
    )
    .map_err(|e| format!("koala leaf prove failed: {e:?}"))?;
    encode_koala_leaf_proof(&proof)
}

/// Cryptographically verifies a canonical `FTKOAL01` blinded KoalaBear wallet proof against `pub_in`.
pub fn verify_koala_shielded_leaf(proof_bytes: &[u8], pub_in: &KoalaPublic) -> Result<(), String> {
    let proof = decode_koala_leaf_proof(proof_bytes)?;
    let pvs = pub_in.to_felts();
    let (cfg, _, _, _) = make_leaf_config([0u8; 32]);
    let prep = leaf_preprocessed();
    verify_with_preprocessed(
        &cfg,
        &FortV05KoalaAir,
        &proof,
        &pvs,
        Some(&prep.verifier_key),
    )
    .map_err(|e| format!("koala leaf verify failed: {e:?}"))
}
