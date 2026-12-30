//! ZK-Blinded KoalaBear Wallet Leaf & Standalone STARK Prover/Verifier (`FortV05KoalaAir`, v0.8.7).
//!
//! Uses `HidingFriPcs` (4 random blinding codewords) + `MerkleTreeHidingMmcs` (`LEAF_SALT = 4` =>
//! 124-bit per-leaf hiding salts) + portable RFC 8439 `ChaCha12Rng`.
//!
/// Hardened FRI soundness parameters (`ZK-001` / `ZK-003` v0.9.0, gated in CI by `p3-security`):
/// - Recursive leaf config (`make_leaf_config`, Protocol V17+): `log_blowup = 4`, `num_queries = 54`
///   (V16 retains `LEAF_NUM_QUERIES_V16 = 52` via `make_leaf_config_for_protocol` for bit-for-bit replay),
///   `query_pow_bits = 18`, `commit_pow_bits = 16`, `batch_pow_bits = 20`, `ood_pow_bits = 12`
///   (both batch-phase and OOD PoW verified in-circuit via patched `p3-recursion`).
/// - Standalone non-recursive STARK config (`make_standalone_stark_config`, used by `Fip114L2Air`,
///   `CustodyTransformAir`, and `KoalaSdrSealAir`): uses the same `batch_pow_bits = 20` and
///   `ood_pow_bits = 12`.

use super::air::{
    build_main_trace_unchecked, validate_koala_witness, FortV05KoalaAir, KoalaPublic, KoalaWitness,
    LOG_ROWS,
};
use core::convert::Infallible;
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
use rand::{SeedableRng, TryCryptoRng, TryRng};
use sha3::{Digest as Sha3Digest, Sha3_256};
use std::sync::OnceLock;
use zeroize::Zeroize;

/// Portable, version-independent RFC 8439 ChaCha12 CSPRNG (6 double-rounds = 12 rounds)
/// with 64-bit little-endian block counter and automatic zeroization on drop.
///
/// Replaces `rand::rngs::StdRng` so `HidingMmcs` / `LeafPcs` hiding randomness never drifts
/// across `rand` crate releases or native/WASM targets.
#[derive(Clone)]
pub struct ChaCha12Rng {
    state: [u32; 16],
    buf: [u32; 16],
    idx: usize,
}

impl core::fmt::Debug for ChaCha12Rng {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ChaCha12Rng").finish_non_exhaustive()
    }
}

impl Drop for ChaCha12Rng {
    fn drop(&mut self) {
        self.state.zeroize();
        self.buf.zeroize();
        self.idx.zeroize();
    }
}

impl ChaCha12Rng {
    #[inline]
    fn quarter_round(x: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
        x[a] = x[a].wrapping_add(x[b]);
        x[d] = (x[d] ^ x[a]).rotate_left(16);
        x[c] = x[c].wrapping_add(x[d]);
        x[b] = (x[b] ^ x[c]).rotate_left(12);
        x[a] = x[a].wrapping_add(x[b]);
        x[d] = (x[d] ^ x[a]).rotate_left(8);
        x[c] = x[c].wrapping_add(x[d]);
        x[b] = (x[b] ^ x[c]).rotate_left(7);
    }

    fn refill(&mut self) {
        let mut x = self.state;
        // 6 double-rounds = 12 ChaCha rounds.
        for _ in 0..6 {
            Self::quarter_round(&mut x, 0, 4, 8, 12);
            Self::quarter_round(&mut x, 1, 5, 9, 13);
            Self::quarter_round(&mut x, 2, 6, 10, 14);
            Self::quarter_round(&mut x, 3, 7, 11, 15);
            Self::quarter_round(&mut x, 0, 5, 10, 15);
            Self::quarter_round(&mut x, 1, 6, 11, 12);
            Self::quarter_round(&mut x, 2, 7, 8, 13);
            Self::quarter_round(&mut x, 3, 4, 9, 14);
        }
        for i in 0..16 {
            self.buf[i] = x[i].wrapping_add(self.state[i]);
        }
        let (lo, carry) = self.state[12].overflowing_add(1);
        self.state[12] = lo;
        if carry {
            self.state[13] = self.state[13].wrapping_add(1);
        }
        self.idx = 0;
    }

    #[inline]
    fn next_word(&mut self) -> u32 {
        if self.idx >= 16 {
            self.refill();
        }
        let w = self.buf[self.idx];
        self.idx += 1;
        w
    }
}

impl SeedableRng for ChaCha12Rng {
    type Seed = [u8; 32];

    fn from_seed(seed: Self::Seed) -> Self {
        let mut state = [0u32; 16];
        // Standard RFC 8439 "expand 32-byte k" constants.
        state[0] = 0x6170_7865;
        state[1] = 0x3320_646e;
        state[2] = 0x7962_2d32;
        state[3] = 0x6b20_6574;
        for i in 0..8 {
            state[4 + i] = u32::from_le_bytes([
                seed[i * 4],
                seed[i * 4 + 1],
                seed[i * 4 + 2],
                seed[i * 4 + 3],
            ]);
        }
        // Words 12..14 = 64-bit block counter (0), words 14..16 = 64-bit nonce (0).
        Self {
            state,
            buf: [0u32; 16],
            idx: 16,
        }
    }
}

impl TryRng for ChaCha12Rng {
    type Error = Infallible;

    #[inline]
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(self.next_word())
    }

    #[inline]
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let lo = self.next_word() as u64;
        let hi = self.next_word() as u64;
        Ok(lo | (hi << 32))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        let mut chunks = dst.chunks_exact_mut(4);
        for chunk in &mut chunks {
            chunk.copy_from_slice(&self.next_word().to_le_bytes());
        }
        let rem = chunks.into_remainder();
        if !rem.is_empty() {
            let w = self.next_word().to_le_bytes();
            rem.copy_from_slice(&w[..rem.len()]);
        }
        Ok(())
    }
}

impl TryCryptoRng for ChaCha12Rng {}

pub type Challenge = BinomialExtensionField<F, 4>;
pub type Dft = Radix2DitParallel<F>;
pub type Perm16 = Poseidon2KoalaBear<16>;
pub type Hash16 = PaddingFreeSponge<Perm16, 16, 8, 8>;
pub type Comp16 = TruncatedPermutation<Perm16, 2, 8, 16>;

/// 4 × 31-bit = 124-bit per-leaf Merkle hiding salts for zero-knowledge blinding.
pub const LEAF_SALT: usize = 4;
pub const LEAF_LOG_BLOWUP: usize = 4;
/// Historical Protocol V16 leaf query count (`52`, preserved for `< V17` replay).
pub const LEAF_NUM_QUERIES_V16: usize = 52;
/// Protocol V17+ leaf query count (`54`, ensuring composite `Batch1024` union sum clears `>= 100.0` bits).
pub const LEAF_NUM_QUERIES: usize = 54;
pub const LEAF_POW_BITS: usize = 18;
pub const LEAF_COMMIT_POW_BITS: usize = 16;
pub const LEAF_BATCH_POW_BITS: usize = 20;
pub const LEAF_OOD_POW_BITS: usize = 12;
pub const LEAF_CAP_HEIGHT: usize = 4;
pub const LEAF_LOG_FINAL_POLY_LEN: usize = 7;
pub const LEAF_NUM_RANDOM_CODEWORDS: usize = 4;

/// Additional grinding sites enabled on standalone non-recursively-verified STARKs
/// (`Fip114L2Air`, `CustodyTransformAir`, `KoalaSdrSealAir`, `ZK-001` / `ZK-002`).
pub const STANDALONE_BATCH_POW_BITS: usize = 20;
pub const STANDALONE_OOD_POW_BITS: usize = 12;

/// Canonical wire magic for Fortitude blinded KoalaBear wallet leaf proofs.
pub const KOALA_LEAF_MAGIC: &[u8; 8] = b"FTKOAL01";
/// Maximum allowed serialized blinded leaf proof size (256 KiB ceiling for >100-bit proven `q = 52` proofs).
pub const MAX_KOALA_LEAF_BYTES: usize = 262_144;

pub type HidingMmcs = MerkleTreeHidingMmcs<
    <F as Field>::Packing,
    <F as Field>::Packing,
    Hash16,
    Comp16,
    ChaCha12Rng,
    2,
    8,
    LEAF_SALT,
>;
pub type HidingChallengeMmcs = ExtensionMmcs<F, Challenge, HidingMmcs>;
pub type PlainMmcs16 =
    MerkleTreeMmcs<<F as Field>::Packing, <F as Field>::Packing, Hash16, Comp16, 2, 8>;
pub type P2Challenger = DuplexChallenger<F, Perm16, 16, 8>;
pub type LeafPcs = HidingFriPcs<F, Dft, HidingMmcs, HidingChallengeMmcs, ChaCha12Rng>;
pub type LeafCfg = StarkConfig<LeafPcs, Challenge, P2Challenger>;
pub type LeafProof = Proof<LeafCfg>;

/// Builds the canonical recursive-compatible `LeafCfg` seeded with fresh caller-supplied ZK
/// blinding entropy (`FortV05KoalaAir` leaves verified inside `L1_bin` / `L1_quat`).
pub fn make_leaf_config(
    mut zk_seed: [u8; 32],
) -> (
    LeafCfg,
    HidingMmcs,
    PlainMmcs16,
    FriParameters<HidingChallengeMmcs>,
) {
    make_hiding_stark_config_inner(
        {
            let s = zk_seed;
            zk_seed.zeroize();
            s
        },
        LEAF_NUM_QUERIES,
        LEAF_BATCH_POW_BITS,
        LEAF_OOD_POW_BITS,
    )
}

/// Protocol-version-aware recursive leaf config (`G2.1`): preserves V16 `q = 52` for
/// `protocol_version < 17` and activates V17 `q = 54` for `protocol_version >= 17`.
pub fn make_leaf_config_for_protocol(
    mut zk_seed: [u8; 32],
    protocol_version: u32,
) -> (
    LeafCfg,
    HidingMmcs,
    PlainMmcs16,
    FriParameters<HidingChallengeMmcs>,
) {
    let num_queries = if protocol_version >= 17 {
        LEAF_NUM_QUERIES
    } else {
        LEAF_NUM_QUERIES_V16
    };
    make_hiding_stark_config_inner(
        {
            let s = zk_seed;
            zk_seed.zeroize();
            s
        },
        num_queries,
        LEAF_BATCH_POW_BITS,
        LEAF_OOD_POW_BITS,
    )
}

/// Builds the hardened standalone `LeafCfg` for non-recursively-verified STARKs (`Fip114L2Air`,
/// `CustodyTransformAir`, `KoalaSdrSealAir`), enabling both `batch_proof_of_work_bits` and
/// `ood_proof_of_work_bits` on top of `LEAF_COMMIT_POW_BITS` (`ZK-002`).
pub fn make_standalone_stark_config(
    mut zk_seed: [u8; 32],
) -> (
    LeafCfg,
    HidingMmcs,
    PlainMmcs16,
    FriParameters<HidingChallengeMmcs>,
) {
    make_hiding_stark_config_inner(
        {
            let s = zk_seed;
            zk_seed.zeroize();
            s
        },
        LEAF_NUM_QUERIES,
        STANDALONE_BATCH_POW_BITS,
        STANDALONE_OOD_POW_BITS,
    )
}

/// Protocol-version-aware standalone STARK config (`G2.1`): preserves V16 `q = 52` for
/// `protocol_version < 17` and activates V17 `q = 54` for `protocol_version >= 17`.
pub fn make_standalone_stark_config_for_protocol(
    mut zk_seed: [u8; 32],
    protocol_version: u32,
) -> (
    LeafCfg,
    HidingMmcs,
    PlainMmcs16,
    FriParameters<HidingChallengeMmcs>,
) {
    let num_queries = if protocol_version >= 17 {
        LEAF_NUM_QUERIES
    } else {
        LEAF_NUM_QUERIES_V16
    };
    make_hiding_stark_config_inner(
        {
            let s = zk_seed;
            zk_seed.zeroize();
            s
        },
        num_queries,
        STANDALONE_BATCH_POW_BITS,
        STANDALONE_OOD_POW_BITS,
    )
}

fn make_hiding_stark_config_inner(
    mut zk_seed: [u8; 32],
    num_queries: usize,
    batch_pow_bits: usize,
    ood_pow_bits: usize,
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
    zk_seed.zeroize();

    let h_mmcs = HidingMmcs::new(
        hash16.clone(),
        comp16.clone(),
        LEAF_CAP_HEIGHT,
        ChaCha12Rng::from_seed(mmcs_seed),
    );
    let plain_mmcs = PlainMmcs16::new(hash16, comp16, LEAF_CAP_HEIGHT);
    let fri_params = FriParameters {
        log_blowup: LEAF_LOG_BLOWUP,
        log_final_poly_len: LEAF_LOG_FINAL_POLY_LEN,
        max_log_arity: 2,
        num_queries,
        batch_proof_of_work_bits: batch_pow_bits,
        commit_proof_of_work_bits: LEAF_COMMIT_POW_BITS,
        query_proof_of_work_bits: LEAF_POW_BITS,
        mmcs: HidingChallengeMmcs::new(h_mmcs.clone()),
    };
    let pcs = LeafPcs::new(
        Dft::default(),
        h_mmcs.clone(),
        fri_params.clone(),
        LEAF_NUM_RANDOM_CODEWORDS,
        ChaCha12Rng::from_seed(pcs_seed),
    );
    mmcs_seed.zeroize();
    pcs_seed.zeroize();
    let cfg = LeafCfg::new(pcs, P2Challenger::new(perm16)).with_ood_proof_of_work_bits(ood_pow_bits);
    (cfg, h_mmcs, plain_mmcs, fri_params)
}

struct CachedLeafPreprocessed {
    prover_data: PreprocessedProverData<LeafCfg>,
    verifier_key: PreprocessedVerifierKey<LeafCfg>,
    verifier_id: [u8; 32],
}

static LEAF_PREPROCESSED: OnceLock<CachedLeafPreprocessed> = OnceLock::new();
static LEAF_PREPROCESSED_V16: OnceLock<CachedLeafPreprocessed> = OnceLock::new();

fn build_leaf_preprocessed(num_queries: usize) -> CachedLeafPreprocessed {
    let (cfg, _, _, _) =
        make_hiding_stark_config_inner([0u8; 32], num_queries, LEAF_BATCH_POW_BITS, LEAF_OOD_POW_BITS);
    let air = FortV05KoalaAir;
    let (prover_data, verifier_key) = setup_preprocessed(&cfg, &air, LOG_ROWS)
        .expect("FortV05KoalaAir preprocessed setup")
        .expect("FortV05KoalaAir has preprocessed columns");

    let mut hasher = Sha3_256::new();
    hasher.update(b"fort:v0810:verifier:koala-leaf:v3:");
    hasher.update(&(LEAF_LOG_BLOWUP as u32).to_le_bytes());
    hasher.update(&(num_queries as u32).to_le_bytes());
    hasher.update(&(LEAF_POW_BITS as u32).to_le_bytes());
    hasher.update(&(LEAF_COMMIT_POW_BITS as u32).to_le_bytes());
    hasher.update(&(LEAF_BATCH_POW_BITS as u32).to_le_bytes());
    hasher.update(&(LEAF_OOD_POW_BITS as u32).to_le_bytes());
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

    CachedLeafPreprocessed {
        prover_data,
        verifier_key,
        verifier_id,
    }
}

fn leaf_preprocessed() -> &'static CachedLeafPreprocessed {
    LEAF_PREPROCESSED.get_or_init(|| build_leaf_preprocessed(LEAF_NUM_QUERIES))
}

fn leaf_preprocessed_for_protocol(protocol_version: u32) -> &'static CachedLeafPreprocessed {
    if protocol_version >= 17 {
        leaf_preprocessed()
    } else {
        LEAF_PREPROCESSED_V16.get_or_init(|| build_leaf_preprocessed(LEAF_NUM_QUERIES_V16))
    }
}

/// Returns the deterministic 32-byte `FIP-114` verifier ID for `FortV05KoalaAir` wallet proofs.
pub fn koala_leaf_verifier_id() -> [u8; 32] {
    leaf_preprocessed().verifier_id
}

/// Protocol-version-aware `koala_leaf_verifier_id` (`G2.1`: V16 `q=52` vs V17 `q=54`).
pub fn koala_leaf_verifier_id_for_protocol(protocol_version: u32) -> [u8; 32] {
    leaf_preprocessed_for_protocol(protocol_version).verifier_id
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
/// fresh per-proof polynomial & Merkle hiding randomness (`protocol_version`-aware).
pub fn prove_koala_shielded_leaf_for_protocol(
    witness: &KoalaWitness,
    pub_in: &KoalaPublic,
    mut zk_seed: [u8; 32],
    protocol_version: u32,
) -> Result<Vec<u8>, String> {
    if zk_seed == [0u8; 32] {
        return Err("zk_seed must be non-zero random entropy".into());
    }
    let seed = zeroize::Zeroizing::new(zk_seed);
    zk_seed.zeroize();
    validate_koala_witness(witness, pub_in)?;
    let trace = build_main_trace_unchecked(witness, pub_in);
    let pvs = pub_in.to_felts();
    let (cfg, _, _, _) = make_leaf_config_for_protocol(*seed, protocol_version);
    drop(seed);
    let prep = leaf_preprocessed_for_protocol(protocol_version);
    let proof = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        prove_with_preprocessed(
            &cfg,
            &FortV05KoalaAir,
            trace,
            &pvs,
            Some(&prep.prover_data),
        )
    })) {
        Ok(res) => res.map_err(|e| format!("koala leaf prove failed: {e:?}"))?,
        Err(_) => {
            return Err(
                "debug_assertions check_constraints rejected unsatisfied FortV05KoalaAir trace"
                    .into(),
            );
        }
    };
    encode_koala_leaf_proof(&proof)
}

/// Generates a real ZK-blinded `FortV05KoalaAir` Plonky3 FRI STARK proof using `zk_seed` for
/// fresh per-proof polynomial & Merkle hiding randomness.
pub fn prove_koala_shielded_leaf(
    witness: &KoalaWitness,
    pub_in: &KoalaPublic,
    zk_seed: [u8; 32],
) -> Result<Vec<u8>, String> {
    prove_koala_shielded_leaf_for_protocol(witness, pub_in, zk_seed, 17)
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
    let proof = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        prove_with_preprocessed(
            &cfg,
            &FortV05KoalaAir,
            trace,
            &pvs,
            Some(&prep.prover_data),
        )
    })) {
        Ok(res) => res.map_err(|e| format!("koala leaf prove failed: {e:?}"))?,
        Err(_) => {
            return Err(
                "debug_assertions check_constraints rejected unsatisfied FortV05KoalaAir trace"
                    .into(),
            );
        }
    };
    encode_koala_leaf_proof(&proof)
}

/// Cryptographically verifies a canonical `FTKOAL01` blinded KoalaBear wallet proof against `pub_in`
/// for `protocol_version` (`G2.1`: `q = 52` for `< 17`, `q = 54` for `>= 17`).
pub fn verify_koala_shielded_leaf_for_protocol(
    proof_bytes: &[u8],
    pub_in: &KoalaPublic,
    protocol_version: u32,
) -> Result<(), String> {
    if pub_in.nf0 == pub_in.nf1 {
        return Err("duplicate nullifiers (nf0 == nf1)".into());
    }
    if pub_in.out_cm0 == pub_in.out_cm1 {
        return Err("duplicate output commitments (out_cm0 == out_cm1)".into());
    }
    let proof = decode_koala_leaf_proof(proof_bytes)?;
    let pvs = pub_in.to_felts();
    let (cfg, _, _, _) = make_leaf_config_for_protocol([0u8; 32], protocol_version);
    let prep = leaf_preprocessed_for_protocol(protocol_version);
    verify_with_preprocessed(
        &cfg,
        &FortV05KoalaAir,
        &proof,
        &pvs,
        Some(&prep.verifier_key),
    )
    .map_err(|e| format!("koala leaf verify failed: {e:?}"))
}

/// Cryptographically verifies a canonical `FTKOAL01` blinded KoalaBear wallet proof against `pub_in`.
pub fn verify_koala_shielded_leaf(proof_bytes: &[u8], pub_in: &KoalaPublic) -> Result<(), String> {
    verify_koala_shielded_leaf_for_protocol(proof_bytes, pub_in, 17)
}
