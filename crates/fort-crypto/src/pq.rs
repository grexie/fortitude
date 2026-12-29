use crate::address::Address;
use anyhow::{anyhow, Context, Result};
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, Keypair, MlDsa65, MlDsa87, Signature as MlDsaSig,
    SigningKey as MlDsaSigningKey, VerifyingKey as MlDsaVerifyingKey,
};
use ml_kem::{DecapsulationKey, EncapsulationKey, KeyExport, MlKem768, kem::{Decapsulate, Encapsulate}};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Digest, Sha3_256, Shake256,
};
use slh_dsa::{
    Shake128f, Signature as SlhSig, SigningKey as SlhSigningKey, VerifyingKey as SlhVerifyingKey,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Adapter wrapping OS CSPRNG (`getrandom`) as a `TryCryptoRng` for NIST FIPS 204 hedged signing (`PQ-002`).
struct OsGetrandomRng;

#[derive(Debug)]
struct OsRngError(getrandom::Error);

impl core::fmt::Display for OsRngError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "OS CSPRNG error: {}", self.0)
    }
}

impl core::error::Error for OsRngError {}

impl ml_dsa::signature::rand_core::TryRng for OsGetrandomRng {
    type Error = OsRngError;

    fn try_next_u32(&mut self) -> std::result::Result<u32, Self::Error> {
        let mut buf = [0u8; 4];
        getrandom::fill(&mut buf).map_err(OsRngError)?;
        Ok(u32::from_le_bytes(buf))
    }

    fn try_next_u64(&mut self) -> std::result::Result<u64, Self::Error> {
        let mut buf = [0u8; 8];
        getrandom::fill(&mut buf).map_err(OsRngError)?;
        Ok(u64::from_le_bytes(buf))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> std::result::Result<(), Self::Error> {
        getrandom::fill(dst).map_err(OsRngError)
    }
}

impl ml_dsa::signature::rand_core::TryCryptoRng for OsGetrandomRng {}

pub const FORT_SIG_CONTEXT: &[u8] = b"fort:sig:v1";

/// Computes quantum-resistant SHA3-256 digest (32 bytes).
pub fn sha3_256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    Digest::update(&mut h, data);
    h.finalize().into()
}

/// Computes SHAKE256 extendable output of `out_len` bytes.
pub fn shake256_xof(seed: &[u8], out_len: usize) -> Vec<u8> {
    let mut hasher = Shake256::default();
    hasher.update(seed);
    let mut reader = hasher.finalize_xof();
    let mut out = vec![0u8; out_len];
    reader.read(&mut out);
    out
}

/// Computes BLAKE3 digest (32 bytes).
pub fn blake3_hash(data: &[u8]) -> [u8; 32] {
    *blake3::hash(data).as_bytes()
}

/// Generates cryptographically secure random bytes from the OS CSPRNG.
pub fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).map_err(|e| anyhow!("OS CSPRNG error: {e}"))?;
    Ok(buf)
}

/// Supported NIST post-quantum signature algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SigAlg {
    /// NIST FIPS 204 ML-DSA-65 (primary account & transaction signing).
    MlDsa65,
    /// NIST FIPS 204 ML-DSA-87 (high-margin validator / block header signing).
    MlDsa87,
    /// NIST FIPS 205 SLH-DSA-SHAKE-128f (stateless hash-based fallback, zero lattice assumption).
    SlhDsaShake128f,
}

impl SigAlg {
    pub fn as_str(&self) -> &'static str {
        match self {
            SigAlg::MlDsa65 => "ml-dsa-65",
            SigAlg::MlDsa87 => "ml-dsa-87",
            SigAlg::SlhDsaShake128f => "slh-dsa-shake-128f",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "ml-dsa-65" | "mldsa65" => Ok(SigAlg::MlDsa65),
            "ml-dsa-87" | "mldsa87" => Ok(SigAlg::MlDsa87),
            "slh-dsa" | "slh-dsa-shake-128f" | "sphincs+" => Ok(SigAlg::SlhDsaShake128f),
            other => Err(anyhow!("unsupported signature algorithm: {other}")),
        }
    }
}

/// Post-quantum signing keypair with canonical seed serialization and automatic memory zeroization.
#[derive(Clone, Serialize, Deserialize)]
pub struct PqKeypair {
    pub alg: SigAlg,
    /// Compact private seed (32 bytes for ML-DSA-65/87, 48 bytes for SLH-DSA-SHAKE-128f).
    pub seed: Vec<u8>,
    /// Encoded public verifying key bytes.
    pub pubkey: Vec<u8>,
}

impl Drop for PqKeypair {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl ZeroizeOnDrop for PqKeypair {}

impl std::fmt::Debug for PqKeypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PqKeypair")
            .field("alg", &self.alg)
            .field("address", &self.address())
            .field("pubkey_len", &self.pubkey.len())
            .finish()
    }
}

impl PqKeypair {
    /// Generates a fresh random post-quantum keypair using the OS CSPRNG.
    pub fn generate(alg: SigAlg) -> Result<Self> {
        match alg {
            SigAlg::MlDsa65 | SigAlg::MlDsa87 => {
                let seed = Zeroizing::new(random_bytes::<32>()?);
                Self::from_seed(alg, &*seed)
            }
            SigAlg::SlhDsaShake128f => {
                let seed = Zeroizing::new(random_bytes::<48>()?);
                Self::from_seed(alg, &*seed)
            }
        }
    }

    /// Deterministically expands a keypair from a compact seed.
    pub fn from_seed(alg: SigAlg, seed: &[u8]) -> Result<Self> {
        match alg {
            SigAlg::MlDsa65 => {
                let seed_arr = Zeroizing::new(
                    <[u8; 32]>::try_from(seed)
                        .map_err(|_| anyhow!("ML-DSA-65 requires a 32-byte seed"))?,
                );
                let sk = MlDsaSigningKey::<MlDsa65>::from_seed(&(*seed_arr).into());
                let pk = sk.verifying_key().encode().to_vec();
                Ok(Self {
                    alg,
                    seed: seed.to_vec(),
                    pubkey: pk,
                })
            }
            SigAlg::MlDsa87 => {
                let seed_arr = Zeroizing::new(
                    <[u8; 32]>::try_from(seed)
                        .map_err(|_| anyhow!("ML-DSA-87 requires a 32-byte seed"))?,
                );
                let sk = MlDsaSigningKey::<MlDsa87>::from_seed(&(*seed_arr).into());
                let pk = sk.verifying_key().encode().to_vec();
                Ok(Self {
                    alg,
                    seed: seed.to_vec(),
                    pubkey: pk,
                })
            }
            SigAlg::SlhDsaShake128f => {
                if seed.len() != 48 {
                    return Err(anyhow!("SLH-DSA-SHAKE-128f requires a 48-byte seed"));
                }
                let sk = SlhSigningKey::<Shake128f>::slh_keygen_internal(
                    &seed[0..16],
                    &seed[16..32],
                    &seed[32..48],
                );
                let pk = sk.verifying_key().to_vec();
                Ok(Self {
                    alg,
                    seed: seed.to_vec(),
                    pubkey: pk,
                })
            }
        }
    }

    pub fn address(&self) -> Address {
        Address::from_pubkey(&self.pubkey)
    }

    /// Signs `msg` using NIST FIPS 204/205 **hedged (randomized)** signing by default (`PQ-002`)
    /// under Fortitude's domain-separated `FORT_SIG_CONTEXT`, protecting against fault-injection
    /// and differential power/timing side-channel key recovery.
    pub fn sign(&self, msg: &[u8]) -> Result<Vec<u8>> {
        self.sign_with_context(msg, FORT_SIG_CONTEXT)
    }

    /// Signs `msg` with explicit FIPS 204/205 `ctx` string (`<= 255` bytes) using hedged signing
    /// (`PQ-002`, `Grok PQ-001`):
    /// - `ML-DSA-65` / `ML-DSA-87`: FIPS 204 Algorithm 2 `ML-DSA.Sign` with fresh 32-byte OS `rnd`.
    /// - `SLH-DSA-SHAKE-128f`: FIPS 205 hedged signing with fresh 16-byte OS `addrnd`.
    pub fn sign_with_context(&self, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
        if ctx.len() > 255 {
            return Err(anyhow!(
                "FIPS 204/205 signature context length {} exceeds 255 bytes",
                ctx.len()
            ));
        }
        match self.alg {
            SigAlg::MlDsa65 => {
                let seed_arr = Zeroizing::new(
                    <[u8; 32]>::try_from(self.seed.as_slice())
                        .map_err(|_| anyhow!("invalid ML-DSA-65 seed length"))?,
                );
                let sk = MlDsaSigningKey::<MlDsa65>::from_seed(&(*seed_arr).into());
                let mut rng = OsGetrandomRng;
                let sig = sk
                    .expanded_key()
                    .sign_randomized(msg, ctx, &mut rng)
                    .map_err(|e| anyhow!("ML-DSA-65 hedged sign failed: {e}"))?;
                Ok(sig.encode().to_vec())
            }
            SigAlg::MlDsa87 => {
                let seed_arr = Zeroizing::new(
                    <[u8; 32]>::try_from(self.seed.as_slice())
                        .map_err(|_| anyhow!("invalid ML-DSA-87 seed length"))?,
                );
                let sk = MlDsaSigningKey::<MlDsa87>::from_seed(&(*seed_arr).into());
                let mut rng = OsGetrandomRng;
                let sig = sk
                    .expanded_key()
                    .sign_randomized(msg, ctx, &mut rng)
                    .map_err(|e| anyhow!("ML-DSA-87 hedged sign failed: {e}"))?;
                Ok(sig.encode().to_vec())
            }
            SigAlg::SlhDsaShake128f => {
                if self.seed.len() != 48 {
                    return Err(anyhow!("invalid SLH-DSA seed length"));
                }
                let sk = SlhSigningKey::<Shake128f>::slh_keygen_internal(
                    &self.seed[0..16],
                    &self.seed[16..32],
                    &self.seed[32..48],
                );
                let opt_rand = Zeroizing::new(random_bytes::<16>()?);
                let sig = sk
                    .try_sign_with_context(msg, ctx, Some(&*opt_rand))
                    .map_err(|e| anyhow!("SLH-DSA hedged sign failed: {e}"))?;
                Ok(sig.to_vec())
            }
        }
    }

    /// Deterministic FIPS 204/205 signing strictly restricted to Known-Answer-Test (KAT) vectors (`PQ-002`).
    /// Never exposed in production builds; production code MUST use hedged [`Self::sign`].
    #[cfg(test)]
    pub fn sign_deterministic_kat(&self, msg: &[u8]) -> Result<Vec<u8>> {
        match self.alg {
            SigAlg::MlDsa65 => {
                let seed_arr = Zeroizing::new(
                    <[u8; 32]>::try_from(self.seed.as_slice())
                        .map_err(|_| anyhow!("invalid ML-DSA-65 seed length"))?,
                );
                let sk = MlDsaSigningKey::<MlDsa65>::from_seed(&(*seed_arr).into());
                let sig = sk
                    .expanded_key()
                    .sign_deterministic(msg, FORT_SIG_CONTEXT)
                    .map_err(|e| anyhow!("ML-DSA-65 deterministic KAT sign failed: {e}"))?;
                Ok(sig.encode().to_vec())
            }
            SigAlg::MlDsa87 => {
                let seed_arr = Zeroizing::new(
                    <[u8; 32]>::try_from(self.seed.as_slice())
                        .map_err(|_| anyhow!("invalid ML-DSA-87 seed length"))?,
                );
                let sk = MlDsaSigningKey::<MlDsa87>::from_seed(&(*seed_arr).into());
                let sig = sk
                    .expanded_key()
                    .sign_deterministic(msg, FORT_SIG_CONTEXT)
                    .map_err(|e| anyhow!("ML-DSA-87 deterministic KAT sign failed: {e}"))?;
                Ok(sig.encode().to_vec())
            }
            SigAlg::SlhDsaShake128f => {
                if self.seed.len() != 48 {
                    return Err(anyhow!("invalid SLH-DSA seed length"));
                }
                let sk = SlhSigningKey::<Shake128f>::slh_keygen_internal(
                    &self.seed[0..16],
                    &self.seed[16..32],
                    &self.seed[32..48],
                );
                let sig = sk
                    .try_sign_with_context(msg, FORT_SIG_CONTEXT, None)
                    .map_err(|e| anyhow!("SLH-DSA deterministic KAT sign failed: {e}"))?;
                Ok(sig.to_vec())
            }
        }
    }
}

/// Verifies a post-quantum signature over `msg` using `pubkey` under Fortitude's default context.
pub fn verify_signature(alg: SigAlg, pubkey: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    verify_signature_with_context(alg, pubkey, msg, FORT_SIG_CONTEXT, sig)
}

/// Verifies a post-quantum signature over `msg` with explicit FIPS 204/205 `ctx` string (`Grok PQ-001`).
pub fn verify_signature_with_context(
    alg: SigAlg,
    pubkey: &[u8],
    msg: &[u8],
    ctx: &[u8],
    sig: &[u8],
) -> bool {
    if ctx.len() > 255 {
        return false;
    }
    match alg {
        SigAlg::MlDsa65 => {
            let Ok(enc_pk) = EncodedVerifyingKey::<MlDsa65>::try_from(pubkey) else {
                return false;
            };
            let Ok(enc_sig) = EncodedSignature::<MlDsa65>::try_from(sig) else {
                return false;
            };
            let Some(parsed_sig) = MlDsaSig::<MlDsa65>::decode(&enc_sig) else {
                return false;
            };
            let vk = MlDsaVerifyingKey::<MlDsa65>::decode(&enc_pk);
            vk.verify_with_context(msg, ctx, &parsed_sig)
        }
        SigAlg::MlDsa87 => {
            let Ok(enc_pk) = EncodedVerifyingKey::<MlDsa87>::try_from(pubkey) else {
                return false;
            };
            let Ok(enc_sig) = EncodedSignature::<MlDsa87>::try_from(sig) else {
                return false;
            };
            let Some(parsed_sig) = MlDsaSig::<MlDsa87>::decode(&enc_sig) else {
                return false;
            };
            let vk = MlDsaVerifyingKey::<MlDsa87>::decode(&enc_pk);
            vk.verify_with_context(msg, ctx, &parsed_sig)
        }
        SigAlg::SlhDsaShake128f => {
            let Ok(vk) = SlhVerifyingKey::<Shake128f>::try_from(pubkey) else {
                return false;
            };
            let Ok(parsed_sig) = SlhSig::<Shake128f>::try_from(sig) else {
                return false;
            };
            vk.try_verify_with_context(msg, ctx, &parsed_sig).is_ok()
        }
    }
}

/// Batch verification item for parallel host pre-verification prior to Wasm VM execution.
pub struct BatchVerifyItem<'a> {
    pub alg: SigAlg,
    pub pubkey: &'a [u8],
    pub msg: &'a [u8],
    pub sig: &'a [u8],
}

/// Verifies a batch of post-quantum signatures concurrently across host CPU cores.
pub fn batch_verify(items: &[BatchVerifyItem<'_>]) -> Vec<bool> {
    items
        .par_iter()
        .map(|item| verify_signature(item.alg, item.pubkey, item.msg, item.sig))
        .collect()
}

/// NIST FIPS 203 ML-KEM-768 keypair used for encrypted P2P transport and
/// shielded note encryption to recipients without exposing static addresses.
#[derive(Clone, Serialize, Deserialize)]
pub struct KemKeypair {
    /// 64-byte ML-KEM-768 seed (compact private decapsulation key, zeroized on drop).
    pub seed: Vec<u8>,
    /// Encoded ML-KEM-768 encapsulation (public) key bytes (1,184 bytes).
    pub encapsulation_key: Vec<u8>,
}

impl Drop for KemKeypair {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl ZeroizeOnDrop for KemKeypair {}

impl std::fmt::Debug for KemKeypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KemKeypair")
            .field("ek_len", &self.encapsulation_key.len())
            .finish()
    }
}

impl KemKeypair {
    pub fn generate() -> Result<Self> {
        let seed = Zeroizing::new(random_bytes::<64>()?);
        Self::from_seed(&*seed)
    }

    pub fn from_seed(seed: &[u8]) -> Result<Self> {
        let arr = Zeroizing::new(
            <[u8; 64]>::try_from(seed)
                .map_err(|_| anyhow!("ML-KEM-768 requires a 64-byte seed"))?,
        );
        let dk = DecapsulationKey::<MlKem768>::from_seed((*arr).into());
        let ek = dk.encapsulation_key().to_bytes().to_vec();
        Ok(Self {
            seed: seed.to_vec(),
            encapsulation_key: ek,
        })
    }

    /// Encapsulates a fresh 32-byte shared secret to `ek_bytes`, returning `(ciphertext, shared_secret)`.
    /// Each call produces an IND-CCA2 indistinguishable ciphertext that cannot be correlated
    /// with any other encapsulation to the same or a different recipient.
    pub fn encapsulate(ek_bytes: &[u8]) -> Result<(Vec<u8>, [u8; 32])> {
        let key_arr = ml_kem::Key::<EncapsulationKey<MlKem768>>::try_from(ek_bytes)
            .map_err(|_| anyhow!("invalid ML-KEM-768 encapsulation key length: {}", ek_bytes.len()))?;
        let ek = EncapsulationKey::<MlKem768>::new(&key_arr)
            .map_err(|_| anyhow!("invalid ML-KEM-768 encapsulation key"))?;
        let (ct, ss) = ek.encapsulate();
        let ss_arr: [u8; 32] = ss
            .as_slice()
            .try_into()
            .context("unexpected ML-KEM-768 shared secret size")?;
        Ok((ct.to_vec(), ss_arr))
    }

    /// Deterministically encapsulates a 32-byte shared secret to `ek_bytes` from an explicit 32-byte
    /// seed `m` (FIPS 203 `ML-KEM.Encaps_internal`), used for bit-for-bit deterministic consensus
    /// contract payouts (`[S-02]`).
    pub fn encapsulate_deterministic(ek_bytes: &[u8], seed: &[u8; 32]) -> Result<(Vec<u8>, [u8; 32])> {
        let key_arr = ml_kem::Key::<EncapsulationKey<MlKem768>>::try_from(ek_bytes)
            .map_err(|_| anyhow!("invalid ML-KEM-768 encapsulation key length: {}", ek_bytes.len()))?;
        let ek = EncapsulationKey::<MlKem768>::new(&key_arr)
            .map_err(|_| anyhow!("invalid ML-KEM-768 encapsulation key"))?;
        let m = ml_kem::B32::from(*seed);
        let (ct, ss) = ek.encapsulate_deterministic(&m);
        let ss_arr: [u8; 32] = ss
            .as_slice()
            .try_into()
            .context("unexpected ML-KEM-768 shared secret size")?;
        Ok((ct.to_vec(), ss_arr))
    }

    /// Expands this keypair's decapsulation key once for high-throughput batch scanning (`[P-05]`).
    pub fn expand_decapsulation_key(&self) -> Result<ExpandedKemDecapsulator> {
        let arr = Zeroizing::new(
            <[u8; 64]>::try_from(self.seed.as_slice())
                .map_err(|_| anyhow!("invalid ML-KEM-768 seed length"))?,
        );
        Ok(ExpandedKemDecapsulator {
            dk: DecapsulationKey::<MlKem768>::from_seed((*arr).into()),
        })
    }

    /// Decapsulates `ct_bytes` using this keypair's decapsulation key to recover the 32-byte shared secret.
    pub fn decapsulate(&self, ct_bytes: &[u8]) -> Result<[u8; 32]> {
        let arr = Zeroizing::new(
            <[u8; 64]>::try_from(self.seed.as_slice())
                .map_err(|_| anyhow!("invalid ML-KEM-768 seed length"))?,
        );
        let dk = DecapsulationKey::<MlKem768>::from_seed((*arr).into());
        let ct = ml_kem::Ciphertext::<MlKem768>::try_from(ct_bytes)
            .map_err(|_| anyhow!("invalid ML-KEM-768 ciphertext length: {}", ct_bytes.len()))?;
        let ss = dk.decapsulate(&ct);
        let ss_arr: [u8; 32] = ss
            .as_slice()
            .try_into()
            .context("unexpected ML-KEM-768 shared secret size")?;
        Ok(ss_arr)
    }
}

/// Pre-expanded ML-KEM-768 decapsulation key (`ZeroizeOnDrop`) avoiding repeated seed expansion
/// when scanning thousands of shielded notes (`[P-05]`).
pub struct ExpandedKemDecapsulator {
    dk: DecapsulationKey<MlKem768>,
}

impl ExpandedKemDecapsulator {
    pub fn decapsulate(&self, ct_bytes: &[u8]) -> Result<[u8; 32]> {
        let ct = ml_kem::Ciphertext::<MlKem768>::try_from(ct_bytes)
            .map_err(|_| anyhow!("invalid ML-KEM-768 ciphertext length: {}", ct_bytes.len()))?;
        let ss = self.dk.decapsulate(&ct);
        let ss_arr: [u8; 32] = ss
            .as_slice()
            .try_into()
            .context("unexpected ML-KEM-768 shared secret size")?;
        Ok(ss_arr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pq002_hedged_signing_produces_distinct_valid_signatures_across_all_algorithms() {
        let msg = b"fortitude v0.8.7 hedged FIPS 204/205 signing test";
        for alg in [SigAlg::MlDsa65, SigAlg::MlDsa87, SigAlg::SlhDsaShake128f] {
            let kp = PqKeypair::generate(alg).unwrap();
            let s1 = kp.sign(msg).unwrap();
            let s2 = kp.sign(msg).unwrap();
            assert_ne!(
                s1, s2,
                "PQ-002: hedged signing for {:?} must use fresh randomness per signature",
                alg
            );
            assert!(verify_signature(alg, &kp.pubkey, msg, &s1));
            assert!(verify_signature(alg, &kp.pubkey, msg, &s2));

            // Test-only deterministic KAT helper remains reproducible for KAT fixtures.
            let k1 = kp.sign_deterministic_kat(msg).unwrap();
            let k2 = kp.sign_deterministic_kat(msg).unwrap();
            assert_eq!(k1, k2);
            assert!(verify_signature(alg, &kp.pubkey, msg, &k1));
        }
    }

    #[test]
    fn grok_pq001_context_separation_rejects_cross_context_signatures() {
        let msg = b"domain separated payload";
        for alg in [SigAlg::MlDsa65, SigAlg::MlDsa87, SigAlg::SlhDsaShake128f] {
            let kp = PqKeypair::generate(alg).unwrap();
            let sig = kp.sign_with_context(msg, b"fort:ctx:alpha:v1").unwrap();
            assert!(verify_signature_with_context(
                alg,
                &kp.pubkey,
                msg,
                b"fort:ctx:alpha:v1",
                &sig
            ));
            assert!(!verify_signature_with_context(
                alg,
                &kp.pubkey,
                msg,
                b"fort:ctx:beta:v1",
                &sig
            ));
            assert!(!verify_signature(alg, &kp.pubkey, msg, &sig));
            // Overlong context (> 255 bytes) MUST fail closed.
            let long_ctx = [b'x'; 256];
            assert!(kp.sign_with_context(msg, &long_ctx).is_err());
            assert!(!verify_signature_with_context(
                alg,
                &kp.pubkey,
                msg,
                &long_ctx,
                &sig
            ));
        }
    }
}
