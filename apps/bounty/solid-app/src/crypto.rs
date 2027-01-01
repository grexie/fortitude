//! Unified Post-Quantum Keys, Key Rotation, Commitments & `/.well-known/bounty-keys`.
//!
//! 1. **Unified PQ Triage Encryption (`fort-bounty-pq-v1`)**:
//!    - Hybrid `ML-KEM-1024` (NIST FIPS 203 via `ml-kem`) + `X25519` + `HKDF-SHA3-256` + `AES-256-GCM`.
//!    - Supports active + retired decrypt-only keys (`BOUNTY_PQ_TRIAGE_KEYRING` or
//!      `BOUNTY_PQ_TRIAGE_ACTIVE_KID` + `BOUNTY_PQ_TRIAGE_SK_HEX` + `BOUNTY_PQ_TRIAGE_PREV_KEYS`).
//!    - Optional OpenPGP public key (`BOUNTY_PGP_PUBLIC_KEY_ARMOR`, `BOUNTY_PGP_FINGERPRINT`).
//!    - Strictly rejects unencrypted / plaintext report and attachment uploads!
//! 2. **Backend Signing Key (`ML-DSA-65`, NIST FIPS 204)**:
//!    - Signs `/.well-known/bounty-keys`, researcher receipts, BlockTSA batch manifests,
//!      and on-chain `schedulePayout` / `authorizeBatch` / `publishPayout` / `importPreMainnetAnchors`
//!      payloads.
//!    - Supports active + previous keys (`BOUNTY_BACKEND_MLDSA65_KEYRING` or
//!      `BOUNTY_BACKEND_MLDSA65_ACTIVE_KID` + `BOUNTY_BACKEND_MLDSA65_SK_HEX` +
//!      `BOUNTY_BACKEND_MLDSA65_PREV_KEYS`) with cross-signed rotation history entries.
//! 3. **Session / OAuth HMAC Secret Keyring**:
//!    - Supports zero-downtime secret rotation (`BOUNTY_SESSION_SECRET_KEYRING` or
//!      `BOUNTY_SESSION_SECRET_ACTIVE_KID` + `BOUNTY_SESSION_SECRET` + `BOUNTY_SESSION_SECRET_PREV_KEYS`).
//! 4. **Deterministic Commitment Formulas** (`FIP-120` exact byte layout).

use crate::mldsa65_fast::{
    derive_rho_from_seed, verify_mldsa65, FastSigner, PublicAMatrix, PK_LEN as MLDSA65_PK_LEN,
    SIG_LEN as MLDSA65_SIG_LEN,
};
use crate::runtime;
use crate::store;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64URL};
use base64::Engine as _;
use hmac::{Hmac, Mac};
use ml_kem::kem::Decapsulate;
use ml_kem::{DecapsulationKey, EncapsulationKey, KeyExport, MlKem1024};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::Sha256;
use sha3::{Digest, Sha3_256};
use std::collections::HashMap;
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const PQ_ENVELOPE_VERSION: &str = "fort-bounty-pq-v1";
pub const MLKEM1024_EK_LEN: usize = 1568;
pub const MLKEM1024_CT_LEN: usize = 1568;
pub const X25519_KEY_LEN: usize = 32;
pub const MAX_FINDING_BYTES: usize = 128 * 1024; // 128 KiB
pub const ONE_FORT_WEI: u128 = 1_000_000_000_000_000_000; // 10^18 base units
/// On-chain Fortitude VM ML-DSA-65 verification context (`fort-vm` `crypto.verifyMlDsa65`).
pub const FORT_SIG_CONTEXT: &[u8] = b"fort:sig:v1";

/// Canonical `v0.9.5` (Protocol V18) contract addresses & finalized Maranaia genesis hash.
pub const MARANAIA_V095_GENESIS_HASH: &str =
    "c75bd28546165c461e1d2d49f44cfd314a4e84cbd72f27852d20c3012bd5f5c7";
pub const FORTITUDE_BUG_BOUNTY_PROXY_4134: &str =
    "fort1ja9y5gvgepeukplu5p9s2lwfag47m57u9erugzt69tzsswwcjtjq5a5g96";
pub const FORTITUDE_BUG_BOUNTY_PROXY_4314: &str =
    "fort14u9kp22prsuqd2q6vrau5dpfpvd4du896ypn5rccmsuq9dezds5seykwre";

type HmacSha3_256 = Hmac<Sha3_256>;
type HmacSha256 = Hmac<Sha256>;

pub fn sha3_256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(data);
    h.finalize().into()
}

/// RFC 5869 HKDF-SHA3-256 extracting & expanding to 32 bytes.
pub fn hkdf_sha3_256_32(ikm: &[u8], salt: &[u8], info: &[u8]) -> [u8; 32] {
    let salt_bytes = if salt.is_empty() { &[0u8; 32][..] } else { salt };
    let mut extract = <HmacSha3_256 as Mac>::new_from_slice(salt_bytes).expect("hmac key");
    extract.update(ikm);
    let prk = Zeroizing::new(<[u8; 32]>::from(extract.finalize().into_bytes()));

    let mut expand = <HmacSha3_256 as Mac>::new_from_slice(&prk[..]).expect("hmac key");
    expand.update(info);
    expand.update(&[1u8]);
    let okm: [u8; 32] = expand.finalize().into_bytes().into();
    okm
}

pub fn fip4_selector(sig: &str) -> [u8; 4] {
    let d = sha3_256(sig.as_bytes());
    [d[0], d[1], d[2], d[3]]
}

/// FIP-4 dynamic `string` encoding: `u16 LE` byte length + UTF-8 bytes.
pub fn fip4_push_str(buf: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    let len = bytes.len().min(u16::MAX as usize);
    buf.extend_from_slice(&(len as u16).to_le_bytes());
    buf.extend_from_slice(&bytes[..len]);
}

/// FIP-4 dynamic `bytes` encoding: `u16 LE` byte length + raw bytes.
pub fn fip4_push_bytes(buf: &mut Vec<u8>, b: &[u8]) {
    let len = b.len().min(u16::MAX as usize);
    buf.extend_from_slice(&(len as u16).to_le_bytes());
    buf.extend_from_slice(&b[..len]);
}

/// FIP-4 dynamic `bytes32[]` encoding: `u16 LE` element count + concatenated 32-byte elements.
pub fn fip4_push_bytes32_arr(buf: &mut Vec<u8>, arr: &[[u8; 32]]) {
    let len = arr.len().min(u16::MAX as usize);
    buf.extend_from_slice(&(len as u16).to_le_bytes());
    for item in &arr[..len] {
        buf.extend_from_slice(item);
    }
}

/// Derives canonical 40-byte `tag40` (`raw_tag[32] || checksum[8]`) bound to `(chain_id, contract_addr)`.
pub fn derive_tag40(raw_tag: &[u8; 32], chain_id: u64, contract_addr: &[u8; 32]) -> [u8; 40] {
    if raw_tag.iter().all(|&b| b == 0) {
        return [0u8; 40];
    }
    let mut h = Sha3_256::new();
    h.update(b"fort:tag40:v1:");
    h.update(&chain_id.to_le_bytes());
    h.update(contract_addr);
    h.update(raw_tag);
    let cksum = h.finalize();
    let mut out = [0u8; 40];
    out[..32].copy_from_slice(raw_tag);
    out[32..40].copy_from_slice(&cksum[..8]);
    out
}

/// Derives `tag40.forSelf(contract_addr)` as passed to `GrexieAuthorityRegistry` `authorityOf` / `authorityEpochOf`.
pub fn tag40_for_self(chain_id: u64, contract_addr: &[u8; 32]) -> [u8; 40] {
    derive_tag40(contract_addr, chain_id, contract_addr)
}

/// Decodes a 65-char `ft1...` Base36 `tag40` and strictly verifies its 8-byte SHA3-256 checksum
/// against `(chain_id, contract_addr)`. Rejects `fort1...`, zero tags, and mismatched bindings.
pub fn decode_and_verify_tag40_base36(
    input: &str,
    chain_id: u64,
    contract_addr: &[u8; 32],
) -> Result<[u8; 40], String> {
    let trimmed = input.trim();
    let body = trimmed
        .strip_prefix("ft1")
        .or_else(|| trimmed.strip_prefix("FT1"))
        .ok_or_else(|| "payout tag must be a 65-char ft1... tag40 address".to_string())?;
    if body.len() != 62 {
        return Err(format!(
            "tag40 must be 65 characters (ft1 + 62 base36 chars), got {}",
            trimmed.len()
        ));
    }
    let mut out = [0u8; 40];
    for b in body.bytes() {
        let digit: u32 = match b {
            b'0'..=b'9' => (b - b'0') as u32,
            b'a'..=b'z' => (b - b'a' + 10) as u32,
            b'A'..=b'Z' => (b - b'A' + 10) as u32,
            _ => return Err("invalid base36 character in ft1... tag40".into()),
        };
        let mut carry = digit;
        for byte in out.iter_mut().rev() {
            let acc = (*byte as u32) * 36 + carry;
            *byte = (acc & 0xff) as u8;
            carry = acc >> 8;
        }
        if carry != 0 {
            return Err("ft1... tag40 overflows 40 bytes".into());
        }
    }
    if out[..32].iter().all(|&b| b == 0) {
        return Err("zero ft1... tag40 is not a valid payout tag".into());
    }
    let mut raw32 = [0u8; 32];
    raw32.copy_from_slice(&out[..32]);
    let expected = derive_tag40(&raw32, chain_id, contract_addr);
    if out[32..40] != expected[32..40] {
        return Err(format!(
            "ft1... tag40 checksum mismatch for target bounty contract on chain {chain_id}"
        ));
    }
    Ok(out)
}

/// Encodes a 40-byte `tag40` into its canonical 65-char lowercase `"ft1" + 62 base36` string.
pub fn encode_tag40_base36(tag40: &[u8; 40]) -> String {
    const ALPHABET: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let mut buf = *tag40;
    let mut digits = [b'0'; 62];
    for pos in (0..62).rev() {
        let mut rem: u32 = 0;
        for b in buf.iter_mut() {
            let acc = (rem << 8) | (*b as u32);
            *b = (acc / 36) as u8;
            rem = acc % 36;
        }
        digits[pos] = ALPHABET[rem as usize];
    }
    format!("ft1{}", std::str::from_utf8(&digits).unwrap_or(""))
}

/// Exact on-chain `FortitudeBugBountyPayout.for` `tag40` payee commitment:
/// `SHA3-256("fort:bounty:payee:tag:v1:" || raw_tag32[32] || payee_salt[32])`
pub fn compute_tag40_payee_commitment(raw_tag32: &[u8; 32], payee_salt: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"fort:bounty:payee:tag:v1:");
    h.update(raw_tag32);
    h.update(payee_salt);
    h.finalize().into()
}

/// Returns the configured canonical `genesisHash` for `chain_id` (`MARANAIA_V095_GENESIS_HASH` on 4314).
pub fn genesis_hash_bytes_for_chain(chain_id: u64) -> [u8; 32] {
    if let Some(env_h) = runtime::env_var(&format!("FORT_GENESIS_HASH_{chain_id}"))
        .or_else(|| runtime::env_var("FORT_GENESIS_HASH"))
    {
        if let Ok(b) = decode_hex_32(&env_h, "FORT_GENESIS_HASH") {
            return b;
        }
    }
    if chain_id == 4314 {
        decode_hex_32(MARANAIA_V095_GENESIS_HASH, "MARANAIA_V095_GENESIS_HASH")
            .unwrap_or([0u8; 32])
    } else {
        [0u8; 32]
    }
}

/// Validates a Fortitude `fort1...` Bech32m address (32-byte payload) and returns canonical lowercase.
pub fn validate_fort_address(addr: &str) -> Result<String, String> {
    let clean = addr.trim().to_ascii_lowercase();
    let (hrp, bytes) = bech32::decode(&clean)
        .map_err(|_| format!("invalid Bech32m fort1... address: `{addr}`"))?;
    if hrp.as_str() != "fort" || bytes.len() != 32 {
        return Err(format!(
            "address must be a valid 32-byte Bech32m fort1... address: `{addr}`"
        ));
    }
    Ok(clean)
}

pub fn decode_fort_address_bytes(addr: &str) -> Result<[u8; 32], String> {
    let clean = addr.trim().to_ascii_lowercase();
    let (hrp, bytes) = bech32::decode(&clean)
        .map_err(|_| format!("invalid Bech32m fort1... address: `{addr}`"))?;
    if hrp.as_str() != "fort" || bytes.len() != 32 {
        return Err(format!("invalid fort1... address length: `{addr}`"));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

// ============================================================================
// Exact FIP-120 Commitment Formulas
// ============================================================================

/// `payeeCommitment = SHA3-256("fort:bounty:payee:v1:" || payout_address || payeeSalt)`
pub fn compute_payee_commitment(payout_address: &str, payee_salt: &[u8; 32]) -> [u8; 32] {
    let canonical = payout_address.trim().to_ascii_lowercase();
    let mut h = Sha3_256::new();
    h.update(b"fort:bounty:payee:v1:");
    h.update(canonical.as_bytes());
    h.update(payee_salt);
    h.finalize().into()
}

/// Exact on-chain `FortitudeBugBountyPayout.for` `contentCommitment`:
/// `SHA3-256("fort:bounty:content:v1:" || finding || contentSalt[32] || encryptedBlobHash[32])`
/// Strictly enforces `1 <= finding.len() <= 128 KiB`.
pub fn compute_content_commitment(
    finding: &[u8],
    content_salt: &[u8; 32],
    encrypted_blob_hash: &[u8; 32],
) -> Result<[u8; 32], String> {
    if finding.is_empty() {
        return Err("finding content must not be empty".into());
    }
    if finding.len() > MAX_FINDING_BYTES {
        return Err(format!(
            "finding exceeds maximum 128 KiB ({MAX_FINDING_BYTES} bytes), got {} bytes",
            finding.len()
        ));
    }
    let mut h = Sha3_256::new();
    h.update(b"fort:bounty:content:v1:");
    h.update(finding);
    h.update(content_salt);
    h.update(encrypted_blob_hash);
    Ok(h.finalize().into())
}

/// Exact on-chain `FortitudeBugBountyPayout.for` `amendmentKeyHash`:
/// `SHA3-256(amendment_mldsa65_pk_1952B)` (no domain prefix).
pub fn compute_amendment_key_hash(amendment_pk: &[u8]) -> Result<[u8; 32], String> {
    if amendment_pk.len() != MLDSA65_PK_LEN {
        return Err(format!(
            "amendment ML-DSA-65 public key must be {MLDSA65_PK_LEN} bytes, got {}",
            amendment_pk.len()
        ));
    }
    Ok(sha3_256(amendment_pk))
}

/// Exact on-chain `FortitudeBugBountyPayout.for` `reportCommitment`:
/// `SHA3-256("fort:bounty:report:v1:" || chain_binding_u64_le || contentCommitment[32] || payeeCommitment[32] || amendmentKeyHash[32] || salt[32])`
pub fn compute_report_commitment(
    chain_binding: u64,
    content_commitment: &[u8; 32],
    payee_commitment: &[u8; 32],
    amendment_key_hash: &[u8; 32],
    salt: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"fort:bounty:report:v1:");
    h.update(&chain_binding.to_le_bytes());
    h.update(content_commitment);
    h.update(payee_commitment);
    h.update(amendment_key_hash);
    h.update(salt);
    h.finalize().into()
}

pub fn decode_hex_32(s: &str, field: &str) -> Result<[u8; 32], String> {
    let clean = s.trim().trim_start_matches("0x");
    if clean.len() != 64 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{field} must be 32-byte hex (64 hex chars)"));
    }
    let bytes = hex::decode(clean).map_err(|_| format!("invalid hex in {field}"))?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

// ============================================================================
// 1. Unified PQ Triage Keyring (`ML-KEM-1024 + X25519` + HKDF-SHA3-256 + AES-256-GCM)
// ============================================================================

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct PqTriageSecretKey {
    #[zeroize(skip)]
    pub kid: String,
    #[zeroize(skip)]
    pub status: String,
    #[zeroize(skip)]
    pub created_at: String,
    #[zeroize(skip)]
    pub retired_at: Option<String>,
    /// 64-byte FIPS 203 ML-KEM-1024 `(d || z)` seed
    pub mlkem_seed: [u8; 64],
    /// 32-byte X25519 static secret scalar
    pub x25519_sk: [u8; 32],
    #[zeroize(skip)]
    pub mlkem_ek: Vec<u8>,
    #[zeroize(skip)]
    pub x25519_pk: [u8; 32],
    #[zeroize(skip)]
    pub fingerprint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqTriagePublicKey {
    pub kid: String,
    pub status: String,
    pub suite: String,
    pub mlkem1024_ek_hex: String,
    pub x25519_pk_hex: String,
    pub fingerprint: String,
    pub created_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retired_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqEnvelope {
    pub version: String,
    pub kid: String,
    pub mlkem_ct_hex: String,
    pub x25519_epk_hex: String,
    pub nonce_hex: String,
    pub ciphertext_b64: String,
}

pub enum EncryptedSubmission {
    PqV1 {
        envelope: PqEnvelope,
        canonical_bytes: Vec<u8>,
    },
    PgpArmored {
        armored: String,
        canonical_bytes: Vec<u8>,
    },
}

fn expand_pq_triage_sk(raw_hex: &str, label: &str) -> Result<([u8; 64], [u8; 32]), String> {
    let clean = raw_hex.trim().trim_start_matches("0x");
    if !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{label} must be hex"));
    }
    let bytes = Zeroizing::new(hex::decode(clean).map_err(|_| format!("invalid hex in {label}"))?);
    if bytes.len() == 96 {
        let mut mlkem_seed = [0u8; 64];
        mlkem_seed.copy_from_slice(&bytes[0..64]);
        let mut x25519_sk = [0u8; 32];
        x25519_sk.copy_from_slice(&bytes[64..96]);
        return Ok((mlkem_seed, x25519_sk));
    }
    if bytes.len() == 32 {
        let mut h_d = Sha3_256::new();
        h_d.update(b"fort:bounty:pq-triage:mlkem-d:v1:");
        h_d.update(&bytes[..]);
        let d: [u8; 32] = h_d.finalize().into();

        let mut h_z = Sha3_256::new();
        h_z.update(b"fort:bounty:pq-triage:mlkem-z:v1:");
        h_z.update(&bytes[..]);
        let z: [u8; 32] = h_z.finalize().into();

        let mut h_x = Sha3_256::new();
        h_x.update(b"fort:bounty:pq-triage:x25519:v1:");
        h_x.update(&bytes[..]);
        let x: [u8; 32] = h_x.finalize().into();

        let mut mlkem_seed = [0u8; 64];
        mlkem_seed[0..32].copy_from_slice(&d);
        mlkem_seed[32..64].copy_from_slice(&z);
        return Ok((mlkem_seed, x));
    }
    Err(format!(
        "{label} must be 32 bytes (64 hex seed) or 96 bytes (192 hex mlkem_seed||x25519_sk)"
    ))
}

impl PqTriageSecretKey {
    pub fn from_raw(
        kid: String,
        status: String,
        created_at: String,
        retired_at: Option<String>,
        mlkem_seed: [u8; 64],
        x25519_sk: [u8; 32],
    ) -> Self {
        let mut ck = Sha3_256::new();
        ck.update(b"fort:bounty:pq-pub-cache:v1:");
        ck.update(&mlkem_seed);
        ck.update(&x25519_sk);
        let cache_sk = hex::encode(ck.finalize());

        if let Ok(Some(item)) = store::get_item(store::TABLE_PUB_CACHE, "pq_pub_cache", Some(&cache_sk), false) {
            if let Ok(v) = serde_json::from_str::<Value>(&item.attributes_json) {
                if let (Some(ek_h), Some(xp_h), Some(fp)) = (
                    v.get("mlkem_ek_hex").and_then(Value::as_str),
                    v.get("x25519_pk_hex").and_then(Value::as_str),
                    v.get("fingerprint").and_then(Value::as_str),
                ) {
                    if let (Ok(mlkem_ek), Ok(xp_vec)) = (hex::decode(ek_h), hex::decode(xp_h)) {
                        if mlkem_ek.len() == MLKEM1024_EK_LEN && xp_vec.len() == X25519_KEY_LEN {
                            let mut x25519_pk = [0u8; 32];
                            x25519_pk.copy_from_slice(&xp_vec);
                            return Self {
                                kid,
                                status,
                                created_at,
                                retired_at,
                                mlkem_seed,
                                x25519_sk,
                                mlkem_ek,
                                x25519_pk,
                                fingerprint: fp.to_string(),
                            };
                        }
                    }
                }
            }
        }

        let dk = DecapsulationKey::<MlKem1024>::from_seed(mlkem_seed.into());
        let mlkem_ek = dk.encapsulation_key().to_bytes().to_vec();
        let x_sec = X25519StaticSecret::from(x25519_sk);
        let x_pub = X25519PublicKey::from(&x_sec);
        let x25519_pk = x_pub.to_bytes();

        let mut fp_h = Sha3_256::new();
        fp_h.update(b"fort:bounty:pq-key-fp:v1:");
        fp_h.update(&mlkem_ek);
        fp_h.update(&x25519_pk);
        let fingerprint = hex::encode(fp_h.finalize());

        if let Ok(payload) = serde_json::to_string(&json!({
            "mlkem_ek_hex": hex::encode(&mlkem_ek),
            "x25519_pk_hex": hex::encode(&x25519_pk),
            "fingerprint": &fingerprint,
        })) {
            let _ = store::put_item(
                store::TABLE_PUB_CACHE,
                &store::DbItem {
                    pk: "pq_pub_cache".to_string(),
                    sk: Some(cache_sk),
                    attributes_json: payload,
                },
            );
        }

        Self {
            kid,
            status,
            created_at,
            retired_at,
            mlkem_seed,
            x25519_sk,
            mlkem_ek,
            x25519_pk,
            fingerprint,
        }
    }

    pub fn public_key(&self) -> PqTriagePublicKey {
        PqTriagePublicKey {
            kid: self.kid.clone(),
            status: self.status.clone(),
            suite: PQ_ENVELOPE_VERSION.to_string(),
            mlkem1024_ek_hex: hex::encode(&self.mlkem_ek),
            x25519_pk_hex: hex::encode(self.x25519_pk),
            fingerprint: self.fingerprint.clone(),
            created_at: self.created_at.clone(),
            retired_at: self.retired_at.clone(),
        }
    }
}

pub struct PqTriageKeyring {
    pub active_kid: String,
    pub keys: Vec<PqTriageSecretKey>,
    pub pgp_public_key_armor: Option<String>,
    pub pgp_fingerprint: Option<String>,
}

impl PqTriageKeyring {
    pub fn load() -> Result<Self, String> {
        let mut keys: Vec<PqTriageSecretKey> = Vec::new();
        let mut active_kid: Option<String> = None;
        let default_created = "2027-01-01T00:00:00Z".to_string();

        if let Some(raw_ring) = runtime::env_var("BOUNTY_PQ_TRIAGE_KEYRING") {
            let val: Value = serde_json::from_str(&raw_ring)
                .map_err(|e| format!("invalid BOUNTY_PQ_TRIAGE_KEYRING JSON: {e}"))?;
            let entries: Vec<Value> = if let Some(arr) = val.as_array() {
                arr.clone()
            } else if let Some(obj) = val.as_object() {
                if let Some(ak) = obj.get("active_kid").and_then(Value::as_str) {
                    active_kid = Some(ak.trim().to_string());
                }
                obj.get("keys")
                    .and_then(Value::as_array)
                    .cloned()
                    .ok_or_else(|| "BOUNTY_PQ_TRIAGE_KEYRING object requires `keys` array".to_string())?
            } else {
                return Err("BOUNTY_PQ_TRIAGE_KEYRING must be JSON array or object".into());
            };
            for entry in entries {
                let kid = entry
                    .get("kid")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "PQ triage keyring entry missing kid".to_string())?
                    .trim()
                    .to_string();
                let sk_hex = entry
                    .get("sk_hex")
                    .or_else(|| entry.get("key_hex"))
                    .and_then(Value::as_str)
                    .ok_or_else(|| format!("PQ triage keyring entry `{kid}` missing sk_hex"))?;
                let status = entry
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("active")
                    .trim()
                    .to_ascii_lowercase();
                let created_at = entry
                    .get("created_at")
                    .and_then(Value::as_str)
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| default_created.clone());
                let retired_at = entry
                    .get("retired_at")
                    .and_then(Value::as_str)
                    .map(|s| s.to_string());
                let (mlkem_seed, x25519_sk) =
                    expand_pq_triage_sk(sk_hex, "BOUNTY_PQ_TRIAGE_KEYRING")?;
                if status == "active" && active_kid.is_none() {
                    active_kid = Some(kid.clone());
                }
                keys.push(PqTriageSecretKey::from_raw(
                    kid, status, created_at, retired_at, mlkem_seed, x25519_sk,
                ));
            }
        }

        if let Some(ak) = runtime::env_var("BOUNTY_PQ_TRIAGE_ACTIVE_KID") {
            active_kid = Some(ak.trim().to_string());
        }

        if let Some(sk_hex) = runtime::env_var("BOUNTY_PQ_TRIAGE_SK_HEX") {
            let kid = active_kid.clone().unwrap_or_else(|| "pq-v1".to_string());
            let (mlkem_seed, x25519_sk) = expand_pq_triage_sk(&sk_hex, "BOUNTY_PQ_TRIAGE_SK_HEX")?;
            active_kid = Some(kid.clone());
            keys.retain(|k| k.kid != kid);
            keys.push(PqTriageSecretKey::from_raw(
                kid,
                "active".to_string(),
                default_created.clone(),
                None,
                mlkem_seed,
                x25519_sk,
            ));
        }

        if let Some(prev_raw) = runtime::env_var("BOUNTY_PQ_TRIAGE_PREV_KEYS") {
            let trimmed = prev_raw.trim();
            if trimmed.starts_with('{') {
                let obj: serde_json::Map<String, Value> = serde_json::from_str(trimmed)
                    .map_err(|e| format!("invalid BOUNTY_PQ_TRIAGE_PREV_KEYS JSON: {e}"))?;
                for (kid, v) in obj {
                    let hs = v
                        .as_str()
                        .ok_or_else(|| format!("BOUNTY_PQ_TRIAGE_PREV_KEYS.{kid} must be hex"))?;
                    let (mlkem_seed, x25519_sk) =
                        expand_pq_triage_sk(hs, "BOUNTY_PQ_TRIAGE_PREV_KEYS")?;
                    if !keys.iter().any(|k| k.kid == kid) {
                        keys.push(PqTriageSecretKey::from_raw(
                            kid,
                            "retired".to_string(),
                            "2026-01-01T00:00:00Z".to_string(),
                            Some(default_created.clone()),
                            mlkem_seed,
                            x25519_sk,
                        ));
                    }
                }
            } else {
                for pair in trimmed.split(',') {
                    let p = pair.trim();
                    if p.is_empty() {
                        continue;
                    }
                    let (kid, hs) = p
                        .split_once(':')
                        .ok_or_else(|| "BOUNTY_PQ_TRIAGE_PREV_KEYS expects kid:hex".to_string())?;
                    let (mlkem_seed, x25519_sk) =
                        expand_pq_triage_sk(hs, "BOUNTY_PQ_TRIAGE_PREV_KEYS")?;
                    if !keys.iter().any(|k| k.kid == kid.trim()) {
                        keys.push(PqTriageSecretKey::from_raw(
                            kid.trim().to_string(),
                            "retired".to_string(),
                            "2026-01-01T00:00:00Z".to_string(),
                            Some(default_created.clone()),
                            mlkem_seed,
                            x25519_sk,
                        ));
                    }
                }
            }
        }

        if keys.is_empty() {
            if runtime::env_var("BOUNTY_DEV_EPHEMERAL_KEYS").as_deref() == Some("1") {
                let seed_tag = runtime::env_var("BOUNTY_DEV_EPHEMERAL_SEED")
                    .unwrap_or_else(|| "fort-bounty-dev-ephemeral-v1".to_string());
                let master = sha3_256(format!("fort:bounty:dev-ephemeral:pq-triage:v1:{seed_tag}").as_bytes());
                let (mlkem_seed, x25519_sk) =
                    expand_pq_triage_sk(&hex::encode(master), "dev ephemeral pq")?;
                let kid = active_kid.unwrap_or_else(|| "pq-dev-v1".to_string());
                keys.push(PqTriageSecretKey::from_raw(
                    kid.clone(),
                    "active".to_string(),
                    default_created,
                    None,
                    mlkem_seed,
                    x25519_sk,
                ));
                return Ok(Self {
                    active_kid: kid,
                    keys,
                    pgp_public_key_armor: runtime::env_var("BOUNTY_PGP_PUBLIC_KEY_ARMOR"),
                    pgp_fingerprint: runtime::env_var("BOUNTY_PGP_FINGERPRINT"),
                });
            }
            return Err(
                "BOUNTY_PQ_TRIAGE_SK_HEX (or BOUNTY_PQ_TRIAGE_KEYRING) is required; set BOUNTY_DEV_EPHEMERAL_KEYS=1 for local dev/tests only"
                    .into(),
            );
        }

        let resolved_active = match active_kid {
            Some(ak) if keys.iter().any(|k| k.kid == ak) => ak,
            Some(ak) => return Err(format!("active PQ triage kid `{ak}` not in keyring")),
            None => keys
                .iter()
                .find(|k| k.status == "active")
                .or_else(|| keys.first())
                .map(|k| k.kid.clone())
                .unwrap(),
        };

        for k in &mut keys {
            if k.kid == resolved_active {
                k.status = "active".to_string();
                k.retired_at = None;
            } else {
                k.status = "retired".to_string();
                if k.retired_at.is_none() {
                    k.retired_at = Some(runtime::format_rfc3339_ms(runtime::now_ms()));
                }
            }
        }

        Ok(Self {
            active_kid: resolved_active,
            keys,
            pgp_public_key_armor: runtime::env_var("BOUNTY_PGP_PUBLIC_KEY_ARMOR"),
            pgp_fingerprint: runtime::env_var("BOUNTY_PGP_FINGERPRINT"),
        })
    }

    pub fn active_key(&self) -> &PqTriageSecretKey {
        self.keys
            .iter()
            .find(|k| k.kid == self.active_kid)
            .expect("active PQ key must exist")
    }

    pub fn find_by_kid(&self, kid: &str) -> Option<&PqTriageSecretKey> {
        self.keys.iter().find(|k| k.kid == kid)
    }

    pub fn encrypt_to_active(&self, plaintext: &[u8]) -> Result<PqEnvelope, String> {
        encrypt_pq_v1(&self.active_key().public_key(), plaintext)
    }

    pub fn decrypt_envelope(&self, env: &PqEnvelope) -> Result<Vec<u8>, String> {
        let sk = self
            .find_by_kid(&env.kid)
            .ok_or_else(|| format!("unknown PQ triage key id `{}`", env.kid))?;
        decrypt_pq_v1(sk, env)
    }
}

fn pq_v1_salt(
    kid: &str,
    recipient_mlkem_ek: &[u8],
    recipient_x25519_pk: &[u8; 32],
    mlkem_ct: &[u8],
    x25519_epk: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"fort:bounty:pq-v1:salt:");
    h.update(kid.as_bytes());
    h.update(&[0u8]);
    h.update(recipient_mlkem_ek);
    h.update(recipient_x25519_pk);
    h.update(mlkem_ct);
    h.update(x25519_epk);
    h.finalize().into()
}

fn pq_v1_aad(kid: &str, mlkem_ct_hex: &str, x25519_epk_hex: &str) -> Vec<u8> {
    format!("fort:bounty:pq-v1:aad:{kid}:{mlkem_ct_hex}:{x25519_epk_hex}").into_bytes()
}

/// Hybrid `ML-KEM-1024 + X25519 + HKDF-SHA3-256 + AES-256-GCM` encryption (`fort-bounty-pq-v1`).
pub fn encrypt_pq_v1(pub_key: &PqTriagePublicKey, plaintext: &[u8]) -> Result<PqEnvelope, String> {
    let ek_bytes = hex::decode(&pub_key.mlkem1024_ek_hex)
        .map_err(|_| "invalid recipient mlkem1024_ek_hex".to_string())?;
    if ek_bytes.len() != MLKEM1024_EK_LEN {
        return Err("invalid ML-KEM-1024 ek length".into());
    }
    let key_arr = ml_kem::Key::<EncapsulationKey<MlKem1024>>::try_from(ek_bytes.as_slice())
        .map_err(|_| "invalid ML-KEM-1024 ek array".to_string())?;
    let ek = EncapsulationKey::<MlKem1024>::new(&key_arr)
        .map_err(|_| "malformed ML-KEM-1024 encapsulation key".to_string())?;
    let kem_seed = Zeroizing::new(runtime::random_bytes::<32>()?);
    let m = ml_kem::B32::from(*kem_seed);
    let (mlkem_ct_arr, ss_mlkem_arr) = ek.encapsulate_deterministic(&m);
    let mlkem_ct = mlkem_ct_arr.to_vec();
    let ss_mlkem = Zeroizing::new(<[u8; 32]>::try_from(ss_mlkem_arr.as_slice()).unwrap());

    let peer_x_bytes = decode_hex_32(&pub_key.x25519_pk_hex, "x25519_pk_hex")?;
    let peer_x_pk = X25519PublicKey::from(peer_x_bytes);
    let eph_sk_bytes = Zeroizing::new(runtime::random_bytes::<32>()?);
    let eph_sk = X25519StaticSecret::from(*eph_sk_bytes);
    let eph_pk = X25519PublicKey::from(&eph_sk);
    let ss_x25519 = Zeroizing::new(eph_sk.diffie_hellman(&peer_x_pk).to_bytes());
    if ss_x25519.iter().all(|&b| b == 0) {
        return Err("X25519 shared secret is all zeros (low-order point)".into());
    }

    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[0..32].copy_from_slice(&ss_mlkem[..]);
    ikm[32..64].copy_from_slice(&ss_x25519[..]);

    let salt = pq_v1_salt(
        &pub_key.kid,
        &ek_bytes,
        &peer_x_bytes,
        &mlkem_ct,
        eph_pk.as_bytes(),
    );
    let aes_key = Zeroizing::new(hkdf_sha3_256_32(
        &ikm[..],
        &salt,
        b"fort:bounty:pq-v1:aes256gcm-key",
    ));

    let mlkem_ct_hex = hex::encode(&mlkem_ct);
    let x25519_epk_hex = hex::encode(eph_pk.as_bytes());
    let nonce_bytes = runtime::random_bytes::<12>()?;
    let aad = pq_v1_aad(&pub_key.kid, &mlkem_ct_hex, &x25519_epk_hex);
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&aes_key[..]));
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| "PQ AES-256-GCM encryption failed".to_string())?;

    Ok(PqEnvelope {
        version: PQ_ENVELOPE_VERSION.to_string(),
        kid: pub_key.kid.clone(),
        mlkem_ct_hex,
        x25519_epk_hex,
        nonce_hex: hex::encode(nonce_bytes),
        ciphertext_b64: B64.encode(ct),
    })
}

/// Decapsulates & decrypts a `fort-bounty-pq-v1` envelope using the matching `PqTriageSecretKey`.
pub fn decrypt_pq_v1(sk: &PqTriageSecretKey, env: &PqEnvelope) -> Result<Vec<u8>, String> {
    if env.version != PQ_ENVELOPE_VERSION {
        return Err(format!("unsupported PQ envelope version `{}`", env.version));
    }
    if env.kid != sk.kid {
        return Err("PQ envelope kid mismatch".into());
    }
    let mlkem_ct_hex = env.mlkem_ct_hex.trim().to_ascii_lowercase();
    let x25519_epk_hex = env.x25519_epk_hex.trim().to_ascii_lowercase();
    let mlkem_ct = hex::decode(&mlkem_ct_hex).map_err(|_| "invalid mlkem_ct_hex")?;
    if mlkem_ct.len() != MLKEM1024_CT_LEN {
        return Err("invalid ML-KEM-1024 ciphertext length".into());
    }
    let x25519_epk = decode_hex_32(&x25519_epk_hex, "x25519_epk_hex")?;
    let nonce_bytes = hex::decode(env.nonce_hex.trim()).map_err(|_| "invalid nonce_hex")?;
    if nonce_bytes.len() != 12 {
        return Err("nonce_hex must be 12 bytes".into());
    }
    let ct = B64
        .decode(env.ciphertext_b64.trim())
        .map_err(|_| "invalid ciphertext_b64")?;
    if ct.len() < 16 {
        return Err("ciphertext_b64 too short for AES-GCM tag".into());
    }

    let dk = DecapsulationKey::<MlKem1024>::from_seed(sk.mlkem_seed.into());
    let ct_arr = ml_kem::Ciphertext::<MlKem1024>::try_from(mlkem_ct.as_slice())
        .map_err(|_| "invalid ML-KEM-1024 ciphertext array".to_string())?;
    let ss_mlkem_arr = dk.decapsulate(&ct_arr);
    let ss_mlkem = Zeroizing::new(<[u8; 32]>::try_from(ss_mlkem_arr.as_slice()).unwrap());

    let x_sec = X25519StaticSecret::from(sk.x25519_sk);
    let eph_pk = X25519PublicKey::from(x25519_epk);
    let ss_x25519 = Zeroizing::new(x_sec.diffie_hellman(&eph_pk).to_bytes());
    if ss_x25519.iter().all(|&b| b == 0) {
        return Err("X25519 shared secret is all zeros".into());
    }

    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[0..32].copy_from_slice(&ss_mlkem[..]);
    ikm[32..64].copy_from_slice(&ss_x25519[..]);

    let salt = pq_v1_salt(&sk.kid, &sk.mlkem_ek, &sk.x25519_pk, &mlkem_ct, &x25519_epk);
    let aes_key = Zeroizing::new(hkdf_sha3_256_32(
        &ikm[..],
        &salt,
        b"fort:bounty:pq-v1:aes256gcm-key",
    ));
    let aad = pq_v1_aad(&sk.kid, &mlkem_ct_hex, &x25519_epk_hex);
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&aes_key[..]));
    cipher
        .decrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload { msg: &ct, aad: &aad },
        )
        .map_err(|_| "PQ envelope AES-256-GCM authentication failed".into())
}

/// Validates that an uploaded report/attachment/reply payload is strictly encrypted ciphertext
/// (`fort-bounty-pq-v1` targeting a valid keyring `kid` OR valid OpenPGP armored ciphertext).
/// Rejects ALL plaintext strings, unencrypted JSON, or malformed envelopes!
pub fn validate_encrypted_payload(
    keyring: &PqTriageKeyring,
    raw: &Value,
) -> Result<EncryptedSubmission, String> {
    if let Some(s) = raw.as_str() {
        let trimmed = s.trim();
        if trimmed.starts_with("-----BEGIN PGP MESSAGE-----")
            && trimmed.ends_with("-----END PGP MESSAGE-----")
        {
            validate_pgp_armor(trimmed)?;
            return Ok(EncryptedSubmission::PgpArmored {
                armored: trimmed.to_string(),
                canonical_bytes: trimmed.as_bytes().to_vec(),
            });
        }
        // Check if stringified JSON PQ envelope
        if trimmed.starts_with('{') {
            if let Ok(parsed) = serde_json::from_str::<Value>(trimmed) {
                return validate_pq_envelope_obj(keyring, &parsed, Some(trimmed.as_bytes().to_vec()));
            }
        }
        return Err(
            "plaintext_rejected: uploads must be client-side encrypted with fort-bounty-pq-v1 (ML-KEM-1024 + X25519) or PGP armor"
                .into(),
        );
    }

    if let Some(obj) = raw.as_object() {
        if let Some(pgp) = obj.get("pgp_armored").and_then(Value::as_str) {
            let trimmed = pgp.trim();
            validate_pgp_armor(trimmed)?;
            return Ok(EncryptedSubmission::PgpArmored {
                armored: trimmed.to_string(),
                canonical_bytes: trimmed.as_bytes().to_vec(),
            });
        }
        return validate_pq_envelope_obj(keyring, raw, None);
    }

    Err("plaintext_rejected: invalid encrypted payload type".into())
}

fn validate_pgp_armor(armored: &str) -> Result<(), String> {
    let lines: Vec<&str> = armored.lines().map(str::trim).collect();
    if lines.len() < 4
        || lines.first() != Some(&"-----BEGIN PGP MESSAGE-----")
        || lines.last() != Some(&"-----END PGP MESSAGE-----")
    {
        return Err("plaintext_rejected: malformed PGP MESSAGE armor".into());
    }
    let body_lines: Vec<&str> = lines[1..lines.len() - 1]
        .iter()
        .copied()
        .skip_while(|l| l.contains(':') || l.is_empty())
        .filter(|l| !l.is_empty() && !l.starts_with('='))
        .collect();
    if body_lines.is_empty() {
        return Err("plaintext_rejected: empty PGP MESSAGE body".into());
    }
    let joined = body_lines.concat();
    let decoded = B64
        .decode(&joined)
        .map_err(|_| "plaintext_rejected: PGP MESSAGE body is not valid base64 ciphertext".to_string())?;
    if decoded.len() < 32 {
        return Err("plaintext_rejected: PGP MESSAGE ciphertext too short".into());
    }
    Ok(())
}

fn validate_pq_envelope_obj(
    keyring: &PqTriageKeyring,
    val: &Value,
    raw_bytes: Option<Vec<u8>>,
) -> Result<EncryptedSubmission, String> {
    let env: PqEnvelope = serde_json::from_value(val.clone()).map_err(|_| {
        "plaintext_rejected: payload is not a valid fort-bounty-pq-v1 ciphertext envelope"
            .to_string()
    })?;
    if env.version != PQ_ENVELOPE_VERSION {
        return Err(format!(
            "plaintext_rejected: expected version `{PQ_ENVELOPE_VERSION}`, got `{}`",
            env.version
        ));
    }
    if keyring.find_by_kid(&env.kid).is_none() {
        return Err(format!(
            "unknown PQ triage key id `{}`; fetch /.well-known/bounty-keys",
            env.kid
        ));
    }
    let mlkem_ct = hex::decode(env.mlkem_ct_hex.trim())
        .map_err(|_| "plaintext_rejected: invalid mlkem_ct_hex".to_string())?;
    if mlkem_ct.len() != MLKEM1024_CT_LEN {
        return Err(format!(
            "plaintext_rejected: mlkem_ct_hex must decode to {MLKEM1024_CT_LEN} bytes"
        ));
    }
    let epk = hex::decode(env.x25519_epk_hex.trim())
        .map_err(|_| "plaintext_rejected: invalid x25519_epk_hex".to_string())?;
    if epk.len() != X25519_KEY_LEN || epk.iter().all(|&b| b == 0) {
        return Err("plaintext_rejected: invalid 32-byte x25519_epk_hex".into());
    }
    let nonce = hex::decode(env.nonce_hex.trim())
        .map_err(|_| "plaintext_rejected: invalid nonce_hex".to_string())?;
    if nonce.len() != 12 {
        return Err("plaintext_rejected: nonce_hex must be 12 bytes".into());
    }
    let ct = B64
        .decode(env.ciphertext_b64.trim())
        .map_err(|_| "plaintext_rejected: invalid ciphertext_b64".to_string())?;
    if ct.len() < 16 {
        return Err("plaintext_rejected: ciphertext_b64 too short for AES-GCM tag".into());
    }
    let canonical_bytes = raw_bytes.unwrap_or_else(|| {
        serde_json::to_vec(&env).expect("serialize PqEnvelope")
    });
    Ok(EncryptedSubmission::PqV1 {
        envelope: env,
        canonical_bytes,
    })
}

// ============================================================================
// 2. Backend ML-DSA-65 Signing Keyring + Cross-Signed Key History
// ============================================================================

fn extract_json_b64_field(json_str: &str) -> Option<&str> {
    let idx = json_str.find("\"b64\":\"")?;
    let rest = &json_str[idx + 7..];
    let end = rest.find('"')?;
    Some(&rest[..end])
}

/// Loads or incrementally caches the public 6x5 ML-DSA-65 matrix `A_hat` in 10 compact
/// `solid:db` chunks (3 polynomials = 2,304 B raw = 3,072 B base64 <= 4 WCU each) using a
/// single `query_page(..., false)` read (~4 RCU total) so caching & signing succeed even
/// under Starter's 10 RCU/s, 5 WCU/s, and 10M fuel/req ceilings as well as Pro/Scale.
fn load_or_expand_public_a(rho: &[u8; 32], allow_incremental_yield: bool) -> Result<(Box<PublicAMatrix>, bool), String> {
    const Q_MOD: i32 = 8_380_417;
    const CHUNKS: usize = 10; // 10 chunks * 3 polys = 30 polys (6x5)
    let rho_hex = hex::encode(rho);
    let prefix = format!("{rho_hex}:c");
    let mut a_mat = Box::new(PublicAMatrix {
        rho: *rho,
        a_hat_mont: [[[0i32; 256]; 5]; 6],
    });
    let mut loaded_chunks = [false; CHUNKS];

    match store::query_page(
        store::TABLE_PUB_CACHE,
        "mldsa_amat_c",
        Some(&prefix),
        None,
        Some(16),
        false,
    ) {
        Ok(page) => {
            for item in page.items {
                let Some(sk) = item.sk.as_deref() else {
                    continue;
                };
                let Some(idx_str) = sk.strip_prefix(&prefix) else {
                    continue;
                };
                let Ok(chunk_idx) = idx_str.parse::<usize>() else {
                    continue;
                };
                if chunk_idx >= CHUNKS {
                    continue;
                }
                let Some(b64_s) = extract_json_b64_field(&item.attributes_json) else {
                    continue;
                };
                let Ok(raw) = B64.decode(b64_s.trim()) else {
                    continue;
                };
                if raw.len() != 3 * 256 * 3 {
                    continue;
                }
                let mut pos = 0usize;
                for offset in 0..3 {
                    let flat = chunk_idx * 3 + offset;
                    let i = flat / 5;
                    let j = flat % 5;
                    for k in 0..256 {
                        let v = (raw[pos] as i32)
                            | ((raw[pos + 1] as i32) << 8)
                            | ((raw[pos + 2] as i32) << 16);
                        a_mat.a_hat_mont[i][j][k] = v;
                        pos += 3;
                    }
                }
                loaded_chunks[chunk_idx] = true;
            }
        }
        Err(_) if allow_incremental_yield => {
            return Err("KEY_WARMUP_IN_PROGRESS".to_string());
        }
        Err(_) => {}
    }

    let mut expanded_any = false;
    let mut cached_all = true;
    for chunk_idx in 0..CHUNKS {
        if loaded_chunks[chunk_idx] {
            continue;
        }
        expanded_any = true;
        let sk = format!("{prefix}{chunk_idx}");
        let mut raw = Vec::with_capacity(3 * 256 * 3);
        for offset in 0..3 {
            let flat = chunk_idx * 3 + offset;
            let i = flat / 5;
            let j = flat % 5;
            let poly = PublicAMatrix::expand_poly(rho, i, j);
            a_mat.a_hat_mont[i][j] = poly;
            for &coeff in &poly {
                let mut u = coeff % Q_MOD;
                if u < 0 {
                    u += Q_MOD;
                }
                let u32v = u as u32;
                raw.push((u32v & 0xff) as u8);
                raw.push(((u32v >> 8) & 0xff) as u8);
                raw.push(((u32v >> 16) & 0xff) as u8);
            }
        }
        let payload = format!(r#"{{"b64":"{}"}}"#, B64.encode(&raw));
        if store::put_item(
            store::TABLE_PUB_CACHE,
            &store::DbItem {
                pk: "mldsa_amat_c".to_string(),
                sk: Some(sk),
                attributes_json: payload,
            },
        )
        .is_err()
        {
            cached_all = false;
            if allow_incremental_yield {
                return Err("KEY_WARMUP_IN_PROGRESS".to_string());
            }
        }
        if allow_incremental_yield && chunk_idx + 1 < CHUNKS {
            return Err("KEY_WARMUP_IN_PROGRESS".to_string());
        }
    }
    if allow_incremental_yield && (!cached_all || expanded_any) {
        return Err("KEY_WARMUP_IN_PROGRESS".to_string());
    }
    Ok((a_mat, expanded_any))
}

fn load_well_known_cache(cache_id: &str) -> Option<Value> {
    let meta = store::get_item(store::TABLE_PUB_CACHE, "wk_doc_meta", Some(cache_id), false)
        .ok()
        .flatten()?;
    let n = serde_json::from_str::<Value>(&meta.attributes_json)
        .ok()
        .and_then(|v| v.get("chunks").and_then(Value::as_u64))? as usize;
    if n == 0 || n > 64 {
        return None;
    }
    let prefix = format!("{cache_id}:");
    let page = store::query_page(
        store::TABLE_PUB_CACHE,
        "wk_doc_part",
        Some(&prefix),
        None,
        Some(64),
        false,
    )
    .ok()?;
    let mut parts: Vec<Option<String>> = vec![None; n];
    for it in page.items {
        let Some(sk) = it.sk.as_deref() else { continue };
        let Some(idx_s) = sk.strip_prefix(&prefix) else { continue };
        let Ok(idx) = idx_s.parse::<usize>() else { continue };
        if idx < n {
            if let Some(s) = serde_json::from_str::<Value>(&it.attributes_json)
                .ok()
                .and_then(|v| v.get("s").and_then(Value::as_str).map(|x| x.to_string()))
            {
                parts[idx] = Some(s);
            }
        }
    }
    let mut full = String::new();
    for p in parts {
        full.push_str(&p?);
    }
    serde_json::from_str::<Value>(&full).ok()
}

fn save_well_known_cache(cache_id: &str, serialized: &str) {
    // Store in <= 3,200-byte chunks (<= 4 WCU each) so even Starter's 5 WCU/sec cap accepts it.
    let bytes = serialized.as_bytes();
    let mut chunks: Vec<&str> = Vec::new();
    let mut start = 0usize;
    while start < bytes.len() {
        let mut end = (start + 3_200).min(bytes.len());
        while end > start && !serialized.is_char_boundary(end) {
            end -= 1;
        }
        chunks.push(&serialized[start..end]);
        start = end;
    }
    for (i, part) in chunks.iter().enumerate() {
        let sk = format!("{cache_id}:{i}");
        if store::get_item(store::TABLE_PUB_CACHE, "wk_doc_part", Some(&sk), true)
            .ok()
            .flatten()
            .is_some()
        {
            continue;
        }
        let Ok(attr) = serde_json::to_string(&json!({ "s": part })) else {
            return;
        };
        if store::put_item(
            store::TABLE_PUB_CACHE,
            &store::DbItem {
                pk: "wk_doc_part".to_string(),
                sk: Some(sk),
                attributes_json: attr,
            },
        )
        .is_err()
        {
            return;
        }
    }
    let _ = store::put_item(
        store::TABLE_PUB_CACHE,
        &store::DbItem {
            pk: "wk_doc_meta".to_string(),
            sk: Some(cache_id.to_string()),
            attributes_json: format!(r#"{{"chunks":{}}}"#, chunks.len()),
        },
    );
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct BackendSigningKey {
    #[zeroize(skip)]
    pub kid: String,
    #[zeroize(skip)]
    pub status: String,
    #[zeroize(skip)]
    pub created_at: String,
    #[zeroize(skip)]
    pub retired_at: Option<String>,
    seed: [u8; 32],
    #[zeroize(skip)]
    pub pk: Vec<u8>,
    #[zeroize(skip)]
    pub fingerprint: String,
}

impl BackendSigningKey {
    pub fn from_seed(
        kid: String,
        status: String,
        created_at: String,
        retired_at: Option<String>,
        seed: [u8; 32],
    ) -> Result<Self, String> {
        let mut ck = Sha3_256::new();
        ck.update(b"fort:bounty:mldsa-pk-cache:v1:");
        ck.update(&seed);
        let cache_sk = hex::encode(ck.finalize());

        if let Ok(Some(item)) = store::get_item(store::TABLE_PUB_CACHE, "mldsa_pk_cache", Some(&cache_sk), false) {
            if let Ok(v) = serde_json::from_str::<Value>(&item.attributes_json) {
                if let (Some(pk_h), Some(fp)) = (
                    v.get("pk_hex").and_then(Value::as_str),
                    v.get("fingerprint").and_then(Value::as_str),
                ) {
                    if let Ok(pk) = hex::decode(pk_h) {
                        if pk.len() == MLDSA65_PK_LEN {
                            return Ok(Self {
                                kid,
                                status,
                                created_at,
                                retired_at,
                                seed,
                                pk,
                                fingerprint: fp.to_string(),
                            });
                        }
                    }
                }
            }
        }

        let rho = derive_rho_from_seed(&seed);
        let (a_mat, _) = load_or_expand_public_a(&rho, cfg!(target_arch = "wasm32"))?;
        let signer = Box::new(
            FastSigner::from_seed_with_a(&seed, &a_mat)
                .map_err(|e| format!("ML-DSA-65 keygen failed: {e}"))?,
        );
        let pk = signer.pk.to_vec();
        let mut h = Sha3_256::new();
        h.update(b"fort:bounty:mldsa65-fp:v1:");
        h.update(&pk);
        let fingerprint = hex::encode(h.finalize());

        if let Ok(payload) = serde_json::to_string(&json!({
            "pk_hex": hex::encode(&pk),
            "fingerprint": &fingerprint,
        })) {
            let _ = store::put_item(
                store::TABLE_PUB_CACHE,
                &store::DbItem {
                    pk: "mldsa_pk_cache".to_string(),
                    sk: Some(cache_sk),
                    attributes_json: payload,
                },
            );
        }

        Ok(Self {
            kid,
            status,
            created_at,
            retired_at,
            seed,
            pk,
            fingerprint,
        })
    }

    /// Signs `msg` using FIPS 204 ML-DSA-65 with explicit context `ctx`.
    /// - Use `ctx = FORT_SIG_CONTEXT` (`b"fort:sig:v1"`) for ALL on-chain `FortitudeBugBountyPayout`
    ///   backend signatures verified by `fort-vm` `crypto.verifyMlDsa65`.
    /// - Use `ctx = b""` for off-chain `/.well-known/bounty-keys` and researcher receipts.
    /// Reuses cached `PublicAMatrix` from `solid:db` so signing stays well within Starter 10M fuel.
    pub fn sign_with_context(&self, msg: &[u8], ctx: &[u8]) -> Result<[u8; MLDSA65_SIG_LEN], String> {
        let rho = derive_rho_from_seed(&self.seed);
        let (a_mat, _) = load_or_expand_public_a(&rho, false)?;
        let signer = Box::new(
            FastSigner::from_seed_with_a(&self.seed, &a_mat)
                .map_err(|e| format!("ML-DSA-65 signer init failed: {e}"))?,
        );
        let rnd = runtime::random_bytes::<32>()?;
        let max_attempts: u16 = runtime::env_var("BOUNTY_SIGN_MAX_ATTEMPTS")
            .and_then(|s| s.parse::<u16>().ok())
            .map(|n| n.clamp(2, 128))
            .unwrap_or(128);
        signer
            .sign_bounded(&a_mat, msg, ctx, &rnd, 0, max_attempts)
            .map_err(|e| format!("ML-DSA-65 sign error: {e}"))?
            .ok_or_else(|| "ML-DSA-65 signing exhausted attempts".to_string())
    }

    /// Signs `msg` with empty context `b""` (off-chain `/.well-known/bounty-keys` & receipts).
    pub fn sign(&self, msg: &[u8]) -> Result<[u8; MLDSA65_SIG_LEN], String> {
        self.sign_with_context(msg, b"")
    }

    /// Signs a 32-byte on-chain contract digest with `FORT_SIG_CONTEXT` (`b"fort:sig:v1"`),
    /// matching `fort-vm` `crypto.verifyMlDsa65` verbatim.
    pub fn sign_onchain(&self, digest: &[u8; 32]) -> Result<[u8; MLDSA65_SIG_LEN], String> {
        self.sign_with_context(digest, FORT_SIG_CONTEXT)
    }

    /// Deterministic signing (rnd = 0^32) for reproducible `/.well-known/bounty-keys` & cross-sigs.
    pub fn sign_deterministic(&self, msg: &[u8]) -> Result<[u8; MLDSA65_SIG_LEN], String> {
        let rho = derive_rho_from_seed(&self.seed);
        let (a_mat, _) = load_or_expand_public_a(&rho, false)?;
        let signer = Box::new(
            FastSigner::from_seed_with_a(&self.seed, &a_mat)
                .map_err(|e| format!("ML-DSA-65 signer init failed: {e}"))?,
        );
        signer
            .sign_bounded(&a_mat, msg, b"", &[0u8; 32], 0, 128)
            .map_err(|e| format!("ML-DSA-65 deterministic sign error: {e}"))?
            .ok_or_else(|| "ML-DSA-65 deterministic signing exhausted attempts".to_string())
    }

    /// Starter-fuel-safe (`<= 10M` fuel/req) resumable deterministic signing: runs at most `step`
    /// FIPS 204 rejection attempts per call and checkpoints `next_kappa` in `solid:db` until done.
    pub fn sign_deterministic_resumable(
        &self,
        msg: &[u8],
        checkpoint_id: &str,
        step: u16,
    ) -> Result<[u8; MLDSA65_SIG_LEN], String> {
        let rho = derive_rho_from_seed(&self.seed);
        let (a_mat, expanded_now) = load_or_expand_public_a(&rho, true)?;
        let start_kappa: u16 = store::get_item(store::TABLE_PUB_CACHE, "wk_sign_kappa", Some(checkpoint_id), true)
            .ok()
            .flatten()
            .and_then(|it| serde_json::from_str::<Value>(&it.attributes_json).ok())
            .and_then(|v| v.get("kappa").and_then(Value::as_u64))
            .map(|n| n as u16)
            .unwrap_or(0);
        // On a Starter-tier cold call where A_hat had to be expanded, yield immediately after
        // caching A_hat so the next request starts with the full 10M fuel budget for signing.
        if expanded_now {
            return Err("KEY_WARMUP_IN_PROGRESS".to_string());
        }
        let budget_attempts = step;
        let signer = Box::new(
            FastSigner::from_seed_with_a(&self.seed, &a_mat)
                .map_err(|e| format!("ML-DSA-65 signer init failed: {e}"))?,
        );
        match signer
            .sign_bounded(&a_mat, msg, b"", &[0u8; 32], start_kappa, budget_attempts)
            .map_err(|e| format!("ML-DSA-65 deterministic sign error: {e}"))?
        {
            Some(sig) => {
                let _ = store::delete_item(store::TABLE_PUB_CACHE, "wk_sign_kappa", Some(checkpoint_id));
                Ok(sig)
            }
            None => {
                // FIPS 204 ML-DSA-65 advances kappa by L = 5 per rejection iteration.
                let next_kappa = start_kappa.saturating_add(budget_attempts.saturating_mul(5));
                if next_kappa >= 1024 {
                    let _ = store::delete_item(store::TABLE_PUB_CACHE, "wk_sign_kappa", Some(checkpoint_id));
                    return Err("ML-DSA-65 deterministic signing exhausted attempts".to_string());
                }
                store::put_item(
                    store::TABLE_PUB_CACHE,
                    &store::DbItem {
                        pk: "wk_sign_kappa".to_string(),
                        sk: Some(checkpoint_id.to_string()),
                        attributes_json: format!(r#"{{"kappa":{next_kappa}}}"#),
                    },
                )?;
                Err("KEY_WARMUP_IN_PROGRESS".to_string())
            }
        }
    }
}

pub struct BackendSigningKeyring {
    pub active_kid: String,
    pub keys: Vec<BackendSigningKey>,
}

impl BackendSigningKeyring {
    pub fn load() -> Result<Self, String> {
        let mut keys: Vec<BackendSigningKey> = Vec::new();
        let mut active_kid: Option<String> = None;
        let default_created = "2027-01-01T00:00:00Z".to_string();

        if let Some(raw_ring) = runtime::env_var("BOUNTY_BACKEND_MLDSA65_KEYRING") {
            let val: Value = serde_json::from_str(&raw_ring)
                .map_err(|e| format!("invalid BOUNTY_BACKEND_MLDSA65_KEYRING JSON: {e}"))?;
            let entries: Vec<Value> = if let Some(arr) = val.as_array() {
                arr.clone()
            } else if let Some(obj) = val.as_object() {
                if let Some(ak) = obj.get("active_kid").and_then(Value::as_str) {
                    active_kid = Some(ak.trim().to_string());
                }
                obj.get("keys")
                    .and_then(Value::as_array)
                    .cloned()
                    .ok_or_else(|| {
                        "BOUNTY_BACKEND_MLDSA65_KEYRING object requires `keys` array".to_string()
                    })?
            } else {
                return Err("BOUNTY_BACKEND_MLDSA65_KEYRING must be JSON array or object".into());
            };
            for entry in entries {
                let kid = entry
                    .get("kid")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "ML-DSA-65 keyring entry missing kid".to_string())?
                    .trim()
                    .to_string();
                let sk_hex = entry
                    .get("sk_hex")
                    .or_else(|| entry.get("seed_hex"))
                    .and_then(Value::as_str)
                    .ok_or_else(|| format!("ML-DSA-65 keyring entry `{kid}` missing sk_hex"))?;
                let seed = decode_hex_32(sk_hex, "BOUNTY_BACKEND_MLDSA65_KEYRING")?;
                let status = entry
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("active")
                    .trim()
                    .to_ascii_lowercase();
                let created_at = entry
                    .get("created_at")
                    .and_then(Value::as_str)
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| default_created.clone());
                let retired_at = entry
                    .get("retired_at")
                    .and_then(Value::as_str)
                    .map(|s| s.to_string());
                if status == "active" && active_kid.is_none() {
                    active_kid = Some(kid.clone());
                }
                keys.push(BackendSigningKey::from_seed(
                    kid, status, created_at, retired_at, seed,
                )?);
            }
        }

        if let Some(ak) = runtime::env_var("BOUNTY_BACKEND_MLDSA65_ACTIVE_KID") {
            active_kid = Some(ak.trim().to_string());
        }

        if let Some(sk_hex) = runtime::env_var("BOUNTY_BACKEND_MLDSA65_SK_HEX") {
            let kid = active_kid.clone().unwrap_or_else(|| "sig-v1".to_string());
            let seed = decode_hex_32(&sk_hex, "BOUNTY_BACKEND_MLDSA65_SK_HEX")?;
            active_kid = Some(kid.clone());
            keys.retain(|k| k.kid != kid);
            keys.push(BackendSigningKey::from_seed(
                kid,
                "active".to_string(),
                default_created.clone(),
                None,
                seed,
            )?);
        }

        if let Some(prev_raw) = runtime::env_var("BOUNTY_BACKEND_MLDSA65_PREV_KEYS") {
            let trimmed = prev_raw.trim();
            if trimmed.starts_with('{') {
                let obj: serde_json::Map<String, Value> = serde_json::from_str(trimmed)
                    .map_err(|e| format!("invalid BOUNTY_BACKEND_MLDSA65_PREV_KEYS JSON: {e}"))?;
                for (kid, v) in obj {
                    let hs = v.as_str().ok_or_else(|| {
                        format!("BOUNTY_BACKEND_MLDSA65_PREV_KEYS.{kid} must be hex")
                    })?;
                    let seed = decode_hex_32(hs, "BOUNTY_BACKEND_MLDSA65_PREV_KEYS")?;
                    if !keys.iter().any(|k| k.kid == kid) {
                        keys.push(BackendSigningKey::from_seed(
                            kid,
                            "retired".to_string(),
                            "2026-01-01T00:00:00Z".to_string(),
                            Some(default_created.clone()),
                            seed,
                        )?);
                    }
                }
            } else {
                for pair in trimmed.split(',') {
                    let p = pair.trim();
                    if p.is_empty() {
                        continue;
                    }
                    let (kid, hs) = p.split_once(':').ok_or_else(|| {
                        "BOUNTY_BACKEND_MLDSA65_PREV_KEYS expects kid:hex".to_string()
                    })?;
                    let seed = decode_hex_32(hs, "BOUNTY_BACKEND_MLDSA65_PREV_KEYS")?;
                    if !keys.iter().any(|k| k.kid == kid.trim()) {
                        keys.push(BackendSigningKey::from_seed(
                            kid.trim().to_string(),
                            "retired".to_string(),
                            "2026-01-01T00:00:00Z".to_string(),
                            Some(default_created.clone()),
                            seed,
                        )?);
                    }
                }
            }
        }

        if keys.is_empty() {
            if runtime::env_var("BOUNTY_DEV_EPHEMERAL_KEYS").as_deref() == Some("1") {
                let seed_tag = runtime::env_var("BOUNTY_DEV_EPHEMERAL_SEED")
                    .unwrap_or_else(|| "fort-bounty-dev-ephemeral-v1".to_string());
                let seed = sha3_256(
                    format!("fort:bounty:dev-ephemeral:mldsa65:v1:{seed_tag}").as_bytes(),
                );
                let kid = active_kid.unwrap_or_else(|| "sig-dev-v1".to_string());
                keys.push(BackendSigningKey::from_seed(
                    kid.clone(),
                    "active".to_string(),
                    default_created,
                    None,
                    seed,
                )?);
                return Ok(Self {
                    active_kid: kid,
                    keys,
                });
            }
            return Err(
                "BOUNTY_BACKEND_MLDSA65_SK_HEX (or BOUNTY_BACKEND_MLDSA65_KEYRING) is required; set BOUNTY_DEV_EPHEMERAL_KEYS=1 for local dev/tests only"
                    .into(),
            );
        }

        let resolved_active = match active_kid {
            Some(ak) if keys.iter().any(|k| k.kid == ak) => ak,
            Some(ak) => return Err(format!("active ML-DSA-65 kid `{ak}` not in keyring")),
            None => keys
                .iter()
                .find(|k| k.status == "active")
                .or_else(|| keys.first())
                .map(|k| k.kid.clone())
                .unwrap(),
        };

        for k in &mut keys {
            if k.kid == resolved_active {
                k.status = "active".to_string();
                k.retired_at = None;
            } else {
                k.status = "retired".to_string();
                if k.retired_at.is_none() {
                    k.retired_at = Some(runtime::format_rfc3339_ms(runtime::now_ms()));
                }
            }
        }

        Ok(Self {
            active_kid: resolved_active,
            keys,
        })
    }

    pub fn active_key(&self) -> &BackendSigningKey {
        self.keys
            .iter()
            .find(|k| k.kid == self.active_kid)
            .expect("active ML-DSA-65 key must exist")
    }

    pub fn find_by_kid(&self, kid: &str) -> Option<&BackendSigningKey> {
        self.keys.iter().find(|k| k.kid == kid)
    }

    pub fn sign_domain_json(&self, domain: &str, payload: &Value) -> Result<Value, String> {
        let canonical = serde_json::to_vec(payload).map_err(|e| format!("serialize payload: {e}"))?;
        let mut msg = Vec::with_capacity(domain.len() + canonical.len());
        msg.extend_from_slice(domain.as_bytes());
        msg.extend_from_slice(&canonical);
        let active = self.active_key();
        let sig = active.sign(&msg)?;
        Ok(json!({
            "alg": "ml-dsa-65",
            "kid": active.kid,
            "fingerprint": active.fingerprint,
            "pubkey_hex": hex::encode(&active.pk),
            "domain": domain,
            "payload_sha3_hex": hex::encode(sha3_256(&msg)),
            "signature_hex": hex::encode(sig),
        }))
    }

    pub fn verify_domain_signature(
        &self,
        domain: &str,
        payload: &Value,
        sig_obj: &Value,
    ) -> Result<bool, String> {
        let kid = sig_obj
            .get("kid")
            .and_then(Value::as_str)
            .ok_or_else(|| "signature missing kid".to_string())?;
        let key = self
            .find_by_kid(kid)
            .ok_or_else(|| format!("unknown signing key id `{kid}`"))?;
        let sig_hex = sig_obj
            .get("signature_hex")
            .and_then(Value::as_str)
            .ok_or_else(|| "signature missing signature_hex".to_string())?;
        let sig = hex::decode(sig_hex).map_err(|_| "invalid signature_hex".to_string())?;
        let canonical = serde_json::to_vec(payload).map_err(|e| format!("serialize payload: {e}"))?;
        let mut msg = Vec::with_capacity(domain.len() + canonical.len());
        msg.extend_from_slice(domain.as_bytes());
        msg.extend_from_slice(&canonical);
        Ok(verify_mldsa65(&key.pk, &msg, b"", &sig))
    }
}

fn well_known_keys_cache_id() -> String {
    let mut h = Sha3_256::new();
    h.update(b"fort:bounty:wk-cache:v2:");
    for var in [
        "BOUNTY_RP_ID",
        "BOUNTY_PQ_TRIAGE_KEYRING",
        "BOUNTY_PQ_TRIAGE_ACTIVE_KID",
        "BOUNTY_PQ_TRIAGE_SK_HEX",
        "BOUNTY_PQ_TRIAGE_PREV_KEYS",
        "BOUNTY_BACKEND_MLDSA65_KEYRING",
        "BOUNTY_BACKEND_MLDSA65_ACTIVE_KID",
        "BOUNTY_BACKEND_MLDSA65_SK_HEX",
        "BOUNTY_BACKEND_MLDSA65_PREV_KEYS",
        "BOUNTY_PGP_PUBLIC_KEY_ARMOR",
        "BOUNTY_PGP_FINGERPRINT",
        "BOUNTY_DEV_EPHEMERAL_KEYS",
        "BOUNTY_DEV_EPHEMERAL_SEED",
    ] {
        h.update(var.as_bytes());
        h.update(b"=");
        if let Some(v) = runtime::env_var(var) {
            let vh = sha3_256(v.as_bytes());
            h.update(&vh);
        }
        h.update(b"\n");
    }
    hex::encode(h.finalize())
}

fn load_active_mldsa_seed_only() -> Result<[u8; 32], String> {
    if let Some(sk_hex) = runtime::env_var("BOUNTY_BACKEND_MLDSA65_SK_HEX") {
        return decode_hex_32(&sk_hex, "BOUNTY_BACKEND_MLDSA65_SK_HEX");
    }
    if let Some(raw_ring) = runtime::env_var("BOUNTY_BACKEND_MLDSA65_KEYRING") {
        let val: Value = serde_json::from_str(&raw_ring)
            .map_err(|e| format!("invalid BOUNTY_BACKEND_MLDSA65_KEYRING JSON: {e}"))?;
        let mut active_kid = runtime::env_var("BOUNTY_BACKEND_MLDSA65_ACTIVE_KID")
            .map(|s| s.trim().to_string());
        let entries: Vec<Value> = if let Some(arr) = val.as_array() {
            arr.clone()
        } else if let Some(obj) = val.as_object() {
            if active_kid.is_none() {
                active_kid = obj
                    .get("active_kid")
                    .and_then(Value::as_str)
                    .map(|s| s.trim().to_string());
            }
            obj.get("keys")
                .and_then(Value::as_array)
                .cloned()
                .ok_or_else(|| "BOUNTY_BACKEND_MLDSA65_KEYRING missing keys".to_string())?
        } else {
            return Err("invalid BOUNTY_BACKEND_MLDSA65_KEYRING".into());
        };
        for entry in &entries {
            let kid = entry.get("kid").and_then(Value::as_str).map(str::trim);
            let status = entry
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("active")
                .trim();
            let matches = match (&active_kid, kid) {
                (Some(ak), Some(k)) => ak == k,
                (None, _) => status.eq_ignore_ascii_case("active"),
                _ => false,
            };
            if matches {
                if let Some(hs) = entry
                    .get("sk_hex")
                    .or_else(|| entry.get("seed_hex"))
                    .and_then(Value::as_str)
                {
                    return decode_hex_32(hs, "BOUNTY_BACKEND_MLDSA65_KEYRING");
                }
            }
        }
    }
    if runtime::env_var("BOUNTY_DEV_EPHEMERAL_KEYS").as_deref() == Some("1") {
        let seed_tag = runtime::env_var("BOUNTY_DEV_EPHEMERAL_SEED")
            .unwrap_or_else(|| "fort-bounty-dev-ephemeral-v1".to_string());
        return Ok(sha3_256(
            format!("fort:bounty:dev-ephemeral:mldsa65:v1:{seed_tag}").as_bytes(),
        ));
    }
    Err("BOUNTY_BACKEND_MLDSA65_SK_HEX is required".into())
}

/// Builds the complete ML-DSA-65 signed `/.well-known/bounty-keys` document with unified PQ triage
/// keys (active + retired history), ML-DSA-65 signing keys (active + retired + cross-signed rotation
/// history), and optional PGP public key.
///
/// Caches the signed public document in `solid:db` keyed by the SHA3-256 hash of key-env inputs
/// (zero secret exposure; automatic instant invalidation on any key rotation!).
pub fn build_well_known_bounty_keys() -> Result<Value, String> {
    let cache_id = well_known_keys_cache_id();
    if let Some(cached) = load_well_known_cache(&cache_id) {
        return Ok(cached);
    }

    let sig_sk = &cache_id[..32];
    let cached_sig: Option<[u8; MLDSA65_SIG_LEN]> =
        store::get_item(store::TABLE_PUB_CACHE, "ws", Some(sig_sk), false)
            .ok()
            .flatten()
            .and_then(|it| extract_json_b64_field(&it.attributes_json).map(|s| s.to_string()))
            .and_then(|b64_s| B64.decode(b64_s.trim()).ok())
            .filter(|b| b.len() == MLDSA65_SIG_LEN)
            .map(|b| {
                let mut arr = [0u8; MLDSA65_SIG_LEN];
                arr.copy_from_slice(&b);
                arr
            });

    // Starter-fuel-safe fast path on wasm32: if `wk_mu` is already cached and `ws` (sig) is not,
    // skip loading PQ keyring + building/serializing 5.5 KB JSON and go straight to 1 ML-DSA-65
    // signing step with precomputed `mu` (~8M fuel <= 10M!).
    if cfg!(target_arch = "wasm32") && cached_sig.is_none() {
        if let Ok(Some(mu_it)) =
            store::get_item(store::TABLE_PUB_CACHE, "wk_mu", Some(sig_sk), false)
        {
            if let Some(mu_hex) = extract_json_b64_field(&mu_it.attributes_json)
                .and_then(|b64_s| B64.decode(b64_s.trim()).ok())
                .filter(|b| b.len() == 64)
            {
                let mut mu = [0u8; 64];
                mu.copy_from_slice(&mu_hex);
                let seed = load_active_mldsa_seed_only()?;
                let rho = derive_rho_from_seed(&seed);
                let (a_mat, expanded_now) = load_or_expand_public_a(&rho, true)?;
                if expanded_now {
                    return Err("KEY_WARMUP_IN_PROGRESS".to_string());
                }
                let start_kappa: u16 =
                    store::get_item(store::TABLE_PUB_CACHE, "wk_sign_kappa", Some(sig_sk), false)
                        .ok()
                        .flatten()
                        .and_then(|it| serde_json::from_str::<Value>(&it.attributes_json).ok())
                        .and_then(|v| v.get("kappa").and_then(Value::as_u64))
                        .map(|n| n as u16)
                        .unwrap_or(0);
                let signer = Box::new(
                    FastSigner::from_seed_with_a_for_sign(&seed, &a_mat)
                        .map_err(|e| format!("ML-DSA-65 signer init failed: {e}"))?,
                );
                match signer
                    .sign_bounded_with_mu(&a_mat, &mu, &[0u8; 32], start_kappa, 1)
                    .map_err(|e| format!("ML-DSA-65 deterministic sign error: {e}"))?
                {
                    Some(sig) => {
                        let _ = store::put_item(
                            store::TABLE_PUB_CACHE,
                            &store::DbItem {
                                pk: "ws".to_string(),
                                sk: Some(sig_sk.to_string()),
                                attributes_json: format!(r#"{{"b64":"{}"}}"#, B64.encode(&sig)),
                            },
                        );
                        return Err("KEY_WARMUP_IN_PROGRESS".to_string());
                    }
                    None => {
                        let next_kappa = start_kappa.saturating_add(5);
                        if next_kappa >= 1024 {
                            return Err("ML-DSA-65 deterministic signing exhausted attempts".to_string());
                        }
                        let _ = store::put_item(
                            store::TABLE_PUB_CACHE,
                            &store::DbItem {
                                pk: "wk_sign_kappa".to_string(),
                                sk: Some(sig_sk.to_string()),
                                attributes_json: format!(r#"{{"kappa":{next_kappa}}}"#),
                            },
                        );
                        return Err("KEY_WARMUP_IN_PROGRESS".to_string());
                    }
                }
            }
        }
    }

    let had_pq_cache = !cfg!(target_arch = "wasm32")
        || store::get_item(store::TABLE_PUB_CACHE, "wk_pq_ready", Some(&cache_id), false)
            .ok()
            .flatten()
            .is_some();
    let pq_ring = PqTriageKeyring::load()?;
    if !had_pq_cache {
        store::put_item(
            store::TABLE_PUB_CACHE,
            &store::DbItem {
                pk: "wk_pq_ready".to_string(),
                sk: Some(cache_id),
                attributes_json: r#"{"ready":true}"#.to_string(),
            },
        )?;
        return Err("KEY_WARMUP_IN_PROGRESS".to_string());
    }
    // On wasm32 Starter tier (10M fuel), if ML-DSA pk isn't cached yet, load sig_ring to compute &
    // cache pk + A_hat, then yield 503 so the next call signs with a full 10M fuel budget.
    let had_mldsa_cache = !cfg!(target_arch = "wasm32")
        || store::get_item(store::TABLE_PUB_CACHE, "wk_mldsa_ready", Some(&cache_id), false)
            .ok()
            .flatten()
            .is_some();
    let sig_ring = BackendSigningKeyring::load()?;
    if !had_mldsa_cache {
        store::put_item(
            store::TABLE_PUB_CACHE,
            &store::DbItem {
                pk: "wk_mldsa_ready".to_string(),
                sk: Some(cache_id),
                attributes_json: r#"{"ready":true}"#.to_string(),
            },
        )?;
        return Err("KEY_WARMUP_IN_PROGRESS".to_string());
    }
    let active_pq = pq_ring.active_key();
    let active_sig = sig_ring.active_key();

    let pq_history: Vec<Value> = pq_ring
        .keys
        .iter()
        .map(|k| serde_json::to_value(k.public_key()).unwrap())
        .collect();

    let signing_history: Vec<Value> = sig_ring
        .keys
        .iter()
        .map(|k| {
            json!({
                "kid": k.kid,
                "status": k.status,
                "alg": "ml-dsa-65",
                "pubkey_hex": hex::encode(&k.pk),
                "fingerprint": k.fingerprint,
                "created_at": k.created_at,
                "retired_at": k.retired_at,
            })
        })
        .collect();

    // Cross-signed key rotation attestations linking every retired ML-DSA-65 key -> active key.
    let mut rotation_attestations: Vec<Value> = Vec::new();
    for prev in sig_ring.keys.iter().filter(|k| k.kid != active_sig.kid) {
        let statement = format!(
            "fort:bounty:key-rotation:v1:from={}:{}:to={}:{}",
            prev.kid, prev.fingerprint, active_sig.kid, active_sig.fingerprint
        );
        let att_key = hex::encode(sha3_256(statement.as_bytes()));
        if let Ok(Some(item)) =
            store::get_item(store::TABLE_PUB_CACHE, "wk_rot_att", Some(&att_key), false)
        {
            if let Ok(cached_att) = serde_json::from_str::<Value>(&item.attributes_json) {
                rotation_attestations.push(cached_att);
                continue;
            }
        }
        let prev_sig = if cfg!(target_arch = "wasm32") {
            let ck = format!("rot_prev:{att_key}");
            prev.sign_deterministic_resumable(statement.as_bytes(), &ck, 1)?
        } else {
            prev.sign_deterministic(statement.as_bytes())?
        };
        let active_countersig = if cfg!(target_arch = "wasm32") {
            let ck = format!("rot_act:{att_key}");
            active_sig.sign_deterministic_resumable(statement.as_bytes(), &ck, 1)?
        } else {
            active_sig.sign_deterministic(statement.as_bytes())?
        };
        let att = json!({
            "statement": statement,
            "from_kid": prev.kid,
            "from_fingerprint": prev.fingerprint,
            "to_kid": active_sig.kid,
            "to_fingerprint": active_sig.fingerprint,
            "from_key_signature_hex": hex::encode(prev_sig),
            "to_key_countersignature_hex": hex::encode(active_countersig),
        });
        if let Ok(s) = serde_json::to_string(&att) {
            let _ = store::put_item(
                store::TABLE_PUB_CACHE,
                &store::DbItem {
                    pk: "wk_rot_att".to_string(),
                    sk: Some(att_key),
                    attributes_json: s,
                },
            );
        }
        rotation_attestations.push(att);
    }

    let pgp_section = match (&pq_ring.pgp_public_key_armor, &pq_ring.pgp_fingerprint) {
        (Some(armor), fp) => json!({
            "enabled": true,
            "fingerprint": fp,
            "public_key_armor": armor,
        }),
        (None, _) => json!({
            "enabled": false,
            "fingerprint": null,
            "public_key_armor": null,
        }),
    };

    let body = json!({
        "schema": "fort-bounty-keys-v1",
        "domain": runtime::env_var("BOUNTY_RP_ID").unwrap_or_else(|| "bounty.fortitude.grexie.com".to_string()),
        "unified_across": ["mainnet-4134", "maranaia-4314"],
        "triage_encryption": {
            "active": active_pq.public_key(),
            "keys": pq_history,
            "suite": PQ_ENVELOPE_VERSION,
            "kdf": "HKDF-SHA3-256",
            "aead": "AES-256-GCM",
            "plaintext_uploads_accepted": false,
        },
        "pgp": pgp_section,
        "backend_signing": {
            "active": {
                "kid": active_sig.kid,
                "status": "active",
                "alg": "ml-dsa-65",
                "context": "",
                "pubkey_hex": hex::encode(&active_sig.pk),
                "fingerprint": active_sig.fingerprint,
                "created_at": active_sig.created_at,
            },
            "keys": signing_history,
            "rotation_attestations": rotation_attestations,
        },
    });

    let canonical_body =
        serde_json::to_string(&body).map_err(|e| format!("serialize well-known body: {e}"))?;
    let mut sign_msg = Vec::with_capacity(24 + canonical_body.len());
    sign_msg.extend_from_slice(b"fort:bounty:keys:v1:");
    sign_msg.extend_from_slice(canonical_body.as_bytes());
    let sig = if let Some(s) = cached_sig {
        s
    } else if cfg!(target_arch = "wasm32") {
        // Compute & store public 64-byte FIPS 204 `mu`, then yield so the next request signs
        // directly from `wk_mu` with a clean 10M fuel budget (no PQ keyring / JSON overhead!).
        let mu = FastSigner::compute_mu(&active_sig.pk, &sign_msg, b"")
            .map_err(|e| format!("compute_mu failed: {e}"))?;
        store::put_item(
            store::TABLE_PUB_CACHE,
            &store::DbItem {
                pk: "wk_mu".to_string(),
                sk: Some(sig_sk.to_string()),
                attributes_json: format!(r#"{{"b64":"{}"}}"#, B64.encode(&mu)),
            },
        )?;
        return Err("KEY_WARMUP_IN_PROGRESS".to_string());
    } else {
        let computed = active_sig.sign_deterministic(&sign_msg)?;
        let _ = store::put_item(
            store::TABLE_PUB_CACHE,
            &store::DbItem {
                pk: "ws".to_string(),
                sk: Some(sig_sk.to_string()),
                attributes_json: format!(r#"{{"b64":"{}"}}"#, B64.encode(&computed)),
            },
        );
        computed
    };

    let doc = json!({
        "keys_document": body,
        "canonical_document": canonical_body,
        "signature": {
            "alg": "ml-dsa-65",
            "kid": active_sig.kid,
            "fingerprint": active_sig.fingerprint,
            "domain": "fort:bounty:keys:v1:",
            "pubkey_hex": hex::encode(&active_sig.pk),
            "signature_hex": hex::encode(sig),
        }
    });
    if let Ok(serialized) = serde_json::to_string(&doc) {
        save_well_known_cache(&cache_id, &serialized);
    }
    Ok(doc)
}

/// Independently verifies a `/.well-known/bounty-keys` response (including its top-level ML-DSA-65
/// signature and every cross-signed rotation attestation).
pub fn verify_well_known_bounty_keys(doc: &Value) -> Result<(), String> {
    let canonical = doc
        .get("canonical_document")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing canonical_document".to_string())?;
    let sig_obj = doc
        .get("signature")
        .ok_or_else(|| "missing signature".to_string())?;
    let pk_hex = sig_obj
        .get("pubkey_hex")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing signature.pubkey_hex".to_string())?;
    let sig_hex = sig_obj
        .get("signature_hex")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing signature.signature_hex".to_string())?;
    let pk = hex::decode(pk_hex).map_err(|_| "invalid pubkey_hex".to_string())?;
    let sig = hex::decode(sig_hex).map_err(|_| "invalid signature_hex".to_string())?;

    let mut msg = Vec::with_capacity(20 + canonical.len());
    msg.extend_from_slice(b"fort:bounty:keys:v1:");
    msg.extend_from_slice(canonical.as_bytes());
    if !verify_mldsa65(&pk, &msg, b"", &sig) {
        return Err("invalid top-level ML-DSA-65 signature on /.well-known/bounty-keys".into());
    }

    let parsed_doc: Value = serde_json::from_str(canonical)
        .map_err(|_| "canonical_document is not valid JSON".to_string())?;
    let active_pk_in_doc = parsed_doc
        .pointer("/backend_signing/active/pubkey_hex")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing backend_signing.active.pubkey_hex".to_string())?;
    if !active_pk_in_doc.eq_ignore_ascii_case(pk_hex) {
        return Err("signature pubkey does not match backend_signing.active.pubkey_hex".into());
    }

    // Verify all rotation cross-signatures
    let keys_map: HashMap<String, Vec<u8>> = parsed_doc
        .pointer("/backend_signing/keys")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|k| {
                    let kid = k.get("kid")?.as_str()?.to_string();
                    let p = hex::decode(k.get("pubkey_hex")?.as_str()?).ok()?;
                    Some((kid, p))
                })
                .collect()
        })
        .unwrap_or_default();

    if let Some(rots) = parsed_doc
        .pointer("/backend_signing/rotation_attestations")
        .and_then(Value::as_array)
    {
        for rot in rots {
            let stmt = rot
                .get("statement")
                .and_then(Value::as_str)
                .ok_or_else(|| "rotation missing statement".to_string())?;
            let from_kid = rot
                .get("from_kid")
                .and_then(Value::as_str)
                .ok_or_else(|| "rotation missing from_kid".to_string())?;
            let to_kid = rot
                .get("to_kid")
                .and_then(Value::as_str)
                .ok_or_else(|| "rotation missing to_kid".to_string())?;
            let from_sig = hex::decode(
                rot.get("from_key_signature_hex")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "rotation missing from_key_signature_hex".to_string())?,
            )
            .map_err(|_| "invalid from_key_signature_hex".to_string())?;
            let to_sig = hex::decode(
                rot.get("to_key_countersignature_hex")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "rotation missing to_key_countersignature_hex".to_string())?,
            )
            .map_err(|_| "invalid to_key_countersignature_hex".to_string())?;
            let from_pk = keys_map
                .get(from_kid)
                .ok_or_else(|| format!("rotation references unknown from_kid `{from_kid}`"))?;
            let to_pk = keys_map
                .get(to_kid)
                .ok_or_else(|| format!("rotation references unknown to_kid `{to_kid}`"))?;
            if !verify_mldsa65(from_pk, stmt.as_bytes(), b"", &from_sig) {
                return Err(format!("invalid from_key cross-signature for `{from_kid}`"));
            }
            if !verify_mldsa65(to_pk, stmt.as_bytes(), b"", &to_sig) {
                return Err(format!("invalid to_key countersignature for `{to_kid}`"));
            }
        }
    }

    Ok(())
}

// ============================================================================
// 3. Session / OAuth HMAC Secret Keyring (Zero-Downtime Secret Rotation)
// ============================================================================

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
struct SessionSecretEntry {
    #[zeroize(skip)]
    kid: String,
    secret: [u8; 32],
}

pub struct SessionKeyring {
    active_kid: String,
    keys: HashMap<String, SessionSecretEntry>,
}

impl SessionKeyring {
    pub fn load() -> Result<Self, String> {
        let mut keys: HashMap<String, SessionSecretEntry> = HashMap::new();
        let mut active_kid: Option<String> = None;

        if let Some(raw_ring) = runtime::env_var("BOUNTY_SESSION_SECRET_KEYRING") {
            let val: Value = serde_json::from_str(&raw_ring)
                .map_err(|e| format!("invalid BOUNTY_SESSION_SECRET_KEYRING JSON: {e}"))?;
            if let Some(obj) = val.as_object() {
                if let Some(ak) = obj.get("active_kid").and_then(Value::as_str) {
                    active_kid = Some(ak.trim().to_string());
                }
                let kmap = obj
                    .get("keys")
                    .and_then(Value::as_object)
                    .unwrap_or(obj);
                for (k, v) in kmap {
                    if k == "active_kid" {
                        continue;
                    }
                    if let Some(hs) = v.as_str() {
                        let secret = decode_hex_32(hs, "BOUNTY_SESSION_SECRET_KEYRING")?;
                        keys.insert(
                            k.trim().to_string(),
                            SessionSecretEntry {
                                kid: k.trim().to_string(),
                                secret,
                            },
                        );
                    }
                }
            } else {
                return Err("BOUNTY_SESSION_SECRET_KEYRING must be JSON object".into());
            }
        }

        if let Some(ak) = runtime::env_var("BOUNTY_SESSION_SECRET_ACTIVE_KID") {
            active_kid = Some(ak.trim().to_string());
        }

        if let Some(primary) = runtime::env_var("BOUNTY_SESSION_SECRET") {
            let kid = active_kid.clone().unwrap_or_else(|| "sess-v1".to_string());
            let secret = decode_hex_32(&primary, "BOUNTY_SESSION_SECRET")?;
            active_kid = Some(kid.clone());
            keys.insert(kid.clone(), SessionSecretEntry { kid, secret });
        }

        if let Some(prev) = runtime::env_var("BOUNTY_SESSION_SECRET_PREV_KEYS") {
            let trimmed = prev.trim();
            if trimmed.starts_with('{') {
                let obj: serde_json::Map<String, Value> = serde_json::from_str(trimmed)
                    .map_err(|e| format!("invalid BOUNTY_SESSION_SECRET_PREV_KEYS JSON: {e}"))?;
                for (kid, v) in obj {
                    let hs = v.as_str().ok_or_else(|| {
                        format!("BOUNTY_SESSION_SECRET_PREV_KEYS.{kid} must be hex")
                    })?;
                    let secret = decode_hex_32(hs, "BOUNTY_SESSION_SECRET_PREV_KEYS")?;
                    keys.entry(kid.clone())
                        .or_insert(SessionSecretEntry { kid, secret });
                }
            } else {
                for pair in trimmed.split(',') {
                    let p = pair.trim();
                    if p.is_empty() {
                        continue;
                    }
                    let (kid, hs) = p.split_once(':').ok_or_else(|| {
                        "BOUNTY_SESSION_SECRET_PREV_KEYS expects kid:hex".to_string()
                    })?;
                    let secret = decode_hex_32(hs, "BOUNTY_SESSION_SECRET_PREV_KEYS")?;
                    keys.entry(kid.trim().to_string()).or_insert(SessionSecretEntry {
                        kid: kid.trim().to_string(),
                        secret,
                    });
                }
            }
        }

        if keys.is_empty() {
            if runtime::env_var("BOUNTY_DEV_EPHEMERAL_KEYS").as_deref() == Some("1") {
                let seed_tag = runtime::env_var("BOUNTY_DEV_EPHEMERAL_SEED")
                    .unwrap_or_else(|| "fort-bounty-dev-ephemeral-v1".to_string());
                let secret = sha3_256(
                    format!("fort:bounty:dev-ephemeral:session-hmac:v1:{seed_tag}").as_bytes(),
                );
                let kid = active_kid.unwrap_or_else(|| "sess-dev-v1".to_string());
                keys.insert(
                    kid.clone(),
                    SessionSecretEntry {
                        kid: kid.clone(),
                        secret,
                    },
                );
                return Ok(Self {
                    active_kid: kid,
                    keys,
                });
            }
            return Err(
                "BOUNTY_SESSION_SECRET (or BOUNTY_SESSION_SECRET_KEYRING) is required; set BOUNTY_DEV_EPHEMERAL_KEYS=1 for local dev/tests only"
                    .into(),
            );
        }

        let resolved_active = match active_kid {
            Some(ak) if keys.contains_key(&ak) => ak,
            Some(ak) => return Err(format!("active session secret kid `{ak}` not in keyring")),
            None if keys.len() == 1 => keys.keys().next().cloned().unwrap(),
            None => {
                return Err(
                    "BOUNTY_SESSION_SECRET_ACTIVE_KID required when multiple session secrets exist"
                        .into(),
                )
            }
        };

        Ok(Self {
            active_kid: resolved_active,
            keys,
        })
    }

    pub fn active_kid(&self) -> &str {
        &self.active_kid
    }

    /// Produces a versioned, `kid`-tagged HMAC-SHA256 token: `<kid>.<payload_b64url>.<mac_b64url>`.
    pub fn sign_token(&self, domain: &str, payload: &str) -> Result<String, String> {
        let entry = self
            .keys
            .get(&self.active_kid)
            .ok_or_else(|| "active session key missing".to_string())?;
        let payload_b64 = B64URL.encode(payload.as_bytes());
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&entry.secret).expect("hmac key");
        mac.update(domain.as_bytes());
        mac.update(b":");
        mac.update(entry.kid.as_bytes());
        mac.update(b":");
        mac.update(payload_b64.as_bytes());
        let tag = mac.finalize().into_bytes();
        Ok(format!("{}.{}.{}", entry.kid, payload_b64, B64URL.encode(tag)))
    }

    /// Verifies a `kid`-tagged token against active or previous session secrets (constant-time).
    pub fn verify_token(&self, domain: &str, token: &str) -> Result<(String, String), String> {
        let mut parts = token.split('.');
        let (Some(kid), Some(payload_b64), Some(tag_b64), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err("malformed session token".into());
        };
        let entry = self
            .keys
            .get(kid)
            .ok_or_else(|| "unknown session token key id".to_string())?;
        let provided_tag = B64URL
            .decode(tag_b64)
            .map_err(|_| "invalid token MAC encoding".to_string())?;
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&entry.secret).expect("hmac key");
        mac.update(domain.as_bytes());
        mac.update(b":");
        mac.update(kid.as_bytes());
        mac.update(b":");
        mac.update(payload_b64.as_bytes());
        let expected_tag = mac.finalize().into_bytes();
        if provided_tag.len() != expected_tag.len()
            || provided_tag.ct_eq(expected_tag.as_slice()).unwrap_u8() != 1
        {
            return Err("invalid session token signature".into());
        }
        let payload_bytes = B64URL
            .decode(payload_b64)
            .map_err(|_| "invalid token payload encoding".to_string())?;
        let payload = String::from_utf8(payload_bytes)
            .map_err(|_| "token payload is not UTF-8".to_string())?;
        Ok((kid.to_string(), payload))
    }

    /// Deterministic keyed hash for token storage lookups (never stores raw bearer tokens).
    pub fn hash_opaque_token(token: &str) -> String {
        let mut h = Sha3_256::new();
        h.update(b"fort:bounty:opaque-token-id:v1:");
        h.update(token.as_bytes());
        hex::encode(h.finalize())
    }
}
