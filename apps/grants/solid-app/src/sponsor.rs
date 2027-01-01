//! Fortitude Grants DAO — Layer 1 `FIP-103` Paymaster (`POST /api/sponsor/sign`, `GET /api/sponsor/status`).
//!
//! Security model:
//! - Holds ONLY a dedicated write-only Solid Hosted secret env var `FORT_GRANTS_SPONSOR_SEED`
//!   (32-byte ML-DSA-65 seed) strictly used to co-sign `FeeSponsorAuth` tickets for the
//!   `FortitudeGrantsDAO` contract. Never sees user private keys, spend keys, or viewing keys.
//! - Strictly pins `target_scope == Some(dao_contract)`, `deploy_salt == None`, `fee == 0`,
//!   `gas_limit <= max_gas_limit`, non-zero `caller_tag`, and an explicit allowlist of
//!   `FortitudeGrantsDAO` FIP-4 method selectors (NEVER `0x00000000` `init`).
//! - Enforces per-IP hourly rate limits in `solid:db` and generates collision-free 52-bit
//!   JS-safe `sponsor_nonce` values across stateless auto-scaling Solid Hosted replicas.

use crate::comments;
use crate::db;
use crate::http_client;
use crate::mldsa65_fast::{
    derive_rho_from_seed, verify_mldsa65, FastSigner, PublicAMatrix, PK_LEN, SIG_LEN,
};
use crate::tag40;
use bech32::{Bech32m, Hrp};
use serde_json::{json, Value};
use sha3::{Digest, Sha3_256};
use wasi::clocks::wall_clock;
use wasi::random::random as wasi_random;
use zeroize::{Zeroize, Zeroizing};

pub const DEFAULT_DAO_CONTRACT_4314: &str =
    "fort1y58r73t770q4scmjg5mr68p0gdes5qm9xvm8nwxk8cdfu7a6w4eq7a4f3h";
pub const DEFAULT_DAO_CONTRACT_4134: &str =
    "fort1sngsy2vfvywy290mjtsdcps6nmatn96hjk8rasw3lj8gfw75vngsxdwlcg";

const FORT_SIG_CONTEXT: &[u8] = b"fort:sig:v1";
const FORT_MSG_DOMAIN_SEP: &[u8] = b"fort:msg:v1:";
const ADDR_DOMAIN_SEP: &[u8] = b"fort:addr:v1:";
/// `[DAO-002]` Canonical `FIP-103` sponsor ID derivation domain matching `fort_crypto::DOMAIN_FIP103_SPONSOR_ID`.
const DOMAIN_FIP103_SPONSOR_ID: &[u8] = b"fort:fip103:sponsor-id:v1:";
/// `[PQ-004]` Protocol V17 canonical encrypted-notes outer & inner digest domains (absorbing `kem_alg`).
const ENC_NOTES_HASH_DOMAIN_V2: &[u8] = b"fort:enc-notes:v2:";
const ENC_NOTE_SINGLE_DOMAIN_V3: &[u8] = b"fort:enc-note:v3:";
const KEM_ALG_ML_KEM_1024: u8 = 0x02;
const SPONSOR_PROFILE_DOMAIN: &[u8] = b"fort:grants:sponsor:v1:";
const SPONSOR_CALLER_AUTH_DOMAIN: &[u8] = b"fort:grants:sponsor-auth:v1:";
const TABLE_SPONSOR: &str = "grants_sponsor";
const DEFAULT_MAX_GAS_LIMIT: u64 = 2_000_000;
const MIN_GAS_LIMIT: u64 = 150_000;
const DEFAULT_MAX_FEE_PER_TX: u128 = 50_000_000_000_000_000; // 0.05 FORT ceiling
const DEFAULT_MAX_GAS_PRICE: u128 = 1_000_000_000;
const DEFAULT_IP_LIMIT_PER_HOUR: u64 = 30;
const DEFAULT_TAG_LIMIT_PER_HOUR: u64 = 20;
const SPONSOR_AUTH_TOKEN_TTL_MS: u64 = 5 * 60 * 1000; // 5 minutes
const CALLER_AUTH_MAX_SKEW_MS: u64 = 5 * 60 * 1000; // 5 minutes
/// `[PQ-005]` Solid Hosted Starter tier fuel budget (`10,000,000` instructions per request):
/// `ExpandA (~2.4M) + keygen (~2.4M) + 2 attempts (~3.8M) + HTTP/JSON/DB (~1.2M) = ~9.8M <= 10M`.
/// Operators on higher fuel tiers may raise `FORT_GRANTS_SPONSOR_MAX_SIGN_ATTEMPTS` up to `48`.
const STARTER_FUEL_BUDGET: u64 = 10_000_000;
const SIGN_SETUP_EST_FUEL: u64 = 4_800_000;
const SIGN_ATTEMPT_EST_FUEL: u64 = 1_900_000;
const SIGN_RESERVE_FUEL: u64 = 1_200_000;
const DEFAULT_STARTER_SIGN_ATTEMPTS: u16 =
    ((STARTER_FUEL_BUDGET - SIGN_SETUP_EST_FUEL - SIGN_RESERVE_FUEL) / SIGN_ATTEMPT_EST_FUEL)
        as u16;
const MAX_CONFIGURABLE_SIGN_ATTEMPTS: u16 = 48;
const EXPIRY_LEAD_BLOCKS: u64 = 40;
const SIMPLE_CALL_FUEL: u64 = 100_000;
const FIXED_CALL_BASE: u128 = 100_000_000_000;

/// `[DAO-001]` `[DAO-006]` Strict hardened v0.9.5 user/public/DAO allowlist of `FortitudeGrantsDAO`
/// write method signatures. Dropped v0.9.4 unbounded immediate selectors, privileged/bootstrap
/// scheduling methods (with 4-field disclosure), legacy `tag32` selectors, `fundPool`, and `init`
/// (`0x00000000`) are NEVER gas-sponsored.
const ALLOWED_DAO_SIGNATURES: &[&str] = &[
    "registerParticipant(string,string,bytes32,bytes32,bytes,u32,bytes32,bytes)",
    "linkDisplayAddress(bytes32,bytes,bytes)",
    "linkAlias(bytes32,bytes,bytes)",
    "updateReceivingAddress(bytes32,bytes,u32,bytes32,bytes)",
    "syncDecayedReputation(tag40)",
    "refreshMyActivity()",
    "proposeGovAction(u8,tag40,u16,u64,u16)",
    "proposeBountyTopUp(u8,uint128,u8)",
    "govUpdateReputation(u64)",
    "submitProposal(u8,string,string,bytes32,uint128,u16,u64,u64,u8,bytes32,uint128,uint128)",
    "submitProposalWithSplit(u8,string,string,bytes32,uint128,u16,u64,u64,u8,bytes32,uint128,uint128,address,u16,bytes)",
    "castVote(u64,u8)",
    "advanceProposalSnapshot(u64,u64)",
    "advanceProposalTally(u64,u64)",
    "queueProposal(u64)",
    "vetoProposal(u64)",
    "finalizeAndAward(u64)",
    "expireProposal(u64)",
    "approveMilestone(u64)",
    "advanceMilestoneSnapshot(u64,u64)",
    "challengeMilestone(u64)",
    "finalizeMilestone(u64)",
    "claimChallengeBondRefund(u64,u8,bytes)",
    "claimGrantVested(u64,uint128,bytes)",
    "reclaimExpiredGrant(u64)",
    "voteRevokeGrant(u64,bool)",
    "bridgePool4ToL1(bytes32,bytes32,bytes,bytes)",
    "reclaimExpiredSponsorship(bytes32)",
    "recoveryCancelBootstrapAction(u64,string,bytes,bytes)",
    "advanceBootstrapSnapshot(u64,u64)",
    "executeBootstrapAction(u64)",
    "cancelBootstrapAction(u64)",
    "authorityVetoBootstrapAction(u64,string)",
    "expireBootstrapAction(u64)",
    "publicVetoBootstrapAction(u64)",
    "authorityVetoProposal(u64,string)",
];

fn sha3_256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(data);
    h.finalize().into()
}

fn is_allowed_dao_selector(sel: [u8; 4]) -> bool {
    if sel == [0u8; 4] {
        return false;
    }
    for sig in ALLOWED_DAO_SIGNATURES {
        let d = sha3_256(sig.as_bytes());
        if d[0..4] == sel {
            return true;
        }
    }
    false
}

fn fixed_call_fee(fuel_limit: u64) -> u128 {
    let eff = u128::from(fuel_limit.max(SIMPLE_CALL_FUEL));
    FIXED_CALL_BASE
        .saturating_mul(eff)
        .div_ceil(u128::from(SIMPLE_CALL_FUEL))
}

pub(crate) fn decode_fort_address(addr: &str) -> Result<[u8; 32], String> {
    let trimmed = addr.trim();
    if trimmed.to_ascii_lowercase().starts_with("fort1") {
        let (hrp, bytes) = bech32::decode(trimmed).map_err(|e| format!("invalid fort1 address: {e}"))?;
        if hrp != Hrp::parse_unchecked("fort") {
            return Err("unexpected address HRP".into());
        }
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| "fort1 address payload must be 32 bytes".to_string())?;
        return Ok(arr);
    }
    let clean = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if clean.len() != 64 {
        return Err("expected fort1... or 64-char hex address".into());
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(clean, &mut out).map_err(|e| format!("invalid hex address: {e}"))?;
    Ok(out)
}

fn encode_fort_address(bytes: &[u8; 32]) -> String {
    bech32::encode::<Bech32m>(Hrp::parse_unchecked("fort"), bytes).unwrap_or_default()
}

pub fn configured_dao_contract(chain_id: u64) -> Option<String> {
    let from_env = if chain_id == 4134 {
        crate::env_contract("FORT_GRANTS_CONTRACT_4134", "DAO_CONTRACT_4134")
    } else if chain_id == 4314 {
        crate::env_contract("FORT_GRANTS_CONTRACT_4314", "DAO_CONTRACT_4314")
    } else {
        return None;
    };
    if !from_env.is_empty() {
        return Some(from_env);
    }
    match chain_id {
        4314 => Some(DEFAULT_DAO_CONTRACT_4314.to_string()),
        4134 => Some(DEFAULT_DAO_CONTRACT_4134.to_string()),
        _ => None,
    }
}

fn load_sponsor_seed() -> Result<Zeroizing<[u8; 32]>, String> {
    let raw = std::env::var("FORT_GRANTS_SPONSOR_SEED")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "FORT_GRANTS_SPONSOR_SEED not configured".to_string())?;
    let clean = raw
        .strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))
        .unwrap_or(&raw);
    if clean.len() != 64 {
        return Err("FORT_GRANTS_SPONSOR_SEED must be 64 hex chars".into());
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(clean, &mut *seed)
        .map_err(|_| "FORT_GRANTS_SPONSOR_SEED invalid hex".to_string())?;
    if seed.iter().all(|&b| b == 0) {
        return Err("FORT_GRANTS_SPONSOR_SEED cannot be all-zero".into());
    }
    Ok(seed)
}

fn push_u8_json_array(out: &mut Vec<u8>, bytes: &[u8]) {
    out.push(b'[');
    for (i, &b) in bytes.iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        if b >= 100 {
            out.push(b'0' + b / 100);
            out.push(b'0' + (b / 10) % 10);
            out.push(b'0' + b % 10);
        } else if b >= 10 {
            out.push(b'0' + b / 10);
            out.push(b'0' + b % 10);
        } else {
            out.push(b'0' + b);
        }
    }
    out.push(b']');
}

fn render_signed_ticket_json(
    sponsor_id: &[u8; 32],
    profile: &[u8; 32],
    chain_id: u64,
    height: u64,
    expiry_height: u64,
    sponsor_nonce: u64,
    desired_cap: u128,
    target_scope: &str,
    pubkey: &[u8],
    sig: &[u8],
) -> Vec<u8> {
    let sponsor_id_hex = hex::encode(sponsor_id);
    let mut out = Vec::with_capacity(24_000);
    out.extend_from_slice(
        format!(
            "{{\"ok\":true,\"sponsor_id\":\"{sponsor_id_hex}\",\"chain_id\":{chain_id},\"height\":{height},\"expiry_height\":{expiry_height},\"max_sponsored_fee\":\"{desired_cap}\",\"fee_sponsor\":{{\"sponsor_id\":"
        )
        .as_bytes(),
    );
    push_u8_json_array(&mut out, sponsor_id);
    out.extend_from_slice(b",\"profile\":");
    push_u8_json_array(&mut out, profile);
    out.extend_from_slice(
        format!(
            ",\"sponsor_nonce\":{sponsor_nonce},\"max_sponsored_fee\":\"{desired_cap}\",\"expiry_height\":{expiry_height},\"target_scope\":\"{target_scope}\",\"sig_alg\":\"MlDsa65\",\"sponsor_pubkey\":"
        )
        .as_bytes(),
    );
    push_u8_json_array(&mut out, pubkey);
    out.extend_from_slice(b",\"sponsor_signature\":");
    push_u8_json_array(&mut out, sig);
    out.extend_from_slice(b"}}");
    out
}

/// `[DAO-002]` Derives canonical `FIP-103` `sponsor_id = SHA3-256("fort:fip103:sponsor-id:v1:" || pk)`
/// matching `fort_crypto::derive_fip103_sponsor_id` and `FortitudeGrantsDAO::bridgePool4ToL1`.
fn derive_sponsor_id_from_pk(pubkey: &[u8]) -> Result<[u8; 32], String> {
    if pubkey.len() != PK_LEN {
        return Err(format!(
            "FIP-103 sponsor pubkey must be {PK_LEN} bytes (ML-DSA-65), got {}",
            pubkey.len()
        ));
    }
    let mut id_buf = Vec::with_capacity(DOMAIN_FIP103_SPONSOR_ID.len() + pubkey.len());
    id_buf.extend_from_slice(DOMAIN_FIP103_SPONSOR_ID);
    id_buf.extend_from_slice(pubkey);
    Ok(sha3_256(&id_buf))
}

fn parse_configured_sponsor_id(raw_opt: Option<&str>) -> Result<Option<[u8; 32]>, String> {
    let Some(raw) = raw_opt.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let clean = raw
        .strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))
        .unwrap_or(raw);
    if clean.len() != 64 {
        return Err("FORT_GRANTS_SPONSOR_ID must be 64 hex chars".into());
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(clean, &mut out)
        .map_err(|_| "FORT_GRANTS_SPONSOR_ID invalid hex".to_string())?;
    if out.iter().all(|&b| b == 0) {
        return Err("FORT_GRANTS_SPONSOR_ID cannot be all-zero".into());
    }
    Ok(Some(out))
}

fn load_configured_sponsor_id() -> Result<Option<[u8; 32]>, String> {
    let raw = std::env::var("FORT_GRANTS_SPONSOR_ID").ok();
    parse_configured_sponsor_id(raw.as_deref())
}

/// `[DAO-002]` Verifies that any configured `FORT_GRANTS_SPONSOR_ID` matches the canonical
/// `FIP-103` sponsor ID derived from `FORT_GRANTS_SPONSOR_SEED`'s ML-DSA-65 public key.
/// Fails closed on any mismatch so status reporting and signing never diverge.
fn verify_configured_sponsor_id(
    derived_id: &[u8; 32],
    configured: Option<[u8; 32]>,
) -> Result<[u8; 32], String> {
    if let Some(cfg) = configured {
        if cfg != *derived_id {
            return Err(format!(
                "FORT_GRANTS_SPONSOR_ID ({}) does not match canonical FIP-103 sponsor_id derived from FORT_GRANTS_SPONSOR_SEED ({})",
                hex::encode(cfg),
                hex::encode(derived_id)
            ));
        }
    }
    Ok(*derived_id)
}

fn init_verified_signer_with_override(
    seed: &[u8; 32],
    configured_override: Option<[u8; 32]>,
) -> Result<(PublicAMatrix, FastSigner, [u8; 32]), String> {
    let rho = derive_rho_from_seed(seed);
    let a_mat = PublicAMatrix::expand(&rho);
    let signer = FastSigner::from_seed_with_a(seed, &a_mat).map_err(|e| e.to_string())?;
    let derived = derive_sponsor_id_from_pk(&signer.pk)?;
    let sponsor_id = verify_configured_sponsor_id(&derived, configured_override)?;
    Ok((a_mat, signer, sponsor_id))
}

fn init_verified_signer() -> Result<(PublicAMatrix, FastSigner, [u8; 32]), String> {
    let seed = load_sponsor_seed()?;
    let configured = load_configured_sponsor_id()?;
    init_verified_signer_with_override(&seed, configured)
}

fn max_sign_attempts_cfg() -> u16 {
    std::env::var("FORT_GRANTS_SPONSOR_MAX_SIGN_ATTEMPTS")
        .ok()
        .and_then(|s| s.trim().parse::<u16>().ok())
        .filter(|&v| (1..=MAX_CONFIGURABLE_SIGN_ATTEMPTS).contains(&v))
        .unwrap_or(DEFAULT_STARTER_SIGN_ATTEMPTS)
}

fn tag_limit_per_hour_cfg() -> u64 {
    std::env::var("FORT_GRANTS_SPONSOR_TAG_LIMIT_PER_HOUR")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(DEFAULT_TAG_LIMIT_PER_HOUR)
}

fn max_gas_limit_cfg() -> u64 {
    std::env::var("FORT_GRANTS_SPONSOR_MAX_GAS")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|&v| (MIN_GAS_LIMIT..=5_000_000).contains(&v))
        .unwrap_or(DEFAULT_MAX_GAS_LIMIT)
}

fn max_fee_per_tx_cfg() -> u128 {
    std::env::var("FORT_GRANTS_SPONSOR_MAX_FEE")
        .ok()
        .and_then(|s| s.trim().parse::<u128>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(DEFAULT_MAX_FEE_PER_TX)
}

fn max_gas_price_cfg() -> u128 {
    std::env::var("FORT_GRANTS_SPONSOR_MAX_GAS_PRICE")
        .ok()
        .and_then(|s| s.trim().parse::<u128>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(DEFAULT_MAX_GAS_PRICE)
}

fn ip_limit_per_hour_cfg() -> u64 {
    std::env::var("FORT_GRANTS_SPONSOR_IP_LIMIT_PER_HOUR")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(DEFAULT_IP_LIMIT_PER_HOUR)
}

fn parse_bytes_field(val: &Value, label: &str) -> Result<Vec<u8>, String> {
    if let Some(s) = val.as_str() {
        let clean = s
            .trim()
            .strip_prefix("0x")
            .or_else(|| s.trim().strip_prefix("0X"))
            .unwrap_or(s.trim());
        return hex::decode(clean).map_err(|e| format!("invalid hex for {label}: {e}"));
    }
    if let Some(arr) = val.as_array() {
        let mut out = Vec::with_capacity(arr.len());
        for (i, item) in arr.iter().enumerate() {
            let n = item
                .as_u64()
                .ok_or_else(|| format!("{label}[{i}] must be byte"))?;
            if n > 255 {
                return Err(format!("{label}[{i}] out of byte range"));
            }
            out.push(n as u8);
        }
        return Ok(out);
    }
    Err(format!("missing or invalid byte field {label}"))
}

fn parse_bytes32_field(val: &Value, label: &str) -> Result<[u8; 32], String> {
    let raw = parse_bytes_field(val, label)?;
    raw.try_into()
        .map_err(|_| format!("{label} must be exactly 32 bytes"))
}

fn parse_u128_field(val: &Value, label: &str) -> Result<u128, String> {
    if let Some(n) = val.as_u64() {
        return Ok(u128::from(n));
    }
    if let Some(s) = val.as_str() {
        let t = s.trim();
        if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
            return u128::from_str_radix(h, 16)
                .map_err(|_| format!("invalid hex u128 for {label}"));
        }
        return t
            .parse::<u128>()
            .map_err(|_| format!("invalid decimal u128 for {label}"));
    }
    // serde_json arbitrary integer fallback via string representation
    let rendered = val.to_string();
    rendered
        .parse::<u128>()
        .map_err(|_| format!("invalid u128 for {label}"))
}

fn parse_u64_field(val: &Value, label: &str) -> Result<u64, String> {
    if let Some(n) = val.as_u64() {
        return Ok(n);
    }
    if let Some(s) = val.as_str() {
        return s
            .trim()
            .parse::<u64>()
            .map_err(|_| format!("invalid u64 for {label}"));
    }
    Err(format!("invalid u64 for {label}"))
}

fn encode_state_keys(buf: &mut Vec<u8>, keys: &[Value], label: &str) -> Result<(), String> {
    buf.extend_from_slice(&(keys.len() as u32).to_le_bytes());
    for (i, item) in keys.iter().enumerate() {
        let c_str = item
            .get("contract")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("{label}[{i}].contract missing"))?;
        let c_bytes = decode_fort_address(c_str)?;
        let k_bytes = parse_bytes_field(
            item.get("key")
                .ok_or_else(|| format!("{label}[{i}].key missing"))?,
            "state_key",
        )?;
        buf.extend_from_slice(&c_bytes);
        buf.extend_from_slice(&(k_bytes.len() as u32).to_le_bytes());
        buf.extend_from_slice(&k_bytes);
    }
    Ok(())
}

fn parse_note_kem_alg(val: Option<&Value>, idx: usize) -> Result<u8, String> {
    match val {
        None | Some(Value::Null) => Ok(KEM_ALG_ML_KEM_1024),
        Some(v) => {
            if let Some(n) = v.as_u64() {
                if n <= 255 {
                    return Ok(n as u8);
                }
                return Err(format!("encrypted_notes[{idx}].kem_alg out of byte range"));
            }
            if let Some(s) = v.as_str() {
                let t = s.trim();
                if t.eq_ignore_ascii_case("mlkem1024") || t.eq_ignore_ascii_case("ml_kem_1024") {
                    return Ok(0x02);
                }
                if t.eq_ignore_ascii_case("mlkem768") || t.eq_ignore_ascii_case("ml_kem_768") {
                    return Ok(0x01);
                }
                if let Some(hex_s) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
                    return u8::from_str_radix(hex_s, 16)
                        .map_err(|_| format!("invalid hex encrypted_notes[{idx}].kem_alg"));
                }
                return t
                    .parse::<u8>()
                    .map_err(|_| format!("invalid encrypted_notes[{idx}].kem_alg"));
            }
            Err(format!("invalid encrypted_notes[{idx}].kem_alg"))
        }
    }
}

/// `[PQ-004]` Protocol V17 canonical `encrypted_notes_hash` matching
/// `fort_crypto::hash_encrypted_notes_for_protocol(notes, 17)`:
/// - Outer domain: `b"fort:enc-notes:v2:" || len_u32_le || canonical_hash_v2(note_0) || ...`
/// - Inner domain: `b"fort:enc-note:v3:" || kem_alg(1B) || len(kem_ct) || kem_ct || etag(4B) || len(ct) || ct || mac(32B)`
fn hash_encrypted_notes_v17(notes: &[Value]) -> Result<[u8; 32], String> {
    let mut outer = Vec::with_capacity(ENC_NOTES_HASH_DOMAIN_V2.len() + 4 + notes.len() * 32);
    outer.extend_from_slice(ENC_NOTES_HASH_DOMAIN_V2);
    outer.extend_from_slice(&(notes.len() as u32).to_le_bytes());
    for (i, n) in notes.iter().enumerate() {
        let kem_alg = parse_note_kem_alg(n.get("kem_alg"), i)?;
        let kem_ct = parse_bytes_field(
            n.get("kem_ciphertext")
                .ok_or_else(|| format!("encrypted_notes[{i}].kem_ciphertext missing"))?,
            "kem_ciphertext",
        )?;
        let etag = parse_bytes_field(
            n.get("ephemeral_tag")
                .ok_or_else(|| format!("encrypted_notes[{i}].ephemeral_tag missing"))?,
            "ephemeral_tag",
        )?;
        if etag.len() != 4 {
            return Err(format!("encrypted_notes[{i}].ephemeral_tag must be 4 bytes"));
        }
        let ct = parse_bytes_field(
            n.get("ciphertext")
                .ok_or_else(|| format!("encrypted_notes[{i}].ciphertext missing"))?,
            "ciphertext",
        )?;
        let mac = parse_bytes32_field(
            n.get("mac")
                .ok_or_else(|| format!("encrypted_notes[{i}].mac missing"))?,
            "mac",
        )?;
        let mut inner = Vec::with_capacity(
            ENC_NOTE_SINGLE_DOMAIN_V3.len() + 1 + 4 + kem_ct.len() + 4 + 4 + ct.len() + 32,
        );
        inner.extend_from_slice(ENC_NOTE_SINGLE_DOMAIN_V3);
        inner.push(kem_alg);
        inner.extend_from_slice(&(kem_ct.len() as u32).to_le_bytes());
        inner.extend_from_slice(&kem_ct);
        inner.extend_from_slice(&etag);
        inner.extend_from_slice(&(ct.len() as u32).to_le_bytes());
        inner.extend_from_slice(&ct);
        inner.extend_from_slice(&mac);
        outer.extend_from_slice(&sha3_256(&inner));
    }
    Ok(sha3_256(&outer))
}

#[allow(clippy::too_many_arguments)]
fn compute_unsigned_sponsored_body_digest_v17(
    chain_id: u64,
    gas_limit: u64,
    gas_price: u128,
    read_set: &[Value],
    write_set: &[Value],
    anchor_root: &[u8; 32],
    nullifiers: &[[u8; 32]],
    output_commitments: &[[u8; 32]],
    enc_notes_arr: &[Value],
    attached_value_commitment: &[u8; 32],
    disclosed_value: Option<u128>,
    has_mode_b_deposit: bool,
    fee: u128,
    caller_tag: &[u8; 32],
    target_bytes: &[u8; 32],
    payload: &[u8],
) -> Result<[u8; 32], String> {
    let enc_notes_hash = hash_encrypted_notes_v17(enc_notes_arr)?;
    let mut acl_buf = Vec::with_capacity(64 + (read_set.len() + write_set.len()) * 40);
    acl_buf.extend_from_slice(b"fort:tx:acl:v1:");
    encode_state_keys(&mut acl_buf, read_set, "read_set")?;
    encode_state_keys(&mut acl_buf, write_set, "write_set")?;
    let acl_hash = sha3_256(&acl_buf);

    let mut unsigned_buf = Vec::with_capacity(320 + payload.len());
    unsigned_buf.extend_from_slice(b"fort:fip103:sponsor:body:v5:");
    unsigned_buf.extend_from_slice(&chain_id.to_le_bytes());
    unsigned_buf.extend_from_slice(&gas_limit.to_le_bytes());
    unsigned_buf.extend_from_slice(&gas_price.to_le_bytes());
    unsigned_buf.extend_from_slice(&acl_hash);
    unsigned_buf.push(1);
    unsigned_buf.extend_from_slice(anchor_root);
    unsigned_buf.extend_from_slice(&(nullifiers.len() as u32).to_le_bytes());
    for nf in nullifiers {
        unsigned_buf.extend_from_slice(nf);
    }
    unsigned_buf.extend_from_slice(&(output_commitments.len() as u32).to_le_bytes());
    for cm in output_commitments {
        unsigned_buf.extend_from_slice(cm);
    }
    unsigned_buf.extend_from_slice(&enc_notes_hash);
    unsigned_buf.extend_from_slice(attached_value_commitment);
    match disclosed_value {
        Some(v) => {
            unsigned_buf.push(1);
            unsigned_buf.extend_from_slice(&v.to_le_bytes());
        }
        None => unsigned_buf.push(0),
    }
    // Unconditional 1-byte discriminant (`ZK-006`, `PQ-004`): NEVER omit `0u8`!
    unsigned_buf.push(u8::from(has_mode_b_deposit));
    unsigned_buf.extend_from_slice(&fee.to_le_bytes());
    unsigned_buf.extend_from_slice(caller_tag);
    unsigned_buf.push(1);
    unsigned_buf.extend_from_slice(target_bytes);
    unsigned_buf.push(0); // deploy_salt == None
    unsigned_buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    unsigned_buf.extend_from_slice(payload);
    Ok(sha3_256(&unsigned_buf))
}

fn rpc_post_json(chain_id: u64, subpath: &str, payload: &Value) -> Result<Value, String> {
    let api_key = std::env::var("FORT_RPC_API_KEY")
        .ok()
        .filter(|s| !s.is_empty());
    let body_bytes = serde_json::to_vec(payload).map_err(|e| e.to_string())?;
    let upstreams = crate::rpc_upstreams_for_chain(chain_id);
    let mut last_err = "upstream Fortitude RPC unavailable".to_string();
    for base in &upstreams {
        let url = format!("{base}{subpath}");
        let mut hdrs: Vec<(&str, &str)> = vec![
            ("accept", "application/json"),
            ("content-type", "application/json"),
        ];
        if let Some(ref key) = api_key {
            hdrs.push(("x-api-key", key.as_str()));
        }
        match http_client::send_request("POST", &url, &hdrs, Some(&body_bytes), 262_144) {
            Ok((200, bytes)) => {
                return serde_json::from_slice::<Value>(&bytes)
                    .map_err(|e| format!("invalid JSON from {subpath}: {e}"));
            }
            Ok((st, _)) => {
                last_err = format!("RPC POST {subpath} returned HTTP {st}");
            }
            Err(e) => {
                last_err = e;
            }
        }
    }
    Err(last_err)
}

#[derive(Debug, Clone, Copy)]
struct DaoSponsoredGrant {
    active: bool,
    proposal_id: u64,
    approved_allocation: u128,
    spent_amount: u128,
    max_fee_per_tx: u128,
    max_spend_per_epoch: u128,
    expires_at: u64,
}

fn fetch_dao_sponsored_grant(
    chain_id: u64,
    dao_contract: &str,
    dao_bytes: &[u8; 32],
) -> Result<DaoSponsoredGrant, String> {
    let sel = sha3_256(b"getSponsoredContract(bytes32)");
    let mut data = Vec::with_capacity(36);
    data.extend_from_slice(&sel[0..4]);
    data.extend_from_slice(dao_bytes);
    let resp = rpc_post_json(
        chain_id,
        "/call",
        &json!({
            "to": dao_contract,
            "data": format!("0x{}", hex::encode(&data)),
            "gas_limit": 500_000
        }),
    )?;
    let out_val = resp
        .get("output_hex")
        .or_else(|| resp.get("output"))
        .ok_or_else(|| "getSponsoredContract returned no output".to_string())?;
    let out = parse_bytes_field(out_val, "getSponsoredContract output")?;
    if out.len() < 81 {
        return Err(format!("truncated getSponsoredContract output ({} bytes)", out.len()));
    }
    Ok(DaoSponsoredGrant {
        active: out[0] != 0,
        proposal_id: u64::from_le_bytes(out[1..9].try_into().unwrap()),
        approved_allocation: u128::from_le_bytes(out[9..25].try_into().unwrap()),
        spent_amount: u128::from_le_bytes(out[25..41].try_into().unwrap()),
        max_fee_per_tx: u128::from_le_bytes(out[41..57].try_into().unwrap()),
        max_spend_per_epoch: u128::from_le_bytes(out[57..73].try_into().unwrap()),
        expires_at: u64::from_le_bytes(out[73..81].try_into().unwrap()),
    })
}

fn rpc_get_json(chain_id: u64, subpath: &str) -> Result<Value, String> {
    let api_key = std::env::var("FORT_RPC_API_KEY")
        .ok()
        .filter(|s| !s.is_empty());
    let upstreams = crate::rpc_upstreams_for_chain(chain_id);
    let mut last_err = "upstream Fortitude RPC unavailable".to_string();
    for base in &upstreams {
        let url = format!("{base}{subpath}");
        let mut hdrs: Vec<(&str, &str)> = vec![("accept", "application/json")];
        if let Some(ref key) = api_key {
            hdrs.push(("x-api-key", key.as_str()));
        }
        match http_client::send_request("GET", &url, &hdrs, None, 262_144) {
            Ok((200, bytes)) => {
                return serde_json::from_slice::<Value>(&bytes)
                    .map_err(|e| format!("invalid JSON from {subpath}: {e}"));
            }
            Ok((404, _)) => {
                return Err("NOT_FOUND".to_string());
            }
            Ok((st, _)) => {
                last_err = format!("RPC {subpath} returned HTTP {st}");
            }
            Err(e) => {
                last_err = e;
            }
        }
    }
    Err(last_err)
}

/// `[DAO-006]` Evaluates dry-run `/call` simulation output before spending ML-DSA-65 fuel or
/// signing an L1 paymaster authorization. Rejects any reverted/failed/errored simulation.
fn validate_simulation_response(resp: &Value) -> Result<(), String> {
    if let Some(err) = resp.get("error").and_then(Value::as_str) {
        if !err.trim().is_empty() {
            return Err(format!("simulation error: {err}"));
        }
    }
    if resp.get("success").and_then(Value::as_bool) == Some(false) {
        let reason = resp
            .get("revert_reason")
            .or_else(|| resp.get("reason"))
            .and_then(Value::as_str)
            .unwrap_or("contract call reverted");
        return Err(format!("simulation reverted: {reason}"));
    }
    if resp.get("reverted").and_then(Value::as_bool) == Some(true) {
        return Err("simulation reverted".to_string());
    }
    if let Some(st) = resp.get("status") {
        if let Some(s) = st.as_str() {
            let low = s.trim().to_ascii_lowercase();
            if low != "success" && low != "ok" {
                return Err(format!("simulation status `{s}` is not Success"));
            }
        } else if let Some(obj) = st.as_object() {
            if !obj.contains_key("Success") && !obj.contains_key("success") {
                return Err(format!("simulation status `{st}` is not Success"));
            }
        }
    }
    Ok(())
}

fn build_simulation_request(
    dao_contract: &str,
    caller_tag: &[u8; 32],
    payload: &[u8],
    gas_limit: u64,
    disclosed_value: Option<u128>,
) -> Value {
    let val = disclosed_value.unwrap_or(0);
    let mut req = json!({
        "to": dao_contract,
        "caller_tag": format!("0x{}", hex::encode(caller_tag)),
        "data": format!("0x{}", hex::encode(payload)),
        "gas_limit": gas_limit,
        "value": val.to_string(),
    });
    if let Some(v) = disclosed_value {
        req["disclosed_value"] = json!(v.to_string());
    }
    req
}

fn simulate_dao_call(
    chain_id: u64,
    dao_contract: &str,
    caller_tag: &[u8; 32],
    payload: &[u8],
    gas_limit: u64,
    disclosed_value: Option<u128>,
) -> Result<(), (u16, Value)> {
    let req = build_simulation_request(dao_contract, caller_tag, payload, gas_limit, disclosed_value);
    let resp = rpc_post_json(chain_id, "/call", &req).map_err(|e| {
        (
            502,
            json!({
                "ok": false,
                "error": format!("sponsor pre-sign simulation RPC unavailable: {e}")
            }),
        )
    })?;
    validate_simulation_response(&resp).map_err(|reason| {
        (
            400,
            json!({
                "ok": false,
                "error": format!("refusing to sponsor call that fails dry-run simulation: {reason}")
            }),
        )
    })
}

/// `[DAO-005]` Linearizable, fail-closed distributed rate limiter over unconditional KV `Put` +
/// `ConsistentRead` `Query` (works with ZERO check-then-write bypass window even when the backing
/// `solid:db@0.1.0` store does not enforce DynamoDB `ConditionExpression`):
/// 1. Pre-check: consistent-read count of unique immutable event records `E#<claim_id>` in
///    `(ip_pk, tag_pk)`; if already `>= limit`, fail immediately with `429` (zero spam writes).
/// 2. Atomic write: `db::transact_write` inserts BOTH `(ip_pk, E#<claim_id>)` and
///    `(tag_pk, E#<claim_id>)` under a fresh 128-bit CSPRNG `claim_id` (no key overwrite possible).
/// 3. Post-write linearizable admission check: consistent-read count of `E#` records in BOTH
///    `ip_pk` and `tag_pk`. Admit **ONLY** if `ip_count <= ip_limit && tag_count <= tag_limit`.
///
/// Proof of zero over-limit admission: suppose `L + 1` distinct concurrent requests all passed step 3.
/// Let `R*` be the request whose `Put` linearized last among those `L + 1` requests. Because `R*`'s
/// consistent `Query` starts strictly after `Put(R*)` completes, linearizability guarantees all
/// `L + 1` unique `E#<claim_id>` rows are visible to `Query(R*)`, so `count(R*) >= L + 1 > L` —
/// contradiction. Thus at most `L` requests can ever be admitted per bucket under arbitrary concurrency.
#[allow(clippy::too_many_arguments)]
fn reserve_rate_limit_linearizable_with<Q, W>(
    ip_pk: &str,
    tag_pk: &str,
    ip_limit: u64,
    tag_limit: u64,
    hour_bucket: u64,
    now_ms: u64,
    claim_id: &str,
    mut count_events_consistent: Q,
    mut atomic_append_event_pair: W,
) -> Result<(), (u16, Value)>
where
    Q: FnMut(&str, u64) -> Result<u64, String>,
    W: FnMut(&str, &str, &str, &str) -> Result<(), String>,
{
    let storage_err = |msg: &str| {
        (
            503,
            json!({
                "ok": false,
                "error": msg
            }),
        )
    };
    let ip_429 = || {
        (
            429,
            json!({
                "ok": false,
                "error": format!("Rate limit exceeded ({ip_limit} sponsored attempts per hour per IP). Try again shortly.")
            }),
        )
    };
    let tag_429 = || {
        (
            429,
            json!({
                "ok": false,
                "error": format!("Rate limit exceeded ({tag_limit} sponsored attempts per hour per account). Try again shortly.")
            }),
        )
    };

    // 1. Pre-check to reject already-exhausted buckets without writing extra rows.
    let pre_ip = count_events_consistent(ip_pk, ip_limit)
        .map_err(|_| storage_err("sponsor rate-limit storage temporarily unavailable"))?;
    if pre_ip >= ip_limit {
        return Err(ip_429());
    }
    let pre_tag = count_events_consistent(tag_pk, tag_limit)
        .map_err(|_| storage_err("sponsor rate-limit storage temporarily unavailable"))?;
    if pre_tag >= tag_limit {
        return Err(tag_429());
    }

    // 2. Write unique immutable event keys (zero overwrite contention across replicas).
    let event_sk = format!("E#{claim_id}");
    let attrs = json!({
        "hour": hour_bucket,
        "ts_ms": now_ms,
        "claim_id": claim_id,
    })
    .to_string();
    atomic_append_event_pair(ip_pk, tag_pk, &event_sk, &attrs)
        .map_err(|_| storage_err("failed to record sponsor rate-limit event"))?;

    // 3. Post-write strongly consistent count check (linearizable admission barrier).
    let post_ip = count_events_consistent(ip_pk, ip_limit)
        .map_err(|_| storage_err("sponsor rate-limit verification unavailable"))?;
    if post_ip > ip_limit {
        return Err(ip_429());
    }
    let post_tag = count_events_consistent(tag_pk, tag_limit)
        .map_err(|_| storage_err("sponsor rate-limit verification unavailable"))?;
    if post_tag > tag_limit {
        return Err(tag_429());
    }
    Ok(())
}

/// `[DAO-002]` Single-bucket linearizable rate-limit reservation (`ConsistentRead` `Query` +
/// unique-`claim_id` `Put`) so IP limits can run BEFORE simulation while victim `caller_tag`
/// quotas are reserved ONLY AFTER `simulate_dao_call` succeeds!
fn reserve_single_bucket_linearizable_with<Q, W>(
    pk: &str,
    limit: u64,
    limit_err: (u16, Value),
    hour_bucket: u64,
    now_ms: u64,
    claim_id: &str,
    mut count_events_consistent: Q,
    mut put_event: W,
) -> Result<(), (u16, Value)>
where
    Q: FnMut(&str, u64) -> Result<u64, String>,
    W: FnMut(&str, &str, &str) -> Result<(), String>,
{
    let storage_err = |msg: &str| (503, json!({ "ok": false, "error": msg }));
    let pre = count_events_consistent(pk, limit)
        .map_err(|_| storage_err("sponsor rate-limit storage temporarily unavailable"))?;
    if pre >= limit {
        return Err(limit_err);
    }
    let event_sk = format!("E#{claim_id}");
    let attrs = json!({
        "hour": hour_bucket,
        "ts_ms": now_ms,
        "claim_id": claim_id,
    })
    .to_string();
    put_event(pk, &event_sk, &attrs)
        .map_err(|_| storage_err("failed to record sponsor rate-limit event"))?;
    let post = count_events_consistent(pk, limit)
        .map_err(|_| storage_err("sponsor rate-limit verification unavailable"))?;
    if post > limit {
        return Err(limit_err);
    }
    Ok(())
}

fn db_count_events(pk: &str, limit: u64) -> Result<u64, String> {
    let res = db::query(&db::QueryRequest {
        table: TABLE_SPONSOR.to_string(),
        pk: pk.to_string(),
        sk_prefix: Some("E#".to_string()),
        limit: Some((limit.saturating_add(1)).min(1000) as u32),
        consistent_read: true,
    })?;
    Ok(res.items.len() as u64)
}

fn db_put_event(pk: &str, event_sk: &str, attrs: &str) -> Result<(), String> {
    db::put_item(
        TABLE_SPONSOR,
        &db::Item {
            pk: pk.to_string(),
            sk: Some(event_sk.to_string()),
            attributes_json: attrs.to_string(),
        },
    )
}

fn current_hour_and_ms() -> (u64, u64, String) {
    let now = wall_clock::now();
    let hour_bucket = now.seconds / 3600;
    let now_ms = now
        .seconds
        .saturating_mul(1000)
        .saturating_add(u64::from(now.nanoseconds) / 1_000_000);
    let claim_id = format!(
        "{:016x}{:016x}",
        wasi_random::get_random_u64(),
        wasi_random::get_random_u64()
    );
    (hour_bucket, now_ms, claim_id)
}

/// `[DAO-002]` Per-IP pre-simulation rate limit (stops RPC/dry-run spam without depleting any victim `caller_tag` quota).
fn reserve_ip_rate_limit_slot(client_ip: &str) -> Result<(), (u16, Value)> {
    let ip_limit = ip_limit_per_hour_cfg();
    let (hour_bucket, now_ms, claim_id) = current_hour_and_ms();
    let ip_hash = hex::encode(&sha3_256(client_ip.as_bytes())[0..8]);
    let ip_pk = format!("rl:ip:{ip_hash}:{hour_bucket}");
    let ip_429 = (
        429,
        json!({
            "ok": false,
            "error": format!("Rate limit exceeded ({ip_limit} sponsored attempts per hour per IP). Try again shortly.")
        }),
    );
    reserve_single_bucket_linearizable_with(
        &ip_pk,
        ip_limit,
        ip_429,
        hour_bucket,
        now_ms,
        &claim_id,
        db_count_events,
        db_put_event,
    )
}

/// `[DAO-002]` Per-`caller_tag` post-simulation rate limit (only charges `caller_tag` after simulation succeeds).
fn reserve_tag_rate_limit_slot(caller_tag: &[u8; 32]) -> Result<(), (u16, Value)> {
    let tag_limit = tag_limit_per_hour_cfg();
    let (hour_bucket, now_ms, claim_id) = current_hour_and_ms();
    let tag_hash = hex::encode(&sha3_256(caller_tag)[0..8]);
    let tag_pk = format!("rl:tag:{tag_hash}:{hour_bucket}");
    let tag_429 = (
        429,
        json!({
            "ok": false,
            "error": format!("Rate limit exceeded ({tag_limit} sponsored attempts per hour per account). Try again shortly.")
        }),
    );
    reserve_single_bucket_linearizable_with(
        &tag_pk,
        tag_limit,
        tag_429,
        hour_bucket,
        now_ms,
        &claim_id,
        db_count_events,
        db_put_event,
    )
}

fn reserve_with_ip_sim_tag<Fip, Fsim, Ftag>(
    mut reserve_ip: Fip,
    mut run_sim: Fsim,
    mut reserve_tag: Ftag,
) -> Result<(), (u16, Value)>
where
    Fip: FnMut() -> Result<(), (u16, Value)>,
    Fsim: FnMut() -> Result<(), (u16, Value)>,
    Ftag: FnMut() -> Result<(), (u16, Value)>,
{
    reserve_ip()?;
    run_sim()?;
    reserve_tag()
}

/// `[DAO-005]` Legacy combined test helper preserved for existing thundering-herd unit tests.
#[allow(dead_code)]
fn reserve_rate_limit_slot(
    client_ip: &str,
    caller_tag: &[u8; 32],
) -> Result<(), (u16, Value)> {
    let ip_limit = ip_limit_per_hour_cfg();
    let tag_limit = tag_limit_per_hour_cfg();
    let (hour_bucket, now_ms, claim_id) = current_hour_and_ms();

    let ip_hash = hex::encode(&sha3_256(client_ip.as_bytes())[0..8]);
    let tag_hash = hex::encode(&sha3_256(caller_tag)[0..8]);
    let ip_pk = format!("rl:ip:{ip_hash}:{hour_bucket}");
    let tag_pk = format!("rl:tag:{tag_hash}:{hour_bucket}");

    reserve_rate_limit_linearizable_with(
        &ip_pk,
        &tag_pk,
        ip_limit,
        tag_limit,
        hour_bucket,
        now_ms,
        &claim_id,
        db_count_events,
        |ip_pk, tag_pk, event_sk, attrs| {
            let ops = vec![
                db::TransactItem {
                    table: TABLE_SPONSOR.to_string(),
                    op: db::WriteOp::Put(db::Item {
                        pk: ip_pk.to_string(),
                        sk: Some(event_sk.to_string()),
                        attributes_json: attrs.to_string(),
                    }),
                },
                db::TransactItem {
                    table: TABLE_SPONSOR.to_string(),
                    op: db::WriteOp::Put(db::Item {
                        pk: tag_pk.to_string(),
                        sk: Some(event_sk.to_string()),
                        attributes_json: attrs.to_string(),
                    }),
                },
            ];
            db::transact_write(&ops)
        },
    )
}

/// `[PRIVACY-005]` Generates a pure CSPRNG 53-bit JS-safe unique sponsor ticket nonce
/// (zero UTC timestamp or monotonic sequence bits leaked on-chain).
fn generate_sponsor_nonce() -> u64 {
    let nonce = wasi_random::get_random_u64() & ((1u64 << 53) - 1);
    if nonce == 0 { 1 } else { nonce }
}

pub fn handle_sponsor_status(chain_id: u64) -> (u16, Value) {
    let max_gas = max_gas_limit_cfg();
    let Some(dao_contract) = configured_dao_contract(chain_id) else {
        return (
            200,
            json!({
                "enabled": false,
                "active": false,
                "chain_id": chain_id,
                "reason": "unsupported chain_id"
            }),
        );
    };
    let (_a_mat, signer, sponsor_id) = match init_verified_signer() {
        Ok(v) => v,
        Err(reason) => {
            return (
                200,
                json!({
                    "enabled": false,
                    "active": false,
                    "chain_id": chain_id,
                    "dao_contract": dao_contract,
                    "reason": reason
                }),
            );
        }
    };
    let sponsor_id_hex = hex::encode(sponsor_id);
    let sponsor_pubkey_hex = hex::encode(&signer.pk);
    let min_fee = fixed_call_fee(max_gas);
    let now_ms = wall_clock::now().seconds.saturating_mul(1000);
    let dao_grant = decode_fort_address(&dao_contract)
        .ok()
        .and_then(|b| fetch_dao_sponsored_grant(chain_id, &dao_contract, &b).ok());
    let dao_grant_ok = dao_grant
        .map(|g| {
            g.active
                && now_ms < g.expires_at
                && g.approved_allocation.saturating_sub(g.spent_amount) >= min_fee
                && g.max_fee_per_tx >= min_fee
                && g.max_spend_per_epoch >= min_fee
        })
        .unwrap_or(false);
    let dao_grant_json = dao_grant.map(|g| {
        json!({
            "active": g.active,
            "proposal_id": g.proposal_id,
            "approved_allocation": g.approved_allocation.to_string(),
            "spent_amount": g.spent_amount.to_string(),
            "max_fee_per_tx": g.max_fee_per_tx.to_string(),
            "max_spend_per_epoch": g.max_spend_per_epoch.to_string(),
            "expires_at": g.expires_at,
        })
    });
    match rpc_get_json(chain_id, &format!("/sponsor/{sponsor_id_hex}")) {
        Ok(b) => {
            let rem = b
                .get("remaining_budget")
                .and_then(|v| parse_u128_field(v, "remaining_budget").ok())
                .unwrap_or(0);
            let max_tx = b
                .get("max_fee_per_tx")
                .and_then(|v| parse_u128_field(v, "max_fee_per_tx").ok())
                .unwrap_or(0);
            let max_ep = b
                .get("max_spend_per_epoch")
                .and_then(|v| parse_u128_field(v, "max_spend_per_epoch").ok())
                .unwrap_or(0);
            let ep_spent = b
                .get("epoch_spent")
                .and_then(|v| parse_u128_field(v, "epoch_spent").ok())
                .unwrap_or(0);
            let eff_max_tx = dao_grant
                .filter(|g| g.active && g.max_fee_per_tx > 0)
                .map(|g| max_tx.min(g.max_fee_per_tx))
                .unwrap_or(max_tx);
            let eff_max_ep = dao_grant
                .filter(|g| g.active && g.max_spend_per_epoch > 0)
                .map(|g| max_ep.min(g.max_spend_per_epoch))
                .unwrap_or(max_ep);
            let active = dao_grant_ok
                && rem >= min_fee
                && eff_max_tx >= min_fee
                && ep_spent.saturating_add(min_fee) <= eff_max_ep;
            (
                200,
                json!({
                    "enabled": true,
                    "active": active,
                    "chain_id": chain_id,
                    "dao_contract": dao_contract,
                    "sponsor_id": sponsor_id_hex,
                    "sponsor_pubkey_hex": sponsor_pubkey_hex,
                    "remaining_budget": rem.to_string(),
                    "max_fee_per_tx": eff_max_tx.to_string(),
                    "max_spend_per_epoch": eff_max_ep.to_string(),
                    "epoch_spent": ep_spent.to_string(),
                    "max_gas_limit": max_gas,
                    "dao_grant": dao_grant_json,
                    "sign_url": "https://grants.fortitude.grexie.com/api/sponsor/sign"
                }),
            )
        }
        Err(e) if e == "NOT_FOUND" => (
            200,
            json!({
                "enabled": true,
                "active": false,
                "funded": false,
                "chain_id": chain_id,
                "dao_contract": dao_contract,
                "sponsor_id": sponsor_id_hex,
                "sponsor_pubkey_hex": sponsor_pubkey_hex,
                "remaining_budget": "0",
                "max_gas_limit": max_gas,
                "dao_grant": dao_grant_json,
                "reason": "sponsor budget not yet funded on-chain"
            }),
        ),
        Err(e) => (
            200,
            json!({
                "enabled": true,
                "active": false,
                "chain_id": chain_id,
                "dao_contract": dao_contract,
                "max_gas_limit": max_gas,
                "dao_grant": dao_grant_json,
                "reason": e
            }),
        ),
    }
}

/// `[DAO-003]` Builds the canonical ML-DSA-65 signed message proving ownership of `caller_tag`
/// for direct paymaster requests carrying `caller_auth`.
fn build_caller_auth_framed_msg(
    chain_id: u64,
    dao_bytes: &[u8; 32],
    caller_tag: &[u8; 32],
    payload: &[u8],
    timestamp_ms: u64,
) -> Vec<u8> {
    let payload_hash = sha3_256(payload);
    let mut dig_buf = Vec::with_capacity(SPONSOR_CALLER_AUTH_DOMAIN.len() + 8 + 32 + 32 + 32 + 8);
    dig_buf.extend_from_slice(SPONSOR_CALLER_AUTH_DOMAIN);
    dig_buf.extend_from_slice(&chain_id.to_le_bytes());
    dig_buf.extend_from_slice(dao_bytes);
    dig_buf.extend_from_slice(caller_tag);
    dig_buf.extend_from_slice(&payload_hash);
    dig_buf.extend_from_slice(&timestamp_ms.to_le_bytes());
    let digest = sha3_256(&dig_buf);
    let mut framed = Vec::with_capacity(FORT_MSG_DOMAIN_SEP.len() + 32);
    framed.extend_from_slice(FORT_MSG_DOMAIN_SEP);
    framed.extend_from_slice(&digest);
    framed
}

fn verify_caller_auth_proof_with<L>(
    caller_auth: &Value,
    chain_id: u64,
    dao_bytes: &[u8; 32],
    caller_tag: &[u8; 32],
    payload: &[u8],
    now_ms: u64,
    lookup_tag_by_addr: L,
) -> Result<(), (u16, Value)>
where
    L: FnOnce(&[u8; 32]) -> Option<String>,
{
    let ts_ms = caller_auth
        .get("timestamp_ms")
        .and_then(|v| parse_u64_field(v, "caller_auth.timestamp_ms").ok())
        .ok_or_else(|| {
            (
                401,
                json!({ "ok": false, "error": "caller_auth missing valid timestamp_ms" }),
            )
        })?;
    if now_ms.abs_diff(ts_ms) > CALLER_AUTH_MAX_SKEW_MS {
        return Err((
            403,
            json!({ "ok": false, "error": "caller_auth timestamp expired or skewed" }),
        ));
    }
    let pk_bytes = caller_auth
        .get("public_key_hex")
        .ok_or_else(|| {
            (
                401,
                json!({ "ok": false, "error": "caller_auth missing public_key_hex" }),
            )
        })
        .and_then(|v| {
            parse_bytes_field(v, "caller_auth.public_key_hex")
                .map_err(|e| (400, json!({ "ok": false, "error": e })))
        })?;
    if pk_bytes.len() != PK_LEN {
        return Err((
            403,
            json!({ "ok": false, "error": "caller_auth invalid ML-DSA-65 public key length" }),
        ));
    }
    let sig_bytes = caller_auth
        .get("signature_hex")
        .ok_or_else(|| {
            (
                401,
                json!({ "ok": false, "error": "caller_auth missing signature_hex" }),
            )
        })
        .and_then(|v| {
            parse_bytes_field(v, "caller_auth.signature_hex")
                .map_err(|e| (400, json!({ "ok": false, "error": e })))
        })?;
    if sig_bytes.len() != SIG_LEN {
        return Err((
            403,
            json!({ "ok": false, "error": "caller_auth invalid ML-DSA-65 signature length" }),
        ));
    }
    let mut addr_buf = Vec::with_capacity(ADDR_DOMAIN_SEP.len() + pk_bytes.len());
    addr_buf.extend_from_slice(ADDR_DOMAIN_SEP);
    addr_buf.extend_from_slice(&pk_bytes);
    let addr_bytes = sha3_256(&addr_buf);
    let expected_tag_hex = hex::encode(caller_tag);
    let Some(onchain_tag) = lookup_tag_by_addr(&addr_bytes) else {
        return Err((
            403,
            json!({ "ok": false, "error": "caller_auth key has no linked on-chain caller_tag" }),
        ));
    };
    if !onchain_tag.eq_ignore_ascii_case(&expected_tag_hex) {
        return Err((
            403,
            json!({ "ok": false, "error": "caller_auth public key does not own requested caller_tag" }),
        ));
    }
    let framed = build_caller_auth_framed_msg(chain_id, dao_bytes, caller_tag, payload, ts_ms);
    if !verify_mldsa65(&pk_bytes, &framed, FORT_SIG_CONTEXT, &sig_bytes) {
        return Err((
            403,
            json!({ "ok": false, "error": "caller_auth ML-DSA-65 ownership proof verification failed" }),
        ));
    }
    Ok(())
}

fn extract_bearer_token(auth_header: Option<&str>) -> Option<&str> {
    let hdr = auth_header?.trim();
    let tok = hdr
        .strip_prefix("Bearer ")
        .or_else(|| hdr.strip_prefix("bearer "))?
        .trim();
    if tok.is_empty() {
        None
    } else {
        Some(tok)
    }
}

fn extract_gs_token<'a>(auth_header: Option<&'a str>, req_val: &'a Value) -> Option<&'a str> {
    if let Some(tok) = extract_bearer_token(auth_header) {
        if tok.starts_with("gs_") {
            return Some(tok);
        }
    }
    req_val
        .get("sponsor_auth_token")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| s.starts_with("gs_"))
}

fn has_any_auth_credential(auth_header: Option<&str>, req_val: &Value) -> bool {
    extract_bearer_token(auth_header).is_some()
        || extract_gs_token(auth_header, req_val).is_some()
        || req_val.get("caller_auth").is_some_and(|v| !v.is_null())
}

fn verify_gs_token_doc(
    raw_doc: Option<String>,
    chain_id: u64,
    caller_tag: &[u8; 32],
    now_ms: u64,
) -> Result<(), (u16, Value)> {
    let Some(raw) = raw_doc else {
        return Err((
            401,
            json!({ "ok": false, "error": "invalid or expired sponsor_auth_token" }),
        ));
    };
    let Ok(doc) = serde_json::from_str::<Value>(&raw) else {
        return Err((
            401,
            json!({ "ok": false, "error": "corrupt sponsor_auth_token record" }),
        ));
    };
    let exp = doc.get("expires_at_ms").and_then(Value::as_u64).unwrap_or(0);
    if now_ms > exp {
        return Err((
            401,
            json!({ "ok": false, "error": "sponsor_auth_token expired" }),
        ));
    }
    let tok_chain = doc.get("chain_id").and_then(Value::as_u64).unwrap_or(0);
    let tok_tag = doc.get("caller_tag").and_then(Value::as_str).unwrap_or("");
    if tok_chain != chain_id || !tok_tag.eq_ignore_ascii_case(&hex::encode(caller_tag)) {
        return Err((
            403,
            json!({ "ok": false, "error": "sponsor_auth_token is not bound to this chain_id and caller_tag" }),
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn authorize_sponsor_caller_with<Fgc, Fgs, Fca>(
    auth_header: Option<&str>,
    req_val: &Value,
    chain_id: u64,
    dao_bytes: &[u8; 32],
    caller_tag: &[u8; 32],
    payload: &[u8],
    now_ms: u64,
    verify_gc_session: Fgc,
    load_gs_token_doc: Fgs,
    lookup_tag_by_addr: Fca,
) -> Result<(), (u16, Value)>
where
    Fgc: FnOnce(&str) -> Result<String, (u16, Value)>,
    Fgs: FnOnce(&str) -> Option<String>,
    Fca: FnOnce(&[u8; 32]) -> Option<String>,
{
    if let Some(tok) = extract_bearer_token(auth_header) {
        if tok.starts_with("gc_") {
            verify_gc_session(auth_header.unwrap_or(""))?;
            return Ok(());
        }
    }
    if let Some(gs_tok) = extract_gs_token(auth_header, req_val) {
        if gs_tok.len() < 32
            || gs_tok.len() > 128
            || !gs_tok[3..].bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err((
                401,
                json!({ "ok": false, "error": "malformed sponsor_auth_token" }),
            ));
        }
        let doc = load_gs_token_doc(gs_tok);
        return verify_gs_token_doc(doc, chain_id, caller_tag, now_ms);
    }
    if let Some(caller_auth) = req_val.get("caller_auth").filter(|v| !v.is_null()) {
        return verify_caller_auth_proof_with(
            caller_auth,
            chain_id,
            dao_bytes,
            caller_tag,
            payload,
            now_ms,
            lookup_tag_by_addr,
        );
    }
    Err((
        401,
        json!({
            "ok": false,
            "error": "authentication required: supply a Grants wallet session (`gc_...`/`gs_...`) bound to caller_tag or a verified ML-DSA-65 caller_auth ownership proof"
        }),
    ))
}

fn verify_sponsor_caller_auth(
    auth_header: Option<&str>,
    req_val: &Value,
    chain_id: u64,
    dao_bytes: &[u8; 32],
    caller_tag: &[u8; 32],
    payload: &[u8],
) -> Result<(), (u16, Value)> {
    let now_ms = wall_clock::now()
        .seconds
        .saturating_mul(1000)
        .saturating_add(u64::from(wall_clock::now().nanoseconds) / 1_000_000);
    authorize_sponsor_caller_with(
        auth_header,
        req_val,
        chain_id,
        dao_bytes,
        caller_tag,
        payload,
        now_ms,
        |hdr| comments::verify_session_for_caller_tag(Some(hdr), chain_id, caller_tag),
        |gs_tok| {
            let tok_hash = hex::encode(sha3_256(gs_tok.as_bytes()));
            let key = db::KeyValue {
                pk: format!("SPONSOR_AUTH#{tok_hash}"),
                sk: None,
            };
            db::get_item(TABLE_SPONSOR, &key, true)
                .ok()
                .flatten()
                .map(|it| it.attributes_json)
        },
        |addr_bytes| comments::lookup_dao_tag_by_display_addr(chain_id, addr_bytes),
    )
}

/// `[DAO-003]` `POST /api/sponsor/auth-token` (same-origin CSRF-protected Grants web route).
/// Exchanges an active `HttpOnly` `grants_session` cookie (or `Authorization: Bearer gc_...`)
/// bound to `caller_tag` for a short-lived (5-minute), single-purpose `gs_...` sponsor token
/// that Honeypot can send cross-origin to `/api/sponsor/sign` without ever exposing the 30-day
/// `gc_...` cookie to browser JS.
pub fn handle_mint_sponsor_auth_token(req_bytes: &[u8], auth_header: Option<&str>) -> (u16, Value) {
    let Ok(val) = serde_json::from_slice::<Value>(req_bytes) else {
        return (400, json!({ "ok": false, "error": "invalid JSON body" }));
    };
    let chain_id = match val.get("chain_id").and_then(|v| parse_u64_field(v, "chain_id").ok()) {
        Some(c) if c == 4314 || c == 4134 => c,
        _ => return (400, json!({ "ok": false, "error": "unsupported chain_id (expected 4314 or 4134)" })),
    };
    let dao_bytes = configured_dao_contract(chain_id)
        .and_then(|c| decode_fort_address(&c).ok());
    let caller_tag: [u8; 32] = match val.get("caller_tag") {
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.starts_with("ft1") || trimmed.starts_with("FT1") {
                let Some(db) = dao_bytes else {
                    return (503, json!({ "ok": false, "error": "DAO contract not configured for chain" }));
                };
                match tag40::decode_tag40_base36(trimmed, chain_id, &db) {
                    Ok(t40) if t40[0..32] != [0u8; 32] => t40[0..32].try_into().unwrap(),
                    Ok(_) => return (400, json!({ "ok": false, "error": "caller_tag must be non-zero" })),
                    Err(e) => return (400, json!({ "ok": false, "error": e })),
                }
            } else {
                let clean = trimmed
                    .strip_prefix("0x")
                    .or_else(|| trimmed.strip_prefix("0X"))
                    .unwrap_or(trimmed);
                if clean.len() == 80 {
                    let Some(db) = dao_bytes else {
                        return (503, json!({ "ok": false, "error": "DAO contract not configured for chain" }));
                    };
                    match tag40::parse_tag40_for_contract(trimmed, chain_id, &db) {
                        Ok(t40) if t40[0..32] != [0u8; 32] => t40[0..32].try_into().unwrap(),
                        Ok(_) => return (400, json!({ "ok": false, "error": "caller_tag must be non-zero" })),
                        Err(e) => return (400, json!({ "ok": false, "error": e })),
                    }
                } else {
                    match parse_bytes32_field(&Value::String(trimmed.to_string()), "caller_tag") {
                        Ok(b) if b != [0u8; 32] => b,
                        Ok(_) => return (400, json!({ "ok": false, "error": "caller_tag must be non-zero" })),
                        Err(e) => return (400, json!({ "ok": false, "error": e })),
                    }
                }
            }
        }
        Some(other) => match parse_bytes32_field(other, "caller_tag") {
            Ok(b) if b != [0u8; 32] => b,
            Ok(_) => return (400, json!({ "ok": false, "error": "caller_tag must be non-zero" })),
            Err(e) => return (400, json!({ "ok": false, "error": e })),
        },
        None => return (400, json!({ "ok": false, "error": "missing caller_tag" })),
    };
    let author_id = match comments::verify_session_for_caller_tag(auth_header, chain_id, &caller_tag) {
        Ok(aid) => aid,
        Err(e) => return e,
    };
    let raw_bytes = wasi_random::get_random_bytes(24);
    if raw_bytes.len() != 24 {
        return (503, json!({ "ok": false, "error": "CSPRNG entropy unavailable" }));
    }
    let tok = format!("gs_{}", hex::encode(&raw_bytes));
    let tok_hash = hex::encode(sha3_256(tok.as_bytes()));
    let now = wall_clock::now();
    let now_ms = now
        .seconds
        .saturating_mul(1000)
        .saturating_add(u64::from(now.nanoseconds) / 1_000_000);
    let expires_at_ms = now_ms.saturating_add(SPONSOR_AUTH_TOKEN_TTL_MS);
    let tag_hex = hex::encode(caller_tag);
    let item = db::Item {
        pk: format!("SPONSOR_AUTH#{tok_hash}"),
        sk: None,
        attributes_json: json!({
            "chain_id": chain_id,
            "caller_tag": tag_hex,
            "author_id": author_id,
            "created_at_ms": now_ms,
            "expires_at_ms": expires_at_ms,
        })
        .to_string(),
    };
    if db::put_item(TABLE_SPONSOR, &item).is_err() {
        return (503, json!({ "ok": false, "error": "failed to store sponsor_auth_token" }));
    }
    (
        200,
        json!({
            "ok": true,
            "sponsor_auth_token": tok,
            "chain_id": chain_id,
            "caller_tag": format!("0x{tag_hex}"),
            "expires_at_ms": expires_at_ms,
        }),
    )
}

struct PreparedSign {
    chain_id: u64,
    height: u64,
    genesis_hash: [u8; 32],
    expected_dao_bytes: [u8; 32],
    canonical_target_scope: String,
    unsigned_digest: [u8; 32],
    desired_cap: u128,
    a_mat: PublicAMatrix,
    signer: FastSigner,
    sponsor_id: [u8; 32],
}

pub fn handle_sponsor_sign_bytes(
    req_bytes: &[u8],
    client_ip: &str,
    auth_header: Option<&str>,
) -> (u16, Vec<u8>) {
    let prep = match prepare_sponsor_sign(req_bytes, client_ip, auth_header) {
        Ok(p) => p,
        Err((code, val)) => {
            return (
                code,
                serde_json::to_vec(&val).unwrap_or_else(|_| b"{}".to_vec()),
            );
        }
    };

    let sponsor_id = prep.sponsor_id;
    let profile = sha3_256(SPONSOR_PROFILE_DOMAIN);
    let sponsor_nonce = generate_sponsor_nonce();
    let expiry_height = prep.height.saturating_add(EXPIRY_LEAD_BLOCKS);

    let mut sign_buf = Vec::with_capacity(224);
    sign_buf.extend_from_slice(b"fort:fip103:sponsor:v1:");
    sign_buf.extend_from_slice(&prep.chain_id.to_le_bytes());
    sign_buf.extend_from_slice(&prep.genesis_hash);
    sign_buf.extend_from_slice(&profile);
    sign_buf.extend_from_slice(&sponsor_id);
    sign_buf.extend_from_slice(&sponsor_nonce.to_le_bytes());
    sign_buf.extend_from_slice(&prep.desired_cap.to_le_bytes());
    sign_buf.extend_from_slice(&expiry_height.to_le_bytes());
    sign_buf.push(1);
    sign_buf.extend_from_slice(&prep.expected_dao_bytes);
    sign_buf.extend_from_slice(&prep.unsigned_digest);
    let sign_digest = sha3_256(&sign_buf);

    // `[PQ-005]` Hold raw CSPRNG output in Zeroizing<Vec<u8>> and bound attempts to Starter fuel budget.
    let rnd_vec = Zeroizing::new(wasi_random::get_random_bytes(32));
    sign_ticket_with_rng_bounded(
        &prep.signer,
        &prep.a_mat,
        &sign_digest,
        &rnd_vec,
        &sponsor_id,
        &profile,
        prep.chain_id,
        prep.height,
        expiry_height,
        sponsor_nonce,
        prep.desired_cap,
        &prep.canonical_target_scope,
        max_sign_attempts_cfg(),
    )
}

/// `[PQ-005]` Executes bounded ML-DSA-65 signing and immediately zeroizes `rnd` before returning
/// across all outcome paths (`Ok(Some)`, `Ok(None)`, and `Err`).
fn sign_bounded_and_zeroize_rnd(
    signer: &FastSigner,
    a_mat: &PublicAMatrix,
    sign_digest: &[u8; 32],
    ctx: &[u8],
    rnd: &mut [u8; 32],
    max_attempts: u16,
) -> Result<Option<[u8; SIG_LEN]>, &'static str> {
    let res = signer.sign_bounded(a_mat, sign_digest, ctx, rnd, 0, max_attempts);
    rnd.zeroize();
    res
}

#[allow(clippy::too_many_arguments)]
fn sign_ticket_with_rng_bounded(
    signer: &FastSigner,
    a_mat: &PublicAMatrix,
    sign_digest: &[u8; 32],
    rnd_vec: &[u8],
    sponsor_id: &[u8; 32],
    profile: &[u8; 32],
    chain_id: u64,
    height: u64,
    expiry_height: u64,
    sponsor_nonce: u64,
    desired_cap: u128,
    canonical_target_scope: &str,
    max_attempts: u16,
) -> (u16, Vec<u8>) {
    // `[PQ-007]` Fail closed with HTTP 503 if OS CSPRNG entropy returns fewer than 32 bytes
    // (NEVER silently fall back to all-zero deterministic signing!).
    if rnd_vec.len() != 32 {
        return (
            503,
            br#"{"ok":false,"error":"CSPRNG entropy unavailable for sponsor signing"}"#.to_vec(),
        );
    }
    let mut rnd = Zeroizing::new([0u8; 32]);
    rnd.copy_from_slice(rnd_vec);

    // `[PQ-005]` `[PQ-007]` Run Starter-fuel-bounded internal signing attempts using branchless
    // constant-time rejection checks and immediately zeroize `rnd` after signing.
    let sign_res = sign_bounded_and_zeroize_rnd(
        signer,
        a_mat,
        sign_digest,
        FORT_SIG_CONTEXT,
        &mut rnd,
        max_attempts,
    );
    match sign_res {
        Ok(Some(sig)) => (
            200,
            render_signed_ticket_json(
                sponsor_id,
                profile,
                chain_id,
                height,
                expiry_height,
                sponsor_nonce,
                desired_cap,
                canonical_target_scope,
                &signer.pk,
                &sig,
            ),
        ),
        Ok(None) => (
            503,
            br#"{"ok":false,"error":"sponsor signing exhausted attempt budget"}"#.to_vec(),
        ),
        Err(e) => (
            500,
            serde_json::to_vec(&json!({ "ok": false, "error": format!("ML-DSA-65 sign failed: {e}") }))
                .unwrap_or_else(|_| b"{}".to_vec()),
        ),
    }
}

fn prepare_sponsor_sign(
    req_bytes: &[u8],
    client_ip: &str,
    auth_header: Option<&str>,
) -> Result<PreparedSign, (u16, Value)> {
    // Cheap validation BEFORE any ML-DSA-65 math, DB writes, or RPC calls so bad/unauthenticated
    // requests burn < 100K fuel and zero victim caller_tag quota!
    let seed = match load_sponsor_seed() {
        Ok(s) => s,
        Err(e) => return Err((503, json!({ "ok": false, "error": e }))),
    };
    let configured_sponsor_id = match load_configured_sponsor_id() {
        Ok(v) => v,
        Err(e) => return Err((503, json!({ "ok": false, "error": e }))),
    };

    let req_val: Value = match serde_json::from_slice(req_bytes) {
        Ok(v) => v,
        Err(e) => return Err((400, json!({ "ok": false, "error": format!("invalid JSON: {e}") }))),
    };
    let body = req_val.get("body").unwrap_or(&req_val);

    let chain_id = match body.get("chain_id").and_then(|v| parse_u64_field(v, "chain_id").ok()) {
        Some(c) if c == 4314 || c == 4134 => c,
        _ => return Err((400, json!({ "ok": false, "error": "unsupported chain_id (expected 4314 or 4134)" }))),
    };
    let Some(dao_contract) = configured_dao_contract(chain_id) else {
        return Err((400, json!({ "ok": false, "error": "no DAO contract configured for chain" })));
    };
    let expected_dao_bytes = match decode_fort_address(&dao_contract) {
        Ok(b) => b,
        Err(e) => return Err((500, json!({ "ok": false, "error": e }))),
    };

    let gas_limit = match body.get("gas_limit").and_then(|v| parse_u64_field(v, "gas_limit").ok()) {
        Some(g) => g,
        None => return Err((400, json!({ "ok": false, "error": "missing or invalid gas_limit" }))),
    };
    let max_gas = max_gas_limit_cfg();
    if gas_limit < MIN_GAS_LIMIT || gas_limit > max_gas {
        return Err((
            400,
            json!({
                "ok": false,
                "error": format!("gas_limit {gas_limit} outside allowed bounds ({MIN_GAS_LIMIT}..={max_gas})")
            }),
        ));
    }
    let max_gas_price = max_gas_price_cfg();
    let gas_price = match body.get("gas_price").and_then(|v| parse_u128_field(v, "gas_price").ok()) {
        Some(p) if p > 0 && p <= max_gas_price => p,
        Some(p) if p > max_gas_price => {
            return Err((
                400,
                json!({
                    "ok": false,
                    "error": format!("gas_price {p} exceeds allowed ceiling {max_gas_price}")
                }),
            ))
        }
        _ => return Err((400, json!({ "ok": false, "error": "gas_price must be positive" }))),
    };

    let read_set = body
        .get("read_set")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let write_set = body
        .get("write_set")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    if read_set.len() > 64 || write_set.len() > 64 {
        return Err((400, json!({ "ok": false, "error": "access list too large" })));
    }

    let Some(s) = body.get("kind").and_then(|k| k.get("Shielded")) else {
        return Err((400, json!({ "ok": false, "error": "expected Shielded transaction body" })));
    };
    if s.get("fee_sponsor").map(|v| !v.is_null()).unwrap_or(false) {
        return Err((400, json!({ "ok": false, "error": "incoming tx body must not already carry fee_sponsor" })));
    }
    if s.get("deploy_salt").map(|v| !v.is_null()).unwrap_or(false) {
        return Err((403, json!({ "ok": false, "error": "contract deployments are not gas-sponsored" })));
    }

    let target_str = match s.get("target_contract").and_then(Value::as_str) {
        Some(t) => t.trim(),
        None => return Err((403, json!({ "ok": false, "error": "target_contract is required" }))),
    };
    let target_bytes = match decode_fort_address(target_str) {
        Ok(b) => b,
        Err(e) => return Err((400, json!({ "ok": false, "error": e }))),
    };
    if target_bytes != expected_dao_bytes {
        return Err((
            403,
            json!({
                "ok": false,
                "error": "paymaster only sponsors calls to FortitudeGrantsDAO"
            }),
        ));
    }

    let fee = match s.get("fee").and_then(|v| parse_u128_field(v, "fee").ok()) {
        Some(0) => 0u128,
        _ => return Err((400, json!({ "ok": false, "error": "sponsored tx must set fee = 0" }))),
    };

    let anchor_root = match s
        .get("anchor_root")
        .ok_or_else(|| "missing anchor_root".to_string())
        .and_then(|v| parse_bytes32_field(v, "anchor_root"))
    {
        Ok(b) => b,
        Err(e) => return Err((400, json!({ "ok": false, "error": e }))),
    };
    let caller_tag = match s
        .get("caller_tag")
        .ok_or_else(|| "missing caller_tag".to_string())
        .and_then(|v| parse_bytes32_field(v, "caller_tag"))
    {
        Ok(b) if b != [0u8; 32] => b,
        Ok(_) => return Err((403, json!({ "ok": false, "error": "FortitudeGrantsDAO requires authenticated non-zero caller_tag" }))),
        Err(e) => return Err((400, json!({ "ok": false, "error": e }))),
    };
    let attached_value_commitment = match s
        .get("attached_value_commitment")
        .ok_or_else(|| "missing attached_value_commitment".to_string())
        .and_then(|v| parse_bytes32_field(v, "attached_value_commitment"))
    {
        Ok(b) => b,
        Err(e) => return Err((400, json!({ "ok": false, "error": e }))),
    };
    let disclosed_value: Option<u128> = match s.get("disclosed_value") {
        None | Some(Value::Null) => None,
        Some(v) => match parse_u128_field(v, "disclosed_value") {
            Ok(x) => Some(x),
            Err(e) => return Err((400, json!({ "ok": false, "error": e }))),
        },
    };
    let has_mode_b_deposit = s
        .get("has_mode_b_deposit")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let nullifiers_arr = s
        .get("nullifiers")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let out_cms_arr = s
        .get("output_commitments")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let enc_notes_arr = s
        .get("encrypted_notes")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    // `[DAO-002]` Strictly restrict sponsored calls to zero-note Mode B0 DAO interactions
    // (reject piggybacked private transfers, non-zero attached commitments, or Mode B deposits).
    if has_mode_b_deposit
        || !nullifiers_arr.is_empty()
        || !out_cms_arr.is_empty()
        || !enc_notes_arr.is_empty()
        || attached_value_commitment != [0u8; 32]
        || disclosed_value.unwrap_or(0) > 0
    {
        return Err((
            403,
            json!({
                "ok": false,
                "error": "paymaster only sponsors zero-note Mode B0 DAO calls without attached shielded notes or value"
            }),
        ));
    }
    if let Some(proof_val) = s.get("proof").filter(|v| !v.is_null()) {
        let ver = proof_val.get("version").and_then(Value::as_u64);
        if ver != Some(4) {
            return Err((
                403,
                json!({
                    "ok": false,
                    "error": "paymaster Mode B0 proof must use caller-tag auth proof version 4"
                }),
            ));
        }
    }
    let nullifiers: Vec<[u8; 32]> = Vec::new();
    let output_commitments: Vec<[u8; 32]> = Vec::new();

    let payload = match s
        .get("payload")
        .ok_or_else(|| "missing payload".to_string())
        .and_then(|v| parse_bytes_field(v, "payload"))
    {
        Ok(p) => p,
        Err(e) => return Err((400, json!({ "ok": false, "error": e }))),
    };
    if payload.len() < 4 || payload.len() > 65_536 {
        return Err((400, json!({ "ok": false, "error": "invalid payload length" })));
    }
    let sel: [u8; 4] = payload[0..4].try_into().unwrap();
    if !is_allowed_dao_selector(sel) {
        return Err((
            403,
            json!({
                "ok": false,
                "error": format!("method selector 0x{} is not allowlisted for gas sponsorship", hex::encode(sel))
            }),
        ));
    }

    // `[DAO-003]` Fail closed 401 IMMEDIATELY if no Grants session (`gc_...`/`gs_...`) or
    // `caller_auth` proof is attached — burning zero DB ops, zero caller_tag quota, zero sim RPC,
    // and zero ML-DSA-65 fuel!
    if !has_any_auth_credential(auth_header, &req_val) {
        return Err((
            401,
            json!({
                "ok": false,
                "error": "authentication required: supply a Grants wallet session (`gc_...`/`gs_...`) bound to caller_tag or a verified ML-DSA-65 caller_auth ownership proof"
            }),
        ));
    }

    // `[DAO-003]` Enforce per-IP rate limit -> verify caller_tag ownership -> dry-run simulation
    // -> reserve caller_tag quota. Unauthenticated or mismatched callers NEVER burn a victim's
    // caller_tag rate-limit bucket or trigger ML-DSA-65 signing!
    reserve_with_ip_sim_tag(
        || {
            reserve_ip_rate_limit_slot(client_ip)?;
            verify_sponsor_caller_auth(
                auth_header,
                &req_val,
                chain_id,
                &expected_dao_bytes,
                &caller_tag,
                &payload,
            )
        },
        || {
            simulate_dao_call(
                chain_id,
                &dao_contract,
                &caller_tag,
                &payload,
                gas_limit,
                disclosed_value,
            )
        },
        || reserve_tag_rate_limit_slot(&caller_tag),
    )?;

    // `[PQ-004]` Compute exact V17 unsigned sponsored body digest absorbing `kem_alg`
    // (`fort:enc-notes:v2:` / `fort:enc-note:v3:`).
    let unsigned_digest = match compute_unsigned_sponsored_body_digest_v17(
        chain_id,
        gas_limit,
        gas_price,
        read_set,
        write_set,
        &anchor_root,
        &nullifiers,
        &output_commitments,
        enc_notes_arr,
        &attached_value_commitment,
        disclosed_value,
        has_mode_b_deposit,
        fee,
        &caller_tag,
        &target_bytes,
        &payload,
    ) {
        Ok(d) => d,
        Err(e) => return Err((400, json!({ "ok": false, "error": e }))),
    };

    // `[DAO-002]` Expand A_hat + FastSigner ONCE after authentication & simulation succeed,
    // derive canonical `"fort:fip103:sponsor-id:v1:"` sponsor_id, and fail closed if
    // `FORT_GRANTS_SPONSOR_ID` mismatches the derived pubkey ID.
    let (a_mat, signer, sponsor_id) = match init_verified_signer_with_override(&seed, configured_sponsor_id) {
        Ok(v) => v,
        Err(e) => return Err((503, json!({ "ok": false, "error": e }))),
    };

    // Query live RPC /status & /sponsor/{id} to pin exact genesis_hash, height, and budget headroom
    let status = match rpc_get_json(chain_id, "/status") {
        Ok(v) => v,
        Err(e) => return Err((502, json!({ "ok": false, "error": format!("failed to query Fortitude RPC /status: {e}") }))),
    };
    let live_chain = status.get("chain_id").and_then(Value::as_u64).unwrap_or(0);
    if live_chain != chain_id {
        return Err((502, json!({ "ok": false, "error": format!("upstream RPC chain_id mismatch ({live_chain} != {chain_id})") })));
    }
    let height = status
        .get("finalized_height")
        .or_else(|| status.get("height"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let genesis_hash = match status
        .get("genesis_hash")
        .ok_or_else(|| "missing genesis_hash from RPC".to_string())
        .and_then(|v| parse_bytes32_field(v, "genesis_hash"))
    {
        Ok(g) => g,
        Err(e) => return Err((502, json!({ "ok": false, "error": e }))),
    };

    let sponsor_id_hex = hex::encode(sponsor_id);
    let budget = match rpc_get_json(chain_id, &format!("/sponsor/{sponsor_id_hex}")) {
        Ok(v) => v,
        Err(e) if e == "NOT_FOUND" => {
            return Err((
                503,
                json!({
                    "ok": false,
                    "error": "Grants DAO gas sponsorship pool is not yet funded on-chain",
                    "sponsor_id": sponsor_id_hex
                }),
            ));
        }
        Err(e) => {
            return Err((
                502,
                json!({
                    "ok": false,
                    "error": format!("failed to verify on-chain sponsor budget: {e}")
                }),
            ));
        }
    };

    let rem_budget = budget
        .get("remaining_budget")
        .and_then(|v| parse_u128_field(v, "remaining_budget").ok())
        .unwrap_or(0);
    let onchain_max_tx = budget
        .get("max_fee_per_tx")
        .and_then(|v| parse_u128_field(v, "max_fee_per_tx").ok())
        .unwrap_or(0);
    let onchain_max_epoch = budget
        .get("max_spend_per_epoch")
        .and_then(|v| parse_u128_field(v, "max_spend_per_epoch").ok())
        .unwrap_or(0);
    let epoch_spent = budget
        .get("epoch_spent")
        .and_then(|v| parse_u128_field(v, "epoch_spent").ok())
        .unwrap_or(0);

    // Enforce the DAO-approved Pool 4 grant caps on FortitudeGrantsDAO::getSponsoredContract(dao)!
    let dao_grant = match fetch_dao_sponsored_grant(chain_id, &dao_contract, &expected_dao_bytes) {
        Ok(g) => g,
        Err(e) => {
            return Err((
                502,
                json!({
                    "ok": false,
                    "error": format!("failed to verify DAO Pool 4 sponsorship grant: {e}")
                }),
            ));
        }
    };
    let now_ms = status
        .get("timestamp_ms")
        .and_then(Value::as_u64)
        .filter(|&t| t > 0)
        .unwrap_or_else(|| wall_clock::now().seconds.saturating_mul(1000));
    if !dao_grant.active || now_ms >= dao_grant.expires_at {
        return Err((
            503,
            json!({
                "ok": false,
                "error": "FortitudeGrantsDAO does not currently have an active Pool 4 sponsorship grant"
            }),
        ));
    }
    let dao_remaining = dao_grant
        .approved_allocation
        .saturating_sub(dao_grant.spent_amount);

    let min_fee_needed = fixed_call_fee(gas_limit);
    let eff_max_tx = onchain_max_tx
        .min(dao_grant.max_fee_per_tx)
        .min(max_fee_per_tx_cfg());
    let eff_max_epoch = onchain_max_epoch.min(dao_grant.max_spend_per_epoch);
    // `[DAO-002]` Tighten co-signed max_sponsored_fee to the exact `fixed_call_fee(gas_limit)`.
    let desired_cap = min_fee_needed;
    if desired_cap > eff_max_tx
        || desired_cap > rem_budget
        || desired_cap > dao_remaining
        || epoch_spent.saturating_add(desired_cap) > eff_max_epoch
    {
        return Err((
            503,
            json!({
                "ok": false,
                "error": "Grants DAO gas sponsorship budget or Pool 4 grant cap is currently exhausted"
            }),
        ));
    }

    let canonical_target_scope = encode_fort_address(&expected_dao_bytes);
    Ok(PreparedSign {
        chain_id,
        height,
        genesis_hash,
        expected_dao_bytes,
        canonical_target_scope,
        unsigned_digest,
        desired_cap,
        a_mat,
        signer,
        sponsor_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sel(sig: &str) -> [u8; 4] {
        let d = sha3_256(sig.as_bytes());
        [d[0], d[1], d[2], d[3]]
    }

    #[test]
    fn dao006_allowlist_blocks_privileged_admin_methods_and_init() {
        assert!(!is_allowed_dao_selector([0, 0, 0, 0]));
        let forbidden = [
            // All 8 dropped v0.9.4 unbounded immediate selectors:
            "authorityAwardGrant(u64)",
            "revokeGrant(u64,bool)",
            "setReputation(tag40,u16,u64,u16)",
            "slashValidatorStanding(tag40)",
            "setPoolQuarterlyCap(u8,uint128)",
            "setGovernanceParams(u64,u64,u16,u16)",
            "executeGovernanceParams()",
            "recordSponsoredUsage(bytes32,uint128)",
            // Legacy tag32 selectors:
            "setReputation(tag32,u16,u64,u16)",
            "slashValidatorStanding(tag32)",
            "syncDecayedReputation(tag32)",
            "proposeGovAction(u8,tag32,u16,u64,u16)",
            "transferGrantAuthority(tag32)",
            // Privileged v0.9.5 bootstrap scheduling & admin selectors:
            "scheduleBootstrapAction(u8,u64,tag40,uint128,u64,u64,bytes32,string,string,string,bytes32)",
            "authorityAwardGrant(u64,string,string,string,bytes32)",
            "revokeGrant(u64,bool,string,string,string,bytes32)",
            "setReputation(tag40,u16,u64,u16,string,string,string,bytes32)",
            "slashValidatorStanding(tag40,string,string,string,bytes32)",
            "setPoolQuarterlyCap(u8,uint128,string,string,string,bytes32)",
            "setGovernanceParams(u64,u64,u16,u16,string,string,string,bytes32)",
            "scheduleSetModerator(tag40,string,string,string,bytes32)",
            "scheduleUnblacklist(tag40,bytes32,string,string,string,bytes32)",
            "scheduleTransferGrantAuthority(tag40,string,string,string,bytes32)",
            "scheduleBridgePool4ToL1(bytes32,bytes32,bytes,bytes,string,string,string,bytes32)",
            "recordSponsoredUsage(bytes32,uint128,string,string,string,bytes32)",
            "scheduleSetAliasRegistry(address,string,string,string,bytes32)",
            "fundPool(u8)",
            "initAuthorityConfig(address,address)",
            "initProxyCore(u64,u64,u64,u16,u16)",
            "initWithGenesis(u64,bytes32,u64,u64,u16,u16)",
            "transferGrantAuthority(tag40)",
            "acceptGrantAuthority(u64)",
            "enablePermissionlessDaoMode()",
            "renounceGrantAuthority()",
            "setModerator(tag40,bool)",
            "setProposalBlacklist(tag40,bool)",
            "setDisplayAddrProposalBlacklist(bytes32,bool)",
        ];
        for sig in forbidden {
            assert!(
                !is_allowed_dao_selector(sel(sig)),
                "privileged or retired method must NOT be gas-sponsored: {sig}"
            );
        }
        let allowed = [
            "registerParticipant(string,string,bytes32,bytes32,bytes,u32,bytes32,bytes)",
            "linkDisplayAddress(bytes32,bytes,bytes)",
            "linkAlias(bytes32,bytes,bytes)",
            "updateReceivingAddress(bytes32,bytes,u32,bytes32,bytes)",
            "syncDecayedReputation(tag40)",
            "refreshMyActivity()",
            "proposeGovAction(u8,tag40,u16,u64,u16)",
            "proposeBountyTopUp(u8,uint128,u8)",
            "govUpdateReputation(u64)",
            "submitProposal(u8,string,string,bytes32,uint128,u16,u64,u64,u8,bytes32,uint128,uint128)",
            "submitProposalWithSplit(u8,string,string,bytes32,uint128,u16,u64,u64,u8,bytes32,uint128,uint128,address,u16,bytes)",
            "castVote(u64,u8)",
            "advanceProposalSnapshot(u64,u64)",
            "advanceProposalTally(u64,u64)",
            "queueProposal(u64)",
            "vetoProposal(u64)",
            "finalizeAndAward(u64)",
            "expireProposal(u64)",
            "approveMilestone(u64)",
            "advanceMilestoneSnapshot(u64,u64)",
            "challengeMilestone(u64)",
            "finalizeMilestone(u64)",
            "claimChallengeBondRefund(u64,u8,bytes)",
            "claimGrantVested(u64,uint128,bytes)",
            "reclaimExpiredGrant(u64)",
            "voteRevokeGrant(u64,bool)",
            "bridgePool4ToL1(bytes32,bytes32,bytes,bytes)",
            "reclaimExpiredSponsorship(bytes32)",
            "recoveryCancelBootstrapAction(u64,string,bytes,bytes)",
            "advanceBootstrapSnapshot(u64,u64)",
            "executeBootstrapAction(u64)",
            "cancelBootstrapAction(u64)",
            "authorityVetoBootstrapAction(u64,string)",
            "expireBootstrapAction(u64)",
            "publicVetoBootstrapAction(u64)",
            "authorityVetoProposal(u64,string)",
        ];
        for sig in allowed {
            assert!(
                is_allowed_dao_selector(sel(sig)),
                "public/participant/DAO method must be allowlisted: {sig}"
            );
        }
    }

    #[test]
    fn dao006_simulation_validator_rejects_reverts_and_errors() {
        assert!(validate_simulation_response(&json!({ "status": "Success", "output_hex": "0x" })).is_ok());
        assert!(validate_simulation_response(&json!({ "success": true, "output": "0x01" })).is_ok());
        assert!(validate_simulation_response(&json!({ "error": "execution reverted" })).is_err());
        assert!(validate_simulation_response(&json!({ "success": false, "revert_reason": "G" })).is_err());
        assert!(validate_simulation_response(&json!({ "reverted": true })).is_err());
        assert!(validate_simulation_response(&json!({ "status": "Reverted" })).is_err());
        assert!(validate_simulation_response(&json!({ "status": { "Reverted": "G" } })).is_err());
        assert!(validate_simulation_response(&json!({ "status": "OutOfGas" })).is_err());
    }

    #[test]
    fn dao005_simulation_request_forwards_exact_gas_limit_and_value() {
        let tag = [0xABu8; 32];
        let payload = [0x11, 0x22, 0x33, 0x44];
        let req_zero = build_simulation_request(DEFAULT_DAO_CONTRACT_4314, &tag, &payload, 350_000, None);
        assert_eq!(req_zero["gas_limit"], json!(350_000));
        assert_eq!(req_zero["value"], json!("0"));
        assert!(req_zero.get("disclosed_value").is_none());

        let req_val = build_simulation_request(
            DEFAULT_DAO_CONTRACT_4314,
            &tag,
            &payload,
            1_250_000,
            Some(500_000_000_000_000_000),
        );
        assert_eq!(req_val["gas_limit"], json!(1_250_000));
        assert_eq!(req_val["value"], json!("500000000000000000"));
        assert_eq!(req_val["disclosed_value"], json!("500000000000000000"));
    }

    #[test]
    fn dao005_atomic_rate_limit_slot_contention_never_exceeds_limit() {
        use std::collections::HashMap;
        use std::sync::{Arc, Barrier, Mutex};

        // 1. Sequential normal traffic up to exact tag_limit (3) and shared ip_limit (5):
        let seq_store: Arc<Mutex<HashMap<(String, String), String>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let ip_limit = 5u64;
        let tag_limit = 3u64;
        let mut seq_ok = 0usize;
        for i in 0..6usize {
            let st = Arc::clone(&seq_store);
            let res = reserve_rate_limit_linearizable_with(
                "rl:ip:deadbeef:100",
                "rl:tag:cafebabe:100",
                ip_limit,
                tag_limit,
                100,
                1_900_000_000_000 + i as u64,
                &format!("seq-a-{i}"),
                |pk, _lim| {
                    let g = st.lock().unwrap();
                    Ok(g.keys().filter(|(k, _)| k == pk).count() as u64)
                },
                |ip_pk, tag_pk, sk, attrs| {
                    let mut g = st.lock().unwrap();
                    g.insert((ip_pk.to_string(), sk.to_string()), attrs.to_string());
                    g.insert((tag_pk.to_string(), sk.to_string()), attrs.to_string());
                    Ok(())
                },
            );
            if res.is_ok() {
                seq_ok += 1;
            }
        }
        assert_eq!(seq_ok, tag_limit as usize, "exact tag_limit must succeed sequentially");

        // Second caller_tag sharing the same IP gets only `ip_limit - tag_limit = 2`:
        let mut seq_ok_b = 0usize;
        for i in 0..6usize {
            let st = Arc::clone(&seq_store);
            let res = reserve_rate_limit_linearizable_with(
                "rl:ip:deadbeef:100",
                "rl:tag:otheruser:100",
                ip_limit,
                tag_limit,
                100,
                1_900_000_000_100 + i as u64,
                &format!("seq-b-{i}"),
                |pk, _lim| {
                    let g = st.lock().unwrap();
                    Ok(g.keys().filter(|(k, _)| k == pk).count() as u64)
                },
                |ip_pk, tag_pk, sk, attrs| {
                    let mut g = st.lock().unwrap();
                    g.insert((ip_pk.to_string(), sk.to_string()), attrs.to_string());
                    g.insert((tag_pk.to_string(), sk.to_string()), attrs.to_string());
                    Ok(())
                },
            );
            if res.is_ok() {
                seq_ok_b += 1;
            }
        }
        assert_eq!(
            seq_ok_b,
            (ip_limit - tag_limit) as usize,
            "shared IP cap must stop second tag at exact ip_limit"
        );

        // 2. Adversarial 16-thread simultaneous thundering herd against a COMPLETELY UNCONDITIONAL
        // KV store (no attribute_not_exists check!): admitted count MUST NEVER exceed `tag_limit`!
        let conc_store: Arc<Mutex<HashMap<(String, String), String>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let threads = 16usize;
        let barrier = Arc::new(Barrier::new(threads));
        let mut handles = Vec::with_capacity(threads);
        for t in 0..threads {
            let st = Arc::clone(&conc_store);
            let bar = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                bar.wait();
                let claim_id = format!("conc-{t:04}");
                reserve_rate_limit_linearizable_with(
                    "rl:ip:burst:200",
                    "rl:tag:burst:200",
                    ip_limit,
                    tag_limit,
                    200,
                    1_900_000_000_000,
                    &claim_id,
                    |pk, _lim| {
                        let g = st.lock().unwrap();
                        Ok(g.keys().filter(|(k, _)| k == pk).count() as u64)
                    },
                    |ip_pk, tag_pk, sk, attrs| {
                        let mut g = st.lock().unwrap();
                        // Unconditional put — mirrors `solid:db@0.1.0` store!
                        g.insert((ip_pk.to_string(), sk.to_string()), attrs.to_string());
                        g.insert((tag_pk.to_string(), sk.to_string()), attrs.to_string());
                        Ok(())
                    },
                )
            }));
        }

        let mut ok_count = 0usize;
        let mut rate_limited = 0usize;
        for h in handles {
            match h.join().unwrap() {
                Ok(()) => ok_count += 1,
                Err((429, _)) => rate_limited += 1,
                Err((code, val)) => panic!("unexpected status {code}: {val}"),
            }
        }
        assert!(
            ok_count <= tag_limit as usize,
            "DAO-005 linearizable rate limiter MUST NEVER admit more than tag_limit ({tag_limit}), got {ok_count}"
        );
        assert_eq!(ok_count + rate_limited, threads);
    }

    #[test]
    fn dao002_and_pq007_guards_sim_preserves_tag_quota_mode_b0_and_rng_503() {
        use std::sync::{Arc, Mutex};

        // 1. Failed dry-run simulation consumes IP quota but MUST NOT consume victim caller_tag quota.
        let ip_hits = Arc::new(Mutex::new(0u64));
        let tag_hits = Arc::new(Mutex::new(0u64));
        let err = reserve_with_ip_sim_tag(
            || {
                let mut g = ip_hits.lock().unwrap();
                *g += 1;
                Ok(())
            },
            || Err((400, json!({ "ok": false, "error": "reverted" }))),
            || {
                let mut g = tag_hits.lock().unwrap();
                *g += 1;
                Ok(())
            },
        )
        .expect_err("failing sim must return error");
        assert_eq!(err.0, 400);
        assert_eq!(*ip_hits.lock().unwrap(), 1);
        assert_eq!(
            *tag_hits.lock().unwrap(),
            0,
            "DAO-002: failed simulation must NEVER burn victim caller_tag quota"
        );

        // 2. Successful simulation consumes both IP and caller_tag quota.
        reserve_with_ip_sim_tag(
            || {
                let mut g = ip_hits.lock().unwrap();
                *g += 1;
                Ok(())
            },
            || Ok(()),
            || {
                let mut g = tag_hits.lock().unwrap();
                *g += 1;
                Ok(())
            },
        )
        .expect("passing sim proceeds to tag quota");
        assert_eq!(*ip_hits.lock().unwrap(), 2);
        assert_eq!(*tag_hits.lock().unwrap(), 1);

        // 3. PQ-007: short CSPRNG output returns 503 instead of silently falling back to rnd=0.
        let seed = [0x44u8; 32];
        let rho = derive_rho_from_seed(&seed);
        let a_mat = PublicAMatrix::expand(&rho);
        let signer = FastSigner::from_seed_with_a(&seed, &a_mat).unwrap();
        let (code_short, body_short) = sign_ticket_with_rng_bounded(
            &signer,
            &a_mat,
            &[0x11u8; 32],
            &[0xAAu8; 16],
            &[0u8; 32],
            &[0u8; 32],
            4314,
            100,
            140,
            1,
            fixed_call_fee(200_000),
            DEFAULT_DAO_CONTRACT_4314,
            DEFAULT_STARTER_SIGN_ATTEMPTS,
        );
        assert_eq!(code_short, 503, "PQ-007: short RNG must fail closed 503");
        let v_short: Value = serde_json::from_slice(&body_short).unwrap();
        assert_eq!(v_short.get("ok").and_then(Value::as_bool), Some(false));
        assert!(v_short.get("retry").is_none());

        // Full 32-byte RNG succeeds internally within configurable bounded attempts and matches exact fixed_call_fee.
        let (code_ok, body_ok) = sign_ticket_with_rng_bounded(
            &signer,
            &a_mat,
            &[0x11u8; 32],
            &[0xBBu8; 32],
            &[0u8; 32],
            &[0u8; 32],
            4314,
            100,
            140,
            1,
            fixed_call_fee(200_000),
            DEFAULT_DAO_CONTRACT_4314,
            MAX_CONFIGURABLE_SIGN_ATTEMPTS,
        );
        assert_eq!(code_ok, 200);
        let v_ok: Value = serde_json::from_slice(&body_ok).unwrap();
        assert_eq!(
            v_ok.get("max_sponsored_fee").and_then(Value::as_str),
            Some(fixed_call_fee(200_000).to_string().as_str())
        );

        // 4. DAO-002: non-empty nullifiers / output_commitments / encrypted_notes / has_mode_b_deposit rejected 403.
        std::env::set_var(
            "FORT_GRANTS_SPONSOR_SEED",
            "1111111111111111111111111111111111111111111111111111111111111111",
        );
        let cast_vote_payload = format!(
            "0x{}010000000000000001",
            hex::encode(&sha3_256(b"castVote(u64,u8)")[0..4])
        );
        let req_with_notes = json!({
            "chain_id": 4314,
            "gas_limit": 250_000,
            "gas_price": 1,
            "read_set": [],
            "write_set": [],
            "kind": {
                "Shielded": {
                    "target_contract": DEFAULT_DAO_CONTRACT_4314,
                    "fee": "0",
                    "anchor_root": "0x".to_string() + &"00".repeat(32),
                    "caller_tag": "0x".to_string() + &"22".repeat(32),
                    "attached_value_commitment": "0x".to_string() + &"00".repeat(32),
                    "nullifiers": ["0x".to_string() + &"33".repeat(32)],
                    "output_commitments": [],
                    "encrypted_notes": [],
                    "payload": cast_vote_payload
                }
            }
        });
        let (code_notes, _) = handle_sponsor_sign_bytes(req_with_notes.to_string().as_bytes(), "1.2.3.4", None);
        assert_eq!(code_notes, 403, "DAO-002: piggybacked shielded notes must return 403");
    }

    #[test]
    fn dao001_allowlist_rejects_legacy_v0810_selectors() {
        let legacy = [
            "registerParticipant(string,string,bytes32,bytes32,bytes,bytes4)",
            "updateReceivingAddress(bytes32,bytes,bytes4)",
            "bridgePool4ToL1(bytes32,bytes32)",
        ];
        for sig in legacy {
            assert!(
                !is_allowed_dao_selector(sel(sig)),
                "DAO-001: legacy v0.8.10 selector must NOT be allowlisted: {sig}"
            );
        }
    }

    #[test]
    fn dao002_canonical_fip103_sponsor_id_derivation_and_override_fail_closed() {
        let seed = [0x21u8; 32];
        let (_a_mat, signer, derived) = init_verified_signer_with_override(&seed, None).unwrap();

        // Must match canonical `SHA3-256("fort:fip103:sponsor-id:v1:" || pk)` (NOT retired `"fort:sponsor:id:v1:"`).
        let mut expected_buf = Vec::with_capacity(DOMAIN_FIP103_SPONSOR_ID.len() + PK_LEN);
        expected_buf.extend_from_slice(b"fort:fip103:sponsor-id:v1:");
        expected_buf.extend_from_slice(&signer.pk);
        let expected = sha3_256(&expected_buf);
        assert_eq!(derived, expected);

        let mut legacy_buf = Vec::with_capacity(19 + PK_LEN);
        legacy_buf.extend_from_slice(b"fort:sponsor:id:v1:");
        legacy_buf.extend_from_slice(&signer.pk);
        assert_ne!(derived, sha3_256(&legacy_buf));

        // Exact matching FORT_GRANTS_SPONSOR_ID override succeeds.
        assert_eq!(
            init_verified_signer_with_override(&seed, Some(expected)).unwrap().2,
            expected
        );

        // Mismatched FORT_GRANTS_SPONSOR_ID override MUST fail closed!
        let mut wrong = expected;
        wrong[0] ^= 0xff;
        assert!(init_verified_signer_with_override(&seed, Some(wrong)).is_err());

        // Malformed or all-zero FORT_GRANTS_SPONSOR_ID MUST fail closed!
        assert!(parse_configured_sponsor_id(Some("not-hex")).is_err());
        assert!(parse_configured_sponsor_id(Some(&"00".repeat(32))).is_err());
        assert_eq!(
            parse_configured_sponsor_id(Some(&format!("0x{}", hex::encode(expected)))).unwrap(),
            Some(expected)
        );
    }

    #[test]
    fn pq004_v17_encrypted_notes_hash_absorbs_kem_alg_and_matches_canonical_spec() {
        // 1. Empty notes list uses V17 `fort:enc-notes:v2:` domain (distinct from legacy `v1:`).
        let empty_v17 = hash_encrypted_notes_v17(&[]).unwrap();
        let mut exp_empty = Vec::new();
        exp_empty.extend_from_slice(b"fort:enc-notes:v2:");
        exp_empty.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(empty_v17, sha3_256(&exp_empty));

        let mut legacy_empty = Vec::new();
        legacy_empty.extend_from_slice(b"fort:enc-notes:v1:");
        legacy_empty.extend_from_slice(&0u32.to_le_bytes());
        assert_ne!(empty_v17, sha3_256(&legacy_empty));

        // 2. Single note digest matches canonical V17 layout and changes when `kem_alg` changes.
        let note_1024 = json!({
            "kem_alg": 2,
            "kem_ciphertext": "0x".to_string() + &"aa".repeat(16),
            "ephemeral_tag": "0x01020304",
            "ciphertext": "0x".to_string() + &"bb".repeat(32),
            "mac": "0x".to_string() + &"cc".repeat(32),
        });
        let note_768 = json!({
            "kem_alg": 1,
            "kem_ciphertext": "0x".to_string() + &"aa".repeat(16),
            "ephemeral_tag": "0x01020304",
            "ciphertext": "0x".to_string() + &"bb".repeat(32),
            "mac": "0x".to_string() + &"cc".repeat(32),
        });
        let note_00 = json!({
            "kem_alg": 0,
            "kem_ciphertext": "0x".to_string() + &"aa".repeat(16),
            "ephemeral_tag": "0x01020304",
            "ciphertext": "0x".to_string() + &"bb".repeat(32),
            "mac": "0x".to_string() + &"cc".repeat(32),
        });
        let note_default = json!({
            "kem_ciphertext": "0x".to_string() + &"aa".repeat(16),
            "ephemeral_tag": "0x01020304",
            "ciphertext": "0x".to_string() + &"bb".repeat(32),
            "mac": "0x".to_string() + &"cc".repeat(32),
        });

        let h_1024 = hash_encrypted_notes_v17(&[note_1024.clone()]).unwrap();
        let h_768 = hash_encrypted_notes_v17(&[note_768.clone()]).unwrap();
        let h_00 = hash_encrypted_notes_v17(&[note_00]).unwrap();
        let h_def = hash_encrypted_notes_v17(&[note_default]).unwrap();

        assert_eq!(h_1024, h_def, "default kem_alg must be ML-KEM-1024 (0x02)");
        assert_ne!(h_1024, h_768, "PQ-004: changing kem_alg 0x02 -> 0x01 MUST change digest");
        assert_ne!(h_768, h_00, "PQ-004: changing kem_alg 0x01 -> 0x00 MUST change digest");

        // Verify byte-for-byte against explicit V17 spec formula
        let mut inner = Vec::new();
        inner.extend_from_slice(b"fort:enc-note:v3:");
        inner.push(0x02u8);
        inner.extend_from_slice(&16u32.to_le_bytes());
        inner.extend_from_slice(&[0xaau8; 16]);
        inner.extend_from_slice(&[1, 2, 3, 4]);
        inner.extend_from_slice(&32u32.to_le_bytes());
        inner.extend_from_slice(&[0xbbu8; 32]);
        inner.extend_from_slice(&[0xccu8; 32]);
        let inner_h = sha3_256(&inner);
        let mut outer = Vec::new();
        outer.extend_from_slice(b"fort:enc-notes:v2:");
        outer.extend_from_slice(&1u32.to_le_bytes());
        outer.extend_from_slice(&inner_h);
        assert_eq!(h_1024, sha3_256(&outer));

        // 3. Full unsigned sponsored body digest changes when note kem_alg changes.
        let dao_b = decode_fort_address(DEFAULT_DAO_CONTRACT_4314).unwrap();
        let d1 = compute_unsigned_sponsored_body_digest_v17(
            4314,
            250_000,
            1,
            &[],
            &[],
            &[0u8; 32],
            &[],
            &[],
            &[note_1024],
            &[0u8; 32],
            None,
            false,
            0,
            &[0x22u8; 32],
            &dao_b,
            &sel("refreshMyActivity()"),
        )
        .unwrap();
        let d2 = compute_unsigned_sponsored_body_digest_v17(
            4314,
            250_000,
            1,
            &[],
            &[],
            &[0u8; 32],
            &[],
            &[],
            &[note_768],
            &[0u8; 32],
            None,
            false,
            0,
            &[0x22u8; 32],
            &dao_b,
            &sel("refreshMyActivity()"),
        )
        .unwrap();
        assert_ne!(d1, d2, "PQ-004: unsigned sponsored body digest MUST depend on kem_alg");
    }

    #[test]
    fn dao003_unauthenticated_victim_caller_tag_rejected_with_zero_quota_and_zero_signing() {
        std::env::set_var(
            "FORT_GRANTS_SPONSOR_SEED",
            "1111111111111111111111111111111111111111111111111111111111111111",
        );
        std::env::remove_var("FORT_GRANTS_SPONSOR_ID");

        let refresh_payload = format!("0x{}", hex::encode(sel("refreshMyActivity()")));
        let victim_tag = [0x99u8; 32];
        let req = json!({
            "chain_id": 4314,
            "gas_limit": 250_000,
            "gas_price": 1,
            "read_set": [],
            "write_set": [],
            "kind": {
                "Shielded": {
                    "target_contract": DEFAULT_DAO_CONTRACT_4314,
                    "fee": "0",
                    "anchor_root": "0x".to_string() + &"00".repeat(32),
                    "caller_tag": format!("0x{}", hex::encode(victim_tag)),
                    "attached_value_commitment": "0x".to_string() + &"00".repeat(32),
                    "nullifiers": [],
                    "output_commitments": [],
                    "encrypted_notes": [],
                    "payload": refresh_payload
                }
            }
        });

        // 1. Unauthenticated request targeting permissionless refreshMyActivity() MUST fail 401!
        let (code, body) = handle_sponsor_sign_bytes(req.to_string().as_bytes(), "1.2.3.4", None);
        assert_eq!(code, 401, "DAO-003: unauthenticated paymaster request MUST return 401");
        let v: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v.get("ok").and_then(Value::as_bool), Some(false));

        // 2. Mismatched gc_ session or gs_ token MUST fail 403 BEFORE tag quota or signing.
        let dao_bytes = decode_fort_address(DEFAULT_DAO_CONTRACT_4314).unwrap();
        let payload_bytes = sel("refreshMyActivity()");
        let wrong_gs_doc = json!({
            "chain_id": 4314,
            "caller_tag": hex::encode([0x11u8; 32]),
            "expires_at_ms": 2_000_000u64,
        })
        .to_string();
        let mut req_gs = req.clone();
        req_gs["sponsor_auth_token"] = json!(format!("gs_{}", "ab".repeat(24)));
        let err_wrong_gs = authorize_sponsor_caller_with(
            None,
            &req_gs,
            4314,
            &dao_bytes,
            &victim_tag,
            &payload_bytes,
            1_000_000,
            |_| unreachable!(),
            |_| Some(wrong_gs_doc.clone()),
            |_| unreachable!(),
        )
        .unwrap_err();
        assert_eq!(err_wrong_gs.0, 403);

        // Matching gs_ token succeeds!
        let ok_gs_doc = json!({
            "chain_id": 4314,
            "caller_tag": hex::encode(victim_tag),
            "expires_at_ms": 2_000_000u64,
        })
        .to_string();
        assert!(authorize_sponsor_caller_with(
            None,
            &req_gs,
            4314,
            &dao_bytes,
            &victim_tag,
            &payload_bytes,
            1_000_000,
            |_| unreachable!(),
            |_| Some(ok_gs_doc),
            |_| unreachable!(),
        )
        .is_ok());

        // 3. Verified ML-DSA-65 caller_auth ownership proof passes for owner and fails 403 for victim/tampered!
        let user_seed = [0x77u8; 32];
        let user_a = PublicAMatrix::expand(&derive_rho_from_seed(&user_seed));
        let user_signer = FastSigner::from_seed_with_a(&user_seed, &user_a).unwrap();
        let ts_ms = 1_000_000u64;
        let framed = build_caller_auth_framed_msg(4314, &dao_bytes, &victim_tag, &payload_bytes, ts_ms);
        let sig = user_signer
            .sign_bounded(&user_a, &framed, FORT_SIG_CONTEXT, &[0x55u8; 32], 0, 64)
            .unwrap()
            .unwrap();
        let mut req_ca = req.clone();
        req_ca["caller_auth"] = json!({
            "public_key_hex": hex::encode(&user_signer.pk),
            "signature_hex": hex::encode(&sig),
            "timestamp_ms": ts_ms,
        });
        assert!(authorize_sponsor_caller_with(
            None,
            &req_ca,
            4314,
            &dao_bytes,
            &victim_tag,
            &payload_bytes,
            ts_ms + 5_000,
            |_| unreachable!(),
            |_| unreachable!(),
            |_| Some(hex::encode(victim_tag)),
        )
        .is_ok());
        // Different on-chain tag -> 403
        assert_eq!(
            authorize_sponsor_caller_with(
                None,
                &req_ca,
                4314,
                &dao_bytes,
                &victim_tag,
                &payload_bytes,
                ts_ms + 5_000,
                |_| unreachable!(),
                |_| unreachable!(),
                |_| Some(hex::encode([0x55u8; 32])),
            )
            .unwrap_err()
            .0,
            403
        );
        // Expired timestamp -> 403
        assert_eq!(
            authorize_sponsor_caller_with(
                None,
                &req_ca,
                4314,
                &dao_bytes,
                &victim_tag,
                &payload_bytes,
                ts_ms + CALLER_AUTH_MAX_SKEW_MS + 1,
                |_| unreachable!(),
                |_| unreachable!(),
                |_| Some(hex::encode(victim_tag)),
            )
            .unwrap_err()
            .0,
            403
        );
    }

    #[test]
    fn pq005_starter_fuel_budget_and_immediate_rnd_zeroization() {
        // 1. Default Starter attempt cap fits cleanly within Starter 10M fuel budget.
        assert!(DEFAULT_STARTER_SIGN_ATTEMPTS >= 1);
        let worst_case_fuel = SIGN_SETUP_EST_FUEL
            + u64::from(DEFAULT_STARTER_SIGN_ATTEMPTS) * SIGN_ATTEMPT_EST_FUEL
            + SIGN_RESERVE_FUEL;
        assert!(
            worst_case_fuel <= STARTER_FUEL_BUDGET,
            "PQ-005: worst-case Starter fuel ({worst_case_fuel}) must fit inside {STARTER_FUEL_BUDGET}"
        );

        // 2. `rnd` MUST be zeroized immediately after signing on BOTH success and exhausted-attempts paths.
        let seed = [0x44u8; 32];
        let a_mat = PublicAMatrix::expand(&derive_rho_from_seed(&seed));
        let signer = FastSigner::from_seed_with_a(&seed, &a_mat).unwrap();

        let mut rnd_ok = [0xBBu8; 32];
        let res_ok = sign_bounded_and_zeroize_rnd(
            &signer,
            &a_mat,
            &[0x11u8; 32],
            FORT_SIG_CONTEXT,
            &mut rnd_ok,
            MAX_CONFIGURABLE_SIGN_ATTEMPTS,
        )
        .unwrap();
        assert!(res_ok.is_some());
        assert_eq!(rnd_ok, [0u8; 32], "PQ-005: rnd MUST be zeroized immediately after signing success");

        // Error path (max_attempts = 0) MUST also zeroize rnd immediately.
        let mut rnd_err = [0xCCu8; 32];
        let res_err = sign_bounded_and_zeroize_rnd(
            &signer,
            &a_mat,
            &[0x11u8; 32],
            FORT_SIG_CONTEXT,
            &mut rnd_err,
            0,
        );
        assert!(res_err.is_err());
        assert_eq!(rnd_err, [0u8; 32], "PQ-005: rnd MUST be zeroized immediately even on signing error");
    }
}
