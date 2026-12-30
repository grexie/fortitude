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

use crate::db;
use crate::http_client;
use crate::mldsa65_fast::{derive_rho_from_seed, FastSigner, PublicAMatrix};
use bech32::{Bech32m, Hrp};
use serde_json::{json, Value};
use sha3::{Digest, Sha3_256};
use wasi::clocks::wall_clock;
use wasi::random::random as wasi_random;
use zeroize::Zeroizing;

pub const DEFAULT_DAO_CONTRACT_4314: &str =
    "fort1y58r73t770q4scmjg5mr68p0gdes5qm9xvm8nwxk8cdfu7a6w4eq7a4f3h";
pub const DEFAULT_DAO_CONTRACT_4134: &str =
    "fort1sngsy2vfvywy290mjtsdcps6nmatn96hjk8rasw3lj8gfw75vngsxdwlcg";

const FORT_SIG_CONTEXT: &[u8] = b"fort:sig:v1";
const SPONSOR_PROFILE_DOMAIN: &[u8] = b"fort:grants:sponsor:v1:";
const TABLE_SPONSOR: &str = "grants_sponsor";
const DEFAULT_MAX_GAS_LIMIT: u64 = 2_000_000;
const MIN_GAS_LIMIT: u64 = 150_000;
const DEFAULT_MAX_FEE_PER_TX: u128 = 50_000_000_000_000_000; // 0.05 FORT ceiling
const DEFAULT_IP_LIMIT_PER_HOUR: u64 = 30;
const DEFAULT_TAG_LIMIT_PER_HOUR: u64 = 20;
const EXPIRY_LEAD_BLOCKS: u64 = 40;
const SIMPLE_CALL_FUEL: u64 = 100_000;
const FIXED_CALL_BASE: u128 = 100_000_000_000;

/// `[DAO-006]` Strict user-only allowlist of `FortitudeGrantsDAO` write method signatures.
/// Privileged/bootstrap admin methods (`authorityAwardGrant`, `setReputation`,
/// `slashValidatorStanding`, `setPoolQuarterlyCap`, `setGovernanceParams`,
/// `transferGrantAuthority`, `enablePermissionlessDaoMode`, `revokeGrant`,
/// `recordSponsoredUsage`, `fundPool`) and `init` (`0x00000000`) are NEVER gas-sponsored.
const ALLOWED_DAO_SIGNATURES: &[&str] = &[
    "registerParticipant(string,string,bytes32,bytes32,bytes,bytes4)",
    "linkDisplayAddress(bytes32,bytes,bytes)",
    "updateReceivingAddress(bytes32,bytes,bytes4)",
    "syncDecayedReputation(tag32)",
    "refreshMyActivity()",
    "proposeGovAction(u8,tag32,u16,u64,u16)",
    "govUpdateReputation(u64)",
    "submitProposal(u8,string,string,bytes32,uint128,u16,u64,u64,u8,bytes32,uint128,uint128)",
    "castVote(u64,u8)",
    "queueProposal(u64)",
    "vetoProposal(u64)",
    "finalizeAndAward(u64)",
    "executeGovernanceParams()",
    "approveMilestone(u64)",
    "challengeMilestone(u64)",
    "claimGrantVested(u64)",
    "voteRevokeGrant(u64,bool)",
    "bridgePool4ToL1(bytes32,bytes32)",
    "reclaimExpiredSponsorship(bytes32)",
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

fn derive_sponsor_id_from_pk(pubkey: &[u8]) -> [u8; 32] {
    let mut id_buf = Vec::with_capacity(20 + pubkey.len());
    id_buf.extend_from_slice(b"fort:sponsor:id:v1:");
    id_buf.extend_from_slice(pubkey);
    sha3_256(&id_buf)
}

fn load_configured_sponsor_id() -> Option<[u8; 32]> {
    let raw = std::env::var("FORT_GRANTS_SPONSOR_ID")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())?;
    let clean = raw
        .strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))
        .unwrap_or(&raw);
    if clean.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(clean, &mut out).ok()?;
    if out.iter().all(|&b| b == 0) {
        return None;
    }
    Some(out)
}

fn resolve_sponsor_id_fast() -> Result<[u8; 32], String> {
    let seed = load_sponsor_seed()?;
    if let Some(id) = load_configured_sponsor_id() {
        return Ok(id);
    }
    let rho = derive_rho_from_seed(&seed);
    let a_mat = PublicAMatrix::expand(&rho);
    let signer = FastSigner::from_seed_with_a(&seed, &a_mat).map_err(|e| e.to_string())?;
    Ok(derive_sponsor_id_from_pk(&signer.pk))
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

fn hash_encrypted_notes(notes: &[Value]) -> Result<[u8; 32], String> {
    let mut outer = Vec::with_capacity(24 + notes.len() * 32);
    outer.extend_from_slice(b"fort:enc-notes:v1:");
    outer.extend_from_slice(&(notes.len() as u32).to_le_bytes());
    for (i, n) in notes.iter().enumerate() {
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
        let mut inner = Vec::with_capacity(24 + kem_ct.len() + 4 + 4 + ct.len() + 32);
        inner.extend_from_slice(b"fort:enc-note:v1:");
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

/// `[DAO-005]` Result of attempting an atomic conditional put / `transact_write` for bounded
/// rate-limit slots (`attribute_not_exists(pk)` semantics).
#[derive(Debug, Clone, PartialEq, Eq)]
enum SlotClaimOutcome {
    Claimed,
    /// Conditional check failed (another concurrent request claimed one of the slots first).
    Contended,
    /// Storage backend error (fail closed with 503).
    StorageError(String),
}

const MAX_SLOT_CLAIM_ATTEMPTS: usize = 8;

fn parse_slot_index(sk: &str) -> Option<u64> {
    sk.strip_prefix("S#").and_then(|s| s.parse::<u64>().ok())
}

fn first_free_slot(occupied: &std::collections::HashSet<u64>, limit: u64) -> Option<u64> {
    (0..limit).find(|idx| !occupied.contains(idx))
}

/// `[DAO-005]` Generic atomic bounded-slot rate-limit reservation engine over deterministic slot
/// indices `0..ip_limit` and `0..tag_limit` using atomic conditional `transact_write`
/// (`attribute_not_exists(pk)`) + post-claim ownership verification so concurrent requests cannot
/// race past the hourly cap.
#[allow(clippy::too_many_arguments)]
fn reserve_rate_limit_slots_with<Q, C, G>(
    ip_pk: &str,
    tag_pk: &str,
    ip_limit: u64,
    tag_limit: u64,
    hour_bucket: u64,
    now_ms: u64,
    claim_id: &str,
    mut query_occupied_slots: Q,
    mut atomic_claim_pair: C,
    mut read_slot_claim_id: G,
) -> Result<(u64, u64), (u16, Value)>
where
    Q: FnMut(&str, u64) -> Result<std::collections::HashSet<u64>, String>,
    C: FnMut(&str, u64, &str, u64, &str) -> SlotClaimOutcome,
    G: FnMut(&str, u64) -> Result<Option<String>, String>,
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

    for _attempt in 0..MAX_SLOT_CLAIM_ATTEMPTS {
        let ip_occ = query_occupied_slots(ip_pk, ip_limit)
            .map_err(|_| storage_err("sponsor rate-limit storage temporarily unavailable"))?;
        let Some(ip_slot) = first_free_slot(&ip_occ, ip_limit) else {
            return Err(ip_429());
        };

        let tag_occ = query_occupied_slots(tag_pk, tag_limit)
            .map_err(|_| storage_err("sponsor rate-limit storage temporarily unavailable"))?;
        let Some(tag_slot) = first_free_slot(&tag_occ, tag_limit) else {
            return Err(tag_429());
        };

        let attrs = json!({
            "_condition": "attribute_not_exists(pk)",
            "hour": hour_bucket,
            "ts_ms": now_ms,
            "claim_id": claim_id,
            "ip_slot": ip_slot,
            "tag_slot": tag_slot,
        })
        .to_string();

        match atomic_claim_pair(ip_pk, ip_slot, tag_pk, tag_slot, &attrs) {
            SlotClaimOutcome::Claimed => {
                // Defense-in-depth: confirm our unique `claim_id` owns BOTH bounded slots under
                // consistent read so even on a non-conditional backend a concurrent overwrite
                // retries on the next free slot instead of silently double-admitting!
                let ip_owner = read_slot_claim_id(ip_pk, ip_slot)
                    .map_err(|_| storage_err("sponsor rate-limit verification unavailable"))?;
                let tag_owner = read_slot_claim_id(tag_pk, tag_slot)
                    .map_err(|_| storage_err("sponsor rate-limit verification unavailable"))?;
                if ip_owner.as_deref() == Some(claim_id) && tag_owner.as_deref() == Some(claim_id) {
                    return Ok((ip_slot, tag_slot));
                }
                // Lost a concurrent race for one of the slots; retry on next free bounded index.
                continue;
            }
            SlotClaimOutcome::Contended => continue,
            SlotClaimOutcome::StorageError(_) => {
                return Err(storage_err("failed to reserve sponsor rate-limit slot"));
            }
        }
    }

    // Re-check whether contention was due to bucket exhaustion -> return accurate 429 vs 429 contention.
    if let Ok(ip_occ) = query_occupied_slots(ip_pk, ip_limit) {
        if first_free_slot(&ip_occ, ip_limit).is_none() {
            return Err(ip_429());
        }
    }
    if let Ok(tag_occ) = query_occupied_slots(tag_pk, tag_limit) {
        if first_free_slot(&tag_occ, tag_limit).is_none() {
            return Err(tag_429());
        }
    }
    Err((
        429,
        json!({
            "ok": false,
            "error": "High concurrent sponsorship rate; please retry shortly."
        }),
    ))
}

/// `[DAO-005]` Atomic, fail-closed per-IP AND per-`caller_tag` hourly rate limiter over bounded
/// slot indices `0..ip_limit` and `0..tag_limit`.
/// Uses deterministic slot keys (`S#0000..S#<limit-1>`) via `db::transact_write` with
/// `attribute_not_exists(pk)` semantics BEFORE ML-DSA-65 signing so:
/// 1. Concurrent requests cannot race past the hourly cap by writing unbounded random SKs,
/// 2. DB errors fail closed (`503`) rather than allowing unlimited sponsorship, and
/// 3. ML-DSA-65 rejection-loop `retry: true` attempts count against the caller's quota.
fn reserve_rate_limit_slot(
    client_ip: &str,
    caller_tag: &[u8; 32],
) -> Result<(), (u16, Value)> {
    let ip_limit = ip_limit_per_hour_cfg();
    let tag_limit = tag_limit_per_hour_cfg();
    let now = wall_clock::now();
    let hour_bucket = now.seconds / 3600;
    let now_ms = now
        .seconds
        .saturating_mul(1000)
        .saturating_add(u64::from(now.nanoseconds) / 1_000_000);

    let ip_hash = hex::encode(&sha3_256(client_ip.as_bytes())[0..8]);
    let tag_hash = hex::encode(&sha3_256(caller_tag)[0..8]);
    let ip_pk = format!("rl:ip:{ip_hash}:{hour_bucket}");
    let tag_pk = format!("rl:tag:{tag_hash}:{hour_bucket}");
    let claim_id = format!(
        "{:016x}{:016x}",
        wasi_random::get_random_u64(),
        wasi_random::get_random_u64()
    );

    reserve_rate_limit_slots_with(
        &ip_pk,
        &tag_pk,
        ip_limit,
        tag_limit,
        hour_bucket,
        now_ms,
        &claim_id,
        |pk, limit| {
            let res = db::query(&db::QueryRequest {
                table: TABLE_SPONSOR.to_string(),
                pk: pk.to_string(),
                sk_prefix: Some("S#".to_string()),
                limit: Some((limit.saturating_add(1)).min(1000) as u32),
                consistent_read: true,
            })?;
            let mut set = std::collections::HashSet::with_capacity(res.items.len());
            for item in res.items {
                if let Some(idx) = item.sk.as_deref().and_then(parse_slot_index) {
                    set.insert(idx);
                }
            }
            Ok(set)
        },
        |ip_pk, ip_slot, tag_pk, tag_slot, attrs| {
            let ops = vec![
                db::TransactItem {
                    table: TABLE_SPONSOR.to_string(),
                    op: db::WriteOp::Put(db::Item {
                        pk: ip_pk.to_string(),
                        sk: Some(format!("S#{ip_slot:04}")),
                        attributes_json: attrs.to_string(),
                    }),
                },
                db::TransactItem {
                    table: TABLE_SPONSOR.to_string(),
                    op: db::WriteOp::Put(db::Item {
                        pk: tag_pk.to_string(),
                        sk: Some(format!("S#{tag_slot:04}")),
                        attributes_json: attrs.to_string(),
                    }),
                },
            ];
            match db::transact_write(&ops) {
                Ok(()) => SlotClaimOutcome::Claimed,
                Err(e) => {
                    let low = e.to_ascii_lowercase();
                    if low.contains("condition") || low.contains("exists") || low.contains("conflict") {
                        SlotClaimOutcome::Contended
                    } else {
                        SlotClaimOutcome::StorageError(e)
                    }
                }
            }
        },
        |pk, slot| {
            let item = db::get_item(
                TABLE_SPONSOR,
                &db::KeyValue {
                    pk: pk.to_string(),
                    sk: Some(format!("S#{slot:04}")),
                },
                true,
            )?;
            Ok(item.and_then(|it| {
                serde_json::from_str::<Value>(&it.attributes_json)
                    .ok()
                    .and_then(|v| v.get("claim_id").and_then(Value::as_str).map(String::from))
            }))
        },
    )
    .map(|_| ())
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
    let sponsor_id = match resolve_sponsor_id_fast() {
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

struct PreparedSign {
    chain_id: u64,
    height: u64,
    genesis_hash: [u8; 32],
    expected_dao_bytes: [u8; 32],
    canonical_target_scope: String,
    unsigned_digest: [u8; 32],
    desired_cap: u128,
}

pub fn handle_sponsor_sign_bytes(req_bytes: &[u8], client_ip: &str) -> (u16, Vec<u8>) {
    let prep = match prepare_sponsor_sign(req_bytes, client_ip) {
        Ok(p) => p,
        Err((code, val)) => {
            return (
                code,
                serde_json::to_vec(&val).unwrap_or_else(|_| b"{}".to_vec()),
            );
        }
    };

    let seed = match load_sponsor_seed() {
        Ok(s) => s,
        Err(e) => {
            return (
                503,
                serde_json::to_vec(&json!({ "ok": false, "error": e }))
                    .unwrap_or_else(|_| b"{}".to_vec()),
            );
        }
    };

    // Pure stateless expansion (~2.4M) + keygen (~2.4M) + 1 attempt (~1.9M) = ~7-8.5M fuel
    // (well inside Solid Hosted Starter's 10M limit with ZERO DynamoDB WCU overhead!).
    let rho = derive_rho_from_seed(&seed);
    let a_mat = PublicAMatrix::expand(&rho);
    let signer = match FastSigner::from_seed_with_a(&seed, &a_mat) {
        Ok(s) => s,
        Err(e) => {
            return (
                500,
                serde_json::to_vec(&json!({ "ok": false, "error": format!("sponsor key init failed: {e}") }))
                    .unwrap_or_else(|_| b"{}".to_vec()),
            );
        }
    };
    let sponsor_id = derive_sponsor_id_from_pk(&signer.pk);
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

    let mut rnd = [0u8; 32];
    let rnd_vec = wasi_random::get_random_bytes(32);
    if rnd_vec.len() == 32 {
        rnd.copy_from_slice(&rnd_vec);
    }
    let max_attempts: u16 = 1;
    match signer.sign_bounded(&a_mat, &sign_digest, FORT_SIG_CONTEXT, &rnd, 0, max_attempts) {
        Ok(Some(sig)) => (
            200,
            render_signed_ticket_json(
                &sponsor_id,
                &profile,
                prep.chain_id,
                prep.height,
                expiry_height,
                sponsor_nonce,
                prep.desired_cap,
                &prep.canonical_target_scope,
                &signer.pk,
                &sig,
            ),
        ),
        Ok(None) => (
            200,
            br#"{"ok":false,"retry":true,"reason":"ml_dsa_rejection_continue"}"#.to_vec(),
        ),
        Err(e) => (
            500,
            serde_json::to_vec(&json!({ "ok": false, "error": format!("ML-DSA-65 sign failed: {e}") }))
                .unwrap_or_else(|_| b"{}".to_vec()),
        ),
    }
}

fn prepare_sponsor_sign(req_bytes: &[u8], client_ip: &str) -> Result<PreparedSign, (u16, Value)> {
    // Cheap validation BEFORE any ML-DSA-65 math or RPC calls so bad requests burn < 100K fuel!
    let sponsor_id = match resolve_sponsor_id_fast() {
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
    let gas_price = match body.get("gas_price").and_then(|v| parse_u128_field(v, "gas_price").ok()) {
        Some(p) if p > 0 => p,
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
    if nullifiers_arr.len() > 2 || out_cms_arr.len() > 2 || out_cms_arr.len() != enc_notes_arr.len() {
        return Err((400, json!({ "ok": false, "error": "invalid shielded note arity" })));
    }
    let mut nullifiers = Vec::with_capacity(nullifiers_arr.len());
    for (i, item) in nullifiers_arr.iter().enumerate() {
        match parse_bytes32_field(item, &format!("nullifiers[{i}]")) {
            Ok(nf) => nullifiers.push(nf),
            Err(e) => return Err((400, json!({ "ok": false, "error": e }))),
        }
    }
    let mut output_commitments = Vec::with_capacity(out_cms_arr.len());
    for (i, item) in out_cms_arr.iter().enumerate() {
        match parse_bytes32_field(item, &format!("output_commitments[{i}]")) {
            Ok(cm) => output_commitments.push(cm),
            Err(e) => return Err((400, json!({ "ok": false, "error": e }))),
        }
    }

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

    // `[DAO-006]` Atomically reserve a fail-closed per-IP + per-caller_tag rate-limit slot
    // BEFORE running dry-run simulation or ML-DSA-65 signing (so rejection retries count too).
    reserve_rate_limit_slot(client_ip, &caller_tag)?;

    // `[DAO-006]` Dry-run simulate the exact DAO call before co-signing any paymaster ticket.
    simulate_dao_call(
        chain_id,
        &dao_contract,
        &caller_tag,
        &payload,
        gas_limit,
        disclosed_value,
    )?;

    // Compute exact non-circular v5 unsigned sponsored body digest matching
    // `fort_crypto::compute_unsigned_sponsored_body_digest_v5` (`ZK-006` / `PQ-004`).
    let enc_notes_hash = match hash_encrypted_notes(enc_notes_arr) {
        Ok(h) => h,
        Err(e) => return Err((400, json!({ "ok": false, "error": e }))),
    };
    let mut acl_buf = Vec::with_capacity(64 + (read_set.len() + write_set.len()) * 40);
    acl_buf.extend_from_slice(b"fort:tx:acl:v1:");
    if let Err(e) = encode_state_keys(&mut acl_buf, read_set, "read_set") {
        return Err((400, json!({ "ok": false, "error": e })));
    }
    if let Err(e) = encode_state_keys(&mut acl_buf, write_set, "write_set") {
        return Err((400, json!({ "ok": false, "error": e })));
    }
    let acl_hash = sha3_256(&acl_buf);

    let mut unsigned_buf = Vec::with_capacity(320 + payload.len());
    unsigned_buf.extend_from_slice(b"fort:fip103:sponsor:body:v5:");
    unsigned_buf.extend_from_slice(&chain_id.to_le_bytes());
    unsigned_buf.extend_from_slice(&gas_limit.to_le_bytes());
    unsigned_buf.extend_from_slice(&gas_price.to_le_bytes());
    unsigned_buf.extend_from_slice(&acl_hash);
    unsigned_buf.push(1);
    unsigned_buf.extend_from_slice(&anchor_root);
    unsigned_buf.extend_from_slice(&(nullifiers.len() as u32).to_le_bytes());
    for nf in &nullifiers {
        unsigned_buf.extend_from_slice(nf);
    }
    unsigned_buf.extend_from_slice(&(output_commitments.len() as u32).to_le_bytes());
    for cm in &output_commitments {
        unsigned_buf.extend_from_slice(cm);
    }
    unsigned_buf.extend_from_slice(&enc_notes_hash);
    unsigned_buf.extend_from_slice(&attached_value_commitment);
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
    unsigned_buf.extend_from_slice(&caller_tag);
    unsigned_buf.push(1);
    unsigned_buf.extend_from_slice(&target_bytes);
    unsigned_buf.push(0); // deploy_salt == None
    unsigned_buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    unsigned_buf.extend_from_slice(&payload);
    let unsigned_digest = sha3_256(&unsigned_buf);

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
    let desired_cap = min_fee_needed
        .saturating_mul(2)
        .min(eff_max_tx)
        .max(min_fee_needed);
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
            "authorityAwardGrant(u64)",
            "setReputation(tag32,u16,u64,u16)",
            "slashValidatorStanding(tag32)",
            "fundPool(u8)",
            "setPoolQuarterlyCap(u8,uint128)",
            "setGovernanceParams(u64,u64,u16,u16)",
            "transferGrantAuthority(tag32)",
            "enablePermissionlessDaoMode()",
            "revokeGrant(u64,bool)",
            "recordSponsoredUsage(bytes32,uint128)",
        ];
        for sig in forbidden {
            assert!(
                !is_allowed_dao_selector(sel(sig)),
                "privileged method must NOT be gas-sponsored: {sig}"
            );
        }
        let allowed = [
            "registerParticipant(string,string,bytes32,bytes32,bytes,bytes4)",
            "linkDisplayAddress(bytes32,bytes,bytes)",
            "syncDecayedReputation(tag32)",
            "submitProposal(u8,string,string,bytes32,uint128,u16,u64,u64,u8,bytes32,uint128,uint128)",
            "castVote(u64,u8)",
            "queueProposal(u64)",
            "vetoProposal(u64)",
            "finalizeAndAward(u64)",
            "approveMilestone(u64)",
            "challengeMilestone(u64)",
            "claimGrantVested(u64)",
            "voteRevokeGrant(u64,bool)",
            "bridgePool4ToL1(bytes32,bytes32)",
            "reclaimExpiredSponsorship(bytes32)",
        ];
        for sig in allowed {
            assert!(
                is_allowed_dao_selector(sel(sig)),
                "public governance method must be allowlisted: {sig}"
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
        use std::collections::{HashMap, HashSet};
        use std::sync::{Arc, Barrier, Mutex};

        // Atomic in-memory conditional-put store simulating DynamoDB `TransactWriteItems`
        // with `attribute_not_exists(pk)` on each `(pk, slot)` pair.
        let store: Arc<Mutex<HashMap<(String, u64), String>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let ip_limit = 5u64;
        let tag_limit = 3u64;
        let threads = 16usize;
        let barrier = Arc::new(Barrier::new(threads));

        let mut handles = Vec::with_capacity(threads);
        for t in 0..threads {
            let st = Arc::clone(&store);
            let bar = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                bar.wait();
                let claim_id = format!("claim-{t}");
                reserve_rate_limit_slots_with(
                    "rl:ip:deadbeef:100",
                    "rl:tag:cafebabe:100",
                    ip_limit,
                    tag_limit,
                    100,
                    1_900_000_000_000,
                    &claim_id,
                    |pk, _lim| {
                        let g = st.lock().unwrap();
                        let occ: HashSet<u64> = g
                            .keys()
                            .filter(|(k, _)| k == pk)
                            .map(|(_, s)| *s)
                            .collect();
                        Ok(occ)
                    },
                    |ip_pk, ip_slot, tag_pk, tag_slot, attrs| {
                        let mut g = st.lock().unwrap();
                        let k1 = (ip_pk.to_string(), ip_slot);
                        let k2 = (tag_pk.to_string(), tag_slot);
                        if g.contains_key(&k1) || g.contains_key(&k2) {
                            return SlotClaimOutcome::Contended;
                        }
                        g.insert(k1, attrs.to_string());
                        g.insert(k2, attrs.to_string());
                        SlotClaimOutcome::Claimed
                    },
                    |pk, slot| {
                        let g = st.lock().unwrap();
                        Ok(g.get(&(pk.to_string(), slot)).and_then(|raw| {
                            serde_json::from_str::<Value>(raw)
                                .ok()
                                .and_then(|v| v.get("claim_id").and_then(Value::as_str).map(String::from))
                        }))
                    },
                )
            }));
        }

        let mut ok_count = 0usize;
        let mut rate_limited = 0usize;
        for h in handles {
            match h.join().unwrap() {
                Ok(_) => ok_count += 1,
                Err((429, _)) => rate_limited += 1,
                Err((code, val)) => panic!("unexpected status {code}: {val}"),
            }
        }
        assert_eq!(ok_count, tag_limit as usize, "exact tag_limit slots must be granted under contention");
        assert_eq!(rate_limited, threads - tag_limit as usize);

        // Now launch 10 more concurrent requests from a SECOND caller_tag sharing the SAME IP:
        // Only `ip_limit - tag_limit = 2` remaining IP slots may succeed!
        let barrier2 = Arc::new(Barrier::new(10));
        let mut handles2 = Vec::new();
        for t in 0..10usize {
            let st = Arc::clone(&store);
            let bar = Arc::clone(&barrier2);
            handles2.push(std::thread::spawn(move || {
                bar.wait();
                let claim_id = format!("claim2-{t}");
                reserve_rate_limit_slots_with(
                    "rl:ip:deadbeef:100",
                    "rl:tag:otheruser:100",
                    ip_limit,
                    tag_limit,
                    100,
                    1_900_000_000_000,
                    &claim_id,
                    |pk, _lim| {
                        let g = st.lock().unwrap();
                        Ok(g.keys().filter(|(k, _)| k == pk).map(|(_, s)| *s).collect())
                    },
                    |ip_pk, ip_slot, tag_pk, tag_slot, attrs| {
                        let mut g = st.lock().unwrap();
                        let k1 = (ip_pk.to_string(), ip_slot);
                        let k2 = (tag_pk.to_string(), tag_slot);
                        if g.contains_key(&k1) || g.contains_key(&k2) {
                            return SlotClaimOutcome::Contended;
                        }
                        g.insert(k1, attrs.to_string());
                        g.insert(k2, attrs.to_string());
                        SlotClaimOutcome::Claimed
                    },
                    |pk, slot| {
                        let g = st.lock().unwrap();
                        Ok(g.get(&(pk.to_string(), slot)).and_then(|raw| {
                            serde_json::from_str::<Value>(raw)
                                .ok()
                                .and_then(|v| v.get("claim_id").and_then(Value::as_str).map(String::from))
                        }))
                    },
                )
            }));
        }
        let ok2 = handles2
            .into_iter()
            .map(|h| h.join().unwrap())
            .filter(Result::is_ok)
            .count();
        assert_eq!(ok2, (ip_limit - tag_limit) as usize, "shared IP cap must stop second tag at exact ip_limit");
    }
}
