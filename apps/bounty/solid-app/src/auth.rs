//! Anonymous WebAuthn Passkey Authentication, 72-Hour Recovery & Grexie Treasury Admin Auth.
//!
//! Security guarantees:
//! - Strictly anonymous researcher accounts: NO passwords, NO email, NO KYC, NO WebAuthn PRF
//!   wallet key derivation (bounty account is never linked to a Honeypot wallet).
//! - Real WebAuthn cryptographic verification: RP ID (`bounty.fortitude.grexie.com`), strict origin,
//!   single-use challenge, mandatory User Verification (`UV = 0x04`) and User Presence (`UP = 0x01`),
//!   backup-flag (`BE`/`BS`) aware sign-count monotonicity, CBOR attestation / COSE P-256 key
//!   extraction, and real P-256 ECDSA signature verification over `authData || SHA-256(clientDataJSON)`.
//! - Researcher self-service: register 2nd passkey (confirming with existing passkey), remove passkey
//!   (must keep >= 1 passkey or unused recovery code; immediately revokes all OAuth MCP tokens),
//!   generate one-time salted SHA3-256 recovery codes (shown once), and 72-hour waiting-period
//!   recovery cancellable by any existing passkey.
//! - Grexie Treasury Admin Auth: authenticated strictly by WebAuthn passkey bound to the operational
//!   Grexie Treasury key currently returned by `GrexieAuthorityRegistryProxy`
//!   (`fort19x42eyx3wuur2sk8p5a32h8dzxva76k5nstjylprpz8jlnam8fwsqm2jm8` on Maranaia 4314 /
//!   `fort12wvfpwlpfy7xt8cq4444jwk3y0xj4k5s208mrdm4hyl5a6rj7qqsdjjz5c` on Mainnet 4134).
//!   NO recovery codes for Grexie Treasury, and automatically revokes ALL admin sessions & admin MCP
//!   tokens whenever `authorityEpoch` increments on-chain!

use crate::anchoring;
use crate::crypto::{self, fip4_selector, sha3_256, tag40_for_self, SessionKeyring};
use crate::oauth;
use crate::runtime;
use crate::storage_crypto::{
    delete_encrypted, get_encrypted_json, put_encrypted_json, query_encrypted_json,
};
use crate::store::{TABLE_ACCOUNTS, TABLE_ADMIN, TABLE_AUTH};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine as _;
use ciborium::value::Value as CborValue;
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use p256::ecdsa::{Signature as P256Signature, VerifyingKey as P256VerifyingKey};
use p256::EncodedPoint;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use sha3::Sha3_256;
use subtle::ConstantTimeEq;

pub const DEFAULT_RP_ID: &str = "bounty.fortitude.grexie.com";
pub const DEFAULT_ORIGIN: &str = "https://bounty.fortitude.grexie.com";

/// Operational `GrexieAuthorityRegistryProxy` addresses per network (`FIP-120`).
pub const GREXIE_AUTHORITY_REGISTRY_4314: &str =
    "fort19x42eyx3wuur2sk8p5a32h8dzxva76k5nstjylprpz8jlnam8fwsqm2jm8";
pub const GREXIE_AUTHORITY_REGISTRY_4134: &str =
    "fort12wvfpwlpfy7xt8cq4444jwk3y0xj4k5s208mrdm4hyl5a6rj7qqsdjjz5c";

/// Pinned Block-0 Maranaia operational `tag40` fallback used before Maranaia v0.9.5 reset is live.
pub const MARANAIA_BLOCK0_OPERATIONAL_TAG40: &str =
    "ft1089gjumo4scg6wt80kjdsog6k2kragsfyefj4p784b9y0tn20b450arjrntbnr";

const DEFAULT_RPC_4314: &str = "https://rpc.testnet-maranaia.fortitude.grexie.com";
const DEFAULT_RPC_4134: &str = "https://rpc.mainnet.fortitude.grexie.com";

pub const CHALLENGE_TTL_MS: u64 = 5 * 60 * 1000; // 5 min
pub const SESSION_TTL_MS: u64 = 7 * 86_400 * 1000; // 7 days for browser passkey session
pub const ADMIN_SESSION_TTL_MS: u64 = 12 * 3_600 * 1000; // 12 hours for Grexie Treasury admin session
pub const RECOVERY_WAIT_MS: u64 = 72 * 3_600 * 1000; // 72-hour waiting period!
pub const RECOVERY_CODE_COUNT: usize = 8;

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_BE: u8 = 0x08;
const FLAG_BS: u8 = 0x10;
const FLAG_AT: u8 = 0x40;

const SCHEMA_ACCOUNT: &str = "account_v1";
const SCHEMA_CRED_INDEX: &str = "cred_index_v1";
const SCHEMA_CHALLENGE: &str = "webauthn_challenge_v1";
const SCHEMA_SESSION: &str = "session_v1";
const SCHEMA_ADMIN_STATE: &str = "admin_authority_v1";
const SCHEMA_ADMIN_TOKEN: &str = "admin_mcp_token_v1";

pub fn rp_id() -> String {
    runtime::env_var("BOUNTY_RP_ID").unwrap_or_else(|| DEFAULT_RP_ID.to_string())
}

pub fn expected_origin() -> String {
    runtime::env_var("BOUNTY_ORIGIN")
        .map(|s| s.trim_end_matches('/').to_string())
        .unwrap_or_else(|| DEFAULT_ORIGIN.to_string())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredPasskey {
    pub credential_id: String,
    pub label: String,
    pub pubkey_sec1_hex: String, // 65-byte uncompressed P-256 SEC1 point
    pub sign_count: u32,
    pub backup_eligible: bool,
    pub backup_state: bool,
    pub created_at_ms: u64,
    pub last_used_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredRecoveryCode {
    pub code_id: String,
    pub salt_hex: String,
    pub hash_hex: String,
    pub used: bool,
    pub used_at_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingRecovery {
    pub recovery_id: String,
    pub initiated_at_ms: u64,
    pub activates_at_ms: u64,
    pub staged_passkey: StoredPasskey,
    pub cancelled: bool,
    pub cancelled_at_ms: Option<u64>,
    pub completed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountRecord {
    pub account_id: String,
    pub role: String, // "researcher" | "grexie_treasury_admin"
    pub created_at_ms: u64,
    pub deleted: bool,
    pub deleted_at_ms: Option<u64>,
    /// Incremented whenever passkeys are removed / recovery completes to invalidate old sessions.
    pub session_version: u64,
    /// For Grexie Treasury admin accounts: bound to exact operational treasury address & epoch.
    pub treasury_address: Option<String>,
    pub bound_authority_epoch: Option<u64>,
    pub passkeys: Vec<StoredPasskey>,
    pub recovery_codes: Vec<StoredRecoveryCode>,
    pub pending_recovery: Option<PendingRecovery>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifiedAssertionReceipt {
    pub credential_id: String,
    pub account_id: String,
    pub role: String,
    pub sign_count: u32,
    pub backup_eligible: bool,
    pub backup_state: bool,
    pub uv: bool,
    pub action: String,
    pub action_digest_hex: String,
    pub authenticator_data_sha3: String,
    pub client_data_sha3: String,
    pub signature_hex: String,
    pub verified_at_ms: u64,
    pub authority_epoch: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionContext {
    pub session_id: String,
    pub account_id: String,
    pub role: String,
    pub session_version: u64,
    pub authority_epoch: Option<u64>,
    pub treasury_address: Option<String>,
    pub expires_at_ms: u64,
    pub auth_kind: String, // "cookie_session" | "admin_mcp_token"
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveTreasuryAuthority {
    pub registry_contract: String,
    pub chain_id: u64,
    pub treasury_address: String,
    pub authority_epoch: u64,
    pub checked_at_ms: u64,
}

// ============================================================================
// Live GrexieAuthorityRegistryProxy Lookup & Epoch Revocation
// ============================================================================

fn active_registry_chain_and_addr() -> (u64, String) {
    let phase = crate::anchoring::current_phase();
    let chain_id = match phase.as_str() {
        "mainnet" => 4134u64,
        _ => runtime::env_var("BOUNTY_AUTHORITY_CHAIN_ID")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(4314),
    };
    let addr = runtime::env_var(&format!("BOUNTY_AUTHORITY_REGISTRY_{chain_id}"))
        .or_else(|| runtime::env_var("BOUNTY_AUTHORITY_REGISTRY_ADDR"))
        .unwrap_or_else(|| {
            if chain_id == 4134 {
                GREXIE_AUTHORITY_REGISTRY_4134.to_string()
            } else {
                GREXIE_AUTHORITY_REGISTRY_4314.to_string()
            }
        });
    (chain_id, addr)
}

pub(crate) fn call_rpc_view_with_timeout(
    chain_id: u64,
    contract: &str,
    data: &[u8],
    timeout_ms: u64,
) -> Result<Vec<u8>, String> {
    let base = runtime::env_var(&format!("FORT_RPC_{chain_id}_URL")).unwrap_or_else(|| {
        if chain_id == 4134 {
            DEFAULT_RPC_4134.to_string()
        } else {
            DEFAULT_RPC_4314.to_string()
        }
    });
    let url = format!("{}/call", base.trim_end_matches('/'));
    let body = serde_json::to_vec(&json!({
        "to": contract,
        "data": format!("0x{}", hex::encode(data)),
        "gas_limit": 500_000u64,
    }))
    .map_err(|e| e.to_string())?;
    let api_key = runtime::env_var("FORT_RPC_API_KEY");
    let mut hdrs: Vec<(&str, &str)> = vec![
        ("accept", "application/json"),
        ("content-type", "application/json"),
    ];
    if let Some(ref k) = api_key {
        hdrs.push(("x-api-key", k.as_str()));
    }
    let resp = runtime::http_request(
        "POST",
        &url,
        &hdrs,
        Some(&body),
        runtime::MAX_HTTP_RESP_BYTES,
        Some(timeout_ms),
    )?;
    if !(200..300).contains(&resp.status) {
        return Err(format!("RPC /call returned HTTP {}", resp.status));
    }
    let v: Value = serde_json::from_slice(&resp.body).map_err(|e| format!("invalid RPC JSON: {e}"))?;
    if let Some(err) = v.get("error").and_then(Value::as_str) {
        return Err(err.to_string());
    }
    if let Some(hex_str) = v
        .get("output_hex")
        .or_else(|| v.get("output"))
        .and_then(Value::as_str)
    {
        return hex::decode(hex_str.trim().trim_start_matches("0x"))
            .map_err(|e| format!("invalid RPC hex output: {e}"));
    }
    Ok(Vec::new())
}

fn call_rpc_view(chain_id: u64, contract: &str, data: &[u8]) -> Result<Vec<u8>, String> {
    call_rpc_view_with_timeout(chain_id, contract, data, 5_000)
}

/// Resolves the live operational Grexie Treasury address & `authorityEpoch` from
/// `GrexieAuthorityRegistryProxy` (or test/operator env override when RPC is offline).
/// Whenever `authorityEpoch` advances compared to stored state, automatically revokes all
/// existing admin sessions and admin MCP tokens!
pub fn resolve_live_treasury_authority() -> Result<LiveTreasuryAuthority, String> {
    let (chain_id, registry_contract) = active_registry_chain_and_addr();
    let now = runtime::now_ms();

    // Support explicit override env vars for deterministic testing or emergency pinning
    let live = if let (Some(epoch_s), Some(addr_s)) = (
        runtime::env_var("BOUNTY_TREASURY_AUTHORITY_EPOCH_OVERRIDE"),
        runtime::env_var("BOUNTY_TREASURY_ADDRESS_OVERRIDE"),
    ) {
        let epoch = epoch_s
            .trim()
            .parse::<u64>()
            .map_err(|_| "invalid BOUNTY_TREASURY_AUTHORITY_EPOCH_OVERRIDE".to_string())?;
        let trimmed = addr_s.trim().to_ascii_lowercase();
        let addr = if trimmed.starts_with("ft1") && trimmed.len() == 65 {
            trimmed
        } else {
            crypto::validate_fort_address(&trimmed)?
        };
        LiveTreasuryAuthority {
            registry_contract,
            chain_id,
            treasury_address: addr,
            authority_epoch: epoch,
            checked_at_ms: now,
        }
    } else {
        // Query live GrexieAuthorityRegistryProxy on-chain via finalized v0.9.5 FIP-4 views:
        // `authorityEpochOf(bytes40)` (0xb7de8fd3) -> u64 LE
        // `authorityOf(bytes40)`      (0x65c4e4f2) -> bytes40 (raw32 || checksum8) -> canonical `ft1...` tag40
        let bounty_proxy_addr = runtime::env_var(&format!("FORT_BOUNTY_CONTRACT_{chain_id}"))
            .unwrap_or_else(|| {
                if chain_id == 4134 {
                    crypto::FORTITUDE_BUG_BOUNTY_PROXY_4134.to_string()
                } else {
                    crypto::FORTITUDE_BUG_BOUNTY_PROXY_4314.to_string()
                }
            });
        let bounty_proxy_32 = crypto::decode_fort_address_bytes(&bounty_proxy_addr)
            .unwrap_or([0u8; 32]);
        let contract_tag40 = tag40_for_self(chain_id, &bounty_proxy_32);

        let mut epoch_call = Vec::with_capacity(4 + 40);
        epoch_call.extend_from_slice(&fip4_selector("authorityEpochOf(bytes40)"));
        epoch_call.extend_from_slice(&contract_tag40);

        let mut auth_call = Vec::with_capacity(4 + 40);
        auth_call.extend_from_slice(&fip4_selector("authorityOf(bytes40)"));
        auth_call.extend_from_slice(&contract_tag40);

        let epoch_out = call_rpc_view(chain_id, &registry_contract, &epoch_call);
        let addr_out = call_rpc_view(chain_id, &registry_contract, &auth_call);
        let parsed_live = match (epoch_out, addr_out) {
            (Ok(eb), Ok(ab))
                if eb.len() >= 8
                    && ab.len() >= 40
                    && !ab[..32].iter().all(|&b| b == 0) =>
            {
                let mut e_arr = [0u8; 8];
                e_arr.copy_from_slice(&eb[..8]);
                let epoch = u64::from_le_bytes(e_arr);
                if epoch >= 1 {
                    let mut tag40_arr = [0u8; 40];
                    tag40_arr.copy_from_slice(&ab[..40]);
                    let treasury_tag40 = crypto::encode_tag40_base36(&tag40_arr);
                    Some(LiveTreasuryAuthority {
                        registry_contract: registry_contract.clone(),
                        chain_id,
                        treasury_address: treasury_tag40,
                        authority_epoch: epoch,
                        checked_at_ms: now,
                    })
                } else {
                    None
                }
            }
            _ => None,
        };

        if let Some(found) = parsed_live {
            found
        } else if anchoring::current_phase() != "mainnet" {
            // Before Maranaia v0.9.5 reset is live, fall back cleanly to pinned Block-0 Maranaia operational tag40.
            let fallback_epoch = runtime::env_var("BOUNTY_DEV_AUTHORITY_EPOCH")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(1);
            LiveTreasuryAuthority {
                registry_contract,
                chain_id,
                treasury_address: MARANAIA_BLOCK0_OPERATIONAL_TAG40.to_string(),
                authority_epoch: fallback_epoch,
                checked_at_ms: now,
            }
        } else if runtime::env_var("BOUNTY_DEV_EPHEMERAL_KEYS").as_deref() == Some("1") {
            let stored_epoch = runtime::env_var("BOUNTY_DEV_AUTHORITY_EPOCH")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(1);
            LiveTreasuryAuthority {
                registry_contract,
                chain_id,
                treasury_address: MARANAIA_BLOCK0_OPERATIONAL_TAG40.to_string(),
                authority_epoch: stored_epoch,
                checked_at_ms: now,
            }
        } else {
            return Err(
                "unable to query live GrexieAuthorityRegistryProxy authorityEpochOf(bytes40)/authorityOf(bytes40)"
                    .into(),
            );
        }
    };

    // Detect epoch advancement and IMMEDIATELY revoke all prior admin sessions & admin MCP tokens!
    let prev = get_encrypted_json(TABLE_ADMIN, "LIVE_AUTHORITY", None, SCHEMA_ADMIN_STATE)?;
    let prev_epoch = prev
        .as_ref()
        .and_then(|v| v.get("authority_epoch"))
        .and_then(Value::as_u64);
    let prev_addr = prev
        .as_ref()
        .and_then(|v| v.get("treasury_address"))
        .and_then(Value::as_str)
        .map(|s| s.to_string());

    let rotated = prev_epoch.map(|pe| live.authority_epoch > pe).unwrap_or(false)
        || prev_addr
            .as_deref()
            .map(|pa| !pa.eq_ignore_ascii_case(&live.treasury_address))
            .unwrap_or(false);

    if rotated {
        revoke_all_admin_sessions_and_tokens(live.authority_epoch)?;
    }

    put_encrypted_json(
        TABLE_ADMIN,
        "LIVE_AUTHORITY",
        None,
        SCHEMA_ADMIN_STATE,
        &serde_json::to_value(&live).unwrap(),
    )?;

    Ok(live)
}

/// Persists an encrypted marker indicating a Grexie Treasury admin passkey has been enrolled
/// for `authority_epoch` so the `/admin` UI hides first-time setup once completed.
fn mark_admin_enrolled(authority_epoch: u64) -> Result<(), String> {
    put_encrypted_json(
        TABLE_ADMIN,
        &format!("ADMIN_ENROLLED#{authority_epoch}"),
        None,
        SCHEMA_ADMIN_STATE,
        &json!({
            "enrolled": true,
            "authority_epoch": authority_epoch,
            "updated_at_ms": runtime::now_ms(),
        }),
    )
}

/// Returns `true` if a Grexie Treasury admin passkey is already enrolled for the active on-chain
/// `authorityEpoch`. Also checks existing `ADMIN_SESSIONS` for the current epoch and backfills the
/// marker seamlessly for previously enrolled admins. Re-enables automatically when `authorityEpoch`
/// rotates on-chain.
pub fn is_admin_setup_complete() -> Result<bool, String> {
    let live = resolve_live_treasury_authority()?;
    if get_encrypted_json(
        TABLE_ADMIN,
        &format!("ADMIN_ENROLLED#{}", live.authority_epoch),
        None,
        SCHEMA_ADMIN_STATE,
    )?
    .is_some()
    {
        return Ok(true);
    }
    let sessions =
        query_encrypted_json(TABLE_AUTH, "ADMIN_SESSIONS", Some("S#"), SCHEMA_SESSION, 20)?;
    for (_, val) in sessions {
        if val.get("authority_epoch").and_then(Value::as_u64) == Some(live.authority_epoch) {
            let _ = mark_admin_enrolled(live.authority_epoch);
            return Ok(true);
        }
    }
    Ok(false)
}

/// Immediately deletes every admin browser session and every admin MCP bearer token with
/// `authority_epoch < new_epoch` (or all admin tokens on rotation).
pub fn revoke_all_admin_sessions_and_tokens(new_epoch: u64) -> Result<u64, String> {
    let mut revoked = 0u64;
    let admin_sessions =
        query_encrypted_json(TABLE_AUTH, "ADMIN_SESSIONS", Some("S#"), SCHEMA_SESSION, 10_000)?;
    for (sk, val) in admin_sessions {
        let ep = val.get("authority_epoch").and_then(Value::as_u64).unwrap_or(0);
        if ep < new_epoch {
            if let Some(sid) = val.get("session_id").and_then(Value::as_str) {
                let _ = delete_encrypted(TABLE_AUTH, &format!("SESSION#{sid}"), None);
            }
            if let Some(sk_s) = sk {
                let _ = delete_encrypted(TABLE_AUTH, "ADMIN_SESSIONS", Some(&sk_s));
            }
            revoked += 1;
        }
    }
    let admin_tokens = query_encrypted_json(
        TABLE_ADMIN,
        "ADMIN_MCP_TOKENS",
        Some("T#"),
        SCHEMA_ADMIN_TOKEN,
        10_000,
    )?;
    for (sk, val) in admin_tokens {
        let ep = val.get("authority_epoch").and_then(Value::as_u64).unwrap_or(0);
        if ep < new_epoch {
            if let Some(tid) = val.get("token_hash").and_then(Value::as_str) {
                let _ = delete_encrypted(TABLE_ADMIN, &format!("ADMIN_TOKEN#{tid}"), None);
            }
            if let Some(sk_s) = sk {
                let _ = delete_encrypted(TABLE_ADMIN, "ADMIN_MCP_TOKENS", Some(&sk_s));
            }
            revoked += 1;
        }
    }
    Ok(revoked)
}

// ============================================================================
// Account Storage Helpers (Encrypted at Rest via separate DB Keyring)
// ============================================================================

pub fn load_account(account_id: &str) -> Result<Option<AccountRecord>, String> {
    let Some(val) = get_encrypted_json(
        TABLE_ACCOUNTS,
        &format!("ACC#{account_id}"),
        None,
        SCHEMA_ACCOUNT,
    )?
    else {
        return Ok(None);
    };
    let acc: AccountRecord =
        serde_json::from_value(val).map_err(|e| format!("corrupt account record: {e}"))?;
    Ok(Some(acc))
}

pub fn save_account(acc: &AccountRecord) -> Result<(), String> {
    put_encrypted_json(
        TABLE_ACCOUNTS,
        &format!("ACC#{}", acc.account_id),
        None,
        SCHEMA_ACCOUNT,
        &serde_json::to_value(acc).map_err(|e| e.to_string())?,
    )
}

fn index_credential(credential_id: &str, account_id: &str) -> Result<(), String> {
    put_encrypted_json(
        TABLE_ACCOUNTS,
        &format!("CRED#{credential_id}"),
        None,
        SCHEMA_CRED_INDEX,
        &json!({ "account_id": account_id, "credential_id": credential_id }),
    )
}

fn unindex_credential(credential_id: &str) -> Result<(), String> {
    delete_encrypted(TABLE_ACCOUNTS, &format!("CRED#{credential_id}"), None)
}

fn lookup_account_by_credential(credential_id: &str) -> Result<Option<AccountRecord>, String> {
    let Some(idx) = get_encrypted_json(
        TABLE_ACCOUNTS,
        &format!("CRED#{credential_id}"),
        None,
        SCHEMA_CRED_INDEX,
    )?
    else {
        return Ok(None);
    };
    let Some(aid) = idx.get("account_id").and_then(Value::as_str) else {
        return Ok(None);
    };
    load_account(aid)
}

// ============================================================================
// WebAuthn Challenge Issuance & Real Cryptographic Verification
// ============================================================================

/// Creates a single-use WebAuthn challenge stored encrypted at rest (5-min TTL).
/// Explicitly omits any `prf` extension so no wallet key can ever be derived!
pub fn create_webauthn_challenge(
    purpose: &str,
    account_id: Option<&str>,
    action: &str,
    action_digest_hex: &str,
) -> Result<Value, String> {
    let challenge_id = format!("wac_{}", runtime::random_hex(16)?);
    let challenge_b64url = runtime::random_base64url(32)?;
    let now = runtime::now_ms();
    let expires_at_ms = now.saturating_add(CHALLENGE_TTL_MS);

    let record = json!({
        "challenge_id": challenge_id,
        "challenge": challenge_b64url,
        "purpose": purpose,
        "account_id": account_id,
        "action": action,
        "action_digest_hex": action_digest_hex,
        "rp_id": rp_id(),
        "origin": expected_origin(),
        "created_at_ms": now,
        "expires_at_ms": expires_at_ms,
    });
    put_encrypted_json(
        TABLE_AUTH,
        &format!("CHALLENGE#{challenge_id}"),
        None,
        SCHEMA_CHALLENGE,
        &record,
    )?;

    let mut opts = json!({
        "challenge_id": challenge_id,
        "challenge": challenge_b64url,
        "rp": { "id": rp_id(), "name": "Fortitude Bug Bounty" },
        "origin": expected_origin(),
        "userVerification": "required",
        "pubKeyCredParams": [{ "type": "public-key", "alg": -7 }],
        "extensions": {},
        "prf_forbidden": true,
        "expires_at_ms": expires_at_ms,
    });

    if purpose == "add_passkey_register" {
        if let Some(aid) = account_id {
            let is_admin = load_account(aid)?
                .map(|acc| acc.role == "grexie_treasury_admin")
                .unwrap_or(false);
            let user_id = B64URL.encode(runtime::random_bytes::<16>()?);
            let tag = runtime::random_hex(3)?;
            // Omit excludeCredentials so platform authenticators (iCloud Keychain / Touch ID /
            // 1Password) do not reject backup passkey creation with WebAuthn InvalidStateError
            // ("The object is in an invalid state."). A fresh random user.id + unique user.name
            // guarantees a separate discoverable passkey, and add_passkey() still rejects any
            // duplicate credential_id server-side.
            opts["user"] = if is_admin {
                json!({
                    "id": user_id,
                    "name": format!("grexie-treasury-admin-{tag}"),
                    "displayName": format!("Grexie Treasury Admin ({tag})"),
                })
            } else {
                json!({
                    "id": user_id,
                    "name": format!("passkey-{tag}"),
                    "displayName": format!("Backup passkey ({tag})"),
                })
            };
        }
    }

    Ok(opts)
}

fn consume_challenge(
    challenge_id: &str,
    expected_purpose: &str,
    expected_account_id: Option<&str>,
    expected_action: Option<&str>,
) -> Result<Value, String> {
    let pk = format!("CHALLENGE#{challenge_id}");
    let Some(ch) = get_encrypted_json(TABLE_AUTH, &pk, None, SCHEMA_CHALLENGE)? else {
        return Err("unknown or already-used WebAuthn challenge".into());
    };
    // Delete atomically immediately so single-use is enforced even if verification fails
    let _ = delete_encrypted(TABLE_AUTH, &pk, None);

    let expires = ch.get("expires_at_ms").and_then(Value::as_u64).unwrap_or(0);
    if runtime::now_ms() > expires {
        return Err("WebAuthn challenge expired".into());
    }
    let purpose = ch.get("purpose").and_then(Value::as_str).unwrap_or("");
    if purpose != expected_purpose {
        return Err(format!(
            "WebAuthn challenge purpose mismatch: expected `{expected_purpose}`, got `{purpose}`"
        ));
    }
    if let Some(exp_acc) = expected_account_id {
        let got = ch.get("account_id").and_then(Value::as_str).unwrap_or("");
        if got != exp_acc {
            return Err("WebAuthn challenge account binding mismatch".into());
        }
    }
    if let Some(exp_act) = expected_action {
        let got = ch.get("action").and_then(Value::as_str).unwrap_or("");
        if got != exp_act {
            return Err("WebAuthn challenge action binding mismatch".into());
        }
    }
    Ok(ch)
}

fn validate_client_data(
    client_data_b64: &str,
    expected_type: &str,
    expected_challenge: &str,
    exp_origin: &str,
) -> Result<Vec<u8>, String> {
    let raw = B64URL
        .decode(client_data_b64.trim())
        .map_err(|_| "invalid clientDataJSON base64url".to_string())?;
    let val: Value = serde_json::from_slice(&raw)
        .map_err(|_| "clientDataJSON is not valid JSON".to_string())?;
    let typ = val.get("type").and_then(Value::as_str).unwrap_or("");
    if typ != expected_type {
        return Err(format!(
            "clientDataJSON type mismatch: expected `{expected_type}`, got `{typ}`"
        ));
    }
    let ch = val.get("challenge").and_then(Value::as_str).unwrap_or("");
    if ch != expected_challenge {
        return Err("clientDataJSON challenge mismatch".into());
    }
    let origin = val
        .get("origin")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim_end_matches('/');
    if origin != exp_origin {
        return Err(format!(
            "clientDataJSON origin mismatch: expected `{exp_origin}`, got `{origin}`"
        ));
    }
    if val
        .get("crossOrigin")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return Err("cross-origin WebAuthn ceremonies are forbidden".into());
    }
    Ok(raw)
}

fn check_rp_id_and_flags(auth_data: &[u8], expected_rp_id: &str) -> Result<(u8, u32), String> {
    if auth_data.len() < 37 {
        return Err("authenticatorData too short (< 37 bytes)".into());
    }
    let expected_rp_hash: [u8; 32] = Sha256::digest(expected_rp_id.as_bytes()).into();
    if auth_data[0..32].ct_eq(&expected_rp_hash).unwrap_u8() != 1 {
        return Err("authenticatorData rpIdHash mismatch".into());
    }
    let flags = auth_data[32];
    if (flags & FLAG_UP) == 0 {
        return Err("WebAuthn User Presence (UP) flag is required".into());
    }
    if (flags & FLAG_UV) == 0 {
        return Err("WebAuthn User Verification (UV) flag is required".into());
    }
    let sign_count = u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);
    Ok((flags, sign_count))
}

fn cbor_map_get<'a>(entries: &'a [(CborValue, CborValue)], key_int: i128) -> Option<&'a CborValue> {
    for (k, v) in entries {
        if let CborValue::Integer(i) = k {
            if i128::from(*i) == key_int {
                return Some(v);
            }
        }
    }
    None
}

fn extract_p256_sec1_from_cose(cose_bytes: &[u8]) -> Result<Vec<u8>, String> {
    let cbor: CborValue = ciborium::de::from_reader(cose_bytes)
        .map_err(|_| "invalid COSE public key CBOR".to_string())?;
    let CborValue::Map(entries) = cbor else {
        return Err("COSE public key must be a CBOR map".into());
    };
    let kty = match cbor_map_get(&entries, 1) {
        Some(CborValue::Integer(i)) => i128::from(*i),
        _ => return Err("COSE key missing kty".into()),
    };
    let alg = match cbor_map_get(&entries, 3) {
        Some(CborValue::Integer(i)) => i128::from(*i),
        _ => return Err("COSE key missing alg".into()),
    };
    let crv = match cbor_map_get(&entries, -1) {
        Some(CborValue::Integer(i)) => i128::from(*i),
        _ => return Err("COSE key missing crv".into()),
    };
    if kty != 2 || alg != -7 || crv != 1 {
        return Err("only ES256 (P-256, kty=2, alg=-7, crv=1) WebAuthn passkeys are supported".into());
    }
    let x = match cbor_map_get(&entries, -2) {
        Some(CborValue::Bytes(b)) if b.len() == 32 => b,
        _ => return Err("COSE P-256 key missing 32-byte x coordinate".into()),
    };
    let y = match cbor_map_get(&entries, -3) {
        Some(CborValue::Bytes(b)) if b.len() == 32 => b,
        _ => return Err("COSE P-256 key missing 32-byte y coordinate".into()),
    };
    let mut sec1 = Vec::with_capacity(65);
    sec1.push(0x04);
    sec1.extend_from_slice(x);
    sec1.extend_from_slice(y);
    let pt = EncodedPoint::from_bytes(&sec1).map_err(|_| "invalid P-256 point encoding")?;
    let _vk = P256VerifyingKey::from_encoded_point(&pt)
        .map_err(|_| "P-256 public key is not on curve")?;
    Ok(sec1)
}

/// Parses & validates a WebAuthn registration (`attestationObject` + `clientDataJSON`).
/// Rejects any `prf` extension output to guarantee zero wallet key derivation!
pub fn verify_registration_payload(
    payload: &Value,
    expected_challenge: &str,
    expected_rp_id: &str,
    exp_origin: &str,
) -> Result<StoredPasskey, String> {
    if let Some(ext) = payload.get("client_extension_results").and_then(Value::as_object) {
        if ext.contains_key("prf") {
            return Err("WebAuthn PRF extension is strictly forbidden on bounty accounts".into());
        }
    }
    let client_data_b64 = payload
        .get("client_data_json")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing client_data_json".to_string())?;
    let att_obj_b64 = payload
        .get("attestation_object")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing attestation_object".to_string())?;
    let _client_data_raw = validate_client_data(
        client_data_b64,
        "webauthn.create",
        expected_challenge,
        exp_origin,
    )?;

    let att_bytes = B64URL
        .decode(att_obj_b64.trim())
        .map_err(|_| "invalid attestation_object base64url".to_string())?;
    let att_cbor: CborValue = ciborium::de::from_reader(att_bytes.as_slice())
        .map_err(|_| "invalid attestationObject CBOR".to_string())?;
    let CborValue::Map(entries) = att_cbor else {
        return Err("attestationObject must be a CBOR map".into());
    };
    let auth_data = entries
        .iter()
        .find_map(|(k, v)| match (k, v) {
            (CborValue::Text(s), CborValue::Bytes(b)) if s == "authData" => Some(b.as_slice()),
            _ => None,
        })
        .ok_or_else(|| "attestationObject missing authData".to_string())?;

    let (flags, sign_count) = check_rp_id_and_flags(auth_data, expected_rp_id)?;
    if (flags & FLAG_AT) == 0 {
        return Err("attestation authData missing AT (attested credential data) flag".into());
    }
    if auth_data.len() < 37 + 16 + 2 {
        return Err("attested credential data truncated".into());
    }
    let cred_id_len = u16::from_be_bytes([auth_data[53], auth_data[54]]) as usize;
    if cred_id_len == 0 || cred_id_len > 1023 || auth_data.len() < 55 + cred_id_len + 8 {
        return Err("invalid credential ID length in authData".into());
    }
    let cred_id_bytes = &auth_data[55..55 + cred_id_len];
    let cred_id_b64 = B64URL.encode(cred_id_bytes);
    if let Some(provided_cid) = payload.get("credential_id").and_then(Value::as_str) {
        if provided_cid.trim() != cred_id_b64 {
            return Err("credential_id does not match attested credential ID".into());
        }
    }
    let cose_slice = &auth_data[55 + cred_id_len..];
    let sec1 = extract_p256_sec1_from_cose(cose_slice)?;

    let label = payload
        .get("label")
        .and_then(Value::as_str)
        .map(|s| s.trim().chars().take(48).collect::<String>())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Passkey".to_string());
    let now = runtime::now_ms();

    Ok(StoredPasskey {
        credential_id: cred_id_b64,
        label,
        pubkey_sec1_hex: hex::encode(sec1),
        sign_count,
        backup_eligible: (flags & FLAG_BE) != 0,
        backup_state: (flags & FLAG_BS) != 0,
        created_at_ms: now,
        last_used_at_ms: now,
    })
}

/// Verifies a WebAuthn assertion against a stored `StoredPasskey`, enforcing RP ID, origin,
/// single-use challenge, `UP` + `UV`, backup-flag-aware `signCount`, and real P-256 ECDSA sig!
pub fn verify_assertion_against_passkey(
    passkey: &mut StoredPasskey,
    account_id: &str,
    role: &str,
    payload: &Value,
    expected_challenge: &str,
    action: &str,
    action_digest_hex: &str,
    authority_epoch: Option<u64>,
) -> Result<VerifiedAssertionReceipt, String> {
    if let Some(ext) = payload.get("client_extension_results").and_then(Value::as_object) {
        if ext.contains_key("prf") {
            return Err("WebAuthn PRF extension is strictly forbidden".into());
        }
    }
    let client_data_b64 = payload
        .get("client_data_json")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing client_data_json".to_string())?;
    let auth_data_b64 = payload
        .get("authenticator_data")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing authenticator_data".to_string())?;
    let sig_b64 = payload
        .get("signature")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing signature".to_string())?;

    let client_data_raw = validate_client_data(
        client_data_b64,
        "webauthn.get",
        expected_challenge,
        &expected_origin(),
    )?;
    let auth_data = B64URL
        .decode(auth_data_b64.trim())
        .map_err(|_| "invalid authenticator_data base64url".to_string())?;
    let sig_bytes = B64URL
        .decode(sig_b64.trim())
        .map_err(|_| "invalid signature base64url".to_string())?;

    let (flags, new_sign_count) = check_rp_id_and_flags(&auth_data, &rp_id())?;
    let new_be = (flags & FLAG_BE) != 0;
    let new_bs = (flags & FLAG_BS) != 0;

    // WebAuthn Level 3 backup-flag & sign-count validation:
    // - BE must remain consistent once established (reject non-BE credential suddenly claiming BS)
    if new_bs && !new_be {
        return Err("invalid WebAuthn backup flags: BS=1 requires BE=1".into());
    }
    // - Cloned hardware authenticator detection: if previous sign_count > 0 or new > 0, enforce
    //   strict monotonic increase (except synced passkeys where both old and new are 0).
    if passkey.sign_count > 0 {
        if new_sign_count == 0 && !new_bs {
            return Err("WebAuthn signCount regressed to 0 on non-backed-up authenticator".into());
        }
        if new_sign_count > 0 && new_sign_count <= passkey.sign_count {
            return Err(format!(
                "WebAuthn signCount replay/clone detected (stored {}, got {})",
                passkey.sign_count, new_sign_count
            ));
        }
    }

    // Verify P-256 ECDSA over SHA-256(authData || SHA-256(clientDataJSON))
    let cd_hash: [u8; 32] = Sha256::digest(&client_data_raw).into();
    let mut signed_data = Vec::with_capacity(auth_data.len() + 32);
    signed_data.extend_from_slice(&auth_data);
    signed_data.extend_from_slice(&cd_hash);
    let prehash: [u8; 32] = Sha256::digest(&signed_data).into();

    let sec1 = hex::decode(&passkey.pubkey_sec1_hex)
        .map_err(|_| "corrupt stored passkey public key".to_string())?;
    let ep = EncodedPoint::from_bytes(&sec1).map_err(|_| "invalid stored SEC1 point")?;
    let vk = P256VerifyingKey::from_encoded_point(&ep)
        .map_err(|_| "invalid stored P-256 verifying key")?;

    let sig = P256Signature::from_der(&sig_bytes)
        .or_else(|_| P256Signature::from_slice(&sig_bytes))
        .map_err(|_| "invalid P-256 WebAuthn signature encoding".to_string())?;
    vk.verify_prehash(&prehash, &sig)
        .map_err(|_| "WebAuthn P-256 signature verification failed".to_string())?;

    let now = runtime::now_ms();
    passkey.sign_count = new_sign_count;
    passkey.backup_eligible = new_be;
    passkey.backup_state = new_bs;
    passkey.last_used_at_ms = now;

    Ok(VerifiedAssertionReceipt {
        credential_id: passkey.credential_id.clone(),
        account_id: account_id.to_string(),
        role: role.to_string(),
        sign_count: new_sign_count,
        backup_eligible: new_be,
        backup_state: new_bs,
        uv: true,
        action: action.to_string(),
        action_digest_hex: action_digest_hex.to_string(),
        authenticator_data_sha3: hex::encode(sha3_256(&auth_data)),
        client_data_sha3: hex::encode(sha3_256(&client_data_raw)),
        signature_hex: hex::encode(&sig_bytes),
        verified_at_ms: now,
        authority_epoch,
    })
}

// ============================================================================
// Session Creation & Verification (HMAC Keyring + Epoch & Version Checks)
// ============================================================================

pub fn issue_session(acc: &AccountRecord, authority_epoch: Option<u64>) -> Result<(String, SessionContext), String> {
    let session_id = format!("bsess_{}", runtime::random_hex(16)?);
    let now = runtime::now_ms();
    let ttl = if acc.role == "grexie_treasury_admin" {
        ADMIN_SESSION_TTL_MS
    } else {
        SESSION_TTL_MS
    };
    let ctx = SessionContext {
        session_id: session_id.clone(),
        account_id: acc.account_id.clone(),
        role: acc.role.clone(),
        session_version: acc.session_version,
        authority_epoch,
        treasury_address: acc.treasury_address.clone(),
        expires_at_ms: now.saturating_add(ttl),
        auth_kind: "cookie_session".to_string(),
    };
    put_encrypted_json(
        TABLE_AUTH,
        &format!("SESSION#{session_id}"),
        None,
        SCHEMA_SESSION,
        &serde_json::to_value(&ctx).map_err(|e| e.to_string())?,
    )?;
    if acc.role == "grexie_treasury_admin" {
        put_encrypted_json(
            TABLE_AUTH,
            "ADMIN_SESSIONS",
            Some(&format!("S#{session_id}")),
            SCHEMA_SESSION,
            &serde_json::to_value(&ctx).map_err(|e| e.to_string())?,
        )?;
    }
    let ring = SessionKeyring::load()?;
    let signed_cookie = ring.sign_token("fort:bounty:session:v1", &session_id)?;
    Ok((signed_cookie, ctx))
}

pub fn verify_session_token(signed_token: &str) -> Result<SessionContext, String> {
    let ring = SessionKeyring::load()?;
    let (_kid, session_id) = ring.verify_token("fort:bounty:session:v1", signed_token)?;
    let Some(val) = get_encrypted_json(
        TABLE_AUTH,
        &format!("SESSION#{session_id}"),
        None,
        SCHEMA_SESSION,
    )?
    else {
        return Err("session revoked or not found".into());
    };
    let ctx: SessionContext =
        serde_json::from_value(val).map_err(|_| "corrupt session record".to_string())?;
    if runtime::now_ms() > ctx.expires_at_ms {
        let _ = delete_encrypted(TABLE_AUTH, &format!("SESSION#{session_id}"), None);
        return Err("session expired".into());
    }
    let Some(acc) = load_account(&ctx.account_id)? else {
        return Err("account not found".into());
    };
    if acc.deleted || acc.session_version != ctx.session_version {
        let _ = delete_encrypted(TABLE_AUTH, &format!("SESSION#{session_id}"), None);
        return Err("session invalidated".into());
    }
    if ctx.role == "grexie_treasury_admin" {
        let live = resolve_live_treasury_authority()?;
        if ctx.authority_epoch != Some(live.authority_epoch)
            || ctx
                .treasury_address
                .as_deref()
                .map(|a| !a.eq_ignore_ascii_case(&live.treasury_address))
                .unwrap_or(true)
        {
            let _ = delete_encrypted(TABLE_AUTH, &format!("SESSION#{session_id}"), None);
            return Err("authority_epoch_rotated: Grexie Treasury session revoked".into());
        }
        let _ = mark_admin_enrolled(live.authority_epoch);
    }
    Ok(ctx)
}

pub fn revoke_session_token(signed_token: &str) -> Result<(), String> {
    let ring = SessionKeyring::load()?;
    if let Ok((_kid, session_id)) = ring.verify_token("fort:bounty:session:v1", signed_token) {
        let _ = delete_encrypted(TABLE_AUTH, &format!("SESSION#{session_id}"), None);
        let _ = delete_encrypted(TABLE_AUTH, "ADMIN_SESSIONS", Some(&format!("S#{session_id}")));
    }
    Ok(())
}

/// Mints a short-lived Admin MCP token strictly bound to the current live `authorityEpoch`
/// (requires a verified Grexie Treasury WebAuthn admin session + fresh passkey assertion).
pub fn mint_admin_mcp_token(
    admin_session: &SessionContext,
    fresh_assertion: &Value,
) -> Result<Value, String> {
    if admin_session.role != "grexie_treasury_admin" {
        return Err("Grexie Treasury admin role required".into());
    }
    let live = resolve_live_treasury_authority()?;
    let receipt = verify_fresh_admin_assertion(
        admin_session,
        fresh_assertion,
        "mint_admin_mcp_token",
        &hex::encode(sha3_256(format!("epoch:{}", live.authority_epoch).as_bytes())),
    )?;

    let raw_secret = format!("badmin_{}", runtime::random_hex(24)?);
    let ring = SessionKeyring::load()?;
    let token = ring.sign_token("fort:bounty:admin-mcp:v1", &raw_secret)?;
    let token_hash = SessionKeyring::hash_opaque_token(&token);
    let now = runtime::now_ms();
    let expires_at_ms = now.saturating_add(ADMIN_SESSION_TTL_MS);

    let doc = json!({
        "token_hash": token_hash,
        "account_id": admin_session.account_id,
        "treasury_address": live.treasury_address,
        "authority_epoch": live.authority_epoch,
        "created_at_ms": now,
        "expires_at_ms": expires_at_ms,
        "assertion_credential_id": receipt.credential_id,
    });
    put_encrypted_json(
        TABLE_ADMIN,
        &format!("ADMIN_TOKEN#{token_hash}"),
        None,
        SCHEMA_ADMIN_TOKEN,
        &doc,
    )?;
    put_encrypted_json(
        TABLE_ADMIN,
        "ADMIN_MCP_TOKENS",
        Some(&format!("T#{token_hash}")),
        SCHEMA_ADMIN_TOKEN,
        &doc,
    )?;

    Ok(json!({
        "admin_mcp_token": token,
        "authority_epoch": live.authority_epoch,
        "treasury_address": live.treasury_address,
        "expires_at_ms": expires_at_ms,
    }))
}

pub fn verify_admin_mcp_token(token: &str) -> Result<SessionContext, String> {
    let ring = SessionKeyring::load()?;
    let (_kid, _raw) = ring.verify_token("fort:bounty:admin-mcp:v1", token)?;
    let token_hash = SessionKeyring::hash_opaque_token(token);
    let Some(doc) = get_encrypted_json(
        TABLE_ADMIN,
        &format!("ADMIN_TOKEN#{token_hash}"),
        None,
        SCHEMA_ADMIN_TOKEN,
    )?
    else {
        return Err("admin MCP token revoked or unknown".into());
    };
    let expires = doc.get("expires_at_ms").and_then(Value::as_u64).unwrap_or(0);
    if runtime::now_ms() > expires {
        let _ = delete_encrypted(TABLE_ADMIN, &format!("ADMIN_TOKEN#{token_hash}"), None);
        return Err("admin MCP token expired".into());
    }
    let live = resolve_live_treasury_authority()?;
    let tok_epoch = doc.get("authority_epoch").and_then(Value::as_u64).unwrap_or(0);
    let tok_addr = doc
        .get("treasury_address")
        .and_then(Value::as_str)
        .unwrap_or("");
    if tok_epoch != live.authority_epoch || !tok_addr.eq_ignore_ascii_case(&live.treasury_address) {
        let _ = delete_encrypted(TABLE_ADMIN, &format!("ADMIN_TOKEN#{token_hash}"), None);
        return Err("authority_epoch_rotated: Admin MCP token automatically revoked".into());
    }
    let account_id = doc
        .get("account_id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let Some(acc) = load_account(&account_id)? else {
        return Err("admin account not found".into());
    };
    if acc.deleted || acc.role != "grexie_treasury_admin" {
        return Err("admin account inactive".into());
    }
    Ok(SessionContext {
        session_id: token_hash,
        account_id,
        role: "grexie_treasury_admin".to_string(),
        session_version: acc.session_version,
        authority_epoch: Some(live.authority_epoch),
        treasury_address: Some(live.treasury_address),
        expires_at_ms: expires,
        auth_kind: "admin_mcp_token".to_string(),
    })
}

// ============================================================================
// High-Level Auth Handlers (Researcher + Grexie Treasury Admin + Recovery)
// ============================================================================

pub fn register_researcher_start() -> Result<Value, String> {
    let mut opts = create_webauthn_challenge("register_researcher", None, "register_researcher", "")?;
    let anon_user_id = B64URL.encode(runtime::random_bytes::<16>()?);
    let tag = runtime::random_hex(3)?;
    opts["user"] = json!({
        "id": anon_user_id,
        "name": format!("researcher-{tag}"),
        "displayName": format!("Researcher {tag}"),
    });
    Ok(opts)
}

pub fn register_researcher_finish(body: &Value) -> Result<(String, Value), String> {
    let challenge_id = body
        .get("challenge_id")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing challenge_id".to_string())?;
    let ch = consume_challenge(challenge_id, "register_researcher", None, None)?;
    let expected_ch = ch.get("challenge").and_then(Value::as_str).unwrap_or("");
    let passkey = verify_registration_payload(body, expected_ch, &rp_id(), &expected_origin())?;

    if lookup_account_by_credential(&passkey.credential_id)?.is_some() {
        return Err("credential_id already registered".into());
    }

    let account_id = format!("res_{}", runtime::random_hex(12)?);
    let now = runtime::now_ms();
    let acc = AccountRecord {
        account_id: account_id.clone(),
        role: "researcher".to_string(),
        created_at_ms: now,
        deleted: false,
        deleted_at_ms: None,
        session_version: 1,
        treasury_address: None,
        bound_authority_epoch: None,
        passkeys: vec![passkey.clone()],
        recovery_codes: Vec::new(),
        pending_recovery: None,
    };
    save_account(&acc)?;
    index_credential(&passkey.credential_id, &account_id)?;
    let (cookie_token, ctx) = issue_session(&acc, None)?;

    Ok((
        cookie_token,
        json!({
            "account_id": account_id,
            "role": "researcher",
            "credential_id": passkey.credential_id,
            "passkey_count": 1,
            "expires_at_ms": ctx.expires_at_ms,
        }),
    ))
}

pub fn login_start(role_hint: &str) -> Result<Value, String> {
    let purpose = if role_hint == "grexie_treasury_admin" {
        "login_admin"
    } else {
        "login_researcher"
    };
    create_webauthn_challenge(purpose, None, purpose, "")
}

pub fn login_finish(body: &Value, is_admin: bool) -> Result<(String, Value), String> {
    let challenge_id = body
        .get("challenge_id")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing challenge_id".to_string())?;
    let credential_id = body
        .get("credential_id")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing credential_id".to_string())?;
    let purpose = if is_admin { "login_admin" } else { "login_researcher" };
    let ch = consume_challenge(challenge_id, purpose, None, None)?;
    let expected_ch = ch.get("challenge").and_then(Value::as_str).unwrap_or("");

    let mut acc = lookup_account_by_credential(credential_id)?
        .ok_or_else(|| "unknown passkey credential".to_string())?;
    if acc.deleted {
        return Err("account has been deleted".into());
    }
    if is_admin && acc.role != "grexie_treasury_admin" {
        return Err("passkey is not a Grexie Treasury admin passkey".into());
    }

    let is_admin_account = acc.role == "grexie_treasury_admin";
    let authority_epoch = if is_admin_account {
        let live = resolve_live_treasury_authority()?;
        if acc
            .treasury_address
            .as_deref()
            .map(|a| !a.eq_ignore_ascii_case(&live.treasury_address))
            .unwrap_or(true)
            || acc.bound_authority_epoch != Some(live.authority_epoch)
        {
            return Err(
                "authority_epoch_rotated: passkey is not bound to the active Grexie Treasury key"
                    .into(),
            );
        }
        Some(live.authority_epoch)
    } else {
        None
    };

    let idx = acc
        .passkeys
        .iter()
        .position(|p| p.credential_id == credential_id)
        .ok_or_else(|| "passkey not active on account".to_string())?;
    let _receipt = verify_assertion_against_passkey(
        &mut acc.passkeys[idx],
        &acc.account_id,
        &acc.role,
        body,
        expected_ch,
        purpose,
        "",
        authority_epoch,
    )?;
    save_account(&acc)?;
    if let Some(ep) = authority_epoch {
        let _ = mark_admin_enrolled(ep);
    }
    let (cookie_token, ctx) = issue_session(&acc, authority_epoch)?;

    Ok((
        cookie_token,
        json!({
            "account_id": acc.account_id,
            "role": acc.role,
            "credential_id": credential_id,
            "authority_epoch": authority_epoch,
            "treasury_address": acc.treasury_address,
            "expires_at_ms": ctx.expires_at_ms,
        }),
    ))
}

fn configured_treasury_signer_address() -> Option<String> {
    if let Some(addr) = runtime::env_var("BOUNTY_TREASURY_SIGNER_ADDRESS") {
        if let Ok(valid) = crypto::validate_fort_address(&addr) {
            return Some(valid);
        }
    }
    if let Some(addr) = runtime::env_var("BOUNTY_TREASURY_ADDRESS_OVERRIDE") {
        if let Ok(valid) = crypto::validate_fort_address(&addr) {
            return Some(valid);
        }
    }
    None
}

fn configured_admin_enroll_secret() -> Option<String> {
    runtime::env_var("BOUNTY_ADMIN_ENROLL_SECRET").filter(|s| s.len() >= 32)
}

/// Starts Grexie Treasury admin passkey registration bound strictly to the live operational
/// authority epoch returned by `GrexieAuthorityRegistryProxy`.
pub fn register_admin_start() -> Result<Value, String> {
    let live = resolve_live_treasury_authority()?;
    let mut opts = create_webauthn_challenge(
        "register_admin",
        None,
        "register_admin",
        &hex::encode(sha3_256(
            format!("{}:{}", live.treasury_address, live.authority_epoch).as_bytes(),
        )),
    )?;
    let ch_str = opts
        .get("challenge")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let admin_user_id = B64URL.encode(runtime::random_bytes::<16>()?);
    opts["user"] = json!({
        "id": admin_user_id,
        "name": "grexie-treasury-admin",
        "displayName": "Grexie Treasury Admin",
    });
    opts["chain_id"] = json!(live.chain_id);
    opts["authority_epoch"] = json!(live.authority_epoch);
    opts["treasury_address"] = json!(live.treasury_address);
    opts["registry_contract"] = json!(live.registry_contract);
    opts["bind_message"] = json!(format!(
        "fort:bounty:admin-passkey-bind:v1:{}:{}:{}",
        live.chain_id, live.authority_epoch, ch_str
    ));
    opts["recovery_codes_allowed"] = json!(false);
    // Expose ONLY booleans for available enrollment proofs — NEVER leak secrets or addresses!
    opts["enroll_methods"] = json!({
        "honeypot_mldsa65": configured_treasury_signer_address().is_some(),
        "enroll_secret": configured_admin_enroll_secret().is_some(),
    });
    Ok(opts)
}

pub fn register_admin_finish(body: &Value) -> Result<(String, Value), String> {
    let live = resolve_live_treasury_authority()?;
    let challenge_id = body
        .get("challenge_id")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing challenge_id".to_string())?;
    let ch = consume_challenge(challenge_id, "register_admin", None, None)?;
    let expected_ch = ch.get("challenge").and_then(Value::as_str).unwrap_or("");

    // Verify cryptographic authorization via EITHER:
    // (a) Honeypot ML-DSA-65 signature matching BOUNTY_TREASURY_SIGNER_ADDRESS (or fort1 override), OR
    // (b) Write-only operator enrollment secret matching BOUNTY_ADMIN_ENROLL_SECRET (>= 32 chars, ct_eq).
    let mut authorized = false;

    if let (Some(pk_hex), Some(sig_hex)) = (
        body.get("treasury_mldsa65_pubkey_hex")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty()),
        body.get("treasury_mldsa65_signature_hex")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty()),
    ) {
        let expected_signer = configured_treasury_signer_address().ok_or_else(|| {
            "Honeypot ML-DSA-65 admin enrollment is not configured (BOUNTY_TREASURY_SIGNER_ADDRESS unset)"
                .to_string()
        })?;
        let pk_bytes = hex::decode(pk_hex.trim().trim_start_matches("0x"))
            .map_err(|_| "invalid treasury_mldsa65_pubkey_hex".to_string())?;
        let sig_bytes = hex::decode(sig_hex.trim().trim_start_matches("0x"))
            .map_err(|_| "invalid treasury_mldsa65_signature_hex".to_string())?;

        // Verify address derivation: fort1 = Bech32m("fort", SHA3-256("fort:addr:v1:" || pk))
        let mut addr_h = Sha3_256::new();
        addr_h.update(b"fort:addr:v1:");
        addr_h.update(&pk_bytes);
        let derived_addr_bytes: [u8; 32] = addr_h.finalize().into();
        let expected_addr_bytes = crypto::decode_fort_address_bytes(&expected_signer)?;
        if derived_addr_bytes.ct_eq(&expected_addr_bytes).unwrap_u8() != 1 {
            return Err(
                "treasury_mldsa65_pubkey_hex does not match authorized Grexie Treasury signer address"
                    .into(),
            );
        }

        let bind_msg = format!(
            "fort:bounty:admin-passkey-bind:v1:{}:{}:{}",
            live.chain_id, live.authority_epoch, expected_ch
        );
        // Support Honeypot `fort_signMessage` (`fort:msg:v1:` + `fort:sig:v1`) as well as direct ML-DSA-65 signing
        let mut framed = Vec::with_capacity(12 + bind_msg.len());
        framed.extend_from_slice(b"fort:msg:v1:");
        framed.extend_from_slice(bind_msg.as_bytes());
        let sig_ok = crate::mldsa65_fast::verify_mldsa65(
            &pk_bytes,
            &framed,
            crypto::FORT_SIG_CONTEXT,
            &sig_bytes,
        ) || crate::mldsa65_fast::verify_mldsa65(
            &pk_bytes,
            bind_msg.as_bytes(),
            crypto::FORT_SIG_CONTEXT,
            &sig_bytes,
        ) || crate::mldsa65_fast::verify_mldsa65(
            &pk_bytes,
            bind_msg.as_bytes(),
            b"",
            &sig_bytes,
        );
        if !sig_ok {
            return Err("invalid ML-DSA-65 treasury ownership signature".into());
        }
        authorized = true;
    } else if let Some(provided_secret) = body
        .get("enroll_secret")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        let expected_secret = configured_admin_enroll_secret().ok_or_else(|| {
            "operator enrollment secret is not enabled or shorter than 32 characters".to_string()
        })?;
        if provided_secret.len() == expected_secret.len()
            && provided_secret
                .as_bytes()
                .ct_eq(expected_secret.as_bytes())
                .unwrap_u8()
                == 1
        {
            authorized = true;
        } else {
            return Err("invalid admin enrollment secret".into());
        }
    }

    if !authorized {
        return Err(
            "admin enrollment requires a valid Honeypot ML-DSA-65 treasury signature or operator enroll_secret"
                .into(),
        );
    }

    let passkey = verify_registration_payload(body, expected_ch, &rp_id(), &expected_origin())?;
    if lookup_account_by_credential(&passkey.credential_id)?.is_some() {
        return Err("credential_id already registered".into());
    }

    let account_id = format!("gtadmin_{}_{}", live.authority_epoch, runtime::random_hex(8)?);
    let now = runtime::now_ms();
    let acc = AccountRecord {
        account_id: account_id.clone(),
        role: "grexie_treasury_admin".to_string(),
        created_at_ms: now,
        deleted: false,
        deleted_at_ms: None,
        session_version: 1,
        treasury_address: Some(live.treasury_address.clone()),
        bound_authority_epoch: Some(live.authority_epoch),
        passkeys: vec![passkey.clone()],
        recovery_codes: Vec::new(), // NEVER allowed for Grexie Treasury!
        pending_recovery: None,
    };
    save_account(&acc)?;
    index_credential(&passkey.credential_id, &account_id)?;
    let _ = mark_admin_enrolled(live.authority_epoch);
    let (cookie_token, ctx) = issue_session(&acc, Some(live.authority_epoch))?;

    Ok((
        cookie_token,
        json!({
            "account_id": account_id,
            "role": "grexie_treasury_admin",
            "treasury_address": live.treasury_address,
            "authority_epoch": live.authority_epoch,
            "credential_id": passkey.credential_id,
            "recovery_codes_allowed": false,
            "expires_at_ms": ctx.expires_at_ms,
        }),
    ))
}

/// Verifies a fresh single-use Grexie Treasury WebAuthn passkey assertion bound to `action` &
/// `action_digest_hex`, also checking live `authorityEpoch`!
pub fn verify_fresh_admin_assertion(
    admin_session: &SessionContext,
    assertion: &Value,
    action: &str,
    action_digest_hex: &str,
) -> Result<VerifiedAssertionReceipt, String> {
    if admin_session.role != "grexie_treasury_admin" {
        return Err("Grexie Treasury admin session required".into());
    }
    let live = resolve_live_treasury_authority()?;
    if admin_session.authority_epoch != Some(live.authority_epoch) {
        return Err("authority_epoch_rotated: please re-authenticate with active Grexie Treasury passkey".into());
    }
    let challenge_id = assertion
        .get("challenge_id")
        .and_then(Value::as_str)
        .ok_or_else(|| "fresh Grexie Treasury passkey assertion missing challenge_id".to_string())?;
    let credential_id = assertion
        .get("credential_id")
        .and_then(Value::as_str)
        .ok_or_else(|| "fresh Grexie Treasury passkey assertion missing credential_id".to_string())?;
    let ch = consume_challenge(
        challenge_id,
        "admin_action",
        Some(&admin_session.account_id),
        Some(action),
    )?;
    let expected_ch = ch.get("challenge").and_then(Value::as_str).unwrap_or("");
    let bound_digest = ch
        .get("action_digest_hex")
        .and_then(Value::as_str)
        .unwrap_or("");
    if !action_digest_hex.is_empty() && bound_digest != action_digest_hex {
        return Err("WebAuthn assertion challenge action_digest mismatch or unbound challenge".into());
    }

    let mut acc = load_account(&admin_session.account_id)?
        .ok_or_else(|| "admin account not found".to_string())?;
    if acc.bound_authority_epoch != Some(live.authority_epoch)
        || acc
            .treasury_address
            .as_deref()
            .map(|a| !a.eq_ignore_ascii_case(&live.treasury_address))
            .unwrap_or(true)
    {
        return Err("authority_epoch_rotated: admin account bound to stale treasury key".into());
    }
    let idx = acc
        .passkeys
        .iter()
        .position(|p| p.credential_id == credential_id)
        .ok_or_else(|| "passkey does not belong to this Grexie Treasury admin account".to_string())?;

    let receipt = verify_assertion_against_passkey(
        &mut acc.passkeys[idx],
        &acc.account_id,
        &acc.role,
        assertion,
        expected_ch,
        action,
        action_digest_hex,
        Some(live.authority_epoch),
    )?;
    save_account(&acc)?;
    Ok(receipt)
}

/// Verifies a fresh assertion from any existing passkey on a researcher's own account.
pub fn verify_fresh_account_assertion(
    account_id: &str,
    assertion: &Value,
    expected_purpose: &str,
    expected_action: &str,
) -> Result<(AccountRecord, VerifiedAssertionReceipt), String> {
    let challenge_id = assertion
        .get("challenge_id")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing challenge_id for fresh passkey confirmation".to_string())?;
    let credential_id = assertion
        .get("credential_id")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing credential_id for fresh passkey confirmation".to_string())?;
    let ch = consume_challenge(
        challenge_id,
        expected_purpose,
        Some(account_id),
        Some(expected_action),
    )?;
    let expected_ch = ch.get("challenge").and_then(Value::as_str).unwrap_or("");
    let mut acc = load_account(account_id)?.ok_or_else(|| "account not found".to_string())?;
    if acc.deleted {
        return Err("account deleted".into());
    }
    let idx = acc
        .passkeys
        .iter()
        .position(|p| p.credential_id == credential_id)
        .ok_or_else(|| "credential_id not found on account".to_string())?;
    let receipt = verify_assertion_against_passkey(
        &mut acc.passkeys[idx],
        &acc.account_id,
        &acc.role,
        assertion,
        expected_ch,
        expected_action,
        "",
        acc.bound_authority_epoch,
    )?;
    save_account(&acc)?;
    Ok((acc, receipt))
}

// ============================================================================
// Researcher Multi-Passkey Management & 72-Hour Recovery Codes
// ============================================================================

/// Registers a 2nd (or Nth) passkey on an existing researcher or Grexie Treasury admin account,
/// requiring confirmation with an existing passkey assertion PLUS the new passkey attestation.
pub fn add_passkey(account_id: &str, body: &Value) -> Result<Value, String> {
    let confirm = body
        .get("existing_passkey_assertion")
        .ok_or_else(|| "existing_passkey_assertion is required to register a new passkey".to_string())?;
    let (mut acc, _receipt) =
        verify_fresh_account_assertion(account_id, confirm, "account_action", "add_passkey")?;
    if acc.role == "grexie_treasury_admin" {
        let live = resolve_live_treasury_authority()?;
        if acc.bound_authority_epoch != Some(live.authority_epoch)
            || acc
                .treasury_address
                .as_deref()
                .map(|a| !a.eq_ignore_ascii_case(&live.treasury_address))
                .unwrap_or(true)
        {
            return Err(
                "authority_epoch_rotated: cannot add backup passkey to rotated Grexie Treasury account"
                    .into(),
            );
        }
    }
    if acc.passkeys.len() >= 10 {
        return Err("maximum 10 passkeys per account".into());
    }
    let new_reg = body
        .get("new_passkey_registration")
        .ok_or_else(|| "missing new_passkey_registration".to_string())?;
    let reg_ch_id = new_reg
        .get("challenge_id")
        .and_then(Value::as_str)
        .ok_or_else(|| "new_passkey_registration missing challenge_id".to_string())?;
    let reg_ch = consume_challenge(reg_ch_id, "add_passkey_register", Some(account_id), None)?;
    let expected_reg_ch = reg_ch.get("challenge").and_then(Value::as_str).unwrap_or("");
    let new_pk =
        verify_registration_payload(new_reg, expected_reg_ch, &rp_id(), &expected_origin())?;
    if lookup_account_by_credential(&new_pk.credential_id)?.is_some() {
        return Err("credential_id already registered".into());
    }
    index_credential(&new_pk.credential_id, account_id)?;
    acc.passkeys.push(new_pk.clone());
    save_account(&acc)?;

    Ok(json!({
        "ok": true,
        "credential_id": new_pk.credential_id,
        "label": new_pk.label,
        "passkey_count": acc.passkeys.len(),
    }))
}

/// Removes a passkey after confirming with an existing passkey.
/// Enforces invariant: account MUST retain `>= 1` passkey OR `>= 1` unused recovery code!
/// Immediately revokes ALL OAuth 2.1 MCP tokens for this account!
pub fn remove_passkey(account_id: &str, body: &Value) -> Result<Value, String> {
    let target_cred_id = body
        .get("credential_id")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing credential_id to remove".to_string())?;
    let confirm = body
        .get("confirm_assertion")
        .ok_or_else(|| "confirm_assertion from an existing passkey is required".to_string())?;
    let (mut acc, _receipt) =
        verify_fresh_account_assertion(account_id, confirm, "account_action", "remove_passkey")?;

    let pos = acc
        .passkeys
        .iter()
        .position(|p| p.credential_id == target_cred_id)
        .ok_or_else(|| "target credential_id not found on account".to_string())?;

    let remaining_passkeys = acc.passkeys.len().saturating_sub(1);
    let unused_recovery = acc.recovery_codes.iter().filter(|c| !c.used).count();
    if remaining_passkeys == 0 && unused_recovery == 0 {
        return Err(
            "cannot remove last passkey without at least one unused recovery code".into(),
        );
    }

    acc.passkeys.remove(pos);
    acc.session_version = acc.session_version.saturating_add(1);
    save_account(&acc)?;
    unindex_credential(target_cred_id)?;

    // Immediately revoke ALL OAuth 2.1 Researcher MCP tokens on passkey removal!
    let revoked_oauth = oauth::revoke_all_tokens_for_account(account_id)?;

    Ok(json!({
        "ok": true,
        "removed_credential_id": target_cred_id,
        "remaining_passkeys": acc.passkeys.len(),
        "unused_recovery_codes": unused_recovery,
        "revoked_oauth_tokens": revoked_oauth,
    }))
}

fn normalize_recovery_code(raw: &str) -> String {
    raw.trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect()
}

fn hash_recovery_code(account_id: &str, salt: &[u8; 16], normalized_code: &str) -> String {
    let mut h = Sha3_256::new();
    h.update(b"fort:bounty:recovery:v1:");
    h.update(account_id.as_bytes());
    h.update(b":");
    h.update(salt);
    h.update(normalized_code.as_bytes());
    hex::encode(h.finalize())
}

/// Generates 8 one-time recovery codes for a researcher account (NEVER allowed for Grexie Treasury!).
/// Plaintext codes are returned ONCE in this response; only salted SHA3-256 hashes are stored!
pub fn generate_recovery_codes(account_id: &str, confirm_assertion: &Value) -> Result<Value, String> {
    let (mut acc, _receipt) = verify_fresh_account_assertion(
        account_id,
        confirm_assertion,
        "account_action",
        "generate_recovery_codes",
    )?;
    if acc.role == "grexie_treasury_admin" {
        return Err("recovery codes are strictly forbidden for Grexie Treasury admin accounts".into());
    }
    let mut plaintext_codes = Vec::with_capacity(RECOVERY_CODE_COUNT);
    let mut stored = Vec::with_capacity(RECOVERY_CODE_COUNT);
    for i in 0..RECOVERY_CODE_COUNT {
        let raw_hex = runtime::random_hex(8)?; // 16 hex chars -> xxxx-xxxx-xxxx-xxxx
        let formatted = format!(
            "{}-{}-{}-{}",
            &raw_hex[0..4],
            &raw_hex[4..8],
            &raw_hex[8..12],
            &raw_hex[12..16]
        );
        let salt = runtime::random_bytes::<16>()?;
        let hash_hex = hash_recovery_code(account_id, &salt, &raw_hex);
        plaintext_codes.push(formatted);
        stored.push(StoredRecoveryCode {
            code_id: format!("rc_{i}"),
            salt_hex: hex::encode(salt),
            hash_hex,
            used: false,
            used_at_ms: None,
        });
    }
    acc.recovery_codes = stored;
    save_account(&acc)?;

    Ok(json!({
        "ok": true,
        "account_id": account_id,
        "shown_once": true,
        "recovery_codes": plaintext_codes,
        "warning": "Store these recovery codes offline. They will never be shown again. Recovery requires a 72-hour waiting period cancellable by any existing passkey.",
    }))
}

/// Initiates account recovery using a one-time recovery code + staged new passkey.
/// Enforces a 72-hour waiting period cancellable by any existing passkey!
/// Explicitly forbidden for Grexie Treasury admin accounts.
pub fn initiate_recovery(body: &Value) -> Result<Value, String> {
    let account_id = body
        .get("account_id")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing account_id".to_string())?;
    let raw_code = body
        .get("recovery_code")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing recovery_code".to_string())?;
    let new_reg = body
        .get("new_passkey_registration")
        .ok_or_else(|| "missing new_passkey_registration".to_string())?;

    let mut acc = load_account(account_id)?.ok_or_else(|| "account not found".to_string())?;
    if acc.deleted {
        return Err("account deleted".into());
    }
    if acc.role == "grexie_treasury_admin" {
        return Err("recovery is strictly forbidden for Grexie Treasury admin accounts".into());
    }

    let norm = normalize_recovery_code(raw_code);
    if norm.len() < 12 {
        return Err("invalid recovery code format".into());
    }
    let mut matched_idx: Option<usize> = None;
    for (idx, rc) in acc.recovery_codes.iter().enumerate() {
        if rc.used {
            continue;
        }
        let salt_vec = hex::decode(&rc.salt_hex).map_err(|_| "corrupt recovery salt")?;
        if salt_vec.len() != 16 {
            continue;
        }
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&salt_vec);
        let cand = hash_recovery_code(account_id, &salt, &norm);
        if cand.as_bytes().ct_eq(rc.hash_hex.as_bytes()).unwrap_u8() == 1 {
            matched_idx = Some(idx);
            break;
        }
    }
    let rc_idx = matched_idx.ok_or_else(|| "invalid or already-used recovery code".to_string())?;

    let reg_ch_id = new_reg
        .get("challenge_id")
        .and_then(Value::as_str)
        .ok_or_else(|| "new_passkey_registration missing challenge_id".to_string())?;
    let reg_ch = consume_challenge(reg_ch_id, "recovery_register", Some(account_id), None)?;
    let expected_ch = reg_ch.get("challenge").and_then(Value::as_str).unwrap_or("");
    let staged_pk =
        verify_registration_payload(new_reg, expected_ch, &rp_id(), &expected_origin())?;
    if lookup_account_by_credential(&staged_pk.credential_id)?.is_some() {
        return Err("credential_id already registered".into());
    }

    let now = runtime::now_ms();
    acc.recovery_codes[rc_idx].used = true;
    acc.recovery_codes[rc_idx].used_at_ms = Some(now);

    let recovery_id = format!("rec_{}", runtime::random_hex(12)?);
    let activates_at_ms = now.saturating_add(RECOVERY_WAIT_MS);
    acc.pending_recovery = Some(PendingRecovery {
        recovery_id: recovery_id.clone(),
        initiated_at_ms: now,
        activates_at_ms,
        staged_passkey: staged_pk,
        cancelled: false,
        cancelled_at_ms: None,
        completed: false,
    });
    save_account(&acc)?;

    Ok(json!({
        "ok": true,
        "recovery_id": recovery_id,
        "account_id": account_id,
        "initiated_at_ms": now,
        "activates_at_ms": activates_at_ms,
        "wait_hours": 72,
        "cancellable_by_existing_passkey": true,
    }))
}

/// Cancels a pending 72-hour recovery using a fresh assertion from ANY existing passkey!
pub fn cancel_recovery(account_id: &str, confirm_assertion: &Value) -> Result<Value, String> {
    let (mut acc, _receipt) = verify_fresh_account_assertion(
        account_id,
        confirm_assertion,
        "account_action",
        "cancel_recovery",
    )?;
    let Some(ref mut pending) = acc.pending_recovery else {
        return Err("no pending recovery to cancel".into());
    };
    if pending.completed {
        return Err("recovery already completed".into());
    }
    pending.cancelled = true;
    pending.cancelled_at_ms = Some(runtime::now_ms());
    let rec_id = pending.recovery_id.clone();
    save_account(&acc)?;
    Ok(json!({
        "ok": true,
        "recovery_id": rec_id,
        "cancelled": true,
    }))
}

/// Completes a pending recovery once the 72-hour waiting period has elapsed without cancellation.
/// SECURITY (`[M-2]`): Activates the staged passkey and revokes all prior sessions/tokens,
/// NEVER minting a session cookie here — the researcher MUST sign in with the newly activated passkey!
pub fn complete_recovery(account_id: &str, recovery_id: &str) -> Result<Value, String> {
    let mut acc = load_account(account_id)?.ok_or_else(|| "account not found".to_string())?;
    if acc.deleted {
        return Err("account deleted".into());
    }
    let Some(pending) = acc.pending_recovery.clone() else {
        return Err("no pending recovery on account".into());
    };
    if pending.recovery_id != recovery_id {
        return Err("recovery_id mismatch".into());
    }
    if pending.cancelled {
        return Err("recovery was cancelled by an existing passkey".into());
    }
    if pending.completed {
        return Err("recovery already completed".into());
    }
    let now = runtime::now_ms();
    if now < pending.activates_at_ms {
        let remaining_secs = (pending.activates_at_ms - now + 999) / 1000;
        return Err(format!(
            "recovery waiting period not elapsed ({remaining_secs} seconds remaining of 72h hold)"
        ));
    }

    let staged = pending.staged_passkey.clone();
    index_credential(&staged.credential_id, account_id)?;
    acc.passkeys.push(staged.clone());
    acc.session_version = acc.session_version.saturating_add(1);
    if let Some(ref mut p) = acc.pending_recovery {
        p.completed = true;
    }
    save_account(&acc)?;
    let _ = oauth::revoke_all_tokens_for_account(account_id);

    Ok(json!({
        "ok": true,
        "activated": true,
        "sign_in_required": true,
        "account_id": account_id,
        "recovery_id": recovery_id,
        "activated_credential_id": staged.credential_id,
    }))
}

/// Deletes a researcher account after fresh passkey confirmation, immediately revoking all
/// sessions & OAuth 2.1 tokens, removing the public profile, and optionally anonymizing prior credits.
pub fn delete_researcher_account(
    account_id: &str,
    confirm_assertion: &Value,
    anonymize_prior_credits: bool,
) -> Result<Value, String> {
    let (mut acc, _receipt) = verify_fresh_account_assertion(
        account_id,
        confirm_assertion,
        "account_action",
        "delete_account",
    )?;
    if acc.role == "grexie_treasury_admin" {
        return Err("Grexie Treasury admin accounts are rotated on-chain via authorityEpoch".into());
    }
    for pk in &acc.passkeys {
        let _ = unindex_credential(&pk.credential_id);
    }
    acc.passkeys.clear();
    acc.recovery_codes.clear();
    acc.deleted = true;
    acc.deleted_at_ms = Some(runtime::now_ms());
    acc.session_version = acc.session_version.saturating_add(1);
    save_account(&acc)?;

    let revoked_oauth = oauth::revoke_all_tokens_for_account(account_id)?;
    let _ = crate::profiles::delete_profile(account_id, anonymize_prior_credits);

    Ok(json!({
        "ok": true,
        "account_id": account_id,
        "deleted": true,
        "revoked_oauth_tokens": revoked_oauth,
        "anonymized_prior_credits": anonymize_prior_credits,
    }))
}

pub fn account_security_summary(account_id: &str) -> Result<Value, String> {
    let acc = load_account(account_id)?.ok_or_else(|| "account not found".to_string())?;
    let passkeys: Vec<Value> = acc
        .passkeys
        .iter()
        .map(|p| {
            json!({
                "credential_id": p.credential_id,
                "label": p.label,
                "sign_count": p.sign_count,
                "backup_eligible": p.backup_eligible,
                "backup_state": p.backup_state,
                "created_at_ms": p.created_at_ms,
                "last_used_at_ms": p.last_used_at_ms,
            })
        })
        .collect();
    let unused_recovery = acc.recovery_codes.iter().filter(|c| !c.used).count();
    let pending_recovery = acc.pending_recovery.as_ref().map(|p| {
        json!({
            "recovery_id": p.recovery_id,
            "initiated_at_ms": p.initiated_at_ms,
            "activates_at_ms": p.activates_at_ms,
            "cancelled": p.cancelled,
            "completed": p.completed,
        })
    });
    Ok(json!({
        "account_id": acc.account_id,
        "role": acc.role,
        "created_at_ms": acc.created_at_ms,
        "passkeys": passkeys,
        "unused_recovery_codes": unused_recovery,
        "recovery_codes_allowed": acc.role != "grexie_treasury_admin",
        "pending_recovery": pending_recovery,
        "authority_epoch": acc.bound_authority_epoch,
        "treasury_address": acc.treasury_address,
    }))
}
