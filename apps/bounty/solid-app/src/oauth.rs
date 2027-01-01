//! Researcher MCP OAuth 2.1 + PKCE (`S256`) + RFC 8628 Device Authorization Flow.
//!
//! - Scopes: `reports:read`, `reports:write`, `payout:write`, `profile:write`.
//! - 30-day revocable tokens (`bt_...`) signed with the rotatable `SessionKeyring` and persisted
//!   encrypted at rest in `solid-storage` / `solid:db`.
//! - Immediately revoked on passkey removal or account deletion (`revoke_all_tokens_for_account`).
//! - Dynamic Client Registration (`POST /oauth/register`) + discovery endpoints
//!   (`/.well-known/oauth-protected-resource`, `/.well-known/oauth-authorization-server`).

use crate::auth;
use crate::crypto::SessionKeyring;
use crate::runtime;
use crate::storage_crypto::{
    delete_encrypted, get_encrypted_json, put_encrypted_json, query_encrypted_json,
};
use crate::store::TABLE_OAUTH;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq;

pub const OAUTH_TOKEN_TTL_MS: u64 = 30 * 86_400 * 1000; // 30 days
pub const OAUTH_REFRESH_TTL_MS: u64 = 90 * 86_400 * 1000; // 90 days (single-use rotating)
pub const AUTH_CODE_TTL_MS: u64 = 10 * 60 * 1000; // 10 min
pub const DEVICE_CODE_TTL_MS: u64 = 10 * 60 * 1000; // 10 min

pub const SCOPE_REPORTS_READ: &str = "reports:read";
pub const SCOPE_REPORTS_WRITE: &str = "reports:write";
pub const SCOPE_PAYOUT_WRITE: &str = "payout:write";
pub const SCOPE_PROFILE_WRITE: &str = "profile:write";
/// Internal optional scope allowed ONLY when approved by a `grexie_treasury_admin` session.
/// NEVER listed in public `ALL_SCOPES` or `/.well-known/*` discovery documents.
pub const SCOPE_ADMIN: &str = "admin";

pub const ALL_SCOPES: &[&str] = &[
    SCOPE_REPORTS_READ,
    SCOPE_REPORTS_WRITE,
    SCOPE_PAYOUT_WRITE,
    SCOPE_PROFILE_WRITE,
];

const SCHEMA_CLIENT: &str = "oauth_client_v1";
const SCHEMA_CODE: &str = "oauth_code_v1";
const SCHEMA_DEVICE: &str = "oauth_device_v1";
const SCHEMA_TOKEN: &str = "oauth_token_v1";
const SCHEMA_REFRESH: &str = "oauth_refresh_v1";

fn default_token_role() -> String {
    "researcher".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthTokenRecord {
    pub token_id: String,
    #[serde(default)]
    pub family_id: String,
    pub token_hash: String,
    pub account_id: String,
    #[serde(default = "default_token_role")]
    pub role: String,
    #[serde(default)]
    pub authority_epoch: Option<u64>,
    pub client_id: String,
    pub client_name: String,
    pub scopes: Vec<String>,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub revoked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthRefreshTokenRecord {
    pub token_id: String,
    pub family_id: String,
    pub refresh_hash: String,
    pub access_token_hash: String,
    pub account_id: String,
    #[serde(default = "default_token_role")]
    pub role: String,
    #[serde(default)]
    pub authority_epoch: Option<u64>,
    pub client_id: String,
    pub client_name: String,
    pub scopes: Vec<String>,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub consumed: bool,
    pub revoked: bool,
}

pub fn normalize_scopes(raw: &str) -> Result<Vec<String>, String> {
    normalize_scopes_for_role(raw, "researcher")
}

/// Normalizes requested OAuth scopes with role-aware handling:
/// - Standard scopes (`reports:read`, `reports:write`, `payout:write`, `profile:write`) are always valid.
/// - Optional `admin` scope is accepted ONLY when `role == "grexie_treasury_admin"` and is silently
///   stripped for non-admin accounts so admin capabilities are never exposed or granted to researchers.
pub fn normalize_scopes_for_role(raw: &str, role: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for part in raw.split(|c: char| c.is_whitespace() || c == ',') {
        let s = part.trim().to_ascii_lowercase();
        if s.is_empty() {
            continue;
        }
        if s == SCOPE_ADMIN {
            if role == "grexie_treasury_admin" && !out.contains(&s) {
                out.push(s);
            }
            continue;
        }
        if !ALL_SCOPES.contains(&s.as_str()) {
            return Err(format!(
                "unsupported OAuth scope `{s}` (allowed: reports:read, reports:write, payout:write, profile:write)"
            ));
        }
        if !out.contains(&s) {
            out.push(s);
        }
    }
    if out.is_empty() {
        out.push(SCOPE_REPORTS_READ.to_string());
    }
    Ok(out)
}

pub fn protected_resource_metadata() -> Value {
    let origin = auth::expected_origin();
    json!({
        "resource": format!("{origin}/mcp"),
        "authorization_servers": [origin],
        "scopes_supported": ALL_SCOPES,
        "bearer_methods_supported": ["header"],
    })
}

pub fn authorization_server_metadata() -> Value {
    let origin = auth::expected_origin();
    json!({
        "issuer": origin,
        "authorization_endpoint": format!("{origin}/oauth/authorize"),
        "token_endpoint": format!("{origin}/oauth/token"),
        "device_authorization_endpoint": format!("{origin}/oauth/device"),
        "registration_endpoint": format!("{origin}/oauth/register"),
        "revocation_endpoint": format!("{origin}/oauth/revoke"),
        "response_types_supported": ["code"],
        "grant_types_supported": [
            "authorization_code",
            "refresh_token",
            "urn:ietf:params:oauth:grant-type:device_code"
        ],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "scopes_supported": ALL_SCOPES,
    })
}

/// Strictly validates an OAuth 2.1 `redirect_uri` (`[H-2]`):
/// - Rejects fragments (`#`), embedded credentials (`@`), control chars, whitespace, `javascript:`,
///   `data:`, `file:`, and arbitrary custom schemes.
/// - Permits ONLY `https://<public-domain>[:port][/path...]` (no raw IPv4/IPv6 literals or
///   `localhost`) OR loopback HTTP (`http://127.0.0.1`, `http://localhost`, `http://[::1]`) for
///   local Researcher MCP clients.
pub fn validate_redirect_uri(raw: &str) -> Result<String, String> {
    let uri = raw.trim();
    if uri.is_empty() || uri.len() > 2048 {
        return Err("redirect_uri must be 1..=2048 bytes".into());
    }
    if uri.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("redirect_uri contains illegal whitespace or control characters".into());
    }
    if uri.contains('#') {
        return Err("redirect_uri must not contain a fragment (#)".into());
    }

    let (is_https, rest) = if let Some(r) = uri.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = uri.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(
            "redirect_uri scheme must be https:// (public host) or http:// (loopback only)".into(),
        );
    };

    let authority_end = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() {
        return Err("redirect_uri missing host".into());
    }
    if authority.contains('@') {
        return Err("redirect_uri must not contain embedded userinfo/credentials (@)".into());
    }

    let (host, port_opt) = if let Some(after_open) = authority.strip_prefix('[') {
        let close = after_open
            .find(']')
            .ok_or_else(|| "redirect_uri has unclosed IPv6 host bracket".to_string())?;
        let ipv6 = &after_open[..close];
        let tail = &after_open[close + 1..];
        let port = if tail.is_empty() {
            None
        } else if let Some(p) = tail.strip_prefix(':') {
            Some(p)
        } else {
            return Err("redirect_uri has malformed IPv6 authority".into());
        };
        (format!("[{ipv6}]"), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        (h.to_ascii_lowercase(), Some(p))
    } else {
        (authority.to_ascii_lowercase(), None)
    };

    if let Some(p) = port_opt {
        let port_num: u16 = p
            .parse()
            .map_err(|_| "redirect_uri contains invalid port number".to_string())?;
        if port_num == 0 {
            return Err("redirect_uri port must be 1..=65535".into());
        }
    }

    let is_loopback = host == "127.0.0.1" || host == "localhost" || host == "[::1]";
    if !is_https {
        if !is_loopback {
            return Err(
                "http:// redirect_uri is restricted to loopback (127.0.0.1, localhost, [::1])"
                    .into(),
            );
        }
        return Ok(uri.to_string());
    }

    // For https://, require a valid public DNS hostname (reject raw IPv4/IPv6 & loopback/local)
    if is_loopback || host.starts_with('[') {
        return Err("https:// redirect_uri must use a public DNS hostname (not IP/loopback)".into());
    }
    if host.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return Err("https:// redirect_uri must not use a raw IPv4 address".into());
    }
    if !host.contains('.')
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return Err("https:// redirect_uri must use a valid public hostname".into());
    }

    Ok(uri.to_string())
}

/// OAuth 2.1 Dynamic Client Registration (RFC 7591, `POST /oauth/register`).
pub fn register_client(body: &Value) -> Result<Value, String> {
    let client_name = body
        .get("client_name")
        .and_then(Value::as_str)
        .map(|s| s.trim().chars().take(64).collect::<String>())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "MCP Client".to_string());
    let raw_uris = body
        .get("redirect_uris")
        .and_then(Value::as_array)
        .ok_or_else(|| "redirect_uris array is required".to_string())?;
    if raw_uris.is_empty() || raw_uris.len() > 16 {
        return Err("redirect_uris must include 1..=16 valid URIs".into());
    }
    let mut redirect_uris = Vec::with_capacity(raw_uris.len());
    for item in raw_uris {
        let s = item
            .as_str()
            .ok_or_else(|| "redirect_uris entries must be strings".to_string())?;
        let valid = validate_redirect_uri(s)?;
        if !redirect_uris.contains(&valid) {
            redirect_uris.push(valid);
        }
    }

    let allowed_grants = [
        "authorization_code",
        "refresh_token",
        "urn:ietf:params:oauth:grant-type:device_code",
    ];
    let grant_types: Vec<String> = body
        .get("grant_types")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .filter(|g| allowed_grants.contains(g))
                .map(|s| s.to_string())
                .collect::<Vec<_>>()
        })
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| vec!["authorization_code".to_string()]);

    let response_types: Vec<String> = body
        .get("response_types")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .filter(|r| *r == "code")
                .map(|s| s.to_string())
                .collect::<Vec<_>>()
        })
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| vec!["code".to_string()]);

    let client_id = format!("bcli_{}", runtime::random_hex(12)?);
    let now = runtime::now_ms();
    let mut rec = json!({
        "client_id": client_id,
        "client_name": client_name,
        "redirect_uris": redirect_uris,
        "grant_types": grant_types,
        "response_types": response_types,
        "token_endpoint_auth_method": "none",
        "client_id_issued_at": now / 1000,
        "created_at_ms": now,
    });
    if let Some(scope_s) = body
        .get("scope")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
    {
        if let Ok(norm) = normalize_scopes(scope_s) {
            rec["scope"] = json!(norm.join(" "));
        }
    }
    put_encrypted_json(
        TABLE_OAUTH,
        &format!("CLIENT#{client_id}"),
        None,
        SCHEMA_CLIENT,
        &rec,
    )?;
    Ok(rec)
}

/// Looks up a registered OAuth 2.1 client and verifies an exact `redirect_uri` allowlist match
/// for display on the `/oauth/authorize` consent screen (`GET /api/oauth/client`).
pub fn lookup_registered_client_for_consent(
    client_id: &str,
    redirect_uri: &str,
) -> Result<Value, String> {
    let cid = client_id.trim();
    if cid.is_empty() {
        return Err("missing client_id".into());
    }
    let Some(client) =
        get_encrypted_json(TABLE_OAUTH, &format!("CLIENT#{cid}"), None, SCHEMA_CLIENT)?
    else {
        return Err("unregistered client_id".into());
    };
    let registered_uris: Vec<&str> = client
        .get("redirect_uris")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    if !registered_uris.iter().any(|&u| u == redirect_uri) {
        return Err("redirect_uri is not registered for this client_id".into());
    }
    let client_name = client
        .get("client_name")
        .and_then(Value::as_str)
        .unwrap_or("Researcher MCP Client");
    Ok(json!({
        "client_id": cid,
        "client_name": client_name,
        "redirect_uri": redirect_uri,
    }))
}

/// Authenticated researcher or Grexie Treasury admin approves an OAuth 2.1 PKCE authorization
/// request and receives a single-use code.
/// SECURITY (`[H-2]`): Strictly requires a pre-registered `client_id` and exact `redirect_uri` match!
pub fn approve_authorization_code(account_id: &str, body: &Value) -> Result<Value, String> {
    let acc = auth::load_account(account_id)?
        .ok_or_else(|| "account not found".to_string())?;
    if acc.deleted {
        return Err("account deleted".into());
    }
    let authority_epoch = if acc.role == "grexie_treasury_admin" {
        let live = auth::resolve_live_treasury_authority()?;
        if acc.bound_authority_epoch != Some(live.authority_epoch)
            || acc
                .treasury_address
                .as_deref()
                .map(|a| !a.eq_ignore_ascii_case(&live.treasury_address))
                .unwrap_or(true)
        {
            return Err("authority_epoch_rotated: Grexie Treasury session expired".into());
        }
        Some(live.authority_epoch)
    } else {
        None
    };

    let client_id = body
        .get("client_id")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing client_id".to_string())?;
    let redirect_uri = body
        .get("redirect_uri")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing redirect_uri".to_string())?;
    let verified_client = lookup_registered_client_for_consent(client_id, redirect_uri)?;
    let client_name = verified_client
        .get("client_name")
        .and_then(Value::as_str)
        .unwrap_or("MCP Client")
        .to_string();

    let code_challenge = body
        .get("code_challenge")
        .and_then(Value::as_str)
        .ok_or_else(|| "PKCE code_challenge (S256) is required".to_string())?;
    let method = body
        .get("code_challenge_method")
        .and_then(Value::as_str)
        .unwrap_or("S256");
    if method != "S256" || code_challenge.len() < 43 {
        return Err("PKCE code_challenge_method must be S256 with valid SHA-256 challenge".into());
    }
    let scope_raw = body
        .get("scope")
        .and_then(Value::as_str)
        .unwrap_or("reports:read reports:write");
    let scopes = normalize_scopes_for_role(scope_raw, &acc.role)?;
    let state = body
        .get("state")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    let code = format!("bcode_{}", runtime::random_hex(24)?);
    let now = runtime::now_ms();
    put_encrypted_json(
        TABLE_OAUTH,
        &format!("CODE#{code}"),
        None,
        SCHEMA_CODE,
        &json!({
            "code": code,
            "account_id": account_id,
            "role": acc.role,
            "authority_epoch": authority_epoch,
            "client_id": client_id,
            "client_name": client_name,
            "redirect_uri": redirect_uri,
            "code_challenge": code_challenge,
            "scopes": scopes,
            "created_at_ms": now,
            "expires_at_ms": now.saturating_add(AUTH_CODE_TTL_MS),
        }),
    )?;

    Ok(json!({
        "code": code,
        "state": state,
        "redirect_uri": redirect_uri,
        "client_name": client_name,
        "scopes": scopes,
    }))
}

/// RFC 8628 Device Authorization initiation (`POST /oauth/device`).
pub fn start_device_flow(body: &Value) -> Result<Value, String> {
    let client_id = body
        .get("client_id")
        .and_then(Value::as_str)
        .unwrap_or("device-cli")
        .trim()
        .to_string();
    let scope_raw = body
        .get("scope")
        .and_then(Value::as_str)
        .unwrap_or("reports:read reports:write");
    // Permit `admin` in the pending device request; `approve_device_code` strips it unless
    // approved by a verified `grexie_treasury_admin` session.
    let scopes = normalize_scopes_for_role(scope_raw, "grexie_treasury_admin")?;

    let device_code = format!("bdev_{}", runtime::random_hex(24)?);
    let raw_uc = runtime::random_hex(4)?.to_ascii_uppercase();
    let user_code = format!("{}-{}", &raw_uc[0..4], &raw_uc[4..8]);
    let now = runtime::now_ms();
    let expires_at_ms = now.saturating_add(DEVICE_CODE_TTL_MS);
    let origin = auth::expected_origin();

    let rec = json!({
        "device_code": device_code,
        "user_code": user_code,
        "client_id": client_id,
        "scopes": scopes,
        "status": "pending",
        "account_id": null,
        "created_at_ms": now,
        "expires_at_ms": expires_at_ms,
    });
    put_encrypted_json(
        TABLE_OAUTH,
        &format!("DEVICE#{device_code}"),
        None,
        SCHEMA_DEVICE,
        &rec,
    )?;
    put_encrypted_json(
        TABLE_OAUTH,
        &format!("USERCODE#{user_code}"),
        None,
        SCHEMA_DEVICE,
        &json!({ "device_code": device_code, "user_code": user_code, "expires_at_ms": expires_at_ms }),
    )?;

    Ok(json!({
        "device_code": device_code,
        "user_code": user_code,
        "verification_uri": format!("{origin}/device"),
        "verification_uri_complete": format!("{origin}/device?user_code={user_code}"),
        "expires_in": DEVICE_CODE_TTL_MS / 1000,
        "interval": 5,
        "scopes": scopes,
    }))
}

/// Authenticated preview of a pending RFC 8628 device user_code for the `/device` consent screen.
pub fn lookup_device_code_for_consent(user_code_raw: &str) -> Result<Value, String> {
    let uc = user_code_raw.trim().to_ascii_uppercase();
    if uc.is_empty() {
        return Err("missing user_code".into());
    }
    let Some(idx) = get_encrypted_json(TABLE_OAUTH, &format!("USERCODE#{uc}"), None, SCHEMA_DEVICE)?
    else {
        return Err("unknown or expired user_code".into());
    };
    let device_code = idx
        .get("device_code")
        .and_then(Value::as_str)
        .ok_or_else(|| "corrupt device user_code index".to_string())?;
    let Some(dev) =
        get_encrypted_json(TABLE_OAUTH, &format!("DEVICE#{device_code}"), None, SCHEMA_DEVICE)?
    else {
        return Err("device authorization request expired".into());
    };
    let expires = dev.get("expires_at_ms").and_then(Value::as_u64).unwrap_or(0);
    if runtime::now_ms() > expires {
        return Err("device authorization request expired".into());
    }
    Ok(json!({
        "user_code": uc,
        "client_id": dev.get("client_id").and_then(Value::as_str).unwrap_or("device-cli"),
        "scopes": dev.get("scopes").cloned().unwrap_or_else(|| json!([])),
        "expires_at_ms": expires,
    }))
}

/// Authenticated researcher or Grexie Treasury admin approves a pending RFC 8628 device user_code.
pub fn approve_device_code(
    account_id: &str,
    user_code_raw: &str,
    approved_scopes: Option<&[String]>,
) -> Result<Value, String> {
    let acc = auth::load_account(account_id)?
        .ok_or_else(|| "account not found".to_string())?;
    if acc.deleted {
        return Err("account deleted".into());
    }
    let authority_epoch = if acc.role == "grexie_treasury_admin" {
        let live = auth::resolve_live_treasury_authority()?;
        if acc.bound_authority_epoch != Some(live.authority_epoch)
            || acc
                .treasury_address
                .as_deref()
                .map(|a| !a.eq_ignore_ascii_case(&live.treasury_address))
                .unwrap_or(true)
        {
            return Err("authority_epoch_rotated: Grexie Treasury session expired".into());
        }
        Some(live.authority_epoch)
    } else {
        None
    };

    let uc = user_code_raw.trim().to_ascii_uppercase();
    let Some(idx) = get_encrypted_json(TABLE_OAUTH, &format!("USERCODE#{uc}"), None, SCHEMA_DEVICE)?
    else {
        return Err("unknown or expired user_code".into());
    };
    let device_code = idx
        .get("device_code")
        .and_then(Value::as_str)
        .ok_or_else(|| "corrupt device user_code index".to_string())?;
    let Some(mut dev) =
        get_encrypted_json(TABLE_OAUTH, &format!("DEVICE#{device_code}"), None, SCHEMA_DEVICE)?
    else {
        return Err("device authorization request expired".into());
    };
    let expires = dev.get("expires_at_ms").and_then(Value::as_u64).unwrap_or(0);
    if runtime::now_ms() > expires {
        return Err("device authorization request expired".into());
    }
    let raw_scope_str = if let Some(sc) = approved_scopes {
        sc.join(" ")
    } else {
        dev.get("scopes")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .unwrap_or_else(|| SCOPE_REPORTS_READ.to_string())
    };
    let validated = normalize_scopes_for_role(&raw_scope_str, &acc.role)?;
    dev["scopes"] = json!(validated);
    dev["status"] = json!("approved");
    dev["account_id"] = json!(account_id);
    dev["role"] = json!(acc.role);
    dev["authority_epoch"] = json!(authority_epoch);
    put_encrypted_json(
        TABLE_OAUTH,
        &format!("DEVICE#{device_code}"),
        None,
        SCHEMA_DEVICE,
        &dev,
    )?;
    let _ = delete_encrypted(TABLE_OAUTH, &format!("USERCODE#{uc}"), None);
    Ok(json!({
        "ok": true,
        "user_code": uc,
        "status": "approved",
        "scopes": dev["scopes"],
    }))
}

fn mint_access_token(
    account_id: &str,
    client_id: &str,
    client_name: &str,
    scopes: Vec<String>,
) -> Result<Value, String> {
    mint_access_token_in_family(account_id, client_id, client_name, scopes, None)
}

fn mint_access_token_in_family(
    account_id: &str,
    client_id: &str,
    client_name: &str,
    scopes: Vec<String>,
    family_id_opt: Option<String>,
) -> Result<Value, String> {
    let acc = auth::load_account(account_id)?
        .ok_or_else(|| "account not found".to_string())?;
    if acc.deleted {
        return Err("account deleted".into());
    }
    let authority_epoch = if acc.role == "grexie_treasury_admin" {
        let live = auth::resolve_live_treasury_authority()?;
        if acc.bound_authority_epoch != Some(live.authority_epoch)
            || acc
                .treasury_address
                .as_deref()
                .map(|a| !a.eq_ignore_ascii_case(&live.treasury_address))
                .unwrap_or(true)
        {
            return Err("authority_epoch_rotated: Grexie Treasury authorization expired".into());
        }
        Some(live.authority_epoch)
    } else {
        None
    };

    // Re-filter scopes by account role right before minting (defense in depth)
    let scopes = normalize_scopes_for_role(&scopes.join(" "), &acc.role)?;

    let family_id = match family_id_opt {
        Some(f) if !f.is_empty() => f,
        _ => format!("bfam_{}", runtime::random_hex(12)?),
    };
    let token_id = format!("btid_{}", runtime::random_hex(12)?);
    let opaque_payload = format!("bt_{}_{}", token_id, runtime::random_hex(20)?);
    let refresh_payload = format!("btr_{}_{}", token_id, runtime::random_hex(24)?);
    let ring = SessionKeyring::load()?;
    let access_token = ring.sign_token("fort:bounty:oauth-access:v1", &opaque_payload)?;
    let refresh_token = ring.sign_token("fort:bounty:oauth-refresh:v1", &refresh_payload)?;
    let token_hash = SessionKeyring::hash_opaque_token(&access_token);
    let refresh_hash = SessionKeyring::hash_opaque_token(&refresh_token);
    let now = runtime::now_ms();
    let expires_at_ms = now.saturating_add(OAUTH_TOKEN_TTL_MS);
    let refresh_expires_at_ms = now.saturating_add(OAUTH_REFRESH_TTL_MS);

    let rec = OAuthTokenRecord {
        token_id: token_id.clone(),
        family_id: family_id.clone(),
        token_hash: token_hash.clone(),
        account_id: account_id.to_string(),
        role: acc.role.clone(),
        authority_epoch,
        client_id: client_id.to_string(),
        client_name: client_name.to_string(),
        scopes: scopes.clone(),
        created_at_ms: now,
        expires_at_ms,
        revoked: false,
    };
    let val = serde_json::to_value(&rec).map_err(|e| e.to_string())?;
    put_encrypted_json(
        TABLE_OAUTH,
        &format!("TOKEN#{token_hash}"),
        None,
        SCHEMA_TOKEN,
        &val,
    )?;
    put_encrypted_json(
        TABLE_OAUTH,
        &format!("ACC_TOKENS#{account_id}"),
        Some(&format!("T#{token_id}")),
        SCHEMA_TOKEN,
        &val,
    )?;

    let refresh_rec = OAuthRefreshTokenRecord {
        token_id: token_id.clone(),
        family_id,
        refresh_hash: refresh_hash.clone(),
        access_token_hash: token_hash,
        account_id: account_id.to_string(),
        role: acc.role.clone(),
        authority_epoch,
        client_id: client_id.to_string(),
        client_name: client_name.to_string(),
        scopes: scopes.clone(),
        created_at_ms: now,
        expires_at_ms: refresh_expires_at_ms,
        consumed: false,
        revoked: false,
    };
    let rval = serde_json::to_value(&refresh_rec).map_err(|e| e.to_string())?;
    put_encrypted_json(
        TABLE_OAUTH,
        &format!("REFRESH#{refresh_hash}"),
        None,
        SCHEMA_REFRESH,
        &rval,
    )?;
    put_encrypted_json(
        TABLE_OAUTH,
        &format!("ACCT_REFRESH#{account_id}"),
        Some(&format!("R#{token_id}")),
        SCHEMA_REFRESH,
        &rval,
    )?;

    Ok(json!({
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "Bearer",
        "token_id": token_id,
        "expires_in": OAUTH_TOKEN_TTL_MS / 1000,
        "expires_at_ms": expires_at_ms,
        "scope": scopes.join(" "),
        "scopes": scopes,
    }))
}

/// Revokes all access and refresh tokens belonging to `family_id` for `account_id`
/// (uses `query_page` partition queries — zero `db::scan`).
fn revoke_token_family(account_id: &str, family_id: &str) -> Result<(), String> {
    if family_id.is_empty() {
        return Ok(());
    }
    let acc_rows = query_encrypted_json(
        TABLE_OAUTH,
        &format!("ACC_TOKENS#{account_id}"),
        Some("T#"),
        SCHEMA_TOKEN,
        1_000,
    )?;
    for (sk, val) in acc_rows {
        if let Ok(rec) = serde_json::from_value::<OAuthTokenRecord>(val) {
            if rec.family_id == family_id {
                let _ = delete_encrypted(TABLE_OAUTH, &format!("TOKEN#{}", rec.token_hash), None);
                if let Some(sk_s) = sk {
                    let _ = delete_encrypted(
                        TABLE_OAUTH,
                        &format!("ACC_TOKENS#{account_id}"),
                        Some(&sk_s),
                    );
                }
            }
        }
    }
    let ref_rows = query_encrypted_json(
        TABLE_OAUTH,
        &format!("ACCT_REFRESH#{account_id}"),
        Some("R#"),
        SCHEMA_REFRESH,
        1_000,
    )?;
    for (sk, val) in ref_rows {
        if let Ok(rec) = serde_json::from_value::<OAuthRefreshTokenRecord>(val) {
            if rec.family_id == family_id {
                let _ = delete_encrypted(TABLE_OAUTH, &format!("REFRESH#{}", rec.refresh_hash), None);
                if let Some(sk_s) = sk {
                    let _ = delete_encrypted(
                        TABLE_OAUTH,
                        &format!("ACCT_REFRESH#{account_id}"),
                        Some(&sk_s),
                    );
                }
            }
        }
    }
    Ok(())
}

/// OAuth 2.1 Token Endpoint (`POST /oauth/token`) supporting `authorization_code` (strict PKCE S256)
/// and `urn:ietf:params:oauth:grant-type:device_code` (RFC 8628).
pub fn exchange_token(body: &Value) -> Result<Value, String> {
    let grant_type = body
        .get("grant_type")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing grant_type".to_string())?;

    if grant_type == "authorization_code" {
        let code = body
            .get("code")
            .and_then(Value::as_str)
            .ok_or_else(|| "missing code".to_string())?;
        let verifier = body
            .get("code_verifier")
            .and_then(Value::as_str)
            .ok_or_else(|| "PKCE code_verifier is required".to_string())?;
        let redirect_uri = body
            .get("redirect_uri")
            .and_then(Value::as_str)
            .ok_or_else(|| "missing redirect_uri".to_string())?;
        let client_id = body
            .get("client_id")
            .and_then(Value::as_str)
            .ok_or_else(|| "missing client_id".to_string())?;

        let pk = format!("CODE#{code}");
        let Some(rec) = get_encrypted_json(TABLE_OAUTH, &pk, None, SCHEMA_CODE)? else {
            return Err("invalid or already-consumed authorization code".into());
        };
        let _ = delete_encrypted(TABLE_OAUTH, &pk, None);

        let expires = rec.get("expires_at_ms").and_then(Value::as_u64).unwrap_or(0);
        if runtime::now_ms() > expires {
            return Err("authorization code expired".into());
        }
        if rec.get("client_id").and_then(Value::as_str) != Some(client_id) {
            return Err("client_id mismatch".into());
        }
        if rec.get("redirect_uri").and_then(Value::as_str) != Some(redirect_uri) {
            return Err("redirect_uri mismatch".into());
        }

        // Strict PKCE S256 verification: BASE64URL(SHA256(code_verifier)) == code_challenge
        let computed = B64URL.encode(Sha256::digest(verifier.as_bytes()));
        let expected = rec
            .get("code_challenge")
            .and_then(Value::as_str)
            .unwrap_or("");
        if computed.as_bytes().ct_eq(expected.as_bytes()).unwrap_u8() != 1 {
            return Err("PKCE S256 code_verifier mismatch".into());
        }

        let account_id = rec
            .get("account_id")
            .and_then(Value::as_str)
            .ok_or_else(|| "corrupt code account_id".to_string())?;
        let client_name = rec
            .get("client_name")
            .and_then(Value::as_str)
            .unwrap_or("Researcher MCP Client");
        let scopes: Vec<String> = rec
            .get("scopes")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).map(|s| s.to_string()).collect())
            .unwrap_or_default();
        return mint_access_token(account_id, client_id, client_name, scopes);
    }

    if grant_type == "urn:ietf:params:oauth:grant-type:device_code" {
        let device_code = body
            .get("device_code")
            .and_then(Value::as_str)
            .ok_or_else(|| "missing device_code".to_string())?;
        let pk = format!("DEVICE#{device_code}");
        let Some(dev) = get_encrypted_json(TABLE_OAUTH, &pk, None, SCHEMA_DEVICE)? else {
            return Err("expired_token".into());
        };
        let expires = dev.get("expires_at_ms").and_then(Value::as_u64).unwrap_or(0);
        if runtime::now_ms() > expires {
            let _ = delete_encrypted(TABLE_OAUTH, &pk, None);
            return Err("expired_token".into());
        }
        let status = dev.get("status").and_then(Value::as_str).unwrap_or("pending");
        if status != "approved" {
            return Err("authorization_pending".into());
        }
        let _ = delete_encrypted(TABLE_OAUTH, &pk, None);
        let account_id = dev
            .get("account_id")
            .and_then(Value::as_str)
            .ok_or_else(|| "device flow missing account_id".to_string())?;
        let client_id = dev
            .get("client_id")
            .and_then(Value::as_str)
            .unwrap_or("device-cli");
        let scopes: Vec<String> = dev
            .get("scopes")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).map(|s| s.to_string()).collect())
            .unwrap_or_default();
        return mint_access_token(account_id, client_id, client_id, scopes);
    }

    if grant_type == "refresh_token" {
        let raw_refresh = body
            .get("refresh_token")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "missing refresh_token".to_string())?;
        let ring = SessionKeyring::load()?;
        let (_kid, _payload) = ring
            .verify_token("fort:bounty:oauth-refresh:v1", raw_refresh)
            .map_err(|_| "invalid_grant: invalid refresh_token".to_string())?;
        let refresh_hash = SessionKeyring::hash_opaque_token(raw_refresh);
        let pk = format!("REFRESH#{refresh_hash}");
        let Some(val) = get_encrypted_json(TABLE_OAUTH, &pk, None, SCHEMA_REFRESH)? else {
            return Err("invalid_grant: refresh_token revoked or unknown".into());
        };
        let mut rec: OAuthRefreshTokenRecord =
            serde_json::from_value(val).map_err(|_| "corrupt refresh_token record".to_string())?;

        // Single-use replay detection: if a previously consumed or revoked refresh token is
        // replayed, revoke the entire token family immediately!
        if rec.consumed || rec.revoked {
            let _ = revoke_token_family(&rec.account_id, &rec.family_id);
            return Err("invalid_grant: refresh_token reuse detected; token family revoked".into());
        }
        if runtime::now_ms() > rec.expires_at_ms {
            let _ = delete_encrypted(TABLE_OAUTH, &pk, None);
            let _ = delete_encrypted(
                TABLE_OAUTH,
                &format!("ACCT_REFRESH#{}", rec.account_id),
                Some(&format!("R#{}", rec.token_id)),
            );
            return Err("invalid_grant: refresh_token expired".into());
        }
        if let Some(cid) = body
            .get("client_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if cid != rec.client_id {
                return Err("invalid_grant: client_id mismatch".into());
            }
        }
        let Some(acc) = auth::load_account(&rec.account_id)? else {
            let _ = revoke_token_family(&rec.account_id, &rec.family_id);
            return Err("invalid_grant: account no longer exists".into());
        };
        if acc.deleted {
            let _ = revoke_token_family(&rec.account_id, &rec.family_id);
            return Err("invalid_grant: account deleted".into());
        }
        if rec.role == "grexie_treasury_admin" || acc.role == "grexie_treasury_admin" {
            let live = auth::resolve_live_treasury_authority()?;
            if rec.authority_epoch != Some(live.authority_epoch)
                || acc.bound_authority_epoch != Some(live.authority_epoch)
                || acc
                    .treasury_address
                    .as_deref()
                    .map(|a| !a.eq_ignore_ascii_case(&live.treasury_address))
                    .unwrap_or(true)
            {
                let _ = revoke_token_family(&rec.account_id, &rec.family_id);
                return Err(
                    "authority_epoch_rotated: Grexie Treasury refresh token revoked".into(),
                );
            }
        }

        // Support optional scope downscoping (reject any scope not in the original grant)
        let next_scopes = if let Some(req_scope_str) = body
            .get("scope")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let requested = normalize_scopes_for_role(req_scope_str, &acc.role)?;
            for s in &requested {
                if !rec.scopes.iter().any(|orig| orig == s) {
                    return Err(format!(
                        "invalid_scope: requested scope `{s}` exceeds original grant"
                    ));
                }
            }
            requested
        } else {
            rec.scopes.clone()
        };

        // Mark consumed (keep tombstone so any replay triggers full family revocation!)
        rec.consumed = true;
        let consumed_val = serde_json::to_value(&rec).map_err(|e| e.to_string())?;
        put_encrypted_json(TABLE_OAUTH, &pk, None, SCHEMA_REFRESH, &consumed_val)?;
        put_encrypted_json(
            TABLE_OAUTH,
            &format!("ACCT_REFRESH#{}", rec.account_id),
            Some(&format!("R#{}", rec.token_id)),
            SCHEMA_REFRESH,
            &consumed_val,
        )?;
        // Retire the previous access token from this rotation step
        let _ = delete_encrypted(TABLE_OAUTH, &format!("TOKEN#{}", rec.access_token_hash), None);
        let _ = delete_encrypted(
            TABLE_OAUTH,
            &format!("ACC_TOKENS#{}", rec.account_id),
            Some(&format!("T#{}", rec.token_id)),
        );

        return mint_access_token_in_family(
            &rec.account_id,
            &rec.client_id,
            &rec.client_name,
            next_scopes,
            Some(rec.family_id),
        );
    }

    Err(format!("unsupported grant_type `{grant_type}`"))
}

/// Authenticates an OAuth 2.1 Bearer token without checking a specific scope.
/// For `grexie_treasury_admin` tokens, re-verifies live on-chain `authorityEpoch` on every call
/// and immediately deletes & rejects the token whenever `authorityEpoch` advances.
pub fn authenticate_bearer_token(token: &str) -> Result<OAuthTokenRecord, String> {
    let ring = SessionKeyring::load()?;
    let (_kid, _payload) = ring.verify_token("fort:bounty:oauth-access:v1", token)?;
    let token_hash = SessionKeyring::hash_opaque_token(token);
    let Some(val) = get_encrypted_json(
        TABLE_OAUTH,
        &format!("TOKEN#{token_hash}"),
        None,
        SCHEMA_TOKEN,
    )?
    else {
        return Err("OAuth token revoked or not found".into());
    };
    let mut rec: OAuthTokenRecord =
        serde_json::from_value(val).map_err(|_| "corrupt OAuth token".to_string())?;
    if rec.revoked || runtime::now_ms() > rec.expires_at_ms {
        let _ = delete_encrypted(TABLE_OAUTH, &format!("TOKEN#{token_hash}"), None);
        return Err("OAuth token revoked or expired".into());
    }
    let Some(acc) = auth::load_account(&rec.account_id)? else {
        return Err("account no longer exists".into());
    };
    if acc.deleted {
        return Err("account deleted".into());
    }
    rec.role = acc.role.clone();
    if rec.role == "grexie_treasury_admin" {
        let live = auth::resolve_live_treasury_authority()?;
        if rec.authority_epoch != Some(live.authority_epoch)
            || acc.bound_authority_epoch != Some(live.authority_epoch)
            || acc
                .treasury_address
                .as_deref()
                .map(|a| !a.eq_ignore_ascii_case(&live.treasury_address))
                .unwrap_or(true)
        {
            let _ = delete_encrypted(TABLE_OAUTH, &format!("TOKEN#{token_hash}"), None);
            let _ = delete_encrypted(
                TABLE_OAUTH,
                &format!("ACC_TOKENS#{}", rec.account_id),
                Some(&format!("T#{}", rec.token_id)),
            );
            return Err("authority_epoch_rotated: Grexie Treasury OAuth token revoked".into());
        }
    }
    Ok(rec)
}

pub fn verify_bearer_token(token: &str, required_scope: &str) -> Result<OAuthTokenRecord, String> {
    let rec = authenticate_bearer_token(token)?;
    if !required_scope.is_empty() && !rec.scopes.iter().any(|s| s == required_scope) {
        return Err(format!("insufficient_scope: `{required_scope}` required"));
    }
    Ok(rec)
}

pub fn list_tokens_for_account(account_id: &str) -> Result<Vec<Value>, String> {
    let rows = query_encrypted_json(
        TABLE_OAUTH,
        &format!("ACC_TOKENS#{account_id}"),
        Some("T#"),
        SCHEMA_TOKEN,
        500,
    )?;
    let now = runtime::now_ms();
    let mut out = Vec::new();
    for (_, val) in rows {
        if let Ok(rec) = serde_json::from_value::<OAuthTokenRecord>(val) {
            if !rec.revoked && now <= rec.expires_at_ms {
                out.push(json!({
                    "token_id": rec.token_id,
                    "client_id": rec.client_id,
                    "client_name": rec.client_name,
                    "scopes": rec.scopes,
                    "created_at_ms": rec.created_at_ms,
                    "expires_at_ms": rec.expires_at_ms,
                }));
            }
        }
    }
    Ok(out)
}

pub fn revoke_token_by_id(account_id: &str, token_id: &str) -> Result<bool, String> {
    let Some(val) = get_encrypted_json(
        TABLE_OAUTH,
        &format!("ACC_TOKENS#{account_id}"),
        Some(&format!("T#{token_id}")),
        SCHEMA_TOKEN,
    )?
    else {
        return Ok(false);
    };
    if let Ok(rec) = serde_json::from_value::<OAuthTokenRecord>(val) {
        let _ = delete_encrypted(TABLE_OAUTH, &format!("TOKEN#{}", rec.token_hash), None);
        if !rec.family_id.is_empty() {
            let _ = revoke_token_family(account_id, &rec.family_id);
        }
    }
    let _ = delete_encrypted(
        TABLE_OAUTH,
        &format!("ACC_TOKENS#{account_id}"),
        Some(&format!("T#{token_id}")),
    );
    if let Ok(Some(rval)) = get_encrypted_json(
        TABLE_OAUTH,
        &format!("ACCT_REFRESH#{account_id}"),
        Some(&format!("R#{token_id}")),
        SCHEMA_REFRESH,
    ) {
        if let Ok(rrec) = serde_json::from_value::<OAuthRefreshTokenRecord>(rval) {
            let _ = delete_encrypted(TABLE_OAUTH, &format!("REFRESH#{}", rrec.refresh_hash), None);
        }
        let _ = delete_encrypted(
            TABLE_OAUTH,
            &format!("ACCT_REFRESH#{account_id}"),
            Some(&format!("R#{token_id}")),
        );
    }
    Ok(true)
}

pub fn revoke_raw_token(token: &str) -> Result<(), String> {
    let token_hash = SessionKeyring::hash_opaque_token(token);
    if let Ok(Some(val)) = get_encrypted_json(
        TABLE_OAUTH,
        &format!("TOKEN#{token_hash}"),
        None,
        SCHEMA_TOKEN,
    ) {
        if let Ok(rec) = serde_json::from_value::<OAuthTokenRecord>(val) {
            if !rec.family_id.is_empty() {
                let _ = revoke_token_family(&rec.account_id, &rec.family_id);
            }
            let _ = delete_encrypted(
                TABLE_OAUTH,
                &format!("ACC_TOKENS#{}", rec.account_id),
                Some(&format!("T#{}", rec.token_id)),
            );
        }
    }
    let _ = delete_encrypted(TABLE_OAUTH, &format!("TOKEN#{token_hash}"), None);

    if let Ok(Some(rval)) = get_encrypted_json(
        TABLE_OAUTH,
        &format!("REFRESH#{token_hash}"),
        None,
        SCHEMA_REFRESH,
    ) {
        if let Ok(rrec) = serde_json::from_value::<OAuthRefreshTokenRecord>(rval) {
            let _ = revoke_token_family(&rrec.account_id, &rrec.family_id);
        }
    }
    let _ = delete_encrypted(TABLE_OAUTH, &format!("REFRESH#{token_hash}"), None);
    Ok(())
}

/// Immediately revokes ALL OAuth 2.1 access and refresh tokens belonging to `account_id`
/// (called automatically on passkey removal or account deletion!).
pub fn revoke_all_tokens_for_account(account_id: &str) -> Result<u64, String> {
    let rows = query_encrypted_json(
        TABLE_OAUTH,
        &format!("ACC_TOKENS#{account_id}"),
        Some("T#"),
        SCHEMA_TOKEN,
        1_000,
    )?;
    let mut count = 0u64;
    for (sk, val) in rows {
        if let Ok(rec) = serde_json::from_value::<OAuthTokenRecord>(val) {
            let _ = delete_encrypted(TABLE_OAUTH, &format!("TOKEN#{}", rec.token_hash), None);
            count += 1;
        }
        if let Some(sk_s) = sk {
            let _ = delete_encrypted(TABLE_OAUTH, &format!("ACC_TOKENS#{account_id}"), Some(&sk_s));
        }
    }
    let ref_rows = query_encrypted_json(
        TABLE_OAUTH,
        &format!("ACCT_REFRESH#{account_id}"),
        Some("R#"),
        SCHEMA_REFRESH,
        1_000,
    )?;
    for (sk, val) in ref_rows {
        if let Ok(rec) = serde_json::from_value::<OAuthRefreshTokenRecord>(val) {
            let _ = delete_encrypted(TABLE_OAUTH, &format!("REFRESH#{}", rec.refresh_hash), None);
        }
        if let Some(sk_s) = sk {
            let _ = delete_encrypted(
                TABLE_OAUTH,
                &format!("ACCT_REFRESH#{account_id}"),
                Some(&sk_s),
            );
        }
    }
    Ok(count)
}
