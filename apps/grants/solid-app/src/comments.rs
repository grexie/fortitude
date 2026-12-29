//! Off-chain Proposal Discussion Feed (Comments, Replies, Comment Likes) &
//! Open Community Sentiment (Proposal Thumbs Up / Thumbs Down) backed by `solid:db` DynamoDB.
//!
//! Privacy & zero-address-exposure guarantee:
//! - ANY Fortitude wallet user (including users with 0 on-chain voting reputation and 0 FORT)
//!   can authenticate off-chain via a single-use challenge signed with Honeypot `fort_signMessage`
//!   (FIPS 204 ML-DSA-65 verified in RAM).
//! - The user's `fort1...` address and ML-DSA-65 public key are NEVER stored in DynamoDB and
//!   NEVER published or returned in API responses.
//! - Instead, verification immediately derives an unlinkable Grants-scoped pseudonymous ID:
//!   `author_id = "usr_" || hex(SHA3-256("fort:grants:discussion-author:v1:" || server_pepper || SHA3-256("fort:addr:v1:" || pk)))[..16]`
//!   where `server_pepper` is a 32-byte CSPRNG secret persisted strictly server-side.
//! - Exact aggregate counts (`like_count`, `up`, `down`, `score`) are computed directly from
//!   per-user DynamoDB records (`SK = L#<cmt>#<author_id>` and `SK = R#<author_id>`), eliminating
//!   counter races and guaranteeing at most 1 like per comment and 1 reaction per proposal per wallet.

use crate::db;
use crate::mldsa65_fast::{verify_mldsa65, PK_LEN, SIG_LEN};
use bech32::Hrp;
use serde_json::{json, Value};
use sha3::{Digest, Sha3_256};
use std::collections::HashMap;
use wasi::clocks::wall_clock;
use wasi::random::random as wasi_random;

const TABLE_COMMENTS: &str = "grants_comments";
const ADDR_DOMAIN_SEP: &[u8] = b"fort:addr:v1:";
const AUTHOR_ID_DOMAIN_SEP: &[u8] = b"fort:grants:discussion-author:v1:";
const FORT_MSG_DOMAIN_SEP: &[u8] = b"fort:msg:v1:";
const FORT_SIG_CONTEXT: &[u8] = b"fort:sig:v1";

const CHALLENGE_TTL_MS: u64 = 5 * 60 * 1000; // 5 minutes
const MCP_AUTH_TTL_MS: u64 = 10 * 60 * 1000; // 10 minutes
const SESSION_TTL_MS: u64 = 30 * 86_400 * 1000; // 30 days
const MAX_COMMENT_CHARS: usize = 2000;
const MAX_HANDLE_CHARS: usize = 32;
const COMMENTS_PER_WINDOW: u64 = 20;
const ACTIONS_PER_WINDOW: u64 = 120;
const RATE_WINDOW_MS: u64 = 10 * 60 * 1000;

fn now_ms() -> u64 {
    let dt = wall_clock::now();
    dt.seconds
        .saturating_mul(1000)
        .saturating_add(u64::from(dt.nanoseconds) / 1_000_000)
}

fn sha3_256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(data);
    h.finalize().into()
}

fn random_hex(len: usize) -> Result<String, &'static str> {
    let bytes = wasi_random::get_random_bytes(len as u64);
    if bytes.len() != len {
        return Err("entropy unavailable");
    }
    Ok(hex::encode(bytes))
}

fn get_or_init_pepper() -> Result<[u8; 32], &'static str> {
    let key = db::KeyValue {
        pk: "SYSTEM#PEPPER".to_string(),
        sk: None,
    };
    if let Ok(Some(item)) = db::get_item(TABLE_COMMENTS, &key, true) {
        if let Ok(doc) = serde_json::from_str::<Value>(&item.attributes_json) {
            if let Some(hex_str) = doc.get("pepper_hex").and_then(|v| v.as_str()) {
                if let Ok(bytes) = hex::decode(hex_str) {
                    if let Ok(arr) = <[u8; 32]>::try_from(bytes) {
                        return Ok(arr);
                    }
                }
            }
        }
    }
    let fresh = wasi_random::get_random_bytes(32);
    let arr: [u8; 32] = fresh.try_into().map_err(|_| "entropy unavailable")?;
    let item = db::Item {
        pk: "SYSTEM#PEPPER".to_string(),
        sk: None,
        attributes_json: json!({
            "pepper_hex": hex::encode(arr),
            "created_at_ms": now_ms(),
        })
        .to_string(),
    };
    db::put_item(TABLE_COMMENTS, &item).map_err(|_| "failed to persist server pepper")?;
    Ok(arr)
}

fn derive_fort_address_bytes(pk: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(ADDR_DOMAIN_SEP);
    h.update(pk);
    h.finalize().into()
}

fn derive_author_id(pepper: &[u8; 32], addr_bytes: &[u8; 32]) -> String {
    let mut h = Sha3_256::new();
    h.update(AUTHOR_ID_DOMAIN_SEP);
    h.update(pepper);
    h.update(addr_bytes);
    let digest: [u8; 32] = h.finalize().into();
    format!("usr_{}", &hex::encode(digest)[..16])
}

/// Only used to migrate & permanently scrub any legacy stored `fort1...` record into `usr_...`.
fn author_id_from_legacy_fort1(pepper: &[u8; 32], raw: &str) -> Option<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if !trimmed.starts_with("fort1") {
        return None;
    }
    let (hrp, bytes) = bech32::decode(&trimmed).ok()?;
    if hrp != Hrp::parse_unchecked("fort") {
        return None;
    }
    let arr: [u8; 32] = bytes.try_into().ok()?;
    Some(derive_author_id(pepper, &arr))
}

fn decode_hex_bytes(raw: &str) -> Result<Vec<u8>, &'static str> {
    let clean = raw
        .trim()
        .strip_prefix("0x")
        .or_else(|| raw.trim().strip_prefix("0X"))
        .unwrap_or(raw.trim());
    hex::decode(clean).map_err(|_| "invalid hex encoding")
}

fn validate_chain(chain_id: u64) -> Result<u64, &'static str> {
    match chain_id {
        4314 | 4134 => Ok(chain_id),
        _ => Err("unsupported chain_id (expected 4314 or 4134)"),
    }
}

fn validate_comment_id(id: &str) -> bool {
    id.starts_with("cmt_")
        && id.len() >= 12
        && id.len() <= 48
        && id[4..].bytes().all(|b| b.is_ascii_hexdigit())
}

fn validate_mcp_auth_id(id: &str) -> bool {
    id.starts_with("gma_")
        && id.len() >= 16
        && id.len() <= 48
        && id[4..].bytes().all(|b| b.is_ascii_hexdigit())
}

fn normalize_stance(raw: Option<&str>) -> Result<&'static str, &'static str> {
    match raw.unwrap_or("comment").trim().to_ascii_lowercase().as_str() {
        "" | "comment" | "general" | "neutral" => Ok("comment"),
        "approve" | "approving" | "support" | "yes" => Ok("approve"),
        "reject" | "rejecting" | "oppose" | "no" => Ok("reject"),
        _ => Err("stance must be 'comment', 'approve', or 'reject'"),
    }
}

fn sanitize_handle(raw: Option<&str>) -> String {
    let Some(s) = raw else {
        return String::new();
    };
    s.trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_HANDLE_CHARS)
        .collect::<String>()
        .trim()
        .to_string()
}

fn resolve_session_info(auth_header: Option<&str>) -> Option<(String, String)> {
    let hdr = auth_header?.trim();
    let tok = hdr
        .strip_prefix("Bearer ")
        .or_else(|| hdr.strip_prefix("bearer "))?
        .trim();
    if !tok.starts_with("gc_") || tok.len() < 32 || tok.len() > 128 {
        return None;
    }
    let tok_hash = hex::encode(sha3_256(tok.as_bytes()));
    let key = db::KeyValue {
        pk: format!("AUTH_SESSION#{tok_hash}"),
        sk: None,
    };
    let item = db::get_item(TABLE_COMMENTS, &key, true).ok()??;
    let doc: Value = serde_json::from_str(&item.attributes_json).ok()?;
    let exp = doc.get("expires_at_ms")?.as_u64()?;
    if now_ms() > exp {
        let _ = db::delete_item(TABLE_COMMENTS, &key);
        return None;
    }
    let default_handle = doc
        .get("default_handle")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if let Some(aid) = doc.get("author_id").and_then(|v| v.as_str()) {
        return Some((aid.to_string(), default_handle));
    }
    // Scrub legacy session item containing `address` into pseudonymous `author_id`
    if let Some(legacy_addr) = doc.get("address").and_then(|v| v.as_str()) {
        let pepper = get_or_init_pepper().ok()?;
        let aid = author_id_from_legacy_fort1(&pepper, legacy_addr)?;
        let scrubbed = db::Item {
            pk: key.pk,
            sk: None,
            attributes_json: json!({
                "author_id": aid,
                "default_handle": default_handle,
                "created_at_ms": doc.get("created_at_ms").and_then(|v| v.as_u64()).unwrap_or_else(now_ms),
                "expires_at_ms": exp,
            })
            .to_string(),
        };
        let _ = db::put_item(TABLE_COMMENTS, &scrubbed);
        return Some((aid, default_handle));
    }
    None
}

fn resolve_session_author_id(auth_header: Option<&str>) -> Option<String> {
    resolve_session_info(auth_header).map(|(aid, _)| aid)
}

fn check_rate_limit(author_id: &str, bucket: &str, max_count: u64) -> Result<(), &'static str> {
    let window = now_ms() / RATE_WINDOW_MS;
    let key = db::KeyValue {
        pk: format!("RATE#{bucket}#{author_id}#{window}"),
        sk: None,
    };
    let current = match db::get_item(TABLE_COMMENTS, &key, true) {
        Ok(Some(item)) => serde_json::from_str::<Value>(&item.attributes_json)
            .ok()
            .and_then(|v| v.get("count").and_then(|c| c.as_u64()))
            .unwrap_or(0),
        _ => 0,
    };
    if current >= max_count {
        return Err("rate limit exceeded — please wait a few minutes before posting again");
    }
    let next = current + 1;
    let item = db::Item {
        pk: key.pk,
        sk: None,
        attributes_json: json!({ "count": next, "window": window }).to_string(),
    };
    let _ = db::put_item(TABLE_COMMENTS, &item);
    Ok(())
}

/// `POST /api/comments/auth/challenge` -> mints an anonymous single-use challenge (no address stored)
pub fn handle_auth_challenge(_body: &[u8]) -> (u16, Value) {
    let nonce = match random_hex(16) {
        Ok(n) => n,
        Err(e) => return (500, json!({ "error": e })),
    };
    let issued_at = now_ms();
    let expires_at = issued_at.saturating_add(CHALLENGE_TTL_MS);
    let message = format!(
        "Fortitude Grants DAO — Off-Chain Discussion Sign-In\nDomain: grants.fortitude.grexie.com\nPrivacy: Your wallet address is NEVER stored or published.\nNonce: {nonce}\nIssued: {issued_at}"
    );
    let item = db::Item {
        pk: format!("AUTH_CHALLENGE#{nonce}"),
        sk: None,
        attributes_json: json!({
            "nonce": nonce,
            "message": message,
            "expires_at_ms": expires_at,
        })
        .to_string(),
    };
    if db::put_item(TABLE_COMMENTS, &item).is_err() {
        return (500, json!({ "error": "failed to store auth challenge" }));
    }
    (
        200,
        json!({
            "nonce": nonce,
            "message": message,
            "expires_at_ms": expires_at,
        }),
    )
}

fn verify_challenge_and_mint_session(
    val: &Value,
    default_handle: &str,
) -> Result<(String, String, u64), (u16, Value)> {
    let Some(nonce) = val
        .get("nonce")
        .and_then(|v| v.as_str())
        .map(|s| s.trim())
        .filter(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()))
    else {
        return Err((400, json!({ "error": "invalid or missing `nonce`" })));
    };
    let Some(pk_hex) = val.get("public_key_hex").and_then(|v| v.as_str()) else {
        return Err((400, json!({ "error": "missing `public_key_hex`" })));
    };
    let Some(sig_hex) = val.get("signature_hex").and_then(|v| v.as_str()) else {
        return Err((400, json!({ "error": "missing `signature_hex`" })));
    };
    let pk_bytes = match decode_hex_bytes(pk_hex) {
        Ok(b) if b.len() == PK_LEN => b,
        _ => return Err((400, json!({ "error": "invalid ML-DSA-65 public key (expected 1952 bytes)" }))),
    };
    let sig_bytes = match decode_hex_bytes(sig_hex) {
        Ok(b) if b.len() == SIG_LEN => b,
        _ => return Err((400, json!({ "error": "invalid ML-DSA-65 signature (expected 3309 bytes)" }))),
    };

    let key = db::KeyValue {
        pk: format!("AUTH_CHALLENGE#{nonce}"),
        sk: None,
    };
    let Ok(Some(item)) = db::get_item(TABLE_COMMENTS, &key, true) else {
        return Err((400, json!({ "error": "challenge expired or already used" })));
    };
    // Single-use challenge: consume immediately
    let _ = db::delete_item(TABLE_COMMENTS, &key);

    let Ok(chal) = serde_json::from_str::<Value>(&item.attributes_json) else {
        return Err((500, json!({ "error": "corrupt challenge record" })));
    };
    let exp = chal.get("expires_at_ms").and_then(|v| v.as_u64()).unwrap_or(0);
    if now_ms() > exp {
        return Err((400, json!({ "error": "challenge expired — please sign in again" })));
    }
    let message = chal.get("message").and_then(|v| v.as_str()).unwrap_or("");
    let mut framed_msg = Vec::with_capacity(FORT_MSG_DOMAIN_SEP.len() + message.len());
    framed_msg.extend_from_slice(FORT_MSG_DOMAIN_SEP);
    framed_msg.extend_from_slice(message.as_bytes());

    if !verify_mldsa65(&pk_bytes, &framed_msg, FORT_SIG_CONTEXT, &sig_bytes) {
        return Err((403, json!({ "error": "ML-DSA-65 wallet signature verification failed" })));
    }

    let pepper = match get_or_init_pepper() {
        Ok(p) => p,
        Err(e) => return Err((500, json!({ "error": e }))),
    };
    let addr_bytes = derive_fort_address_bytes(&pk_bytes);
    let author_id = derive_author_id(&pepper, &addr_bytes);

    let raw_tok_hex = match random_hex(24) {
        Ok(h) => h,
        Err(e) => return Err((500, json!({ "error": e }))),
    };
    let raw_tok = format!("gc_{raw_tok_hex}");
    let tok_hash = hex::encode(sha3_256(raw_tok.as_bytes()));
    let sess_exp = now_ms().saturating_add(SESSION_TTL_MS);

    let sess_item = db::Item {
        pk: format!("AUTH_SESSION#{tok_hash}"),
        sk: None,
        attributes_json: json!({
            "author_id": author_id,
            "default_handle": default_handle,
            "created_at_ms": now_ms(),
            "expires_at_ms": sess_exp,
        })
        .to_string(),
    };
    if db::put_item(TABLE_COMMENTS, &sess_item).is_err() {
        return Err((500, json!({ "error": "failed to save session" })));
    }
    Ok((raw_tok, author_id, sess_exp))
}

/// `POST /api/comments/auth/verify` -> `{ nonce, public_key_hex, signature_hex }`
/// Verifies ML-DSA-65 signature in RAM, derives a server-peppered unlinkable `usr_...` ID,
/// and NEVER stores the user's `fort1...` address or public key.
pub fn handle_auth_verify(body: &[u8]) -> (u16, Value) {
    let Ok(val) = serde_json::from_slice::<Value>(body) else {
        return (400, json!({ "error": "invalid JSON body" }));
    };
    let default_handle = sanitize_handle(val.get("default_handle").and_then(|v| v.as_str()));
    match verify_challenge_and_mint_session(&val, &default_handle) {
        Ok((raw_tok, author_id, sess_exp)) => (
            200,
            json!({
                "token": raw_tok,
                "author_id": author_id,
                "default_handle": default_handle,
                "expires_at_ms": sess_exp,
            }),
        ),
        Err(e) => e,
    }
}

/// `GET /api/comments/auth/me`
pub fn handle_auth_me(auth_header: Option<&str>) -> (u16, Value) {
    match resolve_session_info(auth_header) {
        Some((author_id, default_handle)) => (
            200,
            json!({
                "authenticated": true,
                "author_id": author_id,
                "default_handle": default_handle,
            }),
        ),
        None => (
            200,
            json!({
                "authenticated": false,
                "author_id": Value::Null,
                "default_handle": Value::Null,
            }),
        ),
    }
}

/// `POST /api/comments/auth/logout` (or MCP `grants_revoke_session`)
pub fn handle_auth_revoke(auth_header: Option<&str>) -> (u16, Value) {
    let Some(hdr) = auth_header.map(str::trim) else {
        return (401, json!({ "error": "missing session token" }));
    };
    let Some(tok) = hdr
        .strip_prefix("Bearer ")
        .or_else(|| hdr.strip_prefix("bearer "))
        .map(str::trim)
        .filter(|t| t.starts_with("gc_") && t.len() >= 32 && t.len() <= 128)
    else {
        return (401, json!({ "error": "invalid session token" }));
    };
    let tok_hash = hex::encode(sha3_256(tok.as_bytes()));
    let key = db::KeyValue {
        pk: format!("AUTH_SESSION#{tok_hash}"),
        sk: None,
    };
    let _ = db::delete_item(TABLE_COMMENTS, &key);
    (200, json!({ "ok": true, "revoked": true }))
}

/// Starts an ephemeral 10-minute Honeypot wallet authorization flow for MCP agents.
pub fn start_mcp_wallet_auth(agent_name: Option<&str>) -> Result<Value, &'static str> {
    let rnd = random_hex(12)?;
    let auth_id = format!("gma_{rnd}");
    let clean_name: String = agent_name
        .unwrap_or("AI Agent")
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(48)
        .collect::<String>()
        .trim()
        .to_string();
    let label = if clean_name.is_empty() {
        "AI Agent".to_string()
    } else {
        clean_name
    };
    let now = now_ms();
    let exp = now.saturating_add(MCP_AUTH_TTL_MS);
    let authorize_url = format!("https://grants.fortitude.grexie.com/auth/mcp?id={auth_id}");
    let item = db::Item {
        pk: format!("MCP_AUTH#{auth_id}"),
        sk: None,
        attributes_json: json!({
            "auth_id": auth_id,
            "agent_name": label,
            "status": "pending",
            "created_at_ms": now,
            "expires_at_ms": exp,
        })
        .to_string(),
    };
    db::put_item(TABLE_COMMENTS, &item).map_err(|_| "failed to store MCP auth request")?;
    Ok(json!({
        "auth_id": auth_id,
        "agent_name": label,
        "status": "pending",
        "authorize_url": authorize_url,
        "expires_at_ms": exp,
        "next_steps": [
            format!("Open {authorize_url} in your browser, connect Honeypot, and sign the free off-chain message (0 gas; your fort1... address is never stored or published)."),
            format!("Once signed, call `grants_poll_wallet_auth` with `auth_id: \"{auth_id}\"` to receive your 30-day pseudonymous `session_token` (`gc_...`).")
        ]
    }))
}

/// `GET /api/comments/auth/mcp?id=gma_...` (public metadata for the browser approval page — never returns session token)
pub fn handle_mcp_auth_status(auth_id: &str) -> (u16, Value) {
    let clean = auth_id.trim();
    if !validate_mcp_auth_id(clean) {
        return (400, json!({ "error": "invalid auth_id" }));
    }
    let key = db::KeyValue {
        pk: format!("MCP_AUTH#{clean}"),
        sk: None,
    };
    let Ok(Some(item)) = db::get_item(TABLE_COMMENTS, &key, true) else {
        return (404, json!({ "error": "authorization request not found or already claimed" }));
    };
    let Ok(doc) = serde_json::from_str::<Value>(&item.attributes_json) else {
        return (500, json!({ "error": "corrupt authorization record" }));
    };
    let exp = doc.get("expires_at_ms").and_then(|v| v.as_u64()).unwrap_or(0);
    if now_ms() > exp {
        let _ = db::delete_item(TABLE_COMMENTS, &key);
        return (410, json!({ "error": "authorization request expired" }));
    }
    (
        200,
        json!({
            "auth_id": clean,
            "agent_name": doc.get("agent_name").and_then(|v| v.as_str()).unwrap_or("AI Agent"),
            "status": doc.get("status").and_then(|v| v.as_str()).unwrap_or("pending"),
            "expires_at_ms": exp,
        }),
    )
}

/// `POST /api/comments/auth/mcp-approve` -> `{ auth_id, nonce, public_key_hex, signature_hex, default_handle? }`
pub fn handle_mcp_auth_approve(body: &[u8]) -> (u16, Value) {
    let Ok(val) = serde_json::from_slice::<Value>(body) else {
        return (400, json!({ "error": "invalid JSON body" }));
    };
    let Some(auth_id) = val
        .get("auth_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| validate_mcp_auth_id(s))
    else {
        return (400, json!({ "error": "missing or invalid `auth_id`" }));
    };
    let key = db::KeyValue {
        pk: format!("MCP_AUTH#{auth_id}"),
        sk: None,
    };
    let Ok(Some(item)) = db::get_item(TABLE_COMMENTS, &key, true) else {
        return (404, json!({ "error": "authorization request not found or already claimed" }));
    };
    let Ok(doc) = serde_json::from_str::<Value>(&item.attributes_json) else {
        return (500, json!({ "error": "corrupt authorization record" }));
    };
    let exp = doc.get("expires_at_ms").and_then(|v| v.as_u64()).unwrap_or(0);
    if now_ms() > exp {
        let _ = db::delete_item(TABLE_COMMENTS, &key);
        return (410, json!({ "error": "authorization request expired" }));
    }
    if doc.get("status").and_then(|v| v.as_str()) != Some("pending") {
        return (409, json!({ "error": "authorization request has already been approved" }));
    }

    let default_handle = sanitize_handle(val.get("default_handle").and_then(|v| v.as_str()));
    let (raw_tok, author_id, sess_exp) = match verify_challenge_and_mint_session(&val, &default_handle)
    {
        Ok(x) => x,
        Err(e) => return e,
    };

    let agent_name = doc
        .get("agent_name")
        .and_then(|v| v.as_str())
        .unwrap_or("AI Agent");
    let updated = db::Item {
        pk: key.pk,
        sk: None,
        attributes_json: json!({
            "auth_id": auth_id,
            "agent_name": agent_name,
            "status": "approved",
            "session_token": raw_tok,
            "author_id": author_id,
            "default_handle": default_handle,
            "session_expires_at_ms": sess_exp,
            "expires_at_ms": exp,
        })
        .to_string(),
    };
    if db::put_item(TABLE_COMMENTS, &updated).is_err() {
        return (500, json!({ "error": "failed to finalize agent authorization" }));
    }
    (
        200,
        json!({
            "ok": true,
            "auth_id": auth_id,
            "status": "approved",
            "author_id": author_id,
            "default_handle": default_handle,
            "expires_at_ms": sess_exp,
        }),
    )
}

/// Polls an ephemeral MCP wallet authorization request. Once approved, atomically consumes and
/// deletes the staging record so the plaintext `session_token` is handed off once and never lingers.
pub fn poll_mcp_wallet_auth(auth_id: &str) -> Result<Value, &'static str> {
    let clean = auth_id.trim();
    if !validate_mcp_auth_id(clean) {
        return Err("invalid `auth_id` (expected `gma_...`)");
    }
    let key = db::KeyValue {
        pk: format!("MCP_AUTH#{clean}"),
        sk: None,
    };
    let Ok(Some(item)) = db::get_item(TABLE_COMMENTS, &key, true) else {
        return Err("authorization request not found, expired, or already claimed");
    };
    let Ok(doc) = serde_json::from_str::<Value>(&item.attributes_json) else {
        return Err("corrupt authorization record");
    };
    let exp = doc.get("expires_at_ms").and_then(|v| v.as_u64()).unwrap_or(0);
    if now_ms() > exp {
        let _ = db::delete_item(TABLE_COMMENTS, &key);
        return Err("authorization request expired — call `grants_start_wallet_auth` again");
    }
    let status = doc.get("status").and_then(|v| v.as_str()).unwrap_or("pending");
    if status != "approved" {
        return Ok(json!({
            "auth_id": clean,
            "status": "pending",
            "authorize_url": format!("https://grants.fortitude.grexie.com/auth/mcp?id={clean}"),
            "expires_at_ms": exp,
        }));
    }
    // Single pickup: delete staging record immediately
    let _ = db::delete_item(TABLE_COMMENTS, &key);
    Ok(json!({
        "auth_id": clean,
        "status": "approved",
        "session_token": doc.get("session_token").and_then(|v| v.as_str()).unwrap_or(""),
        "author_id": doc.get("author_id").and_then(|v| v.as_str()).unwrap_or(""),
        "default_handle": doc.get("default_handle").and_then(|v| v.as_str()).unwrap_or(""),
        "expires_at_ms": doc.get("session_expires_at_ms").and_then(|v| v.as_u64()).unwrap_or(0),
        "usage": "Pass `session_token` as an argument to `grants_post_comment`, `grants_delete_comment`, `grants_toggle_comment_like`, `grants_react_proposal`, `grants_get_proposal_comments`, or `grants_whoami` (or as `Authorization: Bearer <session_token>`)."
    }))
}

/// Returns compact comment count + community thumbs up/down sentiment for a proposal.
pub fn get_proposal_discussion_summary(
    chain_id: u64,
    proposal_id: u64,
    auth_header: Option<&str>,
) -> Value {
    let viewer = resolve_session_author_id(auth_header);
    let cmts_req = db::QueryRequest {
        table: TABLE_COMMENTS.to_string(),
        pk: format!("COMMENTS#{chain_id}#{proposal_id}"),
        sk_prefix: Some("C#".to_string()),
        limit: Some(500),
        consistent_read: false,
    };
    let comment_count = db::query(&cmts_req)
        .map(|r| r.items.len() as u64)
        .unwrap_or(0);
    let (up, down, score, my_reaction) =
        load_proposal_sentiment(chain_id, proposal_id, viewer.as_deref());
    json!({
        "comment_count": comment_count,
        "up": up,
        "down": down,
        "score": score,
        "my_reaction": my_reaction,
    })
}

fn resolve_item_author_id(v: &Value, pepper: Option<&[u8; 32]>) -> Option<String> {
    if let Some(aid) = v.get("author_id").and_then(|x| x.as_str()) {
        if !aid.is_empty() {
            return Some(aid.to_string());
        }
    }
    if let (Some(p), Some(legacy)) = (pepper, v.get("author_address").and_then(|x| x.as_str())) {
        return author_id_from_legacy_fort1(p, legacy);
    }
    None
}

fn load_proposal_sentiment(
    chain_id: u64,
    proposal_id: u64,
    viewer_id: Option<&str>,
) -> (u64, u64, i64, i8) {
    let pk = format!("REACTIONS#{chain_id}#{proposal_id}");
    let req = db::QueryRequest {
        table: TABLE_COMMENTS.to_string(),
        pk: pk.clone(),
        sk_prefix: Some("R#".to_string()),
        limit: Some(1000),
        consistent_read: false,
    };
    let pepper = get_or_init_pepper().ok();
    let mut up: u64 = 0;
    let mut down: u64 = 0;
    let mut my_reaction: i8 = 0;
    if let Ok(res) = db::query(&req) {
        for item in res.items {
            if let Ok(v) = serde_json::from_str::<Value>(&item.attributes_json) {
                let r = v.get("reaction").and_then(|x| x.as_i64()).unwrap_or(0);
                let aid = resolve_item_author_id(&v, pepper.as_ref());
                // Auto-scrub any legacy reaction record containing raw fort1...
                if v.get("author_address").is_some() {
                    if let (Some(ref new_aid), Some(ref old_sk)) = (&aid, &item.sk) {
                        let new_sk = format!("R#{new_aid}");
                        let migrated = db::Item {
                            pk: pk.clone(),
                            sk: Some(new_sk),
                            attributes_json: json!({
                                "proposal_id": proposal_id,
                                "author_id": new_aid,
                                "reaction": r,
                                "updated_at_ms": v.get("updated_at_ms").and_then(|x| x.as_u64()).unwrap_or_else(now_ms),
                            })
                            .to_string(),
                        };
                        if db::put_item(TABLE_COMMENTS, &migrated).is_ok() {
                            let _ = db::delete_item(
                                TABLE_COMMENTS,
                                &db::KeyValue {
                                    pk: pk.clone(),
                                    sk: Some(old_sk.clone()),
                                },
                            );
                        }
                    }
                }
                if r > 0 {
                    up += 1;
                    if viewer_id.is_some() && aid.as_deref() == viewer_id {
                        my_reaction = 1;
                    }
                } else if r < 0 {
                    down += 1;
                    if viewer_id.is_some() && aid.as_deref() == viewer_id {
                        my_reaction = -1;
                    }
                }
            }
        }
    }
    let score = (up as i64) - (down as i64);
    (up, down, score, my_reaction)
}

/// `GET /api/comments?chain=4314&proposal_id=1`
pub fn handle_list_comments(
    chain_id: u64,
    proposal_id: u64,
    auth_header: Option<&str>,
) -> (u16, Value) {
    if let Err(e) = validate_chain(chain_id) {
        return (400, json!({ "error": e }));
    }
    if proposal_id == 0 {
        return (400, json!({ "error": "missing valid proposal_id" }));
    }
    let viewer = resolve_session_author_id(auth_header);
    let pepper = get_or_init_pepper().ok();

    // 1. Load all comment likes for this proposal (race-free exact counts + auto-scrub legacy)
    let likes_pk = format!("LIKES#{chain_id}#{proposal_id}");
    let likes_req = db::QueryRequest {
        table: TABLE_COMMENTS.to_string(),
        pk: likes_pk.clone(),
        sk_prefix: Some("L#".to_string()),
        limit: Some(2000),
        consistent_read: false,
    };
    let mut like_counts: HashMap<String, u64> = HashMap::new();
    let mut liked_by_me: HashMap<String, bool> = HashMap::new();
    if let Ok(lres) = db::query(&likes_req) {
        for item in lres.items {
            if let Ok(v) = serde_json::from_str::<Value>(&item.attributes_json) {
                if let (Some(cid), Some(aid)) = (
                    v.get("comment_id").and_then(|x| x.as_str()),
                    resolve_item_author_id(&v, pepper.as_ref()),
                ) {
                    if v.get("author_address").is_some() {
                        if let Some(ref old_sk) = item.sk {
                            let new_sk = format!("L#{cid}#{aid}");
                            let migrated = db::Item {
                                pk: likes_pk.clone(),
                                sk: Some(new_sk),
                                attributes_json: json!({
                                    "comment_id": cid,
                                    "author_id": aid,
                                    "created_at_ms": v.get("created_at_ms").and_then(|x| x.as_u64()).unwrap_or_else(now_ms),
                                })
                                .to_string(),
                            };
                            if db::put_item(TABLE_COMMENTS, &migrated).is_ok() {
                                let _ = db::delete_item(
                                    TABLE_COMMENTS,
                                    &db::KeyValue {
                                        pk: likes_pk.clone(),
                                        sk: Some(old_sk.clone()),
                                    },
                                );
                            }
                        }
                    }
                    *like_counts.entry(cid.to_string()).or_insert(0) += 1;
                    if viewer.as_deref() == Some(aid.as_str()) {
                        liked_by_me.insert(cid.to_string(), true);
                    }
                }
            }
        }
    }

    // 2. Load proposal comments (never emit `author_address`; auto-scrub legacy items in-place)
    let cmts_pk = format!("COMMENTS#{chain_id}#{proposal_id}");
    let cmts_req = db::QueryRequest {
        table: TABLE_COMMENTS.to_string(),
        pk: cmts_pk.clone(),
        sk_prefix: Some("C#".to_string()),
        limit: Some(500),
        consistent_read: false,
    };
    let mut comments = Vec::new();
    if let Ok(cres) = db::query(&cmts_req) {
        for item in cres.items {
            if let Ok(mut v) = serde_json::from_str::<Value>(&item.attributes_json) {
                let cid = v
                    .get("id")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string();
                if cid.is_empty() {
                    continue;
                }
                let had_legacy_addr = v.get("author_address").is_some();
                let aid = resolve_item_author_id(&v, pepper.as_ref())
                    .unwrap_or_else(|| "usr_anonymous".to_string());
                if had_legacy_addr {
                    if let Some(obj) = v.as_object_mut() {
                        obj.remove("author_address");
                        obj.insert("author_id".to_string(), json!(aid));
                    }
                    if let Some(ref sk) = item.sk {
                        let scrubbed = db::Item {
                            pk: cmts_pk.clone(),
                            sk: Some(sk.clone()),
                            attributes_json: v.to_string(),
                        };
                        let _ = db::put_item(TABLE_COMMENTS, &scrubbed);
                    }
                }
                let lc = like_counts.get(&cid).copied().unwrap_or(0);
                let lbm = liked_by_me.get(&cid).copied().unwrap_or(false);
                let is_mine = viewer.as_deref() == Some(aid.as_str());
                if let Some(obj) = v.as_object_mut() {
                    obj.remove("author_address");
                    obj.remove("sk");
                    obj.insert("author_id".to_string(), json!(aid));
                    obj.insert("like_count".to_string(), json!(lc));
                    obj.insert("liked_by_me".to_string(), json!(lbm));
                    obj.insert("is_mine".to_string(), json!(is_mine));
                }
                comments.push(v);
            }
        }
    }

    // 3. Load proposal thumbs up / down sentiment
    let (up, down, score, my_reaction) =
        load_proposal_sentiment(chain_id, proposal_id, viewer.as_deref());

    (
        200,
        json!({
            "chain_id": chain_id,
            "proposal_id": proposal_id,
            "sentiment": {
                "up": up,
                "down": down,
                "score": score,
                "my_reaction": my_reaction,
            },
            "comments": comments,
        }),
    )
}

/// `GET /api/comments/summary?chain=4314&ids=1,2,3`
pub fn handle_summary(
    chain_id: u64,
    ids_csv: &str,
    auth_header: Option<&str>,
) -> (u16, Value) {
    if let Err(e) = validate_chain(chain_id) {
        return (400, json!({ "error": e }));
    }
    let viewer = resolve_session_author_id(auth_header);
    let mut out = serde_json::Map::new();
    for raw in ids_csv.split(',').take(40) {
        let Ok(pid) = raw.trim().parse::<u64>() else {
            continue;
        };
        if pid == 0 {
            continue;
        }
        let cmts_req = db::QueryRequest {
            table: TABLE_COMMENTS.to_string(),
            pk: format!("COMMENTS#{chain_id}#{pid}"),
            sk_prefix: Some("C#".to_string()),
            limit: Some(500),
            consistent_read: false,
        };
        let comment_count = db::query(&cmts_req)
            .map(|r| r.items.len() as u64)
            .unwrap_or(0);
        let (up, down, score, my_reaction) =
            load_proposal_sentiment(chain_id, pid, viewer.as_deref());
        out.insert(
            pid.to_string(),
            json!({
                "comment_count": comment_count,
                "up": up,
                "down": down,
                "score": score,
                "my_reaction": my_reaction,
            }),
        );
    }
    (200, json!({ "chain_id": chain_id, "proposals": Value::Object(out) }))
}

/// `POST /api/comments` (Bearer `gc_...` required)
pub fn handle_create_comment(body: &[u8], auth_header: Option<&str>) -> (u16, Value) {
    let Some((author_id, default_handle)) = resolve_session_info(auth_header) else {
        return (
            401,
            json!({ "error": "sign in with your Honeypot wallet to post a comment" }),
        );
    };
    if let Err(e) = check_rate_limit(&author_id, "cmt", COMMENTS_PER_WINDOW) {
        return (429, json!({ "error": e }));
    }
    let Ok(val) = serde_json::from_slice::<Value>(body) else {
        return (400, json!({ "error": "invalid JSON body" }));
    };
    let chain_id = val.get("chain_id").and_then(|v| v.as_u64()).unwrap_or(4314);
    if let Err(e) = validate_chain(chain_id) {
        return (400, json!({ "error": e }));
    }
    let proposal_id = val.get("proposal_id").and_then(|v| v.as_u64()).unwrap_or(0);
    if proposal_id == 0 {
        return (400, json!({ "error": "missing valid proposal_id" }));
    }
    let stance = match normalize_stance(val.get("stance").and_then(|v| v.as_str())) {
        Ok(s) => s,
        Err(e) => return (400, json!({ "error": e })),
    };
    let raw_body = val
        .get("body")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    let char_count = raw_body.chars().count();
    if char_count == 0 || char_count > MAX_COMMENT_CHARS {
        return (
            400,
            json!({ "error": "comment body must be between 1 and 2000 characters" }),
        );
    }
    let explicit_handle = sanitize_handle(val.get("author_handle").and_then(|v| v.as_str()));
    let author_handle = if explicit_handle.is_empty() {
        default_handle
    } else {
        explicit_handle
    };

    // Optional parent_id (flatten nested replies to single level like Instagram/TikTok)
    let mut parent_id: Option<String> = None;
    if let Some(raw_pid) = val
        .get("parent_id")
        .and_then(|v| v.as_str())
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        if !validate_comment_id(raw_pid) {
            return (400, json!({ "error": "invalid parent_id" }));
        }
        let lookup = db::QueryRequest {
            table: TABLE_COMMENTS.to_string(),
            pk: format!("COMMENTS#{chain_id}#{proposal_id}"),
            sk_prefix: Some("C#".to_string()),
            limit: Some(500),
            consistent_read: true,
        };
        if let Ok(res) = db::query(&lookup) {
            for item in res.items {
                if let Ok(pv) = serde_json::from_str::<Value>(&item.attributes_json) {
                    if pv.get("id").and_then(|x| x.as_str()) == Some(raw_pid) {
                        let root_parent = pv
                            .get("parent_id")
                            .and_then(|x| x.as_str())
                            .filter(|s| !s.is_empty())
                            .unwrap_or(raw_pid);
                        parent_id = Some(root_parent.to_string());
                        break;
                    }
                }
            }
        }
        if parent_id.is_none() {
            return (404, json!({ "error": "parent comment not found" }));
        }
    }

    let cid_hex = match random_hex(8) {
        Ok(h) => h,
        Err(e) => return (500, json!({ "error": e })),
    };
    let comment_id = format!("cmt_{cid_hex}");
    let ts = now_ms();
    let sk = format!("C#{ts:013}#{comment_id}");

    let stored_obj = json!({
        "id": comment_id,
        "chain_id": chain_id,
        "proposal_id": proposal_id,
        "parent_id": parent_id,
        "author_id": author_id,
        "author_handle": author_handle,
        "stance": stance,
        "body": raw_body,
        "created_at_ms": ts,
    });

    let item = db::Item {
        pk: format!("COMMENTS#{chain_id}#{proposal_id}"),
        sk: Some(sk),
        attributes_json: stored_obj.to_string(),
    };
    if db::put_item(TABLE_COMMENTS, &item).is_err() {
        return (500, json!({ "error": "failed to store comment" }));
    }
    (
        201,
        json!({
            "id": comment_id,
            "chain_id": chain_id,
            "proposal_id": proposal_id,
            "parent_id": parent_id,
            "author_id": author_id,
            "author_handle": author_handle,
            "stance": stance,
            "body": raw_body,
            "created_at_ms": ts,
            "like_count": 0,
            "liked_by_me": false,
            "is_mine": true,
        }),
    )
}

/// `POST /api/comments/delete` (Bearer `gc_...` required, author-only)
pub fn handle_delete_comment(body: &[u8], auth_header: Option<&str>) -> (u16, Value) {
    let Some(author_id) = resolve_session_author_id(auth_header) else {
        return (401, json!({ "error": "sign in required" }));
    };
    let Ok(val) = serde_json::from_slice::<Value>(body) else {
        return (400, json!({ "error": "invalid JSON body" }));
    };
    let chain_id = val.get("chain_id").and_then(|v| v.as_u64()).unwrap_or(4314);
    if let Err(e) = validate_chain(chain_id) {
        return (400, json!({ "error": e }));
    }
    let proposal_id = val.get("proposal_id").and_then(|v| v.as_u64()).unwrap_or(0);
    let Some(comment_id) = val
        .get("comment_id")
        .and_then(|v| v.as_str())
        .filter(|s| validate_comment_id(s))
    else {
        return (400, json!({ "error": "invalid comment_id" }));
    };

    let pepper = get_or_init_pepper().ok();
    let pk = format!("COMMENTS#{chain_id}#{proposal_id}");
    let req = db::QueryRequest {
        table: TABLE_COMMENTS.to_string(),
        pk: pk.clone(),
        sk_prefix: Some("C#".to_string()),
        limit: Some(500),
        consistent_read: true,
    };
    let Ok(res) = db::query(&req) else {
        return (500, json!({ "error": "storage query failed" }));
    };
    let mut target_sk: Option<String> = None;
    for item in res.items {
        if let Ok(v) = serde_json::from_str::<Value>(&item.attributes_json) {
            if v.get("id").and_then(|x| x.as_str()) == Some(comment_id) {
                let item_aid = resolve_item_author_id(&v, pepper.as_ref());
                if item_aid.as_deref() != Some(author_id.as_str()) {
                    return (403, json!({ "error": "you can only delete your own comments" }));
                }
                target_sk = item.sk;
                break;
            }
        }
    }
    let Some(sk) = target_sk else {
        return (404, json!({ "error": "comment not found" }));
    };
    let del_key = db::KeyValue { pk, sk: Some(sk) };
    if db::delete_item(TABLE_COMMENTS, &del_key).is_err() {
        return (500, json!({ "error": "failed to delete comment" }));
    }
    (200, json!({ "ok": true, "deleted_id": comment_id }))
}

/// `POST /api/comments/like` (Bearer `gc_...` required) -> toggles heart/like on a comment
pub fn handle_toggle_comment_like(body: &[u8], auth_header: Option<&str>) -> (u16, Value) {
    let Some(author_id) = resolve_session_author_id(auth_header) else {
        return (401, json!({ "error": "sign in with your Honeypot wallet to like comments" }));
    };
    if let Err(e) = check_rate_limit(&author_id, "act", ACTIONS_PER_WINDOW) {
        return (429, json!({ "error": e }));
    }
    let Ok(val) = serde_json::from_slice::<Value>(body) else {
        return (400, json!({ "error": "invalid JSON body" }));
    };
    let chain_id = val.get("chain_id").and_then(|v| v.as_u64()).unwrap_or(4314);
    if let Err(e) = validate_chain(chain_id) {
        return (400, json!({ "error": e }));
    }
    let proposal_id = val.get("proposal_id").and_then(|v| v.as_u64()).unwrap_or(0);
    if proposal_id == 0 {
        return (400, json!({ "error": "missing valid proposal_id" }));
    }
    let Some(comment_id) = val
        .get("comment_id")
        .and_then(|v| v.as_str())
        .filter(|s| validate_comment_id(s))
    else {
        return (400, json!({ "error": "invalid comment_id" }));
    };

    let action_mode = val
        .get("action")
        .and_then(|v| v.as_str())
        .unwrap_or("toggle")
        .trim()
        .to_ascii_lowercase();
    let pk = format!("LIKES#{chain_id}#{proposal_id}");
    let sk = format!("L#{comment_id}#{author_id}");
    let key = db::KeyValue {
        pk: pk.clone(),
        sk: Some(sk.clone()),
    };
    let already_liked = match db::get_item(TABLE_COMMENTS, &key, true) {
        Ok(Some(_)) => true,
        Ok(None) => false,
        Err(_) => return (500, json!({ "error": "storage lookup failed" })),
    };
    let want_liked = match action_mode.as_str() {
        "like" => true,
        "unlike" => false,
        _ => !already_liked,
    };
    let liked = if want_liked && !already_liked {
        let item = db::Item {
            pk: pk.clone(),
            sk: Some(sk),
            attributes_json: json!({
                "comment_id": comment_id,
                "author_id": author_id,
                "created_at_ms": now_ms(),
            })
            .to_string(),
        };
        if db::put_item(TABLE_COMMENTS, &item).is_err() {
            return (500, json!({ "error": "failed to like comment" }));
        }
        true
    } else if !want_liked && already_liked {
        if db::delete_item(TABLE_COMMENTS, &key).is_err() {
            return (500, json!({ "error": "failed to unlike comment" }));
        }
        false
    } else {
        already_liked
    };

    let count_req = db::QueryRequest {
        table: TABLE_COMMENTS.to_string(),
        pk,
        sk_prefix: Some(format!("L#{comment_id}#")),
        limit: Some(2000),
        consistent_read: true,
    };
    let like_count = db::query(&count_req)
        .map(|r| r.items.len() as u64)
        .unwrap_or(if liked { 1 } else { 0 });

    (
        200,
        json!({
            "comment_id": comment_id,
            "liked": liked,
            "like_count": like_count,
        }),
    )
}

/// `POST /api/proposals/react` (Bearer `gc_...` required) -> open thumbs up (+1) / down (-1) / clear (0)
pub fn handle_proposal_react(body: &[u8], auth_header: Option<&str>) -> (u16, Value) {
    let Some(author_id) = resolve_session_author_id(auth_header) else {
        return (
            401,
            json!({ "error": "sign in with your Honeypot wallet to like or dislike proposals" }),
        );
    };
    if let Err(e) = check_rate_limit(&author_id, "act", ACTIONS_PER_WINDOW) {
        return (429, json!({ "error": e }));
    }
    let Ok(val) = serde_json::from_slice::<Value>(body) else {
        return (400, json!({ "error": "invalid JSON body" }));
    };
    let chain_id = val.get("chain_id").and_then(|v| v.as_u64()).unwrap_or(4314);
    if let Err(e) = validate_chain(chain_id) {
        return (400, json!({ "error": e }));
    }
    let proposal_id = val.get("proposal_id").and_then(|v| v.as_u64()).unwrap_or(0);
    if proposal_id == 0 {
        return (400, json!({ "error": "missing valid proposal_id" }));
    }
    let req_reaction = val.get("reaction").and_then(|v| v.as_i64()).unwrap_or(0);
    if !matches!(req_reaction, -1 | 0 | 1) {
        return (400, json!({ "error": "reaction must be 1 (thumbs up), -1 (thumbs down), or 0 (clear)" }));
    }

    let pk = format!("REACTIONS#{chain_id}#{proposal_id}");
    let sk = format!("R#{author_id}");
    let key = db::KeyValue {
        pk: pk.clone(),
        sk: Some(sk.clone()),
    };

    let set_mode = val
        .get("mode")
        .and_then(|v| v.as_str())
        .map(|s| s.eq_ignore_ascii_case("set"))
        .unwrap_or(false);

    // Toggle semantics by default (UI); idempotent set semantics when `mode == "set"` (MCP agents)
    let existing_val = match db::get_item(TABLE_COMMENTS, &key, true) {
        Ok(Some(item)) => serde_json::from_str::<Value>(&item.attributes_json)
            .ok()
            .and_then(|v| v.get("reaction").and_then(|r| r.as_i64()))
            .unwrap_or(0),
        _ => 0,
    };

    let effective = if set_mode {
        req_reaction
    } else if req_reaction == 0 || existing_val == req_reaction {
        0
    } else {
        req_reaction
    };

    if effective == 0 {
        let _ = db::delete_item(TABLE_COMMENTS, &key);
    } else {
        let item = db::Item {
            pk,
            sk: Some(sk),
            attributes_json: json!({
                "proposal_id": proposal_id,
                "author_id": author_id,
                "reaction": effective,
                "updated_at_ms": now_ms(),
            })
            .to_string(),
        };
        if db::put_item(TABLE_COMMENTS, &item).is_err() {
            return (500, json!({ "error": "failed to store reaction" }));
        }
    }

    // Recompute exact aggregate counts
    let (up, down, score, my_reaction) =
        load_proposal_sentiment(chain_id, proposal_id, Some(&author_id));
    (
        200,
        json!({
            "chain_id": chain_id,
            "proposal_id": proposal_id,
            "up": up,
            "down": down,
            "score": score,
            "my_reaction": my_reaction,
        }),
    )
}
