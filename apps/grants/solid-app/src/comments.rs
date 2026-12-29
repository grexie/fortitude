//! Off-chain Proposal Discussion Feed (Comments, Replies, Comment Likes) &
//! Open Community Sentiment (Proposal Thumbs Up / Thumbs Down) backed by `solid:db` DynamoDB.
//!
//! Security & authorization:
//! - ANY Fortitude wallet user (including users with 0 on-chain voting reputation and 0 FORT)
//!   can authenticate off-chain via a single-use challenge signed with Honeypot `fort_signMessage`
//!   (FIPS 204 ML-DSA-65 verified against `fort1... = bech32m("fort", SHA3-256("fort:addr:v1:" || pk))`).
//! - Once verified, a random 24-byte session token (`gc_...`) is persisted in DynamoDB (hashed with
//!   SHA3-256) for 30 days so commenting, replying, liking comments, and toggling thumbs up/down on
//!   proposals happen instantaneously with zero wallet popups and zero on-chain gas.
//! - Exact aggregate counts (`like_count`, `up`, `down`, `score`) are computed directly from
//!   per-user DynamoDB records (`SK = L#<cmt>#<addr>` and `SK = R#<addr>`), eliminating counter races
//!   and guaranteeing at most 1 like per comment and 1 thumbs reaction per proposal per wallet.

use crate::db;
use crate::mldsa65_fast::{verify_mldsa65, PK_LEN, SIG_LEN};
use bech32::{Bech32m, Hrp};
use serde_json::{json, Value};
use sha3::{Digest, Sha3_256};
use std::collections::HashMap;
use wasi::clocks::wall_clock;
use wasi::random::random as wasi_random;

const TABLE_COMMENTS: &str = "grants_comments";
const ADDR_DOMAIN_SEP: &[u8] = b"fort:addr:v1:";
const FORT_MSG_DOMAIN_SEP: &[u8] = b"fort:msg:v1:";
const FORT_SIG_CONTEXT: &[u8] = b"fort:sig:v1";

const CHALLENGE_TTL_MS: u64 = 5 * 60 * 1000; // 5 minutes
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

fn normalize_fort1(addr: &str) -> Result<(String, [u8; 32]), &'static str> {
    let trimmed = addr.trim().to_ascii_lowercase();
    if !trimmed.starts_with("fort1") {
        return Err("expected a valid fort1... Fortitude address");
    }
    let (hrp, bytes) = bech32::decode(&trimmed).map_err(|_| "invalid fort1 Bech32m address")?;
    if hrp != Hrp::parse_unchecked("fort") {
        return Err("unexpected Bech32m HRP");
    }
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "fort1 address payload must be 32 bytes")?;
    let canonical =
        bech32::encode::<Bech32m>(Hrp::parse_unchecked("fort"), &arr).map_err(|_| "bech32 encode error")?;
    Ok((canonical, arr))
}

fn derive_fort_address_bytes(pk: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(ADDR_DOMAIN_SEP);
    h.update(pk);
    h.finalize().into()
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

fn resolve_session_address(auth_header: Option<&str>) -> Option<String> {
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
    doc.get("address")?.as_str().map(|s| s.to_string())
}

fn check_rate_limit(address: &str, bucket: &str, max_count: u64) -> Result<(), &'static str> {
    let window = now_ms() / RATE_WINDOW_MS;
    let key = db::KeyValue {
        pk: format!("RATE#{bucket}#{address}#{window}"),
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

/// `POST /api/comments/auth/challenge` -> `{ address: "fort1..." }`
pub fn handle_auth_challenge(body: &[u8]) -> (u16, Value) {
    let Ok(val) = serde_json::from_slice::<Value>(body) else {
        return (400, json!({ "error": "invalid JSON body" }));
    };
    let Some(raw_addr) = val.get("address").and_then(|v| v.as_str()) else {
        return (400, json!({ "error": "missing `address`" }));
    };
    let (addr, _) = match normalize_fort1(raw_addr) {
        Ok(x) => x,
        Err(e) => return (400, json!({ "error": e })),
    };
    let nonce = match random_hex(16) {
        Ok(n) => n,
        Err(e) => return (500, json!({ "error": e })),
    };
    let issued_at = now_ms();
    let expires_at = issued_at.saturating_add(CHALLENGE_TTL_MS);
    let message = format!(
        "Fortitude Grants DAO — Off-Chain Discussion Sign-In\nAddress: {addr}\nDomain: grants.fortitude.grexie.com\nNonce: {nonce}\nIssued: {issued_at}"
    );
    let item = db::Item {
        pk: format!("AUTH_CHALLENGE#{nonce}"),
        sk: None,
        attributes_json: json!({
            "nonce": nonce,
            "address": addr,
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
            "address": addr,
            "message": message,
            "expires_at_ms": expires_at,
        }),
    )
}

/// `POST /api/comments/auth/verify` -> `{ nonce, address, public_key_hex, signature_hex }`
pub fn handle_auth_verify(body: &[u8]) -> (u16, Value) {
    let Ok(val) = serde_json::from_slice::<Value>(body) else {
        return (400, json!({ "error": "invalid JSON body" }));
    };
    let Some(nonce) = val
        .get("nonce")
        .and_then(|v| v.as_str())
        .map(|s| s.trim())
        .filter(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()))
    else {
        return (400, json!({ "error": "invalid or missing `nonce`" }));
    };
    let Some(raw_addr) = val.get("address").and_then(|v| v.as_str()) else {
        return (400, json!({ "error": "missing `address`" }));
    };
    let (addr, addr_bytes) = match normalize_fort1(raw_addr) {
        Ok(x) => x,
        Err(e) => return (400, json!({ "error": e })),
    };
    let Some(pk_hex) = val.get("public_key_hex").and_then(|v| v.as_str()) else {
        return (400, json!({ "error": "missing `public_key_hex`" }));
    };
    let Some(sig_hex) = val.get("signature_hex").and_then(|v| v.as_str()) else {
        return (400, json!({ "error": "missing `signature_hex`" }));
    };
    let pk_bytes = match decode_hex_bytes(pk_hex) {
        Ok(b) if b.len() == PK_LEN => b,
        _ => return (400, json!({ "error": "invalid ML-DSA-65 public key (expected 1952 bytes)" })),
    };
    let sig_bytes = match decode_hex_bytes(sig_hex) {
        Ok(b) if b.len() == SIG_LEN => b,
        _ => return (400, json!({ "error": "invalid ML-DSA-65 signature (expected 3309 bytes)" })),
    };

    // Cryptographically bind ML-DSA-65 public key to the claimed fort1... address
    if derive_fort_address_bytes(&pk_bytes) != addr_bytes {
        return (403, json!({ "error": "public key does not match Fortitude address" }));
    }

    let key = db::KeyValue {
        pk: format!("AUTH_CHALLENGE#{nonce}"),
        sk: None,
    };
    let Ok(Some(item)) = db::get_item(TABLE_COMMENTS, &key, true) else {
        return (400, json!({ "error": "challenge expired or already used" }));
    };
    // Single-use challenge: consume immediately
    let _ = db::delete_item(TABLE_COMMENTS, &key);

    let Ok(chal) = serde_json::from_str::<Value>(&item.attributes_json) else {
        return (500, json!({ "error": "corrupt challenge record" }));
    };
    let exp = chal.get("expires_at_ms").and_then(|v| v.as_u64()).unwrap_or(0);
    if now_ms() > exp {
        return (400, json!({ "error": "challenge expired — please sign in again" }));
    }
    let chal_addr = chal.get("address").and_then(|v| v.as_str()).unwrap_or("");
    if chal_addr != addr {
        return (403, json!({ "error": "challenge address mismatch" }));
    }
    let message = chal.get("message").and_then(|v| v.as_str()).unwrap_or("");
    let mut framed_msg = Vec::with_capacity(FORT_MSG_DOMAIN_SEP.len() + message.len());
    framed_msg.extend_from_slice(FORT_MSG_DOMAIN_SEP);
    framed_msg.extend_from_slice(message.as_bytes());

    if !verify_mldsa65(&pk_bytes, &framed_msg, FORT_SIG_CONTEXT, &sig_bytes) {
        return (403, json!({ "error": "ML-DSA-65 wallet signature verification failed" }));
    }

    let raw_tok_hex = match random_hex(24) {
        Ok(h) => h,
        Err(e) => return (500, json!({ "error": e })),
    };
    let raw_tok = format!("gc_{raw_tok_hex}");
    let tok_hash = hex::encode(sha3_256(raw_tok.as_bytes()));
    let sess_exp = now_ms().saturating_add(SESSION_TTL_MS);

    let sess_item = db::Item {
        pk: format!("AUTH_SESSION#{tok_hash}"),
        sk: None,
        attributes_json: json!({
            "address": addr,
            "created_at_ms": now_ms(),
            "expires_at_ms": sess_exp,
        })
        .to_string(),
    };
    if db::put_item(TABLE_COMMENTS, &sess_item).is_err() {
        return (500, json!({ "error": "failed to save session" }));
    }

    (
        200,
        json!({
            "token": raw_tok,
            "address": addr,
            "expires_at_ms": sess_exp,
        }),
    )
}

/// `GET /api/comments/auth/me`
pub fn handle_auth_me(auth_header: Option<&str>) -> (u16, Value) {
    match resolve_session_address(auth_header) {
        Some(address) => (200, json!({ "authenticated": true, "address": address })),
        None => (200, json!({ "authenticated": false, "address": Value::Null })),
    }
}

fn load_proposal_sentiment(
    chain_id: u64,
    proposal_id: u64,
    viewer_addr: Option<&str>,
) -> (u64, u64, i64, i8) {
    let req = db::QueryRequest {
        table: TABLE_COMMENTS.to_string(),
        pk: format!("REACTIONS#{chain_id}#{proposal_id}"),
        sk_prefix: Some("R#".to_string()),
        limit: Some(1000),
        consistent_read: false,
    };
    let mut up: u64 = 0;
    let mut down: u64 = 0;
    let mut my_reaction: i8 = 0;
    if let Ok(res) = db::query(&req) {
        for item in res.items {
            if let Ok(v) = serde_json::from_str::<Value>(&item.attributes_json) {
                let r = v.get("reaction").and_then(|x| x.as_i64()).unwrap_or(0);
                let addr = v.get("author_address").and_then(|x| x.as_str()).unwrap_or("");
                if r > 0 {
                    up += 1;
                    if viewer_addr == Some(addr) {
                        my_reaction = 1;
                    }
                } else if r < 0 {
                    down += 1;
                    if viewer_addr == Some(addr) {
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
    let viewer = resolve_session_address(auth_header);

    // 1. Load all comment likes for this proposal (race-free exact counts)
    let likes_req = db::QueryRequest {
        table: TABLE_COMMENTS.to_string(),
        pk: format!("LIKES#{chain_id}#{proposal_id}"),
        sk_prefix: Some("L#".to_string()),
        limit: Some(2000),
        consistent_read: false,
    };
    let mut like_counts: HashMap<String, u64> = HashMap::new();
    let mut liked_by_me: HashMap<String, bool> = HashMap::new();
    if let Ok(lres) = db::query(&likes_req) {
        for item in lres.items {
            if let Ok(v) = serde_json::from_str::<Value>(&item.attributes_json) {
                if let (Some(cid), Some(addr)) = (
                    v.get("comment_id").and_then(|x| x.as_str()),
                    v.get("author_address").and_then(|x| x.as_str()),
                ) {
                    *like_counts.entry(cid.to_string()).or_insert(0) += 1;
                    if viewer.as_deref() == Some(addr) {
                        liked_by_me.insert(cid.to_string(), true);
                    }
                }
            }
        }
    }

    // 2. Load proposal comments
    let cmts_req = db::QueryRequest {
        table: TABLE_COMMENTS.to_string(),
        pk: format!("COMMENTS#{chain_id}#{proposal_id}"),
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
                let lc = like_counts.get(&cid).copied().unwrap_or(0);
                let lbm = liked_by_me.get(&cid).copied().unwrap_or(false);
                if let Some(obj) = v.as_object_mut() {
                    obj.insert("like_count".to_string(), json!(lc));
                    obj.insert("liked_by_me".to_string(), json!(lbm));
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
    let viewer = resolve_session_address(auth_header);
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
    let Some(author_address) = resolve_session_address(auth_header) else {
        return (
            401,
            json!({ "error": "sign in with your Honeypot wallet to post a comment" }),
        );
    };
    if let Err(e) = check_rate_limit(&author_address, "cmt", COMMENTS_PER_WINDOW) {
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
    let author_handle = sanitize_handle(val.get("author_handle").and_then(|v| v.as_str()));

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

    let comment_obj = json!({
        "id": comment_id,
        "sk": sk,
        "chain_id": chain_id,
        "proposal_id": proposal_id,
        "parent_id": parent_id,
        "author_address": author_address,
        "author_handle": author_handle,
        "stance": stance,
        "body": raw_body,
        "created_at_ms": ts,
        "like_count": 0,
        "liked_by_me": false,
    });

    let item = db::Item {
        pk: format!("COMMENTS#{chain_id}#{proposal_id}"),
        sk: Some(sk),
        attributes_json: comment_obj.to_string(),
    };
    if db::put_item(TABLE_COMMENTS, &item).is_err() {
        return (500, json!({ "error": "failed to store comment" }));
    }
    (201, comment_obj)
}

/// `POST /api/comments/delete` (Bearer `gc_...` required, author-only)
pub fn handle_delete_comment(body: &[u8], auth_header: Option<&str>) -> (u16, Value) {
    let Some(author_address) = resolve_session_address(auth_header) else {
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
                if v.get("author_address").and_then(|x| x.as_str()) != Some(author_address.as_str()) {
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
    let Some(author_address) = resolve_session_address(auth_header) else {
        return (401, json!({ "error": "sign in with your Honeypot wallet to like comments" }));
    };
    if let Err(e) = check_rate_limit(&author_address, "act", ACTIONS_PER_WINDOW) {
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

    let pk = format!("LIKES#{chain_id}#{proposal_id}");
    let sk = format!("L#{comment_id}#{author_address}");
    let key = db::KeyValue {
        pk: pk.clone(),
        sk: Some(sk.clone()),
    };
    let liked = match db::get_item(TABLE_COMMENTS, &key, true) {
        Ok(Some(_)) => {
            if db::delete_item(TABLE_COMMENTS, &key).is_err() {
                return (500, json!({ "error": "failed to unlike comment" }));
            }
            false
        }
        Ok(None) => {
            let item = db::Item {
                pk: pk.clone(),
                sk: Some(sk),
                attributes_json: json!({
                    "comment_id": comment_id,
                    "author_address": author_address,
                    "created_at_ms": now_ms(),
                })
                .to_string(),
            };
            if db::put_item(TABLE_COMMENTS, &item).is_err() {
                return (500, json!({ "error": "failed to like comment" }));
            }
            true
        }
        Err(_) => return (500, json!({ "error": "storage lookup failed" })),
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
    let Some(author_address) = resolve_session_address(auth_header) else {
        return (
            401,
            json!({ "error": "sign in with your Honeypot wallet to like or dislike proposals" }),
        );
    };
    if let Err(e) = check_rate_limit(&author_address, "act", ACTIONS_PER_WINDOW) {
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
    let sk = format!("R#{author_address}");
    let key = db::KeyValue {
        pk: pk.clone(),
        sk: Some(sk.clone()),
    };

    // Toggle semantics: clicking the same reaction again clears it
    let existing_val = match db::get_item(TABLE_COMMENTS, &key, true) {
        Ok(Some(item)) => serde_json::from_str::<Value>(&item.attributes_json)
            .ok()
            .and_then(|v| v.get("reaction").and_then(|r| r.as_i64()))
            .unwrap_or(0),
        _ => 0,
    };

    let effective = if req_reaction == 0 || existing_val == req_reaction {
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
                "author_address": author_address,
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
        load_proposal_sentiment(chain_id, proposal_id, Some(&author_address));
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
