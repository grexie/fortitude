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
use crate::http_client;
use crate::mcp::{call_view, dao_contract_for_chain, fip4_selector};
use crate::mldsa65_fast::{verify_mldsa65, PK_LEN, SIG_LEN};
use crate::rpc_upstreams_for_chain;
use crate::sponsor;
use crate::tag40;
use bech32::Hrp;
use serde_json::{json, Value};
use sha3::{Digest, Sha3_256};
use std::collections::{BTreeSet, HashMap, HashSet};
use wasi::clocks::wall_clock;
use wasi::random::random as wasi_random;

const TABLE_COMMENTS: &str = "grants_comments";
const GENESIS_CACHE_TTL_MS: u64 = 60_000;
/// `[DAO-006]` Short TTL for `ONCHAIN_MOD#` and `AUTHORITY_ID#` caches (always paired with live
/// on-chain checks and active invalidation on revocation or bootstrap sunset).
const ROLE_CACHE_TTL_MS: u64 = 60_000;
const CANONICAL_MARANAIA_GENESIS_SHORT: &str = "c75bd28546165c46";
const SCOPE_COMMENTS_WRITE: &str = "comments:write";
const SCOPE_REACTIONS_WRITE: &str = "reactions:write";
const SCOPE_MODERATION_WRITE: &str = "moderation:write";

/// `[DAO-011]` Paginates `solid:db` `query_page` calls using `after_sk` so large comment,
/// reaction, blocklist, or report partitions are never silently truncated.
fn query_all_pages(
    pk: &str,
    sk_prefix: Option<&str>,
    consistent_read: bool,
    max_items: usize,
) -> Result<Vec<db::Item>, String> {
    let mut out = Vec::new();
    let mut after_sk: Option<String> = None;
    let page_size = 250u32;
    while out.len() < max_items {
        let take = ((max_items - out.len()) as u32).min(page_size);
        let res = db::query_page(&db::QueryPageRequest {
            table: TABLE_COMMENTS.to_string(),
            pk: pk.to_string(),
            sk_prefix: sk_prefix.map(|s| s.to_string()),
            after_sk: after_sk.clone(),
            limit: Some(take),
            consistent_read,
        })?;
        out.extend(res.items);
        match res.next_sk {
            Some(next) if !next.is_empty() => after_sk = Some(next),
            _ => break,
        }
    }
    Ok(out)
}

/// `[DAO-007]` Validates and normalizes requested MCP authorization scopes.
/// Defaults strictly to `["comments:write", "reactions:write"]` (NEVER grants
/// `moderation:write` unless explicitly requested and approved by the user).
pub(crate) fn normalize_mcp_scopes(raw: Option<&Value>) -> Result<Vec<String>, &'static str> {
    let default_scopes = || {
        vec![
            SCOPE_COMMENTS_WRITE.to_string(),
            SCOPE_REACTIONS_WRITE.to_string(),
        ]
    };
    let Some(val) = raw else {
        return Ok(default_scopes());
    };
    if val.is_null() {
        return Ok(default_scopes());
    }
    let Some(arr) = val.as_array() else {
        return Err("`scopes` must be an array of scope strings");
    };
    if arr.is_empty() {
        return Ok(default_scopes());
    }
    let mut out: Vec<String> = Vec::new();
    for item in arr {
        let Some(s) = item.as_str().map(|x| x.trim().to_ascii_lowercase()) else {
            return Err("each scope must be a string");
        };
        let canonical = match s.as_str() {
            "comments:write" => SCOPE_COMMENTS_WRITE,
            "reactions:write" => SCOPE_REACTIONS_WRITE,
            "moderation:write" => SCOPE_MODERATION_WRITE,
            _ => {
                return Err(
                    "unsupported scope (allowed: comments:write, reactions:write, moderation:write)",
                )
            }
        };
        if !out.iter().any(|x| x == canonical) {
            out.push(canonical.to_string());
        }
    }
    Ok(out)
}

fn format_challenge_message(
    flow: &str,
    auth_id: Option<&str>,
    agent_name: Option<&str>,
    scopes: &[String],
    nonce: &str,
    issued_at: u64,
) -> String {
    let scopes_csv = scopes.join(", ");
    if flow == "mcp" {
        let aid = auth_id.unwrap_or("");
        let agent = agent_name.unwrap_or("AI Agent");
        format!(
            "Fortitude Grants DAO — AI Agent Authorization\nDomain: grants.fortitude.grexie.com\nFlow: mcp-agent-authorization\nAuth-ID: {aid}\nAgent: {agent}\nScopes: {scopes_csv}\nPrivacy: Your wallet address is NEVER stored or published.\nNonce: {nonce}\nIssued: {issued_at}"
        )
    } else {
        format!(
            "Fortitude Grants DAO — Off-Chain Discussion Sign-In\nDomain: grants.fortitude.grexie.com\nFlow: web-signin\nScopes: {scopes_csv}\nPrivacy: Your wallet address is NEVER stored or published.\nNonce: {nonce}\nIssued: {issued_at}"
        )
    }
}

/// Fetches the first 16 hex chars of the live chain's `genesis_hash` from RPC `/status`
/// (cached in DynamoDB per `(chain_id, dao)` for 60s so normal requests add 0 RPC roundtrips,
/// while a wiped/restarted testnet automatically switches to a brand-new namespace within 60s).
fn resolve_genesis_short(chain_id: u64, dao: &str) -> String {
    if let Ok(env_g) = std::env::var(format!("FORT_GRANTS_GENESIS_{chain_id}")) {
        let clean = env_g.trim().trim_start_matches("0x").to_ascii_lowercase();
        if clean.len() >= 8 && clean.bytes().all(|b| b.is_ascii_hexdigit()) {
            return clean.chars().take(16).collect();
        }
    }
    let cache_key = db::KeyValue {
        pk: format!("GENESIS_SCOPE#{chain_id}#{dao}"),
        sk: None,
    };
    let now = now_ms();
    let mut cached_hash: Option<String> = None;
    if let Ok(Some(item)) = db::get_item(TABLE_COMMENTS, &cache_key, false) {
        if let Ok(doc) = serde_json::from_str::<Value>(&item.attributes_json) {
            if let Some(gh) = doc.get("genesis_short").and_then(|v| v.as_str()) {
                if !gh.is_empty() {
                    let checked_at = doc.get("checked_at_ms").and_then(|v| v.as_u64()).unwrap_or(0);
                    if now.saturating_sub(checked_at) < GENESIS_CACHE_TTL_MS {
                        return gh.to_string();
                    }
                    cached_hash = Some(gh.to_string());
                }
            }
        }
    }

    let api_key = std::env::var("FORT_RPC_API_KEY").ok().filter(|s| !s.is_empty());
    for base in rpc_upstreams_for_chain(chain_id) {
        let url = format!("{base}/status");
        let mut hdrs: Vec<(&str, &str)> = vec![("accept", "application/json")];
        if let Some(ref k) = api_key {
            hdrs.push(("x-api-key", k.as_str()));
        }
        if let Ok((st, bytes)) = http_client::send_request("GET", &url, &hdrs, None, 64 * 1024) {
            if (200..300).contains(&st) {
                if let Ok(v) = serde_json::from_slice::<Value>(&bytes) {
                    if let Some(gh) = v.get("genesis_hash").and_then(|x| x.as_str()) {
                        let clean = gh.trim().trim_start_matches("0x").to_ascii_lowercase();
                        if clean.len() >= 16 && clean.bytes().all(|b| b.is_ascii_hexdigit()) {
                            let short: String = clean.chars().take(16).collect();
                            let _ = db::put_item(
                                TABLE_COMMENTS,
                                &db::Item {
                                    pk: cache_key.pk,
                                    sk: None,
                                    attributes_json: json!({
                                        "chain_id": chain_id,
                                        "dao": dao,
                                        "genesis_short": short,
                                        "checked_at_ms": now,
                                    })
                                    .to_string(),
                                },
                            );
                            return short;
                        }
                    }
                }
            }
        }
    }

    cached_hash.unwrap_or_else(|| {
        if chain_id == 4314 {
            CANONICAL_MARANAIA_GENESIS_SHORT.to_string()
        } else {
            "unlaunched".to_string()
        }
    })
}

/// Canonical, collision-free database scope combining:
/// 1. `chain_id` (e.g. `4134` Mainnet vs `4314` Maranaia Testnet A vs `4315` Testnet B),
/// 2. optional explicit network/deployment tag (`FORT_GRANTS_DB_SCOPE_{chain_id}`),
/// 3. live chain `genesis_hash` prefix (16 hex chars — isolates wiped/restarted testnets even if
///    they reuse the same `chain_id` AND deployer nonce-0 DAO contract address!), and
/// 4. deployed `FortitudeGrantsDAO` contract address (`fort1...`).
///
/// Guarantees Mainnet Proposal #1, Testnet A Proposal #1, and Testnet B Proposal #1 ALWAYS have
/// completely distinct partition keys in DynamoDB for comments, likes, reactions, cooldowns,
/// reports, reporter mutes, blocks, moderators, and authority bindings.
pub(crate) fn db_scope(chain_id: u64) -> String {
    let dao = dao_contract_for_chain(chain_id).trim().to_ascii_lowercase();
    let dao_part = if dao.is_empty() {
        "unconfigured".to_string()
    } else {
        dao
    };
    let genesis = resolve_genesis_short(chain_id, &dao_part);
    let ns = std::env::var(format!("FORT_GRANTS_DB_SCOPE_{chain_id}"))
        .ok()
        .or_else(|| std::env::var("FORT_GRANTS_DB_NAMESPACE").ok())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    match ns {
        Some(tag) => format!("{chain_id}:{tag}:{genesis}:{dao_part}"),
        None => format!("{chain_id}:{genesis}:{dao_part}"),
    }
}
const ADDR_DOMAIN_SEP: &[u8] = b"fort:addr:v1:";
const AUTHOR_ID_DOMAIN_SEP: &[u8] = b"fort:grants:discussion-author:v1:";
const FORT_MSG_DOMAIN_SEP: &[u8] = b"fort:msg:v1:";
const FORT_SIG_CONTEXT: &[u8] = b"fort:sig:v1";

const CHALLENGE_TTL_MS: u64 = 5 * 60 * 1000; // 5 minutes
const MCP_AUTH_TTL_MS: u64 = 10 * 60 * 1000; // 10 minutes
const SESSION_TTL_MS: u64 = 30 * 86_400 * 1000; // 30 days
const MAX_COMMENT_CHARS: usize = 2000;
const MAX_HANDLE_CHARS: usize = 32;
const MAX_REASON_CHARS: usize = 280;
const MAX_REPORT_DETAILS_CHARS: usize = 500;
const REPORTS_PER_WINDOW: u64 = 15;
const COMMENTS_PER_WINDOW: u64 = 20;

fn validate_report_id(id: &str) -> bool {
    id.starts_with("rpt_")
        && id.len() >= 12
        && id.len() <= 48
        && id[4..].bytes().all(|b| b.is_ascii_hexdigit())
}

fn normalize_report_category(raw: Option<&str>) -> Result<&'static str, &'static str> {
    match raw.unwrap_or("").trim().to_ascii_lowercase().as_str() {
        "phishing" | "malicious" | "malware" => Ok("phishing"),
        "spam" => Ok("spam"),
        "offensive" | "harassment" | "abuse" | "hate" => Ok("offensive"),
        "scam" | "fraud" | "impersonation" => Ok("scam"),
        "other" => Ok("other"),
        _ => Err("category must be one of: phishing, spam, offensive, scam, or other"),
    }
}

fn sanitize_report_details(raw: Option<&str>) -> String {
    raw.unwrap_or("")
        .trim()
        .chars()
        .filter(|c| !c.is_control() || *c == '\n')
        .take(MAX_REPORT_DETAILS_CHARS)
        .collect::<String>()
        .trim()
        .to_string()
}

fn anonymous_reporter_id(client_ip: &str) -> Result<String, &'static str> {
    let pepper = get_or_init_pepper()?;
    let mut h = Sha3_256::new();
    h.update(b"fort:grants:reporter-ip:v1:");
    h.update(pepper);
    h.update(client_ip.as_bytes());
    let digest: [u8; 32] = h.finalize().into();
    Ok(format!("anon_{}", &hex::encode(digest)[..16]))
}

fn anonymous_browser_reporter_id(hint: &str) -> Result<Option<String>, &'static str> {
    let clean = hint.trim();
    if !clean.starts_with("rep_")
        || clean.len() < 16
        || clean.len() > 64
        || !clean[4..].bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Ok(None);
    }
    let pepper = get_or_init_pepper()?;
    let mut h = Sha3_256::new();
    h.update(b"fort:grants:reporter-browser:v1:");
    h.update(pepper);
    h.update(clean.as_bytes());
    let digest: [u8; 32] = h.finalize().into();
    Ok(Some(format!("anonb_{}", &hex::encode(digest)[..16])))
}

/// Loads all `target_author_id` values temporarily hidden from this viewer because they filed an
/// open report against that user that has not yet been actioned/resolved.
fn load_reporter_muted_authors(
    chain_id: u64,
    viewer_author_id: Option<&str>,
    client_ip: &str,
    reporter_hint: Option<&str>,
) -> HashSet<String> {
    let mut mute_keys: Vec<String> = Vec::new();
    if let Some(uid) = viewer_author_id {
        mute_keys.push(uid.to_string());
    }
    if let Some(bk) = reporter_hint.and_then(|h| anonymous_browser_reporter_id(h).ok().flatten()) {
        if !mute_keys.contains(&bk) {
            mute_keys.push(bk);
        }
    } else if !client_ip.is_empty() && client_ip != "unknown" {
        if let Ok(ipk) = anonymous_reporter_id(client_ip) {
            if !mute_keys.contains(&ipk) {
                mute_keys.push(ipk);
            }
        }
    }
    let scope = db_scope(chain_id);
    let mut muted = HashSet::new();
    for mk in mute_keys {
        let pk = format!("REPORTER_MUTES#{scope}#{mk}");
        if let Ok(items) = query_all_pages(&pk, Some("M#"), true, 2000) {
            for item in items {
                if let Ok(v) = serde_json::from_str::<Value>(&item.attributes_json) {
                    if let Some(aid) = v.get("target_author_id").and_then(|x| x.as_str()) {
                        if !aid.is_empty() {
                            muted.insert(aid.to_string());
                        }
                    }
                }
            }
        }
    }
    muted
}

fn clear_reporter_mute(chain_id: u64, report_doc: &Value, report_id: &str) {
    let scope = db_scope(chain_id);
    let mute_key = report_doc
        .get("reporter_mute_key")
        .and_then(|x| x.as_str())
        .or_else(|| report_doc.get("reporter_id").and_then(|x| x.as_str()));
    if let Some(mk) = mute_key.filter(|s| !s.is_empty()) {
        let _ = db::delete_item(
            TABLE_COMMENTS,
            &db::KeyValue {
                pk: format!("REPORTER_MUTES#{scope}#{mk}"),
                sk: Some(format!("M#{report_id}")),
            },
        );
    }
}
const ACTIONS_PER_WINDOW: u64 = 120;
const RATE_WINDOW_MS: u64 = 10 * 60 * 1000;
const PROPOSAL_ACTION_COOLDOWN_MS: u64 = 5 * 60 * 1000; // 5 minutes per proposal

fn check_proposal_cooldown(
    chain_id: u64,
    proposal_id: u64,
    author_id: &str,
    kind: &str,
    action_label: &str,
) -> Result<(), String> {
    let scope = db_scope(chain_id);
    let key = db::KeyValue {
        pk: format!("COOLDOWN#{kind}#{scope}#{proposal_id}#{author_id}"),
        sk: None,
    };
    if let Ok(Some(item)) = db::get_item(TABLE_COMMENTS, &key, true) {
        if let Ok(doc) = serde_json::from_str::<Value>(&item.attributes_json) {
            if let Some(last_ms) = doc.get("last_at_ms").and_then(|v| v.as_u64()) {
                let until_ms = last_ms.saturating_add(PROPOSAL_ACTION_COOLDOWN_MS);
                let now = now_ms();
                if now < until_ms {
                    let rem_sec = (until_ms - now + 999) / 1000;
                    let mins = rem_sec / 60;
                    let secs = rem_sec % 60;
                    return Err(format!(
                        "Please wait {mins}m {secs:02}s before {action_label} on Proposal #{proposal_id} again (5-minute cooldown)."
                    ));
                }
            }
        }
    }
    Ok(())
}

fn stamp_proposal_cooldown(chain_id: u64, proposal_id: u64, author_id: &str, kind: &str) {
    let scope = db_scope(chain_id);
    let item = db::Item {
        pk: format!("COOLDOWN#{kind}#{scope}#{proposal_id}#{author_id}"),
        sk: None,
        attributes_json: json!({
            "last_at_ms": now_ms(),
            "cooldown_ms": PROPOSAL_ACTION_COOLDOWN_MS,
        })
        .to_string(),
    };
    let _ = db::put_item(TABLE_COMMENTS, &item);
}

fn validate_author_id(id: &str) -> bool {
    id.starts_with("usr_")
        && id.len() >= 12
        && id.len() <= 40
        && id[4..].bytes().all(|b| b.is_ascii_hexdigit())
}

fn sanitize_reason(raw: Option<&str>) -> String {
    raw.unwrap_or("")
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_REASON_CHARS)
        .collect::<String>()
        .trim()
        .to_string()
}

fn bootstrap_state_is_live(
    bm_bytes: &[u8],
    sunset_bytes: &[u8],
    ga_bytes: &[u8],
    current_ms: u64,
) -> Option<[u8; 32]> {
    if bm_bytes.first().copied().unwrap_or(0) == 0 {
        return None;
    }
    if sunset_bytes.len() < 8 {
        return None;
    }
    let mut s_arr = [0u8; 8];
    s_arr.copy_from_slice(&sunset_bytes[..8]);
    let sunset_ms = u64::from_le_bytes(s_arr);
    if sunset_ms == 0 || current_ms >= sunset_ms {
        return None;
    }
    if ga_bytes.len() < 40 || ga_bytes[..32].iter().all(|&b| b == 0) {
        return None;
    }
    let mut ga = [0u8; 32];
    ga.copy_from_slice(&ga_bytes[..32]);
    Some(ga)
}

fn fetch_live_bootstrap_authority_bytes(chain_id: u64) -> Option<[u8; 32]> {
    let dao = dao_contract_for_chain(chain_id);
    if dao.is_empty() {
        return None;
    }
    let dao_bytes = sponsor::decode_fort_address(&dao).ok()?;
    let bm = call_view(chain_id, &dao, &fip4_selector("bootstrapMode()")).ok()?;
    let sunset = call_view(chain_id, &dao, &fip4_selector("bootstrapSunsetMs()")).ok()?;
    let ga = call_view(chain_id, &dao, &fip4_selector("currentGrantAuthority()"))
        .ok()
        .filter(|b| b.len() >= 40)
        .or_else(|| call_view(chain_id, &dao, &fip4_selector("grantAuthority()")).ok())?;
    let ga40: [u8; 40] = ga.get(..40)?.try_into().ok()?;
    if !tag40::verify_tag40_nonzero(&ga40, chain_id, &dao_bytes) {
        return None;
    }
    bootstrap_state_is_live(&bm, &sunset, &ga40, now_ms())
}

fn invalidate_onchain_mod_cache(chain_id: u64, author_id: &str) {
    let scope = db_scope(chain_id);
    let _ = db::delete_item(
        TABLE_COMMENTS,
        &db::KeyValue {
            pk: format!("ONCHAIN_MOD#{scope}#{author_id}"),
            sk: None,
        },
    );
}

fn invalidate_authority_cache(chain_id: u64) {
    let scope = db_scope(chain_id);
    let _ = db::delete_item(
        TABLE_COMMENTS,
        &db::KeyValue {
            pk: format!("AUTHORITY_ID#{scope}"),
            sk: None,
        },
    );
}

fn is_bootstrap_live_on(chain_id: u64) -> bool {
    let live = fetch_live_bootstrap_authority_bytes(chain_id).is_some();
    if !live {
        invalidate_authority_cache(chain_id);
    }
    live
}

pub(crate) fn lookup_dao_tag_by_display_addr(chain_id: u64, addr_bytes: &[u8; 32]) -> Option<String> {
    let dao = dao_contract_for_chain(chain_id);
    if dao.is_empty() {
        return None;
    }
    let dao_bytes = sponsor::decode_fort_address(&dao).ok()?;
    let mut tag_call = Vec::with_capacity(36);
    tag_call.extend_from_slice(&fip4_selector("tagByDisplayAddr(bytes32)"));
    tag_call.extend_from_slice(addr_bytes);
    let caller_tag = call_view(chain_id, &dao, &tag_call).ok()?;
    let tag40_arr: [u8; 40] = caller_tag.get(..40)?.try_into().ok()?;
    if !tag40::verify_tag40_nonzero(&tag40_arr, chain_id, &dao_bytes) {
        return None;
    }
    Some(hex::encode(&tag40_arr[..32]))
}

fn is_onchain_moderator_tag(chain_id: u64, tag_hex: &str) -> bool {
    let dao = dao_contract_for_chain(chain_id);
    if dao.is_empty() {
        return false;
    }
    let Ok(dao_bytes) = sponsor::decode_fort_address(&dao) else {
        return false;
    };
    let Ok(tag40_bytes) = tag40::parse_tag40_for_contract(tag_hex, chain_id, &dao_bytes) else {
        return false;
    };
    if !tag40::verify_tag40_nonzero(&tag40_bytes, chain_id, &dao_bytes) {
        return false;
    }
    let mut mod_call = Vec::with_capacity(44);
    mod_call.extend_from_slice(&fip4_selector("isModerator(tag40)"));
    mod_call.extend_from_slice(&tag40_bytes);
    call_view(chain_id, &dao, &mod_call)
        .ok()
        .and_then(|out| out.first().copied())
        .map(|b| b != 0)
        .unwrap_or(false)
}

/// Checks live on-chain `FortitudeGrantsDAO` whether `addr_bytes` is the registered display
/// address of the active Bootstrap Grant Authority (`bootstrapMode() == true`,
/// `now_ms() < bootstrapSunsetMs()`, and `tagByDisplayAddr(addr_bytes) == grantAuthority() != 0`).
fn lookup_bootstrap_authority_tag(chain_id: u64, addr_bytes: &[u8; 32]) -> Option<String> {
    let ga = fetch_live_bootstrap_authority_bytes(chain_id)?;
    let dao = dao_contract_for_chain(chain_id);
    if dao.is_empty() {
        return None;
    }
    let dao_bytes = sponsor::decode_fort_address(&dao).ok()?;
    let mut tag_call = Vec::with_capacity(36);
    tag_call.extend_from_slice(&fip4_selector("tagByDisplayAddr(bytes32)"));
    tag_call.extend_from_slice(addr_bytes);
    let caller_tag = call_view(chain_id, &dao, &tag_call).ok()?;
    let tag40_arr: [u8; 40] = caller_tag.get(..40)?.try_into().ok()?;
    if !tag40::verify_tag40_nonzero(&tag40_arr, chain_id, &dao_bytes) || tag40_arr[..32] != ga {
        return None;
    }
    Some(hex::encode(ga))
}

/// Live on-chain re-check so rotating or renouncing Grant Authority or reaching `bootstrapSunsetMs`
/// immediately revokes off-chain moderation privileges without waiting for session expiry.
fn is_live_bootstrap_authority_tag(chain_id: u64, tag_hex: &str) -> bool {
    if tag_hex.len() != 64 || !tag_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    let Some(ga) = fetch_live_bootstrap_authority_bytes(chain_id) else {
        return false;
    };
    hex::encode(ga).eq_ignore_ascii_case(tag_hex)
}

fn onchain_proposal_count(chain_id: u64) -> u64 {
    let dao = dao_contract_for_chain(chain_id);
    if dao.is_empty() {
        return 0;
    }
    let Ok(out) = call_view(chain_id, &dao, &fip4_selector("proposalCount()")) else {
        return 0;
    };
    if out.len() < 8 {
        return 0;
    }
    let mut b = [0u8; 8];
    b.copy_from_slice(&out[..8]);
    u64::from_le_bytes(b)
}

fn is_user_blocked(chain_id: u64, author_id: &str) -> Option<String> {
    let scope = db_scope(chain_id);
    let key = db::KeyValue {
        pk: format!("BLOCKED#{scope}"),
        sk: Some(format!("U#{author_id}")),
    };
    let item = db::get_item(TABLE_COMMENTS, &key, true).ok()??;
    let doc: Value = serde_json::from_str(&item.attributes_json).ok()?;
    Some(
        doc.get("reason")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
    )
}

/// `[DAO-006]` Evaluates cached `ONCHAIN_MOD#` record against `ROLE_CACHE_TTL_MS` and live
/// on-chain `isModerator(tag32)`. Actively deletes the cache record immediately if the moderator
/// was revoked on-chain or the record is corrupt.
fn evaluate_onchain_mod_cache_with<G, L, D, P>(
    now_ms: u64,
    get_cached: G,
    check_live_mod: L,
    delete_cached: D,
    refresh_cached: P,
) -> bool
where
    G: FnOnce() -> Option<String>,
    L: FnOnce(&str) -> bool,
    D: FnOnce(),
    P: FnOnce(&str, u64),
{
    let Some(raw) = get_cached() else {
        return false;
    };
    let Ok(doc) = serde_json::from_str::<Value>(&raw) else {
        delete_cached();
        return false;
    };
    let Some(tag_hex) = doc
        .get("dao_tag_hex")
        .and_then(|v| v.as_str())
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
    else {
        delete_cached();
        return false;
    };
    if !check_live_mod(tag_hex) {
        delete_cached();
        return false;
    }
    let updated_at = doc.get("updated_at_ms").and_then(|v| v.as_u64()).unwrap_or(0);
    if updated_at == 0 || now_ms.saturating_sub(updated_at) >= ROLE_CACHE_TTL_MS {
        refresh_cached(tag_hex, now_ms);
    }
    true
}

/// `[DAO-006]` Evaluates cached `AUTHORITY_ID#` record against `ROLE_CACHE_TTL_MS` and live
/// on-chain bootstrap checks (`bootstrapMode() && now < bootstrapSunsetMs() && grantAuthority() == tag`).
/// Actively deletes `AUTHORITY_ID#` immediately when bootstrap sunset passes, permissionless mode
/// activates, authority rotates/renounces, or the cached entry is corrupt.
fn evaluate_authority_cache_with<G, L, D, P>(
    target_author_id: &str,
    now_ms: u64,
    get_cached: G,
    check_live_authority: L,
    delete_cached: D,
    refresh_cached: P,
) -> bool
where
    G: FnOnce() -> Option<String>,
    L: FnOnce(&str) -> bool,
    D: FnOnce(),
    P: FnOnce(&str, &str, u64),
{
    let Some(raw) = get_cached() else {
        return false;
    };
    let Ok(doc) = serde_json::from_str::<Value>(&raw) else {
        delete_cached();
        return false;
    };
    let (Some(stored_aid), Some(stored_tag)) = (
        doc.get("author_id").and_then(|v| v.as_str()),
        doc.get("authority_tag_hex")
            .and_then(|v| v.as_str())
            .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())),
    ) else {
        delete_cached();
        return false;
    };
    if !check_live_authority(stored_tag) {
        delete_cached();
        return false;
    }
    let updated_at = doc.get("updated_at_ms").and_then(|v| v.as_u64()).unwrap_or(0);
    if updated_at == 0 || now_ms.saturating_sub(updated_at) >= ROLE_CACHE_TTL_MS {
        refresh_cached(stored_aid, stored_tag, now_ms);
    }
    stored_aid == target_author_id
}

fn is_appointed_moderator(chain_id: u64, author_id: &str) -> bool {
    let scope = db_scope(chain_id);
    let onchain_pk = format!("ONCHAIN_MOD#{scope}#{author_id}");
    let onchain_key = db::KeyValue {
        pk: onchain_pk.clone(),
        sk: None,
    };
    let is_onchain_mod = evaluate_onchain_mod_cache_with(
        now_ms(),
        || {
            db::get_item(TABLE_COMMENTS, &onchain_key, true)
                .ok()
                .flatten()
                .map(|it| it.attributes_json)
        },
        |tag_hex| is_onchain_moderator_tag(chain_id, tag_hex),
        || {
            let _ = db::delete_item(TABLE_COMMENTS, &onchain_key);
        },
        |tag_hex, ts| {
            let _ = db::put_item(
                TABLE_COMMENTS,
                &db::Item {
                    pk: onchain_pk.clone(),
                    sk: None,
                    attributes_json: json!({
                        "author_id": author_id,
                        "dao_tag_hex": tag_hex,
                        "updated_at_ms": ts,
                    })
                    .to_string(),
                },
            );
        },
    );
    if is_onchain_mod {
        return true;
    }
    if !is_bootstrap_live_on(chain_id) {
        return false;
    }
    let key = db::KeyValue {
        pk: format!("MODERATORS#{scope}"),
        sk: Some(format!("U#{author_id}")),
    };
    matches!(db::get_item(TABLE_COMMENTS, &key, true), Ok(Some(_)))
}

fn is_bootstrap_authority_author_id(chain_id: u64, author_id: &str) -> bool {
    let scope = db_scope(chain_id);
    let auth_pk = format!("AUTHORITY_ID#{scope}");
    let key = db::KeyValue {
        pk: auth_pk.clone(),
        sk: None,
    };
    evaluate_authority_cache_with(
        author_id,
        now_ms(),
        || {
            db::get_item(TABLE_COMMENTS, &key, true)
                .ok()
                .flatten()
                .map(|it| it.attributes_json)
        },
        |stored_tag| is_live_bootstrap_authority_tag(chain_id, stored_tag),
        || {
            let _ = db::delete_item(TABLE_COMMENTS, &key);
        },
        |stored_aid, stored_tag, ts| {
            let _ = db::put_item(
                TABLE_COMMENTS,
                &db::Item {
                    pk: auth_pk.clone(),
                    sk: None,
                    attributes_json: json!({
                        "author_id": stored_aid,
                        "authority_tag_hex": stored_tag,
                        "db_scope": scope,
                        "updated_at_ms": ts,
                    })
                    .to_string(),
                },
            );
        },
    )
}

fn record_user_activity(chain_id: u64, author_id: &str, proposal_id: u64) {
    let scope = db_scope(chain_id);
    let item = db::Item {
        pk: format!("USER_ACTIVITY#{scope}#{author_id}"),
        sk: Some(format!("P#{proposal_id:010}")),
        attributes_json: json!({
            "proposal_id": proposal_id,
            "db_scope": scope,
            "updated_at_ms": now_ms(),
        })
        .to_string(),
    };
    let _ = db::put_item(TABLE_COMMENTS, &item);
}

#[derive(Clone)]
struct SessionContext {
    author_id: String,
    default_handle: String,
    authority_tags: HashMap<String, String>,
    dao_tags: HashMap<String, String>,
    scopes: Vec<String>,
    flow: String,
}

impl SessionContext {
    fn has_scope(&self, scope: &str) -> bool {
        self.scopes.iter().any(|s| s == scope)
    }

    fn authority_tag_for(&self, chain_id: u64) -> Option<&str> {
        let scope = db_scope(chain_id);
        self.authority_tags
            .get(&scope)
            .or_else(|| self.authority_tags.get(&chain_id.to_string()))
            .map(|s| s.as_str())
    }

    fn dao_tag_for(&self, chain_id: u64) -> Option<&str> {
        let scope = db_scope(chain_id);
        self.dao_tags
            .get(&scope)
            .or_else(|| self.dao_tags.get(&chain_id.to_string()))
            .map(|s| s.as_str())
    }

    fn is_bootstrap_authority_on(&self, chain_id: u64) -> bool {
        if !self.has_scope(SCOPE_MODERATION_WRITE) {
            return false;
        }
        match self.authority_tag_for(chain_id) {
            Some(tag) => {
                if is_live_bootstrap_authority_tag(chain_id, tag) {
                    true
                } else {
                    invalidate_authority_cache(chain_id);
                    false
                }
            }
            None => false,
        }
    }

    fn ensure_authority_id_recorded(&self, chain_id: u64) {
        if let Some(tag_hex) = self.authority_tag_for(chain_id) {
            if is_live_bootstrap_authority_tag(chain_id, tag_hex) {
                let scope = db_scope(chain_id);
                let _ = db::put_item(
                    TABLE_COMMENTS,
                    &db::Item {
                        pk: format!("AUTHORITY_ID#{scope}"),
                        sk: None,
                        attributes_json: json!({
                            "author_id": self.author_id,
                            "authority_tag_hex": tag_hex,
                            "db_scope": scope,
                            "updated_at_ms": now_ms(),
                        })
                        .to_string(),
                    },
                );
            } else {
                invalidate_authority_cache(chain_id);
            }
        }
    }

    fn is_moderator_on(&self, chain_id: u64) -> bool {
        if !self.has_scope(SCOPE_MODERATION_WRITE) {
            return false;
        }
        if self.is_bootstrap_authority_on(chain_id) {
            return true;
        }
        if is_user_blocked(chain_id, &self.author_id).is_some() {
            return false;
        }
        if let Some(tag_hex) = self.dao_tag_for(chain_id) {
            if is_onchain_moderator_tag(chain_id, tag_hex) {
                return true;
            }
            invalidate_onchain_mod_cache(chain_id, &self.author_id);
        }
        is_appointed_moderator(chain_id, &self.author_id)
    }
}

/// `[DAO-003]` Pure verification helper checking that an authenticated Grants wallet session
/// (`SessionContext`) is bound to the exact requested 32-byte `caller_tag` on `chain_id`.
fn verify_session_ctx_for_caller_tag(
    ctx: &SessionContext,
    scope: &str,
    chain_id: u64,
    caller_tag: &[u8; 32],
) -> Result<String, (u16, Value)> {
    let expected_hex = hex::encode(caller_tag);
    let bound_tag = ctx
        .dao_tags
        .get(scope)
        .or_else(|| ctx.dao_tags.get(&chain_id.to_string()))
        .map(|s| s.trim().trim_start_matches("0x").trim_start_matches("0X"));
    match bound_tag {
        Some(tag) if tag.len() == 64 && tag.eq_ignore_ascii_case(&expected_hex) => {
            Ok(ctx.author_id.clone())
        }
        Some(_) => Err((
            403,
            json!({
                "ok": false,
                "error": "authenticated Grants session is bound to a different caller_tag"
            }),
        )),
        None => Err((
            403,
            json!({
                "ok": false,
                "error": "authenticated Grants session has no on-chain caller_tag binding for this chain (link your display address and reconnect)"
            }),
        )),
    }
}

/// `[DAO-003]` Verifies that `Authorization: Bearer gc_...` (or `grants_session` cookie) belongs
/// to an active Grants wallet session bound to `caller_tag` on `chain_id`.
pub(crate) fn verify_session_for_caller_tag(
    auth_header: Option<&str>,
    chain_id: u64,
    caller_tag: &[u8; 32],
) -> Result<String, (u16, Value)> {
    let Some(ctx) = resolve_session_context(auth_header) else {
        return Err((
            401,
            json!({
                "ok": false,
                "error": "authenticated Grants wallet session (`gc_...`) or caller_tag ownership proof required"
            }),
        ));
    };
    let scope = db_scope(chain_id);
    verify_session_ctx_for_caller_tag(&ctx, &scope, chain_id, caller_tag)
}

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

/// `[DAO-015]` Fail-closed pepper loader. NEVER overwrites `SYSTEM#PEPPER` on transient DB read
/// errors or corrupt records (only initializes once when `db::get_item` returns `Ok(None)`).
fn parse_pepper_doc(attributes_json: &str) -> Result<[u8; 32], &'static str> {
    let doc: Value = serde_json::from_str(attributes_json)
        .map_err(|_| "corrupt server pepper JSON")?;
    let hex_str = doc
        .get("pepper_hex")
        .and_then(|v| v.as_str())
        .ok_or("missing pepper_hex in SYSTEM#PEPPER")?;
    let bytes = hex::decode(hex_str).map_err(|_| "invalid hex in SYSTEM#PEPPER")?;
    <[u8; 32]>::try_from(bytes).map_err(|_| "invalid pepper length in SYSTEM#PEPPER")
}

fn get_or_init_pepper() -> Result<[u8; 32], &'static str> {
    if let Ok(env_hex) = std::env::var("GRANTS_PEPPER_HEX") {
        let trimmed = env_hex.trim();
        if !trimmed.is_empty() {
            let bytes = hex::decode(trimmed).map_err(|_| "invalid GRANTS_PEPPER_HEX")?;
            return <[u8; 32]>::try_from(bytes).map_err(|_| "GRANTS_PEPPER_HEX must be 32 bytes");
        }
    }
    let key = db::KeyValue {
        pk: "SYSTEM#PEPPER".to_string(),
        sk: None,
    };
    match db::get_item(TABLE_COMMENTS, &key, true) {
        Ok(Some(item)) => parse_pepper_doc(&item.attributes_json),
        Err(_) => Err("server pepper storage temporarily unavailable"),
        Ok(None) => {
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
    }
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
    if chain_id == 0 {
        return Err("invalid chain_id");
    }
    if matches!(chain_id, 4314 | 4134)
        || !dao_contract_for_chain(chain_id).is_empty()
        || std::env::var(format!("FORT_GRANTS_DB_SCOPE_{chain_id}"))
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false)
    {
        return Ok(chain_id);
    }
    Err("unsupported chain_id")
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

fn resolve_session_context(auth_header: Option<&str>) -> Option<SessionContext> {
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
    let mut authority_tags = HashMap::new();
    if let Some(obj) = doc.get("authority_tags").and_then(|v| v.as_object()) {
        for (k, v) in obj {
            if let Some(tag) = v.as_str() {
                authority_tags.insert(k.clone(), tag.to_string());
            }
        }
    }
    let mut dao_tags = HashMap::new();
    if let Some(obj) = doc.get("dao_tags").and_then(|v| v.as_object()) {
        for (k, v) in obj {
            if let Some(tag) = v.as_str() {
                dao_tags.insert(k.clone(), tag.to_string());
            }
        }
    }
    let flow = doc
        .get("flow")
        .and_then(|v| v.as_str())
        .unwrap_or("web")
        .to_string();
    // `[DAO-007]` Sessions without explicit `scopes` NEVER receive implicit `moderation:write`.
    let scopes: Vec<String> = doc
        .get("scopes")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_else(|| {
            vec![
                SCOPE_COMMENTS_WRITE.to_string(),
                SCOPE_REACTIONS_WRITE.to_string(),
            ]
        });
    if let Some(aid) = doc.get("author_id").and_then(|v| v.as_str()) {
        return Some(SessionContext {
            author_id: aid.to_string(),
            default_handle,
            authority_tags,
            dao_tags,
            scopes,
            flow,
        });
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
                "scopes": scopes,
                "flow": flow,
                "created_at_ms": doc.get("created_at_ms").and_then(|v| v.as_u64()).unwrap_or_else(now_ms),
                "expires_at_ms": exp,
            })
            .to_string(),
        };
        let _ = db::put_item(TABLE_COMMENTS, &scrubbed);
        return Some(SessionContext {
            author_id: aid,
            default_handle,
            authority_tags,
            dao_tags,
            scopes,
            flow,
        });
    }
    None
}

fn resolve_session_author_id(auth_header: Option<&str>) -> Option<String> {
    resolve_session_context(auth_header).map(|c| c.author_id)
}

fn check_rate_limit_linearizable_with<Q, W>(
    pk: &str,
    sk: &str,
    window: u64,
    max_count: u64,
    mut query_count: Q,
    mut put_event: W,
) -> Result<(), (u16, &'static str)>
where
    Q: FnMut(&str, u64) -> Result<u64, ()>,
    W: FnMut(&str, &str, &str) -> Result<(), ()>,
{
    let pre = query_count(pk, max_count)
        .map_err(|()| (503, "rate-limit storage temporarily unavailable"))?;
    if pre >= max_count {
        return Err((
            429,
            "rate limit exceeded — please wait a few minutes before trying again",
        ));
    }
    let attrs = json!({ "window": window }).to_string();
    put_event(pk, sk, &attrs).map_err(|()| (503, "rate-limit write failed"))?;
    let post = query_count(pk, max_count)
        .map_err(|()| (503, "rate-limit verification unavailable"))?;
    if post > max_count {
        return Err((
            429,
            "rate limit exceeded — please wait a few minutes before trying again",
        ));
    }
    Ok(())
}

/// `[DAO-006]` Single-winner linearizable CAS over unconditional KV `Put` + `ConsistentRead` `Query`:
/// succeeds ONLY when consistent read returns strictly `[my_sk]` (`len == 1`).
fn claim_single_winner_linearizable_with<W, Q>(
    pk: &str,
    my_sk: &str,
    attrs: &str,
    mut put_claim: W,
    mut query_claims: Q,
) -> Result<(), (u16, &'static str)>
where
    W: FnMut(&str, &str, &str) -> Result<(), ()>,
    Q: FnMut(&str) -> Result<Vec<String>, ()>,
{
    put_claim(pk, my_sk, attrs).map_err(|()| (503, "claim storage write failed"))?;
    let mut sks = query_claims(pk).map_err(|()| (503, "claim storage query failed"))?;
    if sks.len() == 1 && sks.pop().as_deref() == Some(my_sk) {
        Ok(())
    } else {
        Err((409, "resource already claimed"))
    }
}

fn check_rate_limit(author_id: &str, bucket: &str, max_count: u64) -> Result<(), (u16, &'static str)> {
    let window = now_ms() / RATE_WINDOW_MS;
    let pk = format!("RATE#{bucket}#{author_id}#{window}");
    let rnd = wasi_random::get_random_u64();
    let sk = format!("E#{:013}#{rnd:016x}", now_ms());
    check_rate_limit_linearizable_with(
        &pk,
        &sk,
        window,
        max_count,
        |pk, max| {
            let items = db::query(&db::QueryRequest {
                table: TABLE_COMMENTS.to_string(),
                pk: pk.to_string(),
                sk_prefix: Some("E#".to_string()),
                limit: Some((max.saturating_add(1)).min(500) as u32),
                consistent_read: true,
            })
            .map_err(|_| ())?;
            Ok(items.items.len() as u64)
        },
        |pk, sk, attrs| {
            db::put_item(
                TABLE_COMMENTS,
                &db::Item {
                    pk: pk.to_string(),
                    sk: Some(sk.to_string()),
                    attributes_json: attrs.to_string(),
                },
            )
            .map_err(|_| ())
        },
    )
}

/// `[DAO-007]` `POST /api/comments/auth/challenge`
/// Mints a flow-bound, scope-bound, single-use challenge (rate-limited by IP).
/// Supports `{ flow?: "web" | "mcp", auth_id?: "gma_...", scopes?: [...] }`.
pub fn handle_auth_challenge(body: &[u8], client_ip: &str) -> (u16, Value) {
    let ip_key = match anonymous_reporter_id(client_ip) {
        Ok(k) => k,
        Err(e) => return (503, json!({ "error": e })),
    };
    if let Err((code, msg)) = check_rate_limit(&ip_key, "chal", 30) {
        return (code, json!({ "error": msg }));
    }
    let val: Value = if body.is_empty() {
        json!({})
    } else {
        match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(_) => return (400, json!({ "error": "invalid JSON body" })),
        }
    };
    let flow = match val
        .get("flow")
        .and_then(|v| v.as_str())
        .unwrap_or("web")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "" | "web" => "web",
        "mcp" => "mcp",
        _ => return (400, json!({ "error": "`flow` must be 'web' or 'mcp'" })),
    };

    let (auth_id_opt, agent_name_opt, scopes) = if flow == "mcp" {
        let Some(aid) = val
            .get("auth_id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| validate_mcp_auth_id(s))
        else {
            return (
                400,
                json!({ "error": "MCP flow requires a valid `auth_id` (`gma_...`)" }),
            );
        };
        let key = db::KeyValue {
            pk: format!("MCP_AUTH#{aid}"),
            sk: None,
        };
        let Ok(Some(item)) = db::get_item(TABLE_COMMENTS, &key, true) else {
            return (404, json!({ "error": "MCP authorization request not found or expired" }));
        };
        let Ok(doc) = serde_json::from_str::<Value>(&item.attributes_json) else {
            return (500, json!({ "error": "corrupt authorization record" }));
        };
        let exp = doc.get("expires_at_ms").and_then(|v| v.as_u64()).unwrap_or(0);
        if now_ms() > exp {
            let _ = db::delete_item(TABLE_COMMENTS, &key);
            return (410, json!({ "error": "MCP authorization request expired" }));
        }
        if doc.get("status").and_then(|v| v.as_str()) != Some("pending") {
            return (409, json!({ "error": "MCP authorization request already approved" }));
        }
        let agent_name = doc
            .get("agent_name")
            .and_then(|v| v.as_str())
            .unwrap_or("AI Agent")
            .to_string();
        // Default strictly to least-privilege discussion scopes; user must explicitly opt into moderation:write.
        let chosen_scopes = match normalize_mcp_scopes(val.get("scopes")) {
            Ok(s) => s,
            Err(e) => return (400, json!({ "error": e })),
        };
        (Some(aid.to_string()), Some(agent_name), chosen_scopes)
    } else {
        (
            None,
            None,
            vec![
                SCOPE_COMMENTS_WRITE.to_string(),
                SCOPE_REACTIONS_WRITE.to_string(),
                SCOPE_MODERATION_WRITE.to_string(),
            ],
        )
    };

    let nonce = match random_hex(16) {
        Ok(n) => n,
        Err(e) => return (500, json!({ "error": e })),
    };
    let issued_at = now_ms();
    let expires_at = issued_at.saturating_add(CHALLENGE_TTL_MS);
    let message = format_challenge_message(
        flow,
        auth_id_opt.as_deref(),
        agent_name_opt.as_deref(),
        &scopes,
        &nonce,
        issued_at,
    );
    let item = db::Item {
        pk: format!("AUTH_CHALLENGE#{nonce}"),
        sk: None,
        attributes_json: json!({
            "nonce": nonce,
            "flow": flow,
            "auth_id": auth_id_opt,
            "agent_name": agent_name_opt,
            "scopes": scopes,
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
            "flow": flow,
            "auth_id": auth_id_opt,
            "scopes": scopes,
            "message": message,
            "expires_at_ms": expires_at,
        }),
    )
}

fn verify_challenge_and_mint_session(
    val: &Value,
    default_handle: &str,
    expected_flow: &str,
    expected_auth_id: Option<&str>,
) -> Result<(String, String, u64, Vec<String>), (u16, Value)> {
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

    // `[DAO-007]` Check used-nonce tombstone (fail-closed) and consume challenge atomically
    // via `db::transact_write` so concurrent replays of the same nonce cannot mint two sessions.
    let used_key = db::KeyValue {
        pk: format!("CHALLENGE_USED#{nonce}"),
        sk: None,
    };
    match db::get_item(TABLE_COMMENTS, &used_key, true) {
        Ok(Some(_)) => {
            return Err((400, json!({ "error": "challenge already used" })));
        }
        Err(_) => {
            return Err((503, json!({ "error": "auth challenge storage unavailable" })));
        }
        Ok(None) => {}
    }

    let key = db::KeyValue {
        pk: format!("AUTH_CHALLENGE#{nonce}"),
        sk: None,
    };
    let item = match db::get_item(TABLE_COMMENTS, &key, true) {
        Ok(Some(it)) => it,
        Ok(None) => return Err((400, json!({ "error": "challenge expired or already used" }))),
        Err(_) => return Err((503, json!({ "error": "auth challenge storage unavailable" }))),
    };

    let Ok(chal) = serde_json::from_str::<Value>(&item.attributes_json) else {
        return Err((500, json!({ "error": "corrupt challenge record" })));
    };
    let chal_flow = chal.get("flow").and_then(|v| v.as_str()).unwrap_or("web");
    if chal_flow != expected_flow {
        return Err((
            403,
            json!({ "error": "challenge flow mismatch — request a fresh challenge for this flow" }),
        ));
    }
    if let Some(exp_aid) = expected_auth_id {
        if chal.get("auth_id").and_then(|v| v.as_str()) != Some(exp_aid) {
            return Err((
                403,
                json!({ "error": "challenge is not bound to this MCP auth_id" }),
            ));
        }
    }
    let exp = chal.get("expires_at_ms").and_then(|v| v.as_u64()).unwrap_or(0);
    if now_ms() > exp {
        let _ = db::delete_item(TABLE_COMMENTS, &key);
        return Err((400, json!({ "error": "challenge expired — please sign in again" })));
    }

    let message = chal.get("message").and_then(|v| v.as_str()).unwrap_or("");
    let mut framed_msg = Vec::with_capacity(FORT_MSG_DOMAIN_SEP.len() + message.len());
    framed_msg.extend_from_slice(FORT_MSG_DOMAIN_SEP);
    framed_msg.extend_from_slice(message.as_bytes());

    if !verify_mldsa65(&pk_bytes, &framed_msg, FORT_SIG_CONTEXT, &sig_bytes) {
        return Err((403, json!({ "error": "ML-DSA-65 wallet signature verification failed" })));
    }

    // `[DAO-006]` Linearizable single-winner claim before consuming `AUTH_CHALLENGE#{nonce}`
    // so concurrent requests racing the same challenge mint at most ONE session even when the
    // backing `solid:db` store lacks conditional `attribute_not_exists` expressions.
    let claim_hex = match random_hex(16) {
        Ok(h) => h,
        Err(e) => return Err((503, json!({ "error": e }))),
    };
    let claim_pk = format!("CHALLENGE_CLAIM#{nonce}");
    let claim_sk = format!("C#{claim_hex}");
    let claim_attrs = json!({ "claimed_at_ms": now_ms(), "flow": chal_flow }).to_string();
    claim_single_winner_linearizable_with(
        &claim_pk,
        &claim_sk,
        &claim_attrs,
        |pk, sk, attrs| {
            db::put_item(
                TABLE_COMMENTS,
                &db::Item {
                    pk: pk.to_string(),
                    sk: Some(sk.to_string()),
                    attributes_json: attrs.to_string(),
                },
            )
            .map_err(|_| ())
        },
        |pk| {
            let res = db::query(&db::QueryRequest {
                table: TABLE_COMMENTS.to_string(),
                pk: pk.to_string(),
                sk_prefix: Some("C#".to_string()),
                limit: Some(2),
                consistent_read: true,
            })
            .map_err(|_| ())?;
            Ok(res.items.into_iter().filter_map(|it| it.sk).collect())
        },
    )
    .map_err(|(c, msg)| (c, json!({ "error": msg })))?;

    let consume_ops = vec![
        db::TransactItem {
            table: TABLE_COMMENTS.to_string(),
            op: db::WriteOp::Delete(key),
        },
        db::TransactItem {
            table: TABLE_COMMENTS.to_string(),
            op: db::WriteOp::Put(db::Item {
                pk: used_key.pk,
                sk: None,
                attributes_json: json!({
                    "consumed_at_ms": now_ms(),
                    "flow": chal_flow,
                })
                .to_string(),
            }),
        },
    ];
    if db::transact_write(&consume_ops).is_err() {
        return Err((409, json!({ "error": "challenge could not be atomically consumed" })));
    }

    let scopes: Vec<String> = chal
        .get("scopes")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_else(|| {
            vec![
                SCOPE_COMMENTS_WRITE.to_string(),
                SCOPE_REACTIONS_WRITE.to_string(),
            ]
        });

    let pepper = match get_or_init_pepper() {
        Ok(p) => p,
        Err(e) => return Err((503, json!({ "error": e }))),
    };
    let addr_bytes = derive_fort_address_bytes(&pk_bytes);
    let author_id = derive_author_id(&pepper, &addr_bytes);

    // `[DAO-003]` Always record verified on-chain `dao_tags` (pseudonymous per-contract caller_tag)
    // so authenticated Grants sessions can authorize paymaster sponsorship for their own `caller_tag`.
    // `[DAO-007]` Only attach Bootstrap Grant Authority / on-chain moderator claims when the signed
    // challenge explicitly includes `moderation:write`. Default MCP tokens carry zero authority tags.
    // `[DAO-006]` Actively invalidate stale `ONCHAIN_MOD#` / `AUTHORITY_ID#` cache records when live
    // on-chain checks indicate revocation or bootstrap sunset.
    let mut authority_tags_map = serde_json::Map::new();
    let mut dao_tags_map = serde_json::Map::new();
    let allow_mod_claims = scopes.iter().any(|s| s == SCOPE_MODERATION_WRITE);
    for cid in [4314u64, 4134u64] {
        let scope = db_scope(cid);
        let dao_tag_opt = lookup_dao_tag_by_display_addr(cid, &addr_bytes);
        if let Some(ref dao_tag_hex) = dao_tag_opt {
            dao_tags_map.insert(scope.clone(), json!(dao_tag_hex));
        }
        if allow_mod_claims {
            let is_live_mod = dao_tag_opt
                .as_deref()
                .map(|tag| is_onchain_moderator_tag(cid, tag))
                .unwrap_or(false);
            if is_live_mod {
                if let Some(ref dao_tag_hex) = dao_tag_opt {
                    let _ = db::put_item(
                        TABLE_COMMENTS,
                        &db::Item {
                            pk: format!("ONCHAIN_MOD#{scope}#{author_id}"),
                            sk: None,
                            attributes_json: json!({
                                "author_id": author_id,
                                "dao_tag_hex": dao_tag_hex,
                                "updated_at_ms": now_ms(),
                            })
                            .to_string(),
                        },
                    );
                }
            } else {
                invalidate_onchain_mod_cache(cid, &author_id);
            }
            if let Some(tag_hex) = lookup_bootstrap_authority_tag(cid, &addr_bytes) {
                authority_tags_map.insert(scope.clone(), json!(tag_hex));
                let _ = db::put_item(
                    TABLE_COMMENTS,
                    &db::Item {
                        pk: format!("AUTHORITY_ID#{scope}"),
                        sk: None,
                        attributes_json: json!({
                            "author_id": author_id,
                            "authority_tag_hex": tag_hex,
                            "db_scope": scope,
                            "updated_at_ms": now_ms(),
                        })
                        .to_string(),
                    },
                );
            } else if !is_bootstrap_live_on(cid) {
                invalidate_authority_cache(cid);
            }
        }
    }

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
            "flow": chal_flow,
            "scopes": scopes,
            "authority_tags": Value::Object(authority_tags_map),
            "dao_tags": Value::Object(dao_tags_map),
            "created_at_ms": now_ms(),
            "expires_at_ms": sess_exp,
        })
        .to_string(),
    };
    if db::put_item(TABLE_COMMENTS, &sess_item).is_err() {
        return Err((500, json!({ "error": "failed to save session" })));
    }
    Ok((raw_tok, author_id, sess_exp, scopes))
}

/// `POST /api/comments/auth/verify` -> `{ nonce, public_key_hex, signature_hex }`
/// Verifies ML-DSA-65 signature over a `web` flow challenge in RAM, derives a server-peppered
/// unlinkable `usr_...` ID, and NEVER stores the user's `fort1...` address or public key.
pub fn handle_auth_verify(body: &[u8]) -> (u16, Value) {
    let Ok(val) = serde_json::from_slice::<Value>(body) else {
        return (400, json!({ "error": "invalid JSON body" }));
    };
    let default_handle = sanitize_handle(val.get("default_handle").and_then(|v| v.as_str()));
    match verify_challenge_and_mint_session(&val, &default_handle, "web", None) {
        Ok((raw_tok, author_id, sess_exp, scopes)) => (
            200,
            json!({
                "token": raw_tok,
                "author_id": author_id,
                "default_handle": default_handle,
                "scopes": scopes,
                "expires_at_ms": sess_exp,
            }),
        ),
        Err(e) => e,
    }
}

/// `GET /api/comments/auth/me`
pub fn handle_auth_me(auth_header: Option<&str>) -> (u16, Value) {
    match resolve_session_context(auth_header) {
        Some(ctx) => {
            let auth_4314 = ctx.is_bootstrap_authority_on(4314);
            let auth_4134 = ctx.is_bootstrap_authority_on(4134);
            if auth_4314 {
                ctx.ensure_authority_id_recorded(4314);
            }
            if auth_4134 {
                ctx.ensure_authority_id_recorded(4134);
            }
            let mod_4314 = ctx.is_moderator_on(4314);
            let mod_4134 = ctx.is_moderator_on(4134);
            (
                200,
                json!({
                    "authenticated": true,
                    "author_id": ctx.author_id,
                    "default_handle": ctx.default_handle,
                    "flow": ctx.flow,
                    "scopes": ctx.scopes,
                    "is_bootstrap_authority": auth_4314 || auth_4134,
                    "is_moderator": mod_4314 || mod_4134,
                    "bootstrap_authority_chains": { "4314": auth_4314, "4134": auth_4134 },
                    "moderator_chains": { "4314": mod_4314, "4134": mod_4134 },
                }),
            )
        }
        None => (
            200,
            json!({
                "authenticated": false,
                "author_id": Value::Null,
                "default_handle": Value::Null,
                "scopes": [],
                "is_bootstrap_authority": false,
                "is_moderator": false,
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

/// `[DAO-005]` Validates and constant-time verifies the client-held high-entropy `poll_secret`
/// (`gps_<64 hex>`) against the stored SHA3-256 `poll_secret_hash` on `MCP_AUTH#{auth_id}`.
fn verify_mcp_poll_secret(
    stored_hash_hex: Option<&str>,
    candidate_secret: &str,
) -> Result<(), (u16, &'static str)> {
    let clean = candidate_secret.trim();
    if !clean.starts_with("gps_")
        || clean.len() < 40
        || clean.len() > 128
        || !clean[4..].bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err((
            401,
            "missing or invalid `poll_secret` (required to poll wallet authorization)",
        ));
    }
    let Some(expected_hex) = stored_hash_hex
        .map(str::trim)
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
    else {
        return Err((401, "authorization record missing poll_secret binding"));
    };
    let Ok(expected_bytes) = hex::decode(expected_hex) else {
        return Err((401, "corrupt poll_secret binding"));
    };
    if expected_bytes.len() != 32 {
        return Err((401, "corrupt poll_secret binding"));
    }
    let actual = sha3_256(clean.as_bytes());
    let mut diff = 0u8;
    for (a, b) in actual.iter().zip(expected_bytes.iter()) {
        diff |= a ^ b;
    }
    if diff != 0 {
        return Err((401, "invalid `poll_secret` for this authorization request"));
    }
    Ok(())
}

/// `[DAO-005]` `[DAO-007]` Starts an ephemeral 10-minute Honeypot wallet authorization flow for
/// MCP agents. Generates a 256-bit client-held `poll_secret` (`gps_...`) stored strictly as
/// SHA3-256 `poll_secret_hash` and NEVER placed in the browser `authorize_url`.
pub fn start_mcp_wallet_auth(
    agent_name: Option<&str>,
    requested_scopes: Option<&Value>,
    client_ip: &str,
) -> Result<Value, &'static str> {
    let ip_key = anonymous_reporter_id(client_ip)?;
    if let Err((_, msg)) = check_rate_limit(&ip_key, "mcp_auth", 15) {
        return Err(msg);
    }
    let scopes = normalize_mcp_scopes(requested_scopes)?;
    let rnd = random_hex(12)?;
    let auth_id = format!("gma_{rnd}");
    let poll_secret_hex = random_hex(32)?;
    let poll_secret = format!("gps_{poll_secret_hex}");
    let poll_secret_hash = hex::encode(sha3_256(poll_secret.as_bytes()));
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
            "poll_secret_hash": poll_secret_hash,
            "agent_name": label,
            "requested_scopes": scopes,
            "status": "pending",
            "created_at_ms": now,
            "expires_at_ms": exp,
        })
        .to_string(),
    };
    db::put_item(TABLE_COMMENTS, &item).map_err(|_| "failed to store MCP auth request")?;
    Ok(json!({
        "auth_id": auth_id,
        "poll_secret": poll_secret,
        "agent_name": label,
        "requested_scopes": scopes,
        "status": "pending",
        "authorize_url": authorize_url,
        "expires_at_ms": exp,
        "next_steps": [
            format!("Open {authorize_url} in your browser, connect Honeypot, review the exact scopes, and sign the free off-chain message (0 gas; your fort1... address is never stored or published)."),
            format!("Keep `poll_secret` private (NEVER place it in any browser URL). Once signed, call `grants_poll_wallet_auth` with BOTH `auth_id: \"{auth_id}\"` and your `poll_secret` to receive your 30-day scoped pseudonymous `session_token` (`gc_...`).")
        ]
    }))
}

/// `GET /api/comments/auth/mcp?id=gma_...` (public metadata for the browser approval page — never returns session token or poll_secret)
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
    let requested_scopes = doc
        .get("requested_scopes")
        .cloned()
        .unwrap_or_else(|| json!([SCOPE_COMMENTS_WRITE, SCOPE_REACTIONS_WRITE]));
    (
        200,
        json!({
            "auth_id": clean,
            "agent_name": doc.get("agent_name").and_then(|v| v.as_str()).unwrap_or("AI Agent"),
            "requested_scopes": requested_scopes,
            "status": doc.get("status").and_then(|v| v.as_str()).unwrap_or("pending"),
            "expires_at_ms": exp,
        }),
    )
}

/// `[DAO-007]` `POST /api/comments/auth/mcp-approve` -> `{ auth_id, nonce, public_key_hex, signature_hex, default_handle? }`
/// Strictly requires a challenge minted for `flow == "mcp"` and bound to this exact `auth_id`.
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
    let Some(poll_secret_hash) = doc
        .get("poll_secret_hash")
        .and_then(|v| v.as_str())
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
    else {
        return (500, json!({ "error": "authorization record missing poll_secret binding" }));
    };

    let default_handle = sanitize_handle(val.get("default_handle").and_then(|v| v.as_str()));
    let (raw_tok, author_id, sess_exp, scopes) =
        match verify_challenge_and_mint_session(&val, &default_handle, "mcp", Some(auth_id)) {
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
            "poll_secret_hash": poll_secret_hash,
            "agent_name": agent_name,
            "status": "approved",
            "scopes": scopes,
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
            "scopes": scopes,
            "expires_at_ms": sess_exp,
        }),
    )
}

/// `[DAO-005]` Pure testable core for `poll_mcp_wallet_auth`: strictly authenticates `poll_secret`
/// against `poll_secret_hash` BEFORE returning status or claiming single-use pickup.
fn poll_mcp_wallet_auth_with<G, D, C>(
    auth_id: &str,
    poll_secret: &str,
    current_ms: u64,
    get_auth_doc: G,
    delete_auth_doc: D,
    claim_pickup: C,
) -> Result<Value, (u16, &'static str)>
where
    G: FnOnce(&str) -> Option<String>,
    D: FnOnce(&str),
    C: FnOnce(&str) -> Result<(), (u16, &'static str)>,
{
    let clean = auth_id.trim();
    if !validate_mcp_auth_id(clean) {
        return Err((400, "invalid `auth_id` (expected `gma_...`)"));
    }
    if poll_secret.trim().is_empty() {
        return Err((
            401,
            "missing or invalid `poll_secret` (required to poll wallet authorization)",
        ));
    }
    let Some(raw) = get_auth_doc(clean) else {
        return Err((404, "authorization request not found, expired, or already claimed"));
    };
    let Ok(doc) = serde_json::from_str::<Value>(&raw) else {
        return Err((500, "corrupt authorization record"));
    };
    let exp = doc.get("expires_at_ms").and_then(|v| v.as_u64()).unwrap_or(0);
    if current_ms > exp {
        delete_auth_doc(clean);
        return Err((410, "authorization request expired — call `grants_start_wallet_auth` again"));
    }
    // `[DAO-005]` Fail closed 401 if `poll_secret` is missing or does not match `poll_secret_hash`.
    verify_mcp_poll_secret(doc.get("poll_secret_hash").and_then(|v| v.as_str()), poll_secret)?;

    let status = doc.get("status").and_then(|v| v.as_str()).unwrap_or("pending");
    if status != "approved" {
        return Ok(json!({
            "auth_id": clean,
            "status": "pending",
            "authorize_url": format!("https://grants.fortitude.grexie.com/auth/mcp?id={clean}"),
            "expires_at_ms": exp,
        }));
    }
    claim_pickup(clean)?;
    delete_auth_doc(clean);
    Ok(json!({
        "auth_id": clean,
        "status": "approved",
        "scopes": doc.get("scopes").cloned().unwrap_or_else(|| json!([SCOPE_COMMENTS_WRITE, SCOPE_REACTIONS_WRITE])),
        "session_token": doc.get("session_token").and_then(|v| v.as_str()).unwrap_or(""),
        "author_id": doc.get("author_id").and_then(|v| v.as_str()).unwrap_or(""),
        "default_handle": doc.get("default_handle").and_then(|v| v.as_str()).unwrap_or(""),
        "expires_at_ms": doc.get("session_expires_at_ms").and_then(|v| v.as_u64()).unwrap_or(0),
        "usage": "Pass `session_token` as an argument to `grants_post_comment`, `grants_delete_comment`, `grants_toggle_comment_like`, `grants_react_proposal`, `grants_get_proposal_comments`, or `grants_whoami` (or as `Authorization: Bearer <session_token>`)."
    }))
}

/// Polls an ephemeral MCP wallet authorization request. Requires BOTH `auth_id` (`gma_...`) and
/// the private client-held `poll_secret` (`gps_...`) returned by `start_mcp_wallet_auth`.
/// Once approved, atomically consumes and deletes the staging record so the plaintext `session_token`
/// is handed off once and never lingers.
pub fn poll_mcp_wallet_auth(auth_id: &str, poll_secret: &str) -> Result<Value, (u16, &'static str)> {
    let now = now_ms();
    poll_mcp_wallet_auth_with(
        auth_id,
        poll_secret,
        now,
        |clean| {
            let key = db::KeyValue {
                pk: format!("MCP_AUTH#{clean}"),
                sk: None,
            };
            db::get_item(TABLE_COMMENTS, &key, true)
                .ok()
                .flatten()
                .map(|it| it.attributes_json)
        },
        |clean| {
            let key = db::KeyValue {
                pk: format!("MCP_AUTH#{clean}"),
                sk: None,
            };
            let _ = db::delete_item(TABLE_COMMENTS, &key);
        },
        |clean| {
            // `[DAO-006]` Single pickup via linearizable unique-SK CAS (`MCP_PICKUP#{auth_id}`).
            let pickup_hex = random_hex(16).map_err(|e| (503, e))?;
            let pickup_pk = format!("MCP_PICKUP#{clean}");
            let pickup_sk = format!("P#{pickup_hex}");
            let pickup_attrs = json!({ "claimed_at_ms": now_ms() }).to_string();
            claim_single_winner_linearizable_with(
                &pickup_pk,
                &pickup_sk,
                &pickup_attrs,
                |pk, sk, attrs| {
                    db::put_item(
                        TABLE_COMMENTS,
                        &db::Item {
                            pk: pk.to_string(),
                            sk: Some(sk.to_string()),
                            attributes_json: attrs.to_string(),
                        },
                    )
                    .map_err(|_| ())
                },
                |pk| {
                    let res = db::query(&db::QueryRequest {
                        table: TABLE_COMMENTS.to_string(),
                        pk: pk.to_string(),
                        sk_prefix: Some("P#".to_string()),
                        limit: Some(2),
                        consistent_read: true,
                    })
                    .map_err(|_| ())?;
                    Ok(res.items.into_iter().filter_map(|it| it.sk).collect())
                },
            )
            .map_err(|_| (409, "authorization token already claimed by another poll"))
        },
    )
}

/// Returns compact comment count + community thumbs up/down sentiment for a proposal.
pub fn get_proposal_discussion_summary(
    chain_id: u64,
    proposal_id: u64,
    auth_header: Option<&str>,
    client_ip: &str,
    reporter_hint: Option<&str>,
) -> Value {
    let viewer = resolve_session_author_id(auth_header);
    let muted_authors =
        load_reporter_muted_authors(chain_id, viewer.as_deref(), client_ip, reporter_hint);
    let pepper = if muted_authors.is_empty() {
        None
    } else {
        get_or_init_pepper().ok()
    };
    let scope = db_scope(chain_id);
    let cmts_pk = format!("COMMENTS#{scope}#{proposal_id}");
    let comment_count = query_all_pages(&cmts_pk, Some("C#"), false, 10_000)
        .map(|items| {
            if muted_authors.is_empty() {
                items.len() as u64
            } else {
                items
                    .iter()
                    .filter(|item| {
                        serde_json::from_str::<Value>(&item.attributes_json)
                            .ok()
                            .and_then(|v| resolve_item_author_id(&v, pepper.as_ref()))
                            .map(|aid| !muted_authors.contains(&aid))
                            .unwrap_or(true)
                    })
                    .count() as u64
            }
        })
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
    let scope = db_scope(chain_id);
    let pk = format!("REACTIONS#{scope}#{proposal_id}");
    let pepper = get_or_init_pepper().ok();
    // Deduplicate strictly by canonical `author_id` so the same wallet can NEVER be counted twice
    // even across rolling deployments or legacy record migration.
    let mut by_author: HashMap<String, (i64, u64)> = HashMap::new();
    if let Ok(items) = query_all_pages(&pk, Some("R#"), true, 20_000) {
        for item in items {
            if let Ok(v) = serde_json::from_str::<Value>(&item.attributes_json) {
                let r = v.get("reaction").and_then(|x| x.as_i64()).unwrap_or(0);
                let ts = v.get("updated_at_ms").and_then(|x| x.as_u64()).unwrap_or(0);
                let Some(aid) = resolve_item_author_id(&v, pepper.as_ref()) else {
                    continue;
                };
                let canonical_sk = format!("R#{aid}");
                let is_non_canonical = item.sk.as_deref() != Some(canonical_sk.as_str());
                if v.get("author_address").is_some() || is_non_canonical {
                    if let Some(ref old_sk) = item.sk {
                        let migrated = db::Item {
                            pk: pk.clone(),
                            sk: Some(canonical_sk),
                            attributes_json: json!({
                                "proposal_id": proposal_id,
                                "db_scope": scope,
                                "proposal_uid": format!("{scope}#{proposal_id}"),
                                "author_id": aid,
                                "reaction": r,
                                "updated_at_ms": if ts > 0 { ts } else { now_ms() },
                            })
                            .to_string(),
                        };
                        if !by_author.contains_key(&aid) {
                            let _ = db::put_item(TABLE_COMMENTS, &migrated);
                        }
                        if old_sk != &format!("R#{aid}") {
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
                match by_author.get(&aid) {
                    Some(&(_, prev_ts)) if prev_ts > ts => {}
                    _ => {
                        by_author.insert(aid, (r, ts));
                    }
                }
            }
        }
    }
    let mut up: u64 = 0;
    let mut down: u64 = 0;
    let mut my_reaction: i8 = 0;
    for (aid, (r, _)) in by_author {
        if r > 0 {
            up += 1;
            if viewer_id == Some(aid.as_str()) {
                my_reaction = 1;
            }
        } else if r < 0 {
            down += 1;
            if viewer_id == Some(aid.as_str()) {
                my_reaction = -1;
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
    client_ip: &str,
    reporter_hint: Option<&str>,
) -> (u16, Value) {
    if let Err(e) = validate_chain(chain_id) {
        return (400, json!({ "error": e }));
    }
    if proposal_id == 0 {
        return (400, json!({ "error": "missing valid proposal_id" }));
    }
    let scope = db_scope(chain_id);
    let viewer = resolve_session_author_id(auth_header);
    let muted_authors =
        load_reporter_muted_authors(chain_id, viewer.as_deref(), client_ip, reporter_hint);
    let pepper = get_or_init_pepper().ok();

    // 1. Load all comment likes for this proposal (paginated & strictly deduplicated by (comment_id, author_id))
    let likes_pk = format!("LIKES#{scope}#{proposal_id}");
    let mut seen_likes: HashSet<(String, String)> = HashSet::new();
    let mut like_counts: HashMap<String, u64> = HashMap::new();
    let mut liked_by_me: HashMap<String, bool> = HashMap::new();
    if let Ok(items) = query_all_pages(&likes_pk, Some("L#"), true, 25_000) {
        for item in items {
            if let Ok(v) = serde_json::from_str::<Value>(&item.attributes_json) {
                if let (Some(cid), Some(aid)) = (
                    v.get("comment_id").and_then(|x| x.as_str()),
                    resolve_item_author_id(&v, pepper.as_ref()),
                ) {
                    let canonical_sk = format!("L#{cid}#{aid}");
                    let is_non_canonical = item.sk.as_deref() != Some(canonical_sk.as_str());
                    if v.get("author_address").is_some() || is_non_canonical {
                        if let Some(ref old_sk) = item.sk {
                            let migrated = db::Item {
                                pk: likes_pk.clone(),
                                sk: Some(canonical_sk.clone()),
                                attributes_json: json!({
                                    "comment_id": cid,
                                    "db_scope": scope,
                                    "proposal_uid": format!("{scope}#{proposal_id}"),
                                    "author_id": aid,
                                    "created_at_ms": v.get("created_at_ms").and_then(|x| x.as_u64()).unwrap_or_else(now_ms),
                                })
                                .to_string(),
                            };
                            let _ = db::put_item(TABLE_COMMENTS, &migrated);
                            if old_sk != &canonical_sk {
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
                    if !seen_likes.insert((cid.to_string(), aid.clone())) {
                        continue;
                    }
                    *like_counts.entry(cid.to_string()).or_insert(0) += 1;
                    if viewer.as_deref() == Some(aid.as_str()) {
                        liked_by_me.insert(cid.to_string(), true);
                    }
                }
            }
        }
    }

    // 2. Load proposal comments (paginated; never emit `author_address`; auto-scrub legacy items in-place)
    let cmts_pk = format!("COMMENTS#{scope}#{proposal_id}");
    let mut comments = Vec::new();
    if let Ok(items) = query_all_pages(&cmts_pk, Some("C#"), true, 10_000) {
        for item in items {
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

    // Filter out comments authored by users this viewer has an active open report against
    // (temporarily blocked from view for the reporter until the report is actioned).
    let mut hidden_reported_count: u64 = 0;
    if !muted_authors.is_empty() {
        let muted_comment_ids: HashSet<String> = comments
            .iter()
            .filter_map(|c| {
                let aid = c.get("author_id").and_then(|x| x.as_str())?;
                if muted_authors.contains(aid) {
                    c.get("id").and_then(|x| x.as_str()).map(|s| s.to_string())
                } else {
                    None
                }
            })
            .collect();
        let before = comments.len();
        comments.retain(|c| {
            let aid = c.get("author_id").and_then(|x| x.as_str()).unwrap_or("");
            if muted_authors.contains(aid) {
                return false;
            }
            if let Some(pid) = c.get("parent_id").and_then(|x| x.as_str()) {
                if muted_comment_ids.contains(pid) {
                    return false;
                }
            }
            true
        });
        hidden_reported_count = (before.saturating_sub(comments.len())) as u64;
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
            "hidden_reported_count": hidden_reported_count,
            "comments": comments,
        }),
    )
}

/// `GET /api/comments/summary?chain=4314&ids=1,2,3`
pub fn handle_summary(
    chain_id: u64,
    ids_csv: &str,
    auth_header: Option<&str>,
    client_ip: &str,
    reporter_hint: Option<&str>,
) -> (u16, Value) {
    if let Err(e) = validate_chain(chain_id) {
        return (400, json!({ "error": e }));
    }
    let scope = db_scope(chain_id);
    let viewer = resolve_session_author_id(auth_header);
    let muted_authors =
        load_reporter_muted_authors(chain_id, viewer.as_deref(), client_ip, reporter_hint);
    let pepper = if muted_authors.is_empty() {
        None
    } else {
        get_or_init_pepper().ok()
    };
    let mut out = serde_json::Map::new();
    for raw in ids_csv.split(',').take(40) {
        let Ok(pid) = raw.trim().parse::<u64>() else {
            continue;
        };
        if pid == 0 {
            continue;
        }
        let cmts_pk = format!("COMMENTS#{scope}#{pid}");
        let comment_count = query_all_pages(&cmts_pk, Some("C#"), false, 10_000)
            .map(|items| {
                if muted_authors.is_empty() {
                    items.len() as u64
                } else {
                    items
                        .iter()
                        .filter(|item| {
                            serde_json::from_str::<Value>(&item.attributes_json)
                                .ok()
                                .and_then(|v| resolve_item_author_id(&v, pepper.as_ref()))
                                .map(|aid| !muted_authors.contains(&aid))
                                .unwrap_or(true)
                        })
                        .count() as u64
                }
            })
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

/// `POST /api/comments` (Bearer `gc_...` or HttpOnly cookie with `comments:write` required)
pub fn handle_create_comment(body: &[u8], auth_header: Option<&str>) -> (u16, Value) {
    let Some(ctx) = resolve_session_context(auth_header) else {
        return (
            401,
            json!({ "error": "sign in with your Honeypot wallet to post a comment" }),
        );
    };
    if !ctx.has_scope(SCOPE_COMMENTS_WRITE) {
        return (
            403,
            json!({ "error": "session token lacks `comments:write` scope" }),
        );
    }
    let author_id = ctx.author_id;
    let default_handle = ctx.default_handle;
    if let Err((code, msg)) = check_rate_limit(&author_id, "cmt", COMMENTS_PER_WINDOW) {
        return (code, json!({ "error": msg }));
    }
    let Ok(val) = serde_json::from_slice::<Value>(body) else {
        return (400, json!({ "error": "invalid JSON body" }));
    };
    let chain_id = val.get("chain_id").and_then(|v| v.as_u64()).unwrap_or(4314);
    if let Err(e) = validate_chain(chain_id) {
        return (400, json!({ "error": e }));
    }
    if is_user_blocked(chain_id, &author_id).is_some() {
        return (
            403,
            json!({ "error": "Your account has been blocked from commenting or reacting on Fortitude Grants." }),
        );
    }
    let proposal_id = val.get("proposal_id").and_then(|v| v.as_u64()).unwrap_or(0);
    if proposal_id == 0 {
        return (400, json!({ "error": "missing valid proposal_id" }));
    }
    if let Err(msg) = check_proposal_cooldown(chain_id, proposal_id, &author_id, "cmt", "commenting") {
        return (429, json!({ "error": msg }));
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

    let scope = db_scope(chain_id);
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
        // `[DAO-011]` Check O(1) direct COMMENT_BY_ID# index first, falling back to paginated scan.
        let by_id_key = db::KeyValue {
            pk: format!("COMMENT_BY_ID#{scope}#{proposal_id}#{raw_pid}"),
            sk: None,
        };
        if let Ok(Some(item)) = db::get_item(TABLE_COMMENTS, &by_id_key, true) {
            if let Ok(pv) = serde_json::from_str::<Value>(&item.attributes_json) {
                let root_parent = pv
                    .get("parent_id")
                    .and_then(|x| x.as_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or(raw_pid);
                parent_id = Some(root_parent.to_string());
            }
        }
        if parent_id.is_none() {
            let cmts_pk = format!("COMMENTS#{scope}#{proposal_id}");
            if let Ok(items) = query_all_pages(&cmts_pk, Some("C#"), true, 10_000) {
                for item in items {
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
        "db_scope": scope,
        "proposal_id": proposal_id,
        "proposal_uid": format!("{scope}#{proposal_id}"),
        "parent_id": parent_id,
        "author_id": author_id,
        "author_handle": author_handle,
        "stance": stance,
        "body": raw_body,
        "created_at_ms": ts,
    });
    let mut index_obj = stored_obj.clone();
    index_obj["comment_sk"] = json!(sk);

    let ops = vec![
        db::TransactItem {
            table: TABLE_COMMENTS.to_string(),
            op: db::WriteOp::Put(db::Item {
                pk: format!("COMMENTS#{scope}#{proposal_id}"),
                sk: Some(sk),
                attributes_json: stored_obj.to_string(),
            }),
        },
        db::TransactItem {
            table: TABLE_COMMENTS.to_string(),
            op: db::WriteOp::Put(db::Item {
                pk: format!("COMMENT_BY_ID#{scope}#{proposal_id}#{comment_id}"),
                sk: None,
                attributes_json: index_obj.to_string(),
            }),
        },
    ];
    if db::transact_write(&ops).is_err() {
        return (500, json!({ "error": "failed to store comment" }));
    }
    record_user_activity(chain_id, &author_id, proposal_id);
    stamp_proposal_cooldown(chain_id, proposal_id, &author_id, "cmt");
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

/// `POST /api/comments/delete` (Bearer `gc_...` or HttpOnly cookie: author with `comments:write`,
fn authorize_comment_delete_with<Fr, Fm>(
    caller_author_id: &str,
    item_author_id: Option<&str>,
    has_comments_write: bool,
    can_mod_delete: bool,
    is_bootstrap_authority: bool,
    is_root_author: Fr,
    is_mod_author: Fm,
) -> Result<(), (u16, Value)>
where
    Fr: Fn(&str) -> bool,
    Fm: Fn(&str) -> bool,
{
    let is_owner = item_author_id == Some(caller_author_id) && has_comments_write;
    if !is_owner && !can_mod_delete {
        return Err((403, json!({ "error": "you can only delete your own comments" })));
    }
    if !is_owner && !is_bootstrap_authority {
        if let Some(target_aid) = item_author_id {
            if is_root_author(target_aid) {
                return Err((
                    403,
                    json!({ "error": "moderators cannot delete comments by the Bootstrap Grant Authority" }),
                ));
            }
            if target_aid != caller_author_id && is_mod_author(target_aid) {
                return Err((
                    403,
                    json!({ "error": "moderators cannot delete comments by other moderators" }),
                ));
            }
        }
    }
    Ok(())
}

fn authorize_comment_delete(
    chain_id: u64,
    ctx: &SessionContext,
    item_author_id: Option<&str>,
    can_mod_delete: bool,
) -> Result<(), (u16, Value)> {
    authorize_comment_delete_with(
        &ctx.author_id,
        item_author_id,
        ctx.has_scope(SCOPE_COMMENTS_WRITE),
        can_mod_delete,
        ctx.is_bootstrap_authority_on(chain_id),
        |aid| is_bootstrap_authority_author_id(chain_id, aid),
        |aid| is_appointed_moderator(chain_id, aid),
    )
}

/// or Bootstrap Grant Authority / appointed Moderator with `moderation:write`)
pub fn handle_delete_comment(body: &[u8], auth_header: Option<&str>) -> (u16, Value) {
    let Some(ctx) = resolve_session_context(auth_header) else {
        return (401, json!({ "error": "sign in required" }));
    };
    let Ok(val) = serde_json::from_slice::<Value>(body) else {
        return (400, json!({ "error": "invalid JSON body" }));
    };
    let chain_id = val.get("chain_id").and_then(|v| v.as_u64()).unwrap_or(4314);
    if let Err(e) = validate_chain(chain_id) {
        return (400, json!({ "error": e }));
    }
    let can_mod_delete = ctx.has_scope(SCOPE_MODERATION_WRITE)
        && (ctx.is_bootstrap_authority_on(chain_id) || ctx.is_moderator_on(chain_id));
    if !ctx.has_scope(SCOPE_COMMENTS_WRITE) && !can_mod_delete {
        return (
            403,
            json!({ "error": "session token lacks `comments:write` scope" }),
        );
    }
    let proposal_id = val.get("proposal_id").and_then(|v| v.as_u64()).unwrap_or(0);
    let Some(comment_id) = val
        .get("comment_id")
        .and_then(|v| v.as_str())
        .filter(|s| validate_comment_id(s))
    else {
        return (400, json!({ "error": "invalid comment_id" }));
    };

    let scope = db_scope(chain_id);
    let pepper = get_or_init_pepper().ok();
    let pk = format!("COMMENTS#{scope}#{proposal_id}");
    let by_id_key = db::KeyValue {
        pk: format!("COMMENT_BY_ID#{scope}#{proposal_id}#{comment_id}"),
        sk: None,
    };
    let mut target_sk: Option<String> = None;
    if let Ok(Some(idx_item)) = db::get_item(TABLE_COMMENTS, &by_id_key, true) {
        if let Ok(v) = serde_json::from_str::<Value>(&idx_item.attributes_json) {
            let item_aid = resolve_item_author_id(&v, pepper.as_ref());
            if let Err(resp) =
                authorize_comment_delete(chain_id, &ctx, item_aid.as_deref(), can_mod_delete)
            {
                return resp;
            }
            target_sk = v
                .get("comment_sk")
                .and_then(|x| x.as_str())
                .map(|s| s.to_string());
        }
    }
    if target_sk.is_none() {
        let Ok(items) = query_all_pages(&pk, Some("C#"), true, 10_000) else {
            return (500, json!({ "error": "storage query failed" }));
        };
        for item in items {
            if let Ok(v) = serde_json::from_str::<Value>(&item.attributes_json) {
                if v.get("id").and_then(|x| x.as_str()) == Some(comment_id) {
                    let item_aid = resolve_item_author_id(&v, pepper.as_ref());
                    if let Err(resp) = authorize_comment_delete(
                        chain_id,
                        &ctx,
                        item_aid.as_deref(),
                        can_mod_delete,
                    ) {
                        return resp;
                    }
                    target_sk = item.sk;
                    break;
                }
            }
        }
    }
    let Some(sk) = target_sk else {
        return (404, json!({ "error": "comment not found" }));
    };
    let ops = vec![
        db::TransactItem {
            table: TABLE_COMMENTS.to_string(),
            op: db::WriteOp::Delete(db::KeyValue { pk, sk: Some(sk) }),
        },
        db::TransactItem {
            table: TABLE_COMMENTS.to_string(),
            op: db::WriteOp::Delete(by_id_key),
        },
    ];
    if db::transact_write(&ops).is_err() {
        return (500, json!({ "error": "failed to delete comment" }));
    }
    (200, json!({ "ok": true, "deleted_id": comment_id }))
}

/// `POST /api/comments/like` (Bearer `gc_...` or HttpOnly cookie with `reactions:write`)
pub fn handle_toggle_comment_like(body: &[u8], auth_header: Option<&str>) -> (u16, Value) {
    let Some(ctx) = resolve_session_context(auth_header) else {
        return (401, json!({ "error": "sign in with your Honeypot wallet to like comments" }));
    };
    if !ctx.has_scope(SCOPE_REACTIONS_WRITE) {
        return (
            403,
            json!({ "error": "session token lacks `reactions:write` scope" }),
        );
    }
    let author_id = ctx.author_id;
    if let Err((code, msg)) = check_rate_limit(&author_id, "act", ACTIONS_PER_WINDOW) {
        return (code, json!({ "error": msg }));
    }
    let Ok(val) = serde_json::from_slice::<Value>(body) else {
        return (400, json!({ "error": "invalid JSON body" }));
    };
    let chain_id = val.get("chain_id").and_then(|v| v.as_u64()).unwrap_or(4314);
    if let Err(e) = validate_chain(chain_id) {
        return (400, json!({ "error": e }));
    }
    if is_user_blocked(chain_id, &author_id).is_some() {
        return (
            403,
            json!({ "error": "Your account has been blocked from commenting or reacting on Fortitude Grants." }),
        );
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
    let scope = db_scope(chain_id);
    let pk = format!("LIKES#{scope}#{proposal_id}");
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
    if want_liked != already_liked {
        if let Err(msg) = check_proposal_cooldown(
            chain_id,
            proposal_id,
            &author_id,
            "like",
            "liking or unliking comments",
        ) {
            return (429, json!({ "error": msg }));
        }
    }
    let liked = if want_liked && !already_liked {
        let item = db::Item {
            pk: pk.clone(),
            sk: Some(sk),
            attributes_json: json!({
                "comment_id": comment_id,
                "db_scope": scope,
                "proposal_uid": format!("{scope}#{proposal_id}"),
                "author_id": author_id,
                "created_at_ms": now_ms(),
            })
            .to_string(),
        };
        if db::put_item(TABLE_COMMENTS, &item).is_err() {
            return (500, json!({ "error": "failed to like comment" }));
        }
        record_user_activity(chain_id, &author_id, proposal_id);
        stamp_proposal_cooldown(chain_id, proposal_id, &author_id, "like");
        true
    } else if !want_liked && already_liked {
        if db::delete_item(TABLE_COMMENTS, &key).is_err() {
            return (500, json!({ "error": "failed to unlike comment" }));
        }
        stamp_proposal_cooldown(chain_id, proposal_id, &author_id, "like");
        false
    } else {
        already_liked
    };

    let pepper = get_or_init_pepper().ok();
    let like_prefix = format!("L#{comment_id}#");
    let like_count = query_all_pages(&pk, Some(&like_prefix), true, 25_000)
        .map(|items| {
            let mut uniq: HashSet<String> = HashSet::new();
            for item in items {
                if let Ok(v) = serde_json::from_str::<Value>(&item.attributes_json) {
                    if let Some(aid) = resolve_item_author_id(&v, pepper.as_ref()) {
                        uniq.insert(aid);
                    }
                }
            }
            uniq.len() as u64
        })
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

/// `POST /api/proposals/react` (Bearer `gc_...` or HttpOnly cookie with `reactions:write`)
pub fn handle_proposal_react(body: &[u8], auth_header: Option<&str>) -> (u16, Value) {
    let Some(ctx) = resolve_session_context(auth_header) else {
        return (
            401,
            json!({ "error": "sign in with your Honeypot wallet to like or dislike proposals" }),
        );
    };
    if !ctx.has_scope(SCOPE_REACTIONS_WRITE) {
        return (
            403,
            json!({ "error": "session token lacks `reactions:write` scope" }),
        );
    }
    let author_id = ctx.author_id;
    if let Err((code, msg)) = check_rate_limit(&author_id, "act", ACTIONS_PER_WINDOW) {
        return (code, json!({ "error": msg }));
    }
    let Ok(val) = serde_json::from_slice::<Value>(body) else {
        return (400, json!({ "error": "invalid JSON body" }));
    };
    let chain_id = val.get("chain_id").and_then(|v| v.as_u64()).unwrap_or(4314);
    if let Err(e) = validate_chain(chain_id) {
        return (400, json!({ "error": e }));
    }
    if is_user_blocked(chain_id, &author_id).is_some() {
        return (
            403,
            json!({ "error": "Your account has been blocked from commenting or reacting on Fortitude Grants." }),
        );
    }
    let proposal_id = val.get("proposal_id").and_then(|v| v.as_u64()).unwrap_or(0);
    if proposal_id == 0 {
        return (400, json!({ "error": "missing valid proposal_id" }));
    }
    let req_reaction = val.get("reaction").and_then(|v| v.as_i64()).unwrap_or(0);
    if !matches!(req_reaction, -1 | 0 | 1) {
        return (400, json!({ "error": "reaction must be 1 (thumbs up), -1 (thumbs down), or 0 (clear)" }));
    }

    let scope = db_scope(chain_id);
    let pk = format!("REACTIONS#{scope}#{proposal_id}");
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

    if effective != existing_val {
        if let Err(msg) = check_proposal_cooldown(
            chain_id,
            proposal_id,
            &author_id,
            "react",
            "changing your like or dislike",
        ) {
            return (429, json!({ "error": msg }));
        }
    }

    if effective == 0 {
        let _ = db::delete_item(TABLE_COMMENTS, &key);
    } else {
        let item = db::Item {
            pk,
            sk: Some(sk),
            attributes_json: json!({
                "proposal_id": proposal_id,
                "db_scope": scope,
                "proposal_uid": format!("{scope}#{proposal_id}"),
                "author_id": author_id,
                "reaction": effective,
                "updated_at_ms": now_ms(),
            })
            .to_string(),
        };
        if db::put_item(TABLE_COMMENTS, &item).is_err() {
            return (500, json!({ "error": "failed to store reaction" }));
        }
        record_user_activity(chain_id, &author_id, proposal_id);
    }
    if effective != existing_val {
        stamp_proposal_cooldown(chain_id, proposal_id, &author_id, "react");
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

/// Bulk-deletes ALL existing comments, comment likes, and proposal likes/dislikes authored by
/// `target_author_id` across all proposals on `chain_id` (plus orphan likes on purged comments).
fn purge_all_user_activity(chain_id: u64, target_author_id: &str) -> (u64, u64, u64) {
    let scope = db_scope(chain_id);
    let pepper = get_or_init_pepper().ok();
    let mut proposal_ids: BTreeSet<u64> = BTreeSet::new();

    // 1. Collect proposals from per-user activity index (paginated)
    let act_pk = format!("USER_ACTIVITY#{scope}#{target_author_id}");
    let mut act_sks: Vec<String> = Vec::new();
    if let Ok(items) = query_all_pages(&act_pk, Some("P#"), true, 10_000) {
        for item in items {
            if let Some(sk) = item.sk {
                act_sks.push(sk);
            }
            if let Ok(v) = serde_json::from_str::<Value>(&item.attributes_json) {
                if let Some(pid) = v.get("proposal_id").and_then(|x| x.as_u64()) {
                    if pid > 0 {
                        proposal_ids.insert(pid);
                    }
                }
            }
        }
    }

    // 2. Also cover live on-chain proposals 1..=min(proposalCount(), 100) so pre-index records are scrubbed too
    let onchain_cnt = onchain_proposal_count(chain_id).min(100);
    for pid in 1..=onchain_cnt {
        proposal_ids.insert(pid);
    }

    let mut purged_comments: u64 = 0;
    let mut purged_likes: u64 = 0;
    let mut purged_reactions: u64 = 0;

    for pid in proposal_ids {
        // A. Delete all comments authored by target_author_id on this proposal (paginated)
        let cmts_pk = format!("COMMENTS#{scope}#{pid}");
        let mut deleted_comment_ids: HashSet<String> = HashSet::new();
        if let Ok(items) = query_all_pages(&cmts_pk, Some("C#"), true, 10_000) {
            for item in items {
                if let Ok(v) = serde_json::from_str::<Value>(&item.attributes_json) {
                    let aid = resolve_item_author_id(&v, pepper.as_ref());
                    if aid.as_deref() == Some(target_author_id) {
                        if let Some(sk) = item.sk {
                            if db::delete_item(
                                TABLE_COMMENTS,
                                &db::KeyValue {
                                    pk: cmts_pk.clone(),
                                    sk: Some(sk),
                                },
                            )
                            .is_ok()
                            {
                                purged_comments += 1;
                                if let Some(cid) = v.get("id").and_then(|x| x.as_str()) {
                                    let _ = db::delete_item(
                                        TABLE_COMMENTS,
                                        &db::KeyValue {
                                            pk: format!("COMMENT_BY_ID#{scope}#{pid}#{cid}"),
                                            sk: None,
                                        },
                                    );
                                    deleted_comment_ids.insert(cid.to_string());
                                }
                            }
                        }
                    }
                }
            }
        }

        // B. Delete all comment likes cast by target_author_id (and orphan likes on deleted comments)
        let likes_pk = format!("LIKES#{scope}#{pid}");
        if let Ok(items) = query_all_pages(&likes_pk, Some("L#"), true, 25_000) {
            for item in items {
                if let Ok(v) = serde_json::from_str::<Value>(&item.attributes_json) {
                    let aid = resolve_item_author_id(&v, pepper.as_ref());
                    let cid = v.get("comment_id").and_then(|x| x.as_str()).unwrap_or("");
                    if aid.as_deref() == Some(target_author_id) || deleted_comment_ids.contains(cid)
                    {
                        if let Some(sk) = item.sk {
                            if db::delete_item(
                                TABLE_COMMENTS,
                                &db::KeyValue {
                                    pk: likes_pk.clone(),
                                    sk: Some(sk),
                                },
                            )
                            .is_ok()
                            {
                                if aid.as_deref() == Some(target_author_id) {
                                    purged_likes += 1;
                                }
                            }
                        }
                    }
                }
            }
        }

        // C. Delete any proposal thumbs up / down reaction cast by target_author_id
        let react_pk = format!("REACTIONS#{scope}#{pid}");
        if let Ok(items) = query_all_pages(&react_pk, Some("R#"), true, 20_000) {
            for item in items {
                if let Ok(v) = serde_json::from_str::<Value>(&item.attributes_json) {
                    let aid = resolve_item_author_id(&v, pepper.as_ref());
                    if aid.as_deref() == Some(target_author_id) {
                        if let Some(sk) = item.sk {
                            if db::delete_item(
                                TABLE_COMMENTS,
                                &db::KeyValue {
                                    pk: react_pk.clone(),
                                    sk: Some(sk),
                                },
                            )
                            .is_ok()
                            {
                                purged_reactions += 1;
                            }
                        }
                    }
                }
            }
        }
    }

    // 3. Clean up the user's activity index entries
    for sk in act_sks {
        let _ = db::delete_item(
            TABLE_COMMENTS,
            &db::KeyValue {
                pk: act_pk.clone(),
                sk: Some(sk),
            },
        );
    }

    (purged_comments, purged_likes, purged_reactions)
}

fn require_bootstrap_authority(
    auth_header: Option<&str>,
    chain_id: u64,
) -> Result<SessionContext, (u16, Value)> {
    let Some(ctx) = resolve_session_context(auth_header) else {
        return Err((
            401,
            json!({ "error": "sign in with your Bootstrap Grant Authority Honeypot wallet" }),
        ));
    };
    if !ctx.has_scope(SCOPE_MODERATION_WRITE) {
        return Err((
            403,
            json!({ "error": "session token lacks `moderation:write` scope (re-authorize with explicit moderation scope opt-in)" }),
        ));
    }
    if !ctx.is_bootstrap_authority_on(chain_id) {
        return Err((
            403,
            json!({ "error": "only the active on-chain Bootstrap Grant Authority can perform this action (if you are the Grant Authority, reconnect/re-sign to refresh your authority claim)" }),
        ));
    }
    ctx.ensure_authority_id_recorded(chain_id);
    Ok(ctx)
}

fn require_moderator_or_authority(
    auth_header: Option<&str>,
    chain_id: u64,
) -> Result<SessionContext, (u16, Value)> {
    let Some(ctx) = resolve_session_context(auth_header) else {
        return Err((
            401,
            json!({ "error": "sign in with your Honeypot wallet to moderate" }),
        ));
    };
    if !ctx.has_scope(SCOPE_MODERATION_WRITE) {
        return Err((
            403,
            json!({ "error": "session token lacks `moderation:write` scope (re-authorize with explicit moderation scope opt-in)" }),
        ));
    }
    if !ctx.is_moderator_on(chain_id) {
        return Err((
            403,
            json!({ "error": "requires active Bootstrap Grant Authority or appointed Moderator privileges" }),
        ));
    }
    if ctx.is_bootstrap_authority_on(chain_id) {
        ctx.ensure_authority_id_recorded(chain_id);
    }
    Ok(ctx)
}

fn resolve_target_author_id(val: &Value, chain_id: u64) -> Result<String, (u16, Value)> {
    if let Some(aid) = val
        .get("author_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !validate_author_id(aid) {
            return Err((400, json!({ "error": "invalid `author_id` (expected `usr_...`)" })));
        }
        return Ok(aid.to_string());
    }
    if let (Some(pid), Some(cid)) = (
        val.get("proposal_id").and_then(|v| v.as_u64()).filter(|&n| n >= 1),
        val.get("comment_id")
            .and_then(|v| v.as_str())
            .filter(|s| validate_comment_id(s)),
    ) {
        let scope = db_scope(chain_id);
        let pepper = get_or_init_pepper().ok();
        let by_id_key = db::KeyValue {
            pk: format!("COMMENT_BY_ID#{scope}#{pid}#{cid}"),
            sk: None,
        };
        if let Ok(Some(item)) = db::get_item(TABLE_COMMENTS, &by_id_key, true) {
            if let Ok(v) = serde_json::from_str::<Value>(&item.attributes_json) {
                if let Some(aid) = resolve_item_author_id(&v, pepper.as_ref()) {
                    return Ok(aid);
                }
            }
        }
        let cmts_pk = format!("COMMENTS#{scope}#{pid}");
        if let Ok(items) = query_all_pages(&cmts_pk, Some("C#"), true, 10_000) {
            for item in items {
                if let Ok(v) = serde_json::from_str::<Value>(&item.attributes_json) {
                    if v.get("id").and_then(|x| x.as_str()) == Some(cid) {
                        if let Some(aid) = resolve_item_author_id(&v, pepper.as_ref()) {
                            return Ok(aid);
                        }
                    }
                }
            }
        }
        return Err((404, json!({ "error": "comment not found to resolve author_id" })));
    }
    Err((
        400,
        json!({ "error": "provide `author_id` (`usr_...`) or both `proposal_id` and `comment_id`" }),
    ))
}

/// `POST /api/comments/mod/block` (Bootstrap Grant Authority or appointed Moderator)
pub fn handle_mod_block_user(body: &[u8], auth_header: Option<&str>) -> (u16, Value) {
    let Ok(val) = serde_json::from_slice::<Value>(body) else {
        return (400, json!({ "error": "invalid JSON body" }));
    };
    let chain_id = val.get("chain_id").and_then(|v| v.as_u64()).unwrap_or(4314);
    if let Err(e) = validate_chain(chain_id) {
        return (400, json!({ "error": e }));
    }
    let ctx = match require_moderator_or_authority(auth_header, chain_id) {
        Ok(c) => c,
        Err(e) => return e,
    };
    let target_author_id = match resolve_target_author_id(&val, chain_id) {
        Ok(id) => id,
        Err(e) => return e,
    };
    if target_author_id == ctx.author_id {
        return (400, json!({ "error": "cannot block your own account" }));
    }
    if is_bootstrap_authority_author_id(chain_id, &target_author_id) {
        return (
            403,
            json!({ "error": "cannot block the active Bootstrap Grant Authority" }),
        );
    }
    let scope = db_scope(chain_id);
    let mut target_was_moderator = false;
    if is_appointed_moderator(chain_id, &target_author_id) {
        if !ctx.is_bootstrap_authority_on(chain_id) {
            return (
                403,
                json!({ "error": "moderators cannot block other moderators" }),
            );
        }
        target_was_moderator = true;
        // Bootstrap Grant Authority blocking a moderator automatically revokes their mod role & cache too
        let _ = db::delete_item(
            TABLE_COMMENTS,
            &db::KeyValue {
                pk: format!("MODERATORS#{scope}"),
                sk: Some(format!("U#{target_author_id}")),
            },
        );
        invalidate_onchain_mod_cache(chain_id, &target_author_id);
    }

    let reason = sanitize_reason(val.get("reason").and_then(|v| v.as_str()));
    let purge_existing = val
        .get("purge_existing")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);

    let (purged_comments, purged_likes, purged_reactions) = if purge_existing {
        purge_all_user_activity(chain_id, &target_author_id)
    } else {
        (0, 0, 0)
    };

    let blocked_at_ms = now_ms();
    let item = db::Item {
        pk: format!("BLOCKED#{scope}"),
        sk: Some(format!("U#{target_author_id}")),
        attributes_json: json!({
            "chain_id": chain_id,
            "db_scope": scope,
            "author_id": target_author_id,
            "reason": reason,
            "blocked_by": ctx.author_id,
            "blocked_at_ms": blocked_at_ms,
            "was_moderator": target_was_moderator,
            "purged_comments": purged_comments,
            "purged_comment_likes": purged_likes,
            "purged_proposal_reactions": purged_reactions,
        })
        .to_string(),
    };
    if db::put_item(TABLE_COMMENTS, &item).is_err() {
        return (500, json!({ "error": "failed to store user block record" }));
    }

    // `[DAO-011]` Auto-mark any open reports targeting this blocked user as `actioned`,
    // atomically moving them from REPORTS_OPEN# to REPORTS_CLOSED# & clearing temp mutes.
    let open_pk = format!("REPORTS_OPEN#{scope}");
    let closed_pk = format!("REPORTS_CLOSED#{scope}");
    let legacy_pk = format!("REPORTS#{scope}");
    for (src_pk, is_new_partition) in [(open_pk.clone(), true), (legacy_pk.clone(), false)] {
        if let Ok(items) = query_all_pages(&src_pk, Some("REP#"), true, 10_000) {
            for ritem in items {
                if let Ok(mut rv) = serde_json::from_str::<Value>(&ritem.attributes_json) {
                    if rv.get("status").and_then(|x| x.as_str()) == Some("open")
                        && rv.get("target_author_id").and_then(|x| x.as_str())
                            == Some(target_author_id.as_str())
                    {
                        let rid_opt = rv.get("id").and_then(|x| x.as_str()).map(|s| s.to_string());
                        if let Some(ref rid) = rid_opt {
                            clear_reporter_mute(chain_id, &rv, rid);
                        }
                        if let Some(obj) = rv.as_object_mut() {
                            obj.insert("status".to_string(), json!("actioned"));
                            obj.insert("resolved_by".to_string(), json!(ctx.author_id));
                            obj.insert("resolved_at_ms".to_string(), json!(blocked_at_ms));
                        }
                        if let Some(sk) = ritem.sk {
                            if is_new_partition {
                                let mut ops = vec![
                                    db::TransactItem {
                                        table: TABLE_COMMENTS.to_string(),
                                        op: db::WriteOp::Delete(db::KeyValue {
                                            pk: open_pk.clone(),
                                            sk: Some(sk.clone()),
                                        }),
                                    },
                                    db::TransactItem {
                                        table: TABLE_COMMENTS.to_string(),
                                        op: db::WriteOp::Put(db::Item {
                                            pk: closed_pk.clone(),
                                            sk: Some(sk.clone()),
                                            attributes_json: rv.to_string(),
                                        }),
                                    },
                                ];
                                if let Some(ref rid) = rid_opt {
                                    let mut idx = rv.clone();
                                    idx["report_sk"] = json!(sk);
                                    ops.push(db::TransactItem {
                                        table: TABLE_COMMENTS.to_string(),
                                        op: db::WriteOp::Put(db::Item {
                                            pk: format!("REPORT_BY_ID#{scope}#{rid}"),
                                            sk: None,
                                            attributes_json: idx.to_string(),
                                        }),
                                    });
                                }
                                let _ = db::transact_write(&ops);
                            } else {
                                let _ = db::put_item(
                                    TABLE_COMMENTS,
                                    &db::Item {
                                        pk: legacy_pk.clone(),
                                        sk: Some(sk),
                                        attributes_json: rv.to_string(),
                                    },
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    (
        200,
        json!({
            "ok": true,
            "chain_id": chain_id,
            "author_id": target_author_id,
            "blocked": true,
            "reason": reason,
            "blocked_at_ms": blocked_at_ms,
            "purge_existing": purge_existing,
            "purged": {
                "comments": purged_comments,
                "comment_likes": purged_likes,
                "proposal_reactions": purged_reactions,
            }
        }),
    )
}

/// `POST /api/comments/mod/unblock` (Bootstrap Grant Authority or appointed Moderator)
pub fn handle_mod_unblock_user(body: &[u8], auth_header: Option<&str>) -> (u16, Value) {
    let Ok(val) = serde_json::from_slice::<Value>(body) else {
        return (400, json!({ "error": "invalid JSON body" }));
    };
    let chain_id = val.get("chain_id").and_then(|v| v.as_u64()).unwrap_or(4314);
    if let Err(e) = validate_chain(chain_id) {
        return (400, json!({ "error": e }));
    }
    let ctx = match require_moderator_or_authority(auth_header, chain_id) {
        Ok(c) => c,
        Err(e) => return e,
    };
    let Some(target_author_id) = val
        .get("author_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| validate_author_id(s))
    else {
        return (400, json!({ "error": "missing or invalid `author_id` (`usr_...`)" }));
    };
    let scope = db_scope(chain_id);
    let key = db::KeyValue {
        pk: format!("BLOCKED#{scope}"),
        sk: Some(format!("U#{target_author_id}")),
    };
    if let Ok(Some(existing)) = db::get_item(TABLE_COMMENTS, &key, true) {
        if let Ok(doc) = serde_json::from_str::<Value>(&existing.attributes_json) {
            if doc.get("was_moderator").and_then(|v| v.as_bool()).unwrap_or(false)
                && !ctx.is_bootstrap_authority_on(chain_id)
            {
                return (
                    403,
                    json!({ "error": "only the Bootstrap Grant Authority can unblock a previously removed moderator" }),
                );
            }
        }
    }
    if db::delete_item(TABLE_COMMENTS, &key).is_err() {
        return (500, json!({ "error": "failed to unblock user" }));
    }
    (
        200,
        json!({
            "ok": true,
            "chain_id": chain_id,
            "author_id": target_author_id,
            "blocked": false,
        }),
    )
}

/// `GET /api/comments/mod/blocked?chain=4314` (Bootstrap Grant Authority or appointed Moderator)
pub fn handle_mod_list_blocked(chain_id: u64, auth_header: Option<&str>) -> (u16, Value) {
    if let Err(e) = validate_chain(chain_id) {
        return (400, json!({ "error": e }));
    }
    if let Err(e) = require_moderator_or_authority(auth_header, chain_id) {
        return e;
    }
    let scope = db_scope(chain_id);
    let pk = format!("BLOCKED#{scope}");
    let mut users = Vec::new();
    if let Ok(items) = query_all_pages(&pk, Some("U#"), true, 10_000) {
        for item in items {
            if let Ok(v) = serde_json::from_str::<Value>(&item.attributes_json) {
                users.push(v);
            }
        }
    }
    users.sort_by(|a, b| {
        b["blocked_at_ms"]
            .as_u64()
            .unwrap_or(0)
            .cmp(&a["blocked_at_ms"].as_u64().unwrap_or(0))
    });
    (
        200,
        json!({
            "chain_id": chain_id,
            "blocked_count": users.len(),
            "blocked_users": users,
        }),
    )
}

/// `POST /api/comments/mod/grant` (Bootstrap Grant Authority ONLY)
pub fn handle_mod_grant_moderator(body: &[u8], auth_header: Option<&str>) -> (u16, Value) {
    let Ok(val) = serde_json::from_slice::<Value>(body) else {
        return (400, json!({ "error": "invalid JSON body" }));
    };
    let chain_id = val.get("chain_id").and_then(|v| v.as_u64()).unwrap_or(4314);
    if let Err(e) = validate_chain(chain_id) {
        return (400, json!({ "error": e }));
    }
    let ctx = match require_bootstrap_authority(auth_header, chain_id) {
        Ok(c) => c,
        Err(e) => return e,
    };
    let target_author_id = match resolve_target_author_id(&val, chain_id) {
        Ok(id) => id,
        Err(e) => return e,
    };
    if target_author_id == ctx.author_id
        || is_bootstrap_authority_author_id(chain_id, &target_author_id)
    {
        return (
            400,
            json!({ "error": "Bootstrap Grant Authority already has root moderation privileges" }),
        );
    }
    if is_user_blocked(chain_id, &target_author_id).is_some() {
        return (
            400,
            json!({ "error": "unblock this user before granting moderator privileges" }),
        );
    }
    let scope = db_scope(chain_id);
    let note = sanitize_reason(val.get("note").and_then(|v| v.as_str()));
    let granted_at_ms = now_ms();
    let item = db::Item {
        pk: format!("MODERATORS#{scope}"),
        sk: Some(format!("U#{target_author_id}")),
        attributes_json: json!({
            "chain_id": chain_id,
            "db_scope": scope,
            "author_id": target_author_id,
            "note": note,
            "granted_by": ctx.author_id,
            "granted_at_ms": granted_at_ms,
        })
        .to_string(),
    };
    if db::put_item(TABLE_COMMENTS, &item).is_err() {
        return (500, json!({ "error": "failed to grant moderator privileges" }));
    }
    (
        200,
        json!({
            "ok": true,
            "chain_id": chain_id,
            "author_id": target_author_id,
            "is_moderator": true,
            "note": note,
            "granted_at_ms": granted_at_ms,
        }),
    )
}

/// `POST /api/comments/mod/revoke` (Bootstrap Grant Authority ONLY)
pub fn handle_mod_revoke_moderator(body: &[u8], auth_header: Option<&str>) -> (u16, Value) {
    let Ok(val) = serde_json::from_slice::<Value>(body) else {
        return (400, json!({ "error": "invalid JSON body" }));
    };
    let chain_id = val.get("chain_id").and_then(|v| v.as_u64()).unwrap_or(4314);
    if let Err(e) = validate_chain(chain_id) {
        return (400, json!({ "error": e }));
    }
    let ctx = match require_bootstrap_authority(auth_header, chain_id) {
        Ok(c) => c,
        Err(e) => return e,
    };
    let Some(target_author_id) = val
        .get("author_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| validate_author_id(s))
    else {
        return (400, json!({ "error": "missing or invalid `author_id` (`usr_...`)" }));
    };
    if target_author_id == ctx.author_id {
        return (400, json!({ "error": "cannot revoke root Bootstrap Grant Authority" }));
    }
    let scope = db_scope(chain_id);
    let key = db::KeyValue {
        pk: format!("MODERATORS#{scope}"),
        sk: Some(format!("U#{target_author_id}")),
    };
    if db::delete_item(TABLE_COMMENTS, &key).is_err() {
        return (500, json!({ "error": "failed to revoke moderator privileges" }));
    }
    invalidate_onchain_mod_cache(chain_id, target_author_id);
    (
        200,
        json!({
            "ok": true,
            "chain_id": chain_id,
            "author_id": target_author_id,
            "is_moderator": false,
        }),
    )
}

/// `GET /api/comments/mod/moderators?chain=4314` (Bootstrap Grant Authority ONLY)
pub fn handle_mod_list_moderators(chain_id: u64, auth_header: Option<&str>) -> (u16, Value) {
    if let Err(e) = validate_chain(chain_id) {
        return (400, json!({ "error": e }));
    }
    if let Err(e) = require_bootstrap_authority(auth_header, chain_id) {
        return e;
    }
    let scope = db_scope(chain_id);
    let pk = format!("MODERATORS#{scope}");
    let mut mods = Vec::new();
    if let Ok(items) = query_all_pages(&pk, Some("U#"), true, 2000) {
        for item in items {
            if let Ok(v) = serde_json::from_str::<Value>(&item.attributes_json) {
                mods.push(v);
            }
        }
    }
    mods.sort_by(|a, b| {
        b["granted_at_ms"]
            .as_u64()
            .unwrap_or(0)
            .cmp(&a["granted_at_ms"].as_u64().unwrap_or(0))
    });
    (
        200,
        json!({
            "chain_id": chain_id,
            "moderator_count": mods.len(),
            "moderators": mods,
        }),
    )
}

/// `POST /api/comments/report` (open to ANY visitor or wallet user; rate-limited & deduplicated)
/// Reports a comment (`proposal_id` + `comment_id`) or a proposal (`proposal_id`) for
/// `phishing`, `spam`, `offensive`, `scam`, or `other`.
/// When reporting a comment, all comments by that reported user are temporarily hidden from
/// the reporter's view until a moderator actions/resolves the report.
pub fn handle_submit_report(
    body: &[u8],
    auth_header: Option<&str>,
    client_ip: &str,
    reporter_hint: Option<&str>,
) -> (u16, Value) {
    let signed_in_id = resolve_session_author_id(auth_header);
    // Always rate-limit anonymous callers by IP hash (never trust client-supplied header for rate limiting)
    let ip_anon_id = match anonymous_reporter_id(client_ip) {
        Ok(id) => id,
        Err(e) => return (503, json!({ "error": e })),
    };
    let rate_key = signed_in_id.clone().unwrap_or_else(|| ip_anon_id.clone());
    if let Err((code, msg)) = check_rate_limit(&rate_key, "rpt", REPORTS_PER_WINDOW) {
        return (code, json!({ "error": msg }));
    }
    // For personal temporary hiding, prefer signed-in `usr_...`, then anonymous browser ID, then IP hash
    let browser_id = match reporter_hint {
        Some(h) => match anonymous_browser_reporter_id(h) {
            Ok(opt) => opt,
            Err(e) => return (503, json!({ "error": e })),
        },
        None => None,
    };
    let reporter_mute_key = signed_in_id
        .clone()
        .or(browser_id)
        .unwrap_or(ip_anon_id);
    let reporter_id = reporter_mute_key.clone();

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
    let category = match normalize_report_category(val.get("category").and_then(|v| v.as_str())) {
        Ok(c) => c,
        Err(e) => return (400, json!({ "error": e })),
    };
    let details = sanitize_report_details(val.get("details").and_then(|v| v.as_str()));

    let comment_id_opt = val
        .get("comment_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let scope = db_scope(chain_id);
    let (target_type, target_key, target_author_id, target_excerpt) =
        if let Some(cid) = comment_id_opt {
            if !validate_comment_id(cid) {
                return (400, json!({ "error": "invalid comment_id" }));
            }
            let pepper = get_or_init_pepper().ok();
            let mut found_author: Option<String> = None;
            let mut found_excerpt = String::new();
            let by_id_key = db::KeyValue {
                pk: format!("COMMENT_BY_ID#{scope}#{proposal_id}#{cid}"),
                sk: None,
            };
            if let Ok(Some(item)) = db::get_item(TABLE_COMMENTS, &by_id_key, true) {
                if let Ok(v) = serde_json::from_str::<Value>(&item.attributes_json) {
                    found_author = resolve_item_author_id(&v, pepper.as_ref());
                    found_excerpt = v
                        .get("body")
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .chars()
                        .take(160)
                        .collect();
                }
            }
            if found_author.is_none() {
                let cmts_pk = format!("COMMENTS#{scope}#{proposal_id}");
                if let Ok(items) = query_all_pages(&cmts_pk, Some("C#"), true, 10_000) {
                    for item in items {
                        if let Ok(v) = serde_json::from_str::<Value>(&item.attributes_json) {
                            if v.get("id").and_then(|x| x.as_str()) == Some(cid) {
                                found_author = resolve_item_author_id(&v, pepper.as_ref());
                                found_excerpt = v
                                    .get("body")
                                    .and_then(|x| x.as_str())
                                    .unwrap_or("")
                                    .chars()
                                    .take(160)
                                    .collect();
                                break;
                            }
                        }
                    }
                }
            }
            if found_author.is_none() {
                return (404, json!({ "error": "comment not found" }));
            }
            if signed_in_id.is_some() && found_author == signed_in_id {
                return (400, json!({ "error": "cannot report your own comment" }));
            }
            ("comment", format!("C#{proposal_id}#{cid}"), found_author, found_excerpt)
        } else {
            let onchain_cnt = onchain_proposal_count(chain_id);
            if onchain_cnt > 0 && proposal_id > onchain_cnt {
                return (404, json!({ "error": "proposal not found" }));
            }
            ("proposal", format!("P#{proposal_id}"), None, format!("Proposal #{proposal_id}"))
        };

    // Deduplicate: prevent the same reporter from flooding duplicate reports on the same item
    let dedupe_key = db::KeyValue {
        pk: format!("REPORT_DEDUPE#{scope}#{target_key}#{reporter_id}"),
        sk: None,
    };
    if matches!(db::get_item(TABLE_COMMENTS, &dedupe_key, true), Ok(Some(_))) {
        return (
            200,
            json!({
                "ok": true,
                "duplicate": true,
                "muted_author_id": target_author_id,
                "message": "You have already reported this item. Moderators have received your report.",
            }),
        );
    }

    let rpt_hex = match random_hex(8) {
        Ok(h) => h,
        Err(e) => return (500, json!({ "error": e })),
    };
    let report_id = format!("rpt_{rpt_hex}");
    let ts = now_ms();
    let sk = format!("REP#{ts:013}#{report_id}");

    let report_obj = json!({
        "id": report_id,
        "chain_id": chain_id,
        "db_scope": scope,
        "proposal_uid": format!("{scope}#{proposal_id}"),
        "target_type": target_type,
        "proposal_id": proposal_id,
        "comment_id": comment_id_opt,
        "target_author_id": target_author_id,
        "target_excerpt": target_excerpt,
        "category": category,
        "details": details,
        "reporter_id": reporter_id,
        "reporter_mute_key": reporter_mute_key,
        "status": "open",
        "created_at_ms": ts,
    });

    let mut index_obj = report_obj.clone();
    index_obj["report_sk"] = json!(sk);

    // `[DAO-011]` Write into dedicated `REPORTS_OPEN#{scope}` partition + O(1) `REPORT_BY_ID#` index
    // atomically so historical resolved reports can never starve the open moderation queue.
    let ops = vec![
        db::TransactItem {
            table: TABLE_COMMENTS.to_string(),
            op: db::WriteOp::Put(db::Item {
                pk: format!("REPORTS_OPEN#{scope}"),
                sk: Some(sk),
                attributes_json: report_obj.to_string(),
            }),
        },
        db::TransactItem {
            table: TABLE_COMMENTS.to_string(),
            op: db::WriteOp::Put(db::Item {
                pk: format!("REPORT_BY_ID#{scope}#{report_id}"),
                sk: None,
                attributes_json: index_obj.to_string(),
            }),
        },
    ];
    if db::transact_write(&ops).is_err() {
        return (500, json!({ "error": "failed to store report" }));
    }
    // Temporarily hide all comments by the reported author from this reporter's view until actioned
    if let Some(ref target_aid) = target_author_id {
        let _ = db::put_item(
            TABLE_COMMENTS,
            &db::Item {
                pk: format!("REPORTER_MUTES#{scope}#{reporter_mute_key}"),
                sk: Some(format!("M#{report_id}")),
                attributes_json: json!({
                    "report_id": report_id,
                    "target_author_id": target_aid,
                    "proposal_id": proposal_id,
                    "comment_id": comment_id_opt,
                    "created_at_ms": ts,
                })
                .to_string(),
            },
        );
    }
    let _ = db::put_item(
        TABLE_COMMENTS,
        &db::Item {
            pk: dedupe_key.pk,
            sk: None,
            attributes_json: json!({ "report_id": report_id, "created_at_ms": ts }).to_string(),
        },
    );

    (
        201,
        json!({
            "ok": true,
            "report_id": report_id,
            "target_type": target_type,
            "proposal_id": proposal_id,
            "comment_id": comment_id_opt,
            "muted_author_id": target_author_id,
            "category": category,
            "status": "open",
        }),
    )
}

/// `GET /api/comments/mod/reports?chain=4314&status=open` (Bootstrap Grant Authority or Moderator)
pub fn handle_mod_list_reports(
    chain_id: u64,
    status_filter: &str,
    auth_header: Option<&str>,
) -> (u16, Value) {
    if let Err(e) = validate_chain(chain_id) {
        return (400, json!({ "error": e }));
    }
    if let Err(e) = require_moderator_or_authority(auth_header, chain_id) {
        return e;
    }
    let filter = match status_filter.trim().to_ascii_lowercase().as_str() {
        "" | "open" => "open",
        "all" => "all",
        "dismissed" => "dismissed",
        "actioned" => "actioned",
        _ => return (400, json!({ "error": "status must be open, dismissed, actioned, or all" })),
    };
    let scope = db_scope(chain_id);
    // `[DAO-011]` Read dedicated open/closed partitions (paginated), merging any legacy `REPORTS#` items
    // without duplicates so historical closed reports can NEVER push open reports off the queue.
    let mut partitions: Vec<String> = Vec::new();
    match filter {
        "open" => {
            partitions.push(format!("REPORTS_OPEN#{scope}"));
            partitions.push(format!("REPORTS#{scope}"));
        }
        "dismissed" | "actioned" => {
            partitions.push(format!("REPORTS_CLOSED#{scope}"));
            partitions.push(format!("REPORTS#{scope}"));
        }
        _ => {
            partitions.push(format!("REPORTS_OPEN#{scope}"));
            partitions.push(format!("REPORTS_CLOSED#{scope}"));
            partitions.push(format!("REPORTS#{scope}"));
        }
    }
    let mut seen_ids: HashSet<String> = HashSet::new();
    let mut reports = Vec::new();
    for pk in partitions {
        if let Ok(items) = query_all_pages(&pk, Some("REP#"), true, 10_000) {
            for item in items {
                if let Ok(mut v) = serde_json::from_str::<Value>(&item.attributes_json) {
                    let st = v.get("status").and_then(|x| x.as_str()).unwrap_or("open");
                    if filter != "all" && st != filter {
                        continue;
                    }
                    let rid = v
                        .get("id")
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_string();
                    if rid.is_empty() || !seen_ids.insert(rid) {
                        continue;
                    }
                    if let Some(obj) = v.as_object_mut() {
                        obj.remove("report_sk");
                    }
                    reports.push(v);
                }
            }
        }
    }
    reports.sort_by(|a, b| {
        b["created_at_ms"]
            .as_u64()
            .unwrap_or(0)
            .cmp(&a["created_at_ms"].as_u64().unwrap_or(0))
    });
    (
        200,
        json!({
            "chain_id": chain_id,
            "status_filter": filter,
            "report_count": reports.len(),
            "reports": reports,
        }),
    )
}

/// `POST /api/comments/mod/reports/resolve` (Bootstrap Grant Authority or Moderator)
/// Supports `action`: `"dismiss"` (default), `"actioned"`, `"delete_comment"` (deletes just the
/// reported comment + its likes), or `"block_and_purge"` (blocks the reported comment author and
/// bulk-deletes all their comments, likes, and proposal reactions).
pub fn handle_mod_resolve_report(body: &[u8], auth_header: Option<&str>) -> (u16, Value) {
    let Ok(val) = serde_json::from_slice::<Value>(body) else {
        return (400, json!({ "error": "invalid JSON body" }));
    };
    let chain_id = val.get("chain_id").and_then(|v| v.as_u64()).unwrap_or(4314);
    if let Err(e) = validate_chain(chain_id) {
        return (400, json!({ "error": e }));
    }
    let ctx = match require_moderator_or_authority(auth_header, chain_id) {
        Ok(c) => c,
        Err(e) => return e,
    };
    let Some(report_id) = val
        .get("report_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| validate_report_id(s))
    else {
        return (400, json!({ "error": "missing or invalid `report_id` (`rpt_...`)" }));
    };
    let raw_action = val
        .get("action")
        .or_else(|| val.get("status"))
        .and_then(|v| v.as_str())
        .unwrap_or("dismiss")
        .trim()
        .to_ascii_lowercase();
    let action = match raw_action.as_str() {
        "dismiss" | "dismissed" => "dismiss",
        "actioned" => "actioned",
        "delete_comment" => "delete_comment",
        "block_and_purge" => "block_and_purge",
        _ => {
            return (
                400,
                json!({ "error": "`action` must be 'dismiss', 'actioned', 'delete_comment', or 'block_and_purge'" }),
            );
        }
    };

    let scope = db_scope(chain_id);
    let open_pk = format!("REPORTS_OPEN#{scope}");
    let closed_pk = format!("REPORTS_CLOSED#{scope}");
    let legacy_pk = format!("REPORTS#{scope}");
    let by_id_pk = format!("REPORT_BY_ID#{scope}#{report_id}");

    // `[DAO-011]` O(1) direct lookup via REPORT_BY_ID#, with graceful fallback for legacy reports.
    let mut found: Option<(Value, String, bool)> = None;
    if let Ok(Some(idx_item)) = db::get_item(
        TABLE_COMMENTS,
        &db::KeyValue {
            pk: by_id_pk.clone(),
            sk: None,
        },
        true,
    ) {
        if let Ok(mut v) = serde_json::from_str::<Value>(&idx_item.attributes_json) {
            if let Some(sk) = v
                .get("report_sk")
                .and_then(|x| x.as_str())
                .map(|s| s.to_string())
            {
                if let Some(obj) = v.as_object_mut() {
                    obj.remove("report_sk");
                }
                found = Some((v, sk, true));
            }
        }
    }
    if found.is_none() {
        if let Ok(items) = query_all_pages(&legacy_pk, Some("REP#"), true, 10_000) {
            for item in items {
                if let Ok(v) = serde_json::from_str::<Value>(&item.attributes_json) {
                    if v.get("id").and_then(|x| x.as_str()) == Some(report_id) {
                        if let Some(sk) = item.sk {
                            found = Some((v, sk, false));
                            break;
                        }
                    }
                }
            }
        }
    }

    let Some((mut v, sk, is_partitioned)) = found else {
        return (404, json!({ "error": "report not found" }));
    };

    let mut action_result = json!(null);
    if action == "delete_comment" {
        let pid = v.get("proposal_id").and_then(|x| x.as_u64()).unwrap_or(0);
        let Some(cid) = v.get("comment_id").and_then(|x| x.as_str()) else {
            return (400, json!({ "error": "delete_comment only applies to comment reports" }));
        };
        let target_aid = v
            .get("target_author_id")
            .and_then(|x| x.as_str())
            .unwrap_or("");
        if !target_aid.is_empty() && !ctx.is_bootstrap_authority_on(chain_id) {
            if is_bootstrap_authority_author_id(chain_id, target_aid) {
                return (
                    403,
                    json!({ "error": "moderators cannot delete comments by the Bootstrap Grant Authority" }),
                );
            }
            if is_appointed_moderator(chain_id, target_aid) && target_aid != ctx.author_id {
                return (
                    403,
                    json!({ "error": "moderators cannot delete comments by other moderators" }),
                );
            }
        }
        let pepper = get_or_init_pepper().ok();
        let cmts_pk = format!("COMMENTS#{scope}#{pid}");
        let mut deleted = false;
        let c_by_id = db::KeyValue {
            pk: format!("COMMENT_BY_ID#{scope}#{pid}#{cid}"),
            sk: None,
        };
        let mut target_csk: Option<String> = None;
        if let Ok(Some(idx_item)) = db::get_item(TABLE_COMMENTS, &c_by_id, true) {
            if let Ok(cv) = serde_json::from_str::<Value>(&idx_item.attributes_json) {
                if let Some(caid) = resolve_item_author_id(&cv, pepper.as_ref()) {
                    if !ctx.is_bootstrap_authority_on(chain_id) {
                        if is_bootstrap_authority_author_id(chain_id, &caid) {
                            return (
                                403,
                                json!({ "error": "moderators cannot delete comments by the Bootstrap Grant Authority" }),
                            );
                        }
                        if is_appointed_moderator(chain_id, &caid) && caid != ctx.author_id {
                            return (
                                403,
                                json!({ "error": "moderators cannot delete comments by other moderators" }),
                            );
                        }
                    }
                }
                target_csk = cv
                    .get("comment_sk")
                    .and_then(|x| x.as_str())
                    .map(|s| s.to_string());
            }
        }
        if target_csk.is_none() {
            if let Ok(items) = query_all_pages(&cmts_pk, Some("C#"), true, 10_000) {
                for citem in items {
                    if let Ok(cv) = serde_json::from_str::<Value>(&citem.attributes_json) {
                        if cv.get("id").and_then(|x| x.as_str()) == Some(cid) {
                            if let Some(caid) = resolve_item_author_id(&cv, pepper.as_ref()) {
                                if !ctx.is_bootstrap_authority_on(chain_id) {
                                    if is_bootstrap_authority_author_id(chain_id, &caid) {
                                        return (
                                            403,
                                            json!({ "error": "moderators cannot delete comments by the Bootstrap Grant Authority" }),
                                        );
                                    }
                                    if is_appointed_moderator(chain_id, &caid)
                                        && caid != ctx.author_id
                                    {
                                        return (
                                            403,
                                            json!({ "error": "moderators cannot delete comments by other moderators" }),
                                        );
                                    }
                                }
                            }
                            target_csk = citem.sk;
                            break;
                        }
                    }
                }
            }
        }
        if let Some(csk) = target_csk {
            let del_ops = vec![
                db::TransactItem {
                    table: TABLE_COMMENTS.to_string(),
                    op: db::WriteOp::Delete(db::KeyValue {
                        pk: cmts_pk.clone(),
                        sk: Some(csk),
                    }),
                },
                db::TransactItem {
                    table: TABLE_COMMENTS.to_string(),
                    op: db::WriteOp::Delete(c_by_id),
                },
            ];
            if db::transact_write(&del_ops).is_ok() {
                deleted = true;
            }
        }
        // Clean up likes on the deleted comment (paginated)
        let likes_pk = format!("LIKES#{scope}#{pid}");
        let like_prefix = format!("L#{cid}#");
        if let Ok(items) = query_all_pages(&likes_pk, Some(&like_prefix), true, 25_000) {
            for litem in items {
                if let Some(lsk) = litem.sk {
                    let _ = db::delete_item(
                        TABLE_COMMENTS,
                        &db::KeyValue {
                            pk: likes_pk.clone(),
                            sk: Some(lsk),
                        },
                    );
                }
            }
        }
        action_result = json!({ "deleted_comment_id": cid, "deleted": deleted });
    } else if action == "block_and_purge" {
        let Some(target_aid) = v
            .get("target_author_id")
            .and_then(|x| x.as_str())
            .filter(|s| validate_author_id(s))
        else {
            return (
                400,
                json!({ "error": "block_and_purge requires a comment report with a target_author_id" }),
            );
        };
        let reason_str = val
            .get("reason")
            .and_then(|x| x.as_str())
            .map(|s| s.to_string())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                format!(
                    "Reported as {}",
                    v.get("category").and_then(|x| x.as_str()).unwrap_or("abuse")
                )
            });
        let block_body = serde_json::to_vec(&json!({
            "chain_id": chain_id,
            "author_id": target_aid,
            "reason": reason_str,
            "purge_existing": true,
        }))
        .unwrap_or_default();
        let (bst, bval) = handle_mod_block_user(&block_body, auth_header);
        if !(200..300).contains(&bst) {
            return (bst, bval);
        }
        return (
            200,
            json!({
                "ok": true,
                "report_id": report_id,
                "action": "block_and_purge",
                "status": "actioned",
                "block_result": bval,
            }),
        );
    }

    // Lift temporary per-reporter hide now that the report has been actioned/dismissed
    clear_reporter_mute(chain_id, &v, report_id);

    let next_status = if action == "dismiss" { "dismissed" } else { "actioned" };
    let ts = now_ms();
    if let Some(obj) = v.as_object_mut() {
        obj.insert("status".to_string(), json!(next_status));
        obj.insert("resolution_action".to_string(), json!(action));
        obj.insert("resolved_by".to_string(), json!(ctx.author_id));
        obj.insert("resolved_at_ms".to_string(), json!(ts));
    }

    if is_partitioned {
        let mut idx_doc = v.clone();
        idx_doc["report_sk"] = json!(sk);
        let ops = vec![
            db::TransactItem {
                table: TABLE_COMMENTS.to_string(),
                op: db::WriteOp::Delete(db::KeyValue {
                    pk: open_pk,
                    sk: Some(sk.clone()),
                }),
            },
            db::TransactItem {
                table: TABLE_COMMENTS.to_string(),
                op: db::WriteOp::Put(db::Item {
                    pk: closed_pk,
                    sk: Some(sk),
                    attributes_json: v.to_string(),
                }),
            },
            db::TransactItem {
                table: TABLE_COMMENTS.to_string(),
                op: db::WriteOp::Put(db::Item {
                    pk: by_id_pk,
                    sk: None,
                    attributes_json: idx_doc.to_string(),
                }),
            },
        ];
        if db::transact_write(&ops).is_err() {
            return (500, json!({ "error": "failed to move resolved report" }));
        }
    } else if db::put_item(
        TABLE_COMMENTS,
        &db::Item {
            pk: legacy_pk,
            sk: Some(sk),
            attributes_json: v.to_string(),
        },
    )
    .is_err()
    {
        return (500, json!({ "error": "failed to update report" }));
    }

    (
        200,
        json!({
            "ok": true,
            "report_id": report_id,
            "action": action,
            "status": next_status,
            "action_result": action_result,
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dao007_mcp_scopes_default_to_least_privilege_without_moderation() {
        let def = normalize_mcp_scopes(None).unwrap();
        assert_eq!(def, vec!["comments:write", "reactions:write"]);
        assert!(!def.iter().any(|s| s == "moderation:write"));

        let empty = normalize_mcp_scopes(Some(&json!([]))).unwrap();
        assert_eq!(empty, vec!["comments:write", "reactions:write"]);

        let explicit = normalize_mcp_scopes(Some(&json!(["comments:write", "moderation:write"]))).unwrap();
        assert_eq!(explicit, vec!["comments:write", "moderation:write"]);

        assert!(normalize_mcp_scopes(Some(&json!(["admin:all"]))).is_err());
        assert!(normalize_mcp_scopes(Some(&json!("comments:write"))).is_err());
    }

    #[test]
    fn dao007_challenge_messages_are_distinct_and_flow_bound() {
        let web_msg = format_challenge_message(
            "web",
            None,
            None,
            &["comments:write".into(), "reactions:write".into(), "moderation:write".into()],
            "0123456789abcdef0123456789abcdef",
            1700000000000,
        );
        let mcp_msg = format_challenge_message(
            "mcp",
            Some("gma_aabbccddeeff001122334455"),
            Some("Claude Code"),
            &["comments:write".into(), "reactions:write".into()],
            "0123456789abcdef0123456789abcdef",
            1700000000000,
        );
        assert!(web_msg.contains("Flow: web-signin"));
        assert!(!web_msg.contains("Auth-ID:"));
        assert!(mcp_msg.contains("Flow: mcp-agent-authorization"));
        assert!(mcp_msg.contains("Auth-ID: gma_aabbccddeeff001122334455"));
        assert!(mcp_msg.contains("Agent: Claude Code"));
        assert!(mcp_msg.contains("Scopes: comments:write, reactions:write"));
        assert!(!mcp_msg.contains("moderation:write"));
    }

    #[test]
    fn dao007_session_context_enforces_moderation_scope_even_with_authority_tag() {
        let mut tags = HashMap::new();
        tags.insert("4314".to_string(), "aa".repeat(32));
        let mcp_ctx = SessionContext {
            author_id: "usr_0123456789abcdef".to_string(),
            default_handle: "agent".to_string(),
            authority_tags: tags,
            dao_tags: HashMap::new(),
            scopes: vec!["comments:write".into(), "reactions:write".into()],
            flow: "mcp".to_string(),
        };
        assert!(mcp_ctx.has_scope(SCOPE_COMMENTS_WRITE));
        assert!(mcp_ctx.has_scope(SCOPE_REACTIONS_WRITE));
        assert!(!mcp_ctx.has_scope(SCOPE_MODERATION_WRITE));
        // Even if authority_tags were present, missing `moderation:write` MUST deny authority/mod!
        assert!(!mcp_ctx.is_bootstrap_authority_on(4314));
        assert!(!mcp_ctx.is_moderator_on(4314));
    }

    #[test]
    fn dao015_parse_pepper_doc_rejects_corrupt_records_instead_of_overwriting() {
        let valid_hex = "ab".repeat(32);
        let valid_doc = json!({ "pepper_hex": valid_hex }).to_string();
        assert_eq!(parse_pepper_doc(&valid_doc).unwrap(), [0xabu8; 32]);
        assert!(parse_pepper_doc("not json").is_err());
        assert!(parse_pepper_doc("{}").is_err());
        assert!(parse_pepper_doc(&json!({ "pepper_hex": "deadbeef" }).to_string()).is_err());
    }

    #[test]
    fn dao004_sunset_expiry_and_delete_hierarchy_enforced() {
        let ga_raw = [0x11u8; 32];
        let dao_4314 = sponsor::decode_fort_address(sponsor::DEFAULT_DAO_CONTRACT_4314).unwrap();
        let ga = tag40::derive_tag40(ga_raw, 4314, &dao_4314);
        let bm_on = [1u8];
        let sunset_ms = 2_000_000u64;
        assert_eq!(
            bootstrap_state_is_live(&bm_on, &sunset_ms.to_le_bytes(), &ga, 1_999_999),
            Some(ga_raw)
        );
        // Truncated 32-byte legacy response MUST fail closed under v0.9.4 tag40 ABI.
        assert_eq!(
            bootstrap_state_is_live(&bm_on, &sunset_ms.to_le_bytes(), &ga_raw, 1_999_999),
            None
        );
        // Once now_ms >= bootstrapSunsetMs, live bootstrap authority expires immediately
        // even before enablePermissionlessDaoMode() flips bootstrapMode() to false.
        assert_eq!(
            bootstrap_state_is_live(&bm_on, &sunset_ms.to_le_bytes(), &ga, 2_000_000),
            None
        );
        assert_eq!(
            bootstrap_state_is_live(&bm_on, &sunset_ms.to_le_bytes(), &ga, 2_500_000),
            None
        );
        assert_eq!(
            bootstrap_state_is_live(&[0u8], &sunset_ms.to_le_bytes(), &ga, 1_000_000),
            None
        );

        let err_root = authorize_comment_delete_with(
            "usr_mod",
            Some("usr_root"),
            true,
            true,
            false,
            |aid| aid == "usr_root",
            |aid| aid == "usr_mod" || aid == "usr_peer_mod",
        )
        .unwrap_err();
        assert_eq!(err_root.0, 403);

        let err_peer = authorize_comment_delete_with(
            "usr_mod",
            Some("usr_peer_mod"),
            true,
            true,
            false,
            |_| false,
            |aid| aid == "usr_mod" || aid == "usr_peer_mod",
        )
        .unwrap_err();
        assert_eq!(err_peer.0, 403);

        assert!(authorize_comment_delete_with(
            "usr_mod",
            Some("usr_regular"),
            true,
            true,
            false,
            |_| false,
            |aid| aid == "usr_mod",
        )
        .is_ok());

        assert!(authorize_comment_delete_with(
            "usr_root",
            Some("usr_peer_mod"),
            true,
            true,
            true,
            |_| false,
            |aid| aid == "usr_peer_mod",
        )
        .is_ok());
    }

    #[test]
    fn dao006_concurrent_challenge_pickup_and_rate_limit_linearizable() {
        use std::collections::HashMap;
        use std::sync::{Arc, Barrier, Mutex};

        let store: Arc<Mutex<HashMap<String, Vec<String>>>> = Arc::new(Mutex::new(HashMap::new()));
        let threads = 12usize;
        let barrier = Arc::new(Barrier::new(threads));
        let mut handles = Vec::with_capacity(threads);
        for t in 0..threads {
            let st = Arc::clone(&store);
            let bar = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                bar.wait();
                claim_single_winner_linearizable_with(
                    "CHALLENGE_CLAIM#deadbeef",
                    &format!("C#worker_{t:02}"),
                    "{}",
                    |pk, sk, _attrs| {
                        let mut g = st.lock().unwrap();
                        g.entry(pk.to_string()).or_default().push(sk.to_string());
                        Ok(())
                    },
                    |pk| {
                        let g = st.lock().unwrap();
                        Ok(g.get(pk).cloned().unwrap_or_default())
                    },
                )
            }));
        }
        let mut wins = 0usize;
        for h in handles {
            if h.join().unwrap().is_ok() {
                wins += 1;
            }
        }
        assert!(wins <= 1, "DAO-006: concurrent claim must admit at most 1 winner, got {wins}");

        // Sequential non-contended single claim must succeed cleanly, and 2nd replay must fail 409.
        let seq_store: Arc<Mutex<HashMap<String, Vec<String>>>> = Arc::new(Mutex::new(HashMap::new()));
        assert!(claim_single_winner_linearizable_with(
            "MCP_PICKUP#gma_1",
            "P#first",
            "{}",
            |pk, sk, _| {
                seq_store.lock().unwrap().entry(pk.into()).or_default().push(sk.into());
                Ok(())
            },
            |pk| Ok(seq_store.lock().unwrap().get(pk).cloned().unwrap_or_default()),
        )
        .is_ok());
        assert_eq!(
            claim_single_winner_linearizable_with(
                "MCP_PICKUP#gma_1",
                "P#second",
                "{}",
                |pk, sk, _| {
                    seq_store.lock().unwrap().entry(pk.into()).or_default().push(sk.into());
                    Ok(())
                },
                |pk| Ok(seq_store.lock().unwrap().get(pk).cloned().unwrap_or_default()),
            )
            .unwrap_err()
            .0,
            409
        );
    }

    #[test]
    fn dao005_poll_mcp_wallet_auth_requires_matching_poll_secret() {
        let auth_id = "gma_0123456789abcdef01234567";
        let secret = format!("gps_{}", "a1".repeat(32));
        let wrong_secret = format!("gps_{}", "b2".repeat(32));
        let secret_hash = hex::encode(sha3_256(secret.as_bytes()));
        let approved_doc = json!({
            "auth_id": auth_id,
            "poll_secret_hash": secret_hash,
            "agent_name": "Test Agent",
            "status": "approved",
            "scopes": ["comments:write", "reactions:write"],
            "session_token": "gc_0123456789abcdef0123456789abcdef0123456789abcdef",
            "author_id": "usr_0123456789abcdef",
            "default_handle": "alice",
            "session_expires_at_ms": 9_000_000_000u64,
            "expires_at_ms": 2_000_000u64,
        })
        .to_string();

        // 1. Missing poll_secret MUST fail closed with 401 and NEVER claim or delete staging record.
        let mut deleted = false;
        let mut claimed = false;
        let err_missing = poll_mcp_wallet_auth_with(
            auth_id,
            "",
            1_000_000,
            |_| Some(approved_doc.clone()),
            |_| deleted = true,
            |_| {
                claimed = true;
                Ok(())
            },
        )
        .unwrap_err();
        assert_eq!(err_missing.0, 401);
        assert!(!deleted && !claimed);

        // 2. Wrong poll_secret MUST fail closed with 401 and NEVER claim or delete staging record.
        let err_wrong = poll_mcp_wallet_auth_with(
            auth_id,
            &wrong_secret,
            1_000_000,
            |_| Some(approved_doc.clone()),
            |_| deleted = true,
            |_| {
                claimed = true;
                Ok(())
            },
        )
        .unwrap_err();
        assert_eq!(err_wrong.0, 401);
        assert!(!deleted && !claimed);

        // 3. Malformed poll_secret (e.g. passing the auth_id as poll_secret) MUST fail closed 401.
        let err_malformed = poll_mcp_wallet_auth_with(
            auth_id,
            auth_id,
            1_000_000,
            |_| Some(approved_doc.clone()),
            |_| deleted = true,
            |_| {
                claimed = true;
                Ok(())
            },
        )
        .unwrap_err();
        assert_eq!(err_malformed.0, 401);
        assert!(!deleted && !claimed);

        // 4. Correct poll_secret succeeds, claims single pickup, and deletes staging record.
        let ok = poll_mcp_wallet_auth_with(
            auth_id,
            &secret,
            1_000_000,
            |_| Some(approved_doc.clone()),
            |_| deleted = true,
            |_| {
                claimed = true;
                Ok(())
            },
        )
        .expect("matching poll_secret must succeed");
        assert!(deleted && claimed);
        assert_eq!(
            ok.get("session_token").and_then(Value::as_str),
            Some("gc_0123456789abcdef0123456789abcdef0123456789abcdef")
        );
        // Pending authorize_url never includes poll_secret
        let pending_doc = json!({
            "auth_id": auth_id,
            "poll_secret_hash": secret_hash,
            "status": "pending",
            "expires_at_ms": 2_000_000u64,
        })
        .to_string();
        let pend = poll_mcp_wallet_auth_with(
            auth_id,
            &secret,
            1_000_000,
            |_| Some(pending_doc),
            |_| {},
            |_| Ok(()),
        )
        .expect("pending poll with matching secret");
        let auth_url = pend.get("authorize_url").and_then(Value::as_str).unwrap();
        assert!(!auth_url.contains("gps_"));
        assert!(!auth_url.contains(&secret));
    }

    #[test]
    fn dao006_onchain_mod_and_authority_cache_actively_invalidate_on_revocation_and_sunset() {
        let tag_hex = "ab".repeat(32);
        let mod_doc = json!({
            "author_id": "usr_mod_12345678",
            "dao_tag_hex": tag_hex,
            "updated_at_ms": 1_000_000u64,
        })
        .to_string();

        // 1. Live on-chain mod within TTL stays valid without unnecessary rewrite or delete.
        let mut deleted = false;
        let mut refreshed_ts: Option<u64> = None;
        assert!(evaluate_onchain_mod_cache_with(
            1_030_000,
            || Some(mod_doc.clone()),
            |_| true,
            || deleted = true,
            |_, ts| refreshed_ts = Some(ts),
        ));
        assert!(!deleted);
        assert!(refreshed_ts.is_none());

        // 2. Live on-chain mod past ROLE_CACHE_TTL_MS refreshes timestamp.
        assert!(evaluate_onchain_mod_cache_with(
            1_000_000 + ROLE_CACHE_TTL_MS,
            || Some(mod_doc.clone()),
            |_| true,
            || deleted = true,
            |_, ts| refreshed_ts = Some(ts),
        ));
        assert!(!deleted);
        assert_eq!(refreshed_ts, Some(1_000_000 + ROLE_CACHE_TTL_MS));

        // 3. Revoked on-chain moderator MUST immediately return false AND delete ONCHAIN_MOD# cache even within TTL!
        assert!(!evaluate_onchain_mod_cache_with(
            1_005_000,
            || Some(mod_doc.clone()),
            |_| false,
            || deleted = true,
            |_, _| panic!("must not refresh revoked mod"),
        ));
        assert!(deleted, "DAO-006: revoked on-chain moderator cache must be actively deleted");

        // 4. AUTHORITY_ID# cache MUST immediately delete on bootstrap sunset / rotation!
        let auth_doc = json!({
            "author_id": "usr_root_12345678",
            "authority_tag_hex": tag_hex,
            "updated_at_ms": 1_000_000u64,
        })
        .to_string();
        let mut auth_deleted = false;
        let mut auth_refreshed = false;
        assert!(evaluate_authority_cache_with(
            "usr_root_12345678",
            1_000_000 + ROLE_CACHE_TTL_MS + 1,
            || Some(auth_doc.clone()),
            |_| true,
            || auth_deleted = true,
            |_, _, _| auth_refreshed = true,
        ));
        assert!(!auth_deleted);
        assert!(auth_refreshed);

        // Once bootstrap sunset passes (check_live_authority returns false), cache is actively deleted!
        assert!(!evaluate_authority_cache_with(
            "usr_root_12345678",
            1_010_000,
            || Some(auth_doc),
            |_| false,
            || auth_deleted = true,
            |_, _, _| panic!("must not refresh sunset authority"),
        ));
        assert!(auth_deleted, "DAO-006: AUTHORITY_ID# cache must be actively deleted on sunset/rotation");
    }

    #[test]
    fn dao003_session_caller_tag_binding_enforces_exact_match() {
        let my_tag = [0x33u8; 32];
        let victim_tag = [0x44u8; 32];
        let mut dao_tags = HashMap::new();
        dao_tags.insert("4314:abc:fort1dao".to_string(), hex::encode(my_tag));
        let ctx = SessionContext {
            author_id: "usr_0123456789abcdef".to_string(),
            default_handle: "alice".to_string(),
            authority_tags: HashMap::new(),
            dao_tags,
            scopes: vec!["comments:write".into(), "reactions:write".into()],
            flow: "web".to_string(),
        };
        assert_eq!(
            verify_session_ctx_for_caller_tag(&ctx, "4314:abc:fort1dao", 4314, &my_tag).unwrap(),
            "usr_0123456789abcdef"
        );
        let err_victim =
            verify_session_ctx_for_caller_tag(&ctx, "4314:abc:fort1dao", 4314, &victim_tag)
                .unwrap_err();
        assert_eq!(err_victim.0, 403);
        let err_unbound =
            verify_session_ctx_for_caller_tag(&ctx, "4134:def:fort1main", 4134, &my_tag)
                .unwrap_err();
        assert_eq!(err_unbound.0, 403);
    }
}
