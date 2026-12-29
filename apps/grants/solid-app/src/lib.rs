//! Fortitude Grants (`grants.fortitude.grexie.com`) — Solid Hosted WASI Preview 2 HTTP Server.
//!
//! Stateless, non-custodial interface to the on-chain `FortitudeGrantsDAO` contract (FIP-116):
//! 1. Serves the pre-gzipped React/Tailwind SPA embedded at compile time from `../web/dist`
//! 2. Exposes `/api/config` with active Maranaia (`4314`) and Mainnet (`4134`) DAO contract
//!    addresses configured via Solid Hosted environment variables
//! 3. Proxies allowlisted read-only Fortitude RPC routes (`/rpc/*`, including `POST /rpc/call`)
//! 4. Holds zero private keys, zero viewing keys, and zero administrative authority over funds.
//!    All registration, grant proposals, reputation votes, and shielded claims are signed
//!    directly by users inside Honeypot (`https://honeypot.grexie.com`).

mod comments;
mod http_client;
mod mcp;
mod mldsa65_fast;
mod sponsor;

wit_bindgen::generate!({
    path: "wit/db.wit",
    world: "db-host",
});

pub(crate) use solid::db::store as db;

use serde_json::{json, Value};
use wasi::http::types::{
    Fields, IncomingRequest, Method, OutgoingBody, OutgoingResponse, ResponseOutparam,
};
use wasi::io::streams::StreamError;

pub const INDEX_HTML: &[u8] = include_bytes!("../../web/dist/index.html");
include!(concat!(env!("OUT_DIR"), "/embedded_dist.rs"));

const DEFAULT_RPC_4314: &str = "https://rpc.testnet-maranaia.fortitude.grexie.com";
const DEFAULT_RPC_4134: &str = "https://rpc.mainnet.fortitude.grexie.com";
const DEFAULT_HONEYPOT_RELAY: &str = "https://honeypot.grexie.com";
const MAX_REQ_BODY_BYTES: usize = 512 * 1024;
const MAX_MCP_BODY_BYTES: usize = 32 * 1024;

const DEFAULT_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; connect-src 'self' https://honeypot.grexie.com wss://honeypot.grexie.com https://rpc.testnet-maranaia.fortitude.grexie.com wss://rpc.testnet-maranaia.fortitude.grexie.com https://rpc.mainnet.fortitude.grexie.com wss://rpc.mainnet.fortitude.grexie.com; font-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

struct GrantsServer;

wasi::http::proxy::export!(GrantsServer);

impl wasi::exports::http::incoming_handler::Guest for GrantsServer {
    fn handle(request: IncomingRequest, response_out: ResponseOutparam) {
        let method = request.method();
        let raw_path = request.path_with_query().unwrap_or_else(|| "/".to_string());
        let (path, query) = match raw_path.split_once('?') {
            Some((p, q)) => (p, q),
            None => (raw_path.as_str(), ""),
        };

        let origin_hdr = request
            .headers()
            .get(&"origin".to_string())
            .first()
            .and_then(|v| std::str::from_utf8(v).ok())
            .map(|s| s.trim().to_string());
        let cors_origin = allowed_sponsor_cors_origin(origin_hdr.as_deref());

        if matches!(method, Method::Options) {
            if path.starts_with("/api/sponsor/") {
                send_bytes_with_cors(response_out, 204, "text/plain", "no-store", b"", false, cors_origin);
            } else if path == "/mcp" || path == "/skill/SKILL.md" || path == "/SKILL.md" {
                send_bytes_with_cors(response_out, 204, "text/plain", "no-store", b"", false, Some("*"));
            } else {
                send_bytes(response_out, 204, "text/plain", "no-store", b"", false);
            }
            return;
        }

        if path == "/skill/SKILL.md" || path == "/SKILL.md" || path == "/.well-known/skill.md" {
            send_bytes_with_cors(
                response_out,
                200,
                "text/markdown; charset=utf-8",
                "public, max-age=300",
                mcp::SKILL_MD.as_bytes(),
                matches!(method, Method::Head),
                Some("*"),
            );
            return;
        }

        if path == "/mcp" {
            if matches!(method, Method::Get) {
                send_json_with_cors(response_out, 200, "no-store", &mcp::mcp_info_json(), false, Some("*"));
                return;
            }
            if !matches!(method, Method::Post) {
                send_json_with_cors(
                    response_out,
                    405,
                    "no-store",
                    &json!({ "error": "use POST /mcp for JSON-RPC 2.0" }),
                    false,
                    Some("*"),
                );
                return;
            }
            let body = match read_incoming_body(&request, MAX_MCP_BODY_BYTES) {
                Ok(b) => b,
                Err(e) => {
                    send_json_with_cors(
                        response_out,
                        413,
                        "no-store",
                        &json!({ "jsonrpc": "2.0", "id": null, "error": { "code": -32000, "message": e } }),
                        false,
                        Some("*"),
                    );
                    return;
                }
            };
            let auth_hdr = request
                .headers()
                .get(&"authorization".to_string())
                .first()
                .and_then(|v| std::str::from_utf8(v).ok())
                .map(|s| s.trim().to_string());
            let client_ip = extract_client_ip(&request);
            let (st, resp_opt) = mcp::handle_jsonrpc(&body, auth_hdr.as_deref(), &client_ip);
            match resp_opt {
                Some(bytes) => send_bytes_with_cors(
                    response_out,
                    st,
                    "application/json; charset=utf-8",
                    "no-store",
                    &bytes,
                    false,
                    Some("*"),
                ),
                None => send_bytes_with_cors(
                    response_out,
                    st,
                    "application/json; charset=utf-8",
                    "no-store",
                    b"",
                    false,
                    Some("*"),
                ),
            }
            return;
        }

        if path == "/healthz" {
            let is_head = matches!(method, Method::Head);
            let c4314 = env_contract("FORT_GRANTS_CONTRACT_4314", "DAO_CONTRACT_4314");
            let c4134 = env_contract("FORT_GRANTS_CONTRACT_4134", "DAO_CONTRACT_4134");
            send_json(
                response_out,
                200,
                "no-store",
                &json!({
                    "ok": true,
                    "service": "fortitude-grants",
                    "domain": "grants.fortitude.grexie.com",
                    "version": "1.0.0",
                    "runtime": "solid-hosted-wasip2",
                    "contracts": {
                        "4314": c4314,
                        "4134": c4134,
                    }
                }),
                is_head,
            );
            return;
        }

        if path == "/api/config" {
            let is_head = matches!(method, Method::Head);
            if !matches!(method, Method::Get | Method::Head) {
                send_json(
                    response_out,
                    405,
                    "no-store",
                    &json!({ "error": "method not allowed" }),
                    false,
                );
                return;
            }
            let c4314 = env_contract("FORT_GRANTS_CONTRACT_4314", "DAO_CONTRACT_4314");
            let c4134 = env_contract("FORT_GRANTS_CONTRACT_4134", "DAO_CONTRACT_4134");
            let honeypot_relay = std::env::var("HONEYPOT_RELAY_URL")
                .ok()
                .map(|s| s.trim().trim_end_matches('/').to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| DEFAULT_HONEYPOT_RELAY.to_string());
            send_json(
                response_out,
                200,
                "no-store",
                &json!({
                    "domain": "grants.fortitude.grexie.com",
                    "dao_contract_4314": c4314,
                    "dao_contract_4134": c4134,
                    "honeypot_relay": honeypot_relay,
                    "rpc_proxy_path": "/rpc",
                }),
                is_head,
            );
            return;
        }

        if path == "/api/sponsor/status" {
            let is_head = matches!(method, Method::Head);
            if !matches!(method, Method::Get | Method::Head) {
                send_json_with_cors(
                    response_out,
                    405,
                    "no-store",
                    &json!({ "ok": false, "error": "method not allowed" }),
                    false,
                    cors_origin,
                );
                return;
            }
            let chain_id = resolve_chain_id(query);
            let (st, val) = sponsor::handle_sponsor_status(chain_id);
            send_json_with_cors(response_out, st, "no-store", &val, is_head, cors_origin);
            return;
        }

        if path == "/api/sponsor/sign" {
            if !matches!(method, Method::Post) {
                send_json_with_cors(
                    response_out,
                    405,
                    "no-store",
                    &json!({ "ok": false, "error": "method not allowed" }),
                    false,
                    cors_origin,
                );
                return;
            }
            let req_body = match read_incoming_body(&request, MAX_REQ_BODY_BYTES) {
                Ok(b) => b,
                Err(e) => {
                    send_json_with_cors(
                        response_out,
                        413,
                        "no-store",
                        &json!({ "ok": false, "error": e }),
                        false,
                        cors_origin,
                    );
                    return;
                }
            };
            let client_ip = extract_client_ip(&request);
            let (st, resp_bytes) = sponsor::handle_sponsor_sign_bytes(&req_body, &client_ip);
            send_bytes_with_cors(
                response_out,
                st,
                "application/json; charset=utf-8",
                "no-store",
                &resp_bytes,
                false,
                cors_origin,
            );
            return;
        }

        // Off-chain DynamoDB proposal discussion (comments, replies, likes) & community thumbs up/down
        if path.starts_with("/api/comments") || path == "/api/proposals/react" {
            let auth_hdr = request
                .headers()
                .get(&"authorization".to_string())
                .first()
                .and_then(|v| std::str::from_utf8(v).ok())
                .map(|s| s.trim().to_string());
            let reporter_hint = request
                .headers()
                .get(&"x-reporter-id".to_string())
                .first()
                .and_then(|v| std::str::from_utf8(v).ok())
                .map(|s| s.trim().to_string());
            let client_ip = extract_client_ip(&request);
            let (st, val) = match (method, path) {
                (Method::Post, "/api/comments/auth/challenge") => {
                    match read_incoming_body(&request, 16 * 1024) {
                        Ok(b) => comments::handle_auth_challenge(&b),
                        Err(e) => (413, json!({ "error": e })),
                    }
                }
                (Method::Post, "/api/comments/auth/verify") => {
                    match read_incoming_body(&request, 64 * 1024) {
                        Ok(b) => comments::handle_auth_verify(&b),
                        Err(e) => (413, json!({ "error": e })),
                    }
                }
                (Method::Get, "/api/comments/auth/me") => {
                    comments::handle_auth_me(auth_hdr.as_deref())
                }
                (Method::Post, "/api/comments/auth/logout") => {
                    comments::handle_auth_revoke(auth_hdr.as_deref())
                }
                (Method::Get, "/api/comments/auth/mcp") => {
                    let aid = parse_query_param(query, "id").unwrap_or("");
                    comments::handle_mcp_auth_status(aid)
                }
                (Method::Post, "/api/comments/auth/mcp-approve") => {
                    match read_incoming_body(&request, 64 * 1024) {
                        Ok(b) => comments::handle_mcp_auth_approve(&b),
                        Err(e) => (413, json!({ "error": e })),
                    }
                }
                (Method::Get, "/api/comments/summary") => {
                    let chain_id = resolve_chain_id(query);
                    let ids = parse_query_param(query, "ids").unwrap_or("");
                    comments::handle_summary(
                        chain_id,
                        ids,
                        auth_hdr.as_deref(),
                        &client_ip,
                        reporter_hint.as_deref(),
                    )
                }
                (Method::Get, "/api/comments") => {
                    let chain_id = resolve_chain_id(query);
                    let pid = parse_query_param(query, "proposal_id")
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or(0);
                    comments::handle_list_comments(
                        chain_id,
                        pid,
                        auth_hdr.as_deref(),
                        &client_ip,
                        reporter_hint.as_deref(),
                    )
                }
                (Method::Post, "/api/comments") => {
                    match read_incoming_body(&request, 32 * 1024) {
                        Ok(b) => comments::handle_create_comment(&b, auth_hdr.as_deref()),
                        Err(e) => (413, json!({ "error": e })),
                    }
                }
                (Method::Post, "/api/comments/delete") => {
                    match read_incoming_body(&request, 8 * 1024) {
                        Ok(b) => comments::handle_delete_comment(&b, auth_hdr.as_deref()),
                        Err(e) => (413, json!({ "error": e })),
                    }
                }
                (Method::Post, "/api/comments/like") => {
                    match read_incoming_body(&request, 8 * 1024) {
                        Ok(b) => comments::handle_toggle_comment_like(&b, auth_hdr.as_deref()),
                        Err(e) => (413, json!({ "error": e })),
                    }
                }
                (Method::Post, "/api/comments/mod/block") => {
                    match read_incoming_body(&request, 8 * 1024) {
                        Ok(b) => comments::handle_mod_block_user(&b, auth_hdr.as_deref()),
                        Err(e) => (413, json!({ "error": e })),
                    }
                }
                (Method::Post, "/api/comments/mod/unblock") => {
                    match read_incoming_body(&request, 8 * 1024) {
                        Ok(b) => comments::handle_mod_unblock_user(&b, auth_hdr.as_deref()),
                        Err(e) => (413, json!({ "error": e })),
                    }
                }
                (Method::Get, "/api/comments/mod/blocked") => {
                    let chain_id = resolve_chain_id(query);
                    comments::handle_mod_list_blocked(chain_id, auth_hdr.as_deref())
                }
                (Method::Post, "/api/comments/mod/grant") => {
                    match read_incoming_body(&request, 8 * 1024) {
                        Ok(b) => comments::handle_mod_grant_moderator(&b, auth_hdr.as_deref()),
                        Err(e) => (413, json!({ "error": e })),
                    }
                }
                (Method::Post, "/api/comments/mod/revoke") => {
                    match read_incoming_body(&request, 8 * 1024) {
                        Ok(b) => comments::handle_mod_revoke_moderator(&b, auth_hdr.as_deref()),
                        Err(e) => (413, json!({ "error": e })),
                    }
                }
                (Method::Get, "/api/comments/mod/moderators") => {
                    let chain_id = resolve_chain_id(query);
                    comments::handle_mod_list_moderators(chain_id, auth_hdr.as_deref())
                }
                (Method::Post, "/api/comments/report") => {
                    match read_incoming_body(&request, 8 * 1024) {
                        Ok(b) => comments::handle_submit_report(
                            &b,
                            auth_hdr.as_deref(),
                            &client_ip,
                            reporter_hint.as_deref(),
                        ),
                        Err(e) => (413, json!({ "error": e })),
                    }
                }
                (Method::Get, "/api/comments/mod/reports") => {
                    let chain_id = resolve_chain_id(query);
                    let st_filter = parse_query_param(query, "status").unwrap_or("open");
                    comments::handle_mod_list_reports(chain_id, st_filter, auth_hdr.as_deref())
                }
                (Method::Post, "/api/comments/mod/reports/resolve") => {
                    match read_incoming_body(&request, 8 * 1024) {
                        Ok(b) => comments::handle_mod_resolve_report(&b, auth_hdr.as_deref()),
                        Err(e) => (413, json!({ "error": e })),
                    }
                }
                (Method::Post, "/api/proposals/react") => {
                    match read_incoming_body(&request, 8 * 1024) {
                        Ok(b) => comments::handle_proposal_react(&b, auth_hdr.as_deref()),
                        Err(e) => (413, json!({ "error": e })),
                    }
                }
                _ => (405, json!({ "error": "method not allowed" })),
            };
            send_json(response_out, st, "no-store", &val, false);
            return;
        }

        if path.starts_with("/rpc/") || path == "/rpc" {
            handle_rpc_proxy(&method, path, query, &request, response_out);
            return;
        }

        let is_head = matches!(method, Method::Head);
        if !matches!(method, Method::Get | Method::Head) {
            send_bytes(
                response_out,
                405,
                "text/plain; charset=utf-8",
                "no-store",
                b"Method Not Allowed",
                is_head,
            );
            return;
        }

        let accepts_gzip = request
            .headers()
            .get(&"accept-encoding".to_string())
            .iter()
            .any(|v| std::str::from_utf8(v).map(|s| s.contains("gzip")).unwrap_or(false));
        serve_spa_static(path, is_head, accepts_gzip, response_out);
    }
}

pub(crate) fn env_contract(primary: &str, fallback: &str) -> String {
    std::env::var(primary)
        .ok()
        .or_else(|| std::env::var(fallback).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_default()
}

fn parse_query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key && !v.is_empty() {
                return Some(v);
            }
        }
    }
    None
}

fn resolve_chain_id(query: &str) -> u64 {
    match parse_query_param(query, "chain").and_then(|s| s.parse::<u64>().ok()) {
        Some(4134) => 4134,
        Some(4314) => 4314,
        Some(other)
            if other > 0
                && (!env_contract(
                    &format!("FORT_GRANTS_CONTRACT_{other}"),
                    &format!("DAO_CONTRACT_{other}"),
                )
                .is_empty()
                    || std::env::var(format!("FORT_RPC_{other}_URL"))
                        .map(|s| !s.trim().is_empty())
                        .unwrap_or(false)) =>
        {
            other
        }
        _ => 4314,
    }
}

pub(crate) fn rpc_upstreams_for_chain(chain_id: u64) -> Vec<String> {
    let mut urls = Vec::new();
    let env_primary = std::env::var(format!("FORT_RPC_{chain_id}_URL")).ok();
    if let Some(u) = env_primary.map(|s| s.trim().trim_end_matches('/').to_string()) {
        if !u.is_empty() {
            urls.push(u);
        }
    }
    let default_url = match chain_id {
        4134 => Some(DEFAULT_RPC_4134),
        4314 => Some(DEFAULT_RPC_4314),
        _ => None,
    };
    if let Some(du) = default_url {
        if !urls.iter().any(|u| u == du) {
            urls.push(du.to_string());
        }
    }
    let env_fallback = std::env::var(format!("FORT_RPC_{chain_id}_FALLBACK_URL")).ok();
    if let Some(u) = env_fallback.map(|s| s.trim().trim_end_matches('/').to_string()) {
        if !u.is_empty() && !urls.iter().any(|x| x == &u) {
            urls.push(u);
        }
    }
    urls
}

fn is_allowed_rpc_subpath(subpath: &str) -> bool {
    if !subpath.starts_with('/')
        || subpath.starts_with("//")
        || subpath.contains("..")
        || subpath.contains('\\')
        || subpath.bytes().any(|b| b <= 0x20 || b >= 0x7f)
    {
        return false;
    }
    subpath == "/status"
        || subpath == "/supply"
        || subpath == "/validators"
        || subpath == "/committee"
        || subpath == "/protocol-params"
        || subpath == "/call"
        || subpath.starts_with("/finality/")
        || subpath.starts_with("/custody/")
        || subpath.starts_with("/sponsor/")
        || subpath.starts_with("/account/")
        || subpath.starts_with("/code/")
        || subpath.starts_with("/storage/")
        || subpath.starts_with("/tx/")
        || subpath.starts_with("/receipt/")
        || subpath.starts_with("/tx-status/")
}

fn strip_chain_from_query(query: &str) -> String {
    let mut parts = Vec::new();
    for pair in query.split('&') {
        if pair.is_empty() || pair.starts_with("chain=") {
            continue;
        }
        parts.push(pair);
    }
    parts.join("&")
}

fn handle_rpc_proxy(
    method: &Method,
    path: &str,
    query: &str,
    request: &IncomingRequest,
    out: ResponseOutparam,
) {
    let chain_id = resolve_chain_id(query);
    let subpath = if path == "/rpc" {
        "/"
    } else {
        &path["/rpc".len()..]
    };
    if !is_allowed_rpc_subpath(subpath) {
        send_json(
            out,
            400,
            "no-store",
            &json!({ "error": "disallowed RPC path" }),
            false,
        );
        return;
    }

    let is_get = matches!(method, Method::Get);
    let is_post = matches!(method, Method::Post);
    if !is_get && !(is_post && subpath == "/call") {
        send_json(
            out,
            405,
            "no-store",
            &json!({ "error": "only read-only GET endpoints and POST /call are allowed" }),
            false,
        );
        return;
    }

    let req_body = if is_post {
        match read_incoming_body(request, MAX_REQ_BODY_BYTES) {
            Ok(b) => Some(b),
            Err(e) => {
                send_json(out, 413, "no-store", &json!({ "error": e }), false);
                return;
            }
        }
    } else {
        None
    };

    let clean_q = strip_chain_from_query(query);
    let upstream_pq = if clean_q.is_empty() {
        subpath.to_string()
    } else {
        format!("{subpath}?{clean_q}")
    };

    let api_key = std::env::var("FORT_RPC_API_KEY")
        .ok()
        .filter(|s| !s.is_empty());
    let upstreams = rpc_upstreams_for_chain(chain_id);
    let mut last_status = 502u16;
    let mut last_body: Vec<u8> =
        br#"{"error":"upstream Fortitude RPC unavailable"}"#.to_vec();

    for base in &upstreams {
        let full_url = format!("{base}{upstream_pq}");
        let mut hdrs: Vec<(&str, &str)> = vec![("accept", "application/json")];
        if req_body.is_some() {
            hdrs.push(("content-type", "application/json"));
        }
        if let Some(ref key) = api_key {
            hdrs.push(("x-api-key", key.as_str()));
        }
        let m_str = if is_post { "POST" } else { "GET" };
        match http_client::send_request(
            m_str,
            &full_url,
            &hdrs,
            req_body.as_deref(),
            http_client::MAX_HTTP_RESP_BYTES,
        ) {
            Ok((st, bytes)) if st < 500 && st != 404 => {
                let cc = if is_get && (subpath == "/status" || subpath == "/supply") {
                    "public, max-age=2, stale-while-revalidate=5"
                } else {
                    "no-store"
                };
                send_bytes(
                    out,
                    st,
                    "application/json; charset=utf-8",
                    cc,
                    &bytes,
                    false,
                );
                return;
            }
            Ok((st, bytes)) => {
                last_status = st;
                if !bytes.is_empty() && bytes[0] == b'{' {
                    last_body = bytes;
                }
            }
            Err(e) => {
                last_status = 502;
                last_body = serde_json::to_vec(&json!({ "error": e })).unwrap_or(last_body);
            }
        }
    }

    send_bytes(
        out,
        last_status,
        "application/json; charset=utf-8",
        "no-store",
        &last_body,
        false,
    );
}

fn is_safe_rel_path(path: &str) -> bool {
    !path.is_empty()
        && !path.contains("..")
        && !path.contains('\0')
        && !path.contains('\\')
        && !path.starts_with('/')
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'-' | b'_'))
}

fn is_allowed_static_extension(path: &str) -> bool {
    path.ends_with(".js")
        || path.ends_with(".mjs")
        || path.ends_with(".css")
        || path.ends_with(".svg")
        || path.ends_with(".png")
        || path.ends_with(".jpg")
        || path.ends_with(".jpeg")
        || path.ends_with(".ico")
        || path.ends_with(".webp")
        || path.ends_with(".wasm")
        || path.ends_with(".json")
        || path.ends_with(".webmanifest")
        || path.ends_with(".woff2")
        || path.ends_with(".ttf")
}

fn content_type_for(path: &str) -> &'static str {
    if path.ends_with(".js") || path.ends_with(".mjs") {
        "application/javascript; charset=utf-8"
    } else if path.ends_with(".css") {
        "text/css; charset=utf-8"
    } else if path.ends_with(".svg") {
        "image/svg+xml"
    } else if path.ends_with(".png") {
        "image/png"
    } else if path.ends_with(".jpg") || path.ends_with(".jpeg") {
        "image/jpeg"
    } else if path.ends_with(".ico") {
        "image/x-icon"
    } else if path.ends_with(".webp") {
        "image/webp"
    } else if path.ends_with(".wasm") {
        "application/wasm"
    } else if path.ends_with(".json") || path.ends_with(".webmanifest") {
        "application/json; charset=utf-8"
    } else if path.ends_with(".woff2") {
        "font/woff2"
    } else if path.ends_with(".html") {
        "text/html; charset=utf-8"
    } else {
        "application/octet-stream"
    }
}

fn serve_spa_static(path: &str, is_head: bool, accepts_gzip: bool, out: ResponseOutparam) {
    if path.contains("..")
        || path.contains('\0')
        || path.contains('\\')
        || path.starts_with("//")
        || path.bytes().any(|b| b <= 0x20 || b >= 0x7f)
    {
        send_bytes(
            out,
            400,
            "text/plain; charset=utf-8",
            "no-store",
            b"Bad Request",
            is_head,
        );
        return;
    }

    let trimmed = path.trim_start_matches('/').trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "index.html" || !trimmed.contains('.') {
        send_bytes(
            out,
            200,
            "text/html; charset=utf-8",
            "public, max-age=60, stale-while-revalidate=300",
            INDEX_HTML,
            is_head,
        );
        return;
    }

    if !is_safe_rel_path(trimmed) || !is_allowed_static_extension(trimmed) {
        send_bytes(
            out,
            404,
            "text/plain; charset=utf-8",
            "no-store",
            b"Not Found",
            is_head,
        );
        return;
    }

    let cc = if trimmed.starts_with("assets/") {
        "public, max-age=31536000, immutable"
    } else {
        "public, max-age=86400"
    };

    if accepts_gzip {
        if let Some(gz) = lookup_embedded_dist_gz(trimmed) {
            send_bytes_gzip(out, 200, content_type_for(trimmed), cc, gz, is_head);
            return;
        }
    }
    if let Some(raw) = lookup_embedded_dist(trimmed) {
        send_bytes(out, 200, content_type_for(trimmed), cc, raw, is_head);
        return;
    }

    send_bytes(
        out,
        404,
        "text/plain; charset=utf-8",
        "no-store",
        b"Not Found",
        is_head,
    );
}

fn read_incoming_body(
    request: &IncomingRequest,
    max_bytes: usize,
) -> Result<Vec<u8>, &'static str> {
    let Ok(body) = request.consume() else {
        return Ok(Vec::new());
    };
    let Ok(stream) = body.stream() else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    loop {
        match stream.blocking_read(16_384) {
            Ok(chunk) => {
                if !chunk.is_empty() {
                    if out.len().saturating_add(chunk.len()) > max_bytes {
                        return Err("request payload too large");
                    }
                    out.extend_from_slice(&chunk);
                }
            }
            Err(StreamError::Closed) => break,
            Err(StreamError::LastOperationFailed(_)) => return Err("body read error"),
        }
    }
    Ok(out)
}

fn security_headers(headers: &Fields, content_type: &str, cache_control: &str, body_len: usize) {
    let csp = std::env::var("CONTENT_SECURITY_POLICY")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_CSP.to_string());
    let _ = headers.set(
        &"content-type".to_string(),
        &[content_type.as_bytes().to_vec()],
    );
    let _ = headers.set(
        &"content-length".to_string(),
        &[body_len.to_string().into_bytes()],
    );
    let _ = headers.set(
        &"cache-control".to_string(),
        &[cache_control.as_bytes().to_vec()],
    );
    let _ = headers.set(&"content-security-policy".to_string(), &[csp.into_bytes()]);
    let _ = headers.set(&"x-content-type-options".to_string(), &[b"nosniff".to_vec()]);
    let _ = headers.set(&"x-frame-options".to_string(), &[b"DENY".to_vec()]);
    let _ = headers.set(
        &"referrer-policy".to_string(),
        &[b"strict-origin-when-cross-origin".to_vec()],
    );
    let _ = headers.set(
        &"permissions-policy".to_string(),
        &[b"camera=(), microphone=(), geolocation=()".to_vec()],
    );
}

fn allowed_sponsor_cors_origin(origin: Option<&str>) -> Option<&'static str> {
    match origin {
        Some("https://honeypot.grexie.com") => Some("https://honeypot.grexie.com"),
        Some("https://grants.fortitude.grexie.com") => Some("https://grants.fortitude.grexie.com"),
        _ => None,
    }
}

fn extract_client_ip(request: &IncomingRequest) -> String {
    let hdrs = request.headers();
    for name in ["cf-connecting-ip", "x-forwarded-for", "x-real-ip"] {
        if let Some(raw) = hdrs.get(&name.to_string()).first() {
            if let Ok(s) = std::str::from_utf8(raw) {
                let first = s.split(',').next().unwrap_or("").trim();
                if !first.is_empty() {
                    return first.to_string();
                }
            }
        }
    }
    "unknown".to_string()
}

fn send_json_with_cors(
    out: ResponseOutparam,
    status: u16,
    cache_control: &str,
    value: &Value,
    is_head: bool,
    cors_origin: Option<&'static str>,
) {
    let bytes = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    send_bytes_with_cors(
        out,
        status,
        "application/json; charset=utf-8",
        cache_control,
        &bytes,
        is_head,
        cors_origin,
    );
}

fn send_bytes_with_cors(
    out: ResponseOutparam,
    status: u16,
    content_type: &str,
    cache_control: &str,
    body: &[u8],
    is_head: bool,
    cors_origin: Option<&'static str>,
) {
    let headers = Fields::new();
    security_headers(&headers, content_type, cache_control, body.len());
    if let Some(origin) = cors_origin {
        let _ = headers.set(
            &"access-control-allow-origin".to_string(),
            &[origin.as_bytes().to_vec()],
        );
        let _ = headers.set(
            &"access-control-allow-methods".to_string(),
            &[b"GET, POST, OPTIONS".to_vec()],
        );
        let _ = headers.set(
            &"access-control-allow-headers".to_string(),
            &[b"Content-Type, Authorization, Mcp-Session-Id, MCP-Protocol-Version".to_vec()],
        );
        let _ = headers.set(&"vary".to_string(), &[b"Origin".to_vec()]);
    }
    write_response(out, status, headers, body, is_head);
}

fn send_json(
    out: ResponseOutparam,
    status: u16,
    cache_control: &str,
    value: &Value,
    is_head: bool,
) {
    let bytes = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    send_bytes(
        out,
        status,
        "application/json; charset=utf-8",
        cache_control,
        &bytes,
        is_head,
    );
}

fn send_bytes(
    out: ResponseOutparam,
    status: u16,
    content_type: &str,
    cache_control: &str,
    body: &[u8],
    is_head: bool,
) {
    let headers = Fields::new();
    security_headers(&headers, content_type, cache_control, body.len());
    write_response(out, status, headers, body, is_head);
}

fn send_bytes_gzip(
    out: ResponseOutparam,
    status: u16,
    content_type: &str,
    cache_control: &str,
    body: &[u8],
    is_head: bool,
) {
    let headers = Fields::new();
    security_headers(&headers, content_type, cache_control, body.len());
    let _ = headers.set(&"content-encoding".to_string(), &[b"gzip".to_vec()]);
    let _ = headers.set(&"vary".to_string(), &[b"Accept-Encoding".to_vec()]);
    write_response(out, status, headers, body, is_head);
}

fn write_response(
    out: ResponseOutparam,
    status: u16,
    headers: Fields,
    body: &[u8],
    is_head: bool,
) {
    let resp = OutgoingResponse::new(headers);
    let _ = resp.set_status_code(status);
    let out_body = resp.body().expect("response body");
    ResponseOutparam::set(out, Ok(resp));
    if !is_head && !body.is_empty() {
        if let Ok(stream) = out_body.write() {
            for chunk in body.chunks(4096) {
                if stream.blocking_write_and_flush(chunk).is_err() {
                    break;
                }
            }
            drop(stream);
        }
    }
    let _ = OutgoingBody::finish(out_body, None);
}
