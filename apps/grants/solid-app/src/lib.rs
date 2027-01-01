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
mod mcp_analytics;
mod mldsa65_fast;
mod sponsor;
mod tag40;

wit_bindgen::generate!({
    path: "wit/db.wit",
    world: "db-host",
});

pub(crate) use solid::db::store as db;

use serde_json::{json, Value};
use sha3::{Digest, Sha3_256};
use wasi::clocks::wall_clock;
use wasi::http::types::{
    Fields, IncomingRequest, Method, OutgoingBody, OutgoingResponse, ResponseOutparam,
};
use wasi::io::streams::StreamError;
use wasi::random::random as wasi_random;

pub const INDEX_HTML: &[u8] = include_bytes!("../../web/dist/index.html");
include!(concat!(env!("OUT_DIR"), "/embedded_dist.rs"));

const DEFAULT_RPC_4314: &str = "https://rpc.testnet-maranaia.fortitude.grexie.com";
const DEFAULT_RPC_4134: &str = "https://rpc.mainnet.fortitude.grexie.com";
const DEFAULT_HONEYPOT_RELAY: &str = "https://honeypot.grexie.com";
const MAX_REQ_BODY_BYTES: usize = 512 * 1024;
const MAX_MCP_BODY_BYTES: usize = 32 * 1024;
const MAX_RPC_CALL_GAS_LIMIT: u64 = 2_500_000;
const SESSION_COOKIE_NAME: &str = "grants_session";
const TABLE_RPC_RL: &str = "grants_sponsor";
const DEFAULT_RPC_CALL_LIMIT_PER_MIN: u64 = 600;
const DEFAULT_RPC_GET_LIMIT_PER_MIN: u64 = 600;

/// Canonical FIP-101 genesis vesting contracts on Maranaia (`4314`) queried read-only by the Grants UI.
const MARANAIA_VESTING_CONTRACTS: &[&str] = &[
    "fort139vp02lu2tqs500pp4z4u370rkf009u8ep07nnez785r0hjzpzwqjuggce",
    "fort1f6k6u80mzafr5fkpyvx4faav0vq6nvmhkuq93cygswhw4wg9wt5sm7l6cl",
    "fort1z9y57ydhdjf4gh3gpk4eac0uq0a2rh7r9dmhhzjxr02r6gjwk8gqngqw78",
    "fort194f9z8dhxhse8qywg355cxfztdcnxqqr5lu9dpdl9nudffn4t9ns7zhdg8",
    "fort16hq2jdgx8yuxwe73ru0wsan0p3k2g6vfmv025rpp8cafdrpvddjqq2m5vx",
];

/// Canonical FIP-101 genesis vesting contracts on Mainnet (`4134`) queried read-only by the Grants UI
/// (`sha3("fort:4134:fip101:vesting:v1:" || role_index)` for roles 1, 2, 3, 4, 0).
const MAINNET_VESTING_CONTRACTS: &[&str] = &[
    "fort137tlhw0lxxzszpd5m9ct4waxd5xg542k89h45elq2wjdtacdnfds2a7te6",
    "fort1gtm5mafsy52xtyfvcny5rvp0k89xkcrcae6qdn79vksdvktgwy8q8gzusd",
    "fort1ld4qq80kaw3swpajwh3rm3evs0pgkqt4gpnaa62zep88sq6htalqtrqvtc",
    "fort15yesn88vdnf46tszddvdr3f0naxp8c9dshag03ndt60j2x397jyqltuxp6",
    "fort1ws36qfsnf78605j2g70kwqxrsy7868j9tkzm094l449f8yacvfeszalr78",
];

/// Canonical v0.9.5 FIP-119 / FIP-120 / FIP-101 genesis custody & governance contracts on Maranaia (`4314`):
/// FortitudeLiquidityPool (500K), GrexieAdvisoryPool (500K), GrexieInvestorPool (1M),
/// FortitudeBugBountyProxy (2.1M, 30% of Role 3), and GrexieAuthorityRegistry.
const MARANAIA_POOL_CONTRACTS: &[&str] = &[
    "fort1dna0l5eg33frxtcvzlmwfxhju9qlwz55rj25a78pd4fseq9mwlmqtxfjgh",
    "fort1gwf3n5e83anvjfshezm6emh8lvye54acydph3plw5q08v8q6gasqzww66g",
    "fort12gnftuytx3x4ktqynkrmavq7chvpa3jpe7ceqwc0lssvcyre5d0s5arcxu",
    "fort14u9kp22prsuqd2q6vrau5dpfpvd4du896ypn5rccmsuq9dezds5seykwre",
    "fort19x42eyx3wuur2sk8p5a32h8dzxva76k5nstjylprpz8jlnam8fwsqm2jm8",
];

/// Canonical v0.9.5 FIP-119 / FIP-120 / FIP-101 genesis custody & governance contracts on Mainnet (`4134`):
/// FortitudeLiquidityPool (500K), GrexieAdvisoryPool (500K), GrexieInvestorPool (1M),
/// FortitudeBugBountyProxy (2.1M, 30% of Role 3), and GrexieAuthorityRegistry.
const MAINNET_POOL_CONTRACTS: &[&str] = &[
    "fort1tmu5mxja8grslgllewr44qfrep3jqdjmyzx64q7y4cpvrua24jtq4yvspe",
    "fort1cv77rm0pape4vwwkzjusz9mxdk2hkmkgjzvaxzgqnrj2y8543pgs4l68x3",
    "fort1ayt4g8ulcshgwjjwnm8r6az9ztjk5tsv8py2aaqz3967zk2j29us8rdghv",
    "fort1ja9y5gvgepeukplu5p9s2lwfag47m57u9erugzt69tzsswwcjtjq5a5g96",
    "fort12wvfpwlpfy7xt8cq4444jwk3y0xj4k5s208mrdm4hyl5a6rj7qqsdjjz5c",
];

const DEFAULT_CSP: &str = "default-src 'self'; script-src 'self' https://hello.grexie.com; style-src 'self' 'unsafe-inline' https://hello.grexie.com; img-src 'self' data: https:; connect-src 'self' https://p.grexie.com https://hello.grexie.com wss://hello.grexie.com https://honeypot.grexie.com wss://honeypot.grexie.com https://rpc.testnet-maranaia.fortitude.grexie.com wss://rpc.testnet-maranaia.fortitude.grexie.com https://rpc.mainnet.fortitude.grexie.com wss://rpc.mainnet.fortitude.grexie.com; worker-src 'self' blob:; font-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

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
            let mcp_session_hdr = request
                .headers()
                .get(&"mcp-session-id".to_string())
                .first()
                .and_then(|v| std::str::from_utf8(v).ok())
                .map(|s| s.trim().to_string());
            let client_ip = extract_client_ip(&request);
            let (st, resp_opt) = mcp::handle_jsonrpc_with_session(
                &body,
                auth_hdr.as_deref(),
                mcp_session_hdr.as_deref(),
                &client_ip,
            );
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
                    "version": "0.9.5",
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
            let rpc_4314_url = std::env::var("FORT_RPC_4314_URL")
                .ok()
                .map(|s| s.trim().trim_end_matches('/').to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| DEFAULT_RPC_4314.to_string());
            let rpc_4134_url = std::env::var("FORT_RPC_4134_URL")
                .ok()
                .map(|s| s.trim().trim_end_matches('/').to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| DEFAULT_RPC_4134.to_string());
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
                    "rpc_4314_url": rpc_4314_url,
                    "rpc_4134_url": rpc_4134_url,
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

        if path == "/api/sponsor/auth-token" {
            if !matches!(method, Method::Post) {
                send_json(
                    response_out,
                    405,
                    "no-store",
                    &json!({ "ok": false, "error": "method not allowed" }),
                    false,
                );
                return;
            }
            let referer_hdr = request
                .headers()
                .get(&"referer".to_string())
                .first()
                .and_then(|v| std::str::from_utf8(v).ok())
                .map(|s| s.trim().to_string());
            let content_type_hdr = request
                .headers()
                .get(&"content-type".to_string())
                .first()
                .and_then(|v| std::str::from_utf8(v).ok())
                .map(|s| s.trim().to_string());
            if let Err((code, msg)) = validate_comments_post_csrf(
                origin_hdr.as_deref(),
                referer_hdr.as_deref(),
                content_type_hdr.as_deref(),
            ) {
                send_json(response_out, code, "no-store", &json!({ "ok": false, "error": msg }), false);
                return;
            }
            let req_body = match read_incoming_body(&request, 8 * 1024) {
                Ok(b) => b,
                Err(e) => {
                    send_json(response_out, 413, "no-store", &json!({ "ok": false, "error": e }), false);
                    return;
                }
            };
            let (auth_hdr, _used_cookie) = extract_session_auth(&request);
            let (st, val) = sponsor::handle_mint_sponsor_auth_token(&req_body, auth_hdr.as_deref());
            send_json(response_out, st, "no-store", &val, false);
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
            let (auth_hdr, _used_cookie) = extract_session_auth(&request);
            let (st, resp_bytes) =
                sponsor::handle_sponsor_sign_bytes(&req_body, &client_ip, auth_hdr.as_deref());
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
            let (auth_hdr, _used_cookie) = extract_session_auth(&request);
            let referer_hdr = request
                .headers()
                .get(&"referer".to_string())
                .first()
                .and_then(|v| std::str::from_utf8(v).ok())
                .map(|s| s.trim().to_string());
            let content_type_hdr = request
                .headers()
                .get(&"content-type".to_string())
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

            // `[DAO-006]` Unconditionally enforce BOTH strict Origin/Referer CSRF check AND
            // `Content-Type: application/json` on ALL state-changing POST routes under
            // `/api/comments*` and `/api/proposals/react` (including logged-out Login CSRF on
            // `/api/comments/auth/verify` and `text/plain` simple requests).
            if matches!(method, Method::Post) {
                if let Err((code, msg)) = validate_comments_post_csrf(
                    origin_hdr.as_deref(),
                    referer_hdr.as_deref(),
                    content_type_hdr.as_deref(),
                ) {
                    send_json(response_out, code, "no-store", &json!({ "error": msg }), false);
                    return;
                }
            }

            let mut set_cookie_hdr: Option<String> = None;
            let (st, mut val) = match (method, path) {
                (Method::Post, "/api/comments/auth/challenge") => {
                    match read_incoming_body(&request, 16 * 1024) {
                        Ok(b) => comments::handle_auth_challenge(&b, &client_ip),
                        Err(e) => (413, json!({ "error": e })),
                    }
                }
                (Method::Post, "/api/comments/auth/verify") => {
                    match read_incoming_body(&request, 64 * 1024) {
                        Ok(b) => {
                            let (code, mut res) = comments::handle_auth_verify(&b);
                            if code == 200 {
                                // `[DAO-015]` Deliver browser session strictly via HttpOnly; Secure;
                                // SameSite=Strict cookie and omit raw bearer token from JSON body.
                                if let Some(tok) = res
                                    .get("token")
                                    .and_then(|v| v.as_str())
                                    .map(|s| s.to_string())
                                {
                                    set_cookie_hdr = Some(format!(
                                        "{SESSION_COOKIE_NAME}={tok}; HttpOnly; Secure; SameSite=Strict; Path=/api; Max-Age=2592000"
                                    ));
                                    if let Some(obj) = res.as_object_mut() {
                                        obj.remove("token");
                                        obj.insert("cookie_auth".to_string(), json!(true));
                                    }
                                }
                            }
                            (code, res)
                        }
                        Err(e) => (413, json!({ "error": e })),
                    }
                }
                (Method::Get, "/api/comments/auth/me") => {
                    comments::handle_auth_me(auth_hdr.as_deref())
                }
                (Method::Post, "/api/comments/auth/logout") => {
                    set_cookie_hdr = Some(format!(
                        "{SESSION_COOKIE_NAME}=; HttpOnly; Secure; SameSite=Strict; Path=/api; Max-Age=0"
                    ));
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
            let _ = &mut val;
            send_json_with_cookie(
                response_out,
                st,
                "no-store",
                &val,
                false,
                set_cookie_hdr.as_deref(),
            );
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
    // `[DAO-013]` Strictly forbid percent-encoding, query/fragment injection, traversal, and non-path chars.
    if !subpath.starts_with('/')
        || subpath.starts_with("//")
        || subpath.contains("..")
        || subpath.contains('\\')
        || subpath.contains('%')
        || subpath.contains('?')
        || subpath.contains('#')
        || subpath.contains("//")
        || !subpath
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-'))
    {
        return false;
    }
    subpath == "/status"
        || subpath == "/supply"
        || subpath == "/validators"
        || subpath == "/committee"
        || subpath == "/protocol-params"
        || subpath == "/call"
        || subpath.starts_with("/block-header/")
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

fn allowed_rpc_call_targets(chain_id: u64) -> Vec<[u8; 32]> {
    let mut allowed = Vec::new();
    if let Some(dao) = sponsor::configured_dao_contract(chain_id) {
        if let Ok(b) = sponsor::decode_fort_address(&dao) {
            allowed.push(b);
        }
    }
    let vesting_addrs: &[&str] = match chain_id {
        4314 => MARANAIA_VESTING_CONTRACTS,
        4134 => MAINNET_VESTING_CONTRACTS,
        _ => &[],
    };
    for addr in vesting_addrs {
        if let Ok(b) = sponsor::decode_fort_address(addr) {
            if !allowed.contains(&b) {
                allowed.push(b);
            }
        }
    }
    let pool_addrs: &[&str] = match chain_id {
        4314 => MARANAIA_POOL_CONTRACTS,
        4134 => MAINNET_POOL_CONTRACTS,
        _ => &[],
    };
    for addr in pool_addrs {
        if let Ok(b) = sponsor::decode_fort_address(addr) {
            if !allowed.contains(&b) {
                allowed.push(b);
            }
        }
    }
    if let Ok(frc135) = std::env::var(format!("FORT_FRC135_CONTRACT_{chain_id}")) {
        if let Ok(b) = sponsor::decode_fort_address(frc135.trim()) {
            if !allowed.contains(&b) {
                allowed.push(b);
            }
        }
    }
    if let Ok(extra) = std::env::var(format!("FORT_RPC_ALLOWED_CALL_TARGETS_{chain_id}")) {
        for tok in extra.split(',') {
            if let Ok(b) = sponsor::decode_fort_address(tok.trim()) {
                if !allowed.contains(&b) {
                    allowed.push(b);
                }
            }
        }
    }
    allowed
}

/// `[DAO-013]` Validates `POST /rpc/call` payload: target `to` MUST be in the Grants DAO /
/// canonical vesting allowlist and `gas_limit` MUST be `<= MAX_RPC_CALL_GAS_LIMIT`.
fn validate_rpc_call_body(chain_id: u64, body: &[u8]) -> Result<(), (u16, &'static str)> {
    let val: Value = serde_json::from_slice(body).map_err(|_| (400, "invalid JSON body"))?;
    let to_str = val
        .get("to")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or((400, "missing `to` contract address"))?;
    let to_bytes = sponsor::decode_fort_address(to_str)
        .map_err(|_| (400, "invalid `to` contract address"))?;
    let allowed = allowed_rpc_call_targets(chain_id);
    if !allowed.contains(&to_bytes) {
        return Err((403, "target contract is not allowlisted for Grants RPC /call proxy"));
    }
    if let Some(gl) = val.get("gas_limit") {
        let g = gl
            .as_u64()
            .or_else(|| gl.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
            .ok_or((400, "invalid `gas_limit`"))?;
        if g == 0 || g > MAX_RPC_CALL_GAS_LIMIT {
            return Err((400, "gas_limit exceeds maximum allowed for read-only /call"));
        }
    }
    Ok(())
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

fn rpc_rate_limit_cfg(is_call: bool) -> u64 {
    let (var_name, default_lim) = if is_call {
        ("FORT_RPC_CALL_LIMIT_PER_MIN", DEFAULT_RPC_CALL_LIMIT_PER_MIN)
    } else {
        ("FORT_RPC_GET_LIMIT_PER_MIN", DEFAULT_RPC_GET_LIMIT_PER_MIN)
    };
    std::env::var(var_name)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|&v| v > 0 && v <= 999)
        .unwrap_or(default_lim)
}

/// `[DAO-013]` Per-IP sliding-minute fail-closed rate limit for `/rpc/*` proxy routes
/// (using atomic unique-SK rows in `solid:db`, matching `sponsor.rs` / `comments.rs`).
fn enforce_rpc_rate_limit(client_ip: &str, is_call: bool) -> Result<(), (u16, &'static str)> {
    let limit = rpc_rate_limit_cfg(is_call);
    let bucket = if is_call { "call" } else { "get" };
    let now = wall_clock::now();
    let minute_bucket = now.seconds / 60;
    let now_ms = now
        .seconds
        .saturating_mul(1000)
        .saturating_add(u64::from(now.nanoseconds) / 1_000_000);
    let mut h = Sha3_256::new();
    h.update(b"fort:grants:rpc-rl:v1:");
    h.update(client_ip.as_bytes());
    let digest = h.finalize();
    let ip_hash = hex::encode(&digest[0..8]);
    let pk = format!("rpc_rl:{bucket}:{ip_hash}:{minute_bucket}");
    let rnd = wasi_random::get_random_u64();
    let sk = format!("R#{now_ms:013}#{rnd:016x}");
    let q_limit = (limit.saturating_add(1)).min(1000) as u32;
    let pre = db::query(&db::QueryRequest {
        table: TABLE_RPC_RL.to_string(),
        pk: pk.clone(),
        sk_prefix: Some("R#".to_string()),
        limit: Some(q_limit),
        consistent_read: true,
    })
    .map_err(|_| (503, "RPC proxy rate-limit storage temporarily unavailable"))?
    .items
    .len() as u64;
    if pre >= limit {
        return Err((429, "RPC proxy rate limit exceeded — slow down and retry shortly"));
    }
    let item = db::Item {
        pk: pk.clone(),
        sk: Some(sk),
        attributes_json: json!({ "m": minute_bucket }).to_string(),
    };
    db::put_item(TABLE_RPC_RL, &item)
        .map_err(|_| (503, "RPC proxy rate-limit reservation failed"))?;
    let post = db::query(&db::QueryRequest {
        table: TABLE_RPC_RL.to_string(),
        pk,
        sk_prefix: Some("R#".to_string()),
        limit: Some(q_limit),
        consistent_read: true,
    })
    .map_err(|_| (503, "RPC proxy rate-limit verification unavailable"))?
    .items
    .len() as u64;
    if post > limit {
        return Err((429, "RPC proxy rate limit exceeded — slow down and retry shortly"));
    }
    Ok(())
}

/// `[DAO-013]` Resolves ONLY the dedicated unprivileged `FORT_RPC_PUBLIC_API_KEY` for public
/// `/rpc/*` proxying. NEVER falls back to the privileged `FORT_RPC_API_KEY`.
fn resolve_public_rpc_api_key_from(public_key: Option<String>) -> Option<String> {
    public_key
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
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

    let client_ip = extract_client_ip(request);
    if let Err((code, msg)) = enforce_rpc_rate_limit(&client_ip, is_post) {
        send_json(out, code, "no-store", &json!({ "error": msg }), false);
        return;
    }

    let req_body = if is_post {
        match read_incoming_body(request, MAX_REQ_BODY_BYTES) {
            Ok(b) => {
                if let Err((code, msg)) = validate_rpc_call_body(chain_id, &b) {
                    send_json(out, code, "no-store", &json!({ "error": msg }), false);
                    return;
                }
                Some(b)
            }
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

    // `[DAO-013]` Strictly use ONLY `FORT_RPC_PUBLIC_API_KEY` on public `/rpc/*` proxy;
    // NEVER fall back to the privileged `FORT_RPC_API_KEY`.
    let api_key = resolve_public_rpc_api_key_from(std::env::var("FORT_RPC_PUBLIC_API_KEY").ok());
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

fn escape_html_attr(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_control() {
            continue;
        }
        match ch {
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
    out
}

fn is_valid_posthog_host(raw: &str) -> bool {
    let t = raw.trim();
    if t.is_empty() || t.len() > 512 {
        return false;
    }
    if !(t.starts_with("https://") || t.starts_with("http://")) {
        return false;
    }
    !t.chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '<' | '>' | '"' | '\'' | '`'))
}

fn render_index_html_with(
    base_html: &[u8],
    token: Option<&str>,
    host: Option<&str>,
    ui_host: Option<&str>,
) -> Vec<u8> {
    let tok = token
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 256 && !s.chars().any(char::is_control));
    let hst = host.map(str::trim).filter(|s| is_valid_posthog_host(s));
    let ui_hst = ui_host.map(str::trim).filter(|s| is_valid_posthog_host(s));

    if tok.is_none() && hst.is_none() && ui_hst.is_none() {
        return base_html.to_vec();
    }

    let Ok(html_str) = std::str::from_utf8(base_html) else {
        return base_html.to_vec();
    };
    let mut metas = String::new();
    if let Some(t) = tok {
        metas.push_str("    <meta name=\"posthog-token\" content=\"");
        metas.push_str(&escape_html_attr(t));
        metas.push_str("\" />\n");
    }
    if let Some(h) = hst {
        metas.push_str("    <meta name=\"posthog-host\" content=\"");
        metas.push_str(&escape_html_attr(h));
        metas.push_str("\" />\n");
    }
    if let Some(uh) = ui_hst {
        metas.push_str("    <meta name=\"posthog-ui-host\" content=\"");
        metas.push_str(&escape_html_attr(uh));
        metas.push_str("\" />\n");
    }

    if let Some(idx) = html_str.find("</head>") {
        let mut out = String::with_capacity(html_str.len() + metas.len());
        out.push_str(&html_str[..idx]);
        out.push_str(&metas);
        out.push_str(&html_str[idx..]);
        out.into_bytes()
    } else {
        base_html.to_vec()
    }
}

fn render_index_html() -> Vec<u8> {
    let token = std::env::var("POSTHOG_PROJECT_TOKEN").ok();
    let host = std::env::var("POSTHOG_HOST").ok();
    let ui_host = std::env::var("POSTHOG_UI_HOST").ok();
    render_index_html_with(
        INDEX_HTML,
        token.as_deref(),
        host.as_deref(),
        ui_host.as_deref(),
    )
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
        let html = render_index_html();
        send_bytes(
            out,
            200,
            "text/html; charset=utf-8",
            "public, max-age=60, stale-while-revalidate=300",
            &html,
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

/// `[DAO-015]` Parses `grants_session=gc_...` from a `Cookie` header value.
fn extract_cookie_token(cookie_header: &str) -> Option<String> {
    for part in cookie_header.split(';') {
        if let Some((k, v)) = part.trim().split_once('=') {
            if k.trim() == SESSION_COOKIE_NAME {
                let tok = v.trim();
                if tok.starts_with("gc_")
                    && tok.len() >= 32
                    && tok.len() <= 128
                    && tok.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                {
                    return Some(tok.to_string());
                }
            }
        }
    }
    None
}

fn extract_session_auth(request: &IncomingRequest) -> (Option<String>, bool) {
    let hdrs = request.headers();
    if let Some(auth) = hdrs
        .get(&"authorization".to_string())
        .first()
        .and_then(|v| std::str::from_utf8(v).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        return (Some(auth), false);
    }
    for raw in hdrs.get(&"cookie".to_string()) {
        if let Ok(s) = std::str::from_utf8(&raw) {
            if let Some(tok) = extract_cookie_token(s) {
                return (Some(format!("Bearer {tok}")), true);
            }
        }
    }
    (None, false)
}

fn is_exact_localhost_origin(low: &str) -> bool {
    for prefix in ["http://localhost", "http://127.0.0.1"] {
        if let Some(rest) = low.strip_prefix(prefix) {
            if rest.is_empty() || rest.starts_with('/') {
                return true;
            }
            if let Some(port_and_path) = rest.strip_prefix(':') {
                let port_str = port_and_path
                    .split_once('/')
                    .map(|(p, _)| p)
                    .unwrap_or(port_and_path);
                if !port_str.is_empty()
                    && port_str.len() <= 5
                    && port_str.bytes().all(|b| b.is_ascii_digit())
                {
                    return true;
                }
            }
        }
    }
    false
}

/// `[DAO-015]` Gates `http://localhost` / `http://127.0.0.1` strictly behind explicit dev opt-in
/// (`GRANTS_ALLOW_LOCALHOST_CSRF=1`). Production only accepts `https://grants.fortitude.grexie.com`.
fn is_allowed_csrf_origin_with_flag(
    origin: Option<&str>,
    referer: Option<&str>,
    allow_localhost: bool,
) -> bool {
    let check = |s: &str| -> bool {
        let low = s.trim().to_ascii_lowercase();
        if low == "https://grants.fortitude.grexie.com"
            || low.starts_with("https://grants.fortitude.grexie.com/")
        {
            return true;
        }
        allow_localhost && is_exact_localhost_origin(&low)
    };
    if let Some(o) = origin.filter(|s| !s.trim().is_empty()) {
        return check(o);
    }
    if let Some(r) = referer.filter(|s| !s.trim().is_empty()) {
        return check(r);
    }
    false
}

fn is_json_content_type(content_type: Option<&str>) -> bool {
    content_type
        .and_then(|ct| ct.split(';').next())
        .map(|media| media.trim().eq_ignore_ascii_case("application/json"))
        .unwrap_or(false)
}

fn validate_comments_post_csrf_with_flag(
    origin: Option<&str>,
    referer: Option<&str>,
    content_type: Option<&str>,
    allow_localhost: bool,
) -> Result<(), (u16, &'static str)> {
    if !is_allowed_csrf_origin_with_flag(origin, referer, allow_localhost) {
        return Err((403, "cross-site request blocked (invalid Origin)"));
    }
    if !is_json_content_type(content_type) {
        return Err((403, "Content-Type: application/json required"));
    }
    Ok(())
}

fn validate_comments_post_csrf(
    origin: Option<&str>,
    referer: Option<&str>,
    content_type: Option<&str>,
) -> Result<(), (u16, &'static str)> {
    let allow_localhost = std::env::var("GRANTS_ALLOW_LOCALHOST_CSRF")
        .ok()
        .map(|s| s.trim() == "1")
        .unwrap_or(false);
    validate_comments_post_csrf_with_flag(origin, referer, content_type, allow_localhost)
}

/// `[DAO-006]` `[DAO-013]` Extracts client IP strictly from trusted edge headers in priority
/// order (`x-solid-client-ip`, `cf-connecting-ip`, `x-real-ip`), validating `IpAddr` syntax.
/// Never trusts spoofable leftmost `x-forwarded-for`.
fn select_client_ip_from_headers<'a>(
    solid_ip: Option<&'a str>,
    cf_ip: Option<&'a str>,
    real_ip: Option<&'a str>,
    xff: Option<&'a str>,
) -> String {
    for cand in [solid_ip, cf_ip, real_ip].into_iter().flatten() {
        let t = cand.trim();
        if let Ok(ip) = t.parse::<std::net::IpAddr>() {
            return ip.to_string();
        }
    }
    // Only if no trusted single-IP header is set, take the RIGHTMOST valid IP in X-Forwarded-For
    // (appended by the nearest reverse proxy, NOT the spoofable leftmost client value).
    if let Some(xff_val) = xff {
        for part in xff_val.rsplit(',') {
            if let Ok(ip) = part.trim().parse::<std::net::IpAddr>() {
                return ip.to_string();
            }
        }
    }
    "unknown".to_string()
}

fn extract_client_ip(request: &IncomingRequest) -> String {
    let hdrs = request.headers();
    let get = |name: &str| -> Option<String> {
        hdrs.get(&name.to_string())
            .first()
            .and_then(|v| std::str::from_utf8(v).ok())
            .map(|s| s.to_string())
    };
    let solid_ip = get("x-solid-client-ip");
    let cf_ip = get("cf-connecting-ip");
    let real_ip = get("x-real-ip");
    let xff = get("x-forwarded-for");
    select_client_ip_from_headers(
        solid_ip.as_deref(),
        cf_ip.as_deref(),
        real_ip.as_deref(),
        xff.as_deref(),
    )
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

fn send_json_with_cookie(
    out: ResponseOutparam,
    status: u16,
    cache_control: &str,
    value: &Value,
    is_head: bool,
    set_cookie: Option<&str>,
) {
    let bytes = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    let headers = Fields::new();
    security_headers(
        &headers,
        "application/json; charset=utf-8",
        cache_control,
        bytes.len(),
    );
    if let Some(cookie) = set_cookie {
        let _ = headers.set(&"set-cookie".to_string(), &[cookie.as_bytes().to_vec()]);
    }
    write_response(out, status, headers, &bytes, is_head);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dao013_rpc_subpath_blocks_percent_encoding_and_traversal() {
        assert!(is_allowed_rpc_subpath("/status"));
        assert!(is_allowed_rpc_subpath("/call"));
        assert!(is_allowed_rpc_subpath("/sponsor/deadbeef"));
        assert!(!is_allowed_rpc_subpath("/tx/%2e%2e/admin"));
        assert!(!is_allowed_rpc_subpath("/status?foo=bar"));
        assert!(!is_allowed_rpc_subpath("/status#frag"));
        assert!(!is_allowed_rpc_subpath("/tx//admin"));
        assert!(!is_allowed_rpc_subpath("/tx/../admin"));
        assert!(!is_allowed_rpc_subpath("/admin/keys"));
    }

    #[test]
    fn dao013_rpc_call_target_allowlist_and_gas_cap() {
        let ok_dao = serde_json::to_vec(&json!({
            "to": sponsor::DEFAULT_DAO_CONTRACT_4314,
            "data": "0x02bd1509",
            "gas_limit": 500_000
        }))
        .unwrap();
        assert!(validate_rpc_call_body(4314, &ok_dao).is_ok());

        let ok_vesting = serde_json::to_vec(&json!({
            "to": MARANAIA_VESTING_CONTRACTS[0],
            "data": "0x02bd1509",
            "gas_limit": 500_000
        }))
        .unwrap();
        assert!(validate_rpc_call_body(4314, &ok_vesting).is_ok());

        // Mainnet 4134 genesis vesting contracts MUST also be allowlisted and match FIP-101 derivation
        for (idx, addr) in MAINNET_VESTING_CONTRACTS.iter().enumerate() {
            let role: u8 = if idx < 4 { (idx + 1) as u8 } else { 0 };
            let mut h = Sha3_256::new();
            h.update(b"fort:4134:fip101:vesting:v1:");
            h.update([role]);
            let expected: [u8; 32] = h.finalize().into();
            assert_eq!(sponsor::decode_fort_address(addr).unwrap(), expected);

            let ok_4134 = serde_json::to_vec(&json!({
                "to": addr,
                "data": "0x02bd1509",
                "gas_limit": 500_000
            }))
            .unwrap();
            assert!(validate_rpc_call_body(4134, &ok_4134).is_ok());
        }

        // Mainnet 4134 & Maranaia 4314 v0.9.5 FIP-119 Liquidity / Advisory / Investor pools MUST be allowlisted
        for addr in MARANAIA_POOL_CONTRACTS {
            let ok_pool = serde_json::to_vec(&json!({
                "to": addr,
                "data": "0x02bd1509",
                "gas_limit": 500_000
            }))
            .unwrap();
            assert!(validate_rpc_call_body(4314, &ok_pool).is_ok());
        }
        for addr in MAINNET_POOL_CONTRACTS {
            let ok_pool = serde_json::to_vec(&json!({
                "to": addr,
                "data": "0x02bd1509",
                "gas_limit": 500_000
            }))
            .unwrap();
            assert!(validate_rpc_call_body(4134, &ok_pool).is_ok());
        }

        // Public RPC proxy MUST NEVER fall back to privileged FORT_RPC_API_KEY
        assert_eq!(resolve_public_rpc_api_key_from(None), None);
        assert_eq!(resolve_public_rpc_api_key_from(Some("  ".into())), None);
        assert_eq!(
            resolve_public_rpc_api_key_from(Some("pub_readonly_key".into())),
            Some("pub_readonly_key".to_string())
        );

        // Arbitrary contract MUST be rejected with 403
        let bad_target = serde_json::to_vec(&json!({
            "to": "0x1111111111111111111111111111111111111111111111111111111111111111",
            "data": "0x02bd1509",
            "gas_limit": 500_000
        }))
        .unwrap();
        assert_eq!(validate_rpc_call_body(4314, &bad_target).unwrap_err().0, 403);

        // Excessive gas_limit MUST be rejected
        let bad_gas = serde_json::to_vec(&json!({
            "to": sponsor::DEFAULT_DAO_CONTRACT_4314,
            "data": "0x02bd1509",
            "gas_limit": 99_000_000
        }))
        .unwrap();
        assert_eq!(validate_rpc_call_body(4314, &bad_gas).unwrap_err().0, 400);
    }

    #[test]
    fn dao006_client_ip_prefers_trusted_headers_and_ignores_spoofed_leftmost_xff() {
        assert_eq!(
            select_client_ip_from_headers(Some("203.0.113.5"), Some("198.51.100.2"), None, Some("1.2.3.4, 5.6.7.8")),
            "203.0.113.5"
        );
        assert_eq!(
            select_client_ip_from_headers(None, Some("198.51.100.2"), None, Some("1.2.3.4, 5.6.7.8")),
            "198.51.100.2"
        );
        // When only XFF is present, rightmost proxy-appended IP is chosen, NOT spoofed leftmost!
        assert_eq!(
            select_client_ip_from_headers(None, None, None, Some("9.9.9.9, 198.51.100.99")),
            "198.51.100.99"
        );
        assert_eq!(
            select_client_ip_from_headers(Some("not-an-ip"), None, None, None),
            "unknown"
        );
    }

    #[test]
    fn dao015_cookie_session_extraction_and_csrf_origin_check() {
        let tok = "gc_0123456789abcdef0123456789abcdef0123456789abcdef";
        assert_eq!(
            extract_cookie_token(&format!("other=1; grants_session={tok}; theme=dark")),
            Some(tok.to_string())
        );
        assert_eq!(extract_cookie_token("grants_session=short"), None);
        assert_eq!(extract_cookie_token("grants_session=gc_bad!chars01234567890123456789012345"), None);

        assert!(is_allowed_csrf_origin_with_flag(Some("https://grants.fortitude.grexie.com"), None, false));
        assert!(is_allowed_csrf_origin_with_flag(None, Some("https://grants.fortitude.grexie.com/proposals"), false));
        assert!(!is_allowed_csrf_origin_with_flag(Some("https://evil.example"), None, false));
        assert!(!is_allowed_csrf_origin_with_flag(Some("https://grants.fortitude.grexie.com.evil.com"), None, false));
        assert!(!is_allowed_csrf_origin_with_flag(None, None, false));

        // `[DAO-015]` Localhost MUST be rejected unless GRANTS_ALLOW_LOCALHOST_CSRF=1
        assert!(!is_allowed_csrf_origin_with_flag(Some("http://localhost:5173"), None, false));
        assert!(!is_allowed_csrf_origin_with_flag(Some("http://127.0.0.1:8080"), None, false));
        assert!(is_allowed_csrf_origin_with_flag(Some("http://localhost:5173"), None, true));
        assert!(is_allowed_csrf_origin_with_flag(Some("http://127.0.0.1:8080"), None, true));
        assert!(!is_allowed_csrf_origin_with_flag(Some("http://localhost:5173.evil.com"), None, true));
        assert!(!is_allowed_csrf_origin_with_flag(Some("http://localhost.evil.com"), None, true));
    }

    #[test]
    fn dao006_unconditional_login_csrf_rejects_foreign_origin_and_text_plain() {
        // Logged-out POST /api/comments/auth/verify with valid origin & JSON passes.
        assert!(validate_comments_post_csrf_with_flag(
            Some("https://grants.fortitude.grexie.com"),
            None,
            Some("application/json; charset=utf-8"),
            false
        )
        .is_ok());

        // Foreign Origin fails 403 even without a session cookie.
        assert_eq!(
            validate_comments_post_csrf_with_flag(
                Some("https://evil.example"),
                None,
                Some("application/json"),
                false
            )
            .unwrap_err()
            .0,
            403
        );

        // Simple CORS content-type (`text/plain`) or missing content-type fails 403.
        assert_eq!(
            validate_comments_post_csrf_with_flag(
                Some("https://grants.fortitude.grexie.com"),
                None,
                Some("text/plain"),
                false
            )
            .unwrap_err()
            .0,
            403
        );
        assert_eq!(
            validate_comments_post_csrf_with_flag(
                Some("https://grants.fortitude.grexie.com"),
                None,
                None,
                false
            )
            .unwrap_err()
            .0,
            403
        );
    }

    #[test]
    fn posthog_csp_allows_support_widget_without_posthog_external_scripts() {
        assert!(!DEFAULT_CSP.contains("us.i.posthog.com"));
        assert!(!DEFAULT_CSP.contains("us-assets.i.posthog.com"));

        let script_src = DEFAULT_CSP
            .split(';')
            .map(str::trim)
            .find(|d| d.starts_with("script-src "))
            .expect("script-src directive");
        // Support widget (`hello.grexie.com`) allowed; PostHog external scripts (`p.grexie.com`) remain blocked.
        assert_eq!(script_src, "script-src 'self' https://hello.grexie.com");
        assert!(!script_src.contains("https://p.grexie.com"));
        assert!(!script_src.contains("'unsafe-inline'"));
        assert!(!script_src.contains("blob:"));

        let style_src = DEFAULT_CSP
            .split(';')
            .map(str::trim)
            .find(|d| d.starts_with("style-src "))
            .expect("style-src directive");
        assert_eq!(
            style_src,
            "style-src 'self' 'unsafe-inline' https://hello.grexie.com"
        );

        let connect_src = DEFAULT_CSP
            .split(';')
            .map(str::trim)
            .find(|d| d.starts_with("connect-src "))
            .expect("connect-src directive");
        assert!(connect_src.contains("https://p.grexie.com"));
        assert!(connect_src.contains("https://hello.grexie.com"));
        assert!(connect_src.contains("wss://hello.grexie.com"));

        let worker_src = DEFAULT_CSP
            .split(';')
            .map(str::trim)
            .find(|d| d.starts_with("worker-src "))
            .expect("worker-src directive");
        assert!(worker_src.contains("'self'"));
        assert!(worker_src.contains("blob:"));
    }

    #[test]
    fn posthog_meta_injection_and_escaping() {
        let base = b"<html><head><title>x</title></head><body></body></html>";
        assert_eq!(render_index_html_with(base, None, None, None), base);
        assert_eq!(
            render_index_html_with(base, Some("   "), Some(""), Some("  ")),
            base
        );

        let injected = render_index_html_with(
            base,
            Some("tok\"<bad>"),
            Some("https://proxy.example.invalid"),
            Some("https://ui.example.invalid"),
        );
        let s = std::str::from_utf8(&injected).unwrap();
        assert!(s.contains("<meta name=\"posthog-token\" content=\"tok&quot;&lt;bad&gt;\" />"));
        assert!(s.contains("<meta name=\"posthog-host\" content=\"https://proxy.example.invalid\" />"));
        assert!(s.contains("<meta name=\"posthog-ui-host\" content=\"https://ui.example.invalid\" />"));
        assert!(s.ends_with("</head><body></body></html>"));

        // Invalid host scheme or quote injection is rejected cleanly
        let bad_host = render_index_html_with(
            base,
            Some("tok-ok"),
            Some("javascript:alert(1)"),
            Some("ftp://ui.example.invalid"),
        );
        let bh = std::str::from_utf8(&bad_host).unwrap();
        assert!(!bh.contains("posthog-host"));
        assert!(!bh.contains("posthog-ui-host"));
        assert!(bh.contains("posthog-token"));
    }
}
