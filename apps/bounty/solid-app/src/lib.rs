//! Fortitude Bug Bounty (`bounty.fortitude.grexie.com`) — Solid Hosted WASI Preview 2 Server.
//!
//! Strict security posture (`FIP-120`, `v0.9.5`):
//! - `script-src 'self'` — ZERO third-origin `<script>` tags, ZERO analytics/replay scripts.
//! - Unified Post-Quantum Keys (`ML-KEM-1024 + X25519` triage encryption & `ML-DSA-65` signing)
//!   with zero-downtime key rotation and cross-signed key history at `/.well-known/bounty-keys`.
//! - Separate DB at-rest encryption keyring (`storage_crypto`) providing double-layer encryption
//!   plus zero-downtime `rewrap-db` migration.
//! - Anonymous WebAuthn passkey auth & 72-hour cancellable recovery (NO PRF wallet derivation)
//!   + Grexie Treasury passkey admin auth bound to `GrexieAuthorityRegistryProxy` `authorityEpoch`.
//! - Pre-mainnet durable `solid-storage` + `BlockTSA` timestamping + Post-Genesis Mainnet Cutover.
//! - Researcher MCP (`/mcp`, OAuth 2.1 + PKCE + RFC 8628 Device Flow) & Admin MCP (`/mcp/admin`).

pub mod anchoring;
pub mod auth;
pub mod bounty;
pub mod crypto;
pub mod mcp_admin;
pub mod mcp_researcher;
pub mod mldsa65_fast;
pub mod notify;
pub mod nova;
pub mod oauth;
pub mod profiles;
pub mod runtime;
pub mod storage_crypto;
pub mod store;

#[cfg(test)]
mod tests;

#[cfg(target_arch = "wasm32")]
wit_bindgen::generate!({
    path: "wit/db.wit",
    world: "db-host",
});

include!(concat!(env!("OUT_DIR"), "/embedded_dist.rs"));

use serde_json::{json, Value};

pub const SESSION_COOKIE_NAME: &str = "bounty_session";
pub const MAX_API_BODY_BYTES: usize = 3 * 1024 * 1024;
pub const MAX_MCP_BODY_BYTES: usize = 1024 * 1024;

/// Strict CSP: `script-src 'self'` with ZERO third-origin `<script>` tags and ZERO analytics!
/// Always enforced on sensitive routes (`/auth`, `/oauth/*`, `/device`, `/dashboard`, `/admin`, `/api/*`, `/mcp*`).
pub const STRICT_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' https://blocktsa.com https://honeypot.grexie.com wss://honeypot.grexie.com https://rpc.testnet-maranaia.fortitude.grexie.com https://rpc.mainnet.fortitude.grexie.com; worker-src 'self'; font-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

/// Public informational & submission CSP allowing Grexie Support widget (`hello.grexie.com/support.js`)
/// ONLY on `/`, `/disclosures`, `/r/*`, and `/submit`.
pub const PUBLIC_CSP: &str = "default-src 'self'; script-src 'self' https://hello.grexie.com; style-src 'self' 'unsafe-inline' https://hello.grexie.com; img-src 'self' data: https:; connect-src 'self' https://blocktsa.com https://honeypot.grexie.com wss://honeypot.grexie.com https://rpc.testnet-maranaia.fortitude.grexie.com https://rpc.mainnet.fortitude.grexie.com https://hello.grexie.com wss://hello.grexie.com; worker-src 'self'; font-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

pub const SUPPORT_WIDGET_SCRIPT: &str =
    r#"<script src="https://hello.grexie.com/support.js" async></script>"#;

/// Returns `true` ONLY for public/submission HTML routes permitted to load `hello.grexie.com/support.js`
/// under `PUBLIC_CSP` (`/`, `/disclosures`, `/r/*`, `/submit`). All other routes fail closed to `STRICT_CSP`!
pub fn is_public_support_html_path(path: &str) -> bool {
    let clean = path.trim_end_matches('/');
    clean.is_empty()
        || clean == "/index.html"
        || clean == "/disclosures"
        || clean.starts_with("/disclosures/")
        || clean == "/submit"
        || clean.starts_with("/submit/")
        || clean.starts_with("/r/")
}

/// Returns `true` for all sensitive routes (`/auth`, `/oauth/*`, `/device`, `/dashboard`, `/admin`,
/// `/api/*`, `/mcp*`, `/.well-known/*`, and any non-allowlisted route) which MUST strictly enforce
/// `STRICT_CSP` (`script-src 'self'`) with ZERO third-origin scripts.
pub fn is_sensitive_csp_path(path: &str) -> bool {
    !is_public_support_html_path(path)
}

#[derive(Debug, Clone)]
pub struct AppRequest {
    pub method: String,
    pub path: String,
    pub query: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl AppRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Debug, Clone)]
pub struct AppResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl AppResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

fn security_headers_with_csp(
    content_type: &str,
    cache_control: &str,
    body_len: usize,
    csp: &str,
) -> Vec<(String, String)> {
    vec![
        ("content-type".to_string(), content_type.to_string()),
        ("content-length".to_string(), body_len.to_string()),
        ("cache-control".to_string(), cache_control.to_string()),
        ("content-security-policy".to_string(), csp.to_string()),
        ("x-content-type-options".to_string(), "nosniff".to_string()),
        ("x-frame-options".to_string(), "DENY".to_string()),
        ("referrer-policy".to_string(), "no-referrer".to_string()),
        (
            "permissions-policy".to_string(),
            "camera=(), microphone=(), geolocation=()".to_string(),
        ),
    ]
}

fn default_security_headers(content_type: &str, cache_control: &str, body_len: usize) -> Vec<(String, String)> {
    // Always fail closed to STRICT_CSP (ignoring any env override!) for API/MCP/sensitive responses.
    security_headers_with_csp(content_type, cache_control, body_len, STRICT_CSP)
}

fn bytes_resp_with_csp(
    status: u16,
    content_type: &str,
    cache_control: &str,
    csp: &str,
    body: Vec<u8>,
) -> AppResponse {
    let headers = security_headers_with_csp(content_type, cache_control, body.len(), csp);
    AppResponse { status, headers, body }
}

fn json_resp(status: u16, cache_control: &str, val: &Value) -> AppResponse {
    let body = serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec());
    let headers = default_security_headers("application/json; charset=utf-8", cache_control, body.len());
    AppResponse { status, headers, body }
}

fn json_resp_with_extra(
    status: u16,
    cache_control: &str,
    val: &Value,
    extra_headers: &[(&str, &str)],
) -> AppResponse {
    let mut r = json_resp(status, cache_control, val);
    for (k, v) in extra_headers {
        r.headers.push((k.to_ascii_lowercase(), (*v).to_string()));
    }
    r
}

fn bytes_resp(status: u16, content_type: &str, cache_control: &str, body: Vec<u8>) -> AppResponse {
    let headers = default_security_headers(content_type, cache_control, body.len());
    AppResponse { status, headers, body }
}

fn extract_cookie_session(req: &AppRequest) -> Option<String> {
    for (k, v) in &req.headers {
        if k.eq_ignore_ascii_case("cookie") {
            for part in v.split(';') {
                if let Some((ck, cv)) = part.trim().split_once('=') {
                    if ck.trim() == SESSION_COOKIE_NAME {
                        let tok = cv.trim();
                        if !tok.is_empty() && tok.len() <= 512 {
                            return Some(tok.to_string());
                        }
                    }
                }
            }
        }
    }
    None
}

fn extract_bearer_token(req: &AppRequest) -> Option<String> {
    req.header("authorization")
        .and_then(|h| {
            h.trim()
                .strip_prefix("Bearer ")
                .or_else(|| h.trim().strip_prefix("bearer "))
        })
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn make_session_cookie(token: &str, max_age_secs: u64) -> String {
    format!(
        "{SESSION_COOKIE_NAME}={token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age={max_age_secs}"
    )
}

fn require_researcher_session(req: &AppRequest) -> Result<auth::SessionContext, AppResponse> {
    let tok = extract_cookie_session(req)
        .or_else(|| extract_bearer_token(req))
        .ok_or_else(|| json_resp(401, "no-store", &json!({ "error": "authentication required" })))?;
    let sess = auth::verify_session_token(&tok)
        .map_err(|e| json_resp(401, "no-store", &json!({ "error": e })))?;
    if sess.role != "researcher" {
        return Err(json_resp(
            403,
            "no-store",
            &json!({ "error": "researcher account required" }),
        ));
    }
    Ok(sess)
}

fn require_any_session(req: &AppRequest) -> Result<auth::SessionContext, AppResponse> {
    let tok = extract_cookie_session(req)
        .or_else(|| extract_bearer_token(req))
        .ok_or_else(|| json_resp(401, "no-store", &json!({ "error": "authentication required" })))?;
    auth::verify_session_token(&tok)
        .map_err(|e| json_resp(401, "no-store", &json!({ "error": e })))
}

fn require_admin_session(req: &AppRequest) -> Result<auth::SessionContext, AppResponse> {
    if let Some(bearer) = extract_bearer_token(req) {
        if let Ok(sess) = auth::verify_admin_mcp_token(&bearer) {
            return Ok(sess);
        }
        if let Ok(sess) = auth::verify_session_token(&bearer) {
            if sess.role == "grexie_treasury_admin" {
                return Ok(sess);
            }
        }
    }
    if let Some(ck) = extract_cookie_session(req) {
        match auth::verify_session_token(&ck) {
            Ok(sess) if sess.role == "grexie_treasury_admin" => return Ok(sess),
            Ok(_) => {
                return Err(json_resp(
                    403,
                    "no-store",
                    &json!({ "error": "Grexie Treasury admin role required" }),
                ))
            }
            Err(e) => return Err(json_resp(401, "no-store", &json!({ "error": e }))),
        }
    }
    Err(json_resp(
        401,
        "no-store",
        &json!({ "error": "Grexie Treasury admin authentication required" }),
    ))
}

fn parse_json_body(req: &AppRequest) -> Result<Value, AppResponse> {
    if req.body.is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_slice(&req.body)
        .map_err(|_| json_resp(400, "no-store", &json!({ "error": "invalid JSON request body" })))
}

fn parse_form_or_json_body(req: &AppRequest) -> Result<Value, AppResponse> {
    if req.body.is_empty() {
        return Ok(json!({}));
    }
    if let Ok(v) = serde_json::from_slice::<Value>(&req.body) {
        return Ok(v);
    }
    let s = String::from_utf8_lossy(&req.body);
    let mut map = serde_json::Map::new();
    for pair in s.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(url_decode(k), Value::String(url_decode(v)));
        }
    }
    Ok(Value::Object(map))
}

fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let Ok(h) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                    if let Ok(b) = u8::from_str_radix(h, 16) {
                        out.push(b);
                        i += 3;
                        continue;
                    }
                }
                out.push(b'%');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn bounty_err_resp(e: bounty::BountyError) -> AppResponse {
    let status = e.status_code();
    let body_json = e.to_json();
    if let Some(ra) = e.retry_after_secs() {
        let ra_s = ra.to_string();
        json_resp_with_extra(status, "no-store", &body_json, &[("retry-after", &ra_s)])
    } else {
        json_resp(status, "no-store", &body_json)
    }
}

/// Core target-agnostic HTTP request router (exercised identically by WASI P2 & native tests).
pub fn dispatch_request(req: AppRequest) -> AppResponse {
    let method = req.method.to_ascii_uppercase();
    let path = req.path.as_str();

    // CORS preflight for MCP & well-known discovery endpoints
    if method == "OPTIONS" {
        if path == "/mcp"
            || path == "/mcp/admin"
            || path.starts_with("/.well-known/")
            || path.starts_with("/oauth/")
            || path == "/skill/SKILL.md"
        {
            let mut r = bytes_resp(204, "text/plain", "no-store", Vec::new());
            r.headers.push(("access-control-allow-origin".into(), "*".into()));
            r.headers.push((
                "access-control-allow-methods".into(),
                "GET, POST, DELETE, OPTIONS".into(),
            ));
            r.headers.push((
                "access-control-allow-headers".into(),
                "Content-Type, Authorization, Mcp-Session-Id, MCP-Protocol-Version".into(),
            ));
            r.headers.push((
                "access-control-expose-headers".into(),
                "WWW-Authenticate".into(),
            ));
            return r;
        }
        return bytes_resp(204, "text/plain", "no-store", Vec::new());
    }

    // 1. Health & Public Well-Known Endpoints
    if path == "/healthz" {
        let ps = anchoring::load_phase_state();
        return json_resp(
            200,
            "no-store",
            &json!({
                "ok": true,
                "service": "fortitude-bounty",
                "domain": auth::rp_id(),
                "version": "0.9.5",
                "fip": "FIP-120",
                "phase": ps.phase,
                "chain_binding": ps.chain_binding,
                "runtime": "solid-hosted-wasip2",
            }),
        );
    }

    if path == "/.well-known/bounty-keys" {
        return match crypto::build_well_known_bounty_keys() {
            Ok(doc) => json_resp_with_extra(
                200,
                "public, max-age=60",
                &doc,
                &[("access-control-allow-origin", "*")],
            ),
            Err(e) if e == "KEY_WARMUP_IN_PROGRESS" => json_resp_with_extra(
                503,
                "no-store",
                &json!({ "error": "initializing_pq_keys", "retry_after_seconds": 1 }),
                &[("retry-after", "1"), ("access-control-allow-origin", "*")],
            ),
            Err(e) => json_resp(500, "no-store", &json!({ "error": e })),
        };
    }

    if path == "/.well-known/oauth-protected-resource"
        || path == "/.well-known/oauth-protected-resource/mcp"
    {
        return json_resp_with_extra(
            200,
            "public, max-age=300",
            &oauth::protected_resource_metadata(),
            &[("access-control-allow-origin", "*")],
        );
    }

    if path == "/.well-known/oauth-authorization-server" {
        return json_resp_with_extra(
            200,
            "public, max-age=300",
            &oauth::authorization_server_metadata(),
            &[("access-control-allow-origin", "*")],
        );
    }

    if path == "/skill/SKILL.md" || path == "/SKILL.md" || path == "/.well-known/skill.md" {
        let mut r = bytes_resp(
            200,
            "text/markdown; charset=utf-8",
            "public, max-age=300",
            mcp_researcher::SKILL_MD.as_bytes().to_vec(),
        );
        r.headers.push(("access-control-allow-origin".into(), "*".into()));
        return r;
    }

    if path == "/api/config" {
        return json_resp(200, "no-store", &bounty::program_policy_config());
    }

    if path == "/api/pools" && method == "GET" {
        return match bounty::pool_balances_snapshot() {
            Ok(v) => json_resp(200, "no-store", &v),
            Err(e) => json_resp(500, "no-store", &json!({ "error": e })),
        };
    }

    if path == "/api/disclosures" && method == "GET" {
        return match (bounty::list_public_disclosures(), bounty::list_public_tips()) {
            (Ok(list), Ok(tips)) => json_resp(
                200,
                "public, max-age=30",
                &json!({ "disclosures": list, "tips": tips }),
            ),
            (Err(e), _) | (_, Err(e)) => json_resp(500, "no-store", &json!({ "error": e })),
        };
    }

    if path == "/api/submissions" && method == "GET" {
        let filter_param = req
            .query
            .split('&')
            .filter_map(|pair| pair.split_once('='))
            .find(|(k, _)| *k == "filter")
            .map(|(_, v)| url_decode(v));
        return match bounty::list_public_submissions_ledger(filter_param.as_deref()) {
            Ok(ledger) => json_resp(200, "public, max-age=15", &ledger),
            Err(e) => json_resp(500, "no-store", &json!({ "error": e })),
        };
    }

    // Public Pseudonymous Researcher Profile API (`/api/profiles/<handle>`)
    if let Some(handle) = path.strip_prefix("/api/profiles/") {
        if method == "GET" && !handle.contains('/') {
            return match profiles::lookup_public_profile(handle) {
                Ok(profiles::PublicProfileLookup::Found(v)) => json_resp(200, "no-store", &v),
                Ok(profiles::PublicProfileLookup::Redirect { to_handle, until_ms }) => json_resp(
                    200,
                    "no-store",
                    &json!({
                        "redirect": true,
                        "to_handle": to_handle,
                        "to_url": format!("/r/{to_handle}"),
                        "redirect_until_ms": until_ms,
                    }),
                ),
                Ok(profiles::PublicProfileLookup::NotFound) => {
                    json_resp(404, "no-store", &json!({ "error": "profile not found" }))
                }
                Err(e) => json_resp(500, "no-store", &json!({ "error": e })),
            };
        }
    }

    // 2. Role-Aware OAuth 2.1 MCP (`/mcp`) & Dedicated Admin MCP (`/mcp/admin`)
    if path == "/mcp" {
        if method == "GET" {
            return match mcp_researcher::authenticate_mcp_bearer(req.header("authorization")) {
                Ok(caller) => json_resp_with_extra(
                    200,
                    "no-store",
                    &mcp_researcher::mcp_info_json_for_caller(&caller),
                    &[("access-control-allow-origin", "*")],
                ),
                Err(_) => {
                    let wa = mcp_researcher::www_authenticate_unauthorized();
                    json_resp_with_extra(
                        401,
                        "no-store",
                        &mcp_researcher::unauthorized_mcp_body(),
                        &[
                            ("www-authenticate", &wa),
                            ("access-control-expose-headers", "WWW-Authenticate"),
                            ("access-control-allow-origin", "*"),
                        ],
                    )
                }
            };
        }
        if method != "POST" {
            return json_resp(405, "no-store", &json!({ "error": "use POST /mcp" }));
        }
        if req.body.len() > MAX_MCP_BODY_BYTES {
            return json_resp(413, "no-store", &json!({ "error": "MCP payload too large" }));
        }
        let mcp_res = mcp_researcher::handle_jsonrpc(&req.body, req.header("authorization"));
        let mut r = bytes_resp(
            mcp_res.status,
            "application/json; charset=utf-8",
            "no-store",
            mcp_res.body.unwrap_or_default(),
        );
        if let Some(wa) = mcp_res.www_authenticate {
            r.headers.push(("www-authenticate".into(), wa));
            r.headers
                .push(("access-control-expose-headers".into(), "WWW-Authenticate".into()));
        }
        r.headers.push(("access-control-allow-origin".into(), "*".into()));
        return r;
    }

    if path == "/mcp/admin" {
        let cookie_tok = extract_cookie_session(&req);
        if method == "GET" {
            let authed = mcp_admin::authenticate_admin(
                req.header("authorization"),
                cookie_tok.as_deref(),
            )
            .is_ok();
            if !authed {
                let wa = mcp_researcher::www_authenticate_unauthorized();
                return json_resp_with_extra(
                    401,
                    "no-store",
                    &mcp_researcher::unauthorized_mcp_body(),
                    &[
                        ("www-authenticate", &wa),
                        ("access-control-expose-headers", "WWW-Authenticate"),
                        ("access-control-allow-origin", "*"),
                    ],
                );
            }
            return json_resp_with_extra(
                200,
                "no-store",
                &mcp_admin::mcp_admin_info_json(),
                &[("access-control-allow-origin", "*")],
            );
        }
        if method != "POST" {
            return json_resp(405, "no-store", &json!({ "error": "use POST /mcp/admin" }));
        }
        if req.body.len() > MAX_MCP_BODY_BYTES {
            return json_resp(413, "no-store", &json!({ "error": "MCP payload too large" }));
        }
        let mcp_res =
            mcp_admin::handle_jsonrpc(&req.body, req.header("authorization"), cookie_tok.as_deref());
        let mut r = bytes_resp(
            mcp_res.status,
            "application/json; charset=utf-8",
            "no-store",
            mcp_res.body.unwrap_or_default(),
        );
        if let Some(wa) = mcp_res.www_authenticate {
            r.headers.push(("www-authenticate".into(), wa));
            r.headers
                .push(("access-control-expose-headers".into(), "WWW-Authenticate".into()));
        }
        r.headers.push(("access-control-allow-origin".into(), "*".into()));
        return r;
    }

    // Authenticated RFC 8628 device code preview (`/device` consent screen shows requested scopes)
    if path == "/api/oauth/device" && method == "GET" {
        let _sess = match require_any_session(&req) {
            Ok(s) => s,
            Err(r) => return r,
        };
        let mut uc = String::new();
        for pair in req.query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == "user_code" {
                    uc = url_decode(v);
                }
            }
        }
        return match oauth::lookup_device_code_for_consent(&uc) {
            Ok(v) => json_resp(200, "no-store", &v),
            Err(e) => json_resp(400, "no-store", &json!({ "error": e })),
        };
    }

    // Public OAuth 2.1 client consent lookup (`[H-2]` — returns 400 unless client_id is registered
    // AND redirect_uri matches its allowlist exactly)
    if path == "/api/oauth/client" && method == "GET" {
        let mut cid = String::new();
        let mut redir = String::new();
        for pair in req.query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == "client_id" {
                    cid = url_decode(v);
                } else if k == "redirect_uri" {
                    redir = url_decode(v);
                }
            }
        }
        return match oauth::lookup_registered_client_for_consent(&cid, &redir) {
            Ok(v) => json_resp(200, "no-store", &v),
            Err(e) => json_resp(400, "no-store", &json!({ "error": e })),
        };
    }

    // 3. OAuth 2.1 + PKCE + RFC 8628 Device Flow Endpoints
    if path == "/oauth/register" && method == "POST" {
        let body = match parse_json_body(&req) {
            Ok(b) => b,
            Err(r) => return r,
        };
        return match oauth::register_client(&body) {
            Ok(v) => json_resp_with_extra(201, "no-store", &v, &[("access-control-allow-origin", "*")]),
            Err(e) => json_resp(400, "no-store", &json!({ "error": e })),
        };
    }

    if path == "/oauth/authorize" && method == "POST" {
        let sess = match require_any_session(&req) {
            Ok(s) => s,
            Err(r) => return r,
        };
        let body = match parse_json_body(&req) {
            Ok(b) => b,
            Err(r) => return r,
        };
        return match oauth::approve_authorization_code(&sess.account_id, &body) {
            Ok(v) => json_resp(200, "no-store", &v),
            Err(e) => json_resp(400, "no-store", &json!({ "error": e })),
        };
    }

    if path == "/oauth/device" && method == "POST" {
        let body = match parse_form_or_json_body(&req) {
            Ok(b) => b,
            Err(r) => return r,
        };
        return match oauth::start_device_flow(&body) {
            Ok(v) => json_resp_with_extra(200, "no-store", &v, &[("access-control-allow-origin", "*")]),
            Err(e) => json_resp(400, "no-store", &json!({ "error": e })),
        };
    }

    if path == "/oauth/device/approve" && method == "POST" {
        let sess = match require_any_session(&req) {
            Ok(s) => s,
            Err(r) => return r,
        };
        let body = match parse_json_body(&req) {
            Ok(b) => b,
            Err(r) => return r,
        };
        let uc = body.get("user_code").and_then(Value::as_str).unwrap_or("");
        let scopes: Option<Vec<String>> = body.get("scopes").and_then(Value::as_array).map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(|s| s.to_string())
                .collect()
        });
        return match oauth::approve_device_code(&sess.account_id, uc, scopes.as_deref()) {
            Ok(v) => json_resp(200, "no-store", &v),
            Err(e) => json_resp(400, "no-store", &json!({ "error": e })),
        };
    }

    if path == "/oauth/token" && method == "POST" {
        let body = match parse_form_or_json_body(&req) {
            Ok(b) => b,
            Err(r) => return r,
        };
        return match oauth::exchange_token(&body) {
            Ok(v) => json_resp_with_extra(200, "no-store", &v, &[("access-control-allow-origin", "*")]),
            Err(e) => json_resp_with_extra(
                400,
                "no-store",
                &json!({ "error": e }),
                &[("access-control-allow-origin", "*")],
            ),
        };
    }

    if path == "/oauth/revoke" && method == "POST" {
        let body = match parse_form_or_json_body(&req) {
            Ok(b) => b,
            Err(r) => return r,
        };
        if let Some(tok) = body.get("token").and_then(Value::as_str) {
            let _ = oauth::revoke_raw_token(tok);
        }
        return json_resp(200, "no-store", &json!({ "ok": true }));
    }

    // 4. WebAuthn Passkey Auth, Recovery & Account Security Endpoints
    if path == "/api/auth/register/start" && method == "POST" {
        return match auth::register_researcher_start() {
            Ok(v) => json_resp(200, "no-store", &v),
            Err(e) => json_resp(500, "no-store", &json!({ "error": e })),
        };
    }

    if path == "/api/auth/register/finish" && method == "POST" {
        let body = match parse_json_body(&req) {
            Ok(b) => b,
            Err(r) => return r,
        };
        return match auth::register_researcher_finish(&body) {
            Ok((tok, v)) => {
                let cookie = make_session_cookie(&tok, auth::SESSION_TTL_MS / 1000);
                json_resp_with_extra(200, "no-store", &v, &[("set-cookie", &cookie)])
            }
            Err(e) => json_resp(400, "no-store", &json!({ "error": e })),
        };
    }

    if path == "/api/auth/login/start" && method == "POST" {
        return match auth::login_start("researcher") {
            Ok(v) => json_resp(200, "no-store", &v),
            Err(e) => json_resp(500, "no-store", &json!({ "error": e })),
        };
    }

    if path == "/api/auth/login/finish" && method == "POST" {
        let body = match parse_json_body(&req) {
            Ok(b) => b,
            Err(r) => return r,
        };
        return match auth::login_finish(&body, false) {
            Ok((tok, v)) => {
                let ttl_secs = if v.get("role").and_then(Value::as_str) == Some("grexie_treasury_admin") {
                    auth::ADMIN_SESSION_TTL_MS / 1000
                } else {
                    auth::SESSION_TTL_MS / 1000
                };
                let cookie = make_session_cookie(&tok, ttl_secs);
                json_resp_with_extra(200, "no-store", &v, &[("set-cookie", &cookie)])
            }
            Err(e) => json_resp(401, "no-store", &json!({ "error": e })),
        };
    }

    if path == "/api/auth/admin/status" && method == "GET" {
        let setup_complete = auth::is_admin_setup_complete().unwrap_or(true);
        return json_resp(200, "no-store", &json!({ "setup_complete": setup_complete }));
    }

    if path == "/api/auth/admin/register/start" && method == "POST" {
        return match auth::register_admin_start() {
            Ok(v) => json_resp(200, "no-store", &v),
            Err(e) => json_resp(400, "no-store", &json!({ "error": e })),
        };
    }

    if path == "/api/auth/admin/register/finish" && method == "POST" {
        let body = match parse_json_body(&req) {
            Ok(b) => b,
            Err(r) => return r,
        };
        return match auth::register_admin_finish(&body) {
            Ok((tok, v)) => {
                let cookie = make_session_cookie(&tok, auth::ADMIN_SESSION_TTL_MS / 1000);
                json_resp_with_extra(200, "no-store", &v, &[("set-cookie", &cookie)])
            }
            Err(e) => json_resp(401, "no-store", &json!({ "error": e })),
        };
    }

    if path == "/api/auth/admin/login/start" && method == "POST" {
        return match auth::login_start("grexie_treasury_admin") {
            Ok(v) => json_resp(200, "no-store", &v),
            Err(e) => json_resp(500, "no-store", &json!({ "error": e })),
        };
    }

    if path == "/api/auth/admin/login/finish" && method == "POST" {
        let body = match parse_json_body(&req) {
            Ok(b) => b,
            Err(r) => return r,
        };
        return match auth::login_finish(&body, true) {
            Ok((tok, v)) => {
                let cookie = make_session_cookie(&tok, auth::ADMIN_SESSION_TTL_MS / 1000);
                json_resp_with_extra(200, "no-store", &v, &[("set-cookie", &cookie)])
            }
            Err(e) => json_resp(401, "no-store", &json!({ "error": e })),
        };
    }

    if path == "/api/auth/logout" && method == "POST" {
        if let Some(tok) = extract_cookie_session(&req) {
            let _ = auth::revoke_session_token(&tok);
        }
        let clear = make_session_cookie("", 0);
        return json_resp_with_extra(200, "no-store", &json!({ "ok": true }), &[("set-cookie", &clear)]);
    }

    if path == "/api/auth/me" && method == "GET" {
        let sess = match require_any_session(&req) {
            Ok(s) => s,
            Err(r) => return r,
        };
        let sec = auth::account_security_summary(&sess.account_id).unwrap_or(json!({}));
        let prof = profiles::load_profile(&sess.account_id).ok().flatten();
        let rl = if sess.role == "researcher" {
            bounty::rate_limit_snapshot_json(&sess.account_id).ok()
        } else {
            None
        };
        let tokens = oauth::list_tokens_for_account(&sess.account_id).unwrap_or_default();
        return json_resp(
            200,
            "no-store",
            &json!({
                "session": sess,
                "security": sec,
                "profile": prof,
                "rate_limits": rl,
                "oauth_tokens": tokens,
            }),
        );
    }

    if path == "/api/auth/challenge" && method == "POST" {
        let sess = match require_any_session(&req) {
            Ok(s) => s,
            Err(r) => return r,
        };
        let body = match parse_json_body(&req) {
            Ok(b) => b,
            Err(r) => return r,
        };
        let purpose = body
            .get("purpose")
            .and_then(Value::as_str)
            .unwrap_or("account_action");
        let action = body.get("action").and_then(Value::as_str).unwrap_or("");
        let digest = body
            .get("action_digest_hex")
            .and_then(Value::as_str)
            .unwrap_or("");
        return match auth::create_webauthn_challenge(purpose, Some(&sess.account_id), action, digest) {
            Ok(v) => json_resp(200, "no-store", &v),
            Err(e) => json_resp(400, "no-store", &json!({ "error": e })),
        };
    }

    if path == "/api/auth/passkeys/add" && method == "POST" {
        let sess = match require_any_session(&req) {
            Ok(s) => s,
            Err(r) => return r,
        };
        let body = match parse_json_body(&req) {
            Ok(b) => b,
            Err(r) => return r,
        };
        return match auth::add_passkey(&sess.account_id, &body) {
            Ok(v) => json_resp(200, "no-store", &v),
            Err(e) => json_resp(400, "no-store", &json!({ "error": e })),
        };
    }

    if path == "/api/auth/passkeys/remove" && method == "POST" {
        let sess = match require_any_session(&req) {
            Ok(s) => s,
            Err(r) => return r,
        };
        let body = match parse_json_body(&req) {
            Ok(b) => b,
            Err(r) => return r,
        };
        return match auth::remove_passkey(&sess.account_id, &body) {
            Ok(v) => json_resp(200, "no-store", &v),
            Err(e) => json_resp(400, "no-store", &json!({ "error": e })),
        };
    }

    if path == "/api/auth/recovery-codes/generate" && method == "POST" {
        let sess = match require_any_session(&req) {
            Ok(s) => s,
            Err(r) => return r,
        };
        let body = match parse_json_body(&req) {
            Ok(b) => b,
            Err(r) => return r,
        };
        let confirm = body.get("confirm_assertion").unwrap_or(&Value::Null);
        return match auth::generate_recovery_codes(&sess.account_id, confirm) {
            Ok(v) => json_resp(200, "no-store", &v),
            Err(e) => json_resp(400, "no-store", &json!({ "error": e })),
        };
    }

    if path == "/api/auth/recovery/challenge" && method == "POST" {
        let body = match parse_json_body(&req) {
            Ok(b) => b,
            Err(r) => return r,
        };
        let aid = body.get("account_id").and_then(Value::as_str).unwrap_or("");
        return match auth::create_webauthn_challenge("recovery_register", Some(aid), "recovery", "") {
            Ok(v) => json_resp(200, "no-store", &v),
            Err(e) => json_resp(400, "no-store", &json!({ "error": e })),
        };
    }

    if path == "/api/auth/recovery/initiate" && method == "POST" {
        let body = match parse_json_body(&req) {
            Ok(b) => b,
            Err(r) => return r,
        };
        return match auth::initiate_recovery(&body) {
            Ok(v) => json_resp(200, "no-store", &v),
            Err(e) => json_resp(400, "no-store", &json!({ "error": e })),
        };
    }

    if path == "/api/auth/recovery/cancel" && method == "POST" {
        let sess = match require_researcher_session(&req) {
            Ok(s) => s,
            Err(r) => return r,
        };
        let body = match parse_json_body(&req) {
            Ok(b) => b,
            Err(r) => return r,
        };
        let confirm = body.get("confirm_assertion").unwrap_or(&Value::Null);
        return match auth::cancel_recovery(&sess.account_id, confirm) {
            Ok(v) => json_resp(200, "no-store", &v),
            Err(e) => json_resp(400, "no-store", &json!({ "error": e })),
        };
    }

    if path == "/api/auth/recovery/complete" && method == "POST" {
        let body = match parse_json_body(&req) {
            Ok(b) => b,
            Err(r) => return r,
        };
        let aid = body.get("account_id").and_then(Value::as_str).unwrap_or("");
        let rid = body.get("recovery_id").and_then(Value::as_str).unwrap_or("");
        return match auth::complete_recovery(aid, rid) {
            Ok(v) => json_resp(200, "no-store", &v),
            Err(e) => json_resp(400, "no-store", &json!({ "error": e })),
        };
    }

    if path == "/api/auth/account/delete" && method == "POST" {
        let sess = match require_researcher_session(&req) {
            Ok(s) => s,
            Err(r) => return r,
        };
        let body = match parse_json_body(&req) {
            Ok(b) => b,
            Err(r) => return r,
        };
        let confirm = body.get("confirm_assertion").unwrap_or(&Value::Null);
        let anon = body
            .get("anonymize_prior_credits")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        return match auth::delete_researcher_account(&sess.account_id, confirm, anon) {
            Ok(v) => {
                let clear = make_session_cookie("", 0);
                json_resp_with_extra(200, "no-store", &v, &[("set-cookie", &clear)])
            }
            Err(e) => json_resp(400, "no-store", &json!({ "error": e })),
        };
    }

    if path == "/api/oauth/tokens/revoke" && method == "POST" {
        let sess = match require_any_session(&req) {
            Ok(s) => s,
            Err(r) => return r,
        };
        let body = match parse_json_body(&req) {
            Ok(b) => b,
            Err(r) => return r,
        };
        let tid = body.get("token_id").and_then(Value::as_str).unwrap_or("");
        return match oauth::revoke_token_by_id(&sess.account_id, tid) {
            Ok(ok) => json_resp(200, "no-store", &json!({ "ok": ok })),
            Err(e) => json_resp(400, "no-store", &json!({ "error": e })),
        };
    }

    // 5. Researcher Portal APIs (`/api/reports*`, `/api/profile`)
    if path == "/api/reports" && method == "GET" {
        let sess = match require_researcher_session(&req) {
            Ok(s) => s,
            Err(r) => return r,
        };
        return match bounty::load_reports_for_account(&sess.account_id) {
            Ok(list) => {
                let summaries: Vec<Value> = list.iter().map(bounty::researcher_report_summary).collect();
                json_resp(
                    200,
                    "no-store",
                    &json!({
                        "reports": summaries,
                        "rate_limits": bounty::rate_limit_snapshot_json(&sess.account_id).unwrap_or(json!({})),
                    }),
                )
            }
            Err(e) => json_resp(500, "no-store", &json!({ "error": e })),
        };
    }

    if path == "/api/reports" && method == "POST" {
        let sess = match require_researcher_session(&req) {
            Ok(s) => s,
            Err(r) => return r,
        };
        let body = match parse_json_body(&req) {
            Ok(b) => b,
            Err(r) => return r,
        };
        return match bounty::submit_report(&sess.account_id, &body) {
            Ok(v) => json_resp(201, "no-store", &v),
            Err(e) => bounty_err_resp(e),
        };
    }

    if let Some(rest) = path.strip_prefix("/api/reports/") {
        let parts: Vec<&str> = rest.split('/').collect();
        if parts.len() == 1 && !parts[0].is_empty() && method == "GET" {
            let rid = parts[0];
            let sess = match require_researcher_session(&req) {
                Ok(s) => s,
                Err(r) => return r,
            };
            return match bounty::get_researcher_report_detail(&sess.account_id, rid) {
                Ok(v) => json_resp(200, "no-store", &v),
                Err(e) => bounty_err_resp(e),
            };
        }
        if parts.len() == 2 {
            let rid = parts[0];
            let sub = parts[1];
            let sess = match require_researcher_session(&req) {
                Ok(s) => s,
                Err(r) => return r,
            };
            match (method.as_str(), sub) {
                ("GET", "receipt") => {
                    return match bounty::build_researcher_receipt(&sess.account_id, rid) {
                        Ok(v) => json_resp(200, "no-store", &v),
                        Err(e) => bounty_err_resp(e),
                    };
                }
                ("POST", "attachments") => {
                    let body = match parse_json_body(&req) {
                        Ok(b) => b,
                        Err(r) => return r,
                    };
                    return match bounty::attach_encrypted_file(&sess.account_id, rid, &body) {
                        Ok(v) => json_resp(201, "no-store", &v),
                        Err(e) => bounty_err_resp(e),
                    };
                }
                ("POST", "reply") => {
                    let body = match parse_json_body(&req) {
                        Ok(b) => b,
                        Err(r) => return r,
                    };
                    return match bounty::reply_to_triage(&sess.account_id, rid, &body) {
                        Ok(v) => json_resp(201, "no-store", &v),
                        Err(e) => bounty_err_resp(e),
                    };
                }
                ("POST", "amend-payout") => {
                    let body = match parse_json_body(&req) {
                        Ok(b) => b,
                        Err(r) => return r,
                    };
                    return match bounty::amend_payout_address(&sess.account_id, rid, &body) {
                        Ok(v) => json_resp(200, "no-store", &v),
                        Err(e) => bounty_err_resp(e),
                    };
                }
                ("POST", "attribution") => {
                    let body = match parse_json_body(&req) {
                        Ok(b) => b,
                        Err(r) => return r,
                    };
                    let opt_in = body.get("opt_in").and_then(Value::as_bool).unwrap_or(false);
                    return match bounty::set_report_attribution(&sess.account_id, rid, opt_in) {
                        Ok(v) => json_resp(200, "no-store", &v),
                        Err(e) => bounty_err_resp(e),
                    };
                }
                _ => {}
            }
        }
    }

    if path == "/api/profile" && method == "POST" {
        let sess = match require_researcher_session(&req) {
            Ok(s) => s,
            Err(r) => return r,
        };
        let body = match parse_json_body(&req) {
            Ok(b) => b,
            Err(r) => return r,
        };
        let handle = body.get("handle").and_then(Value::as_str);
        let bio = body.get("bio").and_then(Value::as_str);
        let links: Option<Vec<String>> = body.get("links").and_then(Value::as_array).map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(|s| s.to_string())
                .collect()
        });
        let visible = body.get("visible").and_then(Value::as_bool);
        return match profiles::update_profile(&sess.account_id, handle, bio, links.as_deref(), visible) {
            Ok(prof) => json_resp(200, "no-store", &json!({ "ok": true, "profile": prof })),
            Err(e) => json_resp(400, "no-store", &json!({ "error": e })),
        };
    }

    if path == "/api/profile/delete" && method == "POST" {
        let sess = match require_researcher_session(&req) {
            Ok(s) => s,
            Err(r) => return r,
        };
        let body = match parse_json_body(&req) {
            Ok(b) => b,
            Err(r) => return r,
        };
        let anon = body
            .get("anonymize_prior_credits")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        return match profiles::delete_profile(&sess.account_id, anon) {
            Ok(v) => json_resp(200, "no-store", &v),
            Err(e) => json_resp(400, "no-store", &json!({ "error": e })),
        };
    }

    // 6. Grexie Treasury Admin Endpoints (`/api/admin/*`)
    if path.starts_with("/api/admin/") {
        let admin = match require_admin_session(&req) {
            Ok(s) => s,
            Err(r) => return r,
        };

        if path == "/api/admin/overview" && method == "GET" {
            let phase_state = anchoring::load_phase_state();
            let active_chain_id = if phase_state.phase == "mainnet" { 4134u64 } else { 4314u64 };
            let active_bounty_contract = if active_chain_id == 4134 {
                phase_state
                    .bounty_contract_4134
                    .clone()
                    .unwrap_or_else(|| crypto::FORTITUDE_BUG_BOUNTY_PROXY_4134.to_string())
            } else {
                phase_state
                    .bounty_contract_4314
                    .clone()
                    .unwrap_or_else(|| crypto::FORTITUDE_BUG_BOUNTY_PROXY_4314.to_string())
            };
            let active_genesis_hash = hex::encode(crypto::genesis_hash_bytes_for_chain(active_chain_id));
            let reports = bounty::admin_list_reports_with_assessments().unwrap_or_default();
            let pending = bounty::list_pending_payouts().unwrap_or_default();
            let reminders = bounty::list_awaiting_publication_and_reminders().unwrap_or(json!({}));
            let batches = bounty::list_payout_batches().unwrap_or_default();
            let pending_tips = bounty::list_pending_tips().unwrap_or_default();
            let next_tip_nonce = bounty::next_tip_nonce();
            let pool_telemetry = bounty::pool_balances_snapshot().unwrap_or(json!({}));
            let tsa_batches = anchoring::list_blocktsa_batches().unwrap_or_default();
            let db_keys = storage_crypto::keyring_status_summary().unwrap_or(json!({}));
            return json_resp(
                200,
                "no-store",
                &json!({
                    "phase": phase_state,
                    "active_chain_id": active_chain_id,
                    "active_bounty_contract": active_bounty_contract,
                    "active_genesis_hash": active_genesis_hash,
                    "next_tip_nonce": next_tip_nonce,
                    "authority_epoch": admin.authority_epoch,
                    "treasury_address": admin.treasury_address,
                    "reports": reports,
                    "pending_payouts": pending,
                    "pending_tips": pending_tips,
                    "pool_telemetry": pool_telemetry,
                    "awaiting_publication_and_reminders": reminders,
                    "payout_batches": batches,
                    "blocktsa_batches": tsa_batches,
                    "db_encryption": db_keys,
                }),
            );
        }

        if path == "/api/admin/mcp-token" && method == "POST" {
            let body = match parse_json_body(&req) {
                Ok(b) => b,
                Err(r) => return r,
            };
            let assertion = body.get("passkey_assertion").unwrap_or(&Value::Null);
            return match auth::mint_admin_mcp_token(&admin, assertion) {
                Ok(v) => json_resp(200, "no-store", &v),
                Err(e) => json_resp(401, "no-store", &json!({ "error": e })),
            };
        }

        if path == "/api/admin/triage" && method == "POST" {
            let body = match parse_json_body(&req) {
                Ok(b) => b,
                Err(r) => return r,
            };
            return match bounty::record_triage_decision(&admin, &body) {
                Ok(v) => json_resp(200, "no-store", &v),
                Err(e) => bounty_err_resp(e),
            };
        }

        if let Some(rid) = path.strip_prefix("/api/admin/reports/").and_then(|s| s.strip_suffix("/decrypt")) {
            if method == "POST" {
                return match bounty::admin_decrypt_report_blob(rid) {
                    Ok(v) => json_resp(200, "no-store", &v),
                    Err(e) => bounty_err_resp(e),
                };
            }
        }

        if let Some(rid) = path.strip_prefix("/api/admin/reports/").and_then(|s| s.strip_suffix("/reassess")) {
            if method == "POST" {
                return match bounty::admin_reassess_report(rid) {
                    Ok(v) => json_resp(200, "no-store", &v),
                    Err(e) => bounty_err_resp(e),
                };
            }
        }

        if path == "/api/admin/publish" && method == "POST" {
            let body = match parse_json_body(&req) {
                Ok(b) => b,
                Err(r) => return r,
            };
            return match bounty::prepare_and_publish_disclosure(&admin, &body) {
                Ok(v) => json_resp(200, "no-store", &v),
                Err(e) => bounty_err_resp(e),
            };
        }

        if path == "/api/admin/batches/prepare" && method == "POST" {
            let body = match parse_json_body(&req) {
                Ok(b) => b,
                Err(r) => return r,
            };
            let ids: Vec<String> = body
                .get("report_ids")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).map(|s| s.to_string()).collect())
                .unwrap_or_default();
            return match bounty::prepare_payout_batch(&admin, &ids) {
                Ok(b) => json_resp(200, "no-store", &json!({ "ok": true, "batch": b })),
                Err(e) => bounty_err_resp(e),
            };
        }

        if path == "/api/admin/batches/request-authorisation" && method == "POST" {
            let body = match parse_json_body(&req) {
                Ok(b) => b,
                Err(r) => return r,
            };
            let bid = body.get("batch_id").and_then(Value::as_str).unwrap_or("");
            return match bounty::request_batch_authorisation(&admin, bid) {
                Ok(v) => json_resp(200, "no-store", &v),
                Err(e) => bounty_err_resp(e),
            };
        }

        if path == "/api/admin/blocktsa/flush" && method == "POST" {
            return match anchoring::flush_pre_mainnet_blocktsa_batch() {
                Ok(v) => json_resp(200, "no-store", &v),
                Err(e) => json_resp(502, "no-store", &json!({ "error": e })),
            };
        }

        if path == "/api/admin/blocktsa/poll" && method == "POST" {
            let body = match parse_json_body(&req) {
                Ok(b) => b,
                Err(r) => return r,
            };
            let bid = body.get("batch_id").and_then(Value::as_str).unwrap_or("");
            return match anchoring::poll_blocktsa_batch(bid) {
                Ok(b) => json_resp(200, "no-store", &json!({ "ok": true, "batch": b })),
                Err(e) => json_resp(502, "no-store", &json!({ "error": e })),
            };
        }

        if path == "/api/admin/cutover/prepare" && method == "POST" {
            let body = match parse_json_body(&req) {
                Ok(b) => b,
                Err(r) => return r,
            };
            let contract = body
                .get("bounty_contract_4134")
                .and_then(Value::as_str)
                .unwrap_or("");
            return match anchoring::prepare_mainnet_cutover(contract) {
                Ok(v) => json_resp(200, "no-store", &v),
                Err(e) => json_resp(400, "no-store", &json!({ "error": e })),
            };
        }

        if path == "/api/admin/cutover/activate" && method == "POST" {
            let body = match parse_json_body(&req) {
                Ok(b) => b,
                Err(r) => return r,
            };
            let assertion = body.get("passkey_assertion").unwrap_or(&Value::Null);
            let cutover_id = body.get("cutover_id").and_then(Value::as_str).unwrap_or("");
            let contract = body
                .get("bounty_contract_4134")
                .and_then(Value::as_str)
                .unwrap_or("");
            let import_tx = body
                .get("mainnet_import_tx_hash")
                .and_then(Value::as_str)
                .unwrap_or("");
            let finalize_tx = body
                .get("mainnet_finalize_tx_hash")
                .and_then(Value::as_str)
                .unwrap_or("");
            let digest = hex::encode(crypto::sha3_256(
                format!("cutover:{cutover_id}:{contract}:{import_tx}:{finalize_tx}").as_bytes(),
            ));
            if let Err(e) = auth::verify_fresh_admin_assertion(&admin, assertion, "cutover_activate", &digest) {
                return json_resp(401, "no-store", &json!({ "error": e }));
            }
            return match anchoring::activate_mainnet_cutover(cutover_id, contract, import_tx, finalize_tx) {
                Ok(ps) => json_resp(200, "no-store", &json!({ "ok": true, "phase_state": ps })),
                Err(e) => json_resp(400, "no-store", &json!({ "error": e })),
            };
        }

        if path == "/api/admin/keys/rewrap-db" && method == "POST" {
            return match storage_crypto::rewrap_all_db_records() {
                Ok(rep) => json_resp(200, "no-store", &json!({ "ok": true, "rewrap": rep })),
                Err(e) => json_resp(500, "no-store", &json!({ "error": e })),
            };
        }

        if path == "/api/admin/tips/schedule" && method == "POST" {
            let body = match parse_json_body(&req) {
                Ok(b) => b,
                Err(r) => return r,
            };
            return match bounty::schedule_contributor_tip(&admin, &body) {
                Ok(v) => json_resp(201, "no-store", &v),
                Err(e) => bounty_err_resp(e),
            };
        }

        if path == "/api/admin/tips" && method == "GET" {
            return match bounty::list_pending_tips() {
                Ok(tips) => json_resp(
                    200,
                    "no-store",
                    &json!({
                        "pending_tips": tips,
                        "pool_telemetry": bounty::pool_balances_snapshot().unwrap_or(json!({})),
                    }),
                ),
                Err(e) => json_resp(500, "no-store", &json!({ "error": e })),
            };
        }

        if path == "/api/admin/tips/prepare-batch" && method == "POST" {
            let body = match parse_json_body(&req) {
                Ok(b) => b,
                Err(r) => return r,
            };
            let ids: Vec<String> = body
                .get("tip_ids")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).map(|s| s.to_string()).collect())
                .unwrap_or_default();
            return match bounty::prepare_tip_batch(&admin, &ids) {
                Ok(b) => json_resp(200, "no-store", &json!({ "ok": true, "batch": b })),
                Err(e) => bounty_err_resp(e),
            };
        }

        if path == "/api/admin/pools/record-topup" && method == "POST" {
            let body = match parse_json_body(&req) {
                Ok(b) => b,
                Err(r) => return r,
            };
            let source = body.get("source").and_then(Value::as_str).unwrap_or("grants_dao_k7");
            let bucket = body.get("bucket").and_then(Value::as_str).unwrap_or("post-mainnet");
            let amount = body.get("amount_fort").and_then(Value::as_u64).unwrap_or(0);
            let tx_hash = body.get("tx_hash").and_then(Value::as_str);
            let dao_pid = body.get("dao_proposal_id").and_then(Value::as_u64);
            return match bounty::record_pool_topup(source, bucket, amount, tx_hash, dao_pid) {
                Ok(rec) => json_resp(
                    201,
                    "no-store",
                    &json!({
                        "ok": true,
                        "topup": rec,
                        "pool_telemetry": bounty::pool_balances_snapshot().unwrap_or(json!({})),
                    }),
                ),
                Err(e) => bounty_err_resp(e),
            };
        }

        return json_resp(404, "no-store", &json!({ "error": "unknown admin endpoint" }));
    }

    // 7. Embedded React SPA Static Asset & Route Serving
    if method != "GET" && method != "HEAD" {
        return bytes_resp(405, "text/plain; charset=utf-8", "no-store", b"Method Not Allowed".to_vec());
    }

    serve_spa_static(&req)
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
    } else if path.ends_with(".ico") {
        "image/x-icon"
    } else if path.ends_with(".wasm") {
        "application/wasm"
    } else if path.ends_with(".json") {
        "application/json; charset=utf-8"
    } else {
        "application/octet-stream"
    }
}

fn serve_spa_static(req: &AppRequest) -> AppResponse {
    let path = req.path.as_str();
    if path.contains("..")
        || path.contains('\0')
        || path.contains('\\')
        || path.starts_with("//")
        || path.bytes().any(|b| b <= 0x20 || b >= 0x7f)
    {
        return bytes_resp(400, "text/plain; charset=utf-8", "no-store", b"Bad Request".to_vec());
    }

    let trimmed = path.trim_start_matches('/').trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "index.html" || !trimmed.contains('.') {
        if !is_sensitive_csp_path(path) {
            let html = String::from_utf8_lossy(INDEX_HTML);
            let with_support = if let Some(pos) = html.find("</head>") {
                let mut out = String::with_capacity(html.len() + SUPPORT_WIDGET_SCRIPT.len() + 4);
                out.push_str(&html[..pos]);
                out.push_str("  ");
                out.push_str(SUPPORT_WIDGET_SCRIPT);
                out.push('\n');
                out.push_str(&html[pos..]);
                out.into_bytes()
            } else {
                INDEX_HTML.to_vec()
            };
            return bytes_resp_with_csp(
                200,
                "text/html; charset=utf-8",
                "public, max-age=60, stale-while-revalidate=300",
                PUBLIC_CSP,
                with_support,
            );
        }
        // Sensitive HTML routes (`/auth`, `/oauth/*`, `/device`, `/dashboard`, `/admin`, etc.)
        // ALWAYS serve clean `INDEX_HTML` under `STRICT_CSP` (no third-origin scripts, no-store).
        return bytes_resp_with_csp(
            200,
            "text/html; charset=utf-8",
            "no-store",
            STRICT_CSP,
            INDEX_HTML.to_vec(),
        );
    }

    if !is_safe_rel_path(trimmed) || !is_allowed_static_extension(trimmed) {
        return bytes_resp(404, "text/plain; charset=utf-8", "no-store", b"Not Found".to_vec());
    }

    let cc = if trimmed.starts_with("assets/") {
        "public, max-age=31536000, immutable"
    } else {
        "public, max-age=86400"
    };
    let accepts_gzip = req
        .header("accept-encoding")
        .map(|s| s.contains("gzip"))
        .unwrap_or(false);

    if accepts_gzip {
        if let Some(gz) = lookup_embedded_dist_gz(trimmed) {
            let mut r = bytes_resp(200, content_type_for(trimmed), cc, gz.to_vec());
            r.headers.push(("content-encoding".into(), "gzip".into()));
            r.headers.push(("vary".into(), "Accept-Encoding".into()));
            return r;
        }
    }
    if let Some(raw) = lookup_embedded_dist(trimmed) {
        return bytes_resp(200, content_type_for(trimmed), cc, raw.to_vec());
    }
    bytes_resp(404, "text/plain; charset=utf-8", "no-store", b"Not Found".to_vec())
}

// ============================================================================
// WASI Preview 2 Incoming HTTP Proxy Binding (`wasm32-wasip2`)
// ============================================================================

#[cfg(target_arch = "wasm32")]
mod wasi_http_export {
    use super::*;
    use wasi::http::types::{
        Fields, IncomingRequest, Method, OutgoingBody, OutgoingResponse, ResponseOutparam,
    };
    use wasi::io::streams::StreamError;

    struct BountyServer;

    wasi::http::proxy::export!(BountyServer);

    impl wasi::exports::http::incoming_handler::Guest for BountyServer {
        fn handle(request: IncomingRequest, response_out: ResponseOutparam) {
            let method_str = match request.method() {
                Method::Get => "GET",
                Method::Head => "HEAD",
                Method::Post => "POST",
                Method::Put => "PUT",
                Method::Delete => "DELETE",
                Method::Options => "OPTIONS",
                _ => "OTHER",
            }
            .to_string();
            let is_head = method_str == "HEAD";
            let raw_path = request.path_with_query().unwrap_or_else(|| "/".to_string());
            let (path, query) = match raw_path.split_once('?') {
                Some((p, q)) => (p.to_string(), q.to_string()),
                None => (raw_path, String::new()),
            };
            let headers: Vec<(String, String)> = request
                .headers()
                .entries()
                .into_iter()
                .filter_map(|(k, v)| Some((k.to_ascii_lowercase(), String::from_utf8(v).ok()?)))
                .collect();

            let body = match read_body(&request, MAX_API_BODY_BYTES) {
                Ok(b) => b,
                Err(msg) => {
                    write_wasi_response(
                        response_out,
                        json_resp(413, "no-store", &json!({ "error": msg })),
                        is_head,
                    );
                    return;
                }
            };

            let app_req = AppRequest {
                method: method_str,
                path,
                query,
                headers,
                body,
            };
            let app_resp = dispatch_request(app_req);
            write_wasi_response(response_out, app_resp, is_head);
        }
    }

    fn read_body(request: &IncomingRequest, max_bytes: usize) -> Result<Vec<u8>, &'static str> {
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

    fn write_wasi_response(out: ResponseOutparam, app_resp: AppResponse, is_head: bool) {
        let fields = Fields::new();
        for (k, v) in &app_resp.headers {
            let _ = fields.append(&k.to_ascii_lowercase(), &v.as_bytes().to_vec());
        }
        let resp = OutgoingResponse::new(fields);
        let _ = resp.set_status_code(app_resp.status);
        let out_body = resp.body().expect("response body");
        ResponseOutparam::set(out, Ok(resp));
        if !is_head && !app_resp.body.is_empty() {
            if let Ok(stream) = out_body.write() {
                for chunk in app_resp.body.chunks(4096) {
                    if stream.blocking_write_and_flush(chunk).is_err() {
                        break;
                    }
                }
                drop(stream);
            }
        }
        let _ = OutgoingBody::finish(out_body, None);
    }
}
