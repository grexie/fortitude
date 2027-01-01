//! Researcher Streamable HTTP MCP Server (`POST /mcp`, `GET /mcp`, `/skill/SKILL.md`).
//!
//! OAuth 2.1 + PKCE (`S256`) + RFC 8628 Device Flow with 30-day scoped revocable tokens
//! (`reports:read`, `reports:write`, `payout:write`, `profile:write`), revoked immediately on
//! passkey removal or account deletion.
//!
//! Exposes all 10 Researcher MCP tools:
//! 1. `bounty_get_triage_key` (public)
//! 2. `bounty_submit_report` (`reports:write`)
//! 3. `bounty_attach_file` (`reports:write`)
//! 4. `bounty_list_my_reports` (`reports:read`)
//! 5. `bounty_get_report_status` (`reports:read`)
//! 6. `bounty_reply_to_triage` (`reports:write`)
//! 7. `bounty_amend_payout_address` (`payout:write`)
//! 8. `bounty_get_receipt` (`reports:read`)
//! 9. `bounty_set_attribution` (`profile:write`)
//! 10. `bounty_update_profile` (`profile:write`)

use crate::auth::{self, SessionContext};
use crate::bounty::{self, BountyError};
use crate::crypto;
use crate::mcp_admin;
use crate::oauth::{
    self, ALL_SCOPES, SCOPE_ADMIN, SCOPE_PAYOUT_WRITE, SCOPE_PROFILE_WRITE, SCOPE_REPORTS_READ,
    SCOPE_REPORTS_WRITE,
};
use crate::profiles;
use serde_json::{json, Value};

const MCP_PROTOCOL_VERSION: &str = "2025-03-26";

pub struct McpHttpResponse {
    pub status: u16,
    pub body: Option<Vec<u8>>,
    pub www_authenticate: Option<String>,
}

pub enum McpCaller {
    Researcher(oauth::OAuthTokenRecord),
    Admin {
        session: SessionContext,
        scopes: Vec<String>,
    },
}

impl McpCaller {
    pub fn account_id(&self) -> &str {
        match self {
            McpCaller::Researcher(rec) => &rec.account_id,
            McpCaller::Admin { session, .. } => &session.account_id,
        }
    }

    pub fn is_admin(&self) -> bool {
        matches!(self, McpCaller::Admin { .. })
    }

    pub fn has_scope(&self, scope: &str) -> bool {
        if scope.is_empty() {
            return true;
        }
        match self {
            McpCaller::Researcher(rec) => rec.scopes.iter().any(|s| s == scope),
            McpCaller::Admin { scopes, .. } => {
                scopes.iter().any(|s| s == scope || s == SCOPE_ADMIN)
            }
        }
    }
}

pub fn www_authenticate_unauthorized() -> String {
    let origin = auth::expected_origin();
    format!(
        r#"Bearer realm="Fortitude Bug Bounty", resource_metadata="{origin}/.well-known/oauth-protected-resource""#
    )
}

pub fn www_authenticate_insufficient_scope(required_scope: Option<&str>) -> String {
    let origin = auth::expected_origin();
    match required_scope {
        Some(sc) if !sc.is_empty() => format!(
            r#"Bearer error="insufficient_scope", scope="{sc}", resource_metadata="{origin}/.well-known/oauth-protected-resource""#
        ),
        _ => format!(
            r#"Bearer error="insufficient_scope", resource_metadata="{origin}/.well-known/oauth-protected-resource""#
        ),
    }
}

pub fn unauthorized_mcp_body() -> Value {
    json!({
        "error": "unauthorized",
        "error_description": "Passkey OAuth 2.1 Bearer token required",
    })
}

pub fn authenticate_mcp_bearer(auth_header: Option<&str>) -> Result<McpCaller, String> {
    let tok = extract_bearer(auth_header)
        .ok_or_else(|| "Passkey OAuth 2.1 Bearer token required".to_string())?;
    if let Ok(rec) = oauth::authenticate_bearer_token(tok) {
        if rec.role == "grexie_treasury_admin" {
            let acc = auth::load_account(&rec.account_id)?
                .ok_or_else(|| "admin account not found".to_string())?;
            let session = SessionContext {
                session_id: rec.token_id.clone(),
                account_id: rec.account_id.clone(),
                role: "grexie_treasury_admin".to_string(),
                session_version: acc.session_version,
                authority_epoch: rec.authority_epoch,
                treasury_address: acc.treasury_address,
                expires_at_ms: rec.expires_at_ms,
                auth_kind: "admin_oauth_token".to_string(),
            };
            return Ok(McpCaller::Admin {
                session,
                scopes: rec.scopes,
            });
        }
        return Ok(McpCaller::Researcher(rec));
    }
    if let Ok(session) = auth::verify_admin_mcp_token(tok) {
        let mut scopes: Vec<String> = ALL_SCOPES.iter().map(|s| s.to_string()).collect();
        scopes.push(SCOPE_ADMIN.to_string());
        return Ok(McpCaller::Admin { session, scopes });
    }
    Err("invalid, expired, or revoked Bearer token".into())
}

pub const SKILL_MD: &str = r#"---
name: fortitude-bounty
description: Submit client-side post-quantum encrypted vulnerability reports (ML-KEM-1024 + X25519), retrieve ML-DSA-65 signed BlockTSA receipts, amend payout addresses with ML-DSA-65 keys, reply to triage, and manage optional pseudonymous profiles on Fortitude Bug Bounty (`https://bounty.fortitude.grexie.com/mcp`).
---

# Fortitude Bug Bounty — Researcher Agent Skill & MCP Server

- **Portal:** https://bounty.fortitude.grexie.com
- **Researcher MCP Endpoint (OAuth 2.1 + PKCE + Device Flow):** `https://bounty.fortitude.grexie.com/mcp`
- **Unified PQ Triage & Signing Keys:** `https://bounty.fortitude.grexie.com/.well-known/bounty-keys`
- **OAuth Discovery:** `/.well-known/oauth-protected-resource` & `/.well-known/oauth-authorization-server`

## Critical Rules
1. **Encrypt EVERYTHING locally before upload:** Fetch `bounty_get_triage_key`, verify the ML-DSA-65 signature over `/.well-known/bounty-keys`, and encrypt reports (up to `128 KB` Markdown), replies, and attachments client-side using `fort-bounty-pq-v1` (`ML-KEM-1024 + X25519` + `HKDF-SHA3-256` + `AES-256-GCM`) or OpenPGP armor. Plaintext uploads are always rejected.
2. **Required Mainnet `ft1...` Bounty Payout Tag (`tag40`):** Every report MUST include a non-zero `payee_commitment` computed from your Honeypot wallet's Mainnet `FortitudeBugBountyProxy` (`fort1ja9y5gvgepeukplu5p9s2lwfag47m57u9erugzt69tzsswwcjtjq5a5g96`, Chain `4134`) 65-char `ft1...` `tag40` (`fort_getTag40`): `SHA3-256("fort:bounty:payee:tag:v1:" || rawTag32 || payeeSalt)`. Blank or zero `payee_commitment` is rejected.
3. **Exact On-Chain Commitments:** `amendmentKeyHash = SHA3-256(mldsa65_pk)`, `contentCommitment = SHA3-256("fort:bounty:content:v1:" || finding || contentSalt || SHA3-256(encrypted_report_blob))`, `reportCommitment = SHA3-256("fort:bounty:report:v1:" || u64_le(chain_binding) || contentCommitment || payeeCommitment || amendmentKeyHash || salt)`.
4. **Shared Rate Limits (Web + MCP combined, zero fee, zero stake):** 3 new reports / 24h, 10 new reports / 7d, 5 open disclosures, 20 replies / 24h (always allowed on open disclosures even at 5 open), 20 attachments / 24h.
5. **Strict Anonymity:** Default credit is `"anonymous researcher"`. Passkey login stays separate from Honeypot wallet signing.
"#;

pub fn mcp_info_json_for_caller(caller: &McpCaller) -> Value {
    let tools_count = if caller.is_admin() {
        10 + mcp_admin::admin_tools_schema_vec().len()
    } else {
        10
    };
    json!({
        "name": "fortitude-bounty-mcp",
        "version": "0.9.5",
        "protocolVersion": MCP_PROTOCOL_VERSION,
        "endpoint": "/mcp",
        "oauth_protected_resource": "/.well-known/oauth-protected-resource",
        "oauth_authorization_server": "/.well-known/oauth-authorization-server",
        "skill_url": "/skill/SKILL.md",
        "tools_count": tools_count,
    })
}

fn tool_ok(data: Value) -> Value {
    let text = serde_json::to_string(&data).unwrap_or_else(|_| "{}".to_string());
    json!({
        "content": [{ "type": "text", "text": text }],
        "structuredContent": data,
        "isError": false
    })
}

fn tool_err(msg: impl Into<String>, extra: Option<Value>) -> Value {
    let message = msg.into();
    let mut out = json!({
        "content": [{ "type": "text", "text": message }],
        "isError": true
    });
    if let Some(ex) = extra {
        out["structuredContent"] = ex;
    }
    out
}

fn tools_schema() -> Value {
    json!([
        {
            "name": "bounty_get_triage_key",
            "description": "Fetch the ML-DSA-65 signed unified Post-Quantum triage encryption key (ML-KEM-1024 + X25519), key rotation history, and optional PGP key (/.well-known/bounty-keys).",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "bounty_submit_report",
            "description": "Submit a client-side encrypted vulnerability report (fort-bounty-pq-v1 or PGP armor) with FIP-120 commitments. Requires OAuth scope `reports:write`. Rejects plaintext.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "encrypted_report": { "description": "Client-side encrypted fort-bounty-pq-v1 JSON envelope or PGP armored string" },
                    "content_commitment": { "type": "string", "description": "32-byte hex SHA3-256(\"fort:bounty:content:v1:\" || finding || contentSalt || SHA3-256(encrypted_report_blob)) (finding <= 128 KiB)" },
                    "payee_commitment": { "type": "string", "description": "Required non-zero 32-byte hex SHA3-256(\"fort:bounty:payee:tag:v1:\" || rawTag32 || payeeSalt) from Honeypot Mainnet FortitudeBugBountyProxy ft1... tag40" },
                    "amendment_key_hash": { "type": "string", "description": "32-byte hex SHA3-256(mldsa65_pk)" },
                    "salt": { "type": "string", "description": "32-byte hex random report salt" },
                    "report_commitment": { "type": "string", "description": "Optional client-computed reportCommitment cross-checked by server" },
                    "platform_version": { "type": "string", "description": "Optional non-secret platform version label (e.g. v0.9.5, max 32 chars [A-Za-z0-9._+-]) published on the hash-anchored submissions ledger" }
                },
                "required": ["encrypted_report", "content_commitment", "payee_commitment", "amendment_key_hash", "salt"]
            }
        },
        {
            "name": "bounty_attach_file",
            "description": "Attach a client-side encrypted file (PoC/artifact) to an existing report. Requires OAuth scope `reports:write`. Shared limit: 20 attachments / 24h.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "report_id": { "type": "string" },
                    "encrypted_attachment": { "description": "Client-side encrypted fort-bounty-pq-v1 JSON envelope or PGP armored string" }
                },
                "required": ["report_id", "encrypted_attachment"]
            }
        },
        {
            "name": "bounty_list_my_reports",
            "description": "List all disclosures submitted by this authenticated researcher account plus live rate-limit usage. Requires OAuth scope `reports:read`.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "bounty_get_report_status",
            "description": "Get detailed triage status, commitments, anchor state, and sanitized advisory AI pre-triage summary (ai_triage_summary) for one of the authenticated researcher's own reports. Requires OAuth scope `reports:read`.",
            "inputSchema": {
                "type": "object",
                "properties": { "report_id": { "type": "string" } },
                "required": ["report_id"]
            }
        },
        {
            "name": "bounty_reply_to_triage",
            "description": "Send a client-side encrypted follow-up message on an existing disclosure (permitted even when at 5 open disclosures; 20/24h limit). Requires OAuth scope `reports:write`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "report_id": { "type": "string" },
                    "encrypted_message": { "description": "Client-side encrypted fort-bounty-pq-v1 JSON envelope or PGP armored string" }
                },
                "required": ["report_id", "encrypted_message"]
            }
        },
        {
            "name": "bounty_amend_payout_address",
            "description": "Amend the payout address commitment using a researcher ML-DSA-65 signature verified against the report's committed amendmentKeyHash. Requires OAuth scope `payout:write`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "report_id": { "type": "string" },
                    "new_payee_commitment": { "type": "string" },
                    "new_payout_tag40": { "type": "string", "description": "Mainnet FortitudeBugBountyProxy 65-char ft1... tag40 from Honeypot" },
                    "new_payee_salt": { "type": "string" },
                    "amendment_nonce": { "type": "integer", "minimum": 1 },
                    "amendment_mldsa65_pubkey_hex": { "type": "string" },
                    "amendment_signature_hex": { "type": "string" }
                },
                "required": ["report_id", "amendment_mldsa65_pubkey_hex", "amendment_signature_hex"]
            }
        },
        {
            "name": "bounty_get_receipt",
            "description": "Retrieve the ML-DSA-65 signed researcher receipt including Fortitude Merkle inclusion proof and portable Base Mainnet BlockTSA proof. Requires OAuth scope `reports:read`.",
            "inputSchema": {
                "type": "object",
                "properties": { "report_id": { "type": "string" } },
                "required": ["report_id"]
            }
        },
        {
            "name": "bounty_set_attribution",
            "description": "Opt in or out of public researcher attribution for a specific disclosure (defaults to 'anonymous researcher'). Requires OAuth scope `profile:write`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "report_id": { "type": "string" },
                    "opt_in": { "type": "boolean" }
                },
                "required": ["report_id", "opt_in"]
            }
        },
        {
            "name": "bounty_update_profile",
            "description": "Update optional pseudonymous researcher profile (/r/<handle>) with 30-day redirect and 180-day hold on handle changes. Requires OAuth scope `profile:write`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "handle": { "type": "string" },
                    "bio": { "type": "string" },
                    "links": { "type": "array", "items": { "type": "string" } },
                    "visible": { "type": "boolean" }
                }
            }
        }
    ])
}

fn extract_bearer(auth_header: Option<&str>) -> Option<&str> {
    let h = auth_header?.trim();
    h.strip_prefix("Bearer ")
        .or_else(|| h.strip_prefix("bearer "))
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn required_scope_for_researcher_tool(name: &str) -> Option<&'static str> {
    match name {
        "bounty_get_triage_key" => Some(""),
        "bounty_submit_report" | "bounty_attach_file" | "bounty_reply_to_triage" => {
            Some(SCOPE_REPORTS_WRITE)
        }
        "bounty_list_my_reports" | "bounty_get_report_status" | "bounty_get_receipt" => {
            Some(SCOPE_REPORTS_READ)
        }
        "bounty_amend_payout_address" => Some(SCOPE_PAYOUT_WRITE),
        "bounty_set_attribution" | "bounty_update_profile" => Some(SCOPE_PROFILE_WRITE),
        _ => None,
    }
}

fn map_bounty_err(e: BountyError) -> Value {
    match e {
        BountyError::RateLimited(rl) => tool_err(
            format!(
                "rate_limit_exceeded ({}): {}/{}; retry_after_secs={}",
                rl.limit_name, rl.current_usage, rl.limit, rl.retry_after_secs
            ),
            Some(json!({
                "error": "rate_limit_exceeded",
                "limit_name": rl.limit_name,
                "current_usage": rl.current_usage,
                "limit": rl.limit,
                "retry_after_secs": rl.retry_after_secs,
                "limits": rl.limits,
            })),
        ),
        other => tool_err(
            other
                .to_json()
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("request failed"),
            Some(other.to_json()),
        ),
    }
}

pub fn handle_jsonrpc(body: &[u8], auth_header: Option<&str>) -> McpHttpResponse {
    // RFC 9728: Require a valid OAuth 2.1 Bearer token on EVERY `/mcp` call (including
    // `initialize` and `tools/list`) so standard MCP clients discover `/.well-known/oauth-protected-resource`
    // and launch Passkey OAuth 2.1 sign-in automatically.
    let caller = match authenticate_mcp_bearer(auth_header) {
        Ok(c) => c,
        Err(_) => {
            return McpHttpResponse {
                status: 401,
                body: Some(serde_json::to_vec(&unauthorized_mcp_body()).unwrap()),
                www_authenticate: Some(www_authenticate_unauthorized()),
            };
        }
    };

    let req: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(_) => {
            let err = json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": { "code": -32700, "message": "Parse error" }
            });
            return McpHttpResponse {
                status: 200,
                body: Some(serde_json::to_vec(&err).unwrap()),
                www_authenticate: None,
            };
        }
    };

    let id = req.get("id").cloned();
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

    if method == "notifications/initialized" && id.is_none() {
        return McpHttpResponse {
            status: 202,
            body: None,
            www_authenticate: None,
        };
    }

    let result = match method {
        "initialize" => Ok(json!({
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": { "tools": {}, "resources": {} },
            "serverInfo": {
                "name": "fortitude-bounty-mcp",
                "version": "0.9.5"
            }
        })),
        "ping" => Ok(json!({})),
        "tools/list" => {
            let mut tools = tools_schema().as_array().cloned().unwrap_or_default();
            if caller.is_admin() {
                tools.extend(mcp_admin::admin_tools_schema_vec());
            }
            Ok(json!({ "tools": tools }))
        }
        "resources/list" => Ok(json!({
            "resources": [{
                "uri": "bounty://skill/SKILL.md",
                "name": "Fortitude Bug Bounty Researcher Skill",
                "mimeType": "text/markdown"
            }]
        })),
        "resources/read" => {
            let uri = params.get("uri").and_then(Value::as_str).unwrap_or("");
            if uri == "bounty://skill/SKILL.md" {
                Ok(json!({
                    "contents": [{
                        "uri": uri,
                        "mimeType": "text/markdown",
                        "text": SKILL_MD
                    }]
                }))
            } else {
                Err((-32602, format!("unknown resource `{uri}`")))
            }
        }
        "tools/call" => {
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            if let Some(req_scope) = mcp_admin::required_scope_for_admin_tool(name) {
                match &caller {
                    McpCaller::Admin { session, scopes } => {
                        if !mcp_admin::admin_has_scope(scopes, req_scope) {
                            let body_403 = json!({
                                "error": "insufficient_scope",
                                "error_description": format!("OAuth scope `{req_scope}` is required"),
                                "scope": req_scope,
                            });
                            return McpHttpResponse {
                                status: 403,
                                body: Some(serde_json::to_vec(&body_403).unwrap()),
                                www_authenticate: Some(www_authenticate_insufficient_scope(Some(req_scope))),
                            };
                        }
                        Ok(mcp_admin::dispatch_admin_tool(session, name, &args))
                    }
                    McpCaller::Researcher(_) => {
                        let body_403 = json!({
                            "error": "insufficient_scope",
                            "error_description": "Insufficient scope for requested tool",
                        });
                        return McpHttpResponse {
                            status: 403,
                            body: Some(serde_json::to_vec(&body_403).unwrap()),
                            www_authenticate: Some(www_authenticate_insufficient_scope(None)),
                        };
                    }
                }
            } else if let Some(req_scope) = required_scope_for_researcher_tool(name) {
                if !req_scope.is_empty() && !caller.has_scope(req_scope) {
                    let body_403 = json!({
                        "error": "insufficient_scope",
                        "error_description": format!("OAuth scope `{req_scope}` is required"),
                        "scope": req_scope,
                    });
                    return McpHttpResponse {
                        status: 403,
                        body: Some(serde_json::to_vec(&body_403).unwrap()),
                        www_authenticate: Some(www_authenticate_insufficient_scope(Some(req_scope))),
                    };
                }
                Ok(dispatch_researcher_tool(name, &args, caller.account_id()))
            } else {
                Ok(tool_err(format!("unknown MCP tool `{name}`"), None))
            }
        }
        _ => Err((-32601, format!("Method not found: {method}"))),
    };

    let resp_val = match result {
        Ok(res) => json!({ "jsonrpc": "2.0", "id": id.unwrap_or(Value::Null), "result": res }),
        Err((code, msg)) => json!({
            "jsonrpc": "2.0",
            "id": id.unwrap_or(Value::Null),
            "error": { "code": code, "message": msg }
        }),
    };
    McpHttpResponse {
        status: 200,
        body: Some(serde_json::to_vec(&resp_val).unwrap()),
        www_authenticate: None,
    }
}

fn dispatch_researcher_tool(name: &str, args: &Value, account_id: &str) -> Value {
    match name {
        "bounty_get_triage_key" => match crypto::build_well_known_bounty_keys() {
            Ok(doc) => tool_ok(doc),
            Err(e) => tool_err(e, None),
        },
        "bounty_submit_report" => match bounty::submit_report(account_id, args) {
            Ok(v) => tool_ok(v),
            Err(e) => map_bounty_err(e),
        },
        "bounty_attach_file" => {
            let rid = args.get("report_id").and_then(Value::as_str).unwrap_or("");
            match bounty::attach_encrypted_file(account_id, rid, args) {
                Ok(v) => tool_ok(v),
                Err(e) => map_bounty_err(e),
            }
        }
        "bounty_list_my_reports" => match bounty::load_reports_for_account(account_id) {
            Ok(list) => {
                let summaries: Vec<Value> = list.iter().map(bounty::researcher_report_summary).collect();
                tool_ok(json!({
                    "reports": summaries,
                    "rate_limits": bounty::rate_limit_snapshot_json(account_id).unwrap_or(json!({})),
                }))
            }
            Err(e) => tool_err(e, None),
        },
        "bounty_get_report_status" => {
            let rid = args.get("report_id").and_then(Value::as_str).unwrap_or("");
            match bounty::get_researcher_report_detail(account_id, rid) {
                Ok(v) => tool_ok(v),
                Err(e) => map_bounty_err(e),
            }
        }
        "bounty_reply_to_triage" => {
            let rid = args.get("report_id").and_then(Value::as_str).unwrap_or("");
            match bounty::reply_to_triage(account_id, rid, args) {
                Ok(v) => tool_ok(v),
                Err(e) => map_bounty_err(e),
            }
        }
        "bounty_amend_payout_address" => {
            let rid = args.get("report_id").and_then(Value::as_str).unwrap_or("");
            match bounty::amend_payout_address(account_id, rid, args) {
                Ok(v) => tool_ok(v),
                Err(e) => map_bounty_err(e),
            }
        }
        "bounty_get_receipt" => {
            let rid = args.get("report_id").and_then(Value::as_str).unwrap_or("");
            match bounty::build_researcher_receipt(account_id, rid) {
                Ok(v) => tool_ok(v),
                Err(e) => map_bounty_err(e),
            }
        }
        "bounty_set_attribution" => {
            let rid = args.get("report_id").and_then(Value::as_str).unwrap_or("");
            let opt_in = args.get("opt_in").and_then(Value::as_bool).unwrap_or(false);
            match bounty::set_report_attribution(account_id, rid, opt_in) {
                Ok(v) => tool_ok(v),
                Err(e) => map_bounty_err(e),
            }
        }
        "bounty_update_profile" => {
            let handle = args.get("handle").and_then(Value::as_str);
            let bio = args.get("bio").and_then(Value::as_str);
            let links: Option<Vec<String>> = args.get("links").and_then(Value::as_array).map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(|s| s.to_string())
                    .collect()
            });
            let visible = args.get("visible").and_then(Value::as_bool);
            match profiles::update_profile(
                account_id,
                handle,
                bio,
                links.as_deref(),
                visible,
            ) {
                Ok(prof) => tool_ok(json!({ "ok": true, "profile": prof })),
                Err(e) => tool_err(e, None),
            }
        }
        _ => tool_err(format!("unknown MCP tool `{name}`"), None),
    }
}
