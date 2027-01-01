//! Grexie Treasury Admin Streamable HTTP MCP Server (`POST /mcp/admin`, `GET /mcp/admin`).
//!
//! Strictly authenticated via Grexie Treasury Admin MCP token (or active Grexie Treasury WebAuthn
//! session), automatically invalidated whenever `authorityEpoch` increments on-chain!
//!
//! Exposes all 10 required Admin MCP tools + DB key rewrap tool (11 tools total):
//! 1.  `bounty_list_pending_payouts`
//! 2.  `bounty_get_payout`
//! 3.  `bounty_prepare_batch`
//! 4.  `bounty_get_batch`
//! 5.  `bounty_request_authorisation`
//! 6.  `bounty_get_authorisation_status`
//! 7.  `bounty_list_awaiting_publication`
//! 8.  `bounty_record_triage`
//! 9.  `bounty_prepare_publication`
//! 10. `bounty_prepare_mainnet_cutover`
//! 11. `bounty_rewrap_db_keys`

use crate::anchoring;
use crate::auth::{self, SessionContext};
use crate::bounty::{self, BountyError};
use crate::mcp_researcher::{
    www_authenticate_insufficient_scope, www_authenticate_unauthorized, McpHttpResponse,
    unauthorized_mcp_body,
};
use crate::oauth::{self, ALL_SCOPES, SCOPE_ADMIN, SCOPE_PAYOUT_WRITE, SCOPE_REPORTS_READ, SCOPE_REPORTS_WRITE};
use crate::storage_crypto;
use serde_json::{json, Value};

const MCP_PROTOCOL_VERSION: &str = "2025-03-26";

pub fn mcp_admin_info_json() -> Value {
    json!({
        "name": "fortitude-bounty-admin-mcp",
        "version": "0.9.5",
        "protocolVersion": MCP_PROTOCOL_VERSION,
        "endpoint": "/mcp/admin",
        "auth": "Grexie Treasury WebAuthn passkey-bound Admin MCP or OAuth 2.1 Bearer token (auto-revoked on authorityEpoch rotation)",
        "tools_count": 19,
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

fn map_bounty_err(e: BountyError) -> Value {
    let j = e.to_json();
    let msg = j
        .get("error")
        .and_then(Value::as_str)
        .unwrap_or("admin action failed")
        .to_string();
    tool_err(msg, Some(j))
}

pub(crate) fn admin_tools_schema_vec() -> Vec<Value> {
    admin_tools_schema()
        .as_array()
        .cloned()
        .unwrap_or_default()
}

pub(crate) fn required_scope_for_admin_tool(name: &str) -> Option<&'static str> {
    match name {
        // Read-only admin inspection & status tools: require `reports:read` (or `admin`)
        "bounty_list_pending_payouts"
        | "bounty_get_payout"
        | "bounty_get_batch"
        | "bounty_get_authorisation_status"
        | "bounty_list_awaiting_publication"
        | "bounty_list_pending_tips"
        | "bounty_list_reports"
        | "bounty_poll_blocktsa_batch" => Some(SCOPE_REPORTS_READ),

        // Decryption, triage, publication, BlockTSA flush & DB key rewrap: require `reports:write` (or `admin`)
        "bounty_decrypt_report"
        | "bounty_reassess_report"
        | "bounty_record_triage"
        | "bounty_prepare_publication"
        | "bounty_flush_blocktsa_batch"
        | "bounty_rewrap_db_keys" => Some(SCOPE_REPORTS_WRITE),

        // Payout batches, contributor tips, Honeypot authorisation & Mainnet cutover: require `payout:write` (or `admin`)
        "bounty_prepare_batch"
        | "bounty_request_authorisation"
        | "bounty_schedule_tip"
        | "bounty_prepare_tip_batch"
        | "bounty_prepare_mainnet_cutover" => Some(SCOPE_PAYOUT_WRITE),

        _ => None,
    }
}

pub(crate) fn admin_has_scope(scopes: &[String], required: &str) -> bool {
    if required.is_empty() {
        return true;
    }
    scopes.iter().any(|s| s == required || s == SCOPE_ADMIN)
}

fn full_admin_scopes() -> Vec<String> {
    let mut scopes: Vec<String> = ALL_SCOPES.iter().map(|s| s.to_string()).collect();
    scopes.push(SCOPE_ADMIN.to_string());
    scopes
}

fn admin_tools_schema() -> Value {
    json!([
        {
            "name": "bounty_list_pending_payouts",
            "description": "List all triaged disclosures awaiting payout with >3-day pending payout reminder flags.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "bounty_get_payout",
            "description": "Inspect full payout detail, triage history (including passkey assertion receipts), and anchors for a single report.",
            "inputSchema": {
                "type": "object",
                "properties": { "report_id": { "type": "string" } },
                "required": ["report_id"]
            }
        },
        {
            "name": "bounty_prepare_batch",
            "description": "Prepare a deterministic payout batch with ML-DSA-65 signed schedulePayout & authorizeBatch FIP-4 calldata.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "report_ids": { "type": "array", "items": { "type": "string" }, "minItems": 1, "maxItems": 64 }
                },
                "required": ["report_ids"]
            }
        },
        {
            "name": "bounty_get_batch",
            "description": "Inspect a prepared or requested payout batch and every itemized entry.",
            "inputSchema": {
                "type": "object",
                "properties": { "batch_id": { "type": "string" } },
                "required": ["batch_id"]
            }
        },
        {
            "name": "bounty_request_authorisation",
            "description": "Request Honeypot Passkey authorization for a payout batch, generating a clear-signing approval link showing EVERY batch item.",
            "inputSchema": {
                "type": "object",
                "properties": { "batch_id": { "type": "string" } },
                "required": ["batch_id"]
            }
        },
        {
            "name": "bounty_get_authorisation_status",
            "description": "Check live authorization status and >3-day reminder flag for a payout batch.",
            "inputSchema": {
                "type": "object",
                "properties": { "batch_id": { "type": "string" } },
                "required": ["batch_id"]
            }
        },
        {
            "name": "bounty_list_awaiting_publication",
            "description": "List fixed disclosures awaiting publication along with >3-day pending payout and >7-day fixed-awaiting-publication reminders.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "bounty_record_triage",
            "description": "Record a private triage decision (status, severity, reward_fort in valid phase band, fix_commit, fix_release). Requires a fresh Grexie Treasury WebAuthn passkey_assertion.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "report_id": { "type": "string" },
                    "status": { "type": "string" },
                    "severity": { "type": "string", "enum": ["critical", "high", "medium", "low", "info"] },
                    "reward_fort": { "type": "integer", "minimum": 0 },
                    "fix_commit": { "type": "string" },
                    "fix_release": { "type": "string" },
                    "notes": { "type": "string" },
                    "passkey_assertion": { "type": "object", "description": "Fresh Grexie Treasury WebAuthn assertion object" }
                },
                "required": ["report_id", "status", "passkey_assertion"]
            }
        },
        {
            "name": "bounty_prepare_publication",
            "description": "Verify recomputed contentCommitment + reportCommitment against anchored commitment, enforce default 'anonymous researcher' credit unless opted in, publish disclosure, and sign publishPayout calldata.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "report_id": { "type": "string" },
                    "title": { "type": "string" },
                    "summary": { "type": "string" },
                    "finding": { "type": "string", "description": "Finding text (<= 128 KiB) matching anchored contentCommitment" },
                    "content_salt": { "type": "string", "description": "32-byte hex contentSalt" },
                    "fix_commit": { "type": "string" },
                    "fix_release": { "type": "string" },
                    "publish": { "type": "boolean", "default": true }
                },
                "required": ["report_id", "finding", "content_salt"]
            }
        },
        {
            "name": "bounty_prepare_mainnet_cutover",
            "description": "Export deterministic pre-mainnet anchor manifest + SHA3-256 + ML-DSA-65 signed importPreMainnetAnchors & finalizePreMainnetImport FIP-4 calldata + Honeypot passkey approval URLs for Mainnet 4134.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "bounty_contract_4134": { "type": "string", "description": "Deployed Mainnet 4134 FortitudeBugBountyProxy fort1... address" }
                },
                "required": ["bounty_contract_4134"]
            }
        },
        {
            "name": "bounty_rewrap_db_keys",
            "description": "Re-encrypt all stored database records and solid-storage blobs from older DB encryption key IDs onto the active BOUNTY_DB_ENC_ACTIVE_KID for zero-downtime key rotation.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "bounty_schedule_tip",
            "description": "Schedule a discretionary contributor tip (<= 10,000 FORT pre-mainnet / <= 5,000 FORT post-mainnet) from the available unreserved balance of the selected bucket (pre-mainnet | post-mainnet), either report-linked or standalone, with mandatory FIP-119 4-field disclosure, ML-DSA-65 tipHash signature, fresh Grexie Treasury WebAuthn assertion, and 7d Mainnet / 10m Maranaia timelock.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "bucket": { "type": "string", "enum": ["pre-mainnet", "post-mainnet"], "default": "pre-mainnet" },
                    "amount_fort": { "type": "integer", "minimum": 1, "maximum": 10000 },
                    "report_id": { "type": "string", "description": "Optional anchored report ID (omit for standalone contributor tip)" },
                    "recipient_commitment": { "type": "string", "description": "Required for standalone tips (or provide Mainnet ft1... recipient_payout_tag40 + recipient_salt)" },
                    "recipient_payout_tag40": { "type": "string" },
                    "recipient_salt": { "type": "string" },
                    "recipient_name": { "type": "string", "description": "Defaults to 'anonymous researcher' unless opted in" },
                    "recipient_handle": { "type": "string", "description": "Optional opted-in public handle for standalone tip attribution" },
                    "reason": { "type": "string", "minLength": 1, "maxLength": 280 },
                    "rationale_url": { "type": "string", "description": "FIP-119 commit-pinned GitHub blob URL (https://github.com/<owner>/<repo>/blob/<40-lower-hex>/<path>)" },
                    "rationale_hash": { "type": "string", "description": "Non-zero 32-byte SHA3-256 hex digest of rationale document" },
                    "passkey_assertion": { "type": "object", "description": "Fresh Grexie Treasury WebAuthn assertion bound to tipHash" }
                },
                "required": ["bucket", "amount_fort", "reason", "rationale_url", "rationale_hash", "passkey_assertion"]
            }
        },
        {
            "name": "bounty_list_pending_tips",
            "description": "List all scheduled/batched discretionary contributor tips awaiting authorization or payout plus live bucket balances.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "bounty_prepare_tip_batch",
            "description": "Prepare a deterministic contributor tip batch with ML-DSA-65 signed scheduleTipBatch & authorizeTipBatch FIP-4 calldata (ready for bounty_request_authorisation in Honeypot).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "tip_ids": { "type": "array", "items": { "type": "string" }, "minItems": 1, "maxItems": 64 }
                },
                "required": ["tip_ids"]
            }
        },
        {
            "name": "bounty_list_reports",
            "description": "List all submitted disclosures for Grexie Treasury triage, enriched with each report's encrypted-at-rest advisory AWS Bedrock Nova severity assessment.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "bounty_reassess_report",
            "description": "Trigger or retry the advisory severity assessment for a report (strictly advisory; strips payout address and identity before evaluation).",
            "inputSchema": {
                "type": "object",
                "properties": { "report_id": { "type": "string" } },
                "required": ["report_id"]
            }
        },
        {
            "name": "bounty_decrypt_report",
            "description": "Decrypt a submitted report's fort-bounty-pq-v1 envelope in memory for Grexie Treasury triage review.",
            "inputSchema": {
                "type": "object",
                "properties": { "report_id": { "type": "string" } },
                "required": ["report_id"]
            }
        },
        {
            "name": "bounty_flush_blocktsa_batch",
            "description": "Flush pending pre-mainnet report commitments into a deterministic Fortitude Merkle batch and submit its SHA-512 digest to BlockTSA.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "bounty_poll_blocktsa_batch",
            "description": "Poll BlockTSA for Base Mainnet anchoring status and portable proof for an existing pre-mainnet batch.",
            "inputSchema": {
                "type": "object",
                "properties": { "batch_id": { "type": "string" } },
                "required": ["batch_id"]
            }
        }
    ])
}

pub(crate) fn authenticate_admin(
    auth_header: Option<&str>,
    cookie_token: Option<&str>,
) -> Result<(SessionContext, Vec<String>), String> {
    if let Some(hdr) = auth_header {
        if let Some(tok) = hdr
            .trim()
            .strip_prefix("Bearer ")
            .or_else(|| hdr.trim().strip_prefix("bearer "))
        {
            let clean = tok.trim();
            if !clean.is_empty() {
                if let Ok(sess) = auth::verify_admin_mcp_token(clean) {
                    return Ok((sess, full_admin_scopes()));
                }
                if let Ok(rec) = oauth::authenticate_bearer_token(clean) {
                    if rec.role == "grexie_treasury_admin" {
                        if let Ok(Some(acc)) = auth::load_account(&rec.account_id) {
                            let sess = SessionContext {
                                session_id: rec.token_id,
                                account_id: rec.account_id,
                                role: "grexie_treasury_admin".to_string(),
                                session_version: acc.session_version,
                                authority_epoch: rec.authority_epoch,
                                treasury_address: acc.treasury_address,
                                expires_at_ms: rec.expires_at_ms,
                                auth_kind: "admin_oauth_token".to_string(),
                            };
                            // Strictly preserve OAuth token scopes (`[NEW-M1]`)!
                            return Ok((sess, rec.scopes));
                        }
                    }
                }
                if let Ok(s) = auth::verify_session_token(clean) {
                    if s.role == "grexie_treasury_admin" {
                        return Ok((s, full_admin_scopes()));
                    }
                }
                return Err("unauthorized: valid Grexie Treasury Admin Bearer token required".into());
            }
        }
    }
    if let Some(ctok) = cookie_token {
        let sess = auth::verify_session_token(ctok)?;
        if sess.role == "grexie_treasury_admin" {
            return Ok((sess, full_admin_scopes()));
        }
    }
    Err("unauthorized: valid Grexie Treasury Admin MCP token required".into())
}

pub fn handle_jsonrpc(
    body: &[u8],
    auth_header: Option<&str>,
    cookie_token: Option<&str>,
) -> McpHttpResponse {
    // Require Grexie Treasury authentication on ALL admin MCP calls (including initialize & tools/list)
    // and enforce live authorityEpoch rotation check!
    let (admin, granted_scopes) = match authenticate_admin(auth_header, cookie_token) {
        Ok(pair) => pair,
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
            "capabilities": { "tools": {} },
            "serverInfo": {
                "name": "fortitude-bounty-admin-mcp",
                "version": "0.9.5"
            }
        })),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({ "tools": admin_tools_schema() })),
        "tools/call" => {
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            if let Some(req_scope) = required_scope_for_admin_tool(name) {
                if !admin_has_scope(&granted_scopes, req_scope) {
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
            }
            Ok(dispatch_admin_tool(&admin, name, &args))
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

pub(crate) fn dispatch_admin_tool(admin: &SessionContext, name: &str, args: &Value) -> Value {
    match name {
        "bounty_list_pending_payouts" => match bounty::list_pending_payouts() {
            Ok(list) => tool_ok(json!({ "pending_payouts": list })),
            Err(e) => tool_err(e, None),
        },
        "bounty_get_payout" => {
            let rid = args.get("report_id").and_then(Value::as_str).unwrap_or("");
            match bounty::get_payout_detail(rid) {
                Ok(v) => tool_ok(v),
                Err(e) => map_bounty_err(e),
            }
        }
        "bounty_prepare_batch" => {
            let ids: Vec<String> = args
                .get("report_ids")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(|s| s.to_string())
                        .collect()
                })
                .unwrap_or_default();
            match bounty::prepare_payout_batch(admin, &ids) {
                Ok(b) => tool_ok(json!({ "ok": true, "batch": b })),
                Err(e) => map_bounty_err(e),
            }
        }
        "bounty_get_batch" => {
            let bid = args.get("batch_id").and_then(Value::as_str).unwrap_or("");
            match bounty::load_payout_batch(bid) {
                Ok(Some(b)) => tool_ok(json!({ "batch": b })),
                Ok(None) => tool_err(format!("batch `{bid}` not found"), None),
                Err(e) => tool_err(e, None),
            }
        }
        "bounty_request_authorisation" => {
            let bid = args.get("batch_id").and_then(Value::as_str).unwrap_or("");
            match bounty::request_batch_authorisation(admin, bid) {
                Ok(v) => tool_ok(v),
                Err(e) => map_bounty_err(e),
            }
        }
        "bounty_get_authorisation_status" => {
            let bid = args.get("batch_id").and_then(Value::as_str).unwrap_or("");
            match bounty::get_batch_authorisation_status(bid) {
                Ok(v) => tool_ok(v),
                Err(e) => map_bounty_err(e),
            }
        }
        "bounty_list_awaiting_publication" => match bounty::list_awaiting_publication_and_reminders() {
            Ok(v) => tool_ok(v),
            Err(e) => tool_err(e, None),
        },
        "bounty_record_triage" => match bounty::record_triage_decision(admin, args) {
            Ok(v) => tool_ok(v),
            Err(e) => map_bounty_err(e),
        },
        "bounty_prepare_publication" => match bounty::prepare_and_publish_disclosure(admin, args) {
            Ok(v) => tool_ok(v),
            Err(e) => map_bounty_err(e),
        },
        "bounty_prepare_mainnet_cutover" => {
            let addr = args
                .get("bounty_contract_4134")
                .and_then(Value::as_str)
                .unwrap_or("");
            match anchoring::prepare_mainnet_cutover(addr) {
                Ok(v) => tool_ok(v),
                Err(e) => tool_err(e, None),
            }
        }
        "bounty_rewrap_db_keys" => match storage_crypto::rewrap_all_db_records() {
            Ok(rep) => tool_ok(json!({ "ok": true, "rewrap": rep })),
            Err(e) => tool_err(e, None),
        },
        "bounty_schedule_tip" => match bounty::schedule_contributor_tip(admin, args) {
            Ok(v) => tool_ok(v),
            Err(e) => map_bounty_err(e),
        },
        "bounty_list_pending_tips" => match bounty::list_pending_tips() {
            Ok(tips) => tool_ok(json!({
                "pending_tips": tips,
                "pool_telemetry": bounty::pool_balances_snapshot().unwrap_or(json!({})),
            })),
            Err(e) => tool_err(e, None),
        },
        "bounty_prepare_tip_batch" => {
            let ids: Vec<String> = args
                .get("tip_ids")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(|s| s.to_string())
                        .collect()
                })
                .unwrap_or_default();
            match bounty::prepare_tip_batch(admin, &ids) {
                Ok(b) => tool_ok(json!({ "ok": true, "batch": b })),
                Err(e) => map_bounty_err(e),
            }
        }
        "bounty_list_reports" => match bounty::admin_list_reports_with_assessments() {
            Ok(reports) => tool_ok(json!({ "reports": reports })),
            Err(e) => tool_err(e, None),
        },
        "bounty_reassess_report" => {
            let rid = args.get("report_id").and_then(Value::as_str).unwrap_or("");
            match bounty::admin_reassess_report(rid) {
                Ok(v) => tool_ok(v),
                Err(e) => map_bounty_err(e),
            }
        }
        "bounty_decrypt_report" => {
            let rid = args.get("report_id").and_then(Value::as_str).unwrap_or("");
            match bounty::admin_decrypt_report_blob(rid) {
                Ok(v) => tool_ok(v),
                Err(e) => map_bounty_err(e),
            }
        }
        "bounty_flush_blocktsa_batch" => match anchoring::flush_pre_mainnet_blocktsa_batch() {
            Ok(v) => tool_ok(v),
            Err(e) => tool_err(e, None),
        },
        "bounty_poll_blocktsa_batch" => {
            let bid = args.get("batch_id").and_then(Value::as_str).unwrap_or("");
            match anchoring::poll_blocktsa_batch(bid) {
                Ok(b) => tool_ok(json!({ "ok": true, "batch": b })),
                Err(e) => tool_err(e, None),
            }
        }
        _ => tool_err(format!("unknown admin MCP tool `{name}`"), None),
    }
}
