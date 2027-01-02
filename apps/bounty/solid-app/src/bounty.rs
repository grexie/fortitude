//! Core Fortitude Bug Bounty Domain Engine (`FIP-120`, `v0.9.5`).
//!
//! - Pool 3 70/30 funding model:
//!   - Total Pool 3 = 7,000,000 FORT (20-year linear vesting).
//!   - 70% (4,900,000 FORT; 490,000 FORT genesis; 220,500 FORT/yr) -> Grants DAO Pool 3 (Community Audits).
//!   - 30% (2,100,000 FORT; 210,000 FORT genesis; 94,500 FORT/yr) -> FortitudeBugBountyProxy.
//!   - Genesis bounty buckets: 105,000 FORT pre-mainnet + 105,000 FORT post-mainnet = 210,000 FORT
//!     (Year 1 post-mainnet reaches 199,500 FORT; 304,500 FORT cumulative bounty funding).
//! - Shared rate limits across Web Portal & Researcher MCP (zero fee, zero stake):
//!   3 new reports / rolling 24h, 10 new reports / rolling 7d, 5 open disclosures,
//!   20 follow-up messages / rolling 24h (allowed even at 5 open disclosures), 20 attachments / rolling 24h.
//! - Double-layer encryption: client-side `fort-bounty-pq-v1` (ML-KEM-1024 + X25519) or PGP armor
//!   enforced before upload, wrapped again at rest via the separate `storage_crypto` DB keyring.
//! - ML-DSA-65 payout address amendments, fresh Grexie Treasury WebAuthn assertions per triage
//!   decision, strict reward bands, publication-before-claim commitment verification, >3d / >7d
//!   reminders, and transparent Honeypot passkey batch approval links.

use crate::anchoring::{self, HONEYPOT_ORIGIN};
use crate::auth::{self, SessionContext, VerifiedAssertionReceipt};
use crate::crypto::{
    self, compute_amendment_key_hash, compute_content_commitment, compute_report_commitment,
    decode_hex_32, fip4_push_bytes, fip4_push_bytes32_arr, fip4_push_str, fip4_selector,
    genesis_hash_bytes_for_chain, sha3_256, validate_encrypted_payload, BackendSigningKeyring,
    EncryptedSubmission, PqTriageKeyring, FORTITUDE_BUG_BOUNTY_PROXY_4134,
    FORTITUDE_BUG_BOUNTY_PROXY_4314, MARANAIA_V095_GENESIS_HASH, ONE_FORT_WEI,
};
use crate::mldsa65_fast::{verify_mldsa65, PK_LEN as MLDSA65_PK_LEN, SIG_LEN as MLDSA65_SIG_LEN};
use crate::profiles;
use crate::runtime;
use crate::storage_crypto::{
    get_encrypted_blob, get_encrypted_json, put_encrypted_blob, put_encrypted_json,
    query_encrypted_json,
};
use crate::store::{TABLE_ADMIN, TABLE_REPORTS};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

// ============================================================================
// Exact Pool 3 (70/30) Budget Constants & Rate Limits
// ============================================================================

pub const POOL3_TOTAL_FORT: u64 = 7_000_000;
pub const POOL3_GRANTS_AUDITS_PCT: u8 = 70;
pub const POOL3_GRANTS_AUDITS_TOTAL_FORT: u64 = 4_900_000;
pub const POOL3_GRANTS_AUDITS_GENESIS_FORT: u64 = 490_000;
pub const POOL3_GRANTS_AUDITS_ANNUAL_FORT: u64 = 220_500;

pub const POOL3_BOUNTY_PCT: u8 = 30;
pub const POOL3_BOUNTY_TOTAL_FORT: u64 = 2_100_000;
pub const POOL3_BOUNTY_GENESIS_FORT: u64 = 210_000;
pub const POOL3_BOUNTY_ANNUAL_FORT: u64 = 94_500;
pub const BOUNTY_PRE_MAINNET_BUCKET_FORT: u64 = 105_000;
pub const BOUNTY_POST_MAINNET_GENESIS_BUCKET_FORT: u64 = 105_000;
pub const BOUNTY_POST_MAINNET_YEAR1_FORT: u64 = 199_500; // 105,000 + 94,500
pub const BOUNTY_CUMULATIVE_YEAR1_FORT: u64 = 304_500; // 105,000 + 199,500
pub const MAX_PRE_MAINNET_TIP_FORT: u64 = 10_000;
pub const MAX_POST_MAINNET_TIP_FORT: u64 = 5_000;
pub const TIP_TIMELOCK_MAINNET_MS: u64 = 7 * 86_400_000; // 7 days on Mainnet (4134)
pub const TIP_TIMELOCK_MARANAIA_MS: u64 = 10 * 60_000; // 10 minutes on Maranaia (4314)

pub fn max_tip_for_bucket(bucket: &str) -> u64 {
    if bucket == "pre-mainnet" {
        MAX_PRE_MAINNET_TIP_FORT
    } else {
        MAX_POST_MAINNET_TIP_FORT
    }
}

pub const LIMIT_REPORTS_24H: usize = 3;
pub const LIMIT_REPORTS_7D: usize = 10;
pub const LIMIT_OPEN_DISCLOSURES: usize = 5;
pub const LIMIT_MESSAGES_24H: usize = 20;
pub const LIMIT_ATTACHMENTS_24H: usize = 20;

pub const WINDOW_24H_MS: u64 = 86_400_000;
pub const WINDOW_7D_MS: u64 = 7 * 86_400_000;
pub const REMINDER_PENDING_PAYOUT_MS: u64 = 3 * 86_400_000; // > 3 days
pub const REMINDER_FIXED_AWAITING_PUB_MS: u64 = 7 * 86_400_000; // > 7 days

pub const MAX_ENCRYPTED_REPORT_BYTES: usize = 512 * 1024;
pub const MAX_ENCRYPTED_ATTACHMENT_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_ENCRYPTED_REPLY_BYTES: usize = 64 * 1024;

const SCHEMA_REPORT: &str = "report_v1";
const SCHEMA_REPORT_BLOB: &str = "report_blob_v1";
const SCHEMA_ATTACHMENT: &str = "attachment_v1";
const SCHEMA_ATTACHMENT_BLOB: &str = "attachment_blob_v1";
const SCHEMA_MESSAGE: &str = "message_v1";
const SCHEMA_AMENDMENT: &str = "amendment_v1";
const SCHEMA_TRIAGE: &str = "triage_decision_v1";
const SCHEMA_PUBLICATION: &str = "publication_v1";
const SCHEMA_PAYOUT_BATCH: &str = "payout_batch_v1";
const SCHEMA_TIP: &str = "contributor_tip_v1";
const SCHEMA_TOPUP: &str = "pool_topup_v1";
const SCHEMA_RATE_EVENT: &str = "rate_event_v1";

pub const OPEN_STATUSES: &[&str] = &[
    "received",
    "triaging",
    "accepted",
    "fixed",
    "awaiting_publication",
    "claimable",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RateLimitRejection {
    pub limit_name: String,
    pub current_usage: usize,
    pub limit: usize,
    pub retry_after_secs: u64,
    pub limits: Value,
}

#[derive(Debug, Clone)]
pub enum BountyError {
    BadRequest(String),
    Unauthorized(String),
    Forbidden(String),
    NotFound(String),
    Conflict(String),
    RateLimited(RateLimitRejection),
    Internal(String),
}

impl BountyError {
    pub fn status_code(&self) -> u16 {
        match self {
            BountyError::BadRequest(_) => 400,
            BountyError::Unauthorized(_) => 401,
            BountyError::Forbidden(_) => 403,
            BountyError::NotFound(_) => 404,
            BountyError::Conflict(_) => 409,
            BountyError::RateLimited(_) => 429,
            BountyError::Internal(_) => 500,
        }
    }

    pub fn to_json(&self) -> Value {
        match self {
            BountyError::BadRequest(m) => json!({ "error": m }),
            BountyError::Unauthorized(m) => json!({ "error": m }),
            BountyError::Forbidden(m) => json!({ "error": m }),
            BountyError::NotFound(m) => json!({ "error": m }),
            BountyError::Conflict(m) => json!({ "error": m }),
            BountyError::RateLimited(rl) => json!({
                "error": "rate_limit_exceeded",
                "limit_name": rl.limit_name,
                "current_usage": rl.current_usage,
                "limit": rl.limit,
                "retry_after_secs": rl.retry_after_secs,
                "limits": rl.limits,
            }),
            BountyError::Internal(m) => json!({ "error": m }),
        }
    }

    pub fn retry_after_secs(&self) -> Option<u64> {
        match self {
            BountyError::RateLimited(rl) => Some(rl.retry_after_secs),
            _ => None,
        }
    }
}

impl From<String> for BountyError {
    fn from(s: String) -> Self {
        BountyError::BadRequest(s)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BountyReportRecord {
    pub report_id: String,
    pub account_id: String,
    pub phase: String,
    pub chain_binding: u64,
    #[serde(default)]
    pub platform_version: Option<String>,
    pub status: String,
    pub encryption_format: String, // "fort-bounty-pq-v1" | "pgp"
    pub pq_kid: Option<String>,
    pub encrypted_blob_key: String,
    pub encrypted_blob_sha3: String,
    pub content_commitment: String,
    pub initial_payee_commitment: String,
    pub current_payee_commitment: String,
    pub amendment_key_hash: String,
    pub report_salt_hex: String,
    pub report_commitment: String,
    pub anchor_id: String,
    pub submitted_at_ms: u64,
    pub updated_at_ms: u64,
    pub severity: Option<String>,
    pub reward_fort: Option<u64>,
    pub fix_commit: Option<String>,
    pub fix_release: Option<String>,
    pub accepted_at_ms: Option<u64>,
    pub fixed_at_ms: Option<u64>,
    pub published_at_ms: Option<u64>,
    pub payout_batch_id: Option<String>,
    pub attribution_opt_in: bool,
    pub attachment_count: u32,
    pub message_count: u32,
    pub amendment_count: u32,
    pub last_amendment_nonce: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriageDecisionRecord {
    pub decision_id: String,
    pub report_id: String,
    pub status: String,
    pub severity: Option<String>,
    pub reward_fort: Option<u64>,
    pub fix_commit: Option<String>,
    pub fix_release: Option<String>,
    pub notes: String,
    pub decided_at_ms: u64,
    pub admin_account_id: String,
    pub passkey_assertion: VerifiedAssertionReceipt,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublishedDisclosureRecord {
    pub report_id: String,
    pub phase: String,
    pub chain_binding: u64,
    #[serde(default)]
    pub platform_version: Option<String>,
    pub title: String,
    pub summary: String,
    pub finding_text: String,
    pub severity: String,
    pub reward_fort: u64,
    pub fix_commit: Option<String>,
    pub fix_release: Option<String>,
    pub content_commitment: String,
    #[serde(default)]
    pub content_salt_hex: Option<String>,
    pub report_commitment: String,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub rationale_url: Option<String>,
    #[serde(default)]
    pub rationale_hash: Option<String>,
    pub published_at_ms: u64,
    pub account_id: String,
    pub attributed: bool,
    pub credit_display: String, // "anonymous researcher" unless explicitly opted in
    pub credit_handle: Option<String>,
    pub publish_payout_calldata_hex: String,
    pub backend_signature: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PayoutBatchRecord {
    pub batch_id: String,
    #[serde(default = "default_batch_kind")]
    pub batch_kind: String, // "rewards" | "tips"
    pub phase: String,
    pub chain_id: u64,
    pub status: String, // "prepared" | "authorisation_requested" | "authorised" | "executed"
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    pub created_by_admin: String,
    pub total_reward_fort: u64,
    pub items: Vec<PayoutBatchItem>,
    #[serde(default)]
    pub tip_items: Vec<TipBatchItem>,
    pub schedule_payout_calldata_hex: String,
    pub authorize_batch_calldata_hex: String,
    pub backend_signature: Value,
    pub authorisation_request_id: Option<String>,
    pub honeypot_approval_url: Option<String>,
    pub authorisation_requested_at_ms: Option<u64>,
    pub authorised_tx_hash: Option<String>,
}

fn default_batch_kind() -> String {
    "rewards".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContributorTipRecord {
    pub tip_id: String,
    pub tip_nonce: u64,
    pub phase: String,
    pub chain_id: u64,
    pub contract_address: String,
    pub bucket: String, // "pre-mainnet" | "post-mainnet"
    pub bucket_id: u8,  // 0 = pre-mainnet, 1 = post-mainnet
    pub amount_fort: u64,
    pub linked_report_id: Option<String>,
    pub linked_account_id: Option<String>,
    pub report_commitment_or_zero: String, // 64-hex (all 0s if standalone)
    pub recipient_commitment: String,      // 64-hex
    pub recipient_name: String,            // "anonymous researcher" default unless opted in
    pub attributed: bool,
    pub credit_handle: Option<String>,
    pub reason: String,
    pub rationale_url: String,  // FIP-119 commit-pinned GitHub blob URL
    pub rationale_hash: String, // non-zero 32-byte SHA3-256 hex
    pub tip_hash: String,       // SHA3-256("fort:bounty:tip:v1:" || ...)
    pub timelock_ms: u64,       // 7d Mainnet / 10m Maranaia
    pub timelock_eta_ms: u64,
    pub status: String, // "scheduled" | "batched" | "authorisation_requested" | "authorised" | "paid"
    pub tip_batch_id: Option<String>,
    pub schedule_tip_calldata_hex: String,
    pub backend_signature: Value,
    pub passkey_assertion: VerifiedAssertionReceipt,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TipBatchItem {
    pub tip_id: String,
    pub bucket: String,
    pub amount_fort: u64,
    pub linked_report_id: Option<String>,
    pub recipient_name: String,
    pub recipient_commitment: String,
    pub reason: String,
    pub rationale_url: String,
    pub rationale_hash: String,
    pub tip_hash: String,
    pub timelock_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PoolTopUpRecord {
    pub topup_id: String,
    pub source: String, // "grants_dao_k7" | "permissionless_post_mainnet" | "voluntary"
    pub bucket: String, // "pre-mainnet" | "post-mainnet"
    pub amount_fort: u64,
    pub tx_hash: Option<String>,
    pub dao_proposal_id: Option<u64>,
    pub recorded_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PayoutBatchItem {
    pub report_id: String,
    pub severity: String,
    pub reward_fort: u64,
    pub payee_commitment: String,
    pub report_commitment: String,
    pub published_before_claim: bool,
}

// ============================================================================
// Reward Band & Budget Helpers
// ============================================================================

pub fn reward_band(phase: &str, severity: &str) -> Result<(u64, u64), String> {
    let is_post = phase == "mainnet";
    match severity.trim().to_ascii_lowercase().as_str() {
        "critical" => Ok((2_500, 5_000)),
        "high" => Ok((800, 2_000)),
        "medium" => {
            if is_post {
                Ok((100, 300))
            } else {
                Ok((200, 600))
            }
        }
        "low" => {
            if is_post {
                Ok((20, 75))
            } else {
                Ok((40, 150))
            }
        }
        "info" | "informational" => {
            if is_post {
                Ok((0, 0))
            } else {
                Ok((10, 20))
            }
        }
        other => Err(format!(
            "invalid severity `{other}` (allowed: critical, high, medium, low, info)"
        )),
    }
}

pub fn normalize_severity(raw: &str) -> Result<&'static str, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "critical" => Ok("critical"),
        "high" => Ok("high"),
        "medium" => Ok("medium"),
        "low" => Ok("low"),
        "info" | "informational" => Ok("info"),
        other => Err(format!(
            "invalid severity `{other}` (allowed: critical, high, medium, low, info)"
        )),
    }
}

pub fn validate_reward_for_band(phase: &str, severity: &str, reward_fort: u64) -> Result<(), String> {
    let (min_f, max_f) = reward_band(phase, severity)?;
    if reward_fort < min_f || reward_fort > max_f {
        return Err(format!(
            "reward_fort {reward_fort} out of valid {phase} band for `{severity}` ({min_f}..={max_f} FORT)"
        ));
    }
    Ok(())
}

pub fn severity_u8(severity: &str) -> u8 {
    match severity.trim().to_ascii_lowercase().as_str() {
        "info" | "informational" => 1,
        "low" => 2,
        "medium" => 3,
        "high" => 4,
        "critical" => 5,
        _ => 1,
    }
}

pub fn program_policy_config() -> Value {
    let ps = anchoring::load_phase_state();
    json!({
        "domain": auth::rp_id(),
        "version": "0.9.5",
        "fip": "FIP-120",
        "phase": ps.phase,
        "chain_binding": ps.chain_binding,
        "bounty_contract_4134": ps.bounty_contract_4134,
        "bounty_contract_4314": ps.bounty_contract_4314,
        "maranaia_genesis_hash": MARANAIA_V095_GENESIS_HASH,
        "cutover_activated_at_ms": ps.cutover_activated_at_ms,
        "pool3_funding": {
            "pool3_total_fort": POOL3_TOTAL_FORT,
            "grants_dao_audits_pct": POOL3_GRANTS_AUDITS_PCT,
            "grants_dao_audits_total_fort": POOL3_GRANTS_AUDITS_TOTAL_FORT,
            "grants_dao_audits_genesis_fort": POOL3_GRANTS_AUDITS_GENESIS_FORT,
            "grants_dao_audits_annual_fort": POOL3_GRANTS_AUDITS_ANNUAL_FORT,
            "bug_bounty_pct": POOL3_BOUNTY_PCT,
            "bug_bounty_total_fort": POOL3_BOUNTY_TOTAL_FORT,
            "bug_bounty_genesis_fort": POOL3_BOUNTY_GENESIS_FORT,
            "bug_bounty_annual_fort": POOL3_BOUNTY_ANNUAL_FORT,
            "pre_mainnet_bucket_fort": BOUNTY_PRE_MAINNET_BUCKET_FORT,
            "post_mainnet_genesis_bucket_fort": BOUNTY_POST_MAINNET_GENESIS_BUCKET_FORT,
            "post_mainnet_year1_fort": BOUNTY_POST_MAINNET_YEAR1_FORT,
            "cumulative_year1_fort": BOUNTY_CUMULATIVE_YEAR1_FORT,
        },
        "reward_bands": {
            "pre_mainnet": {
                "critical": [2_500, 5_000],
                "high": [800, 2_000],
                "medium": [200, 600],
                "low": [40, 150],
                "info": [10, 20],
            },
            "mainnet": {
                "critical": [2_500, 5_000],
                "high": [800, 2_000],
                "medium": [100, 300],
                "low": [20, 75],
                "info": [0, 0],
            }
        },
        "rate_limits": {
            "zero_fee": true,
            "zero_stake": true,
            "shared_across_web_and_mcp": true,
            "reports_per_24h": LIMIT_REPORTS_24H,
            "reports_per_7d": LIMIT_REPORTS_7D,
            "max_open_disclosures": LIMIT_OPEN_DISCLOSURES,
            "messages_per_24h": LIMIT_MESSAGES_24H,
            "attachments_per_24h": LIMIT_ATTACHMENTS_24H,
            "max_finding_bytes": crypto::MAX_FINDING_BYTES,
        },
        "bounty_proxy": {
            "4314": FORTITUDE_BUG_BOUNTY_PROXY_4314,
            "4134": FORTITUDE_BUG_BOUNTY_PROXY_4134,
        },
        "grexie_authority_registry": {
            "4314": auth::GREXIE_AUTHORITY_REGISTRY_4314,
            "4134": auth::GREXIE_AUTHORITY_REGISTRY_4134,
            "recovery_multisig": {
                "format": "tag40",
                "signers": 3,
                "normal_threshold": 1,
                "emergency_threshold": 2,
            },
        },
        "v095_selectors": {
            "amendPayee": format!("0x{}", hex::encode(fip4_selector("amendPayee(bytes32,bytes32,u64,bytes,bytes)"))),
            "claimPayout": format!("0x{}", hex::encode(fip4_selector("claimPayout(u64,bytes,bytes)"))),
            "bucketBalances": format!("0x{}", hex::encode(fip4_selector("bucketBalances()"))),
            "totalPaid": format!("0x{}", hex::encode(fip4_selector("totalPaid()"))),
        },
        "contributor_tips": {
            "timelock_mainnet_ms": TIP_TIMELOCK_MAINNET_MS,
            "timelock_maranaia_ms": TIP_TIMELOCK_MARANAIA_MS,
            "disclosure_standard": "FIP-119",
            "default_recipient_name": "anonymous researcher",
        },
        "pool_telemetry": pool_balances_snapshot().unwrap_or(json!({})),
        "grants_dao_url": "https://grants.fortitude.grexie.com",
        "blocktsa_url": anchoring::blocktsa_base_url(),
        "support_url": "https://hello.grexie.com",
    })
}

// ============================================================================
// Shared Rate Limits (Web Portal + Researcher MCP Combined)
// ============================================================================

fn load_rate_events(account_id: &str, kind: &str, window_ms: u64, now: u64) -> Result<Vec<u64>, String> {
    let rows = query_encrypted_json(
        TABLE_REPORTS,
        &format!("RL#{account_id}#{kind}"),
        Some("E#"),
        SCHEMA_RATE_EVENT,
        500,
    )?;
    let cutoff = now.saturating_sub(window_ms);
    let mut ts: Vec<u64> = rows
        .into_iter()
        .filter_map(|(_, v)| v.get("ts_ms").and_then(Value::as_u64))
        .filter(|&t| t > cutoff)
        .collect();
    ts.sort();
    Ok(ts)
}

fn record_rate_event(account_id: &str, kind: &str, now: u64) -> Result<(), String> {
    let rnd = runtime::random_hex(6)?;
    put_encrypted_json(
        TABLE_REPORTS,
        &format!("RL#{account_id}#{kind}"),
        Some(&format!("E#{now:013}#{rnd}")),
        SCHEMA_RATE_EVENT,
        &json!({ "ts_ms": now, "kind": kind }),
    )
}

pub fn load_reports_for_account(account_id: &str) -> Result<Vec<BountyReportRecord>, String> {
    let rows = query_encrypted_json(
        TABLE_REPORTS,
        &format!("ACC_REPORTS#{account_id}"),
        Some("R#"),
        SCHEMA_REPORT,
        1_000,
    )?;
    let mut out = Vec::with_capacity(rows.len());
    for (_, v) in rows {
        if let Ok(r) = serde_json::from_value::<BountyReportRecord>(v) {
            out.push(r);
        }
    }
    out.sort_by(|a, b| b.submitted_at_ms.cmp(&a.submitted_at_ms));
    Ok(out)
}

pub fn load_report(report_id: &str) -> Result<Option<BountyReportRecord>, String> {
    let Some(val) = get_encrypted_json(
        TABLE_REPORTS,
        &format!("REPORT#{report_id}"),
        None,
        SCHEMA_REPORT,
    )?
    else {
        return Ok(None);
    };
    let r: BountyReportRecord =
        serde_json::from_value(val).map_err(|e| format!("corrupt report record: {e}"))?;
    Ok(Some(r))
}

fn save_report(r: &BountyReportRecord) -> Result<(), String> {
    let val = serde_json::to_value(r).map_err(|e| e.to_string())?;
    put_encrypted_json(
        TABLE_REPORTS,
        &format!("REPORT#{}", r.report_id),
        None,
        SCHEMA_REPORT,
        &val,
    )?;
    put_encrypted_json(
        TABLE_REPORTS,
        &format!("ACC_REPORTS#{}", r.account_id),
        Some(&format!("R#{}", r.report_id)),
        SCHEMA_REPORT,
        &val,
    )?;
    put_encrypted_json(
        TABLE_REPORTS,
        "ALL_REPORTS",
        Some(&format!("R#{:013}#{}", r.submitted_at_ms, r.report_id)),
        SCHEMA_REPORT,
        &val,
    )?;
    Ok(())
}

pub fn list_all_reports() -> Result<Vec<BountyReportRecord>, String> {
    let rows = query_encrypted_json(TABLE_REPORTS, "ALL_REPORTS", Some("R#"), SCHEMA_REPORT, 50_000)?;
    let mut out = Vec::with_capacity(rows.len());
    for (_, v) in rows {
        if let Ok(r) = serde_json::from_value::<BountyReportRecord>(v) {
            out.push(r);
        }
    }
    out.sort_by(|a, b| b.submitted_at_ms.cmp(&a.submitted_at_ms));
    Ok(out)
}

pub fn compute_rate_limit_usage(account_id: &str) -> Result<(usize, usize, usize, usize, usize, Vec<u64>, Vec<u64>, Vec<u64>, Vec<u64>), String> {
    let now = runtime::now_ms();
    let r_7d = load_rate_events(account_id, "report", WINDOW_7D_MS, now)?;
    let cutoff_24h = now.saturating_sub(WINDOW_24H_MS);
    let r_24h: Vec<u64> = r_7d.iter().copied().filter(|&t| t > cutoff_24h).collect();
    let msgs_24h = load_rate_events(account_id, "message", WINDOW_24H_MS, now)?;
    let atts_24h = load_rate_events(account_id, "attachment", WINDOW_24H_MS, now)?;
    let open_count = load_reports_for_account(account_id)?
        .into_iter()
        .filter(|r| OPEN_STATUSES.contains(&r.status.as_str()))
        .count();
    Ok((
        r_24h.len(),
        r_7d.len(),
        open_count,
        msgs_24h.len(),
        atts_24h.len(),
        r_24h,
        r_7d,
        msgs_24h,
        atts_24h,
    ))
}

pub fn rate_limit_snapshot_json(account_id: &str) -> Result<Value, String> {
    let (u24, u7d, open_cnt, m24, a24, _, _, _, _) = compute_rate_limit_usage(account_id)?;
    Ok(json!({
        "reports_24h": { "used": u24, "limit": LIMIT_REPORTS_24H },
        "reports_7d": { "used": u7d, "limit": LIMIT_REPORTS_7D },
        "open_disclosures": { "used": open_cnt, "limit": LIMIT_OPEN_DISCLOSURES },
        "messages_24h": { "used": m24, "limit": LIMIT_MESSAGES_24H },
        "attachments_24h": { "used": a24, "limit": LIMIT_ATTACHMENTS_24H },
    }))
}

fn retry_after_for_oldest(events: &[u64], window_ms: u64, now: u64) -> u64 {
    if let Some(&oldest) = events.first() {
        let expires = oldest.saturating_add(window_ms);
        if expires > now {
            return (expires - now + 999) / 1000;
        }
    }
    60
}

fn check_new_report_limits(account_id: &str) -> Result<(), BountyError> {
    let now = runtime::now_ms();
    let (u24, u7d, open_cnt, m24, a24, r24, r7d, _, _) =
        compute_rate_limit_usage(account_id).map_err(BountyError::Internal)?;
    let limits_json = json!({
        "reports_24h": { "used": u24, "limit": LIMIT_REPORTS_24H },
        "reports_7d": { "used": u7d, "limit": LIMIT_REPORTS_7D },
        "open_disclosures": { "used": open_cnt, "limit": LIMIT_OPEN_DISCLOSURES },
        "messages_24h": { "used": m24, "limit": LIMIT_MESSAGES_24H },
        "attachments_24h": { "used": a24, "limit": LIMIT_ATTACHMENTS_24H },
    });
    if open_cnt >= LIMIT_OPEN_DISCLOSURES {
        return Err(BountyError::RateLimited(RateLimitRejection {
            limit_name: "open_disclosures".to_string(),
            current_usage: open_cnt,
            limit: LIMIT_OPEN_DISCLOSURES,
            retry_after_secs: 3600,
            limits: limits_json,
        }));
    }
    if u24 >= LIMIT_REPORTS_24H {
        return Err(BountyError::RateLimited(RateLimitRejection {
            limit_name: "reports_24h".to_string(),
            current_usage: u24,
            limit: LIMIT_REPORTS_24H,
            retry_after_secs: retry_after_for_oldest(&r24, WINDOW_24H_MS, now),
            limits: limits_json,
        }));
    }
    if u7d >= LIMIT_REPORTS_7D {
        return Err(BountyError::RateLimited(RateLimitRejection {
            limit_name: "reports_7d".to_string(),
            current_usage: u7d,
            limit: LIMIT_REPORTS_7D,
            retry_after_secs: retry_after_for_oldest(&r7d, WINDOW_7D_MS, now),
            limits: limits_json,
        }));
    }
    Ok(())
}

fn check_message_limit(account_id: &str) -> Result<(), BountyError> {
    let now = runtime::now_ms();
    let (u24, u7d, open_cnt, m24, a24, _, _, msgs_24h, _) =
        compute_rate_limit_usage(account_id).map_err(BountyError::Internal)?;
    if m24 >= LIMIT_MESSAGES_24H {
        let limits_json = json!({
            "reports_24h": { "used": u24, "limit": LIMIT_REPORTS_24H },
            "reports_7d": { "used": u7d, "limit": LIMIT_REPORTS_7D },
            "open_disclosures": { "used": open_cnt, "limit": LIMIT_OPEN_DISCLOSURES },
            "messages_24h": { "used": m24, "limit": LIMIT_MESSAGES_24H },
            "attachments_24h": { "used": a24, "limit": LIMIT_ATTACHMENTS_24H },
        });
        return Err(BountyError::RateLimited(RateLimitRejection {
            limit_name: "messages_24h".to_string(),
            current_usage: m24,
            limit: LIMIT_MESSAGES_24H,
            retry_after_secs: retry_after_for_oldest(&msgs_24h, WINDOW_24H_MS, now),
            limits: limits_json,
        }));
    }
    Ok(())
}

fn check_attachment_limit(account_id: &str) -> Result<(), BountyError> {
    let now = runtime::now_ms();
    let (u24, u7d, open_cnt, m24, a24, _, _, _, atts_24h) =
        compute_rate_limit_usage(account_id).map_err(BountyError::Internal)?;
    if a24 >= LIMIT_ATTACHMENTS_24H {
        let limits_json = json!({
            "reports_24h": { "used": u24, "limit": LIMIT_REPORTS_24H },
            "reports_7d": { "used": u7d, "limit": LIMIT_REPORTS_7D },
            "open_disclosures": { "used": open_cnt, "limit": LIMIT_OPEN_DISCLOSURES },
            "messages_24h": { "used": m24, "limit": LIMIT_MESSAGES_24H },
            "attachments_24h": { "used": a24, "limit": LIMIT_ATTACHMENTS_24H },
        });
        return Err(BountyError::RateLimited(RateLimitRejection {
            limit_name: "attachments_24h".to_string(),
            current_usage: a24,
            limit: LIMIT_ATTACHMENTS_24H,
            retry_after_secs: retry_after_for_oldest(&atts_24h, WINDOW_24H_MS, now),
            limits: limits_json,
        }));
    }
    Ok(())
}

// ============================================================================
// Researcher Workflows (Submit, Attach, Reply, Amend, Receipt, Attribution)
// ============================================================================

/// Submits an encrypted vulnerability report (rejects plaintext, verifies commitment,
/// double-encrypts blob at rest with separate DB keyring, anchors commitment, signs receipt).
pub fn submit_report(account_id: &str, body: &Value) -> Result<Value, BountyError> {
    check_new_report_limits(account_id)?;

    let pq_ring = PqTriageKeyring::load().map_err(BountyError::Internal)?;
    let enc_val = body.get("encrypted_report").ok_or_else(|| {
        BountyError::BadRequest(
            "plaintext_rejected: `encrypted_report` (fort-bounty-pq-v1 or PGP armor) is required"
                .into(),
        )
    })?;
    let submission = validate_encrypted_payload(&pq_ring, enc_val).map_err(BountyError::BadRequest)?;
    let (enc_format, pq_kid, blob_bytes) = match submission {
        EncryptedSubmission::PqV1 {
            envelope,
            canonical_bytes,
        } => ("fort-bounty-pq-v1".to_string(), Some(envelope.kid), canonical_bytes),
        EncryptedSubmission::PgpArmored {
            canonical_bytes, ..
        } => ("pgp".to_string(), None, canonical_bytes),
    };
    if blob_bytes.len() > MAX_ENCRYPTED_REPORT_BYTES {
        return Err(BountyError::BadRequest(format!(
            "encrypted_report exceeds max size ({MAX_ENCRYPTED_REPORT_BYTES} bytes)"
        )));
    }

    let content_commitment_hex = body
        .get("content_commitment")
        .and_then(Value::as_str)
        .ok_or_else(|| BountyError::BadRequest("missing content_commitment (32-byte hex)".into()))?;
    let payee_commitment_hex = body
        .get("payee_commitment")
        .and_then(Value::as_str)
        .ok_or_else(|| BountyError::BadRequest("missing payee_commitment (32-byte hex)".into()))?;
    let amendment_key_hash_hex = body
        .get("amendment_key_hash")
        .and_then(Value::as_str)
        .ok_or_else(|| BountyError::BadRequest("missing amendment_key_hash (32-byte hex)".into()))?;
    let report_salt_hex = body
        .get("salt")
        .or_else(|| body.get("report_salt"))
        .and_then(Value::as_str)
        .ok_or_else(|| BountyError::BadRequest("missing report salt (32-byte hex)".into()))?;

    let content_comm =
        decode_hex_32(content_commitment_hex, "content_commitment").map_err(BountyError::BadRequest)?;
    let payee_comm =
        decode_hex_32(payee_commitment_hex, "payee_commitment").map_err(BountyError::BadRequest)?;
    if payee_comm.iter().all(|&b| b == 0) {
        return Err(BountyError::BadRequest(
            "payee_commitment is required and must be a non-zero 32-byte SHA3-256 commitment to your Mainnet FortitudeBugBountyProxy ft1... tag40"
                .into(),
        ));
    }
    let amend_hash =
        decode_hex_32(amendment_key_hash_hex, "amendment_key_hash").map_err(BountyError::BadRequest)?;
    let salt = decode_hex_32(report_salt_hex, "salt").map_err(BountyError::BadRequest)?;

    let blob_sha3 = sha3_256(&blob_bytes);
    let ps = anchoring::load_phase_state();
    let computed_report_comm = compute_report_commitment(
        ps.chain_binding,
        &content_comm,
        &payee_comm,
        &amend_hash,
        &salt,
    );
    let computed_report_comm_hex = hex::encode(computed_report_comm);

    if let Some(client_rc) = body.get("report_commitment").and_then(Value::as_str) {
        let provided = decode_hex_32(client_rc, "report_commitment").map_err(BountyError::BadRequest)?;
        if provided != computed_report_comm {
            return Err(BountyError::BadRequest(format!(
                "report_commitment mismatch for phase `{}` (chain_binding={}): server computed {}, client sent {}",
                ps.phase,
                ps.chain_binding,
                computed_report_comm_hex,
                hex::encode(provided)
            )));
        }
    }

    let platform_version = sanitize_platform_version(
        body.get("platform_version")
            .or_else(|| body.get("version"))
            .and_then(Value::as_str),
    )
    .map_err(BountyError::BadRequest)?;

    let now = runtime::now_ms();
    let report_id = format!("brpt_{now}_{}", runtime::random_hex(6).map_err(BountyError::Internal)?);
    let blob_key = format!("reports/{report_id}/encrypted_report.bin");
    put_encrypted_blob(&blob_key, SCHEMA_REPORT_BLOB, &blob_bytes).map_err(BountyError::Internal)?;

    let anchor = anchoring::record_anchor_commitment("report", &report_id, &computed_report_comm_hex)
        .map_err(BountyError::Internal)?;

    let rec = BountyReportRecord {
        report_id: report_id.clone(),
        account_id: account_id.to_string(),
        phase: ps.phase.clone(),
        chain_binding: ps.chain_binding,
        platform_version: platform_version.clone(),
        status: "received".to_string(),
        encryption_format: enc_format,
        pq_kid,
        encrypted_blob_key: blob_key,
        encrypted_blob_sha3: hex::encode(blob_sha3),
        content_commitment: hex::encode(content_comm),
        initial_payee_commitment: hex::encode(payee_comm),
        current_payee_commitment: hex::encode(payee_comm),
        amendment_key_hash: hex::encode(amend_hash),
        report_salt_hex: hex::encode(salt),
        report_commitment: computed_report_comm_hex.clone(),
        anchor_id: anchor.anchor_id.clone(),
        submitted_at_ms: now,
        updated_at_ms: now,
        severity: None,
        reward_fort: None,
        fix_commit: None,
        fix_release: None,
        accepted_at_ms: None,
        fixed_at_ms: None,
        published_at_ms: None,
        payout_batch_id: None,
        attribution_opt_in: false, // Default anonymous!
        attachment_count: 0,
        message_count: 0,
        amendment_count: 0,
        last_amendment_nonce: 0,
    };
    save_report(&rec).map_err(BountyError::Internal)?;
    record_rate_event(account_id, "report", now).map_err(BountyError::Internal)?;

    // Non-blocking advisory AI pre-triage (strictly stripped of payout/identity,
    // stored encrypted at rest in TABLE_ADMIN for Grexie Treasury only; never fails submission!).
    let assessment = crate::nova::assess_report_nonblocking(
        &report_id,
        &rec.phase,
        &rec.encryption_format,
        &rec.encrypted_blob_key,
    );

    // Non-blocking zero-leak notification email to hello@grexie.com (severity & AI triage metadata
    // only; no report details or prose summary; marked urgent for High/Critical).
    let _ = crate::notify::send_new_report_email_nonblocking(&rec, &assessment);

    let receipt = build_researcher_receipt(account_id, &report_id)?;
    Ok(json!({
        "ok": true,
        "report_id": report_id,
        "status": "received",
        "phase": ps.phase,
        "chain_binding": ps.chain_binding,
        "platform_version": platform_version,
        "report_commitment": computed_report_comm_hex,
        "encrypted_blob_sha3": hex::encode(blob_sha3),
        "anchor_id": anchor.anchor_id,
        "receipt": receipt,
        "rate_limits": rate_limit_snapshot_json(account_id).unwrap_or(json!({})),
    }))
}

/// Attaches a client-side encrypted file to an existing report (enforces ciphertext-only + 20/24h).
pub fn attach_encrypted_file(
    account_id: &str,
    report_id: &str,
    body: &Value,
) -> Result<Value, BountyError> {
    check_attachment_limit(account_id)?;
    let mut rec = load_report(report_id)
        .map_err(BountyError::Internal)?
        .ok_or_else(|| BountyError::NotFound(format!("report `{report_id}` not found")))?;
    if rec.account_id != account_id {
        return Err(BountyError::Forbidden("report does not belong to this account".into()));
    }

    let pq_ring = PqTriageKeyring::load().map_err(BountyError::Internal)?;
    let enc_val = body.get("encrypted_attachment").ok_or_else(|| {
        BountyError::BadRequest(
            "plaintext_rejected: `encrypted_attachment` (fort-bounty-pq-v1 or PGP armor) is required"
                .into(),
        )
    })?;
    let sub = validate_encrypted_payload(&pq_ring, enc_val).map_err(BountyError::BadRequest)?;
    let (enc_format, pq_kid, blob_bytes) = match sub {
        EncryptedSubmission::PqV1 {
            envelope,
            canonical_bytes,
        } => ("fort-bounty-pq-v1".to_string(), Some(envelope.kid), canonical_bytes),
        EncryptedSubmission::PgpArmored {
            canonical_bytes, ..
        } => ("pgp".to_string(), None, canonical_bytes),
    };
    if blob_bytes.len() > MAX_ENCRYPTED_ATTACHMENT_BYTES {
        return Err(BountyError::BadRequest(format!(
            "encrypted_attachment exceeds max size ({MAX_ENCRYPTED_ATTACHMENT_BYTES} bytes)"
        )));
    }

    let now = runtime::now_ms();
    let att_id = format!("batt_{now}_{}", runtime::random_hex(6).map_err(BountyError::Internal)?);
    let blob_key = format!("reports/{report_id}/attachments/{att_id}.bin");
    let blob_sha3 = hex::encode(sha3_256(&blob_bytes));
    put_encrypted_blob(&blob_key, SCHEMA_ATTACHMENT_BLOB, &blob_bytes).map_err(BountyError::Internal)?;

    let meta = json!({
        "attachment_id": att_id,
        "report_id": report_id,
        "encryption_format": enc_format,
        "pq_kid": pq_kid,
        "blob_key": blob_key,
        "encrypted_sha3": blob_sha3,
        "size_bytes": blob_bytes.len(),
        "uploaded_at_ms": now,
    });
    put_encrypted_json(
        TABLE_REPORTS,
        &format!("ATT#{report_id}"),
        Some(&format!("A#{now:013}#{att_id}")),
        SCHEMA_ATTACHMENT,
        &meta,
    )
    .map_err(BountyError::Internal)?;

    rec.attachment_count = rec.attachment_count.saturating_add(1);
    rec.updated_at_ms = now;
    save_report(&rec).map_err(BountyError::Internal)?;
    record_rate_event(account_id, "attachment", now).map_err(BountyError::Internal)?;

    Ok(json!({
        "ok": true,
        "attachment": meta,
        "rate_limits": rate_limit_snapshot_json(account_id).unwrap_or(json!({})),
    }))
}

/// Posts an encrypted follow-up reply on an existing disclosure (allowed even at 5 open disclosures!).
pub fn reply_to_triage(
    account_id: &str,
    report_id: &str,
    body: &Value,
) -> Result<Value, BountyError> {
    check_message_limit(account_id)?;
    let mut rec = load_report(report_id)
        .map_err(BountyError::Internal)?
        .ok_or_else(|| BountyError::NotFound(format!("report `{report_id}` not found")))?;
    if rec.account_id != account_id {
        return Err(BountyError::Forbidden("report does not belong to this account".into()));
    }

    let pq_ring = PqTriageKeyring::load().map_err(BountyError::Internal)?;
    let enc_val = body.get("encrypted_message").ok_or_else(|| {
        BountyError::BadRequest(
            "plaintext_rejected: `encrypted_message` (fort-bounty-pq-v1 or PGP armor) is required"
                .into(),
        )
    })?;
    let sub = validate_encrypted_payload(&pq_ring, enc_val).map_err(BountyError::BadRequest)?;
    let (enc_format, pq_kid, blob_bytes) = match sub {
        EncryptedSubmission::PqV1 {
            envelope,
            canonical_bytes,
        } => ("fort-bounty-pq-v1".to_string(), Some(envelope.kid), canonical_bytes),
        EncryptedSubmission::PgpArmored {
            canonical_bytes, ..
        } => ("pgp".to_string(), None, canonical_bytes),
    };
    if blob_bytes.len() > MAX_ENCRYPTED_REPLY_BYTES {
        return Err(BountyError::BadRequest(format!(
            "encrypted_message exceeds max size ({MAX_ENCRYPTED_REPLY_BYTES} bytes)"
        )));
    }

    let now = runtime::now_ms();
    let msg_id = format!("bmsg_{now}_{}", runtime::random_hex(6).map_err(BountyError::Internal)?);
    let msg_sha3 = hex::encode(sha3_256(&blob_bytes));
    let msg_rec = json!({
        "message_id": msg_id,
        "report_id": report_id,
        "sender": "researcher",
        "encryption_format": enc_format,
        "pq_kid": pq_kid,
        "encrypted_payload_b64": base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &blob_bytes),
        "encrypted_sha3": msg_sha3,
        "created_at_ms": now,
    });
    put_encrypted_json(
        TABLE_REPORTS,
        &format!("MSG#{report_id}"),
        Some(&format!("M#{now:013}#{msg_id}")),
        SCHEMA_MESSAGE,
        &msg_rec,
    )
    .map_err(BountyError::Internal)?;

    rec.message_count = rec.message_count.saturating_add(1);
    rec.updated_at_ms = now;
    save_report(&rec).map_err(BountyError::Internal)?;
    record_rate_event(account_id, "message", now).map_err(BountyError::Internal)?;

    Ok(json!({
        "ok": true,
        "message_id": msg_id,
        "report_id": report_id,
        "encrypted_sha3": msg_sha3,
        "created_at_ms": now,
        "rate_limits": rate_limit_snapshot_json(account_id).unwrap_or(json!({})),
    }))
}

/// Verifies a researcher's ML-DSA-65 signed payout address amendment against `amendmentKeyHash`
/// before anchoring the amendment (`BlockTSA` pre-mainnet / on-chain post-mainnet).
pub fn amend_payout_address(
    account_id: &str,
    report_id: &str,
    body: &Value,
) -> Result<Value, BountyError> {
    let mut rec = load_report(report_id)
        .map_err(BountyError::Internal)?
        .ok_or_else(|| BountyError::NotFound(format!("report `{report_id}` not found")))?;
    if rec.account_id != account_id {
        return Err(BountyError::Forbidden("report does not belong to this account".into()));
    }
    if rec.status == "paid" {
        return Err(BountyError::Conflict("cannot amend payout address after payout is completed".into()));
    }

    let new_payee_comm_hex = if let Some(pc) = body.get("new_payee_commitment").and_then(Value::as_str) {
        let bytes = decode_hex_32(pc, "new_payee_commitment").map_err(BountyError::BadRequest)?;
        if bytes.iter().all(|&b| b == 0) {
            return Err(BountyError::BadRequest(
                "new_payee_commitment must be a non-zero 32-byte SHA3-256 hash".into(),
            ));
        }
        // Cross-verify Mainnet FortitudeBugBountyProxy `ft1...` tag40 when supplied
        if let (Some(tag_str), Some(salt_s)) = (
            body.get("new_payout_tag40").and_then(Value::as_str),
            body.get("new_payee_salt").and_then(Value::as_str),
        ) {
            let bty_4134 = crypto::decode_fort_address_bytes(FORTITUDE_BUG_BOUNTY_PROXY_4134)
                .map_err(BountyError::Internal)?;
            let tag40 = crypto::decode_and_verify_tag40_base36(tag_str, 4134, &bty_4134)
                .map_err(BountyError::BadRequest)?;
            let mut raw32 = [0u8; 32];
            raw32.copy_from_slice(&tag40[..32]);
            let salt = decode_hex_32(salt_s, "new_payee_salt").map_err(BountyError::BadRequest)?;
            let expected = crypto::compute_tag40_payee_commitment(&raw32, &salt);
            if expected != bytes {
                return Err(BountyError::BadRequest(
                    "new_payee_commitment does not match SHA3-256(fort:bounty:payee:tag:v1: || rawTag32 || salt)".into(),
                ));
            }
        }
        hex::encode(bytes)
    } else if let (Some(tag_str), Some(salt_s)) = (
        body.get("new_payout_tag40").and_then(Value::as_str),
        body.get("new_payee_salt").and_then(Value::as_str),
    ) {
        let bty_4134 = crypto::decode_fort_address_bytes(FORTITUDE_BUG_BOUNTY_PROXY_4134)
            .map_err(BountyError::Internal)?;
        let tag40 = crypto::decode_and_verify_tag40_base36(tag_str, 4134, &bty_4134)
            .map_err(BountyError::BadRequest)?;
        let mut raw32 = [0u8; 32];
        raw32.copy_from_slice(&tag40[..32]);
        let salt = decode_hex_32(salt_s, "new_payee_salt").map_err(BountyError::BadRequest)?;
        hex::encode(crypto::compute_tag40_payee_commitment(&raw32, &salt))
    } else {
        return Err(BountyError::BadRequest(
            "provide non-zero `new_payee_commitment` (or Mainnet `new_payout_tag40` + `new_payee_salt`)".into(),
        ));
    };

    let nonce = body
        .get("amendment_nonce")
        .and_then(Value::as_u64)
        .unwrap_or(rec.last_amendment_nonce + 1);
    if nonce <= rec.last_amendment_nonce {
        return Err(BountyError::Conflict(format!(
            "amendment_nonce must be strictly greater than {}",
            rec.last_amendment_nonce
        )));
    }

    let pk_hex = body
        .get("amendment_mldsa65_pubkey_hex")
        .and_then(Value::as_str)
        .ok_or_else(|| BountyError::BadRequest("missing amendment_mldsa65_pubkey_hex".into()))?;
    let sig_hex = body
        .get("amendment_signature_hex")
        .and_then(Value::as_str)
        .ok_or_else(|| BountyError::BadRequest("missing amendment_signature_hex".into()))?;
    let pk_bytes =
        hex::decode(pk_hex.trim()).map_err(|_| BountyError::BadRequest("invalid amendment pubkey hex".into()))?;
    let sig_bytes = hex::decode(sig_hex.trim())
        .map_err(|_| BountyError::BadRequest("invalid amendment signature hex".into()))?;
    if pk_bytes.len() != MLDSA65_PK_LEN || sig_bytes.len() != MLDSA65_SIG_LEN {
        return Err(BountyError::BadRequest(format!(
            "amendment key must be {MLDSA65_PK_LEN}B ML-DSA-65 pubkey and {MLDSA65_SIG_LEN}B signature"
        )));
    }

    let key_hash = compute_amendment_key_hash(&pk_bytes).map_err(BountyError::BadRequest)?;
    if hex::encode(key_hash) != rec.amendment_key_hash {
        return Err(BountyError::Forbidden(
            "amendment_mldsa65_pubkey_hex does not match report's committed amendmentKeyHash".into(),
        ));
    }

    let sign_msg = format!(
        "fort:bounty:amend:v1:{}:{}:{}:{}",
        rec.report_id, rec.report_commitment, new_payee_comm_hex, nonce
    );
    if !verify_mldsa65(&pk_bytes, sign_msg.as_bytes(), b"", &sig_bytes) {
        return Err(BountyError::Forbidden(
            "invalid ML-DSA-65 amendment signature".into(),
        ));
    }

    // Compute deterministic amendment anchor leaf commitment
    let mut ah = sha3::Sha3_256::new();
    use sha3::Digest as _;
    ah.update(b"fort:bounty:amend-anchor:v1:");
    ah.update(&rec.chain_binding.to_le_bytes());
    ah.update(decode_hex_32(&rec.report_commitment, "report_commitment").unwrap());
    ah.update(decode_hex_32(&new_payee_comm_hex, "new_payee_commitment").unwrap());
    ah.update(&nonce.to_le_bytes());
    let amend_anchor_hex = hex::encode(ah.finalize());

    let anchor = anchoring::record_anchor_commitment("amendment", report_id, &amend_anchor_hex)
        .map_err(BountyError::Internal)?;

    let now = runtime::now_ms();
    let amend_id = format!("bamd_{now}_{}", runtime::random_hex(6).map_err(BountyError::Internal)?);
    let amend_rec = json!({
        "amendment_id": amend_id,
        "report_id": report_id,
        "amendment_nonce": nonce,
        "previous_payee_commitment": rec.current_payee_commitment,
        "new_payee_commitment": new_payee_comm_hex,
        "amendment_anchor_commitment": amend_anchor_hex,
        "anchor_id": anchor.anchor_id,
        "amended_at_ms": now,
    });
    put_encrypted_json(
        TABLE_REPORTS,
        &format!("AMEND#{report_id}"),
        Some(&format!("N#{nonce:010}")),
        SCHEMA_AMENDMENT,
        &amend_rec,
    )
    .map_err(BountyError::Internal)?;

    rec.current_payee_commitment = new_payee_comm_hex.clone();
    rec.last_amendment_nonce = nonce;
    rec.amendment_count = rec.amendment_count.saturating_add(1);
    rec.updated_at_ms = now;
    save_report(&rec).map_err(BountyError::Internal)?;
    let _ = crate::nova::sync_ledger_status_and_severity(
        report_id,
        &rec.status,
        rec.severity.as_deref(),
    );

    Ok(json!({
        "ok": true,
        "amendment": amend_rec,
    }))
}

/// Builds an ML-DSA-65 signed researcher receipt containing the report commitment,
/// Fortitude Merkle inclusion proof, and BlockTSA batch proof (when anchored).
pub fn build_researcher_receipt(account_id: &str, report_id: &str) -> Result<Value, BountyError> {
    let rec = load_report(report_id)
        .map_err(BountyError::Internal)?
        .ok_or_else(|| BountyError::NotFound(format!("report `{report_id}` not found")))?;
    if rec.account_id != account_id {
        return Err(BountyError::Forbidden("report does not belong to this account".into()));
    }
    let anchors = anchoring::list_anchors_for_report(report_id).map_err(BountyError::Internal)?;
    let primary_anchor = anchors.iter().find(|a| a.kind == "report").cloned();
    let blocktsa_batch = primary_anchor
        .as_ref()
        .and_then(|a| a.batch_id.as_deref())
        .and_then(|bid| anchoring::load_blocktsa_batch(bid).ok().flatten());

    let receipt_body = json!({
        "schema": "fort-bounty-receipt-v1",
        "report_id": rec.report_id,
        "phase": rec.phase,
        "chain_binding": rec.chain_binding,
        "status": rec.status,
        "report_commitment": rec.report_commitment,
        "content_commitment": rec.content_commitment,
        "initial_payee_commitment": rec.initial_payee_commitment,
        "current_payee_commitment": rec.current_payee_commitment,
        "encrypted_blob_sha3": rec.encrypted_blob_sha3,
        "amendment_key_hash": rec.amendment_key_hash,
        "submitted_at_ms": rec.submitted_at_ms,
        "fort_merkle": primary_anchor.as_ref().map(|a| json!({
            "anchor_id": a.anchor_id,
            "batch_id": a.batch_id,
            "root": a.fort_merkle_root,
            "leaf_index": a.merkle_index,
            "leaf_count": a.merkle_count,
            "proof": a.fort_merkle_proof,
            "blocktsa_digest": a.blocktsa_digest,
            "onchain_tx_hash": a.onchain_tx_hash,
        })),
        "blocktsa": blocktsa_batch.as_ref().map(|b| json!({
            "batch_id": b.batch_id,
            "digest": b.blocktsa_digest,
            "status": b.status,
            "proof_verified_locally": b.proof_verified_locally,
            "portable_proof": b.blocktsa_proof_json,
        })),
        "amendment_anchors": anchors.iter().filter(|a| a.kind == "amendment").collect::<Vec<_>>(),
    });

    let sig_ring = BackendSigningKeyring::load().map_err(BountyError::Internal)?;
    let signature = sig_ring
        .sign_domain_json("fort:bounty:receipt:v1:", &receipt_body)
        .map_err(BountyError::Internal)?;

    Ok(json!({
        "receipt": receipt_body,
        "signature": signature,
    }))
}

pub fn set_report_attribution(
    account_id: &str,
    report_id: &str,
    opt_in: bool,
) -> Result<Value, BountyError> {
    let mut rec = load_report(report_id)
        .map_err(BountyError::Internal)?
        .ok_or_else(|| BountyError::NotFound(format!("report `{report_id}` not found")))?;
    if rec.account_id != account_id {
        return Err(BountyError::Forbidden("report does not belong to this account".into()));
    }
    rec.attribution_opt_in = opt_in;
    rec.updated_at_ms = runtime::now_ms();
    save_report(&rec).map_err(BountyError::Internal)?;

    // Also update already-published disclosure credit if published
    if let Ok(Some(pub_val)) = get_encrypted_json(
        TABLE_REPORTS,
        &format!("PUBLISHED#{report_id}"),
        None,
        SCHEMA_PUBLICATION,
    ) {
        if let Ok(mut pub_rec) = serde_json::from_value::<PublishedDisclosureRecord>(pub_val) {
            if opt_in {
                if let Ok(Some(prof)) = profiles::load_profile(account_id) {
                    if prof.visible {
                        if let Some(h) = prof.handle {
                            pub_rec.attributed = true;
                            pub_rec.credit_display = h.clone();
                            pub_rec.credit_handle = Some(h);
                        }
                    }
                }
            } else {
                pub_rec.attributed = false;
                pub_rec.credit_display = "anonymous researcher".to_string();
                pub_rec.credit_handle = None;
            }
            let _ = save_published_disclosure(&pub_rec);
        }
    }

    Ok(json!({
        "ok": true,
        "report_id": report_id,
        "attribution_opt_in": opt_in,
    }))
}

pub fn researcher_report_summary(r: &BountyReportRecord) -> Value {
    json!({
        "report_id": r.report_id,
        "phase": r.phase,
        "chain_binding": r.chain_binding,
        "status": r.status,
        "encryption_format": r.encryption_format,
        "pq_kid": r.pq_kid,
        "report_commitment": r.report_commitment,
        "content_commitment": r.content_commitment,
        "current_payee_commitment": r.current_payee_commitment,
        "severity": r.severity,
        "reward_fort": r.reward_fort,
        "fix_commit": r.fix_commit,
        "fix_release": r.fix_release,
        "attribution_opt_in": r.attribution_opt_in,
        "attachment_count": r.attachment_count,
        "message_count": r.message_count,
        "amendment_count": r.amendment_count,
        "submitted_at_ms": r.submitted_at_ms,
        "updated_at_ms": r.updated_at_ms,
        "published_at_ms": r.published_at_ms,
    })
}

/// Returns a single report's status, anchor records, and strictly sanitized advisory
/// `ai_triage_summary` (`ResearcherAiSummary`) ONLY to the owning authenticated researcher account.
/// Returns `Forbidden` (403) if owned by another account, `NotFound` (404) if missing.
pub fn get_researcher_report_detail(
    account_id: &str,
    report_id: &str,
) -> Result<Value, BountyError> {
    let rec = load_report(report_id)
        .map_err(BountyError::Internal)?
        .ok_or_else(|| BountyError::NotFound(format!("report `{report_id}` not found")))?;
    if rec.account_id != account_id {
        return Err(BountyError::Forbidden(
            "report does not belong to this account".into(),
        ));
    }
    let anchors = anchoring::list_anchors_for_report(report_id).unwrap_or_default();
    let ai_triage_summary = crate::nova::load_researcher_summary(report_id).ok().flatten();
    Ok(json!({
        "report": researcher_report_summary(&rec),
        "anchors": anchors,
        "ai_triage_summary": ai_triage_summary,
    }))
}

// ============================================================================
// Private Triage (Grexie Treasury + Mandatory Fresh Passkey Assertion)
// ============================================================================

/// Records a private triage decision (status, severity, reward in valid band, fix release/commit).
/// REQUIRES a fresh Grexie Treasury WebAuthn passkey assertion stored alongside the decision!
pub fn record_triage_decision(
    admin: &SessionContext,
    body: &Value,
) -> Result<Value, BountyError> {
    if admin.role != "grexie_treasury_admin" {
        return Err(BountyError::Forbidden("Grexie Treasury admin required".into()));
    }
    let report_id = body
        .get("report_id")
        .and_then(Value::as_str)
        .ok_or_else(|| BountyError::BadRequest("missing report_id".into()))?;
    let mut rec = load_report(report_id)
        .map_err(BountyError::Internal)?
        .ok_or_else(|| BountyError::NotFound(format!("report `{report_id}` not found")))?;

    let status = body
        .get("status")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .ok_or_else(|| BountyError::BadRequest("missing status".into()))?;
    let valid_statuses = [
        "received",
        "triaging",
        "accepted",
        "fixed",
        "awaiting_publication",
        "claimable",
        "paid",
        "duplicate",
        "invalid",
        "rejected",
        "withdrawn",
        "informative",
    ];
    if !valid_statuses.contains(&status.as_str()) {
        return Err(BountyError::BadRequest(format!(
            "invalid triage status `{status}`"
        )));
    }
    if status == "claimable" && rec.published_at_ms.is_none() {
        return Err(BountyError::Conflict(
            "publication_required_before_claim: run prepare_publication/publish before marking claimable"
                .into(),
        ));
    }

    let severity = match body.get("severity").and_then(Value::as_str) {
        Some(s) if !s.trim().is_empty() => Some(normalize_severity(s).map_err(BountyError::BadRequest)?.to_string()),
        _ => rec.severity.clone(),
    };
    let reward_fort = body.get("reward_fort").and_then(Value::as_u64).or(rec.reward_fort);

    if let (Some(ref sev), Some(amt)) = (&severity, reward_fort) {
        validate_reward_for_band(&rec.phase, sev, amt).map_err(BountyError::BadRequest)?;
    } else if status == "accepted" && (severity.is_none() || reward_fort.is_none()) {
        return Err(BountyError::BadRequest(
            "accepted triage decisions require both `severity` and `reward_fort` within valid band".into(),
        ));
    }

    let fix_commit = body
        .get("fix_commit")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| rec.fix_commit.clone());
    let fix_release = body
        .get("fix_release")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| rec.fix_release.clone());
    let notes = body
        .get("notes")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .chars()
        .take(4000)
        .collect::<String>();

    // Verify FRESH Grexie Treasury WebAuthn passkey assertion bound to this exact triage decision!
    let assertion = body.get("passkey_assertion").ok_or_else(|| {
        BountyError::Unauthorized(
            "fresh Grexie Treasury WebAuthn `passkey_assertion` is required for every triage decision"
                .into(),
        )
    })?;
    let decision_digest = hex::encode(sha3_256(
        format!(
            "triage:{report_id}:{status}:{}:{}",
            severity.as_deref().unwrap_or(""),
            reward_fort.unwrap_or(0)
        )
        .as_bytes(),
    ));
    let verified_assertion = auth::verify_fresh_admin_assertion(
        admin,
        assertion,
        "triage_decision",
        &decision_digest,
    )
    .map_err(BountyError::Unauthorized)?;

    let now = runtime::now_ms();
    let decision_id = format!("btri_{now}_{}", runtime::random_hex(6).map_err(BountyError::Internal)?);
    let decision = TriageDecisionRecord {
        decision_id: decision_id.clone(),
        report_id: report_id.to_string(),
        status: status.clone(),
        severity: severity.clone(),
        reward_fort,
        fix_commit: fix_commit.clone(),
        fix_release: fix_release.clone(),
        notes,
        decided_at_ms: now,
        admin_account_id: admin.account_id.clone(),
        passkey_assertion: verified_assertion,
    };
    put_encrypted_json(
        TABLE_ADMIN,
        &format!("TRIAGE#{report_id}"),
        Some(&format!("D#{now:013}#{decision_id}")),
        SCHEMA_TRIAGE,
        &serde_json::to_value(&decision).map_err(|e| BountyError::Internal(e.to_string()))?,
    )
    .map_err(BountyError::Internal)?;

    rec.status = status.clone();
    rec.severity = severity;
    rec.reward_fort = reward_fort;
    rec.fix_commit = fix_commit;
    rec.fix_release = fix_release;
    if status == "accepted" && rec.accepted_at_ms.is_none() {
        rec.accepted_at_ms = Some(now);
    }
    if (status == "fixed" || status == "awaiting_publication") && rec.fixed_at_ms.is_none() {
        rec.fixed_at_ms = Some(now);
    }
    rec.updated_at_ms = now;
    save_report(&rec).map_err(BountyError::Internal)?;
    let _ = crate::nova::sync_ledger_status_and_severity(
        report_id,
        &rec.status,
        rec.severity.as_deref(),
    );

    Ok(json!({
        "ok": true,
        "decision": decision,
        "report": researcher_report_summary(&rec),
    }))
}

pub fn list_triage_decisions(report_id: &str) -> Result<Vec<TriageDecisionRecord>, String> {
    let rows = query_encrypted_json(
        TABLE_ADMIN,
        &format!("TRIAGE#{report_id}"),
        Some("D#"),
        SCHEMA_TRIAGE,
        500,
    )?;
    let mut out = Vec::with_capacity(rows.len());
    for (_, v) in rows {
        if let Ok(d) = serde_json::from_value::<TriageDecisionRecord>(v) {
            out.push(d);
        }
    }
    Ok(out)
}

/// Allows Grexie Treasury admin to decrypt a stored encrypted report blob in memory for triage
/// (supports both active AND retired PQ triage keys during key rotation!).
pub fn admin_decrypt_report_blob(report_id: &str) -> Result<Value, BountyError> {
    let rec = load_report(report_id)
        .map_err(BountyError::Internal)?
        .ok_or_else(|| BountyError::NotFound(format!("report `{report_id}` not found")))?;
    let raw_blob = get_encrypted_blob(&rec.encrypted_blob_key, SCHEMA_REPORT_BLOB)
        .map_err(BountyError::Internal)?
        .ok_or_else(|| BountyError::NotFound("encrypted report blob missing".into()))?;
    if rec.encryption_format == "pgp" {
        return Ok(json!({
            "report_id": report_id,
            "encryption_format": "pgp",
            "pgp_armored": String::from_utf8_lossy(&raw_blob),
            "note": "Decrypt offline with the Grexie Treasury OpenPGP private key.",
        }));
    }
    let env: crypto::PqEnvelope =
        serde_json::from_slice(&raw_blob).map_err(|_| BountyError::Internal("corrupt PQ envelope".into()))?;
    let pq_ring = PqTriageKeyring::load().map_err(BountyError::Internal)?;
    let pt = pq_ring
        .decrypt_envelope(&env)
        .map_err(|e| BountyError::Internal(format!("PQ decrypt failed: {e}")))?;
    let pt_str = String::from_utf8_lossy(&pt).to_string();
    Ok(json!({
        "report_id": report_id,
        "encryption_format": "fort-bounty-pq-v1",
        "decrypted_with_kid": env.kid,
        "plaintext_utf8": pt_str,
    }))
}

// ============================================================================
// Publication Before Claim & Public Disclosures Feed
// ============================================================================

fn save_published_disclosure(pub_rec: &PublishedDisclosureRecord) -> Result<(), String> {
    let val = serde_json::to_value(pub_rec).map_err(|e| e.to_string())?;
    put_encrypted_json(
        TABLE_REPORTS,
        &format!("PUBLISHED#{}", pub_rec.report_id),
        None,
        SCHEMA_PUBLICATION,
        &val,
    )?;
    put_encrypted_json(
        TABLE_REPORTS,
        "PUBLIC_DISCLOSURES",
        Some(&format!("P#{:013}#{}", pub_rec.published_at_ms, pub_rec.report_id)),
        SCHEMA_PUBLICATION,
        &val,
    )?;
    Ok(())
}

/// Verifies recomputed `contentCommitment` + `reportCommitment` against the anchored commitment,
/// defaults researcher credit to `"anonymous researcher"` unless explicitly opted in, publishes
/// the disclosure, signs `publishPayout` payload/calldata, and unlocks `claimable` status!
pub fn prepare_and_publish_disclosure(
    admin: &SessionContext,
    body: &Value,
) -> Result<Value, BountyError> {
    if admin.role != "grexie_treasury_admin" {
        return Err(BountyError::Forbidden("Grexie Treasury admin required".into()));
    }
    let report_id = body
        .get("report_id")
        .and_then(Value::as_str)
        .ok_or_else(|| BountyError::BadRequest("missing report_id".into()))?;
    let finding_text = body
        .get("finding")
        .or_else(|| body.get("finding_text"))
        .and_then(Value::as_str)
        .ok_or_else(|| BountyError::BadRequest("missing `finding` text (<= 128 KiB)".into()))?;
    let content_salt_hex = body
        .get("content_salt")
        .and_then(Value::as_str)
        .ok_or_else(|| BountyError::BadRequest("missing `content_salt` (32-byte hex)".into()))?;

    let mut rec = load_report(report_id)
        .map_err(BountyError::Internal)?
        .ok_or_else(|| BountyError::NotFound(format!("report `{report_id}` not found")))?;

    let blob_sha3 =
        decode_hex_32(&rec.encrypted_blob_sha3, "encrypted_blob_sha3").map_err(BountyError::Internal)?;
    let content_salt =
        decode_hex_32(content_salt_hex, "content_salt").map_err(BountyError::BadRequest)?;
    let recomputed_content_comm =
        compute_content_commitment(finding_text.as_bytes(), &content_salt, &blob_sha3)
            .map_err(BountyError::BadRequest)?;
    let stored_content_comm =
        decode_hex_32(&rec.content_commitment, "stored content_commitment").map_err(BountyError::Internal)?;
    if recomputed_content_comm != stored_content_comm {
        return Err(BountyError::Conflict(
            "commitment_mismatch: recomputed contentCommitment does not match anchored report contentCommitment".into(),
        ));
    }

    // Recompute full reportCommitment against anchored commitment!
    let init_payee =
        decode_hex_32(&rec.initial_payee_commitment, "initial_payee_commitment").map_err(BountyError::Internal)?;
    let amend_hash =
        decode_hex_32(&rec.amendment_key_hash, "amendment_key_hash").map_err(BountyError::Internal)?;
    let salt = decode_hex_32(&rec.report_salt_hex, "report_salt_hex").map_err(BountyError::Internal)?;
    let recomputed_report_comm = compute_report_commitment(
        rec.chain_binding,
        &recomputed_content_comm,
        &init_payee,
        &amend_hash,
        &salt,
    );
    if hex::encode(recomputed_report_comm) != rec.report_commitment {
        return Err(BountyError::Conflict(
            "commitment_mismatch: recomputed reportCommitment does not match anchored reportCommitment".into(),
        ));
    }

    let severity = rec
        .severity
        .clone()
        .ok_or_else(|| BountyError::Conflict("report must be triaged with severity before publication".into()))?;
    let reward_fort = rec.reward_fort.unwrap_or(0);
    validate_reward_for_band(&rec.phase, &severity, reward_fort).map_err(BountyError::Conflict)?;

    let title = body
        .get("title")
        .and_then(Value::as_str)
        .map(|s| s.trim().chars().take(160).collect::<String>())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("Security Advisory {report_id}"));
    let summary = body
        .get("summary")
        .and_then(Value::as_str)
        .map(|s| s.trim().chars().take(1000).collect::<String>())
        .unwrap_or_default();
    let reason = body
        .get("reason")
        .and_then(Value::as_str)
        .map(|s| s.trim().chars().take(1000).collect::<String>())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            if !summary.is_empty() {
                Some(summary.clone())
            } else {
                Some(title.clone())
            }
        });
    let rationale_url = match body
        .get("rationale_url")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(url) => Some(validate_fip119_rationale_url(url).map_err(BountyError::BadRequest)?),
        None => None,
    };
    let rationale_hash = match body
        .get("rationale_hash")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(h) => {
            let bytes = decode_hex_32(h, "rationale_hash").map_err(BountyError::BadRequest)?;
            if bytes.iter().all(|&b| b == 0) {
                return Err(BountyError::BadRequest(
                    "rationale_hash must be non-zero 32-byte SHA3-256 hex".into(),
                ));
            }
            Some(hex::encode(bytes))
        }
        None => None,
    };
    let fix_commit = body
        .get("fix_commit")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| rec.fix_commit.clone());
    let fix_release = body
        .get("fix_release")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| rec.fix_release.clone());

    // Strict default: "anonymous researcher" unless researcher explicitly opted in AND has visible handle
    let (attributed, credit_display, credit_handle) = if rec.attribution_opt_in {
        match profiles::load_profile(&rec.account_id).ok().flatten() {
            Some(prof) if prof.visible && prof.handle.is_some() => {
                let h = prof.handle.unwrap();
                (true, h.clone(), Some(h))
            }
            _ => (false, "anonymous researcher".to_string(), None),
        }
    } else {
        (false, "anonymous researcher".to_string(), None)
    };

    let now = runtime::now_ms();
    let publish_payload = json!({
        "report_id": report_id,
        "phase": rec.phase,
        "chain_binding": rec.chain_binding,
        "report_commitment": rec.report_commitment,
        "content_commitment": rec.content_commitment,
        "payee_commitment": rec.current_payee_commitment,
        "severity": severity,
        "reward_fort": reward_fort,
        "published_at_ms": now,
    });
    let sig_ring = BackendSigningKeyring::load().map_err(BountyError::Internal)?;
    let backend_sig = sig_ring
        .sign_domain_json("fort:bounty:publish-payout:v1:", &publish_payload)
        .map_err(BountyError::Internal)?;

    // Exact v0.9.5 `publishPayout(u64,string,string,string,bytes32,u8,string,bytes,bytes32,bytes32,bytes32,bytes32,bytes32,bytes)`
    // Selector: 0x4c1214cd
    let ps = anchoring::load_phase_state();
    let chain_id = if rec.phase == "mainnet" { 4134u64 } else { 4314u64 };
    let contract_addr = if chain_id == 4134 {
        ps.bounty_contract_4134
            .as_deref()
            .unwrap_or(FORTITUDE_BUG_BOUNTY_PROXY_4134)
    } else {
        ps.bounty_contract_4314
            .as_deref()
            .unwrap_or(FORTITUDE_BUG_BOUNTY_PROXY_4314)
    };
    let contract_32 = crypto::decode_fort_address_bytes(contract_addr).unwrap_or([0u8; 32]);
    let genesis_hash = genesis_hash_bytes_for_chain(chain_id);
    let payout_id = body.get("payout_id").and_then(Value::as_u64).unwrap_or(1);
    let fix_ref_str = format_fix_reference(fix_release.as_deref(), fix_commit.as_deref())
        .unwrap_or_else(|| "v0.9.5".to_string());
    let reason_str = reason.clone().unwrap_or_else(|| title.clone());
    let rat_url_str = rationale_url.clone().unwrap_or_default();
    let rat_hash_32 = rationale_hash
        .as_deref()
        .and_then(|h| decode_hex_32(h, "rationale_hash").ok())
        .unwrap_or_else(|| sha3_256(reason_str.as_bytes()));
    let sev_u8 = severity_u8(&severity);

    let mut pub_dg = Vec::with_capacity(23 + 8 + 32 + 32 + 8 + 32 + 32 + 32);
    pub_dg.extend_from_slice(b"fort:bounty:publish:v1:");
    pub_dg.extend_from_slice(&chain_id.to_le_bytes());
    pub_dg.extend_from_slice(&genesis_hash);
    pub_dg.extend_from_slice(&contract_32);
    pub_dg.extend_from_slice(&payout_id.to_le_bytes());
    pub_dg.extend_from_slice(&recomputed_report_comm);
    pub_dg.extend_from_slice(&rat_hash_32);
    pub_dg.extend_from_slice(&sha3_256(fix_ref_str.as_bytes()));
    let pub_sig = sig_ring
        .active_key()
        .sign_onchain(&sha3_256(&pub_dg))
        .map_err(BountyError::Internal)?;

    let mut cd = Vec::with_capacity(256 + finding_text.len() + pub_sig.len());
    cd.extend_from_slice(&fip4_selector(
        "publishPayout(u64,string,string,string,bytes32,u8,string,bytes,bytes32,bytes32,bytes32,bytes32,bytes32,bytes)",
    ));
    cd.extend_from_slice(&payout_id.to_le_bytes());
    fip4_push_str(&mut cd, &credit_display);
    fip4_push_str(&mut cd, &reason_str);
    fip4_push_str(&mut cd, &rat_url_str);
    cd.extend_from_slice(&rat_hash_32);
    cd.push(sev_u8);
    fip4_push_str(&mut cd, &fix_ref_str);
    fip4_push_bytes(&mut cd, finding_text.as_bytes());
    cd.extend_from_slice(&content_salt);
    cd.extend_from_slice(&blob_sha3);
    cd.extend_from_slice(&init_payee);
    cd.extend_from_slice(&amend_hash);
    cd.extend_from_slice(&salt);
    fip4_push_bytes(&mut cd, &pub_sig);
    let publish_calldata_hex = format!("0x{}", hex::encode(&cd));

    let pub_rec = PublishedDisclosureRecord {
        report_id: report_id.to_string(),
        phase: rec.phase.clone(),
        chain_binding: rec.chain_binding,
        platform_version: rec.platform_version.clone(),
        title,
        summary,
        finding_text: finding_text.to_string(),
        severity,
        reward_fort,
        fix_commit: fix_commit.clone(),
        fix_release: fix_release.clone(),
        content_commitment: rec.content_commitment.clone(),
        content_salt_hex: Some(hex::encode(content_salt)),
        report_commitment: rec.report_commitment.clone(),
        reason,
        rationale_url,
        rationale_hash,
        published_at_ms: now,
        account_id: rec.account_id.clone(),
        attributed,
        credit_display: credit_display.clone(),
        credit_handle: credit_handle.clone(),
        publish_payout_calldata_hex: publish_calldata_hex.clone(),
        backend_signature: backend_sig.clone(),
    };

    let commit_now = body.get("publish").and_then(Value::as_bool).unwrap_or(true);
    if commit_now {
        save_published_disclosure(&pub_rec).map_err(BountyError::Internal)?;
        rec.published_at_ms = Some(now);
        rec.fix_commit = fix_commit;
        rec.fix_release = fix_release;
        rec.status = "claimable".to_string();
        rec.updated_at_ms = now;
        save_report(&rec).map_err(BountyError::Internal)?;
    }

    Ok(json!({
        "ok": true,
        "commitment_verified": true,
        "published": commit_now,
        "disclosure": public_disclosure_view(&pub_rec),
        "publish_payout_calldata_hex": publish_calldata_hex,
        "backend_signature": backend_sig,
    }))
}

fn public_disclosure_view(p: &PublishedDisclosureRecord) -> Value {
    json!({
        "report_id": p.report_id,
        "phase": p.phase,
        "chain_binding": p.chain_binding,
        "title": p.title,
        "summary": p.summary,
        "finding_text": p.finding_text,
        "severity": p.severity,
        "reward_fort": p.reward_fort,
        "fix_commit": p.fix_commit,
        "fix_release": p.fix_release,
        "content_commitment": p.content_commitment,
        "report_commitment": p.report_commitment,
        "published_at_ms": p.published_at_ms,
        "attributed": p.attributed,
        "credit": p.credit_display,
        "credit_handle": p.credit_handle,
    })
}

pub fn list_public_disclosures() -> Result<Vec<Value>, String> {
    let rows = query_encrypted_json(
        TABLE_REPORTS,
        "PUBLIC_DISCLOSURES",
        Some("P#"),
        SCHEMA_PUBLICATION,
        10_000,
    )?;
    let mut out = Vec::with_capacity(rows.len());
    for (_, v) in rows {
        if let Ok(p) = serde_json::from_value::<PublishedDisclosureRecord>(v) {
            out.push(public_disclosure_view(&p));
        }
    }
    out.reverse();
    Ok(out)
}

/// Strictly validates non-secret `platform_version` metadata (max 32 chars, `[A-Za-z0-9._+-]`).
pub fn sanitize_platform_version(raw: Option<&str>) -> Result<Option<String>, String> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if s.len() > 32 {
        return Err("platform_version must be <= 32 characters".into());
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
    {
        return Err(
            "platform_version may contain only [A-Za-z0-9._+-] (e.g., v0.9.5)".into(),
        );
    }
    Ok(Some(s.to_string()))
}

fn ensure_0x(h: &str) -> String {
    let clean = h.trim();
    if clean.starts_with("0x") || clean.starts_with("0X") {
        format!("0x{}", clean[2..].to_ascii_lowercase())
    } else {
        format!("0x{}", clean.to_ascii_lowercase())
    }
}

fn opaque_public_status(internal_status: &str) -> &'static str {
    match internal_status.trim().to_ascii_lowercase().as_str() {
        "received" => "pending_review",
        "triaging" | "accepted" => "in_progress",
        "fixed" | "awaiting_publication" => "awaiting_disclosure",
        "withdrawn" => "withdrawn",
        "duplicate" | "invalid" | "rejected" | "informative" => "closed",
        _ => "pending_review",
    }
}

fn disclosed_payout_status(rec: &BountyReportRecord) -> &'static str {
    match rec.status.as_str() {
        "paid" => "paid",
        "claimable" => "claimable",
        _ if rec.payout_batch_id.is_some() => "queued",
        _ => "scheduled",
    }
}

fn format_fix_reference(fix_release: Option<&str>, fix_commit: Option<&str>) -> Option<String> {
    match (
        fix_release.map(str::trim).filter(|s| !s.is_empty()),
        fix_commit.map(str::trim).filter(|s| !s.is_empty()),
    ) {
        (Some(rel), Some(c)) => Some(format!("{rel} ({})", &c[..c.len().min(12)])),
        (Some(rel), None) => Some(rel.to_string()),
        (None, Some(c)) => Some(c.to_string()),
        (None, None) => None,
    }
}

/// Public Complete Submissions Ledger (`GET /api/submissions`, unauthenticated, read-only).
///
/// Returns EVERY non-deleted submission in strict chronological order `(submitted_at_ms, report_id)`
/// alongside its cryptographic hashes (`report_commitment`, `anchor_root`, `blocktsa_digest`,
/// `onchain_tx_hash`, `onchain_chain_id`) and non-secret `platform_version`:
/// - Unreleased / Pending / Closed entries (`disclosed: false`): STRICT ZERO-LEAK REDACTION —
///   NEVER exposes `finding`, `component`, `reported_severity`, `assessed_severity`, `severity`,
///   `ai_summary`, `ai_assessment`, `duplicate_status`, `handle`/`recipient_name`, `payout_address`,
///   `amount_fort`, `fix_reference`, `rationale_url`, or `encrypted_blob`.
/// - Released & Published entries (`disclosed: true`): full verified disclosure + commitment opening
///   reveal fields (`content_salt`, `content_commitment`, `encrypted_blob_hash`, `payee_commitment`,
///   `amendment_key_hash`, `salt`, `chain_binding`) so anyone can recompute `report_commitment` locally.
pub fn list_public_submissions_ledger(filter: Option<&str>) -> Result<Value, String> {
    let norm_filter = match filter.unwrap_or("all").trim().to_ascii_lowercase().as_str() {
        "disclosed" => "disclosed",
        "pending" => "pending",
        _ => "all",
    };

    let mut all_reports = list_all_reports()?;
    all_reports.sort_by(|a, b| {
        a.submitted_at_ms
            .cmp(&b.submitted_at_ms)
            .then_with(|| a.report_id.cmp(&b.report_id))
    });

    // Index all published disclosures by report_id
    let pub_rows = query_encrypted_json(
        TABLE_REPORTS,
        "PUBLIC_DISCLOSURES",
        Some("P#"),
        SCHEMA_PUBLICATION,
        10_000,
    )?;
    let mut published_map: std::collections::HashMap<String, PublishedDisclosureRecord> =
        std::collections::HashMap::with_capacity(pub_rows.len());
    for (_, v) in pub_rows {
        if let Ok(p) = serde_json::from_value::<PublishedDisclosureRecord>(v) {
            published_map.insert(p.report_id.clone(), p);
        }
    }

    // Index primary report anchors & BlockTSA batches in memory (O(N) without N+1 queries)
    let all_anchors = anchoring::list_all_anchor_leaves().unwrap_or_default();
    let mut anchor_by_report: std::collections::HashMap<String, anchoring::AnchorLeaf> =
        std::collections::HashMap::new();
    for leaf in all_anchors {
        if leaf.kind == "report" {
            anchor_by_report.entry(leaf.report_id.clone()).or_insert(leaf);
        }
    }
    let all_batches = anchoring::list_blocktsa_batches().unwrap_or_default();
    let mut batch_by_id: std::collections::HashMap<String, anchoring::BlockTsaBatch> =
        std::collections::HashMap::with_capacity(all_batches.len());
    for b in all_batches {
        batch_by_id.insert(b.batch_id.clone(), b);
    }
    let phase_state = anchoring::load_phase_state();

    let mut total_count = 0usize;
    let mut pending_count = 0usize;
    let mut disclosed_count = 0usize;
    let mut submissions: Vec<Value> = Vec::new();
    let mut sequence = 0u64;

    for rec in all_reports.iter() {
        let pub_opt = if rec.published_at_ms.is_some() {
            published_map.get(&rec.report_id)
        } else {
            None
        };

        // Exclude spam/rejected/invalid and unrewarded duplicate reports from the public ledger
        // (awarded partial-impact duplicates that have been published remain included!).
        // Encrypted DB records remain intact for internal auditability and the researcher's private dashboard.
        if pub_opt.is_none()
            && matches!(
                rec.status.trim().to_ascii_lowercase().as_str(),
                "rejected" | "invalid" | "duplicate"
            )
        {
            continue;
        }

        sequence += 1;
        let primary_anchor = anchor_by_report.get(&rec.report_id);
        let tsa_batch = primary_anchor
            .and_then(|a| a.batch_id.as_deref())
            .and_then(|bid| batch_by_id.get(bid));

        let anchor_root: Option<String> = primary_anchor
            .and_then(|a| a.fort_merkle_root.as_deref())
            .or_else(|| tsa_batch.map(|b| b.fort_merkle_root.as_str()))
            .map(ensure_0x);
        let blocktsa_digest: Option<String> = primary_anchor
            .and_then(|a| a.blocktsa_digest.as_deref())
            .or_else(|| tsa_batch.map(|b| b.blocktsa_digest.as_str()))
            .map(ensure_0x);

        let (batch_tx, batch_chain) = match tsa_batch {
            Some(b) => {
                let (ex_tx, ex_ch) = anchoring::extract_blocktsa_chain_evidence(
                    b.blocktsa_proof_json.as_ref(),
                    b.blocktsa_status_json.as_ref(),
                );
                (
                    b.blocktsa_tx_hash.clone().or(ex_tx),
                    b.blocktsa_chain_id.or(ex_ch),
                )
            }
            None => (None, None),
        };
        let blocktsa_tx_hash: Option<String> = batch_tx.map(|s| ensure_0x(&s));

        // Fortitude L1 anchor tx hash: direct anchor leaf on Mainnet 4134 / Maranaia 4314,
        // or Mainnet 4134 cutover import tx hash for pre-mainnet leaves after cutover activation.
        let fort_anchor_tx_hash: Option<String> = primary_anchor
            .and_then(|a| a.onchain_tx_hash.clone())
            .or_else(|| {
                if rec.phase == "pre-mainnet" {
                    phase_state.mainnet_import_tx_hash.clone()
                } else {
                    None
                }
            });

        let fort_tx_confirmed = fort_anchor_tx_hash
            .as_deref()
            .map(|s| s.starts_with("0x") || s.starts_with("0X"))
            .unwrap_or(false);

        let anchor_status = if fort_tx_confirmed {
            "anchored_onchain"
        } else if blocktsa_tx_hash.is_some()
            || tsa_batch.is_some_and(|b| {
                b.proof_verified_locally
                    || matches!(
                        b.status.as_str(),
                        "submitted" | "pending" | "safe" | "finalized"
                    )
            })
        {
            "anchored_blocktsa"
        } else {
            "pending_anchor"
        };

        let (onchain_tx_hash, onchain_chain_id): (Option<String>, Option<u64>) =
            if fort_tx_confirmed {
                let cid = if rec.chain_binding == anchoring::MARANAIA_CHAIN_BINDING {
                    anchoring::MARANAIA_CHAIN_BINDING
                } else {
                    anchoring::MAINNET_CHAIN_BINDING
                };
                (fort_anchor_tx_hash.as_deref().map(ensure_0x), Some(cid))
            } else if let Some(ref btx) = blocktsa_tx_hash {
                (Some(btx.clone()), batch_chain.or(Some(8453)))
            } else if let Some(ref ftx) = fort_anchor_tx_hash {
                (
                    Some(ftx.clone()),
                    if rec.chain_binding > 0 {
                        Some(rec.chain_binding)
                    } else {
                        None
                    },
                )
            } else {
                (None, None)
            };

        let anchored_at_ms: Option<u64> = if let Some(b) = tsa_batch {
            b.submitted_at_ms.or(Some(b.created_at_ms))
        } else if fort_tx_confirmed {
            primary_anchor
                .map(|a| a.created_at_ms)
                .or(phase_state.cutover_activated_at_ms)
        } else {
            None
        };

        total_count += 1;
        if let Some(p) = pub_opt {
            disclosed_count += 1;
            if norm_filter == "pending" {
                continue;
            }
            let fix_ref = format_fix_reference(p.fix_release.as_deref(), p.fix_commit.as_deref());
            let content_salt_0x = p.content_salt_hex.as_deref().map(ensure_0x);
            let rationale_hash_0x = p.rationale_hash.as_deref().map(ensure_0x);
            submissions.push(json!({
                "sequence": sequence,
                "report_id": rec.report_id,
                "report_commitment": ensure_0x(&rec.report_commitment),
                "phase": rec.phase,
                "chain_binding": rec.chain_binding,
                "platform_version": rec.platform_version.as_ref().or(p.platform_version.as_ref()),
                "anchor_status": anchor_status,
                "anchor_root": anchor_root,
                "blocktsa_digest": blocktsa_digest,
                "blocktsa_tx_hash": blocktsa_tx_hash,
                "fort_anchor_tx_hash": fort_anchor_tx_hash,
                "onchain_tx_hash": onchain_tx_hash,
                "onchain_chain_id": onchain_chain_id,
                "anchored_at_ms": anchored_at_ms,
                "received_at_ms": rec.submitted_at_ms,
                "public_status": "disclosed",
                "disclosed": true,
                // Full verified public disclosure fields
                "title": p.title,
                "summary": p.summary,
                "finding": p.finding_text,
                "severity": p.severity,
                "amount_fort": p.reward_fort,
                "fix_reference": fix_ref,
                "fix_release": p.fix_release,
                "fix_commit": p.fix_commit,
                "recipient_name": p.credit_display,
                "attributed": p.attributed,
                "credit_handle": p.credit_handle,
                "reason": p.reason.as_ref().unwrap_or(&p.summary),
                "rationale_url": p.rationale_url,
                "rationale_hash": rationale_hash_0x,
                "payout_status": disclosed_payout_status(rec),
                "published_at_ms": p.published_at_ms,
                // Commitment opening reveal fields for local SHA3-256 verification
                "content_commitment": ensure_0x(&rec.content_commitment),
                "content_salt": content_salt_0x,
                "encrypted_blob_hash": ensure_0x(&rec.encrypted_blob_sha3),
                "payee_commitment": ensure_0x(&rec.initial_payee_commitment),
                "amendment_key_hash": ensure_0x(&rec.amendment_key_hash),
                "salt": ensure_0x(&rec.report_salt_hex),
            }));
        } else {
            pending_count += 1;
            if norm_filter == "disclosed" {
                continue;
            }
            // STRICT ZERO-LEAK REDACTION: ONLY opaque accountability + anchor + platform_version fields!
            submissions.push(json!({
                "sequence": sequence,
                "report_id": rec.report_id,
                "report_commitment": ensure_0x(&rec.report_commitment),
                "phase": rec.phase,
                "chain_binding": rec.chain_binding,
                "platform_version": rec.platform_version,
                "anchor_status": anchor_status,
                "anchor_root": anchor_root,
                "blocktsa_digest": blocktsa_digest,
                "blocktsa_tx_hash": blocktsa_tx_hash,
                "fort_anchor_tx_hash": fort_anchor_tx_hash,
                "onchain_tx_hash": onchain_tx_hash,
                "onchain_chain_id": onchain_chain_id,
                "anchored_at_ms": anchored_at_ms,
                "received_at_ms": rec.submitted_at_ms,
                "public_status": opaque_public_status(&rec.status),
                "disclosed": false,
            }));
        }
    }

    let tips = list_public_tips()?;
    Ok(json!({
        "filter": norm_filter,
        "counts": {
            "total": total_count,
            "pending": pending_count,
            "disclosed": disclosed_count,
            "tips": tips.len(),
        },
        "submissions": submissions,
        "tips": tips,
    }))
}

/// Strictly returns ONLY published disclosures where `account_id` matches AND `attributed == true`.
/// Anonymous disclosures are NEVER returned and NEVER influence profile counters.
pub fn list_attributed_published_disclosures_for_account(
    account_id: &str,
) -> Result<Vec<Value>, String> {
    let rows = query_encrypted_json(
        TABLE_REPORTS,
        "PUBLIC_DISCLOSURES",
        Some("P#"),
        SCHEMA_PUBLICATION,
        10_000,
    )?;
    let mut out = Vec::new();
    for (_, v) in rows {
        if let Ok(p) = serde_json::from_value::<PublishedDisclosureRecord>(v) {
            if p.account_id == account_id && p.attributed {
                out.push(public_disclosure_view(&p));
            }
        }
    }
    out.reverse();
    Ok(out)
}

/// Anonymizes all previously published credited disclosures for `account_id` back to
/// `"anonymous researcher"` (used on profile/account deletion when requested).
pub fn anonymize_published_credits_for_account(account_id: &str) -> Result<u64, String> {
    let rows = query_encrypted_json(
        TABLE_REPORTS,
        "PUBLIC_DISCLOSURES",
        Some("P#"),
        SCHEMA_PUBLICATION,
        10_000,
    )?;
    let mut count = 0u64;
    for (_, v) in rows {
        if let Ok(mut p) = serde_json::from_value::<PublishedDisclosureRecord>(v) {
            if p.account_id == account_id && p.attributed {
                p.attributed = false;
                p.credit_display = "anonymous researcher".to_string();
                p.credit_handle = None;
                save_published_disclosure(&p)?;
                count += 1;
            }
        }
    }
    Ok(count)
}

// ============================================================================
// Payouts, Batches, Reminders & Honeypot Passkey Authorisation
// ============================================================================

pub fn list_pending_payouts() -> Result<Vec<Value>, String> {
    let now = runtime::now_ms();
    let all = list_all_reports()?;
    let mut out = Vec::new();
    for r in all {
        if matches!(
            r.status.as_str(),
            "accepted" | "fixed" | "awaiting_publication" | "claimable"
        ) && r.reward_fort.unwrap_or(0) > 0
        {
            let pending_since = r.accepted_at_ms.unwrap_or(r.updated_at_ms);
            let age_ms = now.saturating_sub(pending_since);
            out.push(json!({
                "report_id": r.report_id,
                "phase": r.phase,
                "status": r.status,
                "severity": r.severity,
                "reward_fort": r.reward_fort,
                "payee_commitment": r.current_payee_commitment,
                "report_commitment": r.report_commitment,
                "published_before_claim": r.published_at_ms.is_some(),
                "payout_batch_id": r.payout_batch_id,
                "pending_age_hours": age_ms / 3_600_000,
                "pending_payout_overdue_3d": age_ms > REMINDER_PENDING_PAYOUT_MS,
            }));
        }
    }
    Ok(out)
}

pub fn get_payout_detail(report_id: &str) -> Result<Value, BountyError> {
    let r = load_report(report_id)
        .map_err(BountyError::Internal)?
        .ok_or_else(|| BountyError::NotFound(format!("report `{report_id}` not found")))?;
    let decisions = list_triage_decisions(report_id).map_err(BountyError::Internal)?;
    let anchors = anchoring::list_anchors_for_report(report_id).map_err(BountyError::Internal)?;
    let ai_assessment = crate::nova::load_assessment(report_id).ok().flatten();
    let now = runtime::now_ms();
    let pending_age = now.saturating_sub(r.accepted_at_ms.unwrap_or(r.updated_at_ms));
    let fixed_age = r.fixed_at_ms.map(|f| now.saturating_sub(f)).unwrap_or(0);
    Ok(json!({
        "report": researcher_report_summary(&r),
        "published_before_claim": r.published_at_ms.is_some(),
        "payout_batch_id": r.payout_batch_id,
        "pending_payout_overdue_3d": r.accepted_at_ms.is_some() && r.status != "paid" && pending_age > REMINDER_PENDING_PAYOUT_MS,
        "fixed_awaiting_publication_overdue_7d": r.fixed_at_ms.is_some() && r.published_at_ms.is_none() && fixed_age > REMINDER_FIXED_AWAITING_PUB_MS,
        "ai_assessment": ai_assessment,
        "triage_decisions": decisions,
        "anchors": anchors,
    }))
}

/// Admin-only listing of all submitted reports enriched with encrypted-at-rest AWS Nova assessments.
pub fn admin_list_reports_with_assessments() -> Result<Vec<Value>, String> {
    let reports = list_all_reports()?;
    let mut out = Vec::with_capacity(reports.len());
    for r in reports {
        let mut summary = researcher_report_summary(&r);
        let ai = crate::nova::load_assessment(&r.report_id).ok().flatten();
        summary["ai_assessment"] = serde_json::to_value(ai).unwrap_or(Value::Null);
        out.push(summary);
    }
    Ok(out)
}

/// Triggers or retries the advisory Amazon Bedrock Nova severity assessment for a report (admin-only).
pub fn admin_reassess_report(report_id: &str) -> Result<Value, BountyError> {
    let r = load_report(report_id)
        .map_err(BountyError::Internal)?
        .ok_or_else(|| BountyError::NotFound(format!("report `{report_id}` not found")))?;
    let assessment = crate::nova::assess_report_nonblocking(
        &r.report_id,
        &r.phase,
        &r.encryption_format,
        &r.encrypted_blob_key,
    );
    Ok(json!({
        "ok": true,
        "report_id": r.report_id,
        "ai_assessment": assessment,
    }))
}

pub fn list_awaiting_publication_and_reminders() -> Result<Value, String> {
    let now = runtime::now_ms();
    let all = list_all_reports()?;
    let mut awaiting_pub = Vec::new();
    let mut overdue_pub_7d = Vec::new();
    let mut overdue_payout_3d = Vec::new();

    for r in all {
        if matches!(r.status.as_str(), "fixed" | "awaiting_publication") && r.published_at_ms.is_none() {
            let fixed_since = r.fixed_at_ms.unwrap_or(r.updated_at_ms);
            let age_ms = now.saturating_sub(fixed_since);
            let overdue = age_ms > REMINDER_FIXED_AWAITING_PUB_MS;
            let entry = json!({
                "report_id": r.report_id,
                "status": r.status,
                "severity": r.severity,
                "reward_fort": r.reward_fort,
                "fix_commit": r.fix_commit,
                "fix_release": r.fix_release,
                "fixed_at_ms": fixed_since,
                "awaiting_days": age_ms / 86_400_000,
                "overdue_7d": overdue,
            });
            awaiting_pub.push(entry.clone());
            if overdue {
                overdue_pub_7d.push(entry);
            }
        }
        if matches!(
            r.status.as_str(),
            "accepted" | "fixed" | "awaiting_publication" | "claimable"
        ) && r.reward_fort.unwrap_or(0) > 0
        {
            let since = r.accepted_at_ms.unwrap_or(r.updated_at_ms);
            let age_ms = now.saturating_sub(since);
            if age_ms > REMINDER_PENDING_PAYOUT_MS {
                overdue_payout_3d.push(json!({
                    "report_id": r.report_id,
                    "status": r.status,
                    "severity": r.severity,
                    "reward_fort": r.reward_fort,
                    "pending_days": age_ms / 86_400_000,
                    "overdue_3d": true,
                }));
            }
        }
    }

    Ok(json!({
        "awaiting_publication": awaiting_pub,
        "reminders": {
            "pending_payout_over_3_days": overdue_payout_3d,
            "fixed_awaiting_publication_over_7_days": overdue_pub_7d,
        }
    }))
}

pub fn prepare_payout_batch(
    admin: &SessionContext,
    report_ids: &[String],
) -> Result<PayoutBatchRecord, BountyError> {
    if admin.role != "grexie_treasury_admin" {
        return Err(BountyError::Forbidden("Grexie Treasury admin required".into()));
    }
    if report_ids.is_empty() || report_ids.len() > 64 {
        return Err(BountyError::BadRequest("batch must include 1..=64 report_ids".into()));
    }

    let ps = anchoring::load_phase_state();
    let chain_id = if ps.phase == "mainnet" { 4134 } else { 4314 };
    let mut items = Vec::with_capacity(report_ids.len());
    let mut total_reward_fort = 0u64;
    let mut loaded_reports = Vec::with_capacity(report_ids.len());

    for rid in report_ids {
        let rec = load_report(rid)
            .map_err(BountyError::Internal)?
            .ok_or_else(|| BountyError::NotFound(format!("report `{rid}` not found")))?;
        let sev = rec
            .severity
            .clone()
            .ok_or_else(|| BountyError::Conflict(format!("report `{rid}` has no triaged severity")))?;
        let amt = rec.reward_fort.unwrap_or(0);
        if amt == 0 {
            return Err(BountyError::Conflict(format!("report `{rid}` has 0 FORT reward")));
        }
        validate_reward_for_band(&rec.phase, &sev, amt).map_err(BountyError::Conflict)?;
        total_reward_fort = total_reward_fort.saturating_add(amt);
        items.push(PayoutBatchItem {
            report_id: rec.report_id.clone(),
            severity: sev,
            reward_fort: amt,
            payee_commitment: rec.current_payee_commitment.clone(),
            report_commitment: rec.report_commitment.clone(),
            published_before_claim: rec.published_at_ms.is_some(),
        });
        loaded_reports.push(rec);
    }

    let now = runtime::now_ms();
    let batch_id = format!("bbat_{now}_{}", runtime::random_hex(6).map_err(BountyError::Internal)?);
    let payload = json!({
        "batch_id": batch_id,
        "phase": ps.phase,
        "chain_id": chain_id,
        "total_reward_fort": total_reward_fort,
        "items": items,
    });
    let sig_ring = BackendSigningKeyring::load().map_err(BountyError::Internal)?;
    let active_sig = sig_ring.active_key();
    let sig_obj = sig_ring
        .sign_domain_json("fort:bounty:payout-batch:v1:", &payload)
        .map_err(BountyError::Internal)?;

    let contract_addr = if chain_id == 4134 {
        ps.bounty_contract_4134
            .as_deref()
            .unwrap_or(FORTITUDE_BUG_BOUNTY_PROXY_4134)
    } else {
        ps.bounty_contract_4314
            .as_deref()
            .unwrap_or(FORTITUDE_BUG_BOUNTY_PROXY_4314)
    };
    let contract_32 = crypto::decode_fort_address_bytes(contract_addr).unwrap_or([0u8; 32]);
    let genesis_hash = genesis_hash_bytes_for_chain(chain_id);

    // 1. Exact v0.9.5 `schedulePayout(bytes32,bytes32,bytes32[],u64,bool,u8,uint128,bytes32,bytes32,bytes32,bytes32,bytes)`
    //    Selector: 0xffaaf991 (encoded for primary batch item with amount in uint128 wei)
    let first_rec = &loaded_reports[0];
    let first_anchor = anchoring::list_anchors_for_report(&first_rec.report_id)
        .ok()
        .and_then(|v| v.into_iter().find(|a| a.kind == "report"));
    let anchor_root_32 = first_anchor
        .as_ref()
        .and_then(|a| a.fort_merkle_root.as_deref())
        .and_then(|h| decode_hex_32(h, "anchor_root").ok())
        .unwrap_or_else(|| decode_hex_32(&first_rec.report_commitment, "rc").unwrap_or([0u8; 32]));
    let proof_nodes: Vec<[u8; 32]> = first_anchor
        .as_ref()
        .and_then(|a| a.fort_merkle_proof.as_ref())
        .map(|steps| {
            steps
                .iter()
                .filter_map(|s| decode_hex_32(&s.hash, "proof_step").ok())
                .collect()
        })
        .unwrap_or_default();
    let leaf_index = first_anchor
        .as_ref()
        .and_then(|a| a.merkle_index)
        .unwrap_or(0) as u64;
    let is_pre = first_rec.phase == "pre-mainnet";
    let sev_u8 = severity_u8(first_rec.severity.as_deref().unwrap_or("info"));
    let amt_wei = (first_rec.reward_fort.unwrap_or(0) as u128).saturating_mul(ONE_FORT_WEI);
    let rep_cm_32 = decode_hex_32(&first_rec.report_commitment, "rc").unwrap_or([0u8; 32]);
    let content_cm_32 = decode_hex_32(&first_rec.content_commitment, "cc").unwrap_or([0u8; 32]);
    let init_payee_32 = decode_hex_32(&first_rec.initial_payee_commitment, "ip").unwrap_or([0u8; 32]);
    let eff_payee_32 = decode_hex_32(&first_rec.current_payee_commitment, "ep").unwrap_or([0u8; 32]);
    let amend_kh_32 = decode_hex_32(&first_rec.amendment_key_hash, "akh").unwrap_or([0u8; 32]);
    let rep_salt_32 = decode_hex_32(&first_rec.report_salt_hex, "salt").unwrap_or([0u8; 32]);
    let first_payout_id = 1u64;

    let mut sched_dg = Vec::with_capacity(24 + 8 + 32 + 32 + 8 + 32 + 32 + 1 + 1 + 16 + 32);
    sched_dg.extend_from_slice(b"fort:bounty:schedule:v1:");
    sched_dg.extend_from_slice(&chain_id.to_le_bytes());
    sched_dg.extend_from_slice(&genesis_hash);
    sched_dg.extend_from_slice(&contract_32);
    sched_dg.extend_from_slice(&first_payout_id.to_le_bytes());
    sched_dg.extend_from_slice(&anchor_root_32);
    sched_dg.extend_from_slice(&rep_cm_32);
    sched_dg.push(u8::from(is_pre));
    sched_dg.push(sev_u8);
    sched_dg.extend_from_slice(&amt_wei.to_le_bytes());
    sched_dg.extend_from_slice(&eff_payee_32);
    let sched_sig = active_sig
        .sign_onchain(&sha3_256(&sched_dg))
        .map_err(BountyError::Internal)?;

    let mut sched_cd = Vec::with_capacity(256 + proof_nodes.len() * 32 + sched_sig.len());
    sched_cd.extend_from_slice(&fip4_selector(
        "schedulePayout(bytes32,bytes32,bytes32[],u64,bool,u8,uint128,bytes32,bytes32,bytes32,bytes32,bytes)",
    ));
    sched_cd.extend_from_slice(&anchor_root_32);
    sched_cd.extend_from_slice(&rep_cm_32);
    fip4_push_bytes32_arr(&mut sched_cd, &proof_nodes);
    sched_cd.extend_from_slice(&leaf_index.to_le_bytes());
    sched_cd.push(u8::from(is_pre));
    sched_cd.push(sev_u8);
    sched_cd.extend_from_slice(&amt_wei.to_le_bytes());
    sched_cd.extend_from_slice(&content_cm_32);
    sched_cd.extend_from_slice(&init_payee_32);
    sched_cd.extend_from_slice(&amend_kh_32);
    sched_cd.extend_from_slice(&rep_salt_32);
    fip4_push_bytes(&mut sched_cd, &sched_sig);

    // 2. Exact v0.9.5 `authorizeBatch(bytes,u64,bytes)` (selector 0xb219822c):
    //    `packedPayoutIds` = tightly concatenated `u64 LE` IDs (1..=64)
    let mut packed_ids = Vec::with_capacity(items.len() * 8);
    for idx in 0..items.len() {
        packed_ids.extend_from_slice(&((idx as u64) + 1).to_le_bytes());
    }
    let batch_nonce = 0u64;
    let mut batch_dg = Vec::with_capacity(21 + 8 + 32 + 32 + 8 + 32);
    batch_dg.extend_from_slice(b"fort:bounty:batch:v1:");
    batch_dg.extend_from_slice(&chain_id.to_le_bytes());
    batch_dg.extend_from_slice(&genesis_hash);
    batch_dg.extend_from_slice(&contract_32);
    batch_dg.extend_from_slice(&batch_nonce.to_le_bytes());
    batch_dg.extend_from_slice(&sha3_256(&packed_ids));
    let auth_sig = active_sig
        .sign_onchain(&sha3_256(&batch_dg))
        .map_err(BountyError::Internal)?;

    let mut auth_cd = Vec::with_capacity(4 + 2 + packed_ids.len() + 8 + 2 + auth_sig.len());
    auth_cd.extend_from_slice(&fip4_selector("authorizeBatch(bytes,u64,bytes)"));
    fip4_push_bytes(&mut auth_cd, &packed_ids);
    auth_cd.extend_from_slice(&batch_nonce.to_le_bytes());
    fip4_push_bytes(&mut auth_cd, &auth_sig);

    let batch = PayoutBatchRecord {
        batch_id: batch_id.clone(),
        batch_kind: "rewards".to_string(),
        phase: ps.phase,
        chain_id,
        status: "prepared".to_string(),
        created_at_ms: now,
        updated_at_ms: now,
        created_by_admin: admin.account_id.clone(),
        total_reward_fort,
        items,
        tip_items: Vec::new(),
        schedule_payout_calldata_hex: format!("0x{}", hex::encode(&sched_cd)),
        authorize_batch_calldata_hex: format!("0x{}", hex::encode(&auth_cd)),
        backend_signature: sig_obj,
        authorisation_request_id: None,
        honeypot_approval_url: None,
        authorisation_requested_at_ms: None,
        authorised_tx_hash: None,
    };
    save_payout_batch(&batch).map_err(BountyError::Internal)?;

    for mut r in loaded_reports {
        r.payout_batch_id = Some(batch_id.clone());
        r.updated_at_ms = now;
        save_report(&r).map_err(BountyError::Internal)?;
    }

    Ok(batch)
}

fn save_payout_batch(batch: &PayoutBatchRecord) -> Result<(), String> {
    let val = serde_json::to_value(batch).map_err(|e| e.to_string())?;
    put_encrypted_json(
        TABLE_ADMIN,
        &format!("BATCH#{}", batch.batch_id),
        None,
        SCHEMA_PAYOUT_BATCH,
        &val,
    )?;
    put_encrypted_json(
        TABLE_ADMIN,
        "PAYOUT_BATCHES",
        Some(&format!("B#{:013}#{}", batch.created_at_ms, batch.batch_id)),
        SCHEMA_PAYOUT_BATCH,
        &val,
    )?;
    Ok(())
}

pub fn load_payout_batch(batch_id: &str) -> Result<Option<PayoutBatchRecord>, String> {
    let Some(val) = get_encrypted_json(
        TABLE_ADMIN,
        &format!("BATCH#{batch_id}"),
        None,
        SCHEMA_PAYOUT_BATCH,
    )?
    else {
        return Ok(None);
    };
    let b: PayoutBatchRecord =
        serde_json::from_value(val).map_err(|e| format!("corrupt payout batch: {e}"))?;
    Ok(Some(b))
}

pub fn list_payout_batches() -> Result<Vec<PayoutBatchRecord>, String> {
    let rows = query_encrypted_json(
        TABLE_ADMIN,
        "PAYOUT_BATCHES",
        Some("B#"),
        SCHEMA_PAYOUT_BATCH,
        5_000,
    )?;
    let mut out = Vec::with_capacity(rows.len());
    for (_, v) in rows {
        if let Ok(b) = serde_json::from_value::<PayoutBatchRecord>(v) {
            out.push(b);
        }
    }
    out.reverse();
    Ok(out)
}

/// Calls Honeypot MCP (if `HONEYPOT_MCP_URL` reachable) OR generates a deterministic Honeypot
/// Passkey approval link enumerating EVERY batch item (zero blind-signing!).
pub fn request_batch_authorisation(
    admin: &SessionContext,
    batch_id: &str,
) -> Result<Value, BountyError> {
    if admin.role != "grexie_treasury_admin" {
        return Err(BountyError::Forbidden("Grexie Treasury admin required".into()));
    }
    let mut batch = load_payout_batch(batch_id)
        .map_err(BountyError::Internal)?
        .ok_or_else(|| BountyError::NotFound(format!("batch `{batch_id}` not found")))?;

    let ps = anchoring::load_phase_state();
    let target_contract = if batch.chain_id == 4134 {
        ps.bounty_contract_4134
            .unwrap_or_else(|| FORTITUDE_BUG_BOUNTY_PROXY_4134.to_string())
    } else {
        ps.bounty_contract_4314
            .unwrap_or_else(|| FORTITUDE_BUG_BOUNTY_PROXY_4314.to_string())
    };

    let req_id = format!("hpa_{}_{}", runtime::now_ms(), runtime::random_hex(6).map_err(BountyError::Internal)?);

    // Build complete itemized summary showing EVERY batch item (both reward payouts AND contributor tips)
    // for Honeypot clear-signing!
    let mut itemized: Vec<Value> = batch
        .items
        .iter()
        .enumerate()
        .map(|(i, item)| {
            json!({
                "index": i,
                "kind": "finding_reward",
                "report_id": item.report_id,
                "severity": item.severity,
                "reward_fort": item.reward_fort,
                "payee_commitment": item.payee_commitment,
                "report_commitment": item.report_commitment,
                "published_before_claim": item.published_before_claim,
            })
        })
        .collect();
    for (j, tip) in batch.tip_items.iter().enumerate() {
        itemized.push(json!({
            "index": batch.items.len() + j,
            "kind": "contributor_tip",
            "tip_id": tip.tip_id,
            "bucket": tip.bucket,
            "amount_fort": tip.amount_fort,
            "linked_report_id": tip.linked_report_id,
            "recipient_name": tip.recipient_name,
            "recipient_commitment": tip.recipient_commitment,
            "reason": tip.reason,
            "rationale_url": tip.rationale_url,
            "rationale_hash": tip.rationale_hash,
            "tip_hash": tip.tip_hash,
            "timelock_ms": tip.timelock_ms,
        }));
    }

    let method_name = if batch.batch_kind == "tips" {
        "authorizeTipBatch"
    } else {
        "authorizeBatch"
    };

    // Optionally call Honeypot MCP `honeypot_create_contract_call_link` if configured
    let mut approval_url = format!(
        "{HONEYPOT_ORIGIN}/action?chain={}&to={target_contract}&method={method_name}&batch_id={batch_id}&req_id={req_id}&items={}&total_fort={}",
        batch.chain_id,
        itemized.len(),
        batch.total_reward_fort
    );
    if let Some(hp_mcp) = runtime::env_var("HONEYPOT_MCP_URL") {
        let rpc_body = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "honeypot_create_contract_call_link",
                "arguments": {
                    "chain_id": batch.chain_id,
                    "contract": target_contract,
                    "method": method_name,
                    "calldata_hex": batch.authorize_batch_calldata_hex,
                    "summary": format!(
                        "Authorize Fortitude Bug Bounty {} batch {} ({} items, {} FORT total)",
                        batch.batch_kind,
                        batch.batch_id,
                        itemized.len(),
                        batch.total_reward_fort
                    ),
                    "batch_items": itemized,
                }
            }
        }))
        .unwrap_or_default();
        if let Ok(resp) = runtime::http_request(
            "POST",
            &hp_mcp,
            &[
                ("content-type", "application/json"),
                ("accept", "application/json"),
            ],
            Some(&rpc_body),
            256 * 1024,
            Some(5_000),
        ) {
            if (200..300).contains(&resp.status) {
                if let Ok(v) = serde_json::from_slice::<Value>(&resp.body) {
                    if let Some(u) = v
                        .pointer("/result/structuredContent/approval_url")
                        .or_else(|| v.pointer("/result/structuredContent/url"))
                        .and_then(Value::as_str)
                    {
                        if u.starts_with("https://honeypot.grexie.com/") {
                            approval_url = u.to_string();
                        }
                    }
                }
            }
        }
    }

    let now = runtime::now_ms();
    batch.status = "authorisation_requested".to_string();
    batch.authorisation_request_id = Some(req_id.clone());
    batch.honeypot_approval_url = Some(approval_url.clone());
    batch.authorisation_requested_at_ms = Some(now);
    batch.updated_at_ms = now;
    save_payout_batch(&batch).map_err(BountyError::Internal)?;

    Ok(json!({
        "ok": true,
        "batch_id": batch.batch_id,
        "batch_kind": batch.batch_kind,
        "authorisation_request_id": req_id,
        "status": batch.status,
        "chain_id": batch.chain_id,
        "target_contract": target_contract,
        "total_reward_fort": batch.total_reward_fort,
        "item_count": itemized.len(),
        "items": itemized,
        "honeypot_approval_url": approval_url,
        "authorize_batch_calldata_hex": batch.authorize_batch_calldata_hex,
    }))
}

pub fn get_batch_authorisation_status(batch_id: &str) -> Result<Value, BountyError> {
    let batch = load_payout_batch(batch_id)
        .map_err(BountyError::Internal)?
        .ok_or_else(|| BountyError::NotFound(format!("batch `{batch_id}` not found")))?;
    let now = runtime::now_ms();
    let age_ms = batch
        .authorisation_requested_at_ms
        .map(|t| now.saturating_sub(t))
        .unwrap_or(0);
    Ok(json!({
        "batch_id": batch.batch_id,
        "batch_kind": batch.batch_kind,
        "status": batch.status,
        "authorisation_request_id": batch.authorisation_request_id,
        "honeypot_approval_url": batch.honeypot_approval_url,
        "authorised_tx_hash": batch.authorised_tx_hash,
        "total_reward_fort": batch.total_reward_fort,
        "items": batch.items,
        "tip_items": batch.tip_items,
        "pending_over_3_days": batch.status == "authorisation_requested" && age_ms > REMINDER_PENDING_PAYOUT_MS,
    }))
}

// ============================================================================
// Discretionary Contributor Tips (`FIP-119` 4-field disclosure) & Pool Top-Ups
// ============================================================================

/// Validates a commit-pinned GitHub blob URL per `FIP-119`:
/// `https://github.com/<owner>/<repo>/blob/<40-lower-hex>/<path>`
pub fn validate_fip119_rationale_url(url: &str) -> Result<String, String> {
    let u = url.trim();
    let rest = u
        .strip_prefix("https://github.com/")
        .ok_or_else(|| {
            "FIP-119 rationaleUrl must start with https://github.com/<owner>/<repo>/blob/<40-lower-hex>/<path>"
                .to_string()
        })?;
    if u.len() > 512 || u.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("FIP-119 rationaleUrl contains invalid characters or exceeds 512 chars".into());
    }
    let segs: Vec<&str> = rest.split('/').collect();
    if segs.len() < 5 {
        return Err(
            "FIP-119 rationaleUrl must match https://github.com/<owner>/<repo>/blob/<40-lower-hex>/<path>"
                .into(),
        );
    }
    let (owner, repo, blob, commit) = (segs[0], segs[1], segs[2], segs[3]);
    let valid_seg = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    if !valid_seg(owner) || !valid_seg(repo) || blob != "blob" {
        return Err(
            "FIP-119 rationaleUrl must use https://github.com/<owner>/<repo>/blob/<40-lower-hex>/<path>"
                .into(),
        );
    }
    let is_lower_hex_40 = commit.len() == 40
        && commit
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if !is_lower_hex_40 {
        return Err(
            "FIP-119 rationaleUrl must pin an exact 40-character lowercase hex Git commit SHA (branch names forbidden)"
                .into(),
        );
    }
    let path_tail = &segs[4..];
    if path_tail.iter().any(|p| p.is_empty() || *p == "." || *p == "..") {
        return Err("FIP-119 rationaleUrl must include a clean file path after commit SHA".into());
    }
    Ok(u.to_string())
}

/// Computes exact on-chain `tipHash` (Core `[M-1]` parity — binds `genesisHash` AND all 4 FIP-119 disclosure fields):
/// `SHA3-256("fort:bounty:tip:v1:" || chain_id_u64_le || genesisHash_32B || contract_32B || reportCommitmentOrZero_32B || recipientCommitment_32B || bucket_u8 || amount_u128_le || tipNonce_u64_le || sha3(effName) || sha3(reason) || sha3(rationaleUrl) || rationaleHash_32B)`
#[allow(clippy::too_many_arguments)]
pub fn compute_tip_hash(
    chain_id: u64,
    genesis_hash: &[u8; 32],
    contract_32: &[u8; 32],
    report_commitment_or_zero: &[u8; 32],
    recipient_commitment: &[u8; 32],
    bucket_id: u8,
    amount_fort: u64,
    tip_nonce: u64,
    eff_name: &str,
    reason: &str,
    rationale_url: &str,
    rationale_hash: &[u8; 32],
) -> [u8; 32] {
    use sha3::Digest as _;
    let mut h = sha3::Sha3_256::new();
    let amount_wei: u128 = (amount_fort as u128).saturating_mul(ONE_FORT_WEI);
    let canonical_name = if eff_name.trim().is_empty() {
        "anonymous researcher"
    } else {
        eff_name.trim()
    };
    h.update(b"fort:bounty:tip:v1:");
    h.update(&chain_id.to_le_bytes());
    h.update(genesis_hash);
    h.update(contract_32);
    h.update(report_commitment_or_zero);
    h.update(recipient_commitment);
    h.update(&[bucket_id]);
    h.update(&amount_wei.to_le_bytes());
    h.update(&tip_nonce.to_le_bytes());
    h.update(sha3_256(canonical_name.as_bytes()));
    h.update(sha3_256(reason.as_bytes()));
    h.update(sha3_256(rationale_url.as_bytes()));
    h.update(rationale_hash);
    h.finalize().into()
}

pub fn next_tip_nonce() -> u64 {
    list_all_tips()
        .unwrap_or_default()
        .iter()
        .map(|t| t.tip_nonce)
        .max()
        .unwrap_or(0)
        + 1
}

pub fn list_pool_topups() -> Result<Vec<PoolTopUpRecord>, String> {
    let rows = query_encrypted_json(TABLE_ADMIN, "POOL_TOPUPS", Some("U#"), SCHEMA_TOPUP, 5_000)?;
    let mut out = Vec::with_capacity(rows.len());
    for (_, v) in rows {
        if let Ok(t) = serde_json::from_value::<PoolTopUpRecord>(v) {
            out.push(t);
        }
    }
    out.reverse();
    Ok(out)
}

pub fn record_pool_topup(
    source: &str,
    bucket: &str,
    amount_fort: u64,
    tx_hash: Option<&str>,
    dao_proposal_id: Option<u64>,
) -> Result<PoolTopUpRecord, BountyError> {
    let clean_source = match source.trim().to_ascii_lowercase().as_str() {
        "grants_dao_k8" | "grants_dao_k7" | "dao" | "topup_from_dao" => "grants_dao_k8",
        "permissionless_post_mainnet" | "topup_post_mainnet" => "permissionless_post_mainnet",
        "voluntary" => "voluntary",
        other => {
            return Err(BountyError::BadRequest(format!(
                "invalid top-up source `{other}` (expected grants_dao_k8 | permissionless_post_mainnet | voluntary)"
            )))
        }
    };
    let clean_bucket = match bucket.trim().to_ascii_lowercase().as_str() {
        "pre-mainnet" | "pre_mainnet" | "0" => "pre-mainnet",
        "post-mainnet" | "post_mainnet" | "mainnet" | "1" => "post-mainnet",
        other => {
            return Err(BountyError::BadRequest(format!(
                "invalid bucket `{other}` (expected pre-mainnet | post-mainnet)"
            )))
        }
    };
    if amount_fort == 0 {
        return Err(BountyError::BadRequest("top-up amount_fort must be > 0".into()));
    }
    let now = runtime::now_ms();
    let topup_id = format!("btup_{now}_{}", runtime::random_hex(6).map_err(BountyError::Internal)?);
    let rec = PoolTopUpRecord {
        topup_id: topup_id.clone(),
        source: clean_source.to_string(),
        bucket: clean_bucket.to_string(),
        amount_fort,
        tx_hash: tx_hash.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
        dao_proposal_id,
        recorded_at_ms: now,
    };
    put_encrypted_json(
        TABLE_ADMIN,
        "POOL_TOPUPS",
        Some(&format!("U#{now:013}#{topup_id}")),
        SCHEMA_TOPUP,
        &serde_json::to_value(&rec).map_err(|e| BountyError::Internal(e.to_string()))?,
    )
    .map_err(BountyError::Internal)?;
    Ok(rec)
}

pub fn list_all_tips() -> Result<Vec<ContributorTipRecord>, String> {
    let rows = query_encrypted_json(TABLE_ADMIN, "ALL_TIPS", Some("T#"), SCHEMA_TIP, 10_000)?;
    let mut out = Vec::with_capacity(rows.len());
    for (_, v) in rows {
        if let Ok(t) = serde_json::from_value::<ContributorTipRecord>(v) {
            out.push(t);
        }
    }
    out.sort_by(|a, b| b.created_at_ms.cmp(&a.created_at_ms));
    Ok(out)
}

pub fn load_tip(tip_id: &str) -> Result<Option<ContributorTipRecord>, String> {
    let Some(v) = get_encrypted_json(TABLE_ADMIN, &format!("TIP#{tip_id}"), None, SCHEMA_TIP)? else {
        return Ok(None);
    };
    let t: ContributorTipRecord =
        serde_json::from_value(v).map_err(|e| format!("corrupt tip record: {e}"))?;
    Ok(Some(t))
}

fn save_tip(tip: &ContributorTipRecord) -> Result<(), String> {
    let v = serde_json::to_value(tip).map_err(|e| e.to_string())?;
    put_encrypted_json(TABLE_ADMIN, &format!("TIP#{}", tip.tip_id), None, SCHEMA_TIP, &v)?;
    put_encrypted_json(
        TABLE_ADMIN,
        "ALL_TIPS",
        Some(&format!("T#{:013}#{}", tip.created_at_ms, tip.tip_id)),
        SCHEMA_TIP,
        &v,
    )?;
    Ok(())
}

fn dec_u128_le(slice: &[u8]) -> u128 {
    let mut b = [0u8; 16];
    b.copy_from_slice(slice);
    u128::from_le_bytes(b)
}

#[derive(Debug, Clone, Copy)]
struct LiveOnchainBucketBalances {
    pre_balance_fort: u64,
    pre_reserved_fort: u64,
    post_balance_fort: u64,
    post_reserved_fort: u64,
    total_paid_fort: Option<u64>,
}

fn fetch_live_onchain_bucket_balances(
    chain_id: u64,
    contract: &str,
) -> Result<LiveOnchainBucketBalances, String> {
    let sel = fip4_selector("bucketBalances()");
    let out = auth::call_rpc_view_with_timeout(chain_id, contract, &sel, 1_500)?;
    if out.len() < 96 {
        return Err(format!(
            "bucketBalances() returned {} bytes, expected 96",
            out.len()
        ));
    }
    let pre_balance_fort = (dec_u128_le(&out[0..16]) / ONE_FORT_WEI) as u64;
    let pre_reserved_fort = (dec_u128_le(&out[16..32]) / ONE_FORT_WEI) as u64;
    let post_balance_fort = (dec_u128_le(&out[48..64]) / ONE_FORT_WEI) as u64;
    let post_reserved_fort = (dec_u128_le(&out[64..80]) / ONE_FORT_WEI) as u64;

    let total_paid_fort = auth::call_rpc_view_with_timeout(
        chain_id,
        contract,
        &fip4_selector("totalPaid()"),
        1_500,
    )
    .ok()
    .filter(|b| b.len() >= 16)
    .map(|b| (dec_u128_le(&b[0..16]) / ONE_FORT_WEI) as u64);

    Ok(LiveOnchainBucketBalances {
        pre_balance_fort,
        pre_reserved_fort,
        post_balance_fort,
        post_reserved_fort,
        total_paid_fort,
    })
}

/// Computes live bounty pool balance (from on-chain RPC `bucketBalances()` in `mainnet`/`maranaia`
/// or the `105,000 FORT` pre-mainnet genesis bucket before launch) minus authorised & pending
/// payouts and tips, plus paid-out totals.
pub fn pool_balances_snapshot() -> Result<Value, String> {
    let ps = anchoring::load_phase_state();
    let reports = list_all_reports().unwrap_or_default();
    let tips = list_all_tips().unwrap_or_default();
    let topups = list_pool_topups().unwrap_or_default();

    let mut pre_pending_rewards = 0u64;
    let mut post_pending_rewards = 0u64;
    let mut pre_paid_rewards = 0u64;
    let mut post_paid_rewards = 0u64;
    for r in &reports {
        let amt = r.reward_fort.unwrap_or(0);
        if r.status == "paid" {
            if r.phase == "mainnet" {
                post_paid_rewards = post_paid_rewards.saturating_add(amt);
            } else {
                pre_paid_rewards = pre_paid_rewards.saturating_add(amt);
            }
        } else if matches!(
            r.status.as_str(),
            "accepted" | "fixed" | "awaiting_publication" | "claimable"
        ) {
            if r.phase == "mainnet" {
                post_pending_rewards = post_pending_rewards.saturating_add(amt);
            } else {
                pre_pending_rewards = pre_pending_rewards.saturating_add(amt);
            }
        }
    }

    let mut pre_pending_tips = 0u64;
    let mut post_pending_tips = 0u64;
    let mut pre_paid_tips = 0u64;
    let mut post_paid_tips = 0u64;
    for t in &tips {
        let is_paid = matches!(t.status.as_str(), "paid" | "claimed");
        let is_closed = matches!(t.status.as_str(), "cancelled" | "expired" | "withdrawn");
        if is_closed {
            continue;
        }
        if t.bucket == "pre-mainnet" {
            if is_paid {
                pre_paid_tips = pre_paid_tips.saturating_add(t.amount_fort);
            } else {
                pre_pending_tips = pre_pending_tips.saturating_add(t.amount_fort);
            }
        } else if is_paid {
            post_paid_tips = post_paid_tips.saturating_add(t.amount_fort);
        } else {
            post_pending_tips = post_pending_tips.saturating_add(t.amount_fort);
        }
    }

    let mut pre_dao_topups = 0u64;
    let mut post_dao_topups = 0u64;
    let mut pre_voluntary_topups = 0u64;
    let mut post_voluntary_topups = 0u64;
    for u in &topups {
        match (u.bucket.as_str(), u.source.as_str()) {
            ("pre-mainnet", "grants_dao_k8" | "grants_dao_k7") => {
                pre_dao_topups = pre_dao_topups.saturating_add(u.amount_fort)
            }
            ("post-mainnet", "grants_dao_k8" | "grants_dao_k7") => {
                post_dao_topups = post_dao_topups.saturating_add(u.amount_fort)
            }
            ("pre-mainnet", _) => pre_voluntary_topups = pre_voluntary_topups.saturating_add(u.amount_fort),
            ("post-mainnet", _) => post_voluntary_topups = post_voluntary_topups.saturating_add(u.amount_fort),
            _ => {}
        }
    }

    let pre_reserved_rewards = pre_pending_rewards.saturating_add(pre_paid_rewards);
    let post_reserved_rewards = post_pending_rewards.saturating_add(post_paid_rewards);
    let pre_reserved_tips = pre_pending_tips.saturating_add(pre_paid_tips);
    let post_reserved_tips = post_pending_tips.saturating_add(post_paid_tips);

    let db_pre_total = BOUNTY_PRE_MAINNET_BUCKET_FORT
        .saturating_add(pre_dao_topups)
        .saturating_add(pre_voluntary_topups);
    let db_pre_pending = pre_pending_rewards.saturating_add(pre_pending_tips);
    let db_pre_paid = pre_paid_rewards.saturating_add(pre_paid_tips);
    let db_pre_available = db_pre_total.saturating_sub(db_pre_pending.saturating_add(db_pre_paid));

    let db_post_total = BOUNTY_POST_MAINNET_GENESIS_BUCKET_FORT
        .saturating_add(post_dao_topups)
        .saturating_add(post_voluntary_topups);
    let db_post_pending = post_pending_rewards.saturating_add(post_pending_tips);
    let db_post_paid = post_paid_rewards.saturating_add(post_paid_tips);
    let db_post_available = db_post_total.saturating_sub(db_post_pending.saturating_add(db_post_paid));

    // When on-chain RPC is active (`mainnet` or `maranaia`), query live `bucketBalances()`
    // on `FortitudeBugBountyProxy` and subtract authorised & pending payments.
    let rpc_target: Option<(u64, String)> = match ps.phase.as_str() {
        "mainnet" => Some((
            4134,
            ps.bounty_contract_4134
                .clone()
                .unwrap_or_else(|| FORTITUDE_BUG_BOUNTY_PROXY_4134.to_string()),
        )),
        "maranaia" => Some((
            4314,
            ps.bounty_contract_4314
                .clone()
                .unwrap_or_else(|| FORTITUDE_BUG_BOUNTY_PROXY_4314.to_string()),
        )),
        _ => None,
    };

    let (
        live_rpc,
        active_chain_id,
        total_bucket_fort,
        reserved_pending_fort,
        paid_fort,
        available_fort,
        pre_total,
        pre_available,
        post_total,
        post_available,
    ) = if let Some((cid, contract)) = rpc_target {
        match fetch_live_onchain_bucket_balances(cid, &contract) {
            Ok(live) => {
                // On-chain balances already reflect paid-out claims; subtract the greater of
                // on-chain reserved or DB pending/authorised so off-chain authorised payouts
                // are reflected immediately without double-counting.
                let eff_pre_pending = live.pre_reserved_fort.max(db_pre_pending);
                let eff_post_pending = live.post_reserved_fort.max(db_post_pending);
                let live_pre_avail = live.pre_balance_fort.saturating_sub(eff_pre_pending);
                let live_post_avail = live.post_balance_fort.saturating_sub(eff_post_pending);
                let paid = live
                    .total_paid_fort
                    .unwrap_or_else(|| db_pre_paid.saturating_add(db_post_paid));
                (
                    true,
                    cid,
                    live.post_balance_fort,
                    eff_post_pending,
                    paid,
                    live_post_avail,
                    live.pre_balance_fort,
                    live_pre_avail,
                    live.post_balance_fort,
                    live_post_avail,
                )
            }
            Err(_) => (
                false,
                cid,
                db_post_total,
                db_post_pending,
                db_post_paid,
                db_post_available,
                db_pre_total,
                db_pre_available,
                db_post_total,
                db_post_available,
            ),
        }
    } else {
        (
            false,
            0u64,
            db_pre_total,
            db_pre_pending,
            db_pre_paid,
            db_pre_available,
            db_pre_total,
            db_pre_available,
            db_post_total,
            db_post_available,
        )
    };

    Ok(json!({
        "phase": ps.phase,
        "chain_id": active_chain_id,
        "live_rpc": live_rpc,
        "total_bucket_fort": total_bucket_fort,
        "reserved_pending_fort": reserved_pending_fort,
        "paid_fort": paid_fort,
        "available_fort": available_fort,
        "pool3_total_fort": POOL3_TOTAL_FORT,
        "grants_dao_audits_70pct_fort": POOL3_GRANTS_AUDITS_TOTAL_FORT,
        "bug_bounty_30pct_fort": POOL3_BOUNTY_TOTAL_FORT,
        "genesis_bounty_total_fort": POOL3_BOUNTY_GENESIS_FORT,
        "annual_vesting_fort": POOL3_BOUNTY_ANNUAL_FORT,
        "post_mainnet_year1_fort": BOUNTY_POST_MAINNET_YEAR1_FORT,
        "cumulative_year1_fort": BOUNTY_CUMULATIVE_YEAR1_FORT,
        "pre_mainnet_bucket": {
            "genesis_fort": BOUNTY_PRE_MAINNET_BUCKET_FORT,
            "dao_topups_fort": pre_dao_topups,
            "voluntary_topups_fort": pre_voluntary_topups,
            "total_funded_fort": pre_total,
            "reserved_rewards_fort": pre_reserved_rewards,
            "reserved_tips_fort": pre_reserved_tips,
            "pending_fort": db_pre_pending,
            "paid_fort": db_pre_paid,
            "available_unreserved_fort": pre_available,
        },
        "post_mainnet_bucket": {
            "genesis_fort": BOUNTY_POST_MAINNET_GENESIS_BUCKET_FORT,
            "year1_with_vesting_fort": BOUNTY_POST_MAINNET_YEAR1_FORT,
            "dao_topups_fort": post_dao_topups,
            "voluntary_and_permissionless_topups_fort": post_voluntary_topups,
            "total_funded_fort": post_total,
            "reserved_rewards_fort": post_reserved_rewards,
            "reserved_tips_fort": post_reserved_tips,
            "pending_fort": db_post_pending,
            "paid_fort": db_post_paid,
            "available_unreserved_fort": post_available,
        },
        "dao_topup_total_fort": pre_dao_topups.saturating_add(post_dao_topups),
        "voluntary_topup_total_fort": pre_voluntary_topups.saturating_add(post_voluntary_topups),
        "topups_history": topups,
        "grants_dao_url": "https://grants.fortitude.grexie.com",
        "dao_independence_note": "Bug bounty triage and payouts are independent of the DAO.",
    }))
}

fn available_unreserved_for_bucket(bucket: &str) -> Result<u64, String> {
    let snap = pool_balances_snapshot()?;
    let ptr = if bucket == "pre-mainnet" {
        "/pre_mainnet_bucket/available_unreserved_fort"
    } else {
        "/post_mainnet_bucket/available_unreserved_fort"
    };
    Ok(snap.pointer(ptr).and_then(Value::as_u64).unwrap_or(0))
}

/// Schedules a discretionary contributor tip (report-linked OR standalone) with mandatory
/// `FIP-119` 4-field public disclosure, `<= 5,000 FORT` cap, available unreserved bucket check,
/// backend `ML-DSA-65` signature over `tipHash`, fresh Grexie Treasury WebAuthn assertion,
/// and `7d` Mainnet / `10m` Maranaia timelock!
pub fn schedule_contributor_tip(
    admin: &SessionContext,
    body: &Value,
) -> Result<Value, BountyError> {
    if admin.role != "grexie_treasury_admin" {
        return Err(BountyError::Forbidden("Grexie Treasury admin required".into()));
    }

    let bucket = match body
        .get("bucket")
        .and_then(Value::as_str)
        .unwrap_or("pre-mainnet")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "pre-mainnet" | "pre_mainnet" | "0" => "pre-mainnet",
        "post-mainnet" | "post_mainnet" | "mainnet" | "1" => "post-mainnet",
        other => {
            return Err(BountyError::BadRequest(format!(
                "invalid bucket `{other}` (expected pre-mainnet | post-mainnet)"
            )))
        }
    };
    let bucket_id: u8 = if bucket == "pre-mainnet" { 0 } else { 1 };

    let amount_fort = body
        .get("amount_fort")
        .and_then(Value::as_u64)
        .ok_or_else(|| BountyError::BadRequest("missing integer `amount_fort`".into()))?;
    let max_tip = max_tip_for_bucket(bucket);
    if amount_fort == 0 || amount_fort > max_tip {
        return Err(BountyError::BadRequest(format!(
            "tip amount_fort for `{bucket}` bucket must be 1..={max_tip} FORT (got {amount_fort})"
        )));
    }

    let available = available_unreserved_for_bucket(bucket).map_err(BountyError::Internal)?;
    if amount_fort > available {
        return Err(BountyError::Conflict(format!(
            "insufficient unreserved balance in `{bucket}` bucket: requested {amount_fort} FORT, available {available} FORT"
        )));
    }

    // Mandatory FIP-119 4-field public disclosure validation
    let reason = body
        .get("reason")
        .and_then(Value::as_str)
        .map(|s| s.trim().chars().filter(|c| !c.is_control()).collect::<String>())
        .filter(|s| !s.is_empty() && s.len() <= 280)
        .ok_or_else(|| {
            BountyError::BadRequest(
                "FIP-119 `reason` is required (1..=280 non-control characters)".into(),
            )
        })?;
    let rationale_url = validate_fip119_rationale_url(
        body.get("rationale_url")
            .or_else(|| body.get("rationaleUrl"))
            .and_then(Value::as_str)
            .unwrap_or(""),
    )
    .map_err(BountyError::BadRequest)?;
    let rationale_hash_raw = body
        .get("rationale_hash")
        .or_else(|| body.get("rationaleHash"))
        .and_then(Value::as_str)
        .ok_or_else(|| {
            BountyError::BadRequest("FIP-119 non-zero 32-byte SHA3-256 `rationale_hash` is required".into())
        })?;
    let rationale_hash_bytes =
        decode_hex_32(rationale_hash_raw, "rationale_hash").map_err(BountyError::BadRequest)?;
    if rationale_hash_bytes.iter().all(|&b| b == 0) {
        return Err(BountyError::BadRequest(
            "FIP-119 `rationale_hash` must be non-zero".into(),
        ));
    }
    let rationale_hash_hex = hex::encode(rationale_hash_bytes);

    let linked_report_id = body
        .get("report_id")
        .or_else(|| body.get("linked_report_id"))
        .and_then(Value::as_str)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let (report_comm_bytes, recipient_comm_bytes, linked_account_id, attributed, recipient_name, credit_handle) =
        if let Some(ref rid) = linked_report_id {
            let rec = load_report(rid)
                .map_err(BountyError::Internal)?
                .ok_or_else(|| BountyError::NotFound(format!("linked report `{rid}` not found")))?;
            let rc_bytes =
                decode_hex_32(&rec.report_commitment, "report_commitment").map_err(BountyError::Internal)?;
            let pc_bytes = decode_hex_32(&rec.current_payee_commitment, "current_payee_commitment")
                .map_err(BountyError::Internal)?;
            // Default to "anonymous researcher" unless researcher explicitly opted in AND has visible profile
            let (attr, rname, chandle) = if rec.attribution_opt_in {
                match profiles::load_profile(&rec.account_id).ok().flatten() {
                    Some(prof) if prof.visible && prof.handle.is_some() => {
                        let h = prof.handle.unwrap();
                        (true, h.clone(), Some(h))
                    }
                    _ => (false, "anonymous researcher".to_string(), None),
                }
            } else {
                (false, "anonymous researcher".to_string(), None)
            };
            (rc_bytes, pc_bytes, Some(rec.account_id), attr, rname, chandle)
        } else {
            // Standalone tip (`reportCommitment == 0`): strictly require non-zero `recipient_commitment`
            // OR Mainnet FortitudeBugBountyProxy `ft1...` tag40 + `recipient_salt` (`[L-2]`).
            let pc_bytes = if let Some(pc_hex) = body
                .get("recipient_commitment")
                .or_else(|| body.get("recipientCommitment"))
                .and_then(Value::as_str)
            {
                let parsed = decode_hex_32(pc_hex, "recipient_commitment").map_err(BountyError::BadRequest)?;
                if parsed.iter().all(|&b| b == 0) {
                    return Err(BountyError::BadRequest(
                        "recipient_commitment must be a non-zero 32-byte SHA3-256 hash".into(),
                    ));
                }
                parsed
            } else if let (Some(tag_str), Some(salt_hex)) = (
                body.get("recipient_payout_tag40")
                    .or_else(|| body.get("recipient_tag40"))
                    .and_then(Value::as_str),
                body.get("recipient_salt").and_then(Value::as_str),
            ) {
                let bty_4134 = crypto::decode_fort_address_bytes(FORTITUDE_BUG_BOUNTY_PROXY_4134)
                    .map_err(BountyError::Internal)?;
                let tag40 = crypto::decode_and_verify_tag40_base36(tag_str, 4134, &bty_4134)
                    .map_err(BountyError::BadRequest)?;
                let mut raw32 = [0u8; 32];
                raw32.copy_from_slice(&tag40[..32]);
                let salt = decode_hex_32(salt_hex, "recipient_salt").map_err(BountyError::BadRequest)?;
                crypto::compute_tag40_payee_commitment(&raw32, &salt)
            } else {
                return Err(BountyError::BadRequest(
                    "standalone tip requires non-zero `recipient_commitment` (or Mainnet `recipient_payout_tag40` + `recipient_salt`)"
                        .into(),
                ));
            };

            let explicit_name = body
                .get("recipient_name")
                .or_else(|| body.get("recipientName"))
                .and_then(Value::as_str)
                .map(|s| s.trim().chars().filter(|c| !c.is_control()).take(64).collect::<String>())
                .filter(|s| !s.is_empty());
            let opt_in_handle = body
                .get("recipient_handle")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty());

            let (attr, rname, chandle, acct) = if let Some(h) = opt_in_handle {
                if let Ok(profiles::PublicProfileLookup::Found(_)) = profiles::lookup_public_profile(&h) {
                    // Only link to profile if caller explicitly provided an active opted-in handle
                    (true, explicit_name.unwrap_or_else(|| h.clone()), Some(h), None)
                } else {
                    (false, explicit_name.unwrap_or_else(|| "anonymous researcher".to_string()), None, None)
                }
            } else {
                let name = explicit_name.unwrap_or_else(|| "anonymous researcher".to_string());
                let is_attr = !name.eq_ignore_ascii_case("anonymous researcher");
                (is_attr, name, None, None)
            };
            ([0u8; 32], pc_bytes, acct, attr, rname, chandle)
        };

    let ps = anchoring::load_phase_state();
    let chain_id = if ps.phase == "mainnet" { 4134 } else { 4314 };
    let timelock_ms = if chain_id == 4134 {
        TIP_TIMELOCK_MAINNET_MS
    } else {
        TIP_TIMELOCK_MARANAIA_MS
    };
    let contract_address = if chain_id == 4134 {
        ps.bounty_contract_4134
            .clone()
            .unwrap_or_else(|| FORTITUDE_BUG_BOUNTY_PROXY_4134.to_string())
    } else {
        ps.bounty_contract_4314
            .clone()
            .unwrap_or_else(|| FORTITUDE_BUG_BOUNTY_PROXY_4314.to_string())
    };
    let contract_32 = crypto::decode_fort_address_bytes(&contract_address)
        .map_err(BountyError::Internal)?;

    let existing_tips = list_all_tips().map_err(BountyError::Internal)?;
    let tip_nonce = existing_tips
        .iter()
        .map(|t| t.tip_nonce)
        .max()
        .unwrap_or(0)
        + 1;

    let genesis_hash = genesis_hash_bytes_for_chain(chain_id);
    let tip_hash_bytes = compute_tip_hash(
        chain_id,
        &genesis_hash,
        &contract_32,
        &report_comm_bytes,
        &recipient_comm_bytes,
        bucket_id,
        amount_fort,
        tip_nonce,
        &recipient_name,
        &reason,
        &rationale_url,
        &rationale_hash_bytes,
    );
    let tip_hash_hex = hex::encode(tip_hash_bytes);

    // Require fresh Grexie Treasury WebAuthn passkey assertion bound to tipHash!
    let assertion = body.get("passkey_assertion").ok_or_else(|| {
        BountyError::Unauthorized(
            "fresh Grexie Treasury WebAuthn `passkey_assertion` is required to schedule a contributor tip"
                .into(),
        )
    })?;
    let verified_assertion = auth::verify_fresh_admin_assertion(
        admin,
        assertion,
        "schedule_tip",
        &tip_hash_hex,
    )
    .map_err(BountyError::Unauthorized)?;

    // Backend ML-DSA-65 on-chain signature (`ctx = b"fort:sig:v1"`) strictly over `tipHash`!
    let sig_ring = BackendSigningKeyring::load().map_err(BountyError::Internal)?;
    let active_sig = sig_ring.active_key();
    let tip_sig = active_sig
        .sign_onchain(&tip_hash_bytes)
        .map_err(BountyError::Internal)?;
    let backend_signature = json!({
        "alg": "ml-dsa-65",
        "kid": active_sig.kid,
        "fingerprint": active_sig.fingerprint,
        "pubkey_hex": hex::encode(&active_sig.pk),
        "signed_digest_hex": tip_hash_hex,
        "signature_hex": hex::encode(tip_sig),
    });

    // Exact v0.9.5 `scheduleTip(bytes32,bytes32[],u64,bytes32,bytes32,u8,uint128,u64,string,string,string,bytes32,bytes)`
    // Selector: 0xc9190117
    let linked_anchor = linked_report_id
        .as_deref()
        .and_then(|rid| anchoring::list_anchors_for_report(rid).ok())
        .and_then(|v| v.into_iter().find(|a| a.kind == "report"));
    let tip_anchor_root_32 = linked_anchor
        .as_ref()
        .and_then(|a| a.fort_merkle_root.as_deref())
        .and_then(|h| decode_hex_32(h, "anchor_root").ok())
        .unwrap_or([0u8; 32]);
    let tip_proof_nodes: Vec<[u8; 32]> = linked_anchor
        .as_ref()
        .and_then(|a| a.fort_merkle_proof.as_ref())
        .map(|steps| {
            steps
                .iter()
                .filter_map(|s| decode_hex_32(&s.hash, "proof_step").ok())
                .collect()
        })
        .unwrap_or_default();
    let tip_leaf_idx = linked_anchor
        .as_ref()
        .and_then(|a| a.merkle_index)
        .unwrap_or(0) as u64;
    let amount_wei: u128 = (amount_fort as u128).saturating_mul(ONE_FORT_WEI);

    let mut sched_cd =
        Vec::with_capacity(256 + tip_proof_nodes.len() * 32 + reason.len() + rationale_url.len() + tip_sig.len());
    sched_cd.extend_from_slice(&fip4_selector(
        "scheduleTip(bytes32,bytes32[],u64,bytes32,bytes32,u8,uint128,u64,string,string,string,bytes32,bytes)",
    ));
    sched_cd.extend_from_slice(&report_comm_bytes);
    fip4_push_bytes32_arr(&mut sched_cd, &tip_proof_nodes);
    sched_cd.extend_from_slice(&tip_leaf_idx.to_le_bytes());
    sched_cd.extend_from_slice(&tip_anchor_root_32);
    sched_cd.extend_from_slice(&recipient_comm_bytes);
    sched_cd.push(bucket_id);
    sched_cd.extend_from_slice(&amount_wei.to_le_bytes());
    sched_cd.extend_from_slice(&tip_nonce.to_le_bytes());
    fip4_push_str(&mut sched_cd, &recipient_name);
    fip4_push_str(&mut sched_cd, &reason);
    fip4_push_str(&mut sched_cd, &rationale_url);
    sched_cd.extend_from_slice(&rationale_hash_bytes);
    fip4_push_bytes(&mut sched_cd, &tip_sig);

    let now = runtime::now_ms();
    let tip_id = format!("btip_{now}_{}", runtime::random_hex(6).map_err(BountyError::Internal)?);
    let rec = ContributorTipRecord {
        tip_id: tip_id.clone(),
        tip_nonce,
        phase: ps.phase,
        chain_id,
        contract_address,
        bucket: bucket.to_string(),
        bucket_id,
        amount_fort,
        linked_report_id,
        linked_account_id,
        report_commitment_or_zero: hex::encode(report_comm_bytes),
        recipient_commitment: hex::encode(recipient_comm_bytes),
        recipient_name,
        attributed,
        credit_handle,
        reason,
        rationale_url,
        rationale_hash: rationale_hash_hex,
        tip_hash: tip_hash_hex,
        timelock_ms,
        timelock_eta_ms: now.saturating_add(timelock_ms),
        status: "scheduled".to_string(),
        tip_batch_id: None,
        schedule_tip_calldata_hex: format!("0x{}", hex::encode(&sched_cd)),
        backend_signature,
        passkey_assertion: verified_assertion,
        created_at_ms: now,
        updated_at_ms: now,
    };
    save_tip(&rec).map_err(BountyError::Internal)?;

    Ok(json!({
        "ok": true,
        "tip": rec,
        "pool_telemetry": pool_balances_snapshot().unwrap_or(json!({})),
    }))
}

pub fn list_pending_tips() -> Result<Vec<Value>, String> {
    let all = list_all_tips()?;
    Ok(all
        .into_iter()
        .filter(|t| t.status != "paid")
        .map(|t| serde_json::to_value(t).unwrap_or(json!({})))
        .collect())
}

pub fn prepare_tip_batch(
    admin: &SessionContext,
    tip_ids: &[String],
) -> Result<PayoutBatchRecord, BountyError> {
    if admin.role != "grexie_treasury_admin" {
        return Err(BountyError::Forbidden("Grexie Treasury admin required".into()));
    }
    if tip_ids.is_empty() || tip_ids.len() > 64 {
        return Err(BountyError::BadRequest("tip batch must include 1..=64 tip_ids".into()));
    }

    let ps = anchoring::load_phase_state();
    let chain_id = if ps.phase == "mainnet" { 4134 } else { 4314 };
    let mut tip_items = Vec::with_capacity(tip_ids.len());
    let mut total_fort = 0u64;
    let mut loaded_tips = Vec::with_capacity(tip_ids.len());

    for tid in tip_ids {
        let tip = load_tip(tid)
            .map_err(BountyError::Internal)?
            .ok_or_else(|| BountyError::NotFound(format!("tip `{tid}` not found")))?;
        let max_tip = max_tip_for_bucket(&tip.bucket);
        if tip.amount_fort == 0 || tip.amount_fort > max_tip {
            return Err(BountyError::Conflict(format!(
                "tip `{tid}` violates {max_tip} FORT cap for `{}` bucket",
                tip.bucket
            )));
        }
        total_fort = total_fort.saturating_add(tip.amount_fort);
        tip_items.push(TipBatchItem {
            tip_id: tip.tip_id.clone(),
            bucket: tip.bucket.clone(),
            amount_fort: tip.amount_fort,
            linked_report_id: tip.linked_report_id.clone(),
            recipient_name: tip.recipient_name.clone(),
            recipient_commitment: tip.recipient_commitment.clone(),
            reason: tip.reason.clone(),
            rationale_url: tip.rationale_url.clone(),
            rationale_hash: tip.rationale_hash.clone(),
            tip_hash: tip.tip_hash.clone(),
            timelock_ms: tip.timelock_ms,
        });
        loaded_tips.push(tip);
    }

    let now = runtime::now_ms();
    let batch_id = format!("btbat_{now}_{}", runtime::random_hex(6).map_err(BountyError::Internal)?);
    let payload = json!({
        "batch_id": batch_id,
        "batch_kind": "tips",
        "phase": ps.phase,
        "chain_id": chain_id,
        "total_tip_fort": total_fort,
        "tip_items": tip_items,
    });
    let sig_ring = BackendSigningKeyring::load().map_err(BountyError::Internal)?;
    let active_sig = sig_ring.active_key();
    let sig_obj = sig_ring
        .sign_domain_json("fort:bounty:tip-batch:v1:", &payload)
        .map_err(BountyError::Internal)?;

    let contract_addr = if chain_id == 4134 {
        ps.bounty_contract_4134
            .as_deref()
            .unwrap_or(FORTITUDE_BUG_BOUNTY_PROXY_4134)
    } else {
        ps.bounty_contract_4314
            .as_deref()
            .unwrap_or(FORTITUDE_BUG_BOUNTY_PROXY_4314)
    };
    let contract_32 = crypto::decode_fort_address_bytes(contract_addr).unwrap_or([0u8; 32]);
    let genesis_hash = genesis_hash_bytes_for_chain(chain_id);

    // Exact v0.9.5 `authorizeTipBatch(bytes,u64,bytes)` (selector 0x7e334549):
    // `packedTipIds` = tightly concatenated `u64 LE` tip IDs (1..=64)
    let mut packed_tip_ids = Vec::with_capacity(loaded_tips.len() * 8);
    for t in &loaded_tips {
        packed_tip_ids.extend_from_slice(&t.tip_nonce.to_le_bytes());
    }
    let tip_batch_nonce = 0u64;
    let mut tb_dg = Vec::with_capacity(25 + 8 + 32 + 32 + 8 + 32);
    tb_dg.extend_from_slice(b"fort:bounty:tip-batch:v1:");
    tb_dg.extend_from_slice(&chain_id.to_le_bytes());
    tb_dg.extend_from_slice(&genesis_hash);
    tb_dg.extend_from_slice(&contract_32);
    tb_dg.extend_from_slice(&tip_batch_nonce.to_le_bytes());
    tb_dg.extend_from_slice(&sha3_256(&packed_tip_ids));
    let auth_sig = active_sig
        .sign_onchain(&sha3_256(&tb_dg))
        .map_err(BountyError::Internal)?;

    let mut auth_cd = Vec::with_capacity(4 + 2 + packed_tip_ids.len() + 8 + 2 + auth_sig.len());
    auth_cd.extend_from_slice(&fip4_selector("authorizeTipBatch(bytes,u64,bytes)"));
    fip4_push_bytes(&mut auth_cd, &packed_tip_ids);
    auth_cd.extend_from_slice(&tip_batch_nonce.to_le_bytes());
    fip4_push_bytes(&mut auth_cd, &auth_sig);

    let first_sched_tip_cd = loaded_tips[0].schedule_tip_calldata_hex.clone();

    let batch = PayoutBatchRecord {
        batch_id: batch_id.clone(),
        batch_kind: "tips".to_string(),
        phase: ps.phase,
        chain_id,
        status: "prepared".to_string(),
        created_at_ms: now,
        updated_at_ms: now,
        created_by_admin: admin.account_id.clone(),
        total_reward_fort: total_fort,
        items: Vec::new(),
        tip_items,
        schedule_payout_calldata_hex: first_sched_tip_cd,
        authorize_batch_calldata_hex: format!("0x{}", hex::encode(&auth_cd)),
        backend_signature: sig_obj,
        authorisation_request_id: None,
        honeypot_approval_url: None,
        authorisation_requested_at_ms: None,
        authorised_tx_hash: None,
    };
    save_payout_batch(&batch).map_err(BountyError::Internal)?;

    for mut t in loaded_tips {
        t.tip_batch_id = Some(batch_id.clone());
        t.status = "batched".to_string();
        t.updated_at_ms = now;
        save_tip(&t).map_err(BountyError::Internal)?;
    }

    Ok(batch)
}

pub fn public_tip_view(t: &ContributorTipRecord) -> Value {
    json!({
        "tip_id": t.tip_id,
        "bucket": t.bucket,
        "amount_fort": t.amount_fort,
        "linked_report_id": t.linked_report_id,
        "recipient_name": if t.attributed { t.recipient_name.clone() } else { "anonymous researcher".to_string() },
        "attributed": t.attributed,
        "credit_handle": if t.attributed { t.credit_handle.clone() } else { None },
        "reason": t.reason,
        "rationale_url": t.rationale_url,
        "rationale_hash": t.rationale_hash,
        "tip_hash": t.tip_hash,
        "timelock_ms": t.timelock_ms,
        "timelock_eta_ms": t.timelock_eta_ms,
        "status": t.status,
        "created_at_ms": t.created_at_ms,
    })
}

pub fn list_public_tips() -> Result<Vec<Value>, String> {
    let all = list_all_tips()?;
    Ok(all.iter().map(public_tip_view).collect())
}

/// Strictly returns ONLY attributed tips belonging to `account_id` (or matching active `handle`).
/// Anonymous tips NEVER appear on any public researcher profile!
pub fn list_attributed_tips_for_profile(
    account_id: &str,
    handle: &str,
) -> Result<Vec<Value>, String> {
    let all = list_all_tips()?;
    let mut out = Vec::new();
    for t in all {
        if !t.attributed {
            continue;
        }
        let matches_account = t.linked_account_id.as_deref() == Some(account_id);
        let matches_handle = t
            .credit_handle
            .as_deref()
            .map(|h| h.eq_ignore_ascii_case(handle))
            .unwrap_or(false);
        if matches_account || matches_handle {
            out.push(public_tip_view(&t));
        }
    }
    Ok(out)
}
