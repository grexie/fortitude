//! Non-blocking, zero-leak AWS SES v2 notification emails for new Fortitude Bounty reports.
//!
//! Security & privacy invariants:
//! - Sends strictly structured triage metadata ONLY to `BOUNTY_NOTIFY_EMAIL` (default: `hello@grexie.com`).
//! - NEVER includes vulnerability title, finding body, PoC, component, attachments, `ai_summary` prose,
//!   `rationale` prose, `compacted_summary`, `duplicate_of_report_ids`, `duplicate_reasoning`,
//!   `verification_checks`, researcher identity, payout addresses, or AI vendor/model names.
//! - Marks the email urgent (`[URGENT]` subject prefix + `X-Priority: 1 (Highest)` + `Importance: high`)
//!   whenever either `reported_severity` or `assessed_severity` is `high` or `critical`.
//! - Strictly fail-open and non-blocking: SES misconfiguration, timeouts, or 5xx responses NEVER
//!   fail or delay report persistence or anchoring.

use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::bounty::BountyReportRecord;
use crate::nova::{format_amz_date_ms, AiAssessment};
use crate::runtime;

type HmacSha256 = Hmac<Sha256>;

pub const DEFAULT_NOTIFY_EMAIL: &str = "hello@grexie.com";
pub const DEFAULT_SES_FROM: &str = "Fortitude Bounty <noreply@grexie.com>";
pub const DEFAULT_SES_REGION: &str = "eu-west-1";
const ADMIN_PORTAL_URL: &str = "https://bounty.fortitude.grexie.com/admin";
const SES_TIMEOUT_MS: u64 = 8_000;
const SES_MAX_RESP_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone)]
pub struct NotifyConfig {
    pub access_key_id: String,
    pub secret_access_key: Zeroizing<String>,
    pub session_token: Option<Zeroizing<String>>,
    pub region: String,
    pub from_address: String,
    pub to_addresses: Vec<String>,
}

impl NotifyConfig {
    pub fn load_if_enabled() -> Option<Self> {
        if let Some(enabled) = runtime::env_var("BOUNTY_NOTIFY_ENABLED") {
            let low = enabled.trim().to_ascii_lowercase();
            if matches!(low.as_str(), "0" | "false" | "off" | "no" | "disabled") {
                return None;
            }
        }
        let raw_to = runtime::env_var("BOUNTY_NOTIFY_EMAIL")
            .unwrap_or_else(|| DEFAULT_NOTIFY_EMAIL.to_string());
        let trimmed_to = raw_to.trim();
        if trimmed_to.is_empty()
            || matches!(
                trimmed_to.to_ascii_lowercase().as_str(),
                "0" | "false" | "off" | "no" | "disabled" | "none"
            )
        {
            return None;
        }
        let to_addresses: Vec<String> = trimmed_to
            .split(',')
            .map(str::trim)
            .filter(|s| {
                !s.is_empty()
                    && s.contains('@')
                    && !s.contains('\r')
                    && !s.contains('\n')
                    && s.len() <= 254
            })
            .map(ToString::to_string)
            .collect();
        if to_addresses.is_empty() {
            return None;
        }

        let access_key_id = runtime::env_var("BOUNTY_SES_ACCESS_KEY_ID")
            .or_else(|| runtime::env_var("BOUNTY_AWS_ACCESS_KEY_ID"))
            .or_else(|| runtime::env_var("AWS_ACCESS_KEY_ID"))?;
        let secret_access_key = runtime::env_var("BOUNTY_SES_SECRET_ACCESS_KEY")
            .or_else(|| runtime::env_var("BOUNTY_AWS_SECRET_ACCESS_KEY"))
            .or_else(|| runtime::env_var("AWS_SECRET_ACCESS_KEY"))?;
        let session_token = runtime::env_var("BOUNTY_SES_SESSION_TOKEN")
            .or_else(|| runtime::env_var("BOUNTY_AWS_SESSION_TOKEN"))
            .or_else(|| runtime::env_var("AWS_SESSION_TOKEN"))
            .map(Zeroizing::new);

        let region = runtime::env_var("BOUNTY_SES_REGION")
            .or_else(|| runtime::env_var("BOUNTY_AWS_REGION"))
            .or_else(|| runtime::env_var("AWS_REGION"))
            .filter(|s| {
                let t = s.trim();
                !t.is_empty()
                    && t.len() <= 32
                    && t.bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            })
            .unwrap_or_else(|| DEFAULT_SES_REGION.to_string());

        let from_address = runtime::env_var("BOUNTY_SES_FROM")
            .or_else(|| runtime::env_var("SES_FROM_NOREPLY"))
            .filter(|s| !s.trim().is_empty() && !s.contains('\r') && !s.contains('\n'))
            .unwrap_or_else(|| DEFAULT_SES_FROM.to_string());

        Some(Self {
            access_key_id,
            secret_access_key: Zeroizing::new(secret_access_key),
            session_token,
            region,
            from_address,
            to_addresses,
        })
    }
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("hmac key");
    mac.update(msg);
    let arr: [u8; 32] = mac.finalize().into_bytes().into();
    Zeroizing::new(arr)
}

fn is_high_or_critical(sev: Option<&str>) -> bool {
    matches!(
        sev.map(|s| s.trim().to_ascii_lowercase()).as_deref(),
        Some("critical" | "high")
    )
}

pub fn is_urgent_report(assessment: &AiAssessment) -> bool {
    is_high_or_critical(assessment.assessed_severity.as_deref())
        || is_high_or_critical(assessment.reported_severity.as_deref())
}

fn severity_rank(sev: Option<&str>) -> u8 {
    match sev.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("critical") => 5,
        Some("high") => 4,
        Some("medium") => 3,
        Some("low") => 2,
        Some("informational" | "info") => 1,
        _ => 0,
    }
}

fn format_severity_label(sev: Option<&str>) -> &'static str {
    match sev.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("critical") => "Critical",
        Some("high") => "High",
        Some("medium") => "Medium",
        Some("low") => "Low",
        Some("informational" | "info") => "Informational",
        Some("invalid_or_out_of_scope" | "out_of_scope" | "invalid") => "Out of scope",
        _ => "Unspecified",
    }
}

fn format_agreement_label(ag: Option<&str>) -> &'static str {
    match ag.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("agrees") => "Agrees",
        Some("downgrade") => "Downgrade",
        Some("upgrade") => "Upgrade",
        Some("out_of_scope") => "Out of scope",
        _ => "-",
    }
}

fn format_duplicate_label(dup: Option<&str>) -> &'static str {
    match dup.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("unique") => "Unique",
        Some("possible_duplicate") => "Possible duplicate",
        Some("likely_duplicate") => "Likely duplicate",
        Some("duplicate_with_new_impact") => "Duplicate with new impact",
        Some("pending_human_review") => "Pending human review",
        _ => "-",
    }
}

fn format_ai_status_label(st: &str) -> &'static str {
    match st.trim().to_ascii_lowercase().as_str() {
        "completed" => "Completed",
        "pending" => "Pending",
        _ => "Unavailable",
    }
}

fn format_network_label(rec: &BountyReportRecord) -> &'static str {
    if rec.chain_binding == 4134 || rec.phase == "post-mainnet" {
        "Mainnet (4134)"
    } else {
        "Maranaia (4314)"
    }
}

fn format_band(band: Option<[u64; 2]>) -> String {
    match band {
        Some([0, 0]) => "0 FORT".to_string(),
        Some([lo, hi]) if lo == hi => format!("{lo} FORT"),
        Some([lo, hi]) => format!("{lo} - {hi} FORT"),
        None => "-".to_string(),
    }
}

fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

fn sanitize_single_line(s: &str, max_len: usize) -> String {
    s.trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(max_len)
        .collect()
}

/// Builds the zero-leak SES v2 `/v2/email/outbound-emails` JSON payload.
///
/// Strictly omits report title, description, PoC, component, attachments, `ai_summary` prose,
/// `rationale` prose, `compacted_summary`, `duplicate_of_report_ids`, `duplicate_reasoning`,
/// `verification_checks`, researcher identity, payout address, and any AI vendor/model names.
pub fn build_new_report_ses_payload(
    cfg: &NotifyConfig,
    rec: &BountyReportRecord,
    assessment: &AiAssessment,
) -> Value {
    let urgent = is_urgent_report(assessment);
    let report_id = sanitize_single_line(&rec.report_id, 64);
    let platform_version = sanitize_single_line(
        rec.platform_version.as_deref().unwrap_or("unspecified"),
        32,
    );
    let network = format_network_label(rec);

    let reported_label = format_severity_label(assessment.reported_severity.as_deref());
    let assessed_label = if assessment.status == "completed" {
        format_severity_label(assessment.assessed_severity.as_deref())
    } else {
        "Pending"
    };
    let headline_sev = if severity_rank(assessment.assessed_severity.as_deref())
        >= severity_rank(assessment.reported_severity.as_deref())
    {
        if assessment.assessed_severity.is_some() {
            format_severity_label(assessment.assessed_severity.as_deref())
        } else {
            reported_label
        }
    } else {
        reported_label
    };

    let subject = if urgent {
        format!("[URGENT] New Fortitude Bounty report ({report_id}) - {headline_sev}")
    } else {
        format!("New Fortitude Bounty report ({report_id}) - {headline_sev}")
    };

    let ai_status = format_ai_status_label(&assessment.status);
    let agreement = format_agreement_label(assessment.agreement.as_deref());
    let confidence = assessment
        .confidence
        .map(|c| format!("{c}%"))
        .unwrap_or_else(|| "-".to_string());
    let duplicate = format_duplicate_label(assessment.duplicate_status.as_deref());
    let band = format_band(assessment.recommended_band_fort);
    let prompt_injection = if assessment.prompt_injection_suspected {
        "Suspected"
    } else {
        "None"
    };

    let urgent_text_banner = if urgent {
        "URGENT: High or critical severity flagged. Review immediately in the Admin Triage Portal.\n\n"
    } else {
        ""
    };

    let text_body = format!(
        "{urgent_text_banner}A new encrypted report has been submitted to Fortitude Bounty.\n\
         No report details or vulnerability summary are included in this email.\n\n\
         Report ID: {report_id}\n\
         Network: {network}\n\
         Platform Version: {platform_version}\n\
         Reported Severity: {reported_label}\n\n\
         AI Triage Metadata (advisory only):\n\
         - Status: {ai_status}\n\
         - Assessed Severity: {assessed_label}\n\
         - Agreement: {agreement}\n\
         - Confidence: {confidence}\n\
         - Duplicate Check: {duplicate}\n\
         - Recommended Band: {band}\n\
         - Prompt Injection Flag: {prompt_injection}\n\n\
         Sign in to review and decrypt in the Admin Portal:\n\
         {ADMIN_PORTAL_URL}\n"
    );

    let urgent_html_banner = if urgent {
        "<div style=\"margin:0 0 16px 0;padding:10px 14px;border-radius:8px;background:#fef2f2;border:1px solid #fecaca;color:#991b1b;font-weight:600;font-size:13px;\">URGENT: High or critical severity flagged. Review immediately in the Admin Portal.</div>"
    } else {
        ""
    };

    let html_body = format!(
        "<!doctype html><html><body style=\"font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;color:#111113;background:#ffffff;margin:0;padding:24px;\">\
         <div style=\"max-width:560px;margin:0 auto;border:1px solid #e5e5e0;border-radius:12px;padding:24px;\">\
         <h2 style=\"margin:0 0 12px 0;font-size:18px;\">New Fortitude Bounty Report</h2>\
         {urgent_html_banner}\
         <p style=\"margin:0 0 16px 0;font-size:13px;color:#52525b;\">A new encrypted vulnerability disclosure has been received. Report contents and text summaries are omitted from email.</p>\
         <table style=\"width:100%;border-collapse:collapse;font-size:13px;margin-bottom:16px;\">\
           <tr><td style=\"padding:6px 0;color:#71717a;\">Report ID</td><td style=\"padding:6px 0;font-family:monospace;text-align:right;\">{rid}</td></tr>\
           <tr><td style=\"padding:6px 0;color:#71717a;\">Network</td><td style=\"padding:6px 0;text-align:right;\">{net}</td></tr>\
           <tr><td style=\"padding:6px 0;color:#71717a;\">Platform Version</td><td style=\"padding:6px 0;font-family:monospace;text-align:right;\">{ver}</td></tr>\
           <tr><td style=\"padding:6px 0;color:#71717a;\">Reported Severity</td><td style=\"padding:6px 0;font-weight:600;text-align:right;\">{rep_sev}</td></tr>\
         </table>\
         <div style=\"font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:0.04em;color:#71717a;margin:16px 0 8px 0;\">AI Triage Metadata (Advisory Only)</div>\
         <table style=\"width:100%;border-collapse:collapse;font-size:13px;margin-bottom:20px;\">\
           <tr><td style=\"padding:5px 0;color:#71717a;\">Status</td><td style=\"padding:5px 0;text-align:right;\">{ai_st}</td></tr>\
           <tr><td style=\"padding:5px 0;color:#71717a;\">Assessed Severity</td><td style=\"padding:5px 0;font-weight:600;text-align:right;\">{ai_sev}</td></tr>\
           <tr><td style=\"padding:5px 0;color:#71717a;\">Agreement</td><td style=\"padding:5px 0;text-align:right;\">{ag}</td></tr>\
           <tr><td style=\"padding:5px 0;color:#71717a;\">Confidence</td><td style=\"padding:5px 0;text-align:right;\">{conf}</td></tr>\
           <tr><td style=\"padding:5px 0;color:#71717a;\">Duplicate Check</td><td style=\"padding:5px 0;text-align:right;\">{dup}</td></tr>\
           <tr><td style=\"padding:5px 0;color:#71717a;\">Recommended Band</td><td style=\"padding:5px 0;font-family:monospace;text-align:right;\">{bnd}</td></tr>\
           <tr><td style=\"padding:5px 0;color:#71717a;\">Prompt Injection Flag</td><td style=\"padding:5px 0;text-align:right;\">{pi}</td></tr>\
         </table>\
         <a href=\"{url}\" style=\"display:inline-block;background:#111113;color:#ffffff;text-decoration:none;font-size:13px;font-weight:600;padding:10px 16px;border-radius:8px;\">Open Admin Triage Portal</a>\
         </div></body></html>",
        rid = escape_html(&report_id),
        net = escape_html(network),
        ver = escape_html(&platform_version),
        rep_sev = escape_html(reported_label),
        ai_st = escape_html(ai_status),
        ai_sev = escape_html(assessed_label),
        ag = escape_html(agreement),
        conf = escape_html(&confidence),
        dup = escape_html(duplicate),
        bnd = escape_html(&band),
        pi = escape_html(prompt_injection),
        url = ADMIN_PORTAL_URL,
    );

    let mut simple = json!({
        "Subject": { "Data": subject, "Charset": "UTF-8" },
        "Body": {
            "Text": { "Data": text_body, "Charset": "UTF-8" },
            "Html": { "Data": html_body, "Charset": "UTF-8" },
        },
    });
    if urgent {
        simple["Headers"] = json!([
            { "Name": "X-Priority", "Value": "1 (Highest)" },
            { "Name": "Importance", "Value": "high" }
        ]);
    }

    json!({
        "FromEmailAddress": cfg.from_address,
        "Destination": {
            "ToAddresses": cfg.to_addresses,
        },
        "Content": {
            "Simple": simple,
        },
    })
}

#[derive(Debug, Clone)]
pub struct SignedSesRequest {
    pub url: String,
    pub host: String,
    pub canonical_request: String,
    pub authorization: String,
    pub headers: Vec<(String, String)>,
}

/// Pure-Rust AWS SigV4 signer for SES v2 `POST /v2/email/outbound-emails` (`service = "ses"`).
pub fn sign_ses_v2_request(
    cfg: &NotifyConfig,
    body_bytes: &[u8],
    now_ms: u64,
) -> SignedSesRequest {
    let host = format!("email.{}.amazonaws.com", cfg.region.trim());
    let canonical_uri = "/v2/email/outbound-emails";
    let url = format!("https://{host}{canonical_uri}");

    let (amz_date, date_stamp) = format_amz_date_ms(now_ms);
    let payload_sha256 = hex::encode(Sha256::digest(body_bytes));

    let mut canonical_headers = format!(
        "content-type:application/json\nhost:{host}\nx-amz-content-sha256:{payload_sha256}\nx-amz-date:{amz_date}\n"
    );
    let mut signed_headers =
        "content-type;host;x-amz-content-sha256;x-amz-date".to_string();
    if let Some(ref tok) = cfg.session_token {
        canonical_headers.push_str(&format!("x-amz-security-token:{}\n", tok.as_str()));
        signed_headers.push_str(";x-amz-security-token");
    }

    let canonical_request = format!(
        "POST\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{payload_sha256}"
    );
    let canonical_hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));
    let credential_scope = format!("{date_stamp}/{}/ses/aws4_request", cfg.region.trim());
    let string_to_sign =
        format!("AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{canonical_hash}");

    let k_secret = Zeroizing::new(format!("AWS4{}", cfg.secret_access_key.as_str()));
    let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date[..], cfg.region.trim().as_bytes());
    let k_service = hmac_sha256(&k_region[..], b"ses");
    let k_signing = hmac_sha256(&k_service[..], b"aws4_request");
    let signature = hex::encode(&hmac_sha256(&k_signing[..], string_to_sign.as_bytes())[..]);

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}",
        cfg.access_key_id.trim()
    );

    let mut headers = vec![
        ("content-type".to_string(), "application/json".to_string()),
        ("host".to_string(), host.clone()),
        ("x-amz-content-sha256".to_string(), payload_sha256),
        ("x-amz-date".to_string(), amz_date),
        ("authorization".to_string(), authorization.clone()),
    ];
    if let Some(ref tok) = cfg.session_token {
        headers.push(("x-amz-security-token".to_string(), tok.as_str().to_string()));
    }

    SignedSesRequest {
        url,
        host,
        canonical_request,
        authorization,
        headers,
    }
}

/// Sends a non-blocking, zero-leak notification email to `hello@grexie.com` (or `BOUNTY_NOTIFY_EMAIL`)
/// on a new report submission. Never blocks or fails report submission.
pub fn send_new_report_email_nonblocking(
    rec: &BountyReportRecord,
    assessment: &AiAssessment,
) -> Result<(), String> {
    let Some(cfg) = NotifyConfig::load_if_enabled() else {
        return Ok(());
    };
    let payload = build_new_report_ses_payload(&cfg, rec, assessment);
    let body_bytes = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;
    let signed = sign_ses_v2_request(&cfg, &body_bytes, runtime::now_ms());
    let hdr_refs: Vec<(&str, &str)> = signed
        .headers
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();

    let resp = runtime::http_request(
        "POST",
        &signed.url,
        &hdr_refs,
        Some(&body_bytes),
        SES_MAX_RESP_BYTES,
        Some(SES_TIMEOUT_MS),
    )?;
    if !(200..300).contains(&resp.status) {
        return Err(format!("SES notification HTTP {}", resp.status));
    }
    Ok(())
}
