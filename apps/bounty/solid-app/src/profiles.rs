//! Public Pseudonymous Researcher Profiles (`/r/<handle>`).
//!
//! Privacy invariants:
//! - Optional pseudonymous handle, bio, and links.
//! - Displays ONLY published findings where the researcher explicitly opted into attribution!
//! - Statistics (`attributed_findings_count`, `severity_counts`, `attributed_reward_fort_total`)
//!   are computed STRICTLY from attributed published findings ONLY.
//! - Anonymous findings NEVER appear, NEVER influence stats, and NEVER leak via timing,
//!   headers, ETags, or metadata.
//! - Changing handle installs a **30-day redirect** (`old -> new`) AND a **180-day hold**
//!   preventing any other account from claiming the old handle for 180 days.
//! - Hide/delete profile controls: hiding immediately returns 404 while preserving the hold;
//!   deleting removes the public page, enforces 180-day hold, and optionally anonymizes all
//!   prior credited disclosures back to `"anonymous researcher"`.

use crate::runtime;
use crate::storage_crypto::{delete_encrypted, get_encrypted_json, put_encrypted_json};
use crate::store::TABLE_PROFILES;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const HANDLE_REDIRECT_MS: u64 = 30 * 86_400 * 1000; // 30 days
pub const HANDLE_HOLD_MS: u64 = 180 * 86_400 * 1000; // 180 days

const SCHEMA_PROFILE: &str = "profile_v1";
const SCHEMA_HANDLE_MAP: &str = "handle_map_v1";
const SCHEMA_HANDLE_HOLD: &str = "handle_hold_v1";

const RESERVED_HANDLES: &[&str] = &[
    "admin",
    "administrator",
    "anonymous",
    "api",
    "auth",
    "bounty",
    "dashboard",
    "disclosures",
    "fort",
    "fortitude",
    "grexie",
    "healthz",
    "help",
    "honeypot",
    "login",
    "mcp",
    "oauth",
    "profile",
    "researcher",
    "root",
    "security",
    "settings",
    "submit",
    "support",
    "system",
    "treasury",
    "triage",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResearcherProfile {
    pub account_id: String,
    pub handle: Option<String>,
    pub bio: String,
    pub links: Vec<String>,
    pub visible: bool,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandleMapping {
    pub handle: String,
    pub account_id: String,
    pub active: bool,
    pub redirect_to: Option<String>,
    pub redirect_until_ms: Option<u64>,
    pub hold_until_ms: u64,
}

pub fn validate_handle(raw: &str) -> Result<String, String> {
    let h = raw.trim().to_ascii_lowercase();
    if h.len() < 3 || h.len() > 32 {
        return Err("handle must be 3..=32 characters".into());
    }
    if !h
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return Err("handle may contain only lowercase letters, digits, '-' and '_'".into());
    }
    if h.starts_with('-') || h.ends_with('-') || h.starts_with('_') || h.ends_with('_') {
        return Err("handle cannot start or end with '-' or '_'".into());
    }
    if RESERVED_HANDLES.contains(&h.as_str()) {
        return Err(format!("handle `{h}` is reserved"));
    }
    Ok(h)
}

fn validate_links(raw: &[String]) -> Result<Vec<String>, String> {
    if raw.len() > 5 {
        return Err("at most 5 profile links allowed".into());
    }
    let mut out = Vec::with_capacity(raw.len());
    for link in raw {
        let t = link.trim();
        if t.is_empty() {
            continue;
        }
        if t.len() > 256 || !t.starts_with("https://") || t.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err("profile links must be valid https:// URLs (<= 256 chars)".into());
        }
        out.push(t.to_string());
    }
    Ok(out)
}

pub fn load_profile(account_id: &str) -> Result<Option<ResearcherProfile>, String> {
    let Some(val) = get_encrypted_json(
        TABLE_PROFILES,
        &format!("PROF#{account_id}"),
        None,
        SCHEMA_PROFILE,
    )?
    else {
        return Ok(None);
    };
    let p: ResearcherProfile =
        serde_json::from_value(val).map_err(|e| format!("corrupt profile: {e}"))?;
    Ok(Some(p))
}

fn save_profile(profile: &ResearcherProfile) -> Result<(), String> {
    put_encrypted_json(
        TABLE_PROFILES,
        &format!("PROF#{}", profile.account_id),
        None,
        SCHEMA_PROFILE,
        &serde_json::to_value(profile).map_err(|e| e.to_string())?,
    )
}

fn load_handle_map(handle: &str) -> Result<Option<HandleMapping>, String> {
    let Some(val) = get_encrypted_json(
        TABLE_PROFILES,
        &format!("HANDLE#{handle}"),
        None,
        SCHEMA_HANDLE_MAP,
    )?
    else {
        return Ok(None);
    };
    let m: HandleMapping =
        serde_json::from_value(val).map_err(|e| format!("corrupt handle map: {e}"))?;
    Ok(Some(m))
}

fn save_handle_map(m: &HandleMapping) -> Result<(), String> {
    put_encrypted_json(
        TABLE_PROFILES,
        &format!("HANDLE#{}", m.handle),
        None,
        SCHEMA_HANDLE_MAP,
        &serde_json::to_value(m).map_err(|e| e.to_string())?,
    )
}

/// Updates a researcher's optional pseudonymous profile.
/// Enforces 30-day redirect + 180-day hold when changing handles!
pub fn update_profile(
    account_id: &str,
    new_handle_opt: Option<&str>,
    bio_opt: Option<&str>,
    links_opt: Option<&[String]>,
    visible_opt: Option<bool>,
) -> Result<ResearcherProfile, String> {
    let now = runtime::now_ms();
    let mut prof = load_profile(account_id)?.unwrap_or(ResearcherProfile {
        account_id: account_id.to_string(),
        handle: None,
        bio: String::new(),
        links: Vec::new(),
        visible: true,
        updated_at_ms: now,
    });

    if let Some(raw_handle) = new_handle_opt {
        let next_handle = validate_handle(raw_handle)?;
        if prof.handle.as_deref() != Some(next_handle.as_str()) {
            // Check availability / 180-day hold
            if let Some(existing) = load_handle_map(&next_handle)? {
                let held_for_other = existing.account_id != account_id
                    && (existing.active || now < existing.hold_until_ms);
                if held_for_other {
                    return Err(format!(
                        "handle `{next_handle}` is currently unavailable (active or within 180-day hold)"
                    ));
                }
            }
            // Place previous handle into 30-day redirect + 180-day hold
            if let Some(old_handle) = prof.handle.clone() {
                save_handle_map(&HandleMapping {
                    handle: old_handle.clone(),
                    account_id: account_id.to_string(),
                    active: false,
                    redirect_to: Some(next_handle.clone()),
                    redirect_until_ms: Some(now.saturating_add(HANDLE_REDIRECT_MS)),
                    hold_until_ms: now.saturating_add(HANDLE_HOLD_MS),
                })?;
                let _ = put_encrypted_json(
                    TABLE_PROFILES,
                    &format!("HOLD#{old_handle}"),
                    None,
                    SCHEMA_HANDLE_HOLD,
                    &json!({
                        "handle": old_handle,
                        "previous_account_id": account_id,
                        "redirect_to": next_handle,
                        "redirect_until_ms": now.saturating_add(HANDLE_REDIRECT_MS),
                        "hold_until_ms": now.saturating_add(HANDLE_HOLD_MS),
                    }),
                );
            }
            // Claim new handle
            save_handle_map(&HandleMapping {
                handle: next_handle.clone(),
                account_id: account_id.to_string(),
                active: true,
                redirect_to: None,
                redirect_until_ms: None,
                hold_until_ms: now.saturating_add(HANDLE_HOLD_MS),
            })?;
            prof.handle = Some(next_handle);
        }
    }

    if let Some(bio) = bio_opt {
        let clean: String = bio
            .trim()
            .chars()
            .filter(|c| !c.is_control() || *c == '\n')
            .take(500)
            .collect();
        prof.bio = clean;
    }
    if let Some(links) = links_opt {
        prof.links = validate_links(links)?;
    }
    if let Some(vis) = visible_opt {
        prof.visible = vis;
    }
    prof.updated_at_ms = now;
    save_profile(&prof)?;
    Ok(prof)
}

/// Deletes the public profile page, holds the old handle for 180 days (with no redirect),
/// and optionally anonymizes all prior published credited disclosures to `"anonymous researcher"`.
pub fn delete_profile(account_id: &str, anonymize_prior_credits: bool) -> Result<Value, String> {
    let now = runtime::now_ms();
    let old_handle = if let Some(prof) = load_profile(account_id)? {
        if let Some(ref h) = prof.handle {
            save_handle_map(&HandleMapping {
                handle: h.clone(),
                account_id: account_id.to_string(),
                active: false,
                redirect_to: None,
                redirect_until_ms: None,
                hold_until_ms: now.saturating_add(HANDLE_HOLD_MS),
            })?;
        }
        let _ = delete_encrypted(TABLE_PROFILES, &format!("PROF#{account_id}"), None);
        prof.handle
    } else {
        None
    };

    let anonymized_count = if anonymize_prior_credits {
        crate::bounty::anonymize_published_credits_for_account(account_id)?
    } else {
        0
    };

    Ok(json!({
        "ok": true,
        "deleted_handle": old_handle,
        "hold_days": 180,
        "anonymized_prior_disclosures": anonymized_count,
    }))
}

#[derive(Debug, Clone)]
pub enum PublicProfileLookup {
    Found(Value),
    Redirect { to_handle: String, until_ms: u64 },
    NotFound,
}

/// Public lookup for `/r/<handle>`.
/// Guarantees STRICT isolation: ONLY published findings where `attribution_opt_in == true` appear,
/// and stats reflect attributed findings ONLY (anonymous findings NEVER appear or leak!).
pub fn lookup_public_profile(raw_handle: &str) -> Result<PublicProfileLookup, String> {
    let handle = raw_handle.trim().to_ascii_lowercase();
    let now = runtime::now_ms();
    let Some(map) = load_handle_map(&handle)? else {
        return Ok(PublicProfileLookup::NotFound);
    };
    if !map.active {
        if let (Some(target), Some(until)) = (map.redirect_to, map.redirect_until_ms) {
            if now < until {
                return Ok(PublicProfileLookup::Redirect {
                    to_handle: target,
                    until_ms: until,
                });
            }
        }
        return Ok(PublicProfileLookup::NotFound);
    }

    let Some(prof) = load_profile(&map.account_id)? else {
        return Ok(PublicProfileLookup::NotFound);
    };
    if !prof.visible || prof.handle.as_deref() != Some(handle.as_str()) {
        return Ok(PublicProfileLookup::NotFound);
    }

    // Load STRICTLY published, explicitly attributed disclosures AND attributed contributor tips ONLY
    let attributed = crate::bounty::list_attributed_published_disclosures_for_account(&map.account_id)?;
    let attributed_tips = crate::bounty::list_attributed_tips_for_profile(&map.account_id, &handle)?;
    let mut crit = 0u64;
    let mut high = 0u64;
    let mut med = 0u64;
    let mut low = 0u64;
    let mut info = 0u64;
    let mut total_reward_fort = 0u64;
    let mut total_tips_fort = 0u64;

    for d in &attributed {
        match d.get("severity").and_then(Value::as_str).unwrap_or("") {
            "critical" => crit += 1,
            "high" => high += 1,
            "medium" => med += 1,
            "low" => low += 1,
            "info" => info += 1,
            _ => {}
        }
        total_reward_fort = total_reward_fort
            .saturating_add(d.get("reward_fort").and_then(Value::as_u64).unwrap_or(0));
    }
    for t in &attributed_tips {
        total_tips_fort = total_tips_fort
            .saturating_add(t.get("amount_fort").and_then(Value::as_u64).unwrap_or(0));
    }

    Ok(PublicProfileLookup::Found(json!({
        "handle": handle,
        "bio": prof.bio,
        "links": prof.links,
        "stats": {
            "attributed_findings": attributed.len(),
            "attributed_tips": attributed_tips.len(),
            "total_attributed_reward_fort": total_reward_fort,
            "total_attributed_tips_fort": total_tips_fort,
            "by_severity": {
                "critical": crit,
                "high": high,
                "medium": med,
                "low": low,
                "info": info,
            }
        },
        "disclosures": attributed,
        "tips": attributed_tips,
    })))
}
