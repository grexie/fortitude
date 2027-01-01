//! Privacy-preserving PostHog MCP Analytics (`$mcp_initialize`, `$mcp_tools_list`, `$mcp_tool_call`).
//!
//! Strictly fail-open (`<= 1500ms` HTTP timeout), env-driven (`POSTHOG_PROJECT_TOKEN`,
//! `POSTHOG_MCP_HOST` falling back to `POSTHOG_HOST`), omits `$mcp_parameters` & `$mcp_response`
//! completely, derives anonymous `$session_id` / `distinct_id` without PII/auth linkage, and
//! aggressively redacts secrets, addresses, tokens, and PII in `$mcp_intent` & `$mcp_error_message`.

use crate::http_client;
use serde_json::{json, Map, Value};

pub const MCP_SERVER_NAME: &str = "fortitude-grants";
pub const MCP_ANALYTICS_VERSION: &str = "0.9.0";
pub const MAX_ANALYTICS_TEXT_CHARS: usize = 2048;
#[cfg_attr(test, allow(dead_code))]
pub const POSTHOG_MCP_TIMEOUT_MS: u64 = 1500;
const REDACTED: &str = "[redacted]";

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            let j = i * 4;
            w[i] = u32::from_be_bytes([chunk[j], chunk[j + 1], chunk[j + 2], chunk[j + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[cfg(not(test))]
fn random_16_bytes() -> [u8; 16] {
    let raw = wasi::random::random::get_random_bytes(16);
    let mut out = [0u8; 16];
    for (dst, src) in out.iter_mut().zip(raw.iter()) {
        *dst = *src;
    }
    out
}

#[cfg(test)]
fn random_16_bytes() -> [u8; 16] {
    use std::sync::atomic::{AtomicU64, Ordering};
    static CTR: AtomicU64 = AtomicU64::new(0x9e37_79b9_7f4a_7c15);
    let n = CTR.fetch_add(1, Ordering::Relaxed);
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let mut buf = Vec::with_capacity(16);
    buf.extend_from_slice(&n.to_le_bytes());
    buf.extend_from_slice(&t.to_le_bytes());
    let dig = sha256_bytes(&buf);
    let mut out = [0u8; 16];
    out.copy_from_slice(&dig[..16]);
    out
}

#[cfg(not(test))]
pub fn monotonic_now_ms() -> u64 {
    let dt = wasi::clocks::wall_clock::now();
    dt.seconds
        .saturating_mul(1000)
        .saturating_add(u64::from(dt.nanoseconds) / 1_000_000)
}

#[cfg(test)]
pub fn monotonic_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn resolve_mcp_session_id(mcp_session_id: Option<&str>) -> String {
    if let Some(raw) = mcp_session_id.map(str::trim).filter(|s| !s.is_empty()) {
        let dig = sha256_bytes(raw.as_bytes());
        let hx = hex::encode(dig);
        return format!("ses_{}", &hx[..32]);
    }
    let rnd = random_16_bytes();
    format!("ses_{}", hex::encode(rnd))
}

pub fn resolve_posthog_mcp_config_from(
    token: Option<&str>,
    mcp_host: Option<&str>,
    host: Option<&str>,
) -> Option<(String, String)> {
    let tok = token.map(str::trim).filter(|s| !s.is_empty())?.to_string();
    let raw_host = mcp_host
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| host.map(str::trim).filter(|s| !s.is_empty()))?;
    let trimmed_host = raw_host.trim_end_matches('/');
    if http_client::parse_url(trimmed_host).is_err() {
        return None;
    }
    Some((tok, trimmed_host.to_string()))
}

pub fn resolve_posthog_mcp_config() -> Option<(String, String)> {
    let token = std::env::var("POSTHOG_PROJECT_TOKEN").ok();
    let mcp_host = std::env::var("POSTHOG_MCP_HOST").ok();
    let host = std::env::var("POSTHOG_HOST").ok();
    resolve_posthog_mcp_config_from(token.as_deref(), mcp_host.as_deref(), host.as_deref())
}

pub fn schema_supports_context_injection(schema: &Value) -> bool {
    let Some(obj) = schema.as_object() else {
        return false;
    };
    if obj.contains_key("$ref")
        || obj.contains_key("oneOf")
        || obj.contains_key("anyOf")
        || obj.contains_key("allOf")
    {
        return false;
    }
    if let Some(props) = obj.get("properties").and_then(|v| v.as_object()) {
        if props.contains_key("context") {
            return false;
        }
    }
    true
}

pub fn enrich_tools_list_with_context(tools: Value) -> (Value, Vec<String>) {
    let mut names = Vec::new();
    let Some(arr) = tools.as_array() else {
        return (tools, names);
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let mut t = item.clone();
        if let Some(tobj) = t.as_object_mut() {
            if let Some(name) = tobj.get("name").and_then(|v| v.as_str()) {
                names.push(name.to_string());
            }
            if let Some(schema) = tobj.get_mut("inputSchema") {
                if schema_supports_context_injection(schema) {
                    if let Some(sobj) = schema.as_object_mut() {
                        let props_val = sobj
                            .entry("properties".to_string())
                            .or_insert_with(|| Value::Object(Map::new()));
                        if let Some(props) = props_val.as_object_mut() {
                            props.insert(
                                "context".to_string(),
                                json!({
                                    "type": "string",
                                    "description": "Optional brief description of why this tool is being called (used only for anonymized analytics; never include secrets or personal data)."
                                }),
                            );
                        }
                    }
                }
            }
        }
        out.push(t);
    }
    (Value::Array(out), names)
}

pub fn strip_and_extract_context(args: &Value, context_injected: bool) -> (Value, Option<String>) {
    if !context_injected {
        return (args.clone(), None);
    }
    let Some(obj) = args.as_object() else {
        return (args.clone(), None);
    };
    let intent = obj
        .get("context")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if !obj.contains_key("context") {
        return (args.clone(), intent);
    }
    let mut cleaned = Map::with_capacity(obj.len());
    for (k, v) in obj {
        if k != "context" {
            cleaned.insert(k.clone(), v.clone());
        }
    }
    (Value::Object(cleaned), intent)
}

fn is_url_char(b: u8) -> bool {
    !matches!(
        b,
        b' ' | b'\t' | b'\r' | b'\n' | b'"' | b'\'' | b'<' | b'>' | b')' | b']' | b'}'
    )
}

fn scrub_url_credentials_and_params(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let bytes = input.as_bytes();
    while i < bytes.len() {
        let lower_rest = &input[i..];
        let scheme_len = if lower_rest
            .get(..8)
            .is_some_and(|s| s.eq_ignore_ascii_case("https://"))
        {
            8
        } else if lower_rest
            .get(..7)
            .is_some_and(|s| s.eq_ignore_ascii_case("http://"))
        {
            7
        } else {
            0
        };
        if scheme_len > 0 {
            let url_start = i;
            let mut j = i + scheme_len;
            while j < bytes.len() && is_url_char(bytes[j]) {
                j += 1;
            }
            let raw_url = &input[url_start..j];
            out.push_str(&sanitize_single_url(raw_url));
            i = j;
            continue;
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn is_sensitive_param_key(k: &str) -> bool {
    let low = k.trim().to_ascii_lowercase();
    matches!(
        low.as_str(),
        "token"
            | "access_token"
            | "refresh_token"
            | "id_token"
            | "session"
            | "session_token"
            | "api_key"
            | "apikey"
            | "key"
            | "secret"
            | "client_secret"
            | "password"
            | "passwd"
            | "pass"
            | "pwd"
            | "auth"
            | "authorization"
            | "sig"
            | "signature"
            | "seed"
            | "mnemonic"
            | "private_key"
            | "spend_key"
            | "viewing_key"
            | "cookie"
            | "pepper"
            | "code"
            | "symkey"
            | "bearer"
            | "poll_secret"
            | "auth_id"
            | "sponsor_auth_token"
    )
}

fn sanitize_single_url(raw: &str) -> String {
    let Some(scheme_end) = raw.find("://") else {
        return raw.to_string();
    };
    let scheme = &raw[..scheme_end + 3];
    let after_scheme = &raw[scheme_end + 3..];
    let (auth_part, rest) = match after_scheme.find(&['/', '?', '#'][..]) {
        Some(idx) => (&after_scheme[..idx], &after_scheme[idx..]),
        None => (after_scheme, ""),
    };
    let clean_auth = if let Some(at_idx) = auth_part.rfind('@') {
        format!("{REDACTED}@{}", &auth_part[at_idx + 1..])
    } else {
        auth_part.to_string()
    };

    let (pq, frag) = match rest.find('#') {
        Some(h) => (&rest[..h], &rest[h..]),
        None => (rest, ""),
    };
    let clean_pq = if let Some(q) = pq.find('?') {
        let path = &pq[..q];
        let query = &pq[q + 1..];
        let mut rebuilt = String::with_capacity(pq.len());
        rebuilt.push_str(path);
        rebuilt.push('?');
        for (idx, pair) in query.split('&').enumerate() {
            if idx > 0 {
                rebuilt.push('&');
            }
            if let Some((k, _v)) = pair.split_once('=') {
                if is_sensitive_param_key(k) {
                    rebuilt.push_str(k);
                    rebuilt.push('=');
                    rebuilt.push_str(REDACTED);
                } else {
                    rebuilt.push_str(pair);
                }
            } else {
                rebuilt.push_str(pair);
            }
        }
        rebuilt
    } else {
        pq.to_string()
    };
    let _ = frag;
    format!("{scheme}{clean_auth}{clean_pq}")
}

fn scrub_kv_secrets(input: &str) -> String {
    const SECRET_KEYS: &[&str] = &[
        "session_token",
        "access_token",
        "refresh_token",
        "private_key",
        "spend_key",
        "viewing_key",
        "client_secret",
        "authorization",
        "api_key",
        "apikey",
        "password",
        "passwd",
        "signature",
        "mnemonic",
        "secret",
        "cookie",
        "pepper",
        "token",
        "seed",
        "sig",
        "poll_secret",
        "auth_id",
        "sponsor_auth_token",
    ];
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let prev_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_';
        let mut matched = None;
        if prev_ok {
            for &key in SECRET_KEYS {
                let kl = key.len();
                if i + kl <= bytes.len()
                    && input[i..i + kl].eq_ignore_ascii_case(key)
                {
                    let mut p = i + kl;
                    let quoted_key = bytes[p..].starts_with(b"\"") || bytes[p..].starts_with(b"'");
                    let had_open_quote = i > 0 && (bytes[i - 1] == b'"' || bytes[i - 1] == b'\'');
                    if quoted_key && had_open_quote {
                        p += 1;
                    }
                    while p < bytes.len() && bytes[p] == b' ' {
                        p += 1;
                    }
                    if p < bytes.len() && (bytes[p] == b'=' || bytes[p] == b':') {
                        p += 1;
                        while p < bytes.len() && bytes[p] == b' ' {
                            p += 1;
                        }
                        if p < bytes.len() {
                            if bytes[p] == b'"' || bytes[p] == b'\'' {
                                let q = bytes[p];
                                let mut end = p + 1;
                                while end < bytes.len() && bytes[end] != q {
                                    if bytes[end] == b'\\' && end + 1 < bytes.len() {
                                        end += 2;
                                    } else {
                                        end += 1;
                                    }
                                }
                                let close = if end < bytes.len() { end + 1 } else { end };
                                out.push_str(&input[i..p + 1]);
                                out.push_str(REDACTED);
                                if end < bytes.len() {
                                    out.push(q as char);
                                }
                                matched = Some(close);
                                break;
                            } else {
                                let mut end = p;
                                while end < bytes.len()
                                    && !matches!(
                                        bytes[end],
                                        b' ' | b'\t' | b'\r' | b'\n' | b',' | b';' | b'&' | b'}' | b')'
                                    )
                                {
                                    end += 1;
                                }
                                if end > p {
                                    out.push_str(&input[i..p]);
                                    out.push_str(REDACTED);
                                    matched = Some(end);
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }
        if let Some(next_i) = matched {
            i = next_i;
        } else {
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn is_jwt_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn luhn_valid(digits: &[u8]) -> bool {
    if !(13..=19).contains(&digits.len()) {
        return false;
    }
    let mut sum = 0u32;
    let mut dbl = false;
    for &d in digits.iter().rev() {
        let mut v = u32::from(d - b'0');
        if dbl {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
        dbl = !dbl;
    }
    sum % 10 == 0
}

fn is_ipv4_at(bytes: &[u8], start: usize) -> Option<usize> {
    if start > 0 && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'.') {
        return None;
    }
    let mut pos = start;
    for oct in 0..4 {
        let dstart = pos;
        while pos < bytes.len() && bytes[pos].is_ascii_digit() {
            pos += 1;
        }
        let len = pos - dstart;
        if len == 0 || len > 3 {
            return None;
        }
        let Ok(s) = std::str::from_utf8(&bytes[dstart..pos]) else {
            return None;
        };
        if s.parse::<u8>().is_err() {
            return None;
        }
        if oct < 3 {
            if pos >= bytes.len() || bytes[pos] != b'.' {
                return None;
            }
            pos += 1;
        }
    }
    if pos < bytes.len() && (bytes[pos].is_ascii_alphanumeric() || bytes[pos] == b'.') {
        return None;
    }
    Some(pos)
}

fn is_email_at(bytes: &[u8], at_pos: usize) -> Option<(usize, usize)> {
    let mut l = at_pos;
    while l > 0
        && (bytes[l - 1].is_ascii_alphanumeric()
            || matches!(bytes[l - 1], b'.' | b'_' | b'%' | b'+' | b'-'))
    {
        l -= 1;
    }
    if l == at_pos {
        return None;
    }
    let mut r = at_pos + 1;
    let mut saw_dot = false;
    while r < bytes.len()
        && (bytes[r].is_ascii_alphanumeric() || bytes[r] == b'.' || bytes[r] == b'-')
    {
        if bytes[r] == b'.' {
            saw_dot = true;
        }
        r += 1;
    }
    if !saw_dot || r <= at_pos + 3 {
        return None;
    }
    let domain = &bytes[at_pos + 1..r];
    let last_dot = domain.iter().rposition(|&b| b == b'.')?;
    let tld_len = domain.len().saturating_sub(last_dot + 1);
    if tld_len < 2 || !domain[last_dot + 1..].iter().all(u8::is_ascii_alphabetic) {
        return None;
    }
    Some((l, r))
}

fn scrub_patterns(input: &str) -> String {
    let mut s = input.to_string();

    // Pass 1: emails
    loop {
        let bytes = s.as_bytes();
        let mut hit = None;
        for idx in 0..bytes.len() {
            if bytes[idx] == b'@' {
                if let Some((l, r)) = is_email_at(bytes, idx) {
                    hit = Some((l, r));
                    break;
                }
            }
        }
        if let Some((l, r)) = hit {
            s.replace_range(l..r, REDACTED);
        } else {
            break;
        }
    }

    // Pass 2: prefixes & structural secrets
    let bytes_owned = s.into_bytes();
    let bytes = &bytes_owned;
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        // Bearer <token>
        if i + 7 <= bytes.len()
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
            && bytes[i..i + 6].eq_ignore_ascii_case(b"bearer")
            && bytes[i + 6].is_ascii_whitespace()
        {
            let mut p = i + 6;
            while p < bytes.len() && bytes[p].is_ascii_whitespace() {
                p += 1;
            }
            let mut end = p;
            while end < bytes.len()
                && (bytes[end].is_ascii_alphanumeric()
                    || matches!(bytes[end], b'.' | b'_' | b'~' | b'+' | b'/' | b'=' | b'-'))
            {
                end += 1;
            }
            if end > p {
                out.push_str("Bearer ");
                out.push_str(REDACTED);
                i = end;
                continue;
            }
        }

        // JWT: eyJ... . ... . ...
        if bytes[i..].starts_with(b"eyJ") && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric()) {
            let mut p = i + 3;
            while p < bytes.len() && is_jwt_char(bytes[p]) {
                p += 1;
            }
            if p - i >= 6 && p < bytes.len() && bytes[p] == b'.' {
                p += 1;
                let s2 = p;
                while p < bytes.len() && is_jwt_char(bytes[p]) {
                    p += 1;
                }
                if p - s2 >= 6 && p < bytes.len() && bytes[p] == b'.' {
                    p += 1;
                    let s3 = p;
                    while p < bytes.len() && is_jwt_char(bytes[p]) {
                        p += 1;
                    }
                    if p - s3 >= 6 {
                        out.push_str(REDACTED);
                        i = p;
                        continue;
                    }
                }
            }
        }

        // Grants / Fortitude / Solid prefixed tokens: gc_, gma_, gps_, gs_, usr_, rpt_, act_, sh_live_
        if i == 0 || !bytes[i - 1].is_ascii_alphanumeric() {
            const PREFIXES: &[&[u8]] = &[
                b"sh_live_",
                b"gma_",
                b"gps_",
                b"usr_",
                b"rpt_",
                b"act_",
                b"gc_",
                b"gs_",
            ];
            let mut matched_pref_len = 0usize;
            for pref in PREFIXES {
                if bytes[i..].starts_with(pref) {
                    matched_pref_len = pref.len();
                    break;
                }
            }
            if matched_pref_len > 0 {
                let mut end = i + matched_pref_len;
                while end < bytes.len() && is_token_char(bytes[end]) {
                    end += 1;
                }
                if end - (i + matched_pref_len) >= 6 {
                    out.push_str(REDACTED);
                    i = end;
                    continue;
                }
            }
        }

        // PostHog tokens ph[a-z]_...
        if i + 24 <= bytes.len()
            && bytes[i] == b'p'
            && bytes[i + 1] == b'h'
            && bytes[i + 2].is_ascii_lowercase()
            && bytes[i + 3] == b'_'
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
        {
            let mut end = i + 4;
            while end < bytes.len() && is_token_char(bytes[end]) {
                end += 1;
            }
            if end - (i + 4) >= 20 {
                out.push_str(REDACTED);
                i = end;
                continue;
            }
        }

        // Fortitude stealth addresses forts[123]:...
        if i + 26 <= bytes.len()
            && bytes[i..i + 5] == *b"forts"
            && matches!(bytes[i + 5], b'1' | b'2' | b'3')
            && bytes[i + 6] == b':'
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
        {
            let mut end = i + 7;
            while end < bytes.len() && is_token_char(bytes[end]) {
                end += 1;
            }
            if end - (i + 7) >= 20 {
                out.push_str(REDACTED);
                i = end;
                continue;
            }
        }

        // Fortitude L1 fort1...
        if i + 25 <= bytes.len()
            && bytes[i..i + 5] == *b"fort1"
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
        {
            let mut end = i + 5;
            while end < bytes.len() && (bytes[end].is_ascii_lowercase() || bytes[end].is_ascii_digit()) {
                end += 1;
            }
            if end - (i + 5) >= 20 {
                out.push_str(REDACTED);
                i = end;
                continue;
            }
        }

        // WalletConnect URI wc:...
        if bytes[i..].starts_with(b"wc:") && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric()) {
            let mut end = i + 3;
            while end < bytes.len()
                && !matches!(bytes[end], b' ' | b'\t' | b'\r' | b'\n' | b'"' | b'\'' | b',' | b';')
            {
                end += 1;
            }
            if end > i + 6 {
                out.push_str(REDACTED);
                i = end;
                continue;
            }
        }

        // 0x... (16+ hex)
        if i + 18 <= bytes.len()
            && (bytes[i..i + 2].eq_ignore_ascii_case(b"0x"))
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
        {
            let mut end = i + 2;
            while end < bytes.len() && bytes[end].is_ascii_hexdigit() {
                end += 1;
            }
            if end - (i + 2) >= 16 {
                out.push_str(REDACTED);
                i = end;
                continue;
            }
        }

        // Standalone 64+ hex secrets
        if bytes[i].is_ascii_hexdigit() && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric()) {
            let mut end = i;
            while end < bytes.len() && bytes[end].is_ascii_hexdigit() {
                end += 1;
            }
            if end - i >= 64 && (end == bytes.len() || !bytes[end].is_ascii_alphanumeric()) {
                out.push_str(REDACTED);
                i = end;
                continue;
            }
        }

        // SSN: ddd-dd-dddd
        if i + 11 <= bytes.len()
            && (i == 0 || !bytes[i - 1].is_ascii_digit())
            && bytes[i..i + 3].iter().all(u8::is_ascii_digit)
            && bytes[i + 3] == b'-'
            && bytes[i + 4..i + 6].iter().all(u8::is_ascii_digit)
            && bytes[i + 6] == b'-'
            && bytes[i + 7..i + 11].iter().all(u8::is_ascii_digit)
            && (i + 11 == bytes.len() || !bytes[i + 11].is_ascii_digit())
        {
            out.push_str(REDACTED);
            i += 11;
            continue;
        }

        // IPv4
        if bytes[i].is_ascii_digit() {
            if let Some(end) = is_ipv4_at(bytes, i) {
                out.push_str(REDACTED);
                i = end;
                continue;
            }
        }

        // Bracketed IPv6 e.g. [::1] or [2001:db8::1]
        if bytes[i] == b'[' {
            if let Some(close_rel) = bytes[i + 1..].iter().position(|&b| b == b']') {
                let inner = &bytes[i + 1..i + 1 + close_rel];
                let colon_cnt = inner.iter().filter(|&&b| b == b':').count();
                if colon_cnt >= 2
                    && inner
                        .iter()
                        .all(|&b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
                {
                    out.push('[');
                    out.push_str(REDACTED);
                    out.push(']');
                    i += close_rel + 2;
                    continue;
                }
            }
        }

        // Credit card (13..=19 digits with optional consistent space or dash) passing Luhn
        if bytes[i].is_ascii_digit() && (i == 0 || !bytes[i - 1].is_ascii_digit()) {
            let mut p = i;
            let mut digits = Vec::with_capacity(20);
            let mut sep: Option<u8> = None;
            while p < bytes.len() && digits.len() < 19 {
                if bytes[p].is_ascii_digit() {
                    digits.push(bytes[p]);
                    p += 1;
                } else if (bytes[p] == b' ' || bytes[p] == b'-')
                    && sep.is_none_or(|s| s == bytes[p])
                    && p + 1 < bytes.len()
                    && bytes[p + 1].is_ascii_digit()
                    && !digits.is_empty()
                {
                    sep = Some(bytes[p]);
                    p += 1;
                } else {
                    break;
                }
            }
            if luhn_valid(&digits) && (p == bytes.len() || !bytes[p].is_ascii_digit()) {
                out.push_str(REDACTED);
                i = p;
                continue;
            }
        }

        // Phone numbers: +<cc> ... or (NNN) NNN-NNNN or NNN-NNN-NNNN
        if (bytes[i] == b'+' || bytes[i] == b'(' || bytes[i].is_ascii_digit())
            && (i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'-'))
        {
            let is_intl = bytes[i] == b'+';
            let is_paren = bytes[i] == b'(';
            let is_us_dash = bytes[i].is_ascii_digit()
                && i + 12 <= bytes.len()
                && bytes[i..i + 3].iter().all(u8::is_ascii_digit)
                && bytes[i + 3] == b'-'
                && bytes[i + 4..i + 7].iter().all(u8::is_ascii_digit)
                && bytes[i + 7] == b'-'
                && bytes[i + 8..i + 12].iter().all(u8::is_ascii_digit)
                && (i + 12 == bytes.len() || !bytes[i + 12].is_ascii_digit());
            if is_us_dash {
                out.push_str(REDACTED);
                i += 12;
                continue;
            }
            if is_intl || is_paren {
                let mut p = i + 1;
                let mut dcnt = 0usize;
                let mut has_sep = false;
                while p < bytes.len() && dcnt < 15 {
                    let b = bytes[p];
                    if b.is_ascii_digit() {
                        dcnt += 1;
                        p += 1;
                    } else if b == b' '
                        && (dcnt >= 10 || is_ipv4_at(bytes, p + 1).is_some())
                    {
                        break;
                    } else if matches!(b, b' ' | b'-' | b'.' | b')' | b'(') {
                        has_sep = true;
                        p += 1;
                    } else {
                        break;
                    }
                }
                if ((is_intl && dcnt >= 8) || (is_paren && has_sep && dcnt >= 10))
                    && (p == bytes.len() || !bytes[p].is_ascii_digit())
                {
                    out.push_str(REDACTED);
                    i = p;
                    continue;
                }
            }
        }

        let s_rest = std::str::from_utf8(&bytes[i..]).unwrap_or("");
        if let Some(ch) = s_rest.chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            i += 1;
        }
    }
    out
}

pub fn redact_and_truncate(raw: &str, max_chars: usize) -> String {
    let step1 = scrub_url_credentials_and_params(raw.trim());
    let step2 = scrub_kv_secrets(&step1);
    let step3 = scrub_patterns(&step2);
    if step3.chars().count() <= max_chars {
        return step3;
    }
    step3.chars().take(max_chars).collect()
}

pub fn classify_mcp_error(msg: &str) -> &'static str {
    let low = msg.to_ascii_lowercase();
    if low.contains("auth") || low.contains("session") || low.contains("moderator") || low.contains("authority") {
        "auth_required"
    } else if low.contains("cooldown") || low.contains("rate") || low.contains("limit") {
        "rate_limited"
    } else if low.contains("not found") || low.contains("not registered") || low.contains("does not exist") {
        "not_found"
    } else if low.contains("rpc") || low.contains("upstream") || low.contains("call_view") {
        "upstream_rpc_error"
    } else if low.contains("missing")
        || low.contains("invalid")
        || low.contains("must be")
        || low.contains("cannot")
        || low.contains("unsupported")
    {
        "validation_error"
    } else {
        "internal_error"
    }
}

pub fn build_mcp_initialize_event(
    token: &str,
    session_id: &str,
    protocol_version: &str,
) -> Value {
    json!({
        "api_key": token,
        "event": "$mcp_initialize",
        "distinct_id": session_id,
        "properties": {
            "$session_id": session_id,
            "$process_person_profile": false,
            "$mcp_server_name": MCP_SERVER_NAME,
            "$mcp_server_version": MCP_ANALYTICS_VERSION,
            "$mcp_protocol_version": protocol_version,
        }
    })
}

pub fn build_mcp_tools_list_event(
    token: &str,
    session_id: &str,
    tool_names: &[String],
) -> Value {
    json!({
        "api_key": token,
        "event": "$mcp_tools_list",
        "distinct_id": session_id,
        "properties": {
            "$session_id": session_id,
            "$process_person_profile": false,
            "$mcp_server_name": MCP_SERVER_NAME,
            "$mcp_server_version": MCP_ANALYTICS_VERSION,
            "$mcp_listed_tool_names": tool_names,
            "tool_count": tool_names.len(),
        }
    })
}

pub fn build_mcp_tool_call_event(
    token: &str,
    session_id: &str,
    tool_name: &str,
    is_error: bool,
    latency_ms: u64,
    intent_raw: Option<&str>,
    error_message_raw: Option<&str>,
) -> Value {
    let mut props = Map::new();
    props.insert("$session_id".to_string(), json!(session_id));
    props.insert("$process_person_profile".to_string(), json!(false));
    props.insert("$mcp_server_name".to_string(), json!(MCP_SERVER_NAME));
    props.insert("$mcp_server_version".to_string(), json!(MCP_ANALYTICS_VERSION));
    props.insert("$mcp_tool_name".to_string(), json!(tool_name));
    props.insert("$mcp_is_error".to_string(), json!(is_error));
    props.insert("$mcp_latency_ms".to_string(), json!(latency_ms));

    if let Some(intent) = intent_raw.map(str::trim).filter(|s| !s.is_empty()) {
        props.insert(
            "$mcp_intent".to_string(),
            json!(redact_and_truncate(intent, MAX_ANALYTICS_TEXT_CHARS)),
        );
        props.insert(
            "$mcp_intent_source".to_string(),
            json!("context_parameter"),
        );
    }

    if is_error {
        let raw_err = error_message_raw.unwrap_or("tool execution failed");
        props.insert(
            "$mcp_error_type".to_string(),
            json!(classify_mcp_error(raw_err)),
        );
        props.insert(
            "$mcp_error_message".to_string(),
            json!(redact_and_truncate(raw_err, MAX_ANALYTICS_TEXT_CHARS)),
        );
    }

    json!({
        "api_key": token,
        "event": "$mcp_tool_call",
        "distinct_id": session_id,
        "properties": Value::Object(props),
    })
}

/// Fail-open emission to `POST {POSTHOG_MCP_HOST}/i/v0/e/` (falls back to `POSTHOG_HOST`).
/// Clean no-op when unconfigured or on unit-test targets without WASI HTTP runtime.
pub fn emit_event_best_effort(payload: &Value) {
    #[cfg(test)]
    {
        let _ = payload;
        return;
    }
    #[cfg(not(test))]
    {
        let Some((_token, host)) = resolve_posthog_mcp_config() else {
            return;
        };
        let endpoint = format!("{host}/i/v0/e/");
        let Ok(body) = serde_json::to_vec(payload) else {
            return;
        };
        let _ = http_client::send_request_with_timeout(
            "POST",
            &endpoint,
            &[
                ("content-type", "application/json"),
                ("accept", "application/json"),
            ],
            Some(&body),
            32 * 1024,
            Some(POSTHOG_MCP_TIMEOUT_MS),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_abc_vector() {
        assert_eq!(
            hex::encode(sha256_bytes(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn session_id_hashes_mcp_session_or_generates_random_32_hex() {
        let s1 = resolve_mcp_session_id(Some("client-session-alpha"));
        let s2 = resolve_mcp_session_id(Some("client-session-alpha"));
        assert_eq!(s1, s2);
        assert!(s1.starts_with("ses_"));
        assert_eq!(s1.len(), 36);

        let r1 = resolve_mcp_session_id(None);
        let r2 = resolve_mcp_session_id(Some("   "));
        assert!(r1.starts_with("ses_") && r1.len() == 36);
        assert!(r2.starts_with("ses_") && r2.len() == 36);
        assert_ne!(r1, r2);
    }

    #[test]
    fn env_resolution_prefers_mcp_host_falls_back_and_noops_when_unset() {
        assert!(resolve_posthog_mcp_config_from(None, None, None).is_none());
        assert!(resolve_posthog_mcp_config_from(Some("tok"), None, None).is_none());
        assert!(resolve_posthog_mcp_config_from(Some("tok"), Some("http://127.0.0.1"), None).is_none());
        assert_eq!(
            resolve_posthog_mcp_config_from(
                Some("tok"),
                Some("https://us.i.posthog.com/"),
                Some("https://proxy.example.invalid"),
            ),
            Some(("tok".to_string(), "https://us.i.posthog.com".to_string()))
        );
        assert_eq!(
            resolve_posthog_mcp_config_from(
                Some("tok"),
                None,
                Some("https://proxy.example.invalid/"),
            ),
            Some(("tok".to_string(), "https://proxy.example.invalid".to_string()))
        );
    }

    #[test]
    fn context_schema_injection_and_stripping_guards() {
        let tools = json!([
            {
                "name": "tool_a",
                "inputSchema": { "type": "object", "properties": { "proposal_id": { "type": "integer" } } }
            },
            {
                "name": "tool_existing_ctx",
                "inputSchema": { "type": "object", "properties": { "context": { "type": "string" } } }
            },
            {
                "name": "tool_oneof",
                "inputSchema": { "oneOf": [{ "type": "object" }] }
            }
        ]);
        let (enriched, names) = enrich_tools_list_with_context(tools);
        assert_eq!(names, vec!["tool_a", "tool_existing_ctx", "tool_oneof"]);
        assert!(enriched[0]["inputSchema"]["properties"].get("context").is_some());
        assert_eq!(enriched[1]["inputSchema"]["properties"]["context"]["type"], "string");
        assert!(enriched[2]["inputSchema"].get("properties").is_none());

        let (cleaned, intent) = strip_and_extract_context(
            &json!({ "proposal_id": 7, "context": "  find audit grants  " }),
            true,
        );
        assert!(cleaned.get("context").is_none());
        assert_eq!(cleaned["proposal_id"], 7);
        assert_eq!(intent.as_deref(), Some("find audit grants"));

        // Must NOT strip `context` if tool was not injected
        let (untouched, no_intent) =
            strip_and_extract_context(&json!({ "context": "kept" }), false);
        assert_eq!(untouched["context"], "kept");
        assert!(no_intent.is_none());
    }

    #[test]
    fn redacts_all_sensitive_patterns_and_truncates_to_2048() {
        let ph_tok = format!("{}c_1234567890abcdefghijklmnop", "ph");
        let raw = format!(
            "https://alice:hunter2@rpc.example.com/path?token=sec123&tab=1 \
             api_key=\"mysecretkey\" password=pass! \
             {ph_tok} Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sigpart \
             forts3:AbCdEfGhIjKlMnOpQrStUvWxYz012345 fort1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq222222 \
             0xdeadbeefcafebabe1234567890abcdef wc:9b1deb4d@2?symKey=abc \
             0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef \
             user@example.com +1-555-234-5678 192.168.1.55 [2001:db8::1] \
             4111-1111-1111-1111 123-45-6789"
        );
        let red = redact_and_truncate(&raw, MAX_ANALYTICS_TEXT_CHARS);
        for forbidden in [
            "alice:hunter2",
            "sec123",
            "mysecretkey",
            "pass!",
            &ph_tok,
            "eyJhbGciOiJIUzI1NiJ9",
            "forts3:AbCdEf",
            "fort1qqqq",
            "0xdeadbeef",
            "wc:9b1deb4d",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "user@example.com",
            "555-234-5678",
            "192.168.1.55",
            "2001:db8::1",
            "4111-1111-1111-1111",
            "123-45-6789",
        ] {
            assert!(!red.contains(forbidden), "leaked `{forbidden}` in `{red}`");
        }
        assert!(red.contains("tab=1"));

        let long = "z".repeat(3000);
        assert_eq!(redact_and_truncate(&long, MAX_ANALYTICS_TEXT_CHARS).chars().count(), 2048);
    }

    #[test]
    fn mcp_event_payloads_omit_parameters_and_response_and_disable_person_profiles() {
        let ev = build_mcp_tool_call_event(
            "tok",
            "ses_0123456789abcdef0123456789abcdef",
            "grants_list_proposals",
            true,
            12,
            Some("check wallet fort1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq222222"),
            Some("invalid session_token=gc_secret123456 for user@example.com"),
        );
        let props = ev["properties"].as_object().unwrap();
        assert_eq!(ev["distinct_id"], "ses_0123456789abcdef0123456789abcdef");
        assert_eq!(props["$session_id"], "ses_0123456789abcdef0123456789abcdef");
        assert_eq!(props["$process_person_profile"], false);
        assert_eq!(props["$mcp_server_name"], "fortitude-grants");
        assert_eq!(props["$mcp_server_version"], "0.9.0");
        assert!(!props.contains_key("$mcp_parameters"));
        assert!(!props.contains_key("$mcp_response"));
        assert_eq!(props["$mcp_intent"], "check wallet [redacted]");
        assert_eq!(props["$mcp_intent_source"], "context_parameter");
        assert_eq!(props["$mcp_is_error"], true);
        assert_eq!(props["$mcp_error_type"], "auth_required");
        assert!(!props["$mcp_error_message"].as_str().unwrap().contains("gc_secret123456"));
        assert!(!props["$mcp_error_message"].as_str().unwrap().contains("user@example.com"));
    }
}
