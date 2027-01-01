//! Cross-target runtime primitives (WASI Preview 2 `wasm32-wasip2` and native `cargo test`).
//!
//! Provides:
//! - Wall-clock timestamps (`now_ms`, RFC 3339 formatting) with deterministic test time travel
//! - OS / WASI CSPRNG (`random_bytes`, `random_hex`, `random_base64url`)
//! - Environment lookup with isolated per-thread test overrides (race-free parallel `cargo test`)
//! - Strict SSRF-hardened outgoing HTTP client returning status, response headers (`Retry-After`),
//!   and bounded body bytes, with a pluggable per-thread mock transport for native tests.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const MAX_HTTP_RESP_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

pub struct ParsedUrl<'a> {
    pub authority: &'a str,
    pub host_only: &'a str,
    pub path_with_query: String,
    pub is_https: bool,
}

fn is_blocked_ipv4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_documentation()
        || v4.is_unspecified()
        || v4.is_multicast()
        || o[0] == 0
        || (o[0] == 100 && (64..=127).contains(&o[1]))
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || (o[0] == 198 && (18..=19).contains(&o[1]))
        || o[0] >= 240
}

fn is_blocked_ipv6(v6: Ipv6Addr) -> bool {
    if let Some(v4) = v6.to_ipv4_mapped() {
        return is_blocked_ipv4(v4);
    }
    if let Some(v4) = v6.to_ipv4() {
        return is_blocked_ipv4(v4);
    }
    let s = v6.segments();
    if s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0 {
        let v4 = Ipv4Addr::new(
            (s[6] >> 8) as u8,
            (s[6] & 0xff) as u8,
            (s[7] >> 8) as u8,
            (s[7] & 0xff) as u8,
        );
        return is_blocked_ipv4(v4);
    }
    v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_multicast()
        || (s[0] & 0xfe00) == 0xfc00
        || (s[0] & 0xffc0) == 0xfe80
        || (s[0] & 0xffc0) == 0xfec0
        || (s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0)
        || (s[0] == 0x2001 && s[1] == 0x0db8)
}

fn looks_like_noncanonical_ipv4(h: &str) -> bool {
    let parts: Vec<&str> = h.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return false;
    }
    let all_numeric = parts.iter().all(|p| {
        if p.is_empty() {
            return false;
        }
        if let Some(hex_part) = p.strip_prefix("0x") {
            !hex_part.is_empty() && hex_part.bytes().all(|b| b.is_ascii_hexdigit())
        } else {
            p.bytes().all(|b| b.is_ascii_digit())
        }
    });
    if !all_numeric {
        return false;
    }
    parts.len() != 4
        || parts
            .iter()
            .any(|p| p.starts_with("0x") || (p.len() > 1 && p.starts_with('0')))
}

pub fn is_blocked_host(host: &str) -> bool {
    let raw = host.trim();
    if raw.is_empty() || raw.contains('%') || raw.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return true;
    }
    let h = raw
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if h.is_empty()
        || h == "localhost"
        || h.ends_with(".localhost")
        || h.ends_with(".internal")
        || h.ends_with(".local")
        || h.ends_with(".localdomain")
        || h.ends_with(".home.arpa")
    {
        return true;
    }
    if let Ok(ip) = h.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => is_blocked_ipv4(v4),
            IpAddr::V6(v6) => is_blocked_ipv6(v6),
        };
    }
    looks_like_noncanonical_ipv4(&h)
}

pub fn parse_url(url: &str) -> Result<ParsedUrl<'_>, String> {
    let (is_https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err("URL must start with https:// or http://".into());
    };
    if url.bytes().any(|b| b <= 0x20 || b >= 0x7f || b == b'\\') {
        return Err("invalid URL characters".into());
    }
    let (authority, tail) = match rest.find(&['/', '?', '#'][..]) {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err("invalid URL authority".into());
    }
    let host_only = if authority.starts_with('[') {
        authority
            .split(']')
            .next()
            .unwrap_or("")
            .trim_start_matches('[')
    } else {
        authority.split(':').next().unwrap_or("")
    };
    if is_blocked_host(host_only) {
        return Err("blocked upstream host".into());
    }
    let pq = tail.split('#').next().unwrap_or("");
    let path_with_query = if pq.is_empty() {
        "/".to_string()
    } else if pq.starts_with('/') {
        pq.to_string()
    } else {
        format!("/{pq}")
    };
    Ok(ParsedUrl {
        authority,
        host_only,
        path_with_query,
        is_https,
    })
}

pub fn random_bytes<const N: usize>() -> Result<[u8; N], String> {
    let mut buf = [0u8; N];
    fill_random(&mut buf)?;
    Ok(buf)
}

pub fn fill_random(dst: &mut [u8]) -> Result<(), String> {
    #[cfg(target_arch = "wasm32")]
    {
        let mut offset = 0usize;
        while offset < dst.len() {
            let take = (dst.len() - offset).min(256) as u64;
            let bytes = wasi::random::random::get_random_bytes(take);
            if bytes.is_empty() {
                return Err("WASI CSPRNG returned empty bytes".into());
            }
            let copy_len = bytes.len().min(dst.len() - offset);
            dst[offset..offset + copy_len].copy_from_slice(&bytes[..copy_len]);
            offset += copy_len;
        }
        Ok(())
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        getrandom::fill(dst).map_err(|e| format!("OS CSPRNG error: {e}"))
    }
}

pub fn random_hex(num_bytes: usize) -> Result<String, String> {
    let mut buf = vec![0u8; num_bytes];
    fill_random(&mut buf)?;
    Ok(hex::encode(buf))
}

pub fn random_base64url(num_bytes: usize) -> Result<String, String> {
    let mut buf = vec![0u8; num_bytes];
    fill_random(&mut buf)?;
    Ok(URL_SAFE_NO_PAD.encode(buf))
}

/// Formats millisecond UTC epoch timestamp as whole-second RFC 3339 (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn format_rfc3339_ms(ms: u64) -> String {
    let secs = (ms / 1000) as i64;
    let days = secs.div_euclid(86_400);
    let sec_of_day = secs.rem_euclid(86_400);
    let hour = sec_of_day / 3600;
    let min = (sec_of_day % 3600) / 60;
    let sec = sec_of_day % 60;

    // Howard Hinnant's civil-from-days algorithm
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

#[cfg(target_arch = "wasm32")]
pub fn now_ms() -> u64 {
    let t = wasi::clocks::wall_clock::now();
    t.seconds
        .saturating_mul(1000)
        .saturating_add(u64::from(t.nanoseconds) / 1_000_000)
}

#[cfg(target_arch = "wasm32")]
pub fn env_var(key: &str) -> Option<String> {
    std::env::var(key).ok().filter(|s| !s.trim().is_empty())
}

#[cfg(target_arch = "wasm32")]
pub fn http_request(
    method_str: &str,
    url: &str,
    headers_kv: &[(&str, &str)],
    body: Option<&[u8]>,
    max_resp: usize,
    timeout_ms: Option<u64>,
) -> Result<HttpResponse, String> {
    use wasi::http::outgoing_handler;
    use wasi::http::types::{Fields, Method, OutgoingBody, OutgoingRequest, RequestOptions, Scheme};
    use wasi::io::streams::StreamError;

    let parsed = parse_url(url)?;
    let fields = Fields::new();
    let _ = fields.set(
        &"user-agent".to_string(),
        &[b"FortitudeBounty/0.9.5 (SolidHosted)".to_vec()],
    );
    for (k, v) in headers_kv {
        let _ = fields.set(&k.to_ascii_lowercase(), &[v.as_bytes().to_vec()]);
    }
    if let Some(b) = body {
        let _ = fields.set(
            &"content-length".to_string(),
            &[b.len().to_string().into_bytes()],
        );
    }

    let req = OutgoingRequest::new(fields);
    let m = match method_str {
        "POST" => Method::Post,
        "PUT" => Method::Put,
        "HEAD" => Method::Head,
        _ => Method::Get,
    };
    req.set_method(&m)
        .map_err(|_| "invalid HTTP method".to_string())?;
    req.set_scheme(Some(if parsed.is_https {
        &Scheme::Https
    } else {
        &Scheme::Http
    }))
    .map_err(|_| "invalid scheme".to_string())?;
    req.set_authority(Some(parsed.authority))
        .map_err(|_| "invalid authority".to_string())?;
    req.set_path_with_query(Some(&parsed.path_with_query))
        .map_err(|_| "invalid path".to_string())?;

    let ob = if body.is_some() {
        Some(
            req.body()
                .map_err(|_| "failed to open outgoing body".to_string())?,
        )
    } else {
        None
    };

    let req_opts = timeout_ms.map(|ms| {
        let ns = ms.saturating_mul(1_000_000);
        let opts = RequestOptions::new();
        let _ = opts.set_connect_timeout(Some(ns));
        let _ = opts.set_first_byte_timeout(Some(ns));
        let _ = opts.set_between_bytes_timeout(Some(ns));
        opts
    });

    let fut = outgoing_handler::handle(req, req_opts)
        .map_err(|e| format!("egress tunnel error: {e:?}"))?;

    if let (Some(b), Some(ob)) = (body, ob) {
        {
            let stream = ob
                .write()
                .map_err(|_| "outgoing body stream err".to_string())?;
            for chunk in b.chunks(4096) {
                stream
                    .blocking_write_and_flush(chunk)
                    .map_err(|_| "outgoing body write err".to_string())?;
            }
        }
        OutgoingBody::finish(ob, None).map_err(|_| "outgoing body finish err".to_string())?;
    }

    fut.subscribe().block();
    let incoming = fut
        .get()
        .ok_or_else(|| "missing upstream response".to_string())?
        .map_err(|_| "response already consumed".to_string())?
        .map_err(|e| format!("upstream request failed: {e:?}"))?;

    let status = incoming.status();
    let resp_headers: Vec<(String, String)> = incoming
        .headers()
        .entries()
        .into_iter()
        .filter_map(|(k, v)| Some((k.to_ascii_lowercase(), String::from_utf8(v).ok()?)))
        .collect();

    let in_body = incoming
        .consume()
        .map_err(|_| "failed to consume upstream body".to_string())?;
    let stream = in_body
        .stream()
        .map_err(|_| "failed to open upstream stream".to_string())?;

    let mut out = Vec::with_capacity(4096);
    loop {
        match stream.blocking_read(16_384) {
            Ok(chunk) => {
                if !chunk.is_empty() {
                    if out.len().saturating_add(chunk.len()) > max_resp {
                        return Err("upstream response exceeded size cap".into());
                    }
                    out.extend_from_slice(&chunk);
                }
            }
            Err(StreamError::Closed) => break,
            Err(StreamError::LastOperationFailed(_)) => {
                return Err("upstream stream read failed".into());
            }
        }
    }

    Ok(HttpResponse {
        status,
        headers: resp_headers,
        body: out,
    })
}

// ============================================================================
// Native host runtime (`cargo test` — thread-local clock, env & mock HTTP)
// ============================================================================

#[cfg(not(target_arch = "wasm32"))]
mod native_rt {
    use super::{parse_url, HttpResponse};
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::time::{SystemTime, UNIX_EPOCH};

    pub type MockHttpFn = Box<dyn Fn(&str, &str, &[(&str, &str)], Option<&[u8]>) -> Result<HttpResponse, String>>;

    thread_local! {
        static CLOCK_OVERRIDE_MS: RefCell<Option<u64>> = const { RefCell::new(None) };
        static ENV_OVERRIDES: RefCell<HashMap<String, Option<String>>> = RefCell::new(HashMap::new());
        static MOCK_HTTP: RefCell<Option<MockHttpFn>> = RefCell::new(None);
    }

    pub fn now_ms() -> u64 {
        if let Some(fixed) = CLOCK_OVERRIDE_MS.with(|c| *c.borrow()) {
            return fixed;
        }
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(1_767_225_600_000)
    }

    pub fn set_test_clock_ms(ms: Option<u64>) {
        CLOCK_OVERRIDE_MS.with(|c| *c.borrow_mut() = ms);
    }

    pub fn advance_test_clock_ms(delta_ms: u64) {
        let cur = now_ms();
        set_test_clock_ms(Some(cur.saturating_add(delta_ms)));
    }

    pub fn set_test_env(key: &str, val: Option<&str>) {
        ENV_OVERRIDES.with(|m| {
            m.borrow_mut()
                .insert(key.to_string(), val.map(|s| s.to_string()));
        });
    }

    pub fn clear_test_env() {
        ENV_OVERRIDES.with(|m| m.borrow_mut().clear());
    }

    pub fn env_var(key: &str) -> Option<String> {
        let overridden = ENV_OVERRIDES.with(|m| m.borrow().get(key).cloned());
        if let Some(ov) = overridden {
            return ov.filter(|s| !s.trim().is_empty());
        }
        std::env::var(key).ok().filter(|s| !s.trim().is_empty())
    }

    pub fn set_mock_http<F>(handler: F)
    where
        F: Fn(&str, &str, &[(&str, &str)], Option<&[u8]>) -> Result<HttpResponse, String> + 'static,
    {
        MOCK_HTTP.with(|h| *h.borrow_mut() = Some(Box::new(handler)));
    }

    pub fn clear_mock_http() {
        MOCK_HTTP.with(|h| *h.borrow_mut() = None);
    }

    pub fn http_request(
        method_str: &str,
        url: &str,
        headers_kv: &[(&str, &str)],
        body: Option<&[u8]>,
        _max_resp: usize,
        _timeout_ms: Option<u64>,
    ) -> Result<HttpResponse, String> {
        let _ = parse_url(url)?;
        MOCK_HTTP.with(|h| {
            if let Some(f) = h.borrow().as_ref() {
                f(method_str, url, headers_kv, body)
            } else {
                Err(format!(
                    "no mock HTTP handler installed in native test for {method_str} {url}"
                ))
            }
        })
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub use native_rt::{
    advance_test_clock_ms, clear_mock_http, clear_test_env, env_var, http_request, now_ms,
    set_mock_http, set_test_clock_ms, set_test_env,
};
