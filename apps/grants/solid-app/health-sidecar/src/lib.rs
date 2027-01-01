#![cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
//! Solid Hosted Free Health Sidecar for `fortitude-grants` (`grants.fortitude.grexie.com`).
//!
//! Invoked by Solid Hosted with `GET /health` under a 10M gas / 16 MiB / 5s sandbox
//! mounting ONLY the target app at `http://sidecar/`.
//! Probes `/healthz`, `/api/config`, and `/` (embedded SPA HTML).

use wasi::http::types::{Fields, OutgoingBody, OutgoingResponse, ResponseOutparam};
#[cfg(target_arch = "wasm32")]
use wasi::http::types::{IncomingRequest, Method};

const SERVICE_NAME: &str = "fortitude-grants";
const MAX_JSON_BODY_BYTES: usize = 16 * 1024;
const MAX_HTML_PREFIX_BYTES: usize = 8 * 1024;
const PROBE_TIMEOUT_MS: u64 = 3_000;

#[derive(Debug, Clone)]
pub struct ProbeResponse {
    pub status: u16,
    pub content_type: String,
    pub body: Vec<u8>,
}

pub fn evaluate_health(
    healthz: Result<&ProbeResponse, &str>,
    config: Result<&ProbeResponse, &str>,
    root: Result<&ProbeResponse, &str>,
) -> (bool, String) {
    let h = match healthz {
        Ok(r) => r,
        Err(e) => return (false, format!("GET /healthz probe failed: {e}")),
    };
    if h.status != 200 {
        return (false, format!("GET /healthz returned HTTP {}", h.status));
    }
    let body_str = String::from_utf8_lossy(&h.body);
    if !json_has_bool_field(&body_str, "ok", true) {
        return (false, "GET /healthz missing \"ok\":true".into());
    }
    if !json_has_str_field(&body_str, "service", SERVICE_NAME) {
        return (
            false,
            format!("GET /healthz missing \"service\":\"{SERVICE_NAME}\""),
        );
    }

    let c = match config {
        Ok(r) => r,
        Err(e) => return (false, format!("GET /api/config probe failed: {e}")),
    };
    if c.status != 200 {
        return (false, format!("GET /api/config returned HTTP {}", c.status));
    }
    let cfg_str = String::from_utf8_lossy(&c.body);
    if !json_has_str_field(&cfg_str, "domain", "grants.fortitude.grexie.com") {
        return (
            false,
            "GET /api/config missing \"domain\":\"grants.fortitude.grexie.com\"".into(),
        );
    }

    let r = match root {
        Ok(resp) => resp,
        Err(e) => return (false, format!("GET / probe failed: {e}")),
    };
    if r.status != 200 {
        return (false, format!("GET / returned HTTP {}", r.status));
    }
    if !looks_like_html(&r.body) {
        return (false, "GET / did not return HTML document".into());
    }

    (
        true,
        format!("{SERVICE_NAME} OK (/healthz 200, /api/config 200, / 200 HTML)"),
    )
}

pub fn looks_like_html(body: &[u8]) -> bool {
    let s = String::from_utf8_lossy(body);
    let lower = s.trim_start().to_ascii_lowercase();
    lower.starts_with("<!doctype html") || lower.contains("<html")
}

pub fn json_has_str_field(json: &str, key: &str, expected: &str) -> bool {
    let needle = format!("\"{key}\"");
    let mut rest = json;
    while let Some(pos) = rest.find(&needle) {
        let after_key = rest[pos + needle.len()..].trim_start();
        if let Some(after_colon) = after_key.strip_prefix(':') {
            let val = after_colon.trim_start();
            let quoted = format!("\"{expected}\"");
            if val.starts_with(&quoted) {
                return true;
            }
        }
        rest = &rest[pos + needle.len()..];
    }
    false
}

pub fn json_has_bool_field(json: &str, key: &str, expected: bool) -> bool {
    let needle = format!("\"{key}\"");
    let expected_lit = if expected { "true" } else { "false" };
    let mut rest = json;
    while let Some(pos) = rest.find(&needle) {
        let after_key = rest[pos + needle.len()..].trim_start();
        if let Some(after_colon) = after_key.strip_prefix(':') {
            let val = after_colon.trim_start();
            if let Some(after_val) = val.strip_prefix(expected_lit) {
                let next_ok = after_val
                    .chars()
                    .next()
                    .map(|c| matches!(c, ',' | '}' | ' ' | '\t' | '\r' | '\n'))
                    .unwrap_or(true);
                if next_ok {
                    return true;
                }
            }
        }
        rest = &rest[pos + needle.len()..];
    }
    false
}

pub fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

#[cfg(target_arch = "wasm32")]
fn probe_sidecar(path: &str, max_bytes: usize, timeout_ms: u64) -> Result<ProbeResponse, String> {
    use wasi::http::outgoing_handler;
    use wasi::http::types::{IncomingBody, OutgoingRequest, RequestOptions, Scheme};
    use wasi::io::streams::StreamError;

    let headers = Fields::new();
    let _ = headers.set(&"accept-encoding".to_string(), &[b"identity".to_vec()]);
    let _ = headers.set(
        &"accept".to_string(),
        &[b"application/json, text/html, */*".to_vec()],
    );

    let req = OutgoingRequest::new(headers);
    req.set_method(&Method::Get)
        .map_err(|_| "set_method failed".to_string())?;
    req.set_scheme(Some(&Scheme::Http))
        .map_err(|_| "set_scheme failed".to_string())?;
    req.set_authority(Some("sidecar"))
        .map_err(|_| "set_authority failed".to_string())?;
    req.set_path_with_query(Some(path))
        .map_err(|_| "set_path_with_query failed".to_string())?;

    let opts = RequestOptions::new();
    let timeout_ns = timeout_ms.saturating_mul(1_000_000);
    let _ = opts.set_connect_timeout(Some(timeout_ns));
    let _ = opts.set_first_byte_timeout(Some(timeout_ns));
    let _ = opts.set_between_bytes_timeout(Some(timeout_ns));

    let future = outgoing_handler::handle(req, Some(opts))
        .map_err(|e| format!("outgoing_handler failed: {e:?}"))?;

    let deadline_ns = wasi::clocks::monotonic_clock::now().saturating_add(timeout_ns);
    let ready = {
        let fut_poll = future.subscribe();
        let timer_poll = wasi::clocks::monotonic_clock::subscribe_duration(timeout_ns);
        wasi::io::poll::poll(&[&fut_poll, &timer_poll]).contains(&0)
    };
    if !ready {
        drop(future);
        return Err(format!("timed out after {timeout_ms}ms"));
    }

    let resp = future
        .get()
        .ok_or_else(|| "response not ready".to_string())?
        .map_err(|_| "response already consumed".to_string())?
        .map_err(|e| format!("HTTP error: {e:?}"))?;

    let status = resp.status();
    let content_type = resp
        .headers()
        .get(&"content-type".to_string())
        .into_iter()
        .next()
        .and_then(|v| String::from_utf8(v).ok())
        .unwrap_or_default();

    let in_body = resp
        .consume()
        .map_err(|_| "consume response body failed".to_string())?;
    let mut body = Vec::new();
    let stream = in_body
        .stream()
        .map_err(|_| "response stream failed".to_string())?;
    loop {
        if body.len() >= max_bytes {
            break;
        }
        let now_ns = wasi::clocks::monotonic_clock::now();
        if now_ns >= deadline_ns {
            drop(stream);
            let _ = IncomingBody::finish(in_body);
            return Err(format!("body read timed out after {timeout_ms}ms"));
        }
        let rem_ns = deadline_ns.saturating_sub(now_ns);
        let stream_ready = {
            let s_poll = stream.subscribe();
            let t_poll = wasi::clocks::monotonic_clock::subscribe_duration(rem_ns);
            wasi::io::poll::poll(&[&s_poll, &t_poll]).contains(&0)
        };
        if !stream_ready {
            drop(stream);
            let _ = IncomingBody::finish(in_body);
            return Err(format!("body read timed out after {timeout_ms}ms"));
        }
        let want = (max_bytes - body.len()).min(8192) as u64;
        match stream.read(want) {
            Ok(chunk) => {
                if !chunk.is_empty() {
                    body.extend_from_slice(&chunk);
                }
            }
            Err(StreamError::Closed) => break,
            Err(e) => {
                drop(stream);
                let _ = IncomingBody::finish(in_body);
                return Err(format!("body read error: {e:?}"));
            }
        }
    }
    drop(stream);
    let _ = IncomingBody::finish(in_body);

    Ok(ProbeResponse {
        status,
        content_type,
        body,
    })
}

fn send_json(out: ResponseOutparam, healthy: bool, detail: &str, is_head: bool) {
    let status = if healthy { 200 } else { 503 };
    let status_label = if healthy { "healthy" } else { "issue" };
    let body = format!(
        "{{\"healthy\":{healthy},\"status\":\"{status_label}\",\"service\":\"{}\",\"detail\":\"{}\"}}",
        json_escape(SERVICE_NAME),
        json_escape(detail),
    );
    let headers = Fields::new();
    let _ = headers.set(
        &"content-type".to_string(),
        &[b"application/json; charset=utf-8".to_vec()],
    );
    let _ = headers.set(&"cache-control".to_string(), &[b"no-store".to_vec()]);
    let _ = headers.set(
        &"content-length".to_string(),
        &[body.len().to_string().into_bytes()],
    );

    let resp = OutgoingResponse::new(headers);
    let _ = resp.set_status_code(status);
    let out_body = resp.body().expect("response body");
    ResponseOutparam::set(out, Ok(resp));
    if !is_head {
        if let Ok(stream) = out_body.write() {
            for chunk in body.as_bytes().chunks(4096) {
                if stream.blocking_write_and_flush(chunk).is_err() {
                    break;
                }
            }
            drop(stream);
        }
    }
    let _ = OutgoingBody::finish(out_body, None);
}

struct HealthSidecar;

#[cfg(target_arch = "wasm32")]
wasi::http::proxy::export!(HealthSidecar);

#[cfg(target_arch = "wasm32")]
impl wasi::exports::http::incoming_handler::Guest for HealthSidecar {
    fn handle(request: IncomingRequest, response_out: ResponseOutparam) {
        let is_head = matches!(request.method(), Method::Head);
        let h_res = probe_sidecar("/healthz", MAX_JSON_BODY_BYTES, PROBE_TIMEOUT_MS);
        let c_res = if h_res.is_ok() {
            probe_sidecar("/api/config", MAX_JSON_BODY_BYTES, PROBE_TIMEOUT_MS)
        } else {
            Err("skipped".to_string())
        };
        let r_res = if h_res.is_ok() && c_res.is_ok() {
            probe_sidecar("/", MAX_HTML_PREFIX_BYTES, PROBE_TIMEOUT_MS)
        } else {
            Err("skipped".to_string())
        };
        let (healthy, detail) = evaluate_health(
            h_res.as_ref().map_err(|s| s.as_str()),
            c_res.as_ref().map_err(|s| s.as_str()),
            r_res.as_ref().map_err(|s| s.as_str()),
        );
        send_json(response_out, healthy, &detail, is_head);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn healthy_when_all_probes_pass() {
        let h = ProbeResponse {
            status: 200,
            content_type: "application/json".into(),
            body: br#"{"ok":true,"service":"fortitude-grants","domain":"grants.fortitude.grexie.com"}"#.to_vec(),
        };
        let c = ProbeResponse {
            status: 200,
            content_type: "application/json".into(),
            body: br#"{"domain":"grants.fortitude.grexie.com","rpc_proxy_path":"/rpc"}"#.to_vec(),
        };
        let r = ProbeResponse {
            status: 200,
            content_type: "text/html; charset=utf-8".into(),
            body: b"<!doctype html><html lang=\"en\"><head><title>Grants</title></head></html>".to_vec(),
        };
        let (ok, detail) = evaluate_health(Ok(&h), Ok(&c), Ok(&r));
        assert!(ok, "expected healthy, got: {detail}");
    }

    #[test]
    fn unhealthy_when_config_domain_mismatch() {
        let h = ProbeResponse {
            status: 200,
            content_type: "application/json".into(),
            body: br#"{"ok":true,"service":"fortitude-grants"}"#.to_vec(),
        };
        let c = ProbeResponse {
            status: 200,
            content_type: "application/json".into(),
            body: br#"{"domain":"wrong.example.com"}"#.to_vec(),
        };
        let r = ProbeResponse {
            status: 200,
            content_type: "text/html".into(),
            body: b"<!doctype html><html></html>".to_vec(),
        };
        let (ok, _) = evaluate_health(Ok(&h), Ok(&c), Ok(&r));
        assert!(!ok);
    }
}
