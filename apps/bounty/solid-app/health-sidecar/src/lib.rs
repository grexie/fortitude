#![cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
//! Solid Hosted Free Health Sidecar for `fortitude-bounty` (`bounty.fortitude.grexie.com`).
//! Probes `/healthz`, `/.well-known/bounty-keys`, and `/`.

use wasi::http::types::{Fields, OutgoingBody, OutgoingResponse, ResponseOutparam};
#[cfg(target_arch = "wasm32")]
use wasi::http::types::{IncomingRequest, Method};

const SERVICE_NAME: &str = "fortitude-bounty";
const MAX_JSON_BODY_BYTES: usize = 64 * 1024;
const MAX_HTML_PREFIX_BYTES: usize = 8 * 1024;
const PROBE_TIMEOUT_MS: u64 = 3_000;

#[derive(Debug, Clone)]
pub struct ProbeResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

pub fn evaluate_health(
    healthz: Result<&ProbeResponse, &str>,
    keys: Result<&ProbeResponse, &str>,
    root: Result<&ProbeResponse, &str>,
) -> (bool, String) {
    let h = match healthz {
        Ok(r) => r,
        Err(e) => return (false, format!("GET /healthz probe failed: {e}")),
    };
    if h.status != 200 {
        return (false, format!("GET /healthz returned HTTP {}", h.status));
    }
    let h_str = String::from_utf8_lossy(&h.body);
    if !h_str.contains("\"ok\":true") || !h_str.contains("\"service\":\"fortitude-bounty\"") {
        return (false, "GET /healthz unexpected body".into());
    }

    let k = match keys {
        Ok(r) => r,
        Err(e) => return (false, format!("GET /.well-known/bounty-keys probe failed: {e}")),
    };
    if k.status != 200 {
        return (false, format!("GET /.well-known/bounty-keys returned HTTP {}", k.status));
    }
    let k_str = String::from_utf8_lossy(&k.body);
    if !k_str.contains("fort-bounty-pq-v1") || !k_str.contains("ml-dsa-65") {
        return (false, "GET /.well-known/bounty-keys missing PQ key metadata".into());
    }

    let r = match root {
        Ok(resp) => resp,
        Err(e) => return (false, format!("GET / probe failed: {e}")),
    };
    if r.status != 200 {
        return (false, format!("GET / returned HTTP {}", r.status));
    }
    let r_str = String::from_utf8_lossy(&r.body).to_ascii_lowercase();
    if !r_str.contains("<!doctype html") && !r_str.contains("<html") {
        return (false, "GET / did not return HTML".into());
    }

    (true, format!("{SERVICE_NAME} OK (/healthz, /.well-known/bounty-keys, /)"))
}

#[cfg(target_arch = "wasm32")]
fn probe_sidecar(path: &str, max_bytes: usize, timeout_ms: u64) -> Result<ProbeResponse, String> {
    use wasi::http::outgoing_handler;
    use wasi::http::types::{IncomingBody, OutgoingRequest, RequestOptions, Scheme};
    use wasi::io::streams::StreamError;

    let headers = Fields::new();
    let _ = headers.set(&"accept-encoding".to_string(), &[b"identity".to_vec()]);
    let req = OutgoingRequest::new(headers);
    req.set_method(&Method::Get).map_err(|_| "set_method failed".to_string())?;
    req.set_scheme(Some(&Scheme::Http)).map_err(|_| "set_scheme failed".to_string())?;
    req.set_authority(Some("sidecar")).map_err(|_| "set_authority failed".to_string())?;
    req.set_path_with_query(Some(path)).map_err(|_| "set_path failed".to_string())?;

    let opts = RequestOptions::new();
    let timeout_ns = timeout_ms.saturating_mul(1_000_000);
    let _ = opts.set_connect_timeout(Some(timeout_ns));
    let _ = opts.set_first_byte_timeout(Some(timeout_ns));
    let _ = opts.set_between_bytes_timeout(Some(timeout_ns));

    let fut = outgoing_handler::handle(req, Some(opts)).map_err(|e| format!("outgoing_handler: {e:?}"))?;
    fut.subscribe().block();
    let resp = fut
        .get()
        .ok_or_else(|| "response not ready".to_string())?
        .map_err(|_| "response consumed".to_string())?
        .map_err(|e| format!("HTTP error: {e:?}"))?;
    let status = resp.status();
    let in_body = resp.consume().map_err(|_| "consume body failed".to_string())?;
    let stream = in_body.stream().map_err(|_| "stream failed".to_string())?;
    let mut body = Vec::new();
    loop {
        if body.len() >= max_bytes {
            break;
        }
        let want = (max_bytes - body.len()).min(8192) as u64;
        match stream.blocking_read(want) {
            Ok(chunk) => body.extend_from_slice(&chunk),
            Err(StreamError::Closed) => break,
            Err(e) => return Err(format!("read error: {e:?}")),
        }
    }
    drop(stream);
    let _ = IncomingBody::finish(in_body);
    Ok(ProbeResponse { status, body })
}

fn send_json(out: ResponseOutparam, healthy: bool, detail: &str, is_head: bool) {
    let status = if healthy { 200 } else { 503 };
    let st_label = if healthy { "healthy" } else { "issue" };
    let body = format!(
        "{{\"healthy\":{healthy},\"status\":\"{st_label}\",\"service\":\"{SERVICE_NAME}\",\"detail\":\"{}\"}}",
        detail.replace('"', "'"),
    );
    let headers = Fields::new();
    let _ = headers.set(&"content-type".to_string(), &[b"application/json; charset=utf-8".to_vec()]);
    let _ = headers.set(&"cache-control".to_string(), &[b"no-store".to_vec()]);
    let _ = headers.set(&"content-length".to_string(), &[body.len().to_string().into_bytes()]);
    let resp = OutgoingResponse::new(headers);
    let _ = resp.set_status_code(status);
    let out_body = resp.body().expect("response body");
    ResponseOutparam::set(out, Ok(resp));
    if !is_head {
        if let Ok(stream) = out_body.write() {
            let _ = stream.blocking_write_and_flush(body.as_bytes());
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
        let k_res = if h_res.is_ok() {
            probe_sidecar("/.well-known/bounty-keys", MAX_JSON_BODY_BYTES, PROBE_TIMEOUT_MS)
        } else {
            Err("skipped".to_string())
        };
        let r_res = if h_res.is_ok() && k_res.is_ok() {
            probe_sidecar("/", MAX_HTML_PREFIX_BYTES, PROBE_TIMEOUT_MS)
        } else {
            Err("skipped".to_string())
        };
        let (healthy, detail) = evaluate_health(
            h_res.as_ref().map_err(|s| s.as_str()),
            k_res.as_ref().map_err(|s| s.as_str()),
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
            body: br#"{"ok":true,"service":"fortitude-bounty"}"#.to_vec(),
        };
        let k = ProbeResponse {
            status: 200,
            body: br#"{"suite":"fort-bounty-pq-v1","alg":"ml-dsa-65"}"#.to_vec(),
        };
        let r = ProbeResponse {
            status: 200,
            body: b"<!doctype html><html></html>".to_vec(),
        };
        let (ok, _) = evaluate_health(Ok(&h), Ok(&k), Ok(&r));
        assert!(ok);
    }
}
