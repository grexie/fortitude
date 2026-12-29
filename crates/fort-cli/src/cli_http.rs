//! Native Rust HTTPS / Post-Quantum TLS 1.3 (`X25519MLKEM768`) HTTP client for `fort-cli`
//! (`PQ-006`, `NETWORK-006`, `NETWORK-011`).
//!
//! Security invariants:
//! 1. **Zero `curl` subprocesses & zero `/tmp` payload files** (`NETWORK-011`).
//! 2. **Post-quantum hybrid TLS 1.3** via `tokio-rustls` + `aws-lc-rs`, explicitly prioritizing
//!    `X25519MLKEM768` as the #1 key exchange group and strictly disallowing TLS 1.2 downgrades
//!    (`PQ-006`).
//! 3. **Strict scheme & transport policy:** Only `https://` and `http://` are permitted (rejects
//!    `file://`, `ftp://`, etc.). Plaintext `http://` is permitted ONLY for loopback endpoints
//!    (`127.0.0.1`, `localhost`, `::1`) unless `--allow-insecure-http` /
//!    `FORT_ALLOW_INSECURE_HTTP=1` is explicitly enabled (`PQ-006`, `NETWORK-006`).
//! 4. **Control-character rejection:** Rejects `\r`, `\n`, and `\0` in URLs and HTTP headers.

use anyhow::{anyhow, bail, ensure, Context, Result};
use bytes::Bytes;
use http::{HeaderName, HeaderValue, Method, Request, Uri};
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::rt::TokioIo;
use serde::Serialize;
use serde_json::{json, Value};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio_rustls::rustls::crypto::aws_lc_rs;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, NamedGroup, RootCertStore};
use tokio_rustls::TlsConnector;

pub const CLI_HTTP_TIMEOUT: Duration = Duration::from_secs(30);
pub const CLI_HTTP_MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

static ALLOW_INSECURE_HTTP: AtomicBool = AtomicBool::new(false);
static PQ_TLS_CONNECTOR: OnceLock<TlsConnector> = OnceLock::new();

/// Sets the process-wide `--allow-insecure-http` override for non-loopback `http://` endpoints.
pub fn set_allow_insecure_http(allow: bool) {
    ALLOW_INSECURE_HTTP.store(allow, Ordering::Release);
}

/// Returns whether non-loopback plaintext `http://` is currently permitted.
pub fn is_insecure_http_allowed() -> bool {
    if ALLOW_INSECURE_HTTP.load(Ordering::Acquire) {
        return true;
    }
    matches!(
        std::env::var("FORT_ALLOW_INSECURE_HTTP")
            .ok()
            .as_deref()
            .map(str::trim),
        Some("1" | "true" | "TRUE" | "yes" | "YES")
    )
}

/// Returns `true` iff `host` is a loopback host (`localhost`, `127.0.0.0/8`, or `::1`).
pub fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return ip.is_loopback();
    }
    false
}

/// Rejects control characters (`\r`, `\n`, `\0`) in URLs and HTTP header values (`NETWORK-011`).
pub fn validate_no_control_chars(label: &str, value: &str) -> Result<()> {
    ensure!(
        !value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0),
        "{label} must not contain CR, LF, or NUL control characters"
    );
    Ok(())
}

/// Parsed and policy-validated CLI HTTP/HTTPS endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCliUrl {
    pub use_tls: bool,
    pub host: String,
    pub host_header: String,
    pub port: u16,
    pub path_and_query: String,
}

/// Parses and enforces CLI transport security policy (`PQ-006`, `NETWORK-006`, `NETWORK-011`):
/// - Rejects control characters (`\r`, `\n`, `\0`).
/// - Rejects all schemes other than `https` and `http` (e.g. `file://`).
/// - Rejects non-loopback `http://` unless `allow_insecure_http == true`.
pub fn validate_cli_url(url: &str, allow_insecure_http: bool) -> Result<ParsedCliUrl> {
    validate_no_control_chars("URL", url)?;
    let trimmed = url.trim();
    ensure!(!trimmed.is_empty(), "URL must not be empty");
    let uri: Uri = trimmed
        .parse()
        .with_context(|| format!("malformed URL '{trimmed}'"))?;
    let scheme = uri
        .scheme_str()
        .ok_or_else(|| anyhow!("URL '{trimmed}' is missing a scheme (expected https:// or http://)"))?;
    let use_tls = match scheme.to_ascii_lowercase().as_str() {
        "https" => true,
        "http" => false,
        other => bail!(
            "unsupported URL scheme '{other}://' (only https:// and loopback http:// are allowed)"
        ),
    };
    let authority = uri
        .authority()
        .ok_or_else(|| anyhow!("URL '{trimmed}' is missing host"))?;
    let raw_host = authority.host();
    ensure!(!raw_host.is_empty(), "URL '{trimmed}' has empty host");
    let clean_host = raw_host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    if !use_tls && !is_loopback_host(&clean_host) && !allow_insecure_http {
        bail!(
            "PQ-006 / NETWORK-006: refusing cleartext http:// to non-loopback host '{clean_host}'; \
             use https:// (TLS 1.3 + X25519MLKEM768) or pass --allow-insecure-http explicitly for dev/testing"
        );
    }
    let port = authority.port_u16().unwrap_or(if use_tls { 443 } else { 80 });
    let is_default_port = (use_tls && port == 443) || (!use_tls && port == 80);
    let host_header = if is_default_port {
        raw_host.to_string()
    } else {
        format!("{raw_host}:{port}")
    };
    let path_and_query = uri
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    Ok(ParsedCliUrl {
        use_tls,
        host: clean_host,
        host_header,
        port,
        path_and_query,
    })
}

/// Builds the post-quantum hybrid TLS 1.3 `CryptoProvider` (`aws-lc-rs`) with `X25519MLKEM768`
/// strictly prioritized first (`PQ-006`).
pub fn pq_tls_crypto_provider() -> Arc<tokio_rustls::rustls::crypto::CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    let mut ordered = Vec::with_capacity(provider.kx_groups.len() + 1);
    ordered.push(aws_lc_rs::kx_group::X25519MLKEM768);
    for grp in provider.kx_groups {
        if grp.name() != NamedGroup::X25519MLKEM768 {
            ordered.push(grp);
        }
    }
    provider.kx_groups = ordered;
    Arc::new(provider)
}

/// Returns the ordered list of TLS 1.3 key exchange groups configured on `fort-cli` (`PQ-006`).
#[cfg(test)]
pub fn pq_tls_preferred_kx_groups() -> Vec<NamedGroup> {
    pq_tls_crypto_provider()
        .kx_groups
        .iter()
        .map(|g| g.name())
        .collect()
}

/// Builds a TLS 1.3-only `ClientConfig` prioritizing `X25519MLKEM768` with Mozilla `webpki-roots`.
pub fn build_pq_tls_client_config() -> Result<Arc<ClientConfig>> {
    let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let cfg = ClientConfig::builder_with_provider(pq_tls_crypto_provider())
        .with_protocol_versions(&[&tokio_rustls::rustls::version::TLS13])
        .context("failed to configure TLS 1.3 PQ client")?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

fn get_pq_tls_connector() -> Result<TlsConnector> {
    if let Some(c) = PQ_TLS_CONNECTOR.get() {
        return Ok(c.clone());
    }
    let conn = TlsConnector::from(build_pq_tls_client_config()?);
    let _ = PQ_TLS_CONNECTOR.set(conn.clone());
    Ok(conn)
}

/// Executes a bounded HTTP/1.1 or HTTPS (TLS 1.3 + `X25519MLKEM768`) request returning `(status, body)`.
pub async fn http_request_raw(
    method: Method,
    url: &str,
    headers: &[(&str, &str)],
    body: Bytes,
    timeout: Duration,
    max_body_bytes: usize,
    allow_insecure_http: bool,
) -> Result<(u16, Bytes)> {
    let parsed = validate_cli_url(url, allow_insecure_http)?;
    for (k, v) in headers {
        validate_no_control_chars("HTTP header name", k)?;
        validate_no_control_chars("HTTP header value", v)?;
    }

    let fut = async move {
        let mut req_builder = Request::builder()
            .method(method)
            .uri(&parsed.path_and_query)
            .header("host", &parsed.host_header)
            .header("user-agent", concat!("fort-cli/", env!("CARGO_PKG_VERSION")))
            .header("connection", "close");
        for (k, v) in headers {
            let hn = HeaderName::from_bytes(k.as_bytes())
                .with_context(|| format!("invalid HTTP header name '{k}'"))?;
            let hv = HeaderValue::from_str(v)
                .with_context(|| format!("invalid HTTP header value for '{k}'"))?;
            req_builder = req_builder.header(hn, hv);
        }
        let req = req_builder
            .body(Full::new(body))
            .context("failed to construct HTTP request")?;

        let stream = TcpStream::connect((parsed.host.as_str(), parsed.port))
            .await
            .with_context(|| format!("failed to connect to {}:{}", parsed.host, parsed.port))?;

        let resp = if parsed.use_tls {
            let connector = get_pq_tls_connector()?;
            let server_name = ServerName::try_from(parsed.host.clone())
                .map_err(|_| anyhow!("invalid TLS server name '{}'", parsed.host))?;
            let tls_stream = connector
                .connect(server_name, stream)
                .await
                .with_context(|| format!("TLS 1.3 handshake failed for {}", parsed.host))?;
            let (mut sender, conn) =
                hyper::client::conn::http1::handshake(TokioIo::new(tls_stream))
                    .await
                    .context("HTTPS HTTP/1.1 handshake failed")?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            sender
                .send_request(req)
                .await
                .context("HTTPS request failed")?
        } else {
            let (mut sender, conn) =
                hyper::client::conn::http1::handshake(TokioIo::new(stream))
                    .await
                    .context("HTTP/1.1 handshake failed")?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            sender
                .send_request(req)
                .await
                .context("HTTP request failed")?
        };

        let status = resp.status().as_u16();
        let collected = Limited::new(resp.into_body(), max_body_bytes)
            .collect()
            .await
            .map_err(|e| anyhow!("HTTP response body exceeded limit or failed: {e}"))?
            .to_bytes();
        Ok::<(u16, Bytes), anyhow::Error>((status, collected))
    };

    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| anyhow!("HTTP request to {url} timed out after {}s", timeout.as_secs()))?
}

/// Performs a JSON request with arbitrary HTTP method and headers, returning `(status_code, Value)`.
pub async fn http_json_with_headers(
    method: Method,
    url: &str,
    extra_headers: &[(&str, &str)],
    body: Option<&Value>,
) -> Result<(u16, Value)> {
    let mut headers: Vec<(&str, &str)> = Vec::with_capacity(extra_headers.len() + 2);
    headers.push(("accept", "application/json"));
    let body_bytes = if let Some(payload) = body {
        headers.push(("content-type", "application/json"));
        Bytes::from(serde_json::to_vec(payload)?)
    } else {
        Bytes::new()
    };
    headers.extend_from_slice(extra_headers);
    let (status, raw) = http_request_raw(
        method,
        url,
        &headers,
        body_bytes,
        CLI_HTTP_TIMEOUT,
        CLI_HTTP_MAX_BODY_BYTES,
        is_insecure_http_allowed(),
    )
    .await?;
    let trimmed = String::from_utf8_lossy(&raw);
    let parsed: Value = serde_json::from_slice(&raw)
        .unwrap_or_else(|_| json!({ "raw": trimmed.trim() }));
    Ok((status, parsed))
}

pub async fn http_get_json(url: &str) -> Result<Value> {
    let (status, body) = http_request_raw(
        Method::GET,
        url,
        &[("accept", "application/json")],
        Bytes::new(),
        CLI_HTTP_TIMEOUT,
        CLI_HTTP_MAX_BODY_BYTES,
        is_insecure_http_allowed(),
    )
    .await?;
    if !(200..300).contains(&status) {
        return Err(anyhow!(
            "HTTP {status}: {}",
            String::from_utf8_lossy(&body)
        ));
    }
    Ok(serde_json::from_slice(&body)?)
}

pub async fn http_post_json(url: &str, payload: &impl Serialize) -> Result<Value> {
    let bytes = Bytes::from(serde_json::to_vec(payload)?);
    let (status, body) = http_request_raw(
        Method::POST,
        url,
        &[
            ("content-type", "application/json"),
            ("accept", "application/json"),
        ],
        bytes,
        CLI_HTTP_TIMEOUT,
        CLI_HTTP_MAX_BODY_BYTES,
        is_insecure_http_allowed(),
    )
    .await?;
    if !(200..300).contains(&status) {
        return Err(anyhow!(
            "HTTP {status}: {}",
            String::from_utf8_lossy(&body)
        ));
    }
    Ok(serde_json::from_slice(&body)?)
}

pub async fn http_post_binary(url: &str, bytes: Vec<u8>) -> Result<Value> {
    let (status, body) = http_request_raw(
        Method::POST,
        url,
        &[
            ("content-type", "application/octet-stream"),
            ("accept", "application/json"),
        ],
        Bytes::from(bytes),
        CLI_HTTP_TIMEOUT,
        CLI_HTTP_MAX_BODY_BYTES,
        is_insecure_http_allowed(),
    )
    .await?;
    if !(200..300).contains(&status) {
        return Err(anyhow!(
            "HTTP {status}: {}",
            String::from_utf8_lossy(&body)
        ));
    }
    Ok(serde_json::from_slice(&body)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pq006_tls_client_prioritizes_x25519_mlkem768_and_enforces_https_for_non_loopback() {
        let groups = pq_tls_preferred_kx_groups();
        assert_eq!(
            groups.first().copied(),
            Some(NamedGroup::X25519MLKEM768),
            "PQ-006: X25519MLKEM768 MUST be the #1 preferred TLS 1.3 key exchange group"
        );
        // ClientConfig builds cleanly in TLS 1.3-only mode.
        assert!(build_pq_tls_client_config().is_ok());

        // Non-loopback http:// MUST be rejected by default.
        assert!(validate_cli_url("http://rpc.testnet-maranaia.fortitude.grexie.com/status", false).is_err());
        assert!(validate_cli_url("http://203.0.113.10:8545/status", false).is_err());
        // Explicitly opting in allows non-loopback http:// for dev/testing.
        assert!(validate_cli_url("http://203.0.113.10:8545/status", true).is_ok());

        // Loopback http:// and non-loopback https:// are allowed by default.
        let lp = validate_cli_url("http://127.0.0.1:8545/notes?from=0&limit=1000", false).unwrap();
        assert!(!lp.use_tls && lp.port == 8545);
        assert!(validate_cli_url("http://localhost:8545/status", false).is_ok());
        assert!(validate_cli_url("http://[::1]:8545/status", false).is_ok());
        let tls = validate_cli_url("https://fortscan.grexie.com/api/v1/verify", false).unwrap();
        assert!(tls.use_tls && tls.port == 443 && tls.host == "fortscan.grexie.com");

        // NETWORK-011: Reject non-HTTP(S) schemes and CR/LF/NUL control characters.
        assert!(validate_cli_url("file:///etc/passwd", true).is_err());
        assert!(validate_cli_url("https://fortscan.grexie.com/a\noutput=/tmp/pwn", false).is_err());
        assert!(validate_cli_url("https://fortscan.grexie.com/a\r\nX-Injected: 1", false).is_err());
        assert!(validate_no_control_chars("api_key", "fs_live_abc\noutput = /tmp/x").is_err());
    }
}
