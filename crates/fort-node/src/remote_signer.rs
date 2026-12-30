//! Production HTTP/HTTPS Remote Validator Signer client (`Grok NETWORK-004`, `docs/REMOTE-SIGNER.md`).
//!
//! Enables institutional validators to isolate `ML-DSA-65` / `ML-DSA-87` / `SLH-DSA` consensus
//! private keys inside an HSM or dedicated signing enclave while `fort-node` talks to it over
//! HTTPS (or loopback HTTP for co-located enclave proxies) with bearer token authentication and
//! fail-closed signature verification.

use anyhow::{anyhow, bail, ensure, Context, Result};
use fort_crypto::{sha3_256, verify_signature, Address, SigAlg, ValidatorSigner};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

const DEFAULT_REMOTE_SIGNER_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_REMOTE_SIGNER_RESP_BYTES: usize = 64 * 1024;

/// Configuration for [`RemoteHttpSigner`].
#[derive(Debug, Clone)]
pub struct RemoteSignerConfig {
    /// Base URL of the remote signer service (must be `https://...` unless host is loopback).
    pub base_url: String,
    /// Optional bearer token loaded from a mode-0600 file or secret env var.
    pub bearer_token: Option<String>,
    /// Per-RPC connect/read/write timeout (default 5s; fail-closed on timeout).
    pub timeout: Duration,
    /// Optional private CA certificate(s) in PEM format for verifying internal HSM / enclave TLS
    /// endpoints (`NETWORK-005`). When set, replaces public WebPKI roots with the pinned CA bundle.
    pub ca_cert_pem: Option<Vec<u8>>,
    /// Optional mTLS client certificate chain in PEM format (`NETWORK-005`). Must be paired with `client_key_pem`.
    pub client_cert_pem: Option<Vec<u8>>,
    /// Optional mTLS client private key in PEM format (`NETWORK-005`). Must be paired with `client_cert_pem`.
    pub client_key_pem: Option<Vec<u8>>,
}

impl RemoteSignerConfig {
    pub fn new(base_url: impl Into<String>, bearer_token: Option<String>) -> Self {
        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            bearer_token,
            timeout: DEFAULT_REMOTE_SIGNER_TIMEOUT,
            ca_cert_pem: None,
            client_cert_pem: None,
            client_key_pem: None,
        }
    }

    pub fn with_ca_cert_pem(mut self, pem: Vec<u8>) -> Self {
        self.ca_cert_pem = Some(pem);
        self
    }

    pub fn with_client_identity_pem(mut self, cert_pem: Vec<u8>, key_pem: Vec<u8>) -> Self {
        self.client_cert_pem = Some(cert_pem);
        self.client_key_pem = Some(key_pem);
        self
    }

    pub fn load_pem_file(path: &Path) -> Result<Vec<u8>> {
        let raw = std::fs::read(path)
            .with_context(|| format!("failed to read remote signer PEM file {}", path.display()))?;
        ensure!(
            !raw.is_empty(),
            "remote signer PEM file {} is empty",
            path.display()
        );
        Ok(raw)
    }

    pub fn load_token_file(path: &Path) -> Result<String> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read remote signer token file {}", path.display()))?;
        let tok = raw.trim().to_string();
        ensure!(
            !tok.is_empty(),
            "remote signer token file {} is empty",
            path.display()
        );
        Ok(tok)
    }
}

/// Builds the rustls `ClientConfig` supporting optional private CA roots and mTLS client certificates (`NETWORK-005`).
fn build_remote_signer_tls_config(
    cfg: &RemoteSignerConfig,
) -> Result<Arc<tokio_rustls::rustls::ClientConfig>> {
    use tokio_rustls::rustls::pki_types::pem::PemObject;
    use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};

    let mut roots = tokio_rustls::rustls::RootCertStore::empty();
    if let Some(ref ca_pem) = cfg.ca_cert_pem {
        let mut added = 0usize;
        for cert in CertificateDer::pem_slice_iter(ca_pem) {
            let der = cert.context("NETWORK-005: invalid certificate in remote signer CA PEM bundle")?;
            roots
                .add(der)
                .context("NETWORK-005: failed to add remote signer CA certificate to root store")?;
            added += 1;
        }
        ensure!(
            added > 0,
            "NETWORK-005: remote signer CA PEM bundle contained zero valid certificates"
        );
    } else {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }

    let builder = tokio_rustls::rustls::ClientConfig::builder_with_provider(Arc::new(
        tokio_rustls::rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots);

    let client_cfg = match (&cfg.client_cert_pem, &cfg.client_key_pem) {
        (Some(cert_pem), Some(key_pem)) => {
            let mut chain = Vec::new();
            for cert in CertificateDer::pem_slice_iter(cert_pem) {
                chain.push(
                    cert.context("NETWORK-005: invalid certificate in remote signer mTLS client cert PEM")?,
                );
            }
            ensure!(
                !chain.is_empty(),
                "NETWORK-005: remote signer mTLS client cert PEM contained zero certificates"
            );
            let key = PrivateKeyDer::from_pem_slice(key_pem)
                .context("NETWORK-005: invalid private key in remote signer mTLS client key PEM")?;
            builder
                .with_client_auth_cert(chain, key)
                .context("NETWORK-005: failed to configure remote signer mTLS client identity")?
        }
        (None, None) => builder.with_no_client_auth(),
        _ => bail!(
            "NETWORK-005: remote signer mTLS requires BOTH --remote-signer-client-cert and --remote-signer-client-key"
        ),
    };
    Ok(Arc::new(client_cfg))
}

#[derive(Debug, Clone)]
struct ParsedEndpoint {
    use_tls: bool,
    host: String,
    port: u16,
    base_path: String,
    host_header: String,
}

fn parse_endpoint(base_url: &str) -> Result<ParsedEndpoint> {
    let trimmed = base_url.trim().trim_end_matches('/');
    let (use_tls, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r)
    } else {
        bail!("NETWORK-004: remote signer URL must start with https:// (or http:// for loopback)");
    };
    let (authority, base_path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, String::new()),
    };
    ensure!(!authority.is_empty(), "remote signer URL missing host");
    let (host, port) = if authority.starts_with('[') {
        let end = authority
            .find(']')
            .ok_or_else(|| anyhow!("invalid IPv6 host in remote signer URL"))?;
        let h = authority[1..end].to_string();
        let tail = &authority[end + 1..];
        let p = if let Some(ps) = tail.strip_prefix(':') {
            ps.parse::<u16>().context("invalid remote signer port")?
        } else if use_tls {
            443
        } else {
            80
        };
        (h, p)
    } else if let Some((h, ps)) = authority.rsplit_once(':') {
        (
            h.to_string(),
            ps.parse::<u16>().context("invalid remote signer port")?,
        )
    } else {
        (authority.to_string(), if use_tls { 443 } else { 80 })
    };
    if !use_tls {
        let is_loopback = host.eq_ignore_ascii_case("localhost")
            || host
                .parse::<IpAddr>()
                .map(|ip| ip.is_loopback())
                .unwrap_or(false);
        ensure!(
            is_loopback,
            "NETWORK-004: refusing plaintext http:// remote signer to non-loopback host '{host}'; use https://"
        );
    }
    let host_header = if (use_tls && port == 443) || (!use_tls && port == 80) {
        if host.contains(':') {
            format!("[{host}]")
        } else {
            host.clone()
        }
    } else if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    Ok(ParsedEndpoint {
        use_tls,
        host,
        port,
        base_path,
        host_header,
    })
}

#[derive(Debug, Deserialize)]
struct PubkeyResponse {
    address: String,
    sig_alg: String,
    pubkey_hex: String,
}

#[derive(Debug, Serialize)]
struct SignPreimageRequest<'a> {
    preimage_hex: &'a str,
}

#[derive(Debug, Deserialize)]
struct SignPreimageResponse {
    signature_hex: String,
}

fn parse_sig_alg(raw: &str) -> Result<SigAlg> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "ml-dsa-65" | "mldsa65" | "ml_dsa_65" => Ok(SigAlg::MlDsa65),
        "ml-dsa-87" | "mldsa87" | "ml_dsa_87" => Ok(SigAlg::MlDsa87),
        "slh-dsa-shake-128f" | "slh_dsa_shake_128f" | "slh-dsa-sha2-128f" | "slhdsa128f" => {
            Ok(SigAlg::SlhDsaShake128f)
        }
        other => bail!("unsupported remote signer sig_alg '{other}'"),
    }
}

/// Fail-closed remote HTTP/HTTPS `ValidatorSigner` communicating with an external HSM / enclave.
#[derive(Clone)]
pub struct RemoteHttpSigner {
    endpoint: ParsedEndpoint,
    bearer_token: Option<String>,
    timeout: Duration,
    tls_config: Arc<tokio_rustls::rustls::ClientConfig>,
    address: Address,
    sig_alg: SigAlg,
    pubkey: Vec<u8>,
}

impl RemoteHttpSigner {
    /// Connects to the remote signer, queries `GET /v1/pubkey`, verifies that `pubkey`
    /// cryptographically derives `address`, and returns a ready `ValidatorSigner`.
    pub fn connect(cfg: RemoteSignerConfig) -> Result<Self> {
        let endpoint = parse_endpoint(&cfg.base_url)?;
        let tls_config = build_remote_signer_tls_config(&cfg)?;
        let probe = Self {
            endpoint,
            bearer_token: cfg.bearer_token,
            timeout: cfg.timeout,
            tls_config,
            address: Address::ZERO,
            sig_alg: SigAlg::MlDsa65,
            pubkey: Vec::new(),
        };
        let (status, body) = probe.http_request("GET", "/v1/pubkey", None)?;
        ensure!(
            status == 200,
            "NETWORK-004: remote signer GET /v1/pubkey failed with HTTP {status}: {}",
            String::from_utf8_lossy(&body)
        );
        let info: PubkeyResponse =
            serde_json::from_slice(&body).context("invalid remote signer /v1/pubkey JSON")?;
        let sig_alg = parse_sig_alg(&info.sig_alg)?;
        let pubkey = hex::decode(info.pubkey_hex.trim_start_matches("0x"))
            .context("invalid remote signer pubkey_hex")?;
        let parsed_addr = Address::parse(&info.address).context("invalid remote signer address")?;
        let derived_addr = Address::from_pubkey(&pubkey);
        ensure!(
            parsed_addr == derived_addr,
            "NETWORK-004: remote signer address {} != pubkey-derived {}",
            parsed_addr.to_bech32m(),
            derived_addr.to_bech32m()
        );
        Ok(Self {
            address: derived_addr,
            sig_alg,
            pubkey,
            ..probe
        })
    }

    /// Offloads blocking TCP/TLS signer I/O off Tokio multi-thread async worker threads (`NETWORK-005`)
    /// so consensus async tasks are never starved by remote HSM latency.
    fn http_request(
        &self,
        method: &str,
        subpath: &str,
        json_body: Option<&[u8]>,
    ) -> Result<(u16, Vec<u8>)> {
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread {
                return tokio::task::block_in_place(|| {
                    self.http_request_blocking(method, subpath, json_body)
                });
            }
        }
        self.http_request_blocking(method, subpath, json_body)
    }

    fn http_request_blocking(
        &self,
        method: &str,
        subpath: &str,
        json_body: Option<&[u8]>,
    ) -> Result<(u16, Vec<u8>)> {
        let full_path = format!("{}{}", self.endpoint.base_path, subpath);
        let mut req = format!(
            "{method} {full_path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nAccept: application/json\r\n",
            self.endpoint.host_header
        );
        if let Some(ref tok) = self.bearer_token {
            req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
        }
        if let Some(body) = json_body {
            req.push_str(&format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                body.len()
            ));
        }
        req.push_str("\r\n");

        let addr_str = format!("{}:{}", self.endpoint.host, self.endpoint.port);
        let mut addrs = addr_str
            .to_socket_addrs()
            .with_context(|| format!("failed to resolve remote signer {addr_str}"))?;
        let sock = addrs
            .next()
            .ok_or_else(|| anyhow!("no socket address resolved for remote signer {addr_str}"))?;
        let stream = TcpStream::connect_timeout(&sock, self.timeout)
            .with_context(|| format!("failed to connect to remote signer {addr_str}"))?;
        stream.set_read_timeout(Some(self.timeout))?;
        stream.set_write_timeout(Some(self.timeout))?;

        let raw_resp = if self.endpoint.use_tls {
            let server_name = tokio_rustls::rustls::pki_types::ServerName::try_from(
                self.endpoint.host.clone(),
            )
            .map_err(|_| anyhow!("invalid TLS server name '{}'", self.endpoint.host))?;
            let conn = tokio_rustls::rustls::ClientConnection::new(
                self.tls_config.clone(),
                server_name,
            )?;
            let mut tls_stream = tokio_rustls::rustls::StreamOwned::new(conn, stream);
            tls_stream.write_all(req.as_bytes())?;
            if let Some(body) = json_body {
                tls_stream.write_all(body)?;
            }
            tls_stream.flush()?;
            read_bounded(&mut tls_stream, MAX_REMOTE_SIGNER_RESP_BYTES)?
        } else {
            let mut stream = stream;
            stream.write_all(req.as_bytes())?;
            if let Some(body) = json_body {
                stream.write_all(body)?;
            }
            stream.flush()?;
            read_bounded(&mut stream, MAX_REMOTE_SIGNER_RESP_BYTES)?
        };

        parse_http_response(&raw_resp)
    }

    fn sign_checked(
        &self,
        endpoint_path: &str,
        preimage: &[u8],
        allowed_prefixes: &[&[u8]],
    ) -> Result<Vec<u8>> {
        ensure!(
            allowed_prefixes.iter().any(|p| preimage.starts_with(p)),
            "NETWORK-004: remote signer client rejected preimage with unexpected domain prefix for {endpoint_path}"
        );
        let pre_hex = hex::encode(preimage);
        let body = serde_json::to_vec(&SignPreimageRequest {
            preimage_hex: &pre_hex,
        })?;
        let (status, resp_bytes) = self.http_request("POST", endpoint_path, Some(&body))?;
        if status == 409 {
            bail!(
                "NETWORK-004: remote signer refused equivocation (HTTP 409): {}",
                String::from_utf8_lossy(&resp_bytes)
            );
        }
        ensure!(
            status == 200,
            "NETWORK-004: remote signer {endpoint_path} failed with HTTP {status}: {}",
            String::from_utf8_lossy(&resp_bytes)
        );
        let parsed: SignPreimageResponse = serde_json::from_slice(&resp_bytes)
            .with_context(|| format!("invalid remote signer JSON from {endpoint_path}"))?;
        let sig = hex::decode(parsed.signature_hex.trim_start_matches("0x"))
            .context("invalid remote signer signature_hex")?;
        // Fail closed: locally verify the returned PQ signature before returning to consensus!
        let digest = sha3_256(preimage);
        ensure!(
            verify_signature(self.sig_alg, &self.pubkey, &digest, &sig),
            "NETWORK-004: remote signer {endpoint_path} returned an invalid PQ signature"
        );
        Ok(sig)
    }
}

fn read_bounded<R: Read>(reader: &mut R, max_bytes: usize) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                ensure!(
                    buf.len().saturating_add(n) <= max_bytes,
                    "remote signer HTTP response exceeds {max_bytes} bytes"
                );
                buf.extend_from_slice(&chunk[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(buf)
}

/// Strictly decodes an RFC 9112 `Transfer-Encoding: chunked` HTTP/1.1 body bounded by `max_bytes`
/// (`NETWORK-005`), rejecting malformed hex chunk sizes, truncated frames, or oversized payloads.
pub fn decode_chunked_body(raw: &[u8], max_bytes: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let Some(rel_end) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            bail!("NETWORK-005: truncated chunk-size line in HTTP chunked response");
        };
        let size_line = std::str::from_utf8(&raw[pos..pos + rel_end])
            .context("NETWORK-005: non-UTF8 chunk-size line in HTTP chunked response")?;
        // Strip optional RFC 9112 `;chunk-ext` parameters.
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        ensure!(
            !hex_part.is_empty() && hex_part.len() <= 16,
            "NETWORK-005: malformed empty/oversized chunk size '{size_line}'"
        );
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .with_context(|| format!("NETWORK-005: invalid hex chunk size '{hex_part}'"))?;
        pos += rel_end + 2;

        if chunk_len == 0 {
            // Consume optional trailer section terminated by an empty line `\r\n`.
            let rem = &raw[pos..];
            if rem.starts_with(b"\r\n") {
                return Ok(out);
            }
            if rem.windows(4).any(|w| w == b"\r\n\r\n") {
                return Ok(out);
            }
            bail!("NETWORK-005: unterminated chunked trailer section");
        }

        ensure!(
            out.len().saturating_add(chunk_len) <= max_bytes,
            "NETWORK-005: decoded chunked HTTP response exceeds {max_bytes} bytes"
        );
        let data_end = pos
            .checked_add(chunk_len)
            .ok_or_else(|| anyhow!("NETWORK-005: chunk length arithmetic overflow"))?;
        ensure!(
            data_end.checked_add(2).is_some_and(|e| e <= raw.len()),
            "NETWORK-005: truncated chunk payload in HTTP chunked response"
        );
        out.extend_from_slice(&raw[pos..data_end]);
        ensure!(
            &raw[data_end..data_end + 2] == b"\r\n",
            "NETWORK-005: missing CRLF delimiter after chunk payload"
        );
        pos = data_end + 2;
    }
}

pub fn parse_http_response(raw: &[u8]) -> Result<(u16, Vec<u8>)> {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| anyhow!("malformed HTTP response from remote signer (no header delimiter)"))?;
    let head = std::str::from_utf8(&raw[..sep]).context("non-UTF8 HTTP response headers")?;
    let mut lines = head.lines();
    let status_line = lines
        .next()
        .ok_or_else(|| anyhow!("empty HTTP status line from remote signer"))?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| anyhow!("missing HTTP status code in '{status_line}'"))?
        .parse()
        .context("invalid HTTP status code")?;

    let mut is_chunked = false;
    let mut content_length: Option<usize> = None;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let k = name.trim();
            let v = value.trim();
            if k.eq_ignore_ascii_case("transfer-encoding") {
                for tok in v.split(',') {
                    if tok.trim().eq_ignore_ascii_case("chunked") {
                        is_chunked = true;
                    }
                }
            } else if k.eq_ignore_ascii_case("content-length") {
                let parsed = v
                    .parse::<usize>()
                    .with_context(|| format!("NETWORK-005: invalid Content-Length header '{v}'"))?;
                if let Some(prev) = content_length {
                    ensure!(
                        prev == parsed,
                        "NETWORK-005: conflicting duplicate Content-Length headers ({prev} vs {parsed})"
                    );
                }
                content_length = Some(parsed);
            }
        }
    }

    let raw_body = &raw[sep + 4..];
    if is_chunked {
        ensure!(
            content_length.is_none(),
            "NETWORK-005: refusing ambiguous HTTP response with both Transfer-Encoding: chunked and Content-Length"
        );
        let decoded = decode_chunked_body(raw_body, MAX_REMOTE_SIGNER_RESP_BYTES)?;
        return Ok((status, decoded));
    }

    if let Some(cl) = content_length {
        ensure!(
            cl <= MAX_REMOTE_SIGNER_RESP_BYTES,
            "NETWORK-005: Content-Length {cl} exceeds limit {MAX_REMOTE_SIGNER_RESP_BYTES}"
        );
        ensure!(
            raw_body.len() >= cl,
            "NETWORK-005: truncated HTTP body (got {} bytes, expected Content-Length {cl})",
            raw_body.len()
        );
        return Ok((status, raw_body[..cl].to_vec()));
    }

    Ok((status, raw_body.to_vec()))
}

impl ValidatorSigner for RemoteHttpSigner {
    fn address(&self) -> Address {
        self.address
    }

    fn sig_alg(&self) -> SigAlg {
        self.sig_alg
    }

    fn pubkey(&self) -> &[u8] {
        &self.pubkey
    }

    fn sign_bft_vote_preimage(&self, preimage: &[u8]) -> Result<Vec<u8>> {
        self.sign_checked(
            "/v1/sign/bft-vote",
            preimage,
            &[b"fort:bft:vote:v1:", b"fort:bft:vote:v2:", b"fort:bft:vote:v3:"],
        )
    }

    fn sign_bft_proposal_preimage(&self, preimage: &[u8]) -> Result<Vec<u8>> {
        self.sign_checked(
            "/v1/sign/proposal",
            preimage,
            &[b"fort:bft:prop:v1:", b"fort:bft:prop:v2:"],
        )
    }

    fn sign_block_header_preimage(&self, preimage: &[u8]) -> Result<Vec<u8>> {
        self.sign_checked(
            "/v1/sign/proposal",
            preimage,
            &[
                b"fort:blk:hdr:v3:",
                b"fort:blk:hdr:v4:",
                b"fort:blk:hdr:v5:",
                b"fort:blk:hdr:v6:",
                b"fort:blk:hdr:v7:",
            ],
        )
    }

    fn sign_checkpoint_preimage(&self, preimage: &[u8]) -> Result<Vec<u8>> {
        self.sign_checked("/v1/sign/checkpoint", preimage, &[b"fort:ckpt:v2:"])
    }

    fn sign_p2p_transcript(&self, preimage: &[u8]) -> Result<Vec<u8>> {
        self.sign_checked(
            "/v1/sign/p2p-handshake",
            preimage,
            &[
                b"fort:p2p:hello:v3:",
                b"fort:p2p:accept:v3:",
                b"fort:p2p:rekey:init:v1:",
                b"fort:p2p:rekey:ack:v1:",
            ],
        )
    }

    fn sign_snapshot_manifest_preimage(&self, preimage: &[u8]) -> Result<Vec<u8>> {
        self.sign_checked(
            "/v1/sign/snapshot-manifest",
            preimage,
            &[b"fort:snap:fortss01:sig:v1:", b"fort:snap:fortss02:sig:v1:"],
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fort_crypto::PqKeypair;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn remote_http_signer_roundtrip_and_equivocation_fail_closed() {
        let kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let kp_srv = kp.clone();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let expected_token = "test-hsm-token-089";

        let handle = thread::spawn(move || {
            for (i, stream) in listener.incoming().take(3).enumerate() {
                let mut s = stream.unwrap();
                let mut raw = Vec::new();
                let mut chunk = [0u8; 4096];
                let body_start = loop {
                    let n = s.read(&mut chunk).unwrap();
                    assert!(n > 0, "unexpected EOF reading headers on req {i}");
                    raw.extend_from_slice(&chunk[..n]);
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let headers = String::from_utf8_lossy(&raw[..body_start]);
                let content_len: usize = headers
                    .lines()
                    .find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        if k.eq_ignore_ascii_case("content-length") {
                            v.trim().parse().ok()
                        } else {
                            None
                        }
                    })
                    .unwrap_or(0);
                while raw.len() < body_start + content_len {
                    let n = s.read(&mut chunk).unwrap();
                    assert!(n > 0, "unexpected EOF reading body on req {i}");
                    raw.extend_from_slice(&chunk[..n]);
                }
                let req = String::from_utf8_lossy(&raw);
                assert!(
                    req.contains(&format!("Authorization: Bearer {expected_token}")),
                    "missing bearer token on req {i}: {req}"
                );
                if req.starts_with("GET /v1/pubkey ") {
                    let body = serde_json::json!({
                        "address": kp_srv.address().to_bech32m(),
                        "sig_alg": "ml-dsa-65",
                        "pubkey_hex": hex::encode(&kp_srv.pubkey),
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    s.write_all(resp.as_bytes()).unwrap();
                } else if i == 1 {
                    let body_start = req.find("\r\n\r\n").unwrap() + 4;
                    let v: serde_json::Value = serde_json::from_str(&req[body_start..]).unwrap();
                    let pre = hex::decode(v["preimage_hex"].as_str().unwrap()).unwrap();
                    let sig = kp_srv.sign(&sha3_256(&pre)).unwrap();
                    let body = serde_json::json!({ "signature_hex": hex::encode(sig) }).to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    s.write_all(resp.as_bytes()).unwrap();
                } else {
                    let body = r#"{"error":"EquivocationRefused"}"#;
                    let resp = format!(
                        "HTTP/1.1 409 Conflict\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    s.write_all(resp.as_bytes()).unwrap();
                }
            }
        });

        // Non-loopback plaintext HTTP must be refused fail-closed!
        assert!(parse_endpoint("http://signer.example.com:8443").is_err());

        let signer = RemoteHttpSigner::connect(RemoteSignerConfig::new(
            format!("http://{addr}"),
            Some(expected_token.to_string()),
        ))
        .unwrap();
        assert_eq!(signer.address(), kp.address());
        assert_eq!(signer.sig_alg(), SigAlg::MlDsa65);

        let pre = b"fort:bft:vote:v3:test-payload";
        let sig = signer.sign_bft_vote_preimage(pre).unwrap();
        assert!(verify_signature(
            SigAlg::MlDsa65,
            signer.pubkey(),
            &sha3_256(pre),
            &sig
        ));
        // Wrong domain prefix rejected client-side before touching network!
        assert!(signer.sign_bft_vote_preimage(b"fort:blk:hdr:v7:wrong").is_err());
        // HTTP 409 equivocation refusal propagates fail-closed!
        let err = signer.sign_bft_vote_preimage(b"fort:bft:vote:v3:conflict").unwrap_err();
        assert!(format!("{err:#}").contains("HTTP 409"));

        handle.join().unwrap();
    }

    #[test]
    fn network005_chunked_transfer_encoding_and_mtls_validation() {
        // 1. Multi-chunk RFC 9112 response with chunk extension and trailer header
        let chunked_raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: application/json\r\n\r\n\
            a;ext=1\r\n{\"hello\":\"\r\n\
            7\r\nworld\"}\r\n\
            0\r\nX-Trailer: ok\r\n\r\n";
        let (st, body) = parse_http_response(chunked_raw).unwrap();
        assert_eq!(st, 200);
        assert_eq!(body, br#"{"hello":"world"}"#);

        // 2. Reject malformed hex, truncated chunk, and conflicting TE + Content-Length
        assert!(decode_chunked_body(b"ZZ\r\nabc\r\n0\r\n\r\n", 1024).is_err());
        assert!(decode_chunked_body(b"5\r\nabc", 1024).is_err());
        assert!(decode_chunked_body(b"10\r\n0123456789abcdef\r\n0\r\n\r\n", 8).is_err());
        let ambiguous = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n2\r\n{}\r\n0\r\n\r\n";
        assert!(parse_http_response(ambiguous).is_err());

        // 3. Custom CA & mTLS validation fail-closed checks
        let bad_ca = RemoteSignerConfig::new("https://hsm.internal:8443", None)
            .with_ca_cert_pem(b"not a pem".to_vec());
        assert!(build_remote_signer_tls_config(&bad_ca).is_err());

        let mut partial_mtls = RemoteSignerConfig::new("https://hsm.internal:8443", None);
        partial_mtls.client_cert_pem = Some(b"-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----".to_vec());
        assert!(build_remote_signer_tls_config(&partial_mtls).is_err());

        // 4. End-to-end chunked remote signer roundtrip inside multi-thread Tokio runtime (non-starving!)
        let kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let kp_srv = kp.clone();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = thread::spawn(move || {
            for stream in listener.incoming().take(2) {
                let mut s = stream.unwrap();
                let mut raw = Vec::new();
                let mut chunk = [0u8; 4096];
                let body_start = loop {
                    let n = s.read(&mut chunk).unwrap();
                    raw.extend_from_slice(&chunk[..n]);
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let headers = String::from_utf8_lossy(&raw[..body_start]);
                let cl: usize = headers
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length").then(|| v.trim().parse().ok())?
                    })
                    .unwrap_or(0);
                while raw.len() < body_start + cl {
                    let n = s.read(&mut chunk).unwrap();
                    raw.extend_from_slice(&chunk[..n]);
                }
                let req = String::from_utf8_lossy(&raw);
                let json = if req.starts_with("GET /v1/pubkey ") {
                    serde_json::json!({
                        "address": kp_srv.address().to_bech32m(),
                        "sig_alg": "ml-dsa-65",
                        "pubkey_hex": hex::encode(&kp_srv.pubkey),
                    })
                    .to_string()
                } else {
                    let v: serde_json::Value = serde_json::from_str(&req[body_start..]).unwrap();
                    let pre = hex::decode(v["preimage_hex"].as_str().unwrap()).unwrap();
                    let sig = kp_srv.sign(&sha3_256(&pre)).unwrap();
                    serde_json::json!({ "signature_hex": hex::encode(sig) }).to_string()
                };
                let mid = json.len() / 2;
                let (p1, p2) = json.split_at(mid);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n{:x}\r\n{}\r\n0\r\n\r\n",
                    p1.len(),
                    p1,
                    p2.len(),
                    p2
                );
                s.write_all(resp.as_bytes()).unwrap();
            }
        });

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let signer = RemoteHttpSigner::connect(RemoteSignerConfig::new(
                format!("http://{addr}"),
                None,
            ))
            .unwrap();
            let pre = b"fort:bft:vote:v3:chunked-mt-tokio";
            let sig = signer.sign_bft_vote_preimage(pre).unwrap();
            assert!(verify_signature(
                SigAlg::MlDsa65,
                signer.pubkey(),
                &sha3_256(pre),
                &sig
            ));
        });
        srv.join().unwrap();
    }
}
