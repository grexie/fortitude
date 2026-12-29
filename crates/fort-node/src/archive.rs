//! Stateless Historical Block Archiver for Public Requester-Pays S3 Buckets.
//!
//! Root validator nodes on low-memory ECS Fargate tasks do NOT store historical blocks
//! in runtime memory or local EBS/SQLite. Instead, finalized blocks are compressed with
//! gzip and archived asynchronously to a public **Requester Pays** S3 bucket using a tiny,
//! pure-Rust AWS SigV4 client (zero heavy AWS SDK overhead).

use crate::types::Block;
use anyhow::{anyhow, bail, Result};
use bytes::Bytes;
use flate2::{read::GzDecoder, write::GzEncoder, Compression};
use hmac::{Hmac, Mac};
use http::{Method, Request, Response};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::TcpStream;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;

type HmacSha256 = Hmac<Sha256>;

/// Async pluggable archiver invoked after each block commits.
pub trait BlockArchiver: Send + Sync {
    /// Returns `true` iff this archiver actually consumes blocks (so hot commit avoids cloning 100+ MB blocks on `NoopArchiver`).
    fn is_enabled(&self) -> bool {
        false
    }
    /// Non-blocking enqueue of a finalized block for external archival.
    fn enqueue_block(&self, block: Block);
}

/// No-op archiver used in unit tests and local ephemeral devnets.
pub struct NoopArchiver;

impl BlockArchiver for NoopArchiver {
    fn enqueue_block(&self, _block: Block) {}
}

/// Configuration for archiving historical Fortitude blocks to a public Requester-Pays S3 bucket.
#[derive(Clone)]
pub struct S3ArchiveConfig {
    pub bucket: String,
    pub region: String,
    /// Optional custom S3 endpoint (e.g. `http://127.0.0.1:9000` for MinIO/local testing).
    pub endpoint_override: Option<String>,
    pub prefix: String,
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: Option<String>,
    /// Sends `x-amz-request-payer: requester` on bucket requests.
    pub requester_pays: bool,
}

impl std::fmt::Debug for S3ArchiveConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3ArchiveConfig")
            .field("bucket", &self.bucket)
            .field("region", &self.region)
            .field("endpoint_override", &self.endpoint_override)
            .field("prefix", &self.prefix)
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"[REDACTED]")
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("requester_pays", &self.requester_pays)
            .finish()
    }
}

/// RFC 3986 URI path-segment encoder for AWS SigV4 canonical URIs (`[C-H6]`).
fn uri_encode_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for &b in path.as_bytes() {
        let unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/');
        if unreserved {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Strips sensitive headers/CanonicalRequest echoed inside S3 XML errors, returning only `<Code>` and `<Message>` (`[C-H8]`).
fn sanitize_s3_error_xml(body: &[u8]) -> String {
    let text = String::from_utf8_lossy(body);
    let extract = |tag: &str| -> Option<String> {
        let open = format!("<{tag}>");
        let close = format!("</{tag}>");
        let s = text.find(&open)? + open.len();
        let e = text[s..].find(&close)? + s;
        let val = text[s..e].trim();
        if val.is_empty() {
            None
        } else {
            Some(val.chars().take(128).collect())
        }
    };
    match (extract("Code"), extract("Message")) {
        (Some(c), Some(m)) => format!("{c}: {m}"),
        (Some(c), None) => c,
        (None, Some(m)) => m,
        (None, None) => "S3 error (body redacted)".to_string(),
    }
}

/// Parses an AWS ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`) into an `Instant` (`[C-H7]`).
fn parse_iso8601_expiration(s: &str) -> Option<Instant> {
    let clean = s.trim().strip_suffix('Z')?;
    let (date_part, time_part) = clean.split_once('T')?;
    let mut d_it = date_part.split('-');
    let year: i64 = d_it.next()?.parse().ok()?;
    let month: i64 = d_it.next()?.parse().ok()?;
    let day: i64 = d_it.next()?.parse().ok()?;
    let mut t_it = time_part.split(':');
    let hour: u64 = t_it.next()?.parse().ok()?;
    let min: u64 = t_it.next()?.parse().ok()?;
    let sec_str = t_it.next()?.split('.').next()?;
    let sec: u64 = sec_str.parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    // Howard Hinnant inverse UTC calendar -> Unix seconds
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = (if month > 2 { month - 3 } else { month + 9 }) as u64;
    let doy = (153 * mp + 2) / 5 + (day as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + (doe as i64) - 719_468;
    if days < 0 {
        return None;
    }
    let exp_secs = (days as u64)
        .checked_mul(86_400)?
        .checked_add(hour * 3600 + min * 60 + sec)?;
    let now_secs = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    let remaining = exp_secs.saturating_sub(now_secs);
    Some(Instant::now() + Duration::from_secs(remaining))
}

impl S3ArchiveConfig {
    /// Reads S3 Requester-Pays archive configuration from standard environment variables
    /// (`FORT_ARCHIVE_S3_BUCKET`, `AWS_REGION`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`).
    pub fn from_env() -> Option<Self> {
        let bucket = std::env::var("FORT_ARCHIVE_S3_BUCKET").ok()?;
        if bucket.trim().is_empty() {
            return None;
        }
        let region = std::env::var("AWS_REGION")
            .or_else(|_| std::env::var("AWS_DEFAULT_REGION"))
            .unwrap_or_else(|_| "eu-west-2".into());
        let access_key_id = std::env::var("AWS_ACCESS_KEY_ID").unwrap_or_default();
        let secret_access_key = std::env::var("AWS_SECRET_ACCESS_KEY").unwrap_or_default();
        let session_token = std::env::var("AWS_SESSION_TOKEN").ok().filter(|s| !s.is_empty());
        let endpoint_override = std::env::var("FORT_ARCHIVE_S3_ENDPOINT").ok().filter(|s| !s.is_empty());
        let prefix =
            std::env::var("FORT_ARCHIVE_S3_PREFIX").unwrap_or_else(|_| "testnet-v0.6.0".into());
        Some(Self {
            bucket,
            region,
            endpoint_override,
            prefix,
            access_key_id,
            secret_access_key,
            session_token,
            requester_pays: true,
        })
    }

    /// Immutable content-addressed block object key binding `chain_id`, `height`, and `block_hash`
    /// prefix so conflicting producers never overwrite each other's archived blocks (`[P1-13]`).
    pub fn block_object_key(&self, chain_id: u64, height: u64, block_hash: &[u8; 32]) -> String {
        let hash8 = hex::encode(&block_hash[..4]);
        let p = self.prefix.trim_matches('/');
        if p.is_empty() {
            format!("blocks/{chain_id}/{height:012}-{hash8}.block.json.gz")
        } else {
            format!("{p}/blocks/{chain_id}/{height:012}-{hash8}.block.json.gz")
        }
    }

    pub fn header_object_key(&self, chain_id: u64, height: u64, block_hash: &[u8; 32]) -> String {
        let hash8 = hex::encode(&block_hash[..4]);
        let p = self.prefix.trim_matches('/');
        if p.is_empty() {
            format!("headers/{chain_id}/{height:012}-{hash8}.header.json")
        } else {
            format!("{p}/headers/{chain_id}/{height:012}-{hash8}.header.json")
        }
    }

    /// Resolves `(connect_host_port, signed_host_header, canonical_uri, use_tls)` cleanly via
    /// `http::Uri` supporting IPv6, custom base paths, RFC 3986 path encoding, and default port stripping (`[C-H6]`).
    fn resolve_endpoint(&self, key: &str) -> Result<(String, u16, String, String, bool)> {
        let clean_key = key.trim_start_matches('/');
        if let Some(ref ep) = self.endpoint_override {
            let uri: http::Uri = ep
                .trim_end_matches('/')
                .parse()
                .map_err(|e| anyhow!("invalid S3 endpoint_override '{ep}': {e}"))?;
            let scheme = uri.scheme_str().unwrap_or("https");
            let use_tls = match scheme {
                "https" => true,
                "http" => false,
                other => bail!("unsupported S3 endpoint scheme '{other}'"),
            };
            let auth = uri
                .authority()
                .ok_or_else(|| anyhow!("S3 endpoint_override missing host authority"))?;
            let host_only = auth.host().to_string();
            let default_port = if use_tls { 443u16 } else { 80u16 };
            let port = auth.port_u16().unwrap_or(default_port);
            let signed_host = if port == default_port {
                host_only.clone()
            } else {
                format!("{host_only}:{port}")
            };
            let base_path = uri.path().trim_matches('/');
            let raw_path = if base_path.is_empty() {
                format!("/{}/{}", self.bucket, clean_key)
            } else {
                format!("/{}/{}/{}", base_path, self.bucket, clean_key)
            };
            let canonical_uri = uri_encode_path(&raw_path);
            let connect_host = host_only.trim_start_matches('[').trim_end_matches(']').to_string();
            return Ok((connect_host, port, signed_host, canonical_uri, use_tls));
        }
        let host = format!("{}.s3.{}.amazonaws.com", self.bucket, self.region);
        let canonical_uri = uri_encode_path(&format!("/{clean_key}"));
        Ok((host.clone(), 443, host, canonical_uri, true))
    }
}

/// Asynchronous background S3 Requester-Pays block archiver with durable retry backlog
/// (persists failed/pending blocks to `FORT_ARCHIVE_BACKLOG_DIR` if set and retries with backoff
/// instead of silently dropping notifications — `[P1-13]`).
pub struct S3RequesterPaysArchiver {
    tx: tokio::sync::mpsc::Sender<Block>,
    backlog_dir: Option<std::path::PathBuf>,
}

impl S3RequesterPaysArchiver {
    pub fn spawn(cfg: S3ArchiveConfig) -> Arc<Self> {
        let backlog_dir = std::env::var("FORT_ARCHIVE_BACKLOG_DIR")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(std::path::PathBuf::from);
        if let Some(ref dir) = backlog_dir {
            let _ = std::fs::create_dir_all(dir);
        }
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Block>(1024);
        let worker_backlog = backlog_dir.clone();
        tokio::spawn(async move {
            let mut retry_queue: std::collections::VecDeque<(Block, u32)> =
                std::collections::VecDeque::new();
            // Replay any persisted backlog files from disk on restart — preserving files on disk
            // until remote S3 upload returns HTTP 2xx acknowledgement (`[P1-13]`)!
            if let Some(ref dir) = worker_backlog {
                if let Ok(entries) = std::fs::read_dir(dir) {
                    let mut paths: Vec<std::path::PathBuf> =
                        entries.flatten().map(|e| e.path()).collect();
                    paths.sort();
                    for p in paths {
                        if let Ok(gz) = std::fs::read(&p) {
                            if let Ok(blk) = decode_archived_block_gz(&gz) {
                                retry_queue.push_back((blk, 0));
                            }
                        }
                    }
                }
            }
            let mut retry_tick = tokio::time::interval(std::time::Duration::from_secs(5));
            loop {
                tokio::select! {
                    maybe_blk = rx.recv() => {
                        let Some(block) = maybe_blk else { break };
                        if let Err(e) = upload_block_to_s3(&cfg, &block).await {
                            tracing::warn!(height = block.header.height, "S3 archive upload failed; queuing retry: {e}");
                            if retry_queue.len() < 512 {
                                retry_queue.push_back((block, 1));
                            }
                        } else if let Some(ref dir) = worker_backlog {
                            let h = block.header.block_hash();
                            let p = dir.join(format!("{:012}-{}.block.json.gz", block.header.height, hex::encode(&h[..4])));
                            let _ = std::fs::remove_file(p);
                        }
                    }
                    _ = retry_tick.tick(), if !retry_queue.is_empty() => {
                        if let Some((blk, attempts)) = retry_queue.pop_front() {
                            if let Err(e) = upload_block_to_s3(&cfg, &blk).await {
                                if attempts < 10 {
                                    tracing::warn!(height = blk.header.height, attempts, "S3 archive retry failed: {e}");
                                    retry_queue.push_back((blk, attempts + 1));
                                } else {
                                    tracing::error!(height = blk.header.height, "S3 archive exhausted retries; keeping backlog file if enabled");
                                }
                            } else if let Some(ref dir) = worker_backlog {
                                let h = blk.header.block_hash();
                                let p = dir.join(format!("{:012}-{}.block.json.gz", blk.header.height, hex::encode(&h[..4])));
                                let _ = std::fs::remove_file(p);
                            }
                        }
                    }
                }
            }
        });
        Arc::new(Self { tx, backlog_dir })
    }
}

impl BlockArchiver for S3RequesterPaysArchiver {
    fn is_enabled(&self) -> bool {
        true
    }
    fn enqueue_block(&self, block: Block) {
        if let Some(ref dir) = self.backlog_dir {
            if let Ok(gz) = encode_archived_block_gz(&block) {
                let h = block.header.block_hash();
                let p = dir.join(format!(
                    "{:012}-{}.block.json.gz",
                    block.header.height,
                    hex::encode(&h[..4])
                ));
                if let Err(e) = std::fs::write(&p, gz) {
                    tracing::error!(path = %p.display(), "failed to persist archive backlog block: {e}");
                }
            }
        }
        if let Err(e) = self.tx.try_send(block) {
            tracing::warn!("S3 archive channel full (persisted to backlog if configured): {e}");
        }
    }
}

/// Compresses a `Block` to deterministic gzip JSON bytes for S3 archival.
pub fn encode_archived_block_gz(block: &Block) -> Result<Vec<u8>> {
    let raw = serde_json::to_vec(block)?;
    let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(&raw)?;
    Ok(enc.finish()?)
}

/// Decodes a gzipped historical `Block` fetched from the public Requester-Pays S3 archive,
/// strictly bounded by `ARCHIVE_LIMIT` to prevent gzip-bomb OOM (`[NODE-H04]`).
pub fn decode_archived_block_gz(gz: &[u8]) -> Result<Block> {
    let mut dec = GzDecoder::new(gz);
    let mut raw = Vec::new();
    (&mut dec)
        .take(crate::packed::ARCHIVE_LIMIT as u64 + 1)
        .read_to_end(&mut raw)?;
    if raw.len() > crate::packed::ARCHIVE_LIMIT {
        bail!(
            "decompressed archived block exceeds ARCHIVE_LIMIT ({} bytes)",
            crate::packed::ARCHIVE_LIMIT
        );
    }
    Ok(serde_json::from_slice(&raw)?)
}

/// Loads all archived `*.block.json.gz` files from a local archive/backlog directory,
/// returning them sorted by ascending block height for cold continuity-verified restore (`[P1-13]`).
pub fn load_archive_dir(dir: &std::path::Path) -> Result<Vec<Block>> {
    let mut blocks = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let p = entry?.path();
        if p.file_name()
            .and_then(|n| n.to_str())
            .map(|n| n.ends_with(".block.json.gz"))
            .unwrap_or(false)
        {
            let gz = std::fs::read(&p)?;
            blocks.push(decode_archived_block_gz(&gz)?);
        }
    }
    blocks.sort_by_key(|b| b.header.height);
    Ok(blocks)
}

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC key");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

fn utc_amz_timestamps() -> (String, String) {
    // Pure integer UTC calendar conversion (Howard Hinnant algorithm) — zero chrono dependency!
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let days = (secs / 86_400) as i64;
    let sod = secs % 86_400;
    let hour = sod / 3600;
    let min = (sod % 3600) / 60;
    let sec = sod % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    let date_stamp = format!("{year:04}{m:02}{d:02}");
    let amz_date = format!("{date_stamp}T{hour:02}{min:02}{sec:02}Z");
    (amz_date, date_stamp)
}

/// Resolved temporary or static AWS SigV4 credentials (`v0.6.0` pure-Rust S3 transport).
#[derive(Clone)]
struct ResolvedAwsCreds {
    access_key_id: String,
    secret_access_key: String,
    session_token: Option<String>,
    expires_at: Option<Instant>,
}

impl std::fmt::Debug for ResolvedAwsCreds {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedAwsCreds")
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"[REDACTED]")
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

enum IamCredCacheEntry {
    Valid(ResolvedAwsCreds),
    UnavailableUntil(Instant),
}

static CACHED_IAM_CREDS: OnceLock<Mutex<Option<IamCredCacheEntry>>> = OnceLock::new();
static S3_TLS_CONNECTOR: OnceLock<TlsConnector> = OnceLock::new();

fn invalidate_cached_iam_creds() {
    if let Some(m) = CACHED_IAM_CREDS.get() {
        *m.lock().unwrap() = None;
    }
}

fn s3_tls_connector() -> Result<TlsConnector> {
    if let Some(c) = S3_TLS_CONNECTOR.get() {
        return Ok(c.clone());
    }
    let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    #[allow(deprecated)]
    let provider = tokio_rustls::rustls::crypto::ring::default_provider();
    let cfg = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let conn = TlsConnector::from(Arc::new(cfg));
    let _ = S3_TLS_CONNECTOR.set(conn.clone());
    Ok(conn)
}

async fn send_http1_plain(host: &str, port: u16, req: Request<Full<Bytes>>) -> Result<Response<Incoming>> {
    let stream = TcpStream::connect((host, port)).await?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    Ok(sender.send_request(req).await?)
}

async fn send_s3_request_direct(
    connect_host: &str,
    port: u16,
    use_tls: bool,
    req: Request<Full<Bytes>>,
) -> Result<Response<Incoming>> {
    let stream = TcpStream::connect((connect_host, port)).await?;
    if use_tls {
        let connector = s3_tls_connector()?;
        let server_name = ServerName::try_from(connect_host.to_string())
            .map_err(|_| anyhow!("invalid S3 TLS server name '{connect_host}'"))?;
        let tls_stream = connector.connect(server_name, stream).await?;
        let (mut sender, conn) =
            hyper::client::conn::http1::handshake(TokioIo::new(tls_stream)).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        Ok(sender.send_request(req).await?)
    } else {
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        Ok(sender.send_request(req).await?)
    }
}

/// Validates that an ECS/IMDS metadata credential URI is strictly `http` to loopback or `169.254.170.2` (`[C-M1]`).
fn parse_safe_metadata_uri(full_uri: &str) -> Option<(String, u16, String, String)> {
    let uri: http::Uri = full_uri.parse().ok()?;
    if uri.scheme_str()? != "http" {
        return None;
    }
    let auth = uri.authority()?;
    let host_raw = auth.host();
    let host_unbracketed = host_raw.trim_start_matches('[').trim_end_matches(']');
    let allowed = if host_unbracketed.eq_ignore_ascii_case("localhost") {
        true
    } else if let Ok(ip) = host_unbracketed.parse::<std::net::IpAddr>() {
        ip.is_loopback() || ip == std::net::IpAddr::V4(std::net::Ipv4Addr::new(169, 254, 170, 2))
    } else {
        false
    };
    if !allowed {
        return None;
    }
    let port = auth.port_u16().unwrap_or(80);
    let host_hdr = if port == 80 {
        host_raw.to_string()
    } else {
        format!("{host_raw}:{port}")
    };
    let path_and_query = uri
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    Some((host_unbracketed.to_string(), port, host_hdr, path_and_query))
}

fn is_valid_imds_token_or_role(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 256
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'/' | b'?' | b'#' | b'\\'))
}

/// Resolves AWS credentials in strict priority order:
/// 1. Explicit `S3ArchiveConfig` keys (`AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY`)
/// 2. ECS Task IAM Role (`AWS_CONTAINER_CREDENTIALS_RELATIVE_URI` / `FULL_URI`, SSRF-checked)
/// 3. EC2 IMDSv2 (`169.254.169.254` session token + role credentials, negatively cached on absence)
/// 4. `None` (unsigned anonymous GET for public buckets)
async fn resolve_aws_credentials(cfg: &S3ArchiveConfig) -> Result<Option<ResolvedAwsCreds>> {
    if !cfg.access_key_id.is_empty() && !cfg.secret_access_key.is_empty() {
        return Ok(Some(ResolvedAwsCreds {
            access_key_id: cfg.access_key_id.clone(),
            secret_access_key: cfg.secret_access_key.clone(),
            session_token: cfg.session_token.clone(),
            expires_at: None,
        }));
    }
    let cache = CACHED_IAM_CREDS.get_or_init(|| Mutex::new(None));
    {
        let guard = cache.lock().unwrap();
        match guard.as_ref() {
            Some(IamCredCacheEntry::Valid(cached)) => {
                if cached
                    .expires_at
                    .map(|exp| Instant::now() + Duration::from_secs(60) < exp)
                    .unwrap_or(true)
                {
                    return Ok(Some(cached.clone()));
                }
            }
            Some(IamCredCacheEntry::UnavailableUntil(until)) if Instant::now() < *until => {
                return Ok(None);
            }
            _ => {}
        }
    }

    let parse_creds_json = |bytes: &[u8]| -> Option<ResolvedAwsCreds> {
        let v: serde_json::Value = serde_json::from_slice(bytes).ok()?;
        let ak = v.get("AccessKeyId")?.as_str()?.to_string();
        let sk = v.get("SecretAccessKey")?.as_str()?.to_string();
        let tok = v.get("Token").and_then(|x| x.as_str()).map(String::from);
        let expires_at = v
            .get("Expiration")
            .and_then(|x| x.as_str())
            .and_then(parse_iso8601_expiration)
            .or_else(|| Some(Instant::now() + Duration::from_secs(300)));
        Some(ResolvedAwsCreds {
            access_key_id: ak,
            secret_access_key: sk,
            session_token: tok,
            expires_at,
        })
    };

    // 1. ECS Task IAM Role (`AWS_CONTAINER_CREDENTIALS_RELATIVE_URI` or `FULL_URI`)
    if let Ok(rel) = std::env::var("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI") {
        if rel.starts_with('/') && !rel.contains('\r') && !rel.contains('\n') {
            let req = Request::builder()
                .method(Method::GET)
                .uri(&rel)
                .header("host", "169.254.170.2")
                .header("connection", "close")
                .body(Full::new(Bytes::new()))?;
            let fetched = tokio::time::timeout(Duration::from_secs(3), async {
                let resp = send_http1_plain("169.254.170.2", 80, req).await?;
                if !resp.status().is_success() {
                    bail!("ECS metadata status {}", resp.status());
                }
                let col = Limited::new(resp.into_body(), 64 * 1024)
                    .collect()
                    .await
                    .map_err(|_| anyhow!("ECS metadata body error"))?;
                Ok::<_, anyhow::Error>(col.to_bytes())
            })
            .await;
            if let Ok(Ok(bytes)) = fetched {
                if let Some(creds) = parse_creds_json(&bytes) {
                    *cache.lock().unwrap() = Some(IamCredCacheEntry::Valid(creds.clone()));
                    return Ok(Some(creds));
                }
            }
        }
    } else if let Ok(full_uri) = std::env::var("AWS_CONTAINER_CREDENTIALS_FULL_URI") {
        if let Some((host, port, host_hdr, path_q)) = parse_safe_metadata_uri(&full_uri) {
            let mut builder = Request::builder()
                .method(Method::GET)
                .uri(&path_q)
                .header("host", &host_hdr)
                .header("connection", "close");
            if let Ok(auth) = std::env::var("AWS_CONTAINER_AUTHORIZATION_TOKEN") {
                builder = builder.header("authorization", auth);
            }
            if let Ok(req) = builder.body(Full::new(Bytes::new())) {
                let fetched = tokio::time::timeout(Duration::from_secs(3), async {
                    let resp = send_http1_plain(&host, port, req).await?;
                    if !resp.status().is_success() {
                        bail!("ECS full URI status {}", resp.status());
                    }
                    let col = Limited::new(resp.into_body(), 64 * 1024)
                        .collect()
                        .await
                        .map_err(|_| anyhow!("ECS full URI body error"))?;
                    Ok::<_, anyhow::Error>(col.to_bytes())
                })
                .await;
                if let Ok(Ok(bytes)) = fetched {
                    if let Some(creds) = parse_creds_json(&bytes) {
                        *cache.lock().unwrap() = Some(IamCredCacheEntry::Valid(creds.clone()));
                        return Ok(Some(creds));
                    }
                }
            }
        }
    }

    // 2. EC2 IMDSv2 (`169.254.169.254` token + security-credentials — all reads bounded by timeouts!)
    let imds_result = tokio::time::timeout(Duration::from_secs(3), async {
        let tok_req = Request::builder()
            .method(Method::PUT)
            .uri("/latest/api/token")
            .header("host", "169.254.169.254")
            .header("x-aws-ec2-metadata-token-ttl-seconds", "21600")
            .header("connection", "close")
            .body(Full::new(Bytes::new()))?;
        let tok_resp = send_http1_plain("169.254.169.254", 80, tok_req).await?;
        if !tok_resp.status().is_success() {
            bail!("IMDSv2 token HTTP {}", tok_resp.status());
        }
        let tok_col = Limited::new(tok_resp.into_body(), 4096)
            .collect()
            .await
            .map_err(|_| anyhow!("IMDSv2 token read failed"))?;
        let imds_tok = String::from_utf8_lossy(&tok_col.to_bytes()).trim().to_string();
        if !is_valid_imds_token_or_role(&imds_tok) {
            bail!("invalid IMDSv2 token characters");
        }
        let role_req = Request::builder()
            .method(Method::GET)
            .uri("/latest/meta-data/iam/security-credentials/")
            .header("host", "169.254.169.254")
            .header("x-aws-ec2-metadata-token", &imds_tok)
            .header("connection", "close")
            .body(Full::new(Bytes::new()))?;
        let role_resp = send_http1_plain("169.254.169.254", 80, role_req).await?;
        if !role_resp.status().is_success() {
            bail!("IMDSv2 role list HTTP {}", role_resp.status());
        }
        let role_col = Limited::new(role_resp.into_body(), 4096)
            .collect()
            .await
            .map_err(|_| anyhow!("IMDSv2 role read failed"))?;
        let role_name = String::from_utf8_lossy(&role_col.to_bytes())
            .lines()
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        if !is_valid_imds_token_or_role(&role_name) {
            bail!("invalid IMDSv2 role name");
        }
        let cred_req = Request::builder()
            .method(Method::GET)
            .uri(format!("/latest/meta-data/iam/security-credentials/{role_name}"))
            .header("host", "169.254.169.254")
            .header("x-aws-ec2-metadata-token", &imds_tok)
            .header("connection", "close")
            .body(Full::new(Bytes::new()))?;
        let cred_resp = send_http1_plain("169.254.169.254", 80, cred_req).await?;
        if !cred_resp.status().is_success() {
            bail!("IMDSv2 creds HTTP {}", cred_resp.status());
        }
        let cred_col = Limited::new(cred_resp.into_body(), 64 * 1024)
            .collect()
            .await
            .map_err(|_| anyhow!("IMDSv2 creds read failed"))?;
        Ok::<_, anyhow::Error>(cred_col.to_bytes())
    })
    .await;

    if let Ok(Ok(bytes)) = imds_result {
        if let Some(creds) = parse_creds_json(&bytes) {
            *cache.lock().unwrap() = Some(IamCredCacheEntry::Valid(creds.clone()));
            return Ok(Some(creds));
        }
    }

    // [C-H7] Negatively cache absent IMDS for 60s so non-AWS environments don't burn 3s per call!
    *cache.lock().unwrap() = Some(IamCredCacheEntry::UnavailableUntil(
        Instant::now() + Duration::from_secs(60),
    ));
    Ok(None)
}

/// Builds an AWS SigV4 signed HTTP request (`PUT` or `GET`) for S3 with optional Requester-Pays header.
pub fn build_sigv4_s3_request(
    cfg: &S3ArchiveConfig,
    method: Method,
    key: &str,
    content_type: Option<&str>,
    body: Vec<u8>,
) -> Result<Request<Full<Bytes>>> {
    build_sigv4_s3_request_ex(cfg, method, key, content_type, None, None, body)
}

/// Extended AWS SigV4 request builder supporting optional `Range` and `Content-Encoding` headers (`v0.6.0`).
pub fn build_sigv4_s3_request_ex(
    cfg: &S3ArchiveConfig,
    method: Method,
    key: &str,
    content_type: Option<&str>,
    content_encoding: Option<&str>,
    range: Option<&str>,
    body: Vec<u8>,
) -> Result<Request<Full<Bytes>>> {
    let (_connect_host, _port, host, canonical_uri, _use_tls) = cfg.resolve_endpoint(key)?;
    let payload_hash = sha256_hex(&body);
    let (amz_date, date_stamp) = utc_amz_timestamps();

    let mut headers: Vec<(&str, String)> = vec![
        ("host", host.clone()),
        ("x-amz-content-sha256", payload_hash.clone()),
        ("x-amz-date", amz_date.clone()),
    ];
    if let Some(ct) = content_type {
        headers.push(("content-type", ct.trim().to_string()));
    }
    if let Some(ce) = content_encoding {
        headers.push(("content-encoding", ce.trim().to_string()));
    }
    if let Some(r) = range {
        headers.push(("range", r.trim().to_string()));
    }
    if cfg.requester_pays {
        headers.push(("x-amz-request-payer", "requester".to_string()));
    }
    if let Some(ref token) = cfg.session_token {
        headers.push(("x-amz-security-token", token.clone()));
    }
    headers.sort_by(|a, b| a.0.cmp(b.0));

    let canonical_headers: String = headers
        .iter()
        .map(|(k, v)| format!("{k}:{v}\n"))
        .collect();
    let signed_headers: String = headers
        .iter()
        .map(|(k, _)| *k)
        .collect::<Vec<_>>()
        .join(";");

    let canonical_request = format!(
        "{}\n{}\n\n{}\n{}\n{}",
        method.as_str(),
        canonical_uri,
        canonical_headers,
        signed_headers,
        payload_hash
    );
    let scope = format!("{date_stamp}/{}/s3/aws4_request", cfg.region);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );

    let k_date = hmac_sha256(
        format!("AWS4{}", cfg.secret_access_key).as_bytes(),
        date_stamp.as_bytes(),
    );
    let k_region = hmac_sha256(&k_date, cfg.region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
        cfg.access_key_id
    );

    let mut req = Request::builder()
        .method(method)
        .uri(&canonical_uri)
        .header("host", &host)
        .header("connection", "close")
        .header("x-amz-content-sha256", &payload_hash)
        .header("x-amz-date", &amz_date)
        .header("authorization", &authorization);
    if let Some(r) = range {
        req = req.header("range", r);
    }
    if cfg.requester_pays {
        req = req.header("x-amz-request-payer", "requester");
    }
    if let Some(ref token) = cfg.session_token {
        req = req.header("x-amz-security-token", token);
    }
    if let Some(ct) = content_type {
        req = req.header("content-type", ct);
    }
    if let Some(ce) = content_encoding {
        req = req.header("content-encoding", ce);
    }
    Ok(req.body(Full::new(Bytes::from(body)))?)
}

fn build_unsigned_s3_get(cfg: &S3ArchiveConfig, key: &str, range: Option<&str>) -> Result<Request<Full<Bytes>>> {
    let (_connect_host, _port, host, canonical_uri, _use_tls) = cfg.resolve_endpoint(key)?;
    let mut req = Request::builder()
        .method(Method::GET)
        .uri(&canonical_uri)
        .header("host", &host)
        .header("connection", "close");
    if let Some(r) = range {
        req = req.header("range", r);
    }
    Ok(req.body(Full::new(Bytes::new()))?)
}

// A height boundary permits gradual rollout without rewriting any old object.
// Unset means legacy layout. All archive readers must be upgraded before enabling.
fn packed_at(height: u64) -> Result<bool> {
    match std::env::var("FORT_PACKED_ARCHIVE_FROM_HEIGHT") {
        Err(std::env::VarError::NotPresent) => Ok(false),
        value => {
            let first = value?.parse::<u64>()?;
            if first == 0 { bail!("packed archive activation requires a positive height"); }
            Ok(height >= first)
        }
    }
}

fn storage_key(cfg: &S3ArchiveConfig, chain: u64, h: u64, hash: &[u8; 32], packed: bool) -> String {
    if packed {
        let p = cfg.prefix.trim_matches('/');
        if p.is_empty() {
            format!("packed-v1/{chain}/{h:012}-{}.fort", hex::encode(hash))
        } else {
            format!("{p}/packed-v1/{chain}/{h:012}-{}.fort", hex::encode(hash))
        }
    } else {
        cfg.block_object_key(chain, h, hash)
    }
}

/// Pure-Rust HTTPS/HTTP SigV4 S3 upload (`v0.6.0` — zero `aws` CLI subprocesses!).
async fn upload_block_to_s3(cfg: &S3ArchiveConfig, block: &Block) -> Result<()> {
    let packed = packed_at(block.header.height)?;
    let payload = if packed {
        crate::packed::encode_archive(block.clone())?
    } else {
        encode_archived_block_gz(block)?
    };
    let block_hash = block.header.block_hash();
    let key = storage_key(cfg, block.header.chain_id, block.header.height, &block_hash, packed);
    let (connect_host, port, _host, _uri, use_tls) = cfg.resolve_endpoint(&key)?;
    // Legacy `.block.json.gz` objects use `application/gzip` (matching `mixed_format_archive` contract!).
    let mime = if packed {
        "application/vnd.fortitude.archive-v1"
    } else {
        "application/gzip"
    };

    for attempt in 0..2u8 {
        let creds = resolve_aws_credentials(cfg)
            .await?
            .ok_or_else(|| anyhow!("S3 PUT {key} requires AWS credentials (env, ECS Task IAM, or EC2 IMDSv2)"))?;
        let mut eff_cfg = cfg.clone();
        eff_cfg.access_key_id = creds.access_key_id;
        eff_cfg.secret_access_key = creds.secret_access_key;
        eff_cfg.session_token = creds.session_token;

        let req = build_sigv4_s3_request_ex(
            &eff_cfg,
            Method::PUT,
            &key,
            Some(mime),
            None,
            None,
            payload.clone(),
        )?;
        let resp = tokio::time::timeout(
            Duration::from_secs(30),
            send_s3_request_direct(&connect_host, port, use_tls, req),
        )
        .await
        .map_err(|_| anyhow!("S3 PUT {key} timed out"))??;
        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }
        // [C-H7] On HTTP 403 with rotated IAM credentials, invalidate cache and retry once!
        if status == http::StatusCode::FORBIDDEN && attempt == 0 && cfg.access_key_id.is_empty() {
            invalidate_cached_iam_creds();
            continue;
        }
        let err_body = tokio::time::timeout(
            Duration::from_secs(5),
            Limited::new(resp.into_body(), 4096).collect(),
        )
        .await
        .ok()
        .and_then(|r| r.ok())
        .map(|c| sanitize_s3_error_xml(&c.to_bytes()))
        .unwrap_or_else(|| "error body unavailable".to_string());
        bail!("S3 PUT {key} failed with HTTP {status}: {err_body}");
    }
    bail!("S3 PUT {key} failed after credential refresh retry")
}

/// Downloads and verifies a content-addressed archived `Block` from S3 / HTTP object storage (`[P1-13]`, `v0.6.0` pure-Rust HTTPS SigV4!).
/// Verifies `block.header.chain_id == chain_id`, `block.header.height == height`, and exact
/// `block.header.block_hash() == *expected_block_hash` before returning!
pub async fn fetch_archived_block_from_s3(
    cfg: &S3ArchiveConfig,
    chain_id: u64,
    height: u64,
    expected_block_hash: &[u8; 32],
) -> Result<Block> {
    let packed = packed_at(height)?;
    let key = storage_key(cfg, chain_id, height, expected_block_hash, packed);
    let (connect_host, port, _host, _uri, use_tls) = cfg.resolve_endpoint(&key)?;
    // Inclusive range requesting at most 1 extra byte so oversize objects fail closed (`[NODE-H04]`).
    let range_hdr = format!("bytes=0-{}", crate::packed::ARCHIVE_LIMIT);

    let mut payload_opt: Option<Vec<u8>> = None;
    for attempt in 0..2u8 {
        let req = if let Some(creds) = resolve_aws_credentials(cfg).await? {
            let mut eff_cfg = cfg.clone();
            eff_cfg.access_key_id = creds.access_key_id;
            eff_cfg.secret_access_key = creds.secret_access_key;
            eff_cfg.session_token = creds.session_token;
            build_sigv4_s3_request_ex(&eff_cfg, Method::GET, &key, None, None, Some(&range_hdr), Vec::new())?
        } else {
            build_unsigned_s3_get(cfg, &key, Some(&range_hdr))?
        };

        let fetch_res = tokio::time::timeout(Duration::from_secs(30), async {
            let resp = send_s3_request_direct(&connect_host, port, use_tls, req).await?;
            let status = resp.status();
            if status == http::StatusCode::FORBIDDEN && attempt == 0 && cfg.access_key_id.is_empty() {
                return Ok::<std::result::Result<Vec<u8>, http::StatusCode>, anyhow::Error>(Err(status));
            }
            if !matches!(status, http::StatusCode::OK | http::StatusCode::PARTIAL_CONTENT) {
                bail!("S3 GET {key} failed with HTTP {status}");
            }
            let bytes = Limited::new(resp.into_body(), crate::packed::ARCHIVE_LIMIT)
                .collect()
                .await
                .map_err(|_| anyhow!("archive response exceeded ARCHIVE_LIMIT or failed"))?
                .to_bytes()
                .to_vec();
            Ok(Ok(bytes))
        })
        .await
        .map_err(|_| anyhow!("S3 GET {key} timed out"))??;

        match fetch_res {
            Ok(bytes) => {
                payload_opt = Some(bytes);
                break;
            }
            Err(_) => {
                invalidate_cached_iam_creds();
                continue;
            }
        }
    }
    let payload = payload_opt.ok_or_else(|| anyhow!("S3 GET {key} failed after credential refresh"))?;

    let block = if packed {
        crate::packed::decode_archive(&payload)?
    } else {
        decode_archived_block_gz(&payload)?
    };
    if block.header.chain_id != chain_id || block.header.height != height {
        bail!(
            "archived block metadata mismatch: expected chain {chain_id} height {height}, got {} {}",
            block.header.chain_id,
            block.header.height
        );
    }
    let actual_hash = block.header.block_hash();
    if actual_hash != *expected_block_hash {
        bail!(
            "archived block hash mismatch at height {height}: expected {}, got {}",
            hex::encode(expected_block_hash),
            hex::encode(actual_hash)
        );
    }
    Ok(block)
}

/// Walks backwards from `(tip_height, tip_block_hash)` down to `min_height` (inclusive) against
/// a remote S3/HTTP block archive, verifying every `parent_hash` link and returning ascending blocks (`[P1-13]`).
pub async fn fetch_archived_chain_range(
    cfg: &S3ArchiveConfig,
    chain_id: u64,
    min_height: u64,
    tip_height: u64,
    tip_block_hash: [u8; 32],
) -> Result<Vec<Block>> {
    if min_height == 0 || tip_height < min_height {
        return Ok(Vec::new());
    }
    let mut rev_blocks = Vec::with_capacity(((tip_height - min_height + 1) as usize).min(1024));
    let mut cur_h = tip_height;
    let mut cur_hash = tip_block_hash;
    while cur_h >= min_height {
        let blk = fetch_archived_block_from_s3(cfg, chain_id, cur_h, &cur_hash).await?;
        let parent = blk.header.parent_hash;
        rev_blocks.push(blk);
        if cur_h == min_height {
            break;
        }
        cur_h -= 1;
        cur_hash = parent;
    }
    rev_blocks.reverse();
    Ok(rev_blocks)
}

// ================================================================================================
// FIP-108 + FIP-113 Fresh-Client Certified Archive Range Verification (`[A11]`)
// ================================================================================================

/// One chunk Merkle proof leaf + bottom-up SHA3-256 sibling path against a shard root.
#[derive(Debug, Clone)]
pub struct ArchiveChunkProof {
    pub chunk_index: u32,
    pub chunk_bytes: Vec<u8>,
    pub steps: Vec<(bool, [u8; 32])>,
}

/// Self-contained untrusted archive range response verified by a fresh client holding ONLY
/// `(trusted_roster, expected_chain_id, expected_genesis_hash, min_quorum, cert)` (`[A11]`).
#[derive(Debug, Clone)]
pub struct CertifiedArchiveRangeResponse {
    /// Exact 1,072-byte FIP-108 v2 manifest body.
    pub manifest_body: Vec<u8>,
    /// Registry contract address holding the certified manifest digest in its storage SMT.
    pub registry_address: fort_crypto::Address,
    /// Registry contract account state whose `storage_root` is proved into `cert.roots.accounts_root`.
    pub registry_account: fort_state::Account,
    /// Contract storage key under `registry_address` mapped to `manifest_digest`.
    pub manifest_storage_key: Vec<u8>,
    /// Inner SMT proof proving `(manifest_storage_key -> manifest_digest)` in `registry_account.storage_root`.
    pub storage_proof: Vec<(bool, [u8; 32])>,
    /// Outer SMT proof proving `(registry_address -> registry_account.commitment())` in `cert.roots.accounts_root`.
    pub account_proof: Vec<(bool, [u8; 32])>,
    /// Claimed provider ID, shard index, sector offset, and byte range interval.
    pub provider: [u8; 32],
    pub shard_index: u16,
    pub sector_offset: u64,
    pub range_offset: u64,
    pub range_length: u64,
    pub requested_bytes: Vec<u8>,
    pub chunks: Vec<ArchiveChunkProof>,
}

/// Verifies a bottom-up SHA3-256 Sparse Merkle Trie inclusion proof (`fort:smt:leaf:v2:` / `node:v2:`).
pub fn verify_smt_proof_hashed(
    key_hash: &[u8; 32],
    value_hash: &[u8; 32],
    steps: &[(bool, [u8; 32])],
    expected_root: &[u8; 32],
) -> bool {
    let mut lb = Vec::with_capacity(81);
    lb.extend_from_slice(b"fort:smt:leaf:v2:");
    lb.extend_from_slice(key_hash);
    lb.extend_from_slice(value_hash);
    let mut cur = fort_crypto::sha3_256(&lb);
    for &(is_right_sibling, sib) in steps {
        let mut nb = Vec::with_capacity(81);
        nb.extend_from_slice(b"fort:smt:node:v2:");
        if is_right_sibling {
            nb.extend_from_slice(&cur);
            nb.extend_from_slice(&sib);
        } else {
            nb.extend_from_slice(&sib);
            nb.extend_from_slice(&cur);
        }
        cur = fort_crypto::sha3_256(&nb);
    }
    &cur == expected_root
}

/// Verifies an index-bound FIP-113 chunk Merkle proof (`fort:fip113:lf:` / `nd1:`, `[NODE-C03]`).
/// Enforces `is_right_sibling == (((chunk_index >> level) & 1) == 0)` at every level,
/// rejects out-of-range `chunk_index` bits above `steps.len()`, and verifies `steps.len() == expected_depth`
/// when `expected_depth` is supplied.
pub fn verify_fip113_chunk_proof(
    chunk_index: u32,
    chunk_bytes: &[u8],
    steps: &[(bool, [u8; 32])],
    expected_depth: Option<usize>,
    expected_shard_root: &[u8; 32],
) -> bool {
    if let Some(depth) = expected_depth {
        if steps.len() != depth {
            return false;
        }
    }
    if steps.len() > 31 || (u64::from(chunk_index) >> steps.len()) != 0 {
        return false;
    }
    let mut lb = Vec::with_capacity(16 + chunk_bytes.len());
    lb.extend_from_slice(b"fort:fip113:lf:");
    lb.extend_from_slice(chunk_bytes);
    let mut cur = fort_crypto::sha3_256(&lb);
    for (level, &(is_right_sibling, sib)) in steps.iter().enumerate() {
        let expected_is_right = ((chunk_index >> level) & 1) == 0;
        if is_right_sibling != expected_is_right {
            return false;
        }
        let mut nb = Vec::with_capacity(80);
        nb.extend_from_slice(b"fort:fip113:nd1:");
        if is_right_sibling {
            nb.extend_from_slice(&cur);
            nb.extend_from_slice(&sib);
        } else {
            nb.extend_from_slice(&sib);
            nb.extend_from_slice(&cur);
        }
        cur = fort_crypto::sha3_256(&nb);
    }
    &cur == expected_shard_root
}

/// Fresh-client end-to-end verifier (`FIP-108` + `FIP-113`, `[A11]`, `[NODE-C03]`) enforcing:
/// 1. Non-circular publication order: `manifest.end_height <= manifest.certified_checkpoint_height < cert_reg.height`.
/// 2. Valid quorum finality certificate `cert_reg` against `trusted_roster`, `expected_chain_id`, `expected_genesis_hash`.
/// 3. Unified state root recomputation (`accounts_root`, `note_root`, `nullifier_root` -> `state_root`).
/// 4. Pinned `expected_registry_address` (and optional canonical `expected_manifest_storage_key`) +
///    2-level SMT inclusion into `cert_reg.roots.accounts_root`.
/// 5. Exact placement match at canonical FIP-108 offsets (`shard_roots=352`, `providers=672`, `offsets=992`)
///    and valid erasure parameters (`k > 0 && k <= n && n <= 10`).
/// 6. Index-bound chunk Merkle proofs against `shard_roots[shard_index]`, exact `chunk_bytes` length for all
///    non-final chunks, and exact extracted byte interval match.
#[allow(clippy::too_many_arguments)]
pub fn verify_certified_archive_range_fresh(
    trusted_roster: &[fort_crypto::Address],
    expected_chain_id: u64,
    expected_genesis_hash: [u8; 32],
    min_quorum: usize,
    expected_registry_address: fort_crypto::Address,
    expected_manifest_storage_key: Option<&[u8]>,
    cert_reg: &crate::sync::FinalityCertificate,
    resp: &CertifiedArchiveRangeResponse,
) -> Result<[u8; 32], &'static str> {
    if resp.registry_address != expected_registry_address {
        return Err("response registry_address does not match pinned ArchiveRegistry address");
    }
    if let Some(expected_key) = expected_manifest_storage_key {
        if resp.manifest_storage_key.as_slice() != expected_key {
            return Err("response manifest_storage_key does not match expected canonical key");
        }
    }
    if !cert_reg.verify(
        expected_chain_id,
        expected_genesis_hash,
        Some(trusted_roster),
        min_quorum,
    ) {
        return Err("registry finality certificate failed quorum/signature verification");
    }
    let all_v11_plus = !cert_reg.attestations.is_empty()
        && cert_reg
            .attestations
            .iter()
            .all(|a| a.protocol_version >= crate::upgrade::PROTOCOL_VERSION_V11_GENESIS_ECON);
    if !all_v11_plus {
        let recomputed_state_root = fort_state::compute_unified_state_root(
            &cert_reg.roots.accounts_root,
            &cert_reg.roots.note_root,
            &cert_reg.roots.nullifier_root,
        );
        if recomputed_state_root != cert_reg.roots.state_root {
            return Err("registry checkpoint roots fail unified state_root recomputation");
        }
    } else if cert_reg.roots.state_root == [0u8; 32] {
        return Err("registry checkpoint state_root must be non-zero");
    }
    let body = &resp.manifest_body;
    if body.len() != 1072 {
        return Err("FIP-108 manifest body must be exactly 1,072 bytes");
    }
    let m_chain_id = u64::from_le_bytes(body[0..8].try_into().unwrap());
    let m_genesis = &body[8..40];
    let _start_h = u64::from_le_bytes(body[48..56].try_into().unwrap());
    let end_h = u64::from_le_bytes(body[56..64].try_into().unwrap());
    let compressed_len = u64::from_le_bytes(body[264..272].try_into().unwrap());
    let k = u16::from_le_bytes(body[272..274].try_into().unwrap());
    let n = u16::from_le_bytes(body[274..276].try_into().unwrap());
    let chunk_bytes = u32::from_le_bytes(body[276..280].try_into().unwrap()) as usize;
    let seg_ckpt_h = u64::from_le_bytes(body[280..288].try_into().unwrap());
    if m_chain_id != expected_chain_id || m_genesis != expected_genesis_hash.as_slice() {
        return Err("manifest network identity mismatch");
    }
    if end_h > seg_ckpt_h || seg_ckpt_h >= cert_reg.height {
        return Err("manifest violates non-circular publication order (end_height <= seg_ckpt < reg_height)");
    }
    if k == 0 || k > n || n > 10 {
        return Err("invalid erasure coding parameters (require 0 < k <= n <= 10)");
    }
    if chunk_bytes == 0 || compressed_len == 0 || resp.shard_index >= n {
        return Err("invalid chunk size, compressed_len, or shard index out of bounds");
    }
    let stripe_bytes = u64::from(k)
        .checked_mul(chunk_bytes as u64)
        .ok_or("stripe size overflow")?;
    let chunks_per_shard = compressed_len.div_ceil(stripe_bytes).max(1);
    let expected_depth = chunks_per_shard.next_power_of_two().trailing_zeros() as usize;

    let mut m_in = Vec::with_capacity(24 + 1072);
    m_in.extend_from_slice(b"fort:fip108:manifest:v2:");
    m_in.extend_from_slice(body);
    let manifest_digest = fort_crypto::sha3_256(&m_in);

    // Level 1: contract storage SMT -> registry_account.storage_root
    if !verify_smt_proof_hashed(
        &fort_state::smt_key_hash(&resp.manifest_storage_key),
        &fort_state::smt_value_hash(&manifest_digest),
        &resp.storage_proof,
        &resp.registry_account.storage_root,
    ) {
        return Err("manifest digest failed contract storage SMT proof");
    }
    // Level 2: accounts SMT -> cert_reg.roots.accounts_root
    if !verify_smt_proof_hashed(
        &fort_state::smt_key_hash(resp.registry_address.as_bytes()),
        &resp.registry_account.commitment(),
        &resp.account_proof,
        &cert_reg.roots.accounts_root,
    ) {
        return Err("registry account failed accounts_root SMT proof");
    }

    let si = resp.shard_index as usize;
    let r_off = 352 + si * 32;
    let p_off = 352 + 320 + si * 32;
    let o_off = 352 + 640 + si * 8;
    let expected_shard_root: [u8; 32] = body[r_off..r_off + 32].try_into().unwrap();
    let expected_provider: [u8; 32] = body[p_off..p_off + 32].try_into().unwrap();
    let expected_offset = u64::from_le_bytes(body[o_off..o_off + 8].try_into().unwrap());
    if resp.provider != expected_provider {
        return Err("provider does not match certified manifest assignment");
    }
    if resp.sector_offset != expected_offset {
        return Err("sector offset does not match certified manifest placement");
    }
    if resp.range_length == 0 || resp.range_length as usize != resp.requested_bytes.len() {
        return Err("invalid range length");
    }

    let mut chunk_map = std::collections::BTreeMap::new();
    for ch in &resp.chunks {
        if u64::from(ch.chunk_index) >= chunks_per_shard {
            return Err("chunk_index exceeds manifest shard chunk count");
        }
        let is_final_chunk = u64::from(ch.chunk_index) + 1 == chunks_per_shard;
        if (!is_final_chunk && ch.chunk_bytes.len() != chunk_bytes)
            || (is_final_chunk && (ch.chunk_bytes.is_empty() || ch.chunk_bytes.len() > chunk_bytes))
        {
            return Err("invalid chunk byte length");
        }
        if !verify_fip113_chunk_proof(
            ch.chunk_index,
            &ch.chunk_bytes,
            &ch.steps,
            Some(expected_depth),
            &expected_shard_root,
        ) {
            return Err("chunk failed index-bound FIP-113 Merkle proof");
        }
        if chunk_map.insert(ch.chunk_index, ch.chunk_bytes.as_slice()).is_some() {
            return Err("duplicate chunk_index in response");
        }
    }

    let r_start = resp.range_offset as usize;
    let r_end = r_start.checked_add(resp.range_length as usize).ok_or("range overflow")?;
    let first_chunk = (r_start / chunk_bytes) as u32;
    let last_chunk = ((r_end - 1) / chunk_bytes) as u32;
    let mut assembled = Vec::with_capacity(resp.range_length as usize);
    for ci in first_chunk..=last_chunk {
        let Some(cbytes) = chunk_map.get(&ci) else {
            return Err("missing chunk proof for requested interval");
        };
        if ci < last_chunk && cbytes.len() != chunk_bytes {
            return Err("non-final chunk has truncated length");
        }
        let c_start = (ci as usize) * chunk_bytes;
        let s_start = r_start.saturating_sub(c_start);
        let s_end = (r_end - c_start).min(cbytes.len());
        if s_start >= s_end || s_end > cbytes.len() {
            return Err("chunk slice out of bounds");
        }
        assembled.extend_from_slice(&cbytes[s_start..s_end]);
    }
    if assembled != resp.requested_bytes {
        return Err("reconstructed bytes do not match requested_bytes");
    }
    Ok(manifest_digest)
}

// ================================================================================================
// FIP-108 Deterministic Compression, Canonical 1,072B Manifest, Cauchy 6-of-10 & FIP-113 Helpers
// ================================================================================================

/// Compresses bytes using deterministic `gzip-deterministic-v1` (`mtime=0`, `os=255`, default level)
/// so identical input bytes yield bit-for-bit identical compressed segments across hosts/runs (`[A11]`).
pub fn compress_fip108_deterministic_v1(raw: &[u8]) -> Result<Vec<u8>> {
    let mut enc = flate2::GzBuilder::new()
        .mtime(0)
        .operating_system(255)
        .write(Vec::new(), Compression::default());
    enc.write_all(raw)?;
    Ok(enc.finish()?)
}

/// Decompresses a `gzip-deterministic-v1` segment with a strict output size cap (`[A11]`).
pub fn decompress_fip108_deterministic_v1(gz: &[u8], max_uncompressed_bytes: usize) -> Result<Vec<u8>> {
    let mut dec = GzDecoder::new(gz);
    let mut out = Vec::new();
    let mut limited = dec.by_ref().take((max_uncompressed_bytes as u64).saturating_add(1));
    limited.read_to_end(&mut out)?;
    if out.len() > max_uncompressed_bytes {
        bail!(
            "decompressed FIP-108 segment exceeds max_uncompressed_bytes ({max_uncompressed_bytes})"
        );
    }
    Ok(out)
}

/// Computes the SHA3-256 FIP-108 v2 manifest digest over `b"fort:fip108:manifest:v2:" || body`.
pub fn compute_fip108_manifest_digest(body: &[u8]) -> Result<[u8; 32]> {
    if body.len() != 1072 {
        bail!("FIP-108 manifest body must be exactly 1,072 bytes, got {}", body.len());
    }
    let mut pre = Vec::with_capacity(24 + 1072);
    pre.extend_from_slice(b"fort:fip108:manifest:v2:");
    pre.extend_from_slice(body);
    Ok(fort_crypto::sha3_256(&pre))
}

/// Parameters for building a canonical 1,072-byte FIP-108 v2 `ArchiveSegmentManifest`.
#[derive(Debug, Clone)]
pub struct Fip108ManifestParams {
    pub chain_id: u64,
    pub genesis_hash: [u8; 32],
    pub codec_version: u32,
    /// `1` = `gzip-deterministic-v1`.
    pub compression_id: u32,
    pub start_height: u64,
    pub end_height: u64,
    pub first_block_hash: [u8; 32],
    pub last_block_hash: [u8; 32],
    pub end_roots: fort_state::StateRoots,
    pub uncompressed_len: u64,
    pub compressed_len: u64,
    pub k: u16,
    pub n: u16,
    pub chunk_bytes: u32,
    pub certified_checkpoint_height: u64,
    pub certified_checkpoint_hash: [u8; 32],
    pub segment_root: [u8; 32],
    pub shard_roots: [[u8; 32]; 10],
    pub assigned_providers: [[u8; 32]; 10],
    pub sector_offsets: [u64; 10],
}

/// Encodes the exact 1,072-byte FIP-108 v2 `ArchiveSegmentManifest` body (`shard_roots=352`,
/// `providers=672`, `offsets=992`).
pub fn build_fip108_manifest_v2(p: &Fip108ManifestParams) -> Vec<u8> {
    let mut b = Vec::with_capacity(1072);
    b.extend_from_slice(&p.chain_id.to_le_bytes());
    b.extend_from_slice(&p.genesis_hash);
    b.extend_from_slice(&p.codec_version.to_le_bytes());
    b.extend_from_slice(&p.compression_id.to_le_bytes());
    b.extend_from_slice(&p.start_height.to_le_bytes());
    b.extend_from_slice(&p.end_height.to_le_bytes());
    b.extend_from_slice(&p.first_block_hash);
    b.extend_from_slice(&p.last_block_hash);
    b.extend_from_slice(&p.end_roots.state_root);
    b.extend_from_slice(&p.end_roots.accounts_root);
    b.extend_from_slice(&p.end_roots.note_root);
    b.extend_from_slice(&p.end_roots.nullifier_root);
    b.extend_from_slice(&p.uncompressed_len.to_le_bytes());
    b.extend_from_slice(&p.compressed_len.to_le_bytes());
    b.extend_from_slice(&p.k.to_le_bytes());
    b.extend_from_slice(&p.n.to_le_bytes());
    b.extend_from_slice(&p.chunk_bytes.to_le_bytes());
    b.extend_from_slice(&p.certified_checkpoint_height.to_le_bytes());
    b.extend_from_slice(&p.certified_checkpoint_hash);
    b.extend_from_slice(&p.segment_root);
    for r in &p.shard_roots {
        b.extend_from_slice(r);
    }
    for prov in &p.assigned_providers {
        b.extend_from_slice(prov);
    }
    for off in &p.sector_offsets {
        b.extend_from_slice(&off.to_le_bytes());
    }
    debug_assert_eq!(b.len(), 1072);
    b
}

#[inline]
fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            p ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    p
}

#[inline]
fn gf256_inv(a: u8) -> u8 {
    let (mut r, mut base, mut exp) = (1u8, a, 254u8);
    while exp > 0 {
        if (exp & 1) != 0 {
            r = gf256_mul(r, base);
        }
        base = gf256_mul(base, base);
        exp >>= 1;
    }
    r
}

fn cauchy_row_6(row_idx: usize) -> [u8; 6] {
    let mut r = [0u8; 6];
    if row_idx < 6 {
        r[row_idx] = 1;
    } else {
        for c in 0..6 {
            r[c] = gf256_inv(((row_idx + 1) ^ (16 + c)) as u8);
        }
    }
    r
}

/// Systematic Cauchy Reed-Solomon encoder (`k = 6`, `n = 10`) over GF(256) (`[A11]`, `[A12]`).
pub fn cauchy_encode_6_10(data: &[Vec<u8>; 6]) -> [Vec<u8>; 10] {
    let len = data[0].len();
    std::array::from_fn(|row| {
        if row < 6 {
            return data[row].clone();
        }
        let coef = cauchy_row_6(row);
        let mut out = vec![0u8; len];
        for i in 0..len {
            let mut v = 0u8;
            for c in 0..6 {
                v ^= gf256_mul(coef[c], data[c][i]);
            }
            out[i] = v;
        }
        out
    })
}

/// Systematic Cauchy Reed-Solomon decoder (`k = 6`, `n = 10`) over GF(256) (`[A11]`, `[A12]`).
pub fn cauchy_decode_6_10(surviving: &[(usize, Vec<u8>)]) -> Result<[Vec<u8>; 6]> {
    if surviving.len() < 6 {
        bail!("need at least 6 distinct surviving shards, got {}", surviving.len());
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut picked = Vec::with_capacity(6);
    for (idx, bytes) in surviving {
        if *idx < 10 && seen.insert(*idx) {
            picked.push((*idx, bytes.as_slice()));
            if picked.len() == 6 {
                break;
            }
        }
    }
    if picked.len() < 6 {
        bail!("need 6 distinct valid shard indices in 0..10");
    }
    let len = picked[0].1.len();
    for &(_, s) in &picked[1..] {
        if s.len() != len {
            bail!("surviving shard lengths differ");
        }
    }
    let mut a: [[u8; 6]; 6] = std::array::from_fn(|r| cauchy_row_6(picked[r].0));
    let mut inv = [[0u8; 6]; 6];
    for i in 0..6 {
        inv[i][i] = 1;
    }
    for col in 0..6 {
        let pivot = (col..6)
            .find(|&r| a[r][col] != 0)
            .ok_or_else(|| anyhow!("singular Cauchy matrix"))?;
        a.swap(col, pivot);
        inv.swap(col, pivot);
        let f = gf256_inv(a[col][col]);
        for j in 0..6 {
            a[col][j] = gf256_mul(a[col][j], f);
            inv[col][j] = gf256_mul(inv[col][j], f);
        }
        for r in 0..6 {
            if r != col && a[r][col] != 0 {
                let d = a[r][col];
                for j in 0..6 {
                    a[r][j] ^= gf256_mul(d, a[col][j]);
                    inv[r][j] ^= gf256_mul(d, inv[col][j]);
                }
            }
        }
    }
    Ok(std::array::from_fn(|c| {
        let mut out = vec![0u8; len];
        for i in 0..len {
            let mut v = 0u8;
            for r in 0..6 {
                v ^= gf256_mul(inv[c][r], picked[r].1[i]);
            }
            out[i] = v;
        }
        out
    }))
}

/// Computes the FIP-113 chunk Merkle root (`fort:fip113:lf:` / `fort:fip113:nd1:`) and leaf hashes.
pub fn fip113_merkle_root_chunks(data: &[u8], chunk_size: usize) -> ([u8; 32], Vec<[u8; 32]>) {
    let safe_chunk = chunk_size.max(1);
    let leaves: Vec<[u8; 32]> = data
        .chunks(safe_chunk)
        .map(|c| {
            let mut b = Vec::with_capacity(16 + c.len());
            b.extend_from_slice(b"fort:fip113:lf:");
            b.extend_from_slice(c);
            fort_crypto::sha3_256(&b)
        })
        .collect();
    if leaves.is_empty() {
        return ([0u8; 32], leaves);
    }
    let mut level = leaves.clone();
    while level.len() > 1 {
        let mut next = Vec::with_capacity((level.len() + 1) / 2);
        let mut i = 0;
        while i < level.len() {
            let l = level[i];
            let r = if i + 1 < level.len() { level[i + 1] } else { l };
            let mut b = Vec::with_capacity(80);
            b.extend_from_slice(b"fort:fip113:nd1:");
            b.extend_from_slice(&l);
            b.extend_from_slice(&r);
            next.push(fort_crypto::sha3_256(&b));
            i += 2;
        }
        level = next;
    }
    (level[0], leaves)
}

/// Builds a bottom-up FIP-113 chunk Merkle inclusion proof for leaf index `idx`.
pub fn fip113_build_chunk_proof(leaves: &[[u8; 32]], mut idx: usize) -> Vec<(bool, [u8; 32])> {
    let mut level = leaves.to_vec();
    let mut proof = Vec::new();
    while level.len() > 1 {
        let is_right = (idx & 1) == 0;
        let sib = if is_right {
            if idx + 1 < level.len() { level[idx + 1] } else { level[idx] }
        } else {
            level[idx - 1]
        };
        proof.push((is_right, sib));
        let mut next = Vec::with_capacity((level.len() + 1) / 2);
        let mut i = 0;
        while i < level.len() {
            let l = level[i];
            let r = if i + 1 < level.len() { level[i + 1] } else { l };
            let mut b = Vec::with_capacity(80);
            b.extend_from_slice(b"fort:fip113:nd1:");
            b.extend_from_slice(&l);
            b.extend_from_slice(&r);
            next.push(fort_crypto::sha3_256(&b));
            i += 2;
        }
        level = next;
        idx /= 2;
    }
    proof
}

// ================================================================================================
// FIP-108 + FIP-111 Durable Archive Repair Coordinator, Pruning Floor & Appeals (`[A12]`)
// ================================================================================================

/// Canonical state namespace for durable FIP-111 archive repair & appeal records.
pub fn fip111_repair_registry_address() -> fort_crypto::Address {
    fort_crypto::Address(fort_crypto::sha3_256(b"fort:fip111:repair-registry:v2"))
}

/// Verified shard placement attributed to a distinct provider & endpoint (`[A12]`).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct VerifiedShardPlacement {
    pub shard_index: u16,
    pub provider_id: [u8; 32],
    pub provider_pubkey: Vec<u8>,
    pub endpoint_url: String,
    pub shard_root: [u8; 32],
    pub verified_epoch: u64,
    pub seal_confirm_sig: Option<Vec<u8>>,
}

/// Signed seal confirmation produced by a spare provider after writing & fsyncing a repaired shard.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct ShardSealConfirmation {
    pub segment_id: [u8; 32],
    pub shard_index: u16,
    pub provider_id: [u8; 32],
    pub shard_root: [u8; 32],
    pub sealed_epoch: u64,
    pub signature: Vec<u8>,
}

impl ShardSealConfirmation {
    pub fn digest(&self) -> [u8; 32] {
        let mut b = Vec::with_capacity(28 + 32 + 2 + 32 + 32 + 8);
        b.extend_from_slice(b"fort:fip111:repair-confirm:v1:");
        b.extend_from_slice(&self.segment_id);
        b.extend_from_slice(&self.shard_index.to_le_bytes());
        b.extend_from_slice(&self.provider_id);
        b.extend_from_slice(&self.shard_root);
        b.extend_from_slice(&self.sealed_epoch.to_le_bytes());
        fort_crypto::sha3_256(&b)
    }

    pub fn verify(&self, pubkey: &[u8]) -> bool {
        fort_crypto::verify_signature(
            fort_crypto::SigAlg::MlDsa65,
            pubkey,
            &self.digest(),
            &self.signature,
        )
    }
}

/// Pruning floor state persisted atomically across restart (`[A12]`).
#[derive(Debug, Clone, Copy, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub enum PruningFloorState {
    HaltedBelowVerifiedFloor,
    /// Legacy value. Reading it never grants permission to prune.
    PruningAllowed,
    HaltedPendingSeal,
}

/// Pinned by the loss assessment, before validating submitted appeal evidence.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RequiredAppeal {
    pub challenge_id: [u8; 32],
    pub challenger_id: [u8; 32],
    pub digest: [u8; 32],
}

/// Trusted assignment and loss record for one 6-of-10 recovery.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RecoveryPlan {
    pub segment_id: [u8; 32],
    pub roots: [[u8; 32]; 10],
    pub failed: std::collections::BTreeMap<u16, [u8; 32]>,
    pub required_appeals: Vec<RequiredAppeal>,
    pub detected_epoch: u64,
    pub deadline_epoch: u64,
}

/// Recorded repair job tracking loss detection, failed provider, spare replacement, and deadline.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct ShardRepairJob {
    pub segment_id: [u8; 32],
    pub shard_index: u16,
    pub failed_provider_id: [u8; 32],
    pub spare_provider_id: [u8; 32],
    pub detected_epoch: u64,
    pub deadline_epoch: u64,
    pub completed_epoch: Option<u64>,
    pub repair_confirm_digest: [u8; 32],
}

/// Dual-signed, bounds-checked, restart-persisted FIP-111 `AppealRecord` (`fort:fip111:appeal:v3:`).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct ArchiveAppealRecord {
    pub segment_id: [u8; 32],
    pub challenge_id: [u8; 32],
    pub challenger_pubkey: Vec<u8>,
    pub provider_pubkey: Vec<u8>,
    pub shard_index: u16,
    pub shard_len: u64,
    pub range_offset: u64,
    pub range_len: u64,
    pub request_epoch: u64,
    pub deadline_epoch: u64,
    pub response_digest: [u8; 32],
    pub recorded_outcome: String,
    pub challenger_sig: Vec<u8>,
    pub provider_sig: Vec<u8>,
}

impl ArchiveAppealRecord {
    pub fn digest(&self) -> [u8; 32] {
        let mut b = Vec::with_capacity(224 + self.recorded_outcome.len());
        b.extend_from_slice(b"fort:fip111:appeal:v3:");
        b.extend_from_slice(&self.segment_id);
        b.extend_from_slice(&self.challenge_id);
        b.extend_from_slice(&fort_crypto::sha3_256(&self.challenger_pubkey));
        b.extend_from_slice(&fort_crypto::sha3_256(&self.provider_pubkey));
        b.extend_from_slice(&self.shard_index.to_le_bytes());
        b.extend_from_slice(&self.shard_len.to_le_bytes());
        b.extend_from_slice(&self.range_offset.to_le_bytes());
        b.extend_from_slice(&self.range_len.to_le_bytes());
        b.extend_from_slice(&self.request_epoch.to_le_bytes());
        b.extend_from_slice(&self.deadline_epoch.to_le_bytes());
        b.extend_from_slice(&self.response_digest);
        b.extend_from_slice(self.recorded_outcome.as_bytes());
        fort_crypto::sha3_256(&b)
    }

    pub fn verify_bounds_and_sigs(&self) -> bool {
        if self.challenger_pubkey == self.provider_pubkey || self.shard_index >= 10
            || self.range_len == 0 || self.deadline_epoch < self.request_epoch
        {
            return false;
        }
        let Some(end) = self.range_offset.checked_add(self.range_len) else {
            return false;
        };
        if end > self.shard_len {
            return false;
        }
        let d = self.digest();
        fort_crypto::verify_signature(
            fort_crypto::SigAlg::MlDsa65,
            &self.challenger_pubkey,
            &d,
            &self.challenger_sig,
        ) && fort_crypto::verify_signature(
            fort_crypto::SigAlg::MlDsa65,
            &self.provider_pubkey,
            &d,
            &self.provider_sig,
        )
    }
}

/// Durable coordinator persisting verified shard placements, repair jobs, pruning floor state,
/// and dual-signed appeals atomically in `Arc<dyn StateProvider>` (`[A12]`).
pub struct ArchiveRepairCoordinator {
    provider: Arc<dyn fort_state::StateProvider>,
    reg_addr: fort_crypto::Address,
}

impl ArchiveRepairCoordinator {
    pub fn new(provider: Arc<dyn fort_state::StateProvider>) -> Self {
        Self {
            provider,
            reg_addr: fip111_repair_registry_address(),
        }
    }

    fn seg_key(prefix: &[u8], seg_id: &[u8; 32]) -> Vec<u8> {
        let mut k = Vec::with_capacity(prefix.len() + 32);
        k.extend_from_slice(prefix);
        k.extend_from_slice(seg_id);
        k
    }

    pub fn save_placements(
        &self,
        segment_id: &[u8; 32],
        placements: &[VerifiedShardPlacement],
        min_k: usize,
    ) -> Result<PruningFloorState> {
        if min_k != 6 { bail!("unsupported archive threshold"); }
        // Placements alone are not an atomic recovery record.
        let state = PruningFloorState::HaltedBelowVerifiedFloor;
        let mut batch = fort_state::StateWriteBatch::default();
        batch.storage.insert(
            (self.reg_addr, Self::seg_key(b"pl:", segment_id)),
            Some(serde_json::to_vec(placements)?),
        );
        batch.storage.insert(
            (self.reg_addr, Self::seg_key(b"fl:", segment_id)),
            Some(serde_json::to_vec(&state)?),
        );
        self.provider.commit_batch(batch)?;
        Ok(state)
    }

    pub fn load_placements(&self, segment_id: &[u8; 32]) -> Result<Vec<VerifiedShardPlacement>> {
        let Some(raw) = self
            .provider
            .get_storage(&self.reg_addr, &Self::seg_key(b"pl:", segment_id))?
        else {
            return Ok(Vec::new());
        };
        Ok(serde_json::from_slice(&raw)?)
    }

    pub fn load_pruning_floor(&self, segment_id: &[u8; 32]) -> Result<PruningFloorState> {
        let Some(raw) = self
            .provider
            .get_storage(&self.reg_addr, &Self::seg_key(b"fl:", segment_id))?
        else {
            return Ok(PruningFloorState::HaltedBelowVerifiedFloor);
        };
        match serde_json::from_slice(&raw)? {
            PruningFloorState::PruningAllowed => Ok(PruningFloorState::HaltedBelowVerifiedFloor),
            state => Ok(state),
        }
    }

    pub fn record_repair_job(&self, job: &ShardRepairJob) -> Result<()> {
        if let Some(done) = job.completed_epoch {
            if done > job.deadline_epoch {
                bail!("repair job completed past deadline_epoch");
            }
        }
        let mut k = Self::seg_key(b"rj:", &job.segment_id);
        k.extend_from_slice(&job.shard_index.to_le_bytes());
        let mut batch = fort_state::StateWriteBatch::default();
        batch.storage.insert((self.reg_addr, k), Some(serde_json::to_vec(job)?));
        self.provider.commit_batch(batch)?;
        Ok(())
    }

    pub fn load_repair_job(&self, segment_id: &[u8; 32], shard_index: u16) -> Result<Option<ShardRepairJob>> {
        let mut k = Self::seg_key(b"rj:", segment_id);
        k.extend_from_slice(&shard_index.to_le_bytes());
        let Some(raw) = self.provider.get_storage(&self.reg_addr, &k)? else {
            return Ok(None);
        };
        Ok(Some(serde_json::from_slice(&raw)?))
    }

    /// New records require a trusted assignment and the full atomic recovery.
    /// A standalone call may only confirm an already committed record.
    pub fn record_appeal(&self, appeal: &ArchiveAppealRecord) -> Result<()> {
        if self.load_appeal(&appeal.challenge_id)?.as_ref() != Some(appeal) {
            bail!("use commit_recovery with an assigned challenger");
        }
        Ok(())
    }

    pub fn load_appeal(&self, challenge_id: &[u8; 32]) -> Result<Option<ArchiveAppealRecord>> {
        let Some(raw) = self
            .provider
            .get_storage(&self.reg_addr, &Self::seg_key(b"ap:", challenge_id))?
        else {
            return Ok(None);
        };
        let rec: ArchiveAppealRecord = serde_json::from_slice(&raw)?;
        if &rec.challenge_id != challenge_id || !rec.verify_bounds_and_sigs() {
            bail!("persisted AppealRecord failed integrity verification");
        }
        Ok(Some(rec))
    }

    /// Store a complete recovery observation. The failed indices and required
    /// challenges come from the loss assessment, independently of the receipts.
    /// One commit publishes all evidence. A file receipt is never a sector seal.
    pub fn commit_recovery(
        &self,
        plan: &RecoveryPlan,
        placements: &[VerifiedShardPlacement],
        jobs: &[ShardRepairJob],
        appeals: &[ArchiveAppealRecord],
    ) -> Result<()> {
        let batch = self.checked_recovery_batch(plan, placements, jobs, appeals)?;
        self.provider.commit_batch(batch)?;
        Ok(())
    }

    fn checked_recovery_batch(
        &self,
        plan: &RecoveryPlan,
        placements: &[VerifiedShardPlacement],
        jobs: &[ShardRepairJob],
        appeals: &[ArchiveAppealRecord],
    ) -> Result<fort_state::StateWriteBatch> {
        use std::collections::BTreeSet;
        let segment = &plan.segment_id;
        let mut indices = BTreeSet::new();
        let mut providers = BTreeSet::new();
        let mut endpoints = BTreeSet::new();
        let mut batch = fort_state::StateWriteBatch::default();
        if placements.len() != 10 || plan.failed.is_empty() || plan.failed.len() > 4
            || plan.failed.len() != jobs.len() || plan.required_appeals.len() != appeals.len()
            || plan.deadline_epoch < plan.detected_epoch
        {
            bail!("incomplete recovery plan or evidence");
        }
        let failed_providers: BTreeSet<_> = plan.failed.values().copied().collect();
        if failed_providers.len() != plan.failed.len() {
            bail!("duplicate failed provider");
        }
        for p in placements {
            if p.shard_index >= 10 || !indices.insert(p.shard_index)
                || !providers.insert(p.provider_id) || failed_providers.contains(&p.provider_id)
                || p.endpoint_url.is_empty() || !endpoints.insert(&p.endpoint_url)
                || p.provider_id != crate::porep::derive_provider_id(&p.provider_pubkey)
                || p.shard_root != plan.roots[p.shard_index as usize]
            {
                bail!("placement differs from recovery manifest or duplicates provider");
            }
        }
        let mut repaired = BTreeSet::new();
        for job in jobs {
            let Some(done) = job.completed_epoch else { bail!("unfinished repair") };
            let p = placements.iter().find(|p| p.shard_index == job.shard_index)
                .ok_or_else(|| anyhow!("no placement for job"))?;
            if !repaired.insert(job.shard_index)
                || job.segment_id != *segment
                || plan.failed.get(&job.shard_index) != Some(&job.failed_provider_id)
                || p.provider_id != job.spare_provider_id
                || job.detected_epoch != plan.detected_epoch || job.deadline_epoch != plan.deadline_epoch
                || done < job.detected_epoch || done > job.deadline_epoch || done != p.verified_epoch
            {
                bail!("wrong repair identity, duplicate or missed deadline");
            }
            let receipt = ShardSealConfirmation {
                segment_id: *segment, shard_index: p.shard_index, provider_id: p.provider_id,
                shard_root: p.shard_root, sealed_epoch: done,
                signature: p.seal_confirm_sig.clone().ok_or_else(|| anyhow!("missing receipt"))?,
            };
            if receipt.digest() != job.repair_confirm_digest || !receipt.verify(&p.provider_pubkey) {
                bail!("repair receipt mismatch");
            }
            let mut key = Self::seg_key(b"rj:", segment);
            key.extend_from_slice(&job.shard_index.to_le_bytes());
            batch.storage.insert((self.reg_addr, key), Some(serde_json::to_vec(job)?));
        }
        let mut seen = BTreeSet::new();
        for a in appeals {
            let challenger_id = fort_crypto::sha3_256(&a.challenger_pubkey);
            let digest = a.digest();
            if a.segment_id != *segment || !seen.insert(a.challenge_id) || !a.verify_bounds_and_sigs()
                || !plan.required_appeals.iter().any(|expected| {
                    expected.challenge_id == a.challenge_id && expected.challenger_id == challenger_id
                        && expected.digest == digest
                })
                || !placements.iter().any(|p| p.shard_index == a.shard_index
                    && p.provider_pubkey == a.provider_pubkey)
            {
                bail!("invalid or unrelated appeal");
            }
            self.stage_appeal(&mut batch, a)?;
        }
        let evidence = (plan, placements, jobs, appeals);
        for (prefix, bytes) in [
            (b"ev:".as_slice(), serde_json::to_vec(&evidence)?),
            (b"pl:", serde_json::to_vec(placements)?),
            (b"fl:", serde_json::to_vec(&PruningFloorState::HaltedPendingSeal)?),
        ] {
            batch.storage.insert((self.reg_addr, Self::seg_key(prefix, segment)), Some(bytes));
        }
        Ok(batch)
    }

    fn stage_appeal(&self, batch: &mut fort_state::StateWriteBatch, a: &ArchiveAppealRecord) -> Result<()> {
        if self.load_appeal(&a.challenge_id)?.is_some_and(|old| old != *a) {
            bail!("conflicting record for existing challenge");
        }
        batch.storage.insert((self.reg_addr, Self::seg_key(b"ap:", &a.challenge_id)),
                             Some(serde_json::to_vec(a)?));
        Ok(())
    }

    /// Re-read actual shard contents. Never trust a persisted count or an
    /// earlier scan. Only an observation, never permission to delete files.
    pub fn rescan_recovery(
        &self,
        segment: &[u8; 32],
        mut read: impl FnMut(&VerifiedShardPlacement) -> Result<Vec<u8>>,
    ) -> Result<usize> {
        type Evidence = (RecoveryPlan, Vec<VerifiedShardPlacement>, Vec<ShardRepairJob>, Vec<ArchiveAppealRecord>);
        let raw = self.provider.get_storage(&self.reg_addr, &Self::seg_key(b"ev:", segment))?
            .ok_or_else(|| anyhow!("no committed recovery"))?;
        let (plan, placements, jobs, appeals): Evidence = serde_json::from_slice(&raw)?;
        if plan.segment_id != *segment || self.load_placements(segment)? != placements
            || self.load_pruning_floor(segment)? != PruningFloorState::HaltedPendingSeal {
            bail!("stale recovery");
        }
        // Revalidate persisted assignments, identities and receipts without writing.
        self.checked_recovery_batch(&plan, &placements, &jobs, &appeals)?;
        for j in &jobs {
            if self.load_repair_job(segment, j.shard_index)?.as_ref() != Some(j) {
                bail!("inconsistent repair history");
            }
        }
        for a in &appeals {
            if self.load_appeal(&a.challenge_id)?.as_ref() != Some(a) {
                bail!("missing appeal");
            }
        }
        let mut verified = std::collections::BTreeSet::new();
        let mut surviving = Vec::with_capacity(6);
        for p in &placements {
            let required = appeals.iter().any(|a| a.shard_index == p.shard_index);
            let replaced = plan.failed.contains_key(&p.shard_index);
            let data = match read(p) {
                Ok(bytes) => bytes,
                Err(_) if required => bail!("appealed shard unavailable"),
                Err(_) if replaced => bail!("replacement shard unavailable"),
                Err(_) => continue,
            };
            if data.is_empty() || fip113_merkle_root_chunks(&data, 4096).0 != p.shard_root {
                if required { bail!("appealed shard failed root verification"); }
                if replaced { bail!("replacement shard failed root verification"); }
                continue;
            }
            for a in appeals.iter().filter(|a| a.shard_index == p.shard_index) {
                if a.shard_len != data.len() as u64
                    || fort_crypto::sha3_256(&data[a.range_offset as usize..(a.range_offset+a.range_len) as usize])
                        != a.response_digest
                {
                    bail!("appeal does not match shard");
                }
            }
            verified.insert(p.shard_index);
            if surviving.len() < 6 {
                surviving.push((p.shard_index as usize, data));
            }
        }
        if verified.len() < 6 {
            bail!("insufficient readable shards");
        }
        // Six individually valid roots need to form the same erasure codeword
        // as the manifest, including any unavailable parity pieces.
        let recovered = cauchy_decode_6_10(&surviving)?;
        drop(surviving);
        check_recovered_roots(&recovered, &plan.roots)?;
        if self.provider.get_storage(&self.reg_addr, &Self::seg_key(b"ev:", segment))?.as_ref()
            != Some(&raw) || self.load_pruning_floor(segment)? != PruningFloorState::HaltedPendingSeal
        {
            bail!("recovery changed during scan");
        }
        Ok(verified.len())
    }

    /// Chain 4080 has no activated AC seal verifier. This also rejects old
    /// PruningAllowed rows left by earlier releases, even with ten placements.
    pub fn try_prune_raw_dir(
        &self,
        _segment_id: &[u8; 32],
        _raw_dir: &std::path::Path,
        _min_k: usize,
    ) -> Result<usize> {
        bail!("pruning disabled pending verified FIP-106 AC seals and a fresh shard scan")
    }
}

fn check_recovered_roots(data: &[Vec<u8>; 6], roots: &[[u8; 32]; 10]) -> Result<()> {
    for (bytes, expected) in cauchy_encode_6_10(data).iter().zip(roots) {
        if fip113_merkle_root_chunks(bytes, 4096).0 != *expected {
            bail!("recovered codeword differs from assigned shard roots");
        }
    }
    Ok(())
}

#[test]
fn recovered_data_must_recreate_parity_roots() {
    let data = std::array::from_fn(|i| vec![i as u8; 4097]);
    let mut roots = cauchy_encode_6_10(&data).map(|b| fip113_merkle_root_chunks(&b, 4096).0);
    check_recovered_roots(&data, &roots).unwrap();
    roots[9][0] ^= 1;
    assert!(check_recovered_roots(&data, &roots).is_err());
}

#[test]
fn node_c03_fip113_chunk_proof_binds_chunk_index_and_depth() {
    let shard = vec![0xABu8; 4 * 4096];
    let (root, leaves) = fip113_merkle_root_chunks(&shard, 4096);
    assert_eq!(leaves.len(), 4);
    let steps0 = fip113_build_chunk_proof(&leaves, 0);
    let steps1 = fip113_build_chunk_proof(&leaves, 1);
    assert!(verify_fip113_chunk_proof(0, &shard[0..4096], &steps0, Some(2), &root));
    assert!(verify_fip113_chunk_proof(1, &shard[4096..8192], &steps1, Some(2), &root));
    // Replaying chunk 0's proof at claimed chunk_index 1 MUST fail!
    assert!(!verify_fip113_chunk_proof(1, &shard[0..4096], &steps0, Some(2), &root));
    // Wrong expected depth MUST fail!
    assert!(!verify_fip113_chunk_proof(0, &shard[0..4096], &steps0, Some(3), &root));
    // Out-of-range chunk_index for proof depth MUST fail!
    assert!(!verify_fip113_chunk_proof(4, &shard[0..4096], &steps0, None, &root));
}

#[test]
fn node_h04_decode_archived_block_gz_rejects_gzip_bomb() {
    // Compress 257 MiB of zeros (exceeds 256 MiB ARCHIVE_LIMIT) into a small gzip stream.
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    let chunk = vec![0u8; 1024 * 1024];
    for _ in 0..257 {
        enc.write_all(&chunk).unwrap();
    }
    let bomb = enc.finish().unwrap();
    assert!(bomb.len() < 1024 * 1024);
    let err = decode_archived_block_gz(&bomb).unwrap_err();
    assert!(err.to_string().contains("ARCHIVE_LIMIT"));
}

#[test]
fn v060_pass3_audit_regressions_sigv4_uri_ssrf_and_xml_redaction() {
    // [C-H6] RFC 3986 URI encoding + empty prefix produces clean single-slash keys
    assert_eq!(uri_encode_path("/bucket/a b+c/d%20e"), "/bucket/a%20b%2Bc/d%2520e");
    let cfg = S3ArchiveConfig {
        bucket: "my-bucket".into(),
        region: "eu-west-2".into(),
        endpoint_override: Some("http://[::1]:9000/s3base".into()),
        prefix: "".into(),
        access_key_id: "AKIA_TEST".into(),
        secret_access_key: "SUPER_SECRET_VALUE".into(),
        session_token: Some("TOKEN_SECRET_VALUE".into()),
        requester_pays: true,
    };
    let key = cfg.block_object_key(4314, 1, &[0xAB; 32]);
    assert!(key.starts_with("blocks/4314/"), "empty prefix must not prepend slash: {key}");
    let (host, port, signed_host, uri, use_tls) = cfg.resolve_endpoint(&key).unwrap();
    assert_eq!(host, "::1");
    assert_eq!(port, 9000);
    assert_eq!(signed_host, "[::1]:9000");
    assert!(!use_tls);
    assert!(uri.starts_with("/s3base/my-bucket/blocks/4314/"));

    // [C-H8] Debug redacts secrets & XML error sanitizer strips CanonicalRequest/tokens
    let dbg = format!("{cfg:?}");
    assert!(!dbg.contains("SUPER_SECRET_VALUE"));
    assert!(!dbg.contains("TOKEN_SECRET_VALUE"));
    let xml = b"<Error><Code>AccessDenied</Code><Message>Denied</Message><CanonicalRequest>x-amz-security-token:LEAK</CanonicalRequest></Error>";
    let sanitized = sanitize_s3_error_xml(xml);
    assert_eq!(sanitized, "AccessDenied: Denied");
    assert!(!sanitized.contains("LEAK"));

    // [C-M1] SSRF host parsing strictly allows loopback / 169.254.170.2 over HTTP only
    assert!(parse_safe_metadata_uri("http://169.254.170.2/v2/credentials/abc").is_some());
    assert!(parse_safe_metadata_uri("http://127.0.0.1:8080/creds").is_some());
    assert!(parse_safe_metadata_uri("http://[::1]:8080/creds").is_some());
    assert!(parse_safe_metadata_uri("http://169.254.169.254/latest").is_none());
    assert!(parse_safe_metadata_uri("http://169.254.170.2.evil.com/creds").is_none());
    assert!(parse_safe_metadata_uri("https://127.0.0.1/creds").is_none());
    assert!(is_valid_imds_token_or_role("my-role_1"));
    assert!(!is_valid_imds_token_or_role("../admin"));
    assert!(!is_valid_imds_token_or_role("bad\r\nheader"));

    // [C-L3] chunk_size == 0 must not panic
    let _ = fip113_merkle_root_chunks(b"hello", 0);
}
