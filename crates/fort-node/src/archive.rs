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
use http::{Method, Request};
use http_body_util::{BodyExt, Full};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

type HmacSha256 = Hmac<Sha256>;

/// Async pluggable archiver invoked after each block commits.
pub trait BlockArchiver: Send + Sync {
    /// Non-blocking enqueue of a finalized block for external archival.
    fn enqueue_block(&self, block: Block);
}

/// No-op archiver used in unit tests and local ephemeral devnets.
pub struct NoopArchiver;

impl BlockArchiver for NoopArchiver {
    fn enqueue_block(&self, _block: Block) {}
}

/// Configuration for archiving historical Fortitude blocks to a public Requester-Pays S3 bucket.
#[derive(Debug, Clone)]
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
        let prefix = std::env::var("FORT_ARCHIVE_S3_PREFIX").unwrap_or_else(|_| "testnet-v0.1.2".into());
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

    pub fn block_object_key(&self, chain_id: u64, height: u64) -> String {
        format!("{}/blocks/{chain_id}/{height:012}.block.json.gz", self.prefix.trim_matches('/'))
    }

    pub fn header_object_key(&self, chain_id: u64, height: u64) -> String {
        format!("{}/headers/{chain_id}/{height:012}.header.json", self.prefix.trim_matches('/'))
    }

    fn host_and_url(&self, key: &str) -> (String, String) {
        if let Some(ref ep) = self.endpoint_override {
            let trimmed = ep.trim_end_matches('/');
            let host = trimmed
                .trim_start_matches("https://")
                .trim_start_matches("http://")
                .to_string();
            return (host, format!("{trimmed}/{}/{key}", self.bucket));
        }
        let host = format!("{}.s3.{}.amazonaws.com", self.bucket, self.region);
        let url = format!("https://{host}/{key}");
        (host, url)
    }
}

/// Asynchronous background S3 Requester-Pays block archiver with bounded channel backpressure
/// so slow S3 uploads can never stall sub-second 250–500ms consensus slots.
pub struct S3RequesterPaysArchiver {
    tx: tokio::sync::mpsc::Sender<Block>,
}

impl S3RequesterPaysArchiver {
    pub fn spawn(cfg: S3ArchiveConfig) -> Arc<Self> {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Block>(256);
        tokio::spawn(async move {
            while let Some(block) = rx.recv().await {
                if let Err(e) = upload_block_to_s3(&cfg, &block).await {
                    tracing::warn!(
                        height = block.header.height,
                        "S3 block archive upload failed: {e}"
                    );
                }
            }
        });
        Arc::new(Self { tx })
    }
}

impl BlockArchiver for S3RequesterPaysArchiver {
    fn enqueue_block(&self, block: Block) {
        if let Err(e) = self.tx.try_send(block) {
            tracing::warn!("S3 archive queue full; dropping block archival notification: {e}");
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

/// Decodes a gzipped historical `Block` fetched from the public Requester-Pays S3 archive.
pub fn decode_archived_block_gz(gz: &[u8]) -> Result<Block> {
    let mut dec = GzDecoder::new(gz);
    let mut raw = Vec::new();
    dec.read_to_end(&mut raw)?;
    Ok(serde_json::from_slice(&raw)?)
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

/// Builds an AWS SigV4 signed HTTP request (`PUT` or `GET`) for S3 with optional Requester-Pays header.
pub fn build_sigv4_s3_request(
    cfg: &S3ArchiveConfig,
    method: Method,
    key: &str,
    content_type: Option<&str>,
    body: Vec<u8>,
) -> Result<Request<Full<Bytes>>> {
    let (host, url) = cfg.host_and_url(key);
    let canonical_uri = if cfg.endpoint_override.is_some() {
        format!("/{}/{key}", cfg.bucket)
    } else {
        format!("/{key}")
    };
    let payload_hash = sha256_hex(&body);
    let (amz_date, date_stamp) = utc_amz_timestamps();

    let mut headers: Vec<(&str, String)> = vec![
        ("host", host.clone()),
        ("x-amz-content-sha256", payload_hash.clone()),
        ("x-amz-date", amz_date.clone()),
    ];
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
        .uri(&url)
        .header("host", &host)
        .header("x-amz-content-sha256", &payload_hash)
        .header("x-amz-date", &amz_date)
        .header("authorization", &authorization);
    if cfg.requester_pays {
        req = req.header("x-amz-request-payer", "requester");
    }
    if let Some(ref token) = cfg.session_token {
        req = req.header("x-amz-security-token", token);
    }
    if let Some(ct) = content_type {
        req = req.header("content-type", ct);
    }
    Ok(req.body(Full::new(Bytes::from(body)))?)
}

async fn upload_block_to_s3(cfg: &S3ArchiveConfig, block: &Block) -> Result<()> {
    let gz = encode_archived_block_gz(block)?;
    let key = cfg.block_object_key(block.header.chain_id, block.header.height);
    // Note: HTTP/1 client works directly for local/HTTP S3-compatible endpoints;
    // for AWS HTTPS endpoints in Fargate, invoke `aws s3 cp` or TLS-enabled client.
    if cfg
        .endpoint_override
        .as_deref()
        .map(|s| s.starts_with("http://"))
        .unwrap_or(false)
    {
        let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
        let req = build_sigv4_s3_request(cfg, Method::PUT, &key, Some("application/gzip"), gz)?;
        let resp = client.request(req).await?;
        if !resp.status().is_success() {
            let status = resp.status();
            let err_body = resp.into_body().collect().await?.to_bytes();
            bail!(
                "S3 PUT {key} failed with HTTP {status}: {}",
                String::from_utf8_lossy(&err_body)
            );
        }
        return Ok(());
    }

    // For HTTPS AWS S3 endpoints, stream via `aws s3api put-object` if available (uses Fargate
    // ECS Task IAM Role seamlessly without bundling OpenSSL/rustls into the binary!).
    let tmp = std::env::temp_dir().join(format!(
        "fort-blk-{}-{}.json.gz",
        block.header.chain_id, block.header.height
    ));
    tokio::fs::write(&tmp, &gz).await?;
    let mut cmd = tokio::process::Command::new("aws");
    cmd.args([
        "s3api",
        "put-object",
        "--region",
        &cfg.region,
        "--bucket",
        &cfg.bucket,
        "--key",
        &key,
        "--body",
        tmp.to_str().ok_or_else(|| anyhow!("invalid temp path"))?,
        "--content-type",
        "application/json",
        "--content-encoding",
        "gzip",
        "--request-payer",
        "requester",
    ]);
    let status = cmd.status().await;
    let _ = tokio::fs::remove_file(&tmp).await;
    match status {
        Ok(s) if s.success() => Ok(()),
        Ok(s) => bail!("aws s3api put-object exited with {s}"),
        Err(e) => bail!("failed to invoke aws CLI for S3 archival: {e}"),
    }
}
