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
        let prefix =
            std::env::var("FORT_ARCHIVE_S3_PREFIX").unwrap_or_else(|_| "testnet-v0.4.0".into());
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
        format!(
            "{}/blocks/{chain_id}/{height:012}-{hash8}.block.json.gz",
            self.prefix.trim_matches('/')
        )
    }

    pub fn header_object_key(&self, chain_id: u64, height: u64, block_hash: &[u8; 32]) -> String {
        let hash8 = hex::encode(&block_hash[..4]);
        format!(
            "{}/headers/{chain_id}/{height:012}-{hash8}.header.json",
            self.prefix.trim_matches('/')
        )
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

/// Decodes a gzipped historical `Block` fetched from the public Requester-Pays S3 archive.
pub fn decode_archived_block_gz(gz: &[u8]) -> Result<Block> {
    let mut dec = GzDecoder::new(gz);
    let mut raw = Vec::new();
    dec.read_to_end(&mut raw)?;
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
    let block_hash = block.header.block_hash();
    let key = cfg.block_object_key(block.header.chain_id, block.header.height, &block_hash);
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

/// Downloads and verifies a content-addressed archived `Block` from S3 / HTTP object storage (`[P1-13]`).
/// Verifies `block.header.chain_id == chain_id`, `block.header.height == height`, and exact
/// `block.header.block_hash() == *expected_block_hash` before returning!
pub async fn fetch_archived_block_from_s3(
    cfg: &S3ArchiveConfig,
    chain_id: u64,
    height: u64,
    expected_block_hash: &[u8; 32],
) -> Result<Block> {
    let key = cfg.block_object_key(chain_id, height, expected_block_hash);
    let gz_bytes = if cfg
        .endpoint_override
        .as_deref()
        .map(|s| s.starts_with("http://"))
        .unwrap_or(false)
    {
        let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
        let req = build_sigv4_s3_request(cfg, Method::GET, &key, None, Vec::new())?;
        let resp = client.request(req).await?;
        if !resp.status().is_success() {
            bail!("S3 GET {key} failed with HTTP {}", resp.status());
        }
        resp.into_body().collect().await?.to_bytes().to_vec()
    } else {
        let tmp = std::env::temp_dir().join(format!(
            "fort-fetch-{chain_id}-{height}-{}.json.gz",
            hex::encode(&expected_block_hash[..4])
        ));
        let mut cmd = tokio::process::Command::new("aws");
        cmd.args([
            "s3api",
            "get-object",
            "--region",
            &cfg.region,
            "--bucket",
            &cfg.bucket,
            "--key",
            &key,
            "--request-payer",
            "requester",
            tmp.to_str().ok_or_else(|| anyhow!("invalid temp path"))?,
        ]);
        let status = cmd.status().await?;
        if !status.success() {
            let _ = tokio::fs::remove_file(&tmp).await;
            bail!("aws s3api get-object {key} exited with {status}");
        }
        let bytes = tokio::fs::read(&tmp).await?;
        let _ = tokio::fs::remove_file(&tmp).await;
        bytes
    };

    let block = decode_archived_block_gz(&gz_bytes)?;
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
    let mut rev_blocks = Vec::with_capacity((tip_height - min_height + 1) as usize);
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

/// Verifies a FIP-113 chunk Merkle proof (`fort:fip113:lf:` / `nd1:`).
pub fn verify_fip113_chunk_proof(
    chunk_bytes: &[u8],
    steps: &[(bool, [u8; 32])],
    expected_shard_root: &[u8; 32],
) -> bool {
    let mut lb = Vec::with_capacity(16 + chunk_bytes.len());
    lb.extend_from_slice(b"fort:fip113:lf:");
    lb.extend_from_slice(chunk_bytes);
    let mut cur = fort_crypto::sha3_256(&lb);
    for &(is_right_sibling, sib) in steps {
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

/// Fresh-client end-to-end verifier (`FIP-108` + `FIP-113`, `[A11]`) enforcing:
/// 1. Non-circular publication order: `manifest.end_height <= manifest.certified_checkpoint_height < cert_reg.height`.
/// 2. Valid quorum finality certificate `cert_reg` against `trusted_roster`, `expected_chain_id`, `expected_genesis_hash`.
/// 3. Unified state root recomputation (`accounts_root`, `note_root`, `nullifier_root` -> `state_root`).
/// 4. 2-level SMT inclusion: `storage_root` contains `(manifest_storage_key -> manifest_digest)` AND
///    `accounts_root` contains `(registry_address -> registry_account.commitment())`.
/// 5. Exact placement match at canonical FIP-108 offsets (`shard_roots=352`, `providers=672`, `offsets=992`).
/// 6. Chunk Merkle proofs against `shard_roots[shard_index]` and exact extracted byte interval match.
pub fn verify_certified_archive_range_fresh(
    trusted_roster: &[fort_crypto::Address],
    expected_chain_id: u64,
    expected_genesis_hash: [u8; 32],
    min_quorum: usize,
    cert_reg: &crate::sync::FinalityCertificate,
    resp: &CertifiedArchiveRangeResponse,
) -> Result<[u8; 32], &'static str> {
    if !cert_reg.verify(
        expected_chain_id,
        expected_genesis_hash,
        Some(trusted_roster),
        min_quorum,
    ) {
        return Err("registry finality certificate failed quorum/signature verification");
    }
    let recomputed_state_root = fort_state::compute_unified_state_root(
        &cert_reg.roots.accounts_root,
        &cert_reg.roots.note_root,
        &cert_reg.roots.nullifier_root,
    );
    if recomputed_state_root != cert_reg.roots.state_root {
        return Err("registry checkpoint roots fail unified state_root recomputation");
    }
    let body = &resp.manifest_body;
    if body.len() != 1072 {
        return Err("FIP-108 manifest body must be exactly 1,072 bytes");
    }
    let m_chain_id = u64::from_le_bytes(body[0..8].try_into().unwrap());
    let m_genesis = &body[8..40];
    let _start_h = u64::from_le_bytes(body[48..56].try_into().unwrap());
    let end_h = u64::from_le_bytes(body[56..64].try_into().unwrap());
    let _k = u16::from_le_bytes(body[272..274].try_into().unwrap());
    let n = u16::from_le_bytes(body[274..276].try_into().unwrap());
    let chunk_bytes = u32::from_le_bytes(body[276..280].try_into().unwrap()) as usize;
    let seg_ckpt_h = u64::from_le_bytes(body[280..288].try_into().unwrap());
    if m_chain_id != expected_chain_id || m_genesis != expected_genesis_hash.as_slice() {
        return Err("manifest network identity mismatch");
    }
    if end_h > seg_ckpt_h || seg_ckpt_h >= cert_reg.height {
        return Err("manifest violates non-circular publication order (end_height <= seg_ckpt < reg_height)");
    }
    if chunk_bytes == 0 || resp.shard_index >= n || resp.shard_index >= 10 {
        return Err("invalid chunk size or shard index out of bounds");
    }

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
        if !verify_fip113_chunk_proof(&ch.chunk_bytes, &ch.steps, &expected_shard_root) {
            return Err("chunk failed FIP-113 Merkle proof");
        }
        chunk_map.insert(ch.chunk_index, ch.chunk_bytes.as_slice());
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
