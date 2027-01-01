//! Root-Node Consensus State-Sync Server, Finality Certificates & Incremental Delta Sync (`[U-03]`, `[P0-02]`, `[P0-04]`, `[P1-06]`, `[P1-13]`).
//!
//! Root consensus validators expose ONLY this internal peer-sync interface (NO public RPC!):
//! - `GET /sync/healthz` — Validator health & role status
//! - `GET /sync/checkpoint` — Validator-signed `StateCheckpoint` committing to all 4 Merkle roots + `manifest_hash`
//! - `GET /sync/delta?from_height=H&limit=64` — Lightweight incremental verified blocks (headers + receipts + txs)
//! - `GET /sync/snapshot` — Authenticated full state snapshot (for initial bootstrap or deep catch-up only)
//! - `POST /sync/tx` — Relayed transaction ingress from public RPC followers

use crate::archive::{
    decode_archived_block_gz, encode_archived_block_gz, fetch_archived_block_from_s3,
    S3ArchiveConfig,
};
use crate::node::FortNode;
use crate::types::{Block, TxEnvelope};
use crate::upgrade::SignedReadinessVote;
use anyhow::{anyhow, bail, Result};
use bytes::Bytes;
use fort_crypto::{sha3_256, verify_signature, Address, PqKeypair, SigAlg};
use fort_state::{FullStateSnapshot, StateRoots};
use futures::future::join_all;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, Semaphore};
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;

static SYNC_TLS_CONNECTOR: OnceLock<TlsConnector> = OnceLock::new();

fn pq_tls_crypto_provider() -> Arc<tokio_rustls::rustls::crypto::CryptoProvider> {
    let mut provider = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider();
    let mut ordered = Vec::with_capacity(provider.kx_groups.len() + 1);
    ordered.push(tokio_rustls::rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768);
    for grp in provider.kx_groups {
        if grp.name() != tokio_rustls::rustls::NamedGroup::X25519MLKEM768 {
            ordered.push(grp);
        }
    }
    provider.kx_groups = ordered;
    Arc::new(provider)
}

fn sync_tls_connector() -> Result<TlsConnector> {
    if let Some(c) = SYNC_TLS_CONNECTOR.get() {
        return Ok(c.clone());
    }
    let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    // `PQ-006`: Enforce TLS 1.3-only with hybrid post-quantum `X25519MLKEM768` prioritized #1!
    let cfg = ClientConfig::builder_with_provider(pq_tls_crypto_provider())
        .with_protocol_versions(&[&tokio_rustls::rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let conn = TlsConnector::from(Arc::new(cfg));
    let _ = SYNC_TLS_CONNECTOR.set(conn.clone());
    Ok(conn)
}

/// Parses an `http://` or `https://` sync peer URL into `(use_tls, host, port, host_header, path_and_query)`.
fn parse_sync_peer_uri(url: &str) -> Result<(bool, String, u16, String, String)> {
    let uri: http::Uri = url
        .parse()
        .map_err(|e| anyhow!("invalid sync peer URL '{url}': {e}"))?;
    let use_tls = match uri.scheme_str() {
        Some("http") => false,
        Some("https") => true,
        other => bail!("unsupported sync peer URL scheme {other:?} in '{url}' (expected http or https)"),
    };
    let auth = uri
        .authority()
        .ok_or_else(|| anyhow!("sync peer URL '{url}' is missing host authority"))?;
    let host_raw = auth.host();
    let host = host_raw
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    if host.is_empty() {
        bail!("sync peer URL '{url}' has an empty host");
    }
    let default_port = if use_tls { 443 } else { 80 };
    let port = auth.port_u16().unwrap_or(default_port);
    let host_header = if port == default_port {
        host_raw.to_string()
    } else {
        format!("{host_raw}:{port}")
    };
    let path_and_query = uri
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    Ok((use_tls, host, port, host_header, path_and_query))
}

/// Sends an HTTP/1.1 request over plain TCP (`http://`) or pure-Rust TLS 1.3 (`https://` via `rustls` + `webpki-roots`).
pub(crate) async fn send_sync_http_request(
    method: Method,
    url: &str,
    body: Option<Bytes>,
    content_type: Option<&str>,
) -> Result<Response<Incoming>> {
    let (use_tls, host, port, host_header, path_and_query) = parse_sync_peer_uri(url)?;
    let mut builder = Request::builder()
        .method(method)
        .uri(&path_and_query)
        .header(http::header::HOST, &host_header)
        .header(http::header::CONNECTION, "close");
    if let Some(ct) = content_type {
        builder = builder.header(http::header::CONTENT_TYPE, ct);
    }
    if let Ok(tok) = std::env::var("FORT_SYNC_AUTH_TOKEN") {
        let trimmed = tok.trim();
        if !trimmed.is_empty() {
            builder = builder.header(http::header::AUTHORIZATION, format!("Bearer {trimmed}"));
        }
    }
    let req = builder.body(Full::new(body.unwrap_or_default()))?;
    let stream = TcpStream::connect((host.as_str(), port)).await?;
    if use_tls {
        let connector = sync_tls_connector()?;
        let server_name = ServerName::try_from(host.clone())
            .map_err(|_| anyhow!("invalid TLS server name '{host}' in sync peer URL"))?;
        let tls_stream = connector.connect(server_name, stream).await?;
        let (mut sender, conn) =
            hyper::client::conn::http1::handshake(TokioIo::new(tls_stream)).await?;
        tokio::spawn(async move {
            let _ = tokio::time::timeout(Duration::from_secs(30), conn).await;
        });
        Ok(sender.send_request(req).await?)
    } else {
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        tokio::spawn(async move {
            let _ = tokio::time::timeout(Duration::from_secs(30), conn).await;
        });
        Ok(sender.send_request(req).await?)
    }
}

const PEER_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const SYNC_BODY_READ_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_DELTA_BLOCKS: usize = 64;
const MAX_CONCURRENT_SNAPSHOT_EXPORTS: usize = 2;
const SYNC_IP_RATE_WINDOW_SECS: u64 = 10;
const SYNC_IP_MAX_REQS_PER_WINDOW: u32 = 120;
const SYNC_IP_TRACKER_CAP: usize = 4096;

struct SyncIpRateLimiter {
    window_secs: u64,
    max_reqs: u32,
    entries: std::sync::Mutex<HashMap<std::net::IpAddr, (u64, u32)>>,
}

impl SyncIpRateLimiter {
    fn new(window_secs: u64, max_reqs: u32) -> Self {
        Self {
            window_secs: window_secs.max(1),
            max_reqs: max_reqs.max(1),
            entries: std::sync::Mutex::new(HashMap::new()),
        }
    }

    /// Collapses IPv6 addresses to their `/64` prefix so rotating host bits within a single
    /// IPv6 allocation cannot bypass sync server per-IP rate limiting (`NETWORK-004`).
    fn rate_limit_key(ip: std::net::IpAddr) -> std::net::IpAddr {
        match ip {
            std::net::IpAddr::V4(v4) => std::net::IpAddr::V4(v4),
            std::net::IpAddr::V6(v6) => {
                if let Some(mapped) = v6.to_ipv4_mapped() {
                    std::net::IpAddr::V4(mapped)
                } else {
                    let s = v6.segments();
                    std::net::IpAddr::V6(std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
                }
            }
        }
    }

    fn allow(&self, ip: std::net::IpAddr) -> bool {
        let ip = Self::rate_limit_key(ip);
        let now_sec = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let bucket = now_sec / self.window_secs;
        let mut guard = self.entries.lock().unwrap();
        if guard.len() >= SYNC_IP_TRACKER_CAP && !guard.contains_key(&ip) {
            guard.retain(|_, (b, _)| *b == bucket);
            if guard.len() >= SYNC_IP_TRACKER_CAP {
                if let Some(evict_ip) = guard.keys().next().copied() {
                    guard.remove(&evict_ip);
                }
            }
        }
        let entry = guard.entry(ip).or_insert((bucket, 0));
        if entry.0 != bucket {
            *entry = (bucket, 1);
            true
        } else if entry.1 < self.max_reqs {
            entry.1 += 1;
            true
        } else {
            false
        }
    }
}

/// Validator-signed canonical consensus checkpoint committing to live state roots, protocol version,
/// and immutable `manifest_hash` covering code blobs, encrypted notes, note-root history & fee state (`[P0-04]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateCheckpoint {
    pub chain_id: u64,
    #[serde(with = "fort_crypto::hex_serde::bytes32")]
    pub genesis_hash: [u8; 32],
    pub protocol_version: u32,
    pub height: u64,
    pub timestamp_ms: u64,
    #[serde(with = "fort_crypto::hex_serde::bytes32")]
    pub block_hash: [u8; 32],
    pub roots: StateRoots,
    /// Immutable SHA3-256 commitment over complete snapshot contents + `ChainMeta` (`[P0-04]`).
    #[serde(default, with = "fort_crypto::hex_serde::bytes32")]
    pub manifest_hash: [u8; 32],
    pub validator: Address,
    pub sig_alg: SigAlg,
    #[serde(with = "fort_crypto::hex_serde::bytes")]
    pub pubkey: Vec<u8>,
    #[serde(with = "fort_crypto::hex_serde::bytes")]
    pub signature: Vec<u8>,
}

impl StateCheckpoint {
    /// Canonical domain-separated preimage signed over this checkpoint (`PQ-007`).
    pub fn signing_preimage(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(320);
        buf.extend_from_slice(b"fort:ckpt:v2:");
        buf.extend_from_slice(&self.chain_id.to_le_bytes());
        buf.extend_from_slice(&self.genesis_hash);
        buf.extend_from_slice(&self.protocol_version.to_le_bytes());
        buf.extend_from_slice(&self.height.to_le_bytes());
        buf.extend_from_slice(&self.timestamp_ms.to_le_bytes());
        buf.extend_from_slice(&self.block_hash);
        buf.extend_from_slice(&self.roots.state_root);
        buf.extend_from_slice(&self.roots.accounts_root);
        buf.extend_from_slice(&self.roots.note_root);
        buf.extend_from_slice(&self.roots.nullifier_root);
        buf.extend_from_slice(&self.manifest_hash);
        buf.extend_from_slice(self.validator.as_bytes());
        buf
    }

    pub fn signing_digest(&self) -> [u8; 32] {
        sha3_256(&self.signing_preimage())
    }

    pub fn sign(mut self, keypair: &PqKeypair) -> Result<Self> {
        self.validator = keypair.address();
        self.sig_alg = keypair.alg;
        self.pubkey = keypair.pubkey.clone();
        let d = self.signing_digest();
        self.signature = keypair.sign(&d)?;
        Ok(self)
    }

    /// Signs this checkpoint via a `ValidatorSigner` (`PQ-007`).
    pub fn sign_with_signer(
        mut self,
        signer: &dyn fort_crypto::ValidatorSigner,
    ) -> Result<Self> {
        self.validator = signer.address();
        self.sig_alg = signer.sig_alg();
        self.pubkey = signer.pubkey().to_vec();
        let pre = self.signing_preimage();
        self.signature = signer.sign_checkpoint_preimage(&pre)?;
        Ok(self)
    }

    pub fn verify(&self, expected_chain_id: u64, expected_genesis: [u8; 32]) -> bool {
        if self.chain_id != expected_chain_id || self.genesis_hash != expected_genesis {
            return false;
        }
        if Address::from_pubkey(&self.pubkey) != self.validator {
            return false;
        }
        let d = self.signing_digest();
        verify_signature(self.sig_alg, &self.pubkey, &d, &self.signature)
    }
}

/// Multi-validator finality certificate aggregating `>= min_quorum` distinct trusted validator
/// signatures over one canonical `(height, block_hash, state_root, manifest_hash)` (`[P0-02]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinalityCertificate {
    pub chain_id: u64,
    #[serde(with = "fort_crypto::hex_serde::bytes32")]
    pub genesis_hash: [u8; 32],
    pub height: u64,
    #[serde(with = "fort_crypto::hex_serde::bytes32")]
    pub block_hash: [u8; 32],
    pub roots: StateRoots,
    #[serde(with = "fort_crypto::hex_serde::bytes32")]
    pub manifest_hash: [u8; 32],
    pub attestations: Vec<StateCheckpoint>,
}

impl FinalityCertificate {
    /// Verifies that `attestations` contains at least `min_quorum` distinct valid signatures from
    /// `trusted_validators` (if non-empty) all committing to the exact same height, block hash,
    /// state roots, and snapshot manifest hash.
    pub fn verify(
        &self,
        expected_chain_id: u64,
        expected_genesis: [u8; 32],
        trusted_validators: Option<&[Address]>,
        min_quorum: usize,
    ) -> bool {
        self.check_quorum(expected_chain_id, expected_genesis, trusted_validators, min_quorum).is_ok()
    }

    /// Stable reason codes for recovery diagnostics. Do not expose validator keys,
    /// payloads, URLs or private hostnames. Both verifier paths use the same checks.
    pub fn check_quorum(
        &self,
        expected_chain_id: u64,
        expected_genesis: [u8; 32],
        trusted_validators: Option<&[Address]>,
        min_quorum: usize,
    ) -> std::result::Result<(), &'static str> {
        if self.chain_id != expected_chain_id { return Err("chain"); }
        if self.genesis_hash != expected_genesis { return Err("genesis"); }
        if min_quorum == 0 { return Err("zero_threshold"); }
        // [C-M2] Cap attestation list size & reject duplicate signers before running expensive PQ verifies!
        if self.attestations.len() > 256 { return Err("too_many_attestations"); }
        let trusted = trusted_validators.filter(|vs| !vs.is_empty());
        let mut distinct = HashSet::new();
        let mut expected_proto: Option<u32> = None;
        for att in &self.attestations {
            if !distinct.insert(att.validator) { return Err("duplicate_signer"); }
            if att.height != self.height || att.block_hash != self.block_hash
                || att.roots != self.roots || att.manifest_hash != self.manifest_hash
            {
                return Err("statement");
            }
            if let Some(p) = expected_proto {
                if att.protocol_version != p {
                    return Err("statement");
                }
            } else {
                expected_proto = Some(att.protocol_version);
            }
            if att.chain_id != expected_chain_id || att.genesis_hash != expected_genesis {
                return Err("attestation_network");
            }
            if trusted.is_some_and(|vs| !vs.contains(&att.validator)) {
                return Err("roster");
            }
            if Address::from_pubkey(&att.pubkey) != att.validator { return Err("identity"); }
            if !att.verify(expected_chain_id, expected_genesis) { return Err("signature"); }
        }
        if distinct.len() < min_quorum { return Err("insufficient_distinct_votes"); }
        Ok(())
    }
}

/// Bundle returned by `GET /sync/snapshot`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateSyncBundle {
    pub checkpoint: StateCheckpoint,
    pub snapshot: FullStateSnapshot,
}

/// Lightweight incremental delta bundle returned by `GET /sync/delta` (`[P1-06]`, `[P1-13]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeltaSyncBundle {
    pub checkpoint: StateCheckpoint,
    pub from_height: u64,
    pub blocks: Vec<Block>,
}

pub struct SyncServerHandle {
    pub local_addr: SocketAddr,
    shutdown: Option<oneshot::Sender<()>>,
    join: Option<tokio::task::JoinHandle<()>>,
}

impl SyncServerHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(j) = self.join.take() {
            let _ = j.await;
        }
    }
}

fn json_resp<T: Serialize>(status: StatusCode, val: T) -> Response<Full<Bytes>> {
    let bytes = serde_json::to_vec(&val).unwrap_or_else(|e| {
        format!(r#"{{"error":"serialization error: {e}"}}"#).into_bytes()
    });
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .header("x-content-type-options", "nosniff")
        .body(Full::new(Bytes::from(bytes)))
        .unwrap()
}

/// Starts the internal Root Consensus & Peer-Sync HTTP server (`--role validator`).
///
/// Serves ONLY `/sync/healthz`, `/sync/checkpoint`, `/sync/delta`, `/sync/snapshot`, and `/sync/tx`
/// (public JSON-RPC endpoints are strictly NOT mounted on root validator nodes!).
pub async fn start_sync_server(
    node: FortNode,
    bind_addr: SocketAddr,
    max_connections: usize,
) -> Result<SyncServerHandle> {
    start_sync_server_with_upstream(node, bind_addr, max_connections, Vec::new()).await
}

/// Start a consensus sync server that optionally forwards `POST /sync/tx` to an upstream primary
/// leader when running as an attesting replica validator (`[P0-02]`, `[P1-06]`).
pub async fn start_sync_server_with_upstream(
    node: FortNode,
    bind_addr: SocketAddr,
    max_connections: usize,
    upstream_leader_peers: Vec<String>,
) -> Result<SyncServerHandle> {
    start_sync_server_internal(node, bind_addr, max_connections, upstream_leader_peers, false).await
}

/// Starts a strictly read-only history sync server for RPC nodes (`--role rpc --serve-history true`)
/// exposing ONLY `/sync/healthz`, `/sync/archive/block/{h}`, `/sync/certificates`, and `/sync/certificates/index`
/// with ZERO local signing (`PinnedSnapshotStore` / `/sync/checkpoint` / `/sync/tx` disabled, `[D-CRIT-03]`).
pub async fn start_readonly_history_sync_server(
    node: FortNode,
    bind_addr: SocketAddr,
    max_connections: usize,
) -> Result<SyncServerHandle> {
    start_sync_server_internal(node, bind_addr, max_connections, Vec::new(), true).await
}

async fn start_sync_server_internal(
    node: FortNode,
    bind_addr: SocketAddr,
    max_connections: usize,
    upstream_leader_peers: Vec<String>,
    readonly_history_only: bool,
) -> Result<SyncServerHandle> {
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let conn_sem = Arc::new(Semaphore::new(max_connections.max(16)));
    let snapshot_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_SNAPSHOT_EXPORTS));
    let delta_sem = Arc::new(Semaphore::new(4));
    let cert_import_sem = Arc::new(Semaphore::new(2));
    let sync_auth_token: Option<Arc<String>> = std::env::var("FORT_SYNC_AUTH_TOKEN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(Arc::new);
    // `NETWORK-004`: Fail closed when binding `:9090` sync server on a non-loopback interface
    // without `FORT_SYNC_AUTH_TOKEN` (unless explicit dev override `FORT_SYNC_ALLOW_UNAUTHENTICATED=1`).
    let allow_unauth_dev = std::env::var("FORT_SYNC_ALLOW_UNAUTHENTICATED")
        .ok()
        .as_deref()
        == Some("1");
    if !bind_addr.ip().is_loopback() && sync_auth_token.is_none() && !allow_unauth_dev {
        bail!(
            "NETWORK-004: non-loopback --sync-bind ({bind_addr}) requires FORT_SYNC_AUTH_TOKEN (set FORT_SYNC_ALLOW_UNAUTHENTICATED=1 only for isolated dev/tests)"
        );
    }
    let ip_rate_limiter = Arc::new(SyncIpRateLimiter::new(
        SYNC_IP_RATE_WINDOW_SECS,
        SYNC_IP_MAX_REQS_PER_WINDOW,
    ));
    let pinned_snapshots = if readonly_history_only {
        None
    } else {
        Some(crate::snapshot::PinnedSnapshotStore::new(
            node.clone(),
            None,
            crate::snapshot::DEFAULT_SNAPSHOT_CHUNK_BYTES,
            10,
        ))
    };
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
    let upstream = Arc::new(upstream_leader_peers);
    // Opt-in isolated drill observation pipeline (`[A10]`): STRICTLY DISABLED by default on Chain 4080!
    let post_pipe: Option<Arc<crate::post_pipeline::PostAuditPipeline>> =
        if !readonly_history_only
            && std::env::var("FORT_ENABLE_POST_OBSERVATION").ok().as_deref() == Some("1")
        {
            Some(Arc::new(crate::post_pipeline::PostAuditPipeline::start(
                crate::post_pipeline::DEFAULT_MAX_QUEUE_ITEMS,
                crate::post_pipeline::DEFAULT_MAX_QUEUE_BYTES,
            )))
        } else {
            None
        };

    let join = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                res = listener.accept() => {
                    let (stream, peer) = match res {
                        Ok(v) => v,
                        Err(e) => {
                            tracing::warn!("sync accept error: {e}");
                            continue;
                        }
                    };
                    let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
                        drop(stream);
                        continue;
                    };
                    let io = TokioIo::new(stream);
                    let node_c = node.clone();
                    let up_c = upstream.clone();
                    let pipe_c = post_pipe.clone();
                    let snap_c = snapshot_sem.clone();
                    let delta_c = delta_sem.clone();
                    let cert_c = cert_import_sem.clone();
                    let auth_c = sync_auth_token.clone();
                    let pin_c = pinned_snapshots.clone();
                    let rl_c = ip_rate_limiter.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let node = node_c.clone();
                            let up = up_c.clone();
                            let pipe = pipe_c.clone();
                            let snap = snap_c.clone();
                            let delta = delta_c.clone();
                            let cert = cert_c.clone();
                            let auth = auth_c.clone();
                            let pin = pin_c.clone();
                            let rl = rl_c.clone();
                            async move {
                                if !rl.allow(peer.ip()) {
                                    return Ok::<_, hyper::Error>(json_resp(
                                        StatusCode::TOO_MANY_REQUESTS,
                                        json!({ "error": "sync rate limit exceeded" }),
                                    ));
                                }
                                Ok::<_, hyper::Error>(
                                    handle_sync_req(
                                        req,
                                        peer,
                                        node,
                                        up,
                                        pipe,
                                        snap,
                                        delta,
                                        cert,
                                        auth,
                                        pin,
                                        readonly_history_only,
                                    )
                                    .await,
                                )
                            }
                        });
                        let mut builder = http1::Builder::new();
                        builder.timer(hyper_util::rt::TokioTimer::new());
                        builder.header_read_timeout(std::time::Duration::from_secs(5));
                        let _ = builder.serve_connection(io, svc).await;
                    });
                }
            }
        }
    });

    Ok(SyncServerHandle {
        local_addr,
        shutdown: Some(shutdown_tx),
        join: Some(join),
    })
}

async fn read_sync_body(
    body: Incoming,
    limit: usize,
    too_large_msg: &str,
) -> std::result::Result<Bytes, Response<Full<Bytes>>> {
    match tokio::time::timeout(SYNC_BODY_READ_TIMEOUT, Limited::new(body, limit).collect()).await {
        Ok(Ok(c)) => Ok(c.to_bytes()),
        Ok(Err(e)) => {
            if e.downcast_ref::<http_body_util::LengthLimitError>().is_some() {
                Err(json_resp(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    json!({ "error": too_large_msg }),
                ))
            } else {
                Err(json_resp(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": format!("sync body read failed: {e}") }),
                ))
            }
        }
        Err(_) => Err(json_resp(
            StatusCode::REQUEST_TIMEOUT,
            json!({ "error": "sync request body timed out" }),
        )),
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_sync_req(
    req: Request<Incoming>,
    peer: SocketAddr,
    node: FortNode,
    upstream_leader_peers: Arc<Vec<String>>,
    post_pipe: Option<Arc<crate::post_pipeline::PostAuditPipeline>>,
    snapshot_sem: Arc<Semaphore>,
    delta_sem: Arc<Semaphore>,
    cert_import_sem: Arc<Semaphore>,
    sync_auth_token: Option<Arc<String>>,
    pinned_snapshots: Option<Arc<crate::snapshot::PinnedSnapshotStore>>,
    readonly_history_only: bool,
) -> Response<Full<Bytes>> {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();

    // `NETWORK-012` & `NETWORK-004`: Constant-time Bearer token auth on `:9090` sync endpoints.
    // `/sync/healthz` returns minimal `{"ok": true}` unauthenticated for ALB healthchecks and
    // reveals operational signer/fencing/lease telemetry ONLY to authenticated callers!
    let bearer_authed = match sync_auth_token {
        Some(ref expected) => {
            use subtle::ConstantTimeEq;
            let provided = req
                .headers()
                .get(http::header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.strip_prefix("Bearer "))
                .unwrap_or("");
            provided.len() == expected.len()
                && bool::from(provided.as_bytes().ct_eq(expected.as_bytes()))
        }
        None => false,
    };
    if path != "/sync/healthz" && sync_auth_token.is_some() && !bearer_authed {
        return json_resp(
            StatusCode::UNAUTHORIZED,
            json!({ "error": "missing or invalid sync bearer token" }),
        );
    }

    if readonly_history_only {
        let allowed = method == Method::GET
            && (path == "/sync/healthz"
                || path.starts_with("/sync/archive/block/")
                || path == "/sync/certificates"
                || path == "/sync/certificates/heights");
        if !allowed {
            return json_resp(
                StatusCode::FORBIDDEN,
                json!({ "error": "endpoint disabled on read-only history server" }),
            );
        }
    }

    if method == Method::GET && path == "/sync/healthz" {
        if !bearer_authed {
            return json_resp(StatusCode::OK, json!({ "ok": true }));
        }
        let signer = node.signer_status_summary().ok();
        return json_resp(
            StatusCode::OK,
            json!({
                "ok": true,
                "version": env!("CARGO_PKG_VERSION"),
                "role": "consensus-sync",
                "chain_id": node.chain_id(),
                "public_rpc": false,
                "height": node.latest_height(),
                "history_complete": node.is_history_complete(),
                "history_synced_floor": node.history_synced_floor(),
                "durable_signer": node.is_durable_signer(),
                "signer_initialized": signer.as_ref().map(|s| s.signer_initialized),
                "signed_count": signer.as_ref().map(|s| s.signed_count),
                "highest_signed_height": signer.as_ref().and_then(|s| s.highest_signed_height),
                "highest_signed_block_hash": signer.as_ref().and_then(|s| s.highest_signed_block_hash.clone()),
                "lock_fenced": signer.as_ref().map(|s| s.lock_fenced).unwrap_or(false),
                "fencing_token": signer.as_ref().and_then(|s| s.fencing_token),
                "lease_holder_id": signer.as_ref().and_then(|s| s.lease_holder_id.clone()),
                "build_git_sha": signer.as_ref().and_then(|s| s.build_git_sha.clone()),
                "image_digest": signer.as_ref().and_then(|s| s.image_digest.clone()),
                "note_tree_epoch": node.note_tree_epoch(),
                "validator": node.validator_address().to_bech32m(),
            }),
        );
    }

    if method == Method::GET && path == "/sync/checkpoint" {
        return match node.signed_checkpoint() {
            Ok(ckpt) => json_resp(StatusCode::OK, ckpt),
            Err(e) => json_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "error": e.to_string() }),
            ),
        };
    }

    // Peer-served raw FORTAR01 archived block (`v0.6.0`, zero S3 required, up to 64 MiB `ARCHIVE_LIMIT`).
    // [C-H4 / C-H5 / C-L2] Strip exact prefix, gate on finalized height, and offload to `spawn_blocking` under semaphore!
    if method == Method::GET {
        if let Some(h_str) = path.strip_prefix("/sync/archive/block/") {
            let Ok(height) = h_str.parse::<u64>() else {
                return json_resp(StatusCode::BAD_REQUEST, json!({ "error": "invalid block height" }));
            };
            if height == 0 || height > node.finalized_height() {
                return json_resp(StatusCode::NOT_FOUND, json!({ "error": "finalized block not found" }));
            }
            let Ok(_permit) = snapshot_sem.clone().try_acquire_owned() else {
                return json_resp(StatusCode::TOO_MANY_REQUESTS, json!({ "error": "archive serve busy" }));
            };
            let node_c = node.clone();
            let res = tokio::task::spawn_blocking(move || {
                let block = node_c.get_block(height)?;
                Some(crate::packed::encode_archive(block))
            })
            .await;
            return match res {
                Ok(Some(Ok(wire))) => Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "application/vnd.fortitude.archive-v1")
                    .header("x-content-type-options", "nosniff")
                    .body(Full::new(Bytes::from(wire)))
                    .unwrap(),
                Ok(None) => json_resp(StatusCode::NOT_FOUND, json!({ "error": "block not found" })),
                Ok(Some(Err(e))) => json_resp(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    json!({ "error": e.to_string() }),
                ),
                Err(e) => json_resp(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    json!({ "error": format!("archive task failed: {e}") }),
                ),
            };
        }
    }

    // FIP-113 chunked Merkle-verified snapshot manifest (`FORTSS01`, `v0.6.0`).
    if method == Method::GET && path == "/sync/snapshot/manifest" {
        let Some(pin) = pinned_snapshots.clone() else {
            return json_resp(StatusCode::FORBIDDEN, json!({ "error": "snapshots disabled" }));
        };
        let Ok(_permit) = snapshot_sem.clone().try_acquire_owned() else {
            return json_resp(StatusCode::TOO_MANY_REQUESTS, json!({ "error": "snapshot export busy" }));
        };
        let res = tokio::task::spawn_blocking(move || pin.get_or_pin_latest()).await;
        return match res {
            Ok(Ok(manifest)) => json_resp(StatusCode::OK, manifest),
            Ok(Err(e)) => json_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "error": e.to_string() }),
            ),
            Err(e) => json_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "error": format!("snapshot pin task failed: {e}") }),
            ),
        };
    }

    // FIP-113 individual snapshot chunk + Merkle inclusion proof (`GET /sync/snapshot/chunk/{manifest_hex}/{idx}`).
    if method == Method::GET {
        if let Some(rest) = path.strip_prefix("/sync/snapshot/chunk/") {
            let Some(pin) = pinned_snapshots.clone() else {
                return json_resp(StatusCode::FORBIDDEN, json!({ "error": "snapshots disabled" }));
            };
            let Some((mh_hex, idx_str)) = rest.split_once('/') else {
                return json_resp(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": "expected /sync/snapshot/chunk/<manifest_hex>/<idx>" }),
                );
            };
            let Ok(mh_raw) = hex::decode(mh_hex) else {
                return json_resp(StatusCode::BAD_REQUEST, json!({ "error": "invalid manifest hex" }));
            };
            let Ok(mh): std::result::Result<[u8; 32], _> = mh_raw.try_into() else {
                return json_resp(StatusCode::BAD_REQUEST, json!({ "error": "manifest hash must be 32 bytes" }));
            };
            let Ok(idx) = idx_str.parse::<u32>() else {
                return json_resp(StatusCode::BAD_REQUEST, json!({ "error": "invalid chunk index" }));
            };
            let Ok(_permit) = snapshot_sem.clone().try_acquire_owned() else {
                return json_resp(StatusCode::TOO_MANY_REQUESTS, json!({ "error": "snapshot chunk serve busy" }));
            };
            let res = tokio::task::spawn_blocking(move || pin.get_chunk_bytes_and_proof(&mh, idx)).await;
            return match res {
                Ok(Some((chunk_bytes, proof_hashes))) => json_resp(
                    StatusCode::OK,
                    crate::snapshot::SnapshotChunkPayload {
                        manifest_hash: mh,
                        chunk_index: idx,
                        chunk_hex: hex::encode(chunk_bytes),
                        proof_hashes,
                    },
                ),
                Ok(None) => json_resp(
                    StatusCode::NOT_FOUND,
                    json!({ "error": "snapshot manifest or chunk not found" }),
                ),
                Err(e) => json_resp(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    json!({ "error": format!("snapshot chunk task failed: {e}") }),
                ),
            };
        }
    }

    if method == Method::GET && path == "/sync/delta" {
        // `NETWORK-012`: Bound concurrent `/sync/delta` exports so blocking disk/encode cannot saturate worker pool.
        let Ok(_delta_permit) = delta_sem.try_acquire() else {
            return json_resp(
                StatusCode::TOO_MANY_REQUESTS,
                json!({ "error": "delta export concurrency limit reached; retry shortly" }),
            );
        };
        let mut from_height = 1u64;
        let mut to_height: Option<u64> = None;
        let mut limit = MAX_DELTA_BLOCKS;
        let mut max_bytes = 8 * 1024 * 1024usize;
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == "from_height" {
                    from_height = v.parse().unwrap_or(1).max(1);
                } else if k == "to_height" {
                    to_height = v.parse().ok().map(|h: u64| h.max(1));
                } else if k == "limit" {
                    limit = v.parse().unwrap_or(MAX_DELTA_BLOCKS).clamp(1, MAX_DELTA_BLOCKS);
                } else if k == "max_bytes" {
                    max_bytes = v
                        .parse()
                        .unwrap_or(8 * 1024 * 1024)
                        .clamp(512 * 1024, 12 * 1024 * 1024);
                }
            }
        }
        let mut formats = query.split('&').filter_map(|p| p.strip_prefix("format="));
        let packed = match (formats.next(), formats.next()) {
            (None | Some("json"), None) => false,
            (Some("packed-v1"), None) => true,
            _ => return json_resp(StatusCode::BAD_REQUEST, json!({"error":"invalid delta format"})),
        };
        let node_c = node.clone();
        let target_height = to_height.unwrap_or(from_height);
        let reverse = to_height.is_some();
        let res = match tokio::task::spawn_blocking(move || {
            node_c.delta_page(target_height, limit, max_bytes, reverse, packed)
        })
        .await
        {
            Ok(r) => r,
            Err(e) => {
                return json_resp(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    json!({ "error": format!("delta export task failed: {e}") }),
                );
            }
        };
        return match res {
            Ok(bundle) if packed => {
                match crate::packed::encode_delta(bundle) {
                    Ok(wire) => Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "application/vnd.fortitude.delta-v1")
                        .header("x-content-type-options", "nosniff")
                        .body(Full::new(Bytes::from(wire))).unwrap(),
                    Err(_) => json_resp(StatusCode::PAYLOAD_TOO_LARGE,
                        json!({"error":"delta exceeds packed sync limits"})),
                }
            }
            Ok(bundle) => json_resp(StatusCode::OK, bundle),
            Err(e) => json_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "error": e.to_string() }),
            ),
        };
    }

    // Governance upgrade readiness vote exchange (`[P1-10]`)
    if method == Method::GET && path == "/sync/upgrade-votes" {
        return json_resp(StatusCode::OK, node.pending_readiness_votes());
    }

    // Historical finality certificate index replication (`[A02]`, paged `[A07]`)
    if method == Method::GET && path == "/sync/certificates/heights" {
        let mut after_height = 0u64;
        let mut limit = 1000usize;
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == "after" || k == "after_height" {
                    after_height = v.parse().unwrap_or(0);
                } else if k == "limit" {
                    limit = v.parse().unwrap_or(1000).clamp(1, 1000);
                }
            }
        }
        return match node.list_finality_certificate_heights_paged(after_height, limit) {
            Ok((heights, count)) => json_resp(
                StatusCode::OK,
                json!({ "count": count, "heights": heights }),
            ),
            Err(e) => json_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "error": e.to_string() }),
            ),
        };
    }

    if method == Method::GET && path == "/sync/certificates" {
        let mut after_height = 0u64;
        let mut limit = 64usize;
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == "after" || k == "after_height" {
                    after_height = v.parse().unwrap_or(0);
                } else if k == "limit" {
                    limit = v.parse().unwrap_or(64).clamp(1, 256);
                }
            }
        }
        return match node.list_finality_certificates_paged(after_height, limit) {
            Ok(certs) => json_resp(StatusCode::OK, certs),
            Err(e) => json_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "error": e.to_string() }),
            ),
        };
    }

    if method == Method::POST && path == "/sync/certificates/import" {
        // `NETWORK-012`: Bound concurrent `/sync/certificates/import` calls and offload ML-DSA-65
        // signature verification onto `spawn_blocking`!
        let Ok(_cert_permit) = cert_import_sem.try_acquire() else {
            return json_resp(
                StatusCode::TOO_MANY_REQUESTS,
                json!({ "error": "certificate import concurrency limit reached; retry shortly" }),
            );
        };
        let body = match read_sync_body(
            req.into_body(),
            4 * 1024 * 1024,
            "certificate import payload too large",
        )
        .await
        {
            Ok(b) => b,
            Err(resp) => return resp,
        };
        let node_c = node.clone();
        let res = tokio::task::spawn_blocking(move || -> std::result::Result<Vec<u64>, String> {
            let certs: Vec<FinalityCertificate> =
                if let Ok(list) = serde_json::from_slice::<Vec<FinalityCertificate>>(&body) {
                    list
                } else if let Ok(single) = serde_json::from_slice::<FinalityCertificate>(&body) {
                    vec![single]
                } else {
                    return Err("invalid FinalityCertificate JSON payload".to_string());
                };
            if certs.len() > 256 {
                return Err("certificate import batch exceeds 256 certificates".to_string());
            }
            let mut imported_heights = Vec::new();
            for cert in certs {
                let h = cert.height;
                match node_c.import_verified_finality_certificate(cert) {
                    Ok(true) => imported_heights.push(h),
                    Ok(false) => {}
                    Err(e) => return Err(format!("certificate height {h} rejected: {e}")),
                }
            }
            Ok(imported_heights)
        })
        .await;
        return match res {
            Ok(Ok(imported_heights)) => json_resp(
                StatusCode::OK,
                json!({ "ok": true, "imported": imported_heights.len(), "heights": imported_heights }),
            ),
            Ok(Err(msg)) => json_resp(StatusCode::BAD_REQUEST, json!({ "error": msg })),
            Err(e) => json_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "error": format!("certificate import task failed: {e}") }),
            ),
        };
    }

    if method == Method::POST && path == "/sync/upgrade-vote" {
        let body = match read_sync_body(
            req.into_body(),
            64 * 1024,
            "upgrade vote payload too large",
        )
        .await
        {
            Ok(b) => b,
            Err(resp) => return resp,
        };
        let vote: SignedReadinessVote = match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(e) => {
                return json_resp(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": format!("invalid upgrade vote: {e}") }),
                );
            }
        };
        let inserted = match node.record_readiness_vote(vote.clone()) {
            Ok(inserted) => inserted,
            Err(e) => return json_resp(StatusCode::BAD_REQUEST, json!({ "error": e.to_string() })),
        };
        // Forward newly recorded valid roster vote upstream to leader when running as replica (`[NODE-01]`)
        if inserted {
            for peer in upstream_leader_peers.iter() {
                let _ = relay_upgrade_vote_to_peer(peer, &vote).await;
            }
        }
        return json_resp(StatusCode::ACCEPTED, json!({ "ok": true, "inserted": inserted }));
    }

    if method == Method::GET && path == "/sync/snapshot" {
        let Ok(_snap_permit) = snapshot_sem.try_acquire() else {
            return json_resp(
                StatusCode::TOO_MANY_REQUESTS,
                json!({ "error": "snapshot export concurrency limit reached; retry shortly" }),
            );
        };
        let node_c = node.clone();
        let res = match tokio::task::spawn_blocking(move || node_c.export_sync_bundle()).await {
            Ok(r) => r,
            Err(e) => {
                return json_resp(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    json!({ "error": format!("snapshot export task failed: {e}") }),
                );
            }
        };
        return match res {
            Ok(bundle) => json_resp(StatusCode::OK, bundle),
            Err(e) => json_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "error": e.to_string() }),
            ),
        };
    }

    if method == Method::POST && path == "/sync/tx" {
        let (body, elevated) = match crate::rpc::collect_tx_body_with_porep_allowance(
            req.into_body(),
            crate::types::MAX_TX_JSON_BYTES_V9,
            crate::types::MAX_POREP_TX_JSON_BYTES,
            SYNC_BODY_READ_TIMEOUT,
            false,
            "tx payload too large",
        )
        .await
        {
            Ok(v) => v,
            Err((status, msg)) => return json_resp(status, json!({ "error": msg })),
        };
        let env: TxEnvelope = match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(e) => {
                if elevated {
                    return json_resp(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        json!({ "error": "tx payload too large" }),
                    );
                }
                return json_resp(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": format!("invalid tx: {e}") }),
                );
            }
        };
        if elevated
            && !matches!(
                &env.body.kind,
                crate::types::TxKind::System(sys) if sys.action.is_porep()
            )
        {
            return json_resp(
                StatusCode::PAYLOAD_TOO_LARGE,
                json!({ "error": "non-PoRep tx payload too large" }),
            );
        }
        if !upstream_leader_peers.is_empty() {
            // Pre-verify size cap, policy, PQ sig / STARK proof, fee floor, and nullifiers BEFORE forwarding (`[NODE-M04]`, `[SYNC-02]`)!
            let node_c = node.clone();
            let env_c = env.clone();
            let val_res = tokio::task::spawn_blocking(move || node_c.validate_tx_for_admission(&env_c))
                .await
                .map_err(|e| anyhow!("tx validation task failed: {e}"))
                .and_then(|r| r);
            if let Err(e) = val_res {
                return json_resp(StatusCode::BAD_REQUEST, json!({ "error": e.to_string() }));
            }
            if let Err(e) = node.preflight_attached_value_call(&env).await {
                return json_resp(StatusCode::BAD_REQUEST, json!({ "error": e.to_string() }));
            }
            let mut last_err = String::from("no upstream leader reachable");
            for peer in upstream_leader_peers.iter() {
                match relay_tx_to_peer(peer, &env).await {
                    Ok(hash) => {
                        return json_resp(
                            StatusCode::ACCEPTED,
                            json!({ "tx_hash": hex::encode(hash), "relayed": true }),
                        );
                    }
                    Err(e) => last_err = e.to_string(),
                }
            }
            return json_resp(StatusCode::BAD_GATEWAY, json!({ "error": last_err }));
        }
        let node_c = node.clone();
        let env_c = env.clone();
        let val_res = tokio::task::spawn_blocking(move || node_c.validate_tx_for_admission(&env_c))
            .await
            .map_err(|e| anyhow!("tx validation task failed: {e}"))
            .and_then(|r| r);
        let wire_bytes = match val_res {
            Ok(wb) => wb,
            Err(e) => return json_resp(StatusCode::BAD_REQUEST, json!({ "error": e.to_string() })),
        };
        if let Err(e) = node.preflight_attached_value_call(&env).await {
            return json_resp(StatusCode::BAD_REQUEST, json!({ "error": e.to_string() }));
        }
        let node_c = node.clone();
        let submit_res =
            tokio::task::spawn_blocking(move || node_c.submit_tx_prevalidated(env, wire_bytes))
                .await
                .map_err(|e| anyhow!("tx submit task failed: {e}"))
                .and_then(|r| r);
        return match submit_res {
            Ok(hash) => json_resp(StatusCode::ACCEPTED, json!({ "tx_hash": hex::encode(hash) })),
            Err(e) => json_resp(StatusCode::BAD_REQUEST, json!({ "error": e.to_string() })),
        };
    }

    if method == Method::GET && path == "/sync/post-observe/stats" {
        return match post_pipe {
            Some(ref pipe) => json_resp(
                StatusCode::OK,
                serde_json::to_value(pipe.stats()).unwrap_or_else(|_| json!({})),
            ),
            None => json_resp(
                StatusCode::NOT_FOUND,
                json!({ "error": "PoSt observation pipeline disabled" }),
            ),
        };
    }

    if method == Method::POST && path == "/sync/post-observe" {
        let Some(ref pipe) = post_pipe else {
            return json_resp(
                StatusCode::NOT_FOUND,
                json!({ "error": "PoSt observation pipeline disabled" }),
            );
        };
        // Reject non-local observation callers unless explicitly opted in for isolated drill hosts (`[NODE-M10]`).
        let allow_remote =
            std::env::var("FORT_ALLOW_REMOTE_POST_OBSERVE").ok().as_deref() == Some("1");
        if !peer.ip().is_loopback() && !allow_remote {
            return json_resp(
                StatusCode::FORBIDDEN,
                json!({ "error": "non-local PoSt observation rejected" }),
            );
        }
        use crate::post_pipeline::{PostVerifyJob, OBSERVE_BYTES};
        // Reserve bounded parsing and ingress capacity independently of the
        // verifier queue. A stalled observation cannot occupy every sync slot.
        static INGRESS: Semaphore = Semaphore::const_new(4);
        let Ok(permit) = INGRESS.try_acquire() else {
            return json_resp(StatusCode::TOO_MANY_REQUESTS, json!({"error":"observation ingress busy"}));
        };
        let started = std::time::Instant::now();
        let compact = req.headers().get(http::header::CONTENT_TYPE)
            .is_some_and(|value| value == "application/octet-stream");
        let limit = if compact { OBSERVE_BYTES } else { 1024 * 1024 };
        let request = Limited::new(req.into_body(), limit).collect();
        let body = match tokio::time::timeout(PEER_REQUEST_TIMEOUT, request).await {
            Ok(Ok(c)) => c.to_bytes(),
            Ok(Err(_)) => return json_resp(StatusCode::PAYLOAD_TOO_LARGE, json!({"error":"observation too large"})),
            Err(_) => return json_resp(StatusCode::REQUEST_TIMEOUT, json!({"error":"observation body timed out"})),
        };
        #[derive(serde::Deserialize)]
        struct PostObserveReq {
            #[serde(deserialize_with = "fort_crypto::hex_serde::deserialize_bytes")]
            response_bytes: Vec<u8>,
            #[serde(deserialize_with = "fort_crypto::hex_serde::deserialize_bytes")]
            provider_pubkey: Vec<u8>,
            #[serde(default, deserialize_with = "fort_crypto::hex_serde::deserialize_opt_bytes32")]
            expected_comm_r: Option<[u8; 32]>,
            region_indices: Option<[u32; 32]>,
            arrived_slot: u64,
            close_slot: u64,
            valid_opportunities: usize,
            required_opportunities: usize,
        }
        let mut job = if compact {
            match PostVerifyJob::decode_observation(&body) {
                Ok(job) => { drop(permit); job }
                Err(e) => return json_resp(StatusCode::BAD_REQUEST, json!({"error":e})),
            }
        } else {
            // Compatibility with existing JSON clients. The permit stays with
            // the parser even if the caller disconnects.
            let parsed = tokio::task::spawn_blocking(move || {
                let _guard = permit;
                serde_json::from_slice::<PostObserveReq>(&body)
            }).await;
            let Ok(Ok(p)) = parsed else {
                return json_resp(StatusCode::BAD_REQUEST, json!({"error":"invalid observation"}));
            };
            PostVerifyJob {
                response_bytes: p.response_bytes, provider_pubkey: p.provider_pubkey,
                expected_comm_r: p.expected_comm_r, region_indices: p.region_indices,
                arrived_slot: p.arrived_slot, close_slot: p.close_slot,
                valid_opportunities: p.valid_opportunities, required_opportunities: p.required_opportunities,
                enqueued_at: None,
            }
        };
        if job.expected_comm_r.is_none()
            || job.region_indices.is_none()
            || job.response_bytes.len() != crate::post_pipeline::FIP107_RESPONSE_BYTES
            || job.provider_pubkey.len() != 1952
            || job.required_opportunities == 0
            || job.close_slot == 0
            || job.valid_opportunities > job.required_opportunities.saturating_mul(100).max(1000)
            || !crate::post_pipeline::verify_region_schedule_seed(
                &job.response_bytes[..crate::post_pipeline::FIP107_BODY_BYTES],
                job.region_indices.as_ref().unwrap(),
            )
        {
            return json_resp(
                StatusCode::BAD_REQUEST,
                json!({"error":"incomplete or invalid observation context"}),
            );
        }
        job.enqueued_at = Some(started);
        let pending = match pipe.try_submit(job) {
            Ok(pending) => pending,
            Err(e) => return json_resp(StatusCode::TOO_MANY_REQUESTS, json!({"error":e})),
        };
        return match tokio::time::timeout(PEER_REQUEST_TIMEOUT, pending).await {
            Ok(Ok((digest, outcome))) => json_resp(StatusCode::ACCEPTED,
                json!({"digest":hex::encode(digest), "outcome":outcome.as_str()})),
            _ => json_resp(StatusCode::SERVICE_UNAVAILABLE, json!({"error":"observation result unavailable"})),
        };
    }

    json_resp(
        StatusCode::NOT_FOUND,
        json!({ "error": "public RPC is disabled on consensus root nodes; use /sync/* endpoints" }),
    )
}

async fn fetch_json_bounded<T: serde::de::DeserializeOwned>(url: &str, max_bytes: usize) -> Result<T> {
    Ok(serde_json::from_slice(&fetch_bytes_bounded(url, max_bytes).await?)?)
}

async fn fetch_delta(url: &str) -> Result<DeltaSyncBundle> {
    // Old hosts ignore the format parameter and return their original JSON bundle.
    let bytes = fetch_bytes_bounded(&format!("{url}&format=packed-v1"), crate::packed::DELTA_LIMIT).await?;
    if bytes.starts_with(crate::packed::DELTA_MAGIC)
        || bytes.starts_with(crate::packed::DELTA_MAGIC_V2)
    {
        crate::packed::decode_delta(&bytes)
    } else {
        Ok(serde_json::from_slice(&bytes)?)
    }
}

async fn fetch_bytes_bounded(url: &str, max_bytes: usize) -> Result<Bytes> {
    let fut = async {
        let resp = send_sync_http_request(Method::GET, url, None, None).await?;
        if !resp.status().is_success() {
            bail!("HTTP {} from {url}", resp.status());
        }
        let body = Limited::new(resp.into_body(), max_bytes)
            .collect()
            .await
            .map_err(|e| anyhow!("response body error from {url}: {e}"))?
            .to_bytes();
        Ok::<Bytes, anyhow::Error>(body)
    };
    tokio::time::timeout(PEER_REQUEST_TIMEOUT, fut)
        .await
        .map_err(|_| anyhow!("timeout fetching {url}"))?
}

/// Relays a signed upgrade readiness vote to an upstream consensus peer's `/sync/upgrade-vote` (`[P1-10]`).
pub async fn relay_upgrade_vote_to_peer(peer_base_url: &str, vote: &SignedReadinessVote) -> Result<()> {
    let fut = async {
        let bytes = serde_json::to_vec(vote)?;
        let url = format!("{}/sync/upgrade-vote", peer_base_url.trim_end_matches('/'));
        let resp = send_sync_http_request(
            Method::POST,
            &url,
            Some(Bytes::from(bytes)),
            Some("application/json"),
        )
        .await?;
        if !resp.status().is_success() {
            bail!("upstream peer rejected upgrade vote (HTTP {})", resp.status());
        }
        Ok::<(), anyhow::Error>(())
    };
    tokio::time::timeout(PEER_REQUEST_TIMEOUT, fut)
        .await
        .map_err(|_| anyhow!("timeout relaying upgrade vote to {peer_base_url}"))?
}

/// Newest-first verified reverse history backfill with automatic verified S3/HTTP archive
/// fallback (`[A03]`, `[P1-06]`, `[P1-13]`):
/// - Anchors page 1 to `certified_tip_hash` (or to the already-verified `block[floor].parent_hash`
///   when resuming after an interruption/restart!).
/// - First pulls `<= 8 MiB` byte-bounded pages from live agreeing peers.
/// - When peers exhaust their retained block ring (e.g. >128 blocks), automatically falls back to
///   fetching content-addressed blocks from `archive_cfg` in verified 32-block chunks, persisting
///   each verified chunk & updating `history_synced_floor` in SQLite immediately so partial
///   downloads resume cleanly!
async fn backfill_history_reverse(
    node: &FortNode,
    peer_urls: &[String],
    archive_cfg: Option<&S3ArchiveConfig>,
    certified_height: u64,
    certified_tip_hash: [u8; 32],
) {
    if certified_height == 0 || node.is_history_complete() {
        return;
    }
    let max_pages = (certified_height as usize).saturating_add(4);
    for _ in 0..max_pages {
        if node.is_history_complete() {
            break;
        }
        let floor = node.history_synced_floor();
        let (target_to, expected_hash) = if floor > 1 && floor <= certified_height {
            match node.get_block(floor) {
                Some(b) => (floor - 1, b.header.parent_hash),
                None => (certified_height, certified_tip_hash),
            }
        } else {
            (certified_height, certified_tip_hash)
        };
        if target_to == 0 {
            break;
        }
        let mut progressed = false;
        for peer_url in peer_urls {
            let delta_url = format!(
                "{}/sync/delta?to_height={target_to}&limit={MAX_DELTA_BLOCKS}&max_bytes={}",
                peer_url.trim_end_matches('/'),
                8 * 1024 * 1024
            );
            let Ok(delta) =
                fetch_delta(&delta_url).await
            else {
                continue;
            };
            if delta.blocks.is_empty() {
                continue;
            }
            if let Some((lowest, _)) = node.import_verified_history_blocks(delta.blocks, expected_hash) {
                progressed = true;
                if lowest <= 1 {
                    return;
                }
                break;
            }
        }
        // Automatic verified archive fallback once live peers exhaust their 128-block ring (`[A03]`).
        if !progressed {
            if let Some(cfg) = archive_cfg {
                const ARCHIVE_CHUNK: u64 = 32;
                let mut rev_chunk = Vec::with_capacity(ARCHIVE_CHUNK as usize);
                let mut cur_h = target_to;
                let mut cur_hash = expected_hash;
                let stop_h = target_to.saturating_sub(ARCHIVE_CHUNK - 1).max(1);
                while cur_h >= stop_h {
                    match fetch_archived_block_from_s3(cfg, node.chain_id(), cur_h, &cur_hash).await
                    {
                        Ok(blk) => {
                            let parent = blk.header.parent_hash;
                            rev_chunk.push(blk);
                            if cur_h == stop_h {
                                break;
                            }
                            cur_h -= 1;
                            cur_hash = parent;
                        }
                        Err(e) => {
                            tracing::warn!(
                                height = cur_h,
                                "archive reverse backfill stopped on missing/invalid block: {e}"
                            );
                            break;
                        }
                    }
                }
                if !rev_chunk.is_empty() {
                    rev_chunk.reverse();
                    if let Some((lowest, _)) =
                        node.import_verified_history_blocks(rev_chunk, expected_hash)
                    {
                        progressed = true;
                        if lowest <= 1 {
                            return;
                        }
                    }
                }
            }
        }
        if !progressed {
            break;
        }
    }
}

/// Peerless cold bootstrap directly from a verified S3/HTTP block archive up to a trusted
/// `FinalityCertificate` (`[A03]`):
/// - Verifies `trusted_cert` against `trusted_validators` and `min_quorum`.
/// - Walks backwards from `(trusted_cert.height, trusted_cert.block_hash)` down to
///   `node.latest_height() + 1` with ZERO live peers required.
/// - Supports resuming interrupted partial downloads via an optional local `cache_dir` (content-
///   addressed gzip files) AND resumes mid-replay cleanly from `node.latest_height() + 1`.
/// - Explicitly identifies any missing height or broken `parent_hash` link as an archive gap error
///   before modifying state, and requires the final replayed `StateRoots` to match `trusted_cert`.
pub async fn bootstrap_from_archive(
    node: &FortNode,
    archive_cfg: &S3ArchiveConfig,
    trusted_cert: &FinalityCertificate,
    trusted_validators: Option<&[Address]>,
    min_quorum: usize,
    cache_dir: Option<&std::path::Path>,
) -> Result<u64> {
    if !trusted_cert.verify(
        node.chain_id(),
        node.genesis_hash(),
        trusted_validators,
        min_quorum,
    ) {
        bail!("trusted finality certificate failed independent quorum verification");
    }
    if trusted_cert.height == 0 {
        return Ok(0);
    }
    let start_h = node.latest_height() + 1;
    if start_h > trusted_cert.height {
        if node.state_roots()? != trusted_cert.roots {
            bail!(
                "local state roots at height {} do not match trusted checkpoint roots at height {}",
                node.latest_height(),
                trusted_cert.height
            );
        }
        record_sync_certificate(node, trusted_cert.clone())?;
        return Ok(trusted_cert.height);
    }

    if let Some(dir) = cache_dir {
        std::fs::create_dir_all(dir)?;
    }

    let mut rev_blocks: Vec<Block> =
        Vec::with_capacity(((trusted_cert.height - start_h + 1) as usize).min(1024));
    let mut cur_h = trusted_cert.height;
    let mut cur_hash = trusted_cert.block_hash;
    while cur_h >= start_h {
        let cache_path = cache_dir.map(|d| {
            d.join(format!(
                "{}-{cur_h:012}-{}.block.json.gz",
                node.chain_id(),
                hex::encode(&cur_hash[..4])
            ))
        });

        let cached_blk = cache_path.as_ref().and_then(|p| {
            let bytes = std::fs::read(p).ok()?;
            let blk = decode_archived_block_gz(&bytes).ok()?;
            if blk.header.chain_id == node.chain_id()
                && blk.header.height == cur_h
                && blk.header.block_hash() == cur_hash
            {
                Some(blk)
            } else {
                None
            }
        });

        let blk = match cached_blk {
            Some(b) => b,
            None => {
                let fetched = fetch_archived_block_from_s3(
                    archive_cfg,
                    node.chain_id(),
                    cur_h,
                    &cur_hash,
                )
                .await
                .map_err(|e| {
                    anyhow!(
                        "archive gap or fetch failure at height {cur_h} (expected block {}): {e}",
                        hex::encode(cur_hash)
                    )
                })?;
                if let Some(ref p) = cache_path {
                    if let Ok(gz) = encode_archived_block_gz(&fetched) {
                        let tmp = p.with_extension("gz.tmp");
                        if std::fs::write(&tmp, &gz).is_ok() {
                            let _ = std::fs::rename(&tmp, p);
                        }
                    }
                }
                fetched
            }
        };

        let parent = blk.header.parent_hash;
        if cur_h == 1 && parent != [0u8; 32] && parent != node.genesis_hash() {
            bail!(
                "archive gap at height 1: parent_hash {} does not match genesis root",
                hex::encode(parent),
            );
        }
        if cur_h == start_h && start_h > 1 {
            if let Some(prev_blk) = node.get_block(start_h - 1) {
                if parent != prev_blk.header.block_hash() {
                    bail!(
                        "archive discontinuity at height {start_h}: parent_hash {} does not match local block {} hash {}",
                        hex::encode(parent),
                        start_h - 1,
                        hex::encode(prev_blk.header.block_hash())
                    );
                }
            }
        }
        rev_blocks.push(blk);
        if cur_h == start_h {
            break;
        }
        cur_h -= 1;
        cur_hash = parent;
    }

    rev_blocks.reverse();
    for blk in rev_blocks {
        let bh = blk.header.height;
        node.apply_verified_block(blk).await.map_err(|e| {
            anyhow!("archive replay failed at height {bh}: {e}")
        })?;
    }

    let final_roots = node.state_roots()?;
    if final_roots != trusted_cert.roots {
        bail!(
            "archive replay state_roots mismatch at height {}: got {}, expected {}",
            trusted_cert.height,
            hex::encode(final_roots.state_root),
            hex::encode(trusted_cert.roots.state_root)
        );
    }
    record_sync_certificate(node, trusted_cert.clone())?;
    Ok(trusted_cert.height)
}

/// Pulls active signed upgrade readiness votes from agreeing peers so every replica obtains the
/// identical governance vote set prior to activation (`[P1-10]`).
async fn sync_upgrade_votes_from_peers(node: &FortNode, peer_urls: &[String]) {
    for peer_url in peer_urls {
        let ep = format!("{}/sync/upgrade-votes", peer_url.trim_end_matches('/'));
        if let Ok(votes) = fetch_json_bounded::<Vec<SignedReadinessVote>>(&ep, 256 * 1024).await {
            for v in votes {
                let _ = node.record_readiness_vote(v);
            }
        }
    }
}

#[derive(serde::Deserialize)]
struct CertHeightsPage {
    #[allow(dead_code)]
    count: u64,
    heights: Vec<u64>,
}

/// A moving peer can advertise newer certificates while a follower reconciles.
/// Validate the entire ordering first. A future suffix is never an EOF signal.
fn reconciliation_prefix(heights: &[u64], after: u64, tip: u64, limit: usize) -> Option<(&[u64], bool)> {
    if heights.len() > limit || *heights.first()? <= after || heights.windows(2).any(|w| w[0] >= w[1]) {
        return None;
    }
    let end = heights.partition_point(|h| *h <= tip);
    (end > 0).then_some((&heights[..end], end == heights.len() && end < limit))
}

#[test]
fn moving_peer_reconciles_only_the_verified_prefix() {
    let h = [4, 6, 8];
    assert_eq!(reconciliation_prefix(&h, 3, 7, 10), Some((&h[..2], false)));
    assert_eq!(reconciliation_prefix(&h, 3, 8, 10), Some((&h[..], true)));
    assert_eq!(reconciliation_prefix(&h, 3, 8, 3), Some((&h[..], false)));
    assert_eq!(reconciliation_prefix(&h, 3, 3, 10), None);
    assert_eq!(reconciliation_prefix(&h, 4, 8, 10), None);
    assert_eq!(reconciliation_prefix(&[4, 8, 7], 3, 6, 10), None);
    assert_eq!(reconciliation_prefix(&[4, 6, 6], 3, 6, 10), None);
    assert_eq!(reconciliation_prefix(&h, 0, 8, 2), None);
}

// Keep import failures visible without logging peer URLs, certificate contents
// or a warning per certificate on every 500 ms reconciliation tick.
fn import_history(node: &FortNode, peer: &str, cert: FinalityCertificate) -> bool {
    use std::sync::Mutex;
    use std::time::{Duration, Instant};
    // Bounded suppression per source and height. A noisy peer must not
    // suppress the first error from another root, including at the same height.
    static RECENT: Mutex<Vec<([u8; 8], u64, Instant)>> = Mutex::new(Vec::new());
    let height = cert.height;
    if let Err(error) = node.import_verified_finality_certificate(cert) {
        let id: [u8; 8] = sha3_256(peer.as_bytes())[..8].try_into().unwrap();
        if let Ok(mut recent) = RECENT.lock() {
            recent.retain(|(_, _, at)| at.elapsed() < Duration::from_secs(60));
            if recent.len() < 64 && !recent.iter().any(|(k, h, _)| *k == id && *h == height) {
                tracing::warn!(height, source_id = %hex::encode(id), %error, "rejected historical certificate");
                recent.push((id, height, Instant::now()));
            }
        }
        return false;
    }
    true
}

/// Resumable, gap-aware, bounded historical finality certificate replication from agreeing
/// consensus peers (`[A02]`, `[A07]`):
/// - Persists per-peer sweep cursors inside `ChainMeta.cert_sync_peer_cursors` (survives restarts
///   and SQLite reopen without altering cross-validator `manifest_hash`).
/// - Strictly caps total fetched pages per invocation (`MAX_PAGES_PER_TICK = 16`, `PAGE_LIMIT = 64`)
///   so work per sync tick stays bounded even on long chains.
/// - Once sequential sweep reaches peer EOF, performs a bounded gap-repair pass comparing peer
///   height pages against local persisted heights to close any holes left by out-of-order tips,
///   restarts, or incomplete peer subsets.
async fn sync_historical_certificates_from_peers(node: &FortNode, peer_urls: &[String]) {
    const PAGE_LIMIT: usize = 64;
    const MAX_PAGES_PER_TICK: usize = 16;
    const HEIGHT_PAGE_LIMIT: usize = 1000;
    const MAX_RECONCILE_HEIGHT_PAGES_PER_PEER: usize = 4;

    let mut pages_used = 0usize;
    let mut eof_peers: Vec<String> = Vec::new();

    for peer_url in peer_urls {
        if pages_used >= MAX_PAGES_PER_TICK {
            break;
        }
        let base = peer_url.trim_end_matches('/');
        let mut after = node.cert_sync_peer_cursor(base);
        let mut reached_eof = false;

        while pages_used < MAX_PAGES_PER_TICK {
            let prev_after = after;
            let ep = format!("{base}/sync/certificates?after={after}&limit={PAGE_LIMIT}");
            pages_used += 1;
            let Ok(certs) =
                fetch_json_bounded::<Vec<FinalityCertificate>>(&ep, 4 * 1024 * 1024).await
            else {
                break;
            };
            if certs.is_empty() {
                reached_eof = true;
                break;
            }
            let page_len = certs.len();
            let local_tip = node.latest_height();
            let mut max_h = after;
            let mut saw_unverified_or_future = false;
            for c in certs {
                let ch = c.height;
                if ch > local_tip {
                    saw_unverified_or_future = true;
                    continue;
                }
                if import_history(node, base, c) {
                    if ch > max_h {
                        max_h = ch;
                    }
                } else {
                    saw_unverified_or_future = true;
                }
            }
            if max_h > prev_after {
                after = max_h;
                let _ = node.set_cert_sync_peer_cursor(base, after);
            }
            if page_len < PAGE_LIMIT || max_h <= prev_after {
                if !saw_unverified_or_future {
                    reached_eof = true;
                }
                break;
            }
        }

        if reached_eof {
            eof_peers.push(base.to_string());
        }
    }

    // Persistent, bounded, rotating reconciliation sweep across the ENTIRE archive (`[A07]`).
    // Each peer maintains `cert_reconcile_peer_cursors[peer]` in durable `ChainMeta` so every height
    // page is eventually revisited even on archives far larger than `MAX_RECONCILE_HEIGHT_PAGES_PER_PEER * 1000`.
    if pages_used < MAX_PAGES_PER_TICK && !eof_peers.is_empty() {
        'repair: for base in eof_peers {
            if pages_used >= MAX_PAGES_PER_TICK {
                break;
            }
            let mut ph_after = node.cert_reconcile_peer_cursor(&base);
            for _ in 0..MAX_RECONCILE_HEIGHT_PAGES_PER_PEER {
                if pages_used >= MAX_PAGES_PER_TICK {
                    break 'repair;
                }
                let hp_url = format!(
                    "{base}/sync/certificates/heights?after={ph_after}&limit={HEIGHT_PAGE_LIMIT}"
                );
                let Ok(hp) = fetch_json_bounded::<CertHeightsPage>(&hp_url, 1024 * 1024).await
                else {
                    break;
                };
                if hp.heights.is_empty() {
                    let _ = node.set_cert_reconcile_peer_cursor(&base, 0);
                    break;
                }
                let Some((heights, is_eof)) = reconciliation_prefix(
                    &hp.heights, ph_after, node.latest_height(), HEIGHT_PAGE_LIMIT,
                ) else { break };
                let win_min = heights[0];
                let win_max = heights[heights.len() - 1];

                // Build a window-scoped local height set (bounded O(HEIGHT_PAGE_LIMIT) RAM).
                let mut local_window: HashSet<u64> = HashSet::new();
                let mut lh = win_min.saturating_sub(1);
                loop {
                    let Ok((page, _)) =
                        node.list_finality_certificate_heights_paged(lh, HEIGHT_PAGE_LIMIT)
                    else {
                        break;
                    };
                    if page.is_empty() {
                        break;
                    }
                    let plen = page.len();
                    let mut reached_past_window = false;
                    for h in page {
                        if h > win_max {
                            reached_past_window = true;
                            break;
                        }
                        local_window.insert(h);
                        if h > lh {
                            lh = h;
                        }
                    }
                    if reached_past_window || plen < HEIGHT_PAGE_LIMIT {
                        break;
                    }
                }

                let missing: Vec<u64> = heights
                    .iter()
                    .copied()
                    .filter(|h| !local_window.contains(h))
                    .collect();

                let mut idx = 0usize;
                let mut aborted_mid_page = false;
                while idx < missing.len() {
                    if pages_used >= MAX_PAGES_PER_TICK {
                        let _ = node.set_cert_reconcile_peer_cursor(
                            &base,
                            missing[idx].saturating_sub(1),
                        );
                        aborted_mid_page = true;
                        break;
                    }
                    let target_h = missing[idx];
                    if local_window.contains(&target_h) {
                        idx += 1;
                        continue;
                    }
                    let after = target_h.saturating_sub(1);
                    let ep = format!("{base}/sync/certificates?after={after}&limit={PAGE_LIMIT}");
                    pages_used += 1;
                    let Ok(certs) =
                        fetch_json_bounded::<Vec<FinalityCertificate>>(&ep, 4 * 1024 * 1024).await
                    else {
                        let _ = node.set_cert_reconcile_peer_cursor(
                            &base,
                            target_h.saturating_sub(1),
                        );
                        aborted_mid_page = true;
                        break;
                    };
                    if certs.is_empty() {
                        idx += 1;
                        continue;
                    }
                    for c in certs {
                        let ch = c.height;
                        if import_history(node, &base, c) {
                            local_window.insert(ch);
                        }
                    }
                    // A later valid certificate cannot repair the target. Avoid
                    // spending the entire tick on the same gap and starving peers.
                    idx += 1;
                }

                if aborted_mid_page {
                    break 'repair;
                }
                // A missing, empty or rejected repair response cannot move the
                // watermark past the gap. Retry from the first unresolved item.
                if let Some(h) = missing.iter().find(|h| !local_window.contains(*h)) {
                    let _ = node.set_cert_reconcile_peer_cursor(&base, h.saturating_sub(1));
                    break;
                }
                if node.mark_reconciled(win_max).is_err() {
                    break;
                }
                if is_eof {
                    let _ = node.set_cert_reconcile_peer_cursor(&base, 0);
                    break;
                } else {
                    ph_after = win_max;
                    let _ = node.set_cert_reconcile_peer_cursor(&base, ph_after);
                }
            }
        }
    }
}

/// Returns `true` for canonical public Fortitude networks (`4134` Mainnet, `4314` Maranaia, `4080` legacy testnet)
/// where unpinned single-signer sync/bootstrap is strictly forbidden (`Grok STORAGE-004`).
pub const fn is_canonical_network(chain_id: u64) -> bool {
    matches!(chain_id, 4134 | 4314 | 4080)
}

/// A follower may follow one configured producer for state transfer. That
/// permission does not turn the producer's vote into a finality certificate.
pub fn record_sync_certificate(node: &FortNode, cert: FinalityCertificate) -> Result<()> {
    // [C-C1 / A-H04 / Grok STORAGE-004] On canonical networks, NEVER accept a sync certificate
    // without a pinned validator roster and strict BFT quorum!
    if is_canonical_network(node.chain_id()) && node.trusted_validators().is_empty() {
        bail!(
            "STORAGE-004: refusing sync certificate on canonical chain {} without pinned trusted_validators roster",
            node.chain_id()
        );
    }
    if !node.trusted_validators().is_empty()
        || node.active_protocol_params(cert.height).enable_bft_consensus()
    {
        // STORAGE-003: Always enforce immutable D(e) weighted > 2/3 supermajority on weighted V13+
        // committees (and strict BFT quorum otherwise) before persisting synced FinalityCertificates!
        node.verify_finality_certificate_for_height(&cert)?;
    }
    node.record_finality_certificate(cert)
}

/// One bounded, read-only startup sample for each configured public RPC
/// upstream. The ordinal follows configured order, not completion order.
/// The release bundle and readiness checks remain mandatory independently.
pub async fn audit_4080_sources(node: &FortNode, peers: &[String]) {
    if node.chain_id() != 4080 || peers.len() != 3 || node.trusted_validators().len() != 3 {
        return;
    }
    join_all(peers.iter().enumerate().map(|(i, peer)| async move {
        let slot = i + 1;
        let ep = format!("{}/sync/certificates?after=0&limit=38", peer.trim_end_matches('/'));
        let Ok(rows) = fetch_json_bounded::<Vec<FinalityCertificate>>(&ep, 4 * 1024 * 1024).await else {
            tracing::warn!(slot, height=20, reason="unavailable", "4080 source audit");
            return;
        };
        if rows.len() > 38 || rows.windows(2).any(|w| w[0].height >= w[1].height) {
            tracing::warn!(slot, reason="invalid_page", "4080 source audit");
            return;
        }
        let mut verified = 0usize;
        for &(height, _) in crate::node::ARCHIVE_4080 {
            let row = rows.iter().find(|c| c.height == height);
            let votes = row.map_or(0, |c| c.attestations.len());
            let reason = match row {
                None => "missing",
                Some(c) => {
                    if let Err(e) = c.check_quorum(4080, node.genesis_hash(), Some(node.trusted_validators()), 2) { e }
                    else if !node.matches_recovery_pin(c) { "pin" }
                    else if node.validate_historical_statement(c).is_err() { "local_history" }
                    else { verified += 1; "verified" }
                }
            };
            if reason != "verified" {
                tracing::warn!(slot, height, votes, reason, "4080 source audit");
            } else if height == 20 {
                tracing::info!(slot, height, votes, reason, "4080 source audit");
            }
        }
        tracing::info!(slot, verified, expected=crate::node::ARCHIVE_4080.len(), "4080 source coverage");
    })).await;
}

/// Relays a signed transaction to an upstream root consensus node's `/sync/tx` endpoint.
pub async fn relay_tx_to_peer(peer_base_url: &str, env: &TxEnvelope) -> Result<[u8; 32]> {
    let fut = async {
        let bytes = serde_json::to_vec(env)?;
        let url = format!("{}/sync/tx", peer_base_url.trim_end_matches('/'));
        let resp = send_sync_http_request(
            Method::POST,
            &url,
            Some(Bytes::from(bytes)),
            Some("application/json"),
        )
        .await?;
        let status = resp.status();
        let body = Limited::new(resp.into_body(), 64 * 1024)
            .collect()
            .await
            .map_err(|e| anyhow!("relay response error from {peer_base_url}: {e}"))?
            .to_bytes();
        if !status.is_success() {
            bail!(
                "upstream sync peer rejected tx (HTTP {status}): {}",
                String::from_utf8_lossy(&body)
            );
        }
        Ok::<[u8; 32], anyhow::Error>(env.tx_hash())
    };
    tokio::time::timeout(PEER_REQUEST_TIMEOUT, fut)
        .await
        .map_err(|_| anyhow!("timeout relaying tx to {peer_base_url}"))?
}

/// Bootstraps or incrementally syncs `node` from a consensus quorum of root peers (`[U-03]`, `[P0-02]`, `[P0-04]`, `[P1-06]`, `[P1-13]`):
/// 1. Queries `GET /sync/checkpoint` across all `peer_urls` **concurrently** with bounded timeouts.
/// 2. Verifies each peer's ML-DSA signature & optional `trusted_validators` membership.
/// 3. Requires at least `min_quorum` distinct trusted validators to agree on `(height, block_hash, state_root, manifest_hash)`.
/// 4. During normal operation (`local_height > 0` and lag <= 64 blocks), prefers **incremental verified delta sync**
///    (`GET /sync/delta`) to import blocks, headers, and receipts without full JSON snapshot overhead!
/// 5. For initial bootstrap or deep catch-up, downloads `GET /sync/snapshot` and verifies ALL 4 Merkle roots,
///    code hashes, note ordering, note-root history, `ChainMeta`, and `manifest_hash` before atomic swap!
pub async fn bootstrap_from_quorum(
    node: &FortNode,
    peer_urls: &[String],
    trusted_validators: Option<&[Address]>,
    min_quorum: usize,
) -> Result<StateCheckpoint> {
    bootstrap_from_quorum_with_archive(node, peer_urls, trusted_validators, min_quorum, None).await
}

/// Quorum bootstrap / incremental delta sync with optional verified S3/HTTP archive fallback
/// for reverse historical backfill beyond peers' retained 128-block ring (`[A03]`).
pub async fn bootstrap_from_quorum_with_archive(
    node: &FortNode,
    peer_urls: &[String],
    trusted_validators: Option<&[Address]>,
    min_quorum: usize,
    archive_cfg: Option<&S3ArchiveConfig>,
) -> Result<StateCheckpoint> {
    let poll_started = std::time::Instant::now();
    let observe = |checkpoint: &StateCheckpoint| {
        let req_q = node.quorum_threshold_for_height(checkpoint.height);
        if min_quorum >= req_q
            && !node.trusted_validators().is_empty()
            && trusted_validators == Some(node.trusted_validators())
        {
            node.observe_rpc_quorum(checkpoint, poll_started);
        }
    };
    if peer_urls.is_empty() || min_quorum == 0 {
        bail!("bootstrap_from_quorum requires at least 1 peer URL and min_quorum >= 1");
    }
    // Grok STORAGE-004: Close unpinned single-signer HTTP `--bootstrap-peers` bypass on canonical
    // networks (`4134`, `4314`, `4080`) — require a non-empty pinned roster AND strict BFT quorum!
    let effective_trusted: Option<&[Address]> = trusted_validators
        .filter(|vs| !vs.is_empty())
        .or_else(|| {
            let tv = node.trusted_validators();
            if tv.is_empty() { None } else { Some(tv) }
        });
    let effective_min_quorum = if is_canonical_network(node.chain_id()) {
        let roster = effective_trusted.ok_or_else(|| {
            anyhow!(
                "STORAGE-004: HTTP bootstrap on canonical chain {} requires a pinned --trusted-validators roster",
                node.chain_id()
            )
        })?;
        min_quorum.max(crate::strict_bft_quorum(roster.len()))
    } else {
        min_quorum
    };
    let trusted_set: Option<HashSet<Address>> = effective_trusted
        .map(|vs| vs.iter().copied().collect());

    // Fetch checkpoints concurrently with bounded timeouts (`[P1-13]`).
    let futs = peer_urls.iter().map(|url| {
        let url_owned = url.clone();
        let ep = format!("{}/sync/checkpoint", url.trim_end_matches('/'));
        async move { (url_owned, fetch_json_bounded::<StateCheckpoint>(&ep, 64 * 1024).await) }
    });
    let results = join_all(futs).await;

    let mut valid_ckpts: Vec<(String, StateCheckpoint)> = Vec::new();
    for (url, res) in results {
        match res {
            Ok(ckpt) => {
                if !ckpt.verify(node.chain_id(), node.genesis_hash()) {
                    tracing::warn!("ignoring invalid checkpoint signature from {url}");
                    continue;
                }
                if let Some(ref set) = trusted_set {
                    if !set.contains(&ckpt.validator) {
                        tracing::warn!(
                            "ignoring checkpoint from untrusted validator {}",
                            ckpt.validator.to_bech32m()
                        );
                        continue;
                    }
                }
                valid_ckpts.push((url, ckpt));
            }
            Err(e) => {
                tracing::warn!("failed to fetch checkpoint from {url}: {e}");
            }
        }
    }

    // Group verified checkpoints by `(height, block_hash, state_root, manifest_hash)` counting distinct validators!
    type ConsensusKey = (u64, [u8; 32], [u8; 32], [u8; 32]);
    let mut tallies: HashMap<ConsensusKey, (HashSet<Address>, Vec<(String, StateCheckpoint)>)> =
        HashMap::new();
    for (url, ckpt) in valid_ckpts {
        let key = (
            ckpt.height,
            ckpt.block_hash,
            ckpt.roots.state_root,
            ckpt.manifest_hash,
        );
        let entry = tallies.entry(key).or_default();
        if entry.0.insert(ckpt.validator) {
            entry.1.push((url, ckpt));
        }
    }

    let winner = tallies
        .into_iter()
        .filter(|(_, (validators, _))| validators.len() >= effective_min_quorum)
        .max_by_key(|((height, _, _, _), _)| *height)
        .ok_or_else(|| {
            anyhow!(
                "no consensus checkpoint reached quorum ({effective_min_quorum} agreeing trusted validators) across {} peers",
                peer_urls.len()
            )
        })?;

    let ((winning_height, winning_hash, winning_state_root, winning_manifest), (_, agreeing_peers)) =
        winner;

    let cert = FinalityCertificate {
        chain_id: node.chain_id(),
        genesis_hash: node.genesis_hash(),
        height: winning_height,
        block_hash: winning_hash,
        roots: agreeing_peers[0].1.roots,
        manifest_hash: winning_manifest,
        attestations: agreeing_peers.iter().map(|(_, c)| c.clone()).collect(),
    };
    if !cert.verify(
        node.chain_id(),
        node.genesis_hash(),
        effective_trusted,
        effective_min_quorum,
    ) {
        bail!("constructed finality certificate failed independent verification");
    }

    let agreeing_urls: Vec<String> = agreeing_peers.iter().map(|(u, _)| u.clone()).collect();
    sync_upgrade_votes_from_peers(node, &agreeing_urls).await;

    let local_height = node.latest_height();
    if winning_height <= local_height && local_height > 0 {
        // Verify local chain agreement BEFORE recording sync certificate (`[NODE-M02]`)!
        if winning_height == local_height {
            let local_roots = node.state_roots()?;
            let local_hash = node.last_block_hash();
            if local_hash != winning_hash || local_roots != cert.roots {
                bail!(
                    "local state diverged from quorum at height {winning_height} (local hash {} != quorum {})",
                    hex::encode(local_hash),
                    hex::encode(winning_hash)
                );
            }
        }
        let mut local_block_verified = winning_height == local_height;
        if let Some(local_blk) = node.get_block(winning_height) {
            if local_blk.header.block_hash() != winning_hash
                || local_blk.header.state_root != cert.roots.state_root
                || local_blk.header.accounts_root != cert.roots.accounts_root
                || local_blk.header.note_root != cert.roots.note_root
                || local_blk.header.nullifier_root != cert.roots.nullifier_root
            {
                bail!(
                    "local block at height {winning_height} diverged from quorum certificate"
                );
            }
            local_block_verified = true;
        }
        // Resume interrupted reverse history backfill even when tip height already matches (`[P1-06]`, `[P1-13]`)!
        if !node.is_history_complete() {
            backfill_history_reverse(
                node,
                &agreeing_urls,
                archive_cfg,
                winning_height,
                winning_hash,
            )
            .await;
        }
        if local_block_verified {
            record_sync_certificate(node, cert)?;
        }
        sync_historical_certificates_from_peers(node, &agreeing_urls).await;
        observe(&agreeing_peers[0].1);
        return Ok(agreeing_peers[0].1.clone());
    }

    // Fast path (`[P1-06]`, `[P1-13]`): Byte-bounded paginated incremental delta sync!
    // Fetches `<= 8 MiB` pages sequentially, verifying & persisting each page cursor until
    // `node.latest_height() == winning_height` (never overflows the 16 MiB transport bound even
    // across 64+ blocks of 128 signed transfers!).
    if local_height > 0 && winning_height - local_height <= 50_000 {
        for (peer_url, ckpt) in &agreeing_peers {
            let mut cursor = node.latest_height() + 1;
            let mut caught_up = false;
            let max_pages = ((winning_height - local_height) as usize).saturating_add(4);
            for _page in 0..max_pages {
                if cursor > winning_height {
                    caught_up = true;
                    break;
                }
                let remaining = (winning_height - cursor + 1).min(MAX_DELTA_BLOCKS as u64);
                let delta_url = format!(
                    "{}/sync/delta?from_height={cursor}&limit={remaining}&max_bytes={}",
                    peer_url.trim_end_matches('/'),
                    8 * 1024 * 1024
                );
                let Ok(delta) =
                    fetch_delta(&delta_url).await
                else {
                    break;
                };
                if delta.blocks.is_empty() || delta.blocks[0].header.height != cursor {
                    break;
                }
                let mut page_ok = true;
                let mut last_applied = cursor - 1;
                for blk in delta.blocks {
                    if blk.header.height > winning_height {
                        break;
                    }
                    let bh = blk.header.height;
                    if let Err(e) = node.apply_verified_block(blk).await {
                        tracing::warn!("incremental delta apply failed from {peer_url} at height {bh}: {e}");
                        page_ok = false;
                        break;
                    }
                    last_applied = bh;
                }
                if !page_ok || last_applied < cursor {
                    break;
                }
                cursor = last_applied + 1;
                if last_applied == winning_height {
                    caught_up = true;
                    break;
                }
            }
            if caught_up {
                if let Ok(local_roots) = node.state_roots() {
                    if local_roots == cert.roots
                        && local_roots.state_root == winning_state_root
                        && node.last_block_hash() == winning_hash
                    {
                        if !node.is_history_complete() {
                            backfill_history_reverse(
                                node,
                                &agreeing_urls,
                                archive_cfg,
                                winning_height,
                                winning_hash,
                            )
                            .await;
                        }
                        record_sync_certificate(node, cert)?;
                        sync_historical_certificates_from_peers(node, &agreeing_urls).await;
                        observe(&ckpt);
                        return Ok(ckpt.clone());
                    }
                }
            }
        }
    }

    // Bootstrap / deep catch-up path: authenticated full snapshot + newest-first reverse history backfill!
    let max_snapshot_bytes: usize = std::env::var("FORT_MAX_SNAPSHOT_BYTES")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(256 * 1024 * 1024);
    let mut last_err = anyhow!("all agreeing peers failed snapshot verification");
    for (peer_url, ckpt) in agreeing_peers {
        let snap_url = format!("{}/sync/snapshot", peer_url.trim_end_matches('/'));
        match fetch_json_bounded::<StateSyncBundle>(&snap_url, max_snapshot_bytes).await {
            Ok(bundle) => {
                if bundle.checkpoint.height != ckpt.height
                    || bundle.checkpoint.block_hash != ckpt.block_hash
                    || bundle.checkpoint.roots != ckpt.roots
                    || bundle.checkpoint.manifest_hash != ckpt.manifest_hash
                {
                    last_err = anyhow!("peer {peer_url} snapshot drifted from agreed checkpoint");
                    continue;
                }
                match node.hydrate_from_verified_snapshot(bundle.snapshot, bundle.checkpoint) {
                    Ok(()) => {
                        // Newest-first verified reverse backfill (`[P1-06]`, `[P1-13]`): anchors page 1
                        // directly to `winning_hash` and walks backwards to height 1 with ZERO page cap!
                        backfill_history_reverse(
                            node,
                            &agreeing_urls,
                            archive_cfg,
                            winning_height,
                            winning_hash,
                        )
                        .await;
                        // Record verified FinalityCertificate ONLY after snapshot & certified history match (`[P0-04]`)!
                        record_sync_certificate(node, cert)?;
                        sync_historical_certificates_from_peers(node, &agreeing_urls).await;
                        observe(&ckpt);
                        return Ok(ckpt);
                    }
                    Err(e) => {
                        tracing::warn!("snapshot from {peer_url} failed cryptographic verification: {e}");
                        last_err = e;
                    }
                }
            }
            Err(e) => {
                tracing::warn!("failed to fetch snapshot from {peer_url}: {e}");
                last_err = e;
            }
        }
    }

    Err(last_err)
}

#[cfg(test)]
mod sync_tls_tests {
    use super::*;

    #[test]
    fn parse_sync_peer_uri_supports_http_and_https() {
        let (tls, host, port, hdr, pq) =
            parse_sync_peer_uri("https://rpc.testnet-maranaia.fortitude.grexie.com/sync/checkpoint?x=1")
                .unwrap();
        assert!(tls);
        assert_eq!(host, "rpc.testnet-maranaia.fortitude.grexie.com");
        assert_eq!(port, 443);
        assert_eq!(hdr, "rpc.testnet-maranaia.fortitude.grexie.com");
        assert_eq!(pq, "/sync/checkpoint?x=1");

        let (tls2, host2, port2, hdr2, pq2) =
            parse_sync_peer_uri("https://sync.example.com:8443/sync/delta").unwrap();
        assert!(tls2);
        assert_eq!(host2, "sync.example.com");
        assert_eq!(port2, 8443);
        assert_eq!(hdr2, "sync.example.com:8443");
        assert_eq!(pq2, "/sync/delta");

        let (tls3, host3, port3, hdr3, pq3) =
            parse_sync_peer_uri("http://127.0.0.1:9090/sync/healthz").unwrap();
        assert!(!tls3);
        assert_eq!(host3, "127.0.0.1");
        assert_eq!(port3, 9090);
        assert_eq!(hdr3, "127.0.0.1:9090");
        assert_eq!(pq3, "/sync/healthz");

        assert!(parse_sync_peer_uri("ftp://example.com/sync").is_err());
        assert!(sync_tls_connector().is_ok());
    }

    #[test]
    fn network_005_sync_ip_rate_limiter_enforces_cap_and_bounds_entries() {
        let limiter = SyncIpRateLimiter::new(60, 120);
        let ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        for _ in 0..120 {
            assert!(limiter.allow(ip));
        }
        assert!(
            !limiter.allow(ip),
            "NETWORK-005: 121st request in same window must be throttled"
        );
    }

    #[test]
    fn storage_003_record_sync_certificate_enforces_weighted_committee_quorum() {
        use fort_state::StateProvider;
        let kps: Vec<PqKeypair> = (0..10)
            .map(|_| PqKeypair::generate(SigAlg::MlDsa65).unwrap())
            .collect();
        let mut weights = std::collections::BTreeMap::new();
        // 3 large validators: 240 each = 720 (72% > 2/3 of 1000)
        // 7 small validators: 40 each  = 280 (28% < 2/3 of 1000)
        let mut seats = Vec::new();
        for (idx, kp) in kps.iter().enumerate() {
            let w: u64 = if idx < 3 { 240 } else { 40 };
            weights.insert(kp.address(), w);
            seats.push(crate::committee::WeightedSeat {
                validator: kp.address(),
                operator_id: kp.address().0,
                weight: w,
            });
        }
        let roster: Vec<Address> = kps.iter().map(|k| k.address()).collect();
        let genesis = [0x91u8; 32];
        let mut cfg = crate::node::NodeConfig::devnet_default().unwrap();
        cfg.chain_id = crate::FINAL_TESTNET_CHAIN_ID;
        cfg.genesis_hash = genesis;
        cfg.validator_key = kps[0].clone();
        cfg.trusted_validators = roster;
        cfg.protocol_schedule = crate::upgrade::ProtocolSchedule::v16_089_genesis();
        let provider = Arc::new(fort_state::MemoryStateProvider::new());
        let mut ext = fort_state::ChainMetaExt::default();
        let persisted = crate::committee::SelectedCommittee {
            epoch: 1,
            committee_root: crate::committee::compute_weighted_committee_root(&seats),
            seats,
            total_weight: 1000,
            churn_replaced: 0,
            frozen_fallback: false,
            is_bootstrap_committee: false,
        }
        .to_persisted_snapshot();
        ext.active_committee = Some(persisted);
        let mut b = fort_state::StateWriteBatch::default();
        b.chain_meta_ext = Some(ext);
        provider.commit_batch(b).unwrap();
        let node = FortNode::new(cfg, provider, fort_vm::FortVm::with_defaults().unwrap());

        let mk_cert = |signers: &[PqKeypair]| {
            let bh = [0x55u8; 32];
            let mh = [0x66u8; 32];
            let roots = StateRoots::default();
            let atts = signers
                .iter()
                .map(|kp| {
                    StateCheckpoint {
                        chain_id: crate::FINAL_TESTNET_CHAIN_ID,
                        genesis_hash: genesis,
                        protocol_version: crate::upgrade::PROTOCOL_VERSION_V16_089,
                        height: 5,
                        timestamp_ms: 0,
                        block_hash: bh,
                        roots,
                        manifest_hash: mh,
                        validator: kp.address(),
                        sig_alg: kp.alg,
                        pubkey: kp.pubkey.clone(),
                        signature: Vec::new(),
                    }
                    .sign(kp)
                    .unwrap()
                })
                .collect();
            FinalityCertificate {
                chain_id: crate::FINAL_TESTNET_CHAIN_ID,
                genesis_hash: genesis,
                height: 5,
                block_hash: bh,
                roots,
                manifest_hash: mh,
                attestations: atts,
            }
        };

        // 7 small validators (280/1000 = 28%) MUST be rejected despite count 7 >= 7!
        let weak_cert = mk_cert(&kps[3..10]);
        assert!(
            record_sync_certificate(&node, weak_cert).is_err(),
            "STORAGE-003: 7 small validators (28% weight) must NOT satisfy 2/3 weighted quorum"
        );

        // 3 large validators (720/1000 = 72%) MUST succeed despite count 3 < 7!
        let strong_cert = mk_cert(&kps[0..3]);
        record_sync_certificate(&node, strong_cert)
            .expect("STORAGE-003: 3 large validators (72% weight) must satisfy 2/3 weighted quorum");
        assert!(node.get_finality_certificate(5).is_some());
    }
}
