//! HTTP JSON-RPC / REST API server for `fort-node` (`rpc.fort.solid.grexie.com`),
//! protected by per-IP and authenticated per-API-key bounded concurrency queues returning HTTP `429` on burst.

use crate::faucet::{FaucetRejection, FaucetCommand, TestnetFaucet};
use crate::node::FortNode;
use crate::sync::relay_upgrade_vote_to_peer;
use crate::types::TxEnvelope;
use crate::upgrade::SignedReadinessVote;
use anyhow::Result;
use bytes::Bytes;
use fort_crypto::Address;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;
use tokio::sync::{oneshot, Semaphore};

/// A network used exclusively by authenticated ingress proxies.
/// Use narrow ranges and restrict origin access at the network boundary.
#[derive(Clone, Copy, Debug)]
pub struct ProxyNetwork {
    address: IpAddr,
    prefix: u32,
}

impl std::str::FromStr for ProxyNetwork {
    type Err = String;
    fn from_str(text: &str) -> Result<Self, String> {
        let (addr, bits) = text.trim().split_once('/').ok_or("expected proxy CIDR")?;
        let address: IpAddr = addr.parse().map_err(|_| "invalid proxy address")?;
        let prefix: u32 = bits.parse().map_err(|_| "invalid proxy prefix")?;
        let width = if address.is_ipv4() { 32 } else { 128 };
        if prefix == 0 || prefix > width {
            return Err("invalid or unrestricted proxy network".into());
        }
        let aligned = match address {
            IpAddr::V4(ip) => u32::from(ip).trailing_zeros() >= width - prefix,
            IpAddr::V6(ip) => u128::from(ip).trailing_zeros() >= width - prefix,
        };
        if !aligned { return Err("proxy CIDR must have zero host bits".into()); }
        Ok(Self { address, prefix })
    }
}

impl ProxyNetwork {
    fn contains(self, addr: IpAddr) -> bool {
        match (self.address, addr) {
            (IpAddr::V4(a), IpAddr::V4(b)) => (u32::from(a) ^ u32::from(b)).leading_zeros() >= self.prefix,
            (IpAddr::V6(a), IpAddr::V6(b)) => (u128::from(a) ^ u128::from(b)).leading_zeros() >= self.prefix,
            _ => false,
        }
    }
}

/// Walk only the trusted suffix of an append-mode XFF chain. Untrusted
/// prefixes cannot select a bucket. Ambiguous headers use the TCP peer.
fn forwarded_client(peer: IpAddr, headers: &http::HeaderMap, trusted: impl Fn(IpAddr) -> bool) -> IpAddr {
    if !trusted(peer) { return peer; }
    let mut values = headers.get_all("x-forwarded-for").iter();
    let Some(value) = values.next().and_then(|v| v.to_str().ok()) else { return peer };
    if values.next().is_some() || value.len() > 1024 { return peer; }
    for hop in value.rsplit(',').take(16) {
        let Ok(addr) = hop.trim().parse::<IpAddr>() else { return peer };
        let ip = addr.to_canonical();
        if !trusted(ip) { return ip; }
    }
    peer
}

/// Per-IP / per-key bounded queue & burst rate configuration (mirrors `solid-daemon` backpressure).
#[derive(Debug, Clone)]
pub struct RpcQueueConfig {
    /// Reject traffic without a current two-of-three quorum poll on a complete replica.
    pub require_quorum_readiness: bool,
    pub max_global_inflight: usize,
    pub max_inflight_per_client: usize,
    /// Maximum burst requests per client within `burst_window_ms` (0 = unlimited).
    pub max_burst_per_client: usize,
    pub burst_window_ms: u64,
    pub max_body_bytes: usize,
    /// Hard cap on concurrent open TCP connections preventing FD exhaustion / Slowloris (`[N-03]`).
    pub max_concurrent_connections: usize,
    /// Hard cap on distinct client buckets tracked in memory (only expires inactive entries — `[H-02]`).
    pub max_tracked_clients: usize,
    /// Whether `fort_produceBlock` JSON-RPC method is enabled (MUST be `false` on public nodes — `[H-01]`).
    pub enable_dev_produce_block: bool,
    /// Trusted reverse proxy peer IPs allowed to supply `X-Forwarded-For` (`[H-02]`).
    pub trusted_proxies: Vec<IpAddr>,
    pub trusted_proxy_networks: Vec<ProxyNetwork>,
    /// Pre-registered API keys allowed to claim a dedicated rate-limit bucket (`[H-02]`).
    /// Unregistered `X-API-Key` headers are ignored so attackers cannot rotate fake keys to bypass per-IP limits.
    pub allowed_api_keys: Vec<String>,
    /// Optional rate-limited Testnet Faucet (enabled ONLY on public testnet RPC nodes!).
    pub faucet: Option<TestnetFaucet>,
    /// Optional upstream consensus sync peers to relay submitted transactions to (when `--role rpc`).
    pub upstream_sync_peers: Vec<String>,
}

impl Default for RpcQueueConfig {
    fn default() -> Self {
        Self {
            require_quorum_readiness: false,
            max_global_inflight: 256,
            max_inflight_per_client: 16,
            max_burst_per_client: 120,
            burst_window_ms: 1_000,
            max_body_bytes: 2 * 1024 * 1024, // 2 MiB
            max_concurrent_connections: 1_024,
            max_tracked_clients: 10_000,
            enable_dev_produce_block: false,
            trusted_proxy_networks: Vec::new(),
            trusted_proxies: vec![
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(Ipv6Addr::LOCALHOST),
            ],
            allowed_api_keys: Vec::new(),
            faucet: None,
            upstream_sync_peers: Vec::new(),
        }
    }
}

struct ClientBucket {
    sem: Arc<Semaphore>,
    arrivals: VecDeque<std::time::Instant>,
    last_seen: std::time::Instant,
}

struct BoundedQueueLimiter {
    global: Arc<Semaphore>,
    per_client_limit: usize,
    max_burst: usize,
    burst_window: std::time::Duration,
    max_tracked_clients: usize,
    clients: Mutex<ClientTable>,
}

struct ClientTable {
    buckets: HashMap<String, ClientBucket>,
    last_sweep: Option<std::time::Instant>,
}

impl BoundedQueueLimiter {
    fn new(cfg: &RpcQueueConfig) -> Self {
        Self {
            global: Arc::new(Semaphore::new(cfg.max_global_inflight)),
            per_client_limit: cfg.max_inflight_per_client,
            max_burst: cfg.max_burst_per_client,
            burst_window: std::time::Duration::from_millis(cfg.burst_window_ms.max(1)),
            max_tracked_clients: cfg.max_tracked_clients.max(64),
            clients: Mutex::new(ClientTable { buckets: HashMap::new(), last_sweep: None }),
        }
    }

    fn try_acquire(
        &self,
        client_key: &str,
    ) -> Option<(
        tokio::sync::OwnedSemaphorePermit,
        tokio::sync::OwnedSemaphorePermit,
    )> {
        let g = self.global.clone().try_acquire_owned().ok()?;
        let mut table = self.clients.lock().unwrap();
        let now = std::time::Instant::now();
        // Do not reset a live quota (or lose an in-flight semaphore) under
        // churn. Amortize a full-table scan and shed new identities instead.
        if table.buckets.len() >= self.max_tracked_clients
            && !table.buckets.contains_key(client_key)
        {
            if table.last_sweep.is_none_or(|t| now.duration_since(t) >= self.burst_window) {
                table.last_sweep = Some(now);
                table.buckets.retain(|_, b| {
                    b.sem.available_permits() < self.per_client_limit
                        || now.duration_since(b.last_seen) < self.burst_window
                });
            }
            if table.buckets.len() >= self.max_tracked_clients {
                return None;
            }
        }
        let bucket = table.buckets.entry(client_key.to_owned()).or_insert_with(|| ClientBucket {
            sem: Arc::new(Semaphore::new(self.per_client_limit)),
            arrivals: VecDeque::new(),
            last_seen: now,
        });
        let c = bucket.sem.clone().try_acquire_owned().ok()?;
        if self.max_burst != 0 {
            while bucket.arrivals.front().is_some_and(|t| now.duration_since(*t) >= self.burst_window) {
                bucket.arrivals.pop_front();
            }
            if bucket.arrivals.len() >= self.max_burst {
                return None;
            }
            bucket.arrivals.push_back(now);
        }
        bucket.last_seen = now;
        Some((g, c))
    }
}

const RPC_BODY_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
const MAX_WS_CONNECTIONS_PER_IP: usize = 8;

struct RpcRuntimePolicy {
    require_quorum_readiness: bool,
    max_body_bytes: usize,
    enable_dev_produce_block: bool,
    trusted_proxies: HashSet<IpAddr>,
    trusted_proxy_networks: Vec<ProxyNetwork>,
    allowed_api_keys: HashSet<String>,
    faucet: Option<TestnetFaucet>,
    upstream_sync_peers: Vec<String>,
    ws_sem: Arc<Semaphore>,
    ws_per_ip: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

struct WsIpGuard {
    map: Arc<Mutex<HashMap<IpAddr, usize>>>,
    ip: IpAddr,
}

impl Drop for WsIpGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.map.lock() {
            if let Some(cnt) = map.get_mut(&self.ip) {
                *cnt = cnt.saturating_sub(1);
                if *cnt == 0 {
                    map.remove(&self.ip);
                }
            }
        }
    }
}

async fn collect_body_bounded(
    body: Incoming,
    limit: usize,
    too_large_msg: &str,
) -> std::result::Result<Bytes, Response<Full<Bytes>>> {
    match tokio::time::timeout(RPC_BODY_READ_TIMEOUT, Limited::new(body, limit).collect()).await {
        Ok(Ok(c)) => Ok(c.to_bytes()),
        Ok(Err(e)) => {
            if e.downcast_ref::<http_body_util::LengthLimitError>().is_some() {
                Err(json_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    json!({ "error": too_large_msg }),
                ))
            } else {
                Err(json_response(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": format!("body read failed: {e}") }),
                ))
            }
        }
        Err(_) => Err(json_response(
            StatusCode::REQUEST_TIMEOUT,
            json!({ "error": "request body read timed out" }),
        )),
    }
}

pub struct RpcServerHandle {
    pub local_addr: SocketAddr,
    shutdown: Option<oneshot::Sender<()>>,
    join: Option<tokio::task::JoinHandle<()>>,
}

impl RpcServerHandle {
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

#[derive(Debug, Deserialize)]
struct JsonRpcReq {
    #[allow(dead_code)]
    jsonrpc: Option<String>,
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Debug, Serialize)]
struct StatusResponse {
    version: &'static str,
    chain_id: u64,
    genesis_hash: String,
    protocol_version: u32,
    shielded_only: bool,
    shielded_proposer_tips: bool,
    height: u64,
    finalized_height: u64,
    history_complete: bool,
    history_synced_floor: u64,
    certificates_count: u64,
    certificates_complete: bool,
    block_range_start: u64,
    block_range_end: u64,
    earliest_certificate_height: Option<u64>,
    latest_certificate_height: Option<u64>,
    certificates_reconciled_at_height: u64,
    durable_signer: bool,
    note_tree_epoch: u64,
    slot_ms: u64,
    mempool_len: usize,
    validator: String,
    trusted_validators: Vec<String>,
    shielded_verifier: &'static str,
    state_root: String,
    accounts_root: String,
    note_root: String,
    nullifier_root: String,
}

fn json_response(status: StatusCode, body: Value) -> Response<Full<Bytes>> {
    let bytes = serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .header("x-content-type-options", "nosniff")
        .header("cache-control", "no-store")
        .header("access-control-allow-origin", "*")
        .header("access-control-allow-methods", "GET, POST, OPTIONS")
        .header("access-control-allow-headers", "content-type, x-api-key")
        .header("x-powered-by", concat!("fort-node/v", env!("CARGO_PKG_VERSION")))
        .body(Full::new(Bytes::from(bytes)))
        .unwrap()
}

fn rate_limited(seconds: u64, body: Value) -> Response<Full<Bytes>> {
    let mut reply = json_response(StatusCode::TOO_MANY_REQUESTS, body);
    reply.headers_mut().insert(http::header::RETRY_AFTER, seconds.max(1).into());
    reply.headers_mut().insert(http::header::ACCESS_CONTROL_EXPOSE_HEADERS, http::HeaderValue::from_static("Retry-After"));
    reply
}

fn faucet_error(error: anyhow::Error) -> Response<Full<Bytes>> {
    match error.downcast_ref::<FaucetRejection>() {
        Some(FaucetRejection::ProofRequired) => json_response(
            StatusCode::FORBIDDEN, json!({"ok":false,"error":error.to_string()})),
        Some(FaucetRejection::Invalid(message)) => json_response(
            StatusCode::BAD_REQUEST, json!({"ok":false,"error":message})),
        Some(FaucetRejection::Cooldown(seconds)) => rate_limited(
            *seconds, json!({"ok":false,"error":error.to_string()})),
        None => json_response(StatusCode::SERVICE_UNAVAILABLE,
            json!({"ok":false,"error":"faucet temporarily unavailable"})),
    }
}

#[test]
fn faucet_status_and_retry_headers() {
    let bad = faucet_error(FaucetRejection::Invalid("invalid input").into());
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
    assert!(!bad.headers().contains_key("retry-after"));
    let limited = faucet_error(FaucetRejection::Cooldown(29).into());
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(limited.headers()["retry-after"], "29");
    assert_eq!(limited.headers()["access-control-expose-headers"], "Retry-After");
    assert_eq!(faucet_error(anyhow::anyhow!("internal error")).status(), StatusCode::SERVICE_UNAVAILABLE);
}

/// Starts the Fortitude HTTP JSON-RPC & REST server on `bind_addr` with bounded-queue `429` protection.
pub async fn start_rpc_server(
    node: FortNode,
    bind_addr: SocketAddr,
    queue_cfg: RpcQueueConfig,
) -> Result<RpcServerHandle> {
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let limiter = Arc::new(BoundedQueueLimiter::new(&queue_cfg));
    let conn_sem = Arc::new(Semaphore::new(queue_cfg.max_concurrent_connections.max(16)));
    let policy = Arc::new(RpcRuntimePolicy {
        require_quorum_readiness: queue_cfg.require_quorum_readiness,
        max_body_bytes: queue_cfg.max_body_bytes,
        enable_dev_produce_block: queue_cfg.enable_dev_produce_block,
        trusted_proxies: queue_cfg.trusted_proxies.into_iter().collect(),
        trusted_proxy_networks: queue_cfg.trusted_proxy_networks,
        allowed_api_keys: queue_cfg.allowed_api_keys.into_iter().collect(),
        faucet: queue_cfg.faucet,
        upstream_sync_peers: queue_cfg.upstream_sync_peers,
        ws_sem: Arc::new(Semaphore::new(256)),
        ws_per_ip: Arc::new(Mutex::new(HashMap::new())),
    });
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

    let join = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                res = listener.accept() => {
                    let (stream, peer) = match res {
                        Ok(v) => v,
                        Err(e) => {
                            tracing::warn!("RPC accept error: {e}");
                            continue;
                        }
                    };
                    // Bound concurrent TCP connections (`[N-03]` prevents Slowloris / EMFILE exhaustion).
                    let Ok(conn_permit) = conn_sem.clone().try_acquire_owned() else {
                        drop(stream);
                        continue;
                    };
                    let io = TokioIo::new(stream);
                    let node_c = node.clone();
                    let lim_c = limiter.clone();
                    let pol_c = policy.clone();

                    tokio::spawn(async move {
                        let _permit = conn_permit;
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let node = node_c.clone();
                            let limiter = lim_c.clone();
                            let policy = pol_c.clone();
                            async move {
                                Ok::<_, hyper::Error>(
                                    handle_request(req, peer, node, limiter, policy).await,
                                )
                            }
                        });
                        let mut builder = http1::Builder::new();
                        builder.timer(hyper_util::rt::TokioTimer::new());
                        builder.header_read_timeout(std::time::Duration::from_secs(5));
                        let _ = builder.serve_connection(io, svc).with_upgrades().await;
                    });
                }
            }
        }
    });

    Ok(RpcServerHandle {
        local_addr,
        shutdown: Some(shutdown_tx),
        join: Some(join),
    })
}

async fn handle_request(
    req: Request<Incoming>,
    peer: SocketAddr,
    node: FortNode,
    limiter: Arc<BoundedQueueLimiter>,
    policy: Arc<RpcRuntimePolicy>,
) -> Response<Full<Bytes>> {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();

    // Probes stay under the connection limit but never consume a user
    // bucket or compete for transaction worker permits.
    if method == Method::GET && path == "/healthz" {
        return json_response(
            StatusCode::OK,
            json!({
                "ok": true,
                "service": "fort-node-rpc",
                "version": env!("CARGO_PKG_VERSION"),
                "shielded_verifier": "plonky3-koalabear-poseidon2-v3",
            }),
        );
    }

    if method == Method::GET && path == "/readyz" {
        return match node.ready_head() {
            Some(head) => json_response(StatusCode::OK,
                json!({"ok":true, "chain_id":head.chain_id, "height":head.height})),
            None => json_response(StatusCode::SERVICE_UNAVAILABLE, json!({"ok":false})),
        };
    }

    // Derive client bucket securely (`[H-02]`):
    // 1. Only honor `X-API-Key` if it is a pre-registered key in `allowed_api_keys`.
    // 2. Only honor `X-Forwarded-For` if `peer.ip()` is in `trusted_proxies`.
    // 3. Otherwise always bucket by TCP peer IP.
    let ip = forwarded_client(peer.ip().to_canonical(), req.headers(), |ip| {
        policy.trusted_proxies.contains(&ip)
            || policy.trusted_proxy_networks.iter().any(|net| net.contains(ip))
    });
    let client_key = req
        .headers()
        .get("x-api-key")
        .and_then(|v| v.to_str().ok())
        .filter(|k| policy.allowed_api_keys.contains(*k))
        .map(|k| format!("key:{k}"))
        .unwrap_or_else(|| format!("ip:{ip}"));

    let _permits = match limiter.try_acquire(&client_key) {
        Some(p) => p,
        None => {
            return rate_limited(limiter.burst_window.as_millis().div_ceil(1000) as u64,
                json!({"error": "rate_limited", "message": "RPC request budget exhausted"}));
        }
    };

    if method == Method::OPTIONS {
        return json_response(StatusCode::OK, json!({ "ok": true }));
    }

    if policy.require_quorum_readiness && !node.rpc_ready() {
        return json_response(StatusCode::SERVICE_UNAVAILABLE,
            json!({"ok":false, "error":"waiting for current quorum and complete history"}));
    }

    // Upgrade WebSocket connections on the EXACT same HTTP RPC path (`/` or `/rpc`, plus `/ws` alias).
    if method == Method::GET
        && (path == "/" || path == "/rpc" || path == "/ws")
        && is_websocket_upgrade(&req)
    {
        return handle_ws_upgrade(req, ip, node, policy);
    }

    if method == Method::GET && path == "/faucet/info" {
        return match &policy.faucet {
            Some(f) => json_response(StatusCode::OK, f.info()),
            None => json_response(
                StatusCode::NOT_FOUND,
                json!({ "enabled": false, "error": "faucet is disabled on this node" }),
            ),
        };
    }

    if method == Method::POST && path == "/faucet" {
        let Some(ref faucet) = policy.faucet else {
            return json_response(
                StatusCode::NOT_FOUND,
                json!({ "error": "faucet is disabled on this node" }),
            );
        };
        let collected = match collect_body_bounded(req.into_body(), 64 * 1024, "faucet payload too large").await {
            Ok(b) => b,
            Err(resp) => return resp,
        };
        let freq: FaucetCommand = match serde_json::from_slice(&collected) {
            Ok(v) => v,
            Err(_) => {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": "invalid faucet request" }),
                );
            }
        };
        return match faucet.rpc_claim(&ip.to_string(), freq).await {
            Ok(resp) => json_response(StatusCode::OK, resp),
            Err(e) => faucet_error(e),
        };
    }

    if method == Method::GET && path == "/economics/preview" {
        return json_response(StatusCode::OK, crate::economics::preview(node.chain_id()));
    }

    if method == Method::GET && path == "/supply" {
        let finalized_height = node.finalized_height();
        let height = node.latest_height();
        let snap = crate::economics::SupplySnapshot::genesis_baseline(node.chain_id());
        let root = hex::encode(snap.supply_root());
        return json_response(
            StatusCode::OK,
            json!({
                "active": false,
                "status": "draft_baseline_only",
                "chain_id": node.chain_id(),
                "height": height,
                "finalized_height": finalized_height,
                "supply_root": root,
                "invariants_ok": snap.verify_invariants().is_ok(),
                "snapshot": snap.to_json_strings(),
            }),
        );
    }

    if method == Method::GET && path == "/status" {
        let next_params = node.active_protocol_params(node.latest_height() + 1);
        return match node.state_roots() {
            Ok(roots) => json_response(
                StatusCode::OK,
                {
                    let finalized_h = node.finalized_height();
                    let height = node.latest_height();
                    let floor = node.history_synced_floor();
                    let Ok(index) = node.certificate_index() else {
                        return json_response(StatusCode::INTERNAL_SERVER_ERROR,
                            json!({ "error": "certificate index unavailable" }));
                    };
                    let cert_count = index.count;
                    let earliest_cert_h = index.first;
                    let latest_cert_h = index.last;
                    let certs_complete = finalized_h == 0 || (earliest_cert_h == Some(1)
                        && latest_cert_h == Some(cert_count) && cert_count >= finalized_h);
                    serde_json::to_value(StatusResponse {
                        version: env!("CARGO_PKG_VERSION"),
                        chain_id: node.chain_id(),
                        genesis_hash: hex::encode(node.genesis_hash()),
                        protocol_version: next_params.protocol_version,
                        shielded_only: next_params.shielded_only,
                        shielded_proposer_tips: next_params.shielded_proposer_tips,
                        height,
                        finalized_height: finalized_h,
                        history_complete: node.is_history_complete(),
                        history_synced_floor: floor,
                        certificates_count: cert_count,
                        certificates_complete: certs_complete,
                        block_range_start: if height == 0 { 0 } else { floor.max(1) },
                        block_range_end: height,
                        earliest_certificate_height: earliest_cert_h,
                        latest_certificate_height: latest_cert_h,
                        certificates_reconciled_at_height: index.reconciled,
                        durable_signer: node.is_durable_signer(),
                        note_tree_epoch: node.note_tree_epoch(),
                        slot_ms: node.slot_interval().as_millis() as u64,
                        mempool_len: node.mempool_len(),
                        validator: node.validator_address().to_bech32m(),
                        trusted_validators: node
                            .trusted_validators()
                            .iter()
                            .map(|a| a.to_bech32m())
                            .collect(),
                        shielded_verifier: "plonky3-koalabear-poseidon2-v3",
                        state_root: hex::encode(roots.state_root),
                        accounts_root: hex::encode(roots.accounts_root),
                        note_root: hex::encode(roots.note_root),
                        nullifier_root: hex::encode(roots.nullifier_root),
                    })
                    .unwrap()
                },
            ),
            Err(e) => {
                json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": e.to_string() }))
            }
        };
    }

    // Verifiable multi-validator finality certificates (`[P0-02]`, `[A02]`, paged `[A07]`)!
    if method == Method::GET && path == "/finality/list" {
        let mut after_height = 0u64;
        let mut limit = 256usize;
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == "after" || k == "after_height" {
                    after_height = v.parse().unwrap_or(0);
                } else if k == "limit" {
                    limit = v.parse().unwrap_or(256).clamp(1, 1000);
                }
            }
        }
        return match node.list_finality_certificate_heights_paged(after_height, limit) {
            Ok((heights, total_count)) => {
                let next_after = heights.last().copied();
                let has_more = next_after
                    .map(|last| {
                        // Accurate check without loading full table: ask for 1 item above `last`.
                        node.list_finality_certificate_heights_paged(last, 1)
                            .map(|(nxt, _)| !nxt.is_empty())
                            .unwrap_or(false)
                    })
                    .unwrap_or(false);
                json_response(
                    StatusCode::OK,
                    json!({
                        "count": total_count,
                        "returned": heights.len(),
                        "after": after_height,
                        "limit": limit,
                        "next_after": next_after,
                        "has_more": has_more,
                        "heights": heights,
                    }),
                )
            }
            Err(e) => {
                json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": e.to_string() }))
            }
        };
    }

    if method == Method::GET && path == "/finality/latest" {
        return match node.latest_finality_certificate() {
            Some(cert) => json_response(StatusCode::OK, serde_json::to_value(cert).unwrap()),
            None => json_response(
                StatusCode::NOT_FOUND,
                json!({ "error": "no multi-validator finality certificate recorded yet" }),
            ),
        };
    }

    if method == Method::GET && path.starts_with("/finality/at/") {
        let h_str = &path["/finality/at/".len()..];
        let Ok(min_height) = h_str.parse::<u64>() else {
            return json_response(StatusCode::BAD_REQUEST, json!({ "error": "invalid block height" }));
        };
        return match node.get_nearest_finality_certificate(min_height) {
            Some(cert) => json_response(StatusCode::OK, serde_json::to_value(cert).unwrap()),
            None => json_response(
                StatusCode::NOT_FOUND,
                json!({ "error": "no finality certificate found at or above height" }),
            ),
        };
    }

    if method == Method::GET && path.starts_with("/finality/") {
        let h_str = &path["/finality/".len()..];
        let Ok(height) = h_str.parse::<u64>() else {
            return json_response(StatusCode::BAD_REQUEST, json!({ "error": "invalid block height" }));
        };
        return match node.get_finality_certificate(height) {
            Some(cert) => json_response(StatusCode::OK, serde_json::to_value(cert).unwrap()),
            None => json_response(
                StatusCode::NOT_FOUND,
                json!({ "error": "finality certificate not found for height" }),
            ),
        };
    }

    // O(1) nullifier spent check so shielded wallets filter out spent notes privately!
    if method == Method::GET && path.starts_with("/nullifier/") {
        let nf_hex = path["/nullifier/".len()..].trim_start_matches("0x");
        let Ok(raw) = hex::decode(nf_hex) else {
            return json_response(StatusCode::BAD_REQUEST, json!({ "error": "invalid nullifier hex" }));
        };
        let Ok(nf): Result<[u8; 32], _> = raw.try_into() else {
            return json_response(StatusCode::BAD_REQUEST, json!({ "error": "nullifier must be 32 bytes" }));
        };
        return match node.provider().has_nullifier(&nf) {
            Ok(spent) => json_response(StatusCode::OK, json!({ "nullifier": nf_hex, "spent": spent })),
            Err(e) => json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": e.to_string() })),
        };
    }

    if method == Method::GET && path.starts_with("/block-header/") {
        let h_str = &path["/block-header/".len()..];
        let Ok(height) = h_str.parse::<u64>() else {
            return json_response(StatusCode::BAD_REQUEST, json!({ "error": "invalid block height" }));
        };
        return match node.get_block(height) {
            Some(blk) => json_response(StatusCode::OK, serde_json::to_value(blk.header).unwrap()),
            None => json_response(StatusCode::NOT_FOUND, json!({ "error": "block not found" })),
        };
    }

    if method == Method::GET && path.starts_with("/block/") {
        let h_str = &path["/block/".len()..];
        let Ok(height) = h_str.parse::<u64>() else {
            return json_response(StatusCode::BAD_REQUEST, json!({ "error": "invalid block height" }));
        };
        let omit_witnesses = query.split('&').any(|p| p == "witnesses=false");
        return match node.get_block(height) {
            Some(mut blk) => {
                // Witness-separated light-client / sync fetch (`[N-01]`): omit large PQ witness payloads.
                if omit_witnesses {
                    blk.witnesses.clear();
                }
                json_response(StatusCode::OK, serde_json::to_value(blk).unwrap())
            }
            None => json_response(StatusCode::NOT_FOUND, json!({ "error": "block not found" })),
        };
    }

    if method == Method::GET && path.starts_with("/receipt/") {
        let hash_hex = path["/receipt/".len()..].trim_start_matches("0x");
        let Ok(bytes) = hex::decode(hash_hex) else {
            return json_response(StatusCode::BAD_REQUEST, json!({ "error": "invalid tx hash hex" }));
        };
        let Ok(arr) = <[u8; 32]>::try_from(bytes) else {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "error": "tx hash must be 32 bytes" }),
            );
        };
        return match node.get_receipt(&arr) {
            Some(r) => json_response(StatusCode::OK, serde_json::to_value(r).unwrap()),
            None if !node.is_history_complete() => json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({
                    "error": "historical receipts are still syncing",
                    "status": "history_syncing",
                    "history_synced_floor": node.history_synced_floor()
                }),
            ),
            None => json_response(StatusCode::NOT_FOUND, json!({ "error": "receipt not found" })),
        };
    }

    if method == Method::GET && path.starts_with("/tx-status/") {
        let hash_hex = path["/tx-status/".len()..].trim_start_matches("0x");
        let Ok(bytes) = hex::decode(hash_hex) else {
            return json_response(StatusCode::BAD_REQUEST, json!({ "error": "invalid tx hash hex" }));
        };
        let Ok(arr) = <[u8; 32]>::try_from(bytes) else {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "error": "tx hash must be 32 bytes" }),
            );
        };
        if let Some(r) = node.get_receipt(&arr) {
            let state = if !r.success {
                "failed"
            } else if r.block_height <= node.finalized_height() {
                "finalized"
            } else {
                "included"
            };
            return json_response(StatusCode::OK, json!({ "status": state, "receipt": r }));
        }
        if node.is_tx_pending(&arr) {
            return json_response(StatusCode::OK, json!({ "status": "pending" }));
        }
        if !node.is_history_complete() {
            return json_response(
                StatusCode::OK,
                json!({
                    "status": "history_syncing",
                    "history_synced_floor": node.history_synced_floor()
                }),
            );
        }
        return json_response(StatusCode::OK, json!({ "status": "unknown" }));
    }

    if method == Method::POST && path == "/upgrade-vote" {
        let collected = match collect_body_bounded(
            req.into_body(),
            64 * 1024,
            "upgrade vote payload too large",
        )
        .await
        {
            Ok(b) => b,
            Err(resp) => return resp,
        };
        let vote: SignedReadinessVote = match serde_json::from_slice(&collected) {
            Ok(v) => v,
            Err(e) => {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": format!("invalid upgrade vote: {e}") }),
                );
            }
        };
        if let Err(e) = node.record_readiness_vote(vote.clone()) {
            return json_response(StatusCode::BAD_REQUEST, json!({ "error": e.to_string() }));
        }
        for peer in &policy.upstream_sync_peers {
            let _ = relay_upgrade_vote_to_peer(peer, &vote).await;
        }
        return json_response(StatusCode::ACCEPTED, json!({ "ok": true }));
    }

    if method == Method::GET && path.starts_with("/account/") {
        let addr_str = &path["/account/".len()..];
        let Ok(addr) = Address::parse(addr_str) else {
            return json_response(StatusCode::BAD_REQUEST, json!({ "error": "invalid address" }));
        };
        return match node.get_account(&addr) {
            Ok(acct) => json_response(StatusCode::OK, serde_json::to_value(acct).unwrap()),
            Err(e) => {
                json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": e.to_string() }))
            }
        };
    }

    if method == Method::GET && path.starts_with("/storage/") {
        let rest = &path["/storage/".len()..];
        let mut parts = rest.splitn(2, '/');
        let (Some(addr_s), Some(key_hex)) = (parts.next(), parts.next()) else {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "error": "expected /storage/<addr>/<key_hex>" }),
            );
        };
        let Ok(addr) = Address::parse(addr_s) else {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "error": "invalid contract address" }),
            );
        };
        let Ok(key_bytes) = hex::decode(key_hex.trim_start_matches("0x")) else {
            return json_response(StatusCode::BAD_REQUEST, json!({ "error": "invalid key hex" }));
        };
        let roots = node.state_roots().ok();
        let height = node.latest_height();
        return match node.get_storage(&addr, &key_bytes) {
            Ok(val) => json_response(
                StatusCode::OK,
                json!({
                    "value_hex": val.map(hex::encode),
                    "height": height,
                    "state_root": roots.map(|r| hex::encode(r.state_root)),
                }),
            ),
            Err(e) => {
                json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": e.to_string() }))
            }
        };
    }

    // Historical epoch notes & Merkle witness recovery across automatic note-tree rollovers (`[A07]`)
    if method == Method::GET && path.starts_with("/notes/epoch/") {
        let ep_str = &path["/notes/epoch/".len()..];
        let Ok(epoch) = ep_str.parse::<u64>() else {
            return json_response(StatusCode::BAD_REQUEST, json!({ "error": "invalid epoch" }));
        };
        let mut from = 0u64;
        let mut limit = 100usize;
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == "from" {
                    from = v.parse().unwrap_or(0);
                } else if k == "limit" {
                    limit = v.parse().unwrap_or(100).min(1000);
                }
            }
        }
        return match node.list_epoch_notes(epoch, from, limit) {
            Ok(notes) => json_response(StatusCode::OK, serde_json::to_value(notes).unwrap()),
            Err(e) => {
                json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": e.to_string() }))
            }
        };
    }

    if method == Method::GET && path.starts_with("/note-path/epoch/") {
        let rest = &path["/note-path/epoch/".len()..];
        let mut parts = rest.splitn(2, '/');
        let (Some(ep_s), Some(idx_s)) = (parts.next(), parts.next()) else {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "error": "expected /note-path/epoch/<epoch>/<local_index>" }),
            );
        };
        let (Ok(epoch), Ok(local_index)) = (ep_s.parse::<u64>(), idx_s.parse::<u64>()) else {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "error": "invalid epoch or leaf index" }),
            );
        };
        return match node.historical_note_merkle_path(epoch, local_index) {
            Ok(Some((path_obj, anchor_root))) => json_response(
                StatusCode::OK,
                json!({
                    "epoch": epoch,
                    "anchor_root": hex::encode(anchor_root),
                    "merkle_path": path_obj,
                }),
            ),
            Ok(None) => json_response(
                StatusCode::NOT_FOUND,
                json!({ "error": "historical note path not found" }),
            ),
            Err(e) => {
                json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": e.to_string() }))
            }
        };
    }

    if method == Method::GET && path == "/notes" {
        let mut from = 0u64;
        let mut limit = 100usize;
        let mut compact = false;
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == "from" {
                    from = v.parse().unwrap_or(0);
                } else if k == "limit" {
                    limit = v.parse().unwrap_or(100).min(1000);
                } else if k == "compact" && (v == "1" || v == "true") {
                    compact = true;
                }
            }
        }
        return match node.list_notes(from, limit) {
            Ok(notes) => {
                // Compact commitment stream (`[N-01]`, `[L-04]`): 30x smaller payload so wallets can
                // reconstruct the full depth-32 Merkle tree locally without querying `/note-path/{i}`.
                if compact {
                    let slim: Vec<Value> = notes
                        .into_iter()
                        .map(|n| {
                            json!({
                                "leaf_index": n.leaf_index,
                                "commitment": hex::encode(n.commitment),
                                "ephemeral_tag": hex::encode(n.encrypted_note.ephemeral_tag),
                            })
                        })
                        .collect();
                    json_response(StatusCode::OK, Value::Array(slim))
                } else {
                    json_response(StatusCode::OK, serde_json::to_value(notes).unwrap())
                }
            }
            Err(e) => {
                json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": e.to_string() }))
            }
        };
    }

    if method == Method::GET && path.starts_with("/note-path/") {
        let idx_s = &path["/note-path/".len()..];
        let Ok(idx) = idx_s.parse::<u64>() else {
            return json_response(StatusCode::BAD_REQUEST, json!({ "error": "invalid leaf index" }));
        };
        let root = node
            .state_roots()
            .map(|r| hex::encode(r.note_root))
            .unwrap_or_default();
        return match node.note_merkle_path(idx) {
            Ok(Some(p)) => json_response(StatusCode::OK, json!({ "note_root": root, "path": p })),
            Ok(None) => json_response(StatusCode::NOT_FOUND, json!({ "error": "note leaf not found" })),
            Err(e) => {
                json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": e.to_string() }))
            }
        };
    }

    if method == Method::POST && path == "/call" {
        let collected = match collect_body_bounded(
            req.into_body(),
            256 * 1024,
            "call payload too large",
        )
        .await
        {
            Ok(b) => b,
            Err(resp) => return resp,
        };
        let v: Value = match serde_json::from_slice(&collected) {
            Ok(v) => v,
            Err(e) => {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": format!("invalid call json: {e}") }),
                );
            }
        };
        let Some(to_s) = v.get("to").and_then(|x| x.as_str()) else {
            return json_response(StatusCode::BAD_REQUEST, json!({ "error": "missing `to` contract address" }));
        };
        let Ok(contract) = Address::parse(to_s) else {
            return json_response(StatusCode::BAD_REQUEST, json!({ "error": "invalid `to` contract address" }));
        };
        let data_hex = v.get("data_hex").and_then(|x| x.as_str()).unwrap_or("");
        let Ok(payload) = hex::decode(data_hex.trim_start_matches("0x")) else {
            return json_response(StatusCode::BAD_REQUEST, json!({ "error": "invalid `data_hex`" }));
        };
        let caller_tag: [u8; 32] = match v.get("caller_tag_hex").and_then(|x| x.as_str()) {
            Some(h) if !h.is_empty() => {
                let Ok(b) = hex::decode(h.trim_start_matches("0x")) else {
                    return json_response(StatusCode::BAD_REQUEST, json!({ "error": "invalid `caller_tag_hex`" }));
                };
                match <[u8; 32]>::try_from(b) {
                    Ok(arr) => arr,
                    Err(_) => {
                        return json_response(StatusCode::BAD_REQUEST, json!({ "error": "caller_tag_hex must be 32 bytes" }));
                    }
                }
            }
            _ => [0u8; 32],
        };
        let height = node.latest_height();
        let state_root = node.state_roots().ok().map(|r| hex::encode(r.state_root));
        return match node.call_contract_readonly(contract, caller_tag, payload).await {
            Ok(out) => json_response(
                StatusCode::OK,
                json!({
                    "output_hex": hex::encode(out),
                    "height": height,
                    "state_root": state_root,
                }),
            ),
            Err(e) => json_response(StatusCode::BAD_REQUEST, json!({ "error": e.to_string() })),
        };
    }

    if method == Method::POST && (path == "/tx" || path == "/rpc") {
        // Streaming byte-capped + slow-POST timed body read (`[H-02]`, `[NODE-H06]`):
        // stops reading immediately on size limit OR timeout instead of holding permits forever.
        let collected = match collect_body_bounded(
            req.into_body(),
            policy.max_body_bytes,
            "request body exceeds max_body_bytes",
        )
        .await
        {
            Ok(b) => b,
            Err(resp) => return resp,
        };

        if path == "/tx" {
            let env: TxEnvelope = match serde_json::from_slice(&collected) {
                Ok(v) => v,
                Err(e) => {
                    return json_response(
                        StatusCode::BAD_REQUEST,
                        json!({ "error": format!("invalid tx json: {e}") }),
                    );
                }
            };
            return match submit_or_relay_tx(&node, &policy, env).await {
                Ok((hash, relayed)) => json_response(
                    StatusCode::ACCEPTED,
                    json!({ "tx_hash": hex::encode(hash), "relayed": relayed, "status": "pending" }),
                ),
                Err((status, msg)) => json_response(status, json!({ "error": msg })),
            };
        }

        // JSON-RPC 2.0 dispatcher
        let rpc: JsonRpcReq = match serde_json::from_slice(&collected) {
            Ok(v) => v,
            Err(e) => {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": format!("invalid json-rpc: {e}") }),
                );
            }
        };
        let id = rpc.id.unwrap_or(Value::Null);
        let result = dispatch_json_rpc(&node, &policy, &rpc.method, rpc.params).await;
        return match result {
            Ok(val) => json_response(
                StatusCode::OK,
                json!({ "jsonrpc": "2.0", "id": id, "result": val }),
            ),
            Err(msg) => json_response(
                StatusCode::OK,
                json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32000, "message": msg } }),
            ),
        };
    }

    json_response(StatusCode::NOT_FOUND, json!({ "error": "not found" }))
}

async fn submit_or_relay_tx(
    node: &FortNode,
    policy: &RpcRuntimePolicy,
    env: TxEnvelope,
) -> std::result::Result<([u8; 32], bool), (StatusCode, String)> {
    // Always run full local admission checks (size cap, deployment cap, fee floor, anchor root,
    // nullifiers, sponsorship policy, PQ signatures / STARK proofs) before relaying upstream (`[NODE-H02]`)!
    if !policy.upstream_sync_peers.is_empty() {
        node.validate_tx_for_admission(&env)
            .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
        let mut last_err = "failed to relay transaction to upstream consensus peers".to_string();
        for peer in &policy.upstream_sync_peers {
            match crate::sync::relay_tx_to_peer(peer, &env).await {
                Ok(hash) => return Ok((hash, true)),
                Err(e) => last_err = e.to_string(),
            }
        }
        return Err((StatusCode::BAD_GATEWAY, last_err));
    }
    node.submit_tx(env)
        .map(|h| (h, false))
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))
}

async fn dispatch_json_rpc(
    node: &FortNode,
    policy: &RpcRuntimePolicy,
    method: &str,
    params: Value,
) -> Result<Value, String> {
    match method {
        "fort_status" => {
            let roots = node.state_roots().map_err(|e| e.to_string())?;
            Ok(json!({
                "chain_id": node.chain_id(),
                "height": node.latest_height(),
                "slot_ms": node.slot_interval().as_millis() as u64,
                "mempool_len": node.mempool_len(),
                "state_root": hex::encode(roots.state_root),
                "note_root": hex::encode(roots.note_root),
                "nullifier_root": hex::encode(roots.nullifier_root),
            }))
        }
        "fort_submitTx" => {
            let tx_val = if params.is_array() {
                params.get(0).cloned().unwrap_or(Value::Null)
            } else {
                params
            };
            let env: TxEnvelope =
                serde_json::from_value(tx_val).map_err(|e| format!("invalid tx: {e}"))?;
            // Use the EXACT same unified submission/relay service as REST `POST /tx` (`[P1-06]`)!
            let (hash, relayed) = submit_or_relay_tx(node, policy, env)
                .await
                .map_err(|(_, msg)| msg)?;
            Ok(json!({ "tx_hash": hex::encode(hash), "relayed": relayed, "status": "pending" }))
        }
        "fort_call" => {
            let obj = if params.is_array() {
                params.get(0).cloned().unwrap_or(Value::Null)
            } else {
                params
            };
            let to_s = obj
                .get("to")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing `to`".to_string())?;
            let contract = Address::parse(to_s).map_err(|e| e.to_string())?;
            let data_hex = obj.get("data_hex").and_then(|v| v.as_str()).unwrap_or("");
            let payload = hex::decode(data_hex.trim_start_matches("0x")).map_err(|e| e.to_string())?;
            let caller_tag: [u8; 32] = match obj.get("caller_tag_hex").and_then(|v| v.as_str()) {
                Some(h) if !h.is_empty() => hex::decode(h.trim_start_matches("0x"))
                    .map_err(|e| e.to_string())?
                    .try_into()
                    .map_err(|_| "caller_tag_hex must be 32 bytes".to_string())?,
                _ => [0u8; 32],
            };
            let out = node
                .call_contract_readonly(contract, caller_tag, payload)
                .await
                .map_err(|e| e.to_string())?;
            Ok(json!({ "output_hex": hex::encode(out), "height": node.latest_height() }))
        }
        "fort_produceBlock" => {
            if !policy.enable_dev_produce_block {
                return Err("fort_produceBlock is disabled on public RPC endpoints".into());
            }
            let blk = node.produce_block_now().await.map_err(|e| e.to_string())?;
            serde_json::to_value(blk).map_err(|e| e.to_string())
        }
        "fort_getBlock" => {
            let h = params
                .get("height")
                .or_else(|| params.get(0))
                .and_then(|v| v.as_u64())
                .ok_or_else(|| "missing height".to_string())?;
            let blk = node
                .get_block(h)
                .ok_or_else(|| "block not found".to_string())?;
            serde_json::to_value(blk).map_err(|e| e.to_string())
        }
        "fort_getReceipt" => {
            let s = params
                .get("tx_hash")
                .or_else(|| params.get(0))
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing tx_hash".to_string())?;
            let bytes = hex::decode(s.trim_start_matches("0x")).map_err(|e| e.to_string())?;
            let arr: [u8; 32] = bytes
                .try_into()
                .map_err(|_| "invalid hash len".to_string())?;
            let r = node
                .get_receipt(&arr)
                .ok_or_else(|| "receipt not found".to_string())?;
            serde_json::to_value(r).map_err(|e| e.to_string())
        }
        "fort_listNotes" => {
            let from = params.get("from").and_then(|v| v.as_u64()).unwrap_or(0);
            let limit = params
                .get("limit")
                .and_then(|v| v.as_u64())
                .unwrap_or(100)
                .min(1000) as usize;
            let notes = node.list_notes(from, limit).map_err(|e| e.to_string())?;
            serde_json::to_value(notes).map_err(|e| e.to_string())
        }
        other => Err(format!("unknown RPC method: {other}")),
    }
}

fn is_websocket_upgrade(req: &Request<Incoming>) -> bool {
    let has_upgrade = req
        .headers()
        .get(http::header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.eq_ignore_ascii_case("websocket"))
        .unwrap_or(false);
    has_upgrade && req.headers().contains_key("sec-websocket-key")
}

fn handle_ws_upgrade(
    req: Request<Incoming>,
    client_ip: IpAddr,
    node: FortNode,
    policy: Arc<RpcRuntimePolicy>,
) -> Response<Full<Bytes>> {
    let Some(ws_key) = req
        .headers()
        .get("sec-websocket-key")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
    else {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({ "error": "missing Sec-WebSocket-Key header" }),
        );
    };

    // Enforce per-IP WebSocket connection cap (`[NODE-H06]`) with RAII drop guard.
    let ip_guard = {
        let mut map = policy.ws_per_ip.lock().unwrap();
        let entry = map.entry(client_ip).or_insert(0);
        if *entry >= MAX_WS_CONNECTIONS_PER_IP {
            return rate_limited(
                5,
                json!({ "error": "per-IP websocket connection limit reached" }),
            );
        }
        *entry += 1;
        WsIpGuard {
            map: policy.ws_per_ip.clone(),
            ip: client_ip,
        }
    };

    let Ok(ws_permit) = policy.ws_sem.clone().try_acquire_owned() else {
        drop(ip_guard);
        return json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({ "error": "websocket subscriber capacity reached; retry shortly" }),
        );
    };

    let accept_key =
        tokio_tungstenite::tungstenite::handshake::derive_accept_key(ws_key.as_bytes());
    let mut rx = node.subscribe_blocks();
    tokio::spawn(async move {
        use futures::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::{
            protocol::{Role, WebSocketConfig},
            Message,
        };

        let _ip_guard = ip_guard;
        let _permit = ws_permit;
        let Ok(upgraded) = hyper::upgrade::on(req).await else {
            return;
        };
        let mut ws_cfg = WebSocketConfig::default();
        ws_cfg.max_message_size = Some(4096);
        ws_cfg.max_frame_size = Some(4096);
        let mut ws = tokio_tungstenite::WebSocketStream::from_raw_socket(
            TokioIo::new(upgraded),
            Role::Server,
            Some(ws_cfg),
        )
        .await;

        let head = if policy.require_quorum_readiness {
            let Some(ready) = node.ready_head() else { return };
            Some(ready)
        } else {
            node.current_head_event().ok()
        };
        let mut sent = head.as_ref().map(|event| event.height);
        if let Some(text) = head.and_then(|event| serde_json::to_string(&event).ok()) {
            if ws.send(Message::Text(text.into())).await.is_err() {
                return;
            }
        }

        let mut ready_check = tokio::time::interval(std::time::Duration::from_secs(1));
        let mut heartbeat = tokio::time::interval(std::time::Duration::from_secs(25));
        heartbeat.tick().await;
        loop {
            tokio::select! {
                _ = ready_check.tick(), if policy.require_quorum_readiness => {
                    let Some(head) = node.ready_head() else { break };
                    // A snapshot catch-up need not emit a delta broadcast.
                    if sent != Some(head.height) {
                        sent = Some(head.height);
                        let Ok(text) = serde_json::to_string(&head) else { break };
                        if ws.send(Message::Text(text.into())).await.is_err() { break; }
                    }
                }
                _ = heartbeat.tick() => {
                    if ws.send(Message::Ping(Bytes::new())).await.is_err() {
                        break;
                    }
                }
                ev = rx.recv() => {
                    // Delta application emits an event before the corresponding
                    // certificate has been persisted. Never forward an unready tip.
                    if policy.require_quorum_readiness && !node.rpc_ready() {
                        let mut retries = 0;
                        while retries < 50 && !node.rpc_ready() {
                            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                            retries += 1;
                        }
                        if !node.rpc_ready() { break; }
                    }
                    if policy.require_quorum_readiness {
                        if matches!(ev, Err(tokio::sync::broadcast::error::RecvError::Closed)) { break; }
                        // The queued event predates certificate persistence. Send
                        // one current certified head, coalescing stale deltas.
                        let Some(head) = node.ready_head() else { break };
                        if sent == Some(head.height) { continue; }
                        sent = Some(head.height);
                        let Ok(text) = serde_json::to_string(&head) else { break };
                        if ws.send(Message::Text(text.into())).await.is_err() { break; }
                        continue;
                    }
                    match ev {
                        Ok(block_ev) => {
                            if let Ok(text) = serde_json::to_string(&block_ev) {
                                if ws.send(Message::Text(text.into())).await.is_err() {
                                    break;
                                }
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                            if let Ok(head) = node.current_head_event() {
                                if let Ok(text) = serde_json::to_string(&head) {
                                    if ws.send(Message::Text(text.into())).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
                incoming = ws.next() => {
                    match incoming {
                        Some(Ok(Message::Ping(data))) => {
                            if ws.send(Message::Pong(data)).await.is_err() {
                                break;
                            }
                        }
                        Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                        Some(Ok(_)) => {}
                    }
                }
            }
        }
    });

    Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(http::header::UPGRADE, "websocket")
        .header(http::header::CONNECTION, "Upgrade")
        .header("sec-websocket-accept", accept_key)
        .body(Full::new(Bytes::new()))
        .unwrap()
}

#[test]
fn trusted_suffix_only_for_client_quota() {
    let network: ProxyNetwork = "10.6.1.0/24".parse().unwrap();
    let ipv6: ProxyNetwork = "2001:db8:1::/64".parse().unwrap();
    for bad in ["0.0.0.0/0", "10.6.1.7/24", "10.6.1.0/33", "::/0", "::/129"] {
        assert!(bad.parse::<ProxyNetwork>().is_err());
    }
    let peer = "10.6.1.2".parse().unwrap();
    let client = "192.0.2.7".parse::<IpAddr>().unwrap();
    let trusted = |ip| network.contains(ip) || ipv6.contains(ip);
    let mut headers = http::HeaderMap::new();
    headers.insert("x-forwarded-for", "192.0.2.8, 192.0.2.7, 2001:db8:1::7".parse().unwrap());
    assert_eq!(forwarded_client(peer, &headers, trusted), client);
    let outside = "10.6.2.1".parse().unwrap();
    assert_eq!(forwarded_client(outside, &headers, trusted), outside);
    headers.append("x-forwarded-for", "192.0.2.9".parse().unwrap());
    assert_eq!(forwarded_client(peer, &headers, trusted), peer);
    headers.insert("x-forwarded-for", "192.0.2.8, invalid".parse().unwrap());
    assert_eq!(forwarded_client(peer, &headers, trusted), peer);
}

#[test]
fn bounded_rolling_budget_preserves_active_clients() {
    let limiter = BoundedQueueLimiter::new(&RpcQueueConfig {
        max_burst_per_client: 2,
        max_inflight_per_client: 1,
        max_tracked_clients: 64,
        burst_window_ms: 60_000,
        ..Default::default()
    });
    let held = limiter.try_acquire("reader").unwrap();
    for i in 1..64 {
        drop(limiter.try_acquire(&i.to_string()).unwrap());
    }
    assert!(limiter.try_acquire("overflow").is_none());
    assert!(limiter.try_acquire("reader").is_none());
    drop(held);
    drop(limiter.try_acquire("reader").unwrap());
    assert!(limiter.try_acquire("reader").is_none());
    // Advance just the first arrival beyond the rolling window.
    {
        let mut clients = limiter.clients.lock().unwrap();
        clients.buckets.get_mut("reader").unwrap().arrivals[0] -= limiter.burst_window;
    }
    drop(limiter.try_acquire("reader").unwrap());
    assert!(limiter.try_acquire("reader").is_none());
}
