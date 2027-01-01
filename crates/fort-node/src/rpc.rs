//! HTTP JSON-RPC 2.0 / REST / WebSocket API server for `fort-node` (`rpc.testnet-maranaia.fortitude.grexie.com`),
//! protected by tiered per-IP (public) and dedicated constant-time authenticated per-API-key (partner)
//! bounded concurrency queues returning HTTP `429` on burst.

use crate::faucet::{FaucetCommand, FaucetRejection, TestnetFaucet};
use crate::node::FortNode;
use crate::sync::relay_upgrade_vote_to_peer;
use crate::types::{Block, TxEnvelope, TxKind, TxReceipt};
use crate::upgrade::SignedReadinessVote;
use anyhow::Result;
use bytes::Bytes;
use fort_crypto::{sha3_256, Address};
use fort_vm::proxy::{
    is_immutable_genesis_contract, is_immutable_vesting_contract, PROXY_ADMIN_SLOT,
    PROXY_FROZEN_SLOT, PROXY_IMPLEMENTATION_SLOT, PROXY_TIMELOCK_SLOT,
};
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
use subtle::ConstantTimeEq;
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
        if !aligned {
            return Err("proxy CIDR must have zero host bits".into());
        }
        Ok(Self { address, prefix })
    }
}

impl ProxyNetwork {
    fn contains(self, addr: IpAddr) -> bool {
        match (self.address, addr) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                (u32::from(a) ^ u32::from(b)).leading_zeros() >= self.prefix
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                (u128::from(a) ^ u128::from(b)).leading_zeros() >= self.prefix
            }
            _ => false,
        }
    }
}

/// Walk only the trusted suffix of an append-mode XFF chain. Untrusted
/// prefixes cannot select a bucket. Ambiguous headers use the TCP peer.
fn forwarded_client(
    peer: IpAddr,
    headers: &http::HeaderMap,
    trusted: impl Fn(IpAddr) -> bool,
) -> IpAddr {
    if !trusted(peer) {
        return peer;
    }
    let mut values = headers.get_all("x-forwarded-for").iter();
    let Some(value) = values.next().and_then(|v| v.to_str().ok()) else {
        return peer;
    };
    if values.next().is_some() || value.len() > 1024 {
        return peer;
    }
    for hop in value.rsplit(',').take(16) {
        let Ok(addr) = hop.trim().parse::<IpAddr>() else {
            return peer;
        };
        let ip = addr.to_canonical();
        if !trusted(ip) {
            return ip;
        }
    }
    peer
}

/// Per-IP (public) and dedicated per-API-key (partner) bounded queue & burst rate configuration.
#[derive(Debug, Clone)]
pub struct RpcQueueConfig {
    /// Reject traffic without a current two-of-three quorum poll on a complete replica.
    pub require_quorum_readiness: bool,
    pub max_global_inflight: usize,
    pub max_inflight_per_client: usize,
    /// Maximum burst requests per anonymous client within `burst_window_ms` (0 = unlimited).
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
    /// Pre-registered plaintext API keys (`"secret"` or `"label:secret"`), hashed via SHA3-256 at startup (`[H-02]`).
    pub allowed_api_keys: Vec<String>,
    /// Pre-registered SHA3-256 hashed API keys (`"<64-hex>"` or `"label:<64-hex>"`) so secrets need never live in env/config.
    pub allowed_api_key_hashes: Vec<String>,
    /// Dedicated partner-tier global concurrent HTTP inflight cap (isolated from public traffic).
    pub api_key_max_global_inflight: usize,
    /// Dedicated partner-tier per-key concurrent HTTP inflight cap.
    pub api_key_max_inflight_per_key: usize,
    /// Dedicated partner-tier per-key burst budget within `burst_window_ms` (default 500 RPS).
    pub api_key_max_burst_per_key: usize,
    /// Dedicated partner-tier per-key concurrent WebSocket connection cap.
    pub api_key_max_ws_per_key: usize,
    /// Maximum JSON-RPC 2.0 batch array size for partner API keys.
    pub api_key_max_batch_size: usize,
    /// Maximum JSON-RPC 2.0 batch array size for public anonymous clients.
    pub public_max_batch_size: usize,
    /// Optional rate-limited Testnet Faucet (enabled ONLY on public testnet RPC nodes!).
    pub faucet: Option<TestnetFaucet>,
    /// Optional upstream consensus sync peers to relay submitted transactions to (when `--role rpc`).
    pub upstream_sync_peers: Vec<String>,
    /// Optional live encrypted P2P mesh handle for gossiping admitted transactions in BFT mode.
    pub p2p_handle: Option<crate::p2p_net::P2pHandle>,
    /// When `true` (P2P-only `--role rpc`), transactions are validated locally and gossiped to P2P
    /// peers without being retained in a local block-producer mempool.
    pub p2p_tx_relay_only: bool,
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
            allowed_api_key_hashes: Vec::new(),
            api_key_max_global_inflight: 256,
            api_key_max_inflight_per_key: 64,
            api_key_max_burst_per_key: 500,
            api_key_max_ws_per_key: 64,
            api_key_max_batch_size: 64,
            public_max_batch_size: 16,
            faucet: None,
            upstream_sync_peers: Vec::new(),
            p2p_handle: None,
            p2p_tx_relay_only: false,
        }
    }
}

#[derive(Clone, Debug)]
struct ApiKeyEntry {
    id: String,
    bucket_id: String,
    digest: [u8; 32],
}

fn parse_api_key_entries(raw_keys: &[String], hashed_keys: &[String]) -> Vec<ApiKeyEntry> {
    let mut out = Vec::new();
    let mut seen_digests: HashSet<[u8; 32]> = HashSet::new();
    let mut seen_labels: HashSet<String> = HashSet::new();
    for (idx, raw) in raw_keys.iter().enumerate() {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (id, secret) = match trimmed.split_once(':') {
            Some((label, secret)) if !label.trim().is_empty() && !secret.trim().is_empty() => {
                (label.trim().to_string(), secret.trim())
            }
            _ => (format!("key-{idx}"), trimmed),
        };
        let digest = sha3_256(secret.as_bytes());
        if !seen_digests.insert(digest) {
            tracing::warn!(key_id = %id, "ignoring duplicate RPC API key digest");
            continue;
        }
        let bucket_id = hex::encode(&digest[..8]);
        if !seen_labels.insert(id.clone()) {
            tracing::warn!(
                key_id = %id,
                bucket_id = %bucket_id,
                "duplicate RPC API key label detected; isolating partner rate-limit bucket by digest prefix"
            );
        }
        out.push(ApiKeyEntry {
            id,
            bucket_id,
            digest,
        });
    }
    for (idx, item) in hashed_keys.iter().enumerate() {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (id, hex_digest) = match trimmed.split_once(':') {
            Some((label, h)) if !label.trim().is_empty() && !h.trim().is_empty() => {
                (label.trim().to_string(), h.trim())
            }
            _ => (format!("hashed-{idx}"), trimmed),
        };
        let cleaned = hex_digest.trim_start_matches("0x");
        match hex::decode(cleaned) {
            Ok(bytes) if bytes.len() == 32 => {
                let mut digest = [0u8; 32];
                digest.copy_from_slice(&bytes);
                if !seen_digests.insert(digest) {
                    tracing::warn!(key_id = %id, "ignoring duplicate RPC API key SHA3-256 hash entry");
                    continue;
                }
                let bucket_id = hex::encode(&digest[..8]);
                if !seen_labels.insert(id.clone()) {
                    tracing::warn!(
                        key_id = %id,
                        bucket_id = %bucket_id,
                        "duplicate RPC API key label detected; isolating partner rate-limit bucket by digest prefix"
                    );
                }
                out.push(ApiKeyEntry {
                    id,
                    bucket_id,
                    digest,
                });
            }
            _ => {
                tracing::warn!(
                    key_id = %id,
                    "ignoring malformed RPC API key SHA3-256 hash entry (expected 64 hex chars)"
                );
            }
        }
    }
    out
}

/// Decodes RFC 4648 base64url or standard base64 (with or without `=` padding) for `SDK-001`
/// `Sec-WebSocket-Protocol: fortitude-api-key.<b64url>` browser authentication tokens.
fn decode_ws_subprotocol_b64(encoded: &str) -> Option<String> {
    let bytes = encoded.as_bytes();
    if bytes.is_empty() || bytes.len() > 512 {
        return None;
    }
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4 + 1);
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for &b in bytes {
        if b == b'=' {
            break;
        }
        let val: u8 = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    let s = String::from_utf8(out).ok()?;
    let trimmed = s.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// Checks if a WebSocket upgrade request offered the `fortitude-ws-v1` subprotocol (`SDK-001`).
fn ws_requested_fortitude_subprotocol(headers: &http::HeaderMap) -> bool {
    for val in headers.get_all("sec-websocket-protocol") {
        if let Ok(s) = val.to_str() {
            for proto in s.split(',') {
                if proto.trim() == "fortitude-ws-v1" {
                    return true;
                }
            }
        }
    }
    false
}

/// Collapses IPv6 client addresses to their `/64` prefix so rotating host bits within an IPv6
/// allocation cannot multiply faucet rate-limit buckets or exhaust global lookup quotas (`NETWORK-001`).
pub(crate) fn normalize_faucet_client_ip(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                mapped.to_string()
            } else {
                let s = v6.segments();
                format!(
                    "{}/64",
                    std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0)
                )
            }
        }
    }
}

fn extract_candidate_api_key(
    headers: &http::HeaderMap,
    query: &str,
    allow_query_param: bool,
) -> Option<String> {
    if let Some(v) = headers.get("x-api-key").and_then(|v| v.to_str().ok()) {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    if let Some(v) = headers
        .get(http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        let trimmed = v.trim();
        if trimmed.len() > 7 && trimmed[..7].eq_ignore_ascii_case("bearer ") {
            let tok = trimmed[7..].trim();
            if !tok.is_empty() {
                return Some(tok.to_string());
            }
        }
    }
    // `SDK-001`: Accept `Sec-WebSocket-Protocol: fortitude-api-key.<b64url>` and legacy
    // `?api_key=` ONLY on WebSocket upgrade requests (never regular HTTP REST/JSON-RPC — `[RPC-10]`).
    if allow_query_param {
        for val in headers.get_all("sec-websocket-protocol") {
            if let Ok(s) = val.to_str() {
                for proto in s.split(',') {
                    let tok = proto.trim();
                    if let Some(encoded) = tok.strip_prefix("fortitude-api-key.") {
                        if let Some(decoded) = decode_ws_subprotocol_b64(encoded) {
                            return Some(decoded);
                        }
                    }
                }
            }
        }
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == "api_key" && !v.trim().is_empty() {
                    return Some(v.trim().to_string());
                }
            }
        }
    }
    None
}

#[derive(Clone, Debug)]
enum ClientTier {
    Public {
        ip: IpAddr,
    },
    Partner {
        #[allow(dead_code)]
        key_id: String,
        bucket_id: String,
    },
}

impl ClientTier {
    fn is_partner(&self) -> bool {
        matches!(self, ClientTier::Partner { .. })
    }

    fn tier_label(&self) -> &'static str {
        if self.is_partner() {
            "partner"
        } else {
            "public"
        }
    }

    fn bucket_key(&self) -> String {
        match self {
            ClientTier::Public { ip } => format!("ip:{ip}"),
            ClientTier::Partner { bucket_id, .. } => format!("partner:{bucket_id}"),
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
        Self::from_params(
            cfg.max_global_inflight,
            cfg.max_inflight_per_client,
            cfg.max_burst_per_client,
            cfg.burst_window_ms,
            cfg.max_tracked_clients,
        )
    }

    fn new_partner(cfg: &RpcQueueConfig) -> Self {
        Self::from_params(
            cfg.api_key_max_global_inflight.max(16),
            cfg.api_key_max_inflight_per_key.max(8),
            cfg.api_key_max_burst_per_key.clamp(1, 5_000),
            cfg.burst_window_ms,
            1_024,
        )
    }

    fn from_params(
        max_global_inflight: usize,
        per_client_limit: usize,
        max_burst: usize,
        burst_window_ms: u64,
        max_tracked_clients: usize,
    ) -> Self {
        Self {
            global: Arc::new(Semaphore::new(max_global_inflight.max(1))),
            per_client_limit: per_client_limit.max(1),
            max_burst,
            burst_window: std::time::Duration::from_millis(burst_window_ms.max(1)),
            max_tracked_clients: max_tracked_clients.max(64),
            clients: Mutex::new(ClientTable {
                buckets: HashMap::new(),
                last_sweep: None,
            }),
        }
    }

    fn try_acquire(
        &self,
        client_key: &str,
    ) -> Option<(
        tokio::sync::OwnedSemaphorePermit,
        tokio::sync::OwnedSemaphorePermit,
    )> {
        self.try_acquire_weighted(client_key, 1)
    }

    fn try_acquire_weighted(
        &self,
        client_key: &str,
        cost: usize,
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
            if table
                .last_sweep
                .is_none_or(|t| now.duration_since(t) >= self.burst_window)
            {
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
        let bucket = table
            .buckets
            .entry(client_key.to_owned())
            .or_insert_with(|| ClientBucket {
                sem: Arc::new(Semaphore::new(self.per_client_limit)),
                arrivals: VecDeque::new(),
                last_seen: now,
            });
        let c = bucket.sem.clone().try_acquire_owned().ok()?;
        let effective_cost = cost.max(1);
        if self.max_burst != 0 {
            while bucket
                .arrivals
                .front()
                .is_some_and(|t| now.duration_since(*t) >= self.burst_window)
            {
                bucket.arrivals.pop_front();
            }
            if bucket.arrivals.len().saturating_add(effective_cost) > self.max_burst {
                return None;
            }
            for _ in 0..effective_cost {
                bucket.arrivals.push_back(now);
            }
        }
        bucket.last_seen = now;
        Some((g, c))
    }

    /// Charges additional burst tokens for an already-admitted request (e.g. JSON-RPC batches).
    fn try_consume_burst(&self, client_key: &str, cost: usize) -> bool {
        if cost == 0 || self.max_burst == 0 {
            return true;
        }
        let mut table = self.clients.lock().unwrap();
        let now = std::time::Instant::now();
        if table.buckets.len() >= self.max_tracked_clients
            && !table.buckets.contains_key(client_key)
        {
            return false;
        }
        let bucket = table
            .buckets
            .entry(client_key.to_owned())
            .or_insert_with(|| ClientBucket {
                sem: Arc::new(Semaphore::new(self.per_client_limit)),
                arrivals: VecDeque::new(),
                last_seen: now,
            });
        while bucket
            .arrivals
            .front()
            .is_some_and(|t| now.duration_since(*t) >= self.burst_window)
        {
            bucket.arrivals.pop_front();
        }
        if bucket.arrivals.len().saturating_add(cost) > self.max_burst {
            return false;
        }
        for _ in 0..cost {
            bucket.arrivals.push_back(now);
        }
        bucket.last_seen = now;
        true
    }
}

fn rpc_method_permit_cost(method: &str) -> usize {
    match method {
        "fort_getLogs"
        | "fort_getBlocks"
        | "fort_call"
        | "fort_getProof"
        | "fort_submitTx"
        | "fort_feeHistory"
        | "fort_getBlockByHash" => 4,
        _ => 1,
    }
}

fn rest_route_permit_cost(method: &Method, path: &str) -> usize {
    if *method == Method::GET
        && (path == "/blocks"
            || path.starts_with("/block/hash/")
            || path == "/logs"
            || path.starts_with("/proof/")
            || path == "/storage/status"
            || path == "/storage/sectors"
            || path == "/archive/segments"
            || path == "/prover/status"
            || path == "/committee"
            || path == "/deferred"
            || path.starts_with("/deferred/"))
    {
        4
    } else if *method == Method::POST && (path == "/call" || path == "/tx" || path == "/system-tx") {
        4
    } else {
        1
    }
}

/// Clamps heavy method/route cost to `max_burst` so `FORT_RPC_API_KEY_RPS=1..=3` never locks out heavy RPC calls (`[RPC-01]`).
fn clamped_permit_cost(limiter: &BoundedQueueLimiter, raw_cost: usize) -> usize {
    let cost = raw_cost.max(1);
    if limiter.max_burst == 0 {
        cost
    } else {
        cost.min(limiter.max_burst)
    }
}

struct CachedBlockFanout {
    height: u64,
    head_result_json: Arc<str>,
    block_no_witness_json: Arc<str>,
    block_with_witness_json: Arc<str>,
    logs: Arc<Vec<(Option<Address>, DecodedLog, Arc<str>)>>,
}

const RPC_BODY_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
const RPC_CALL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
const WS_SEND_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
const MAX_RPC_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
const MAX_WS_CONNECTIONS_PER_IP: usize = 8;
const MAX_WS_SUBSCRIPTIONS_PER_CONN: usize = 16;
const MAX_BLOCKS_BATCH_RANGE: usize = 100;
const MAX_NULLIFIER_BLOCKS_RANGE: usize = 1000;
const MAX_WITNESS_BLOCKS_RANGE: usize = 8;
const MAX_LOGS_BLOCK_SPAN: u64 = 1_000;
const MAX_LOGS_RESULT_COUNT: usize = 2_000;
const MAX_FEE_HISTORY_BLOCKS: usize = 100;

struct RpcRuntimePolicy {
    require_quorum_readiness: bool,
    max_body_bytes: usize,
    enable_dev_produce_block: bool,
    trusted_proxies: HashSet<IpAddr>,
    trusted_proxy_networks: Vec<ProxyNetwork>,
    api_keys: Vec<ApiKeyEntry>,
    public_max_batch_size: usize,
    api_key_max_batch_size: usize,
    api_key_max_ws_per_key: usize,
    faucet: Option<TestnetFaucet>,
    upstream_sync_peers: Vec<String>,
    p2p_handle: Option<crate::p2p_net::P2pHandle>,
    p2p_tx_relay_only: bool,
    ws_sem: Arc<Semaphore>,
    partner_ws_sem: Arc<Semaphore>,
    blocking_sem: Arc<Semaphore>,
    ws_per_bucket: Arc<Mutex<HashMap<String, usize>>>,
    ws_block_cache: Arc<tokio::sync::RwLock<Option<Arc<CachedBlockFanout>>>>,
    ws_block_cache_fill_lock: Arc<tokio::sync::Mutex<()>>,
    /// Bounded concurrency gate for expensive `/prover/submit-batch` STARK verifications (`NETWORK-006`).
    prover_verify_sem: Arc<Semaphore>,
    /// Negative reject cache for deterministically invalid `SealedBatch` payloads (`NETWORK-006`).
    prover_reject_cache: Arc<Mutex<(VecDeque<[u8; 32]>, HashSet<[u8; 32]>)>>,
    /// 1-block response cache for heavy `/storage/status` and `/storage/sectors` queries (`NETWORK-006`).
    storage_status_cache: Arc<Mutex<Option<(u64, Value)>>>,
    storage_sectors_cache: Arc<Mutex<Option<(u64, usize, usize, Value)>>>,
}

impl RpcRuntimePolicy {
    /// Constant-time SHA3-256 verification against all registered API keys (zero early exit).
    /// Returns `(label, digest_prefix_bucket_id)`.
    fn authenticate_api_key(
        &self,
        headers: &http::HeaderMap,
        query: &str,
        allow_query_param: bool,
    ) -> Option<(String, String)> {
        if self.api_keys.is_empty() {
            return None;
        }
        let candidate = extract_candidate_api_key(headers, query, allow_query_param)?;
        let digest = sha3_256(candidate.as_bytes());
        let mut matched: Option<(String, String)> = None;
        for entry in &self.api_keys {
            if bool::from(digest.ct_eq(&entry.digest)) && matched.is_none() {
                matched = Some((entry.id.clone(), entry.bucket_id.clone()));
            }
        }
        matched
    }
}

async fn run_blocking_rpc<T, F>(
    policy: &RpcRuntimePolicy,
    f: F,
) -> Result<T, (i32, String)>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, (i32, String)> + Send + 'static,
{
    let permit = tokio::time::timeout(
        RPC_CALL_TIMEOUT,
        policy.blocking_sem.clone().acquire_owned(),
    )
    .await
    .map_err(|_| (-32000, "RPC worker queue timed out".to_string()))?
    .map_err(|_| (-32000, "RPC worker pool closed".to_string()))?;
    // `[HIGH-06]` Move `permit` INSIDE `spawn_blocking` so a timed-out HTTP request does NOT
    // release the semaphore slot while the underlying blocking thread is still executing!
    tokio::time::timeout(
        RPC_CALL_TIMEOUT,
        tokio::task::spawn_blocking(move || {
            let _held = permit;
            f()
        }),
    )
    .await
    .map_err(|_| (-32000, "RPC request timed out".to_string()))?
    .map_err(|e| (-32000, format!("RPC blocking task failed: {e}")))?
}

struct WsBucketGuard {
    map: Arc<Mutex<HashMap<String, usize>>>,
    key: String,
}

impl Drop for WsBucketGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.map.lock() {
            if let Some(cnt) = map.get_mut(&self.key) {
                *cnt = cnt.saturating_sub(1);
                if *cnt == 0 {
                    map.remove(&self.key);
                }
            }
        }
    }
}

fn bytes_contain_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn looks_like_porep_tx_prefix(prefix: &[u8], is_jsonrpc: bool) -> bool {
    let trimmed = prefix
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map(|i| &prefix[i..])
        .unwrap_or(&[]);
    if is_jsonrpc && trimmed.first() == Some(&b'[') {
        return false;
    }
    if is_jsonrpc && !bytes_contain_subslice(prefix, b"\"fort_submitTx\"") {
        return false;
    }
    bytes_contain_subslice(prefix, b"\"System\"")
        && (bytes_contain_subslice(prefix, b"\"PreCommitSector\"")
            || bytes_contain_subslice(prefix, b"\"ProveCommitSector\""))
}

pub(crate) async fn collect_tx_body_with_porep_allowance(
    mut body: Incoming,
    standard_limit: usize,
    porep_limit: usize,
    timeout: std::time::Duration,
    is_jsonrpc: bool,
    too_large_msg: &str,
) -> std::result::Result<(Bytes, bool), (StatusCode, String)> {
    let effective_porep_limit = porep_limit.max(standard_limit);
    let mut buf: Vec<u8> = Vec::with_capacity(standard_limit.min(64 * 1024));
    let mut elevated = false;
    let read_fut = async {
        while let Some(frame_res) = body.frame().await {
            let frame = frame_res
                .map_err(|e| (StatusCode::BAD_REQUEST, format!("body read failed: {e}")))?;
            let Ok(data) = frame.into_data() else {
                continue;
            };
            let next_len = buf.len().saturating_add(data.len());
            if !elevated && next_len > standard_limit {
                let take = standard_limit.saturating_sub(buf.len()).min(data.len());
                buf.extend_from_slice(&data[..take]);
                if looks_like_porep_tx_prefix(&buf, is_jsonrpc) {
                    elevated = true;
                    let after_elev_len = buf.len().saturating_add(data.len() - take);
                    if after_elev_len > effective_porep_limit {
                        return Err((StatusCode::PAYLOAD_TOO_LARGE, too_large_msg.to_string()));
                    }
                    buf.extend_from_slice(&data[take..]);
                    continue;
                } else {
                    return Err((StatusCode::PAYLOAD_TOO_LARGE, too_large_msg.to_string()));
                }
            }
            let cap = if elevated {
                effective_porep_limit
            } else {
                standard_limit
            };
            if next_len > cap {
                return Err((StatusCode::PAYLOAD_TOO_LARGE, too_large_msg.to_string()));
            }
            buf.extend_from_slice(&data);
        }
        Ok((Bytes::from(buf), elevated))
    };
    tokio::time::timeout(timeout, read_fut)
        .await
        .map_err(|_| {
            (
                StatusCode::REQUEST_TIMEOUT,
                "request body read timed out".to_string(),
            )
        })?
}

async fn collect_body_bounded(
    body: Incoming,
    limit: usize,
    too_large_msg: &str,
) -> std::result::Result<Bytes, Response<Full<Bytes>>> {
    match tokio::time::timeout(RPC_BODY_READ_TIMEOUT, Limited::new(body, limit).collect()).await {
        Ok(Ok(c)) => Ok(c.to_bytes()),
        Ok(Err(e)) => {
            if e.downcast_ref::<http_body_util::LengthLimitError>()
                .is_some()
            {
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
    min_sdk_version: &'static str,
    shielded_digest_version: u32,
    chain_id: u64,
    genesis_hash: String,
    protocol_version: u32,
    consensus_mode: &'static str,
    quorum_threshold: usize,
    active_validators: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    excluded_validators: Vec<String>,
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
    earliest_historical_state_height: Option<u64>,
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
    bft_round: u64,
    bft_view_changes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    current_leader: Option<String>,
    committee_max_seats: usize,
    committee_total_weight: u64,
    committee_quorum_weight: u64,
}

#[derive(Debug, Clone, Serialize)]
struct DecodedLog {
    block_height: u64,
    block_hash: String,
    timestamp_ms: u64,
    tx_hash: String,
    tx_index: u32,
    log_index: u32,
    address: Option<String>,
    address_hex: Option<String>,
    event_name: Option<String>,
    topic0: Option<String>,
    argc: Option<u8>,
    args_hex: Option<String>,
    data_hex: String,
    removed: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct LogFilter {
    addresses: Option<HashSet<Address>>,
    event_name: Option<String>,
    topic0s: Option<HashSet<[u8; 32]>>,
    /// Explicitly empty filter set (e.g. `address: []` or `topics: [[]]`) matches zero logs (`[RPC-08]`).
    match_none: bool,
}

impl LogFilter {
    fn matches(&self, log_addr: Option<Address>, log: &DecodedLog) -> bool {
        if self.match_none {
            return false;
        }
        if let Some(ref wanted_addrs) = self.addresses {
            match log_addr {
                Some(a) if wanted_addrs.contains(&a) => {}
                _ => return false,
            }
        }
        if let Some(ref wanted_ev) = self.event_name {
            if log.event_name.as_deref() != Some(wanted_ev.as_str()) {
                return false;
            }
        }
        if let Some(ref wanted_topics) = self.topic0s {
            let Some(ref t0_hex) = log.topic0 else {
                return false;
            };
            let Ok(bytes) = hex::decode(t0_hex) else {
                return false;
            };
            let Ok(arr) = <[u8; 32]>::try_from(bytes) else {
                return false;
            };
            if !wanted_topics.contains(&arr) {
                return false;
            }
        }
        true
    }
}

fn percent_decode(input: &str) -> Result<String, String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(format!("invalid percent-encoding in query parameter: {input}"));
            }
            let hi = (bytes[i + 1] as char)
                .to_digit(16)
                .ok_or_else(|| format!("invalid percent-encoding in query parameter: {input}"))?;
            let lo = (bytes[i + 2] as char)
                .to_digit(16)
                .ok_or_else(|| format!("invalid percent-encoding in query parameter: {input}"))?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "invalid UTF-8 in percent-decoded query parameter".into())
}

fn effective_tip_height(node: &FortNode, require_quorum_readiness: bool) -> u64 {
    if require_quorum_readiness {
        node.ready_head().map(|h| h.height).unwrap_or(0)
    } else {
        node.latest_height()
    }
}

fn get_visible_block(node: &FortNode, require_quorum_readiness: bool, height: u64) -> Option<Block> {
    if height == 0 {
        return None;
    }
    if require_quorum_readiness && height > effective_tip_height(node, true) {
        return None;
    }
    node.get_block(height)
}

fn get_visible_block_by_hash(
    node: &FortNode,
    require_quorum_readiness: bool,
    hash: &[u8; 32],
) -> Option<Block> {
    let blk = node.get_block_by_hash(hash)?;
    if require_quorum_readiness && blk.header.height > effective_tip_height(node, true) {
        return None;
    }
    Some(blk)
}

fn get_visible_receipt(
    node: &FortNode,
    require_quorum_readiness: bool,
    tx_hash: &[u8; 32],
) -> Option<TxReceipt> {
    let r = node.get_receipt(tx_hash)?;
    if require_quorum_readiness && r.block_height > effective_tip_height(node, true) {
        return None;
    }
    Some(r)
}

fn get_visible_tx_by_hash(
    node: &FortNode,
    require_quorum_readiness: bool,
    tx_hash: &[u8; 32],
) -> Option<(Block, usize, TxReceipt)> {
    let (block, idx, receipt) = node.get_tx_by_hash(tx_hash)?;
    if require_quorum_readiness && block.header.height > effective_tip_height(node, true) {
        return None;
    }
    Some((block, idx, receipt))
}

fn is_finalized_tag_str(tag: &str) -> bool {
    let t = tag.trim();
    t.eq_ignore_ascii_case("finalized") || t.eq_ignore_ascii_case("safe")
}

fn is_finalized_tag_val(v: &Value) -> bool {
    v.as_str().map(is_finalized_tag_str).unwrap_or(false)
}

fn ensure_rpc_ready(node: &FortNode, policy: &RpcRuntimePolicy) -> Result<(), (i32, String)> {
    if policy.require_quorum_readiness && !node.rpc_ready() {
        return Err((
            -32005,
            "waiting for current quorum and complete history".to_string(),
        ));
    }
    Ok(())
}

fn rest_quorum_not_ready() -> Response<Full<Bytes>> {
    json_response(
        StatusCode::SERVICE_UNAVAILABLE,
        json!({ "ok": false, "error": "waiting for current quorum and complete history" }),
    )
}

fn parse_address_flexible(s: &str) -> Result<Address, String> {
    let trimmed = s.trim();
    if let Ok(a) = Address::parse(trimmed) {
        return Ok(a);
    }
    let hex_s = trimmed.trim_start_matches("0x");
    if hex_s.len() == 64 {
        if let Ok(bytes) = hex::decode(hex_s) {
            if let Ok(arr) = <[u8; 32]>::try_from(bytes) {
                return Ok(Address(arr));
            }
        }
    }
    Err(format!("invalid address: {s}"))
}

fn parse_hash32(s: &str) -> Result<[u8; 32], String> {
    let hex_s = s.trim().trim_start_matches("0x");
    if hex_s.len() != 64 {
        return Err("hash must be exactly 32 bytes (64 hex chars)".into());
    }
    let bytes = hex::decode(hex_s).map_err(|_| "invalid hex hash".to_string())?;
    <[u8; 32]>::try_from(bytes).map_err(|_| "hash must be exactly 32 bytes (64 hex chars)".into())
}

fn resolve_block_tag_str(
    node: &FortNode,
    require_quorum_readiness: bool,
    tag: &str,
) -> Result<u64, String> {
    let t = tag.trim();
    if t.eq_ignore_ascii_case("latest") || t.eq_ignore_ascii_case("pending") {
        return Ok(effective_tip_height(node, require_quorum_readiness));
    }
    if t.eq_ignore_ascii_case("finalized") || t.eq_ignore_ascii_case("safe") {
        // Never fall back to unfinalized `latest_height` when `finalized_height == 0` (`[RPC-06]`).
        return Ok(node.finalized_height());
    }
    if t.eq_ignore_ascii_case("earliest") {
        let h = effective_tip_height(node, require_quorum_readiness);
        return Ok(if h == 0 {
            0
        } else {
            node.history_synced_floor().max(1).min(h)
        });
    }
    if let Some(hex_s) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        return u64::from_str_radix(hex_s, 16)
            .map_err(|_| format!("invalid hex block height: {tag}"));
    }
    t.parse::<u64>()
        .map_err(|_| format!("invalid block height or tag: {tag}"))
}

fn resolve_block_tag_value(
    node: &FortNode,
    require_quorum_readiness: bool,
    v: &Value,
) -> Result<u64, String> {
    if let Some(n) = v.as_u64() {
        return Ok(n);
    }
    if let Some(s) = v.as_str() {
        return resolve_block_tag_str(node, require_quorum_readiness, s);
    }
    Err("expected integer block height or tag (\"latest\"|\"finalized\"|\"earliest\")".into())
}

/// Decodes a single `TxReceipt.events` byte record emitted via `solid:chain-state/slots::emit-event`.
/// Forlica encodes events as: `u16_le(name_len) || utf8(event_name) || u8(argc) || encoded_args...`.
fn decode_receipt_event(
    block_height: u64,
    block_hash: &str,
    timestamp_ms: u64,
    tx_hash: &str,
    tx_index: u32,
    log_index: u32,
    emitting_addr: Option<Address>,
    raw: &[u8],
) -> DecodedLog {
    let (child_emitter, payload) = fort_vm::slots::unwrap_event_emitter(raw);
    let effective_addr = child_emitter.or(emitting_addr);
    let mut event_name = None;
    let mut topic0 = None;
    let mut argc = None;
    let mut args_hex = None;

    if payload.len() >= 3 {
        let name_len = u16::from_le_bytes([payload[0], payload[1]]) as usize;
        if name_len >= 1 && name_len <= 128 && 3 + name_len <= payload.len() {
            if let Ok(name) = std::str::from_utf8(&payload[2..2 + name_len]) {
                if name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b':' || b == b'.')
                {
                    event_name = Some(name.to_string());
                    topic0 = Some(hex::encode(sha3_256(name.as_bytes())));
                    argc = Some(payload[2 + name_len]);
                    args_hex = Some(hex::encode(&payload[3 + name_len..]));
                }
            }
        }
    }

    DecodedLog {
        block_height,
        block_hash: block_hash.to_string(),
        timestamp_ms,
        tx_hash: tx_hash.to_string(),
        tx_index,
        log_index,
        address: effective_addr.map(|a| a.to_bech32m()),
        address_hex: effective_addr.map(|a| hex::encode(a.as_bytes())),
        event_name,
        topic0,
        argc,
        args_hex,
        data_hex: hex::encode(payload),
        removed: false,
    }
}

fn emitting_address_for_tx(block: &Block, tx_index: usize, receipt: &TxReceipt) -> Option<Address> {
    if let Some(tx) = block.txs.get(tx_index) {
        match &tx.kind {
            TxKind::Shielded(s) => s.target_contract.or(receipt.deployed_contract),
            TxKind::Public(p) => p.to.or(receipt.deployed_contract),
            TxKind::System(sys) => Some(sys.sender),
        }
    } else {
        receipt.deployed_contract
    }
}

fn collect_block_logs(block: &Block, filter: &LogFilter) -> Vec<DecodedLog> {
    let block_hash = hex::encode(block.header.block_hash());
    let mut out = Vec::new();
    let mut log_index = 0u32;
    for receipt in &block.receipts {
        if receipt.events.is_empty() {
            continue;
        }
        let tx_idx = receipt.tx_index as usize;
        let addr = emitting_address_for_tx(block, tx_idx, receipt);
        let tx_hash = hex::encode(receipt.tx_hash);
        for raw in &receipt.events {
            let effective_addr = fort_vm::slots::unwrap_event_emitter(raw).0.or(addr);
            let decoded = decode_receipt_event(
                block.header.height,
                &block_hash,
                block.header.timestamp_ms,
                &tx_hash,
                receipt.tx_index,
                log_index,
                addr,
                raw,
            );
            log_index = log_index.saturating_add(1);
            if filter.matches(effective_addr, &decoded) {
                out.push(decoded);
            }
        }
    }
    out
}

/// Collects both transaction receipt events AND Phase 0 `FIP-117` deferred execution events
/// persisted for `block.header.height` (`CONSENSUS-011`).
fn collect_block_and_deferred_logs(
    node: &FortNode,
    block: &Block,
    filter: &LogFilter,
) -> Vec<DecodedLog> {
    let mut out = collect_block_logs(block, filter);
    let deferred = node
        .provider()
        .get_deferred_receipts_for_height(block.header.height)
        .unwrap_or_default();
    if deferred.is_empty() {
        return out;
    }
    let block_hash = hex::encode(block.header.block_hash());
    let base_tx_idx = block.receipts.len() as u32;
    let mut log_index: u32 = block.receipts.iter().map(|r| r.events.len() as u32).sum();
    for (d_idx, dr) in deferred.iter().enumerate() {
        let defer_tx_hash = hex::encode(dr.defer_id);
        let tx_idx = base_tx_idx.saturating_add(d_idx as u32);
        for ev in &dr.events {
            let decoded = decode_receipt_event(
                block.header.height,
                &block_hash,
                block.header.timestamp_ms,
                &defer_tx_hash,
                tx_idx,
                log_index,
                Some(ev.contract),
                &ev.data,
            );
            log_index = log_index.saturating_add(1);
            if filter.matches(Some(ev.contract), &decoded) {
                out.push(decoded);
            }
        }
    }
    out
}

fn build_status_value(node: &FortNode) -> Result<Value, String> {
    let next_params = node.active_protocol_params(node.latest_height() + 1);
    let roots = node.state_roots().map_err(|e| e.to_string())?;
    let finalized_h = node.finalized_height();
    let height = node.latest_height();
    let floor = node.history_synced_floor();
    let index = node
        .certificate_index()
        .map_err(|_| "certificate index unavailable".to_string())?;
    let cert_count = index.count;
    let earliest_cert_h = index.first;
    let latest_cert_h = index.last;
    let certs_complete = finalized_h == 0
        || (earliest_cert_h == Some(1)
            && latest_cert_h == Some(cert_count)
            && cert_count >= finalized_h);
    let active_comm = node.active_committee();
    let (bft_round, bft_view_changes) = node
        .bft_stats()
        .map(|s| {
            let (_, r, vc, _, _, _, _) = s.snapshot();
            (r, vc)
        })
        .unwrap_or((0, 0));
    let selected_comm = node.selected_weighted_committee();
    let (quorum_w, total_w) = node.weighted_quorum_threshold();
    let next_h = height.saturating_add(1);
    let current_leader = if next_params.enable_weighted_bft_committee() && !selected_comm.frozen_fallback {
        crate::committee::weighted_deterministic_proposer(
            &selected_comm.seats,
            next_h,
            bft_round.min(u32::MAX as u64) as u32,
        )
    } else {
        crate::bft::deterministic_proposer(
            &active_comm,
            next_h,
            bft_round.min(u32::MAX as u64) as u32,
        )
    }
    .map(|a| a.to_bech32m());
    serde_json::to_value(StatusResponse {
        version: env!("CARGO_PKG_VERSION"),
        min_sdk_version: "0.9.1",
        shielded_digest_version: if next_params.enable_v17_hardening() {
            4
        } else if next_params.allow_fip115_mode_b {
            3
        } else {
            2
        },
        chain_id: node.chain_id(),
        genesis_hash: hex::encode(node.genesis_hash()),
        protocol_version: next_params.protocol_version,
        consensus_mode: if next_params.enable_bft_consensus() {
            "bft"
        } else {
            "poa"
        },
        quorum_threshold: node.quorum_threshold_for_height(next_h),
        active_validators: active_comm.len(),
        excluded_validators: node
            .excluded_validators()
            .iter()
            .map(|a| a.to_bech32m())
            .collect(),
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
        earliest_historical_state_height: node.earliest_historical_state_height().ok().flatten(),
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
        bft_round,
        bft_view_changes,
        current_leader,
        committee_max_seats: crate::committee::MAX_COMMITTEE_SEATS,
        committee_total_weight: total_w.min(u64::MAX as u128) as u64,
        committee_quorum_weight: quorum_w.min(u64::MAX as u128) as u64,
    })
    .map_err(|e| e.to_string())
}

fn is_rpc_byte_field(key: &str) -> bool {
    matches!(
        key,
        "block_hash"
            | "genesis_hash"
            | "manifest_hash"
            | "state_root"
            | "accounts_root"
            | "note_root"
            | "nullifier_root"
            | "custody_root"
            | "parent_hash"
            | "parent_qc_hash"
            | "txs_root"
            | "witness_root"
            | "receipts_root"
            | "supply_root"
            | "batch_seal_root"
            | "beacon_root"
            | "storage_root"
            | "archive_manifest_root"
            | "committee_root"
            | "evidence_root"
            | "pubkey"
            | "signature"
            | "checkpoint_sig"
            | "proposer_pubkey"
            | "proposer_sig"
            | "tx_hash"
            | "output"
            | "payload"
            | "anchor_root"
            | "caller_tag"
            | "deploy_salt"
            | "stark_proof"
            | "commitment"
            | "ephemeral_pk"
            | "ephemeral_tag"
            | "kem_ciphertext"
            | "ciphertext"
            | "mac"
            | "encrypted_memo"
            | "prover_payout"
            | "seal_bytes"
            | "statements_root"
            | "context_hash"
            | "verifier_id"
            | "sponsor_id"
            | "sponsor_pubkey"
            | "sponsor_signature"
            | "attached_value_commitment"
            | "blinding"
            | "stealth_pk_hash"
            | "code_hash"
            | "operator_id"
            | "provider_id"
            | "provider_pubkey"
            | "provider_sig"
            | "provider_signature"
            | "challenger_id"
            | "challenger_pubkey"
            | "challenger_sig"
            | "challenger_signature"
            | "sender_pubkey"
            | "sender_sig"
            | "justify_qc_hash"
            | "segment_id"
            | "segment_root"
            | "shard_root"
            | "seal_confirm_sig"
            | "challenge_id"
            | "digest"
            | "response_digest"
            | "chunk_hash"
            | "chunk_bytes"
            | "prev_beacon"
            | "beacon_value"
            | "latest_beacon"
            | "beacon"
            | "beacon_0"
            | "beacon_1"
            | "stage_seed"
            | "batch_id"
            | "profile"
            | "pc_id"
            | "claimed_pc_id"
            | "replaces_pc_id"
            | "ticket"
            | "replica_id"
            | "lineage_id"
            | "reg_anchor"
            | "assignment_id"
            | "comm_d"
            | "comm_c"
            | "comm_r"
            | "proof_bytes"
            | "porep_signature"
            | "response_bytes"
            | "receipt_bytes"
            | "reward_payment_address"
            | "secret"
            | "note_cm"
            | "val_cm"
            | "bucket_id"
            | "owner_id"
            | "beneficiary_id"
            | "data"
            | "key"
            | "memo"
            | "asset_id"
            | "spend_pk"
            | "viewing_ek"
            | "parent_col_digest"
            | "data_digest"
            | "col_leaf"
            | "replica_leaf"
    )
}

fn is_rpc_nested_byte_array_field(key: &str) -> bool {
    matches!(
        key,
        "nullifiers"
            | "output_commitments"
            | "events"
            | "shard_roots"
            | "roots"
            | "siblings"
            | "retained_epoch_note_roots"
            | "newly_faulted_sectors"
            | "newly_recovered_sectors"
            | "newly_terminated_sectors"
            | "proof_hashes"
    )
}

fn array_to_0x_hex(arr: &[Value]) -> Option<String> {
    let mut bytes = Vec::with_capacity(arr.len());
    for item in arr {
        let n = item.as_u64()?;
        if n > 255 {
            return None;
        }
        bytes.push(n as u8);
    }
    Some(format!("0x{}", hex::encode(bytes)))
}

/// Converts raw byte-array fields inside HTTP/JSON-RPC responses into canonical `0x`-prefixed
/// lowercase hex strings without altering P2P wire or storage binary/JSON representations.
fn hexify_rpc_bytes(v: Value) -> Value {
    match v {
        Value::Object(map) => {
            let out = map
                .into_iter()
                .map(|(k, val)| {
                    let next = if is_rpc_byte_field(&k) {
                        match val {
                            Value::Array(ref arr) => {
                                if let Some(h) = array_to_0x_hex(arr) {
                                    Value::String(h)
                                } else {
                                    hexify_rpc_bytes(val)
                                }
                            }
                            other => hexify_rpc_bytes(other),
                        }
                    } else if is_rpc_nested_byte_array_field(&k) {
                        match val {
                            Value::Array(items) => Value::Array(
                                items
                                    .into_iter()
                                    .map(|item| match item {
                                        Value::Array(ref arr) => {
                                            if let Some(h) = array_to_0x_hex(arr) {
                                                Value::String(h)
                                            } else if arr.len() == 2
                                                && arr[0].is_boolean()
                                                && arr[1].is_array()
                                            {
                                                if let Some(h) =
                                                    arr[1].as_array().and_then(|a| array_to_0x_hex(a))
                                                {
                                                    Value::Array(vec![
                                                        arr[0].clone(),
                                                        Value::String(h),
                                                    ])
                                                } else {
                                                    hexify_rpc_bytes(item)
                                                }
                                            } else {
                                                hexify_rpc_bytes(item)
                                            }
                                        }
                                        other => hexify_rpc_bytes(other),
                                    })
                                    .collect(),
                            ),
                            other => hexify_rpc_bytes(other),
                        }
                    } else {
                        hexify_rpc_bytes(val)
                    };
                    (k, next)
                })
                .collect();
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.into_iter().map(hexify_rpc_bytes).collect()),
        other => other,
    }
}

/// Hard-capped `std::io::Write` sink aborting serialization the instant output exceeds `limit` (`NETWORK-004`).
struct LimitedWriter {
    buf: Vec<u8>,
    limit: usize,
}

impl LimitedWriter {
    fn new(limit: usize) -> Self {
        Self {
            buf: Vec::with_capacity(limit.min(64 * 1024)),
            limit,
        }
    }

    fn write_raw(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        if self.buf.len().saturating_add(bytes.len()) > self.limit {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "RPC response exceeded MAX_RPC_RESPONSE_BYTES",
            ));
        }
        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    fn into_vec(self) -> Vec<u8> {
        self.buf
    }
}

impl std::io::Write for LimitedWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.write_raw(data)?;
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HexFieldMode {
    Normal,
    DirectBytes,
    NestedByteArray,
    NestedElem,
}

#[derive(Debug)]
struct StreamSerErr(String);

impl std::fmt::Display for StreamSerErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for StreamSerErr {}

impl serde::ser::Error for StreamSerErr {
    fn custom<T: std::fmt::Display>(msg: T) -> Self {
        Self(msg.to_string())
    }
}

impl From<std::io::Error> for StreamSerErr {
    fn from(e: std::io::Error) -> Self {
        Self(e.to_string())
    }
}

fn write_hex_byte(w: &mut LimitedWriter, b: u8) -> Result<(), StreamSerErr> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let pair = [HEX[(b >> 4) as usize], HEX[(b & 0x0f) as usize]];
    w.write_raw(&pair)?;
    Ok(())
}

/// Direct streaming `serde::Serializer` writing canonical JSON with `0x`-hex byte fields straight
/// into `LimitedWriter` with ZERO intermediate `serde_json::Value` DOM allocation (`NETWORK-004`).
struct StreamingHexJsonSerializer<'a> {
    w: &'a mut LimitedWriter,
    mode: HexFieldMode,
}

impl<'a> StreamingHexJsonSerializer<'a> {
    fn new(w: &'a mut LimitedWriter, mode: HexFieldMode) -> Self {
        Self { w, mode }
    }

    fn write_json_str(&mut self, s: &str) -> Result<(), StreamSerErr> {
        serde_json::to_writer(&mut *self.w, s).map_err(|e| StreamSerErr(e.to_string()))
    }
}

struct StreamingHexSeq<'a> {
    w: &'a mut LimitedWriter,
    mode: HexFieldMode,
    /// `None` = no elements seen yet, `Some(true)` = streaming `"0x..."` hex bytes,
    /// `Some(false)` = streaming regular JSON array `[...]`.
    as_hex_bytes: Option<bool>,
    count: usize,
    tuple_bool_first: bool,
}

impl<'a> StreamingHexSeq<'a> {
    fn new(w: &'a mut LimitedWriter, mode: HexFieldMode) -> Self {
        Self {
            w,
            mode,
            as_hex_bytes: None,
            count: 0,
            tuple_bool_first: false,
        }
    }

    fn push_elem<T: ?Sized + serde::Serialize>(&mut self, value: &T) -> Result<(), StreamSerErr> {
        let can_be_bytes = matches!(self.mode, HexFieldMode::DirectBytes | HexFieldMode::NestedElem);
        if can_be_bytes {
            // Probe whether this element is a bare `u8` without allocating!
            let mut probe = U8Probe(None);
            if value.serialize(&mut probe).is_ok() {
                if let Some(byte) = probe.0 {
                    if self.as_hex_bytes.is_none() {
                        self.w.write_raw(b"\"0x")?;
                        self.as_hex_bytes = Some(true);
                    }
                    if self.as_hex_bytes == Some(true) {
                        write_hex_byte(self.w, byte)?;
                        self.count += 1;
                        return Ok(());
                    }
                }
            }
        }
        if self.as_hex_bytes.is_none() {
            self.w.write_raw(b"[")?;
            self.as_hex_bytes = Some(false);
        }
        if self.count > 0 {
            self.w.write_raw(b",")?;
        }
        let elem_mode = match self.mode {
            HexFieldMode::NestedByteArray => HexFieldMode::NestedElem,
            HexFieldMode::NestedElem if self.count == 0 => {
                let mut bprobe = BoolProbe(None);
                if value.serialize(&mut bprobe).is_ok() && bprobe.0.is_some() {
                    self.tuple_bool_first = true;
                }
                HexFieldMode::Normal
            }
            HexFieldMode::NestedElem if self.count == 1 && self.tuple_bool_first => {
                HexFieldMode::DirectBytes
            }
            _ => HexFieldMode::Normal,
        };
        value.serialize(StreamingHexJsonSerializer::new(self.w, elem_mode))?;
        self.count += 1;
        Ok(())
    }

    fn finish(self) -> Result<(), StreamSerErr> {
        match self.as_hex_bytes {
            Some(true) => {
                self.w.write_raw(b"\"")?;
            }
            Some(false) => {
                self.w.write_raw(b"]")?;
            }
            None => {
                if matches!(self.mode, HexFieldMode::DirectBytes | HexFieldMode::NestedElem) {
                    self.w.write_raw(b"\"0x\"")?;
                } else {
                    self.w.write_raw(b"[]")?;
                }
            }
        }
        Ok(())
    }
}

struct U8Probe(Option<u8>);
impl<'a> serde::Serializer for &'a mut U8Probe {
    type Ok = ();
    type Error = StreamSerErr;
    type SerializeSeq = serde::ser::Impossible<(), StreamSerErr>;
    type SerializeTuple = serde::ser::Impossible<(), StreamSerErr>;
    type SerializeTupleStruct = serde::ser::Impossible<(), StreamSerErr>;
    type SerializeTupleVariant = serde::ser::Impossible<(), StreamSerErr>;
    type SerializeMap = serde::ser::Impossible<(), StreamSerErr>;
    type SerializeStruct = serde::ser::Impossible<(), StreamSerErr>;
    type SerializeStructVariant = serde::ser::Impossible<(), StreamSerErr>;
    fn serialize_u8(self, v: u8) -> Result<(), StreamSerErr> {
        self.0 = Some(v);
        Ok(())
    }
    fn serialize_bool(self, _: bool) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_i8(self, _: i8) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_i16(self, _: i16) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_i32(self, _: i32) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_i64(self, _: i64) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_i128(self, _: i128) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_u16(self, _: u16) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_u32(self, _: u32) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_u64(self, _: u64) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_u128(self, _: u128) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_f32(self, _: f32) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_f64(self, _: f64) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_char(self, _: char) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_str(self, _: &str) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_bytes(self, _: &[u8]) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_none(self) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_some<T: ?Sized + serde::Serialize>(self, _: &T) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_unit(self) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_unit_struct(self, _: &'static str) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_unit_variant(self, _: &'static str, _: u32, _: &'static str) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_newtype_struct<T: ?Sized + serde::Serialize>(self, _: &'static str, _: &T) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_newtype_variant<T: ?Sized + serde::Serialize>(self, _: &'static str, _: u32, _: &'static str, _: &T) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_seq(self, _: Option<usize>) -> Result<Self::SerializeSeq, StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_tuple(self, _: usize) -> Result<Self::SerializeTuple, StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_tuple_struct(self, _: &'static str, _: usize) -> Result<Self::SerializeTupleStruct, StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_tuple_variant(self, _: &'static str, _: u32, _: &'static str, _: usize) -> Result<Self::SerializeTupleVariant, StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_map(self, _: Option<usize>) -> Result<Self::SerializeMap, StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_struct(self, _: &'static str, _: usize) -> Result<Self::SerializeStruct, StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_struct_variant(self, _: &'static str, _: u32, _: &'static str, _: usize) -> Result<Self::SerializeStructVariant, StreamSerErr> { Err(StreamSerErr(String::new())) }
}

struct BoolProbe(Option<bool>);
impl<'a> serde::Serializer for &'a mut BoolProbe {
    type Ok = ();
    type Error = StreamSerErr;
    type SerializeSeq = serde::ser::Impossible<(), StreamSerErr>;
    type SerializeTuple = serde::ser::Impossible<(), StreamSerErr>;
    type SerializeTupleStruct = serde::ser::Impossible<(), StreamSerErr>;
    type SerializeTupleVariant = serde::ser::Impossible<(), StreamSerErr>;
    type SerializeMap = serde::ser::Impossible<(), StreamSerErr>;
    type SerializeStruct = serde::ser::Impossible<(), StreamSerErr>;
    type SerializeStructVariant = serde::ser::Impossible<(), StreamSerErr>;
    fn serialize_bool(self, v: bool) -> Result<(), StreamSerErr> {
        self.0 = Some(v);
        Ok(())
    }
    fn serialize_u8(self, _: u8) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_i8(self, _: i8) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_i16(self, _: i16) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_i32(self, _: i32) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_i64(self, _: i64) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_i128(self, _: i128) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_u16(self, _: u16) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_u32(self, _: u32) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_u64(self, _: u64) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_u128(self, _: u128) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_f32(self, _: f32) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_f64(self, _: f64) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_char(self, _: char) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_str(self, _: &str) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_bytes(self, _: &[u8]) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_none(self) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_some<T: ?Sized + serde::Serialize>(self, _: &T) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_unit(self) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_unit_struct(self, _: &'static str) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_unit_variant(self, _: &'static str, _: u32, _: &'static str) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_newtype_struct<T: ?Sized + serde::Serialize>(self, _: &'static str, _: &T) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_newtype_variant<T: ?Sized + serde::Serialize>(self, _: &'static str, _: u32, _: &'static str, _: &T) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_seq(self, _: Option<usize>) -> Result<Self::SerializeSeq, StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_tuple(self, _: usize) -> Result<Self::SerializeTuple, StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_tuple_struct(self, _: &'static str, _: usize) -> Result<Self::SerializeTupleStruct, StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_tuple_variant(self, _: &'static str, _: u32, _: &'static str, _: usize) -> Result<Self::SerializeTupleVariant, StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_map(self, _: Option<usize>) -> Result<Self::SerializeMap, StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_struct(self, _: &'static str, _: usize) -> Result<Self::SerializeStruct, StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_struct_variant(self, _: &'static str, _: u32, _: &'static str, _: usize) -> Result<Self::SerializeStructVariant, StreamSerErr> { Err(StreamSerErr(String::new())) }
}

struct StrKeyExtractor(Option<String>);
impl<'a> serde::Serializer for &'a mut StrKeyExtractor {
    type Ok = ();
    type Error = StreamSerErr;
    type SerializeSeq = serde::ser::Impossible<(), StreamSerErr>;
    type SerializeTuple = serde::ser::Impossible<(), StreamSerErr>;
    type SerializeTupleStruct = serde::ser::Impossible<(), StreamSerErr>;
    type SerializeTupleVariant = serde::ser::Impossible<(), StreamSerErr>;
    type SerializeMap = serde::ser::Impossible<(), StreamSerErr>;
    type SerializeStruct = serde::ser::Impossible<(), StreamSerErr>;
    type SerializeStructVariant = serde::ser::Impossible<(), StreamSerErr>;
    fn serialize_str(self, v: &str) -> Result<(), StreamSerErr> {
        self.0 = Some(v.to_string());
        Ok(())
    }
    fn serialize_bool(self, _: bool) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_i8(self, _: i8) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_i16(self, _: i16) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_i32(self, _: i32) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_i64(self, _: i64) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_i128(self, _: i128) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_u8(self, _: u8) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_u16(self, _: u16) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_u32(self, _: u32) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_u64(self, _: u64) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_u128(self, _: u128) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_f32(self, _: f32) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_f64(self, _: f64) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_char(self, _: char) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_bytes(self, _: &[u8]) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_none(self) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_some<T: ?Sized + serde::Serialize>(self, _: &T) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_unit(self) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_unit_struct(self, _: &'static str) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_unit_variant(self, _: &'static str, _: u32, _: &'static str) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_newtype_struct<T: ?Sized + serde::Serialize>(self, _: &'static str, _: &T) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_newtype_variant<T: ?Sized + serde::Serialize>(self, _: &'static str, _: u32, _: &'static str, _: &T) -> Result<(), StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_seq(self, _: Option<usize>) -> Result<Self::SerializeSeq, StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_tuple(self, _: usize) -> Result<Self::SerializeTuple, StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_tuple_struct(self, _: &'static str, _: usize) -> Result<Self::SerializeTupleStruct, StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_tuple_variant(self, _: &'static str, _: u32, _: &'static str, _: usize) -> Result<Self::SerializeTupleVariant, StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_map(self, _: Option<usize>) -> Result<Self::SerializeMap, StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_struct(self, _: &'static str, _: usize) -> Result<Self::SerializeStruct, StreamSerErr> { Err(StreamSerErr(String::new())) }
    fn serialize_struct_variant(self, _: &'static str, _: u32, _: &'static str, _: usize) -> Result<Self::SerializeStructVariant, StreamSerErr> { Err(StreamSerErr(String::new())) }
}

impl<'a> serde::ser::SerializeSeq for StreamingHexSeq<'a> {
    type Ok = ();
    type Error = StreamSerErr;
    fn serialize_element<T: ?Sized + serde::Serialize>(&mut self, value: &T) -> Result<(), StreamSerErr> {
        self.push_elem(value)
    }
    fn end(self) -> Result<(), StreamSerErr> {
        self.finish()
    }
}

impl<'a> serde::ser::SerializeTuple for StreamingHexSeq<'a> {
    type Ok = ();
    type Error = StreamSerErr;
    fn serialize_element<T: ?Sized + serde::Serialize>(&mut self, value: &T) -> Result<(), StreamSerErr> {
        self.push_elem(value)
    }
    fn end(self) -> Result<(), StreamSerErr> {
        self.finish()
    }
}

impl<'a> serde::ser::SerializeTupleStruct for StreamingHexSeq<'a> {
    type Ok = ();
    type Error = StreamSerErr;
    fn serialize_field<T: ?Sized + serde::Serialize>(&mut self, value: &T) -> Result<(), StreamSerErr> {
        self.push_elem(value)
    }
    fn end(self) -> Result<(), StreamSerErr> {
        self.finish()
    }
}

struct StreamingHexTupleVariant<'a> {
    w: &'a mut LimitedWriter,
    count: usize,
}

impl<'a> serde::ser::SerializeTupleVariant for StreamingHexTupleVariant<'a> {
    type Ok = ();
    type Error = StreamSerErr;
    fn serialize_field<T: ?Sized + serde::Serialize>(&mut self, value: &T) -> Result<(), StreamSerErr> {
        if self.count > 0 {
            self.w.write_raw(b",")?;
        }
        value.serialize(StreamingHexJsonSerializer::new(self.w, HexFieldMode::Normal))?;
        self.count += 1;
        Ok(())
    }
    fn end(self) -> Result<(), StreamSerErr> {
        self.w.write_raw(b"]}")?;
        Ok(())
    }
}

struct StreamingHexMap<'a> {
    w: &'a mut LimitedWriter,
    count: usize,
    next_mode: HexFieldMode,
    closing_brace_twice: bool,
}

impl<'a> StreamingHexMap<'a> {
    fn mode_for_key(key: &str) -> HexFieldMode {
        if is_rpc_byte_field(key) {
            HexFieldMode::DirectBytes
        } else if is_rpc_nested_byte_array_field(key) {
            HexFieldMode::NestedByteArray
        } else {
            HexFieldMode::Normal
        }
    }
}

impl<'a> serde::ser::SerializeMap for StreamingHexMap<'a> {
    type Ok = ();
    type Error = StreamSerErr;
    fn serialize_key<T: ?Sized + serde::Serialize>(&mut self, key: &T) -> Result<(), StreamSerErr> {
        if self.count > 0 {
            self.w.write_raw(b",")?;
        }
        let mut ke = StrKeyExtractor(None);
        self.next_mode = if key.serialize(&mut ke).is_ok() {
            ke.0.as_deref().map(Self::mode_for_key).unwrap_or(HexFieldMode::Normal)
        } else {
            HexFieldMode::Normal
        };
        key.serialize(StreamingHexJsonSerializer::new(self.w, HexFieldMode::Normal))?;
        self.w.write_raw(b":")?;
        self.count += 1;
        Ok(())
    }
    fn serialize_value<T: ?Sized + serde::Serialize>(&mut self, value: &T) -> Result<(), StreamSerErr> {
        value.serialize(StreamingHexJsonSerializer::new(self.w, self.next_mode))
    }
    fn end(self) -> Result<(), StreamSerErr> {
        self.w.write_raw(b"}")?;
        Ok(())
    }
}

impl<'a> serde::ser::SerializeStruct for StreamingHexMap<'a> {
    type Ok = ();
    type Error = StreamSerErr;
    fn serialize_field<T: ?Sized + serde::Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), StreamSerErr> {
        if self.count > 0 {
            self.w.write_raw(b",")?;
        }
        serde_json::to_writer(&mut *self.w, key).map_err(|e| StreamSerErr(e.to_string()))?;
        self.w.write_raw(b":")?;
        value.serialize(StreamingHexJsonSerializer::new(self.w, Self::mode_for_key(key)))?;
        self.count += 1;
        Ok(())
    }
    fn end(self) -> Result<(), StreamSerErr> {
        if self.closing_brace_twice {
            self.w.write_raw(b"}}")?;
        } else {
            self.w.write_raw(b"}")?;
        }
        Ok(())
    }
}

impl<'a> serde::ser::SerializeStructVariant for StreamingHexMap<'a> {
    type Ok = ();
    type Error = StreamSerErr;
    fn serialize_field<T: ?Sized + serde::Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), StreamSerErr> {
        serde::ser::SerializeStruct::serialize_field(self, key, value)
    }
    fn end(self) -> Result<(), StreamSerErr> {
        serde::ser::SerializeStruct::end(self)
    }
}

impl<'a> serde::Serializer for StreamingHexJsonSerializer<'a> {
    type Ok = ();
    type Error = StreamSerErr;
    type SerializeSeq = StreamingHexSeq<'a>;
    type SerializeTuple = StreamingHexSeq<'a>;
    type SerializeTupleStruct = StreamingHexSeq<'a>;
    type SerializeTupleVariant = StreamingHexTupleVariant<'a>;
    type SerializeMap = StreamingHexMap<'a>;
    type SerializeStruct = StreamingHexMap<'a>;
    type SerializeStructVariant = StreamingHexMap<'a>;

    fn serialize_bool(self, v: bool) -> Result<(), StreamSerErr> {
        self.w.write_raw(if v { b"true" } else { b"false" })?;
        Ok(())
    }
    fn serialize_i8(self, v: i8) -> Result<(), StreamSerErr> {
        self.w.write_raw(v.to_string().as_bytes())?;
        Ok(())
    }
    fn serialize_i16(self, v: i16) -> Result<(), StreamSerErr> {
        self.w.write_raw(v.to_string().as_bytes())?;
        Ok(())
    }
    fn serialize_i32(self, v: i32) -> Result<(), StreamSerErr> {
        self.w.write_raw(v.to_string().as_bytes())?;
        Ok(())
    }
    fn serialize_i64(self, v: i64) -> Result<(), StreamSerErr> {
        self.w.write_raw(v.to_string().as_bytes())?;
        Ok(())
    }
    fn serialize_i128(self, v: i128) -> Result<(), StreamSerErr> {
        self.w.write_raw(v.to_string().as_bytes())?;
        Ok(())
    }
    fn serialize_u8(self, v: u8) -> Result<(), StreamSerErr> {
        self.w.write_raw(v.to_string().as_bytes())?;
        Ok(())
    }
    fn serialize_u16(self, v: u16) -> Result<(), StreamSerErr> {
        self.w.write_raw(v.to_string().as_bytes())?;
        Ok(())
    }
    fn serialize_u32(self, v: u32) -> Result<(), StreamSerErr> {
        self.w.write_raw(v.to_string().as_bytes())?;
        Ok(())
    }
    fn serialize_u64(self, v: u64) -> Result<(), StreamSerErr> {
        self.w.write_raw(v.to_string().as_bytes())?;
        Ok(())
    }
    fn serialize_u128(self, v: u128) -> Result<(), StreamSerErr> {
        self.w.write_raw(v.to_string().as_bytes())?;
        Ok(())
    }
    fn serialize_f32(self, v: f32) -> Result<(), StreamSerErr> {
        serde_json::to_writer(&mut *self.w, &v).map_err(|e| StreamSerErr(e.to_string()))
    }
    fn serialize_f64(self, v: f64) -> Result<(), StreamSerErr> {
        serde_json::to_writer(&mut *self.w, &v).map_err(|e| StreamSerErr(e.to_string()))
    }
    fn serialize_char(mut self, v: char) -> Result<(), StreamSerErr> {
        let mut buf = [0u8; 4];
        self.write_json_str(v.encode_utf8(&mut buf))
    }
    fn serialize_str(mut self, v: &str) -> Result<(), StreamSerErr> {
        self.write_json_str(v)
    }
    fn serialize_bytes(self, v: &[u8]) -> Result<(), StreamSerErr> {
        if matches!(self.mode, HexFieldMode::DirectBytes | HexFieldMode::NestedElem) {
            self.w.write_raw(b"\"0x")?;
            for &b in v {
                write_hex_byte(self.w, b)?;
            }
            self.w.write_raw(b"\"")?;
            Ok(())
        } else {
            self.w.write_raw(b"[")?;
            for (i, &b) in v.iter().enumerate() {
                if i > 0 {
                    self.w.write_raw(b",")?;
                }
                self.w.write_raw(b.to_string().as_bytes())?;
            }
            self.w.write_raw(b"]")?;
            Ok(())
        }
    }
    fn serialize_none(self) -> Result<(), StreamSerErr> {
        self.w.write_raw(b"null")?;
        Ok(())
    }
    fn serialize_some<T: ?Sized + serde::Serialize>(self, value: &T) -> Result<(), StreamSerErr> {
        value.serialize(self)
    }
    fn serialize_unit(self) -> Result<(), StreamSerErr> {
        self.w.write_raw(b"null")?;
        Ok(())
    }
    fn serialize_unit_struct(self, _: &'static str) -> Result<(), StreamSerErr> {
        self.w.write_raw(b"null")?;
        Ok(())
    }
    fn serialize_unit_variant(
        mut self,
        _: &'static str,
        _: u32,
        variant: &'static str,
    ) -> Result<(), StreamSerErr> {
        self.write_json_str(variant)
    }
    fn serialize_newtype_struct<T: ?Sized + serde::Serialize>(
        self,
        _: &'static str,
        value: &T,
    ) -> Result<(), StreamSerErr> {
        value.serialize(self)
    }
    fn serialize_newtype_variant<T: ?Sized + serde::Serialize>(
        mut self,
        _: &'static str,
        _: u32,
        variant: &'static str,
        value: &T,
    ) -> Result<(), StreamSerErr> {
        self.w.write_raw(b"{")?;
        self.write_json_str(variant)?;
        self.w.write_raw(b":")?;
        value.serialize(StreamingHexJsonSerializer::new(self.w, HexFieldMode::Normal))?;
        self.w.write_raw(b"}")?;
        Ok(())
    }
    fn serialize_seq(self, _: Option<usize>) -> Result<Self::SerializeSeq, StreamSerErr> {
        Ok(StreamingHexSeq::new(self.w, self.mode))
    }
    fn serialize_tuple(self, _: usize) -> Result<Self::SerializeTuple, StreamSerErr> {
        Ok(StreamingHexSeq::new(self.w, self.mode))
    }
    fn serialize_tuple_struct(
        self,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeTupleStruct, StreamSerErr> {
        Ok(StreamingHexSeq::new(self.w, self.mode))
    }
    fn serialize_tuple_variant(
        mut self,
        _: &'static str,
        _: u32,
        variant: &'static str,
        _: usize,
    ) -> Result<Self::SerializeTupleVariant, StreamSerErr> {
        self.w.write_raw(b"{")?;
        self.write_json_str(variant)?;
        self.w.write_raw(b":[")?;
        Ok(StreamingHexTupleVariant {
            w: self.w,
            count: 0,
        })
    }
    fn serialize_map(self, _: Option<usize>) -> Result<Self::SerializeMap, StreamSerErr> {
        self.w.write_raw(b"{")?;
        Ok(StreamingHexMap {
            w: self.w,
            count: 0,
            next_mode: HexFieldMode::Normal,
            closing_brace_twice: false,
        })
    }
    fn serialize_struct(
        self,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeStruct, StreamSerErr> {
        self.w.write_raw(b"{")?;
        Ok(StreamingHexMap {
            w: self.w,
            count: 0,
            next_mode: HexFieldMode::Normal,
            closing_brace_twice: false,
        })
    }
    fn serialize_struct_variant(
        mut self,
        _: &'static str,
        _: u32,
        variant: &'static str,
        _: usize,
    ) -> Result<Self::SerializeStructVariant, StreamSerErr> {
        self.w.write_raw(b"{")?;
        self.write_json_str(variant)?;
        self.w.write_raw(b":{")?;
        Ok(StreamingHexMap {
            w: self.w,
            count: 0,
            next_mode: HexFieldMode::Normal,
            closing_brace_twice: true,
        })
    }
}

/// Streams a `Block` directly into `LimitedWriter` one tx/witness/receipt at a time via
/// `StreamingHexJsonSerializer` with ZERO intermediate `serde_json::Value` DOM blowup (`NETWORK-004`).
fn write_block_json_capped(
    w: &mut LimitedWriter,
    blk: &Block,
    include_witnesses: bool,
    enrich_finalized_height: Option<u64>,
) -> std::io::Result<()> {
    fn write_hexified_item<T: serde::Serialize>(
        w: &mut LimitedWriter,
        item: &T,
    ) -> std::io::Result<()> {
        item.serialize(StreamingHexJsonSerializer::new(w, HexFieldMode::Normal))
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::WriteZero, e.0))
    }

    w.write_raw(b"{\"header\":")?;
    write_hexified_item(w, &blk.header)?;

    w.write_raw(b",\"txs\":[")?;
    for (i, tx) in blk.txs.iter().enumerate() {
        if i > 0 {
            w.write_raw(b",")?;
        }
        write_hexified_item(w, tx)?;
    }

    w.write_raw(b"],\"witnesses\":[")?;
    if include_witnesses {
        for (i, wit) in blk.witnesses.iter().enumerate() {
            if i > 0 {
                w.write_raw(b",")?;
            }
            write_hexified_item(w, wit)?;
        }
    }

    w.write_raw(b"],\"receipts\":[")?;
    for (i, rcpt) in blk.receipts.iter().enumerate() {
        if i > 0 {
            w.write_raw(b",")?;
        }
        write_hexified_item(w, rcpt)?;
    }
    w.write_raw(b"]")?;

    if let Some(ref tip) = blk.proposer_tip_note {
        w.write_raw(b",\"proposer_tip_note\":")?;
        write_hexified_item(w, tip)?;
    }
    if let Some(ref seal) = blk.batch_seal {
        w.write_raw(b",\"batch_seal\":")?;
        write_hexified_item(w, seal)?;
    }
    if !blk.batch_seals.is_empty() {
        w.write_raw(b",\"batch_seals\":[")?;
        for (i, seal) in blk.batch_seals.iter().enumerate() {
            if i > 0 {
                w.write_raw(b",")?;
            }
            write_hexified_item(w, seal)?;
        }
        w.write_raw(b"]")?;
    }
    if let Some(ref qc) = blk.bft_qc {
        w.write_raw(b",\"bft_qc\":")?;
        write_hexified_item(w, qc)?;
    }
    if !blk.equivocation_evidence.is_empty() {
        w.write_raw(b",\"equivocation_evidence\":[")?;
        for (i, ev) in blk.equivocation_evidence.iter().enumerate() {
            if i > 0 {
                w.write_raw(b",")?;
            }
            write_hexified_item(w, ev)?;
        }
        w.write_raw(b"]")?;
    }
    if let Some(finalized_height) = enrich_finalized_height {
        let block_hash = hex::encode(blk.header.block_hash());
        let finalized = blk.header.height <= finalized_height;
        w.write_raw(b",\"block_hash\":\"")?;
        w.write_raw(block_hash.as_bytes())?;
        w.write_raw(b"\",\"tx_count\":")?;
        w.write_raw(blk.txs.len().to_string().as_bytes())?;
        w.write_raw(b",\"finalized\":")?;
        w.write_raw(if finalized { b"true" } else { b"false" })?;
        w.write_raw(b",\"tx_hashes\":[")?;
        for (i, r) in blk.receipts.iter().enumerate() {
            if i > 0 {
                w.write_raw(b",")?;
            }
            w.write_raw(b"\"")?;
            w.write_raw(hex::encode(r.tx_hash).as_bytes())?;
            w.write_raw(b"\"")?;
        }
        w.write_raw(b"]")?;
    }
    w.write_raw(b"}")
}

fn serialize_block_capped_bytes(
    blk: &Block,
    include_witnesses: bool,
    enrich_finalized_height: Option<u64>,
) -> std::result::Result<Vec<u8>, ()> {
    let mut w = LimitedWriter::new(MAX_RPC_RESPONSE_BYTES);
    write_block_json_capped(&mut w, blk, include_witnesses, enrich_finalized_height)
        .map_err(|_| ())?;
    Ok(w.into_vec())
}

/// Rejects unknown/unsupported query parameters for ANY REST route with HTTP 400 (`Grok STORAGE-002`).
fn validate_allowed_query_params(
    endpoint: &str,
    query: &str,
    allowed: &[&str],
) -> Option<Response<Full<Bytes>>> {
    if query.is_empty() {
        return None;
    }
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let key = pair.split_once('=').map(|(k, _)| k).unwrap_or(pair);
        if allowed.contains(&key) {
            continue;
        }
        let msg = if allowed.is_empty()
            && (key == "height" || key == "block" || key == "block_height" || key == "block_number")
        {
            format!(
                "historical `{key}` queries are not supported on {endpoint}; omit ?{key} to query current tip"
            )
        } else {
            format!("unsupported query parameter `{key}` on {endpoint}")
        };
        return Some(json_response(
            StatusCode::BAD_REQUEST,
            json!({ "error": msg }),
        ));
    }
    None
}

/// Returns the exact allowlist of query parameters permitted for `(method, path)` (`Grok STORAGE-002`).
fn allowed_query_params_for_route(method: &Method, path: &str) -> Option<&'static [&'static str]> {
    if *method == Method::POST {
        if path == "/call" {
            return Some(&["height", "block", "block_number"]);
        }
        return Some(&[]);
    }
    if *method != Method::GET {
        return None;
    }
    if path == "/deferred" {
        Some(&["contract", "limit"])
    } else if path == "/finality/list" {
        Some(&["after", "after_height", "limit"])
    } else if path == "/blocks" {
        Some(&["from", "to", "limit", "witnesses", "fields"])
    } else if path == "/storage/sectors"
        || path == "/archive/segments"
        || path == "/prover/status"
    {
        Some(&["offset", "limit"])
    } else if path.starts_with("/block/hash/") || path.starts_with("/tx/") {
        Some(&["witnesses"])
    } else if path.starts_with("/block/") && path.ends_with("/receipts") {
        Some(&[])
    } else if path.starts_with("/block/") {
        Some(&["witnesses", "header_only"])
    } else if path == "/logs" {
        Some(&[
            "from_block",
            "fromBlock",
            "to_block",
            "toBlock",
            "block_hash",
            "blockHash",
            "address",
            "event",
            "event_name",
            "topic0",
            "limit",
        ])
    } else if path.starts_with("/account/")
        || path.starts_with("/code/")
        || path.starts_with("/custody/")
        || (path.starts_with("/storage/")
            && path != "/storage/status"
            && path != "/storage/sectors")
    {
        Some(&["height", "block", "block_number"])
    } else if path.starts_with("/notes/epoch/") {
        Some(&["from", "limit"])
    } else if path == "/notes" {
        Some(&["from", "cursor", "limit", "compact", "envelope"])
    } else if path == "/ws" {
        Some(&["api_key", "mode"])
    } else {
        Some(&[])
    }
}

/// Rejects unsupported query parameters (such as `?height=...`) on tip-only endpoints with HTTP 400 (`Grok STORAGE-002`).
fn reject_unsupported_tip_query(endpoint: &str, query: &str) -> Option<Response<Full<Bytes>>> {
    validate_allowed_query_params(endpoint, query, &[])
}

fn finality_cert_to_rpc_json(cert: crate::FinalityCertificate) -> Value {
    hexify_rpc_bytes(serde_json::to_value(cert).unwrap_or(Value::Null))
}

fn enrich_block_value(mut blk: Block, include_witnesses: bool, finalized_height: u64) -> Value {
    let block_hash = hex::encode(blk.header.block_hash());
    let tx_count = blk.txs.len();
    let finalized = blk.header.height <= finalized_height;
    let tx_hashes: Vec<String> = blk
        .receipts
        .iter()
        .map(|r| hex::encode(r.tx_hash))
        .collect();
    if !include_witnesses {
        blk.witnesses.clear();
    }
    let mut v = hexify_rpc_bytes(serde_json::to_value(blk).unwrap_or_else(|_| json!({})));
    if let Some(obj) = v.as_object_mut() {
        obj.insert("block_hash".to_string(), json!(block_hash));
        obj.insert("tx_count".to_string(), json!(tx_count));
        obj.insert("finalized".to_string(), json!(finalized));
        obj.insert("tx_hashes".to_string(), json!(tx_hashes));
    }
    v
}

fn build_tx_lookup_value(
    node: &FortNode,
    block: &Block,
    tx_index: usize,
    receipt: &TxReceipt,
    include_witness: bool,
) -> Value {
    let block_hash = hex::encode(block.header.block_hash());
    let finalized = block.header.height <= node.finalized_height();
    let status = if !receipt.success {
        "failed"
    } else if finalized {
        "finalized"
    } else {
        "included"
    };
    let witness_val = if include_witness {
        block
            .witnesses
            .get(tx_index)
            .and_then(|w| serde_json::to_value(w).ok())
    } else {
        None
    };
    let emitting_addr = emitting_address_for_tx(block, tx_index, receipt);
    // Compute block-wide `log_index` consistent with `collect_block_logs` (`[RPC-08]`).
    let log_offset: u32 = block
        .receipts
        .iter()
        .take(tx_index)
        .map(|r| r.events.len() as u32)
        .sum();
    let logs: Vec<DecodedLog> = receipt
        .events
        .iter()
        .enumerate()
        .map(|(idx, raw)| {
            decode_receipt_event(
                block.header.height,
                &block_hash,
                block.header.timestamp_ms,
                &hex::encode(receipt.tx_hash),
                receipt.tx_index,
                log_offset.saturating_add(idx as u32),
                emitting_addr,
                raw,
            )
        })
        .collect();
    json!({
        "tx_hash": hex::encode(receipt.tx_hash),
        "block_height": block.header.height,
        "block_hash": block_hash,
        "timestamp_ms": block.header.timestamp_ms,
        "tx_index": receipt.tx_index,
        "status": status,
        "finalized": finalized,
        "body": block.txs.get(tx_index),
        "witness": witness_val,
        "receipt": receipt,
        "decoded_logs": logs,
    })
}

/// Parses an EVM/Fortitude block tag (`"latest"`, `"finalized"`, `"safe"`, `"earliest"`, integer,
/// decimal string, or `"0x..."` hex string) into an optional historical block height.
fn parse_optional_block_height(v: Option<&Value>, latest: u64) -> Result<Option<u64>, String> {
    let Some(val) = v else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    if let Some(n) = val.as_u64() {
        if n > latest {
            return Err(format!("requested block height {n} exceeds latest finalized height {latest}"));
        }
        return Ok(Some(n));
    }
    if let Some(s) = val.as_str() {
        let t = s.trim();
        if t.is_empty()
            || t.eq_ignore_ascii_case("latest")
            || t.eq_ignore_ascii_case("finalized")
            || t.eq_ignore_ascii_case("safe")
            || t.eq_ignore_ascii_case("pending")
        {
            return Ok(None);
        }
        if t.eq_ignore_ascii_case("earliest") {
            return Ok(Some(0));
        }
        let parsed = if let Some(hex_s) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
            u64::from_str_radix(hex_s, 16)
                .map_err(|_| format!("invalid hex block height '{t}'"))?
        } else {
            t.parse::<u64>()
                .map_err(|_| format!("invalid block height '{t}'"))?
        };
        if parsed > latest {
            return Err(format!(
                "requested block height {parsed} exceeds latest finalized height {latest}"
            ));
        }
        return Ok(Some(parsed));
    }
    Err("invalid block height parameter".to_string())
}

fn parse_query_height(query: &str, latest: u64) -> Result<Option<u64>, String> {
    let mut found: Option<u64> = None;
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let Some((k, v)) = pair.split_once('=') else {
            return Err(format!("unsupported query parameter `{pair}`"));
        };
        if k == "height" || k == "block" || k == "block_number" {
            found = parse_optional_block_height(Some(&Value::String(v.to_string())), latest)?;
        } else {
            return Err(format!("unsupported query parameter `{k}`"));
        }
    }
    Ok(found)
}

fn build_code_info_value_at(
    node: &FortNode,
    addr: &Address,
    target_height: Option<u64>,
) -> Result<Value, String> {
    let proxy_slots: [&[u8]; 4] = [
        &PROXY_IMPLEMENTATION_SLOT,
        &PROXY_ADMIN_SLOT,
        &PROXY_TIMELOCK_SLOT,
        &PROXY_FROZEN_SLOT,
    ];
    let (height, acct, code_bytes_opt, slot_vals) = if let Some(req_h) = target_height {
        let (h, _, _, is_latest) = node
            .resolve_historical_context(Some(req_h))
            .map_err(|e| e.to_string())?;
        if is_latest {
            let (hh, _roots, a, cb, sv) = node
                .provider()
                .snapshot_code_info(addr, &proxy_slots)
                .map_err(|e| e.to_string())?;
            (hh, a, cb, sv)
        } else {
            let a = node
                .provider()
                .get_account_at(addr, h)
                .map_err(|e| e.to_string())?
                .unwrap_or_default();
            let cb = match a.code_hash.filter(|ch| *ch != [0u8; 32]) {
                Some(ch) => node.provider().get_code(&ch).map_err(|e| e.to_string())?,
                None => None,
            };
            let mut sv = Vec::with_capacity(proxy_slots.len());
            for slot in proxy_slots {
                sv.push(
                    node.provider()
                        .get_storage_at(addr, slot, h)
                        .map_err(|e| e.to_string())?,
                );
            }
            (h, a, cb, sv)
        }
    } else {
        let (hh, _roots, a, cb, sv) = node
            .provider()
            .snapshot_code_info(addr, &proxy_slots)
            .map_err(|e| e.to_string())?;
        (hh, a, cb, sv)
    };
    let (has_code, code_hash, code_size, bytecode_hex, storage_mode) =
        match (acct.code_hash.filter(|h| *h != [0u8; 32]), code_bytes_opt) {
            (Some(ch), Some(bytes)) => {
                let mode = fort_vm::detect_component_storage_mode(&bytes).unwrap_or("unknown");
                (
                    true,
                    Some(hex::encode(ch)),
                    bytes.len(),
                    Some(hex::encode(bytes)),
                    Some(mode),
                )
            }
            _ => (false, None, 0usize, None, None),
        };

    // Inspect FIP-1967 canonical SHA3-256 proxy control slots from the same atomic snapshot (`[RPC-05]`).
    let impl_raw = slot_vals.first().cloned().flatten();
    let impl_addr = impl_raw.as_ref().and_then(|b| {
        <[u8; 32]>::try_from(b.as_slice())
            .ok()
            .filter(|arr| *arr != [0u8; 32])
            .map(|arr| {
                let a = Address(arr);
                json!({ "address": a.to_bech32m(), "address_hex": hex::encode(arr) })
            })
    });
    let admin_raw = slot_vals.get(1).cloned().flatten();
    let timelock_raw = slot_vals.get(2).cloned().flatten();
    let frozen_raw = slot_vals.get(3).cloned().flatten();
    let frozen = frozen_raw
        .as_ref()
        .map(|b| b.iter().any(|&x| x != 0))
        .unwrap_or(false);
    let immutable_vesting = is_immutable_vesting_contract(addr);
    let immutable_genesis = is_immutable_genesis_contract(addr);
    let is_proxy = impl_addr.is_some() && !immutable_genesis;
    let (sys_init_addr, sys_init_key) = fort_state::pending_creator_init_key(addr);
    let pending_creator_init = if let Some(req_h) = target_height {
        node.provider()
            .get_storage_at(&sys_init_addr, &sys_init_key, req_h)
            .ok()
            .flatten()
            .map(hex::encode)
    } else {
        node.provider()
            .get_storage(&sys_init_addr, &sys_init_key)
            .ok()
            .flatten()
            .map(hex::encode)
    };

    Ok(json!({
        "address": addr.to_bech32m(),
        "address_hex": hex::encode(addr.as_bytes()),
        "height": height,
        "has_code": has_code,
        "code_hash": code_hash,
        "code_size": code_size,
        "bytecode_hex": bytecode_hex,
        "storage_mode": storage_mode,
        "storage_root": hex::encode(acct.storage_root),
        "immutable_vesting": immutable_vesting,
        "immutable_genesis_contract": immutable_genesis,
        "pending_creator_init": pending_creator_init,
        "proxy": {
            "is_fip1967_proxy": is_proxy,
            "implementation": impl_addr,
            "admin_hex": admin_raw.map(hex::encode),
            "timelock_hex": timelock_raw.map(hex::encode),
            "frozen": frozen,
        },
    }))
}

fn build_validators_value(node: &FortNode) -> Value {
    let trusted: Vec<Value> = node
        .trusted_validators()
        .iter()
        .map(|a| {
            json!({
                "address": a.to_bech32m(),
                "address_hex": hex::encode(a.as_bytes()),
            })
        })
        .collect();
    let n = trusted.len();
    let active_comm = node.active_committee();
    let excluded = node.excluded_validators();
    let active_params = node.active_protocol_params(node.latest_height().saturating_add(1));
    let consensus_mode = if active_params.enable_bft_consensus() {
        "bft"
    } else {
        "poa"
    };
    let quorum = node.quorum_threshold_for_height(node.latest_height().saturating_add(1));
    let latest_cert = node.latest_finality_certificate();
    let latest_signers: Vec<Value> = latest_cert
        .as_ref()
        .map(|c| {
            c.attestations
                .iter()
                .map(|s| {
                    json!({
                        "validator": s.validator.to_bech32m(),
                        "sig_alg": s.sig_alg.as_str(),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    json!({
        "chain_id": node.chain_id(),
        "height": node.latest_height(),
        "finalized_height": node.finalized_height(),
        "consensus_mode": consensus_mode,
        "local_validator": node.validator_address().to_bech32m(),
        "validator_count": n,
        "active_validator_count": active_comm.len(),
        "quorum_threshold": quorum,
        "trusted_validators": trusted,
        "active_validators": active_comm.iter().map(|a| a.to_bech32m()).collect::<Vec<_>>(),
        "excluded_validators": excluded.iter().map(|a| a.to_bech32m()).collect::<Vec<_>>(),
        "latest_finality_height": latest_cert.as_ref().map(|c| c.height),
        "latest_finality_block_hash": latest_cert.as_ref().map(|c| hex::encode(c.block_hash)),
        "latest_finality_signers": latest_signers,
    })
}

fn build_supply_value(node: &FortNode) -> Value {
    let height = node.latest_height();
    let finalized_height = node.finalized_height();
    let params = node.active_protocol_params(height.max(1));
    let persisted = node
        .provider()
        .get_chain_meta()
        .ok()
        .and_then(|m| m.supply_snapshot);
    let active = params.enable_fip104_supply_root() || persisted.is_some();
    let snap = node.supply_snapshot();
    let supply_ext = node.provider().get_supply_ext().unwrap_or_default();
    let root = format!(
        "0x{}",
        hex::encode(fort_state::SupplyState::from(snap.clone()).supply_root_with_ext(&supply_ext))
    );
    let cert = if finalized_height > 0 {
        node.get_finality_certificate(finalized_height)
    } else {
        None
    };
    let header_supply_root = if finalized_height > 0 {
        node.get_block(finalized_height)
            .and_then(|b| b.header.supply_root)
            .map(|r| format!("0x{}", hex::encode(r)))
    } else {
        None
    };
    let certified =
        active && cert.is_some() && header_supply_root.as_deref() == Some(root.as_str());
    let status = if certified {
        "certified_v11"
    } else if active {
        "active_v11"
    } else {
        "draft_baseline_only"
    };
    let chain_id = node.chain_id();
    let pool_custody_str = |addr: Address| -> String {
        node.get_custody_state(&addr)
            .ok()
            .flatten()
            .map(|cs| cs.custody_balance)
            .unwrap_or(0)
            .to_string()
    };
    let liquidity_pool_custody =
        pool_custody_str(fort_state::treasury::liquidity_pool_address_for_chain(chain_id));
    let advisory_pool_custody =
        pool_custody_str(fort_state::treasury::advisory_pool_address_for_chain(chain_id));
    let investor_pool_custody =
        pool_custody_str(fort_state::treasury::investor_pool_address_for_chain(chain_id));
    let bounty_addr = fort_state::treasury::bug_bounty_proxy_address_for_chain(chain_id);
    let bug_bounty_custody_u128 = node
        .get_custody_state(&bounty_addr)
        .ok()
        .flatten()
        .map(|cs| cs.custody_balance)
        .unwrap_or(0);
    let (pre_mainnet_bounty_custody_u128, post_mainnet_bounty_custody_u128) = {
        let mut slot4_key = [0u8; 32];
        slot4_key[31] = 4;
        let mut slot6_key = [0u8; 32];
        slot6_key[31] = 6;
        match node
            .provider()
            .get_storage(&bounty_addr, &slot4_key)
            .ok()
            .flatten()
        {
            Some(word4) if word4.len() == 32 => {
                let pre = u128::from_be_bytes(word4[16..32].try_into().unwrap());
                let stored_post = u128::from_be_bytes(word4[0..16].try_into().unwrap());
                let tracked = node
                    .provider()
                    .get_storage(&bounty_addr, &slot6_key)
                    .ok()
                    .flatten()
                    .filter(|w| w.len() == 32)
                    .map(|w| u128::from_be_bytes(w[16..32].try_into().unwrap()))
                    .unwrap_or(pre.saturating_add(stored_post));
                let unsynced = bug_bounty_custody_u128.saturating_sub(tracked);
                (pre, stored_post.saturating_add(unsynced))
            }
            _ => (0u128, bug_bounty_custody_u128),
        }
    };
    json!({
        "active": active,
        "certified": certified,
        "status": status,
        "chain_id": chain_id,
        "protocol_version": params.protocol_version,
        "height": height,
        "finalized_height": finalized_height,
        "supply_root": root,
        "header_supply_root": header_supply_root,
        "invariants_ok": snap.verify_invariants_for_chain_with_ext(chain_id, &supply_ext).is_ok(),
        "snapshot": snap.to_json_strings(),
        "liquidity_pool_custody": liquidity_pool_custody,
        "advisory_pool_custody": advisory_pool_custody,
        "investor_pool_custody": investor_pool_custody,
        "bug_bounty_custody": bug_bounty_custody_u128.to_string(),
        "pre_mainnet_bounty_custody": pre_mainnet_bounty_custody_u128.to_string(),
        "post_mainnet_bounty_custody": post_mainnet_bounty_custody_u128.to_string(),
        "unspent_sponsor_budgets": supply_ext.unspent_sponsor_budgets.to_string(),
        "testnet_genesis_liquid": supply_ext.testnet_genesis_liquid.to_string(),
        "deferred_escrow_total": supply_ext.deferred_escrow_total.to_string(),
        "finality_certificate": cert.map(finality_cert_to_rpc_json),
    })
}

fn build_protocol_params_value(node: &FortNode) -> Value {
    let h = node.latest_height();
    let params = node.active_protocol_params(h.saturating_add(1));
    let active_base_fee = node.effective_base_fee_for(None);
    json!({
        "chain_id": node.chain_id(),
        "genesis_hash": hex::encode(node.genesis_hash()),
        "height": h,
        "finalized_height": node.finalized_height(),
        "slot_ms": node.slot_interval().as_millis() as u64,
        "active_base_fee": active_base_fee.to_string(),
        "max_deploy_code_bytes": params.max_deploy_code_bytes(),
        "params": params,
        "fip1967_slots": {
            "implementation": format!("0x{}", hex::encode(PROXY_IMPLEMENTATION_SLOT)),
            "admin": format!("0x{}", hex::encode(PROXY_ADMIN_SLOT)),
            "timelock": format!("0x{}", hex::encode(PROXY_TIMELOCK_SLOT)),
            "frozen": format!("0x{}", hex::encode(PROXY_FROZEN_SLOT)),
        },
        "fip114": {
            "level1": params.enable_fip114_level1(),
            "level2": params.enable_fip114_level2(),
            "descriptor_bytes": fort_crypto::L2_DESCRIPTOR_BYTES,
            "min_log_rows": fort_crypto::MIN_L2_LOG_ROWS,
            "max_log_rows": fort_crypto::MAX_L2_LOG_ROWS,
            "max_public_blocks": fort_crypto::MAX_L2_PUBLIC_BLOCKS,
            "max_proof_bytes": fort_crypto::MAX_L2_PROOF_BYTES,
            "prover_fee_per_weight": crate::economics::PROVER_FEE_PER_WEIGHT.to_string(),
        },
        "fip117": {
            "enabled": params.enable_deferred_execution(),
            "slot_interval_ms": fort_state::DEFERRED_SLOT_INTERVAL_MS,
            "min_gas_limit": fort_state::MIN_DEFERRED_GAS_LIMIT,
            "default_gas_limit": fort_state::DEFAULT_DEFERRED_GAS_LIMIT,
            "max_gas_limit": fort_state::MAX_DEFERRED_GAS_LIMIT,
            "max_per_slot": fort_state::MAX_DEFERRED_PER_SLOT,
            "max_gas_per_slot": fort_state::MAX_DEFERRED_GAS_PER_SLOT,
            "max_per_block": fort_state::MAX_DEFERRED_PER_BLOCK,
            "max_gas_per_block": fort_state::MAX_DEFERRED_GAS_PER_BLOCK,
            "max_horizon_slots": fort_state::MAX_DEFERRED_HORIZON_SLOTS,
            "max_total_pending": fort_state::MAX_TOTAL_PENDING_DEFERRED,
            "max_pending_per_contract": fort_state::MAX_PENDING_DEFERRED_PER_CONTRACT,
        },
        "shielded_verifier": "plonky3-koalabear-poseidon2-v3",
    })
}

fn format_smt_proof(proof: Option<Vec<(bool, [u8; 32])>>) -> Option<Vec<Value>> {
    proof.map(|steps| {
        steps
            .into_iter()
            .map(|(is_right, sibling)| {
                json!({
                    "is_right": is_right,
                    "sibling": hex::encode(sibling),
                })
            })
            .collect()
    })
}

const MAX_LOG_FILTER_ENTRIES: usize = 64;
const MAX_READONLY_CALL_PAYLOAD_BYTES: usize = 65_536;

fn parse_log_filter_from_json(obj: &Value) -> Result<LogFilter, String> {
    let mut filter = LogFilter::default();
    if let Some(addr_v) = obj.get("address") {
        if !addr_v.is_null() {
            let mut set = HashSet::new();
            if let Some(s) = addr_v.as_str() {
                if !s.trim().is_empty() {
                    set.insert(parse_address_flexible(s)?);
                }
            } else if let Some(arr) = addr_v.as_array() {
                if arr.len() > MAX_LOG_FILTER_ENTRIES {
                    return Err(format!(
                        "`address` filter exceeds maximum {MAX_LOG_FILTER_ENTRIES} entries"
                    ));
                }
                if arr.is_empty() {
                    filter.match_none = true;
                } else {
                    for item in arr {
                        let Some(s) = item.as_str() else {
                            return Err("`address` filter entries must be strings".into());
                        };
                        set.insert(parse_address_flexible(s)?);
                    }
                }
            } else {
                return Err("`address` filter must be string or array of strings".into());
            }
            if !set.is_empty() {
                filter.addresses = Some(set);
            }
        }
    }
    if let Some(ev) = obj
        .get("event_name")
        .or_else(|| obj.get("event"))
        .and_then(|v| v.as_str())
    {
        if !ev.trim().is_empty() {
            filter.event_name = Some(ev.trim().to_string());
        }
    }
    let mut t0_set = HashSet::new();
    if let Some(t0) = obj.get("topic0").and_then(|v| v.as_str()) {
        if !t0.trim().is_empty() {
            t0_set.insert(parse_hash32(t0)?);
        }
    }
    if let Some(topics_v) = obj.get("topics") {
        if !topics_v.is_null() {
            let Some(topics) = topics_v.as_array() else {
                return Err("`topics` filter must be an array".into());
            };
            // Only topics[0] (event signature topic0) is indexed; reject non-null topics[1..] (`[RPC-08]`).
            for extra in topics.iter().skip(1) {
                if !extra.is_null() {
                    return Err(
                        "topics[1..] filtering is unsupported; only topics[0] is indexed".into(),
                    );
                }
            }
            if let Some(first) = topics.first() {
                if first.is_null() {
                    // Wildcard topic0
                } else if let Some(s) = first.as_str() {
                    t0_set.insert(parse_hash32(s)?);
                } else if let Some(arr) = first.as_array() {
                    if arr.len() > MAX_LOG_FILTER_ENTRIES {
                        return Err(format!(
                            "`topics[0]` filter exceeds maximum {MAX_LOG_FILTER_ENTRIES} entries"
                        ));
                    }
                    if arr.is_empty() {
                        filter.match_none = true;
                    } else {
                        for item in arr {
                            let Some(s) = item.as_str() else {
                                return Err("`topics[0]` entries must be hex strings".into());
                            };
                            t0_set.insert(parse_hash32(s)?);
                        }
                    }
                } else {
                    return Err(
                        "`topics[0]` must be a hex string, array of hex strings, or null".into(),
                    );
                }
            }
        }
    }
    if !t0_set.is_empty() {
        filter.topic0s = Some(t0_set);
    }
    Ok(filter)
}

fn query_logs_range(
    node: &FortNode,
    effective_tip: u64,
    from_block: u64,
    to_block: u64,
    filter: &LogFilter,
    limit: usize,
) -> Result<(Vec<DecodedLog>, bool), String> {
    if from_block == 0 && to_block == 0 {
        return Ok((Vec::new(), false));
    }
    let start = from_block.max(1);
    let end = to_block.min(effective_tip);
    if end < start {
        return Ok((Vec::new(), false));
    }
    if end - start >= MAX_LOGS_BLOCK_SPAN {
        return Err(format!(
            "log query block span exceeds maximum of {MAX_LOGS_BLOCK_SPAN} blocks (requested {}..={})",
            start, end
        ));
    }
    if filter.match_none {
        return Ok((Vec::new(), false));
    }
    let max_logs = limit.clamp(1, MAX_LOGS_RESULT_COUNT);
    let mut results = Vec::new();
    let mut truncated = false;
    for h in start..=end {
        let Some(blk) = node.get_block(h) else {
            continue;
        };
        for log in collect_block_and_deferred_logs(node, &blk, filter) {
            if results.len() >= max_logs {
                truncated = true;
                break;
            }
            results.push(log);
        }
        if truncated {
            break;
        }
    }
    Ok((results, truncated))
}

fn raw_json_response(status: StatusCode, bytes: Vec<u8>) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .header("x-content-type-options", "nosniff")
        .header("content-security-policy", "default-src 'none'")
        .header("x-frame-options", "DENY")
        .header("referrer-policy", "no-referrer")
        .header("cache-control", "no-store")
        .header(
            "strict-transport-security",
            "max-age=31536000; includeSubDomains",
        )
        .header("access-control-allow-origin", "*")
        .header("access-control-allow-methods", "GET, POST, OPTIONS")
        .header(
            "access-control-allow-headers",
            "content-type, x-api-key, authorization",
        )
        .header(
            "access-control-expose-headers",
            "Retry-After, X-RateLimit-Tier, X-RateLimit-Limit",
        )
        .body(Full::new(Bytes::from(bytes)))
        .unwrap()
}

fn stream_json_hex_capped<T: Serialize>(
    val: &T,
    max_bytes: usize,
) -> std::result::Result<Vec<u8>, String> {
    let mut w = LimitedWriter::new(max_bytes);
    let ser = StreamingHexJsonSerializer::new(&mut w, HexFieldMode::Normal);
    val.serialize(ser).map_err(|e| e.to_string())?;
    Ok(w.into_vec())
}

fn json_response(status: StatusCode, body: Value) -> Response<Full<Bytes>> {
    let body = hexify_rpc_bytes(body);
    let serialized = serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec());
    if serialized.len() > MAX_RPC_RESPONSE_BYTES {
        let is_jsonrpc = body.get("jsonrpc").is_some();
        let err_body = if is_jsonrpc {
            let id = body.get("id").cloned().unwrap_or(Value::Null);
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {
                    "code": -32000,
                    "message": format!(
                        "RPC response exceeds maximum allowed size of {} bytes",
                        MAX_RPC_RESPONSE_BYTES
                    ),
                },
            })
        } else {
            json!({ "error": "response too large" })
        };
        let err_bytes = serde_json::to_vec(&err_body).unwrap_or_else(|_| b"{}".to_vec());
        return raw_json_response(StatusCode::PAYLOAD_TOO_LARGE, err_bytes);
    }
    raw_json_response(status, serialized)
}

fn attach_tier_headers(
    mut resp: Response<Full<Bytes>>,
    tier: &ClientTier,
    burst_limit: usize,
) -> Response<Full<Bytes>> {
    if let Ok(v) = http::HeaderValue::from_str(tier.tier_label()) {
        resp.headers_mut().insert("x-ratelimit-tier", v);
    }
    if let Ok(v) = http::HeaderValue::from_str(&burst_limit.to_string()) {
        resp.headers_mut().insert("x-ratelimit-limit", v);
    }
    resp
}

fn rate_limited(seconds: u64, body: Value) -> Response<Full<Bytes>> {
    let mut reply = json_response(StatusCode::TOO_MANY_REQUESTS, body);
    reply
        .headers_mut()
        .insert(http::header::RETRY_AFTER, seconds.max(1).into());
    reply.headers_mut().insert(
        http::header::ACCESS_CONTROL_EXPOSE_HEADERS,
        http::HeaderValue::from_static("Retry-After, X-RateLimit-Tier, X-RateLimit-Limit"),
    );
    reply
}

fn faucet_error(error: anyhow::Error) -> Response<Full<Bytes>> {
    match error.downcast_ref::<FaucetRejection>() {
        Some(FaucetRejection::ProofRequired | FaucetRejection::OAuthRequired) => json_response(
            StatusCode::FORBIDDEN,
            json!({"ok":false,"error":error.to_string()}),
        ),
        Some(FaucetRejection::Invalid(message)) => json_response(
            StatusCode::BAD_REQUEST,
            json!({"ok":false,"error":message}),
        ),
        Some(FaucetRejection::Pending(message)) => json_response(
            StatusCode::CONFLICT,
            json!({"ok":false,"pending":true,"error":message}),
        ),
        Some(FaucetRejection::Unavailable(message)) => json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"ok":false,"error":message}),
        ),
        Some(FaucetRejection::Cooldown(seconds)) => rate_limited(
            *seconds,
            json!({"ok":false,"error":error.to_string()}),
        ),
        None => json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"ok":false,"error":"faucet temporarily unavailable"}),
        ),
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
    assert_eq!(
        limited.headers()["access-control-expose-headers"],
        "Retry-After, X-RateLimit-Tier, X-RateLimit-Limit"
    );
    assert_eq!(
        faucet_error(
            FaucetRejection::Unavailable("tFRC20 contract is not deployed on-chain").into()
        )
        .status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        faucet_error(anyhow::anyhow!("internal error")).status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
}

/// Starts the Fortitude HTTP JSON-RPC / REST / WebSocket server on `bind_addr` with tiered
/// public and partner API-key bounded-queue `429` protection.
pub async fn start_rpc_server(
    node: FortNode,
    bind_addr: SocketAddr,
    queue_cfg: RpcQueueConfig,
) -> Result<RpcServerHandle> {
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let public_limiter = Arc::new(BoundedQueueLimiter::new(&queue_cfg));
    let partner_limiter = Arc::new(BoundedQueueLimiter::new_partner(&queue_cfg));
    let conn_sem = Arc::new(Semaphore::new(queue_cfg.max_concurrent_connections.max(16)));
    let api_keys =
        parse_api_key_entries(&queue_cfg.allowed_api_keys, &queue_cfg.allowed_api_key_hashes);
    if !api_keys.is_empty() {
        tracing::info!(
            partner_keys = api_keys.len(),
            partner_rps = queue_cfg.api_key_max_burst_per_key,
            partner_inflight = queue_cfg.api_key_max_inflight_per_key,
            partner_max_ws = queue_cfg.api_key_max_ws_per_key,
            "RPC high-limit partner API key tier enabled"
        );
    }
    let policy = Arc::new(RpcRuntimePolicy {
        require_quorum_readiness: queue_cfg.require_quorum_readiness,
        max_body_bytes: queue_cfg.max_body_bytes,
        enable_dev_produce_block: queue_cfg.enable_dev_produce_block,
        trusted_proxies: queue_cfg.trusted_proxies.into_iter().collect(),
        trusted_proxy_networks: queue_cfg.trusted_proxy_networks,
        api_keys,
        public_max_batch_size: queue_cfg.public_max_batch_size.max(1),
        api_key_max_batch_size: queue_cfg.api_key_max_batch_size.max(1),
        api_key_max_ws_per_key: queue_cfg.api_key_max_ws_per_key.max(8),
        faucet: queue_cfg.faucet,
        upstream_sync_peers: queue_cfg.upstream_sync_peers,
        p2p_handle: queue_cfg.p2p_handle,
        p2p_tx_relay_only: queue_cfg.p2p_tx_relay_only,
        ws_sem: Arc::new(Semaphore::new(512)),
        partner_ws_sem: Arc::new(Semaphore::new(256)),
        blocking_sem: Arc::new(Semaphore::new(64)),
        ws_per_bucket: Arc::new(Mutex::new(HashMap::new())),
        ws_block_cache: Arc::new(tokio::sync::RwLock::new(None)),
        ws_block_cache_fill_lock: Arc::new(tokio::sync::Mutex::new(())),
        prover_verify_sem: Arc::new(Semaphore::new(2)),
        prover_reject_cache: Arc::new(Mutex::new((VecDeque::with_capacity(4096), HashSet::with_capacity(4096)))),
        storage_status_cache: Arc::new(Mutex::new(None)),
        storage_sectors_cache: Arc::new(Mutex::new(None)),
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
                    let pub_lim_c = public_limiter.clone();
                    let part_lim_c = partner_limiter.clone();
                    let pol_c = policy.clone();

                    tokio::spawn(async move {
                        let _permit = conn_permit;
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let node = node_c.clone();
                            let pub_lim = pub_lim_c.clone();
                            let part_lim = part_lim_c.clone();
                            let policy = pol_c.clone();
                            async move {
                                Ok::<_, hyper::Error>(
                                    handle_request(req, peer, node, pub_lim, part_lim, policy).await,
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
    public_limiter: Arc<BoundedQueueLimiter>,
    partner_limiter: Arc<BoundedQueueLimiter>,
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
        if let Some(resp) = reject_unsupported_tip_query("/readyz", &query) {
            return resp;
        }
        return match node.ready_head() {
            Some(head) => json_response(
                StatusCode::OK,
                json!({"ok":true, "chain_id":head.chain_id, "height":head.height}),
            ),
            None => json_response(StatusCode::SERVICE_UNAVAILABLE, json!({"ok":false})),
        };
    }

    // Derive client tier & bucket securely (`[H-02]`):
    // 1. Constant-time SHA3-256 verification of X-API-Key / Authorization: Bearer / ?api_key=
    //    promotes authenticated partners onto a dedicated high-limit isolated limiter.
    // 2. Unregistered keys are ignored and fall back to verified peer / XFF IP bucketing.
    let ip = forwarded_client(peer.ip().to_canonical(), req.headers(), |ip| {
        policy.trusted_proxies.contains(&ip)
            || policy
                .trusted_proxy_networks
                .iter()
                .any(|net| net.contains(ip))
    });
    let is_ws = method == Method::GET
        && (path == "/" || path == "/rpc" || path == "/ws")
        && is_websocket_upgrade(&req);
    let tier = match policy.authenticate_api_key(req.headers(), &query, is_ws) {
        Some((key_id, bucket_id)) => ClientTier::Partner { key_id, bucket_id },
        None => ClientTier::Public { ip },
    };
    let active_limiter = if tier.is_partner() {
        partner_limiter.clone()
    } else {
        public_limiter.clone()
    };
    let burst_limit = active_limiter.max_burst;
    let bucket_key = tier.bucket_key();

    let initial_cost = clamped_permit_cost(&active_limiter, rest_route_permit_cost(&method, &path));
    let _permits = match active_limiter.try_acquire_weighted(&bucket_key, initial_cost) {
        Some(p) => p,
        None => {
            return attach_tier_headers(
                rate_limited(
                    active_limiter.burst_window.as_millis().div_ceil(1000) as u64,
                    json!({
                        "error": "rate_limited",
                        "tier": tier.tier_label(),
                        "limit": burst_limit,
                        "message": "RPC request budget exhausted",
                    }),
                ),
                &tier,
                burst_limit,
            );
        }
    };

    if method == Method::OPTIONS {
        return attach_tier_headers(
            json_response(StatusCode::OK, json!({ "ok": true })),
            &tier,
            burst_limit,
        );
    }

    // Grok STORAGE-002: Enforce strict per-route query parameter allowlists across ALL routes
    // (after tier/rate-limit accounting so bad-query floods stay metered and headers stay consistent).
    if !query.is_empty() {
        let allowed = if is_ws {
            Some(&["api_key", "mode"][..])
        } else {
            allowed_query_params_for_route(&method, &path)
        };
        if let Some(allowed) = allowed {
            if let Some(resp) = validate_allowed_query_params(&path, &query, allowed) {
                return attach_tier_headers(resp, &tier, burst_limit);
            }
        }
    }

    if policy.require_quorum_readiness && !node.rpc_ready() {
        return attach_tier_headers(
            json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"ok":false, "error":"waiting for current quorum and complete history"}),
            ),
            &tier,
            burst_limit,
        );
    }

    // Upgrade WebSocket connections on `/`, `/rpc`, or `/ws`.
    if is_ws {
        return handle_ws_upgrade(req, tier, query, node, policy, active_limiter, bucket_key);
    }

    let resp = handle_http_route(
        req,
        method,
        path,
        query,
        ip,
        &tier,
        &active_limiter,
        &bucket_key,
        node,
        policy,
    )
    .await;
    attach_tier_headers(resp, &tier, burst_limit)
}

#[allow(clippy::too_many_arguments)]
async fn handle_http_route(
    req: Request<Incoming>,
    method: Method,
    path: String,
    query: String,
    ip: IpAddr,
    tier: &ClientTier,
    active_limiter: &Arc<BoundedQueueLimiter>,
    bucket_key: &str,
    node: FortNode,
    policy: Arc<RpcRuntimePolicy>,
) -> Response<Full<Bytes>> {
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
        let collected = match collect_body_bounded(
            req.into_body(),
            64 * 1024,
            "faucet payload too large",
        )
        .await
        {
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
        let faucet_client_key = normalize_faucet_client_ip(ip);
        return match faucet.rpc_claim(&faucet_client_key, freq).await {
            Ok(resp) => json_response(StatusCode::OK, resp),
            Err(e) => faucet_error(e),
        };
    }

    if method == Method::GET && path == "/economics/preview" {
        let active = node
            .active_protocol_params(node.latest_height().saturating_add(1))
            .fixed_resource_fees;
        return json_response(
            StatusCode::OK,
            crate::economics::preview_with_active(node.chain_id(), active),
        );
    }

    if method == Method::GET && path == "/deferred" {
        if ensure_rpc_ready(&node, &policy).is_err() {
            return rest_quorum_not_ready();
        }
        let mut contract_filter: Option<Address> = None;
        let mut limit: usize = 64;
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == "contract" && !v.is_empty() {
                    match parse_address_flexible(v) {
                        Ok(addr) => contract_filter = Some(addr),
                        Err(e) => {
                            return json_response(
                                StatusCode::BAD_REQUEST,
                                json!({ "error": format!("invalid contract filter: {e}") }),
                            );
                        }
                    }
                } else if k == "limit" && !v.is_empty() {
                    match v.parse::<usize>() {
                        Ok(n) => limit = n.min(256),
                        Err(_) => {
                            return json_response(
                                StatusCode::BAD_REQUEST,
                                json!({ "error": format!("invalid limit parameter: {v}") }),
                            );
                        }
                    }
                }
            }
        }
        let node_c = node.clone();
        return match run_blocking_rpc(&policy, move || {
            let p = node_c.provider();
            let next_seq = p.deferred_next_seq().map_err(|e| (-32000, e.to_string()))?;
            let total_pending = p
                .deferred_total_pending()
                .map_err(|e| (-32000, e.to_string()))?;
            let escrow_total = p
                .total_deferred_escrow()
                .map_err(|e| (-32000, e.to_string()))?;
            let entries = p
                .list_pending_deferred(contract_filter.as_ref(), limit)
                .map_err(|e| (-32000, e.to_string()))?;
            Ok(json!({
                "next_seq": next_seq,
                "pending_count": total_pending,
                "escrow_total": escrow_total.to_string(),
                "entries": entries.into_iter().map(|e| json!({
                    "defer_id": hex::encode(e.defer_id),
                    "target_slot": e.target_slot,
                    "seq": e.seq,
                    "scheduled_timestamp_ms": e.scheduled_timestamp_ms,
                    "effective_contract": e.effective_contract.to_bech32m(),
                    "has_guard": e.guard_opcode.is_some(),
                    "gas_limit": e.gas_limit,
                    "prepaid_fort": e.prepaid_fort.to_string(),
                    "scheduled_height": e.scheduled_height,
                })).collect::<Vec<_>>(),
            }))
        })
        .await
        {
            Ok(v) => json_response(StatusCode::OK, v),
            Err((_, e)) => json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": e })),
        };
    }

    if method == Method::GET && path.starts_with("/deferred/") {
        if ensure_rpc_ready(&node, &policy).is_err() {
            return rest_quorum_not_ready();
        }
        let id_hex = &path["/deferred/".len()..];
        let Ok(defer_id) = parse_hash32(id_hex) else {
            return json_response(StatusCode::BAD_REQUEST, json!({ "error": "invalid defer_id hex" }));
        };
        let node_c = node.clone();
        return match run_blocking_rpc(&policy, move || {
            if let Some(e) = node_c
                .provider()
                .get_deferred_by_id(&defer_id)
                .map_err(|e| (-32000, e.to_string()))?
            {
                return Ok(Some(json!({
                    "status": "pending",
                    "defer_id": hex::encode(e.defer_id),
                    "target_slot": e.target_slot,
                    "seq": e.seq,
                    "scheduled_timestamp_ms": e.scheduled_timestamp_ms,
                    "effective_contract": e.effective_contract.to_bech32m(),
                    "has_guard": e.guard_opcode.is_some(),
                    "gas_limit": e.gas_limit,
                    "prepaid_fort": e.prepaid_fort.to_string(),
                    "scheduled_height": e.scheduled_height,
                })));
            }
            if let Some((exec_h, r)) = node_c
                .provider()
                .get_deferred_receipt_by_id(&defer_id)
                .map_err(|e| (-32000, e.to_string()))?
            {
                return Ok(Some(json!({
                    "status": "executed",
                    "executed_height": exec_h,
                    "defer_id": hex::encode(r.defer_id),
                    "target_slot": r.target_slot,
                    "seq": r.seq,
                    "effective_contract": r.effective_contract.to_bech32m(),
                    "guard_executed": r.guard_executed,
                    "guard_passed": r.guard_passed,
                    "body_executed": r.body_executed,
                    "body_succeeded": r.body_succeeded,
                    "revert_reason": r.revert_reason,
                    "fuel_consumed": r.fuel_consumed,
                    "fee_burned": r.fee_burned.to_string(),
                    "unused_credited_custody": r.unused_credited_custody.to_string(),
                    "events": r.events.iter().map(|ev| json!({
                        "contract": ev.contract.to_bech32m(),
                        "topic": ev.topic,
                        "data": format!("0x{}", hex::encode(&ev.data)),
                    })).collect::<Vec<_>>(),
                })));
            }
            Ok(None)
        })
        .await
        {
            Ok(Some(v)) => json_response(StatusCode::OK, v),
            Ok(None) => json_response(StatusCode::NOT_FOUND, json!({ "error": "deferred execution not found" })),
            Err((_, e)) => json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": e })),
        };
    }

    if method == Method::GET && path.starts_with("/sponsor/") {
        if ensure_rpc_ready(&node, &policy).is_err() {
            return rest_quorum_not_ready();
        }
        let id_hex = &path["/sponsor/".len()..];
        let Ok(sponsor_id) = parse_hash32(id_hex) else {
            return json_response(StatusCode::BAD_REQUEST, json!({ "error": "invalid sponsor_id hex" }));
        };
        let node_c = node.clone();
        return match run_blocking_rpc(&policy, move || {
            let Some(budget) = node_c
                .provider()
                .get_sponsor_budget(&sponsor_id)
                .map_err(|e| (-32000, e.to_string()))?
            else {
                return Ok(None);
            };
            let last_epoch = node_c.provider().get_sponsor_epoch(&sponsor_id).unwrap_or(0);
            let current_epoch =
                node_c.latest_height().saturating_add(1) / node_c.sponsor_epoch_blocks();
            let effective_epoch_spent =
                crate::scheduler::effective_sponsor_epoch_spent(&budget, last_epoch, current_epoch);
            Ok(Some(json!({
                "sponsor_id": hex::encode(budget.sponsor_id),
                "remaining_budget": budget.remaining_budget.to_string(),
                "max_fee_per_tx": budget.max_fee_per_tx.to_string(),
                "max_spend_per_epoch": budget.max_spend_per_epoch.to_string(),
                "epoch_spent": effective_epoch_spent.to_string(),
                "current_epoch": current_epoch,
                "last_epoch": last_epoch,
            })))
        })
        .await
        {
            Ok(Some(v)) => json_response(StatusCode::OK, v),
            Ok(None) => json_response(StatusCode::NOT_FOUND, json!({ "error": "sponsor not found" })),
            Err((_, e)) => json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": e })),
        };
    }

    if method == Method::GET && path == "/supply" {
        if let Some(err_resp) = reject_unsupported_tip_query("/supply", &query) {
            return err_resp;
        }
        let node_c = node.clone();
        return match run_blocking_rpc(&policy, move || Ok(build_supply_value(&node_c))).await {
            Ok(v) => json_response(StatusCode::OK, v),
            Err((_, e)) => json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": e })),
        };
    }

    if method == Method::GET && path == "/status" {
        if let Some(err_resp) = reject_unsupported_tip_query("/status", &query) {
            return err_resp;
        }
        let node_c = node.clone();
        return match run_blocking_rpc(&policy, move || {
            build_status_value(&node_c).map_err(|e| (-32000, e))
        })
        .await
        {
            Ok(v) => json_response(StatusCode::OK, v),
            Err((_, e)) => json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": e })),
        };
    }

    if method == Method::GET && path == "/validators" {
        if let Some(err_resp) = reject_unsupported_tip_query("/validators", &query) {
            return err_resp;
        }
        let node_c = node.clone();
        return match run_blocking_rpc(&policy, move || Ok(build_validators_value(&node_c))).await {
            Ok(v) => json_response(StatusCode::OK, v),
            Err((_, e)) => json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": e })),
        };
    }

    if method == Method::GET && path == "/protocol-params" {
        return json_response(StatusCode::OK, build_protocol_params_value(&node));
    }

    if method == Method::GET && path == "/committee" {
        if let Some(err_resp) = reject_unsupported_tip_query("/committee", &query) {
            return err_resp;
        }
        let node_c = node.clone();
        return match run_blocking_rpc(&policy, move || {
            let height = node_c.latest_height();
            let params = node_c.active_protocol_params(height.saturating_add(1));
            let active = node_c.active_committee();
            let selected = node_c.selected_weighted_committee();
            let total_w = selected.total_weight;
            let quorum_w = if total_w == 0 {
                0
            } else {
                (total_w.saturating_mul(2) / 3).saturating_add(1)
            };
            let max_validator_weight_bps: u128 = if total_w == 0 {
                0
            } else {
                selected
                    .seats
                    .iter()
                    .map(|s| (u128::from(s.weight).saturating_mul(10_000)) / total_w)
                    .max()
                    .unwrap_or(0)
            };
            let next_proposer = if params.enable_weighted_bft_committee() && !selected.frozen_fallback {
                crate::committee::weighted_deterministic_proposer(
                    &selected.seats,
                    height.saturating_add(1),
                    0,
                )
            } else {
                crate::bft::deterministic_proposer(&active, height.saturating_add(1), 0)
            }
            .map(|a| a.to_bech32m());
            Ok(json!({
                "chain_id": node_c.chain_id(),
                "height": height,
                "protocol_version": params.protocol_version,
                "allow_weighted_bft_committee": params.enable_weighted_bft_committee(),
                "frozen_fallback": selected.frozen_fallback,
                "epoch": selected.epoch,
                "max_seats": crate::committee::MAX_COMMITTEE_SEATS,
                "seat_count": selected.seats.len(),
                "total_weight": total_w.to_string(),
                "quorum_weight": quorum_w.to_string(),
                "quorum_rule": "signed_weight * 3 > total_weight * 2",
                "max_validator_weight_bps": max_validator_weight_bps as u64,
                "next_proposer": next_proposer,
                "committee_root": hex::encode(selected.committee_root),
                "seats": selected.seats.iter().map(|s| {
                    let bps = if total_w == 0 {
                        0
                    } else {
                        ((u128::from(s.weight).saturating_mul(10_000)) / total_w) as u64
                    };
                    json!({
                        "validator": s.validator.to_bech32m(),
                        "operator_id": hex::encode(s.operator_id),
                        "weight": s.weight,
                        "weight_bps": bps,
                    })
                }).collect::<Vec<_>>(),
            }))
        })
        .await
        {
            Ok(v) => json_response(StatusCode::OK, v),
            Err((_, e)) => json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": e })),
        };
    }

    if method == Method::GET && (path == "/storage/status" || path == "/storage/sectors") {
        let want_sectors = path == "/storage/sectors";
        let q_offset: usize = query
            .split('&')
            .find_map(|p| p.strip_prefix("offset=").and_then(|v| v.parse().ok()))
            .unwrap_or(0);
        let q_limit: usize = query
            .split('&')
            .find_map(|p| p.strip_prefix("limit=").and_then(|v| v.parse().ok()))
            .unwrap_or(100)
            .clamp(1, 200);
        let tip_h = node.latest_height();
        if want_sectors {
            if let Some((cached_h, cached_off, cached_lim, ref cached_val)) =
                *policy.storage_sectors_cache.lock().unwrap()
            {
                if cached_h == tip_h && cached_off == q_offset && cached_lim == q_limit {
                    return json_response(StatusCode::OK, cached_val.clone());
                }
            }
        } else if let Some((cached_h, ref cached_val)) = *policy.storage_status_cache.lock().unwrap() {
            if cached_h == tip_h {
                return json_response(StatusCode::OK, cached_val.clone());
            }
        }
        let node_c = node.clone();
        return match run_blocking_rpc(&policy, move || {
            let provider = node_c.provider().clone();
            let beacon_eng = crate::beacon::BeaconEngine::new(provider.clone(), node_c.genesis_hash());
            let beacon_sum = beacon_eng
                .load_summary()
                .map_err(|e| (-32603, format!("beacon load failed: {e}")))?;
            let epoch_eng = crate::epoch::EpochEngine::new(
                provider,
                crate::epoch::EpochConfig {
                    chain_id: node_c.chain_id(),
                    ..Default::default()
                },
            );
            let st = epoch_eng
                .load_state()
                .map_err(|e| (-32603, format!("storage state load failed: {e}")))?;
            if want_sectors {
                let page: Vec<_> = st
                    .sectors
                    .values()
                    .skip(q_offset)
                    .take(q_limit)
                    .map(|s| json!({
                        "pc_id": hex::encode(s.pc_id),
                        "provider_id": hex::encode(s.provider_id),
                        "comm_r": hex::encode(s.comm_r),
                        "kind": s.kind,
                        "cohort": s.cohort,
                        "status": format!("{:?}", s.status),
                        "consecutive_faults": s.consecutive_faults,
                        "last_verified_post_epoch": s.last_verified_post_epoch,
                    }))
                    .collect();
                return Ok(json!({
                    "last_settled_epoch": st.last_settled_epoch,
                    "storage_root": hex::encode(st.storage_root()),
                    "provider_count": st.providers.len(),
                    "sector_count": st.sectors.len(),
                    "offset": q_offset,
                    "limit": q_limit,
                    "sectors": page,
                }));
            }
            let active_sectors = st
                .sectors
                .values()
                .filter(|s| s.status == crate::epoch::SectorPostStatus::Active)
                .count();
            let faulty_sectors = st
                .sectors
                .values()
                .filter(|s| s.status == crate::epoch::SectorPostStatus::Faulty)
                .count();
            let terminated_sectors = st
                .sectors
                .values()
                .filter(|s| s.status == crate::epoch::SectorPostStatus::Terminated)
                .count();
            Ok(json!({
                "chain_id": node_c.chain_id(),
                "last_settled_epoch": st.last_settled_epoch,
                "storage_root": hex::encode(st.storage_root()),
                "beacon_root": hex::encode(beacon_sum.beacon_root()),
                "beacon_epoch": beacon_sum.latest_epoch,
                "beacon_stalled": beacon_sum.latest_stalled,
                "providers": st.providers.len(),
                "active_sectors": active_sectors,
                "faulty_sectors": faulty_sectors,
                "terminated_sectors": terminated_sectors,
                "pending_liabilities_count": st.pending_liabilities.len(),
                "total_rewards_matured": st.total_rewards_matured.to_string(),
                "total_liabilities_cancelled": st.total_liabilities_cancelled.to_string(),
            }))
        })
        .await
        {
            Ok(v) => {
                if want_sectors {
                    *policy.storage_sectors_cache.lock().unwrap() =
                        Some((tip_h, q_offset, q_limit, v.clone()));
                } else {
                    *policy.storage_status_cache.lock().unwrap() = Some((tip_h, v.clone()));
                }
                json_response(StatusCode::OK, v)
            }
            Err((_, e)) => json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": e })),
        };
    }

    if method == Method::GET && path == "/archive/segments" {
        let node_c = node.clone();
        let q_offset: usize = query
            .split('&')
            .find_map(|p| p.strip_prefix("offset=").and_then(|v| v.parse().ok()))
            .unwrap_or(0);
        let q_limit: usize = query
            .split('&')
            .find_map(|p| p.strip_prefix("limit=").and_then(|v| v.parse().ok()))
            .unwrap_or(100)
            .clamp(1, 200);
        return match run_blocking_rpc(&policy, move || {
            let provider = node_c.provider().clone();
            let arch = crate::archive_service::ArchiveService::new(provider.clone())
                .load_state()
                .map_err(|e| (-32603, format!("archive state load failed: {e}")))?;
            let por = crate::por::PorAuditEngine::new(provider)
                .load_state()
                .map_err(|e| (-32603, format!("por state load failed: {e}")))?;
            Ok(json!({
                "archive_manifest_root": hex::encode(arch.archive_manifest_root()),
                "highest_packaged_height": arch.highest_packaged_height,
                "highest_prunable_height": arch.highest_prunable_height,
                "segment_count": arch.segments.len(),
                "offset": q_offset,
                "limit": q_limit,
                "por_passed_audits": por.verified_passed_audits,
                "por_failed_audits": por.verified_failed_audits,
                "por_open_appeals": por.appeals.len(),
                "segments": arch.segments.values().skip(q_offset).take(q_limit).map(|s| json!({
                    "segment_id": hex::encode(s.segment_id),
                    "start_height": s.start_height,
                    "end_height": s.end_height,
                    "compressed_len": s.compressed_len,
                    "confirmed_shards": s.confirmed_shard_count(),
                    "safe_to_prune": s.is_safe_to_prune(),
                    "pruned_local": s.pruned_local,
                    "manifest_hash": hex::encode(s.manifest_hash),
                })).collect::<Vec<_>>(),
            }))
        })
        .await
        {
            Ok(v) => json_response(StatusCode::OK, v),
            Err((_, e)) => json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": e })),
        };
    }

    if method == Method::GET && path == "/prover/status" {
        let node_c = node.clone();
        let q_offset: usize = query
            .split('&')
            .find_map(|p| p.strip_prefix("offset=").and_then(|v| v.parse().ok()))
            .unwrap_or(0);
        let q_limit: usize = query
            .split('&')
            .find_map(|p| p.strip_prefix("limit=").and_then(|v| v.parse().ok()))
            .unwrap_or(100)
            .clamp(1, 200);
        return match run_blocking_rpc(&policy, move || {
            let st = crate::prover_network::ProverNetworkEngine::new(node_c.provider().clone())
                .load_state()
                .map_err(|e| (-32603, format!("prover state load failed: {e}")))?;
            Ok(json!({
                "current_epoch": st.current_epoch,
                "escrow_balance": st.escrow_balance.to_string(),
                "total_seals_verified": st.total_seals_verified,
                "total_proof_weight_verified": st.total_proof_weight_verified,
                "total_escrow_paid": st.total_escrow_paid.to_string(),
                "epoch_seals_count": st.epoch_seal_count.max(st.epoch_seals.len() as u64),
                "sealed_batch_queue_len": node_c.sealed_batch_queue_len(),
                "recent_block_timings": node_c.recent_block_timings(),
                "offset": q_offset,
                "limit": q_limit,
                "escrow_credits_by_payout": st.escrow_credits_by_payout.iter()
                    .skip(q_offset)
                    .take(q_limit)
                    .map(|(k, v)| (k.clone(), v.to_string()))
                    .collect::<std::collections::BTreeMap<_, _>>(),
            }))
        })
        .await
        {
            Ok(v) => json_response(StatusCode::OK, v),
            Err((_, e)) => json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": e })),
        };
    }

    if method == Method::GET && path.starts_with("/custody/") {
        if ensure_rpc_ready(&node, &policy).is_err() {
            return rest_quorum_not_ready();
        }
        let rest = &path["/custody/".len()..];
        let (addr_str, maybe_bucket) = match rest.split_once("/bucket/") {
            Some((a, b)) => (a, Some(b)),
            None => (rest.trim_end_matches('/'), None),
        };
        let addr = match parse_address_flexible(addr_str) {
            Ok(a) => a,
            Err(e) => return json_response(StatusCode::BAD_REQUEST, json!({ "error": e })),
        };
        let target_height = match parse_query_height(&query, node.latest_height()) {
            Ok(h) => h,
            Err(e) => return json_response(StatusCode::BAD_REQUEST, json!({ "error": e })),
        };
        if let Some(bucket_hex) = maybe_bucket {
            let bucket_id = match parse_hash32(bucket_hex) {
                Ok(b) => b,
                Err(e) => return json_response(StatusCode::BAD_REQUEST, json!({ "error": e })),
            };
            let node_c = node.clone();
            return match run_blocking_rpc(&policy, move || {
                match node_c.get_custody_bucket_at(&addr, &bucket_id, target_height) {
                    Ok((Some(b), h)) => Ok(json!({
                        "contract": addr.to_bech32m(),
                        "bucket_id": hex::encode(b.bucket_id),
                        "exists": true,
                        "epoch": b.epoch,
                        "owner_id": hex::encode(b.owner_id),
                        "beneficiary_id": hex::encode(b.beneficiary_id),
                        "balance": b.balance.to_string(),
                        "encumbered_balance": b.encumbered_balance.to_string(),
                        "unencumbered_balance": b.unencumbered_balance().unwrap_or(0).to_string(),
                        "acceptance_expiry": b.acceptance_expiry,
                        "final_reclaim_height": b.final_reclaim_height,
                        "state": format!("{:?}", b.state),
                        "effective_state": format!("{:?}", b.effective_state(h)),
                        "height": h,
                    })),
                    Ok((None, h)) => Ok(json!({
                        "contract": addr.to_bech32m(),
                        "bucket_id": hex::encode(bucket_id),
                        "exists": false,
                        "height": h,
                    })),
                    Err(e) => Err((-32000, e.to_string())),
                }
            })
            .await
            {
                Ok(v) => json_response(StatusCode::OK, v),
                Err((_, e)) => json_response(StatusCode::BAD_REQUEST, json!({ "error": e })),
            };
        }
        let node_c = node.clone();
        return match run_blocking_rpc(&policy, move || {
            let (cs_opt, h) = node_c
                .get_custody_state_at(&addr, target_height)
                .map_err(|e| (-32000, e.to_string()))?;
            let params = node_c.active_protocol_params(h.saturating_add(1));
            let immutable_vesting = fort_state::is_fip101_vesting_contract(&addr);
            let mut cs = cs_opt.unwrap_or_default();
            if cs.custody_balance == 0 && !immutable_vesting {
                if let Ok((Some(acct), _, _)) = node_c.get_account_at(&addr, Some(h)) {
                    if acct.code_hash.is_some() && acct.balance > 0 {
                        cs.custody_balance = acct.balance;
                    }
                }
            }
            Ok(json!({
                "contract": addr.to_bech32m(),
                "custody_balance": cs.custody_balance.to_string(),
                "reserved_total": cs.reserved_total.to_string(),
                "free_balance": cs.free_balance().unwrap_or(0).to_string(),
                "active_bucket_count": cs.active_bucket_count,
                "immutable_vesting": immutable_vesting,
                "fip115_active": params.allow_fip115_custody,
                "height": h,
            }))
        })
        .await
        {
            Ok(v) => json_response(StatusCode::OK, v),
            Err((_, e)) => json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": e })),
        };
    }

    if method == Method::GET && path == "/mempool" {
        let hashes: Vec<String> = node
            .pending_tx_hashes(256)
            .into_iter()
            .map(hex::encode)
            .collect();
        return json_response(
            StatusCode::OK,
            json!({
                "count": node.mempool_len(),
                "bytes": node.mempool_bytes(),
                "tx_hashes": hashes,
            }),
        );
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
        let node_c = node.clone();
        return match run_blocking_rpc(&policy, move || {
            let (heights, total_count) = node_c
                .list_finality_certificate_heights_paged(after_height, limit)
                .map_err(|e| (-32000, e.to_string()))?;
            let next_after = heights.last().copied();
            let has_more = next_after
                .map(|last| {
                    node_c
                        .list_finality_certificate_heights_paged(last, 1)
                        .map(|(nxt, _)| !nxt.is_empty())
                        .unwrap_or(false)
                })
                .unwrap_or(false);
            Ok(json!({
                "count": total_count,
                "returned": heights.len(),
                "after": after_height,
                "limit": limit,
                "next_after": next_after,
                "has_more": has_more,
                "heights": heights,
            }))
        })
        .await
        {
            Ok(v) => json_response(StatusCode::OK, v),
            Err((_, e)) => json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": e })),
        };
    }

    if method == Method::GET && path == "/finality/latest" {
        let node_c = node.clone();
        return match run_blocking_rpc(&policy, move || {
            Ok(node_c
                .latest_finality_certificate()
                .map(finality_cert_to_rpc_json))
        })
        .await
        {
            Ok(Some(v)) => json_response(StatusCode::OK, v),
            Ok(None) => json_response(
                StatusCode::NOT_FOUND,
                json!({ "error": "no multi-validator finality certificate recorded yet" }),
            ),
            Err((_, e)) => json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": e })),
        };
    }

    if method == Method::GET && path.starts_with("/finality/at/") {
        let h_str = &path["/finality/at/".len()..];
        let Ok(min_height) = h_str.parse::<u64>() else {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "error": "invalid block height" }),
            );
        };
        let node_c = node.clone();
        return match run_blocking_rpc(&policy, move || {
            Ok(node_c
                .get_nearest_finality_certificate(min_height)
                .map(finality_cert_to_rpc_json))
        })
        .await
        {
            Ok(Some(v)) => json_response(StatusCode::OK, v),
            Ok(None) => json_response(
                StatusCode::NOT_FOUND,
                json!({ "error": "no finality certificate found at or above height" }),
            ),
            Err((_, e)) => json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": e })),
        };
    }

    if method == Method::GET && path.starts_with("/finality/") {
        let h_str = &path["/finality/".len()..];
        let Ok(height) = h_str.parse::<u64>() else {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "error": "invalid block height" }),
            );
        };
        let node_c = node.clone();
        return match run_blocking_rpc(&policy, move || {
            Ok(node_c
                .get_finality_certificate(height)
                .map(finality_cert_to_rpc_json))
        })
        .await
        {
            Ok(Some(v)) => json_response(StatusCode::OK, v),
            Ok(None) => json_response(
                StatusCode::NOT_FOUND,
                json!({ "error": "finality certificate not found for height" }),
            ),
            Err((_, e)) => json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": e })),
        };
    }

    // O(1) nullifier spent check so shielded wallets filter out spent notes privately!
    if method == Method::GET && path.starts_with("/nullifier/") {
        let nf_hex = path["/nullifier/".len()..].trim_start_matches("0x").to_string();
        let Ok(raw) = hex::decode(&nf_hex) else {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "error": "invalid nullifier hex" }),
            );
        };
        let Ok(nf): Result<[u8; 32], _> = raw.try_into() else {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "error": "nullifier must be 32 bytes" }),
            );
        };
        let node_c = node.clone();
        let res = run_blocking_rpc(&policy, move || {
            let spent = node_c
                .provider()
                .has_nullifier(&nf)
                .map_err(|e| (-32000, e.to_string()))?;
            Ok(json!({ "nullifier": nf_hex, "spent": spent }))
        })
        .await;
        if policy.require_quorum_readiness && !node.rpc_ready() {
            return rest_quorum_not_ready();
        }
        return match res {
            Ok(v) => {
                let mut resp = json_response(StatusCode::OK, v);
                resp.headers_mut().insert(
                    "x-fortitude-privacy-warning",
                    http::HeaderValue::from_static(
                        "direct-nullifier-lookup-reveals-query-to-rpc-operator; prefer-local-sync",
                    ),
                );
                resp
            }
            Err((_, e)) => json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": e })),
        };
    }

    // Batch block range fetch: `GET /blocks?from=<h>&to=<h>&limit=<n>&witnesses=false`
    if method == Method::GET && path == "/blocks" {
        let mut from = 1u64;
        let mut from_unfinalized_empty = false;
        let mut to_opt: Option<u64> = None;
        let mut limit_opt: Option<usize> = None;
        // Default to `include_witnesses = false` to avoid unbounded STARK witness amplification (`[RPC-02]`).
        let mut include_witnesses = false;
        let mut nullifiers_only = false;
        let req_quorum = policy.require_quorum_readiness;
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == "from" {
                    match resolve_block_tag_str(&node, req_quorum, v) {
                        Ok(h) => {
                            if is_finalized_tag_str(v) && h == 0 {
                                from_unfinalized_empty = true;
                                from = 0;
                            } else {
                                from_unfinalized_empty = false;
                                from = h.max(1);
                            }
                        }
                        Err(e) => return json_response(StatusCode::BAD_REQUEST, json!({ "error": e })),
                    }
                } else if k == "to" {
                    match resolve_block_tag_str(&node, req_quorum, v) {
                        Ok(h) => to_opt = Some(h),
                        Err(e) => return json_response(StatusCode::BAD_REQUEST, json!({ "error": e })),
                    }
                } else if k == "limit" {
                    match v.parse::<usize>() {
                        Ok(n) if n > 0 => limit_opt = Some(n),
                        _ => {
                            return json_response(
                                StatusCode::BAD_REQUEST,
                                json!({ "error": format!("invalid limit parameter: {v}") }),
                            );
                        }
                    }
                } else if k == "witnesses" {
                    include_witnesses = v == "true" || v == "1";
                } else if k == "fields" {
                    if v == "nullifiers" {
                        nullifiers_only = true;
                    } else if !v.is_empty() {
                        return json_response(
                            StatusCode::BAD_REQUEST,
                            json!({ "error": format!("unsupported fields projection: {v}") }),
                        );
                    }
                }
            }
        }
        if from_unfinalized_empty {
            return json_response(
                StatusCode::OK,
                json!({ "from": 0, "to": 0, "count": 0, "blocks": [] }),
            );
        }
        let tip = effective_tip_height(&node, req_quorum);
        let default_span = limit_opt.unwrap_or(20).saturating_sub(1) as u64;
        let to = to_opt
            .unwrap_or_else(|| from.saturating_add(default_span))
            .min(tip);
        if to < from {
            return json_response(
                StatusCode::OK,
                json!({ "from": from, "to": to, "count": 0, "blocks": [] }),
            );
        }
        let range_len = (to - from + 1) as usize;
        let max_range = if nullifiers_only {
            MAX_NULLIFIER_BLOCKS_RANGE
        } else {
            MAX_BLOCKS_BATCH_RANGE
        };
        if range_len > max_range {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "error": format!("block batch exceeds maximum of {max_range} blocks") }),
            );
        }
        if !nullifiers_only && include_witnesses && range_len > MAX_WITNESS_BLOCKS_RANGE {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "error": format!("witnesses=true is only permitted for ranges of at most {MAX_WITNESS_BLOCKS_RANGE} blocks") }),
            );
        }
        let node_c = node.clone();
        // `NETWORK-004`: Stream blocks directly into a hard-capped `LimitedWriter(MAX_RPC_RESPONSE_BYTES)`!
        return match run_blocking_rpc(&policy, move || {
            let fh = node_c.finalized_height();
            let mut blocks_buf = LimitedWriter::new(MAX_RPC_RESPONSE_BYTES);
            let mut count = 0usize;
            if blocks_buf.write_raw(b"[").is_err() {
                return Err((413, "response too large".to_string()));
            }
            for h in from..=to {
                if nullifiers_only {
                    // `NETWORK-002`: Serve committed nullifiers from lightweight per-height index
                    // (filtering out rejected `gas_paid == 0` txs and avoiding full-block STARK
                    // witness deserialization on cached heights!).
                    if req_quorum && h > fh {
                        continue;
                    }
                    if let Some(committed_nfs) = node_c.get_committed_nullifiers_for_height(h) {
                        if count > 0 && blocks_buf.write_raw(b",").is_err() {
                            return Err((413, "response too large".to_string()));
                        }
                        let nfs: Vec<String> = committed_nfs
                            .iter()
                            .map(|nf| format!("0x{}", hex::encode(nf)))
                            .collect();
                        let entry = json!({
                            "height": h,
                            "nullifiers": nfs,
                        });
                        if serde_json::to_writer(&mut blocks_buf, &entry).is_err() {
                            return Err((413, "response too large".to_string()));
                        }
                        count += 1;
                    }
                } else if let Some(blk) = get_visible_block(&node_c, req_quorum, h) {
                    if count > 0 && blocks_buf.write_raw(b",").is_err() {
                        return Err((413, "response too large".to_string()));
                    }
                    if write_block_json_capped(&mut blocks_buf, &blk, include_witnesses, Some(fh)).is_err() {
                        return Err((413, "response too large".to_string()));
                    }
                    count += 1;
                }
            }
            if blocks_buf.write_raw(b"]").is_err() {
                return Err((413, "response too large".to_string()));
            }
            let prefix = format!("{{\"from\":{from},\"to\":{to},\"count\":{count},\"blocks\":");
            let mut final_w = LimitedWriter::new(MAX_RPC_RESPONSE_BYTES);
            if final_w.write_raw(prefix.as_bytes()).is_err()
                || final_w.write_raw(&blocks_buf.into_vec()).is_err()
                || final_w.write_raw(b"}").is_err()
            {
                return Err((413, "response too large".to_string()));
            }
            Ok(final_w.into_vec())
        })
        .await
        {
            Ok(bytes) => raw_json_response(StatusCode::OK, bytes),
            Err((413, _)) => json_response(StatusCode::PAYLOAD_TOO_LARGE, json!({ "error": "response too large" })),
            Err((_, msg)) => json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": msg })),
        };
    }

    if method == Method::GET && path.starts_with("/block-header/") {
        let h_str = &path["/block-header/".len()..];
        let req_quorum = policy.require_quorum_readiness;
        let height = match resolve_block_tag_str(&node, req_quorum, h_str) {
            Ok(h) => h,
            Err(_) => {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": "invalid block height" }),
                );
            }
        };
        let node_c = node.clone();
        return match run_blocking_rpc(&policy, move || {
            Ok(get_visible_block(&node_c, req_quorum, height)
                .map(|blk| serde_json::to_value(blk.header).unwrap()))
        })
        .await
        {
            Ok(Some(v)) => json_response(StatusCode::OK, v),
            Ok(None) => json_response(StatusCode::NOT_FOUND, json!({ "error": "block not found" })),
            Err((_, msg)) => json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": msg })),
        };
    }

    // Block lookup by canonical 32-byte header hash: `GET /block/hash/{hash}?witnesses=false`
    // `NETWORK-004`: Stream directly through `write_block_json_capped` (ZERO 40× DOM blowup)!
    if method == Method::GET && path.starts_with("/block/hash/") {
        let hash_hex = &path["/block/hash/".len()..];
        let hash = match parse_hash32(hash_hex) {
            Ok(h) => h,
            Err(e) => return json_response(StatusCode::BAD_REQUEST, json!({ "error": e })),
        };
        let include_witnesses = !query.split('&').any(|p| p == "witnesses=false");
        let req_quorum = policy.require_quorum_readiness;
        let node_c = node.clone();
        return match run_blocking_rpc(&policy, move || {
            let Some(blk) = get_visible_block_by_hash(&node_c, req_quorum, &hash) else {
                return Ok(None);
            };
            let fin_h = node_c.finalized_height();
            match serialize_block_capped_bytes(&blk, include_witnesses, Some(fin_h)) {
                Ok(bytes) => Ok(Some(bytes)),
                Err(()) => Err((
                    -32001,
                    "block response exceeds MAX_RPC_RESPONSE_BYTES; retry with ?witnesses=false"
                        .to_string(),
                )),
            }
        })
        .await
        {
            Ok(Some(bytes)) => raw_json_response(StatusCode::OK, bytes),
            Ok(None) => json_response(StatusCode::NOT_FOUND, json!({ "error": "block not found" })),
            Err((-32001, msg)) => {
                json_response(StatusCode::PAYLOAD_TOO_LARGE, json!({ "error": msg }))
            }
            Err((_, msg)) => {
                json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": msg }))
            }
        };
    }

    // All receipts for a block: `GET /block/{height|tag}/receipts` (streamed directly to capped JSON, `NETWORK-006`)
    if method == Method::GET && path.starts_with("/block/") && path.ends_with("/receipts") {
        let mid = &path["/block/".len()..path.len() - "/receipts".len()];
        let req_quorum = policy.require_quorum_readiness;
        let height = match resolve_block_tag_str(&node, req_quorum, mid) {
            Ok(h) => h,
            Err(e) => return json_response(StatusCode::BAD_REQUEST, json!({ "error": e })),
        };
        let node_c = node.clone();
        return match run_blocking_rpc(&policy, move || {
            let Some(blk) = get_visible_block(&node_c, req_quorum, height) else {
                return Ok(None);
            };
            #[derive(Serialize)]
            struct RestBlockReceipts<'a> {
                block_height: u64,
                block_hash: String,
                timestamp_ms: u64,
                finalized: bool,
                count: usize,
                receipts: &'a [crate::types::TxReceipt],
                deferred_receipts: &'a [fort_state::DeferredExecutionReceipt],
                decoded_logs: Vec<DecodedLog>,
            }
            let block_hash = hex::encode(blk.header.block_hash());
            let decoded_logs = collect_block_and_deferred_logs(&node_c, &blk, &LogFilter::default());
            let deferred_receipts = node_c
                .provider()
                .get_deferred_receipts_for_height(blk.header.height)
                .unwrap_or_default();
            let payload = RestBlockReceipts {
                block_height: blk.header.height,
                block_hash,
                timestamp_ms: blk.header.timestamp_ms,
                finalized: blk.header.height <= node_c.finalized_height(),
                count: blk.receipts.len(),
                receipts: &blk.receipts,
                deferred_receipts: &deferred_receipts,
                decoded_logs,
            };
            stream_json_hex_capped(&payload, MAX_RPC_RESPONSE_BYTES)
                .map(Some)
                .map_err(|e| (-32001, e))
        })
        .await
        {
            Ok(Some(raw_bytes)) => raw_json_response(StatusCode::OK, raw_bytes),
            Ok(None) => json_response(StatusCode::NOT_FOUND, json!({ "error": "block not found" })),
            Err((-32001, msg)) => json_response(StatusCode::PAYLOAD_TOO_LARGE, json!({ "error": msg })),
            Err((_, msg)) => json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": msg })),
        };
    }

    if method == Method::GET && path.starts_with("/block/") {
        let h_str = &path["/block/".len()..];
        let req_quorum = policy.require_quorum_readiness;
        let height = match resolve_block_tag_str(&node, req_quorum, h_str) {
            Ok(h) => h,
            Err(_) => {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": "invalid block height" }),
                );
            }
        };
        let omit_witnesses = query.split('&').any(|p| p == "witnesses=false");
        let header_only = query.split('&').any(|p| p == "header_only=true");
        let node_c = node.clone();
        // `NETWORK-004`: Stream full block JSON through `LimitedWriter(MAX_RPC_RESPONSE_BYTES)` without 40× DOM blowup!
        return match run_blocking_rpc(&policy, move || {
            let Some(blk) = get_visible_block(&node_c, req_quorum, height) else {
                return Ok(None);
            };
            if header_only {
                let block_hash = format!("0x{}", hex::encode(blk.header.block_hash()));
                let finalized = blk.header.height <= node_c.finalized_height();
                let tx_count = blk.txs.len();
                let receipt_count = blk.receipts.len();
                let seal_count = blk.all_batch_seals().map(|s| s.len()).unwrap_or(0);
                let v = json!({
                    "header": hexify_rpc_bytes(serde_json::to_value(&blk.header).unwrap_or_else(|_| json!({}))),
                    "block_hash": block_hash,
                    "finalized": finalized,
                    "tx_count": tx_count,
                    "receipt_count": receipt_count,
                    "seal_count": seal_count,
                });
                let bytes = serde_json::to_vec(&v).unwrap_or_else(|_| b"{}".to_vec());
                return Ok(Some(bytes));
            }
            match serialize_block_capped_bytes(&blk, !omit_witnesses, None) {
                Ok(bytes) => Ok(Some(bytes)),
                Err(()) => Err((413, "response too large".to_string())),
            }
        })
        .await
        {
            Ok(Some(bytes)) => raw_json_response(StatusCode::OK, bytes),
            Ok(None) => json_response(StatusCode::NOT_FOUND, json!({ "error": "block not found" })),
            Err((413, _)) => json_response(StatusCode::PAYLOAD_TOO_LARGE, json!({ "error": "response too large" })),
            Err((_, msg)) => json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": msg })),
        };
    }

    // Transaction lookup by hash: `GET /tx/{hash}?witnesses=false`
    if method == Method::GET && path.starts_with("/tx/") {
        let hash_hex = &path["/tx/".len()..];
        let arr = match parse_hash32(hash_hex) {
            Ok(h) => h,
            Err(e) => return json_response(StatusCode::BAD_REQUEST, json!({ "error": e })),
        };
        let include_witness = !query.split('&').any(|p| p == "witnesses=false");
        let req_quorum = policy.require_quorum_readiness;
        let node_c = node.clone();
        return match run_blocking_rpc(&policy, move || {
            if let Some((block, idx, receipt)) = get_visible_tx_by_hash(&node_c, req_quorum, &arr) {
                return Ok((
                    StatusCode::OK,
                    build_tx_lookup_value(&node_c, &block, idx, &receipt, include_witness),
                ));
            }
            if node_c.is_tx_pending(&arr) {
                return Ok((
                    StatusCode::OK,
                    json!({
                        "tx_hash": hex::encode(arr),
                        "status": "pending",
                        "finalized": false,
                    }),
                ));
            }
            if !node_c.is_history_complete() {
                return Ok((
                    StatusCode::SERVICE_UNAVAILABLE,
                    json!({
                        "error": "historical transactions are still syncing",
                        "status": "history_syncing",
                        "history_synced_floor": node_c.history_synced_floor(),
                    }),
                ));
            }
            Ok((
                StatusCode::NOT_FOUND,
                json!({ "error": "transaction not found" }),
            ))
        })
        .await
        {
            Ok((st, val)) => json_response(st, val),
            Err((_, msg)) => json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": msg })),
        };
    }

    // Structured event / log query: `GET /logs?from_block=&to_block=&block_hash=&address=&event=&topic0=&limit=`
    if method == Method::GET && path == "/logs" {
        let mut from_block_opt: Option<u64> = None;
        let mut from_unfinalized_empty = false;
        let mut to_block_opt: Option<u64> = None;
        let mut block_hash_opt: Option<[u8; 32]> = None;
        let mut filter = LogFilter::default();
        let mut limit = 500usize;
        let req_quorum = policy.require_quorum_readiness;
        for pair in query.split('&') {
            if let Some((k, raw_v)) = pair.split_once('=') {
                if raw_v.is_empty() {
                    continue;
                }
                let decoded_v = match percent_decode(raw_v) {
                    Ok(v) => v,
                    Err(e) => return json_response(StatusCode::BAD_REQUEST, json!({ "error": e })),
                };
                let v = decoded_v.as_str();
                match k {
                    "from_block" | "fromBlock" => match resolve_block_tag_str(&node, req_quorum, v) {
                        Ok(h) => {
                            from_unfinalized_empty = is_finalized_tag_str(v) && h == 0;
                            from_block_opt = Some(h);
                        }
                        Err(e) => return json_response(StatusCode::BAD_REQUEST, json!({ "error": e })),
                    },
                    "to_block" | "toBlock" => match resolve_block_tag_str(&node, req_quorum, v) {
                        Ok(h) => to_block_opt = Some(h),
                        Err(e) => return json_response(StatusCode::BAD_REQUEST, json!({ "error": e })),
                    },
                    "block_hash" | "blockHash" => match parse_hash32(v) {
                        Ok(h) => block_hash_opt = Some(h),
                        Err(e) => return json_response(StatusCode::BAD_REQUEST, json!({ "error": e })),
                    },
                    "address" => {
                        let mut set = filter.addresses.take().unwrap_or_default();
                        for part in v.split(',') {
                            if !part.trim().is_empty() {
                                match parse_address_flexible(part) {
                                    Ok(a) => {
                                        set.insert(a);
                                    }
                                    Err(e) => {
                                        return json_response(
                                            StatusCode::BAD_REQUEST,
                                            json!({ "error": e }),
                                        );
                                    }
                                }
                            }
                        }
                        if !set.is_empty() {
                            filter.addresses = Some(set);
                        }
                    }
                    "event" | "event_name" => {
                        filter.event_name = Some(v.to_string());
                    }
                    "topic0" => match parse_hash32(v) {
                        Ok(h) => {
                            let mut set = filter.topic0s.take().unwrap_or_default();
                            set.insert(h);
                            filter.topic0s = Some(set);
                        }
                        Err(e) => return json_response(StatusCode::BAD_REQUEST, json!({ "error": e })),
                    },
                    "limit" => {
                        limit = v.parse().unwrap_or(500).clamp(1, MAX_LOGS_RESULT_COUNT);
                    }
                    _ => {}
                }
            }
        }
        let node_c = node.clone();
        if let Some(bh) = block_hash_opt {
            return match run_blocking_rpc(&policy, move || {
                let Some(blk) = get_visible_block_by_hash(&node_c, req_quorum, &bh) else {
                    return Ok((
                        StatusCode::NOT_FOUND,
                        json!({ "error": "block not found" }),
                    ));
                };
                let mut logs = collect_block_and_deferred_logs(&node_c, &blk, &filter);
                let truncated = logs.len() > limit;
                logs.truncate(limit);
                Ok((
                    StatusCode::OK,
                    json!({
                        "from_block": blk.header.height,
                        "to_block": blk.header.height,
                        "block_hash": hex::encode(bh),
                        "count": logs.len(),
                        "truncated": truncated,
                        "logs": logs,
                    }),
                ))
            })
            .await
            {
                Ok((st, val)) => json_response(st, val),
                Err((_, msg)) => json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": msg })),
            };
        }
        if from_unfinalized_empty || to_block_opt == Some(0) {
            return json_response(
                StatusCode::OK,
                json!({
                    "from_block": 0,
                    "to_block": 0,
                    "count": 0,
                    "truncated": false,
                    "logs": [],
                }),
            );
        }
        let tip = effective_tip_height(&node, req_quorum);
        let to_block = to_block_opt.unwrap_or(tip).min(tip);
        let from_block = from_block_opt
            .unwrap_or_else(|| to_block.saturating_sub(99).max(1));
        return match run_blocking_rpc(&policy, move || {
            match query_logs_range(&node_c, tip, from_block, to_block, &filter, limit) {
                Ok((logs, truncated)) => Ok((
                    StatusCode::OK,
                    json!({
                        "from_block": from_block,
                        "to_block": to_block,
                        "count": logs.len(),
                        "truncated": truncated,
                        "logs": logs,
                    }),
                )),
                Err(e) => Ok((StatusCode::BAD_REQUEST, json!({ "error": e }))),
            }
        })
        .await
        {
            Ok((st, val)) => json_response(st, val),
            Err((_, msg)) => json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": msg })),
        };
    }

    if method == Method::GET && path.starts_with("/receipt/") {
        let hash_hex = path["/receipt/".len()..].trim_start_matches("0x");
        let Ok(bytes) = hex::decode(hash_hex) else {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "error": "invalid tx hash hex" }),
            );
        };
        let Ok(arr) = <[u8; 32]>::try_from(bytes) else {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "error": "tx hash must be 32 bytes" }),
            );
        };
        let req_quorum = policy.require_quorum_readiness;
        let node_c = node.clone();
        return match run_blocking_rpc(&policy, move || {
            Ok(match get_visible_receipt(&node_c, req_quorum, &arr) {
                Some(r) => (StatusCode::OK, serde_json::to_value(r).unwrap()),
                None if !node_c.is_history_complete() => (
                    StatusCode::SERVICE_UNAVAILABLE,
                    json!({
                        "error": "historical receipts are still syncing",
                        "status": "history_syncing",
                        "history_synced_floor": node_c.history_synced_floor()
                    }),
                ),
                None => (
                    StatusCode::NOT_FOUND,
                    json!({ "error": "receipt not found" }),
                ),
            })
        })
        .await
        {
            Ok((st, val)) => json_response(st, val),
            Err((_, msg)) => json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": msg })),
        };
    }

    if method == Method::GET && path.starts_with("/tx-status/") {
        let hash_hex = path["/tx-status/".len()..].trim_start_matches("0x");
        let Ok(bytes) = hex::decode(hash_hex) else {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "error": "invalid tx hash hex" }),
            );
        };
        let Ok(arr) = <[u8; 32]>::try_from(bytes) else {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "error": "tx hash must be 32 bytes" }),
            );
        };
        let req_quorum = policy.require_quorum_readiness;
        let node_c = node.clone();
        return match run_blocking_rpc(&policy, move || {
            if let Some(r) = get_visible_receipt(&node_c, req_quorum, &arr) {
                let state = if !r.success {
                    "failed"
                } else if r.block_height <= node_c.finalized_height() {
                    "finalized"
                } else {
                    "included"
                };
                return Ok(json!({ "status": state, "receipt": r }));
            }
            if node_c.is_tx_pending(&arr) {
                return Ok(json!({ "status": "pending" }));
            }
            if !node_c.is_history_complete() {
                return Ok(json!({
                    "status": "history_syncing",
                    "history_synced_floor": node_c.history_synced_floor()
                }));
            }
            Ok(json!({ "status": "unknown" }))
        })
        .await
        {
            Ok(val) => json_response(StatusCode::OK, val),
            Err((_, msg)) => json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": msg })),
        };
    }

    if method == Method::POST && path == "/upgrade-vote" {
        if node.trusted_validators().is_empty() {
            return json_response(
                StatusCode::FORBIDDEN,
                json!({ "error": "upgrade votes require a configured trusted_validators roster" }),
            );
        }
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
        let node_c = node.clone();
        let vote_c = vote.clone();
        let inserted = match run_blocking_rpc(&policy, move || {
            node_c
                .record_readiness_vote(vote_c)
                .map_err(|e| (-32000, e.to_string()))
        })
        .await
        {
            Ok(inserted) => inserted,
            Err((_, msg)) => return json_response(StatusCode::BAD_REQUEST, json!({ "error": msg })),
        };
        if inserted {
            for peer in &policy.upstream_sync_peers {
                let _ = relay_upgrade_vote_to_peer(peer, &vote).await;
            }
        }
        return json_response(StatusCode::ACCEPTED, json!({ "ok": true, "inserted": inserted }));
    }

    if method == Method::GET && path.starts_with("/account/") {
        let addr_str = &path["/account/".len()..];
        let Ok(addr) = parse_address_flexible(addr_str) else {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "error": "invalid address" }),
            );
        };
        let target_height = match parse_query_height(&query, node.latest_height()) {
            Ok(h) => h,
            Err(e) => return json_response(StatusCode::BAD_REQUEST, json!({ "error": e })),
        };
        let node_c = node.clone();
        let res = run_blocking_rpc(&policy, move || {
            let (acct, _, _) = node_c
                .get_account_at(&addr, target_height)
                .map_err(|e| (-32000, e.to_string()))?;
            serde_json::to_value(acct).map_err(|e| (-32000, e.to_string()))
        })
        .await;
        if policy.require_quorum_readiness && !node.rpc_ready() {
            return rest_quorum_not_ready();
        }
        return match res {
            Ok(v) => json_response(StatusCode::OK, v),
            Err((_, e)) => json_response(StatusCode::BAD_REQUEST, json!({ "error": e })),
        };
    }

    // Contract bytecode, storage mode & FIP-1967 proxy inspection: `GET /code/{addr}[?height=H]`
    if method == Method::GET && path.starts_with("/code/") {
        let addr_str = &path["/code/".len()..];
        let Ok(addr) = parse_address_flexible(addr_str) else {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "error": "invalid contract address" }),
            );
        };
        let target_height = match parse_query_height(&query, node.latest_height()) {
            Ok(h) => h,
            Err(e) => return json_response(StatusCode::BAD_REQUEST, json!({ "error": e })),
        };
        let node_c = node.clone();
        let res = run_blocking_rpc(&policy, move || {
            build_code_info_value_at(&node_c, &addr, target_height).map_err(|e| (-32000, e))
        })
        .await;
        if policy.require_quorum_readiness && !node.rpc_ready() {
            return rest_quorum_not_ready();
        }
        return match res {
            Ok(v) => json_response(StatusCode::OK, v),
            Err((_, e)) => json_response(StatusCode::BAD_REQUEST, json!({ "error": e })),
        };
    }

    // Sparse Merkle Proofs (atomic snapshot — `[RPC-05]`): `GET /proof/account/{addr}` & `GET /proof/storage/{addr}/{key_hex}`
    if method == Method::GET && path.starts_with("/proof/account/") {
        let addr_str = &path["/proof/account/".len()..];
        let Ok(addr) = parse_address_flexible(addr_str) else {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "error": "invalid address" }),
            );
        };
        let node_c = node.clone();
        let res = run_blocking_rpc(&policy, move || {
            let (height, roots, acct, proof, _) = node_c
                .provider()
                .snapshot_account_proof(&addr, &[])
                .map_err(|e| (-32000, e.to_string()))?;
            Ok(json!({
                "address": addr.to_bech32m(),
                "height": height,
                "state_root": hex::encode(roots.state_root),
                "accounts_root": hex::encode(roots.accounts_root),
                "account": acct,
                "proof": format_smt_proof(proof),
            }))
        })
        .await;
        if policy.require_quorum_readiness && !node.rpc_ready() {
            return rest_quorum_not_ready();
        }
        return match res {
            Ok(v) => json_response(StatusCode::OK, v),
            Err((_, e)) => json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": e })),
        };
    }

    if method == Method::GET && path.starts_with("/proof/storage/") {
        let rest = &path["/proof/storage/".len()..];
        let mut parts = rest.splitn(2, '/');
        let (Some(addr_s), Some(key_hex)) = (parts.next(), parts.next()) else {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "error": "expected /proof/storage/<addr>/<key_hex>" }),
            );
        };
        let Ok(addr) = parse_address_flexible(addr_s) else {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "error": "invalid contract address" }),
            );
        };
        let Ok(key_bytes) = hex::decode(key_hex.trim_start_matches("0x")) else {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "error": "invalid key hex" }),
            );
        };
        let node_c = node.clone();
        let res = run_blocking_rpc(&policy, move || {
            let keys = [key_bytes.clone()];
            let (height, roots, acct, _, storage_entries) = node_c
                .provider()
                .snapshot_account_proof(&addr, &keys)
                .map_err(|e| (-32000, e.to_string()))?;
            let (_, val, proof) = storage_entries
                .into_iter()
                .next()
                .unwrap_or((key_bytes.clone(), None, None));
            Ok(json!({
                "address": addr.to_bech32m(),
                "key_hex": hex::encode(&key_bytes),
                "value_hex": val.map(hex::encode),
                "height": height,
                "state_root": hex::encode(roots.state_root),
                "accounts_root": hex::encode(roots.accounts_root),
                "storage_root": hex::encode(acct.storage_root),
                "proof": format_smt_proof(proof),
            }))
        })
        .await;
        if policy.require_quorum_readiness && !node.rpc_ready() {
            return rest_quorum_not_ready();
        }
        return match res {
            Ok(v) => json_response(StatusCode::OK, v),
            Err((_, e)) => json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": e })),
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
        let Ok(addr) = parse_address_flexible(addr_s) else {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "error": "invalid contract address" }),
            );
        };
        let Ok(key_bytes) = hex::decode(key_hex.trim_start_matches("0x")) else {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "error": "invalid key hex" }),
            );
        };
        let target_height = match parse_query_height(&query, node.latest_height()) {
            Ok(h) => h,
            Err(e) => return json_response(StatusCode::BAD_REQUEST, json!({ "error": e })),
        };
        let node_c = node.clone();
        let res = run_blocking_rpc(&policy, move || {
            if let Some(req_h) = target_height {
                let (val, height, state_root) = node_c
                    .get_storage_at(&addr, &key_bytes, Some(req_h))
                    .map_err(|e| (-32000, e.to_string()))?;
                Ok(json!({
                    "value_hex": val.map(hex::encode),
                    "height": height,
                    "state_root": hex::encode(state_root),
                }))
            } else {
                let (height, roots, val) = node_c
                    .provider()
                    .snapshot_storage_slot(&addr, &key_bytes)
                    .map_err(|e| (-32000, e.to_string()))?;
                Ok(json!({
                    "value_hex": val.map(hex::encode),
                    "height": height,
                    "state_root": hex::encode(roots.state_root),
                }))
            }
        })
        .await;
        if policy.require_quorum_readiness && !node.rpc_ready() {
            return rest_quorum_not_ready();
        }
        return match res {
            Ok(v) => json_response(StatusCode::OK, v),
            Err((_, e)) => json_response(StatusCode::BAD_REQUEST, json!({ "error": e })),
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
        let node_c = node.clone();
        let res = run_blocking_rpc(&policy, move || {
            let notes = node_c
                .list_epoch_notes(epoch, from, limit)
                .map_err(|e| (-32000, e.to_string()))?;
            serde_json::to_value(notes).map_err(|e| (-32000, e.to_string()))
        })
        .await;
        if policy.require_quorum_readiness && !node.rpc_ready() {
            return rest_quorum_not_ready();
        }
        return match res {
            Ok(v) => json_response(StatusCode::OK, v),
            Err((_, e)) => json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": e })),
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
        let node_c = node.clone();
        let res = run_blocking_rpc(&policy, move || {
            let path_opt = node_c
                .historical_note_merkle_path(epoch, local_index)
                .map_err(|e| (-32000, e.to_string()))?;
            Ok(path_opt.map(|(path_obj, anchor_root)| {
                json!({
                    "epoch": epoch,
                    "anchor_root": hex::encode(anchor_root),
                    "merkle_path": path_obj,
                })
            }))
        })
        .await;
        if policy.require_quorum_readiness && !node.rpc_ready() {
            return rest_quorum_not_ready();
        }
        return match res {
            Ok(Some(v)) => json_response(StatusCode::OK, v),
            Ok(None) => json_response(
                StatusCode::NOT_FOUND,
                json!({ "error": "historical note path not found" }),
            ),
            Err((_, e)) => json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": e })),
        };
    }

    if method == Method::GET && path == "/notes" {
        let mut from = 0u64;
        let mut limit = 100usize;
        let mut compact = false;
        let mut envelope = false;
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == "from" || k == "cursor" {
                    from = v.parse().unwrap_or(0);
                } else if k == "limit" {
                    limit = v.parse().unwrap_or(100).min(1000);
                } else if k == "compact" && (v == "1" || v == "true") {
                    compact = true;
                } else if k == "envelope" && (v == "1" || v == "true") {
                    envelope = true;
                }
            }
        }
        let node_c = node.clone();
        let res = run_blocking_rpc(&policy, move || {
            let fetch_limit = if envelope { limit.saturating_add(1) } else { limit };
            let mut notes = node_c
                .list_notes(from, fetch_limit)
                .map_err(|e| (-32000, e.to_string()))?;
            let has_more = envelope && notes.len() > limit;
            if has_more {
                notes.truncate(limit);
            }
            let next_cursor = notes
                .last()
                .map(|n| n.leaf_index.saturating_add(1))
                .unwrap_or(from);
            let items = if compact {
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
                Value::Array(slim)
            } else {
                serde_json::to_value(notes).map_err(|e| (-32000, e.to_string()))?
            };
            if envelope {
                let epoch = node_c
                    .provider()
                    .get_chain_meta()
                    .map(|m| m.note_tree_epoch)
                    .unwrap_or(0);
                Ok(json!({
                    "epoch": epoch,
                    "from": from,
                    "limit": limit,
                    "next_cursor": next_cursor,
                    "has_more": has_more,
                    "notes": items,
                }))
            } else {
                Ok(items)
            }
        })
        .await;
        if policy.require_quorum_readiness && !node.rpc_ready() {
            return rest_quorum_not_ready();
        }
        return match res {
            Ok(v) => json_response(StatusCode::OK, v),
            Err((_, e)) => json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": e })),
        };
    }

    if method == Method::GET && path.starts_with("/note-path/") {
        let idx_s = &path["/note-path/".len()..];
        let Ok(idx) = idx_s.parse::<u64>() else {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "error": "invalid leaf index" }),
            );
        };
        let node_c = node.clone();
        let res = run_blocking_rpc(&policy, move || {
            let (height, note_root, path_opt) = node_c
                .provider()
                .snapshot_note_merkle_path(idx)
                .map_err(|e| (-32000, e.to_string()))?;
            Ok(path_opt.map(|p| {
                json!({
                    "height": height,
                    "note_root": hex::encode(note_root),
                    "path": p,
                })
            }))
        })
        .await;
        if policy.require_quorum_readiness && !node.rpc_ready() {
            return rest_quorum_not_ready();
        }
        return match res {
            Ok(Some(v)) => {
                let mut resp = json_response(StatusCode::OK, v);
                resp.headers_mut().insert(
                    "x-fortitude-privacy-warning",
                    http::HeaderValue::from_static(
                        "direct-note-path-lookup-reveals-leaf-index-to-rpc-operator; prefer-local-sync",
                    ),
                );
                resp
            }
            Ok(None) => json_response(
                StatusCode::NOT_FOUND,
                json!({ "error": "note leaf not found" }),
            ),
            Err((_, e)) => json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": e })),
        };
    }

    if method == Method::POST && path == "/call" {
        let collected = match collect_body_bounded(
            req.into_body(),
            512 * 1024,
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
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "error": "missing `to` contract address" }),
            );
        };
        let Ok(contract) = parse_address_flexible(to_s) else {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "error": "invalid `to` contract address" }),
            );
        };
        let data_hex = v
            .get("data_hex")
            .or_else(|| v.get("data"))
            .and_then(|x| x.as_str())
            .unwrap_or("");
        let Ok(payload) = hex::decode(data_hex.trim_start_matches("0x")) else {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "error": "invalid `data_hex`" }),
            );
        };
        if payload.len() > MAX_READONLY_CALL_PAYLOAD_BYTES {
            return json_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                json!({ "error": format!("call payload exceeds maximum {MAX_READONLY_CALL_PAYLOAD_BYTES} bytes") }),
            );
        }
        let caller_tag: [u8; 32] = match v
            .get("caller_tag_hex")
            .or_else(|| v.get("caller_tag"))
            .or_else(|| v.get("callerTag"))
            .and_then(|x| x.as_str())
        {
            Some(h) if !h.is_empty() => match parse_hash32(h) {
                Ok(arr) => arr,
                Err(_) => {
                    return json_response(
                        StatusCode::BAD_REQUEST,
                        json!({ "error": "caller_tag_hex must be 32 bytes" }),
                    );
                }
            },
            _ => [0u8; 32],
        };
        let target_height = match v
            .get("height")
            .or_else(|| v.get("block"))
            .or_else(|| v.get("block_number"))
            .or_else(|| v.get("blockNumber"))
        {
            Some(hv) => match parse_optional_block_height(Some(hv), node.latest_height()) {
                Ok(h) => h,
                Err(e) => return json_response(StatusCode::BAD_REQUEST, json!({ "error": e })),
            },
            None => match parse_query_height(&query, node.latest_height()) {
                Ok(h) => h,
                Err(e) => return json_response(StatusCode::BAD_REQUEST, json!({ "error": e })),
            },
        };
        let Ok(_call_permit) = policy.blocking_sem.clone().try_acquire_owned() else {
            return json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({ "error": "RPC call concurrency limit reached; retry shortly" }),
            );
        };
        let call_res = tokio::time::timeout(
            RPC_CALL_TIMEOUT,
            node.call_contract_readonly_at(contract, caller_tag, payload, target_height),
        )
        .await;
        if policy.require_quorum_readiness && !node.rpc_ready() {
            return rest_quorum_not_ready();
        }
        return match call_res {
            Ok(Ok((out, height, state_root))) => json_response(
                StatusCode::OK,
                json!({
                    "output_hex": hex::encode(out),
                    "caller_tag_hex": hex::encode(caller_tag),
                    "height": height,
                    "state_root": hex::encode(state_root),
                }),
            ),
            Ok(Err(e)) => json_response(StatusCode::BAD_REQUEST, json!({ "error": e.to_string() })),
            Err(_) => json_response(
                StatusCode::GATEWAY_TIMEOUT,
                json!({ "error": "contract read-only call timed out" }),
            ),
        };
    }

    if method == Method::POST && path == "/prover/submit-batch" {
        const MAX_SEALED_BATCH_HTTP_BYTES: usize = 8 * 1024 * 1024;
        // `NETWORK-006`: Charge weighted rate-limit cost (25 permits) BEFORE decoding or verifying STARKs!
        let prover_extra = clamped_permit_cost(active_limiter, 25).saturating_sub(1);
        if prover_extra > 0 && !active_limiter.try_consume_burst(bucket_key, prover_extra) {
            return rate_limited(
                active_limiter.burst_window.as_millis().div_ceil(1000) as u64,
                json!({
                    "error": "rate_limited",
                    "message": "prover batch submission rate limit exhausted",
                }),
            );
        }
        let is_binary = req
            .headers()
            .get(hyper::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|ct| ct.contains("application/octet-stream"))
            .unwrap_or(false);
        let collected = match collect_body_bounded(
            req.into_body(),
            MAX_SEALED_BATCH_HTTP_BYTES,
            "sealed batch exceeds 8 MiB limit",
        )
        .await
        {
            Ok(b) => b,
            Err(resp) => return resp,
        };
        // `NETWORK-006`: O(1) negative reject cache hit BEFORE deserialization or STARK verification!
        let content_digest = {
            let mut h_in = Vec::with_capacity(48);
            h_in.extend_from_slice(b"fort:rpc:sb:v1:");
            h_in.extend_from_slice(&sha3_256(&collected));
            sha3_256(&h_in)
        };
        if policy.prover_reject_cache.lock().unwrap().1.contains(&content_digest) {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "error": "sealed batch previously rejected (cached)" }),
            );
        }
        let sb: crate::prover_network::SealedBatch = if is_binary {
            match postcard::from_bytes(&collected) {
                Ok(v) => v,
                Err(e) => {
                    return json_response(
                        StatusCode::BAD_REQUEST,
                        json!({ "error": format!("invalid binary SealedBatch postcard: {e}") }),
                    );
                }
            }
        } else {
            match serde_json::from_slice(&collected) {
                Ok(v) => v,
                Err(e) => {
                    return json_response(
                        StatusCode::BAD_REQUEST,
                        json!({ "error": format!("invalid SealedBatch json: {e}") }),
                    );
                }
            }
        };
        // `NETWORK-006` + `ZK-001`: Cheap structural, chain_id, field, anchor, and nullifier checks
        // BEFORE acquiring `prover_verify_sem` or running expensive STARK verification!
        let next_h = node.latest_height() + 1;
        let active_params = node.active_protocol_params(next_h);
        if !active_params.enable_multi_batch_seal() {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "error": format!("sealed batch requires Protocol V14+ (current={})", active_params.protocol_version) }),
            );
        }
        if sb.txs.is_empty()
            || sb.txs.len() > active_params.max_txs_per_block
            || sb.seal.batch_size as usize != sb.txs.len()
            || sb.seal.chain_id as u64 != node.chain_id()
            || sb.seal.seal_bytes.is_empty()
            || crate::prover_network::shape_for_batch_size(sb.seal.batch_size).is_err()
        {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "error": "sealed batch header/size/shape/chain_id invalid" }),
            );
        }
        let mut pre_nfs = HashSet::with_capacity(sb.txs.len() * 2);
        let mut pre_cms = HashSet::with_capacity(sb.txs.len() * 2);
        let mut pre_gas: u64 = 0;
        let pq_cost = node.vm().pq_fuel().shielded_proof_verify;
        for (i, body) in sb.txs.iter().enumerate() {
            if body.chain_id != node.chain_id()
                || body.gas_limit == 0
                || body.gas_limit > active_params.max_tx_gas
            {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": format!("sealed batch tx[{i}] chain_id/gas_limit invalid") }),
                );
            }
            pre_gas = match pre_gas.checked_add(body.gas_limit) {
                Some(g) if g <= active_params.max_block_gas => g,
                _ => {
                    return json_response(
                        StatusCode::BAD_REQUEST,
                        json!({ "error": "sealed batch declared gas exceeds max_block_gas" }),
                    );
                }
            };
            if let Err(e) = active_params.check_deployment(&body.kind) {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": format!("sealed batch tx[{i}] deployment rejected: {e}") }),
                );
            }
            let TxKind::Shielded(ref s) = body.kind else {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": format!("sealed batch tx[{i}] is not shielded") }),
                );
            };
            if s.fee_sponsor.is_some()
                || s.target_contract == Some(Address::ZERO)
                || (s.deploy_salt.is_some() && s.target_contract.is_some())
            {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": format!("sealed batch tx[{i}] invalid sponsor/target/deploy_salt combination") }),
                );
            }
            if let Err(e) = fort_crypto::validate_sealed_batch_tx_fields_for_protocol(
                &s.nullifiers,
                &s.output_commitments,
                &s.encrypted_notes,
                s.fee,
                body.gas_limit,
                s.disclosed_value,
                s.has_mode_b_deposit,
                node.vm().pq_fuel(),
                active_params.protocol_version,
            ) {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": format!("sealed batch tx[{i}] violates ZK-001 invariants: {e}") }),
                );
            }
            if let Err(e) = fort_crypto::validate_unique_output_commitments(&s.output_commitments) {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": format!("sealed batch tx[{i}] duplicate output commitment: {e}") }),
                );
            }
            for cm in &s.output_commitments {
                if !pre_cms.insert(*cm)
                    || node.provider().has_note_commitment(cm).unwrap_or(true)
                {
                    return json_response(
                        StatusCode::BAD_REQUEST,
                        json!({ "error": format!("sealed batch tx[{i}] duplicate or already-committed output commitment") }),
                    );
                }
            }
            let base_fee = node.base_fee_for(s.target_contract);
            let min_fee = crate::scheduler::required_shielded_base_fee_for_protocol(
                active_params.protocol_version,
                active_params.fixed_resource_fees,
                base_fee,
                body.gas_limit,
                pq_cost,
                s,
            )
            .unwrap_or(u128::MAX);
            if s.fee < min_fee {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": format!("sealed batch tx[{i}] fee {} below floor {min_fee}", s.fee) }),
                );
            }
            if !node.provider().is_known_note_root(&s.anchor_root).unwrap_or(false) {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": format!("sealed batch tx[{i}] references unknown note anchor") }),
                );
            }
            for nf in &s.nullifiers {
                if !pre_nfs.insert(*nf) || node.provider().has_nullifier(nf).unwrap_or(true) {
                    return json_response(
                        StatusCode::BAD_REQUEST,
                        json!({ "error": format!("sealed batch tx[{i}] duplicate or spent nullifier") }),
                    );
                }
            }
        }
        let Ok(prover_permit) = policy.prover_verify_sem.clone().try_acquire_owned() else {
            return json_response(
                StatusCode::TOO_MANY_REQUESTS,
                json!({ "error": "prover verification concurrency limit reached; retry shortly" }),
            );
        };
        let node_c = node.clone();
        let reject_cache = policy.prover_reject_cache.clone();
        // `NETWORK-006`: Move `prover_permit` INSIDE the blocking closure so an HTTP timeout
        // never releases the permit while STARK verification continues burning a blocking thread!
        return match run_blocking_rpc(&policy, move || {
            let _held_prover = prover_permit;
            node_c
                .submit_sealed_batch(sb)
                .map_err(|e| (-32000, format!("{e:#}")))
        })
        .await
        {
            Ok((batch_id, verified_txs, queued)) => json_response(
                StatusCode::ACCEPTED,
                json!({
                    "ok": true,
                    "batch_id": hex::encode(batch_id),
                    "verified_txs": verified_txs,
                    "queued": queued,
                    "queue_len": node.sealed_batch_queue_len(),
                }),
            ),
            Err((_, msg)) => {
                let lower = msg.to_ascii_lowercase();
                let transient = lower.contains("queue full") || lower.contains("anchor");
                if !transient {
                    let mut guard = reject_cache.lock().unwrap();
                    if guard.1.insert(content_digest) {
                        guard.0.push_back(content_digest);
                        while guard.0.len() > 4096 {
                            if let Some(old) = guard.0.pop_front() {
                                guard.1.remove(&old);
                            }
                        }
                    }
                }
                json_response(StatusCode::BAD_REQUEST, json!({ "error": msg }))
            }
        };
    }

    if method == Method::POST && path == "/system-tx" {
        let (collected, elevated) = match collect_tx_body_with_porep_allowance(
            req.into_body(),
            policy.max_body_bytes,
            crate::types::MAX_POREP_TX_JSON_BYTES,
            RPC_BODY_READ_TIMEOUT,
            false,
            "request body exceeds max_body_bytes",
        )
        .await
        {
            Ok(v) => v,
            Err((status, msg)) => return json_response(status, json!({ "error": msg })),
        };
        let env: TxEnvelope = match serde_json::from_slice(&collected) {
            Ok(v) => v,
            Err(e) => {
                if elevated {
                    return json_response(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        json!({ "error": "request body exceeds max_body_bytes" }),
                    );
                }
                return json_response(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": format!("invalid system tx json: {e}") }),
                );
            }
        };
        if elevated
            && !matches!(
                &env.body.kind,
                TxKind::System(sys) if sys.action.is_porep()
            )
        {
            return json_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                json!({ "error": "non-PoRep payload exceeds max_body_bytes" }),
            );
        }
        if !matches!(env.body.kind, TxKind::System(_)) {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "error": "POST /system-tx requires a TxKind::System envelope" }),
            );
        }
        return match submit_or_relay_tx(&node, &policy, env).await {
            Ok((hash, relayed)) => json_response(
                StatusCode::ACCEPTED,
                json!({ "tx_hash": hex::encode(hash), "relayed": relayed, "status": "pending", "kind": "system" }),
            ),
            Err((status, msg)) => json_response(status, json!({ "error": msg })),
        };
    }

    if method == Method::POST && (path == "/tx" || path == "/rpc" || path == "/") {
        let is_jsonrpc = path != "/tx";
        let (collected, elevated) = match collect_tx_body_with_porep_allowance(
            req.into_body(),
            policy.max_body_bytes,
            crate::types::MAX_POREP_TX_JSON_BYTES,
            RPC_BODY_READ_TIMEOUT,
            is_jsonrpc,
            "request body exceeds max_body_bytes",
        )
        .await
        {
            Ok(v) => v,
            Err((status, msg)) => return json_response(status, json!({ "error": msg })),
        };

        if path == "/tx" {
            let env: TxEnvelope = match serde_json::from_slice(&collected) {
                Ok(v) => v,
                Err(e) => {
                    if elevated {
                        return json_response(
                            StatusCode::PAYLOAD_TOO_LARGE,
                            json!({ "error": "request body exceeds max_body_bytes" }),
                        );
                    }
                    return json_response(
                        StatusCode::BAD_REQUEST,
                        json!({ "error": format!("invalid tx json: {e}") }),
                    );
                }
            };
            if elevated
                && !matches!(
                    &env.body.kind,
                    TxKind::System(sys) if sys.action.is_porep()
                )
            {
                return json_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    json!({ "error": "non-PoRep payload exceeds max_body_bytes" }),
                );
            }
            return match submit_or_relay_tx(&node, &policy, env).await {
                Ok((hash, relayed)) => json_response(
                    StatusCode::ACCEPTED,
                    json!({ "tx_hash": hex::encode(hash), "relayed": relayed, "status": "pending" }),
                ),
                Err((status, msg)) => json_response(status, json!({ "error": msg })),
            };
        }

        // JSON-RPC 2.0 dispatcher supporting BOTH single objects and JSON-RPC 2.0 batch arrays!
        let parsed: Value = match serde_json::from_slice(&collected) {
            Ok(v) => v,
            Err(e) => {
                if elevated {
                    return json_response(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        json!({ "error": "request body exceeds max_body_bytes" }),
                    );
                }
                return json_response(
                    StatusCode::BAD_REQUEST,
                    json!({
                        "jsonrpc": "2.0",
                        "id": Value::Null,
                        "error": { "code": -32700, "message": format!("parse error: {e}") },
                    }),
                );
            }
        };
        if elevated {
            let valid_elevated_porep = match &parsed {
                Value::Object(map)
                    if map.get("method").and_then(|v| v.as_str()) == Some("fort_submitTx") =>
                {
                    let params = map.get("params").cloned().unwrap_or(Value::Null);
                    let tx_val = if params.is_array() {
                        params.get(0).cloned().unwrap_or(Value::Null)
                    } else {
                        params
                    };
                    serde_json::from_value::<TxEnvelope>(tx_val)
                        .map(|env| matches!(&env.body.kind, TxKind::System(sys) if sys.action.is_porep()))
                        .unwrap_or(false)
                }
                _ => false,
            };
            if !valid_elevated_porep {
                return json_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    json!({ "error": "non-PoRep payload exceeds max_body_bytes" }),
                );
            }
        }

        if let Value::Array(items) = parsed {
            let max_batch = if tier.is_partner() {
                policy.api_key_max_batch_size
            } else {
                policy.public_max_batch_size
            };
            if items.is_empty() {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    json!({
                        "jsonrpc": "2.0",
                        "id": Value::Null,
                        "error": { "code": -32600, "message": "empty JSON-RPC batch" },
                    }),
                );
            }
            if items.len() > max_batch {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    json!({
                        "jsonrpc": "2.0",
                        "id": Value::Null,
                        "error": {
                            "code": -32600,
                            "message": format!("batch size {} exceeds limit of {max_batch}", items.len()),
                        },
                    }),
                );
            }
            // Incrementally serialize batch responses to abort with 413 as soon as cumulative bytes exceed MAX_RPC_RESPONSE_BYTES (`[RPC-02]`).
            let mut batch_buf: Vec<u8> = Vec::with_capacity(256);
            batch_buf.push(b'[');
            for (idx, item) in items.into_iter().enumerate() {
                let item_id = item.get("id").cloned().unwrap_or(Value::Null);
                let method_name = item
                    .get("method")
                    .and_then(|m| m.as_str())
                    .unwrap_or("");
                // Charge weighted rate-limit permits per batch item clamped to max_burst (`[RPC-01]`, `[RPC-02]`, `[RPC-04]`).
                let item_cost = clamped_permit_cost(active_limiter, rpc_method_permit_cost(method_name));
                let extra_cost = if idx == 0 {
                    item_cost.saturating_sub(1)
                } else {
                    item_cost
                };
                let item_bytes = if extra_cost > 0
                    && !active_limiter.try_consume_burst(bucket_key, extra_cost)
                {
                    let err_val = json!({
                        "jsonrpc": "2.0",
                        "id": item_id,
                        "error": {
                            "code": -32029,
                            "message": "RPC request budget exhausted",
                        },
                    });
                    serde_json::to_vec(&err_val).unwrap_or_else(|_| b"{}".to_vec())
                } else {
                    execute_json_rpc_bytes(&node, &policy, item).await
                };
                let comma_len = usize::from(idx > 0);
                if batch_buf
                    .len()
                    .saturating_add(comma_len)
                    .saturating_add(item_bytes.len())
                    .saturating_add(1)
                    > MAX_RPC_RESPONSE_BYTES
                {
                    return json_response(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        json!({
                            "jsonrpc": "2.0",
                            "id": Value::Null,
                            "error": {
                                "code": -32000,
                                "message": format!(
                                    "RPC batch response exceeds maximum allowed size of {} bytes",
                                    MAX_RPC_RESPONSE_BYTES
                                ),
                            },
                        }),
                    );
                }
                if idx > 0 {
                    batch_buf.push(b',');
                }
                batch_buf.extend_from_slice(&item_bytes);
            }
            batch_buf.push(b']');
            return raw_json_response(StatusCode::OK, batch_buf);
        }

        // Charge additional weight for single heavy JSON-RPC calls clamped to max_burst (`[RPC-01]`).
        let single_method = parsed.get("method").and_then(|m| m.as_str()).unwrap_or("");
        let single_extra =
            clamped_permit_cost(active_limiter, rpc_method_permit_cost(single_method))
                .saturating_sub(1);
        if single_extra > 0 && !active_limiter.try_consume_burst(bucket_key, single_extra) {
            let id = parsed.get("id").cloned().unwrap_or(Value::Null);
            return json_response(
                StatusCode::TOO_MANY_REQUESTS,
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": {
                        "code": -32029,
                        "message": "RPC request budget exhausted",
                    },
                }),
            );
        }

        let resp_bytes = execute_json_rpc_bytes(&node, &policy, parsed).await;
        return raw_json_response(StatusCode::OK, resp_bytes);
    }

    json_response(StatusCode::NOT_FOUND, json!({ "error": "not found" }))
}

/// Streams JSON-RPC responses directly to capped UTF-8 JSON bytes, routing `fort_getBlock`,
/// `fort_getBlockByNumber`, and `fort_getBlockByHash` through `write_block_json_capped` so large
/// blocks NEVER allocate a 40× `serde_json::Value` DOM (`NETWORK-004`)!
async fn execute_json_rpc_bytes(
    node: &FortNode,
    policy: &RpcRuntimePolicy,
    item: Value,
) -> Vec<u8> {
    let rpc: JsonRpcReq = match serde_json::from_value(item) {
        Ok(v) => v,
        Err(e) => {
            return serde_json::to_vec(&json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32600, "message": format!("invalid request: {e}") },
            }))
            .unwrap_or_else(|_| b"{}".to_vec());
        }
    };
    let id = rpc.id.unwrap_or(Value::Null);
    if matches!(
        rpc.method.as_str(),
        "fort_getBlock"
            | "fort_getBlockByNumber"
            | "fort_getBlockByHash"
            | "fort_getBlocks"
            | "fort_getBlockReceipts"
    ) {
        let streamed = tokio::time::timeout(
            RPC_CALL_TIMEOUT,
            dispatch_json_rpc_block_stream(node, policy, &rpc.method, rpc.params),
        )
        .await;
        return match streamed {
            Ok(Ok(Some(raw_block_bytes))) => {
                let id_bytes = serde_json::to_vec(&id).unwrap_or_else(|_| b"null".to_vec());
                let total = 27 + id_bytes.len() + raw_block_bytes.len();
                if total > MAX_RPC_RESPONSE_BYTES {
                    serde_json::to_vec(&json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": {
                            "code": -32001,
                            "message": "block response exceeds MAX_RPC_RESPONSE_BYTES; retry with include_witnesses=false",
                        },
                    }))
                    .unwrap_or_else(|_| b"{}".to_vec())
                } else {
                    let mut out = Vec::with_capacity(total);
                    out.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":");
                    out.extend_from_slice(&id_bytes);
                    out.extend_from_slice(b",\"result\":");
                    out.extend_from_slice(&raw_block_bytes);
                    out.push(b'}');
                    out
                }
            }
            Ok(Ok(None)) => {
                serde_json::to_vec(&json!({ "jsonrpc": "2.0", "id": id, "result": Value::Null }))
                    .unwrap_or_else(|_| b"{}".to_vec())
            }
            Ok(Err((code, msg))) => serde_json::to_vec(&json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": code, "message": msg },
            }))
            .unwrap_or_else(|_| b"{}".to_vec()),
            Err(_) => serde_json::to_vec(&json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32000, "message": "RPC request timed out" },
            }))
            .unwrap_or_else(|_| b"{}".to_vec()),
        };
    }

    let dispatched = tokio::time::timeout(
        RPC_CALL_TIMEOUT,
        dispatch_json_rpc(node, policy, &rpc.method, rpc.params),
    )
    .await;
    let resp_val = match dispatched {
        Ok(Ok(val)) => json!({ "jsonrpc": "2.0", "id": id, "result": val }),
        Ok(Err((code, msg))) => {
            json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": msg } })
        }
        Err(_) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32000, "message": "RPC request timed out" },
        }),
    };
    let resp_hex = hexify_rpc_bytes(resp_val);
    serde_json::to_vec(&resp_hex).unwrap_or_else(|_| b"{}".to_vec())
}

/// Direct streaming dispatcher for `fort_getBlock`, `fort_getBlockByNumber`, and `fort_getBlockByHash`
/// via `write_block_json_capped` (`NETWORK-004`).
async fn dispatch_json_rpc_block_stream(
    node: &FortNode,
    policy: &RpcRuntimePolicy,
    method: &str,
    params: Value,
) -> std::result::Result<Option<Vec<u8>>, (i32, String)> {
    let req_quorum = policy.require_quorum_readiness;
    match method {
        "fort_getBlock" => {
            let h_val = param_at(&params, "height", 0)
                .or_else(|| params.get("block"))
                .ok_or_else(|| (-32602, "missing height".to_string()))?;
            let h = resolve_block_tag_value(node, req_quorum, h_val).map_err(|e| (-32602, e))?;
            let include_witnesses = param_at(&params, "include_witnesses", 1)
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let node_c = node.clone();
            run_blocking_rpc(policy, move || {
                let blk = get_visible_block(&node_c, req_quorum, h)
                    .ok_or_else(|| (-32000, "block not found".to_string()))?;
                serialize_block_capped_bytes(&blk, include_witnesses, None)
                    .map(Some)
                    .map_err(|_| {
                        (
                            -32001,
                            "block response exceeds MAX_RPC_RESPONSE_BYTES; retry with include_witnesses=false"
                                .to_string(),
                        )
                    })
            })
            .await
        }
        "fort_getBlockByNumber" => {
            let h_val = param_at(&params, "block", 0)
                .or_else(|| params.get("height"))
                .ok_or_else(|| (-32602, "missing block number or tag".to_string()))?;
            let h = resolve_block_tag_value(node, req_quorum, h_val).map_err(|e| (-32602, e))?;
            let include_witnesses = param_at(&params, "include_witnesses", 1)
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let node_c = node.clone();
            run_blocking_rpc(policy, move || {
                let Some(blk) = get_visible_block(&node_c, req_quorum, h) else {
                    return Ok(None);
                };
                serialize_block_capped_bytes(
                    &blk,
                    include_witnesses,
                    Some(node_c.finalized_height()),
                )
                .map(Some)
                .map_err(|_| {
                    (
                        -32001,
                        "block response exceeds MAX_RPC_RESPONSE_BYTES; retry with include_witnesses=false"
                            .to_string(),
                    )
                })
            })
            .await
        }
        "fort_getBlockReceipts" => {
            let h_val = param_at(&params, "block", 0)
                .or_else(|| params.get("height"))
                .ok_or_else(|| (-32602, "missing block number or tag".to_string()))?;
            let h = resolve_block_tag_value(node, req_quorum, h_val).map_err(|e| (-32602, e))?;
            let node_c = node.clone();
            run_blocking_rpc(policy, move || {
                let Some(blk) = get_visible_block(&node_c, req_quorum, h) else {
                    return Ok(None);
                };
                #[derive(Serialize)]
                struct RpcBlockReceipts<'a> {
                    block_height: u64,
                    block_hash: String,
                    timestamp_ms: u64,
                    finalized: bool,
                    receipts: &'a [crate::types::TxReceipt],
                    decoded_logs: Vec<DecodedLog>,
                }
                let bh = hex::encode(blk.header.block_hash());
                let decoded_logs = collect_block_logs(&blk, &LogFilter::default());
                let payload = RpcBlockReceipts {
                    block_height: blk.header.height,
                    block_hash: bh,
                    timestamp_ms: blk.header.timestamp_ms,
                    finalized: blk.header.height <= node_c.finalized_height(),
                    receipts: &blk.receipts,
                    decoded_logs,
                };
                stream_json_hex_capped(&payload, MAX_RPC_RESPONSE_BYTES)
                    .map(Some)
                    .map_err(|e| (-32001, e))
            })
            .await
        }
        "fort_getBlockByHash" => {
            let hash_s = param_at(&params, "block_hash", 0)
                .or_else(|| params.get("hash"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| (-32602, "missing block_hash".to_string()))?;
            let hash = parse_hash32(hash_s).map_err(|e| (-32602, e))?;
            let include_witnesses = param_at(&params, "include_witnesses", 1)
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let node_c = node.clone();
            run_blocking_rpc(policy, move || {
                let Some(blk) = get_visible_block_by_hash(&node_c, req_quorum, &hash) else {
                    return Ok(None);
                };
                serialize_block_capped_bytes(
                    &blk,
                    include_witnesses,
                    Some(node_c.finalized_height()),
                )
                .map(Some)
                .map_err(|_| {
                    (
                        -32001,
                        "block response exceeds MAX_RPC_RESPONSE_BYTES; retry with include_witnesses=false"
                            .to_string(),
                    )
                })
            })
            .await
        }
        "fort_getBlocks" => {
            let from_v = param_at(&params, "from", 0)
                .or_else(|| params.get("from_block"))
                .ok_or_else(|| (-32602, "missing `from` height".to_string()))?;
            let raw_from =
                resolve_block_tag_value(node, req_quorum, from_v).map_err(|e| (-32602, e))?;
            if is_finalized_tag_val(from_v) && raw_from == 0 {
                return Ok(Some(b"[]".to_vec()));
            }
            let from = raw_from.max(1);
            let tip = effective_tip_height(node, req_quorum);
            let to = match param_at(&params, "to", 1).or_else(|| params.get("to_block")) {
                Some(v) if !v.is_null() => {
                    resolve_block_tag_value(node, req_quorum, v).map_err(|e| (-32602, e))?
                }
                _ => from.saturating_add(19),
            }
            .min(tip);
            let include_witnesses = param_at(&params, "include_witnesses", 2)
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if to < from {
                return Ok(Some(b"[]".to_vec()));
            }
            let range_len = (to - from + 1) as usize;
            if range_len > MAX_BLOCKS_BATCH_RANGE {
                return Err((
                    -32602,
                    format!("block range exceeds maximum of {MAX_BLOCKS_BATCH_RANGE} blocks"),
                ));
            }
            if include_witnesses && range_len > MAX_WITNESS_BLOCKS_RANGE {
                return Err((
                    -32602,
                    format!(
                        "include_witnesses=true is only permitted for ranges of at most {MAX_WITNESS_BLOCKS_RANGE} blocks"
                    ),
                ));
            }
            let node_c = node.clone();
            run_blocking_rpc(policy, move || {
                let fh = node_c.finalized_height();
                let mut w = LimitedWriter::new(MAX_RPC_RESPONSE_BYTES);
                w.write_raw(b"[").map_err(|_| {
                    (-32001, "block range response exceeds MAX_RPC_RESPONSE_BYTES".to_string())
                })?;
                let mut count = 0usize;
                for h in from..=to {
                    if let Some(blk) = get_visible_block(&node_c, req_quorum, h) {
                        if count > 0 {
                            w.write_raw(b",").map_err(|_| {
                                (
                                    -32001,
                                    "block range response exceeds MAX_RPC_RESPONSE_BYTES"
                                        .to_string(),
                                )
                            })?;
                        }
                        write_block_json_capped(&mut w, &blk, include_witnesses, Some(fh))
                            .map_err(|_| {
                                (
                                    -32001,
                                    "block range response exceeds MAX_RPC_RESPONSE_BYTES; retry with include_witnesses=false"
                                        .to_string(),
                                )
                            })?;
                        count += 1;
                    }
                }
                w.write_raw(b"]").map_err(|_| {
                    (-32001, "block range response exceeds MAX_RPC_RESPONSE_BYTES".to_string())
                })?;
                Ok(Some(w.into_vec()))
            })
            .await
        }
        _ => Err((-32601, format!("method not found: {method}"))),
    }
}

async fn submit_or_relay_tx(
    node: &FortNode,
    policy: &RpcRuntimePolicy,
    env: TxEnvelope,
) -> std::result::Result<([u8; 32], bool), (StatusCode, String)> {
    // Always run full local admission checks on blocking worker pool before relaying upstream (`[NODE-H02]`, `[RPC-02]`)!
    if !policy.upstream_sync_peers.is_empty() {
        let node_c = node.clone();
        let env_c = env.clone();
        run_blocking_rpc(policy, move || {
            node_c
                .validate_tx_for_admission(&env_c)
                .map_err(|e| (-32000, e.to_string()))
        })
        .await
        .map_err(|(_, msg)| (StatusCode::BAD_REQUEST, msg))?;
        node.preflight_attached_value_call(&env)
            .await
            .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
        if let Some(ref p2p) = policy.p2p_handle {
            let _ = p2p.broadcast_tx(&env);
        }
        let mut last_err = "failed to relay transaction to upstream consensus peers".to_string();
        for peer in &policy.upstream_sync_peers {
            match crate::sync::relay_tx_to_peer(peer, &env).await {
                Ok(hash) => {
                    node.notify_relayed_pending_tx(hash);
                    return Ok((hash, true));
                }
                Err(e) => last_err = e.to_string(),
            }
        }
        return Err((StatusCode::BAD_GATEWAY, last_err));
    }
    if policy.p2p_tx_relay_only {
        let Some(ref p2p) = policy.p2p_handle else {
            return Err((
                StatusCode::BAD_GATEWAY,
                "P2P relay handle unavailable".to_string(),
            ));
        };
        let node_c = node.clone();
        let env_c = env.clone();
        run_blocking_rpc(policy, move || {
            node_c
                .validate_tx_for_admission(&env_c)
                .map_err(|e| (-32000, e.to_string()))
        })
        .await
        .map_err(|(_, msg)| (StatusCode::BAD_REQUEST, msg))?;
        node.preflight_attached_value_call(&env)
            .await
            .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
        let hash = env.tx_hash();
        if p2p.broadcast_tx(&env) == 0 {
            return Err((
                StatusCode::BAD_GATEWAY,
                "no connected P2P consensus peers to relay transaction".to_string(),
            ));
        }
        node.notify_relayed_pending_tx(hash);
        return Ok((hash, true));
    }
    let wire_bytes = {
        let node_c = node.clone();
        let env_c = env.clone();
        let wb = run_blocking_rpc(policy, move || {
            node_c
                .validate_tx_for_admission(&env_c)
                .map_err(|e| (-32000, e.to_string()))
        })
        .await
        .map_err(|(_, msg)| (StatusCode::BAD_REQUEST, msg))?;
        node.preflight_attached_value_call(&env)
            .await
            .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
        wb
    };
    let env_for_p2p = policy.p2p_handle.as_ref().map(|_| env.clone());
    let node_c = node.clone();
    let res = run_blocking_rpc(policy, move || {
        node_c
            .submit_tx_prevalidated(env, wire_bytes)
            .map(|h| (h, false))
            .map_err(|e| (-32000, e.to_string()))
    })
    .await
    .map_err(|(_, msg)| (StatusCode::BAD_REQUEST, msg))?;
    if let (Some(ref p2p), Some(ref tx_copy)) = (&policy.p2p_handle, &env_for_p2p) {
        let _ = p2p.broadcast_tx(tx_copy);
    }
    Ok(res)
}

fn param_at<'a>(params: &'a Value, key: &str, index: usize) -> Option<&'a Value> {
    if let Some(obj) = params.as_object() {
        obj.get(key)
    } else if let Some(arr) = params.as_array() {
        arr.get(index)
    } else {
        None
    }
}

async fn dispatch_json_rpc(
    node: &FortNode,
    policy: &RpcRuntimePolicy,
    method: &str,
    params: Value,
) -> Result<Value, (i32, String)> {
    match method {
        // ---- Chain Metadata, Status & Fees ----
        "fort_status" => {
            let node_c = node.clone();
            run_blocking_rpc(policy, move || {
                build_status_value(&node_c).map_err(|e| (-32000, e))
            })
            .await
        }

        "fort_chainId" => Ok(json!(node.chain_id())),

        "fort_blockNumber" => Ok(json!(effective_tip_height(
            node,
            policy.require_quorum_readiness
        ))),

        "fort_finalizedBlockNumber" => Ok(json!(node.finalized_height())),

        "fort_syncing" => {
            if node.is_history_complete() {
                Ok(json!(false))
            } else {
                Ok(json!({
                    "syncing": true,
                    "current_height": node.latest_height(),
                    "finalized_height": node.finalized_height(),
                    "history_synced_floor": node.history_synced_floor(),
                }))
            }
        }

        "fort_protocolParams" => Ok(build_protocol_params_value(node)),

        "fort_getValidators" => {
            let node_c = node.clone();
            run_blocking_rpc(policy, move || Ok(build_validators_value(&node_c))).await
        }

        "fort_getSupply" => {
            let node_c = node.clone();
            run_blocking_rpc(policy, move || Ok(build_supply_value(&node_c))).await
        }

        "fort_getSponsorBudget" => {
            ensure_rpc_ready(node, policy)?;
            let id_str = param_at(&params, "sponsor_id", 0)
                .and_then(|v| v.as_str())
                .ok_or_else(|| (-32602, "missing sponsor_id".to_string()))?;
            let sponsor_id = parse_hash32(id_str).map_err(|e| (-32602, e))?;
            let node_c = node.clone();
            run_blocking_rpc(policy, move || {
                let budget = node_c
                    .provider()
                    .get_sponsor_budget(&sponsor_id)
                    .map_err(|e| (-32000, e.to_string()))?;
                match budget {
                    Some(b) => {
                        let last_epoch =
                            node_c.provider().get_sponsor_epoch(&sponsor_id).unwrap_or(0);
                        let current_epoch = node_c.latest_height().saturating_add(1)
                            / node_c.sponsor_epoch_blocks();
                        let effective_epoch_spent =
                            crate::scheduler::effective_sponsor_epoch_spent(
                                &b,
                                last_epoch,
                                current_epoch,
                            );
                        Ok(json!({
                            "sponsor_id": hex::encode(b.sponsor_id),
                            "remaining_budget": b.remaining_budget.to_string(),
                            "max_fee_per_tx": b.max_fee_per_tx.to_string(),
                            "max_spend_per_epoch": b.max_spend_per_epoch.to_string(),
                            "epoch_spent": effective_epoch_spent.to_string(),
                            "current_epoch": current_epoch,
                            "last_epoch": last_epoch,
                        }))
                    }
                    None => Ok(Value::Null),
                }
            })
            .await
        }

        "fort_getCustodyInfo" => {
            ensure_rpc_ready(node, policy)?;
            let addr_str = param_at(&params, "address", 0)
                .or_else(|| params.get("contract"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| (-32602, "missing contract address".to_string()))?;
            let addr = parse_address_flexible(addr_str).map_err(|e| (-32602, e))?;
            let node_c = node.clone();
            run_blocking_rpc(policy, move || {
                let h = node_c.latest_height();
                let active_params = node_c.active_protocol_params(h.saturating_add(1));
                let immutable_vesting = fort_state::is_fip101_vesting_contract(&addr);
                let mut cs = node_c
                    .get_custody_state(&addr)
                    .map_err(|e| (-32000, e.to_string()))?
                    .unwrap_or_default();
                if cs.custody_balance == 0 && !immutable_vesting {
                    if let Ok(Some(acct)) = node_c.provider().get_account(&addr) {
                        if acct.code_hash.is_some() && acct.balance > 0 {
                            cs.custody_balance = acct.balance;
                        }
                    }
                }
                Ok(json!({
                    "contract": addr.to_bech32m(),
                    "custody_balance": cs.custody_balance.to_string(),
                    "reserved_total": cs.reserved_total.to_string(),
                    "free_balance": cs.free_balance().unwrap_or(0).to_string(),
                    "active_bucket_count": cs.active_bucket_count,
                    "immutable_vesting": immutable_vesting,
                    "fip115_active": active_params.allow_fip115_custody,
                    "height": h,
                }))
            })
            .await
        }

        "fort_getBucket" => {
            ensure_rpc_ready(node, policy)?;
            let addr_str = param_at(&params, "address", 0)
                .or_else(|| params.get("contract"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| (-32602, "missing contract address".to_string()))?;
            let bucket_str = param_at(&params, "bucket_id", 1)
                .or_else(|| params.get("bucketId"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| (-32602, "missing bucket_id".to_string()))?;
            let addr = parse_address_flexible(addr_str).map_err(|e| (-32602, e))?;
            let bucket_id = parse_hash32(bucket_str).map_err(|e| (-32602, e))?;
            let node_c = node.clone();
            run_blocking_rpc(policy, move || {
                let h = node_c.latest_height();
                match node_c
                    .get_custody_bucket(&addr, &bucket_id)
                    .map_err(|e| (-32000, e.to_string()))?
                {
                    Some(b) => Ok(json!({
                        "contract": addr.to_bech32m(),
                        "bucket_id": hex::encode(b.bucket_id),
                        "exists": true,
                        "epoch": b.epoch,
                        "owner_id": hex::encode(b.owner_id),
                        "beneficiary_id": hex::encode(b.beneficiary_id),
                        "balance": b.balance.to_string(),
                        "encumbered_balance": b.encumbered_balance.to_string(),
                        "unencumbered_balance": b.unencumbered_balance().unwrap_or(0).to_string(),
                        "acceptance_expiry": b.acceptance_expiry,
                        "final_reclaim_height": b.final_reclaim_height,
                        "state": format!("{:?}", b.state),
                        "effective_state": format!("{:?}", b.effective_state(h)),
                        "height": h,
                    })),
                    None => Ok(json!({
                        "contract": addr.to_bech32m(),
                        "bucket_id": hex::encode(bucket_id),
                        "exists": false,
                        "height": h,
                    })),
                }
            })
            .await
        }

        "fort_gasPrice" => {
            let target = param_at(&params, "target", 0)
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(parse_address_flexible)
                .transpose()
                .map_err(|e| (-32602, e))?;
            let h = node.latest_height();
            let active_params = node.active_protocol_params(h.saturating_add(1));
            let fee = node.effective_base_fee_for(target);
            Ok(json!({
                "base_fee": fee.to_string(),
                "base_fee_u64": u64::try_from(fee).ok(),
                "fixed_resource_fees": active_params.fixed_resource_fees,
                "fee_schedule": {
                    "model": crate::economics::MODEL,
                    "transfer": crate::economics::TRANSFER.to_string(),
                    "simple_call": crate::economics::CALL.to_string(),
                    "simple_call_fuel": crate::economics::SIMPLE_CALL_FUEL,
                    "per_fuel": (crate::economics::CALL / u128::from(crate::economics::SIMPLE_CALL_FUEL)).to_string(),
                    "deploy_base": crate::economics::DEPLOY.to_string(),
                    "deploy_per_byte": crate::economics::PER_BYTE.to_string(),
                },
                "height": h,
            }))
        }

        "fort_maxPriorityFeePerGas" => {
            Ok(json!({
                "max_priority_fee_per_gas": "0",
                "height": node.latest_height(),
            }))
        }

        "eth_maxPriorityFeePerGas" => Ok(json!("0x0")),

        "fort_feeHistory" => {
            let req_quorum = policy.require_quorum_readiness;
            let count = param_at(&params, "block_count", 0)
                .or_else(|| params.get("blockCount"))
                .and_then(|v| v.as_u64())
                .unwrap_or(10)
                .clamp(1, MAX_FEE_HISTORY_BLOCKS as u64) as usize;
            let newest = match param_at(&params, "newest_block", 1)
                .or_else(|| params.get("newestBlock"))
            {
                Some(v) if !v.is_null() => {
                    resolve_block_tag_value(node, req_quorum, v).map_err(|e| (-32602, e))?
                }
                _ => effective_tip_height(node, req_quorum),
            };
            let node_c = node.clone();
            run_blocking_rpc(policy, move || {
                let tip = effective_tip_height(&node_c, req_quorum);
                let end = newest.min(tip);
                let start = end.saturating_sub(count.saturating_sub(1) as u64).max(1);
                let mut base_fee_burned = Vec::new();
                let mut priority_tips = Vec::new();
                let mut gas_used = Vec::new();
                let mut tx_counts = Vec::new();
                let mut timestamps_ms = Vec::new();
                if end >= start && end > 0 {
                    for h in start..=end {
                        if let Some(blk) = get_visible_block(&node_c, req_quorum, h) {
                            let block_fuel: u64 = blk
                                .receipts
                                .iter()
                                .fold(0u64, |acc, r| acc.saturating_add(r.fuel_consumed));
                            base_fee_burned.push(blk.header.base_fee_burned.to_string());
                            priority_tips.push(blk.header.priority_tips.to_string());
                            gas_used.push(block_fuel);
                            tx_counts.push(blk.txs.len());
                            timestamps_ms.push(blk.header.timestamp_ms);
                        }
                    }
                }
                let next_params = node_c.active_protocol_params(tip.saturating_add(1));
                Ok(json!({
                    "oldest_block": if base_fee_burned.is_empty() { 0 } else { start },
                    "newest_block": end,
                    "current_base_fee": node_c.effective_base_fee_for(None).to_string(),
                    "fixed_resource_fees": next_params.fixed_resource_fees,
                    "transfer_fee": crate::economics::TRANSFER.to_string(),
                    "simple_call_fee": crate::economics::CALL.to_string(),
                    "base_fee_burned": base_fee_burned,
                    "priority_tips": priority_tips,
                    "gas_used": gas_used,
                    "tx_counts": tx_counts,
                    "timestamps_ms": timestamps_ms,
                }))
            })
            .await
        }

        // ---- Blocks ----
        "fort_getBlock" => {
            let req_quorum = policy.require_quorum_readiness;
            let h_val = param_at(&params, "height", 0)
                .or_else(|| params.get("block"))
                .ok_or_else(|| (-32602, "missing height".to_string()))?;
            let h = resolve_block_tag_value(node, req_quorum, h_val).map_err(|e| (-32602, e))?;
            let include_witnesses = param_at(&params, "include_witnesses", 1)
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let node_c = node.clone();
            run_blocking_rpc(policy, move || {
                let mut blk = get_visible_block(&node_c, req_quorum, h)
                    .ok_or_else(|| (-32000, "block not found".to_string()))?;
                if !include_witnesses {
                    blk.witnesses.clear();
                }
                serde_json::to_value(blk).map_err(|e| (-32000, e.to_string()))
            })
            .await
        }

        "fort_getBlockByNumber" => {
            let req_quorum = policy.require_quorum_readiness;
            let h_val = param_at(&params, "block", 0)
                .or_else(|| params.get("height"))
                .ok_or_else(|| (-32602, "missing block number or tag".to_string()))?;
            let h = resolve_block_tag_value(node, req_quorum, h_val).map_err(|e| (-32602, e))?;
            let include_witnesses = param_at(&params, "include_witnesses", 1)
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let node_c = node.clone();
            run_blocking_rpc(policy, move || {
                let Some(blk) = get_visible_block(&node_c, req_quorum, h) else {
                    return Ok(Value::Null);
                };
                Ok(enrich_block_value(
                    blk,
                    include_witnesses,
                    node_c.finalized_height(),
                ))
            })
            .await
        }

        "fort_getBlockByHash" => {
            let req_quorum = policy.require_quorum_readiness;
            let hash_s = param_at(&params, "block_hash", 0)
                .or_else(|| params.get("hash"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| (-32602, "missing block_hash".to_string()))?;
            let hash = parse_hash32(hash_s).map_err(|e| (-32602, e))?;
            let include_witnesses = param_at(&params, "include_witnesses", 1)
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let node_c = node.clone();
            run_blocking_rpc(policy, move || {
                let Some(blk) = get_visible_block_by_hash(&node_c, req_quorum, &hash) else {
                    return Ok(Value::Null);
                };
                Ok(enrich_block_value(
                    blk,
                    include_witnesses,
                    node_c.finalized_height(),
                ))
            })
            .await
        }

        "fort_getBlockHeader" => {
            let req_quorum = policy.require_quorum_readiness;
            let h_val = param_at(&params, "block", 0)
                .or_else(|| params.get("height"))
                .ok_or_else(|| (-32602, "missing block number or tag".to_string()))?;
            let h = resolve_block_tag_value(node, req_quorum, h_val).map_err(|e| (-32602, e))?;
            let node_c = node.clone();
            run_blocking_rpc(policy, move || {
                let Some(blk) = get_visible_block(&node_c, req_quorum, h) else {
                    return Ok(Value::Null);
                };
                let bh = hex::encode(blk.header.block_hash());
                let mut v =
                    serde_json::to_value(blk.header).map_err(|e| (-32000, e.to_string()))?;
                if let Some(obj) = v.as_object_mut() {
                    obj.insert("block_hash".to_string(), json!(bh));
                    obj.insert("tx_count".to_string(), json!(blk.txs.len()));
                    obj.insert(
                        "finalized".to_string(),
                        json!(h <= node_c.finalized_height()),
                    );
                }
                Ok(v)
            })
            .await
        }

        "fort_getBlockReceipts" => {
            let req_quorum = policy.require_quorum_readiness;
            let h_val = param_at(&params, "block", 0)
                .or_else(|| params.get("height"))
                .ok_or_else(|| (-32602, "missing block number or tag".to_string()))?;
            let h = resolve_block_tag_value(node, req_quorum, h_val).map_err(|e| (-32602, e))?;
            let node_c = node.clone();
            run_blocking_rpc(policy, move || {
                let Some(blk) = get_visible_block(&node_c, req_quorum, h) else {
                    return Ok(Value::Null);
                };
                let bh = hex::encode(blk.header.block_hash());
                let logs = collect_block_logs(&blk, &LogFilter::default());
                Ok(json!({
                    "block_height": blk.header.height,
                    "block_hash": bh,
                    "timestamp_ms": blk.header.timestamp_ms,
                    "finalized": blk.header.height <= node_c.finalized_height(),
                    "receipts": blk.receipts,
                    "decoded_logs": logs,
                }))
            })
            .await
        }

        "fort_getBlocks" => {
            let req_quorum = policy.require_quorum_readiness;
            let from_v = param_at(&params, "from", 0)
                .or_else(|| params.get("from_block"))
                .ok_or_else(|| (-32602, "missing `from` height".to_string()))?;
            let raw_from =
                resolve_block_tag_value(node, req_quorum, from_v).map_err(|e| (-32602, e))?;
            if is_finalized_tag_val(from_v) && raw_from == 0 {
                return Ok(json!([]));
            }
            let from = raw_from.max(1);
            let tip = effective_tip_height(node, req_quorum);
            let to = match param_at(&params, "to", 1).or_else(|| params.get("to_block")) {
                Some(v) if !v.is_null() => {
                    resolve_block_tag_value(node, req_quorum, v).map_err(|e| (-32602, e))?
                }
                _ => from.saturating_add(19),
            }
            .min(tip);
            let include_witnesses = param_at(&params, "include_witnesses", 2)
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if to < from {
                return Ok(json!([]));
            }
            let range_len = (to - from + 1) as usize;
            if range_len > MAX_BLOCKS_BATCH_RANGE {
                return Err((
                    -32602,
                    format!("block range exceeds maximum of {MAX_BLOCKS_BATCH_RANGE} blocks"),
                ));
            }
            if include_witnesses && range_len > MAX_WITNESS_BLOCKS_RANGE {
                return Err((
                    -32602,
                    format!(
                        "include_witnesses=true is only permitted for ranges of at most {MAX_WITNESS_BLOCKS_RANGE} blocks"
                    ),
                ));
            }
            let node_c = node.clone();
            run_blocking_rpc(policy, move || {
                let fh = node_c.finalized_height();
                let mut out = Vec::new();
                for h in from..=to {
                    if let Some(blk) = get_visible_block(&node_c, req_quorum, h) {
                        out.push(enrich_block_value(blk, include_witnesses, fh));
                    }
                }
                Ok(Value::Array(out))
            })
            .await
        }

        // ---- Transactions, Receipts & Mempool ----
        "fort_submitTx" => {
            let tx_val = if params.is_array() {
                params.get(0).cloned().unwrap_or(Value::Null)
            } else {
                params
            };
            let env: TxEnvelope =
                serde_json::from_value(tx_val).map_err(|e| (-32602, format!("invalid tx: {e}")))?;
            let (hash, relayed) = submit_or_relay_tx(node, policy, env)
                .await
                .map_err(|(_, msg)| (-32000, msg))?;
            Ok(json!({ "tx_hash": hex::encode(hash), "relayed": relayed, "status": "pending" }))
        }

        "fort_getTransactionByHash" => {
            let s = param_at(&params, "tx_hash", 0)
                .or_else(|| params.get("hash"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| (-32602, "missing tx_hash".to_string()))?;
            let arr = parse_hash32(s).map_err(|e| (-32602, e))?;
            let include_witness = param_at(&params, "include_witness", 1)
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let req_quorum = policy.require_quorum_readiness;
            let node_c = node.clone();
            run_blocking_rpc(policy, move || {
                if let Some((block, idx, receipt)) = get_visible_tx_by_hash(&node_c, req_quorum, &arr) {
                    return Ok(build_tx_lookup_value(
                        &node_c,
                        &block,
                        idx,
                        &receipt,
                        include_witness,
                    ));
                }
                if node_c.is_tx_pending(&arr) {
                    return Ok(json!({
                        "tx_hash": hex::encode(arr),
                        "status": "pending",
                        "finalized": false,
                    }));
                }
                Ok(Value::Null)
            })
            .await
        }

        "fort_getTransactionByBlockAndIndex" => {
            let req_quorum = policy.require_quorum_readiness;
            let h_val = param_at(&params, "block", 0)
                .or_else(|| params.get("height"))
                .ok_or_else(|| (-32602, "missing block".to_string()))?;
            let h = resolve_block_tag_value(node, req_quorum, h_val).map_err(|e| (-32602, e))?;
            let idx = param_at(&params, "tx_index", 1)
                .or_else(|| params.get("index"))
                .and_then(|v| v.as_u64())
                .ok_or_else(|| (-32602, "missing tx_index".to_string()))?
                as usize;
            let include_witness = param_at(&params, "include_witness", 2)
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let node_c = node.clone();
            run_blocking_rpc(policy, move || {
                let Some(block) = get_visible_block(&node_c, req_quorum, h) else {
                    return Ok(Value::Null);
                };
                let Some(receipt) = block.receipts.get(idx) else {
                    return Ok(Value::Null);
                };
                Ok(build_tx_lookup_value(
                    &node_c,
                    &block,
                    idx,
                    receipt,
                    include_witness,
                ))
            })
            .await
        }

        "fort_getReceipt" | "fort_getTransactionReceipt" => {
            let s = param_at(&params, "tx_hash", 0)
                .or_else(|| params.get("hash"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| (-32602, "missing tx_hash".to_string()))?;
            let arr = parse_hash32(s).map_err(|e| (-32602, e))?;
            let req_quorum = policy.require_quorum_readiness;
            let node_c = node.clone();
            run_blocking_rpc(policy, move || {
                let r = get_visible_receipt(&node_c, req_quorum, &arr)
                    .ok_or_else(|| (-32000, "receipt not found".to_string()))?;
                serde_json::to_value(r).map_err(|e| (-32000, e.to_string()))
            })
            .await
        }

        "fort_getTxStatus" => {
            let s = param_at(&params, "tx_hash", 0)
                .and_then(|v| v.as_str())
                .ok_or_else(|| (-32602, "missing tx_hash".to_string()))?;
            let arr = parse_hash32(s).map_err(|e| (-32602, e))?;
            let req_quorum = policy.require_quorum_readiness;
            let node_c = node.clone();
            run_blocking_rpc(policy, move || {
                if let Some(r) = get_visible_receipt(&node_c, req_quorum, &arr) {
                    let state = if !r.success {
                        "failed"
                    } else if r.block_height <= node_c.finalized_height() {
                        "finalized"
                    } else {
                        "included"
                    };
                    return Ok(json!({ "status": state, "receipt": r }));
                }
                if node_c.is_tx_pending(&arr) {
                    return Ok(json!({ "status": "pending" }));
                }
                if !node_c.is_history_complete() {
                    return Ok(json!({
                        "status": "history_syncing",
                        "history_synced_floor": node_c.history_synced_floor(),
                    }));
                }
                Ok(json!({ "status": "unknown" }))
            })
            .await
        }

        "fort_getMempoolInfo" => {
            let limit = param_at(&params, "limit", 0)
                .and_then(|v| v.as_u64())
                .unwrap_or(256)
                .min(1000) as usize;
            let hashes: Vec<String> = node
                .pending_tx_hashes(limit)
                .into_iter()
                .map(hex::encode)
                .collect();
            Ok(json!({
                "count": node.mempool_len(),
                "bytes": node.mempool_bytes(),
                "tx_hashes": hashes,
            }))
        }

        // ---- Event Logs ----
        "fort_getLogs" => {
            let req_quorum = policy.require_quorum_readiness;
            let obj = if params.is_array() {
                params.get(0).cloned().unwrap_or_else(|| json!({}))
            } else if params.is_object() {
                params
            } else {
                json!({})
            };
            let filter = parse_log_filter_from_json(&obj).map_err(|e| (-32602, e))?;
            let limit = obj
                .get("limit")
                .and_then(|v| v.as_u64())
                .unwrap_or(500)
                .clamp(1, MAX_LOGS_RESULT_COUNT as u64) as usize;
            if let Some(bh_s) = obj
                .get("block_hash")
                .or_else(|| obj.get("blockHash"))
                .and_then(|v| v.as_str())
            {
                let bh = parse_hash32(bh_s).map_err(|e| (-32602, e))?;
                let node_c = node.clone();
                return run_blocking_rpc(policy, move || {
                    let Some(blk) = get_visible_block_by_hash(&node_c, req_quorum, &bh) else {
                        return Err((-32000, "block not found".to_string()));
                    };
                    let mut logs = collect_block_and_deferred_logs(&node_c, &blk, &filter);
                    logs.truncate(limit);
                    serde_json::to_value(logs).map_err(|e| (-32000, e.to_string()))
                })
                .await;
            }
            let tip = effective_tip_height(node, req_quorum);
            let to_block = match obj.get("to_block").or_else(|| obj.get("toBlock")) {
                Some(v) if !v.is_null() => {
                    resolve_block_tag_value(node, req_quorum, v).map_err(|e| (-32602, e))?
                }
                _ => tip,
            };
            let from_block = match obj.get("from_block").or_else(|| obj.get("fromBlock")) {
                Some(v) if !v.is_null() => {
                    let h = resolve_block_tag_value(node, req_quorum, v).map_err(|e| (-32602, e))?;
                    if is_finalized_tag_val(v) && h == 0 {
                        return Ok(json!([]));
                    }
                    h
                }
                _ => to_block.saturating_sub(99).max(1),
            };
            if to_block == 0 {
                return Ok(json!([]));
            }
            let node_c = node.clone();
            run_blocking_rpc(policy, move || {
                let (logs, _truncated) =
                    query_logs_range(&node_c, tip, from_block, to_block, &filter, limit)
                        .map_err(|e| (-32602, e))?;
                serde_json::to_value(logs).map_err(|e| (-32000, e.to_string()))
            })
            .await
        }

        // ---- Contracts, State & Proofs ----
        "fort_call" => {
            let (obj, positional_block) = if params.is_array() {
                (
                    params.get(0).cloned().unwrap_or(Value::Null),
                    params.get(1).cloned(),
                )
            } else {
                (params, None)
            };
            let to_s = obj
                .get("to")
                .and_then(|v| v.as_str())
                .ok_or_else(|| (-32602, "missing `to`".to_string()))?;
            let contract = parse_address_flexible(to_s).map_err(|e| (-32602, e))?;
            let data_hex = obj
                .get("data_hex")
                .or_else(|| obj.get("data"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let payload =
                hex::decode(data_hex.trim_start_matches("0x")).map_err(|e| (-32602, e.to_string()))?;
            if payload.len() > MAX_READONLY_CALL_PAYLOAD_BYTES {
                return Err((
                    -32602,
                    format!("call payload exceeds maximum {MAX_READONLY_CALL_PAYLOAD_BYTES} bytes"),
                ));
            }
            let caller_tag: [u8; 32] = match obj
                .get("caller_tag_hex")
                .or_else(|| obj.get("caller_tag"))
                .or_else(|| obj.get("callerTag"))
                .and_then(|v| v.as_str())
            {
                Some(h) if !h.is_empty() => parse_hash32(h).map_err(|e| (-32602, e))?,
                _ => [0u8; 32],
            };
            let block_val = positional_block.as_ref().or_else(|| {
                obj.get("height")
                    .or_else(|| obj.get("block"))
                    .or_else(|| obj.get("block_number"))
                    .or_else(|| obj.get("blockNumber"))
            });
            let target_height =
                parse_optional_block_height(block_val, node.latest_height()).map_err(|e| (-32602, e))?;
            let _call_permit = policy
                .blocking_sem
                .clone()
                .try_acquire_owned()
                .map_err(|_| (-32005, "RPC call concurrency limit reached; retry shortly".to_string()))?;
            let (out, height, state_root) = tokio::time::timeout(
                RPC_CALL_TIMEOUT,
                node.call_contract_readonly_at(contract, caller_tag, payload, target_height),
            )
            .await
            .map_err(|_| (-32000, "contract read-only call timed out".to_string()))?
            .map_err(|e| (-32000, e.to_string()))?;
            ensure_rpc_ready(node, policy)?;
            Ok(json!({
                "output_hex": hex::encode(out),
                "caller_tag_hex": hex::encode(caller_tag),
                "height": height,
                "state_root": hex::encode(state_root),
            }))
        }

        "fort_getAccount" => {
            let addr_s = param_at(&params, "address", 0)
                .and_then(|v| v.as_str())
                .ok_or_else(|| (-32602, "missing address".to_string()))?;
            let addr = parse_address_flexible(addr_s).map_err(|e| (-32602, e))?;
            let block_val = param_at(&params, "height", 1)
                .or_else(|| params.get("block"))
                .or_else(|| params.get("block_number"));
            let target_height =
                parse_optional_block_height(block_val, node.latest_height()).map_err(|e| (-32602, e))?;
            let node_c = node.clone();
            let res = run_blocking_rpc(policy, move || {
                let (acct, _, _) = node_c
                    .get_account_at(&addr, target_height)
                    .map_err(|e| (-32000, e.to_string()))?;
                serde_json::to_value(acct).map_err(|e| (-32000, e.to_string()))
            })
            .await?;
            ensure_rpc_ready(node, policy)?;
            Ok(res)
        }

        "fort_getCode" => {
            let addr_s = param_at(&params, "address", 0)
                .and_then(|v| v.as_str())
                .ok_or_else(|| (-32602, "missing address".to_string()))?;
            let addr = parse_address_flexible(addr_s).map_err(|e| (-32602, e))?;
            let block_val = param_at(&params, "height", 1)
                .or_else(|| params.get("block"))
                .or_else(|| params.get("block_number"));
            let target_height =
                parse_optional_block_height(block_val, node.latest_height()).map_err(|e| (-32602, e))?;
            let node_c = node.clone();
            let res = run_blocking_rpc(policy, move || {
                build_code_info_value_at(&node_c, &addr, target_height).map_err(|e| (-32000, e))
            })
            .await?;
            ensure_rpc_ready(node, policy)?;
            Ok(res)
        }

        "fort_getStorageAt" => {
            let addr_s = param_at(&params, "address", 0)
                .and_then(|v| v.as_str())
                .ok_or_else(|| (-32602, "missing address".to_string()))?;
            let key_s = param_at(&params, "key", 1)
                .or_else(|| params.get("key_hex"))
                .or_else(|| params.get("slot"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| (-32602, "missing key/slot hex".to_string()))?;
            let addr = parse_address_flexible(addr_s).map_err(|e| (-32602, e))?;
            let key_bytes =
                hex::decode(key_s.trim_start_matches("0x")).map_err(|e| (-32602, e.to_string()))?;
            let block_val = param_at(&params, "height", 2)
                .or_else(|| params.get("block"))
                .or_else(|| params.get("block_number"));
            let target_height =
                parse_optional_block_height(block_val, node.latest_height()).map_err(|e| (-32602, e))?;
            let node_c = node.clone();
            let res = run_blocking_rpc(policy, move || {
                if let Some(req_h) = target_height {
                    let (val, height, state_root) = node_c
                        .get_storage_at(&addr, &key_bytes, Some(req_h))
                        .map_err(|e| (-32000, e.to_string()))?;
                    Ok(json!({
                        "address": addr.to_bech32m(),
                        "key_hex": hex::encode(&key_bytes),
                        "value_hex": val.map(hex::encode),
                        "height": height,
                        "state_root": hex::encode(state_root),
                    }))
                } else {
                    let (height, roots, val) = node_c
                        .provider()
                        .snapshot_storage_slot(&addr, &key_bytes)
                        .map_err(|e| (-32000, e.to_string()))?;
                    Ok(json!({
                        "address": addr.to_bech32m(),
                        "key_hex": hex::encode(&key_bytes),
                        "value_hex": val.map(hex::encode),
                        "height": height,
                        "state_root": hex::encode(roots.state_root),
                    }))
                }
            })
            .await?;
            ensure_rpc_ready(node, policy)?;
            Ok(res)
        }

        "fort_getProof" => {
            let addr_s = param_at(&params, "address", 0)
                .and_then(|v| v.as_str())
                .ok_or_else(|| (-32602, "missing address".to_string()))?;
            let addr = parse_address_flexible(addr_s).map_err(|e| (-32602, e))?;
            let mut key_bytes_list: Vec<Vec<u8>> = Vec::new();
            if let Some(keys) = param_at(&params, "storage_keys", 1)
                .or_else(|| params.get("storageKeys"))
                .and_then(|v| v.as_array())
            {
                if keys.len() > 64 {
                    return Err((-32602, "maximum 64 storage_keys per fort_getProof call".into()));
                }
                for kv in keys {
                    let ks = kv
                        .as_str()
                        .ok_or_else(|| (-32602, "storage key must be hex string".to_string()))?;
                    let kb = hex::decode(ks.trim_start_matches("0x"))
                        .map_err(|e| (-32602, e.to_string()))?;
                    key_bytes_list.push(kb);
                }
            }
            let node_c = node.clone();
            let res = run_blocking_rpc(policy, move || {
                let (height, roots, acct, acct_proof, storage_entries) = node_c
                    .provider()
                    .snapshot_account_proof(&addr, &key_bytes_list)
                    .map_err(|e| (-32000, e.to_string()))?;
                let storage_proofs: Vec<Value> = storage_entries
                    .into_iter()
                    .map(|(kb, val, sp)| {
                        json!({
                            "key_hex": hex::encode(&kb),
                            "value_hex": val.map(hex::encode),
                            "proof": format_smt_proof(sp),
                        })
                    })
                    .collect();
                Ok(json!({
                    "address": addr.to_bech32m(),
                    "height": height,
                    "state_root": hex::encode(roots.state_root),
                    "accounts_root": hex::encode(roots.accounts_root),
                    "storage_root": hex::encode(acct.storage_root),
                    "account": acct,
                    "account_proof": format_smt_proof(acct_proof),
                    "storage_proofs": storage_proofs,
                }))
            })
            .await?;
            ensure_rpc_ready(node, policy)?;
            Ok(res)
        }

        // ---- Finality & Shielded Pool ----
        "fort_getFinalityCertificate" => {
            let req_quorum = policy.require_quorum_readiness;
            let h_val = param_at(&params, "height", 0)
                .or_else(|| params.get("block"))
                .ok_or_else(|| (-32602, "missing height".to_string()))?;
            let h = resolve_block_tag_value(node, req_quorum, h_val).map_err(|e| (-32602, e))?;
            let nearest = param_at(&params, "nearest", 1)
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let node_c = node.clone();
            run_blocking_rpc(policy, move || {
                let cert = if nearest {
                    node_c.get_nearest_finality_certificate(h)
                } else {
                    node_c.get_finality_certificate(h)
                };
                match cert {
                    Some(c) => Ok(finality_cert_to_rpc_json(c)),
                    None => Ok(Value::Null),
                }
            })
            .await
        }

        "fort_getLatestFinalityCertificate" => {
            let node_c = node.clone();
            run_blocking_rpc(policy, move || match node_c.latest_finality_certificate() {
                Some(c) => Ok(finality_cert_to_rpc_json(c)),
                None => Ok(Value::Null),
            })
            .await
        }

        "fort_listFinalityHeights" => {
            let after = param_at(&params, "after", 0)
                .or_else(|| params.get("after_height"))
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let limit = param_at(&params, "limit", 1)
                .and_then(|v| v.as_u64())
                .unwrap_or(256)
                .clamp(1, 1000) as usize;
            let node_c = node.clone();
            run_blocking_rpc(policy, move || {
                let (heights, total_count) = node_c
                    .list_finality_certificate_heights_paged(after, limit)
                    .map_err(|e| (-32000, e.to_string()))?;
                Ok(json!({
                    "count": total_count,
                    "returned": heights.len(),
                    "after": after,
                    "limit": limit,
                    "next_after": heights.last().copied(),
                    "heights": heights,
                }))
            })
            .await
        }

        "fort_getNullifier" => {
            let nf_s = param_at(&params, "nullifier", 0)
                .and_then(|v| v.as_str())
                .ok_or_else(|| (-32602, "missing nullifier".to_string()))?;
            let nf = parse_hash32(nf_s).map_err(|e| (-32602, e))?;
            let node_c = node.clone();
            let res = run_blocking_rpc(policy, move || {
                let spent = node_c
                    .provider()
                    .has_nullifier(&nf)
                    .map_err(|e| (-32000, e.to_string()))?;
                Ok(json!({ "nullifier": hex::encode(nf), "spent": spent }))
            })
            .await?;
            ensure_rpc_ready(node, policy)?;
            Ok(res)
        }

        "fort_listNotes" => {
            let from = param_at(&params, "from", 0)
                .or_else(|| params.get("cursor"))
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let limit = param_at(&params, "limit", 1)
                .and_then(|v| v.as_u64())
                .unwrap_or(100)
                .min(1000) as usize;
            let compact = param_at(&params, "compact", 2)
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let envelope = param_at(&params, "envelope", 3)
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let node_c = node.clone();
            let res = run_blocking_rpc(policy, move || {
                let fetch_limit = if envelope { limit.saturating_add(1) } else { limit };
                let mut notes = node_c
                    .list_notes(from, fetch_limit)
                    .map_err(|e| (-32000, e.to_string()))?;
                let has_more = envelope && notes.len() > limit;
                if has_more {
                    notes.truncate(limit);
                }
                let next_cursor = notes
                    .last()
                    .map(|n| n.leaf_index.saturating_add(1))
                    .unwrap_or(from);
                let items = if compact {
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
                    Value::Array(slim)
                } else {
                    serde_json::to_value(notes).map_err(|e| (-32000, e.to_string()))?
                };
                if envelope {
                    let epoch = node_c
                        .provider()
                        .get_chain_meta()
                        .map(|m| m.note_tree_epoch)
                        .unwrap_or(0);
                    Ok(json!({
                        "epoch": epoch,
                        "from": from,
                        "limit": limit,
                        "next_cursor": next_cursor,
                        "has_more": has_more,
                        "notes": items,
                    }))
                } else {
                    Ok(items)
                }
            })
            .await?;
            ensure_rpc_ready(node, policy)?;
            Ok(res)
        }

        "fort_getNotePath" => {
            let idx = param_at(&params, "leaf_index", 0)
                .and_then(|v| v.as_u64())
                .ok_or_else(|| (-32602, "missing leaf_index".to_string()))?;
            let node_c = node.clone();
            let res = run_blocking_rpc(policy, move || {
                let (height, note_root, path_opt) = node_c
                    .provider()
                    .snapshot_note_merkle_path(idx)
                    .map_err(|e| (-32000, e.to_string()))?;
                match path_opt {
                    Some(p) => Ok(json!({
                        "height": height,
                        "note_root": hex::encode(note_root),
                        "path": p,
                    })),
                    None => Ok(Value::Null),
                }
            })
            .await?;
            ensure_rpc_ready(node, policy)?;
            Ok(res)
        }

        "fort_getEpochNotes" => {
            let epoch = param_at(&params, "epoch", 0)
                .and_then(|v| v.as_u64())
                .ok_or_else(|| (-32602, "missing epoch".to_string()))?;
            let from = param_at(&params, "from", 1)
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let limit = param_at(&params, "limit", 2)
                .and_then(|v| v.as_u64())
                .unwrap_or(100)
                .min(1000) as usize;
            let node_c = node.clone();
            let res = run_blocking_rpc(policy, move || {
                let notes = node_c
                    .list_epoch_notes(epoch, from, limit)
                    .map_err(|e| (-32000, e.to_string()))?;
                serde_json::to_value(notes).map_err(|e| (-32000, e.to_string()))
            })
            .await?;
            ensure_rpc_ready(node, policy)?;
            Ok(res)
        }

        "fort_getHistoricalNotePath" => {
            let epoch = param_at(&params, "epoch", 0)
                .and_then(|v| v.as_u64())
                .ok_or_else(|| (-32602, "missing epoch".to_string()))?;
            let local_index = param_at(&params, "local_index", 1)
                .and_then(|v| v.as_u64())
                .ok_or_else(|| (-32602, "missing local_index".to_string()))?;
            let node_c = node.clone();
            let res = run_blocking_rpc(policy, move || {
                match node_c
                    .historical_note_merkle_path(epoch, local_index)
                    .map_err(|e| (-32000, e.to_string()))?
                {
                    Some((path_obj, anchor_root)) => Ok(json!({
                        "epoch": epoch,
                        "anchor_root": hex::encode(anchor_root),
                        "merkle_path": path_obj,
                    })),
                    None => Ok(Value::Null),
                }
            })
            .await?;
            ensure_rpc_ready(node, policy)?;
            Ok(res)
        }

        // ---- Dev-Only ----
        "fort_produceBlock" => {
            if !policy.enable_dev_produce_block {
                return Err((
                    -32000,
                    "fort_produceBlock is disabled on public RPC endpoints".into(),
                ));
            }
            let blk = node
                .produce_block_now()
                .await
                .map_err(|e| (-32000, e.to_string()))?;
            serde_json::to_value(blk).map_err(|e| (-32000, e.to_string()))
        }

        other => Err((-32601, format!("unknown RPC method: {other}"))),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum WsSubscription {
    NewHeads,
    NewBlocks { include_witnesses: bool },
    Logs { filter: LogFilter },
    Finality,
    NewPendingTransactions,
}

async fn ws_send_bounded<S>(
    ws: &mut S,
    msg: tokio_tungstenite::tungstenite::Message,
) -> bool
where
    S: futures::SinkExt<tokio_tungstenite::tungstenite::Message> + Unpin,
{
    matches!(
        tokio::time::timeout(WS_SEND_TIMEOUT, ws.send(msg)).await,
        Ok(Ok(()))
    )
}

/// Sends a WebSocket text frame only if within `MAX_RPC_RESPONSE_BYTES` and `WS_SEND_TIMEOUT` (`[RPC-03]`).
async fn ws_send_text_capped<S>(ws: &mut S, text: String) -> bool
where
    S: futures::SinkExt<tokio_tungstenite::tungstenite::Message> + Unpin,
{
    if text.len() > MAX_RPC_RESPONSE_BYTES {
        return true;
    }
    ws_send_bounded(ws, tokio_tungstenite::tungstenite::Message::Text(text.into())).await
}

async fn get_or_build_ws_block_fanout(
    node: &FortNode,
    policy: &RpcRuntimePolicy,
    height: u64,
) -> Option<Arc<CachedBlockFanout>> {
    {
        let cache = policy.ws_block_cache.read().await;
        if let Some(ref entry) = *cache {
            if entry.height == height {
                return Some(entry.clone());
            }
        }
    }
    let _fill_guard = policy.ws_block_cache_fill_lock.lock().await;
    {
        let cache = policy.ws_block_cache.read().await;
        if let Some(ref entry) = *cache {
            if entry.height == height {
                return Some(entry.clone());
            }
        }
    }
    let node_c = node.clone();
    let built = run_blocking_rpc(policy, move || {
        let Some(blk) = node_c.get_block(height) else {
            return Ok(None);
        };
        let fh = node_c.finalized_height();
        let block_hash = hex::encode(blk.header.block_hash());
        let head_val = json!({
            "block_hash": block_hash,
            "height": blk.header.height,
            "finalized_height": fh,
            "tx_count": blk.txs.len(),
            "header": hexify_rpc_bytes(serde_json::to_value(&blk.header).unwrap_or(Value::Null)),
        });
        let head_result_json: Arc<str> = Arc::from(
            serde_json::to_string(&head_val).unwrap_or_else(|_| "{}".to_string()),
        );
        // `NETWORK-004`: Stream WS block fanout JSON through `LimitedWriter` without building 40× Value DOMs!
        let block_no_witness_json: Arc<str> = match serialize_block_capped_bytes(&blk, false, Some(fh)) {
            Ok(bytes) => Arc::from(String::from_utf8(bytes).unwrap_or_else(|_| "{}".to_string())),
            Err(()) => Arc::from("{}"),
        };
        let block_with_witness_json: Arc<str> = match serialize_block_capped_bytes(&blk, true, Some(fh)) {
            Ok(bytes) => Arc::from(String::from_utf8(bytes).unwrap_or_else(|_| "{}".to_string())),
            Err(()) => Arc::from("{}"),
        };
        let mut logs = Vec::new();
        let mut log_index = 0u32;
        for receipt in &blk.receipts {
            if receipt.events.is_empty() {
                continue;
            }
            let tx_idx = receipt.tx_index as usize;
            let addr = emitting_address_for_tx(&blk, tx_idx, receipt);
            let tx_hash = hex::encode(receipt.tx_hash);
            for raw in &receipt.events {
                let effective_addr = fort_vm::slots::unwrap_event_emitter(raw).0.or(addr);
                let decoded = decode_receipt_event(
                    blk.header.height,
                    &block_hash,
                    blk.header.timestamp_ms,
                    &tx_hash,
                    receipt.tx_index,
                    log_index,
                    addr,
                    raw,
                );
                log_index = log_index.saturating_add(1);
                let log_json: Arc<str> = Arc::from(
                    serde_json::to_string(&decoded).unwrap_or_else(|_| "{}".to_string()),
                );
                logs.push((effective_addr, decoded, log_json));
            }
        }
        Ok(Some(Arc::new(CachedBlockFanout {
            height,
            head_result_json,
            block_no_witness_json,
            block_with_witness_json,
            logs: Arc::new(logs),
        })))
    })
    .await
    .ok()
    .flatten()?;

    let mut cache = policy.ws_block_cache.write().await;
    if cache.as_ref().is_none_or(|prev| height >= prev.height) {
        *cache = Some(built.clone());
    }
    Some(built)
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
    tier: ClientTier,
    query: String,
    node: FortNode,
    policy: Arc<RpcRuntimePolicy>,
    active_limiter: Arc<BoundedQueueLimiter>,
    bucket_key: String,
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
    let echo_fortitude_subprotocol = ws_requested_fortitude_subprotocol(req.headers());

    let max_ws_for_bucket = if tier.is_partner() {
        policy.api_key_max_ws_per_key
    } else {
        MAX_WS_CONNECTIONS_PER_IP
    };

    // Enforce per-IP (public) or per-API-key (partner) WebSocket connection cap with RAII guard.
    let bucket_guard = {
        let mut map = policy.ws_per_bucket.lock().unwrap();
        let entry = map.entry(bucket_key.clone()).or_insert(0);
        if *entry >= max_ws_for_bucket {
            return rate_limited(
                5,
                json!({
                    "error": "websocket connection limit reached",
                    "tier": tier.tier_label(),
                    "limit": max_ws_for_bucket,
                }),
            );
        }
        *entry += 1;
        WsBucketGuard {
            map: policy.ws_per_bucket.clone(),
            key: bucket_key.clone(),
        }
    };

    let ws_sem = if tier.is_partner() {
        policy.partner_ws_sem.clone()
    } else {
        policy.ws_sem.clone()
    };
    let Ok(ws_permit) = ws_sem.try_acquire_owned() else {
        drop(bucket_guard);
        return json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({ "error": "websocket subscriber capacity reached; retry shortly" }),
        );
    };

    let explicit_rpc_mode = query
        .split('&')
        .any(|p| p == "mode=rpc" || p == "mode=jsonrpc");
    let is_partner = tier.is_partner();
    let tier_label = tier.tier_label();

    let accept_key =
        tokio_tungstenite::tungstenite::handshake::derive_accept_key(ws_key.as_bytes());
    let mut block_rx = node.subscribe_blocks();
    let mut finality_rx = node.subscribe_finality();
    let mut pending_rx = node.subscribe_pending_txs();

    tokio::spawn(async move {
        use futures::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::{
            protocol::{Role, WebSocketConfig},
            Message,
        };

        let _bucket_guard = bucket_guard;
        let _permit = ws_permit;
        let Ok(upgraded) = hyper::upgrade::on(req).await else {
            return;
        };
        let mut ws_cfg = WebSocketConfig::default();
        let max_msg = if is_partner { 64 * 1024 } else { 8 * 1024 };
        ws_cfg.max_message_size = Some(max_msg);
        ws_cfg.max_frame_size = Some(max_msg);
        let mut ws = tokio_tungstenite::WebSocketStream::from_raw_socket(
            TokioIo::new(upgraded),
            Role::Server,
            Some(ws_cfg),
        )
        .await;

        // Legacy mode streams `BlockEvent` immediately on connect for existing wallets/UI.
        // Switching to `?mode=rpc` or sending `fort_subscribe`/`eth_subscribe` transitions into
        // clean JSON-RPC 2.0 subscription delivery (`fort_subscription`).
        let mut legacy_mode = !explicit_rpc_mode;
        let mut subs: HashMap<String, WsSubscription> = HashMap::new();
        let mut next_sub_seq: u64 = 1;

        let head = if policy.require_quorum_readiness {
            let Some(ready) = node.ready_head() else {
                return;
            };
            Some(ready)
        } else {
            node.current_head_event().ok()
        };
        let mut sent_height = head.as_ref().map(|event| event.height);
        if legacy_mode {
            if let Some(text) = head.and_then(|event| serde_json::to_string(&event).ok()) {
                if !ws_send_bounded(&mut ws, Message::Text(text.into())).await {
                    return;
                }
            }
        }

        let mut ready_check = tokio::time::interval(std::time::Duration::from_secs(1));
        let mut heartbeat = tokio::time::interval(std::time::Duration::from_secs(25));
        heartbeat.tick().await;

        async fn dispatch_block_to_subs<S>(
            ws: &mut S,
            node: &FortNode,
            policy: &RpcRuntimePolicy,
            subs: &HashMap<String, WsSubscription>,
            height: u64,
        ) -> bool
        where
            S: SinkExt<Message> + Unpin,
        {
            if subs.is_empty() || height == 0 {
                return true;
            }
            let needs_block = subs.values().any(|s| {
                matches!(
                    s,
                    WsSubscription::NewHeads
                        | WsSubscription::NewBlocks { .. }
                        | WsSubscription::Logs { .. }
                )
            });
            if !needs_block {
                return true;
            }
            // Share ONE fetch + serialization per height across all connected WS clients (`[RPC-03]`).
            let Some(cached) = get_or_build_ws_block_fanout(node, policy, height).await else {
                return true;
            };
            for (sub_id, sub) in subs {
                match sub {
                    WsSubscription::NewHeads => {
                        let text = format!(
                            r#"{{"jsonrpc":"2.0","method":"fort_subscription","params":{{"subscription":"{sub_id}","result":{}}}}}"#,
                            cached.head_result_json
                        );
                        if !ws_send_text_capped(ws, text).await {
                            return false;
                        }
                    }
                    WsSubscription::NewBlocks { include_witnesses } => {
                        let body_json = if *include_witnesses {
                            &cached.block_with_witness_json
                        } else {
                            &cached.block_no_witness_json
                        };
                        let text = format!(
                            r#"{{"jsonrpc":"2.0","method":"fort_subscription","params":{{"subscription":"{sub_id}","result":{body_json}}}}}"#
                        );
                        if !ws_send_text_capped(ws, text).await {
                            return false;
                        }
                    }
                    WsSubscription::Logs { filter } => {
                        for (addr, decoded, log_json) in cached.logs.iter() {
                            if filter.matches(*addr, decoded) {
                                let text = format!(
                                    r#"{{"jsonrpc":"2.0","method":"fort_subscription","params":{{"subscription":"{sub_id}","result":{log_json}}}}}"#
                                );
                                if !ws_send_text_capped(ws, text).await {
                                    return false;
                                }
                            }
                        }
                    }
                    WsSubscription::Finality | WsSubscription::NewPendingTransactions => {}
                }
            }
            true
        }

        loop {
            tokio::select! {
                _ = ready_check.tick(), if policy.require_quorum_readiness => {
                    let Some(head) = node.ready_head() else { break };
                    if sent_height != Some(head.height) {
                        let prev = sent_height.unwrap_or(head.height.saturating_sub(1));
                        sent_height = Some(head.height);
                        if legacy_mode {
                            let Ok(text) = serde_json::to_string(&head) else { break };
                            if !ws_send_text_capped(&mut ws, text).await { break; }
                        } else {
                            let start = (prev + 1).max(head.height.saturating_sub(16));
                            for h in start..=head.height {
                                if !dispatch_block_to_subs(&mut ws, &node, &policy, &subs, h).await {
                                    return;
                                }
                            }
                        }
                    }
                }
                _ = heartbeat.tick() => {
                    if !ws_send_bounded(&mut ws, Message::Ping(Bytes::new())).await {
                        break;
                    }
                }
                ev = block_rx.recv() => {
                    if policy.require_quorum_readiness {
                        if matches!(ev, Err(tokio::sync::broadcast::error::RecvError::Closed)) { break; }
                        // Rely cleanly on `ready_check` tick + `node.ready_head()` without blocking sleeps (`[RPC-03]`).
                        let Some(head) = node.ready_head() else { continue };
                        if sent_height == Some(head.height) { continue; }
                        let prev = sent_height.unwrap_or(head.height.saturating_sub(1));
                        sent_height = Some(head.height);
                        if legacy_mode {
                            let Ok(text) = serde_json::to_string(&head) else { break };
                            if !ws_send_text_capped(&mut ws, text).await { break; }
                        } else {
                            let start = (prev + 1).max(head.height.saturating_sub(16));
                            for h in start..=head.height {
                                if !dispatch_block_to_subs(&mut ws, &node, &policy, &subs, h).await {
                                    return;
                                }
                            }
                        }
                        continue;
                    }
                    match ev {
                        Ok(block_ev) => {
                            sent_height = Some(block_ev.height);
                            if legacy_mode {
                                if let Ok(text) = serde_json::to_string(&block_ev) {
                                    if !ws_send_text_capped(&mut ws, text).await {
                                        break;
                                    }
                                }
                            } else if !dispatch_block_to_subs(&mut ws, &node, &policy, &subs, block_ev.height).await {
                                break;
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                            if let Ok(head) = node.current_head_event() {
                                sent_height = Some(head.height);
                                if legacy_mode {
                                    if let Ok(text) = serde_json::to_string(&head) {
                                        if !ws_send_text_capped(&mut ws, text).await {
                                            break;
                                        }
                                    }
                                } else if !dispatch_block_to_subs(&mut ws, &node, &policy, &subs, head.height).await {
                                    break;
                                }
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
                cert_ev = finality_rx.recv() => {
                    match cert_ev {
                        Ok(cert) => {
                            if policy.require_quorum_readiness && !node.rpc_ready() {
                                continue;
                            }
                            for (sub_id, sub) in &subs {
                                if matches!(sub, WsSubscription::Finality) {
                                    let payload = json!({
                                        "jsonrpc": "2.0",
                                        "method": "fort_subscription",
                                        "params": {
                                            "subscription": sub_id,
                                            "result": cert,
                                        },
                                    });
                                    if let Ok(text) = serde_json::to_string(&payload) {
                                        if !ws_send_text_capped(&mut ws, text).await {
                                            return;
                                        }
                                    }
                                }
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
                tx_ev = pending_rx.recv() => {
                    match tx_ev {
                        Ok(tx_hash) => {
                            if policy.require_quorum_readiness && !node.rpc_ready() {
                                continue;
                            }
                            let tx_hex = hex::encode(tx_hash);
                            for (sub_id, sub) in &subs {
                                if matches!(sub, WsSubscription::NewPendingTransactions) {
                                    let payload = json!({
                                        "jsonrpc": "2.0",
                                        "method": "fort_subscription",
                                        "params": {
                                            "subscription": sub_id,
                                            "result": { "tx_hash": tx_hex },
                                        },
                                    });
                                    if let Ok(text) = serde_json::to_string(&payload) {
                                        if !ws_send_text_capped(&mut ws, text).await {
                                            return;
                                        }
                                    }
                                }
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
                incoming = ws.next() => {
                    match incoming {
                        Some(Ok(Message::Ping(data))) => {
                            if !ws_send_bounded(&mut ws, Message::Pong(data)).await {
                                break;
                            }
                        }
                        Some(Ok(Message::Text(text))) => {
                            let req_res: Result<JsonRpcReq, _> = serde_json::from_str(text.as_str());
                            let resp_val = match req_res {
                                Err(e) => {
                                    // Meter invalid JSON frames with cost 1 (`[RPC-01]`).
                                    if active_limiter.try_acquire(&bucket_key).is_none() {
                                        json!({
                                            "jsonrpc": "2.0",
                                            "id": Value::Null,
                                            "error": { "code": -32029, "message": "RPC request budget exhausted" },
                                        })
                                    } else {
                                        json!({
                                            "jsonrpc": "2.0",
                                            "id": Value::Null,
                                            "error": { "code": -32700, "message": format!("parse error: {e}") },
                                        })
                                    }
                                }
                                Ok(rpc) => {
                                    let id = rpc.id.unwrap_or(Value::Null);
                                    match rpc.method.as_str() {
                                        "fort_subscribe" | "eth_subscribe" => {
                                            if policy.require_quorum_readiness && !node.rpc_ready() {
                                                json!({
                                                    "jsonrpc": "2.0",
                                                    "id": id,
                                                    "error": {
                                                        "code": -32005,
                                                        "message": "waiting for current quorum and complete history",
                                                    },
                                                })
                                            } else if let Some(_ws_call_permits) = active_limiter.try_acquire(&bucket_key) {
                                                let topic = param_at(&rpc.params, "topic", 0)
                                                    .and_then(|v| v.as_str())
                                                    .unwrap_or("");
                                                let parsed_sub: Result<WsSubscription, String> = match topic {
                                                    "newHeads" => Ok(WsSubscription::NewHeads),
                                                    "newBlocks" => {
                                                        let include_witnesses = param_at(&rpc.params, "options", 1)
                                                            .and_then(|o| o.get("include_witnesses"))
                                                            .and_then(|v| v.as_bool())
                                                            .unwrap_or(false);
                                                        if include_witnesses && !is_partner {
                                                            Err("newBlocks with include_witnesses=true requires a partner API key".to_string())
                                                        } else {
                                                            Ok(WsSubscription::NewBlocks { include_witnesses })
                                                        }
                                                    }
                                                    "logs" => {
                                                        let filter_obj = param_at(&rpc.params, "filter", 1)
                                                            .cloned()
                                                            .unwrap_or_else(|| json!({}));
                                                        parse_log_filter_from_json(&filter_obj)
                                                            .map(|filter| WsSubscription::Logs { filter })
                                                    }
                                                    "finality" => Ok(WsSubscription::Finality),
                                                    "newPendingTransactions" => Ok(WsSubscription::NewPendingTransactions),
                                                    other => Err(format!(
                                                        "unsupported subscription `{other}` (expected newHeads, newBlocks, logs, finality, or newPendingTransactions)"
                                                    )),
                                                };
                                                match parsed_sub {
                                                    Ok(sub) => {
                                                        // Deduplicate identical subscriptions per connection including `Logs` (`[RPC-03]`).
                                                        let should_dedup = matches!(
                                                            sub,
                                                            WsSubscription::NewHeads
                                                                | WsSubscription::Finality
                                                                | WsSubscription::NewPendingTransactions
                                                                | WsSubscription::Logs { .. }
                                                        );
                                                        if should_dedup {
                                                            if let Some((existing_id, _)) =
                                                                subs.iter().find(|(_, existing)| *existing == &sub)
                                                            {
                                                                legacy_mode = false;
                                                                json!({ "jsonrpc": "2.0", "id": id, "result": existing_id.clone() })
                                                            } else if subs.len() >= MAX_WS_SUBSCRIPTIONS_PER_CONN {
                                                                json!({
                                                                    "jsonrpc": "2.0",
                                                                    "id": id,
                                                                    "error": {
                                                                        "code": -32000,
                                                                        "message": format!("max {MAX_WS_SUBSCRIPTIONS_PER_CONN} subscriptions per WebSocket"),
                                                                    },
                                                                })
                                                            } else {
                                                                legacy_mode = false;
                                                                let sub_id = format!("0x{:x}", next_sub_seq);
                                                                next_sub_seq = next_sub_seq.saturating_add(1);
                                                                subs.insert(sub_id.clone(), sub);
                                                                json!({ "jsonrpc": "2.0", "id": id, "result": sub_id })
                                                            }
                                                        } else if matches!(sub, WsSubscription::NewBlocks { .. })
                                                            && subs.values().any(|s| matches!(s, WsSubscription::NewBlocks { .. }))
                                                        {
                                                            json!({
                                                                "jsonrpc": "2.0",
                                                                "id": id,
                                                                "error": {
                                                                    "code": -32000,
                                                                    "message": "at most 1 active newBlocks subscription per WebSocket connection",
                                                                },
                                                            })
                                                        } else if subs.len() >= MAX_WS_SUBSCRIPTIONS_PER_CONN {
                                                            json!({
                                                                "jsonrpc": "2.0",
                                                                "id": id,
                                                                "error": {
                                                                    "code": -32000,
                                                                    "message": format!("max {MAX_WS_SUBSCRIPTIONS_PER_CONN} subscriptions per WebSocket"),
                                                                },
                                                            })
                                                        } else {
                                                            legacy_mode = false;
                                                            let sub_id = format!("0x{:x}", next_sub_seq);
                                                            next_sub_seq = next_sub_seq.saturating_add(1);
                                                            subs.insert(sub_id.clone(), sub);
                                                            json!({ "jsonrpc": "2.0", "id": id, "result": sub_id })
                                                        }
                                                    }
                                                    Err(msg) => json!({
                                                        "jsonrpc": "2.0",
                                                        "id": id,
                                                        "error": { "code": -32602, "message": msg },
                                                    }),
                                                }
                                            } else {
                                                json!({
                                                    "jsonrpc": "2.0",
                                                    "id": id,
                                                    "error": {
                                                        "code": -32029,
                                                        "message": "RPC request budget exhausted",
                                                    },
                                                })
                                            }
                                        }
                                        "fort_unsubscribe" | "eth_unsubscribe" => {
                                            // Meter unsubscribe frames with cost 1 (`[RPC-01]`).
                                            if active_limiter.try_acquire(&bucket_key).is_none() {
                                                json!({
                                                    "jsonrpc": "2.0",
                                                    "id": id,
                                                    "error": {
                                                        "code": -32029,
                                                        "message": "RPC request budget exhausted",
                                                    },
                                                })
                                            } else {
                                                let sub_id = param_at(&rpc.params, "subscription", 0)
                                                    .and_then(|v| v.as_str())
                                                    .unwrap_or("");
                                                let removed = subs.remove(sub_id).is_some();
                                                json!({ "jsonrpc": "2.0", "id": id, "result": removed })
                                            }
                                        }
                                        other => {
                                            if policy.require_quorum_readiness && !node.rpc_ready() {
                                                json!({
                                                    "jsonrpc": "2.0",
                                                    "id": id,
                                                    "error": {
                                                        "code": -32005,
                                                        "message": "waiting for current quorum and complete history",
                                                    },
                                                })
                                            } else {
                                                let cost = clamped_permit_cost(
                                                    &active_limiter,
                                                    rpc_method_permit_cost(other),
                                                );
                                                if let Some(_ws_call_permits) =
                                                    active_limiter.try_acquire_weighted(&bucket_key, cost)
                                                {
                                                    if matches!(
                                                        other,
                                                        "fort_getBlock"
                                                            | "fort_getBlockByNumber"
                                                            | "fort_getBlockByHash"
                                                            | "fort_getBlocks"
                                                    ) {
                                                        // `NETWORK-004`: Stream block JSON directly over WebSocket
                                                        // without materializing a `serde_json::Value` DOM!
                                                        let streamed_out = match tokio::time::timeout(
                                                            RPC_CALL_TIMEOUT,
                                                            dispatch_json_rpc_block_stream(
                                                                &node,
                                                                &policy,
                                                                other,
                                                                rpc.params,
                                                            ),
                                                        )
                                                        .await
                                                        {
                                                            Ok(Ok(Some(raw_bytes))) => {
                                                                let id_bytes = serde_json::to_vec(&id)
                                                                    .unwrap_or_else(|_| b"null".to_vec());
                                                                let total = 27 + id_bytes.len() + raw_bytes.len();
                                                                if total > MAX_RPC_RESPONSE_BYTES {
                                                                    serde_json::to_string(&json!({
                                                                        "jsonrpc": "2.0",
                                                                        "id": id,
                                                                        "error": {
                                                                            "code": -32001,
                                                                            "message": "block response exceeds MAX_RPC_RESPONSE_BYTES; retry with include_witnesses=false",
                                                                        },
                                                                    }))
                                                                    .unwrap_or_else(|_| "{}".into())
                                                                } else {
                                                                    let mut out = Vec::with_capacity(total);
                                                                    out.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":");
                                                                    out.extend_from_slice(&id_bytes);
                                                                    out.extend_from_slice(b",\"result\":");
                                                                    out.extend_from_slice(&raw_bytes);
                                                                    out.push(b'}');
                                                                    String::from_utf8(out).unwrap_or_else(|_| "{}".into())
                                                                }
                                                            }
                                                            Ok(Ok(None)) => serde_json::to_string(&json!({
                                                                "jsonrpc": "2.0",
                                                                "id": id,
                                                                "result": Value::Null,
                                                            }))
                                                            .unwrap_or_else(|_| "{}".into()),
                                                            Ok(Err((code, msg))) => serde_json::to_string(&json!({
                                                                "jsonrpc": "2.0",
                                                                "id": id,
                                                                "error": { "code": code, "message": msg },
                                                            }))
                                                            .unwrap_or_else(|_| "{}".into()),
                                                            Err(_) => serde_json::to_string(&json!({
                                                                "jsonrpc": "2.0",
                                                                "id": id,
                                                                "error": { "code": -32000, "message": "RPC request timed out" },
                                                            }))
                                                            .unwrap_or_else(|_| "{}".into()),
                                                        };
                                                        if !ws_send_bounded(&mut ws, Message::Text(streamed_out.into())).await {
                                                            break;
                                                        }
                                                        continue;
                                                    }
                                                    match tokio::time::timeout(
                                                        RPC_CALL_TIMEOUT,
                                                        dispatch_json_rpc(&node, &policy, other, rpc.params),
                                                    )
                                                    .await
                                                    {
                                                        Ok(Ok(val)) => json!({ "jsonrpc": "2.0", "id": id, "result": val }),
                                                        Ok(Err((code, msg))) => json!({
                                                            "jsonrpc": "2.0",
                                                            "id": id,
                                                            "error": { "code": code, "message": msg },
                                                        }),
                                                        Err(_) => json!({
                                                            "jsonrpc": "2.0",
                                                            "id": id,
                                                            "error": { "code": -32000, "message": "RPC request timed out" },
                                                        }),
                                                    }
                                                } else {
                                                    json!({
                                                        "jsonrpc": "2.0",
                                                        "id": id,
                                                        "error": {
                                                            "code": -32029,
                                                            "message": "RPC request budget exhausted",
                                                        },
                                                    })
                                                }
                                            }
                                        }
                                    }
                                }
                            };
                            // `NETWORK-015`: Apply `hexify_rpc_bytes` uniformly to WebSocket JSON-RPC replies!
                            let resp_val = hexify_rpc_bytes(resp_val);
                            if let Ok(out) = serde_json::to_string(&resp_val) {
                                let final_out = if out.len() > MAX_RPC_RESPONSE_BYTES {
                                    let id = resp_val.get("id").cloned().unwrap_or(Value::Null);
                                    serde_json::to_string(&json!({
                                        "jsonrpc": "2.0",
                                        "id": id,
                                        "error": {
                                            "code": -32000,
                                            "message": format!("RPC response exceeds maximum allowed size of {} bytes", MAX_RPC_RESPONSE_BYTES),
                                        },
                                    }))
                                    .unwrap_or_else(|_| "{}".into())
                                } else {
                                    out
                                };
                                if !ws_send_bounded(&mut ws, Message::Text(final_out.into())).await {
                                    break;
                                }
                            }
                        }
                        Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                        Some(Ok(_)) => {}
                    }
                }
            }
        }
    });

    let mut resp_builder = Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(http::header::UPGRADE, "websocket")
        .header(http::header::CONNECTION, "Upgrade")
        .header("sec-websocket-accept", accept_key)
        .header("x-ratelimit-tier", tier_label);
    // `SDK-001` (RFC 6455 §4.1): Echo ONLY `fortitude-ws-v1` (NEVER echoing any API-key token!).
    if echo_fortitude_subprotocol {
        resp_builder = resp_builder.header("sec-websocket-protocol", "fortitude-ws-v1");
    }
    resp_builder.body(Full::new(Bytes::new())).unwrap()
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
    headers.insert(
        "x-forwarded-for",
        "192.0.2.8, 192.0.2.7, 2001:db8:1::7".parse().unwrap(),
    );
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

#[test]
fn decode_forlica_event_record_extracts_name_topic0_and_args() {
    // Format: u16_le(len("Transfer")) || "Transfer" || u8(3) || 96 bytes args
    let mut rec = Vec::new();
    rec.extend_from_slice(&(8u16).to_le_bytes());
    rec.extend_from_slice(b"Transfer");
    rec.push(3u8);
    rec.extend_from_slice(&[0xaa; 32]);
    rec.extend_from_slice(&[0xbb; 32]);
    rec.extend_from_slice(&[0x01; 32]);

    let decoded = decode_receipt_event(
        42,
        "1111",
        1_700_000_000_000,
        "2222",
        0,
        0,
        Some(Address([0x33; 32])),
        &rec,
    );
    assert_eq!(decoded.event_name.as_deref(), Some("Transfer"));
    assert_eq!(decoded.argc, Some(3));
    assert_eq!(
        decoded.topic0.as_deref(),
        Some(hex::encode(sha3_256(b"Transfer")).as_str())
    );
    assert_eq!(decoded.args_hex.as_ref().unwrap().len(), 96 * 2);
    assert!(!decoded.removed);
}

#[test]
fn partner_api_key_hash_authentication_is_strict() {
    let secret = "fort_rk_test_partner_key_0123456789abcdef";
    let secret2 = "fort_rk_test_partner_key_fedcba9876543210";
    let digest1 = sha3_256(secret.as_bytes());
    let digest2 = sha3_256(secret2.as_bytes());
    let hash_hex = hex::encode(digest1);
    let hash_hex2 = hex::encode(digest2);
    // Duplicate label with distinct keys must get distinct digest-prefix buckets (`[RPC-10]`).
    let entries = parse_api_key_entries(
        &[],
        &[
            format!("routescan:{hash_hex}"),
            format!("routescan:{hash_hex2}"),
        ],
    );
    assert_eq!(entries.len(), 2);
    assert_ne!(entries[0].bucket_id, entries[1].bucket_id);
    assert_eq!(entries[0].bucket_id, hex::encode(&digest1[..8]));
    assert_eq!(entries[1].bucket_id, hex::encode(&digest2[..8]));

    let policy = RpcRuntimePolicy {
        require_quorum_readiness: false,
        max_body_bytes: 1024,
        enable_dev_produce_block: false,
        trusted_proxies: HashSet::new(),
        trusted_proxy_networks: Vec::new(),
        api_keys: entries,
        public_max_batch_size: 16,
        api_key_max_batch_size: 64,
        api_key_max_ws_per_key: 64,
        faucet: None,
        upstream_sync_peers: Vec::new(),
        p2p_handle: None,
        p2p_tx_relay_only: false,
        ws_sem: Arc::new(Semaphore::new(8)),
        partner_ws_sem: Arc::new(Semaphore::new(8)),
        blocking_sem: Arc::new(Semaphore::new(8)),
        ws_per_bucket: Arc::new(Mutex::new(HashMap::new())),
        ws_block_cache: Arc::new(tokio::sync::RwLock::new(None)),
        ws_block_cache_fill_lock: Arc::new(tokio::sync::Mutex::new(())),
        prover_verify_sem: Arc::new(Semaphore::new(2)),
        prover_reject_cache: Arc::new(Mutex::new((VecDeque::new(), HashSet::new()))),
        storage_status_cache: Arc::new(Mutex::new(None)),
        storage_sectors_cache: Arc::new(Mutex::new(None)),
    };

    let expected1 = Some(("routescan".to_string(), hex::encode(&digest1[..8])));
    let expected2 = Some(("routescan".to_string(), hex::encode(&digest2[..8])));

    // Valid via X-API-Key
    let mut h1 = http::HeaderMap::new();
    h1.insert("x-api-key", secret.parse().unwrap());
    assert_eq!(policy.authenticate_api_key(&h1, "", false), expected1);

    // Distinct key with duplicate label authenticates to distinct bucket
    let mut h1b = http::HeaderMap::new();
    h1b.insert("x-api-key", secret2.parse().unwrap());
    assert_eq!(policy.authenticate_api_key(&h1b, "", false), expected2);

    // Valid via Authorization: Bearer
    let mut h2 = http::HeaderMap::new();
    h2.insert(
        http::header::AUTHORIZATION,
        format!("Bearer {secret}").parse().unwrap(),
    );
    assert_eq!(policy.authenticate_api_key(&h2, "", false), expected1);

    // `?api_key=` REJECTED on regular HTTP requests (`[RPC-10]`)
    assert_eq!(
        policy.authenticate_api_key(
            &http::HeaderMap::new(),
            &format!("mode=rpc&api_key={secret}"),
            false
        ),
        None
    );

    // `?api_key=` ALLOWED ONLY on WebSocket upgrade requests (`[RPC-10]`)
    assert_eq!(
        policy.authenticate_api_key(
            &http::HeaderMap::new(),
            &format!("mode=rpc&api_key={secret}"),
            true
        ),
        expected1
    );

    // Invalid key rejected
    let mut h_bad = http::HeaderMap::new();
    h_bad.insert("x-api-key", "fort_rk_wrong_key".parse().unwrap());
    assert_eq!(policy.authenticate_api_key(&h_bad, "", false), None);

    // Partner RPS clamping to 1..=5000 (`[RPC-10]`)
    let lim_zero = BoundedQueueLimiter::new_partner(&RpcQueueConfig {
        api_key_max_burst_per_key: 0,
        ..Default::default()
    });
    assert_eq!(lim_zero.max_burst, 1);
    let lim_huge = BoundedQueueLimiter::new_partner(&RpcQueueConfig {
        api_key_max_burst_per_key: 999_999,
        ..Default::default()
    });
    assert_eq!(lim_huge.max_burst, 5_000);
}

#[test]
fn log_filter_empty_sets_topics_validation_and_percent_decode() {
    // `[RPC-08]` explicit empty `address: []` and `topics: [[]]` set `match_none = true`
    let f_empty_addr = parse_log_filter_from_json(&json!({ "address": [] })).unwrap();
    assert!(f_empty_addr.match_none);
    let f_empty_topic = parse_log_filter_from_json(&json!({ "topics": [[]] })).unwrap();
    assert!(f_empty_topic.match_none);
    // Wildcard `topics: [null, null]` is allowed and does not match-none
    let f_wild = parse_log_filter_from_json(&json!({ "topics": [null, null] })).unwrap();
    assert!(!f_wild.match_none);
    // Non-null `topics[1..]` is rejected with error (`-32602`)
    let topic_hex = format!("0x{}", "ab".repeat(32));
    assert!(parse_log_filter_from_json(&json!({ "topics": [null, topic_hex] })).is_err());
    // Percent-decoding query values
    assert_eq!(percent_decode("Transfer%20Event%3A1").unwrap(), "Transfer Event:1");
    assert!(percent_decode("bad%2").is_err());
}

#[test]
fn rpc_response_size_cap_returns_413_and_jsonrpc_error() {
    let oversized = json!({
        "jsonrpc": "2.0",
        "id": 42,
        "result": "x".repeat(MAX_RPC_RESPONSE_BYTES + 64),
    });
    let resp = json_response(StatusCode::OK, oversized);
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // REST oversized response returns clean REST JSON error (not a JSON-RPC envelope) (`[RPC-02]`)
    let oversized_rest = json!({
        "blocks": "x".repeat(MAX_RPC_RESPONSE_BYTES + 64),
    });
    let rest_resp = json_response(StatusCode::OK, oversized_rest);
    assert_eq!(rest_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

#[test]
fn clamped_permit_cost_never_locks_out_low_rps_partner() {
    let lim = BoundedQueueLimiter::new_partner(&RpcQueueConfig {
        api_key_max_burst_per_key: 2,
        burst_window_ms: 60_000,
        ..Default::default()
    });
    assert_eq!(clamped_permit_cost(&lim, 4), 2);
    // A heavy RPC method with cost clamped to 2 must succeed on a 2-RPS partner key (`[RPC-01]`)!
    let p = lim.try_acquire_weighted("partner:low", clamped_permit_cost(&lim, 4));
    assert!(p.is_some());
    drop(p);
    // Second call in same window is rate-limited
    assert!(lim
        .try_acquire_weighted("partner:low", clamped_permit_cost(&lim, 4))
        .is_none());
}

#[tokio::test]
async fn rpc09_tx_and_receipt_visibility_clamped_to_ready_head() {
    use crate::node::NodeConfig;
    use crate::types::{PublicTxBody, TxBody, TxEnvelope, TxKind};
    use crate::upgrade::{ProtocolParams, ProtocolSchedule};
    use fort_crypto::{PqKeypair, SigAlg};
    use fort_state::MemoryStateProvider;
    use fort_vm::FortVm;

    let mut cfg = NodeConfig::devnet_default().unwrap();
    cfg.protocol_schedule = ProtocolSchedule {
        base: ProtocolParams::v1_devnet(),
        upgrades: vec![],
        local_upgrade_signal: None,
    };
    let node = FortNode::new(
        cfg,
        Arc::new(MemoryStateProvider::new()),
        FortVm::with_defaults().unwrap(),
    );
    let alice = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let bob = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    node.credit_genesis_account(alice.address(), 1_000_000_000_000)
        .unwrap();

    let env = TxEnvelope::sign_public(
        TxBody {
            chain_id: node.chain_id(),
            gas_limit: 50_000,
            gas_price: 20,
            read_set: vec![],
            write_set: vec![],
            kind: TxKind::Public(PublicTxBody {
                sender: Some(alice.address()),
                nonce: 0,
                to: Some(bob.address()),
                value: 10,
                data: vec![],
            }),
        },
        &alice,
    )
    .unwrap();
    let tx_hash = node.submit_tx(env).unwrap();
    let _blk1 = node.produce_block_now().await.unwrap();

    // Without quorum readiness gating, tx & receipt at height 1 are visible.
    assert!(get_visible_tx_by_hash(&node, false, &tx_hash).is_some());
    assert!(get_visible_receipt(&node, false, &tx_hash).is_some());

    // With quorum readiness gating enabled and no quorum observation (`effective_tip == 0`),
    // tx & receipt at height 1 MUST NOT be exposed (`[RPC-09]`).
    assert_eq!(effective_tip_height(&node, true), 0);
    assert!(get_visible_tx_by_hash(&node, true, &tx_hash).is_none());
    assert!(get_visible_receipt(&node, true, &tx_hash).is_none());
}

#[test]
fn network_005_rpc_headers_strip_x_powered_by_and_emit_hsts() {
    let resp = raw_json_response(StatusCode::OK, b"{\"ok\":true}".to_vec());
    assert!(
        resp.headers().get("x-powered-by").is_none(),
        "NETWORK-005: X-Powered-By header must be stripped"
    );
    assert_eq!(
        resp.headers()
            .get("strict-transport-security")
            .and_then(|v| v.to_str().ok()),
        Some("max-age=31536000; includeSubDomains")
    );
}

#[tokio::test]
async fn network_006_prover_permit_held_inside_blocking_closure_across_timeout_and_receipts_capped() {
    // 1. Verify /storage/status costs 4 permits cleanly
    assert_eq!(rest_route_permit_cost(&Method::GET, "/storage/status"), 4);

    // 2. Verify stream_json_hex_capped aborts cleanly before exceeding limit
    let big = serde_json::json!({ "data": "a".repeat(2048) });
    assert!(stream_json_hex_capped(&big, 512).is_err());

    // 3. Verify OwnedSemaphorePermit moved into spawn_blocking remains held until closure exits
    // even if an outer caller timeout fires early!
    let prover_sem = Arc::new(Semaphore::new(1));
    let permit = prover_sem.clone().try_acquire_owned().unwrap();
    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
    let handle = tokio::task::spawn_blocking(move || {
        let _held = permit;
        std::thread::sleep(std::time::Duration::from_millis(80));
        let _ = done_tx.send(());
    });
    // Caller timeout fires before 80ms; dropping the timeout future MUST NOT release permit!
    let timed_out = tokio::time::timeout(std::time::Duration::from_millis(15), done_rx).await;
    assert!(timed_out.is_err());
    assert!(
        prover_sem.clone().try_acquire_owned().is_err(),
        "NETWORK-006: permit must remain held by active blocking thread after caller timeout"
    );
    handle.await.unwrap();
    assert!(
        prover_sem.try_acquire_owned().is_ok(),
        "permit releases once blocking thread actually exits"
    );
}

#[tokio::test]
async fn zk_004_rpc_and_sync_ingress_allow_10mib_porep_but_reject_3mib_normal_tx() {
    use fort_crypto::{PqKeypair, SigAlg};
    use fort_state::MemoryStateProvider;
    use fort_vm::FortVm;

    let kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let mut cfg = crate::node::NodeConfig::devnet_default().unwrap();
    cfg.validator_key = kp.clone();
    cfg.protocol_schedule = crate::upgrade::ProtocolSchedule::v17_090_genesis();
    let provider = Arc::new(MemoryStateProvider::new());
    let node = crate::node::FortNode::new(cfg, provider, FortVm::with_defaults().unwrap());

    let rpc_handle = start_rpc_server(
        node.clone(),
        "127.0.0.1:0".parse().unwrap(),
        RpcQueueConfig::default(),
    )
    .await
    .unwrap();
    let sync_handle = crate::sync::start_sync_server(
        node.clone(),
        "127.0.0.1:0".parse().unwrap(),
        64,
    )
    .await
    .unwrap();

    // 1. 3 MiB non-PoRep JSON tx MUST be rejected with 413 Payload Too Large on /tx, /system-tx, /rpc, and /sync/tx!
    let three_mib = 3 * 1024 * 1024;
    let normal_tx = crate::types::TxEnvelope {
        body: crate::types::TxBody {
            chain_id: node.chain_id(),
            gas_limit: 100_000,
            gas_price: 0,
            read_set: vec![],
            write_set: vec![],
            kind: crate::types::TxKind::Shielded(crate::types::ShieldedTxBody {
                anchor_root: [0u8; 32],
                nullifiers: vec![],
                output_commitments: vec![],
                encrypted_notes: vec![],
                attached_value_commitment: [0u8; 32],
                disclosed_value: None,
                has_mode_b_deposit: false,
                fee: 0,
                caller_tag: [0u8; 32],
                target_contract: Some(kp.address()),
                deploy_salt: None,
                payload: vec![0xAAu8; three_mib],
                fee_sponsor: None,
            }),
        },
        witness: crate::types::TxWitness::Shielded(fort_crypto::ShieldedProof {
            version: 3,
            stark_proof: vec![],
        }),
    };
    let normal_bytes = serde_json::to_vec(&normal_tx).unwrap();
    assert!(normal_bytes.len() > 2 * 1024 * 1024);

    let send_post = |url: String, body: Vec<u8>| async move {
        let resp = crate::sync::send_sync_http_request(
            Method::POST,
            &url,
            Some(Bytes::from(body)),
            Some("application/json"),
        )
        .await
        .unwrap();
        let status = resp.status().as_u16();
        let resp_bytes = http_body_util::Limited::new(resp.into_body(), 1024 * 1024)
            .collect()
            .await
            .unwrap()
            .to_bytes();
        (status, String::from_utf8_lossy(&resp_bytes).into_owned())
    };

    for path in ["/tx", "/system-tx"] {
        let (status, text) = send_post(
            format!("http://{}{}", rpc_handle.local_addr(), path),
            normal_bytes.clone(),
        )
        .await;
        assert_eq!(
            status,
            413,
            "ZK-004: 3 MiB non-PoRep tx on {path} must return 413: {text}"
        );
    }
    let rpc_normal_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "fort_submitTx",
        "params": [normal_tx],
    }))
    .unwrap();
    let (status, text) = send_post(
        format!("http://{}/rpc", rpc_handle.local_addr()),
        rpc_normal_body,
    )
    .await;
    assert_eq!(
        status,
        413,
        "ZK-004: 3 MiB non-PoRep fort_submitTx on /rpc must return 413: {text}"
    );
    let (status, text) = send_post(
        format!("http://{}/sync/tx", sync_handle.local_addr()),
        normal_bytes,
    )
    .await;
    assert_eq!(
        status,
        413,
        "ZK-004: 3 MiB non-PoRep tx on /sync/tx must return 413: {text}"
    );

    // 2. >10 MiB JSON PreCommitSector PoRep tx MUST pass body cap checks on /system-tx, /tx, /rpc, and /sync/tx
    //    (reaching validation and failing validation, NOT 413)!
    let raw_porep_bytes = 5 * 1024 * 1024; // ~15+ MiB JSON serialization (>10 MiB JSON!)
    let porep_tx = crate::types::TxEnvelope {
        body: crate::types::TxBody {
            chain_id: node.chain_id(),
            gas_limit: 500_000,
            gas_price: 0,
            read_set: vec![],
            write_set: vec![],
            kind: crate::types::TxKind::System(crate::types::SystemTxBody {
                sender: kp.address(),
                epoch: 0,
                seq: 0,
                genesis_hash: Some(node.genesis_hash()),
                action: crate::types::SystemTxAction::PreCommitSector {
                    record: crate::porep::Fip106SectorRecord {
                        chain_id: node.chain_id(),
                        genesis_hash: node.genesis_hash(),
                        profile: [0x11u8; 32],
                        provider_pubkey: kp.pubkey.clone(),
                        sector_number: 1,
                        reg_epoch: 0,
                        reg_anchor: [0x22u8; 32],
                        beacon_0: [0x33u8; 32],
                        kind: 0,
                        assignment_id: [0u8; 32],
                        comm_d: [0x44u8; 32],
                        comm_c: [0x55u8; 32],
                        comm_r: [0x66u8; 32],
                        replaces_pc_id: [0u8; 32],
                        precommit_height: 1,
                        min_delay: 10,
                        prove_window: 100,
                    },
                    claimed_pc_id: [0x77u8; 32],
                    openings: vec![],
                    proof_bytes: vec![0xBBu8; raw_porep_bytes],
                    porep_signature: vec![0u8; 64],
                },
            }),
        },
        witness: crate::types::TxWitness::PqSig {
            sig_alg: kp.alg,
            pubkey: kp.pubkey.clone(),
            signature: vec![0u8; 64],
        },
    };
    let porep_bytes = serde_json::to_vec(&porep_tx).unwrap();
    assert!(
        porep_bytes.len() > 10 * 1024 * 1024,
        "serialized PoRep JSON must exceed 10 MiB (got {})",
        porep_bytes.len()
    );

    for path in ["/system-tx", "/tx"] {
        let (status, text) = send_post(
            format!("http://{}{}", rpc_handle.local_addr(), path),
            porep_bytes.clone(),
        )
        .await;
        assert_ne!(status, 413, "ZK-004: >10 MiB PoRep tx on {path} must NOT be 413: {text}");
        assert_eq!(status, 400, "ZK-004: expected 400 validation error on {path}: {text}");
    }
    let rpc_porep_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "fort_submitTx",
        "params": [porep_tx],
    }))
    .unwrap();
    let (status, text) = send_post(
        format!("http://{}/rpc", rpc_handle.local_addr()),
        rpc_porep_body,
    )
    .await;
    assert_ne!(status, 413, "ZK-004: >10 MiB PoRep fort_submitTx on /rpc must NOT be 413: {text}");

    let (status, text) = send_post(
        format!("http://{}/sync/tx", sync_handle.local_addr()),
        porep_bytes,
    )
    .await;
    assert_ne!(status, 413, "ZK-004: >10 MiB PoRep tx on /sync/tx must NOT be 413: {text}");
    assert_eq!(status, 400, "ZK-004: expected 400 validation error on /sync/tx: {text}");

    rpc_handle.shutdown().await;
    sync_handle.shutdown().await;
}

#[tokio::test]
async fn qs4_blocks_fields_nullifiers_route_allowlist_and_projection() {
    use http_body_util::BodyExt;
    use hyper_util::client::legacy::Client;
    use hyper_util::rt::TokioExecutor;

    let node = crate::FortNode::new(
        crate::NodeConfig::shared_network_default().unwrap(),
        Arc::new(fort_state::MemoryStateProvider::new()),
        fort_vm::FortVm::with_defaults().unwrap(),
    );
    let _ = node.produce_block_now().await.unwrap();
    let rpc_handle = start_rpc_server(
        node.clone(),
        "127.0.0.1:0".parse().unwrap(),
        RpcQueueConfig::default(),
    )
    .await
    .unwrap();

    let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
    let get = |path_and_q: &str| {
        let uri = format!("http://{}{}", rpc_handle.local_addr(), path_and_q);
        let client = client.clone();
        async move {
            let req = Request::builder()
                .method(Method::GET)
                .uri(&uri)
                .body(Full::new(Bytes::new()))
                .unwrap();
            let resp = client.request(req).await.unwrap();
            let status = resp.status().as_u16();
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            let json: Value = serde_json::from_slice(&body).unwrap();
            (status, json)
        }
    };

    let (status, body) = get("/blocks?from=1&to=10&fields=nullifiers").await;
    assert_eq!(status, 200, "GET /blocks?fields=nullifiers must succeed: {body}");
    assert_eq!(body["count"], 1);
    assert_eq!(body["blocks"][0]["height"], 1);
    assert!(body["blocks"][0]["nullifiers"].is_array());
    assert!(body["blocks"][0].get("txs").is_none(), "nullifiers projection must omit full block body");

    let (bad_field_status, _) = get("/blocks?from=1&to=10&fields=invalid").await;
    assert_eq!(bad_field_status, 400);

    let (bad_param_status, _) = get("/blocks?from=1&to=10&bogus=1").await;
    assert_eq!(bad_param_status, 400);

    rpc_handle.shutdown().await;
}
