//! HTTP JSON-RPC 2.0 / REST / WebSocket API server for `fort-node` (`rpc.testnet.fortitude.grexie.com`),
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
    is_immutable_vesting_contract, PROXY_ADMIN_SLOT, PROXY_FROZEN_SLOT, PROXY_IMPLEMENTATION_SLOT,
    PROXY_TIMELOCK_SLOT,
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
        }
    }
}

#[derive(Clone, Debug)]
struct ApiKeyEntry {
    id: String,
    digest: [u8; 32],
}

fn parse_api_key_entries(raw_keys: &[String], hashed_keys: &[String]) -> Vec<ApiKeyEntry> {
    let mut out = Vec::new();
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
        out.push(ApiKeyEntry {
            id,
            digest: sha3_256(secret.as_bytes()),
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
                out.push(ApiKeyEntry { id, digest });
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

fn extract_candidate_api_key(headers: &http::HeaderMap, query: &str) -> Option<String> {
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
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == "api_key" && !v.trim().is_empty() {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

#[derive(Clone, Debug)]
enum ClientTier {
    Public { ip: IpAddr },
    Partner { key_id: String },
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
            ClientTier::Partner { key_id } => format!("partner:{key_id}"),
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
            cfg.api_key_max_burst_per_key,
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
        if self.max_burst != 0 {
            while bucket
                .arrivals
                .front()
                .is_some_and(|t| now.duration_since(*t) >= self.burst_window)
            {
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
const MAX_WS_SUBSCRIPTIONS_PER_CONN: usize = 16;
const MAX_BLOCKS_BATCH_RANGE: usize = 100;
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
    ws_sem: Arc<Semaphore>,
    partner_ws_sem: Arc<Semaphore>,
    ws_per_bucket: Arc<Mutex<HashMap<String, usize>>>,
}

impl RpcRuntimePolicy {
    /// Constant-time SHA3-256 verification against all registered API keys (zero early exit).
    fn authenticate_api_key(
        &self,
        headers: &http::HeaderMap,
        query: &str,
    ) -> Option<String> {
        if self.api_keys.is_empty() {
            return None;
        }
        let candidate = extract_candidate_api_key(headers, query)?;
        let digest = sha3_256(candidate.as_bytes());
        let mut matched: Option<String> = None;
        for entry in &self.api_keys {
            if bool::from(digest.ct_eq(&entry.digest)) && matched.is_none() {
                matched = Some(entry.id.clone());
            }
        }
        matched
    }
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

#[derive(Debug, Clone, Default)]
struct LogFilter {
    addresses: Option<HashSet<Address>>,
    event_name: Option<String>,
    topic0s: Option<HashSet<[u8; 32]>>,
}

impl LogFilter {
    fn matches(&self, log_addr: Option<Address>, log: &DecodedLog) -> bool {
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
    let bytes = hex::decode(hex_s).map_err(|_| "invalid hex hash".to_string())?;
    <[u8; 32]>::try_from(bytes).map_err(|_| "hash must be exactly 32 bytes (64 hex chars)".into())
}

fn resolve_block_tag_str(node: &FortNode, tag: &str) -> Result<u64, String> {
    let t = tag.trim();
    if t.eq_ignore_ascii_case("latest") || t.eq_ignore_ascii_case("pending") {
        return Ok(node.latest_height());
    }
    if t.eq_ignore_ascii_case("finalized") || t.eq_ignore_ascii_case("safe") {
        let fh = node.finalized_height();
        return Ok(if fh > 0 { fh } else { node.latest_height() });
    }
    if t.eq_ignore_ascii_case("earliest") {
        let h = node.latest_height();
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

fn resolve_block_tag_value(node: &FortNode, v: &Value) -> Result<u64, String> {
    if let Some(n) = v.as_u64() {
        return Ok(n);
    }
    if let Some(s) = v.as_str() {
        return resolve_block_tag_str(node, s);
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
    let mut event_name = None;
    let mut topic0 = None;
    let mut argc = None;
    let mut args_hex = None;

    if raw.len() >= 3 {
        let name_len = u16::from_le_bytes([raw[0], raw[1]]) as usize;
        if name_len >= 1 && name_len <= 128 && 3 + name_len <= raw.len() {
            if let Ok(name) = std::str::from_utf8(&raw[2..2 + name_len]) {
                if name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b':' || b == b'.')
                {
                    event_name = Some(name.to_string());
                    topic0 = Some(hex::encode(sha3_256(name.as_bytes())));
                    argc = Some(raw[2 + name_len]);
                    args_hex = Some(hex::encode(&raw[3 + name_len..]));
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
        address: emitting_addr.map(|a| a.to_bech32m()),
        address_hex: emitting_addr.map(|a| hex::encode(a.as_bytes())),
        event_name,
        topic0,
        argc,
        args_hex,
        data_hex: hex::encode(raw),
        removed: false,
    }
}

fn emitting_address_for_tx(block: &Block, tx_index: usize, receipt: &TxReceipt) -> Option<Address> {
    if let Some(tx) = block.txs.get(tx_index) {
        match &tx.kind {
            TxKind::Shielded(s) => s.target_contract.or(receipt.deployed_contract),
            TxKind::Public(p) => p.to.or(receipt.deployed_contract),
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
            if filter.matches(addr, &decoded) {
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
    .map_err(|e| e.to_string())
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
    let mut v = serde_json::to_value(blk).unwrap_or_else(|_| json!({}));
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
                idx as u32,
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

fn build_code_info_value(node: &FortNode, addr: &Address) -> Result<Value, String> {
    let acct = node.get_account(addr).map_err(|e| e.to_string())?;
    let code_opt = node.get_code(addr).map_err(|e| e.to_string())?;
    let (has_code, code_hash, code_size, bytecode_hex, storage_mode) = match code_opt {
        Some((ch, bytes)) => {
            let mode = if bytes
                .windows(b"solid:chain-state/slots".len())
                .any(|w| w == b"solid:chain-state/slots")
            {
                "slots"
            } else if bytes
                .windows(b"solid:chain-state/kv".len())
                .any(|w| w == b"solid:chain-state/kv")
            {
                "kv"
            } else {
                "unknown"
            };
            (
                true,
                Some(hex::encode(ch)),
                bytes.len(),
                Some(hex::encode(bytes)),
                Some(mode),
            )
        }
        None => (false, None, 0usize, None, None),
    };

    // Inspect FIP-1967 canonical SHA3-256 proxy control slots.
    let impl_raw = node
        .get_storage(addr, &PROXY_IMPLEMENTATION_SLOT)
        .ok()
        .flatten();
    let impl_addr = impl_raw.as_ref().and_then(|b| {
        <[u8; 32]>::try_from(b.as_slice())
            .ok()
            .filter(|arr| *arr != [0u8; 32])
            .map(|arr| {
                let a = Address(arr);
                json!({ "address": a.to_bech32m(), "address_hex": hex::encode(arr) })
            })
    });
    let admin_raw = node.get_storage(addr, &PROXY_ADMIN_SLOT).ok().flatten();
    let timelock_raw = node.get_storage(addr, &PROXY_TIMELOCK_SLOT).ok().flatten();
    let frozen_raw = node.get_storage(addr, &PROXY_FROZEN_SLOT).ok().flatten();
    let frozen = frozen_raw
        .as_ref()
        .map(|b| b.iter().any(|&x| x != 0))
        .unwrap_or(false);
    let is_proxy = impl_addr.is_some();

    Ok(json!({
        "address": addr.to_bech32m(),
        "address_hex": hex::encode(addr.as_bytes()),
        "height": node.latest_height(),
        "has_code": has_code,
        "code_hash": code_hash,
        "code_size": code_size,
        "bytecode_hex": bytecode_hex,
        "storage_mode": storage_mode,
        "storage_root": hex::encode(acct.storage_root),
        "immutable_vesting": is_immutable_vesting_contract(addr),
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
    let quorum = if n == 0 { 1 } else { (n * 2).div_ceil(3) };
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
        "local_validator": node.validator_address().to_bech32m(),
        "validator_count": n,
        "quorum_threshold": quorum,
        "trusted_validators": trusted,
        "latest_finality_height": latest_cert.as_ref().map(|c| c.height),
        "latest_finality_block_hash": latest_cert.as_ref().map(|c| hex::encode(c.block_hash)),
        "latest_finality_signers": latest_signers,
    })
}

fn build_protocol_params_value(node: &FortNode) -> Value {
    let h = node.latest_height();
    let params = node.active_protocol_params(h.saturating_add(1));
    let active_base_fee = node.base_fee_for(None);
    json!({
        "chain_id": node.chain_id(),
        "genesis_hash": hex::encode(node.genesis_hash()),
        "height": h,
        "finalized_height": node.finalized_height(),
        "slot_ms": node.slot_interval().as_millis() as u64,
        "active_base_fee": active_base_fee.to_string(),
        "params": params,
        "fip1967_slots": {
            "implementation": format!("0x{}", hex::encode(PROXY_IMPLEMENTATION_SLOT)),
            "admin": format!("0x{}", hex::encode(PROXY_ADMIN_SLOT)),
            "timelock": format!("0x{}", hex::encode(PROXY_TIMELOCK_SLOT)),
            "frozen": format!("0x{}", hex::encode(PROXY_FROZEN_SLOT)),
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
                for item in arr {
                    if let Some(s) = item.as_str() {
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
    if let Some(topics) = obj.get("topics").and_then(|v| v.as_array()) {
        if let Some(first) = topics.first() {
            if let Some(s) = first.as_str() {
                t0_set.insert(parse_hash32(s)?);
            } else if let Some(arr) = first.as_array() {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        t0_set.insert(parse_hash32(s)?);
                    }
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
    from_block: u64,
    to_block: u64,
    filter: &LogFilter,
    limit: usize,
) -> Result<(Vec<DecodedLog>, bool), String> {
    if from_block == 0 && to_block == 0 {
        return Ok((Vec::new(), false));
    }
    let start = from_block.max(1);
    let tip = node.latest_height();
    let end = to_block.min(tip);
    if end < start {
        return Ok((Vec::new(), false));
    }
    if end - start >= MAX_LOGS_BLOCK_SPAN {
        return Err(format!(
            "log query block span exceeds maximum of {MAX_LOGS_BLOCK_SPAN} blocks (requested {}..={})",
            start, end
        ));
    }
    let max_logs = limit.clamp(1, MAX_LOGS_RESULT_COUNT);
    let mut results = Vec::new();
    let mut truncated = false;
    for h in start..=end {
        let Some(blk) = node.get_block(h) else {
            continue;
        };
        for log in collect_block_logs(&blk, filter) {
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

fn json_response(status: StatusCode, body: Value) -> Response<Full<Bytes>> {
    let bytes = serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .header("x-content-type-options", "nosniff")
        .header("cache-control", "no-store")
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
        .header(
            "x-powered-by",
            concat!("fort-node/v", env!("CARGO_PKG_VERSION")),
        )
        .body(Full::new(Bytes::from(bytes)))
        .unwrap()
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
        http::HeaderValue::from_static("Retry-After"),
    );
    reply
}

fn faucet_error(error: anyhow::Error) -> Response<Full<Bytes>> {
    match error.downcast_ref::<FaucetRejection>() {
        Some(FaucetRejection::ProofRequired) => json_response(
            StatusCode::FORBIDDEN,
            json!({"ok":false,"error":error.to_string()}),
        ),
        Some(FaucetRejection::Invalid(message)) => json_response(
            StatusCode::BAD_REQUEST,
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
        "Retry-After"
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
        ws_sem: Arc::new(Semaphore::new(512)),
        partner_ws_sem: Arc::new(Semaphore::new(256)),
        ws_per_bucket: Arc::new(Mutex::new(HashMap::new())),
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
    let tier = match policy.authenticate_api_key(req.headers(), &query) {
        Some(key_id) => ClientTier::Partner { key_id },
        None => ClientTier::Public { ip },
    };
    let active_limiter = if tier.is_partner() {
        &partner_limiter
    } else {
        &public_limiter
    };
    let burst_limit = active_limiter.max_burst;
    let bucket_key = tier.bucket_key();

    let _permits = match active_limiter.try_acquire(&bucket_key) {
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
    if method == Method::GET
        && (path == "/" || path == "/rpc" || path == "/ws")
        && is_websocket_upgrade(&req)
    {
        return handle_ws_upgrade(req, tier, query, node, policy);
    }

    let resp = handle_http_route(req, method, path, query, ip, &tier, node, policy).await;
    attach_tier_headers(resp, &tier, burst_limit)
}

async fn handle_http_route(
    req: Request<Incoming>,
    method: Method,
    path: String,
    query: String,
    ip: IpAddr,
    tier: &ClientTier,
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
        return match build_status_value(&node) {
            Ok(v) => json_response(StatusCode::OK, v),
            Err(e) => json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": e })),
        };
    }

    if method == Method::GET && path == "/validators" {
        return json_response(StatusCode::OK, build_validators_value(&node));
    }

    if method == Method::GET && path == "/protocol-params" {
        return json_response(StatusCode::OK, build_protocol_params_value(&node));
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
        return match node.list_finality_certificate_heights_paged(after_height, limit) {
            Ok((heights, total_count)) => {
                let next_after = heights.last().copied();
                let has_more = next_after
                    .map(|last| {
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
            Err(e) => json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "error": e.to_string() }),
            ),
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
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "error": "invalid block height" }),
            );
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
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "error": "invalid block height" }),
            );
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
        return match node.provider().has_nullifier(&nf) {
            Ok(spent) => json_response(
                StatusCode::OK,
                json!({ "nullifier": nf_hex, "spent": spent }),
            ),
            Err(e) => json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "error": e.to_string() }),
            ),
        };
    }

    // Batch block range fetch: `GET /blocks?from=<h>&to=<h>&witnesses=false`
    if method == Method::GET && path == "/blocks" {
        let mut from = 1u64;
        let mut to_opt: Option<u64> = None;
        let mut include_witnesses = true;
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == "from" {
                    match resolve_block_tag_str(&node, v) {
                        Ok(h) => from = h.max(1),
                        Err(e) => return json_response(StatusCode::BAD_REQUEST, json!({ "error": e })),
                    }
                } else if k == "to" {
                    match resolve_block_tag_str(&node, v) {
                        Ok(h) => to_opt = Some(h),
                        Err(e) => return json_response(StatusCode::BAD_REQUEST, json!({ "error": e })),
                    }
                } else if k == "witnesses" && (v == "false" || v == "0") {
                    include_witnesses = false;
                }
            }
        }
        let tip = node.latest_height();
        let to = to_opt
            .unwrap_or_else(|| from.saturating_add(19))
            .min(tip);
        if to < from {
            return json_response(
                StatusCode::OK,
                json!({ "from": from, "to": to, "count": 0, "blocks": [] }),
            );
        }
        if (to - from + 1) as usize > MAX_BLOCKS_BATCH_RANGE {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "error": format!("block batch exceeds maximum of {MAX_BLOCKS_BATCH_RANGE} blocks") }),
            );
        }
        let fh = node.finalized_height();
        let mut blocks = Vec::new();
        for h in from..=to {
            if let Some(blk) = node.get_block(h) {
                blocks.push(enrich_block_value(blk, include_witnesses, fh));
            }
        }
        return json_response(
            StatusCode::OK,
            json!({
                "from": from,
                "to": to,
                "count": blocks.len(),
                "blocks": blocks,
            }),
        );
    }

    if method == Method::GET && path.starts_with("/block-header/") {
        let h_str = &path["/block-header/".len()..];
        let height = match resolve_block_tag_str(&node, h_str) {
            Ok(h) => h,
            Err(_) => {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": "invalid block height" }),
                );
            }
        };
        return match node.get_block(height) {
            Some(blk) => json_response(StatusCode::OK, serde_json::to_value(blk.header).unwrap()),
            None => json_response(StatusCode::NOT_FOUND, json!({ "error": "block not found" })),
        };
    }

    // Block lookup by canonical 32-byte header hash: `GET /block/hash/{hash}?witnesses=false`
    if method == Method::GET && path.starts_with("/block/hash/") {
        let hash_hex = &path["/block/hash/".len()..];
        let hash = match parse_hash32(hash_hex) {
            Ok(h) => h,
            Err(e) => return json_response(StatusCode::BAD_REQUEST, json!({ "error": e })),
        };
        let include_witnesses = !query.split('&').any(|p| p == "witnesses=false");
        return match node.get_block_by_hash(&hash) {
            Some(blk) => json_response(
                StatusCode::OK,
                enrich_block_value(blk, include_witnesses, node.finalized_height()),
            ),
            None => json_response(StatusCode::NOT_FOUND, json!({ "error": "block not found" })),
        };
    }

    // All receipts for a block: `GET /block/{height|tag}/receipts`
    if method == Method::GET && path.starts_with("/block/") && path.ends_with("/receipts") {
        let mid = &path["/block/".len()..path.len() - "/receipts".len()];
        let height = match resolve_block_tag_str(&node, mid) {
            Ok(h) => h,
            Err(e) => return json_response(StatusCode::BAD_REQUEST, json!({ "error": e })),
        };
        return match node.get_block(height) {
            Some(blk) => {
                let block_hash = hex::encode(blk.header.block_hash());
                let logs = collect_block_logs(&blk, &LogFilter::default());
                json_response(
                    StatusCode::OK,
                    json!({
                        "block_height": blk.header.height,
                        "block_hash": block_hash,
                        "timestamp_ms": blk.header.timestamp_ms,
                        "finalized": blk.header.height <= node.finalized_height(),
                        "count": blk.receipts.len(),
                        "receipts": blk.receipts,
                        "decoded_logs": logs,
                    }),
                )
            }
            None => json_response(StatusCode::NOT_FOUND, json!({ "error": "block not found" })),
        };
    }

    if method == Method::GET && path.starts_with("/block/") {
        let h_str = &path["/block/".len()..];
        let height = match resolve_block_tag_str(&node, h_str) {
            Ok(h) => h,
            Err(_) => {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": "invalid block height" }),
                );
            }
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

    // Transaction lookup by hash: `GET /tx/{hash}?witnesses=false`
    if method == Method::GET && path.starts_with("/tx/") {
        let hash_hex = &path["/tx/".len()..];
        let arr = match parse_hash32(hash_hex) {
            Ok(h) => h,
            Err(e) => return json_response(StatusCode::BAD_REQUEST, json!({ "error": e })),
        };
        let include_witness = !query.split('&').any(|p| p == "witnesses=false");
        if let Some((block, idx, receipt)) = node.get_tx_by_hash(&arr) {
            return json_response(
                StatusCode::OK,
                build_tx_lookup_value(&node, &block, idx, &receipt, include_witness),
            );
        }
        if node.is_tx_pending(&arr) {
            return json_response(
                StatusCode::OK,
                json!({
                    "tx_hash": hex::encode(arr),
                    "status": "pending",
                    "finalized": false,
                }),
            );
        }
        if !node.is_history_complete() {
            return json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({
                    "error": "historical transactions are still syncing",
                    "status": "history_syncing",
                    "history_synced_floor": node.history_synced_floor(),
                }),
            );
        }
        return json_response(
            StatusCode::NOT_FOUND,
            json!({ "error": "transaction not found" }),
        );
    }

    // Structured event / log query: `GET /logs?from_block=&to_block=&block_hash=&address=&event=&topic0=&limit=`
    if method == Method::GET && path == "/logs" {
        let mut from_block_opt: Option<u64> = None;
        let mut to_block_opt: Option<u64> = None;
        let mut block_hash_opt: Option<[u8; 32]> = None;
        let mut filter = LogFilter::default();
        let mut limit = 500usize;
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if v.is_empty() {
                    continue;
                }
                match k {
                    "from_block" | "fromBlock" => match resolve_block_tag_str(&node, v) {
                        Ok(h) => from_block_opt = Some(h),
                        Err(e) => return json_response(StatusCode::BAD_REQUEST, json!({ "error": e })),
                    },
                    "to_block" | "toBlock" => match resolve_block_tag_str(&node, v) {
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
        if let Some(bh) = block_hash_opt {
            let Some(blk) = node.get_block_by_hash(&bh) else {
                return json_response(StatusCode::NOT_FOUND, json!({ "error": "block not found" }));
            };
            let mut logs = collect_block_logs(&blk, &filter);
            let truncated = logs.len() > limit;
            logs.truncate(limit);
            return json_response(
                StatusCode::OK,
                json!({
                    "from_block": blk.header.height,
                    "to_block": blk.header.height,
                    "block_hash": hex::encode(bh),
                    "count": logs.len(),
                    "truncated": truncated,
                    "logs": logs,
                }),
            );
        }
        let tip = node.latest_height();
        let to_block = to_block_opt.unwrap_or(tip).min(tip);
        let from_block = from_block_opt
            .unwrap_or_else(|| to_block.saturating_sub(99).max(1));
        return match query_logs_range(&node, from_block, to_block, &filter, limit) {
            Ok((logs, truncated)) => json_response(
                StatusCode::OK,
                json!({
                    "from_block": from_block,
                    "to_block": to_block,
                    "count": logs.len(),
                    "truncated": truncated,
                    "logs": logs,
                }),
            ),
            Err(e) => json_response(StatusCode::BAD_REQUEST, json!({ "error": e })),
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
            None => json_response(
                StatusCode::NOT_FOUND,
                json!({ "error": "receipt not found" }),
            ),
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
        let Ok(addr) = parse_address_flexible(addr_str) else {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "error": "invalid address" }),
            );
        };
        return match node.get_account(&addr) {
            Ok(acct) => json_response(StatusCode::OK, serde_json::to_value(acct).unwrap()),
            Err(e) => json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "error": e.to_string() }),
            ),
        };
    }

    // Contract bytecode, storage mode & FIP-1967 proxy inspection: `GET /code/{addr}`
    if method == Method::GET && path.starts_with("/code/") {
        let addr_str = &path["/code/".len()..];
        let Ok(addr) = parse_address_flexible(addr_str) else {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "error": "invalid contract address" }),
            );
        };
        return match build_code_info_value(&node, &addr) {
            Ok(v) => json_response(StatusCode::OK, v),
            Err(e) => json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": e })),
        };
    }

    // Sparse Merkle Proofs: `GET /proof/account/{addr}` & `GET /proof/storage/{addr}/{key_hex}`
    if method == Method::GET && path.starts_with("/proof/account/") {
        let addr_str = &path["/proof/account/".len()..];
        let Ok(addr) = parse_address_flexible(addr_str) else {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "error": "invalid address" }),
            );
        };
        let roots = node.state_roots().ok();
        let acct = match node.get_account(&addr) {
            Ok(a) => a,
            Err(e) => {
                return json_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    json!({ "error": e.to_string() }),
                )
            }
        };
        return match node.prove_account_smt(&addr) {
            Ok(proof) => json_response(
                StatusCode::OK,
                json!({
                    "address": addr.to_bech32m(),
                    "height": node.latest_height(),
                    "state_root": roots.as_ref().map(|r| hex::encode(r.state_root)),
                    "accounts_root": roots.as_ref().map(|r| hex::encode(r.accounts_root)),
                    "account": acct,
                    "proof": format_smt_proof(proof),
                }),
            ),
            Err(e) => json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "error": e.to_string() }),
            ),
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
        let roots = node.state_roots().ok();
        let acct = node.get_account(&addr).ok();
        let val = node.get_storage(&addr, &key_bytes).ok().flatten();
        return match node.prove_storage_smt(&addr, &key_bytes) {
            Ok(proof) => json_response(
                StatusCode::OK,
                json!({
                    "address": addr.to_bech32m(),
                    "key_hex": hex::encode(&key_bytes),
                    "value_hex": val.map(hex::encode),
                    "height": node.latest_height(),
                    "state_root": roots.as_ref().map(|r| hex::encode(r.state_root)),
                    "accounts_root": roots.as_ref().map(|r| hex::encode(r.accounts_root)),
                    "storage_root": acct.map(|a| hex::encode(a.storage_root)),
                    "proof": format_smt_proof(proof),
                }),
            ),
            Err(e) => json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "error": e.to_string() }),
            ),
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
            Err(e) => json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "error": e.to_string() }),
            ),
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
            Err(e) => json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "error": e.to_string() }),
            ),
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
            Err(e) => json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "error": e.to_string() }),
            ),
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
            Err(e) => json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "error": e.to_string() }),
            ),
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
        let root = node
            .state_roots()
            .map(|r| hex::encode(r.note_root))
            .unwrap_or_default();
        return match node.note_merkle_path(idx) {
            Ok(Some(p)) => json_response(StatusCode::OK, json!({ "note_root": root, "path": p })),
            Ok(None) => json_response(
                StatusCode::NOT_FOUND,
                json!({ "error": "note leaf not found" }),
            ),
            Err(e) => json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "error": e.to_string() }),
            ),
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
        let data_hex = v.get("data_hex").and_then(|x| x.as_str()).unwrap_or("");
        let Ok(payload) = hex::decode(data_hex.trim_start_matches("0x")) else {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "error": "invalid `data_hex`" }),
            );
        };
        let caller_tag: [u8; 32] = match v.get("caller_tag_hex").and_then(|x| x.as_str()) {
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

    if method == Method::POST && (path == "/tx" || path == "/rpc" || path == "/") {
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

        // JSON-RPC 2.0 dispatcher supporting BOTH single objects and JSON-RPC 2.0 batch arrays!
        let parsed: Value = match serde_json::from_slice(&collected) {
            Ok(v) => v,
            Err(e) => {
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
            let mut responses = Vec::with_capacity(items.len());
            for item in items {
                responses.push(execute_json_rpc_value(&node, &policy, item).await);
            }
            return json_response(StatusCode::OK, Value::Array(responses));
        }

        let resp_val = execute_json_rpc_value(&node, &policy, parsed).await;
        return json_response(StatusCode::OK, resp_val);
    }

    json_response(StatusCode::NOT_FOUND, json!({ "error": "not found" }))
}

async fn execute_json_rpc_value(
    node: &FortNode,
    policy: &RpcRuntimePolicy,
    item: Value,
) -> Value {
    let rpc: JsonRpcReq = match serde_json::from_value(item) {
        Ok(v) => v,
        Err(e) => {
            return json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32600, "message": format!("invalid request: {e}") },
            });
        }
    };
    let id = rpc.id.unwrap_or(Value::Null);
    match dispatch_json_rpc(node, policy, &rpc.method, rpc.params).await {
        Ok(val) => json!({ "jsonrpc": "2.0", "id": id, "result": val }),
        Err((code, msg)) => {
            json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": msg } })
        }
    }
}

async fn submit_or_relay_tx(
    node: &FortNode,
    policy: &RpcRuntimePolicy,
    env: TxEnvelope,
) -> std::result::Result<([u8; 32], bool), (StatusCode, String)> {
    // Always run full local admission checks before relaying upstream (`[NODE-H02]`)!
    if !policy.upstream_sync_peers.is_empty() {
        node.validate_tx_for_admission(&env)
            .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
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
    node.submit_tx(env)
        .map(|h| (h, false))
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))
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
        "fort_status" => build_status_value(node).map_err(|e| (-32000, e)),

        "fort_chainId" => Ok(json!(node.chain_id())),

        "fort_blockNumber" => Ok(json!(node.latest_height())),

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

        "fort_getValidators" => Ok(build_validators_value(node)),

        "fort_getSupply" => {
            let snap = crate::economics::SupplySnapshot::genesis_baseline(node.chain_id());
            Ok(json!({
                "active": false,
                "status": "draft_baseline_only",
                "chain_id": node.chain_id(),
                "height": node.latest_height(),
                "finalized_height": node.finalized_height(),
                "supply_root": hex::encode(snap.supply_root()),
                "invariants_ok": snap.verify_invariants().is_ok(),
                "snapshot": snap.to_json_strings(),
            }))
        }

        "fort_gasPrice" => {
            let target = param_at(&params, "target", 0)
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(parse_address_flexible)
                .transpose()
                .map_err(|e| (-32602, e))?;
            let fee = node.base_fee_for(target);
            Ok(json!({
                "base_fee": fee.to_string(),
                "base_fee_u64": u64::try_from(fee).ok(),
                "height": node.latest_height(),
            }))
        }

        "fort_feeHistory" => {
            let count = param_at(&params, "block_count", 0)
                .or_else(|| params.get("blockCount"))
                .and_then(|v| v.as_u64())
                .unwrap_or(10)
                .clamp(1, MAX_FEE_HISTORY_BLOCKS as u64) as usize;
            let newest = match param_at(&params, "newest_block", 1)
                .or_else(|| params.get("newestBlock"))
            {
                Some(v) if !v.is_null() => {
                    resolve_block_tag_value(node, v).map_err(|e| (-32602, e))?
                }
                _ => node.latest_height(),
            };
            let tip = node.latest_height();
            let end = newest.min(tip);
            let start = end.saturating_sub(count.saturating_sub(1) as u64).max(1);
            let mut base_fee_burned = Vec::new();
            let mut priority_tips = Vec::new();
            let mut gas_used = Vec::new();
            let mut tx_counts = Vec::new();
            let mut timestamps_ms = Vec::new();
            if end >= start && end > 0 {
                for h in start..=end {
                    if let Some(blk) = node.get_block(h) {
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
            Ok(json!({
                "oldest_block": if base_fee_burned.is_empty() { 0 } else { start },
                "newest_block": end,
                "current_base_fee": node.base_fee_for(None).to_string(),
                "base_fee_burned": base_fee_burned,
                "priority_tips": priority_tips,
                "gas_used": gas_used,
                "tx_counts": tx_counts,
                "timestamps_ms": timestamps_ms,
            }))
        }

        // ---- Blocks ----
        "fort_getBlock" => {
            let h_val = param_at(&params, "height", 0)
                .or_else(|| params.get("block"))
                .ok_or_else(|| (-32602, "missing height".to_string()))?;
            let h = resolve_block_tag_value(node, h_val).map_err(|e| (-32602, e))?;
            let include_witnesses = param_at(&params, "include_witnesses", 1)
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let mut blk = node
                .get_block(h)
                .ok_or_else(|| (-32000, "block not found".to_string()))?;
            if !include_witnesses {
                blk.witnesses.clear();
            }
            serde_json::to_value(blk).map_err(|e| (-32000, e.to_string()))
        }

        "fort_getBlockByNumber" => {
            let h_val = param_at(&params, "block", 0)
                .or_else(|| params.get("height"))
                .ok_or_else(|| (-32602, "missing block number or tag".to_string()))?;
            let h = resolve_block_tag_value(node, h_val).map_err(|e| (-32602, e))?;
            let include_witnesses = param_at(&params, "include_witnesses", 1)
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let Some(blk) = node.get_block(h) else {
                return Ok(Value::Null);
            };
            Ok(enrich_block_value(
                blk,
                include_witnesses,
                node.finalized_height(),
            ))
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
            let Some(blk) = node.get_block_by_hash(&hash) else {
                return Ok(Value::Null);
            };
            Ok(enrich_block_value(
                blk,
                include_witnesses,
                node.finalized_height(),
            ))
        }

        "fort_getBlockHeader" => {
            let h_val = param_at(&params, "block", 0)
                .or_else(|| params.get("height"))
                .ok_or_else(|| (-32602, "missing block number or tag".to_string()))?;
            let h = resolve_block_tag_value(node, h_val).map_err(|e| (-32602, e))?;
            let Some(blk) = node.get_block(h) else {
                return Ok(Value::Null);
            };
            let bh = hex::encode(blk.header.block_hash());
            let mut v = serde_json::to_value(blk.header).map_err(|e| (-32000, e.to_string()))?;
            if let Some(obj) = v.as_object_mut() {
                obj.insert("block_hash".to_string(), json!(bh));
                obj.insert("tx_count".to_string(), json!(blk.txs.len()));
                obj.insert(
                    "finalized".to_string(),
                    json!(h <= node.finalized_height()),
                );
            }
            Ok(v)
        }

        "fort_getBlockReceipts" => {
            let h_val = param_at(&params, "block", 0)
                .or_else(|| params.get("height"))
                .ok_or_else(|| (-32602, "missing block number or tag".to_string()))?;
            let h = resolve_block_tag_value(node, h_val).map_err(|e| (-32602, e))?;
            let Some(blk) = node.get_block(h) else {
                return Ok(Value::Null);
            };
            let bh = hex::encode(blk.header.block_hash());
            let logs = collect_block_logs(&blk, &LogFilter::default());
            Ok(json!({
                "block_height": blk.header.height,
                "block_hash": bh,
                "timestamp_ms": blk.header.timestamp_ms,
                "finalized": blk.header.height <= node.finalized_height(),
                "receipts": blk.receipts,
                "decoded_logs": logs,
            }))
        }

        "fort_getBlocks" => {
            let from_v = param_at(&params, "from", 0)
                .or_else(|| params.get("from_block"))
                .ok_or_else(|| (-32602, "missing `from` height".to_string()))?;
            let from = resolve_block_tag_value(node, from_v)
                .map_err(|e| (-32602, e))?
                .max(1);
            let to = match param_at(&params, "to", 1).or_else(|| params.get("to_block")) {
                Some(v) if !v.is_null() => {
                    resolve_block_tag_value(node, v).map_err(|e| (-32602, e))?
                }
                _ => from.saturating_add(19),
            }
            .min(node.latest_height());
            let include_witnesses = param_at(&params, "include_witnesses", 2)
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if to < from {
                return Ok(json!([]));
            }
            if (to - from + 1) as usize > MAX_BLOCKS_BATCH_RANGE {
                return Err((
                    -32602,
                    format!("block range exceeds maximum of {MAX_BLOCKS_BATCH_RANGE} blocks"),
                ));
            }
            let fh = node.finalized_height();
            let mut out = Vec::new();
            for h in from..=to {
                if let Some(blk) = node.get_block(h) {
                    out.push(enrich_block_value(blk, include_witnesses, fh));
                }
            }
            Ok(Value::Array(out))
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
            if let Some((block, idx, receipt)) = node.get_tx_by_hash(&arr) {
                return Ok(build_tx_lookup_value(
                    node,
                    &block,
                    idx,
                    &receipt,
                    include_witness,
                ));
            }
            if node.is_tx_pending(&arr) {
                return Ok(json!({
                    "tx_hash": hex::encode(arr),
                    "status": "pending",
                    "finalized": false,
                }));
            }
            Ok(Value::Null)
        }

        "fort_getTransactionByBlockAndIndex" => {
            let h_val = param_at(&params, "block", 0)
                .or_else(|| params.get("height"))
                .ok_or_else(|| (-32602, "missing block".to_string()))?;
            let h = resolve_block_tag_value(node, h_val).map_err(|e| (-32602, e))?;
            let idx = param_at(&params, "tx_index", 1)
                .or_else(|| params.get("index"))
                .and_then(|v| v.as_u64())
                .ok_or_else(|| (-32602, "missing tx_index".to_string()))?
                as usize;
            let include_witness = param_at(&params, "include_witness", 2)
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let Some(block) = node.get_block(h) else {
                return Ok(Value::Null);
            };
            let Some(receipt) = block.receipts.get(idx) else {
                return Ok(Value::Null);
            };
            Ok(build_tx_lookup_value(
                node,
                &block,
                idx,
                receipt,
                include_witness,
            ))
        }

        "fort_getReceipt" | "fort_getTransactionReceipt" => {
            let s = param_at(&params, "tx_hash", 0)
                .or_else(|| params.get("hash"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| (-32602, "missing tx_hash".to_string()))?;
            let arr = parse_hash32(s).map_err(|e| (-32602, e))?;
            let r = node
                .get_receipt(&arr)
                .ok_or_else(|| (-32000, "receipt not found".to_string()))?;
            serde_json::to_value(r).map_err(|e| (-32000, e.to_string()))
        }

        "fort_getTxStatus" => {
            let s = param_at(&params, "tx_hash", 0)
                .and_then(|v| v.as_str())
                .ok_or_else(|| (-32602, "missing tx_hash".to_string()))?;
            let arr = parse_hash32(s).map_err(|e| (-32602, e))?;
            if let Some(r) = node.get_receipt(&arr) {
                let state = if !r.success {
                    "failed"
                } else if r.block_height <= node.finalized_height() {
                    "finalized"
                } else {
                    "included"
                };
                return Ok(json!({ "status": state, "receipt": r }));
            }
            if node.is_tx_pending(&arr) {
                return Ok(json!({ "status": "pending" }));
            }
            if !node.is_history_complete() {
                return Ok(json!({
                    "status": "history_syncing",
                    "history_synced_floor": node.history_synced_floor(),
                }));
            }
            Ok(json!({ "status": "unknown" }))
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
                let Some(blk) = node.get_block_by_hash(&bh) else {
                    return Ok(json!([]));
                };
                let mut logs = collect_block_logs(&blk, &filter);
                logs.truncate(limit);
                return serde_json::to_value(logs).map_err(|e| (-32000, e.to_string()));
            }
            let tip = node.latest_height();
            let to_block = match obj.get("to_block").or_else(|| obj.get("toBlock")) {
                Some(v) if !v.is_null() => {
                    resolve_block_tag_value(node, v).map_err(|e| (-32602, e))?
                }
                _ => tip,
            };
            let from_block = match obj.get("from_block").or_else(|| obj.get("fromBlock")) {
                Some(v) if !v.is_null() => {
                    resolve_block_tag_value(node, v).map_err(|e| (-32602, e))?
                }
                _ => to_block.saturating_sub(99).max(1),
            };
            let (logs, _truncated) = query_logs_range(node, from_block, to_block, &filter, limit)
                .map_err(|e| (-32602, e))?;
            serde_json::to_value(logs).map_err(|e| (-32000, e.to_string()))
        }

        // ---- Contracts, State & Proofs ----
        "fort_call" => {
            let obj = if params.is_array() {
                params.get(0).cloned().unwrap_or(Value::Null)
            } else {
                params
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
            let caller_tag: [u8; 32] = match obj.get("caller_tag_hex").and_then(|v| v.as_str()) {
                Some(h) if !h.is_empty() => parse_hash32(h).map_err(|e| (-32602, e))?,
                _ => [0u8; 32],
            };
            let out = node
                .call_contract_readonly(contract, caller_tag, payload)
                .await
                .map_err(|e| (-32000, e.to_string()))?;
            Ok(json!({ "output_hex": hex::encode(out), "height": node.latest_height() }))
        }

        "fort_getAccount" => {
            let addr_s = param_at(&params, "address", 0)
                .and_then(|v| v.as_str())
                .ok_or_else(|| (-32602, "missing address".to_string()))?;
            let addr = parse_address_flexible(addr_s).map_err(|e| (-32602, e))?;
            let acct = node.get_account(&addr).map_err(|e| (-32000, e.to_string()))?;
            serde_json::to_value(acct).map_err(|e| (-32000, e.to_string()))
        }

        "fort_getCode" => {
            let addr_s = param_at(&params, "address", 0)
                .and_then(|v| v.as_str())
                .ok_or_else(|| (-32602, "missing address".to_string()))?;
            let addr = parse_address_flexible(addr_s).map_err(|e| (-32602, e))?;
            build_code_info_value(node, &addr).map_err(|e| (-32000, e))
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
            let val = node
                .get_storage(&addr, &key_bytes)
                .map_err(|e| (-32000, e.to_string()))?;
            let roots = node.state_roots().ok();
            Ok(json!({
                "address": addr.to_bech32m(),
                "key_hex": hex::encode(&key_bytes),
                "value_hex": val.map(hex::encode),
                "height": node.latest_height(),
                "state_root": roots.map(|r| hex::encode(r.state_root)),
            }))
        }

        "fort_getProof" => {
            let addr_s = param_at(&params, "address", 0)
                .and_then(|v| v.as_str())
                .ok_or_else(|| (-32602, "missing address".to_string()))?;
            let addr = parse_address_flexible(addr_s).map_err(|e| (-32602, e))?;
            let roots = node.state_roots().map_err(|e| (-32000, e.to_string()))?;
            let acct = node.get_account(&addr).map_err(|e| (-32000, e.to_string()))?;
            let acct_proof = node
                .prove_account_smt(&addr)
                .map_err(|e| (-32000, e.to_string()))?;
            let mut storage_proofs = Vec::new();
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
                    let val = node
                        .get_storage(&addr, &kb)
                        .map_err(|e| (-32000, e.to_string()))?;
                    let sp = node
                        .prove_storage_smt(&addr, &kb)
                        .map_err(|e| (-32000, e.to_string()))?;
                    storage_proofs.push(json!({
                        "key_hex": hex::encode(&kb),
                        "value_hex": val.map(hex::encode),
                        "proof": format_smt_proof(sp),
                    }));
                }
            }
            Ok(json!({
                "address": addr.to_bech32m(),
                "height": node.latest_height(),
                "state_root": hex::encode(roots.state_root),
                "accounts_root": hex::encode(roots.accounts_root),
                "storage_root": hex::encode(acct.storage_root),
                "account": acct,
                "account_proof": format_smt_proof(acct_proof),
                "storage_proofs": storage_proofs,
            }))
        }

        // ---- Finality & Shielded Pool ----
        "fort_getFinalityCertificate" => {
            let h_val = param_at(&params, "height", 0)
                .or_else(|| params.get("block"))
                .ok_or_else(|| (-32602, "missing height".to_string()))?;
            let h = resolve_block_tag_value(node, h_val).map_err(|e| (-32602, e))?;
            let nearest = param_at(&params, "nearest", 1)
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let cert = if nearest {
                node.get_nearest_finality_certificate(h)
            } else {
                node.get_finality_certificate(h)
            };
            match cert {
                Some(c) => serde_json::to_value(c).map_err(|e| (-32000, e.to_string())),
                None => Ok(Value::Null),
            }
        }

        "fort_getLatestFinalityCertificate" => match node.latest_finality_certificate() {
            Some(c) => serde_json::to_value(c).map_err(|e| (-32000, e.to_string())),
            None => Ok(Value::Null),
        },

        "fort_listFinalityHeights" => {
            let after = param_at(&params, "after", 0)
                .or_else(|| params.get("after_height"))
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let limit = param_at(&params, "limit", 1)
                .and_then(|v| v.as_u64())
                .unwrap_or(256)
                .clamp(1, 1000) as usize;
            let (heights, total_count) = node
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
        }

        "fort_getNullifier" => {
            let nf_s = param_at(&params, "nullifier", 0)
                .and_then(|v| v.as_str())
                .ok_or_else(|| (-32602, "missing nullifier".to_string()))?;
            let nf = parse_hash32(nf_s).map_err(|e| (-32602, e))?;
            let spent = node
                .provider()
                .has_nullifier(&nf)
                .map_err(|e| (-32000, e.to_string()))?;
            Ok(json!({ "nullifier": hex::encode(nf), "spent": spent }))
        }

        "fort_listNotes" => {
            let from = param_at(&params, "from", 0)
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let limit = param_at(&params, "limit", 1)
                .and_then(|v| v.as_u64())
                .unwrap_or(100)
                .min(1000) as usize;
            let compact = param_at(&params, "compact", 2)
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let notes = node
                .list_notes(from, limit)
                .map_err(|e| (-32000, e.to_string()))?;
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
                Ok(Value::Array(slim))
            } else {
                serde_json::to_value(notes).map_err(|e| (-32000, e.to_string()))
            }
        }

        "fort_getNotePath" => {
            let idx = param_at(&params, "leaf_index", 0)
                .and_then(|v| v.as_u64())
                .ok_or_else(|| (-32602, "missing leaf_index".to_string()))?;
            let root = node
                .state_roots()
                .map(|r| hex::encode(r.note_root))
                .unwrap_or_default();
            match node
                .note_merkle_path(idx)
                .map_err(|e| (-32000, e.to_string()))?
            {
                Some(p) => Ok(json!({ "note_root": root, "path": p })),
                None => Ok(Value::Null),
            }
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
            let notes = node
                .list_epoch_notes(epoch, from, limit)
                .map_err(|e| (-32000, e.to_string()))?;
            serde_json::to_value(notes).map_err(|e| (-32000, e.to_string()))
        }

        "fort_getHistoricalNotePath" => {
            let epoch = param_at(&params, "epoch", 0)
                .and_then(|v| v.as_u64())
                .ok_or_else(|| (-32602, "missing epoch".to_string()))?;
            let local_index = param_at(&params, "local_index", 1)
                .and_then(|v| v.as_u64())
                .ok_or_else(|| (-32602, "missing local_index".to_string()))?;
            match node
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

#[derive(Clone, Debug)]
enum WsSubscription {
    NewHeads,
    NewBlocks { include_witnesses: bool },
    Logs { filter: LogFilter },
    Finality,
    NewPendingTransactions,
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

    let bucket_key = tier.bucket_key();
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
            key: bucket_key,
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
                if ws.send(Message::Text(text.into())).await.is_err() {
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
            let Some(blk) = node.get_block(height) else {
                return true;
            };
            let fh = node.finalized_height();
            let block_hash = hex::encode(blk.header.block_hash());
            for (sub_id, sub) in subs {
                match sub {
                    WsSubscription::NewHeads => {
                        let payload = json!({
                            "jsonrpc": "2.0",
                            "method": "fort_subscription",
                            "params": {
                                "subscription": sub_id,
                                "result": {
                                    "block_hash": block_hash,
                                    "height": blk.header.height,
                                    "finalized_height": fh,
                                    "tx_count": blk.txs.len(),
                                    "header": blk.header,
                                },
                            },
                        });
                        if let Ok(text) = serde_json::to_string(&payload) {
                            if ws.send(Message::Text(text.into())).await.is_err() {
                                return false;
                            }
                        }
                    }
                    WsSubscription::NewBlocks { include_witnesses } => {
                        let enriched = enrich_block_value(blk.clone(), *include_witnesses, fh);
                        let payload = json!({
                            "jsonrpc": "2.0",
                            "method": "fort_subscription",
                            "params": {
                                "subscription": sub_id,
                                "result": enriched,
                            },
                        });
                        if let Ok(text) = serde_json::to_string(&payload) {
                            if ws.send(Message::Text(text.into())).await.is_err() {
                                return false;
                            }
                        }
                    }
                    WsSubscription::Logs { filter } => {
                        for log in collect_block_logs(&blk, filter) {
                            let payload = json!({
                                "jsonrpc": "2.0",
                                "method": "fort_subscription",
                                "params": {
                                    "subscription": sub_id,
                                    "result": log,
                                },
                            });
                            if let Ok(text) = serde_json::to_string(&payload) {
                                if ws.send(Message::Text(text.into())).await.is_err() {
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
                            if ws.send(Message::Text(text.into())).await.is_err() { break; }
                        } else {
                            let start = (prev + 1).max(head.height.saturating_sub(16));
                            for h in start..=head.height {
                                if !dispatch_block_to_subs(&mut ws, &node, &subs, h).await {
                                    return;
                                }
                            }
                        }
                    }
                }
                _ = heartbeat.tick() => {
                    if ws.send(Message::Ping(Bytes::new())).await.is_err() {
                        break;
                    }
                }
                ev = block_rx.recv() => {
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
                        let Some(head) = node.ready_head() else { break };
                        if sent_height == Some(head.height) { continue; }
                        let prev = sent_height.unwrap_or(head.height.saturating_sub(1));
                        sent_height = Some(head.height);
                        if legacy_mode {
                            let Ok(text) = serde_json::to_string(&head) else { break };
                            if ws.send(Message::Text(text.into())).await.is_err() { break; }
                        } else {
                            let start = (prev + 1).max(head.height.saturating_sub(16));
                            for h in start..=head.height {
                                if !dispatch_block_to_subs(&mut ws, &node, &subs, h).await {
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
                                    if ws.send(Message::Text(text.into())).await.is_err() {
                                        break;
                                    }
                                }
                            } else if !dispatch_block_to_subs(&mut ws, &node, &subs, block_ev.height).await {
                                break;
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                            if let Ok(head) = node.current_head_event() {
                                sent_height = Some(head.height);
                                if legacy_mode {
                                    if let Ok(text) = serde_json::to_string(&head) {
                                        if ws.send(Message::Text(text.into())).await.is_err() {
                                            break;
                                        }
                                    }
                                } else if !dispatch_block_to_subs(&mut ws, &node, &subs, head.height).await {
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
                                        if ws.send(Message::Text(text.into())).await.is_err() {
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
                                        if ws.send(Message::Text(text.into())).await.is_err() {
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
                            if ws.send(Message::Pong(data)).await.is_err() {
                                break;
                            }
                        }
                        Some(Ok(Message::Text(text))) => {
                            let req_res: Result<JsonRpcReq, _> = serde_json::from_str(text.as_str());
                            let resp_val = match req_res {
                                Err(e) => json!({
                                    "jsonrpc": "2.0",
                                    "id": Value::Null,
                                    "error": { "code": -32700, "message": format!("parse error: {e}") },
                                }),
                                Ok(rpc) => {
                                    let id = rpc.id.unwrap_or(Value::Null);
                                    match rpc.method.as_str() {
                                        "fort_subscribe" | "eth_subscribe" => {
                                            if subs.len() >= MAX_WS_SUBSCRIPTIONS_PER_CONN {
                                                json!({
                                                    "jsonrpc": "2.0",
                                                    "id": id,
                                                    "error": {
                                                        "code": -32000,
                                                        "message": format!("max {MAX_WS_SUBSCRIPTIONS_PER_CONN} subscriptions per WebSocket"),
                                                    },
                                                })
                                            } else {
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
                                                        Ok(WsSubscription::NewBlocks { include_witnesses })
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
                                                        legacy_mode = false;
                                                        let sub_id = format!("0x{:x}", next_sub_seq);
                                                        next_sub_seq = next_sub_seq.saturating_add(1);
                                                        subs.insert(sub_id.clone(), sub);
                                                        json!({ "jsonrpc": "2.0", "id": id, "result": sub_id })
                                                    }
                                                    Err(msg) => json!({
                                                        "jsonrpc": "2.0",
                                                        "id": id,
                                                        "error": { "code": -32602, "message": msg },
                                                    }),
                                                }
                                            }
                                        }
                                        "fort_unsubscribe" | "eth_unsubscribe" => {
                                            let sub_id = param_at(&rpc.params, "subscription", 0)
                                                .and_then(|v| v.as_str())
                                                .unwrap_or("");
                                            let removed = subs.remove(sub_id).is_some();
                                            json!({ "jsonrpc": "2.0", "id": id, "result": removed })
                                        }
                                        other => {
                                            match dispatch_json_rpc(&node, &policy, other, rpc.params).await {
                                                Ok(val) => json!({ "jsonrpc": "2.0", "id": id, "result": val }),
                                                Err((code, msg)) => json!({
                                                    "jsonrpc": "2.0",
                                                    "id": id,
                                                    "error": { "code": code, "message": msg },
                                                }),
                                            }
                                        }
                                    }
                                }
                            };
                            if let Ok(out) = serde_json::to_string(&resp_val) {
                                if ws.send(Message::Text(out.into())).await.is_err() {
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

    Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(http::header::UPGRADE, "websocket")
        .header(http::header::CONNECTION, "Upgrade")
        .header("sec-websocket-accept", accept_key)
        .header("x-ratelimit-tier", tier_label)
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
    let hash_hex = hex::encode(sha3_256(secret.as_bytes()));
    let entries = parse_api_key_entries(&[], &[format!("routescan:{hash_hex}")]);
    assert_eq!(entries.len(), 1);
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
        ws_sem: Arc::new(Semaphore::new(8)),
        partner_ws_sem: Arc::new(Semaphore::new(8)),
        ws_per_bucket: Arc::new(Mutex::new(HashMap::new())),
    };

    // Valid via X-API-Key
    let mut h1 = http::HeaderMap::new();
    h1.insert("x-api-key", secret.parse().unwrap());
    assert_eq!(
        policy.authenticate_api_key(&h1, ""),
        Some("routescan".to_string())
    );

    // Valid via Authorization: Bearer
    let mut h2 = http::HeaderMap::new();
    h2.insert(
        http::header::AUTHORIZATION,
        format!("Bearer {secret}").parse().unwrap(),
    );
    assert_eq!(
        policy.authenticate_api_key(&h2, ""),
        Some("routescan".to_string())
    );

    // Valid via WS query string `?api_key=...`
    assert_eq!(
        policy.authenticate_api_key(&http::HeaderMap::new(), &format!("mode=rpc&api_key={secret}")),
        Some("routescan".to_string())
    );

    // Invalid key rejected
    let mut h_bad = http::HeaderMap::new();
    h_bad.insert("x-api-key", "fort_rk_wrong_key".parse().unwrap());
    assert_eq!(policy.authenticate_api_key(&h_bad, ""), None);
}
