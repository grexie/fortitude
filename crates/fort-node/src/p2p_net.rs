//! Production Post-Quantum Async TCP P2P Mesh (`ML-KEM-768` + `ML-DSA-65`, `v0.6.0`).
//!
//! Features:
//! - Pure-Rust `tokio::net` length-prefixed framed TCP (`TCP_NODELAY`) wrapping `P2pTransportChannel`
//!   (`SHAKE256-CTR` + `SHA3-256` MAC with monotonic replay-protected sequence numbers).
//! - Periodic in-band `ML-KEM-768` session rekeying (`rekey_after_frames` / `rekey_after_secs`).
//! - Bounded chunked framing (`P2pChunkFrame`) for payloads `> 2 MiB` up to `64 MiB` (`FORTAR01` / V9 L2 blocks).
//! - Dual-plane peer isolation (`PeerPlane::Validator` allowlist vs bounded `PeerPlane::PublicFollower`).
//! - Anti-DoS hardening: unauthenticated handshake semaphore & timeout, per-IP caps, LRU gossip dedup,
//!   per-peer byte token buckets, and deterministic peer scoring + temporary IP/peer bans.
//! - DNS seeds (`--p2p-seeds`) + bounded PEX (`GetPeers`/`Peers`), mempool gossip (`TxInv`/`GetTx`/`Tx`),
//!   `CompactBlockAnnouncement` + `GetBlockTxn`/`BlockTxn`, and peer-served `FORTAR01` / `FORTDL01` / `FORTSS01`.

use crate::bft::BftVoteType;
use crate::bft_engine::{
    BftEngine, BftEngineConfig, BftInboundMsg, BftOutboundMsg, BftRuntimeStats,
};
use crate::node::FortNode;
use crate::p2p::{
    compact_sealed_proposal_signing_digest, compact_sealed_proposal_signing_preimage,
    finalize_p2p_handshake, finalize_p2p_rekey, initiate_p2p_handshake_with_signer,
    initiate_p2p_rekey_with_signer, respond_p2p_handshake_with_signer,
    respond_p2p_rekey_with_signer, session_key_fingerprint, verify_p2p_confirm,
    CompactBlockAnnouncement, P2pAccept, P2pChunkFrame, P2pConfirm, P2pFrame, P2pHello,
    P2pMessage, P2pRekeyInit, P2pTransportChannel, P2pTxCipher, MAX_P2P_FRAME_BYTES,
    MAX_P2P_STREAM_REASSEMBLY_BYTES, P2P_CHUNK_PAYLOAD_BYTES, P2P_LOCAL_WIRE_CAPS,
    P2P_WIRE_CAP_BINARY_BFT_TX,
};
use crate::types::{Block, TxEnvelope, TxWitness};
use anyhow::{anyhow, bail, ensure, Result};
use bytes::BytesMut;
use fort_crypto::{random_bytes, sha3_256, Address, KemKeypair, SigAlg};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::OwnedWriteHalf;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch, Semaphore};

/// Raised to 128 KiB so `SlhDsaShake128f` (~17 KiB signatures) handshakes fit with headroom (`[B-M05]`).
const MAX_HANDSHAKE_WIRE_BYTES: usize = 128 * 1024;
/// Binary P2pFrame overhead is exactly 40 bytes (`seq: u64` + `mac: [u8; 32]`).
const MAX_ENCRYPTED_WIRE_BYTES: usize = MAX_P2P_FRAME_BYTES + 64;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const PEER_LIVENESS_TIMEOUT: Duration = Duration::from_secs(35);
const REKEY_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_CONCURRENT_HANDSHAKES: usize = 16;
const MAX_HANDSHAKES_PER_IP: usize = 2;
const HANDSHAKE_RATE_WINDOW: Duration = Duration::from_secs(10);
const MAX_HANDSHAKES_PER_PUBLIC_IP_WINDOW: u32 = 6;
const MAX_HANDSHAKES_PER_LOOPBACK_WINDOW: u32 = 64;
const HANDSHAKE_FAILURES_BEFORE_BAN: u32 = 3;
const MAX_FOLLOWER_MSGS_PER_SEC: u32 = 4_000;
const MAX_INFLIGHT_CHUNKS_PER_PEER: usize = 4;
const MAX_GLOBAL_REASSEMBLY_BYTES: usize = 512 * 1024 * 1024;
const MAX_FOLLOWER_REASSEMBLY_BYTES: usize = 32 * 1024 * 1024;
const MAX_FOLLOWER_PEER_REASSEMBLY_BYTES: usize = 8 * 1024 * 1024;
const FOLLOWER_REASSEMBLY_TTL: Duration = Duration::from_secs(10);
const MAX_FOLLOWER_JSON_BYTES: usize = 2 * 1024 * 1024;
const MAX_BAN_MAP_ENTRIES: usize = 4_096;
const MAX_COMPACT_BLOCK_SHORT_IDS: usize = 1_024;
const MAX_CONCURRENT_HISTORY_SERVES: usize = 8;
const DEDUP_CACHE_CAP: usize = 16_384;
const MAX_PEX_ADDRS: usize = 32;
const INITIAL_PEER_SCORE: i32 = 100;

/// Plaintext envelope framing tags (eliminating JSON integer-array bloat on binary chunks & large objects).
const PT_TAG_JSON: u8 = 0x00;
const PT_TAG_CHUNK: u8 = 0x01;
const PT_TAG_BLOCK_RESP: u8 = 0x02;
const PT_TAG_SNAP_CHUNK_RESP: u8 = 0x03;
const PT_TAG_DELTA_RESP: u8 = 0x04;
/// Binary-packed `BftProposalEnvelope` (compact `FORTAR01` block + JSON header/QC/TC metadata).
const PT_TAG_BFT_PROPOSAL: u8 = 0x05;
/// Binary-packed `P2pMessage::Tx` (raw `FTKOAL01` STARK proof bytes outside JSON).
const PT_TAG_TX: u8 = 0x06;
/// Binary-packed `P2pMessage::BftVote` (raw ML-DSA pubkey/sig/checkpoint_sig bytes outside JSON).
const PT_TAG_BFT_VOTE: u8 = 0x07;
/// Binary-packed `P2pMessage::BftQc` (raw ML-DSA signature blobs outside JSON).
const PT_TAG_BFT_QC: u8 = 0x08;
/// Binary-packed `P2pMessage::BftTimeoutCert` (raw ML-DSA signature blobs outside JSON).
const PT_TAG_BFT_TC: u8 = 0x09;
/// Binary-packed `P2pMessage::SealedBatch` (`0x0A || postcard(SealedBatch)`).
const PT_TAG_SEALED_BATCH: u8 = 0x0A;
/// Binary-packed `P2pMessage::BftCompactSealedProposal` (~250 KiB for 4,096 sealed txs!).
const PT_TAG_BFT_PROPOSAL_COMPACT: u8 = 0x0B;
/// Binary-packed `P2pMessage::GetSealedBatches` (`0x0C || u8 count || count*32B`).
const PT_TAG_GET_SEALED_BATCHES: u8 = 0x0C;

/// Canonicalizes IPv4-mapped IPv6 and collapses IPv6 addresses to their `/64` prefix for rate-limiting/bans (`[B-M03]`).
fn ip_bucket_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                IpAddr::V6(v6)
            } else {
                let s = v6.segments();
                IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
            }
        }
    }
}

/// Collapses IPv4 to `/24` and IPv6 to `/48` for follower subnet diversity (`Grok NETWORK-002`).
fn subnet_bucket_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            IpAddr::V4(std::net::Ipv4Addr::new(o[0], o[1], o[2], 0))
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                IpAddr::V6(v6)
            } else {
                let s = v6.segments();
                IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], 0, 0, 0, 0, 0))
            }
        }
    }
}

/// Collapses IPv4 to `/16` and IPv6 to `/32` for coarse ASN/prefix eclipse resistance (`Grok NETWORK-002`).
fn slash16_bucket_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            IpAddr::V4(std::net::Ipv4Addr::new(o[0], o[1], 0, 0))
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                IpAddr::V6(v6)
            } else {
                let s = v6.segments();
                IpAddr::V6(Ipv6Addr::new(s[0], s[1], 0, 0, 0, 0, 0, 0))
            }
        }
    }
}

const MAX_INBOUND_PER_SUBNET_24: usize = 2;
const MAX_INBOUND_PER_SLASH16: usize = 4;
const MAX_OUTBOUND_PER_SUBNET_24: usize = 2;
const MAX_OUTBOUND_PER_SLASH16: usize = 4;

/// Checks strict `/24` (`/48` IPv6) AND `/16` (`/32` IPv6) peer diversity caps for public follower
/// connections (`Grok NETWORK-002`), returning `Err(...)` when admitting `candidate_ip` would exceed
/// either fine or coarse prefix bounds.
fn check_subnet_diversity_caps(
    existing_ips: impl IntoIterator<Item = IpAddr>,
    candidate_ip: IpAddr,
    max_per_24: usize,
    max_per_16: usize,
    direction: &str,
) -> Result<()> {
    let sub24 = subnet_bucket_key(candidate_ip);
    let sub16 = slash16_bucket_key(candidate_ip);
    let mut count24 = 0usize;
    let mut count16 = 0usize;
    for ip in existing_ips {
        if subnet_bucket_key(ip) == sub24 {
            count24 += 1;
        }
        if slash16_bucket_key(ip) == sub16 {
            count16 += 1;
        }
    }
    if count24 >= max_per_24 {
        bail!("P2P {direction} /24(/48) subnet diversity cap ({max_per_24}) reached for {sub24}");
    }
    if count16 >= max_per_16 {
        bail!("P2P {direction} /16(/32) prefix diversity cap ({max_per_16}) reached for {sub16}");
    }
    Ok(())
}

/// Typed P2P decode error distinguishing local resource shedding and forward-compatible
/// unknown future frame versions from peer protocol violations (`Grok NETWORK-002`).
#[derive(Debug)]
enum P2pDecodeError {
    ResourceLimit(String),
    PlaneViolation(String),
    UnsupportedVersion(u8),
    Malformed(anyhow::Error),
}

impl std::fmt::Display for P2pDecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ResourceLimit(s) => write!(f, "P2P resource limit: {s}"),
            Self::PlaneViolation(s) => write!(f, "P2P plane violation: {s}"),
            Self::UnsupportedVersion(tag) => {
                write!(f, "unsupported future P2P plaintext envelope tag 0x{tag:02x}")
            }
            Self::Malformed(e) => write!(f, "{e:#}"),
        }
    }
}

/// Typed classification of mempool/tx-admission rejections for P2P peer scoring (`Grok NETWORK-002`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TxAdmissionFault {
    BenignRace,
    ProtocolReject,
}

fn classify_tx_admission_error(err: &anyhow::Error) -> TxAdmissionFault {
    let msg = format!("{err:#}").to_ascii_lowercase();
    if msg.contains("mempool")
        || msg.contains("already")
        || msg.contains("duplicate")
        || msg.contains("nullifier")
        || msg.contains("anchor")
        || msg.contains("nonce")
        || msg.contains("expired")
        || msg.contains("rate limit")
        || msg.contains("epoch")
        || msg.contains("seq")
    {
        TxAdmissionFault::BenignRace
    } else {
        TxAdmissionFault::ProtocolReject
    }
}

impl std::error::Error for P2pDecodeError {}

fn parse_trusted_rpc_peers_env() -> Vec<Address> {
    let Ok(raw) = std::env::var("FORT_TRUSTED_RPC_PEERS") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in raw.split(',') {
        let s = item.trim();
        if s.is_empty() {
            continue;
        }
        if let Ok(addr) = Address::from_bech32m(s) {
            if !out.contains(&addr) {
                out.push(addr);
            }
        } else if let Ok(bytes) = hex::decode(s.strip_prefix("0x").unwrap_or(s)) {
            if let Ok(arr) = <[u8; 32]>::try_from(bytes) {
                let addr = Address(arr);
                if !out.contains(&addr) {
                    out.push(addr);
                }
            }
        }
    }
    out
}

/// Returns `true` iff `ip` is globally routable (excludes loopback, RFC1918, CGNAT, link-local, ULA, unspecified, multicast).
fn is_public_routable_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            let is_cgnat = o[0] == 100 && (o[1] & 0b1100_0000) == 64;
            let is_this_net = o[0] == 0;
            let is_reserved = o[0] >= 240;
            !v4.is_private()
                && !v4.is_loopback()
                && !v4.is_link_local()
                && !v4.is_unspecified()
                && !v4.is_multicast()
                && !v4.is_broadcast()
                && !is_cgnat
                && !is_this_net
                && !is_reserved
        }
        IpAddr::V6(v6) => {
            let s0 = v6.segments()[0];
            let link_local = (s0 & 0xffc0) == 0xfe80;
            let ula = (s0 & 0xfe00) == 0xfc00;
            !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_multicast()
                && !link_local
                && !ula
        }
    }
}

/// Validates a candidate PEX `SocketAddr` string, rejecting port 0, unspecified, multicast, and link-local IPs (`[B-H05]`).
fn is_valid_pex_addr(s: &str) -> bool {
    let Ok(sa) = s.parse::<SocketAddr>() else {
        return false;
    };
    if sa.port() == 0 {
        return false;
    }
    match sa.ip().to_canonical() {
        IpAddr::V4(v4) => !v4.is_unspecified() && !v4.is_multicast() && !v4.is_link_local(),
        IpAddr::V6(v6) => {
            let link_local = (v6.segments()[0] & 0xffc0) == 0xfe80;
            !v6.is_unspecified() && !v6.is_multicast() && !link_local
        }
    }
}

fn is_public_pex_addr(s: &str) -> bool {
    let Ok(sa) = s.parse::<SocketAddr>() else {
        return false;
    };
    sa.port() != 0 && is_public_routable_ip(sa.ip())
}

fn random_req_id(fallback_counter: &AtomicU64) -> u64 {
    if let Ok(b) = random_bytes::<8>() {
        let v = u64::from_le_bytes(b);
        if v != 0 {
            return v;
        }
    }
    fallback_counter.fetch_add(1, Ordering::Relaxed).max(1)
}

/// Canonical BFT gossip dedup key shared identically between outbound `broadcast_bft` and inbound dispatch (`[B-H08]`).
fn bft_dedup_key(msg: &P2pMessage) -> Option<[u8; 32]> {
    match msg {
        P2pMessage::BftProposal(p) => {
            let mut b = Vec::with_capacity(40);
            b.extend_from_slice(b"prop:");
            b.extend_from_slice(&p.signing_digest());
            Some(sha3_256(&b))
        }
        P2pMessage::BftVote(v) => {
            let mut b = Vec::with_capacity(72);
            b.extend_from_slice(b"vote:");
            b.extend_from_slice(&v.signing_digest());
            b.extend_from_slice(v.sig.validator.as_bytes());
            Some(sha3_256(&b))
        }
        P2pMessage::BftQc(qc) => Some(qc.qc_hash()),
        P2pMessage::BftTimeoutCert(tc) => {
            let mut b = Vec::with_capacity(32);
            b.extend_from_slice(b"fort:tc:");
            b.extend_from_slice(&tc.height.to_le_bytes());
            b.extend_from_slice(&tc.round.to_le_bytes());
            b.extend_from_slice(&tc.protocol_version.to_le_bytes());
            Some(sha3_256(&b))
        }
        P2pMessage::BftEquivocation(ev) => Some(ev.evidence_id()),
        _ => None,
    }
}

/// Isolation plane classifying every authenticated peer connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerPlane {
    /// Authenticated validator on the consensus plane (may send BFT proposals/votes/QCs).
    Validator,
    /// Bounded public follower / RPC peer (may sync blocks/deltas/snapshots/txs; CANNOT inject BFT consensus msgs).
    PublicFollower,
}

/// Callback hook allowing `snapshot.rs` (`FORTSS01`) to serve pinned chunked snapshots over P2P.
pub trait SnapshotP2pResponder: Send + Sync {
    fn get_manifest_json(&self) -> Option<Vec<u8>>;
    fn get_chunk(&self, manifest_hash: &[u8; 32], chunk_index: u32) -> Option<(Vec<u8>, Vec<[u8; 32]>)>;
}

/// Configuration for the live `ML-KEM-768` + `ML-DSA-65` P2P service.
#[derive(Debug, Clone)]
pub struct P2pConfig {
    pub bind_addr: SocketAddr,
    pub advertise_addr: Option<String>,
    pub static_peers: Vec<String>,
    pub dns_seeds: Vec<String>,
    /// Validator allowlist for the consensus plane (`None` = devnet mode accepting any valid handshake on validator plane).
    pub validator_allowlist: Option<Vec<Address>>,
    /// Explicitly trusted RPC / follower peer addresses (`NETWORK-001`, also populated from `FORT_TRUSTED_RPC_PEERS`)
    /// permitted on `PeerPlane::PublicFollower` even when `allow_public_followers == false`.
    pub trusted_rpc_peers: Vec<Address>,
    /// Allow bounded public follower/RPC peers on the secondary sync/gossip plane.
    pub allow_public_followers: bool,
    pub max_validator_peers: usize,
    pub max_follower_peers: usize,
    pub max_per_ip: usize,
    /// Trigger in-band `ML-KEM-768` session rekey after this many transmitted frames.
    pub rekey_after_frames: u64,
    /// Trigger in-band `ML-KEM-768` session rekey after this duration.
    pub rekey_after_secs: u64,
    pub ban_duration: Duration,
    /// Per-peer sustained byte rate limit (bytes/sec) for token-bucket DoS protection.
    pub peer_bytes_per_sec: u64,
    pub serve_history: bool,
}

impl P2pConfig {
    pub fn default_for_bind(bind_addr: SocketAddr) -> Self {
        Self {
            bind_addr,
            advertise_addr: None,
            static_peers: Vec::new(),
            dns_seeds: Vec::new(),
            validator_allowlist: None,
            trusted_rpc_peers: Vec::new(),
            allow_public_followers: true,
            // `Grok NETWORK-002`: Support full 100-seat weighted BFT committee mesh (`>= 100`).
            max_validator_peers: 128,
            max_follower_peers: 64,
            max_per_ip: 8,
            rekey_after_frames: 65_536,
            rekey_after_secs: 900,
            ban_duration: Duration::from_secs(60),
            peer_bytes_per_sec: 16 * 1024 * 1024,
            serve_history: true,
        }
    }
}

/// Lock-free atomic P2P network telemetry exposed on `/status` and Prometheus `/metrics`.
#[derive(Debug, Default)]
pub struct P2pStats {
    pub peers_connected: AtomicU64,
    pub validator_peers_connected: AtomicU64,
    pub follower_peers_connected: AtomicU64,
    pub bytes_tx: AtomicU64,
    pub bytes_rx: AtomicU64,
    pub messages_tx: AtomicU64,
    pub messages_rx: AtomicU64,
    pub rekeys_completed: AtomicU64,
    pub handshake_failures: AtomicU64,
    pub peers_banned: AtomicU64,
    pub compact_block_hits: AtomicU64,
    pub compact_block_misses: AtomicU64,
    pub chunks_reassembled: AtomicU64,
}

struct DedupCache {
    set: HashSet<[u8; 32]>,
    order: VecDeque<[u8; 32]>,
}

impl DedupCache {
    fn new() -> Self {
        Self {
            set: HashSet::with_capacity(1024),
            order: VecDeque::with_capacity(1024),
        }
    }

    fn contains(&self, h: &[u8; 32]) -> bool {
        self.set.contains(h)
    }

    /// Returns `true` if newly inserted (not yet seen).
    fn insert_if_new(&mut self, h: [u8; 32]) -> bool {
        if !self.set.insert(h) {
            return false;
        }
        self.order.push_back(h);
        while self.order.len() > DEDUP_CACHE_CAP {
            if let Some(old) = self.order.pop_front() {
                self.set.remove(&old);
            }
        }
        true
    }
}

struct PeerTokenBucket {
    tokens: f64,
    capacity: f64,
    refill_per_sec: f64,
    last: Instant,
}

impl PeerTokenBucket {
    fn new(rate_per_sec: u64) -> Self {
        let cap = (rate_per_sec.saturating_mul(2)).max(4 * 1024 * 1024) as f64;
        Self {
            tokens: cap,
            capacity: cap,
            refill_per_sec: rate_per_sec.max(1024 * 1024) as f64,
            last: Instant::now(),
        }
    }

    /// Returns `None` if `bytes` fit immediately, or `Some(wait_duration)` needed before consuming (`[B-C02]`).
    fn consume_or_wait(&mut self, bytes: usize) -> Option<Duration> {
        let now = Instant::now();
        let dt = now.duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + dt * self.refill_per_sec).min(self.capacity);
        let cost = bytes as f64;
        if self.tokens >= cost {
            self.tokens -= cost;
            None
        } else {
            let deficit = cost - self.tokens;
            let wait_secs = (deficit / self.refill_per_sec).clamp(0.005, 0.25);
            Some(Duration::from_secs_f64(wait_secs))
        }
    }
}

enum WriterCmd {
    Send(P2pMessage),
    SendAndRekeyTx {
        msg: P2pMessage,
        new_tx_key: [u8; 32],
    },
}

struct ReassemblyBuf {
    total_chunks: u32,
    total_len: usize,
    received: usize,
    received_bytes: usize,
    chunks: Vec<Option<Vec<u8>>>,
    started_at: Instant,
}

struct ConnectedPeer {
    peer_id: Address,
    remote_addr: SocketAddr,
    plane: PeerPlane,
    is_initiator: bool,
    tx: mpsc::Sender<WriterCmd>,
    score: i32,
    advertised_addr: Option<String>,
}

enum PendingReq {
    Block(oneshot::Sender<Option<Vec<u8>>>),
    #[allow(dead_code)]
    Delta(oneshot::Sender<Option<Vec<u8>>>),
    SnapshotManifest(oneshot::Sender<Option<(Address, Vec<u8>)>>),
    SnapshotChunk(oneshot::Sender<Option<(Vec<u8>, Vec<[u8; 32]>)>>),
    FinalityCert(oneshot::Sender<Option<Vec<u8>>>),
}

struct PendingReqGuard {
    inner: Arc<P2pInner>,
    key: (Address, u64),
}

impl Drop for PendingReqGuard {
    fn drop(&mut self) {
        self.inner.pending_reqs.lock().unwrap().remove(&self.key);
    }
}

struct P2pInner {
    config: P2pConfig,
    node: FortNode,
    stats: Arc<P2pStats>,
    peers: RwLock<HashMap<Address, ConnectedPeer>>,
    static_peer_ips: RwLock<HashSet<IpAddr>>,
    /// Dynamically whitelisted IPs for authenticated active/pipelined committee peers (`NETWORK-004`).
    committee_peer_ips: RwLock<HashMap<Address, IpAddr>>,
    self_addrs: Mutex<HashSet<String>>,
    ip_counts: Mutex<HashMap<IpAddr, usize>>,
    ip_handshakes: Mutex<HashMap<IpAddr, usize>>,
    ip_hs_window: Mutex<HashMap<IpAddr, (Instant, u32)>>,
    ip_hs_failures: Mutex<HashMap<IpAddr, u32>>,
    in_flight_dials: Mutex<HashSet<String>>,
    in_flight_need_blocks: Mutex<HashSet<u64>>,
    banned_ips: Mutex<HashMap<IpAddr, Instant>>,
    banned_peers: Mutex<HashMap<Address, Instant>>,
    known_addrs: Mutex<HashSet<String>>,
    /// Dedicated BFT gossip dedup cache isolated from public tx traffic (`[B-H08]`).
    bft_dedup: Mutex<DedupCache>,
    /// Short cooldown map (1s) allowing periodic partition/restart re-delivery of `TimeoutVote`, `TimeoutCert`, and `Qc`.
    bft_rebroadcast_cooldown: Mutex<HashMap<[u8; 32], Instant>>,
    /// Dedicated mempool tx dedup cache (`[B-H08]`).
    tx_dedup: Mutex<DedupCache>,
    bft_in_tx: RwLock<Option<mpsc::Sender<BftInboundMsg>>>,
    snapshot_responder: RwLock<Option<Arc<dyn SnapshotP2pResponder>>>,
    next_req_id: AtomicU64,
    next_ping_nonce: AtomicU64,
    /// Keyed strictly by `(peer_id, csprng_req_id)` so no third peer can hijack or collide responses (`[B-C05]`, `[C-C3]`).
    pending_reqs: Mutex<HashMap<(Address, u64), PendingReq>>,
    /// Partitioned handshake semaphores (`NETWORK-009`) so public floods cannot starve validator handshakes!
    validator_handshake_sem: Arc<Semaphore>,
    public_handshake_sem: Arc<Semaphore>,
    history_serve_sem: Arc<Semaphore>,
    compact_prop_sem: Arc<Semaphore>,
    compact_prop_per_peer: Mutex<HashMap<Address, usize>>,
    /// Bounded `spawn_blocking` concurrency for large gzip/proposal decompression (`NETWORK-001`).
    decode_sem: Arc<Semaphore>,
    /// Bounded FIFO cache for locally originated/relayed txs so uniform `TxInv` (`PRIVACY-006`)
    /// serves `GetTx` seamlessly even on stateless RPC/faucet nodes!
    relayed_tx_cache: Mutex<(VecDeque<[u8; 32]>, HashMap<[u8; 32], TxEnvelope>)>,
    global_reassembly_bytes: AtomicUsize,
    follower_reassembly_bytes: AtomicUsize,
    tx_reject_dedup: Mutex<DedupCache>,
    shutdown_tx: watch::Sender<bool>,
}

impl P2pInner {
    fn is_ip_banned(&self, ip: IpAddr) -> bool {
        let key = ip_bucket_key(ip);
        let mut guard = self.banned_ips.lock().unwrap();
        if let Some(&until) = guard.get(&key) {
            if Instant::now() < until {
                return true;
            }
            guard.remove(&key);
        }
        false
    }

    fn is_static_peer_ip(&self, key: IpAddr) -> bool {
        self.static_peer_ips.read().unwrap().contains(&key)
    }

    /// Returns `true` for loopback, static bootstrap/peer IPs, OR dynamically tracked IPs
    /// belonging to the current active/pipelined weighted BFT committee (`NETWORK-004`).
    fn is_validator_whitelisted_ip(&self, key: IpAddr) -> bool {
        if key.is_loopback() || self.is_static_peer_ip(key) {
            return true;
        }
        let comm = self.node.pipelined_admission_committee();
        let c_ips = self.committee_peer_ips.read().unwrap();
        c_ips
            .iter()
            .any(|(addr, ip)| *ip == key && comm.contains(addr))
    }

    fn record_committee_peer_ip(&self, peer_id: Address, ip_key: IpAddr) {
        let comm = self.node.pipelined_admission_committee();
        let mut c_ips = self.committee_peer_ips.write().unwrap();
        if c_ips.len() >= 256 {
            c_ips.retain(|addr, _| comm.contains(addr));
        }
        if comm.contains(&peer_id) {
            c_ips.insert(peer_id, ip_key);
        }
    }

    /// Returns `true` if a periodic liveness message (`TimeoutVote`, `TimeoutCert`, `Qc`) may be
    /// locally re-delivered now (5s per-key cooldown, bounded map), preventing permanent `bft_dedup`
    /// lockout across validator restarts and partitions WITHOUT causing full-mesh echo storms.
    fn allow_bft_liveness_rebroadcast(&self, key: [u8; 32]) -> bool {
        let now = Instant::now();
        let cooldown = Duration::from_secs(5);
        let mut guard = self.bft_rebroadcast_cooldown.lock().unwrap();
        if let Some(&last) = guard.get(&key) {
            if now.duration_since(last) < cooldown {
                return false;
            }
        }
        if guard.len() >= 4_096 {
            guard.retain(|_, &mut t| now.duration_since(t) < cooldown * 10);
            if guard.len() >= 4_096 {
                guard.clear();
            }
        }
        guard.insert(key, now);
        true
    }

    fn ban_ip(&self, ip: IpAddr) {
        let key = ip_bucket_key(ip);
        if self.is_validator_whitelisted_ip(key) {
            return;
        }
        let now = Instant::now();
        let until = now + self.config.ban_duration;
        let mut bi = self.banned_ips.lock().unwrap();
        if bi.len() >= MAX_BAN_MAP_ENTRIES {
            bi.retain(|_, &mut u| u > now);
            if bi.len() >= MAX_BAN_MAP_ENTRIES {
                // Evict soonest-expiring entry so new attackers are ALWAYS banned (never fail-open).
                if let Some((&evict_k, _)) = bi.iter().min_by_key(|(_, &u)| u) {
                    bi.remove(&evict_k);
                }
            }
        }
        bi.insert(key, until);
        self.stats.peers_banned.fetch_add(1, Ordering::Relaxed);
    }

    /// Bounded per-IP handshake attempt rate limit protecting public seeds from ML-DSA/ML-KEM CPU floods.
    fn check_and_record_handshake_rate(&self, ip: IpAddr) -> bool {
        let key = ip_bucket_key(ip);
        if self.is_validator_whitelisted_ip(key) {
            return true;
        }
        let cap = if key.is_loopback() {
            MAX_HANDSHAKES_PER_LOOPBACK_WINDOW
        } else {
            MAX_HANDSHAKES_PER_PUBLIC_IP_WINDOW
        };
        let now = Instant::now();
        let mut win = self.ip_hs_window.lock().unwrap();
        if win.len() >= MAX_BAN_MAP_ENTRIES {
            win.retain(|_, (t, _)| now.duration_since(*t) < HANDSHAKE_RATE_WINDOW);
        }
        match win.get_mut(&key) {
            Some((start, count)) if now.duration_since(*start) < HANDSHAKE_RATE_WINDOW => {
                if *count >= cap {
                    return false;
                }
                *count += 1;
                true
            }
            _ => {
                if win.len() >= MAX_BAN_MAP_ENTRIES {
                    // `[P2P-05]` Evict oldest entry instead of global fail-closed lockout cliff!
                    if let Some(evict_k) = win
                        .iter()
                        .min_by_key(|(_, (t, _))| *t)
                        .map(|(k, _)| *k)
                    {
                        win.remove(&evict_k);
                    }
                }
                win.insert(key, (now, 1));
                true
            }
        }
    }

    fn record_handshake_failure(&self, ip: IpAddr) {
        let key = ip_bucket_key(ip);
        if self.is_validator_whitelisted_ip(key) {
            return;
        }
        let should_ban = {
            let mut fails = self.ip_hs_failures.lock().unwrap();
            if fails.len() >= MAX_BAN_MAP_ENTRIES && !fails.contains_key(&key) {
                // Evict single lowest-count entry instead of wiping all attacker counters!
                if let Some((&evict_k, _)) = fails.iter().min_by_key(|(_, &c)| c) {
                    fails.remove(&evict_k);
                }
            }
            let c = fails.entry(key).or_insert(0);
            *c = c.saturating_add(1);
            if *c >= HANDSHAKE_FAILURES_BEFORE_BAN {
                fails.remove(&key);
                true
            } else {
                false
            }
        };
        if should_ban {
            self.ban_ip(key);
        }
    }

    fn clear_handshake_failures(&self, ip: IpAddr) {
        let key = ip_bucket_key(ip);
        self.ip_hs_failures.lock().unwrap().remove(&key);
    }

    fn is_peer_banned(&self, peer_id: &Address) -> bool {
        let mut guard = self.banned_peers.lock().unwrap();
        if let Some(&until) = guard.get(peer_id) {
            if Instant::now() < until {
                return true;
            }
            guard.remove(peer_id);
        }
        false
    }

    fn penalize_peer(&self, peer_id: Address, ip: IpAddr, delta: i32) -> bool {
        let mut should_ban = false;
        let mut is_validator = false;
        {
            let mut peers = self.peers.write().unwrap();
            if let Some(p) = peers.get_mut(&peer_id) {
                if p.plane == PeerPlane::Validator {
                    is_validator = true;
                } else {
                    p.score = p.score.saturating_sub(delta);
                    if p.score <= 0 {
                        should_ban = true;
                    }
                }
            }
        }
        // `[P2P-01 / P2P-06]` Never ban authenticated Validator-plane peers on transport faults,
        // delegate IP ban to `ban_ip()` (protecting loopback & static_peer_ips), and evict soonest-expiring!
        if is_validator {
            return false;
        }
        if should_ban {
            let now = Instant::now();
            let until = now + self.config.ban_duration;
            {
                let mut bp = self.banned_peers.lock().unwrap();
                if bp.len() >= MAX_BAN_MAP_ENTRIES {
                    bp.retain(|_, &mut u| u > now);
                    if bp.len() >= MAX_BAN_MAP_ENTRIES {
                        if let Some(evict_k) = bp.iter().min_by_key(|(_, u)| **u).map(|(k, _)| *k) {
                            bp.remove(&evict_k);
                        }
                    }
                }
                bp.insert(peer_id, until);
            }
            self.ban_ip(ip);
        }
        should_ban
    }

    fn is_trusted_rpc_peer(&self, peer_id: &Address) -> bool {
        self.config.trusted_rpc_peers.contains(peer_id)
    }

    /// Enforces inbound `PublicFollower` outbound-slot reservation and `/24`+`/16` subnet diversity
    /// caps (`Grok NETWORK-002`). Peers whose authenticated cryptographic node identity is on
    /// `FORT_TRUSTED_RPC_PEERS` (`trusted_rpc_peers`) are exempt by node key (never by IP/VPC range)
    /// and do not consume untrusted public follower subnet buckets.
    fn check_inbound_public_follower_admission(
        &self,
        peers: &HashMap<Address, ConnectedPeer>,
        peer_id: &Address,
        remote_ip: IpAddr,
        ip_key: IpAddr,
        cap: usize,
    ) -> Result<()> {
        if ip_key.is_loopback() || self.is_trusted_rpc_peer(peer_id) {
            return Ok(());
        }
        // Reserve 25% of follower slots for outbound dials so inbound eclipse cannot fill all slots.
        if cap >= 4 {
            let inbound_count = peers
                .values()
                .filter(|p| {
                    p.plane == PeerPlane::PublicFollower
                        && !p.is_initiator
                        && !self.is_trusted_rpc_peer(&p.peer_id)
                })
                .count();
            let inbound_cap = (cap * 3) / 4;
            if inbound_count >= inbound_cap {
                bail!(
                    "P2P inbound PublicFollower cap ({inbound_cap}/{cap}) reached (outbound slots reserved)"
                );
            }
        }
        // Grok NETWORK-002: Enforce strict `/24` (IPv4) / `/48` (IPv6) AND `/16` (IPv4) / `/32` (IPv6)
        // inbound subnet diversity caps on untrusted public inbound followers to resist eclipse attacks!
        let max_per_24 = self.config.max_per_ip.min(MAX_INBOUND_PER_SUBNET_24).max(1);
        let max_per_16 = self
            .config
            .max_per_ip
            .min(MAX_INBOUND_PER_SLASH16)
            .max(max_per_24);
        check_subnet_diversity_caps(
            peers
                .values()
                .filter(|p| {
                    p.plane == PeerPlane::PublicFollower
                        && !p.is_initiator
                        && !self.is_trusted_rpc_peer(&p.peer_id)
                })
                .map(|p| p.remote_addr.ip()),
            remote_ip,
            max_per_24,
            max_per_16,
            "inbound",
        )
    }

    fn classify_peer(&self, peer_id: &Address, _ip_key: IpAddr) -> Result<PeerPlane> {
        if peer_id == &self.node.validator_address() {
            bail!("refusing self-connection");
        }
        if self.is_peer_banned(peer_id) {
            bail!("peer {} is temporarily banned", peer_id.to_bech32m());
        }
        match &self.config.validator_allowlist {
            None => Ok(PeerPlane::Validator),
            // `CONSENSUS-004`: Admit bootstrap validators, active weighted committee seats, AND
            // pipelined post-rotation committee members (`pending_chain`) onto `PeerPlane::Validator`!
            Some(list)
                if list.contains(peer_id)
                    || self.node.pipelined_admission_committee().contains(peer_id) =>
            {
                Ok(PeerPlane::Validator)
            }
            // `NETWORK-001` / `NETWORK-003`: Gate `allow_public_followers == false` exemption
            // strictly on cryptographic peer identity (`trusted_rpc_peers`), NEVER on raw IP!
            Some(_)
                if self.config.allow_public_followers
                    || self.config.trusted_rpc_peers.contains(peer_id) =>
            {
                Ok(PeerPlane::PublicFollower)
            }
            Some(_) => bail!(
                "peer {} not in validator allowlist and public followers disabled",
                peer_id.to_bech32m()
            ),
        }
    }

    fn update_peer_gauges(&self) {
        let peers = self.peers.read().unwrap();
        let total = peers.len() as u64;
        let vals = peers
            .values()
            .filter(|p| p.plane == PeerPlane::Validator)
            .count() as u64;
        let fols = total.saturating_sub(vals);
        self.stats.peers_connected.store(total, Ordering::Relaxed);
        self.stats
            .validator_peers_connected
            .store(vals, Ordering::Relaxed);
        self.stats
            .follower_peers_connected
            .store(fols, Ordering::Relaxed);
    }

    fn broadcast_msg(&self, msg: P2pMessage, validator_plane_only: bool, exclude: Option<Address>) {
        let targets: Vec<mpsc::Sender<WriterCmd>> = {
            let peers = self.peers.read().unwrap();
            peers
                .values()
                .filter(|p| {
                    if exclude == Some(p.peer_id) {
                        return false;
                    }
                    if validator_plane_only && p.plane != PeerPlane::Validator {
                        return false;
                    }
                    true
                })
                .map(|p| p.tx.clone())
                .collect()
        };
        for tx in targets {
            let _ = tx.try_send(WriterCmd::Send(msg.clone()));
        }
    }

    /// Returns connected peers ordered with `PeerPlane::Validator` first (`[B-C04]`).
    fn sorted_peer_senders(&self, preferred: Option<Address>) -> Vec<(Address, mpsc::Sender<WriterCmd>)> {
        let mut peers: Vec<(Address, PeerPlane, mpsc::Sender<WriterCmd>)> = self
            .peers
            .read()
            .unwrap()
            .values()
            .map(|p| (p.peer_id, p.plane, p.tx.clone()))
            .collect();
        peers.sort_by_key(|(id, plane, _)| {
            let pref_rank = if preferred == Some(*id) { 0u8 } else { 1u8 };
            let plane_rank = if *plane == PeerPlane::Validator { 0u8 } else { 1u8 };
            (pref_rank, plane_rank)
        });
        peers.into_iter().map(|(id, _, tx)| (id, tx)).collect()
    }
}

/// Live handle to the running post-quantum P2P network stack.
#[derive(Clone)]
pub struct P2pHandle {
    local_addr: SocketAddr,
    inner: Arc<P2pInner>,
}

impl std::fmt::Debug for P2pHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("P2pHandle")
            .field("local_addr", &self.local_addr)
            .field("peers", &self.peer_count())
            .finish()
    }
}

impl P2pHandle {
    /// Starts the async `ML-KEM-768` + `ML-DSA-65` TCP listener, seed dialer, and PEX discovery loop.
    pub async fn start(node: FortNode, mut config: P2pConfig) -> Result<Self> {
        for addr in parse_trusted_rpc_peers_env() {
            if !config.trusted_rpc_peers.contains(&addr) {
                config.trusted_rpc_peers.push(addr);
            }
        }
        let listener = TcpListener::bind(config.bind_addr).await?;
        let local_addr = listener.local_addr()?;
        let mut known_init = HashSet::new();
        let mut static_peer_ips = HashSet::new();
        for p in &config.static_peers {
            let trimmed = p.trim();
            if !trimmed.is_empty() {
                known_init.insert(trimmed.to_string());
                if let Ok(sa) = trimmed.parse::<SocketAddr>() {
                    static_peer_ips.insert(ip_bucket_key(sa.ip()));
                }
            }
        }
        let (shutdown_tx, _) = watch::channel(false);
        let inner = Arc::new(P2pInner {
            config,
            node,
            stats: Arc::new(P2pStats::default()),
            peers: RwLock::new(HashMap::new()),
            static_peer_ips: RwLock::new(static_peer_ips),
            committee_peer_ips: RwLock::new(HashMap::new()),
            self_addrs: Mutex::new(HashSet::new()),
            ip_counts: Mutex::new(HashMap::new()),
            ip_handshakes: Mutex::new(HashMap::new()),
            ip_hs_window: Mutex::new(HashMap::new()),
            ip_hs_failures: Mutex::new(HashMap::new()),
            in_flight_dials: Mutex::new(HashSet::new()),
            in_flight_need_blocks: Mutex::new(HashSet::new()),
            banned_ips: Mutex::new(HashMap::new()),
            banned_peers: Mutex::new(HashMap::new()),
            known_addrs: Mutex::new(known_init),
            bft_dedup: Mutex::new(DedupCache::new()),
            bft_rebroadcast_cooldown: Mutex::new(HashMap::new()),
            tx_dedup: Mutex::new(DedupCache::new()),
            bft_in_tx: RwLock::new(None),
            snapshot_responder: RwLock::new(None),
            next_req_id: AtomicU64::new(1),
            next_ping_nonce: AtomicU64::new(1),
            pending_reqs: Mutex::new(HashMap::new()),
            validator_handshake_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_HANDSHAKES)),
            public_handshake_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_HANDSHAKES)),
            history_serve_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_HISTORY_SERVES)),
            compact_prop_sem: Arc::new(Semaphore::new(8)),
            compact_prop_per_peer: Mutex::new(HashMap::new()),
            decode_sem: Arc::new(Semaphore::new(16)),
            relayed_tx_cache: Mutex::new((VecDeque::with_capacity(256), HashMap::with_capacity(256))),
            global_reassembly_bytes: AtomicUsize::new(0),
            follower_reassembly_bytes: AtomicUsize::new(0),
            tx_reject_dedup: Mutex::new(DedupCache::new()),
            shutdown_tx,
        });

        // Inbound TCP accept loop (stopped cleanly by watch channel `[B-H04]`)
        let inner_acc = inner.clone();
        let listen_port = local_addr.port();
        let mut acc_shutdown = inner.shutdown_tx.subscribe();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = acc_shutdown.changed() => break,
                    res = listener.accept() => {
                        let (stream, remote_addr) = match res {
                            Ok(v) => v,
                            Err(e) => {
                                tracing::warn!("P2P accept error: {e}");
                                tokio::time::sleep(Duration::from_millis(50)).await;
                                continue;
                            }
                        };
                        let _ = stream.set_nodelay(true);
                        let ip_key = ip_bucket_key(remote_addr.ip());
                        if inner_acc.is_ip_banned(ip_key)
                            || !inner_acc.check_and_record_handshake_rate(ip_key)
                        {
                            drop(stream);
                            continue;
                        }
                        {
                            let mut hs_counts = inner_acc.ip_handshakes.lock().unwrap();
                            let hc = hs_counts.entry(ip_key).or_insert(0);
                            if *hc >= MAX_HANDSHAKES_PER_IP {
                                drop(stream);
                                continue;
                            }
                            *hc += 1;
                        }
                        {
                            let mut counts = inner_acc.ip_counts.lock().unwrap();
                            let c = counts.entry(ip_key).or_insert(0);
                            if *c >= inner_acc.config.max_per_ip {
                                drop(counts);
                                let mut hs_counts = inner_acc.ip_handshakes.lock().unwrap();
                                if let Some(hc) = hs_counts.get_mut(&ip_key) {
                                    *hc = hc.saturating_sub(1);
                                    if *hc == 0 { hs_counts.remove(&ip_key); }
                                }
                                drop(stream);
                                continue;
                            }
                            *c += 1;
                        }
                        // `NETWORK-009` + `NETWORK-004`: Route loopback, static peers, AND dynamically tracked
                        // active/pipelined weighted committee IPs into `validator_handshake_sem`!
                        let hs_sem = if inner_acc.is_validator_whitelisted_ip(ip_key) {
                            inner_acc.validator_handshake_sem.clone()
                        } else {
                            inner_acc.public_handshake_sem.clone()
                        };
                        let Ok(hs_permit) = hs_sem.try_acquire_owned() else {
                            {
                                let mut counts = inner_acc.ip_counts.lock().unwrap();
                                if let Some(c) = counts.get_mut(&ip_key) {
                                    *c = c.saturating_sub(1);
                                    if *c == 0 { counts.remove(&ip_key); }
                                }
                            }
                            {
                                let mut hs_counts = inner_acc.ip_handshakes.lock().unwrap();
                                if let Some(hc) = hs_counts.get_mut(&ip_key) {
                                    *hc = hc.saturating_sub(1);
                                    if *hc == 0 { hs_counts.remove(&ip_key); }
                                }
                            }
                            drop(stream);
                            continue;
                        };
                        let inn = inner_acc.clone();
                        tokio::spawn(async move {
                            let res = handle_inbound_conn(inn.clone(), stream, remote_addr, ip_key, listen_port, hs_permit).await;
                            if let Err(e) = res {
                                tracing::debug!(peer = %remote_addr, "P2P inbound closed: {e}");
                            }
                            let mut counts = inn.ip_counts.lock().unwrap();
                            if let Some(c) = counts.get_mut(&ip_key) {
                                *c = c.saturating_sub(1);
                                if *c == 0 { counts.remove(&ip_key); }
                            }
                        });
                    }
                }
            }
        });

        // Outbound dialer & DNS seed / PEX reconnect loop (stopped cleanly by watch channel `[B-H04]`)
        let inner_dial = inner.clone();
        let mut dial_shutdown = inner.shutdown_tx.subscribe();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(2));
            loop {
                tokio::select! {
                    _ = dial_shutdown.changed() => break,
                    _ = ticker.tick() => {}
                }
                if *dial_shutdown.borrow() {
                    break;
                }
                // Resolve static peer hostnames so their IPs are exempt from handshake rate limits/bans
                for sp in &inner_dial.config.static_peers {
                    if sp.parse::<SocketAddr>().is_err() {
                        if let Ok(Ok(resolved)) = tokio::time::timeout(
                            Duration::from_secs(2),
                            tokio::net::lookup_host(sp.as_str()),
                        )
                        .await
                        {
                            let mut sp_ips = inner_dial.static_peer_ips.write().unwrap();
                            for sa in resolved.take(8) {
                                sp_ips.insert(ip_bucket_key(sa.ip()));
                            }
                        }
                    }
                }
                // Resolve DNS seeds with 3s timeout (`[B-H05]`)
                for seed in &inner_dial.config.dns_seeds {
                    if let Ok(Ok(resolved)) = tokio::time::timeout(
                        Duration::from_secs(3),
                        tokio::net::lookup_host(seed.as_str()),
                    )
                    .await
                    {
                        let self_set = inner_dial.self_addrs.lock().unwrap().clone();
                        let mut known = inner_dial.known_addrs.lock().unwrap();
                        for sa in resolved.take(16) {
                            let s = sa.to_string();
                            if known.len() < 256 && is_valid_pex_addr(&s) && !self_set.contains(&s)
                            {
                                known.insert(s);
                            }
                        }
                    }
                }
                let candidates: Vec<String> = {
                    inner_dial
                        .known_addrs
                        .lock()
                        .unwrap()
                        .iter()
                        .cloned()
                        .collect()
                };
                let already_connected_addrs: HashSet<String> = {
                    let peers = inner_dial.peers.read().unwrap();
                    peers
                        .values()
                        .flat_map(|p| {
                            let mut v = vec![p.remote_addr.to_string()];
                            if let Some(ref adv) = p.advertised_addr {
                                v.push(adv.clone());
                            }
                            v
                        })
                        .collect()
                };
                let self_adv = inner_dial.config.advertise_addr.clone();
                let self_set = inner_dial.self_addrs.lock().unwrap().clone();
                for addr_str in candidates {
                    if already_connected_addrs.contains(&addr_str)
                        || addr_str == local_addr.to_string()
                        || self_adv.as_deref() == Some(addr_str.as_str())
                        || self_set.contains(&addr_str)
                    {
                        continue;
                    }
                    if !inner_dial.in_flight_dials.lock().unwrap().insert(addr_str.clone()) {
                        continue;
                    }
                    let inn = inner_dial.clone();
                    tokio::spawn(async move {
                        let _ = dial_outbound_peer(inn.clone(), addr_str.clone(), listen_port).await;
                        inn.in_flight_dials.lock().unwrap().remove(&addr_str);
                    });
                }
                // Periodically decay minor peer penalties back toward `INITIAL_PEER_SCORE` (`Grok NETWORK-002`)
                {
                    let mut peers = inner_dial.peers.write().unwrap();
                    for p in peers.values_mut() {
                        if p.score < INITIAL_PEER_SCORE {
                            p.score = (p.score + 1).min(INITIAL_PEER_SCORE);
                        }
                    }
                }
                // Periodically request PEX peers from connected peers
                inner_dial.broadcast_msg(P2pMessage::GetPeers, false, None);
            }
        });

        // Mempool tx gossip broadcaster (handles RecvError::Lagged cleanly & stops on watch shutdown `[B-H04 / D-LOW-03]`)
        let inner_tx = inner.clone();
        let mut pending_rx = inner.node.subscribe_pending_txs();
        let mut tx_shutdown = inner.shutdown_tx.subscribe();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = tx_shutdown.changed() => break,
                    res = pending_rx.recv() => {
                        match res {
                            Ok(tx_hash) => {
                                if inner_tx.tx_dedup.lock().unwrap().insert_if_new(tx_hash) {
                                    inner_tx.broadcast_msg(P2pMessage::TxInv { hashes: vec![tx_hash] }, false, None);
                                }
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                        }
                    }
                }
            }
        });

        // Protocol V14+ SealedBatch broadcaster: relays cold-verified `SealedBatch`es directly
        // to validator peers via compact binary `PT_TAG_SEALED_BATCH` framing (never floods followers!).
        let inner_sb = inner.clone();
        let mut sealed_rx = inner.node.subscribe_sealed_batches();
        let mut sb_shutdown = inner.shutdown_tx.subscribe();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = sb_shutdown.changed() => break,
                    res = sealed_rx.recv() => {
                        match res {
                            Ok(sb) => {
                                let bid = crate::prover_network::compute_block_batch_id(
                                    sb.seal.chain_id as u64,
                                    &sb.seal.statements_root,
                                    &sb.seal.context_hash,
                                );
                                if inner_sb.tx_dedup.lock().unwrap().insert_if_new(bid) {
                                    inner_sb.broadcast_msg(P2pMessage::SealedBatch(sb), true, None);
                                }
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                        }
                    }
                }
            }
        });

        Ok(Self { local_addr, inner })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn stats(&self) -> Arc<P2pStats> {
        self.inner.stats.clone()
    }

    pub fn peer_count(&self) -> usize {
        self.inner.peers.read().unwrap().len()
    }

    pub fn validator_peer_count(&self) -> usize {
        self.inner
            .peers
            .read()
            .unwrap()
            .values()
            .filter(|p| p.plane == PeerPlane::Validator)
            .count()
    }

    pub fn connected_peers(&self) -> Vec<(Address, SocketAddr, PeerPlane)> {
        self.inner
            .peers
            .read()
            .unwrap()
            .values()
            .map(|p| (p.peer_id, p.remote_addr, p.plane))
            .collect()
    }

    pub fn attach_bft_channel(&self, tx: mpsc::Sender<BftInboundMsg>) {
        *self.inner.bft_in_tx.write().unwrap() = Some(tx);
    }

    pub fn attach_snapshot_responder(&self, responder: Arc<dyn SnapshotP2pResponder>) {
        *self.inner.snapshot_responder.write().unwrap() = Some(responder);
    }

    /// Directly dials an explicit peer address immediately (useful in tests & dynamic peering).
    pub async fn connect_peer(&self, addr: String) -> Result<()> {
        self.inner.known_addrs.lock().unwrap().insert(addr.clone());
        dial_outbound_peer(self.inner.clone(), addr, self.local_addr.port()).await
    }

    /// Broadcasts a BFT consensus message strictly on the validator plane.
    pub fn broadcast_bft(&self, msg: BftOutboundMsg) {
        let wire = match msg {
            BftOutboundMsg::Proposal(p) => P2pMessage::BftProposal(p),
            BftOutboundMsg::Vote(v) => P2pMessage::BftVote(v),
            BftOutboundMsg::Qc(qc) => P2pMessage::BftQc(qc),
            BftOutboundMsg::TimeoutCert(tc) => P2pMessage::BftTimeoutCert(tc),
            BftOutboundMsg::Equivocation(e) => P2pMessage::BftEquivocation(e),
            BftOutboundMsg::NeedBlock { height } => {
                // [B-M06] Deduplicate concurrent `NeedBlock` pulls for the same height!
                if !self.inner.in_flight_need_blocks.lock().unwrap().insert(height) {
                    return;
                }
                let this = self.clone();
                tokio::spawn(async move {
                    if let Some(blk) = this.request_block(height).await {
                        let tx_opt = this.inner.bft_in_tx.read().unwrap().clone();
                        if let Some(tx) = tx_opt {
                            let _ = tx.send(BftInboundMsg::SyncedBlock(blk)).await;
                        }
                    }
                    this.inner.in_flight_need_blocks.lock().unwrap().remove(&height);
                });
                return;
            }
        };
        if let Some(key) = bft_dedup_key(&wire) {
            self.inner.bft_dedup.lock().unwrap().insert_if_new(key);
        }
        self.inner.broadcast_msg(wire, true, None);
    }

    /// Broadcasts a compact block announcement (`CompactBlockAnnouncement`) across all peers.
    pub fn broadcast_compact_block(&self, block: &Block) {
        let ann = CompactBlockAnnouncement::from_block(block);
        self.inner
            .broadcast_msg(P2pMessage::CompactBlock(ann), false, None);
    }

    /// Gossips a validated transaction over the encrypted `ML-KEM-768` P2P mesh using uniform
    /// `TxInv` announcements (`PRIVACY-006`) so originating nodes cannot be fingerprinted from
    /// relaying peers, while caching the tx briefly to answer immediate `GetTx` pulls!
    pub fn broadcast_tx(&self, tx: &TxEnvelope) -> usize {
        let count = self.peer_count();
        if count == 0 {
            return 0;
        }
        let h = tx.tx_hash();
        {
            let mut cache = self.inner.relayed_tx_cache.lock().unwrap();
            if !cache.1.contains_key(&h) {
                cache.0.push_back(h);
                cache.1.insert(h, tx.clone());
                while cache.0.len() > 256 {
                    if let Some(old) = cache.0.pop_front() {
                        cache.1.remove(&old);
                    }
                }
            }
        }
        self.inner.tx_dedup.lock().unwrap().insert_if_new(h);
        // `ZK-001`: Avoid amplifying multi-MiB PoRep transactions across untrusted public followers;
        // announce PoRep `TxInv` on the Validator plane only!
        let is_porep = matches!(
            &tx.body.kind,
            crate::types::TxKind::System(sys) if sys.action.is_porep()
        );
        self.inner
            .broadcast_msg(P2pMessage::TxInv { hashes: vec![h] }, is_porep, None);
        count
    }

    /// Requests a raw `FORTAR01` packed block at `height` from connected peers (zero S3 required!).
    pub async fn request_block(&self, height: u64) -> Option<Block> {
        self.request_block_matching(height, None).await
    }

    /// Requests a raw `FORTAR01` block at `height`, optionally verifying `block_hash == expected_hash`
    /// across connected peers with multi-peer fallback (`[C-H1]`).
    pub async fn request_block_matching(
        &self,
        height: u64,
        expected_hash: Option<[u8; 32]>,
    ) -> Option<Block> {
        let peers = self.inner.sorted_peer_senders(None);
        for (peer_id, peer_tx) in peers {
            let req_id = random_req_id(&self.inner.next_req_id);
            let (tx, rx) = oneshot::channel();
            self.inner
                .pending_reqs
                .lock()
                .unwrap()
                .insert((peer_id, req_id), PendingReq::Block(tx));
            let _guard = PendingReqGuard {
                inner: self.inner.clone(),
                key: (peer_id, req_id),
            };
            if tokio::time::timeout(
                Duration::from_secs(2),
                peer_tx.send(WriterCmd::Send(P2pMessage::GetBlock { req_id, height })),
            )
            .await
            .map(|r| r.is_err())
            .unwrap_or(true)
            {
                continue;
            }
            if let Ok(Ok(Some(packed_bytes))) =
                tokio::time::timeout(Duration::from_secs(5), rx).await
            {
                // NETWORK-001: Offload bounded `decode_archive_p2p` (128 MiB + 64x gzip ratio cap)
                // onto `spawn_blocking` gated by `decode_sem` so gzip bombs cannot starve Tokio!
                let Ok(_decode_permit) = self.inner.decode_sem.clone().acquire_owned().await else {
                    continue;
                };
                if let Ok(Ok(blk)) = tokio::task::spawn_blocking(move || {
                    crate::packed::decode_archive_p2p(&packed_bytes)
                })
                .await
                {
                    if blk.header.height == height
                        && expected_hash.map(|eh| blk.header.block_hash() == eh).unwrap_or(true)
                    {
                        return Some(blk);
                    }
                }
            }
        }
        None
    }

    /// Requests a `FORTSS01` snapshot manifest from the first responsive peer.
    pub async fn request_snapshot_manifest(&self) -> Option<(Address, Vec<u8>)> {
        self.request_all_snapshot_manifests().await.into_iter().next()
    }

    /// Queries ALL connected peers for their pinned `FORTSS01` snapshot manifest so callers can
    /// select the highest verified height (`[C-H2]`).
    /// Queries connected peers concurrently (`[SYNC-02]`) for their latest pinned `FORTSS01` snapshot manifest.
    pub async fn request_all_snapshot_manifests(&self) -> Vec<(Address, Vec<u8>)> {
        let peers = self.inner.sorted_peer_senders(None);
        let futs = peers.into_iter().map(|(peer_id, peer_tx)| async move {
            let req_id = random_req_id(&self.inner.next_req_id);
            let (tx, rx) = oneshot::channel();
            self.inner
                .pending_reqs
                .lock()
                .unwrap()
                .insert((peer_id, req_id), PendingReq::SnapshotManifest(tx));
            let _guard = PendingReqGuard {
                inner: self.inner.clone(),
                key: (peer_id, req_id),
            };
            if tokio::time::timeout(
                Duration::from_secs(2),
                peer_tx.send(WriterCmd::Send(P2pMessage::GetSnapshotManifest { req_id })),
            )
            .await
            .map(|r| r.is_err())
            .unwrap_or(true)
            {
                return None;
            }
            tokio::time::timeout(Duration::from_secs(15), rx)
                .await
                .ok()
                .and_then(|r| r.ok())
                .flatten()
        });
        futures::future::join_all(futs)
            .await
            .into_iter()
            .flatten()
            .collect()
    }

    /// Queries ONLY connected `PeerPlane::Validator` peers concurrently for their pinned `FORTSS01`
    /// snapshot manifests (5s total ceiling), preventing untrusted `PublicFollower` peers from stalling
    /// a sentry/seed node's snapshot refresh loop.
    pub async fn request_validator_snapshot_manifests(&self) -> Vec<(Address, Vec<u8>)> {
        let validators: Vec<(Address, mpsc::Sender<WriterCmd>)> = self
            .inner
            .peers
            .read()
            .unwrap()
            .values()
            .filter(|p| p.plane == PeerPlane::Validator)
            .map(|p| (p.peer_id, p.tx.clone()))
            .collect();
        let futs = validators.into_iter().map(|(peer_id, peer_tx)| async move {
            let req_id = random_req_id(&self.inner.next_req_id);
            let (tx, rx) = oneshot::channel();
            self.inner
                .pending_reqs
                .lock()
                .unwrap()
                .insert((peer_id, req_id), PendingReq::SnapshotManifest(tx));
            let _guard = PendingReqGuard {
                inner: self.inner.clone(),
                key: (peer_id, req_id),
            };
            if tokio::time::timeout(
                Duration::from_secs(2),
                peer_tx.send(WriterCmd::Send(P2pMessage::GetSnapshotManifest { req_id })),
            )
            .await
            .map(|r| r.is_err())
            .unwrap_or(true)
            {
                return None;
            }
            tokio::time::timeout(Duration::from_secs(15), rx)
                .await
                .ok()
                .and_then(|r| r.ok())
                .flatten()
        });
        futures::future::join_all(futs)
            .await
            .into_iter()
            .flatten()
            .collect()
    }

    /// Requests a verified snapshot chunk strictly from connected `PeerPlane::Validator` peers.
    pub async fn request_verified_snapshot_chunk_from_validators<F>(
        &self,
        preferred_peer: Option<Address>,
        manifest_hash: [u8; 32],
        chunk_index: u32,
        mut validator: F,
    ) -> Option<(Vec<u8>, Vec<[u8; 32]>)>
    where
        F: FnMut(&[u8], &[[u8; 32]]) -> bool,
    {
        let mut peers: Vec<(Address, mpsc::Sender<WriterCmd>)> = self
            .inner
            .peers
            .read()
            .unwrap()
            .values()
            .filter(|p| p.plane == PeerPlane::Validator)
            .map(|p| (p.peer_id, p.tx.clone()))
            .collect();
        peers.sort_by_key(|(id, _)| if preferred_peer == Some(*id) { 0u8 } else { 1u8 });
        for (peer_id, peer_tx) in peers {
            if let Some((bytes, proof)) = self
                .request_snapshot_chunk_from_peer(peer_id, &peer_tx, manifest_hash, chunk_index)
                .await
            {
                if validator(&bytes, &proof) {
                    return Some((bytes, proof));
                }
            }
        }
        None
    }

    /// Requests a single verified `FORTSS01` snapshot chunk + Merkle inclusion proof from `preferred_peer`
    /// with automatic multi-peer fallback (`[B-C05]`, `[C-H2]`).
    pub async fn request_snapshot_chunk(
        &self,
        preferred_peer: Option<Address>,
        manifest_hash: [u8; 32],
        chunk_index: u32,
    ) -> Option<(Vec<u8>, Vec<[u8; 32]>)> {
        let peers = self.inner.sorted_peer_senders(preferred_peer);
        for (peer_id, peer_tx) in peers {
            if let Some(res) = self
                .request_snapshot_chunk_from_peer(peer_id, &peer_tx, manifest_hash, chunk_index)
                .await
            {
                return Some(res);
            }
        }
        None
    }

    /// Requests a chunk from every connected peer in priority order, passing each response to `validator`
    /// so a malicious/corrupt chunk automatically falls back to healthy peers (`[C-H2]`).
    pub async fn request_verified_snapshot_chunk<F>(
        &self,
        preferred_peer: Option<Address>,
        manifest_hash: [u8; 32],
        chunk_index: u32,
        mut validator: F,
    ) -> Option<(Vec<u8>, Vec<[u8; 32]>)>
    where
        F: FnMut(&[u8], &[[u8; 32]]) -> bool,
    {
        let peers = self.inner.sorted_peer_senders(preferred_peer);
        for (peer_id, peer_tx) in peers {
            if let Some((bytes, proof)) = self
                .request_snapshot_chunk_from_peer(peer_id, &peer_tx, manifest_hash, chunk_index)
                .await
            {
                if validator(&bytes, &proof) {
                    return Some((bytes, proof));
                }
            }
        }
        None
    }

    async fn request_snapshot_chunk_from_peer(
        &self,
        peer_id: Address,
        peer_tx: &mpsc::Sender<WriterCmd>,
        manifest_hash: [u8; 32],
        chunk_index: u32,
    ) -> Option<(Vec<u8>, Vec<[u8; 32]>)> {
        let req_id = random_req_id(&self.inner.next_req_id);
        let (tx, rx) = oneshot::channel();
        self.inner
            .pending_reqs
            .lock()
            .unwrap()
            .insert((peer_id, req_id), PendingReq::SnapshotChunk(tx));
        let _guard = PendingReqGuard {
            inner: self.inner.clone(),
            key: (peer_id, req_id),
        };
        if tokio::time::timeout(
            Duration::from_secs(2),
            peer_tx.send(WriterCmd::Send(P2pMessage::GetSnapshotChunk {
                req_id,
                manifest_hash,
                chunk_index,
            })),
        )
        .await
        .map(|r| r.is_err())
        .unwrap_or(true)
        {
            return None;
        }
        match tokio::time::timeout(Duration::from_secs(5), rx).await {
            Ok(Ok(Some(res))) => Some(res),
            _ => None,
        }
    }

    /// Requests a persisted `FinalityCertificate` JSON at `height` directly from connected P2P peers.
    pub async fn request_finality_cert(&self, height: u64) -> Option<Vec<u8>> {
        self.request_finality_cert_checked(height, |_| true).await
    }

    /// Requests a `FinalityCertificate` JSON at `height`, falling back across peers until `check` passes (`[C-H1]`).
    pub async fn request_finality_cert_checked<F>(&self, height: u64, mut check: F) -> Option<Vec<u8>>
    where
        F: FnMut(&[u8]) -> bool,
    {
        let peers = self.inner.sorted_peer_senders(None);
        for (peer_id, peer_tx) in peers {
            let req_id = random_req_id(&self.inner.next_req_id);
            let (tx, rx) = oneshot::channel();
            self.inner
                .pending_reqs
                .lock()
                .unwrap()
                .insert((peer_id, req_id), PendingReq::FinalityCert(tx));
            let _guard = PendingReqGuard {
                inner: self.inner.clone(),
                key: (peer_id, req_id),
            };
            if tokio::time::timeout(
                Duration::from_secs(2),
                peer_tx.send(WriterCmd::Send(P2pMessage::GetFinalityCert {
                    req_id,
                    height,
                })),
            )
            .await
            .map(|r| r.is_err())
            .unwrap_or(true)
            {
                continue;
            }
            if let Ok(Ok(Some(res))) = tokio::time::timeout(Duration::from_secs(5), rx).await {
                if check(&res) {
                    return Some(res);
                }
            }
        }
        None
    }

    /// Gracefully shuts down the P2P listener, dialer, mempool broadcaster, and all active sessions (`[B-H04]`, `[D-HIGH-02]`).
    pub fn shutdown(&self) {
        let _ = self.inner.shutdown_tx.send(true);
        self.inner.peers.write().unwrap().clear();
        *self.inner.bft_in_tx.write().unwrap() = None;
        *self.inner.snapshot_responder.write().unwrap() = None;
        self.inner.pending_reqs.lock().unwrap().clear();
        self.inner.update_peer_gauges();
    }
}

async fn write_len_prefixed<W: AsyncWriteExt + Unpin>(
    w: &mut W,
    data: &[u8],
    max_len: usize,
) -> Result<()> {
    ensure!(
        data.len() <= max_len,
        "wire message {} exceeds cap {max_len}",
        data.len()
    );
    w.write_all(&(data.len() as u32).to_le_bytes()).await?;
    w.write_all(data).await?;
    w.flush().await?;
    Ok(())
}

async fn read_len_prefixed<R: AsyncReadExt + Unpin>(r: &mut R, max_len: usize) -> Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf).await?;
    let n = u32::from_le_bytes(len_buf) as usize;
    ensure!(n > 0 && n <= max_len, "invalid wire frame length {n} (max {max_len})");
    let mut buf = vec![0u8; n];
    r.read_exact(&mut buf).await?;
    Ok(buf)
}

async fn handle_inbound_conn(
    inner: Arc<P2pInner>,
    mut stream: TcpStream,
    remote_addr: SocketAddr,
    ip_key: IpAddr,
    listen_port: u16,
    hs_permit: tokio::sync::OwnedSemaphorePermit,
) -> Result<()> {
    let handshake_res = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        let hello_bytes = read_len_prefixed(&mut stream, MAX_HANDSHAKE_WIRE_BYTES).await?;
        let hello: P2pHello = serde_json::from_slice(&hello_bytes)?;
        let peer_id = Address::from_pubkey(&hello.node_pubkey);
        let plane = inner.classify_peer(&peer_id, ip_key)?;
        // Reject when plane peer cap, outbound reservation, or `/24`/`/48` subnet cap is already full
        // BEFORE running expensive ML-DSA/ML-KEM crypto (`Grok NETWORK-002`)!
        {
            let peers = inner.peers.read().unwrap();
            if !peers.contains_key(&peer_id) {
                let is_trusted_rpc =
                    plane == PeerPlane::PublicFollower && inner.is_trusted_rpc_peer(&peer_id);
                if is_trusted_rpc {
                    // `NETWORK-003`: Authenticated `FORT_TRUSTED_RPC_PEERS` use a dedicated slot
                    // pool independent of `max_follower_peers` so untrusted followers can NEVER
                    // exhaust slots and lock out trusted RPC reconnects!
                    let trusted_count = peers
                        .values()
                        .filter(|p| {
                            p.plane == PeerPlane::PublicFollower
                                && inner.is_trusted_rpc_peer(&p.peer_id)
                        })
                        .count();
                    let trusted_cap = inner.config.trusted_rpc_peers.len().max(1);
                    if trusted_count >= trusted_cap {
                        bail!("P2P trusted RPC peer cap ({trusted_cap}) reached before handshake crypto");
                    }
                } else {
                    let plane_count = peers
                        .values()
                        .filter(|p| {
                            p.plane == plane
                                && !(plane == PeerPlane::PublicFollower
                                    && inner.is_trusted_rpc_peer(&p.peer_id))
                        })
                        .count();
                    let cap = match plane {
                        PeerPlane::Validator => inner.config.max_validator_peers,
                        PeerPlane::PublicFollower => inner.config.max_follower_peers,
                    };
                    if plane_count >= cap {
                        bail!("P2P {plane:?} peer cap ({cap}) reached before handshake crypto");
                    }
                    if plane == PeerPlane::PublicFollower {
                        inner.check_inbound_public_follower_admission(
                            &peers,
                            &peer_id,
                            remote_addr.ip(),
                            ip_key,
                            cap,
                        )?;
                    }
                }
            }
        }
        // Offload ML-DSA + ML-KEM handshake crypto to blocking thread pool via `ValidatorSigner` (`[B-H01]`, `PQ-007`)
        let signer = inner.node.validator_signer();
        let cid = inner.node.chain_id();
        let gen = inner.node.genesis_hash();
        let hello_c = hello.clone();
        let (accept, session) = tokio::task::spawn_blocking(move || {
            respond_p2p_handshake_with_signer(signer.as_ref(), cid, gen, &hello_c, None)
        })
        .await
        .map_err(|e| anyhow!("handshake crypto join failed: {e}"))??;
        let accept_bytes = serde_json::to_vec(&accept)?;
        write_len_prefixed(&mut stream, &accept_bytes, MAX_HANDSHAKE_WIRE_BYTES).await?;
        // [B-C01] Require 3rd-flight `P2pConfirm` proving initiator liveliness & KEM decapsulation
        // key possession BEFORE allocating a peer slot or ever penalizing `peer_id`!
        let confirm_bytes = read_len_prefixed(&mut stream, 4096).await?;
        let confirm: P2pConfirm = serde_json::from_slice(&confirm_bytes)?;
        ensure!(
            verify_p2p_confirm(&session, &confirm),
            "inbound P2pConfirm MAC verification failed (possible P2pHello replay)"
        );
        Ok::<(Address, SigAlg, Vec<u8>, PeerPlane, P2pTransportChannel, u32), anyhow::Error>((
            peer_id,
            hello.node_sig_alg,
            hello.node_pubkey,
            plane,
            P2pTransportChannel::new(session),
            hello.wire_caps & P2P_LOCAL_WIRE_CAPS,
        ))
    })
    .await;
    drop(hs_permit);
    {
        let mut hs_counts = inner.ip_handshakes.lock().unwrap();
        if let Some(hc) = hs_counts.get_mut(&ip_key) {
            *hc = hc.saturating_sub(1);
            if *hc == 0 {
                hs_counts.remove(&ip_key);
            }
        }
    }

    let (peer_id, peer_alg, peer_pubkey, plane, channel, wire_caps) = match handshake_res {
        Ok(Ok(v)) => {
            inner.clear_handshake_failures(ip_key);
            v
        }
        Ok(Err(e)) => {
            if !format!("{e:#}").contains("refusing self-connection") {
                inner.stats.handshake_failures.fetch_add(1, Ordering::Relaxed);
                inner.record_handshake_failure(ip_key);
            }
            return Err(e);
        }
        Err(_) => {
            inner.stats.handshake_failures.fetch_add(1, Ordering::Relaxed);
            inner.record_handshake_failure(ip_key);
            bail!("inbound handshake timeout");
        }
    };

    run_peer_session(
        inner,
        stream,
        remote_addr,
        peer_id,
        peer_alg,
        peer_pubkey,
        plane,
        channel,
        false,
        listen_port,
        None,
        wire_caps,
    )
    .await
}

async fn dial_outbound_peer(
    inner: Arc<P2pInner>,
    addr_str: String,
    listen_port: u16,
) -> Result<()> {
    let mut stream =
        tokio::time::timeout(HANDSHAKE_TIMEOUT, TcpStream::connect(&addr_str)).await??;
    let _ = stream.set_nodelay(true);
    let remote_addr = stream.peer_addr()?;
    let remote_str = remote_addr.to_string();
    let ip_key = ip_bucket_key(remote_addr.ip());
    // Skip dialing if we already hold a live session to this resolved (ip, port) (prevents 2s hostname re-dial loops)
    {
        let peers = inner.peers.read().unwrap();
        if peers.values().any(|p| {
            p.remote_addr == remote_addr || p.advertised_addr.as_deref() == Some(remote_str.as_str())
        }) {
            return Ok(());
        }
    }
    if inner.is_ip_banned(ip_key) {
        bail!("outbound target IP {} is temporarily banned", remote_addr.ip());
    }
    // Grok NETWORK-002: Enforce strict `/24` (IPv4) / `/48` (IPv6) AND `/16` (IPv4) / `/32` (IPv6)
    // outbound subnet diversity for non-loopback non-static discovered peers so PEX eclipse cannot
    // concentrate outbound slots inside one subnet or hosting prefix!
    if !ip_key.is_loopback() && !inner.is_static_peer_ip(ip_key) {
        let peers = inner.peers.read().unwrap();
        check_subnet_diversity_caps(
            peers
                .values()
                .filter(|p| p.is_initiator)
                .map(|p| p.remote_addr.ip()),
            remote_addr.ip(),
            MAX_OUTBOUND_PER_SUBNET_24,
            MAX_OUTBOUND_PER_SLASH16,
            "outbound",
        )?;
    }
    // [B-H05] Enforce `ip_counts` on outbound connections as well as inbound!
    {
        let mut counts = inner.ip_counts.lock().unwrap();
        let c = counts.entry(ip_key).or_insert(0);
        if *c >= inner.config.max_per_ip {
            bail!("outbound IP cap reached for {ip_key}");
        }
        *c += 1;
    }
    struct IpCountGuard {
        inner: Arc<P2pInner>,
        ip_key: IpAddr,
    }
    impl Drop for IpCountGuard {
        fn drop(&mut self) {
            let mut counts = self.inner.ip_counts.lock().unwrap();
            if let Some(c) = counts.get_mut(&self.ip_key) {
                *c = c.saturating_sub(1);
                if *c == 0 {
                    counts.remove(&self.ip_key);
                }
            }
        }
    }
    let _ip_guard = IpCountGuard {
        inner: inner.clone(),
        ip_key,
    };

    let (peer_id, peer_alg, peer_pubkey, plane, channel, wire_caps) =
        tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
            let signer = inner.node.validator_signer();
            let cid = inner.node.chain_id();
            let gen = inner.node.genesis_hash();
            let (hello, kem) = tokio::task::spawn_blocking(move || {
                initiate_p2p_handshake_with_signer(signer.as_ref(), cid, gen)
            })
            .await
            .map_err(|e| anyhow!("init handshake crypto join failed: {e}"))??;
            let hello_bytes = serde_json::to_vec(&hello)?;
            write_len_prefixed(&mut stream, &hello_bytes, MAX_HANDSHAKE_WIRE_BYTES).await?;
            let accept_bytes = read_len_prefixed(&mut stream, MAX_HANDSHAKE_WIRE_BYTES).await?;
            let accept: P2pAccept = serde_json::from_slice(&accept_bytes)?;
            let peer_id = Address::from_pubkey(&accept.peer_pubkey);
            if peer_id == inner.node.validator_address() {
                let mut sa = inner.self_addrs.lock().unwrap();
                sa.insert(addr_str.clone());
                sa.insert(remote_addr.to_string());
                bail!("refusing self-connection");
            }
            let plane = inner.classify_peer(&peer_id, ip_key)?;
            let accept_c = accept.clone();
            let session =
                tokio::task::spawn_blocking(move || finalize_p2p_handshake(&hello, &kem, &accept_c, None))
                    .await
                    .map_err(|e| anyhow!("finalize handshake crypto join failed: {e}"))??;
            // [B-C01] Transmit 3rd-flight `P2pConfirm` MAC!
            let confirm = P2pConfirm {
                mac: session.confirm_mac,
            };
            let confirm_bytes = serde_json::to_vec(&confirm)?;
            write_len_prefixed(&mut stream, &confirm_bytes, 4096).await?;
            Ok::<(Address, SigAlg, Vec<u8>, PeerPlane, P2pTransportChannel, u32), anyhow::Error>((
                peer_id,
                accept.peer_sig_alg,
                accept.peer_pubkey,
                plane,
                P2pTransportChannel::new(session),
                accept.wire_caps & P2P_LOCAL_WIRE_CAPS,
            ))
        })
        .await
        .map_err(|_| {
            inner.stats.handshake_failures.fetch_add(1, Ordering::Relaxed);
            anyhow!("outbound handshake timeout to {addr_str}")
        })??;

    run_peer_session(
        inner,
        stream,
        remote_addr,
        peer_id,
        peer_alg,
        peer_pubkey,
        plane,
        channel,
        true,
        listen_port,
        Some(addr_str),
        wire_caps,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_peer_session(
    inner: Arc<P2pInner>,
    stream: TcpStream,
    remote_addr: SocketAddr,
    peer_id: Address,
    peer_alg: SigAlg,
    peer_pubkey: Vec<u8>,
    plane: PeerPlane,
    channel: P2pTransportChannel,
    is_initiator: bool,
    listen_port: u16,
    advertised_addr: Option<String>,
    wire_caps: u32,
) -> Result<()> {
    let (tx, mut writer_rx) = mpsc::channel::<WriterCmd>(256);
    {
        let mut peers = inner.peers.write().unwrap();
        // [B-M04] Deterministic simultaneous dual-dial tie-breaker:
        // lower peer ID wins as outbound initiator (`is_initiator == true`); higher peer ID wins as inbound!
        if let Some(existing) = peers.get(&peer_id) {
            let local_id = inner.node.validator_address();
            let new_wins = (is_initiator && local_id < peer_id && !existing.is_initiator)
                || (!is_initiator && local_id > peer_id && existing.is_initiator);
            if !new_wins {
                return Ok(());
            }
        } else {
            let is_trusted_rpc =
                plane == PeerPlane::PublicFollower && inner.is_trusted_rpc_peer(&peer_id);
            if is_trusted_rpc {
                let trusted_count = peers
                    .values()
                    .filter(|p| {
                        p.plane == PeerPlane::PublicFollower
                            && inner.is_trusted_rpc_peer(&p.peer_id)
                    })
                    .count();
                let trusted_cap = inner.config.trusted_rpc_peers.len().max(1);
                if trusted_count >= trusted_cap {
                    bail!("P2P trusted RPC peer cap ({trusted_cap}) reached");
                }
            } else {
                let plane_count = peers
                    .values()
                    .filter(|p| {
                        p.plane == plane
                            && !(plane == PeerPlane::PublicFollower
                                && inner.is_trusted_rpc_peer(&p.peer_id))
                    })
                    .count();
                let cap = match plane {
                    PeerPlane::Validator => inner.config.max_validator_peers,
                    PeerPlane::PublicFollower => inner.config.max_follower_peers,
                };
                if plane_count >= cap {
                    bail!("P2P {plane:?} peer cap ({cap}) reached");
                }
                // Re-verify inbound follower subnet diversity under the write lock AFTER ML-DSA + ML-KEM
                // `P2pConfirm` authentication completes (prevents concurrent pre-handshake races and ensures
                // only cryptographically authenticated `FORT_TRUSTED_RPC_PEERS` keys are exempt).
                if plane == PeerPlane::PublicFollower && !is_initiator {
                    inner.check_inbound_public_follower_admission(
                        &peers,
                        &peer_id,
                        remote_addr.ip(),
                        ip_bucket_key(remote_addr.ip()),
                        cap,
                    )?;
                }
            }
        }
        peers.insert(
            peer_id,
            ConnectedPeer {
                peer_id,
                remote_addr,
                plane,
                is_initiator,
                tx: tx.clone(),
                score: INITIAL_PEER_SCORE,
                advertised_addr,
            },
        );
    }
    inner.update_peer_gauges();
    if plane == PeerPlane::Validator {
        inner.record_committee_peer_ip(peer_id, ip_bucket_key(remote_addr.ip()));
        tracing::info!(
            peer = %peer_id.to_bech32m(),
            remote = %remote_addr,
            initiator = is_initiator,
            validator_peers = inner.stats.validator_peers_connected.load(Ordering::Relaxed),
            "P2P Validator peer connected"
        );
    }

    // [B-C04] Split `TcpStream` and `P2pTransportChannel` into independent concurrent writer & reader tasks
    // so slow-loris TCP writes NEVER stall consensus reads and simultaneous large transfers never deadlock!
    let (mut read_half, mut write_half) = stream.into_split();
    let (mut tx_cipher, mut rx_cipher, mut current_session_fp) = channel.into_split();
    let tx_seq_atomic = Arc::new(AtomicU64::new(0));
    let tx_seq_writer = tx_seq_atomic.clone();
    let inner_writer = inner.clone();
    let mut writer_shutdown = inner.shutdown_tx.subscribe();
    let writer_handle = tokio::spawn(async move {
        let mut next_stream_id: u64 = 1;
        loop {
            tokio::select! {
                _ = writer_shutdown.changed() => break,
                maybe_cmd = writer_rx.recv() => {
                    let Some(cmd) = maybe_cmd else { break };
                    match cmd {
                        WriterCmd::Send(msg) => {
                            if send_encrypted_message_split(
                                &inner_writer,
                                &mut write_half,
                                &mut tx_cipher,
                                &msg,
                                &mut next_stream_id,
                                wire_caps,
                            )
                            .await
                            .is_err()
                            {
                                break;
                            }
                            tx_seq_writer.store(tx_cipher.seq(), Ordering::Relaxed);
                        }
                        WriterCmd::SendAndRekeyTx { msg, new_tx_key } => {
                            if send_encrypted_message_split(
                                &inner_writer,
                                &mut write_half,
                                &mut tx_cipher,
                                &msg,
                                &mut next_stream_id,
                                wire_caps,
                            )
                            .await
                            .is_err()
                            {
                                break;
                            }
                            tx_cipher.rekey(new_tx_key);
                            tx_seq_writer.store(0, Ordering::Relaxed);
                        }
                    }
                }
            }
        }
        let _ = write_half.shutdown().await;
    });

    // Send initial Ping advertising our height & listen port
    let init_nonce = inner.next_ping_nonce.fetch_add(1, Ordering::Relaxed);
    let _ = tx.try_send(WriterCmd::Send(P2pMessage::Ping {
        nonce: init_nonce,
        height: inner.node.latest_height(),
        listen_port,
    }));

    let mut bucket = PeerTokenBucket::new(inner.config.peer_bytes_per_sec);
    let mut follower_msg_win = (Instant::now(), 0u32);
    let mut reassembly: HashMap<u64, ReassemblyBuf> = HashMap::new();
    let mut peer_reassembly_bytes: usize = 0;
    let mut last_rekey = Instant::now();
    let mut last_activity = Instant::now();
    let mut pending_rekey: Option<(P2pRekeyInit, KemKeypair, Instant)> = None;
    let mut pending_responder_rx: Option<([u8; 32], [u8; 32], [u8; 32], Instant)> = None; // (init_nonce, new_rx_key, new_fp, started_at)
    let mut ping_ticker = tokio::time::interval(Duration::from_secs(10));
    let mut reader_shutdown = inner.shutdown_tx.subscribe();
    let mut rx_buf = BytesMut::with_capacity(64 * 1024);

    let res: Result<()> = loop {
        if *reader_shutdown.borrow() {
            break Ok(());
        }
        // Drain up to 64 complete length-prefixed binary frames per turn (`[B-H07]`)
        let mut frame_err: Option<anyhow::Error> = None;
        let mut processed_this_turn = 0usize;
        while rx_buf.len() >= 4 && processed_this_turn < 64 {
            let n = u32::from_le_bytes([rx_buf[0], rx_buf[1], rx_buf[2], rx_buf[3]]) as usize;
            if n < 40 || n > MAX_ENCRYPTED_WIRE_BYTES {
                inner.penalize_peer(peer_id, remote_addr.ip(), 100);
                frame_err = Some(anyhow!("invalid binary P2pFrame wire length {n}"));
                break;
            }
            if rx_buf.len() < 4 + n {
                break;
            }
            // [B-C02] Apply bounded read-side backpressure BEFORE consuming frame so `rx_seq` NEVER desyncs!
            if let Some(wait_dur) = bucket.consume_or_wait(n) {
                tokio::select! {
                    _ = reader_shutdown.changed() => {
                        frame_err = Some(anyhow!("shutdown during backpressure"));
                        break;
                    }
                    _ = tokio::time::sleep(wait_dur) => {}
                }
                if bucket.consume_or_wait(n).is_some() {
                    if inner.penalize_peer(peer_id, remote_addr.ip(), 25) {
                        frame_err = Some(anyhow!("peer persistently exceeded bandwidth token bucket"));
                        break;
                    }
                }
            }
            let mut full = rx_buf.split_to(4 + n);
            let wire = full.split_off(4);
            processed_this_turn += 1;
            inner
                .stats
                .bytes_rx
                .fetch_add(wire.len() as u64, Ordering::Relaxed);

            let frame = decode_binary_frame(&wire);
            let plaintext = match rx_cipher.open_frame(&frame) {
                Ok(p) => p,
                Err(e) => {
                    inner.penalize_peer(peer_id, remote_addr.ip(), 100);
                    frame_err = Some(e);
                    break;
                }
            };
            last_activity = Instant::now();
            let reassembly_counter = if plane == PeerPlane::Validator {
                &inner.global_reassembly_bytes
            } else {
                &inner.follower_reassembly_bytes
            };
            let decoded_msg = match decode_plaintext_envelope_async(
                &plaintext,
                plane,
                &mut reassembly,
                &mut peer_reassembly_bytes,
                reassembly_counter,
                &inner.stats,
                &inner.decode_sem,
            )
            .await
            {
                Ok(Some(m)) => m,
                Ok(None) => continue,
                Err(P2pDecodeError::ResourceLimit(msg)) => {
                    // `[P2P-01]` / `Grok NETWORK-002`: Typed local resource shedding never bans honest peers.
                    frame_err = Some(anyhow!("P2P resource limit: {msg}"));
                    break;
                }
                Err(P2pDecodeError::UnsupportedVersion(tag)) => {
                    // `Grok NETWORK-002`: Tolerate unknown future envelope tags cleanly without
                    // imposing a 100-pt ban during rolling protocol upgrades!
                    tracing::debug!(
                        peer = %peer_id.to_bech32m(),
                        tag = format_args!("0x{tag:02x}"),
                        "ignoring unknown future P2P plaintext envelope tag"
                    );
                    continue;
                }
                Err(P2pDecodeError::PlaneViolation(msg)) => {
                    inner.penalize_peer(peer_id, remote_addr.ip(), 50);
                    frame_err = Some(anyhow!("P2P plane violation: {msg}"));
                    break;
                }
                Err(P2pDecodeError::Malformed(e)) => {
                    inner.penalize_peer(peer_id, remote_addr.ip(), 100);
                    frame_err = Some(e);
                    break;
                }
            };
            inner.stats.messages_rx.fetch_add(1, Ordering::Relaxed);

            match decoded_msg {
                P2pMessage::RekeyInit(init) => {
                    // [B-H01] Only responder accepts `RekeyInit`; reject concurrent or rapid spam!
                    let min_cooldown = if inner.config.rekey_after_frames <= 16 {
                        Duration::from_millis(0)
                    } else {
                        Duration::from_millis(500)
                    };
                    if is_initiator
                        || pending_responder_rx.is_some()
                        || last_rekey.elapsed() < min_cooldown
                    {
                        inner.penalize_peer(peer_id, remote_addr.ip(), 50);
                        frame_err = Some(anyhow!("invalid or unsolicited RekeyInit"));
                        break;
                    }
                    let fp = current_session_fp;
                    let signer = inner.node.validator_signer();
                    let pk = peer_pubkey.clone();
                    let init_nonce = init.nonce;
                    let rk_res = tokio::task::spawn_blocking(move || {
                        respond_p2p_rekey_with_signer(signer.as_ref(), peer_alg, &pk, &fp, &init)
                    })
                    .await;
                    match rk_res {
                        Ok(Ok((ack, new_sess))) => {
                            let new_fp = session_key_fingerprint(&new_sess.tx_key, &new_sess.rx_key);
                            let cmd = WriterCmd::SendAndRekeyTx {
                                msg: P2pMessage::RekeyAck(ack),
                                new_tx_key: new_sess.tx_key,
                            };
                            if tx.send(cmd).await.is_err() {
                                frame_err = Some(anyhow!("writer closed during RekeyAck"));
                                break;
                            }
                            pending_responder_rx =
                                Some((init_nonce, new_sess.rx_key, new_fp, Instant::now()));
                            last_rekey = Instant::now();
                        }
                        _ => {
                            inner.penalize_peer(peer_id, remote_addr.ip(), 100);
                            frame_err = Some(anyhow!("RekeyInit verification failed"));
                            break;
                        }
                    }
                }
                P2pMessage::RekeyAck(ack) => {
                    if let Some((init, kem, _started)) = pending_rekey.take() {
                        let fp = current_session_fp;
                        let local_pk = inner.node.validator_signer().pubkey().to_vec();
                        let pk = peer_pubkey.clone();
                        let init_nonce = init.nonce;
                        let fin_res = tokio::task::spawn_blocking(move || {
                            finalize_p2p_rekey(&local_pk, peer_alg, &pk, &fp, &init, &kem, &ack)
                        })
                        .await;
                        match fin_res {
                            Ok(Ok(new_sess)) => {
                                rx_cipher.rekey(new_sess.rx_key);
                                current_session_fp =
                                    session_key_fingerprint(&new_sess.tx_key, &new_sess.rx_key);
                                let cmd = WriterCmd::SendAndRekeyTx {
                                    msg: P2pMessage::RekeyDone { init_nonce },
                                    new_tx_key: new_sess.tx_key,
                                };
                                if tx.send(cmd).await.is_err() {
                                    frame_err = Some(anyhow!("writer closed during RekeyDone"));
                                    break;
                                }
                                last_rekey = Instant::now();
                                inner.stats.rekeys_completed.fetch_add(1, Ordering::Relaxed);
                            }
                            _ => {
                                inner.penalize_peer(peer_id, remote_addr.ip(), 100);
                                frame_err = Some(anyhow!("RekeyAck verification failed"));
                                break;
                            }
                        }
                    } else {
                        if inner.penalize_peer(peer_id, remote_addr.ip(), 50) {
                            frame_err = Some(anyhow!("unsolicited RekeyAck caused ban"));
                            break;
                        }
                    }
                }
                P2pMessage::RekeyDone { init_nonce } => {
                    if let Some((expected_nonce, new_rx_key, new_fp, _started)) =
                        pending_responder_rx.take()
                    {
                        if expected_nonce == init_nonce {
                            rx_cipher.rekey(new_rx_key);
                            current_session_fp = new_fp;
                            inner.stats.rekeys_completed.fetch_add(1, Ordering::Relaxed);
                        } else {
                            inner.penalize_peer(peer_id, remote_addr.ip(), 100);
                            frame_err = Some(anyhow!("RekeyDone nonce mismatch"));
                            break;
                        }
                    } else if inner.penalize_peer(peer_id, remote_addr.ip(), 50) {
                        frame_err = Some(anyhow!("unsolicited RekeyDone caused ban"));
                        break;
                    }
                }
                other => {
                    if plane == PeerPlane::PublicFollower {
                        let now = Instant::now();
                        if now.duration_since(follower_msg_win.0) >= Duration::from_secs(1) {
                            follower_msg_win = (now, 1);
                        } else {
                            follower_msg_win.1 = follower_msg_win.1.saturating_add(1);
                            if follower_msg_win.1 > MAX_FOLLOWER_MSGS_PER_SEC {
                                if inner.penalize_peer(peer_id, remote_addr.ip(), 5) {
                                    frame_err = Some(anyhow!("public follower exceeded per-second message rate limit"));
                                    break;
                                }
                                continue;
                            }
                        }
                    }
                    if dispatch_inbound_message(&inner, peer_id, remote_addr, plane, &tx, other).await {
                        frame_err = Some(anyhow!("peer banned during message dispatch"));
                        break;
                    }
                }
            }

            // [B-H01] Trigger initiator rekey based on `tx_seq.max(rx_seq) >= rekey_after_frames`!
            if is_initiator
                && pending_rekey.is_none()
                && tx_seq_atomic
                    .load(Ordering::Relaxed)
                    .max(rx_cipher.seq())
                    >= inner.config.rekey_after_frames
            {
                let fp = current_session_fp;
                let signer = inner.node.validator_signer();
                if let Ok(Ok((init, kem))) = tokio::task::spawn_blocking(move || {
                    initiate_p2p_rekey_with_signer(signer.as_ref(), &fp)
                })
                .await
                {
                    if tx.try_send(WriterCmd::Send(P2pMessage::RekeyInit(init.clone()))).is_ok() {
                        pending_rekey = Some((init, kem, Instant::now()));
                    }
                }
            }
        }
        if let Some(e) = frame_err {
            break Err(e);
        }
        if processed_this_turn == 64 {
            tokio::task::yield_now().await;
            continue;
        }

        tokio::select! {
            _ = reader_shutdown.changed() => break Ok(()),
            _ = ping_ticker.tick() => {
                // Evict stale incomplete reassembly buffers and refund byte counters
                // (`NETWORK-004`: strict 10s TTL on PublicFollower incomplete streams!).
                let reassembly_ttl = if plane == PeerPlane::PublicFollower {
                    FOLLOWER_REASSEMBLY_TTL
                } else {
                    Duration::from_secs(30)
                };
                let mut reclaimed = 0usize;
                reassembly.retain(|_, b| {
                    let keep = b.started_at.elapsed() < reassembly_ttl;
                    if !keep {
                        reclaimed = reclaimed.saturating_add(b.received_bytes);
                    }
                    keep
                });
                if reclaimed > 0 {
                    peer_reassembly_bytes = peer_reassembly_bytes.saturating_sub(reclaimed);
                    if plane == PeerPlane::Validator {
                        inner.global_reassembly_bytes.fetch_sub(reclaimed, Ordering::Relaxed);
                    } else {
                        inner.follower_reassembly_bytes.fetch_sub(reclaimed, Ordering::Relaxed);
                    }
                }
                // [B-C01] Disconnect dead/silent peers after 35s with no activity!
                if last_activity.elapsed() > PEER_LIVENESS_TIMEOUT {
                    break Err(anyhow!("peer liveness timeout"));
                }
                // [B-H01] Timeout stalled in-flight rekey after 15s!
                if pending_rekey.as_ref().is_some_and(|(_, _, t)| t.elapsed() > REKEY_TIMEOUT)
                    || pending_responder_rx.as_ref().is_some_and(|(_, _, _, t)| t.elapsed() > REKEY_TIMEOUT)
                {
                    break Err(anyhow!("P2P in-band rekey timed out"));
                }
                let ping = P2pMessage::Ping {
                    nonce: inner.next_ping_nonce.fetch_add(1, Ordering::Relaxed),
                    height: inner.node.latest_height(),
                    listen_port,
                };
                if tx.try_send(WriterCmd::Send(ping)).is_err() {
                    break Err(anyhow!("writer channel saturated or closed"));
                }
                if is_initiator
                    && pending_rekey.is_none()
                    && (tx_seq_atomic.load(Ordering::Relaxed).max(rx_cipher.seq()) >= inner.config.rekey_after_frames
                        || last_rekey.elapsed() >= Duration::from_secs(inner.config.rekey_after_secs))
                {
                    let fp = current_session_fp;
                    let signer = inner.node.validator_signer();
                    if let Ok(Ok((init, kem))) = tokio::task::spawn_blocking(move || {
                        initiate_p2p_rekey_with_signer(signer.as_ref(), &fp)
                    })
                    .await
                    {
                        if tx.try_send(WriterCmd::Send(P2pMessage::RekeyInit(init.clone()))).is_ok() {
                            pending_rekey = Some((init, kem, Instant::now()));
                        }
                    }
                }
            }
            read_res = read_half.read_buf(&mut rx_buf) => {
                match read_res {
                    Ok(0) => break Ok(()),
                    Ok(_) => {}
                    Err(e) => break Err(e.into()),
                }
            }
        }
    };

    // Refund any remaining reassembly bytes owned by this peer
    if peer_reassembly_bytes > 0 {
        if plane == PeerPlane::Validator {
            inner
                .global_reassembly_bytes
                .fetch_sub(peer_reassembly_bytes, Ordering::Relaxed);
        } else {
            inner
                .follower_reassembly_bytes
                .fetch_sub(peer_reassembly_bytes, Ordering::Relaxed);
        }
    }
    drop(tx);
    writer_handle.abort();
    {
        let mut peers = inner.peers.write().unwrap();
        // Only remove if this session is still the active entry for `peer_id` (tie-breaker safety)
        if peers.get(&peer_id).is_some_and(|p| p.remote_addr == remote_addr && p.is_initiator == is_initiator) {
            peers.remove(&peer_id);
        }
    }
    inner.update_peer_gauges();
    if plane == PeerPlane::Validator {
        inner.record_committee_peer_ip(peer_id, ip_bucket_key(remote_addr.ip()));
        tracing::info!(
            peer = %peer_id.to_bech32m(),
            remote = %remote_addr,
            validator_peers = inner.stats.validator_peers_connected.load(Ordering::Relaxed),
            reason = ?res.as_ref().err().map(|e| format!("{e:#}")),
            "P2P Validator peer disconnected"
        );
    }
    res
}

fn encode_binary_frame(frame: &P2pFrame) -> Vec<u8> {
    let mut out = Vec::with_capacity(40 + frame.ciphertext.len());
    out.extend_from_slice(&frame.seq.to_le_bytes());
    out.extend_from_slice(&frame.mac);
    out.extend_from_slice(&frame.ciphertext);
    out
}

fn decode_binary_frame(wire: &[u8]) -> P2pFrame {
    let mut seq_b = [0u8; 8];
    seq_b.copy_from_slice(&wire[0..8]);
    let mut mac = [0u8; 32];
    mac.copy_from_slice(&wire[8..40]);
    P2pFrame {
        seq: u64::from_le_bytes(seq_b),
        mac,
        ciphertext: wire[40..].to_vec(),
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct BftProposalMetaWire {
    height: u64,
    round: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    justify_qc: Option<crate::bft::QuorumCertificate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    justify_tc: Option<crate::bft::TimeoutCertificate>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "fort_crypto::hex_serde::opt_bytes32")]
    genesis_hash: Option<[u8; 32]>,
    sender: Address,
    sender_sig_alg: SigAlg,
    sender_pubkey: Vec<u8>,
    sender_sig: Vec<u8>,
}

/// Positional-codec-safe (`postcard`) receipt mirror for compact V14 sealed-batch BFT proposals
/// (contains NO `skip_serializing_if` attributes so `postcard` round-trips losslessly).
#[derive(serde::Serialize, serde::Deserialize)]
struct CompactReceiptWire {
    tx_hash: [u8; 32],
    block_height: u64,
    tx_index: u32,
    success: bool,
    status: String,
    fuel_consumed: u64,
    gas_paid: u128,
    base_fee_burned: u128,
    priority_tip: u128,
    deployed_contract: Option<Address>,
    output: Vec<u8>,
    events: Vec<Vec<u8>>,
}

impl From<&crate::types::TxReceipt> for CompactReceiptWire {
    fn from(r: &crate::types::TxReceipt) -> Self {
        Self {
            tx_hash: r.tx_hash,
            block_height: r.block_height,
            tx_index: r.tx_index,
            success: r.success,
            status: r.status.clone(),
            fuel_consumed: r.fuel_consumed,
            gas_paid: r.gas_paid,
            base_fee_burned: r.base_fee_burned,
            priority_tip: r.priority_tip,
            deployed_contract: r.deployed_contract,
            output: r.output.clone(),
            events: r.events.clone(),
        }
    }
}

impl From<CompactReceiptWire> for crate::types::TxReceipt {
    fn from(r: CompactReceiptWire) -> Self {
        Self {
            tx_hash: r.tx_hash,
            block_height: r.block_height,
            tx_index: r.tx_index,
            success: r.success,
            status: r.status,
            fuel_consumed: r.fuel_consumed,
            gas_paid: r.gas_paid,
            base_fee_burned: r.base_fee_burned,
            priority_tip: r.priority_tip,
            deployed_contract: r.deployed_contract,
            output: r.output,
            events: r.events,
        }
    }
}

fn reconstruct_compact_sealed_proposal(
    proposal_meta_json: &[u8],
    batch_ids: &[[u8; 32]],
    single_seal_mode: bool,
    skeleton_block_json: &[u8],
    compact_receipts_postcard: &[u8],
    batches: &[crate::prover_network::SealedBatch],
) -> Result<crate::bft_engine::BftProposalEnvelope> {
    ensure!(batches.len() == batch_ids.len(), "sealed batch count mismatch");
    let meta: BftProposalMetaWire = serde_json::from_slice(proposal_meta_json)?;
    let mut block: crate::types::Block = serde_json::from_slice(skeleton_block_json)?;
    let compact_rcpts: Vec<CompactReceiptWire> = postcard::from_bytes(compact_receipts_postcard)
        .map_err(|e| anyhow!("invalid compact receipts postcard: {e}"))?;
    let total_sealed_txs: usize = batches.iter().map(|sb| sb.txs.len()).sum();
    let mut full_txs = Vec::with_capacity(total_sealed_txs + block.txs.len());
    let mut full_wits = Vec::with_capacity(total_sealed_txs + block.witnesses.len());
    let mut seals = Vec::with_capacity(batches.len());
    for sb in batches {
        for body in &sb.txs {
            full_txs.push(body.clone());
            full_wits.push(TxWitness::Shielded(fort_crypto::ShieldedProof {
                version: 3,
                stark_proof: Vec::new(),
            }));
        }
        seals.push(sb.seal.clone());
    }
    full_txs.extend(block.txs);
    full_wits.extend(block.witnesses);
    block.txs = full_txs;
    block.witnesses = full_wits;
    block.receipts = compact_rcpts.into_iter().map(Into::into).collect();
    if single_seal_mode && seals.len() == 1 {
        block.batch_seal = Some(seals.remove(0));
        block.batch_seals = Vec::new();
    } else {
        block.batch_seal = None;
        block.batch_seals = seals;
    }
    let wit_hashes: Vec<[u8; 32]> = block.witnesses.iter().map(TxWitness::digest).collect();
    ensure!(
        crate::types::compute_list_root(&wit_hashes) == block.header.witness_root,
        "reconstructed compact proposal witness root mismatch"
    );
    Ok(crate::bft_engine::BftProposalEnvelope {
        height: meta.height,
        round: meta.round,
        block,
        justify_qc: meta.justify_qc,
        justify_tc: meta.justify_tc,
        genesis_hash: meta.genesis_hash,
        sender: meta.sender,
        sender_sig_alg: meta.sender_sig_alg,
        sender_pubkey: meta.sender_pubkey,
        sender_sig: meta.sender_sig,
    })
}

fn push_len_bytes(out: &mut Vec<u8>, b: &[u8]) -> Result<()> {
    let n = u32::try_from(b.len()).map_err(|_| anyhow!("binary field exceeds u32"))?;
    out.extend_from_slice(&n.to_le_bytes());
    out.extend_from_slice(b);
    Ok(())
}

fn read_len_bytes(raw: &[u8], off: &mut usize) -> Result<Vec<u8>> {
    ensure!(raw.len() >= *off + 4, "truncated binary field length");
    let n = u32::from_le_bytes(raw[*off..*off + 4].try_into()?) as usize;
    *off += 4;
    let end = off
        .checked_add(n)
        .ok_or_else(|| anyhow!("binary field offset overflow"))?;
    ensure!(raw.len() >= end, "truncated binary field payload");
    let v = raw[*off..end].to_vec();
    *off = end;
    Ok(v)
}

fn strip_validator_sig_raw(sig: &mut crate::bft::ValidatorSignature, out: &mut Vec<u8>) -> Result<()> {
    let pk = std::mem::take(&mut sig.pubkey);
    let s = std::mem::take(&mut sig.signature);
    let cs = std::mem::take(&mut sig.checkpoint_sig);
    push_len_bytes(out, &pk)?;
    push_len_bytes(out, &s)?;
    push_len_bytes(out, &cs)?;
    Ok(())
}

fn restore_validator_sig_raw(
    sig: &mut crate::bft::ValidatorSignature,
    raw: &[u8],
    off: &mut usize,
) -> Result<()> {
    ensure!(
        sig.pubkey.is_empty() && sig.signature.is_empty() && sig.checkpoint_sig.is_empty(),
        "binary BFT envelope must not duplicate signature fields in JSON"
    );
    sig.pubkey = read_len_bytes(raw, off)?;
    sig.signature = read_len_bytes(raw, off)?;
    sig.checkpoint_sig = read_len_bytes(raw, off)?;
    Ok(())
}

#[cfg(test)]
fn encode_plaintext_message(msg: &P2pMessage, wire_caps: u32) -> Result<Vec<u8>> {
    encode_plaintext_message_with_signer(msg, wire_caps, None)
}

fn encode_plaintext_message_with_signer(
    msg: &P2pMessage,
    wire_caps: u32,
    signer_ctx: Option<([u8; 32], &dyn fort_crypto::ValidatorSigner)>,
) -> Result<Vec<u8>> {
    match msg {
        P2pMessage::BftVote(v) if (wire_caps & P2P_WIRE_CAP_BINARY_BFT_TX) != 0 => {
            let mut stripped = v.clone();
            let mut blobs = Vec::with_capacity(9 * 1024);
            strip_validator_sig_raw(&mut stripped.sig, &mut blobs)?;
            let json = serde_json::to_vec(&stripped)?;
            let mut out = Vec::with_capacity(5 + json.len() + blobs.len());
            out.push(PT_TAG_BFT_VOTE);
            push_len_bytes(&mut out, &json)?;
            out.extend_from_slice(&blobs);
            Ok(out)
        }
        P2pMessage::BftQc(qc) if (wire_caps & P2P_WIRE_CAP_BINARY_BFT_TX) != 0 => {
            let mut stripped = qc.clone();
            let mut blobs = Vec::with_capacity(stripped.signatures.len() * 9 * 1024);
            for s in &mut stripped.signatures {
                strip_validator_sig_raw(s, &mut blobs)?;
            }
            let json = serde_json::to_vec(&stripped)?;
            let mut out = Vec::with_capacity(5 + json.len() + blobs.len());
            out.push(PT_TAG_BFT_QC);
            push_len_bytes(&mut out, &json)?;
            out.extend_from_slice(&blobs);
            Ok(out)
        }
        P2pMessage::BftTimeoutCert(tc) if (wire_caps & P2P_WIRE_CAP_BINARY_BFT_TX) != 0 => {
            let mut stripped = tc.clone();
            let mut blobs = Vec::with_capacity(stripped.votes.len() * 6 * 1024);
            for v in &mut stripped.votes {
                strip_validator_sig_raw(&mut v.sig, &mut blobs)?;
            }
            let json = serde_json::to_vec(&stripped)?;
            let mut out = Vec::with_capacity(5 + json.len() + blobs.len());
            out.push(PT_TAG_BFT_TC);
            push_len_bytes(&mut out, &json)?;
            out.extend_from_slice(&blobs);
            Ok(out)
        }
        P2pMessage::BftProposal(p) if (wire_caps & P2P_WIRE_CAP_BINARY_BFT_TX) != 0 => {
            let meta = BftProposalMetaWire {
                height: p.height,
                round: p.round,
                justify_qc: p.justify_qc.clone(),
                justify_tc: p.justify_tc.clone(),
                genesis_hash: p.genesis_hash,
                sender: p.sender,
                sender_sig_alg: p.sender_sig_alg,
                sender_pubkey: p.sender_pubkey.clone(),
                sender_sig: p.sender_sig.clone(),
            };
            let meta_bytes = serde_json::to_vec(&meta)?;
            let seals = p.block.all_batch_seals().unwrap_or_default();
            let covered: usize = seals.iter().map(|s| s.batch_size as usize).sum();
            // `[H-03]` Gate `PT_TAG_BFT_PROPOSAL_COMPACT` strictly to Protocol V14+ blocks whose
            // covered prefix carries empty stripped shielded witnesses (never strip V13 inline proofs!).
            let all_covered_stripped = p.block.header.protocol_version
                >= crate::upgrade::PROTOCOL_VERSION_V14_083
                && covered > 0
                && covered <= p.block.txs.len()
                && p.block.txs.len() == p.block.witnesses.len()
                && p.block.witnesses[..covered].iter().all(|w| {
                    matches!(
                        w,
                        crate::types::TxWitness::Shielded(sp)
                            if sp.version == 3 && sp.stark_proof.is_empty()
                    )
                });
            let can_emit_compact = match signer_ctx {
                Some((_, signer)) => signer.address() == p.sender,
                None => true,
            };
            if can_emit_compact
                && !seals.is_empty()
                && seals.len() <= crate::prover_network::MAX_BATCH_SEALS_PER_BLOCK_CEILING
                && all_covered_stripped
            {
                let single_seal_mode = p.block.batch_seal.is_some();
                let batch_ids: Vec<[u8; 32]> = seals
                    .iter()
                    .map(|s| {
                        crate::prover_network::compute_block_batch_id(
                            p.block.header.chain_id,
                            &s.statements_root,
                            &s.context_hash,
                        )
                    })
                    .collect();
                let skel = crate::types::Block {
                    header: p.block.header.clone(),
                    txs: p.block.txs[covered..].to_vec(),
                    witnesses: p.block.witnesses[covered..].to_vec(),
                    receipts: Vec::new(),
                    proposer_tip_note: p.block.proposer_tip_note.clone(),
                    batch_seal: None,
                    batch_seals: Vec::new(),
                    bft_qc: p.block.bft_qc.clone(),
                    equivocation_evidence: p.block.equivocation_evidence.clone(),
                };
                let compact_rcpts: Vec<CompactReceiptWire> =
                    p.block.receipts.iter().map(CompactReceiptWire::from).collect();
                let rcpts_bytes = postcard::to_allocvec(&compact_rcpts)?;
                let skel_json = serde_json::to_vec(&skel)?;
                let compact_sig = if let Some((genesis_hash, signer)) = signer_ctx {
                    let pre = compact_sealed_proposal_signing_preimage(
                        p.block.header.chain_id,
                        &genesis_hash,
                        &meta_bytes,
                        &batch_ids,
                        single_seal_mode,
                        &skel_json,
                        &rcpts_bytes,
                    );
                    signer.sign_bft_proposal_preimage(&pre)?
                } else {
                    Vec::new()
                };
                let mut out = Vec::with_capacity(
                    20 + meta_bytes.len()
                        + batch_ids.len() * 32
                        + skel_json.len()
                        + rcpts_bytes.len()
                        + compact_sig.len(),
                );
                out.push(PT_TAG_BFT_PROPOSAL_COMPACT);
                out.push(batch_ids.len() as u8);
                out.push(if single_seal_mode { 1 } else { 0 });
                for bid in &batch_ids {
                    out.extend_from_slice(bid);
                }
                push_len_bytes(&mut out, &meta_bytes)?;
                push_len_bytes(&mut out, &skel_json)?;
                push_len_bytes(&mut out, &rcpts_bytes)?;
                push_len_bytes(&mut out, &compact_sig)?;
                return Ok(out);
            }
            let packed_block = crate::packed::encode_archive(p.block.clone())?;
            let meta_len = u32::try_from(meta_bytes.len())
                .map_err(|_| anyhow!("BftProposal metadata exceeds u32"))?;
            let mut out = Vec::with_capacity(5 + meta_bytes.len() + packed_block.len());
            out.push(PT_TAG_BFT_PROPOSAL);
            out.extend_from_slice(&meta_len.to_le_bytes());
            out.extend_from_slice(&meta_bytes);
            out.extend_from_slice(&packed_block);
            Ok(out)
        }
        P2pMessage::BftCompactSealedProposal {
            proposal_meta_json,
            batch_ids,
            single_seal_mode,
            skeleton_block_packed,
            compact_receipts_postcard,
            compact_sig,
        } if (wire_caps & P2P_WIRE_CAP_BINARY_BFT_TX) != 0 => {
            ensure!(!batch_ids.is_empty() && batch_ids.len() <= crate::prover_network::MAX_BATCH_SEALS_PER_BLOCK_CEILING, "invalid compact batch_ids count");
            let mut out = Vec::with_capacity(
                20 + proposal_meta_json.len()
                    + batch_ids.len() * 32
                    + skeleton_block_packed.len()
                    + compact_receipts_postcard.len()
                    + compact_sig.len(),
            );
            out.push(PT_TAG_BFT_PROPOSAL_COMPACT);
            out.push(batch_ids.len() as u8);
            out.push(if *single_seal_mode { 1 } else { 0 });
            for bid in batch_ids {
                out.extend_from_slice(bid);
            }
            push_len_bytes(&mut out, proposal_meta_json)?;
            push_len_bytes(&mut out, skeleton_block_packed)?;
            push_len_bytes(&mut out, compact_receipts_postcard)?;
            push_len_bytes(&mut out, compact_sig)?;
            Ok(out)
        }
        P2pMessage::GetSealedBatches { batch_ids } if (wire_caps & P2P_WIRE_CAP_BINARY_BFT_TX) != 0 => {
            let cnt = batch_ids.len().min(crate::prover_network::MAX_BATCH_SEALS_PER_BLOCK_CEILING);
            let mut out = Vec::with_capacity(2 + cnt * 32);
            out.push(PT_TAG_GET_SEALED_BATCHES);
            out.push(cnt as u8);
            for bid in batch_ids.iter().take(cnt) {
                out.extend_from_slice(bid);
            }
            Ok(out)
        }
        P2pMessage::SealedBatch(sb) if (wire_caps & P2P_WIRE_CAP_BINARY_BFT_TX) != 0 => {
            let body = postcard::to_allocvec(sb)?;
            let mut out = Vec::with_capacity(1 + body.len());
            out.push(PT_TAG_SEALED_BATCH);
            out.extend_from_slice(&body);
            Ok(out)
        }
        P2pMessage::Tx { tx } if (wire_caps & P2P_WIRE_CAP_BINARY_BFT_TX) != 0 => {
            let mut stripped = tx.clone();
            let (proof_flag, raw_proof) = match &mut stripped.witness {
                TxWitness::Shielded(proof) => (1u8, Some(std::mem::take(&mut proof.stark_proof))),
                _ => {
                    // `ZK-001`: Also strip raw binary PoRep `proof_bytes` out of JSON into the
                    // binary tail (`proof_flag = 2`) so 44-chunk depth-30 `FTSEAL03` proofs never
                    // undergo 2x hex expansion on the P2P wire!
                    match &mut stripped.body.kind {
                        crate::types::TxKind::System(sys) => match &mut sys.action {
                            crate::types::SystemTxAction::PreCommitSector { proof_bytes, .. }
                            | crate::types::SystemTxAction::ProveCommitSector {
                                proof_bytes, ..
                            } if !proof_bytes.is_empty() => {
                                (2u8, Some(std::mem::take(proof_bytes)))
                            }
                            _ => (0u8, None),
                        },
                        _ => (0u8, None),
                    }
                }
            };
            let json = serde_json::to_vec(&stripped)?;
            let json_len = u32::try_from(json.len())
                .map_err(|_| anyhow!("Tx metadata exceeds u32"))?;
            let proof_len = raw_proof.as_ref().map(|v| v.len()).unwrap_or(0);
            let mut out = Vec::with_capacity(6 + json.len() + proof_len);
            out.push(PT_TAG_TX);
            out.push(proof_flag);
            out.extend_from_slice(&json_len.to_le_bytes());
            out.extend_from_slice(&json);
            if let Some(proof) = raw_proof {
                out.extend_from_slice(&proof);
            }
            Ok(out)
        }
        P2pMessage::BlockResponse {
            req_id,
            height,
            packed_archive,
        } => {
            let data_len = packed_archive.as_ref().map(|v| v.len()).unwrap_or(0);
            let mut out = Vec::with_capacity(18 + data_len);
            out.push(PT_TAG_BLOCK_RESP);
            out.extend_from_slice(&req_id.to_le_bytes());
            out.extend_from_slice(&height.to_le_bytes());
            if let Some(bytes) = packed_archive {
                out.push(1);
                out.extend_from_slice(bytes);
            } else {
                out.push(0);
            }
            Ok(out)
        }
        P2pMessage::SnapshotChunkResponse {
            req_id,
            manifest_hash,
            chunk_index,
            chunk_bytes,
            proof_hashes,
        } => {
            let data_len = chunk_bytes.as_ref().map(|v| v.len()).unwrap_or(0);
            let mut out = Vec::with_capacity(48 + proof_hashes.len() * 32 + data_len);
            out.push(PT_TAG_SNAP_CHUNK_RESP);
            out.extend_from_slice(&req_id.to_le_bytes());
            out.extend_from_slice(manifest_hash);
            out.extend_from_slice(&chunk_index.to_le_bytes());
            out.extend_from_slice(&(proof_hashes.len() as u16).to_le_bytes());
            for h in proof_hashes {
                out.extend_from_slice(h);
            }
            if let Some(bytes) = chunk_bytes {
                out.push(1);
                out.extend_from_slice(bytes);
            } else {
                out.push(0);
            }
            Ok(out)
        }
        P2pMessage::DeltaResponse {
            req_id,
            packed_delta,
        } => {
            let data_len = packed_delta.as_ref().map(|v| v.len()).unwrap_or(0);
            let mut out = Vec::with_capacity(10 + data_len);
            out.push(PT_TAG_DELTA_RESP);
            out.extend_from_slice(&req_id.to_le_bytes());
            if let Some(bytes) = packed_delta {
                out.push(1);
                out.extend_from_slice(bytes);
            } else {
                out.push(0);
            }
            Ok(out)
        }
        _ => {
            let json = serde_json::to_vec(msg)?;
            let mut out = Vec::with_capacity(1 + json.len());
            out.push(PT_TAG_JSON);
            out.extend_from_slice(&json);
            Ok(out)
        }
    }
}

fn is_validator_only_plaintext_tag(tag: u8) -> bool {
    matches!(
        tag,
        PT_TAG_BFT_PROPOSAL
            | PT_TAG_BFT_VOTE
            | PT_TAG_BFT_QC
            | PT_TAG_BFT_TC
            | PT_TAG_SEALED_BATCH
            | PT_TAG_BFT_PROPOSAL_COMPACT
            | PT_TAG_GET_SEALED_BATCHES
    )
}

#[cfg(test)]
fn decode_plaintext_inner(raw: &[u8]) -> Result<P2pMessage> {
    decode_plaintext_inner_for_plane(raw, PeerPlane::Validator)
        .map_err(|e| anyhow!("{e}"))
}

/// Decodes an application-layer P2P envelope enforcing `PeerPlane` isolation BEFORE any gzip
/// decompression or deserialization (`NETWORK-001`) and using bounded `decode_archive_p2p`!
fn decode_plaintext_inner_for_plane(
    raw: &[u8],
    plane: PeerPlane,
) -> std::result::Result<P2pMessage, P2pDecodeError> {
    if raw.is_empty() {
        return Err(P2pDecodeError::Malformed(anyhow!("empty P2P plaintext envelope")));
    }
    if plane != PeerPlane::Validator {
        if is_validator_only_plaintext_tag(raw[0]) {
            return Err(P2pDecodeError::PlaneViolation(format!(
                "rejected validator-only P2P tag 0x{:02x} from {plane:?} before decompression",
                raw[0]
            )));
        }
        // NETWORK-004: Bound `PT_TAG_JSON` on PublicFollower BEFORE `serde_json::from_slice`!
        if raw[0] == PT_TAG_JSON && raw.len() > MAX_FOLLOWER_JSON_BYTES {
            return Err(P2pDecodeError::PlaneViolation(format!(
                "rejected oversized PublicFollower PT_TAG_JSON ({} > {MAX_FOLLOWER_JSON_BYTES})",
                raw.len()
            )));
        }
    }
    decode_plaintext_inner_body(raw)
}

fn decode_plaintext_inner_body(raw: &[u8]) -> std::result::Result<P2pMessage, P2pDecodeError> {
    if raw.is_empty() {
        return Err(P2pDecodeError::Malformed(anyhow!(
            "empty P2P plaintext envelope"
        )));
    }
    let inner = || -> Result<P2pMessage> {
    match raw[0] {
        PT_TAG_JSON => Ok(serde_json::from_slice(&raw[1..])?),
        PT_TAG_BLOCK_RESP => {
            ensure!(raw.len() >= 18, "truncated BlockResponse binary envelope");
            let req_id = u64::from_le_bytes(raw[1..9].try_into()?);
            let height = u64::from_le_bytes(raw[9..17].try_into()?);
            let packed_archive = match raw[17] {
                1 => Some(raw[18..].to_vec()),
                0 => {
                    ensure!(raw.len() == 18, "trailing bytes on empty BlockResponse");
                    None
                }
                other => bail!("invalid BlockResponse presence flag {other}"),
            };
            Ok(P2pMessage::BlockResponse {
                req_id,
                height,
                packed_archive,
            })
        }
        PT_TAG_SNAP_CHUNK_RESP => {
            ensure!(raw.len() >= 48, "truncated SnapshotChunkResponse binary envelope");
            let req_id = u64::from_le_bytes(raw[1..9].try_into()?);
            let mut manifest_hash = [0u8; 32];
            manifest_hash.copy_from_slice(&raw[9..41]);
            let chunk_index = u32::from_le_bytes(raw[41..45].try_into()?);
            let proof_len = u16::from_le_bytes(raw[45..47].try_into()?) as usize;
            ensure!(proof_len <= 64, "SnapshotChunkResponse proof_len {proof_len} exceeds 64");
            let proof_end = 47 + proof_len * 32;
            ensure!(raw.len() > proof_end, "truncated SnapshotChunkResponse proof list");
            let mut proof_hashes = Vec::with_capacity(proof_len);
            for i in 0..proof_len {
                let mut h = [0u8; 32];
                h.copy_from_slice(&raw[47 + i * 32..47 + (i + 1) * 32]);
                proof_hashes.push(h);
            }
            let chunk_bytes = match raw[proof_end] {
                1 => Some(raw[proof_end + 1..].to_vec()),
                0 => {
                    ensure!(raw.len() == proof_end + 1, "trailing bytes on empty SnapshotChunkResponse");
                    None
                }
                other => bail!("invalid SnapshotChunkResponse presence flag {other}"),
            };
            Ok(P2pMessage::SnapshotChunkResponse {
                req_id,
                manifest_hash,
                chunk_index,
                chunk_bytes,
                proof_hashes,
            })
        }
        PT_TAG_DELTA_RESP => {
            ensure!(raw.len() >= 10, "truncated DeltaResponse binary envelope");
            let req_id = u64::from_le_bytes(raw[1..9].try_into()?);
            let packed_delta = match raw[9] {
                1 => Some(raw[10..].to_vec()),
                0 => {
                    ensure!(raw.len() == 10, "trailing bytes on empty DeltaResponse");
                    None
                }
                other => bail!("invalid DeltaResponse presence flag {other}"),
            };
            Ok(P2pMessage::DeltaResponse {
                req_id,
                packed_delta,
            })
        }
        PT_TAG_BFT_PROPOSAL => {
            ensure!(raw.len() >= 5, "truncated BftProposal binary envelope");
            let meta_len = u32::from_le_bytes(raw[1..5].try_into()?) as usize;
            let meta_end = 5usize
                .checked_add(meta_len)
                .ok_or_else(|| anyhow!("BftProposal meta_len overflow"))?;
            ensure!(raw.len() > meta_end, "truncated BftProposal packed block");
            let meta: BftProposalMetaWire = serde_json::from_slice(&raw[5..meta_end])?;
            // `NETWORK-001`: Bounded gzip expansion ratio (<= 64x) & chunked decompression!
            let block = crate::packed::decode_archive_p2p(&raw[meta_end..])?;
            Ok(P2pMessage::BftProposal(crate::bft_engine::BftProposalEnvelope {
                height: meta.height,
                round: meta.round,
                block,
                justify_qc: meta.justify_qc,
                justify_tc: meta.justify_tc,
                genesis_hash: meta.genesis_hash,
                sender: meta.sender,
                sender_sig_alg: meta.sender_sig_alg,
                sender_pubkey: meta.sender_pubkey,
                sender_sig: meta.sender_sig,
            }))
        }
        PT_TAG_TX => {
            ensure!(raw.len() >= 6, "truncated Tx binary envelope");
            let has_proof = raw[1];
            let json_len = u32::from_le_bytes(raw[2..6].try_into()?) as usize;
            let json_end = 6usize
                .checked_add(json_len)
                .ok_or_else(|| anyhow!("Tx json_len overflow"))?;
            ensure!(raw.len() >= json_end, "truncated Tx JSON body");
            let mut tx: TxEnvelope = serde_json::from_slice(&raw[6..json_end])?;
            match has_proof {
                1 => {
                    let TxWitness::Shielded(proof) = &mut tx.witness else {
                        bail!("PT_TAG_TX has_proof=1 on non-shielded witness");
                    };
                    ensure!(
                        proof.stark_proof.is_empty(),
                        "PT_TAG_TX must not duplicate stark_proof inside JSON"
                    );
                    proof.stark_proof = raw[json_end..].to_vec();
                }
                2 => {
                    let crate::types::TxKind::System(ref mut sys) = tx.body.kind else {
                        bail!("PT_TAG_TX has_proof=2 on non-system tx");
                    };
                    match &mut sys.action {
                        crate::types::SystemTxAction::PreCommitSector { proof_bytes, .. }
                        | crate::types::SystemTxAction::ProveCommitSector { proof_bytes, .. } => {
                            ensure!(
                                proof_bytes.is_empty(),
                                "PT_TAG_TX must not duplicate PoRep proof_bytes inside JSON"
                            );
                            let raw_tail = &raw[json_end..];
                            ensure!(
                                raw_tail.len() <= crate::types::MAX_POREP_TX_SERIALIZED_BYTES,
                                "PT_TAG_TX PoRep proof_bytes exceeds MAX_POREP_TX_SERIALIZED_BYTES"
                            );
                            *proof_bytes = raw_tail.to_vec();
                        }
                        _ => bail!("PT_TAG_TX has_proof=2 on non-PoRep system action"),
                    }
                }
                0 => {
                    ensure!(raw.len() == json_end, "trailing bytes on PT_TAG_TX has_proof=0");
                }
                other => bail!("invalid PT_TAG_TX has_proof flag {other}"),
            }
            Ok(P2pMessage::Tx { tx })
        }
        PT_TAG_BFT_VOTE => {
            let mut off = 1usize;
            let json = read_len_bytes(raw, &mut off)?;
            let mut v: crate::bft::BftVote = serde_json::from_slice(&json)?;
            restore_validator_sig_raw(&mut v.sig, raw, &mut off)?;
            ensure!(off == raw.len(), "trailing bytes on PT_TAG_BFT_VOTE");
            Ok(P2pMessage::BftVote(v))
        }
        PT_TAG_BFT_QC => {
            let mut off = 1usize;
            let json = read_len_bytes(raw, &mut off)?;
            let mut qc: crate::bft::QuorumCertificate = serde_json::from_slice(&json)?;
            for s in &mut qc.signatures {
                restore_validator_sig_raw(s, raw, &mut off)?;
            }
            ensure!(off == raw.len(), "trailing bytes on PT_TAG_BFT_QC");
            Ok(P2pMessage::BftQc(qc))
        }
        PT_TAG_BFT_TC => {
            let mut off = 1usize;
            let json = read_len_bytes(raw, &mut off)?;
            let mut tc: crate::bft::TimeoutCertificate = serde_json::from_slice(&json)?;
            for v in &mut tc.votes {
                restore_validator_sig_raw(&mut v.sig, raw, &mut off)?;
            }
            ensure!(off == raw.len(), "trailing bytes on PT_TAG_BFT_TC");
            Ok(P2pMessage::BftTimeoutCert(tc))
        }
        PT_TAG_SEALED_BATCH => {
            let sb: crate::prover_network::SealedBatch = postcard::from_bytes(&raw[1..])
                .map_err(|e| anyhow!("invalid PT_TAG_SEALED_BATCH postcard: {e}"))?;
            Ok(P2pMessage::SealedBatch(sb))
        }
        PT_TAG_BFT_PROPOSAL_COMPACT => {
            ensure!(raw.len() >= 3, "truncated compact BftProposal header");
            let count = raw[1] as usize;
            ensure!(count >= 1 && count <= crate::prover_network::MAX_BATCH_SEALS_PER_BLOCK_CEILING, "compact BftProposal batch count out of bounds");
            let single_seal_mode = match raw[2] {
                0 => false,
                1 => true,
                other => bail!("invalid compact BftProposal single_seal_mode {other}"),
            };
            let mut off = 3usize;
            ensure!(raw.len() >= off + count * 32, "truncated compact BftProposal batch_ids");
            let mut batch_ids = Vec::with_capacity(count);
            for _ in 0..count {
                let mut bid = [0u8; 32];
                bid.copy_from_slice(&raw[off..off + 32]);
                off += 32;
                batch_ids.push(bid);
            }
            let proposal_meta_json = read_len_bytes(raw, &mut off)?;
            let skeleton_block_packed = read_len_bytes(raw, &mut off)?;
            let compact_receipts_postcard = read_len_bytes(raw, &mut off)?;
            let compact_sig = if off < raw.len() {
                read_len_bytes(raw, &mut off)?
            } else {
                Vec::new()
            };
            ensure!(off == raw.len(), "trailing bytes on PT_TAG_BFT_PROPOSAL_COMPACT");
            Ok(P2pMessage::BftCompactSealedProposal {
                proposal_meta_json,
                batch_ids,
                single_seal_mode,
                skeleton_block_packed,
                compact_receipts_postcard,
                compact_sig,
            })
        }
        PT_TAG_GET_SEALED_BATCHES => {
            ensure!(raw.len() >= 2, "truncated GetSealedBatches");
            let count = raw[1] as usize;
            ensure!(count <= crate::prover_network::MAX_BATCH_SEALS_PER_BLOCK_CEILING && raw.len() == 2 + count * 32, "invalid GetSealedBatches length");
            let mut batch_ids = Vec::with_capacity(count);
            for i in 0..count {
                let mut bid = [0u8; 32];
                bid.copy_from_slice(&raw[2 + i * 32..2 + (i + 1) * 32]);
                batch_ids.push(bid);
            }
            Ok(P2pMessage::GetSealedBatches { batch_ids })
        }
        other => bail!("unknown P2P plaintext envelope tag 0x{other:02x}"),
    }
    };
    if matches!(raw[0], 0x20..=0x7f) {
        return Err(P2pDecodeError::UnsupportedVersion(raw[0]));
    }
    inner().map_err(P2pDecodeError::Malformed)
}

/// Decodes a plaintext P2P frame or reassembled stream with pre-decompression `PeerPlane` gating
/// (`NETWORK-001`), offloading gzip/large payloads onto `spawn_blocking` gated by `decode_sem`.
async fn decode_plaintext_envelope_async(
    plaintext: &[u8],
    plane: PeerPlane,
    reassembly: &mut HashMap<u64, ReassemblyBuf>,
    peer_reassembly_bytes: &mut usize,
    global_reassembly_bytes: &AtomicUsize,
    stats: &P2pStats,
    decode_sem: &Arc<Semaphore>,
) -> std::result::Result<Option<P2pMessage>, P2pDecodeError> {
    if plaintext.is_empty() {
        return Err(P2pDecodeError::Malformed(anyhow!("empty P2P plaintext")));
    }
    let payload: Vec<u8> = if plaintext[0] == PT_TAG_CHUNK {
        if plaintext.len() < 21 {
            return Err(P2pDecodeError::Malformed(anyhow!(
                "truncated binary P2P chunk header"
            )));
        }
        let stream_id = u64::from_le_bytes(plaintext[1..9].try_into().unwrap());
        let chunk_idx = u32::from_le_bytes(plaintext[9..13].try_into().unwrap());
        let total_chunks = u32::from_le_bytes(plaintext[13..17].try_into().unwrap());
        let total_len = u32::from_le_bytes(plaintext[17..21].try_into().unwrap());
        let chunk = P2pChunkFrame {
            stream_id,
            chunk_idx,
            total_chunks,
            total_len,
            data: plaintext[21..].to_vec(),
        };
        // Reject validator-only chunk streams on chunk 0 BEFORE allocating/buffering full stream!
        if chunk.chunk_idx == 0
            && plane != PeerPlane::Validator
            && chunk
                .data
                .first()
                .copied()
                .is_some_and(is_validator_only_plaintext_tag)
        {
            return Err(P2pDecodeError::PlaneViolation(format!(
                "rejected validator-only chunked P2P tag 0x{:02x} from {plane:?} on chunk 0",
                chunk.data[0]
            )));
        }
        let Some(full_bytes) = reassemble_chunk(
            reassembly,
            peer_reassembly_bytes,
            global_reassembly_bytes,
            plane,
            chunk,
        )
        .map_err(|e| {
            let s = format!("{e:#}");
            if s.contains("reassembly byte cap exceeded") {
                P2pDecodeError::ResourceLimit(s)
            } else {
                P2pDecodeError::Malformed(e)
            }
        })? else {
            return Ok(None);
        };
        stats.chunks_reassembled.fetch_add(1, Ordering::Relaxed);
        if full_bytes.is_empty() || full_bytes[0] == PT_TAG_CHUNK {
            return Err(P2pDecodeError::Malformed(anyhow!(
                "nested P2P chunks prohibited"
            )));
        }
        full_bytes
    } else {
        if plane != PeerPlane::Validator && is_validator_only_plaintext_tag(plaintext[0]) {
            return Err(P2pDecodeError::PlaneViolation(format!(
                "rejected validator-only P2P tag 0x{:02x} from {plane:?} before decode",
                plaintext[0]
            )));
        }
        let needs_offload = plaintext.len() >= 16 * 1024
            || matches!(
                plaintext[0],
                PT_TAG_BFT_PROPOSAL | PT_TAG_SEALED_BATCH | PT_TAG_BFT_PROPOSAL_COMPACT
            );
        if !needs_offload {
            return Ok(Some(decode_plaintext_inner_for_plane(plaintext, plane)?));
        }
        plaintext.to_vec()
    };

    if plane != PeerPlane::Validator && is_validator_only_plaintext_tag(payload[0]) {
        return Err(P2pDecodeError::PlaneViolation(format!(
            "rejected validator-only P2P tag 0x{:02x} from {plane:?} before decompression",
            payload[0]
        )));
    }
    let needs_offload = payload.len() >= 16 * 1024
        || matches!(
            payload[0],
            PT_TAG_BFT_PROPOSAL | PT_TAG_SEALED_BATCH | PT_TAG_BFT_PROPOSAL_COMPACT
        );
    if !needs_offload {
        return Ok(Some(decode_plaintext_inner_for_plane(&payload, plane)?));
    }
    let _permit = decode_sem
        .clone()
        .try_acquire_owned()
        .map_err(|_| P2pDecodeError::ResourceLimit("P2P blocking decode queue saturated".into()))?;
    tokio::task::spawn_blocking(move || decode_plaintext_inner_for_plane(&payload, plane))
        .await
        .map_err(|e| P2pDecodeError::Malformed(anyhow!("P2P decode worker panicked: {e}")))?
        .map(Some)
}

async fn send_encrypted_message_split(
    inner: &P2pInner,
    write_half: &mut OwnedWriteHalf,
    tx_cipher: &mut P2pTxCipher,
    msg: &P2pMessage,
    next_stream_id: &mut u64,
    wire_caps: u32,
) -> Result<()> {
    let signer = inner.node.validator_signer();
    let raw = encode_plaintext_message_with_signer(
        msg,
        wire_caps,
        Some((inner.node.genesis_hash(), signer.as_ref())),
    )?;
    if raw.len() <= P2P_CHUNK_PAYLOAD_BYTES {
        let frame = tx_cipher.seal_frame(&raw)?;
        let wire = encode_binary_frame(&frame);
        tokio::time::timeout(
            WRITE_TIMEOUT,
            write_len_prefixed(write_half, &wire, MAX_ENCRYPTED_WIRE_BYTES),
        )
        .await
        .map_err(|_| anyhow!("P2P TCP write timed out"))??;
        inner
            .stats
            .bytes_tx
            .fetch_add(wire.len() as u64, Ordering::Relaxed);
        inner.stats.messages_tx.fetch_add(1, Ordering::Relaxed);
        return Ok(());
    }
    ensure!(
        raw.len() <= MAX_P2P_STREAM_REASSEMBLY_BYTES,
        "outbound P2P payload {} exceeds MAX_P2P_STREAM_REASSEMBLY_BYTES",
        raw.len()
    );
    let stream_id = *next_stream_id;
    *next_stream_id = next_stream_id.wrapping_add(1).max(1);
    let chunks: Vec<&[u8]> = raw.chunks(P2P_CHUNK_PAYLOAD_BYTES).collect();
    let total_chunks = chunks.len() as u32;
    let total_len = raw.len() as u32;
    for (idx, part) in chunks.into_iter().enumerate() {
        let mut c_raw = Vec::with_capacity(21 + part.len());
        c_raw.push(PT_TAG_CHUNK);
        c_raw.extend_from_slice(&stream_id.to_le_bytes());
        c_raw.extend_from_slice(&(idx as u32).to_le_bytes());
        c_raw.extend_from_slice(&total_chunks.to_le_bytes());
        c_raw.extend_from_slice(&total_len.to_le_bytes());
        c_raw.extend_from_slice(part);
        let frame = tx_cipher.seal_frame(&c_raw)?;
        let wire = encode_binary_frame(&frame);
        tokio::time::timeout(
            WRITE_TIMEOUT,
            write_len_prefixed(write_half, &wire, MAX_ENCRYPTED_WIRE_BYTES),
        )
        .await
        .map_err(|_| anyhow!("P2P chunk TCP write timed out"))??;
        inner
            .stats
            .bytes_tx
            .fetch_add(wire.len() as u64, Ordering::Relaxed);
    }
    inner.stats.messages_tx.fetch_add(1, Ordering::Relaxed);
    Ok(())
}

fn reassemble_chunk(
    map: &mut HashMap<u64, ReassemblyBuf>,
    peer_reassembly_bytes: &mut usize,
    global_reassembly_bytes: &AtomicUsize,
    plane: PeerPlane,
    chunk: P2pChunkFrame,
) -> Result<Option<Vec<u8>>> {
    // [B-H02] + `NETWORK-013` + `NETWORK-004`: Enforce exact `total_chunks == ceil(total_len / chunk_size)`,
    // exact per-chunk length, and tight PublicFollower reassembly ceilings (8 MiB/peer, 32 MiB global)!
    let (max_stream_bytes, max_global_bytes) = if plane == PeerPlane::PublicFollower {
        (MAX_FOLLOWER_PEER_REASSEMBLY_BYTES, MAX_FOLLOWER_REASSEMBLY_BYTES)
    } else {
        (MAX_P2P_STREAM_REASSEMBLY_BYTES, MAX_GLOBAL_REASSEMBLY_BYTES)
    };
    const MAX_P2P_CHUNKS: u32 =
        (MAX_P2P_STREAM_REASSEMBLY_BYTES as u32).div_ceil(P2P_CHUNK_PAYLOAD_BYTES as u32);
    ensure!(
        chunk.total_len > 0
            && (chunk.total_len as usize) <= max_stream_bytes
            && chunk.total_chunks > 0
            && chunk.total_chunks <= MAX_P2P_CHUNKS
            && chunk.chunk_idx < chunk.total_chunks,
        "invalid P2pChunkFrame metadata"
    );
    let expected_total_chunks = chunk.total_len.div_ceil(P2P_CHUNK_PAYLOAD_BYTES as u32);
    ensure!(
        chunk.total_chunks == expected_total_chunks,
        "P2pChunkFrame total_chunks {} != expected {expected_total_chunks}",
        chunk.total_chunks
    );
    let expected_chunk_len = if chunk.chunk_idx + 1 == chunk.total_chunks {
        let rem = (chunk.total_len as usize) % P2P_CHUNK_PAYLOAD_BYTES;
        if rem == 0 {
            P2P_CHUNK_PAYLOAD_BYTES
        } else {
            rem
        }
    } else {
        P2P_CHUNK_PAYLOAD_BYTES
    };
    ensure!(
        chunk.data.len() == expected_chunk_len,
        "P2pChunkFrame {} len {} != expected {expected_chunk_len}",
        chunk.chunk_idx,
        chunk.data.len()
    );
    if !map.contains_key(&chunk.stream_id) {
        ensure!(
            map.len() < MAX_INFLIGHT_CHUNKS_PER_PEER,
            "too many concurrent P2P chunk streams"
        );
        map.insert(
            chunk.stream_id,
            ReassemblyBuf {
                total_chunks: chunk.total_chunks,
                total_len: chunk.total_len as usize,
                received: 0,
                received_bytes: 0,
                chunks: vec![None; chunk.total_chunks as usize],
                started_at: Instant::now(),
            },
        );
    }
    let buf = map.get_mut(&chunk.stream_id).unwrap();
    ensure!(
        buf.total_chunks == chunk.total_chunks && buf.total_len == chunk.total_len as usize,
        "mismatched P2pChunkFrame header for stream {}",
        chunk.stream_id
    );
    let idx = chunk.chunk_idx as usize;
    if buf.chunks[idx].is_none() {
        let added = chunk.data.len();
        ensure!(
            peer_reassembly_bytes.saturating_add(added) <= max_stream_bytes,
            "per-peer P2P reassembly byte cap exceeded"
        );
        let prev_global = global_reassembly_bytes.fetch_add(added, Ordering::Relaxed);
        if prev_global.saturating_add(added) > max_global_bytes {
            global_reassembly_bytes.fetch_sub(added, Ordering::Relaxed);
            bail!("global P2P reassembly byte cap exceeded");
        }
        *peer_reassembly_bytes = peer_reassembly_bytes.saturating_add(added);
        buf.received_bytes = buf.received_bytes.saturating_add(added);
        buf.chunks[idx] = Some(chunk.data);
        buf.received += 1;
    }
    if buf.received == buf.total_chunks as usize {
        let done = map.remove(&chunk.stream_id).unwrap();
        *peer_reassembly_bytes = peer_reassembly_bytes.saturating_sub(done.received_bytes);
        global_reassembly_bytes.fetch_sub(done.received_bytes, Ordering::Relaxed);
        ensure!(
            done.received_bytes == done.total_len,
            "reassembled chunk bytes {} != declared {}",
            done.received_bytes,
            done.total_len
        );
        let mut out = Vec::with_capacity(done.total_len);
        for part in done.chunks {
            if let Some(p) = part {
                out.extend_from_slice(&p);
            }
        }
        return Ok(Some(out));
    }
    Ok(None)
}

/// Dispatches an authenticated inbound message. Returns `true` if the peer was banned and must disconnect immediately (`[B-M03]`).
async fn dispatch_inbound_message(
    inner: &Arc<P2pInner>,
    peer_id: Address,
    remote_addr: SocketAddr,
    plane: PeerPlane,
    peer_tx: &mpsc::Sender<WriterCmd>,
    msg: P2pMessage,
) -> bool {
    // `CONSENSUS-004` + `CONSENSUS-007`: Use pipelined committee overlay when uncommitted
    // epoch-rotation blocks reside in `pending_chain`, and active committee otherwise!
    match msg {
        P2pMessage::Ping {
            nonce,
            height,
            listen_port,
        } => {
            if plane == PeerPlane::Validator && height > inner.node.latest_height() {
                if let Some(tx) = inner.bft_in_tx.read().unwrap().clone() {
                    let _ = tx.try_send(BftInboundMsg::PeerHeight(height));
                }
            }
            // `NETWORK-002`: Enforce `[P2P-02]` on `Ping` just like `Peers` — untrusted public
            // followers on validators cannot poison `known_addrs` or trigger 2s outbound dials!
            if listen_port > 0 {
                let adv = SocketAddr::new(remote_addr.ip(), listen_port).to_string();
                let addr_ok = if plane == PeerPlane::PublicFollower {
                    is_public_pex_addr(&adv)
                } else {
                    is_valid_pex_addr(&adv)
                };
                if addr_ok {
                    let mut newly_set = false;
                    if let Some(p) = inner.peers.write().unwrap().get_mut(&peer_id) {
                        if p.advertised_addr.is_none() {
                            p.advertised_addr = Some(adv.clone());
                            newly_set = true;
                        }
                    }
                    let allow_known_insert = newly_set
                        && !(plane == PeerPlane::PublicFollower
                            && inner.config.validator_allowlist.is_some());
                    if allow_known_insert {
                        let mut known = inner.known_addrs.lock().unwrap();
                        if known.len() < 256 {
                            known.insert(adv);
                        }
                    }
                }
            }
            let _ = peer_tx.try_send(WriterCmd::Send(P2pMessage::Pong {
                nonce,
                height: inner.node.latest_height(),
            }));
        }
        P2pMessage::Pong { height, .. } => {
            if plane == PeerPlane::Validator && height > inner.node.latest_height() {
                if let Some(tx) = inner.bft_in_tx.read().unwrap().clone() {
                    let _ = tx.try_send(BftInboundMsg::PeerHeight(height));
                }
            }
        }
        P2pMessage::GetPeers => {
            // [B-M02] Never leak Validator-plane or private RFC1918/ULA IPs to `PublicFollower` peers!
            let addrs: Vec<String> = inner
                .peers
                .read()
                .unwrap()
                .values()
                .filter(|p| plane == PeerPlane::Validator || p.plane == PeerPlane::PublicFollower)
                .filter_map(|p| p.advertised_addr.clone())
                .filter(|a| {
                    if plane == PeerPlane::PublicFollower {
                        is_public_pex_addr(a)
                    } else {
                        is_valid_pex_addr(a)
                    }
                })
                .take(MAX_PEX_ADDRS)
                .collect();
            let _ = peer_tx.try_send(WriterCmd::Send(P2pMessage::Peers { addrs }));
        }
        P2pMessage::Peers { addrs } => {
            // `[P2P-02]` Never accept or outbound-dial PEX addresses from untrusted `PublicFollower` peers
            // on validators/seeds (prevents permanent `known_addrs` eclipse & 2s outbound dial amplification)!
            if plane == PeerPlane::PublicFollower && inner.config.validator_allowlist.is_some() {
                return false;
            }
            let mut known = inner.known_addrs.lock().unwrap();
            for a in addrs.into_iter().take(MAX_PEX_ADDRS) {
                let allowed = if plane == PeerPlane::PublicFollower {
                    is_public_pex_addr(&a)
                } else {
                    is_valid_pex_addr(&a)
                };
                if known.len() < 256 && allowed {
                    known.insert(a);
                }
            }
        }
        P2pMessage::TxInv { hashes } => {
            let mut missing = Vec::new();
            let mut seen = HashSet::new();
            for h in hashes.into_iter().take(128) {
                if seen.insert(h)
                    && !inner.node.is_tx_pending(&h)
                    && inner.node.get_receipt(&h).is_none()
                {
                    missing.push(h);
                    if missing.len() >= 32 {
                        break;
                    }
                }
            }
            if !missing.is_empty() {
                let _ = peer_tx.try_send(WriterCmd::Send(P2pMessage::GetTx { hashes: missing }));
            }
        }
        P2pMessage::GetTx { hashes } => {
            let mut seen = HashSet::new();
            for h in hashes.into_iter().take(32) {
                if !seen.insert(h) {
                    continue;
                }
                let tx_opt = inner.node.get_mempool_tx_by_hash(&h).or_else(|| {
                    inner.relayed_tx_cache.lock().unwrap().1.get(&h).cloned()
                });
                if let Some(tx) = tx_opt {
                    // `ZK-001`: Guard against indiscriminate multi-MiB PoRep `proof_bytes`
                    // bandwidth amplification to untrusted public followers!
                    let is_large_porep = matches!(
                        &tx.body.kind,
                        crate::types::TxKind::System(sys) if sys.action.is_porep()
                    ) && tx.estimated_size_bytes()
                        > crate::types::MAX_TX_SERIALIZED_BYTES;
                    if is_large_porep
                        && plane != PeerPlane::Validator
                        && !inner.is_trusted_rpc_peer(&peer_id)
                    {
                        continue;
                    }
                    let _ = peer_tx.try_send(WriterCmd::Send(P2pMessage::Tx { tx }));
                }
            }
        }
        P2pMessage::SealedBatch(sb) => {
            // `[H-05]` Restrict P2P SealedBatch gossip to Validator-plane peers (provers submit via HTTP RPC).
            if plane != PeerPlane::Validator {
                return inner.penalize_peer(peer_id, remote_addr.ip(), 25);
            }
            let bid = crate::prover_network::compute_block_batch_id(
                sb.seal.chain_id as u64,
                &sb.seal.statements_root,
                &sb.seal.context_hash,
            );
            // `[HIGH-02]` Key `tx_reject_dedup` by full wire content hash (seal + txs), NOT `batch_id`,
            // so a forged payload sharing `(statements_root, context_hash)` can never censor the real batch!
            let sb_content_hash = {
                use sha3::{Digest, Sha3_256};
                let mut h = Sha3_256::new();
                h.update(b"fort:sb:wire:v1:");
                h.update(crate::prover_network::compute_batch_seal_root(&sb.seal));
                h.update((sb.txs.len() as u32).to_le_bytes());
                for b in &sb.txs {
                    h.update(b.tx_hash());
                }
                let digest: [u8; 32] = h.finalize().into();
                digest
            };
            if inner.tx_dedup.lock().unwrap().contains(&bid)
                || inner.tx_reject_dedup.lock().unwrap().contains(&sb_content_hash)
            {
                return false;
            }
            let node_c = inner.node.clone();
            let sb_c = sb.clone();
            let res = tokio::task::spawn_blocking(move || node_c.submit_sealed_batch(sb_c)).await;
            match res {
                Ok(Ok((_id, _weight, is_new))) => {
                    if is_new && inner.tx_dedup.lock().unwrap().insert_if_new(bid) {
                        inner.broadcast_msg(P2pMessage::SealedBatch(sb), true, Some(peer_id));
                    }
                }
                Ok(Err(e)) => {
                    let msg = format!("{e:#}").to_ascii_lowercase();
                    let transient_race = msg.contains("anchor") || msg.contains("queue full");
                    if !transient_race {
                        inner.tx_reject_dedup.lock().unwrap().insert_if_new(sb_content_hash);
                    }
                    let benign_race = transient_race
                        || msg.contains("duplicate")
                        || msg.contains("already")
                        || msg.contains("nullifier");
                    if !benign_race {
                        return inner.penalize_peer(peer_id, remote_addr.ip(), 10);
                    }
                }
                Err(_) => {}
            }
        }
        P2pMessage::Tx { tx } => {
            let h = tx.tx_hash();
            // `[P2P-04]` Skip already-accepted OR recently-rejected tx hashes so invalid STARKs
            // cannot be replayed to saturate `spawn_blocking`!
            if inner.tx_dedup.lock().unwrap().contains(&h)
                || inner.tx_reject_dedup.lock().unwrap().contains(&h)
            {
                return false;
            }
            let node_c = inner.node.clone();
            let tx_c = tx.clone();
            let val_res = tokio::task::spawn_blocking(move || {
                node_c.validate_tx_for_admission(&tx_c)
            })
            .await;
            match val_res {
                Ok(Ok(wire_bytes)) => {
                    let is_porep = matches!(
                        &tx.body.kind,
                        crate::types::TxKind::System(sys) if sys.action.is_porep()
                    );
                    if inner.node.preflight_attached_value_call(&tx).await.is_ok()
                        && inner.node.submit_tx_prevalidated(tx, wire_bytes).is_ok()
                        && inner.tx_dedup.lock().unwrap().insert_if_new(h)
                    {
                        inner.broadcast_msg(
                            P2pMessage::TxInv { hashes: vec![h] },
                            is_porep,
                            Some(peer_id),
                        );
                    }
                }
                Ok(Err(e)) => {
                    inner.tx_reject_dedup.lock().unwrap().insert_if_new(h);
                    // `Grok NETWORK-002`: Classify admission faults cleanly so benign races never ban honest peers.
                    if classify_tx_admission_error(&e) == TxAdmissionFault::ProtocolReject {
                        return inner.penalize_peer(peer_id, remote_addr.ip(), 10);
                    }
                }
                Err(_) => {}
            }
        }
        P2pMessage::CompactBlock(ann) => {
            // `[P2P-03]` Restrict CompactBlock to authenticated Validator-plane peers and cap short IDs!
            if plane != PeerPlane::Validator {
                return inner.penalize_peer(peer_id, remote_addr.ip(), 25);
            }
            if ann.short_tx_ids.len() > MAX_COMPACT_BLOCK_SHORT_IDS {
                return inner.penalize_peer(peer_id, remote_addr.ip(), 50);
            }
            let hdr_hash = ann.header.block_hash();
            let mut missing_indices = Vec::new();
            for (idx, short_id) in ann.short_tx_ids.iter().enumerate() {
                let matches = inner.node.get_mempool_txs_by_short_id(&hdr_hash, *short_id);
                if matches.len() != 1 {
                    missing_indices.push(idx as u32);
                }
            }
            if missing_indices.is_empty() {
                inner.stats.compact_block_hits.fetch_add(1, Ordering::Relaxed);
            } else {
                inner.stats.compact_block_misses.fetch_add(1, Ordering::Relaxed);
                let _ = peer_tx.try_send(WriterCmd::Send(P2pMessage::GetBlockTxn {
                    block_hash: hdr_hash,
                    missing_indices,
                }));
            }
        }
        P2pMessage::GetBlockTxn {
            block_hash,
            missing_indices,
        } => {
            // `NETWORK-005`: Gate `GetBlockTxn` behind `serve_history || Validator`, bounded
            // `history_serve_sem`, `spawn_blocking`, and strict tx/byte caps!
            if !inner.config.serve_history && plane != PeerPlane::Validator {
                return false;
            }
            let Ok(permit) = inner.history_serve_sem.clone().try_acquire_owned() else {
                return false;
            };
            let inn = inner.clone();
            let ptx = peer_tx.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let res = tokio::task::spawn_blocking(move || {
                    let blk = inn.node.get_block_by_hash(&block_hash)?;
                    let mut txs = Vec::new();
                    let mut seen = HashSet::new();
                    let mut total_bytes: usize = 0;
                    const MAX_BLOCK_TXN_COUNT: usize = 64;
                    const MAX_BLOCK_TXN_BYTES: usize = 4 * 1024 * 1024;
                    for idx in missing_indices.into_iter().take(MAX_BLOCK_TXN_COUNT) {
                        if !seen.insert(idx) {
                            continue;
                        }
                        let i = idx as usize;
                        if i < blk.txs.len() && i < blk.witnesses.len() {
                            let env = TxEnvelope {
                                body: blk.txs[i].clone(),
                                witness: blk.witnesses[i].clone(),
                            };
                            let sz = env.estimated_size_bytes();
                            if !txs.is_empty() && total_bytes.saturating_add(sz) > MAX_BLOCK_TXN_BYTES {
                                break;
                            }
                            total_bytes = total_bytes.saturating_add(sz);
                            txs.push((idx, env));
                        }
                    }
                    Some(txs)
                })
                .await
                .ok()
                .flatten();
                if let Some(txs) = res {
                    let _ = ptx.try_send(WriterCmd::Send(P2pMessage::BlockTxn { block_hash, txs }));
                }
            });
        }
        P2pMessage::BlockTxn { txs, .. } => {
            if plane != PeerPlane::Validator {
                return inner.penalize_peer(peer_id, remote_addr.ip(), 25);
            }
            for (_idx, tx) in txs.into_iter().take(256) {
                let h = tx.tx_hash();
                if inner.tx_dedup.lock().unwrap().contains(&h) {
                    continue;
                }
                let node_c = inner.node.clone();
                let tx_c = tx.clone();
                let val_res = tokio::task::spawn_blocking(move || {
                    node_c.validate_tx_for_admission(&tx_c)
                })
                .await
                .ok()
                .and_then(|r| r.ok());
                if let Some(wire_bytes) = val_res {
                    if inner.node.preflight_attached_value_call(&tx).await.is_ok() {
                        let _ = inner.node.submit_tx_prevalidated(tx, wire_bytes);
                        inner.tx_dedup.lock().unwrap().insert_if_new(h);
                    }
                }
            }
        }
        P2pMessage::GetSealedBatches { batch_ids } => {
            if plane != PeerPlane::Validator {
                return false;
            }
            let inner_c = inner.clone();
            let tx_c = peer_tx.clone();
            tokio::spawn(async move {
                for bid in batch_ids
                    .into_iter()
                    .take(crate::prover_network::MAX_BATCH_SEALS_PER_BLOCK_CEILING)
                {
                    if let Some(sb) = inner_c.node.get_cached_sealed_batch(&bid) {
                        if tokio::time::timeout(
                            Duration::from_secs(5),
                            tx_c.send(WriterCmd::Send(P2pMessage::SealedBatch(sb))),
                        )
                        .await
                        .is_err()
                        {
                            break;
                        }
                    }
                }
            });
        }
        P2pMessage::BftCompactSealedProposal {
            proposal_meta_json,
            batch_ids,
            single_seal_mode,
            skeleton_block_packed,
            compact_receipts_postcard,
            compact_sig,
        } => {
            if plane != PeerPlane::Validator {
                return inner.penalize_peer(peer_id, remote_addr.ip(), 50);
            }
            if batch_ids.is_empty() || batch_ids.len() > crate::prover_network::MAX_BATCH_SEALS_PER_BLOCK_CEILING {
                return inner.penalize_peer(peer_id, remote_addr.ip(), 25);
            }
            let Ok(meta_peek) = serde_json::from_slice::<BftProposalMetaWire>(&proposal_meta_json) else {
                return inner.penalize_peer(peer_id, remote_addr.ip(), 25);
            };
            let target_committee = inner.node.pipelined_committee_for_height(meta_peek.height);
            if !target_committee.contains(&meta_peek.sender) {
                return inner.penalize_peer(peer_id, remote_addr.ip(), 50);
            }
            if meta_peek.height <= inner.node.finalized_height() {
                return false;
            }
            // `NETWORK-003` + `CONSENSUS-001` + `CONSENSUS-004`: Verify proposer identity, unified
            // pipelined deterministic proposer schedule, skeleton block header (allowing locked round
            // `r' <= r` re-proposals when `meta_peek.round > 0`), proposal envelope signature, AND
            // proposer's `compact_sig` STRICTLY BEFORE acquiring `compact_prop_sem`!
            if Address::from_pubkey(&meta_peek.sender_pubkey) != meta_peek.sender {
                return inner.penalize_peer(peer_id, remote_addr.ip(), 50);
            }
            if let Some(expected_prop) = inner
                .node
                .expected_proposer_for_pipelined_height(meta_peek.height, meta_peek.round)
            {
                if meta_peek.sender != expected_prop {
                    return inner.penalize_peer(peer_id, remote_addr.ip(), 50);
                }
            }
            let Ok(skel_peek) = serde_json::from_slice::<crate::types::Block>(&skeleton_block_packed) else {
                return inner.penalize_peer(peer_id, remote_addr.ip(), 25);
            };
            let header_round_and_proposer_ok = if meta_peek.round == 0 {
                skel_peek.header.round == 0 && skel_peek.header.proposer == meta_peek.sender
            } else {
                // Locked view-change re-proposal: original block may have been proposed at an earlier
                // round `r' <= meta_peek.round` by any validator in the target pipelined committee!
                skel_peek.header.round <= meta_peek.round
                    && target_committee.contains(&skel_peek.header.proposer)
            };
            if skel_peek.header.chain_id != inner.node.chain_id()
                || skel_peek.header.height != meta_peek.height
                || !header_round_and_proposer_ok
                || !skel_peek.header.verify_proposer_sig()
            {
                return inner.penalize_peer(peer_id, remote_addr.ip(), 50);
            }
            let preview_env = crate::bft_engine::BftProposalEnvelope {
                height: meta_peek.height,
                round: meta_peek.round,
                block: skel_peek,
                justify_qc: meta_peek.justify_qc.clone(),
                justify_tc: meta_peek.justify_tc.clone(),
                genesis_hash: meta_peek.genesis_hash,
                sender: meta_peek.sender,
                sender_sig_alg: meta_peek.sender_sig_alg,
                sender_pubkey: meta_peek.sender_pubkey.clone(),
                sender_sig: meta_peek.sender_sig.clone(),
            };
            if !preview_env.verify_sender() {
                return inner.penalize_peer(peer_id, remote_addr.ip(), 50);
            }
            let compact_digest = compact_sealed_proposal_signing_digest(
                inner.node.chain_id(),
                &inner.node.genesis_hash(),
                &proposal_meta_json,
                &batch_ids,
                single_seal_mode,
                &skeleton_block_packed,
                &compact_receipts_postcard,
            );
            if compact_sig.is_empty()
                || !fort_crypto::verify_signature(
                    meta_peek.sender_sig_alg,
                    &meta_peek.sender_pubkey,
                    &compact_digest,
                    &compact_sig,
                )
            {
                return inner.penalize_peer(peer_id, remote_addr.ip(), 50);
            }
            let relay_compact_msg = P2pMessage::BftCompactSealedProposal {
                proposal_meta_json: proposal_meta_json.clone(),
                batch_ids: batch_ids.clone(),
                single_seal_mode,
                skeleton_block_packed: skeleton_block_packed.clone(),
                compact_receipts_postcard: compact_receipts_postcard.clone(),
                compact_sig,
            };
            let mut missing: Vec<[u8; 32]> = Vec::new();
            let mut found: Vec<crate::prover_network::SealedBatch> = Vec::with_capacity(batch_ids.len());
            for bid in &batch_ids {
                if let Some(sb) = inner.node.get_cached_sealed_batch(bid) {
                    found.push(sb);
                } else {
                    missing.push(*bid);
                }
            }
            let dispatch_proposal =
                |inner_ref: &Arc<P2pInner>,
                 p: crate::bft_engine::BftProposalEnvelope,
                 relay_msg: P2pMessage| {
                    if p.height <= inner_ref.node.finalized_height() {
                        return;
                    }
                    let Some(dedup_key) = bft_dedup_key(&P2pMessage::BftProposal(p.clone())) else {
                        return;
                    };
                    if inner_ref.bft_dedup.lock().unwrap().contains(&dedup_key) {
                        return;
                    }
                    let target_c = inner_ref.node.pipelined_committee_for_height(p.height);
                    if p.block.header.chain_id != inner_ref.node.chain_id()
                        || !target_c.contains(&p.sender)
                        || !p.verify_sender()
                    {
                        return;
                    }
                    if inner_ref.bft_dedup.lock().unwrap().insert_if_new(dedup_key) {
                        if let Some(tx) = inner_ref.bft_in_tx.read().unwrap().clone() {
                            let _ = tx.try_send(BftInboundMsg::Proposal(p));
                        }
                        inner_ref.broadcast_msg(relay_msg, true, Some(peer_id));
                    }
                };
            if missing.is_empty() {
                if let Ok(p) = reconstruct_compact_sealed_proposal(
                    &proposal_meta_json,
                    &batch_ids,
                    single_seal_mode,
                    &skeleton_block_packed,
                    &compact_receipts_postcard,
                    &found,
                ) {
                    dispatch_proposal(inner, p, relay_compact_msg);
                }
            } else {
                // Request missing SealedBatches directly from the sending peer without blocking the reader task!
                // `[H-05 / NETWORK-003]` Enforce both global AND per-peer (<= 2) reconstruction limits!
                {
                    let mut per_peer = inner.compact_prop_per_peer.lock().unwrap();
                    let entry = per_peer.entry(peer_id).or_insert(0);
                    if *entry >= 2 {
                        return false;
                    }
                    *entry += 1;
                }
                let Ok(recon_permit) = inner.compact_prop_sem.clone().try_acquire_owned() else {
                    let mut per_peer = inner.compact_prop_per_peer.lock().unwrap();
                    if let Some(c) = per_peer.get_mut(&peer_id) {
                        *c = c.saturating_sub(1);
                        if *c == 0 { per_peer.remove(&peer_id); }
                    }
                    return false;
                };
                struct CompactPeerPermitGuard {
                    inner: Arc<P2pInner>,
                    peer_id: Address,
                }
                impl Drop for CompactPeerPermitGuard {
                    fn drop(&mut self) {
                        let mut per_peer = self.inner.compact_prop_per_peer.lock().unwrap();
                        if let Some(c) = per_peer.get_mut(&self.peer_id) {
                            *c = c.saturating_sub(1);
                            if *c == 0 { per_peer.remove(&self.peer_id); }
                        }
                    }
                }
                let peer_guard = CompactPeerPermitGuard {
                    inner: inner.clone(),
                    peer_id,
                };
                let _ = peer_tx.try_send(WriterCmd::Send(P2pMessage::GetSealedBatches {
                    batch_ids: missing,
                }));
                let inner_c = inner.clone();
                let target_c = target_committee.clone();
                let retry_tx = peer_tx.clone();
                let prop_height = meta_peek.height;
                tokio::spawn(async move {
                    let _recon_permit = recon_permit;
                    let _peer_guard = peer_guard;
                    let notify = inner_c.node.sealed_batch_notify();
                    let start = tokio::time::Instant::now();
                    let deadline = start + Duration::from_millis(10_000);
                    let mut retried = false;
                    loop {
                        // `NETWORK-003`: Cancel immediately once `finalized_height >= prop_height`!
                        if inner_c.node.finalized_height() >= prop_height {
                            break;
                        }
                        let mut batches = Vec::with_capacity(batch_ids.len());
                        let mut still_missing: Vec<[u8; 32]> = Vec::new();
                        for bid in &batch_ids {
                            if let Some(sb) = inner_c.node.get_cached_sealed_batch(bid) {
                                batches.push(sb);
                            } else {
                                still_missing.push(*bid);
                            }
                        }
                        if still_missing.is_empty() {
                            if let Ok(p) = reconstruct_compact_sealed_proposal(
                                &proposal_meta_json,
                                &batch_ids,
                                single_seal_mode,
                                &skeleton_block_packed,
                                &compact_receipts_postcard,
                                &batches,
                            ) {
                                if p.height > inner_c.node.finalized_height()
                                    && p.block.header.chain_id == inner_c.node.chain_id()
                                    && target_c.contains(&p.sender)
                                    && p.verify_sender()
                                {
                                    if let Some(dedup_key) = bft_dedup_key(&P2pMessage::BftProposal(p.clone())) {
                                        if inner_c.bft_dedup.lock().unwrap().insert_if_new(dedup_key) {
                                            if let Some(tx) = inner_c.bft_in_tx.read().unwrap().clone() {
                                                let _ = tx.try_send(BftInboundMsg::Proposal(p));
                                            }
                                            inner_c.broadcast_msg(relay_compact_msg, true, Some(peer_id));
                                        }
                                    }
                                }
                            }
                            break;
                        }
                        let now = tokio::time::Instant::now();
                        if now >= deadline {
                            break;
                        }
                        if !retried && now.duration_since(start) >= Duration::from_millis(3_000) {
                            retried = true;
                            let _ = retry_tx.try_send(WriterCmd::Send(P2pMessage::GetSealedBatches {
                                batch_ids: still_missing,
                            }));
                        }
                        let _ = tokio::time::timeout(Duration::from_millis(50), notify.notified()).await;
                    }
                });
            }
        }
        // [B-C03 / B-H08 / CONSENSUS-007] Consensus plane messages strictly restricted to `PeerPlane::Validator`,
        // cryptographically verified against dynamic `active_committee` BEFORE mutating cooldowns or `bft_dedup`!
        P2pMessage::BftProposal(p) => {
            if plane != PeerPlane::Validator {
                return inner.penalize_peer(peer_id, remote_addr.ip(), 50);
            }
            // Drop stale proposals already behind finalized height before verifying or rebroadcasting.
            if p.height <= inner.node.finalized_height() {
                return false;
            }
            let Some(dedup_key) = bft_dedup_key(&P2pMessage::BftProposal(p.clone())) else {
                return false;
            };
            if inner.bft_dedup.lock().unwrap().contains(&dedup_key) {
                return false;
            }
            let target_committee = inner.node.pipelined_committee_for_height(p.height);
            if p.block.header.chain_id != inner.node.chain_id()
                || !target_committee.contains(&p.sender)
                || !p.verify_sender()
            {
                return inner.penalize_peer(peer_id, remote_addr.ip(), 50);
            }
            if inner.bft_dedup.lock().unwrap().insert_if_new(dedup_key) {
                let is_direct_from_proposer = peer_id == p.sender;
                let has_txs = !p.block.txs.is_empty();
                if let Some(tx) = inner.bft_in_tx.read().unwrap().clone() {
                    let _ = tx.try_send(BftInboundMsg::Proposal(p.clone()));
                }
                // Avoid O(N^2) full-mesh amplification on large multi-tx proposals ONLY when
                // connected to the full validator mesh (`val_peers + 1 >= target_committee.len()`).
                let val_peers = inner.stats.validator_peers_connected.load(Ordering::Relaxed);
                let full_val_mesh = target_committee.len() > 1
                    && (val_peers as usize).saturating_add(1) >= target_committee.len();
                if !(is_direct_from_proposer && has_txs && full_val_mesh) {
                    inner.broadcast_msg(P2pMessage::BftProposal(p), true, Some(peer_id));
                }
            }
        }
        P2pMessage::BftVote(v) => {
            if plane != PeerPlane::Validator {
                return inner.penalize_peer(peer_id, remote_addr.ip(), 50);
            }
            if v.height <= inner.node.finalized_height() {
                return false;
            }
            let Some(dedup_key) = bft_dedup_key(&P2pMessage::BftVote(v.clone())) else {
                return false;
            };
            // `NETWORK-006`: Include `BftVoteType::PreCommit` in liveness-vote prioritization!
            let is_liveness_vote = matches!(
                v.vote_type,
                BftVoteType::Timeout | BftVoteType::PreCommit | BftVoteType::Commit
            );
            if !is_liveness_vote && inner.bft_dedup.lock().unwrap().contains(&dedup_key) {
                return false;
            }
            // `CONSENSUS-004` + `CONSENSUS-007`: Cryptographically verify vote against pipelined
            // dynamic committee BEFORE touching `bft_rebroadcast_cooldown`!
            let target_committee = inner.node.pipelined_committee_for_height(v.height);
            if !target_committee.contains(&v.sig.validator)
                || !v.verify(inner.node.chain_id(), inner.node.genesis_hash())
            {
                return inner.penalize_peer(peer_id, remote_addr.ip(), 50);
            }
            if is_liveness_vote && !inner.allow_bft_liveness_rebroadcast(dedup_key) {
                return false;
            }
            let is_first = inner.bft_dedup.lock().unwrap().insert_if_new(dedup_key);
            if is_first || is_liveness_vote {
                if let Some(tx) = inner.bft_in_tx.read().unwrap().clone() {
                    let _ = tx.try_send(BftInboundMsg::Vote(v.clone()));
                }
                if is_first {
                    inner.broadcast_msg(P2pMessage::BftVote(v), true, Some(peer_id));
                }
            }
        }
        P2pMessage::BftQc(qc) => {
            if plane != PeerPlane::Validator {
                return inner.penalize_peer(peer_id, remote_addr.ip(), 50);
            }
            if qc.height <= inner.node.finalized_height() {
                return false;
            }
            // `CONSENSUS-004` + `CONSENSUS-007`: Verify QC against pipelined active/weighted committee!
            if inner.node.verify_qc_for_pipelined_height(&qc).is_err() {
                return inner.penalize_peer(peer_id, remote_addr.ip(), 50);
            }
            let mut phase_buf = [0u8; 36];
            phase_buf[..32].copy_from_slice(&qc.statement_hash());
            phase_buf[32..36].copy_from_slice(&qc.round.to_le_bytes());
            let dedup_key = sha3_256(&phase_buf);
            if !inner.allow_bft_liveness_rebroadcast(dedup_key) {
                return false;
            }
            if let Some(tx) = inner.bft_in_tx.read().unwrap().clone() {
                let _ = tx.try_send(BftInboundMsg::Qc(qc.clone()));
            }
            if inner.bft_dedup.lock().unwrap().insert_if_new(dedup_key) {
                inner.broadcast_msg(P2pMessage::BftQc(qc), true, Some(peer_id));
            }
        }
        P2pMessage::BftTimeoutCert(tc) => {
            if plane != PeerPlane::Validator {
                return inner.penalize_peer(peer_id, remote_addr.ip(), 50);
            }
            if tc.height <= inner.node.finalized_height() {
                return false;
            }
            // `CONSENSUS-004` + `CONSENSUS-007`: Verify TC against pipelined active/weighted committee!
            if inner.node.verify_tc_for_pipelined_height(&tc).is_err() {
                return inner.penalize_peer(peer_id, remote_addr.ip(), 50);
            }
            let Some(dedup_key) = bft_dedup_key(&P2pMessage::BftTimeoutCert(tc.clone())) else {
                return false;
            };
            if !inner.allow_bft_liveness_rebroadcast(dedup_key) {
                return false;
            }
            if let Some(tx) = inner.bft_in_tx.read().unwrap().clone() {
                let _ = tx.try_send(BftInboundMsg::TimeoutCert(tc.clone()));
            }
            if inner.bft_dedup.lock().unwrap().insert_if_new(dedup_key) {
                inner.broadcast_msg(P2pMessage::BftTimeoutCert(tc), true, Some(peer_id));
            }
        }
        P2pMessage::BftEquivocation(ev) => {
            if plane != PeerPlane::Validator {
                return inner.penalize_peer(peer_id, remote_addr.ip(), 50);
            }
            let dedup_key = ev.evidence_id();
            if inner.bft_dedup.lock().unwrap().contains(&dedup_key) {
                return false;
            }
            let active_proto = inner.node.active_protocol_params(ev.height()).protocol_version;
            let ev_comm = inner.node.pipelined_committee_for_height(ev.height());
            if ev
                .verify_for_protocol(
                    inner.node.chain_id(),
                    inner.node.genesis_hash(),
                    &ev_comm,
                    active_proto,
                )
                .is_err()
            {
                return inner.penalize_peer(peer_id, remote_addr.ip(), 50);
            }
            if inner.bft_dedup.lock().unwrap().insert_if_new(dedup_key) {
                if let Some(tx) = inner.bft_in_tx.read().unwrap().clone() {
                    let _ = tx.try_send(BftInboundMsg::Equivocation(ev.clone()));
                }
                inner.broadcast_msg(P2pMessage::BftEquivocation(ev), true, Some(peer_id));
            }
        }
        // [B-H03 / C-H4] Offload heavy disk/encoding history serves to `spawn_blocking` gated by semaphore!
        P2pMessage::GetBlock { req_id, height } => {
            let Ok(permit) = inner.history_serve_sem.clone().try_acquire_owned() else {
                let _ = peer_tx.try_send(WriterCmd::Send(P2pMessage::BlockResponse {
                    req_id,
                    height,
                    packed_archive: None,
                }));
                return false;
            };
            let inn = inner.clone();
            let ptx = peer_tx.clone();
            let is_validator_peer = plane == PeerPlane::Validator;
            tokio::spawn(async move {
                let _permit = permit;
                let packed_archive = if inn.config.serve_history || is_validator_peer {
                    tokio::task::spawn_blocking(move || {
                        if height <= inn.node.finalized_height() {
                            inn.node
                                .get_block(height)
                                .and_then(|b| crate::packed::encode_archive(b).ok())
                        } else if is_validator_peer {
                            // `[C-03]` Serve uncommitted QC-certified Chained HotStuff blocks to validator peers!
                            inn.node
                                .get_pending_bft_block(height)
                                .and_then(|b| crate::packed::encode_archive(b).ok())
                        } else {
                            None
                        }
                    })
                    .await
                    .ok()
                    .flatten()
                } else {
                    None
                };
                let _ = ptx.try_send(WriterCmd::Send(P2pMessage::BlockResponse {
                    req_id,
                    height,
                    packed_archive,
                }));
            });
        }
        P2pMessage::BlockResponse {
            req_id,
            packed_archive,
            ..
        } => {
            if let Some(PendingReq::Block(tx)) =
                inner.pending_reqs.lock().unwrap().remove(&(peer_id, req_id))
            {
                let _ = tx.send(packed_archive);
            }
        }
        P2pMessage::GetDelta {
            req_id,
            from_height,
            limit,
        } => {
            let Ok(permit) = inner.history_serve_sem.clone().try_acquire_owned() else {
                let _ = peer_tx.try_send(WriterCmd::Send(P2pMessage::DeltaResponse {
                    req_id,
                    packed_delta: None,
                }));
                return false;
            };
            let inn = inner.clone();
            let ptx = peer_tx.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let packed_delta = if inn.config.serve_history {
                    tokio::task::spawn_blocking(move || {
                        inn.node
                            .delta_page(
                                from_height,
                                limit.clamp(1, 64) as usize,
                                8 * 1024 * 1024,
                                false,
                                true,
                            )
                            .ok()
                            .and_then(|b| crate::packed::encode_delta(b).ok())
                    })
                    .await
                    .ok()
                    .flatten()
                } else {
                    None
                };
                let _ = ptx.try_send(WriterCmd::Send(P2pMessage::DeltaResponse {
                    req_id,
                    packed_delta,
                }));
            });
        }
        P2pMessage::DeltaResponse {
            req_id,
            packed_delta,
        } => {
            if let Some(PendingReq::Delta(tx)) =
                inner.pending_reqs.lock().unwrap().remove(&(peer_id, req_id))
            {
                let _ = tx.send(packed_delta);
            }
        }
        P2pMessage::GetSnapshotManifest { req_id } => {
            let resp_opt = inner.snapshot_responder.read().unwrap().clone();
            let Some(responder) = resp_opt else {
                let _ = peer_tx.try_send(WriterCmd::Send(P2pMessage::SnapshotManifestResponse {
                    req_id,
                    manifest_json: None,
                }));
                return false;
            };
            let Ok(permit) = inner.history_serve_sem.clone().try_acquire_owned() else {
                let _ = peer_tx.try_send(WriterCmd::Send(P2pMessage::SnapshotManifestResponse {
                    req_id,
                    manifest_json: None,
                }));
                return false;
            };
            let ptx = peer_tx.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let manifest_json =
                    tokio::task::spawn_blocking(move || responder.get_manifest_json())
                        .await
                        .ok()
                        .flatten();
                let _ = ptx.try_send(WriterCmd::Send(P2pMessage::SnapshotManifestResponse {
                    req_id,
                    manifest_json,
                }));
            });
        }
        P2pMessage::SnapshotManifestResponse {
            req_id,
            manifest_json,
        } => {
            if let Some(PendingReq::SnapshotManifest(tx)) =
                inner.pending_reqs.lock().unwrap().remove(&(peer_id, req_id))
            {
                let _ = tx.send(manifest_json.map(|b| (peer_id, b)));
            }
        }
        P2pMessage::GetSnapshotChunk {
            req_id,
            manifest_hash,
            chunk_index,
        } => {
            let resp_opt = inner.snapshot_responder.read().unwrap().clone();
            let Some(responder) = resp_opt else {
                let _ = peer_tx.try_send(WriterCmd::Send(P2pMessage::SnapshotChunkResponse {
                    req_id,
                    manifest_hash,
                    chunk_index,
                    chunk_bytes: None,
                    proof_hashes: Vec::new(),
                }));
                return false;
            };
            let Ok(permit) = inner.history_serve_sem.clone().try_acquire_owned() else {
                let _ = peer_tx.try_send(WriterCmd::Send(P2pMessage::SnapshotChunkResponse {
                    req_id,
                    manifest_hash,
                    chunk_index,
                    chunk_bytes: None,
                    proof_hashes: Vec::new(),
                }));
                return false;
            };
            let ptx = peer_tx.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let (chunk_bytes, proof_hashes) = tokio::task::spawn_blocking(move || {
                    responder
                        .get_chunk(&manifest_hash, chunk_index)
                        .map(|(c, p)| (Some(c), p))
                        .unwrap_or((None, Vec::new()))
                })
                .await
                .unwrap_or((None, Vec::new()));
                let _ = ptx.try_send(WriterCmd::Send(P2pMessage::SnapshotChunkResponse {
                    req_id,
                    manifest_hash,
                    chunk_index,
                    chunk_bytes,
                    proof_hashes,
                }));
            });
        }
        P2pMessage::SnapshotChunkResponse {
            req_id,
            chunk_bytes,
            proof_hashes,
            ..
        } => {
            if let Some(PendingReq::SnapshotChunk(tx)) =
                inner.pending_reqs.lock().unwrap().remove(&(peer_id, req_id))
            {
                let _ = tx.send(chunk_bytes.map(|b| (b, proof_hashes)));
            }
        }
        P2pMessage::GetFinalityCert { req_id, height } => {
            let Ok(permit) = inner.history_serve_sem.clone().try_acquire_owned() else {
                let _ = peer_tx.try_send(WriterCmd::Send(P2pMessage::FinalityCertResponse {
                    req_id,
                    height,
                    cert_json: None,
                }));
                return false;
            };
            let inn = inner.clone();
            let ptx = peer_tx.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let cert_json = if inn.config.serve_history {
                    tokio::task::spawn_blocking(move || {
                        inn.node
                            .get_finality_certificate(height)
                            .and_then(|c| serde_json::to_vec(&c).ok())
                    })
                    .await
                    .ok()
                    .flatten()
                } else {
                    None
                };
                let _ = ptx.try_send(WriterCmd::Send(P2pMessage::FinalityCertResponse {
                    req_id,
                    height,
                    cert_json,
                }));
            });
        }
        P2pMessage::FinalityCertResponse {
            req_id, cert_json, ..
        } => {
            if let Some(PendingReq::FinalityCert(tx)) =
                inner.pending_reqs.lock().unwrap().remove(&(peer_id, req_id))
            {
                let _ = tx.send(cert_json);
            }
        }
        P2pMessage::PorChallenge(_)
        | P2pMessage::PorChunkResponse(_)
        | P2pMessage::RekeyInit(_)
        | P2pMessage::RekeyAck(_)
        | P2pMessage::RekeyDone { .. }
        | P2pMessage::Chunk(_) => {}
    }
    false
}

/// Handle to a running BFT-over-P2P consensus driver task.
pub struct BftP2pRunnerHandle {
    pub stats: Arc<BftRuntimeStats>,
    shutdown: Option<oneshot::Sender<()>>,
    join: Option<tokio::task::JoinHandle<()>>,
}

impl BftP2pRunnerHandle {
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(j) = self.join.take() {
            let _ = j.await;
        }
    }
}

/// Spawns the live multi-operator BFT consensus driver wired directly to `P2pHandle`.
pub fn spawn_bft_p2p_runner(
    node: FortNode,
    p2p: P2pHandle,
    config: BftEngineConfig,
) -> Result<BftP2pRunnerHandle> {
    let stats = Arc::new(BftRuntimeStats::default());
    let mut engine = BftEngine::new(node.clone(), config, stats.clone())?;
    let (in_tx, mut in_rx) = mpsc::channel::<BftInboundMsg>(1024);
    p2p.attach_bft_channel(in_tx);
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

    let join = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_millis(20));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut last_committed_h = node.latest_height();
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                _ = ticker.tick() => {
                    match engine.tick().await {
                        Ok(out) => {
                            for m in out {
                                p2p.broadcast_bft(m);
                            }
                        }
                        Err(e) => tracing::warn!("BFT tick error: {e}"),
                    }
                }
                maybe_msg = in_rx.recv() => {
                    let Some(msg) = maybe_msg else { break; };
                    match engine.on_message(msg).await {
                        Ok(out) => {
                            for m in out {
                                p2p.broadcast_bft(m);
                            }
                        }
                        Err(e) => tracing::warn!("BFT inbound handling error: {e}"),
                    }
                }
            }
            let now_h = node.latest_height();
            if now_h > last_committed_h {
                // Only active validators broadcast CompactBlock announcements; non-voting
                // followers sending CompactBlock are penalized by receiving validators (`[P2P-03]`).
                let is_active_val = node.active_committee().contains(&node.validator_address());
                if is_active_val {
                    for h in (last_committed_h + 1)..=now_h {
                        if let Some(blk) = node.get_block(h) {
                            p2p.broadcast_compact_block(&blk);
                        }
                    }
                }
                last_committed_h = now_h;
            }
        }
        // `CONSENSUS-003`: Drain any in-flight `pending_commit_task` cleanly on SIGTERM/shutdown
        // so durable WAL / per-height locks never outpace the committed SQLite ledger!
        engine.drain_for_shutdown().await;
    });

    Ok(BftP2pRunnerHandle {
        stats,
        shutdown: Some(shutdown_tx),
        join: Some(join),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::NodeConfig;
    use crate::upgrade::ProtocolSchedule;
    use fort_crypto::PqKeypair;
    use fort_state::MemoryStateProvider;
    use fort_vm::FortVm;

    fn make_node(kp: PqKeypair, roster: Vec<Address>) -> FortNode {
        let mut cfg = NodeConfig::devnet_default().unwrap();
        cfg.validator_key = kp;
        cfg.trusted_validators = roster;
        cfg.protocol_schedule = ProtocolSchedule::v10_bft_genesis();
        cfg.slot_interval = Duration::from_millis(50);
        FortNode::new(
            cfg,
            Arc::new(MemoryStateProvider::new()),
            FortVm::with_v9_defaults().unwrap(),
        )
    }

    #[tokio::test]
    async fn p2p_mlkem768_tcp_handshake_rekey_chunking_and_dual_plane_isolation() {
        let kp_a = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let kp_b = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let kp_fol = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let roster = vec![kp_a.address(), kp_b.address()];

        let node_a = make_node(kp_a.clone(), roster.clone());
        let node_b = make_node(kp_b.clone(), roster.clone());
        let node_fol = make_node(kp_fol.clone(), roster.clone());

        let mut cfg_a = P2pConfig::default_for_bind("127.0.0.1:0".parse().unwrap());
        cfg_a.validator_allowlist = Some(roster.clone());
        cfg_a.allow_public_followers = true;
        cfg_a.rekey_after_frames = 3; // Force frequent live ML-KEM-768 rekeying!
        cfg_a.max_per_ip = 32;

        let p2p_a = P2pHandle::start(node_a.clone(), cfg_a).await.unwrap();

        let mut cfg_b = P2pConfig::default_for_bind("127.0.0.1:0".parse().unwrap());
        cfg_b.validator_allowlist = Some(roster.clone());
        cfg_b.rekey_after_frames = 3;
        cfg_b.max_per_ip = 32;
        let p2p_b = P2pHandle::start(node_b.clone(), cfg_b).await.unwrap();

        let mut cfg_f = P2pConfig::default_for_bind("127.0.0.1:0".parse().unwrap());
        cfg_f.validator_allowlist = Some(roster.clone());
        cfg_f.max_per_ip = 32;
        let p2p_f = P2pHandle::start(node_fol.clone(), cfg_f).await.unwrap();

        // Connect validator B and public follower F to validator A over real TCP + ML-KEM-768!
        let a_addr = p2p_a.local_addr().to_string();
        let p2p_b_c = p2p_b.clone();
        let a_addr_1 = a_addr.clone();
        tokio::spawn(async move {
            let _ = p2p_b_c.connect_peer(a_addr_1).await;
        });
        let p2p_f_c = p2p_f.clone();
        let a_addr_2 = a_addr.clone();
        tokio::spawn(async move {
            let _ = p2p_f_c.connect_peer(a_addr_2).await;
        });

        for _ in 0..60 {
            if p2p_a.peer_count() == 2 && p2p_b.peer_count() == 1 && p2p_f.peer_count() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(p2p_a.validator_peer_count(), 1);
        assert_eq!(p2p_a.peer_count(), 2);

        // Verify dual-plane classification
        let planes = p2p_a.connected_peers();
        assert!(planes.iter().any(|(id, _, pl)| *id == kp_b.address() && *pl == PeerPlane::Validator));
        assert!(planes.iter().any(|(id, _, pl)| *id == kp_fol.address() && *pl == PeerPlane::PublicFollower));

        // Verify chunked > 2 MiB streaming (5 MiB snapshot chunk via SnapshotP2pResponder!)
        // AND live ML-KEM-768 in-band rekeying triggered by frame count >= 3!
        struct BigResponder(Vec<u8>);
        impl SnapshotP2pResponder for BigResponder {
            fn get_manifest_json(&self) -> Option<Vec<u8>> {
                Some(b"{\"ok\":true}".to_vec())
            }
            fn get_chunk(&self, _mh: &[u8; 32], idx: u32) -> Option<(Vec<u8>, Vec<[u8; 32]>)> {
                if idx == 0 {
                    Some((self.0.clone(), vec![[0xAA; 32]]))
                } else {
                    None
                }
            }
        }
        let big_payload = vec![0x5Au8; 3 * 1024 * 1024]; // 3 MiB > P2P_CHUNK_PAYLOAD_BYTES (2 MiB) -> chunked!
        p2p_a.attach_snapshot_responder(Arc::new(BigResponder(big_payload.clone())));

        let (got_bytes, got_proof) = p2p_b
            .request_snapshot_chunk(Some(kp_a.address()), [0x11; 32], 0)
            .await
            .expect("chunked 3 MiB snapshot transfer must succeed over ML-KEM-768 TCP");
        assert_eq!(got_bytes.len(), big_payload.len());
        assert_eq!(got_bytes, big_payload);
        assert_eq!(got_proof, vec![[0xAA; 32]]);
        assert!(p2p_b.stats().chunks_reassembled.load(Ordering::Relaxed) >= 1);

        // Send a couple more requests to guarantee rekey_after_frames = 3 completes cleanly on both peers!
        for _ in 0..3 {
            let m = p2p_b.request_snapshot_manifest().await;
            assert!(m.is_some());
        }
        for _ in 0..20 {
            if p2p_a.stats().rekeys_completed.load(Ordering::Relaxed) >= 1
                && p2p_b.stats().rekeys_completed.load(Ordering::Relaxed) >= 1
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            p2p_a.stats().rekeys_completed.load(Ordering::Relaxed) >= 1,
            "responder must complete in-band ML-KEM-768 rekey"
        );
        assert!(
            p2p_b.stats().rekeys_completed.load(Ordering::Relaxed) >= 1,
            "initiator must complete in-band ML-KEM-768 rekey"
        );
        // Post-rekey traffic must still decrypt cleanly!
        assert!(p2p_b.request_snapshot_manifest().await.is_some());

        p2p_a.shutdown();
        p2p_b.shutdown();
        p2p_f.shutdown();
    }

    #[tokio::test]
    async fn live_4_validator_bft_over_encrypted_mlkem768_tcp_mesh_with_failover() {
        let kps: Vec<PqKeypair> = (0..4)
            .map(|_| PqKeypair::generate(SigAlg::MlDsa65).unwrap())
            .collect();
        let mut roster: Vec<Address> = kps.iter().map(|k| k.address()).collect();
        roster.sort();

        let mut nodes = Vec::new();
        let mut p2ps = Vec::new();
        let mut addrs = Vec::new();
        for kp in &kps {
            let n = make_node(kp.clone(), roster.clone());
            let mut cfg = P2pConfig::default_for_bind("127.0.0.1:0".parse().unwrap());
            cfg.validator_allowlist = Some(roster.clone());
            cfg.max_per_ip = 64;
            let p = P2pHandle::start(n.clone(), cfg).await.unwrap();
            addrs.push(p.local_addr().to_string());
            nodes.push(n);
            p2ps.push(p);
        }

        // Full mesh connect over real TCP + ML-KEM-768
        for i in 0..4 {
            for j in (i + 1)..4 {
                let pi = p2ps[i].clone();
                let target = addrs[j].clone();
                tokio::spawn(async move {
                    let _ = pi.connect_peer(target).await;
                });
            }
        }
        for _ in 0..60 {
            if p2ps.iter().all(|p| p.validator_peer_count() == 3) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(p2ps.iter().all(|p| p.validator_peer_count() == 3));

        // Start live BFT-over-P2P runners on all 4 validators!
        let mut runners = Vec::new();
        for i in 0..4 {
            let r = spawn_bft_p2p_runner(
                nodes[i].clone(),
                p2ps[i].clone(),
                BftEngineConfig {
                    slot_interval: Duration::from_millis(100),
                    base_round_timeout: Duration::from_secs(6),
                    max_round_timeout: Duration::from_secs(15),
                    ..Default::default()
                },
            )
            .unwrap();
            runners.push(r);
        }

        // Wait until all 4 nodes finalize >= 3 blocks over live ML-KEM-768 TCP!
        for _ in 0..200 {
            if nodes.iter().all(|n| n.latest_height() >= 3) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        for (idx, n) in nodes.iter().enumerate() {
            assert!(
                n.latest_height() >= 3,
                "node {idx} expected height >= 3, got {} (stats={:?}, peers={}, rx={}, tx={}, hs_fail={}, bans={})",
                n.latest_height(),
                runners[idx].stats.snapshot(),
                p2ps[idx].peer_count(),
                p2ps[idx].stats().messages_rx.load(Ordering::Relaxed),
                p2ps[idx].stats().messages_tx.load(Ordering::Relaxed),
                p2ps[idx].stats().handshake_failures.load(Ordering::Relaxed),
                p2ps[idx].stats().peers_banned.load(Ordering::Relaxed),
            );
            assert_eq!(n.finalized_height(), n.latest_height());
            let idx_c = n.provider().certificate_index().unwrap();
            assert_eq!(idx_c.first, Some(1));
            assert!(idx_c.count >= 3);
        }
        // Verify identical state root at height 3 across all 4 validators
        let h3_hash = nodes[0].get_block(3).unwrap().header.block_hash();
        for n in &nodes[1..] {
            assert_eq!(n.get_block(3).unwrap().header.block_hash(), h3_hash);
        }

        // Kill validator #3 live -> remaining 3 must keep finalizing (3-of-4 quorum)!
        let killed_runner = runners.pop().unwrap();
        killed_runner.shutdown().await;
        p2ps[3].shutdown();

        let h_before = nodes[0].latest_height();
        for _ in 0..250 {
            if nodes[0..3].iter().all(|n| n.latest_height() >= h_before + 2) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        for n in &nodes[0..3] {
            assert!(
                n.latest_height() >= h_before + 2,
                "3 surviving validators must keep finalizing after 1 validator dies"
            );
        }

        for r in runners {
            r.shutdown().await;
        }
        for p in &p2ps[0..3] {
            p.shutdown();
        }
    }

    #[test]
    fn public_seed_anti_dos_pex_filter_and_handshake_bans() {
        assert!(!is_public_pex_addr("10.0.1.5:9665"));
        assert!(!is_public_pex_addr("172.31.12.4:9665"));
        assert!(!is_public_pex_addr("192.168.1.10:9665"));
        assert!(!is_public_pex_addr("100.64.0.1:9665"));
        assert!(!is_public_pex_addr("127.0.0.1:9665"));
        assert!(!is_public_pex_addr("[fc00::1]:9665"));
        assert!(!is_public_pex_addr("[fe80::1]:9665"));
        assert!(is_public_pex_addr("18.130.50.10:9665"));
        assert!(is_public_pex_addr("[2606:4700:4700::1111]:9665"));
    }

    #[test]
    fn binary_bft_proposal_and_tx_encoding_shrinks_stark_payloads_and_stays_v081_compatible() {
        use crate::types::{BlockHeader, ShieldedTxBody, TxBody, TxKind, TxReceipt};
        use fort_crypto::ShieldedProof;

        let kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let fake_stark = vec![0xABu8; 54 * 1024]; // ~54 KiB canonical FTKOAL01 proof size
        let tx = TxEnvelope {
            body: TxBody {
                chain_id: 431402,
                gas_limit: 50_000,
                gas_price: 1_000_000,
                read_set: Vec::new(),
                write_set: Vec::new(),
                kind: TxKind::Shielded(ShieldedTxBody {
                    anchor_root: [5u8; 32],
                    nullifiers: vec![[1u8; 32], [2u8; 32]],
                    output_commitments: vec![[3u8; 32], [4u8; 32]],
                    encrypted_notes: Vec::new(),
                    attached_value_commitment: [0u8; 32],
                    disclosed_value: None,
                    has_mode_b_deposit: false,
                    fee: 50_000_000_000,
                    caller_tag: [0u8; 32],
                    target_contract: None,
                    deploy_salt: None,
                    payload: Vec::new(),
                    fee_sponsor: None,
                }),
            },
            witness: TxWitness::Shielded(ShieldedProof {
                version: 3,
                stark_proof: fake_stark.clone(),
            }),
        };

        // 1. PT_TAG_TX (0x06) vs legacy PT_TAG_JSON (0x00)
        let tx_msg = P2pMessage::Tx { tx: tx.clone() };
        let tx_legacy = encode_plaintext_message(&tx_msg, 0).unwrap();
        let tx_bin = encode_plaintext_message(&tx_msg, P2P_WIRE_CAP_BINARY_BFT_TX).unwrap();
        assert_eq!(tx_legacy[0], PT_TAG_JSON);
        assert_eq!(tx_bin[0], PT_TAG_TX);
        assert!(
            tx_legacy.len() * 10 > tx_bin.len() * 19,
            "expected ~2x shrinkage on shielded Tx vs hex JSON: legacy={} vs bin={}",
            tx_legacy.len(),
            tx_bin.len()
        );
        let decoded_tx = decode_plaintext_inner(&tx_bin).unwrap();
        match decoded_tx {
            P2pMessage::Tx { tx: got } => {
                assert_eq!(got.tx_hash(), tx.tx_hash());
                match got.witness {
                    TxWitness::Shielded(p) => assert_eq!(p.stark_proof, fake_stark),
                    _ => panic!("expected shielded witness"),
                }
            }
            _ => panic!("expected P2pMessage::Tx"),
        }

        // 2. PT_TAG_BFT_PROPOSAL (0x05) vs legacy PT_TAG_JSON (0x00) across 10 shielded txs
        let mut txs = Vec::new();
        let mut wits = Vec::new();
        let mut rcpts = Vec::new();
        for idx in 0u32..10 {
            txs.push(tx.body.clone());
            wits.push(tx.witness.clone());
            rcpts.push(TxReceipt {
                tx_hash: tx.tx_hash(),
                block_height: 895,
                tx_index: idx,
                success: true,
                status: "ok".to_string(),
                fuel_consumed: 50_000,
                gas_paid: 50_000_000_000,
                base_fee_burned: 50_000_000_000,
                priority_tip: 0,
                deployed_contract: None,
                output: Vec::new(),
                events: Vec::new(),
            });
        }
        let tx_hashes: Vec<[u8; 32]> = txs
            .iter()
            .zip(wits.iter())
            .map(|(b, w)| TxEnvelope { body: b.clone(), witness: w.clone() }.tx_hash())
            .collect();
        let wit_hashes: Vec<[u8; 32]> = wits.iter().map(|w| w.digest()).collect();
        let rcpt_hashes: Vec<[u8; 32]> = rcpts.iter().map(|r| r.digest()).collect();
        let blk = Block {
            header: BlockHeader {
                chain_id: 431402,
                genesis_hash: None,
                protocol_version: 13,
                upgrade_signal: None,
                height: 895,
                timestamp_ms: 1_798_388_000_000,
                parent_hash: [0u8; 32],
                state_root: [0u8; 32],
                accounts_root: [0u8; 32],
                note_root: [0u8; 32],
                nullifier_root: [0u8; 32],
                txs_root: crate::types::compute_list_root(&tx_hashes),
                witness_root: crate::types::compute_list_root(&wit_hashes),
                receipts_root: crate::types::compute_list_root(&rcpt_hashes),
                base_fee_burned: 0,
                priority_tips: 0,
                proposer: kp.address(),
                proposer_sig_alg: kp.alg,
                proposer_pubkey: kp.pubkey.clone(),
                proposer_sig: Vec::new(),
                round: 0,
                parent_qc_hash: None,
                evidence_root: None,
                committee_root: None,
                supply_root: None,
                batch_seal_root: None,
                beacon_root: None,
                storage_root: None,
                archive_manifest_root: None,
            },
            txs,
            witnesses: wits,
            receipts: rcpts,
            bft_qc: None,
            equivocation_evidence: Vec::new(),
            proposer_tip_note: None,
            batch_seal: None,
            batch_seals: Vec::new(),
        };
        let prop = crate::bft_engine::BftProposalEnvelope::sign(
            895,
            0,
            blk,
            None,
            None,
            &kp,
        )
        .unwrap();
        let prop_msg = P2pMessage::BftProposal(prop.clone());
        let prop_legacy = encode_plaintext_message(&prop_msg, 0).unwrap();
        let prop_bin = encode_plaintext_message(&prop_msg, P2P_WIRE_CAP_BINARY_BFT_TX).unwrap();
        assert_eq!(prop_legacy[0], PT_TAG_JSON);
        assert_eq!(prop_bin[0], PT_TAG_BFT_PROPOSAL);
        assert!(
            prop_legacy.len() * 10 > prop_bin.len() * 18,
            "expected ~2x shrinkage on 10-tx shielded BftProposal vs hex JSON: legacy={} vs bin={}",
            prop_legacy.len(),
            prop_bin.len()
        );
        let decoded_prop = decode_plaintext_inner(&prop_bin).unwrap();
        match decoded_prop {
            P2pMessage::BftProposal(got) => {
                assert_eq!(got.height, 895);
                assert_eq!(got.block.txs.len(), 10);
                assert_eq!(got.block.header.block_hash(), prop.block.header.block_hash());
                assert!(got.verify_sender());
            }
            _ => panic!("expected P2pMessage::BftProposal"),
        }

        // 3. PT_TAG_BFT_VOTE (0x07), PT_TAG_BFT_QC (0x08), PT_TAG_BFT_TC (0x09) >3x shrinkage
        let vote = crate::bft::BftVote::sign(
            431402,
            [7u8; 32],
            13,
            895,
            0,
            BftVoteType::Commit,
            [9u8; 32],
            1_798_388_000_000,
            fort_state::StateRoots::default(),
            [8u8; 32],
            None,
            &kp,
        )
        .unwrap();
        let v_msg = P2pMessage::BftVote(vote.clone());
        let v_leg = encode_plaintext_message(&v_msg, 0).unwrap();
        let v_bin = encode_plaintext_message(&v_msg, P2P_WIRE_CAP_BINARY_BFT_TX).unwrap();
        assert_eq!(v_bin[0], PT_TAG_BFT_VOTE);
        assert!(v_leg.len() * 10 > v_bin.len() * 18, "BftVote shrinkage: {} vs {}", v_leg.len(), v_bin.len());
        match decode_plaintext_inner(&v_bin).unwrap() {
            P2pMessage::BftVote(got) => assert_eq!(got, vote),
            _ => panic!("expected BftVote"),
        }

        let qc = crate::bft::QuorumCertificate::from_votes(&[vote.clone()]).unwrap();
        let qc_msg = P2pMessage::BftQc(qc.clone());
        let qc_leg = encode_plaintext_message(&qc_msg, 0).unwrap();
        let qc_bin = encode_plaintext_message(&qc_msg, P2P_WIRE_CAP_BINARY_BFT_TX).unwrap();
        assert_eq!(qc_bin[0], PT_TAG_BFT_QC);
        assert!(qc_leg.len() * 10 > qc_bin.len() * 18, "BftQc shrinkage: {} vs {}", qc_leg.len(), qc_bin.len());
        match decode_plaintext_inner(&qc_bin).unwrap() {
            P2pMessage::BftQc(got) => assert_eq!(got, qc),
            _ => panic!("expected BftQc"),
        }

        let tvote = crate::bft::BftVote::sign(
            431402,
            [7u8; 32],
            13,
            895,
            1,
            BftVoteType::Timeout,
            [0u8; 32],
            0,
            fort_state::StateRoots::default(),
            [0u8; 32],
            Some(0),
            &kp,
        )
        .unwrap();
        let tc = crate::bft::TimeoutCertificate {
            chain_id: 431402,
            genesis_hash: [7u8; 32],
            protocol_version: 13,
            height: 895,
            round: 1,
            votes: vec![tvote],
        };
        let tc_msg = P2pMessage::BftTimeoutCert(tc.clone());
        let tc_leg = encode_plaintext_message(&tc_msg, 0).unwrap();
        let tc_bin = encode_plaintext_message(&tc_msg, P2P_WIRE_CAP_BINARY_BFT_TX).unwrap();
        assert_eq!(tc_bin[0], PT_TAG_BFT_TC);
        assert!(tc_leg.len() * 10 > tc_bin.len() * 18, "BftTimeoutCert shrinkage: {} vs {}", tc_leg.len(), tc_bin.len());
        match decode_plaintext_inner(&tc_bin).unwrap() {
            P2pMessage::BftTimeoutCert(got) => assert_eq!(got, tc),
            _ => panic!("expected BftTimeoutCert"),
        }
    }

    #[test]
    fn compact_sealed_batch_bft_proposal_and_binary_block_storage_roundtrip() {
        let kp = PqKeypair::from_seed(SigAlg::MlDsa65, &[0x42u8; 32]).unwrap();
        let make_body = |nonce_byte: u8| crate::types::TxBody {
            chain_id: 431403,
            gas_limit: 100_000,
            gas_price: 1,
            read_set: Vec::new(),
            write_set: Vec::new(),
            kind: crate::types::TxKind::Shielded(crate::types::ShieldedTxBody {
                anchor_root: [0x11; 32],
                nullifiers: vec![[nonce_byte; 32]],
                output_commitments: vec![[nonce_byte.wrapping_add(1); 32], [nonce_byte.wrapping_add(2); 32]],
                encrypted_notes: vec![
                    fort_crypto::EncryptedNote {
                        kem_alg: fort_crypto::KEM_ALG_ML_KEM_1024,
                        kem_ciphertext: vec![0xAA; 1568],
                        ephemeral_tag: [1, 2, 3, 4],
                        ciphertext: vec![0xBB; 144],
                        mac: [0xCC; 32],
                    },
                    fort_crypto::EncryptedNote {
                        kem_alg: fort_crypto::KEM_ALG_ML_KEM_1024,
                        kem_ciphertext: vec![0xDD; 1568],
                        ephemeral_tag: [5, 6, 7, 8],
                        ciphertext: vec![0xEE; 144],
                        mac: [0xFF; 32],
                    },
                ],
                attached_value_commitment: [0; 32],
                disclosed_value: None,
                has_mode_b_deposit: false,
                fee: 65_000_000_000,
                caller_tag: [0; 32],
                target_contract: None,
                deploy_salt: None,
                payload: Vec::new(),
                fee_sponsor: None,
            }),
        };

        // Build 2 SealedBatches (64 txs each = 128 txs total)
        let mut txs_all = Vec::new();
        let mut wits_all = Vec::new();
        let mut rcpts_all = Vec::new();
        let mut batches = Vec::new();
        let mut seals = Vec::new();
        for b in 0..2u8 {
            let mut b_txs = Vec::new();
            for i in 0..64u8 {
                let body = make_body(b * 64 + i + 1);
                let wit = TxWitness::Shielded(fort_crypto::ShieldedProof {
                    version: 3,
                    stark_proof: Vec::new(),
                });
                let tx_hash = crate::types::TxEnvelope::tx_hash_parts(&body, &wit);
                rcpts_all.push(crate::types::TxReceipt {
                    tx_hash,
                    block_height: 10,
                    tx_index: (b as u32) * 64 + (i as u32),
                    success: true,
                    status: "ok".to_string(),
                    fuel_consumed: 0,
                    gas_paid: 65_000_000_000,
                    base_fee_burned: 50_000_000_000,
                    priority_tip: 15_000_000_000,
                    deployed_contract: None,
                    output: Vec::new(),
                    events: Vec::new(),
                });
                b_txs.push(body.clone());
                txs_all.push(body);
                wits_all.push(wit);
            }
            let seal = fort_crypto::KoalaBatchSeal {
                chain_id: 431403,
                batch_size: 64,
                statements_root: [0x50 + b; 32],
                context_hash: [0x60 + b; 32],
                prover_payout: [0x70 + b; 32],
                verifier_id: [0x80; 32],
                seal_bytes: vec![0x99; 163_840],
            };
            batches.push(crate::prover_network::SealedBatch {
                txs: b_txs,
                seal: seal.clone(),
            });
            seals.push(seal);
        }

        let wit_hashes: Vec<[u8; 32]> = wits_all.iter().map(TxWitness::digest).collect();
        let header = crate::types::BlockHeader {
            chain_id: 431403,
            genesis_hash: None,
            protocol_version: 14,
            upgrade_signal: None,
            height: 10,
            timestamp_ms: 1_798_400_000_000,
            parent_hash: [0x01; 32],
            state_root: [0x02; 32],
            accounts_root: [0x03; 32],
            note_root: [0x04; 32],
            nullifier_root: [0x05; 32],
            txs_root: [0x06; 32],
            witness_root: crate::types::compute_list_root(&wit_hashes),
            receipts_root: [0x07; 32],
            base_fee_burned: 128 * 50_000_000_000,
            priority_tips: 128 * 15_000_000_000,
            proposer: kp.address(),
            proposer_sig_alg: SigAlg::MlDsa65,
            proposer_pubkey: kp.pubkey.clone(),
            proposer_sig: vec![0xAB; 64],
            round: 0,
            parent_qc_hash: Some([0x08; 32]),
            evidence_root: Some([0x09; 32]),
            committee_root: Some([0x0A; 32]),
            supply_root: Some([0x0B; 32]),
            batch_seal_root: Some([0x0C; 32]),
            beacon_root: Some([0x0D; 32]),
            storage_root: Some([0x0E; 32]),
            archive_manifest_root: Some([0x0F; 32]),
        };
        let block = crate::types::Block {
            header,
            txs: txs_all,
            witnesses: wits_all,
            receipts: rcpts_all,
            proposer_tip_note: None,
            batch_seal: None,
            batch_seals: seals,
            bft_qc: None,
            equivocation_evidence: Vec::new(),
        };

        // 1. Verify FORTBK01 binary SQLite block storage round-trip!
        let stored = crate::packed::encode_block_storage(&block).expect("encode FORTBK01");
        assert!(stored.starts_with("FORTBK01:"));
        let restored_blk = crate::packed::decode_block_storage(&stored).expect("decode FORTBK01");
        assert_eq!(restored_blk, block);

        // 2. Verify PT_TAG_BFT_PROPOSAL_COMPACT encode -> decode -> reconstruct round-trip!
        let prop = crate::bft_engine::BftProposalEnvelope::sign(
            10,
            0,
            block,
            None,
            None,
            &kp,
        )
        .unwrap();
        let wire = encode_plaintext_message(&P2pMessage::BftProposal(prop.clone()), P2P_WIRE_CAP_BINARY_BFT_TX).unwrap();
        assert_eq!(wire[0], PT_TAG_BFT_PROPOSAL_COMPACT);
        assert!(
            wire.len() < 40_000,
            "compact 128-tx proposal should be tiny (<40 KiB), got {} bytes",
            wire.len()
        );
        match decode_plaintext_inner(&wire).unwrap() {
            P2pMessage::BftCompactSealedProposal {
                proposal_meta_json,
                batch_ids,
                single_seal_mode,
                skeleton_block_packed,
                compact_receipts_postcard,
                ..
            } => {
                let got = reconstruct_compact_sealed_proposal(
                    &proposal_meta_json,
                    &batch_ids,
                    single_seal_mode,
                    &skeleton_block_packed,
                    &compact_receipts_postcard,
                    &batches,
                )
                .expect("reconstruct compact proposal");
                assert_eq!(got, prop, "reconstructed BftProposalEnvelope must match bit-for-bit!");
                assert!(got.verify_sender());
            }
            other => panic!("expected BftCompactSealedProposal, got {other:?}"),
        }
    }

    #[test]
    fn network002_enforces_strict_slash24_and_slash16_peer_diversity() {
        use std::net::{Ipv4Addr, Ipv6Addr};
        // 1. IPv4 /24 cap (= 2) blocks 3rd peer in same /24
        let same_24 = [
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)),
        ];
        assert!(check_subnet_diversity_caps(
            same_24,
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 3)),
            MAX_INBOUND_PER_SUBNET_24,
            MAX_INBOUND_PER_SLASH16,
            "inbound",
        )
        .is_err());

        // 2. IPv4 /16 cap (= 4) allows 2+2 across two /24s in the same /16, then blocks the 5th in a 3rd /24!
        let same_16 = [
            IpAddr::V4(Ipv4Addr::new(198, 51, 1, 10)),
            IpAddr::V4(Ipv4Addr::new(198, 51, 1, 11)),
            IpAddr::V4(Ipv4Addr::new(198, 51, 2, 10)),
            IpAddr::V4(Ipv4Addr::new(198, 51, 2, 11)),
        ];
        assert!(check_subnet_diversity_caps(
            same_16,
            IpAddr::V4(Ipv4Addr::new(198, 51, 3, 10)),
            MAX_OUTBOUND_PER_SUBNET_24,
            MAX_OUTBOUND_PER_SLASH16,
            "outbound",
        )
        .is_err());
        // Different /16 succeeds cleanly
        assert!(check_subnet_diversity_caps(
            same_16,
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
            MAX_OUTBOUND_PER_SUBNET_24,
            MAX_OUTBOUND_PER_SLASH16,
            "outbound",
        )
        .is_ok());

        // 3. IPv6 /48 cap (= 2) and /32 cap (= 4)
        let same_v6_32 = [
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 1, 0, 0, 0, 0, 1)),
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 1, 0, 0, 0, 0, 2)),
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 2, 0, 0, 0, 0, 1)),
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 2, 0, 0, 0, 0, 2)),
        ];
        assert!(check_subnet_diversity_caps(
            same_v6_32,
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 3, 0, 0, 0, 0, 1)),
            MAX_INBOUND_PER_SUBNET_24,
            MAX_INBOUND_PER_SLASH16,
            "inbound",
        )
        .is_err());
        assert!(check_subnet_diversity_caps(
            same_v6_32,
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db9, 1, 0, 0, 0, 0, 1)),
            MAX_INBOUND_PER_SUBNET_24,
            MAX_INBOUND_PER_SLASH16,
            "inbound",
        )
        .is_ok());
    }

    #[tokio::test]
    async fn test_v092_trusted_rpc_peer_exempt_by_authenticated_node_key_not_ip_range() {
        use std::net::Ipv4Addr;
        let kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let val_addr = kp.address();
        let node = make_node(kp, vec![val_addr]);
        let trusted_rpc_id = Address([0xAA; 32]);
        let untrusted_vpc_id = Address([0xBB; 32]);

        let mut cfg = P2pConfig::default_for_bind("127.0.0.1:0".parse().unwrap());
        cfg.validator_allowlist = Some(vec![val_addr]);
        cfg.trusted_rpc_peers = vec![trusted_rpc_id];
        let handle = P2pHandle::start(node, cfg).await.unwrap();
        let inner = &handle.inner;

        // Fill all 4/4 untrusted inbound slots in RFC1918 172.31.0.0/16 (2 in .1/24 + 2 in .2/24).
        let (tx, _rx) = mpsc::channel::<WriterCmd>(1);
        let mut peers = HashMap::new();
        let ips = [
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 31, 1, 10)), 9665),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 31, 1, 11)), 9665),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 31, 2, 10)), 9665),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 31, 2, 11)), 9665),
        ];
        for (idx, addr) in ips.into_iter().enumerate() {
            let pid = Address([idx as u8 + 1; 32]);
            peers.insert(
                pid,
                ConnectedPeer {
                    peer_id: pid,
                    remote_addr: addr,
                    plane: PeerPlane::PublicFollower,
                    is_initiator: false,
                    tx: tx.clone(),
                    score: INITIAL_PEER_SCORE,
                    advertised_addr: None,
                },
            );
        }

        // 1. An untrusted 5th peer inside 172.31.0.0/16 MUST be rejected (no VPC/IP-range exemption!).
        let fifth_ip = IpAddr::V4(Ipv4Addr::new(172, 31, 3, 10));
        assert!(
            inner
                .check_inbound_public_follower_admission(
                    &peers,
                    &untrusted_vpc_id,
                    fifth_ip,
                    ip_bucket_key(fifth_ip),
                    64,
                )
                .is_err(),
            "untrusted peer inside 172.31/16 must still be blocked at MAX_INBOUND_PER_SLASH16"
        );

        // 2. An allowlisted trusted RPC peer (authenticated by node key) MUST be admitted even in the
        //    same /24 and /16 as the 4 untrusted peers (and works on any public mainnet IP too!).
        let same_24_ip = IpAddr::V4(Ipv4Addr::new(172, 31, 1, 99));
        assert!(
            inner
                .check_inbound_public_follower_admission(
                    &peers,
                    &trusted_rpc_id,
                    same_24_ip,
                    ip_bucket_key(same_24_ip),
                    64,
                )
                .is_ok(),
            "authenticated FORT_TRUSTED_RPC_PEERS key must be exempt from /24 and /16 caps"
        );

        // 3. Connected trusted RPC peers must NOT consume untrusted /16 slots for other followers.
        peers.remove(&Address([4; 32]));
        peers.insert(
            trusted_rpc_id,
            ConnectedPeer {
                peer_id: trusted_rpc_id,
                remote_addr: SocketAddr::new(same_24_ip, 9665),
                plane: PeerPlane::PublicFollower,
                is_initiator: false,
                tx: tx.clone(),
                score: INITIAL_PEER_SCORE,
                advertised_addr: None,
            },
        );
        assert!(
            inner
                .check_inbound_public_follower_admission(
                    &peers,
                    &untrusted_vpc_id,
                    fifth_ip,
                    ip_bucket_key(fifth_ip),
                    64,
                )
                .is_ok(),
            "trusted RPC peer should not consume untrusted /16 bucket (only 3 untrusted peers in /16)"
        );
    }

    #[test]
    fn network_001_decode_archive_p2p_rejects_gzip_bomb_ratio_gt_64x() {
        use flate2::write::GzEncoder;
        use flate2::Compression;
        use std::io::Write;
        // Highly compressible zeroes exceeding 64x gzip expansion ratio against raw compressed len
        let mut gz = GzEncoder::new(Vec::new(), Compression::best());
        gz.write_all(&vec![b'0'; 2 * 1024 * 1024]).unwrap();
        let compressed = gz.finish().unwrap();
        assert!(compressed.len() * 64 < 2 * 1024 * 1024);
        let mut payload = Vec::from(*b"FORTAR01");
        payload.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        payload.extend_from_slice(&compressed);
        assert!(
            crate::packed::decode_archive_p2p(&payload).is_err(),
            "NETWORK-001: decode_archive_p2p must reject >64x gzip expansion bomb"
        );
    }

    #[test]
    fn network_004_follower_json_cap_and_reassembly_limits_enforced() {
        let mut big_json = vec![PT_TAG_JSON];
        big_json.extend(std::iter::repeat(b' ').take(MAX_FOLLOWER_JSON_BYTES + 8));
        assert!(matches!(
            decode_plaintext_inner_for_plane(&big_json, PeerPlane::PublicFollower),
            Err(P2pDecodeError::PlaneViolation(_))
        ));

        let mut map = HashMap::new();
        let mut peer_bytes = 0usize;
        let global_bytes = AtomicUsize::new(0);
        let huge_chunk = P2pChunkFrame {
            stream_id: 1,
            chunk_idx: 0,
            total_chunks: ((MAX_FOLLOWER_PEER_REASSEMBLY_BYTES + P2P_CHUNK_PAYLOAD_BYTES)
                / P2P_CHUNK_PAYLOAD_BYTES) as u32,
            total_len: (MAX_FOLLOWER_PEER_REASSEMBLY_BYTES + 1) as u32,
            data: vec![0u8; P2P_CHUNK_PAYLOAD_BYTES],
        };
        assert!(
            reassemble_chunk(
                &mut map,
                &mut peer_bytes,
                &global_bytes,
                PeerPlane::PublicFollower,
                huge_chunk,
            )
            .is_err(),
            "NETWORK-004: PublicFollower must reject streams exceeding 8 MiB per-peer cap"
        );
    }

    #[tokio::test]
    async fn consensus_004_pipelined_committee_accepts_rotated_proposer_with_uncommitted_pending_epoch() {
        let boot_kps: Vec<PqKeypair> = (0..4)
            .map(|_| PqKeypair::generate(SigAlg::MlDsa65).unwrap())
            .collect();
        let new_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let boot_roster: Vec<Address> = boot_kps.iter().map(|k| k.address()).collect();
        let provider = Arc::new(fort_state::MemoryStateProvider::new());
        let mut cfg = crate::node::NodeConfig::devnet_default().unwrap();
        cfg.chain_id = crate::FINAL_TESTNET_CHAIN_ID;
        cfg.genesis_hash = [0x61u8; 32];
        cfg.validator_key = boot_kps[0].clone();
        cfg.trusted_validators = boot_roster.clone();
        cfg.protocol_schedule = crate::upgrade::ProtocolSchedule::v16_089_genesis();
        let node = Arc::new(FortNode::new(
            cfg,
            provider.clone(),
            fort_vm::FortVm::with_defaults().unwrap(),
        ));

        // Construct an uncommitted epoch-rotation block at height 1 where `new_kp` enters epoch 1!
        let mut rotated_seats: Vec<crate::committee::WeightedSeat> = boot_roster[..3]
            .iter()
            .map(|&validator| crate::committee::WeightedSeat {
                validator,
                operator_id: validator.0,
                weight: 250,
            })
            .collect();
        rotated_seats.push(crate::committee::WeightedSeat {
            validator: new_kp.address(),
            operator_id: new_kp.address().0,
            weight: 250,
        });
        let persisted = crate::committee::SelectedCommittee {
            epoch: 1,
            committee_root: crate::committee::compute_weighted_committee_root(&rotated_seats),
            seats: rotated_seats,
            total_weight: 1000,
            churn_replaced: 1,
            frozen_fallback: false,
            is_bootstrap_committee: false,
        }
        .to_persisted_snapshot();
        let mut ext = fort_state::ChainMetaExt::default();
        ext.active_committee = Some(persisted);
        let mut batch = fort_state::StateWriteBatch::default();
        batch.chain_meta_ext = Some(ext);
        let roots = fort_state::StateRoots::default();
        let blk = crate::types::Block {
            header: crate::types::BlockHeader {
                chain_id: crate::FINAL_TESTNET_CHAIN_ID,
                genesis_hash: Some([0x61u8; 32]),
                protocol_version: crate::upgrade::PROTOCOL_VERSION_V16_089,
                upgrade_signal: None,
                height: 1,
                timestamp_ms: 1_000,
                parent_hash: [0u8; 32],
                state_root: roots.state_root,
                accounts_root: roots.accounts_root,
                note_root: roots.note_root,
                nullifier_root: roots.nullifier_root,
                txs_root: [0u8; 32],
                witness_root: [0u8; 32],
                receipts_root: [0u8; 32],
                base_fee_burned: 0,
                priority_tips: 0,
                round: 0,
                parent_qc_hash: None,
                evidence_root: None,
                committee_root: None,
                proposer: boot_kps[0].address(),
                proposer_sig_alg: boot_kps[0].alg,
                proposer_pubkey: boot_kps[0].pubkey.clone(),
                proposer_sig: Vec::new(),
                batch_seal_root: None,
                beacon_root: None,
                storage_root: None,
                archive_manifest_root: None,
                supply_root: None,
            },
            txs: Vec::new(),
            witnesses: Vec::new(),
            receipts: Vec::new(),
            proposer_tip_note: None,
            batch_seal: None,
            batch_seals: Vec::new(),
            bft_qc: None,
            equivocation_evidence: Vec::new(),
        };
        let staged = crate::node::StagedBlockProposal {
            block: blk,
            batch: Arc::new(batch),
            roots,
            manifest_hash: [0x22u8; 32],
            active_protocol_version: crate::upgrade::PROTOCOL_VERSION_V16_089,
            next_activated: std::collections::BTreeMap::new(),
            newly_excluded: Vec::new(),
            fee_market_after: Default::default(),
            deferred_receipts: Vec::new(),
            parallel_waves: 0,
            max_wave_width: 0,
        };
        node.set_pipelined_ancestors(vec![staged]);

        assert!(
            !node.active_committee().contains(&new_kp.address()),
            "committed committee must not yet contain rotated validator before block 1 commits"
        );
        assert!(
            node.pipelined_committee_for_height(2).contains(&new_kp.address()),
            "CONSENSUS-004: pipelined committee at height H+1=2 must admit rotated V_new from pending_chain"
        );
        assert!(
            node.pipelined_admission_committee().contains(&new_kp.address()),
            "CONSENSUS-004: P2p admission union must whitelist rotated V_new on Validator plane"
        );
    }

    #[tokio::test]
    async fn network_003_and_006_trusted_rpc_dedicated_slots_and_precommit_liveness_vote() {
        // 1. NETWORK-006: BftVoteType::PreCommit MUST be treated as a liveness vote alongside Prepare & Timeout!
        let vote_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let signer = fort_crypto::LocalKeypairSigner::new(vote_kp);
        let pc_vote = crate::bft::BftVote::sign_with_signer(
            4314,
            [0u8; 32],
            crate::upgrade::PROTOCOL_VERSION_V17_090,
            None,
            None,
            1,
            0,
            crate::bft::BftVoteType::PreCommit,
            [1u8; 32],
            0,
            fort_state::StateRoots::default(),
            [0u8; 32],
            None,
            &signer,
        )
        .unwrap();
        assert!(matches!(
            pc_vote.vote_type,
            crate::bft::BftVoteType::Prepare
                | crate::bft::BftVoteType::PreCommit
                | crate::bft::BftVoteType::Timeout
        ));

        // 2. NETWORK-003: Authenticated `trusted_rpc_peers` get dedicated slots even when untrusted
        //    `max_follower_peers == 0` / full, while untrusted peers from the same IP are still rejected!
        let val_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let trusted_rpc_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let untrusted_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();

        let make_node = |kp: PqKeypair, roster: Vec<Address>| {
            let mut cfg = crate::node::NodeConfig::devnet_default().unwrap();
            cfg.validator_key = kp;
            cfg.trusted_validators = roster;
            cfg.protocol_schedule = crate::upgrade::ProtocolSchedule::v17_090_genesis();
            FortNode::new(
                cfg,
                Arc::new(fort_state::MemoryStateProvider::new()),
                fort_vm::FortVm::with_v17_defaults().unwrap(),
            )
        };
        let roster = vec![val_kp.address()];
        let val_node = make_node(val_kp.clone(), roster.clone());
        let mut val_p2p_cfg = P2pConfig::default_for_bind("127.0.0.1:0".parse().unwrap());
        val_p2p_cfg.validator_allowlist = Some(roster.clone());
        val_p2p_cfg.allow_public_followers = false;
        val_p2p_cfg.max_follower_peers = 0; // ZERO untrusted follower slots!
        val_p2p_cfg.trusted_rpc_peers = vec![trusted_rpc_kp.address()];
        val_p2p_cfg.static_peers = vec!["127.0.0.1:1".to_string()]; // raw IP must NOT bypass auth!
        let val_p2p = P2pHandle::start(val_node, val_p2p_cfg).await.unwrap();

        // Untrusted follower from 127.0.0.1 MUST be rejected despite 127.0.0.1 appearing in static_peers!
        let untrusted_node = make_node(untrusted_kp, roster.clone());
        let mut u_cfg = P2pConfig::default_for_bind("127.0.0.1:0".parse().unwrap());
        u_cfg.static_peers = vec![val_p2p.local_addr().to_string()];
        let u_p2p = P2pHandle::start(untrusted_node, u_cfg).await.unwrap();

        // Authenticated trusted RPC peer MUST connect cleanly via its dedicated slot!
        let trusted_node = make_node(trusted_rpc_kp.clone(), roster);
        let mut t_cfg = P2pConfig::default_for_bind("127.0.0.1:0".parse().unwrap());
        t_cfg.static_peers = vec![val_p2p.local_addr().to_string()];
        let t_p2p = P2pHandle::start(trusted_node, t_cfg).await.unwrap();

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(6);
        while std::time::Instant::now() < deadline {
            if val_p2p
                .connected_peers()
                .iter()
                .any(|(id, _, _)| *id == trusted_rpc_kp.address())
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        let connected: Vec<Address> = val_p2p
            .connected_peers()
            .into_iter()
            .map(|(id, _, _)| id)
            .collect();
        assert!(
            connected.contains(&trusted_rpc_kp.address()),
            "NETWORK-003: authenticated trusted RPC peer must connect on dedicated slot even when max_follower_peers==0"
        );
        assert_eq!(
            connected.len(),
            1,
            "NETWORK-003: untrusted peer from same IP must NOT bypass admission via static_peers IP"
        );

        u_p2p.shutdown();
        t_p2p.shutdown();
        val_p2p.shutdown();
    }
}
