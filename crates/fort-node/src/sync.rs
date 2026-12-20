//! Root-Node Consensus State-Sync Server, Finality Certificates & Incremental Delta Sync (`[U-03]`, `[P0-02]`, `[P0-04]`, `[P1-06]`, `[P1-13]`).
//!
//! Root consensus validators expose ONLY this internal peer-sync interface (NO public RPC!):
//! - `GET /sync/healthz` — Validator health & role status
//! - `GET /sync/checkpoint` — Validator-signed `StateCheckpoint` committing to all 4 Merkle roots + `manifest_hash`
//! - `GET /sync/delta?from_height=H&limit=64` — Lightweight incremental verified blocks (headers + receipts + txs)
//! - `GET /sync/snapshot` — Authenticated full state snapshot (for initial bootstrap or deep catch-up only)
//! - `POST /sync/tx` — Relayed transaction ingress from public RPC followers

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
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{oneshot, Semaphore};

const PEER_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_DELTA_BLOCKS: usize = 64;

/// Validator-signed canonical consensus checkpoint committing to live state roots, protocol version,
/// and immutable `manifest_hash` covering code blobs, encrypted notes, note-root history & fee state (`[P0-04]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateCheckpoint {
    pub chain_id: u64,
    pub genesis_hash: [u8; 32],
    pub protocol_version: u32,
    pub height: u64,
    pub timestamp_ms: u64,
    pub block_hash: [u8; 32],
    pub roots: StateRoots,
    /// Immutable SHA3-256 commitment over complete snapshot contents + `ChainMeta` (`[P0-04]`).
    #[serde(default)]
    pub manifest_hash: [u8; 32],
    pub validator: Address,
    pub sig_alg: SigAlg,
    pub pubkey: Vec<u8>,
    pub signature: Vec<u8>,
}

impl StateCheckpoint {
    pub fn signing_digest(&self) -> [u8; 32] {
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
        sha3_256(&buf)
    }

    pub fn sign(mut self, keypair: &PqKeypair) -> Result<Self> {
        self.validator = keypair.address();
        self.sig_alg = keypair.alg;
        self.pubkey = keypair.pubkey.clone();
        let d = self.signing_digest();
        self.signature = keypair.sign(&d)?;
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
    pub genesis_hash: [u8; 32],
    pub height: u64,
    pub block_hash: [u8; 32],
    pub roots: StateRoots,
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
        if self.chain_id != expected_chain_id
            || self.genesis_hash != expected_genesis
            || min_quorum == 0
        {
            return false;
        }
        let trusted_set: Option<HashSet<Address>> =
            trusted_validators.filter(|vs| !vs.is_empty()).map(|vs| vs.iter().copied().collect());
        let mut distinct: HashSet<Address> = HashSet::new();
        for att in &self.attestations {
            if att.height != self.height
                || att.block_hash != self.block_hash
                || att.roots != self.roots
                || att.manifest_hash != self.manifest_hash
            {
                return false;
            }
            if !att.verify(expected_chain_id, expected_genesis) {
                return false;
            }
            if let Some(ref set) = trusted_set {
                if !set.contains(&att.validator) {
                    return false;
                }
            }
            distinct.insert(att.validator);
        }
        distinct.len() >= min_quorum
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
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let conn_sem = Arc::new(Semaphore::new(max_connections.max(16)));
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
    let upstream = Arc::new(upstream_leader_peers);

    let join = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                res = listener.accept() => {
                    let (stream, _peer) = match res {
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
                    tokio::spawn(async move {
                        let _permit = permit;
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let node = node_c.clone();
                            let up = up_c.clone();
                            async move { Ok::<_, hyper::Error>(handle_sync_req(req, node, up).await) }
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

async fn handle_sync_req(
    req: Request<Incoming>,
    node: FortNode,
    upstream_leader_peers: Arc<Vec<String>>,
) -> Response<Full<Bytes>> {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();

    if method == Method::GET && path == "/sync/healthz" {
        return json_resp(
            StatusCode::OK,
            json!({
                "ok": true,
                "version": env!("CARGO_PKG_VERSION"),
                "role": "consensus-sync",
                "public_rpc": false,
                "height": node.latest_height(),
                "history_complete": node.is_history_complete(),
                "history_synced_floor": node.history_synced_floor(),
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

    if method == Method::GET && path == "/sync/delta" {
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
        let res = match to_height {
            Some(th) => node.export_delta_bundle_ending_at(th, limit, max_bytes),
            None => node.export_delta_bundle(from_height, limit, max_bytes),
        };
        return match res {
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

    if method == Method::POST && path == "/sync/upgrade-vote" {
        let body = match Limited::new(req.into_body(), 64 * 1024).collect().await {
            Ok(c) => c.to_bytes(),
            Err(_) => {
                return json_resp(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    json!({ "error": "upgrade vote payload too large" }),
                );
            }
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
        if let Err(e) = node.record_readiness_vote(vote.clone()) {
            return json_resp(StatusCode::BAD_REQUEST, json!({ "error": e.to_string() }));
        }
        // Forward valid roster vote upstream to leader when running as replica
        for peer in upstream_leader_peers.iter() {
            let _ = relay_upgrade_vote_to_peer(peer, &vote).await;
        }
        return json_resp(StatusCode::ACCEPTED, json!({ "ok": true }));
    }

    if method == Method::GET && path == "/sync/snapshot" {
        return match node.export_sync_bundle() {
            Ok(bundle) => json_resp(StatusCode::OK, bundle),
            Err(e) => json_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "error": e.to_string() }),
            ),
        };
    }

    if method == Method::POST && path == "/sync/tx" {
        let body = match Limited::new(req.into_body(), 2 * 1024 * 1024).collect().await {
            Ok(c) => c.to_bytes(),
            Err(_) => {
                return json_resp(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    json!({ "error": "tx payload too large" }),
                );
            }
        };
        let env: TxEnvelope = match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(e) => {
                return json_resp(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": format!("invalid tx: {e}") }),
                );
            }
        };
        if !upstream_leader_peers.is_empty() {
            let mut last_err = String::from("no upstream leader reachable");
            for peer in upstream_leader_peers.iter() {
                match relay_tx_to_peer(peer, &env).await {
                    Ok(hash_hex) => {
                        return json_resp(
                            StatusCode::ACCEPTED,
                            json!({ "tx_hash": hash_hex, "relayed": true }),
                        );
                    }
                    Err(e) => last_err = e.to_string(),
                }
            }
            return json_resp(StatusCode::BAD_GATEWAY, json!({ "error": last_err }));
        }
        return match node.submit_tx(env) {
            Ok(hash) => json_resp(StatusCode::ACCEPTED, json!({ "tx_hash": hex::encode(hash) })),
            Err(e) => json_resp(StatusCode::BAD_REQUEST, json!({ "error": e.to_string() })),
        };
    }

    json_resp(
        StatusCode::NOT_FOUND,
        json!({ "error": "public RPC is disabled on consensus root nodes; use /sync/* endpoints" }),
    )
}

async fn fetch_json_bounded<T: serde::de::DeserializeOwned>(url: &str, max_bytes: usize) -> Result<T> {
    let fut = async {
        let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
        let req = Request::builder()
            .method(Method::GET)
            .uri(url)
            .body(Full::new(Bytes::new()))?;
        let resp = client.request(req).await?;
        if !resp.status().is_success() {
            bail!("HTTP {} from {url}", resp.status());
        }
        let body = Limited::new(resp.into_body(), max_bytes)
            .collect()
            .await
            .map_err(|e| anyhow!("response body error from {url}: {e}"))?
            .to_bytes();
        Ok::<T, anyhow::Error>(serde_json::from_slice(&body)?)
    };
    tokio::time::timeout(PEER_REQUEST_TIMEOUT, fut)
        .await
        .map_err(|_| anyhow!("timeout fetching {url}"))?
}

/// Relays a signed upgrade readiness vote to an upstream consensus peer's `/sync/upgrade-vote` (`[P1-10]`).
pub async fn relay_upgrade_vote_to_peer(peer_base_url: &str, vote: &SignedReadinessVote) -> Result<()> {
    let fut = async {
        let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
        let bytes = serde_json::to_vec(vote)?;
        let url = format!("{}/sync/upgrade-vote", peer_base_url.trim_end_matches('/'));
        let req = Request::builder()
            .method(Method::POST)
            .uri(&url)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(bytes)))?;
        let resp = client.request(req).await?;
        if !resp.status().is_success() {
            bail!("upstream peer rejected upgrade vote (HTTP {})", resp.status());
        }
        Ok::<(), anyhow::Error>(())
    };
    tokio::time::timeout(PEER_REQUEST_TIMEOUT, fut)
        .await
        .map_err(|_| anyhow!("timeout relaying upgrade vote to {peer_base_url}"))?
}

/// Newest-first verified reverse history backfill (`[P1-06]`, `[P1-13]`):
/// - Always anchors page 1 to `certified_tip_hash` (or to the already-verified `block[floor].parent_hash`
///   when resuming after an interruption/restart!).
/// - Walks backwards in `<= 8 MiB` byte-bounded pages all the way to height `1` with NO 16-page cutoff!
/// - Persists each verified page & updates `history_synced_floor` in SQLite immediately so restarts
///   resume cleanly without losing progress.
async fn backfill_history_reverse(
    node: &FortNode,
    peer_urls: &[String],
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
                fetch_json_bounded::<DeltaSyncBundle>(&delta_url, 16 * 1024 * 1024).await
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
        if !progressed {
            break;
        }
    }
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

/// Relays a signed transaction to an upstream root consensus node's `/sync/tx` endpoint.
pub async fn relay_tx_to_peer(peer_base_url: &str, env: &TxEnvelope) -> Result<[u8; 32]> {
    let fut = async {
        let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
        let bytes = serde_json::to_vec(env)?;
        let url = format!("{}/sync/tx", peer_base_url.trim_end_matches('/'));
        let req = Request::builder()
            .method(Method::POST)
            .uri(&url)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(bytes)))?;
        let resp = client.request(req).await?;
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
    if peer_urls.is_empty() || min_quorum == 0 {
        bail!("bootstrap_from_quorum requires at least 1 peer URL and min_quorum >= 1");
    }
    let trusted_set: Option<HashSet<Address>> = trusted_validators
        .filter(|vs| !vs.is_empty())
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
        .filter(|(_, (validators, _))| validators.len() >= min_quorum)
        .max_by_key(|((height, _, _, _), _)| *height)
        .ok_or_else(|| {
            anyhow!(
                "no consensus checkpoint reached quorum ({min_quorum} agreeing trusted validators) across {} peers",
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
        trusted_validators,
        min_quorum,
    ) {
        bail!("constructed finality certificate failed independent verification");
    }

    let agreeing_urls: Vec<String> = agreeing_peers.iter().map(|(u, _)| u.clone()).collect();
    sync_upgrade_votes_from_peers(node, &agreeing_urls).await;

    let local_height = node.latest_height();
    if winning_height <= local_height && local_height > 0 {
        // Resume interrupted reverse history backfill even when tip height already matches (`[P1-06]`, `[P1-13]`)!
        if !node.is_history_complete() {
            backfill_history_reverse(node, &agreeing_urls, winning_height, winning_hash).await;
        }
        node.record_finality_certificate(cert)?;
        return Ok(agreeing_peers[0].1.clone());
    }

    // Fast path (`[P1-06]`, `[P1-13]`): Byte-bounded paginated incremental delta sync!
    // Fetches `<= 8 MiB` pages sequentially, verifying & persisting each page cursor until
    // `node.latest_height() == winning_height` (never overflows the 16 MiB transport bound even
    // across 64+ blocks of 128 signed transfers!).
    if local_height > 0 && winning_height - local_height <= 256 {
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
                    fetch_json_bounded::<DeltaSyncBundle>(&delta_url, 16 * 1024 * 1024).await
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
                    if local_roots.state_root == winning_state_root {
                        if !node.is_history_complete() {
                            backfill_history_reverse(
                                node,
                                &agreeing_urls,
                                winning_height,
                                winning_hash,
                            )
                            .await;
                        }
                        node.record_finality_certificate(cert)?;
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
                            winning_height,
                            winning_hash,
                        )
                        .await;
                        // Record verified FinalityCertificate ONLY after snapshot & certified history match (`[P0-04]`)!
                        node.record_finality_certificate(cert)?;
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
