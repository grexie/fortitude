//! Root-Node Consensus State-Sync Server & 2/3+ Quorum Bootstrap (`[U-03]`).
//!
//! Root consensus validators expose ONLY this internal peer-sync interface (NO public RPC!),
//! enabling:
//! 1. New low-RAM Fargate nodes to query a consensus quorum of root peers, verify validator
//!    ML-DSA signatures, download the verified `FullStateSnapshot` (recomputing all 4 Merkle
//!    roots locally!), and begin mining from `height + 1` with ZERO historical block replay.
//! 2. Dedicated public rate-limited RPC nodes to stay in sync with root consensus nodes and
//!    relay signed user transactions without exposing root validators to public RPC traffic.

use crate::node::FortNode;
use crate::types::TxEnvelope;
use anyhow::{anyhow, bail, Result};
use bytes::Bytes;
use fort_crypto::{sha3_256, verify_signature, Address, PqKeypair, SigAlg};
use fort_state::{FullStateSnapshot, StateRoots};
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
use tokio::net::TcpListener;
use tokio::sync::{oneshot, Semaphore};

/// Validator-signed canonical consensus checkpoint committing to live state roots & protocol version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateCheckpoint {
    pub chain_id: u64,
    pub genesis_hash: [u8; 32],
    pub protocol_version: u32,
    pub height: u64,
    pub timestamp_ms: u64,
    pub block_hash: [u8; 32],
    pub roots: StateRoots,
    pub validator: Address,
    pub sig_alg: SigAlg,
    pub pubkey: Vec<u8>,
    pub signature: Vec<u8>,
}

impl StateCheckpoint {
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(280);
        buf.extend_from_slice(b"fort:ckpt:v1:");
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

/// Bundle returned by `GET /sync/snapshot`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateSyncBundle {
    pub checkpoint: StateCheckpoint,
    pub snapshot: FullStateSnapshot,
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
/// Serves ONLY `/sync/healthz`, `/sync/checkpoint`, `/sync/snapshot`, and `/sync/tx`
/// (public JSON-RPC endpoints are strictly NOT mounted on root validator nodes!).
pub async fn start_sync_server(
    node: FortNode,
    bind_addr: SocketAddr,
    max_connections: usize,
) -> Result<SyncServerHandle> {
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let conn_sem = Arc::new(Semaphore::new(max_connections.max(16)));
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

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
                    tokio::spawn(async move {
                        let _permit = permit;
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let node = node_c.clone();
                            async move { Ok::<_, hyper::Error>(handle_sync_req(req, node).await) }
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

async fn handle_sync_req(req: Request<Incoming>, node: FortNode) -> Response<Full<Bytes>> {
    let method = req.method().clone();
    let path = req.uri().path().to_string();

    if method == Method::GET && path == "/sync/healthz" {
        return json_resp(
            StatusCode::OK,
            json!({
                "ok": true,
                "role": "consensus-sync",
                "public_rpc": false,
                "height": node.latest_height(),
                "validator": node.validator_address().to_bech32m(),
            }),
        );
    }

    if method == Method::GET && path == "/sync/checkpoint" {
        return match node.signed_checkpoint() {
            Ok(ckpt) => json_resp(StatusCode::OK, ckpt),
            Err(e) => json_resp(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": e.to_string() })),
        };
    }

    if method == Method::GET && path == "/sync/snapshot" {
        return match node.export_sync_bundle() {
            Ok(bundle) => json_resp(StatusCode::OK, bundle),
            Err(e) => json_resp(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": e.to_string() })),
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
                return json_resp(StatusCode::BAD_REQUEST, json!({ "error": format!("invalid tx: {e}") }));
            }
        };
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

async fn fetch_json<T: serde::de::DeserializeOwned>(url: &str) -> Result<T> {
    let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
    let req = Request::builder()
        .method(Method::GET)
        .uri(url)
        .body(Full::new(Bytes::new()))?;
    let resp = client.request(req).await?;
    if !resp.status().is_success() {
        bail!("HTTP {} from {url}", resp.status());
    }
    let body = resp.into_body().collect().await?.to_bytes();
    Ok(serde_json::from_slice(&body)?)
}

/// Relays a signed transaction to an upstream root consensus node's `/sync/tx` endpoint.
pub async fn relay_tx_to_peer(peer_base_url: &str, env: &TxEnvelope) -> Result<[u8; 32]> {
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
    let body = resp.into_body().collect().await?.to_bytes();
    if !status.is_success() {
        bail!(
            "upstream sync peer rejected tx (HTTP {status}): {}",
            String::from_utf8_lossy(&body)
        );
    }
    Ok(env.tx_hash())
}

/// Bootstraps a fresh `FortNode` from a consensus quorum of root peers (`[U-03]`):
/// 1. Queries `GET /sync/checkpoint` across all `peer_urls`.
/// 2. Verifies each peer's ML-DSA signature & optional `trusted_validators` membership.
/// 3. Requires at least `min_quorum` distinct validators to agree on `(height, block_hash, state_root)`.
/// 4. Downloads `GET /sync/snapshot` from an agreeing peer, independently recomputes ALL 4 Merkle
///    roots (`accounts_root`, `note_root`, `nullifier_root`, `state_root`), hydrates `node`,
///    and advances `node` to `height` so it can immediately start mining from `height + 1`!
pub async fn bootstrap_from_quorum(
    node: &FortNode,
    peer_urls: &[String],
    trusted_validators: Option<&[Address]>,
    min_quorum: usize,
) -> Result<StateCheckpoint> {
    if peer_urls.is_empty() || min_quorum == 0 {
        bail!("bootstrap_from_quorum requires at least 1 peer URL and min_quorum >= 1");
    }
    let trusted_set: Option<HashSet<Address>> =
        trusted_validators.map(|vs| vs.iter().copied().collect());

    let mut valid_ckpts: Vec<(String, StateCheckpoint)> = Vec::new();
    for url in peer_urls {
        let ep = format!("{}/sync/checkpoint", url.trim_end_matches('/'));
        match fetch_json::<StateCheckpoint>(&ep).await {
            Ok(ckpt) => {
                if !ckpt.verify(node.chain_id(), node.genesis_hash()) {
                    tracing::warn!("ignoring invalid checkpoint signature from {url}");
                    continue;
                }
                if let Some(ref set) = trusted_set {
                    if !set.contains(&ckpt.validator) {
                        tracing::warn!("ignoring checkpoint from untrusted validator {}", ckpt.validator.to_bech32m());
                        continue;
                    }
                }
                valid_ckpts.push((url.clone(), ckpt));
            }
            Err(e) => {
                tracing::warn!("failed to fetch checkpoint from {url}: {e}");
            }
        }
    }

    // Group verified checkpoints by `(height, block_hash, state_root)` counting distinct validators!
    type ConsensusKey = (u64, [u8; 32], [u8; 32]);
    let mut tallies: HashMap<ConsensusKey, (HashSet<Address>, Vec<(String, StateCheckpoint)>)> =
        HashMap::new();
    for (url, ckpt) in valid_ckpts {
        let key = (ckpt.height, ckpt.block_hash, ckpt.roots.state_root);
        let entry = tallies.entry(key).or_default();
        if entry.0.insert(ckpt.validator) {
            entry.1.push((url, ckpt));
        }
    }

    // Pick the highest height that reached `>= min_quorum` distinct validator signatures.
    let winner = tallies
        .into_iter()
        .filter(|(_, (validators, _))| validators.len() >= min_quorum)
        .max_by_key(|((height, _, _), _)| *height)
        .ok_or_else(|| {
            anyhow!(
                "no consensus checkpoint reached quorum ({min_quorum} agreeing validators) across {} peers",
                peer_urls.len()
            )
        })?;

    let ((winning_height, _, _), (_, agreeing_peers)) = winner;
    if winning_height <= node.latest_height() && node.latest_height() > 0 {
        if let Some((_, ckpt)) = agreeing_peers.first() {
            return Ok(ckpt.clone());
        }
    }
    let mut last_err = anyhow!("all agreeing peers failed snapshot verification");
    for (peer_url, ckpt) in agreeing_peers {
        let snap_url = format!("{}/sync/snapshot", peer_url.trim_end_matches('/'));
        match fetch_json::<StateSyncBundle>(&snap_url).await {
            Ok(bundle) => {
                if bundle.checkpoint.roots != ckpt.roots
                    || bundle.checkpoint.height != ckpt.height
                    || bundle.checkpoint.block_hash != ckpt.block_hash
                {
                    last_err = anyhow!("peer {peer_url} snapshot checkpoint diverged from quorum");
                    continue;
                }
                match node.hydrate_from_verified_snapshot(bundle.snapshot, ckpt.clone()) {
                    Ok(()) => return Ok(ckpt),
                    Err(e) => {
                        last_err = e;
                        continue;
                    }
                }
            }
            Err(e) => {
                last_err = e;
            }
        }
    }
    Err(last_err)
}
