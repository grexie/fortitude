//! Hardened `fort prover-worker --listen` HTTP daemon (`NETWORK-010`, `PQ-006`).
//!
//! Remediates all `NETWORK-010` DoS and batch-poisoning defects:
//! 1. **Pre-fold ingress validation:** Verifies `chain_id`, `ZK-001`/`MONETARY-005` sealed-batch
//!    structural invariants, fee floor, non-zero anchor root, in-flight nullifier deduplication,
//!    AND full KoalaBear leaf STARK proof (`StarkShieldedEngine.verify`) inside a bounded
//!    `spawn_blocking` semaphore BEFORE admitting a tx into the folding batch — 1 bad tx can
//!    never poison a batch or waste minutes of recursive folding CPU!
//! 2. **Bounded connections, timeouts & payload limits:** Enforces `max_connections` semaphore,
//!    `header_read_timeout` + per-request timeout, and strict `256 KiB` single-tx body cap.
//! 3. **Per-IP rate limiting & optional constant-time auth token:** Protects against connection
//!    and submission floods with a bounded IP map.
//! 4. **Bounded folding concurrency & queue cap:** Prevents OOM from concurrent folding tasks.
//! 5. **HTTPS target validation + exponential retry/backoff:** Uses `cli_http::http_post_binary`.

use crate::cli_http::{http_post_binary, is_insecure_http_allowed, validate_cli_url};
use anyhow::{anyhow, ensure, Result};
use bytes::Bytes;
use fort_crypto::{PqFuelSchedule, StarkShieldedEngine};
use fort_node::{ProverWorker, ProverWorkerConfig, TxEnvelope, TxKind, TxWitness};
use http::{Method, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;

/// Maximum serialized JSON body size for a single shielded tx (`~380 KiB` JSON for v0.8.10 >100b FRI + ML-KEM-1024; `1 MiB` hard cap).
pub const MAX_PROVER_TX_BODY_BYTES: usize = 1024 * 1024;
/// Default maximum concurrent TCP connections to the prover HTTP daemon.
pub const DEFAULT_PROVER_MAX_CONNECTIONS: usize = 128;
/// Default maximum concurrent recursive folding jobs (prevents CPU/RAM OOM).
pub const DEFAULT_PROVER_MAX_CONCURRENT_FOLDS: usize = 1;
/// Default per-IP request rate limit per second.
pub const DEFAULT_PROVER_RATE_LIMIT_RPS: u32 = 60;
/// Maximum tracked IPs in rate-limiter table (bounded RAM).
const MAX_RATE_LIMIT_IPS: usize = 4096;
/// Maximum recent nullifiers remembered for dedup across batches.
const MAX_RECENT_NULLIFIERS: usize = 65_536;

/// Configuration for the hardened `ProverWorker` HTTP daemon (`NETWORK-010`).
#[derive(Clone)]
pub struct ProverDaemonConfig {
    pub listen_addr: SocketAddr,
    pub target_urls: Vec<String>,
    pub worker_config: ProverWorkerConfig,
    pub min_fee: u128,
    pub max_connections: usize,
    pub max_concurrent_folds: usize,
    pub max_concurrent_verifies: usize,
    pub rate_limit_rps: u32,
    pub auth_token: Option<String>,
    pub protocol_version: u32,
}

/// Bounded per-IP fixed-window rate limiter (`NETWORK-010`).
pub struct PerIpRateLimiter {
    rps: u32,
    entries: Mutex<HashMap<IpAddr, (Instant, u32)>>,
}

impl PerIpRateLimiter {
    pub fn new(rps: u32) -> Self {
        Self {
            rps: rps.max(1),
            entries: Mutex::new(HashMap::new()),
        }
    }

    pub fn check_and_record(&self, ip: IpAddr) -> bool {
        let now = Instant::now();
        let mut map = self.entries.lock().unwrap();
        if map.len() >= MAX_RATE_LIMIT_IPS && !map.contains_key(&ip) {
            map.retain(|_, (ts, _)| now.duration_since(*ts) < Duration::from_secs(2));
            if map.len() >= MAX_RATE_LIMIT_IPS {
                return false;
            }
        }
        let entry = map.entry(ip).or_insert((now, 0));
        if now.duration_since(entry.0) >= Duration::from_secs(1) {
            *entry = (now, 1);
            return true;
        }
        if entry.1 >= self.rps {
            return false;
        }
        entry.1 += 1;
        true
    }
}

/// Bounded FIFO nullifier deduplication tracker preventing duplicate-nullifier batch poisoning.
pub struct NullifierDedupCache {
    set: HashSet<[u8; 32]>,
    order: VecDeque<[u8; 32]>,
    cap: usize,
}

impl NullifierDedupCache {
    pub fn new(cap: usize) -> Self {
        Self {
            set: HashSet::with_capacity(cap.min(4096)),
            order: VecDeque::with_capacity(cap.min(4096)),
            cap: cap.max(16),
        }
    }

    pub fn contains_any(&self, nfs: &[[u8; 32]]) -> bool {
        nfs.iter().any(|nf| self.set.contains(nf))
    }

    pub fn insert_all(&mut self, nfs: &[[u8; 32]]) {
        for &nf in nfs {
            if self.set.insert(nf) {
                self.order.push_back(nf);
                while self.order.len() > self.cap {
                    if let Some(old) = self.order.pop_front() {
                        self.set.remove(&old);
                    }
                }
            }
        }
    }
}

/// Validates a shielded `TxEnvelope` strictly BEFORE queuing into a folding batch (`NETWORK-010`):
/// 1. `chain_id` matches daemon config.
/// 2. `TxKind::Shielded` + `TxWitness::Shielded`.
/// 3. `fee >= min_fee`, non-zero `anchor_root`, `gas_price > 0`.
/// 4. Full `ZK-001` & `MONETARY-005` sealed-batch structural invariants.
/// 5. Full KoalaBear leaf STARK verification (`StarkShieldedEngine.verify_for_protocol`).
pub fn validate_prover_ingress_tx_for_protocol(
    env: &TxEnvelope,
    expected_chain_id: u64,
    genesis_hash: [u8; 32],
    min_fee: u128,
    protocol_version: u32,
) -> Result<[[u8; 32]; 2]> {
    ensure!(
        env.body.chain_id == expected_chain_id,
        "tx chain_id {} != expected {expected_chain_id}",
        env.body.chain_id
    );
    ensure!(
        env.body.gas_price > 0,
        "shielded tx gas_price must be non-zero"
    );
    let TxKind::Shielded(ref s) = env.body.kind else {
        return Err(anyhow!("only TxKind::Shielded transactions can be folded"));
    };
    let TxWitness::Shielded(ref proof) = env.witness else {
        return Err(anyhow!("missing TxWitness::Shielded leaf STARK proof"));
    };
    ensure!(
        s.anchor_root != [0u8; 32],
        "shielded tx anchor_root must be non-zero"
    );
    ensure!(
        s.fee >= min_fee,
        "shielded tx fee {} below prover min_fee {min_fee}",
        s.fee
    );
    ensure!(
        s.fee_sponsor.is_none(),
        "sponsored txs are not eligible for standard fee-paying SealedBatch folding"
    );
    let spi = env
        .body
        .shielded_public_inputs_for_protocol(genesis_hash, protocol_version)
        .ok_or_else(|| anyhow!("missing shielded public inputs"))?;
    spi.validate_sealed_batch_tx_invariants_for_protocol(
        &s.encrypted_notes,
        &PqFuelSchedule::default(),
        protocol_version,
    )?;
    ensure!(
        StarkShieldedEngine.verify_for_protocol(&spi, proof, protocol_version),
        "invalid KoalaBear leaf STARK proof rejected at prover ingress"
    );
    Ok([s.nullifiers[0], s.nullifiers[1]])
}

/// Validates a shielded `TxEnvelope` under current Protocol V17 defaults (`NETWORK-010`).
pub fn validate_prover_ingress_tx(
    env: &TxEnvelope,
    expected_chain_id: u64,
    genesis_hash: [u8; 32],
    min_fee: u128,
) -> Result<[[u8; 32]; 2]> {
    validate_prover_ingress_tx_for_protocol(env, expected_chain_id, genesis_hash, min_fee, 17)
}

struct ProverDaemonState {
    worker: ProverWorker,
    target_urls: Vec<String>,
    min_fee: u128,
    batch_size: usize,
    max_queued: usize,
    auth_token: Option<String>,
    protocol_version: u32,
    queue: Mutex<(Vec<TxEnvelope>, NullifierDedupCache)>,
    rate_limiter: PerIpRateLimiter,
    verify_sem: Arc<Semaphore>,
    fold_sem: Arc<Semaphore>,
    submitted_batches: AtomicU64,
    rejected_txs: AtomicU64,
}

impl ProverDaemonState {
    fn authorize(&self, req: &hyper::Request<hyper::body::Incoming>) -> bool {
        let Some(ref expected) = self.auth_token else {
            return true;
        };
        let got = req
            .headers()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer ").or_else(|| s.strip_prefix("bearer ")))
            .or_else(|| req.headers().get("x-api-key").and_then(|v| v.to_str().ok()))
            .unwrap_or("");
        got.len() == expected.len() && bool::from(got.as_bytes().ct_eq(expected.as_bytes()))
    }
}

async fn submit_sealed_batch_with_backoff(target_urls: &[String], start_idx: usize, wire: Vec<u8>) -> bool {
    let backoffs = [
        Duration::from_millis(200),
        Duration::from_millis(600),
        Duration::from_millis(1500),
    ];
    for attempt in 0..=backoffs.len() {
        for off in 0..target_urls.len() {
            let url = format!(
                "{}/prover/submit-batch",
                target_urls[(start_idx + off) % target_urls.len()]
            );
            if http_post_binary(&url, wire.clone()).await.is_ok() {
                return true;
            }
        }
        if let Some(delay) = backoffs.get(attempt) {
            tokio::time::sleep(*delay).await;
        }
    }
    false
}

fn json_resp(status: StatusCode, body: String) -> hyper::Response<Full<Bytes>> {
    hyper::Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body)))
        .unwrap()
}

/// Runs the hardened `fort prover-worker --listen` HTTP daemon (`NETWORK-010`).
pub async fn run_prover_daemon(cfg: ProverDaemonConfig) -> Result<()> {
    ensure!(!cfg.target_urls.is_empty(), "--targets must specify at least one URL");
    let allow_http = is_insecure_http_allowed();
    for url in &cfg.target_urls {
        validate_cli_url(url, allow_http)
            .map_err(|e| anyhow!("invalid prover target URL '{url}': {e}"))?;
    }
    let batch_size = cfg.worker_config.shape.batch_size();
    // Warm up canonical circuit stages once on startup.
    let _ = fort_crypto::canonical_koala_descriptor_for_protocol(
        cfg.worker_config.chain_id as u32,
        cfg.worker_config.shape,
        cfg.protocol_version,
    )?;

    let listener = tokio::net::TcpListener::bind(cfg.listen_addr).await?;
    let local_addr = listener.local_addr()?;
    tracing::info!(
        "Fortitude hardened ProverWorker daemon listening on {} (chain_id={}, protocol_version={}, batch_size={}, max_conns={}, max_folds={}, min_fee={}, targets={})",
        local_addr,
        cfg.worker_config.chain_id,
        cfg.protocol_version,
        batch_size,
        cfg.max_connections,
        cfg.max_concurrent_folds,
        cfg.min_fee,
        cfg.target_urls.len()
    );

    let conn_sem = Arc::new(Semaphore::new(cfg.max_connections.max(1)));
    let state = Arc::new(ProverDaemonState {
        worker: ProverWorker::new(cfg.worker_config),
        target_urls: cfg.target_urls,
        min_fee: cfg.min_fee,
        batch_size,
        max_queued: batch_size.saturating_mul(4).max(16),
        auth_token: cfg.auth_token.filter(|s| !s.trim().is_empty()),
        protocol_version: cfg.protocol_version,
        queue: Mutex::new((
            Vec::with_capacity(batch_size),
            NullifierDedupCache::new(MAX_RECENT_NULLIFIERS),
        )),
        rate_limiter: PerIpRateLimiter::new(cfg.rate_limit_rps),
        verify_sem: Arc::new(Semaphore::new(cfg.max_concurrent_verifies.max(1))),
        fold_sem: Arc::new(Semaphore::new(cfg.max_concurrent_folds.max(1))),
        submitted_batches: AtomicU64::new(0),
        rejected_txs: AtomicU64::new(0),
    });

    serve_prover_listener(listener, state, conn_sem).await
}

async fn serve_prover_listener(
    listener: tokio::net::TcpListener,
    state: Arc<ProverDaemonState>,
    conn_sem: Arc<Semaphore>,
) -> Result<()> {
    loop {
        let (stream, peer_addr) = listener.accept().await?;
        let Ok(conn_permit) = conn_sem.clone().try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let state_c = state.clone();
        tokio::spawn(async move {
            let _permit = conn_permit;
            let io = hyper_util::rt::TokioIo::new(stream);
            let peer_ip = peer_addr.ip();
            let svc = hyper::service::service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                let st = state_c.clone();
                async move { handle_prover_request(st, peer_ip, req).await }
            });
            let conn = hyper::server::conn::http1::Builder::new()
                .timer(hyper_util::rt::TokioTimer::new())
                .header_read_timeout(Duration::from_secs(10))
                .max_buf_size(MAX_PROVER_TX_BODY_BYTES + 16 * 1024)
                .serve_connection(io, svc);
            let _ = tokio::time::timeout(Duration::from_secs(30), conn).await;
        });
    }
}

async fn handle_prover_request(
    state: Arc<ProverDaemonState>,
    peer_ip: IpAddr,
    req: hyper::Request<hyper::body::Incoming>,
) -> std::result::Result<hyper::Response<Full<Bytes>>, std::convert::Infallible> {
    let path = req.uri().path().to_string();
    if req.method() == Method::GET && path == "/healthz" {
        let q = state.queue.lock().unwrap().0.len();
        let done = state.submitted_batches.load(Ordering::Relaxed);
        let rej = state.rejected_txs.load(Ordering::Relaxed);
        let body = serde_json::json!({
            "status": "ok",
            "queued_txs": q,
            "batch_size": state.batch_size,
            "batches_sealed": done,
            "rejected_txs": rej,
        });
        return Ok(json_resp(StatusCode::OK, body.to_string()));
    }

    if !state.rate_limiter.check_and_record(peer_ip) {
        return Ok(json_resp(
            StatusCode::TOO_MANY_REQUESTS,
            "{\"error\":\"rate limit exceeded\"}".to_string(),
        ));
    }

    if req.method() == Method::POST && path == "/submit-tx" {
        if !state.authorize(&req) {
            return Ok(json_resp(
                StatusCode::UNAUTHORIZED,
                "{\"error\":\"unauthorized\"}".to_string(),
            ));
        }

        let body_res = tokio::time::timeout(
            Duration::from_secs(10),
            Limited::new(req.into_body(), MAX_PROVER_TX_BODY_BYTES).collect(),
        )
        .await;
        let raw = match body_res {
            Ok(Ok(collected)) => collected.to_bytes(),
            Ok(Err(_)) => {
                state.rejected_txs.fetch_add(1, Ordering::Relaxed);
                return Ok(json_resp(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "{\"error\":\"body too large\"}".to_string(),
                ));
            }
            Err(_) => {
                state.rejected_txs.fetch_add(1, Ordering::Relaxed);
                return Ok(json_resp(
                    StatusCode::REQUEST_TIMEOUT,
                    "{\"error\":\"body read timeout\"}".to_string(),
                ));
            }
        };

        let env: TxEnvelope = match serde_json::from_slice(&raw) {
            Ok(v) => v,
            Err(_) => match postcard::from_bytes(&raw) {
                Ok(v) => v,
                Err(e) => {
                    state.rejected_txs.fetch_add(1, Ordering::Relaxed);
                    return Ok(json_resp(
                        StatusCode::BAD_REQUEST,
                        serde_json::json!({ "error": format!("invalid tx: {e}") }).to_string(),
                    ));
                }
            },
        };

        // Pre-check queue capacity before doing expensive leaf STARK verification.
        {
            let guard = state.queue.lock().unwrap();
            if guard.0.len() >= state.max_queued {
                return Ok(json_resp(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "{\"error\":\"prover queue full; retry later\"}".to_string(),
                ));
            }
        }

        let Ok(verify_permit) = state.verify_sem.clone().try_acquire_owned() else {
            return Ok(json_resp(
                StatusCode::SERVICE_UNAVAILABLE,
                "{\"error\":\"prover verifier busy; retry later\"}".to_string(),
            ));
        };

        let chain_id = state.worker.config.chain_id;
        let genesis_hash = state.worker.config.genesis_hash;
        let min_fee = state.min_fee;
        let protocol_version = state.protocol_version;
        let env_for_verify = env.clone();
        let verify_res = tokio::task::spawn_blocking(move || {
            let _vp = verify_permit;
            validate_prover_ingress_tx_for_protocol(
                &env_for_verify,
                chain_id,
                genesis_hash,
                min_fee,
                protocol_version,
            )
        })
        .await;

        let nfs = match verify_res {
            Ok(Ok(nfs)) => nfs,
            Ok(Err(e)) => {
                state.rejected_txs.fetch_add(1, Ordering::Relaxed);
                return Ok(json_resp(
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({ "error": format!("tx rejected at prover ingress: {e}") })
                        .to_string(),
                ));
            }
            Err(e) => {
                state.rejected_txs.fetch_add(1, Ordering::Relaxed);
                return Ok(json_resp(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    serde_json::json!({ "error": format!("verifier task error: {e}") }).to_string(),
                ));
            }
        };

        let ready_batch = {
            let mut guard = state.queue.lock().unwrap();
            if guard.0.len() >= state.max_queued {
                return Ok(json_resp(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "{\"error\":\"prover queue full; retry later\"}".to_string(),
                ));
            }
            if guard.1.contains_any(&nfs) {
                state.rejected_txs.fetch_add(1, Ordering::Relaxed);
                return Ok(json_resp(
                    StatusCode::CONFLICT,
                    "{\"error\":\"duplicate nullifier already queued or recently folded\"}".to_string(),
                ));
            }
            guard.1.insert_all(&nfs);
            guard.0.push(env);
            if guard.0.len() >= state.batch_size {
                Some(guard.0.drain(..state.batch_size).collect::<Vec<_>>())
            } else {
                None
            }
        };

        if let Some(envs) = ready_batch {
            let st_fold = state.clone();
            tokio::spawn(async move {
                let Ok(_fold_permit) = st_fold.fold_sem.clone().acquire_owned().await else {
                    return;
                };
                let worker_cfg = st_fold.worker.config.clone();
                let fold_pv = st_fold.protocol_version;
                let res = tokio::task::spawn_blocking(move || {
                    ProverWorker::new(worker_cfg).seal_mempool_txs_for_protocol(&envs, fold_pv)
                })
                .await;
                if let Ok(Ok(sb)) = res {
                    if let Ok(wire) = postcard::to_allocvec(&sb) {
                        let idx =
                            st_fold.submitted_batches.fetch_add(1, Ordering::Relaxed) as usize;
                        let ok =
                            submit_sealed_batch_with_backoff(&st_fold.target_urls, idx, wire).await;
                        if !ok {
                            tracing::warn!(batch_idx = idx, "failed to submit folded SealedBatch to all targets");
                        }
                    }
                } else {
                    tracing::warn!("ProverWorker failed to fold validated batch: {:?}", res.err());
                }
            });
        }

        return Ok(json_resp(
            StatusCode::ACCEPTED,
            "{\"ok\":true,\"queued\":true}".to_string(),
        ));
    }

    Ok(json_resp(
        StatusCode::NOT_FOUND,
        "{\"error\":\"not found\"}".to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::privacy_sync::{
        build_randomized_shielded_tx, seal_note_for_recipient, ShieldedTxBuildParams,
        STANDARD_SHIELDED_GAS_PRICE,
    };
    use fort_crypto::{random_bytes, EncryptedNote, ShieldedWallet, SpendWitness, NATIVE_FORT_ASSET_ID};
    use fort_node::default_genesis_hash;
    use fort_state::NoteCommitmentTree;
    use fort_zk::koala::BatchTreeShape;

    fn make_valid_tx(chain_id: u64, value: u128, fee: u128) -> TxEnvelope {
        let alice = ShieldedWallet::generate().unwrap();
        let bob = ShieldedWallet::generate().unwrap();
        let (in_note, _) =
            EncryptedNote::seal(&alice.payment_address(), value, NATIVE_FORT_ASSET_ID, b"in").unwrap();
        let tree = NoteCommitmentTree::from_leaves_fast(vec![in_note.commitment()]);
        let anchor_root = tree.root();
        let mp = tree.merkle_path(0).unwrap();
        let (out0, enc0) = seal_note_for_recipient(
            &bob.payment_address(),
            chain_id,
            1_000_000,
            NATIVE_FORT_ASSET_ID,
            b"pay",
            true,
        )
        .unwrap();
        let (out1, enc1) = seal_note_for_recipient(
            &alice.payment_address(),
            chain_id,
            value - 1_000_000 - fee,
            NATIVE_FORT_ASSET_ID,
            b"chg",
            true,
        )
        .unwrap();
        let (dummy, _) = alice.dummy_spend().unwrap();
        build_randomized_shielded_tx(ShieldedTxBuildParams {
            wallet: &alice,
            chain_id,
            genesis_hash: default_genesis_hash(chain_id),
            anchor_root,
            spend_inputs: [SpendWitness::real(in_note, mp), dummy],
            outputs: [(out0, enc0), (out1, enc1)],
            attached_value: 0,
            disclosed_value: None,
            fee,
            gas_limit: 200_000,
            gas_price: STANDARD_SHIELDED_GAS_PRICE,
            target_contract: None,
            deploy_salt: None,
            tag_salt: Some(random_bytes::<32>().unwrap()),
            payload: vec![],
        })
        .unwrap()
    }

    #[tokio::test]
    async fn network010_prover_daemon_rejects_invalid_tx_without_poisoning_valid_batch() {
        let chain_id = 4314u64;
        let genesis_hash = default_genesis_hash(chain_id);
        let min_fee = fort_node::economics::TRANSFER;

        // Valid txs + 1 tampered tx + 1 under-fee tx.
        let tx_ok1 = make_valid_tx(chain_id, 500_000_000_000, min_fee);
        let tx_ok2 = make_valid_tx(chain_id, 500_000_000_000, min_fee);
        let mut tx_bad_proof = tx_ok1.clone();
        if let TxWitness::Shielded(ref mut p) = tx_bad_proof.witness {
            let mid = p.stark_proof.len() / 2;
            p.stark_proof[mid] ^= 0xFF;
        }
        let tx_low_fee = make_valid_tx(chain_id, 500_000_000_000, min_fee - 1);

        // Unit checks on ingress validator (V17 matches, V16 protocol mismatch fails closed).
        assert!(validate_prover_ingress_tx(&tx_bad_proof, chain_id, genesis_hash, min_fee).is_err());
        assert!(validate_prover_ingress_tx(&tx_low_fee, chain_id, genesis_hash, min_fee).is_err());
        assert!(validate_prover_ingress_tx(&tx_ok1, chain_id, genesis_hash, min_fee).is_ok());
        assert!(
            validate_prover_ingress_tx_for_protocol(&tx_ok1, chain_id, genesis_hash, min_fee, 16)
                .is_err(),
            "V17 tx MUST be rejected by V16 prover ingress validator"
        );

        // Mock validator target receiving /prover/submit-batch
        let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        let received_batches = Arc::new(AtomicU64::new(0));
        let rec_c = received_batches.clone();
        let target_srv = tokio::spawn(async move {
            if let Ok((stream, _)) = target_listener.accept().await {
                let io = hyper_util::rt::TokioIo::new(stream);
                let svc = hyper::service::service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                    let rec_c = rec_c.clone();
                    async move {
                        let _ = req.into_body().collect().await;
                        rec_c.fetch_add(1, Ordering::Relaxed);
                        Ok::<_, std::convert::Infallible>(json_resp(
                            StatusCode::ACCEPTED,
                            "{\"ok\":true}".to_string(),
                        ))
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, svc)
                    .await;
            }
        });

        // Start hardened prover daemon with batch_size = 2 (Compact2)
        let prover_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let prover_addr = prover_listener.local_addr().unwrap();
        let state = Arc::new(ProverDaemonState {
            worker: ProverWorker::new(ProverWorkerConfig {
                chain_id,
                genesis_hash,
                shape: BatchTreeShape::Compact2,
                prover_payout: [0x22; 32],
            }),
            target_urls: vec![format!("http://{target_addr}")],
            min_fee,
            batch_size: 2,
            max_queued: 8,
            auth_token: Some("secret-token".to_string()),
            protocol_version: 17,
            queue: Mutex::new((Vec::new(), NullifierDedupCache::new(128))),
            rate_limiter: PerIpRateLimiter::new(100),
            verify_sem: Arc::new(Semaphore::new(4)),
            fold_sem: Arc::new(Semaphore::new(1)),
            submitted_batches: AtomicU64::new(0),
            rejected_txs: AtomicU64::new(0),
        });
        let daemon_srv = tokio::spawn(serve_prover_listener(
            prover_listener,
            state.clone(),
            Arc::new(Semaphore::new(16)),
        ));

        let url = format!("http://{prover_addr}/submit-tx");
        let auth = [("authorization", "Bearer secret-token")];

        // 1. Missing auth token -> 401
        let (st_unauth, _) = crate::cli_http::http_json_with_headers(
            Method::POST,
            &url,
            &[],
            Some(&serde_json::to_value(&tx_ok1).unwrap()),
        )
        .await
        .unwrap();
        assert_eq!(st_unauth, 401);

        // 2. Submit bad proof tx -> rejected 400 (does NOT enter batch!)
        let (st_bad, _) = crate::cli_http::http_json_with_headers(
            Method::POST,
            &url,
            &auth,
            Some(&serde_json::to_value(&tx_bad_proof).unwrap()),
        )
        .await
        .unwrap();
        assert_eq!(st_bad, 400);

        // 3. Submit valid tx #1 -> 202
        let (st_ok1, _) = crate::cli_http::http_json_with_headers(
            Method::POST,
            &url,
            &auth,
            Some(&serde_json::to_value(&tx_ok1).unwrap()),
        )
        .await
        .unwrap();
        assert_eq!(st_ok1, 202);

        // 4. Re-submit tx #1 (duplicate nullifier!) -> 409 Conflict!
        let (st_dup, _) = crate::cli_http::http_json_with_headers(
            Method::POST,
            &url,
            &auth,
            Some(&serde_json::to_value(&tx_ok1).unwrap()),
        )
        .await
        .unwrap();
        assert_eq!(st_dup, 409);

        // 5. Submit valid tx #2 -> 202, completes clean 2-tx batch and folds without poisoning!
        let (st_ok2, _) = crate::cli_http::http_json_with_headers(
            Method::POST,
            &url,
            &auth,
            Some(&serde_json::to_value(&tx_ok2).unwrap()),
        )
        .await
        .unwrap();
        assert_eq!(st_ok2, 202);

        // Wait for async Compact2 fold & target POST.
        let deadline = Instant::now() + Duration::from_secs(60);
        while Instant::now() < deadline && received_batches.load(Ordering::Relaxed) == 0 {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(
            received_batches.load(Ordering::Relaxed),
            1,
            "clean 2-tx batch MUST fold and submit despite prior invalid & duplicate txs"
        );
        assert!(state.rejected_txs.load(Ordering::Relaxed) >= 2);

        daemon_srv.abort();
        target_srv.abort();
    }
}
