//! Internal-Only Prometheus Metrics Exporter (`v0.6.0`).
//!
//! Serves Prometheus text exposition format `0.0.4` strictly on an explicit opt-in internal
//! `--metrics-bind` listener (e.g. `127.0.0.1:9100`), NEVER mounted on the public JSON-RPC port (`:8545`).

use crate::bft_engine::BftRuntimeStats;
use crate::node::FortNode;
use crate::p2p_net::P2pStats;
use anyhow::Result;
use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{oneshot, Semaphore};

/// Maximum concurrent in-flight connections accepted by the internal Prometheus endpoint (`[D-HIGH-03]`).
const MAX_METRICS_CONCURRENT_CONNS: usize = 32;

pub struct MetricsServerHandle {
    local_addr: SocketAddr,
    bft_stats: Arc<OnceLock<Arc<BftRuntimeStats>>>,
    p2p_stats: Arc<OnceLock<Arc<P2pStats>>>,
    shutdown: Option<oneshot::Sender<()>>,
    join: Option<tokio::task::JoinHandle<()>>,
}

impl MetricsServerHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Late-binds BFT consensus telemetry after initial bootstrap completes (`[NEW-M1]`).
    pub fn attach_bft_stats(&self, stats: Arc<BftRuntimeStats>) {
        let _ = self.bft_stats.set(stats);
    }

    /// Late-binds P2P mesh telemetry after the P2P listener starts (`[NEW-M1]`).
    pub fn attach_p2p_stats(&self, stats: Arc<P2pStats>) {
        let _ = self.p2p_stats.set(stats);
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

/// Renders complete Prometheus `0.0.4` text metrics for the running node, BFT engine, and P2P mesh.
pub fn render_prometheus_metrics(
    node: &FortNode,
    bft_stats: Option<&BftRuntimeStats>,
    p2p_stats: Option<&P2pStats>,
) -> String {
    let mut out = String::with_capacity(4096);
    let height = node.latest_height();
    let fin_h = node.finalized_height();
    let proto = node
        .active_protocol_params(height.saturating_add(1))
        .protocol_version;
    let cidx = node.certificate_index().unwrap_or_default();
    let certs_complete = if fin_h == 0
        || (cidx.first == Some(1) && cidx.last == Some(cidx.count) && cidx.count >= fin_h)
    {
        1u64
    } else {
        0u64
    };
    let hist_complete = u64::from(node.is_history_complete());
    let active_vals = node.active_committee().len();
    let excl_vals = node.excluded_validators().len();
    let quorum = node.quorum_threshold_for_height(height.saturating_add(1));
    let fencing_token = node
        .provider()
        .signer_fencing_info()
        .map(|(_, tok)| tok)
        .unwrap_or(0);

    let _ = writeln!(out, "# HELP fort_chain_height Latest committed block height.");
    let _ = writeln!(out, "# TYPE fort_chain_height gauge");
    let _ = writeln!(out, "fort_chain_height {height}");
    let _ = writeln!(out, "# HELP fort_finalized_height Latest finalized block height.");
    let _ = writeln!(out, "# TYPE fort_finalized_height gauge");
    let _ = writeln!(out, "fort_finalized_height {fin_h}");
    let _ = writeln!(out, "# HELP fort_active_protocol_version Active consensus protocol version.");
    let _ = writeln!(out, "# TYPE fort_active_protocol_version gauge");
    let _ = writeln!(out, "fort_active_protocol_version {proto}");
    let _ = writeln!(out, "# HELP fort_certificates_count Persisted finality certificates count.");
    let _ = writeln!(out, "# TYPE fort_certificates_count gauge");
    let _ = writeln!(out, "fort_certificates_count {}", cidx.count);
    let _ = writeln!(out, "# HELP fort_certificates_complete 1 if contiguous finality certificates exist from block 1.");
    let _ = writeln!(out, "# TYPE fort_certificates_complete gauge");
    let _ = writeln!(out, "fort_certificates_complete {certs_complete}");
    let _ = writeln!(out, "# HELP fort_history_complete 1 if local block history is complete from block 1.");
    let _ = writeln!(out, "# TYPE fort_history_complete gauge");
    let _ = writeln!(out, "fort_history_complete {hist_complete}");
    let _ = writeln!(out, "# HELP fort_bft_active_validators Active non-excluded validator committee size.");
    let _ = writeln!(out, "# TYPE fort_bft_active_validators gauge");
    let _ = writeln!(out, "fort_bft_active_validators {active_vals}");
    let _ = writeln!(out, "# HELP fort_bft_excluded_validators Excluded equivocating validators count.");
    let _ = writeln!(out, "# TYPE fort_bft_excluded_validators gauge");
    let _ = writeln!(out, "fort_bft_excluded_validators {excl_vals}");
    let _ = writeln!(out, "# HELP fort_bft_quorum_threshold Required validator quorum threshold.");
    let _ = writeln!(out, "# TYPE fort_bft_quorum_threshold gauge");
    let _ = writeln!(out, "fort_bft_quorum_threshold {quorum}");
    let _ = writeln!(out, "# HELP fort_mempool_txs Pending mempool transactions.");
    let _ = writeln!(out, "# TYPE fort_mempool_txs gauge");
    let _ = writeln!(out, "fort_mempool_txs {}", node.mempool_len());
    let _ = writeln!(out, "# HELP fort_mempool_bytes Pending mempool wire bytes.");
    let _ = writeln!(out, "# TYPE fort_mempool_bytes gauge");
    let _ = writeln!(out, "fort_mempool_bytes {}", node.mempool_bytes());
    let _ = writeln!(out, "# HELP fort_signer_durable 1 if durable fenced signer WAL is active.");
    let _ = writeln!(out, "# TYPE fort_signer_durable gauge");
    let _ = writeln!(out, "fort_signer_durable {}", u64::from(node.is_durable_signer()));
    let _ = writeln!(out, "# HELP fort_signer_fencing_token Current cross-host signer lease fencing token.");
    let _ = writeln!(out, "# TYPE fort_signer_fencing_token gauge");
    let _ = writeln!(out, "fort_signer_fencing_token {fencing_token}");

    if let Some(bft) = bft_stats {
        let (bh, br, vc, props, commits, equivs, lat_ms) = bft.snapshot();
        let _ = writeln!(out, "# HELP fort_bft_current_height Current height being decided by the BFT engine.");
        let _ = writeln!(out, "# TYPE fort_bft_current_height gauge");
        let _ = writeln!(out, "fort_bft_current_height {bh}");
        let _ = writeln!(out, "# HELP fort_bft_current_round Current BFT consensus round for the active height.");
        let _ = writeln!(out, "# TYPE fort_bft_current_round gauge");
        let _ = writeln!(out, "fort_bft_current_round {br}");
        let _ = writeln!(out, "# HELP fort_bft_view_changes_total Total BFT view-change round advances.");
        let _ = writeln!(out, "# TYPE fort_bft_view_changes_total counter");
        let _ = writeln!(out, "fort_bft_view_changes_total {vc}");
        let _ = writeln!(out, "# HELP fort_bft_proposals_built_total Total BFT block proposals constructed by this validator.");
        let _ = writeln!(out, "# TYPE fort_bft_proposals_built_total counter");
        let _ = writeln!(out, "fort_bft_proposals_built_total {props}");
        let _ = writeln!(out, "# HELP fort_bft_commits_total Total BFT blocks finalized by this node.");
        let _ = writeln!(out, "# TYPE fort_bft_commits_total counter");
        let _ = writeln!(out, "fort_bft_commits_total {commits}");
        let _ = writeln!(out, "# HELP fort_bft_equivocations_detected_total Total verified equivocation proofs observed.");
        let _ = writeln!(out, "# TYPE fort_bft_equivocations_detected_total counter");
        let _ = writeln!(out, "fort_bft_equivocations_detected_total {equivs}");
        let _ = writeln!(out, "# HELP fort_bft_last_commit_latency_ms Latency in milliseconds to finalize the last BFT block.");
        let _ = writeln!(out, "# TYPE fort_bft_last_commit_latency_ms gauge");
        let _ = writeln!(out, "fort_bft_last_commit_latency_ms {lat_ms}");
    }

    if let Some(p2p) = p2p_stats {
        let _ = writeln!(out, "# HELP fort_p2p_peers_connected Total connected ML-KEM-768 P2P peers.");
        let _ = writeln!(out, "# TYPE fort_p2p_peers_connected gauge");
        let _ = writeln!(out, "fort_p2p_peers_connected {}", p2p.peers_connected.load(Ordering::Relaxed));
        let _ = writeln!(out, "# HELP fort_p2p_validator_peers_connected Connected Validator-plane peers.");
        let _ = writeln!(out, "# TYPE fort_p2p_validator_peers_connected gauge");
        let _ = writeln!(out, "fort_p2p_validator_peers_connected {}", p2p.validator_peers_connected.load(Ordering::Relaxed));
        let _ = writeln!(out, "# HELP fort_p2p_follower_peers_connected Connected PublicFollower-plane peers.");
        let _ = writeln!(out, "# TYPE fort_p2p_follower_peers_connected gauge");
        let _ = writeln!(out, "fort_p2p_follower_peers_connected {}", p2p.follower_peers_connected.load(Ordering::Relaxed));
        let _ = writeln!(out, "# HELP fort_p2p_bytes_tx_total Total encrypted bytes sent over P2P.");
        let _ = writeln!(out, "# TYPE fort_p2p_bytes_tx_total counter");
        let _ = writeln!(out, "fort_p2p_bytes_tx_total {}", p2p.bytes_tx.load(Ordering::Relaxed));
        let _ = writeln!(out, "# HELP fort_p2p_bytes_rx_total Total encrypted bytes received over P2P.");
        let _ = writeln!(out, "# TYPE fort_p2p_bytes_rx_total counter");
        let _ = writeln!(out, "fort_p2p_bytes_rx_total {}", p2p.bytes_rx.load(Ordering::Relaxed));
        let _ = writeln!(out, "# HELP fort_p2p_messages_tx_total Total P2P messages transmitted.");
        let _ = writeln!(out, "# TYPE fort_p2p_messages_tx_total counter");
        let _ = writeln!(out, "fort_p2p_messages_tx_total {}", p2p.messages_tx.load(Ordering::Relaxed));
        let _ = writeln!(out, "# HELP fort_p2p_messages_rx_total Total P2P messages received.");
        let _ = writeln!(out, "# TYPE fort_p2p_messages_rx_total counter");
        let _ = writeln!(out, "fort_p2p_messages_rx_total {}", p2p.messages_rx.load(Ordering::Relaxed));
        let _ = writeln!(out, "# HELP fort_p2p_rekeys_completed_total Total ML-KEM-768 session rekeys completed.");
        let _ = writeln!(out, "# TYPE fort_p2p_rekeys_completed_total counter");
        let _ = writeln!(out, "fort_p2p_rekeys_completed_total {}", p2p.rekeys_completed.load(Ordering::Relaxed));
        let _ = writeln!(out, "# HELP fort_p2p_handshake_failures_total Total failed P2P handshakes.");
        let _ = writeln!(out, "# TYPE fort_p2p_handshake_failures_total counter");
        let _ = writeln!(out, "fort_p2p_handshake_failures_total {}", p2p.handshake_failures.load(Ordering::Relaxed));
        let _ = writeln!(out, "# HELP fort_p2p_peers_banned_total Total peers banned by anti-DoS scoring.");
        let _ = writeln!(out, "# TYPE fort_p2p_peers_banned_total counter");
        let _ = writeln!(out, "fort_p2p_peers_banned_total {}", p2p.peers_banned.load(Ordering::Relaxed));
        let _ = writeln!(out, "# HELP fort_p2p_compact_block_hits_total Total compact block reconstructions satisfied from local mempool.");
        let _ = writeln!(out, "# TYPE fort_p2p_compact_block_hits_total counter");
        let _ = writeln!(out, "fort_p2p_compact_block_hits_total {}", p2p.compact_block_hits.load(Ordering::Relaxed));
        let _ = writeln!(out, "# HELP fort_p2p_compact_block_misses_total Total compact block reconstructions requiring missing tx fetch.");
        let _ = writeln!(out, "# TYPE fort_p2p_compact_block_misses_total counter");
        let _ = writeln!(out, "fort_p2p_compact_block_misses_total {}", p2p.compact_block_misses.load(Ordering::Relaxed));
        let _ = writeln!(out, "# HELP fort_p2p_chunks_reassembled_total Total chunked P2P payloads reassembled.");
        let _ = writeln!(out, "# TYPE fort_p2p_chunks_reassembled_total counter");
        let _ = writeln!(out, "fort_p2p_chunks_reassembled_total {}", p2p.chunks_reassembled.load(Ordering::Relaxed));
    }

    out
}

/// Starts the isolated internal Prometheus HTTP server (`GET /metrics`, `GET /healthz`, `GET /readyz`)
/// with bounded concurrency, strict header read timeouts, and blocking-pool metric rendering (`[D-HIGH-03]`, `[NEW-M1]`).
pub async fn start_metrics_server(
    bind_addr: SocketAddr,
    node: FortNode,
    bft_stats: Option<Arc<BftRuntimeStats>>,
    p2p_stats: Option<Arc<P2pStats>>,
) -> Result<MetricsServerHandle> {
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
    let conn_sem = Arc::new(Semaphore::new(MAX_METRICS_CONCURRENT_CONNS));
    let bft_cell = Arc::new(OnceLock::new());
    if let Some(b) = bft_stats {
        let _ = bft_cell.set(b);
    }
    let p2p_cell = Arc::new(OnceLock::new());
    if let Some(p) = p2p_stats {
        let _ = p2p_cell.set(p);
    }
    let bft_srv = bft_cell.clone();
    let p2p_srv = p2p_cell.clone();

    let join = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                res = listener.accept() => {
                    let (stream, _) = match res {
                        Ok(v) => v,
                        Err(_) => {
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            continue;
                        }
                    };
                    let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
                        drop(stream);
                        continue;
                    };
                    let n = node.clone();
                    let b = bft_srv.clone();
                    let p = p2p_srv.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let io = TokioIo::new(stream);
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let n = n.clone();
                            let b = b.clone();
                            let p = p.clone();
                            async move {
                                let resp = match (req.method(), req.uri().path()) {
                                    (&Method::GET, "/metrics") => {
                                        let render = tokio::time::timeout(
                                            Duration::from_secs(5),
                                            tokio::task::spawn_blocking(move || {
                                                render_prometheus_metrics(
                                                    &n,
                                                    b.get().map(|v| v.as_ref()),
                                                    p.get().map(|v| v.as_ref()),
                                                )
                                            }),
                                        )
                                        .await;
                                        match render {
                                            Ok(Ok(body)) => Response::builder()
                                                .status(StatusCode::OK)
                                                .header("content-type", "text/plain; version=0.0.4; charset=utf-8")
                                                .header("x-content-type-options", "nosniff")
                                                .body(Full::new(Bytes::from(body)))
                                                .unwrap(),
                                            _ => Response::builder()
                                                .status(StatusCode::SERVICE_UNAVAILABLE)
                                                .header("content-type", "text/plain; charset=utf-8")
                                                .header("x-content-type-options", "nosniff")
                                                .body(Full::new(Bytes::from_static(b"metrics render timeout\n")))
                                                .unwrap(),
                                        }
                                    }
                                    (&Method::GET, "/healthz") => Response::builder()
                                        .status(StatusCode::OK)
                                        .header("content-type", "text/plain; charset=utf-8")
                                        .header("x-content-type-options", "nosniff")
                                        .body(Full::new(Bytes::from_static(b"ok\n")))
                                        .unwrap(),
                                    (&Method::GET, "/readyz") => {
                                        if n.latest_height() > 0 {
                                            Response::builder()
                                                .status(StatusCode::OK)
                                                .header("content-type", "text/plain; charset=utf-8")
                                                .header("x-content-type-options", "nosniff")
                                                .body(Full::new(Bytes::from_static(b"ready\n")))
                                                .unwrap()
                                        } else {
                                            Response::builder()
                                                .status(StatusCode::SERVICE_UNAVAILABLE)
                                                .header("content-type", "text/plain; charset=utf-8")
                                                .header("x-content-type-options", "nosniff")
                                                .body(Full::new(Bytes::from_static(b"bootstrapping\n")))
                                                .unwrap()
                                        }
                                    }
                                    _ => Response::builder()
                                        .status(StatusCode::NOT_FOUND)
                                        .header("content-type", "text/plain; charset=utf-8")
                                        .header("x-content-type-options", "nosniff")
                                        .body(Full::new(Bytes::from_static(b"not found\n")))
                                        .unwrap(),
                                };
                                Ok::<_, hyper::Error>(resp)
                            }
                        });
                        let _ = tokio::time::timeout(
                            Duration::from_secs(10),
                            http1::Builder::new()
                                .timer(hyper_util::rt::TokioTimer::new())
                                .header_read_timeout(Duration::from_secs(5))
                                .keep_alive(false)
                                .serve_connection(io, svc),
                        )
                        .await;
                    });
                }
            }
        }
    });

    Ok(MetricsServerHandle {
        local_addr,
        bft_stats: bft_cell,
        p2p_stats: p2p_cell,
        shutdown: Some(shutdown_tx),
        join: Some(join),
    })
}

/// Starts a lightweight temporary health listener on the RPC port while waiting on HTTP
/// `--bootstrap-peers` quorum sync (`[NEW-M1]`).
/// Serves `GET /healthz -> 200 {"ok":true,"status":"bootstrapping"}` and `503` for `/readyz` and all other routes.
pub async fn start_bootstrap_health_probe(
    bind_addr: SocketAddr,
    node: FortNode,
) -> Result<MetricsServerHandle> {
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
    let conn_sem = Arc::new(Semaphore::new(MAX_METRICS_CONCURRENT_CONNS));

    let join = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                res = listener.accept() => {
                    let (stream, _) = match res {
                        Ok(v) => v,
                        Err(_) => {
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            continue;
                        }
                    };
                    let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
                        drop(stream);
                        continue;
                    };
                    let n = node.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let io = TokioIo::new(stream);
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let n = n.clone();
                            async move {
                                let h = n.latest_height();
                                let resp = match (req.method(), req.uri().path()) {
                                    (&Method::GET, "/healthz") => {
                                        let body = format!(
                                            r#"{{"ok":true,"status":"bootstrapping","height":{h}}}"#
                                        );
                                        Response::builder()
                                            .status(StatusCode::OK)
                                            .header("content-type", "application/json")
                                            .header("x-content-type-options", "nosniff")
                                            .body(Full::new(Bytes::from(body)))
                                            .unwrap()
                                    }
                                    _ => {
                                        let body = format!(
                                            r#"{{"ok":false,"status":"bootstrapping","height":{h},"error":"node is still bootstrapping from peers"}}"#
                                        );
                                        Response::builder()
                                            .status(StatusCode::SERVICE_UNAVAILABLE)
                                            .header("content-type", "application/json")
                                            .header("x-content-type-options", "nosniff")
                                            .body(Full::new(Bytes::from(body)))
                                            .unwrap()
                                    }
                                };
                                Ok::<_, hyper::Error>(resp)
                            }
                        });
                        let _ = tokio::time::timeout(
                            Duration::from_secs(5),
                            http1::Builder::new()
                                .timer(hyper_util::rt::TokioTimer::new())
                                .header_read_timeout(Duration::from_secs(3))
                                .keep_alive(false)
                                .serve_connection(io, svc),
                        )
                        .await;
                    });
                }
            }
        }
    });

    Ok(MetricsServerHandle {
        local_addr,
        bft_stats: Arc::new(OnceLock::new()),
        p2p_stats: Arc::new(OnceLock::new()),
        shutdown: Some(shutdown_tx),
        join: Some(join),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::NodeConfig;
    use fort_state::MemoryStateProvider;
    use fort_vm::FortVm;
    use http_body_util::BodyExt;

    #[tokio::test]
    async fn metrics_server_exposes_prometheus_004_format() {
        let cfg = NodeConfig::devnet_default().unwrap();
        let node = FortNode::new(
            cfg,
            Arc::new(MemoryStateProvider::new()),
            FortVm::with_v9_defaults().unwrap(),
        );
        let bft = Arc::new(BftRuntimeStats::default());
        bft.commits.store(7, Ordering::Relaxed);
        let p2p = Arc::new(P2pStats::default());
        p2p.peers_connected.store(3, Ordering::Relaxed);

        let srv = start_metrics_server(
            "127.0.0.1:0".parse().unwrap(),
            node,
            Some(bft),
            Some(p2p),
        )
        .await
        .unwrap();
        let addr = srv.local_addr();
        let client = hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
            .build_http::<Full<Bytes>>();
        let req = Request::builder()
            .uri(format!("http://{addr}/metrics"))
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp = client.request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let text = String::from_utf8(resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
        assert!(text.contains("fort_chain_height 0"));
        assert!(text.contains("fort_bft_commits_total 7"));
        assert!(text.contains("fort_p2p_peers_connected 3"));

        // Verify /healthz (200) and /readyz (503 while height == 0)
        let h_req = Request::builder()
            .uri(format!("http://{addr}/healthz"))
            .body(Full::new(Bytes::new()))
            .unwrap();
        assert_eq!(client.request(h_req).await.unwrap().status(), StatusCode::OK);
        let r_req = Request::builder()
            .uri(format!("http://{addr}/readyz"))
            .body(Full::new(Bytes::new()))
            .unwrap();
        assert_eq!(
            client.request(r_req).await.unwrap().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        srv.shutdown().await;
    }

    #[tokio::test]
    async fn bootstrap_health_probe_and_late_metrics_attach_work() {
        let cfg = NodeConfig::devnet_default().unwrap();
        let node = FortNode::new(
            cfg,
            Arc::new(MemoryStateProvider::new()),
            FortVm::with_v9_defaults().unwrap(),
        );
        let probe = start_bootstrap_health_probe("127.0.0.1:0".parse().unwrap(), node.clone())
            .await
            .unwrap();
        let p_addr = probe.local_addr();
        let client = hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
            .build_http::<Full<Bytes>>();
        let hz = client
            .request(
                Request::builder()
                    .uri(format!("http://{p_addr}/healthz"))
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(hz.status(), StatusCode::OK);
        let rz = client
            .request(
                Request::builder()
                    .uri(format!("http://{p_addr}/readyz"))
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rz.status(), StatusCode::SERVICE_UNAVAILABLE);
        probe.shutdown().await;

        // Verify late-binding of stats onto an already-running metrics server (`[NEW-M1]`).
        let msrv = start_metrics_server("127.0.0.1:0".parse().unwrap(), node, None, None)
            .await
            .unwrap();
        let p2p = Arc::new(P2pStats::default());
        p2p.peers_connected.store(4, Ordering::Relaxed);
        msrv.attach_p2p_stats(p2p);
        let m_resp = client
            .request(
                Request::builder()
                    .uri(format!("http://{}/metrics", msrv.local_addr()))
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = String::from_utf8(m_resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
        assert!(body.contains("fort_p2p_peers_connected 4"));
        msrv.shutdown().await;
    }
}
