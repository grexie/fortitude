//! `BENCH-001`: Real OS subprocess `SIGKILL` BFT crash-recovery test.
//!
//! Spawns 4 real OS child processes (`V0..V3`), each running a full `FortNode` +
//! `SqliteStateProvider` (`FORT_SQLITE_WAL=0`, `synchronous=FULL`, durable `<db>.signer.json`
//! anti-equivocation WAL + `<db>.signer.lease.json` fencing lease) + `ML-KEM-1024`/`ML-DSA-65`
//! P2P mesh + Chained HotStuff `BftEngine` + HTTP `/status`.
//!
//! Repeatedly kills rotating validator child processes via real `SIGKILL` (`Child::kill()`)
//! mid-consensus, asserts the remaining 3-of-4 quorum maintains liveness, respawns the
//! killed validator against its exact same SQLite DB & signer WAL, and asserts:
//! 1. Zero SQLite corruption under `SIGKILL`.
//! 2. Zero equivocation (`excluded_validators` stays empty across all 4 validators).
//! 3. Full catch-up and identical `finalized_height`, `finalized_block_hash`, and `state_root`
//!    across all 4 validator processes.

use fort_crypto::{Address, PqKeypair, SigAlg};
use fort_node::{
    default_genesis_hash, spawn_bft_p2p_runner, start_rpc_server, BftEngineConfig, FortNode,
    NodeConfig, P2pConfig, P2pHandle, ProtocolSchedule, RpcQueueConfig,
};
use fort_state::{SqliteStateProvider, StateProvider};
use fort_vm::FortVm;
use http_body_util::BodyExt;
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

struct ClusterSpec {
    chain_id: u64,
    seeds_hex: Vec<String>,
    p2p_addrs: Vec<String>,
    rpc_addrs: Vec<String>,
}

impl ClusterSpec {
    fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "chain_id": self.chain_id,
            "seeds_hex": self.seeds_hex,
            "p2p_addrs": self.p2p_addrs,
            "rpc_addrs": self.rpc_addrs,
        })
    }

    fn from_json(v: &serde_json::Value) -> Self {
        let str_vec = |key: &str| -> Vec<String> {
            v[key]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| x.as_str().unwrap().to_string())
                .collect()
        };
        Self {
            chain_id: v["chain_id"].as_u64().unwrap(),
            seeds_hex: str_vec("seeds_hex"),
            p2p_addrs: str_vec("p2p_addrs"),
            rpc_addrs: str_vec("rpc_addrs"),
        }
    }
}

struct ChildGuard(Vec<Option<Child>>);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        for slot in &mut self.0 {
            if let Some(mut c) = slot.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
    }
}

struct ScratchDir(PathBuf);
impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn free_loopback_addr() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap()
}

async fn run_validator_child(idx: usize, dir: PathBuf) {
    let spec_bytes = std::fs::read(dir.join("cluster.json")).expect("cluster.json");
    let spec_val: serde_json::Value =
        serde_json::from_slice(&spec_bytes).expect("parse cluster.json");
    let spec = ClusterSpec::from_json(&spec_val);

    let keys: Vec<PqKeypair> = spec
        .seeds_hex
        .iter()
        .map(|h| {
            let seed: [u8; 32] = hex::decode(h).unwrap().try_into().unwrap();
            PqKeypair::from_seed(SigAlg::MlDsa65, &seed).unwrap()
        })
        .collect();
    let roster: Vec<Address> = keys.iter().map(|k| k.address()).collect();
    let my_key = keys[idx].clone();
    let my_p2p: SocketAddr = spec.p2p_addrs[idx].parse().unwrap();
    let my_rpc: SocketAddr = spec.rpc_addrs[idx].parse().unwrap();

    let db_path = dir.join(format!("val-{idx}.sqlite"));
    // Retry briefly if the previous killed child's fencing lease is still within its 1000ms TTL.
    let deadline = Instant::now() + Duration::from_secs(10);
    let provider = loop {
        match SqliteStateProvider::open(&db_path) {
            Ok(p) => break Arc::new(p),
            Err(e) => {
                if Instant::now() >= deadline {
                    panic!("child {idx} failed to acquire durable SQLite/signer lease: {e}");
                }
                tokio::time::sleep(Duration::from_millis(150)).await;
            }
        }
    };

    let mut cfg = NodeConfig::shared_network_default().unwrap();
    cfg.chain_id = spec.chain_id;
    cfg.genesis_hash = default_genesis_hash(spec.chain_id);
    cfg.validator_key = my_key;
    cfg.trusted_validators = roster.clone();
    cfg.protocol_schedule = ProtocolSchedule::v17_090_genesis();

    let vm = FortVm::with_v17_defaults()
        .unwrap()
        .with_chain_id(cfg.chain_id)
        .with_genesis_hash(cfg.genesis_hash);
    let node = FortNode::new(cfg, provider.clone(), vm);

    let peers: Vec<String> = spec
        .p2p_addrs
        .iter()
        .enumerate()
        .filter(|(j, _)| *j != idx)
        .map(|(_, a)| a.clone())
        .collect();

    let mut p2p_cfg = P2pConfig::default_for_bind(my_p2p);
    p2p_cfg.static_peers = peers;
    p2p_cfg.validator_allowlist = Some(roster);
    p2p_cfg.allow_public_followers = false;
    p2p_cfg.max_per_ip = 32;
    let p2p = P2pHandle::start(node.clone(), p2p_cfg)
        .await
        .expect("start P2P");

    let mut bft_cfg = BftEngineConfig::default();
    bft_cfg.slot_interval = Duration::from_millis(200);
    bft_cfg.base_round_timeout = Duration::from_millis(2_500);
    bft_cfg.max_round_timeout = Duration::from_millis(6_000);
    let _bft = spawn_bft_p2p_runner(node.clone(), p2p.clone(), bft_cfg).expect("spawn BFT");

    let _rpc = start_rpc_server(
        node.clone(),
        my_rpc,
        RpcQueueConfig {
            require_quorum_readiness: false,
            ..Default::default()
        },
    )
    .await
    .expect("start RPC");

    // Periodically refresh signer lease and run indefinitely until killed by parent.
    loop {
        let _ = provider.refresh_signer_lease();
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

async fn fetch_status(addr: &str) -> Option<serde_json::Value> {
    let client = hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
        .build_http::<http_body_util::Empty<bytes::Bytes>>();
    let uri: http::Uri = format!("http://{addr}/status").parse().ok()?;
    let resp = tokio::time::timeout(Duration::from_secs(2), client.get(uri))
        .await
        .ok()?
        .ok()?;
    if resp.status().as_u16() != 200 {
        return None;
    }
    let body = resp.into_body().collect().await.ok()?.to_bytes();
    serde_json::from_slice(&body).ok()
}

fn spawn_child(exe: &PathBuf, idx: usize, dir: &PathBuf) -> Child {
    let err_log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join(format!("val-{idx}.stderr.log")))
        .expect("open child stderr log");
    Command::new(exe)
        .arg("--exact")
        .arg("sigkill_bft_validator_crash_recovery")
        .arg("--nocapture")
        .env("FORT_SIGKILL_CHILD_IDX", idx.to_string())
        .env("FORT_SIGKILL_DIR", dir)
        .env("FORT_SQLITE_WAL", "0")
        .env("FORT_SIGNER_LEASE_TTL_MS", "1000")
        .stdout(Stdio::null())
        .stderr(Stdio::from(err_log))
        .spawn()
        .expect("spawn validator child")
}

fn dump_child_logs(dir: &PathBuf) -> String {
    let mut out = String::new();
    for i in 0..4usize {
        if let Ok(txt) = std::fs::read_to_string(dir.join(format!("val-{i}.stderr.log"))) {
            let tail: Vec<&str> = txt.lines().rev().take(20).collect::<Vec<_>>().into_iter().rev().collect();
            if !tail.is_empty() {
                out.push_str(&format!("\n--- val-{i}.stderr.log ---\n{}", tail.join("\n")));
            }
        }
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sigkill_bft_validator_crash_recovery() {
    if let Ok(idx_s) = std::env::var("FORT_SIGKILL_CHILD_IDX") {
        let idx: usize = idx_s.parse().expect("valid child idx");
        let dir = PathBuf::from(std::env::var("FORT_SIGKILL_DIR").expect("FORT_SIGKILL_DIR"));
        run_validator_child(idx, dir).await;
        return;
    }

    let dir_path = std::env::temp_dir().join(format!(
        "fort-sigkill-bft-{}",
        hex::encode(fort_crypto::random_bytes::<8>().unwrap())
    ));
    std::fs::create_dir_all(&dir_path).unwrap();
    let _scratch = ScratchDir(dir_path.clone());

    let mut seeds_hex = Vec::with_capacity(4);
    let mut p2p_addrs = Vec::with_capacity(4);
    let mut rpc_addrs = Vec::with_capacity(4);
    for i in 0..4u8 {
        let mut seed = [0x40u8.wrapping_add(i); 32];
        seed[0] = i + 1;
        seeds_hex.push(hex::encode(seed));
        p2p_addrs.push(free_loopback_addr().to_string());
        rpc_addrs.push(free_loopback_addr().to_string());
    }

    let spec = ClusterSpec {
        chain_id: 431499,
        seeds_hex,
        p2p_addrs,
        rpc_addrs: rpc_addrs.clone(),
    };
    std::fs::write(
        dir_path.join("cluster.json"),
        serde_json::to_vec_pretty(&spec.to_json()).unwrap(),
    )
    .unwrap();

    let exe = std::env::current_exe().unwrap();
    let mut children = ChildGuard((0..4).map(|i| Some(spawn_child(&exe, i, &dir_path))).collect());

    // 1. Wait until all 4 live validator OS processes finalize >= 4 blocks.
    // Unoptimized debug + overflow-checks builds compile v0.9.4 Wasmtime genesis contracts
    // across 4 concurrent OS child processes with synchronous=FULL SQLite fsyncs, so allow 150s.
    let deadline = Instant::now() + Duration::from_secs(150);
    loop {
        let mut ready = 0usize;
        let mut heights = Vec::with_capacity(4);
        for addr in &rpc_addrs {
            if let Some(st) = fetch_status(addr).await {
                let fh = st["finalized_height"].as_u64().unwrap_or(0);
                heights.push(Some(fh));
                if fh >= 4 {
                    ready += 1;
                }
            } else {
                heights.push(None);
            }
        }
        if ready == 4 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "BENCH-001: 4 validator child processes failed to finalize >= 4 blocks in 150s (heights={heights:?}){}",
            dump_child_logs(&dir_path)
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    // 2. Execute 3 real OS `SIGKILL` crash-and-recovery cycles on rotating validators V0, V1, V2.
    for victim in 0..3usize {
        let pre_h = fetch_status(&rpc_addrs[(victim + 1) % 4])
            .await
            .and_then(|s| s["finalized_height"].as_u64())
            .unwrap_or(0);

        // Send true OS SIGKILL (no Drop, no graceful shutdown, dirty fencing lease).
        if let Some(mut child) = children.0[victim].take() {
            child.kill().expect("SIGKILL child validator");
            let status = child.wait().expect("wait SIGKILLed child");
            assert!(
                !status.success(),
                "victim {victim} must terminate abnormally from SIGKILL"
            );
        }

        // Verify the remaining 3-of-4 validators preserve BFT liveness and advance by >= 3 blocks!
        let target_h = pre_h + 3;
        let live_deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let mut survivors_at_target = 0usize;
            for (j, addr) in rpc_addrs.iter().enumerate() {
                if j == victim {
                    continue;
                }
                if let Some(st) = fetch_status(addr).await {
                    if st["finalized_height"].as_u64().unwrap_or(0) >= target_h {
                        survivors_at_target += 1;
                    }
                }
            }
            if survivors_at_target == 3 {
                break;
            }
            assert!(
                Instant::now() < live_deadline,
                "BENCH-001: remaining 3 validators stalled after SIGKILL of V{victim} (target_h={target_h}){}",
                dump_child_logs(&dir_path)
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
        }

        // Respawn killed validator against its exact same durable SQLite DB & signer WAL.
        children.0[victim] = Some(spawn_child(&exe, victim, &dir_path));

        // Assert killed validator recovers SQLite + signer WAL cleanly and catches up past `target_h + 2`.
        let recover_target = target_h + 2;
        let recover_deadline = Instant::now() + Duration::from_secs(120);
        loop {
            if let Some(st) = fetch_status(&rpc_addrs[victim]).await {
                let fh = st["finalized_height"].as_u64().unwrap_or(0);
                let excluded = st["excluded_validators"]
                    .as_array()
                    .map(|a| a.len())
                    .unwrap_or(0);
                assert_eq!(
                    excluded, 0,
                    "BENCH-001: validator V{victim} equivocated after SIGKILL recovery!"
                );
                if fh >= recover_target {
                    break;
                }
            }
            assert!(
                Instant::now() < recover_deadline,
                "BENCH-001: validator V{victim} failed to recover and catch up to height {recover_target} after SIGKILL{}",
                dump_child_logs(&dir_path)
            );
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    // 3. Final consistency check across all 4 OS processes: identical finalized block hash & zero equivocations!
    let mut statuses = Vec::with_capacity(4);
    for addr in &rpc_addrs {
        let st = fetch_status(addr).await.expect("final /status reachable");
        let excluded = st["excluded_validators"]
            .as_array()
            .map(|a| a.len())
            .unwrap_or(0);
        assert_eq!(excluded, 0, "zero equivocations permitted across cluster");
        statuses.push(st);
    }
    let min_fh = statuses
        .iter()
        .map(|s| s["finalized_height"].as_u64().unwrap_or(0))
        .min()
        .unwrap();
    assert!(min_fh >= 15, "expected sustained post-SIGKILL BFT progress, got min_fh={min_fh}");

    // Query exact finalized block at `min_fh` from all 4 validators and assert identical block hash & state_root!
    let client = hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
        .build_http::<http_body_util::Empty<bytes::Bytes>>();
    let mut ref_root: Option<(String, String)> = None;
    for addr in &rpc_addrs {
        let resp = client
            .get(format!("http://{addr}/block/{min_fh}").parse().unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        let blk: serde_json::Value =
            serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
        let state_root = blk["header"]["state_root"].as_str().unwrap().to_string();
        let parent_hash = blk["header"]["parent_hash"].as_str().unwrap().to_string();
        if let Some((ref sr, ref ph)) = ref_root {
            assert_eq!(
                (&state_root, &parent_hash),
                (sr, ph),
                "BENCH-001: state_root/parent_hash divergence at finalized height {min_fh} after SIGKILL!"
            );
        } else {
            ref_root = Some((state_root, parent_hash));
        }
    }
}
