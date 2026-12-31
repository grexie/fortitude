//! Local service withdrawal with independent stores and fresh identities.
//! This does not simulate EFS, ALB, VPC or a physical zone failure.
mod transfers;
use fort_crypto::{PqKeypair, ShieldedWallet, SigAlg};
use fort_node::{
    bootstrap_from_quorum, default_genesis_hash, start_rpc_server, start_sync_server, FortNode,
    NodeConfig, ProtocolSchedule, RpcQueueConfig,
};
use fort_state::{SqliteStateProvider, StateProvider};
use fort_vm::FortVm;
use futures::StreamExt;
use http_body_util::BodyExt;
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn local() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

fn open(path: &Path, cfg: &NodeConfig) -> (FortNode, Arc<SqliteStateProvider>) {
    let store = Arc::new(SqliteStateProvider::open(path).unwrap());
    let node = FortNode::new(cfg.clone(), store.clone(), FortVm::with_defaults().unwrap());
    (node, store)
}

async fn get(addr: SocketAddr, path: &str, code: u16) -> serde_json::Value {
    let client = hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
        .build_http::<http_body_util::Empty<bytes::Bytes>>();
    let r = client
        .get(format!("http://{addr}/{path}").parse().unwrap())
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), code, "{path}");
    if code == 429 {
        assert_eq!(r.headers()["retry-after"], "60");
    }
    serde_json::from_slice(&r.into_body().collect().await.unwrap().to_bytes()).unwrap()
}

async fn probe_under_quota(node: &FortNode) {
    let srv = start_rpc_server(
        node.clone(),
        local(),
        RpcQueueConfig {
            require_quorum_readiness: true,
            trusted_proxy_networks: vec!["10.0.0.0/24".parse().unwrap()],
            max_burst_per_client: 1,
            burst_window_ms: 60000,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let addr = srv.local_addr();
    get(addr, "status", 200).await;
    get(addr, "status", 429).await;
    get(addr, "economics/preview", 429).await;
    get(addr, "readyz", 200).await;
    get(addr, "healthz", 200).await;
    let client = hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
        .build_http::<http_body_util::Empty<bytes::Bytes>>();
    for (xff, code) in [
        ("192.0.2.1, 10.0.0.1", 200),
        ("192.0.2.2, 10.0.0.1", 200),
        ("192.0.2.9, 192.0.2.1, 10.0.0.1", 429),
    ] {
        let req = http::Request::builder()
            .uri(format!("http://{addr}/status"))
            .header("x-forwarded-for", xff)
            .body(http_body_util::Empty::new())
            .unwrap();
        let resp = client.request(req).await.unwrap();
        assert_eq!(resp.status().as_u16(), code);
        resp.into_body().collect().await.unwrap();
    }
    get(addr, "readyz", 200).await;
    drop(client);
    srv.shutdown().await;
}

async fn certified_event(
    socket: &mut tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
    height: u64,
) {
    let message = tokio::time::timeout(Duration::from_secs(4), socket.next())
        .await
        .expect("missing certified head")
        .unwrap()
        .unwrap();
    let event: serde_json::Value = serde_json::from_str(message.to_text().unwrap()).unwrap();
    assert_eq!(event["height"], height);
    assert_eq!(event["finalized_height"], height);
}

#[tokio::test]
async fn withdraw_each_zone() {
    // The child owns only the throwaway signer store created by this test.
    // Exit without Drop so neither the WAL nor the lease is cleanly released.
    if let Ok(name) = std::env::var("FORT_A18_CHILD") {
        assert!(
            name.starts_with("fort-a18-")
                && name
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() || b"fort-".contains(&b))
        );
        let path = std::env::temp_dir().join(name).join("0.db");
        assert!(path.is_file());
        let store = SqliteStateProvider::open(&path).unwrap();
        assert_eq!(store.refresh_signer_lease().unwrap(), 2);
        std::process::exit(73);
    }
    for lost in 0..3 {
        scenario(lost).await;
    }
}

async fn scenario(lost: usize) {
    let name = format!(
        "fort-a18-{}",
        hex::encode(fort_crypto::random_bytes::<12>().unwrap())
    );
    let root = Scratch(std::env::temp_dir().join(&name));
    std::fs::create_dir(&root.0).unwrap();
    let keys: Vec<_> = (0..6)
        .map(|_| PqKeypair::generate(SigAlg::MlDsa65).unwrap())
        .collect();
    let roster: Vec<_> = keys[..3].iter().map(|k| k.address()).collect();
    let db = |i: usize| root.0.join(format!("{i}.db"));
    let cfg = |i: usize| {
        let mut c = NodeConfig::shared_network_default().unwrap();
        c.chain_id = 4099;
        c.genesis_hash = default_genesis_hash(c.chain_id);
        c.validator_key = keys[i].clone();
        c.trusted_validators = roster.clone();
        c.protocol_schedule = ProtocolSchedule::v5_to_v6_at(2, false);
        c
    };
    let mut roots: Vec<_> = (0..3).map(|i| Some(open(&db(i), &cfg(i)))).collect();
    let legacy_wallet = || {
        let seed = fort_crypto::random_bytes::<32>().unwrap();
        ShieldedWallet::from_master_seed_with_kem(&seed, fort_crypto::KemAlg::MlKem768).unwrap()
    };
    let wallet = legacy_wallet();
    let recipient = legacy_wallet();
    let (b1, snap0, roots0, manifest0) = {
        let a = &roots[0].as_ref().unwrap().0;
        a.mint_genesis_shielded_note(&wallet.payment_address(), 4_000_000_000, b"zone")
            .unwrap();
        let snap0 = a.provider().export_snapshot().unwrap();
        let roots0 = a.state_roots().unwrap();
        let manifest0 = snap0.compute_manifest_hash(&roots0);
        let b1 = a.produce_block_now().await.unwrap();
        (b1, snap0, roots0, manifest0)
    };
    for node in &roots[1..] {
        let n = &node.as_ref().unwrap().0;
        n.provider()
            .import_snapshot_verified(snap0.clone(), roots0.clone(), Some(manifest0))
            .unwrap();
        n.apply_verified_block(b1.clone()).await.unwrap();
    }
    let mut servers = Vec::new();
    let mut peers = Vec::new();
    for node in &roots {
        let n = &node.as_ref().unwrap().0;
        let server = start_sync_server(n.clone(), local(), 32).await.unwrap();
        peers.push(format!("http://{}", server.local_addr()));
        servers.push(Some(server));
    }
    let old = roots[0].as_ref().unwrap().0.signed_checkpoint().unwrap();
    let rpc_cfg = || RpcQueueConfig {
        require_quorum_readiness: true,
        ..Default::default()
    };
    let mut front = vec![];
    for i in 3..6 {
        let (n, _) = open(&db(i), &cfg(i));
        let srv = start_rpc_server(n.clone(), local(), rpc_cfg())
            .await
            .unwrap();
        get(srv.local_addr(), "healthz", 200).await;
        get(srv.local_addr(), "readyz", 503).await;
        get(srv.local_addr(), "status", 503).await;
        assert!(
            bootstrap_from_quorum(&n, &peers[..1], Some(&roster), 1)
                .await
                .is_err(),
            "single-peer sync cert must fail 3-validator quorum"
        );
        assert!(!n.rpc_ready());
        bootstrap_from_quorum(&n, &peers, Some(&roster), 2)
            .await
            .unwrap();
        assert_eq!(get(srv.local_addr(), "readyz", 200).await["height"], 1);
        let preview = get(srv.local_addr(), "economics/preview", 200).await;
        assert_eq!(preview["active"], false);
        assert_eq!(preview["target_chain_id"], 4134);
        assert_eq!(preview["serving_chain_id"], n.chain_id());
        assert_eq!(preview["fees"]["transfer"], "50000000000");
        assert_eq!(preview["fees"]["simple_call"], "100000000000");
        assert_eq!(preview["automatic_repricing"], false);
        assert_eq!(preview["fees"]["example_deploy"], "315536000000");
        get(srv.local_addr(), "faucet/info", 404).await;
        front.push(Some((n, srv)));
    }
    // A live connection budget cannot multiply beyond 120 across the pool.
    let mut pool = Vec::new();
    for (reader, _) in front.iter().flatten() {
        pool.push(start_rpc_server(reader.clone(), local(), RpcQueueConfig {
            max_burst_per_client: 40,
            burst_window_ms: 60_000, // hold the same window for the whole test
            ..rpc_cfg()
        }).await.unwrap());
    }
    for _ in 0..40 {
        for edge in &pool { get(edge.local_addr(), "status", 200).await; }
    }
    for edge in pool {
        get(edge.local_addr(), "status", 429).await;
        get(edge.local_addr(), "readyz", 200).await;
        edge.shutdown().await;
    }
    let start = Instant::now();
    servers[lost].take().unwrap().shutdown().await;
    let former = roots[lost].take().unwrap();
    assert!(SqliteStateProvider::open(db(lost)).is_err());
    drop(former);
    {
        let (_n, srv) = front[lost].take().unwrap();
        srv.shutdown().await;
    }
    assert_eq!(front.iter().flatten().count(), 2);
    for (survivor, endpoint) in front.iter().flatten() {
        bootstrap_from_quorum(survivor, &peers, Some(&roster), 2).await.unwrap();
        assert_eq!(get(endpoint.local_addr(), "status", 200).await["height"], 1);
    }
    let (reader, rpc) = front.iter().flatten().next().unwrap();
    // Use all configured peers, including the offline peer.
    bootstrap_from_quorum(reader, &peers, Some(&roster), 2)
        .await
        .unwrap();
    assert_eq!(get(rpc.local_addr(), "status", 200).await["height"], 1);
    let read_ms = start.elapsed().as_millis();
    // The old primary identity must be fenced before substitution. Never promote a second key.
    if lost == 0 {
        let exit = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "withdraw_each_zone"])
            .env("FORT_A18_CHILD", &name)
            .status()
            .unwrap();
        assert_eq!(exit.code(), Some(73));
        assert!(SqliteStateProvider::open(db(0)).is_err());
        // Minimum enforced quorum freshness window is 45s (`[NEW-O1]`); wait past it so `/readyz` flips 503.
        reader.set_quorum_freshness_window(Duration::from_secs(45));
        tokio::time::sleep(Duration::from_millis(45500)).await;
        assert!(!reader.rpc_ready());
        get(rpc.local_addr(), "healthz", 200).await;
        get(rpc.local_addr(), "status", 503).await;
        get(rpc.local_addr(), "readyz", 503).await;
        let (replacement, store) = open(&db(0), &cfg(0));
        assert_eq!(store.signer_fencing_info().unwrap().1, 3);
        assert!(SqliteStateProvider::open(db(0)).is_err());
        assert_eq!(
            replacement.signed_checkpoint().unwrap().block_hash,
            old.block_hash
        );
        assert!(store
            .record_signed_checkpoint(4099, &roster[0], 1, [7; 32])
            .is_err());
        let s = start_sync_server(replacement.clone(), local(), 32)
            .await
            .unwrap();
        peers[0] = format!("http://{}", s.local_addr());
        servers[0] = Some(s);
        roots[0] = Some((replacement, store));
    }
    bootstrap_from_quorum(reader, &peers, Some(&roster), 2)
        .await
        .unwrap();
    probe_under_quota(reader).await;
    let (mut socket, _) = tokio_tungstenite::connect_async(format!("ws://{}/ws", rpc.local_addr()))
        .await
        .unwrap();
    certified_event(&mut socket, 1).await;
    let producer = &roots[0].as_ref().unwrap().0;
    let tx = transfers::build_shielded_tx(
        producer,
        &wallet,
        0,
        (&recipient.payment_address(), 100_000_000),
        5_000_000,
    );
    let txid = producer.submit_tx(tx).unwrap();
    let block = producer.produce_block_now().await.unwrap();
    assert_eq!(block.header.height, 2);
    assert!(block.receipts[0].success);
    for (n, _) in roots[1..].iter().flatten() {
        n.apply_verified_block(block.clone()).await.unwrap();
    }
    let ready = peers.clone();
    bootstrap_from_quorum(reader, &ready, Some(&roster), 2)
        .await
        .unwrap();
    certified_event(&mut socket, 2).await;
    drop(socket);
    let cert = reader.latest_finality_certificate().unwrap();
    assert!(cert.verify(4099, reader.genesis_hash(), Some(&roster), 2));
    assert_eq!(cert.height, 2);
    let receipt_path = format!("receipt/{}", hex::encode(txid));
    assert_eq!(
        get(rpc.local_addr(), &receipt_path, 200).await["success"],
        true
    );
    let final_ms = start.elapsed().as_millis();
    if lost != 0 {
        let (restored, store) = open(&db(lost), &cfg(lost));
        assert_eq!(store.signer_fencing_info().unwrap().1, 2);
        bootstrap_from_quorum(&restored, &ready, Some(&roster), 2)
            .await
            .unwrap();
        roots[lost] = Some((restored, store));
    }
    for (n, _) in roots.iter().flatten() {
        assert_eq!(n.state_roots().unwrap(), cert.roots);
        assert_eq!(n.signed_checkpoint().unwrap().block_hash, cert.block_hash);
    }
    {
        let (n, _) = open(&db(lost + 3), &cfg(lost + 3));
        assert!(!n.rpc_ready());
        let srv = start_rpc_server(n.clone(), local(), rpc_cfg())
            .await
            .unwrap();
        bootstrap_from_quorum(&n, &ready, Some(&roster), 2)
            .await
            .unwrap();
        front[lost] = Some((n, srv));
    }
    for (n, srv) in front.into_iter().flatten() {
        bootstrap_from_quorum(&n, &ready, Some(&roster), 2)
            .await
            .unwrap();
        assert_eq!(n.state_roots().unwrap(), cert.roots);
        assert_eq!(
            get(srv.local_addr(), &receipt_path, 200).await["success"],
            true
        );
        srv.shutdown().await;
    }
    for srv in servers.into_iter().flatten() {
        srv.shutdown().await;
    }
    println!("A18 local probe_quota=ok websocket=certified loss={} remaining_read_ms={read_ms} new_finality_ms={final_ms} rejoin_ms={} height=2 hash={} roots=4 receipts=3",lost+1,start.elapsed().as_millis(),hex::encode(cert.block_hash));
}


// Public headers only. The live audit separately validates transactions and receipts.
#[test]
fn rebuild_4080_sparse_index_from_release_bundle() {
    let dir = Scratch(std::env::temp_dir().join(format!(
        "fort-history-{}", hex::encode(fort_crypto::random_bytes::<12>().unwrap())
    )));
    std::fs::create_dir(&dir.0).unwrap();
    let mut cfg = NodeConfig::shared_network_default().unwrap();
    cfg.chain_id = 4080;
    cfg.genesis_hash = fort_node::types::default_genesis_hash(4080);
    cfg.trusted_validators = [
        "fort1gx2thk34x9a55pddp5j4jqs38knz4wd2n48me3lapwax39t9wz8s4gnkd3",
        "fort12h3t87w2c8rp8e65rcfjdp7c4r422d684wulc9d7ss6r4lwlhy2s7slhwa",
        "fort1h3wsw3jddwd2wu9n8mld4ynr4em46nuux5cj7avarxz3l0tgy7tqx4amkk",
    ].iter().map(|s| fort_crypto::Address::parse(s).unwrap()).collect();
    let path = dir.0.join("rpc.sqlite");
    let (n, db) = open(&path, &cfg);
    let headers: Vec<serde_json::Value> = serde_json::from_str(include_str!("4080-headers.json")).unwrap();
    assert_eq!(headers.len(), 38);
    for (i, header) in headers.into_iter().enumerate() {
        let block = serde_json::json!({"header":header,"txs":[],"witnesses":[],"receipts":[]});
        let height = (i+1) as u64;
        db.persist_block_and_receipts(height, &block.to_string(), &[]).unwrap();
        let b = n.get_block(height).unwrap();
        assert!(b.header.verify_proposer_sig());
        if height > 1 {
            assert_eq!(b.header.parent_hash, n.get_block(height-1).unwrap().header.block_hash());
        }
    }
    // Reopen node over the populated SQLite block history so `latest_height()` reflects height 38
    // before importing verified finality certificates (`[NODE-H01]` future-height guard).
    let mut meta = db.get_chain_meta().unwrap();
    meta.height = 38;
    db.commit_chain_meta(meta).unwrap();
    drop(n);
    drop(db);
    let (n, db) = open(&path, &cfg);
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/historical-certs/chain-4080");
    let import = |h| {
        let raw = std::fs::read(base.join(format!("height-{h}.json"))).unwrap();
        n.import_verified_finality_certificate(serde_json::from_slice(&raw).unwrap()).unwrap()
    };
    for h in [3,10].into_iter().chain(20..=38).filter(|&h| h != 35) {
        assert!(import(h));
    }
    db.mark_reconciled(38).unwrap();
    assert!(n.verify_4080_archive().is_err());
    assert!(import(35));
    n.verify_4080_archive().unwrap();
    let raw = db.load_finality_certificate_json(20).unwrap().unwrap();
    let good: fort_node::sync::FinalityCertificate = serde_json::from_str(&raw).unwrap();
    let mut single = good.clone();
    single.attestations.truncate(1);
    assert_eq!(single.check_quorum(4080, n.genesis_hash(), Some(n.trusted_validators()), 2),
               Err("insufficient_distinct_votes"));
    assert!(single.verify(4080, n.genesis_hash(), Some(n.trusted_validators()), 1));
    let before = serde_json::to_string(&db.get_chain_meta().unwrap()).unwrap();
    assert!(
        fort_node::sync::record_sync_certificate(&n, single.clone()).is_err(),
        "STORAGE-007: 1-vote sync certificate must be rejected against 3-validator 4080 roster"
    );
    fort_node::sync::record_sync_certificate(&n, good.clone()).unwrap();
    assert_eq!(db.load_finality_certificate_json(20).unwrap().unwrap(), raw);
    let one = serde_json::to_string(&single).unwrap();
    db.persist_finality_certificate(20, &one).unwrap();
    assert!(n.verify_4080_archive().is_err());
    assert!(n.import_verified_finality_certificate(single.clone()).is_err());
    let mut duplicate = single.clone();
    duplicate.attestations.push(single.attestations[0].clone());
    assert!(n.import_verified_finality_certificate(duplicate).is_err());
    let mut damaged = good.clone();
    damaged.attestations[0].signature[0] ^= 1;
    assert_eq!(damaged.check_quorum(4080, n.genesis_hash(), Some(n.trusted_validators()), 2), Err("signature"));
    assert!(n.import_verified_finality_certificate(damaged).is_err());
    assert_eq!(db.load_finality_certificate_json(20).unwrap().unwrap(), one);
    assert!(import(20));
    assert!(!import(20));
    assert!(!db.repair_finality_row(20, &one, "stale write").unwrap());
    assert_eq!(db.load_finality_certificate_json(20).unwrap().unwrap(), raw);
    assert_eq!(n.get_finality_certificate(20).unwrap(), good);
    assert_eq!(serde_json::to_string(&db.get_chain_meta().unwrap()).unwrap(), before);
    db.persist_finality_certificate(20, "{").unwrap();
    let mut tip: fort_node::sync::FinalityCertificate =
        serde_json::from_str(&db.load_finality_certificate_json(38).unwrap().unwrap()).unwrap();
    tip.attestations.truncate(1);
    db.persist_finality_certificate(38, &serde_json::to_string(&tip).unwrap()).unwrap();
    assert!(n.repair_4080_history(&dir.0).is_err());
    assert_eq!(db.load_finality_certificate_json(20).unwrap().unwrap(), "{");
    assert_eq!(n.repair_4080_history(&base).unwrap(), 2);
    assert_eq!(n.repair_4080_history(&base).unwrap(), 0);
    assert_eq!(serde_json::to_string(&db.get_chain_meta().unwrap()).unwrap(), before);
    n.verify_4080_archive().unwrap();
    println!("A18 old one-vote height=20 reproduced, invalid inputs rejected, stored row repaired, duplicate and concurrent writes preserved, chain metadata unchanged");
    drop(n);
    drop(db);
    let (n, db) = open(&path, &cfg);
    assert_eq!(db.first_certificate_heights(38).unwrap().len(),21);
    n.verify_4080_archive().unwrap();
    assert!(!n.rpc_ready(), "cold restart still needs a fresh quorum");
}

/// The public readers have no archive role. A pair of restarted durable
/// sources must be able to serve a cold reader beyond the memory horizon.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn peer_only_cold_reader_past_ram_retention() {
    let root = Scratch(std::env::temp_dir().join(format!(
        "fort-horizon-{}", hex::encode(fort_crypto::random_bytes::<12>().unwrap())
    )));
    std::fs::create_dir(&root.0).unwrap();
    let keys: Vec<_> = (0..4).map(|_| PqKeypair::generate(SigAlg::MlDsa65).unwrap()).collect();
    let roster: Vec<_> = keys[..3].iter().map(|k| k.address()).collect();
    let db = |i: usize| root.0.join(format!("{i}.db"));
    let cfg = |i: usize| {
        let mut c = NodeConfig::shared_network_default().unwrap();
        c.chain_id = 4099;
        c.genesis_hash = default_genesis_hash(4099);
        c.validator_key = keys[i].clone();
        c.trusted_validators = roster.clone();
        c.max_retained_blocks = 128;
        c
    };
    let mut hashes = vec![];
    {
        let (a, _) = open(&db(0), &cfg(0));
        let (b, _) = open(&db(1), &cfg(1));
        for i in 1..=135 {
            let block = a.produce_block_with_timestamp(1_700_000_000_000 + i * 1000).await.unwrap();
            hashes.push(block.header.block_hash());
            b.apply_verified_block(block).await.unwrap();
        }
    }
    let mut servers = vec![];
    let mut peers = vec![];
    for i in 0..2 {
        let (n, _) = open(&db(i), &cfg(i));
        assert_eq!(n.get_block(1).unwrap().header.block_hash(), hashes[0]);
        let server = start_sync_server(n, local(), 32).await.unwrap();
        peers.push(format!("http://{}", server.local_addr()));
        servers.push(server);
    }
    {
        let (reader, _) = open(&db(3), &cfg(3));
        let tip = bootstrap_from_quorum(&reader, &peers, Some(&roster), 2).await.unwrap();
        assert_eq!(tip.height, 135);
        assert_eq!(reader.state_roots().unwrap(), tip.roots);
        assert!(reader.is_history_complete());
        assert!(reader.rpc_ready());
    }
    for server in servers { server.shutdown().await; }
    let (reader, _) = open(&db(3), &cfg(3));
    assert!(!reader.rpc_ready());
    assert_eq!(reader.finalized_height(), 135);
    for (i, hash) in hashes.iter().enumerate() {
        assert_eq!(reader.get_block(i as u64 + 1).unwrap().header.block_hash(), *hash);
    }
    println!("A18 cold reader recovered all 135 blocks from two reopened durable peers without archive access");
}
