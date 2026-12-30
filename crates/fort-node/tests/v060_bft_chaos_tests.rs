//! Fortitude `v0.6.0` End-to-End BFT Chaos, P2P Shielded Gossip, `FORTSS01`/`FORTAR01` HTTP Sync,
//! Pure-Rust SigV4, and `/status` + `/metrics` Isolation Acceptance Suite.

use fort_crypto::{
    compute_value_commitment, random_bytes, sha3_256, Address, EncryptedNote, PqKeypair,
    ShieldedWallet, SigAlg, SpendWitness, StarkShieldedEngine, NATIVE_FORT_ASSET_ID,
};
use fort_node::{
    build_sigv4_s3_request_ex, spawn_bft_p2p_runner, start_metrics_server, start_rpc_server,
    start_sync_server, sync_chunked_snapshot_from_http, BftEngineConfig, FortNode, NodeConfig,
    P2pConfig, P2pHandle, ProtocolSchedule, RpcQueueConfig, S3ArchiveConfig, ShieldedTxBody,
    TxBody, TxEnvelope, TxKind, TxWitness,
};
use fort_state::{MemoryStateProvider, SqliteStateProvider, StateProvider};
use fort_vm::FortVm;
use http::Method;
use http_body_util::{BodyExt, Full};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use std::sync::Arc;
use std::time::Duration;

fn make_bft_node(kp: PqKeypair, roster: Vec<Address>, db: Option<&std::path::Path>) -> FortNode {
    let mut cfg = NodeConfig::devnet_default().unwrap();
    cfg.validator_key = kp;
    cfg.trusted_validators = roster;
    cfg.protocol_schedule = ProtocolSchedule::v10_bft_genesis();
    cfg.slot_interval = Duration::from_millis(60);
    let provider: Arc<dyn StateProvider> = match db {
        Some(p) => Arc::new(SqliteStateProvider::open(p).unwrap()),
        None => Arc::new(MemoryStateProvider::new()),
    };
    FortNode::new(cfg, provider, FortVm::with_v9_defaults().unwrap())
}

#[tokio::test]
async fn v060_e2e_shielded_stark_tx_gossip_bft_http_fortss01_fortar01_and_status_metrics() {
    let dir = std::env::temp_dir().join(format!(
        "fort_v060_e2e_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();

    // 1. Create 4 independent validator identities + deterministic genesis shielded treasury note!
    let kps: Vec<PqKeypair> = (0..4)
        .map(|_| PqKeypair::generate(SigAlg::MlDsa65).unwrap())
        .collect();
    let mut roster: Vec<Address> = kps.iter().map(|k| k.address()).collect();
    roster.sort();

    let alice_seed = [0x42u8; 32];
    let alice = ShieldedWallet::from_master_seed_with_kem(&alice_seed, fort_crypto::KemAlg::MlKem768).unwrap();
    let bob = ShieldedWallet::from_master_seed_with_kem(&random_bytes::<32>().unwrap(), fort_crypto::KemAlg::MlKem768).unwrap();
    let kem_seed = sha3_256(b"fort:test:v060:e2e:kem:");
    let blinding = sha3_256(b"fort:test:v060:e2e:blind:");

    let mut nodes = Vec::new();
    let mut p2ps = Vec::new();
    let mut addrs = Vec::new();
    let mut genesis_note = None;

    for (i, kp) in kps.iter().enumerate() {
        let n = make_bft_node(
            kp.clone(),
            roster.clone(),
            Some(&dir.join(format!("val-{i}.sqlite"))),
        );
        let (note, leaf, _) = n
            .mint_genesis_shielded_note_deterministic(
                &alice.payment_address(),
                10_000_000_000,
                b"v060-genesis-note",
                &kem_seed,
                blinding,
            )
            .unwrap();
        assert_eq!(leaf, 0);
        if genesis_note.is_none() {
            genesis_note = Some(note);
        }
        let mut pcfg = P2pConfig::default_for_bind("127.0.0.1:0".parse().unwrap());
        pcfg.validator_allowlist = Some(roster.clone());
        pcfg.allow_public_followers = true;
        pcfg.max_per_ip = 64;
        let p = P2pHandle::start(n.clone(), pcfg).await.unwrap();
        addrs.push(p.local_addr().to_string());
        nodes.push(n);
        p2ps.push(p);
    }

    // Verify all 4 validators computed identical deterministic height-0 state_root!
    let r0 = nodes[0].state_roots().unwrap();
    for n in &nodes[1..] {
        assert_eq!(n.state_roots().unwrap(), r0);
    }

    // Full mesh connect over encrypted ML-KEM-768 TCP with spawned retries (`Grok NETWORK-002`)
    for i in 0..4 {
        for j in (i + 1)..4 {
            let pi = p2ps[i].clone();
            let target = addrs[j].clone();
            tokio::spawn(async move {
                for attempt in 0..10 {
                    if pi.connect_peer(target.clone()).await.is_ok() {
                        break;
                    }
                    if attempt + 1 < 10 {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            });
        }
    }
    for _ in 0..100 {
        if p2ps.iter().all(|p| p.validator_peer_count() == 3) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(p2ps.iter().all(|p| p.validator_peer_count() == 3));

    // Start live BFT consensus on all 4 SQLite-backed durable validators!
    let mut runners = Vec::new();
    for i in 0..4 {
        runners.push(
            spawn_bft_p2p_runner(
                nodes[i].clone(),
                p2ps[i].clone(),
                BftEngineConfig {
                    slot_interval: Duration::from_millis(120),
                    base_round_timeout: Duration::from_secs(6),
                    max_round_timeout: Duration::from_secs(15),
                    ..Default::default()
                },
            )
            .unwrap(),
        );
    }

    // Wait for Block 1 to finalize across all 4 validators
    for _ in 0..150 {
        if nodes.iter().all(|n| n.latest_height() >= 1) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(nodes[0].latest_height() >= 1);

    // 2. Build a REAL Plonky3 KoalaBear ZK-STARK shielded FORT transfer from Alice -> Bob,
    //    submit it ONLY to validator #0, and verify P2P TxInv/GetTx/Tx gossip gets it finalized across ALL 4 validators!
    let spend_note = genesis_note.unwrap();
    let nf0 = alice.nullifier_for(&spend_note);
    let path0 = nodes[0].note_merkle_path(0).unwrap().unwrap();
    let anchor_root = nodes[0].state_roots().unwrap().note_root;
    let fee: u128 = 5_000_000;
    let send_val: u128 = 2_500_000_000;
    let change_val = spend_note.value - send_val - fee;
    let (out_bob, enc_bob) = EncryptedNote::seal(
        &bob.payment_address(),
        send_val,
        NATIVE_FORT_ASSET_ID,
        b"bft-v060-pay",
    )
    .unwrap();
    let (out_change, enc_change) = EncryptedNote::seal(
        &alice.payment_address(),
        change_val,
        NATIVE_FORT_ASSET_ID,
        b"bft-v060-chg",
    )
    .unwrap();
    let (dummy_sw, nf1) = alice.dummy_spend().unwrap();
    let val_blind = random_bytes::<32>().unwrap();
    let val_cm = compute_value_commitment(0, &val_blind);
    let tag_salt = Some(random_bytes::<32>().unwrap());
    let caller_tag = alice.derive_caller_tag(&Address::ZERO, tag_salt);
    let body = TxBody {
        chain_id: nodes[0].chain_id(),
        gas_limit: 500_000,
        gas_price: 10,
        read_set: vec![],
        write_set: vec![],
        kind: TxKind::Shielded(ShieldedTxBody {
            anchor_root,
            nullifiers: vec![nf0, nf1],
            output_commitments: vec![out_bob.commitment(), out_change.commitment()],
            encrypted_notes: vec![enc_bob, enc_change],
            attached_value_commitment: val_cm,
            disclosed_value: None,
            has_mode_b_deposit: false,
            fee,
            caller_tag,
            target_contract: None,
            deploy_salt: None,
            payload: vec![],
            fee_sponsor: None,
        }),
    };
    let proto = nodes[0]
        .active_protocol_params(nodes[0].latest_height() + 1)
        .protocol_version;
    let pub_in = body
        .shielded_public_inputs_for_protocol(nodes[0].genesis_hash(), proto)
        .unwrap();
    let proof = StarkShieldedEngine::prove_for_protocol(
        &alice,
        &[SpendWitness::real(spend_note, path0), dummy_sw],
        &[out_bob.clone(), out_change],
        0,
        &val_blind,
        tag_salt,
        &pub_in,
        proto,
    )
    .unwrap();
    let tx = TxEnvelope {
        body,
        witness: TxWitness::Shielded(proof),
    };
    let tx_hash = nodes[0].submit_tx(tx).unwrap();

    // Wait for tx receipt to finalize on ALL 4 validators!
    for _ in 0..200 {
        if nodes.iter().all(|n| n.get_receipt(&tx_hash).is_some()) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    for (idx, n) in nodes.iter().enumerate() {
        let rcpt = n
            .get_receipt(&tx_hash)
            .unwrap_or_else(|| panic!("validator {idx} missing finalized shielded tx receipt"));
        assert!(rcpt.success);
        assert!(rcpt.block_height <= n.finalized_height());
        // Verify Bob can decrypt his shielded output note on every validator!
        let notes = n.list_notes(0, 100).unwrap();
        assert!(
            notes
                .iter()
                .any(|rec| bob.try_open_note(&rec.commitment, &rec.encrypted_note) == Some(out_bob.clone())),
            "Bob's shielded note must be present on validator {idx}"
        );
    }

    // 3. Test HTTP `FORTSS01` chunked snapshot sync + HTTP peer-served `FORTAR01` (`/sync/archive/block/{h}`)
    //    AND verify `/status` BFT fields + isolated `/metrics`!
    let sync_srv = start_sync_server(nodes[0].clone(), "127.0.0.1:0".parse().unwrap(), 64)
        .await
        .unwrap();
    let sync_base = format!("http://{}", sync_srv.local_addr());

    let http_cold = make_bft_node(
        PqKeypair::generate(SigAlg::MlDsa65).unwrap(),
        roster.clone(),
        Some(&dir.join("http_cold.sqlite")),
    );
    let m = sync_chunked_snapshot_from_http(
        &http_cold,
        std::slice::from_ref(&sync_base),
        Some(&roster),
        3,
        Some(&dir.join("http_staging")),
    )
    .await
    .unwrap();
    assert_eq!(http_cold.latest_height(), m.height);
    assert_eq!(http_cold.state_roots().unwrap(), m.roots);

    // Fetch raw FORTAR01 block 1 via `GET /sync/archive/block/1`
    let client = Client::builder(TokioExecutor::new()).build_http::<Full<bytes::Bytes>>();
    let blk1_resp = client
        .request(
            http::Request::builder()
                .uri(format!("{sync_base}/sync/archive/block/1"))
                .body(Full::new(bytes::Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(blk1_resp.status(), http::StatusCode::OK);
    let blk1_wire = blk1_resp.into_body().collect().await.unwrap().to_bytes();
    assert!(
        blk1_wire.starts_with(b"FORTAR01") || blk1_wire.starts_with(b"FORTAR02"),
        "expected packed FORTAR01/FORTAR02 archive block"
    );
    let decoded_blk1 = fort_node::packed::decode_archive(&blk1_wire).unwrap();
    assert_eq!(decoded_blk1.header.height, 1);
    assert!(decoded_blk1.bft_qc.is_some());

    // Verify `/status` reports `consensus_mode: "bft"`, `quorum_threshold: 3`, `certificates_complete: true`
    let rpc_srv = start_rpc_server(
        nodes[0].clone(),
        "127.0.0.1:0".parse().unwrap(),
        RpcQueueConfig::default(),
    )
    .await
    .unwrap();
    let status_resp = client
        .request(
            http::Request::builder()
                .uri(format!("http://{}/status", rpc_srv.local_addr()))
                .body(Full::new(bytes::Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(status_resp.status(), http::StatusCode::OK);
    let status_val: serde_json::Value =
        serde_json::from_slice(&status_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(status_val["consensus_mode"], "bft");
    assert_eq!(status_val["protocol_version"], 10);
    assert_eq!(status_val["quorum_threshold"], 3);
    assert_eq!(status_val["active_validators"], 4);
    assert_eq!(status_val["certificates_complete"], true);

    // Verify Prometheus `/metrics` is served ONLY on its own internal bind port (NOT on public RPC :8545!)
    let rpc_metrics_404 = client
        .request(
            http::Request::builder()
                .uri(format!("http://{}/metrics", rpc_srv.local_addr()))
                .body(Full::new(bytes::Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rpc_metrics_404.status(), http::StatusCode::NOT_FOUND);

    let metrics_srv = start_metrics_server(
        "127.0.0.1:0".parse().unwrap(),
        nodes[0].clone(),
        Some(runners[0].stats.clone()),
        Some(p2ps[0].stats()),
    )
    .await
    .unwrap();
    let m_resp = client
        .request(
            http::Request::builder()
                .uri(format!("http://{}/metrics", metrics_srv.local_addr()))
                .body(Full::new(bytes::Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(m_resp.status(), http::StatusCode::OK);
    let m_txt = String::from_utf8(
        m_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(m_txt.contains("fort_certificates_complete 1"));
    assert!(m_txt.contains("fort_bft_quorum_threshold 3"));
    assert!(m_txt.contains("fort_p2p_validator_peers_connected 3"));

    // 4. Verify pure-Rust SigV4 request signing with Range + Content-Encoding headers
    let s3_cfg = S3ArchiveConfig {
        bucket: "fort-test-bucket".into(),
        region: "eu-west-2".into(),
        endpoint_override: None,
        prefix: "v060".into(),
        access_key_id: "AKIAIOSFODNN7EXAMPLE".into(),
        secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into(),
        session_token: Some("tok123".into()),
        requester_pays: true,
    };
    let req = build_sigv4_s3_request_ex(
        &s3_cfg,
        Method::GET,
        "v060/packed-v1/4314/000000000001-deadbeef.fort",
        None,
        None,
        Some("bytes=0-67108864"),
        Vec::new(),
    )
    .unwrap();
    let auth = req
        .headers()
        .get("authorization")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(auth.contains("SignedHeaders=host;range;x-amz-content-sha256;x-amz-date;x-amz-request-payer;x-amz-security-token"));
    assert_eq!(
        req.headers().get("range").unwrap().to_str().unwrap(),
        "bytes=0-67108864"
    );

    metrics_srv.shutdown().await;
    rpc_srv.shutdown().await;
    sync_srv.shutdown().await;
    for r in runners {
        r.shutdown().await;
    }
    for p in p2ps {
        p.shutdown();
    }
    let _ = std::fs::remove_dir_all(&dir);
}
