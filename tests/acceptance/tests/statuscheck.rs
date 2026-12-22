// Normal development-chain rejoin with all blocks already present.
// No public RPC, credentials, wallet or shared testnet state.
use fort_crypto::{PqKeypair, SigAlg};
use fort_node::{
    bootstrap_from_quorum, start_sync_server, FinalityCertificate, FortNode, NodeConfig,
};
use fort_state::{MemoryStateProvider, SqliteStateProvider, StateProvider};
use fort_vm::FortVm;
use std::sync::Arc;
#[tokio::test]
async fn history_coverage() {
    let keys: Vec<_> = (0..4)
        .map(|_| PqKeypair::generate(SigAlg::MlDsa65).unwrap())
        .collect();
    let roster: Vec<_> = keys[..3].iter().map(|k| k.address()).collect();
    let new_node = |idx: usize| {
        let mut cfg = NodeConfig::shared_network_default().unwrap();
        cfg.validator_key = keys[idx].clone();
        cfg.trusted_validators = roster.clone();
        cfg.max_retained_blocks = 1500;
        FortNode::new(
            cfg,
            Arc::new(MemoryStateProvider::new()),
            FortVm::with_defaults().unwrap(),
        )
    };
    let a = new_node(0);
    let b = new_node(1);
    let c = new_node(2);
    let follower = new_node(3);
    let expected = 1200u64;
    for height in 1..=expected {
        let block = a.produce_block_now().await.unwrap();
        for n in [&b, &c, &follower] {
            n.apply_verified_block(block.clone()).await.unwrap();
        }
        let votes = vec![
            a.signed_checkpoint().unwrap(),
            b.signed_checkpoint().unwrap(),
            c.signed_checkpoint().unwrap(),
        ];
        let cert = FinalityCertificate {
            chain_id: a.chain_id(),
            genesis_hash: a.genesis_hash(),
            height,
            block_hash: votes[0].block_hash,
            roots: votes[0].roots,
            manifest_hash: votes[0].manifest_hash,
            attestations: votes,
        };
        for n in [&a, &b] {
            n.import_verified_finality_certificate(cert.clone())
                .unwrap();
        }
    }
    assert_eq!(
        a.list_finality_certificates().unwrap().len(),
        expected as usize
    );
    assert_eq!(
        b.list_finality_certificates().unwrap().len(),
        expected as usize
    );
    use fort_node::{start_rpc_server, RpcQueueConfig};
    use http_body_util::BodyExt;
    let rpc = start_rpc_server(
        a.clone(),
        "127.0.0.1:0".parse().unwrap(),
        RpcQueueConfig::default(),
    )
    .await
    .unwrap();
    let http = hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
        .build_http::<http_body_util::Empty<bytes::Bytes>>();
    let q = |path: &str| {
        let url = format!("http://{}/{}", rpc.local_addr(), path);
        let client = http.clone();
        async move {
            let r = client.get(url.parse().unwrap()).await.unwrap();
            assert_eq!(r.status(), 200);
            serde_json::from_slice::<serde_json::Value>(
                &r.into_body().collect().await.unwrap().to_bytes(),
            )
            .unwrap()
        }
    };
    let st = q("status").await;
    let page = q("finality/list?after=1000&limit=256").await;
    let last = page["heights"].as_array().unwrap().last().unwrap();
    assert_eq!(last.as_u64(), Some(expected));
    println!("A05 /status count={} finalized={} latest_certificate_height={} certificates_reconciled_at_height={} /finality/list last={} equal={}",st["certificates_count"],st["finalized_height"],st["latest_certificate_height"],st["certificates_reconciled_at_height"],last,st["latest_certificate_height"]==*last);
    assert_eq!(st["certificates_reconciled_at_height"], 0);
    let sx = start_sync_server(a.clone(), "127.0.0.1:0".parse().unwrap(), 32)
        .await
        .unwrap();
    let sy = start_sync_server(b.clone(), "127.0.0.1:0".parse().unwrap(), 32)
        .await
        .unwrap();
    let peers = vec![
        format!("http://{}", sx.local_addr()),
        format!("http://{}", sy.local_addr()),
    ];
    println!(
        "checkpoints per source={}, follower initial={} blocks with {} certificates",
        expected,
        follower.latest_height(),
        follower.list_finality_certificates().unwrap().len()
    );
    for round in 1..=2 {
        bootstrap_from_quorum(&follower, &peers, Some(&roster), 2)
            .await
            .unwrap();
        assert_eq!(follower.latest_height(), expected);
        let got = follower.list_finality_certificates().unwrap();
        let missing: Vec<_> = (1..=expected)
            .filter(|h| !got.iter().any(|c| c.height == *h))
            .collect();
        println!("round={round} height={} certificates={} missing={} first_missing={:?} last_missing={:?}",follower.latest_height(),got.len(),missing.len(),missing.first(),missing.last());
    }
    assert_eq!(
        follower.list_finality_certificates().unwrap().len(),
        expected as usize,
        "historical certificates should converge across repeated bootstrap"
    );
    // Sequential sync spends its bounded page budget on the second peer.
    // Reconciliation is a separate pass, after both reach EOF.
    bootstrap_from_quorum(&follower, &peers, Some(&roster), 2)
        .await
        .unwrap();
    let rpc2 = start_rpc_server(
        follower.clone(),
        "127.0.0.1:0".parse().unwrap(),
        RpcQueueConfig::default(),
    )
    .await
    .unwrap();
    let r = http
        .get(
            format!("http://{}/status", rpc2.local_addr())
                .parse()
                .unwrap(),
        )
        .await
        .unwrap();
    let status: serde_json::Value =
        serde_json::from_slice(&r.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(status["certificates_reconciled_at_height"], expected);
    assert_eq!(
        st["latest_certificate_height"], *last,
        "status must match final page"
    );
}

#[test]
fn sparse_and_page_boundaries_survive_restart() {
    let path = std::env::temp_dir().join(format!(
        "fort-index-{}.sqlite",
        hex::encode(fort_crypto::random_bytes::<12>().unwrap())
    ));
    for count in [0u64, 1, 999, 1000, 1001, 1200] {
        let db = SqliteStateProvider::open(&path).unwrap();
        for n in db.certificate_index().unwrap().count + 1..=count {
            db.persist_finality_certificate(n * 3, "{}").unwrap();
        }
        assert!(db.mark_reconciled(count * 3 + 1).is_err());
        if count > 0 {
            db.mark_reconciled(3).unwrap();
        }
        drop(db);
        let db = SqliteStateProvider::open(&path).unwrap();
        let index = db.certificate_index().unwrap();
        assert_eq!(index.count, count);
        assert_eq!(index.first, (count > 0).then_some(3));
        assert_eq!(index.last, (count > 0).then_some(count * 3));
        assert_eq!(index.reconciled, if count > 0 { 3 } else { 0 });
    }
    std::fs::remove_file(path).unwrap();
}
