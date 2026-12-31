//! Real local writer and rate limits. Never contact GitHub or a live chain.
use fort_crypto::{Address, PqKeypair, ShieldedWallet, SigAlg};
use fort_node::{
    start_rpc_server, FaucetConfig, FortNode, NodeConfig, RpcQueueConfig, TestnetFaucet,
};
use fort_state::{Account, MemoryStateProvider, StateProvider, StateWriteBatch};
use fort_vm::FortVm;
use http_body_util::{BodyExt, Full};
use serde_json::{json, Value};
use std::{sync::Arc, time::Duration};
#[tokio::test]
async fn http_writer_requires_bound_gist_for_either_asset() {
    let provider = Arc::new(MemoryStateProvider::new());
    let fir1_addr = Address([1; 32]);
    {
        let mut batch = StateWriteBatch::default();
        batch.accounts.insert(
            fir1_addr,
            Account {
                nonce: 0,
                balance: 0,
                code_hash: Some([0xAB; 32]),
                storage_root: [0; 32],
            },
        );
        provider.commit_batch(batch).unwrap();
    }
    let node = FortNode::new(
        NodeConfig::shared_network_default().unwrap(),
        provider,
        FortVm::with_defaults().unwrap(),
    );
    let faucet = TestnetFaucet::new(
        node.clone(),
        FaucetConfig {
            faucet_key: PqKeypair::generate(SigAlg::MlDsa65).unwrap(),
            fort_drip_amount: u128::MAX, // even stale operator settings cannot raise the cap
            fir1_contract: Some(fir1_addr),
            cooldown: Duration::from_secs(30),
            upstream_sync_peers: vec![],
        },
    );
    assert_eq!(faucet.info()["enabled"], false);
    let faucet = faucet
        .with_gist_verification(std::path::Path::new(":memory:"))
        .unwrap();
    let info = faucet.info();
    assert_eq!(info["fort_drip_amount"], "500000000000000000");
    assert_eq!(info["frc20_drip_amount"], "10000000000000000000");
    assert_eq!(info["github_account_cooldown_seconds"], 86_400);
    let srv = start_rpc_server(
        node.clone(),
        "127.0.0.1:0".parse().unwrap(),
        RpcQueueConfig {
            faucet: Some(faucet),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let addr = srv.local_addr();
    let post = |v: Value, expected: u16| async move {
        let c = hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
            .build_http::<Full<bytes::Bytes>>();
        let res = c
            .request(
                http::Request::post(format!("http://{addr}/faucet"))
                    .header("Content-Type", "application/json")
                    .body(Full::new(bytes::Bytes::from(v.to_string())))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status().as_u16(), expected);
        assert_eq!(res.headers()["cache-control"], "no-store");
        serde_json::from_slice::<Value>(&res.into_body().collect().await.unwrap().to_bytes())
            .unwrap()
    };
    let payment = ShieldedWallet::generate()
        .unwrap()
        .payment_address()
        .to_forts3()
        .unwrap();
    let token = json!({"asset":"TFRC20","owner_tag_hex":"11".repeat(32)});
    let native = json!({"asset":"FORT","address":payment});
    for (target, other) in [(&token, &native), (&native, &token)] {
        post(target.clone(), 403).await;
        let mut cmd = target.clone();
        cmd["issue_code"] = json!(true);
        let issue = post(cmd, 200).await;
        assert_eq!(issue["expires_in"], 600);
        assert_eq!(issue["claim_token"].as_str().unwrap().len(), 112);
        let mut changed = other.clone();
        changed["claim_token"] = issue["claim_token"].clone();
        changed["gist_url"] = json!("https://gist.github.com/test/12345");
        post(changed, 400).await;
    }
    post(
        json!({"asset":"FORT","address":"fort1public","issue_code":true}),
        400,
    )
    .await;
    assert_eq!(node.latest_height(), 0);
}
