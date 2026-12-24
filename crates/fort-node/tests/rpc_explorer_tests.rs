use bytes::Bytes;
use fort_crypto::{sha3_256, PqKeypair, SigAlg};
use fort_node::rpc::{start_rpc_server, RpcQueueConfig};
use fort_node::{
    FinalityCertificate, FortNode, NodeConfig, ProtocolParams, ProtocolSchedule, PublicTxBody,
    TxBody, TxEnvelope, TxKind,
};
use fort_state::MemoryStateProvider;
use fort_vm::FortVm;
use futures::{SinkExt, StreamExt};
use std::sync::Arc;
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use serde_json::{json, Value};
use tokio_tungstenite::tungstenite::Message;

async fn http_req(
    method: Method,
    url: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> (StatusCode, http::HeaderMap, Value) {
    let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
    let mut b = Request::builder().method(method).uri(url);
    if body.is_some() {
        b = b.header("content-type", "application/json");
    }
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    let bytes = body
        .map(|v| serde_json::to_vec(&v).unwrap())
        .unwrap_or_default();
    let req = b.body(Full::new(Bytes::from(bytes))).unwrap();
    let resp = client.request(req).await.unwrap();
    let status = resp.status();
    let resp_headers = resp.headers().clone();
    let raw = resp.into_body().collect().await.unwrap().to_bytes();
    let val: Value = serde_json::from_slice(&raw).unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&raw) }));
    (status, resp_headers, val)
}

#[tokio::test]
async fn explorer_rpc_rest_batch_and_partner_tier_end_to_end() {
    let mut cfg = NodeConfig::devnet_default().unwrap();
    cfg.protocol_schedule = ProtocolSchedule {
        base: ProtocolParams::v1_devnet(),
        upgrades: vec![],
        local_upgrade_signal: None,
    };
    let node = FortNode::new(
        cfg,
        Arc::new(MemoryStateProvider::new()),
        FortVm::with_defaults().unwrap(),
    );
    let alice = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let bob = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    node.credit_genesis_account(alice.address(), 1_000_000_000_000)
        .unwrap();

    // Submit a real transaction and produce block 1.
    let tx_body = TxBody {
        chain_id: node.chain_id(),
        gas_limit: 50_000,
        gas_price: 20,
        read_set: vec![],
        write_set: vec![],
        kind: TxKind::Public(PublicTxBody {
            sender: Some(alice.address()),
            nonce: 0,
            to: Some(bob.address()),
            value: 123_456,
            data: vec![],
        }),
    };
    let env = TxEnvelope::sign_public(tx_body, &alice).unwrap();
    let tx_hash = node.submit_tx(env).unwrap();
    let blk1 = node.produce_block_now().await.unwrap();
    let blk1_hash = hex::encode(blk1.header.block_hash());
    let tx_hash_hex = hex::encode(tx_hash);

    // Record a finality certificate for block 1 so finality queries succeed.
    let ckpt = node.signed_checkpoint().unwrap();
    node.record_finality_certificate(FinalityCertificate {
        chain_id: ckpt.chain_id,
        genesis_hash: ckpt.genesis_hash,
        height: ckpt.height,
        block_hash: ckpt.block_hash,
        roots: ckpt.roots.clone(),
        manifest_hash: ckpt.manifest_hash,
        attestations: vec![ckpt],
    })
    .unwrap();

    // Produce block 2 so multi-block range & fee history queries span >1 block.
    let blk2 = node.produce_block_now().await.unwrap();
    let blk2_hash = hex::encode(blk2.header.block_hash());

    let partner_secret = "fort_rk_routescan_integration_test_secret_9999";
    let partner_hash = format!(
        "routescan:{}",
        hex::encode(sha3_256(partner_secret.as_bytes()))
    );

    let srv = start_rpc_server(
        node.clone(),
        "127.0.0.1:0".parse().unwrap(),
        RpcQueueConfig {
            // Very tight public limit (2 req/60s) to prove partner tier is isolated!
            max_burst_per_client: 2,
            burst_window_ms: 60_000,
            allowed_api_key_hashes: vec![partner_hash],
            api_key_max_burst_per_key: 500,
            api_key_max_batch_size: 64,
            public_max_batch_size: 2,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let base = format!("http://{}", srv.local_addr());

    // 1. Exhaust anonymous public burst (2 allowed, 3rd gets 429).
    for _ in 0..2 {
        let (st, hdrs, _) = http_req(Method::GET, &format!("{base}/status"), &[], None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(hdrs["x-ratelimit-tier"], "public");
    }
    let (st, _, _) = http_req(Method::GET, &format!("{base}/status"), &[], None).await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);

    // 2. Partner API key continues uninterrupted with high limit (`X-API-Key` AND `Authorization: Bearer`).
    let partner_hdr = [("x-api-key", partner_secret)];
    for _ in 0..5 {
        let (st, hdrs, _) =
            http_req(Method::GET, &format!("{base}/status"), &partner_hdr, None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(hdrs["x-ratelimit-tier"], "partner");
        assert_eq!(hdrs["x-ratelimit-limit"], "500");
    }
    let bearer_val = format!("Bearer {partner_secret}");
    let (st, hdrs, _) = http_req(
        Method::GET,
        &format!("{base}/validators"),
        &[("authorization", bearer_val.as_str())],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hdrs["x-ratelimit-tier"], "partner");

    // 3. Test REST explorer endpoints: /tx/{hash}, /block/hash/{h}, /block/1/receipts, /blocks, /protocol-params, /code, /proof
    let (st, _, tx_json) = http_req(
        Method::GET,
        &format!("{base}/tx/{tx_hash_hex}?witnesses=false"),
        &partner_hdr,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(tx_json["tx_hash"], tx_hash_hex);
    assert_eq!(tx_json["block_height"], 1);
    assert_eq!(tx_json["status"], "finalized");
    assert!(tx_json["witness"].is_null());

    let (st, _, bh_json) = http_req(
        Method::GET,
        &format!("{base}/block/hash/{blk1_hash}?witnesses=false"),
        &partner_hdr,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(bh_json["block_hash"], blk1_hash);
    assert_eq!(bh_json["tx_count"], 1);
    assert_eq!(bh_json["finalized"], true);

    let (st, _, rcpts_json) = http_req(
        Method::GET,
        &format!("{base}/block/1/receipts"),
        &partner_hdr,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rcpts_json["count"], 1);
    assert_eq!(rcpts_json["block_hash"], blk1_hash);

    let (st, _, blocks_json) = http_req(
        Method::GET,
        &format!("{base}/blocks?from=1&to=2&witnesses=false"),
        &partner_hdr,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(blocks_json["count"], 2);

    let (st, _, code_json) = http_req(
        Method::GET,
        &format!("{base}/code/{}", alice.address().to_bech32m()),
        &partner_hdr,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(code_json["has_code"], false);
    assert_eq!(code_json["proxy"]["is_fip1967_proxy"], false);

    let (st, _, proof_json) = http_req(
        Method::GET,
        &format!("{base}/proof/account/{}", bob.address().to_bech32m()),
        &partner_hdr,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(proof_json["accounts_root"].as_str().unwrap().len() == 64);

    let (st, _, params_json) = http_req(
        Method::GET,
        &format!("{base}/protocol-params"),
        &partner_hdr,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(params_json["fip1967_slots"]["implementation"]
        .as_str()
        .unwrap()
        .starts_with("0xfe7c99be"));

    // 4. JSON-RPC 2.0 batch on `POST /` covering core explorer methods!
    let batch = json!([
        { "jsonrpc": "2.0", "id": 1, "method": "fort_chainId", "params": [] },
        { "jsonrpc": "2.0", "id": 2, "method": "fort_blockNumber", "params": [] },
        { "jsonrpc": "2.0", "id": 3, "method": "fort_finalizedBlockNumber", "params": [] },
        { "jsonrpc": "2.0", "id": 4, "method": "fort_getBlockByNumber", "params": ["finalized", false] },
        { "jsonrpc": "2.0", "id": 5, "method": "fort_getBlockByHash", "params": [blk1_hash, false] },
        { "jsonrpc": "2.0", "id": 6, "method": "fort_getTransactionByHash", "params": [tx_hash_hex] },
        { "jsonrpc": "2.0", "id": 7, "method": "fort_getTransactionByBlockAndIndex", "params": [1, 0] },
        { "jsonrpc": "2.0", "id": 8, "method": "fort_getBlockReceipts", "params": [1] },
        { "jsonrpc": "2.0", "id": 9, "method": "fort_feeHistory", "params": [2, "latest"] },
        { "jsonrpc": "2.0", "id": 10, "method": "fort_getLogs", "params": [{"from_block": 1, "to_block": "latest"}] },
        { "jsonrpc": "2.0", "id": 11, "method": "fort_gasPrice", "params": [] },
        { "jsonrpc": "2.0", "id": 12, "method": "fort_syncing", "params": [] },
        { "jsonrpc": "2.0", "id": 13, "method": "fort_getProof", "params": [bob.address().to_bech32m(), []] }
    ]);
    let (st, _, batch_resp) =
        http_req(Method::POST, &format!("{base}/"), &partner_hdr, Some(batch)).await;
    assert_eq!(st, StatusCode::OK);
    let arr = batch_resp.as_array().unwrap();
    assert_eq!(arr.len(), 13);
    assert_eq!(arr[0]["result"], node.chain_id());
    assert_eq!(arr[1]["result"], 2);
    assert_eq!(arr[2]["result"], node.finalized_height());
    let expected_fin_hash = if node.finalized_height() == 2 {
        &blk2_hash
    } else {
        &blk1_hash
    };
    assert_eq!(arr[3]["result"]["block_hash"], *expected_fin_hash);
    assert_eq!(arr[4]["result"]["block_hash"], blk1_hash);
    assert_eq!(arr[5]["result"]["tx_hash"], tx_hash_hex);
    assert_eq!(arr[6]["result"]["tx_hash"], tx_hash_hex);
    assert_eq!(arr[7]["result"]["receipts"].as_array().unwrap().len(), 1);
    assert_eq!(arr[8]["result"]["tx_counts"].as_array().unwrap().len(), 2);
    assert!(arr[9]["result"].is_array());
    assert!(arr[10]["result"]["base_fee"].is_string());
    assert_eq!(arr[11]["result"], false);
    assert_eq!(
        arr[12]["result"]["address"],
        bob.address().to_bech32m()
    );

    srv.shutdown().await;
}

#[tokio::test]
async fn websocket_jsonrpc_subscriptions_and_legacy_compat() {
    let mut cfg = NodeConfig::devnet_default().unwrap();
    cfg.protocol_schedule = ProtocolSchedule {
        base: ProtocolParams::v1_devnet(),
        upgrades: vec![],
        local_upgrade_signal: None,
    };
    let node = FortNode::new(
        cfg,
        Arc::new(MemoryStateProvider::new()),
        FortVm::with_defaults().unwrap(),
    );
    let alice = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let bob = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    node.credit_genesis_account(alice.address(), 1_000_000_000_000)
        .unwrap();

    let partner_secret = "fort_rk_ws_test_secret_abcdef0123456789";
    let partner_hash = format!(
        "routescan:{}",
        hex::encode(sha3_256(partner_secret.as_bytes()))
    );
    let srv = start_rpc_server(
        node.clone(),
        "127.0.0.1:0".parse().unwrap(),
        RpcQueueConfig {
            allowed_api_key_hashes: vec![partner_hash],
            ..Default::default()
        },
    )
    .await
    .unwrap();

    // 1. Legacy client connects to `/ws` without `?mode=rpc`: receives immediate `head` event.
    let legacy_url = format!("ws://{}/ws", srv.local_addr());
    let (mut legacy_ws, legacy_resp) = tokio_tungstenite::connect_async(&legacy_url).await.unwrap();
    assert_eq!(legacy_resp.headers()["x-ratelimit-tier"], "public");
    let first_msg = tokio::time::timeout(std::time::Duration::from_secs(3), legacy_ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let first_json: Value = serde_json::from_str(first_msg.to_text().unwrap()).unwrap();
    assert_eq!(first_json["event"], "head");

    // 2. Partner client connects to `/ws?mode=rpc&api_key=...` and subscribes to newHeads + finality + newPendingTransactions!
    let partner_url = format!(
        "ws://{}/ws?mode=rpc&api_key={partner_secret}",
        srv.local_addr()
    );
    let (mut ws, resp) = tokio_tungstenite::connect_async(&partner_url).await.unwrap();
    assert_eq!(resp.headers()["x-ratelimit-tier"], "partner");

    // Subscribe to newHeads
    ws.send(Message::Text(
        json!({"jsonrpc":"2.0","id":1,"method":"fort_subscribe","params":["newHeads"]})
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let sub1: Value = serde_json::from_str(
        ws.next().await.unwrap().unwrap().to_text().unwrap(),
    )
    .unwrap();
    let head_sub_id = sub1["result"].as_str().unwrap().to_string();

    // Subscribe to finality
    ws.send(Message::Text(
        json!({"jsonrpc":"2.0","id":2,"method":"fort_subscribe","params":["finality"]})
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let sub2: Value = serde_json::from_str(
        ws.next().await.unwrap().unwrap().to_text().unwrap(),
    )
    .unwrap();
    let fin_sub_id = sub2["result"].as_str().unwrap().to_string();

    // Subscribe to newPendingTransactions
    ws.send(Message::Text(
        json!({"jsonrpc":"2.0","id":3,"method":"eth_subscribe","params":["newPendingTransactions"]})
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let sub3: Value = serde_json::from_str(
        ws.next().await.unwrap().unwrap().to_text().unwrap(),
    )
    .unwrap();
    let pending_sub_id = sub3["result"].as_str().unwrap().to_string();

    // Inline JSON-RPC call over WebSocket
    ws.send(Message::Text(
        json!({"jsonrpc":"2.0","id":4,"method":"fort_chainId","params":[]})
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let cid_resp: Value = serde_json::from_str(
        ws.next().await.unwrap().unwrap().to_text().unwrap(),
    )
    .unwrap();
    assert_eq!(cid_resp["result"], node.chain_id());

    // Submit tx -> triggers newPendingTransactions notification
    let env = TxEnvelope::sign_public(
        TxBody {
            chain_id: node.chain_id(),
            gas_limit: 50_000,
            gas_price: 20,
            read_set: vec![],
            write_set: vec![],
            kind: TxKind::Public(PublicTxBody {
                sender: Some(alice.address()),
                nonce: 0,
                to: Some(bob.address()),
                value: 100,
                data: vec![],
            }),
        },
        &alice,
    )
    .unwrap();
    let tx_hash = node.submit_tx(env).unwrap();

    let pending_ev: Value = serde_json::from_str(
        tokio::time::timeout(std::time::Duration::from_secs(3), ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .to_text()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(pending_ev["method"], "fort_subscription");
    assert_eq!(pending_ev["params"]["subscription"], pending_sub_id);
    assert_eq!(pending_ev["params"]["result"]["tx_hash"], hex::encode(tx_hash));

    // Produce block -> triggers newHeads notification on partner WS AND legacy BlockEvent on legacy WS!
    let _blk = node.produce_block_now().await.unwrap();
    let head_ev: Value = serde_json::from_str(
        tokio::time::timeout(std::time::Duration::from_secs(3), ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .to_text()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(head_ev["method"], "fort_subscription");
    assert_eq!(head_ev["params"]["subscription"], head_sub_id);
    assert_eq!(head_ev["params"]["result"]["height"], 1);
    assert_eq!(head_ev["params"]["result"]["tx_count"], 1);

    let leg_blk: Value = serde_json::from_str(
        tokio::time::timeout(std::time::Duration::from_secs(3), legacy_ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .to_text()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(leg_blk["event"], "block");
    assert_eq!(leg_blk["height"], 1);

    // Record finality cert -> triggers finality notification!
    let ckpt = node.signed_checkpoint().unwrap();
    node.record_finality_certificate(FinalityCertificate {
        chain_id: ckpt.chain_id,
        genesis_hash: ckpt.genesis_hash,
        height: ckpt.height,
        block_hash: ckpt.block_hash,
        roots: ckpt.roots.clone(),
        manifest_hash: ckpt.manifest_hash,
        attestations: vec![ckpt],
    })
    .unwrap();
    let fin_ev: Value = serde_json::from_str(
        tokio::time::timeout(std::time::Duration::from_secs(3), ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .to_text()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(fin_ev["method"], "fort_subscription");
    assert_eq!(fin_ev["params"]["subscription"], fin_sub_id);
    assert_eq!(fin_ev["params"]["result"]["height"], 1);

    // Unsubscribe cleanly
    ws.send(Message::Text(
        json!({"jsonrpc":"2.0","id":5,"method":"fort_unsubscribe","params":[head_sub_id]})
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let unsub: Value = serde_json::from_str(
        ws.next().await.unwrap().unwrap().to_text().unwrap(),
    )
    .unwrap();
    assert_eq!(unsub["result"], true);

    srv.shutdown().await;
}
