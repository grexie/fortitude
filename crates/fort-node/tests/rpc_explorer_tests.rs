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

#[tokio::test]
async fn audit_v052_rpc_security_hardening_end_to_end() {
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
    node.credit_genesis_account(alice.address(), 10_000_000_000_000)
        .unwrap();

    // Produce 10 unfinalized blocks (finalized_height == 0 when trusted_validators has >1 or none finalized)
    // Note: devnet_default auto-finalizes when trusted_validators.len() <= 1, so let's also test an explicit
    // unfinalized node separately below. Here produce 10 blocks for range & witness tests.
    for nonce in 0..10u64 {
        let tx_body = TxBody {
            chain_id: node.chain_id(),
            gas_limit: 50_000,
            gas_price: 20,
            read_set: vec![],
            write_set: vec![],
            kind: TxKind::Public(PublicTxBody {
                sender: Some(alice.address()),
                nonce,
                to: Some(bob.address()),
                value: 10,
                data: vec![],
            }),
        };
        let env = TxEnvelope::sign_public(tx_body, &alice).unwrap();
        node.submit_tx(env).unwrap();
        node.produce_block_now().await.unwrap();
    }

    let partner_secret = "fort_rk_v052_audit_partner_secret_1234567890";
    let partner_hash = format!(
        "auditor:{}",
        hex::encode(sha3_256(partner_secret.as_bytes()))
    );
    let srv = start_rpc_server(
        node.clone(),
        "127.0.0.1:0".parse().unwrap(),
        RpcQueueConfig {
            max_burst_per_client: 6,
            burst_window_ms: 60_000,
            allowed_api_key_hashes: vec![partner_hash],
            api_key_max_burst_per_key: 500,
            api_key_max_batch_size: 64,
            public_max_batch_size: 16,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let base = format!("http://{}", srv.local_addr());
    let partner_hdr = [("x-api-key", partner_secret)];

    // [RPC-10] + [STORAGE-002]: `?api_key=` on regular HTTP MUST NOT elevate to partner tier
    // (rejected with HTTP 400 and remains on the public rate-limit tier).
    let (st, hdrs, _) = http_req(
        Method::GET,
        &format!("{base}/status?api_key={partner_secret}"),
        &[],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(hdrs["x-ratelimit-tier"], "public");

    // [RPC-02]: GET /blocks defaults to include_witnesses = false
    let (st, _, blocks_default) = http_req(
        Method::GET,
        &format!("{base}/blocks?from=1&to=2"),
        &partner_hdr,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(blocks_default["count"], 2);
    assert!(blocks_default["blocks"][0]["witnesses"]
        .as_array()
        .unwrap()
        .is_empty());

    // [RPC-02]: witnesses=true rejected for > 8 blocks on GET /blocks and fort_getBlocks
    let (st, _, _) = http_req(
        Method::GET,
        &format!("{base}/blocks?from=1&to=9&witnesses=true"),
        &partner_hdr,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let (st, _, rpc_blocks_err) = http_req(
        Method::POST,
        &format!("{base}/"),
        &partner_hdr,
        Some(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "fort_getBlocks",
            "params": [1, 9, true]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rpc_blocks_err["error"]["code"], -32602);

    // [RPC-02] / [RPC-04]: fort_getLogs with unknown blockHash returns JSON-RPC error -32000 (NOT [])
    let missing_hash = format!("0x{}", "fe".repeat(32));
    let (st, _, logs_err) = http_req(
        Method::POST,
        &format!("{base}/"),
        &partner_hdr,
        Some(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "fort_getLogs",
            "params": [{ "blockHash": missing_hash }]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(logs_err["error"]["code"], -32000);
    assert!(logs_err["error"]["message"]
        .as_str()
        .unwrap()
        .contains("block not found"));

    // [RPC-08]: topics[1..] rejected with -32602; empty address: [] matches none
    let topic_hex = format!("0x{}", "ab".repeat(32));
    let (st, _, topic_err) = http_req(
        Method::POST,
        &format!("{base}/"),
        &partner_hdr,
        Some(json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "fort_getLogs",
            "params": [{ "from_block": 1, "to_block": 2, "topics": [null, topic_hex] }]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(topic_err["error"]["code"], -32602);

    let (st, _, empty_addr_logs) = http_req(
        Method::POST,
        &format!("{base}/"),
        &partner_hdr,
        Some(json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "fort_getLogs",
            "params": [{ "from_block": 1, "to_block": 2, "address": [] }]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(empty_addr_logs["result"], json!([]));

    // [NODE-01]: POST /upgrade-vote rejected with 403 when trusted_validators is empty
    let (st, _, _) = http_req(
        Method::POST,
        &format!("{base}/upgrade-vote"),
        &partner_hdr,
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // [RPC-04]: JSON-RPC batching charges weighted permits (4 per heavy method) and returns -32029 on exhaustion.
    // Public client already used 1 of 6 permits above -> 5 remaining.
    // Batch of 2 heavy `fort_getLogs` calls needs 4 + 4 = 8 permits: first succeeds (uses 4, total 5), second gets -32029!
    let (st, _, batch_rl) = http_req(
        Method::POST,
        &format!("{base}/"),
        &[],
        Some(json!([
            { "jsonrpc": "2.0", "id": 10, "method": "fort_getLogs", "params": [{ "from_block": 1, "to_block": 1 }] },
            { "jsonrpc": "2.0", "id": 11, "method": "fort_getLogs", "params": [{ "from_block": 1, "to_block": 1 }] }
        ])),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let arr = batch_rl.as_array().unwrap();
    assert!(arr[0]["result"].is_array());
    assert_eq!(arr[1]["error"]["code"], -32029);

    srv.shutdown().await;
}

#[tokio::test]
async fn audit_v052_ws_rate_limit_witness_cap_and_dedup() {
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
    let srv = start_rpc_server(
        node.clone(),
        "127.0.0.1:0".parse().unwrap(),
        RpcQueueConfig {
            // 1 permit for WS upgrade + 4 inline calls = 5 total, 5th inline call must return -32029!
            max_burst_per_client: 5,
            burst_window_ms: 60_000,
            ..Default::default()
        },
    )
    .await
    .unwrap();

    let ws_url = format!("ws://{}/ws?mode=rpc", srv.local_addr());
    let (mut ws, _) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();

    // [RPC-03]: Non-partner `newBlocks` with `include_witnesses: true` must be rejected (-32602)
    ws.send(Message::Text(
        json!({"jsonrpc":"2.0","id":1,"method":"fort_subscribe","params":["newBlocks", {"include_witnesses": true}]})
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let r1: Value = serde_json::from_str(ws.next().await.unwrap().unwrap().to_text().unwrap()).unwrap();
    assert_eq!(r1["error"]["code"], -32602);

    // [RPC-03]: First `newBlocks` (without witnesses) succeeds; second `newBlocks` is capped to 1 (-32000)
    ws.send(Message::Text(
        json!({"jsonrpc":"2.0","id":2,"method":"fort_subscribe","params":["newBlocks"]})
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let r2: Value = serde_json::from_str(ws.next().await.unwrap().unwrap().to_text().unwrap()).unwrap();
    assert!(r2["result"].is_string());

    ws.send(Message::Text(
        json!({"jsonrpc":"2.0","id":3,"method":"fort_subscribe","params":["newBlocks"]})
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let r3: Value = serde_json::from_str(ws.next().await.unwrap().unwrap().to_text().unwrap()).unwrap();
    assert_eq!(r3["error"]["code"], -32000);

    // [RPC-03]: Identical `newHeads` subscriptions deduplicate to same sub_id, and identical `logs` deduplicate too!
    ws.send(Message::Text(
        json!({"jsonrpc":"2.0","id":4,"method":"fort_subscribe","params":["newHeads"]})
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let r4: Value = serde_json::from_str(ws.next().await.unwrap().unwrap().to_text().unwrap()).unwrap();
    let head_id = r4["result"].as_str().unwrap().to_string();

    // [RPC-01]: Next inline RPC call exceeds burst budget of 5 -> must return -32029!
    ws.send(Message::Text(
        json!({"jsonrpc":"2.0","id":5,"method":"fort_chainId","params":[]})
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let r5: Value = serde_json::from_str(ws.next().await.unwrap().unwrap().to_text().unwrap()).unwrap();
    assert_eq!(r5["error"]["code"], -32029);

    // [RPC-01]: Invalid JSON and fort_unsubscribe are ALSO metered and return -32029 when budget is exhausted!
    ws.send(Message::Text("{not valid json".into())).await.unwrap();
    let r6: Value = serde_json::from_str(ws.next().await.unwrap().unwrap().to_text().unwrap()).unwrap();
    assert_eq!(r6["error"]["code"], -32029);

    ws.send(Message::Text(
        json!({"jsonrpc":"2.0","id":7,"method":"fort_unsubscribe","params":[head_id.as_str()]})
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let r7: Value = serde_json::from_str(ws.next().await.unwrap().unwrap().to_text().unwrap()).unwrap();
    assert_eq!(r7["error"]["code"], -32029);
    assert!(!head_id.is_empty());

    srv.shutdown().await;

    // [RPC-03]: Separate WS connection verifies identical `logs` subscriptions deduplicate to same sub_id
    let srv2 = start_rpc_server(
        node.clone(),
        "127.0.0.1:0".parse().unwrap(),
        RpcQueueConfig::default(),
    )
    .await
    .unwrap();
    let (mut ws2, _) = tokio_tungstenite::connect_async(&format!("ws://{}/ws?mode=rpc", srv2.local_addr()))
        .await
        .unwrap();
    ws2.send(Message::Text(
        json!({"jsonrpc":"2.0","id":1,"method":"fort_subscribe","params":["logs", {"event": "Transfer"}]})
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let l1: Value = serde_json::from_str(ws2.next().await.unwrap().unwrap().to_text().unwrap()).unwrap();
    ws2.send(Message::Text(
        json!({"jsonrpc":"2.0","id":2,"method":"fort_subscribe","params":["logs", {"event": "Transfer"}]})
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let l2: Value = serde_json::from_str(ws2.next().await.unwrap().unwrap().to_text().unwrap()).unwrap();
    assert_eq!(l1["result"], l2["result"]);
    srv2.shutdown().await;
}

#[tokio::test]
async fn audit_v052_rpc06_finalized_tag_and_sync02_relay_hex() {
    // Configure 3 trusted validators so block 1 is produced WITHOUT auto-finalization (finalized_height == 0).
    let v1 = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let v2 = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let v3 = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let mut cfg = NodeConfig::devnet_default().unwrap();
    cfg.validator_key = v1.clone();
    cfg.trusted_validators = vec![v1.address(), v2.address(), v3.address()];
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
    let _blk1 = node.produce_block_now().await.unwrap();
    assert_eq!(node.latest_height(), 1);
    assert_eq!(node.finalized_height(), 0);

    // [NODE-01]: record_readiness_vote returns Ok(true) once, then Ok(false) on duplicate
    let vote = fort_node::SignedReadinessVote::sign_with_genesis(
        node.chain_id(),
        Some(node.genesis_hash()),
        9,
        1,
        &v1,
    )
    .unwrap();
    assert_eq!(node.record_readiness_vote(vote.clone()).unwrap(), true);
    assert_eq!(node.record_readiness_vote(vote).unwrap(), false);

    let srv = start_rpc_server(
        node.clone(),
        "127.0.0.1:0".parse().unwrap(),
        RpcQueueConfig::default(),
    )
    .await
    .unwrap();
    let base = format!("http://{}", srv.local_addr());

    // [RPC-06]: "finalized" and "safe" MUST return null / 404 when finalized_height == 0 (never latest!)
    let (st, _, fin_rpc) = http_req(
        Method::POST,
        &format!("{base}/"),
        &[],
        Some(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "fort_getBlockByNumber",
            "params": ["finalized", false]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(fin_rpc["result"].is_null());

    let (st, _, _) = http_req(Method::GET, &format!("{base}/block/safe"), &[], None).await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // [RPC-06]: `from=finalized` when finalized_height == 0 MUST return empty `[]` across GET /blocks, fort_getBlocks, GET /logs, fort_getLogs!
    let (st, _, rest_blks) = http_req(
        Method::GET,
        &format!("{base}/blocks?from=finalized&to=latest"),
        &[],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rest_blks["blocks"], json!([]));

    let (st, _, rpc_blks) = http_req(
        Method::POST,
        &format!("{base}/"),
        &[],
        Some(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "fort_getBlocks",
            "params": ["finalized", "latest"]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rpc_blks["result"], json!([]));

    let (st, _, rest_logs) = http_req(
        Method::GET,
        &format!("{base}/logs?from_block=finalized&to_block=latest"),
        &[],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rest_logs["logs"], json!([]));

    let (st, _, rpc_logs) = http_req(
        Method::POST,
        &format!("{base}/"),
        &[],
        Some(json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "fort_getLogs",
            "params": [{ "from_block": "finalized", "to_block": "latest" }]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rpc_logs["result"], json!([]));

    srv.shutdown().await;

    // [SYNC-02]: /sync/tx relayed response returns 64-char hex string (NOT byte array)
    let mut leader_cfg = NodeConfig::devnet_default().unwrap();
    leader_cfg.protocol_schedule = ProtocolSchedule {
        base: ProtocolParams::v1_devnet(),
        upgrades: vec![],
        local_upgrade_signal: None,
    };
    let leader = FortNode::new(
        leader_cfg.clone(),
        Arc::new(MemoryStateProvider::new()),
        FortVm::with_defaults().unwrap(),
    );
    let alice = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let bob = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    leader
        .credit_genesis_account(alice.address(), 1_000_000_000_000)
        .unwrap();
    let leader_sync = fort_node::start_sync_server(leader.clone(), "127.0.0.1:0".parse().unwrap(), 32)
        .await
        .unwrap();

    let replica = FortNode::new(
        leader_cfg,
        Arc::new(MemoryStateProvider::new()),
        FortVm::with_defaults().unwrap(),
    );
    replica
        .credit_genesis_account(alice.address(), 1_000_000_000_000)
        .unwrap();
    let replica_sync = fort_node::start_sync_server_with_upstream(
        replica.clone(),
        "127.0.0.1:0".parse().unwrap(),
        32,
        vec![format!("http://{}", leader_sync.local_addr())],
    )
    .await
    .unwrap();

    let tx = TxEnvelope::sign_public(
        TxBody {
            chain_id: leader.chain_id(),
            gas_limit: 50_000,
            gas_price: 20,
            read_set: vec![],
            write_set: vec![],
            kind: TxKind::Public(PublicTxBody {
                sender: Some(alice.address()),
                nonce: 0,
                to: Some(bob.address()),
                value: 42,
                data: vec![],
            }),
        },
        &alice,
    )
    .unwrap();
    let expected_hash = hex::encode(tx.tx_hash());
    let (st, _, resp) = http_req(
        Method::POST,
        &format!("http://{}/sync/tx", replica_sync.local_addr()),
        &[],
        Some(serde_json::to_value(&tx).unwrap()),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    assert_eq!(resp["relayed"], true);
    assert_eq!(resp["tx_hash"].as_str(), Some(expected_hash.as_str()));

    replica_sync.shutdown().await;
    leader_sync.shutdown().await;
}

#[tokio::test]
async fn v070_certified_supply_and_cursor_notes_envelope() {
    use fort_crypto::{EncryptedNote, KemAlg, ShieldedWallet, NATIVE_FORT_ASSET_ID};
    use fort_node::{BftVote, BftVoteType, QuorumCertificate};
    use fort_state::{StateProvider, StateWriteBatch};

    let kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let mut cfg = NodeConfig::devnet_default().unwrap();
    cfg.validator_key = kp.clone();
    cfg.trusted_validators = vec![kp.address()];
    cfg.protocol_schedule = ProtocolSchedule {
        base: ProtocolParams::v11_070_genesis_econ(),
        upgrades: vec![],
        local_upgrade_signal: None,
    };
    let provider = Arc::new(MemoryStateProvider::new());
    // Seed 5 shielded notes to exercise cursor pagination (limit=2 -> 3 pages: 2, 2, 1)
    let alice = ShieldedWallet::from_master_seed_with_kem(&[0x11; 32], KemAlg::MlKem768).unwrap();
    let mut seed_batch = StateWriteBatch::default();
    for i in 0..5u128 {
        let (n, enc) =
            EncryptedNote::seal(&alice.payment_address(), 100 + i, NATIVE_FORT_ASSET_ID, b"n")
                .unwrap();
        seed_batch.new_notes.push((n.commitment(), enc));
    }
    provider.commit_batch(seed_batch).unwrap();

    let node = FortNode::new(cfg, provider, FortVm::with_defaults().unwrap());
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let staged = node
        .build_block_proposal(0, now_ms, None, vec![])
        .await
        .unwrap();
    let vote = BftVote::sign(
        node.chain_id(),
        node.genesis_hash(),
        11,
        1,
        0,
        BftVoteType::Commit,
        staged.block.header.block_hash(),
        staged.block.header.timestamp_ms,
        staged.roots,
        staged.manifest_hash,
        None,
        &kp,
    )
    .unwrap();
    let qc = QuorumCertificate::from_votes(&[vote]).unwrap();
    node.commit_finalized_block(staged, qc).await.unwrap();

    let srv = start_rpc_server(
        node.clone(),
        "127.0.0.1:0".parse().unwrap(),
        RpcQueueConfig::default(),
    )
    .await
    .unwrap();
    let base = format!("http://{}", srv.local_addr());

    // 1. Live certified GET /supply + fort_getSupply under Protocol V11
    let (st, _, sup) = http_req(Method::GET, &format!("{base}/supply"), &[], None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(sup["active"], true);
    assert_eq!(sup["certified"], true);
    assert_eq!(sup["status"], "certified_v11");
    assert_eq!(sup["invariants_ok"], true);
    assert_eq!(sup["supply_root"], sup["header_supply_root"]);
    assert!(sup["finality_certificate"].is_object());

    let (st, _, rpc_sup) = http_req(
        Method::POST,
        &format!("{base}/"),
        &[],
        Some(json!({"jsonrpc":"2.0","id":1,"method":"fort_getSupply","params":[]})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rpc_sup["result"]["certified"], true);
    assert_eq!(rpc_sup["result"]["supply_root"], sup["supply_root"]);

    // 2. Cursor-based /notes?envelope=1 pagination across 5 notes with limit=2 (and backward-compat array)
    let (st, _, p1) = http_req(
        Method::GET,
        &format!("{base}/notes?cursor=0&limit=2&compact=1&envelope=1"),
        &[],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(p1["epoch"], 0);
    assert_eq!(p1["has_more"], true);
    assert_eq!(p1["next_cursor"], 2);
    assert_eq!(p1["notes"].as_array().unwrap().len(), 2);

    let (st, _, p2) = http_req(
        Method::GET,
        &format!("{base}/notes?cursor=2&limit=2&compact=1&envelope=1"),
        &[],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(p2["has_more"], true);
    assert_eq!(p2["next_cursor"], 4);
    assert_eq!(p2["notes"].as_array().unwrap().len(), 2);

    let (st, _, p3) = http_req(
        Method::GET,
        &format!("{base}/notes?cursor=4&limit=2&compact=1&envelope=1"),
        &[],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(p3["has_more"], false);
    assert_eq!(p3["next_cursor"], 5);
    assert_eq!(p3["notes"].as_array().unwrap().len(), 1);

    // Backward-compatible plain array mode when envelope is omitted
    let (st, _, legacy_arr) = http_req(
        Method::GET,
        &format!("{base}/notes?from=0&limit=5&compact=1"),
        &[],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(legacy_arr.as_array().unwrap().len(), 5);

    // JSON-RPC fort_listNotes envelope mode
    let (st, _, rpc_notes) = http_req(
        Method::POST,
        &format!("{base}/"),
        &[],
        Some(json!({
            "jsonrpc":"2.0",
            "id":2,
            "method":"fort_listNotes",
            "params":{"cursor":0,"limit":3,"compact":true,"envelope":true}
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rpc_notes["result"]["has_more"], true);
    assert_eq!(rpc_notes["result"]["next_cursor"], 3);
    assert_eq!(rpc_notes["result"]["notes"].as_array().unwrap().len(), 3);

    srv.shutdown().await;
}

#[tokio::test]
async fn v070_epic2_3_fixed_fees_sponsor_rpc_and_vesting_supply() {
    use fort_crypto::{Address, ShieldedProof};
    use fort_node::economics::{fixed_base_fee, Operation, SupplySnapshot, CALL, TRANSFER};
    use fort_node::types::{FeeSponsorAuth, ShieldedTxBody, TxWitness};
    use fort_node::{BftVote, BftVoteType, QuorumCertificate};
    use fort_state::{Account, SponsorBudget, StateProvider, StateWriteBatch};

    let kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let sponsor_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let sponsor_id = FeeSponsorAuth::derive_sponsor_id(&sponsor_kp.pubkey);
    let target = Address([0x42u8; 32]);

    let mut cfg = NodeConfig::devnet_default().unwrap();
    cfg.validator_key = kp.clone();
    cfg.trusted_validators = vec![kp.address()];
    cfg.sponsor_epoch_blocks = 2;
    cfg.protocol_schedule = ProtocolSchedule {
        base: ProtocolParams::v11_070_genesis_econ(),
        upgrades: vec![],
        local_upgrade_signal: None,
    };
    let provider = Arc::new(MemoryStateProvider::new());
    let mut seed = StateWriteBatch::default();
    seed.sponsor_updates.insert(
        sponsor_id,
        SponsorBudget {
            sponsor_id,
            remaining_budget: 1_000_000_000_000, // 1e12 (> CALL = 200e9)
            max_fee_per_tx: 300_000_000_000,
            max_spend_per_epoch: 500_000_000_000,
            epoch_spent: 0,
        },
    );
    seed.accounts.insert(target, Account::default());
    seed.supply_ext = Some(fort_state::SupplyStateExt {
        unspent_sponsor_budgets: 1_000_000_000_000,
        testnet_genesis_liquid: 1_000_000_000_000,
        deferred_escrow_total: 0,
    });
    provider.commit_batch(seed).unwrap();

    let node = FortNode::new(cfg, provider.clone(), FortVm::with_defaults().unwrap());
    let srv = start_rpc_server(
        node.clone(),
        "127.0.0.1:0".parse().unwrap(),
        RpcQueueConfig::default(),
    )
    .await
    .unwrap();
    let base = format!("http://{}", srv.local_addr());

    // 1. GET /economics/preview reports active_v11 on V11 node
    let (st, _, prev) = http_req(Method::GET, &format!("{base}/economics/preview"), &[], None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(prev["active"], true);
    assert_eq!(prev["status"], "active_v11");
    assert_eq!(prev["fees"]["transfer"], TRANSFER.to_string());
    assert_eq!(prev["fees"]["simple_call"], CALL.to_string());

    // 2. FIP-103 Mode A sponsored call under V11:
    //    - max_sponsored_fee below FIP-100 CALL floor (200_000_000_000) MUST be rejected at mempool admission
    let make_sponsored = |nonce: u64, max_fee: u128, expiry_height: u64| {
        let mut body = TxBody {
            chain_id: node.chain_id(),
            gas_limit: 200_000,
            gas_price: 10,
            read_set: vec![],
            write_set: vec![],
            kind: TxKind::Shielded(ShieldedTxBody {
                anchor_root: [0; 32],
                nullifiers: vec![],
                output_commitments: vec![],
                encrypted_notes: vec![],
                attached_value_commitment: [0; 32],
                disclosed_value: None,
                has_mode_b_deposit: false,
                fee: 0,
                caller_tag: [0u8; 32],
                target_contract: Some(target),
                deploy_salt: None,
                payload: vec![1, 2, 3, 4],
                fee_sponsor: None,
            }),
        };
        let proto = node
            .active_protocol_params(node.latest_height() + 1)
            .protocol_version;
        let digest = body
            .unsigned_sponsored_body_digest_for_protocol(proto)
            .unwrap();
        let auth = FeeSponsorAuth::sign(
            node.chain_id(),
            node.genesis_hash(),
            sponsor_id,
            nonce,
            max_fee,
            expiry_height,
            Some(target),
            &digest,
            &sponsor_kp,
        )
        .unwrap();
        if let TxKind::Shielded(ref mut s) = body.kind {
            s.fee_sponsor = Some(auth);
        }
        TxEnvelope {
            body,
            witness: TxWitness::Shielded(ShieldedProof {
                version: 3,
                stark_proof: vec![],
            }),
        }
    };

    let expected_call_fee = fixed_base_fee(Operation::ContractCall {
        fuel_limit: 200_000,
    })
    .unwrap();
    assert_eq!(expected_call_fee, 200_000_000_000);

    let underfunded_tx = make_sponsored(0, expected_call_fee - 1, 10);
    assert!(
        node.submit_tx(underfunded_tx).is_err(),
        "V11 must reject sponsored call below FIP-100 ContractCall floor"
    );

    // Valid sponsored call executes in block 1 (reverts ContractNotFound -> actual fuel floor = CALL;
    // `MONETARY-013` debits sponsor by actual fuel consumed rather than unused `gas_limit` headroom!)
    let expected_actual_fee = CALL;
    let valid_tx = make_sponsored(0, 250_000_000_000, 10);
    node.submit_tx(valid_tx).unwrap();
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let staged1 = node
        .build_block_proposal(0, now_ms, None, vec![])
        .await
        .unwrap();
    assert_eq!(staged1.block.receipts.len(), 1);
    assert_eq!(staged1.block.receipts[0].base_fee_burned, expected_actual_fee);
    let vote1 = BftVote::sign(
        node.chain_id(),
        node.genesis_hash(),
        11,
        1,
        0,
        BftVoteType::Commit,
        staged1.block.header.block_hash(),
        staged1.block.header.timestamp_ms,
        staged1.roots,
        staged1.manifest_hash,
        None,
        &kp,
    )
    .unwrap();
    node.commit_finalized_block(staged1, QuorumCertificate::from_votes(&[vote1]).unwrap())
        .await
        .unwrap();

    // 3. GET /sponsor/{id} and fort_getSponsorBudget reflect exact deduction and epoch rollover ([AUDIT-M04])
    //    sponsor_epoch_blocks = 2: block 1 is epoch 0, next block 2 is epoch 1 -> effective epoch_spent rolls to "0"!
    let sid_hex = hex::encode(sponsor_id);
    let (st, _, sp_rest) =
        http_req(Method::GET, &format!("{base}/sponsor/{sid_hex}"), &[], None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        sp_rest["remaining_budget"],
        (1_000_000_000_000u128 - expected_actual_fee).to_string()
    );
    assert_eq!(sp_rest["last_epoch"], 0);
    assert_eq!(sp_rest["current_epoch"], 1);
    assert_eq!(sp_rest["epoch_spent"], "0");

    let (st, _, sp_rpc) = http_req(
        Method::POST,
        &format!("{base}/"),
        &[],
        Some(json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "fort_getSponsorBudget",
            "params": [sid_hex]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(sp_rpc["result"]["remaining_budget"], sp_rest["remaining_budget"]);
    assert_eq!(sp_rpc["result"]["epoch_spent"], "0");

    // 4. Certified /supply reflects the exact FIP-100 base fee burn!
    let (st, _, sup) = http_req(Method::GET, &format!("{base}/supply"), &[], None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        sup["snapshot"]["total_base_fee_burned"],
        expected_actual_fee.to_string()
    );
    assert_eq!(sup["invariants_ok"], true);

    // 5. FIP-101 + FIP-104 Rule 4: vesting releases enter total_emitted only as they vest and release!
    let base_snap = SupplySnapshot::genesis_baseline(fort_state::treasury::MAINNET_CHAIN_ID);
    assert_eq!(base_snap.total_emitted, 0);
    let released_amt = 1_000_000 * fort_state::vesting::FORT;
    let next_snap = base_snap
        .apply_block_transition_with_releases(
            fort_state::treasury::MAINNET_CHAIN_ID,
            CALL,
            0,
            [released_amt, 0, 0, 0, 0],
        )
        .unwrap();
    assert_eq!(next_snap.grexie_treasury_emitted, released_amt);
    assert_eq!(next_snap.total_emitted, released_amt);
    assert_eq!(next_snap.issued_net_of_burns, released_amt - CALL);
    assert_eq!(next_snap.total_base_fee_burned, CALL);
    next_snap.verify_invariants().unwrap();

    // 6. Audit guarantee: ZERO raw byte integer arrays across ALL RPC JSON endpoints!
    fn find_raw_byte_arrays(v: &Value, path: &str, out: &mut Vec<String>) {
        match v {
            Value::Object(map) => {
                for (k, val) in map {
                    let next = if path.is_empty() {
                        k.clone()
                    } else {
                        format!("{path}.{k}")
                    };
                    find_raw_byte_arrays(val, &next, out);
                }
            }
            Value::Array(arr) => {
                if arr.len() >= 4
                    && arr
                        .iter()
                        .all(|x| x.as_u64().is_some_and(|n| n <= 255))
                {
                    out.push(format!("{path} (len={})", arr.len()));
                } else {
                    for (idx, item) in arr.iter().enumerate() {
                        find_raw_byte_arrays(item, &format!("{path}[{idx}]"), out);
                    }
                }
            }
            _ => {}
        }
    }

    for ep in [
        "/status",
        "/supply",
        "/committee",
        "/blocks?limit=2",
        "/block/1",
        "/block-header/1",
        "/block/1/receipts",
        "/finality/1",
        "/notes?limit=10",
    ] {
        let (st, _, body) = http_req(Method::GET, &format!("{base}{ep}"), &[], None).await;
        assert_eq!(st, StatusCode::OK, "endpoint {ep} failed");
        let mut raw = Vec::new();
        find_raw_byte_arrays(&body, "", &mut raw);
        assert!(
            raw.is_empty(),
            "endpoint {ep} emitted raw integer byte arrays instead of 0x hex: {raw:?}"
        );
    }
    // Verify bft_qc.block_hash and header.parent_hash are 0x-prefixed hex strings!
    let (st, _, blk_json) = http_req(Method::GET, &format!("{base}/block/1"), &[], None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        blk_json["header"]["parent_hash"]
            .as_str()
            .is_some_and(|s| s.starts_with("0x") && s.len() == 66),
        "block.header.parent_hash must be 0x-prefixed 32-byte hex: {}",
        blk_json["header"]["parent_hash"]
    );
    assert!(
        blk_json["bft_qc"]["block_hash"]
            .as_str()
            .is_some_and(|s| s.starts_with("0x") && s.len() == 66),
        "block.bft_qc.block_hash must be 0x-prefixed 32-byte hex: {}",
        blk_json["bft_qc"]["block_hash"]
    );

    srv.shutdown().await;
}
