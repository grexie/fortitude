//! Check mixed historical formats without changing the parent process environment.
use bytes::Bytes;
use fort_node::{
    archive::fetch_archived_chain_range, BlockArchiver, FortNode, NodeConfig, S3ArchiveConfig,
    S3RequesterPaysArchiver,
};
use fort_state::MemoryStateProvider;
use fort_vm::FortVm;
use http::{Method, Request, Response};
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use std::{
    collections::HashMap,
    convert::Infallible,
    sync::{Arc, Mutex},
    time::Duration,
};

#[tokio::test]
async fn mixed_format_archive() {
    if std::env::var_os("FORT_ARCHIVE_TEST_CHILD").is_none() {
        let s = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "mixed_format_archive", "--nocapture"])
            .env("FORT_ARCHIVE_TEST_CHILD", "1")
            .env("FORT_PACKED_ARCHIVE_FROM_HEIGHT", "2")
            .env_remove("FORT_ARCHIVE_BACKLOG_DIR")
            .status()
            .unwrap();
        assert!(s.success());
        return;
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cfg = S3ArchiveConfig {
        endpoint_override: Some(format!("http://{}", listener.local_addr().unwrap())),
        bucket: "local".into(),
        prefix: "/mixed/".into(),
        region: "eu-west-2".into(),
        access_key_id: "fixture".into(),
        secret_access_key: "fixture".into(),
        session_token: None,
        requester_pays: true,
    };
    let store = Arc::new(Mutex::new(HashMap::<String, Bytes>::new()));
    let mock = store.clone();
    let worker = tokio::spawn(async move {
        while let Ok((conn, _)) = listener.accept().await {
            let mock = mock.clone();
            tokio::spawn(async move {
                let api = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let mock = mock.clone();
                    async move {
                        let path = req.uri().path().to_owned();
                        assert_eq!(req.headers()["x-amz-request-payer"], "requester");
                        let data = if req.method() == Method::PUT {
                            let packed = path.contains("/packed-v1/");
                            assert_eq!(
                                req.headers()["content-type"],
                                if packed {
                                    "application/vnd.fortitude.archive-v1"
                                } else {
                                    "application/gzip"
                                }
                            );
                            let body = req.into_body().collect().await.unwrap().to_bytes();
                            let is_archive_magic = body
                                .starts_with(fort_node::packed::ARCHIVE_MAGIC)
                                || body.starts_with(fort_node::packed::ARCHIVE_MAGIC_V2);
                            assert_eq!(packed, is_archive_magic);
                            mock.lock().unwrap().insert(path, body);
                            Bytes::new()
                        } else {
                            mock.lock().unwrap().get(&path).unwrap().clone()
                        };
                        Ok::<_, Infallible>(Response::new(Full::new(data)))
                    }
                });
                hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(conn), api)
                    .await
                    .unwrap();
            });
        }
    });
    let node = FortNode::new(
        NodeConfig::shared_network_default().unwrap(),
        Arc::new(MemoryStateProvider::new()),
        FortVm::with_defaults().unwrap(),
    );
    let a = node.produce_block_now().await.unwrap();
    let b = node.produce_block_now().await.unwrap();
    let id = a.header.chain_id;
    let tip = b.header.block_hash();
    let archiver = S3RequesterPaysArchiver::spawn(cfg.clone());
    archiver.enqueue_block(a.clone());
    archiver.enqueue_block(b.clone());
    tokio::time::timeout(Duration::from_secs(5), async {
        while store.lock().unwrap().len() < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let old = format!(
        "/local/{}",
        cfg.block_object_key(id, 1, &a.header.block_hash())
    );
    let new = format!(
        "/local/mixed/packed-v1/{id}/000000000002-{}.fort",
        hex::encode(tip)
    );
    assert!(store.lock().unwrap().contains_key(&old));
    assert!(store.lock().unwrap().contains_key(&new));
    assert_eq!(
        fetch_archived_chain_range(&cfg, id, 1, 2, tip)
            .await
            .unwrap(),
        vec![a, b]
    );
    let other = store.lock().unwrap()[&old].clone();
    store.lock().unwrap().insert(new, other);
    assert!(fetch_archived_chain_range(&cfg, id, 1, 2, tip)
        .await
        .is_err());
    worker.abort();
}
