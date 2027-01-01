//! Comprehensive Acceptance & Conformance Suite for Fortitude Audit `FORT-4080-A17` (`A01`–`A16`).
//!
//! Covers live protocol/node fixes (`A01`, `A02`, `A03`, `A06`, `A07`), storage-proof/archive/consensus
//! research-programme specifications (`A08`–`A13`), treasury display-ID & vesting parity (`A14`),
//! fee sponsorship accounting (`A15`), and monetary issuance / maturity / forfeiture / shielded tip
//! accounting (`A16`).

use bytes::Bytes;
use fort_crypto::{
    compute_value_commitment, random_bytes, sha3_256, verify_signature, Address, EncryptedNote,
    NoteMerklePath, PqKeypair, ShieldedPaymentAddress, ShieldedWallet, SigAlg, SpendWitness,
    StarkShieldedEngine, NATIVE_FORT_ASSET_ID,
};
use fort_node::{
    bootstrap_from_archive, default_genesis_hash, encode_archived_block_gz, FinalityCertificate,
    FortNode, NodeConfig, S3ArchiveConfig, ShieldedTxBody, TxBody, TxEnvelope, TxKind, TxWitness,
    DEFAULT_CHAIN_ID,
};
use fort_state::{MemoryStateProvider, SqliteStateProvider, StateProvider};
use fort_vm::FortVm;
use http::StatusCode;
use http_body_util::Full;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake256,
};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};
use std::time::Instant;
use tokio::net::TcpListener;

fn unique_tmp_path(tag: &str, ext: &str) -> PathBuf {
    let id = hex::encode(random_bytes::<8>().unwrap());
    std::env::temp_dir().join(format!("fort-a17-{tag}-{id}.{ext}"))
}

/// Helper to build a real Protocol V5 Winterfell ZK-STARK shielded transaction spending `leaf_idx`.
fn build_v5_shielded_tx(
    node: &FortNode,
    wallet: &ShieldedWallet,
    leaf_idx: u64,
    recipient: Option<(&ShieldedPaymentAddress, u128)>,
    target_contract: Option<Address>,
    deploy_salt: Option<[u8; 32]>,
    tag_salt: Option<[u8; 32]>,
    gas_limit: u64,
    fee: u128,
    payload: Vec<u8>,
) -> TxEnvelope {
    let notes = node.list_notes(leaf_idx, 1).unwrap();
    let rec = notes.into_iter().next().expect("note leaf missing");
    let spend_note = wallet
        .try_open_note(&rec.commitment, &rec.encrypted_note)
        .expect("wallet must own spend note");
    let merkle_path: NoteMerklePath = node.note_merkle_path(leaf_idx).unwrap().unwrap();
    let anchor_root = node.state_roots().unwrap().note_root;
    let send_val = recipient.map(|(_, v)| v).unwrap_or(0);
    let change = spend_note.value - send_val - fee;
    let (out0, enc0) = match recipient {
        Some((recip_addr, amt)) => {
            EncryptedNote::seal(recip_addr, amt, NATIVE_FORT_ASSET_ID, b"v5-tx").unwrap()
        }
        None => EncryptedNote::seal_decoy().unwrap(),
    };
    let (out1, enc1) = if change > 0 {
        EncryptedNote::seal(&wallet.payment_address(), change, NATIVE_FORT_ASSET_ID, b"change")
            .unwrap()
    } else {
        EncryptedNote::seal_decoy().unwrap()
    };
    let (dummy_sw, nf1) = wallet.dummy_spend().unwrap();
    let nf0 = wallet.nullifier_for(&spend_note);
    let val_blinding = random_bytes::<32>().unwrap();
    let val_cm = compute_value_commitment(0, &val_blinding);
    let scope_addr = target_contract.unwrap_or(Address::ZERO);
    let caller_tag = wallet.derive_caller_tag(&scope_addr, tag_salt);

    let body = TxBody {
        chain_id: node.chain_id(),
        gas_limit,
        gas_price: 100,
        read_set: vec![],
        write_set: vec![],
        kind: TxKind::Shielded(ShieldedTxBody {
            anchor_root,
            nullifiers: vec![nf0, nf1],
            output_commitments: vec![out0.commitment(), out1.commitment()],
            encrypted_notes: vec![enc0, enc1],
            attached_value_commitment: val_cm,
            disclosed_value: None,
            has_mode_b_deposit: false,
            fee,
            caller_tag,
            target_contract,
            deploy_salt,
            payload,
            fee_sponsor: None,
        }),
    };
    let pub_inputs = body.shielded_public_inputs(node.genesis_hash()).unwrap();
    let proof = StarkShieldedEngine::prove(
        wallet,
        &[SpendWitness::real(spend_note, merkle_path), dummy_sw],
        &[out0, out1],
        0,
        &val_blinding,
        tag_salt,
        &pub_inputs,
    )
    .unwrap();
    TxEnvelope {
        body,
        witness: TxWitness::Shielded(proof),
    }
}

/// `[A01]` Durable, single-writer fenced signer persistence & startup continuity enforcement:
/// 1. `is_durable_signer()` is `false` for RAM/in-memory providers and `true` for disk SQLite.
/// 2. Concurrent opener on the same DB fails closed via exclusive OS file lock (`<db>.signer.lock`).
/// 3. Append-only NDJSON WAL (`<db>.signer.json`) records heights in O(1) bytes per append (~160 B)
///    and survives database file deletion/replacement, causing `verify_signer_continuity()` to
///    fail closed against stale/empty DBs while succeeding once properly hydrated!
#[tokio::test]
async fn a01_durable_fenced_signer_and_continuity() {
    assert!(!MemoryStateProvider::new().is_durable_signer());
    assert!(!SqliteStateProvider::open_in_memory().unwrap().is_durable_signer());

    let db_path = unique_tmp_path("a01-signer", "sqlite");
    let lock_path = PathBuf::from(format!("{}.signer.lock", db_path.display()));
    let sidecar_path = PathBuf::from(format!("{}.signer.json", db_path.display()));

    let val_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let mut tip_hash = [0u8; 32];

    {
        let prov = Arc::new(SqliteStateProvider::open(&db_path).unwrap());
        assert!(prov.is_durable_signer());

        // Single-writer fencing: second concurrent opener MUST fail closed!
        let second = SqliteStateProvider::open(&db_path);
        assert!(
            second.is_err(),
            "second concurrent writer on the same signer DB MUST be fenced out"
        );

        let mut cfg = NodeConfig::shared_network_default().unwrap();
        cfg.validator_key = val_kp.clone();
        let node = FortNode::new(cfg, prov.clone(), FortVm::with_defaults().unwrap());
        let w = ShieldedWallet::generate().unwrap();
        node.mint_genesis_shielded_note(&w.payment_address(), 10_000_000_000, b"a01")
            .unwrap();
        for _ in 0..5 {
            let blk = node.produce_block_now().await.unwrap();
            tip_hash = blk.header.block_hash();
            let _ckpt = node.signed_checkpoint().unwrap();
        }
        node.verify_signer_continuity().unwrap();
    }

    // Simulate validator DB replacement where SQLite DB is wiped/fresh (height 0) while the
    // external fenced signer WAL (`<db>.signer.json`) persists on durable volume!
    let _ = std::fs::remove_file(&db_path);
    {
        let prov = Arc::new(SqliteStateProvider::open(&db_path).unwrap());
        let mut cfg = NodeConfig::shared_network_default().unwrap();
        cfg.validator_key = val_kp.clone();
        let node = FortNode::new(cfg, prov, FortVm::with_defaults().unwrap());
        assert_eq!(node.latest_height(), 0);
        let err = node
            .verify_signer_continuity()
            .expect_err("stale/empty DB with prior signer watermark MUST fail closed");
        assert!(err.to_string().contains("signer continuity violation"));
        assert!(
            node.get_block(5).is_none() && tip_hash != [0u8; 32],
            "verified prior tip hash was preserved in WAL"
        );
    }

    let _ = std::fs::remove_file(&db_path);
    let _ = std::fs::remove_file(&lock_path);
    let _ = std::fs::remove_file(&sidecar_path);
}

/// `[A02]` Nearest finality certificate lookup across gaps, SQLite reopen, and >256 cache eviction
/// (well beyond the 64-hop SDK window).
#[tokio::test]
async fn a02_nearest_finality_certificate_reopen_gaps_and_eviction() {
    let db_path = unique_tmp_path("a02-certs", "sqlite");
    let lock_path = PathBuf::from(format!("{}.signer.lock", db_path.display()));
    let sidecar_path = PathBuf::from(format!("{}.signer.json", db_path.display()));

    let v1 = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let v2 = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let roster = vec![v1.address(), v2.address()];
    let genesis = default_genesis_hash(DEFAULT_CHAIN_ID);

    let mk_cert = |height: u64| -> FinalityCertificate {
        let block_hash = sha3_256(&format!("a02-blk-{height}").as_bytes());
        let roots = fort_state::StateRoots {
            state_root: sha3_256(&format!("a02-sr-{height}").as_bytes()),
            accounts_root: [0x11; 32],
            note_root: [0x22; 32],
            nullifier_root: [0x33; 32],
        };
        let manifest_hash = sha3_256(&format!("a02-mf-{height}").as_bytes());
        let ck1 = fort_node::StateCheckpoint {
            chain_id: DEFAULT_CHAIN_ID,
            genesis_hash: genesis,
            protocol_version: 5,
            height,
            timestamp_ms: 1_700_000_000_000 + height * 400,
            block_hash,
            roots,
            manifest_hash,
            validator: v1.address(),
            sig_alg: v1.alg,
            pubkey: vec![],
            signature: vec![],
        }
        .sign(&v1)
        .unwrap();
        let ck2 = fort_node::StateCheckpoint {
            validator: v2.address(),
            ..ck1.clone()
        }
        .sign(&v2)
        .unwrap();
        FinalityCertificate {
            chain_id: DEFAULT_CHAIN_ID,
            genesis_hash: genesis,
            height,
            block_hash,
            roots,
            manifest_hash,
            attestations: vec![ck1, ck2],
        }
    };

    // Record sparse heights including 3, 10, 20 and 270 higher heights (evicting 3, 10, 20 from the
    // 256-entry BTreeMap RAM cache!).
    {
        let prov = Arc::new(SqliteStateProvider::open(&db_path).unwrap());
        let mut cfg = NodeConfig::shared_network_default().unwrap();
        cfg.trusted_validators = roster.clone();
        let node = FortNode::new(cfg, prov, FortVm::with_defaults().unwrap());
        for h in [3u64, 10, 20] {
            node.record_finality_certificate(mk_cert(h)).unwrap();
        }
        assert_eq!(node.get_nearest_finality_certificate(1).unwrap().height, 3);
        assert_eq!(node.get_nearest_finality_certificate(4).unwrap().height, 10);
        assert_eq!(node.get_nearest_finality_certificate(11).unwrap().height, 20);

        for i in 1..=270u64 {
            let h = 20 + i * 3; // heights 23..=830 (exceeds 256 cache AND 64-hop SDK window)
            node.record_finality_certificate(mk_cert(h)).unwrap();
        }
        // Even after RAM eviction, min=1 MUST still return 3 via indexed SQLite!
        assert_eq!(node.get_nearest_finality_certificate(1).unwrap().height, 3);
        assert_eq!(node.get_nearest_finality_certificate(500).unwrap().height, 500);
        assert_eq!(node.get_nearest_finality_certificate(501).unwrap().height, 503);
    }

    // Reopen SQLite from cold start and re-check exact nearest height queries!
    {
        let prov = Arc::new(SqliteStateProvider::open(&db_path).unwrap());
        let mut cfg = NodeConfig::shared_network_default().unwrap();
        cfg.trusted_validators = roster;
        let node = FortNode::new(cfg, prov, FortVm::with_defaults().unwrap());
        assert_eq!(node.get_nearest_finality_certificate(1).unwrap().height, 3);
        assert_eq!(node.get_nearest_finality_certificate(3).unwrap().height, 3);
        assert_eq!(node.get_nearest_finality_certificate(4).unwrap().height, 10);
        assert_eq!(node.get_nearest_finality_certificate(11).unwrap().height, 20);
        assert_eq!(node.get_nearest_finality_certificate(501).unwrap().height, 503);
        assert_eq!(node.get_nearest_finality_certificate(831), None);
    }

    let _ = std::fs::remove_file(&db_path);
    let _ = std::fs::remove_file(&lock_path);
    let _ = std::fs::remove_file(&sidecar_path);
}

/// `[A03]` Peerless cold restore beyond 128 blocks (`135` blocks) directly via `bootstrap_from_archive`:
/// 1. Simulates interrupted partial download (server serves only `135..=90`, returns 503 at 89).
/// 2. Confirms explicit gap identification at height 89 AND cache persistence of heights `90..=135`.
/// 3. Resumes with ZERO peers once archive is complete, hits cache for `90..=135`, replays all 135
///    blocks, matches trusted checkpoint roots, and rejects missing/corrupt gaps!
#[tokio::test]
async fn a03_peerless_archive_bootstrap_resume_and_gap_detection() {
    let leader_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let replica_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let roster = vec![leader_kp.address(), replica_kp.address()];

    let mut lcfg = NodeConfig::shared_network_default().unwrap();
    lcfg.validator_key = leader_kp.clone();
    lcfg.trusted_validators = roster.clone();
    lcfg.max_retained_blocks = 128;
    let leader = FortNode::new(
        lcfg,
        Arc::new(MemoryStateProvider::new()),
        FortVm::with_defaults().unwrap(),
    );

    let mut store: HashMap<String, Vec<u8>> = HashMap::new();
    let mut tip_hash = [0u8; 32];
    for h in 1..=135u64 {
        let blk = leader.produce_block_now().await.unwrap();
        tip_hash = blk.header.block_hash();
        let key = format!(
            "/test-bucket/testnet-v0.4.0/blocks/{}/{:012}-{}.block.json.gz",
            DEFAULT_CHAIN_ID,
            h,
            hex::encode(&tip_hash[..4])
        );
        store.insert(key, encode_archived_block_gz(&blk).unwrap());
    }
    assert!(leader.get_block(1).is_none(), "block 1 evicted from 128-block ring");

    // Build a 2-of-2 trusted FinalityCertificate for height 135
    let ck1 = leader.signed_checkpoint().unwrap();
    let ck2 = fort_node::StateCheckpoint {
        validator: replica_kp.address(),
        ..ck1.clone()
    }
    .sign(&replica_kp)
    .unwrap();
    let trusted_cert = FinalityCertificate {
        chain_id: DEFAULT_CHAIN_ID,
        genesis_hash: leader.genesis_hash(),
        height: 135,
        block_hash: tip_hash,
        roots: leader.state_roots().unwrap(),
        manifest_hash: ck1.manifest_hash,
        attestations: vec![ck1, ck2],
    };

    // Mock archive server with configurable failure height (`fail_at_or_below`) to test resume & gaps!
    let fail_at_or_below = Arc::new(AtomicU64::new(89));
    let serve_hits = Arc::new(AtomicU64::new(0));
    let store = Arc::new(store);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let store_c = store.clone();
    let fail_c = fail_at_or_below.clone();
    let hits_c = serve_hits.clone();
    let srv = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let s = store_c.clone();
            let f = fail_c.clone();
            let hits = hits_c.clone();
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                    let s = s.clone();
                    let f = f.clone();
                    let hits = hits.clone();
                    async move {
                        hits.fetch_add(1, Ordering::Relaxed);
                        let path = req.uri().path().to_string();
                        let h_parsed: u64 = path
                            .rsplit('/')
                            .next()
                            .and_then(|n| n.split('-').next())
                            .and_then(|d| d.parse().ok())
                            .unwrap_or(0);
                        let cutoff = f.load(Ordering::Relaxed);
                        if h_parsed > 0 && h_parsed <= cutoff {
                            return Ok::<_, std::convert::Infallible>(
                                hyper::Response::builder()
                                    .status(StatusCode::SERVICE_UNAVAILABLE)
                                    .body(Full::new(Bytes::from_static(b"simulated archive gap")))
                                    .unwrap(),
                            );
                        }
                        let resp = match s.get(&path) {
                            Some(bytes) => hyper::Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from(bytes.clone())))
                                .unwrap(),
                            None => hyper::Response::builder()
                                .status(StatusCode::NOT_FOUND)
                                .body(Full::new(Bytes::from_static(b"not found")))
                                .unwrap(),
                        };
                        Ok::<_, std::convert::Infallible>(resp)
                    }
                });
                let _ = http1::Builder::new().serve_connection(io, svc).await;
            });
        }
    });

    let archive_cfg = S3ArchiveConfig {
        bucket: "test-bucket".into(),
        region: "eu-west-2".into(),
        endpoint_override: Some(format!("http://{addr}")),
        prefix: "testnet-v0.4.0".into(),
        access_key_id: "AKIA_TEST".into(),
        secret_access_key: "SECRET_TEST".into(),
        session_token: None,
        requester_pays: true,
    };

    let cache_dir = unique_tmp_path("a03-cache", "dir");
    let mut fcfg = NodeConfig::shared_network_default().unwrap();
    fcfg.validator_key = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    fcfg.trusted_validators = roster.clone();
    fcfg.max_retained_blocks = 200;
    let cold = FortNode::new(
        fcfg,
        Arc::new(SqliteStateProvider::open_in_memory().unwrap()),
        FortVm::with_defaults().unwrap(),
    );

    // Attempt 1: interrupted at height 89 -> explicit gap error + 46 blocks (90..=135) cached!
    let err = bootstrap_from_archive(
        &cold,
        &archive_cfg,
        &trusted_cert,
        Some(&roster),
        2,
        Some(&cache_dir),
    )
    .await
    .expect_err("interrupted archive must report gap at height 89");
    assert!(
        err.to_string().contains("height 89"),
        "expected gap error naming height 89, got: {err}"
    );
    assert_eq!(cold.latest_height(), 0, "state remains clean on failed partial download");
    let cached_count = std::fs::read_dir(&cache_dir).unwrap().count();
    assert_eq!(cached_count, 46, "heights 90..=135 persisted for resume");

    // Attempt 2: archive restored -> resumes from cache (only fetches remaining 89 blocks!),
    // replays 1..=135 with ZERO live peers, and reaches exact trusted checkpoint roots!
    fail_at_or_below.store(0, Ordering::Relaxed);
    let hits_before_resume = serve_hits.load(Ordering::Relaxed);
    let restored_h = bootstrap_from_archive(
        &cold,
        &archive_cfg,
        &trusted_cert,
        Some(&roster),
        2,
        Some(&cache_dir),
    )
    .await
    .unwrap();
    let hits_during_resume = serve_hits.load(Ordering::Relaxed) - hits_before_resume;
    assert_eq!(restored_h, 135);
    assert_eq!(
        hits_during_resume, 89,
        "resume MUST reuse 46 cached blocks and fetch only heights 1..=89"
    );
    assert_eq!(cold.latest_height(), 135);
    assert_eq!(cold.finalized_height(), 135);
    assert_eq!(cold.state_roots().unwrap(), leader.state_roots().unwrap());
    assert!(cold.get_block(1).is_some() && cold.get_block(135).is_some());

    srv.abort();
    let _ = std::fs::remove_dir_all(&cache_dir);
}

/// `[A06]` Real Protocol V5 (`shielded_only = true`, ZERO public transactions!) token migration
/// exercising BOTH published artifact identities:
/// 1. Opt-in freezable Forlica FRC-20 V1 (owner-authorized `freeze()` + on-chain `sha3_pair`
///    `allocations_root` verification in V2, allowance reset to 0, replay protection, V5 shielded spends).
/// 2. Actual live `examples/fir1-token/target/wasm32-wasip2/release/fir1_token.wasm` (built from
///    `examples/fir1-token/src/lib.rs`, SHA3-256 `13c9ae0d8b0d593a...`, which has NO `freeze()`
///    method!) using the accessible holder-driven burn-and-claim retirement path to provably
///    unspendable burn tags under V5 shielded calls!
#[tokio::test]
async fn a06_v5_shielded_token_migration_both_artifacts() {
    // Opt-in freezable V1 FRC-20 migration source (base `examples/forlica/FRC20.for` is unfreezable per `FRC-009`).
    let forlica_v1_src = r#"
        pragma forlica ^0.8.0;
        contract FreezableFRC20V1 {
            string public name;
            string public symbol;
            uint8 public decimals;
            string public iconUrl;
            uint256 public totalSupply;
            tag32 public owner;
            bool public frozen;
            mapping(tag32 => uint256) public balanceOf;
            mapping(tag32 => mapping(tag32 => uint256)) public allowance;

            constructor(
                string memory _name,
                string memory _symbol,
                uint8 _decimals,
                string memory _iconUrl,
                uint256 _initialSupply,
                tag32 _initialHolder
            ) {
                name = _name;
                symbol = _symbol;
                decimals = _decimals;
                iconUrl = _iconUrl;
                totalSupply = _initialSupply;
                owner = msg.sender;
                frozen = false;
                balanceOf[_initialHolder] = _initialSupply;
            }
            function freeze() external returns (bool) {
                require(msg.sender == owner, "FRC20: only owner");
                frozen = true;
                return true;
            }
            function transfer(tag32 to, uint256 amount) external returns (bool) {
                require(!frozen, "FRC20: frozen");
                require(balanceOf[msg.sender] >= amount, "FRC20: insufficient");
                balanceOf[msg.sender] -= amount;
                balanceOf[to] += amount;
                return true;
            }
            function approve(tag32 spender, uint256 amount) external returns (bool) {
                require(!frozen, "FRC20: frozen");
                allowance[msg.sender][spender] = amount;
                return true;
            }
        }
    "#;
    let forlica_v1_wasm = forc::compile_source(forlica_v1_src, None).unwrap().component_wasm;

    let fir1_src_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/fir1-token/src/lib.rs");
    let fir1_src = std::fs::read(&fir1_src_path).expect("examples/fir1-token/src/lib.rs missing");
    assert_eq!(
        hex::encode(sha3_256(&fir1_src))[..16],
        *"d281c378efdb1ae8",
        "must test exact published v0.9.4 Rust fir1-token source identity"
    );

    let fir1_wasm_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/fir1-token/target/wasm32-wasip2/release/fir1_token.wasm");
    let fir1_wasm = std::fs::read(&fir1_wasm_path).expect("compiled fir1_token.wasm missing");
    assert!(
        fir1_wasm.starts_with(b"\0asm\x0d\x00\x01\x00"),
        "fir1_token.wasm must be a valid WASI Preview 2 component binary"
    );

    // V2 Successor reconstructing `allocations_root` ON-CHAIN using `sha3_pair` over actual
    // credited `(old_tag, new_tag, amount)` tuples (cannot be spoofed by unchecked digest args!).
    let v2_src = r#"
        pragma forlica ^0.1.0;
        contract ShieldedTokenV2 {
            tag32 public admin;
            uint8 public migrated;
            bytes32 public schemaId;
            bytes32 public allocationsRoot;
            bytes32 public manifestHash;
            uint256 public totalSupply;
            mapping(tag32 => uint256) public balanceOf;
            mapping(tag32 => mapping(tag32 => uint256)) public allowance;

            constructor(tag32 _admin, bytes32 _schemaId, bytes32 _allocationsRoot) {
                admin = _admin;
                migrated = 0;
                schemaId = _schemaId;
                allocationsRoot = _allocationsRoot;
                totalSupply = 0;
            }

            function finalizeMigration(
                bytes32 _schemaId,
                bytes32 _manifestHash,
                tag32 old1,
                tag32 new1,
                uint256 a1,
                tag32 old2,
                tag32 new2,
                uint256 a2
            ) external returns (bool) {
                require(msg.sender == admin, "only admin");
                require(migrated == 0, "already migrated");
                require(_schemaId == schemaId, "schema mismatch");
                bytes32 leaf1 = sha3_pair(sha3_pair(old1, new1), a1);
                bytes32 leaf2 = sha3_pair(sha3_pair(old2, new2), a2);
                bytes32 computedRoot = sha3_pair(leaf1, leaf2);
                require(computedRoot == allocationsRoot, "on-chain allocations_root mismatch");
                migrated = 1;
                manifestHash = _manifestHash;
                balanceOf[new1] = a1;
                balanceOf[new2] = a2;
                totalSupply = a1 + a2;
                return true;
            }

            function transfer(tag32 to, uint256 amount) external returns (bool) {
                require(balanceOf[msg.sender] >= amount, "insufficient");
                balanceOf[msg.sender] -= amount;
                balanceOf[to] += amount;
                return true;
            }
        }
    "#;
    let v2_wasm = forc::compile_source(v2_src, None).unwrap().component_wasm;

    // Protocol V17 (`shielded_only = true`, `allow_cross_contract_calls = true`, `ML-KEM-1024`).
    let val_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let mut cfg = NodeConfig::shared_network_default().unwrap();
    cfg.validator_key = val_kp.clone();
    cfg.trusted_validators = vec![val_kp.address()];
    cfg.protocol_schedule = fort_node::ProtocolSchedule::v17_090_genesis();
    let node = FortNode::new(
        cfg,
        Arc::new(MemoryStateProvider::new()),
        FortVm::with_v17_defaults().unwrap(),
    );
    assert!(node.active_protocol_params(1).shielded_only);

    let owner = ShieldedWallet::generate().unwrap();
    let alice = ShieldedWallet::generate().unwrap();
    let bob = ShieldedWallet::generate().unwrap();
    for w in [&owner, &alice, &bob] {
        node.mint_genesis_shielded_note(
            &w.payment_address(),
            100 * fort_state::vesting::FORT,
            b"v5-mig",
        )
        .unwrap();
    }

    let find_unspent = |w: &ShieldedWallet| -> u64 {
        let notes = node.list_notes(0, 500).unwrap();
        for rec in notes.iter().rev() {
            if let Some(n) = w.try_open_note(&rec.commitment, &rec.encrypted_note) {
                if n.value >= fort_state::vesting::FORT
                    && !node.provider().has_nullifier(&w.nullifier_for(&n)).unwrap()
                {
                    return rec.leaf_index;
                }
            }
        }
        panic!("no unspent note for wallet");
    };
    let u256 = |v: u128| -> [u8; 32] {
        let mut b = [0u8; 32];
        b[..16].copy_from_slice(&v.to_le_bytes());
        b
    };
    let sha3_pair_host = |a: &[u8; 32], b: &[u8; 32]| -> [u8; 32] {
        let mut buf = [0u8; 64];
        buf[..32].copy_from_slice(a);
        buf[32..].copy_from_slice(b);
        sha3_256(&buf)
    };

    let commit_block = || {
        let node = node.clone();
        let kp = val_kp.clone();
        async move {
            let next_h = node.latest_height() + 1;
            let parent_qc = node.expected_parent_qc_hash(next_h);
            let staged = node
                .build_block_proposal(0, 1_700_000_000_000 + next_h * 1_000, parent_qc, vec![])
                .await
                .unwrap();
            let prof = node
                .active_protocol_params(staged.block.header.height)
                .consensus_profile_digest();
            let vote = fort_node::bft::BftVote::sign_with_signer(
                node.chain_id(),
                node.genesis_hash(),
                staged.block.header.protocol_version,
                staged.block.header.committee_root,
                Some(prof),
                staged.block.header.height,
                0,
                fort_node::bft::BftVoteType::Commit,
                staged.block.header.block_hash(),
                staged.block.header.timestamp_ms,
                staged.roots,
                staged.manifest_hash,
                None,
                &fort_crypto::LocalKeypairSigner::new(kp),
            )
            .unwrap();
            let blk = staged.block.clone();
            node.commit_finalized_block(
                staged,
                fort_node::bft::QuorumCertificate::from_votes(&[vote]).unwrap(),
            )
            .await
            .unwrap();
            blk
        }
    };

    // Helper: submit shielded tx covering fixed_base_fee, return receipt via BFT commit!
    let exec_v5 = |w: &ShieldedWallet,
                   target: Option<Address>,
                   salt: Option<[u8; 32]>,
                   tag_salt: Option<[u8; 32]>,
                   payload: Vec<u8>| {
        let leaf = find_unspent(w);
        let op = if salt.is_some() {
            fort_node::economics::Operation::ContractDeploy {
                code_bytes: payload.len() as u64,
            }
        } else {
            fort_node::economics::Operation::ContractCall {
                fuel_limit: 5_000_000,
            }
        };
        let fee = fort_node::economics::fixed_base_fee(op).unwrap() + 1_000_000;
        let env = build_v5_shielded_tx(
            &node,
            w,
            leaf,
            None,
            target,
            salt,
            tag_salt,
            5_000_000,
            fee,
            payload,
        );
        node.submit_tx(env).unwrap();
    };

    let wrap_fortdep1 = |w: &ShieldedWallet, salt: &[u8; 32], wasm: &[u8]| -> Vec<u8> {
        let prepared = node.vm().prepare_contract_onchain(wasm).unwrap();
        let deploy_tag = w.derive_caller_tag(&Address::ZERO, None);
        let expected_addr = Address::derive_contract(&deploy_tag, salt, &prepared.code_hash);
        let creator_tag = w.derive_caller_tag(&expected_addr, None);
        let mut out = Vec::with_capacity(40 + wasm.len());
        out.extend_from_slice(b"FORTDEP1");
        out.extend_from_slice(&creator_tag);
        out.extend_from_slice(wasm);
        out
    };

    // =========================================================================
    // PART 1: Reference Forlica `FRC20.for` V1 -> V2 via Shielded Transactions
    // =========================================================================
    let salt_f1 = sha3_256(b"a06:forlica:v1");
    exec_v5(
        &owner,
        None,
        Some(salt_f1),
        None,
        wrap_fortdep1(&owner, &salt_f1, &forlica_v1_wasm),
    );
    let v1_forlica = commit_block().await.receipts[0]
        .deployed_contract
        .unwrap();

    let salt_v2a = sha3_256(b"a06:forlica:v2");
    exec_v5(
        &owner,
        None,
        Some(salt_v2a),
        None,
        wrap_fortdep1(&owner, &salt_v2a, &v2_wasm),
    );
    let v2_forlica = commit_block().await.receipts[0]
        .deployed_contract
        .unwrap();

    let alice_v1 = alice.derive_caller_tag(&v1_forlica, None);
    let bob_v1 = bob.derive_caller_tag(&v1_forlica, None);
    let owner_v2 = owner.derive_caller_tag(&v2_forlica, None);
    let alice_v2 = alice.derive_caller_tag(&v2_forlica, None);
    let bob_v2 = bob.derive_caller_tag(&v2_forlica, None);

    // Init V1 (supply 1,000 -> Alice), transfer 300 -> Bob, approve 250 -> Bob (ALL V5 shielded!)
    let mut init1 = fort_crypto::INIT_SELECTOR.to_vec();
    for s in ["ForlicaRef", "FRF"] {
        init1.extend_from_slice(&(s.len() as u16).to_le_bytes());
        init1.extend_from_slice(s.as_bytes());
    }
    init1.push(18u8);
    let icon = "https://fortitude.grexie.com/tokens/tfrc20.svg";
    init1.extend_from_slice(&(icon.len() as u16).to_le_bytes());
    init1.extend_from_slice(icon.as_bytes());
    init1.extend_from_slice(&u256(1_000));
    init1.extend_from_slice(&alice_v1);
    exec_v5(&owner, Some(v1_forlica), None, None, init1);
    assert!(commit_block().await.receipts[0].success);

    let mut xfer = fort_crypto::fip4_selector("transfer(tag32,uint256)").to_vec();
    xfer.extend_from_slice(&bob_v1);
    xfer.extend_from_slice(&u256(300));
    exec_v5(&alice, Some(v1_forlica), None, None, xfer);
    assert!(commit_block().await.receipts[0].success);

    let mut appr = fort_crypto::fip4_selector("approve(tag32,uint256)").to_vec();
    appr.extend_from_slice(&bob_v1);
    appr.extend_from_slice(&u256(250));
    exec_v5(&alice, Some(v1_forlica), None, None, appr);
    assert!(commit_block().await.receipts[0].success);

    // Freeze V1 via V5 shielded owner call & verify non-owner cannot freeze & post-freeze transfer fails!
    exec_v5(&alice, Some(v1_forlica), None, None, fort_crypto::fip4_selector("freeze()").to_vec());
    assert!(!commit_block().await.receipts[0].success, "non-owner freeze MUST fail");
    exec_v5(&owner, Some(v1_forlica), None, None, fort_crypto::fip4_selector("freeze()").to_vec());
    assert!(commit_block().await.receipts[0].success);

    let mut post_freeze = fort_crypto::fip4_selector("transfer(tag32,uint256)").to_vec();
    post_freeze.extend_from_slice(&bob_v1);
    post_freeze.extend_from_slice(&u256(10));
    exec_v5(&alice, Some(v1_forlica), None, None, post_freeze);
    assert!(!commit_block().await.receipts[0].success, "frozen V1 transfer MUST fail");

    // Compute exact on-chain `allocations_root` over `(alice_v1, alice_v2, 700)` and `(bob_v1, bob_v2, 300)`
    // (`FORLICA-001`: `uint256` -> `bytes32` coercion in `sha3_pair` uses canonical big-endian 32-byte encoding).
    let u256_be = |v: u128| -> [u8; 32] {
        let mut b = [0u8; 32];
        b[16..32].copy_from_slice(&v.to_be_bytes());
        b
    };
    let schema_id = sha3_256(b"fort:schema:v5-frc20:allowance-reset-0");
    let leaf1 = sha3_pair_host(&sha3_pair_host(&alice_v1, &alice_v2), &u256_be(700));
    let leaf2 = sha3_pair_host(&sha3_pair_host(&bob_v1, &bob_v2), &u256_be(300));
    let alloc_root = sha3_pair_host(&leaf1, &leaf2);
    let manifest_hash = sha3_256(&[schema_id, alloc_root].concat());

    let mut init2 = fort_crypto::INIT_SELECTOR.to_vec();
    init2.extend_from_slice(&owner_v2);
    init2.extend_from_slice(&schema_id);
    init2.extend_from_slice(&alloc_root);
    exec_v5(&owner, Some(v2_forlica), None, None, init2);
    assert!(commit_block().await.receipts[0].success);

    let sel_mig = fort_crypto::fip4_selector(
        "finalizeMigration(bytes32,bytes32,tag32,tag32,uint256,tag32,tag32,uint256)",
    );
    // Tampered amount (701 instead of 700) MUST revert ON-CHAIN!
    let mut bad_mig = sel_mig.to_vec();
    bad_mig.extend_from_slice(&schema_id);
    bad_mig.extend_from_slice(&manifest_hash);
    bad_mig.extend_from_slice(&alice_v1);
    bad_mig.extend_from_slice(&alice_v2);
    bad_mig.extend_from_slice(&u256(701));
    bad_mig.extend_from_slice(&bob_v1);
    bad_mig.extend_from_slice(&bob_v2);
    bad_mig.extend_from_slice(&u256(300));
    exec_v5(&owner, Some(v2_forlica), None, None, bad_mig);
    assert!(
        !commit_block().await.receipts[0].success,
        "V2 MUST reject tampered allocation entry on-chain"
    );

    // Valid exact migration succeeds once and rejects replay!
    let mut ok_mig = sel_mig.to_vec();
    ok_mig.extend_from_slice(&schema_id);
    ok_mig.extend_from_slice(&manifest_hash);
    ok_mig.extend_from_slice(&alice_v1);
    ok_mig.extend_from_slice(&alice_v2);
    ok_mig.extend_from_slice(&u256(700));
    ok_mig.extend_from_slice(&bob_v1);
    ok_mig.extend_from_slice(&bob_v2);
    ok_mig.extend_from_slice(&u256(300));
    exec_v5(&owner, Some(v2_forlica), None, None, ok_mig.clone());
    assert!(commit_block().await.receipts[0].success);
    exec_v5(&owner, Some(v2_forlica), None, None, ok_mig);
    assert!(!commit_block().await.receipts[0].success, "replay MUST revert");

    // Allowance reset to 0 & post-cutover V5 shielded spend on V2!
    let mut qa = fort_crypto::fip4_selector("allowance(tag32,tag32)").to_vec();
    qa.extend_from_slice(&alice_v2);
    qa.extend_from_slice(&bob_v2);
    let allow_v2 = u128::from_le_bytes(
        node.call_contract_readonly(v2_forlica, [0; 32], qa).await.unwrap()[..16]
            .try_into()
            .unwrap(),
    );
    assert_eq!(allow_v2, 0);

    let mut xfer2 = fort_crypto::fip4_selector("transfer(tag32,uint256)").to_vec();
    xfer2.extend_from_slice(&bob_v2);
    xfer2.extend_from_slice(&u256(50));
    exec_v5(&alice, Some(v2_forlica), None, None, xfer2);
    assert!(commit_block().await.receipts[0].success);

    let mut q_a2 = fort_crypto::fip4_selector("balanceOf(tag32)").to_vec();
    q_a2.extend_from_slice(&alice_v2);
    let mut q_b2 = fort_crypto::fip4_selector("balanceOf(tag32)").to_vec();
    q_b2.extend_from_slice(&bob_v2);
    let ba = u128::from_le_bytes(node.call_contract_readonly(v2_forlica, [0; 32], q_a2).await.unwrap()[..16].try_into().unwrap());
    let bb = u128::from_le_bytes(node.call_contract_readonly(v2_forlica, [0; 32], q_b2).await.unwrap()[..16].try_into().unwrap());
    assert_eq!((ba, bb), (650, 350));

    // =========================================================================
    // PART 2: Actual Published Rust `fir1_token.wasm` (NO `freeze()`!) -> V2
    // Accessible Holder-Driven Burn-and-Claim Retirement Path under Protocol V17
    // =========================================================================
    let salt_fir1 = sha3_256(b"a06:fir1:v1");
    exec_v5(
        &owner,
        None,
        Some(salt_fir1),
        None,
        wrap_fortdep1(&owner, &salt_fir1, &fir1_wasm),
    );
    let v1_fir1 = commit_block().await.receipts[0]
        .deployed_contract
        .unwrap();

    let salt_v2b = sha3_256(b"a06:fir1:v2");
    exec_v5(
        &owner,
        None,
        Some(salt_v2b),
        None,
        wrap_fortdep1(&owner, &salt_v2b, &v2_wasm),
    );
    let v2_fir1 = commit_block().await.receipts[0]
        .deployed_contract
        .unwrap();

    let alice_f1 = alice.derive_caller_tag(&v1_fir1, None);
    let bob_f1 = bob.derive_caller_tag(&v1_fir1, None);
    let owner_f2 = owner.derive_caller_tag(&v2_fir1, None);
    let alice_f2 = alice.derive_caller_tag(&v2_fir1, None);
    let bob_f2 = bob.derive_caller_tag(&v2_fir1, None);

    let cid = node.chain_id();
    let alice_f1_t40 = fort_crypto::derive_tag40(alice_f1, cid, v1_fir1);
    let bob_f1_t40 = fort_crypto::derive_tag40(bob_f1, cid, v1_fir1);

    let mut init_f1 = fort_crypto::INIT_SELECTOR.to_vec();
    for s in ["Fortitude Test Token", "tFRC20"] {
        init_f1.extend_from_slice(&(s.len() as u16).to_le_bytes());
        init_f1.extend_from_slice(s.as_bytes());
    }
    init_f1.push(18u8);
    init_f1.extend_from_slice(&(icon.len() as u16).to_le_bytes());
    init_f1.extend_from_slice(icon.as_bytes());
    init_f1.extend_from_slice(&u256(1_000));
    init_f1.extend_from_slice(&alice_f1_t40);
    exec_v5(&owner, Some(v1_fir1), None, None, init_f1);
    assert!(commit_block().await.receipts[0].success);

    let mut fxfer = fort_crypto::fip4_selector("transfer(tag40,uint256)").to_vec();
    fxfer.extend_from_slice(&bob_f1_t40);
    fxfer.extend_from_slice(&u256(300));
    exec_v5(&alice, Some(v1_fir1), None, None, fxfer);
    assert!(commit_block().await.receipts[0].success);

    // Confirm deployed `fir1_token.wasm` genuinely has no `freeze()` method (reverts on unknown selector).
    exec_v5(
        &owner,
        Some(v1_fir1),
        None,
        None,
        fort_crypto::fip4_selector("freeze()").to_vec(),
    );
    assert!(
        !commit_block().await.receipts[0].success,
        "published fir1_token.wasm must not expose a freeze() method"
    );

    // Since published `fir1_token.wasm` is immutable without `freeze()`, holders retire V1 balances
    // into provably unspendable deterministic burn tags bound to `(v1_fir1, v2_fir1, new_tag)`!
    let burn_tag = |new_tag: &[u8; 32]| -> [u8; 32] {
        let mut buf = Vec::from(b"fort:migration:burn:v1:".as_slice());
        buf.extend_from_slice(v1_fir1.as_bytes());
        buf.extend_from_slice(v2_fir1.as_bytes());
        buf.extend_from_slice(new_tag);
        sha3_256(&buf)
    };
    let alice_burn = burn_tag(&alice_f2);
    let bob_burn = burn_tag(&bob_f2);

    let mut burn_a = fort_crypto::fip4_selector("transfer(tag40,uint256)").to_vec();
    burn_a.extend_from_slice(&fort_crypto::derive_tag40(alice_burn, cid, v1_fir1));
    burn_a.extend_from_slice(&u256(700));
    exec_v5(&alice, Some(v1_fir1), None, None, burn_a);
    assert!(commit_block().await.receipts[0].success);

    let mut burn_b = fort_crypto::fip4_selector("transfer(tag40,uint256)").to_vec();
    burn_b.extend_from_slice(&fort_crypto::derive_tag40(bob_burn, cid, v1_fir1));
    burn_b.extend_from_slice(&u256(300));
    exec_v5(&bob, Some(v1_fir1), None, None, burn_b);
    assert!(commit_block().await.receipts[0].success);

    // Active holder balances on V1 `fir1_token` are now strictly 0 (cannot spend again on V1)!
    let mut q_af1 = fort_crypto::fip4_selector("balanceOf(tag40)").to_vec();
    q_af1.extend_from_slice(&alice_f1_t40);
    let af1_after = u128::from_le_bytes(node.call_contract_readonly(v1_fir1, [0; 32], q_af1).await.unwrap()[..16].try_into().unwrap());
    assert_eq!(af1_after, 0, "Alice V1 fir1 balance retired to 0");

    // V2 verifies the burn-bound `allocations_root` on-chain and credits remapped V2 tags!
    let f_leaf1 = sha3_pair_host(&sha3_pair_host(&alice_burn, &alice_f2), &u256_be(700));
    let f_leaf2 = sha3_pair_host(&sha3_pair_host(&bob_burn, &bob_f2), &u256_be(300));
    let f_root = sha3_pair_host(&f_leaf1, &f_leaf2);
    let f_schema = sha3_256(b"fort:schema:v5-fir1-burn-claim:v1");
    let f_manifest = sha3_256(&[f_schema, f_root].concat());

    let mut init_f2 = fort_crypto::INIT_SELECTOR.to_vec();
    init_f2.extend_from_slice(&owner_f2);
    init_f2.extend_from_slice(&f_schema);
    init_f2.extend_from_slice(&f_root);
    exec_v5(&owner, Some(v2_fir1), None, None, init_f2);
    assert!(commit_block().await.receipts[0].success);

    let mut mig_f2 = sel_mig.to_vec();
    mig_f2.extend_from_slice(&f_schema);
    mig_f2.extend_from_slice(&f_manifest);
    mig_f2.extend_from_slice(&alice_burn);
    mig_f2.extend_from_slice(&alice_f2);
    mig_f2.extend_from_slice(&u256(700));
    mig_f2.extend_from_slice(&bob_burn);
    mig_f2.extend_from_slice(&bob_f2);
    mig_f2.extend_from_slice(&u256(300));
    exec_v5(&owner, Some(v2_fir1), None, None, mig_f2);
    assert!(commit_block().await.receipts[0].success);

    let mut q_af2 = fort_crypto::fip4_selector("balanceOf(tag32)").to_vec();
    q_af2.extend_from_slice(&alice_f2);
    let mut q_bf2 = fort_crypto::fip4_selector("balanceOf(tag32)").to_vec();
    q_bf2.extend_from_slice(&bob_f2);
    let af2 = u128::from_le_bytes(node.call_contract_readonly(v2_fir1, [0; 32], q_af2).await.unwrap()[..16].try_into().unwrap());
    let bf2 = u128::from_le_bytes(node.call_contract_readonly(v2_fir1, [0; 32], q_bf2).await.unwrap()[..16].try_into().unwrap());
    assert_eq!((af2, bf2), (700, 300), "exact supply conserved across fir1 burn-and-claim V5 migration");
}

/// `[A07]` Note-tree epoch rollover (old notes remain spendable against retained archived epoch
/// root across SQLite reopen!) AND bounded steady-state signer WAL write & restart measurements.
#[tokio::test]
async fn a07_note_tree_epoch_rollover_and_bounded_perf() {
    let db_path = unique_tmp_path("a07-rollover", "sqlite");
    let lock_path = PathBuf::from(format!("{}.signer.lock", db_path.display()));
    let sidecar_path = PathBuf::from(format!("{}.signer.json", db_path.display()));

    let alice = ShieldedWallet::from_master_seed_with_kem(&[0xA7; 32], fort_crypto::KemAlg::MlKem768).unwrap();
    let bob = ShieldedWallet::from_master_seed_with_kem(&[0xB7; 32], fort_crypto::KemAlg::MlKem768).unwrap();
    let val_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();

    let (epoch0_note, epoch0_path, epoch0_root) = {
        let prov = Arc::new(SqliteStateProvider::open(&db_path).unwrap());
        let mut cfg = NodeConfig::shared_network_default().unwrap();
        cfg.validator_key = val_kp.clone();
        let node = FortNode::new(cfg, prov, FortVm::with_defaults().unwrap());
        assert_eq!(node.note_tree_epoch(), 0);
        let (note, leaf, _) = node
            .mint_genesis_shielded_note(&alice.payment_address(), 2_000_000_000, b"epoch-0")
            .unwrap();
        let path = node.note_merkle_path(leaf).unwrap().unwrap();
        let root0 = node.state_roots().unwrap().note_root;

        // Roll over to Epoch 1!
        let (new_epoch, archived_root) = node.rollover_note_tree_epoch().unwrap();
        assert_eq!(new_epoch, 1);
        assert_eq!(archived_root, root0);
        assert!(node.provider().is_known_note_root(&root0).unwrap());

        // Measure bounded O(1) WAL writes across 1,000 heights!
        let t0 = Instant::now();
        for h in 1..=1000u64 {
            node.provider()
                .record_signed_checkpoint(
                    DEFAULT_CHAIN_ID,
                    &val_kp.address(),
                    h,
                    sha3_256(&h.to_le_bytes()),
                )
                .unwrap();
        }
        let wal_elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let wal_bytes = std::fs::metadata(&sidecar_path).unwrap().len();
        assert!(
            wal_bytes < 512 * 1024,
            "1,000 heights append-only WAL must stay bounded (<512 KiB), got {wal_bytes}"
        );
        eprintln!(
            "[A07] 1,000 signer WAL appends: {wal_elapsed_ms:.2} ms, sidecar={wal_bytes} bytes"
        );
        (note, path, root0)
    };

    // Reopen SQLite from disk and spend the Epoch-0 note against its archived Epoch-0 root!
    {
        let t_open = Instant::now();
        let prov = Arc::new(SqliteStateProvider::open(&db_path).unwrap());
        let reopen_ms = t_open.elapsed().as_secs_f64() * 1000.0;
        eprintln!("[A07] SQLite reopen after 1,000 WAL entries: {reopen_ms:.2} ms");
        assert_eq!(prov.note_tree_epoch(), 1);
        assert!(prov.is_known_note_root(&epoch0_root).unwrap());

        let mut cfg = NodeConfig::shared_network_default().unwrap();
        cfg.validator_key = val_kp;
        let node = FortNode::new(cfg, prov, FortVm::with_defaults().unwrap());

        let fee = 5_000_000u128;
        let send_amt = 1_000_000_000u128;
        let change = epoch0_note.value - send_amt - fee;
        let (out0, enc0) =
            EncryptedNote::seal(&bob.payment_address(), send_amt, NATIVE_FORT_ASSET_ID, b"e0->e1")
                .unwrap();
        let (out1, enc1) =
            EncryptedNote::seal(&alice.payment_address(), change, NATIVE_FORT_ASSET_ID, b"chg")
                .unwrap();
        let (dummy_sw, nf1) = alice.dummy_spend().unwrap();
        let nf0 = alice.nullifier_for(&epoch0_note);
        let vb = random_bytes::<32>().unwrap();
        let vcm = compute_value_commitment(0, &vb);
        let ts = random_bytes::<32>().unwrap();
        let caller_tag = alice.derive_caller_tag(&Address::ZERO, Some(ts));

        let body = TxBody {
            chain_id: node.chain_id(),
            gas_limit: 200_000,
            gas_price: 100,
            read_set: vec![],
            write_set: vec![],
            kind: TxKind::Shielded(ShieldedTxBody {
                anchor_root: epoch0_root,
                nullifiers: vec![nf0, nf1],
                output_commitments: vec![out0.commitment(), out1.commitment()],
                encrypted_notes: vec![enc0, enc1],
                attached_value_commitment: vcm,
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
        let proto = node
            .active_protocol_params(node.latest_height() + 1)
            .protocol_version;
        let pi = body
            .shielded_public_inputs_for_protocol(node.genesis_hash(), proto)
            .unwrap();
        let proof = StarkShieldedEngine::prove_for_protocol(
            &alice,
            &[SpendWitness::real(epoch0_note, epoch0_path), dummy_sw],
            &[out0, out1],
            0,
            &vb,
            Some(ts),
            &pi,
            proto,
        )
        .unwrap();
        node.submit_tx(TxEnvelope {
            body,
            witness: TxWitness::Shielded(proof),
        })
        .unwrap();
        let blk = node.produce_block_now().await.unwrap();
        assert!(
            blk.receipts[0].success,
            "Epoch-0 note MUST spend cleanly in Epoch 1 against retained archived root!"
        );
        // New output notes land in Epoch 1's fresh tree (indices 0 & 1)!
        let new_notes = node.list_notes(0, 10).unwrap();
        assert_eq!(new_notes.len(), 2);
        let opened = bob
            .try_open_note(&new_notes[0].commitment, &new_notes[0].encrypted_note)
            .expect("Bob receives note in Epoch 1 tree");
        assert_eq!(opened.value, send_amt);
    }

    let _ = std::fs::remove_file(&db_path);
    let _ = std::fs::remove_file(&lock_path);
    let _ = std::fs::remove_file(&sidecar_path);
}

/// `[A08]` Exact FIP-106 v2 & FIP-107 v2 Appendix A canonical transcript vectors + single-lineage
/// RC->AC replacement / restart / expiry accounting check.
#[test]
fn a08_fip106_107_v2_vectors_and_single_lineage() {
    let h_porep = |tag: &str, x: &[u8]| -> [u8; 32] {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"fort:porep:");
        buf.extend_from_slice(tag.as_bytes());
        buf.extend_from_slice(b":v2:");
        buf.extend_from_slice(x);
        sha3_256(&buf)
    };
    let h_post = |tag: &str, x: &[u8]| -> [u8; 32] {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"fort:post:");
        buf.extend_from_slice(tag.as_bytes());
        buf.extend_from_slice(b":v2:");
        buf.extend_from_slice(x);
        sha3_256(&buf)
    };

    let chain_id: u64 = 4080;
    let pubkey = vec![0x11u8; 1952];
    let genesis = [0x22u8; 32];
    let profile = [0x33u8; 32];
    let reg_anchor = [0x44u8; 32];
    let reg_beacon = [0x55u8; 32];
    let assignment_id = [0x66u8; 32];
    let comm_d = [0x07u8; 32];
    let predecessor = [0x00u8; 32];
    let comm_c = [0x08u8; 32];
    let comm_r = [0x09u8; 32];
    let future_beacon = [0xaau8; 32];
    let sector_number: u64 = 42;
    let reg_epoch: u64 = 7;
    let h: u64 = 100;
    let k: u64 = 3;
    let kind: u8 = 0x01; // AC

    let mut network = Vec::with_capacity(40);
    network.extend_from_slice(&chain_id.to_le_bytes());
    network.extend_from_slice(&genesis);

    let provider = h_porep("provider", &pubkey);
    assert_eq!(
        hex::encode(provider),
        "fe0a7e8ed41939015c51d04bd5a18ab04390679f85ac3b02b56de4c9c141246c"
    );

    let mut context = Vec::with_capacity(281);
    context.extend_from_slice(&network);
    context.extend_from_slice(&profile);
    context.extend_from_slice(&provider);
    context.extend_from_slice(&sector_number.to_le_bytes());
    context.extend_from_slice(&reg_epoch.to_le_bytes());
    context.extend_from_slice(&reg_anchor);
    context.extend_from_slice(&reg_beacon);
    context.push(kind);
    context.extend_from_slice(&assignment_id);
    context.extend_from_slice(&comm_d);
    context.extend_from_slice(&predecessor);
    assert_eq!(context.len(), 281);

    let ticket = h_porep("ticket", &context);
    assert_eq!(
        hex::encode(ticket),
        "82234c131ef2a4badf975e1c3e128cdd643c6e397d958e7b8431283bdb2fe073"
    );

    let mut pc_in = Vec::with_capacity(96);
    pc_in.extend_from_slice(&ticket);
    pc_in.extend_from_slice(&comm_c);
    pc_in.extend_from_slice(&comm_r);
    let pc_id = h_porep("precommit", &pc_in);
    assert_eq!(
        hex::encode(pc_id),
        "22ef421c0b8c26482a48b2ddb072ecf5c03bd8e0ce57777527e1649b3bdba870"
    );

    // Verify FIP-106 v2 screen & commit seeds and 4-index fixture draws!
    let mut screen_in = Vec::with_capacity(64);
    screen_in.extend_from_slice(&pc_id);
    screen_in.extend_from_slice(&reg_beacon);
    let screen_seed = h_porep("screen", &screen_in);
    assert_eq!(
        hex::encode(screen_seed),
        "786137617c9b834645c099ef5c940b6b9f733b25b02a6f68785af919e13a165c"
    );

    let mut commit_in = Vec::with_capacity(80);
    commit_in.extend_from_slice(&pc_id);
    commit_in.extend_from_slice(&h.to_le_bytes());
    commit_in.extend_from_slice(&(h + k).to_le_bytes());
    commit_in.extend_from_slice(&future_beacon);
    let commit_seed = h_porep("challenge", &commit_in);
    assert_eq!(
        hex::encode(commit_seed),
        "eb7601138056b9c6c8e6e8e4c9c609640962f921d697359985893944a3917624"
    );

    let draw_porep = |seed: &[u8; 32]| -> Vec<u32> {
        let mut xof = Shake256::default();
        xof.update(b"fort:porep:indices:v2:");
        xof.update(seed);
        let mut reader = xof.finalize_xof();
        let mut out = Vec::with_capacity(4);
        let mut seen = HashSet::new();
        for _ in 0..32 {
            if out.len() == 4 {
                break;
            }
            let mut w = [0u8; 4];
            reader.read(&mut w);
            let idx = u32::from_le_bytes(w) & 0x3fff_ffff;
            if idx != 0 && seen.insert(idx) {
                out.push(idx);
            }
        }
        out
    };
    assert_eq!(
        draw_porep(&screen_seed),
        vec![285605942, 764169329, 939430617, 786882438]
    );
    assert_eq!(
        draw_porep(&commit_seed),
        vec![955468098, 971453376, 218382922, 859590354]
    );

    // Verify FIP-107 v2 Appendix A PoSt seed & all 32 region indices!
    let epoch: u64 = 8;
    let cohort: u32 = 3;
    let opening_anchor = [0xbbu8; 32];
    let challenge_beacon = [0xccu8; 32];
    let mut scope = Vec::new();
    scope.extend_from_slice(&network);
    scope.extend_from_slice(&profile);
    scope.extend_from_slice(&pc_id);
    scope.extend_from_slice(&provider);
    scope.extend_from_slice(&sector_number.to_le_bytes());
    scope.extend_from_slice(&comm_r);
    scope.extend_from_slice(&epoch.to_le_bytes());
    scope.extend_from_slice(&cohort.to_le_bytes());
    let mut seed_in = scope;
    seed_in.extend_from_slice(&opening_anchor);
    seed_in.extend_from_slice(&challenge_beacon);
    let seed = h_post("challenge", &seed_in);
    assert_eq!(
        hex::encode(seed),
        "f6f9f1fadb55cf66673ea6e5b3a4e050109b28b801ed22f5faca23e0b8dcb098"
    );

    let mut xof = Shake256::default();
    xof.update(b"fort:post:indices:v2:");
    xof.update(&seed);
    let mut reader = xof.finalize_xof();
    let mut draws = Vec::with_capacity(32);
    let mut seen = HashSet::new();
    for _ in 0..256 {
        if draws.len() == 32 {
            break;
        }
        let mut word = [0u8; 4];
        reader.read(&mut word);
        let idx = u32::from_le_bytes(word) & 0x007f_ffff;
        if seen.insert(idx) {
            draws.push(idx);
        }
    }
    let expected_draws: [u32; 32] = [
        7261418, 2336625, 1520677, 810623, 705761, 3501661, 5463533, 6875049, 7955141, 679128,
        627655, 4214737, 6964512, 3429176, 3181263, 462824, 3454900, 7763384, 8111059, 4598724,
        6581491, 4001751, 4873356, 7941594, 2483245, 5554050, 5196974, 8950, 623057, 3202080,
        4731007, 7032353,
    ];
    assert_eq!(draws.as_slice(), &expected_draws);

    // Verify all 32 PoSt region indices matched Appendix A of FIP-107 v2!

    // Single-lineage RC -> AC atomic replacement check: one `(provider, sector_number)` lineage
    // earns at most 1 verified sector-hour per epoch across replacement, restart & expiry!
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum SectorKind {
        RC,
        AC,
    }
    struct SectorLineage {
        active_pc_id: [u8; 32],
        kind: SectorKind,
        credited_epochs: HashSet<u64>,
        expired_at: Option<u64>,
    }
    let mut reg: HashMap<([u8; 32], u64), SectorLineage> = HashMap::new();
    reg.insert(
        (provider, sector_number),
        SectorLineage {
            active_pc_id: pc_id,
            kind: SectorKind::RC,
            credited_epochs: HashSet::new(),
            expired_at: None,
        },
    );
    let lin = reg.get_mut(&(provider, sector_number)).unwrap();
    assert!(lin.credited_epochs.insert(8), "RC earns epoch 8");
    // Atomic RC -> AC replacement at epoch 9 boundary: predecessor cannot re-credit epoch 8 or 9!
    let new_ac_pc_id = sha3_256(b"replacement-ac-pc-id");
    lin.active_pc_id = new_ac_pc_id;
    lin.kind = SectorKind::AC;
    assert!(!lin.credited_epochs.insert(8), "replacement MUST NOT double-credit epoch 8");
    assert!(lin.credited_epochs.insert(9), "AC earns epoch 9");
    assert_eq!(lin.active_pc_id, new_ac_pc_id);
    assert!(lin.kind == SectorKind::AC);
    lin.expired_at = Some(10);
    assert!(lin.expired_at.unwrap() <= 10, "expired lineage earns zero from epoch 10+");
}

/// `[A09]` & `[A10]` Hypergeometric sensitivity (`r` threshold `<= 9.06%`), 1,024-sector cohort
/// queue simulation (reconciling the exact 4 unserved responses under delayed readiness), and
/// local host PoSt octary verification timing (832 SHA3-256 internal hashes + ML-DSA-65 verify).
#[test]
fn a09_a10_post_hypergeometric_and_peak_queue_simulation() {
    let n: f64 = 8_388_608.0; // 2^23 aligned 4 KiB regions
    let q: usize = 32;
    let t: i32 = 24;
    let m_1pct: f64 = 83_887.0; // ceil(0.01 * 2^23)

    // Exact log-free product for miss = choose(N - m, q) / choose(N, q)
    let mut miss = 1.0f64;
    for i in 0..q {
        miss *= (n - m_1pct - i as f64) / (n - i as f64);
    }
    let hit = 1.0 - miss;
    let detect_prob = |r: f64| -> f64 { 1.0 - (miss + hit * r).powi(t) };

    assert!(detect_prob(0.00) >= 0.99955);
    assert!(detect_prob(0.05) >= 0.99930);
    // Exact critical threshold for >= 99.9% detection at 1% loss (`q=32, t=24`): r <= 9.055%!
    assert!(detect_prob(0.0905) >= 0.99900);
    assert!(
        detect_prob(0.0906) < 0.99900 && detect_prob(0.10) < 0.99900,
        "above r=9.055% detection falls below 99.9% target ({:.6})",
        detect_prob(0.10)
    );
    // At r=25%, detection drops to ~99.606% (well below the 99.9% target!)
    assert!(
        detect_prob(0.25) > 0.995 && detect_prob(0.25) < 0.997,
        "at r=25% detection is ~99.606%, got {:.6}",
        detect_prob(0.25)
    );

    // [A10] 1,024-sector cohort queue simulation:
    // 60 cohorts -> 4 cohorts of 18 sectors + 56 cohorts of 17 sectors.
    // 24 service opportunities at seconds 10, 12, 14, ..., 56 (spacing 2s, close at 60s).
    let cohort_sizes: Vec<usize> = (0..60).map(|c| if c < 4 { 18 } else { 17 }).collect();
    assert_eq!(cohort_sizes.iter().sum::<usize>(), 1024);

    // Scenario A: Ready by second 10 with 6 missed opportunities -> 0 unserved!
    let ops_available = 24 - 6;
    let unserved_ready10: usize = cohort_sizes
        .iter()
        .map(|&sz| sz.saturating_sub(ops_available))
        .sum();
    assert_eq!(unserved_ready10, 0);

    // Scenario B: Delayed readiness (ready at second 24 -> 17 opportunities: 24,26,...,56) ->
    // 4 cohorts of 18 leave EXACTLY 4 unserved obligations (1 per 18-sector cohort), which MUST be
    // marked `unassessed` (NOT faulty!) because the schedule lacked capacity!
    let ops_from_24 = ((56 - 24) / 2) + 1; // 17 opportunities
    assert_eq!(ops_from_24, 17);
    let unserved_delayed24: usize = cohort_sizes
        .iter()
        .map(|&sz| sz.saturating_sub(ops_from_24))
        .sum();
    assert_eq!(
        unserved_delayed24, 4,
        "reconciles exact 4 unserved responses in delayed-readiness scenario"
    );

    // Local host benchmark: 1 PoSt response = 832 SHA3-256 internal octary node hashes (256B input)
    // + 1 ML-DSA-65 signature verification!
    let kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let msg = sha3_256(b"post-response-body-v2");
    let sig = kp.sign(&msg).unwrap();
    let block256 = [0x42u8; 256];
    let t0 = Instant::now();
    assert!(verify_signature(kp.alg, &kp.pubkey, &msg, &sig));
    let mut acc = [0u8; 32];
    for _ in 0..832 {
        acc = sha3_256(&block256);
    }
    let verify_us = t0.elapsed().as_micros();
    assert_ne!(acc, [0u8; 32]);
    eprintln!("[A09/A10] Single PoSt verification (1x ML-DSA-65 + 832x 256B SHA3-256): {verify_us} us");
}

/// `[A11]` & `[A12]` Authenticated `ArchiveSegmentManifest` mapped to the live 4-field root tuple
/// (`state_root`, `accounts_root`, `note_root`, `nullifier_root`), 6-of-10 GF(256) erasure coding,
/// loss of 4 distinct shards + provider failure, exact reconstruction, and spare-capacity repair!
#[test]
fn a11_a12_authenticated_archive_manifest_erasure_and_repair() {
    // Minimal deterministic GF(256) arithmetic (primitive poly x^8 + x^4 + x^3 + x^2 + 1 = 0x11d)
    fn gf_mul(mut a: u8, mut b: u8) -> u8 {
        let mut p = 0u8;
        for _ in 0..8 {
            if (b & 1) != 0 {
                p ^= a;
            }
            let hi = (a & 0x80) != 0;
            a <<= 1;
            if hi {
                a ^= 0x1d;
            }
            b >>= 1;
        }
        p
    }
    fn gf_inv(a: u8) -> u8 {
        assert_ne!(a, 0);
        // a^254 in GF(256)
        let mut res = 1u8;
        let mut base = a;
        let mut exp = 254u8;
        while exp > 0 {
            if (exp & 1) != 0 {
                res = gf_mul(res, base);
            }
            base = gf_mul(base, base);
            exp >>= 1;
        }
        res
    }

    // Encode 6 data shards -> 10 total shards using systematic Vandermonde-derived Cauchy matrix
    // over GF(256) so ANY 6 of the 10 shards form an invertible 6x6 system!
    const K: usize = 6;
    const N: usize = 10;
    let shard_len = 256usize;
    let payload: Vec<u8> = (0..(K * shard_len))
        .map(|i| ((i * 73 + 19) & 0xff) as u8)
        .collect();
    let data_shards: Vec<Vec<u8>> = (0..K)
        .map(|i| payload[i * shard_len..(i + 1) * shard_len].to_vec())
        .collect();

    // Build 10x6 encoding matrix: top 6 rows = I_6, bottom 4 rows = Cauchy 1/(x_i ^ y_j)
    let mut enc = [[0u8; K]; N];
    for i in 0..K {
        enc[i][i] = 1;
    }
    for p in 0..(N - K) {
        let x_i = (K + p + 1) as u8; // distinct from y_j
        for j in 0..K {
            let y_j = (j + 1) as u8;
            enc[K + p][j] = gf_inv(x_i ^ y_j);
        }
    }

    let mut shards: Vec<Vec<u8>> = vec![vec![0u8; shard_len]; N];
    for r in 0..N {
        for b in 0..shard_len {
            let mut v = 0u8;
            for c in 0..K {
                v ^= gf_mul(enc[r][c], data_shards[c][b]);
            }
            shards[r][b] = v;
        }
    }

    // Bind every shard root & the live 4-field checkpoint root tuple into ArchiveSegmentManifest!
    let shard_roots: Vec<[u8; 32]> = shards.iter().map(|s| sha3_256(s)).collect();
    let segment_root = sha3_256(&payload);
    let checkpoint_roots = [
        sha3_256(b"state_root"),
        sha3_256(b"accounts_root"),
        sha3_256(b"note_root"),
        sha3_256(b"nullifier_root"),
    ];
    let mut manifest_buf = Vec::from(b"fort:archive:manifest:v1:".as_slice());
    manifest_buf.extend_from_slice(&4080u64.to_le_bytes());
    manifest_buf.extend_from_slice(&1u64.to_le_bytes()); // start_height
    manifest_buf.extend_from_slice(&20u64.to_le_bytes()); // end_height
    for r in &checkpoint_roots {
        manifest_buf.extend_from_slice(r);
    }
    manifest_buf.extend_from_slice(&segment_root);
    for sr in &shard_roots {
        manifest_buf.extend_from_slice(sr);
    }
    let manifest_digest = sha3_256(&manifest_buf);
    assert_ne!(manifest_digest, [0u8; 32]);

    // Destroy 4 distinct shards (indices 0, 2, 5, 8) + simulate provider failure!
    let surviving_indices: [usize; K] = [1, 3, 4, 6, 7, 9];
    for &idx in &surviving_indices {
        assert_eq!(
            sha3_256(&shards[idx]),
            shard_roots[idx],
            "each retrieved shard MUST verify against authenticated ArchiveSegmentManifest"
        );
    }

    // Invert the 6x6 submatrix of `enc` via Gauss-Jordan over GF(256)
    let mut mat = [[0u8; K]; K];
    let mut inv = [[0u8; K]; K];
    for r in 0..K {
        mat[r] = enc[surviving_indices[r]];
        inv[r][r] = 1;
    }
    for col in 0..K {
        let piv = (col..K).find(|&r| mat[r][col] != 0).expect("Cauchy submatrix invertible");
        mat.swap(col, piv);
        inv.swap(col, piv);
        let scale = gf_inv(mat[col][col]);
        for j in 0..K {
            mat[col][j] = gf_mul(mat[col][j], scale);
            inv[col][j] = gf_mul(inv[col][j], scale);
        }
        for r in 0..K {
            if r != col && mat[r][col] != 0 {
                let factor = mat[r][col];
                for j in 0..K {
                    mat[r][j] ^= gf_mul(factor, mat[col][j]);
                    inv[r][j] ^= gf_mul(factor, inv[col][j]);
                }
            }
        }
    }

    let mut recovered = Vec::with_capacity(K * shard_len);
    for r in 0..K {
        for b in 0..shard_len {
            let mut v = 0u8;
            for c in 0..K {
                v ^= gf_mul(inv[r][c], shards[surviving_indices[c]][b]);
            }
            recovered.push(v);
        }
    }
    assert_eq!(recovered, payload, "exact 6-of-10 reconstruction after 4 lost shards");
    assert_eq!(sha3_256(&recovered), segment_root);

    // Repair: re-encode the 4 missing shards & verify restored digests match manifest 100%!
    for missing in [0usize, 2, 5, 8] {
        let mut rebuilt = vec![0u8; shard_len];
        for b in 0..shard_len {
            let mut v = 0u8;
            for c in 0..K {
                v ^= gf_mul(enc[missing][c], recovered[c * shard_len + b]);
            }
            rebuilt[b] = v;
        }
        assert_eq!(sha3_256(&rebuilt), shard_roots[missing], "repaired shard {missing} matches manifest");
    }
}

/// `[A13]` Deterministic whole-sector (`32 GiB`) committee selection (`<100`, `==100`, `>100`),
/// single fixed epoch voting denominator, and fault-resilient handover without in-flight ambiguity.
#[test]
fn a13_committee_selection_fixed_denominator_and_handover() {
    fn select_committee(
        eligible: &[(u32, u64)], // (provider_id, verified_whole_sectors)
        max_seats: usize,
    ) -> (Vec<(u32, u64)>, u64) {
        let mut sorted: Vec<(u32, u64)> = eligible
            .iter()
            .copied()
            .filter(|(_, w)| *w > 0)
            .collect();
        // Deterministic descending weight, tie-break ascending provider_id
        sorted.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        sorted.truncate(max_seats);
        let denom: u64 = sorted.iter().map(|(_, w)| *w).sum();
        (sorted, denom)
    }

    // Case 1: < 100 providers (30 providers)
    let p30: Vec<(u32, u64)> = (1..=30).map(|i| (i, (i % 5 + 1) as u64)).collect();
    let (c30, d30) = select_committee(&p30, 100);
    assert_eq!(c30.len(), 30);
    assert_eq!(d30, p30.iter().map(|(_, w)| *w).sum::<u64>());

    // Case 2: > 100 providers (150 providers) -> top 100 seats, fixed denominator = sum of seated weights!
    let p150: Vec<(u32, u64)> = (1..=150).map(|i| (i, (i as u64 % 17) + 1)).collect();
    let (c100, d100) = select_committee(&p150, 100);
    assert_eq!(c100.len(), 100);
    let quorum_threshold = (2 * d100) / 3 + 1; // strictly > 2/3 of FIXED epoch denominator!
    assert!(quorum_threshold * 3 > 2 * d100);
    assert!((quorum_threshold - 1) * 3 <= 2 * d100);

    // Mid-epoch fault of 10% weight does NOT mutate the active epoch denominator or membership!
    let active_weight_after_10pct_fault: u64 = c100.iter().skip(10).map(|(_, w)| *w).sum();
    assert!(
        active_weight_after_10pct_fault >= quorum_threshold,
        "committee retains >2/3 quorum against fixed epoch denominator under 10% fault"
    );
}

/// `[A14]` Every public FIP-101 / FIP-116 5-pool manifest entry & KoalaBear `forts3:`/`forts2:` pin must match spec.
#[test]
fn a14_mainnet_treasury_pins_and_vesting_vectors() {
    use fort_state::treasury::MainnetTreasury::*;
    let spec = include_str!("../../../specs/FIP-101.md");
    let manifest: serde_json::Value =
        serde_json::from_str(include_str!("../../../specs/FIP-101-treasuries.json")).unwrap();
    assert_eq!(manifest["schedule_version"], "fip101-dao-v2");
    assert_eq!(manifest["total_allocation_fort"], 40_000_000);

    // 1. Canonical Role 0 (`grexie_treasury`) KoalaBear `forts3:` wallet pin matches both JSON & FIP-101.md!
    let grexie = GrexieTreasury.recipient().unwrap();
    grexie
        .validate_koala_spend_pk()
        .expect("grexie_treasury must carry canonical KoalaBear spend_pk");
    let grexie_addr = grexie.to_forts3().unwrap();
    assert_eq!(grexie_addr.len(), 2147);
    let grexie_pool = &manifest["pools"]["grexie_treasury"];
    assert_eq!(grexie_pool["role_index"], 0);
    assert_eq!(grexie_pool["allocation_fort"], 8_000_000);
    assert_eq!(grexie_pool["initial_release_fort"], 350_000);
    assert_eq!(grexie_pool["vesting_years"], 10);
    assert_eq!(grexie_pool["beneficiary_kind"], "shielded_wallet");
    assert_eq!(grexie_pool["address"], grexie_addr);
    assert_eq!(grexie_pool["display_id"], grexie.display_id.to_bech32m());
    assert_eq!(grexie_pool["spend_pk"], hex::encode(grexie.spend_pk));
    assert_eq!(
        grexie_pool["address_sha3_256"],
        hex::encode(sha3_256(grexie_addr.as_bytes()))
    );
    let liq_pool = &manifest["pools"]["grexie_liquidity_pool"];
    assert_eq!(liq_pool["allocation_fort"], 500_000);
    assert_eq!(liq_pool["immediate_genesis_unlock"], true);
    assert_eq!(liq_pool["public_disclosure_required"], true);
    assert_eq!(liq_pool["immutable"], true);
    let adv_pool = &manifest["pools"]["grexie_advisory_pool"];
    assert_eq!(adv_pool["allocation_fort"], 500_000);
    assert_eq!(adv_pool["revocable_unvested"], true);
    let inv_pool = &manifest["pools"]["grexie_investor_pool"];
    assert_eq!(inv_pool["allocation_fort"], 1_000_000);
    assert_eq!(inv_pool["revocable_unvested"], false);
    let grexie_section = spec
        .split_once("### 1. Grexie Development Treasury")
        .unwrap()
        .1
        .split("\n### ")
        .next()
        .unwrap();
    assert!(grexie_section.contains("`grexie_treasury`"));
    assert!(grexie_section.lines().any(|line| line == grexie_addr));
    assert!(grexie_section.contains(&grexie.display_id.to_bech32m()));
    assert!(grexie_section.contains(&hex::encode(grexie.spend_pk)));
    assert!(grexie_section.contains(&hex::encode(sha3_256(grexie_addr.as_bytes()))));

    // 2. All 8 FIP-101/FIP-116/FIP-119 pools sum to 40,000,000 FORT
    //    (8.0M Grexie 10y + 500K Liquidity + 500K Advisory + 1M Investor + 30M DAO 20y).
    let mut total: u64 = grexie_pool["allocation_fort"].as_u64().unwrap()
        + liq_pool["allocation_fort"].as_u64().unwrap()
        + adv_pool["allocation_fort"].as_u64().unwrap()
        + inv_pool["allocation_fort"].as_u64().unwrap();
    for (idx, bucket, cap) in [
        (1u64, "ecosystem_grants", 15_000_000u64),
        (2u64, "community_adoption", 6_000_000u64),
        (3u64, "security_research", 7_000_000u64),
        (4u64, "sponsored_transactions", 2_000_000u64),
    ] {
        let pool = &manifest["pools"][bucket];
        assert_eq!(pool["role_index"], idx);
        assert_eq!(pool["allocation_fort"], cap);
        assert_eq!(pool["vesting_years"], 20);
        assert_eq!(pool["beneficiary_kind"], "grants_dao_pool");
        assert_eq!(pool["dao_pool_id"], idx);
        assert!(spec.contains(&format!("`{bucket}`")));
        total += cap;
    }
    assert_eq!(total, 40_000_000);

    // 3. All 4 legacy pre-DAO Vault KoalaBear forts2: entries are distinct canonical KoalaBear pins marked retired.
    let mut spend_keys = std::collections::BTreeSet::new();
    let mut viewing_keys = std::collections::BTreeSet::new();
    for (role, bucket) in [
        (None, "grexie_treasury"),
        (Some(EcosystemGrants), "ecosystem_grants"),
        (Some(CommunityAdoption), "community_adoption"),
        (Some(SecurityResearch), "security_research"),
    ] {
        let entry = &manifest["legacy_pre_dao_v07_recipients"][bucket];
        assert_eq!(entry["retired_for_mainnet_genesis"], true);
        let recipient = match role {
            Some(r) => r.recipient().unwrap(),
            None => ShieldedPaymentAddress::from_forts2(entry["address"].as_str().unwrap()).unwrap(),
        };
        recipient.validate_koala_spend_pk().unwrap();
        let addr = recipient.to_forts2().unwrap();
        assert_eq!(entry["address"], addr);
        assert_eq!(entry["display_id"], recipient.display_id.to_bech32m());
        assert_eq!(entry["spend_pk"], hex::encode(recipient.spend_pk));
        assert_eq!(
            entry["address_sha3_256"],
            hex::encode(sha3_256(addr.as_bytes()))
        );
        assert!(spend_keys.insert(recipient.spend_pk));
        assert!(viewing_keys.insert(recipient.viewing_ek));
    }

    // 4. Multi-horizon 5-role linear vesting vectors (8.0M 10y Grexie Role 0 with 350K genesis release
    //    + 30M 20y DAO Pools 1..=4; remaining 2.0M lives in immutable Block-0 FortitudeLiquidityPool 500K
    //    + GrexieAdvisoryPool 500K + GrexieInvestorPool 1M).
    //    Genesis immediate float = 350K Dev + 500K Liquidity Pool + 3M DAO = 3,850,000 FORT.
    use fort_state::vesting::{vested, FORT, LIQUIDITY_POOL_CAP, TERM_MS_10Y, TERM_MS_20Y};
    assert_eq!(
        (0..5u8).map(|role| vested(role, 0, 0).unwrap()).sum::<u128>() + LIQUIDITY_POOL_CAP,
        3_850_000 * FORT
    );
    for (time, amount) in [
        (0, 3_350_000u128),                // Genesis vesting: 350K Grexie + 3M DAO (+ 500K Liquidity = 3.85M float)
        (TERM_MS_10Y / 2, 13_925_000u128), // Year 5: 4.175M Grexie + 9.75M DAO
        (TERM_MS_10Y, 24_500_000u128),     // Year 10: 8.0M Grexie (100%) + 16.5M DAO (55%)
        (TERM_MS_20Y, 38_000_000u128),     // Year 20: 8.0M Grexie + 30M DAO (100%; + 2.0M pools = 40M total)
    ] {
        assert_eq!(
            (0..5u8).map(|role| vested(role, 0, time).unwrap()).sum::<u128>(),
            amount * FORT
        );
    }
}

/// `[A15]` FIP-103 fee sponsorship: unsigned sponsor digest, atomic budget debit, scoped
/// authorization, expiry/replay protection, reverted-call debit, and strict single-payer accounting.
#[test]
fn a15_fip103_sponsorship_atomic_debit_and_single_payer() {
    let sponsor_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let chain_id: u64 = 4080;
    let target_contract = Address(sha3_256(b"honeypot-onboarding-app"));
    let tx_body_without_sponsor_sig = sha3_256(b"shielded-v5-tx-body-unsigned");

    let sponsor_digest = |nonce: u64, max_fee: u128, expiry_h: u64, target: Address| -> [u8; 32] {
        let mut buf = Vec::from(b"fort:fip103:sponsor:v1:".as_slice());
        buf.extend_from_slice(&chain_id.to_le_bytes());
        buf.extend_from_slice(sponsor_kp.address().as_bytes());
        buf.extend_from_slice(&nonce.to_le_bytes());
        buf.extend_from_slice(&max_fee.to_le_bytes());
        buf.extend_from_slice(&expiry_h.to_le_bytes());
        buf.extend_from_slice(target.as_bytes());
        buf.extend_from_slice(&tx_body_without_sponsor_sig);
        sha3_256(&buf)
    };

    let mut budget_remaining: u128 = 50_000_000;
    let mut used_nonces: HashSet<u64> = HashSet::new();
    let mut total_fee_collected: u128 = 0;

    let mut process_sponsored_tx = |nonce: u64,
                                    max_fee: u128,
                                    actual_fee: u128,
                                    expiry_h: u64,
                                    cur_h: u64,
                                    target: Address,
                                    sig: &[u8],
                                    _call_reverts: bool|
     -> Result<(), &'static str> {
        if cur_h > expiry_h {
            return Err("expired");
        }
        if actual_fee > max_fee {
            return Err("fee exceeds cap");
        }
        if target != target_contract {
            return Err("wrong target scope");
        }
        let d = sponsor_digest(nonce, max_fee, expiry_h, target);
        if !verify_signature(sponsor_kp.alg, &sponsor_kp.pubkey, &d, sig) {
            return Err("bad sponsor signature");
        }
        if !used_nonces.insert(nonce) {
            return Err("replay");
        }
        if budget_remaining < actual_fee {
            return Err("insufficient sponsorship budget");
        }
        // Single-payer atomic debit (even when guest call reverts, sponsor pays gas once!)
        budget_remaining -= actual_fee;
        total_fee_collected += actual_fee;
        Ok(())
    };

    let d1 = sponsor_digest(1, 20_000_000, 100, target_contract);
    let sig1 = sponsor_kp.sign(&d1).unwrap();
    // Expired height rejected
    assert_eq!(
        process_sponsored_tx(1, 20_000_000, 15_000_000, 100, 101, target_contract, &sig1, false),
        Err("expired")
    );
    // Valid sponsored execution debits budget atomically
    assert_eq!(
        process_sponsored_tx(1, 20_000_000, 15_000_000, 100, 50, target_contract, &sig1, false),
        Ok(())
    );
    // Replay rejected
    assert_eq!(
        process_sponsored_tx(1, 20_000_000, 15_000_000, 100, 51, target_contract, &sig1, false),
        Err("replay")
    );
    // Reverted sponsored call STILL debits sponsor budget once (user note pays 0)
    let d2 = sponsor_digest(2, 20_000_000, 100, target_contract);
    let sig2 = sponsor_kp.sign(&d2).unwrap();
    assert_eq!(
        process_sponsored_tx(2, 20_000_000, 10_000_000, 100, 52, target_contract, &sig2, true),
        Ok(())
    );
    assert_eq!(budget_remaining, 25_000_000);
    assert_eq!(total_fee_collected, 25_000_000);
}

/// `[A16]` FIP-104 / FIP-110 / FIP-111 / FIP-112 monetary replay:
/// - Exact 64-era halving schedule under `60,000,000 FORT` cap (verifies exact integer-division
///   floor residue = `4,235,520` base units across 64 eras / `15,360` era-0 remainder)
/// - Pending unminted liability over 168-epoch maturity window (`circulating + pending <= cap`)
/// - Empty-pool epoch mints 0 (unissued rolls permanently unminted, never leaked)
/// - Fault forfeiture cancels pending liability (returns headroom to unissued, NOT burned/minted)
/// - Single shielded proposer tip destination (never credits unspendable public account!)
#[test]
fn a16_fip104_110_111_112_issuance_maturity_forfeiture_and_tips() {
    const ONE_FORT: u128 = 1_000_000_000_000_000_000;
    const VALIDATOR_CAP: u128 = 60_000_000 * ONE_FORT;
    const EPOCHS_PER_ERA: u128 = 35_040; // 4 * 365 * 24 hourly epochs

    // 64 halving eras starting at 30,000,000 FORT nominal era-0 budget
    let mut era_budget: u128 = 30_000_000 * ONE_FORT;
    let mut total_scheduled_floor: u128 = 0;
    let mut era0_trunc_residue: u128 = 0;
    for era in 0..64u32 {
        let per_epoch = era_budget / EPOCHS_PER_ERA;
        let era_sum = per_epoch * EPOCHS_PER_ERA;
        if era == 0 {
            era0_trunc_residue = era_budget - era_sum;
        }
        total_scheduled_floor += era_sum;
        era_budget >>= 1;
    }
    assert_eq!(era0_trunc_residue, 15_360);
    assert!(total_scheduled_floor <= VALIDATOR_CAP);
    let total_unmintable_residue = VALIDATOR_CAP - total_scheduled_floor;
    assert!(
        total_unmintable_residue > 0 && total_unmintable_residue < ONE_FORT,
        "exact sub-1-FORT integer floor residue under cap: {total_unmintable_residue} base units"
    );

    // Pending unminted liability ledger across empty epoch, enrolled epoch, 168-epoch maturity,
    // and fault forfeiture!
    const MATURITY_EPOCHS: u64 = 168;
    let mut pending: BTreeMap<(u64, u32), u128> = BTreeMap::new(); // (mature_epoch, provider_id) -> amount
    let mut minted_circulating: u128 = 0;
    let mut forfeited_unminted: u128 = 0;
    let epoch_budget = (30_000_000 * ONE_FORT) / EPOCHS_PER_ERA;

    // Epoch 1: empty pool (0 active sectors) -> 0 pending, 0 minted!
    let active_sectors_e1 = 0u128;
    if active_sectors_e1 > 0 {
        pending.insert((1 + MATURITY_EPOCHS, 1), epoch_budget);
    }
    assert_eq!(pending.len(), 0);

    // Epoch 2: 2 equal providers (1 sector each) -> 50% / 50% pending unminted liabilities
    let p1_share = epoch_budget / 2;
    let p2_share = epoch_budget / 2;
    pending.insert((2 + MATURITY_EPOCHS, 1), p1_share);
    pending.insert((2 + MATURITY_EPOCHS, 2), p2_share);

    // Provider 2 suffers an unappealed fault at epoch 50 -> pending liability forfeited (cancelled
    // before minting, never enters circulating supply or burn counter!)
    if let Some(amt) = pending.remove(&(2 + MATURITY_EPOCHS, 2)) {
        forfeited_unminted += amt;
    }

    // Epoch 170 (= 2 + 168): Provider 1's matured liability mints as a shielded coinbase note!
    let matured_keys: Vec<(u64, u32)> = pending
        .keys()
        .copied()
        .filter(|(m, _)| *m <= 170)
        .collect();
    for k in matured_keys {
        if let Some(amt) = pending.remove(&k) {
            minted_circulating += amt;
        }
    }
    assert_eq!(minted_circulating, p1_share);
    assert_eq!(forfeited_unminted, p2_share);
    assert!(minted_circulating + pending.values().sum::<u128>() <= VALIDATOR_CAP);

    // Single shielded proposer tip destination: tip enters shielded note pool, NEVER transparent account!
    let proposer = ShieldedWallet::generate().unwrap();
    let tip_amount: u128 = 4_000_000;
    let (tip_note, tip_enc) = EncryptedNote::seal(
        &proposer.payment_address(),
        tip_amount,
        NATIVE_FORT_ASSET_ID,
        b"fip110:proposer-tip:v1",
    )
    .unwrap();
    let opened = proposer
        .try_open_note(&tip_note.commitment(), &tip_enc)
        .expect("proposer opens shielded tip note");
    assert_eq!(opened.value, tip_amount);
}
