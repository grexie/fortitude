//! `v0.8.9` (Protocol V16) Grok Remediation Regression Suite.
//!
//! Covers:
//! - `CONSENSUS-003`: Weighted committee handover warm-up/floor + immutable epoch denominator + `frozen_fallback`
//! - `CONSENSUS-004`: Protocol V16 mandatory `genesis_hash` + `fort:bft:vote:v3:` committee_root binding
//! - `CONSENSUS-009`: Pipelined crash-recovery Commit lock preservation across SQLite restarts
//! - `CONSENSUS-010`: FIP-117 V16 non-refundable horizon/occupancy surcharges & bounded overflow spill
//! - `STORAGE-002`: Strict REST RPC query-parameter allowlist (HTTP 400 on unknown parameters)
//! - `STORAGE-003`: Disk-backed `SqliteStateProvider` snapshot export/import round-trip
//! - `NETWORK-001`: Bounded `SystemTx` mempool cap

use fort_crypto::{Address, LocalKeypairSigner, PqKeypair, SigAlg};
use fort_node::{
    bft::{BftVote, BftVoteType, QuorumCertificate},
    committee::{
        compute_weighted_committee_root, select_weighted_committee_with_policy,
        CommitteeHandoverPolicy, StorageCandidate, WeightedSeat,
    },
    rpc::{start_rpc_server, RpcQueueConfig},
    types::{default_genesis_hash, SystemTxAction, SystemTxBody, TxBody, TxEnvelope, TxKind},
    upgrade::{ProtocolSchedule, PROTOCOL_VERSION_V16_089},
    FortNode, NodeConfig,
};
use fort_state::{
    deferred_scheduling_surcharge_fuel, BftLockState, MemoryStateProvider, SqliteStateProvider,
    StateProvider, StateRoots, StateWriteBatch, MAX_DEFERRED_OVERFLOW_SLOTS,
    MAX_TOTAL_PENDING_DEFERRED,
};
use fort_vm::FortVm;
use std::sync::Arc;

fn make_v16_node(chain_id: u64, kp: PqKeypair, roster: Vec<Address>) -> FortNode {
    let mut cfg = NodeConfig::devnet_default().unwrap();
    cfg.chain_id = chain_id;
    cfg.genesis_hash = default_genesis_hash(chain_id);
    cfg.validator_key = kp;
    cfg.trusted_validators = roster;
    cfg.protocol_schedule = ProtocolSchedule::v16_089_genesis();
    FortNode::new(
        cfg,
        Arc::new(MemoryStateProvider::new()),
        FortVm::with_v15_defaults().unwrap().with_chain_id(chain_id),
    )
}

async fn http_get(addr: std::net::SocketAddr, path_and_query: &str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "GET {path_and_query} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.unwrap();
    String::from_utf8_lossy(&out).to_string()
}

#[test]
fn consensus_003_weighted_committee_handover_floor_and_frozen_fallback() {
    let mut candidates = Vec::new();
    let mut fallback = Vec::new();
    for i in 0..12u8 {
        let kp = PqKeypair::from_seed(SigAlg::MlDsa65, &[i + 10; 32]).unwrap();
        let addr = kp.address();
        fallback.push(addr);
        candidates.push(StorageCandidate {
            validator: addr,
            operator_id: [i + 10; 32],
            verified_active_sectors: 10, // 120 total < 200
            equivocated: false,
        });
    }
    let policy = CommitteeHandoverPolicy {
        min_total_sectors: 200,
        min_sector_warmup_epochs: 0,
        min_handover_epoch: 2,
    };
    // Epoch 1 (< min_handover_epoch) & 120 sectors (< 200) MUST hold frozen_fallback!
    let sel = select_weighted_committee_with_policy(1, &candidates, &[], &fallback, policy);
    assert!(
        sel.frozen_fallback,
        "CONSENSUS-003: pre-handover epoch / below min_total_sectors MUST trigger frozen_fallback"
    );

    // Once epoch >= min_handover_epoch AND total_sectors >= 200 with >= 10 distinct operators, handover activates!
    for c in &mut candidates {
        c.verified_active_sectors = 20; // 240 total >= 200
    }
    let sel2 = select_weighted_committee_with_policy(2, &candidates, &[], &fallback, policy);
    assert!(
        !sel2.frozen_fallback,
        "CONSENSUS-003: once epoch & sector floors are met, weighted handover must activate"
    );
    assert!(sel2.total_weight > 0);
}

#[test]
fn consensus_004_v16_mandatory_genesis_hash_and_v3_committee_root_binding() {
    let chain_id = 431491u64;
    let gh_a = default_genesis_hash(chain_id);
    let gh_b = [0xEEu8; 32];
    let kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let seat = WeightedSeat {
        validator: kp.address(),
        weight: 100,
        operator_id: [0x01; 32],
    };
    let croot = compute_weighted_committee_root(std::slice::from_ref(&seat));
    let profile = [0x55u8; 32];
    let signer = LocalKeypairSigner::new(kp.clone());

    // V16 QC WITHOUT profile MUST be rejected (DOCS-001 / CONSENSUS-004)!
    let vote_no_profile = BftVote::sign_with_signer(
        chain_id,
        gh_a,
        PROTOCOL_VERSION_V16_089,
        Some(croot),
        None,
        1,
        0,
        BftVoteType::Commit,
        [0x77; 32],
        10_000,
        StateRoots::default(),
        [0x88; 32],
        None,
        &signer,
    )
    .unwrap();
    let qc_no_profile = QuorumCertificate::from_votes(&[vote_no_profile]).unwrap();
    assert!(
        qc_no_profile
            .verify_weighted(chain_id, gh_a, std::slice::from_ref(&seat))
            .is_err(),
        "CONSENSUS-004: V16 QC missing profile MUST fail closed"
    );

    // Valid V16 fort:bft:vote:v3: QC with both committee_root and profile MUST pass!
    let vote = BftVote::sign_with_signer(
        chain_id,
        gh_a,
        PROTOCOL_VERSION_V16_089,
        Some(croot),
        Some(profile),
        1,
        0,
        BftVoteType::Commit,
        [0x77; 32],
        10_000,
        StateRoots::default(),
        [0x88; 32],
        None,
        &signer,
    )
    .unwrap();
    let qc = QuorumCertificate::from_votes(&[vote]).unwrap();
    assert!(
        qc.verify_weighted(chain_id, gh_a, std::slice::from_ref(&seat))
            .is_ok(),
        "valid V16 weighted QC with matching genesis_hash, committee_root, and profile must pass"
    );
    assert!(
        qc.verify_weighted(chain_id, gh_b, std::slice::from_ref(&seat))
            .is_err(),
        "CONSENSUS-004: cross-genesis QC replay MUST be rejected"
    );
    let other_seat = WeightedSeat {
        validator: kp.address(),
        weight: 99,
        operator_id: [0x01; 32],
    };
    assert!(
        qc.verify_weighted(chain_id, gh_a, std::slice::from_ref(&other_seat))
            .is_err(),
        "CONSENSUS-004: mismatched weighted committee_root MUST be rejected"
    );
}

#[test]
fn consensus_009_pipelined_commit_lock_survives_restart() {
    let dir = std::env::temp_dir().join(format!(
        "fort-v089-c009-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("node.sqlite");
    let kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let roster = vec![kp.address()];
    let chain_id = 431492u64;

    let bh1 = [0x41; 32];
    let bh2 = [0x42; 32];
    {
        let provider = Arc::new(SqliteStateProvider::open(&db_path).unwrap());
        let mut cfg = NodeConfig::devnet_default().unwrap();
        cfg.chain_id = chain_id;
        cfg.genesis_hash = default_genesis_hash(chain_id);
        cfg.validator_key = kp.clone();
        cfg.trusted_validators = roster.clone();
        cfg.protocol_schedule = ProtocolSchedule::v16_089_genesis();
        let node = FortNode::new(cfg, provider, FortVm::with_v15_defaults().unwrap());
        let lock = BftLockState {
            height: 5,
            highest_round: 2,
            locked_round: Some(2),
            locked_block_hash: Some(bh1),
            valid_round: Some(2),
            valid_block_hash: Some(bh1),
            high_qc_json: None,
            locked_block_json: None,
            last_tc_json: None,
        };
        node.record_bft_commit_vote_with_lock(5, 2, bh1, &lock)
            .unwrap();
    }

    // Reopen fresh provider from disk (simulating crash recovery): per-height lock & vote guard MUST persist!
    {
        let provider = Arc::new(SqliteStateProvider::open(&db_path).unwrap());
        let restored = provider
            .load_bft_lock_state_for_height(chain_id, &kp.address(), 5)
            .unwrap()
            .expect("persisted per-height lock at h=5");
        assert_eq!(restored.height, 5);
        assert_eq!(restored.locked_round, Some(2));
        assert_eq!(restored.locked_block_hash, Some(bh1));

        let mut cfg = NodeConfig::devnet_default().unwrap();
        cfg.chain_id = chain_id;
        cfg.genesis_hash = default_genesis_hash(chain_id);
        cfg.validator_key = kp;
        cfg.trusted_validators = roster;
        cfg.protocol_schedule = ProtocolSchedule::v16_089_genesis();
        let node = FortNode::new(cfg, provider, FortVm::with_v15_defaults().unwrap());
        assert!(
            node.record_bft_vote_durably(5, 2, BftVoteType::Commit, bh2)
                .is_err(),
            "CONSENSUS-009: conflicting commit vote after crash-restart MUST fail closed"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn consensus_010_deferred_surcharge_and_overflow_spill_bounds() {
    assert_eq!(MAX_DEFERRED_OVERFLOW_SLOTS, 60);
    assert_eq!(deferred_scheduling_surcharge_fuel(600, 0), 0);
    assert_eq!(
        deferred_scheduling_surcharge_fuel(600, MAX_TOTAL_PENDING_DEFERRED / 4),
        0
    );
    assert_eq!(deferred_scheduling_surcharge_fuel(24 * 3600, 0), 12_000);
    assert_eq!(
        deferred_scheduling_surcharge_fuel(0, MAX_TOTAL_PENDING_DEFERRED / 2),
        625_000
    );
}

#[tokio::test]
async fn storage_002_rpc_rejects_unknown_query_parameters_with_400() {
    let kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let roster = vec![kp.address()];
    let node = make_v16_node(431493, kp, roster);

    let rpc_srv = start_rpc_server(
        node,
        "127.0.0.1:0".parse().unwrap(),
        RpcQueueConfig::default(),
    )
    .await
    .unwrap();
    let addr = rpc_srv.local_addr();

    let ok_resp = http_get(addr, "/status").await;
    assert!(ok_resp.starts_with("HTTP/1.1 200"), "got: {ok_resp}");

    let bad_status = http_get(addr, "/status?bogus=1").await;
    assert!(
        bad_status.starts_with("HTTP/1.1 400"),
        "STORAGE-002: /status?bogus=1 must return 400, got: {}",
        bad_status.lines().next().unwrap_or("")
    );

    let bad_logs = http_get(addr, "/logs?invalid_filter=abc").await;
    assert!(
        bad_logs.starts_with("HTTP/1.1 400"),
        "STORAGE-002: /logs?invalid_filter=abc must return 400, got: {}",
        bad_logs.lines().next().unwrap_or("")
    );

    let bad_supply = http_get(addr, "/supply?height=1").await;
    assert!(
        bad_supply.starts_with("HTTP/1.1 400"),
        "STORAGE-002: /supply?height=1 must return 400, got: {}",
        bad_supply.lines().next().unwrap_or("")
    );
}

#[test]
fn storage_003_sqlite_disk_backed_snapshot_roundtrip() {
    let dir = std::env::temp_dir().join(format!(
        "fort-v089-s003-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let src_db = dir.join("src.sqlite");
    let dst_db = dir.join("dst.sqlite");
    let src = SqliteStateProvider::open(&src_db).unwrap();
    let mut batch = StateWriteBatch::default();
    batch
        .storage
        .insert((Address([0x12; 32]), b"k1".to_vec()), Some(b"v1".to_vec()));
    src.commit_batch(batch).unwrap();
    let snap = src.export_snapshot().unwrap();

    let expected_roots = src.state_roots().unwrap();
    let dst = SqliteStateProvider::open(&dst_db).unwrap();
    dst.import_snapshot_verified(snap, expected_roots, None)
        .unwrap();
    assert_eq!(dst.state_roots().unwrap(), expected_roots);
    assert_eq!(
        dst.get_storage(&Address([0x12; 32]), b"k1").unwrap().as_deref(),
        Some(b"v1".as_slice())
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn network_001_system_tx_mempool_admission_is_bounded() {
    let kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let roster = vec![kp.address()];
    let chain_id = 431494u64;
    let node = make_v16_node(chain_id, kp.clone(), roster);

    let mut accepted = 0usize;
    let mut first_err = None;
    for i in 1..=300u64 {
        let env = TxEnvelope::sign_system(
            TxBody {
                chain_id,
                gas_limit: 50_000,
                gas_price: 0,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::System(SystemTxBody {
                    sender: kp.address(),
                    epoch: 1,
                    seq: i,
                    genesis_hash: Some(default_genesis_hash(chain_id)),
                    action: SystemTxAction::BeaconCommit {
                        epoch: 1,
                        commitment: [i as u8; 32],
                    },
                }),
            },
            &kp,
        )
        .unwrap();
        match node.submit_tx(env) {
            Ok(_) => accepted += 1,
            Err(e) => {
                first_err = Some(e.to_string());
                break;
            }
        }
    }
    assert!(
        accepted > 0 && first_err.is_some(),
        "NETWORK-001: SystemTx mempool must admit valid system txs up to cap and reject excess (accepted={accepted}, first_err={first_err:?})"
    );
}

#[tokio::test]
async fn reaudit_v16_frozen_fallback_cert_and_replay_and_mid_epoch_proposer_parity() {
    let kps: Vec<PqKeypair> = (0..4u8)
        .map(|i| PqKeypair::from_seed(SigAlg::MlDsa65, &[0x90 + i; 32]).unwrap())
        .collect();
    let roster: Vec<Address> = kps.iter().map(|k| k.address()).collect();
    let chain_id = 431495u64;
    let gh = default_genesis_hash(chain_id);

    // BLOCKER-1 regression: V16 frozen_fallback block MUST pass BOTH `replay_block_with_committee`
    // AND `import_verified_finality_certificate` (`validate_historical_statement`)!
    let provider = Arc::new(MemoryStateProvider::new());
    let mut cfg = NodeConfig::devnet_default().unwrap();
    cfg.chain_id = chain_id;
    cfg.genesis_hash = gh;
    cfg.validator_key = kps[0].clone();
    cfg.trusted_validators = roster.clone();
    cfg.protocol_schedule = ProtocolSchedule::v16_089_genesis();
    let vm = FortVm::with_v15_defaults().unwrap().with_chain_id(chain_id);
    let node = FortNode::new(cfg.clone(), provider.clone(), vm.clone());

    let sel = node.selected_weighted_committee();
    assert!(
        sel.frozen_fallback,
        "fresh V16 node must start in frozen_fallback during warm-up"
    );
    let expected_prop = node
        .expected_proposer_for_height(1, 0)
        .expect("proposer for height 1 round 0");
    let prop_idx = roster.iter().position(|a| *a == expected_prop).unwrap();
    let mut prop_cfg = cfg.clone();
    prop_cfg.validator_key = kps[prop_idx].clone();
    let prop_node = FortNode::new(prop_cfg, Arc::new(MemoryStateProvider::new()), vm.clone());
    let staged = prop_node
        .build_block_proposal(0, 1_700_000_010_000, None, vec![])
        .await
        .unwrap();
    assert_eq!(staged.block.header.protocol_version, PROTOCOL_VERSION_V16_089);
    assert_eq!(staged.block.header.genesis_hash, Some(gh));
    assert_eq!(staged.block.header.committee_root, Some(sel.committee_root));

    let profile = prop_node
        .active_protocol_params(1)
        .consensus_profile_digest();
    let mut votes = Vec::new();
    for kp in &kps[0..3] {
        let signer = LocalKeypairSigner::new(kp.clone());
        let v = BftVote::sign_with_signer(
            chain_id,
            gh,
            PROTOCOL_VERSION_V16_089,
            Some(sel.committee_root),
            Some(profile),
            1,
            0,
            BftVoteType::Commit,
            staged.block.header.block_hash(),
            staged.block.header.timestamp_ms,
            staged.roots,
            staged.manifest_hash,
            None,
            &signer,
        )
        .unwrap();
        votes.push(v);
    }
    let commit_qc = QuorumCertificate::from_votes(&votes).unwrap();
    let mut finalized_blk = staged.block.clone();
    finalized_blk.bft_qc = Some(commit_qc.clone());

    // 1. Replay on a fresh provider MUST succeed in V16 frozen_fallback!
    let replay_provider = Arc::new(MemoryStateProvider::new());
    FortNode::replay_block_with_committee(
        &finalized_blk,
        gh,
        replay_provider,
        &vm,
        &fort_node::LocalFeeMarket::default(),
        &ProtocolSchedule::v16_089_genesis(),
        &std::collections::BTreeMap::new(),
        true,
        &roster,
    )
    .await
    .expect("BLOCKER-1: V16 frozen_fallback block MUST pass replay_block_with_committee");

    // 2. Importing finalized block + historical finality certificate MUST succeed on RPC/follower!
    node.apply_verified_block(finalized_blk).await.unwrap();
    let cert = commit_qc.to_finality_certificate().unwrap();
    node.import_verified_finality_certificate(cert)
        .expect("BLOCKER-1: V16 frozen_fallback cert MUST pass validate_historical_statement");

    // BLOCKER-2 regression: Mid-epoch exclusion in weighted BFT MUST exclude offender from
    // `expected_proposer_for_height_with_provider` (matching `bft_engine::proposer_for_slot`)
    // without shrinking the immutable `active_committee` quorum denominator!
    let persisted_seats: Vec<fort_state::PersistedCommitteeSeat> = roster
        .iter()
        .enumerate()
        .map(|(i, a)| fort_state::PersistedCommitteeSeat {
            validator: *a,
            operator_id: Address([i as u8 + 1; 32]),
            weight: 100u64,
        })
        .collect();
    let mut meta_ext = fort_state::ChainMetaExt::default();
    meta_ext.active_committee = Some(fort_state::PersistedCommitteeSnapshot {
        epoch: 5,
        total_weight: 400,
        frozen_fallback: false,
        is_bootstrap_committee: false,
        seats: persisted_seats,
    });
    let mut b_ext = StateWriteBatch::default();
    b_ext.chain_meta_ext = Some(meta_ext);
    provider.commit_batch(b_ext).unwrap();

    let excluded_one = vec![roster[0]];
    let params = node.active_protocol_params(2);
    for r in 0..16u32 {
        let p = node
            .expected_proposer_for_height_with_provider(2, r, &params, provider.clone(), &excluded_one)
            .expect("eligible proposer");
        assert_ne!(
            p, roster[0],
            "BLOCKER-2: mid-epoch excluded validator must NEVER be elected proposer at round {r}"
        );
    }
}

