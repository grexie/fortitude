//! `v0.9.3` Comprehensive Audit Remediation Integration Suite (`fort-node`):
//!
//! Covers:
//! - `CONSENSUS-001` (P0): 4-validator BFT unlock on higher-round `PrepareQC` (live & SQLite restart)
//! - `MONETARY-001` (P1): Unrestricted shielded forwarder & public calls serialize against sponsored txs
//! - `STORAGE-001` (P1) & `CAN-009` (P2): V17 multi-epoch `PreCommitSector` & Epoch-0 genesis beacon
//! - `STORAGE-003` (P1): Cold-node rotated handover chain hydration + retired-committee & equivocator forgery rejection
//! - `ZK-001` (P1): 44-chunk depth-30 PoRep sizing (`24 MiB` binary / `36 MiB` JSON) & RPC/sync ingress admission
//! - `PQ-001` (P1): V17 `SealedBatch` rejecting retired `ML-KEM-768` across all callsites
//! - `SDK-001` (P1): RFC 6455 `Sec-WebSocket-Protocol` partner auth never echoing secret token
//! - `CONSENSUS-003` (P2): Weighted beacon quorum (`revealed_weight * 3 > total_weight`) & non-revealer liability forfeiture
//! - `PQ-004` (P2): `/status.shielded_digest_version == 4` on V17 & `unsigned_sponsored_body_digest_for_protocol` `kem_alg` binding
//! - `MONETARY-002` (P2): Reclaimed contract-funded sponsor slot rejecting unauthenticated 1-wei EOA `FORT103F` takeover
//! - `NETWORK-002` / `NETWORK-004` / `NETWORK-006` (P2/P3/P4): Committed-only `/blocks?fields=nullifiers`, minimal unauth `/sync/healthz`, CSP/frame/referrer + `429` headers.

use fort_crypto::{
    compute_value_commitment, random_bytes, sha3_256, Address, EncryptedNote, KemAlg,
    KoalaBatchSeal, PqFuelSchedule, PqKeypair, ShieldedProof, ShieldedPublicInputs,
    ShieldedWallet, SigAlg, SpendWitness, StarkShieldedEngine, NATIVE_FORT_ASSET_ID,
};
use fort_node::{
    beacon::{compute_beacon_commitment, BeaconEngine, BeaconStatus},
    bft::{deterministic_proposer, BftVote, BftVoteType, QuorumCertificate},
    bft_engine::{BftEngine, BftEngineConfig, BftInboundMsg, BftProposalEnvelope, BftRuntimeStats},
    committee::WeightedSeat,
    derive_provider_id,
    economics::SupplySnapshot,
    epoch::{EpochConfig, EpochEngine, EpochWorkWeights},
    fip106_koala_reserved_comm_d, fip106_koala_sdr_seal_profile_v3,
    prover_network::{
        shape_for_batch_size, ProverWorker, ProverWorkerConfig, SealedBatch,
    },
    fee::LocalFeeMarket,
    rpc::{start_rpc_server, RpcQueueConfig},
    scheduler::{
        execute_block_staged_with_committee, execute_block_staged_with_policy,
        partition_parallel_waves, ProposerTipPolicy,
    },
    snapshot::{
        sync_chunked_snapshot_from_http, ChunkedSnapshotManifest, EpochHandoverLink,
        PinnedSnapshotStore, SnapshotChunkPayload,
    },
    sync::{start_sync_server, FinalityCertificate, StateCheckpoint},
    types::{
        default_genesis_hash, FeeSponsorAuth, PublicTxBody, ShieldedTxBody, SystemTxAction,
        SystemTxBody, TxBody, TxEnvelope, TxKind, TxReceipt, TxWitness,
        MAX_POREP_TX_JSON_BYTES, MAX_POREP_TX_SERIALIZED_BYTES,
    },
    upgrade::{ProtocolSchedule, PROTOCOL_VERSION_V16_089, PROTOCOL_VERSION_V17_090},
    Fip106SectorRecord, FortNode, NodeConfig,
};
use fort_state::{
    fip103_sponsor_registry_address, BftLockState, ChainMeta, ChainMetaExt, MemoryStateProvider,
    PersistedCommitteeSeat, PersistedCommitteeSnapshot, SponsorBudget, SponsorBudgetMeta,
    SqliteStateProvider, StateProvider, StateRoots, StateWriteBatch,
};
use fort_vm::FortVm;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn tmp_dir(prefix: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!(
        "fort_v093_{prefix}_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&p).unwrap();
    p
}

async fn raw_http_req(addr: SocketAddr, req: &[u8]) -> (u16, String, Vec<u8>) {
    let s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (mut rd, mut wr) = s.into_split();
    let req_owned = req.to_vec();
    let (tx_done, rx_done) = tokio::sync::oneshot::channel::<()>();
    let write_task = tokio::spawn(async move {
        // Ignore BrokenPipe/ConnectionReset when the server immediately replies (e.g. HTTP 413)
        // and closes before reading an oversized body; keep `wr` open until `rd` sees EOF so
        // hyper never interprets an early client FIN as an aborted request.
        let _ = wr.write_all(&req_owned).await;
        let _ = rx_done.await;
        drop(wr);
    });
    let mut out = Vec::new();
    let _ = rd.read_to_end(&mut out).await;
    let _ = tx_done.send(());
    let _ = write_task.await;
    let split = out
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(out.len());
    let hdr_str = String::from_utf8_lossy(&out[..split]).to_string();
    let body = if split + 4 <= out.len() {
        out[split + 4..].to_vec()
    } else {
        Vec::new()
    };
    let status = hdr_str
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (status, hdr_str, body)
}

async fn raw_http_post(addr: SocketAddr, path: &str, body: &[u8]) -> (u16, String) {
    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    req.extend_from_slice(body);
    let (st, _, resp_body) = raw_http_req(addr, &req).await;
    (st, String::from_utf8_lossy(&resp_body).to_string())
}

async fn produce_v17_bft_block(
    node: &FortNode,
    kps: &[PqKeypair],
    ts_ms: u64,
) -> fort_node::Block {
    let height = node.latest_height() + 1;
    let comm = node.active_committee();
    let local = node.validator_address();
    let round = (0u32..32)
        .find(|&r| deterministic_proposer(&comm, height, r) == Some(local))
        .expect("local validator must be proposer in some round 0..32");
    let staged = node
        .build_block_proposal(round, ts_ms, None, vec![])
        .await
        .unwrap();
    let params = node.active_protocol_params(height);
    let sel = node.selected_weighted_committee();
    let croot = if !sel.seats.is_empty() {
        fort_node::committee::compute_weighted_committee_root(&sel.seats)
    } else {
        fort_node::bft::compute_committee_root(&comm)
    };
    let prof = params.consensus_profile_digest();
    let bh = staged.block.header.block_hash();
    let votes: Vec<BftVote> = kps
        .iter()
        .map(|kp| {
            let signer = fort_crypto::LocalKeypairSigner::new(kp.clone());
            BftVote::sign_with_signer(
                node.chain_id(),
                node.genesis_hash(),
                params.protocol_version,
                Some(croot),
                Some(prof),
                height,
                round,
                BftVoteType::Commit,
                bh,
                staged.block.header.timestamp_ms,
                staged.roots,
                staged.manifest_hash,
                None,
                &signer,
            )
            .unwrap()
        })
        .collect();
    let qc = QuorumCertificate::from_votes(&votes).unwrap();
    node.commit_finalized_block(staged, qc).await.unwrap();
    node.get_block(height).unwrap()
}

// =========================================================================
// 1. CONSENSUS-001 (P0): 4-validator BFT unlock on higher-round PrepareQC
//    (both live AND after SQLite cold restart, with V3 permanently offline)
// =========================================================================
#[tokio::test]
async fn consensus_001_4_validator_unlock_on_higher_round_prepare_qc_live_and_sqlite_restart() {
    let chain_id = 431495u64;
    let gh = default_genesis_hash(chain_id);
    let dir = tmp_dir("consensus001");

    let kps: Vec<PqKeypair> = (0..4u8)
        .map(|i| PqKeypair::from_seed(SigAlg::MlDsa65, &[0x51 + i; 32]).unwrap())
        .collect();
    let roster: Vec<Address> = kps.iter().map(|k| k.address()).collect();

    let make_node_with_db = |idx: usize, db_path: &std::path::Path| -> FortNode {
        let mut cfg = NodeConfig::devnet_default().unwrap();
        cfg.chain_id = chain_id;
        cfg.genesis_hash = gh;
        cfg.validator_key = kps[idx].clone();
        cfg.trusted_validators = roster.clone();
        cfg.protocol_schedule = ProtocolSchedule::v17_090_genesis();
        let prov = Arc::new(SqliteStateProvider::open(db_path).unwrap());
        FortNode::new(cfg, prov, FortVm::with_v17_defaults().unwrap())
    };

    let db_paths: Vec<std::path::PathBuf> = (0..4)
        .map(|i| dir.join(format!("v{i}.sqlite")))
        .collect();
    let nodes: Vec<FortNode> = (0..4)
        .map(|i| make_node_with_db(i, &db_paths[i]))
        .collect();

    let params = nodes[0].active_protocol_params(1);
    let comm = nodes[0].active_committee();
    let sel = nodes[0].selected_weighted_committee();
    let croot = if !sel.seats.is_empty() {
        fort_node::committee::compute_weighted_committee_root(&sel.seats)
    } else {
        fort_node::bft::compute_committee_root(&comm)
    };
    let prof = params.consensus_profile_digest();

    let leader0_idx = roster
        .iter()
        .position(|&a| Some(a) == deterministic_proposer(&comm, 1, 0))
        .unwrap();
    let v0_idx = (leader0_idx + 1) % 4;
    let v1_idx = (leader0_idx + 2) % 4;
    let v2_idx = (leader0_idx + 3) % 4;
    let v3_idx = leader0_idx; // V3 drops permanently offline after forming PrepareQC(1, 1, B_B)

    let staged_a = nodes[leader0_idx]
        .build_block_proposal(0, 1_700_000_001_000, None, vec![])
        .await
        .unwrap();
    let bh_a = staged_a.block.header.block_hash();

    let precommit_votes_a: Vec<BftVote> = [v0_idx, v1_idx, v3_idx]
        .iter()
        .map(|&idx| {
            BftVote::sign_with_signer(
                chain_id,
                gh,
                PROTOCOL_VERSION_V17_090,
                Some(croot),
                Some(prof),
                1,
                0,
                BftVoteType::PreCommit,
                bh_a,
                staged_a.block.header.timestamp_ms,
                staged_a.roots,
                staged_a.manifest_hash,
                None,
                nodes[idx].validator_signer().as_ref(),
            )
            .unwrap()
        })
        .collect();
    let precommit_qc_a = QuorumCertificate::from_votes(&precommit_votes_a).unwrap();

    let lock_a = BftLockState {
        height: 1,
        highest_round: 0,
        locked_round: Some(0),
        locked_block_hash: Some(bh_a),
        valid_round: Some(0),
        valid_block_hash: Some(bh_a),
        high_qc_json: serde_json::to_string(&precommit_qc_a).ok(),
        locked_block_json: serde_json::to_string(&staged_a.block).ok(),
        last_tc_json: None,
    };
    nodes[v0_idx]
        .record_bft_commit_vote_with_lock(1, 0, bh_a, &lock_a)
        .unwrap();

    let leader1_idx = roster
        .iter()
        .position(|&a| Some(a) == deterministic_proposer(&comm, 1, 1))
        .unwrap();
    let tvotes: Vec<BftVote> = [v1_idx, v2_idx, v3_idx]
        .iter()
        .map(|&idx| {
            BftVote::sign_with_signer(
                chain_id,
                gh,
                PROTOCOL_VERSION_V17_090,
                Some(croot),
                Some(prof),
                1,
                0,
                BftVoteType::Timeout,
                [0u8; 32],
                0,
                StateRoots::default(),
                [0u8; 32],
                None,
                nodes[idx].validator_signer().as_ref(),
            )
            .unwrap()
        })
        .collect();
    let tc0 = fort_node::TimeoutCertificate {
        chain_id,
        genesis_hash: gh,
        protocol_version: PROTOCOL_VERSION_V17_090,
        height: 1,
        round: 0,
        votes: tvotes,
    };
    let staged_b = nodes[leader1_idx]
        .build_block_proposal(1, 1_700_000_055_000, None, vec![])
        .await
        .unwrap();
    let env_b = BftProposalEnvelope::sign_with_signer(
        1,
        1,
        staged_b.block.clone(),
        None,
        Some(tc0),
        gh,
        nodes[leader1_idx].validator_signer().as_ref(),
    )
    .unwrap();
    let bh_b = env_b.block.header.block_hash();
    assert_ne!(bh_a, bh_b);

    let prep_votes_b: Vec<BftVote> = [v1_idx, v2_idx, v3_idx]
        .iter()
        .map(|&idx| {
            BftVote::sign_with_signer(
                chain_id,
                gh,
                PROTOCOL_VERSION_V17_090,
                Some(croot),
                Some(prof),
                1,
                1,
                BftVoteType::Prepare,
                bh_b,
                staged_b.block.header.timestamp_ms,
                staged_b.roots,
                staged_b.manifest_hash,
                None,
                nodes[idx].validator_signer().as_ref(),
            )
            .unwrap()
        })
        .collect();
    let prepare_qc_b = QuorumCertificate::from_votes(&prep_votes_b).unwrap();

    // Part A: Live V0 unlocks on higher-round PrepareQC(1, 1, B_B)!
    let mut eng_v0_live = BftEngine::new(
        nodes[v0_idx].clone(),
        BftEngineConfig {
            slot_interval: Duration::from_millis(0),
            ..Default::default()
        },
        Arc::new(BftRuntimeStats::default()),
    )
    .unwrap();
    let _ = eng_v0_live
        .on_message(BftInboundMsg::Proposal(env_b.clone()))
        .await
        .unwrap();
    let _ = eng_v0_live
        .on_message(BftInboundMsg::Qc(prepare_qc_b.clone()))
        .await
        .unwrap();
    assert_eq!(
        eng_v0_live.height(),
        2,
        "CONSENSUS-001: live locked V0 MUST unlock on higher-round PrepareQC(1, 1, B_B)"
    );

    // Part B: SQLite cold restart of V0 durably locked on `(0, B_A)`!
    let db_v0_restart = dir.join("v0_restart.sqlite");
    {
        let n_before = make_node_with_db(v0_idx, &db_v0_restart);
        n_before
            .record_bft_commit_vote_with_lock(1, 0, bh_a, &lock_a)
            .unwrap();
    }
    let n_restarted = make_node_with_db(v0_idx, &db_v0_restart);
    let mut eng_v0_restarted = BftEngine::new(
        n_restarted.clone(),
        BftEngineConfig {
            slot_interval: Duration::from_millis(0),
            ..Default::default()
        },
        Arc::new(BftRuntimeStats::default()),
    )
    .unwrap();
    let _ = eng_v0_restarted
        .on_message(BftInboundMsg::Proposal(env_b.clone()))
        .await
        .unwrap();
    let _ = eng_v0_restarted
        .on_message(BftInboundMsg::Qc(prepare_qc_b.clone()))
        .await
        .unwrap();
    assert_eq!(
        eng_v0_restarted.height(),
        2,
        "CONSENSUS-001: SQLite-restarted locked V0 MUST unlock on higher-round PrepareQC(1, 1, B_B)"
    );

    // Safety invariant: replacing durable Commit-stage lock via `record_bft_commit_vote_with_lock`
    // with bare 1-phase PrepareQC MUST STILL FAIL!
    let bad_commit_lock = BftLockState {
        height: 1,
        highest_round: 1,
        locked_round: Some(1),
        locked_block_hash: Some(bh_b),
        valid_round: Some(1),
        valid_block_hash: Some(bh_b),
        high_qc_json: serde_json::to_string(&prepare_qc_b).ok(),
        locked_block_json: None,
        last_tc_json: None,
    };
    assert!(
        n_restarted
            .record_bft_commit_vote_with_lock(1, 1, bh_b, &bad_commit_lock)
            .is_err(),
        "CONSENSUS-001 safety: Commit-stage lock replacement must still require PreCommitQC"
    );

    // Drive surviving `{V0_restarted, V1, V2}` (V3 completely offline!) until height 1 (`B_B`) finalizes!
    let mut eng_v1 = BftEngine::new(
        nodes[v1_idx].clone(),
        BftEngineConfig {
            slot_interval: Duration::from_millis(0),
            ..Default::default()
        },
        Arc::new(BftRuntimeStats::default()),
    )
    .unwrap();
    let mut eng_v2 = BftEngine::new(
        nodes[v2_idx].clone(),
        BftEngineConfig {
            slot_interval: Duration::from_millis(0),
            ..Default::default()
        },
        Arc::new(BftRuntimeStats::default()),
    )
    .unwrap();
    for eng in [&mut eng_v1, &mut eng_v2] {
        let _ = eng.on_message(BftInboundMsg::Proposal(env_b.clone())).await.unwrap();
        let _ = eng.on_message(BftInboundMsg::Qc(prepare_qc_b.clone())).await.unwrap();
        assert_eq!(eng.height(), 2);
    }

    let mut live_engines = [eng_v0_restarted, eng_v1, eng_v2];
    let mut queue: VecDeque<fort_node::bft_engine::BftOutboundMsg> = VecDeque::new();
    for _step in 0..80 {
        for eng in &mut live_engines {
            if let Ok(msgs) = eng.tick().await {
                queue.extend(msgs);
            }
        }
        while let Some(msg) = queue.pop_front() {
            let inbound = match msg {
                fort_node::bft_engine::BftOutboundMsg::Proposal(p) => BftInboundMsg::Proposal(p),
                fort_node::bft_engine::BftOutboundMsg::Vote(v) => BftInboundMsg::Vote(v),
                fort_node::bft_engine::BftOutboundMsg::Qc(q) => BftInboundMsg::Qc(q),
                fort_node::bft_engine::BftOutboundMsg::TimeoutCert(t) => BftInboundMsg::TimeoutCert(t),
                fort_node::bft_engine::BftOutboundMsg::NeedBlock { .. } => continue,
                fort_node::bft_engine::BftOutboundMsg::Equivocation(ev) => {
                    panic!("CONSENSUS-001: unexpected equivocation evidence: {ev:?}");
                }
            };
            for eng in &mut live_engines {
                if let Ok(out) = eng.on_message(inbound.clone()).await {
                    queue.extend(out);
                }
            }
        }
        if n_restarted.finalized_height() >= 1 && nodes[v1_idx].finalized_height() >= 1 {
            break;
        }
    }
    assert!(
        n_restarted.finalized_height() >= 1,
        "CONSENSUS-001: V0 after SQLite restart + {{V1,V2}} without V3 MUST finalize B_B (got finalized_height={})",
        n_restarted.finalized_height()
    );
    let b1 = n_restarted.get_block(1).expect("block 1 finalized on V0");
    assert_eq!(b1.header.block_hash(), bh_b, "CONSENSUS-001: finalized block 1 must be B_B");

    let _ = std::fs::remove_dir_all(&dir);
}

// =========================================================================
// 2. MONETARY-001 (P1): Unrestricted shielded forwarder & public contract
//    calls serialize against sponsored shielded transfers in wave scheduler
// =========================================================================
#[test]
fn monetary_001_unrestricted_forwarder_and_public_call_serialize_against_sponsored_tx() {
    let forwarder = Address([0x99; 32]);
    assert_ne!(forwarder, fip103_sponsor_registry_address());
    let sponsor_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let sponsor_id = FeeSponsorAuth::derive_sponsor_id(&sponsor_kp.pubkey);

    let make_forwarder_shielded = |nf: u8| TxEnvelope {
        body: TxBody {
            chain_id: 4314,
            gas_limit: 500_000,
            gas_price: 1_000_000,
            read_set: vec![],
            write_set: vec![],
            kind: TxKind::Shielded(ShieldedTxBody {
                anchor_root: [1u8; 32],
                nullifiers: vec![[nf; 32]],
                output_commitments: vec![],
                encrypted_notes: vec![],
                attached_value_commitment: [0u8; 32],
                disclosed_value: None,
                has_mode_b_deposit: false,
                fee: 500_000_000_000,
                caller_tag: [nf; 32],
                target_contract: Some(forwarder),
                deploy_salt: None,
                payload: vec![0xDE, 0xAD, 0xBE, 0xEF],
                fee_sponsor: None,
            }),
        },
        witness: TxWitness::Shielded(ShieldedProof {
            version: 3,
            stark_proof: vec![],
        }),
    };

    let sponsored_tx = TxEnvelope {
        body: TxBody {
            chain_id: 4314,
            gas_limit: 500_000,
            gas_price: 1_000_000,
            read_set: vec![],
            write_set: vec![],
            kind: TxKind::Shielded(ShieldedTxBody {
                anchor_root: [1u8; 32],
                nullifiers: vec![],
                output_commitments: vec![],
                encrypted_notes: vec![],
                attached_value_commitment: [0u8; 32],
                disclosed_value: None,
                has_mode_b_deposit: false,
                fee: 0,
                caller_tag: [0x22; 32],
                target_contract: None,
                deploy_salt: None,
                payload: vec![],
                fee_sponsor: Some(FeeSponsorAuth {
                    sponsor_id,
                    profile: [0u8; 32],
                    sponsor_nonce: 0,
                    max_sponsored_fee: 1_000_000_000_000,
                    expiry_height: 100,
                    target_scope: None,
                    sig_alg: SigAlg::MlDsa65,
                    sponsor_pubkey: sponsor_kp.pubkey.clone(),
                    sponsor_signature: vec![0u8; 64],
                }),
            }),
        },
        witness: TxWitness::Shielded(ShieldedProof {
            version: 3,
            stark_proof: vec![],
        }),
    };

    let public_contract_call = TxEnvelope {
        body: TxBody {
            chain_id: 4314,
            gas_limit: 500_000,
            gas_price: 1_000_000,
            read_set: vec![],
            write_set: vec![],
            kind: TxKind::Public(PublicTxBody {
                sender: Some(sponsor_kp.address()),
                nonce: 0,
                to: Some(forwarder),
                value: 0,
                data: vec![0x01, 0x02, 0x03, 0x04],
            }),
        },
        witness: TxWitness::PqSig {
            sig_alg: SigAlg::MlDsa65,
            pubkey: sponsor_kp.pubkey.clone(),
            signature: vec![0u8; 64],
        },
    };

    let w1 = partition_parallel_waves(&[make_forwarder_shielded(0x11), sponsored_tx.clone()]);
    assert_eq!(w1.len(), 2, "MONETARY-001: forwarder + sponsored MUST be 2 separate waves: {w1:?}");

    let w2 = partition_parallel_waves(&[sponsored_tx.clone(), make_forwarder_shielded(0x12)]);
    assert_eq!(w2.len(), 2, "MONETARY-001: sponsored + forwarder MUST be 2 separate waves: {w2:?}");

    let w3 = partition_parallel_waves(&[public_contract_call, sponsored_tx]);
    assert_eq!(w3.len(), 2, "MONETARY-001: public call + sponsored MUST be 2 separate waves: {w3:?}");
}

// =========================================================================
// 3. STORAGE-001 (P1) & CAN-009 (P2): V17 Epoch-0 genesis committee beacon
//    commit/reveal & multi-epoch PreCommitSector binding without deadlock
// =========================================================================
#[tokio::test]
async fn storage_001_and_can009_v17_epoch0_genesis_beacon_and_multi_epoch_precommit_no_deadlock() {
    let chain_id = 431496u64;
    let gh = default_genesis_hash(chain_id);
    let kps: Vec<PqKeypair> = (0..4u8)
        .map(|i| PqKeypair::from_seed(SigAlg::MlDsa65, &[0x61 + i; 32]).unwrap())
        .collect();
    let roster: Vec<Address> = kps.iter().map(|k| k.address()).collect();

    let mut cfg = NodeConfig::devnet_default().unwrap();
    cfg.chain_id = chain_id;
    cfg.genesis_hash = gh;
    cfg.validator_key = kps[0].clone();
    cfg.trusted_validators = roster.clone();
    cfg.protocol_schedule = ProtocolSchedule::v17_090_genesis();
    let provider = Arc::new(MemoryStateProvider::new());
    let node = FortNode::new(cfg, provider.clone(), FortVm::with_v17_defaults().unwrap());

    let sign_sys = |kp: &PqKeypair, epoch: u64, seq: u64, action: SystemTxAction| -> TxEnvelope {
        let body = TxBody {
            chain_id,
            gas_limit: 500_000,
            gas_price: 0,
            read_set: vec![],
            write_set: vec![],
            kind: TxKind::System(SystemTxBody {
                sender: kp.address(),
                epoch,
                seq,
                action,
                genesis_hash: Some(gh),
            }),
        };
        let digest = body.tx_hash();
        let sig = kp.sign(&digest).unwrap();
        TxEnvelope {
            body,
            witness: TxWitness::PqSig {
                sig_alg: kp.alg,
                pubkey: kp.pubkey.clone(),
                signature: sig,
            },
        }
    };

    // 1. CAN-009: Epoch-0 genesis validators admitted for BeaconCommit + BeaconReveal before any weighted committee!
    let s0 = [0xAAu8; 32];
    let s1 = [0xBBu8; 32];
    let c0 = compute_beacon_commitment(1, &s0, &kps[0].pubkey);
    let c1 = compute_beacon_commitment(1, &s1, &kps[1].pubkey);
    for tx in [
        sign_sys(&kps[0], 1, 1, SystemTxAction::BeaconCommit { epoch: 1, commitment: c0 }),
        sign_sys(&kps[1], 1, 1, SystemTxAction::BeaconCommit { epoch: 1, commitment: c1 }),
    ] {
        node.submit_tx(tx).unwrap();
    }
    let blk1 = produce_v17_bft_block(&node, &kps[..3], 1_700_000_001_000).await;
    assert!(
        blk1.receipts.iter().all(|r| r.success),
        "CAN-009: Epoch-0 genesis validators must be admitted for BeaconCommit: {:?}",
        blk1.receipts
    );

    // Execute BeaconReveal inside Epoch 1's reveal window (height 901 ∈ [901..=1800]) with bootstrap
    // genesis committee so CAN-009 proves genesis committee validators can both commit AND reveal!
    let reveal_txs = vec![
        sign_sys(&kps[0], 1, 2, SystemTxAction::BeaconReveal { epoch: 1, secret: s0 }),
        sign_sys(&kps[1], 1, 2, SystemTxAction::BeaconReveal { epoch: 1, secret: s1 }),
    ];
    let (rev_out, rev_wb) = execute_block_staged_with_committee(
        chain_id,
        gh,
        901,
        1_700_000_901_000,
        kps[0].address(),
        &reveal_txs,
        provider.clone(),
        &FortVm::with_v17_defaults().unwrap(),
        &LocalFeeMarket::default(),
        10_000_000,
        true,
        true,
        true,
        100,
        true,
        true,
        ProposerTipPolicy::V6Produce(None),
        0,
        None,
        Some(&roster),
    )
    .await
    .unwrap();
    assert!(
        rev_out.receipts.iter().all(|r| r.success),
        "CAN-009: Epoch-0 genesis validators must be admitted for BeaconReveal: {:?}",
        rev_out.receipts
    );
    provider.commit_batch(rev_wb).unwrap();

    // 2. Finalize Epoch 1 beacon and settle Epoch 1 via `EpochEngine` (`last_settled_epoch = 1`,
    //    while Epoch 2's beacon is NOT yet finalized — the exact pre-fix V17 deadlock state!).
    let beacon_eng = BeaconEngine::new(provider.clone(), gh);
    let (b1_rec, b1_wb) = beacon_eng
        .stage_finalize_epoch_weighted(1, 2, None)
        .unwrap();
    assert_eq!(b1_rec.status, BeaconStatus::Finalized);
    provider.commit_batch(b1_wb).unwrap();

    let epoch_eng = EpochEngine::new(provider.clone(), EpochConfig::default());
    let (_, settle1_wb) = epoch_eng
        .stage_settle_epoch(
            1,
            &b1_rec,
            vec![],
            &EpochWorkWeights::default(),
            &[],
            &SupplySnapshot::default(),
        )
        .unwrap();
    provider.commit_batch(settle1_wb).unwrap();
    assert_eq!(epoch_eng.load_state().unwrap().last_settled_epoch, 1);

    // Register validator kps[0] (active epoch is now 2 = last_settled_epoch + 1).
    let w = ShieldedWallet::from_master_seed_with_kem(&[0x77; 32], KemAlg::MlKem1024).unwrap();
    let f3 = w.payment_address().to_forts3().unwrap().into_bytes();
    node.submit_tx(sign_sys(
        &kps[0],
        2,
        3,
        SystemTxAction::RegisterValidator {
            operator_id: [0x11; 32],
            reward_payment_address: f3,
        },
    ))
    .unwrap();
    let blk3 = produce_v17_bft_block(&node, &kps[..3], 1_700_000_003_000).await;
    assert!(blk3.receipts[0].success, "RegisterValidator must succeed");

    // 3. Submit V17 PreCommitSector during active Epoch 2 bound to finalized `last_settled_epoch = 1`
    //    (`beacon_0 = b1_rec.beacon_value`) while Epoch 2 is NOT finalized. Must pass the V17
    //    `STORAGE-001` beacon & epoch gate cleanly (failing only later on empty dummy STARK chunks,
    //    NEVER on "not finalized", "beacon_0", or "reg_epoch"!).
    let rec = Fip106SectorRecord {
        chain_id,
        genesis_hash: gh,
        profile: fip106_koala_sdr_seal_profile_v3(),
        provider_pubkey: kps[0].pubkey.clone(),
        sector_number: 1,
        reg_epoch: 2,
        reg_anchor: blk3.header.block_hash(),
        beacon_0: b1_rec.beacon_value,
        kind: 0,
        assignment_id: [0u8; 32],
        comm_d: fip106_koala_reserved_comm_d(30),
        comm_c: [0x12; 32],
        comm_r: [0x34; 32],
        replaces_pc_id: [0u8; 32],
        precommit_height: blk3.header.height + 1,
        min_delay: 1_800,
        prove_window: 100,
    };
    let (_, _, _, claimed_pc_id) = rec.derive_ids().unwrap();
    let empty_batch_proof =
        postcard::to_allocvec(&fort_crypto::KoalaSdrBatchProof { chunks: vec![] }).unwrap();
    let precommit_tx = sign_sys(
        &kps[0],
        2,
        4,
        SystemTxAction::PreCommitSector {
            record: rec,
            claimed_pc_id,
            openings: vec![],
            proof_bytes: empty_batch_proof,
            porep_signature: vec![0xBB; 64],
        },
    );
    node.submit_tx(precommit_tx).unwrap();
    let blk4 = produce_v17_bft_block(&node, &kps[..3], 1_700_000_004_000).await;
    let status = &blk4.receipts[0].status;
    assert!(
        !status.contains("not finalized")
            && !status.contains("beacon_0")
            && !status.contains("reg_epoch")
            && !status.contains("STORAGE-001"),
        "STORAGE-001: V17 PreCommitSector must pass beacon/epoch gate on finalized last_settled_epoch=1 without deadlocking on unfinalized epoch 2, got: {status}"
    );
}

// =========================================================================
// 4. STORAGE-003 (P1): Cold-node rotated handover chain hydration +
//    retired-committee & excluded-equivocator forgery rejection
// =========================================================================
#[tokio::test]
async fn storage_003_cold_node_handover_chain_rotation_and_forgery_rejection() {
    let chain_id = 431497u64;
    let gh = default_genesis_hash(chain_id);

    let gen_kps: Vec<PqKeypair> = (0..4u8)
        .map(|i| PqKeypair::from_seed(SigAlg::MlDsa65, &[0x10 + i; 32]).unwrap())
        .collect();
    let rot1_kps: Vec<PqKeypair> = (0..4u8)
        .map(|i| PqKeypair::from_seed(SigAlg::MlDsa65, &[0x20 + i; 32]).unwrap())
        .collect();
    let rot2_kps: Vec<PqKeypair> = (0..4u8)
        .map(|i| PqKeypair::from_seed(SigAlg::MlDsa65, &[0x30 + i; 32]).unwrap())
        .collect();
    let gen_roster: Vec<Address> = gen_kps.iter().map(|k| k.address()).collect();

    let to_seats = |kps: &[PqKeypair], w: u64| -> Vec<WeightedSeat> {
        kps.iter()
            .map(|k| WeightedSeat {
                validator: k.address(),
                operator_id: k.address().0,
                weight: w,
            })
            .collect()
    };
    let to_persisted = |ep: u64, seats: &[WeightedSeat]| PersistedCommitteeSnapshot {
        epoch: ep,
        total_weight: seats.iter().map(|s| s.weight).sum(),
        frozen_fallback: false,
        is_bootstrap_committee: false,
        seats: seats
            .iter()
            .map(|s| PersistedCommitteeSeat {
                validator: s.validator,
                operator_id: Address(s.operator_id),
                weight: s.weight,
            })
            .collect(),
    };

    let gen_seats = to_seats(&gen_kps, 1);
    let rot1_seats = to_seats(&rot1_kps, 100);
    let rot2_seats = to_seats(&rot2_kps, 100);

    let build_link = |epoch: u64,
                      height: u64,
                      prev_kps: &[PqKeypair],
                      prev_seats: &[WeightedSeat],
                      next_seats: &[WeightedSeat],
                      excluded: Vec<Address>|
     -> EpochHandoverLink {
        let meta = ChainMeta {
            height,
            active_protocol_version: PROTOCOL_VERSION_V17_090,
            excluded_validators: excluded,
            ..ChainMeta::default()
        };
        let cm_ext = ChainMetaExt {
            signaling_voters: BTreeMap::new(),
            prev_committee: Some(to_persisted(epoch - 1, prev_seats)),
            active_committee: Some(to_persisted(epoch, next_seats)),
        };
        let cm_root = meta.execution_params_commitment(&VecDeque::new(), &BTreeMap::new(), &cm_ext);
        let pre_root = StateRoots::default().state_root;
        let mut roots = StateRoots::default();
        roots.state_root = fort_state::fold_chain_meta_into_state_root(pre_root, Some(cm_root));
        let bh = sha3_256(&height.to_le_bytes());
        let mh = sha3_256(&epoch.to_le_bytes());
        let atts: Vec<StateCheckpoint> = prev_kps
            .iter()
            .map(|kp| {
                StateCheckpoint {
                    chain_id,
                    genesis_hash: gh,
                    protocol_version: PROTOCOL_VERSION_V17_090,
                    height,
                    timestamp_ms: 0,
                    block_hash: bh,
                    roots,
                    manifest_hash: mh,
                    validator: kp.address(),
                    sig_alg: kp.alg,
                    pubkey: kp.pubkey.clone(),
                    signature: vec![],
                }
                .sign(kp)
                .unwrap()
            })
            .collect();
        EpochHandoverLink {
            epoch,
            settlement_height: height,
            prev_committee: prev_seats.to_vec(),
            next_committee: next_seats.to_vec(),
            finality_cert: FinalityCertificate {
                chain_id,
                genesis_hash: gh,
                height,
                block_hash: bh,
                roots,
                manifest_hash: mh,
                attestations: atts,
            },
            pre_chain_meta_state_root: pre_root,
            chain_meta: meta,
            known_note_roots: vec![],
            historical_epoch_digests: vec![],
            chain_meta_ext: cm_ext,
        }
    };

    let link1 = build_link(1, 10, &gen_kps[..3], &gen_seats, &rot1_seats, vec![]);
    let link2 = build_link(2, 20, &rot1_kps[..3], &rot1_seats, &rot2_seats, vec![]);

    let src_prov = Arc::new(MemoryStateProvider::new());
    let mut snap_batch = StateWriteBatch::default();
    snap_batch.meta = Some(ChainMeta {
        height: 25,
        finalized_height: 25,
        last_block_hash: [0x25; 32],
        finalized_block_hash: [0x25; 32],
        active_protocol_version: PROTOCOL_VERSION_V17_090,
        ..ChainMeta::default()
    });
    snap_batch.chain_meta_ext = Some(ChainMetaExt {
        signaling_voters: BTreeMap::new(),
        prev_committee: Some(to_persisted(1, &rot1_seats)),
        active_committee: Some(to_persisted(2, &rot2_seats)),
    });
    let snap_roots = src_prov.commit_batch(snap_batch).unwrap();
    let mh = src_prov.compute_manifest_hash().unwrap();
    let mut src_cfg = NodeConfig::devnet_default().unwrap();
    src_cfg.chain_id = chain_id;
    src_cfg.genesis_hash = gh;
    src_cfg.validator_key = rot2_kps[0].clone();
    src_cfg.trusted_validators = rot2_kps.iter().map(|k| k.address()).collect();
    src_cfg.protocol_schedule = ProtocolSchedule::v17_090_genesis();
    let src_node = FortNode::new(src_cfg, src_prov, FortVm::with_v17_defaults().unwrap());
    let pin_store = PinnedSnapshotStore::new(src_node, None, 1024 * 1024, 1);
    let base_pinned = pin_store.pin_now().unwrap();
    assert_eq!(base_pinned.chunk_count, 1);
    let (chunk_bytes, chunk_proof) = pin_store
        .get_chunk_bytes_and_proof(&base_pinned.manifest_hash, 0)
        .unwrap();

    let make_manifest = |signers: &[PqKeypair], chain: Vec<EpochHandoverLink>| -> ChunkedSnapshotManifest {
        let atts: Vec<StateCheckpoint> = signers
            .iter()
            .map(|kp| {
                StateCheckpoint {
                    chain_id,
                    genesis_hash: gh,
                    protocol_version: PROTOCOL_VERSION_V17_090,
                    height: 25,
                    timestamp_ms: 0,
                    block_hash: [0x25; 32],
                    roots: snap_roots,
                    manifest_hash: mh,
                    validator: kp.address(),
                    sig_alg: kp.alg,
                    pubkey: kp.pubkey.clone(),
                    signature: vec![],
                }
                .sign(kp)
                .unwrap()
            })
            .collect();
        let mut m = base_pinned.clone();
        m.checkpoint = atts[0].clone();
        m.finality_cert = Some(FinalityCertificate {
            chain_id,
            genesis_hash: gh,
            height: 25,
            block_hash: [0x25; 32],
            roots: snap_roots,
            manifest_hash: mh,
            attestations: atts,
        });
        m.epoch_handover_chain = chain;
        m.manifest_sig = signers[0]
            .sign(&sha3_256(&m.manifest_sig_preimage()))
            .unwrap();
        m
    };

    async fn serve_snapshot(
        manifest: ChunkedSnapshotManifest,
        chunk: Vec<u8>,
        proof_hashes: Vec<[u8; 32]>,
    ) -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let m_body = serde_json::to_vec(&manifest).unwrap();
        let c_body = serde_json::to_vec(&SnapshotChunkPayload {
            manifest_hash: manifest.manifest_hash,
            chunk_index: 0,
            chunk_hex: hex::encode(&chunk),
            proof_hashes,
        })
        .unwrap();
        tokio::spawn(async move {
            for _ in 0..4 {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let payload = if req.contains("chunk") { &c_body } else { &m_body };
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload.len()
                );
                let _ = s.write_all(hdr.as_bytes()).await;
                let _ = s.write_all(payload).await;
            }
        });
        addr
    }

    let make_cold_node = || {
        let mut cfg = NodeConfig::devnet_default().unwrap();
        cfg.chain_id = chain_id;
        cfg.genesis_hash = gh;
        cfg.validator_key = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        cfg.trusted_validators = gen_roster.clone();
        cfg.protocol_schedule = ProtocolSchedule::v17_090_genesis();
        FortNode::new(
            cfg,
            Arc::new(MemoryStateProvider::new()),
            FortVm::with_v17_defaults().unwrap(),
        )
    };

    // POSITIVE: Cold node knowing ONLY genesis roster hydrates 100%-rotated epoch-2 snapshot!
    let valid_manifest = make_manifest(&rot2_kps[..3], vec![link1.clone(), link2.clone()]);
    let ok_addr = serve_snapshot(valid_manifest, chunk_bytes.clone(), chunk_proof.clone()).await;
    let cold_ok = make_cold_node();
    let hydrated = sync_chunked_snapshot_from_http(
        &cold_ok,
        &[format!("http://{ok_addr}")],
        Some(&gen_roster),
        3,
        None,
    )
    .await;
    assert!(
        hydrated.is_ok(),
        "STORAGE-003 positive: cold node must hydrate rotated epoch-2 snapshot via valid handover chain: {hydrated:?}"
    );
    assert_eq!(cold_ok.latest_height(), 25);

    // NEGATIVE A: Retired genesis committee signing rotated snapshot without handover chain!
    let retired_forged = make_manifest(&gen_kps[..3], vec![]);
    let bad_a = serve_snapshot(retired_forged, chunk_bytes.clone(), chunk_proof.clone()).await;
    assert!(
        sync_chunked_snapshot_from_http(
            &make_cold_node(),
            &[format!("http://{bad_a}")],
            Some(&gen_roster),
            3,
            None,
        )
        .await
        .is_err(),
        "STORAGE-003 negative: retired genesis committee signing rotated snapshot without handover must be rejected"
    );

    // NEGATIVE B: Non-contiguous handover epoch jump (skipping epoch 1)!
    let non_contig = make_manifest(&rot2_kps[..3], vec![link2.clone()]);
    let bad_b = serve_snapshot(non_contig, chunk_bytes.clone(), chunk_proof.clone()).await;
    assert!(
        sync_chunked_snapshot_from_http(
            &make_cold_node(),
            &[format!("http://{bad_b}")],
            Some(&gen_roster),
            3,
            None,
        )
        .await
        .is_err(),
        "STORAGE-003 negative: non-contiguous epoch handover jump must be rejected"
    );

    // NEGATIVE C: Excluded equivocator weight used to reach 2/3 on link 2!
    let link1_with_excl = build_link(
        1,
        10,
        &gen_kps[..3],
        &gen_seats,
        &rot1_seats,
        vec![rot1_kps[0].address()],
    );
    let excl_forged = make_manifest(&rot2_kps[..3], vec![link1_with_excl, link2]);
    let bad_c = serve_snapshot(excl_forged, chunk_bytes, chunk_proof).await;
    assert!(
        sync_chunked_snapshot_from_http(
            &make_cold_node(),
            &[format!("http://{bad_c}")],
            Some(&gen_roster),
            3,
            None,
        )
        .await
        .is_err(),
        "STORAGE-003 negative: handover link relying on excluded equivocator weight must be rejected"
    );
}

// =========================================================================
// 5. ZK-001 (P1): 44-chunk depth-30 PoRep sizing & RPC/sync admission caps
// =========================================================================
#[tokio::test]
async fn zk_001_porep_24mib_binary_36mib_json_caps_admit_14_5mib_and_reject_19mib() {
    assert_eq!(MAX_POREP_TX_SERIALIZED_BYTES, 24 * 1024 * 1024);
    assert_eq!(MAX_POREP_TX_JSON_BYTES, 36 * 1024 * 1024);

    let kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let mut cfg = NodeConfig::devnet_default().unwrap();
    cfg.validator_key = kp.clone();
    cfg.trusted_validators = vec![kp.address()];
    cfg.protocol_schedule = ProtocolSchedule::v17_090_genesis();
    let node = FortNode::new(
        cfg,
        Arc::new(MemoryStateProvider::new()),
        FortVm::with_v17_defaults().unwrap(),
    );
    let rpc = start_rpc_server(node.clone(), "127.0.0.1:0".parse().unwrap(), RpcQueueConfig::default())
        .await
        .unwrap();
    let sync_srv = start_sync_server(node.clone(), "127.0.0.1:0".parse().unwrap(), 16)
        .await
        .unwrap();

    let make_porep = |proof_len: usize| -> Vec<u8> {
        let env = TxEnvelope {
            body: TxBody {
                chain_id: node.chain_id(),
                gas_limit: 500_000,
                gas_price: 1,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::System(SystemTxBody {
                    sender: kp.address(),
                    epoch: 1,
                    seq: 1,
                    genesis_hash: Some(node.genesis_hash()),
                    action: SystemTxAction::ProveCommitSector {
                        pc_id: [0x11; 32],
                        beacon_1: [0x22; 32],
                        proof_bytes: vec![0xAB; proof_len],
                        openings: vec![],
                        porep_signature: vec![0u8; 64],
                    },
                }),
            },
            witness: TxWitness::PqSig {
                sig_alg: kp.alg,
                pubkey: kp.pubkey.clone(),
                signature: vec![0u8; 64],
            },
        };
        serde_json::to_vec(&env).unwrap()
    };

    let ok_json = make_porep(14_500_000);
    assert!(
        ok_json.len() > 24 * 1024 * 1024 && ok_json.len() < MAX_POREP_TX_JSON_BYTES,
        "expected ~29 MiB JSON between old 24 MiB cap and new 36 MiB cap, got {}",
        ok_json.len()
    );
    for (addr, path) in [
        (rpc.local_addr(), "/tx"),
        (rpc.local_addr(), "/system-tx"),
        (sync_srv.local_addr(), "/sync/tx"),
    ] {
        let (st, txt) = raw_http_post(addr, path, &ok_json).await;
        assert_ne!(
            st, 413,
            "ZK-001: 14.5 MiB (~29 MiB JSON) depth-30 PoRep must pass body-size gate on {path}: {txt}"
        );
    }

    let too_big_json = make_porep(19 * 1024 * 1024);
    assert!(too_big_json.len() > MAX_POREP_TX_JSON_BYTES);
    let (st, txt) = raw_http_post(rpc.local_addr(), "/tx", &too_big_json).await;
    assert_eq!(st, 413, "ZK-001: >36 MiB PoRep JSON must return 413: {txt}");

    rpc.shutdown().await;
    sync_srv.shutdown().await;
}

// =========================================================================
// 6. PQ-001 (P1): V17 SealedBatch rejecting retired ML-KEM-768 across all callsites
// =========================================================================
#[tokio::test]
async fn pq_001_v17_sealed_batch_rejects_ml_kem_768_across_all_callsites() {
    let kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let mut cfg = NodeConfig::devnet_default().unwrap();
    cfg.validator_key = kp.clone();
    cfg.trusted_validators = vec![kp.address()];
    cfg.protocol_schedule = ProtocolSchedule::v17_090_genesis();
    let node = FortNode::new(
        cfg,
        Arc::new(MemoryStateProvider::new()),
        FortVm::with_v17_defaults().unwrap(),
    );
    let rpc = start_rpc_server(node.clone(), "127.0.0.1:0".parse().unwrap(), RpcQueueConfig::default())
        .await
        .unwrap();

    let w768 = ShieldedWallet::from_master_seed_with_kem(&[0x55; 32], KemAlg::MlKem768).unwrap();
    let (note768, enc768) =
        EncryptedNote::seal(&w768.payment_address(), 1_000_000, NATIVE_FORT_ASSET_ID, b"old")
            .unwrap();
    assert_eq!(enc768.kem_alg, KemAlg::MlKem768 as u8);

    // Canonical KoalaBear 32-byte limbs (< 0x7F000001 per u32 LE lane) so ProverWorker reaches our ML-KEM-768 gate!
    let nfs = vec![[0x11; 32], [0x12; 32]];
    let out_cms = vec![note768.commitment(), [0x13; 32]];
    let encs = vec![enc768.clone(), enc768];
    let tx_body = TxBody {
        chain_id: node.chain_id(),
        gas_limit: 200_000,
        gas_price: 1_000_000,
        read_set: vec![],
        write_set: vec![],
        kind: TxKind::Shielded(ShieldedTxBody {
            anchor_root: node.state_roots().unwrap().note_root,
            nullifiers: nfs.clone(),
            output_commitments: out_cms.clone(),
            encrypted_notes: encs.clone(),
            attached_value_commitment: [0u8; 32],
            disclosed_value: None,
            has_mode_b_deposit: false,
            fee: fort_node::economics::TRANSFER,
            caller_tag: [0x11; 32],
            target_contract: None,
            deploy_salt: None,
            payload: vec![],
            fee_sponsor: None,
        }),
    };

    // 1. Direct fort-crypto helper rejects ML-KEM-768 on V17!
    assert!(
        fort_crypto::validate_sealed_batch_tx_fields_for_protocol(
            &nfs,
            &out_cms,
            &encs,
            fort_node::economics::TRANSFER,
            200_000,
            None,
            false,
            &PqFuelSchedule::default(),
            PROTOCOL_VERSION_V17_090,
        )
        .is_err(),
        "PQ-001: validate_sealed_batch_tx_fields_for_protocol(V17) must reject ML-KEM-768"
    );

    // 2. FortNode::submit_sealed_batch & RPC /prover/submit-batch reject ML-KEM-768 on V17!
    let dummy_batch = SealedBatch {
        seal: KoalaBatchSeal {
            chain_id: node.chain_id() as u32,
            batch_size: 2,
            verifier_id: [0x33; 32],
            prover_payout: [0x77; 32],
            statements_root: [0x11; 32],
            context_hash: [0x22; 32],
            seal_bytes: vec![0x01; 32],
        },
        txs: vec![tx_body.clone()],
    };
    let node_err = node.submit_sealed_batch(dummy_batch.clone()).unwrap_err();
    assert!(
        node_err.to_string().contains("ML-KEM")
            || node_err.to_string().contains("kem_alg")
            || node_err.to_string().contains("FIP-118")
            || node_err.to_string().contains("retired")
            || node_err.to_string().contains("encrypted_notes"),
        "PQ-001: FortNode::submit_sealed_batch must reject ML-KEM-768 on V17, got: {node_err}"
    );

    let batch_json = serde_json::to_vec(&dummy_batch).unwrap();
    let (st, txt) = raw_http_post(rpc.local_addr(), "/prover/submit-batch", &batch_json).await;
    assert_eq!(st, 400, "PQ-001: RPC /prover/submit-batch must reject ML-KEM-768 with HTTP 400: {txt}");

    // 3. ProverWorker::seal_block_txs_for_protocol(V17) rejects ML-KEM-768!
    let worker = ProverWorker::new(ProverWorkerConfig {
        chain_id: node.chain_id(),
        genesis_hash: node.genesis_hash(),
        shape: shape_for_batch_size(2).unwrap(),
        prover_payout: [0x77; 32],
    });
    let w_err = worker
        .seal_block_txs_for_protocol(
            1,
            [0u8; 32],
            &[tx_body.clone(), tx_body],
            &[
                TxWitness::Shielded(ShieldedProof {
                    version: 3,
                    stark_proof: vec![0x01; 32],
                }),
                TxWitness::Shielded(ShieldedProof {
                    version: 3,
                    stark_proof: vec![0x01; 32],
                }),
            ],
            PROTOCOL_VERSION_V17_090,
        )
        .unwrap_err();
    assert!(
        w_err.to_string().contains("ML-KEM")
            || w_err.to_string().contains("kem_alg")
            || w_err.to_string().contains("FIP-118")
            || w_err.to_string().contains("retired")
            || w_err.to_string().contains("encrypted_notes"),
        "PQ-001: ProverWorker must reject ML-KEM-768 on V17, got: {w_err}"
    );

    rpc.shutdown().await;
}

// =========================================================================
// 7. SDK-001 (P1): RFC 6455 Sec-WebSocket-Protocol partner auth
// =========================================================================
#[tokio::test]
async fn sdk_001_ws_sec_websocket_protocol_partner_auth_never_echoes_secret() {
    let kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let mut cfg = NodeConfig::devnet_default().unwrap();
    cfg.validator_key = kp.clone();
    cfg.trusted_validators = vec![kp.address()];
    cfg.protocol_schedule = ProtocolSchedule::v17_090_genesis();
    let node = FortNode::new(
        cfg,
        Arc::new(MemoryStateProvider::new()),
        FortVm::with_v17_defaults().unwrap(),
    );

    let secret_key = "partner-ws-secret-v093";
    let key_hash = hex::encode(sha3_256(secret_key.as_bytes()));
    let mut qcfg = RpcQueueConfig::default();
    qcfg.allowed_api_key_hashes = vec![format!("partner:{key_hash}")];
    qcfg.max_burst_per_client = 1;

    let rpc = start_rpc_server(node, "127.0.0.1:0".parse().unwrap(), qcfg)
        .await
        .unwrap();

    fn b64url_nopad(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for chunk in input.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
            let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
            let n = (b0 << 16) | (b1 << 8) | b2;
            out.push(TABLE[((n >> 18) & 63) as usize] as char);
            out.push(TABLE[((n >> 12) & 63) as usize] as char);
            if chunk.len() > 1 {
                out.push(TABLE[((n >> 6) & 63) as usize] as char);
            }
            if chunk.len() > 2 {
                out.push(TABLE[(n & 63) as usize] as char);
            }
        }
        out
    }

    let token = b64url_nopad(secret_key.as_bytes());
    let mut stream = tokio::net::TcpStream::connect(rpc.local_addr()).await.unwrap();
    let req = format!(
        "GET /ws HTTP/1.1\r\n\
         Host: 127.0.0.1\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Protocol: fortitude-ws-v1, fortitude-api-key.{token}\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.unwrap();

    let mut resp_buf = vec![0u8; 2048];
    let n = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut resp_buf))
        .await
        .expect("WS upgrade response timeout")
        .unwrap();
    let resp_str = String::from_utf8_lossy(&resp_buf[..n]);
    assert!(resp_str.starts_with("HTTP/1.1 101 "), "SDK-001: expected 101:\n{resp_str}");
    let proto_line = resp_str
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("sec-websocket-protocol:"))
        .expect("SDK-001: 101 response must echo Sec-WebSocket-Protocol: fortitude-ws-v1");
    assert_eq!(proto_line.split_once(':').unwrap().1.trim(), "fortitude-ws-v1");
    assert!(
        !resp_str.contains(&token) && !resp_str.contains(secret_key) && !resp_str.contains("fortitude-api-key"),
        "SDK-001: 101 response MUST NEVER echo the API key token:\n{resp_str}"
    );

    drop(stream);
    rpc.shutdown().await;
}

// =========================================================================
// 8. CONSENSUS-003 (P2): Weighted beacon quorum & non-revealer forfeiture
// =========================================================================
#[test]
fn consensus_003_weighted_beacon_quorum_and_non_revealer_liability_forfeiture() {
    let chain_id = 431498u64;
    let gh = default_genesis_hash(chain_id);
    let provider = Arc::new(MemoryStateProvider::new());
    let beacon = BeaconEngine::new(provider.clone(), gh);

    let kps: Vec<PqKeypair> = (0..3u8)
        .map(|i| PqKeypair::from_seed(SigAlg::MlDsa65, &[0x80 + i; 32]).unwrap())
        .collect();
    let weights = vec![
        (kps[0].address(), 10u64),
        (kps[1].address(), 10u64),
        (kps[2].address(), 80u64),
    ];

    // Epoch 1: Submit ALL commits first, then reveals -> weight 20/100 <= 1/3 MUST stall despite min_reveals=2!
    for (idx, secret) in [(0usize, [0x01u8; 32]), (1, [0x02u8; 32])] {
        let cm = compute_beacon_commitment(1, &secret, &kps[idx].pubkey);
        beacon.submit_commit(1, kps[idx].address(), cm).unwrap();
    }
    for (idx, secret) in [(0usize, [0x01u8; 32]), (1, [0x02u8; 32])] {
        beacon
            .submit_reveal(1, kps[idx].address(), &kps[idx].pubkey, secret)
            .unwrap();
    }
    let (rec1, wb1) = beacon
        .stage_finalize_epoch_weighted(1, 2, Some(&weights))
        .unwrap();
    provider.commit_batch(wb1).unwrap();
    assert_eq!(rec1.status, BeaconStatus::Stalled);

    // Register kp1 in EpochEngine and accrue a pending BFT reward liability during Epoch 1!
    let epoch_eng = EpochEngine::new(provider.clone(), EpochConfig::default());
    let w1 = ShieldedWallet::from_master_seed_with_kem(&[0x91; 32], KemAlg::MlKem1024).unwrap();
    let pid1 = epoch_eng
        .register_provider(
            kps[1].address(),
            [0x01; 32],
            kps[1].pubkey.clone(),
            w1.payment_address().to_forts3().unwrap().into_bytes(),
        )
        .unwrap();
    assert_eq!(pid1, derive_provider_id(&kps[1].pubkey));

    let mut work1 = EpochWorkWeights::default();
    work1.bft_weight_by_provider.insert(pid1, 100);
    let (_, settle1_wb) = epoch_eng
        .stage_settle_epoch(1, &rec1, vec![], &work1, &[], &SupplySnapshot::default())
        .unwrap();
    provider.commit_batch(settle1_wb).unwrap();
    let st_after_e1 = epoch_eng.load_state().unwrap();
    let accrued_amt: u128 = st_after_e1
        .pending_liabilities
        .iter()
        .filter(|l| l.provider_id == pid1 && !l.cancelled && !l.matured)
        .map(|l| l.amount)
        .sum();
    assert!(accrued_amt > 0, "expected pending BFT reward liability for pid1 after epoch 1");

    // Epoch 2: kp0 (10) + kp2 (80) reveal (90/100 > 1/3) while kp1 commits & fails to reveal!
    let s0 = [0x11u8; 32];
    let s1 = [0x22u8; 32];
    let s2 = [0x33u8; 32];
    beacon
        .submit_commit(2, kps[0].address(), compute_beacon_commitment(2, &s0, &kps[0].pubkey))
        .unwrap();
    beacon
        .submit_commit(2, kps[1].address(), compute_beacon_commitment(2, &s1, &kps[1].pubkey))
        .unwrap();
    beacon
        .submit_commit(2, kps[2].address(), compute_beacon_commitment(2, &s2, &kps[2].pubkey))
        .unwrap();
    beacon
        .submit_reveal(2, kps[0].address(), &kps[0].pubkey, s0)
        .unwrap();
    beacon
        .submit_reveal(2, kps[2].address(), &kps[2].pubkey, s2)
        .unwrap();
    let (rec2, wb2) = beacon
        .stage_finalize_epoch_weighted(2, 2, Some(&weights))
        .unwrap();
    provider.commit_batch(wb2).unwrap();
    assert_eq!(rec2.status, BeaconStatus::Finalized);
    assert_eq!(rec2.non_revealers, BTreeSet::from([kps[1].address()]));

    // Settle Epoch 2 -> kp1's pending reward liability MUST be forfeited (cancelled)!
    let supply_after_e1 = SupplySnapshot {
        validator_pending_liabilities: accrued_amt,
        ..SupplySnapshot::default()
    };
    let (receipt2, settle2_wb) = epoch_eng
        .stage_settle_epoch(
            2,
            &rec2,
            vec![],
            &EpochWorkWeights::default(),
            &[],
            &supply_after_e1,
        )
        .unwrap();
    provider.commit_batch(settle2_wb).unwrap();
    assert_eq!(
        receipt2.newly_cancelled_total, accrued_amt,
        "CONSENSUS-003: beacon non-revealer pending reward liabilities MUST be forfeited!"
    );
    let st_after_e2 = epoch_eng.load_state().unwrap();
    assert!(st_after_e2
        .pending_liabilities
        .iter()
        .filter(|l| l.provider_id == pid1)
        .all(|l| l.cancelled));
}

// =========================================================================
// 9. PQ-004 (P2): V17 /status shielded_digest_version==4 & kem_alg binding
// =========================================================================
#[tokio::test]
async fn pq_004_v17_status_digest_v4_and_sponsored_body_binds_kem_alg() {
    let kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let make_rpc = |sched: ProtocolSchedule| async {
        let mut cfg = NodeConfig::devnet_default().unwrap();
        cfg.validator_key = kp.clone();
        cfg.trusted_validators = vec![kp.address()];
        cfg.protocol_schedule = sched;
        let node = FortNode::new(
            cfg,
            Arc::new(MemoryStateProvider::new()),
            FortVm::with_v17_defaults().unwrap(),
        );
        start_rpc_server(node, "127.0.0.1:0".parse().unwrap(), RpcQueueConfig::default())
            .await
            .unwrap()
    };

    let rpc16 = make_rpc(ProtocolSchedule::v16_089_genesis()).await;
    let (_, _, b16) = raw_http_req(
        rpc16.local_addr(),
        b"GET /status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .await;
    let st16: serde_json::Value = serde_json::from_slice(&b16).unwrap();
    assert_eq!(st16["shielded_digest_version"], 3);
    rpc16.shutdown().await;

    let rpc17 = make_rpc(ProtocolSchedule::v17_090_genesis()).await;
    let (_, _, b17) = raw_http_req(
        rpc17.local_addr(),
        b"GET /status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .await;
    let st17: serde_json::Value = serde_json::from_slice(&b17).unwrap();
    assert_eq!(
        st17["shielded_digest_version"], 4,
        "PQ-004: V17 /status must advertise shielded_digest_version == 4"
    );
    rpc17.shutdown().await;

    let w = ShieldedWallet::from_master_seed_with_kem(&[0x44; 32], KemAlg::MlKem1024).unwrap();
    let (note, enc) =
        EncryptedNote::seal(&w.payment_address(), 100, NATIVE_FORT_ASSET_ID, b"pq004").unwrap();
    // Test the pre-V17 `kem_alg < 0x02` collision gap (`0x00` vs `0x01`) closed by V17 `canonical_hash_v2`:
    let mut enc_k0 = enc.clone();
    enc_k0.kem_alg = 0x00;
    let mut enc_k1 = enc.clone();
    enc_k1.kem_alg = 0x01;

    let make_body = |en: EncryptedNote| TxBody {
        chain_id: 4314,
        gas_limit: 500_000,
        gas_price: 1,
        read_set: vec![],
        write_set: vec![],
        kind: TxKind::Shielded(ShieldedTxBody {
            anchor_root: [0x11; 32],
            nullifiers: vec![],
            output_commitments: vec![note.commitment()],
            encrypted_notes: vec![en],
            attached_value_commitment: [0u8; 32],
            disclosed_value: None,
            has_mode_b_deposit: false,
            fee: 0,
            caller_tag: [0x22; 32],
            target_contract: Some(Address([0x33; 32])),
            deploy_salt: None,
            payload: vec![1, 2, 3, 4],
            fee_sponsor: None,
        }),
    };
    let b_k0 = make_body(enc_k0);
    let b_k1 = make_body(enc_k1);
    let b_1024 = make_body(enc);
    // Pre-V17 (`v1` note hash) omitted `kem_alg` for `< 0x02` so `0x00` and `0x01` collided:
    assert_eq!(
        b_k0.unsigned_sponsored_body_digest_for_protocol(PROTOCOL_VERSION_V16_089),
        b_k1.unsigned_sponsored_body_digest_for_protocol(PROTOCOL_VERSION_V16_089)
    );
    // V17 (`PQ-004` / `v2` note hash) unconditionally binds `kem_alg` (including `0x00` vs `0x01` vs `0x02`):
    assert_ne!(
        b_k0.unsigned_sponsored_body_digest_for_protocol(PROTOCOL_VERSION_V17_090),
        b_k1.unsigned_sponsored_body_digest_for_protocol(PROTOCOL_VERSION_V17_090),
        "PQ-004: V17 unsigned_sponsored_body_digest MUST bind EncryptedNote.kem_alg (0x00 vs 0x01)!"
    );
    assert_ne!(
        b_1024.unsigned_sponsored_body_digest_for_protocol(PROTOCOL_VERSION_V17_090),
        b_1024.unsigned_sponsored_body_digest_for_protocol(PROTOCOL_VERSION_V16_089),
        "PQ-004: V17 unsigned_sponsored_body_digest must domain-separate from V16!"
    );
}

// =========================================================================
// 10. MONETARY-002 (P2): Reclaimed zero-balance contract-funded sponsor slot
//     rejects unauthenticated 1-wei EOA `FORT103F` takeover
// =========================================================================
#[tokio::test]
async fn monetary_002_reclaimed_contract_sponsor_slot_rejects_unauth_eoa_takeover() {
    let chain_id = 431499u64;
    let gh = default_genesis_hash(chain_id);
    let kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let mut cfg = NodeConfig::devnet_default().unwrap();
    cfg.chain_id = chain_id;
    cfg.genesis_hash = gh;
    cfg.validator_key = kp.clone();
    cfg.trusted_validators = vec![kp.address()];
    cfg.protocol_schedule = ProtocolSchedule::v17_090_genesis();
    let provider = Arc::new(MemoryStateProvider::new());
    let node = FortNode::new(cfg, provider.clone(), FortVm::with_v17_defaults().unwrap());

    let wallet = ShieldedWallet::from_master_seed_with_kem(&[0x5A; 32], KemAlg::MlKem1024).unwrap();
    let sponsor_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let sponsor_id = FeeSponsorAuth::derive_sponsor_id(&sponsor_kp.pubkey);
    let dao_addr = Address([0xDA; 32]);
    let sponsor_reg = fip103_sponsor_registry_address();

    let (in_note, in_enc) = EncryptedNote::seal(
        &wallet.payment_address(),
        10_000_000_000_000,
        NATIVE_FORT_ASSET_ID,
        b"eoa",
    )
    .unwrap();
    let mut seed = StateWriteBatch::default();
    seed.new_notes.push((in_note.commitment(), in_enc));
    seed.sponsor_updates.insert(
        sponsor_id,
        SponsorBudget {
            sponsor_id,
            remaining_budget: 0,
            max_fee_per_tx: 1_000_000_000_000,
            max_spend_per_epoch: 10_000_000_000_000,
            epoch_spent: 0,
        },
    );
    seed.sponsor_meta_updates.insert(
        sponsor_id,
        Some(SponsorBudgetMeta {
            funder_contract: None,
            last_funder_contract: Some(dao_addr),
            admin_tag: None,
            target_contract: Some(dao_addr),
            expires_at_ms: 0,
            pop_verified: false,
        }),
    );
    provider.commit_batch(seed).unwrap();

    let anchor_root = provider.state_roots().unwrap().note_root;
    let path = provider.note_merkle_path(0).unwrap().unwrap();
    let fee = 1_000_000_000_000u128;
    let attached = 1u128;
    let change = in_note.value - fee - attached;
    let (out0, enc0) =
        EncryptedNote::seal(&wallet.payment_address(), change, NATIVE_FORT_ASSET_ID, b"chg")
            .unwrap();
    let (out1, enc1) = EncryptedNote::seal_decoy().unwrap();
    let (dummy_sw, nf1) = wallet.dummy_spend().unwrap();
    let val_blind = random_bytes::<32>().unwrap();
    let val_cm = compute_value_commitment(attached, &val_blind);

    // 112-byte FIP-103 v2 FORT103F without ML-DSA-65 PoP:
    // FORT103F(8) || sponsor_id(32) || max_fee_per_tx(16) || max_spend_per_epoch(16) || target_contract(32) || expires_at_ms(8)
    let mut payload = Vec::with_capacity(112);
    payload.extend_from_slice(b"FORT103F");
    payload.extend_from_slice(&sponsor_id);
    payload.extend_from_slice(&1_000_000_000_000u128.to_le_bytes());
    payload.extend_from_slice(&10_000_000_000_000u128.to_le_bytes());
    payload.extend_from_slice(dao_addr.as_bytes());
    payload.extend_from_slice(&0u64.to_le_bytes());

    let body = TxBody {
        chain_id,
        gas_limit: 500_000,
        gas_price: 1_000_000,
        read_set: vec![],
        write_set: vec![],
        kind: TxKind::Shielded(ShieldedTxBody {
            anchor_root,
            nullifiers: vec![wallet.nullifier_for(&in_note), nf1],
            output_commitments: vec![out0.commitment(), out1.commitment()],
            encrypted_notes: vec![enc0, enc1],
            attached_value_commitment: val_cm,
            disclosed_value: Some(attached),
            has_mode_b_deposit: false,
            fee,
            caller_tag: wallet.derive_caller_tag(&sponsor_reg, None),
            target_contract: Some(sponsor_reg),
            deploy_salt: None,
            payload,
            fee_sponsor: None,
        }),
    };
    let pub_in: ShieldedPublicInputs = body
        .shielded_public_inputs_for_protocol(gh, PROTOCOL_VERSION_V17_090)
        .unwrap();
    let proof = StarkShieldedEngine::prove_for_protocol(
        &wallet,
        &[SpendWitness::real(in_note, path), dummy_sw],
        &[out0, out1],
        attached,
        &val_blind,
        None,
        &pub_in,
        PROTOCOL_VERSION_V17_090,
    )
    .unwrap();
    let tx = TxEnvelope {
        body,
        witness: TxWitness::Shielded(proof),
    };

    // 1. Direct scheduler execution MUST reject the unauthenticated EOA takeover with `MONETARY-002`:
    let (exec_out, _) = execute_block_staged_with_policy(
        chain_id,
        gh,
        1,
        1_700_000_001_000,
        kp.address(),
        std::slice::from_ref(&tx),
        provider.clone(),
        &FortVm::with_v17_defaults().unwrap(),
        &LocalFeeMarket::default(),
        10_000_000,
        true,
        true,
        true,
        100,
        true,
        true,
        ProposerTipPolicy::V6Produce(None),
    )
    .await
    .unwrap();
    assert!(!exec_out.receipts[0].success, "unauth EOA takeover MUST fail");
    assert!(
        exec_out.receipts[0].status.contains("MONETARY-002"),
        "expected MONETARY-002 rejection, got: {}",
        exec_out.receipts[0].status
    );

    // 2. End-to-end BFT block production evicts the reverted 1-wei EOA takeover cleanly and leaves
    //    the reclaimed contract-funded sponsor slot completely untouched!
    node.submit_tx(tx).unwrap();
    let blk = produce_v17_bft_block(&node, std::slice::from_ref(&kp), 1_700_000_001_000).await;
    assert!(blk.receipts.is_empty(), "reverted disclosed_value tx must be evicted cleanly");
    assert_eq!(
        provider.get_sponsor_budget(&sponsor_id).unwrap().unwrap().remaining_budget,
        0
    );
    assert_eq!(
        provider
            .get_sponsor_budget_meta(&sponsor_id)
            .unwrap()
            .unwrap()
            .last_funder_contract,
        Some(dao_addr)
    );
}

// =========================================================================
// 11. NETWORK-002 / NETWORK-004 / NETWORK-006: Committed-only nullifiers,
//     minimal unauth /sync/healthz, and security/rate-limit headers
// =========================================================================
#[tokio::test]
async fn network_002_004_006_nullifier_filter_sync_healthz_and_security_headers() {
    let dir = tmp_dir("net002_004_006");
    let db_path = dir.join("node.sqlite");
    let kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let mut cfg = NodeConfig::devnet_default().unwrap();
    cfg.validator_key = kp.clone();
    cfg.trusted_validators = vec![kp.address()];
    cfg.protocol_schedule = ProtocolSchedule::v17_090_genesis();
    let provider = Arc::new(SqliteStateProvider::open(&db_path).unwrap());
    let node = FortNode::new(cfg.clone(), provider.clone(), FortVm::with_v17_defaults().unwrap());

    let nf_committed = [0xC1u8; 32];
    let nf_rejected = [0xE2u8; 32];
    let make_sb = |nf: [u8; 32]| TxBody {
        chain_id: node.chain_id(),
        gas_limit: 200_000,
        gas_price: 1,
        read_set: vec![],
        write_set: vec![],
        kind: TxKind::Shielded(ShieldedTxBody {
            anchor_root: [0u8; 32],
            nullifiers: vec![nf],
            output_commitments: vec![],
            encrypted_notes: vec![],
            attached_value_commitment: [0u8; 32],
            disclosed_value: None,
            has_mode_b_deposit: false,
            fee: 100,
            caller_tag: [0u8; 32],
            target_contract: None,
            deploy_salt: None,
            payload: vec![],
            fee_sponsor: None,
        }),
    };
    let mut block = produce_v17_bft_block(&node, std::slice::from_ref(&kp), 1_700_000_001_000).await;
    block.txs = vec![make_sb(nf_committed), make_sb(nf_rejected)];
    block.receipts = vec![
        TxReceipt {
            tx_hash: [0x01; 32],
            block_height: 1,
            tx_index: 0,
            success: true,
            status: "ok".into(),
            fuel_consumed: 100,
            gas_paid: 100,
            base_fee_burned: 100,
            priority_tip: 0,
            deployed_contract: None,
            events: vec![],
            output: vec![],
        },
        TxReceipt {
            tx_hash: [0x02; 32],
            block_height: 1,
            tx_index: 1,
            success: false,
            status: "rejected".into(),
            fuel_consumed: 50,
            gas_paid: 0,
            base_fee_burned: 0,
            priority_tip: 0,
            deployed_contract: None,
            events: vec![],
            output: vec![],
        },
    ];
    let mut persist_wb = StateWriteBatch::default();
    persist_wb.block_record = Some((1, serde_json::to_string(&block).unwrap(), vec![]));
    provider.commit_batch(persist_wb).unwrap();

    // Open a fresh reader node pointing at the SAME SQLite DB (cold cache exercises `get_committed_nullifiers_for_height`!).
    drop(node);
    drop(provider);
    let prov2 = Arc::new(SqliteStateProvider::open(&db_path).unwrap());
    let reader = FortNode::new(cfg, prov2, FortVm::with_v17_defaults().unwrap());

    let mut qcfg = RpcQueueConfig::default();
    qcfg.max_burst_per_client = 2;
    let rpc = start_rpc_server(reader.clone(), "127.0.0.1:0".parse().unwrap(), qcfg)
        .await
        .unwrap();
    let sync_srv = start_sync_server(reader, "127.0.0.1:0".parse().unwrap(), 16)
        .await
        .unwrap();

    // 1. NETWORK-002: GET /blocks?from=1&to=1&fields=nullifiers emits ONLY `nf_committed`!
    let (st, hdrs, body) = raw_http_req(
        rpc.local_addr(),
        b"GET /blocks?from=1&to=1&fields=nullifiers HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(st, 200);
    let val: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let nfs: Vec<&str> = val["blocks"][0]["nullifiers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(
        nfs,
        vec![format!("0x{}", hex::encode(nf_committed))],
        "NETWORK-002: rejected gas_paid==0 shielded tx nullifier MUST NOT appear in /blocks?fields=nullifiers"
    );

    // 2. NETWORK-006: Security headers present on JSON responses & 429 exposes rate-limit headers!
    let hdr_low = hdrs.to_ascii_lowercase();
    assert!(hdr_low.contains("content-security-policy: default-src 'none'"));
    assert!(hdr_low.contains("x-frame-options: deny"));
    assert!(hdr_low.contains("referrer-policy: no-referrer"));

    let _ = raw_http_req(
        rpc.local_addr(),
        b"GET /status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .await;
    let (st429, hdrs429, _) = raw_http_req(
        rpc.local_addr(),
        b"GET /status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(st429, 429);
    assert!(
        hdrs429
            .to_ascii_lowercase()
            .contains("access-control-expose-headers: retry-after, x-ratelimit-tier, x-ratelimit-limit"),
        "NETWORK-006: 429 must expose Retry-After, X-RateLimit-Tier, X-RateLimit-Limit:\n{hdrs429}"
    );

    // 3. NETWORK-004: Unauthenticated /sync/healthz returns minimal `{"ok": true}`!
    let (st_h, _, body_h) = raw_http_req(
        sync_srv.local_addr(),
        b"GET /sync/healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(st_h, 200);
    let hjson: serde_json::Value = serde_json::from_slice(&body_h).unwrap();
    assert_eq!(hjson, serde_json::json!({ "ok": true }));
    assert!(hjson.get("fencing_token").is_none());
    assert!(hjson.get("lease_holder_id").is_none());
    assert!(hjson.get("signed_count").is_none());

    rpc.shutdown().await;
    sync_srv.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}
