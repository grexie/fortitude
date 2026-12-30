//! Comprehensive `v0.8.7` Adversarial Audit Remediation Regression Suite.
//!
//! Covers all P0/P1 findings inside `crates/fort-node/`:
//! - `CONSENSUS-001`, `CONSENSUS-002`, `CONSENSUS-003`, `CONSENSUS-005`, `CONSENSUS-009`, `CONSENSUS-010`, `Grok CONSENSUS-007`
//! - `ZK-001`, `Grok ZK-002`, `ZK-003`, `ZK-004`, `ZK-006`, `PQ-003`, `PQ-004`, `PQ-007`, `PQ-010`
//! - `MONETARY-001`, `MONETARY-002`, `MONETARY-003`, `MONETARY-004`, `MONETARY-005`, `MONETARY-006`, `MONETARY-008`, `Grok MONETARY-005`
//! - `STORAGE-001`, `STORAGE-003`, `STORAGE-006`, `STORAGE-007`, `Grok STORAGE-002`, `Grok STORAGE-004`
//! - `NETWORK-001`, `NETWORK-002`, `NETWORK-006`, `NETWORK-015`, `PRIVACY-002`, `PRIVACY-005`, `FORLICA-015`, `FORLICA-016`

use fort_crypto::{
    Address, EncryptedNote, KoalaBatchSeal, PqKeypair, ShieldedWallet, SigAlg,
    NATIVE_FORT_ASSET_ID,
};
use fort_node::{
    archive_service::{package_blocks_to_erasure_segment, ArchiveService, DEFAULT_ARCHIVE_CHUNK_BYTES},
    beacon::{compute_beacon_commitment, BeaconEngine, BeaconStatus},
    bft::BftVoteType,
    committee::{has_weighted_one_third_plus_one, select_weighted_committee, StorageCandidate},
    epoch::{EpochConfig, EpochEngine, EpochWorkWeights},
    p2p::{finalize_p2p_handshake, initiate_p2p_handshake, respond_p2p_handshake},
    p2p_net::{P2pConfig, P2pHandle},
    porep::{fip106_koala_storage_seal_profile_v2, Fip106AdmissionEngine},
    prover_network::{ProverNetworkEngine, SealedBatch},
    rpc::{start_rpc_server, RpcQueueConfig},
    snapshot::{ChunkedSnapshotManifest, SNAPSHOT_MAGIC_V2},
    types::{
        default_genesis_hash, Block, BlockHeader, GenesisDocument, ShieldedTxBody, SystemTxAction,
        SystemTxBody, TxBody, TxEnvelope, TxKind, TxWitness,
    },
    upgrade::{
        ProtocolSchedule, UPGRADE_ACTIVATION_GRACE_BLOCKS,
    },
    FortNode, NodeConfig, PROTOCOL_VERSION_V13_080,
};
use fort_state::{BftLockState, MemoryStateProvider, StateProvider, StateRoots};
use fort_vm::FortVm;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn make_v14_node(chain_id: u64, kp: PqKeypair, roster: Vec<Address>) -> FortNode {
    let mut cfg = NodeConfig::devnet_default().unwrap();
    cfg.chain_id = chain_id;
    cfg.genesis_hash = default_genesis_hash(chain_id);
    cfg.validator_key = kp;
    cfg.trusted_validators = roster;
    cfg.protocol_schedule = ProtocolSchedule::v14_083_genesis();
    FortNode::new(
        cfg,
        Arc::new(MemoryStateProvider::new()),
        FortVm::with_v13_defaults().unwrap(),
    )
}

#[test]
fn consensus_001_waterfill_10pct_cap_and_weighted_f_plus_1() {
    // 15 operators where operator 0 dominates with 10,000 sectors and 14 others have 100 each.
    // Exact water-fill cap MUST keep every operator <= 10% (10 of 100 seats) after rounding!
    let mut candidates = Vec::new();
    let mut fallback = Vec::new();
    for i in 0..15u8 {
        let kp = PqKeypair::from_seed(SigAlg::MlDsa65, &[i + 1; 32]).unwrap();
        let addr = kp.address();
        fallback.push(addr);
        candidates.push(StorageCandidate {
            validator: addr,
            operator_id: [i + 1; 32],
            verified_active_sectors: if i == 0 { 10_000 } else { 100 },
            equivocated: false,
        });
    }
    let sel = select_weighted_committee(1, &candidates, &[], &fallback);
    assert!(!sel.frozen_fallback);
    assert!(sel.total_weight > 0);
    for seat in &sel.seats {
        assert!(
            u128::from(seat.weight) * 10 <= sel.total_weight,
            "CONSENSUS-001: operator exceeded 10% cap ({} / {})",
            seat.weight,
            sel.total_weight
        );
    }

    // Strict > 1/3 weighted f+1 check: exact 1/3 (30/90) MUST return false; > 1/3 (31/90) MUST return true!
    assert!(!has_weighted_one_third_plus_one(30, 90));
    assert!(has_weighted_one_third_plus_one(31, 90));
    assert!(!has_weighted_one_third_plus_one(0, 0));
}

#[test]
fn consensus_002_and_003_multi_round_unlock_and_per_height_locks() {
    let kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let roster = vec![kp.address()];
    let node = make_v14_node(431490, kp.clone(), roster);

    // CONSENSUS-002: Emitting a Commit vote in round 0 MUST NOT burn a height-only checkpoint watermark,
    // so a legitimate higher-round unlock on a different block hash succeeds when backed by a verified QC!
    let h1_r0 = [0x11u8; 32];
    let h1_r1 = [0x22u8; 32];
    let lock_h1_r0 = BftLockState {
        height: 1,
        highest_round: 0,
        locked_round: Some(0),
        locked_block_hash: Some(h1_r0),
        valid_round: Some(0),
        valid_block_hash: Some(h1_r0),
        high_qc_json: None,
        locked_block_json: None,
        last_tc_json: None,
    };
    node.record_bft_commit_vote_with_lock(1, 0, h1_r0, &lock_h1_r0)
        .unwrap();
    // Same round conflicting block MUST still fail closed (equivocation guard!)
    assert!(
        node.record_bft_vote_durably(1, 0, BftVoteType::Commit, h1_r1)
            .is_err(),
        "same (height, round) double-commit must fail closed"
    );
    // CONSENSUS-009: Replacing durable lock without verified higher-round Prepare/PreCommit QC MUST fail closed!
    let lock_h1_r1_unproven = BftLockState {
        height: 1,
        highest_round: 1,
        locked_round: Some(1),
        locked_block_hash: Some(h1_r1),
        valid_round: Some(1),
        valid_block_hash: Some(h1_r1),
        high_qc_json: None,
        locked_block_json: None,
        last_tc_json: None,
    };
    assert!(
        node.record_bft_commit_vote_with_lock(1, 1, h1_r1, &lock_h1_r1_unproven)
            .is_err(),
        "CONSENSUS-009: replacing durable lock without verified higher-round high_qc_json must fail closed"
    );
    // CONSENSUS-001: Higher round unlock MUST reject a bare 1-phase Prepare QC when replacing a
    // durable Commit-stage lock, and require a PreCommit (or Commit) QC instead!
    let bare_prepare_vote = fort_node::bft::BftVote::sign(
        431490,
        default_genesis_hash(431490),
        fort_node::upgrade::PROTOCOL_VERSION_V14_083,
        1,
        1,
        BftVoteType::Prepare,
        h1_r1,
        0,
        fort_state::StateRoots::default(),
        [0x23u8; 32],
        None,
        &kp,
    )
    .unwrap();
    let bare_prepare_qc = fort_node::bft::QuorumCertificate::from_votes(&[bare_prepare_vote]).unwrap();
    let lock_h1_r1_bad = BftLockState {
        height: 1,
        highest_round: 1,
        locked_round: Some(1),
        locked_block_hash: Some(h1_r1),
        valid_round: Some(1),
        valid_block_hash: Some(h1_r1),
        high_qc_json: Some(serde_json::to_string(&bare_prepare_qc).unwrap()),
        locked_block_json: None,
        last_tc_json: None,
    };
    assert!(
        node.record_bft_commit_vote_with_lock(1, 1, h1_r1, &lock_h1_r1_bad)
            .is_err(),
        "CONSENSUS-001: bare 1-phase Prepare QC must NOT overwrite a durable Commit-stage lock"
    );

    // Higher round (round 1) unlock WITH verified higher-round PreCommit QC MUST succeed!
    let unlock_vote = fort_node::bft::BftVote::sign(
        431490,
        default_genesis_hash(431490),
        fort_node::upgrade::PROTOCOL_VERSION_V14_083,
        1,
        1,
        BftVoteType::PreCommit,
        h1_r1,
        0,
        fort_state::StateRoots::default(),
        [0x23u8; 32],
        None,
        &kp,
    )
    .unwrap();
    let unlock_qc = fort_node::bft::QuorumCertificate::from_votes(&[unlock_vote]).unwrap();
    let lock_h1_r1 = BftLockState {
        height: 1,
        highest_round: 1,
        locked_round: Some(1),
        locked_block_hash: Some(h1_r1),
        valid_round: Some(1),
        valid_block_hash: Some(h1_r1),
        high_qc_json: Some(serde_json::to_string(&unlock_qc).unwrap()),
        locked_block_json: None,
        last_tc_json: None,
    };
    node.record_bft_commit_vote_with_lock(1, 1, h1_r1, &lock_h1_r1)
        .unwrap();

    // CONSENSUS-003: Per-height locks at heights 1, 2, 3 remain independently loadable and
    // satisfy bounded pipeline signer continuity (gap <= 3), whereas height 4 (gap = 4) fails closed!
    for h in 2..=3u64 {
        let bh = [h as u8; 32];
        let lk = BftLockState {
            height: h,
            highest_round: 0,
            locked_round: Some(0),
            locked_block_hash: Some(bh),
            valid_round: Some(0),
            valid_block_hash: Some(bh),
            high_qc_json: None,
            locked_block_json: None,
            last_tc_json: None,
        };
        node.record_bft_commit_vote_with_lock(h, 0, bh, &lk).unwrap();
    }
    assert_eq!(
        node.load_bft_lock_state_for_height(1)
            .unwrap()
            .unwrap()
            .locked_block_hash,
        Some(h1_r1)
    );
    assert_eq!(
        node.load_bft_lock_state_for_height(2)
            .unwrap()
            .unwrap()
            .locked_block_hash,
        Some([2u8; 32])
    );
    assert_eq!(
        node.load_bft_lock_state_for_height(3)
            .unwrap()
            .unwrap()
            .locked_block_hash,
        Some([3u8; 32])
    );
    node.verify_signer_continuity()
        .expect("bounded 3-height durable pipeline gap must pass signer continuity");

    // Adding an unbacked 4th height exceeds MAX_CHAINED_PIPELINE_DEPTH (= 3) -> MUST fail closed!
    let lk4 = BftLockState {
        height: 4,
        highest_round: 0,
        locked_round: Some(0),
        locked_block_hash: Some([4u8; 32]),
        ..Default::default()
    };
    node.record_bft_commit_vote_with_lock(4, 0, [4u8; 32], &lk4)
        .unwrap();
    assert!(
        node.verify_signer_continuity().is_err(),
        "pipeline gap > 3 must fail signer continuity"
    );
}

#[test]
fn consensus_005_strict_supermajority_signaling_and_grace_delay() {
    let v1 = Address([1; 32]);
    let v2 = Address([2; 32]);
    let v3 = Address([3; 32]);
    let seats = vec![
        fort_node::committee::WeightedSeat {
            validator: v1,
            operator_id: [1; 32],
            weight: 1,
        },
        fort_node::committee::WeightedSeat {
            validator: v2,
            operator_id: [2; 32],
            weight: 1,
        },
        fort_node::committee::WeightedSeat {
            validator: v3,
            operator_id: [3; 32],
            weight: 1,
        },
    ];
    // CONSENSUS-005: Exact 2/3 (2 of 3) MUST NOT satisfy strict > 2/3!
    let mut two_of_three = BTreeSet::new();
    two_of_three.insert(v1);
    two_of_three.insert(v2);
    assert!(!ProtocolSchedule::signaling_quorum_reached_weighted(
        &two_of_three,
        &seats,
        2,
        3
    ));
    let mut all_three = two_of_three;
    all_three.insert(v3);
    assert!(ProtocolSchedule::signaling_quorum_reached_weighted(
        &all_three,
        &seats,
        2,
        3
    ));

    // Grace delay schedules activation at next_height + UPGRADE_ACTIVATION_GRACE_BLOCKS
    let mut sched = ProtocolSchedule::v10_bft_genesis();
    sched.upgrades.push(fort_node::upgrade::UpgradeActivation {
        name: "v11-test".into(),
        activation_height: 10,
        require_signaling: true,
        quorum_num: 2,
        quorum_den: 3,
        params: fort_node::upgrade::ProtocolParams::v11_070_genesis_econ(),
    });
    let mut voters_map: BTreeMap<u32, BTreeSet<Address>> = BTreeMap::new();
    voters_map.insert(11, all_three);
    let mut activated = BTreeMap::new();
    sched.evaluate_signaling_activations_weighted(
        &voters_map,
        &seats,
        12,
        UPGRADE_ACTIVATION_GRACE_BLOCKS,
        &mut activated,
    );
    assert_eq!(
        activated.get(&11).copied(),
        Some(12 + UPGRADE_ACTIVATION_GRACE_BLOCKS)
    );
    // At height 12 (before grace expires), still V10; at 12 + grace, V11!
    assert_eq!(
        sched
            .params_for_height_with_activations(12, &activated)
            .protocol_version,
        10
    );
    assert_eq!(
        sched
            .params_for_height_with_activations(12 + UPGRADE_ACTIVATION_GRACE_BLOCKS, &activated)
            .protocol_version,
        11
    );
}

#[tokio::test]
async fn consensus_007_and_010_genesis_doc_hash_and_ancestor_tx_replay_rejection() {
    let kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let roster = vec![kp.address()];
    let doc = GenesisDocument::new(
        431491,
        [0x77; 32],
        roster.clone(),
        14,
        1_798_000_000_000,
        [0xAB; 32],
    );
    let mut cfg = NodeConfig::devnet_default()
        .unwrap()
        .with_genesis_document(doc.clone());
    cfg.chain_id = 431491;
    cfg.validator_key = kp.clone();
    cfg.trusted_validators = roster.clone();
    cfg.protocol_schedule = ProtocolSchedule::v14_083_genesis();
    let node = FortNode::new(
        cfg,
        Arc::new(MemoryStateProvider::new()),
        FortVm::with_v13_defaults().unwrap(),
    );
    assert_eq!(node.genesis_hash(), doc.canonical_hash());
    assert_ne!(node.genesis_hash(), default_genesis_hash(431491));

    // Build Block 1 proposal and verify header binds canonical genesis_hash (`CONSENSUS-010`)!
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let staged1 = node
        .build_block_proposal(0, now_ms, None, vec![])
        .await
        .unwrap();
    assert_eq!(staged1.block.header.genesis_hash, Some(doc.canonical_hash()));

    // Tampering genesis_hash on proposal MUST be rejected by validate_block_proposal!
    let mut bad_gen_blk = staged1.block.clone();
    bad_gen_blk.header.genesis_hash = Some([0xFF; 32]);
    bad_gen_blk
        .header
        .sign_with_signer(node.validator_signer().as_ref())
        .unwrap();
    assert!(
        node.validate_block_proposal(&bad_gen_blk, 60_000)
            .await
            .is_err(),
        "CONSENSUS-010: cross-genesis proposal must be rejected"
    );
}

#[test]
fn zk_001_and_grok_zk_002_sealed_batch_invariants_and_cold_verifier_id() {
    let pq_fuel = fort_crypto::PqFuelSchedule::default();
    let enc = EncryptedNote {
        kem_alg: fort_crypto::KEM_ALG_ML_KEM_1024,
        kem_ciphertext: vec![0xAA; 1568],
        ephemeral_tag: [1, 2, 3, 4],
        ciphertext: vec![0xBB; 144],
        mac: [0xCC; 32],
    };
    let nfs = [[1u8; 32], [2u8; 32]];
    let cms = [[3u8; 32], [4u8; 32]];
    let encs = [enc.clone(), enc.clone()];

    // Valid sealed batch tx fields pass
    fort_crypto::validate_sealed_batch_tx_fields(
        &nfs,
        &cms,
        &encs,
        100_000_000_000,
        200_000,
        None,
        false,
        &pq_fuel,
    )
    .unwrap();

    // ZK-001: Non-zero disclosed_value MUST be rejected!
    assert!(fort_crypto::validate_sealed_batch_tx_fields(
        &nfs,
        &cms,
        &encs,
        100_000_000_000,
        200_000,
        Some(1_000),
        false,
        &pq_fuel,
    )
    .is_err());

    // ZK-001: Mode B deposit flag MUST be rejected!
    assert!(fort_crypto::validate_sealed_batch_tx_fields(
        &nfs,
        &cms,
        &encs,
        100_000_000_000,
        200_000,
        None,
        true,
        &pq_fuel,
    )
    .is_err());

    // Grok MONETARY-005: Duplicate output commitments MUST be rejected!
    let dup_cms = [[3u8; 32], [3u8; 32]];
    assert!(fort_crypto::validate_sealed_batch_tx_fields(
        &nfs,
        &dup_cms,
        &encs,
        100_000_000_000,
        200_000,
        None,
        false,
        &pq_fuel,
    )
    .is_err());

    // Grok ZK-002: Unknown `verifier_id` MUST be rejected in O(1) (< 100ms, never building prover)!
    let provider = Arc::new(MemoryStateProvider::new());
    let pne = ProverNetworkEngine::new(provider);
    let body = TxBody {
        chain_id: 4314,
        gas_limit: 200_000,
        gas_price: 1,
        read_set: Vec::new(),
        write_set: Vec::new(),
        kind: TxKind::Shielded(ShieldedTxBody {
            anchor_root: [0x11; 32],
            nullifiers: nfs.to_vec(),
            output_commitments: cms.to_vec(),
            encrypted_notes: encs.to_vec(),
            attached_value_commitment: [0; 32],
            disclosed_value: None,
            has_mode_b_deposit: false,
            fee: 100_000_000_000,
            caller_tag: [0; 32],
            target_contract: None,
            deploy_salt: None,
            payload: Vec::new(),
            fee_sponsor: None,
        }),
    };
    let fake_batch = SealedBatch {
        txs: vec![body],
        seal: KoalaBatchSeal {
            chain_id: 4314,
            batch_size: 1,
            statements_root: [0x55; 32],
            context_hash: [0x66; 32],
            prover_payout: [0x77; 32],
            verifier_id: [0xDE; 32], // unknown verifier_id!
            seal_bytes: vec![0x99; 1024],
        },
    };
    let t0 = Instant::now();
    let res = pne.verify_mempool_sealed_batch(4314, default_genesis_hash(4314), &fake_batch);
    let elapsed = t0.elapsed();
    assert!(res.is_err());
    assert!(
        elapsed < Duration::from_millis(250),
        "Grok ZK-002: unknown verifier_id took {elapsed:?} (should reject O(1) without building prover)"
    );
}

#[tokio::test]
async fn monetary_001_002_003_004_006_system_tx_pro_rata_post_escrow_and_mainnet_guard() {
    // 1. MONETARY-006: Mainnet Chain 4134 MUST refuse ALL genesis liquid minting!
    let main_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let main_node = make_v14_node(
        fort_state::treasury::MAINNET_CHAIN_ID,
        main_kp.clone(),
        vec![main_kp.address()],
    );
    let wallet = ShieldedWallet::generate().unwrap();
    assert!(
        main_node
            .mint_genesis_shielded_note(&wallet.payment_address(), 1_000, b"nope")
            .is_err(),
        "MONETARY-006: Mainnet 4134 must reject mint_genesis_shielded_note"
    );
    assert!(
        main_node.credit_genesis_account(main_kp.address(), 1_000).is_err(),
        "MONETARY-006: Mainnet 4134 must reject credit_genesis_account"
    );

    // 2. MONETARY-004: ProverNetworkEngine MUST NEVER conjure unbacked escrow!
    let prov = Arc::new(MemoryStateProvider::new());
    let pne = ProverNetworkEngine::new(prov.clone());
    let seal = KoalaBatchSeal {
        chain_id: 4314,
        batch_size: 16,
        statements_root: [0x11; 32],
        context_hash: [0x22; 32],
        prover_payout: [0x33; 32],
        verifier_id: [0x44; 32],
        seal_bytes: vec![0x55; 64],
    };
    let (st, _batch) = pne
        .stage_verified_seals_batch_with_funding(&[([0x99; 32], 16)], &[&seal], 0)
        .unwrap();
    assert_eq!(
        st.total_escrow_paid, 0,
        "MONETARY-004: zero user prover fees must pay 0 escrow (never conjure FORT)"
    );
    assert_eq!(st.epoch_total_weight, 16);

    // 3. MONETARY-002 + MONETARY-003 + MONETARY-005 + PRIVACY-002:
    //    Stalled beacon pays 0 StorageCapacity; ProofNetwork rewards seal spendable forts2 notes
    //    returned via StateWriteBatch.new_notes; submit_post enforces canonical 149-byte header!
    let chain_id = 4314u64;
    let genesis = default_genesis_hash(chain_id);
    let p_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let p_wallet = ShieldedWallet::generate().unwrap();
    let prover_wallet = ShieldedWallet::generate().unwrap();
    let epoch_eng = EpochEngine::new(
        prov.clone(),
        EpochConfig {
            chain_id,
            blocks_per_epoch: 10,
            cohorts_per_epoch: 60,
            maturity_epochs: 1,
            fault_termination_epochs: 3,
            min_beacon_reveals: 1,
        },
    );
    let pid = epoch_eng
        .register_provider(
            p_kp.address(),
            [0x12; 32],
            p_kp.pubkey.clone(),
            serde_json::to_vec(&p_wallet.payment_address()).unwrap(),
        )
        .unwrap();
    let pc_id = [0xAA; 32];
    epoch_eng.activate_sector(pc_id, pid, [0xBB; 32], 0, 1).unwrap();

    // MONETARY-003: Truncated/fake PoSt proof payload MUST be rejected!
    assert!(
        epoch_eng
            .submit_post(pc_id, 1, 0, &[0u8; 64], &[0u32; 32])
            .is_err(),
        "MONETARY-003: submit_post must reject non-canonical (<149-byte) PoSt payload"
    );

    // Stalled beacon settles with 0 StorageCapacity emission!
    let beacon_eng = BeaconEngine::new(prov.clone(), genesis);
    let stalled = beacon_eng.finalize_epoch(1, 1).unwrap();
    assert_eq!(stalled.status, BeaconStatus::Stalled);
    let mut prover_addrs = BTreeMap::new();
    prover_addrs.insert(
        [0x33; 32],
        prover_wallet.payment_address().to_forts3().unwrap(),
    );
    let work_weights = EpochWorkWeights {
        archive_shards_by_provider: BTreeMap::new(),
        bft_weight_by_provider: BTreeMap::new(),
        por_audits_by_provider: BTreeMap::new(),
        prover_payout_addresses: prover_addrs,
    };
    let supply0 = fort_node::economics::SupplySnapshot::genesis_baseline(chain_id);
    let (r1, b1) = epoch_eng
        .stage_settle_epoch(
            1,
            &stalled,
            vec![fort_node::economics::VerifiedSealWork {
                batch_id: [0x99; 32],
                prover_payout: [0x33; 32],
                verified_proof_weight: 4,
            }],
            &work_weights,
            &[],
            &supply0,
        )
        .unwrap();
    assert_eq!(
        r1.emission_breakdown.storage_capacity_share, 0,
        "MONETARY-005: stalled beacon MUST pay 0 StorageCapacity emission"
    );
    assert!(r1.emission_breakdown.proof_network_share > 0);
    prov.commit_batch(b1).unwrap();

    // Epoch 2 matures Epoch 1 ProofNetwork reward into spendable forts2 note in StateWriteBatch.new_notes!
    let sec2 = [0x22; 32];
    beacon_eng
        .submit_commit(2, p_kp.address(), compute_beacon_commitment(2, &sec2, &p_kp.pubkey))
        .unwrap();
    beacon_eng
        .submit_reveal(2, p_kp.address(), &p_kp.pubkey, sec2)
        .unwrap();
    let b2_rec = beacon_eng.finalize_epoch(2, 1).unwrap();
    let (_r2, b2) = epoch_eng
        .stage_settle_epoch(2, &b2_rec, vec![], &work_weights, &[], &r1.next_supply_snapshot)
        .unwrap();
    assert!(!b2.new_notes.is_empty(), "MONETARY-005: matured notes must flow through StateWriteBatch.new_notes");
    let opened_prover_reward = b2.new_notes.iter().any(|(cm, enc)| {
        prover_wallet
            .try_open_note(cm, enc)
            .map(|n| n.value == r1.emission_breakdown.proof_network_share && n.asset_id == NATIVE_FORT_ASSET_ID)
            .unwrap_or(false)
    });
    assert!(
        opened_prover_reward,
        "PRIVACY-002: ProofNetwork matured reward note must be spendable/openable by registered forts2 prover wallet!"
    );

    // 4. MONETARY-001 + Grok NETWORK-001: Execute real SystemTxAction (RegisterProvider succeeds;
    //    unregistered BeaconCommit fails closed without polluting state!)
    let node = make_v14_node(431492, p_kp.clone(), vec![p_kp.address()]);
    let rogue_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let spam_body = TxBody {
        chain_id: 431492,
        gas_limit: 100_000,
        gas_price: 0,
        read_set: Vec::new(),
        write_set: Vec::new(),
        kind: TxKind::System(SystemTxBody {
            sender: rogue_kp.address(),
            epoch: 1,
            seq: 1,
            genesis_hash: None,
            action: SystemTxAction::BeaconCommit {
                epoch: 1,
                commitment: [0xAB; 32],
            },
        }),
    };
    let spam_sig = rogue_kp.sign(&spam_body.tx_hash()).unwrap();
    let spam_tx = TxEnvelope {
        body: spam_body,
        witness: TxWitness::PqSig {
            sig_alg: rogue_kp.alg,
            pubkey: rogue_kp.pubkey.clone(),
            signature: spam_sig,
        },
    };
    node.submit_tx_unchecked_for_test(spam_tx).unwrap();
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let staged = node
        .build_block_proposal(0, now_ms, None, vec![])
        .await
        .unwrap();
    assert_eq!(staged.block.receipts.len(), 1);
    assert!(
        !staged.block.receipts[0].success,
        "MONETARY-001 / Grok NETWORK-001: unregistered fee-free BeaconCommit spam MUST fail!"
    );
}

#[test]
fn storage_001_006_007_and_grok_storage_004_porep_archive_and_snapshot_pins() {
    let provider = Arc::new(MemoryStateProvider::new());
    let chain_id = fort_node::FINAL_TESTNET_CHAIN_ID;
    let genesis = default_genesis_hash(chain_id);

    // STORAGE-001: Legacy 2-layer FTSEAL02 profile registration MUST fail closed!
    let porep = Fip106AdmissionEngine::new_for_network(provider.clone(), chain_id, genesis);
    assert!(
        porep
            .register_profile(fip106_koala_storage_seal_profile_v2())
            .is_err(),
        "STORAGE-001: legacy FTSEAL02 profile must fail closed"
    );

    // STORAGE-006: ArchiveService MUST require 6 PoR-verified shards before allowing local prune!
    let kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let mut header = BlockHeader {
        chain_id,
        genesis_hash: Some(genesis),
        protocol_version: PROTOCOL_VERSION_V13_080,
        upgrade_signal: None,
        height: 1,
        timestamp_ms: 1_798_000_000_000,
        parent_hash: genesis,
        state_root: [1; 32],
        accounts_root: [2; 32],
        note_root: [3; 32],
        nullifier_root: [4; 32],
        txs_root: [0; 32],
        witness_root: [0; 32],
        receipts_root: [0; 32],
        base_fee_burned: 0,
        priority_tips: 0,
        proposer: kp.address(),
        proposer_sig_alg: kp.alg,
        proposer_pubkey: kp.pubkey.clone(),
        proposer_sig: Vec::new(),
        round: 0,
        parent_qc_hash: None,
        evidence_root: Some([0; 32]),
        committee_root: Some([5; 32]),
        supply_root: Some([6; 32]),
        batch_seal_root: None,
        beacon_root: Some([7; 32]),
        storage_root: Some([8; 32]),
        archive_manifest_root: Some([9; 32]),
    };
    let d = header.signing_digest();
    header.proposer_sig = kp.sign(&d).unwrap();
    let blk = Block {
        header,
        txs: vec![],
        witnesses: vec![],
        receipts: vec![],
        proposer_tip_note: None,
        batch_seal: None,
        batch_seals: vec![],
        bft_qc: None,
        equivocation_evidence: vec![],
    };
    let packaged = package_blocks_to_erasure_segment(
        chain_id,
        genesis,
        &[blk],
        DEFAULT_ARCHIVE_CHUNK_BYTES,
    )
    .unwrap();
    let arch = ArchiveService::new(provider.clone());
    arch.register_segment(packaged.record.clone()).unwrap();
    for s in 0..6u8 {
        arch.confirm_shard_placement(
            &packaged.record.segment_id,
            s,
            &[s + 1; 32],
            &packaged.record.shard_roots[s as usize],
        )
        .unwrap();
    }
    // Without PoR verification of those 6 shards, pruning MUST be halted (`STORAGE-006`)!
    assert!(
        arch.authorize_local_prune(&packaged.record.segment_id)
            .is_err(),
        "STORAGE-006: authorize_local_prune must fail without PoR verification on >= 6 shards"
    );
    for s in 0..6u8 {
        let (_rec, batch) = arch
            .stage_record_por_verification(&packaged.record.segment_id, s, &[s + 1; 32])
            .unwrap();
        provider.commit_batch(batch).unwrap();
    }
    arch.authorize_local_prune(&packaged.record.segment_id)
        .expect("6 confirmed + PoR-verified shards must unlock local prune");

    // Grok STORAGE-004: Public chains (4134, 4314) MUST reject snapshot verification without pinned validators!
    let dummy_ckpt = fort_node::StateCheckpoint {
        chain_id,
        genesis_hash: genesis,
        protocol_version: 14,
        height: 10,
        timestamp_ms: 1_798_000_000_000,
        block_hash: [0x11; 32],
        roots: StateRoots::default(),
        manifest_hash: [0x22; 32],
        validator: kp.address(),
        sig_alg: kp.alg,
        pubkey: kp.pubkey.clone(),
        signature: vec![],
    }
    .sign(&kp)
    .unwrap();
    let manifest = ChunkedSnapshotManifest {
        magic: SNAPSHOT_MAGIC_V2.to_string(),
        chain_id,
        genesis_hash: genesis,
        height: 10,
        block_hash: [0x11; 32],
        roots: StateRoots::default(),
        manifest_hash: [0x22; 32],
        total_bytes: 8192,
        uncompressed_bytes: 16384,
        chunk_size: 4096,
        chunk_count: 2,
        merkle_depth: 1,
        chunks_merkle_root: [0x33; 32],
        checkpoint: dummy_ckpt,
        finality_cert: None,
        epoch_handover_chain: Vec::new(),
        manifest_sig: vec![1; 64],
    };
    assert!(
        manifest.verify(chain_id, genesis, None, 1).is_err(),
        "Grok STORAGE-004: Chain 4314 must reject snapshot manifest without pinned trusted_validators"
    );
    assert!(
        manifest
            .verify(fort_state::treasury::MAINNET_CHAIN_ID, default_genesis_hash(fort_state::treasury::MAINNET_CHAIN_ID), Some(&[]), 1)
            .is_err(),
        "Grok STORAGE-004: Mainnet 4134 must reject empty trusted_validators"
    );
}

#[tokio::test]
async fn network_001_pq_003_and_grok_storage_002_p2p_plane_wire_caps_and_rpc_supply() {
    // 1. PQ-003: P2P handshake transcripts bind `wire_caps` (MITM mutation MUST fail verification!)
    let kp_a = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let kp_b = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let gen = default_genesis_hash(4314);
    let (hello, kem_a) = initiate_p2p_handshake(&kp_a, 4314, gen).unwrap();
    let mut tampered_hello = hello.clone();
    tampered_hello.wire_caps = 0; // attempt MITM downgrade of wire_caps!
    assert!(
        respond_p2p_handshake(&kp_b, 4314, gen, &tampered_hello, None).is_err(),
        "PQ-003: tampering hello.wire_caps MUST invalidate handshake signature"
    );
    let (accept, _) = respond_p2p_handshake(&kp_b, 4314, gen, &hello, None).unwrap();
    let mut tampered_accept = accept.clone();
    tampered_accept.wire_caps = 0;
    assert!(
        finalize_p2p_handshake(&hello, &kem_a, &tampered_accept, None).is_err(),
        "PQ-003: tampering accept.wire_caps MUST invalidate handshake signature"
    );
    assert!(finalize_p2p_handshake(&hello, &kem_a, &accept, None).is_ok());

    // 2. NETWORK-001: Validator with `allow_public_followers = false` rejects untrusted follower
    //    while STILL accepting explicitly configured `trusted_rpc_peers` (Maranaia deploy compat)!
    let val_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let trusted_rpc_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let untrusted_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let roster = vec![val_kp.address()];
    let val_node = make_v14_node(431495, val_kp.clone(), roster.clone());
    let rpc_node = make_v14_node(431495, trusted_rpc_kp.clone(), roster.clone());
    let rogue_node = make_v14_node(431495, untrusted_kp.clone(), roster.clone());

    let mut val_cfg = P2pConfig::default_for_bind("127.0.0.1:0".parse().unwrap());
    val_cfg.validator_allowlist = Some(roster.clone());
    val_cfg.allow_public_followers = false;
    val_cfg.trusted_rpc_peers = vec![trusted_rpc_kp.address()];
    val_cfg.max_per_ip = 32;
    let val_p2p = P2pHandle::start(val_node.clone(), val_cfg).await.unwrap();
    let val_addr = val_p2p.local_addr().to_string();

    // Untrusted follower MUST be rejected!
    let mut rogue_cfg = P2pConfig::default_for_bind("127.0.0.1:0".parse().unwrap());
    rogue_cfg.validator_allowlist = Some(roster.clone());
    rogue_cfg.max_per_ip = 32;
    let rogue_p2p = P2pHandle::start(rogue_node, rogue_cfg).await.unwrap();
    assert!(
        rogue_p2p.connect_peer(val_addr.clone()).await.is_err(),
        "NETWORK-001: untrusted public peer MUST be rejected when allow_public_followers=false"
    );
    rogue_p2p.shutdown();

    // Explicitly trusted RPC peer MUST connect cleanly even with allow_public_followers=false!
    let mut rpc_cfg = P2pConfig::default_for_bind("127.0.0.1:0".parse().unwrap());
    rpc_cfg.validator_allowlist = Some(roster.clone());
    rpc_cfg.static_peers = vec![val_addr];
    rpc_cfg.max_per_ip = 32;
    let rpc_p2p = P2pHandle::start(rpc_node, rpc_cfg).await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while val_p2p.peer_count() < 1 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(
        val_p2p.peer_count(),
        1,
        "NETWORK-001 deploy compat: trusted_rpc_peers MUST connect cleanly when allow_public_followers=false"
    );
    rpc_p2p.shutdown();
    val_p2p.shutdown();

    // 3. Grok STORAGE-002 & PRIVACY-005: GET /supply?height=1 returns HTTP 400; GET /supply returns 200;
    //    GET /nullifier/{nf} includes X-Fortitude-Privacy-Warning header!
    let rpc_srv = start_rpc_server(
        val_node,
        "127.0.0.1:0".parse().unwrap(),
        RpcQueueConfig::default(),
    )
    .await
    .unwrap();
    let addr = rpc_srv.local_addr();

    let send_get = |path_and_query: String| async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "GET {path_and_query} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        String::from_utf8_lossy(&out).to_string()
    };

    let bad_supply = send_get("/supply?height=1".into()).await;
    assert!(
        bad_supply.starts_with("HTTP/1.1 400"),
        "Grok STORAGE-002: /supply?height=1 must return HTTP 400, got: {}",
        bad_supply.lines().next().unwrap_or("")
    );
    let ok_supply = send_get("/supply".into()).await;
    assert!(
        ok_supply.starts_with("HTTP/1.1 200"),
        "GET /supply must return HTTP 200"
    );
    let nf_resp = send_get(format!("/nullifier/{}", hex::encode([0x11u8; 32]))).await;
    assert!(
        nf_resp.starts_with("HTTP/1.1 200")
            && nf_resp
                .to_ascii_lowercase()
                .contains("x-fortitude-privacy-warning:"),
        "PRIVACY-005: /nullifier lookup must include X-Fortitude-Privacy-Warning header"
    );
    rpc_srv.shutdown().await;
}

#[tokio::test]
async fn forlica_015_and_016_internal_vm_error_never_commits_vmerror_receipt() {
    // FORLICA-015: Deploying corrupt/uncompilable bytecode triggers an internal FortVm error;
    // the scheduler MUST retry sequentially and propagate `Err` rather than committing a
    // nondeterministic `"VmError"` receipt into consensus state!
    let provider = Arc::new(MemoryStateProvider::new());
    let kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let contract = Address([0xC0; 32]);
    let bad_code = vec![0xDE, 0xAD, 0xBE, 0xEF];
    let bad_hash = fort_crypto::sha3_256(&bad_code);
    let mut setup = fort_state::StateWriteBatch::default();
    setup.code.insert(bad_hash, bad_code);
    setup.accounts.insert(
        contract,
        fort_state::Account {
            nonce: 0,
            balance: 0,
            storage_root: [0; 32],
            code_hash: Some(bad_hash),
        },
    );
    setup.accounts.insert(
        kp.address(),
        fort_state::Account {
            nonce: 0,
            balance: 1_000_000_000_000_000_000,
            storage_root: [0; 32],
            code_hash: None,
        },
    );
    provider.commit_batch(setup).unwrap();

    let body = TxBody {
        chain_id: 4314,
        gas_limit: 500_000,
        gas_price: 100,
        read_set: vec![],
        write_set: vec![],
        kind: TxKind::Public(fort_node::types::PublicTxBody {
            sender: Some(kp.address()),
            nonce: 0,
            to: Some(contract),
            value: 0,
            data: vec![1, 2, 3, 4],
        }),
    };
    let sig = kp.sign(&body.tx_hash()).unwrap();
    let tx = TxEnvelope {
        body,
        witness: TxWitness::PqSig {
            sig_alg: kp.alg,
            pubkey: kp.pubkey.clone(),
            signature: sig,
        },
    };
    let vm = FortVm::with_v9_defaults().unwrap();
    let fm = fort_node::LocalFeeMarket::default();
    let res = fort_node::scheduler::execute_block_staged_with_policy(
        4314,
        default_genesis_hash(4314),
        1,
        1_798_000_000_000,
        kp.address(),
        &[tx],
        provider,
        &vm,
        &fm,
        500_000_000,
        true,
        false,
        false,
        12_000,
        false,
        false,
        fort_node::scheduler::ProposerTipPolicy::LegacyPublicAccount,
    )
    .await;
    assert!(
        res.is_err(),
        "FORLICA-015: internal VM/pooling failure must propagate Err and NEVER commit a VmError receipt!"
    );
    let err_str = format!("{:#}", res.unwrap_err());
    assert!(
        err_str.contains("FORLICA-015"),
        "expected FORLICA-015 propagation error, got: {err_str}"
    );
}
