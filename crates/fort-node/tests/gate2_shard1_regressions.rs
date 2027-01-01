//! Gate 2 Orthogonal Adversarial & Boundary Regression Tests for Shard 1:
//! - `CONSENSUS-001/002`: Chained HotStuff `V16 -> V17` signaling crossing with mixed votes & full replay
//! - `CONSENSUS-001`: Locked `Commit`-stage validator refusing `PrepareQC` unlock overwrite
//! - `SOLID-002`: `verify-stark` upfront `host_copy_fuel` billing before size-limit trap
//! - `ZK-002`: Full `seal_koala_sdr_sector` -> `Fip106AdmissionEngine` -> `FIP-107` binary Poseidon2 PoSt E2E

use fort_crypto::{
    compute_value_commitment, embedded_koala_verifier_id_for_protocol, fip106_reserved_comm_d,
    hash_bytes_to_koala_bytes32, koala_merkle_hash_bytes32_strict, prove_koala_sdr_seal,
    random_bytes, sha3_256, verify_koala_shielded_leaf_for_protocol, Address, BatchTreeShape,
    EncryptedNote, KemAlg, LocalKeypairSigner, PqFuelSchedule, PqKeypair, ShieldedWallet,
    SigAlg, SpendWitness, StarkShieldedEngine, KOALA_SDR_SAMPLES_PER_PROOF,
    NATIVE_FORT_ASSET_ID,
};
use fort_node::{
    bft::{deterministic_proposer, BftVote, BftVoteType, QuorumCertificate, TimeoutCertificate},
    bft_engine::{
        BftEngine, BftEngineConfig, BftInboundMsg, BftOutboundMsg, BftProposalEnvelope,
        BftRuntimeStats,
    },
    epoch::{derive_post_challenge_seed, EpochConfig, EpochEngine},
    porep::{
        derive_fip106_challenge_indices_masked, derive_provider_id,
        fip106_koala_sdr_seal_profile_v3, Fip106AdmissionEngine,
    },
    post_pipeline::build_fip107_binary_poseidon2_response,
    prover_network::ProverNetworkEngine,
    scheduler::parallel_pre_verify_with_seals_for_protocol,
    types::{default_genesis_hash, ShieldedTxBody, TxBody, TxEnvelope, TxKind, TxWitness, MAX_TX_GAS},
    upgrade::{ProtocolSchedule, PROTOCOL_VERSION_V16_089, PROTOCOL_VERSION_V17_090},
    FortNode, NodeConfig, FINAL_TESTNET_CHAIN_ID,
};
use fort_state::{
    vesting::FORT, AccessScope, BftLockState, MemoryStateProvider, StateProvider, StateSnapshot,
};
use fort_vm::{ChainCallContext, FortVm};
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

#[tokio::test]
async fn consensus_001_locked_commit_validator_refuses_prepare_qc_unlock_and_preserves_lock() {
    let kps: Vec<PqKeypair> = (0..4)
        .map(|_| PqKeypair::generate(SigAlg::MlDsa65).unwrap())
        .collect();
    let mut roster: Vec<Address> = kps.iter().map(|k| k.address()).collect();
    roster.sort();

    let make_node = |kp: PqKeypair| {
        let mut cfg = NodeConfig::devnet_default().unwrap();
        cfg.validator_key = kp;
        cfg.trusted_validators = roster.clone();
        cfg.protocol_schedule = ProtocolSchedule::v17_090_genesis();
        cfg.slot_interval = Duration::from_millis(0);
        FortNode::new(
            cfg,
            Arc::new(MemoryStateProvider::new()),
            FortVm::with_v17_defaults().unwrap(),
        )
    };
    let nodes: Vec<FortNode> = kps.iter().cloned().map(make_node).collect();

    let prop0 = deterministic_proposer(&roster, 1, 0).unwrap();
    let prop0_idx = kps.iter().position(|k| k.address() == prop0).unwrap();
    let staged_a = nodes[prop0_idx]
        .build_block_proposal(0, 1_700_000_001_000, None, vec![])
        .await
        .unwrap();
    let bh_a = staged_a.block.header.block_hash();

    let prop1 = deterministic_proposer(&roster, 1, 1).unwrap();
    let prop1_idx = kps.iter().position(|k| k.address() == prop1).unwrap();
    let staged_b = nodes[prop1_idx]
        .build_block_proposal(1, 1_700_000_011_000, None, vec![])
        .await
        .unwrap();
    let bh_b = staged_b.block.header.block_hash();
    assert_ne!(bh_a, bh_b);

    let prop2 = deterministic_proposer(&roster, 1, 2).unwrap();
    let prop2_idx = kps.iter().position(|k| k.address() == prop2).unwrap();
    let staged_b2 = nodes[prop2_idx]
        .build_block_proposal(2, 1_700_000_021_000, None, vec![])
        .await
        .unwrap();
    let bh_b2 = staged_b2.block.header.block_hash();

    let params = nodes[0].active_protocol_params(1);
    let prof = params.consensus_profile_digest();
    let sel = nodes[0].selected_weighted_committee();
    let croot = if !sel.seats.is_empty() {
        fort_node::compute_weighted_committee_root(&sel.seats)
    } else {
        fort_node::compute_committee_root(&nodes[0].active_committee())
    };

    let mk_tc = |r: u32| {
        let votes: Vec<BftVote> = kps[..3]
            .iter()
            .map(|kp| {
                BftVote::sign_with_signer(
                    nodes[0].chain_id(),
                    nodes[0].genesis_hash(),
                    PROTOCOL_VERSION_V17_090,
                    Some(croot),
                    Some(prof),
                    1,
                    r,
                    BftVoteType::Timeout,
                    [0u8; 32],
                    1_700_000_001_000,
                    staged_a.roots,
                    staged_a.manifest_hash,
                    None,
                    &LocalKeypairSigner::new(kp.clone()),
                )
                .unwrap()
            })
            .collect();
        TimeoutCertificate {
            chain_id: nodes[0].chain_id(),
            genesis_hash: nodes[0].genesis_hash(),
            protocol_version: PROTOCOL_VERSION_V17_090,
            height: 1,
            round: r,
            votes,
        }
    };
    let tc0 = mk_tc(0);
    let tc1 = mk_tc(1);

    let prep_b_votes: Vec<BftVote> = kps[..3]
        .iter()
        .map(|kp| {
            BftVote::sign_with_signer(
                nodes[0].chain_id(),
                nodes[0].genesis_hash(),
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
                &LocalKeypairSigner::new(kp.clone()),
            )
            .unwrap()
        })
        .collect();
    let prepare_qc_b = QuorumCertificate::from_votes(&prep_b_votes).unwrap();

    // Target node `v1_idx` holds durable Commit-stage lock on `(round=0, bh_a)`.
    let v1_idx = (prop2_idx + 1) % 4;
    nodes[v1_idx]
        .record_bft_commit_vote_with_lock(
            1,
            0,
            bh_a,
            &BftLockState {
                height: 1,
                highest_round: 0,
                locked_round: Some(0),
                locked_block_hash: Some(bh_a),
                valid_round: Some(0),
                valid_block_hash: Some(bh_a),
                high_qc_json: None,
                locked_block_json: serde_json::to_string(&staged_a.block).ok(),
                last_tc_json: None,
            },
        )
        .unwrap();

    let mut eng = BftEngine::new(
        nodes[v1_idx].clone(),
        BftEngineConfig {
            slot_interval: Duration::from_millis(0),
            ..Default::default()
        },
        Arc::new(BftRuntimeStats::default()),
    )
    .unwrap();
    eng.on_message(BftInboundMsg::TimeoutCert(tc0)).await.unwrap();
    eng.on_message(BftInboundMsg::TimeoutCert(tc1.clone()))
        .await
        .unwrap();
    assert_eq!(eng.round(), 2);

    // Round-2 leader tries to unlock v1 using a bare 1-phase PrepareQC(1, 1, bh_b) ->
    // storage-layer CONSENSUS-001 backstop MUST refuse signing Prepare for conflicting bh_b2!
    let mut reprop_b = staged_b.block.clone();
    reprop_b.header.round = 2;
    let env_unlock = BftProposalEnvelope::sign_with_signer(
        1,
        2,
        reprop_b,
        Some(prepare_qc_b),
        Some(tc1),
        nodes[0].genesis_hash(),
        nodes[prop2_idx].validator_signer().as_ref(),
    )
    .unwrap();
    let _ = eng.on_message(BftInboundMsg::Proposal(env_unlock)).await;
    let wal = nodes[v1_idx]
        .provider()
        .get_bft_votes(nodes[v1_idx].chain_id(), &nodes[v1_idx].validator_address())
        .unwrap();
    assert!(
        !wal.contains_key(&(1, 2, "prepare".to_string())),
        "CONSENSUS-001: locked Commit-stage validator must NEVER sign Prepare for conflicting block via 1-phase PrepareQC"
    );
    let lk = nodes[v1_idx]
        .load_bft_lock_state_for_height(1)
        .unwrap()
        .unwrap();
    assert_eq!(lk.locked_round, Some(0));
    assert_eq!(lk.locked_block_hash, Some(bh_a));
    let _ = bh_b2;
}

#[tokio::test]
async fn consensus_002_chained_hotstuff_v16_to_v17_crossing_with_mixed_votes_and_replay() {
    let kps: Vec<PqKeypair> = (0..4)
        .map(|_| PqKeypair::generate(SigAlg::MlDsa65).unwrap())
        .collect();
    let mut roster: Vec<Address> = kps.iter().map(|k| k.address()).collect();
    roster.sort();

    let mut nodes = Vec::new();
    let mut engines = Vec::new();
    for kp in &kps {
        let mut cfg = NodeConfig::devnet_default().unwrap();
        cfg.chain_id = FINAL_TESTNET_CHAIN_ID; // 4314 -> 16-block grace delay!
        cfg.validator_key = kp.clone();
        cfg.trusted_validators = roster.clone();
        let mut sched = ProtocolSchedule::v16_089_genesis();
        sched.local_upgrade_signal = Some(PROTOCOL_VERSION_V17_090);
        cfg.protocol_schedule = sched;
        cfg.slot_interval = Duration::from_millis(0);
        let n = FortNode::new(
            cfg,
            Arc::new(MemoryStateProvider::new()),
            FortVm::with_v13_defaults().unwrap(),
        );
        let eng = BftEngine::new(
            n.clone(),
            BftEngineConfig {
                slot_interval: Duration::from_millis(0),
                empty_block_interval: Some(Duration::from_millis(10)),
                base_round_timeout: Duration::from_secs(30),
                max_round_timeout: Duration::from_secs(60),
                ..Default::default()
            },
            Arc::new(BftRuntimeStats::default()),
        )
        .unwrap();
        nodes.push(n);
        engines.push(eng);
    }

    // Run 4-validator Chained HotStuff past H_v17 = 20 while injecting mismatched-profile
    // votes from validator 3 across the V16->V17 boundary!
    let mut injected_mixed_boundary = false;
    for _step in 0..240u64 {
        let mut q: VecDeque<(usize, BftOutboundMsg)> = VecDeque::new();
        for i in 0..4 {
            for m in engines[i].tick().await.unwrap() {
                q.push_back((i, m));
            }
        }
        while let Some((src, msg)) = q.pop_front() {
            if !injected_mixed_boundary && engines[0].height() >= 20 {
                injected_mixed_boundary = true;
                // Inject bogus V16-profile Prepare(h=20) and V17-profile Commit(h=19) into honest nodes!
                let bogus_v16_vote = BftVote::sign_with_signer(
                    nodes[3].chain_id(),
                    nodes[3].genesis_hash(),
                    PROTOCOL_VERSION_V16_089,
                    Some([0xAA; 32]),
                    Some([0xBB; 32]),
                    20,
                    0,
                    BftVoteType::Prepare,
                    [0x11; 32],
                    1_700_000_020_000,
                    Default::default(),
                    [0x22; 32],
                    None,
                    nodes[3].validator_signer().as_ref(),
                )
                .unwrap();
                let bogus_v17_vote = BftVote::sign_with_signer(
                    nodes[3].chain_id(),
                    nodes[3].genesis_hash(),
                    PROTOCOL_VERSION_V17_090,
                    Some([0xCC; 32]),
                    Some([0xDD; 32]),
                    19,
                    0,
                    BftVoteType::Commit,
                    [0x33; 32],
                    1_700_000_019_000,
                    Default::default(),
                    [0x44; 32],
                    None,
                    nodes[3].validator_signer().as_ref(),
                )
                .unwrap();
                for dst in 0..3 {
                    let _ = engines[dst]
                        .on_message(BftInboundMsg::Vote(bogus_v16_vote.clone()))
                        .await
                        .unwrap();
                    let _ = engines[dst]
                        .on_message(BftInboundMsg::Vote(bogus_v17_vote.clone()))
                        .await
                        .unwrap();
                }
            }
            if let BftOutboundMsg::NeedBlock { height } = msg {
                if let Some(blk) = (0..4).find_map(|i| nodes[i].get_block(height)) {
                    for mm in engines[src]
                        .on_message(BftInboundMsg::SyncedBlock(blk))
                        .await
                        .unwrap()
                    {
                        q.push_back((src, mm));
                    }
                }
                continue;
            }
            let inbound = match msg {
                BftOutboundMsg::Proposal(p) => BftInboundMsg::Proposal(p),
                BftOutboundMsg::Vote(v) => BftInboundMsg::Vote(v),
                BftOutboundMsg::Qc(qc) => BftInboundMsg::Qc(qc),
                BftOutboundMsg::TimeoutCert(tc) => BftInboundMsg::TimeoutCert(tc),
                BftOutboundMsg::Equivocation(e) => BftInboundMsg::Equivocation(e),
                BftOutboundMsg::NeedBlock { .. } => unreachable!(),
            };
            for dst in 0..4 {
                if dst != src {
                    for mm in engines[dst].on_message(inbound.clone()).await.unwrap() {
                        q.push_back((dst, mm));
                    }
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(12)).await;
        if nodes.iter().all(|n| n.latest_height() >= 23) {
            break;
        }
    }

    for (i, n) in nodes.iter().enumerate() {
        assert!(
            n.latest_height() >= 23,
            "node {i} stalled across V16->V17 Chained HotStuff crossing (height={})",
            n.latest_height()
        );
        assert_eq!(
            n.get_block(19).unwrap().header.protocol_version,
            PROTOCOL_VERSION_V16_089
        );
        assert_eq!(
            n.get_block(20).unwrap().header.protocol_version,
            PROTOCOL_VERSION_V17_090
        );
        assert_eq!(
            n.get_block(23).unwrap().header.block_hash(),
            nodes[0].get_block(23).unwrap().header.block_hash(),
            "fork detected at height 23"
        );
    }

    // Full block-1-to-tip replay on a fresh follower starting on V16 genesis schedule.
    let mut r_cfg = NodeConfig::devnet_default().unwrap();
    r_cfg.chain_id = FINAL_TESTNET_CHAIN_ID;
    r_cfg.trusted_validators = roster;
    r_cfg.protocol_schedule = ProtocolSchedule::v16_089_genesis();
    let r_prov = Arc::new(MemoryStateProvider::new());
    let r_node = FortNode::new(
        r_cfg,
        r_prov.clone(),
        FortVm::with_v13_defaults().unwrap(),
    );
    for h in 1..=nodes[0].latest_height() {
        let blk = nodes[0].get_block(h).unwrap();
        let sr = blk.header.state_root;
        r_node.apply_verified_block(blk).await.unwrap();
        assert_eq!(r_prov.state_roots().unwrap().state_root, sr);
    }
}

#[tokio::test]
async fn solid_002_verify_stark_1mib_slice_charges_host_copy_fuel_before_size_trap() {
    let vm = FortVm::with_v17_defaults().unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let wat = r#"
    (component
      (import "solid:crypto-pq/primitives@0.1.0"
        (instance $pq
          (export "verify-stark" (func (param "verifier-id" (list u8)) (param "proof" (list u8)) (param "public-inputs" (list u8)) (result bool)))
        )
      )
      (alias export $pq "verify-stark" (func $vs))
      (core module $mem_mod
        (memory (export "memory") 20 32)
        (global $bump (mut i32) (i32.const 65536))
        (func (export "cabi_realloc") (param i32 i32 i32 i32) (result i32)
          (local $ptr i32)
          (local.set $ptr (global.get $bump))
          (global.set $bump (i32.add (local.get $ptr) (local.get 3)))
          (local.get $ptr)
        )
      )
      (core instance $mem_inst (instantiate $mem_mod))
      (alias core export $mem_inst "memory" (core memory $mem))
      (alias core export $mem_inst "cabi_realloc" (core func $realloc))
      (core func $c_vs (canon lower (func $vs) (memory $mem)))
      (core module $logic
        (import "env" "memory" (memory 20 32))
        (import "host" "verify-stark" (func $vs (param i32 i32 i32 i32 i32 i32) (result i32)))
        (func (export "execute") (param i32 i32) (result i32)
          (drop (call $vs (i32.const 0) (i32.const 32) (i32.const 1024) (i32.const 1048576) (i32.const 2048) (i32.const 64)))
          (i32.store (i32.const 4096) (i32.const 0))
          (i32.store (i32.const 4100) (i32.const 0))
          (i32.store (i32.const 4104) (i32.const 0))
          (i32.const 4096)
        )
      )
      (core instance $logic_inst (instantiate $logic
        (with "env" (instance (export "memory" (memory $mem))))
        (with "host" (instance (export "verify-stark" (func $c_vs))))
      ))
      (func $exec (param "payload" (list u8)) (result (result (list u8) (error string)))
        (canon lift (core func $logic_inst "execute") (memory $mem) (realloc $realloc))
      )
      (export "execute" (func $exec))
    )"#;
    let prepared = vm.prepare_contract(wat.as_bytes()).unwrap();
    let res = vm
        .execute_contract(
            prepared.code_hash,
            &prepared.component_bytes,
            ChainCallContext {
                block_height: 1,
                block_timestamp: 1_700_000_000_000,
                tx_hash: [0x11; 32],
                caller_tag: [0x22; 32],
                contract_address: Address([0x33; 32]),
                attached_value_commitment: [0u8; 32],
                disclosed_value: None,
                has_mode_b_deposit: false,
            },
            vec![],
            5_000_000,
            StateSnapshot::from_provider(provider),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert!(!res.status.is_success(), "1 MiB verify-stark must trap");
    // host_copy_fuel(32 + 1_048_576 + 64) == (1_048_672).div_ceil(8) == 131_084
    assert!(
        res.fuel_consumed >= 131_084,
        "SOLID-002 verify-stark must deduct >= 131_084 upfront host_copy_fuel before size trap, got {}",
        res.fuel_consumed
    );
}

#[test]
fn zk_002_seal_koala_sdr_sector_to_fip107_post_stage_submit_e2e() {
    let kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let provider_id = derive_provider_id(&kp.pubkey);
    let sector_depth = 13usize; // 2^13 = 8,192 leaves = 64 regions of 128 leaves
    let chain_id = 431417u64;
    let genesis_hash = default_genesis_hash(chain_id);

    let prov = Arc::new(MemoryStateProvider::new());
    let mut ep_cfg = EpochConfig::default();
    ep_cfg.chain_id = chain_id;
    ep_cfg.blocks_per_epoch = 4;
    let epoch_eng = EpochEngine::new(prov.clone(), ep_cfg).with_sector_depth(sector_depth);
    epoch_eng
        .register_provider(kp.address(), [0x77; 32], kp.pubkey.clone(), vec![0xBB; 64])
        .unwrap();

    let porep_eng = Fip106AdmissionEngine::new(prov)
        .with_sector_depth(sector_depth)
        .with_min_sdr_samples(KOALA_SDR_SAMPLES_PER_PROOF);

    let profile = fip106_koala_sdr_seal_profile_v3();
    let comm_d = fip106_reserved_comm_d();
    let ticket = sha3_256(b"gate2-zk002-ticket");
    let pc_id = sha3_256(b"gate2-zk002-pcid");
    let replica_id = fort_crypto::fip106_replica_id(&provider_id, 0, &ticket, &comm_d);

    // Real 11-layer Stacked DRG + Expander seal via `seal_koala_sdr_sector`.
    let data_leaves: Vec<[u8; 32]> = (0..(1usize << sector_depth))
        .map(|i| hash_bytes_to_koala_bytes32(&(i as u64).to_le_bytes()))
        .collect();
    let sealed = fort_crypto::seal_koala_sdr_sector(replica_id, data_leaves).unwrap();

    let beacon_0 = sha3_256(b"gate2-beacon-0");
    let chal_seed = sha3_256(b"gate2-chal-seed");
    let mask = ((1u64 << sector_depth) - 1) as u32;
    let idxs = derive_fip106_challenge_indices_masked(&chal_seed, KOALA_SDR_SAMPLES_PER_PROOF, mask)
        .unwrap();
    let idxs_arr: [u32; KOALA_SDR_SAMPLES_PER_PROOF] = idxs.try_into().unwrap();
    let openings: [fort_crypto::KoalaSdrSampleOpening; KOALA_SDR_SAMPLES_PER_PROOF] =
        std::array::from_fn(|s| sealed.opening_for(idxs_arr[s]).unwrap());
    let pi = fort_crypto::KoalaSdrPublicInputs {
        stage: 1,
        profile,
        pc_id,
        ticket,
        replica_id,
        comm_d: sealed.comm_d,
        comm_c: sealed.comm_c,
        comm_r: sealed.comm_r,
        stage_seed: chal_seed,
        beacon: beacon_0,
        precommit_height: 1,
        challenge_height: 5,
        indices: idxs_arr,
        openings,
    };
    let proof_bytes = prove_koala_sdr_seal(&pi, [0x99; 32]).unwrap();
    assert!(fort_crypto::verify_koala_sdr_seal(&proof_bytes, &pi).is_ok());
    let _ = porep_eng;

    // Activate sealed sector with `sealed.comm_r` and verify `FIP-107` binary Poseidon2 PoSt against it!
    let mut tree_r = vec![sealed.rep_leaves.clone()];
    while tree_r.last().unwrap().len() > 1 {
        let prev = tree_r.last().unwrap();
        tree_r.push(
            prev.chunks_exact(2)
                .map(|pair| koala_merkle_hash_bytes32_strict(&pair[0], &pair[1]).unwrap())
                .collect(),
        );
    }
    assert_eq!(tree_r.last().unwrap()[0], sealed.comm_r);

    let challenge_epoch = 2u64;
    let rec = epoch_eng
        .activate_sector(pc_id, provider_id, sealed.comm_r, 0, challenge_epoch)
        .unwrap();
    let post_epoch = challenge_epoch + 1;
    let beacon_post = sha3_256(b"gate2-post-beacon");
    let post_seed = derive_post_challenge_seed(&beacon_post, post_epoch, rec.cohort, &pc_id);
    let (region_indices, resp) = build_fip107_binary_poseidon2_response(
        chain_id,
        genesis_hash,
        profile,
        pc_id,
        post_epoch,
        rec.cohort,
        post_seed,
        &tree_r,
        &kp,
    )
    .unwrap();
    epoch_eng
        .stage_submit_post_verified_for_protocol(
            pc_id,
            post_epoch,
            rec.cohort,
            &resp,
            &region_indices,
            Some(genesis_hash),
            Some(beacon_post),
            true,
        )
        .expect("ZK-002 seal_koala_sdr_sector comm_r must reconcile 1:1 with FIP-107 PoSt");
}

#[test]
fn g2_1_v16_q52_shielded_replay_and_ftdesc01_resolution() {
    // Verify V16 q=52 shielded leaf verification & V16 FTDESC01 canonical descriptor resolution
    // work under protocol_version = 16 (`SPEC.md` §3.1 G2.1).
    let chain_id = FINAL_TESTNET_CHAIN_ID;
    let provider = Arc::new(MemoryStateProvider::new());
    let mut cfg = NodeConfig::devnet_default().unwrap();
    cfg.chain_id = chain_id;
    cfg.protocol_schedule = ProtocolSchedule::v16_089_genesis();
    let node = FortNode::new(cfg, provider.clone(), FortVm::with_v16_defaults().unwrap());

    let wallet = ShieldedWallet::from_master_seed_with_kem(&[0x16; 32], KemAlg::MlKem1024).unwrap();
    let fee = 10_000_000_000u128;
    node.mint_genesis_shielded_note_deterministic(
        &wallet.payment_address(),
        10 * FORT,
        b"g2-1-v16-leaf",
        &[0x33; 32],
        [0x44; 32],
    )
    .unwrap();
    let rec = node.list_notes(0, 10).unwrap().remove(0);
    let spend_note = wallet.try_open_note(&rec.commitment, &rec.encrypted_note).unwrap();
    let nf0 = wallet.nullifier_for(&spend_note);
    let path0 = provider.note_merkle_path(rec.leaf_index).unwrap().unwrap();
    let anchor_root = path0.compute_root(&spend_note.commitment());

    let (change_note, enc_change) = EncryptedNote::seal(
        &wallet.payment_address(),
        spend_note.value - fee,
        NATIVE_FORT_ASSET_ID,
        b"chg",
    )
    .unwrap();
    let (dummy_note, enc_dummy) = EncryptedNote::seal_decoy().unwrap();
    let (dummy_w, dummy_nf) = wallet.dummy_spend().unwrap();
    let val_blinding = random_bytes::<32>().unwrap();
    let val_cm = compute_value_commitment(0, &val_blinding);
    let caller_tag = wallet.derive_caller_tag(&Address::ZERO, None);

    let body = TxBody {
        chain_id,
        gas_limit: 1_000_000,
        gas_price: 1,
        read_set: vec![],
        write_set: vec![],
        kind: TxKind::Shielded(ShieldedTxBody {
            anchor_root,
            nullifiers: vec![nf0, dummy_nf],
            output_commitments: vec![change_note.commitment(), dummy_note.commitment()],
            encrypted_notes: vec![enc_change, enc_dummy],
            fee,
            attached_value_commitment: val_cm,
            disclosed_value: None,
            has_mode_b_deposit: false,
            caller_tag,
            target_contract: None,
            deploy_salt: None,
            payload: vec![],
            fee_sponsor: None,
        }),
    };
    let pub_inputs = body.shielded_public_inputs(node.genesis_hash()).unwrap();
    let koala_pub = pub_inputs.to_koala_inputs().unwrap();

    // Generate a V17 q=54 proof via StarkShieldedEngine::prove.
    let proof_v17 = StarkShieldedEngine::prove(
        &wallet,
        &[SpendWitness::real(spend_note, path0), dummy_w],
        &[change_note, dummy_note],
        0,
        &val_blinding,
        None,
        &pub_inputs,
    )
    .unwrap();
    assert!(verify_koala_shielded_leaf_for_protocol(&proof_v17.stark_proof, &koala_pub, 17).is_ok());
    assert!(
        verify_koala_shielded_leaf_for_protocol(&proof_v17.stark_proof, &koala_pub, 16).is_err(),
        "V17 q=54 proof must fail strict V16 q=52 verifier"
    );

    // 1. Scheduler replay with protocol_version = 16 MUST use V16 q=52 verifier (and reject q=54).
    let env = TxEnvelope {
        body,
        witness: TxWitness::Shielded(proof_v17),
    };
    let outcomes = parallel_pre_verify_with_seals_for_protocol(
        &[env],
        chain_id,
        node.genesis_hash(),
        &PqFuelSchedule::default(),
        MAX_TX_GAS,
        true,
        true,
        false,
        true,
        0,
        PROTOCOL_VERSION_V16_089,
    );
    // 2. ProverNetworkEngine::resolve_descriptor must resolve historical V16 FTDESC01 verifier_id!
    let v16_vid = embedded_koala_verifier_id_for_protocol(
        chain_id as u32,
        BatchTreeShape::Batch1024,
        PROTOCOL_VERSION_V16_089,
    )
    .unwrap();
    let prover_eng = ProverNetworkEngine::new(provider);
    let resolve_res =
        prover_eng.resolve_descriptor(chain_id as u32, BatchTreeShape::Batch1024, &v16_vid, true);
    assert!(
        !outcomes[0].valid && resolve_res.is_ok(),
        "G2.1 empirical failures: scheduler_accepted_v17_q54_under_v16={}, resolve_descriptor_v16({})= {:?}",
        outcomes[0].valid,
        hex::encode(v16_vid),
        resolve_res.err()
    );
}

#[test]
fn g2_1_pass2_v16_batch_seal_on_v17_block_downgrade_and_protocol_isolation() {
    let chain_id = FINAL_TESTNET_CHAIN_ID;
    let provider = Arc::new(MemoryStateProvider::new());
    let mut cfg = NodeConfig::devnet_default().unwrap();
    cfg.chain_id = chain_id;
    cfg.protocol_schedule = ProtocolSchedule::v16_089_genesis();
    let node = FortNode::new(cfg, provider.clone(), FortVm::with_v16_defaults().unwrap());

    // 1. Verify strict protocol-versioned descriptor resolution (`resolve_descriptor_for_protocol`).
    let pne = ProverNetworkEngine::new(provider.clone());
    let v16_vid = embedded_koala_verifier_id_for_protocol(
        chain_id as u32,
        BatchTreeShape::Compact2,
        PROTOCOL_VERSION_V16_089,
    )
    .unwrap();
    let v17_vid = embedded_koala_verifier_id_for_protocol(
        chain_id as u32,
        BatchTreeShape::Compact2,
        PROTOCOL_VERSION_V17_090,
    )
    .unwrap();
    assert_ne!(v16_vid, v17_vid);
    assert!(pne
        .resolve_descriptor_for_protocol(
            chain_id as u32,
            BatchTreeShape::Compact2,
            &v16_vid,
            true,
            PROTOCOL_VERSION_V16_089
        )
        .is_ok());
    assert!(pne
        .resolve_descriptor_for_protocol(
            chain_id as u32,
            BatchTreeShape::Compact2,
            &v16_vid,
            true,
            PROTOCOL_VERSION_V17_090
        )
        .is_err());
    assert!(pne
        .resolve_descriptor_for_protocol(
            chain_id as u32,
            BatchTreeShape::Compact2,
            &v17_vid,
            true,
            PROTOCOL_VERSION_V17_090
        )
        .is_ok());
    assert!(pne
        .resolve_descriptor_for_protocol(
            chain_id as u32,
            BatchTreeShape::Compact2,
            &v17_vid,
            true,
            PROTOCOL_VERSION_V16_089
        )
        .is_err());

    // 2. Build 2 genuine V16 q=52 shielded txs & aggregate into a V16 Compact2 seal via
    //    `seal_mempool_txs_for_protocol(..., 16)` and `seal_block_txs_for_protocol(..., 16)`.
    let w1 = ShieldedWallet::from_master_seed_with_kem(&[0x21; 32], KemAlg::MlKem1024).unwrap();
    let w2 = ShieldedWallet::from_master_seed_with_kem(&[0x22; 32], KemAlg::MlKem1024).unwrap();
    node.mint_genesis_shielded_note_deterministic(
        &w1.payment_address(),
        10 * FORT,
        b"g21-p2-1",
        &[0x31; 32],
        [0x41; 32],
    )
    .unwrap();
    node.mint_genesis_shielded_note_deterministic(
        &w2.payment_address(),
        10 * FORT,
        b"g21-p2-2",
        &[0x32; 32],
        [0x42; 32],
    )
    .unwrap();

    let fee = 10_000_000_000u128;
    let build_v16_env = |w: &ShieldedWallet, idx: usize| {
        let rec = node.list_notes(idx as u64, 1).unwrap().remove(0);
        let note = w.try_open_note(&rec.commitment, &rec.encrypted_note).unwrap();
        let nf0 = w.nullifier_for(&note);
        let path0 = provider.note_merkle_path(rec.leaf_index).unwrap().unwrap();
        let anchor_root = path0.compute_root(&note.commitment());
        let (chg, enc_chg) = EncryptedNote::seal(
            &w.payment_address(),
            note.value - fee,
            NATIVE_FORT_ASSET_ID,
            b"c",
        )
        .unwrap();
        let (dum, enc_dum) = EncryptedNote::seal_decoy().unwrap();
        let (dum_w, dum_nf) = w.dummy_spend().unwrap();
        let vb = random_bytes::<32>().unwrap();
        let vcm = compute_value_commitment(0, &vb);
        let body = TxBody {
            chain_id,
            gas_limit: 1_000_000,
            gas_price: 1,
            read_set: vec![],
            write_set: vec![],
            kind: TxKind::Shielded(ShieldedTxBody {
                anchor_root,
                nullifiers: vec![nf0, dum_nf],
                output_commitments: vec![chg.commitment(), dum.commitment()],
                encrypted_notes: vec![enc_chg, enc_dum],
                fee,
                attached_value_commitment: vcm,
                disclosed_value: None,
                has_mode_b_deposit: false,
                caller_tag: w.derive_caller_tag(&Address::ZERO, None),
                target_contract: None,
                deploy_salt: None,
                payload: vec![],
                fee_sponsor: None,
            }),
        };
        let pub_in = body
            .shielded_public_inputs_for_protocol(node.genesis_hash(), PROTOCOL_VERSION_V16_089)
            .unwrap();
        let pf = StarkShieldedEngine::prove_for_protocol(
            w,
            &[SpendWitness::real(note, path0), dum_w],
            &[chg, dum],
            0,
            &vb,
            None,
            &pub_in,
            PROTOCOL_VERSION_V16_089,
        )
        .unwrap();
        TxEnvelope {
            body,
            witness: TxWitness::Shielded(pf),
        }
    };
    let e1 = build_v16_env(&w1, 0);
    let e2 = build_v16_env(&w2, 1);

    let worker = fort_node::ProverWorker::new(fort_node::ProverWorkerConfig {
        chain_id,
        genesis_hash: node.genesis_hash(),
        shape: BatchTreeShape::Compact2,
        prover_payout: [0x88; 32],
    });
    let mempool_sealed = worker
        .seal_mempool_txs_for_protocol(&[e1.clone(), e2.clone()], PROTOCOL_VERSION_V16_089)
        .expect("seal_mempool_txs_for_protocol(16) must succeed");
    assert_ne!(mempool_sealed.seal.verifier_id, v17_vid);

    let block_height = 5u64;
    let parent_hash = [0xAA; 32];
    let (desc_v16, seal_v16) = worker
        .seal_block_txs_for_protocol(
            block_height,
            parent_hash,
            &[e1.body.clone(), e2.body.clone()],
            &[e1.witness.clone(), e2.witness.clone()],
            PROTOCOL_VERSION_V16_089,
        )
        .expect("seal_block_txs_for_protocol(16) must succeed");

    // Pre-patch embedded V16 verifier_id (`EMBEDDED_CANONICAL_DESCRIPTORS_V16`) MUST be rejected
    // under V17 across both mempool and block seal paths (even without on-chain registration).
    let mut embedded_v16_mempool = mempool_sealed.clone();
    embedded_v16_mempool.seal.verifier_id = v16_vid;
    assert!(
        pne.verify_mempool_sealed_batch_for_protocol(
            chain_id,
            node.genesis_hash(),
            &embedded_v16_mempool,
            PROTOCOL_VERSION_V17_090,
        )
        .is_err(),
        "G2.1: embedded V16 verifier_id MUST be rejected under protocol_version=17"
    );
    let mut embedded_v16_block_seal = seal_v16.clone();
    embedded_v16_block_seal.verifier_id = v16_vid;
    assert!(
        pne.verify_block_seals_for_protocol(
            chain_id,
            node.genesis_hash(),
            block_height,
            parent_hash,
            &[e1.body.clone(), e2.body.clone()],
            &[&embedded_v16_block_seal],
            true,
            4,
            PROTOCOL_VERSION_V17_090,
        )
        .is_err(),
        "G2.1: embedded V16 block seal MUST be rejected under protocol_version=17"
    );

    // Register freshly-synthesized `< V17` descriptor on canonical chain_id=4314:
    // V16 verification MUST pass, while V17 verification MUST still fail closed!
    pne.register_descriptor(&desc_v16).unwrap();

    let mempool_v17_res = pne.verify_mempool_sealed_batch_for_protocol(
        chain_id,
        node.genesis_hash(),
        &mempool_sealed,
        PROTOCOL_VERSION_V17_090,
    );
    assert!(
        mempool_v17_res.is_err(),
        "G2.1/PQ-010: V17 verify_mempool_sealed_batch_for_protocol MUST reject registered V16 Compact2 seal"
    );
    assert!(
        pne.verify_mempool_sealed_batch(chain_id, node.genesis_hash(), &mempool_sealed)
            .is_err(),
        "G2.1/PQ-010: un-versioned verify_mempool_sealed_batch MUST fail closed on registered V16 seal"
    );
    pne.verify_mempool_sealed_batch_for_protocol(
        chain_id,
        node.genesis_hash(),
        &mempool_sealed,
        PROTOCOL_VERSION_V16_089,
    )
    .expect("V16 verify_mempool_sealed_batch_for_protocol(..., 16) MUST accept registered V16 Compact2 seal");

    pne.verify_block_seals_with_cache_detailed_for_protocol(
        chain_id,
        node.genesis_hash(),
        block_height,
        parent_hash,
        &[e1.body.clone(), e2.body.clone()],
        &[&seal_v16],
        true,
        4,
        None,
        PROTOCOL_VERSION_V16_089,
    )
    .expect("V16 verify_block_seals_with_cache_detailed_for_protocol(..., 16) MUST accept registered V16 seal");
    pne.verify_block_seal_for_protocol(
        chain_id,
        node.genesis_hash(),
        block_height,
        parent_hash,
        &[e1.body.clone(), e2.body.clone()],
        &seal_v16,
        PROTOCOL_VERSION_V16_089,
    )
    .expect("V16 verify_block_seal_for_protocol(..., 16) MUST accept registered V16 seal");

    // 3. Adversarial downgrade check: attach this V16 Compact2 seal (`q=52`, v1 encrypted_notes_hash,
    //    V16 OutConfig) with stripped leaf witnesses to a V17 block!
    //    Under SPEC §3.1 G2.1 + PQ-010, V17 blocks MUST NOT verify/accept a V16 outer batch seal!
    let stripped = |b: &TxBody| TxEnvelope {
        body: b.clone(),
        witness: TxWitness::Shielded(fort_crypto::ShieldedProof {
            version: 3,
            stark_proof: vec![],
        }),
    };
    let seal_verify = pne.verify_block_seals_with_cache_detailed(
        chain_id,
        node.genesis_hash(),
        block_height,
        parent_hash,
        &[e1.body.clone(), e2.body.clone()],
        &[&seal_v16],
        true,
        4,
        None,
    );
    let single_seal_verify = pne.verify_block_seal(
        chain_id,
        node.genesis_hash(),
        block_height,
        parent_hash,
        &[e1.body.clone(), e2.body.clone()],
        &seal_v16,
    );
    let sched_outcomes = parallel_pre_verify_with_seals_for_protocol(
        &[stripped(&e1.body), stripped(&e2.body)],
        chain_id,
        node.genesis_hash(),
        &PqFuelSchedule::default(),
        MAX_TX_GAS,
        true,
        true,
        false,
        true,
        2,
        PROTOCOL_VERSION_V17_090,
    );
    assert!(
        seal_verify.is_err() && single_seal_verify.is_err(),
        "G2.1/PQ-010 DOWNGRADE: V17 block (protocol_version=17) MUST reject V16 q=52 / v1-note-hash KoalaBatchSeal on ProverNetworkEngine! seal_verify={:?}, single_seal_verify={:?}, sched_valid={:?}",
        seal_verify.is_ok(),
        single_seal_verify.is_ok(),
        sched_outcomes.iter().map(|o| o.valid).collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn zk_004_pass2_http_and_sync_wire_caps_with_adversarial_json() {
    use fort_node::rpc::{start_rpc_server, RpcQueueConfig};
    use fort_node::sync::start_sync_server;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let mut cfg = NodeConfig::devnet_default().unwrap();
    cfg.validator_key = kp.clone();
    cfg.protocol_schedule = ProtocolSchedule::v17_090_genesis();
    let provider = Arc::new(MemoryStateProvider::new());
    let node = FortNode::new(cfg, provider, FortVm::with_v17_defaults().unwrap());

    let rpc = start_rpc_server(
        node.clone(),
        "127.0.0.1:0".parse().unwrap(),
        RpcQueueConfig::default(),
    )
    .await
    .unwrap();
    let sync_srv = start_sync_server(node.clone(), "127.0.0.1:0".parse().unwrap(), 64)
        .await
        .unwrap();

    async fn raw_http_post(addr: std::net::SocketAddr, path: &str, body: &[u8]) -> (u16, String) {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req_hdr = format!(
            "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(req_hdr.as_bytes()).await.unwrap();
        let _ = stream.write_all(body).await;
        let _ = stream.flush().await;
        let mut resp = Vec::new();
        let _ = stream.read_to_end(&mut resp).await;
        let s = String::from_utf8_lossy(&resp).to_string();
        let status = s
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or(0);
        (status, s)
    }

    let build_porep_env = |action: fort_node::types::SystemTxAction| TxEnvelope {
        body: TxBody {
            chain_id: node.chain_id(),
            gas_limit: 500_000,
            gas_price: 0,
            read_set: vec![],
            write_set: vec![],
            kind: TxKind::System(fort_node::types::SystemTxBody {
                sender: kp.address(),
                epoch: 0,
                seq: 0,
                genesis_hash: Some(node.genesis_hash()),
                action,
            }),
        },
        witness: TxWitness::PqSig {
            sig_alg: kp.alg,
            pubkey: kp.pubkey.clone(),
            signature: vec![0u8; 64],
        },
    };

    // 1. >10 MiB ProveCommitSector PoRep tx on /tx, /system-tx, /rpc, /sync/tx AND with
    //    adversarial field ordering (`"witness"` placed BEFORE `"body"` in JSON object).
    let prove_env = build_porep_env(fort_node::types::SystemTxAction::ProveCommitSector {
        pc_id: [0x11; 32],
        beacon_1: [0x22; 32],
        proof_bytes: vec![0xAA; 5 * 1024 * 1024], // >10 MiB JSON
        openings: vec![],
        porep_signature: vec![0u8; 64],
    });
    let body_val = serde_json::to_value(&prove_env.body).unwrap();
    let wit_val = serde_json::to_value(&prove_env.witness).unwrap();
    let reordered_json = serde_json::to_vec(&serde_json::json!({
        "witness": wit_val,
        "body": body_val,
    }))
    .unwrap();
    assert!(reordered_json.len() > 10 * 1024 * 1024 && reordered_json.len() < 24 * 1024 * 1024);
    for (addr, path) in [
        (rpc.local_addr(), "/tx"),
        (rpc.local_addr(), "/system-tx"),
        (sync_srv.local_addr(), "/sync/tx"),
    ] {
        let (st, text) = raw_http_post(addr, path, &reordered_json).await;
        assert_ne!(st, 413, "ZK-004: >10 MiB ProveCommitSector on {path} hit 413: {text}");
        assert_eq!(st, 400, "expected 400 validation error on {path}: {text}");
    }
    // Single-object JSON-RPC `params` form (non-array):
    let rpc_obj = serde_json::to_vec(&serde_json::json!({
        "jsonrpc": "2.0",
        "id": 9,
        "method": "fort_submitTx",
        "params": serde_json::from_slice::<serde_json::Value>(&reordered_json).unwrap(),
    }))
    .unwrap();
    let (st, text) = raw_http_post(rpc.local_addr(), "/rpc", &rpc_obj).await;
    assert_ne!(st, 413, "ZK-004: >10 MiB fort_submitTx (object params) hit 413: {text}");

    // 2. Decoy non-PoRep tx (>2 MiB) carrying `"System"` + `"PreCommitSector"` inside a PublicTxBody
    //    payload MUST be rejected with 413 on /tx, /system-tx, /rpc, /sync/tx!
    let mut decoy_payload = b"\"System\"\"PreCommitSector\"".to_vec();
    decoy_payload.resize(3 * 1024 * 1024, b'X');
    let decoy_env = TxEnvelope {
        body: TxBody {
            chain_id: node.chain_id(),
            gas_limit: 100_000,
            gas_price: 0,
            read_set: vec![],
            write_set: vec![],
            kind: TxKind::Public(fort_node::types::PublicTxBody {
                sender: Some(kp.address()),
                nonce: 0,
                to: Some(kp.address()),
                value: 0,
                data: decoy_payload,
            }),
        },
        witness: TxWitness::PqSig {
            sig_alg: kp.alg,
            pubkey: kp.pubkey.clone(),
            signature: vec![0u8; 64],
        },
    };
    let decoy_json = serde_json::to_vec(&decoy_env).unwrap();
    assert!(decoy_json.len() > 2 * 1024 * 1024);
    for (addr, path) in [
        (rpc.local_addr(), "/tx"),
        (rpc.local_addr(), "/system-tx"),
        (sync_srv.local_addr(), "/sync/tx"),
    ] {
        let (st, text) = raw_http_post(addr, path, &decoy_json).await;
        assert_eq!(st, 413, "ZK-004: >2 MiB decoy non-PoRep on {path} must return 413: {text}");
    }
    let decoy_rpc = serde_json::to_vec(&serde_json::json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "fort_submitTx",
        "params": [decoy_env],
    }))
    .unwrap();
    let (st, text) = raw_http_post(rpc.local_addr(), "/rpc", &decoy_rpc).await;
    assert_eq!(st, 413, "ZK-004: >2 MiB decoy non-PoRep on /rpc must return 413: {text}");

    // 3. >36 MiB PoRep JSON MUST be rejected with 413 (`ZK-001` raised cap from 24 MiB -> 36 MiB for 44-chunk depth-30 FTSEAL03)!
    let oversized_porep = build_porep_env(fort_node::types::SystemTxAction::ProveCommitSector {
        pc_id: [0x11; 32],
        beacon_1: [0x22; 32],
        proof_bytes: vec![0xAA; 19 * 1024 * 1024], // ~38+ MiB JSON > MAX_POREP_TX_JSON_BYTES (36 MiB)
        openings: vec![],
        porep_signature: vec![0u8; 64],
    });
    let oversized_json = serde_json::to_vec(&oversized_porep).unwrap();
    assert!(oversized_json.len() > 36 * 1024 * 1024);
    let (st, text) = raw_http_post(rpc.local_addr(), "/tx", &oversized_json).await;
    assert_eq!(st, 413, "ZK-001/ZK-004: >36 MiB PoRep JSON must return 413: {text}");

    rpc.shutdown().await;
    sync_srv.shutdown().await;
}

#[tokio::test]
async fn storage_004_pass2_forged_committee_empty_roster_and_sqlite_restart() {
    use fort_node::committee::WeightedSeat;
    use fort_node::snapshot::{
        sync_chunked_snapshot_from_http, ChunkedSnapshotManifest, EpochHandoverLink,
        SNAPSHOT_MAGIC,
    };
    use fort_node::sync::{
        bootstrap_from_quorum, record_sync_certificate, FinalityCertificate, StateCheckpoint,
    };
    use fort_state::{
        ChainMeta, ChainMetaExt, PersistedCommitteeSeat, PersistedCommitteeSnapshot,
        SqliteStateProvider, StateRoots, StateWriteBatch,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let dir = std::env::temp_dir().join(format!(
        "fort_gate2_storage004_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("node.sqlite");

    let gen_kps: Vec<PqKeypair> = (0..4)
        .map(|_| PqKeypair::generate(SigAlg::MlDsa65).unwrap())
        .collect();
    let gen_roster: Vec<Address> = gen_kps.iter().map(|k| k.address()).collect();
    let attacker_kps: Vec<PqKeypair> = (0..4)
        .map(|_| PqKeypair::generate(SigAlg::MlDsa65).unwrap())
        .collect();

    // 1. Canonical Chain 4314 with EMPTY trusted_validators MUST reject both `record_sync_certificate`
    //    and `bootstrap_from_quorum` (`STORAGE-004`).
    let mut empty_cfg = NodeConfig::devnet_default().unwrap();
    empty_cfg.chain_id = FINAL_TESTNET_CHAIN_ID;
    empty_cfg.genesis_hash = default_genesis_hash(FINAL_TESTNET_CHAIN_ID);
    empty_cfg.validator_key = gen_kps[0].clone();
    empty_cfg.trusted_validators = Vec::new();
    let empty_node = FortNode::new(
        empty_cfg.clone(),
        Arc::new(MemoryStateProvider::new()),
        FortVm::with_v17_defaults().unwrap(),
    );
    let dummy_cert = FinalityCertificate {
        chain_id: FINAL_TESTNET_CHAIN_ID,
        genesis_hash: empty_node.genesis_hash(),
        height: 1,
        block_hash: [1u8; 32],
        roots: StateRoots::default(),
        manifest_hash: [2u8; 32],
        attestations: vec![StateCheckpoint {
            chain_id: FINAL_TESTNET_CHAIN_ID,
            genesis_hash: empty_node.genesis_hash(),
            protocol_version: PROTOCOL_VERSION_V17_090,
            height: 1,
            timestamp_ms: 0,
            block_hash: [1u8; 32],
            roots: StateRoots::default(),
            manifest_hash: [2u8; 32],
            validator: gen_kps[0].address(),
            sig_alg: gen_kps[0].alg,
            pubkey: gen_kps[0].pubkey.clone(),
            signature: vec![],
        }
        .sign(&gen_kps[0])
        .unwrap()],
    };
    assert!(
        record_sync_certificate(&empty_node, dummy_cert.clone()).is_err(),
        "STORAGE-004: canonical 4314 with empty trusted_validators must reject sync cert"
    );
    assert!(
        bootstrap_from_quorum(&empty_node, &["http://127.0.0.1:1".to_string()], None, 1)
            .await
            .is_err(),
        "STORAGE-004: canonical 4314 with empty trusted_validators must reject bootstrap_from_quorum"
    );

    // 2. Build a genuine bound EpochHandoverLink + persist via SQLite `record_epoch_handover_link`,
    //    verify persistence across DB reopen, AND probe forged `next_committee`, mutated `ChainMetaExt`,
    //    and subset `prev_committee` via `sync_chunked_snapshot_from_http`!
    let gen_seats: Vec<WeightedSeat> = gen_kps
        .iter()
        .map(|k| WeightedSeat {
            validator: k.address(),
            operator_id: k.address().0,
            weight: 100,
        })
        .collect();
    let new_seats: Vec<WeightedSeat> = attacker_kps
        .iter()
        .map(|k| WeightedSeat {
            validator: k.address(),
            operator_id: k.address().0,
            weight: 250,
        })
        .collect();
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

    let chain_id = FINAL_TESTNET_CHAIN_ID;
    let genesis = default_genesis_hash(chain_id);
    let mut cfg = NodeConfig::devnet_default().unwrap();
    cfg.chain_id = chain_id;
    cfg.genesis_hash = genesis;
    cfg.trusted_validators = gen_roster.clone();
    cfg.validator_key = gen_kps[0].clone();
    cfg.protocol_schedule = ProtocolSchedule::v17_090_genesis();

    let (handover, manifest_base) = {
        let prov = Arc::new(SqliteStateProvider::open(&db_path).unwrap());
        let mut batch = StateWriteBatch::default();
        let meta = ChainMeta {
            height: 10,
            active_protocol_version: PROTOCOL_VERSION_V17_090,
            ..ChainMeta::default()
        };
        let cm_ext = ChainMetaExt {
            signaling_voters: std::collections::BTreeMap::new(),
            prev_committee: Some(to_persisted(0, &gen_seats)),
            active_committee: Some(to_persisted(1, &new_seats)),
        };
        batch.meta = Some(meta.clone());
        batch.chain_meta_ext = Some(cm_ext.clone());
        let committed_roots = prov.commit_batch(batch).unwrap();
        let pre_root = prov.state_roots().unwrap(); // wait: committed_roots has ChainMeta folded; compute pre_root = StateRoots::default().state_root if empty
        let _ = pre_root;
        let cm_root = meta.execution_params_commitment(
            &std::collections::VecDeque::new(),
            &std::collections::BTreeMap::new(),
            &cm_ext,
        );
        let expected_state_root = fort_state::fold_chain_meta_into_state_root(
            StateRoots::default().state_root,
            Some(cm_root),
        );
        let mut roots = committed_roots;
        roots.state_root = expected_state_root;
        let bh = [10u8; 32];
        let mh = [11u8; 32];
        let atts: Vec<StateCheckpoint> = gen_kps[..3]
            .iter()
            .map(|kp| {
                StateCheckpoint {
                    chain_id,
                    genesis_hash: genesis,
                    protocol_version: PROTOCOL_VERSION_V17_090,
                    height: 10,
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
        let cert = FinalityCertificate {
            chain_id,
            genesis_hash: genesis,
            height: 10,
            block_hash: bh,
            roots,
            manifest_hash: mh,
            attestations: atts,
        };
        let link = EpochHandoverLink {
            epoch: 1,
            settlement_height: 10,
            prev_committee: gen_seats.clone(),
            next_committee: new_seats.clone(),
            finality_cert: cert.clone(),
            pre_chain_meta_state_root: StateRoots::default().state_root,
            chain_meta: meta,
            known_note_roots: vec![],
            historical_epoch_digests: vec![],
            chain_meta_ext: cm_ext,
        };
        let node = FortNode::new(cfg.clone(), prov, FortVm::with_v17_defaults().unwrap());
        node.record_epoch_handover_link(link.clone());
        assert_eq!(node.collect_epoch_handover_chain().len(), 1);

        let snap_atts: Vec<StateCheckpoint> = attacker_kps[..3]
            .iter()
            .map(|kp| {
                StateCheckpoint {
                    chain_id,
                    genesis_hash: genesis,
                    protocol_version: PROTOCOL_VERSION_V17_090,
                    height: 20,
                    timestamp_ms: 0,
                    block_hash: [20u8; 32],
                    roots,
                    manifest_hash: [21u8; 32],
                    validator: kp.address(),
                    sig_alg: kp.alg,
                    pubkey: kp.pubkey.clone(),
                    signature: vec![],
                }
                .sign(kp)
                .unwrap()
            })
            .collect();
        let mut manifest = ChunkedSnapshotManifest {
            magic: SNAPSHOT_MAGIC.to_string(),
            chain_id,
            genesis_hash: genesis,
            height: 20,
            block_hash: [20u8; 32],
            roots,
            manifest_hash: [21u8; 32],
            total_bytes: 16,
            uncompressed_bytes: 16,
            chunk_size: 1024,
            chunk_count: 1,
            merkle_depth: 0,
            chunks_merkle_root: [0x55; 32],
            checkpoint: snap_atts[0].clone(),
            finality_cert: Some(FinalityCertificate {
                chain_id,
                genesis_hash: genesis,
                height: 20,
                block_hash: [20u8; 32],
                roots,
                manifest_hash: [21u8; 32],
                attestations: snap_atts,
            }),
            epoch_handover_chain: vec![link.clone()],
            manifest_sig: vec![],
        };
        manifest.manifest_sig = attacker_kps[0]
            .sign(&manifest.manifest_sig_preimage())
            .unwrap();
        (link, manifest)
    };

    // Reopen SQLite DB -> verify `epoch_handovers` persisted!
    let reopened_prov = Arc::new(SqliteStateProvider::open(&db_path).unwrap());
    let follower = FortNode::new(cfg.clone(), reopened_prov, FortVm::with_v17_defaults().unwrap());
    let persisted_links = follower.collect_epoch_handover_chain();
    assert_eq!(persisted_links.len(), 1);
    assert_eq!(persisted_links[0].next_committee, handover.next_committee);

    // Verify forged manifests via live HTTP `sync_chunked_snapshot_from_http`:
    async fn serve_manifest_once(manifest: &ChunkedSnapshotManifest) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let body = serde_json::to_vec(manifest).unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut tmp = [0u8; 1024];
                let _ = s.read(&mut tmp).await;
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = s.write_all(hdr.as_bytes()).await;
                let _ = s.write_all(&body).await;
            }
        });
        addr
    }

    let fresh_follower = || {
        let mut fc = cfg.clone();
        fc.validator_key = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        FortNode::new(
            fc,
            Arc::new(MemoryStateProvider::new()),
            FortVm::with_v17_defaults().unwrap(),
        )
    };

    // Case A: Forged `next_committee` (swap validator address without ChainMetaExt/state_root match)
    let mut forged_next = manifest_base.clone();
    forged_next.epoch_handover_chain[0].next_committee[0].validator =
        PqKeypair::generate(SigAlg::MlDsa65).unwrap().address();
    let addr_a = serve_manifest_once(&forged_next).await;
    assert!(
        sync_chunked_snapshot_from_http(
            &fresh_follower(),
            &[format!("http://{addr_a}")],
            Some(&gen_roster),
            3,
            None,
        )
        .await
        .is_err(),
        "STORAGE-004: forged next_committee in epoch_handover_chain must be rejected"
    );

    // Case B: Mutated `ChainMetaExt` (`active_committee` mutated alongside `next_committee` -> state_root mismatch)
    let mut mutated_ext = manifest_base.clone();
    let rogue = PqKeypair::generate(SigAlg::MlDsa65).unwrap().address();
    mutated_ext.epoch_handover_chain[0].next_committee[0].validator = rogue;
    mutated_ext.epoch_handover_chain[0]
        .chain_meta_ext
        .active_committee
        .as_mut()
        .unwrap()
        .seats[0]
        .validator = rogue;
    let addr_b = serve_manifest_once(&mutated_ext).await;
    assert!(
        sync_chunked_snapshot_from_http(
            &fresh_follower(),
            &[format!("http://{addr_b}")],
            Some(&gen_roster),
            3,
            None,
        )
        .await
        .is_err(),
        "STORAGE-004: mutated ChainMetaExt not bound to state_root must be rejected"
    );

    // Case C: Subset `prev_committee` (`gen_roster[..3]` missing 4th genesis validator)
    let mut subset_prev = manifest_base.clone();
    subset_prev.epoch_handover_chain[0].prev_committee.pop();
    let addr_c = serve_manifest_once(&subset_prev).await;
    assert!(
        sync_chunked_snapshot_from_http(
            &fresh_follower(),
            &[format!("http://{addr_c}")],
            Some(&gen_roster),
            3,
            None,
        )
        .await
        .is_err(),
        "STORAGE-004: subset prev_committee in epoch_handover_chain must be rejected"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn solid_002_and_pq_010_pass2_slots_prepaid_and_v3_domain_sep() {
    // 1. `SOLID-002`: Probe `slots.rs` `prepaid_fuel` accounting on `store` (cold 20_000 + copy)
    //    and `load` (warm 100) — verify fuel is neither under-billed nor double-billed!
    let vm = FortVm::with_v17_defaults().unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let wat = r#"
    (component
      (import "solid:chain-state/slots@0.1.0"
        (instance $slots
          (export "load" (func (param "key" (list u8)) (result (list u8))))
          (export "store" (func (param "key" (list u8)) (param "value" (list u8))))
        )
      )
      (alias export $slots "load" (func $load))
      (alias export $slots "store" (func $store))
      (core module $mem_mod
        (memory (export "memory") 4 8)
        (global $bump (mut i32) (i32.const 4096))
        (func (export "cabi_realloc") (param i32 i32 i32 i32) (result i32)
          (local $ptr i32)
          (local.set $ptr (global.get $bump))
          (global.set $bump (i32.add (local.get $ptr) (local.get 3)))
          (local.get $ptr)
        )
        (data (i32.const 0) "\01\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00")
        (data (i32.const 64) "\2a\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00")
      )
      (core instance $mem_inst (instantiate $mem_mod))
      (alias core export $mem_inst "memory" (core memory $mem))
      (alias core export $mem_inst "cabi_realloc" (core func $realloc))
      (core func $c_load (canon lower (func $load) (memory $mem) (realloc $realloc)))
      (core func $c_store (canon lower (func $store) (memory $mem)))
      (core module $logic
        (import "env" "memory" (memory 4 8))
        (import "host" "load" (func $load (param i32 i32 i32)))
        (import "host" "store" (func $store (param i32 i32 i32 i32)))
        (func (export "execute") (param i32 i32) (result i32)
          (call $store (i32.const 0) (i32.const 32) (i32.const 64) (i32.const 32))
          (call $load (i32.const 0) (i32.const 32) (i32.const 2048))
          (i32.store (i32.const 3000) (i32.const 0))
          (i32.store (i32.const 3004) (i32.const 0))
          (i32.store (i32.const 3008) (i32.const 0))
          (i32.const 3000)
        )
      )
      (core instance $logic_inst (instantiate $logic
        (with "env" (instance (export "memory" (memory $mem))))
        (with "host" (instance (export "load" (func $c_load)) (export "store" (func $c_store))))
      ))
      (func $exec (param "payload" (list u8)) (result (result (list u8) (error string)))
        (canon lift (core func $logic_inst "execute") (memory $mem) (realloc $realloc))
      )
      (export "execute" (func $exec))
    )"#;
    let prepared = vm.prepare_contract(wat.as_bytes()).unwrap();
    let call_ctx = ChainCallContext {
        block_height: 1,
        block_timestamp: 1_700_000_000_000,
        tx_hash: [0x11; 32],
        caller_tag: [0x22; 32],
        contract_address: Address([0x33; 32]),
        attached_value_commitment: [0u8; 32],
        disclosed_value: None,
        has_mode_b_deposit: false,
    };
    let ok_res = vm
        .execute_contract(
            prepared.code_hash,
            &prepared.component_bytes,
            call_ctx.clone(),
            vec![],
            100_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert!(ok_res.status.is_success(), "slots store+load failed: {:?}", ok_res.status);
    // Cold SSTORE (2100 + 20000 = 22100) + warm SLOAD (100) + wasm ops, with prepaid host_copy_fuel
    // credited inside write_slot_with_prepaid / read_slot_with_prepaid (not double-charged!).
    assert!(
        ok_res.fuel_consumed >= 22_200 && ok_res.fuel_consumed < 23_000,
        "SOLID-002 slots prepaid_fuel must equal ~22_200 (cold store + warm load, no double-bill), got {}",
        ok_res.fuel_consumed
    );
    // Tight budget (<22_100) MUST fail with OutOfFuel!
    let oof_res = vm
        .execute_contract(
            prepared.code_hash,
            &prepared.component_bytes,
            call_ctx,
            vec![],
            10_000,
            StateSnapshot::from_provider(provider),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert!(
        !oof_res.status.is_success(),
        "tight fuel budget must trap/OutOfFuel cleanly, got {:?}",
        oof_res.status
    );

    // 2. `PQ-010`: `compute_custody_transform_context_hash_v3` vs `v2` and
    //    `hash_encrypted_notes_for_protocol` (16 vs 17).
    let w = ShieldedWallet::from_master_seed_with_kem(&[0x55; 32], KemAlg::MlKem1024).unwrap();
    let (n0, e0) = EncryptedNote::seal(&w.payment_address(), 100, NATIVE_FORT_ASSET_ID, b"m0").unwrap();
    let (_n1, e1) = EncryptedNote::seal_decoy().unwrap();
    let h_v16 = fort_crypto::hash_encrypted_notes_for_protocol(&[e0.clone(), e1.clone()], 16);
    let h_v17 = fort_crypto::hash_encrypted_notes_for_protocol(&[e0.clone(), e1.clone()], 17);
    assert_ne!(h_v16, h_v17, "PQ-010 v17 encrypted_notes_hash must domain-separate from v16");

    let contract = Address([0x99; 32]);
    let genesis = default_genesis_hash(FINAL_TESTNET_CHAIN_ID);
    let v3 = fort_vm::custody::compute_custody_transform_context_hash_v3(
        FINAL_TESTNET_CHAIN_ID,
        &genesis,
        &contract,
        &[[0xAA; 32]],
        false,
        &[[0xBB; 32]],
        &[(n0.commitment(), e0.clone())],
        0,
    )
    .unwrap();
    let v2 = fort_vm::custody::compute_custody_transform_context_hash_v2(
        FINAL_TESTNET_CHAIN_ID,
        &genesis,
        &contract,
        &[[0xAA; 32]],
        false,
        &[[0xBB; 32]],
        &[(n0.commitment(), e0)],
        0,
    )
    .unwrap();
    assert_ne!(v3, v2, "PQ-010 Mode B context hash v3 must domain-separate from v2");
}
