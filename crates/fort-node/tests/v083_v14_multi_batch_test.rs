use fort_crypto::{
    compute_value_commitment, random_bytes, Address, BatchTreeShape, EncryptedNote, KemAlg,
    PqKeypair, ShieldedWallet, SigAlg, SpendWitness, StarkShieldedEngine, NATIVE_FORT_ASSET_ID,
};
use fort_node::{
    compute_batch_seals_root, default_genesis_hash, BftVote, BftVoteType, FortNode, NodeConfig,
    ProtocolSchedule, ProverNetworkEngine, ProverWorker, ProverWorkerConfig, QuorumCertificate,
    ShieldedTxBody, TxBody, TxEnvelope, TxKind, TxWitness,
};
use fort_state::{SqliteStateProvider, StateProvider};
use fort_vm::FortVm;
use std::sync::Arc;
use std::time::Instant;

fn make_shielded_transfer(
    chain_id: u64,
    genesis_hash: [u8; 32],
    bulk_seed: [u8; 32],
    amount_per_account: u128,
    total_accounts: u32,
    idx: u32,
    anchor_root: [u8; 32],
    mp: fort_crypto::NoteMerklePath,
) -> TxEnvelope {
    let fee: u128 = 65_000_000_000; // 50B base burned + 15B proposer tip
    let send_amt: u128 = 1_000_000_000_000_000;
    let (spend_note, master_seed, _) =
        FortNode::derive_bulk_genesis_account(chain_id, &bulk_seed, idx, amount_per_account);
    let w = ShieldedWallet::from_master_seed_with_kem(&master_seed, KemAlg::MlKem768).unwrap();
    let (_, dst_seed, _) = FortNode::derive_bulk_genesis_account(
        chain_id,
        &bulk_seed,
        (idx + 1) % total_accounts,
        amount_per_account,
    );
    let dst_w = ShieldedWallet::from_master_seed_with_kem(&dst_seed, KemAlg::MlKem768).unwrap();
    let (out_recip, enc_recip) = EncryptedNote::seal(
        &dst_w.payment_address(),
        send_amt,
        NATIVE_FORT_ASSET_ID,
        b"v14test",
    )
    .unwrap();
    let change = amount_per_account - send_amt - fee;
    let (out_change, enc_change) =
        EncryptedNote::seal(&w.payment_address(), change, NATIVE_FORT_ASSET_ID, b"chg").unwrap();
    let (dummy_sw, nf1) = w.dummy_spend().unwrap();
    let nf = w.nullifier_for(&spend_note);
    let val_blinding = random_bytes::<32>().unwrap();
    let val_cm = compute_value_commitment(0, &val_blinding);
    let tag_salt = random_bytes::<32>().unwrap();
    let caller_tag = w.derive_caller_tag(&Address::ZERO, Some(tag_salt));
    let body = TxBody {
        chain_id,
        gas_limit: 150_000,
        gas_price: 100,
        read_set: vec![],
        write_set: vec![],
        kind: TxKind::Shielded(ShieldedTxBody {
            anchor_root,
            nullifiers: vec![nf, nf1],
            output_commitments: vec![out_recip.commitment(), out_change.commitment()],
            encrypted_notes: vec![enc_recip, enc_change],
            attached_value_commitment: val_cm,
            disclosed_value: None,
            has_mode_b_deposit: false,
            fee,
            caller_tag,
            target_contract: None,
            deploy_salt: None,
            payload: Vec::new(),
            fee_sponsor: None,
        }),
    };
    let proto_ver = fort_node::upgrade::PROTOCOL_VERSION_V14_083;
    let pub_inputs = body
        .shielded_public_inputs_for_protocol(genesis_hash, proto_ver)
        .unwrap();
    let proof = StarkShieldedEngine::prove_for_protocol(
        &w,
        &[SpendWitness::real(spend_note, mp), dummy_sw],
        &[out_recip, out_change],
        0,
        &val_blinding,
        Some(tag_salt),
        &pub_inputs,
        proto_ver,
    )
    .unwrap();
    TxEnvelope {
        body,
        witness: TxWitness::Shielded(proof),
    }
}

#[tokio::test]
async fn v14_multi_batch_bft_end_to_end_rewards_and_adversarial_checks() {
    let chain_id = 431499u64;
    let genesis_hash = default_genesis_hash(chain_id);
    let bulk_seed = [0x42u8; 32];
    let amount_per_account = 10_000_000_000_000_000_000u128;
    let total_accounts = 64u32;

    // 4-validator BFT roster with shielded proposer wallets
    let mut keys = Vec::new();
    for i in 0..4u8 {
        keys.push(PqKeypair::from_seed(SigAlg::MlDsa65, &[i + 1; 32]).unwrap());
    }
    let roster: Vec<Address> = keys.iter().map(|k| k.address()).collect();
    let mut nodes = Vec::new();
    let tmp = std::env::temp_dir().join(format!(
        "fort-v14-e2e-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp).unwrap();

    for (i, kp) in keys.iter().enumerate() {
        let mut cfg = NodeConfig::shared_network_default().unwrap();
        cfg.chain_id = chain_id;
        cfg.genesis_hash = genesis_hash;
        cfg.protocol_schedule = ProtocolSchedule::v14_083_genesis();
        cfg.trusted_validators = roster.clone();
        cfg.validator_key = kp.clone();
        let prop_wallet =
            ShieldedWallet::from_master_seed_with_kem(&[0xA0 + i as u8; 32], KemAlg::MlKem768)
                .unwrap();
        cfg.proposer_shielded_address = Some(prop_wallet.payment_address());
        let db_path = tmp.join(format!("val-{i}.sqlite"));
        let provider: Arc<dyn StateProvider> = Arc::new(SqliteStateProvider::open(&db_path).unwrap());
        let node = FortNode::new(cfg, provider, FortVm::with_v13_defaults().unwrap());
        node.seed_genesis_bulk_shielded_accounts(total_accounts, amount_per_account, bulk_seed)
            .unwrap();
        nodes.push(node);
    }
    // 5th follower node for delta-sync verification
    let mut fcfg = NodeConfig::shared_network_default().unwrap();
    fcfg.chain_id = chain_id;
    fcfg.genesis_hash = genesis_hash;
    fcfg.protocol_schedule = ProtocolSchedule::v14_083_genesis();
    fcfg.trusted_validators = roster.clone();
    let fdb = tmp.join("follower.sqlite");
    let fprov: Arc<dyn StateProvider> = Arc::new(SqliteStateProvider::open(&fdb).unwrap());
    let follower = FortNode::new(fcfg, fprov, FortVm::with_v13_defaults().unwrap());
    follower
        .seed_genesis_bulk_shielded_accounts(total_accounts, amount_per_account, bulk_seed)
        .unwrap();

    let anchor_root = nodes[0].state_roots().unwrap().note_root;

    // Build 2 independent Compact2 SealedBatches with 2 distinct prover payout addresses
    // plus 1 trailing unbatched shielded tx!
    let mut envs_b0 = Vec::new();
    let mut envs_b1 = Vec::new();
    for idx in 0..2u32 {
        let mp = nodes[0].note_merkle_path(idx as u64).unwrap().unwrap();
        envs_b0.push(make_shielded_transfer(
            chain_id,
            genesis_hash,
            bulk_seed,
            amount_per_account,
            total_accounts,
            idx,
            anchor_root,
            mp,
        ));
    }
    for idx in 2..4u32 {
        let mp = nodes[0].note_merkle_path(idx as u64).unwrap().unwrap();
        envs_b1.push(make_shielded_transfer(
            chain_id,
            genesis_hash,
            bulk_seed,
            amount_per_account,
            total_accounts,
            idx,
            anchor_root,
            mp,
        ));
    }
    let mp_unbatched = nodes[0].note_merkle_path(4).unwrap().unwrap();
    let env_unbatched = make_shielded_transfer(
        chain_id,
        genesis_hash,
        bulk_seed,
        amount_per_account,
        total_accounts,
        4,
        anchor_root,
        mp_unbatched,
    );

    let payout_a = [0x11u8; 32];
    let payout_b = [0x22u8; 32];
    let worker_a = ProverWorker::new(ProverWorkerConfig {
        chain_id,
        genesis_hash,
        shape: BatchTreeShape::Compact2,
        prover_payout: payout_a,
    });
    let worker_b = ProverWorker::new(ProverWorkerConfig {
        chain_id,
        genesis_hash,
        shape: BatchTreeShape::Compact2,
        prover_payout: payout_b,
    });
    let proto_ver = fort_node::upgrade::PROTOCOL_VERSION_V14_083;
    let sb_a = worker_a.seal_mempool_txs_for_protocol(&envs_b0, proto_ver).unwrap();
    let sb_b = worker_b.seal_mempool_txs_for_protocol(&envs_b1, proto_ver).unwrap();

    // Regression check: `SealedBatch` MUST round-trip cleanly through binary `postcard` (no `skip_serializing_if` corruption!)
    let sb_wire = postcard::to_allocvec(&sb_a).expect("postcard encode SealedBatch");
    let sb_decoded: fort_node::SealedBatch =
        postcard::from_bytes(&sb_wire).expect("postcard decode SealedBatch");
    assert_eq!(sb_decoded.txs.len(), sb_a.txs.len());
    assert_eq!(sb_decoded.seal.context_hash, sb_a.seal.context_hash);

    // Adversarial check 1: tampered tx inside SealedBatch must be rejected on admission
    let mut bad_tx_sb = sb_a.clone();
    bad_tx_sb.txs[0].gas_limit += 1;
    assert!(
        nodes[0].submit_sealed_batch(bad_tx_sb).is_err(),
        "mutated tx in SealedBatch must fail statements_root check"
    );

    // Adversarial check 2: forged verifier_id must be rejected
    let mut bad_vid_sb = sb_a.clone();
    bad_vid_sb.seal.verifier_id[0] ^= 0xFF;
    assert!(
        nodes[0].submit_sealed_batch(bad_vid_sb).is_err(),
        "unregistered verifier_id must be rejected"
    );

    // Adversarial check 3: zero prover_payout must be rejected
    let mut zero_pay_sb = sb_a.clone();
    zero_pay_sb.seal.prover_payout = [0u8; 32];
    assert!(
        nodes[0].submit_sealed_batch(zero_pay_sb).is_err(),
        "zero prover_payout must be rejected"
    );

    // Submit both valid SealedBatches + 1 normal unbatched shielded tx to deterministic proposer for (h=1, r=0)!
    let active_comm = nodes[0].active_committee();
    let prop_addr = fort_node::bft::deterministic_proposer(&active_comm, 1, 0).unwrap();
    let leader_idx = nodes.iter().position(|n| n.validator_address() == prop_addr).unwrap();
    let other_idx = (leader_idx + 1) % nodes.len();
    let (_, w_a, new_a) = nodes[leader_idx].submit_sealed_batch(sb_a.clone()).unwrap();
    let (_, w_b, new_b) = nodes[leader_idx].submit_sealed_batch(sb_b.clone()).unwrap();
    assert_eq!(w_a, 2);
    assert_eq!(w_b, 2);
    assert!(new_a && new_b);
    nodes[leader_idx].submit_tx(env_unbatched).unwrap();

    // Leader proposes height 1 carrying 2× Compact2 seals (4 stripped txs) + 1 unbatched tx = 5 txs
    let prop_ts = 1_798_420_000_000u64;
    let staged_leader = nodes[leader_idx]
        .build_block_proposal(0, prop_ts, None, Vec::new())
        .await
        .unwrap();
    assert_eq!(staged_leader.block.txs.len(), 5);
    assert!(staged_leader.block.batch_seal.is_none());
    assert_eq!(staged_leader.block.batch_seals.len(), 2);
    // First 4 txs carry stripped witnesses (0 bytes!); 5th carries full ~54 KiB leaf proof!
    for i in 0..4 {
        match &staged_leader.block.witnesses[i] {
            TxWitness::Shielded(p) => assert!(p.stark_proof.is_empty()),
            _ => panic!("expected stripped shielded witness"),
        }
    }
    match &staged_leader.block.witnesses[4] {
        TxWitness::Shielded(p) => assert!(p.stark_proof.len() > 10_000),
        _ => panic!("expected full shielded witness for uncovered tx"),
    }
    let seal_refs: Vec<_> = staged_leader.block.batch_seals.iter().collect();
    assert_eq!(
        staged_leader.block.header.batch_seal_root,
        Some(compute_batch_seals_root(&seal_refs))
    );

    // Adversarial check 4: stripping the batch_seals while keeping stripped witnesses MUST fail validation!
    let mut forged_no_seals = staged_leader.block.clone();
    forged_no_seals.batch_seals.clear();
    forged_no_seals.header.batch_seal_root = None;
    assert!(
        nodes[other_idx]
            .validate_block_proposal(&forged_no_seals, prop_ts)
            .await
            .is_err(),
        "stripped witnesses without verified batch_seals MUST be rejected"
    );

    // Adversarial check 5: setting BOTH batch_seal and batch_seals simultaneously MUST be rejected!
    let mut forged_both = staged_leader.block.clone();
    forged_both.batch_seal = Some(sb_a.seal.clone());
    assert!(
        nodes[other_idx].validate_block_proposal(&forged_both, prop_ts).await.is_err(),
        "non-canonical block setting both batch_seal and batch_seals MUST be rejected"
    );

    // All 4 validators validate the proposal and sign Commit QC
    let mut staged_all = Vec::new();
    let mut commit_votes = Vec::new();
    let block_hash = staged_leader.block.header.block_hash();
    for (i, n) in nodes.iter().enumerate() {
        let st = if i == leader_idx {
            staged_leader.clone()
        } else {
            n.validate_block_proposal(&staged_leader.block, prop_ts).await.unwrap()
        };
        assert_eq!(st.roots, staged_leader.roots);
        assert_eq!(st.manifest_hash, staged_leader.manifest_hash);
        let vote = BftVote::sign(
            chain_id,
            genesis_hash,
            st.active_protocol_version,
            1,
            0,
            BftVoteType::Commit,
            block_hash,
            st.block.header.timestamp_ms,
            st.roots,
            st.manifest_hash,
            None,
            &keys[i],
        )
        .unwrap();
        commit_votes.push(vote);
        staged_all.push(st);
    }
    let qc = QuorumCertificate::from_votes(&commit_votes).unwrap();

    for (n, st) in nodes.iter().zip(staged_all.into_iter()) {
        n.commit_finalized_block(st, qc.clone()).await.unwrap();
    }

    // Verify FORTAR01 binary round-trip + follower delta sync parity!
    let committed_block = nodes[0].get_block(1).unwrap();
    let packed = fort_node::packed::encode_archive(committed_block.clone()).unwrap();
    let unpacked = fort_node::packed::decode_archive(&packed).unwrap();
    assert_eq!(unpacked, committed_block);
    follower.apply_verified_block(unpacked).await.unwrap();
    assert_eq!(follower.state_roots().unwrap(), nodes[0].state_roots().unwrap());

    // Verify Prover work weights (MONETARY-004: zero unbacked conjured escrow!) & Validator shielded proposer tip rewards!
    let pne = ProverNetworkEngine::new(nodes[0].provider().clone());
    let pst = pne.load_state().unwrap();
    assert_eq!(pst.total_seals_verified, 2);
    assert_eq!(pst.total_proof_weight_verified, 4);
    assert_eq!(pne.get_escrow_credit(&payout_a).unwrap(), 0);
    assert_eq!(pne.get_escrow_credit(&payout_b).unwrap(), 0);
    assert_eq!(pst.epoch_total_weight, 4);
    assert!(committed_block.proposer_tip_note.is_some());
    assert_eq!(committed_block.header.priority_tips, 5 * 15_000_000_000);
    assert_eq!(committed_block.header.base_fee_burned, 5 * 50_000_000_000);

    // Adversarial check 6: replaying an already-committed SealedBatch MUST be rejected!
    assert!(
        nodes[1].submit_sealed_batch(sb_a).is_err(),
        "replayed SealedBatch must be rejected after finalisation"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

/// Shared runner for local 250,000-account SQLite V14 multi-batch benchmarks (`BENCH-001` / `BENCH-007`).
async fn run_v14_local_250k_accounts_bench(
    shape: BatchTreeShape,
    num_batches: usize,
    expected_txs: usize,
    label: &str,
) {
    use rayon::prelude::*;
    let chain_id = 431498u64;
    let genesis_hash = default_genesis_hash(chain_id);
    let bulk_seed = [0x99u8; 32];
    let amount_per_account = 10_000_000_000_000_000_000u128;
    let total_accounts = 250_000u32;
    let batch_size = expected_txs / num_batches;
    assert_eq!(batch_size * num_batches, expected_txs);

    let tmp = std::env::temp_dir().join(format!(
        "fort-v14-bench-{label}-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp).unwrap();
    let kp0 = PqKeypair::from_seed(SigAlg::MlDsa65, &[1u8; 32]).unwrap();
    let kp1 = PqKeypair::from_seed(SigAlg::MlDsa65, &[2u8; 32]).unwrap();
    let roster = vec![kp0.address(), kp1.address()];

    let mk_node = |kp: &PqKeypair, name: &str| {
        let mut cfg = NodeConfig::shared_network_default().unwrap();
        cfg.chain_id = chain_id;
        cfg.genesis_hash = genesis_hash;
        cfg.protocol_schedule = ProtocolSchedule::v14_083_genesis();
        cfg.trusted_validators = roster.clone();
        cfg.validator_key = kp.clone();
        let db = tmp.join(format!("{name}.sqlite"));
        let prov: Arc<dyn StateProvider> = Arc::new(SqliteStateProvider::open(&db).unwrap());
        let n = FortNode::new(cfg, prov, FortVm::with_v13_defaults().unwrap());
        n.seed_genesis_bulk_shielded_accounts(total_accounts, amount_per_account, bulk_seed)
            .unwrap();
        n
    };
    let t_seed = Instant::now();
    let n0 = mk_node(&kp0, "val0");
    let n1 = mk_node(&kp1, "val1");
    println!("Seeded 2× 250,000-account SQLite nodes in {:.2}s", t_seed.elapsed().as_secs_f64());

    let anchor_root = n0.state_roots().unwrap().note_root;
    let t_warm = Instant::now();
    let _ = fort_crypto::canonical_koala_descriptor(chain_id as u32, shape).unwrap();
    println!("Warmed {shape:?} canonical descriptor in {:.2}s", t_warm.elapsed().as_secs_f64());

    let paths: Vec<_> = (0..expected_txs as u32)
        .map(|idx| n0.note_merkle_path(idx as u64).unwrap().unwrap())
        .collect();
    let t_prove = Instant::now();
    let all_envs: Vec<TxEnvelope> = (0..expected_txs as u32)
        .into_par_iter()
        .map(|idx| {
            make_shielded_transfer(
                chain_id,
                genesis_hash,
                bulk_seed,
                amount_per_account,
                total_accounts,
                idx,
                anchor_root,
                paths[idx as usize].clone(),
            )
        })
        .collect();
    println!(
        "Proved {expected_txs} real KoalaBear leaf STARKs in {:.2}s ({:.1} leaf TPS)",
        t_prove.elapsed().as_secs_f64(),
        expected_txs as f64 / t_prove.elapsed().as_secs_f64()
    );

    let worker = ProverWorker::new(ProverWorkerConfig {
        chain_id,
        genesis_hash,
        shape,
        prover_payout: [0x55u8; 32],
    });
    let t_fold = Instant::now();
    let mut batches = Vec::new();
    for chunk in all_envs.chunks_exact(batch_size) {
        batches.push(worker.seal_mempool_txs(chunk).unwrap());
    }
    println!(
        "Folded {num_batches}× {shape:?} ({expected_txs} txs) KoalaBatchSeals in {:.2}s ({:.1} fold TPS)",
        t_fold.elapsed().as_secs_f64(),
        expected_txs as f64 / t_fold.elapsed().as_secs_f64()
    );

    let active_comm = n0.active_committee();
    let prop_addr = fort_node::bft::deterministic_proposer(&active_comm, 1, 0).unwrap();
    let (leader, follower) = if n0.validator_address() == prop_addr {
        (&n0, &n1)
    } else {
        (&n1, &n0)
    };
    let t_sub = Instant::now();
    for sb in &batches {
        leader.submit_sealed_batch(sb.clone()).unwrap();
    }
    println!(
        "Cold-verified & admitted {num_batches}× {shape:?} SealedBatches in {:.1} ms",
        t_sub.elapsed().as_secs_f64() * 1000.0
    );

    let prop_ts = 1_798_420_000_000u64;
    let t_prop = Instant::now();
    let staged1 = leader.build_block_proposal(0, prop_ts, None, Vec::new()).await.unwrap();
    let prop_ms = t_prop.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(staged1.block.txs.len(), expected_txs);
    assert_eq!(staged1.block.batch_seals.len(), num_batches);

    let t_pack = Instant::now();
    let packed = fort_node::packed::encode_archive(staged1.block.clone()).unwrap();
    let unpacked = fort_node::packed::decode_archive(&packed).unwrap();
    let pack_ms = t_pack.elapsed().as_secs_f64() * 1000.0;

    let t_val = Instant::now();
    let staged0 = follower.validate_block_proposal(&unpacked, prop_ts).await.unwrap();
    let val_ms = t_val.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(staged0.roots, staged1.roots);
    assert_eq!(staged0.manifest_hash, staged1.manifest_hash);

    let bh = staged1.block.header.block_hash();
    let v0 = BftVote::sign(chain_id, genesis_hash, 14, 1, 0, BftVoteType::Commit, bh, staged1.block.header.timestamp_ms, staged1.roots, staged1.manifest_hash, None, &kp0).unwrap();
    let v1 = BftVote::sign(chain_id, genesis_hash, 14, 1, 0, BftVoteType::Commit, bh, staged1.block.header.timestamp_ms, staged1.roots, staged1.manifest_hash, None, &kp1).unwrap();
    let qc = QuorumCertificate::from_votes(&[v0, v1]).unwrap();

    let t_commit = Instant::now();
    leader.commit_finalized_block(staged1, qc.clone()).await.unwrap();
    let commit_ms = t_commit.elapsed().as_secs_f64() * 1000.0;

    let total_block_ms = prop_ms + val_ms + commit_ms;
    println!(
        "=== {expected_txs}-TX ({num_batches}× SEAL) BLOCK ON 250,000-ACCOUNT SQLITE ===\n  propose={:.1}ms  pack+unpack={:.1}ms ({:.1} KiB FORTAR01)  validate={:.1}ms  sqlite_commit={:.1}ms\n  local_exec+commit={:.1}ms => {:.0} TPS ({expected_txs}-tx block)",
        prop_ms,
        pack_ms,
        packed.len() as f64 / 1024.0,
        val_ms,
        commit_ms,
        total_block_ms,
        expected_txs as f64 / (total_block_ms / 1000.0)
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

/// Fast local performance gate (run with `--release -- --ignored --nocapture`):
/// Benchmarks executing, validating, packing (`FORTAR01`), and committing a **64-tx** (4× `Standard16`)
/// block on a **250,000-account** `SqliteState`.
#[tokio::test]
#[ignore]
async fn v14_local_64_tx_250k_accounts_bench() {
    run_v14_local_250k_accounts_bench(BatchTreeShape::Standard16, 4, 64, "64tx").await;
}

/// Full local performance gate (`BENCH-001` / `BENCH-007`, run with `--release -- --ignored --nocapture`):
/// Benchmarks executing, validating, packing (`FORTAR01`), and committing an actual **2,048-tx**
/// (2× `Batch1024`) block on a **250,000-account** `SqliteState` and asserts `txs.len() == 2048`!
#[tokio::test]
#[ignore]
async fn v14_local_2048_tx_250k_accounts_bench() {
    run_v14_local_250k_accounts_bench(BatchTreeShape::Batch1024, 2, 2_048, "2048tx").await;
}

#[tokio::test]
async fn archive_historical_state_queries_across_blocks_and_reopen() {
    let tmp = std::env::temp_dir().join(format!(
        "fort-hist-state-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp).unwrap();
    let db_path = tmp.join("archive.sqlite");
    let contract = Address([0x42u8; 32]);
    let key_counter = b"counter".to_vec();
    let key_ephemeral = b"ephemeral".to_vec();

    let (h1_root, h2_root, h3_root, h4_root) = {
        let db = SqliteStateProvider::open(&db_path).unwrap();
        assert_eq!(db.earliest_historical_state_height().unwrap(), Some(0));

        // Block 1: deploy account + counter = 10 + ephemeral = "alive"
        let mut b1 = fort_state::StateWriteBatch::default();
        b1.accounts.insert(
            contract,
            fort_state::Account {
                nonce: 1,
                balance: 100,
                storage_root: [0u8; 32],
                code_hash: Some([0xAAu8; 32]),
            },
        );
        b1.storage.insert((contract, key_counter.clone()), Some(10u64.to_le_bytes().to_vec()));
        b1.storage.insert((contract, key_ephemeral.clone()), Some(b"alive".to_vec()));
        let mut m1 = db.get_chain_meta().unwrap();
        m1.height = 1;
        b1.meta = Some(m1);
        let r1 = db.commit_batch(b1).unwrap();

        // Block 2: counter = 25, balance = 250
        let mut b2 = fort_state::StateWriteBatch::default();
        b2.accounts.insert(
            contract,
            fort_state::Account {
                nonce: 2,
                balance: 250,
                storage_root: [0u8; 32],
                code_hash: Some([0xAAu8; 32]),
            },
        );
        b2.storage.insert((contract, key_counter.clone()), Some(25u64.to_le_bytes().to_vec()));
        let mut m2 = db.get_chain_meta().unwrap();
        m2.height = 2;
        b2.meta = Some(m2);
        let r2 = db.commit_batch(b2).unwrap();

        // Block 3: empty block (counter stays 25, ephemeral stays "alive")
        let mut b3 = fort_state::StateWriteBatch::default();
        let mut m3 = db.get_chain_meta().unwrap();
        m3.height = 3;
        b3.meta = Some(m3);
        let r3 = db.commit_batch(b3).unwrap();

        // Block 4: counter = 99, delete ephemeral slot!
        let mut b4 = fort_state::StateWriteBatch::default();
        b4.storage.insert((contract, key_counter.clone()), Some(99u64.to_le_bytes().to_vec()));
        b4.storage.insert((contract, key_ephemeral.clone()), None);
        let mut m4 = db.get_chain_meta().unwrap();
        m4.height = 4;
        b4.meta = Some(m4);
        let r4 = db.commit_batch(b4).unwrap();
        (r1, r2, r3, r4)
    };
    assert_ne!(h1_root.state_root, h2_root.state_root);
    assert_eq!(h2_root.state_root, h3_root.state_root);
    assert_ne!(h3_root.state_root, h4_root.state_root);

    // Reopen from disk and verify arbitrary-height historical queries at EVERY height 0..=4!
    let db = Arc::new(SqliteStateProvider::open(&db_path).unwrap());
    assert_eq!(db.earliest_historical_state_height().unwrap(), Some(0));

    // Height 0: before deploy
    assert!(db.get_account_at(&contract, 0).unwrap().is_none());
    assert!(db.get_storage_at(&contract, &key_counter, 0).unwrap().is_none());

    // Height 1: counter = 10, ephemeral = "alive", balance = 100
    assert_eq!(db.get_account_at(&contract, 1).unwrap().unwrap().balance, 100);
    assert_eq!(db.get_storage_at(&contract, &key_counter, 1).unwrap(), Some(10u64.to_le_bytes().to_vec()));
    assert_eq!(db.get_storage_at(&contract, &key_ephemeral, 1).unwrap(), Some(b"alive".to_vec()));

    // Height 2 & 3: counter = 25, ephemeral = "alive", balance = 250
    for h in [2u64, 3u64] {
        assert_eq!(db.get_account_at(&contract, h).unwrap().unwrap().balance, 250);
        assert_eq!(db.get_storage_at(&contract, &key_counter, h).unwrap(), Some(25u64.to_le_bytes().to_vec()));
        assert_eq!(db.get_storage_at(&contract, &key_ephemeral, h).unwrap(), Some(b"alive".to_vec()));
    }

    // Height 4: counter = 99, ephemeral DELETED (None!)
    assert_eq!(db.get_storage_at(&contract, &key_counter, 4).unwrap(), Some(99u64.to_le_bytes().to_vec()));
    assert_eq!(db.get_storage_at(&contract, &key_ephemeral, 4).unwrap(), None);

    // HistoricalStateView projection at height 1 reads height-1 state cleanly and rejects writes!
    let view1 = fort_state::HistoricalStateView::new(db.clone(), 1);
    assert_eq!(view1.get_storage(&contract, &key_counter).unwrap(), Some(10u64.to_le_bytes().to_vec()));
    assert_eq!(view1.get_storage(&contract, &key_ephemeral).unwrap(), Some(b"alive".to_vec()));
    assert!(view1.commit_batch(fort_state::StateWriteBatch::default()).is_err());

    // Future height 5 MUST error cleanly
    assert!(db.get_storage_at(&contract, &key_counter, 5).is_err());

    let _ = std::fs::remove_dir_all(&tmp);
}
