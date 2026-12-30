use forc::{compile_for, StorageTarget};
use fort_crypto::{
    compute_value_commitment, fip4_selector, random_bytes, Address, EncryptedNote, PqKeypair,
    ShieldedWallet, SigAlg, SpendWitness, StarkShieldedEngine, NATIVE_FORT_ASSET_ID,
};
use fort_node::{
    bft::{BftVote, BftVoteType, QuorumCertificate},
    fee::LocalFeeMarket,
    rpc::{start_rpc_server, RpcQueueConfig},
    scheduler::{execute_block_staged_with_seals, ProposerTipPolicy},
    types::{PublicTxBody, ShieldedTxBody, StateKey, TxBody, TxEnvelope, TxKind, TxWitness},
    upgrade::{ProtocolSchedule, PROTOCOL_VERSION_V15_088},
    FortNode, NodeConfig, StagedBlockProposal,
};
use fort_state::{
    vesting::FORT, Account, MemoryStateProvider, StateProvider, StateWriteBatch,
    DEFERRED_FEE_PER_FUEL, MAX_DEFERRED_PER_BLOCK, MAX_DEFERRED_PER_SLOT,
};
use fort_vm::FortVm;
use http_body_util::BodyExt;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use std::sync::Arc;

const SLOT_BENCH_CONTRACT: &str = r#"
pragma forlica ^0.8.0;

contract SlotKeeper {
    bool public paused;
    uint64 public runs;
    uint256 public lastAmount;

    function setPaused(bool p) external {
        this.paused = p;
    }

    function scheduleExact(uint64 targetTs, uint64 gasLim, uint256 val) external {
        uint256 cap = val;
        defer(targetTs, gasLim) if (!this.paused) {
            this.runs += 1;
            this.lastAmount = cap;
        }
        cap = 0;
    }

    function scheduleBatch(uint64 targetTs, uint64 count, uint64 gasLim) external {
        uint64 i = 0;
        while (i < count) {
            uint64 idx = i;
            defer(targetTs, gasLim) {
                this.runs += 1;
                this.lastAmount = uint256(idx);
            }
            i += 1;
        }
    }
}
"#;

fn sign_staged_qc(
    node: &FortNode,
    kp: &PqKeypair,
    staged: &StagedBlockProposal,
) -> QuorumCertificate {
    let vote = BftVote::sign(
        node.chain_id(),
        node.genesis_hash(),
        staged.block.header.protocol_version,
        staged.block.header.height,
        0,
        BftVoteType::Commit,
        staged.block.header.block_hash(),
        staged.block.header.timestamp_ms,
        staged.roots,
        staged.manifest_hash,
        None,
        kp,
    )
    .unwrap();
    QuorumCertificate::from_votes(&[vote]).unwrap()
}

async fn commit_single_val_block(
    node: &FortNode,
    kp: &PqKeypair,
    ts_ms: u64,
) -> (fort_node::Block, QuorumCertificate) {
    let next_h = node.latest_height() + 1;
    let parent_qc = node.expected_parent_qc_hash(next_h);
    let staged = node
        .build_block_proposal(0, ts_ms, parent_qc, vec![])
        .await
        .expect("build_block_proposal");
    let qc = sign_staged_qc(node, kp, &staged);
    let blk = staged.block.clone();
    node.commit_finalized_block(staged, qc.clone())
        .await
        .expect("commit_finalized_block");
    (blk, qc)
}

fn make_shielded_call(
    node: &FortNode,
    wallet: &ShieldedWallet,
    target: Address,
    payload: Vec<u8>,
    gas_limit: u64,
    fee: u128,
) -> TxEnvelope {
    let notes = node.list_notes(0, 1000).unwrap();
    let mut chosen = None;
    for rec in notes.iter().rev() {
        if let Some(n) = wallet.try_open_note(&rec.commitment, &rec.encrypted_note) {
            let nf = wallet.nullifier_for(&n);
            if n.asset_id == NATIVE_FORT_ASSET_ID
                && n.value >= fee
                && !node.provider().has_nullifier(&nf).unwrap()
            {
                chosen = Some((rec.leaf_index, n, nf));
                break;
            }
        }
    }
    let (leaf_idx, spend_note, nf0) = chosen.expect("unspent wallet note");
    let path0 = node
        .provider()
        .note_merkle_path(leaf_idx)
        .unwrap()
        .expect("merkle path");
    let anchor_root = path0.compute_root(&spend_note.commitment());
    let change_val = spend_note.value - fee;
    let (change_note, enc_change) = EncryptedNote::seal(
        &wallet.payment_address(),
        change_val,
        NATIVE_FORT_ASSET_ID,
        b"change",
    )
    .unwrap();
    let (dummy_note, enc_dummy) = match wallet.payment_address().kem_alg {
        fort_crypto::KemAlg::MlKem768 => {
            let decoy_w = ShieldedWallet::from_master_seed_with_kem(
                &[0xDC; 32],
                fort_crypto::KemAlg::MlKem768,
            )
            .unwrap();
            EncryptedNote::seal(
                &decoy_w.payment_address(),
                0,
                NATIVE_FORT_ASSET_ID,
                b"decoy",
            )
            .unwrap()
        }
        fort_crypto::KemAlg::MlKem1024 => EncryptedNote::seal_decoy().unwrap(),
    };
    let (dummy_w, dummy_nf) = wallet.dummy_spend().unwrap();
    let val_blinding = random_bytes::<32>().unwrap();
    let val_cm = compute_value_commitment(0, &val_blinding);
    let caller_tag = wallet.derive_caller_tag(&target, None);
    let body = TxBody {
        chain_id: node.chain_id(),
        gas_limit,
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
            target_contract: Some(target),
            deploy_salt: None,
            payload,
            fee_sponsor: None,
        }),
    };
    let proto_ver = node
        .active_protocol_params(node.latest_height() + 1)
        .protocol_version;
    let pub_inputs = body
        .shielded_public_inputs_for_protocol(node.genesis_hash(), proto_ver)
        .unwrap();
    let proof = StarkShieldedEngine::prove_for_protocol(
        wallet,
        &[SpendWitness::real(spend_note, path0), dummy_w],
        &[change_note, dummy_note],
        0,
        &val_blinding,
        None,
        &pub_inputs,
        proto_ver,
    )
    .unwrap();
    TxEnvelope {
        body,
        witness: TxWitness::Shielded(proof),
    }
}

fn make_shielded_deploy(
    node: &FortNode,
    wallet: &ShieldedWallet,
    salt: [u8; 32],
    wasm: Vec<u8>,
    gas_limit: u64,
    fee: u128,
) -> TxEnvelope {
    let notes = node.list_notes(0, 1000).unwrap();
    let mut chosen = None;
    for rec in notes.iter().rev() {
        if let Some(n) = wallet.try_open_note(&rec.commitment, &rec.encrypted_note) {
            let nf = wallet.nullifier_for(&n);
            if n.asset_id == NATIVE_FORT_ASSET_ID
                && n.value >= fee
                && !node.provider().has_nullifier(&nf).unwrap()
            {
                chosen = Some((rec.leaf_index, n, nf));
                break;
            }
        }
    }
    let (leaf_idx, spend_note, nf0) = chosen.expect("unspent wallet note");
    let path0 = node
        .provider()
        .note_merkle_path(leaf_idx)
        .unwrap()
        .expect("merkle path");
    let anchor_root = path0.compute_root(&spend_note.commitment());
    let change_val = spend_note.value - fee;
    let (change_note, enc_change) = EncryptedNote::seal(
        &wallet.payment_address(),
        change_val,
        NATIVE_FORT_ASSET_ID,
        b"change",
    )
    .unwrap();
    let (dummy_note, enc_dummy) = match wallet.payment_address().kem_alg {
        fort_crypto::KemAlg::MlKem768 => {
            let decoy_w = ShieldedWallet::from_master_seed_with_kem(
                &[0xDC; 32],
                fort_crypto::KemAlg::MlKem768,
            )
            .unwrap();
            EncryptedNote::seal(
                &decoy_w.payment_address(),
                0,
                NATIVE_FORT_ASSET_ID,
                b"decoy",
            )
            .unwrap()
        }
        fort_crypto::KemAlg::MlKem1024 => EncryptedNote::seal_decoy().unwrap(),
    };
    let (dummy_w, dummy_nf) = wallet.dummy_spend().unwrap();
    let val_blinding = random_bytes::<32>().unwrap();
    let val_cm = compute_value_commitment(0, &val_blinding);
    let body = TxBody {
        chain_id: node.chain_id(),
        gas_limit,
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
            caller_tag: wallet.derive_caller_tag(&Address::ZERO, None),
            target_contract: None,
            deploy_salt: Some(salt),
            payload: wasm,
            fee_sponsor: None,
        }),
    };
    let proto_ver = node
        .active_protocol_params(node.latest_height() + 1)
        .protocol_version;
    let pub_inputs = body
        .shielded_public_inputs_for_protocol(node.genesis_hash(), proto_ver)
        .unwrap();
    let proof = StarkShieldedEngine::prove_for_protocol(
        wallet,
        &[SpendWitness::real(spend_note, path0), dummy_w],
        &[change_note, dummy_note],
        0,
        &val_blinding,
        None,
        &pub_inputs,
        proto_ver,
    )
    .unwrap();
    TxEnvelope {
        body,
        witness: TxWitness::Shielded(proof),
    }
}

fn sign_public_tx(kp: &PqKeypair, _chain_id: u64, _genesis_hash: [u8; 32], body: TxBody) -> TxEnvelope {
    TxEnvelope::sign_public(body, kp).unwrap()
}

async fn http_get_json(url: &str) -> serde_json::Value {
    let client = Client::builder(TokioExecutor::new()).build_http::<String>();
    let resp = client.get(url.parse().unwrap()).await.unwrap();
    assert!(resp.status().is_success(), "GET {url} failed: {}", resp.status());
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&body).unwrap()
}

#[tokio::test]
async fn fip117_reserved_slots_capacity_outage_catchup_and_parallel_wave_determinism() {
    let compiled =
        compile_for(SLOT_BENCH_CONTRACT, Some("SlotKeeper"), StorageTarget::Slots).unwrap();
    let vm = FortVm::with_v15_defaults().unwrap().with_chain_id(431404);
    let prepared = vm.prepare_contract(&compiled.component_wasm).unwrap();

    // -------------------------------------------------------------------------
    // Part A: Parallel Wave Determinism (4 concurrent contracts ALL calling `defer` in ONE wave!)
    // -------------------------------------------------------------------------
    let chain_id = 431404u64;
    let genesis_hash = fort_node::types::default_genesis_hash(chain_id);
    let sender_kps: Vec<PqKeypair> = (0..4)
        .map(|_| PqKeypair::generate(SigAlg::MlDsa65).unwrap())
        .collect();
    let contracts: Vec<Address> = (0..4u8).map(|i| Address([0xA0 + i; 32])).collect();

    let init_provider = |prov: &MemoryStateProvider| {
        let mut init = StateWriteBatch::default();
        init.code
            .insert(prepared.code_hash, prepared.component_bytes.clone());
        for (i, c) in contracts.iter().enumerate() {
            init.accounts.insert(
                *c,
                Account {
                    nonce: 0,
                    balance: 0,
                    code_hash: Some(prepared.code_hash),
                    storage_root: [0; 32],
                },
            );
            init.accounts.insert(
                sender_kps[i].address(),
                Account {
                    nonce: 0,
                    balance: 100 * FORT,
                    code_hash: None,
                    storage_root: [0; 32],
                },
            );
        }
        prov.commit_batch(init).unwrap();
    };

    let prov_par = Arc::new(MemoryStateProvider::new());
    let prov_seq = Arc::new(MemoryStateProvider::new());
    init_provider(&prov_par);
    init_provider(&prov_seq);

    let mut txs = Vec::new();
    for i in 0..4usize {
        let mut payload = fip4_selector("scheduleExact(u64,u64,uint256)").to_vec();
        payload.extend_from_slice(&15_000u64.to_le_bytes());
        payload.extend_from_slice(&100_000u64.to_le_bytes());
        let mut u256 = [0u8; 32];
        u256[..8].copy_from_slice(&((i as u64 + 1) * 111).to_le_bytes());
        payload.extend_from_slice(&u256);

        let tx = sign_public_tx(
            &sender_kps[i],
            chain_id,
            genesis_hash,
            TxBody {
                chain_id,
                gas_limit: 500_000,
                gas_price: DEFERRED_FEE_PER_FUEL,
                read_set: vec![],
                write_set: vec![StateKey {
                    contract: contracts[i],
                    key: vec![0u8; 32],
                }],
                kind: TxKind::Public(PublicTxBody {
                    sender: Some(sender_kps[i].address()),
                    nonce: 0,
                    to: Some(contracts[i]),
                    value: 0,
                    data: payload,
                }),
            },
        );
        txs.push(tx);
    }

    let fm = LocalFeeMarket::from_persisted(DEFERRED_FEE_PER_FUEL, Default::default());
    let proposer = Address([0xFF; 32]);
    // Execute ALL 4 in ONE parallel wave on `prov_par`!
    let (out_par, batch_par) = execute_block_staged_with_seals(
        chain_id,
        genesis_hash,
        1,
        10_000,
        proposer,
        &txs,
        prov_par.clone(),
        &vm,
        &fm,
        10_000_000,
        true,
        false,
        false,
        1_000,
        false,
        true,
        ProposerTipPolicy::LegacyPublicAccount,
        0,
    )
    .await
    .unwrap();
    assert_eq!(out_par.parallel_waves, 1, "all 4 disjoint-contract txs must land in 1 parallel wave");
    assert_eq!(out_par.max_wave_width, 4);
    assert!(out_par.receipts.iter().all(|r| r.success), "receipts: {:?}", out_par.receipts);
    assert_eq!(out_par.total_deferred_escrowed, 4 * 100_000 * DEFERRED_FEE_PER_FUEL);
    prov_par.commit_batch(batch_par).unwrap();

    // Execute the exact same 4 txs sequentially one-by-one on `prov_seq`!
    for (i, tx) in txs.iter().enumerate() {
        let (out_s, batch_s) = execute_block_staged_with_seals(
            chain_id,
            genesis_hash,
            1, // same scheduled_height for exact defer_id & entry parity!
            10_000,
            proposer,
            std::slice::from_ref(tx),
            prov_seq.clone(),
            &vm,
            &fm,
            10_000_000,
            true,
            false,
            false,
            1_000,
            false,
            true,
            ProposerTipPolicy::LegacyPublicAccount,
            0,
        )
        .await
        .unwrap();
        assert!(out_s.receipts[0].success, "seq tx {i} failed: {:?}", out_s.receipts[0]);
        prov_seq.commit_batch(batch_s).unwrap();
    }

    assert_eq!(
        prov_par.state_roots().unwrap().state_root,
        prov_seq.state_roots().unwrap().state_root,
        "FIP-117 parallel wave deferred queue state_root MUST match sequential execution bit-for-bit!"
    );
    assert_eq!(prov_par.deferred_next_seq().unwrap(), 4);
    let pending_par = prov_par.list_pending_deferred(None, 10).unwrap();
    assert_eq!(pending_par.len(), 4);
    for (i, e) in pending_par.iter().enumerate() {
        assert_eq!(e.seq, i as u64);
        assert_eq!(e.effective_contract, contracts[i]);
    }

    // -------------------------------------------------------------------------
    // Part B: Reserved Slot Capacity Cap (`MAX_DEFERRED_PER_SLOT = 32`) & Multi-Slot Outage Catch-Up
    //         (`MAX_DEFERRED_PER_BLOCK = 64` per 0-tx block!)
    // -------------------------------------------------------------------------
    let prov_cap = Arc::new(MemoryStateProvider::new());
    init_provider(&prov_cap);

    // Schedule 32 entries into slot 20 (ts=20_000), 32 into slot 21 (ts=21_000), 20 into slot 22 (ts=22_000)
    // in 3 transactions (total = 84 entries), plus verify a 33rd entry into slot 20 REVERTS!
    let mut nonce = 0u64;
    for (target_ts, count, expect_ok) in [
        (20_000u64, MAX_DEFERRED_PER_SLOT as u64, true),
        (20_000u64, 1u64, false), // 33rd entry into full slot 20 MUST revert!
        (21_000u64, MAX_DEFERRED_PER_SLOT as u64, true),
        (22_000u64, 20u64, true),
    ] {
        let mut payload = fip4_selector("scheduleBatch(u64,u64,u64)").to_vec();
        payload.extend_from_slice(&target_ts.to_le_bytes());
        payload.extend_from_slice(&count.to_le_bytes());
        payload.extend_from_slice(&100_000u64.to_le_bytes());
        let tx = sign_public_tx(
            &sender_kps[0],
            chain_id,
            genesis_hash,
            TxBody {
                chain_id,
                gas_limit: 8_000_000,
                gas_price: DEFERRED_FEE_PER_FUEL,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::Public(PublicTxBody {
                    sender: Some(sender_kps[0].address()),
                    nonce,
                    to: Some(contracts[0]),
                    value: 0,
                    data: payload,
                }),
            },
        );
        nonce += 1;
        let (out, batch) = execute_block_staged_with_seals(
            chain_id,
            genesis_hash,
            nonce,
            10_000,
            proposer,
            &[tx],
            prov_cap.clone(),
            &vm,
            &fm,
            10_000_000,
            true,
            false,
            false,
            1_000,
            false,
            true,
            ProposerTipPolicy::LegacyPublicAccount,
            0,
        )
        .await
        .unwrap();
        assert_eq!(
            out.receipts[0].success, expect_ok,
            "target_ts={target_ts} count={count} receipt={:?}",
            out.receipts[0]
        );
        if !expect_ok {
            assert!(
                out.receipts[0].status.contains("deferred slot capacity full"),
                "expected slot full error, got: {}",
                out.receipts[0].status
            );
        }
        prov_cap.commit_batch(batch).unwrap();
    }
    assert_eq!(prov_cap.deferred_total_pending().unwrap(), 84);

    // Outage catch-up Block A (0 user txs, ts=25_000 >= all 3 overdue slots):
    // MUST drain strictly MAX_DEFERRED_PER_BLOCK = 64 entries in strict (target_slot, seq) order!
    let (out_a, batch_a) = execute_block_staged_with_seals(
        chain_id,
        genesis_hash,
        10,
        25_000,
        proposer,
        &[],
        prov_cap.clone(),
        &vm,
        &fm,
        10_000_000,
        true,
        false,
        false,
        1_000,
        false,
        true,
        ProposerTipPolicy::LegacyPublicAccount,
        0,
    )
    .await
    .unwrap();
    assert_eq!(out_a.deferred_receipts.len(), MAX_DEFERRED_PER_BLOCK);
    assert!(out_a.deferred_receipts.iter().all(|r| r.body_succeeded));
    // Verify strict ascending (target_slot, seq) order!
    for win in out_a.deferred_receipts.windows(2) {
        assert!((win[0].target_slot, win[0].seq) < (win[1].target_slot, win[1].seq));
    }
    prov_cap.commit_batch(batch_a).unwrap();
    assert_eq!(prov_cap.deferred_total_pending().unwrap(), 20);

    // Outage catch-up Block B (0 user txs, ts=25_500): drains remaining 20 entries!
    let (out_b, batch_b) = execute_block_staged_with_seals(
        chain_id,
        genesis_hash,
        11,
        25_500,
        proposer,
        &[],
        prov_cap.clone(),
        &vm,
        &fm,
        10_000_000,
        true,
        false,
        false,
        1_000,
        false,
        true,
        ProposerTipPolicy::LegacyPublicAccount,
        0,
    )
    .await
    .unwrap();
    assert_eq!(out_b.deferred_receipts.len(), 20);
    assert!(out_b.deferred_receipts.iter().all(|r| r.body_succeeded));
    prov_cap.commit_batch(batch_b).unwrap();
    assert_eq!(prov_cap.deferred_total_pending().unwrap(), 0);
    assert_eq!(prov_cap.total_deferred_escrow().unwrap(), 0);
}

#[tokio::test]
async fn fip117_shielded_full_lifecycle_fip104_conservation_and_rpc_endpoints() {
    let compiled =
        compile_for(SLOT_BENCH_CONTRACT, Some("SlotKeeper"), StorageTarget::Slots).unwrap();
    let val_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let val_addr = val_kp.address();
    let chain_id = 431404u64;
    let mut cfg = NodeConfig::devnet_default().unwrap();
    cfg.chain_id = chain_id;
    cfg.genesis_hash = fort_node::types::default_genesis_hash(chain_id);
    cfg.validator_key = val_kp.clone();
    cfg.trusted_validators = vec![val_addr];
    cfg.protocol_schedule = ProtocolSchedule::v15_088_genesis();

    let provider = Arc::new(MemoryStateProvider::new());
    let vm = FortVm::with_defaults().unwrap();
    let node = FortNode::new(cfg, provider.clone(), vm);

    let wallet =
        ShieldedWallet::from_master_seed_with_kem(&[0x17; 32], fort_crypto::KemAlg::MlKem768)
            .unwrap();
    node.mint_genesis_shielded_note_deterministic(
        &wallet.payment_address(),
        100 * FORT,
        b"fip117-e2e-gas",
        &[0x33; 32],
        [0x44; 32],
    )
    .unwrap();

    // Start live HTTP RPC server to test `/protocol-params`, `/deferred`, `/deferred/:id`, `/supply`!
    let srv = start_rpc_server(
        node.clone(),
        "127.0.0.1:0".parse().unwrap(),
        RpcQueueConfig::default(),
    )
    .await
    .unwrap();
    let base = format!("http://{}", srv.local_addr());

    let pp = http_get_json(&format!("{base}/protocol-params")).await;
    assert_eq!(pp["params"]["protocol_version"], 15);
    assert_eq!(pp["fip117"]["enabled"], true);

    // Block 1: Deploy SlotKeeper via shielded tx
    let salt = [0x77u8; 32];
    let deploy_tx = make_shielded_deploy(
        &node,
        &wallet,
        salt,
        compiled.component_wasm.clone(),
        2_000_000,
        5 * FORT / 1000,
    );
    let deploy_hash = deploy_tx.tx_hash();
    node.submit_tx(deploy_tx).unwrap();
    let (b1, qc1) = commit_single_val_block(&node, &val_kp, 100_000).await;
    let r1 = node.get_receipt(&deploy_hash).expect("deploy receipt");
    assert!(r1.success, "deploy failed: {:?}", r1);
    let contract_addr = r1.deployed_contract.expect("deployed contract");

    // Block 2: Schedule a deferred execution (500k gas) for ts=105_000 via shielded tx
    let mut sched_payload = fip4_selector("scheduleExact(u64,u64,uint256)").to_vec();
    sched_payload.extend_from_slice(&105_000u64.to_le_bytes());
    sched_payload.extend_from_slice(&500_000u64.to_le_bytes());
    let mut val_u256 = [0u8; 32];
    val_u256[..8].copy_from_slice(&777u64.to_le_bytes());
    sched_payload.extend_from_slice(&val_u256);

    let sched_tx = make_shielded_call(
        &node,
        &wallet,
        contract_addr,
        sched_payload,
        1_500_000,
        2_000_000_000_000u128, // 2M * 1e6 >= 1.5M gas floor
    );
    let sched_hash = sched_tx.tx_hash();
    node.submit_tx(sched_tx).unwrap();
    let (b2, qc2) = commit_single_val_block(&node, &val_kp, 100_500).await;
    let r2 = node.get_receipt(&sched_hash).expect("sched receipt");
    assert!(r2.success, "scheduleExact tx failed: {:?}", r2);

    // Check live RPC `/deferred`, `/deferred/:id`, and `/supply`!
    let expected_escrow = 500_000u128 * DEFERRED_FEE_PER_FUEL;
    let def_json = http_get_json(&format!("{base}/deferred")).await;
    assert_eq!(def_json["pending_count"], 1);
    assert_eq!(def_json["escrow_total"], expected_escrow.to_string());
    let defer_id_hex = def_json["entries"][0]["defer_id"].as_str().unwrap().to_string();
    let by_id = http_get_json(&format!("{base}/deferred/{defer_id_hex}")).await;
    assert_eq!(by_id["defer_id"], defer_id_hex);
    assert_eq!(by_id["target_slot"], 105);
    assert_eq!(by_id["has_guard"], true);

    let sup_before = http_get_json(&format!("{base}/supply")).await;
    assert_eq!(sup_before["invariants_ok"], true);
    assert_eq!(sup_before["deferred_escrow_total"], expected_escrow.to_string());

    // Block 3 (0 user txs, ts=105_000): Phase 0 executes deferred entry, settles burn + unused custody!
    let (b3, qc3) = commit_single_val_block(&node, &val_kp, 105_000).await;
    assert!(b3.txs.is_empty());

    let def_after = http_get_json(&format!("{base}/deferred")).await;
    assert_eq!(def_after["pending_count"], 0);
    assert_eq!(def_after["escrow_total"], "0");

    let sup_after = http_get_json(&format!("{base}/supply")).await;
    assert_eq!(sup_after["invariants_ok"], true);
    assert_eq!(sup_after["deferred_escrow_total"], "0");
    let custody_after: u128 = sup_after["snapshot"]["total_contract_custody"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(
        custody_after > 0 && custody_after < expected_escrow,
        "unused deferred gas must be credited to contract FIP-115 custody (got {custody_after}, escrow {expected_escrow})"
    );
    let cs = provider.get_custody_state(&contract_addr).unwrap().unwrap();
    assert_eq!(cs.custody_balance, custody_after);

    // Verify contract state mutated (`lastAmount == 777`, `runs == 1`)!
    let runs_out = node
        .call_contract_readonly(contract_addr, [0u8; 32], fip4_selector("runs()").to_vec())
        .await
        .unwrap();
    assert_eq!(runs_out, 1u64.to_le_bytes());
    let amt_out = node
        .call_contract_readonly(contract_addr, [0u8; 32], fip4_selector("lastAmount()").to_vec())
        .await
        .unwrap();
    assert_eq!(amt_out, val_u256);

    // Verify independent full-node replay reproduces exact state_root & supply_root across blocks 1..=3!
    let replay_prov = Arc::new(MemoryStateProvider::new());
    let mut r_cfg = NodeConfig::devnet_default().unwrap();
    r_cfg.chain_id = chain_id;
    r_cfg.genesis_hash = fort_node::types::default_genesis_hash(chain_id);
    r_cfg.validator_key = val_kp.clone();
    r_cfg.trusted_validators = vec![val_addr];
    r_cfg.protocol_schedule = ProtocolSchedule::v15_088_genesis();
    let replay_node = FortNode::new(r_cfg, replay_prov.clone(), FortVm::with_defaults().unwrap());
    replay_node
        .mint_genesis_shielded_note_deterministic(
            &wallet.payment_address(),
            100 * FORT,
            b"fip117-e2e-gas",
            &[0x33; 32],
            [0x44; 32],
        )
        .unwrap();
    for (blk, qc) in [(b1, qc1), (b2, qc2), (b3, qc3)] {
        let staged = replay_node
            .validate_block_proposal(&blk, 0)
            .await
            .expect("follower validate_block_proposal must match state_root & supply_root bit-for-bit");
        replay_node
            .commit_finalized_block(staged, qc)
            .await
            .expect("follower commit_finalized_block");
    }
    assert_eq!(
        replay_prov.state_roots().unwrap().state_root,
        provider.state_roots().unwrap().state_root
    );
    srv.shutdown().await;
}

#[tokio::test]
async fn fip117_live_v14_to_v15_upgrade_signaling_activation() {
    let compiled =
        compile_for(SLOT_BENCH_CONTRACT, Some("SlotKeeper"), StorageTarget::Slots).unwrap();
    let val_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let val_addr = val_kp.address();
    let chain_id = 431404u64;

    // Start on live Maranaia-style V14 schedule with `--signal-upgrade 15`!
    // At height 1, V14 is active; signaling V15 on block 1 activates V15 at height 2!
    let mut sched = ProtocolSchedule::v14_with_seals_tier(4);
    sched.local_upgrade_signal = Some(PROTOCOL_VERSION_V15_088);
    for up in &mut sched.upgrades {
        if up.params.protocol_version == PROTOCOL_VERSION_V15_088 {
            up.activation_height = 2;
        }
    }

    let mut cfg = NodeConfig::devnet_default().unwrap();
    cfg.chain_id = chain_id;
    cfg.genesis_hash = fort_node::types::default_genesis_hash(chain_id);
    cfg.validator_key = val_kp.clone();
    cfg.trusted_validators = vec![val_addr];
    cfg.protocol_schedule = sched;

    let provider = Arc::new(MemoryStateProvider::new());
    let node = FortNode::new(cfg, provider.clone(), FortVm::with_defaults().unwrap());
    let wallet =
        ShieldedWallet::from_master_seed_with_kem(&[0x14; 32], fort_crypto::KemAlg::MlKem768)
            .unwrap();
    node.mint_genesis_shielded_note_deterministic(
        &wallet.payment_address(),
        100 * FORT,
        b"v14-v15-gas",
        &[0x55; 32],
        [0x66; 32],
    )
    .unwrap();

    // At height 1 (still V14), deploying a FIP-117 deferred contract MUST FAIL!
    assert_eq!(node.active_protocol_params(1).protocol_version, 14);
    assert!(!node.active_protocol_params(1).allow_deferred_execution);
    let fail_deploy = make_shielded_deploy(
        &node,
        &wallet,
        [0x01; 32],
        compiled.component_wasm.clone(),
        2_000_000,
        5 * FORT / 1000,
    );
    let fail_hash = fail_deploy.tx_hash();
    node.submit_tx(fail_deploy).unwrap();
    let _ = commit_single_val_block(&node, &val_kp, 200_000).await;
    let r_fail = node.get_receipt(&fail_hash).unwrap();
    assert!(!r_fail.success, "V14 must reject deploying a V15 deferred contract");

    // Produce signaling blocks until V15 activates on-chain!
    let mut ts = 201_000u64;
    let mut activated = false;
    for _ in 0..8 {
        let _ = commit_single_val_block(&node, &val_kp, ts).await;
        ts += 1_000;
        let next_h = node.latest_height() + 1;
        if node.active_protocol_params(next_h).protocol_version == PROTOCOL_VERSION_V15_088 {
            activated = true;
            break;
        }
    }
    assert!(activated, "V15 failed to activate via upgrade signaling!");
    assert!(node.active_protocol_params(node.latest_height() + 1).allow_deferred_execution);

    // Immediately after V15 activates -> deploying & scheduling defer succeeds with zero chain reset!
    let ok_deploy = make_shielded_deploy(
        &node,
        &wallet,
        [0x02; 32],
        compiled.component_wasm.clone(),
        2_000_000,
        5 * FORT / 1000,
    );
    let ok_hash = ok_deploy.tx_hash();
    node.submit_tx(ok_deploy).unwrap();
    let _ = commit_single_val_block(&node, &val_kp, ts).await;
    let r_ok = node.get_receipt(&ok_hash).unwrap();
    assert!(r_ok.success, "V15 deploy must succeed immediately upon activation: {:?}", r_ok);
    let c_addr = r_ok.deployed_contract.unwrap();

    let mut sched_payload = fip4_selector("scheduleExact(u64,u64,uint256)").to_vec();
    sched_payload.extend_from_slice(&(ts + 5_000).to_le_bytes());
    sched_payload.extend_from_slice(&200_000u64.to_le_bytes());
    let mut val = [0u8; 32];
    val[..8].copy_from_slice(&999u64.to_le_bytes());
    sched_payload.extend_from_slice(&val);
    let sched_tx = make_shielded_call(
        &node,
        &wallet,
        c_addr,
        sched_payload,
        1_000_000,
        1_500_000_000_000u128,
    );
    let sh = sched_tx.tx_hash();
    node.submit_tx(sched_tx).unwrap();
    let _ = commit_single_val_block(&node, &val_kp, ts + 1_000).await;
    assert!(node.get_receipt(&sh).unwrap().success);
    assert_eq!(provider.deferred_total_pending().unwrap(), 1);

    // Advance past scheduled timestamp -> Phase 0 runs on upgraded chain!
    let _ = commit_single_val_block(&node, &val_kp, ts + 6_000).await;
    assert_eq!(provider.deferred_total_pending().unwrap(), 0);
    let amt_out = node
        .call_contract_readonly(c_addr, [0u8; 32], fip4_selector("lastAmount()").to_vec())
        .await
        .unwrap();
    assert_eq!(amt_out, val);
}

#[tokio::test]
async fn fip117_node_pass1_audit_regressions_cross_wave_chained_and_rpc_validation() {
    let compiled =
        compile_for(SLOT_BENCH_CONTRACT, Some("SlotKeeper"), StorageTarget::Slots).unwrap();
    let vm = FortVm::with_v15_defaults().unwrap().with_chain_id(431404);
    let prepared = vm.prepare_contract(&compiled.component_wasm).unwrap();

    // -------------------------------------------------------------------------
    // 1. [Node HIGH-01] Cross-Wave Deferred Queue Serializability:
    //    tx 0 touches contract_a (non-deferred) -> Wave 0
    //    tx 1 touches contract_a + calls defer() -> forced into Wave 1!
    //    tx 2 touches contract_b + calls defer() -> Wave 0!
    //    Result MUST match strict canonical sequential execution (tx 1 gets seq=0, tx 2 gets seq=1)!
    // -------------------------------------------------------------------------
    let chain_id = 431404u64;
    let genesis_hash = fort_node::types::default_genesis_hash(chain_id);
    let kps: Vec<PqKeypair> = (0..3)
        .map(|_| PqKeypair::generate(SigAlg::MlDsa65).unwrap())
        .collect();
    let contract_a = Address([0xB1; 32]);
    let contract_b = Address([0xB2; 32]);

    let setup = |prov: &MemoryStateProvider| {
        let mut init = StateWriteBatch::default();
        init.code
            .insert(prepared.code_hash, prepared.component_bytes.clone());
        for c in [contract_a, contract_b] {
            init.accounts.insert(
                c,
                Account {
                    nonce: 0,
                    balance: 0,
                    code_hash: Some(prepared.code_hash),
                    storage_root: [0; 32],
                },
            );
        }
        for kp in &kps {
            init.accounts.insert(
                kp.address(),
                Account {
                    nonce: 0,
                    balance: 100 * FORT,
                    code_hash: None,
                    storage_root: [0; 32],
                },
            );
        }
        prov.commit_batch(init).unwrap();
    };

    let prov_multi = Arc::new(MemoryStateProvider::new());
    let prov_seq = Arc::new(MemoryStateProvider::new());
    setup(&prov_multi);
    setup(&prov_seq);

    // tx 0: setPaused(false) on contract_a (no defer, occupies contract_a in Wave 0)
    let mut p0 = fip4_selector("setPaused(bool)").to_vec();
    p0.push(0);
    let tx0 = sign_public_tx(
        &kps[0],
        chain_id,
        genesis_hash,
        TxBody {
            chain_id,
            gas_limit: 500_000,
            gas_price: DEFERRED_FEE_PER_FUEL,
            read_set: vec![],
            write_set: vec![StateKey {
                contract: contract_a,
                key: vec![0u8; 32],
            }],
            kind: TxKind::Public(PublicTxBody {
                sender: Some(kps[0].address()),
                nonce: 0,
                to: Some(contract_a),
                value: 0,
                data: p0,
            }),
        },
    );

    // tx 1: scheduleExact on contract_a (conflicts with tx 0 -> Wave 1!)
    let mut p1 = fip4_selector("scheduleExact(u64,u64,uint256)").to_vec();
    p1.extend_from_slice(&25_000u64.to_le_bytes());
    p1.extend_from_slice(&100_000u64.to_le_bytes());
    let mut v1 = [0u8; 32];
    v1[..8].copy_from_slice(&111u64.to_le_bytes());
    p1.extend_from_slice(&v1);
    let tx1 = sign_public_tx(
        &kps[1],
        chain_id,
        genesis_hash,
        TxBody {
            chain_id,
            gas_limit: 500_000,
            gas_price: DEFERRED_FEE_PER_FUEL,
            read_set: vec![],
            write_set: vec![StateKey {
                contract: contract_a,
                key: vec![0u8; 32],
            }],
            kind: TxKind::Public(PublicTxBody {
                sender: Some(kps[1].address()),
                nonce: 0,
                to: Some(contract_a),
                value: 0,
                data: p1,
            }),
        },
    );

    // tx 2: scheduleExact on contract_b (disjoint from contract_a -> Wave 0!)
    let mut p2 = fip4_selector("scheduleExact(u64,u64,uint256)").to_vec();
    p2.extend_from_slice(&25_000u64.to_le_bytes());
    p2.extend_from_slice(&100_000u64.to_le_bytes());
    let mut v2 = [0u8; 32];
    v2[..8].copy_from_slice(&222u64.to_le_bytes());
    p2.extend_from_slice(&v2);
    let tx2 = sign_public_tx(
        &kps[2],
        chain_id,
        genesis_hash,
        TxBody {
            chain_id,
            gas_limit: 500_000,
            gas_price: DEFERRED_FEE_PER_FUEL,
            read_set: vec![],
            write_set: vec![StateKey {
                contract: contract_b,
                key: vec![0u8; 32],
            }],
            kind: TxKind::Public(PublicTxBody {
                sender: Some(kps[2].address()),
                nonce: 0,
                to: Some(contract_b),
                value: 0,
                data: p2,
            }),
        },
    );

    let txs = vec![tx0, tx1, tx2];
    let fm = LocalFeeMarket::from_persisted(DEFERRED_FEE_PER_FUEL, Default::default());
    let proposer = Address([0xEE; 32]);
    let (out_multi, batch_multi) = execute_block_staged_with_seals(
        chain_id,
        genesis_hash,
        1,
        10_000,
        proposer,
        &txs,
        prov_multi.clone(),
        &vm,
        &fm,
        10_000_000,
        true,
        false,
        false,
        1_000,
        false,
        true,
        ProposerTipPolicy::LegacyPublicAccount,
        0,
    )
    .await
    .unwrap();
    assert_eq!(out_multi.parallel_waves, 2, "tx0+tx2 in Wave 0, tx1 in Wave 1");
    assert!(out_multi.receipts.iter().all(|r| r.success));
    prov_multi.commit_batch(batch_multi).unwrap();

    for tx in &txs {
        let (o_s, b_s) = execute_block_staged_with_seals(
            chain_id,
            genesis_hash,
            1,
            10_000,
            proposer,
            std::slice::from_ref(tx),
            prov_seq.clone(),
            &vm,
            &fm,
            10_000_000,
            true,
            false,
            false,
            1_000,
            false,
            true,
            ProposerTipPolicy::LegacyPublicAccount,
            0,
        )
        .await
        .unwrap();
        assert!(o_s.receipts[0].success);
        prov_seq.commit_batch(b_s).unwrap();
    }

    assert_eq!(
        prov_multi.state_roots().unwrap().state_root,
        prov_seq.state_roots().unwrap().state_root,
        "[Node HIGH-01] cross-wave deferred execution MUST match canonical sequential state_root bit-for-bit!"
    );
    let pending = prov_multi.list_pending_deferred(None, 10).unwrap();
    assert_eq!(pending.len(), 2);
    assert_eq!(pending[0].seq, 0);
    assert_eq!(pending[0].effective_contract, contract_a, "tx 1 MUST get seq=0");
    assert_eq!(pending[1].seq, 1);
    assert_eq!(pending[1].effective_contract, contract_b, "tx 2 MUST get seq=1");

    // -------------------------------------------------------------------------
    // 2. [Node CRITICAL-01 / HIGH-02 / MEDIUM-02]
    //    - `has_due_deferred_at` O(ancestor_updates) accuracy on uncommitted Chained HotStuff layers
    //    - `batch.supply_ext` explicitly set to Some(zero) when escrow drains to 0
    //    - RPC `/deferred` rejects malformed `contract`/`limit` & oversized `/deferred/:id` with 400
    // -------------------------------------------------------------------------
    let val_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let val_addr = val_kp.address();
    let mut cfg = NodeConfig::devnet_default().unwrap();
    cfg.chain_id = chain_id;
    cfg.genesis_hash = genesis_hash;
    cfg.validator_key = val_kp.clone();
    cfg.trusted_validators = vec![val_addr];
    cfg.protocol_schedule = ProtocolSchedule::v15_088_genesis();
    let node_prov = Arc::new(MemoryStateProvider::new());
    let node = FortNode::new(cfg, node_prov.clone(), FortVm::with_defaults().unwrap());

    // Uncommitted ancestor inserts a due entry at slot 10 -> `has_due_deferred_at` sees it!
    let dummy_entry = fort_state::DeferredExecution {
        target_slot: 10,
        seq: 0,
        defer_id: fort_state::derive_defer_id(chain_id, &[0x11; 32], &contract_a, 0),
        scheduled_timestamp_ms: 10_000,
        effective_contract: contract_a,
        guard_opcode: None,
        body_opcode: 0xAABBCCDD,
        parameters: vec![],
        gas_limit: 100_000,
        prepaid_fort: 100_000 * DEFERRED_FEE_PER_FUEL,
        scheduled_height: 1,
        funded_from_custody: false,
        v17_entry: false,
    };
    let mut ins_batch = StateWriteBatch::default();
    ins_batch
        .deferred_updates
        .insert(dummy_entry.key(), Some(dummy_entry.clone()));
    let r_zero = node_prov.state_roots().unwrap();
    assert!(!node.has_due_deferred_at(1, 10_000, &[]));
    assert!(node.has_due_deferred_at(1, 10_000, &[(Arc::new(ins_batch.clone()), r_zero)]));

    // Commit it, then uncommitted ancestor deletes it -> `has_due_deferred_at` returns false!
    node_prov.commit_batch(ins_batch).unwrap();
    assert!(node.has_due_deferred_at(2, 10_000, &[]));
    let mut del_batch = StateWriteBatch::default();
    del_batch.deferred_updates.insert(dummy_entry.key(), None);
    assert!(!node.has_due_deferred_at(2, 10_000, &[(Arc::new(del_batch), r_zero)]));

    // RPC 400 checks
    let srv = start_rpc_server(
        node.clone(),
        "127.0.0.1:0".parse().unwrap(),
        RpcQueueConfig::default(),
    )
    .await
    .unwrap();
    let base = format!("http://{}", srv.local_addr());
    let client = Client::builder(TokioExecutor::new()).build_http::<String>();
    for bad_url in [
        format!("{base}/deferred?contract=not-a-valid-address"),
        format!("{base}/deferred?limit=notanumber"),
        format!("{base}/deferred/{}", "ab".repeat(500)),
    ] {
        let resp = client.get(bad_url.parse().unwrap()).await.unwrap();
        assert_eq!(
            resp.status(),
            hyper::StatusCode::BAD_REQUEST,
            "[Node MEDIUM-02] expected 400 Bad Request for {bad_url}"
        );
    }
    srv.shutdown().await;
}

#[tokio::test]
async fn fip117_v17_option1_node_e2e_wallet_burn_vs_custody_refund() {
    const RECURRING_SRC: &str = r#"
pragma forlica ^0.8.0;

contract RecurringVault {
    uint64 public runs;
    bool public stop;

    function startRecurring(uint64 intervalMs) external {
        _sched(intervalMs);
    }

    function _sched(uint64 intervalMs) internal {
        defer(block.timestamp + intervalMs, 250000) if (!this.stop) {
            this.runs += 1;
            _sched(intervalMs);
        }
    }
}
"#;
    let compiled =
        compile_for(RECURRING_SRC, Some("RecurringVault"), StorageTarget::Slots).unwrap();
    let chain_id = 431417u64;
    let val_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let mut cfg = NodeConfig::devnet_default().unwrap();
    cfg.chain_id = chain_id;
    cfg.genesis_hash = fort_node::types::default_genesis_hash(chain_id);
    cfg.validator_key = val_kp.clone();
    cfg.trusted_validators = vec![val_kp.address()];
    cfg.protocol_schedule = fort_node::upgrade::ProtocolSchedule::v17_090_genesis();

    let vm = FortVm::with_v17_defaults().unwrap().with_chain_id(chain_id);
    let prepared = vm.prepare_contract(&compiled.component_wasm).unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let contract_addr = Address([0xD1; 32]);
    let sender = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let initial_custody = 1_000_000u128 * DEFERRED_FEE_PER_FUEL;

    let mut init_supply = fort_node::economics::SupplySnapshot::genesis_baseline(chain_id);
    init_supply.total_contract_custody = initial_custody;
    let mut init = StateWriteBatch::default();
    init.code
        .insert(prepared.code_hash, prepared.component_bytes.clone());
    init.accounts.insert(
        contract_addr,
        Account {
            nonce: 0,
            balance: initial_custody,
            code_hash: Some(prepared.code_hash),
            storage_root: [0; 32],
        },
    );
    init.custody_updates.insert(
        contract_addr,
        fort_state::ContractCustodyState {
            custody_balance: initial_custody,
            ..Default::default()
        },
    );
    init.accounts.insert(
        sender.address(),
        Account {
            nonce: 0,
            balance: 100 * FORT,
            code_hash: None,
            storage_root: [0; 32],
        },
    );
    let mut meta = fort_state::ChainMeta::default();
    meta.supply_snapshot = Some(fort_state::SupplyState::from(init_supply));
    init.meta = Some(meta);
    init.supply_ext = Some(fort_state::SupplyStateExt {
        testnet_genesis_liquid: initial_custody + 100 * FORT,
        ..Default::default()
    });
    provider.commit_batch(init).unwrap();

    let node = FortNode::new(cfg, provider.clone(), vm);
    let wallet = ShieldedWallet::generate().unwrap();
    node.mint_genesis_shielded_note_deterministic(
        &wallet.payment_address(),
        100 * FORT,
        b"fip117-v17-gas",
        &[0x33; 32],
        [0x44; 32],
    )
    .unwrap();

    let commit_v17 = |ts_ms: u64| {
        let node = node.clone();
        let kp = val_kp.clone();
        async move {
            let next_h = node.latest_height() + 1;
            let parent_qc = node.expected_parent_qc_hash(next_h);
            let staged = node
                .build_block_proposal(0, ts_ms, parent_qc, vec![])
                .await
                .unwrap();
            let prof = node
                .active_protocol_params(staged.block.header.height)
                .consensus_profile_digest();
            let vote = BftVote::sign_with_signer(
                node.chain_id(),
                node.genesis_hash(),
                staged.block.header.protocol_version,
                staged.block.header.committee_root,
                Some(prof),
                staged.block.header.height,
                0,
                BftVoteType::Commit,
                staged.block.header.block_hash(),
                staged.block.header.timestamp_ms,
                staged.roots,
                staged.manifest_hash,
                None,
                &fort_crypto::LocalKeypairSigner::new(kp),
            )
            .unwrap();
            let blk = staged.block.clone();
            node.commit_finalized_block(staged, QuorumCertificate::from_votes(&[vote]).unwrap())
                .await
                .unwrap();
            blk
        }
    };

    // Block 1: wallet calls startRecurring(60_000) -> schedules timer #1 (`funded_from_custody=false`).
    let mut p = fip4_selector("startRecurring(u64)").to_vec();
    p.extend_from_slice(&60_000u64.to_le_bytes());
    let tx1 = make_shielded_call(&node, &wallet, contract_addr, p, 1_500_000, 5 * FORT / 1000);
    node.submit_tx(tx1).unwrap();
    let b1 = commit_v17(10_000).await;
    assert!(b1.receipts[0].success, "startRecurring failed: {:?}", b1.receipts[0]);
    let e1 = provider.list_pending_deferred(None, 10).unwrap().remove(0);
    assert!(!e1.funded_from_custody);
    assert!(e1.v17_entry);
    node.supply_snapshot()
        .verify_invariants_for_chain_with_ext(chain_id, &provider.get_supply_ext().unwrap())
        .expect("FIP-104 after block 1");

    // Block 2 (at 70_000ms): timer #1 runs -> burns 100% of unused timer #1 prepaid, debits timer #2 from custody!
    let burned_before_b2 = node.supply_snapshot().total_base_fee_burned;
    let _b2 = commit_v17(70_000).await;
    let burned_after_b2 = node.supply_snapshot().total_base_fee_burned;
    assert_eq!(burned_after_b2 - burned_before_b2, e1.prepaid_fort);
    let c_after_b2 = provider
        .get_custody_state(&contract_addr)
        .unwrap()
        .unwrap()
        .custody_balance;
    let timer_fee = 250_000u128 * DEFERRED_FEE_PER_FUEL;
    assert_eq!(c_after_b2, initial_custody - timer_fee);
    node.supply_snapshot()
        .verify_invariants_for_chain_with_ext(chain_id, &provider.get_supply_ext().unwrap())
        .expect("FIP-104 after block 2");

    // Block 3 (at 130_000ms): custody-funded timer #2 runs -> unused portion refunded to custody!
    let _b3 = commit_v17(130_000).await;
    let c_after_b3 = provider
        .get_custody_state(&contract_addr)
        .unwrap()
        .unwrap()
        .custody_balance;
    assert!(
        c_after_b3 > c_after_b2 - timer_fee,
        "custody-funded nested timer MUST refund unused gas to custody (c2={c_after_b2}, c3={c_after_b3})"
    );
    node.supply_snapshot()
        .verify_invariants_for_chain_with_ext(chain_id, &provider.get_supply_ext().unwrap())
        .expect("FIP-104 after block 3");
}

#[tokio::test]
async fn g2_4_v16_to_v17_deferred_crossing_preserves_v1_smt_and_enforces_option1() {
    const RECURRING_SRC: &str = r#"
pragma forlica ^0.8.0;

contract RecurringVault {
    uint64 public runs;
    bool public stop;

    function startRecurring(uint64 intervalMs) external {
        _sched(intervalMs);
    }

    function _sched(uint64 intervalMs) internal {
        defer(block.timestamp + intervalMs, 250000) if (!this.stop) {
            this.runs += 1;
            _sched(intervalMs);
        }
    }
}
"#;
    let slot_compiled =
        compile_for(SLOT_BENCH_CONTRACT, Some("SlotKeeper"), StorageTarget::Slots).unwrap();
    let rec_compiled =
        compile_for(RECURRING_SRC, Some("RecurringVault"), StorageTarget::Slots).unwrap();

    let chain_id = fort_node::FINAL_TESTNET_CHAIN_ID; // 4314 -> 16-block grace delay!
    let val_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let mut sched = ProtocolSchedule::v16_089_genesis();
    sched.local_upgrade_signal = Some(fort_node::upgrade::PROTOCOL_VERSION_V17_090);

    let mut cfg = NodeConfig::devnet_default().unwrap();
    cfg.chain_id = chain_id;
    cfg.genesis_hash = fort_node::types::default_genesis_hash(chain_id);
    cfg.validator_key = val_kp.clone();
    cfg.trusted_validators = vec![val_kp.address()];
    cfg.protocol_schedule = sched;

    let vm = FortVm::with_v16_defaults().unwrap().with_chain_id(chain_id);
    let rec_prepared = vm.prepare_contract(&rec_compiled.component_wasm).unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let rec_addr = Address([0xE1; 32]);
    let initial_custody = 1_000_000u128 * DEFERRED_FEE_PER_FUEL;

    let mut init_supply = fort_node::economics::SupplySnapshot::genesis_baseline(chain_id);
    init_supply.total_contract_custody = initial_custody;
    let mut init = StateWriteBatch::default();
    init.code
        .insert(rec_prepared.code_hash, rec_prepared.component_bytes.clone());
    init.accounts.insert(
        rec_addr,
        Account {
            nonce: 0,
            balance: initial_custody,
            code_hash: Some(rec_prepared.code_hash),
            storage_root: [0; 32],
        },
    );
    init.custody_updates.insert(
        rec_addr,
        fort_state::ContractCustodyState {
            custody_balance: initial_custody,
            ..Default::default()
        },
    );
    let mut meta = fort_state::ChainMeta::default();
    meta.supply_snapshot = Some(fort_state::SupplyState::from(init_supply.clone()));
    init.meta = Some(meta);
    init.supply_ext = Some(fort_state::SupplyStateExt {
        testnet_genesis_liquid: initial_custody,
        ..Default::default()
    });
    provider.commit_batch(init).unwrap();

    let node = FortNode::new(cfg, provider.clone(), vm);
    let wallet = ShieldedWallet::generate().unwrap();
    node.mint_genesis_shielded_note_deterministic(
        &wallet.payment_address(),
        100 * FORT,
        b"g2-4-v16-v17",
        &[0x51; 32],
        [0x61; 32],
    )
    .unwrap();

    let commit_block = |ts_ms: u64| {
        let node = node.clone();
        let kp = val_kp.clone();
        async move {
            let next_h = node.latest_height() + 1;
            let parent_qc = node.expected_parent_qc_hash(next_h);
            let staged = node
                .build_block_proposal(0, ts_ms, parent_qc, vec![])
                .await
                .unwrap();
            let prof = node
                .active_protocol_params(staged.block.header.height)
                .consensus_profile_digest();
            let vote = BftVote::sign_with_signer(
                node.chain_id(),
                node.genesis_hash(),
                staged.block.header.protocol_version,
                staged.block.header.committee_root,
                Some(prof),
                staged.block.header.height,
                0,
                BftVoteType::Commit,
                staged.block.header.block_hash(),
                staged.block.header.timestamp_ms,
                staged.roots,
                staged.manifest_hash,
                None,
                &fort_crypto::LocalKeypairSigner::new(kp),
            )
            .unwrap();
            let qc = QuorumCertificate::from_votes(&[vote]).unwrap();
            let mut blk = staged.block.clone();
            blk.bft_qc = Some(qc.clone());
            node.commit_finalized_block(staged, qc)
                .await
                .unwrap();
            blk
        }
    };

    let mut recorded = Vec::new();

    // Block 1 (V16): deploy SlotKeeper and signal V17.
    assert_eq!(node.active_protocol_params(1).protocol_version, 16);
    let dep_tx = make_shielded_deploy(
        &node,
        &wallet,
        [0x42; 32],
        slot_compiled.component_wasm.clone(),
        2_000_000,
        5 * FORT / 1000,
    );
    let dep_hash = dep_tx.tx_hash();
    node.submit_tx(dep_tx).unwrap();
    let b1 = commit_block(10_000).await;
    assert_eq!(b1.header.protocol_version, 16);
    let slot_addr = node.get_receipt(&dep_hash).unwrap().deployed_contract.unwrap();
    recorded.push(b1);

    // Block 2 (V16): schedule wallet-funded V16 timer due at ts=100_000 (after H_v17 = 18!).
    assert_eq!(node.active_protocol_params(2).protocol_version, 16);
    let mut p_v16 = fip4_selector("scheduleExact(u64,u64,uint256)").to_vec();
    p_v16.extend_from_slice(&100_000u64.to_le_bytes());
    p_v16.extend_from_slice(&400_000u64.to_le_bytes());
    let mut v256 = [0u8; 32];
    v256[..8].copy_from_slice(&777u64.to_le_bytes());
    p_v16.extend_from_slice(&v256);
    let tx_v16 = make_shielded_call(&node, &wallet, slot_addr, p_v16, 1_500_000, 5 * FORT / 1000);
    node.submit_tx(tx_v16).unwrap();
    let b2 = commit_block(11_000).await;
    assert_eq!(b2.header.protocol_version, 16);
    assert!(b2.receipts[0].success);
    recorded.push(b2);

    let e_v16 = provider.list_pending_deferred(None, 10).unwrap().remove(0);
    assert!(!e_v16.v17_entry, "V16 queued entry must have v17_entry == false");
    assert!(!e_v16.funded_from_custody);
    let e_v16_commit_before = e_v16.entry_commitment();

    // Verify legacy v0.8.11 JSON (omitting `funded_from_custody` & `v17_entry`) deserializes to
    // identical v1 `entry_commitment()`.
    let mut val = serde_json::to_value(&e_v16).unwrap();
    let obj = val.as_object_mut().unwrap();
    obj.remove("funded_from_custody");
    obj.remove("v17_entry");
    let legacy_deser: fort_state::DeferredExecution = serde_json::from_value(val).unwrap();
    assert_eq!(legacy_deser.entry_commitment(), e_v16_commit_before);

    let mut deferred_map_before = std::collections::BTreeMap::new();
    deferred_map_before.insert(e_v16.key(), e_v16.clone());
    let expected_deferred_smt_root = fort_state::compute_deferred_commitment(1, &deferred_map_before)
        .expect("non-empty deferred queue SMT commitment");

    // Advance blocks 3..=19 across H_v17 = 18 while e_v16 stays pending in DeferredQueueState!
    for h in 3..=19u64 {
        let blk = commit_block(11_000 + (h - 2) * 1_000).await;
        if h < 18 {
            assert_eq!(blk.header.protocol_version, 16);
        } else {
            assert_eq!(blk.header.protocol_version, 17);
        }
        let still_pending = provider.list_pending_deferred(None, 10).unwrap();
        assert_eq!(still_pending.len(), 1);
        assert_eq!(still_pending[0].entry_commitment(), e_v16_commit_before);
        assert!(!still_pending[0].v17_entry);
        let mut cur_map = std::collections::BTreeMap::new();
        cur_map.insert(still_pending[0].key(), still_pending[0].clone());
        let cur_smt_root = fort_state::compute_deferred_commitment(1, &cur_map).unwrap();
        assert_eq!(
            cur_smt_root, expected_deferred_smt_root,
            "G2.4: crossing H_v17 at height {h} must NOT mutate deferred SMT root"
        );
        recorded.push(blk);
    }
    // Sensitivity check: mutating v17_entry=true WOULD have altered the deferred SMT root!
    let mut mutated_v17 = e_v16.clone();
    mutated_v17.v17_entry = true;
    let mut mutated_map = std::collections::BTreeMap::new();
    mutated_map.insert(mutated_v17.key(), mutated_v17);
    assert_ne!(
        fort_state::compute_deferred_commitment(1, &mutated_map).unwrap(),
        expected_deferred_smt_root
    );

    // Block 20 (V17, ts=100_000): e_v16 executes after H_v17.
    let burned_before_20 = node.supply_snapshot().total_base_fee_burned;
    let b20 = commit_block(100_000).await;
    assert_eq!(b20.header.protocol_version, 17);
    assert_eq!(
        node.supply_snapshot().total_base_fee_burned - burned_before_20,
        e_v16.prepaid_fort,
        "post-H_v17 settlement burns 100% of !funded_from_custody entry"
    );
    assert_eq!(
        provider
            .get_custody_state(&slot_addr)
            .unwrap()
            .map(|c| c.custody_balance)
            .unwrap_or(0),
        0
    );
    assert_eq!(
        node.call_contract_readonly(slot_addr, [0u8; 32], fip4_selector("lastAmount()").to_vec())
            .await
            .unwrap(),
        v256
    );
    recorded.push(b20);

    // Block 21 (V17): wallet timer on RecurringVault -> v17_entry=true, funded_from_custody=false
    let mut p_v17 = fip4_selector("startRecurring(u64)").to_vec();
    p_v17.extend_from_slice(&50_000u64.to_le_bytes());
    let tx_v17 = make_shielded_call(&node, &wallet, rec_addr, p_v17, 1_500_000, 5 * FORT / 1000);
    node.submit_tx(tx_v17).unwrap();
    let b21 = commit_block(101_000).await;
    assert_eq!(b21.header.protocol_version, 17);
    assert!(b21.receipts[0].success);
    recorded.push(b21);
    let e_v17_wallet = provider.list_pending_deferred(None, 10).unwrap().remove(0);
    assert!(e_v17_wallet.v17_entry);
    assert!(!e_v17_wallet.funded_from_custody);
    assert_ne!(
        e_v17_wallet.entry_commitment(),
        fort_state::DeferredExecution {
            v17_entry: false,
            ..e_v17_wallet.clone()
        }
        .entry_commitment()
    );

    // Block 22 (V17, ts=155_000): e_v17_wallet runs -> burns 100%, spawns nested custody-funded e_v17_custody!
    let burned_before_22 = node.supply_snapshot().total_base_fee_burned;
    let b22 = commit_block(155_000).await;
    assert_eq!(
        node.supply_snapshot().total_base_fee_burned - burned_before_22,
        e_v17_wallet.prepaid_fort
    );
    let timer_fee = 250_000u128 * DEFERRED_FEE_PER_FUEL;
    let cust_22 = provider
        .get_custody_state(&rec_addr)
        .unwrap()
        .unwrap()
        .custody_balance;
    assert_eq!(cust_22, initial_custody - timer_fee);
    recorded.push(b22);

    let e_v17_custody = provider.list_pending_deferred(None, 10).unwrap().remove(0);
    assert!(e_v17_custody.v17_entry);
    assert!(e_v17_custody.funded_from_custody);

    // Block 23 (V17, ts=210_000): e_v17_custody runs -> refunds unused prepaid_fort to contract custody!
    let b23 = commit_block(210_000).await;
    let cust_23 = provider
        .get_custody_state(&rec_addr)
        .unwrap()
        .unwrap()
        .custody_balance;
    assert!(
        cust_23 > cust_22 - timer_fee,
        "ONLY funded_from_custody == true nested timer refunds unused gas to custody"
    );
    recorded.push(b23);

    node.supply_snapshot()
        .verify_invariants_for_chain_with_ext(chain_id, &provider.get_supply_ext().unwrap())
        .expect("FIP-104 invariants must hold across V16->V17 crossing");

    // Full block-1-to-tip replay on fresh follower node must match state_root at every height.
    let mut r_cfg = NodeConfig::devnet_default().unwrap();
    r_cfg.chain_id = chain_id;
    r_cfg.genesis_hash = fort_node::types::default_genesis_hash(chain_id);
    r_cfg.trusted_validators = vec![val_kp.address()];
    r_cfg.protocol_schedule = ProtocolSchedule::v16_089_genesis();
    let r_prov = Arc::new(MemoryStateProvider::new());
    let mut r_init = StateWriteBatch::default();
    r_init
        .code
        .insert(rec_prepared.code_hash, rec_prepared.component_bytes.clone());
    r_init.accounts.insert(
        rec_addr,
        Account {
            nonce: 0,
            balance: initial_custody,
            code_hash: Some(rec_prepared.code_hash),
            storage_root: [0; 32],
        },
    );
    r_init.custody_updates.insert(
        rec_addr,
        fort_state::ContractCustodyState {
            custody_balance: initial_custody,
            ..Default::default()
        },
    );
    let mut r_meta = fort_state::ChainMeta::default();
    r_meta.supply_snapshot = Some(fort_state::SupplyState::from(init_supply));
    r_init.meta = Some(r_meta);
    r_init.supply_ext = Some(fort_state::SupplyStateExt {
        testnet_genesis_liquid: initial_custody,
        ..Default::default()
    });
    r_prov.commit_batch(r_init).unwrap();
    let r_node = FortNode::new(
        r_cfg,
        r_prov.clone(),
        FortVm::with_v16_defaults().unwrap().with_chain_id(chain_id),
    );
    r_node
        .mint_genesis_shielded_note_deterministic(
            &wallet.payment_address(),
            100 * FORT,
            b"g2-4-v16-v17",
            &[0x51; 32],
            [0x61; 32],
        )
        .unwrap();
    for blk in recorded {
        let h = blk.header.height;
        let expected_sr = blk.header.state_root;
        r_node.apply_verified_block(blk).await.unwrap();
        assert_eq!(
            r_prov.state_roots().unwrap().state_root,
            expected_sr,
            "replay state_root mismatch at height {h}"
        );
    }
}
