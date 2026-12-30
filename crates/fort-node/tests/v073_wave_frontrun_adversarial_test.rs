//! Adversarial Test Suite for Front-Running & Wave Properties of the Parallel Transaction Scheduler (`v0.7.3`).
//!
//! Exercises:
//! 1. `[WAVE-H01]` Mempool zero-cost `gas_limit`-shrinkage front-running & burned-base-fee priority inversion
//!    under `FIP-100` (`fixed_resource_fees = true`): proves zero-tip txs preserve strict FIFO order and real
//!    proposer tips outrank zero-tip calls/deploys.
//! 2. Access-list wave-jumping front-run attempts (WAR/RAW/WAW & `ContractWhole` barriers): proves lower-index
//!    conflicting transactions can NEVER be jumped by higher-index transactions crafting disjoint `FIP-2930` sets.
//! 3. Lying `FIP-2930` access-list sneak-into-Wave-0 attack: proves an attacker placed in Wave 0 with a fake
//!    disjoint `write_set` traps in `AccessScope::Restricted` when touching a victim's key, leaving the victim untouched.
//! 4. `FIP-115` Custody wave-race front-run: proves two calls with disjoint access lists omitting `custody_state_key`
//!    cannot mutate custody concurrently (`target_exclusive == false`), while declaring `custody_state_key` strictly
//!    serializes them across waves with exact `FIP-104` balance conservation.
//! 5. Same-block V12 `0x00000000` creator-only `init` serialization + nullifier double-spend serialization across
//!    disjoint contracts.
//! 6. Deterministic wave-vs-sequential equivalence on conflicting writes in live Wasm (`counter-contract`).

use fort_crypto::{
    compute_value_commitment, random_bytes, Address, EncryptedNote, KemAlg, PqKeypair,
    ShieldedProof,
    ShieldedPublicInputs, ShieldedWallet, SigAlg, SpendWitness, StarkShieldedEngine, INIT_SELECTOR,
    NATIVE_FORT_ASSET_ID,
};
use fort_node::economics::{fixed_base_fee, Operation};
use fort_node::scheduler::{
    execute_block_staged_with_policy, partition_parallel_waves, ProposerTipPolicy,
};
use fort_node::types::{
    FeeSponsorAuth, ShieldedTxBody, StateKey, TxBody, TxEnvelope, TxKind, TxWitness,
};
use fort_node::{FortNode, NodeConfig, ProtocolParams, ProtocolSchedule};
use fort_state::{
    custody_state_key, Account, MemoryStateProvider, StateProvider, StateWriteBatch,
    MIN_BUCKET_AMOUNT,
};
use fort_vm::FortVm;
use std::sync::Arc;

fn load_fip115_wasm() -> Vec<u8> {
    std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../examples/fip115-custody-vault/target/wasm32-wasip2/release/fip115_custody_vault.wasm"
    ))
    .expect("build examples/fip115-custody-vault with --target wasm32-wasip2 --release")
}

fn load_counter_wasm() -> Vec<u8> {
    std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../examples/counter-contract/target/wasm32-wasip2/release/counter_contract.wasm"
    ))
    .expect("build examples/counter-contract with --target wasm32-wasip2 --release")
}

fn encode_counter_inc(key: &[u8], delta: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + key.len() + 8);
    out.push(0x01);
    out.push(key.len() as u8);
    out.extend_from_slice(key);
    out.extend_from_slice(&delta.to_le_bytes());
    out
}

fn dummy_shielded_call(
    target: Address,
    read_set: Vec<StateKey>,
    write_set: Vec<StateKey>,
    payload: Vec<u8>,
    nullifier_seed: u8,
    disclosed_value: Option<u128>,
    sponsor: Option<FeeSponsorAuth>,
) -> TxEnvelope {
    TxEnvelope {
        body: TxBody {
            chain_id: 4314,
            gas_limit: 500_000,
            gas_price: 1_000_000,
            read_set,
            write_set,
            kind: TxKind::Shielded(ShieldedTxBody {
                anchor_root: [1u8; 32],
                nullifiers: if sponsor.is_some() {
                    vec![]
                } else {
                    vec![[nullifier_seed; 32], [nullifier_seed.wrapping_add(100); 32]]
                },
                output_commitments: vec![],
                encrypted_notes: vec![],
                attached_value_commitment: [0u8; 32],
                disclosed_value,
                has_mode_b_deposit: false,
                fee: 500_000_000_000,
                caller_tag: [nullifier_seed; 32],
                target_contract: Some(target),
                deploy_salt: None,
                payload,
                fee_sponsor: sponsor,
            }),
        },
        witness: TxWitness::Shielded(ShieldedProof {
            version: 3,
            stark_proof: vec![],
        }),
    }
}

fn prove_shielded_transfer(
    node: &FortNode,
    provider: &Arc<MemoryStateProvider>,
    wallet: &ShieldedWallet,
    leaf_idx: u64,
    in_note: fort_crypto::ShieldedNote,
    amount: u128,
    fee: u128,
    gas_limit: u64,
) -> TxEnvelope {
    let anchor_root = provider.state_roots().unwrap().note_root;
    let path = provider.note_merkle_path(leaf_idx).unwrap().unwrap();
    let change = in_note.value - amount - fee;
    let (out0, enc0) =
        EncryptedNote::seal(&wallet.payment_address(), amount, NATIVE_FORT_ASSET_ID, b"pay")
            .unwrap();
    let (out1, enc1) =
        EncryptedNote::seal(&wallet.payment_address(), change, NATIVE_FORT_ASSET_ID, b"chg")
            .unwrap();
    let (dummy_spend, nf1) = wallet.dummy_spend().unwrap();
    let val_blind = random_bytes::<32>().unwrap();
    let val_cm = compute_value_commitment(0, &val_blind);
    let body = TxBody {
        chain_id: node.chain_id(),
        gas_limit,
        gas_price: 1_000_000,
        read_set: vec![],
        write_set: vec![],
        kind: TxKind::Shielded(ShieldedTxBody {
            anchor_root,
            nullifiers: vec![wallet.nullifier_for(&in_note), nf1],
            output_commitments: vec![out0.commitment(), out1.commitment()],
            encrypted_notes: vec![enc0, enc1],
            attached_value_commitment: val_cm,
            disclosed_value: None,
            has_mode_b_deposit: false,
            fee,
            caller_tag: wallet.derive_caller_tag(&Address::ZERO, None),
            target_contract: None,
            deploy_salt: None,
            payload: vec![],
            fee_sponsor: None,
        }),
    };
    let proto = node
        .active_protocol_params(node.latest_height() + 1)
        .protocol_version;
    let pub_in: ShieldedPublicInputs = body
        .shielded_public_inputs_for_protocol(node.genesis_hash(), proto)
        .unwrap();
    let proof = StarkShieldedEngine::prove_for_protocol(
        wallet,
        &[SpendWitness::real(in_note, path), dummy_spend],
        &[out0, out1],
        0,
        &val_blind,
        None,
        &pub_in,
        proto,
    )
    .unwrap();
    TxEnvelope {
        body,
        witness: TxWitness::Shielded(proof),
    }
}

#[allow(clippy::too_many_arguments)]
fn prove_shielded_contract_call(
    node: &FortNode,
    provider: &Arc<MemoryStateProvider>,
    wallet: &ShieldedWallet,
    leaf_idx: u64,
    in_note: fort_crypto::ShieldedNote,
    contract: Address,
    payload: Vec<u8>,
    read_set: Vec<StateKey>,
    write_set: Vec<StateKey>,
    attached: u128,
    fee: u128,
    gas_limit: u64,
) -> TxEnvelope {
    let anchor_root = provider.state_roots().unwrap().note_root;
    let path = provider.note_merkle_path(leaf_idx).unwrap().unwrap();
    let change = in_note.value - attached - fee;
    let (out0, enc0) =
        EncryptedNote::seal(&wallet.payment_address(), change, NATIVE_FORT_ASSET_ID, b"chg")
            .unwrap();
    let (decoy, enc1) = match wallet.payment_address().kem_alg {
        KemAlg::MlKem768 => {
            let dw =
                ShieldedWallet::from_master_seed_with_kem(&[0xDD; 32], KemAlg::MlKem768).unwrap();
            EncryptedNote::seal(&dw.payment_address(), 0, NATIVE_FORT_ASSET_ID, b"decoy").unwrap()
        }
        KemAlg::MlKem1024 => EncryptedNote::seal_decoy().unwrap(),
    };
    let (dummy_spend, nf1) = wallet.dummy_spend().unwrap();
    let val_blind = random_bytes::<32>().unwrap();
    let val_cm = compute_value_commitment(attached, &val_blind);
    let caller_tag = wallet.derive_caller_tag(&contract, None);
    let body = TxBody {
        chain_id: node.chain_id(),
        gas_limit,
        gas_price: 1_000_000,
        read_set,
        write_set,
        kind: TxKind::Shielded(ShieldedTxBody {
            anchor_root,
            nullifiers: vec![wallet.nullifier_for(&in_note), nf1],
            output_commitments: vec![out0.commitment(), decoy.commitment()],
            encrypted_notes: vec![enc0, enc1],
            attached_value_commitment: val_cm,
            disclosed_value: (attached > 0).then_some(attached),
            has_mode_b_deposit: false,
            fee,
            caller_tag,
            target_contract: Some(contract),
            deploy_salt: None,
            payload,
            fee_sponsor: None,
        }),
    };
    let proto = node
        .active_protocol_params(node.latest_height() + 1)
        .protocol_version;
    let pub_in: ShieldedPublicInputs = body
        .shielded_public_inputs_for_protocol(node.genesis_hash(), proto)
        .unwrap();
    let proof = StarkShieldedEngine::prove_for_protocol(
        wallet,
        &[SpendWitness::real(in_note, path), dummy_spend],
        &[out0, decoy],
        attached,
        &val_blind,
        None,
        &pub_in,
        proto,
    )
    .unwrap();
    TxEnvelope {
        body,
        witness: TxWitness::Shielded(proof),
    }
}

#[test]
fn wave_frontrun_01_access_list_wave_jumping_and_barrier_invariants() {
    let contract_c = Address([0xC1; 32]);
    let contract_d = Address([0xD2; 32]);
    let k_price = StateKey {
        contract: contract_c,
        key: b"price".to_vec(),
    };
    let k_other = StateKey {
        contract: contract_c,
        key: b"other".to_vec(),
    };
    let k_custody = StateKey {
        contract: contract_c,
        key: custody_state_key(&contract_c).to_vec(),
    };

    // 1. Unrestricted tx0 + Unrestricted tx1 + Restricted tx2 on same contract C:
    //    tx2 MUST NOT jump ahead of tx1 into Wave 0!
    let tx0 = dummy_shielded_call(contract_c, vec![], vec![], vec![1], 1, None, None);
    let tx1 = dummy_shielded_call(contract_c, vec![], vec![], vec![2], 2, None, None);
    let tx2 = dummy_shielded_call(
        contract_c,
        vec![k_other.clone()],
        vec![k_other.clone()],
        vec![3],
        3,
        None,
        None,
    );
    assert_eq!(
        partition_parallel_waves(&[tx0, tx1, tx2]),
        vec![vec![0], vec![1], vec![2]],
        "Restricted tx2 must NEVER wave-jump past Unrestricted tx1 on contract C"
    );

    // 2. WAR + RAW chain on K_price: tx0 reads K_price -> tx1 writes K_price -> tx2 reads K_price.
    //    tx2 MUST NOT jump into Wave 0 to read stale K_price before tx1's write!
    let r0 = dummy_shielded_call(contract_c, vec![k_price.clone()], vec![], vec![1], 10, None, None);
    let w1 = dummy_shielded_call(contract_c, vec![], vec![k_price.clone()], vec![2], 11, None, None);
    let r2 = dummy_shielded_call(contract_c, vec![k_price.clone()], vec![], vec![3], 12, None, None);
    assert_eq!(
        partition_parallel_waves(&[r0, w1, r2]),
        vec![vec![0], vec![1], vec![2]],
        "WAR+RAW chain must strictly serialize into 3 waves (no stale-read front-run)"
    );

    // 3. FIP-115 custody write_set key MUST serialize against any concurrent key-scoped call on C!
    let c0 = dummy_shielded_call(
        contract_c,
        vec![k_other.clone()],
        vec![k_other.clone()],
        vec![1],
        20,
        None,
        None,
    );
    let c1 = dummy_shielded_call(
        contract_c,
        vec![],
        vec![k_custody.clone()],
        vec![2],
        21,
        None,
        None,
    );
    let c2 = dummy_shielded_call(
        contract_c,
        vec![k_price.clone()],
        vec![k_price.clone()],
        vec![3],
        22,
        None,
        None,
    );
    assert_eq!(
        partition_parallel_waves(&[c0, c1, c2]),
        vec![vec![0], vec![1], vec![2]],
        "FIP-115 custody write must act as a full contract barrier across waves"
    );

    // 4. Shared nullifier across COMPLETELY DISJOINT contracts C and D MUST serialize across waves!
    let nf_a = dummy_shielded_call(
        contract_c,
        vec![k_price.clone()],
        vec![k_price.clone()],
        vec![1],
        30,
        None,
        None,
    );
    let mut nf_b = dummy_shielded_call(
        contract_d,
        vec![StateKey {
            contract: contract_d,
            key: b"x".to_vec(),
        }],
        vec![StateKey {
            contract: contract_d,
            key: b"x".to_vec(),
        }],
        vec![1],
        31,
        None,
        None,
    );
    if let TxKind::Shielded(ref mut s) = nf_b.body.kind {
        s.nullifiers[0] = [30u8; 32];
    }
    assert_eq!(
        partition_parallel_waves(&[nf_a, nf_b]),
        vec![vec![0], vec![1]],
        "shared nullifier across disjoint contracts must serialize across waves"
    );

    // 5. V12 creator-only `init` (0x00000000) with disjoint access list MUST serialize against follow-up calls!
    let mut init_payload = INIT_SELECTOR.to_vec();
    init_payload.extend_from_slice(&[0xAA; 32]);
    let init_tx = dummy_shielded_call(
        contract_c,
        vec![k_other.clone()],
        vec![k_other.clone()],
        init_payload,
        40,
        None,
        None,
    );
    let follow_tx = dummy_shielded_call(
        contract_c,
        vec![k_price.clone()],
        vec![k_price.clone()],
        vec![0x11, 0x22, 0x33, 0x44],
        41,
        None,
        None,
    );
    assert_eq!(
        partition_parallel_waves(&[init_tx, follow_tx]),
        vec![vec![0], vec![1]],
        "V12 0x00000000 init must serialize against all other calls on same contract even with disjoint access lists"
    );

    // 6. Disjoint keys on same contract DO execute concurrently in Wave 0 (confirming parallelism works).
    let p0 = dummy_shielded_call(
        contract_c,
        vec![k_price.clone()],
        vec![k_price.clone()],
        vec![1],
        50,
        None,
        None,
    );
    let p1 = dummy_shielded_call(
        contract_c,
        vec![k_other.clone()],
        vec![k_other.clone()],
        vec![2],
        51,
        None,
        None,
    );
    assert_eq!(
        partition_parallel_waves(&[p0, p1]),
        vec![vec![0, 1]],
        "truly disjoint key-scoped calls must share Wave 0"
    );
}

#[tokio::test]
async fn wave_frontrun_02_fip100_zero_cost_gas_limit_shrinkage_blocked() {
    let val_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let mut cfg = NodeConfig::devnet_default().unwrap();
    cfg.validator_key = val_kp;
    cfg.protocol_schedule = ProtocolSchedule {
        base: ProtocolParams::v12_071_clone_init(),
        upgrades: vec![],
        local_upgrade_signal: None,
    };
    let provider = Arc::new(MemoryStateProvider::new());
    let transfer_base = fixed_base_fee(Operation::ShieldedTransfer).unwrap();

    // Mint 3 spendable shielded notes for Alice (honest), Eve (zero-tip gas_limit shrinker), and Bob (tipper).
    let alice = ShieldedWallet::from_master_seed_with_kem(&[0xA1; 32], KemAlg::MlKem768).unwrap();
    let eve = ShieldedWallet::from_master_seed_with_kem(&[0xE1; 32], KemAlg::MlKem768).unwrap();
    let bob = ShieldedWallet::from_master_seed_with_kem(&[0xB1; 32], KemAlg::MlKem768).unwrap();
    let (n0, e0) = EncryptedNote::seal(
        &alice.payment_address(),
        5_000_000_000_000,
        NATIVE_FORT_ASSET_ID,
        b"a",
    )
    .unwrap();
    let (n1, e1) = EncryptedNote::seal(
        &eve.payment_address(),
        5_000_000_000_000,
        NATIVE_FORT_ASSET_ID,
        b"e",
    )
    .unwrap();
    let (n2, e2) = EncryptedNote::seal(
        &bob.payment_address(),
        5_000_000_000_000,
        NATIVE_FORT_ASSET_ID,
        b"b",
    )
    .unwrap();
    let mut genesis = StateWriteBatch::default();
    genesis.new_notes.push((n0.commitment(), e0));
    genesis.new_notes.push((n1.commitment(), e1));
    genesis.new_notes.push((n2.commitment(), e2));
    provider.commit_batch(genesis).unwrap();

    let node = FortNode::new(cfg, provider.clone(), FortVm::with_v11_defaults().unwrap());

    // 1. Honest Alice submits FIRST with SDK default gas_limit=200_000 and exact transfer_base (0 tip).
    let tx_alice = prove_shielded_transfer(
        &node,
        &provider,
        &alice,
        0,
        n0,
        1_000_000_000,
        transfer_base,
        200_000,
    );
    let h_alice = tx_alice.tx_hash();
    node.submit_tx(tx_alice).unwrap();

    // 2. Attacker Eve submits SECOND with shrunk gas_limit=100_000 and exact transfer_base (0 tip).
    //    Before [WAVE-H01], Eve got priority 50B/100k = 500k > Alice's 50B/200k = 250k and front-ran Alice for FREE!
    let tx_eve = prove_shielded_transfer(
        &node,
        &provider,
        &eve,
        1,
        n1,
        1_000_000_000,
        transfer_base,
        100_000,
    );
    let h_eve = tx_eve.tx_hash();
    node.submit_tx(tx_eve).unwrap();

    // 3. Bob submits THIRD paying a genuine +10B priority tip on gas_limit=200_000.
    let tx_bob = prove_shielded_transfer(
        &node,
        &provider,
        &bob,
        2,
        n2,
        1_000_000_000,
        transfer_base + 10_000_000_000,
        200_000,
    );
    let h_bob = tx_bob.tx_hash();
    node.submit_tx(tx_bob).unwrap();

    let blk = node
        .build_block_proposal(0, 2_000_000_000_000, None, vec![])
        .await
        .unwrap()
        .block;
    let order: Vec<[u8; 32]> = blk.txs.iter().map(|t| t.tx_hash()).collect();

    // Expected canonical order:
    //   [0] Bob   (paid real +10B priority tip -> tip/gas = 50,000)
    //   [1] Alice (0 tip, arrived BEFORE Eve -> strict FIFO!)
    //   [2] Eve   (0 tip, arrived AFTER Alice -> CANNOT front-run via gas_limit shrinkage!)
    assert_eq!(
        order,
        vec![h_bob, h_alice, h_eve],
        "[WAVE-H01] zero-tip gas_limit shrinkage MUST NOT front-run FIFO order, while real priority tips outrank zero-tip txs"
    );
}

#[tokio::test]
async fn wave_frontrun_03_lying_access_list_custody_race_and_serial_equivalence() {
    let val_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let mut cfg = NodeConfig::devnet_default().unwrap();
    cfg.validator_key = val_kp;
    cfg.protocol_schedule = ProtocolSchedule {
        base: ProtocolParams::v12_071_clone_init(),
        upgrades: vec![],
        local_upgrade_signal: None,
    };
    let provider = Arc::new(MemoryStateProvider::new());
    let vm = FortVm::with_defaults().unwrap().for_protocol(12);

    // Deploy CounterContract AND FIP-115 CustodyVault at genesis.
    let counter_wasm = load_counter_wasm();
    let counter_prep = vm.prepare_contract_onchain(&counter_wasm).unwrap();
    let counter_addr = Address([0xA5; 32]);

    let custody_wasm = load_fip115_wasm();
    let custody_prep = vm.prepare_contract_onchain(&custody_wasm).unwrap();
    let custody_addr = Address([0xC5; 32]);

    let alice = ShieldedWallet::from_master_seed_with_kem(&[0xA2; 32], KemAlg::MlKem768).unwrap();
    let eve = ShieldedWallet::from_master_seed_with_kem(&[0xE2; 32], KemAlg::MlKem768).unwrap();
    let mut setup = StateWriteBatch::default();
    setup
        .code
        .insert(counter_prep.code_hash, counter_prep.component_bytes.clone());
    setup.accounts.insert(
        counter_addr,
        Account {
            nonce: 0,
            balance: 0,
            code_hash: Some(counter_prep.code_hash),
            storage_root: [0u8; 32],
        },
    );
    setup
        .code
        .insert(custody_prep.code_hash, custody_prep.component_bytes.clone());
    setup.accounts.insert(
        custody_addr,
        Account {
            nonce: 0,
            balance: 10 * MIN_BUCKET_AMOUNT,
            code_hash: Some(custody_prep.code_hash),
            storage_root: [0u8; 32],
        },
    );

    let mut alice_notes = Vec::new();
    let mut eve_notes = Vec::new();
    for i in 0..4u8 {
        let (na, ea) = EncryptedNote::seal(
            &alice.payment_address(),
            20_000_000_000_000,
            NATIVE_FORT_ASSET_ID,
            &[i],
        )
        .unwrap();
        setup.new_notes.push((na.commitment(), ea));
        alice_notes.push(na);
        let (ne, ee) = EncryptedNote::seal(
            &eve.payment_address(),
            20_000_000_000_000,
            NATIVE_FORT_ASSET_ID,
            &[i + 10],
        )
        .unwrap();
        setup.new_notes.push((ne.commitment(), ee));
        eve_notes.push(ne);
    }
    provider.commit_batch(setup).unwrap();

    let node = FortNode::new(cfg, provider.clone(), vm.clone());
    let call_gas = 600_000u64;
    let call_fee = fixed_base_fee(Operation::ContractCall {
        fuel_limit: call_gas,
    })
    .unwrap();

    // --- Test A: Lying FIP-2930 access-list sneak-into-Wave-0 attack on CounterContract ---
    // Honest Alice declares read/write on `slotA` + `last:slotA` and increments `slotA` by 7.
    // Attacker Eve declares FAKE disjoint `slotB` + `last:slotB` to sneak into Wave 0 alongside Alice,
    // but her payload attempts to mutate Alice's `slotA` by 999!
    let payload_alice = encode_counter_inc(b"slotA", 7);
    let payload_eve_lie = encode_counter_inc(b"slotA", 999);

    let alice_keys = vec![
        StateKey {
            contract: counter_addr,
            key: b"slotA".to_vec(),
        },
        StateKey {
            contract: counter_addr,
            key: b"last:slotA".to_vec(),
        },
    ];
    let eve_fake_keys = vec![
        StateKey {
            contract: counter_addr,
            key: b"slotB".to_vec(),
        },
        StateKey {
            contract: counter_addr,
            key: b"last:slotB".to_vec(),
        },
    ];

    let tx_alice_ok = prove_shielded_contract_call(
        &node,
        &provider,
        &alice,
        0,
        alice_notes[0].clone(),
        counter_addr,
        payload_alice,
        alice_keys.clone(),
        alice_keys,
        0,
        call_fee,
        call_gas,
    );
    let tx_eve_lie = prove_shielded_contract_call(
        &node,
        &provider,
        &eve,
        1,
        eve_notes[0].clone(),
        counter_addr,
        payload_eve_lie,
        eve_fake_keys.clone(),
        eve_fake_keys,
        0,
        call_fee,
        call_gas,
    );

    assert_eq!(
        partition_parallel_waves(&[tx_alice_ok.clone(), tx_eve_lie.clone()]),
        vec![vec![0, 1]]
    );
    let (out_a, batch_a) = execute_block_staged_with_policy(
        node.chain_id(),
        node.genesis_hash(),
        1,
        1_800_000_000_000,
        Address([0x01; 32]),
        &[tx_alice_ok, tx_eve_lie],
        provider.clone(),
        &vm,
        &fort_node::fee::LocalFeeMarket::default(),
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
    assert_eq!(out_a.parallel_waves, 1);
    assert!(
        out_a.receipts[0].success,
        "Honest Alice must succeed: {}",
        out_a.receipts[0].status
    );
    assert!(
        !out_a.receipts[1].success,
        "Lying Wave-0 attacker Eve MUST be trapped by AccessScope::Restricted"
    );
    provider.commit_batch(batch_a).unwrap();
    assert_eq!(
        provider.get_storage(&counter_addr, b"slotA").unwrap(),
        Some(7u64.to_le_bytes().to_vec()),
        "Alice's slotA must hold exact value 7, untouched by Eve's trapped Wave-0 call"
    );

    // --- Test B: FIP-115 Custody Wave-Race Front-Run ---
    let mut res_cmd_1 = vec![0x08];
    res_cmd_1.extend_from_slice(&[0xB1; 32]);
    res_cmd_1.extend_from_slice(&[0x01; 32]);
    res_cmd_1.extend_from_slice(&[0x02; 32]);
    res_cmd_1.extend_from_slice(&(6 * MIN_BUCKET_AMOUNT).to_le_bytes());
    res_cmd_1.extend_from_slice(&500u64.to_le_bytes());

    let mut res_cmd_2 = vec![0x08];
    res_cmd_2.extend_from_slice(&[0xB2; 32]);
    res_cmd_2.extend_from_slice(&[0x03; 32]);
    res_cmd_2.extend_from_slice(&[0x04; 32]);
    res_cmd_2.extend_from_slice(&(6 * MIN_BUCKET_AMOUNT).to_le_bytes());
    res_cmd_2.extend_from_slice(&500u64.to_le_bytes());

    let race_1 = prove_shielded_contract_call(
        &node,
        &provider,
        &alice,
        2,
        alice_notes[1].clone(),
        custody_addr,
        res_cmd_1.clone(),
        vec![StateKey {
            contract: custody_addr,
            key: b"fake1".to_vec(),
        }],
        vec![StateKey {
            contract: custody_addr,
            key: b"fake1".to_vec(),
        }],
        0,
        call_fee,
        call_gas,
    );
    let race_2 = prove_shielded_contract_call(
        &node,
        &provider,
        &eve,
        3,
        eve_notes[1].clone(),
        custody_addr,
        res_cmd_2.clone(),
        vec![StateKey {
            contract: custody_addr,
            key: b"fake2".to_vec(),
        }],
        vec![StateKey {
            contract: custody_addr,
            key: b"fake2".to_vec(),
        }],
        0,
        call_fee,
        call_gas,
    );
    let (out_race, _batch_race) = execute_block_staged_with_policy(
        node.chain_id(),
        node.genesis_hash(),
        2,
        1_800_000_001_000,
        Address([0x01; 32]),
        &[race_1, race_2],
        provider.clone(),
        &vm,
        &fort_node::fee::LocalFeeMarket::default(),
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
    assert!(
        !out_race.receipts[0].success,
        "Restricted call without custody_state_key MUST NOT mutate FIP-115 custody"
    );
    assert!(
        !out_race.receipts[1].success,
        "Restricted call without custody_state_key MUST NOT mutate FIP-115 custody"
    );

    // Now BOTH declare `custody_state_key` (each trying to reserve 6 out of 10 available):
    // Scheduler MUST serialize them into 2 waves so #1 succeeds (6/10) and #2 fails cleanly (only 4 free)!
    let ckey = StateKey {
        contract: custody_addr,
        key: custody_state_key(&custody_addr).to_vec(),
    };
    let ser_1 = prove_shielded_contract_call(
        &node,
        &provider,
        &alice,
        4,
        alice_notes[2].clone(),
        custody_addr,
        res_cmd_1,
        vec![ckey.clone()],
        vec![ckey.clone()],
        0,
        call_fee,
        call_gas,
    );
    let ser_2 = prove_shielded_contract_call(
        &node,
        &provider,
        &eve,
        5,
        eve_notes[2].clone(),
        custody_addr,
        res_cmd_2,
        vec![ckey.clone()],
        vec![ckey.clone()],
        0,
        call_fee,
        call_gas,
    );
    let (out_ser, batch_ser) = execute_block_staged_with_policy(
        node.chain_id(),
        node.genesis_hash(),
        2,
        1_800_000_001_000,
        Address([0x01; 32]),
        &[ser_1, ser_2],
        provider.clone(),
        &vm,
        &fort_node::fee::LocalFeeMarket::default(),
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
    assert_eq!(
        out_ser.parallel_waves, 2,
        "FIP-115 custody mutations MUST serialize across 2 waves"
    );
    assert!(
        out_ser.receipts[0].success,
        "First serialized reserve(6) must succeed: {}",
        out_ser.receipts[0].status
    );
    assert!(
        !out_ser.receipts[1].success,
        "Second serialized reserve(6) must fail cleanly (only 4 free left)"
    );
    provider.commit_batch(batch_ser).unwrap();
    assert_eq!(
        provider
            .get_custody_state(&custody_addr)
            .unwrap()
            .unwrap()
            .reserved_total,
        6 * MIN_BUCKET_AMOUNT,
        "Exact FIP-115 reserved_total preserved with zero double-allocation"
    );

    // --- Test C: Deterministic Wave vs Sequential Equivalence on Conflicting Counter Writes ---
    // Alice adds +10 to `slotA` (7 -> 17), Eve adds +25 to `slotA` (17 -> 42) in ONE block:
    let tx_inc_a = prove_shielded_contract_call(
        &node,
        &provider,
        &alice,
        6,
        alice_notes[3].clone(),
        counter_addr,
        encode_counter_inc(b"slotA", 10),
        vec![],
        vec![],
        0,
        call_fee,
        call_gas,
    );
    let tx_inc_e = prove_shielded_contract_call(
        &node,
        &provider,
        &eve,
        7,
        eve_notes[3].clone(),
        counter_addr,
        encode_counter_inc(b"slotA", 25),
        vec![],
        vec![],
        0,
        call_fee,
        call_gas,
    );
    let (out_inc, batch_inc) = execute_block_staged_with_policy(
        node.chain_id(),
        node.genesis_hash(),
        3,
        1_800_000_002_000,
        Address([0x01; 32]),
        &[tx_inc_a, tx_inc_e],
        provider.clone(),
        &vm,
        &fort_node::fee::LocalFeeMarket::default(),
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
    assert_eq!(out_inc.parallel_waves, 2);
    assert!(out_inc.receipts[0].success && out_inc.receipts[1].success);
    assert_eq!(out_inc.receipts[0].output, 17u64.to_le_bytes().to_vec());
    assert_eq!(out_inc.receipts[1].output, 42u64.to_le_bytes().to_vec());
    provider.commit_batch(batch_inc).unwrap();
    assert_eq!(
        provider.get_storage(&counter_addr, b"slotA").unwrap(),
        Some(42u64.to_le_bytes().to_vec()),
        "Conflicting unrestricted writes must serialize and produce exact sequential final value 42"
    );
}
