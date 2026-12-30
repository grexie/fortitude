//! Fortitude v0.7.1 (Protocol V12) End-to-End Verification Suite:
//! - `[H-1]` Reverting `FIP-115` `attached_value > 0` rejected at preflight AND stripped by `produce_block`
//! - `[M-2]` `effective_base_fee_for` returns `1_000_000` under V11/V12 (`FIP-100`)
//! - Reserved `0x00000000` `INIT_SELECTOR` (never SHA3-hashed)
//! - `FORTDEP1` creator-only `0x00000000` init (front-run & double-init blocked at admission + execution)
//! - `FORTCLN1` code-copy deploy from existing contract address (no bytecode re-upload, creator-only init)

use fort_crypto::{
    compute_value_commitment, fip4_selector, random_bytes, Address, EncryptedNote, PqKeypair,
    ShieldedNote, ShieldedPublicInputs, ShieldedWallet, SpendWitness, StarkShieldedEngine,
    INIT_SELECTOR, NATIVE_FORT_ASSET_ID,
};
use fort_node::{
    BftVote, BftVoteType, Block, FortNode, NodeConfig, ProtocolParams, ProtocolSchedule,
    QuorumCertificate, ShieldedTxBody, TxBody, TxEnvelope, TxKind, TxWitness,
};
use fort_state::MemoryStateProvider;
use fort_vm::FortVm;
use std::sync::Arc;

const SIMPLE_FORLICA: &str = r#"
pragma forlica ^0.1.0;

contract CounterInit {
    uint64 public value;
    tag32 public owner;

    constructor(uint64 initial) {
        owner = msg.sender;
        value = initial;
    }

    function bump(uint64 delta) external returns (uint64) {
        value = value + delta;
        return value;
    }
}
"#;

fn v12_node_config() -> (NodeConfig, PqKeypair) {
    let mut cfg = NodeConfig::devnet_default().unwrap();
    let val_kp = cfg.validator_key.clone();
    cfg.trusted_validators = vec![val_kp.address()];
    cfg.protocol_schedule = ProtocolSchedule {
        base: ProtocolParams::v12_071_clone_init(),
        upgrades: vec![],
        local_upgrade_signal: None,
    };
    (cfg, val_kp)
}

async fn commit_v12_block(node: &FortNode, val_kp: &PqKeypair, ts_ms: u64) -> Block {
    let staged = node
        .build_block_proposal(0, ts_ms, None, vec![])
        .await
        .expect("build V12 BFT block");
    let blk = staged.block.clone();
    let vote = BftVote::sign(
        node.chain_id(),
        node.genesis_hash(),
        blk.header.protocol_version,
        blk.header.height,
        0,
        BftVoteType::Commit,
        blk.header.block_hash(),
        blk.header.timestamp_ms,
        staged.roots,
        staged.manifest_hash,
        None,
        val_kp,
    )
    .unwrap();
    node.commit_finalized_block(staged, QuorumCertificate::from_votes(&[vote]).unwrap())
        .await
        .expect("commit V12 BFT block");
    blk
}

fn prove_shielded(
    node: &FortNode,
    wallet: &ShieldedWallet,
    in_note: ShieldedNote,
    leaf_idx: u64,
    fee: u128,
    gas_limit: u64,
    target_contract: Option<Address>,
    deploy_salt: Option<[u8; 32]>,
    payload: Vec<u8>,
    disclosed_value: Option<u128>,
) -> TxEnvelope {
    let attached = disclosed_value.unwrap_or(0);
    let change = in_note.value - fee - attached;
    let path = node.note_merkle_path(leaf_idx).unwrap().unwrap();
    let anchor_root = path.compute_root(&in_note.commitment());

    let (out0, enc0) = if change > 0 {
        EncryptedNote::seal(
            &wallet.payment_address(),
            change,
            NATIVE_FORT_ASSET_ID,
            b"chg",
        )
        .unwrap()
    } else {
        let decoy_w = ShieldedWallet::from_master_seed_with_kem(
            &[0xD1; 32],
            fort_crypto::KemAlg::MlKem768,
        )
        .unwrap();
        EncryptedNote::seal(&decoy_w.payment_address(), 0, NATIVE_FORT_ASSET_ID, &[]).unwrap()
    };
    let decoy_w1 =
        ShieldedWallet::from_master_seed_with_kem(&[0xD2; 32], fort_crypto::KemAlg::MlKem768)
            .unwrap();
    let (out1, enc1) =
        EncryptedNote::seal(&decoy_w1.payment_address(), 0, NATIVE_FORT_ASSET_ID, &[]).unwrap();
    let (dummy_spend, nf1) = wallet.dummy_spend().unwrap();
    let val_blind = random_bytes::<32>().unwrap();
    let val_cm = compute_value_commitment(attached, &val_blind);
    let target_for_tag = target_contract.unwrap_or(Address::ZERO);
    let caller_tag = wallet.derive_caller_tag(&target_for_tag, None);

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
            disclosed_value,
            fee,
            caller_tag,
            target_contract,
            deploy_salt,
            payload,
            fee_sponsor: None,
            has_mode_b_deposit: false,
        }),
    };
    let pub_in: ShieldedPublicInputs = body
        .shielded_public_inputs_for_protocol(node.genesis_hash(), 12)
        .expect("public inputs");
    let proof = StarkShieldedEngine::prove_for_protocol(
        wallet,
        &[SpendWitness::real(in_note, path), dummy_spend],
        &[out0, out1],
        attached,
        &val_blind,
        None,
        &pub_in,
        12,
    )
    .expect("prove KoalaBear STARK");
    TxEnvelope {
        body,
        witness: TxWitness::Shielded(proof),
    }
}

#[tokio::test]
async fn v071_v12_reserved_init_opcode_creator_gate_clone_deploy_and_h1_preflight() {
    // 0. Reserved init opcode is 0x00000000 (never SHA3-hashed)
    assert_eq!(INIT_SELECTOR, [0, 0, 0, 0]);
    assert_eq!(fip4_selector("init()"), [0, 0, 0, 0]);
    assert_eq!(fip4_selector("init(uint64)"), [0, 0, 0, 0]);
    assert_eq!(fip4_selector("init(string,string,u8)"), [0, 0, 0, 0]);

    let compiled = forc::compile_for(SIMPLE_FORLICA, None, forc::StorageTarget::Slots).unwrap();
    let ctor_entry = compiled
        .abi
        .entries
        .iter()
        .find(|e| e.kind == "constructor")
        .expect("constructor ABI entry");
    assert_eq!(ctor_entry.selector, "0x00000000");

    let provider = Arc::new(MemoryStateProvider::new());
    let (cfg, val_kp) = v12_node_config();
    let node = FortNode::new(cfg, provider, FortVm::with_defaults().unwrap());
    assert_eq!(node.effective_base_fee_for(None), 1_000_000);
    let mut ts_ms = 1_798_300_000_000u64;

    let alice =
        ShieldedWallet::from_master_seed_with_kem(&[0xA1; 32], fort_crypto::KemAlg::MlKem768)
            .unwrap();
    let bob =
        ShieldedWallet::from_master_seed_with_kem(&[0xB1; 32], fort_crypto::KemAlg::MlKem768)
            .unwrap();
    let (a0, al0, _) = node
        .mint_genesis_shielded_note(&alice.payment_address(), 10_000_000_000_000_000, b"a0")
        .unwrap();
    let (a1, al1, _) = node
        .mint_genesis_shielded_note(&alice.payment_address(), 10_000_000_000_000_000, b"a1")
        .unwrap();
    let (a2, al2, _) = node
        .mint_genesis_shielded_note(&alice.payment_address(), 10_000_000_000_000_000, b"a2")
        .unwrap();
    let (b0, bl0, _) = node
        .mint_genesis_shielded_note(&bob.payment_address(), 10_000_000_000_000_000, b"b0")
        .unwrap();
    let (b1, bl1, _) = node
        .mint_genesis_shielded_note(&bob.payment_address(), 10_000_000_000_000_000, b"b1")
        .unwrap();
    let (b2, bl2, _) = node
        .mint_genesis_shielded_note(&bob.payment_address(), 10_000_000_000_000_000, b"b2")
        .unwrap();

    // 1. Alice deploys CounterInit via FORTDEP1 creator-locked envelope
    let vm = FortVm::with_v12_defaults().unwrap();
    let prepared = vm.prepare_contract_onchain(&compiled.solid_bytes).unwrap();
    let salt1 = [0x11u8; 32];
    let alice_deploy_tag = alice.derive_caller_tag(&Address::ZERO, None);
    let addr1 = Address::derive_contract(&alice_deploy_tag, &salt1, &prepared.code_hash);
    let alice_creator_tag = alice.derive_caller_tag(&addr1, None);

    let mut env_payload = Vec::with_capacity(40 + compiled.solid_bytes.len());
    env_payload.extend_from_slice(b"FORTDEP1");
    env_payload.extend_from_slice(&alice_creator_tag);
    env_payload.extend_from_slice(&compiled.solid_bytes);

    let deploy_fee = 250_000_000_000u128 + (env_payload.len() as u128) * 1_000_000;
    let deploy_tx = prove_shielded(
        &node,
        &alice,
        a0,
        al0,
        deploy_fee,
        2_000_000,
        None,
        Some(salt1),
        env_payload,
        None,
    );
    node.submit_tx(deploy_tx).unwrap();
    ts_ms += 1000;
    let blk1 = commit_v12_block(&node, &val_kp, ts_ms).await;
    assert!(blk1.receipts[0].success, "deploy failed: {:?}", blk1.receipts[0]);
    assert_eq!(blk1.receipts[0].deployed_contract, Some(addr1));

    // 2. Bob tries to front-run init(42) with opcode 0x00000000 -> BLOCKED at admission!
    let mut init_42 = INIT_SELECTOR.to_vec();
    init_42.extend_from_slice(&42u64.to_le_bytes());
    let bob_frontrun = prove_shielded(
        &node,
        &bob,
        b0.clone(),
        bl0,
        400_000_000_000,
        400_000,
        Some(addr1),
        None,
        init_42.clone(),
        None,
    );
    let err = node.submit_tx(bob_frontrun).unwrap_err();
    assert!(
        err.to_string().contains("init (0x00000000) restricted to contract creator"),
        "unexpected error: {err}"
    );

    // 3. Alice (creator) calls init(42) with opcode 0x00000000 -> SUCCEEDS & unlocks!
    let alice_init = prove_shielded(
        &node,
        &alice,
        a1,
        al1,
        400_000_000_000,
        400_000,
        Some(addr1),
        None,
        init_42.clone(),
        None,
    );
    node.submit_tx(alice_init).unwrap();
    ts_ms += 1000;
    let blk2 = commit_v12_block(&node, &val_kp, ts_ms).await;
    assert!(blk2.receipts[0].success, "creator init failed: {:?}", blk2.receipts[0]);

    // 4. Calling 0x00000000 again is blocked at host level!
    let bob_reinit = prove_shielded(
        &node,
        &bob,
        b0.clone(),
        bl0,
        400_000_000_000,
        400_000,
        Some(addr1),
        None,
        init_42,
        None,
    );
    let err_reinit = node.submit_tx(bob_reinit).unwrap_err();
    assert!(
        err_reinit.to_string().contains("not awaiting creator initialization"),
        "unexpected reinit error: {err_reinit}"
    );

    // 5. [H-1] Reverting FIP-115 attached_value > 0 call is rejected at preflight AND stripped by produce_block!
    let mut bump_payload = fip4_selector("bump(u64)").to_vec();
    bump_payload.extend_from_slice(&5u64.to_le_bytes());
    let unaccepted_attached = prove_shielded(
        &node,
        &alice,
        a2.clone(),
        al2,
        400_000_000_000,
        400_000,
        Some(addr1),
        None,
        bump_payload.clone(),
        Some(1_000_000_000),
    );
    let preflight_err = node
        .preflight_attached_value_call(&unaccepted_attached)
        .await
        .unwrap_err();
    assert!(
        preflight_err.to_string().contains("accept-custody"),
        "expected accept-custody preflight rejection, got: {preflight_err}"
    );
    node.submit_tx(unaccepted_attached).unwrap();
    ts_ms += 1000;
    let blk_stripped = commit_v12_block(&node, &val_kp, ts_ms).await;
    assert_eq!(
        blk_stripped.txs.len(),
        0,
        "zero-gas reverting attached-value tx must be stripped from honest block"
    );

    // 6. Bob clones code from Alice's deployed address via FORTCLN1 (72 bytes, zero bytecode upload!)
    let salt2 = [0x22u8; 32];
    let bob_deploy_tag = bob.derive_caller_tag(&Address::ZERO, None);
    let addr2 = Address::derive_contract(&bob_deploy_tag, &salt2, &prepared.code_hash);
    let bob_creator_tag = bob.derive_caller_tag(&addr2, None);
    let mut clone_payload = Vec::with_capacity(72);
    clone_payload.extend_from_slice(b"FORTCLN1");
    clone_payload.extend_from_slice(&addr1.0);
    clone_payload.extend_from_slice(&bob_creator_tag);
    assert_eq!(clone_payload.len(), 72);

    let clone_fee = 250_000_000_000u128 + 72 * 1_000_000;
    let clone_tx = prove_shielded(
        &node,
        &bob,
        b0,
        bl0,
        clone_fee,
        1_000_000,
        None,
        Some(salt2),
        clone_payload,
        None,
    );
    node.submit_tx(clone_tx).unwrap();
    ts_ms += 1000;
    let blk3 = commit_v12_block(&node, &val_kp, ts_ms).await;
    assert!(blk3.receipts[0].success, "FORTCLN1 failed: {:?}", blk3.receipts[0]);
    assert_eq!(blk3.receipts[0].deployed_contract, Some(addr2));

    // Alice tries to call init(99) on Bob's cloned contract -> BLOCKED!
    let mut init_99 = INIT_SELECTOR.to_vec();
    init_99.extend_from_slice(&99u64.to_le_bytes());
    let alice_hijack = prove_shielded(
        &node,
        &alice,
        a2,
        al2,
        400_000_000_000,
        400_000,
        Some(addr2),
        None,
        init_99.clone(),
        None,
    );
    assert!(node.submit_tx(alice_hijack).is_err());

    // Bob calls init(99) on Bob's cloned contract -> SUCCEEDS!
    let bob_init = prove_shielded(
        &node,
        &bob,
        b1,
        bl1,
        400_000_000_000,
        400_000,
        Some(addr2),
        None,
        init_99,
        None,
    );
    node.submit_tx(bob_init).unwrap();
    ts_ms += 1000;
    let blk4 = commit_v12_block(&node, &val_kp, ts_ms).await;
    assert!(blk4.receipts[0].success, "Bob init on clone failed: {:?}", blk4.receipts[0]);

    // And now Bob can call bump(5) on his initialized clone -> returns 104!
    let bob_bump = prove_shielded(
        &node,
        &bob,
        b2,
        bl2,
        400_000_000_000,
        400_000,
        Some(addr2),
        None,
        bump_payload,
        None,
    );
    node.submit_tx(bob_bump).unwrap();
    ts_ms += 1000;
    let blk5 = commit_v12_block(&node, &val_kp, ts_ms).await;
    assert!(blk5.receipts[0].success);
    assert_eq!(blk5.receipts[0].output, 104u64.to_le_bytes().to_vec());
}
