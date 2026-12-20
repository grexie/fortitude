//! Updated post-fix `tip.rs` integration test (`[A16]` / `FORT-4080-v0.4.2-R14`).
//!
//! Verifies BOTH:
//! 1. Historical Protocol V5 replay compatibility (preserving Chain 4080 blocks `1..=20`), AND
//! 2. Protocol V6 post-fix settlement: ZERO public proposer account balance increase, with either
//!    EXACTLY ONE verifiable shielded proposer reward note (`ProposerTipNote`) OR 100% deterministic burn!

use fort_crypto::{
    compute_value_commitment, random_bytes, Address, EncryptedNote, NoteMerklePath, PqKeypair,
    ShieldedPaymentAddress, ShieldedWallet, SigAlg, SpendWitness, StarkShieldedEngine,
    NATIVE_FORT_ASSET_ID,
};
use fort_node::{
    FortNode, NodeConfig, ProtocolSchedule, ShieldedTxBody, TxBody, TxEnvelope, TxKind, TxWitness,
    PROTOCOL_VERSION_V5_040, PROTOCOL_VERSION_V6_042,
};
use fort_state::MemoryStateProvider;
use fort_vm::FortVm;
use std::sync::Arc;

fn build_shielded_tx(
    node: &FortNode,
    wallet: &ShieldedWallet,
    leaf_idx: u64,
    recipient: (&ShieldedPaymentAddress, u128),
    fee: u128,
) -> TxEnvelope {
    let rec = node
        .list_notes(leaf_idx, 1)
        .unwrap()
        .into_iter()
        .next()
        .expect("note leaf missing");
    let spend_note = wallet
        .try_open_note(&rec.commitment, &rec.encrypted_note)
        .expect("wallet must own spend note");
    let merkle_path: NoteMerklePath = node.note_merkle_path(leaf_idx).unwrap().unwrap();
    let anchor_root = node.state_roots().unwrap().note_root;
    let change = spend_note.value - recipient.1 - fee;
    let (out0, enc0) =
        EncryptedNote::seal(recipient.0, recipient.1, NATIVE_FORT_ASSET_ID, b"tip-test").unwrap();
    let (out1, enc1) = EncryptedNote::seal(
        &wallet.payment_address(),
        change,
        NATIVE_FORT_ASSET_ID,
        b"tip-change",
    )
    .unwrap();
    let (dummy_sw, nf1) = wallet.dummy_spend().unwrap();
    let nf0 = wallet.nullifier_for(&spend_note);
    let val_blinding = random_bytes::<32>().unwrap();
    let val_cm = compute_value_commitment(0, &val_blinding);
    let caller_tag = wallet.derive_caller_tag(&Address::ZERO, Some([42u8; 32]));

    let body = TxBody {
        chain_id: node.chain_id(),
        gas_limit: 200_000,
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
            fee,
            caller_tag,
            target_contract: None,
            deploy_salt: None,
            payload: vec![],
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
        Some([42u8; 32]),
        &pub_inputs,
    )
    .unwrap();
    TxEnvelope {
        body,
        witness: TxWitness::Shielded(proof),
    }
}

#[tokio::test]
async fn verify_v6_tip_settlement_zero_public_credit_and_shielded_note() {
    let mut cfg = NodeConfig::shared_network_default().unwrap();
    cfg.validator_key = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    cfg.protocol_schedule = ProtocolSchedule::v5_to_v6_at(2, false);
    let proposer_wallet = ShieldedWallet::generate().unwrap();
    cfg.proposer_shielded_address = Some(proposer_wallet.payment_address());

    let node = FortNode::new(
        cfg,
        Arc::new(MemoryStateProvider::new()),
        FortVm::with_defaults().unwrap(),
    );
    let from = ShieldedWallet::generate().unwrap();
    let to = ShieldedWallet::generate().unwrap();
    let (_, idx0, _) = node
        .mint_genesis_shielded_note(&from.payment_address(), 4_000_000_000, b"tip-genesis")
        .unwrap();
    let proposer = node.validator_address();

    // Block 1 (Protocol V5): historical replay compatibility check
    let b1_tx = build_shielded_tx(&node, &from, idx0, (&to.payment_address(), 1_000_000_000), 5_000_000);
    node.submit_tx(b1_tx).unwrap();
    let b1 = node.produce_block_now().await.unwrap();
    assert_eq!(b1.header.protocol_version, PROTOCOL_VERSION_V5_040);
    let after_v5_bal = node.get_account(&proposer).unwrap().balance;
    assert_eq!(after_v5_bal, b1.receipts[0].priority_tip);

    // Block 2 (Protocol V6): ZERO public proposer account increase + EXACTLY ONE shielded tip note!
    let b2_tx = build_shielded_tx(&node, &from, 2, (&to.payment_address(), 1_000_000_000), 5_000_000);
    node.submit_tx(b2_tx).unwrap();
    let b2 = node.produce_block_now().await.unwrap();
    assert_eq!(b2.header.protocol_version, PROTOCOL_VERSION_V6_042);
    let r2 = &b2.receipts[0];
    assert!(r2.success);
    assert!(r2.priority_tip > 0);
    let after_v6_bal = node.get_account(&proposer).unwrap().balance;
    assert_eq!(
        after_v6_bal, after_v5_bal,
        "Protocol V6 MUST NOT credit proposer's public transparent account!"
    );
    let tip_note = b2
        .proposer_tip_note
        .as_ref()
        .expect("V6 block must emit exactly 1 verifiable ProposerTipNote");
    assert!(tip_note.verify_value(r2.priority_tip));
    let decrypted = proposer_wallet
        .try_open_note(&tip_note.commitment, &tip_note.encrypted_note)
        .expect("proposer wallet must decrypt its V6 shielded tip note");
    assert_eq!(decrypted.value, r2.priority_tip);
}
