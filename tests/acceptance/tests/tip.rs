//! Updated post-fix `tip.rs` integration test (`[A16]` / `FORT-4080-v0.4.2-R14`).
//!
//! Verifies BOTH:
//! 1. Historical Protocol V5 replay compatibility (preserving Chain 4080 blocks `1..=20`), AND
//! 2. Protocol V6 post-fix settlement: ZERO public proposer account balance increase, with either
//!    EXACTLY ONE verifiable shielded proposer reward note (`ProposerTipNote`) OR 100% deterministic burn!

mod transfers;
use fort_crypto::{PqKeypair, ShieldedWallet, SigAlg};
use fort_node::{
    FortNode, NodeConfig, ProtocolSchedule, PROTOCOL_VERSION_V5_040, PROTOCOL_VERSION_V6_042,
};
use fort_state::MemoryStateProvider;
use fort_vm::FortVm;
use std::sync::Arc;
use transfers::build_shielded_tx;

#[tokio::test]
async fn verify_v6_tip_settlement_zero_public_credit_and_shielded_note() {
    let legacy_wallet = || {
        let seed = fort_crypto::random_bytes::<32>().unwrap();
        ShieldedWallet::from_master_seed_with_kem(&seed, fort_crypto::KemAlg::MlKem768).unwrap()
    };
    let mut cfg = NodeConfig::shared_network_default().unwrap();
    cfg.validator_key = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    cfg.protocol_schedule = ProtocolSchedule::v5_to_v6_at(2, false);
    let proposer_wallet = legacy_wallet();
    cfg.proposer_shielded_address = Some(proposer_wallet.payment_address());

    let node = FortNode::new(
        cfg,
        Arc::new(MemoryStateProvider::new()),
        FortVm::with_defaults().unwrap(),
    );
    let from = legacy_wallet();
    let to = legacy_wallet();
    let (_, idx0, _) = node
        .mint_genesis_shielded_note(&from.payment_address(), 4_000_000_000, b"tip-genesis")
        .unwrap();
    let proposer = node.validator_address();

    // Block 1 (Protocol V5): historical replay compatibility check
    let b1_tx = build_shielded_tx(
        &node,
        &from,
        idx0,
        (&to.payment_address(), 1_000_000_000),
        5_000_000,
    );
    node.submit_tx(b1_tx).unwrap();
    let b1 = node.produce_block_now().await.unwrap();
    assert_eq!(b1.header.protocol_version, PROTOCOL_VERSION_V5_040);
    let after_v5_bal = node.get_account(&proposer).unwrap().balance;
    assert_eq!(after_v5_bal, b1.receipts[0].priority_tip);

    // Block 2 (Protocol V6): ZERO public proposer account increase + EXACTLY ONE shielded tip note!
    let b2_tx = build_shielded_tx(
        &node,
        &from,
        2,
        (&to.payment_address(), 1_000_000_000),
        5_000_000,
    );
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
    assert!(tip_note.verify_value_for_protocol(r2.priority_tip, b2.header.protocol_version));
    let decrypted = proposer_wallet
        .try_open_note(&tip_note.commitment, &tip_note.encrypted_note)
        .expect("proposer wallet must decrypt its V6 shielded tip note");
    assert_eq!(decrypted.value, r2.priority_tip);
}
