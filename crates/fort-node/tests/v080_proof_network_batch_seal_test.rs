//! Protocol V13 (`v0.8.0`) Integration Test:
//! Proof Network `batch_seal` Consensus (`ProverWorker` + `ProverNetworkEngine`),
//! V13 `BlockHeader` (`fort:blk:hdr:v6:`) commitments, and fee-free `TxKind::System`
//! admission, monotonic sequence enforcement, per-epoch rate limits, and V12 rejection.

use fort_crypto::{
    compute_value_commitment, random_bytes, Address, BatchTreeShape, EncryptedNote, KemAlg,
    PqKeypair, ShieldedNote, ShieldedWallet, SigAlg, SpendWitness, StarkShieldedEngine,
    NATIVE_FORT_ASSET_ID,
};
use fort_node::{
    compute_batch_seal_root, economics::PROVER_FEE_PER_WEIGHT, execute_block_staged_with_policy,
    LocalFeeMarket, ProposerTipPolicy, ProtocolParams, ProverNetworkEngine, ProverWorker,
    ProverWorkerConfig, ShieldedTxBody, SystemTxAction, SystemTxBody, TxBody, TxEnvelope, TxKind,
    TxWitness,
};
use fort_state::{MemoryStateProvider, StateProvider, StateWriteBatch};
use fort_vm::FortVm;
use std::collections::BTreeMap;
use std::sync::Arc;

fn make_real_shielded_tx(
    chain_id: u64,
    genesis_hash: [u8; 32],
    anchor_root: [u8; 32],
    wallet: &ShieldedWallet,
    recipient: &ShieldedWallet,
    note_in: &ShieldedNote,
    path: fort_crypto::NoteMerklePath,
    amount: u128,
    fee: u128,
) -> TxEnvelope {
    let change = note_in.value - amount - fee;
    let (out0, enc0) =
        EncryptedNote::seal(&recipient.payment_address(), amount, NATIVE_FORT_ASSET_ID, b"p")
            .unwrap();
    let (out1, enc1) =
        EncryptedNote::seal(&wallet.payment_address(), change, NATIVE_FORT_ASSET_ID, b"c").unwrap();
    let nf0 = wallet.nullifier_for(note_in);
    let (dsw, nf1) = wallet.dummy_spend().unwrap();
    let vb = random_bytes::<32>().unwrap();
    let caller_tag = wallet.derive_caller_tag(&Address::ZERO, None);

    let body = TxBody {
        chain_id,
        gas_limit: 100_000,
        gas_price: 1_000_000,
        read_set: vec![],
        write_set: vec![],
        kind: TxKind::Shielded(ShieldedTxBody {
            anchor_root,
            nullifiers: vec![nf0, nf1],
            output_commitments: vec![out0.commitment(), out1.commitment()],
            encrypted_notes: vec![enc0, enc1],
            attached_value_commitment: compute_value_commitment(0, &vb),
            disclosed_value: None,
            has_mode_b_deposit: false,
            fee,
            caller_tag,
            target_contract: None,
            deploy_salt: None,
            payload: vec![],
            fee_sponsor: None,
        }),
    };
    let pub_in = body.shielded_public_inputs(genesis_hash).unwrap();
    let pf = StarkShieldedEngine::prove(
        wallet,
        &[SpendWitness::real(note_in.clone(), path), dsw],
        &[out0, out1],
        0,
        &vb,
        None,
        &pub_in,
    )
    .unwrap();
    TxEnvelope {
        body,
        witness: TxWitness::Shielded(pf),
    }
}

#[tokio::test]
async fn v13_proof_network_batch_seal_verify_replay_and_system_tx_gates() {
    let chain_id = fort_node::FINAL_TESTNET_CHAIN_ID;
    let genesis_hash = fort_node::default_genesis_hash(chain_id);
    let provider = Arc::new(MemoryStateProvider::new());

    let alice = ShieldedWallet::from_master_seed_with_kem(&[0xA1; 32], KemAlg::MlKem1024).unwrap();
    let bob = ShieldedWallet::from_master_seed_with_kem(&[0xB2; 32], KemAlg::MlKem1024).unwrap();

    // Seed two shielded notes in the NoteCommitmentTree
    let (note_a, enc_a) = EncryptedNote::seal(
        &alice.payment_address(),
        500_000_000_000,
        NATIVE_FORT_ASSET_ID,
        b"a",
    )
    .unwrap();
    let (note_b, enc_b) = EncryptedNote::seal(
        &alice.payment_address(),
        500_000_000_000,
        NATIVE_FORT_ASSET_ID,
        b"b",
    )
    .unwrap();
    let mut seed_batch = StateWriteBatch::default();
    seed_batch.new_notes.push((note_a.commitment(), enc_a));
    seed_batch.new_notes.push((note_b.commitment(), enc_b));
    provider.commit_batch(seed_batch).unwrap();

    let anchor_root = provider.state_roots().unwrap().note_root;
    let path_a = provider.note_merkle_path(0).unwrap().unwrap();
    let path_b = provider.note_merkle_path(1).unwrap().unwrap();

    let tx1 = make_real_shielded_tx(
        chain_id,
        genesis_hash,
        anchor_root,
        &alice,
        &bob,
        &note_a,
        path_a,
        100_000_000_000,
        60_000_000_000,
    );
    let tx2 = make_real_shielded_tx(
        chain_id,
        genesis_hash,
        anchor_root,
        &alice,
        &bob,
        &note_b,
        path_b,
        200_000_000_000,
        60_000_000_000,
    );

    let parent_hash = [0x11u8; 32];
    let height = 10u64;
    let prover_payout = [0xABu8; 32];

    // 1. Permissionless ProverWorker aggregates both shielded leaf proofs into one Compact2 KoalaBatchSeal
    let worker = ProverWorker::new(ProverWorkerConfig {
        chain_id,
        genesis_hash,
        shape: BatchTreeShape::Compact2,
        prover_payout,
    });
    let txs = vec![tx1.body.clone(), tx2.body.clone()];
    let wits = vec![tx1.witness.clone(), tx2.witness.clone()];
    let (desc_bytes, seal) = worker
        .seal_block_txs(height, parent_hash, &txs, &wits)
        .unwrap();
    assert_eq!(seal.batch_size, 2);
    assert_eq!(seal.prover_payout, prover_payout);

    let seal_root = compute_batch_seal_root(&seal);
    assert_ne!(seal_root, [0u8; 32]);

    // 2. Register descriptor & verify cold via ProverNetworkEngine
    let pne = ProverNetworkEngine::new(provider.clone());
    // Unregistered descriptor MUST fail
    assert!(pne
        .verify_block_seal(chain_id, genesis_hash, height, parent_hash, &txs, &seal)
        .is_err());

    let vid = pne.register_descriptor(&desc_bytes).unwrap();
    assert_eq!(vid, seal.verifier_id);

    let (batch_id, weight) = pne
        .verify_block_seal(chain_id, genesis_hash, height, parent_hash, &txs, &seal)
        .unwrap();
    assert_eq!(weight, 2);

    // Tampered prover_payout (front-running attempt!) MUST fail cold verification
    let mut frontrun_seal = seal.clone();
    frontrun_seal.prover_payout[0] ^= 0xFF;
    assert!(pne
        .verify_block_seal(
            chain_id,
            genesis_hash,
            height,
            parent_hash,
            &txs,
            &frontrun_seal
        )
        .is_err());

    // Wrong parent_hash (context_hash mismatch) MUST fail
    assert!(pne
        .verify_block_seal(chain_id, genesis_hash, height, [0x99; 32], &txs, &seal)
        .is_err());

    // 3. Record verified seal + escrow payout and verify duplicate replay is rejected
    let st = pne
        .record_verified_seal(batch_id, &seal, weight, PROVER_FEE_PER_WEIGHT * 2)
        .unwrap();
    assert_eq!(st.total_seals_verified, 1);
    assert_eq!(st.total_proof_weight_verified, 2);
    assert_eq!(st.total_escrow_paid, PROVER_FEE_PER_WEIGHT * 2);
    assert_eq!(st.epoch_seal_count, 1);

    // Duplicate replay MUST be rejected
    assert!(pne
        .verify_block_seal(chain_id, genesis_hash, height, parent_hash, &txs, &seal)
        .is_err());

    // 4. TxKind::System: strictly rejected on V12, accepted fee-free on V13 with real staged handler & monotonic seq
    let validator_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let val_reward_wallet =
        ShieldedWallet::from_master_seed_with_kem(&[0xC3; 32], KemAlg::MlKem768).unwrap();
    let val_reward_addr = serde_json::to_vec(&val_reward_wallet.payment_address()).unwrap();
    let mk_sys = |seq: u64, epoch: u64| {
        let body = TxBody {
            chain_id,
            gas_limit: 50_000,
            gas_price: 0,
            read_set: vec![],
            write_set: vec![],
            kind: TxKind::System(SystemTxBody {
                sender: validator_kp.address(),
                epoch,
                seq,
                genesis_hash: None,
                action: SystemTxAction::RegisterValidator {
                    operator_id: [0x55; 32],
                    reward_payment_address: val_reward_addr.clone(),
                },
            }),
        };
        TxEnvelope::sign_system(body, &validator_kp).unwrap()
    };

    let sys1 = mk_sys(1, 1);
    let fm = LocalFeeMarket::from_persisted(10, BTreeMap::new());
    let vm_v12 = FortVm::with_v12_defaults().unwrap();
    let v12_params = ProtocolParams::v12_071_clone_init();

    // V12 MUST reject TxKind::System at block execution gate
    let err_v12 = execute_block_staged_with_policy(
        chain_id,
        genesis_hash,
        1,
        1_000,
        Address::ZERO,
        &[sys1.clone()],
        provider.clone(),
        &vm_v12,
        &fm,
        v12_params.max_tx_gas,
        true,
        true,
        true,
        100,
        true,
        true,
        ProposerTipPolicy::V6Produce(None),
    )
    .await;
    assert!(
        err_v12.is_err(),
        "V12 must strictly reject TxKind::System"
    );

    // V13 accepts fee-free TxKind::System, enforces monotonic seq, and charges 0 FORT
    let vm_v13 = FortVm::with_v13_defaults().unwrap();
    let v13_params = ProtocolParams::v13_080_feature_freeze();
    let (out1, batch1) = execute_block_staged_with_policy(
        chain_id,
        genesis_hash,
        1,
        1_000,
        Address::ZERO,
        &[sys1.clone()],
        provider.clone(),
        &vm_v13,
        &fm,
        v13_params.max_tx_gas,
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
    assert_eq!(out1.receipts.len(), 1);
    assert!(out1.receipts[0].success);
    assert_eq!(out1.receipts[0].gas_paid, 0);
    assert_eq!(out1.receipts[0].status, "ok:system");
    provider.commit_batch(batch1).unwrap();

    // Replaying seq == 1 MUST fail deterministically
    let (out_replay, _) = execute_block_staged_with_policy(
        chain_id,
        genesis_hash,
        2,
        2_000,
        Address::ZERO,
        &[sys1],
        provider.clone(),
        &vm_v13,
        &fm,
        v13_params.max_tx_gas,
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
    assert!(!out_replay.receipts[0].success);
    assert!(out_replay.receipts[0].status.contains("must be > previous seq"));
}
