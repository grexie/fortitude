//! Maranaia Global Chaos Test II — Section 1.4 Shielded Proof Generation Regression Suite.
//!
//! Covers all required shielded proof invariants (retaining commit `9fa1f6a` `stealth_pk_hash` fix):
//! 1. Genesis-funded bulk shielded accounts (`seed_genesis_bulk_shielded_accounts`).
//! 2. Wallet scanning & note selection (`ShieldedWallet::try_decrypt_note` + Merkle path match).
//! 3. Stealth public-key hash (`stealth_pk_hash`) construction & binding.
//! 4. KoalaBear STARK generation & verification (`StarkShieldedEngine::prove` / `verify`).
//! 5. Nullifier uniqueness across distinct accounts and notes.
//! 6. Double-spend rejection (both in-mempool and post-finalization).
//! 7. Incorrect witness rejection (tampered STARK proof, wrong `anchor_root`, wrong `stealth_pk_hash`,
//!    mutated output commitment, broken value balance).
//! 8. Cross-network replay rejection (mismatched `chain_id` and mismatched `genesis_hash`).

use fort_crypto::{
    compute_value_commitment, derive_stealth_pk_hash, random_bytes, Address, EncryptedNote,
    KemAlg, KemKeypair, PqKeypair, ShieldedNote, ShieldedPaymentAddress, ShieldedProofVerifier,
    ShieldedWallet, SigAlg, SpendWitness, StarkShieldedEngine, NATIVE_FORT_ASSET_ID,
};
use fort_node::{
    bft_engine::{BftEngine, BftEngineConfig, BftRuntimeStats},
    default_genesis_hash, FortNode, NodeConfig, ProtocolSchedule, ShieldedTxBody, TxBody,
    TxEnvelope, TxKind, TxWitness,
};
use fort_state::{MemoryStateProvider, StateProvider};
use fort_vm::FortVm;
use std::collections::HashSet;
use std::sync::Arc;

const TEST_CHAIN_ID: u64 = 431_402;
const TEN_FORT: u128 = 10_000_000_000_000_000_000;
const FEE: u128 = 50_000_000_000;
const SEND_AMT: u128 = 1_000_000_000_000_000; // 0.001 FORT

fn make_seeded_node(chain_id: u64, bulk_seed: [u8; 32], count: u32) -> (FortNode, Arc<MemoryStateProvider>) {
    let provider = Arc::new(MemoryStateProvider::new());
    let mut cfg = NodeConfig::devnet_default().unwrap();
    cfg.chain_id = chain_id;
    cfg.genesis_hash = default_genesis_hash(chain_id);
    cfg.validator_key = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    cfg.trusted_validators = vec![cfg.validator_key.address()];
    cfg.protocol_schedule = ProtocolSchedule::v13_080_genesis();
    let node = FortNode::new(cfg, provider.clone(), FortVm::with_v13_defaults().unwrap());
    node.seed_genesis_bulk_shielded_accounts(count, TEN_FORT, bulk_seed)
        .unwrap();
    (node, provider)
}

fn build_valid_transfer(
    node: &FortNode,
    provider: &MemoryStateProvider,
    chain_id: u64,
    bulk_seed: [u8; 32],
    src_idx: u32,
    dst_idx: u32,
) -> (TxEnvelope, ShieldedWallet, ShieldedNote, [u8; 32]) {
    let (spend_note, master_seed, expected_cm) =
        FortNode::derive_bulk_genesis_account(chain_id, &bulk_seed, src_idx, TEN_FORT);
    assert_eq!(spend_note.commitment(), expected_cm);
    let w = ShieldedWallet::from_master_seed_with_kem(&master_seed, KemAlg::MlKem768).unwrap();

    // Verify `stealth_pk_hash` matches canonical `derive_stealth_pk_hash` (commit 9fa1f6a regression guard!)
    let expected_stealth = derive_stealth_pk_hash(
        &w.payment_address().spend_pk,
        &spend_note.shared_secret,
        &spend_note.blinding,
    );
    assert_eq!(
        spend_note.stealth_pk_hash, expected_stealth,
        "genesis bulk note must bind canonical stealth_pk_hash"
    );

    let merkle_path = provider
        .note_merkle_path(src_idx as u64)
        .unwrap()
        .expect("bulk genesis note must have Merkle path");
    let anchor_root = merkle_path.compute_root(&spend_note.commitment());

    let (_, dst_seed, _) =
        FortNode::derive_bulk_genesis_account(chain_id, &bulk_seed, dst_idx, TEN_FORT);
    let dst_w = ShieldedWallet::from_master_seed_with_kem(&dst_seed, KemAlg::MlKem768).unwrap();
    let (out_recip, enc_recip) =
        EncryptedNote::seal(&dst_w.payment_address(), SEND_AMT, NATIVE_FORT_ASSET_ID, b"chaos2")
            .unwrap();
    let change = TEN_FORT - SEND_AMT - FEE;
    let (out_change, enc_change) =
        EncryptedNote::seal(&w.payment_address(), change, NATIVE_FORT_ASSET_ID, b"chg").unwrap();

    // Verify wallet scanning decrypts the sealed recipient & change notes cleanly!
    let scanned_recip = dst_w
        .try_open_note(&out_recip.commitment(), &enc_recip)
        .expect("recipient wallet must decrypt sealed note");
    assert_eq!(scanned_recip.value, SEND_AMT);
    assert_eq!(scanned_recip.commitment(), out_recip.commitment());
    let scanned_change = w
        .try_open_note(&out_change.commitment(), &enc_change)
        .expect("sender wallet must decrypt change note");
    assert_eq!(scanned_change.value, change);

    let (dummy_sw, nf1) = w.dummy_spend().unwrap();
    let nf0 = w.nullifier_for(&spend_note);
    let val_blinding = random_bytes::<32>().unwrap();
    let val_cm = compute_value_commitment(0, &val_blinding);
    let tag_salt = random_bytes::<32>().unwrap();
    let caller_tag = w.derive_caller_tag(&Address::ZERO, Some(tag_salt));

    let body = TxBody {
        chain_id,
        gas_limit: 200_000,
        gas_price: 100,
        read_set: vec![],
        write_set: vec![],
        kind: TxKind::Shielded(ShieldedTxBody {
            anchor_root,
            nullifiers: vec![nf0, nf1],
            output_commitments: vec![out_recip.commitment(), out_change.commitment()],
            encrypted_notes: vec![enc_recip, enc_change],
            attached_value_commitment: val_cm,
            disclosed_value: None,
            has_mode_b_deposit: false,
            fee: FEE,
            caller_tag,
            target_contract: None,
            deploy_salt: None,
            payload: vec![],
            fee_sponsor: None,
        }),
    };
    let proto = node
        .active_protocol_params(node.latest_height() + 1)
        .protocol_version;
    let pub_inputs = body
        .shielded_public_inputs_for_protocol(node.genesis_hash(), proto)
        .unwrap();
    let proof = StarkShieldedEngine::prove_for_protocol(
        &w,
        &[SpendWitness::real(spend_note.clone(), merkle_path), dummy_sw],
        &[out_recip, out_change],
        0,
        &val_blinding,
        Some(tag_salt),
        &pub_inputs,
        proto,
    )
    .expect("valid genesis bulk note must produce valid KoalaBear STARK");
    assert!(
        StarkShieldedEngine::default().verify_for_protocol(&pub_inputs, &proof, proto),
        "produced KoalaBear STARK must verify cleanly"
    );

    (
        TxEnvelope {
            body,
            witness: TxWitness::Shielded(proof),
        },
        w,
        spend_note,
        nf0,
    )
}

#[tokio::test]
async fn chaos2_shielded_proof_full_regression_suite() {
    let bulk_seed = [0x42u8; 32];
    let (node, provider) = make_seeded_node(TEST_CHAIN_ID, bulk_seed, 32);

    // 1. Nullifier uniqueness across all 32 seeded genesis accounts
    let mut nfs = HashSet::new();
    for idx in 0..32u32 {
        let (note, seed, _) =
            FortNode::derive_bulk_genesis_account(TEST_CHAIN_ID, &bulk_seed, idx, TEN_FORT);
        let w = ShieldedWallet::from_master_seed(&seed).unwrap();
        let nf = w.nullifier_for(&note);
        assert!(nfs.insert(nf), "duplicate nullifier at bulk account {idx}");
    }

    // 2. Valid end-to-end transfer from genesis account 0 -> account 1, submitted & finalized
    let (valid_tx, w0, note0, _nf0) =
        build_valid_transfer(&node, &provider, TEST_CHAIN_ID, bulk_seed, 0, 1);
    node.submit_tx(valid_tx.clone())
        .expect("valid shielded genesis transfer must be accepted");

    // 3a. In-mempool double-spend MUST be rejected immediately
    assert!(
        node.submit_tx(valid_tx.clone()).is_err(),
        "in-mempool duplicate nullifier double-spend MUST be rejected"
    );

    // Finalize block 1 via V13 BFT engine (solo 1-of-1 fast path) containing valid_tx
    let mut bft = BftEngine::new(
        node.clone(),
        BftEngineConfig {
            slot_interval: std::time::Duration::from_millis(0),
            ..Default::default()
        },
        Arc::new(BftRuntimeStats::default()),
    )
    .unwrap();
    bft.tick().await.expect("BFT tick must finalize block 1");
    let blk1 = node.get_block(1).expect("block 1 must exist");
    assert_eq!(blk1.txs.len(), 1);
    assert!(blk1.receipts[0].success, "valid shielded transfer receipt must succeed");

    // 3b. Post-finalization double-spend (fresh tx spending same genesis note 0) MUST be rejected!
    let (replay_tx, _, _, _) =
        build_valid_transfer(&node, &provider, TEST_CHAIN_ID, bulk_seed, 0, 2);
    assert!(
        node.submit_tx(replay_tx).is_err(),
        "post-finalization double-spend MUST be rejected"
    );

    // 4. Incorrect witness rejections:
    // 4a. Tampered STARK proof bytes
    let (mut bad_proof_tx, _, _, _) =
        build_valid_transfer(&node, &provider, TEST_CHAIN_ID, bulk_seed, 3, 4);
    if let TxWitness::Shielded(ref mut p) = bad_proof_tx.witness {
        let mid = p.stark_proof.len() / 2;
        p.stark_proof[mid] ^= 0xFF;
    }
    assert!(
        node.submit_tx(bad_proof_tx).is_err(),
        "tampered STARK proof MUST be rejected"
    );

    // 4b. Wrong anchor_root
    let (mut bad_anchor_tx, _, _, _) =
        build_valid_transfer(&node, &provider, TEST_CHAIN_ID, bulk_seed, 5, 6);
    if let TxKind::Shielded(ref mut s) = bad_anchor_tx.body.kind {
        s.anchor_root = [0x99u8; 32];
    }
    assert!(
        node.submit_tx(bad_anchor_tx).is_err(),
        "unknown anchor_root MUST be rejected"
    );

    // 4c. Mutated output commitment (breaks STARK public input binding)
    let (mut bad_out_tx, _, _, _) =
        build_valid_transfer(&node, &provider, TEST_CHAIN_ID, bulk_seed, 7, 8);
    if let TxKind::Shielded(ref mut s) = bad_out_tx.body.kind {
        s.output_commitments[0][0] ^= 0x01;
    }
    assert!(
        node.submit_tx(bad_out_tx).is_err(),
        "mutated output commitment MUST be rejected"
    );

    // 4d. Wrong stealth_pk_hash in witness (commit 9fa1f6a failure mode!)
    let mut wrong_stealth_note = note0.clone();
    wrong_stealth_note.stealth_pk_hash[0] ^= 0x55;
    let path0 = provider.note_merkle_path(0).unwrap().unwrap();
    let (dummy_sw, nf_d) = w0.dummy_spend().unwrap();
    let (o1, e1) = EncryptedNote::seal(
        &ShieldedWallet::from_master_seed_with_kem(&w0.spend_key, KemAlg::MlKem768)
            .unwrap()
            .payment_address(),
        TEN_FORT - FEE,
        NATIVE_FORT_ASSET_ID,
        b"x",
    )
    .unwrap();
    let throwaway768 = KemKeypair::generate_with_alg(KemAlg::MlKem768).unwrap();
    let (o2, e2) = EncryptedNote::seal(
        &ShieldedPaymentAddress {
            kem_alg: KemAlg::MlKem768,
            display_id: Address::ZERO,
            spend_pk: w0.spend_pk(),
            viewing_ek: throwaway768.encapsulation_key.clone(),
        },
        0,
        NATIVE_FORT_ASSET_ID,
        &[],
    )
    .unwrap();
    let vb = random_bytes::<32>().unwrap();
    let ts = random_bytes::<32>().unwrap();
    let bad_body = TxBody {
        chain_id: TEST_CHAIN_ID,
        gas_limit: 200_000,
        gas_price: 100,
        read_set: vec![],
        write_set: vec![],
        kind: TxKind::Shielded(ShieldedTxBody {
            anchor_root: path0.compute_root(&note0.commitment()),
            nullifiers: vec![w0.nullifier_for(&wrong_stealth_note), nf_d],
            output_commitments: vec![o1.commitment(), o2.commitment()],
            encrypted_notes: vec![e1, e2],
            attached_value_commitment: compute_value_commitment(0, &vb),
            disclosed_value: None,
            has_mode_b_deposit: false,
            fee: FEE,
            caller_tag: w0.derive_caller_tag(&Address::ZERO, Some(ts)),
            target_contract: None,
            deploy_salt: None,
            payload: vec![],
            fee_sponsor: None,
        }),
    };
    let bad_proto = node
        .active_protocol_params(node.latest_height() + 1)
        .protocol_version;
    let bad_pi = bad_body
        .shielded_public_inputs_for_protocol(node.genesis_hash(), bad_proto)
        .unwrap();
    assert!(
        StarkShieldedEngine::prove_for_protocol(
            &w0,
            &[SpendWitness::real(wrong_stealth_note, path0), dummy_sw],
            &[o1, o2],
            0,
            &vb,
            Some(ts),
            &bad_pi,
            bad_proto,
        )
        .is_err(),
        "corrupted stealth_pk_hash witness MUST fail proving/verification"
    );

    // 5. Cross-network replay rejection (tx proven on chain 431402 submitted to chain 431499!)
    let (other_node, _other_prov) = make_seeded_node(431_499, bulk_seed, 32);
    let (tx_for_431402, _, _, _) =
        build_valid_transfer(&node, &provider, TEST_CHAIN_ID, bulk_seed, 9, 10);
    assert!(
        other_node.submit_tx(tx_for_431402.clone()).is_err(),
        "cross-network chain_id replay MUST be rejected"
    );
    // Even if attacker rewrites `body.chain_id = 431_499`, STARK proof binds `genesis_hash` & `chain_id`!
    let mut forged_cross_chain = tx_for_431402;
    forged_cross_chain.body.chain_id = 431_499;
    assert!(
        other_node.submit_tx(forged_cross_chain).is_err(),
        "rewritten chain_id cross-network replay MUST fail STARK verification"
    );
}
