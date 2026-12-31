use fort_crypto::{
    compute_value_commitment, random_bytes, Address, EncryptedNote, NoteMerklePath,
    ShieldedPaymentAddress, ShieldedWallet, SpendWitness, StarkShieldedEngine,
    NATIVE_FORT_ASSET_ID,
};
use fort_node::{FortNode, ShieldedTxBody, TxBody, TxEnvelope, TxKind, TxWitness};
pub(super) fn build_shielded_tx(
    node: &FortNode,
    wallet: &ShieldedWallet,
    leaf_idx: u64,
    recipient: (&ShieldedPaymentAddress, u128),
    fee: u128,
) -> TxEnvelope {
    let proto = node
        .active_protocol_params(node.latest_height() + 1)
        .protocol_version;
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
            has_mode_b_deposit: false,
            fee,
            caller_tag,
            target_contract: None,
            deploy_salt: None,
            payload: vec![],
            fee_sponsor: None,
        }),
    };
    let pub_inputs = body
        .shielded_public_inputs_for_protocol(node.genesis_hash(), proto)
        .unwrap();
    let proof = StarkShieldedEngine::prove_for_protocol(
        wallet,
        &[SpendWitness::real(spend_note, merkle_path), dummy_sw],
        &[out0, out1],
        0,
        &val_blinding,
        Some([42u8; 32]),
        &pub_inputs,
        proto,
    )
    .unwrap();
    TxEnvelope {
        body,
        witness: TxWitness::Shielded(proof),
    }
}
