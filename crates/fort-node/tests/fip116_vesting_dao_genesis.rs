use std::sync::Arc;

use fort_crypto::{
    compute_value_commitment, random_bytes, sha3_256, Address, EncryptedNote, PqKeypair,
    ShieldedWallet, SigAlg, SpendWitness, StarkShieldedEngine, NATIVE_FORT_ASSET_ID,
};
use fort_node::{
    bft::{BftVote, BftVoteType, QuorumCertificate},
    economics::SupplySnapshot,
    types::{ShieldedTxBody, TxBody, TxEnvelope, TxKind, TxWitness},
    upgrade::ProtocolSchedule,
    FortNode, NodeConfig,
};
use fort_state::{
    treasury::{
        dao_treasury_address_for_chain, vesting_contract_address_for_chain,
        DEFAULT_MARANAIA_VESTING_GENESIS_MS, MARANAIA_CHAIN_ID,
    },
    vesting::FORT,
    MemoryStateProvider,
};
use fort_vm::FortVm;

const VESTING_WASM: &[u8] = include_bytes!("../../../contracts/TreasuryVesting.wasm");
const GRANTS_DAO_WASM: &[u8] = include_bytes!("../../../contracts/FortitudeGrantsDAO.wasm");

fn fip4_sel(sig: &str) -> [u8; 4] {
    let h = sha3_256(sig.as_bytes());
    [h[0], h[1], h[2], h[3]]
}

#[tokio::test]
async fn maranaia_genesis_vesting_feeds_grants_dao_pools_and_preserves_fip104() {
    let val_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let val_addr = val_kp.address();
    let mut cfg = NodeConfig::devnet_default().unwrap();
    cfg.chain_id = MARANAIA_CHAIN_ID;
    cfg.genesis_hash = fort_node::types::default_genesis_hash(MARANAIA_CHAIN_ID);
    cfg.validator_key = val_kp.clone();
    cfg.trusted_validators = vec![val_addr];
    cfg.protocol_schedule = ProtocolSchedule::v14_083_genesis();

    let provider = Arc::new(MemoryStateProvider::new());
    let vm = FortVm::with_defaults().unwrap();
    let node = FortNode::new(cfg, provider, vm);

    let caller_wallet = ShieldedWallet::generate().unwrap();
    let dao_expected = dao_treasury_address_for_chain(MARANAIA_CHAIN_ID);
    let authority_tag = caller_wallet.derive_caller_tag(&dao_expected, None);

    let (dao_addr, v_addrs, _roots) = node
        .install_monetary_policy_genesis(
            DEFAULT_MARANAIA_VESTING_GENESIS_MS,
            VESTING_WASM,
            GRANTS_DAO_WASM,
            authority_tag,
        )
        .await
        .unwrap();

    assert_eq!(dao_addr, dao_expected);
    for i in 0..5u8 {
        assert_eq!(
            v_addrs[i as usize],
            vesting_contract_address_for_chain(MARANAIA_CHAIN_ID, i)
        );
    }

    // Mint a testnet caller note to pay fixed base fees for calling setPoolQuarterlyCap + release()
    let pay_addr = caller_wallet.payment_address();
    let (_, _, _) = node
        .mint_genesis_shielded_note_deterministic(
            &pay_addr,
            100 * FORT,
            b"caller-gas",
            &[0x11; 32],
            [0x22; 32],
        )
        .unwrap();

    let mut next_height = 1u64;
    let block_ts = DEFAULT_MARANAIA_VESTING_GENESIS_MS + 1_000; // 1s after genesis -> 10% initial unlock live!

    let exec_call = |target: Address, payload: Vec<u8>, height: u64, ts: u64| {
        let node = node.clone();
        let val_kp = val_kp.clone();
        let caller_wallet = caller_wallet.clone();
        async move {
            let fee = 2_000_000_000_000u128; // 0.002 FORT >= FIP-100 ContractCall floor for 2M gas
            let notes = node.list_notes(0, 1000).unwrap();
            let mut chosen = None;
            for rec in notes.iter().rev() {
                if let Some(n) = caller_wallet.try_open_note(&rec.commitment, &rec.encrypted_note) {
                    let nf = caller_wallet.nullifier_for(&n);
                    if n.asset_id == NATIVE_FORT_ASSET_ID
                        && n.value >= fee
                        && !node.provider().has_nullifier(&nf).unwrap()
                    {
                        chosen = Some((rec.leaf_index, n, nf));
                        break;
                    }
                }
            }
            let (leaf_idx, spend_note, nf0) = chosen.expect("unspent caller note");
            let path0 = node
                .provider()
                .note_merkle_path(leaf_idx)
                .unwrap()
                .expect("merkle path");
            let anchor_root = path0.compute_root(&spend_note.commitment());
            let change_val = spend_note.value - fee;
            let (change_note, enc_change) = EncryptedNote::seal(
                &caller_wallet.payment_address(),
                change_val,
                NATIVE_FORT_ASSET_ID,
                b"change",
            )
            .unwrap();
            let (dummy_note, enc_dummy) = EncryptedNote::seal_decoy().unwrap();
            let (dummy_w, dummy_nf) = caller_wallet.dummy_spend().unwrap();
            let val_blinding = random_bytes::<32>().unwrap();
            let val_cm = compute_value_commitment(0, &val_blinding);
            let caller_tag = caller_wallet.derive_caller_tag(&target, None);
            let body = TxBody {
                chain_id: MARANAIA_CHAIN_ID,
                gas_limit: 2_000_000,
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
            let pub_inputs = body
                .shielded_public_inputs(node.genesis_hash())
                .expect("public inputs");
            let proof = StarkShieldedEngine::prove(
                &caller_wallet,
                &[SpendWitness::real(spend_note, path0), dummy_w],
                &[change_note, dummy_note],
                0,
                &val_blinding,
                None,
                &pub_inputs,
            )
            .unwrap();
            let tx = TxEnvelope {
                body,
                witness: TxWitness::Shielded(proof),
            };
            node.submit_tx(tx).unwrap();
            let staged = node
                .build_block_proposal(0, ts, None, vec![])
                .await
                .unwrap();
            assert_eq!(staged.block.receipts.len(), 1);
            assert_eq!(
                staged.block.receipts[0].status, "Success",
                "tx reverted: {:?}",
                staged.block.receipts[0]
            );
            let vote = BftVote::sign(
                node.chain_id(),
                node.genesis_hash(),
                staged.block.header.protocol_version,
                height,
                0,
                BftVoteType::Commit,
                staged.block.header.block_hash(),
                staged.block.header.timestamp_ms,
                staged.roots,
                staged.manifest_hash,
                None,
                &val_kp,
            )
            .unwrap();
            node.commit_finalized_block(staged, QuorumCertificate::from_votes(&[vote]).unwrap())
                .await
                .unwrap();
        }
    };

    // 1. Verify initial grantAuthority can configure quarterly caps directly (already initialized at height 0!)
    let mut cap_payload = fip4_sel("setPoolQuarterlyCap(u8,uint128)").to_vec();
    cap_payload.push(1u8);
    cap_payload.extend_from_slice(&(350_000 * FORT).to_le_bytes());
    exec_call(dao_addr, cap_payload, next_height, block_ts).await;
    next_height += 1;

    // 2. Permissionlessly call release() (0x21ad0309) on ALL 5 vesting contracts (0..=4)!
    let release_sel = vec![0x21, 0xad, 0x03, 0x09];
    for role in 0..5usize {
        exec_call(v_addrs[role], release_sel.clone(), next_height, block_ts).await;
        next_height += 1;
    }

    // 3. Verify all 4 DAO pools received their exact 10% initial genesis unlock (+1s linear)!
    let expected_min = [
        1_500_000 * FORT,
        500_000 * FORT,
        500_000 * FORT,
        500_000 * FORT,
    ];
    let mut sum_dao = 0u128;
    for pool_id in 1..=4u8 {
        let mut q = fip4_sel("getPoolAccounting(u8)").to_vec();
        q.push(pool_id);
        let out = node
            .call_contract_readonly(dao_addr, [0u8; 32], q)
            .await
            .unwrap();
        let avail = u128::from_le_bytes(out[0..16].try_into().unwrap());
        assert!(
            avail >= expected_min[(pool_id - 1) as usize],
            "pool {pool_id} avail {avail} < expected {}",
            expected_min[(pool_id - 1) as usize]
        );
        sum_dao += avail;
    }

    // 4. Verify FIP-104 SupplySnapshot & exact custody backing!
    // Unvested 40M vesting schedule principal MUST NOT inflate total_emitted or issued_net_of_burns.
    let snap: SupplySnapshot = node.supply_snapshot();
    snap.verify_invariants_for_chain(MARANAIA_CHAIN_ID).unwrap();
    assert_eq!(snap.genesis_initial_minted, 0);
    assert!(snap.grexie_treasury_emitted >= 1_000_000 * FORT);
    assert!(snap.ecosystem_grants_emitted >= 1_500_000 * FORT);
    assert!(snap.community_adoption_emitted >= 500_000 * FORT);
    assert!(snap.security_research_emitted >= 500_000 * FORT);
    assert!(snap.sponsored_transactions_emitted >= 500_000 * FORT);
    assert_eq!(snap.total_emitted, snap.treasury_vested_emitted().unwrap());
    assert!(snap.total_emitted < 5_000_000 * FORT, "unvested principal must not be counted in certified supply");
    assert_eq!(snap.total_contract_custody, sum_dao);
    assert!(sum_dao >= 3_000_000 * FORT);
    println!(
        "VERIFIED Maranaia (4314) genesis DAO={} sum_dao={} FORT custody_ok=true",
        dao_addr.to_bech32m(),
        sum_dao / FORT
    );
    println!("  Grexie Vesting (0): {}", v_addrs[0].to_bech32m());
    println!("  Pool 1 Ecosystem (1): {}", v_addrs[1].to_bech32m());
    println!("  Pool 2 Community (2): {}", v_addrs[2].to_bech32m());
    println!("  Pool 3 Security  (3): {}", v_addrs[3].to_bech32m());
    println!("  Pool 4 Sponsored (4): {}", v_addrs[4].to_bech32m());
}
