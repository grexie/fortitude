//! End-to-end VM & security verification suite for the reference `FRC-134` Settlement Contract
//! (`examples/frc134-settlement`) on Protocol V12 (`FIP-115` shielded custody + `0x00000000` init).

use fort_crypto::{
    fip4_selector, sha3_256, Address, EncryptedNote, PqKeypair, ShieldedNote, ShieldedWallet,
    SigAlg, NATIVE_FORT_ASSET_ID,
};
use fort_node::default_genesis_hash;
use fort_state::{AccessScope, Account, MemoryStateProvider, StateProvider, StateSnapshot, StateWriteBatch};
use fort_vm::{ChainCallContext, FortVm, VmStatus};
use std::sync::Arc;

fn load_frc134_wasm() -> Vec<u8> {
    std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../examples/frc134-settlement/target/wasm32-wasip2/release/frc134_settlement.wasm"
    ))
    .expect("build examples/frc134-settlement with --target wasm32-wasip2 --release")
}

fn encode_sealed_envelope(buf: &mut Vec<u8>, note: &ShieldedNote, enc: &EncryptedNote) {
    buf.extend_from_slice(&note.stealth_pk_hash);
    buf.extend_from_slice(&note.blinding);
    buf.extend_from_slice(&((1 + enc.kem_ciphertext.len()) as u16).to_le_bytes());
    buf.push(enc.kem_alg);
    buf.extend_from_slice(&enc.kem_ciphertext);
    let mut aead = Vec::with_capacity(4 + 32 + enc.ciphertext.len());
    aead.extend_from_slice(&enc.ephemeral_tag);
    aead.extend_from_slice(&enc.mac);
    aead.extend_from_slice(&enc.ciphertext);
    buf.extend_from_slice(&(aead.len() as u16).to_le_bytes());
    buf.extend_from_slice(&aead);
}

#[allow(clippy::too_many_arguments)]
async fn vm_call(
    vm: &FortVm,
    provider: &Arc<MemoryStateProvider>,
    contract: Address,
    code_hash: [u8; 32],
    component: &[u8],
    height: u64,
    attached: Option<u128>,
    payload: Vec<u8>,
) -> fort_vm::VmExecutionResult {
    let acct = provider.get_account(&contract).unwrap().unwrap_or_default();
    let budget = acct.balance.saturating_add(attached.unwrap_or(0));
    let ctx = ChainCallContext {
        block_height: height,
        block_timestamp: 1_800_000_000_000 + height * 300,
        tx_hash: sha3_256(&[&height.to_le_bytes()[..], &payload[..]].concat()),
        caller_tag: [0x42u8; 32],
        contract_address: contract,
        attached_value_commitment: [0x11u8; 32],
        disclosed_value: attached,
        has_mode_b_deposit: false,
    };
    let res = vm
        .execute_contract(
            code_hash,
            component,
            ctx,
            payload,
            10_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            budget,
        )
        .await
        .expect("vm execute");
    if let VmStatus::Success(_) = &res.status {
        let mut batch = res.write_batch.clone().unwrap_or_default();
        if let Some(final_bal) = res.custody_final_balance {
            let mut next_acct = acct;
            next_acct.balance = final_bal;
            batch.accounts.insert(contract, next_acct);
        }
        provider.commit_batch(batch).unwrap();
    }
    res
}

#[tokio::test]
async fn frc134_settlement_full_lifecycle_and_security_guards() {
    let wasm = load_frc134_wasm();
    assert!(wasm.len() <= 65_536, "FRC-134 Wasm {} exceeds 64 KiB cap", wasm.len());

    let chain_id: u64 = 4314;
    let genesis = default_genesis_hash(chain_id);
    let vm = FortVm::with_v16_defaults().unwrap().with_chain_context(chain_id, genesis);
    let prepared = vm.prepare_contract_onchain(&wasm).expect("valid V16 component");
    let contract = Address([0x34u8; 32]);
    let provider = Arc::new(MemoryStateProvider::new());
    let mut init_batch = StateWriteBatch::default();
    init_batch.accounts.insert(
        contract,
        Account {
            nonce: 0,
            balance: 0,
            code_hash: Some(prepared.code_hash),
            storage_root: [0u8; 32],
        },
    );
    init_batch.code.insert(prepared.code_hash, prepared.component_bytes.clone());
    provider.commit_batch(init_batch).unwrap();

    let owner_kp = PqKeypair::from_seed(SigAlg::MlDsa65, &[0xA1u8; 32]).unwrap();
    let provider_kp = PqKeypair::from_seed(SigAlg::MlDsa65, &[0xB2u8; 32]).unwrap();
    let consumer_kp = PqKeypair::from_seed(SigAlg::MlDsa65, &[0xC3u8; 32]).unwrap();
    let attacker_kp = PqKeypair::from_seed(SigAlg::MlDsa65, &[0xD4u8; 32]).unwrap();

    // 1. Calls before init() MUST fail
    let mut reg_owner = fip4_selector("registerKey(bytes)").to_vec();
    reg_owner.extend_from_slice(&(owner_kp.pubkey.len() as u16).to_le_bytes());
    reg_owner.extend_from_slice(&owner_kp.pubkey);
    assert!(matches!(
        vm_call(&vm, &provider, contract, prepared.code_hash, &prepared.component_bytes, 100, None, reg_owner.clone()).await.status,
        VmStatus::Reverted(_)
    ));

    // 2. One-time init() at reserved 0x00000000 succeeds once and rejects replay
    assert_eq!(
        vm_call(&vm, &provider, contract, prepared.code_hash, &prepared.component_bytes, 100, None, vec![0, 0, 0, 0]).await.status,
        VmStatus::Success(vec![1])
    );
    assert!(matches!(
        vm_call(&vm, &provider, contract, prepared.code_hash, &prepared.component_bytes, 101, None, vec![0, 0, 0, 0]).await.status,
        VmStatus::Reverted(_)
    ));

    // 3. FRC-165 supportsInterface(IFRC165) and supportsInterface(IFRC134Settlement)
    let mut si_165 = fip4_selector("supportsInterface(bytes4)").to_vec();
    si_165.extend_from_slice(&[0x80, 0xad, 0xa4, 0x1b]);
    assert_eq!(
        vm_call(&vm, &provider, contract, prepared.code_hash, &prepared.component_bytes, 102, None, si_165).await.status,
        VmStatus::Success(vec![1])
    );
    let mut si_134 = fip4_selector("supportsInterface(bytes4)").to_vec();
    si_134.extend_from_slice(&[0xb1, 0x98, 0xc7, 0x90]);
    assert_eq!(
        vm_call(&vm, &provider, contract, prepared.code_hash, &prepared.component_bytes, 102, None, si_134).await.status,
        VmStatus::Success(vec![1])
    );

    // 4. Register owner and beneficiary ML-DSA-65 keys
    let expected_owner_hash = sha3_256(&[b"fort:frc134:pk:v1:".as_slice(), &owner_kp.pubkey].concat());
    assert_eq!(
        vm_call(&vm, &provider, contract, prepared.code_hash, &prepared.component_bytes, 103, None, reg_owner).await.status,
        VmStatus::Success(expected_owner_hash.to_vec())
    );
    let mut reg_prov = fip4_selector("registerKey(bytes)").to_vec();
    reg_prov.extend_from_slice(&(provider_kp.pubkey.len() as u16).to_le_bytes());
    reg_prov.extend_from_slice(&provider_kp.pubkey);
    let expected_prov_hash = sha3_256(&[b"fort:frc134:pk:v1:".as_slice(), &provider_kp.pubkey].concat());
    assert_eq!(
        vm_call(&vm, &provider, contract, prepared.code_hash, &prepared.component_bytes, 104, None, reg_prov).await.status,
        VmStatus::Success(expected_prov_hash.to_vec())
    );

    // 5. openBucket requires owner ML-DSA-65 PoP + exact attached custody match (`FRC-004`)
    let bucket_id = sha3_256(b"frc134-test-bucket-1");
    let amt: u128 = 50_000_000_000_000;
    let expiry: u64 = 200;
    let grace: u64 = 10;
    let open_digest = sha3_256(
        &[
            b"fort:frc134:sig:open-bucket:v1:".as_slice(),
            &chain_id.to_le_bytes(),
            &genesis,
            contract.as_bytes(),
            &bucket_id,
            &expected_owner_hash,
            &expected_prov_hash,
            &amt.to_le_bytes(),
            &expiry.to_le_bytes(),
            &grace.to_le_bytes(),
        ]
        .concat(),
    );
    let owner_open_sig = owner_kp.sign(&open_digest).unwrap();
    let bad_open_sig = attacker_kp.sign(&open_digest).unwrap();

    let mk_open = |sig: &[u8]| {
        let mut pl = fip4_selector("openBucket(bytes32,bytes32,bytes32,uint128,u64,u64)").to_vec();
        pl.extend_from_slice(&bucket_id);
        pl.extend_from_slice(&expected_owner_hash);
        pl.extend_from_slice(&expected_prov_hash);
        pl.extend_from_slice(&amt.to_le_bytes());
        pl.extend_from_slice(&expiry.to_le_bytes());
        pl.extend_from_slice(&grace.to_le_bytes());
        pl.extend_from_slice(&(sig.len() as u16).to_le_bytes());
        pl.extend_from_slice(sig);
        pl
    };
    let open_pl = mk_open(&owner_open_sig);

    assert!(matches!(
        vm_call(&vm, &provider, contract, prepared.code_hash, &prepared.component_bytes, 110, Some(amt), mk_open(&bad_open_sig)).await.status,
        VmStatus::Reverted(_)
    ), "openBucket without valid owner PoP MUST revert");
    assert!(matches!(
        vm_call(&vm, &provider, contract, prepared.code_hash, &prepared.component_bytes, 110, None, open_pl.clone()).await.status,
        VmStatus::Reverted(_)
    ));
    assert_eq!(
        vm_call(&vm, &provider, contract, prepared.code_hash, &prepared.component_bytes, 110, Some(amt), open_pl).await.status,
        VmStatus::Success(1u64.to_le_bytes().to_vec())
    );

    // 6. registerClaim verifies beneficiary sig, encumbers bucket, and REJECTS REPLAY!
    let claim_amt: u128 = 10_000_000_000_000;
    let final_reclaim: u64 = 250;
    let claim_digest = sha3_256(
        &[
            b"fort:frc134:sig:claim:v1:".as_slice(),
            &chain_id.to_le_bytes(),
            &genesis,
            contract.as_bytes(),
            &bucket_id,
            &1u64.to_le_bytes(),
            &1u64.to_le_bytes(),
            &claim_amt.to_le_bytes(),
            &final_reclaim.to_le_bytes(),
        ]
        .concat(),
    );
    let claim_sig = provider_kp.sign(&claim_digest).unwrap();
    let mut claim_pl = fip4_selector("registerClaim(bytes32,u64,u64,uint128,u64,bytes)").to_vec();
    claim_pl.extend_from_slice(&bucket_id);
    claim_pl.extend_from_slice(&1u64.to_le_bytes());
    claim_pl.extend_from_slice(&1u64.to_le_bytes());
    claim_pl.extend_from_slice(&claim_amt.to_le_bytes());
    claim_pl.extend_from_slice(&final_reclaim.to_le_bytes());
    claim_pl.extend_from_slice(&(claim_sig.len() as u16).to_le_bytes());
    claim_pl.extend_from_slice(&claim_sig);
    assert_eq!(
        vm_call(&vm, &provider, contract, prepared.code_hash, &prepared.component_bytes, 205, None, claim_pl.clone()).await.status,
        VmStatus::Success(vec![1])
    );
    assert!(
        matches!(
            vm_call(&vm, &provider, contract, prepared.code_hash, &prepared.component_bytes, 205, None, claim_pl).await.status,
            VmStatus::Reverted(_)
        ),
        "replayed registerClaim MUST be rejected"
    );

    // 7. vetoTicket verifies canonical 286-byte ticket preimage + consumer_veto_pk_hash + deadline,
    //    blocking arbitrary-key third-party veto forgery and duplicate vetoes!
    let consumer_pk_hash = sha3_256(&[b"fort:frc134:pk:v1:".as_slice(), &consumer_kp.pubkey].concat());
    let mut preimage = Vec::with_capacity(286);
    preimage.extend_from_slice(&chain_id.to_le_bytes()); // 0..8
    preimage.extend_from_slice(&genesis); // 8..40
    preimage.extend_from_slice(contract.as_bytes()); // 40..72
    preimage.push(4u8); // GuaranteedRouter (72)
    preimage.extend_from_slice(&bucket_id); // 73..105
    preimage.extend_from_slice(&1u64.to_le_bytes()); // epoch (105..113)
    preimage.extend_from_slice(&1u64.to_le_bytes()); // seq (113..121)
    preimage.extend_from_slice(&expected_owner_hash); // payer (121..153)
    preimage.extend_from_slice(&expected_prov_hash); // beneficiary (153..185)
    preimage.extend_from_slice(&consumer_pk_hash); // consumer_veto_pk_hash (185..217)
    preimage.extend_from_slice(&claim_amt.to_le_bytes()); // gross (217..233)
    preimage.extend_from_slice(&0u128.to_le_bytes()); // routing_fee (233..249)
    preimage.extend_from_slice(&190u64.to_le_bytes()); // delivery_deadline (249..257)
    preimage.extend_from_slice(&20u64.to_le_bytes()); // satisfaction_blocks (257..265)
    preimage.extend_from_slice(&5u64.to_le_bytes()); // delta_relay_blocks (265..273) -> cutoff 215
    preimage.extend_from_slice(&4u64.to_le_bytes()); // delta_finality_blocks (273..281)
    preimage.push(1u8); // Refund (281) — preserves encumbered balance until final_reclaim (250) for step 8 partial + final reclaim
    preimage.extend_from_slice(&0u16.to_le_bytes()); // split_bps (282..284)
    preimage.push(0u8); // AutoRelease (284)
    preimage.push(0u8); // routing_fee_on_veto (285)
    assert_eq!(preimage.len(), 286);
    let ticket_id = sha3_256(&[b"fort:frc134:ticket:v1:".as_slice(), &preimage].concat());
    let ticket_digest = sha3_256(
        &[
            b"fort:frc134:sig:ticket:v1:".as_slice(),
            &ticket_id,
            &claim_amt.to_le_bytes(),
        ]
        .concat(),
    );
    let payer_ticket_sig = owner_kp.sign(&ticket_digest).unwrap();
    let mut held_ticket = Vec::with_capacity(286 + 16 + payer_ticket_sig.len());
    held_ticket.extend_from_slice(&preimage);
    held_ticket.extend_from_slice(&claim_amt.to_le_bytes());
    held_ticket.extend_from_slice(&payer_ticket_sig);

    let bad_payer_sig = attacker_kp.sign(&ticket_digest).unwrap();
    let mut bad_held_ticket = Vec::with_capacity(286 + 16 + bad_payer_sig.len());
    bad_held_ticket.extend_from_slice(&preimage);
    bad_held_ticket.extend_from_slice(&claim_amt.to_le_bytes());
    bad_held_ticket.extend_from_slice(&bad_payer_sig);

    let veto_digest = sha3_256(
        &[
            b"fort:frc134:sig:veto:v2:".as_slice(),
            &chain_id.to_le_bytes(),
            &genesis,
            contract.as_bytes(),
            &ticket_id,
            &bucket_id,
            &[0u8; 32],
        ]
        .concat(),
    );

    // Attacker trying to veto with throwaway keypair MUST be rejected!
    let attacker_sig = attacker_kp.sign(&veto_digest).unwrap();
    let mk_veto_with_held = |pk: &[u8], sig: &[u8], held: &[u8]| {
        let mut pl = fip4_selector("vetoTicket(bytes32,bytes,bytes,bytes32,bytes32)").to_vec();
        pl.extend_from_slice(&ticket_id);
        pl.extend_from_slice(&(pk.len() as u16).to_le_bytes());
        pl.extend_from_slice(pk);
        pl.extend_from_slice(&(sig.len() as u16).to_le_bytes());
        pl.extend_from_slice(sig);
        pl.extend_from_slice(&bucket_id);
        pl.extend_from_slice(&[0u8; 32]);
        pl.extend_from_slice(&(held.len() as u16).to_le_bytes());
        pl.extend_from_slice(held);
        pl
    };
    let mk_veto = |pk: &[u8], sig: &[u8]| mk_veto_with_held(pk, sig, &held_ticket);
    assert!(
        matches!(
            vm_call(&vm, &provider, contract, prepared.code_hash, &prepared.component_bytes, 206, None, mk_veto(&attacker_kp.pubkey, &attacker_sig)).await.status,
            VmStatus::Reverted(_)
        ),
        "arbitrary-key veto forgery MUST be rejected"
    );

    let veto_sig = consumer_kp.sign(&veto_digest).unwrap();
    // Synthetic HeldTicket with forged payer_sig MUST be rejected (`FRC-001`)!
    assert!(
        matches!(
            vm_call(&vm, &provider, contract, prepared.code_hash, &prepared.component_bytes, 206, None, mk_veto_with_held(&consumer_kp.pubkey, &veto_sig, &bad_held_ticket)).await.status,
            VmStatus::Reverted(_)
        ),
        "forged payer signature in HeldTicket MUST be rejected"
    );
    // Past cutoff height (216 > 215) MUST be rejected!
    assert!(matches!(
        vm_call(&vm, &provider, contract, prepared.code_hash, &prepared.component_bytes, 216, None, mk_veto(&consumer_kp.pubkey, &veto_sig)).await.status,
        VmStatus::Reverted(_)
    ));
    // Valid consumer veto at height 206 succeeds once and rejects replay!
    assert_eq!(
        vm_call(&vm, &provider, contract, prepared.code_hash, &prepared.component_bytes, 206, None, mk_veto(&consumer_kp.pubkey, &veto_sig)).await.status,
        VmStatus::Success(vec![1])
    );
    assert!(matches!(
        vm_call(&vm, &provider, contract, prepared.code_hash, &prepared.component_bytes, 207, None, mk_veto(&consumer_kp.pubkey, &veto_sig)).await.status,
        VmStatus::Reverted(_)
    ));

    // 8. reclaimExpired binds reclaim_nonce + expectedAmount == releasable, rejects partial/replay/forged sigs!
    let owner_wallet = ShieldedWallet::from_master_seed(&[0x55u8; 32]).unwrap();
    let partial_amt = amt - claim_amt; // 40 FORT unencumbered after grace_deadline (210)
    let (note40, enc40) = EncryptedNote::seal(&owner_wallet.payment_address(), partial_amt, NATIVE_FORT_ASSET_ID, b"reclaim40").unwrap();
    let mut env40 = Vec::new();
    encode_sealed_envelope(&mut env40, &note40, &enc40);

    let mk_reclaim = |kp: &PqKeypair, nonce: u64, expected_amt: u128, env_bytes: &[u8]| {
        let env_hash = sha3_256(env_bytes);
        let d = sha3_256(
            &[
                b"fort:frc134:sig:reclaim:v1:".as_slice(),
                &chain_id.to_le_bytes(),
                &genesis,
                contract.as_bytes(),
                &bucket_id,
                &1u64.to_le_bytes(),
                &nonce.to_le_bytes(),
                &expected_amt.to_le_bytes(),
                &env_hash,
            ]
            .concat(),
        );
        let sig = kp.sign(&d).unwrap();
        let mut p = Vec::with_capacity(sig.len() + 16 + env_bytes.len());
        p.extend_from_slice(&sig);
        p.extend_from_slice(&expected_amt.to_le_bytes());
        p.extend_from_slice(env_bytes);
        let mut pl = fip4_selector("reclaimExpired(bytes32,bytes)").to_vec();
        pl.extend_from_slice(&bucket_id);
        pl.extend_from_slice(&(p.len() as u16).to_le_bytes());
        pl.extend_from_slice(&p);
        pl
    };

    // Blocked during grace window (209 < 210)
    let reclaim40 = mk_reclaim(&owner_kp, 0, partial_amt, &env40);
    assert!(matches!(
        vm_call(&vm, &provider, contract, prepared.code_hash, &prepared.component_bytes, 209, None, reclaim40.clone()).await.status,
        VmStatus::Reverted(_)
    ));
    // Blocked with wrong expectedAmount (50 != 40)
    assert!(matches!(
        vm_call(&vm, &provider, contract, prepared.code_hash, &prepared.component_bytes, 210, None, mk_reclaim(&owner_kp, 0, amt, &env40)).await.status,
        VmStatus::Reverted(_)
    ));
    // Blocked with non-owner signature
    assert!(matches!(
        vm_call(&vm, &provider, contract, prepared.code_hash, &prepared.component_bytes, 210, None, mk_reclaim(&provider_kp, 0, partial_amt, &env40)).await.status,
        VmStatus::Reverted(_)
    ));
    // Partial reclaim of 40 FORT at height 210 (nonce=0) succeeds!
    let r_p1 = vm_call(&vm, &provider, contract, prepared.code_hash, &prepared.component_bytes, 210, None, reclaim40.clone()).await;
    assert_eq!(r_p1.status, VmStatus::Success(partial_amt.to_le_bytes().to_vec()));
    assert_eq!(r_p1.emitted_value_total, partial_amt);

    // Replaying the exact same nonce=0 reclaim payload after final_reclaim MUST fail!
    assert!(
        matches!(
            vm_call(&vm, &provider, contract, prepared.code_hash, &prepared.component_bytes, 260, None, reclaim40).await.status,
            VmStatus::Reverted(_)
        ),
        "replayed reclaimExpired payload MUST be rejected"
    );

    // Final reclaim of remaining 10 FORT at height 260 with nonce=1 succeeds & closes bucket!
    let (note10, enc10) = EncryptedNote::seal(&owner_wallet.payment_address(), claim_amt, NATIVE_FORT_ASSET_ID, b"reclaim10").unwrap();
    let mut env10 = Vec::new();
    encode_sealed_envelope(&mut env10, &note10, &enc10);
    let r_p2 = vm_call(&vm, &provider, contract, prepared.code_hash, &prepared.component_bytes, 260, None, mk_reclaim(&owner_kp, 1, claim_amt, &env10)).await;
    assert_eq!(r_p2.status, VmStatus::Success(claim_amt.to_le_bytes().to_vec()));
    assert_eq!(r_p2.emitted_value_total, claim_amt);
}

#[tokio::test]
#[ignore]
async fn live_probe_seed1_p2p_sync() {
    use fort_node::{FortNode, NodeConfig, P2pConfig, P2pHandle, ProtocolSchedule};
    let mut cfg = NodeConfig::shared_network_default().unwrap();
    cfg.chain_id = 4314;
    cfg.genesis_hash = default_genesis_hash(4314);
    cfg.protocol_schedule = ProtocolSchedule::v10_bft_genesis();
    for s in [
        "fort1gx2thk34x9a55pddp5j4jqs38knz4wd2n48me3lapwax39t9wz8s4gnkd3",
        "fort12h3t87w2c8rp8e65rcfjdp7c4r422d684wulc9d7ss6r4lwlhy2s7slhwa",
        "fort1h3wsw3jddwd2wu9n8mld4ynr4em46nuux5cj7avarxz3l0tgy7tqx4amkk",
        "fort13s4qh7843n59ajpxtl86uujcplmw7u2qzfrky7rtqr6dmf7fvzws06kmzd",
    ] {
        cfg.trusted_validators.push(Address::parse(s).unwrap());
    }
    let node = FortNode::new(
        cfg,
        Arc::new(MemoryStateProvider::new()),
        FortVm::with_defaults().unwrap(),
    );
    let mut p_cfg = P2pConfig::default_for_bind("127.0.0.1:0".parse().unwrap());
    p_cfg.validator_allowlist = Some(node.trusted_validators().to_vec());
    p_cfg.allow_public_followers = true;
    p_cfg.serve_history = false;
    let p2p = P2pHandle::start(node.clone(), p_cfg).await.unwrap();
    let p2p_c = p2p.clone();
    tokio::spawn(async move {
        let _ = p2p_c.connect_peer("seed1.testnet-maranaia.fortitude.grexie.com:9665".to_string()).await;
    });
    for _ in 0..40 {
        if p2p.peer_count() > 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    println!("SEED1_CONNECTED peers={:?}", p2p.connected_peers());
    let mans = p2p.request_all_snapshot_manifests().await;
    println!("SEED1_MANIFESTS count={}", mans.len());
    for (pid, raw) in &mans {
        println!("  peer={} bytes={}", pid.to_bech32m(), raw.len());
        match serde_json::from_slice::<fort_node::ChunkedSnapshotManifest>(raw) {
            Ok(m) => {
                let vr = m.verify(4314, default_genesis_hash(4314), Some(node.trusted_validators()), 3);
                println!("  parsed height={} chunks={} total={} verify={:?}", m.height, m.chunk_count, m.total_bytes, vr);
            }
            Err(e) => println!("  parse_err={e}"),
        }
    }
    let b1 = p2p.request_block(1).await;
    println!("SEED1_BLOCK1 present={}", b1.is_some());
    let c1 = p2p.request_finality_cert(1).await;
    println!("SEED1_CERT1 present={}", c1.is_some());
    p2p.shutdown();
}

#[tokio::test]
#[ignore]
async fn live_deploy_frc134_testnet() {
    use fort_crypto::{
        compute_value_commitment, random_bytes, SpendWitness, StarkShieldedEngine,
    };
    use fort_node::types::{ShieldedTxBody, TxBody, TxEnvelope, TxKind, TxWitness};
    use fort_state::NoteCommitmentTree;
    use std::process::Command;

    let rpc = "https://rpc.testnet-maranaia.fortitude.grexie.com";
    let seed_hex = std::env::var("FORT_DEPLOY_SEED_HEX").expect("set FORT_DEPLOY_SEED_HEX");
    let seed32: [u8; 32] = hex::decode(seed_hex.trim())
        .unwrap()
        .try_into()
        .expect("32-byte seed");
    let wallet = ShieldedWallet::from_master_seed(&seed32).unwrap();
    let genesis = default_genesis_hash(4314);

    let curl_get = |path: &str| -> serde_json::Value {
        let out = Command::new("curl")
            .args(["-fsS", &format!("{rpc}{path}")])
            .output()
            .expect("curl get");
        assert!(out.status.success(), "GET {path} failed: {}", String::from_utf8_lossy(&out.stderr));
        serde_json::from_slice(&out.stdout).expect("parse json")
    };
    let curl_post = |path: &str, body: &serde_json::Value| -> serde_json::Value {
        let raw = serde_json::to_string(body).unwrap();
        let out = Command::new("curl")
            .args([
                "-fsS",
                "-X",
                "POST",
                "-H",
                "Content-Type: application/json",
                "--data-binary",
                "@-",
                &format!("{rpc}{path}"),
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn curl");
        use std::io::Write;
        let mut child = out;
        child.stdin.as_mut().unwrap().write_all(raw.as_bytes()).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "POST {path} failed: {} {}",
            String::from_utf8_lossy(&out.stderr),
            String::from_utf8_lossy(&out.stdout)
        );
        serde_json::from_slice(&out.stdout).expect("parse json")
    };

    // Fetch all notes to build local Merkle tree & pick an unspent note owned by wallet
    let mut tree = NoteCommitmentTree::new();
    let mut owned: Vec<(u64, ShieldedNote, [u8; 32])> = Vec::new();
    let mut cursor = 0u64;
    loop {
        let resp = curl_get(&format!("/notes?from={cursor}&limit=200"));
        let list = resp
            .as_array()
            .or_else(|| resp["notes"].as_array())
            .cloned()
            .unwrap_or_default();
        if list.is_empty() {
            break;
        }
        for rec in &list {
            let leaf_index = rec["leaf_index"].as_u64().unwrap();
            let cm: [u8; 32] = if let Some(s) = rec["commitment"].as_str() {
                hex::decode(s.trim_start_matches("0x")).unwrap().try_into().unwrap()
            } else {
                rec["commitment"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_u64().unwrap() as u8)
                    .collect::<Vec<_>>()
                    .try_into()
                    .unwrap()
            };
            let idx = tree.append(cm);
            assert_eq!(idx, leaf_index);
            if let Ok(enc) = serde_json::from_value::<EncryptedNote>(rec["encrypted_note"].clone()) {
                if let Some(note) = wallet.try_open_note(&cm, &enc) {
                    if note.asset_id == NATIVE_FORT_ASSET_ID && note.value >= 10_000_000_000_000 {
                        let nf = wallet.nullifier_for(&note);
                        owned.push((leaf_index, note, nf));
                    }
                }
            }
            cursor = leaf_index + 1;
        }
        if list.len() < 200 {
            break;
        }
    }
    let mut chosen = None;
    for (leaf_idx, note, nf) in owned.into_iter().rev() {
        let nf_resp = curl_get(&format!("/nullifier/{}", hex::encode(nf)));
        if !nf_resp["spent"].as_bool().unwrap_or(true) {
            chosen = Some((leaf_idx, note, nf));
            break;
        }
    }
    let (mut cur_leaf, mut cur_note, mut cur_nf) =
        chosen.expect("no unspent native FORT note found for deploy wallet");
    println!("FOUND_UNSPENT_NOTE leaf={cur_leaf} value={}", cur_note.value);

    let submit_and_wait = |env: &TxEnvelope| -> serde_json::Value {
        let val = serde_json::to_value(env).unwrap();
        let sub = curl_post("/tx", &val);
        let txh = sub["tx_hash"].as_str().unwrap().to_string();
        for _ in 0..40 {
            let out = Command::new("curl")
                .args(["-sS", &format!("{rpc}/receipt/{txh}")])
                .output()
                .unwrap();
            if let Ok(r) = serde_json::from_slice::<serde_json::Value>(&out.stdout) {
                if r.get("success").is_some() {
                    return r;
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
        panic!("timeout waiting for receipt {txh}");
    };

    let sync_new_notes = |tree: &mut NoteCommitmentTree, cursor: &mut u64| -> Vec<(u64, ShieldedNote, [u8; 32])> {
        let mut newly = Vec::new();
        loop {
            let resp = curl_get(&format!("/notes?from={}&limit=200", *cursor));
            let list = resp
                .as_array()
                .or_else(|| resp["notes"].as_array())
                .cloned()
                .unwrap_or_default();
            if list.is_empty() {
                break;
            }
            for rec in &list {
                let leaf_index = rec["leaf_index"].as_u64().unwrap();
                let cm: [u8; 32] = if let Some(s) = rec["commitment"].as_str() {
                    hex::decode(s.trim_start_matches("0x")).unwrap().try_into().unwrap()
                } else {
                    rec["commitment"].as_array().unwrap().iter().map(|v| v.as_u64().unwrap() as u8).collect::<Vec<_>>().try_into().unwrap()
                };
                tree.append(cm);
                if let Ok(enc) = serde_json::from_value::<EncryptedNote>(rec["encrypted_note"].clone()) {
                    if let Some(note) = wallet.try_open_note(&cm, &enc) {
                        if note.asset_id == NATIVE_FORT_ASSET_ID && note.value >= 1_000_000_000_000 {
                            let nf = wallet.nullifier_for(&note);
                            newly.push((leaf_index, note, nf));
                        }
                    }
                }
                *cursor = leaf_index + 1;
            }
            if list.len() < 200 {
                break;
            }
        }
        newly
    };

    let build_and_send = |tree: &mut NoteCommitmentTree,
                              cursor: &mut u64,
                              cur_leaf: &mut u64,
                              cur_note: &mut ShieldedNote,
                              cur_nf: &mut [u8; 32],
                              target: Option<Address>,
                              deploy_salt: Option<[u8; 32]>,
                              tag_salt: Option<[u8; 32]>,
                              gas_limit: u64,
                              fee: u128,
                              attached: u128,
                              payload: Vec<u8>|
     -> serde_json::Value {
        let path = tree.merkle_path(*cur_leaf).expect("merkle path");
        let anchor_root = tree.root();
        let change = cur_note.value - fee - attached;
        let (out_change, enc_change) =
            EncryptedNote::seal(&wallet.payment_address(), change, NATIVE_FORT_ASSET_ID, b"frc134-chg").unwrap();
        let (out_decoy, enc_decoy) = EncryptedNote::seal_decoy().unwrap();
        let (dummy_sw, nf1) = wallet.dummy_spend().unwrap();
        let val_blinding = random_bytes::<32>().unwrap();
        let val_cm = compute_value_commitment(attached, &val_blinding);
        let scope_addr = target.unwrap_or(Address::ZERO);
        let caller_tag = wallet.derive_caller_tag(&scope_addr, tag_salt);
        let body = TxBody {
            chain_id: 4314,
            gas_limit,
            gas_price: 100,
            read_set: vec![],
            write_set: vec![],
            kind: TxKind::Shielded(ShieldedTxBody {
                anchor_root,
                nullifiers: vec![*cur_nf, nf1],
                output_commitments: vec![out_change.commitment(), out_decoy.commitment()],
                encrypted_notes: vec![enc_change, enc_decoy],
                attached_value_commitment: val_cm,
                disclosed_value: if attached > 0 { Some(attached) } else { None },
                has_mode_b_deposit: false,
                fee,
                caller_tag,
                target_contract: target,
                deploy_salt,
                payload,
                fee_sponsor: None,
            }),
        };
        let pub_inputs = body.shielded_public_inputs(genesis).unwrap();
        let proof = StarkShieldedEngine::prove(
            &wallet,
            &[SpendWitness::real(cur_note.clone(), path), dummy_sw],
            &[out_change.clone(), out_decoy],
            attached,
            &val_blinding,
            tag_salt,
            &pub_inputs,
        )
        .unwrap();
        let env = TxEnvelope {
            body,
            witness: TxWitness::Shielded(proof),
        };
        let rcpt = submit_and_wait(&env);
        assert_eq!(rcpt["success"].as_bool(), Some(true), "tx failed: {rcpt}");
        // Refresh tree with newly appended notes and grab our change note!
        let newly = sync_new_notes(tree, cursor);
        let next = newly
            .into_iter()
            .find(|(_, n, _)| n.commitment() == out_change.commitment())
            .expect("change note not found in /notes");
        *cur_leaf = next.0;
        *cur_note = next.1;
        *cur_nf = next.2;
        rcpt
    };

    // 1. Deploy (or reuse existing) FRC-134 Settlement Contract with FORTDEP1 creator-only init envelope
    let wasm = load_frc134_wasm();
    let code_hash = sha3_256(&wasm);
    let deploy_salt = sha3_256(b"fort:v072:frc134-settlement:deploy:v1:");
    let creator_salt = sha3_256(b"fort:v072:frc134-settlement:creator:v1:");
    let deploy_tag = wallet.derive_caller_tag(&Address::ZERO, Some(creator_salt));
    let contract_addr = if let Ok(existing) = std::env::var("FORT_EXISTING_FRC134_ADDR") {
        Address::from_bech32m(existing.trim()).expect("valid bech32m address")
    } else {
        Address::derive_contract(&deploy_tag, &deploy_salt, &code_hash)
    };
    let deployed = contract_addr.to_bech32m();

    if std::env::var("FORT_EXISTING_FRC134_ADDR").is_err() {
        let creator_contract_tag = wallet.derive_caller_tag(&contract_addr, None);
        let mut fortdep1 = Vec::with_capacity(8 + 32 + wasm.len());
        fortdep1.extend_from_slice(b"FORTDEP1");
        fortdep1.extend_from_slice(&creator_contract_tag);
        fortdep1.extend_from_slice(&wasm);

        let deploy_fee = 250_000_000_000u128 + (fortdep1.len() as u128) * 1_000_000 + 5_000_000_000;
        let dep_rcpt = build_and_send(
            &mut tree,
            &mut cursor,
            &mut cur_leaf,
            &mut cur_note,
            &mut cur_nf,
            None,
            Some(deploy_salt),
            Some(creator_salt),
            5_000_000,
            deploy_fee,
            0,
            fortdep1,
        );
        assert_eq!(dep_rcpt["deployed_contract"].as_str(), Some(deployed.as_str()));
        println!("DEPLOYED_FRC134 addr={deployed} tx={} block={} size={}", dep_rcpt["tx_hash"], dep_rcpt["block_height"], wasm.len());

        // 2. Initialize via reserved 0x00000000 creator-only init()
        let init_rcpt = build_and_send(
            &mut tree,
            &mut cursor,
            &mut cur_leaf,
            &mut cur_note,
            &mut cur_nf,
            Some(contract_addr),
            None,
            None,
            500_000,
            500_000_000_000,
            0,
            vec![0, 0, 0, 0],
        );
        println!("INIT_FRC134 tx={} block={}", init_rcpt["tx_hash"], init_rcpt["block_height"]);
    }

    // 3. Verify supportsInterface(IFRC134Settlement) via JSON-RPC fort_call
    let mut si134 = fip4_selector("supportsInterface(bytes4)").to_vec();
    si134.extend_from_slice(&[0x23, 0x51, 0x69, 0xae]);
    let call_res = curl_post(
        "/rpc",
        &serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "fort_call",
            "params": [{ "to": deployed, "data": format!("0x{}", hex::encode(&si134)) }, "latest"],
        }),
    );
    assert_eq!(call_res["result"]["output_hex"].as_str(), Some("01"));
    println!("SUPPORTS_IFRC134={call_res}");

    // 4. Register deterministic demo owner + provider keys & open a live 2 FORT FIP-115 bucket!
    let owner_kp = PqKeypair::from_seed(SigAlg::MlDsa65, &sha3_256(b"fort:v072:frc134:demo-owner")).unwrap();
    let prov_kp = PqKeypair::from_seed(SigAlg::MlDsa65, &sha3_256(b"fort:v072:frc134:demo-provider")).unwrap();
    let owner_hash = sha3_256(&[b"fort:frc134:pk:v1:".as_slice(), &owner_kp.pubkey].concat());
    let prov_hash = sha3_256(&[b"fort:frc134:pk:v1:".as_slice(), &prov_kp.pubkey].concat());

    let fmt_tx = |v: &serde_json::Value| -> String {
        if let Some(s) = v.as_str() {
            s.to_string()
        } else if let Some(arr) = v.as_array() {
            let bytes: Vec<u8> = arr.iter().map(|x| x.as_u64().unwrap() as u8).collect();
            hex::encode(bytes)
        } else {
            v.to_string()
        }
    };

    if std::env::var("FORT_SKIP_KEY_REG").is_err() {
        let mut rk1 = fip4_selector("registerKey(bytes)").to_vec();
        rk1.extend_from_slice(&(owner_kp.pubkey.len() as u16).to_le_bytes());
        rk1.extend_from_slice(&owner_kp.pubkey);
        let rk1_r = build_and_send(&mut tree, &mut cursor, &mut cur_leaf, &mut cur_note, &mut cur_nf, Some(contract_addr), None, None, 3_000_000, 3_000_000_000_000, 0, rk1);
        println!("REGISTER_OWNER_KEY tx={} block={}", fmt_tx(&rk1_r["tx_hash"]), rk1_r["block_height"]);

        let mut rk2 = fip4_selector("registerKey(bytes)").to_vec();
        rk2.extend_from_slice(&(prov_kp.pubkey.len() as u16).to_le_bytes());
        rk2.extend_from_slice(&prov_kp.pubkey);
        let rk2_r = build_and_send(&mut tree, &mut cursor, &mut cur_leaf, &mut cur_note, &mut cur_nf, Some(contract_addr), None, None, 3_000_000, 3_000_000_000_000, 0, rk2);
        println!("REGISTER_PROVIDER_KEY tx={} block={}", fmt_tx(&rk2_r["tx_hash"]), rk2_r["block_height"]);
    }

    let status = curl_get("/status");
    let tip_h = status["height"].as_u64().unwrap();
    let bucket_id = sha3_256(b"fort:v072:frc134:demo-bucket-1");
    let bucket_amt: u128 = 2_000_000_000_000; // 2 FORT
    let expiry = tip_h + 10_000;
    let mut ob = fip4_selector("openBucket(bytes32,bytes32,bytes32,uint128,u64,u64)").to_vec();
    ob.extend_from_slice(&bucket_id);
    ob.extend_from_slice(&owner_hash);
    ob.extend_from_slice(&prov_hash);
    ob.extend_from_slice(&bucket_amt.to_le_bytes());
    ob.extend_from_slice(&expiry.to_le_bytes());
    ob.extend_from_slice(&50u64.to_le_bytes());
    let ob_r = build_and_send(&mut tree, &mut cursor, &mut cur_leaf, &mut cur_note, &mut cur_nf, Some(contract_addr), None, None, 3_000_000, 3_000_000_000_000, bucket_amt, ob);
    println!("OPEN_BUCKET_HEX tx={} block={} bucket_id=0x{}", fmt_tx(&ob_r["tx_hash"]), ob_r["block_height"], hex::encode(bucket_id));
    println!("OPEN_BUCKET tx={} block={} bucket_id=0x{}", ob_r["tx_hash"], ob_r["block_height"], hex::encode(bucket_id));

    let custody_info = curl_get(&format!("/custody/{deployed}"));
    let bucket_info = curl_get(&format!("/custody/{deployed}/bucket/{}", hex::encode(bucket_id)));
    println!("LIVE_CUSTODY={custody_info}");
    println!("LIVE_BUCKET={bucket_info}");
}

