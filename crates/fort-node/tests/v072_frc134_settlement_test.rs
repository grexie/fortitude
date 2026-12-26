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
    buf.extend_from_slice(&(enc.kem_ciphertext.len() as u16).to_le_bytes());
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

    let vm = FortVm::with_defaults().unwrap().for_protocol(12);
    let prepared = vm.prepare_contract_onchain(&wasm).expect("valid V12 component");
    let contract = Address([0x34u8; 32]);
    let chain_id: u64 = 4314;
    let genesis = default_genesis_hash(chain_id);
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
    si_134.extend_from_slice(&[0x23, 0x51, 0x69, 0xae]);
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

    // 5. openBucket rejects mismatched attached custody and succeeds on exact match
    let bucket_id = sha3_256(b"frc134-test-bucket-1");
    let amt: u128 = 50_000_000_000_000;
    let expiry: u64 = 200;
    let grace: u64 = 10;
    let mut open_pl = fip4_selector("openBucket(bytes32,bytes32,bytes32,uint128,u64,u64)").to_vec();
    open_pl.extend_from_slice(&bucket_id);
    open_pl.extend_from_slice(&expected_owner_hash);
    open_pl.extend_from_slice(&expected_prov_hash);
    open_pl.extend_from_slice(&amt.to_le_bytes());
    open_pl.extend_from_slice(&expiry.to_le_bytes());
    open_pl.extend_from_slice(&grace.to_le_bytes());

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
    preimage.push(0u8); // Burn (281)
    preimage.extend_from_slice(&0u16.to_le_bytes()); // split_bps (282..284)
    preimage.push(0u8); // AutoRelease (284)
    preimage.push(0u8); // routing_fee_on_veto (285)
    assert_eq!(preimage.len(), 286);
    let ticket_id = sha3_256(&[b"fort:frc134:ticket:v1:".as_slice(), &preimage].concat());
    let veto_digest = sha3_256(&[b"fort:frc134:sig:veto:v1:".as_slice(), &ticket_id].concat());

    // Attacker trying to veto with throwaway keypair MUST be rejected!
    let attacker_sig = attacker_kp.sign(&veto_digest).unwrap();
    let mk_veto = |pk: &[u8], sig: &[u8]| {
        let mut pl = fip4_selector("vetoTicket(bytes32,bytes,bytes,bytes32,bytes32)").to_vec();
        pl.extend_from_slice(&ticket_id);
        pl.extend_from_slice(&(pk.len() as u16).to_le_bytes());
        pl.extend_from_slice(pk);
        pl.extend_from_slice(&(sig.len() as u16).to_le_bytes());
        pl.extend_from_slice(sig);
        pl.extend_from_slice(&bucket_id);
        pl.extend_from_slice(&[0u8; 32]);
        pl.extend_from_slice(&(preimage.len() as u16).to_le_bytes());
        pl.extend_from_slice(&preimage);
        pl
    };
    assert!(
        matches!(
            vm_call(&vm, &provider, contract, prepared.code_hash, &prepared.component_bytes, 206, None, mk_veto(&attacker_kp.pubkey, &attacker_sig)).await.status,
            VmStatus::Reverted(_)
        ),
        "arbitrary-key veto forgery MUST be rejected"
    );

    let veto_sig = consumer_kp.sign(&veto_digest).unwrap();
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
