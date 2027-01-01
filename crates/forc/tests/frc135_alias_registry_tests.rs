//! Integration tests for `contracts/FRC135AliasRegistry.for` (`FRC-006` / `DAO-015`).

use forc::{compile_for, StorageTarget};
use fort_crypto::{fip4_selector, sha3_256, Address, KemAlg, KemKeypair, PqKeypair, SigAlg};
use fort_state::{
    AccessScope, Account, MemoryStateProvider, StateProvider, StateSnapshot, StateWriteBatch,
};
use fort_vm::{ChainCallContext, FortVm, VmExecutionResult, VmStatus, MAX_DEPLOY_CODE_BYTES};
use fort_zk::koala::{bytes32_to_koala_hashed, koala_digest_to_bytes32};
use std::sync::Arc;

const FRC135_SRC: &str = include_str!("../../../contracts/FRC135AliasRegistry.for");
const TEST_CHAIN_ID: u64 = 4314;

fn push_bytes(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u16).to_le_bytes());
    buf.extend_from_slice(data);
}

fn build_valid_forts3_from_ek(ek: &[u8]) -> (Vec<u8>, [u8; 4]) {
    assert_eq!(ek.len(), 1568);
    let spend_pk = koala_digest_to_bytes32(&bytes32_to_koala_hashed(&sha3_256(b"frc135-spend-pk")));
    let mut forts3_pub = Vec::with_capacity(1601);
    forts3_pub.push(0x02u8); // KEM_ALG_MLKEM1024
    forts3_pub.extend_from_slice(&spend_pk);
    forts3_pub.extend_from_slice(ek);
    let mut sum_in = Vec::with_capacity(15 + forts3_pub.len());
    sum_in.extend_from_slice(b"fort:forts3:v1:");
    sum_in.extend_from_slice(&forts3_pub);
    let h = sha3_256(&sum_in);
    let checksum: [u8; 4] = h[0..4].try_into().unwrap();
    (forts3_pub, checksum)
}

async fn vm_call(
    vm: &FortVm,
    provider: &Arc<MemoryStateProvider>,
    contract: Address,
    code_hash: [u8; 32],
    comp: &[u8],
    caller_tag: [u8; 32],
    height: u64,
    payload: Vec<u8>,
) -> VmExecutionResult {
    let ctx = ChainCallContext {
        block_height: height,
        block_timestamp: 1_800_000_000_000 + height * 1_000,
        tx_hash: sha3_256(&payload),
        caller_tag,
        contract_address: contract,
        attached_value_commitment: [0u8; 32],
        disclosed_value: None,
        has_mode_b_deposit: false,
    };
    let res = vm
        .execute_contract(
            code_hash,
            comp,
            ctx,
            payload,
            10_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .expect("vm execute");
    if res.status.is_success() {
        if let Some(batch) = res.write_batch.clone() {
            provider.commit_batch(batch).unwrap();
        }
    }
    res
}

#[tokio::test]
async fn frc135_mode_a_disabled_viewing_ek_coeff_validation_and_two_step_ownership() {
    let compiled = compile_for(FRC135_SRC, Some("FRC135AliasRegistry"), StorageTarget::Slots)
        .expect("compile FRC135AliasRegistry.for");
    assert!(
        compiled.solid_bytes.len() <= MAX_DEPLOY_CODE_BYTES,
        "FRC135AliasRegistry .solid {} exceeds 64 KiB",
        compiled.solid_bytes.len()
    );

    let vm = FortVm::with_v16_defaults().unwrap();
    let prep = vm
        .prepare_contract_onchain(&compiled.solid_bytes)
        .expect("prepare FRC135AliasRegistry");
    let provider = Arc::new(MemoryStateProvider::new());
    let addr_disabled = Address([0x35u8; 32]);
    let addr_active = Address([0x36u8; 32]);
    let genesis_hash = [0x42u8; 32];

    let mut seed = StateWriteBatch::default();
    seed.code.insert(prep.code_hash, prep.component_bytes.clone());
    seed.accounts.insert(
        addr_disabled,
        Account {
            code_hash: Some(prep.code_hash),
            ..Default::default()
        },
    );
    seed.accounts.insert(
        addr_active,
        Account {
            code_hash: Some(prep.code_hash),
            ..Default::default()
        },
    );
    provider.commit_batch(seed).unwrap();

    let alice = [0xA1u8; 32];
    let bob = [0xB2u8; 32];
    let charlie = [0xC3u8; 32];

    // 1. Initialize addr_disabled with maxSponsoredPerEpoch == 0; registerSponsored MUST revert "Mode A disabled"
    let mut init_dis = Vec::from(fort_crypto::INIT_SELECTOR);
    init_dis.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    init_dis.extend_from_slice(&genesis_hash);
    init_dis.extend_from_slice(&100u64.to_le_bytes()); // sponsorEpochBlocks
    init_dis.extend_from_slice(&0u64.to_le_bytes()); // maxSponsoredPerEpoch == 0
    assert!(
        vm_call(
            &vm,
            &provider,
            addr_disabled,
            prep.code_hash,
            &prep.component_bytes,
            alice,
            1,
            init_dis,
        )
        .await
        .status
        .is_success()
    );

    let kem = KemKeypair::generate_with_alg(KemAlg::MlKem1024).unwrap();
    let (valid_pub, valid_csum) = build_valid_forts3_from_ek(&kem.encapsulation_key);
    let mldsa = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let dummy_sig = vec![0u8; 3309];

    let mut sp_pl = Vec::from(fip4_selector(
        "registerSponsored(bytes,bytes4,u64,bytes,bytes)",
    ));
    push_bytes(&mut sp_pl, &valid_pub);
    sp_pl.extend_from_slice(&valid_csum);
    sp_pl.extend_from_slice(&100u64.to_le_bytes());
    push_bytes(&mut sp_pl, &mldsa.pubkey);
    push_bytes(&mut sp_pl, &dummy_sig);
    let res_dis = vm_call(
        &vm,
        &provider,
        addr_disabled,
        prep.code_hash,
        &prep.component_bytes,
        [0u8; 32], // Mode A: msg.sender == bytes32(0)
        10,
        sp_pl,
    )
    .await;
    assert!(
        matches!(res_dis.status, VmStatus::Reverted(ref s) if s.contains("Mode A disabled")),
        "maxSponsoredPerEpoch == 0 MUST revert with \"Mode A disabled\", got {:?}",
        res_dis.status
    );

    // 2. Initialize addr_active with sponsorEpochBlocks = 100, maxSponsoredPerEpoch = 10
    let mut init_act = Vec::from(fort_crypto::INIT_SELECTOR);
    init_act.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    init_act.extend_from_slice(&genesis_hash);
    init_act.extend_from_slice(&100u64.to_le_bytes());
    init_act.extend_from_slice(&10u64.to_le_bytes());
    assert!(
        vm_call(
            &vm,
            &provider,
            addr_active,
            prep.code_hash,
            &prep.component_bytes,
            alice,
            1,
            init_act,
        )
        .await
        .status
        .is_success()
    );

    // 3. Invalid ML-KEM-1024 viewing_ek coefficient (>= 3329) MUST revert cleanly!
    let mut bad_ek = kem.encapsulation_key.clone();
    // Set first 12-bit coefficient c0 = b0 | ((b1 & 0x0f) << 8) = 0x0fff = 4095 (>= 3329)
    bad_ek[0] = 0xff;
    bad_ek[1] |= 0x0f;
    let (bad_pub, bad_csum) = build_valid_forts3_from_ek(&bad_ek);
    let mut bad_reg = Vec::from(fip4_selector("register(bytes,bytes4)"));
    push_bytes(&mut bad_reg, &bad_pub);
    bad_reg.extend_from_slice(&bad_csum);
    let res_bad_ek = vm_call(
        &vm,
        &provider,
        addr_active,
        prep.code_hash,
        &prep.component_bytes,
        alice,
        2,
        bad_reg,
    )
    .await;
    assert!(
        matches!(res_bad_ek.status, VmStatus::Reverted(ref s) if s.contains("invalid ML-KEM-1024 viewing_ek coeff")),
        "viewing_ek with coeff >= 3329 MUST revert, got {:?}",
        res_bad_ek.status
    );

    // 4. Register valid forts3 alias as Alice, then verify two-step proposeOwnership / acceptOwnership
    let mut ok_reg = Vec::from(fip4_selector("register(bytes,bytes4)"));
    push_bytes(&mut ok_reg, &valid_pub);
    ok_reg.extend_from_slice(&valid_csum);
    let res_ok = vm_call(
        &vm,
        &provider,
        addr_active,
        prep.code_hash,
        &prep.component_bytes,
        alice,
        3,
        ok_reg,
    )
    .await;
    let short_addr: [u8; 32] = match res_ok.status {
        VmStatus::Success(b) => b.try_into().expect("32-byte shortAddress"),
        other => panic!("register failed: {other:?}"),
    };

    // Non-owner Charlie cannot proposeOwnership
    let bob_tag40 = fort_crypto::derive_tag40(bob, TEST_CHAIN_ID, addr_active);
    let mut prop_bad = Vec::from(fip4_selector("proposeOwnership(bytes32,tag40)"));
    prop_bad.extend_from_slice(&short_addr);
    prop_bad.extend_from_slice(&bob_tag40);
    assert!(
        matches!(
            vm_call(&vm, &provider, addr_active, prep.code_hash, &prep.component_bytes, charlie, 4, prop_bad)
                .await
                .status,
            VmStatus::Reverted(ref s) if s.contains("not owner")
        )
    );

    // Alice proposes Bob as pending owner; Bob is not owner yet until acceptOwnership!
    let mut prop_ok = Vec::from(fip4_selector("proposeOwnership(bytes32,tag40)"));
    prop_ok.extend_from_slice(&short_addr);
    prop_ok.extend_from_slice(&bob_tag40);
    assert!(
        vm_call(&vm, &provider, addr_active, prep.code_hash, &prep.component_bytes, alice, 4, prop_ok)
            .await
            .status
            .is_success()
    );

    // Non-pending Charlie cannot acceptOwnership
    let mut acc_pl = Vec::from(fip4_selector("acceptOwnership(bytes32)"));
    acc_pl.extend_from_slice(&short_addr);
    assert!(
        matches!(
            vm_call(&vm, &provider, addr_active, prep.code_hash, &prep.component_bytes, charlie, 5, acc_pl.clone())
                .await
                .status,
            VmStatus::Reverted(ref s) if s.contains("not pending owner")
        )
    );

    // Bob calls acceptOwnership -> becomes sole owner!
    assert!(
        vm_call(&vm, &provider, addr_active, prep.code_hash, &prep.component_bytes, bob, 6, acc_pl)
            .await
            .status
            .is_success()
    );
    let mut get_pl = Vec::from(fip4_selector("getAlias(bytes32)"));
    get_pl.extend_from_slice(&short_addr);
    let alias_info = match vm_call(
        &vm,
        &provider,
        addr_active,
        prep.code_hash,
        &prep.component_bytes,
        bob,
        6,
        get_pl,
    )
    .await
    .status
    {
        VmStatus::Success(b) => b,
        other => panic!("getAlias failed: {other:?}"),
    };
    assert_eq!(&alias_info[0..32], &bob, "owner must be transferred to Bob");

    // Previous owner Alice can no longer rotate; Bob CAN rotate to a fresh ML-KEM-1024 key!
    let kem2 = KemKeypair::generate_with_alg(KemAlg::MlKem1024).unwrap();
    let (pub2, csum2) = build_valid_forts3_from_ek(&kem2.encapsulation_key);
    let mut rot_pl = Vec::from(fip4_selector("rotate(bytes32,bytes,bytes4)"));
    rot_pl.extend_from_slice(&short_addr);
    push_bytes(&mut rot_pl, &pub2);
    rot_pl.extend_from_slice(&csum2);
    assert!(
        matches!(
            vm_call(&vm, &provider, addr_active, prep.code_hash, &prep.component_bytes, alice, 7, rot_pl.clone())
                .await
                .status,
            VmStatus::Reverted(ref s) if s.contains("not owner")
        )
    );
    assert!(
        vm_call(&vm, &provider, addr_active, prep.code_hash, &prep.component_bytes, bob, 8, rot_pl)
            .await
            .status
            .is_success()
    );
    let mut res_q = Vec::from(fip4_selector("resolve(bytes32)"));
    res_q.extend_from_slice(&short_addr);
    let resolved = match vm_call(
        &vm,
        &provider,
        addr_active,
        prep.code_hash,
        &prep.component_bytes,
        charlie,
        9,
        res_q,
    )
    .await
    .status
    {
        VmStatus::Success(b) => b,
        other => panic!("resolve failed: {other:?}"),
    };
    // `execute` encodes `bytes memory` return with u16 LE length prefix (1605)
    assert_eq!(&resolved[..2], &1605u16.to_le_bytes());
    assert_eq!(&resolved[2..1603], pub2.as_slice());
    assert_eq!(&resolved[1603..1607], &csum2);
}
