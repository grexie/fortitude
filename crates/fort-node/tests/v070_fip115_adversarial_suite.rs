//! Mandatory Adversarial State-Machine Test Suite for `FIP-115` (`v0.7.0`, Protocol V11).
//!
//! Exercises ALL 8 pre-activation adversarial gates defined in `specs/FIP-115.md` §7 against
//! a real compiled `wasm32-wasip2` component (`examples/fip115-custody-vault`), live `FortVm`,
//! live Protocol V11 `FortNode` with real `FortV05KoalaAir` ZK-STARK proofs, `SqliteStateProvider`,
//! `FullStateSnapshot` (`FORTSS01`) verification, and `FIP-104` `SupplySnapshot` conservation.

use fort_crypto::{
    compute_value_commitment, random_bytes, sha3_256, Address, EncryptedNote, KemAlg, PqKeypair,
    ShieldedNote, ShieldedPublicInputs, ShieldedWallet, SigAlg, SpendWitness, StarkShieldedEngine,
    NATIVE_FORT_ASSET_ID,
};
use fort_node::economics::{SupplySnapshot, CALL};
use fort_node::types::{ShieldedTxBody, TxBody, TxEnvelope, TxKind, TxWitness};
use fort_node::{
    BftVote, BftVoteType, FortNode, NodeConfig, ProtocolParams, ProtocolSchedule,
    QuorumCertificate,
};
use fort_state::{
    custody_state_key, treasury::vesting_contract_address, AccessScope, Account, BucketState,
    MemoryStateProvider, SqliteStateProvider, StateProvider, StateSnapshot, StateWriteBatch,
    MIN_BUCKET_AMOUNT,
};
use fort_vm::{ChainCallContext, FortVm, VmStatus};
use std::collections::BTreeSet;
use std::sync::Arc;

fn load_fip115_wasm() -> Vec<u8> {
    std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../examples/fip115-custody-vault/target/wasm32-wasip2/release/fip115_custody_vault.wasm"
    ))
    .expect("build examples/fip115-custody-vault with --target wasm32-wasip2 --release")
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
    scope: AccessScope,
    payload: Vec<u8>,
) -> fort_vm::VmExecutionResult {
    let acct = provider.get_account(&contract).unwrap().unwrap_or_default();
    let budget = if matches!(scope, AccessScope::Unrestricted) {
        acct.balance.saturating_add(attached.unwrap_or(0))
    } else {
        attached.unwrap_or(0)
    };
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
            scope,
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
async fn fip115_adversarial_gates_1_through_7_live_wasm_vm() {
    let wasm = load_fip115_wasm();
    // Protocol V10 VM MUST NOT be able to link `solid:chain-ctx/custody@0.1.0`!
    let vm_v10 = FortVm::with_defaults().unwrap().for_protocol(10);
    assert!(
        vm_v10.prepare_contract_onchain(&wasm).is_err(),
        "V10 VM must reject FIP-115 custody import"
    );

    let vm = FortVm::with_v16_defaults().unwrap();
    let prep = vm.prepare_contract_onchain(&wasm).unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let contract = Address([0xC1u8; 32]);
    let helper = Address([0xC2u8; 32]);
    let mut seed = StateWriteBatch::default();
    seed.code
        .insert(prep.code_hash, prep.component_bytes.clone());
    seed.accounts.insert(
        contract,
        Account {
            code_hash: Some(prep.code_hash),
            ..Default::default()
        },
    );
    seed.accounts.insert(
        helper,
        Account {
            code_hash: Some(prep.code_hash),
            ..Default::default()
        },
    );
    provider.commit_batch(seed).unwrap();

    // --- Gate 2: Unaccepted value rollback, double-accept rejection, and reverting delegate-call ---
    let res_unaccepted = vm_call(
        &vm,
        &provider,
        contract,
        prep.code_hash,
        &prep.component_bytes,
        10,
        Some(5 * MIN_BUCKET_AMOUNT),
        AccessScope::Unrestricted,
        vec![0x02],
    )
    .await;
    assert!(
        matches!(res_unaccepted.status, VmStatus::Reverted(ref s) if s.contains("accept-custody")),
        "unaccepted attached_value MUST revert atomically: {:?}",
        res_unaccepted.status
    );
    assert!(res_unaccepted.write_batch.is_none());
    assert!(provider.get_custody_state(&contract).unwrap().is_none());

    // Double accept-custody() MUST fail
    let res_double = vm_call(
        &vm,
        &provider,
        contract,
        prep.code_hash,
        &prep.component_bytes,
        10,
        Some(5 * MIN_BUCKET_AMOUNT),
        AccessScope::Unrestricted,
        vec![0x03],
    )
    .await;
    assert!(!res_double.status.is_success());

    // Reverting nested delegate-call that called accept-custody() rolls back cleanly so parent accept succeeds!
    let mut del_payload = vec![0x04];
    del_payload.extend_from_slice(helper.as_bytes());
    let res_del = vm_call(
        &vm,
        &provider,
        contract,
        prep.code_hash,
        &prep.component_bytes,
        10,
        Some(10 * MIN_BUCKET_AMOUNT),
        AccessScope::Unrestricted,
        del_payload,
    )
    .await;
    assert!(
        res_del.status.is_success(),
        "parent accept after reverting delegate-call must succeed: {:?}",
        res_del.status
    );
    assert_eq!(res_del.custody_accepted_amount, 10 * MIN_BUCKET_AMOUNT);
    assert_eq!(
        provider
            .get_custody_state(&contract)
            .unwrap()
            .unwrap()
            .custody_balance,
        10 * MIN_BUCKET_AMOUNT
    );

    // --- Gate 3: FIP-101 vesting contract forbidden as FIP-115 custody target ---
    let vesting_addr = vesting_contract_address(0);
    let mut vb = StateWriteBatch::default();
    vb.accounts.insert(
        vesting_addr,
        Account {
            code_hash: Some(prep.code_hash),
            ..Default::default()
        },
    );
    provider.commit_batch(vb).unwrap();
    let res_vest = vm_call(
        &vm,
        &provider,
        vesting_addr,
        prep.code_hash,
        &prep.component_bytes,
        11,
        Some(MIN_BUCKET_AMOUNT),
        AccessScope::Unrestricted,
        vec![0x01],
    )
    .await;
    assert!(!res_vest.status.is_success(), "FIP-101 vesting contract must fail FIP-115 accept-custody");

    // --- Gate 4: Parallel Wave & FIP-2930 Isolation ---
    let restricted_no_custody = AccessScope::Restricted {
        reads: BTreeSet::new(),
        writes: BTreeSet::new(),
        delegate_targets: BTreeSet::new(),
    };
    let res_shared = vm_call(
        &vm,
        &provider,
        contract,
        prep.code_hash,
        &prep.component_bytes,
        12,
        None,
        restricted_no_custody,
        vec![0x10]
            .into_iter()
            .chain(1u128.to_le_bytes())
            .collect(),
    )
    .await;
    assert!(
        !res_shared.status.is_success(),
        "undeclared shared-wave custody mutation MUST fail"
    );
    // Declaring canonical `custody_state_key(&contract)` in `write_set` grants exclusive custody access!
    let mut writes_with_custody = BTreeSet::new();
    writes_with_custody.insert(custody_state_key(&contract).to_vec());
    let restricted_with_custody = AccessScope::Restricted {
        reads: BTreeSet::new(),
        writes: writes_with_custody,
        delegate_targets: BTreeSet::new(),
    };
    let res_excl = vm_call(
        &vm,
        &provider,
        contract,
        prep.code_hash,
        &prep.component_bytes,
        12,
        None,
        restricted_with_custody,
        vec![0x10]
            .into_iter()
            .chain(MIN_BUCKET_AMOUNT.to_le_bytes())
            .collect(),
    )
    .await;
    assert!(res_excl.status.is_success());
    assert_eq!(res_excl.custody_burned, MIN_BUCKET_AMOUNT);
    // Remaining custody balance = 9 * MIN_BUCKET_AMOUNT

    // --- Gate 1: Reserve 7 * MIN in bucket B1, then attempt malicious mint / reserved_total theft ---
    let bid1 = sha3_256(b"bucket-1");
    let bid2 = sha3_256(b"bucket-2");
    let oid = sha3_256(b"fort:fip115:party:v1:owner");
    let ben = sha3_256(b"fort:fip115:party:v1:beneficiary");
    let mut res_b1 = vec![0x08];
    res_b1.extend_from_slice(&bid1);
    res_b1.extend_from_slice(&oid);
    res_b1.extend_from_slice(&ben);
    res_b1.extend_from_slice(&(7 * MIN_BUCKET_AMOUNT).to_le_bytes());
    res_b1.extend_from_slice(&100u64.to_le_bytes());
    let r = vm_call(
        &vm,
        &provider,
        contract,
        prep.code_hash,
        &prep.component_bytes,
        13,
        None,
        AccessScope::Unrestricted,
        res_b1,
    )
    .await;
    assert!(r.status.is_success());
    // Now free_balance = 2 * MIN, reserved_total = 7 * MIN.
    // Attempt legacy `emit-shielded-output` for 3 * MIN (exceeds free_balance!) -> MUST FAIL!
    let bob = ShieldedWallet::generate().unwrap();
    let bob_addr = bob.payment_address();
    let mut steal_legacy = vec![0x12];
    steal_legacy.push(bob_addr.kem_alg.to_byte());
    steal_legacy.extend_from_slice(&bob_addr.viewing_ek);
    steal_legacy.extend_from_slice(&bob_addr.spend_pk);
    steal_legacy.extend_from_slice(&(3 * MIN_BUCKET_AMOUNT).to_le_bytes());
    let r_steal = vm_call(
        &vm,
        &provider,
        contract,
        prep.code_hash,
        &prep.component_bytes,
        14,
        None,
        AccessScope::Unrestricted,
        steal_legacy,
    )
    .await;
    assert!(
        !r_steal.status.is_success(),
        "legacy emit-shielded-output MUST NEVER spend reserved_total"
    );

    // Attempt caller-sealed payout from bucket exceeding bucket.balance (8 * MIN > 7 * MIN) -> MUST FAIL!
    let (over_note, over_enc) = EncryptedNote::seal(
        &bob_addr,
        8 * MIN_BUCKET_AMOUNT,
        NATIVE_FORT_ASSET_ID,
        b"over",
    )
    .unwrap();
    let mut over_pay = vec![0x0E];
    over_pay.extend_from_slice(&bid1);
    over_pay.extend_from_slice(&(8 * MIN_BUCKET_AMOUNT).to_le_bytes());
    over_pay.extend_from_slice(&0u128.to_le_bytes());
    encode_sealed_envelope(&mut over_pay, &over_note, &over_enc);
    assert!(
        !vm_call(
            &vm,
            &provider,
            contract,
            prep.code_hash,
            &prep.component_bytes,
            14,
            None,
            AccessScope::Unrestricted,
            over_pay,
        )
        .await
        .status
        .is_success()
    );

    // --- Gate 5: Expiry-vs-Encumbrance & final_reclaim_height liveness ---
    // At height 100 (right at acceptance_expiry, inside grace window), encumber 5 * MIN until height 120
    let mut enc_cmd = vec![0x09];
    enc_cmd.extend_from_slice(&bid1);
    enc_cmd.extend_from_slice(&(5 * MIN_BUCKET_AMOUNT).to_le_bytes());
    enc_cmd.extend_from_slice(&120u64.to_le_bytes());
    assert!(
        vm_call(
            &vm,
            &provider,
            contract,
            prep.code_hash,
            &prep.component_bytes,
            100,
            None,
            AccessScope::Unrestricted,
            enc_cmd,
        )
        .await
        .status
        .is_success()
    );
    // At height 110 (< 120): cannot release 3 * MIN (only 2 * MIN unencumbered), cannot expire-encumbrance!
    let mut rel_too_much = vec![0x0A];
    rel_too_much.extend_from_slice(&bid1);
    rel_too_much.extend_from_slice(&(3 * MIN_BUCKET_AMOUNT).to_le_bytes());
    assert!(
        !vm_call(
            &vm,
            &provider,
            contract,
            prep.code_hash,
            &prep.component_bytes,
            110,
            None,
            AccessScope::Unrestricted,
            rel_too_much,
        )
        .await
        .status
        .is_success()
    );
    let mut exp_early = vec![0x0B];
    exp_early.extend_from_slice(&bid1);
    assert!(
        !vm_call(
            &vm,
            &provider,
            contract,
            prep.code_hash,
            &prep.component_bytes,
            110,
            None,
            AccessScope::Unrestricted,
            exp_early.clone(),
        )
        .await
        .status
        .is_success()
    );
    // Releasing exact unencumbered 2 * MIN succeeds!
    let mut rel_ok = vec![0x0A];
    rel_ok.extend_from_slice(&bid1);
    rel_ok.extend_from_slice(&(2 * MIN_BUCKET_AMOUNT).to_le_bytes());
    assert!(
        vm_call(
            &vm,
            &provider,
            contract,
            prep.code_hash,
            &prep.component_bytes,
            110,
            None,
            AccessScope::Unrestricted,
            rel_ok,
        )
        .await
        .status
        .is_success()
    );
    // At height 120 (== final_reclaim_height): expire-encumbrance clears 5 * MIN -> full release & close!
    let exp_res = vm_call(
        &vm,
        &provider,
        contract,
        prep.code_hash,
        &prep.component_bytes,
        120,
        None,
        AccessScope::Unrestricted,
        exp_early,
    )
    .await;
    assert_eq!(
        exp_res.status,
        VmStatus::Success((5 * MIN_BUCKET_AMOUNT).to_le_bytes().to_vec())
    );
    let mut rel_rest = vec![0x0A];
    rel_rest.extend_from_slice(&bid1);
    rel_rest.extend_from_slice(&(5 * MIN_BUCKET_AMOUNT).to_le_bytes());
    assert!(
        vm_call(
            &vm,
            &provider,
            contract,
            prep.code_hash,
            &prep.component_bytes,
            120,
            None,
            AccessScope::Unrestricted,
            rel_rest,
        )
        .await
        .status
        .is_success()
    );
    let mut cls = vec![0x0C];
    cls.extend_from_slice(&bid1);
    assert!(
        vm_call(
            &vm,
            &provider,
            contract,
            prep.code_hash,
            &prep.component_bytes,
            120,
            None,
            AccessScope::Unrestricted,
            cls,
        )
        .await
        .status
        .is_success()
    );
    assert_eq!(
        provider
            .get_custody_bucket(&contract, &bid1)
            .unwrap()
            .unwrap()
            .state,
        BucketState::Closed
    );

    // --- Gate 6: Bucket Recycling Epoch Increment (1 -> 2) & MIN_BUCKET_AMOUNT Enforcement ---
    let mut rec_dust = vec![0x0D];
    rec_dust.extend_from_slice(&bid1);
    rec_dust.extend_from_slice(&oid);
    rec_dust.extend_from_slice(&ben);
    rec_dust.extend_from_slice(&(MIN_BUCKET_AMOUNT - 1).to_le_bytes());
    rec_dust.extend_from_slice(&200u64.to_le_bytes());
    assert!(
        !vm_call(
            &vm,
            &provider,
            contract,
            prep.code_hash,
            &prep.component_bytes,
            121,
            None,
            AccessScope::Unrestricted,
            rec_dust,
        )
        .await
        .status
        .is_success()
    );
    let mut rec_ok = vec![0x0D];
    rec_ok.extend_from_slice(&bid1);
    rec_ok.extend_from_slice(&oid);
    rec_ok.extend_from_slice(&ben);
    rec_ok.extend_from_slice(&(4 * MIN_BUCKET_AMOUNT).to_le_bytes());
    rec_ok.extend_from_slice(&200u64.to_le_bytes());
    let rec_res = vm_call(
        &vm,
        &provider,
        contract,
        prep.code_hash,
        &prep.component_bytes,
        121,
        None,
        AccessScope::Unrestricted,
        rec_ok,
    )
    .await;
    assert_eq!(rec_res.status, VmStatus::Success(2u64.to_le_bytes().to_vec()));

    // --- Gate 7: Batch Rebalance (Contractions Fund Expansions + Atomic Rollback on Failure) ---
    // Reserve all remaining 5 * MIN in bid2 so free_balance == 0!
    let mut res_b2 = vec![0x08];
    res_b2.extend_from_slice(&bid2);
    res_b2.extend_from_slice(&oid);
    res_b2.extend_from_slice(&ben);
    res_b2.extend_from_slice(&(5 * MIN_BUCKET_AMOUNT).to_le_bytes());
    res_b2.extend_from_slice(&200u64.to_le_bytes());
    assert!(
        vm_call(
            &vm,
            &provider,
            contract,
            prep.code_hash,
            &prep.component_bytes,
            122,
            None,
            AccessScope::Unrestricted,
            res_b2,
        )
        .await
        .status
        .is_success()
    );
    // [Expand(bid1, 2*MIN), Contract(bid2, 2*MIN)] with free_balance == 0 MUST SUCCEED!
    let mut reb_ok = vec![0x13, 2];
    reb_ok.extend_from_slice(&bid1);
    reb_ok.push(1);
    reb_ok.extend_from_slice(&(2 * MIN_BUCKET_AMOUNT).to_le_bytes());
    reb_ok.extend_from_slice(&bid2);
    reb_ok.push(0);
    reb_ok.extend_from_slice(&(2 * MIN_BUCKET_AMOUNT).to_le_bytes());
    let reb_res = vm_call(
        &vm,
        &provider,
        contract,
        prep.code_hash,
        &prep.component_bytes,
        123,
        None,
        AccessScope::Unrestricted,
        reb_ok,
    )
    .await;
    assert!(reb_res.status.is_success(), "reb_ok failed: {:?}", reb_res.status);
    assert_eq!(
        provider
            .get_custody_bucket(&contract, &bid1)
            .unwrap()
            .unwrap()
            .balance,
        6 * MIN_BUCKET_AMOUNT
    );
    assert_eq!(
        provider
            .get_custody_bucket(&contract, &bid2)
            .unwrap()
            .unwrap()
            .balance,
        3 * MIN_BUCKET_AMOUNT
    );
    // Failing batch: [Contract(bid1, 1*MIN), Expand(bid2, 99*MIN)] MUST roll back bid1!
    let mut reb_fail = vec![0x13, 2];
    reb_fail.extend_from_slice(&bid1);
    reb_fail.push(0);
    reb_fail.extend_from_slice(&MIN_BUCKET_AMOUNT.to_le_bytes());
    reb_fail.extend_from_slice(&bid2);
    reb_fail.push(1);
    reb_fail.extend_from_slice(&(99 * MIN_BUCKET_AMOUNT).to_le_bytes());
    assert!(
        !vm_call(
            &vm,
            &provider,
            contract,
            prep.code_hash,
            &prep.component_bytes,
            124,
            None,
            AccessScope::Unrestricted,
            reb_fail,
        )
        .await
        .status
        .is_success()
    );
    assert_eq!(
        provider
            .get_custody_bucket(&contract, &bid1)
            .unwrap()
            .unwrap()
            .balance,
        6 * MIN_BUCKET_AMOUNT,
        "failing rebalance batch must leave earlier ops untouched"
    );
}

#[tokio::test]
async fn fip115_gate_8_live_v11_stark_block_sealed_payout_fip104_sqlite_and_snapshot() {
    let wasm = load_fip115_wasm();
    let tmp_db = std::env::temp_dir().join(format!(
        "fort-fip115-gate8-{}.sqlite",
        hex::encode(random_bytes::<8>().unwrap())
    ));
    let provider = Arc::new(SqliteStateProvider::open(&tmp_db).unwrap());

    let val_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let mut cfg = NodeConfig::devnet_default().unwrap();
    cfg.validator_key = val_kp.clone();
    cfg.trusted_validators = vec![val_kp.address()];
    cfg.protocol_schedule = ProtocolSchedule {
        base: ProtocolParams::v11_070_genesis_econ(),
        upgrades: vec![],
        local_upgrade_signal: None,
    };

    let vm = FortVm::with_v11_defaults().unwrap();
    let prep = vm.prepare_contract_onchain(&wasm).unwrap();
    let contract = Address([0xD5u8; 32]);
    let mut seed = StateWriteBatch::default();
    seed.code
        .insert(prep.code_hash, prep.component_bytes.clone());
    seed.accounts.insert(
        contract,
        Account {
            code_hash: Some(prep.code_hash),
            ..Default::default()
        },
    );
    provider.commit_batch(seed).unwrap();

    let node = FortNode::new(cfg, provider.clone(), FortVm::with_defaults().unwrap());
    let alice = ShieldedWallet::from_master_seed_with_kem(&[0xA1u8; 32], KemAlg::MlKem768).unwrap();
    let bob = ShieldedWallet::from_master_seed_with_kem(&[0xB2u8; 32], KemAlg::MlKem768).unwrap();

    // Mint 20 * MIN_BUCKET_AMOUNT genesis shielded note to Alice
    let total_in = 20 * MIN_BUCKET_AMOUNT;
    let (in_note, leaf_idx, _) = node
        .mint_genesis_shielded_note(&alice.payment_address(), total_in, b"fip115-in")
        .unwrap();
    let path = node.note_merkle_path(leaf_idx).unwrap().unwrap();
    let anchor_root = path.compute_root(&in_note.commitment());

    // Build a REAL FortV05KoalaAir STARK tx attaching 10 * MIN_BUCKET_AMOUNT into `contract`:
    //   accept(10*MIN) -> reserve(8*MIN) -> payout-from-bucket-sealed(3*MIN to Bob) -> burn-from-bucket(1*MIN)
    // Expected resulting custody_balance = 10 - 3 - 1 = 6 * MIN; total_contract_burned = 1 * MIN!
    let attached = 10 * MIN_BUCKET_AMOUNT;
    let gas_limit = 500_000u64;
    let fee = 5 * CALL; // 500_000_000_000 == exact FIP-100 ContractCall fee for 500k fuel
    let change = total_in - attached - fee;

    let (bob_note, bob_enc) = EncryptedNote::seal(
        &bob.payment_address(),
        3 * MIN_BUCKET_AMOUNT,
        NATIVE_FORT_ASSET_ID,
        b"fip115-sealed-secret",
    )
    .unwrap();
    let bid = sha3_256(b"v11-live-bucket");
    let oid = sha3_256(b"fort:fip115:party:v1:alice");
    let ben = sha3_256(b"fort:fip115:party:v1:bob");
    let mut payload = vec![0x14];
    payload.extend_from_slice(&bid);
    payload.extend_from_slice(&oid);
    payload.extend_from_slice(&ben);
    payload.extend_from_slice(&(8 * MIN_BUCKET_AMOUNT).to_le_bytes());
    payload.extend_from_slice(&500u64.to_le_bytes());
    payload.extend_from_slice(&(3 * MIN_BUCKET_AMOUNT).to_le_bytes());
    payload.extend_from_slice(&MIN_BUCKET_AMOUNT.to_le_bytes());
    encode_sealed_envelope(&mut payload, &bob_note, &bob_enc);

    let (chg_note, chg_enc) =
        EncryptedNote::seal(&alice.payment_address(), change, NATIVE_FORT_ASSET_ID, b"chg")
            .unwrap();
    let (decoy_note, decoy_enc) = EncryptedNote::seal(
        &ShieldedWallet::from_master_seed_with_kem(&[0xD3u8; 32], KemAlg::MlKem768)
            .unwrap()
            .payment_address(),
        0,
        NATIVE_FORT_ASSET_ID,
        &[],
    )
    .unwrap();
    let (dummy_spend, nf1) = alice.dummy_spend().unwrap();
    let val_blind = random_bytes::<32>().unwrap();
    let val_cm = compute_value_commitment(attached, &val_blind);
    let caller_tag = alice.derive_caller_tag(&contract, None);

    let body = TxBody {
        chain_id: node.chain_id(),
        gas_limit,
        gas_price: 10,
        read_set: vec![],
        write_set: vec![],
        kind: TxKind::Shielded(ShieldedTxBody {
            anchor_root,
            nullifiers: vec![alice.nullifier_for(&in_note), nf1],
            output_commitments: vec![chg_note.commitment(), decoy_note.commitment()],
            encrypted_notes: vec![chg_enc, decoy_enc],
            attached_value_commitment: val_cm,
            disclosed_value: Some(attached),
            has_mode_b_deposit: false,
            fee,
            caller_tag,
            target_contract: Some(contract),
            deploy_salt: None,
            payload,
            fee_sponsor: None,
        }),
    };
    let pub_in: ShieldedPublicInputs = body
        .shielded_public_inputs_for_protocol(node.genesis_hash(), 11)
        .expect("public inputs");
    let proof = StarkShieldedEngine::prove_for_protocol(
        &alice,
        &[SpendWitness::real(in_note, path), dummy_spend],
        &[chg_note, decoy_note],
        attached,
        &val_blind,
        None,
        &pub_in,
        11,
    )
    .expect("prove KoalaBear STARK with attached_value");

    let tx = TxEnvelope {
        body,
        witness: TxWitness::Shielded(proof),
    };

    // Submit via mempool admission (checks FIP-115 deployed contract ingress) and finalize V11 block!
    node.submit_tx(tx).expect("submit V11 FIP-115 tx");
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let staged = node
        .build_block_proposal(0, now_ms, None, vec![])
        .await
        .expect("build V11 block");
    assert_eq!(staged.block.receipts.len(), 1);
    assert!(
        staged.block.receipts[0].success,
        "FIP-115 tx must succeed: {}",
        staged.block.receipts[0].status
    );
    let vote = BftVote::sign(
        node.chain_id(),
        node.genesis_hash(),
        11,
        1,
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
        .expect("commit V11 block");

    // 1. Verify Bob's wallet decrypts the off-chain CSPRNG sealed note emitted by payout-from-bucket-sealed!
    let all_notes = node.list_notes(0, 16).unwrap();
    let bob_found: Vec<ShieldedNote> = all_notes
        .iter()
        .filter_map(|rec| bob.try_open_note(&rec.commitment, &rec.encrypted_note))
        .collect();
    assert_eq!(bob_found.len(), 1, "Bob must discover and open his sealed payout note");
    assert_eq!(bob_found[0].value, 3 * MIN_BUCKET_AMOUNT);
    assert!(bob_found[0].memo.starts_with(b"fip115-sealed-secret"));

    // 2. Verify FIP-104 SupplySnapshot & BlockHeader.supply_root exact reconciliation!
    let snap: SupplySnapshot = node.supply_snapshot();
    assert_eq!(snap.total_base_fee_burned, fee);
    assert_eq!(snap.total_contract_burned, MIN_BUCKET_AMOUNT);
    assert_eq!(snap.total_contract_custody, 6 * MIN_BUCKET_AMOUNT);
    snap.verify_invariants_for_chain(node.chain_id()).unwrap();
    let blk1 = node.get_block(1).unwrap();
    let supply_ext1 = provider.get_supply_ext().unwrap();
    assert_eq!(
        blk1.header.supply_root,
        Some(fort_state::SupplyState::from(snap).supply_root_with_ext(&supply_ext1))
    );

    // 3. Verify SQLite persistence across reopen AND FullStateSnapshot (`FORTSS01`) export/import!
    let expected_roots = provider.state_roots().unwrap();
    let expected_manifest = provider.compute_manifest_hash().unwrap();
    let exported = provider.export_snapshot().unwrap();
    drop(node);
    drop(provider);

    let reopened = SqliteStateProvider::open(&tmp_db).unwrap();
    assert_eq!(reopened.state_roots().unwrap(), expected_roots);
    assert_eq!(reopened.compute_manifest_hash().unwrap(), expected_manifest);
    assert_eq!(
        reopened
            .get_custody_state(&contract)
            .unwrap()
            .unwrap()
            .custody_balance,
        6 * MIN_BUCKET_AMOUNT
    );
    assert_eq!(
        reopened
            .get_custody_bucket(&contract, &bid)
            .unwrap()
            .unwrap()
            .balance,
        4 * MIN_BUCKET_AMOUNT
    );

    // Import exported snapshot into a fresh MemoryStateProvider and verify exact roots + tamper rejection!
    let replica = MemoryStateProvider::new();
    replica
        .import_snapshot_verified(exported.clone(), expected_roots, Some(expected_manifest))
        .expect("verified snapshot import with FIP-115 custody");
    assert_eq!(replica.state_roots().unwrap(), expected_roots);

    // Tampering with custody_balance in snapshot MUST fail closed ([FIP115-AUDIT-L01])!
    let mut bad_snap = exported;
    bad_snap.custody_states[0].1.custody_balance += 1;
    let replica2 = MemoryStateProvider::new();
    assert!(
        replica2
            .import_snapshot_verified(bad_snap, expected_roots, Some(expected_manifest))
            .is_err(),
        "tampered FIP-115 custody snapshot must fail closed"
    );

    let _ = std::fs::remove_file(&tmp_db);
}

#[tokio::test]
async fn vm_aud_02_legacy_emit_cannot_double_mint_or_spend_unaccepted_custody() {
    let wasm = load_fip115_wasm();
    let code_hash = sha3_256(&wasm);
    let contract = Address([0x99u8; 32]);
    let provider = Arc::new(MemoryStateProvider::new());
    let mut setup = StateWriteBatch::default();
    setup.code.insert(code_hash, wasm.clone());
    setup.accounts.insert(
        contract,
        Account {
            nonce: 0,
            balance: 5 * MIN_BUCKET_AMOUNT,
            code_hash: Some(code_hash),
            storage_root: [0u8; 32],
        },
    );
    provider.commit_batch(setup).unwrap();

    let vm = FortVm::with_v16_defaults().unwrap();
    let bob = ShieldedWallet::generate().unwrap();
    let bob_pa = bob.payment_address();

    // 1. Legacy emit-shielded-output (0x12) attempting to spend MORE than existing account balance
    //    using unaccepted attached_value MUST fail closed under V16!
    let mut over_payload = vec![0x12];
    over_payload.push(bob_pa.kem_alg.to_byte());
    over_payload.extend_from_slice(&bob_pa.viewing_ek);
    over_payload.extend_from_slice(&bob_pa.spend_pk);
    over_payload.extend_from_slice(&(6 * MIN_BUCKET_AMOUNT).to_le_bytes());
    let res_over = vm_call(
        &vm,
        &provider,
        contract,
        code_hash,
        &wasm,
        10,
        Some(5 * MIN_BUCKET_AMOUNT),
        AccessScope::Unrestricted,
        over_payload,
    )
    .await;
    assert!(
        !matches!(res_over.status, VmStatus::Success(_)),
        "[VM-AUD-02] legacy emit must NEVER spend unaccepted attached_value"
    );
    assert_eq!(
        provider.get_account(&contract).unwrap().unwrap().balance,
        5 * MIN_BUCKET_AMOUNT
    );

    // 2. Legacy emit-shielded-output (0x12) spending valid pre-existing balance (2 * MIN)
    //    MUST debit custody_state directly so total custody drops from 5 -> 3 (never double-counted)!
    let mut ok_payload = vec![0x12];
    ok_payload.push(bob_pa.kem_alg.to_byte());
    ok_payload.extend_from_slice(&bob_pa.viewing_ek);
    ok_payload.extend_from_slice(&bob_pa.spend_pk);
    ok_payload.extend_from_slice(&(2 * MIN_BUCKET_AMOUNT).to_le_bytes());
    let res_ok = vm_call(
        &vm,
        &provider,
        contract,
        code_hash,
        &wasm,
        11,
        None,
        AccessScope::Unrestricted,
        ok_payload,
    )
    .await;
    assert!(
        matches!(res_ok.status, VmStatus::Success(_)),
        "valid legacy emit from free custody should succeed: {:?}",
        res_ok.status
    );
    assert_eq!(
        provider
            .get_custody_state(&contract)
            .unwrap()
            .unwrap()
            .custody_balance,
        3 * MIN_BUCKET_AMOUNT,
        "[VM-AUD-02] legacy emit MUST debit ContractCustodyState directly"
    );
    assert_eq!(
        provider.get_account(&contract).unwrap().unwrap().balance,
        3 * MIN_BUCKET_AMOUNT
    );
}
