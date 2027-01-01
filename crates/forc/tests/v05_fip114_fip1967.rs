//! End-to-end integration tests for Fortitude v0.5.0:
//! - `FIP-1967`: Standard Upgradeable Proxy, canonical NIST `SHA3-256` slots, `fallback()` raw
//!   forwarding, deterministic bounded-depth `delegate-call`, state preservation across V1 -> V2
//!   upgrade, atomic child revert rollback, permanent `freezeImplementation()`, depth > 8 guard,
//!   `FIP-101` vesting immutability guard, and V6 protocol gating.
//! - `FIP-114` Level 1: Forlica `crypto.poseidon2`, `crypto.poseidon2Compress`, `zk.verify`
//!   verifying a real KoalaBear + Poseidon2 `FortV05KoalaAir` STARK proof inside `fort-vm`,
//!   `msg.callerTag`, `msg.attachedCommitment`, `msg.disclosedValue`, and `shielded.emitNote`.

use forc::{compile_for, StorageTarget};
use fort_crypto::{
    fip4_selector, hash_bytes_to_koala_bytes32, koala_leaf_verifier_id_for_protocol,
    koala_merkle_hash_bytes32_strict, sha3_256, Address, EncryptedNote, KemAlg,
    ShieldedPublicInputs, ShieldedWallet, SpendWitness, StarkShieldedEngine, NATIVE_FORT_ASSET_ID,
};
use fort_state::{
    AccessScope, Account, MemoryStateProvider, StateProvider, StateSnapshot, StateWriteBatch,
};
use fort_vm::{
    ChainCallContext, FortVm, VmStatus, PROXY_ADMIN_SLOT, PROXY_FROZEN_SLOT,
    PROXY_IMPLEMENTATION_SLOT,
};
use std::sync::Arc;

const COUNTER_V1_FOR: &str = r#"
pragma forlica ^0.1.0;

contract CounterV1 {
    uint256 public count;
    tag40 public lastCaller;

    function add(uint256 n) external returns (uint256) {
        count += n;
        lastCaller = msg.callerTag;
        return count;
    }

    function version() external pure returns (uint64) {
        return 1;
    }

    function failAfterMutate(uint256 n) external returns (uint256) {
        count += n;
        revert("v1 intentional child revert");
    }
}
"#;

const COUNTER_V2_FOR: &str = r#"
pragma forlica ^0.1.0;

contract CounterV2 {
    uint256 public count;
    tag40 public lastCaller;

    // V2 doubles the increment while preserving V1's exact storage layout!
    function add(uint256 n) external returns (uint256) {
        count += n * 2;
        lastCaller = msg.callerTag;
        return count;
    }

    function version() external pure returns (uint64) {
        return 2;
    }
}
"#;

const FIP1967_PROXY_FOR: &str = r#"
pragma forlica ^0.1.0;

contract FIP1967Proxy {
    constructor(bytes32 initialImpl, tag32 initialAdmin) {
        sstore(FIP1967_IMPL_SLOT, initialImpl);
        sstore(FIP1967_ADMIN_SLOT, initialAdmin);
    }

    function implementation() external view returns (bytes32) {
        return sload(FIP1967_IMPL_SLOT);
    }

    function admin() external view returns (bytes32) {
        return sload(FIP1967_ADMIN_SLOT);
    }

    function upgradeTo(bytes32 newImpl) external returns (bool) {
        require(bytes32(msg.callerTag) == sload(FIP1967_ADMIN_SLOT), "FIP1967: caller is not admin");
        require(sload(FIP1967_FROZEN_SLOT) == bytes32(0), "FIP1967: proxy is frozen");
        sstore(FIP1967_IMPL_SLOT, newImpl);
        return true;
    }

    function freezeImplementation() external returns (bool) {
        require(bytes32(msg.callerTag) == sload(FIP1967_ADMIN_SLOT), "FIP1967: caller is not admin");
        sstore(FIP1967_FROZEN_SLOT, bytes32(1));
        return true;
    }

    function tryMutateThenDelegate(bytes32 implAddr, bytes memory data) external returns (bytes memory) {
        // Demonstrates calling delegatecall directly from a regular function
        return delegatecall(implAddr, data);
    }

    fallback() external returns (bytes memory) {
        bytes32 impl = sload(FIP1967_IMPL_SLOT);
        require(impl != bytes32(0), "FIP1967: implementation not set");
        return delegatecall(impl, msg.data);
    }
}
"#;

const ZK_LEVEL1_VAULT_FOR: &str = r#"
pragma forlica ^0.1.0;

contract ZkLevel1Vault {
    uint256 public verifiedCount;
    bytes32 public lastHash;

    function hashData(bytes memory data) external returns (bytes32) {
        bytes32 h = crypto.poseidon2(data);
        lastHash = h;
        return h;
    }

    function mergeNodes(bytes32 left, bytes32 right) external returns (bytes32) {
        return crypto.poseidon2Compress(left, right);
    }

    function verifyProof(
        bytes32 verifierId,
        bytes memory proofA,
        bytes memory proofB,
        bytes memory proofC,
        bytes memory proofD,
        bytes memory pubInputs
    ) external returns (bool) {
        bytes memory proof = abi.encodePacked(proofA, proofB, proofC, proofD);
        bool ok = zk.verify(verifierId, proof, pubInputs);
        if (ok) {
            verifiedCount += 1;
        }
        return ok;
    }

    function inspectShielded() external view returns (uint128) {
        require(msg.hasDisclosedValue, "no disclosed value");
        require(msg.attachedCommitment != bytes32(0), "zero commitment");
        return msg.disclosedValue;
    }

    function payoutNote(
        bytes memory recipientEk,
        bytes32 spendPk,
        uint128 value,
        bytes memory memo
    ) external returns (bytes32) {
        return shielded.emitNote(recipientEk, spendPk, value, memo);
    }
}
"#;

fn encode_u256_le(v: u128) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[..16].copy_from_slice(&v.to_le_bytes());
    b
}

fn decode_u256_le(b: &[u8]) -> u128 {
    assert_eq!(b.len(), 32);
    u128::from_le_bytes(b[..16].try_into().unwrap())
}

fn push_fip4_bytes(buf: &mut Vec<u8>, data: &[u8]) {
    assert!(
        data.len() <= u16::MAX as usize,
        "FIP-4 bytes chunk exceeds u16::MAX ({} bytes)",
        data.len()
    );
    buf.extend_from_slice(&(data.len() as u16).to_le_bytes());
    buf.extend_from_slice(data);
}

fn push_fip4_chunked4(buf: &mut Vec<u8>, data: &[u8]) {
    const CHUNK: usize = 65_535;
    assert!(data.len() <= CHUNK * 4, "proof too large: {} bytes", data.len());
    for i in 0..4 {
        let start = (i * CHUNK).min(data.len());
        let end = ((i + 1) * CHUNK).min(data.len());
        push_fip4_bytes(buf, &data[start..end]);
    }
}

#[tokio::test]
async fn fip1967_forlica_proxy_upgrades_freezes_and_enforces_safety_guards() {
    let v1_out = compile_for(COUNTER_V1_FOR, None, StorageTarget::Slots).expect("compile V1");
    let v2_out = compile_for(COUNTER_V2_FOR, None, StorageTarget::Slots).expect("compile V2");
    let proxy_out =
        compile_for(FIP1967_PROXY_FOR, None, StorageTarget::Slots).expect("compile proxy");

    let vm = FortVm::with_v8_defaults().unwrap();
    let p_v1 = vm.prepare_contract(&v1_out.solid_bytes).unwrap();
    let p_v2 = vm.prepare_contract(&v2_out.solid_bytes).unwrap();
    let p_proxy = vm.prepare_contract(&proxy_out.solid_bytes).unwrap();

    let v1_addr = Address([0x11; 32]);
    let v2_addr = Address([0x22; 32]);
    let proxy_addr = Address([0x33; 32]);
    let alice_tag = [0xAA; 32];
    let bob_tag = [0xBB; 32];

    let provider = Arc::new(MemoryStateProvider::new());
    let mut genesis = StateWriteBatch::default();
    genesis.code.insert(p_v1.code_hash, p_v1.component_bytes.clone());
    genesis.code.insert(p_v2.code_hash, p_v2.component_bytes.clone());
    genesis.code.insert(p_proxy.code_hash, p_proxy.component_bytes.clone());
    genesis.accounts.insert(
        v1_addr,
        Account {
            code_hash: Some(p_v1.code_hash),
            ..Default::default()
        },
    );
    genesis.accounts.insert(
        v2_addr,
        Account {
            code_hash: Some(p_v2.code_hash),
            ..Default::default()
        },
    );
    genesis.accounts.insert(
        proxy_addr,
        Account {
            code_hash: Some(p_proxy.code_hash),
            ..Default::default()
        },
    );
    provider.commit_batch(genesis).unwrap();

    let call_proxy = |provider: &Arc<MemoryStateProvider>,
                      vm: &FortVm,
                      caller: [u8; 32],
                      payload: Vec<u8>| {
        let provider = provider.clone();
        let vm = vm.clone();
        let comp = p_proxy.component_bytes.clone();
        let ch = p_proxy.code_hash;
        async move {
            let ctx = ChainCallContext {
                block_height: 10,
                block_timestamp: 1_750_000_000_000,
                tx_hash: sha3_256(&payload),
                caller_tag: caller,
                contract_address: proxy_addr,
                attached_value_commitment: [0u8; 32],
                disclosed_value: None,
                has_mode_b_deposit: false,
            };
            let res = vm
                .execute_contract(
                    ch,
                    &comp,
                    ctx,
                    payload,
                    5_000_000,
                    StateSnapshot::from_provider(provider.clone()),
                    AccessScope::Unrestricted,
                    0,
                )
                .await
                .unwrap();
            if let Some(batch) = res.write_batch.clone() {
                provider.commit_batch(batch).unwrap();
            }
            res
        }
    };

    // 1. Initialize proxy pointing to CounterV1 with admin = alice_tag
    let mut init_pl = Vec::from(fip4_selector("init(bytes32,tag32)"));
    init_pl.extend_from_slice(v1_addr.as_bytes());
    init_pl.extend_from_slice(&alice_tag);
    let r = call_proxy(&provider, &vm, alice_tag, init_pl).await;
    assert!(r.status.is_success(), "proxy init failed: {:?}", r.status);
    assert_eq!(
        provider
            .get_storage(&proxy_addr, &PROXY_IMPLEMENTATION_SLOT)
            .unwrap()
            .as_deref(),
        Some(v1_addr.as_bytes().as_slice())
    );
    assert_eq!(
        provider
            .get_storage(&proxy_addr, &PROXY_ADMIN_SLOT)
            .unwrap()
            .as_deref(),
        Some(alice_tag.as_slice())
    );

    // 2. Call CounterV1.add(5) THROUGH proxy -> transparent fallback delegatecall!
    let mut add5 = Vec::from(fip4_selector("add(uint256)"));
    add5.extend_from_slice(&encode_u256_le(5));
    let r = call_proxy(&provider, &vm, alice_tag, add5.clone()).await;
    let VmStatus::Success(out) = r.status else {
        panic!("V1 add through proxy failed: {:?}", r.status);
    };
    assert_eq!(decode_u256_le(&out), 5);
    // Implementation's own storage remains empty (writes happened strictly in proxy namespace!)
    assert_eq!(provider.get_storage(&v1_addr, &[0u8; 32]).unwrap(), None);

    // Verify `lastCaller()` through proxy preserved `alice_tag`!
    let r = call_proxy(
        &provider,
        &vm,
        bob_tag,
        Vec::from(fip4_selector("lastCaller()")),
    )
    .await;
    let VmStatus::Success(out) = r.status else {
        panic!("lastCaller failed: {:?}", r.status);
    };
    assert_eq!(out, fort_crypto::derive_tag40(alice_tag, 4314, proxy_addr));

    // Verify `version()` through proxy returns 1
    let r = call_proxy(&provider, &vm, bob_tag, Vec::from(fip4_selector("version()"))).await;
    let VmStatus::Success(out) = r.status else {
        panic!("version failed: {:?}", r.status);
    };
    assert_eq!(u64::from_le_bytes(out.try_into().unwrap()), 1);

    // 3. Atomic child revert rollback: `failAfterMutate(99)` mutates `count` then reverts ->
    //    proxy state MUST still have `count == 5`!
    let mut fail_pl = Vec::from(fip4_selector("failAfterMutate(uint256)"));
    fail_pl.extend_from_slice(&encode_u256_le(99));
    let r = call_proxy(&provider, &vm, alice_tag, fail_pl).await;
    assert!(
        matches!(r.status, VmStatus::Reverted(ref s) if s.contains("v1 intentional child revert")),
        "expected child revert reason, got {:?}",
        r.status
    );
    let r = call_proxy(&provider, &vm, alice_tag, Vec::from(fip4_selector("count()"))).await;
    let VmStatus::Success(out) = r.status else {
        panic!("count failed: {:?}", r.status);
    };
    assert_eq!(decode_u256_le(&out), 5, "reverted child write must be rolled back!");

    // 4. Non-admin Bob CANNOT upgrade proxy
    let mut upg_v2 = Vec::from(fip4_selector("upgradeTo(bytes32)"));
    upg_v2.extend_from_slice(v2_addr.as_bytes());
    let r = call_proxy(&provider, &vm, bob_tag, upg_v2.clone()).await;
    assert!(matches!(r.status, VmStatus::Reverted(ref s) if s.contains("not admin")));

    // 5. Admin Alice upgrades proxy to CounterV2 -> state preserved, V2 logic (+2*n) runs!
    let r = call_proxy(&provider, &vm, alice_tag, upg_v2).await;
    assert!(r.status.is_success(), "upgradeTo V2 failed: {:?}", r.status);
    let r = call_proxy(&provider, &vm, bob_tag, add5).await;
    let VmStatus::Success(out) = r.status else {
        panic!("V2 add failed: {:?}", r.status);
    };
    assert_eq!(decode_u256_le(&out), 15, "5 + 2*5 must equal 15 across V1->V2 upgrade!");
    let r = call_proxy(&provider, &vm, bob_tag, Vec::from(fip4_selector("version()"))).await;
    let VmStatus::Success(out) = r.status else {
        panic!("V2 version failed: {:?}", r.status);
    };
    assert_eq!(u64::from_le_bytes(out.try_into().unwrap()), 2);

    // 6. Depth-limit guard (> MAX_DELEGATE_DEPTH = 8): self-delegating proxy reverts cleanly!
    let mut self_del = Vec::from(fip4_selector("tryMutateThenDelegate(bytes32,bytes)"));
    self_del.extend_from_slice(proxy_addr.as_bytes());
    // Forward unknown selector to self -> hits fallback -> points to V2, OR point impl to self!
    // Even cleaner: temporarily point proxy impl to proxy_addr itself to recurse infinitely -> depth > 8!
    let mut upg_self = Vec::from(fip4_selector("upgradeTo(bytes32)"));
    upg_self.extend_from_slice(proxy_addr.as_bytes());
    assert!(call_proxy(&provider, &vm, alice_tag, upg_self)
        .await
        .status
        .is_success());
    let r = call_proxy(&provider, &vm, alice_tag, Vec::from(fip4_selector("version()"))).await;
    assert!(
        matches!(r.status, VmStatus::Reverted(ref s) if s.contains("depth limit")),
        "expected depth limit rejection, got {:?}",
        r.status
    );
    // Restore to V2 before freezing
    let mut restore_v2 = Vec::from(fip4_selector("upgradeTo(bytes32)"));
    restore_v2.extend_from_slice(v2_addr.as_bytes());
    assert!(call_proxy(&provider, &vm, alice_tag, restore_v2)
        .await
        .status
        .is_success());

    // 7. FIP-101 vesting immutability guard: delegating to a vesting treasury MUST revert!
    let vesting0 = fort_state::treasury::vesting_contract_address(0);
    let mut bad_vest = Vec::from(fip4_selector("tryMutateThenDelegate(bytes32,bytes)"));
    bad_vest.extend_from_slice(vesting0.as_bytes());
    push_fip4_bytes(&mut bad_vest, &fip4_selector("version()"));
    let r = call_proxy(&provider, &vm, alice_tag, bad_vest).await;
    assert!(
        matches!(r.status, VmStatus::Reverted(ref s) if s.contains("FIP-101")),
        "expected FIP-101/FIP-119 genesis immutability guard, got {:?}",
        r.status
    );

    // 8. Permanent immutability lock (`freezeImplementation()`): irreversible!
    let r = call_proxy(
        &provider,
        &vm,
        alice_tag,
        Vec::from(fip4_selector("freezeImplementation()")),
    )
    .await;
    assert!(r.status.is_success());
    assert!(provider
        .get_storage(&proxy_addr, &PROXY_FROZEN_SLOT)
        .unwrap()
        .is_some());
    let mut upg_v1 = Vec::from(fip4_selector("upgradeTo(bytes32)"));
    upg_v1.extend_from_slice(v1_addr.as_bytes());
    let r = call_proxy(&provider, &vm, alice_tag, upg_v1).await;
    assert!(matches!(r.status, VmStatus::Reverted(ref s) if s.contains("frozen")));

    // 9. Protocol V6 gating: running delegate-call under V7 (pre-V8) traps cleanly!
    let vm_v7 = FortVm::with_defaults().unwrap().for_protocol(7);
    let r = call_proxy(&provider, &vm_v7, bob_tag, Vec::from(fip4_selector("version()"))).await;
    assert!(
        matches!(r.status, VmStatus::Trapped(ref s) if s.contains("protocol version >= 8")),
        "V7 must reject FIP-1967 delegate-call, got {:?}",
        r.status
    );
}

#[tokio::test]
async fn fip114_level1_forlica_poseidon2_zk_verify_and_shielded_helpers() {
    let vault_out =
        compile_for(ZK_LEVEL1_VAULT_FOR, None, StorageTarget::Slots).expect("compile ZkLevel1Vault");
    let vm = FortVm::with_v8_defaults().unwrap();
    let prepared = vm.prepare_contract(&vault_out.solid_bytes).unwrap();

    let vault_addr = Address([0x44; 32]);
    let provider = Arc::new(MemoryStateProvider::new());
    let mut init_batch = StateWriteBatch::default();
    init_batch
        .code
        .insert(prepared.code_hash, prepared.component_bytes.clone());
    init_batch.accounts.insert(
        vault_addr,
        Account {
            balance: 1_000_000_000,
            code_hash: Some(prepared.code_hash),
            ..Default::default()
        },
    );
    provider.commit_batch(init_batch).unwrap();

    let exec = |provider: &Arc<MemoryStateProvider>,
                vm: &FortVm,
                payload: Vec<u8>,
                attached_cm: [u8; 32],
                disclosed: Option<u128>,
                payout_budget: u128| {
        let provider = provider.clone();
        let vm = vm.clone();
        let comp = prepared.component_bytes.clone();
        let ch = prepared.code_hash;
        async move {
            let ctx = ChainCallContext {
                block_height: 42,
                block_timestamp: 1_750_000_000_000,
                tx_hash: sha3_256(&payload),
                caller_tag: [0x99; 32],
                contract_address: vault_addr,
                attached_value_commitment: attached_cm,
                disclosed_value: disclosed,
                has_mode_b_deposit: false,
            };
            let res = vm
                .execute_contract(
                    ch,
                    &comp,
                    ctx,
                    payload,
                    // Standard MAX_TX_GAS ceiling (10M fuel); 8-byte `$memcpy` keeps 52-query STARK verification well within budget (`TEST-002`).
                    10_000_000,
                    StateSnapshot::from_provider(provider.clone()),
                    AccessScope::Unrestricted,
                    payout_budget,
                )
                .await
                .unwrap();
            if let Some(batch) = res.write_batch.clone() {
                provider.commit_batch(batch).unwrap();
            }
            res
        }
    };

    // 1. crypto.poseidon2 matches host KoalaBear Poseidon2-16 BIT-FOR-BIT!
    let msg = b"fortitude v0.5.0 fip-114 poseidon2";
    let mut pl = Vec::from(fip4_selector("hashData(bytes)"));
    push_fip4_bytes(&mut pl, msg);
    let r = exec(&provider, &vm, pl, [0u8; 32], None, 0).await;
    let VmStatus::Success(out) = r.status else {
        panic!("hashData failed: {:?}", r.status);
    };
    assert_eq!(out, hash_bytes_to_koala_bytes32(msg));

    // 2. crypto.poseidon2Compress matches host strict 2-to-1 compression & rejects non-canonical inputs
    let left = hash_bytes_to_koala_bytes32(b"leaf-a");
    let right = hash_bytes_to_koala_bytes32(b"leaf-b");
    let mut pl = Vec::from(fip4_selector("mergeNodes(bytes32,bytes32)"));
    pl.extend_from_slice(&left);
    pl.extend_from_slice(&right);
    let r = exec(&provider, &vm, pl, [0u8; 32], None, 0).await;
    let VmStatus::Success(out) = r.status else {
        panic!("mergeNodes failed: {:?}", r.status);
    };
    assert_eq!(out, koala_merkle_hash_bytes32_strict(&left, &right).unwrap());

    let mut bad_pl = Vec::from(fip4_selector("mergeNodes(bytes32,bytes32)"));
    bad_pl.extend_from_slice(&[0xFF; 32]);
    bad_pl.extend_from_slice(&right);
    let r = exec(&provider, &vm, bad_pl, [0u8; 32], None, 0).await;
    assert!(matches!(r.status, VmStatus::Reverted(ref s) if s.contains("non-canonical")));

    // 3. zk.verify verifies a REAL blinded FortV05KoalaAir STARK proof inside Wasm!
    let active_kem = KemAlg::active_for_protocol(vm.protocol_version());
    let alice = ShieldedWallet::from_master_seed_with_kem(&[7u8; 32], active_kem).unwrap();
    let bob = ShieldedWallet::from_master_seed_with_kem(&[8u8; 32], active_kem).unwrap();
    let (in_note, in_enc) =
        EncryptedNote::seal(&alice.payment_address(), 1_000_000, NATIVE_FORT_ASSET_ID, b"in")
            .unwrap();
    let mut b_note = StateWriteBatch::default();
    b_note.new_notes.push((in_note.commitment(), in_enc));
    let roots = provider.commit_batch(b_note).unwrap();
    let path0 = provider.note_merkle_path(0).unwrap().unwrap();
    let (dummy, nf1) = alice.dummy_spend().unwrap();
    let (out0, enc0) =
        EncryptedNote::seal(&bob.payment_address(), 400_000, NATIVE_FORT_ASSET_ID, b"to-bob")
            .unwrap();
    let (out1, enc1) = EncryptedNote::seal(
        &alice.payment_address(),
        550_000,
        NATIVE_FORT_ASSET_ID,
        b"change",
    )
    .unwrap();
    let val_blind = [0x33; 32];
    let val_cm = fort_crypto::compute_value_commitment(0, &val_blind);
    let caller_tag = alice.derive_caller_tag(&Address::ZERO, None);
    let pub_in = ShieldedPublicInputs {
        chain_id: 4314,
        genesis_hash: [0x11; 32],
        anchor_root: roots.note_root,
        nullifiers: vec![alice.nullifier_for(&in_note), nf1],
        output_commitments: vec![out0.commitment(), out1.commitment()],
        encrypted_notes_hash: fort_crypto::hash_encrypted_notes(&[enc0, enc1]),
        attached_value_commitment: val_cm,
        disclosed_value: None,
        has_mode_b_deposit: false,
        fee: 50_000,
        gas_limit: 500_000,
        gas_price: 10,
        access_list_hash: [0u8; 32],
        caller_tag,
        target_contract: Address::ZERO,
        deploy_salt: None,
        payload_hash: [0u8; 32],
    };
    let proof = StarkShieldedEngine::prove_for_protocol(
        &alice,
        &[SpendWitness::real(in_note, path0), dummy],
        &[out0, out1],
        0,
        &val_blind,
        None,
        &pub_in,
        vm.protocol_version(),
    )
    .unwrap();
    let koala_pub_bytes = pub_in.to_koala_inputs().unwrap().to_bytes();

    // Positive verification inside Forlica contract!
    let mut vp = Vec::from(fip4_selector("verifyProof(bytes32,bytes,bytes,bytes,bytes,bytes)"));
    vp.extend_from_slice(&koala_leaf_verifier_id_for_protocol(vm.protocol_version()));
    push_fip4_chunked4(&mut vp, &proof.stark_proof);
    push_fip4_bytes(&mut vp, &koala_pub_bytes);
    let r = exec(&provider, &vm, vp, [0u8; 32], None, 0).await;
    let VmStatus::Success(out) = r.status else {
        panic!("verifyProof failed: {:?}", r.status);
    };
    assert_eq!(out, vec![1u8], "valid KoalaBear STARK proof must verify inside Wasm!");
    assert!(
        r.fuel_consumed >= vm.pq_fuel().verify_stark_base,
        "verify-stark must meter deterministic fuel"
    );

    // Negative check: 1-bit tamper in proof MUST return false (0)
    let mut bad_proof = proof.stark_proof.clone();
    let mid = bad_proof.len() / 2;
    bad_proof[mid] ^= 0x01;
    let mut bad_vp = Vec::from(fip4_selector("verifyProof(bytes32,bytes,bytes,bytes,bytes,bytes)"));
    bad_vp.extend_from_slice(&koala_leaf_verifier_id_for_protocol(vm.protocol_version()));
    push_fip4_chunked4(&mut bad_vp, &bad_proof);
    push_fip4_bytes(&mut bad_vp, &koala_pub_bytes);
    let r = exec(&provider, &vm, bad_vp, [0u8; 32], None, 0).await;
    let VmStatus::Success(out) = r.status else {
        panic!("tampered verifyProof trapped: {:?}", r.status);
    };
    assert_eq!(out, vec![0u8], "tampered STARK proof must return false!");

    // 4. msg.attachedCommitment + msg.disclosedValue + shielded.emitNote
    let r = exec(
        &provider,
        &vm,
        Vec::from(fip4_selector("inspectShielded()")),
        [0x55; 32],
        Some(123_456),
        0,
    )
    .await;
    let VmStatus::Success(out) = r.status else {
        panic!("inspectShielded failed: {:?}", r.status);
    };
    assert_eq!(u128::from_le_bytes(out.try_into().unwrap()), 123_456);

    let bob_addr = bob.payment_address();
    let mut emit_pl = Vec::from(fip4_selector("payoutNote(bytes,bytes32,uint128,bytes)"));
    push_fip4_bytes(&mut emit_pl, &bob_addr.viewing_ek);
    emit_pl.extend_from_slice(&bob_addr.spend_pk);
    emit_pl.extend_from_slice(&50_000u128.to_le_bytes());
    push_fip4_bytes(&mut emit_pl, b"fip114-payout");
    let r = exec(&provider, &vm, emit_pl, [0u8; 32], None, 100_000).await;
    let VmStatus::Success(cm_out) = r.status else {
        panic!("payoutNote failed: {:?}", r.status);
    };
    assert_eq!(cm_out.len(), 32);
    assert_eq!(r.emitted_value_total, 50_000);
    // Confirm Bob can actually open the emitted shielded note from chain state!
    let notes = provider.list_notes(0, 10).unwrap();
    let last = notes.last().unwrap();
    let opened = bob.try_open_note(&last.commitment, &last.encrypted_note).unwrap();
    assert_eq!(opened.value, 50_000);
    assert_eq!(last.commitment.as_slice(), cm_out.as_slice());
}
