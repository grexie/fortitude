//! Comprehensive v0.5.2 audit regression suite covering `VM-01`, `VM-02`,
//! `detect_component_storage_mode`, and `FORC-01` through `FORC-05`.

use forc::{compile_for, compile_source, StorageTarget};
use fort_crypto::{fip4_selector, sha3_256, Address, ShieldedWallet};
use fort_state::{
    AccessScope, Account, MemoryStateProvider, StateProvider, StateSnapshot, StateWriteBatch,
};
use fort_vm::{
    detect_component_storage_mode, ChainCallContext, FortVm, VmStatus, MAX_STARK_PROOF_BYTES,
};
use std::borrow::Cow;
use std::collections::BTreeSet;
use std::sync::Arc;
use wasm_encoder::{CustomSection, Section};
use wit_component::{ComponentEncoder, StringEncoding};
use wit_parser::Resolve;

async fn exec_contract(
    vm: &FortVm,
    provider: &Arc<MemoryStateProvider>,
    contract: Address,
    code_hash: [u8; 32],
    component: &[u8],
    caller: [u8; 32],
    payload: Vec<u8>,
    gas: u64,
    scope: AccessScope,
    payout_budget: u128,
) -> fort_vm::VmExecutionResult {
    let ctx = ChainCallContext {
        block_height: 100,
        block_timestamp: 1_750_000_000_000,
        tx_hash: sha3_256(&payload),
        caller_tag: caller,
        contract_address: contract,
        attached_value_commitment: [0u8; 32],
        disclosed_value: None,
        has_mode_b_deposit: false,
    };
    let res = vm
        .execute_contract(
            code_hash,
            component,
            ctx,
            payload,
            gas,
            StateSnapshot::from_provider(provider.clone()),
            scope,
            payout_budget,
        )
        .await
        .unwrap();
    if let Some(batch) = res.write_batch.clone() {
        provider.commit_batch(batch).unwrap();
    }
    res
}

fn deploy_in_mem(
    vm: &FortVm,
    provider: &Arc<MemoryStateProvider>,
    addr: Address,
    solid_bytes: &[u8],
) -> fort_vm::PreparedContract {
    let prep = vm.prepare_contract(solid_bytes).unwrap();
    let mut batch = StateWriteBatch::default();
    batch
        .code
        .insert(prep.code_hash, prep.component_bytes.clone());
    batch.accounts.insert(
        addr,
        Account {
            balance: 1_000_000,
            code_hash: Some(prep.code_hash),
            ..Default::default()
        },
    );
    provider.commit_batch(batch).unwrap();
    prep
}

#[test]
fn detect_component_storage_mode_matches_imports_not_string_literals() {
    // A Legacy (kv) contract containing the literal string "solid:chain-state/slots@0.1.0"
    // MUST still be detected as "kv", NOT "slots"!
    let spoof_kv = r#"
    pragma forlica ^0.1.0;
    contract SpoofKv {
        function decoy() external pure returns (string memory) {
            return "solid:chain-state/slots@0.1.0";
        }
    }
    "#;
    let kv_compiled = compile_for(spoof_kv, None, StorageTarget::Legacy).unwrap();
    assert_eq!(
        detect_component_storage_mode(&kv_compiled.component_wasm),
        Some("kv")
    );

    let slots_compiled = compile_for(spoof_kv, None, StorageTarget::Slots).unwrap();
    assert_eq!(
        detect_component_storage_mode(&slots_compiled.component_wasm),
        Some("slots")
    );

    // Invalid / non-component bytes return None
    assert_eq!(detect_component_storage_mode(b"not wasm"), None);
    assert_eq!(detect_component_storage_mode(b"\0asm\x01\0\0\0"), None);
}

#[tokio::test]
async fn vm01_delegate_call_checks_delegate_targets_not_storage_keys() {
    let impl_src = r#"
    pragma forlica ^0.1.0;
    contract Impl {
        uint256 public v;
        function bump(uint256 n) external returns (uint256) {
            v += n;
            return v;
        }
    }
    "#;
    let proxy_src = r#"
    pragma forlica ^0.1.0;
    contract Proxy {
        function fwd(bytes32 target, bytes memory data) external returns (bytes memory) {
            return delegatecall(target, data);
        }
    }
    "#;

    let slots_impl = compile_for(impl_src, None, StorageTarget::Slots).unwrap();
    let slots_proxy = compile_for(proxy_src, None, StorageTarget::Slots).unwrap();

    let vm = FortVm::with_v8_defaults().unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let addr_impl = Address([0x11; 32]);
    let addr_proxy = Address([0x33; 32]);

    deploy_in_mem(&vm, &provider, addr_impl, &slots_impl.solid_bytes);
    let p_proxy = deploy_in_mem(&vm, &provider, addr_proxy, &slots_proxy.solid_bytes);

    let mut bump1 = Vec::from(fip4_selector("bump(uint256)"));
    let mut one = [0u8; 32];
    one[0] = 1;
    bump1.extend_from_slice(&one);

    let mut fwd_pl = Vec::from(fip4_selector("fwd(bytes32,bytes)"));
    fwd_pl.extend_from_slice(addr_impl.as_bytes());
    fwd_pl.extend_from_slice(&(bump1.len() as u16).to_le_bytes());
    fwd_pl.extend_from_slice(&bump1);

    // [VM-01] Putting impl_addr bytes in `reads`/`writes` (without `delegate_targets`) MUST REJECT!
    let mut fake_reads = BTreeSet::new();
    fake_reads.insert(addr_impl.as_bytes().to_vec());
    let mut fake_writes = BTreeSet::new();
    fake_writes.insert(addr_impl.as_bytes().to_vec());
    fake_writes.insert([0u8; 32].to_vec());

    let rejected = exec_contract(
        &vm,
        &provider,
        addr_proxy,
        p_proxy.code_hash,
        &p_proxy.component_bytes,
        [0xAA; 32],
        fwd_pl.clone(),
        5_000_000,
        AccessScope::Restricted {
            reads: fake_reads,
            writes: fake_writes.clone(),
            delegate_targets: Default::default(),
        },
        0,
    )
    .await;
    assert!(
        matches!(rejected.status, VmStatus::Reverted(ref s) if s.contains("AccessScope")),
        "VM-01: delegate-call must be rejected when impl_addr is only in reads/writes, got {:?}",
        rejected.status
    );

    // [VM-01] Declaring impl_addr in `delegate_targets` + slot 0 in `writes` MUST SUCCEED!
    let mut targets = BTreeSet::new();
    targets.insert(addr_impl);
    let mut slot0_writes = BTreeSet::new();
    slot0_writes.insert([0u8; 32].to_vec());

    let allowed = exec_contract(
        &vm,
        &provider,
        addr_proxy,
        p_proxy.code_hash,
        &p_proxy.component_bytes,
        [0xAA; 32],
        fwd_pl,
        5_000_000,
        AccessScope::Restricted {
            reads: Default::default(),
            writes: slot0_writes,
            delegate_targets: targets,
        },
        0,
    )
    .await;
    assert!(
        allowed.status.is_success(),
        "VM-01: delegate-call with declared delegate_targets must succeed, got {:?}",
        allowed.status
    );
}

fn build_raw_v8_probe_component(wat: &str) -> Vec<u8> {
    let mut core = wat::parse_str(wat).expect("parse probe wat");
    let mut resolve = Resolve::new();
    resolve
        .push_str(
            "chain-state.wit",
            include_str!("../../../wit/deps/chain-state/chain-state.wit"),
        )
        .unwrap();
    resolve
        .push_str(
            "chain-ctx.wit",
            include_str!("../../../wit/deps/chain-ctx/chain-ctx.wit"),
        )
        .unwrap();
    resolve
        .push_str(
            "crypto-pq.wit",
            include_str!("../../../wit/deps/crypto-pq/crypto-pq.wit"),
        )
        .unwrap();
    let contract_pkg = resolve
        .push_str("contract.wit", include_str!("../../../wit/contract.wit"))
        .unwrap();
    let world_id = resolve
        .select_world(&[contract_pkg], Some("contract"))
        .unwrap();
    let meta = wit_component::metadata::encode(&resolve, world_id, StringEncoding::UTF8, None, false)
        .unwrap();
    CustomSection {
        name: Cow::Borrowed("component-type:probe"),
        data: Cow::Borrowed(&meta),
    }
    .append_to(&mut core);
    ComponentEncoder::default()
        .module(&core)
        .unwrap()
        .validate(true)
        .encode()
        .unwrap()
}

#[tokio::test]
async fn vm02_host_vec_copy_amplification_traps_oversized_and_charges_copy_fuel() {
    // Craft a minimal component calling host imports directly with oversized / short Vec<u8> args:
    // op 0: verify-stark(vid_len=1, proof_len=65536, pub_len=0) -> returns false, MUST charge copy fuel (>= 32_768)!
    // op 1: verify-stark(vid_len=1, proof_len=MAX_STARK_PROOF_BYTES+1, pub_len=0) -> MUST TRAP!
    // op 2: verify-stark(vid_len=33, proof_len=0, pub_len=0) -> MUST TRAP!
    // op 3: poseidon2-compress(left_len=33, right_len=32) -> MUST TRAP!
    // op 4: verify-note-commitment(cm_len=33, ...) -> MUST TRAP!
    // op 5: emit-shielded-output(ek_len=32, spk_len=33, val_len=16, memo_len=0) -> MUST TRAP!
    // op 6: delegate-call(impl_len=33, payload_len=0) -> MUST TRAP!
    let oversized_stark = MAX_STARK_PROOF_BYTES + 1;
    let wat = format!(
        r#"(module
      (import "solid:crypto-pq/primitives@0.1.0" "verify-stark"
        (func $verify_stark (param i32 i32 i32 i32 i32 i32) (result i32)))
      (import "solid:crypto-pq/primitives@0.1.0" "poseidon2-compress"
        (func $p2_compress (param i32 i32 i32 i32 i32)))
      (import "solid:crypto-pq/primitives@0.1.0" "verify-note-commitment"
        (func $verify_nc (param i32 i32 i32 i32 i32 i32 i32 i32 i32 i32) (result i32)))
      (import "solid:chain-ctx/context@0.1.0" "emit-shielded-output"
        (func $emit_sh (param i32 i32 i32 i32 i32 i32 i32 i32 i32)))
      (import "solid:chain-ctx/context@0.1.0" "delegate-call"
        (func $dcall (param i32 i32 i32 i32 i32)))
      (memory (export "memory") 16 16)
      (global $heap (mut i32) (i32.const 4096))
      (func (export "cabi_realloc") (param i32 i32 i32 i32) (result i32)
        (local $p i32)
        (local.set $p (global.get $heap))
        (global.set $heap (i32.add (local.get $p) (i32.const 64)))
        (local.get $p))
      (func (export "execute") (param $p i32) (param $l i32) (result i32)
        (local $op i32)
        (local.set $op (i32.load8_u (local.get $p)))
        (if (i32.eq (local.get $op) (i32.const 0)) (then
          (drop (call $verify_stark (i32.const 0) (i32.const 1) (i32.const 0) (i32.const 65536) (i32.const 0) (i32.const 0)))
        ))
        (if (i32.eq (local.get $op) (i32.const 1)) (then
          (drop (call $verify_stark (i32.const 0) (i32.const 1) (i32.const 0) (i32.const {oversized_stark}) (i32.const 0) (i32.const 0)))
        ))
        (if (i32.eq (local.get $op) (i32.const 2)) (then
          (drop (call $verify_stark (i32.const 0) (i32.const 33) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0)))
        ))
        (if (i32.eq (local.get $op) (i32.const 3)) (then
          (call $p2_compress (i32.const 0) (i32.const 33) (i32.const 0) (i32.const 32) (i32.const 1024))
        ))
        (if (i32.eq (local.get $op) (i32.const 4)) (then
          (drop (call $verify_nc (i32.const 0) (i32.const 33) (i32.const 0) (i32.const 16) (i32.const 0) (i32.const 32) (i32.const 0) (i32.const 32) (i32.const 0) (i32.const 32)))
        ))
        (if (i32.eq (local.get $op) (i32.const 5)) (then
          (call $emit_sh (i32.const 0) (i32.const 32) (i32.const 0) (i32.const 33) (i32.const 0) (i32.const 16) (i32.const 0) (i32.const 0) (i32.const 1024))
        ))
        (if (i32.eq (local.get $op) (i32.const 6)) (then
          (call $dcall (i32.const 0) (i32.const 33) (i32.const 0) (i32.const 0) (i32.const 1024))
        ))
        (i32.store8 (i32.const 512) (i32.const 0))
        (i32.store (i32.const 516) (i32.const 0))
        (i32.store (i32.const 520) (i32.const 0))
        (i32.const 512)
      )
    )"#
    );
    let comp = build_raw_v8_probe_component(&wat);
    let vm = FortVm::with_v8_defaults().unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let addr = Address([0x49; 32]);
    let prep = deploy_in_mem(&vm, &provider, addr, &comp);

    // op 0: short verifier_id + 64 KiB proof -> succeeds (returns false), MUST charge copy fuel >= 32_768!
    let r0 = exec_contract(
        &vm,
        &provider,
        addr,
        prep.code_hash,
        &prep.component_bytes,
        [0x11; 32],
        vec![0],
        1_000_000,
        AccessScope::Unrestricted,
        0,
    )
    .await;
    assert!(r0.status.is_success(), "op 0 failed: {:?}", r0.status);
    assert!(
        r0.fuel_consumed >= 32_768,
        "VM-02: short verifier_id with 64 KiB proof must charge copy fuel, got {}",
        r0.fuel_consumed
    );

    // ops 1..=6: oversized Vec<u8> arguments MUST TRAP immediately!
    for op in 1..=6u8 {
        let r = exec_contract(
            &vm,
            &provider,
            addr,
            prep.code_hash,
            &prep.component_bytes,
            [0x11; 32],
            vec![op],
            1_000_000,
            AccessScope::Unrestricted,
            0,
        )
        .await;
        assert!(
            matches!(r.status, VmStatus::Trapped(_)),
            "VM-02: op {op} must trap on oversized argument, got {:?}",
            r.status
        );
    }
}

#[tokio::test]
async fn forc01_02_03_04_05_runtime_and_compile_time_regressions() {
    // 1. [FORC-01] Checked coercions (narrowing, sign changes, wide<->scalar, int256<->uint256)
    //    + [FORC-03] storage write guard on revert, short-circuit &&/|| on revert, ctor init revert guard
    //    + [FORC-05] bool[] ABI decode rejects any byte > 1
    let src = r#"
    pragma forlica ^0.1.0;
    contract AuditV052 {
        uint64 public counter;
        mapping(uint64 => uint64) public mapVal;

        function u64ToU8(uint64 x) external pure returns (uint8) {
            return uint8(x);
        }
        function i8ToU64(int8 x) external pure returns (uint64) {
            return uint64(x);
        }
        function u8ToI8(uint8 x) external pure returns (int8) {
            return int8(x);
        }
        function u64ToBool(uint64 x) external pure returns (bool) {
            return bool(x);
        }
        function i8ToU256(int8 x) external pure returns (uint256) {
            return uint256(x);
        }
        function i8ToU128(int8 x) external pure returns (uint128) {
            return uint128(x);
        }
        function i256ToU256(int256 x) external pure returns (uint256) {
            return uint256(x);
        }
        function u256ToI256(uint256 x) external pure returns (int256) {
            return int256(x);
        }
        function u256ToI128(uint256 x) external pure returns (int128) {
            return int128(x);
        }
        function u256ToU64(uint256 x) external pure returns (uint64) {
            return uint64(x);
        }
        function i256ToI8(int256 x) external pure returns (int8) {
            return int8(x);
        }
        function i256ToU8(int256 x) external pure returns (uint8) {
            return uint8(x);
        }
        function i256ToU64(int256 x) external pure returns (uint64) {
            return uint64(x);
        }
        function i128ToU64(int128 x) external pure returns (uint64) {
            return uint64(x);
        }
        function mixedWidthPromo(uint8 a, uint256 b, uint8 c) external pure returns (uint256) {
            return (a + b) + c;
        }
        function mixedScalarPromo(uint8 a, uint64 b, uint8 c) external pure returns (uint64) {
            return (a + b) + c;
        }

        event Ping();
        function emitPingRet() internal returns (uint64) {
            emit Ping();
            return 1;
        }
        function emitAfterRevert() external returns (uint64) {
            return (uint64(0) - 1) + emitPingRet();
        }
        function dcallAfterRevert(bytes memory data) external returns (bytes memory) {
            return delegatecall(bytes32(uint64(0) - 1), data);
        }
        function emitNoteAfterRevert(bytes memory ek, bytes32 spk, bytes memory memo) external returns (bytes32) {
            return shielded.emitNote(ek, spk, uint128(0) - 1, memo);
        }

        // [FORC-03] Short-circuit &&/|| when LHS reverts MUST NOT execute RHS side effect/div0
        function helperMutate() internal returns (bool) {
            counter = 999;
            return true;
        }
        function helperRevertZero() internal pure returns (bool) {
            uint64 z = 0;
            return (z - 1) == 0;
        }
        function scOrAfterRevert() external returns (bool) {
            return helperRevertZero() || helperMutate();
        }
        function assignAfterRevert(uint64 x) external {
            counter = x - 1;
        }
        function mapAssignAfterRevert(uint64 k, uint64 x) external {
            mapVal[k] = x - 1;
        }

        // [FORC-05] bool[] decoding validates every element <= 1
        function echoBools(bool[] memory xs) external pure returns (bool[] memory) {
            return xs;
        }
    }
    "#;

    let vm = FortVm::with_v8_defaults().unwrap();
    for target in [StorageTarget::Slots, StorageTarget::Legacy] {
        let compiled = compile_for(src, None, target).expect("compile AuditV052");
        let provider = Arc::new(MemoryStateProvider::new());
        let addr = Address([0x61; 32]);
        let prep = deploy_in_mem(&vm, &provider, addr, &compiled.solid_bytes);

        let run = |pl: Vec<u8>| {
            exec_contract(
                &vm,
                &provider,
                addr,
                prep.code_hash,
                &prep.component_bytes,
                [0xAA; 32],
                pl,
                2_000_000,
                AccessScope::Unrestricted,
                0,
            )
        };

        // u64 -> u8: 255 ok, 256 reverts
        let mut pl = fip4_selector("u64ToU8(u64)").to_vec();
        pl.extend_from_slice(&255u64.to_le_bytes());
        assert_eq!(run(pl).await.status, VmStatus::Success(vec![255u8]));
        let mut pl = fip4_selector("u64ToU8(u64)").to_vec();
        pl.extend_from_slice(&256u64.to_le_bytes());
        assert!(matches!(run(pl).await.status, VmStatus::Reverted(_)));

        // i8 -> u64: 5 ok, -1 reverts
        let mut pl = fip4_selector("i8ToU64(i8)").to_vec();
        pl.push(5u8);
        assert_eq!(run(pl).await.status, VmStatus::Success(5u64.to_le_bytes().to_vec()));
        let mut pl = fip4_selector("i8ToU64(i8)").to_vec();
        pl.push((-1i8) as u8);
        assert!(matches!(run(pl).await.status, VmStatus::Reverted(_)));

        // u8 -> i8: 127 ok, 128 reverts
        let mut pl = fip4_selector("u8ToI8(u8)").to_vec();
        pl.push(127u8);
        assert_eq!(run(pl).await.status, VmStatus::Success(vec![127u8]));
        let mut pl = fip4_selector("u8ToI8(u8)").to_vec();
        pl.push(128u8);
        assert!(matches!(run(pl).await.status, VmStatus::Reverted(_)));

        // u64 -> bool: 1 ok, 2 reverts
        let mut pl = fip4_selector("u64ToBool(u64)").to_vec();
        pl.extend_from_slice(&1u64.to_le_bytes());
        assert_eq!(run(pl).await.status, VmStatus::Success(vec![1u8]));
        let mut pl = fip4_selector("u64ToBool(u64)").to_vec();
        pl.extend_from_slice(&2u64.to_le_bytes());
        assert!(matches!(run(pl).await.status, VmStatus::Reverted(_)));

        // i8 -> uint256 / uint128: -1 reverts
        let mut pl = fip4_selector("i8ToU256(i8)").to_vec();
        pl.push((-1i8) as u8);
        assert!(matches!(run(pl).await.status, VmStatus::Reverted(_)));
        let mut pl = fip4_selector("i8ToU128(i8)").to_vec();
        pl.push((-1i8) as u8);
        assert!(matches!(run(pl).await.status, VmStatus::Reverted(_)));

        // int256 <-> uint256: negative / high bit set reverts
        let mut neg1 = [0xFFu8; 32];
        let mut pl = fip4_selector("i256ToU256(int256)").to_vec();
        pl.extend_from_slice(&neg1);
        assert!(matches!(run(pl).await.status, VmStatus::Reverted(_)));

        let mut pl = fip4_selector("u256ToI256(uint256)").to_vec();
        pl.extend_from_slice(&neg1);
        assert!(matches!(run(pl).await.status, VmStatus::Reverted(_)));

        // uint256::MAX -> int128 MUST revert!
        let mut pl = fip4_selector("u256ToI128(uint256)").to_vec();
        pl.extend_from_slice(&neg1);
        assert!(matches!(run(pl).await.status, VmStatus::Reverted(_)));

        // uint256 with upper limb non-zero -> uint64 MUST revert!
        let mut big_u256 = [0u8; 32];
        big_u256[8] = 1;
        let mut pl = fip4_selector("u256ToU64(uint256)").to_vec();
        pl.extend_from_slice(&big_u256);
        assert!(matches!(run(pl).await.status, VmStatus::Reverted(_)));

        // int256(-5) -> int8 succeeds, int256(-200) -> int8 reverts, int256(-1) -> uint8 reverts
        neg1[0] = (-5i8) as u8;
        let mut pl = fip4_selector("i256ToI8(int256)").to_vec();
        pl.extend_from_slice(&neg1);
        assert_eq!(run(pl).await.status, VmStatus::Success(vec![(-5i8) as u8]));

        let mut neg200 = [0xFFu8; 32];
        neg200[..2].copy_from_slice(&(-200i16).to_le_bytes());
        let mut pl = fip4_selector("i256ToI8(int256)").to_vec();
        pl.extend_from_slice(&neg200);
        assert!(matches!(run(pl).await.status, VmStatus::Reverted(_)));

        let mut pl = fip4_selector("i256ToU8(int256)").to_vec();
        pl.extend_from_slice(&[0xFFu8; 32]);
        assert!(matches!(run(pl).await.status, VmStatus::Reverted(_)));

        // [FORC-01] Signed wide (int256/int128) -> uint64 MUST accept valid positive values in [2^63, 2^64-1],
        // reject negative values, and reject values >= 2^64!
        let hi_u64: u64 = (1u64 << 63) + 42;
        let mut hi_b32 = [0u8; 32];
        hi_b32[..8].copy_from_slice(&hi_u64.to_le_bytes());
        let mut pl = fip4_selector("i256ToU64(int256)").to_vec();
        pl.extend_from_slice(&hi_b32);
        assert_eq!(
            run(pl).await.status,
            VmStatus::Success(hi_u64.to_le_bytes().to_vec()),
            "FORC-01: positive int256 in [2^63, 2^64-1] -> uint64 must succeed"
        );
        let mut pl = fip4_selector("i128ToU64(int128)").to_vec();
        pl.extend_from_slice(&hi_b32[..16]);
        assert_eq!(
            run(pl).await.status,
            VmStatus::Success(hi_u64.to_le_bytes().to_vec()),
            "FORC-01: positive int128 in [2^63, 2^64-1] -> uint64 must succeed"
        );
        // Negative int256 -> uint64 reverts
        let mut pl = fip4_selector("i256ToU64(int256)").to_vec();
        pl.extend_from_slice(&[0xFFu8; 32]);
        assert!(matches!(run(pl).await.status, VmStatus::Reverted(_)));
        // 2^64 as int256 -> uint64 reverts
        let mut two64 = [0u8; 32];
        two64[8] = 1;
        let mut pl = fip4_selector("i256ToU64(int256)").to_vec();
        pl.extend_from_slice(&two64);
        assert!(matches!(run(pl).await.status, VmStatus::Reverted(_)));

        // [FORC-01] Chained binary promotion `(uint8 + uint256) + uint8` preserves `uint256` without narrowing!
        let mut big_b = [0u8; 32];
        big_b[..8].copy_from_slice(&1_000_000u64.to_le_bytes());
        let mut pl = fip4_selector("mixedWidthPromo(u8,uint256,u8)").to_vec();
        pl.push(10u8);
        pl.extend_from_slice(&big_b);
        pl.push(20u8);
        let mut expected_sum = [0u8; 32];
        expected_sum[..8].copy_from_slice(&1_000_030u64.to_le_bytes());
        assert_eq!(
            run(pl).await.status,
            VmStatus::Success(expected_sum.to_vec()),
            "FORC-01: (uint8 + uint256) + uint8 must promote to uint256 without narrowing"
        );
        let mut pl = fip4_selector("mixedScalarPromo(u8,u64,u8)").to_vec();
        pl.push(10u8);
        pl.extend_from_slice(&100_000u64.to_le_bytes());
        pl.push(20u8);
        assert_eq!(
            run(pl).await.status,
            VmStatus::Success(100_030u64.to_le_bytes().to_vec()),
            "FORC-01: (uint8 + uint64) + uint8 must promote to uint64 without narrowing"
        );

        // [FORC-03] 0-arg `emit Ping()` MUST NOT execute when `$reverted != 0`!
        let r_emit = exec_contract(
            &vm,
            &provider,
            addr,
            prep.code_hash,
            &prep.component_bytes,
            [0xAA; 32],
            fip4_selector("emitAfterRevert()").to_vec(),
            2_000_000,
            AccessScope::Restricted {
                reads: Default::default(),
                writes: Default::default(),
                delegate_targets: Default::default(),
            },
            0,
        )
        .await;
        assert!(
            matches!(r_emit.status, VmStatus::Reverted(ref s) if s.contains("underflow")),
            "FORC-03: 0-arg emit after revert must skip host/KV emit and preserve underflow revert, got {:?}",
            r_emit.status
        );
        assert!(
            r_emit.events.is_empty(),
            "FORC-03: 0-arg emit after revert must emit 0 events"
        );

        // [FORC-03] `$host_delegate_call` MUST NOT invoke host delegate-call when an arg reverted!
        let mut dpl = fip4_selector("dcallAfterRevert(bytes)").to_vec();
        dpl.extend_from_slice(&0u16.to_le_bytes());
        let r_dcall = exec_contract(
            &vm,
            &provider,
            addr,
            prep.code_hash,
            &prep.component_bytes,
            [0xAA; 32],
            dpl,
            2_000_000,
            AccessScope::Restricted {
                reads: Default::default(),
                writes: Default::default(),
                delegate_targets: Default::default(),
            },
            0,
        )
        .await;
        assert!(
            matches!(r_dcall.status, VmStatus::Reverted(ref s) if s.contains("underflow")),
            "FORC-03: delegatecall with reverting arg must skip host call and preserve underflow revert, got {:?}",
            r_dcall.status
        );

        // [FORC-03] `$host_emit_shielded` MUST NOT invoke host emit-shielded-output when an arg reverted!
        let mut npl = fip4_selector("emitNoteAfterRevert(bytes,bytes32,bytes)").to_vec();
        npl.extend_from_slice(&0u16.to_le_bytes());
        npl.extend_from_slice(&[0x11; 32]);
        npl.extend_from_slice(&0u16.to_le_bytes());
        let r_note = exec_contract(
            &vm,
            &provider,
            addr,
            prep.code_hash,
            &prep.component_bytes,
            [0xAA; 32],
            npl,
            2_000_000,
            AccessScope::Unrestricted,
            0,
        )
        .await;
        assert!(
            matches!(r_note.status, VmStatus::Reverted(ref s) if s.contains("underflow")),
            "FORC-03: shielded.emitNote with reverting arg must skip host call and preserve underflow revert, got {:?}",
            r_note.status
        );

        // [FORC-03] scOrAfterRevert reverts cleanly with underflow (not mutating state!)
        let r_sc = run(fip4_selector("scOrAfterRevert()").to_vec()).await;
        assert!(matches!(r_sc.status, VmStatus::Reverted(ref s) if s.contains("underflow")));

        // [FORC-03] assignAfterRevert / mapAssignAfterRevert with 0 revert cleanly WITHOUT trapping
        // even under an empty Restricted write_set (proving storage write was skipped on revert)!
        let mut pl = fip4_selector("assignAfterRevert(u64)").to_vec();
        pl.extend_from_slice(&0u64.to_le_bytes());
        let r_asg = exec_contract(
            &vm,
            &provider,
            addr,
            prep.code_hash,
            &prep.component_bytes,
            [0xAA; 32],
            pl,
            2_000_000,
            AccessScope::Restricted {
                reads: Default::default(),
                writes: Default::default(),
                delegate_targets: Default::default(),
            },
            0,
        )
        .await;
        assert!(
            matches!(r_asg.status, VmStatus::Reverted(ref s) if s.contains("underflow")),
            "FORC-03: state write must be skipped when RHS reverts (got {:?})",
            r_asg.status
        );

        let mut pl = fip4_selector("mapAssignAfterRevert(u64,u64)").to_vec();
        pl.extend_from_slice(&1u64.to_le_bytes());
        pl.extend_from_slice(&0u64.to_le_bytes());
        let r_map = exec_contract(
            &vm,
            &provider,
            addr,
            prep.code_hash,
            &prep.component_bytes,
            [0xAA; 32],
            pl,
            2_000_000,
            AccessScope::Restricted {
                reads: Default::default(),
                writes: Default::default(),
                delegate_targets: Default::default(),
            },
            0,
        )
        .await;
        assert!(
            matches!(r_map.status, VmStatus::Reverted(ref s) if s.contains("underflow")),
            "FORC-03: mapping write must be skipped when RHS reverts (got {:?})",
            r_map.status
        );

        // [FORC-05] bool[] accepts [0, 1], rejects [0, 2]
        let mut pl = fip4_selector("echoBools(bool[])").to_vec();
        pl.extend_from_slice(&2u16.to_le_bytes());
        pl.extend_from_slice(&[0u8, 1u8]);
        assert_eq!(run(pl).await.status, VmStatus::Success(vec![2, 0, 0, 1]));

        let mut pl = fip4_selector("echoBools(bool[])").to_vec();
        pl.extend_from_slice(&2u16.to_le_bytes());
        pl.extend_from_slice(&[0u8, 2u8]);
        assert!(
            matches!(run(pl).await.status, VmStatus::Reverted(ref s) if s.contains("bool")),
            "FORC-05: bool[] with byte > 1 must revert"
        );
    }

    // 2. [FORC-03] Constructor state-var initializer revert stops before second initializer!
    let ctor_rev_src = r#"
    pragma forlica ^0.1.0;
    contract CtorRev {
        uint64 public first = uint64(0) - 1;
        uint64 public second = 77;
    }
    "#;
    let compiled = compile_for(ctor_rev_src, None, StorageTarget::Legacy).unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let addr = Address([0x62; 32]);
    let prep = deploy_in_mem(&vm, &provider, addr, &compiled.solid_bytes);
    let r = exec_contract(
        &vm,
        &provider,
        addr,
        prep.code_hash,
        &prep.component_bytes,
        [0xAA; 32],
        fip4_selector("init()").to_vec(),
        2_000_000,
        AccessScope::Unrestricted,
        0,
    )
    .await;
    assert!(matches!(r.status, VmStatus::Reverted(ref s) if s.contains("underflow")));

    // 3. [FORC-02] Verify dynamic ABI > 65_535 length guard is emitted in WAT for return & emit
    let dyn_src = r#"
    pragma forlica ^0.1.0;
    contract DynLen {
        event Log(bytes data);
        function ret(bytes memory x) external pure returns (bytes memory) { return x; }
        function logIt(bytes memory x) external { emit Log(x); }
    }
    "#;
    let dyn_out = compile_for(dyn_src, None, StorageTarget::Legacy).unwrap();
    assert!(
        dyn_out.wat.contains("65535"),
        "FORC-02: dynamic return & emit must guard against length > 65535"
    );

    // 4. [FORC-01] & [FORC-04] Compile-time rejection checks
    let bad_sources = [
        // FORC-01: out-of-range positive literal in Legacy mode
        "contract C { function f() external pure returns (uint8) { uint8 x = 256; return x; } }",
        // FORC-01: out-of-range positive literal targeting signed int8 (max +127, not +255!)
        "contract C { function f() external pure returns (int8) { int8 x = 128; return x; } }",
        // FORC-01: mixed signed/unsigned binary ops rejected at compile time
        "contract C { function f(int64 a, uint64 b) external pure returns (int64) { return a + b; } }",
        "contract C { function f(int8 a, uint256 b) external pure returns (bool) { return a < b; } }",
        // FORC-04: void expressions rejected in value contexts
        "contract C { function noop() internal {} function f() external pure returns (bool) { return noop(); } }",
        "contract C { function noop() internal {} function f() external { uint64 x = noop(); } }",
        "contract C { function f(bytes32 k, bytes32 v) external returns (bool) { return sstore(k, v); } }",
        "contract C { function noop() internal {} function f() external { if (noop()) {} } }",
        "contract C { function noop() internal {} function f() external returns (bytes32) { return sha3(noop()); } }",
    ];
    for (idx, bad) in bad_sources.iter().enumerate() {
        assert!(
            compile_source(bad, None).is_err(),
            "Legacy compile case #{idx} MUST fail: {bad}"
        );
        assert!(
            compile_for(bad, None, StorageTarget::Slots).is_err(),
            "Slots compile case #{idx} MUST fail: {bad}"
        );
    }

    // Unused import check prevention
    let _ = ShieldedWallet::from_master_seed(&[1u8; 32]).unwrap();
}
