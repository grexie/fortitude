//! End-to-end slot ABI check through Wasmtime's canonical lowering and lifting.
use fort_crypto::Address;
use fort_state::{AccessScope, SqliteStateProvider, StateProvider, StateSnapshot};
use fort_vm::{slots::mapping_slot, ChainCallContext, FortVm, VmStatus};
use std::{borrow::Cow, sync::Arc};
use wasm_encoder::{CustomSection, Section};
use wit_component::{ComponentEncoder, StringEncoding};
use wit_parser::Resolve;

fn contract(mixed: bool) -> Vec<u8> {
    let kv = if mixed {
        r#"(import "solid:chain-state/kv@0.1.0" "delete" (func $delete (param i32 i32)))"#
    } else {
        ""
    };
    let wat = format!(
        r#"(module
      {kv}
      (import "solid:chain-state/slots@0.1.0" "load" (func $load (param i32 i32 i32)))
      (import "solid:chain-state/slots@0.1.0" "store" (func $store (param i32 i32 i32 i32)))
      (import "solid:chain-state/slots@0.1.0" "mapping-slot" (func $map (param i32 i32 i32 i32 i32)))
      (memory (export "memory") 1 1)
      (global $heap (mut i32) (i32.const 4096))
      (func (export "cabi_realloc") (param i32 i32 i32 i32) (result i32)
        global.get $heap global.get $heap i32.const 64 i32.add global.set $heap)
      (func (export "execute") (param $p i32) (param i32) (result i32)
        (local $key i32) (local $op i32)
        (local.set $op (i32.load8_u (local.get $p)))
        (call $map (i32.const 256) (i32.const 32) (i32.const 288) (i32.const 32) (i32.const 320))
        (local.set $key (i32.load (i32.const 320)))
        (if (local.get $op) (then
            (i32.store8 (i32.const 383) (i32.load8_u offset=1 (local.get $p)))
            (call $store (local.get $key) (i32.const 32) (i32.const 352) (i32.const 32))
            (if (i32.eq (local.get $op) (i32.const 2)) (then unreachable))
            (if (i32.eq (local.get $op) (i32.const 3)) (then
              (i32.store (i32.const 512) (i32.const 1)) (return (i32.const 512))))
            (if (i32.eq (local.get $op) (i32.const 4)) (then
              (call $store (local.get $key) (i32.const 32) (i32.const 256) (i32.const 32))))
        ))
        (call $load (local.get $key) (i32.const 32) (i32.const 516))
        (i32.const 512))
    )"#
    );
    let mut core = wat::parse_str(wat).unwrap();
    let mut resolve = Resolve::new();
    resolve
        .push_str(
            "chain-state.wit",
            include_str!("../../../wit/deps/chain-state/chain-state.wit"),
        )
        .unwrap();
    let world = resolve
        .push_str(
            "test.wit",
            r#"package fort:test@0.1.0;
        world fixture {
            import solid:chain-state/slots@0.1.0;
            import solid:chain-state/kv@0.1.0;
            export execute: func(payload: list<u8>) -> result<list<u8>, string>;
        }"#,
        )
        .unwrap();
    let id = resolve.select_world(&[world], Some("fixture")).unwrap();
    let meta =
        wit_component::metadata::encode(&resolve, id, StringEncoding::UTF8, None, false).unwrap();
    CustomSection {
        name: Cow::Borrowed("component-type:test"),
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
async fn slot_linking_metering_and_atomicity() {
    let old = FortVm::with_defaults().unwrap();
    let vm = old.for_protocol(7);
    let wasm = contract(false);
    assert!(old.prepare_contract_onchain(&wasm).is_err());
    assert!(vm.prepare_contract_onchain(&contract(true)).is_err());
    let code = vm.prepare_contract_onchain(&wasm).unwrap();
    assert!(!old.is_cached(&code.code_hash));
    assert!(old.prepare_contract_onchain(&wasm).is_err());
    let key = mapping_slot([0; 32], [0; 32]);
    let addr = Address([1; 32]);
    let db = Arc::new(SqliteStateProvider::open_in_memory().unwrap());
    let invoke = |address, op, val, gas, scope| {
        vm.execute_contract(
            code.code_hash,
            &code.component_bytes,
            ChainCallContext {
                block_height: 1,
                block_timestamp: 1,
                tx_hash: [0; 32],
                caller_tag: [3; 32],
                contract_address: address,
                attached_value_commitment: [0; 32],
                disclosed_value: None,
                has_mode_b_deposit: false,
            },
            vec![op, val],
            gas,
            StateSnapshot::from_provider(db.clone()),
            scope,
            0,
        )
    };
    let run = |op, val| invoke(addr, op, val, 100_000, AccessScope::Unrestricted);
    let output = |n| {
        let mut data = vec![0; 32];
        data[31] = n;
        VmStatus::Success(data)
    };
    assert_eq!(run(0, 0).await.unwrap().status, output(0));
    let reset = run(4, 42).await.unwrap();
    assert_eq!(reset.status, output(0));
    assert!(reset.write_batch.unwrap().storage.is_empty());
    let first = run(1, 42).await.unwrap();
    assert_eq!(first.status, output(42));
    let batch = first.write_batch.unwrap();
    assert_eq!(batch.storage.len(), 1);
    let preview = db.preview_batch_roots(&batch).unwrap();
    assert_eq!(db.get_storage(&addr, &key).unwrap(), None);
    assert_eq!(db.commit_batch(batch).unwrap(), preview);
    assert_eq!(run(0, 0).await.unwrap().status, output(42));
    assert_eq!(
        invoke(Address([2; 32]), 0, 0, 100000, AccessScope::Unrestricted)
            .await
            .unwrap()
            .status,
        output(0)
    );
    let unchanged = run(1, 42).await.unwrap();
    assert!(unchanged.write_batch.unwrap().storage.is_empty());
    assert_eq!(first.fuel_consumed - unchanged.fuel_consumed, 19900);
    let replace = run(1, 13).await.unwrap();
    assert_eq!(replace.fuel_consumed - unchanged.fuel_consumed, 2800);
    for result in [
        run(2, 9).await.unwrap(),
        run(3, 9).await.unwrap(),
        invoke(addr, 1, 9, 2300, AccessScope::Unrestricted)
            .await
            .unwrap(),
        invoke(
            addr,
            1,
            42,
            100000,
            AccessScope::Restricted {
                reads: [key.to_vec()].into_iter().collect(),
                writes: Default::default(),
                delegate_targets: Default::default(),
            },
        )
        .await
        .unwrap(),
    ] {
        assert!(!result.status.is_success());
        assert!(result.write_batch.is_none());
    }
    assert!(matches!(
        run(3, 9).await.unwrap().status,
        VmStatus::Reverted(_)
    ));
    assert_eq!(
        invoke(addr, 1, 9, 2300, AccessScope::Unrestricted)
            .await
            .unwrap()
            .status,
        VmStatus::OutOfFuel
    );
    assert_eq!(db.state_roots().unwrap(), preview);
    let clear = run(1, 0).await.unwrap();
    assert_eq!(clear.status, output(0));
    assert_eq!(
        clear.fuel_consumed,
        replace.fuel_consumed - replace.fuel_consumed / 5
    );
    let changes = clear.write_batch.unwrap();
    assert_eq!(changes.storage.get(&(addr, key.to_vec())), Some(&None));
    db.commit_batch(changes).unwrap();
    assert_eq!(db.get_storage(&addr, &key).unwrap(), None);
}

/// Regression test for `[NEW-M1]` & `[NEW-L1]` (`v0.7.5`):
/// - Storing `delegatecall` return `bytes` in a **non-colliding** storage slot succeeds cleanly
///   under non-zero `caller_tag` and persists the exact returned bytes.
/// - Storing `delegatecall` return `bytes` in a slot that **collides** with the callee's
///   `tag32` write succeeds with `caller_tag == [0; 32]` (all-zero is a valid empty FIP-4 bytes
///   header) and traps deterministically with `invalid FIP-4 bytes header` when `caller_tag != 0`.
#[tokio::test]
async fn forlica_delegatecall_store_bytes_non_colliding_and_collision_parity() {
    use fort_crypto::fip4_selector;
    use fort_state::{Account, StateWriteBatch};

    let src_b = r#"
pragma forlica ^0.1.0;
contract CalleeB {
    tag32 public lastCaller;
    uint64 public lastVal;
    function doubleAndRecord(uint64 x) external returns (uint64) {
        lastCaller = msg.sender;
        lastVal = x;
        return x * 2;
    }
}
"#;
    // Contract A_ok aligns its storage prefix with CalleeB (slots 0..=1) so `lastResult` lives in slot 2 (no collision).
    let src_a_ok = r#"
pragma forlica ^0.1.0;
contract CallerAOk {
    tag32 public sharedCaller;
    uint64 public sharedVal;
    bytes public lastResult;
    function callB(tag32 impl, bytes payload) external returns (bytes) {
        bytes res = delegatecall(impl, payload);
        lastResult = res;
        return res;
    }
}
"#;
    // Contract A_collide puts `bytes lastResult` at slot 0, colliding directly with CalleeB's `tag32 lastCaller`!
    let src_a_collide = r#"
pragma forlica ^0.1.0;
contract CallerACollide {
    bytes public lastResult;
    function callB(tag32 impl, bytes payload) external returns (bytes) {
        bytes res = delegatecall(impl, payload);
        lastResult = res;
        return res;
    }
}
"#;

    let comp_b = forc::compile_for(src_b, Some("CalleeB"), forc::StorageTarget::Slots).unwrap();
    let comp_a_ok =
        forc::compile_for(src_a_ok, Some("CallerAOk"), forc::StorageTarget::Slots).unwrap();
    let comp_a_col = forc::compile_for(
        src_a_collide,
        Some("CallerACollide"),
        forc::StorageTarget::Slots,
    )
    .unwrap();

    let vm = FortVm::with_defaults().unwrap().for_protocol(12);
    let prep_b = vm.prepare_contract_onchain(&comp_b.component_wasm).unwrap();
    let prep_a_ok = vm
        .prepare_contract_onchain(&comp_a_ok.component_wasm)
        .unwrap();
    let prep_a_col = vm
        .prepare_contract_onchain(&comp_a_col.component_wasm)
        .unwrap();

    let addr_b = Address([0xB0; 32]);
    let addr_a_ok = Address([0xA1; 32]);
    let addr_a_col = Address([0xA2; 32]);

    let db = Arc::new(SqliteStateProvider::open_in_memory().unwrap());
    let mut deploy = StateWriteBatch::default();
    for (addr, prep) in [
        (addr_b, &prep_b),
        (addr_a_ok, &prep_a_ok),
        (addr_a_col, &prep_a_col),
    ] {
        deploy.code.insert(prep.code_hash, prep.component_bytes.clone());
        deploy.accounts.insert(
            addr,
            Account {
                balance: 0,
                nonce: 0,
                code_hash: Some(prep.code_hash),
                storage_root: [0u8; 32],
            },
        );
    }
    db.commit_batch(deploy).unwrap();

    // Inner payload for CalleeB::doubleAndRecord(42) (FIP-4 canonical type for uint64 is u64)
    let mut inner = Vec::new();
    inner.extend_from_slice(&fip4_selector("doubleAndRecord(u64)"));
    inner.extend_from_slice(&42u64.to_le_bytes());

    // Outer payload for callB(addr_b, inner)
    let mut outer = Vec::new();
    outer.extend_from_slice(&fip4_selector("callB(tag32,bytes)"));
    outer.extend_from_slice(addr_b.as_bytes());
    outer.extend_from_slice(&(inner.len() as u16).to_le_bytes());
    outer.extend_from_slice(&inner);

    // 1. Non-colliding CallerAOk with non-zero caller_tag SUCCEEDS and stores the returned bytes cleanly!
    let ok_res = vm
        .execute_contract(
            prep_a_ok.code_hash,
            &prep_a_ok.component_bytes,
            ChainCallContext {
                block_height: 1,
                block_timestamp: 1000,
                tx_hash: [0x11; 32],
                caller_tag: [0x22; 32],
                contract_address: addr_a_ok,
                attached_value_commitment: [0u8; 32],
                disclosed_value: None,
                has_mode_b_deposit: false,
            },
            outer.clone(),
            1_000_000,
            StateSnapshot::from_provider(db.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    let mut expected_ret = Vec::new();
    expected_ret.extend_from_slice(&8u16.to_le_bytes());
    expected_ret.extend_from_slice(&84u64.to_le_bytes());
    assert_eq!(ok_res.status, VmStatus::Success(expected_ret.clone()));
    db.commit_batch(ok_res.write_batch.unwrap()).unwrap();

    // Read back stored `lastResult()` from CallerAOk -> matches returned 84u64 bytes!
    let read_res = vm
        .execute_contract(
            prep_a_ok.code_hash,
            &prep_a_ok.component_bytes,
            ChainCallContext {
                block_height: 2,
                block_timestamp: 2000,
                tx_hash: [0; 32],
                caller_tag: [0x22; 32],
                contract_address: addr_a_ok,
                attached_value_commitment: [0u8; 32],
                disclosed_value: None,
                has_mode_b_deposit: false,
            },
            fip4_selector("lastResult()").to_vec(),
            500_000,
            StateSnapshot::from_provider(db.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert_eq!(read_res.status, VmStatus::Success(expected_ret));

    // 2. Colliding CallerACollide with zero caller_tag succeeds (all-zero = valid empty FIP-4 bytes header),
    //    whereas with non-zero caller_tag it deterministically traps with `invalid FIP-4 bytes header`.
    let col_zero = vm
        .execute_contract(
            prep_a_col.code_hash,
            &prep_a_col.component_bytes,
            ChainCallContext {
                block_height: 2,
                block_timestamp: 2000,
                tx_hash: [0; 32],
                caller_tag: [0u8; 32],
                contract_address: addr_a_col,
                attached_value_commitment: [0u8; 32],
                disclosed_value: None,
                has_mode_b_deposit: false,
            },
            outer.clone(),
            1_000_000,
            StateSnapshot::from_provider(db.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert!(col_zero.status.is_success());

    let col_nonzero = vm
        .execute_contract(
            prep_a_col.code_hash,
            &prep_a_col.component_bytes,
            ChainCallContext {
                block_height: 2,
                block_timestamp: 2000,
                tx_hash: [0x33; 32],
                caller_tag: [0x11; 32],
                contract_address: addr_a_col,
                attached_value_commitment: [0u8; 32],
                disclosed_value: None,
                has_mode_b_deposit: false,
            },
            outer,
            1_000_000,
            StateSnapshot::from_provider(db.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    match col_nonzero.status {
        VmStatus::Trapped(msg) => assert!(
            msg.contains("invalid FIP-4 bytes header"),
            "unexpected trap: {msg}"
        ),
        other => panic!("expected invalid FIP-4 bytes header trap, got {other:?}"),
    }
}
