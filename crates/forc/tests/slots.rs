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
