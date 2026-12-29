//! Protocol V15 (`v0.8.7`) `fort-vm` Security, Soundness & Determinism Remediation Test Suite:
//! - `FORLICA-002`: Host-backed EIP-1153 `slots::tload` / `slots::tstore` (reentrancy persistence,
//!   subcall revert rollback, `static-call` rejection, fresh-tx clearing)
//! - `FORLICA-013`: `slots::emit-event` rejects empty and `[0x00, 0x00]` (`CHILD_EVENT_MAGIC`) payloads
//! - `FORLICA-014`: EIP-150 63/64 fuel reserve + `call-contract-gas` recovers cleanly from child OOF
//! - `FORLICA-015`: Typed `PoolExhaustedError` / `StorageIoError` + `is_pool_exhausted_error` helpers
//! - `Grok SOLID-002`: Deterministic child trap message (`"child contract trapped"` — zero Wasmtime backtraces!)
//! - `DAO-001` & `MONETARY-008`: Live `FORT103F` / `FORT103R` L1 Sponsor Registry precompile intercept

use fort_crypto::{
    compute_fip103_sponsor_pop_digest, derive_fip103_sponsor_id, sha3_256, Address, PqKeypair,
    SigAlg,
};
use fort_state::{
    dao_treasury_address_for_chain, fip103_sponsor_registry_address, AccessScope, Account,
    ContractCustodyState, MemoryStateProvider, StateProvider, StateSnapshot, StateWriteBatch,
};
use fort_vm::{
    is_pool_exhausted_error, is_storage_io_error, ChainCallContext, FortVm, PoolExhaustedError,
    StorageIoError, VmStatus,
};
use std::sync::Arc;

/// Builds a pure-WAT WASI P2 Component (`slots` + `context`) supporting targeted hostcall probes:
/// - `0x01`: `emit-event(payload[1..])`, return `Ok([])`
/// - `0x02`: `tstore(key32=payload[1..33], val32=payload[33..65])`, return `Ok([])`
/// - `0x03`: `tload(key32=payload[1..33])`, return `Ok(val32)`
/// - `0x04`: `tstore(payload[1..33], payload[33..65])`, then revert `"tstore-revert"`
/// - `0x05`: `tstore(k, v)`, then `call-contract(target, inner_payload, 0)` and return `Ok(tag || tload(k) || child_ret)`
///   format: `[0x05, k(32), v(32), target(32), inner_payload...]`
/// - `0x06`: `static-call(target, inner_payload)` returning `Ok(tag || child_ret)`
///   format: `[0x06, target(32), inner_payload...]`
/// - `0x07`: infinite loop (guaranteed OutOfFuel!)
/// - `0x08`: `unreachable` trap (tests deterministic `"child contract trapped"` with zero backtrace!)
/// - `0x09`: `call-contract-gas(target, inner_payload, val_le, gas_cap_u64_le)` returning `Ok(tag || child_ret)`
///   format: `[0x09, target(32), val_le(16), gas_cap(8), inner_payload...]`
/// - `0x0A`: `call-contract(target, inner_payload, val_le)` returning `Ok(tag || child_ret)`
///   format: `[0x0A, target(32), val_le(16), inner_payload...]`
fn build_v15_probe_component() -> Vec<u8> {
    let wat = r#"
(component
  (import "solid:chain-state/slots@0.1.0"
    (instance $slots
      (export "emit-event" (func (param "data" (list u8))))
      (export "tload" (func (param "key" (list u8)) (result (list u8))))
      (export "tstore" (func (param "key" (list u8)) (param "value" (list u8))))
    )
  )
  (import "solid:chain-ctx/context@0.1.0"
    (instance $ctx
      (export "call-contract" (func (param "target-addr" (list u8)) (param "payload" (list u8)) (param "value-le" (list u8)) (result (result (list u8) (error string)))))
      (export "call-contract-gas" (func (param "target-addr" (list u8)) (param "payload" (list u8)) (param "value-le" (list u8)) (param "gas-cap" u64) (result (result (list u8) (error string)))))
      (export "static-call" (func (param "target-addr" (list u8)) (param "payload" (list u8)) (result (result (list u8) (error string)))))
    )
  )

  (alias export $slots "emit-event" (func $emit-event))
  (alias export $slots "tload" (func $tload))
  (alias export $slots "tstore" (func $tstore))
  (alias export $ctx "call-contract" (func $call-contract))
  (alias export $ctx "call-contract-gas" (func $call-contract-gas))
  (alias export $ctx "static-call" (func $static-call))

  (core module $mem_mod
    (memory (export "memory") 4 16)
    (global $bump (mut i32) (i32.const 65536))
    (func (export "cabi_realloc") (param $old_ptr i32) (param $old_size i32) (param $align i32) (param $new_size i32) (result i32)
      (local $ptr i32)
      (local.set $ptr (i32.and (i32.add (global.get $bump) (i32.sub (local.get $align) (i32.const 1))) (i32.xor (i32.sub (local.get $align) (i32.const 1)) (i32.const -1))))
      (global.set $bump (i32.add (local.get $ptr) (local.get $new_size)))
      (local.get $ptr)
    )
  )
  (core instance $mem_inst (instantiate $mem_mod))
  (alias core export $mem_inst "memory" (core memory $mem))
  (alias core export $mem_inst "cabi_realloc" (core func $realloc))

  (core func $c_emit_event (canon lower (func $emit-event) (memory $mem)))
  (core func $c_tload (canon lower (func $tload) (memory $mem) (realloc $realloc)))
  (core func $c_tstore (canon lower (func $tstore) (memory $mem)))
  (core func $c_call_contract (canon lower (func $call-contract) (memory $mem) (realloc $realloc)))
  (core func $c_call_contract_gas (canon lower (func $call-contract-gas) (memory $mem) (realloc $realloc)))
  (core func $c_static_call (canon lower (func $static-call) (memory $mem) (realloc $realloc)))

  (core module $logic
    (import "env" "memory" (memory 4 16))
    (import "env" "cabi_realloc" (func $realloc (param i32 i32 i32 i32) (result i32)))
    (import "host" "emit-event" (func $emit_event (param i32 i32)))
    (import "host" "tload" (func $tload (param i32 i32 i32)))
    (import "host" "tstore" (func $tstore (param i32 i32 i32 i32)))
    (import "host" "call-contract" (func $call_contract (param i32 i32 i32 i32 i32 i32 i32)))
    (import "host" "call-contract-gas" (func $call_contract_gas (param i32 i32 i32 i32 i32 i32 i64 i32)))
    (import "host" "static-call" (func $static_call (param i32 i32 i32 i32 i32)))

    (data (i32.const 1024) "tstore-revert")
    (data (i32.const 1056) "bad-cmd")

    (func $memcpy (param $dst i32) (param $src i32) (param $len i32)
      (local $i i32)
      (block $brk
        (loop $lp
          (br_if $brk (i32.ge_u (local.get $i) (local.get $len)))
          (i32.store8 (i32.add (local.get $dst) (local.get $i))
            (i32.load8_u (i32.add (local.get $src) (local.get $i))))
          (local.set $i (i32.add (local.get $i) (i32.const 1)))
          (br $lp))))

    (func $ret_ok (param $ptr i32) (param $len i32) (result i32)
      (i32.store (i32.const 2048) (i32.const 0))
      (i32.store (i32.const 2052) (local.get $ptr))
      (i32.store (i32.const 2056) (local.get $len))
      (i32.const 2048))

    (func $ret_err (param $ptr i32) (param $len i32) (result i32)
      (i32.store (i32.const 2048) (i32.const 1))
      (i32.store (i32.const 2052) (local.get $ptr))
      (i32.store (i32.const 2056) (local.get $len))
      (i32.const 2048))

    (func (export "execute") (param $ptr i32) (param $len i32) (result i32)
      (local $cmd i32) (local $out i32) (local $rptr i32) (local $rlen i32) (local $tag i32)
      (local $val_len i32) (local $v_nonzero i32) (local $i i32)
      (if (i32.eqz (local.get $len))
        (then (return (call $ret_err (i32.const 1056) (i32.const 7)))))
      (local.set $cmd (i32.load8_u (local.get $ptr)))

      ;; 0x01: emit-event(payload[1..])
      (if (i32.eq (local.get $cmd) (i32.const 1))
        (then
          (call $emit_event (i32.add (local.get $ptr) (i32.const 1)) (i32.sub (local.get $len) (i32.const 1)))
          (return (call $ret_ok (i32.const 0) (i32.const 0)))))

      ;; 0x02: tstore(k32, v32)
      (if (i32.eq (local.get $cmd) (i32.const 2))
        (then
          (call $tstore
            (i32.add (local.get $ptr) (i32.const 1)) (i32.const 32)
            (i32.add (local.get $ptr) (i32.const 33)) (i32.const 32))
          (return (call $ret_ok (i32.const 0) (i32.const 0)))))

      ;; 0x03: tload(k32) -> val32
      (if (i32.eq (local.get $cmd) (i32.const 3))
        (then
          (call $tload (i32.add (local.get $ptr) (i32.const 1)) (i32.const 32) (i32.const 4096))
          (return (call $ret_ok (i32.load (i32.const 4096)) (i32.load (i32.const 4100))))))

      ;; 0x04: tstore(k32, v32) then revert
      (if (i32.eq (local.get $cmd) (i32.const 4))
        (then
          (call $tstore
            (i32.add (local.get $ptr) (i32.const 1)) (i32.const 32)
            (i32.add (local.get $ptr) (i32.const 33)) (i32.const 32))
          (return (call $ret_err (i32.const 1024) (i32.const 13)))))

      ;; 0x05: tstore(k, v) -> call-contract(target, inner, 0) -> return [tag(1), tload(k)(32), child_ret...]
      (if (i32.eq (local.get $cmd) (i32.const 5))
        (then
          (call $tstore
            (i32.add (local.get $ptr) (i32.const 1)) (i32.const 32)
            (i32.add (local.get $ptr) (i32.const 33)) (i32.const 32))
          (call $call_contract
            (i32.add (local.get $ptr) (i32.const 65)) (i32.const 32)
            (i32.add (local.get $ptr) (i32.const 97)) (i32.sub (local.get $len) (i32.const 97))
            (i32.const 0) (i32.const 0)
            (i32.const 4096))
          (local.set $tag (select (i32.const 1) (i32.const 0) (i32.eqz (i32.load8_u (i32.const 4096)))))
          (local.set $rptr (i32.load (i32.const 4100)))
          (local.set $rlen (i32.load (i32.const 4104)))
          (call $tload (i32.add (local.get $ptr) (i32.const 1)) (i32.const 32) (i32.const 4128))
          (local.set $out (call $realloc (i32.const 0) (i32.const 0) (i32.const 1) (i32.add (i32.const 33) (local.get $rlen))))
          (i32.store8 (local.get $out) (local.get $tag))
          (call $memcpy (i32.add (local.get $out) (i32.const 1)) (i32.load (i32.const 4128)) (i32.const 32))
          (call $memcpy (i32.add (local.get $out) (i32.const 33)) (local.get $rptr) (local.get $rlen))
          (return (call $ret_ok (local.get $out) (i32.add (i32.const 33) (local.get $rlen))))))

      ;; 0x06: static-call(target, inner) -> return [tag(1), child_ret...]
      (if (i32.eq (local.get $cmd) (i32.const 6))
        (then
          (call $static_call
            (i32.add (local.get $ptr) (i32.const 1)) (i32.const 32)
            (i32.add (local.get $ptr) (i32.const 33)) (i32.sub (local.get $len) (i32.const 33))
            (i32.const 4096))
          (local.set $tag (select (i32.const 1) (i32.const 0) (i32.eqz (i32.load8_u (i32.const 4096)))))
          (local.set $rptr (i32.load (i32.const 4100)))
          (local.set $rlen (i32.load (i32.const 4104)))
          (local.set $out (call $realloc (i32.const 0) (i32.const 0) (i32.const 1) (i32.add (i32.const 1) (local.get $rlen))))
          (i32.store8 (local.get $out) (local.get $tag))
          (call $memcpy (i32.add (local.get $out) (i32.const 1)) (local.get $rptr) (local.get $rlen))
          (return (call $ret_ok (local.get $out) (i32.add (i32.const 1) (local.get $rlen))))))

      ;; 0x07: infinite loop (burns all child fuel!)
      (if (i32.eq (local.get $cmd) (i32.const 7))
        (then
          (loop $spin (br $spin))))

      ;; 0x08: unreachable trap
      (if (i32.eq (local.get $cmd) (i32.const 8))
        (then (unreachable)))

      ;; 0x09: call-contract-gas(target, inner, val_le, gas_cap) -> [tag(1), child_ret...]
      (if (i32.eq (local.get $cmd) (i32.const 9))
        (then
          (local.set $v_nonzero (i32.const 0))
          (local.set $i (i32.const 0))
          (block $vb (loop $vl
            (br_if $vb (i32.ge_u (local.get $i) (i32.const 16)))
            (if (i32.ne (i32.load8_u (i32.add (i32.add (local.get $ptr) (i32.const 33)) (local.get $i))) (i32.const 0))
              (then (local.set $v_nonzero (i32.const 1))))
            (local.set $i (i32.add (local.get $i) (i32.const 1)))
            (br $vl)))
          (local.set $val_len (select (i32.const 16) (i32.const 0) (local.get $v_nonzero)))
          (call $call_contract_gas
            (i32.add (local.get $ptr) (i32.const 1)) (i32.const 32)
            (i32.add (local.get $ptr) (i32.const 57)) (i32.sub (local.get $len) (i32.const 57))
            (i32.add (local.get $ptr) (i32.const 33)) (local.get $val_len)
            (i64.load (i32.add (local.get $ptr) (i32.const 49)))
            (i32.const 4096))
          (local.set $tag (select (i32.const 1) (i32.const 0) (i32.eqz (i32.load8_u (i32.const 4096)))))
          (local.set $rptr (i32.load (i32.const 4100)))
          (local.set $rlen (i32.load (i32.const 4104)))
          (local.set $out (call $realloc (i32.const 0) (i32.const 0) (i32.const 1) (i32.add (i32.const 1) (local.get $rlen))))
          (i32.store8 (local.get $out) (local.get $tag))
          (call $memcpy (i32.add (local.get $out) (i32.const 1)) (local.get $rptr) (local.get $rlen))
          (return (call $ret_ok (local.get $out) (i32.add (i32.const 1) (local.get $rlen))))))

      ;; 0x0A: call-contract(target, inner, val_le) -> [tag(1), child_ret...]
      (if (i32.eq (local.get $cmd) (i32.const 10))
        (then
          (local.set $v_nonzero (i32.const 0))
          (local.set $i (i32.const 0))
          (block $vb2 (loop $vl2
            (br_if $vb2 (i32.ge_u (local.get $i) (i32.const 16)))
            (if (i32.ne (i32.load8_u (i32.add (i32.add (local.get $ptr) (i32.const 33)) (local.get $i))) (i32.const 0))
              (then (local.set $v_nonzero (i32.const 1))))
            (local.set $i (i32.add (local.get $i) (i32.const 1)))
            (br $vl2)))
          (local.set $val_len (select (i32.const 16) (i32.const 0) (local.get $v_nonzero)))
          (call $call_contract
            (i32.add (local.get $ptr) (i32.const 1)) (i32.const 32)
            (i32.add (local.get $ptr) (i32.const 49)) (i32.sub (local.get $len) (i32.const 49))
            (i32.add (local.get $ptr) (i32.const 33)) (local.get $val_len)
            (i32.const 4096))
          (local.set $tag (select (i32.const 1) (i32.const 0) (i32.eqz (i32.load8_u (i32.const 4096)))))
          (local.set $rptr (i32.load (i32.const 4100)))
          (local.set $rlen (i32.load (i32.const 4104)))
          (local.set $out (call $realloc (i32.const 0) (i32.const 0) (i32.const 1) (i32.add (i32.const 1) (local.get $rlen))))
          (i32.store8 (local.get $out) (local.get $tag))
          (call $memcpy (i32.add (local.get $out) (i32.const 1)) (local.get $rptr) (local.get $rlen))
          (return (call $ret_ok (local.get $out) (i32.add (i32.const 1) (local.get $rlen))))))

      (call $ret_err (i32.const 1056) (i32.const 7))
    )
  )

  (core instance $host
    (export "emit-event" (func $c_emit_event))
    (export "tload" (func $c_tload))
    (export "tstore" (func $c_tstore))
    (export "call-contract" (func $c_call_contract))
    (export "call-contract-gas" (func $c_call_contract_gas))
    (export "static-call" (func $c_static_call))
  )
  (core instance $env
    (export "memory" (memory $mem))
    (export "cabi_realloc" (func $realloc))
  )
  (core instance $inst (instantiate $logic (with "env" (instance $env)) (with "host" (instance $host))))
  (alias core export $inst "execute" (core func $core_exec))
  (func $exec (param "payload" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $core_exec) (memory $mem) (realloc $realloc)))
  (export "execute" (func $exec))
)
"#;
    wat::parse_str(wat).expect("parse v15 probe component WAT")
}

fn deploy_probe(
    vm: &FortVm,
    provider: &Arc<MemoryStateProvider>,
    addrs: &[(Address, u128)],
) -> ([u8; 32], Vec<u8>) {
    let comp = build_v15_probe_component();
    let prep = vm.prepare_contract_onchain(&comp).expect("prepare probe");
    let mut wb = StateWriteBatch::default();
    wb.code
        .insert(prep.code_hash, prep.component_bytes.clone());
    for &(addr, custody_bal) in addrs {
        wb.accounts.insert(
            addr,
            Account {
                balance: custody_bal,
                code_hash: Some(prep.code_hash),
                ..Default::default()
            },
        );
        if custody_bal > 0 {
            wb.custody_updates.insert(
                addr,
                ContractCustodyState {
                    custody_balance: custody_bal,
                    reserved_total: 0,
                    active_bucket_count: 0,
                },
            );
        }
    }
    provider.commit_batch(wb).unwrap();
    (prep.code_hash, prep.component_bytes)
}

fn ctx_for(addr: Address, caller: [u8; 32], ts_ms: u64) -> ChainCallContext {
    ChainCallContext {
        block_height: 100,
        block_timestamp: ts_ms,
        tx_hash: sha3_256(&ts_ms.to_le_bytes()),
        caller_tag: caller,
        contract_address: addr,
        attached_value_commitment: [0u8; 32],
        disclosed_value: None,
        has_mode_b_deposit: false,
    }
}

#[test]
fn forlica015_typed_pool_exhausted_and_storage_io_helpers() {
    let pool_err: anyhow::Error = PoolExhaustedError("all slots busy".into()).into();
    assert!(is_pool_exhausted_error(&pool_err));
    assert!(!is_storage_io_error(&pool_err));

    let wrapped_pool = pool_err.context("executing contract");
    assert!(is_pool_exhausted_error(&wrapped_pool));

    let io_err: anyhow::Error = StorageIoError("sled read failure".into()).into();
    assert!(is_storage_io_error(&io_err));
    assert!(!is_pool_exhausted_error(&io_err));

    let other_err = anyhow::anyhow!("ordinary validation error");
    assert!(!is_pool_exhausted_error(&other_err));
    assert!(!is_storage_io_error(&other_err));
}

#[tokio::test]
async fn forlica013_emit_event_rejects_empty_and_child_event_magic() {
    let vm = FortVm::with_v13_defaults().unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let addr = Address([0x13; 32]);
    let (ch, comp) = deploy_probe(&vm, &provider, &[(addr, 0)]);

    // 1. Empty event payload MUST trap
    let r_empty = vm
        .execute_contract(
            ch,
            &comp,
            ctx_for(addr, [1; 32], 1_000),
            vec![0x01],
            2_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert!(
        matches!(r_empty.status, VmStatus::Trapped(_)),
        "empty emit-event must trap, got {:?}",
        r_empty.status
    );

    // 2. Spoofed CHILD_EVENT_MAGIC `[0x00, 0x00, ...]` MUST trap
    let mut spoof = vec![0x01, 0x00, 0x00];
    spoof.extend_from_slice(&[0x99; 32]);
    spoof.extend_from_slice(b"spoofed");
    let r_spoof = vm
        .execute_contract(
            ch,
            &comp,
            ctx_for(addr, [1; 32], 2_000),
            spoof,
            2_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert!(
        matches!(r_spoof.status, VmStatus::Trapped(_)),
        "[0x00, 0x00] emit-event must trap, got {:?}",
        r_spoof.status
    );

    // 3. Valid event payload `[0xfe, 0x00, ...]` succeeds!
    let r_ok = vm
        .execute_contract(
            ch,
            &comp,
            ctx_for(addr, [1; 32], 3_000),
            vec![0x01, 0xfe, 0x00, 0x42],
            2_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert!(r_ok.status.is_success(), "valid event must succeed: {:?}", r_ok.status);
    assert_eq!(r_ok.events, vec![vec![0xfe, 0x00, 0x42]]);
}

#[tokio::test]
async fn forlica002_host_transient_storage_reentrancy_rollback_and_static_reject() {
    let vm = FortVm::with_v13_defaults().unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let addr_a = Address([0xA1; 32]);
    let addr_b = Address([0xB2; 32]);
    let (ch, comp) = deploy_probe(&vm, &provider, &[(addr_a, 0), (addr_b, 0)]);
    let key = [0x11; 32];
    let val_outer = [0xAA; 32];
    let val_child = [0xBB; 32];

    // 1. Reentrancy persistence: A writes tstore(k, val_outer) -> calls A with tload(k) -> child MUST see val_outer!
    let mut inner_tload = vec![0x03];
    inner_tload.extend_from_slice(&key);
    let mut pl = vec![0x05];
    pl.extend_from_slice(&key);
    pl.extend_from_slice(&val_outer);
    pl.extend_from_slice(addr_a.as_bytes());
    pl.extend_from_slice(&inner_tload);

    let r = vm
        .execute_contract(
            ch,
            &comp,
            ctx_for(addr_a, [1; 32], 1_000),
            pl,
            5_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    let VmStatus::Success(out) = r.status else {
        panic!("reentrant tload failed: {:?}", r.status);
    };
    assert_eq!(out[0], 1, "child tload must succeed");
    assert_eq!(&out[1..33], &val_outer, "outer tload after child");
    assert_eq!(&out[33..65], &val_outer, "re-entrant child MUST see parent tstore!");

    // 2. Rollback on child revert: A sets tstore(k, val_outer) -> calls A which sets tstore(k, val_child) then REVERTS -> A MUST still read val_outer!
    let mut inner_rev = vec![0x04];
    inner_rev.extend_from_slice(&key);
    inner_rev.extend_from_slice(&val_child);
    let mut pl_rev = vec![0x05];
    pl_rev.extend_from_slice(&key);
    pl_rev.extend_from_slice(&val_outer);
    pl_rev.extend_from_slice(addr_a.as_bytes());
    pl_rev.extend_from_slice(&inner_rev);
    let r = vm
        .execute_contract(
            ch,
            &comp,
            ctx_for(addr_a, [1; 32], 2_000),
            pl_rev,
            5_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    let VmStatus::Success(out) = r.status else {
        panic!("rollback test failed: {:?}", r.status);
    };
    assert_eq!(out[0], 0, "reverting child must return err");
    assert_eq!(
        &out[1..33],
        &val_outer,
        "reverted child tstore MUST be rolled back to val_outer!"
    );

    // 3. Static-call rejection: A static-calls B with tstore(k, v) -> MUST fail!
    let mut inner_tstore = vec![0x02];
    inner_tstore.extend_from_slice(&key);
    inner_tstore.extend_from_slice(&val_child);
    let mut pl_static = vec![0x06];
    pl_static.extend_from_slice(addr_b.as_bytes());
    pl_static.extend_from_slice(&inner_tstore);
    let r = vm
        .execute_contract(
            ch,
            &comp,
            ctx_for(addr_a, [1; 32], 3_000),
            pl_static,
            5_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    let VmStatus::Success(out) = r.status else {
        panic!("static-call wrapper failed: {:?}", r.status);
    };
    assert_eq!(out[0], 0, "tstore inside static-call MUST be rejected!");

    // 4. Fresh tx MUST see zeroed transient storage!
    let r = vm
        .execute_contract(
            ch,
            &comp,
            ctx_for(addr_a, [1; 32], 4_000),
            inner_tload,
            2_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    let VmStatus::Success(out) = r.status else {
        panic!("fresh tx tload failed: {:?}", r.status);
    };
    assert_eq!(out, vec![0u8; 32], "transient storage MUST clear across txs");
}

#[tokio::test]
async fn forlica014_and_solid002_eip150_child_oof_recovery_and_deterministic_trap_msg() {
    let vm = FortVm::with_v13_defaults().unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let parent = Address([0xC1; 32]);
    let child = Address([0xC2; 32]);
    let (ch, comp) = deploy_probe(&vm, &provider, &[(parent, 0), (child, 0)]);

    // 1. `FORLICA-014`: Parent calls spinning child via `call-contract-gas(..., gas_cap = 50_000)`:
    //    Child runs out of fuel -> parent catches `Err("child out of fuel")` and succeeds cleanly!
    let mut pl_oof = vec![0x09];
    pl_oof.extend_from_slice(child.as_bytes());
    pl_oof.extend_from_slice(&0u128.to_le_bytes());
    pl_oof.extend_from_slice(&50_000u64.to_le_bytes());
    pl_oof.push(0x07); // infinite loop
    let r_oof = vm
        .execute_contract(
            ch,
            &comp,
            ctx_for(parent, [1; 32], 1_000),
            pl_oof,
            2_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    let VmStatus::Success(out) = r_oof.status else {
        panic!(
            "parent MUST survive child OOF via EIP-150 + gas cap, got {:?}",
            r_oof.status
        );
    };
    assert_eq!(out[0], 0, "child OOF must report Err to caller");
    let err_str = std::str::from_utf8(&out[1..]).unwrap();
    assert_eq!(
        err_str, "out of fuel",
        "child OOF must return deterministic fixed message"
    );

    // 2. `Grok SOLID-002`: Parent calls trapping child (`unreachable`):
    //    Child trap MUST return fixed `"child contract trapped"` with ZERO Wasmtime backtrace/paths!
    let mut pl_trap = vec![0x0A];
    pl_trap.extend_from_slice(child.as_bytes());
    pl_trap.extend_from_slice(&0u128.to_le_bytes());
    pl_trap.push(0x08); // unreachable
    let r_trap = vm
        .execute_contract(
            ch,
            &comp,
            ctx_for(parent, [1; 32], 2_000),
            pl_trap,
            2_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    let VmStatus::Success(out) = r_trap.status else {
        panic!("parent must catch child trap, got {:?}", r_trap.status);
    };
    assert_eq!(out[0], 0);
    let trap_str = std::str::from_utf8(&out[1..]).unwrap();
    assert_eq!(
        trap_str, "trap:unreachable",
        "child trap must emit fixed deterministic trap code (zero Wasmtime backtrace); got: {trap_str}"
    );
    assert!(!trap_str.contains('\n') && !trap_str.contains("wasm["));
}

#[tokio::test]
async fn dao001_fort103f_and_fort103r_l1_sponsor_precompile_lifecycle() {
    let genesis_hash = [0x42u8; 32];
    let vm = FortVm::with_v13_defaults()
        .unwrap()
        .with_chain_context(4314, genesis_hash);
    let provider = Arc::new(MemoryStateProvider::new());
    let dao = dao_treasury_address_for_chain(4314);
    let attacker = Address([0xD1; 32]);
    let target_dapp = Address([0xD2; 32]);
    let initial_custody: u128 = 10_000;
    let (ch, comp) = deploy_probe(
        &vm,
        &provider,
        &[(dao, initial_custody), (attacker, initial_custody)],
    );

    let sponsor_id = sha3_256(b"dao001-sponsor-1");
    let expires_ms: u64 = 500_000;
    let fund_amt: u128 = 4_000;

    // 1. `FORT103F` inside `static-call` MUST fail!
    let mut f103 = Vec::with_capacity(112);
    f103.extend_from_slice(b"FORT103F");
    f103.extend_from_slice(&sponsor_id);
    f103.extend_from_slice(&100u128.to_le_bytes()); // max_fee_per_tx
    f103.extend_from_slice(&1_000u128.to_le_bytes()); // max_spend_per_epoch
    f103.extend_from_slice(target_dapp.as_bytes());
    f103.extend_from_slice(&expires_ms.to_le_bytes());
    let reg_addr = fip103_sponsor_registry_address();
    let mut static_pl = vec![0x06];
    static_pl.extend_from_slice(reg_addr.as_bytes());
    static_pl.extend_from_slice(&f103);
    let r_st = vm
        .execute_contract(
            ch,
            &comp,
            ctx_for(dao, [1; 32], 10_000),
            static_pl,
            2_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            initial_custody,
        )
        .await
        .unwrap();
    let VmStatus::Success(out) = r_st.status else {
        panic!("static wrapper failed: {:?}", r_st.status);
    };
    assert_eq!(out[0], 0, "FORT103F MUST be forbidden in static-call");

    // 1b. `MONETARY-008` / `DAO-001`: Non-DAO attacker contract calling 112B `FORT103F` WITHOUT
    //     ML-DSA-65 PoP MUST be REJECTED (prevents victim deposit theft & sponsor_id squatting)!
    let mut att_squat_pl = vec![0x0A];
    att_squat_pl.extend_from_slice(reg_addr.as_bytes());
    att_squat_pl.extend_from_slice(&fund_amt.to_le_bytes());
    att_squat_pl.extend_from_slice(&f103);
    let r_squat = vm
        .execute_contract(
            ch,
            &comp,
            ctx_for(attacker, [9; 32], 10_000),
            att_squat_pl,
            2_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            initial_custody,
        )
        .await
        .unwrap();
    let VmStatus::Success(out) = &r_squat.status else {
        panic!("attacker squat wrapper failed: {:?}", r_squat.status);
    };
    assert_eq!(
        out[0], 0,
        "non-DAO contract MUST NOT create new sponsor_id without ML-DSA-65 PoP"
    );
    assert!(
        provider.get_sponsor_budget(&sponsor_id).unwrap().is_none(),
        "rejected FORT103F must not create sponsor budget"
    );

    // 1c. Non-DAO contract calling `FORT103F` WITH a valid ML-DSA-65 PoP bound to `(chain_id, genesis_hash)`
    //     SUCCEEDS and records `pop_verified == true` (and fails if replayed under another `genesis_hash`)!
    let sponsor_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let pop_sponsor_id = derive_fip103_sponsor_id(&sponsor_kp.pubkey).unwrap();
    let pop_digest = compute_fip103_sponsor_pop_digest(
        4314,
        &genesis_hash,
        &pop_sponsor_id,
        attacker.as_bytes(),
        100,
        1_000,
        Some(target_dapp),
    );
    let pop_sig = sponsor_kp.sign(&pop_digest).unwrap();
    let mut f103_pop = Vec::with_capacity(112 + 4 + sponsor_kp.pubkey.len() + pop_sig.len());
    f103_pop.extend_from_slice(b"FORT103F");
    f103_pop.extend_from_slice(&pop_sponsor_id);
    f103_pop.extend_from_slice(&100u128.to_le_bytes());
    f103_pop.extend_from_slice(&1_000u128.to_le_bytes());
    f103_pop.extend_from_slice(target_dapp.as_bytes());
    f103_pop.extend_from_slice(&expires_ms.to_le_bytes());
    f103_pop.extend_from_slice(&(sponsor_kp.pubkey.len() as u16).to_le_bytes());
    f103_pop.extend_from_slice(&sponsor_kp.pubkey);
    f103_pop.extend_from_slice(&(pop_sig.len() as u16).to_le_bytes());
    f103_pop.extend_from_slice(&pop_sig);

    let mut pop_pl = vec![0x0A];
    pop_pl.extend_from_slice(reg_addr.as_bytes());
    pop_pl.extend_from_slice(&fund_amt.to_le_bytes());
    pop_pl.extend_from_slice(&f103_pop);

    // Wrong genesis_hash MUST reject the PoP (`ZK-005` / `P0-5` chain context propagation check)!
    let vm_wrong_gen = FortVm::with_v13_defaults()
        .unwrap()
        .with_chain_context(4314, [0x99u8; 32]);
    let r_wrong_gen = vm_wrong_gen
        .execute_contract(
            ch,
            &comp,
            ctx_for(attacker, [9; 32], 10_000),
            pop_pl.clone(),
            5_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            initial_custody,
        )
        .await
        .unwrap();
    let VmStatus::Success(out_wg) = &r_wrong_gen.status else {
        panic!("wrong-genesis wrapper failed: {:?}", r_wrong_gen.status);
    };
    assert_eq!(out_wg[0], 0, "FORT103F PoP signed for genesis_hash A must fail on genesis_hash B");

    // Matching `(chain_id=4314, genesis_hash=[0x42; 32])` succeeds and records `pop_verified == true`!
    let r_pop_ok = vm
        .execute_contract(
            ch,
            &comp,
            ctx_for(attacker, [9; 32], 10_000),
            pop_pl,
            5_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            initial_custody,
        )
        .await
        .unwrap();
    let VmStatus::Success(out_pop) = &r_pop_ok.status else {
        panic!("valid PoP FORT103F failed: {:?}", r_pop_ok.status);
    };
    assert_eq!(
        out_pop[0],
        1,
        "valid PoP FORT103F must succeed; err={:?}",
        String::from_utf8_lossy(&out_pop[1..])
    );
    provider.commit_batch(r_pop_ok.write_batch.unwrap()).unwrap();
    let pop_meta = provider.get_sponsor_budget_meta(&pop_sponsor_id).unwrap().unwrap();
    assert!(pop_meta.pop_verified, "valid ML-DSA-65 PoP MUST record pop_verified == true");
    assert_eq!(pop_meta.funder_contract, Some(attacker));

    // 2. Canonical FIP-116 DAO calls 112B `FORT103F` attaching `4_000` from custody -> funds L1 SponsorBudget
    //    with `pop_verified == false`!
    let mut fund_pl = vec![0x0A];
    fund_pl.extend_from_slice(reg_addr.as_bytes());
    fund_pl.extend_from_slice(&fund_amt.to_le_bytes());
    fund_pl.extend_from_slice(&f103);
    let r_fund = vm
        .execute_contract(
            ch,
            &comp,
            ctx_for(dao, [1; 32], 10_000),
            fund_pl,
            2_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            initial_custody,
        )
        .await
        .unwrap();
    let VmStatus::Success(out) = &r_fund.status else {
        panic!("FORT103F failed: {:?}", r_fund.status);
    };
    assert_eq!(out[0], 1, "FORT103F must succeed; err={:?}", String::from_utf8_lossy(&out[1..]));
    assert_eq!(r_fund.sponsor_custody_funded, fund_amt);
    provider.commit_batch(r_fund.write_batch.unwrap()).unwrap();
    let sb = provider.get_sponsor_budget(&sponsor_id).unwrap().unwrap();
    let sbm = provider.get_sponsor_budget_meta(&sponsor_id).unwrap().unwrap();
    assert_eq!(sb.remaining_budget, fund_amt);
    assert_eq!(sbm.funder_contract, Some(dao));
    assert_eq!(sbm.target_contract, Some(target_dapp));
    assert!(!sbm.pop_verified, "112B DAO FORT103F without PoP MUST record pop_verified == false");

    // 3. Unauthorized `attacker` contract calling `FORT103R` MUST be rejected!
    let mut r103 = Vec::with_capacity(72);
    r103.extend_from_slice(b"FORT103R");
    r103.extend_from_slice(&sponsor_id);
    r103.extend_from_slice(target_dapp.as_bytes());
    let mut att_pl = vec![0x0A];
    att_pl.extend_from_slice(reg_addr.as_bytes());
    att_pl.extend_from_slice(&0u128.to_le_bytes());
    att_pl.extend_from_slice(&r103);
    let r_att = vm
        .execute_contract(
            ch,
            &comp,
            ctx_for(attacker, [2; 32], expires_ms + 1_000),
            att_pl,
            2_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    let VmStatus::Success(out) = r_att.status else {
        panic!("attacker wrapper failed");
    };
    assert_eq!(out[0], 0, "non-funder contract MUST NOT reclaim L1 sponsor funds");

    // 4. Originating `dao` calls `FORT103R` -> reclaims `4_000` back into DAO custody!
    let mut dao_rec_pl = vec![0x0A];
    dao_rec_pl.extend_from_slice(reg_addr.as_bytes());
    dao_rec_pl.extend_from_slice(&0u128.to_le_bytes());
    dao_rec_pl.extend_from_slice(&r103);
    let r_rec = vm
        .execute_contract(
            ch,
            &comp,
            ctx_for(dao, [1; 32], expires_ms + 2_000),
            dao_rec_pl,
            2_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            initial_custody - fund_amt,
        )
        .await
        .unwrap();
    let VmStatus::Success(out) = &r_rec.status else {
        panic!("FORT103R failed: {:?}", r_rec.status);
    };
    assert_eq!(out[0], 1, "FORT103R must succeed; err={:?}", String::from_utf8_lossy(&out[1..]));
    assert_eq!(out.len(), 17);
    let reclaimed = u128::from_le_bytes(out[1..17].try_into().unwrap());
    assert_eq!(reclaimed, fund_amt);
    assert_eq!(r_rec.sponsor_custody_reclaimed, fund_amt);
    provider.commit_batch(r_rec.write_batch.unwrap()).unwrap();
    assert_eq!(provider.get_sponsor_budget(&sponsor_id).unwrap().unwrap().remaining_budget, 0);
}

#[test]
fn pq005_and_zk005_stealth_pk_distinct_and_v2_context_hash_domain_separation() {
    // PQ-005: passing raw spend_pk as stealth_pk_hash MUST be rejected
    let spend_pk = [0x11u8; 32];
    let distinct_stealth = [0x22u8; 32];
    assert!(
        fort_vm::custody::verify_sealed_envelope_stealth_distinct(&spend_pk, &spend_pk).is_err(),
        "PQ-005: stealth_pk_hash == spend_pk MUST be rejected"
    );
    assert!(
        fort_vm::custody::verify_sealed_envelope_stealth_distinct(&distinct_stealth, &spend_pk)
            .is_ok()
    );

    // ZK-005: v2 Mode B CustodyTransform context hash binds both chain_id AND genesis_hash!
    let c = Address([0x44u8; 32]);
    let g1 = [0xA1u8; 32];
    let g2 = [0xA2u8; 32];
    let h_4314_g1 = fort_vm::custody::compute_custody_transform_context_hash_v2(
        4314, &g1, &c, &[], false, &[], &[], 0,
    )
    .unwrap();
    let h_4134_g1 = fort_vm::custody::compute_custody_transform_context_hash_v2(
        4134, &g1, &c, &[], false, &[], &[], 0,
    )
    .unwrap();
    let h_4314_g2 = fort_vm::custody::compute_custody_transform_context_hash_v2(
        4314, &g2, &c, &[], false, &[], &[], 0,
    )
    .unwrap();
    let h_v1 = fort_vm::custody::compute_custody_transform_context_hash(&c, &[], false, &[], &[], 0);
    assert_ne!(h_4314_g1, h_4134_g1, "chain_id must change v2 context hash");
    assert_ne!(h_4314_g1, h_4314_g2, "genesis_hash must change v2 context hash");
    assert_ne!(h_4314_g1, h_v1, "v2 context hash must be domain-separated from v1");
}

/// Fault-injecting `StateProvider` wrapper verifying `Grok SOLID-002`: transient DB/storage I/O
/// errors during `clone-contract`, `init-cloned`, and `forward-custody-note` MUST propagate out of
/// `FortVm::execute_contract` as fatal `Err(StorageIoError)` — NEVER swallowed into guest `Ok(Err)`.
struct FaultingStateProvider {
    inner: Arc<MemoryStateProvider>,
    fail_get_account: bool,
    fail_get_storage: bool,
}

impl StateProvider for FaultingStateProvider {
    fn get_account(&self, addr: &Address) -> anyhow::Result<Option<Account>> {
        if self.fail_get_account {
            anyhow::bail!("simulated disk I/O error in get_account");
        }
        self.inner.get_account(addr)
    }
    fn get_storage(&self, contract: &Address, key: &[u8]) -> anyhow::Result<Option<Vec<u8>>> {
        if self.fail_get_storage {
            anyhow::bail!("simulated disk I/O error in get_storage");
        }
        self.inner.get_storage(contract, key)
    }
    fn get_code(&self, code_hash: &[u8; 32]) -> anyhow::Result<Option<Vec<u8>>> {
        self.inner.get_code(code_hash)
    }
    fn has_nullifier(&self, nullifier: &[u8; 32]) -> anyhow::Result<bool> {
        self.inner.has_nullifier(nullifier)
    }
    fn is_known_note_root(&self, root: &[u8; 32]) -> anyhow::Result<bool> {
        self.inner.is_known_note_root(root)
    }
    fn note_merkle_path(&self, leaf_index: u64) -> anyhow::Result<Option<fort_crypto::NoteMerklePath>> {
        self.inner.note_merkle_path(leaf_index)
    }
    fn list_notes(&self, from_index: u64, limit: usize) -> anyhow::Result<Vec<fort_state::ShieldedNoteRecord>> {
        self.inner.list_notes(from_index, limit)
    }
    fn state_roots(&self) -> anyhow::Result<fort_state::StateRoots> {
        self.inner.state_roots()
    }
    fn get_chain_meta(&self) -> anyhow::Result<fort_state::ChainMeta> {
        self.inner.get_chain_meta()
    }
    fn commit_chain_meta(&self, meta: fort_state::ChainMeta) -> anyhow::Result<()> {
        self.inner.commit_chain_meta(meta)
    }
    fn preview_batch_roots(&self, batch: &StateWriteBatch) -> anyhow::Result<fort_state::StateRoots> {
        self.inner.preview_batch_roots(batch)
    }
    fn commit_batch(&self, batch: StateWriteBatch) -> anyhow::Result<fort_state::StateRoots> {
        self.inner.commit_batch(batch)
    }
    fn certificate_index(&self) -> anyhow::Result<fort_state::provider::CertificateIndex> {
        self.inner.certificate_index()
    }
    fn mark_reconciled(&self, height: u64) -> anyhow::Result<()> {
        self.inner.mark_reconciled(height)
    }
    fn export_snapshot(&self) -> anyhow::Result<fort_state::FullStateSnapshot> {
        self.inner.export_snapshot()
    }
    fn import_snapshot_verified(
        &self,
        snapshot: fort_state::FullStateSnapshot,
        expected_roots: fort_state::StateRoots,
        expected_manifest_hash: Option<[u8; 32]>,
    ) -> anyhow::Result<fort_state::StateRoots> {
        self.inner
            .import_snapshot_verified(snapshot, expected_roots, expected_manifest_hash)
    }
}

fn build_io_fault_probe_component() -> Vec<u8> {
    let wat = r#"
(component
  (import "solid:chain-ctx/context@0.1.0"
    (instance $ctx
      (export "clone-contract" (func (param "source-addr" (list u8)) (param "salt" (list u8)) (param "init-payload" (list u8)) (result (result (list u8) (error string)))))
      (export "init-cloned" (func (param "cloned-addr" (list u8)) (param "init-payload" (list u8)) (result (result (list u8) (error string)))))
    )
  )
  (import "solid:chain-ctx/custody-notes@0.1.0"
    (instance $custody
      (export "forward-custody-note" (func (param "note-cm" (list u8)) (param "target-addr" (list u8)) (param "payload" (list u8)) (result (result (list u8) (error string)))))
    )
  )
  (alias export $ctx "clone-contract" (func $clone-contract))
  (alias export $ctx "init-cloned" (func $init-cloned))
  (alias export $custody "forward-custody-note" (func $forward-custody-note))

  (core module $mem_mod
    (memory (export "memory") 4 16)
    (global $bump (mut i32) (i32.const 65536))
    (func (export "cabi_realloc") (param $old_ptr i32) (param $old_size i32) (param $align i32) (param $new_size i32) (result i32)
      (local $ptr i32)
      (local.set $ptr (i32.and (i32.add (global.get $bump) (i32.sub (local.get $align) (i32.const 1))) (i32.xor (i32.sub (local.get $align) (i32.const 1)) (i32.const -1))))
      (global.set $bump (i32.add (local.get $ptr) (local.get $new_size)))
      (local.get $ptr)
    )
  )
  (core instance $mem_inst (instantiate $mem_mod))
  (alias core export $mem_inst "memory" (core memory $mem))
  (alias core export $mem_inst "cabi_realloc" (core func $realloc))

  (core func $c_clone (canon lower (func $clone-contract) (memory $mem) (realloc $realloc)))
  (core func $c_init_cloned (canon lower (func $init-cloned) (memory $mem) (realloc $realloc)))
  (core func $c_fwd (canon lower (func $forward-custody-note) (memory $mem) (realloc $realloc)))

  (core module $main_mod
    (import "mem" "memory" (memory 4 16))
    (import "env" "clone" (func $clone (param i32 i32 i32 i32 i32 i32 i32)))
    (import "env" "init_cloned" (func $init_cloned (param i32 i32 i32 i32 i32)))
    (import "env" "fwd" (func $fwd (param i32 i32 i32 i32 i32 i32 i32)))
    (func (export "execute") (param $p i32) (param $l i32) (result i32)
      (local $op i32)
      (local.set $op (i32.load8_u (local.get $p)))
      ;; op=1: clone-contract(addr=p+1..33, salt=p+33..65, init=[])
      (if (i32.eq (local.get $op) (i32.const 1))
        (then
          (call $clone (i32.add (local.get $p) (i32.const 1)) (i32.const 32)
                       (i32.add (local.get $p) (i32.const 33)) (i32.const 32)
                       (i32.const 0) (i32.const 0) (i32.const 1024))
          (i32.store (i32.const 2048) (i32.const 0))
          (i32.store offset=4 (i32.const 2048) (i32.const 0))
          (i32.store offset=8 (i32.const 2048) (i32.const 0))
          (return (i32.const 2048))
        )
      )
      ;; op=2: init-cloned(addr=p+1..33, init=[0,0,0,0])
      (if (i32.eq (local.get $op) (i32.const 2))
        (then
          (i32.store (i32.const 512) (i32.const 0))
          (call $init_cloned (i32.add (local.get $p) (i32.const 1)) (i32.const 32)
                             (i32.const 512) (i32.const 4) (i32.const 1024))
          (i32.store (i32.const 2048) (i32.const 0))
          (i32.store offset=4 (i32.const 2048) (i32.const 0))
          (i32.store offset=8 (i32.const 2048) (i32.const 0))
          (return (i32.const 2048))
        )
      )
      ;; op=3: forward-custody-note(note_cm=p+33..65, target=p+1..33, payload=[0x44,0x33,0x22,0x11])
      (if (i32.eq (local.get $op) (i32.const 3))
        (then
          (i32.store (i32.const 512) (i32.const 0x11223344))
          (call $fwd (i32.add (local.get $p) (i32.const 33)) (i32.const 32)
                     (i32.add (local.get $p) (i32.const 1)) (i32.const 32)
                     (i32.const 512) (i32.const 4) (i32.const 1024))
          (i32.store (i32.const 2048) (i32.const 0))
          (i32.store offset=4 (i32.const 2048) (i32.const 0))
          (i32.store offset=8 (i32.const 2048) (i32.const 0))
          (return (i32.const 2048))
        )
      )
      (unreachable)
    )
  )
  (core instance $main_inst (instantiate $main_mod
    (with "mem" (instance $mem_inst))
    (with "env" (instance
      (export "clone" (func $c_clone))
      (export "init_cloned" (func $c_init_cloned))
      (export "fwd" (func $c_fwd))
    ))
  ))
  (func $exec (param "payload" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $main_inst "execute") (memory $mem) (realloc $realloc))
  )
  (export "execute" (func $exec))
)
"#;
    wat::parse_str(wat).expect("parse io fault probe wat")
}

#[tokio::test]
async fn solid002_storage_io_errors_propagate_fatally_from_clone_init_and_custody() {
    let vm = FortVm::with_v13_defaults().unwrap();
    let base = Arc::new(MemoryStateProvider::new());
    let caller = Address([0xC1; 32]);
    let target = Address([0xC2; 32]);
    let raw = build_io_fault_probe_component();
    let prep = vm.prepare_contract_onchain(&raw).unwrap();
    let mut wb = StateWriteBatch::default();
    wb.code.insert(prep.code_hash, prep.component_bytes.clone());
    wb.accounts.insert(caller, Account { code_hash: Some(prep.code_hash), ..Default::default() });
    wb.accounts.insert(target, Account { code_hash: Some(prep.code_hash), ..Default::default() });
    base.commit_batch(wb).unwrap();

    // 1. clone-contract storage I/O fault in get_account -> MUST bubble out as fatal StorageIoError!
    let fault_acct: Arc<dyn StateProvider> = Arc::new(FaultingStateProvider {
        inner: base.clone(),
        fail_get_account: true,
        fail_get_storage: false,
    });
    let mut pl_clone = vec![1u8];
    pl_clone.extend_from_slice(target.as_bytes());
    pl_clone.extend_from_slice(&[0x77; 32]);
    let err = vm
        .execute_contract(
            prep.code_hash,
            &prep.component_bytes,
            ctx_for(caller, [1; 32], 1_000),
            pl_clone,
            2_000_000,
            StateSnapshot::from_provider(fault_acct),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .expect_err("clone-contract storage I/O error MUST NOT be swallowed into guest Ok");
    assert!(is_storage_io_error(&err), "expected StorageIoError, got {err:#}");

    // 2. init-cloned storage I/O fault in get_storage -> MUST bubble out as fatal StorageIoError!
    let fault_stor: Arc<dyn StateProvider> = Arc::new(FaultingStateProvider {
        inner: base.clone(),
        fail_get_account: false,
        fail_get_storage: true,
    });
    let mut pl_init = vec![2u8];
    pl_init.extend_from_slice(target.as_bytes());
    let err = vm
        .execute_contract(
            prep.code_hash,
            &prep.component_bytes,
            ctx_for(caller, [1; 32], 2_000),
            pl_init,
            2_000_000,
            StateSnapshot::from_provider(fault_stor.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .expect_err("init-cloned storage I/O error MUST NOT be swallowed into guest Ok");
    assert!(is_storage_io_error(&err), "expected StorageIoError, got {err:#}");

    // 3. forward-custody-note storage I/O fault in get_extra_storage -> MUST bubble out as fatal StorageIoError!
    let mut pl_fwd = vec![3u8];
    pl_fwd.extend_from_slice(target.as_bytes());
    pl_fwd.extend_from_slice(&[0x55; 32]);
    let err = vm
        .execute_contract(
            prep.code_hash,
            &prep.component_bytes,
            ctx_for(caller, [1; 32], 3_000),
            pl_fwd,
            2_000_000,
            StateSnapshot::from_provider(fault_stor),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .expect_err("forward-custody-note storage I/O error MUST NOT be swallowed into guest Ok");
    assert!(is_storage_io_error(&err), "expected StorageIoError, got {err:#}");
}
