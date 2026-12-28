//! Protocol V13 (`v0.8.0`) `FIP-114` Level 3 Cross-Contract Calls (`call-contract` / `static-call`)
//! Integration & Adversarial Test Suite.

use fort_crypto::Address;
use fort_state::{
    AccessScope, Account, ContractCustodyState, MemoryStateProvider, StateProvider, StateSnapshot,
    StateWriteBatch,
};
use fort_vm::{ChainCallContext, FortVm, VmStatus, MAX_DELEGATE_DEPTH};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// Builds a WebAssembly Component implementing `fort:contract@0.1.0` with `kv`, `context`,
/// and `custody` host imports.
///
/// Command byte `payload[0]`:
/// - `0x01`: Write `kv["k"] = payload[1..]` and return `Ok(caller_tag(32) || self_addr(32))`
/// - `0x02`: Read `kv["k"]` and return `Ok(val)` (empty if unset)
/// - `0x03`: Write `kv["k"] = payload[1..]` then revert with `Err("child-revert")`
/// - `0x04`: Write `kv["k"] = payload[1..]` then `unreachable` trap
/// - `0x05`: Call `accept-custody()`, write `kv["accepted"] = amt_le(16)`, return `Ok(amt_le)`
/// - `0x06`: Do NOT call `accept-custody()`, return `Ok(b"ignored")` (tests unaccepted forwarded value rejection)
/// - `0x10`: Write `kv["k"] = b"parent"`, then `call-contract(payload[1..33], payload[49..], payload[33..49])`
///           and return `Ok(tag_byte(1=ok,0=err) || child_bytes)`
/// - `0x11`: Write `kv["k"] = b"parent"`, then `static-call(payload[1..33], payload[33..])`
///           and return `Ok(tag_byte(1=ok,0=err) || child_bytes)`
/// - `0x12`: Reentrant counter: read `kv["cnt"]` (default 0u8), write `cnt+1`;
///           if `payload[1] > 0`, call `call-contract(payload[2..34], [0x12, payload[1]-1, next_target...], 0)`
///           and return child result; else return `Ok([cnt+1])`.
/// - `0x13`: Pure infinite-depth recursion probe: `call-contract(self, [0x13], 0)` and return
///           `Ok(tag_byte || bytes)`.
fn build_l3_test_component() -> Vec<u8> {
    let wat = r#"
(component
  ;; Import solid:chain-state/kv@0.1.0
  (import "solid:chain-state/kv@0.1.0"
    (instance $kv
      (export "get" (func (param "key" (list u8)) (result (option (list u8)))))
      (export "set" (func (param "key" (list u8)) (param "value" (list u8))))
    )
  )
  ;; Import solid:chain-ctx/context@0.1.0
  (import "solid:chain-ctx/context@0.1.0"
    (instance $ctx
      (export "caller-tag" (func (result (list u8))))
      (export "contract-address" (func (result (list u8))))
      (export "call-contract" (func (param "target-addr" (list u8)) (param "payload" (list u8)) (param "value-le" (list u8)) (result (result (list u8) (error string)))))
      (export "static-call" (func (param "target-addr" (list u8)) (param "payload" (list u8)) (result (result (list u8) (error string)))))
    )
  )
  ;; Import solid:chain-ctx/custody@0.1.0
  (import "solid:chain-ctx/custody@0.1.0"
    (instance $custody
      (export "accept-custody" (func (result (result (list u8) (error string)))))
    )
  )

  (alias export $kv "get" (func $kv-get))
  (alias export $kv "set" (func $kv-set))
  (alias export $ctx "caller-tag" (func $caller-tag))
  (alias export $ctx "contract-address" (func $contract-address))
  (alias export $ctx "call-contract" (func $call-contract))
  (alias export $ctx "static-call" (func $static-call))
  (alias export $custody "accept-custody" (func $accept-custody))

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

  (core func $c_kv_get (canon lower (func $kv-get) (memory $mem) (realloc $realloc)))
  (core func $c_kv_set (canon lower (func $kv-set) (memory $mem)))
  (core func $c_caller_tag (canon lower (func $caller-tag) (memory $mem) (realloc $realloc)))
  (core func $c_contract_addr (canon lower (func $contract-address) (memory $mem) (realloc $realloc)))
  (core func $c_call_contract (canon lower (func $call-contract) (memory $mem) (realloc $realloc)))
  (core func $c_static_call (canon lower (func $static-call) (memory $mem) (realloc $realloc)))
  (core func $c_accept_custody (canon lower (func $accept-custody) (memory $mem) (realloc $realloc)))

  (core module $logic
    (import "env" "memory" (memory 4 16))
    (import "env" "cabi_realloc" (func $realloc (param i32 i32 i32 i32) (result i32)))
    (import "host" "kv-get" (func $kv_get (param i32 i32 i32)))
    (import "host" "kv-set" (func $kv_set (param i32 i32 i32 i32)))
    (import "host" "caller-tag" (func $caller_tag (param i32)))
    (import "host" "contract-address" (func $contract_addr (param i32)))
    (import "host" "call-contract" (func $call_contract (param i32 i32 i32 i32 i32 i32 i32)))
    (import "host" "static-call" (func $static_call (param i32 i32 i32 i32 i32)))
    (import "host" "accept-custody" (func $accept_custody (param i32)))

    ;; Static constants in memory [0..4096]
    (data (i32.const 1024) "k")
    (data (i32.const 1032) "parent")
    (data (i32.const 1048) "child-revert")
    (data (i32.const 1072) "accepted")
    (data (i32.const 1088) "ignored")
    (data (i32.const 1104) "cnt")
    (data (i32.const 1120) "bad-cmd")

    ;; Return area at 2048: [0]=discrim (0=Ok, 1=Err), [4]=ptr, [8]=len
    (func $ret_ok (param $ptr i32) (param $len i32) (result i32)
      (i32.store (i32.const 2048) (i32.const 0))
      (i32.store (i32.const 2052) (local.get $ptr))
      (i32.store (i32.const 2056) (local.get $len))
      (i32.const 2048)
    )
    (func $ret_err (param $ptr i32) (param $len i32) (result i32)
      (i32.store (i32.const 2048) (i32.const 1))
      (i32.store (i32.const 2052) (local.get $ptr))
      (i32.store (i32.const 2056) (local.get $len))
      (i32.const 2048)
    )

    (func $memcpy (param $dst i32) (param $src i32) (param $len i32)
      (local $i i32)
      (block $done
        (loop $lp
          (br_if $done (i32.ge_u (local.get $i) (local.get $len)))
          (i32.store8 (i32.add (local.get $dst) (local.get $i)) (i32.load8_u (i32.add (local.get $src) (local.get $i))))
          (local.set $i (i32.add (local.get $i) (i32.const 1)))
          (br $lp)
        )
      )
    )

    (func (export "execute") (param $ptr i32) (param $len i32) (result i32)
      (local $cmd i32)
      (local $out i32)
      (local $c_disc i32)
      (local $c_ptr i32)
      (local $c_len i32)
      (local $cnt i32)
      (local $sub_len i32)
      (local $sub_buf i32)

      (if (i32.eq (local.get $len) (i32.const 0))
        (then (return (call $ret_err (i32.const 1120) (i32.const 7))))
      )
      (local.set $cmd (i32.load8_u (local.get $ptr)))

      ;; 0x01: kv["k"] = payload[1..]; return caller_tag(32) || self_addr(32)
      (if (i32.eq (local.get $cmd) (i32.const 1))
        (then
          (call $kv_set (i32.const 1024) (i32.const 1) (i32.add (local.get $ptr) (i32.const 1)) (i32.sub (local.get $len) (i32.const 1)))
          (call $caller_tag (i32.const 2100))
          (call $contract_addr (i32.const 2116))
          (local.set $out (call $realloc (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 64)))
          (call $memcpy (local.get $out) (i32.load (i32.const 2100)) (i32.const 32))
          (call $memcpy (i32.add (local.get $out) (i32.const 32)) (i32.load (i32.const 2116)) (i32.const 32))
          (return (call $ret_ok (local.get $out) (i32.const 64)))
        )
      )

      ;; 0x02: read kv["k"] and return bytes
      (if (i32.eq (local.get $cmd) (i32.const 2))
        (then
          (call $kv_get (i32.const 1024) (i32.const 1) (i32.const 2100))
          (if (i32.eq (i32.load8_u (i32.const 2100)) (i32.const 1))
            (then
              (return (call $ret_ok (i32.load (i32.const 2104)) (i32.load (i32.const 2108))))
            )
          )
          (return (call $ret_ok (i32.const 0) (i32.const 0)))
        )
      )

      ;; 0x03: write kv["k"] = payload[1..] then revert
      (if (i32.eq (local.get $cmd) (i32.const 3))
        (then
          (call $kv_set (i32.const 1024) (i32.const 1) (i32.add (local.get $ptr) (i32.const 1)) (i32.sub (local.get $len) (i32.const 1)))
          (return (call $ret_err (i32.const 1048) (i32.const 12)))
        )
      )

      ;; 0x04: write kv["k"] = payload[1..] then unreachable trap
      (if (i32.eq (local.get $cmd) (i32.const 4))
        (then
          (call $kv_set (i32.const 1024) (i32.const 1) (i32.add (local.get $ptr) (i32.const 1)) (i32.sub (local.get $len) (i32.const 1)))
          (unreachable)
        )
      )

      ;; 0x05: accept-custody(), write kv["accepted"] = amt_le, return Ok(amt_le)
      (if (i32.eq (local.get $cmd) (i32.const 5))
        (then
          (call $accept_custody (i32.const 2100))
          (if (i32.ne (i32.load8_u (i32.const 2100)) (i32.const 0))
            (then (return (call $ret_err (i32.load (i32.const 2104)) (i32.load (i32.const 2108)))))
          )
          (local.set $c_ptr (i32.load (i32.const 2104)))
          (local.set $c_len (i32.load (i32.const 2108)))
          (call $kv_set (i32.const 1072) (i32.const 8) (local.get $c_ptr) (local.get $c_len))
          (return (call $ret_ok (local.get $c_ptr) (local.get $c_len)))
        )
      )

      ;; 0x06: ignore forwarded value, return Ok("ignored")
      (if (i32.eq (local.get $cmd) (i32.const 6))
        (then
          (return (call $ret_ok (i32.const 1088) (i32.const 7)))
        )
      )

      ;; 0x10: kv["k"]="parent", call-contract(payload[1..33], payload[49..], payload[33..49])
      (if (i32.eq (local.get $cmd) (i32.const 16))
        (then
          (call $kv_set (i32.const 1024) (i32.const 1) (i32.const 1032) (i32.const 6))
          (call $call_contract
            (i32.add (local.get $ptr) (i32.const 1)) (i32.const 32)
            (i32.add (local.get $ptr) (i32.const 49)) (i32.sub (local.get $len) (i32.const 49))
            (i32.add (local.get $ptr) (i32.const 33)) (i32.const 16)
            (i32.const 2200)
          )
          (local.set $c_disc (i32.load8_u (i32.const 2200)))
          (local.set $c_ptr (i32.load (i32.const 2204)))
          (local.set $c_len (i32.load (i32.const 2208)))
          (local.set $out (call $realloc (i32.const 0) (i32.const 0) (i32.const 1) (i32.add (local.get $c_len) (i32.const 1))))
          (i32.store8 (local.get $out) (i32.eqz (local.get $c_disc)))
          (call $memcpy (i32.add (local.get $out) (i32.const 1)) (local.get $c_ptr) (local.get $c_len))
          (return (call $ret_ok (local.get $out) (i32.add (local.get $c_len) (i32.const 1))))
        )
      )

      ;; 0x11: kv["k"]="parent", static-call(payload[1..33], payload[33..])
      (if (i32.eq (local.get $cmd) (i32.const 17))
        (then
          (call $kv_set (i32.const 1024) (i32.const 1) (i32.const 1032) (i32.const 6))
          (call $static_call
            (i32.add (local.get $ptr) (i32.const 1)) (i32.const 32)
            (i32.add (local.get $ptr) (i32.const 33)) (i32.sub (local.get $len) (i32.const 33))
            (i32.const 2200)
          )
          (local.set $c_disc (i32.load8_u (i32.const 2200)))
          (local.set $c_ptr (i32.load (i32.const 2204)))
          (local.set $c_len (i32.load (i32.const 2208)))
          (local.set $out (call $realloc (i32.const 0) (i32.const 0) (i32.const 1) (i32.add (local.get $c_len) (i32.const 1))))
          (i32.store8 (local.get $out) (i32.eqz (local.get $c_disc)))
          (call $memcpy (i32.add (local.get $out) (i32.const 1)) (local.get $c_ptr) (local.get $c_len))
          (return (call $ret_ok (local.get $out) (i32.add (local.get $c_len) (i32.const 1))))
        )
      )

      ;; 0x12: reentrant hop: payload = [0x12, hops_left, next_addr(32), tail...]
      (if (i32.eq (local.get $cmd) (i32.const 18))
        (then
          (call $kv_get (i32.const 1104) (i32.const 3) (i32.const 2100))
          (if (i32.eq (i32.load8_u (i32.const 2100)) (i32.const 1))
            (then (local.set $cnt (i32.load8_u (i32.load (i32.const 2104)))))
            (else (local.set $cnt (i32.const 0)))
          )
          (local.set $cnt (i32.add (local.get $cnt) (i32.const 1)))
          (i32.store8 (i32.const 2150) (local.get $cnt))
          (call $kv_set (i32.const 1104) (i32.const 3) (i32.const 2150) (i32.const 1))
          (if (i32.eq (i32.load8_u (i32.add (local.get $ptr) (i32.const 1))) (i32.const 0))
            (then
              (local.set $out (call $realloc (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 1)))
              (i32.store8 (local.get $out) (local.get $cnt))
              (return (call $ret_ok (local.get $out) (i32.const 1)))
            )
          )
          ;; Build child payload: [0x12, hops_left-1, payload[34..]]
          (local.set $sub_len (i32.sub (local.get $len) (i32.const 32)))
          (local.set $sub_buf (call $realloc (i32.const 0) (i32.const 0) (i32.const 1) (local.get $sub_len)))
          (i32.store8 (local.get $sub_buf) (i32.const 18))
          (i32.store8 (i32.add (local.get $sub_buf) (i32.const 1)) (i32.sub (i32.load8_u (i32.add (local.get $ptr) (i32.const 1))) (i32.const 1)))
          (if (i32.gt_u (local.get $sub_len) (i32.const 2))
            (then
              (call $memcpy (i32.add (local.get $sub_buf) (i32.const 2)) (i32.add (local.get $ptr) (i32.const 34)) (i32.sub (local.get $sub_len) (i32.const 2)))
            )
          )
          (call $call_contract
            (i32.add (local.get $ptr) (i32.const 2)) (i32.const 32)
            (local.get $sub_buf) (local.get $sub_len)
            (i32.const 0) (i32.const 0)
            (i32.const 2200)
          )
          (if (i32.ne (i32.load8_u (i32.const 2200)) (i32.const 0))
            (then (return (call $ret_err (i32.load (i32.const 2204)) (i32.load (i32.const 2208)))))
          )
          (return (call $ret_ok (i32.load (i32.const 2204)) (i32.load (i32.const 2208))))
        )
      )

      ;; 0x13: infinite self-recursion probe
      (if (i32.eq (local.get $cmd) (i32.const 19))
        (then
          (call $contract_addr (i32.const 2116))
          (i32.store8 (i32.const 2150) (i32.const 19))
          (call $call_contract
            (i32.load (i32.const 2116)) (i32.const 32)
            (i32.const 2150) (i32.const 1)
            (i32.const 0) (i32.const 0)
            (i32.const 2200)
          )
          (local.set $c_disc (i32.load8_u (i32.const 2200)))
          (local.set $c_ptr (i32.load (i32.const 2204)))
          (local.set $c_len (i32.load (i32.const 2208)))
          (local.set $out (call $realloc (i32.const 0) (i32.const 0) (i32.const 1) (i32.add (local.get $c_len) (i32.const 1))))
          (i32.store8 (local.get $out) (i32.eqz (local.get $c_disc)))
          (call $memcpy (i32.add (local.get $out) (i32.const 1)) (local.get $c_ptr) (local.get $c_len))
          (return (call $ret_ok (local.get $out) (i32.add (local.get $c_len) (i32.const 1))))
        )
      )

      (call $ret_err (i32.const 1120) (i32.const 7))
    )
  )

  (core instance $logic_inst (instantiate $logic
    (with "env" (instance (export "memory" (memory $mem)) (export "cabi_realloc" (func $realloc))))
    (with "host" (instance
      (export "kv-get" (func $c_kv_get))
      (export "kv-set" (func $c_kv_set))
      (export "caller-tag" (func $c_caller_tag))
      (export "contract-address" (func $c_contract_addr))
      (export "call-contract" (func $c_call_contract))
      (export "static-call" (func $c_static_call))
      (export "accept-custody" (func $c_accept_custody))
    ))
  ))

  (func $exec (param "payload" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $logic_inst "execute") (memory $mem) (realloc $realloc))
  )
  (export "execute" (func $exec))
)
"#;
    wat::parse_str(wat).expect("valid L3 test component WAT")
}

fn setup_two_contracts(
    vm: &FortVm,
    a_balance: u128,
) -> (
    Arc<MemoryStateProvider>,
    Address,
    Address,
    [u8; 32],
    Vec<u8>,
) {
    let wasm = build_l3_test_component();
    let prep = vm.prepare_contract_onchain(&wasm).expect("compile L3 wasm");
    let provider = Arc::new(MemoryStateProvider::new());
    let addr_a = Address([0xAAu8; 32]);
    let addr_b = Address([0xBBu8; 32]);
    let mut batch = StateWriteBatch::default();
    batch
        .code
        .insert(prep.code_hash, prep.component_bytes.clone());
    batch.accounts.insert(
        addr_a,
        Account {
            balance: a_balance,
            code_hash: Some(prep.code_hash),
            ..Default::default()
        },
    );
    batch.accounts.insert(
        addr_b,
        Account {
            balance: 0,
            code_hash: Some(prep.code_hash),
            ..Default::default()
        },
    );
    if a_balance > 0 {
        let cs = ContractCustodyState {
            custody_balance: a_balance,
            reserved_total: 0,
            active_bucket_count: 0,
        };
        batch.custody_updates.insert(addr_a, cs);
    }
    provider.commit_batch(batch).unwrap();
    (provider, addr_a, addr_b, prep.code_hash, prep.component_bytes)
}

fn make_ctx(contract: Address) -> ChainCallContext {
    ChainCallContext {
        block_height: 100,
        block_timestamp: 1_800_000_000_000,
        tx_hash: [0x55u8; 32],
        caller_tag: [0x11u8; 32],
        contract_address: contract,
        attached_value_commitment: [0u8; 32],
        disclosed_value: None,
        has_mode_b_deposit: false,
    }
}

#[tokio::test]
async fn v13_call_contract_isolates_storage_and_sets_caller_tag() {
    let vm = FortVm::with_v13_defaults().unwrap();
    let (provider, addr_a, addr_b, code_hash, comp) = setup_two_contracts(&vm, 0);

    // A executes cmd 0x10 -> writes A["k"]="parent", calls B with cmd 0x01 ("child-val")
    let mut payload = vec![0x10];
    payload.extend_from_slice(addr_b.as_bytes());
    payload.extend_from_slice(&0u128.to_le_bytes());
    payload.push(0x01);
    payload.extend_from_slice(b"child-val");

    let res = vm
        .execute_contract(
            code_hash,
            &comp,
            make_ctx(addr_a),
            payload,
            5_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();

    let out = match res.status {
        VmStatus::Success(b) => b,
        other => panic!("expected Success, got {other:?}"),
    };
    assert_eq!(out[0], 1, "child call-contract must return Ok");
    assert_eq!(&out[1..33], addr_a.as_bytes(), "inside B, caller_tag == A");
    assert_eq!(&out[33..65], addr_b.as_bytes(), "inside B, self == B");

    provider.commit_batch(res.write_batch.unwrap()).unwrap();
    assert_eq!(
        provider.get_storage(&addr_a, b"k").unwrap(),
        Some(b"parent".to_vec()),
        "A storage isolated from B"
    );
    assert_eq!(
        provider.get_storage(&addr_b, b"k").unwrap(),
        Some(b"child-val".to_vec()),
        "B storage written under B"
    );
}

#[tokio::test]
async fn v13_static_call_reads_cleanly_and_blocks_all_mutations() {
    let vm = FortVm::with_v13_defaults().unwrap();
    let (provider, addr_a, addr_b, code_hash, comp) = setup_two_contracts(&vm, 0);

    // Seed B["k"] = "readonly-ok"
    let mut seed = StateWriteBatch::default();
    seed.storage
        .insert((addr_b, b"k".to_vec()), Some(b"readonly-ok".to_vec()));
    provider.commit_batch(seed).unwrap();

    // 1. static-call reading B["k"] succeeds
    let mut read_payload = vec![0x11];
    read_payload.extend_from_slice(addr_b.as_bytes());
    read_payload.push(0x02);
    let res = vm
        .execute_contract(
            code_hash,
            &comp,
            make_ctx(addr_a),
            read_payload,
            5_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    let out = match res.status {
        VmStatus::Success(b) => b,
        other => panic!("expected Success, got {other:?}"),
    };
    assert_eq!(out[0], 1, "static-call read should succeed");
    assert_eq!(&out[1..], b"readonly-ok");

    // 2. static-call attempting to write B["k"] MUST fail child frame without aborting A
    let mut write_payload = vec![0x11];
    write_payload.extend_from_slice(addr_b.as_bytes());
    write_payload.push(0x01);
    write_payload.extend_from_slice(b"mutated");
    let res2 = vm
        .execute_contract(
            code_hash,
            &comp,
            make_ctx(addr_a),
            write_payload,
            5_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    let out2 = match res2.status {
        VmStatus::Success(b) => b,
        other => panic!("parent A should survive static-call failure, got {other:?}"),
    };
    assert_eq!(out2[0], 0, "static-call write must fail child frame");
    let err_msg = String::from_utf8_lossy(&out2[1..]);
    assert!(
        err_msg.contains("read-only"),
        "expected read-only error, got: {err_msg}"
    );
    provider.commit_batch(res2.write_batch.unwrap()).unwrap();
    assert_eq!(
        provider.get_storage(&addr_b, b"k").unwrap(),
        Some(b"readonly-ok".to_vec()),
        "B storage untouched after static-call mutation attempt"
    );
    assert_eq!(
        provider.get_storage(&addr_a, b"k").unwrap(),
        Some(b"parent".to_vec()),
        "A's own write committed"
    );
}

#[tokio::test]
async fn v13_child_revert_and_trap_roll_back_only_child_state() {
    let vm = FortVm::with_v13_defaults().unwrap();
    let (provider, addr_a, addr_b, code_hash, comp) = setup_two_contracts(&vm, 0);

    for child_cmd in [0x03u8, 0x04u8] {
        let mut payload = vec![0x10];
        payload.extend_from_slice(addr_b.as_bytes());
        payload.extend_from_slice(&0u128.to_le_bytes());
        payload.push(child_cmd);
        payload.extend_from_slice(b"should-rollback");

        let res = vm
            .execute_contract(
                code_hash,
                &comp,
                make_ctx(addr_a),
                payload,
                5_000_000,
                StateSnapshot::from_provider(provider.clone()),
                AccessScope::Unrestricted,
                0,
            )
            .await
            .unwrap();
        let out = match res.status {
            VmStatus::Success(b) => b,
            other => panic!("parent A must survive child {child_cmd:#x}, got {other:?}"),
        };
        assert_eq!(out[0], 0, "child cmd {child_cmd:#x} must return Err to A");
        provider.commit_batch(res.write_batch.unwrap()).unwrap();
        assert_eq!(
            provider.get_storage(&addr_a, b"k").unwrap(),
            Some(b"parent".to_vec()),
            "A's write preserved"
        );
        assert_eq!(
            provider.get_storage(&addr_b, b"k").unwrap(),
            None,
            "B's write rolled back completely on cmd {child_cmd:#x}"
        );
    }
}

#[tokio::test]
async fn v13_forwarded_mode_a_custody_value_conservation_and_unaccepted_rollback() {
    let vm = FortVm::with_v13_defaults().unwrap();
    let (provider, addr_a, addr_b, code_hash, comp) = setup_two_contracts(&vm, 1_000);

    // Case 1: B ignores forwarded value (cmd 0x06) -> child rejected & A's balance untouched!
    let mut reject_payload = vec![0x10];
    reject_payload.extend_from_slice(addr_b.as_bytes());
    reject_payload.extend_from_slice(&400u128.to_le_bytes());
    reject_payload.push(0x06);

    let res_rej = vm
        .execute_contract(
            code_hash,
            &comp,
            make_ctx(addr_a),
            reject_payload,
            5_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            1_000,
        )
        .await
        .unwrap();
    let out_rej = match res_rej.status {
        VmStatus::Success(b) => b,
        other => panic!("expected Success catching child err, got {other:?}"),
    };
    assert_eq!(out_rej[0], 0, "unaccepted forwarded value MUST reject child");
    assert!(
        String::from_utf8_lossy(&out_rej[1..]).contains("accept-custody"),
        "expected accept-custody error"
    );
    assert!(
        res_rej.custody_final_balances.is_empty()
            || res_rej.custody_final_balances.get(&addr_a) == Some(&1_000),
        "A custody balance must be rolled back to 1000"
    );

    // Case 2: B calls accept-custody() (cmd 0x05) -> A=600, B=400, global sum conserved!
    let mut accept_payload = vec![0x10];
    accept_payload.extend_from_slice(addr_b.as_bytes());
    accept_payload.extend_from_slice(&400u128.to_le_bytes());
    accept_payload.push(0x05);

    let res_ok = vm
        .execute_contract(
            code_hash,
            &comp,
            make_ctx(addr_a),
            accept_payload,
            5_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            1_000,
        )
        .await
        .unwrap();
    let out_ok = match res_ok.status {
        VmStatus::Success(b) => b,
        other => panic!("expected Success, got {other:?}"),
    };
    assert_eq!(out_ok[0], 1, "B accepting forwarded custody must succeed");
    assert_eq!(&out_ok[1..17], &400u128.to_le_bytes());
    assert_eq!(res_ok.custody_final_balances.get(&addr_a), Some(&600));
    assert_eq!(res_ok.custody_final_balances.get(&addr_b), Some(&400));
    assert_eq!(res_ok.emitted_value_total, 0);
    assert_eq!(res_ok.custody_burned, 0);
}

#[tokio::test]
async fn v13_reentrancy_sees_uncommitted_writes_and_respects_max_depth() {
    let vm = FortVm::with_v13_defaults().unwrap();
    let (provider, addr_a, addr_b, code_hash, comp) = setup_two_contracts(&vm, 0);

    // Reentrant A -> B -> A: A increments cnt (0->1), calls B (0->1), B calls A (1->2)
    let mut reenter = vec![0x12, 2];
    reenter.extend_from_slice(addr_b.as_bytes());
    reenter.extend_from_slice(addr_a.as_bytes());

    let res = vm
        .execute_contract(
            code_hash,
            &comp,
            make_ctx(addr_a),
            reenter,
            10_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    let out = match res.status {
        VmStatus::Success(b) => b,
        other => panic!("expected reentrant Success, got {other:?}"),
    };
    assert_eq!(out, vec![2], "A must see its own uncommitted cnt=1 and return 2");
    provider.commit_batch(res.write_batch.unwrap()).unwrap();
    assert_eq!(provider.get_storage(&addr_a, b"cnt").unwrap(), Some(vec![2]));
    assert_eq!(provider.get_storage(&addr_b, b"cnt").unwrap(), Some(vec![1]));

    // Depth limit probe: infinite self-recursion must terminate cleanly at MAX_DELEGATE_DEPTH
    let res_depth = vm
        .execute_contract(
            code_hash,
            &comp,
            make_ctx(addr_a),
            vec![0x13],
            10_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    let out_depth = match res_depth.status {
        VmStatus::Success(b) => b,
        other => panic!("expected graceful depth error caught by parent, got {other:?}"),
    };
    // Outermost call returns [1, 1, ..., 0, "call-contract nesting depth exceeds MAX_DELEGATE_DEPTH (8)"]
    assert!(out_depth.len() > MAX_DELEGATE_DEPTH as usize);
    let tail = String::from_utf8_lossy(&out_depth[(MAX_DELEGATE_DEPTH as usize)..]);
    assert!(
        tail.contains("MAX_DELEGATE_DEPTH"),
        "expected MAX_DELEGATE_DEPTH error, got: {tail}"
    );
}

#[tokio::test]
async fn v13_restricted_multi_scope_and_v12_gating() {
    let vm_v13 = FortVm::with_v13_defaults().unwrap();
    let (provider, addr_a, addr_b, code_hash, comp) = setup_two_contracts(&vm_v13, 0);

    // 1. V12 VM must reject call-contract at runtime!
    let vm_v12 = FortVm::with_v12_defaults().unwrap();
    let mut payload = vec![0x10];
    payload.extend_from_slice(addr_b.as_bytes());
    payload.extend_from_slice(&0u128.to_le_bytes());
    payload.push(0x01);
    payload.extend_from_slice(b"v12");
    // Under Protocol V12, `call-contract` / `static-call` are not registered on the
    // `solid:chain-ctx/context@0.1.0` linker so V13 components fail pre-instantiation identically
    // to `v0.7.6` (preserving byte-for-byte historical Chain 4314 V12 replay compatibility!).
    let err_v12 = vm_v12
        .execute_contract(
            code_hash,
            &comp,
            make_ctx(addr_a),
            payload.clone(),
            5_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .expect_err("V12 linker must reject components importing V13 call-contract/static-call");
    let msg_v12 = err_v12.to_string();
    assert!(
        msg_v12.contains("pre-instantiate") && msg_v12.contains("solid:chain-ctx/context@0.1.0"),
        "expected v0.7.6-parity pre-instantiation error on V12, got {msg_v12}"
    );

    // 2. RestrictedMulti without addr_b in call_targets rejects call-contract!
    let mut reads = BTreeMap::new();
    let mut writes = BTreeMap::new();
    writes.insert(addr_a, BTreeSet::from([b"k".to_vec()]));
    reads.insert(addr_a, BTreeSet::from([b"k".to_vec()]));
    let scope_denied = AccessScope::RestrictedMulti {
        reads_by_contract: reads.clone(),
        writes_by_contract: writes.clone(),
        delegate_targets: BTreeSet::new(),
        call_targets: BTreeSet::new(),
        static_call_targets: BTreeSet::new(),
    };
    let res_denied = vm_v13
        .execute_contract(
            code_hash,
            &comp,
            make_ctx(addr_a),
            payload.clone(),
            5_000_000,
            StateSnapshot::from_provider(provider.clone()),
            scope_denied,
            0,
        )
        .await
        .unwrap();
    let out_denied = match res_denied.status {
        VmStatus::Success(b) => b,
        other => panic!("expected caught AccessScope Err, got {other:?}"),
    };
    assert_eq!(out_denied[0], 0);
    assert!(String::from_utf8_lossy(&out_denied[1..]).contains("AccessScope"));

    // 3. RestrictedMulti WITH addr_b in call_targets + B["k"] in writes succeeds!
    writes.insert(addr_b, BTreeSet::from([b"k".to_vec()]));
    reads.insert(addr_b, BTreeSet::from([b"k".to_vec()]));
    let scope_allowed = AccessScope::RestrictedMulti {
        reads_by_contract: reads,
        writes_by_contract: writes,
        delegate_targets: BTreeSet::new(),
        call_targets: BTreeSet::from([addr_b]),
        static_call_targets: BTreeSet::from([addr_b]),
    };
    let res_ok = vm_v13
        .execute_contract(
            code_hash,
            &comp,
            make_ctx(addr_a),
            payload,
            5_000_000,
            StateSnapshot::from_provider(provider.clone()),
            scope_allowed,
            0,
        )
        .await
        .unwrap();
    let out_ok = match res_ok.status {
        VmStatus::Success(b) => b,
        other => panic!("expected allowed RestrictedMulti Success, got {other:?}"),
    };
    assert_eq!(out_ok[0], 1, "declared RestrictedMulti call-contract must succeed");
}
