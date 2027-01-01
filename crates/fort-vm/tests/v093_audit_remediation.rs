//! `v0.9.3` Audit Remediation Tests for `fort-vm`:
//! - `SOLID-001`: Component-Model aliased nested-list host OOM elimination (`transform-custody-notes`
//!   and `rebalance-buckets-batch`) via lazy `WasmList` + `Store::set_hostcall_fuel`.
//! - `PQ-003`: Protocol-gated KEM enforcement in `solid:chain-ctx/context@0.1.0::emit-shielded-output`
//!   (`ML-KEM-768` on pre-V16 replay vs `ML-KEM-1024` on V16+/V17).

use fort_crypto::{Address, KemAlg, ShieldedWallet};
use fort_state::{AccessScope, Account, MemoryStateProvider, StateProvider, StateSnapshot, StateWriteBatch};
use fort_vm::{ChainCallContext, FortVm, VmStatus};
use std::sync::Arc;
use std::time::Instant;

/// Builds an adversarial Wasm Component that constructs an aliased `list<list<u8>>` expanding
/// logically to `65,536 * 64 KiB = 4 GiB` (from `< 640 KiB` of guest linear memory!) and passes it
/// into `solid:chain-ctx/custody-notes@0.1.0::transform-custody-notes`.
///
/// Payload selector:
/// - `0x01`: 65,536 aliased `in-note-cms` entries × 64 KiB = 4 GiB logical expansion!
/// - `0x02`: 2 `out-user-notes` entries whose 3 fields each alias a 512 KiB slice = 3 MiB > `MAX_HOSTCALL_LIFT_BYTES`!
fn build_aliased_transform_bomb_component() -> Vec<u8> {
    let wat = r#"
(component
  (import "solid:chain-ctx/custody-notes@0.1.0"
    (instance $cn
      (type $sealed-hidden-output' (record
        (field "note-commitment" (list u8))
        (field "kem-ciphertext" (list u8))
        (field "aead-ciphertext" (list u8))
      ))
      (export "sealed-hidden-output" (type $sealed-hidden-output (eq $sealed-hidden-output')))
      (export "transform-custody-notes" (func
        (param "in-note-cms" (list (list u8)))
        (param "consume-attached" bool)
        (param "out-val-cms" (list (list u8)))
        (param "out-user-notes" (list $sealed-hidden-output))
        (param "burn-amount-le" (list u8))
        (param "stark-proof" (list u8))
        (result (result (list (list u8)) (error string)))
      ))
    )
  )

  (alias export $cn "transform-custody-notes" (func $transform-cn))

  (core module $mem_mod
    (memory (export "memory") 16 32)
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

  (core func $c_transform (canon lower (func $transform-cn) (memory $mem) (realloc $realloc)))

  (core module $logic
    (import "env" "memory" (memory 16 32))
    (import "env" "cabi_realloc" (func $realloc (param i32 i32 i32 i32) (result i32)))
    (import "host" "transform" (func $transform (param i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32)))

    (func (export "execute") (param $p_ptr i32) (param $p_len i32) (result i32)
      (local $cmd i32)
      (local $i i32)
      (local $table_ptr i32)
      (local $off i32)
      (local.set $cmd (i32.load8_u (local.get $p_ptr)))

      (if (i32.eq (local.get $cmd) (i32.const 1))
        (then
          ;; Place 65,536 (ptr, len) descriptors at 131072 (524 KiB table), each aliasing
          ;; the SAME 64 KiB slice [65536..131072) -> 4 GiB logical expansion!
          (local.set $table_ptr (i32.const 131072))
          (local.set $i (i32.const 0))
          (loop $fill
            (local.set $off (i32.add (local.get $table_ptr) (i32.mul (local.get $i) (i32.const 8))))
            (i32.store (local.get $off) (i32.const 65536))
            (i32.store (i32.add (local.get $off) (i32.const 4)) (i32.const 65536))
            (local.set $i (i32.add (local.get $i) (i32.const 1)))
            (br_if $fill (i32.lt_u (local.get $i) (i32.const 65536)))
          )
          ;; Call transform-custody-notes(in_note_cms=(131072, 65536), false, [], [], [0;16], [])
          (call $transform
            (i32.const 131072) (i32.const 65536)
            (i32.const 0)
            (i32.const 0) (i32.const 0)
            (i32.const 0) (i32.const 0)
            (i32.const 1024) (i32.const 16)
            (i32.const 1024) (i32.const 0)
            (i32.const 2048)
          )
        )
      )

      (if (i32.eq (local.get $cmd) (i32.const 2))
        (then
          ;; Construct 2 sealed-hidden-output records (24 bytes each = 3 × (ptr, len)) at 131072,
          ;; each field aliasing a 524,288-byte slice at 131072 -> 2 × 3 × 512 KiB = 3 MiB > 2 MiB hostcall cap!
          (local.set $table_ptr (i32.const 131072))
          (local.set $i (i32.const 0))
          (loop $fill2
            (local.set $off (i32.add (local.get $table_ptr) (i32.mul (local.get $i) (i32.const 24))))
            (i32.store (local.get $off) (i32.const 131072))
            (i32.store (i32.add (local.get $off) (i32.const 4)) (i32.const 524288))
            (i32.store (i32.add (local.get $off) (i32.const 8)) (i32.const 131072))
            (i32.store (i32.add (local.get $off) (i32.const 12)) (i32.const 524288))
            (i32.store (i32.add (local.get $off) (i32.const 16)) (i32.const 131072))
            (i32.store (i32.add (local.get $off) (i32.const 20)) (i32.const 524288))
            (local.set $i (i32.add (local.get $i) (i32.const 1)))
            (br_if $fill2 (i32.lt_u (local.get $i) (i32.const 2)))
          )
          (call $transform
            (i32.const 0) (i32.const 0)
            (i32.const 0)
            (i32.const 0) (i32.const 0)
            (i32.const 131072) (i32.const 2)
            (i32.const 1024) (i32.const 16)
            (i32.const 1024) (i32.const 0)
            (i32.const 2048)
          )
        )
      )

      ;; Return Ok([]) if host didn't trap
      (i32.store (i32.const 3072) (i32.const 0))
      (i32.store (i32.const 3076) (i32.const 0))
      (i32.store (i32.const 3080) (i32.const 0))
      (i32.const 3072)
    )
  )

  (core instance $logic_inst (instantiate $logic
    (with "env" (instance (export "memory" (memory $mem)) (export "cabi_realloc" (func $realloc))))
    (with "host" (instance (export "transform" (func $c_transform))))
  ))

  (func $exec (param "payload" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $logic_inst "execute") (memory $mem) (realloc $realloc))
  )
  (export "execute" (func $exec))
)
"#;
    wat::parse_str(wat).expect("valid SOLID-001 transform bomb WAT")
}

/// Builds an adversarial Wasm Component passing 16,384 aliased `rebalance-op` records
/// (each referencing 2 × 64 KiB aliased slices = 2 GiB logical expansion) into
/// `solid:chain-ctx/custody@0.1.0::rebalance-buckets-batch`.
fn build_aliased_rebalance_bomb_component() -> Vec<u8> {
    let wat = r#"
(component
  (import "solid:chain-ctx/custody@0.1.0"
    (instance $c
      (type $rebalance-op' (record
        (field "bucket-id" (list u8))
        (field "is-expand" bool)
        (field "delta-le" (list u8))
        (field "new-acceptance-expiry" (option u64))
      ))
      (export "rebalance-op" (type $rebalance-op (eq $rebalance-op')))
      (export "rebalance-buckets-batch" (func
        (param "ops" (list $rebalance-op))
        (result (result (error string)))
      ))
    )
  )

  (alias export $c "rebalance-buckets-batch" (func $rebalance))

  (core module $mem_mod
    (memory (export "memory") 16 32)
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

  (core func $c_rebalance (canon lower (func $rebalance) (memory $mem) (realloc $realloc)))

  (core module $logic
    (import "env" "memory" (memory 16 32))
    (import "env" "cabi_realloc" (func $realloc (param i32 i32 i32 i32) (result i32)))
    (import "host" "rebalance" (func $rebalance (param i32 i32 i32)))

    (func (export "execute") (param $p_ptr i32) (param $p_len i32) (result i32)
      (local $i i32)
      (local $off i32)
      ;; Canonical ABI layout of `rebalance-op` (align=8, size=40):
      ;;   +0: bucket-id (ptr: u32, len: u32)
      ;;   +8: is-expand (u8, padded to 4)
      ;;  +12: delta-le (ptr: u32, len: u32)
      ;;  +24: new-acceptance-expiry (discriminant u8 at +24, payload u64 at +32)
      ;; Place 16,384 aliased entries at offset 131072 (655,360 bytes), each pointing at
      ;; [65536..131072) (64 KiB) for both bucket-id and delta-le -> 2 GiB logical expansion!
      (local.set $i (i32.const 0))
      (loop $fill
        (local.set $off (i32.add (i32.const 131072) (i32.mul (local.get $i) (i32.const 40))))
        (i32.store (local.get $off) (i32.const 65536))
        (i32.store (i32.add (local.get $off) (i32.const 4)) (i32.const 65536))
        (i32.store8 (i32.add (local.get $off) (i32.const 8)) (i32.const 1))
        (i32.store (i32.add (local.get $off) (i32.const 12)) (i32.const 65536))
        (i32.store (i32.add (local.get $off) (i32.const 16)) (i32.const 65536))
        (i32.store8 (i32.add (local.get $off) (i32.const 24)) (i32.const 0))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br_if $fill (i32.lt_u (local.get $i) (i32.const 16384)))
      )
      (call $rebalance (i32.const 131072) (i32.const 16384) (i32.const 2048))
      (i32.store (i32.const 3072) (i32.const 0))
      (i32.store (i32.const 3076) (i32.const 0))
      (i32.store (i32.const 3080) (i32.const 0))
      (i32.const 3072)
    )
  )

  (core instance $logic_inst (instantiate $logic
    (with "env" (instance (export "memory" (memory $mem)) (export "cabi_realloc" (func $realloc))))
    (with "host" (instance (export "rebalance" (func $c_rebalance))))
  ))

  (func $exec (param "payload" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $logic_inst "execute") (memory $mem) (realloc $realloc))
  )
  (export "execute" (func $exec))
)
"#;
    wat::parse_str(wat).expect("valid SOLID-001 rebalance bomb WAT")
}

/// Builds a Wasm Component calling `solid:chain-ctx/context@0.1.0::emit-shielded-output`.
/// Payload format: `[ek_len_u16_le(2) || ek_bytes || spend_pk(32) || value_u128_le(16)]`.
fn build_emit_shielded_component() -> Vec<u8> {
    let wat = r#"
(component
  (import "solid:chain-ctx/context@0.1.0"
    (instance $ctx
      (export "emit-shielded-output" (func
        (param "recipient-ek" (list u8))
        (param "spend-pk" (list u8))
        (param "value-le" (list u8))
        (param "memo" (list u8))
        (result (result (list u8) (error string)))
      ))
    )
  )

  (alias export $ctx "emit-shielded-output" (func $emit))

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

  (core func $c_emit (canon lower (func $emit) (memory $mem) (realloc $realloc)))

  (core module $logic
    (import "env" "memory" (memory 4 16))
    (import "env" "cabi_realloc" (func $realloc (param i32 i32 i32 i32) (result i32)))
    (import "host" "emit" (func $emit (param i32 i32 i32 i32 i32 i32 i32 i32 i32)))

    (data (i32.const 1024) "pq003")

    (func (export "execute") (param $p_ptr i32) (param $p_len i32) (result i32)
      (local $ek_len i32)
      (local $ek_ptr i32)
      (local $spk_ptr i32)
      (local $val_ptr i32)
      (local.set $ek_len (i32.load16_u (local.get $p_ptr)))
      (local.set $ek_ptr (i32.add (local.get $p_ptr) (i32.const 2)))
      (local.set $spk_ptr (i32.add (local.get $ek_ptr) (local.get $ek_len)))
      (local.set $val_ptr (i32.add (local.get $spk_ptr) (i32.const 32)))
      (call $emit
        (local.get $ek_ptr) (local.get $ek_len)
        (local.get $spk_ptr) (i32.const 32)
        (local.get $val_ptr) (i32.const 16)
        (i32.const 1024) (i32.const 5)
        (i32.const 2048)
      )
      ;; Pass through the host's result<list<u8>, string> directly at 2048!
      (i32.const 2048)
    )
  )

  (core instance $logic_inst (instantiate $logic
    (with "env" (instance (export "memory" (memory $mem)) (export "cabi_realloc" (func $realloc))))
    (with "host" (instance (export "emit" (func $c_emit))))
  ))

  (func $exec (param "payload" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $logic_inst "execute") (memory $mem) (realloc $realloc))
  )
  (export "execute" (func $exec))
)
"#;
    wat::parse_str(wat).expect("valid PQ-003 emit-shielded-output WAT")
}

#[tokio::test]
async fn solid_001_aliased_nested_lists_trap_deterministically_without_host_oom() {
    let vm = FortVm::with_v17_defaults().unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let ctx = ChainCallContext {
        block_height: 10,
        block_timestamp: 1_700_000_000_000,
        tx_hash: [0x11; 32],
        caller_tag: [0x22; 32],
        contract_address: Address([0x33; 32]),
        attached_value_commitment: [0u8; 32],
        disclosed_value: None,
        has_mode_b_deposit: false,
    };

    // 1. 4 GiB aliased `transform-custody-notes` `in-note-cms` bomb MUST trap in milliseconds!
    let transform_wasm = build_aliased_transform_bomb_component();
    let prep_t = vm.prepare_contract_onchain(&transform_wasm).unwrap();
    let t0 = Instant::now();
    let res1 = vm
        .execute_contract(
            prep_t.code_hash,
            &prep_t.component_bytes,
            ctx.clone(),
            vec![0x01],
            5_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert!(
        !res1.status.is_success(),
        "SOLID-001: 4 GiB aliased transform-custody-notes bomb must trap/fail, got {:?}",
        res1.status
    );
    assert!(
        t0.elapsed().as_secs() < 5,
        "SOLID-001: bomb rejection took too long ({:?}), risking host allocation",
        t0.elapsed()
    );

    // 2. 2-element `out-user-notes` with 3 MiB aliased slices MUST also trap cleanly!
    let res2 = vm
        .execute_contract(
            prep_t.code_hash,
            &prep_t.component_bytes,
            ctx.clone(),
            vec![0x02],
            5_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert!(
        !res2.status.is_success(),
        "SOLID-001: oversized aliased out-user-notes must trap/fail, got {:?}",
        res2.status
    );

    // 3. 2 GiB aliased `rebalance-buckets-batch` bomb MUST trap in milliseconds!
    let rebalance_wasm = build_aliased_rebalance_bomb_component();
    let prep_r = vm.prepare_contract_onchain(&rebalance_wasm).unwrap();
    let t1 = Instant::now();
    let res3 = vm
        .execute_contract(
            prep_r.code_hash,
            &prep_r.component_bytes,
            ctx,
            vec![0x01],
            5_000_000,
            StateSnapshot::from_provider(provider),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert!(
        !res3.status.is_success(),
        "SOLID-001: 2 GiB aliased rebalance-buckets-batch bomb must trap/fail, got {:?}",
        res3.status
    );
    assert!(
        t1.elapsed().as_secs() < 5,
        "SOLID-001: rebalance bomb took too long ({:?})",
        t1.elapsed()
    );
}

#[tokio::test]
async fn pq_003_emit_shielded_output_gates_kem_on_protocol_version() {
    let wasm = build_emit_shielded_component();
    let vm_v15 = FortVm::with_v15_defaults().unwrap();
    let vm_v17 = FortVm::with_v17_defaults().unwrap();
    let prep = vm_v17.prepare_contract_onchain(&wasm).unwrap();

    let contract_addr = Address([0x77; 32]);
    let provider = Arc::new(MemoryStateProvider::new());
    let mut seed = StateWriteBatch::default();
    seed.code
        .insert(prep.code_hash, prep.component_bytes.clone());
    seed.accounts.insert(
        contract_addr,
        Account {
            balance: 1_000_000_000,
            code_hash: Some(prep.code_hash),
            ..Default::default()
        },
    );
    provider.commit_batch(seed).unwrap();

    let w_768 = ShieldedWallet::from_master_seed_with_kem(&[0x31; 32], KemAlg::MlKem768).unwrap();
    let w_1024 = ShieldedWallet::from_master_seed_with_kem(&[0x32; 32], KemAlg::MlKem1024).unwrap();
    let build_payload = |w: &ShieldedWallet, val: u128| -> Vec<u8> {
        let addr = w.payment_address();
        let mut p = Vec::new();
        p.extend_from_slice(&(addr.viewing_ek.len() as u16).to_le_bytes());
        p.extend_from_slice(&addr.viewing_ek);
        p.extend_from_slice(&addr.spend_pk);
        p.extend_from_slice(&val.to_le_bytes());
        p
    };

    let ctx = ChainCallContext {
        block_height: 20,
        block_timestamp: 1_700_000_000_000,
        tx_hash: [0xAB; 32],
        caller_tag: [0xCD; 32],
        contract_address: contract_addr,
        attached_value_commitment: [0u8; 32],
        disclosed_value: None,
        has_mode_b_deposit: false,
    };

    // 1. Pre-V16 (protocol_version = 15): ML-KEM-768 succeeds, ML-KEM-1024 rejected!
    let r15_768 = vm_v15
        .execute_contract(
            prep.code_hash,
            &prep.component_bytes,
            ctx.clone(),
            build_payload(&w_768, 50_000),
            2_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            500_000,
        )
        .await
        .unwrap();
    assert!(
        r15_768.status.is_success(),
        "PQ-003: V15 replay MUST accept ML-KEM-768 in emit-shielded-output: {:?}",
        r15_768.status
    );
    let wb15 = r15_768.write_batch.expect("write_batch");
    assert_eq!(wb15.new_notes.len(), 1);
    assert_eq!(wb15.new_notes[0].1.kem_alg, KemAlg::MlKem768 as u8);

    let r15_1024 = vm_v15
        .execute_contract(
            prep.code_hash,
            &prep.component_bytes,
            ctx.clone(),
            build_payload(&w_1024, 50_000),
            2_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            500_000,
        )
        .await
        .unwrap();
    assert!(
        matches!(r15_1024.status, VmStatus::Reverted(_)),
        "PQ-003: V15 replay MUST reject ML-KEM-1024 in emit-shielded-output: {:?}",
        r15_1024.status
    );

    // 2. V17 (protocol_version = 17): ML-KEM-1024 succeeds, ML-KEM-768 rejected!
    let r17_1024 = vm_v17
        .execute_contract(
            prep.code_hash,
            &prep.component_bytes,
            ctx.clone(),
            build_payload(&w_1024, 50_000),
            2_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            500_000,
        )
        .await
        .unwrap();
    assert!(
        r17_1024.status.is_success(),
        "PQ-003: V17 MUST accept ML-KEM-1024 in emit-shielded-output: {:?}",
        r17_1024.status
    );
    let wb17 = r17_1024.write_batch.expect("write_batch");
    assert_eq!(wb17.new_notes.len(), 1);
    assert_eq!(wb17.new_notes[0].1.kem_alg, KemAlg::MlKem1024 as u8);

    let r17_768 = vm_v17
        .execute_contract(
            prep.code_hash,
            &prep.component_bytes,
            ctx,
            build_payload(&w_768, 50_000),
            2_000_000,
            StateSnapshot::from_provider(provider),
            AccessScope::Unrestricted,
            500_000,
        )
        .await
        .unwrap();
    assert!(
        matches!(r17_768.status, VmStatus::Reverted(_)),
        "PQ-003: V17 MUST reject retired ML-KEM-768 in emit-shielded-output: {:?}",
        r17_768.status
    );
}
