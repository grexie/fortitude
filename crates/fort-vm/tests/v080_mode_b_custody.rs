//! Protocol V13 (`v0.8.0`) `FIP-115` Mode B Hidden-Amount `CustodyNote` STARKs
//! & Cross-Contract Forwarding Adversarial Test Suite.

use fort_crypto::{
    compute_value_commitment, derive_custody_transform_public, prove_custody_transform_for_protocol,
    try_koala_compute_custody_note_commitment_bytes, Address, CustodyNoteWitness,
    CustodyTransformWitness, CustodyUserOutputWitness, EncryptedNote, KemKeypair,
    ShieldedPaymentAddress, NATIVE_FORT_ASSET_ID,
};
use fort_state::{
    AccessScope, Account, FullStateSnapshot, MemoryStateProvider, SqliteStateProvider,
    StateProvider, StateSnapshot, StateWriteBatch,
};
use fort_vm::custody::compute_custody_transform_context_hash;
use fort_vm::{ChainCallContext, FortVm, VmStatus};
use fort_zk::koala::{bytes32_to_koala_hashed, koala_digest_to_bytes32};
use std::sync::Arc;

/// Builds a WebAssembly Component importing `solid:chain-ctx/custody-notes@0.1.0`.
///
/// Commands (`payload[0]`):
/// - `0x01`: `accept-custody-note()` -> returns `Ok(note_cm(32))` or `Err(msg)`
/// - `0x02`: `get-custody-note(payload[1..33])` -> returns `Ok(val_cm(32) || height_le(8))` or `Ok([])`
/// - `0x03`: `forward-custody-note(note_cm=payload[1..33], target=payload[33..65], child_payload=payload[65..])`
///           -> returns `Ok(1 || child_out)` or `Ok(0 || err_msg)`
/// - `0x04`: `ignore` -> returns `Ok(b"ignored")` without accepting forwarded CustodyNote
/// - `0x05`: `transform-custody-notes` with 1 input note, 0 attached, 1 output custody note, 1 user output, burn:
///           payload = `[0x05, in_cm(32), out_val_cm(32), user_cm(32), kem_ct(1088), aead(180), burn_le(16), proof(...)]`
///           -> returns `Ok(out_note_cm(32))` or `Err(msg)`
fn build_mode_b_component() -> Vec<u8> {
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
      (type $custody-note-info' (record
        (field "note-cm" (list u8))
        (field "val-cm" (list u8))
        (field "created-height" u64)
      ))
      (export "custody-note-info" (type $custody-note-info (eq $custody-note-info')))
      (export "accept-custody-note" (func (result (result (list u8) (error string)))))
      (export "get-custody-note" (func (param "note-cm" (list u8)) (result (option $custody-note-info))))
      (export "transform-custody-notes" (func
        (param "in-note-cms" (list (list u8)))
        (param "consume-attached" bool)
        (param "out-val-cms" (list (list u8)))
        (param "out-user-notes" (list $sealed-hidden-output))
        (param "burn-amount-le" (list u8))
        (param "stark-proof" (list u8))
        (result (result (list (list u8)) (error string)))
      ))
      (export "forward-custody-note" (func
        (param "note-cm" (list u8))
        (param "target-addr" (list u8))
        (param "payload" (list u8))
        (result (result (list u8) (error string)))
      ))
    )
  )

  (alias export $cn "accept-custody-note" (func $accept-cn))
  (alias export $cn "get-custody-note" (func $get-cn))
  (alias export $cn "transform-custody-notes" (func $transform-cn))
  (alias export $cn "forward-custody-note" (func $forward-cn))

  (core module $mem_mod
    (memory (export "memory") 8 32)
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

  (core func $c_accept (canon lower (func $accept-cn) (memory $mem) (realloc $realloc)))
  (core func $c_get (canon lower (func $get-cn) (memory $mem) (realloc $realloc)))
  (core func $c_transform (canon lower (func $transform-cn) (memory $mem) (realloc $realloc)))
  (core func $c_forward (canon lower (func $forward-cn) (memory $mem) (realloc $realloc)))

  (core module $logic
    (import "env" "memory" (memory 8 32))
    (import "env" "cabi_realloc" (func $realloc (param i32 i32 i32 i32) (result i32)))
    (import "host" "accept" (func $accept (param i32)))
    (import "host" "get" (func $get (param i32 i32 i32)))
    (import "host" "transform" (func $transform (param i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32)))
    (import "host" "forward" (func $forward (param i32 i32 i32 i32 i32 i32 i32)))

    (data (i32.const 1024) "ignored")
    (data (i32.const 1040) "bad-cmd")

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
      (local $disc i32)
      (local $rptr i32)
      (local $rlen i32)
      (local $list_ptr i32)

      (if (i32.eq (local.get $len) (i32.const 0))
        (then (return (call $ret_err (i32.const 1040) (i32.const 7))))
      )
      (local.set $cmd (i32.load8_u (local.get $ptr)))

      ;; 0x01: accept-custody-note()
      (if (i32.eq (local.get $cmd) (i32.const 1))
        (then
          (call $accept (i32.const 2100))
          (if (i32.ne (i32.load8_u (i32.const 2100)) (i32.const 0))
            (then (return (call $ret_err (i32.load (i32.const 2104)) (i32.load (i32.const 2108)))))
          )
          (return (call $ret_ok (i32.load (i32.const 2104)) (i32.load (i32.const 2108))))
        )
      )

      ;; 0x02: get-custody-note(payload[1..33]) -> val_cm(32) || height_le(8)
      (if (i32.eq (local.get $cmd) (i32.const 2))
        (then
          (call $get (i32.add (local.get $ptr) (i32.const 1)) (i32.const 32) (i32.const 2200))
          ;; option<record>: [0]=some(1)/none(0), [8]=note_cm_ptr, [12]=note_cm_len, [16]=val_cm_ptr, [20]=val_cm_len, [24]=u64 created_height
          (if (i32.eq (i32.load8_u (i32.const 2200)) (i32.const 0))
            (then (return (call $ret_ok (i32.const 0) (i32.const 0))))
          )
          (local.set $out (call $realloc (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 40)))
          (call $memcpy (local.get $out) (i32.load (i32.const 2216)) (i32.const 32))
          (i64.store (i32.add (local.get $out) (i32.const 32)) (i64.load (i32.const 2224)))
          (return (call $ret_ok (local.get $out) (i32.const 40)))
        )
      )

      ;; 0x03: forward-custody-note(payload[1..33], payload[33..65], payload[65..])
      (if (i32.eq (local.get $cmd) (i32.const 3))
        (then
          (call $forward
            (i32.add (local.get $ptr) (i32.const 1)) (i32.const 32)
            (i32.add (local.get $ptr) (i32.const 33)) (i32.const 32)
            (i32.add (local.get $ptr) (i32.const 65)) (i32.sub (local.get $len) (i32.const 65))
            (i32.const 2300)
          )
          (local.set $disc (i32.load8_u (i32.const 2300)))
          (local.set $rptr (i32.load (i32.const 2304)))
          (local.set $rlen (i32.load (i32.const 2308)))
          (local.set $out (call $realloc (i32.const 0) (i32.const 0) (i32.const 1) (i32.add (local.get $rlen) (i32.const 1))))
          (i32.store8 (local.get $out) (i32.eqz (local.get $disc)))
          (call $memcpy (i32.add (local.get $out) (i32.const 1)) (local.get $rptr) (local.get $rlen))
          (return (call $ret_ok (local.get $out) (i32.add (local.get $rlen) (i32.const 1))))
        )
      )

      ;; 0x04: ignore forwarded CustodyNote
      (if (i32.eq (local.get $cmd) (i32.const 4))
        (then (return (call $ret_ok (i32.const 1024) (i32.const 7))))
      )

      ;; 0x05: transform-custody-notes(1 in, false, 1 out, 1 user, burn, proof)
      ;; Offsets from $ptr:
      ;;   1..33       : in_cm (32)
      ;;   33..65      : out_val_cm (32)
      ;;   65..97      : user_cm (32)
      ;;   97..1186    : kem_alg(1) || kem_ct(1088) = 1089 (Protocol V13 ML-KEM-768 per PQ-006)
      ;;   1186..1366  : aead (180)
      ;;   1366..1382  : burn_le (16)
      ;;   1382..len   : stark_proof
      (if (i32.eq (local.get $cmd) (i32.const 5))
        (then
          ;; in-note-cms list descriptor at 3000 (1 element: ptr, len)
          (i32.store (i32.const 3000) (i32.add (local.get $ptr) (i32.const 1)))
          (i32.store (i32.const 3004) (i32.const 32))
          ;; out-val-cms list descriptor at 3016 (1 element: ptr, len)
          (i32.store (i32.const 3016) (i32.add (local.get $ptr) (i32.const 33)))
          (i32.store (i32.const 3020) (i32.const 32))
          ;; out-user-notes list descriptor at 3032 (1 record of 3 list<u8> = 24 bytes)
          (i32.store (i32.const 3032) (i32.add (local.get $ptr) (i32.const 65)))
          (i32.store (i32.const 3036) (i32.const 32))
          (i32.store (i32.const 3040) (i32.add (local.get $ptr) (i32.const 97)))
          (i32.store (i32.const 3044) (i32.const 1089))
          (i32.store (i32.const 3048) (i32.add (local.get $ptr) (i32.const 1186)))
          (i32.store (i32.const 3052) (i32.const 180))

          (call $transform
            (i32.const 3000) (i32.const 1)
            (i32.const 0)
            (i32.const 3016) (i32.const 1)
            (i32.const 3032) (i32.const 1)
            (i32.add (local.get $ptr) (i32.const 1366)) (i32.const 16)
            (i32.add (local.get $ptr) (i32.const 1382)) (i32.sub (local.get $len) (i32.const 1382))
            (i32.const 2400)
          )
          (if (i32.ne (i32.load8_u (i32.const 2400)) (i32.const 0))
            (then (return (call $ret_err (i32.load (i32.const 2404)) (i32.load (i32.const 2408)))))
          )
          ;; Ok(list<list<u8>>): [2404] = ptr to list of (ptr, len), [2408] = count
          (local.set $list_ptr (i32.load (i32.const 2404)))
          (return (call $ret_ok (i32.load (local.get $list_ptr)) (i32.load (i32.add (local.get $list_ptr) (i32.const 4)))))
        )
      )

      (call $ret_err (i32.const 1040) (i32.const 7))
    )
  )

  (core instance $logic_inst (instantiate $logic
    (with "env" (instance (export "memory" (memory $mem)) (export "cabi_realloc" (func $realloc))))
    (with "host" (instance
      (export "accept" (func $c_accept))
      (export "get" (func $c_get))
      (export "transform" (func $c_transform))
      (export "forward" (func $c_forward))
    ))
  ))

  (func $exec (param "payload" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $logic_inst "execute") (memory $mem) (realloc $realloc))
  )
  (export "execute" (func $exec))
)
"#;
    wat::parse_str(wat).expect("valid Mode B WAT component")
}

#[tokio::test]
async fn fip115_mode_b_end_to_end_stark_forward_rollback_and_sqlite_parity() {
    let wasm = build_mode_b_component();

    // 1. Protocol V12 VM MUST reject linking `solid:chain-ctx/custody-notes@0.1.0`!
    let vm_v12 = FortVm::with_v12_defaults().unwrap();
    assert!(
        vm_v12.prepare_contract_onchain(&wasm).is_err(),
        "V12 VM must reject FIP-115 Mode B custody-notes import"
    );

    let vm = FortVm::with_v13_defaults().unwrap();
    let prep = vm.prepare_contract_onchain(&wasm).expect("compile Mode B");

    let tmp_dir = std::env::temp_dir().join(format!(
        "fort_mode_b_test_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let db_path = tmp_dir.join("state.sqlite");
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let provider = Arc::new(SqliteStateProvider::open(&db_path).unwrap());

    let addr_a = Address([0xA1u8; 32]);
    let addr_b = Address([0xB2u8; 32]);
    let mut seed = StateWriteBatch::default();
    seed.code
        .insert(prep.code_hash, prep.component_bytes.clone());
    seed.accounts.insert(
        addr_a,
        Account {
            code_hash: Some(prep.code_hash),
            ..Default::default()
        },
    );
    seed.accounts.insert(
        addr_b,
        Account {
            code_hash: Some(prep.code_hash),
            ..Default::default()
        },
    );
    provider.commit_batch(seed).unwrap();
    let root_before_mode_b = provider.state_roots().unwrap();

    // 2. Accept a hidden-amount attached value (10 FORT) into contract A as a Mode B CustodyNote!
    let in_val = 10_000_000_000_000_000_000u128; // 10 FORT
    let in_blind_raw = [0x11u8; 32];
    let in_val_cm = compute_value_commitment(in_val, &in_blind_raw);
    let expected_note_cm_a =
        try_koala_compute_custody_note_commitment_bytes(addr_a.as_bytes(), &in_val_cm).unwrap();

    let ctx_accept = ChainCallContext {
        block_height: 50,
        block_timestamp: 1_800_000_000_000,
        tx_hash: [0x01u8; 32],
        caller_tag: [0x22u8; 32],
        contract_address: addr_a,
        attached_value_commitment: in_val_cm,
        disclosed_value: None,
        has_mode_b_deposit: true,
    };
    // 2a. `[CRIT-2]` Top-level Mode B hidden deposit into a contract that ignores it (cmd 0x04)
    //     MUST revert atomically so attached hidden FORT can NEVER be trapped/burned!
    let res_unaccepted = vm
        .execute_contract(
            prep.code_hash,
            &prep.component_bytes,
            ctx_accept.clone(),
            vec![0x04],
            5_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    match &res_unaccepted.status {
        VmStatus::Reverted(msg) => assert!(
            msg.contains("Mode B") && msg.contains("not accepted"),
            "unexpected Mode B revert message: {msg}"
        ),
        other => panic!("unaccepted top-level Mode B deposit MUST revert, got {other:?}"),
    }
    assert!(res_unaccepted.write_batch.is_none());

    // 2b. Accepting the hidden Mode B deposit succeeds cleanly!
    let res_acc = vm
        .execute_contract(
            prep.code_hash,
            &prep.component_bytes,
            ctx_accept.clone(),
            vec![0x01],
            5_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    let out_acc = match res_acc.status {
        VmStatus::Success(b) => b,
        other => panic!("accept-custody-note failed: {other:?}"),
    };
    assert_eq!(out_acc, expected_note_cm_a.to_vec());
    provider.commit_batch(res_acc.write_batch.unwrap()).unwrap();
    let root_after_accept = provider.state_roots().unwrap();
    assert_ne!(
        root_before_mode_b, root_after_accept,
        "Mode B CustodyNote must fold into state_root"
    );

    // 3. Replaying the exact same val_cm on A MUST be rejected (duplicate CustodyNote)!
    let res_dup = vm
        .execute_contract(
            prep.code_hash,
            &prep.component_bytes,
            ctx_accept,
            vec![0x01],
            5_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert!(matches!(res_dup.status, VmStatus::Reverted(_)));

    // 4. Transform CustodyNote on A via real FTCSTY01 STARK proof:
    //    10 FORT -> 6 FORT new CustodyNote + 3 FORT hidden user note + 1 FORT burn!
    let out_custody_val = 6_000_000_000_000_000_000u128;
    let out_custody_blind_raw = [0x33u8; 32];
    let out_val_cm = compute_value_commitment(out_custody_val, &out_custody_blind_raw);

    let user_val = 3_000_000_000_000_000_000u128;
    let user_blind_raw = [0x44u8; 32];
    let user_kem = KemKeypair::generate_with_alg(fort_crypto::KemAlg::MlKem768).unwrap();
    let user_spend_pk = koala_digest_to_bytes32(&bytes32_to_koala_hashed(&[0x55u8; 32]));
    let recipient = ShieldedPaymentAddress {
        kem_alg: fort_crypto::KemAlg::MlKem768,
        display_id: Address::ZERO,
        spend_pk: user_spend_pk,
        viewing_ek: user_kem.encapsulation_key.clone(),
    };
    let (user_note, user_enc) = EncryptedNote::seal_deterministic(
        &recipient,
        user_val,
        NATIVE_FORT_ASSET_ID,
        b"modeb",
        &[0x66u8; 32],
        user_blind_raw,
    )
    .unwrap();
    let user_cm = user_note.commitment();
    let user_stealth_digest = fort_zk::koala::bytes32_to_koala_strict(&user_note.stealth_pk_hash).unwrap();
    let burn_amt = 1_000_000_000_000_000_000u128;

    let ctx_hash = compute_custody_transform_context_hash(
        &addr_a,
        &[expected_note_cm_a],
        false,
        &[out_val_cm],
        &[(user_cm, user_enc.clone())],
        burn_amt,
    );
    let witness = CustodyTransformWitness {
        in_notes: [
            CustodyNoteWitness {
                active: true,
                value: in_val,
                blinding: bytes32_to_koala_hashed(&in_blind_raw),
            },
            CustodyNoteWitness::default(),
        ],
        attached: CustodyNoteWitness::default(),
        out_notes: [
            CustodyNoteWitness {
                active: true,
                value: out_custody_val,
                blinding: bytes32_to_koala_hashed(&out_custody_blind_raw),
            },
            CustodyNoteWitness::default(),
        ],
        user_outputs: [
            CustodyUserOutputWitness {
                active: true,
                owner_pk: user_stealth_digest,
                value: user_val,
                blinding: bytes32_to_koala_hashed(&user_blind_raw),
            },
            CustodyUserOutputWitness::default(),
        ],
        burn_amount: burn_amt,
    };
    let pub_in = derive_custody_transform_public(&witness, addr_a.as_bytes(), &ctx_hash);
    let stark_proof =
        prove_custody_transform_for_protocol(&witness, &pub_in, [0x77u8; 32], vm.protocol_version())
            .unwrap();

    let build_transform_payload = |pf: &[u8]| -> Vec<u8> {
        let mut p = vec![0x05];
        p.extend_from_slice(&expected_note_cm_a);
        p.extend_from_slice(&out_val_cm);
        p.extend_from_slice(&user_cm);
        p.push(user_enc.kem_alg);
        p.extend_from_slice(&user_enc.kem_ciphertext);
        p.extend_from_slice(&user_enc.ephemeral_tag);
        p.extend_from_slice(&user_enc.mac);
        p.extend_from_slice(&user_enc.ciphertext);
        p.extend_from_slice(&burn_amt.to_le_bytes());
        p.extend_from_slice(pf);
        p
    };

    // 4a. Corrupted STARK proof MUST fail cleanly!
    let mut bad_pf = stark_proof.clone();
    bad_pf[20] ^= 0x01;
    let res_bad = vm
        .execute_contract(
            prep.code_hash,
            &prep.component_bytes,
            ChainCallContext {
                block_height: 51,
                block_timestamp: 1_800_000_000_300,
                tx_hash: [0x02u8; 32],
                caller_tag: [0x22u8; 32],
                contract_address: addr_a,
                attached_value_commitment: [0u8; 32],
                disclosed_value: None,
                has_mode_b_deposit: false,
            },
            build_transform_payload(&bad_pf),
            10_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert!(matches!(res_bad.status, VmStatus::Reverted(_)));

    // 4b. Valid STARK proof succeeds, spends old note, creates new note, emits user note, burns 1 FORT!
    let res_txf = vm
        .execute_contract(
            prep.code_hash,
            &prep.component_bytes,
            ChainCallContext {
                block_height: 52,
                block_timestamp: 1_800_000_000_600,
                tx_hash: [0x03u8; 32],
                caller_tag: [0x22u8; 32],
                contract_address: addr_a,
                attached_value_commitment: [0u8; 32],
                disclosed_value: None,
                has_mode_b_deposit: false,
            },
            build_transform_payload(&stark_proof),
            10_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    let new_note_cm_a: [u8; 32] = match res_txf.status {
        VmStatus::Success(b) => b.try_into().expect("32-byte out_note_cm"),
        other => panic!("valid transform-custody-notes failed: {other:?}"),
    };
    assert_eq!(res_txf.custody_burned, 0, "Mode A custody_burned unaffected by Mode B transform");
    assert_eq!(res_txf.mode_b_custody_burned, burn_amt, "Mode B burn_amount tracked for FIP-104");
    let batch_txf = res_txf.write_batch.unwrap();
    assert_eq!(batch_txf.new_notes.len(), 1, "emitted hidden user note");
    assert_eq!(batch_txf.new_notes[0].0, user_cm);
    provider.commit_batch(batch_txf).unwrap();

    // 4c. Double-spending the old note_cm MUST fail!
    let res_ds = vm
        .execute_contract(
            prep.code_hash,
            &prep.component_bytes,
            ChainCallContext {
                block_height: 53,
                block_timestamp: 1_800_000_000_900,
                tx_hash: [0x04u8; 32],
                caller_tag: [0x22u8; 32],
                contract_address: addr_a,
                attached_value_commitment: [0u8; 32],
                disclosed_value: None,
                has_mode_b_deposit: false,
            },
            build_transform_payload(&stark_proof),
            10_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert!(matches!(res_ds.status, VmStatus::Reverted(_)));

    // 5. Cross-contract `forward-custody-note` from A -> B:
    // 5a. If B ignores the forwarded note (cmd 0x04), child is rejected & A's note is preserved!
    let mut fwd_ignore = vec![0x03];
    fwd_ignore.extend_from_slice(&new_note_cm_a);
    fwd_ignore.extend_from_slice(addr_b.as_bytes());
    fwd_ignore.push(0x04);
    let res_ign = vm
        .execute_contract(
            prep.code_hash,
            &prep.component_bytes,
            ChainCallContext {
                block_height: 54,
                block_timestamp: 1_800_000_001_200,
                tx_hash: [0x05u8; 32],
                caller_tag: [0x22u8; 32],
                contract_address: addr_a,
                attached_value_commitment: [0u8; 32],
                disclosed_value: None,
                has_mode_b_deposit: false,
            },
            fwd_ignore,
            5_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    let out_ign = match res_ign.status {
        VmStatus::Success(b) => b,
        other => panic!("expected parent catching ignored forward, got {other:?}"),
    };
    assert_eq!(out_ign[0], 0, "unaccepted forward-custody-note MUST fail child");
    assert!(String::from_utf8_lossy(&out_ign[1..]).contains("accept-custody-note"));
    provider.commit_batch(res_ign.write_batch.unwrap()).unwrap();
    assert!(
        provider.get_custody_note(&addr_a, &new_note_cm_a).unwrap().is_some(),
        "A's CustodyNote must still be unspent after rolled-back forward"
    );

    // 5b. If B calls `accept-custody-note()` (cmd 0x01), A's note is spent & B owns the forwarded note!
    let mut fwd_ok = vec![0x03];
    fwd_ok.extend_from_slice(&new_note_cm_a);
    fwd_ok.extend_from_slice(addr_b.as_bytes());
    fwd_ok.push(0x01);
    let res_fwd = vm
        .execute_contract(
            prep.code_hash,
            &prep.component_bytes,
            ChainCallContext {
                block_height: 55,
                block_timestamp: 1_800_000_001_500,
                tx_hash: [0x06u8; 32],
                caller_tag: [0x22u8; 32],
                contract_address: addr_a,
                attached_value_commitment: [0u8; 32],
                disclosed_value: None,
                has_mode_b_deposit: false,
            },
            fwd_ok,
            5_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    let out_fwd = match res_fwd.status {
        VmStatus::Success(b) => b,
        other => panic!("forward-custody-note failed: {other:?}"),
    };
    assert_eq!(out_fwd[0], 1, "accepted forward-custody-note must succeed");
    let note_cm_b: [u8; 32] = out_fwd[1..33].try_into().unwrap();
    assert_eq!(
        note_cm_b,
        try_koala_compute_custody_note_commitment_bytes(addr_b.as_bytes(), &out_val_cm).unwrap()
    );
    provider.commit_batch(res_fwd.write_batch.unwrap()).unwrap();
    assert!(provider.get_custody_note(&addr_a, &new_note_cm_a).unwrap().is_none());
    assert!(provider.has_spent_custody_note(&new_note_cm_a).unwrap());
    let rec_b = provider.get_custody_note(&addr_b, &note_cm_b).unwrap().unwrap();
    assert_eq!(rec_b.val_cm, out_val_cm);
    assert_eq!(rec_b.contract, addr_b);

    // 6. SQLite reopen & FullStateSnapshot round-trip parity!
    let root_final = provider.state_roots().unwrap();
    let (_, _, _, manifest_hash) = provider.compute_manifest_snapshot_header().unwrap();
    let full_snap: FullStateSnapshot = provider.export_snapshot().unwrap();
    drop(provider);

    let reopened = SqliteStateProvider::open(&db_path).unwrap();
    assert_eq!(reopened.state_roots().unwrap(), root_final);
    assert!(reopened.get_custody_note(&addr_b, &note_cm_b).unwrap().is_some());

    let restored_mem = MemoryStateProvider::new();
    // Tampered manifest_hash MUST be rejected
    let mut bad_manifest = manifest_hash;
    bad_manifest[0] ^= 0x01;
    assert!(restored_mem
        .import_snapshot_verified(full_snap.clone(), root_final, Some(bad_manifest))
        .is_err());
    // Verified manifest_hash restores all Mode B CustodyNotes & spent set cleanly
    restored_mem
        .import_snapshot_verified(full_snap, root_final, Some(manifest_hash))
        .unwrap();
    assert_eq!(restored_mem.state_roots().unwrap(), root_final);
    assert!(restored_mem.get_custody_note(&addr_b, &note_cm_b).unwrap().is_some());
    assert!(restored_mem.has_spent_custody_note(&new_note_cm_a).unwrap());

    let _ = std::fs::remove_dir_all(&tmp_dir);
}
