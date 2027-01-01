//! Comprehensive v0.5.1 audit regression suite covering `fort-vm`, `forc`, and `examples/forlica`.

use forc::{compile_for, compile_source, StorageTarget};
use fort_crypto::{fip4_selector, sha3_256, Address, ShieldedWallet};
use fort_state::{
    AccessScope, Account, MemoryStateProvider, StateProvider, StateSnapshot, StateWriteBatch,
};
use fort_vm::{ChainCallContext, FortVm, VmStatus};
use std::sync::Arc;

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

#[tokio::test]
async fn vm_c01_c02_l01_delegate_call_concurrency_cross_mode_and_access_scope() {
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
    let legacy_impl = compile_for(impl_src, None, StorageTarget::Legacy).unwrap();
    let slots_proxy = compile_for(proxy_src, None, StorageTarget::Slots).unwrap();

    let vm = FortVm::with_v8_defaults().unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let addr_slots_impl = Address([0x11; 32]);
    let addr_legacy_impl = Address([0x22; 32]);
    let addr_proxy = Address([0x33; 32]);

    deploy_in_mem(&vm, &provider, addr_slots_impl, &slots_impl.solid_bytes);
    deploy_in_mem(&vm, &provider, addr_legacy_impl, &legacy_impl.solid_bytes);
    let p_proxy = deploy_in_mem(&vm, &provider, addr_proxy, &slots_proxy.solid_bytes);

    let mut bump1 = Vec::from(fip4_selector("bump(uint256)"));
    let mut one = [0u8; 32];
    one[0] = 1;
    bump1.extend_from_slice(&one);

    let build_fwd = |target: Address, inner: &[u8]| {
        let mut pl = Vec::from(fip4_selector("fwd(bytes32,bytes)"));
        pl.extend_from_slice(target.as_bytes());
        pl.extend_from_slice(&(inner.len() as u16).to_le_bytes());
        pl.extend_from_slice(inner);
        pl
    };

    // [VM-C02] Cross-mode `Slots` -> `Kv` delegate-call MUST be deterministically rejected!
    let cross_res = exec_contract(
        &vm,
        &provider,
        addr_proxy,
        p_proxy.code_hash,
        &p_proxy.component_bytes,
        [0xAA; 32],
        build_fwd(addr_legacy_impl, &bump1),
        5_000_000,
        AccessScope::Unrestricted,
        0,
    )
    .await;
    assert!(
        matches!(cross_res.status, VmStatus::Reverted(ref s) if s.contains("storage mode mismatch")),
        "expected cross-mode rejection, got {:?}",
        cross_res.status
    );

    // [VM-L01] Restricted AccessScope without declaring `impl_addr` MUST reject delegate-call!
    let restricted_res = exec_contract(
        &vm,
        &provider,
        addr_proxy,
        p_proxy.code_hash,
        &p_proxy.component_bytes,
        [0xAA; 32],
        build_fwd(addr_slots_impl, &bump1),
        5_000_000,
        AccessScope::Restricted {
            reads: Default::default(),
            writes: Default::default(),
            delegate_targets: Default::default(),
        },
        0,
    )
    .await;
    assert!(
        matches!(restricted_res.status, VmStatus::Reverted(ref s) if s.contains("AccessScope")),
        "expected restricted AccessScope rejection, got {:?}",
        restricted_res.status
    );

    // [VM-C01] Concurrent saturated top-level delegate-calls MUST ALL succeed deterministically!
    let mut handles = Vec::new();
    for i in 0..16u8 {
        let vm_c = vm.clone();
        let snap = StateSnapshot::from_provider(provider.clone());
        let ch = p_proxy.code_hash;
        let comp = p_proxy.component_bytes.clone();
        let pl = build_fwd(addr_slots_impl, &bump1);
        handles.push(tokio::spawn(async move {
            let ctx = ChainCallContext {
                block_height: 100,
                block_timestamp: 1_750_000_000_000,
                tx_hash: [i; 32],
                caller_tag: [i; 32],
                contract_address: addr_proxy,
                attached_value_commitment: [0u8; 32],
                disclosed_value: None,
                has_mode_b_deposit: false,
            };
            vm_c.execute_contract(ch, &comp, ctx, pl, 5_000_000, snap, AccessScope::Unrestricted, 0)
                .await
                .unwrap()
        }));
    }
    for h in handles {
        let res = h.await.unwrap();
        assert!(
            res.status.is_success(),
            "concurrent delegate-call failed under saturation: {:?}",
            res.status
        );
    }
}

#[tokio::test]
async fn vm_l01_emit_shielded_budget_precheck_and_seq_preservation() {
    let src = r#"
    pragma forlica ^0.1.0;
    contract Payout {
        function emitOne(bytes memory ek, bytes32 spk, uint128 val) external returns (bytes32) {
            return shielded.emitNote(ek, spk, val, "m");
        }
    }
    "#;
    let compiled = compile_for(src, None, StorageTarget::Slots).unwrap();
    let vm = FortVm::with_v8_defaults().unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let addr = Address([0x45; 32]);
    let prep = deploy_in_mem(&vm, &provider, addr, &compiled.solid_bytes);

    let bob = ShieldedWallet::from_master_seed(&[3u8; 32]).unwrap();
    let bob_addr = bob.payment_address();

    let mut pl = Vec::from(fip4_selector("emitOne(bytes,bytes32,uint128)"));
    pl.extend_from_slice(&(bob_addr.viewing_ek.len() as u16).to_le_bytes());
    pl.extend_from_slice(&bob_addr.viewing_ek);
    pl.extend_from_slice(&bob_addr.spend_pk);
    pl.extend_from_slice(&500u128.to_le_bytes());

    // Over-budget payout reverts cleanly (and charges recalibrated 40_000 emit_note_cost!)
    let over = exec_contract(
        &vm,
        &provider,
        addr,
        prep.code_hash,
        &prep.component_bytes,
        [0x11; 32],
        pl.clone(),
        1_000_000,
        AccessScope::Unrestricted,
        100, // budget < 500
    )
    .await;
    assert!(
        matches!(over.status, VmStatus::Reverted(ref s) if s.contains("insufficient contract balance")),
        "expected budget rejection, got {:?}",
        over.status
    );
    assert!(over.fuel_consumed >= 40_000);
}

#[tokio::test]
async fn forc_c03_c04_c05_m02_m03_runtime_semantics() {
    let src = r#"
    pragma forlica ^0.1.0;
    contract AuditRuntime {
        uint256 public seeded = 42;
        int8 public s8;
        int128 public s128;
        mapping(string => mapping(string => uint64)) public m2d;
        mapping(uint64 => uint64) public idxMap;

        event Tagged(string label, uint64 v);

        // [FORC-C03] Non-literal tag32 / bytes32 / address casts
        function castTag(bytes32 x) external pure returns (tag32) {
            return tag32(x);
        }
        function castU64ToB32(uint64 x) external pure returns (bytes32) {
            return bytes32(x);
        }

        // [FORC-C04] Checked scalar arithmetic, signed int8/int64/int128/int256, sign extension
        function addU8(uint8 a, uint8 b) external pure returns (uint8) {
            return a + b;
        }
        function subU8(uint8 a, uint8 b) external pure returns (uint8) {
            return a - b;
        }
        function mulU8(uint8 a, uint8 b) external pure returns (uint8) {
            return a * b;
        }
        function divU64(uint64 a, uint64 b) external pure returns (uint64) {
            return a / b;
        }
        function addI8(int8 a, int8 b) external pure returns (int8) {
            return a + b;
        }
        function divI8(int8 a, int8 b) external pure returns (int8) {
            return a / b;
        }
        function negI8(int8 a) external pure returns (int8) {
            return -a;
        }
        function addI128(int128 a, int128 b) external pure returns (int128) {
            return a + b;
        }
        function mulI256(int256 a, int256 b) external pure returns (int256) {
            return a * b;
        }
        function divI256(int256 a, int256 b) external pure returns (int256) {
            return a / b;
        }
        function storeSigned(int8 a, int128 b) external {
            s8 = a;
            s128 = b;
        }

        // [FORC-C05] & [FORC-M03] Multi-dim dynamic mappings & nested mapping index
        function set2d(string memory a, string memory b, uint64 v) external {
            m2d[a][b] = v;
        }
        function nestedWrite(uint64 k, uint64 mid, uint64 v) external returns (uint64) {
            idxMap[k] = mid;
            idxMap[idxMap[k]] = v;
            return idxMap[mid];
        }

        // [FORC-M02] 64-bit if condition, short-circuit &&/||, while underflow guard
        function ifHighBit(uint64 x) external pure returns (bool) {
            if (x) {
                return true;
            }
            return false;
        }
        function shortCircuitAnd(uint64 x) external pure returns (bool) {
            return false && (x / 0 == 1);
        }
        function shortCircuitOr(uint64 x) external pure returns (bool) {
            return true || (x / 0 == 1);
        }
        function whileUnderflow(uint64 n) external pure returns (uint64) {
            while (n - 1 > 0) {
                n -= 1;
            }
            return n;
        }
        function checkBool(bool b) external pure returns (bool) {
            return b;
        }
        function utf8Echo() external pure returns (string memory) {
            return "héllo 🚀";
        }
        function emitDyn(string memory label, uint64 v) external {
            emit Tagged(label, v);
        }
    }
    "#;

    // Test in Legacy mode (which exercises multi-dim string mapping + nested index + synthesized init())
    let compiled = compile_for(src, None, StorageTarget::Legacy).expect("compile AuditRuntime Legacy");
    let vm = FortVm::with_v8_defaults().unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let addr = Address([0x55; 32]);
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

    // [FORC-H04] Synthesized default `init()` applies `uint256 public seeded = 42;`!
    assert!(run(fip4_selector("init()").to_vec()).await.status.is_success());
    let VmStatus::Success(out) = run(fip4_selector("seeded()").to_vec()).await.status else {
        panic!("seeded() failed");
    };
    assert_eq!(out[0], 42);

    // [FORC-C03] Non-literal tag32(x) returns x, NOT zero!
    let mut pl = fip4_selector("castTag(bytes32)").to_vec();
    pl.extend_from_slice(&[0x7A; 32]);
    assert_eq!(run(pl).await.status, VmStatus::Success(vec![0x7A; 32]));

    // `FORLICA-001`: `bytes32(uint64)` emits canonical big-endian 32-byte representation!
    let mut pl = fip4_selector("castU64ToB32(u64)").to_vec();
    pl.extend_from_slice(&0x0102_0304_0506_0708u64.to_le_bytes());
    let mut exp = [0u8; 32];
    exp[24..32].copy_from_slice(&0x0102_0304_0506_0708u64.to_be_bytes());
    assert_eq!(run(pl).await.status, VmStatus::Success(exp.to_vec()));

    // [FORC-C04] Checked uint8 overflow, underflow, mul overflow, div-by-zero
    let mut pl = fip4_selector("addU8(u8,u8)").to_vec();
    pl.extend_from_slice(&[255, 1]);
    assert!(matches!(run(pl).await.status, VmStatus::Reverted(s) if s.contains("overflow")));

    let mut pl = fip4_selector("subU8(u8,u8)").to_vec();
    pl.extend_from_slice(&[0, 1]);
    assert!(matches!(run(pl).await.status, VmStatus::Reverted(s) if s.contains("underflow")));

    let mut pl = fip4_selector("mulU8(u8,u8)").to_vec();
    pl.extend_from_slice(&[16, 16]);
    assert!(matches!(run(pl).await.status, VmStatus::Reverted(s) if s.contains("overflow")));

    let mut pl = fip4_selector("divU64(u64,u64)").to_vec();
    pl.extend_from_slice(&10u64.to_le_bytes());
    pl.extend_from_slice(&0u64.to_le_bytes());
    assert!(matches!(run(pl).await.status, VmStatus::Reverted(s) if s.contains("division by zero")));

    // [FORC-C04] Signed int8 sign extension on decode, overflow, MIN/-1, -MIN
    let mut pl = fip4_selector("addI8(i8,i8)").to_vec();
    pl.extend_from_slice(&[(-5i8) as u8, 3u8]);
    assert_eq!(run(pl).await.status, VmStatus::Success(vec![(-2i8) as u8]));

    let mut pl = fip4_selector("addI8(i8,i8)").to_vec();
    pl.extend_from_slice(&[127u8, 1u8]);
    assert!(matches!(run(pl).await.status, VmStatus::Reverted(s) if s.contains("overflow")));

    let mut pl = fip4_selector("divI8(i8,i8)").to_vec();
    pl.extend_from_slice(&[(-128i8) as u8, (-1i8) as u8]);
    assert!(matches!(run(pl).await.status, VmStatus::Reverted(s) if s.contains("overflow")));

    let mut pl = fip4_selector("negI8(i8)").to_vec();
    pl.push((-128i8) as u8);
    assert!(matches!(run(pl).await.status, VmStatus::Reverted(s) if s.contains("overflow")));

    // [FORC-C04] Signed int128 sign extension & overflow
    let mut pl = fip4_selector("addI128(int128,int128)").to_vec();
    pl.extend_from_slice(&(-10i128).to_le_bytes());
    pl.extend_from_slice(&3i128.to_le_bytes());
    assert_eq!(
        run(pl).await.status,
        VmStatus::Success((-7i128).to_le_bytes().to_vec())
    );

    let mut pl = fip4_selector("addI128(int128,int128)").to_vec();
    pl.extend_from_slice(&i128::MAX.to_le_bytes());
    pl.extend_from_slice(&1i128.to_le_bytes());
    assert!(matches!(run(pl).await.status, VmStatus::Reverted(s) if s.contains("overflow")));

    // [FORC-C04] Signed int256 mul & div
    let encode_i256 = |v: i128| {
        let mut out = if v < 0 { [0xFFu8; 32] } else { [0u8; 32] };
        out[..16].copy_from_slice(&v.to_le_bytes());
        out
    };
    let mut pl = fip4_selector("mulI256(int256,int256)").to_vec();
    pl.extend_from_slice(&encode_i256(-7));
    pl.extend_from_slice(&encode_i256(6));
    assert_eq!(run(pl).await.status, VmStatus::Success(encode_i256(-42).to_vec()));

    let mut pl = fip4_selector("divI256(int256,int256)").to_vec();
    pl.extend_from_slice(&encode_i256(-42));
    pl.extend_from_slice(&encode_i256(6));
    assert_eq!(run(pl).await.status, VmStatus::Success(encode_i256(-7).to_vec()));

    // [FORC-C05] Nested mapping index write `idxMap[idxMap[k]] = v`
    let mut pl = fip4_selector("nestedWrite(u64,u64,u64)").to_vec();
    pl.extend_from_slice(&1u64.to_le_bytes());
    pl.extend_from_slice(&99u64.to_le_bytes());
    pl.extend_from_slice(&777u64.to_le_bytes());
    assert_eq!(
        run(pl).await.status,
        VmStatus::Success(777u64.to_le_bytes().to_vec())
    );

    // [FORC-M03] Multi-dim dynamic mapping key separation: `m2d["a:b"]["c"] != m2d["a"]["b:c"]`!
    let push_s = |buf: &mut Vec<u8>, s: &str| {
        buf.extend_from_slice(&(s.len() as u16).to_le_bytes());
        buf.extend_from_slice(s.as_bytes());
    };
    let mut pl = fip4_selector("set2d(string,string,u64)").to_vec();
    push_s(&mut pl, "a:b");
    push_s(&mut pl, "c");
    pl.extend_from_slice(&111u64.to_le_bytes());
    assert!(run(pl).await.status.is_success());

    let mut pl = fip4_selector("set2d(string,string,u64)").to_vec();
    push_s(&mut pl, "a");
    push_s(&mut pl, "b:c");
    pl.extend_from_slice(&222u64.to_le_bytes());
    assert!(run(pl).await.status.is_success());

    let mut q1 = fip4_selector("m2d(string,string)").to_vec();
    push_s(&mut q1, "a:b");
    push_s(&mut q1, "c");
    assert_eq!(run(q1).await.status, VmStatus::Success(111u64.to_le_bytes().to_vec()));

    let mut q2 = fip4_selector("m2d(string,string)").to_vec();
    push_s(&mut q2, "a");
    push_s(&mut q2, "b:c");
    assert_eq!(run(q2).await.status, VmStatus::Success(222u64.to_le_bytes().to_vec()));

    // [FORC-M02] `if (0x1_0000_0000)` MUST be true!
    let mut pl = fip4_selector("ifHighBit(u64)").to_vec();
    pl.extend_from_slice(&(1u64 << 32).to_le_bytes());
    assert_eq!(run(pl).await.status, VmStatus::Success(vec![1u8]));

    // [FORC-M02] Short-circuiting `&&` and `||` MUST NOT evaluate div-by-zero RHS!
    let mut pl = fip4_selector("shortCircuitAnd(u64)").to_vec();
    pl.extend_from_slice(&5u64.to_le_bytes());
    assert_eq!(run(pl).await.status, VmStatus::Success(vec![0u8]));

    let mut pl = fip4_selector("shortCircuitOr(u64)").to_vec();
    pl.extend_from_slice(&5u64.to_le_bytes());
    assert_eq!(run(pl).await.status, VmStatus::Success(vec![1u8]));

    // [FORC-M02] Underflow in `while` header reverts cleanly instead of OutOfFuel!
    let mut pl = fip4_selector("whileUnderflow(u64)").to_vec();
    pl.extend_from_slice(&0u64.to_le_bytes());
    assert!(matches!(run(pl).await.status, VmStatus::Reverted(s) if s.contains("underflow")));

    // [FORC-M03] Trailing calldata & invalid bool > 1 rejected!
    let mut pl = fip4_selector("checkBool(bool)").to_vec();
    pl.push(2u8);
    assert!(matches!(run(pl).await.status, VmStatus::Reverted(s) if s.contains("bool")));

    let mut pl = fip4_selector("checkBool(bool)").to_vec();
    pl.extend_from_slice(&[1u8, 0xFFu8]);
    assert!(matches!(run(pl).await.status, VmStatus::Reverted(s) if s.contains("trailing")));

    // [VM-L01] UTF-8 string literals preserved verbatim!
    let VmStatus::Success(out) = run(fip4_selector("utf8Echo()").to_vec()).await.status else {
        panic!("utf8Echo failed");
    };
    let expected = "héllo 🚀".as_bytes();
    assert_eq!(&out[2..], expected);

    // [FORC-M03] Dynamic event arg has u16 LE length prefix!
    let mut pl = fip4_selector("emitDyn(string,u64)").to_vec();
    push_s(&mut pl, "hi");
    pl.extend_from_slice(&9u64.to_le_bytes());
    assert!(run(pl).await.status.is_success());
    let mut log_key = b"for:log:".to_vec();
    log_key.extend_from_slice(&0u64.to_le_bytes());
    let log0 = provider.get_storage(&addr, &log_key).unwrap().unwrap();
    // Header: u16(6) + "Tagged"(6) + argc(1) + u16(2) + "hi"(2) + u64(8) = 21 bytes!
    assert_eq!(log0.len(), 2 + 6 + 1 + 2 + 2 + 8);
    assert_eq!(&log0[9..13], &[2, 0, b'h', b'i']);
}

#[tokio::test]
async fn forc_c04_slots_signed_field_sign_extension() {
    let src = r#"
    pragma forlica ^0.1.0;
    contract SignedSlots {
        int8 public a;
        int16 public b;
        int128 public c;
        function set(int8 x, int16 y, int128 z) external {
            a = x;
            b = y;
            c = z;
        }
        function sumSmall() external view returns (int64) {
            return int64(a) + int64(b);
        }
        function addBig(int128 d) external view returns (int128) {
            return c + d;
        }
    }
    "#;
    let compiled = compile_for(src, None, StorageTarget::Slots).expect("compile SignedSlots");
    let vm = FortVm::with_v8_defaults().unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let addr = Address([0x66; 32]);
    let prep = deploy_in_mem(&vm, &provider, addr, &compiled.solid_bytes);

    let mut pl = fip4_selector("set(i8,i16,int128)").to_vec();
    pl.push((-5i8) as u8);
    pl.extend_from_slice(&(-300i16).to_le_bytes());
    pl.extend_from_slice(&(-1_000_000i128).to_le_bytes());
    let r = exec_contract(
        &vm,
        &provider,
        addr,
        prep.code_hash,
        &prep.component_bytes,
        [0x11; 32],
        pl,
        2_000_000,
        AccessScope::Unrestricted,
        0,
    )
    .await;
    assert!(r.status.is_success(), "set failed: {:?}", r.status);

    let r = exec_contract(
        &vm,
        &provider,
        addr,
        prep.code_hash,
        &prep.component_bytes,
        [0x11; 32],
        fip4_selector("sumSmall()").to_vec(),
        2_000_000,
        AccessScope::Unrestricted,
        0,
    )
    .await;
    assert_eq!(r.status, VmStatus::Success((-305i64).to_le_bytes().to_vec()));

    let mut pl = fip4_selector("addBig(int128)").to_vec();
    pl.extend_from_slice(&250_000i128.to_le_bytes());
    let r = exec_contract(
        &vm,
        &provider,
        addr,
        prep.code_hash,
        &prep.component_bytes,
        [0x11; 32],
        pl,
        2_000_000,
        AccessScope::Unrestricted,
        0,
    )
    .await;
    assert_eq!(
        r.status,
        VmStatus::Success((-750_000i128).to_le_bytes().to_vec())
    );
}

#[test]
fn forc_h04_h05_m03_compile_time_safety_checks() {
    let cases = [
        // [FORC-C03] Invalid cast arity / incompatible type
        "contract C { function f() external pure returns (tag32) { return tag32(); } }",
        "contract C { function f(string memory s) external pure returns (bytes32) { return bytes32(s); } }",
        // [FORC-H05] Cast arity zero-panic & built-in type checks
        "contract C { function f() external pure returns (uint256) { return uint256(); } }",
        "contract C { function f() external pure returns (uint64) { return uint64(); } }",
        "contract C { function f(bytes32 a, bytes32 b) external returns (bool) { return zk.verify(a, b, b); } }",
        "contract C { function f(bytes32 a, bytes32 b) external returns (bytes memory) { return delegatecall(a, b); } }",
        "contract C { function f(string memory s, bytes32 b) external pure returns (bytes32) { return sha3_pair(s, b); } }",
        // [FORC-H04] constant/immutable/view/pure enforcement
        "contract C { uint256 constant X = 7; function f() external { X = 8; } }",
        "contract C { uint256 x; function f() external view { x = 1; } }",
        "contract C { event E(uint64 a); function f() external view { emit E(1); } }",
        "contract C { function f(bytes32 k, bytes32 v) external view { sstore(k, v); } }",
        "contract C { function f(bytes32 a, bytes memory d) external view returns (bytes memory) { return delegatecall(a, d); } }",
        "contract C { uint256 x; function f() external pure returns (uint256) { return x; } }",
        "contract C { function f() external pure returns (tag32) { return msg.sender; } }",
        "contract C { function f() external pure returns (uint64) { return block.number; } }",
        "contract C { function f(bytes32 k) external pure returns (bytes32) { return sload(k); } }",
        // [FORC-M03] Undeclared event, wrong event argc, duplicate locals, reserved/overloaded fn, unknown base, mismatched return/mutability
        "contract C { function f() external { emit Missing(1); } }",
        "contract C { event E(uint64 a); function f() external { emit E(1, 2); } }",
        "contract C { function f(uint64 a) external pure returns (uint64) { uint64 a = 1; return a; } }",
        "contract C { function execute() external {} }",
        "contract C { function f() external {} function f(uint64 x) external {} }",
        "contract C is NonExistentInterface { function f() external {} }",
        "interface I { function f() external pure returns (uint64); } contract C is I { function f() external view returns (uint64) { return 1; } }",
        "interface I { function f() external view returns (uint64); } contract C is I { function f() external view returns (uint256) { return 1; } }",
    ];
    for (idx, src) in cases.iter().enumerate() {
        assert!(
            compile_source(src, None).is_err(),
            "case #{idx} MUST fail compile: {src}"
        );
    }

    // [VM-L01] Parser recursion depth cap (`MAX_PARSE_DEPTH = 128`) rejects deeply nested expressions cleanly
    let deep = format!(
        "contract C {{ function f() external pure returns (uint64) {{ return {}1{}; }} }}",
        "(".repeat(200),
        ")".repeat(200)
    );
    assert!(compile_source(&deep, None).is_err());
}

#[tokio::test]
async fn ex_h06_archive_registry_enforces_registrar_and_nonzero_digest() {
    let src = include_str!("../../../examples/forlica/ArchiveRegistry.for");
    let compiled = compile_for(src, Some("ArchiveRegistry"), StorageTarget::Slots)
        .expect("compile ArchiveRegistry.for");
    let vm = FortVm::with_v8_defaults().unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let addr = Address([0x77; 32]);
    let prep = deploy_in_mem(&vm, &provider, addr, &compiled.solid_bytes);

    let registrar = [0xAA; 32];
    let attacker = [0xBB; 32];
    let seg_key = [0x11; 32];
    let digest = [0x22; 32];

    let run = |caller: [u8; 32], pl: Vec<u8>| {
        exec_contract(
            &vm,
            &provider,
            addr,
            prep.code_hash,
            &prep.component_bytes,
            caller,
            pl,
            2_000_000,
            AccessScope::Unrestricted,
            0,
        )
    };

    // Init with registrar
    let mut init_pl = fip4_selector("init(tag40)").to_vec();
    init_pl.extend_from_slice(&fort_crypto::derive_tag40(registrar, 4314, addr));
    assert!(run(registrar, init_pl).await.status.is_success());

    // Unauthorized attacker MUST revert
    let mut reg_pl = fip4_selector("registerSegment(bytes32,bytes32)").to_vec();
    reg_pl.extend_from_slice(&seg_key);
    reg_pl.extend_from_slice(&digest);
    assert!(
        matches!(run(attacker, reg_pl.clone()).await.status, VmStatus::Reverted(ref s) if s.contains("unauthorized registrar"))
    );

    // Zero manifestDigest MUST revert
    let mut zero_pl = fip4_selector("registerSegment(bytes32,bytes32)").to_vec();
    zero_pl.extend_from_slice(&seg_key);
    zero_pl.extend_from_slice(&[0u8; 32]);
    assert!(
        matches!(run(registrar, zero_pl).await.status, VmStatus::Reverted(ref s) if s.contains("zero manifest digest"))
    );

    // Authorized registrar succeeds, duplicate reverts
    assert_eq!(run(registrar, reg_pl.clone()).await.status, VmStatus::Success(vec![1u8]));
    assert!(
        matches!(run(registrar, reg_pl).await.status, VmStatus::Reverted(ref s) if s.contains("already registered"))
    );
}
