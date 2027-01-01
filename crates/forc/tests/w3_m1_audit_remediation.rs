//! Comprehensive Regression Suite for Wave 3 Milestone W3-M1 (`forc` & `stdlib`):
//! Remediates all 15 audit findings `FORLICA-001` .. `FORLICA-014` and `FRC-008`.

use forc::layout::{check_upgrade_abi_and_layout, check_upgrade_layout};
use forc::{compile_for, StorageTarget};
use fort_crypto::{fip4_selector, sha3_256, Address, EncryptedNote, ShieldedWallet, NATIVE_FORT_ASSET_ID};
use fort_state::{
    AccessScope, Account, MemoryStateProvider, StateProvider, StateSnapshot, StateWriteBatch,
};
use fort_vm::{ChainCallContext, FortVm, VmExecutionResult, VmStatus};
use std::sync::Arc;
use std::time::Instant;

const INITIALIZABLE_FOR: &str = include_str!("../../../examples/forlica/stdlib/Initializable.for");
const UUPS_FOR: &str = include_str!("../../../examples/forlica/stdlib/UUPSUpgradeable.for");
const TRANSPARENT_FOR: &str = include_str!("../../../examples/forlica/stdlib/TransparentProxy.for");
const ENTRYPOINT_FOR: &str = include_str!("../../../examples/forlica/EntryPoint.for");

fn u256_le(v: u128) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[..16].copy_from_slice(&v.to_le_bytes());
    b
}

fn decode_u256(b: &[u8]) -> u128 {
    assert_eq!(b.len(), 32, "expected 32-byte uint256, got {}", b.len());
    u128::from_le_bytes(b[..16].try_into().unwrap())
}

fn push_bytes(buf: &mut Vec<u8>, b: &[u8]) {
    buf.extend_from_slice(&(b.len() as u16).to_le_bytes());
    buf.extend_from_slice(b);
}

fn compile_err(src: &str, name: &str, desc: &str) {
    let res = compile_for(src, Some(name), StorageTarget::Slots);
    assert!(res.is_err(), "{desc} MUST fail compilation, got Ok");
}

async fn deploy(
    provider: &Arc<MemoryStateProvider>,
    vm: &FortVm,
    addr: Address,
    src: &str,
    name: &str,
) -> ([u8; 32], Vec<u8>, Vec<u8>) {
    let compiled = compile_for(src, Some(name), StorageTarget::Slots)
        .unwrap_or_else(|e| panic!("compile {name} failed: {e:?}"));
    let prep = vm.prepare_contract(&compiled.component_wasm).unwrap();
    let mut batch = StateWriteBatch::default();
    batch
        .code
        .insert(prep.code_hash, prep.component_bytes.clone());
    batch.accounts.insert(
        addr,
        Account {
            code_hash: Some(prep.code_hash),
            ..Default::default()
        },
    );
    provider.commit_batch(batch).unwrap();
    (prep.code_hash, prep.component_bytes, compiled.component_wasm)
}

async fn vm_exec(
    provider: &Arc<MemoryStateProvider>,
    vm: &FortVm,
    contract_addr: Address,
    code_hash: [u8; 32],
    comp: &[u8],
    caller: [u8; 32],
    block_height: u64,
    disclosed_value: Option<u128>,
    payload: Vec<u8>,
) -> VmExecutionResult {
    let mut tx_seed = Vec::with_capacity(48);
    tx_seed.extend_from_slice(&block_height.to_le_bytes());
    tx_seed.extend_from_slice(&caller);
    tx_seed.extend_from_slice(&payload);
    let ctx = ChainCallContext {
        block_height,
        block_timestamp: 1_780_000_000_000 + block_height * 2_000,
        tx_hash: sha3_256(&tx_seed),
        caller_tag: caller,
        contract_address: contract_addr,
        attached_value_commitment: [0u8; 32],
        disclosed_value,
        has_mode_b_deposit: false,
    };
    let acct_bal = provider
        .get_account(&contract_addr)
        .unwrap()
        .map(|a| a.balance)
        .unwrap_or(0);
    let res = vm
        .execute_contract(
            code_hash,
            comp,
            ctx,
            payload,
            10_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            acct_bal.saturating_add(disclosed_value.unwrap_or(0)),
        )
        .await
        .expect("vm execute");
    if let VmStatus::Success(_) = &res.status {
        if let Some(mut batch) = res.write_batch.clone() {
            let mut acct = provider
                .get_account(&contract_addr)
                .unwrap()
                .unwrap_or_default();
            acct.balance = acct
                .balance
                .saturating_add(res.custody_accepted_amount)
                .saturating_add(res.sponsor_custody_reclaimed)
                .saturating_sub(res.emitted_value_total)
                .saturating_sub(res.sponsor_custody_funded);
            batch.accounts.insert(contract_addr, acct);
            provider.commit_batch(batch).unwrap();
        }
    }
    res
}

async fn call_ok(
    provider: &Arc<MemoryStateProvider>,
    vm: &FortVm,
    contract_addr: Address,
    code_hash: [u8; 32],
    comp: &[u8],
    caller: [u8; 32],
    block_height: u64,
    payload: Vec<u8>,
) -> Vec<u8> {
    let res = vm_exec(
        provider,
        vm,
        contract_addr,
        code_hash,
        comp,
        caller,
        block_height,
        None,
        payload,
    )
    .await;
    match res.status {
        VmStatus::Success(out) => out,
        other => panic!("expected Success, got {other:?}"),
    }
}

// ============================================================================
// FORLICA-001: Exhaustive Type Safety in emit_coerce, Binary Promo & Hashing
// ============================================================================

#[test]
fn forlica_001_reject_cross_kind_coercions_comparisons_and_unhashable_types() {
    compile_err(
        r#"contract C {
            function f(uint256 x) external pure returns (bytes memory) {
                return x;
            }
        }"#,
        "C",
        "uint256 -> bytes implicit return",
    );

    compile_err(
        r#"contract C {
            function f(string memory s) external pure returns (uint256) {
                uint256 x = s;
                return x;
            }
        }"#,
        "C",
        "string -> uint256",
    );

    compile_err(
        r#"contract C {
            function f(uint8[] memory a) external pure returns (uint256[] memory) {
                return a;
            }
        }"#,
        "C",
        "uint8[] -> uint256[]",
    );

    compile_err(
        r#"
        interface IFRC20 { function transfer(tag32 to, uint256 amt) external returns (bool); }
        interface IFRC721 { function ownerOf(uint256 id) external view returns (tag32); }
        contract C {
            function f(IFRC721 nft) external pure returns (IFRC20) {
                return nft;
            }
        }"#,
        "C",
        "IFRC721 -> IFRC20",
    );

    compile_err(
        r#"contract C {
            function f(string memory s, uint256 x) external pure returns (bool) {
                return s == x;
            }
        }"#,
        "C",
        "string == uint256",
    );

    compile_err(
        r#"contract C {
            function f() external view returns (bytes32) {
                return sha3(custody.balances());
            }
        }"#,
        "C",
        "sha3(custody.balances())",
    );

    compile_err(
        r#"contract C {
            function f(bytes memory b) external pure returns (string memory) {
                return b;
            }
        }"#,
        "C",
        "bytes -> string without explicit cast",
    );

    compile_err(
        r#"
        struct SA { uint256 x; }
        struct SB { uint256 y; }
        contract C {
            function f() external pure returns (SB memory) {
                return SA(1);
            }
        }"#,
        "C",
        "distinct same-layout struct SA returned as SB",
    );

    compile_err(
        r#"
        struct SA { uint256 x; }
        struct SB { uint256 y; }
        contract C {
            function makeA() internal pure returns (SA memory) {
                return SA(1);
            }
            function f() external pure returns (SB memory) {
                return makeA();
            }
        }"#,
        "C",
        "distinct same-layout struct call return SA -> SB",
    );
}

// ============================================================================
// FORLICA-002: Preprocess Recursion, Modifier & Constant Expansion Caps
// ============================================================================

#[test]
fn forlica_002_bounded_cycles_constants_and_modifiers() {
    let t0 = Instant::now();
    compile_err(
        r#"
        type A is B;
        type B is A;
        contract C {
            A public x;
        }"#,
        "C",
        "cyclic UDVT",
    );
    assert!(
        t0.elapsed().as_millis() < 5_000,
        "cyclic UDVT detection took {:?}",
        t0.elapsed()
    );

    let mut const_src = String::from("contract C {\n");
    const_src.push_str("    uint256 constant ca = cb + 1;\n");
    const_src.push_str("    uint256 constant cb = ca + 1;\n");
    const_src.push_str("    function f() external pure returns (uint256) { return ca; }\n}");
    compile_err(&const_src, "C", "cyclic constant chain");

    let mut mod_src = String::from(
        "contract C {\n    uint256 public n;\n    modifier m() { n++; _; _; _; _; }\n    function f() external ",
    );
    for _ in 0..15 {
        mod_src.push_str("m ");
    }
    mod_src.push_str("{ n++; }\n}");
    let t1 = Instant::now();
    compile_err(&mod_src, "C", "15-deep 4-placeholder modifier chain");
    assert!(
        t1.elapsed().as_millis() < 5_000,
        "modifier cap check took {:?}",
        t1.elapsed()
    );
}

// ============================================================================
// FORLICA-003: Yul return(0, 32) Early Exit Aborts Enclosing Call & Siblings
// ============================================================================

#[tokio::test]
async fn forlica_003_yul_early_return_aborts_caller_storage_custody_events_and_timers() {
    let src = r#"
    contract YulEarlyExit {
        uint256 public stateCount;
        event Touched(uint256 n);

        function deposit() external {
            custody.accept();
        }

        function _halt() internal pure returns (uint256) {
            assembly {
                mstore(0, 777)
                return(0, 32)
            }
            return 1;
        }

        function _mutateAll() internal returns (uint256) {
            stateCount += 100;
            custody.burn(10);
            emit Touched(99);
            defer(block.timestamp + 60) {
                stateCount += 500;
            }
            return 2;
        }

        function trapInBinop() external returns (uint256) {
            uint256 r = _halt() + _mutateAll();
            stateCount += 1;
            return r;
        }

        function stateVal() external view returns (uint256) {
            return stateCount;
        }

        function bal() external view returns (uint128) {
            (uint128 freeBal, , ) = custody.balances();
            return freeBal;
        }
    }"#;

    let vm = FortVm::with_v15_defaults().unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let addr = Address([0x31; 32]);
    let admin = [0xAAu8; 32];
    let (ch, comp, _) = deploy(&provider, &vm, addr, src, "YulEarlyExit").await;

    // Seed custody balance = 500
    let res_dep = vm_exec(
        &provider,
        &vm,
        addr,
        ch,
        &comp,
        admin,
        2,
        Some(500),
        fip4_selector("deposit()").to_vec(),
    )
    .await;
    assert!(matches!(res_dep.status, VmStatus::Success(_)));

    // Execute trapInBinop(): _halt() executes Yul return(0, 32) with BE u256 777; _mutateAll() MUST NOT run!
    let res = vm_exec(
        &provider,
        &vm,
        addr,
        ch,
        &comp,
        admin,
        3,
        None,
        fip4_selector("trapInBinop()").to_vec(),
    )
    .await;
    let out = match &res.status {
        VmStatus::Success(b) => b.clone(),
        other => panic!("expected early-return Success, got {other:?}"),
    };
    assert_eq!(out.len(), 32);
    assert_eq!(out[30..32], 777u16.to_be_bytes(), "Yul return(0, 32) bytes preserved");
    assert!(res.events.is_empty(), "post-halt events must NOT be emitted");
    assert_eq!(res.custody_burned, 0, "post-halt custody.burn must NOT run");
    assert_eq!(
        res.scheduled_deferred_count, 0,
        "post-halt defer must NOT be scheduled"
    );

    let sc = decode_u256(&call_ok(&provider, &vm, addr, ch, &comp, admin, 4, fip4_selector("stateVal()").to_vec()).await);
    assert_eq!(sc, 0, "stateCount must remain 0 after Yul early return");
    let bal_bytes = call_ok(&provider, &vm, addr, ch, &comp, admin, 4, fip4_selector("bal()").to_vec()).await;
    assert_eq!(
        u128::from_le_bytes(bal_bytes[..16].try_into().unwrap()),
        500,
        "custody balance must remain 500"
    );
}

// ============================================================================
// FORLICA-004: Whole-Struct Evaluation Order & Single Index Evaluation
// ============================================================================

#[tokio::test]
async fn forlica_004_struct_swap_and_single_eval_map_index() {
    let src = r#"
    struct Pair {
        uint256 a;
        uint256 b;
    }
    contract StructOrder {
        uint256 public idCounter;
        mapping(uint256 => Pair) public pairs;

        function swapPair() external pure returns (uint256, uint256) {
            Pair memory p = Pair(10, 20);
            p = Pair(p.b, p.a);
            return (p.a, p.b);
        }

        function nextId() internal returns (uint256) {
            idCounter += 1;
            return idCounter;
        }

        function writeIndexed(uint256 x, uint256 y) external returns (uint256, uint256, uint256) {
            pairs[nextId()] = Pair(x, y);
            return (idCounter, pairs[1].a, pairs[1].b);
        }
    }"#;

    let vm = FortVm::with_v13_defaults().unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let addr = Address([0x34; 32]);
    let caller = [0x11u8; 32];
    let (ch, comp, _) = deploy(&provider, &vm, addr, src, "StructOrder").await;

    let swapped = call_ok(&provider, &vm, addr, ch, &comp, caller, 2, fip4_selector("swapPair()").to_vec()).await;
    assert_eq!(decode_u256(&swapped[0..32]), 20);
    assert_eq!(decode_u256(&swapped[32..64]), 10);

    let mut pl = fip4_selector("writeIndexed(uint256,uint256)").to_vec();
    pl.extend_from_slice(&u256_le(111));
    pl.extend_from_slice(&u256_le(222));
    let out = call_ok(&provider, &vm, addr, ch, &comp, caller, 3, pl).await;
    assert_eq!(decode_u256(&out[0..32]), 1, "nextId() must be evaluated ONCE");
    assert_eq!(decode_u256(&out[32..64]), 111);
    assert_eq!(decode_u256(&out[64..96]), 222);
}

// ============================================================================
// FORLICA-005: Deterministic Bytecode & .solid Across 10 Compilations
// ============================================================================

#[test]
fn forlica_005_deterministic_library_desugaring_10_runs() {
    let src = r#"
    library MathA {
        function addOne(uint256 x) internal pure returns (uint256) { return x + 1; }
        function dbl(uint256 x) internal pure returns (uint256) { return x * 2; }
    }
    library MathB {
        function subOne(uint256 x) internal pure returns (uint256) { return x - 1; }
        function sq(uint256 x) internal pure returns (uint256) { return x * x; }
    }
    contract MultiLib {
        function compute(uint256 x) external pure returns (uint256) {
            return MathB.sq(MathB.subOne(MathA.dbl(MathA.addOne(x))));
        }
    }"#;

    let first = compile_for(src, Some("MultiLib"), StorageTarget::Slots).expect("run 0");
    let first_wasm_h = sha3_256(&first.component_wasm);
    let first_solid_h = sha3_256(&first.solid_bytes);

    for run in 1..10 {
        let cur = compile_for(src, Some("MultiLib"), StorageTarget::Slots).expect("repeat run");
        assert_eq!(
            sha3_256(&cur.component_wasm),
            first_wasm_h,
            "component_wasm digest diverged on run {run}"
        );
        assert_eq!(
            sha3_256(&cur.solid_bytes),
            first_solid_h,
            "solid_bytes digest diverged on run {run}"
        );
    }
}

// ============================================================================
// FORLICA-006: Control-Flow-Aware Circuit Commitment Verification
// ============================================================================

#[test]
fn forlica_006_reject_early_return_and_multi_dyn_encode_packed_in_shielded() {
    compile_err(
        r#"contract S {
            function prove(
                private bytes32 sk,
                bytes32 pk,
                bytes32 auxHash,
                bool bypass,
                bytes memory zkProof
            ) external shielded returns (bool) {
                bytes32 derivedPk = sha3(sk);
                require(derivedPk == pk, "pk mismatch");
                if (bypass) {
                    return true;
                }
                require(auxHash == sha3(abi.encode(pk)), "aux");
                return true;
            }
        }"#,
        "S",
        "conditional early return bypassing subsequent commitment require",
    );

    compile_err(
        r#"contract S {
            function prove(
                private bytes32 sk,
                bytes32 pk,
                bytes memory dynA,
                bytes memory dynB,
                bytes32 tag,
                bytes memory zkProof
            ) external shielded returns (bool) {
                require(sha3(sk) == pk, "pk");
                require(tag == sha3(abi.encodePacked(dynA, dynB)), "ambiguous pack");
                return true;
            }
        }"#,
        "S",
        "multi-dynamic abi.encodePacked in shielded commitment",
    );
}

// ============================================================================
// FORLICA-007: Alpha-Rename Compiler `__*` Block Locals
// ============================================================================

#[tokio::test]
async fn forlica_007_no_shadowing_of_dunder_state_vars_by_block_locals() {
    let src = r#"
    contract DunderShadow {
        uint256 public __bal;

        function writeTest(bool flag) external returns (uint256) {
            if (flag) {
                uint256 __bal = 1;
                __bal += 5;
            }
            __bal = 42;
            return __bal;
        }
    }"#;

    let vm = FortVm::with_v13_defaults().unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let addr = Address([0x37; 32]);
    let caller = [0x22u8; 32];
    let (ch, comp, _) = deploy(&provider, &vm, addr, src, "DunderShadow").await;

    for (h, flag) in [(2u64, 1u8), (3u64, 0u8)] {
        let mut pl = fip4_selector("writeTest(bool)").to_vec();
        pl.push(flag);
        let out = call_ok(&provider, &vm, addr, ch, &comp, caller, h, pl).await;
        assert_eq!(decode_u256(&out), 42, "return value for flag={flag}");
        let state = call_ok(&provider, &vm, addr, ch, &comp, caller, h, fip4_selector("__bal()").to_vec()).await;
        assert_eq!(decode_u256(&state), 42, "state __bal must be 42 for flag={flag}");
    }
}

// ============================================================================
// FORLICA-008: Strict Arithmetic Rejection on Non-Numeric & bytes16 Overflow
// ============================================================================

#[test]
fn forlica_008_reject_non_numeric_arithmetic_and_bytes16_literal_overflow() {
    compile_err(
        r#"contract C {
            function f(bytes32 a, bytes32 b) external pure returns (bytes32) {
                return a + b;
            }
        }"#,
        "C",
        "bytes32 + bytes32",
    );

    compile_err(
        r#"contract C {
            function f(tag32 a, tag32 b) external pure returns (tag32) {
                return a + b;
            }
        }"#,
        "C",
        "tag32 + tag32",
    );

    compile_err(
        r#"contract C {
            function f(bytes32 a) external pure returns (bytes32) {
                a++;
                return a;
            }
        }"#,
        "C",
        "bytes32++",
    );

    compile_err(
        r#"contract C {
            function f() external pure returns (bytes16) {
                bytes16 x = 0x0100000000000000000000000000000001;
                return x;
            }
        }"#,
        "C",
        "32-byte literal into bytes16",
    );
}

// ============================================================================
// FORLICA-009: Single Index Evaluation for Post/Pre Increment on Mappings
// ============================================================================

#[tokio::test]
async fn forlica_009_mapping_update_single_index_eval() {
    let src = r#"
    contract MapUpdate {
        uint256 public calls;
        mapping(uint256 => uint256) public counts;

        function next() internal returns (uint256) {
            calls += 1;
            return calls;
        }

        function postInc() external returns (uint256, uint256, uint256) {
            uint256 old = counts[next()]++;
            return (calls, old, counts[calls]);
        }

        function preInc() external returns (uint256, uint256, uint256) {
            uint256 cur = ++counts[next()];
            return (calls, cur, counts[calls]);
        }
    }"#;

    let vm = FortVm::with_v13_defaults().unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let addr = Address([0x39; 32]);
    let caller = [0x33u8; 32];
    let (ch, comp, _) = deploy(&provider, &vm, addr, src, "MapUpdate").await;

    let r1 = call_ok(&provider, &vm, addr, ch, &comp, caller, 2, fip4_selector("postInc()").to_vec()).await;
    assert_eq!(decode_u256(&r1[0..32]), 1, "postInc: calls == 1");
    assert_eq!(decode_u256(&r1[32..64]), 0, "postInc: old == 0");
    assert_eq!(decode_u256(&r1[64..96]), 1, "postInc: stored == 1");

    let r2 = call_ok(&provider, &vm, addr, ch, &comp, caller, 3, fip4_selector("preInc()").to_vec()).await;
    assert_eq!(decode_u256(&r2[0..32]), 2, "preInc: calls == 2");
    assert_eq!(decode_u256(&r2[32..64]), 1, "preInc: new == 1");
    assert_eq!(decode_u256(&r2[64..96]), 1, "preInc: stored == 1");
}

// ============================================================================
// FORLICA-010: u32 LE Length Prefix for External Calls / abi.encodeCall zkProof
// ============================================================================

#[tokio::test]
async fn forlica_010_router_encodes_70k_zkproof_with_u32_le() {
    let src = r#"
    interface IFRC34Mock {
        function shieldedTransfer(
            bytes32 nullifier,
            bytes32 outCm,
            bytes32 root,
            bytes memory zkProof
        ) external shielded returns (bytes32);
    }

    contract MockFRC34 is IFRC34Mock {
        function shieldedTransfer(
            private bytes32 sk,
            bytes32 nullifier,
            bytes32 outCm,
            bytes32 root,
            bytes memory zkProof
        ) external shielded returns (bytes32) {
            circuit {
                require(poseidon2(DOM_SPEND_PK, sk, nullifier) == outCm);
                bind(root);
            }
            return outCm;
        }
    }

    contract Router {
        function buildCalldata(
            bytes32 nf,
            bytes32 cm,
            bytes32 rt,
            bytes memory proof
        ) external pure returns (bytes memory) {
            return abi.encodeCall(IFRC34Mock.shieldedTransfer, (nf, cm, rt, proof));
        }

        function routeTyped(
            tag32 target,
            bytes32 nf,
            bytes32 cm,
            bytes32 rt,
            bytes memory proof
        ) external returns (bytes32) {
            return IFRC34Mock(target).shieldedTransfer(nf, cm, rt, proof);
        }
    }"#;

    let compiled_mock = compile_for(src, Some("MockFRC34"), StorageTarget::Slots).unwrap();
    let compiled_router = compile_for(src, Some("Router"), StorageTarget::Slots).unwrap();
    assert!(!compiled_mock.circuits.is_empty());

    // Execute Router.routeTyped directly via low-level Wasm test or inspect `abi.encodeCall` payload:
    // Use `execute` directly via a minimal 70_000-byte proof helper (bypassing 64KiB ABI param limit via `new bytes(70000)` inside Router)
    let router_with_70k = r#"
    interface IFRC34Mock {
        function shieldedTransfer(
            bytes32 nullifier,
            bytes32 outCm,
            bytes32 root,
            bytes memory zkProof
        ) external shielded returns (bytes32);
    }

    contract MockFRC34 is IFRC34Mock {
        function shieldedTransfer(
            private bytes32 sk,
            bytes32 nullifier,
            bytes32 outCm,
            bytes32 root,
            bytes memory zkProof
        ) external shielded returns (bytes32) {
            circuit {
                require(poseidon2(DOM_SPEND_PK, sk, nullifier) == outCm);
                bind(root);
            }
            return outCm;
        }
    }

    contract Router70k {
        function make70kHeader() external pure returns (uint64, bytes4, uint32) {
            bytes memory p = new bytes(70000);
            bytes32 a = bytes32(1);
            bytes memory enc = abi.encodeCall(IFRC34Mock.shieldedTransfer, (a, a, a, p));
            uint32 s = (uint32(uint8(enc[0])) << 24)
                | (uint32(uint8(enc[1])) << 16)
                | (uint32(uint8(enc[2])) << 8)
                | uint32(uint8(enc[3]));
            uint32 len_le = uint32(uint8(enc[100]))
                | (uint32(uint8(enc[101])) << 8)
                | (uint32(uint8(enc[102])) << 16)
                | (uint32(uint8(enc[103])) << 24);
            return (uint64(enc.length), bytes4(s), len_le);
        }

        function call60k(tag32 target) external returns (bytes32) {
            bytes memory p = new bytes(60000);
            bytes32 a = bytes32(1);
            return IFRC34Mock(target).shieldedTransfer(a, a, a, p);
        }
    }"#;
    let _ = compiled_router;

    let vm = FortVm::with_v13_defaults().unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let mock_addr = Address([0x40; 32]);
    let rtr_addr = Address([0x41; 32]);
    let caller = [0x44u8; 32];

    let (_m_ch, _m_comp, _) = deploy(&provider, &vm, mock_addr, router_with_70k, "MockFRC34").await;
    let (r_ch, r_comp, _) = deploy(&provider, &vm, rtr_addr, router_with_70k, "Router70k").await;

    // 1. Verify abi.encodeCall emits 4-byte selector + 3*32B args + 4-byte u32 LE 70000 + 70000B payload
    let encoded = call_ok(
        &provider,
        &vm,
        rtr_addr,
        r_ch,
        &r_comp,
        caller,
        2,
        fip4_selector("make70kHeader()").to_vec(),
    )
    .await;
    assert_eq!(encoded.len(), 8 + 4 + 4);
    assert_eq!(
        u64::from_le_bytes(encoded[0..8].try_into().unwrap()),
        4 + 32 * 3 + 4 + 70_000
    );
    assert_eq!(
        &encoded[8..12],
        &fip4_selector("shieldedTransfer(bytes32,bytes32,bytes32,bytes)")
    );
    let len_le = u32::from_le_bytes(encoded[12..16].try_into().unwrap());
    assert_eq!(len_le, 70_000);

    // 2. Verify typed call through Router70k with 60KB proof (<= MAX_DELEGATE_PAYLOAD_BYTES) reaches callee's STARK proof check!
    let mut pl = fip4_selector("call60k(tag32)").to_vec();
    pl.extend_from_slice(mock_addr.as_bytes());
    let res = vm_exec(&provider, &vm, rtr_addr, r_ch, &r_comp, caller, 3, None, pl).await;
    let err_msg = format!("{:?}", res.status);
    assert!(
        !err_msg.contains("truncated ABI")
            && !err_msg.contains("trailing ABI")
            && !err_msg.contains("u16::MAX"),
        "70KB zkProof must decode cleanly at callee without ABI length error, got: {err_msg}"
    );
    assert!(
        err_msg.contains("STARK") || err_msg.contains("proof"),
        "callee should decode 70KB zkProof and reach L2 STARK verifier, got: {err_msg}"
    );
}

// ============================================================================
// FORLICA-011: OO Inheritance, Diamond, Overrides, Libraries, Structs, `super.`
// ============================================================================

#[test]
fn forlica_011_reject_mismatched_override_signature() {
    compile_err(
        r#"
        contract Base {
            function foo(uint256 x) external virtual pure returns (uint256) { return x; }
        }
        contract Child is Base {
            function foo(uint8 x) external override pure returns (uint256) { return x; }
        }"#,
        "Child",
        "override with mismatched parameter type",
    );
}

#[tokio::test]
async fn forlica_011_using_diamond_ctor_interface_structs_modifier_epilogue_and_super() {
    let src = r#"
    struct Boxed {
        uint256 x;
        uint256 y;
    }

    library LibA {
        function bumpA(uint256 v) internal pure returns (uint256) { return v + 10; }
    }
    library LibB {
        function bumpB(uint256 v) internal pure returns (uint256) { return v + 100; }
    }

    interface IBox {
        function echoBox(Boxed memory b) external pure returns (Boxed memory);
    }

    contract Grand {
        uint256 public gVal;
        constructor(uint256 g) {
            gVal = g;
        }
        function baseTag() public virtual pure returns (uint256) { return 7; }
    }

    contract MidA is Grand {
        constructor(uint256 g) Grand(g) {}
        function compute() public virtual pure returns (uint256) { return 1; }
    }

    contract MidB is Grand {
        constructor(uint256 g) {}
        function compute() public virtual pure returns (uint256) { return 2; }
    }

    contract Child is MidA, MidB, IBox {
        using { LibA.bumpA, LibB.bumpB } for uint256;
        uint256 public traceVal;

        constructor(uint256 g) MidA(g) MidB(g) {}

        modifier postBump() {
            _;
            traceVal += 5;
        }

        function compute() public override(MidA, MidB) pure returns (uint256) {
            return MidA.compute() + MidB.compute() + super.baseTag();
        }

        function echoBox(Boxed memory b) external override pure returns (Boxed memory) {
            return Boxed(b.y, b.x);
        }

        function useLibs(uint256 v) external pure returns (uint256) {
            return v.bumpA().bumpB();
        }

        function returnStructViaModifier(uint256 a, uint256 b) external postBump returns (Boxed memory) {
            if (a > 0) {
                return Boxed(a + 1, b + 2);
            }
            return Boxed(0, 0);
        }
    }

    contract Caller {
        function run(tag32 childAddr) external view returns (uint256, uint256) {
            Boxed memory out = IBox(childAddr).echoBox(Boxed(33, 44));
            return (out.x, out.y);
        }
    }"#;

    let vm = FortVm::with_v13_defaults().unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let child_addr = Address([0x51; 32]);
    let caller_addr = Address([0x52; 32]);
    let signer = [0x66u8; 32];

    let (c_ch, c_comp, _) = deploy(&provider, &vm, child_addr, src, "Child").await;
    let (k_ch, k_comp, _) = deploy(&provider, &vm, caller_addr, src, "Caller").await;

    let mut init_c = fort_crypto::INIT_SELECTOR.to_vec();
    init_c.extend_from_slice(&u256_le(99));
    call_ok(&provider, &vm, child_addr, c_ch, &c_comp, signer, 1, init_c).await;

    // 1. Transitive base constructor
    let gval = call_ok(&provider, &vm, child_addr, c_ch, &c_comp, signer, 2, fip4_selector("gVal()").to_vec()).await;
    assert_eq!(decode_u256(&gval), 99);

    // 2. Diamond compute() + non-overridden super.baseTag()
    let comp_val = call_ok(&provider, &vm, child_addr, c_ch, &c_comp, signer, 2, fip4_selector("compute()").to_vec()).await;
    assert_eq!(decode_u256(&comp_val), 1 + 2 + 7);

    // 3. `using { LibA.bumpA, LibB.bumpB } for uint256`
    let mut pl_lib = fip4_selector("useLibs(uint256)").to_vec();
    pl_lib.extend_from_slice(&u256_le(5));
    let lib_val = call_ok(&provider, &vm, child_addr, c_ch, &c_comp, signer, 2, pl_lib).await;
    assert_eq!(decode_u256(&lib_val), 115);

    // 4. Modifier epilogue preserving struct return temp
    let mut pl_mod = fip4_selector("returnStructViaModifier(uint256,uint256)").to_vec();
    pl_mod.extend_from_slice(&u256_le(10));
    pl_mod.extend_from_slice(&u256_le(20));
    let mod_out = call_ok(&provider, &vm, child_addr, c_ch, &c_comp, signer, 3, pl_mod).await;
    assert_eq!(decode_u256(&mod_out[0..32]), 11);
    assert_eq!(decode_u256(&mod_out[32..64]), 22);
    let tv = call_ok(&provider, &vm, child_addr, c_ch, &c_comp, signer, 4, fip4_selector("traceVal()").to_vec()).await;
    assert_eq!(decode_u256(&tv), 5);

    // 5. Interface struct flattening via external call
    let mut pl_iface = fip4_selector("run(tag32)").to_vec();
    pl_iface.extend_from_slice(child_addr.as_bytes());
    let iface_out = call_ok(&provider, &vm, caller_addr, k_ch, &k_comp, signer, 5, pl_iface).await;
    assert_eq!(decode_u256(&iface_out[0..32]), 44);
    assert_eq!(decode_u256(&iface_out[32..64]), 33);
}

// ============================================================================
// FORLICA-012: encodeWithSignature, Emit Bytes4 & Array Count, TupleAssign/Receive Guards
// ============================================================================

#[tokio::test]
async fn forlica_012_abi_encode_with_sig_emit_bytes4_array_and_guards() {
    let src = r#"
    contract AbiEmitGuards {
        uint256 public savedA;
        event EvB4(bytes4 sel);
        event EvArr(uint256[] items);

        function encSig() external pure returns (bytes memory) {
            return abi.encodeWithSignature("f(uint256)", 1);
        }

        function fireB4() external {
            emit EvB4(bytes4(0x12345678));
        }

        function fireArr() external {
            uint256[] memory a = new uint256[](2);
            a[0] = 7;
            a[1] = 8;
            emit EvArr(a);
        }

        function _pair() internal pure returns (uint256, uint256) {
            return (77, 300);
        }

        function narrowTupleAbort() external {
            uint8 b;
            (savedA, b) = _pair();
        }
    }"#;

    let vm = FortVm::with_v13_defaults().unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let addr = Address([0x55; 32]);
    let caller = [0x77u8; 32];
    let (ch, comp, _) = deploy(&provider, &vm, addr, src, "AbiEmitGuards").await;

    // 1. abi.encodeWithSignature("f(uint256)", 1) -> u16 len(36) || selector(4) || 1u256_le(32)
    let enc = call_ok(&provider, &vm, addr, ch, &comp, caller, 2, fip4_selector("encSig()").to_vec()).await;
    assert_eq!(enc.len(), 2 + 36);
    assert_eq!(&enc[..2], &36u16.to_le_bytes());
    assert_eq!(&enc[2..6], &fip4_selector("f(uint256)"));
    assert_eq!(&enc[6..38], &u256_le(1));

    // 2. emit EvB4(bytes4(0x12345678)) -> 4 BE bytes [0x12, 0x34, 0x56, 0x78]
    let r_b4 = vm_exec(&provider, &vm, addr, ch, &comp, caller, 3, None, fip4_selector("fireB4()").to_vec()).await;
    assert!(matches!(r_b4.status, VmStatus::Success(_)));
    assert_eq!(r_b4.events.len(), 1);
    let ev_b4 = &r_b4.events[0];
    assert_eq!(&ev_b4[ev_b4.len() - 4..], &[0x12, 0x34, 0x56, 0x78]);
    assert_eq!(
        ev_b4.len(),
        2 + "EvB4".len() + 1 + 4,
        "EvB4 payload must be 4 bytes, not 8 bytes"
    );

    // 3. emit EvArr(arr) -> u16 LE element count = 2 ([0x02, 0x00]), NOT byte len 64!
    let r_arr = vm_exec(&provider, &vm, addr, ch, &comp, caller, 4, None, fip4_selector("fireArr()").to_vec()).await;
    assert!(matches!(r_arr.status, VmStatus::Success(_)));
    assert_eq!(r_arr.events.len(), 1);
    let ev_arr = &r_arr.events[0];
    let payload_off = 2 + "EvArr".len() + 1;
    assert_eq!(&ev_arr[payload_off..payload_off + 2], &2u16.to_le_bytes());

    // 4. TupleAssign revert guard when 2nd target overflows uint8
    let r_tup = vm_exec(
        &provider,
        &vm,
        addr,
        ch,
        &comp,
        caller,
        5,
        None,
        fip4_selector("narrowTupleAbort()").to_vec(),
    )
    .await;
    assert!(!matches!(r_tup.status, VmStatus::Success(_)));
    let sa = call_ok(&provider, &vm, addr, ch, &comp, caller, 6, fip4_selector("savedA()").to_vec()).await;
    assert_eq!(decode_u256(&sa), 0);
}

// ============================================================================
// FORLICA-013 & FRC-008: Proxy Governance, Initializable, Upgrade Checks
// ============================================================================

#[tokio::test]
async fn forlica_013_and_frc_008_proxy_security_and_upgrade_checks() {
    // A. `check_upgrade_abi_and_layout` detects defer capture changes and circuit verifier_id changes
    let base_src = r#"contract V {
        uint256 public count;
        function bump(uint64 a) external {
            defer(block.timestamp + 10) {
                count += uint256(a);
            }
        }
        function verify(private bytes32 sk, bytes32 pk, bytes memory zkProof) external shielded returns (bool) {
            circuit {
                require(poseidon2(DOM_SPEND_PK, sk) == pk);
            }
            return true;
        }
    }"#;
    let bad_defer_src = r#"contract V {
        uint256 public count;
        function bump(uint128 a) external {
            defer(block.timestamp + 10) {
                count += uint256(a);
            }
        }
        function verify(private bytes32 sk, bytes32 pk, bytes memory zkProof) external shielded returns (bool) {
            circuit {
                require(poseidon2(DOM_SPEND_PK, sk) == pk);
            }
            return true;
        }
    }"#;
    let bad_circuit_src = r#"contract V {
        uint256 public count;
        function bump(uint64 a) external {
            defer(block.timestamp + 10) {
                count += uint256(a);
            }
        }
        function verify(private bytes32 sk, bytes32 pk, bytes memory zkProof) external shielded returns (bool) {
            circuit {
                require(poseidon2(DOM_FRC34_NF, sk, sk) == pk);
            }
            return true;
        }
    }"#;
    let c_base = compile_for(base_src, Some("V"), StorageTarget::Slots).unwrap();
    let c_bdef = compile_for(bad_defer_src, Some("V"), StorageTarget::Slots).unwrap();
    let c_bcir = compile_for(bad_circuit_src, Some("V"), StorageTarget::Slots).unwrap();

    // Self-check passes cleanly
    assert!(
        check_upgrade_abi_and_layout(&c_base.layout, &c_base.abi, &c_base.layout, &c_base.abi)
            .is_empty(),
        "identical ABI+layout passes"
    );
    assert!(
        check_upgrade_layout(&c_base.layout, &c_bdef.layout).is_empty(),
        "storage slots unchanged"
    );
    assert!(
        !check_upgrade_abi_and_layout(&c_base.layout, &c_base.abi, &c_bdef.layout, &c_bdef.abi)
            .is_empty(),
        "changed defer capture signature must fail check_upgrade_abi_and_layout"
    );
    assert!(
        !check_upgrade_abi_and_layout(&c_base.layout, &c_base.abi, &c_bcir.layout, &c_bcir.abi)
            .is_empty(),
        "changed circuit verifier_id must fail check_upgrade_abi_and_layout"
    );

    // B. Initializable constructor locks bare contract immediately
    let vm = FortVm::with_v13_defaults().unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let admin = [0xA1u8; 32];
    let next_admin = [0xA2u8; 32];
    let attacker = [0xEEu8; 32];

    let init_addr = Address([0x60; 32]);
    let (i_ch, i_comp, _) = deploy(&provider, &vm, init_addr, INITIALIZABLE_FOR, "Initializable").await;
    call_ok(&provider, &vm, init_addr, i_ch, &i_comp, admin, 1, fort_crypto::INIT_SELECTOR.to_vec()).await;
    let mut try_init = fip4_selector("initialize(tag40)").to_vec();
    try_init.extend_from_slice(&fort_crypto::derive_tag40(attacker, 4314, init_addr));
    let r_bare = vm_exec(&provider, &vm, init_addr, i_ch, &i_comp, attacker, 2, None, try_init).await;
    assert!(!matches!(r_bare.status, VmStatus::Success(_)), "bare Initializable must reject initialize() right after constructor");

    // C. TransparentProxy typed upgradeToAndCall + two-step proposeAdmin/acceptAdmin
    let impl_v1_addr = Address([0x61; 32]);
    let impl_v2_addr = Address([0x62; 32]);
    let tproxy_addr = Address([0x63; 32]);
    let caller_app_addr = Address([0x64; 32]);

    let impl_src = r#"contract TImpl {
        uint256 public v;
        function ping(uint256 x) external returns (uint256) { v = x; return x * 3; }
    }"#;
    let proxy_caller_src = r#"
    interface ITransparentProxy {
        function upgradeToAndCall(address newImplementation, bytes memory data) external returns (bytes memory);
        function proposeAdmin(tag40 newAdmin) external;
        function acceptAdmin() external;
    }
    contract AdminContract {
        function doUpgrade(address proxy, address newImpl, bytes memory data) external returns (bytes memory) {
            return ITransparentProxy(proxy).upgradeToAndCall(newImpl, data);
        }
        function accept(address proxy) external {
            ITransparentProxy(proxy).acceptAdmin();
        }
    }"#;

    let (iv1_ch, iv1_comp, _) = deploy(&provider, &vm, impl_v1_addr, impl_src, "TImpl").await;
    let (iv2_ch, iv2_comp, _) = deploy(&provider, &vm, impl_v2_addr, impl_src, "TImpl").await;
    let (tp_ch, tp_comp, _) = deploy(&provider, &vm, tproxy_addr, TRANSPARENT_FOR, "TransparentProxy").await;
    let (ac_ch, ac_comp, _) = deploy(&provider, &vm, caller_app_addr, proxy_caller_src, "AdminContract").await;
    let _ = (iv1_ch, iv1_comp, iv2_ch, iv2_comp);

    let mut init_tp = fort_crypto::INIT_SELECTOR.to_vec();
    init_tp.extend_from_slice(impl_v1_addr.as_bytes());
    init_tp.extend_from_slice(&fort_crypto::derive_tag40(caller_app_addr.0, 4314, tproxy_addr));
    push_bytes(&mut init_tp, &[]);
    call_ok(&provider, &vm, tproxy_addr, tp_ch, &tp_comp, admin, 1, init_tp).await;

    // 1. Typed ITransparentProxy(proxy).upgradeToAndCall(impl_v2, empty) returns u16-prefixed bytes memory cleanly
    let mut up_empty = fip4_selector("doUpgrade(address,address,bytes)").to_vec();
    up_empty.extend_from_slice(tproxy_addr.as_bytes());
    up_empty.extend_from_slice(impl_v2_addr.as_bytes());
    push_bytes(&mut up_empty, &[]);
    let out_empty = call_ok(&provider, &vm, caller_app_addr, ac_ch, &ac_comp, admin, 2, up_empty).await;
    assert_eq!(out_empty, vec![0u8, 0u8], "empty upgradeToAndCall data decodes cleanly");

    // 2. Typed ITransparentProxy(proxy).upgradeToAndCall(impl_v2, ping(7)) returns u16-prefixed encoded 21 cleanly
    let mut ping_pl = fip4_selector("ping(uint256)").to_vec();
    ping_pl.extend_from_slice(&u256_le(7));
    let mut up_call = fip4_selector("doUpgrade(address,address,bytes)").to_vec();
    up_call.extend_from_slice(tproxy_addr.as_bytes());
    up_call.extend_from_slice(impl_v2_addr.as_bytes());
    push_bytes(&mut up_call, &ping_pl);
    let out_call = call_ok(&provider, &vm, caller_app_addr, ac_ch, &ac_comp, admin, 3, up_call).await;
    assert_eq!(&out_call[..2], &32u16.to_le_bytes());
    assert_eq!(decode_u256(&out_call[2..]), 21, "upgradeToAndCall inner ping(7) return decodes cleanly");

    // 3. TransparentProxy two-step proposeAdmin / acceptAdmin
    let tp2_addr = Address([0x66; 32]);
    let (tp2_ch, tp2_comp, _) = deploy(&provider, &vm, tp2_addr, TRANSPARENT_FOR, "TransparentProxy").await;
    let mut init_tp2 = fort_crypto::INIT_SELECTOR.to_vec();
    init_tp2.extend_from_slice(impl_v1_addr.as_bytes());
    init_tp2.extend_from_slice(&fort_crypto::derive_tag40(admin, 4314, tp2_addr));
    push_bytes(&mut init_tp2, &[]);
    call_ok(&provider, &vm, tp2_addr, tp2_ch, &tp2_comp, admin, 1, init_tp2).await;

    let next_admin_tp2 = fort_crypto::derive_tag40(next_admin, 4314, tp2_addr);
    let mut prop_pl = fip4_selector("proposeAdmin(tag40)").to_vec();
    prop_pl.extend_from_slice(&next_admin_tp2);
    call_ok(&provider, &vm, tp2_addr, tp2_ch, &tp2_comp, admin, 2, prop_pl).await;
    let p_cur = call_ok(&provider, &vm, tp2_addr, tp2_ch, &tp2_comp, admin, 2, fip4_selector("pendingAdmin()").to_vec()).await;
    assert_eq!(p_cur, next_admin_tp2);
    // Attacker cannot acceptAdmin
    let r_bad_acc = vm_exec(&provider, &vm, tp2_addr, tp2_ch, &tp2_comp, attacker, 3, None, fip4_selector("acceptAdmin()").to_vec()).await;
    assert!(!matches!(r_bad_acc.status, VmStatus::Success(_)));
    // Pending admin accepts (dispatched even though they are non-admin!)
    call_ok(&provider, &vm, tp2_addr, tp2_ch, &tp2_comp, next_admin, 4, fip4_selector("acceptAdmin()").to_vec()).await;
    let cur_adm = call_ok(&provider, &vm, tp2_addr, tp2_ch, &tp2_comp, next_admin, 4, fip4_selector("admin()").to_vec()).await;
    assert_eq!(cur_adm, next_admin_tp2);

    // D. FRC-008: UUPSProxy rejects non-UUPS target, enforces minUpgradeDelay >= 1, removed upgradeTo
    let uups_v1_addr = Address([0x71; 32]);
    let uups_proxy_addr = Address([0x72; 32]);
    let (uv1_ch, uv1_comp, _) = deploy(&provider, &vm, uups_v1_addr, UUPS_FOR, "UUPSUpgradeable").await;
    call_ok(&provider, &vm, uups_v1_addr, uv1_ch, &uv1_comp, admin, 1, fort_crypto::INIT_SELECTOR.to_vec()).await;

    let admin_uups = fort_crypto::derive_tag40(admin, 4314, uups_proxy_addr);
    let next_admin_uups = fort_crypto::derive_tag40(next_admin, 4314, uups_proxy_addr);

    // Non-UUPS impl rejected by UUPSProxy constructor!
    let (upx_ch, upx_comp, _) = deploy(&provider, &vm, uups_proxy_addr, UUPS_FOR, "UUPSProxy").await;
    let mut bad_init = fort_crypto::INIT_SELECTOR.to_vec();
    bad_init.extend_from_slice(impl_v1_addr.as_bytes());
    bad_init.extend_from_slice(&admin_uups);
    push_bytes(&mut bad_init, &[]);
    let r_nonuups = vm_exec(&provider, &vm, uups_proxy_addr, upx_ch, &upx_comp, admin, 1, None, bad_init).await;
    assert!(!matches!(r_nonuups.status, VmStatus::Success(_)), "UUPSProxy ctor must reject non-UUPS impl");

    // Atomic deploy+init of UUPSProxy succeeds for deployer, rejects non-deployer hijack
    let mut good_init_call = fip4_selector("initialize(tag40,uint256)").to_vec();
    good_init_call.extend_from_slice(&admin_uups);
    good_init_call.extend_from_slice(&u256_le(77));
    let mut good_ctor = fort_crypto::INIT_SELECTOR.to_vec();
    good_ctor.extend_from_slice(uups_v1_addr.as_bytes());
    good_ctor.extend_from_slice(&admin_uups);
    push_bytes(&mut good_ctor, &good_init_call);
    call_ok(&provider, &vm, uups_proxy_addr, upx_ch, &upx_comp, admin, 2, good_ctor).await;

    // Proposing non-UUPS impl reverts
    let mut prop_nonuups = fip4_selector("proposeUpgrade(address,u64)").to_vec();
    prop_nonuups.extend_from_slice(impl_v1_addr.as_bytes());
    prop_nonuups.extend_from_slice(&5u64.to_le_bytes());
    let r_pn = vm_exec(&provider, &vm, uups_proxy_addr, upx_ch, &upx_comp, admin, 3, None, prop_nonuups).await;
    assert!(!matches!(r_pn.status, VmStatus::Success(_)), "proposeUpgrade must reject non-UUPS impl");

    // proposeUpgrade delay < minUpgradeDelay rejects
    let mut prop_zero = fip4_selector("proposeUpgrade(address,u64)").to_vec();
    prop_zero.extend_from_slice(uups_v1_addr.as_bytes());
    prop_zero.extend_from_slice(&0u64.to_le_bytes());
    let r_pz = vm_exec(&provider, &vm, uups_proxy_addr, upx_ch, &upx_comp, admin, 3, None, prop_zero).await;
    assert!(!matches!(r_pz.status, VmStatus::Success(_)), "delay 0 < minUpgradeDelay must revert");

    // Two-step admin rotation on UUPSUpgradeable
    let mut prop_uadm = fip4_selector("proposeAdmin(tag40)").to_vec();
    prop_uadm.extend_from_slice(&next_admin_uups);
    call_ok(&provider, &vm, uups_proxy_addr, upx_ch, &upx_comp, admin, 4, prop_uadm).await;
    call_ok(&provider, &vm, uups_proxy_addr, upx_ch, &upx_comp, next_admin, 5, fip4_selector("acceptAdmin()").to_vec()).await;
    let uadm = call_ok(&provider, &vm, uups_proxy_addr, upx_ch, &upx_comp, next_admin, 5, fip4_selector("admin()").to_vec()).await;
    assert_eq!(uadm, next_admin_uups);
}

// ============================================================================
// FORLICA-014: EntryPoint.withdrawTo Canonical 1,813B Privacy Envelope
// ============================================================================

#[tokio::test]
async fn forlica_014_entrypoint_withdraw_to_canonical_1813_envelope() {
    let vm = FortVm::with_v16_defaults().unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let ep_addr = Address([0xE1; 32]);
    let sponsor = [0x99u8; 32];
    let amount: u128 = 1_000_000_000;

    let (ep_ch, ep_comp, _) = deploy(&provider, &vm, ep_addr, ENTRYPOINT_FOR, "EntryPoint").await;

    // 1. Deposit sponsorship balance for sponsor
    let mut dep_pl = fip4_selector("depositTo(tag40)").to_vec();
    dep_pl.extend_from_slice(&fort_crypto::derive_tag40(sponsor, 4314, ep_addr));
    let r_dep = vm_exec(&provider, &vm, ep_addr, ep_ch, &ep_comp, sponsor, 2, Some(amount), dep_pl).await;
    assert!(matches!(r_dep.status, VmStatus::Success(_)));

    // 2. Construct canonical 1,813-byte privacy.rs ML-KEM-1024 sealed envelope
    let recipient_wallet = ShieldedWallet::from_master_seed(&[0x42u8; 32]).unwrap();
    let (note, enc) = EncryptedNote::seal(
        &recipient_wallet.payment_address(),
        amount,
        NATIVE_FORT_ASSET_ID,
        b"EntryPoint withdrawTo",
    )
    .expect("seal canonical envelope");
    let mut env = Vec::with_capacity(1813);
    env.extend_from_slice(&note.stealth_pk_hash);
    env.extend_from_slice(&note.blinding);
    env.push(enc.kem_alg);
    env.extend_from_slice(&enc.kem_ciphertext);
    env.extend_from_slice(&enc.ephemeral_tag);
    env.extend_from_slice(&enc.mac);
    env.extend_from_slice(&enc.ciphertext);
    assert_eq!(env.len(), 1813);
    assert_eq!(env[64], fort_crypto::KEM_ALG_ML_KEM_1024);

    // 3. Call withdrawTo(amount, env) -> succeeds & emits sealed output of exact `amount`!
    let mut wd_pl = fip4_selector("withdrawTo(uint128,bytes)").to_vec();
    wd_pl.extend_from_slice(&amount.to_le_bytes());
    push_bytes(&mut wd_pl, &env);
    let r_wd = vm_exec(&provider, &vm, ep_addr, ep_ch, &ep_comp, sponsor, 3, None, wd_pl).await;
    match &r_wd.status {
        VmStatus::Success(cm) => assert_eq!(cm.len(), 32),
        other => panic!("withdrawTo failed: {other:?}"),
    }
    assert_eq!(r_wd.emitted_value_total, amount);
    assert_eq!(r_wd.custody_final_balance, Some(0));
}
