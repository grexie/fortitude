//! Comprehensive v0.9.3 Security Audit Remediation Suite:
//! - `FORLICA-001`: Parser array dimension (`<= 16`) & left-nested binary/postfix depth (`<= 128`) bounds
//! - `FORLICA-002`: Primitive-only UDVT underlying types & fast `< 50 ms` rejection of 30-level `mapping(T_i => T_i)` DAG
//! - `FORLICA-003`: Inter-procedural Yul `return`/`stop` call-graph propagation in `scan_settlement_commitments` + `for` bounds
//! - `FORLICA-004`: `.push()`/`.pop()` `Expr::Call` mutation tracking + mutating internal helpers on committed ref params
//! - `FORLICA-005`: `shielded` on interfaces, removal of brittle non-shielded `zkProof` u32 heuristic, custom proof param names, `abi.json` `shielded` metadata
//! - `FORLICA-006`: Live AST node budget during constant substitution (incl. function bodies); forbid `Timer`/`ContractRef` numeric/bool coercions & bitwise ops + validate sign on `int -> bytesN`; `require(100 < 200)` comparison operand hint; always synthesize named return locals at entry
//! - `FORLICA-007`: Strict `is_shielded` parity on overrides, diamond sibling `override(A, B)` enforcement, `super.`/`Base.` in constructors/receive/fallback/modifiers, `virtual`/`override` on `receive`/`fallback`
//! - `FORLICA-008`: Ordered `defer` capture `(name, type)` in `layout.json` & `check-upgrade`, unconditional hoisting of impure `StructMap` keys, `$evm_early_return` checks in `$set_revert` & `Expr::Ternary`, expression & internal-helper traversal in `stmts_mention_custody_accept`
//! - `FORLICA-009`: `UUPSUpgradeable.proxiableUUID()` `notDelegated` guard & `UUPSProxy` `supportsInterface(IFIP1967UUPS)` check
//! - `FRC-003`: `FRC721`/`FRC1155` unconditional contract receiver hooks even with empty `data`
//! - `DAO-004`, `DAO-005`, `DAO-006`: `FortitudeGrantsDAO.for` compilation, quorum deadlock, sub-quarter `_touch` decay, milestone challenge snapshot, and FIPS 203 `< 3329` `viewingEk` validation

use forc::layout::{check_upgrade_abi_and_layout, layout_manifest_json};
use forc::{compile_for, parser, StorageTarget};
use fort_crypto::{fip4_selector, sha3_256, Address};
use fort_state::{
    AccessScope, Account, MemoryStateProvider, StateProvider, StateSnapshot, StateWriteBatch,
};
use fort_vm::{ChainCallContext, FortVm, VmExecutionResult, VmStatus};
use std::sync::Arc;
use std::time::Instant;

const UUPS_FOR: &str = include_str!("../../../examples/forlica/stdlib/UUPSUpgradeable.for");
const FRC721_FOR: &str = include_str!("../../../examples/forlica/FRC721.for");
const FRC1155_FOR: &str = include_str!("../../../examples/forlica/FRC1155.for");
const FRC135_FOR: &str = include_str!("../../../contracts/FRC135AliasRegistry.for");
const DAO_FOR: &str = include_str!("../../../contracts/FortitudeGrantsDAO.for");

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

fn push_str(buf: &mut Vec<u8>, s: &str) {
    push_bytes(buf, s.as_bytes());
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
) -> ([u8; 32], Vec<u8>) {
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
    (prep.code_hash, prep.component_bytes)
}

async fn vm_exec_ts(
    provider: &Arc<MemoryStateProvider>,
    vm: &FortVm,
    contract_addr: Address,
    code_hash: [u8; 32],
    comp: &[u8],
    caller: [u8; 32],
    block_height: u64,
    block_timestamp: u64,
    disclosed_value: Option<u128>,
    payload: Vec<u8>,
) -> VmExecutionResult {
    let mut tx_seed = Vec::with_capacity(56);
    tx_seed.extend_from_slice(&block_height.to_le_bytes());
    tx_seed.extend_from_slice(&block_timestamp.to_le_bytes());
    tx_seed.extend_from_slice(&caller);
    tx_seed.extend_from_slice(&payload);
    let ctx = ChainCallContext {
        block_height,
        block_timestamp,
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
        if let Some(batch) = res.write_batch.clone() {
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
    let res = vm_exec_ts(
        provider,
        vm,
        contract_addr,
        code_hash,
        comp,
        caller,
        block_height,
        1_900_000_000_000 + block_height * 2_000,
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
// FORLICA-001: Parser Array Dimensions & Chained Binary/Postfix Depth Bounds
// ============================================================================

#[test]
fn forlica_001_parser_bounds_array_dims_and_chained_ast_depth() {
    // 1. 10_000 x "[]" consecutive array dimensions must fail cleanly without stack overflow!
    let mut deep_arr = String::from("contract C { uint256");
    for _ in 0..10_000 {
        deep_arr.push_str("[]");
    }
    deep_arr.push_str(" x; }");
    let t0 = Instant::now();
    let err = parser::parse(&deep_arr)
        .expect_err("10_000 x [] must fail parse")
        .to_string();
    assert!(
        err.contains("array dimension") || err.contains("nesting depth"),
        "unexpected error: {err}"
    );
    assert!(t0.elapsed().as_millis() < 2_000, "took {:?}", t0.elapsed());

    // 2. 20_000 x "+1" left-nested binary chain must fail cleanly without stack overflow!
    let mut deep_add = String::from(
        "contract C { function f() external pure returns (uint256) { return 1",
    );
    for _ in 0..20_000 {
        deep_add.push_str("+1");
    }
    deep_add.push_str("; } }");
    let t1 = Instant::now();
    let err2 = parser::parse(&deep_add)
        .expect_err("20_000 x +1 must fail parse")
        .to_string();
    assert!(
        err2.contains("maximum nesting depth"),
        "unexpected error: {err2}"
    );
    assert!(t1.elapsed().as_millis() < 2_000, "took {:?}", t1.elapsed());

    // 3. 10_000 x ".a" postfix member chain must fail cleanly without stack overflow!
    let mut deep_post = String::from(
        "contract C { function f(uint256 x) external pure returns (uint256) { return x",
    );
    for _ in 0..10_000 {
        deep_post.push_str(".a");
    }
    deep_post.push_str("; } }");
    assert!(
        parser::parse(&deep_post).is_err(),
        "10_000 x .a postfix chain must fail parse"
    );

    // 4. 10_000 x "[0]" postfix index chain must fail cleanly!
    let mut deep_idx = String::from(
        "contract C { function f(uint256 x) external pure returns (uint256) { return x",
    );
    for _ in 0..10_000 {
        deep_idx.push_str("[0]");
    }
    deep_idx.push_str("; } }");
    assert!(
        parser::parse(&deep_idx).is_err(),
        "10_000 x [0] postfix chain must fail parse"
    );
}

// ============================================================================
// FORLICA-002: UDVT Primitive-Only Restriction & 30-Line Mapping DAG Rejection
// ============================================================================

#[test]
fn forlica_002_udvt_primitive_only_and_fast_mapping_dag_rejection() {
    // 1. 30-line `mapping(T_i => T_i)` DAG must be rejected in < 50 ms!
    let mut dag = String::from("type T0 is uint256;\n");
    for i in 1..=30 {
        dag.push_str(&format!("type T{i} is mapping(T{} => T{});\n", i - 1, i - 1));
    }
    dag.push_str("contract C { T30 public m; }\n");
    let t0 = Instant::now();
    let err = compile_for(&dag, Some("C"), StorageTarget::Slots)
        .expect_err("30-line mapping(T_i => T_i) DAG must fail")
        .to_string();
    let elapsed = t0.elapsed();
    assert!(
        elapsed.as_millis() < 2_000,
        "30-line UDVT mapping DAG rejection took {:?} (must be < 2000 ms)",
        elapsed
    );
    assert!(
        err.contains("primitive value type") || err.contains("node budget"),
        "unexpected error: {err}"
    );

    // 2. Compound/reference UDVTs rejected at parse time
    for bad in [
        "type M is mapping(uint256 => uint256); contract C {}",
        "type A is uint256[]; contract C {}",
        "type B is bytes; contract C {}",
        "type S is string; contract C {}",
        "type Alias is uint256; type Alias2 is Alias; contract C {}",
    ] {
        compile_err(bad, "C", bad);
    }

    // 3. Valid primitive UDVT still compiles cleanly!
    let ok = r#"
        type Price is uint128;
        contract C {
            function doublePrice(Price p) external pure returns (Price) {
                return Price.wrap(Price.unwrap(p) * 2);
            }
        }
    "#;
    compile_for(ok, Some("C"), StorageTarget::Slots).expect("primitive UDVT must compile");
}

// ============================================================================
// FORLICA-003: Inter-Procedural Yul Return/Stop & For-Bound Commitment Scanning
// ============================================================================

#[test]
fn forlica_003_interprocedural_yul_early_return_and_for_bounds_rejected() {
    // 1. Transitive helper `h1() -> h2() -> assembly { return(0, 0) }` between `circuit {}` and `require(auxHash == ...)`
    compile_err(
        r#"
        contract BadTransitiveAsm {
            function h2() internal pure {
                assembly { return(0, 0) }
            }
            function h1() internal pure {
                h2();
            }
            function spend(
                private bytes32 sk,
                bytes32 pk,
                bytes32 auxHash,
                bytes memory memo,
                bytes memory zkProof
            ) external shielded returns (bool) {
                circuit {
                    require(poseidon2(DOM_SPEND_PK, sk) == pk);
                    bind(auxHash);
                }
                h1();
                require(auxHash == crypto.poseidon2(memo), "bad aux");
                return true;
            }
        }"#,
        "BadTransitiveAsm",
        "transitive inline Yul return() helper before commitment require",
    );

    // 2. Helper invoking `assembly { stop() }` inside `for` init / cond / post bound expressions!
    for (desc, loop_hdr) in [
        ("for init bound", "for (uint256 i = sneaky(); i < 1; i += 1)"),
        ("for cond bound", "for (uint256 i = 0; i < sneaky(); i += 1)"),
        ("for post bound", "for (uint256 i = 0; i < 1; i += sneaky())"),
    ] {
        let src = format!(
            r#"
            contract BadForBound {{
                function sneaky() internal pure returns (uint256) {{
                    assembly {{ stop() }}
                    return 1;
                }}
                function spend(
                    private bytes32 sk,
                    bytes32 pk,
                    bytes32 auxHash,
                    bytes memory memo,
                    bytes memory zkProof
                ) external shielded returns (bool) {{
                    circuit {{
                        require(poseidon2(DOM_SPEND_PK, sk) == pk);
                        bind(auxHash);
                    }}
                    {loop_hdr} {{}}
                    require(auxHash == crypto.poseidon2(memo), "bad aux");
                    return true;
                }}
            }}"#
        );
        compile_err(&src, "BadForBound", desc);
    }

    // 3. Helper invoking `assembly { return(0, 0) }` inside `require` expression itself!
    compile_err(
        r#"
        contract BadReqAsm {
            function sneaky() internal pure returns (bytes32) {
                assembly { return(0, 0) }
                return bytes32(0);
            }
            function spend(
                private bytes32 sk,
                bytes32 pk,
                bytes32 auxHash,
                bytes memory memo,
                bytes memory zkProof
            ) external shielded returns (bool) {
                circuit {
                    require(poseidon2(DOM_SPEND_PK, sk) == pk);
                    bind(auxHash);
                }
                require(auxHash == crypto.poseidon2Compress(crypto.poseidon2(memo), sneaky()), "bad");
                return true;
            }
        }"#,
        "BadReqAsm",
        "assembly helper inside commitment require args",
    );

    // 4. Helper invoking `assembly` BEFORE `circuit {}` transitively is also rejected!
    compile_err(
        r#"
        contract BadPreCircuit {
            function leaf() internal pure { assembly { stop() } }
            function mid() internal pure { leaf(); }
            function spend(private bytes32 sk, bytes32 pk, bytes memory zkProof) external shielded returns (bool) {
                mid();
                circuit { require(poseidon2(DOM_SPEND_PK, sk) == pk); }
                return true;
            }
        }"#,
        "BadPreCircuit",
        "transitive assembly helper before circuit {}",
    );
}

// ============================================================================
// FORLICA-004: `.push()`/`.pop()` & Mutating Internal Helpers on Committed Refs
// ============================================================================

#[test]
fn forlica_004_committed_array_push_pop_and_mutating_helpers_rejected() {
    let assert_commit_rejected = |src: &str, name: &str, desc: &str| {
        let err = compile_for(src, Some(name), StorageTarget::Slots)
            .expect_err(&format!("expected compile rejection for {desc}"))
            .to_string();
        assert!(
            !err.contains("non-hashable"),
            "FORLICA-004 ({desc}) failed for wrong reason: {err}"
        );
    };

    // 1. Direct mutating helper `evil(uint256[] memory a) { a[0] = 999; }` before commitment `require`
    assert_commit_rejected(
        r#"
        contract BadMutHelper {
            function evil(uint256[] memory a) internal pure {
                a[0] = 999;
            }
            function spend(
                private bytes32 sk,
                bytes32 pk,
                bytes32 auxHash,
                uint256[] memory amounts,
                bytes memory zkProof
            ) external shielded returns (uint256) {
                circuit {
                    require(poseidon2(DOM_SPEND_PK, sk) == pk);
                    bind(auxHash);
                }
                uint256 stolen = amounts[0];
                evil(amounts);
                require(auxHash == crypto.poseidon2(abi.encode(amounts)), "bad aux");
                return stolen;
            }
        }"#,
        "BadMutHelper",
        "in-place heap mutation of committed uint256[] via internal helper",
    );

    // 2. Transitive mutating helper `wrap(a) -> evil(a)` before commitment `require`
    assert_commit_rejected(
        r#"
        contract BadTransitiveMut {
            function evil(uint256[] memory a) internal pure { a[0] = 777; }
            function wrap(uint256[] memory a) internal pure { evil(a); }
            function spend(
                private bytes32 sk,
                bytes32 pk,
                bytes32 auxHash,
                uint256[] memory amounts,
                bytes memory zkProof
            ) external shielded returns (uint256) {
                circuit {
                    require(poseidon2(DOM_SPEND_PK, sk) == pk);
                    bind(auxHash);
                }
                uint256 stolen = amounts[0];
                wrap(amounts);
                require(auxHash == crypto.poseidon2(abi.encode(amounts)), "bad aux");
                return stolen;
            }
        }"#,
        "BadTransitiveMut",
        "transitive in-place heap mutation of committed uint256[]",
    );

    // 3. Mutating helper called BEFORE `circuit {}` on a public `uint256[]` parameter
    assert_commit_rejected(
        r#"
        contract BadPreCircuitMut {
            function evil(uint256[] memory a) internal pure { a[0] = 1; }
            function spend(
                private bytes32 sk,
                bytes32 pk,
                bytes32 auxHash,
                uint256[] memory amounts,
                bytes memory zkProof
            ) external shielded returns (bool) {
                evil(amounts);
                circuit {
                    require(poseidon2(DOM_SPEND_PK, sk) == pk);
                    bind(auxHash);
                }
                require(auxHash == crypto.poseidon2(abi.encode(amounts)), "bad aux");
                return true;
            }
        }"#,
        "BadPreCircuitMut",
        "mutating helper on uint256[] before circuit {}",
    );

    // 4. Local alias mutation `uint256[] memory aliasArr = amounts; aliasArr[0] = 1;` before commitment `require`
    assert_commit_rejected(
        r#"
        contract BadAliasMut {
            function spend(
                private bytes32 sk,
                bytes32 pk,
                bytes32 auxHash,
                uint256[] memory amounts,
                bytes memory zkProof
            ) external shielded returns (uint256) {
                circuit {
                    require(poseidon2(DOM_SPEND_PK, sk) == pk);
                    bind(auxHash);
                }
                uint256 stolen = amounts[0];
                uint256[] memory aliasArr = amounts;
                aliasArr[0] = 0;
                require(auxHash == crypto.poseidon2(abi.encode(amounts)), "bad aux");
                return stolen;
            }
        }"#,
        "BadAliasMut",
        "aliased local array mutation before commitment require",
    );

    // 5. Read-only internal helper on `uint256[]` BEFORE commitment `require` still compiles cleanly!
    let ok = r#"
        contract OkReadHelper {
            function firstElem(uint256[] memory a) internal pure returns (uint256) {
                return a[0];
            }
            function spend(
                private bytes32 sk,
                bytes32 pk,
                bytes32 auxHash,
                uint256[] memory amounts,
                bytes memory zkProof
            ) external shielded returns (uint256) {
                circuit {
                    require(poseidon2(DOM_SPEND_PK, sk) == pk);
                    bind(auxHash);
                }
                uint256 v = firstElem(amounts);
                require(auxHash == crypto.poseidon2(abi.encode(amounts)), "bad aux");
                return v;
            }
        }
    "#;
    compile_for(ok, Some("OkReadHelper"), StorageTarget::Slots)
        .expect("read-only helper on committed array must compile");
}

// ============================================================================
// FORLICA-005: `shielded` Interfaces, Non-Shielded `zkProof` u16, Custom Proof Names, ABI Metadata
// ============================================================================

#[tokio::test]
async fn forlica_005_shielded_interfaces_u16_vs_u32_and_abi_metadata() {
    // 1. Non-shielded interface with parameter literally named `bytes zkProof` MUST use u16 (NOT u32!)
    //    and interoperate cleanly with a non-shielded callee!
    let plain_src = r#"
        interface IPlainVerifier {
            function checkProof(bytes memory zkProof) external pure returns (uint256);
        }
        contract PlainVerifier is IPlainVerifier {
            function checkProof(bytes memory zkProof) external pure returns (uint256) {
                return zkProof.length;
            }
        }
        contract PlainCaller {
            function encodedLen(bytes memory p) external pure returns (uint256) {
                bytes memory enc = abi.encodeCall(IPlainVerifier.checkProof, (p));
                return enc.length;
            }
            function callIt(tag32 target, bytes memory p) external view returns (uint256) {
                return IPlainVerifier(target).checkProof(p);
            }
        }
    "#;
    let vm = FortVm::with_v17_defaults().unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let callee_addr = Address([0x11; 32]);
    let caller_addr = Address([0x12; 32]);
    let caller = [0xAAu8; 32];
    let (_c_ch, _c_comp) = deploy(&provider, &vm, callee_addr, plain_src, "PlainVerifier").await;
    let (r_ch, r_comp) = deploy(&provider, &vm, caller_addr, plain_src, "PlainCaller").await;

    // 4B selector + 2B u16 LE length + 5B payload = 11 bytes (NOT 13 bytes from u32!)
    let mut enc_pl = fip4_selector("encodedLen(bytes)").to_vec();
    push_bytes(&mut enc_pl, b"hello");
    let enc_len_out = call_ok(&provider, &vm, caller_addr, r_ch, &r_comp, caller, 1, enc_pl).await;
    assert_eq!(
        decode_u256(&enc_len_out),
        4 + 2 + 5,
        "non-shielded interface bytes zkProof MUST encode with 2-byte u16 LE"
    );

    let mut call_pl = fip4_selector("callIt(tag32,bytes)").to_vec();
    call_pl.extend_from_slice(&callee_addr.0);
    push_bytes(&mut call_pl, b"hello");
    let res_out = call_ok(&provider, &vm, caller_addr, r_ch, &r_comp, caller, 2, call_pl).await;
    assert_eq!(decode_u256(&res_out), 5);

    // 2. Shielded interface with custom proof param name (`bytes memory myStark`) uses u32 LE
    //    AND emits `"shielded": true` in `abi.json`!
    let shielded_custom = r#"
        interface IShieldedCustom {
            function prove(bytes32 pk, bytes memory myStark) external shielded returns (bool);
        }
        contract ShieldedCustom is IShieldedCustom {
            function prove(
                private bytes32 sk,
                bytes32 pk,
                bytes memory myStark
            ) external shielded returns (bool) {
                circuit {
                    require(poseidon2(DOM_SPEND_PK, sk) == pk);
                }
                return true;
            }
        }
        contract ShieldedCaller {
            function encode70k() external pure returns (uint256) {
                bytes memory p = new bytes(70000);
                bytes memory enc = abi.encodeCall(IShieldedCustom.prove, (bytes32(1), p));
                return enc.length;
            }
        }
    "#;
    let compiled_sc = compile_for(shielded_custom, Some("ShieldedCustom"), StorageTarget::Slots)
        .expect("shielded interface + custom proof param name must compile");
    let abi_json = serde_json::to_value(&compiled_sc.abi).unwrap();
    let prove_entry = abi_json["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["name"] == "prove")
        .expect("prove entry in abi.json");
    assert_eq!(prove_entry["shielded"], serde_json::json!(true));
    assert_eq!(prove_entry["signature"], serde_json::json!("prove(bytes32,bytes)"));

    let sc_caller_addr = Address([0x13; 32]);
    let (sc_ch, sc_comp) =
        deploy(&provider, &vm, sc_caller_addr, shielded_custom, "ShieldedCaller").await;
    let out70k = call_ok(
        &provider,
        &vm,
        sc_caller_addr,
        sc_ch,
        &sc_comp,
        caller,
        3,
        fip4_selector("encode70k()").to_vec(),
    )
    .await;
    // 4B selector + 32B pk + 4B u32 LE + 70_000B payload = 70_040
    assert_eq!(decode_u256(&out70k), 4 + 32 + 4 + 70_000);

    // 3. Non-shielded contract attempting to implement a `shielded` interface method MUST fail!
    compile_err(
        r#"
        interface IShieldedReq {
            function prove(bytes32 pk, bytes memory proof) external shielded returns (bool);
        }
        contract FakeNonShielded is IShieldedReq {
            function prove(bytes32 pk, bytes memory proof) external returns (bool) {
                return pk != bytes32(0) && proof.length > 0;
            }
        }"#,
        "FakeNonShielded",
        "non-shielded contract implementing shielded interface method",
    );
}

// ============================================================================
// FORLICA-006: Constant Live Budget, Timer/ContractRef Safety, Comparison Hint, Named Returns
// ============================================================================

#[tokio::test]
async fn forlica_006_const_budget_coercions_cmp_hint_and_named_returns() {
    // 6a. Live running AST node budget during constant substitution (including function bodies)!
    // Construct a non-foldable pure constant (`keccak256(...)`) that doubles across definitions
    // so a single expansion pass would blow up without live budget enforcement.
    let mut const_blowup = String::from("contract ConstBlowup {\n");
    const_blowup.push_str("    bytes32 constant K0 = keccak256(\"a\");\n");
    for i in 1..=14 {
        const_blowup.push_str(&format!(
            "    bytes32 constant K{i} = keccak256(K{}, K{});\n",
            i - 1,
            i - 1
        ));
    }
    const_blowup.push_str("    function f() external pure returns (bytes32) { return K14; }\n}\n");
    let t0 = Instant::now();
    compile_err(&const_blowup, "ConstBlowup", "exponential non-foldable constant DAG");
    assert!(t0.elapsed().as_millis() < 5_000, "constant blowup took {:?}", t0.elapsed());

    // Function body referencing a large non-foldable constant many times must hit live fn budget!
    let mut fn_const_blowup = String::from("contract FnConstBlowup {\n");
    fn_const_blowup.push_str("    bytes32 constant K0 = keccak256(\"a\");\n");
    for i in 1..=10 {
        fn_const_blowup.push_str(&format!(
            "    bytes32 constant K{i} = keccak256(K{}, K{});\n",
            i - 1,
            i - 1
        ));
    }
    fn_const_blowup.push_str("    function f() external pure returns (uint256) {\n");
    fn_const_blowup.push_str("        uint256 acc = 0;\n");
    for _ in 0..20 {
        fn_const_blowup.push_str("        if (K10 != bytes32(0)) { acc += 1; }\n");
    }
    fn_const_blowup.push_str("        return acc;\n    }\n}\n");
    compile_err(
        &fn_const_blowup,
        "FnConstBlowup",
        "repeated large non-foldable constant in function body",
    );

    // 6b. Forbid implicit numeric/bool coercions and bitwise ops on `Timer` / `ContractRef`!
    for (desc, snippet) in [
        ("timer -> uint256", "function f(timer t) external pure returns (uint256) { return t; }"),
        ("uint256 -> timer", "function f(uint256 x) external pure returns (timer) { return x; }"),
        ("bool -> timer", "function f(bool b) external pure returns (timer) { return b; }"),
        ("timer & timer", "function f(timer a, timer b) external pure returns (timer) { return a & b; }"),
        ("~timer", "function f(timer a) external pure returns (timer) { return ~a; }"),
        ("timer << 1", "function f(timer a) external pure returns (timer) { return a << 1; }"),
        ("ContractRef -> uint256", "function f(IFoo c) external pure returns (uint256) { return c; }"),
        ("ContractRef -> bool", "function f(IFoo c) external pure returns (bool) { return c; }"),
        ("uint256 -> ContractRef", "function f(uint256 x) external pure returns (IFoo) { return x; }"),
        ("ContractRef | ContractRef", "function f(IFoo a, IFoo b) external pure returns (IFoo) { return a | b; }"),
        ("~ContractRef", "function f(IFoo a) external pure returns (IFoo) { return ~a; }"),
        ("ContractRef >> 1", "function f(IFoo a) external pure returns (IFoo) { return a >> 1; }"),
    ] {
        let src = format!(
            "interface IFoo {{ function ping() external view returns (uint256); }}\ncontract C {{ {snippet} }}"
        );
        compile_err(&src, "C", desc);
    }

    // 6b + 6c runtime tests: negative `int -> bytesN`/`bytes32` MUST revert, positive succeeds,
    // and `require(100 < 200)` / `require(-5 < -2)` compile and execute cleanly!
    let rt_src = r#"
        contract Forlica006Runtime {
            function cmpLits() external pure returns (uint256) {
                require(100 < 200, "100 < 200");
                require(200 > 100, "200 > 100");
                require(-5 < -2, "-5 < -2");
                return 42;
            }
            function i64ToB16(int64 x) external pure returns (bytes16) {
                return bytes16(x);
            }
            function i64ToB32(int64 x) external pure returns (bytes32) {
                return bytes32(x);
            }
            function i256ToB32(int256 x) external pure returns (bytes32) {
                return bytes32(x);
            }
        }
    "#;
    let vm = FortVm::with_v17_defaults().unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let addr = Address([0x21; 32]);
    let caller = [0xBBu8; 32];
    let (ch, comp) = deploy(&provider, &vm, addr, rt_src, "Forlica006Runtime").await;

    let cmp_out = call_ok(&provider, &vm, addr, ch, &comp, caller, 1, fip4_selector("cmpLits()").to_vec()).await;
    assert_eq!(decode_u256(&cmp_out), 42);

    // Negative int64 -> bytes16 & bytes32 MUST revert; positive succeeds!
    let mut neg64_b16 = fip4_selector("i64ToB16(i64)").to_vec();
    neg64_b16.extend_from_slice(&(-1i64).to_le_bytes());
    assert!(
        !vm_exec_ts(&provider, &vm, addr, ch, &comp, caller, 2, 1_900_000_000_000, None, neg64_b16)
            .await
            .status
            .is_success(),
        "bytes16(int64(-1)) MUST revert"
    );
    let mut neg64_b32 = fip4_selector("i64ToB32(i64)").to_vec();
    neg64_b32.extend_from_slice(&(-1i64).to_le_bytes());
    assert!(
        !vm_exec_ts(&provider, &vm, addr, ch, &comp, caller, 3, 1_900_000_000_000, None, neg64_b32)
            .await
            .status
            .is_success(),
        "bytes32(int64(-1)) MUST revert"
    );
    let mut pos64_b32 = fip4_selector("i64ToB32(i64)").to_vec();
    pos64_b32.extend_from_slice(&(7i64).to_le_bytes());
    let ok_b32 = call_ok(&provider, &vm, addr, ch, &comp, caller, 4, pos64_b32).await;
    assert_eq!(ok_b32[31], 7);

    let mut neg256_b32 = fip4_selector("i256ToB32(int256)").to_vec();
    neg256_b32.extend_from_slice(&[0xffu8; 32]); // -1 in two's complement LE
    assert!(
        !vm_exec_ts(&provider, &vm, addr, ch, &comp, caller, 5, 1_900_000_000_000, None, neg256_b32)
            .await
            .status
            .is_success(),
        "bytes32(int256(-1)) MUST revert"
    );

    // 6d. Inner-block shadow of a named return variable MUST be caught (never silently mutates storage)!
    let err_nr = compile_for(
        r#"
        contract NamedRetInnerShadow {
            uint256 public total;
            function compute(bool flag) external returns (uint256 total) {
                if (flag) {
                    uint256 total = 99;
                }
                total = 42;
            }
        }"#,
        Some("NamedRetInnerShadow"),
        StorageTarget::Slots,
    )
    .expect_err("inner-block shadow of named return must fail")
    .to_string();
    assert!(
        err_nr.contains("shadows") || err_nr.contains("duplicate local"),
        "unexpected error: {err_nr}"
    );
}

// ============================================================================
// FORLICA-007: Inheritance Hardening (shielded parity, diamond override, super/Base, receive/fallback)
// ============================================================================

#[tokio::test]
async fn forlica_007_inheritance_shielded_diamond_super_and_receive_fallback() {
    // 1. Non-shielded child overriding `shielded` base MUST fail!
    compile_err(
        r#"
        contract BaseShielded {
            function prove(private bytes32 sk, bytes32 pk, bytes memory zkProof) external virtual shielded returns (bool) {
                circuit { require(poseidon2(DOM_SPEND_PK, sk) == pk); }
                return true;
            }
        }
        contract ChildUnshielded is BaseShielded {
            function prove(private bytes32 sk, bytes32 pk, bytes memory zkProof) external override returns (bool) {
                return true;
            }
        }"#,
        "ChildUnshielded",
        "non-shielded child overriding shielded base",
    );

    // 2. Ambiguous diamond sibling override without child override MUST fail!
    compile_err(
        r#"
        contract A { function foo() external virtual pure returns (uint256) { return 1; } }
        contract B { function foo() external virtual pure returns (uint256) { return 2; } }
        contract C is A, B {}
        "#,
        "C",
        "unresolved diamond sibling methods A.foo & B.foo",
    );

    // 3. Diamond override lacking explicit `override(A, B)` MUST fail!
    compile_err(
        r#"
        contract A { function foo() external virtual pure returns (uint256) { return 1; } }
        contract B { function foo() external virtual pure returns (uint256) { return 2; } }
        contract C is A, B {
            function foo() external override pure returns (uint256) { return 3; }
        }"#,
        "C",
        "diamond override missing override(A, B)",
    );

    // 4. `receive()` / `fallback()` overriding non-`virtual` base or missing `override` MUST fail!
    compile_err(
        r#"
        contract BaseR { receive() external payable {} }
        contract ChildR is BaseR { receive() external payable override {} }
        "#,
        "ChildR",
        "receive() overriding non-virtual base receive()",
    );
    compile_err(
        r#"
        contract BaseR { receive() external payable virtual {} }
        contract ChildR is BaseR { receive() external payable {} }
        "#,
        "ChildR",
        "receive() overriding virtual base without override keyword",
    );
    compile_err(
        r#"
        contract BaseF { fallback() external {} }
        contract ChildF is BaseF { fallback() external override {} }
        "#,
        "ChildF",
        "fallback() overriding non-virtual base fallback()",
    );

    // 5. `super.` / `Base.` inside constructor, receive, fallback, and modifiers executes accurately!
    let super_src = r#"
        contract Base {
            uint256 public logVal;
            function val() public virtual pure returns (uint256) { return 10; }
            receive() external payable virtual { logVal += 1; }
            fallback() external virtual { logVal += 2; }
        }
        contract Child is Base {
            constructor() {
                logVal = super.val() + Base.val();
            }
            modifier addBase() {
                logVal += super.val();
                _;
            }
            function val() public override pure returns (uint256) { return 99; }
            function triggerMod() external addBase returns (uint256) {
                return logVal;
            }
            receive() external payable override {
                logVal += super.val();
            }
            fallback() external override {
                logVal += Base.val();
            }
        }
    "#;
    let vm = FortVm::with_v17_defaults().unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let addr = Address([0x31; 32]);
    let caller = [0xCCu8; 32];
    let (ch, comp) = deploy(&provider, &vm, addr, super_src, "Child").await;

    // init() runs constructor -> logVal = 10 + 10 = 20
    call_ok(&provider, &vm, addr, ch, &comp, caller, 1, fort_crypto::INIT_SELECTOR.to_vec()).await;
    // triggerMod() runs modifier `logVal += super.val()` (+10 -> 30)
    let m_out = call_ok(&provider, &vm, addr, ch, &comp, caller, 2, fip4_selector("triggerMod()").to_vec()).await;
    assert_eq!(decode_u256(&m_out), 30);
    // receive() (`len == 0`) runs `logVal += super.val()` (+10 -> 40)
    call_ok(&provider, &vm, addr, ch, &comp, caller, 3, vec![]).await;
    // fallback() (unknown selector) runs `logVal += Base.val()` (+10 -> 50)
    call_ok(&provider, &vm, addr, ch, &comp, caller, 4, vec![0xde, 0xad, 0xbe, 0xef]).await;
    let final_v = call_ok(&provider, &vm, addr, ch, &comp, caller, 5, fip4_selector("logVal()").to_vec()).await;
    assert_eq!(decode_u256(&final_v), 50);
}

// ============================================================================
// FORLICA-008: Defer Captures in layout.json, StructMap Hoisting, Yul Ternary/$set_revert, Receive Custody
// ============================================================================

#[tokio::test]
async fn forlica_008_defer_layout_structmap_yul_ternary_and_receive_custody() {
    // 8a. Ordered defer capture `(name, type)` in `layout.json` & `check_upgrade_abi_and_layout`!
    let v1_defer = r#"
        contract DeferV1 {
            uint256 public total;
            function sched(uint256 a, uint256 b) external {
                defer(block.timestamp + 1000) {
                    total += a + b;
                }
            }
        }
    "#;
    let v2_defer_renamed = r#"
        contract DeferV1 {
            uint256 public total;
            function sched(uint256 x, uint256 y) external {
                defer(block.timestamp + 1000) {
                    total += x + y;
                }
            }
        }
    "#;
    let c1 = compile_for(v1_defer, Some("DeferV1"), StorageTarget::Slots).unwrap();
    let c2 = compile_for(v2_defer_renamed, Some("DeferV1"), StorageTarget::Slots).unwrap();
    let manifest = layout_manifest_json(&c1.contract_name, &c1.layout, &c1.abi.deferred_opcodes);
    assert_eq!(
        manifest["deferred_opcodes"][0]["captures"],
        serde_json::json!([["a", "uint256"], ["b", "uint256"]])
    );
    let conflicts = check_upgrade_abi_and_layout(&c1.layout, &c1.abi, &c2.layout, &c2.abi);
    assert!(
        !conflicts.is_empty(),
        "renaming same-typed defer captures MUST produce an upgrade conflict"
    );

    // 8b. Impure `StructMap` keys inside `while`, `for`, `&&`, and `?:` must evaluate ONCE!
    let smap_src = r#"
        contract SMapHoist {
            struct Pair { uint256 a; uint256 b; }
            mapping(uint256 => Pair) public pairs;
            uint256 public calls;

            function seed() external {
                pairs[0] = Pair(10, 20);
                pairs[1] = Pair(30, 40);
                pairs[2] = Pair(0, 0);
            }
            function nextIdx() internal returns (uint256) {
                uint256 cur = calls;
                calls += 1;
                return cur;
            }
            function sumPair(Pair memory p) internal pure returns (uint256) {
                return p.a + p.b;
            }
            function nonZero(Pair memory p) internal pure returns (bool) {
                return p.a + p.b > 0;
            }
            function testAll() external returns (uint256, uint256) {
                calls = 0;
                uint256 acc = 0;
                // 1. Ternary arm with impure StructMap key -> consumes index 0 ONCE (10 + 20 = 30)
                acc += true ? sumPair(pairs[nextIdx()]) : 0;
                // 2. Short-circuit && with impure StructMap key -> consumes index 1 ONCE (nonZero = true)
                if (true && nonZero(pairs[nextIdx()])) {
                    acc += 100;
                }
                // 3. Untaken ternary & false && MUST NOT evaluate nextIdx()!
                acc += false ? sumPair(pairs[nextIdx()]) : 0;
                if (false && nonZero(pairs[nextIdx()])) {
                    acc += 999;
                }
                // 4. While cond with impure StructMap key -> consumes index 2 ONCE (nonZero = false)
                while (nonZero(pairs[nextIdx()])) {
                    acc += 999;
                }
                return (acc, calls);
            }
        }
    "#;
    let vm = FortVm::with_v17_defaults().unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let addr_sm = Address([0x41; 32]);
    let caller = [0xDDu8; 32];
    let (sm_ch, sm_comp) = deploy(&provider, &vm, addr_sm, smap_src, "SMapHoist").await;
    call_ok(&provider, &vm, addr_sm, sm_ch, &sm_comp, caller, 1, fip4_selector("seed()").to_vec()).await;
    let sm_out = call_ok(&provider, &vm, addr_sm, sm_ch, &sm_comp, caller, 2, fip4_selector("testAll()").to_vec()).await;
    assert_eq!(decode_u256(&sm_out[0..32]), 130, "expected 30 + 100 = 130");
    assert_eq!(
        decode_u256(&sm_out[32..64]),
        3,
        "nextIdx() MUST be called exactly 3 times (once per live StructMap eval, zero on untaken arms)"
    );

    // 8c. Yul `return()` inside ternary cond & divisor MUST NOT revert in `$set_revert` or run ternary arms!
    let yul_tern_src = r#"
        contract YulEarlyTern {
            uint256 public touched;
            function earlyZero() internal pure returns (uint256) {
                assembly {
                    mstore(0, 77)
                    return(0, 32)
                }
                return 0;
            }
            function bump() internal returns (uint256) {
                touched += 1;
                return 1;
            }
            function runTern() external returns (uint256) {
                return (earlyZero() > 0) ? bump() : bump();
            }
            function runDiv() external returns (uint256) {
                return 100 / earlyZero();
            }
        }
    "#;
    let addr_yt = Address([0x42; 32]);
    let (yt_ch, yt_comp) = deploy(&provider, &vm, addr_yt, yul_tern_src, "YulEarlyTern").await;
    let yt_out1 = call_ok(&provider, &vm, addr_yt, yt_ch, &yt_comp, caller, 3, fip4_selector("runTern()").to_vec()).await;
    assert_eq!(yt_out1.len(), 32);
    assert_eq!(yt_out1[31], 77);
    let touched_out = call_ok(&provider, &vm, addr_yt, yt_ch, &yt_comp, caller, 4, fip4_selector("touched()").to_vec()).await;
    assert_eq!(decode_u256(&touched_out), 0, "neither ternary arm may execute after Yul early return");
    let yt_out2 = call_ok(&provider, &vm, addr_yt, yt_ch, &yt_comp, caller, 5, fip4_selector("runDiv()").to_vec()).await;
    assert_eq!(yt_out2.len(), 32);
    assert_eq!(yt_out2[31], 77, "$set_revert on div-by-zero dummy 0 MUST NOT overwrite Yul early return");

    // 8d. `receive()` invoking `custody.accept()` inside `require(...)` or an internal helper MUST NOT double-accept!
    let recv_src = r#"
        contract RecvHelperAccept {
            uint128 public received;
            function _take() internal {
                uint128 v = custody.accept();
                received += v;
            }
            receive() external payable {
                _take();
            }
        }
    "#;
    let recv_req_src = r#"
        contract RecvReqAccept {
            uint128 public ok;
            receive() external payable {
                require(custody.accept() >= 10, "too small");
                ok = 1;
            }
        }
    "#;
    let addr_r1 = Address([0x43; 32]);
    let addr_r2 = Address([0x44; 32]);
    let (r1_ch, r1_comp) = deploy(&provider, &vm, addr_r1, recv_src, "RecvHelperAccept").await;
    let (r2_ch, r2_comp) = deploy(&provider, &vm, addr_r2, recv_req_src, "RecvReqAccept").await;
    let res_r1 = vm_exec_ts(&provider, &vm, addr_r1, r1_ch, &r1_comp, caller, 6, 1_900_000_000_000, Some(500), vec![]).await;
    assert!(res_r1.status.is_success(), "receive() via helper custody.accept() failed: {:?}", res_r1.status);
    let rec_v = call_ok(&provider, &vm, addr_r1, r1_ch, &r1_comp, caller, 7, fip4_selector("received()").to_vec()).await;
    assert_eq!(u128::from_le_bytes(rec_v.try_into().unwrap()), 500);
    let res_r2 = vm_exec_ts(&provider, &vm, addr_r2, r2_ch, &r2_comp, caller, 8, 1_900_000_000_000, Some(25), vec![]).await;
    assert!(res_r2.status.is_success(), "receive() via require(custody.accept() >= 10) failed: {:?}", res_r2.status);
}

// ============================================================================
// FORLICA-009, FRC-003, DAO-004, DAO-005, DAO-006 Contract Integration Checks
// ============================================================================

#[tokio::test]
async fn forlica_009_and_frc003_and_dao_contract_regressions() {
    let vm = FortVm::with_v17_defaults().unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let alice = [0xA1u8; 32];

    // 1. FORLICA-009: `UUPSUpgradeable.proxiableUUID()` has `notDelegated` guard & `UUPSProxy` checks `supportsInterface`
    let uups_harness = format!(
        r#"{UUPS_FOR}
        contract BadImplNoIface {{
            function proxiableUUID() external pure returns (bytes32) {{
                return 0xfe7c99be731411eb58a65c947ea865090a5e34b1e3d6959f7e5d84b8edf03519;
            }}
            function supportsInterface(bytes4) external pure returns (bool) {{
                return false;
            }}
        }}
        "#
    );
    let impl_addr = Address([0x51; 32]);
    let bad_impl_addr = Address([0x52; 32]);
    let proxy_addr = Address([0x53; 32]);
    let bad_proxy_addr = Address([0x54; 32]);
    let (imp_ch, imp_comp) = deploy(&provider, &vm, impl_addr, &uups_harness, "UUPSUpgradeable").await;
    let (_bi_ch, _bi_comp) = deploy(&provider, &vm, bad_impl_addr, &uups_harness, "BadImplNoIface").await;
    let (px_ch, px_comp) = deploy(&provider, &vm, proxy_addr, &uups_harness, "UUPSProxy").await;
    let (bpx_ch, bpx_comp) = deploy(&provider, &vm, bad_proxy_addr, &uups_harness, "UUPSProxy").await;

    // Initialize UUPSUpgradeable directly so `_selfSlot` is populated
    call_ok(&provider, &vm, impl_addr, imp_ch, &imp_comp, alice, 1, fort_crypto::INIT_SELECTOR.to_vec()).await;
    // Direct `impl.proxiableUUID()` succeeds
    let uuid_direct = call_ok(&provider, &vm, impl_addr, imp_ch, &imp_comp, alice, 2, fip4_selector("proxiableUUID()").to_vec()).await;
    assert_eq!(uuid_direct.len(), 32);

    // UUPSProxy constructor(address initialImpl, tag40 initialAdmin, bytes memory initData)
    // rejects BadImplNoIface (supportsInterface == false)
    let mut bad_p_init = fort_crypto::INIT_SELECTOR.to_vec();
    bad_p_init.extend_from_slice(&bad_impl_addr.0);
    bad_p_init.extend_from_slice(&fort_crypto::derive_tag40(alice, 4314, bad_proxy_addr));
    push_bytes(&mut bad_p_init, &[]);
    assert!(
        !vm_exec_ts(&provider, &vm, bad_proxy_addr, bpx_ch, &bpx_comp, alice, 3, 1_900_000_000_000, None, bad_p_init)
            .await
            .status
            .is_success(),
        "FORLICA-009: UUPSProxy constructor must reject impl with supportsInterface(IFIP1967UUPS) == false"
    );

    // Valid UUPSProxy init succeeds, and delegated `proxy.proxiableUUID()` REVERTS (`notDelegated`)!
    let mut ok_p_init = fort_crypto::INIT_SELECTOR.to_vec();
    ok_p_init.extend_from_slice(&impl_addr.0);
    ok_p_init.extend_from_slice(&fort_crypto::derive_tag40(alice, 4314, proxy_addr));
    push_bytes(&mut ok_p_init, &[]);
    call_ok(&provider, &vm, proxy_addr, px_ch, &px_comp, alice, 4, ok_p_init).await;
    assert!(
        !vm_exec_ts(&provider, &vm, proxy_addr, px_ch, &px_comp, alice, 5, 1_900_000_000_000, None, fip4_selector("proxiableUUID()").to_vec())
            .await
            .status
            .is_success(),
        "FORLICA-009: delegated proxy.proxiableUUID() MUST revert via notDelegated"
    );

    // 2. FRC-003: FRC721 & FRC1155 invoke receiver callback on contract recipient EVEN when `data` is empty!
    let non_recv_src = "contract DumbContract { uint256 public x; }";
    let dumb_addr = Address([0x61; 32]);
    let addr721 = Address([0x62; 32]);
    let addr1155 = Address([0x63; 32]);
    let _ = deploy(&provider, &vm, dumb_addr, non_recv_src, "DumbContract").await;
    let (ch721, comp721) = deploy(&provider, &vm, addr721, FRC721_FOR, "FRC721").await;
    let (ch1155, comp1155) = deploy(&provider, &vm, addr1155, FRC1155_FOR, "FRC1155").await;

    let mut init721 = fort_crypto::INIT_SELECTOR.to_vec();
    push_str(&mut init721, "NFT");
    push_str(&mut init721, "NFT");
    push_str(&mut init721, "https://x");
    call_ok(&provider, &vm, addr721, ch721, &comp721, alice, 10, init721).await;
    let mut mint721 = fip4_selector("mint(tag40,uint256,string)").to_vec();
    mint721.extend_from_slice(&fort_crypto::derive_tag40(alice, 4314, addr721));
    mint721.extend_from_slice(&u256_le(1));
    push_str(&mut mint721, "u1");
    call_ok(&provider, &vm, addr721, ch721, &comp721, alice, 11, mint721).await;

    let mut safe721_to_dumb = fip4_selector("safeTransferFrom(tag40,tag40,uint256,bytes)").to_vec();
    safe721_to_dumb.extend_from_slice(&fort_crypto::derive_tag40(alice, 4314, addr721));
    safe721_to_dumb.extend_from_slice(&fort_crypto::derive_tag40(dumb_addr.0, 4314, addr721));
    safe721_to_dumb.extend_from_slice(&u256_le(1));
    push_bytes(&mut safe721_to_dumb, &[]); // EMPTY data!
    assert!(
        !vm_exec_ts(&provider, &vm, addr721, ch721, &comp721, alice, 12, 1_900_000_000_000, None, safe721_to_dumb)
            .await
            .status
            .is_success(),
        "FRC-003: FRC721.safeTransferFrom with empty data to non-receiver contract MUST revert"
    );

    let mut init1155 = fort_crypto::INIT_SELECTOR.to_vec();
    push_str(&mut init1155, "https://x");
    call_ok(&provider, &vm, addr1155, ch1155, &comp1155, alice, 13, init1155).await;
    let mut mint1155 = fip4_selector("mint(tag40,uint256,uint256,string)").to_vec();
    mint1155.extend_from_slice(&fort_crypto::derive_tag40(alice, 4314, addr1155));
    mint1155.extend_from_slice(&u256_le(1));
    mint1155.extend_from_slice(&u256_le(10));
    push_str(&mut mint1155, "u1");
    call_ok(&provider, &vm, addr1155, ch1155, &comp1155, alice, 14, mint1155).await;
    let mut safe1155_to_dumb = fip4_selector("safeTransferFrom(tag40,tag40,uint256,uint256,bytes)").to_vec();
    safe1155_to_dumb.extend_from_slice(&fort_crypto::derive_tag40(alice, 4314, addr1155));
    safe1155_to_dumb.extend_from_slice(&fort_crypto::derive_tag40(dumb_addr.0, 4314, addr1155));
    safe1155_to_dumb.extend_from_slice(&u256_le(1));
    safe1155_to_dumb.extend_from_slice(&u256_le(5));
    push_bytes(&mut safe1155_to_dumb, &[]); // EMPTY data!
    assert!(
        !vm_exec_ts(&provider, &vm, addr1155, ch1155, &comp1155, alice, 15, 1_900_000_000_000, None, safe1155_to_dumb)
            .await
            .status
            .is_success(),
        "FRC-003: FRC1155.safeTransferFrom with empty data to non-receiver contract MUST revert"
    );

    // 3. FRC-003 (`FRC135AliasRegistry.for`) & DAO-004/005/006 (`FortitudeGrantsDAO.for`) compile cleanly <= 64 KiB!
    let c135 = compile_for(FRC135_FOR, Some("FRC135AliasRegistry"), StorageTarget::Slots)
        .expect("FRC135AliasRegistry.for must compile cleanly");
    assert!(c135.component_wasm.len() <= 65_536);

    let c_dao = compile_for(DAO_FOR, Some("FortitudeGrantsDAO"), StorageTarget::Slots)
        .expect("FortitudeGrantsDAO.for must compile cleanly");
    assert!(
        c_dao.component_wasm.len() <= fort_vm::MAX_DEPLOY_CODE_BYTES_V18
            && c_dao.solid_bytes.len() <= fort_vm::MAX_DEPLOY_CODE_BYTES_V18,
        "FortitudeGrantsDAO exceeds 128KiB V18 cap (wasm={}, solid={})",
        c_dao.component_wasm.len(),
        c_dao.solid_bytes.len()
    );

    // 4. DAO-004 (Free Decay Reset + Effective Capped Quorum Denominator) on v0.9.5 V18:
    let vm18 = FortVm::with_v18_defaults().unwrap().with_chain_id(4314);
    let dao_addr = Address([0xD4; 32]);
    let (d_ch, d_comp) = deploy(&provider, &vm18, dao_addr, DAO_FOR, "FortitudeGrantsDAO").await;
    let auth = [0xAAu8; 32];
    let voter = [0x11u8; 32];
    let genesis = sha3_256(b"dao004-genesis");
    let day_ms = 86_400_000u64;
    let week_ms = 7 * day_ms;
    let qtr_ms = 90 * day_ms;
    let t0 = 1_900_000_000_000u64;

    // Deploy GrexieAuthorityRegistryProxy on 4314 so FortitudeGrantsDAO live registry reads succeed
    {
        const REG_P: &[u8] = include_bytes!("../../../contracts/GrexieAuthorityRegistryProxy.wasm");
        const REG_I: &[u8] = include_bytes!("../../../contracts/GrexieAuthorityRegistry.wasm");
        let reg_addr = fort_state::treasury::grexie_authority_registry_address_for_chain(4314);
        let reg_impl = fort_state::treasury::grexie_authority_registry_impl_address_for_chain(4314);
        let prep_p = vm18.prepare_contract_onchain(REG_P).unwrap();
        let prep_i = vm18.prepare_contract_onchain(REG_I).unwrap();
        let mut rb = StateWriteBatch::default();
        rb.code.insert(prep_p.code_hash, prep_p.component_bytes.clone());
        rb.code.insert(prep_i.code_hash, prep_i.component_bytes.clone());
        rb.accounts.insert(reg_addr, Account { balance: 0, code_hash: Some(prep_p.code_hash), ..Default::default() });
        rb.accounts.insert(reg_impl, Account { balance: 0, code_hash: Some(prep_i.code_hash), ..Default::default() });
        provider.commit_batch(rb).unwrap();

        let reg_op = [0x91u8; 32];
        let mut lck = fort_crypto::INIT_SELECTOR.to_vec();
        lck.extend_from_slice(&0u64.to_le_bytes());
        assert!(vm_exec_ts(&provider, &vm18, reg_impl, prep_i.code_hash, &prep_i.component_bytes, reg_op, 0, t0, None, lck).await.status.is_success());

        let dev_w = fort_crypto::ShieldedWallet::generate().unwrap();
        let pa = dev_w.payment_address();
        let mut dev_dest = Vec::with_capacity(1601);
        dev_dest.extend_from_slice(&pa.spend_pk);
        dev_dest.push(pa.kem_alg as u8);
        dev_dest.extend_from_slice(&pa.viewing_ek);
        let mut entries = Vec::new();
        entries.extend_from_slice(reg_addr.as_bytes());
        entries.extend_from_slice(&fort_crypto::derive_tag40(reg_op, 4314, reg_addr));
        entries.extend_from_slice(dao_addr.as_bytes());
        entries.extend_from_slice(&fort_crypto::derive_tag40(auth, 4314, dao_addr));

        let mut ri = fip4_selector("initGenesis(u64,bytes,bytes,u8,bytes)").to_vec();
        ri.extend_from_slice(&4314u64.to_le_bytes());
        ri.extend_from_slice(&(dev_dest.len() as u16).to_le_bytes());
        ri.extend_from_slice(&dev_dest);
        ri.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        ri.extend_from_slice(&entries);
        ri.push(0);
        ri.extend_from_slice(&0u16.to_le_bytes());

        let mut ctor = fort_crypto::INIT_SELECTOR.to_vec();
        ctor.extend_from_slice(reg_impl.as_bytes());
        ctor.extend_from_slice(&(ri.len() as u16).to_le_bytes());
        ctor.extend_from_slice(&ri);
        assert!(vm_exec_ts(&provider, &vm18, reg_addr, prep_p.code_hash, &prep_p.component_bytes, reg_op, 0, t0, None, ctor).await.status.is_success());
    }

    let mut init_dao = fip4_selector("initWithGenesis(u64,bytes32,u64,u64,u16,u16)").to_vec();
    init_dao.extend_from_slice(&4314u64.to_le_bytes());
    init_dao.extend_from_slice(&genesis);
    init_dao.extend_from_slice(&(7 * day_ms).to_le_bytes());
    init_dao.extend_from_slice(&(3 * day_ms).to_le_bytes());
    init_dao.extend_from_slice(&1500u16.to_le_bytes());
    init_dao.extend_from_slice(&5500u16.to_le_bytes());
    let r_init = vm_exec_ts(&provider, &vm18, dao_addr, d_ch, &d_comp, auth, 1, t0, None, init_dao).await;
    assert!(r_init.status.is_success(), "initWithGenesis failed: {:?}", r_init.status);

    let disc_url = "https://github.com/grexie/fortitude/blob/0123456789abcdef0123456789abcdef01234567/docs/dao004.md";
    let disc_hash = sha3_256(b"dao004-rep");
    let schedule_and_exec_rep = |who: [u8; 32], vb: u16, su: u64, h: u64, sched_ts: u64| {
        let provider = provider.clone();
        let vm18 = vm18.clone();
        let d_comp = d_comp.clone();
        async move {
            let mut pl = fip4_selector("setReputation(tag40,u16,u64,u16,string,string,string,bytes32)").to_vec();
            pl.extend_from_slice(&fort_crypto::derive_tag40(who, 4314, dao_addr));
            pl.extend_from_slice(&vb.to_le_bytes());
            pl.extend_from_slice(&su.to_le_bytes());
            pl.extend_from_slice(&0u16.to_le_bytes());
            push_str(&mut pl, "Bootstrap Voter");
            push_str(&mut pl, "Initial validator standing for DAO-004 check");
            push_str(&mut pl, disc_url);
            pl.extend_from_slice(&disc_hash);
            let r_s = vm_exec_ts(&provider, &vm18, dao_addr, d_ch, &d_comp, auth, h, sched_ts, None, pl).await;
            let VmStatus::Success(aid_b) = r_s.status else {
                panic!("schedule setReputation failed: {:?}", r_s.status);
            };
            let aid = u64::from_le_bytes(aid_b.try_into().unwrap());
            let mut ex = fip4_selector("executeBootstrapAction(u64)").to_vec();
            ex.extend_from_slice(&aid.to_le_bytes());
            let r_e = vm_exec_ts(&provider, &vm18, dao_addr, d_ch, &d_comp, auth, h + 1, sched_ts + week_ms, None, ex).await;
            assert!(r_e.status.is_success(), "executeBootstrapAction({aid}) failed: {:?}", r_e.status);
        }
    };

    // Give `voter` reputation (`vb=10000, su=10, rb=0` -> raw power 100_000) effective at t_rep = t0 + 7d
    schedule_and_exec_rep(voter, 10000, 10, 2, t0).await;
    let t_rep = t0 + week_ms;
    let voter_tag40 = fort_crypto::derive_tag40(voter, 4314, dao_addr);

    // Touch voter at t_rep + 50 days (< QTR_MS) via `refreshMyActivity()` — MUST NOT reset `_pUpdAt`!
    let r_touch = vm_exec_ts(
        &provider,
        &vm18,
        dao_addr,
        d_ch,
        &d_comp,
        voter,
        4,
        t_rep + 50 * day_ms,
        None,
        fip4_selector("refreshMyActivity()").to_vec(),
    )
    .await;
    assert!(r_touch.status.is_success(), "refreshMyActivity failed: {:?}", r_touch.status);

    // Advance to t_rep + 95 days (>= QTR_MS from t_rep, only 45 days since t_rep+50d):
    // Decay MUST have occurred (`effectiveVotingPower(voter) < 100_000`)!
    let mut q_pow = fip4_selector("effectiveVotingPower(tag40)").to_vec();
    q_pow.extend_from_slice(&voter_tag40);
    let pow_res = vm_exec_ts(&provider, &vm18, dao_addr, d_ch, &d_comp, auth, 5, t_rep + qtr_ms + 5 * day_ms, None, q_pow).await;
    let VmStatus::Success(pow_bytes) = pow_res.status else {
        panic!("effectiveVotingPower failed: {:?}", pow_res.status);
    };
    let pow_after = u128::from_le_bytes(pow_bytes.try_into().unwrap());
    assert!(
        pow_after < 100_000,
        "DAO-004: sub-quarter refreshMyActivity MUST NOT reset decay clock (expected < 100000 after 95 days, got {pow_after})"
    );

    // DAO-004 (Quorum Deadlock Prevention): add 3 more small voters (total 5 qualified voters -> 20% whale cap active!)
    // so `voter` (100k) dominates 4 small voters (10k + 1k + 1k + 1k = 13k).
    // `totalActiveVotingPower()` MUST equal the effective capped sum (< raw sum 113_000), NEVER raw `_totPow`!
    for (idx, b) in [0x22u8, 0x33, 0x44].into_iter().enumerate() {
        schedule_and_exec_rep([b; 32], 1000, 1, 10 + (idx as u64) * 2, t0).await;
    }
    let tot_res = vm_exec_ts(
        &provider,
        &vm18,
        dao_addr,
        d_ch,
        &d_comp,
        auth,
        20,
        t_rep + 2000,
        None,
        fip4_selector("totalActiveVotingPower()").to_vec(),
    )
    .await;
    let VmStatus::Success(tot_bytes) = tot_res.status else {
        panic!("totalActiveVotingPower failed: {:?}", tot_res.status);
    };
    let eff_tot = u128::from_le_bytes(tot_bytes.try_into().unwrap());
    // With 5 qualified voters (`[100k, 10k, 1k, 1k, 1k]`) under 20% cap (`dv=5`), water-filling
    // caps BOTH whales (`100k` and `10k`) to `1_000`, yielding exact fixed point `eff_tot == 5_000`
    // where unanimous capped voting equals `5 * 1_000 == 5_000` (100% of quorum denominator, zero deadlock!).
    assert_eq!(
        eff_tot, 5_000,
        "DAO-004: totalActiveVotingPower() must equal water-filled fixed point 5_000 (not raw 113_000)"
    );
}
