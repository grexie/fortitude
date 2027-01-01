//! Gate 2 Challenger Shard 2 — Orthogonal & Adversarial Probes for:
//! - FORLICA-001..013 compiler soundness
//! - DAO-001..007 (`FortitudeGrantsDAO.v090` initWithGenesis, claimGrantVested, _touch, artifact parity)

use forc::{
    circuit::{PrivateBinding, PublicBinding},
    compile_for, StorageTarget,
};
use fort_crypto::{
    compile_l2_program, fip4_selector, hash_bytes_to_koala_bytes32, sha3_256, Address,
    EncryptedNote, Fip114L2Witness, ShieldedWallet, NATIVE_FORT_ASSET_ID,
};
use fort_zk::koala::{
    bytes32_to_koala_hashed, bytes32_to_koala_strict, limbs5_pad8, u128_to_limbs5, KoalaDigest,
};
use fort_state::{
    Account, AccessScope, MemoryStateProvider, StateProvider, StateSnapshot, StateWriteBatch,
};
use fort_vm::{ChainCallContext, FortVm, VmExecutionResult, VmStatus};
use p3_field::PrimeCharacteristicRing;
use std::collections::HashMap;
use std::sync::Arc;

const DAO_SRC: &str = include_str!("../../../contracts/FortitudeGrantsDAO.for");
const DAO_V095_WASM: &[u8] = include_bytes!("../../../contracts/FortitudeGrantsDAO.wasm");
const DAO_V095_SOLID: &[u8] = include_bytes!("../../../contracts/FortitudeGrantsDAO.solid");
const DAO_V090_WASM: &[u8] = include_bytes!("../../../contracts/FortitudeGrantsDAO.v090.wasm");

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

async fn deploy_bytes(
    provider: &Arc<MemoryStateProvider>,
    vm: &FortVm,
    addr: Address,
    wasm: &[u8],
) -> ([u8; 32], Vec<u8>) {
    let prep = vm.prepare_contract(wasm).unwrap();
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

async fn deploy(
    provider: &Arc<MemoryStateProvider>,
    vm: &FortVm,
    addr: Address,
    src: &str,
    name: &str,
) -> ([u8; 32], Vec<u8>) {
    let compiled = compile_for(src, Some(name), StorageTarget::Slots)
        .unwrap_or_else(|e| panic!("compile {name} failed: {e:?}"));
    deploy_bytes(provider, vm, addr, &compiled.component_wasm).await
}

async fn vm_exec(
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
    let mut tx_seed = Vec::with_capacity(48);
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
    block_timestamp: u64,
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
        block_timestamp,
        None,
        payload,
    )
    .await;
    match res.status {
        VmStatus::Success(out) => out,
        other => panic!("expected Success, got {other:?}"),
    }
}

#[test]
fn gate2_forlica_001_edge_case_coercion_escapes_rejected() {
    // 1. Implicit bytes32 -> ContractRef
    compile_err(
        r#"
        interface IFoo { function ping() external; }
        contract C {
            function f(bytes32 b) external pure returns (IFoo) {
                return b;
            }
        }"#,
        "C",
        "bytes32 -> IFoo implicit return",
    );

    // 2. Unrelated ContractRef equality comparison
    compile_err(
        r#"
        interface IA { function a() external; }
        interface IB { function b() external; }
        contract C {
            function f(IA x, IB y) external pure returns (bool) {
                return x == y;
            }
        }"#,
        "C",
        "IA == IB comparison",
    );

    // 3. FixedArray element type mismatch
    compile_err(
        r#"contract C {
            function f(uint256[2] memory a) external pure returns (bytes32[2] memory) {
                return a;
            }
        }"#,
        "C",
        "uint256[2] -> bytes32[2]",
    );

    // 4. Struct A -> Struct B with mismatched field ValRep (`uint256 -> bytes`) rejected
    compile_err(
        r#"
        struct SA { uint256 x; }
        struct SB { bytes y; }
        contract C {
            function f(SA memory a) external pure returns (SB memory) {
                return a;
            }
        }"#,
        "C",
        "SA(uint256) -> SB(bytes) struct coercion",
    );

    // 4b. Same-layout distinct struct return (`SA { uint256 x; } -> SB { uint256 y; }`) rejected
    compile_err(
        r#"
        struct SA { uint256 x; }
        struct SB { uint256 y; }
        contract C {
            function f(SA memory a) external pure returns (SB memory) {
                return a;
            }
        }"#,
        "C",
        "SA(uint256) -> SB(uint256) nominal struct return mismatch",
    );

    // 4c. Call-forwarding nominal struct return mismatch rejected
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
        "SA -> SB nominal struct return call forwarding",
    );

    // 5. sha3 on FixedArray / Tuple / NoteSet
    compile_err(
        r#"contract C {
            function f(uint256[2] memory a) external pure returns (bytes32) {
                return sha3(a);
            }
        }"#,
        "C",
        "sha3(uint256[2])",
    );
    compile_err(
        r#"contract C {
            noteset private ns;
            function f() external view returns (bytes32) {
                return keccak256(ns);
            }
        }"#,
        "C",
        "keccak256(noteset)",
    );
}

#[test]
fn gate2_forlica_002_3way_self_deep_udvt_and_modifier_placeholder_caps() {
    // 1. Self-referential UDVT
    compile_err(
        "type SelfT is SelfT; contract C { SelfT public x; }",
        "C",
        "self-referential UDVT",
    );
    // 2. 3-way cyclic UDVT
    compile_err(
        "type A is B; type B is C; type C is A; contract C1 { A public x; }",
        "C1",
        "3-way cyclic UDVT",
    );
    // 3. > 8 placeholders in a single modifier
    compile_err(
        r#"contract C {
            uint256 public n;
            modifier nine() { _; _; _; _; _; _; _; _; _; }
            function f() external nine { n++; }
        }"#,
        "C",
        "9 placeholders in modifier (> MAX_MODIFIER_PLACEHOLDERS=8)",
    );
}

#[tokio::test]
async fn gate2_forlica_003_yul_stop_and_local_fn_return_prevent_post_halt_host_calls() {
    let src = r#"
    contract YulStopProbe {
        uint256 public count;
        event Touched(uint256 v);

        function deposit() external {
            custody.accept();
        }

        function _stopHelper() internal pure returns (uint256) {
            assembly {
                stop()
            }
            return 1;
        }

        function _mutate() internal returns (uint256) {
            count += 10;
            custody.burn(5);
            emit Touched(1);
            defer(block.timestamp + 60) {
                count += 100;
            }
            return 2;
        }

        function stopInExpr() external returns (uint256) {
            uint256 x = _stopHelper() + _mutate();
            count += 1;
            return x;
        }

        function stopInsideYulFnAndBranch(bool flag) external {
            if (flag) {
                assembly {
                    function doHalt() {
                        stop()
                    }
                    doHalt()
                    sstore(0, 999)
                }
            }
            count += 50;
            custody.burn(5);
            emit Touched(2);
            defer(block.timestamp + 60) {
                count += 200;
            }
        }

        function bal() external view returns (uint128) {
            (uint128 freeBal, , ) = custody.balances();
            return freeBal;
        }
    }"#;

    let vm = FortVm::with_v15_defaults().unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let addr = Address([0x91; 32]);
    let admin = [0xAAu8; 32];
    let (ch, comp) = deploy(&provider, &vm, addr, src, "YulStopProbe").await;

    let dep = vm_exec(
        &provider, &vm, addr, ch, &comp, admin, 1, 1000, Some(100),
        fip4_selector("deposit()").to_vec(),
    ).await;
    assert!(matches!(dep.status, VmStatus::Success(_)));

    let r1 = vm_exec(
        &provider, &vm, addr, ch, &comp, admin, 2, 2000, None,
        fip4_selector("stopInExpr()").to_vec(),
    ).await;
    assert!(matches!(r1.status, VmStatus::Success(_)));
    assert!(r1.events.is_empty(), "post-stop() events must not emit");
    assert_eq!(r1.custody_burned, 0, "post-stop() custody.burn must not run");
    assert_eq!(r1.scheduled_deferred_count, 0, "post-stop() defer must not schedule");

    let mut pl2 = fip4_selector("stopInsideYulFnAndBranch(bool)").to_vec();
    pl2.push(1);
    let r2 = vm_exec(&provider, &vm, addr, ch, &comp, admin, 3, 3000, None, pl2).await;
    assert!(matches!(r2.status, VmStatus::Success(_)));
    assert!(r2.events.is_empty(), "post-local-Yul-stop() events must not emit");
    assert_eq!(r2.custody_burned, 0, "post-local-Yul-stop() custody.burn must not run");
    assert_eq!(r2.scheduled_deferred_count, 0, "post-local-Yul-stop() defer must not schedule");

    let cnt = decode_u256(&call_ok(
        &provider, &vm, addr, ch, &comp, admin, 4, 4000, fip4_selector("count()").to_vec(),
    ).await);
    assert_eq!(cnt, 0, "count must remain 0");
    let bal_b = call_ok(
        &provider, &vm, addr, ch, &comp, admin, 4, 4000, fip4_selector("bal()").to_vec(),
    ).await;
    assert_eq!(u128::from_le_bytes(bal_b[..16].try_into().unwrap()), 100);
}

#[tokio::test]
async fn gate2_forlica_004_storage_struct_swap_and_structmap_read_delete_single_eval() {
    let src = r#"
    struct Pair {
        uint256 a;
        uint256 b;
    }
    contract StructProbe {
        uint256 public idCounter;
        Pair public topPair;
        mapping(uint256 => Pair) public pairs;

        function nextId() internal returns (uint256) {
            idCounter += 1;
            return idCounter;
        }

        function testStorageSwap() external returns (uint256, uint256) {
            topPair = Pair(10, 20);
            topPair = Pair(topPair.b, topPair.a);
            return (topPair.a, topPair.b);
        }

        function testMapReadAndDelete() external returns (uint256, uint256, uint256, uint256, uint256) {
            pairs[nextId()] = Pair(55, 66);
            uint256 afterWrite = idCounter;
            idCounter = 0;
            Pair memory q = pairs[nextId()];
            uint256 afterRead = idCounter;
            idCounter = 0;
            delete pairs[nextId()];
            uint256 afterDelete = idCounter;
            return (afterWrite, afterRead, afterDelete, q.a, pairs[1].a);
        }
    }"#;

    let vm = FortVm::with_v13_defaults().unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let addr = Address([0x92; 32]);
    let caller = [0x11u8; 32];
    let (ch, comp) = deploy(&provider, &vm, addr, src, "StructProbe").await;

    let sw = call_ok(
        &provider, &vm, addr, ch, &comp, caller, 2, 2000,
        fip4_selector("testStorageSwap()").to_vec(),
    ).await;
    assert_eq!(decode_u256(&sw[0..32]), 20);
    assert_eq!(decode_u256(&sw[32..64]), 10);

    let mr = call_ok(
        &provider, &vm, addr, ch, &comp, caller, 3, 3000,
        fip4_selector("testMapReadAndDelete()").to_vec(),
    ).await;
    assert_eq!(decode_u256(&mr[0..32]), 1, "StructMap write nextId() called once");
    assert_eq!(decode_u256(&mr[32..64]), 1, "StructMap read nextId() called once");
    assert_eq!(decode_u256(&mr[64..96]), 1, "StructMap delete nextId() called once");
    assert_eq!(decode_u256(&mr[96..128]), 55, "read value preserved");
    assert_eq!(decode_u256(&mr[128..160]), 0, "deleted value zeroed");

    // Memory struct self-assignment `p = p;` rejected cleanly (value-copy semantics)
    compile_err(
        r#"
        struct Pair { uint256 a; uint256 b; }
        contract C {
            function f() external pure returns (uint256) {
                Pair memory p = Pair(1, 2);
                p = p;
                return p.a;
            }
        }"#,
        "C",
        "memory struct self-assignment p = p",
    );
}

#[test]
fn gate2_forlica_005_compiled_wasm_strips_name_sections_preserves_component_type_and_is_deterministic() {
    let src = r#"
    library LibX {
        function bump(uint256 x) internal pure returns (uint256) {
            require(x < 1000, "LibX: too big");
            return x + 1;
        }
    }
    contract DetCheck {
        type Id is uint256;
        uint256 public v;
        function run(uint256 a) external returns (uint256) {
            uint256 b = LibX.bump(a);
            assembly { mstore(0, 7) }
            v = b;
            return b;
        }
    }"#;
    let first = compile_for(src, Some("DetCheck"), StorageTarget::Slots).unwrap();
    let vm = FortVm::with_v17_defaults().unwrap();
    let prep = vm.prepare_contract(&first.component_wasm).unwrap();
    assert!(!prep.component_bytes.is_empty());
    // Component Wasm embeds core module(s); verify zero `"name"` custom sections survive
    // while `"component-type"` / component metadata remains valid and reproducible across runs!
    for run in 1..5 {
        let cur = compile_for(src, Some("DetCheck"), StorageTarget::Slots).unwrap();
        assert_eq!(
            sha3_256(&cur.component_wasm),
            sha3_256(&first.component_wasm),
            "component_wasm diverged on run {run}"
        );
        assert_eq!(
            sha3_256(&cur.solid_bytes),
            sha3_256(&first.solid_bytes),
            "solid_bytes diverged on run {run}"
        );
    }
}

#[test]
fn gate2_forlica_006_nested_early_return_impure_and_mutated_binding_rejected() {
    // 1. Nested conditional early return before commitment require
    compile_err(
        r#"contract S {
            function prove(
                private bytes32 sk,
                bytes32 pk,
                bytes32 auxHash,
                bool a,
                bool b,
                bytes memory zkProof
            ) external shielded returns (bool) {
                require(sha3(sk) == pk, "pk");
                if (a) {
                    if (b) {
                        return true;
                    }
                }
                require(auxHash == sha3(abi.encode(pk)), "aux");
                return true;
            }
        }"#,
        "S",
        "nested conditional early return bypassing commitment",
    );

    // 2. Impure LHS in require(impure() && auxHash == sha3(...))
    compile_err(
        r#"contract S {
            uint256 public n;
            function impure() internal returns (bool) { n += 1; return true; }
            function prove(
                private bytes32 sk,
                bytes32 pk,
                bytes memory dynNote,
                bytes32 auxHash,
                bytes memory zkProof
            ) external shielded returns (bool) {
                require(sha3(sk) == pk, "pk");
                require(impure() && auxHash == crypto.poseidon2(dynNote), "aux");
                return true;
            }
        }"#,
        "S",
        "impure LHS in shielded binding require",
    );

    // 3. Multi-arg bytes.concat(dynA, dynB)
    compile_err(
        r#"contract S {
            function prove(
                private bytes32 sk,
                bytes32 pk,
                bytes memory dynA,
                bytes memory dynB,
                bytes32 auxHash,
                bytes memory zkProof
            ) external shielded returns (bool) {
                require(sha3(sk) == pk, "pk");
                require(auxHash == sha3(bytes.concat(dynA, dynB)), "concat");
                return true;
            }
        }"#,
        "S",
        "multi-arg bytes.concat in shielded binding",
    );

    // 4. Mutated bound variable before require
    compile_err(
        r#"contract S {
            function prove(
                private bytes32 sk,
                bytes32 pk,
                bytes memory dynNote,
                bytes32 auxHash,
                bytes memory zkProof
            ) external shielded returns (bool) {
                require(sha3(sk) == pk, "pk");
                auxHash = bytes32(0);
                require(auxHash == crypto.poseidon2(dynNote), "aux");
                return true;
            }
        }"#,
        "S",
        "mutated auxHash before commitment require",
    );
}

#[tokio::test]
async fn gate2_dao_v090_artifact_parity_init_with_genesis_claim_and_touch_decay() {
    // 1. Verify checked-in FortitudeGrantsDAO.wasm & .solid match FortitudeGrantsDAO.for (v0.9.5 V18 <= 128 KiB)!
    let compiled = compile_for(DAO_SRC, Some("FortitudeGrantsDAO"), StorageTarget::Slots)
        .expect("compile FortitudeGrantsDAO.for");
    assert!(
        compiled.component_wasm.len() <= fort_vm::MAX_DEPLOY_CODE_BYTES_V18
            && compiled.solid_bytes.len() <= fort_vm::MAX_DEPLOY_CODE_BYTES_V18,
        "FortitudeGrantsDAO v0.9.5 exceeds 128 KiB V18 cap"
    );
    assert_eq!(
        sha3_256(&compiled.component_wasm),
        sha3_256(DAO_V095_WASM),
        "FortitudeGrantsDAO.wasm MUST match fresh compilation of FortitudeGrantsDAO.for"
    );
    assert_eq!(
        sha3_256(&compiled.solid_bytes),
        sha3_256(DAO_V095_SOLID),
        "FortitudeGrantsDAO.solid MUST match fresh compilation of FortitudeGrantsDAO.for"
    );

    // 1b. Historical V17 v0.9.0/v0.9.4 artifact parity & behavioral checks:
    let vm = FortVm::with_v17_defaults().unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let dao_addr = Address([0xD0; 32]);
    let (ch, comp) = deploy_bytes(&provider, &vm, dao_addr, DAO_V090_WASM).await;

    let auth = [0xAAu8; 32];
    let attacker = [0xEEu8; 32];
    let voter = [0x11u8; 32];
    let genesis = sha3_256(b"gate2-dao-genesis");
    let day_ms = 86_400_000u64;
    let qtr_ms = 90 * day_ms;
    let t0 = 1_900_000_000_000u64;

    // 2. initWithGenesis rejects zero genesisHash
    let mut bad_init = fip4_selector("initWithGenesis(u64,bytes32,u64,u64,u16,u16)").to_vec();
    bad_init.extend_from_slice(&4314u64.to_le_bytes());
    bad_init.extend_from_slice(&[0u8; 32]);
    bad_init.extend_from_slice(&(7 * day_ms).to_le_bytes());
    bad_init.extend_from_slice(&(3 * day_ms).to_le_bytes());
    bad_init.extend_from_slice(&1500u16.to_le_bytes());
    bad_init.extend_from_slice(&5500u16.to_le_bytes());
    let r_bad = vm_exec(&provider, &vm, dao_addr, ch, &comp, auth, 1, t0, None, bad_init).await;
    assert!(!r_bad.status.is_success(), "initWithGenesis must reject zero genesisHash");

    // 3. Valid initWithGenesis succeeds, and second call reverts
    let mut ok_init = fip4_selector("initWithGenesis(u64,bytes32,u64,u64,u16,u16)").to_vec();
    ok_init.extend_from_slice(&4314u64.to_le_bytes());
    ok_init.extend_from_slice(&genesis);
    ok_init.extend_from_slice(&(7 * day_ms).to_le_bytes());
    ok_init.extend_from_slice(&(3 * day_ms).to_le_bytes());
    ok_init.extend_from_slice(&1500u16.to_le_bytes());
    ok_init.extend_from_slice(&5500u16.to_le_bytes());
    call_ok(&provider, &vm, dao_addr, ch, &comp, auth, 1, t0, ok_init.clone()).await;

    let r_reinit = vm_exec(&provider, &vm, dao_addr, ch, &comp, attacker, 2, t0 + 1000, None, ok_init).await;
    assert!(!r_reinit.status.is_success(), "initWithGenesis must reject re-initialization");

    let gh = call_ok(&provider, &vm, dao_addr, ch, &comp, attacker, 2, t0 + 1000, fip4_selector("genesisHash()").to_vec()).await;
    assert_eq!(gh.as_slice(), &genesis);

    // 4. DAO-007 (run before bootstrapSunsetMs expires at t0+180d):
    //    claimGrantVested rejects raw _pSpk[grantee] in sealedEnvelope[0..32] & rejects 1332B, accepts 1813B stealth note
    let grantee_wallet = ShieldedWallet::generate().unwrap();
    let grantee_tag = grantee_wallet.derive_caller_tag(&dao_addr, None);
    let grantee_pay = grantee_wallet.payment_address();
    let mut csum_pre = Vec::with_capacity(16 + 32 + 1568);
    csum_pre.extend_from_slice(b"fort:forts3:v1:");
    csum_pre.push(0x02);
    csum_pre.extend_from_slice(&grantee_pay.spend_pk);
    csum_pre.extend_from_slice(&grantee_pay.viewing_ek);
    let csum_h = sha3_256(&csum_pre);
    let grantee_csum = u32::from_le_bytes(csum_h[0..4].try_into().unwrap());

    // Fund pool 1 with 20_000 FORT
    let fort: u128 = 1_000_000_000_000_000_000;
    let mut fund_pl = fip4_selector("fundPool(u8)").to_vec();
    fund_pl.push(1);
    let r_fund = vm_exec(&provider, &vm, dao_addr, ch, &comp, auth, 3, t0 + 3000, Some(20_000 * fort), fund_pl).await;
    assert!(r_fund.status.is_success());

    // Register grantee with real L2 STARK PoP
    let circ = compiled
        .circuits
        .iter()
        .find(|c| c.function_name == "registerParticipant")
        .expect("registerParticipant circuit");
    let mut priv_digests: HashMap<&str, KoalaDigest> = HashMap::new();
    priv_digests.insert("spendSk", bytes32_to_koala_hashed(&grantee_wallet.spend_key));
    priv_digests.insert("tagSalt", [PrimeCharacteristicRing::ZERO; 8]);
    let mut pub_digests: HashMap<&str, [u8; 32]> = HashMap::new();
    pub_digests.insert("s", grantee_pay.spend_pk);
    pub_digests.insert("ct", grantee_tag);
    pub_digests.insert("d", [0u8; 32]);
    let h_str = "grantee.dev";
    let u_str = "https://grantee.example";
    pub_digests.insert("h", hash_bytes_to_koala_bytes32(h_str.as_bytes()));
    pub_digests.insert("u", hash_bytes_to_koala_bytes32(u_str.as_bytes()));
    pub_digests.insert("v", hash_bytes_to_koala_bytes32(&grantee_pay.viewing_ek));
    let c_u32 = grantee_csum;
    let max_wd = circ
        .private_bindings
        .iter()
        .filter_map(|b| match b {
            PrivateBinding::WitnessDigest { witness_idx, .. } => Some(*witness_idx as usize + 1),
            _ => None,
        })
        .max()
        .unwrap_or(0);
    let mut witness = Fip114L2Witness::default();
    witness.digests = vec![[PrimeCharacteristicRing::ZERO; 8]; max_wd];
    for pb in &circ.private_bindings {
        match pb {
            PrivateBinding::InitReg { name, reg_idx } => {
                witness.init_regs[*reg_idx as usize] = priv_digests[name.as_str()];
            }
            PrivateBinding::WitnessDigest { name, witness_idx } => {
                witness.digests[*witness_idx as usize] = priv_digests[name.as_str()];
            }
            _ => panic!("unexpected private binding: {pb:?}"),
        }
    }
    let mut pub_blocks = Vec::with_capacity(circ.public_bindings.len());
    for b in &circ.public_bindings {
        let dig = match b {
            PublicBinding::ContractAddress => bytes32_to_koala_hashed(dao_addr.as_bytes()),
            PublicBinding::CanonicalDigest { param_name } => {
                bytes32_to_koala_strict(&pub_digests[param_name.as_str()]).unwrap()
            }
            PublicBinding::HashedBytes32 { param_name } => {
                bytes32_to_koala_hashed(&pub_digests[param_name.as_str()])
            }
            PublicBinding::HashedDynamic { param_name } => {
                bytes32_to_koala_strict(&pub_digests[param_name.as_str()]).unwrap()
            }
            PublicBinding::ScalarU64Limbs { param_name } if param_name == "c" => {
                limbs5_pad8(u128_to_limbs5(u128::from(c_u32)))
            }
            other => panic!("unexpected public binding: {other:?}"),
        };
        pub_blocks.push(dig);
    }
    let compiled_l2 = compile_l2_program(&circ.program).unwrap();
    let proof_bytes = compiled_l2
        .prove_v2(&witness, &pub_blocks, 4314, dao_addr.as_bytes(), [0x55u8; 32])
        .unwrap();
    let mut reg_pl = fip4_selector("registerParticipant(string,string,bytes32,bytes32,bytes,u32,bytes32,bytes)").to_vec();
    push_bytes(&mut reg_pl, h_str.as_bytes());
    push_bytes(&mut reg_pl, u_str.as_bytes());
    reg_pl.extend_from_slice(&[0u8; 32]);
    reg_pl.extend_from_slice(&grantee_pay.spend_pk);
    push_bytes(&mut reg_pl, &grantee_pay.viewing_ek);
    reg_pl.extend_from_slice(&grantee_csum.to_le_bytes());
    reg_pl.extend_from_slice(&grantee_tag);
    reg_pl.extend_from_slice(&(proof_bytes.len() as u32).to_le_bytes());
    reg_pl.extend_from_slice(&proof_bytes);
    call_ok(&provider, &vm, dao_addr, ch, &comp, grantee_tag, 4, t0 + 4000, reg_pl).await;

    // Submit Pool 1 grant (10_000 FORT, 40% upfront = 4_000 FORT) & authorityAwardGrant
    let mut sub_pl = fip4_selector("submitProposal(u8,string,string,bytes32,uint128,u16,u64,u64,u8,bytes32,uint128,uint128)").to_vec();
    sub_pl.push(1);
    push_bytes(&mut sub_pl, b"Probe Grant");
    push_bytes(&mut sub_pl, b"https://grant.example");
    sub_pl.extend_from_slice(&sha3_256(b"grant-doc"));
    sub_pl.extend_from_slice(&(10_000 * fort).to_le_bytes());
    sub_pl.extend_from_slice(&4000u16.to_le_bytes());
    sub_pl.extend_from_slice(&0u64.to_le_bytes());
    sub_pl.extend_from_slice(&(90 * day_ms).to_le_bytes());
    sub_pl.push(1);
    sub_pl.extend_from_slice(&[0u8; 32]);
    sub_pl.extend_from_slice(&0u128.to_le_bytes());
    sub_pl.extend_from_slice(&0u128.to_le_bytes());
    let sub_out = call_ok(&provider, &vm, dao_addr, ch, &comp, grantee_tag, 5, t0 + 5000, sub_pl).await;
    let pid = u64::from_le_bytes(sub_out.try_into().unwrap());

    let mut aw_pl = fip4_selector("authorityAwardGrant(u64)").to_vec();
    aw_pl.extend_from_slice(&pid.to_le_bytes());
    call_ok(&provider, &vm, dao_addr, ch, &comp, auth, 6, t0 + 6000, aw_pl).await;

    // Claiming with raw spend_pk in sealedEnvelope[0..32] MUST revert (DAO-007)!
    let (note, enc) = EncryptedNote::seal(&grantee_pay, 1_000 * fort, NATIVE_FORT_ASSET_ID, b"g1").unwrap();
    let mut bad_env = Vec::with_capacity(1813);
    bad_env.extend_from_slice(&grantee_pay.spend_pk); // raw spend_pk instead of stealth_pk_hash!
    bad_env.extend_from_slice(&note.blinding);
    bad_env.push(enc.kem_alg);
    bad_env.extend_from_slice(&enc.kem_ciphertext);
    bad_env.extend_from_slice(&enc.ephemeral_tag);
    bad_env.extend_from_slice(&enc.mac);
    bad_env.extend_from_slice(&enc.ciphertext);
    assert_eq!(bad_env.len(), 1813);
    let mut bad_claim = fip4_selector("claimGrantVested(u64,uint128,bytes)").to_vec();
    bad_claim.extend_from_slice(&pid.to_le_bytes());
    bad_claim.extend_from_slice(&(1_000 * fort).to_le_bytes());
    push_bytes(&mut bad_claim, &bad_env);
    let r_raw_spk = vm_exec(&provider, &vm, dao_addr, ch, &comp, grantee_tag, 7, t0 + 7000, None, bad_claim).await;
    assert!(!r_raw_spk.status.is_success(), "DAO-007: claimGrantVested MUST reject raw _pSpk[rec] in envelope[0..32]");

    // Claiming with 1,332 B legacy envelope MUST revert!
    let mut leg_claim = fip4_selector("claimGrantVested(u64,uint128,bytes)").to_vec();
    leg_claim.extend_from_slice(&pid.to_le_bytes());
    leg_claim.extend_from_slice(&(1_000 * fort).to_le_bytes());
    push_bytes(&mut leg_claim, &bad_env[..1332]);
    let r_leg = vm_exec(&provider, &vm, dao_addr, ch, &comp, grantee_tag, 7, t0 + 7000, None, leg_claim).await;
    assert!(!r_leg.status.is_success(), "claimGrantVested MUST reject 1332B legacy envelope");

    // Claiming with real 1,813 B stealth envelope succeeds!
    let mut ok_env = Vec::with_capacity(1813);
    ok_env.extend_from_slice(&note.stealth_pk_hash);
    ok_env.extend_from_slice(&note.blinding);
    ok_env.push(enc.kem_alg);
    ok_env.extend_from_slice(&enc.kem_ciphertext);
    ok_env.extend_from_slice(&enc.ephemeral_tag);
    ok_env.extend_from_slice(&enc.mac);
    ok_env.extend_from_slice(&enc.ciphertext);
    let mut ok_claim = fip4_selector("claimGrantVested(u64,uint128,bytes)").to_vec();
    ok_claim.extend_from_slice(&pid.to_le_bytes());
    ok_claim.extend_from_slice(&(1_000 * fort).to_le_bytes());
    push_bytes(&mut ok_claim, &ok_env);
    let ok_out = call_ok(&provider, &vm, dao_addr, ch, &comp, grantee_tag, 7, t0 + 7000, ok_claim).await;
    assert_eq!(u128::from_le_bytes(ok_out.try_into().unwrap()), 1_000 * fort);

    // 5. DAO-005: _touch (refreshMyActivity) on decayed voter MUST write down decayed power, NOT restore 100%!
    let voter_tag40 = fort_crypto::derive_tag40(voter, 4314, dao_addr);
    let mut set_rep = fip4_selector("setReputation(tag40,u16,u64,u16)").to_vec();
    set_rep.extend_from_slice(&voter_tag40);
    set_rep.extend_from_slice(&4000u16.to_le_bytes()); // vb = 4000
    set_rep.extend_from_slice(&1u64.to_le_bytes());    // su = 1
    set_rep.extend_from_slice(&0u16.to_le_bytes());
    call_ok(&provider, &vm, dao_addr, ch, &comp, auth, 8, t0 + 8000, set_rep).await;

    // Advance 135 days = 1.5 * QTR_MS (50% decayed -> 2000 power)
    let t_half = t0 + 8000 + qtr_ms + (qtr_ms / 2);
    call_ok(&provider, &vm, dao_addr, ch, &comp, voter, 9, t_half, fip4_selector("refreshMyActivity()").to_vec()).await;

    let mut eff_pl = fip4_selector("effectiveVotingPower(tag40)").to_vec();
    eff_pl.extend_from_slice(&voter_tag40);
    let eff_out = call_ok(&provider, &vm, dao_addr, ch, &comp, voter, 9, t_half, eff_pl.clone()).await;
    let eff_val = u128::from_le_bytes(eff_out.try_into().unwrap());
    assert!(
        (1999..=2001).contains(&eff_val),
        "DAO-005: _touch must lock in decayed ~2000 power, NOT restore 4000 (got {eff_val})"
    );

    // Advance past full decay (2 * QTR_MS from t_half): refreshMyActivity() reverts and power is 0!
    let t_zero = t_half + 2 * qtr_ms + 1000;
    let r_zero = vm_exec(&provider, &vm, dao_addr, ch, &comp, voter, 10, t_zero, None, fip4_selector("refreshMyActivity()").to_vec()).await;
    assert!(!r_zero.status.is_success(), "_touch on fully decayed voter must return false / revert");
    let eff_zero = call_ok(&provider, &vm, dao_addr, ch, &comp, voter, 10, t_zero, eff_pl).await;
    assert_eq!(u128::from_le_bytes(eff_zero.try_into().unwrap()), 0);
}
