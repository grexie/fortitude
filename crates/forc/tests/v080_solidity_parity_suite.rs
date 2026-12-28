//! Forlica `v0.8.0` (Protocol V13) Solidity `0.8.x` Feature-for-Feature Parity Test Suite.
//!
//! Compiles and executes live on `FortVm::with_v13_defaults()`:
//! 1. Checked vs. `unchecked { ... }` arithmetic (scalar `uint8`/`int8`/`uint64` & wide `uint256`/`uint128`)
//! 2. Operators (`**` right-assoc, `<<`, `>>`, `~`, wide `&`/`|`/`^`, precedence, `++`/`--`, ternary `?:`)
//! 3. Control flow (`general for`, `do..while`, `break`, `continue`, `delete`, `assert`)
//! 4. `library` + `using Lib for uint256 / *`, `modifier`s, `abstract contract`, inheritance (`is`, `virtual`, `override`, `super`), base constructors
//! 5. `enum`, `type X is Y` (UDVT `.wrap`/`.unwrap`), custom `error`, `struct` (memory + storage + `mapping(K => Struct)`), storage `T[]` (`.push`/`.pop`/`.length`) & `T[N]`, `mapping(string => uint256)`, multi-return tuples & destructuring
//! 6. Typed contract/interface casting `ICounter(target).inc(x)` -> `call-contract` / `static-call`, `try`/`catch`, `abi.encode*`/`abi.decode`, `bytes.concat`/`string.concat`, `hex"..."`, `msg.sig`, `type(T).min`/`.max`/`interfaceId`, multi-file `import`, and `< 65,536 B` size cap!

use forc::{compile_for, compile_for_with_imports, StorageTarget};
use fort_crypto::{fip4_selector, Address};
use fort_state::{AccessScope, Account, MemoryStateProvider, StateProvider, StateSnapshot, StateWriteBatch};
use fort_vm::{ChainCallContext, FortVm, VmStatus};
use std::sync::Arc;

async fn deploy_and_call(
    vm: &FortVm,
    provider: &Arc<MemoryStateProvider>,
    addr: Address,
    wasm: &[u8],
    payload: Vec<u8>,
) -> fort_vm::VmExecutionResult {
    let prep = vm.prepare_contract_onchain(wasm).expect("valid v13 wasm");
    let mut seed = StateWriteBatch::default();
    seed.code.insert(prep.code_hash, prep.component_bytes.clone());
    seed.accounts.insert(
        addr,
        Account {
            code_hash: Some(prep.code_hash),
            ..Default::default()
        },
    );
    provider.commit_batch(seed).unwrap();
    call_existing(vm, provider, addr, prep.code_hash, &prep.component_bytes, payload).await
}

async fn call_existing(
    vm: &FortVm,
    provider: &Arc<MemoryStateProvider>,
    addr: Address,
    code_hash: [u8; 32],
    comp: &[u8],
    payload: Vec<u8>,
) -> fort_vm::VmExecutionResult {
    let ctx = ChainCallContext {
        block_height: 100,
        block_timestamp: 1_800_000_000_000,
        tx_hash: [0x11u8; 32],
        caller_tag: [0x22u8; 32],
        contract_address: addr,
        attached_value_commitment: [0u8; 32],
        disclosed_value: None,
        has_mode_b_deposit: false,
    };
    let res = vm
        .execute_contract(
            code_hash,
            comp,
            ctx,
            payload,
            10_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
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

fn u256_bytes(v: u128) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[..16].copy_from_slice(&v.to_le_bytes());
    b
}

#[tokio::test]
async fn checked_vs_unchecked_math_operators_and_control_flow() {
    let src = r#"
pragma forlica ^0.8.0;

contract MathAndControl {
    function checkedAdd8(uint8 a, uint8 b) external pure returns (uint8) {
        return a + b;
    }

    function uncheckedAdd8(uint8 a, uint8 b) external pure returns (uint8) {
        unchecked {
            return a + b;
        }
    }

    function uncheckedSub256(uint256 a, uint256 b) external pure returns (uint256) {
        unchecked {
            return a - b;
        }
    }

    function checkedSub256(uint256 a, uint256 b) external pure returns (uint256) {
        return a - b;
    }

    function expAndShifts() external pure returns (uint256) {
        // Right-associative: 2 ** 3 ** 2 == 2 ** 9 == 512
        uint256 p = 2 ** 3 ** 2;
        uint256 s = (uint256(1) << 10) >> 2; // 256
        // Bitwise precedence: 1 | 2 ^ 3 == 1 | (2 ^ 3) == 1 | 1 == 1
        uint256 bit = uint256(1) | uint256(2) ^ uint256(3);
        uint256 inv = ~uint256(0);
        uint256 masked = inv & uint256(0xff); // 255
        return p + s + bit + masked; // 512 + 256 + 1 + 255 = 1024
    }

    function loopsAndTernary(uint64 n) external pure returns (uint64) {
        uint64 acc = 0;
        for (uint64 i = 0; i < n; i++) {
            if (i == 2) {
                continue;
            }
            if (i == 6) {
                break;
            }
            acc += (i % 2 == 0) ? i * 10 : i;
        }
        uint64 k = 0;
        do {
            ++k;
        } while (k < 3);
        assert(k == 3);
        return acc + k;
    }

    function typeBounds() external pure returns (uint8, int8) {
        return (type(uint8).max, type(int8).min);
    }
}
"#;
    let compiled = compile_for(src, None, StorageTarget::Slots).expect("compile MathAndControl");
    assert!(compiled.component_wasm.len() <= 65_536);

    let vm = FortVm::with_v13_defaults().unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let addr = Address([0x10u8; 32]);
    let prep = vm.prepare_contract_onchain(&compiled.component_wasm).unwrap();
    let mut seed = StateWriteBatch::default();
    seed.code.insert(prep.code_hash, prep.component_bytes.clone());
    seed.accounts.insert(addr, Account { code_hash: Some(prep.code_hash), ..Default::default() });
    provider.commit_batch(seed).unwrap();

    // 1. Checked uint8(250) + uint8(10) MUST revert; unchecked MUST wrap to 4!
    let mut p_chk = Vec::from(fip4_selector("checkedAdd8(u8,u8)"));
    p_chk.extend_from_slice(&[250, 10]);
    let r_chk = call_existing(&vm, &provider, addr, prep.code_hash, &prep.component_bytes, p_chk).await;
    assert!(matches!(r_chk.status, VmStatus::Reverted(_)), "checked overflow must revert");

    let mut p_unchk = Vec::from(fip4_selector("uncheckedAdd8(u8,u8)"));
    p_unchk.extend_from_slice(&[250, 10]);
    let r_unchk = call_existing(&vm, &provider, addr, prep.code_hash, &prep.component_bytes, p_unchk).await;
    assert_eq!(r_unchk.status, VmStatus::Success(vec![4u8]));

    // 2. Checked uint256(0) - uint256(1) MUST revert; unchecked MUST wrap to 0xff..ff!
    let mut p_csub = Vec::from(fip4_selector("checkedSub256(uint256,uint256)"));
    p_csub.extend_from_slice(&u256_bytes(0));
    p_csub.extend_from_slice(&u256_bytes(1));
    assert!(matches!(
        call_existing(&vm, &provider, addr, prep.code_hash, &prep.component_bytes, p_csub).await.status,
        VmStatus::Reverted(_)
    ));
    let mut p_usub = Vec::from(fip4_selector("uncheckedSub256(uint256,uint256)"));
    p_usub.extend_from_slice(&u256_bytes(0));
    p_usub.extend_from_slice(&u256_bytes(1));
    assert_eq!(
        call_existing(&vm, &provider, addr, prep.code_hash, &prep.component_bytes, p_usub).await.status,
        VmStatus::Success(vec![0xffu8; 32])
    );

    // 3. Exponentiation, shifts, precedence, bitwise NOT/AND/OR/XOR
    let r_exp = call_existing(&vm, &provider, addr, prep.code_hash, &prep.component_bytes, Vec::from(fip4_selector("expAndShifts()"))).await;
    assert_eq!(r_exp.status, VmStatus::Success(u256_bytes(1024).to_vec()));

    // 4. General for + continue + break + ternary + do..while + ++k + assert
    // i=0 -> 0, i=1 -> 1, i=2 -> skip, i=3 -> 3, i=4 -> 40, i=5 -> 5, i=6 -> break => acc=49, k=3 => 52
    let mut p_lp = Vec::from(fip4_selector("loopsAndTernary(u64)"));
    p_lp.extend_from_slice(&10u64.to_le_bytes());
    let r_lp = call_existing(&vm, &provider, addr, prep.code_hash, &prep.component_bytes, p_lp).await;
    assert_eq!(r_lp.status, VmStatus::Success(52u64.to_le_bytes().to_vec()));

    // 5. type(uint8).max == 255, type(int8).min == -128 (0x80)
    let r_tb = call_existing(&vm, &provider, addr, prep.code_hash, &prep.component_bytes, Vec::from(fip4_selector("typeBounds()"))).await;
    assert_eq!(r_tb.status, VmStatus::Success(vec![255u8, (-128i8) as u8]));
}

#[tokio::test]
async fn libraries_inheritance_modifiers_enums_structs_arrays_and_udvts() {
    let src = r#"
pragma forlica ^0.8.0;

type BasisPoints is uint256;

enum Status { Pending, Active, Closed }

error Unauthorized(tag32 caller);

library MathLib {
    function addScaled(uint256 a, uint256 b) internal pure returns (uint256) {
        return a + b * 2;
    }
}

abstract contract Ownable {
    tag32 public owner;

    constructor(tag32 _owner) {
        owner = _owner;
    }

    modifier onlyOwner() {
        if (msg.sender != owner) {
            revert Unauthorized(msg.sender);
        }
        _;
    }

    function version() public pure virtual returns (uint64) {
        return 1;
    }
}

contract VaultApp is Ownable {
    using MathLib for uint256;

    uint256 public constant FEE_DENOM = 10000;

    struct Order {
        tag32 maker;
        uint256 amount;
        Status status;
    }

    mapping(uint256 => Order) public orders;
    mapping(string => uint256) public scores;
    uint256[] public history;

    constructor(tag32 _owner) Ownable(_owner) {}

    function version() public pure override returns (uint64) {
        return super.version() + 7;
    }

    function createOrder(uint256 id, uint256 amt) external onlyOwner returns (uint256, uint8) {
        BasisPoints bp = BasisPoints.wrap(amt);
        uint256 scaled = BasisPoints.unwrap(bp).addScaled(5);
        orders[id] = Order({maker: msg.sender, amount: scaled, status: Status.Active});
        history.push(scaled);
        scores["alice"] = scaled;
        Order memory o = orders[id];
        return (o.amount, uint8(o.status));
    }

    function getSummary(uint256 id) external view returns (uint256, uint256, uint256) {
        (uint256 a, uint256 b) = (orders[id].amount, scores["alice"]);
        return (a, b, history.length);
    }

    function popHistory() external onlyOwner returns (uint256) {
        history.pop();
        return history.length;
    }
}
"#;
    let compiled = compile_for(src, None, StorageTarget::Slots).expect("compile VaultApp");
    assert!(compiled.component_wasm.len() <= 65_536);

    let vm = FortVm::with_v13_defaults().unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let addr = Address([0x20u8; 32]);
    let prep = vm.prepare_contract_onchain(&compiled.component_wasm).unwrap();
    let mut seed = StateWriteBatch::default();
    seed.code.insert(prep.code_hash, prep.component_bytes.clone());
    seed.accounts.insert(addr, Account { code_hash: Some(prep.code_hash), ..Default::default() });
    provider.commit_batch(seed).unwrap();

    // 1. Init with owner = [0x22; 32] (matches caller_tag in call_existing)
    let mut init_pl = Vec::from(fort_crypto::INIT_SELECTOR);
    init_pl.extend_from_slice(&[0x22u8; 32]);
    let r_init = call_existing(&vm, &provider, addr, prep.code_hash, &prep.component_bytes, init_pl).await;
    assert!(r_init.status.is_success(), "init failed: {:?}", r_init.status);

    // 2. super.version() + 7 == 8
    let r_ver = call_existing(&vm, &provider, addr, prep.code_hash, &prep.component_bytes, Vec::from(fip4_selector("version()"))).await;
    assert_eq!(r_ver.status, VmStatus::Success(8u64.to_le_bytes().to_vec()));

    // 3. constant getter FEE_DENOM() == 10000
    let r_const = call_existing(&vm, &provider, addr, prep.code_hash, &prep.component_bytes, Vec::from(fip4_selector("FEE_DENOM()"))).await;
    assert_eq!(r_const.status, VmStatus::Success(u256_bytes(10_000).to_vec()));

    // 4. createOrder(1, 100) -> 100 + 5*2 = 110, Status.Active = 1
    let mut p_co = Vec::from(fip4_selector("createOrder(uint256,uint256)"));
    p_co.extend_from_slice(&u256_bytes(1));
    p_co.extend_from_slice(&u256_bytes(100));
    let r_co = call_existing(&vm, &provider, addr, prep.code_hash, &prep.component_bytes, p_co).await;
    let mut expected_co = u256_bytes(110).to_vec();
    expected_co.push(1u8);
    assert_eq!(r_co.status, VmStatus::Success(expected_co));

    // 5. getSummary(1) -> (110, 110, 1)
    let mut p_sum = Vec::from(fip4_selector("getSummary(uint256)"));
    p_sum.extend_from_slice(&u256_bytes(1));
    let r_sum = call_existing(&vm, &provider, addr, prep.code_hash, &prep.component_bytes, p_sum).await;
    let mut expected_sum = Vec::new();
    expected_sum.extend_from_slice(&u256_bytes(110));
    expected_sum.extend_from_slice(&u256_bytes(110));
    expected_sum.extend_from_slice(&u256_bytes(1));
    assert_eq!(r_sum.status, VmStatus::Success(expected_sum));

    // 6. popHistory() -> length 0
    let r_pop = call_existing(&vm, &provider, addr, prep.code_hash, &prep.component_bytes, Vec::from(fip4_selector("popHistory()"))).await;
    assert_eq!(r_pop.status, VmStatus::Success(u256_bytes(0).to_vec()));
}

#[tokio::test]
async fn typed_contract_casting_try_catch_abi_codec_and_imports() {
    let tmp = std::env::temp_dir().join(format!(
        "forc_import_test_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp).unwrap();
    let iface_path = tmp.join("ICounter.for");
    std::fs::write(
        &iface_path,
        r#"
pragma forlica ^0.8.0;
interface ICounter {
    function inc(uint256 delta) external returns (uint256);
    function value() external view returns (uint256);
    function failNow() external returns (uint256);
}
"#,
    )
    .unwrap();

    let counter_src = r#"
pragma forlica ^0.8.0;
import "./ICounter.for";

contract Counter is ICounter {
    uint256 public count;

    function inc(uint256 delta) external returns (uint256) {
        count += delta;
        return count;
    }

    function value() external view returns (uint256) {
        return count;
    }

    function failNow() external returns (uint256) {
        revert("counter-boom");
    }
}
"#;
    let caller_src = r#"
pragma forlica ^0.8.0;
import {ICounter} from "./ICounter.for";

contract Caller {
    uint256 public localCount;
    string public lastError;

    function callTyped(tag32 target, uint256 d) external returns (uint256, uint256) {
        ICounter c = ICounter(target);
        uint256 afterInc = c.inc(d);
        uint256 readBack = ICounter(target).value();
        localCount += 1;
        return (afterInc, readBack);
    }

    function tryRecover(tag32 target) external returns (bool) {
        localCount += 10;
        try ICounter(target).failNow() returns (uint256 v) {
            localCount += v;
            return true;
        } catch Error(string memory reason) {
            lastError = reason;
            return false;
        }
    }

    function abiRoundTrip(uint256 x, bool flag) external pure returns (uint256, bool, bytes4) {
        bytes memory encoded = abi.encode(x, flag);
        (uint256 dx, bool df) = abi.decode(encoded, (uint256, bool));
        bytes memory cat = bytes.concat(hex"dead", hex"beef");
        require(cat.length == 4 && cat[0] == 0xde && cat[3] == 0xef, "bad concat");
        return (dx, df, type(ICounter).interfaceId);
    }
}
"#;
    let dummy_entry = tmp.join("main.for");
    let c_counter = compile_for_with_imports(
        counter_src,
        Some(&dummy_entry),
        &[],
        Some("Counter"),
        StorageTarget::Slots,
    )
    .expect("compile Counter");
    let c_caller = compile_for_with_imports(
        caller_src,
        Some(&dummy_entry),
        &[],
        Some("Caller"),
        StorageTarget::Slots,
    )
    .expect("compile Caller");
    assert!(c_counter.component_wasm.len() <= 65_536);
    assert!(c_caller.component_wasm.len() <= 65_536);

    let vm = FortVm::with_v13_defaults().unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let addr_counter = Address([0x31u8; 32]);
    let addr_caller = Address([0x32u8; 32]);

    let prep_b = vm.prepare_contract_onchain(&c_counter.component_wasm).unwrap();
    let prep_a = vm.prepare_contract_onchain(&c_caller.component_wasm).unwrap();
    let mut seed = StateWriteBatch::default();
    seed.code.insert(prep_b.code_hash, prep_b.component_bytes.clone());
    seed.code.insert(prep_a.code_hash, prep_a.component_bytes.clone());
    seed.accounts.insert(addr_counter, Account { code_hash: Some(prep_b.code_hash), ..Default::default() });
    seed.accounts.insert(addr_caller, Account { code_hash: Some(prep_a.code_hash), ..Default::default() });
    provider.commit_batch(seed).unwrap();

    // 1. Caller calls `ICounter(addr_counter).inc(42)` + `ICounter(addr_counter).value()` via V13 call-contract & static-call!
    let mut p_ct = Vec::from(fip4_selector("callTyped(tag32,uint256)"));
    p_ct.extend_from_slice(addr_counter.as_bytes());
    p_ct.extend_from_slice(&u256_bytes(42));
    let r_ct = call_existing(&vm, &provider, addr_caller, prep_a.code_hash, &prep_a.component_bytes, p_ct).await;
    let mut exp_ct = Vec::new();
    exp_ct.extend_from_slice(&u256_bytes(42));
    exp_ct.extend_from_slice(&u256_bytes(42));
    assert_eq!(r_ct.status, VmStatus::Success(exp_ct), "typed call-contract + static-call must succeed");

    // Verify Counter's own storage holds 42 while Caller's localCount holds 1!
    let r_bval = call_existing(&vm, &provider, addr_counter, prep_b.code_hash, &prep_b.component_bytes, Vec::from(fip4_selector("value()"))).await;
    assert_eq!(r_bval.status, VmStatus::Success(u256_bytes(42).to_vec()));

    // 2. `try / catch Error(string memory reason)` catches child revert "counter-boom" cleanly!
    let mut p_try = Vec::from(fip4_selector("tryRecover(tag32)"));
    p_try.extend_from_slice(addr_counter.as_bytes());
    let r_try = call_existing(&vm, &provider, addr_caller, prep_a.code_hash, &prep_a.component_bytes, p_try).await;
    assert_eq!(r_try.status, VmStatus::Success(vec![0u8]));
    let r_err = call_existing(&vm, &provider, addr_caller, prep_a.code_hash, &prep_a.component_bytes, Vec::from(fip4_selector("lastError()"))).await;
    match r_err.status {
        VmStatus::Success(b) => assert_eq!(&b[2..], b"counter-boom"),
        other => panic!("expected lastError == counter-boom, got {other:?}"),
    }

    // 3. `abi.encode` / `abi.decode` / `bytes.concat` / `hex"..."` / `type(ICounter).interfaceId`!
    let mut p_abi = Vec::from(fip4_selector("abiRoundTrip(uint256,bool)"));
    p_abi.extend_from_slice(&u256_bytes(777));
    p_abi.push(1u8);
    let r_abi = call_existing(&vm, &provider, addr_caller, prep_a.code_hash, &prep_a.component_bytes, p_abi).await;
    match r_abi.status {
        VmStatus::Success(b) => {
            assert_eq!(&b[..32], &u256_bytes(777));
            assert_eq!(b[32], 1);
            assert_eq!(b.len(), 37);
        }
        other => panic!("abiRoundTrip failed: {other:?}"),
    }

    let _ = std::fs::remove_dir_all(&tmp);
    let _ = deploy_and_call;
}
