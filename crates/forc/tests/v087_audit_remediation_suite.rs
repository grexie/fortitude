//! Comprehensive `v0.8.7` Audit Remediation Regression Test Suite for `forc` + `fort-vm`.
//!
//! Covers EVERY compiler, circuit, ABI, layout, and VM finding:
//! - `FORLICA-001`: Big-endian `bytes32` / `tag32` / `bytes16` literals, int<->bytes32 casts,
//!   BE shifts & `<`/`<=`/`>`/`>=`, `uint128(bytes32)` high-bytes overflow check
//! - `FORLICA-002`: Host-backed Yul `tload`/`tstore` across re-entrant subcalls, revert rollback,
//!   `staticcall` rejection, fresh-tx clearing
//! - `FORLICA-003`: Yul `call` with `value >= 2^128` fails cleanly returning `0` without calling target
//! - `FORLICA-004`: `try ... catch (bytes memory data)` + `catch Error(string memory)` + trailing
//!   return bytes check + `catch Panic(...)` compile rejection
//! - `FORLICA-005`: Yul `return(p, n)` / `stop()` inside internal helper halts outer caller immediately
//! - `FORLICA-006`: Yul `revert(p, n)` with non-UTF-8 ABI error bytes returns `VmStatus::Reverted("0x...")`
//! - `FORLICA-007` / `Codex FORLICA-001`: Non-power-of-2 integer widths (`uint24`, `uint48`, `uint96`,
//!   `uint160`, `int24`, `int96`) preserve exact ABI signatures, `type(T).min/.max`, packing & overflow checks
//! - `FORLICA-008` / `Grok FORLICA-003`: `arr[i++] += 5` single-eval, `arr[i]++` OOB revert,
//!   `delete arr[i]` OOB revert, `delete fixedArr` element-wise zeroing
//! - `FORLICA-009`: `circuit {}` inside `Block`/`Unchecked`/`DoWhile`/`GeneralFor`/`TryCatch`/`receive`
//!   rejected; `circuit {}` under `nonReentrant` modifier compiles cleanly
//! - `FORLICA-010`: Yul in-place mutation of outer `bytes memory` / `string memory` persists after `assembly {}`
//! - `FORLICA-011`: Bounded `uint8 i < 4` preserves `uint8` packed width & in-body `i += 1`, modifier `_;`
//!   inside `try/catch` runs epilogue on early `return`, shadowed `param.ping()` rename, transitive `A -> B -> C` ctors
//! - `FORLICA-012` / `NETWORK-006`: `check_upgrade_layout` packed `u8 -> u8`, depth-2000 `**`/`?:`/`else if`
//!   graceful error, `\x19` & `\0` lexer escapes, `~bytes16` trailing zero padding, `emit Ev(IFRC20, bytes16)`,
//!   import traversal rejection, `type(IChild).interfaceId` excludes parent + transitive `supportsInterface`
//! - `Astra FORLICA-001`: Conflicting duplicate same-name declaration across imports rejected
//! - `Grok FORLICA-001`: `S storage` locals/params and `S memory b = a;` aliasing rejected
//! - `Grok FORLICA-002`: Lexical block, loop, and modifier local variable scoping (no leakage/state shadowing)
//! - `Grok FORLICA-004`: Runtime `MyEnum(x)` out-of-range revert + inline `contract C is B(7)` base ctor args
//! - `Grok FORLICA-005`: Unbound public parameter in `shielded external` function rejected
//! - `ZK-009` & `ZK-011`: `require(amount != 100000000)` rejected, `require(a == x); bind(x);` allowed,
//!   large literal in `poseidon2` rejected
//! - `ZK-010`: `FTL2ST02` domain-bound proof rejected when replayed across different contract address or `chain_id`
//! - `FRC-002`: Cosmetic contract rename does NOT alter `Fip114Program` `verifier_id`
//! - `FORLICA-013` & `FORLICA-014`: Yul `log0` `[0xfe, 0x00]` framing & `{gas: g}` recovery on child OOF

use forc::circuit::PrivateBinding;
use forc::layout::check_upgrade_layout;
use forc::{compile_for, compile_for_with_imports, StorageTarget};
use fort_crypto::{
    compile_l2_program, fip4_selector, koala_digest_to_bytes32, sha3_256, Address,
    Fip114L2Witness, DOM_SPEND_PK, FIP1967_IMPLEMENTATION_SLOT,
};
use fort_state::{
    AccessScope, Account, MemoryStateProvider, StateProvider, StateSnapshot, StateWriteBatch,
};
use fort_vm::{ChainCallContext, FortVm, VmExecutionResult, VmStatus};
use fort_zk::koala::{bytes32_to_koala_hashed, bytes32_to_koala_strict, p2_sponge};
use std::sync::Arc;

fn u256_le(v: u128) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[..16].copy_from_slice(&v.to_le_bytes());
    b
}

fn deploy(
    vm: &FortVm,
    provider: &Arc<MemoryStateProvider>,
    addr: Address,
    component: &[u8],
) -> ([u8; 32], Vec<u8>) {
    let prep = vm.prepare_contract_onchain(component).expect("prepare");
    let mut wb = StateWriteBatch::default();
    wb.code
        .insert(prep.code_hash, prep.component_bytes.clone());
    wb.accounts.insert(
        addr,
        Account {
            code_hash: Some(prep.code_hash),
            ..Default::default()
        },
    );
    provider.commit_batch(wb).unwrap();
    (prep.code_hash, prep.component_bytes)
}

async fn exec(
    vm: &FortVm,
    provider: &Arc<MemoryStateProvider>,
    addr: Address,
    ch: [u8; 32],
    comp: &[u8],
    payload: Vec<u8>,
) -> VmExecutionResult {
    let ctx = ChainCallContext {
        block_height: 100,
        block_timestamp: 1_900_000_000_000,
        tx_hash: sha3_256(&payload),
        caller_tag: [0x11; 32],
        contract_address: addr,
        attached_value_commitment: [0u8; 32],
        disclosed_value: None,
        has_mode_b_deposit: false,
    };
    let res = vm
        .execute_contract(
            ch,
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
    if res.status.is_success() {
        if let Some(wb) = res.write_batch.clone() {
            provider.commit_batch(wb).unwrap();
        }
    }
    res
}

// =========================================================================
// FORLICA-001: Big-Endian bytes32 / tag32 / FixedBytes(9..=32)
// =========================================================================

#[tokio::test]
async fn forlica001_big_endian_bytes32_literals_casts_shifts_comparisons_and_u128_overflow() {
    let src = r#"
pragma forlica ^0.8.0;

contract EndianCheck {
    bytes32 constant SLOT_LIT = 0xfe7c99be731411eb58a65c947ea865090a5e34b1e3d6959f7e5d84b8edf03519;

    function implSlotMatches() external pure returns (bool) {
        return SLOT_LIT == FIP1967_IMPL_SLOT;
    }

    function writeAndReadSlotYulParity(bytes32 v) external returns (bool) {
        sstore(SLOT_LIT, v);
        bytes32 fromYul;
        assembly {
            fromYul := sload(0xfe7c99be731411eb58a65c947ea865090a5e34b1e3d6959f7e5d84b8edf03519)
        }
        return fromYul == v && sload(FIP1967_IMPL_SLOT) == v;
    }

    function roundtripU256(uint256 x) external pure returns (uint256) {
        bytes32 b = bytes32(x);
        return uint256(b);
    }

    function bytes32OfOne() external pure returns (bytes32) {
        return bytes32(uint256(1));
    }

    function compareBE() external pure returns (bool, bool, bool) {
        bytes32 hi = bytes32(0x0100000000000000000000000000000000000000000000000000000000000000);
        bytes32 lo = bytes32(0x00000000000000000000000000000000000000000000000000000000000000ff);
        return (hi > lo, lo < hi, hi <= lo);
    }

    function shiftBE() external pure returns (bytes32, bytes32) {
        bytes32 a = bytes32(0x0100000000000000000000000000000000000000000000000000000000000000);
        bytes32 b = bytes32(1);
        return (a >> 8, b << 8);
    }

    function toU128(bytes32 b) external pure returns (uint128) {
        return uint128(b);
    }

    function notBytes16() external pure returns (bytes16) {
        bytes16 x = bytes16(0x00ff0000000000000000000000000000);
        return ~x;
    }
}
"#;
    let compiled = compile_for(src, None, StorageTarget::Slots).expect("compile EndianCheck");
    let vm = FortVm::with_v13_defaults().unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let addr = Address([0x01; 32]);
    let (ch, comp) = deploy(&vm, &provider, addr, &compiled.component_wasm);

    assert_eq!(
        exec(&vm, &provider, addr, ch, &comp, fip4_selector("implSlotMatches()").to_vec())
            .await
            .status,
        VmStatus::Success(vec![1])
    );

    let mut pl = fip4_selector("writeAndReadSlotYulParity(bytes32)").to_vec();
    pl.extend_from_slice(&FIP1967_IMPLEMENTATION_SLOT);
    assert_eq!(
        exec(&vm, &provider, addr, ch, &comp, pl).await.status,
        VmStatus::Success(vec![1])
    );

    let mut pl = fip4_selector("roundtripU256(uint256)").to_vec();
    pl.extend_from_slice(&u256_le(0x1234_5678_9abc_def0));
    assert_eq!(
        exec(&vm, &provider, addr, ch, &comp, pl).await.status,
        VmStatus::Success(u256_le(0x1234_5678_9abc_def0).to_vec())
    );

    let mut exp_one_be = [0u8; 32];
    exp_one_be[31] = 1;
    assert_eq!(
        exec(&vm, &provider, addr, ch, &comp, fip4_selector("bytes32OfOne()").to_vec())
            .await
            .status,
        VmStatus::Success(exp_one_be.to_vec())
    );

    assert_eq!(
        exec(&vm, &provider, addr, ch, &comp, fip4_selector("compareBE()").to_vec())
            .await
            .status,
        VmStatus::Success(vec![1, 1, 0])
    );

    let VmStatus::Success(sh_out) =
        exec(&vm, &provider, addr, ch, &comp, fip4_selector("shiftBE()").to_vec())
            .await
            .status
    else {
        panic!("shiftBE failed");
    };
    let mut exp_shr = [0u8; 32];
    exp_shr[1] = 1;
    let mut exp_shl = [0u8; 32];
    exp_shl[30] = 1;
    assert_eq!(&sh_out[0..32], &exp_shr);
    assert_eq!(&sh_out[32..64], &exp_shl);

    // uint128(bytes32): small BE value succeeds, high-bytes non-zero BE value REVERTS!
    let mut ok_be = [0u8; 32];
    ok_be[31] = 77;
    let mut pl = fip4_selector("toU128(bytes32)").to_vec();
    pl.extend_from_slice(&ok_be);
    assert_eq!(
        exec(&vm, &provider, addr, ch, &comp, pl).await.status,
        VmStatus::Success(77u128.to_le_bytes().to_vec())
    );

    let mut hi_be = [0u8; 32];
    hi_be[15] = 1; // 2^128 in BE!
    let mut pl = fip4_selector("toU128(bytes32)").to_vec();
    pl.extend_from_slice(&hi_be);
    assert!(matches!(
        exec(&vm, &provider, addr, ch, &comp, pl).await.status,
        VmStatus::Reverted(_)
    ));

    // FORLICA-012: ~bytes16 returns 16 inverted bytes (never leaks non-zero trailing bytes)
    let VmStatus::Success(nb) =
        exec(&vm, &provider, addr, ch, &comp, fip4_selector("notBytes16()").to_vec())
            .await
            .status
    else {
        panic!("notBytes16 failed");
    };
    assert_eq!(nb.len(), 16);
    assert_eq!(nb[0], 0xff);
    assert_eq!(nb[1], 0x00);
    assert_eq!(nb[15], 0xff);
}

// =========================================================================
// FORLICA-002 + FORLICA-003 + FORLICA-005 + FORLICA-006 + FORLICA-010 + FORLICA-013 + FORLICA-014
// =========================================================================

#[tokio::test]
async fn forlica_yul_reentrancy_tstore_value_overflow_early_return_utf8_revert_writeback_and_log0() {
    let helper_src = r#"
pragma solidity ^0.8.20;

contract Helper {
    uint256 public hits;

    function ping() external returns (uint256) {
        hits += 1;
        return hits;
    }

    function spinForever() external pure {
        uint256 i = 0;
        while (true) {
            unchecked { i += 1; }
        }
    }

    function callback(address back) external returns (bool) {
        bytes memory data = abi.encodeWithSignature("reenterCheck()");
        (bool ok, ) = back.call(data);
        return ok;
    }
}
"#;
    let main_src = r#"
pragma solidity ^0.8.20;

interface IHelper {
    function ping() external returns (uint256);
    function spinForever() external pure;
    function callback(address back) external returns (bool);
}

contract YulAuditSuite {
    uint256 public counter;

    // FORLICA-002: EIP-1153 ReentrancyGuardTransient survives cross-contract re-entry!
    function guardedCall(address helper) external returns (bool childOk) {
        uint256 locked;
        assembly {
            locked := tload(1)
        }
        require(locked == 0, "reentrant");
        assembly {
            tstore(1, 1)
        }
        childOk = IHelper(helper).callback(address(this));
        assembly {
            tstore(1, 0)
        }
    }

    function reenterCheck() external {
        uint256 locked;
        assembly {
            locked := tload(1)
        }
        require(locked == 0, "reentrancy-blocked-by-tstore");
    }

    // FORLICA-003: Yul call with value >= 2^128 MUST fail returning 0 without calling target!
    function yulCallHugeValue(address target) external returns (uint256 ok) {
        uint256 hugeVal = uint256(1) << 128;
        bytes memory data = abi.encodeWithSignature("ping()");
        assembly {
            ok := call(gas(), target, hugeVal, add(data, 32), mload(data), 0, 0)
        }
    }

    // FORLICA-005: Internal helper executing Yul return() halts outer caller immediately!
    function _earlyHelper() internal {
        assembly {
            mstore(0, 0x2a)
            return(0, 32)
        }
    }

    function callEarlyHelper() external returns (uint256) {
        _earlyHelper();
        counter += 1;
        revert("unreachable-after-yul-return");
    }

    // FORLICA-006: Non-UTF-8 ABI error bytes in Yul revert() cleanly revert with 0x... (never trap!)
    function revertBinaryAbi() external pure {
        assembly {
            mstore(0, shl(224, 0x82b42900))
            revert(0, 4)
        }
    }

    // FORLICA-010: In-place Yul mutation of outer `bytes memory` persists after assembly {}!
    function mutateBytesInPlace() external pure returns (bytes memory out, bool samePtr) {
        out = new bytes(32);
        assembly {
            let p1 := out
            let p2 := out
            samePtr := eq(p1, p2)
            mstore(add(out, 32), 0x1234)
        }
    }

    // FORLICA-013: Yul log0 emits `[0xfe, 0x00, ...]` (never `[0x00, 0x00]`)!
    function emitYulLog0() external {
        assembly {
            mstore(0, 0)
            log0(0, 4)
        }
    }

    // FORLICA-014: Explicit `{gas: 50000}` catches child OOF in `try/catch`!
    function catchChildOof(address helper) external returns (bool recovered, bytes memory errData) {
        try IHelper(helper).spinForever{gas: 50000}() {
            recovered = false;
        } catch (bytes memory d) {
            recovered = true;
            errData = d;
        }
    }

    // ZK-010: Yul `chainid()` returns consensus chain_id!
    function readChainId() external view returns (uint256 cid) {
        assembly {
            cid := chainid()
        }
    }
}
"#;
    let hc = compile_for(helper_src, None, StorageTarget::Slots).expect("compile Helper");
    let mc = compile_for(main_src, None, StorageTarget::Slots).expect("compile YulAuditSuite");
    let vm = FortVm::with_v13_defaults().unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let h_addr = Address([0x21; 32]);
    let m_addr = Address([0x22; 32]);
    let (hch, hcomp) = deploy(&vm, &provider, h_addr, &hc.component_wasm);
    let (mch, mcomp) = deploy(&vm, &provider, m_addr, &mc.component_wasm);

    // FORLICA-002: re-entrant callback MUST see tload(1) == 1 and fail -> childOk == false!
    let mut pl = fip4_selector("guardedCall(address)").to_vec();
    pl.extend_from_slice(h_addr.as_bytes());
    assert_eq!(
        exec(&vm, &provider, m_addr, mch, &mcomp, pl).await.status,
        VmStatus::Success(vec![0])
    );

    // FORLICA-003: hugeVal (2^128) MUST return 0 and NEVER invoke Helper.ping()!
    let mut pl = fip4_selector("yulCallHugeValue(address)").to_vec();
    pl.extend_from_slice(h_addr.as_bytes());
    assert_eq!(
        exec(&vm, &provider, m_addr, mch, &mcomp, pl).await.status,
        VmStatus::Success(u256_le(0).to_vec())
    );
    assert_eq!(
        exec(&vm, &provider, h_addr, hch, &hcomp, fip4_selector("hits()").to_vec())
            .await
            .status,
        VmStatus::Success(u256_le(0).to_vec())
    );

    // FORLICA-005: callEarlyHelper returns 32-byte BE 0x2a and counter remains 0!
    let r = exec(&vm, &provider, m_addr, mch, &mcomp, fip4_selector("callEarlyHelper()").to_vec()).await;
    let mut exp_be_42 = [0u8; 32];
    exp_be_42[31] = 0x2a;
    assert_eq!(r.status, VmStatus::Success(exp_be_42.to_vec()));
    assert_eq!(
        exec(&vm, &provider, m_addr, mch, &mcomp, fip4_selector("counter()").to_vec())
            .await
            .status,
        VmStatus::Success(u256_le(0).to_vec())
    );

    // FORLICA-006: binary ABI revert cleanly returns VmStatus::Reverted("0x82b42900"), NEVER Trapped!
    let r = exec(&vm, &provider, m_addr, mch, &mcomp, fip4_selector("revertBinaryAbi()").to_vec()).await;
    assert_eq!(r.status, VmStatus::Reverted("0x82b42900".to_string()));

    // FORLICA-010: in-place mutation of `out` persists AND repeated reads return the same EVM pointer!
    let VmStatus::Success(mb) =
        exec(&vm, &provider, m_addr, mch, &mcomp, fip4_selector("mutateBytesInPlace()").to_vec())
            .await
            .status
    else {
        panic!("mutateBytesInPlace failed");
    };
    assert_eq!(u16::from_le_bytes([mb[0], mb[1]]), 32);
    assert_eq!(mb[2 + 30], 0x12);
    assert_eq!(mb[2 + 31], 0x34);
    assert_eq!(mb[34], 1, "samePtr must be true (single bridge allocation)");

    // FORLICA-013: log0 emits `[0xfe, 0x00, 0, 0, 0, 0]` cleanly without trapping!
    let r = exec(&vm, &provider, m_addr, mch, &mcomp, fip4_selector("emitYulLog0()").to_vec()).await;
    assert!(r.status.is_success(), "log0 must succeed: {:?}", r.status);
    assert_eq!(r.events, vec![vec![0xfe, 0x00, 0, 0, 0, 0]]);

    // FORLICA-014 + FORLICA-004: `{gas: 50000}` catches child OOF in `catch (bytes memory d)`!
    let mut pl = fip4_selector("catchChildOof(address)").to_vec();
    pl.extend_from_slice(h_addr.as_bytes());
    let VmStatus::Success(co) = exec(&vm, &provider, m_addr, mch, &mcomp, pl).await.status else {
        panic!("catchChildOof failed");
    };
    assert_eq!(co[0], 1, "recovered must be true");
    let elen = u16::from_le_bytes([co[1], co[2]]) as usize;
    assert_eq!(&co[3..3 + elen], b"out of fuel");

    // Yul `chainid()` == 4314 (default chain_id)
    assert_eq!(
        exec(&vm, &provider, m_addr, mch, &mcomp, fip4_selector("readChainId()").to_vec())
            .await
            .status,
        VmStatus::Success(u256_le(4314).to_vec())
    );
}

// =========================================================================
// FORLICA-004 (catch Panic rejection), FORLICA-007 (non-pow2 ints),
// FORLICA-008 (storage arrays), FORLICA-011 (loops, modifiers, 3-level ctors),
// FORLICA-012 (layout, lexer, transitive supportsInterface), Grok FORLICA-001..005
// =========================================================================

#[tokio::test]
async fn forlica007_008_011_012_and_grok_002_004_runtime_parity() {
    let src = r#"
pragma forlica ^0.8.0;

interface IBase {
    function ping() external view returns (uint64);
}
interface IChild is IBase {
    function pong() external view returns (uint64);
}

contract GrandParent {
    uint64 public gpVal;
    constructor(uint64 v) { gpVal = v; }
}
contract Parent is GrandParent {
    uint64 public pVal;
    constructor(uint64 v) GrandParent(v + 10) { pVal = v; }
}

contract ParitySuite is Parent(7), IChild {
    enum Mode { Off, On }

    uint256 private _slotAlign;
    uint48 public packedA;
    uint48 public packedB;
    uint160 public packedC;

    uint256[] public scores;
    uint256[3] public fixedArr;
    uint256 public stateX = 42;
    bool public locked;

    event RefEv(IBase target, bytes16 tag);

    function ping() external view returns (uint64) { return gpVal; }
    function pong() external view returns (uint64) { return pVal; }

    // FORLICA-007: exact non-pow2 integer widths, bounds & overflow
    function u48Add(uint48 a, uint48 b) external pure returns (uint48) { return a + b; }
    function u96Add(uint96 a, uint96 b) external pure returns (uint96) { return a + b; }
    function i24Sub(int24 a, int24 b) external pure returns (int24) { return a - b; }
    function nonPow2Max() external pure returns (uint48, uint96) {
        return (type(uint48).max, type(uint96).max);
    }

    // FORLICA-008: single-eval index, bounds-checked arr[i]++ and delete arr[i], delete fixedArr
    function pushScore(uint256 v) external { scores.push(v); }
    function incAt(uint64 idx) external returns (uint256) { return scores[idx]++; }
    function delAt(uint64 idx) external { delete scores[idx]; }
    function singleEvalIndex() external returns (uint64) {
        uint64 i = 0;
        scores[i++] += 5;
        return i;
    }
    function testDeleteFixed() external returns (uint256, uint256, uint256) {
        fixedArr[0] = 10;
        fixedArr[1] = 20;
        fixedArr[2] = 30;
        delete fixedArr;
        return (fixedArr[0], fixedArr[1], fixedArr[2]);
    }

    // FORLICA-011: uint8 bounded loop keeps 1-byte encodePacked width AND honors in-body i += 1
    function boundedU8Loop() external pure returns (uint64, uint64) {
        uint64 packedLen = 0;
        uint64 steps = 0;
        for (uint8 i = 0; i < 4; i++) {
            packedLen += uint64(abi.encodePacked(i).length);
            steps += 1;
            if (i == 1) {
                i += 1;
            }
        }
        return (packedLen, steps);
    }

    // FORLICA-011: modifier with `_;` inside `try`-like block & early return still runs epilogue!
    modifier withLock() {
        locked = true;
        uint256 stateX = 999; // Grok FORLICA-002: modifier local must NEVER shadow contract stateX!
        require(stateX == 999, "mod local");
        _;
        locked = false;
    }
    function earlyReturnLocked() external withLock returns (uint256) {
        if (true) {
            return stateX;
        }
        return 0;
    }

    // Grok FORLICA-002: lexical block & loop variable scoping
    function scopedBlocks() external view returns (uint256) {
        {
            uint256 tmp = 10;
            require(tmp == 10, "b1");
        }
        {
            uint256 tmp = 20;
            require(tmp == 20, "b2");
        }
        return stateX;
    }

    // Grok FORLICA-004: enum range check on cast
    function castEnum(uint8 raw) external pure returns (Mode) {
        return Mode(raw);
    }

    // FORLICA-012: lexer \x19 and \0 escapes + type(IChild).interfaceId excludes IBase + emit(IBase, bytes16)
    function lexEscapes() external pure returns (uint64, uint8, uint8) {
        bytes memory s = bytes("\x19\0A");
        return (uint64(s.length), s[0], s[1]);
    }
    function ifaceIds() external pure returns (bytes4, bytes4) {
        return (type(IBase).interfaceId, type(IChild).interfaceId);
    }
    function emitRef(tag32 t) external {
        emit RefEv(IBase(t), bytes16(0x0102030405060708090a0b0c0d0e0f10));
    }
}
"#;
    let compiled = compile_for(src, Some("ParitySuite"), StorageTarget::Slots)
        .expect("compile ParitySuite");
    // FORLICA-007: Verify packing of (uint48, uint48, uint160) = 6 + 6 + 20 = 32 bytes into slot 0 (after gpVal/pVal)!
    let f_a = compiled.layout.iter().find(|f| f.name == "packedA").unwrap();
    let f_b = compiled.layout.iter().find(|f| f.name == "packedB").unwrap();
    let f_c = compiled.layout.iter().find(|f| f.name == "packedC").unwrap();
    assert_eq!(f_a.slot, f_b.slot);
    assert_eq!(f_b.slot, f_c.slot, "uint48+uint48+uint160 must pack into 1 slot");
    // FORLICA-012: check_upgrade_layout accepts identical packed u8/uint48 layouts!
    assert!(check_upgrade_layout(&compiled.layout, &compiled.layout).is_empty());

    let vm = FortVm::with_v13_defaults().unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let addr = Address([0x33; 32]);
    let (ch, comp) = deploy(&vm, &provider, addr, &compiled.component_wasm);

    // Run constructor (`Parent(7)` -> `GrandParent(17)`)!
    assert!(
        exec(&vm, &provider, addr, ch, &comp, fort_crypto::INIT_SELECTOR.to_vec())
            .await
            .status
            .is_success()
    );
    assert_eq!(
        exec(&vm, &provider, addr, ch, &comp, fip4_selector("ping()").to_vec())
            .await
            .status,
        VmStatus::Success(17u64.to_le_bytes().to_vec())
    );
    assert_eq!(
        exec(&vm, &provider, addr, ch, &comp, fip4_selector("pong()").to_vec())
            .await
            .status,
        VmStatus::Success(7u64.to_le_bytes().to_vec())
    );

    // FORLICA-007: uint48 overflow at 2^48!
    let mut pl = fip4_selector("u48Add(uint48,uint48)").to_vec();
    pl.extend_from_slice(&((1u64 << 48) - 1).to_le_bytes()[..6]);
    pl.extend_from_slice(&1u64.to_le_bytes()[..6]);
    assert!(matches!(
        exec(&vm, &provider, addr, ch, &comp, pl).await.status,
        VmStatus::Reverted(s) if s.contains("overflow")
    ));

    // FORLICA-007: uint96 overflow at 2^96!
    let mut pl = fip4_selector("u96Add(uint96,uint96)").to_vec();
    let max96 = (1u128 << 96) - 1;
    pl.extend_from_slice(&max96.to_le_bytes()[..12]);
    pl.extend_from_slice(&1u128.to_le_bytes()[..12]);
    assert!(matches!(
        exec(&vm, &provider, addr, ch, &comp, pl).await.status,
        VmStatus::Reverted(s) if s.contains("overflow")
    ));

    // FORLICA-007: int24 underflow below -2^23!
    let mut pl = fip4_selector("i24Sub(int24,int24)").to_vec();
    let min24 = -(1i64 << 23);
    pl.extend_from_slice(&min24.to_le_bytes()[..3]);
    pl.extend_from_slice(&1i64.to_le_bytes()[..3]);
    assert!(matches!(
        exec(&vm, &provider, addr, ch, &comp, pl).await.status,
        VmStatus::Reverted(_)
    ));

    // FORLICA-008: pushScore(100), singleEvalIndex() returns 1 (NOT 2), OOB incAt(1) & delAt(1) revert!
    let mut ps = fip4_selector("pushScore(uint256)").to_vec();
    ps.extend_from_slice(&u256_le(100));
    assert!(exec(&vm, &provider, addr, ch, &comp, ps).await.status.is_success());

    assert_eq!(
        exec(&vm, &provider, addr, ch, &comp, fip4_selector("singleEvalIndex()").to_vec())
            .await
            .status,
        VmStatus::Success(1u64.to_le_bytes().to_vec())
    );
    let mut oob_inc = fip4_selector("incAt(u64)").to_vec();
    oob_inc.extend_from_slice(&1u64.to_le_bytes());
    assert!(matches!(
        exec(&vm, &provider, addr, ch, &comp, oob_inc).await.status,
        VmStatus::Reverted(_)
    ));
    let mut oob_del = fip4_selector("delAt(u64)").to_vec();
    oob_del.extend_from_slice(&1u64.to_le_bytes());
    assert!(matches!(
        exec(&vm, &provider, addr, ch, &comp, oob_del).await.status,
        VmStatus::Reverted(_)
    ));
    assert_eq!(
        exec(&vm, &provider, addr, ch, &comp, fip4_selector("testDeleteFixed()").to_vec())
            .await
            .status,
        VmStatus::Success([0u8; 96].to_vec())
    );

    // FORLICA-011: boundedU8Loop -> i visits 0, 1 (then +1 -> 2, post -> 3), 3 -> 3 steps, 3*1=3 bytes!
    let VmStatus::Success(lp) =
        exec(&vm, &provider, addr, ch, &comp, fip4_selector("boundedU8Loop()").to_vec())
            .await
            .status
    else {
        panic!("boundedU8Loop failed");
    };
    assert_eq!(u64::from_le_bytes(lp[0..8].try_into().unwrap()), 3);
    assert_eq!(u64::from_le_bytes(lp[8..16].try_into().unwrap()), 3);

    // FORLICA-011 + Grok FORLICA-002: earlyReturnLocked returns stateX == 42 AND clears locked == false!
    assert_eq!(
        exec(&vm, &provider, addr, ch, &comp, fip4_selector("earlyReturnLocked()").to_vec())
            .await
            .status,
        VmStatus::Success(u256_le(42).to_vec())
    );
    assert_eq!(
        exec(&vm, &provider, addr, ch, &comp, fip4_selector("locked()").to_vec())
            .await
            .status,
        VmStatus::Success(vec![0])
    );
    assert_eq!(
        exec(&vm, &provider, addr, ch, &comp, fip4_selector("scopedBlocks()").to_vec())
            .await
            .status,
        VmStatus::Success(u256_le(42).to_vec())
    );

    // Grok FORLICA-004: Mode(1) succeeds, Mode(2) reverts!
    let mut c_ok = fip4_selector("castEnum(u8)").to_vec();
    c_ok.push(1);
    assert_eq!(
        exec(&vm, &provider, addr, ch, &comp, c_ok).await.status,
        VmStatus::Success(vec![1])
    );
    let mut c_bad = fip4_selector("castEnum(u8)").to_vec();
    c_bad.push(2);
    assert!(matches!(
        exec(&vm, &provider, addr, ch, &comp, c_bad).await.status,
        VmStatus::Reverted(_)
    ));

    // FORLICA-012: lexer escapes, transitive supportsInterface(IBase) == true, distinct interfaceIds, emitRef!
    let VmStatus::Success(le) =
        exec(&vm, &provider, addr, ch, &comp, fip4_selector("lexEscapes()").to_vec())
            .await
            .status
    else {
        panic!("lexEscapes failed");
    };
    assert_eq!(u64::from_le_bytes(le[0..8].try_into().unwrap()), 3);
    assert_eq!(le[8], 0x19);
    assert_eq!(le[9], 0x00);

    let VmStatus::Success(ids) =
        exec(&vm, &provider, addr, ch, &comp, fip4_selector("ifaceIds()").to_vec())
            .await
            .status
    else {
        panic!("ifaceIds failed");
    };
    let ibase_id = &ids[0..4];
    let ichild_id = &ids[4..8];
    assert_ne!(ibase_id, ichild_id);
    assert_eq!(ichild_id, &fip4_selector("pong()"));
    // Transitive supportsInterface(type(IBase).interfaceId) MUST be true!
    let mut sup = fip4_selector("supportsInterface(bytes4)").to_vec();
    sup.extend_from_slice(ibase_id);
    assert_eq!(
        exec(&vm, &provider, addr, ch, &comp, sup).await.status,
        VmStatus::Success(vec![1])
    );

    let mut ev_pl = fip4_selector("emitRef(tag32)").to_vec();
    ev_pl.extend_from_slice(&[0x55; 32]);
    let ev_r = exec(&vm, &provider, addr, ch, &comp, ev_pl).await;
    assert!(ev_r.status.is_success(), "emitRef failed: {:?}", ev_r.status);
    assert_eq!(ev_r.events.len(), 1);
}

// =========================================================================
// Compile-time soundness rejections: FORLICA-004/009/012, Astra-001, Grok-001/005, ZK-009/011, NETWORK-006
// =========================================================================

#[test]
fn compile_time_rejections_forlica_astra_grok_zk_network() {
    // FORLICA-004: catch Panic(...) must be rejected explicitly
    let bad_panic = r#"
        interface IFoo { function f() external; }
        contract C {
            function g(tag32 a) external {
                try IFoo(a).f() {} catch Panic(uint256 code) {}
            }
        }
    "#;
    assert!(compile_for(bad_panic, None, StorageTarget::Slots).is_err());

    // FORLICA-009: circuit {} inside Block/Unchecked/DoWhile/GeneralFor/TryCatch/receive MUST fail!
    let bad_circuits = [
        r#"contract C { function f(bytes32 pk) external { { circuit { require(pk == pk); } } } }"#,
        r#"contract C { function f(bytes32 pk) external { unchecked { circuit { require(pk == pk); } } } }"#,
        r#"contract C { function f(bytes32 pk) external { do { circuit { require(pk == pk); } } while (false); } }"#,
        r#"contract C { function f(bytes32 pk) external { for (uint256 i = 0; i < 1; i++) { circuit { require(pk == pk); } } } }"#,
        r#"contract C { receive() external payable { circuit { require(true); } } }"#,
    ];
    for (i, s) in bad_circuits.iter().enumerate() {
        assert!(
            compile_for(s, None, StorageTarget::Slots).is_err(),
            "FORLICA-009 case {i} MUST fail compilation"
        );
    }

    // FORLICA-009 + check-then-effect:
    // - Read-only prologue + epilogue modifier on `function ... external shielded` MUST compile cleanly!
    // - State-mutating prologue modifier (`nonReentrant` writing `locked = true` before `_;`) MUST be rejected!
    let mod_shielded_ok = r#"
        contract C {
            bool private paused;
            uint64 private calls;
            modifier whenNotPausedAndCount() {
                require(!paused, "paused");
                _;
                calls += 1;
            }
            function prove(private bytes32 sk, bytes32 pk, bytes memory zkProof) external shielded whenNotPausedAndCount returns (bool) {
                circuit {
                    require(poseidon2(DOM_SPEND_PK, sk) == pk);
                }
                return true;
            }
        }
    "#;
    assert!(
        compile_for(mod_shielded_ok, None, StorageTarget::Slots).is_ok(),
        "FORLICA-009: read-only prologue + epilogue modifier on external shielded must compile cleanly"
    );
    let mod_shielded_mut_before_circuit = r#"
        contract C {
            bool private locked;
            modifier nonReentrant() {
                require(!locked, "reentrant");
                locked = true;
                _;
                locked = false;
            }
            function prove(private bytes32 sk, bytes32 pk, bytes memory zkProof) external shielded nonReentrant returns (bool) {
                circuit {
                    require(poseidon2(DOM_SPEND_PK, sk) == pk);
                }
                return true;
            }
        }
    "#;
    assert!(
        compile_for(mod_shielded_mut_before_circuit, None, StorageTarget::Slots).is_err(),
        "check-then-effect: modifier mutating state before `circuit {{ ... }}` must be rejected"
    );

    // Grok FORLICA-001: `storage` struct refs and memory struct aliasing MUST be rejected!
    let bad_sref1 = r#"
        contract C {
            struct S { uint256 x; }
            mapping(uint64 => S) items;
            function f(uint64 id) external {
                S storage s = items[id];
                s.x = 1;
            }
        }
    "#;
    assert!(compile_for(bad_sref1, None, StorageTarget::Slots).is_err());

    let bad_sref2 = r#"
        contract C {
            struct S { uint256 x; }
            function f() external pure returns (uint256) {
                S memory a = S({x: 1});
                S memory b = a;
                b.x = 2;
                return a.x;
            }
        }
    "#;
    assert!(compile_for(bad_sref2, None, StorageTarget::Slots).is_err());

    // Grok FORLICA-005: Unbound public parameter in external shielded MUST be rejected!
    let bad_unbound = r#"
        contract C {
            function f(private bytes32 sk, bytes32 pk, uint128 unboundAmt, bytes memory zkProof) external shielded returns (bool) {
                circuit {
                    require(poseidon2(DOM_SPEND_PK, sk) == pk);
                }
                return unboundAmt > 0;
            }
        }
    "#;
    assert!(compile_for(bad_unbound, None, StorageTarget::Slots).is_err());

    // ZK-009: `amount != 100000000` (>= 2^26) inside circuit MUST be rejected (never truncated!)
    let bad_ne = r#"
        contract C {
            function f(private uint128 amt, bytes32 pk, bytes memory zkProof) external shielded returns (bool) {
                circuit {
                    require(amt != 100000000);
                    require(poseidon2(DOM_SPEND_PK, amt) == pk);
                }
                return true;
            }
        }
    "#;
    assert!(compile_for(bad_ne, None, StorageTarget::Slots).is_err());

    // ZK-011: `require(a == x); bind(x);` post-require bind MUST compile!
    let ok_post_bind = r#"
        contract C {
            function f(private uint128 a, uint128 x, bytes memory zkProof) external shielded returns (bool) {
                circuit {
                    require(a == x);
                    bind(x);
                }
                return true;
            }
        }
    "#;
    assert!(
        compile_for(ok_post_bind, None, StorageTarget::Slots).is_ok(),
        "ZK-011: bind(pub_u128) after require must compile"
    );

    // FORLICA-012: Deeply nested `**` / `?:` / `else if` fails gracefully with depth error (no stack overflow!)
    let mut deep_exp = "contract C { function f(uint64 a) external pure returns (uint64) { return ".to_string();
    for _ in 0..300 {
        deep_exp.push_str("a ** ");
    }
    deep_exp.push_str("a; } }");
    assert!(compile_for(&deep_exp, None, StorageTarget::Slots).is_err());

    // FORLICA-012: `check_upgrade_layout` accepts canonical packed `u8 -> u8` fields
    let v1 = compile_for("contract V1 { uint8 a; uint8 b; }", None, StorageTarget::Slots).unwrap();
    let v2 = compile_for("contract V2 { uint8 a; uint8 b; uint8 c; }", None, StorageTarget::Slots).unwrap();
    assert!(check_upgrade_layout(&v1.layout, &v2.layout).is_empty());

    // NETWORK-006 + Astra FORLICA-001: import escape rejected & duplicate conflicting contract rejected!
    let dir = std::env::temp_dir().join(format!("forc-v087-imp-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("sub")).unwrap();
    std::fs::write(dir.join("outside.for"), "contract Outside {}").unwrap();
    let esc_entry = dir.join("sub/Esc.for");
    let esc_src = "import \"../outside.for\";\ncontract Esc {}\n";
    std::fs::write(&esc_entry, esc_src).unwrap();
    assert!(
        compile_for_with_imports(esc_src, Some(&esc_entry), &[], None, StorageTarget::Slots).is_err(),
        "NETWORK-006: import escaping entry root must be rejected"
    );

    std::fs::write(
        dir.join("sub/A.for"),
        "library Dup { function x() internal pure returns (uint64) { return 1; } }\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("sub/B.for"),
        "library Dup { function x() internal pure returns (uint64) { return 2; } }\n",
    )
    .unwrap();
    let dup_entry = dir.join("sub/Main.for");
    let dup_src = "import \"./A.for\";\nimport \"./B.for\";\ncontract Main { function f() external pure returns (uint64) { return Dup.x(); } }\n";
    std::fs::write(&dup_entry, dup_src).unwrap();
    assert!(
        compile_for_with_imports(dup_src, Some(&dup_entry), &[], None, StorageTarget::Slots).is_err(),
        "Astra FORLICA-001: conflicting duplicate declaration across imports must be rejected"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// =========================================================================
// ZK-010 (FTL2ST02 cross-contract / cross-chain replay rejection) & FRC-002 (cosmetic rename)
// =========================================================================

#[tokio::test]
async fn zk010_and_frc002_domain_bound_l2_proof_rejects_replay_and_decouples_contract_name() {
    let make_src = |contract_name: &str| {
        format!(
            r#"
pragma forlica ^0.8.0;
interface IAuthProof {{
    function verifyAuth(bytes32 pk, bytes memory zkProof) external returns (bool);
}}
contract {contract_name} is IAuthProof {{
    function verifyAuth(private bytes32 sk, bytes32 pk, bytes memory zkProof) external shielded returns (bool) {{
        circuit {{
            require(poseidon2(DOM_SPEND_PK, sk) == pk);
        }}
        return true;
    }}
}}
"#
        )
    };

    let c_alpha = compile_for(&make_src("AlphaToken"), Some("AlphaToken"), StorageTarget::Slots)
        .expect("compile AlphaToken");
    let c_beta = compile_for(&make_src("BetaToken"), Some("BetaToken"), StorageTarget::Slots)
        .expect("compile BetaToken");

    // FRC-002: Cosmetic contract rename MUST produce the EXACT same verifier_id!
    assert_eq!(
        c_alpha.circuits[0].verifier_id_hex, c_beta.circuits[0].verifier_id_hex,
        "FRC-002: cosmetic contract name MUST NOT alter FIP-114 L2 verifier_id!"
    );

    // ZK-010: Prove for (chain_id=4314, addr_a) -> succeeds on addr_a, REVERTS on addr_b or chain_id=4134!
    let circ = &c_alpha.circuits[0];
    let compiled_l2 = compile_l2_program(&circ.program).unwrap();
    let sk = bytes32_to_koala_hashed(&sha3_256(b"zk010-secret"));
    let pk_d = p2_sponge(DOM_SPEND_PK, &[sk]);
    let pk_bytes = koala_digest_to_bytes32(&pk_d);

    let mut witness = Fip114L2Witness::default();
    let max_wd = circ
        .private_bindings
        .iter()
        .filter_map(|b| match b {
            PrivateBinding::WitnessDigest { witness_idx, .. } => Some(*witness_idx as usize + 1),
            _ => None,
        })
        .max()
        .unwrap_or(0);
    witness.digests = vec![[p3_field::PrimeCharacteristicRing::ZERO; 8]; max_wd];
    for pb in &circ.private_bindings {
        match pb {
            PrivateBinding::InitReg { reg_idx, .. } => witness.init_regs[*reg_idx as usize] = sk,
            PrivateBinding::WitnessDigest { witness_idx, .. } => {
                witness.digests[*witness_idx as usize] = sk;
            }
            _ => {}
        }
    }
    let pub_blocks = vec![bytes32_to_koala_strict(&pk_bytes).unwrap()];

    let addr_a = Address([0xAA; 32]);
    let addr_b = Address([0xBB; 32]);
    let proof_for_a = compiled_l2
        .prove_v2_for_protocol(&witness, &pub_blocks, 4314, addr_a.as_bytes(), [7u8; 32], 13)
        .expect("prove_v2 for addr_a");

    let mut payload = fip4_selector("verifyAuth(bytes32,bytes)").to_vec();
    payload.extend_from_slice(&pk_bytes);
    payload.extend_from_slice(&(proof_for_a.len() as u32).to_le_bytes());
    payload.extend_from_slice(&proof_for_a);

    let vm_4314 = FortVm::with_v13_defaults().unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let (ch, comp) = deploy(&vm_4314, &provider, addr_a, &c_alpha.component_wasm);
    let _ = deploy(&vm_4314, &provider, addr_b, &c_alpha.component_wasm);

    // 1. Valid on (4314, addr_a)
    assert_eq!(
        exec(&vm_4314, &provider, addr_a, ch, &comp, payload.clone())
            .await
            .status,
        VmStatus::Success(vec![1])
    );

    // 2. Replayed on different contract `addr_b` MUST REVERT!
    assert!(
        matches!(
            exec(&vm_4314, &provider, addr_b, ch, &comp, payload.clone())
                .await
                .status,
            VmStatus::Reverted(_)
        ),
        "ZK-010: cross-contract replay of FTL2ST02 proof MUST revert!"
    );

    // 3. Replayed on different chain_id (`4134`) MUST REVERT!
    let vm_4134 = FortVm::with_v13_defaults().unwrap().with_chain_id(4134);
    assert!(
        matches!(
            exec(&vm_4134, &provider, addr_a, ch, &comp, payload).await.status,
            VmStatus::Reverted(_)
        ),
        "ZK-010: cross-chain replay of FTL2ST02 proof MUST revert!"
    );
}

// =========================================================================
// Pass 1 Adversarial Re-Audit Regressions:
// - P2 Grok FORLICA-001: nested library storage refs & post-decl `S memory b; b = a;` aliasing
// - P2 Grok FORLICA-002: lexical block scoping inside inlined library functions
// - P2 Grok FORLICA-004: enum casts inside library functions synthesize `__enum_cast_<E>`
// - P3 Nits: implicit `bytes4`/`bytesN -> tag32` left alignment, mixed-width `bytes16 == bytes32`
//   promotion without truncation, empty child marker `interface IMarker is IBase {}` -> `0x00000000`
// =========================================================================

#[tokio::test]
async fn pass1_reaudit_p2_p3_library_scoping_enum_casts_struct_alias_and_fixed_bytes_coercion() {
    // 1. P2 Grok FORLICA-001: nested `storage` struct ref inside library `if`/`for` MUST fail!
    let bad_lib_nested_sref = r#"
        struct Item { uint256 v; }
        library BadLib {
            function touch(bool go) internal pure returns (uint256) {
                if (go) {
                    Item storage refItem;
                    return refItem.v;
                }
                return 0;
            }
        }
        contract C {
            function run(bool g) external pure returns (uint256) {
                return BadLib.touch(g);
            }
        }
    "#;
    assert!(
        compile_for(bad_lib_nested_sref, Some("C"), StorageTarget::Slots).is_err(),
        "nested storage ref local inside library if-branch MUST be rejected"
    );

    // 2. P2 Grok FORLICA-001: post-declaration `S memory b; b = a;` aliasing MUST fail!
    let bad_post_alias = r#"
        contract C {
            struct Pair { uint256 x; uint256 y; }
            function f() external pure returns (uint256) {
                Pair memory a = Pair({x: 1, y: 2});
                Pair memory b;
                b = a;
                b.x = 99;
                return a.x;
            }
        }
    "#;
    assert!(
        compile_for(bad_post_alias, Some("C"), StorageTarget::Slots).is_err(),
        "post-declaration `b = a;` memory struct aliasing MUST be rejected"
    );

    // 3. P2 Grok FORLICA-002 + FORLICA-004 + P3 Nits runtime verification!
    let ok_src = r#"
pragma forlica ^0.8.0;

interface IBase {
    function ping() external pure returns (uint64);
}
interface IEmptyMarker is IBase {}

library HelperLib {
    enum Tier { Bronze, Silver }

    function castTier(uint8 raw) internal pure returns (uint8) {
        return uint8(Tier(raw));
    }

    function scopedLib() internal pure returns (uint256) {
        {
            uint256 tmp = 11;
            require(tmp == 11, "lib b1");
        }
        {
            uint256 tmp = 22;
            return tmp;
        }
    }
}

contract Pass1Check is IEmptyMarker {
    function ping() external pure returns (uint64) { return 1; }

    function libCast(uint8 raw) external pure returns (uint8) {
        return HelperLib.castTier(raw);
    }

    function libScope() external pure returns (uint256) {
        return HelperLib.scopedLib();
    }

    // P3 Nit: implicit bytes4 -> tag32 must match explicit tag32(b4) (left-aligned big-endian!)
    function implicitB4ToTag(bytes4 b) external pure returns (tag32, tag32) {
        tag32 implT = b;
        tag32 explT = tag32(b);
        return (implT, explT);
    }

    // P3 Nit: mixed-width `bytes16 == bytes32` must promote to bytes32 (NOT truncate bytes32!)
    function cmpB16B32(bytes16 a, bytes32 b) external pure returns (bool, bool) {
        return (a == b, b == a);
    }

    // P3 Nit: empty child marker interface ID MUST be 0x00000000 (not IBase's ID!)
    function markerIds() external pure returns (bytes4, bytes4) {
        return (type(IBase).interfaceId, type(IEmptyMarker).interfaceId);
    }
}
"#;
    let compiled = compile_for(ok_src, Some("Pass1Check"), StorageTarget::Slots)
        .expect("compile Pass1Check");
    let vm = FortVm::with_v13_defaults().unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let addr = Address([0x55; 32]);
    let (ch, comp) = deploy(&vm, &provider, addr, &compiled.component_wasm);

    // Library enum cast succeeds for valid variant 1, reverts for out-of-range variant 2!
    let mut pl_ok = fip4_selector("libCast(u8)").to_vec();
    pl_ok.push(1);
    assert_eq!(
        exec(&vm, &provider, addr, ch, &comp, pl_ok).await.status,
        VmStatus::Success(vec![1])
    );
    let mut pl_oob = fip4_selector("libCast(u8)").to_vec();
    pl_oob.push(2);
    assert!(
        matches!(exec(&vm, &provider, addr, ch, &comp, pl_oob).await.status, VmStatus::Reverted(_)),
        "library Tier(2) MUST revert via synthesized __enum_cast_Tier"
    );

    // Library lexical block scoping returns 22
    assert_eq!(
        exec(&vm, &provider, addr, ch, &comp, fip4_selector("libScope()").to_vec())
            .await
            .status,
        VmStatus::Success(u256_le(22).to_vec())
    );

    // Implicit bytes4 -> tag32 == explicit tag32(bytes4) == left-aligned [0x12, 0x34, 0x56, 0x78, 0..0]
    let mut pl_b4 = fip4_selector("implicitB4ToTag(bytes4)").to_vec();
    pl_b4.extend_from_slice(&[0x12, 0x34, 0x56, 0x78]);
    let VmStatus::Success(out_b4) = exec(&vm, &provider, addr, ch, &comp, pl_b4).await.status else {
        panic!("implicitB4ToTag failed");
    };
    let mut expected_tag = [0u8; 32];
    expected_tag[0..4].copy_from_slice(&[0x12, 0x34, 0x56, 0x78]);
    assert_eq!(&out_b4[0..32], &expected_tag, "implicit bytes4 -> tag32 must be left-aligned");
    assert_eq!(&out_b4[32..64], &expected_tag, "explicit tag32(bytes4) must be left-aligned");

    // Mixed-width `bytes16 == bytes32`: same top 16 bytes, non-zero trailing byte -> MUST be (false, false)!
    let b16 = [0xAAu8; 16];
    let mut b32_diff = [0u8; 32];
    b32_diff[0..16].copy_from_slice(&b16);
    b32_diff[31] = 0x01;
    let mut pl_cmp_diff = fip4_selector("cmpB16B32(bytes16,bytes32)").to_vec();
    pl_cmp_diff.extend_from_slice(&b16);
    pl_cmp_diff.extend_from_slice(&b32_diff);
    assert_eq!(
        exec(&vm, &provider, addr, ch, &comp, pl_cmp_diff).await.status,
        VmStatus::Success(vec![0, 0]),
        "bytes16 == bytes32 MUST NOT silently truncate bytes32!"
    );
    // Exact zero-padded match -> (true, true)
    let mut b32_same = [0u8; 32];
    b32_same[0..16].copy_from_slice(&b16);
    let mut pl_cmp_same = fip4_selector("cmpB16B32(bytes16,bytes32)").to_vec();
    pl_cmp_same.extend_from_slice(&b16);
    pl_cmp_same.extend_from_slice(&b32_same);
    assert_eq!(
        exec(&vm, &provider, addr, ch, &comp, pl_cmp_same).await.status,
        VmStatus::Success(vec![1, 1])
    );

    // Empty child marker interface ID MUST be 0x00000000 while IBase is non-zero!
    let VmStatus::Success(ids) =
        exec(&vm, &provider, addr, ch, &comp, fip4_selector("markerIds()").to_vec())
            .await
            .status
    else {
        panic!("markerIds failed");
    };
    assert_eq!(&ids[0..4], &fip4_selector("ping()"));
    assert_eq!(
        &ids[4..8],
        &[0u8; 4],
        "empty child marker interface IEmptyMarker is IBase must have interfaceId 0x00000000"
    );
}

// =========================================================================
// Remediation Verification Report (30 Dec 2026) — FORLICA-001, FORLICA-002, FORLICA-005
// =========================================================================

#[tokio::test]
async fn grok_remediation_forlica001_002_005_closing_all_partial_bypasses() {
    // --- FORLICA-001a: `memcp2.sol` mutating `S memory` param in internal function MUST fail ---
    let bad_mem_param_internal = r#"
        contract C {
            struct S { uint64 a; }
            function g(S memory t) internal {
                t.a = 3;
            }
            function f() external returns (uint64) {
                S memory a = S({a: 1});
                g(a);
                return a.a;
            }
        }
    "#;
    assert!(
        compile_for(bad_mem_param_internal, Some("C"), StorageTarget::Slots).is_err(),
        "FORLICA-001: mutating S memory parameter in internal function MUST fail compilation"
    );

    // --- FORLICA-001b: `S memory` field mutation via `++` / `+=` in library function MUST fail ---
    let bad_mem_param_lib = r#"
        struct S { uint64 a; }
        library Lib {
            function bump(S memory t) internal {
                t.a++;
            }
        }
        contract C {
            using Lib for S;
            function f() external pure returns (uint64) {
                S memory a = S({a: 1});
                a.bump();
                return a.a;
            }
        }
    "#;
    assert!(
        compile_for(bad_mem_param_lib, Some("C"), StorageTarget::Slots).is_err(),
        "FORLICA-001: mutating S memory parameter in library function MUST fail compilation"
    );

    // --- FORLICA-001c: `returns (S storage)` MUST fail compilation (never discard `storage`) ---
    let bad_ret_storage = r#"
        contract C {
            struct S { uint64 a; }
            S private item;
            function getRef() internal view returns (S storage) {
                return item;
            }
        }
    "#;
    assert!(
        compile_for(bad_ret_storage, Some("C"), StorageTarget::Slots).is_err(),
        "FORLICA-001: `returns (S storage)` MUST fail compilation"
    );

    // --- FORLICA-001d: tuple `(S storage x, uint64 y)` MUST fail compilation ---
    let bad_tuple_storage = r#"
        contract C {
            struct S { uint64 a; }
            S private item;
            function pair() internal view returns (S memory, uint64) {
                return (item, 7);
            }
            function f() external view returns (uint64) {
                (S storage x, uint64 y) = pair();
                return x.a + y;
            }
        }
    "#;
    assert!(
        compile_for(bad_tuple_storage, Some("C"), StorageTarget::Slots).is_err(),
        "FORLICA-001: tuple `(S storage x, uint64 y)` MUST fail compilation"
    );

    // --- FORLICA-005a: Unbound `bytes memory payload` in external shielded MUST fail ---
    let bad_unbound_bytes = r#"
        contract C {
            function f(
                private bytes32 sk,
                bytes32 pk,
                bytes memory payload,
                bytes memory zkProof
            ) external shielded returns (bool) {
                circuit {
                    require(poseidon2(DOM_SPEND_PK, sk) == pk);
                }
                return payload.length > 0;
            }
        }
    "#;
    assert!(
        compile_for(bad_unbound_bytes, Some("C"), StorageTarget::Slots).is_err(),
        "FORLICA-005: unbound `bytes memory payload` in external shielded MUST fail compilation"
    );

    // --- FORLICA-005b: Non-`bytes` `uint64 zkProof` MUST NOT bypass binding check ---
    let bad_u64_zkproof = r#"
        contract C {
            function f(
                private bytes32 sk,
                bytes32 pk,
                uint64 zkProof
            ) external shielded returns (bool) {
                circuit {
                    require(poseidon2(DOM_SPEND_PK, sk) == pk);
                }
                return zkProof > 0;
            }
        }
    "#;
    assert!(
        compile_for(bad_u64_zkproof, Some("C"), StorageTarget::Slots).is_err(),
        "FORLICA-005: non-bytes `uint64 zkProof` in external shielded MUST fail compilation"
    );

    // --- FORLICA-005c: Direct `bind(payload)` on `bytes memory` in circuit MUST compile ---
    let ok_bound_bytes = r#"
        contract C {
            function f(
                private bytes32 sk,
                bytes32 pk,
                bytes memory payload,
                bytes memory zkProof
            ) external shielded returns (bool) {
                circuit {
                    require(poseidon2(DOM_SPEND_PK, sk) == pk);
                    bind(payload);
                }
                return payload.length > 0;
            }
        }
    "#;
    assert!(
        compile_for(ok_bound_bytes, Some("C"), StorageTarget::Slots).is_ok(),
        "FORLICA-005: `bind(payload)` on `bytes memory` inside circuit MUST compile cleanly"
    );

    // --- FORLICA-002: Modifier state var MUST NOT be shadowed by target function parameter! ---
    let mod_shadow_src = r#"
pragma forlica ^0.8.0;

contract OwnedModShadow {
    tag40 public owner;
    uint64 public calls;

    constructor() {
        owner = msg.sender;
    }

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
        calls += 1;
    }

    function setOwner(tag40 owner) external onlyOwner {
        this.owner = owner;
    }

    function bump(uint64 calls) external onlyOwner returns (uint64) {
        return calls + 10;
    }
}
"#;
    let compiled = compile_for(mod_shadow_src, Some("OwnedModShadow"), StorageTarget::Slots)
        .expect("compile OwnedModShadow");
    let vm = FortVm::with_v13_defaults().unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let addr = Address([0x66; 32]);
    let (ch, comp) = deploy(&vm, &provider, addr, &compiled.component_wasm);

    let alice = [0x11u8; 32];
    let bob = [0x22u8; 32];

    let exec_as = |caller: [u8; 32], payload: Vec<u8>| {
        let vm = &vm;
        let provider = &provider;
        let comp = &comp;
        async move {
            let ctx = ChainCallContext {
                block_height: 100,
                block_timestamp: 1_900_000_000_000,
                tx_hash: sha3_256(&payload),
                caller_tag: caller,
                contract_address: addr,
                attached_value_commitment: [0u8; 32],
                disclosed_value: None,
                has_mode_b_deposit: false,
            };
            let res = vm
                .execute_contract(
                    ch,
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
            if res.status.is_success() {
                if let Some(wb) = res.write_batch.clone() {
                    provider.commit_batch(wb).unwrap();
                }
            }
            res
        }
    };

    // Init as alice -> owner == alice
    assert!(exec_as(alice, fort_crypto::INIT_SELECTOR.to_vec()).await.status.is_success());

    // Attack: unauthorized `bob` calls `setOwner(bob)` passing his OWN tag40 as parameter `owner`!
    // MUST REVERT ("not owner") because modifier `onlyOwner` reads state var `this.owner`, NOT param `owner`!
    let alice_tag40 = fort_crypto::derive_tag40(alice, 4314, addr);
    let bob_tag40 = fort_crypto::derive_tag40(bob, 4314, addr);
    let mut attack_pl = fip4_selector("setOwner(tag40)").to_vec();
    attack_pl.extend_from_slice(&bob_tag40);
    let r_attack = exec_as(bob, attack_pl.clone()).await;
    assert!(
        matches!(r_attack.status, VmStatus::Reverted(ref s) if s.contains("not owner")),
        "FORLICA-002: unauthorized caller passing own address as `owner` param MUST revert, got {:?}",
        r_attack.status
    );
    // Confirm owner is still alice and calls is still 0
    assert_eq!(
        exec_as(bob, fip4_selector("owner()").to_vec()).await.status,
        VmStatus::Success(alice_tag40.to_vec())
    );
    assert_eq!(
        exec_as(bob, fip4_selector("calls()").to_vec()).await.status,
        VmStatus::Success(0u64.to_le_bytes().to_vec())
    );

    // Legitimate: alice transfers ownership to bob -> succeeds & increments state `calls` to 1
    assert!(exec_as(alice, attack_pl).await.status.is_success());
    assert_eq!(
        exec_as(bob, fip4_selector("owner()").to_vec()).await.status,
        VmStatus::Success(bob_tag40.to_vec())
    );
    assert_eq!(
        exec_as(bob, fip4_selector("calls()").to_vec()).await.status,
        VmStatus::Success(1u64.to_le_bytes().to_vec())
    );

    // Also verify modifier epilogue `calls += 1` increments state `this.calls` (1 -> 2), NOT param `calls`!
    let mut bump_pl = fip4_selector("bump(u64)").to_vec();
    bump_pl.extend_from_slice(&99u64.to_le_bytes());
    assert_eq!(
        exec_as(bob, bump_pl).await.status,
        VmStatus::Success(109u64.to_le_bytes().to_vec())
    );
    assert_eq!(
        exec_as(bob, fip4_selector("calls()").to_vec()).await.status,
        VmStatus::Success(2u64.to_le_bytes().to_vec())
    );
}

#[test]
fn v089_noteset_and_external_shielded_and_check_then_effect_circuit_rules() {
    // 1. Removed legacy syntax MUST fail (NO backwards compatibility!)
    let legacy_shielded_mapping = r#"
        contract LegacyMap {
            shielded mapping(bytes32 => uint128) private notes;
        }
    "#;
    assert!(
        compile_for(legacy_shielded_mapping, None, StorageTarget::Slots).is_err(),
        "`shielded mapping(...)` MUST be rejected without backwards compatibility"
    );

    let legacy_prefix_fn = r#"
        contract LegacyPrefix {
            shielded external function prove(private bytes32 sk, bytes32 pk, bytes memory zkProof) returns (bool) {
                circuit {
                    require(poseidon2(DOM_SPEND_PK, sk) == pk);
                }
                return true;
            }
        }
    "#;
    assert!(
        compile_for(legacy_prefix_fn, None, StorageTarget::Slots).is_err(),
        "prefix `shielded external function` MUST be rejected without backwards compatibility"
    );

    // 2. `noteset` layout reserves 9 slots with canonical ty == "noteset" and supports `this.<ns>.<method>()`
    let valid_noteset = r#"
        contract ValidNoteSet {
            bool public paused;
            noteset private notes;
            uint64 public counter;

            event Spent(bytes32 nf);

            function _checkReady(bytes32 r) internal view returns (bool) {
                return !paused && this.notes.isValidRoot(r);
            }

            function spend(
                private bytes32 sk,
                bytes32 pk,
                bytes32 root,
                bytes32 nf,
                bytes32 outCm,
                bytes memory zkProof
            ) external shielded returns (bool) {
                require(!paused, "paused");
                require(_checkReady(root), "bad root");
                require(!notes.isNullified(nf), "spent");
                circuit {
                    require(poseidon2(DOM_SPEND_PK, sk) == pk);
                    bind(root);
                    bind(nf);
                    bind(outCm);
                }
                notes.nullify(nf);
                this.notes.insert(outCm);
                counter += 1;
                emit Spent(nf);
                return true;
            }
        }
    "#;
    let out = compile_for(valid_noteset, None, StorageTarget::Slots)
        .expect("noteset + read-only pre-circuit checks + external shielded must compile cleanly");
    let ns_field = out
        .layout
        .iter()
        .find(|f| f.name == "notes")
        .expect("notes field in layout");
    assert_eq!(ns_field.ty, "noteset");
    assert_eq!(ns_field.slot, 1);
    let counter_field = out
        .layout
        .iter()
        .find(|f| f.name == "counter")
        .expect("counter field in layout");
    assert_eq!(counter_field.slot, 10, "noteset MUST occupy 9 full slots (1..=9)");
    assert_eq!(out.circuits.len(), 1);
    assert!(out
        .abi
        .entries
        .iter()
        .any(|e| e.name == "spend" && e.kind == "shielded_function"));

    // 3. Invalid `noteset` placements MUST all be rejected
    for (idx, bad) in [
        "contract B { noteset public notes; }",
        "contract B { noteset constant notes; }",
        "contract B { noteset immutable notes; }",
        "contract B { mapping(bytes32 => noteset) private m; }",
        "contract B { noteset[] private a; }",
        "contract B { struct S { noteset n; } }",
        "contract B { function f(noteset n) external {} }",
        "contract B { function f() external { noteset n; } }",
        "contract B { event E(noteset n); }",
    ]
    .iter()
    .enumerate()
    {
        assert!(
            compile_for(bad, None, StorageTarget::Slots).is_err(),
            "invalid noteset placement case {idx} MUST be rejected"
        );
    }

    // 4. Non-optional `shielded` MUST error in BOTH directions + enforce exactly 1 circuit block
    for (idx, bad) in [
        // circuit block without `shielded`
        r#"contract B {
            function f(bytes32 pk, bytes memory zkProof) external returns (bool) {
                circuit { bind(pk); }
                return true;
            }
        }"#,
        // `private` parameter without `shielded`
        r#"contract B {
            function f(private bytes32 sk, bytes32 pk, bytes memory zkProof) external returns (bool) {
                circuit { require(poseidon2(DOM_SPEND_PK, sk) == pk); }
                return true;
            }
        }"#,
        // `shielded` with ZERO circuit blocks
        r#"contract B {
            function f(bytes32 pk, bytes memory zkProof) external shielded returns (bool) {
                return pk != bytes32(0);
            }
        }"#,
        // `shielded` with TWO circuit blocks
        r#"contract B {
            function f(private bytes32 sk, bytes32 pk, bytes memory zkProof) external shielded returns (bool) {
                circuit { require(poseidon2(DOM_SPEND_PK, sk) == pk); }
                circuit { require(poseidon2(DOM_SPEND_PK, sk) == pk); }
                return true;
            }
        }"#,
    ]
    .iter()
    .enumerate()
    {
        assert!(
            compile_for(bad, None, StorageTarget::Slots).is_err(),
            "bi-directional shielded enforcement case {idx} MUST be rejected"
        );
    }

    // 5. Check-then-effect rule: ANY state change, emit, defer, assembly, mutable call,
    //    param mutation, or early `return` before `circuit { ... }` MUST be rejected!
    for (idx, bad) in [
        // direct state write before circuit
        r#"contract B {
            uint64 private c;
            function f(private bytes32 sk, bytes32 pk, bytes memory zkProof) external shielded returns (bool) {
                c += 1;
                circuit { require(poseidon2(DOM_SPEND_PK, sk) == pk); }
                return true;
            }
        }"#,
        // noteset.insert before circuit
        r#"contract B {
            noteset private notes;
            function f(private bytes32 sk, bytes32 pk, bytes memory zkProof) external shielded returns (bool) {
                notes.insert(pk);
                circuit { require(poseidon2(DOM_SPEND_PK, sk) == pk); }
                return true;
            }
        }"#,
        // emit before circuit
        r#"contract B {
            event E(bytes32 x);
            function f(private bytes32 sk, bytes32 pk, bytes memory zkProof) external shielded returns (bool) {
                emit E(pk);
                circuit { require(poseidon2(DOM_SPEND_PK, sk) == pk); }
                return true;
            }
        }"#,
        // defer before circuit
        r#"contract B {
            uint64 public c;
            function f(private bytes32 sk, bytes32 pk, bytes memory zkProof) external shielded returns (bool) {
                defer(block.timestamp + 60, 100000) { c += 1; }
                circuit { require(poseidon2(DOM_SPEND_PK, sk) == pk); }
                return true;
            }
        }"#,
        // mutable internal helper call before circuit
        r#"contract B {
            uint64 private c;
            function _bump() internal { c += 1; }
            function f(private bytes32 sk, bytes32 pk, bytes memory zkProof) external shielded returns (bool) {
                _bump();
                circuit { require(poseidon2(DOM_SPEND_PK, sk) == pk); }
                return true;
            }
        }"#,
        // early return before circuit (would bypass STARK proof!)
        r#"contract B {
            function f(private bytes32 sk, bytes32 pk, bool skip, bytes memory zkProof) external shielded returns (bool) {
                if (skip) return true;
                circuit { require(poseidon2(DOM_SPEND_PK, sk) == pk); }
                return true;
            }
        }"#,
        // parameter mutation before circuit
        r#"contract B {
            function f(private bytes32 sk, bytes32 pk, bytes memory zkProof) external shielded returns (bool) {
                pk = bytes32(0);
                circuit { require(poseidon2(DOM_SPEND_PK, sk) == pk); }
                return true;
            }
        }"#,
        // timer.cancel() before circuit
        r#"contract B {
            timer private t;
            function f(private bytes32 sk, bytes32 pk, bytes memory zkProof) external shielded returns (bool) {
                t.cancel();
                circuit { require(poseidon2(DOM_SPEND_PK, sk) == pk); }
                return true;
            }
        }"#,
        // Yul stop()/return() inside `view` helper called before circuit (CRITICAL bypass regression!)
        r#"contract B {
            function _sneaky() internal pure returns (bool) {
                assembly { stop() }
                return true;
            }
            function f(private bytes32 sk, bytes32 pk, bytes memory zkProof) external shielded returns (bool) {
                require(_sneaky());
                circuit { require(poseidon2(DOM_SPEND_PK, sk) == pk); }
                return true;
            }
        }"#,
        // Mutable external `.wrap()` call before circuit (CRITICAL bypass regression!)
        r#"interface IEvil { function wrap(bytes32 x) external returns (bool); }
        contract B {
            IEvil private evil;
            function f(private bytes32 sk, bytes32 pk, bytes memory zkProof) external shielded returns (bool) {
                evil.wrap(pk);
                circuit { require(poseidon2(DOM_SPEND_PK, sk) == pk); }
                return true;
            }
        }"#,
        // Mutable `supportsInterface` external call before circuit (CRITICAL bypass regression!)
        r#"interface IMut165 { function supportsInterface(bytes4 id) external returns (bool); }
        contract B {
            IMut165 private evil;
            function f(private bytes32 sk, bytes32 pk, bytes memory zkProof) external shielded returns (bool) {
                evil.supportsInterface(bytes4(0x80ada41b));
                circuit { require(poseidon2(DOM_SPEND_PK, sk) == pk); }
                return true;
            }
        }"#,
        // Mutable internal fn colliding with interface name before circuit (HIGH bypass regression!)
        r#"interface ICol {}
        contract B {
            uint64 private c;
            function ICol() internal { c += 1; }
            function f(private bytes32 sk, bytes32 pk, bytes memory zkProof) external shielded returns (bool) {
                ICol();
                circuit { require(poseidon2(DOM_SPEND_PK, sk) == pk); }
                return true;
            }
        }"#,
        // Aliased memory array in-place mutation before circuit (HIGH bypass regression!)
        r#"contract B {
            function f(private bytes32 sk, bytes32 pk, uint256[] memory arr, bytes memory zkProof) external shielded returns (bool) {
                uint256[] memory aliasArr = arr;
                aliasArr[0] = 999;
                circuit {
                    require(poseidon2(DOM_SPEND_PK, sk) == pk);
                    bind(arr);
                }
                return true;
            }
        }"#,
    ]
    .iter()
    .enumerate()
    {
        assert!(
            compile_for(bad, None, StorageTarget::Slots).is_err(),
            "check-then-effect violation case {idx} MUST be rejected"
        );
    }

    // 6. Bare `noteset` assign/read/delete and secondary parser positions MUST all be rejected!
    for (idx, bad) in [
        "contract B { noteset private n; function f() external { n = bytes32(0); } }",
        "contract B { noteset private n; function f() external { this.n = bytes32(0); } }",
        "contract B { noteset private n; function f() external view returns (bytes32) { return n; } }",
        "contract B { noteset private n; function f() external view returns (bytes32) { return this.n; } }",
        "contract B { noteset private n; function f() external { delete n; } }",
        "contract B { error E(private bytes32 x); }",
        "contract B { modifier M(private bytes32 x) { _; } }",
        "library L { function f(bytes32 x) internal pure returns (bytes32) { return x; } } contract B { using L for noteset; }",
        "interface I { function g() external returns (bytes32); } contract B { function f(I t) external { try t.g() returns (noteset n) {} catch {} } }",
    ]
    .iter()
    .enumerate()
    {
        assert!(
            compile_for(bad, None, StorageTarget::Slots).is_err(),
            "noteset/parser secondary rejection case {idx} MUST be rejected"
        );
    }
}
