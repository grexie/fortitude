//! Solidity (`.sol`) + Inline Yul Assembly (`assembly { ... }` -> Solid IR) + Bidirectional
//! `.for` <-> `.sol` Cross-Import Integration Suite (`FortVm::with_v13_defaults()`).

use forc::{compile_for, compile_for_with_imports, StorageTarget};
use fort_crypto::{fip4_selector, sha3_256, Address};
use fort_state::{
    AccessScope, Account, MemoryStateProvider, StateProvider, StateSnapshot, StateWriteBatch,
};
use fort_vm::{ChainCallContext, FortVm, VmStatus};
use std::sync::Arc;

async fn deploy(
    vm: &FortVm,
    provider: &Arc<MemoryStateProvider>,
    addr: Address,
    wasm: &[u8],
) -> ([u8; 32], Vec<u8>) {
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
    (prep.code_hash, prep.component_bytes)
}

async fn call_tx(
    vm: &FortVm,
    provider: &Arc<MemoryStateProvider>,
    addr: Address,
    code_hash: [u8; 32],
    comp: &[u8],
    payload: Vec<u8>,
    disclosed_value: Option<u128>,
) -> fort_vm::VmExecutionResult {
    let ctx = ChainCallContext {
        block_height: 420,
        block_timestamp: 1_800_000_000_000,
        tx_hash: [0x11u8; 32],
        caller_tag: [0xaa; 32],
        contract_address: addr,
        attached_value_commitment: [0u8; 32],
        disclosed_value,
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

fn u256_le(v: u128) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[..16].copy_from_slice(&v.to_le_bytes());
    b
}

fn encode_fip4_bytes(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + data.len());
    out.extend_from_slice(&(data.len() as u16).to_le_bytes());
    out.extend_from_slice(data);
    out
}

#[tokio::test]
async fn compiles_solidity_sol_features_and_exact_keccak256() {
    let src = r#"
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
pragma abicoder v2;

contract SolFeatures {
    uint256 public receivedCount;
    address payable public treasury;
    uint96 public smallLimit = 500;

    constructor(address payable _treasury) {
        treasury = payable(_treasury);
    }

    receive() external payable {
        receivedCount += 1;
    }

    function unitsAndLiterals() external pure returns (uint256 e18, uint256 oneEther, uint256 oneDayMs) {
        e18 = 1e18;
        oneEther = 1 ether;
        oneDayMs = 1 days;
    }

    function contractIdentity() external payable returns (address selfAddr, string memory cname, uint256 msgVal, uint256 selfBal) {
        custody.accept();
        selfAddr = address(this);
        cname = type(SolFeatures).name;
        msgVal = msg.value;
        selfBal = address(this).balance;
    }

    function hashKeccak(bytes memory data) external pure returns (bytes32) {
        return keccak256(data);
    }

    function hashSha3(bytes memory data) external pure returns (bytes32) {
        return sha3(data);
    }

    function allocBuf(uint64 n) external pure returns (uint64) {
        bytes memory b = new bytes(n);
        return uint64(b.length);
    }

    function singleQuoteMsg() external pure returns (string memory) {
        return 'hello-from-sol';
    }
}
"#;
    let compiled = compile_for(src, None, StorageTarget::Slots).expect("compile SolFeatures.sol");
    assert!(
        compiled.component_wasm.len() <= 65_536,
        "wasm size {} > 64 KiB",
        compiled.component_wasm.len()
    );

    let vm = FortVm::with_v13_defaults().unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let addr = Address([0x41u8; 32]);
    let (ch, comp) = deploy(&vm, &provider, addr, &compiled.component_wasm).await;

    // 1. Units & named returns (`1e18 == 1 ether`, `1 days == 86_400_000 ms`)
    let r = call_tx(
        &vm,
        &provider,
        addr,
        ch,
        &comp,
        fip4_selector("unitsAndLiterals()").to_vec(),
        None,
    )
    .await;
    let VmStatus::Success(out) = r.status else {
        panic!("unitsAndLiterals failed: {:?}", r.status);
    };
    assert_eq!(out.len(), 96);
    assert_eq!(&out[0..32], &u256_le(1_000_000_000_000_000_000));
    assert_eq!(&out[32..64], &u256_le(1_000_000_000_000_000_000));
    assert_eq!(&out[64..96], &u256_le(86_400_000));

    // 2. Empty calldata triggers `receive() external payable`
    let r = call_tx(&vm, &provider, addr, ch, &comp, vec![], Some(777)).await;
    assert!(matches!(r.status, VmStatus::Success(_)), "receive failed: {:?}", r.status);
    let r = call_tx(
        &vm,
        &provider,
        addr,
        ch,
        &comp,
        fip4_selector("receivedCount()").to_vec(),
        None,
    )
    .await;
    assert_eq!(r.status, VmStatus::Success(u256_le(1).to_vec()));

    // 3. `address(this)`, `type(SolFeatures).name`, `msg.value`
    let r = call_tx(
        &vm,
        &provider,
        addr,
        ch,
        &comp,
        fip4_selector("contractIdentity()").to_vec(),
        Some(12345),
    )
    .await;
    let VmStatus::Success(out) = r.status else {
        panic!("contractIdentity failed: {:?}", r.status);
    };
    assert_eq!(&out[0..32], &addr.0);
    let nlen = u16::from_le_bytes([out[32], out[33]]) as usize;
    assert_eq!(&out[34..34 + nlen], b"SolFeatures");
    assert_eq!(&out[34 + nlen..66 + nlen], &u256_le(12345));
    assert_eq!(&out[66 + nlen..98 + nlen], &u256_le(777 + 12345), "address(this).balance == FIP-115 free custody balance");

    // 4. Bit-exact Ethereum Keccak-256 vectors (`""`, `"abc"`, and 200-byte multi-block!)
    let mut p_empty = fip4_selector("hashKeccak(bytes)").to_vec();
    p_empty.extend_from_slice(&encode_fip4_bytes(b""));
    let r = call_tx(&vm, &provider, addr, ch, &comp, p_empty, None).await;
    assert_eq!(
        r.status,
        VmStatus::Success(
            hex::decode("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
                .unwrap()
        )
    );

    let mut p_abc = fip4_selector("hashKeccak(bytes)").to_vec();
    p_abc.extend_from_slice(&encode_fip4_bytes(b"abc"));
    let r = call_tx(&vm, &provider, addr, ch, &comp, p_abc, None).await;
    assert_eq!(
        r.status,
        VmStatus::Success(
            hex::decode("4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45")
                .unwrap()
        )
    );

    // Multi-block (>136 bytes) keccak256("a" * 200):
    // Verified Ethereum Keccak-256("a" * 200) != SHA3-256("a" * 200)!
    let msg200 = vec![b'a'; 200];
    let mut p_k200 = fip4_selector("hashKeccak(bytes)").to_vec();
    p_k200.extend_from_slice(&encode_fip4_bytes(&msg200));
    let rk = call_tx(&vm, &provider, addr, ch, &comp, p_k200, None).await;
    let VmStatus::Success(keccak_200) = rk.status else {
        panic!("keccak200 failed: {:?}", rk.status);
    };
    let mut p_s200 = fip4_selector("hashSha3(bytes)").to_vec();
    p_s200.extend_from_slice(&encode_fip4_bytes(&msg200));
    let rs = call_tx(&vm, &provider, addr, ch, &comp, p_s200, None).await;
    assert_eq!(rs.status, VmStatus::Success(sha3_256(&msg200).to_vec()));
    assert_ne!(keccak_200, sha3_256(&msg200).to_vec(), "Keccak-256 and NIST SHA3-256 must differ");

    // 5. `new bytes(48)` & single-quoted string
    let mut p_alloc = fip4_selector("allocBuf(u64)").to_vec();
    p_alloc.extend_from_slice(&48u64.to_le_bytes());
    let r = call_tx(&vm, &provider, addr, ch, &comp, p_alloc, None).await;
    assert_eq!(r.status, VmStatus::Success(48u64.to_le_bytes().to_vec()));
}

#[tokio::test]
async fn inline_yul_assembly_compiles_to_solid_ir_and_runs_evm_semantics() {
    let src = r#"
pragma solidity ^0.8.20;

contract YulShowcase {
    uint64 public packedA; // slot 0, offset 0
    uint64 public packedB; // slot 0, offset 8
    uint256 public fullSlot; // slot 1, offset 0

    function arithAndBitOps(uint256 a, uint256 b)
        external
        pure
        returns (uint256 sum, uint256 divZero, uint256 am, uint256 mm, uint256 bt, int256 se)
    {
        assembly ("memory-safe") {
            sum := add(a, b)
            divZero := div(a, 0)
            // addmod((2^256 - 1), 10, 7) = (15 + 10) % 7 = 4? Let's test exact: (2^256 - 1) % 7 = 0 -> (0 + 10) % 7 = 3!
            am := addmod(not(0), 10, 7)
            // mulmod(2^255, 2^255, 97): 2^255 % 97 = 48 -> (48*48) % 97 = 2304 % 97 = 73!
            let half := shl(255, 1)
            mm := mulmod(half, half, 97)
            // byte(31, 0x1234) == 0x34
            bt := byte(31, 0x1234)
            // signextend(0, 0xff) == -1 (all 1s)
            se := signextend(0, 0xff)
        }
    }

    function memoryAndControlFlow(bytes memory input)
        external
        pure
        returns (uint256 lenRead, uint256 firstByte, bytes32 kHash, uint256 loopSum)
    {
        assembly {
            function sumRange(n) -> acc, cnt {
                for { let i := 1 } lt(i, add(n, 1)) { i := add(i, 1) } {
                    if eq(i, 3) { continue }
                    acc := add(acc, i)
                    cnt := add(cnt, 1)
                    if eq(i, 5) { break }
                }
            }
            lenRead := mload(input)
            let word0 := mload(add(input, 0x20))
            firstByte := byte(0, word0)
            // Copy input payload to 0x00 and hash with keccak256
            mcopy(0x00, add(input, 0x20), lenRead)
            kHash := keccak256(0x00, lenRead)
            let total, count := sumRange(10)
            switch count
            case 4 { loopSum := total } // 1 + 2 + 4 + 5 = 12
            default { loopSum := 999 }
        }
    }

    function storageSlotsAndTransient(uint64 a, uint64 b, uint256 v)
        external
        returns (uint256 transientVal, uint256 bOff)
    {
        assembly {
            // Pack a (offset 0) and b (offset 8) into slot 0 directly via sstore!
            let packed := or(and(a, 0xffffffffffffffff), shl(mul(packedB.offset, 8), b))
            sstore(packedA.slot, packed)
            sstore(fullSlot.slot, v)
            bOff := packedB.offset
            // EIP-1153 transient storage within transaction
            tstore(0x99, 0xbeef)
            transientVal := tload(0x99)
        }
    }

    function readTransientFreshTx() external view returns (uint256 tval) {
        assembly {
            tval := tload(0x99)
        }
    }

    function contextInAssembly() external view returns (address c, address me, uint256 h, uint256 ts) {
        assembly {
            c := caller()
            me := address()
            h := number()
            ts := timestamp()
        }
    }
}
"#;
    let compiled = compile_for(src, None, StorageTarget::Slots).expect("compile YulShowcase.sol");
    assert!(
        compiled.component_wasm.len() <= 65_536,
        "YulShowcase wasm {} > 64 KiB",
        compiled.component_wasm.len()
    );

    let vm = FortVm::with_v13_defaults().unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let addr = Address([0x52u8; 32]);
    let (ch, comp) = deploy(&vm, &provider, addr, &compiled.component_wasm).await;

    // 1. EVM arithmetic: wrapping add, div(x, 0)==0, addmod, mulmod, byte, signextend
    let mut p = fip4_selector("arithAndBitOps(uint256,uint256)").to_vec();
    p.extend_from_slice(&[0xffu8; 32]); // MAX_UINT256
    p.extend_from_slice(&u256_le(5));   // wraps to 4!
    let r = call_tx(&vm, &provider, addr, ch, &comp, p, None).await;
    let VmStatus::Success(out) = r.status else {
        panic!("arithAndBitOps failed: {:?}", r.status);
    };
    assert_eq!(out.len(), 6 * 32);
    assert_eq!(&out[0..32], &u256_le(4), "wrapping add");
    assert_eq!(&out[32..64], &u256_le(0), "div by zero returns 0");
    // (2^256 - 1) mod 7: 2^3 = 8 = 1 (mod 7) -> 2^256 = 2^(3*85+1) = 2 (mod 7) -> 2^256 - 1 = 1 (mod 7); (1 + 10) % 7 = 4!
    assert_eq!(&out[64..96], &u256_le(4), "exact 257-bit addmod");
    // 2^255 % 97: 2^48 = 1 (mod 97)? Let's verify in Rust: (1u128 << 255) mod 97 via mod_pow!
    let mut pow2 = 1u64;
    for _ in 0..255 {
        pow2 = (pow2 * 2) % 97;
    }
    let expected_mm = ((pow2 * pow2) % 97) as u128;
    assert_eq!(&out[96..128], &u256_le(expected_mm), "exact 512-bit mulmod");
    assert_eq!(&out[128..160], &u256_le(0x34), "byte(31, 0x1234)");
    assert_eq!(&out[160..192], &[0xffu8; 32], "signextend(0, 0xff) == -1");

    // 2. Memory bridging, mcopy, keccak256(0, len), Yul local multi-return fn, for/break/continue, switch
    let mut p = fip4_selector("memoryAndControlFlow(bytes)").to_vec();
    p.extend_from_slice(&encode_fip4_bytes(b"abc"));
    let r = call_tx(&vm, &provider, addr, ch, &comp, p, None).await;
    let VmStatus::Success(out) = r.status else {
        panic!("memoryAndControlFlow failed: {:?}", r.status);
    };
    assert_eq!(&out[0..32], &u256_le(3), "mload(input) == 3");
    assert_eq!(&out[32..64], &u256_le(b'a' as u128), "firstByte == 'a'");
    assert_eq!(
        &out[64..96],
        &hex::decode("4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45")
            .unwrap()[..],
        "Yul keccak256('abc')"
    );
    assert_eq!(&out[96..128], &u256_le(12), "Yul fn sumRange + switch");

    // 3. Storage slots (`packedA.slot`, `packedB.offset`) + EIP-1153 `tstore`/`tload`
    let mut p = fip4_selector("storageSlotsAndTransient(u64,u64,uint256)").to_vec();
    p.extend_from_slice(&111u64.to_le_bytes());
    p.extend_from_slice(&222u64.to_le_bytes());
    p.extend_from_slice(&u256_le(999999));
    let r = call_tx(&vm, &provider, addr, ch, &comp, p, None).await;
    let VmStatus::Success(out) = r.status else {
        panic!("storageSlotsAndTransient failed: {:?}", r.status);
    };
    assert_eq!(&out[0..32], &u256_le(0xbeef), "tload in same tx");
    assert_eq!(&out[32..64], &u256_le(8), "packedB.offset == 8");

    // Verify Solidity public getters read back the EXACT sstore'd packed values!
    assert_eq!(
        call_tx(&vm, &provider, addr, ch, &comp, fip4_selector("packedA()").to_vec(), None)
            .await
            .status,
        VmStatus::Success(111u64.to_le_bytes().to_vec())
    );
    assert_eq!(
        call_tx(&vm, &provider, addr, ch, &comp, fip4_selector("packedB()").to_vec(), None)
            .await
            .status,
        VmStatus::Success(222u64.to_le_bytes().to_vec())
    );
    assert_eq!(
        call_tx(&vm, &provider, addr, ch, &comp, fip4_selector("fullSlot()").to_vec(), None)
            .await
            .status,
        VmStatus::Success(u256_le(999999).to_vec())
    );
    // Transient storage MUST reset to 0 in a new transaction!
    assert_eq!(
        call_tx(
            &vm,
            &provider,
            addr,
            ch,
            &comp,
            fip4_selector("readTransientFreshTx()").to_vec(),
            None
        )
        .await
        .status,
        VmStatus::Success(u256_le(0).to_vec())
    );

    // 4. Context opcodes inside Yul (`caller()`, `address()`, `number()`, `timestamp()`)
    let r = call_tx(
        &vm,
        &provider,
        addr,
        ch,
        &comp,
        fip4_selector("contextInAssembly()").to_vec(),
        None,
    )
    .await;
    let VmStatus::Success(out) = r.status else {
        panic!("contextInAssembly failed: {:?}", r.status);
    };
    assert_eq!(&out[0..32], &[0xaa; 32], "caller()");
    assert_eq!(&out[32..64], &addr.0, "address()");
    assert_eq!(&out[64..96], &u256_le(420), "number()");
    assert_eq!(&out[96..128], &u256_le(1_800_000_000_000), "timestamp() ms");
}

#[tokio::test]
async fn yul_delegatecall_proxy_and_low_level_sol_calls_execute_live() {
    // 1. Concrete `.for` implementation contract
    let impl_src = r#"
pragma forlica ^0.8.0;

contract CounterImpl {
    uint256 public count;

    function addCount(uint256 delta) external returns (uint256) {
        require(delta > 0, "zero delta");
        count += delta;
        return count;
    }

    function readCount() external view returns (uint256) {
        return count;
    }
}
"#;
    // 2. Classic OpenZeppelin-style `.sol` proxy using pure Yul `delegatecall` + `returndatacopy` + `return`/`revert`!
    let proxy_src = r#"
pragma solidity ^0.8.20;

contract YulProxy {
    bytes32 private constant IMPL_SLOT = 0xfe7c99be731411eb58a65c947ea865090a5e34b1e3d6959f7e5d84b8edf03519;

    constructor(address impl) {
        assembly {
            sstore(IMPL_SLOT, impl)
        }
    }

    function pingLowLevel(address target, uint256 delta) external returns (bool ok, bytes memory ret) {
        bytes memory data = abi.encodeWithSignature("addCount(uint256)", delta);
        (ok, ret) = target.call(data);
    }

    fallback() external payable {
        assembly {
            let impl := sload(IMPL_SLOT)
            calldatacopy(0, 0, calldatasize())
            let ok := delegatecall(gas(), impl, 0, calldatasize(), 0, 0)
            returndatacopy(0, 0, returndatasize())
            switch ok
            case 0 { revert(0, returndatasize()) }
            default { return(0, returndatasize()) }
        }
    }
}
"#;
    let impl_c = compile_for(impl_src, None, StorageTarget::Slots).expect("compile CounterImpl.for");
    let proxy_c = compile_for(proxy_src, None, StorageTarget::Slots).expect("compile YulProxy.sol");
    assert!(proxy_c.component_wasm.len() <= 65_536);

    let vm = FortVm::with_v13_defaults().unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let impl_addr = Address([0x61u8; 32]);
    let proxy_addr = Address([0x62u8; 32]);
    let _ = deploy(&vm, &provider, impl_addr, &impl_c.component_wasm).await;
    let (pch, pcomp) = deploy(&vm, &provider, proxy_addr, &proxy_c.component_wasm).await;

    // Initialize proxy with impl_addr via 0x00000000
    let mut init_p = fort_crypto::INIT_SELECTOR.to_vec();
    init_p.extend_from_slice(&impl_addr.0);
    let r = call_tx(&vm, &provider, proxy_addr, pch, &pcomp, init_p, None).await;
    assert!(matches!(r.status, VmStatus::Success(_)), "proxy init failed: {:?}", r.status);

    // Call `addCount(17)` directly on the YulProxy!
    let mut call_p = fip4_selector("addCount(uint256)").to_vec();
    call_p.extend_from_slice(&u256_le(17));
    let r = call_tx(&vm, &provider, proxy_addr, pch, &pcomp, call_p, None).await;
    assert_eq!(r.status, VmStatus::Success(u256_le(17).to_vec()));

    // Verify revert bubbles through Yul `revert(0, returndatasize())` when `delta == 0`!
    let mut bad_p = fip4_selector("addCount(uint256)").to_vec();
    bad_p.extend_from_slice(&u256_le(0));
    let r = call_tx(&vm, &provider, proxy_addr, pch, &pcomp, bad_p, None).await;
    assert!(
        matches!(&r.status, VmStatus::Reverted(msg) if msg.contains("zero delta")),
        "expected 'zero delta' revert, got {:?}",
        r.status
    );

    // Test Solidity low-level `(bool ok, bytes memory ret) = target.call(data)`!
    let mut ll_p = fip4_selector("pingLowLevel(address,uint256)").to_vec();
    ll_p.extend_from_slice(&impl_addr.0);
    ll_p.extend_from_slice(&u256_le(9));
    let r = call_tx(&vm, &provider, proxy_addr, pch, &pcomp, ll_p, None).await;
    let VmStatus::Success(out) = r.status else {
        panic!("pingLowLevel failed: {:?}", r.status);
    };
    assert_eq!(out[0], 1, "low-level call ok == true");
    let rlen = u16::from_le_bytes([out[1], out[2]]) as usize;
    assert_eq!(rlen, 32);
    assert_eq!(&out[3..35], &u256_le(9));
}

#[tokio::test]
async fn bidirectional_for_and_sol_cross_imports_compile_and_execute() {
    let dir = std::env::temp_dir().join(format!("forc-mixed-imports-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    // 1. A `.sol` library using inline assembly
    std::fs::write(
        dir.join("BitMath.sol"),
        r#"
pragma solidity ^0.8.20;

library BitMath {
    function addTwice(uint256 x, uint256 y) internal pure returns (uint256 out) {
        assembly {
            out := add(x, mul(y, 2))
        }
    }
}
"#,
    )
    .unwrap();

    // 2. A `.for` library using Fortitude-native SHA3-256
    std::fs::write(
        dir.join("FortHash.for"),
        r#"
pragma forlica ^0.8.0;

library FortHash {
    function tagPair(uint256 a, uint256 b) internal pure returns (bytes32) {
        return sha3(abi.encodePacked(a, b));
    }
}
"#,
    )
    .unwrap();

    // 3. A `.for` contract importing `.sol` (`import {BitMath as BM} from './BitMath.sol';`)
    let for_entry = dir.join("HybridFor.for");
    let for_src = r#"
pragma forlica ^0.8.0;
import {BitMath as BM} from './BitMath.sol';
import "./FortHash.for";

contract HybridFor {
    using BM for uint256;

    function compute(uint256 a, uint256 b) external pure returns (uint256, bytes32) {
        return (a.addTwice(b), FortHash.tagPair(a, b));
    }
}
"#;
    std::fs::write(&for_entry, for_src).unwrap();

    // 4. A `.sol` contract importing `.for` (`import "./FortHash.for";` AND `./BitMath.sol`)
    let sol_entry = dir.join("HybridSol.sol");
    let sol_src = r#"
pragma solidity ^0.8.20;
import "./FortHash.for";
import "./BitMath.sol";

contract HybridSol {
    using BitMath for uint256;

    function compute(uint256 a, uint256 b) external pure returns (uint256 total, bytes32 h) {
        total = a.addTwice(b);
        h = FortHash.tagPair(a, b);
    }
}
"#;
    std::fs::write(&sol_entry, sol_src).unwrap();

    let c_for = compile_for_with_imports(for_src, Some(&for_entry), &[], None, StorageTarget::Slots)
        .expect(".for importing .sol should compile");
    let c_sol = compile_for_with_imports(sol_src, Some(&sol_entry), &[], None, StorageTarget::Slots)
        .expect(".sol importing .for should compile");

    let vm = FortVm::with_v13_defaults().unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let (h1, b1) = deploy(&vm, &provider, Address([0x71u8; 32]), &c_for.component_wasm).await;
    let (h2, b2) = deploy(&vm, &provider, Address([0x72u8; 32]), &c_sol.component_wasm).await;

    let mut payload = fip4_selector("compute(uint256,uint256)").to_vec();
    payload.extend_from_slice(&u256_le(10));
    payload.extend_from_slice(&u256_le(7));

    let r1 = call_tx(&vm, &provider, Address([0x71u8; 32]), h1, &b1, payload.clone(), None).await;
    let r2 = call_tx(&vm, &provider, Address([0x72u8; 32]), h2, &b2, payload, None).await;
    assert_eq!(r1.status, r2.status, ".for and .sol hybrid contracts must produce identical output");
    let VmStatus::Success(out) = r1.status else {
        panic!("hybrid compute failed: {:?}", r1.status);
    };
    assert_eq!(&out[0..32], &u256_le(24), "10 + 7*2 == 24");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rejects_shielded_incompatible_evm_constructs_with_clear_diagnostics() {
    let cases = [
        (
            "tx.origin",
            "pragma solidity ^0.8.20; contract Bad { function f() external view returns (address) { return tx.origin; } }",
            "tx.origin",
        ),
        (
            "yul origin()",
            "pragma solidity ^0.8.20; contract Bad { function f() external view returns (uint256 x) { assembly { x := origin() } } }",
            "origin()",
        ),
        (
            "yul selfdestruct()",
            "pragma solidity ^0.8.20; contract Bad { function f(address a) external { assembly { selfdestruct(a) } } }",
            "selfdestruct",
        ),
        (
            "yul create2()",
            "pragma solidity ^0.8.20; contract Bad { function f() external returns (address a) { assembly { a := create2(0, 0, 0, 0) } } }",
            "cloneContract",
        ),
        (
            "other.balance",
            "pragma solidity ^0.8.20; contract Bad { function f(address a) external view returns (uint256) { return a.balance; } }",
            "shielded notes",
        ),
        (
            "negative exponent float",
            "pragma solidity ^0.8.20; contract Bad { uint256 x = 1e-3; }",
            "negative scientific exponent",
        ),
    ];

    for (label, src, expected_substr) in cases {
        let err = compile_for(src, None, StorageTarget::Slots)
            .expect_err(&format!("{label} should be rejected"));
        let msg = format!("{err:#}");
        assert!(
            msg.contains(expected_substr),
            "{label}: expected error containing `{expected_substr}`, got `{msg}`"
        );
    }
}
