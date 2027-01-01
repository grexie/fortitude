use forc::{compile_for, StorageTarget};
use fort_crypto::{fip4_selector, Address};
use fort_state::{AccessScope, Account, MemoryStateProvider, StateProvider, StateSnapshot, StateWriteBatch};
use fort_vm::{ChainCallContext, FortVm, VmStatus};
use std::sync::Arc;

#[tokio::test]
async fn v081_f1_f2_f3_f4_f6_f7_regressions() {
    // -----------------------------------------------------------------------
    // F1 + F6: Cross-contract A -> B event emitter attribution & static-call trap prefix
    // -----------------------------------------------------------------------
    let src_b = r#"
pragma forlica ^0.8.0;
contract B {
    uint64 public counter;
    event BSet(uint64 val);

    function setAndEmit(uint64 v) external returns (uint64) {
        counter = v;
        emit BSet(v);
        return v * 2;
    }

    function mutateInView(uint64 v) external returns (uint64) {
        counter = v;
        return v;
    }
}
"#;
    let src_a = r#"
pragma forlica ^0.8.0;
interface IB {
    function setAndEmit(uint64 v) external returns (uint64);
    function mutateInView(uint64 v) external view returns (uint64);
}
contract A {
    event ACalled(uint64 ret);

    function callB(address b, uint64 v) external returns (uint64) {
        uint64 r = IB(b).setAndEmit(v);
        emit ACalled(r);
        return r;
    }

    function staticMutateB(address b, uint64 v) external view returns (uint64) {
        return IB(b).mutateInView(v);
    }
}
"#;

    let comp_b = compile_for(src_b, None, StorageTarget::Slots).expect("compile B slots");
    let comp_a = compile_for(src_a, None, StorageTarget::Slots).expect("compile A slots");

    // F4: FortVm::with_v13_defaults() (used by `fort deploy`) prepares `--storage slots` components cleanly!
    let vm = FortVm::with_v13_defaults().expect("v13 vm");
    let prep_b = vm.prepare_contract(&comp_b.component_wasm).expect("prepare B slots");
    let prep_a = vm.prepare_contract(&comp_a.component_wasm).expect("prepare A slots");

    let provider: Arc<dyn StateProvider> = Arc::new(MemoryStateProvider::new());
    let addr_b = Address([0xBB; 32]);
    let addr_a = Address([0xAA; 32]);
    let mut batch = StateWriteBatch::default();
    batch.accounts.insert(
        addr_b,
        Account {
            code_hash: Some(prep_b.code_hash),
            ..Account::default()
        },
    );
    batch.code.insert(prep_b.code_hash, prep_b.component_bytes.clone());
    batch.accounts.insert(
        addr_a,
        Account {
            code_hash: Some(prep_a.code_hash),
            ..Account::default()
        },
    );
    batch.code.insert(prep_a.code_hash, prep_a.component_bytes.clone());
    provider.commit_batch(batch).unwrap();

    // Call A.callB(B, 42) -> must return 84 and attribute BSet to B, ACalled to A!
    let mut pl = fip4_selector("callB(address,u64)").to_vec();
    pl.extend_from_slice(addr_b.as_bytes());
    pl.extend_from_slice(&42u64.to_le_bytes());

    let ctx_a = ChainCallContext {
        block_height: 10,
        block_timestamp: 1_700_000_000_000,
        tx_hash: [0x11; 32],
        caller_tag: [0x22; 32],
        contract_address: addr_a,
        attached_value_commitment: [0u8; 32],
        disclosed_value: None,
        has_mode_b_deposit: false,
    };
    let res = vm
        .execute_contract(
            prep_a.code_hash,
            &prep_a.component_bytes,
            ctx_a.clone(),
            pl,
            5_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .expect("execute callB");
    assert_eq!(res.status, VmStatus::Success(84u64.to_le_bytes().to_vec()));
    assert_eq!(res.events.len(), 2, "expected BSet + ACalled events");

    let (em0, inner0) = fort_vm::slots::unwrap_event_emitter(&res.events[0]);
    assert_eq!(em0, Some(addr_b), "F1: B's event must be attributed to B");
    assert_eq!(
        std::str::from_utf8(&inner0[2..6]).ok(),
        Some("BSet"),
        "first event must be BSet"
    );

    let (em1, inner1) = fort_vm::slots::unwrap_event_emitter(&res.events[1]);
    assert_eq!(em1, None, "F1: top-level A's event stays unwrapped (attributed to A)");
    assert_eq!(
        std::str::from_utf8(&inner1[2..9]).ok(),
        Some("ACalled"),
        "second event must be ACalled"
    );

    // F6: static-call write trap reports "static-call trapped:" (not "call-contract trapped:")!
    let mut pl_ro = fip4_selector("staticMutateB(address,u64)").to_vec();
    pl_ro.extend_from_slice(addr_b.as_bytes());
    pl_ro.extend_from_slice(&9u64.to_le_bytes());
    let res_ro = vm
        .execute_contract(
            prep_a.code_hash,
            &prep_a.component_bytes,
            ctx_a,
            pl_ro,
            5_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .expect("execute staticMutateB");
    match res_ro.status {
        VmStatus::Reverted(msg) => {
            assert!(
                msg.contains("static-call: storage write forbidden in read-only context")
                    && !msg.contains("call-contract trapped:"),
                "F6: expected clean static-call read-only message, got: {msg}"
            );
        }
        other => panic!("expected static-call revert, got: {other:?}"),
    }

    // -----------------------------------------------------------------------
    // F2 + F3 + F7: bytesN(bytes32), storage array scalar indices, msg.sig in pure, custom error args
    // -----------------------------------------------------------------------
    let src_lang = r#"
pragma forlica ^0.8.0;
contract LangFixes {
    uint256[] public dynArr;
    uint256[3] public fixArr;

    error BadQty(uint64 got, uint64 max);

    function sliceB2(bytes32 x) external pure returns (bytes2) {
        return bytes2(x);
    }

    function sliceB4(bytes32 x) external pure returns (bytes4) {
        return bytes4(x);
    }

    function tupleFixedBytes(bytes32 x) external pure returns (bytes1, bytes2, bytes16, uint64) {
        return (bytes1(x), bytes2(x), bytes16(x), 77);
    }

    function roundtripFixedBytesDecode(bytes32 x) external pure returns (bytes1, bytes2) {
        bytes memory enc = abi.encode(bytes1(x), bytes2(x));
        (bytes1 a, bytes2 b) = abi.decode(enc, (bytes1, bytes2));
        return (a, b);
    }

    function widenB2ToB32(bytes2 x) external pure returns (bytes32) {
        return bytes32(x);
    }

    function pureSig() external pure returns (bytes4) {
        return msg.sig;
    }

    function testArrScalarIdx(uint8 idx8, uint64 val) external returns (uint256) {
        dynArr.push(uint256(10));
        dynArr.push(uint256(20));
        dynArr[idx8] = uint256(val);
        fixArr[idx8] = uint256(val + 1);
        return dynArr[idx8] + fixArr[idx8];
    }

    function checkQty(uint64 got, uint64 max) external pure {
        if (got > max) {
            revert BadQty(got, max);
        }
    }
}
"#;

    let comp_lang = compile_for(src_lang, None, StorageTarget::Slots).expect("compile LangFixes");
    let prep_lang = vm.prepare_contract(&comp_lang.component_wasm).expect("prepare LangFixes");
    let addr_l = Address([0xCC; 32]);
    let mut b2 = StateWriteBatch::default();
    b2.accounts.insert(
        addr_l,
        Account {
            code_hash: Some(prep_lang.code_hash),
            ..Account::default()
        },
    );
    b2.code.insert(prep_lang.code_hash, prep_lang.component_bytes.clone());
    provider.commit_batch(b2).unwrap();

    let run_lang = |pl: Vec<u8>| {
        let vm = vm.clone();
        let prep = prep_lang.clone();
        let prov = provider.clone();
        async move {
            let ctx = ChainCallContext {
                block_height: 11,
                block_timestamp: 1_700_000_000_100,
                tx_hash: [0x33; 32],
                caller_tag: [0x44; 32],
                contract_address: addr_l,
                attached_value_commitment: [0u8; 32],
                disclosed_value: None,
                has_mode_b_deposit: false,
            };
            vm.execute_contract(
                prep.code_hash,
                &prep.component_bytes,
                ctx,
                pl,
                5_000_000,
                StateSnapshot::from_provider(prov),
                AccessScope::Unrestricted,
                0,
            )
            .await
            .unwrap()
        }
    };

    // F2: bytes2(bytes32) & bytes4(bytes32) & bytes32(bytes2)
    let mut sample = [0u8; 32];
    sample[0] = 0xAB;
    sample[1] = 0xCD;
    sample[2] = 0xEF;
    sample[3] = 0x01;
    let mut pl = fip4_selector("sliceB2(bytes32)").to_vec();
    pl.extend_from_slice(&sample);
    assert_eq!(run_lang(pl).await.status, VmStatus::Success(vec![0xAB, 0xCD]));

    let mut pl = fip4_selector("sliceB4(bytes32)").to_vec();
    pl.extend_from_slice(&sample);
    assert_eq!(
        run_lang(pl).await.status,
        VmStatus::Success(vec![0xAB, 0xCD, 0xEF, 0x01])
    );

    // v0.8.2: FixedBytes(1..31) tuple return & abi.decode round-trip
    let mut pl = fip4_selector("tupleFixedBytes(bytes32)").to_vec();
    pl.extend_from_slice(&sample);
    let mut exp_tup = vec![0xAB, 0xAB, 0xCD];
    exp_tup.extend_from_slice(&sample[..16]);
    exp_tup.extend_from_slice(&77u64.to_le_bytes());
    assert_eq!(run_lang(pl).await.status, VmStatus::Success(exp_tup));

    let mut pl = fip4_selector("roundtripFixedBytesDecode(bytes32)").to_vec();
    pl.extend_from_slice(&sample);
    assert_eq!(
        run_lang(pl).await.status,
        VmStatus::Success(vec![0xAB, 0xAB, 0xCD])
    );

    let mut pl = fip4_selector("widenB2ToB32(bytes2)").to_vec();
    pl.extend_from_slice(&[0xAB, 0xCD]);
    let mut exp_b32 = vec![0u8; 32];
    exp_b32[0] = 0xAB;
    exp_b32[1] = 0xCD;
    assert_eq!(run_lang(pl).await.status, VmStatus::Success(exp_b32));

    // F3: msg.sig in pure function
    let pure_sig_sel = fip4_selector("pureSig()");
    assert_eq!(
        run_lang(pure_sig_sel.to_vec()).await.status,
        VmStatus::Success(pure_sig_sel.to_vec())
    );

    // F3: storage array indexed directly by uint8 without explicit uint256(i)
    let mut pl = fip4_selector("testArrScalarIdx(u8,u64)").to_vec();
    pl.push(1u8);
    pl.extend_from_slice(&100u64.to_le_bytes());
    let mut exp_u256 = vec![0u8; 32];
    exp_u256[..8].copy_from_slice(&201u64.to_le_bytes());
    assert_eq!(run_lang(pl).await.status, VmStatus::Success(exp_u256));

    // F7: custom error revert surfaces error name AND arguments!
    let mut pl = fip4_selector("checkQty(u64,u64)").to_vec();
    pl.extend_from_slice(&99u64.to_le_bytes());
    pl.extend_from_slice(&10u64.to_le_bytes());
    assert_eq!(
        run_lang(pl).await.status,
        VmStatus::Reverted("BadQty(99, 10)".to_string())
    );
}
