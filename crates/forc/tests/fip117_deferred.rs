use forc::{compile_for, StorageTarget};
use fort_crypto::{fip4_selector, Address};
use fort_state::{
    Account, AccessScope, BlockOverlay, ContractCustodyState, MemoryStateProvider, StateProvider,
    StateSnapshot, StateWriteBatch, DEFERRED_FEE_PER_FUEL,
};
use fort_vm::{ChainCallContext, FortVm, VmStatus};
use std::sync::Arc;

const AUTONOMOUS_CONTRACT: &str = r#"
pragma forlica ^0.8.0;

contract AutonomousVault {
    bool public paused;
    uint64 public runs;
    uint256 public lastAmount;
    uint256 public inlineSum;

    function setPaused(bool p) external {
        this.paused = p;
    }

    function scheduleOnce(uint64 delayMs, uint256 amount) external {
        uint256 captured = amount;
        // Mutating local after defer must NOT affect captured value (by-value capture!)
        defer(block.timestamp + delayMs) if (!this.paused) {
            this.runs += 1;
            this.lastAmount = captured;
        }
        captured = 999999;
    }

    function scheduleWithGas(uint64 delayMs, uint64 gasLim, uint256 val) external {
        defer(block.timestamp + delayMs, gasLim) {
            this.runs += 1;
            this.lastAmount = val;
        }
    }

    function runInline(uint256 delta) external {
        defer(block.timestamp) if (!this.paused) {
            this.inlineSum += delta;
        }
    }

    function startRecurring(uint64 intervalMs) external {
        _scheduleNext(intervalMs);
    }

    function _scheduleNext(uint64 intervalMs) internal {
        defer(block.timestamp + intervalMs, 300000) if (!this.paused) {
            this.runs += 1;
            _scheduleNext(intervalMs);
        }
    }
}
"#;

fn u64_call(sig: &str, v: u64) -> Vec<u8> {
    let mut out = fip4_selector(sig).to_vec();
    out.extend_from_slice(&v.to_le_bytes());
    out
}

fn bool_call(sig: &str, v: bool) -> Vec<u8> {
    let mut out = fip4_selector(sig).to_vec();
    out.push(u8::from(v));
    out
}

fn u256_le(v: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[..8].copy_from_slice(&v.to_le_bytes());
    out
}

fn ctx(contract: Address, height: u64, ts: u64, tx_byte: u8) -> ChainCallContext {
    ChainCallContext {
        block_height: height,
        block_timestamp: ts,
        tx_hash: [tx_byte; 32],
        caller_tag: [0xAB; 32],
        contract_address: contract,
        attached_value_commitment: [0u8; 32],
        disclosed_value: None,
        has_mode_b_deposit: false,
    }
}

#[tokio::test]
async fn fip117_compiles_captures_inline_oog_recurs_and_blocks_unauthorized_opcodes() {
    let compiled = compile_for(AUTONOMOUS_CONTRACT, Some("AutonomousVault"), StorageTarget::Slots)
        .expect("Forlica defer(...) contract must compile cleanly into validated WASI P2 component");

    // 1. Generated continuation opcodes MUST NOT appear in public ABI!
    for f in &compiled.abi.entries {
        assert!(
            !f.name.contains("defer"),
            "generated deferred continuation must never appear in public ABI: {}",
            f.name
        );
    }

    // 2. Pre-V15 VM MUST reject loading a deferred-importing contract!
    let vm_v14 = FortVm::with_defaults().unwrap().for_protocol(14);
    assert!(
        vm_v14.prepare_contract(&compiled.component_wasm).is_err(),
        "V14 VM must reject contract importing solid:chain-ctx/deferred@0.1.0"
    );

    // 3. V15 VM prepares and executes cleanly!
    let vm = FortVm::with_v15_defaults().unwrap().with_chain_id(4314);
    let prepared = vm.prepare_contract(&compiled.component_wasm).unwrap();

    let provider = Arc::new(MemoryStateProvider::new());
    let contract_addr = Address([0x42; 32]);
    let initial_custody: u128 = 5_000_000 * DEFERRED_FEE_PER_FUEL;
    {
        let mut init_batch = StateWriteBatch::default();
        init_batch
            .code
            .insert(prepared.code_hash, prepared.component_bytes.clone());
        init_batch.accounts.insert(
            contract_addr,
            Account {
                nonce: 0,
                balance: initial_custody,
                code_hash: Some(prepared.code_hash),
                storage_root: [0; 32],
            },
        );
        init_batch.custody_updates.insert(
            contract_addr,
            ContractCustodyState {
                custody_balance: initial_custody,
                reserved_total: 0,
                active_bucket_count: 0,
            },
        );
        provider.commit_batch(init_batch).unwrap();
    }

    // 4. Inline execution (`timestamp <= block.timestamp`) with guard!
    let mut inline_payload = fip4_selector("runInline(uint256)").to_vec();
    inline_payload.extend_from_slice(&u256_le(77));
    let res = vm
        .execute_contract(
            prepared.code_hash,
            &prepared.component_bytes,
            ctx(contract_addr, 1, 10_000, 1),
            inline_payload,
            1_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert!(res.status.is_success(), "inline defer failed: {:?}", res.status);
    provider.commit_batch(res.write_batch.unwrap()).unwrap();
    // Verify inlineSum == 77
    let check = vm
        .execute_contract(
            prepared.code_hash,
            &prepared.component_bytes,
            ctx(contract_addr, 2, 10_000, 2),
            fip4_selector("inlineSum()").to_vec(),
            200_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert_eq!(check.status, VmStatus::Success(u256_le(77).to_vec()));

    // 5. Wallet upfront OOG revert: scheduling defer(500k gas) with only 200k outer tx gas MUST revert OOF!
    let mut sched_payload = fip4_selector("scheduleOnce(u64,uint256)").to_vec();
    sched_payload.extend_from_slice(&5_000u64.to_le_bytes());
    sched_payload.extend_from_slice(&u256_le(12345));
    let oog_res = vm
        .execute_contract(
            prepared.code_hash,
            &prepared.component_bytes,
            ctx(contract_addr, 3, 10_000, 3),
            sched_payload.clone(),
            200_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert_eq!(
        oog_res.status,
        VmStatus::OutOfFuel,
        "outer tx without enough gas for deferred execution MUST trap OutOfFuel"
    );
    assert!(oog_res.write_batch.is_none());
    assert_eq!(provider.deferred_total_pending().unwrap(), 0);

    // 6. Schedule with sufficient outer gas (1M) -> persists 1 deferred entry with by-value capture (12345, NOT 999999)!
    let ok_res = vm
        .execute_contract(
            prepared.code_hash,
            &prepared.component_bytes,
            ctx(contract_addr, 4, 10_000, 4),
            sched_payload,
            1_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert!(ok_res.status.is_success(), "scheduleOnce failed: {:?}", ok_res.status);
    assert_eq!(ok_res.scheduled_deferred_count, 1);
    assert_eq!(
        ok_res.deferred_wallet_prepaid_fort,
        500_000 * DEFERRED_FEE_PER_FUEL
    );
    provider.commit_batch(ok_res.write_batch.unwrap()).unwrap();
    let pending = provider.list_pending_deferred(None, 10).unwrap();
    assert_eq!(pending.len(), 1);
    let entry = &pending[0];
    assert_eq!(entry.target_slot, 15); // (10_000 + 5_000) / 1_000 = 15
    assert!(entry.guard_opcode.is_some());

    // 7. ADVERSARIAL CHECK: Direct external invocation of generated guard_opcode AND body_opcode MUST REVERT!
    let mut attack_body = entry.body_opcode.to_be_bytes().to_vec();
    attack_body.extend_from_slice(&entry.parameters);
    let atk_res = vm
        .execute_contract(
            prepared.code_hash,
            &prepared.component_bytes,
            ctx(contract_addr, 5, 15_000, 5),
            attack_body,
            500_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert_eq!(
        atk_res.status,
        VmStatus::Reverted("unauthorized deferred opcode invocation".to_string()),
        "external caller MUST NEVER be able to call generated body_opcode"
    );

    let mut attack_guard = entry.guard_opcode.unwrap().to_be_bytes().to_vec();
    attack_guard.extend_from_slice(&entry.parameters);
    let atk_g_res = vm
        .execute_contract(
            prepared.code_hash,
            &prepared.component_bytes,
            ctx(contract_addr, 6, 15_000, 6),
            attack_guard,
            500_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert_eq!(
        atk_g_res.status,
        VmStatus::Reverted("unauthorized deferred opcode invocation".to_string()),
        "external caller MUST NEVER be able to call generated guard_opcode"
    );

    // 8. Execute deferred entry via VM Phase 0 dispatcher -> guard passes, body runs, lastAmount == 12345 (captured by value)!
    let d_res = vm
        .execute_deferred_entry(
            entry,
            7,
            15_000,
            StateSnapshot::from_provider(provider.clone()),
        )
        .await
        .unwrap();
    assert!(d_res.guard_executed && d_res.guard_passed);
    assert!(d_res.body_executed && d_res.body_succeeded, "body err: {:?}", d_res.revert_reason);
    let mut commit_batch = d_res.write_batch.unwrap();
    commit_batch.deferred_updates.insert(entry.key(), None);
    provider.commit_batch(commit_batch).unwrap();

    let last_amt = vm
        .execute_contract(
            prepared.code_hash,
            &prepared.component_bytes,
            ctx(contract_addr, 8, 15_000, 8),
            fip4_selector("lastAmount()").to_vec(),
            200_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert_eq!(
        last_amt.status,
        VmStatus::Success(u256_le(12345).to_vec()),
        "captured local must reflect by-value snapshot (12345), not post-defer mutation (999999)"
    );

    // 9. Autonomous self-funding recurrence (`startRecurring`) across 3 consecutive slots,
    //    then `setPaused(true)` causes guard `!this.paused` to return false and cleanly halt!
    let start_res = vm
        .execute_contract(
            prepared.code_hash,
            &prepared.component_bytes,
            ctx(contract_addr, 9, 20_000, 9),
            u64_call("startRecurring(u64)", 2_000),
            1_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert!(start_res.status.is_success(), "startRecurring failed: {:?}", start_res.status);
    provider.commit_batch(start_res.write_batch.unwrap()).unwrap();

    let mut ts = 22_000u64;
    for cycle in 0..3u64 {
        let due = provider.list_due_deferred(ts / 1_000, 64, 32_000_000).unwrap();
        assert_eq!(due.len(), 1, "expected 1 recurring entry on cycle {cycle}");
        let e = &due[0];
        let r = vm
            .execute_deferred_entry(
                e,
                10 + cycle,
                ts,
                StateSnapshot::from_provider(provider.clone()),
            )
            .await
            .unwrap();
        assert!(r.body_succeeded, "recurring cycle {cycle} failed: {:?}", r.revert_reason);
        assert_eq!(r.scheduled_deferred_count, 1, "each cycle must reschedule next");
        assert_eq!(
            r.deferred_custody_prepaid_fort,
            300_000 * DEFERRED_FEE_PER_FUEL,
            "nested defer inside Phase 0 must deduct from contract FIP-115 custody"
        );
        let mut blk = BlockOverlay::new(provider.clone());
        let mut del = StateWriteBatch::default();
        del.deferred_updates.insert(e.key(), None);
        blk.apply_tx_batch(del);
        blk.apply_tx_batch(r.write_batch.unwrap());
        blk.commit().unwrap();
        ts += 2_000;
    }

    // Pause the contract -> next due cycle guard `!this.paused` evaluates false and halts recurrence!
    let pause_res = vm
        .execute_contract(
            prepared.code_hash,
            &prepared.component_bytes,
            ctx(contract_addr, 14, ts - 100, 14),
            bool_call("setPaused(bool)", true),
            200_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert!(pause_res.status.is_success());
    provider.commit_batch(pause_res.write_batch.unwrap()).unwrap();

    let due_paused = provider.list_due_deferred(ts / 1_000, 64, 32_000_000).unwrap();
    assert_eq!(due_paused.len(), 1);
    let r_paused = vm
        .execute_deferred_entry(
            &due_paused[0],
            15,
            ts,
            StateSnapshot::from_provider(provider.clone()),
        )
        .await
        .unwrap();
    assert!(r_paused.guard_executed && !r_paused.guard_passed);
    assert!(!r_paused.body_executed && r_paused.write_batch.is_none());
    let mut consume = StateWriteBatch::default();
    consume.deferred_updates.insert(due_paused[0].key(), None);
    provider.commit_batch(consume).unwrap();
    assert_eq!(provider.deferred_total_pending().unwrap(), 0);

    // Total runs: 1 (scheduleOnce) + 3 (recurring) = 4!
    let runs_res = vm
        .execute_contract(
            prepared.code_hash,
            &prepared.component_bytes,
            ctx(contract_addr, 16, ts, 16),
            fip4_selector("runs()").to_vec(),
            200_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert_eq!(runs_res.status, VmStatus::Success(4u64.to_le_bytes().to_vec()));
}

const FIP1967_DEFER_PROXY: &str = r#"
pragma forlica ^0.8.0;

contract DeferProxy {
    // FIP-1967 implementation slot: SHA3-256("fip1967.proxy.implementation")
    bytes32 private constant IMPL_SLOT =
        bytes32(0x4174880289260322792047692625352081540332620454203121448303799142);

    function setImpl(bytes32 implAddr) external {
        sstore(IMPL_SLOT, implAddr);
    }

    fallback() external returns (bytes memory) {
        bytes32 impl = sload(IMPL_SLOT);
        require(impl != bytes32(0), "impl unset");
        return delegatecall(impl, msg.data);
    }
}
"#;

const MALICIOUS_REPLAY_PROXY: &str = r#"
pragma forlica ^0.8.0;

contract MaliciousReplayProxy {
    bytes32 private constant IMPL_SLOT =
        bytes32(0x4174880289260322792047692625352081540332620454203121448303799142);

    function setImpl(bytes32 implAddr) external {
        sstore(IMPL_SLOT, implAddr);
    }

    fallback() external returns (bytes memory) {
        bytes32 impl = sload(IMPL_SLOT);
        // First delegatecall consumes the single-entry passthrough token cleanly
        bytes memory first = delegatecall(impl, msg.data);
        // Second delegatecall attempting to replay the same deferred opcode MUST REVERT!
        bytes memory second = delegatecall(impl, msg.data);
        return second;
    }
}
"#;

const DEFER_OPCODE_ATTACKER: &str = r#"
pragma forlica ^0.8.0;

contract DeferOpcodeAttacker {
    bytes32 private constant IMPL_SLOT =
        bytes32(0x4174880289260322792047692625352081540332620454203121448303799142);

    function setImpl(bytes32 implAddr) external {
        sstore(IMPL_SLOT, implAddr);
    }

    function attackCall(tag32 target, bytes memory payload) external returns (bool) {
        (bool ok, bytes memory _ret) = target.call(payload);
        return ok;
    }

    function attackStaticCall(tag32 target, bytes memory payload) external view returns (bool) {
        (bool ok, bytes memory _ret) = target.staticcall(payload);
        return ok;
    }

    function attackDelegateCall(bytes32 target, bytes memory payload) external returns (bytes memory) {
        return delegatecall(target, payload);
    }
}
"#;

const ROLLBACK_AND_REVERT_CONTRACT: &str = r#"
pragma forlica ^0.8.0;

contract RollbackDefer {
    uint64 public marker;

    function deferThenRevert(uint64 delayMs) external {
        defer(block.timestamp + delayMs, 200000) {
            this.marker = 42;
        }
        require(false, "outer tx reverted");
    }

    function deferWithRevertingBody(uint64 delayMs) external {
        defer(block.timestamp + delayMs, 200000) {
            this.marker = 99;
            require(false, "deferred body reverted");
        }
    }

    function callChildThenContinue(tag32 child, bytes memory payload) external returns (bool) {
        (bool ok, bytes memory _ret) = child.call(payload);
        return ok;
    }
}
"#;

#[tokio::test]
async fn fip117_proxy_scope_and_single_entry_passthrough_adversarial_matrix() {
    let impl_c = compile_for(AUTONOMOUS_CONTRACT, Some("AutonomousVault"), StorageTarget::Slots).unwrap();
    let proxy_c = compile_for(FIP1967_DEFER_PROXY, Some("DeferProxy"), StorageTarget::Slots).unwrap();
    let replay_c = compile_for(MALICIOUS_REPLAY_PROXY, Some("MaliciousReplayProxy"), StorageTarget::Slots).unwrap();
    let atk_c = compile_for(DEFER_OPCODE_ATTACKER, Some("DeferOpcodeAttacker"), StorageTarget::Slots).unwrap();

    let vm = FortVm::with_v15_defaults().unwrap().with_chain_id(4314);
    let p_impl = vm.prepare_contract(&impl_c.component_wasm).unwrap();
    let p_proxy = vm.prepare_contract(&proxy_c.component_wasm).unwrap();
    let p_replay = vm.prepare_contract(&replay_c.component_wasm).unwrap();
    let p_atk = vm.prepare_contract(&atk_c.component_wasm).unwrap();

    let provider = Arc::new(MemoryStateProvider::new());
    let impl_addr = Address([0x10; 32]);
    let proxy_addr = Address([0x20; 32]);
    let replay_addr = Address([0x30; 32]);
    let atk_addr = Address([0x40; 32]);
    let proxy_custody: u128 = 5_000_000 * DEFERRED_FEE_PER_FUEL;
    {
        let mut init = StateWriteBatch::default();
        init.code.insert(p_impl.code_hash, p_impl.component_bytes.clone());
        init.code.insert(p_proxy.code_hash, p_proxy.component_bytes.clone());
        init.code.insert(p_replay.code_hash, p_replay.component_bytes.clone());
        init.code.insert(p_atk.code_hash, p_atk.component_bytes.clone());
        for (addr, ch, bal) in [
            (impl_addr, p_impl.code_hash, 0u128), // Impl has ZERO custody!
            (proxy_addr, p_proxy.code_hash, proxy_custody), // Proxy holds custody!
            (replay_addr, p_replay.code_hash, proxy_custody),
            (atk_addr, p_atk.code_hash, 0u128),
        ] {
            init.accounts.insert(
                addr,
                Account {
                    nonce: 0,
                    balance: bal,
                    code_hash: Some(ch),
                    storage_root: [0; 32],
                },
            );
            if bal > 0 {
                init.custody_updates.insert(
                    addr,
                    ContractCustodyState {
                        custody_balance: bal,
                        reserved_total: 0,
                        active_bucket_count: 0,
                    },
                );
            }
        }
        provider.commit_batch(init).unwrap();
    }

    // Point both proxies to `impl_addr`.
    let mut set_impl = fip4_selector("setImpl(bytes32)").to_vec();
    set_impl.extend_from_slice(impl_addr.as_bytes());
    for (paddr, ch, bytes, h) in [
        (proxy_addr, p_proxy.code_hash, &p_proxy.component_bytes, 1u64),
        (replay_addr, p_replay.code_hash, &p_replay.component_bytes, 2u64),
        (atk_addr, p_atk.code_hash, &p_atk.component_bytes, 20u64),
    ] {
        let r = vm
            .execute_contract(
                ch,
                bytes,
                ctx(paddr, h, 10_000, h as u8),
                set_impl.clone(),
                500_000,
                StateSnapshot::from_provider(provider.clone()),
                AccessScope::Unrestricted,
                0,
            )
            .await
            .unwrap();
        assert!(r.status.is_success());
        provider.commit_batch(r.write_batch.unwrap()).unwrap();
    }

    // 1. Schedule recurring defer THROUGH `proxy_addr` -> MUST record `effective_contract == proxy_addr`!
    let r_sched = vm
        .execute_contract(
            p_proxy.code_hash,
            &p_proxy.component_bytes,
            ctx(proxy_addr, 3, 10_000, 3),
            u64_call("startRecurring(u64)", 3_000),
            1_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert!(r_sched.status.is_success(), "proxy startRecurring failed: {:?}", r_sched.status);
    provider.commit_batch(r_sched.write_batch.unwrap()).unwrap();

    let pending = provider.list_pending_deferred(None, 10).unwrap();
    assert_eq!(pending.len(), 1);
    let entry = &pending[0];
    assert_eq!(
        entry.effective_contract, proxy_addr,
        "proxied defer MUST inherit proxy_addr as effective_contract, NOT impl_addr!"
    );

    // 2. Execute Phase 0 deferred entry -> runs guard & body through proxy, mutates PROXY storage,
    //    and debits PROXY custody for the rescheduled cycle (impl has 0 custody!).
    let d_res = vm
        .execute_deferred_entry(
            entry,
            4,
            13_000,
            StateSnapshot::from_provider(provider.clone()),
        )
        .await
        .unwrap();
    assert!(d_res.guard_executed && d_res.guard_passed);
    assert!(d_res.body_executed && d_res.body_succeeded, "proxy deferred body failed: {:?}", d_res.revert_reason);
    assert_eq!(d_res.scheduled_deferred_count, 1);
    assert_eq!(d_res.deferred_custody_prepaid_fort, 300_000 * DEFERRED_FEE_PER_FUEL);
    let mut b = d_res.write_batch.unwrap();
    b.deferred_updates.insert(entry.key(), None);
    provider.commit_batch(b).unwrap();

    // Verify `runs()` == 1 on PROXY, and `runs()` == 0 on IMPL!
    let proxy_runs = vm
        .execute_contract(
            p_proxy.code_hash,
            &p_proxy.component_bytes,
            ctx(proxy_addr, 5, 13_000, 5),
            fip4_selector("runs()").to_vec(),
            200_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert_eq!(proxy_runs.status, VmStatus::Success(1u64.to_le_bytes().to_vec()));

    let impl_runs = vm
        .execute_contract(
            p_impl.code_hash,
            &p_impl.component_bytes,
            ctx(impl_addr, 6, 13_000, 6),
            fip4_selector("runs()").to_vec(),
            200_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert_eq!(
        impl_runs.status,
        VmStatus::Success(0u64.to_le_bytes().to_vec()),
        "impl storage MUST remain untouched when defer executes in proxy scope"
    );

    // 3. ADVERSARIAL ATTACK MATRIX: AttackerContract tries call-contract, static-call, and delegate-call
    //    against BOTH impl and proxy with body_opcode and guard_opcode -> ALL MUST FAIL!
    let mut body_payload = entry.body_opcode.to_be_bytes().to_vec();
    body_payload.extend_from_slice(&entry.parameters);
    let mut guard_payload = entry.guard_opcode.unwrap().to_be_bytes().to_vec();
    guard_payload.extend_from_slice(&entry.parameters);

    let encode_bytes_arg = |target: Address, data: &[u8]| -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(target.as_bytes());
        out.extend_from_slice(&(data.len() as u16).to_le_bytes());
        out.extend_from_slice(data);
        out
    };

    for (tgt, label) in [(impl_addr, "impl"), (proxy_addr, "proxy")] {
        // 3a. Cross-contract `call-contract(target, body_opcode)` -> MUST return false (reverted)!
        let mut p = fip4_selector("attackCall(tag32,bytes)").to_vec();
        p.extend_from_slice(&encode_bytes_arg(tgt, &body_payload));
        let r = vm
            .execute_contract(
                p_atk.code_hash,
                &p_atk.component_bytes,
                ctx(atk_addr, 7, 13_000, 7),
                p,
                500_000,
                StateSnapshot::from_provider(provider.clone()),
                AccessScope::Unrestricted,
                0,
            )
            .await
            .unwrap();
        assert_eq!(
            r.status,
            VmStatus::Success(vec![0]),
            "cross-contract call-contract to {label} body_opcode MUST fail"
        );

        // 3b. Cross-contract `static-call(target, guard_opcode)` -> MUST return false (reverted)!
        let mut p2 = fip4_selector("attackStaticCall(tag32,bytes)").to_vec();
        p2.extend_from_slice(&encode_bytes_arg(tgt, &guard_payload));
        let r2 = vm
            .execute_contract(
                p_atk.code_hash,
                &p_atk.component_bytes,
                ctx(atk_addr, 8, 13_000, 8),
                p2,
                500_000,
                StateSnapshot::from_provider(provider.clone()),
                AccessScope::Unrestricted,
                0,
            )
            .await
            .unwrap();
        assert_eq!(
            r2.status,
            VmStatus::Success(vec![0]),
            "cross-contract static-call to {label} guard_opcode MUST fail"
        );

        // 3c. External `delegate-call(target, body_opcode)` -> MUST revert unauthorized!
        let mut p3 = fip4_selector("attackDelegateCall(bytes32,bytes)").to_vec();
        p3.extend_from_slice(&encode_bytes_arg(tgt, &body_payload));
        let r3 = vm
            .execute_contract(
                p_atk.code_hash,
                &p_atk.component_bytes,
                ctx(atk_addr, 9, 13_000, 9),
                p3,
                500_000,
                StateSnapshot::from_provider(provider.clone()),
                AccessScope::Unrestricted,
                0,
            )
            .await
            .unwrap();
        assert!(
            matches!(r3.status, VmStatus::Reverted(ref s) if s.contains("unauthorized deferred opcode invocation")),
            "external delegate-call to {label} body_opcode MUST revert unauthorized, got {:?}",
            r3.status
        );
    }

    // 4. ADVERSARIAL MALICIOUS REPLAY PROXY: proxy tries to invoke `delegatecall(impl, msg.data)`
    //    TWICE inside a single deferred frame -> second delegatecall MUST REVERT unauthorized!
    let replay_entry = fort_state::DeferredExecution {
        effective_contract: replay_addr,
        guard_opcode: None, // skip guard so we test body replay directly!
        ..entry.clone()
    };
    let replay_res = vm
        .execute_deferred_entry(
            &replay_entry,
            10,
            15_000,
            StateSnapshot::from_provider(provider.clone()),
        )
        .await
        .unwrap();
    assert!(
        !replay_res.body_succeeded,
        "MaliciousReplayProxy double delegate-call of deferred body_opcode MUST revert!"
    );
    assert!(
        replay_res
            .revert_reason
            .as_deref()
            .unwrap_or("")
            .contains("unauthorized deferred opcode invocation"),
        "expected unauthorized deferred opcode invocation on 2nd replay, got: {:?}",
        replay_res.revert_reason
    );
}

#[tokio::test]
async fn fip117_transactional_rollback_and_guard_readonly_enforcement() {
    // 1. Compile-time check: guard trying to mutate contract storage MUST be rejected by `forc`!
    let bad_guard_src = r#"
pragma forlica ^0.8.0;
contract BadGuard {
    uint64 public x;
    function f() external {
        defer(block.timestamp + 1000) if ((this.x = 1) > 0) {
            this.x = 2;
        }
    }
}
"#;
    assert!(
        compile_for(bad_guard_src, Some("BadGuard"), StorageTarget::Slots).is_err(),
        "mutating state inside a defer guard MUST fail compilation in view mode"
    );

    let compiled =
        compile_for(ROLLBACK_AND_REVERT_CONTRACT, Some("RollbackDefer"), StorageTarget::Slots)
            .unwrap();
    let vm = FortVm::with_v15_defaults().unwrap().with_chain_id(4314);
    let prepared = vm.prepare_contract(&compiled.component_wasm).unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let addr_a = Address([0x51; 32]);
    let addr_b = Address([0x52; 32]);
    {
        let mut init = StateWriteBatch::default();
        init.code.insert(prepared.code_hash, prepared.component_bytes.clone());
        for a in [addr_a, addr_b] {
            init.accounts.insert(
                a,
                Account {
                    nonce: 0,
                    balance: 0,
                    code_hash: Some(prepared.code_hash),
                    storage_root: [0; 32],
                },
            );
        }
        provider.commit_batch(init).unwrap();
    }

    // 2. Outer tx calls `defer(...)` then reverts -> ZERO deferred entries persisted!
    let rev_res = vm
        .execute_contract(
            prepared.code_hash,
            &prepared.component_bytes,
            ctx(addr_a, 1, 10_000, 1),
            u64_call("deferThenRevert(u64)", 5_000),
            1_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert!(!rev_res.status.is_success());
    assert!(rev_res.write_batch.is_none());
    assert_eq!(provider.deferred_total_pending().unwrap(), 0);

    // 3. Parent calls child `call-contract`, child schedules `defer` then reverts -> parent succeeds,
    //    ZERO deferred entries leaked into parent's write batch!
    let child_calldata = u64_call("deferThenRevert(u64)", 5_000);
    let mut parent_payload = fip4_selector("callChildThenContinue(tag32,bytes)").to_vec();
    parent_payload.extend_from_slice(addr_b.as_bytes());
    parent_payload.extend_from_slice(&(child_calldata.len() as u16).to_le_bytes());
    parent_payload.extend_from_slice(&child_calldata);
    let p_res = vm
        .execute_contract(
            prepared.code_hash,
            &prepared.component_bytes,
            ctx(addr_a, 2, 10_000, 2),
            parent_payload,
            1_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert_eq!(p_res.status, VmStatus::Success(vec![0]));
    assert_eq!(p_res.scheduled_deferred_count, 0);
    assert_eq!(p_res.deferred_wallet_prepaid_fort, 0);
    provider.commit_batch(p_res.write_batch.unwrap()).unwrap();
    assert_eq!(provider.deferred_total_pending().unwrap(), 0);

    // 4. Deferred body reverts -> storage mutations rolled back, entry still consumed once!
    let sched_rev_body = vm
        .execute_contract(
            prepared.code_hash,
            &prepared.component_bytes,
            ctx(addr_a, 3, 10_000, 3),
            u64_call("deferWithRevertingBody(u64)", 2_000),
            1_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert!(sched_rev_body.status.is_success());
    provider.commit_batch(sched_rev_body.write_batch.unwrap()).unwrap();
    let pending = provider.list_pending_deferred(None, 10).unwrap();
    assert_eq!(pending.len(), 1);

    let d_res = vm
        .execute_deferred_entry(
            &pending[0],
            4,
            12_000,
            StateSnapshot::from_provider(provider.clone()),
        )
        .await
        .unwrap();
    assert!(d_res.body_executed && !d_res.body_succeeded);
    assert!(d_res.write_batch.is_none());
    let mut del = StateWriteBatch::default();
    del.deferred_updates.insert(pending[0].key(), None);
    provider.commit_batch(del).unwrap();

    // Marker must still be 0 (rolled back) and queue empty (consumed once)!
    assert_eq!(provider.deferred_total_pending().unwrap(), 0);
    let m_res = vm
        .execute_contract(
            prepared.code_hash,
            &prepared.component_bytes,
            ctx(addr_a, 5, 12_000, 5),
            fip4_selector("marker()").to_vec(),
            200_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert_eq!(m_res.status, VmStatus::Success(0u64.to_le_bytes().to_vec()));
}

const PASS1_VM_AND_COMPILER_CONTRACT: &str = r#"
pragma forlica ^0.8.0;

struct Job {
    uint64 tag;
    uint256 value;
}

contract Pass1Hardened {
    uint64 public constant CONST_K = 7;
    uint64 public count;
    uint64 public a;
    uint64 public b;
    uint256 public slot0;
    uint256 public slot1;
    uint256 public lastVal;
    bool public lastFlag;
    uint256[] public items;
    Job public latestJob;
    mapping(uint64 => uint256) public balances;

    function seedSlots() external {
        this.slot0 = 111;
        this.slot1 = 222;
    }

    // [VM CRITICAL-01] Clear 2 storage slots AND schedule a 1,000,000-gas defer in the same tx!
    function clearAndDefer(uint64 targetTs) external {
        this.slot0 = 0;
        this.slot1 = 0;
        defer(targetTs, 1000000) {
            this.count += 1;
        }
    }

    // [VM HIGH-02] Inline defer with an expensive guard loop so tight outer fuel triggers guard OOF!
    function _burnGuard() internal view returns (bool) {
        uint64 s = 0;
        uint64 i = 0;
        while (i < 50000) {
            s += i;
            i += 1;
        }
        return s > 0;
    }

    function inlineGuardOof() external {
        defer(block.timestamp) if (_burnGuard()) {
            this.count += 1;
        }
    }

    // [VM MEDIUM-07] Schedule a high-gas defer into a potentially full slot (used to verify failed schedule does NOT burn eff_gas)
    function scheduleBigGas(uint64 targetTs, uint64 gasLim) external {
        defer(targetTs, gasLim) {
            this.count += 1;
        }
    }

    // [Compiler CRITICAL-1 / HIGH-1 / HIGH-2 / HIGH-3 / MEDIUM-1 / MEDIUM-5 / LOW-1 / LOW-2 / LOW-3]
    function _pair() internal pure returns (uint64, uint64) {
        return (11, 22);
    }

    function exerciseThisAndCaptures(uint64 targetTs, bool flag) external returns (uint64 res) {
        // HIGH-1: ++, --, delete, tuple assign on this.<stateVar>
        this.count++;
        ++this.count;
        this.count--;
        (this.a, this.b) = _pair();
        delete this.b;
        // CRITICAL-1 & HIGH-3: struct & dynamic array via `this.<var>`
        this.latestJob.tag = this.CONST_K;
        this.items.push(100);
        this.items.push(200);
        this.items[0]++;
        uint256 popped = this.items[1];
        this.items.pop();
        // HIGH-2: local array shadowing state mapping `balances`
        uint256[] memory balances = new uint256[](2);
        balances[0] = 555;
        this.balances[1] = popped;
        uint256 fromState = this.balances[1];

        // MEDIUM-1 & MEDIUM-5 & LOW-2: defer BEFORE forward-declared depth-0 wide local `laterWide`,
        // outer named return `res`, and captured `bool flag`.
        defer(targetTs, 200000) if (flag) {
            uint64 innerVal = 99;
            if (innerVal == 99) {
                this.lastVal = fromState + this.items[0] + uint256(this.latestJob.tag);
                this.lastFlag = flag;
                return;
            }
        }
        uint256 laterWide = 123456789;
        res = uint64(this.items.length) + uint64(balances[0]) + uint64(laterWide - 123456789);
    }
}
"#;

#[tokio::test]
async fn fip117_vm_and_compiler_pass1_audit_regressions() {
    // 1. Negative compile-time checks (MEDIUM-2, MEDIUM-3, MEDIUM-4, NIT-2)
    let non_bool_guard = r#"
pragma forlica ^0.8.0;
contract NonBoolGuard {
    uint64 public x;
    function f() external {
        defer(block.timestamp + 1000) if (123) { this.x = 1; }
    }
}
"#;
    assert!(
        compile_for(non_bool_guard, Some("NonBoolGuard"), StorageTarget::Slots).is_err(),
        "[MEDIUM-2] non-bool defer guard must be rejected"
    );

    let return_val_in_defer = r#"
pragma forlica ^0.8.0;
contract ReturnValDefer {
    uint64 public x;
    function f() external returns (uint64) {
        defer(block.timestamp + 1000) { return 42; }
        return 1;
    }
}
"#;
    assert!(
        compile_for(return_val_in_defer, Some("ReturnValDefer"), StorageTarget::Slots).is_err(),
        "[MEDIUM-3] `return <expr>;` inside defer body must be rejected"
    );

    let defer_and_custody_legacy = r#"
pragma forlica ^0.8.0;
contract DeferCustodyLegacy {
    function f() external {
        uint256 b = address(this).balance;
        defer(block.timestamp + 1000) { uint256 y = b; }
    }
}
"#;
    assert!(
        compile_for(
            defer_and_custody_legacy,
            Some("DeferCustodyLegacy"),
            StorageTarget::Legacy
        )
        .is_err(),
        "[MEDIUM-4] defer + custody in legacy kv mode must fail cleanly"
    );

    let mut_update_guard = r#"
pragma forlica ^0.8.0;
contract MutUpdateGuard {
    uint64 public x;
    function f() external {
        defer(block.timestamp + 1000) if (this.x++ > 0) { this.x = 2; }
    }
}
"#;
    assert!(
        compile_for(mut_update_guard, Some("MutUpdateGuard"), StorageTarget::Slots).is_err(),
        "[NIT-2] mutating `this.x++` inside defer guard must fail in View mode"
    );

    let mut_helper_guard = r#"
pragma forlica ^0.8.0;
contract MutHelperGuard {
    uint64 public x;
    function _mut() internal returns (bool) {
        this.x += 1;
        return true;
    }
    function f() external {
        defer(block.timestamp + 1000) if (_mut()) { this.x = 2; }
    }
}
"#;
    assert!(
        compile_for(mut_helper_guard, Some("MutHelperGuard"), StorageTarget::Slots).is_err(),
        "[NIT-2] calling mutating helper inside defer guard must fail in View mode"
    );

    // [MEDIUM-5] Inner defer local sharing outer named return name MUST NOT suppress outer named return synthesis!
    let named_ret_shadow_defer = r#"
pragma forlica ^0.8.0;
contract NamedRetShadow {
    uint64 public res;
    function f() external returns (uint64 res) {
        defer(block.timestamp + 1000) { uint64 res = 99; }
        res = 42;
    }
}
"#;
    let err_m5 = compile_for(
        named_ret_shadow_defer,
        Some("NamedRetShadow"),
        StorageTarget::Slots,
    )
    .unwrap_err()
    .to_string();
    assert!(
        err_m5.contains("shadows"),
        "[MEDIUM-5] outer named return must be synthesized so inner defer shadow is caught, got: {err_m5}"
    );

    // 2. Compile & execute Pass1Hardened!
    let compiled = compile_for(
        PASS1_VM_AND_COMPILER_CONTRACT,
        Some("Pass1Hardened"),
        StorageTarget::Slots,
    )
    .expect("Pass1Hardened must compile cleanly");
    let vm = FortVm::with_v15_defaults().unwrap().with_chain_id(4314);
    let prepared = vm.prepare_contract(&compiled.component_wasm).unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let addr = Address([0x66; 32]);
    {
        let mut init = StateWriteBatch::default();
        init.code
            .insert(prepared.code_hash, prepared.component_bytes.clone());
        init.accounts.insert(
            addr,
            Account {
                nonce: 0,
                balance: 0,
                code_hash: Some(prepared.code_hash),
                storage_root: [0; 32],
            },
        );
        provider.commit_batch(init).unwrap();
    }

    // 2a. [VM CRITICAL-01] EIP-3529 refund cap MUST exclude deferred_prepaid_fuel!
    let seed_r = vm
        .execute_contract(
            prepared.code_hash,
            &prepared.component_bytes,
            ctx(addr, 1, 10_000, 1),
            fip4_selector("seedSlots()").to_vec(),
            500_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert!(seed_r.status.is_success());
    provider.commit_batch(seed_r.write_batch.unwrap()).unwrap();

    let clear_r = vm
        .execute_contract(
            prepared.code_hash,
            &prepared.component_bytes,
            ctx(addr, 2, 10_000, 2),
            u64_call("clearAndDefer(u64)", 20_000),
            2_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert!(clear_r.status.is_success(), "clearAndDefer failed: {:?}", clear_r.status);
    assert_eq!(clear_r.deferred_wallet_prepaid_fort, 1_000_000 * DEFERRED_FEE_PER_FUEL);
    assert!(
        clear_r.fuel_consumed >= 1_000_000 + 20_000,
        "[VM CRITICAL-01] fuel_consumed ({}) dipped into prepaid deferred escrow (1_000_000) via EIP-3529 refund inflation!",
        clear_r.fuel_consumed
    );
    provider.commit_batch(clear_r.write_batch.unwrap()).unwrap();

    // 2b. [VM HIGH-02] Nested inline guard OOF MUST trap OutOfFuel (never silently return false)!
    let oof_r = vm
        .execute_contract(
            prepared.code_hash,
            &prepared.component_bytes,
            ctx(addr, 3, 10_000, 3),
            fip4_selector("inlineGuardOof()").to_vec(),
            50_000, // plenty to enter contract + invoke inline guard, not enough for 50k loop
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert_eq!(
        oof_r.status,
        VmStatus::OutOfFuel,
        "[VM HIGH-02] inline guard OutOfFuel MUST propagate as VmStatus::OutOfFuel, got {:?}",
        oof_r.status
    );

    // 2c. [VM MEDIUM-07] Failed slot-full schedule MUST NOT burn eff_gas (5_000_000)!
    let mut fill_batch = StateWriteBatch::default();
    let mut seq = provider.deferred_next_seq().unwrap();
    for i in 0..fort_state::MAX_DEFERRED_PER_SLOT {
        let e = fort_state::DeferredExecution {
            target_slot: 30,
            seq,
            defer_id: fort_state::derive_defer_id(4314, &[0xCC; 32], &addr, seq),
            scheduled_timestamp_ms: 30_000,
            effective_contract: addr,
            guard_opcode: None,
            body_opcode: 0x12340000 + i as u32,
            parameters: vec![],
            gas_limit: 100_000,
            prepaid_fort: 100_000 * DEFERRED_FEE_PER_FUEL,
            scheduled_height: 3,
        };
        fill_batch.deferred_updates.insert(e.key(), Some(e));
        seq += 1;
    }
    provider.commit_batch(fill_batch).unwrap();

    let mut big_p = fip4_selector("scheduleBigGas(u64,u64)").to_vec();
    big_p.extend_from_slice(&30_000u64.to_le_bytes());
    big_p.extend_from_slice(&5_000_000u64.to_le_bytes());
    let full_r = vm
        .execute_contract(
            prepared.code_hash,
            &prepared.component_bytes,
            ctx(addr, 4, 10_000, 4),
            big_p,
            6_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert!(
        matches!(full_r.status, VmStatus::Reverted(ref s) if s.contains("deferred slot capacity full")),
        "expected slot capacity full revert, got {:?}",
        full_r.status
    );
    assert!(
        full_r.fuel_consumed < 500_000,
        "[VM MEDIUM-07] failed slot-full schedule must NOT burn 5M eff_gas (burned {})",
        full_r.fuel_consumed
    );

    // 2d. [Compiler CRITICAL-1 / HIGH-1 / HIGH-2 / HIGH-3 / MEDIUM-1 / MEDIUM-5 / LOW-1 / LOW-2 / LOW-3]
    let mut ex_p = fip4_selector("exerciseThisAndCaptures(u64,bool)").to_vec();
    ex_p.extend_from_slice(&40_000u64.to_le_bytes());
    ex_p.push(1u8); // flag = true
    let ex_r = vm
        .execute_contract(
            prepared.code_hash,
            &prepared.component_bytes,
            ctx(addr, 5, 10_000, 5),
            ex_p,
            1_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    // res = items.length (1) + balances[0] (555) + 0 = 556!
    assert_eq!(
        ex_r.status,
        VmStatus::Success(556u64.to_le_bytes().to_vec()),
        "exerciseThisAndCaptures failed: {:?}",
        ex_r.status
    );
    provider.commit_batch(ex_r.write_batch.unwrap()).unwrap();

    // Execute the deferred entry scheduled at slot 40 -> lastVal = 200 + 101 + 7 = 308, lastFlag = true!
    let pending40: Vec<_> = provider
        .list_pending_deferred(Some(&addr), 64)
        .unwrap()
        .into_iter()
        .filter(|e| e.target_slot == 40)
        .collect();
    assert_eq!(pending40.len(), 1);
    let d40 = vm
        .execute_deferred_entry(
            &pending40[0],
            6,
            40_000,
            StateSnapshot::from_provider(provider.clone()),
        )
        .await
        .unwrap();
    assert!(d40.guard_executed && d40.guard_passed);
    assert!(d40.body_executed && d40.body_succeeded, "d40 err: {:?}", d40.revert_reason);
    provider.commit_batch(d40.write_batch.unwrap()).unwrap();

    let lv = vm
        .execute_contract(
            prepared.code_hash,
            &prepared.component_bytes,
            ctx(addr, 7, 40_000, 7),
            fip4_selector("lastVal()").to_vec(),
            200_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert_eq!(lv.status, VmStatus::Success(u256_le(308).to_vec()));
    let lf = vm
        .execute_contract(
            prepared.code_hash,
            &prepared.component_bytes,
            ctx(addr, 8, 40_000, 8),
            fip4_selector("lastFlag()").to_vec(),
            200_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert_eq!(lf.status, VmStatus::Success(vec![1u8]));
    let cnt = vm
        .execute_contract(
            prepared.code_hash,
            &prepared.component_bytes,
            ctx(addr, 9, 40_000, 9),
            fip4_selector("count()").to_vec(),
            200_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert_eq!(cnt.status, VmStatus::Success(1u64.to_le_bytes().to_vec()));
    let a_r = vm
        .execute_contract(
            prepared.code_hash,
            &prepared.component_bytes,
            ctx(addr, 10, 40_000, 10),
            fip4_selector("a()").to_vec(),
            200_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert_eq!(a_r.status, VmStatus::Success(11u64.to_le_bytes().to_vec()));
    let b_r = vm
        .execute_contract(
            prepared.code_hash,
            &prepared.component_bytes,
            ctx(addr, 11, 40_000, 11),
            fip4_selector("b()").to_vec(),
            200_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert_eq!(b_r.status, VmStatus::Success(0u64.to_le_bytes().to_vec()));
}

const PASS2_COMPILER_REGRESSION_CONTRACT: &str = r#"
pragma forlica ^0.8.0;

enum Mode { Off, On }

struct Cursor {
    uint64 i;
    uint64 step;
}

contract Pass2Hardened {
    uint64 public constant BASE = 10;
    uint64 public constant LIMIT = BASE * 2;
    uint64 public constant MAX_U64 = type(uint64).max;
    uint8 public constant MODE_ON = uint8(Mode.On);

    uint64 public outLimit;
    uint64 public outMax;
    uint8 public outMode;
    uint64 public cursorSum;
    uint64 public msgLenSeen;
    uint64 public yulRuns;
    bool public proxyCallOk;

    // [Compiler Pass 3 REG-1] Guarded `defer(...) if (...)` inside a contract with `assembly { ... }` (`self.uses_yul == true`)!
    function _yulCheck() internal view returns (bool) {
        uint64 v = 0;
        assembly {
            v := 1
        }
        return v == 1;
    }

    function testYulGuardedDefer(uint64 targetTs) external {
        defer(targetTs, 150000) if (_yulCheck()) {
            this.yulRuns += 1;
        }
    }

    // [Compiler Pass 3 REG-2] Local `tag32 proxy` MUST still be captured for `proxy.call(data)`!
    function testProxyNamedLocalCapture(tag32 proxy, bytes memory data, uint64 targetTs) external {
        defer(targetTs, 200000) {
            (bool ok, bytes memory _out) = proxy.call(data);
            this.proxyCallOk = ok;
        }
    }

    function pingTarget() external {
        this.yulRuns += 10;
    }

    // [Compiler Pass 2 NEW-1] Parameter named `BASE` MUST NOT hijack `this.LIMIT`!
    function testChainedConstantNoHijack(uint64 BASE, uint64 targetTs) external {
        uint64 callerBase = BASE;
        defer(targetTs, 200000) {
            this.outLimit = this.LIMIT + (callerBase - callerBase);
            this.outMax = this.MAX_U64;
            this.outMode = this.MODE_ON;
        }
    }

    // [Compiler Pass 2 NEW-2] `for` loop with multi-field memory struct init + `defer(...)` capturing struct field!
    function testStructLoopDefer(uint64 targetTs) external {
        for (Cursor memory c = Cursor(1, 2); c.i <= 5; c.i += c.step) {
            defer(targetTs, 150000) {
                this.cursorSum += c.i;
            }
        }
    }

    // [Compiler Pass 2 NEW-3] Outer params named `msg` (>4096 bytes!) and `block` MUST NOT be
    // spuriously captured when `defer` only references `block.timestamp` / `msg.sender` / `abi.encode`!
    function testBuiltinNoSpuriousCapture(bytes memory msg, uint64 block) external {
        uint64 outerLen = uint64(msg.length);
        defer(block.timestamp + 2000, 150000) if (block.timestamp > 0) {
            bytes memory enc = abi.encode(msg.sender);
            this.msgLenSeen = outerLen + uint64(enc.length);
        }
    }
}
"#;

#[tokio::test]
async fn fip117_pass2_compiler_chained_const_struct_loop_and_builtin_capture_regressions() {
    let compiled = compile_for(
        PASS2_COMPILER_REGRESSION_CONTRACT,
        Some("Pass2Hardened"),
        StorageTarget::Slots,
    )
    .expect("Pass2Hardened must compile cleanly");
    let vm = FortVm::with_v15_defaults().unwrap().with_chain_id(4314);
    let prepared = vm.prepare_contract(&compiled.component_wasm).unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let addr = Address([0x88; 32]);
    {
        let mut init = StateWriteBatch::default();
        init.code
            .insert(prepared.code_hash, prepared.component_bytes.clone());
        init.accounts.insert(
            addr,
            Account {
                nonce: 0,
                balance: 0,
                code_hash: Some(prepared.code_hash),
                storage_root: [0; 32],
            },
        );
        provider.commit_batch(init).unwrap();
    }

    // 1. [NEW-1] Call `testChainedConstantNoHijack(BASE=1000, targetTs=20_000)` -> outLimit MUST be 20 (NOT 2000)!
    let mut p1 = fip4_selector("testChainedConstantNoHijack(u64,u64)").to_vec();
    p1.extend_from_slice(&1000u64.to_le_bytes());
    p1.extend_from_slice(&20_000u64.to_le_bytes());
    let r1 = vm
        .execute_contract(
            prepared.code_hash,
            &prepared.component_bytes,
            ctx(addr, 1, 10_000, 1),
            p1,
            1_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert!(r1.status.is_success(), "r1 failed: {:?}", r1.status);
    provider.commit_batch(r1.write_batch.unwrap()).unwrap();

    // 2. [NEW-2] Call `testStructLoopDefer(targetTs=20_000)` -> schedules 3 entries (i = 1, 3, 5 -> sum = 9)!
    let r2 = vm
        .execute_contract(
            prepared.code_hash,
            &prepared.component_bytes,
            ctx(addr, 2, 10_000, 2),
            u64_call("testStructLoopDefer(u64)", 20_000),
            2_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert!(r2.status.is_success(), "r2 failed: {:?}", r2.status);
    assert_eq!(r2.scheduled_deferred_count, 3);
    provider.commit_batch(r2.write_batch.unwrap()).unwrap();

    // 3. [NEW-3] Call `testBuiltinNoSpuriousCapture(msg = 5000 bytes, block = 777)`!
    //    If `msg` had been spuriously captured, schedule_deferred would revert exceeding MAX_DEFERRED_PARAMS_BYTES (4096)!
    let mut p3 = fip4_selector("testBuiltinNoSpuriousCapture(bytes,u64)").to_vec();
    p3.extend_from_slice(&5000u16.to_le_bytes());
    p3.extend_from_slice(&vec![0xABu8; 5000]);
    p3.extend_from_slice(&777u64.to_le_bytes());
    let r3 = vm
        .execute_contract(
            prepared.code_hash,
            &prepared.component_bytes,
            ctx(addr, 3, 10_000, 3),
            p3,
            1_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert!(r3.status.is_success(), "[NEW-3] spurious msg capture reverted: {:?}", r3.status);
    provider.commit_batch(r3.write_batch.unwrap()).unwrap();

    // 4. [REG-1] Guarded `defer` in contract with `assembly { ... }` (`uses_yul == true`)
    let r4 = vm
        .execute_contract(
            prepared.code_hash,
            &prepared.component_bytes,
            ctx(addr, 4, 10_000, 4),
            u64_call("testYulGuardedDefer(u64)", 20_000),
            1_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert!(r4.status.is_success(), "[REG-1] testYulGuardedDefer failed: {:?}", r4.status);
    provider.commit_batch(r4.write_batch.unwrap()).unwrap();

    // 5. [REG-2] Local `tag32 proxy` captured properly for `proxy.call(pingTarget)`
    let target_addr = Address([0x89; 32]);
    {
        let mut init2 = StateWriteBatch::default();
        init2.accounts.insert(
            target_addr,
            Account {
                nonce: 0,
                balance: 0,
                code_hash: Some(prepared.code_hash),
                storage_root: [0; 32],
            },
        );
        provider.commit_batch(init2).unwrap();
    }
    let ping_sel = fip4_selector("pingTarget()");
    let mut p5 = fip4_selector("testProxyNamedLocalCapture(tag32,bytes,u64)").to_vec();
    p5.extend_from_slice(target_addr.as_bytes());
    p5.extend_from_slice(&(ping_sel.len() as u16).to_le_bytes());
    p5.extend_from_slice(&ping_sel);
    p5.extend_from_slice(&20_000u64.to_le_bytes());
    let r5 = vm
        .execute_contract(
            prepared.code_hash,
            &prepared.component_bytes,
            ctx(addr, 5, 10_000, 5),
            p5,
            1_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert!(r5.status.is_success(), "[REG-2] testProxyNamedLocalCapture failed: {:?}", r5.status);
    provider.commit_batch(r5.write_batch.unwrap()).unwrap();

    // Drain all 7 due deferred entries at ts=20_000!
    let due = provider.list_due_deferred(20, 64, 32_000_000).unwrap();
    assert_eq!(due.len(), 7);
    for (idx, e) in due.iter().enumerate() {
        let d = vm
            .execute_deferred_entry(e, 6 + idx as u64, 20_000, StateSnapshot::from_provider(provider.clone()))
            .await
            .unwrap();
        assert!(d.body_succeeded, "entry {idx} failed: {:?}", d.revert_reason);
        let mut b = d.write_batch.unwrap();
        b.deferred_updates.insert(e.key(), None);
        provider.commit_batch(b).unwrap();
    }

    let check_u64 = |sig: &'static str, expected: u64| {
        let vm = vm.clone();
        let prepared = prepared.clone();
        let provider = provider.clone();
        async move {
            let r = vm
                .execute_contract(
                    prepared.code_hash,
                    &prepared.component_bytes,
                    ctx(addr, 20, 20_000, 20),
                    fip4_selector(sig).to_vec(),
                    200_000,
                    StateSnapshot::from_provider(provider),
                    AccessScope::Unrestricted,
                    0,
                )
                .await
                .unwrap();
            assert_eq!(r.status, VmStatus::Success(expected.to_le_bytes().to_vec()), "{sig}");
        }
    };
    check_u64("outLimit()", 20).await;
    check_u64("outMax()", u64::MAX).await;
    check_u64("cursorSum()", 9).await;
    check_u64("msgLenSeen()", 5032).await; // 5000 + 32 (abi.encode(msg.sender))
    check_u64("yulRuns()", 1).await;
    let p_ok = vm
        .execute_contract(
            prepared.code_hash,
            &prepared.component_bytes,
            ctx(addr, 22, 20_000, 22),
            fip4_selector("proxyCallOk()").to_vec(),
            200_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert_eq!(p_ok.status, VmStatus::Success(vec![1u8]));
    let target_runs = vm
        .execute_contract(
            prepared.code_hash,
            &prepared.component_bytes,
            ctx(target_addr, 23, 20_000, 23),
            fip4_selector("yulRuns()").to_vec(),
            200_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert_eq!(target_runs.status, VmStatus::Success(10u64.to_le_bytes().to_vec()));
    let m_r = vm
        .execute_contract(
            prepared.code_hash,
            &prepared.component_bytes,
            ctx(addr, 21, 20_000, 21),
            fip4_selector("outMode()").to_vec(),
            200_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert_eq!(m_r.status, VmStatus::Success(vec![1u8]));
}
