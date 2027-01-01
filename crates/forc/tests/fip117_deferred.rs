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
            funded_from_custody: false,
            v17_entry: false,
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
    check_u64("msgLenSeen()", 5040).await; // 5000 + 40 (abi.encode(msg.sender) as tag40)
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

// ============================================================================
// FORLICA-006: FIP-1967 Proxy Upgrade Deferred Opcode Stability & Anti-Misrouting
// ============================================================================

const VAULT_V1_PROXY_UPGRADE: &str = r#"
pragma forlica ^0.8.0;

contract UpgradeVault {
    uint64 public wrongBodyRuns;
    uint64 public releaseRuns;
    uint256 public releasedAmt;

    function scheduleRelease(uint64 delayMs, uint256 amt) external {
        defer(block.timestamp + delayMs, 250000) {
            this.releaseRuns += 1;
            this.releasedAmt = amt;
        }
    }

    function scheduleAction(uint64 delayMs, uint256 amt) external {
        defer(block.timestamp + delayMs, 250000) {
            this.releasedAmt = amt;
        }
    }
}
"#;

const VAULT_V2_PROXY_UPGRADE: &str = r#"
pragma forlica ^0.8.0;

contract UpgradeVault {
    uint64 public wrongBodyRuns;
    uint64 public releaseRuns;
    uint256 public releasedAmt;

    // Inserted BEFORE `scheduleRelease` with IDENTICAL capture types `(uint256)`:
    // under old file-order v1 opcodes, this stole index 0 and hijacked pending V1 entries!
    function scheduleMaliciousOrNewAudit(uint64 delayMs, uint256 amt) external {
        defer(block.timestamp + delayMs, 250000) {
            this.wrongBodyRuns += 99;
            this.releasedAmt = amt + 1;
        }
    }

    // Preserved function with identical signature & capture types -> keeps exact V2 opcode!
    function scheduleRelease(uint64 delayMs, uint256 amt) external {
        defer(block.timestamp + delayMs, 250000) {
            this.releaseRuns += 1;
            this.releasedAmt = amt;
        }
    }

    // Same function name, DIFFERENT capture types (`u64` instead of `uint256`) -> MUST get a
    // distinct opcode so pending V1 `scheduleAction` entries fail closed instead of mis-decoding!
    function scheduleAction(uint64 delayMs, uint64 tagVal) external {
        defer(block.timestamp + delayMs, 250000) {
            this.wrongBodyRuns += tagVal;
        }
    }
}
"#;

#[tokio::test]
async fn fip117_forlica006_fip1967_proxy_upgrade_never_misroutes_pending_v1_defers() {
    let proxy_c = compile_for(FIP1967_DEFER_PROXY, Some("DeferProxy"), StorageTarget::Slots).unwrap();
    let v1_c = compile_for(VAULT_V1_PROXY_UPGRADE, Some("UpgradeVault"), StorageTarget::Slots).unwrap();
    let v2_c = compile_for(VAULT_V2_PROXY_UPGRADE, Some("UpgradeVault"), StorageTarget::Slots).unwrap();

    // 1. Deterministic `abi.deferred_opcodes` metadata must be emitted while public `abi.entries`
    //    remains free of generated deferred continuations.
    assert_eq!(v1_c.abi.deferred_opcodes.len(), 2);
    assert_eq!(v2_c.abi.deferred_opcodes.len(), 3);
    for e in &v2_c.abi.entries {
        assert!(!e.name.contains("defer"));
    }
    let v1_rel = v1_c
        .abi
        .deferred_opcodes
        .iter()
        .find(|d| d.enclosing_function == "scheduleRelease")
        .expect("v1 scheduleRelease deferred metadata");
    let v2_rel = v2_c
        .abi
        .deferred_opcodes
        .iter()
        .find(|d| d.enclosing_function == "scheduleRelease")
        .expect("v2 scheduleRelease deferred metadata");
    let v2_new = v2_c
        .abi
        .deferred_opcodes
        .iter()
        .find(|d| d.enclosing_function == "scheduleMaliciousOrNewAudit")
        .expect("v2 new audit deferred metadata");
    let v1_act = v1_c
        .abi
        .deferred_opcodes
        .iter()
        .find(|d| d.enclosing_function == "scheduleAction")
        .expect("v1 scheduleAction deferred metadata");
    let v2_act = v2_c
        .abi
        .deferred_opcodes
        .iter()
        .find(|d| d.enclosing_function == "scheduleAction")
        .expect("v2 scheduleAction deferred metadata");

    // Preserved `scheduleRelease` retains exact opcode despite earlier `defer` inserted in V2!
    assert_eq!(v1_rel.body_opcode, v2_rel.body_opcode);
    assert_eq!(v1_rel.capture_types, vec!["uint256".to_string()]);
    assert_ne!(v1_rel.body_opcode, v2_new.body_opcode);
    // Changed capture types (`uint256` -> `u64`) in `scheduleAction` produce a distinct opcode!
    assert_ne!(v1_act.body_opcode, v2_act.body_opcode);
    assert_eq!(v1_act.capture_types, vec!["uint256".to_string()]);
    assert_eq!(v2_act.capture_types, vec!["u64".to_string()]);

    let vm = FortVm::with_v16_defaults().unwrap().with_chain_id(4314);
    let p_proxy = vm.prepare_contract(&proxy_c.component_wasm).unwrap();
    let p_v1 = vm.prepare_contract(&v1_c.component_wasm).unwrap();
    let p_v2 = vm.prepare_contract(&v2_c.component_wasm).unwrap();

    let provider = Arc::new(MemoryStateProvider::new());
    let proxy_addr = Address([0x61; 32]);
    let v1_addr = Address([0x62; 32]);
    let v2_addr = Address([0x63; 32]);
    {
        let mut init = StateWriteBatch::default();
        init.code.insert(p_proxy.code_hash, p_proxy.component_bytes.clone());
        init.code.insert(p_v1.code_hash, p_v1.component_bytes.clone());
        init.code.insert(p_v2.code_hash, p_v2.component_bytes.clone());
        for (addr, ch) in [
            (proxy_addr, p_proxy.code_hash),
            (v1_addr, p_v1.code_hash),
            (v2_addr, p_v2.code_hash),
        ] {
            init.accounts.insert(
                addr,
                Account {
                    nonce: 0,
                    balance: 0,
                    code_hash: Some(ch),
                    storage_root: [0; 32],
                },
            );
        }
        provider.commit_batch(init).unwrap();
    }

    // 2. Point proxy at V1 and schedule BOTH `scheduleRelease(5000, 777)` and `scheduleAction(5000, 555)`.
    let mut set_v1 = fip4_selector("setImpl(bytes32)").to_vec();
    set_v1.extend_from_slice(v1_addr.as_bytes());
    let r = vm
        .execute_contract(
            p_proxy.code_hash,
            &p_proxy.component_bytes,
            ctx(proxy_addr, 1, 10_000, 1),
            set_v1,
            200_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert!(r.status.is_success());
    provider.commit_batch(r.write_batch.unwrap()).unwrap();

    let mut sched_rel = fip4_selector("scheduleRelease(u64,uint256)").to_vec();
    sched_rel.extend_from_slice(&5_000u64.to_le_bytes());
    sched_rel.extend_from_slice(&u256_le(777));
    let r_rel = vm
        .execute_contract(
            p_proxy.code_hash,
            &p_proxy.component_bytes,
            ctx(proxy_addr, 2, 10_000, 2),
            sched_rel,
            1_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert!(r_rel.status.is_success(), "scheduleRelease V1 failed: {:?}", r_rel.status);
    provider.commit_batch(r_rel.write_batch.unwrap()).unwrap();

    let mut sched_act = fip4_selector("scheduleAction(u64,uint256)").to_vec();
    sched_act.extend_from_slice(&5_000u64.to_le_bytes());
    sched_act.extend_from_slice(&u256_le(555));
    let r_act = vm
        .execute_contract(
            p_proxy.code_hash,
            &p_proxy.component_bytes,
            ctx(proxy_addr, 3, 10_000, 3),
            sched_act,
            1_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert!(r_act.status.is_success(), "scheduleAction V1 failed: {:?}", r_act.status);
    provider.commit_batch(r_act.write_batch.unwrap()).unwrap();

    let pending = provider.list_pending_deferred(None, 10).unwrap();
    assert_eq!(pending.len(), 2);
    assert_eq!(format!("0x{:08x}", pending[0].body_opcode), v1_rel.body_opcode);
    assert_eq!(format!("0x{:08x}", pending[1].body_opcode), v1_act.body_opcode);

    // 3. Upgrade FIP-1967 proxy to V2 BEFORE pending entries become due!
    let mut set_v2 = fip4_selector("setImpl(bytes32)").to_vec();
    set_v2.extend_from_slice(v2_addr.as_bytes());
    let r_upg = vm
        .execute_contract(
            p_proxy.code_hash,
            &p_proxy.component_bytes,
            ctx(proxy_addr, 4, 12_000, 4),
            set_v2,
            200_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert!(r_upg.status.is_success());
    provider.commit_batch(r_upg.write_batch.unwrap()).unwrap();

    // 4. Execute pending V1 `scheduleRelease` through upgraded V2 proxy -> MUST execute V2's
    //    `scheduleRelease` cleanly and NEVER execute V2's inserted `scheduleMaliciousOrNewAudit`!
    let d0 = vm
        .execute_deferred_entry(
            &pending[0],
            5,
            15_000,
            StateSnapshot::from_provider(provider.clone()),
        )
        .await
        .unwrap();
    assert!(
        d0.body_succeeded,
        "preserved V1 scheduleRelease must succeed cleanly on V2: {:?}",
        d0.revert_reason
    );
    let mut b0 = d0.write_batch.unwrap();
    b0.deferred_updates.insert(pending[0].key(), None);
    provider.commit_batch(b0).unwrap();

    // 5. Execute pending V1 `scheduleAction` (whose capture types changed in V2) -> MUST fail
    //    closed (`!body_succeeded`) instead of executing V2's incompatible body or wrong body!
    let d1 = vm
        .execute_deferred_entry(
            &pending[1],
            6,
            15_000,
            StateSnapshot::from_provider(provider.clone()),
        )
        .await
        .unwrap();
    assert!(
        !d1.body_succeeded,
        "V1 entry with changed capture signature MUST fail closed on V2, not misroute or mis-decode!"
    );

    // 6. Verify proxy storage: wrongBodyRuns == 0, releaseRuns == 1, releasedAmt == 777!
    let wrong_r = vm
        .execute_contract(
            p_proxy.code_hash,
            &p_proxy.component_bytes,
            ctx(proxy_addr, 7, 15_000, 7),
            fip4_selector("wrongBodyRuns()").to_vec(),
            200_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert_eq!(wrong_r.status, VmStatus::Success(0u64.to_le_bytes().to_vec()));

    let rel_runs = vm
        .execute_contract(
            p_proxy.code_hash,
            &p_proxy.component_bytes,
            ctx(proxy_addr, 8, 15_000, 8),
            fip4_selector("releaseRuns()").to_vec(),
            200_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert_eq!(rel_runs.status, VmStatus::Success(1u64.to_le_bytes().to_vec()));

    let rel_amt = vm
        .execute_contract(
            p_proxy.code_hash,
            &p_proxy.component_bytes,
            ctx(proxy_addr, 9, 15_000, 9),
            fip4_selector("releasedAmt()").to_vec(),
            200_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert_eq!(rel_amt.status, VmStatus::Success(u256_le(777).to_vec()));
}

const AUTONOMOUS_REBALANCER_TIMER: &str = r#"
pragma forlica ^0.8.0;

contract AutonomousRebalancer {
    bool public paused;
    uint64 public cycles;
    timer _timer;

    function start() external {
        require(!_timer, "timer already active");
        _scheduleNext();
    }

    function isActive() external view returns (bool) {
        return bool(_timer);
    }

    function statusCode() external view returns (uint64) {
        if (_timer) {
            return 1;
        }
        return 0;
    }

    function cancelTimer() external returns (bool) {
        return _timer.cancel();
    }

    function currentId() external view returns (bytes32) {
        return bytes32(_timer);
    }

    function setPaused(bool p) external {
        this.paused = p;
    }

    function scheduleOog() external {
        require(!_timer, "timer already active");
        _timer = defer(block.timestamp + 2000, 50000) {
            uint256 acc = 0;
            for (uint64 i = 0; i < 5000; i += 1) {
                acc += uint256(i) * uint256(i) + 1;
            }
            this.cycles += uint64(acc);
        }
    }

    function scheduleReverting() external {
        require(!_timer, "timer already active");
        _timer = defer(block.timestamp + 2000, 200000) {
            require(false, "forced defer revert");
        }
    }

    function scheduleInline() external {
        _timer = defer(block.timestamp) {
            this.cycles += 10;
        }
    }

    function _scheduleNext() internal {
        _timer.cancel();
        _timer = defer(block.timestamp + 3600000, 300000) if (!this.paused) {
            this.cycles += 1;
            _rebalance();
            _scheduleNext();
        }
    }

    function _rebalance() internal {
        // Autonomous contract logic funded by the contract's own FIP-115 free custody
    }
}
"#;

const RICH_TIMERS_CONTRACT: &str = r#"
pragma forlica ^0.8.0;

contract RichTimers {
    struct Job {
        timer t;
        uint64 runs;
    }

    mapping(tag32 => timer) public timers;
    timer public singleTimer;
    Job public mainJob;
    mapping(tag32 => Job) public jobs;
    timer[] public arr;
    timer[2] public fixedTimers;
    uint64 public totalFires;
    uint64 public guardFires;

    function scheduleForSender(uint64 delayMs) external {
        require(!timers[msg.sender], "sender timer active");
        timers[msg.sender].cancel();
        timers[msg.sender] = defer(block.timestamp + delayMs, 200000) {
            this.totalFires += 1;
        }
    }

    function scheduleSingle(uint64 delayMs) external {
        require(!singleTimer, "single timer active");
        singleTimer = defer(block.timestamp + delayMs, 200000) {
            this.totalFires += 1;
        }
    }

    function cancelSingle() external returns (bool) {
        return singleTimer.cancel();
    }

    function cancelForSender() external returns (bool) {
        return timers[msg.sender].cancel();
    }

    function isSenderActive(tag32 who) external view returns (bool) {
        if (timers[who]) {
            return true;
        }
        return false;
    }

    function scheduleMainJob(uint64 delayMs) external {
        require(!mainJob.t, "main job active");
        mainJob.t.cancel();
        mainJob.t = defer(block.timestamp + delayMs, 200000) {
            mainJob.runs += 1;
        }
    }

    function cancelMainJob() external returns (bool) {
        return mainJob.t.cancel();
    }

    function mainJobActive() external view returns (bool) {
        return mainJob.t ? true : false;
    }

    function mainJobRuns() external view returns (uint64) {
        return mainJob.runs;
    }

    function scheduleUserJob(uint64 delayMs) external {
        require(!jobs[msg.sender].t, "user job active");
        jobs[msg.sender].t.cancel();
        tag32 who = msg.sender;
        jobs[who].t = defer(block.timestamp + delayMs, 200000) {
            jobs[who].runs += 1;
        }
    }

    function cancelUserJob() external returns (bool) {
        return jobs[msg.sender].t.cancel();
    }

    function userJobActive(tag32 who) external view returns (bool) {
        return bool(jobs[who].t);
    }

    function userJobRuns(tag32 who) external view returns (uint64) {
        return jobs[who].runs;
    }

    function pushAndScheduleArr(uint64 delayMs) external returns (uint64) {
        arr.push();
        uint64 idx = uint64(arr.length) - 1;
        arr[idx] = defer(block.timestamp + delayMs, 200000) {
            this.totalFires += 10;
        }
        return idx;
    }

    function arrActive(uint64 idx) external view returns (bool) {
        return bool(arr[idx]);
    }

    function cancelArr(uint64 idx) external returns (bool) {
        return arr[idx].cancel();
    }

    function scheduleFixed(uint64 idx, uint64 delayMs) external {
        fixedTimers[idx].cancel();
        fixedTimers[idx] = defer(block.timestamp + delayMs, 200000) {
            this.totalFires += 100;
        }
    }

    function fixedActive(uint64 idx) external view returns (bool) {
        return bool(fixedTimers[idx]);
    }

    function cancelFixed(uint64 idx) external returns (bool) {
        return fixedTimers[idx].cancel();
    }

    function testLocalStructTimer(uint64 delayMs) external returns (bool) {
        Job memory j = Job(timer(0), 0);
        j.t = defer(block.timestamp + delayMs, 200000) {
            this.totalFires += 1000;
        }
        require(j.t, "local struct timer must be active");
        bool cancelled = j.t.cancel();
        require(cancelled, "local cancel must return true");
        require(!j.t, "cancelled local timer must be false");
        return true;
    }

    function scheduleGuardedByMainJob(uint64 delayMs) external {
        defer(block.timestamp + delayMs, 200000) if (!mainJob.t) {
            this.guardFires += 1;
        }
    }

    function tryCancelForeign(bytes32 foreignId) external returns (bool) {
        timer t = timer(foreignId);
        return t.cancel();
    }

    function checkForeignActive(bytes32 foreignId) external view returns (bool) {
        timer t = timer(foreignId);
        if (t) {
            return true;
        }
        return false;
    }

    function cancelThenRevert() external {
        require(mainJob.t.cancel(), "must cancel");
        require(false, "force rollback");
    }
}
"#;

#[tokio::test]
async fn fip117_first_class_timer_rebalancer_cancel_truthiness_and_oog_semantics() {
    let compiled = compile_for(
        AUTONOMOUS_REBALANCER_TIMER,
        Some("AutonomousRebalancer"),
        StorageTarget::Slots,
    )
    .expect("AutonomousRebalancer with timer/_timer.cancel()/require(!_timer) must compile");

    let vm = FortVm::with_v15_defaults().unwrap().with_chain_id(4314);
    let prepared = vm.prepare_contract(&compiled.component_wasm).unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let contract_addr = Address([0x91; 32]);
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

    let call = |h: u64, ts: u64, tb: u8, payload: Vec<u8>, gas: u64| {
        let vm = vm.clone();
        let prepared = prepared.clone();
        let provider = provider.clone();
        async move {
            vm.execute_contract(
                prepared.code_hash,
                &prepared.component_bytes,
                ctx(contract_addr, h, ts, tb),
                payload,
                gas,
                StateSnapshot::from_provider(provider),
                AccessScope::Unrestricted,
                0,
            )
            .await
            .unwrap()
        }
    };

    // 1. Initially inactive; cancelling a brand-new null timer is a clean no-op returning false!
    assert_eq!(
        call(1, 10_000, 1, fip4_selector("isActive()").to_vec(), 200_000).await.status,
        VmStatus::Success(vec![0])
    );
    assert_eq!(
        call(1, 10_000, 2, fip4_selector("statusCode()").to_vec(), 200_000).await.status,
        VmStatus::Success(0u64.to_le_bytes().to_vec())
    );
    let r_null_cancel = call(1, 10_000, 26, fip4_selector("cancelTimer()").to_vec(), 200_000).await;
    assert_eq!(r_null_cancel.status, VmStatus::Success(vec![0]), "cancelling null timer must no-op cleanly");
    assert_eq!(r_null_cancel.deferred_cancelled_fort, 0);

    // 2. start() schedules timer -> active == true, second start() reverts "timer already active"!
    let r_start = call(2, 10_000, 3, fip4_selector("start()").to_vec(), 1_000_000).await;
    assert!(r_start.status.is_success(), "start failed: {:?}", r_start.status);
    provider.commit_batch(r_start.write_batch.unwrap()).unwrap();
    assert_eq!(provider.deferred_total_pending().unwrap(), 1);
    assert_eq!(
        call(2, 10_000, 4, fip4_selector("isActive()").to_vec(), 200_000).await.status,
        VmStatus::Success(vec![1])
    );
    assert_eq!(
        call(2, 10_000, 5, fip4_selector("statusCode()").to_vec(), 200_000).await.status,
        VmStatus::Success(1u64.to_le_bytes().to_vec())
    );
    let r_dup = call(3, 10_000, 6, fip4_selector("start()").to_vec(), 1_000_000).await;
    assert_eq!(
        r_dup.status,
        VmStatus::Reverted("timer already active".to_string()),
        "require(!_timer) must reject duplicate start while pending"
    );

    // 3. cancelTimer() returns true, removes entry, burns prepaid_fort (never refunds custody), zeroes _timer!
    let r_cancel = call(4, 12_000, 7, fip4_selector("cancelTimer()").to_vec(), 500_000).await;
    assert_eq!(r_cancel.status, VmStatus::Success(vec![1]));
    assert_eq!(
        r_cancel.deferred_cancelled_fort,
        300_000 * DEFERRED_FEE_PER_FUEL,
        "cancelled prepaid_fort must be tracked for 100% burn"
    );
    provider.commit_batch(r_cancel.write_batch.unwrap()).unwrap();
    assert_eq!(provider.deferred_total_pending().unwrap(), 0);
    assert_eq!(
        provider.get_custody_state(&contract_addr).unwrap().unwrap().custody_balance,
        initial_custody,
        "wallet prepaid gas must NEVER be refunded into contract custody on cancel"
    );
    assert_eq!(
        call(4, 12_000, 8, fip4_selector("isActive()").to_vec(), 200_000).await.status,
        VmStatus::Success(vec![0])
    );
    assert_eq!(
        call(4, 12_000, 9, fip4_selector("currentId()").to_vec(), 200_000).await.status,
        VmStatus::Success(vec![0u8; 32]),
        "cancel() must zero writable timer storage slot"
    );
    // Cancelling again is a safe no-op returning false
    let r_cancel2 = call(4, 12_000, 10, fip4_selector("cancelTimer()").to_vec(), 500_000).await;
    assert_eq!(r_cancel2.status, VmStatus::Success(vec![0]));
    assert_eq!(r_cancel2.deferred_cancelled_fort, 0);

    // 4. Re-start, execute due deferred cycle -> cycles == 1 and re-scheduled timer stays active!
    let r_start2 = call(5, 20_000, 11, fip4_selector("start()").to_vec(), 1_000_000).await;
    assert!(r_start2.status.is_success());
    provider.commit_batch(r_start2.write_batch.unwrap()).unwrap();
    let entry1 = provider.list_pending_deferred(None, 10).unwrap().remove(0);
    let d1 = vm
        .execute_deferred_entry(
            &entry1,
            6,
            20_000 + 3_600_000,
            StateSnapshot::from_provider(provider.clone()),
        )
        .await
        .unwrap();
    assert!(d1.body_succeeded, "recurring body failed: {:?}", d1.revert_reason);
    let mut b1 = d1.write_batch.unwrap();
    b1.deferred_updates.insert(entry1.key(), None);
    provider.commit_batch(b1).unwrap();
    assert_eq!(
        call(6, 20_000 + 3_600_000, 12, fip4_selector("cycles()").to_vec(), 200_000).await.status,
        VmStatus::Success(1u64.to_le_bytes().to_vec())
    );
    assert_eq!(
        call(6, 20_000 + 3_600_000, 13, fip4_selector("isActive()").to_vec(), 200_000).await.status,
        VmStatus::Success(vec![1]),
        "re-scheduled recurring timer must evaluate true"
    );

    // 5. Pause -> next firing discards via guard -> _timer evaluates FALSE even though storage still holds old id!
    let r_pause = call(7, 20_000 + 3_600_001, 14, bool_call("setPaused(bool)", true), 200_000).await;
    assert!(r_pause.status.is_success());
    provider.commit_batch(r_pause.write_batch.unwrap()).unwrap();
    let entry2 = provider.list_pending_deferred(None, 10).unwrap().remove(0);
    let d2 = vm
        .execute_deferred_entry(
            &entry2,
            8,
            20_000 + 7_200_000,
            StateSnapshot::from_provider(provider.clone()),
        )
        .await
        .unwrap();
    assert!(!d2.guard_passed);
    let mut b2 = StateWriteBatch::default();
    b2.deferred_updates.insert(entry2.key(), None);
    provider.commit_batch(b2).unwrap();
    assert_eq!(
        call(8, 20_000 + 7_200_000, 15, fip4_selector("isActive()").to_vec(), 200_000).await.status,
        VmStatus::Success(vec![0]),
        "discarded (guard-false) timer must evaluate to false"
    );

    // 6. Fired OUT-OF-GAS timer -> storage still holds non-zero defer_id, yet `if (_timer)` MUST be FALSE!
    let r_oog_sched = call(9, 8_000_000, 16, fip4_selector("scheduleOog()").to_vec(), 1_000_000).await;
    assert!(r_oog_sched.status.is_success(), "scheduleOog failed: {:?}", r_oog_sched.status);
    provider.commit_batch(r_oog_sched.write_batch.unwrap()).unwrap();
    assert_eq!(
        call(9, 8_000_000, 17, fip4_selector("isActive()").to_vec(), 200_000).await.status,
        VmStatus::Success(vec![1])
    );
    let oog_entry = provider.list_pending_deferred(None, 10).unwrap().remove(0);
    let d_oog = vm
        .execute_deferred_entry(
            &oog_entry,
            10,
            8_005_000,
            StateSnapshot::from_provider(provider.clone()),
        )
        .await
        .unwrap();
    assert!(!d_oog.body_succeeded, "tight-gas loop MUST fail out of gas");
    let mut b_oog = StateWriteBatch::default();
    b_oog.deferred_updates.insert(oog_entry.key(), None);
    provider.commit_batch(b_oog).unwrap();
    // Storage still has non-zero handle, yet live consensus truthiness is FALSE!
    assert_ne!(
        call(10, 8_005_000, 18, fip4_selector("currentId()").to_vec(), 200_000).await.status,
        VmStatus::Success(vec![0u8; 32])
    );
    assert_eq!(
        call(10, 8_005_000, 19, fip4_selector("isActive()").to_vec(), 200_000).await.status,
        VmStatus::Success(vec![0]),
        "OOG-fired timer MUST evaluate to false!"
    );
    assert_eq!(
        call(10, 8_005_000, 20, fip4_selector("statusCode()").to_vec(), 200_000).await.status,
        VmStatus::Success(0u64.to_le_bytes().to_vec())
    );
    // Cancelling an already-fired OOG timer is a clean no-op returning false and zeroes stale storage!
    let r_oog_cancel = call(10, 8_005_000, 27, fip4_selector("cancelTimer()").to_vec(), 200_000).await;
    assert_eq!(r_oog_cancel.status, VmStatus::Success(vec![0]));
    assert_eq!(r_oog_cancel.deferred_cancelled_fort, 0);
    provider.commit_batch(r_oog_cancel.write_batch.unwrap()).unwrap();
    assert_eq!(
        call(10, 8_005_000, 28, fip4_selector("currentId()").to_vec(), 200_000).await.status,
        VmStatus::Success(vec![0u8; 32])
    );

    // 7. Fired REVERTING timer -> MUST also evaluate to FALSE, allowing immediate restart!
    let r_rev_sched = call(11, 8_010_000, 21, fip4_selector("scheduleReverting()").to_vec(), 1_000_000).await;
    assert!(r_rev_sched.status.is_success());
    provider.commit_batch(r_rev_sched.write_batch.unwrap()).unwrap();
    let rev_entry = provider.list_pending_deferred(None, 10).unwrap().remove(0);
    let d_rev = vm
        .execute_deferred_entry(
            &rev_entry,
            12,
            8_015_000,
            StateSnapshot::from_provider(provider.clone()),
        )
        .await
        .unwrap();
    assert!(!d_rev.body_succeeded);
    let mut b_rev = StateWriteBatch::default();
    b_rev.deferred_updates.insert(rev_entry.key(), None);
    provider.commit_batch(b_rev).unwrap();
    assert_eq!(
        call(12, 8_015_000, 22, fip4_selector("isActive()").to_vec(), 200_000).await.status,
        VmStatus::Success(vec![0]),
        "reverted-fired timer MUST evaluate to false!"
    );

    // 8. Inline defer -> runs immediately, returns zero handle, evaluates to FALSE!
    let r_inl = call(13, 8_020_000, 23, fip4_selector("scheduleInline()").to_vec(), 500_000).await;
    assert!(r_inl.status.is_success());
    provider.commit_batch(r_inl.write_batch.unwrap()).unwrap();
    assert_eq!(
        call(13, 8_020_000, 24, fip4_selector("isActive()").to_vec(), 200_000).await.status,
        VmStatus::Success(vec![0]),
        "inline-executed defer timer MUST evaluate to false"
    );
    assert_eq!(
        call(13, 8_020_000, 25, fip4_selector("cycles()").to_vec(), 200_000).await.status,
        VmStatus::Success(11u64.to_le_bytes().to_vec())
    );
}

#[tokio::test]
async fn fip117_timers_in_mappings_structs_arrays_locals_guards_and_cross_contract_isolation() {
    let compiled = compile_for(RICH_TIMERS_CONTRACT, Some("RichTimers"), StorageTarget::Slots)
        .expect("RichTimers (mappings, structs, arrays, locals, guards) must compile cleanly");

    // Verify auto-generated public timer getter ABI signatures return `bool` (live pending status)!
    let abi_outs = |name: &str| -> Vec<String> {
        compiled
            .abi
            .entries
            .iter()
            .find(|e| e.name == name)
            .map(|e| e.outputs.iter().map(|o| o.ty.clone()).collect())
            .unwrap_or_default()
    };
    assert_eq!(abi_outs("timers"), vec!["bool"], "mapping(tag32 => timer) public timers must return bool");
    assert_eq!(abi_outs("singleTimer"), vec!["bool"], "timer public singleTimer must return bool");
    assert_eq!(abi_outs("arr"), vec!["bool"], "timer[] public arr getter must return bool");
    assert_eq!(abi_outs("fixedTimers"), vec!["bool"], "timer[2] public fixedTimers getter must return bool");
    assert_eq!(abi_outs("mainJob"), vec!["(bool,u64)"], "Job public mainJob getter must return (bool,u64)");
    assert_eq!(abi_outs("jobs"), vec!["(bool,u64)"], "mapping(tag32 => Job) public jobs getter must return (bool,u64)");

    let vm = FortVm::with_v15_defaults().unwrap().with_chain_id(4314);
    let prepared = vm.prepare_contract(&compiled.component_wasm).unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let addr_a = Address([0xA1; 32]);
    let addr_b = Address([0xB2; 32]);
    let alice = [0x11u8; 32];
    let bob = [0x22u8; 32];
    {
        let mut init_batch = StateWriteBatch::default();
        init_batch
            .code
            .insert(prepared.code_hash, prepared.component_bytes.clone());
        for a in [addr_a, addr_b] {
            init_batch.accounts.insert(
                a,
                Account {
                    nonce: 0,
                    balance: 0,
                    code_hash: Some(prepared.code_hash),
                    storage_root: [0; 32],
                },
            );
        }
        provider.commit_batch(init_batch).unwrap();
    }

    let exec = |target: Address, caller: [u8; 32], h: u64, ts: u64, tb: u8, payload: Vec<u8>, gas: u64| {
        let vm = vm.clone();
        let prepared = prepared.clone();
        let provider = provider.clone();
        async move {
            let mut c = ctx(target, h, ts, tb);
            c.caller_tag = caller;
            vm.execute_contract(
                prepared.code_hash,
                &prepared.component_bytes,
                c,
                payload,
                gas,
                StateSnapshot::from_provider(provider),
                AccessScope::Unrestricted,
                0,
            )
            .await
            .unwrap()
        }
    };

    // 1. mapping(tag32 => timer) _timers: Alice and Bob have independent timers!
    let r = exec(addr_a, alice, 1, 10_000, 1, u64_call("scheduleForSender(u64)", 5_000), 1_000_000).await;
    assert!(r.status.is_success(), "scheduleForSender alice failed: {:?}", r.status);
    provider.commit_batch(r.write_batch.unwrap()).unwrap();
    // Duplicate fails with require(!_timers[msg.sender])
    let r_dup = exec(addr_a, alice, 1, 10_000, 2, u64_call("scheduleForSender(u64)", 5_000), 1_000_000).await;
    assert_eq!(r_dup.status, VmStatus::Reverted("sender timer active".into()));
    // Bob is still inactive & can schedule! Test BOTH explicit helper AND auto-generated `timers(tag32) -> bool` view!
    let mut pub_timers_alice = fip4_selector("timers(tag32)").to_vec();
    pub_timers_alice.extend_from_slice(&alice);
    let mut pub_timers_bob = fip4_selector("timers(tag32)").to_vec();
    pub_timers_bob.extend_from_slice(&bob);
    assert_eq!(exec(addr_a, alice, 1, 10_000, 3, pub_timers_alice.clone(), 200_000).await.status, VmStatus::Success(vec![1]));
    assert_eq!(exec(addr_a, bob, 1, 10_000, 4, pub_timers_bob.clone(), 200_000).await.status, VmStatus::Success(vec![0]));
    // Test `timer public singleTimer;` auto-generated view `singleTimer() -> bool`!
    assert_eq!(exec(addr_a, alice, 1, 10_000, 41, fip4_selector("singleTimer()").to_vec(), 200_000).await.status, VmStatus::Success(vec![0]));
    let r_st = exec(addr_a, alice, 1, 10_000, 42, u64_call("scheduleSingle(u64)", 5_000), 1_000_000).await;
    assert!(r_st.status.is_success());
    provider.commit_batch(r_st.write_batch.unwrap()).unwrap();
    assert_eq!(exec(addr_a, alice, 1, 10_000, 43, fip4_selector("singleTimer()").to_vec(), 200_000).await.status, VmStatus::Success(vec![1]));
    let r_cst = exec(addr_a, alice, 1, 10_000, 44, fip4_selector("cancelSingle()").to_vec(), 500_000).await;
    assert_eq!(r_cst.status, VmStatus::Success(vec![1]));
    provider.commit_batch(r_cst.write_batch.unwrap()).unwrap();
    assert_eq!(exec(addr_a, alice, 1, 10_000, 45, fip4_selector("singleTimer()").to_vec(), 200_000).await.status, VmStatus::Success(vec![0]));
    let mut chk_alice = fip4_selector("isSenderActive(tag32)").to_vec();
    chk_alice.extend_from_slice(&alice);
    let mut chk_bob = fip4_selector("isSenderActive(tag32)").to_vec();
    chk_bob.extend_from_slice(&bob);
    assert_eq!(exec(addr_a, alice, 1, 10_000, 3, chk_alice.clone(), 200_000).await.status, VmStatus::Success(vec![1]));
    assert_eq!(exec(addr_a, bob, 1, 10_000, 4, chk_bob.clone(), 200_000).await.status, VmStatus::Success(vec![0]));
    let r_bob = exec(addr_a, bob, 1, 10_000, 5, u64_call("scheduleForSender(u64)", 5_000), 1_000_000).await;
    assert!(r_bob.status.is_success());
    provider.commit_batch(r_bob.write_batch.unwrap()).unwrap();
    assert_eq!(provider.deferred_total_pending().unwrap(), 2);
    // Cancel Alice only -> Bob remains active!
    let r_ca = exec(addr_a, alice, 2, 11_000, 6, fip4_selector("cancelForSender()").to_vec(), 500_000).await;
    assert_eq!(r_ca.status, VmStatus::Success(vec![1]));
    provider.commit_batch(r_ca.write_batch.unwrap()).unwrap();
    assert_eq!(exec(addr_a, alice, 2, 11_000, 7, pub_timers_alice, 200_000).await.status, VmStatus::Success(vec![0]));
    assert_eq!(exec(addr_a, bob, 2, 11_000, 8, pub_timers_bob, 200_000).await.status, VmStatus::Success(vec![1]));
    assert_eq!(exec(addr_a, alice, 2, 11_000, 7, chk_alice, 200_000).await.status, VmStatus::Success(vec![0]));
    assert_eq!(exec(addr_a, bob, 2, 11_000, 8, chk_bob, 200_000).await.status, VmStatus::Success(vec![1]));

    // 2. struct Job { timer t; uint64 runs; } in state (`mainJob`) + transactional rollback + cross-contract isolation!
    let r_mj = exec(addr_a, alice, 3, 12_000, 9, u64_call("scheduleMainJob(u64)", 5_000), 1_000_000).await;
    assert!(r_mj.status.is_success(), "scheduleMainJob failed: {:?}", r_mj.status);
    provider.commit_batch(r_mj.write_batch.unwrap()).unwrap();
    assert_eq!(exec(addr_a, alice, 3, 12_000, 10, fip4_selector("mainJobActive()").to_vec(), 200_000).await.status, VmStatus::Success(vec![1]));
    // Auto-generated `mainJob()` returns `(bool, u64)` -> `[1, 0,0,0,0,0,0,0,0]`!
    let mut exp_mj = vec![1u8];
    exp_mj.extend_from_slice(&0u64.to_le_bytes());
    assert_eq!(exec(addr_a, alice, 3, 12_000, 46, fip4_selector("mainJob()").to_vec(), 200_000).await.status, VmStatus::Success(exp_mj));
    // Rollback on revert must preserve mainJob.t!
    let r_rb = exec(addr_a, alice, 3, 12_000, 11, fip4_selector("cancelThenRevert()").to_vec(), 500_000).await;
    assert_eq!(r_rb.status, VmStatus::Reverted("force rollback".into()));
    assert_eq!(exec(addr_a, alice, 3, 12_000, 12, fip4_selector("mainJobActive()").to_vec(), 200_000).await.status, VmStatus::Success(vec![1]));

    // Cross-contract security: addr_b MUST NOT cancel addr_a's timer AND checkForeignActive MUST return false!
    let a_entry = provider
        .list_pending_deferred(Some(&addr_a), 10)
        .unwrap()
        .into_iter()
        .last()
        .unwrap();
    let mut foreign_chk = fip4_selector("checkForeignActive(bytes32)").to_vec();
    foreign_chk.extend_from_slice(&a_entry.defer_id);
    assert_eq!(
        exec(addr_b, alice, 3, 12_000, 13, foreign_chk, 200_000).await.status,
        VmStatus::Success(vec![0]),
        "foreign contract MUST see false for another contract's defer_id"
    );
    // Cross-contract security: addr_b.cancel() on addr_a's timer MUST no-op (return false, NEVER revert)
    // and leave addr_a's pending timer 100% untouched; checkForeignActive MUST also return false!
    let mut foreign_cancel = fip4_selector("tryCancelForeign(bytes32)").to_vec();
    foreign_cancel.extend_from_slice(&a_entry.defer_id);
    let r_fc = exec(addr_b, alice, 3, 12_000, 14, foreign_cancel, 500_000).await;
    assert_eq!(
        r_fc.status,
        VmStatus::Success(vec![0]),
        "foreign contract timer.cancel() must never revert and must no-op returning false"
    );
    assert_eq!(r_fc.deferred_cancelled_fort, 0);
    assert_eq!(
        exec(addr_a, alice, 3, 12_000, 49, fip4_selector("mainJobActive()").to_vec(), 200_000).await.status,
        VmStatus::Success(vec![1]),
        "addr_a's timer must remain active after foreign cancel attempt"
    );

    // 3. Guard using timer truthiness `defer(...) if (!mainJob.t)`: while mainJob is active, guard returns false!
    let r_g = exec(addr_a, alice, 3, 12_000, 15, u64_call("scheduleGuardedByMainJob(u64)", 3_000), 1_000_000).await;
    assert!(r_g.status.is_success());
    provider.commit_batch(r_g.write_batch.unwrap()).unwrap();
    let g_entry = provider
        .list_pending_deferred(Some(&addr_a), 10)
        .unwrap()
        .into_iter()
        .find(|e| e.scheduled_timestamp_ms == 15_000 && e.guard_opcode.is_some())
        .unwrap();
    let dg = vm
        .execute_deferred_entry(&g_entry, 4, 15_000, StateSnapshot::from_provider(provider.clone()))
        .await
        .unwrap();
    assert!(!dg.guard_passed, "guard `if (!mainJob.t)` must return false while mainJob.t is pending");
    // Cancel mainJob -> now `if (!mainJob.t)` passes!
    let r_cmj = exec(addr_a, alice, 4, 15_000, 16, fip4_selector("cancelMainJob()").to_vec(), 500_000).await;
    assert_eq!(r_cmj.status, VmStatus::Success(vec![1]));
    provider.commit_batch(r_cmj.write_batch.unwrap()).unwrap();
    let dg2 = vm
        .execute_deferred_entry(&g_entry, 5, 15_000, StateSnapshot::from_provider(provider.clone()))
        .await
        .unwrap();
    assert!(dg2.guard_passed && dg2.body_succeeded, "guard `if (!mainJob.t)` must pass after mainJob cancelled");
    let mut bg = dg2.write_batch.unwrap();
    bg.deferred_updates.insert(g_entry.key(), None);
    provider.commit_batch(bg).unwrap();
    assert_eq!(
        exec(addr_a, alice, 5, 15_000, 17, fip4_selector("guardFires()").to_vec(), 200_000).await.status,
        VmStatus::Success(1u64.to_le_bytes().to_vec())
    );

    // 4. mapping(tag32 => Job) _jobs
    let r_uj = exec(addr_a, alice, 6, 20_000, 18, u64_call("scheduleUserJob(u64)", 5_000), 1_000_000).await;
    assert!(r_uj.status.is_success(), "scheduleUserJob failed: {:?}", r_uj.status);
    provider.commit_batch(r_uj.write_batch.unwrap()).unwrap();
    let mut uja = fip4_selector("userJobActive(tag32)").to_vec();
    uja.extend_from_slice(&alice);
    assert_eq!(exec(addr_a, alice, 6, 20_000, 19, uja.clone(), 200_000).await.status, VmStatus::Success(vec![1]));
    let r_cuj = exec(addr_a, alice, 6, 20_000, 20, fip4_selector("cancelUserJob()").to_vec(), 500_000).await;
    assert_eq!(r_cuj.status, VmStatus::Success(vec![1]));
    provider.commit_batch(r_cuj.write_batch.unwrap()).unwrap();
    assert_eq!(exec(addr_a, alice, 6, 20_000, 21, uja, 200_000).await.status, VmStatus::Success(vec![0]));

    // 5. Dynamic array `timer[] _arr` + fixed array `timer[2] _fixed` + local `Job memory j` (same-tx schedule + cancel!)
    let r_arr = exec(addr_a, alice, 7, 25_000, 22, u64_call("pushAndScheduleArr(u64)", 5_000), 1_000_000).await;
    assert_eq!(r_arr.status, VmStatus::Success(0u64.to_le_bytes().to_vec()));
    provider.commit_batch(r_arr.write_batch.unwrap()).unwrap();
    let mut pub_arr0 = fip4_selector("arr(uint256)").to_vec();
    pub_arr0.extend_from_slice(&u256_le(0));
    assert_eq!(exec(addr_a, alice, 7, 25_000, 47, pub_arr0.clone(), 200_000).await.status, VmStatus::Success(vec![1]));
    assert_eq!(exec(addr_a, alice, 7, 25_000, 23, u64_call("arrActive(u64)", 0), 200_000).await.status, VmStatus::Success(vec![1]));
    let r_carr = exec(addr_a, alice, 7, 25_000, 24, u64_call("cancelArr(u64)", 0), 500_000).await;
    assert_eq!(r_carr.status, VmStatus::Success(vec![1]));
    provider.commit_batch(r_carr.write_batch.unwrap()).unwrap();
    assert_eq!(exec(addr_a, alice, 7, 25_000, 48, pub_arr0, 200_000).await.status, VmStatus::Success(vec![0]));
    assert_eq!(exec(addr_a, alice, 7, 25_000, 25, u64_call("arrActive(u64)", 0), 200_000).await.status, VmStatus::Success(vec![0]));

    let mut sf_pl = fip4_selector("scheduleFixed(u64,u64)").to_vec();
    sf_pl.extend_from_slice(&1u64.to_le_bytes());
    sf_pl.extend_from_slice(&5_000u64.to_le_bytes());
    let r_fix = exec(addr_a, alice, 8, 30_000, 26, sf_pl, 1_000_000).await;
    assert!(r_fix.status.is_success());
    provider.commit_batch(r_fix.write_batch.unwrap()).unwrap();
    assert_eq!(exec(addr_a, alice, 8, 30_000, 27, u64_call("fixedActive(u64)", 1), 200_000).await.status, VmStatus::Success(vec![1]));
    let r_cfix = exec(addr_a, alice, 8, 30_000, 28, u64_call("cancelFixed(u64)", 1), 500_000).await;
    assert_eq!(r_cfix.status, VmStatus::Success(vec![1]));
    provider.commit_batch(r_cfix.write_batch.unwrap()).unwrap();
    assert_eq!(exec(addr_a, alice, 8, 30_000, 29, u64_call("fixedActive(u64)", 1), 200_000).await.status, VmStatus::Success(vec![0]));

    let r_loc = exec(addr_a, alice, 9, 35_000, 30, u64_call("testLocalStructTimer(u64)", 5_000), 1_000_000).await;
    assert_eq!(r_loc.status, VmStatus::Success(vec![1]), "local struct timer test failed: {:?}", r_loc.status);
    assert_eq!(r_loc.scheduled_deferred_count, 0, "same-tx scheduled+cancelled entry must not remain scheduled");
    assert_eq!(r_loc.deferred_wallet_prepaid_fort, 0, "same-tx scheduled+cancelled entry must burn via normal fee, not escrow");
}

#[tokio::test]
async fn fip117_v16_live_node_timer_cancel_phase0_receipts_and_fip104_conservation() {
    use fort_crypto::{
        compute_value_commitment, random_bytes, EncryptedNote, LocalKeypairSigner, PqKeypair,
        ShieldedWallet, SigAlg, SpendWitness, StarkShieldedEngine, NATIVE_FORT_ASSET_ID,
    };
    use fort_node::{
        bft::{BftVote, BftVoteType, QuorumCertificate},
        rpc::{start_rpc_server, RpcQueueConfig},
        types::{default_genesis_hash, ShieldedTxBody, TxBody, TxEnvelope, TxKind, TxWitness},
        upgrade::ProtocolSchedule,
        FortNode, NodeConfig,
    };

    let compiled = compile_for(
        AUTONOMOUS_REBALANCER_TIMER,
        Some("AutonomousRebalancer"),
        StorageTarget::Slots,
    )
    .expect("compile AutonomousRebalancer");

    let chain_id = 431499u64;
    let val_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let mut cfg = NodeConfig::devnet_default().unwrap();
    cfg.chain_id = chain_id;
    cfg.genesis_hash = default_genesis_hash(chain_id);
    cfg.validator_key = val_kp.clone();
    cfg.trusted_validators = vec![val_kp.address()];
    cfg.protocol_schedule = ProtocolSchedule::v16_089_genesis();
    let node = FortNode::new(
        cfg,
        Arc::new(MemoryStateProvider::new()),
        FortVm::with_v16_defaults().unwrap().with_chain_id(chain_id),
    );

    let wallet = ShieldedWallet::generate().unwrap();
    let pay_addr = wallet.payment_address();
    let fort_unit = 1_000_000_000_000_000u128; // 1 FORT
    node.mint_genesis_shielded_note_deterministic(
        &pay_addr,
        1_000 * fort_unit,
        b"v16-timer-faucet",
        &[0x33; 32],
        [0x44; 32],
    )
    .unwrap();

    let commit_block_at = |height: u64, ts: u64| {
        let node = node.clone();
        let val_kp = val_kp.clone();
        async move {
            let staged = node.build_block_proposal(0, ts, None, vec![]).await.unwrap();
            let block = staged.block.clone();
            let comm_root = staged.block.header.committee_root;
            let profile = node.active_protocol_params(height).consensus_profile_digest();
            let signer = LocalKeypairSigner::new(val_kp);
            let vote = BftVote::sign_with_signer(
                chain_id,
                node.genesis_hash(),
                staged.block.header.protocol_version,
                comm_root,
                Some(profile),
                height,
                0,
                BftVoteType::Commit,
                staged.block.header.block_hash(),
                staged.block.header.timestamp_ms,
                staged.roots,
                staged.manifest_hash,
                None,
                &signer,
            )
            .unwrap();
            node.commit_finalized_block(staged, QuorumCertificate::from_votes(&[vote]).unwrap())
                .await
                .unwrap();
            block
        }
    };

    let send_shielded = |target: Option<Address>, payload: Vec<u8>, gas_limit: u64, fee: u128| {
        let node = node.clone();
        let wallet = wallet.clone();
        async move {
            let notes = node.list_notes(0, 1000).unwrap();
            let mut chosen = None;
            for rec in notes.iter().rev() {
                if let Some(n) = wallet.try_open_note(&rec.commitment, &rec.encrypted_note) {
                    let nf = wallet.nullifier_for(&n);
                    if n.asset_id == NATIVE_FORT_ASSET_ID
                        && n.value >= fee
                        && !node.provider().has_nullifier(&nf).unwrap()
                    {
                        chosen = Some((rec.leaf_index, n, nf));
                        break;
                    }
                }
            }
            let (leaf_idx, spend_note, nf0) = chosen.expect("unspent shielded note");
            let path0 = node.provider().note_merkle_path(leaf_idx).unwrap().unwrap();
            let anchor_root = path0.compute_root(&spend_note.commitment());
            let change_val = spend_note.value - fee;
            let (change_note, enc_change) = EncryptedNote::seal(
                &wallet.payment_address(),
                change_val,
                NATIVE_FORT_ASSET_ID,
                b"change",
            )
            .unwrap();
            let (dummy_note, enc_dummy) = EncryptedNote::seal_decoy().unwrap();
            let (dummy_w, dummy_nf) = wallet.dummy_spend().unwrap();
            let val_blinding = random_bytes::<32>().unwrap();
            let val_cm = compute_value_commitment(0, &val_blinding);
            let caller_tag = target
                .map(|a| wallet.derive_caller_tag(&a, None))
                .unwrap_or_else(|| wallet.derive_caller_tag(&Address::ZERO, None));
            let body = TxBody {
                chain_id,
                gas_limit,
                gas_price: 1,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::Shielded(ShieldedTxBody {
                    anchor_root,
                    nullifiers: vec![nf0, dummy_nf],
                    output_commitments: vec![change_note.commitment(), dummy_note.commitment()],
                    encrypted_notes: vec![enc_change, enc_dummy],
                    fee,
                    attached_value_commitment: val_cm,
                    disclosed_value: None,
                    has_mode_b_deposit: false,
                    caller_tag,
                    target_contract: target,
                    deploy_salt: if target.is_none() { Some([0x01; 32]) } else { None },
                    payload,
                    fee_sponsor: None,
                }),
            };
            let proto_ver = node
                .active_protocol_params(node.latest_height() + 1)
                .protocol_version;
            let pub_inputs = body
                .shielded_public_inputs_for_protocol(node.genesis_hash(), proto_ver)
                .expect("public inputs");
            let proof = StarkShieldedEngine::prove_for_protocol(
                &wallet,
                &[SpendWitness::real(spend_note, path0), dummy_w],
                &[change_note, dummy_note],
                0,
                &val_blinding,
                None,
                &pub_inputs,
                proto_ver,
            )
            .unwrap();
            node.submit_tx(TxEnvelope {
                body,
                witness: TxWitness::Shielded(proof),
            })
            .unwrap();
        }
    };

    // 1. Deploy AutonomousRebalancer on live Protocol V16 node
    send_shielded(None, compiled.solid_bytes.clone(), 4_000_000, 100_000_000_000_000).await;
    let b1 = commit_block_at(1, 100_000).await;
    assert!(b1.receipts[0].success, "deploy failed: {:?}", b1.receipts[0]);
    let contract = b1.receipts[0].deployed_contract.expect("deployed AutonomousRebalancer");

    // 2. Call start() -> schedules timer (+1h, 300k gas)
    send_shielded(
        Some(contract),
        fip4_selector("start()").to_vec(),
        1_500_000,
        10_000_000_000_000,
    )
    .await;
    let b2 = commit_block_at(2, 101_000).await;
    assert!(b2.receipts[0].success, "start() failed: {}", b2.receipts[0].status);
    assert_eq!(node.provider().deferred_total_pending().unwrap(), 1);
    let ext2 = node.provider().get_supply_ext().unwrap();
    assert_eq!(ext2.deferred_escrow_total, 300_000 * DEFERRED_FEE_PER_FUEL);
    node.supply_snapshot()
        .verify_invariants_for_chain_with_ext(chain_id, &ext2)
        .expect("FIP-104 invariant after scheduling timer");

    // 3. Call cancelTimer() -> removes timer, 100% burns prepaid_fort, preserves FIP-104 conservation!
    send_shielded(
        Some(contract),
        fip4_selector("cancelTimer()").to_vec(),
        1_000_000,
        10_000_000_000_000,
    )
    .await;
    let b3 = commit_block_at(3, 102_000).await;
    assert!(b3.receipts[0].success, "cancelTimer() failed: {}", b3.receipts[0].status);
    assert_eq!(b3.receipts[0].output, vec![1]);
    assert_eq!(node.provider().deferred_total_pending().unwrap(), 0);
    let ext3 = node.provider().get_supply_ext().unwrap();
    assert_eq!(ext3.deferred_escrow_total, 0, "cancelled escrow must be released & burned");
    assert_eq!(
        node.provider()
            .get_custody_state(&contract)
            .unwrap()
            .map_or(0, |c| c.custody_balance),
        0,
        "cancelled wallet prepaid gas must NEVER enter contract custody"
    );
    node.supply_snapshot()
        .verify_invariants_for_chain_with_ext(chain_id, &ext3)
        .expect("FIP-104 invariant after cancelling timer (100% burn)");

    // 4. Schedule again & execute Phase 0 after +1h -> verify CONSENSUS-011 RPC `/deferred/{id}` & `/block/{h}/receipts`!
    send_shielded(
        Some(contract),
        fip4_selector("start()").to_vec(),
        1_500_000,
        10_000_000_000_000,
    )
    .await;
    let b4 = commit_block_at(4, 103_000).await;
    assert!(b4.receipts[0].success);
    let sched_entry = node.provider().list_pending_deferred(None, 10).unwrap().remove(0);

    let _b5 = commit_block_at(5, 103_000 + 3_600_000 + 1_000).await;
    let p0_rcpts = node.provider().get_deferred_receipts_for_height(5).unwrap();
    assert_eq!(p0_rcpts.len(), 1, "CONSENSUS-011: Phase 0 receipt must be persisted at height 5");
    assert_eq!(p0_rcpts[0].defer_id, sched_entry.defer_id);
    let ext5 = node.provider().get_supply_ext().unwrap();
    node.supply_snapshot()
        .verify_invariants_for_chain_with_ext(chain_id, &ext5)
        .expect("FIP-104 invariant after Phase 0 execution");

    // Verify RPC /deferred/{defer_id} returns the persisted Phase 0 receipt!
    let rpc_srv = start_rpc_server(
        node.clone(),
        "127.0.0.1:0".parse().unwrap(),
        RpcQueueConfig::default(),
    )
    .await
    .unwrap();
    let rpc_addr = rpc_srv.local_addr();
    let id_hex = hex::encode(sched_entry.defer_id);
    let raw_http = {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut s = tokio::net::TcpStream::connect(rpc_addr).await.unwrap();
        let req = format!(
            "GET /deferred/{id_hex} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        String::from_utf8_lossy(&out).to_string()
    };
    assert!(raw_http.starts_with("HTTP/1.1 200"), "unexpected /deferred HTTP response: {raw_http}");
    let body_json = raw_http.split("\r\n\r\n").nth(1).unwrap_or("");
    let body: serde_json::Value = serde_json::from_str(body_json).unwrap();
    assert_eq!(body["status"].as_str(), Some("executed"));
    assert_eq!(body["defer_id"].as_str(), Some(id_hex.as_str()));
    assert_eq!(body["executed_height"].as_u64(), Some(5));
}

#[tokio::test]
async fn fip117_user_mapping_timer_autonomous_rebalancer_end_to_end() {
    const SRC: &str = r#"
pragma forlica ^0.8.0;

contract AutonomousRebalancer {
    bool public paused;
    uint64 public cycles;
    mapping(tag32 => timer) public timers;

    function start(tag32 _address) external {
        require(!timers[_address], "timer already set");
        _scheduleNext(_address);
    }

    function setPaused(bool p) external {
        this.paused = p;
    }

    function _scheduleNext(address _address) internal {
        timers[_address] = defer(block.timestamp + 1 hours, 300000) if (!this.paused) {
            this.cycles += 1;
            _rebalance(_address);
            _scheduleNext(_address);
        }
    }

    function _rebalance(address tag32) internal {
        // Autonomous contract logic funded by the contract's own FIP-115 free custody
    }
}
"#;
    let compiled = compile_for(SRC, Some("AutonomousRebalancer"), StorageTarget::Slots)
        .expect("verbatim user AutonomousRebalancer mapping(tag32 => timer) public timers must compile");
    let vm = FortVm::with_v15_defaults().unwrap().with_chain_id(4314);
    let prepared = vm.prepare_contract(&compiled.component_wasm).unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let contract_addr = Address([0x55; 32]);
    let initial_custody: u128 = 5_000_000 * DEFERRED_FEE_PER_FUEL;
    {
        let mut init_batch = StateWriteBatch::default();
        init_batch.code.insert(prepared.code_hash, prepared.component_bytes.clone());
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

    let target_a = [0xAAu8; 32];
    let target_b = [0xBBu8; 32];
    let call_addr = |sig: &str, a: [u8; 32]| {
        let mut p = fip4_selector(sig).to_vec();
        p.extend_from_slice(&a);
        p
    };

    // start(target_a) succeeds -> timers(target_a) == true, timers(target_b) == false
    let r1 = vm
        .execute_contract(
            prepared.code_hash,
            &prepared.component_bytes,
            ctx(contract_addr, 1, 10_000, 1),
            call_addr("start(tag32)", target_a),
            1_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert!(r1.status.is_success(), "start(target_a) failed: {:?}", r1.status);
    provider.commit_batch(r1.write_batch.unwrap()).unwrap();

    let ta = vm
        .execute_contract(
            prepared.code_hash,
            &prepared.component_bytes,
            ctx(contract_addr, 1, 10_000, 2),
            call_addr("timers(tag32)", target_a),
            200_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert_eq!(ta.status, VmStatus::Success(vec![1]));

    let tb = vm
        .execute_contract(
            prepared.code_hash,
            &prepared.component_bytes,
            ctx(contract_addr, 1, 10_000, 3),
            call_addr("timers(tag32)", target_b),
            200_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert_eq!(tb.status, VmStatus::Success(vec![0]));

    // Duplicate start(target_a) reverts with "timer already set"
    let r_dup = vm
        .execute_contract(
            prepared.code_hash,
            &prepared.component_bytes,
            ctx(contract_addr, 1, 10_000, 4),
            call_addr("start(tag32)", target_a),
            1_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert_eq!(r_dup.status, VmStatus::Reverted("timer already set".into()));

    // Phase 0 fires -> cycles == 1 and timers(target_a) reschedules & stays true!
    let e1 = provider.list_pending_deferred(None, 10).unwrap().remove(0);
    let d1 = vm
        .execute_deferred_entry(
            &e1,
            2,
            10_000 + 3_600_000,
            StateSnapshot::from_provider(provider.clone()),
        )
        .await
        .unwrap();
    assert!(d1.body_succeeded, "rebalancer body failed: {:?}", d1.revert_reason);
    let mut b1 = d1.write_batch.unwrap();
    b1.deferred_updates.insert(e1.key(), None);
    provider.commit_batch(b1).unwrap();

    let cyc = vm
        .execute_contract(
            prepared.code_hash,
            &prepared.component_bytes,
            ctx(contract_addr, 2, 10_000 + 3_600_000, 5),
            fip4_selector("cycles()").to_vec(),
            200_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert_eq!(cyc.status, VmStatus::Success(1u64.to_le_bytes().to_vec()));

    let ta2 = vm
        .execute_contract(
            prepared.code_hash,
            &prepared.component_bytes,
            ctx(contract_addr, 2, 10_000 + 3_600_000, 6),
            call_addr("timers(tag32)", target_a),
            200_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert_eq!(ta2.status, VmStatus::Success(vec![1]));
}

/// Pass-3 re-audit regression: `timer == true`, `timer == false`, `timer != false`,
/// ternary `cond ? _timer : true`, and standalone `defer(...) { ... };` with trailing semicolon.
#[tokio::test]
async fn fip117_timer_bool_comparison_and_ternary_coercion() {
    let src = r#"
        pragma forlica ^0.8.0;

        contract TimerBoolCmp {
            timer _t;
            uint64 public fired;

            function schedule() external {
                _t = defer(block.timestamp + 60 seconds, 120000) {
                    this.fired += 1;
                };
            }

            function scheduleStandaloneSemi() external {
                defer(block.timestamp + 120 seconds, 100000) {
                    this.fired += 10;
                };
            }

            function eqTrue() external view returns (bool) {
                return _t == true;
            }

            function eqFalse() external view returns (bool) {
                return _t == false;
            }

            function neqFalse() external view returns (bool) {
                return _t != false;
            }

            function ternaryMix(bool useTimer) external view returns (bool) {
                return useTimer ? _t : true;
            }
        }
    "#;

    let compiled = compile_for(src, Some("TimerBoolCmp"), StorageTarget::Slots)
        .expect("TimerBoolCmp must compile cleanly");
    let vm = FortVm::with_v15_defaults().unwrap().with_chain_id(4314);
    let prepared = vm.prepare_contract(&compiled.solid_bytes).unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let contract_addr = Address([0x66; 32]);
    {
        let mut init_batch = StateWriteBatch::default();
        init_batch
            .code
            .insert(prepared.code_hash, prepared.component_bytes.clone());
        init_batch.accounts.insert(
            contract_addr,
            Account {
                nonce: 0,
                balance: 500_000_000_000_000,
                code_hash: Some(prepared.code_hash),
                storage_root: [0; 32],
            },
        );
        init_batch.custody_updates.insert(
            contract_addr,
            ContractCustodyState {
                custody_balance: 500_000_000_000_000,
                reserved_total: 0,
                active_bucket_count: 0,
            },
        );
        provider.commit_batch(init_batch).unwrap();
    }

    let call_bool = |vm: &FortVm, provider: &Arc<MemoryStateProvider>, payload: Vec<u8>| {
        let code_hash = prepared.code_hash;
        let bytes = prepared.component_bytes.clone();
        let vm_c = vm.clone();
        let prov_c = provider.clone();
        async move {
            let r = vm_c
                .execute_contract(
                    code_hash,
                    &bytes,
                    ctx(contract_addr, 1, 10_000, 1),
                    payload,
                    300_000,
                    StateSnapshot::from_provider(prov_c),
                    AccessScope::Unrestricted,
                    0,
                )
                .await
                .unwrap();
            match r.status {
                VmStatus::Success(b) => b == vec![1],
                other => panic!("unexpected status: {other:?}"),
            }
        }
    };

    // Before scheduling: _t == true is false, _t == false is true, _t != false is false,
    // ternary(false) -> true, ternary(true) -> false.
    assert!(!call_bool(&vm, &provider, fip4_selector("eqTrue()").to_vec()).await);
    assert!(call_bool(&vm, &provider, fip4_selector("eqFalse()").to_vec()).await);
    assert!(!call_bool(&vm, &provider, fip4_selector("neqFalse()").to_vec()).await);
    let mut t_false = fip4_selector("ternaryMix(bool)").to_vec();
    t_false.push(0);
    assert!(call_bool(&vm, &provider, t_false.clone()).await);
    let mut t_true = fip4_selector("ternaryMix(bool)").to_vec();
    t_true.push(1);
    assert!(!call_bool(&vm, &provider, t_true.clone()).await);

    // Schedule -> pending!
    let r_sched = vm
        .execute_contract(
            prepared.code_hash,
            &prepared.component_bytes,
            ctx(contract_addr, 1, 10_000, 2),
            fip4_selector("schedule()").to_vec(),
            600_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert!(r_sched.status.is_success());
    provider.commit_batch(r_sched.write_batch.unwrap()).unwrap();

    assert!(call_bool(&vm, &provider, fip4_selector("eqTrue()").to_vec()).await);
    assert!(!call_bool(&vm, &provider, fip4_selector("eqFalse()").to_vec()).await);
    assert!(call_bool(&vm, &provider, fip4_selector("neqFalse()").to_vec()).await);
    assert!(call_bool(&vm, &provider, t_false.clone()).await);
    assert!(call_bool(&vm, &provider, t_true.clone()).await);

    // Execute deferred entry -> storage STILL holds non-zero defer_id, but live status is false!
    let entry = provider.list_pending_deferred(None, 10).unwrap().remove(0);
    let exec = vm
        .execute_deferred_entry(
            &entry,
            2,
            10_000 + 60_000,
            StateSnapshot::from_provider(provider.clone()),
        )
        .await
        .unwrap();
    assert!(exec.body_succeeded);
    let mut wb = exec.write_batch.unwrap();
    wb.deferred_updates.insert(entry.key(), None);
    provider.commit_batch(wb).unwrap();

    assert!(!call_bool(&vm, &provider, fip4_selector("eqTrue()").to_vec()).await);
    assert!(call_bool(&vm, &provider, fip4_selector("eqFalse()").to_vec()).await);
    assert!(!call_bool(&vm, &provider, fip4_selector("neqFalse()").to_vec()).await);
    assert!(call_bool(&vm, &provider, t_false).await);
    assert!(!call_bool(&vm, &provider, t_true).await);
}

#[tokio::test]
async fn deferred_001_v17_option1_custody_split_and_v2_commitment() {
    use fort_crypto::{PqKeypair, SigAlg};
    use fort_node::{
        fee::LocalFeeMarket,
        scheduler::{execute_block_staged_with_seals, ProposerTipPolicy},
        types::{PublicTxBody, TxBody, TxEnvelope, TxKind},
    };
    use fort_state::DeferredExecution;

    let compiled =
        compile_for(AUTONOMOUS_CONTRACT, Some("AutonomousVault"), StorageTarget::Slots).unwrap();
    let chain_id = 431417u64;
    let genesis_hash = fort_node::types::default_genesis_hash(chain_id);
    let vm_v17 = FortVm::with_v17_defaults().unwrap().with_chain_id(chain_id);
    let vm_v16 = FortVm::with_v16_defaults().unwrap().with_chain_id(chain_id);
    let vm_v15 = FortVm::with_v15_defaults().unwrap().with_chain_id(chain_id);
    let prepared = vm_v17.prepare_contract(&compiled.component_wasm).unwrap();

    // 1. Entry commitment split: pre-V17 (v17_entry=false) preserves legacy v1 hash,
    //    V17 (v17_entry=true) commits v2 tag + `funded_from_custody` bit.
    let legacy_entry = DeferredExecution {
        target_slot: 12,
        seq: 0,
        defer_id: fort_state::derive_defer_id(chain_id, &[0x11; 32], &Address([0xAA; 32]), 0),
        scheduled_timestamp_ms: 12_000,
        effective_contract: Address([0xAA; 32]),
        guard_opcode: None,
        body_opcode: 0x01020304,
        parameters: vec![1, 2, 3],
        gas_limit: 200_000,
        prepaid_fort: 200_000 * DEFERRED_FEE_PER_FUEL,
        scheduled_height: 1,
        funded_from_custody: false,
        v17_entry: false,
    };
    let legacy_also_false_v17 = DeferredExecution {
        v17_entry: true,
        ..legacy_entry.clone()
    };
    let v17_custody_funded = DeferredExecution {
        funded_from_custody: true,
        v17_entry: true,
        ..legacy_entry.clone()
    };
    assert_ne!(
        legacy_entry.entry_commitment(),
        legacy_also_false_v17.entry_commitment(),
        "V17 entries must use v2 domain tag"
    );
    assert_ne!(
        legacy_also_false_v17.entry_commitment(),
        v17_custody_funded.entry_commitment(),
        "V17 v2 commitment must bind `funded_from_custody`"
    );

    // 2. Scheduler V17 Option 1 E2E:
    //    Block 1: wallet calls startRecurring(60_000) -> schedules timer #1 (`funded_from_custody=false`).
    //    Contract holds pre-funded custody for timer #2 (`funded_from_custody=true`) scheduled inside timer #1.
    let provider = Arc::new(MemoryStateProvider::new());
    let sender = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let proposer = Address([0xEE; 32]);
    let contract_addr = Address([0xAA; 32]);
    let initial_custody = 1_000_000u128 * DEFERRED_FEE_PER_FUEL;
    let initial_sender = 100_000_000_000_000_000_000u128;

    let mut init = StateWriteBatch::default();
    init.code
        .insert(prepared.code_hash, prepared.component_bytes.clone());
    init.accounts.insert(
        contract_addr,
        Account {
            nonce: 0,
            balance: initial_custody,
            code_hash: Some(prepared.code_hash),
            storage_root: [0; 32],
        },
    );
    init.custody_updates.insert(
        contract_addr,
        ContractCustodyState {
            custody_balance: initial_custody,
            ..Default::default()
        },
    );
    init.accounts.insert(
        sender.address(),
        Account {
            nonce: 0,
            balance: initial_sender,
            code_hash: None,
            storage_root: [0; 32],
        },
    );
    provider.commit_batch(init).unwrap();

    let fee_market = LocalFeeMarket::from_persisted(DEFERRED_FEE_PER_FUEL, Default::default());
    let sign_tx = |nonce: u64, payload: Vec<u8>, gas_limit: u64| {
        let body = TxBody {
            chain_id,
            gas_limit,
            gas_price: DEFERRED_FEE_PER_FUEL,
            read_set: vec![],
            write_set: vec![],
            kind: TxKind::Public(PublicTxBody {
                sender: Some(sender.address()),
                nonce,
                to: Some(contract_addr),
                value: 0,
                data: payload,
            }),
        };
        TxEnvelope::sign_public(body, &sender).unwrap()
    };

    // Block 1: schedule timer #1 (wallet-funded)
    let tx1 = sign_tx(0, u64_call("startRecurring(u64)", 60_000), 1_500_000);
    let (out1, wb1) = execute_block_staged_with_seals(
        chain_id,
        genesis_hash,
        1,
        10_000,
        proposer,
        &[tx1],
        provider.clone(),
        &vm_v17,
        &fee_market,
        10_000_000,
        true,
        false,
        false,
        1_000,
        false,
        true,
        ProposerTipPolicy::LegacyPublicAccount,
        0,
    )
    .await
    .unwrap();
    assert!(out1.receipts[0].success, "startRecurring failed: {:?}", out1.receipts[0]);
    provider.commit_batch(wb1).unwrap();

    let e1 = provider
        .list_pending_deferred(None, 10)
        .unwrap()
        .into_iter()
        .next()
        .expect("timer #1 scheduled");
    assert!(!e1.funded_from_custody, "wallet tx timer MUST have funded_from_custody=false");
    assert!(e1.v17_entry, "V17 block MUST stamp v17_entry=true");
    let e1_prepaid = e1.prepaid_fort;
    let custody_after_b1 = provider
        .get_custody_state(&contract_addr)
        .unwrap()
        .unwrap()
        .custody_balance;
    assert_eq!(custody_after_b1, initial_custody);

    // Block 2 (at 70_000ms): Phase 0 executes timer #1 (burns 100% of unused e1_prepaid, does NOT credit custody!)
    // AND timer #1 body schedules recurring timer #2 (`funded_from_custody=true`, debits 300k * fee from custody).
    let (out2, wb2) = execute_block_staged_with_seals(
        chain_id,
        genesis_hash,
        2,
        70_000,
        proposer,
        &[],
        provider.clone(),
        &vm_v17,
        &fee_market,
        10_000_000,
        true,
        false,
        false,
        1_000,
        false,
        true,
        ProposerTipPolicy::LegacyPublicAccount,
        0,
    )
    .await
    .unwrap();
    assert_eq!(out2.deferred_receipts.len(), 1);
    assert!(out2.deferred_receipts[0].body_succeeded);
    assert_eq!(
        out2.total_base_fee_burned, e1_prepaid,
        "V17 Option 1: wallet timer #1's unused FORT + executed fuel fee MUST burn 100%"
    );
    provider.commit_batch(wb2).unwrap();

    let e2_prepaid = 300_000u128 * DEFERRED_FEE_PER_FUEL;
    let custody_after_b2 = provider
        .get_custody_state(&contract_addr)
        .unwrap()
        .unwrap()
        .custody_balance;
    assert_eq!(
        custody_after_b2,
        initial_custody - e2_prepaid,
        "V17 Option 1: wallet timer #1 MUST NOT credit unused gas to custody; only timer #2's prepaid custody is debited"
    );

    let e2 = provider
        .list_pending_deferred(None, 10)
        .unwrap()
        .into_iter()
        .next()
        .expect("timer #2 scheduled");
    assert!(e2.funded_from_custody, "nested timer scheduled inside deferred body MUST set funded_from_custody=true");
    assert!(e2.v17_entry);

    // Block 3 (at 130_000ms): timer #2 executes from custody and schedules timer #3 ->
    // check that unused gas from e2 IS refunded back to contract custody!
    let (out3, wb3) = execute_block_staged_with_seals(
        chain_id,
        genesis_hash,
        3,
        130_000,
        proposer,
        &[],
        provider.clone(),
        &vm_v17,
        &fee_market,
        10_000_000,
        true,
        false,
        false,
        1_000,
        false,
        true,
        ProposerTipPolicy::LegacyPublicAccount,
        0,
    )
    .await
    .unwrap();
    assert_eq!(out3.deferred_receipts.len(), 1);
    assert!(out3.deferred_receipts[0].body_succeeded);
    let used_e2_fort = (out3.deferred_receipts[0].fuel_consumed as u128) * DEFERRED_FEE_PER_FUEL;
    let expected_unused_e2 = e2_prepaid - used_e2_fort;
    assert_eq!(out3.total_base_fee_burned, used_e2_fort);
    provider.commit_batch(wb3).unwrap();

    let custody_after_b3 = provider
        .get_custody_state(&contract_addr)
        .unwrap()
        .unwrap()
        .custody_balance;
    assert_eq!(
        custody_after_b3,
        custody_after_b2 + expected_unused_e2 - e2_prepaid,
        "V17 Option 1: custody-funded timer #2 MUST refund unused FORT back to contract custody"
    );

    // 4. Legacy replay check: pre-V17 (`v17_entry=false`) entry created on V15 and executed on V16
    //    retains V16 custody refund behavior!
    let prov_v16 = Arc::new(MemoryStateProvider::new());
    let mut init16 = StateWriteBatch::default();
    init16.code.insert(prepared.code_hash, prepared.component_bytes.clone());
    init16.accounts.insert(
        contract_addr,
        Account {
            nonce: 0,
            balance: 0,
            code_hash: Some(prepared.code_hash),
            storage_root: [0; 32],
        },
    );
    prov_v16.commit_batch(init16).unwrap();

    let mut sched_p = fip4_selector("scheduleWithGas(u64,u64,uint256)").to_vec();
    sched_p.extend_from_slice(&20_000u64.to_le_bytes());
    sched_p.extend_from_slice(&100_000u64.to_le_bytes());
    sched_p.extend_from_slice(&42u128.to_le_bytes());
    sched_p.extend_from_slice(&0u128.to_le_bytes());
    let r15 = vm_v15
        .execute_contract(
            prepared.code_hash,
            &prepared.component_bytes,
            ctx(contract_addr, 1, 1_000, 1),
            sched_p,
            1_000_000,
            StateSnapshot::from_provider(prov_v16.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert!(r15.status.is_success());
    prov_v16.commit_batch(r15.write_batch.unwrap()).unwrap();

    let (_out16, wb16) = execute_block_staged_with_seals(
        chain_id,
        genesis_hash,
        2,
        25_000,
        proposer,
        &[],
        prov_v16.clone(),
        &vm_v16,
        &fee_market,
        10_000_000,
        true,
        false,
        false,
        1_000,
        false,
        true,
        ProposerTipPolicy::LegacyPublicAccount,
        0,
    )
    .await
    .unwrap();
    prov_v16.commit_batch(wb16).unwrap();
    let c16 = prov_v16
        .get_custody_state(&contract_addr)
        .unwrap()
        .map(|c| c.custody_balance)
        .unwrap_or(0);
    assert!(
        c16 > 0,
        "V16 replay must keep unused deferred gas custody credit (got {c16})"
    );
}

#[tokio::test]
async fn deferred_002_surcharge_excluded_from_eip3529_refund_cap() {
    let compiled =
        compile_for(AUTONOMOUS_CONTRACT, Some("AutonomousVault"), StorageTarget::Slots).unwrap();
    let vm = FortVm::with_v17_defaults().unwrap().with_chain_id(431417);
    let prepared = vm.prepare_contract(&compiled.component_wasm).unwrap();
    let prov = Arc::new(MemoryStateProvider::new());
    let addr = Address([0xDD; 32]);
    let mut wb = StateWriteBatch::default();
    wb.code
        .insert(prepared.code_hash, prepared.component_bytes.clone());
    wb.accounts.insert(
        addr,
        Account {
            nonce: 0,
            balance: 0,
            code_hash: Some(prepared.code_hash),
            storage_root: [0; 32],
        },
    );
    prov.commit_batch(wb).unwrap();

    // Schedule deferred timer with non-zero gas_limit (50_000), observe exec_fuel + surcharge = fuel_consumed.
    let mut payload = fip4_selector("scheduleWithGas(u64,u64,uint256)").to_vec();
    payload.extend_from_slice(&60_000u64.to_le_bytes());
    payload.extend_from_slice(&50_000u64.to_le_bytes());
    payload.extend_from_slice(&7u128.to_le_bytes());
    payload.extend_from_slice(&0u128.to_le_bytes());

    let res = vm
        .execute_contract(
            prepared.code_hash,
            &prepared.component_bytes,
            ctx(addr, 1, 10_000, 1),
            payload,
            1_000_000,
            StateSnapshot::from_provider(prov.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert!(res.status.is_success(), "expected success, got {:?}", res.status);
    // Deferred schedule must account deferred surcharge separately without inflating EIP-3529 refund.
    assert!(
        res.fuel_consumed >= 50_000,
        "fuel_consumed ({}) must include deferred surcharge >= 50_000",
        res.fuel_consumed
    );
}



