//! Fast in-process Forlica / Solidity unit test runner (`forc test`).
//!
//! Compiles `.for` or `.sol` test contracts with relative import resolution and executes
//! every zero-argument `test*()` / `testFail*()` function directly on `FortVm::with_v13_defaults()`
//! against a fresh isolated `MemoryStateProvider` in milliseconds (no devnet required).

use anyhow::{bail, Result};
use fort_crypto::Address;
use fort_state::{
    AccessScope, Account, MemoryStateProvider, StateProvider, StateSnapshot, StateWriteBatch,
};
use fort_vm::{ChainCallContext, FortVm, VmStatus};
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

pub struct TestRunConfig<'a> {
    pub input: &'a Path,
    pub contract: Option<&'a str>,
    pub filter: Option<&'a str>,
    pub storage: forc::StorageTarget,
    pub include: &'a [std::path::PathBuf],
    pub gas_limit: u64,
    pub verbose: bool,
}

fn parse_selector_hex(sel: &str) -> Option<[u8; 4]> {
    let clean = sel.trim().trim_start_matches("0x").trim_start_matches("0X");
    let bytes = hex::decode(clean).ok()?;
    <[u8; 4]>::try_from(bytes.as_slice()).ok()
}

pub fn run_tests(cfg: TestRunConfig<'_>) -> Result<()> {
    let src = std::fs::read_to_string(cfg.input)?;
    let compiled = forc::compile_for_with_imports(
        &src,
        Some(cfg.input),
        cfg.include,
        cfg.contract,
        cfg.storage,
    )?;

    let init_entry = compiled
        .abi
        .entries
        .iter()
        .find(|e| e.kind == "constructor" && e.inputs.is_empty());
    let setup_entry = compiled
        .abi
        .entries
        .iter()
        .find(|e| e.kind == "function" && e.name == "setUp" && e.inputs.is_empty());

    let tests: Vec<_> = compiled
        .abi
        .entries
        .iter()
        .filter(|e| {
            e.kind == "function"
                && e.inputs.is_empty()
                && (e.name.starts_with("test") || e.name.starts_with("Test"))
                && cfg
                    .filter
                    .map(|f| e.name.contains(f) || e.signature.contains(f))
                    .unwrap_or(true)
        })
        .collect();

    if tests.is_empty() {
        println!(
            "No matching zero-arg test*() functions found in `{}` ({}).",
            compiled.contract_name,
            cfg.input.display()
        );
        return Ok(());
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;

    let vm = FortVm::with_v13_defaults()?;
    let prepared = vm.prepare_contract_onchain(&compiled.component_wasm)?;

    println!(
        "Running {} test(s) for `{}` ({}, {} bytes WASI P2)...",
        tests.len(),
        compiled.contract_name,
        cfg.input.display(),
        prepared.component_bytes.len()
    );

    let suite_start = Instant::now();
    let mut passed = 0usize;
    let mut failed = 0usize;

    let caller_tag = [0xAAu8; 32];
    let contract_addr = Address::derive_contract(&caller_tag, &[0u8; 32], &prepared.code_hash);

    for entry in &tests {
        let expect_fail =
            entry.name.starts_with("testFail") || entry.name.starts_with("test_fail");
        let Some(sel) = parse_selector_hex(&entry.selector) else {
            eprintln!("[FAIL] {} — invalid selector {}", entry.signature, entry.selector);
            failed += 1;
            continue;
        };

        let t0 = Instant::now();
        let outcome: Result<(bool, u64, String)> = rt.block_on(async {
            let provider = Arc::new(MemoryStateProvider::new());
            let mut seed = StateWriteBatch::default();
            seed.code
                .insert(prepared.code_hash, prepared.component_bytes.clone());
            seed.accounts.insert(
                contract_addr,
                Account {
                    code_hash: Some(prepared.code_hash),
                    ..Default::default()
                },
            );
            provider.commit_batch(seed)?;

            let mut height = 1u64;
            let mut ts = 1_800_000_000_000u64;

            let exec_call = |payload: Vec<u8>, h: u64, t: u64| {
                let vm_ref = &vm;
                let prov = provider.clone();
                let comp = prepared.component_bytes.as_slice();
                let code_hash = prepared.code_hash;
                async move {
                    let ctx = ChainCallContext {
                        block_height: h,
                        block_timestamp: t,
                        tx_hash: [h as u8; 32],
                        caller_tag,
                        contract_address: contract_addr,
                        attached_value_commitment: [0u8; 32],
                        disclosed_value: None,
                        has_mode_b_deposit: false,
                    };
                    let res = vm_ref
                        .execute_contract(
                            code_hash,
                            comp,
                            ctx,
                            payload,
                            cfg.gas_limit,
                            StateSnapshot::from_provider(prov.clone()),
                            AccessScope::Unrestricted,
                            0,
                        )
                        .await?;
                    if let VmStatus::Success(_) = &res.status {
                        if let Some(batch) = res.write_batch.clone() {
                            prov.commit_batch(batch)?;
                        }
                    }
                    Ok::<_, anyhow::Error>(res)
                }
            };

            if init_entry.is_some() {
                let r = exec_call(vec![0, 0, 0, 0], height, ts).await?;
                if !matches!(r.status, VmStatus::Success(_)) {
                    return Ok((false, r.fuel_consumed, format!("init() failed: {:?}", r.status)));
                }
                height += 1;
                ts += 1_000;
            }

            if let Some(su) = setup_entry {
                if let Some(su_sel) = parse_selector_hex(&su.selector) {
                    let r = exec_call(su_sel.to_vec(), height, ts).await?;
                    if !matches!(r.status, VmStatus::Success(_)) {
                        return Ok((false, r.fuel_consumed, format!("setUp() failed: {:?}", r.status)));
                    }
                    height += 1;
                    ts += 1_000;
                }
            }

            let res = exec_call(sel.to_vec(), height, ts).await?;
            match &res.status {
                VmStatus::Success(out) => {
                    if expect_fail {
                        Ok((
                            false,
                            res.fuel_consumed,
                            "expected revert (testFail*), but call succeeded".to_string(),
                        ))
                    } else {
                        let detail = if cfg.verbose && !out.is_empty() {
                            format!("return=0x{}", hex::encode(out))
                        } else {
                            String::new()
                        };
                        Ok((true, res.fuel_consumed, detail))
                    }
                }
                VmStatus::Reverted(msg) => {
                    if expect_fail {
                        Ok((true, res.fuel_consumed, format!("reverted as expected: {msg}")))
                    } else {
                        Ok((false, res.fuel_consumed, format!("reverted: {msg}")))
                    }
                }
                other => {
                    if expect_fail {
                        Ok((true, res.fuel_consumed, format!("trapped as expected: {other:?}")))
                    } else {
                        Ok((false, res.fuel_consumed, format!("failed: {other:?}")))
                    }
                }
            }
        });

        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        match outcome {
            Ok((true, fuel, detail)) => {
                passed += 1;
                if detail.is_empty() {
                    println!(
                        "  [PASS] {} (fuel: {}, {:.2}ms)",
                        entry.signature, fuel, elapsed_ms
                    );
                } else {
                    println!(
                        "  [PASS] {} (fuel: {}, {:.2}ms) — {}",
                        entry.signature, fuel, elapsed_ms, detail
                    );
                }
            }
            Ok((false, fuel, reason)) => {
                failed += 1;
                eprintln!(
                    "  [FAIL] {} (fuel: {}, {:.2}ms) — {}",
                    entry.signature, fuel, elapsed_ms, reason
                );
            }
            Err(e) => {
                failed += 1;
                eprintln!("  [FAIL] {} ({:.2}ms) — {e:#}", entry.signature, elapsed_ms);
            }
        }
    }

    println!(
        "\nTest result: {}. {} passed; {} failed (finished in {:.2}ms)",
        if failed == 0 { "ok" } else { "FAILED" },
        passed,
        failed,
        suite_start.elapsed().as_secs_f64() * 1000.0
    );

    if failed > 0 {
        bail!("{failed} test(s) failed");
    }
    Ok(())
}
