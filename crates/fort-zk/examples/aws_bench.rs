//! Standalone AWS Graviton4 / AVX-512 Proving Economics Benchmark for Fortitude (`BENCH-002`, `BENCH-003`).
//!
//! Compile on target AWS hardware with:
//! `RUSTFLAGS="-C target-cpu=native" cargo build --release --example aws_bench`
//!
//! Usage:
//! - Default (honest full end-to-end `Batch1024` distinct-leaf aggregation + single-thread stage breakdown):
//!   `aws_bench [--shape compact2|standard16|batch256|batch1024] [--iters <N>] [--include-l1-ceiling]`
//! - Fast smoke run (`Compact2`, 1 iteration, skips slow single-thread 1024 stage breakdown):
//!   `aws_bench --shape compact2 --iters 1 --skip-single-stages`
//!
//! Key `BENCH-002` integrity guarantees:
//! 1. Measures REAL end-to-end `aggregate_koala_batch` across `shape.batch_size()` cryptographically
//!    distinct wallet leaves (including parallel decode + verify of every leaf, real `L1 -> L2 -> L3 -> Outer`
//!    Amdahl parallel barriers, `encode_outer_seal`, self-verify, and full-process peak RSS).
//! 2. NEVER linearly extrapolates smaller-instance or L1-only worker throughput to 64 vCPUs.
//! 3. Strictly separates `uncached_cold_verify_ms` (cache cleared & bypassed, full descriptor decode)
//!    from `cached_warm_verify_ms` (`COLD_VERIFIER_CACHE` hit).

use fort_zk::koala::{
    benchmark_koala_1024_stages, benchmark_koala_end_to_end_batch, benchmark_l1_worker_loop,
    detect_cpu_simd, BatchTreeShape, KoalaEndToEndBatchMetrics, KoalaStageEconomics,
    CANONICAL_CHAIN_ID_TESTNET,
};
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

/// Reads peak/resident memory in KiB (`VmHWM` on Linux; `ps -o rss=` fallback on macOS/BSD).
fn read_peak_rss_kib() -> Option<u64> {
    if let Ok(s) = std::fs::read_to_string("/proc/self/status") {
        for line in s.lines() {
            if let Some(rest) = line.strip_prefix("VmHWM:") {
                if let Some(num) = rest.split_whitespace().next() {
                    if let Ok(v) = num.parse::<u64>() {
                        return Some(v);
                    }
                }
            }
        }
    }
    let pid = std::process::id().to_string();
    let out = Command::new("ps")
        .args(["-o", "rss=", "-p", &pid])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse::<u64>()
        .ok()
}

fn cpu_model() -> String {
    if let Ok(s) = std::fs::read_to_string("/proc/cpuinfo") {
        for line in s.lines() {
            if line.starts_with("model name") || line.starts_with("Model") {
                if let Some((_, v)) = line.split_once(':') {
                    let trimmed = v.trim();
                    if !trimmed.is_empty() {
                        return trimmed.to_string();
                    }
                }
            }
        }
    }
    if let Ok(out) = Command::new("lscpu").output() {
        let s = String::from_utf8_lossy(&out.stdout);
        for line in s.lines() {
            let trimmed = line.trim();
            if let Some(v) = trimmed.strip_prefix("Model name:") {
                let model = v.trim();
                if !model.is_empty() {
                    return model.to_string();
                }
            }
        }
    }
    if let Ok(out) = Command::new("sysctl")
        .args(["-n", "machdep.cpu.brand_string"])
        .output()
    {
        let model = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !model.is_empty() {
            return model;
        }
    }
    "unknown".to_string()
}

fn parse_shape(s: &str) -> BatchTreeShape {
    match s.to_ascii_lowercase().as_str() {
        "compact2" | "2" => BatchTreeShape::Compact2,
        "standard16" | "16" => BatchTreeShape::Standard16,
        "batch256" | "256" => BatchTreeShape::Batch256,
        "batch1024" | "1024" => BatchTreeShape::Batch1024,
        other => panic!("unsupported --shape '{other}' (expected compact2|standard16|batch256|batch1024)"),
    }
}

fn shape_name(shape: BatchTreeShape) -> &'static str {
    match shape {
        BatchTreeShape::Compact2 => "compact2",
        BatchTreeShape::Standard16 => "standard16",
        BatchTreeShape::Batch256 => "batch256",
        BatchTreeShape::Batch1024 => "batch1024",
    }
}

/// Optional L1-only synthetic microbenchmark (explicitly NOT full end-to-end Batch1024 throughput!).
fn run_l1_only_ceiling(workers: usize, iters: usize) -> (f64, f64, f64, f64) {
    let exe = std::env::current_exe().expect("current_exe");
    let tag = format!(
        "fort_l1_ceil_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis()
    );
    let dir = std::env::temp_dir().join(tag);
    std::fs::create_dir_all(&dir).unwrap();
    let go_file = dir.join("go");
    let mut children = Vec::with_capacity(workers);
    let mut ready_files = Vec::with_capacity(workers);
    let mut rss_files = Vec::with_capacity(workers);

    for i in 0..workers {
        let rf = dir.join(format!("ready_{i}"));
        let mf = dir.join(format!("rss_{i}"));
        ready_files.push(rf.clone());
        rss_files.push(mf.clone());
        let child = Command::new(&exe)
            .arg("--l1-worker")
            .arg(iters.to_string())
            .arg(rf.to_str().unwrap())
            .arg(go_file.to_str().unwrap())
            .arg(mf.to_str().unwrap())
            .env("RAYON_NUM_THREADS", "1")
            .spawn()
            .expect("spawn worker");
        children.push(child);
    }

    for rf in &ready_files {
        while !rf.exists() {
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    let t0 = Instant::now();
    std::fs::write(&go_file, b"go").unwrap();
    for mut c in children {
        let status = c.wait().expect("wait worker");
        assert!(status.success(), "worker failed: {status}");
    }
    let wall_s = t0.elapsed().as_secs_f64();

    let mut max_worker_kib = 0u64;
    let mut sum_worker_kib = 0u64;
    for mf in &rss_files {
        if let Ok(s) = std::fs::read_to_string(mf) {
            if let Ok(kib) = s.trim().parse::<u64>() {
                max_worker_kib = max_worker_kib.max(kib);
                sum_worker_kib = sum_worker_kib.saturating_add(kib);
            }
        }
    }
    let _ = std::fs::remove_dir_all(&dir);

    let total_l1_txs = (workers * iters * 16) as f64;
    let l1_only_tps = total_l1_txs / wall_s;
    let max_worker_rss_mib = max_worker_kib as f64 / 1024.0;
    let total_rss_mib = sum_worker_kib as f64 / 1024.0;
    (wall_s, l1_only_tps, max_worker_rss_mib, total_rss_mib)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();

    if args.get(1).map(String::as_str) == Some("--l1-worker") {
        let iters: usize = args[2].parse().unwrap();
        let rf = PathBuf::from(&args[3]);
        let gf = PathBuf::from(&args[4]);
        let _ms = benchmark_l1_worker_loop(iters, Some(&rf), Some(&gf)).expect("l1 worker");
        if let Some(mf) = args.get(5) {
            if let Some(kib) = read_peak_rss_kib() {
                let _ = std::fs::write(mf, kib.to_string());
            }
        }
        return;
    }

    if args.get(1).map(String::as_str) == Some("--single-stages") {
        let eco = benchmark_koala_1024_stages().expect("stage bench");
        let hwm_mib = read_peak_rss_kib().map(|k| k as f64 / 1024.0).unwrap_or(0.0);
        let payload = serde_json::json!({
            "eco": eco,
            "peak_rss_mib": hwm_mib,
        });
        println!("{}", serde_json::to_string(&payload).unwrap());
        return;
    }

    if args.get(1).map(String::as_str) == Some("--e2e-batch") {
        let shape = parse_shape(args.get(2).map(String::as_str).unwrap_or("batch1024"));
        let iters: usize = args
            .get(3)
            .and_then(|s| s.parse().ok())
            .unwrap_or(1)
            .max(1);
        // Uses Maranaia Testnet (`CANONICAL_CHAIN_ID_TESTNET = 4314`) consistently with `benchmark_koala_1024_stages`.
        let metrics = benchmark_koala_end_to_end_batch(CANONICAL_CHAIN_ID_TESTNET, shape, iters)
            .expect("end-to-end distinct-leaf batch benchmark");
        let hwm_mib = read_peak_rss_kib().map(|k| k as f64 / 1024.0).unwrap_or(0.0);
        let payload = serde_json::json!({
            "metrics": metrics,
            "full_process_peak_rss_mib": hwm_mib,
        });
        println!("{}", serde_json::to_string(&payload).unwrap());
        return;
    }

    // Parse orchestrator flags
    let mut shape = BatchTreeShape::Batch1024;
    let mut iters = 1usize;
    let mut skip_single_stages = false;
    let mut include_l1_ceiling = false;
    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--shape" => {
                i += 1;
                shape = parse_shape(args.get(i).expect("--shape requires a value"));
            }
            "--iters" => {
                i += 1;
                iters = args
                    .get(i)
                    .expect("--iters requires a value")
                    .parse::<usize>()
                    .expect("invalid --iters")
                    .max(1);
            }
            "--skip-single-stages" => skip_single_stages = true,
            "--include-l1-ceiling" => include_l1_ceiling = true,
            other => panic!("unknown flag '{other}'"),
        }
        i += 1;
    }

    let exe = std::env::current_exe().expect("current_exe");
    let simd = detect_cpu_simd();
    let model = cpu_model();
    eprintln!(
        "=== Fortitude v{} KoalaBear + Poseidon2 Honest Prover Benchmark ({} / {} / compiled={} / runtime={} / {} vCPUs) ===",
        env!("CARGO_PKG_VERSION"), model, simd.arch, simd.compiled_simd, simd.runtime_simd, simd.logical_cpus
    );

    // 1. REAL end-to-end distinct-leaf `aggregate_koala_batch` on ALL available vCPUs (primary metric!)
    eprintln!(
        "[1/2] Running real end-to-end distinct-leaf aggregate_koala_batch ({:?}, {} distinct leaves × {} iter(s), all {} vCPUs)...",
        shape,
        shape.batch_size(),
        iters,
        simd.logical_cpus
    );
    let e2e_out = Command::new(&exe)
        .args(["--e2e-batch", shape_name(shape), &iters.to_string()])
        .output()
        .expect("e2e-batch");
    assert!(
        e2e_out.status.success(),
        "e2e-batch failed: {}",
        String::from_utf8_lossy(&e2e_out.stderr)
    );
    let e2e_parsed: serde_json::Value =
        serde_json::from_slice(&e2e_out.stdout).expect("parse e2e-batch json");
    let e2e_metrics: KoalaEndToEndBatchMetrics =
        serde_json::from_value(e2e_parsed["metrics"].clone()).expect("parse e2e metrics");
    let e2e_peak_rss_mib = e2e_parsed["full_process_peak_rss_mib"]
        .as_f64()
        .unwrap_or(0.0);

    eprintln!(
        "  -> REAL E2E {:?} ({} distinct leaves): {:.2} ms/batch = {:.2} tx/s, seal={} B, desc={} B, uncached_cold_verify={:.2} ms, cached_warm_verify={:.2} ms, full_process_peak_rss={:.1} MiB",
        e2e_metrics.shape,
        e2e_metrics.distinct_leaves,
        e2e_metrics.aggregate_wall_ms_per_batch,
        e2e_metrics.aggregate_tps,
        e2e_metrics.seal_bytes,
        e2e_metrics.descriptor_bytes,
        e2e_metrics.uncached_cold_verify_ms,
        e2e_metrics.cached_warm_verify_ms,
        e2e_peak_rss_mib
    );

    // 2. Optional single-thread stage microbenchmark (`RAYON_NUM_THREADS=1`)
    let single_stage_json = if !skip_single_stages {
        eprintln!(
            "[2/2] Running single-thread uncontended N=1024 4-level stage microbenchmark (RAYON_NUM_THREADS=1)..."
        );
        let out = Command::new(&exe)
            .arg("--single-stages")
            .env("RAYON_NUM_THREADS", "1")
            .output()
            .expect("single-stages");
        assert!(
            out.status.success(),
            "single-stages failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let parsed: serde_json::Value =
            serde_json::from_slice(&out.stdout).expect("parse single-stages json");
        let eco: KoalaStageEconomics =
            serde_json::from_value(parsed["eco"].clone()).expect("parse eco");
        let single_peak_rss_mib = parsed["peak_rss_mib"].as_f64().unwrap_or(0.0);
        eprintln!(
            "  -> single-thread stage breakdown: fold_only={:.2} core-ms/tx, with_leaf_verify={:.2} core-ms/tx (leaf_vfy={:.2}, L1/16={:.2}, L2/128={:.2}, L3/512={:.2}, Outer/1024={:.2}), uncached_cold_verify={:.2} ms, cached_warm_verify={:.2} ms, peak_rss={:.1} MiB",
            eco.agg_ms_per_tx,
            eco.agg_ms_per_tx_with_leaf_verify,
            eco.leaf_decode_and_verify_ms,
            eco.l1_16_ms / 16.0,
            eco.l2_128_ms / 128.0,
            eco.l3_512_ms / 512.0,
            eco.outer_1024_ms / 1024.0,
            eco.uncached_cold_verify_ms,
            eco.cached_warm_verify_ms,
            single_peak_rss_mib
        );
        serde_json::json!({
            "peak_rss_mib": single_peak_rss_mib,
            "stages": eco,
        })
    } else {
        serde_json::Value::Null
    };

    // 3. Optional synthetic L1-only saturation ceiling (explicitly labeled as synthetic ceiling,
    //    NEVER linearly extrapolated to larger vCPU counts per BENCH-002!).
    let l1_ceiling_json = if include_l1_ceiling {
        let full = simd.logical_cpus.max(1);
        let l1_iters = 4usize;
        eprintln!(
            "[opt] Running synthetic L1-only ceiling ({full} × 16-leaf L1 workers × {l1_iters} iters; excludes leaf verify & L2/L3/Outer Amdahl barriers)..."
        );
        let (wall_s, l1_only_tps, max_worker_rss_mib, total_rss_mib) =
            run_l1_only_ceiling(full, l1_iters);
        serde_json::json!({
            "warning": "synthetic L1-only worker ceiling (excludes 1024 leaf decode+verify and L2/L3/Outer Amdahl barriers; do not use for Batch1024 provisioning)",
            "workers": full,
            "iters_per_worker": l1_iters,
            "wall_s": wall_s,
            "l1_only_tps": l1_only_tps,
            "max_worker_peak_rss_mib": max_worker_rss_mib,
            "aggregate_peak_rss_mib": total_rss_mib,
        })
    } else {
        serde_json::Value::Null
    };

    let report = serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "methodology": "BENCH-002 honest end-to-end distinct-leaf aggregate_koala_batch (no proof cloning, no linear vCPU extrapolation, separated uncached-cold vs warm-cached verification)",
        "cpu_model": model,
        "arch": simd.arch,
        "compiled_simd": simd.compiled_simd,
        "runtime_simd": simd.runtime_simd,
        "logical_vcpus": simd.logical_cpus,
        "end_to_end_batch": {
            "metrics": e2e_metrics,
            "full_process_peak_rss_mib": e2e_peak_rss_mib,
        },
        "single_thread_stage_microbenchmark": single_stage_json,
        "l1_only_synthetic_ceiling": l1_ceiling_json,
    });
    println!("{}", serde_json::to_string_pretty(&report).unwrap());
}
