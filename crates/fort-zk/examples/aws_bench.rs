//! Standalone AWS Graviton4 / AVX-512 Proving Economics Benchmark for Fortitude v0.5.0.
//!
//! Compile on target AWS hardware with:
//! `RUSTFLAGS="-C target-cpu=native" cargo build --release --example aws_bench`

use fort_zk::koala::{benchmark_koala_1024_stages, benchmark_l1_worker_loop, detect_cpu_simd};
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

fn cpu_model() -> String {
    if let Ok(s) = std::fs::read_to_string("/proc/cpuinfo") {
        for line in s.lines() {
            if line.starts_with("model name") || line.starts_with("Model") {
                if let Some((_, v)) = line.split_once(':') {
                    return v.trim().to_string();
                }
            }
        }
    }
    if let Ok(out) = Command::new("lscpu").output() {
        let s = String::from_utf8_lossy(&out.stdout);
        for line in s.lines() {
            if line.starts_with("Model name:") {
                return line.trim_start_matches("Model name:").trim().to_string();
            }
        }
    }
    "unknown".to_string()
}

fn run_saturated(workers: usize, iters: usize, l1_share: f64) -> (f64, f64, f64) {
    let exe = std::env::current_exe().expect("current_exe");
    let tag = format!(
        "fort_sat_{}_{}",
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

    for i in 0..workers {
        let rf = dir.join(format!("ready_{i}"));
        ready_files.push(rf.clone());
        let child = Command::new(&exe)
            .arg("--l1-worker")
            .arg(iters.to_string())
            .arg(rf.to_str().unwrap())
            .arg(go_file.to_str().unwrap())
            .env("RAYON_NUM_THREADS", "1")
            .spawn()
            .expect("spawn worker");
        children.push(child);
    }

    // Wait for all workers to finish L1 circuit setup + warmup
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
    let _ = std::fs::remove_dir_all(&dir);

    let total_l1_txs = (workers * iters * 16) as f64;
    let l1_tps = total_l1_txs / wall_s;
    let effective_full_pipeline_tps = l1_tps * l1_share;
    let effective_core_ms_per_tx = (workers as f64 * 1000.0) / effective_full_pipeline_tps;
    (wall_s, effective_full_pipeline_tps, effective_core_ms_per_tx)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--l1-worker") {
        let iters: usize = args[2].parse().unwrap();
        let rf = PathBuf::from(&args[3]);
        let gf = PathBuf::from(&args[4]);
        let _ms = benchmark_l1_worker_loop(iters, Some(&rf), Some(&gf)).expect("l1 worker");
        return;
    }

    if args.get(1).map(String::as_str) == Some("--single-stages") {
        let eco = benchmark_koala_1024_stages().expect("stage bench");
        println!("{}", serde_json::to_string(&eco).unwrap());
        return;
    }

    // Top-level orchestrator:
    // 1. Run single-thread uncontended stage benchmark (`RAYON_NUM_THREADS=1`)
    let exe = std::env::current_exe().expect("current_exe");
    let simd = detect_cpu_simd();
    let model = cpu_model();
    eprintln!(
        "=== Fortitude v0.5.1 KoalaBear + Poseidon2 AWS Benchmark ({} / {} / compiled={} / runtime={} / {} vCPUs) ===",
        model, simd.arch, simd.compiled_simd, simd.runtime_simd, simd.logical_cpus
    );

    eprintln!("[1/3] Running single-thread uncontended N=1024 4-level stage benchmark (RAYON_NUM_THREADS=1)...");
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
    let eco: fort_zk::koala::KoalaStageEconomics =
        serde_json::from_slice(&out.stdout).expect("parse single-stages json");

    eprintln!(
        "  -> single-thread agg = {:.2} core-ms/tx (L1/16={:.2}, L2/128={:.2}, L3/512={:.2}, Outer/1024={:.2}), seal={} B, desc={} B, cold_verify={:.2} ms",
        eco.agg_ms_per_tx,
        eco.l1_16_ms / 16.0,
        eco.l2_128_ms / 128.0,
        eco.l3_512_ms / 512.0,
        eco.outer_1024_ms / 1024.0,
        eco.seal_bytes,
        eco.descriptor_bytes,
        eco.cold_verify_ms
    );

    // 2. Run half-vCPU saturation (isolates physical cores on SMT machines like Intel c7i)
    let half = (simd.logical_cpus / 2).max(1);
    let full = simd.logical_cpus.max(1);
    let iters = 4usize;

    eprintln!("[2/3] Running half-machine saturation ({half} parallel workers × {iters} L1-16 batches)...");
    let (half_wall_s, half_tps, half_core_ms) = run_saturated(half, iters, eco.l1_share_fraction);
    eprintln!(
        "  -> {half} workers: wall={:.2}s, sustained_pipeline_tps={:.2} tx/s, effective={:.2} core-ms/tx",
        half_wall_s, half_tps, half_core_ms
    );

    // 3. Run full-machine saturation (all logical vCPUs)
    eprintln!("[3/3] Running full-machine saturation ({full} parallel workers × {iters} L1-16 batches)...");
    let (full_wall_s, full_tps, full_core_ms) = run_saturated(full, iters, eco.l1_share_fraction);
    eprintln!(
        "  -> {full} workers: wall={:.2}s, sustained_pipeline_tps={:.2} tx/s, effective={:.2} core-ms/tx",
        full_wall_s, full_tps, full_core_ms
    );

    let report = serde_json::json!({
        "cpu_model": model,
        "arch": simd.arch,
        "compiled_simd": simd.compiled_simd,
        "runtime_simd": simd.runtime_simd,
        "logical_vcpus": simd.logical_cpus,
        "single_thread_stages": eco,
        "saturation_half": {
            "workers": half,
            "iters_per_worker": iters,
            "wall_s": half_wall_s,
            "sustained_pipeline_tps": half_tps,
            "effective_core_ms_per_tx": half_core_ms,
        },
        "saturation_full": {
            "workers": full,
            "iters_per_worker": iters,
            "wall_s": full_wall_s,
            "sustained_pipeline_tps": full_tps,
            "effective_core_ms_per_tx": full_core_ms,
        },
        "best_instance_sustained_tps": half_tps.max(full_tps),
        "projected_64vcpu_tps": half_tps.max(full_tps) * (64.0 / full as f64),
    });
    println!("{}", serde_json::to_string_pretty(&report).unwrap());
}
