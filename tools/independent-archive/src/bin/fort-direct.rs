//! Synthetic benchmark. A query artifact is never a ledger receipt.
use anyhow::{ensure, Result};
use fort_archive_independent::direct::{Batch, MAX_ARTIFACT, MAX_BATCH, MAX_JOB};
use std::{
    fs::File,
    io::{Read, Write},
    path::Path,
    time::Instant,
};

fn read(path: impl AsRef<Path>, cap: usize) -> Result<Vec<u8>> {
    let f = File::open(path)?;
    let m = f.metadata()?;
    ensure!(m.is_file() && (1..=cap as u64).contains(&m.len()));
    let mut v = vec![];
    f.take(cap as u64 + 1).read_to_end(&mut v)?;
    ensure!(v.len() as u64 == m.len());
    Ok(v)
}
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    #[cfg(feature = "auth")]
    if matches!(
        args.first().map(String::as_str),
        Some("batch-build" | "batch-replay" | "shared-build" | "shared-replay")
    ) {
        use fort_archive_independent::genesis::batch;
        let writing = args[0].ends_with("-build");
        let shared = args[0].starts_with("shared-");
        ensure!(
            args.len() == if writing { if shared {5} else {6} } else { 4 },
            "batch-build SOURCE PIN HEIGHT WIDTH OUTPUT, shared-build SOURCE PIN HEIGHT OUTPUT or matching batch-replay/shared-replay BUNDLE PIN HEIGHT"
        );
        let start = Instant::now();
        let source = read(
            &args[1],
            if writing {
                batch::MAX_SOURCE
            } else if shared {
                batch::SHARED_LIMIT
            } else {
                batch::MAX_BYTES
            },
        )?;
        let pin = hex::decode(&args[2])?.as_slice().try_into()?;
        let height = args[3].parse()?;
        if writing {
            let mut out = File::create_new(args.last().unwrap())?;
            let payments = if shared {
                batch::build_shared(pin, height, &source, &mut out)?
            } else {
                batch::build(pin, height, &source, args[4].parse()?, &mut out)?
            };
            out.sync_all()?;
            println!(
                "{}",
                serde_json::json!({"mode":args[0],"total_us":start.elapsed().as_micros(),"payments":payments,"archive_bytes":out.metadata()?.len()})
            );
        } else {
            let measurement = if shared {
                batch::measure_shared(pin, height, &source)?
            } else {
                batch::measure(pin, height, &source)?
            };
            println!(
                "{}",
                serde_json::json!({"mode":args[0],"total_us":start.elapsed().as_micros(),"measurement":measurement})
            );
        }
        return Ok(());
    }
    #[cfg(feature = "auth")]
    if matches!(
        args.first().map(String::as_str),
        Some("auth-build" | "auth-replay")
    ) {
        use fort_archive_independent::genesis::authenticated::{build, measure, MAX_BYTES};
        let writing = args[0] == "auth-build";
        ensure!(
            args.len() == if writing { 5 } else { 4 },
            "auth-build SOURCE PIN HEIGHT OUTPUT or auth-replay BUNDLE PIN HEIGHT"
        );
        let start = Instant::now();
        let source = read(&args[1], MAX_BYTES)?;
        let pin = hex::decode(&args[2])?.as_slice().try_into()?;
        let height = args[3].parse()?;
        if writing {
            ensure!(!Path::new(&args[4]).try_exists()?);
            let control = build(pin, height, &source)?;
            let mut output = File::create_new(&args[4])?;
            output.write_all(&control)?;
            output.sync_all()?;
            println!(
                "{}",
                serde_json::json!({"mode":"auth-build","total_us":start.elapsed().as_micros(),"control_bytes":control.len()})
            );
        } else {
            let result = measure(pin, height, &source)?;
            println!(
                "{}",
                serde_json::json!({"mode":"auth-replay","total_us":start.elapsed().as_micros(),"measurement":result})
            );
        }
        return Ok(());
    }
    if matches!(args.first().map(String::as_str), Some("build" | "replay")) {
        use fort_archive_independent::genesis::direct::{build, measure, CONTROL_LIMIT};
        let writing = args[0] == "build";
        ensure!(
            args.len() == if writing { 5 } else { 4 },
            "build SOURCE PIN HEIGHT OUTPUT or replay CONTROL PIN HEIGHT"
        );
        let start = Instant::now();
        let source = read(&args[1], CONTROL_LIMIT)?;
        let pin = hex::decode(&args[2])?.as_slice().try_into()?;
        let height = args[3].parse()?;
        if writing {
            ensure!(!Path::new(&args[4]).try_exists()?);
            let control = build(pin, height, source)?;
            let mut output = File::create_new(&args[4])?;
            output.write_all(&control)?;
            output.sync_all()?;
            println!(
                "{}",
                serde_json::json!({"mode":"build","total_us":start.elapsed().as_micros(),"control_bytes":control.len()})
            );
        } else {
            let result = measure(pin, height, &source)?;
            println!(
                "{}",
                serde_json::json!({"mode":"replay","total_us":start.elapsed().as_micros(),"measurement":result})
            );
        }
        return Ok(());
    }
    ensure!(
        args.len() == 4,
        "fort-direct prove|verify JOB_DIRECTORY COUNT ARTIFACT"
    );
    let n = args[2].parse::<usize>()?;
    ensure!((2..=MAX_BATCH).contains(&n));
    let start = Instant::now();
    let mut jobs = Vec::with_capacity(n);
    let mut total = 0;
    for i in 0..n {
        let v = read(Path::new(&args[1]).join(format!("{i}.job")), MAX_JOB)?;
        total += v.len();
        ensure!(total <= 80 << 20);
        jobs.push(v);
    }
    let loaded = Instant::now();
    let b = Batch::new(&jobs)?;
    let prepared = Instant::now();
    let data = match args[0].as_str() {
        "prove" => {
            ensure!(!Path::new(&args[3]).try_exists()?);
            let data = b.prove()?;
            b.verify(&data)?;
            let mut dst = File::create_new(&args[3])?;
            dst.write_all(&data)?;
            dst.sync_all()?;
            data
        }
        "verify" => {
            let data = read(&args[3], MAX_ARTIFACT)?;
            b.verify(&data)?;
            data
        }
        _ => anyhow::bail!("unknown operation"),
    };
    let done = Instant::now();
    println!(
        "{}",
        serde_json::json!({"mode":args[0],"wallets":n,"queries":b.queries(),"ordered":hex::encode(b.digest()),"original_jobs_bytes":total,"query_artifact_bytes":data.len(),"read_us":(loaded-start).as_micros(),"derive_us":(prepared-loaded).as_micros(),"proof_and_check_us":(done-prepared).as_micros(),"total_us":(done-start).as_micros(),"requires_originals":true,"archive":false})
    );
    Ok(())
}
