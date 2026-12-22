//! Offline only. No wallet secrets, network services or pruning commands.
use anyhow::{ensure, Context, Result};
use fort_archive_independent::{
    genesis,
    local::{image, Runner},
    prepare, tree, verify, Trust, FRAME_OVERHEAD, MAX_INPUT, MAX_ROWS, MAX_SEGMENT, PIN_LIMIT,
};
use hex::FromHex;
use risc0_zkvm::Digest;
use std::{
    fs::File,
    io::{Read, Write},
    path::Path,
};
fn read(path: impl AsRef<Path>, max: usize) -> Result<Vec<u8>> {
    let file = File::open(path)?;
    let info = file.metadata()?;
    ensure!(info.is_file() && info.len() > 0 && info.len() <= max as u64);
    let mut bytes = Vec::new();
    file.take(max as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() == info.len() as usize);
    Ok(bytes)
}
fn runner(id: Digest, elf: &str, vm: &str) -> Result<Runner> {
    let r = Runner::new(Path::new(vm), &read(elf, 16 << 20)?, id)?;
    match std::env::var_os("FORT_SEGMENT_PO2") {
        None => Ok(r),
        Some(v) => r.with_segment_limit(v.to_str().context("invalid exponent")?.parse()?),
    }
}

fn prove_job(
    r: &Runner,
    id: Digest,
    index: usize,
    job: fort_archive_independent::Prepared,
    work: &str,
    steps: &str,
    out: &str,
) -> Result<()> {
    let dst = Path::new(out);
    ensure!(!dst.try_exists()?, "destination exists");
    let Some(receipt) = r.resume(&job, Path::new(work), steps.parse()?)? else {
        println!("Partial work only. No wallet receipt or archive.");
        return Ok(());
    };
    let bytes = tree::encode_leaf(id, &job, &receipt)?;
    write_new(dst, &bytes)?;
    println!("verified wallet receipt slot={index} bytes={}", bytes.len());
    Ok(())
}
fn main() -> Result<()> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    if let [op, job, image, guest, vm, work, steps, out] = args.as_slice() {
        if op == "tree-worker" {
            let id = Digest::from_hex(image)?;
            let (index, job) = tree::read_job(&read(job, tree::JOB_LIMIT)?)?;
            return prove_job(&runner(id, guest, vm)?, id, index, job, work, steps, out);
        }
    }
    if let [op, user] = args.as_slice() {
        ensure!(op == "image-id");
        println!("{}", image(&read(user, 16 << 20)?)?.1);
        return Ok(());
    }
    if let [op, a, b, proof] = args.as_slice() {
        if op == "union-check" {
            return tree::check_cost(
                &read(a, 2 << 20)?,
                &read(b, 2 << 20)?,
                &read(proof, 2 << 20)?,
            );
        }
    }
    if let [op, vm, a, b, out] = args.as_slice() {
        if op == "union-cost" {
            let result = fort_archive_independent::tree::union_cost(
                Path::new(vm),
                &read(a, 2 << 20)?,
                &read(b, 2 << 20)?,
            )?;
            return write_new(Path::new(out), &result);
        }
    }
    if let [op, file, genesis_pin, image_id, height] = args.as_slice() {
        if matches!(
            op.as_str(),
            "replay" | "check-calibration" | "tree-replay" | "tree-calibration"
        ) {
            let data = read(file, genesis::LIMIT)?;
            let pin = <[u8; 32]>::from_hex(genesis_pin)?;
            let id = Digest::from_hex(image_id)?;
            let h = height.parse()?;
            if op == "check-calibration" || op == "tree-calibration" {
                if op == "tree-calibration" {
                    genesis::check_tree_calibration(pin, id, h, &data)?;
                } else {
                    genesis::check_calibration(pin, id, h, &data)?;
                }
                println!("Calibration only. Verified and reconstructed through height {h}. No budget clearance.");
            } else {
                let rebuilt = if op == "tree-replay" {
                    genesis::replay_tree(pin, id, h, &data)?
                } else {
                    genesis::replay(pin, id, h, &data)?
                };
                println!("Verified from genesis through height {h}, notes {}, nullifiers {}, charged bytes {}",rebuilt.state.notes.len(),rebuilt.state.nullifiers.len(),data.len()+genesis::EXTRA);
            }
            return Ok(());
        }
    }
    let [op, pins, src, rest @ ..] = args.as_slice() else {
        anyhow::bail!("See README.md for usage. Cold verification: replay BUNDLE GENESIS_PIN IMAGE_ID HEIGHT or check-calibration BUNDLE GENESIS_PIN IMAGE_ID HEIGHT")
    };
    let trust: Trust = serde_json::from_slice(&read(pins, PIN_LIMIT)?)?;
    if op == "verify" {
        ensure!(rest.len() == 1);
        let frame = read(src, MAX_SEGMENT)?;
        let records = verify(&trust, Digest::from_hex(&rest[0])?, &frame)?;
        println!(
            "Verified history projection through height {}, charged bytes {}. Genesis replay still required.",
            records.finality.height,
            frame.len() + FRAME_OVERHEAD
        );
        return Ok(());
    }
    ensure!(matches!(
        (op.as_str(), rest.len()),
        ("measure", 0)
            | ("execute", 3)
            | ("prove", 4)
            | ("budget", 0)
            | ("calibrate", 3)
            | ("prove-genesis", 4)
            | ("resume", 6)
            | ("tree-leaf", 7)
            | ("tree-execute", 3)
            | ("tree-merge", 4)
            | ("tree-root", 1)
            | ("tree-split", 1)
            | ("direct-source", 1)
            | ("tree-attach", 3)
    ));
    ensure!(matches!(
        trust.end_height.checked_sub(trust.prior_height),
        Some(1..=128)
    ));
    let root = Path::new(src);
    let cert = serde_json::from_slice(&read(root.join("certificate.json"), 128 << 10)?)?;
    let mut remaining = MAX_INPUT;
    let mut blocks = vec![];
    let mut count = 0;
    for h in trust.prior_height + 1..=trust.end_height {
        let frame = read(root.join(format!("{h}.fort")), remaining)?;
        remaining -= frame.len();
        let b = fort_node::packed::decode_archive(&frame)?;
        count += b.txs.len();
        ensure!(!b.txs.is_empty() && count <= MAX_ROWS);
        blocks.push(b);
    }
    let p = prepare(&trust, &blocks, &cert)?;
    drop(blocks);
    println!("Original proof checks passed. Projection only, payments {} charged before receipt {} remaining receipt allowance {} bytes",p.count(),p.history_bytes()+FRAME_OVERHEAD,p.remaining_receipt_bytes());
    if op == "measure" {
        return Ok(());
    }
    let complete = if matches!(
        op.as_str(),
        "budget"
            | "calibrate"
            | "prove-genesis"
            | "resume"
            | "tree-merge"
            | "tree-attach"
            | "tree-root"
            | "tree-split"
            | "direct-source"
            | "tree-leaf"
            | "tree-execute"
    ) {
        let notes = serde_json::from_slice(&read(root.join("genesis.json"), 8 << 20)?)?;
        let earlier: Vec<_> = serde_json::from_slice(&read(root.join("earlier.json"), 8 << 20)?)?;
        let plan = genesis::candidate(&p, &trust, &notes, &earlier)?;
        println!("Original-proof preflight only. Funded genesis pin {} height {} charged before seal {} remaining allowance {}",hex::encode(plan.pin()),trust.end_height,plan.charged_before_receipt(),plan.allowance());
        if op == "budget" {
            println!(
                "before_seal_bytes {}",
                serde_json::to_string(plan.charges())?
            );
            return Ok(());
        }
        Some(plan)
    } else {
        None
    };
    if op == "direct-source" {
        let source = complete.context("missing bootstrap")?.original_source(&p)?;
        return write_new(Path::new(&rest[0]), &source);
    }
    if op == "tree-split" {
        let dir = Path::new(&rest[0]);
        std::fs::create_dir(dir)?;
        let mut total = 0usize;
        p.visit_wallets(|i, job| {
            let data = job.job_bytes()?;
            write_new(&dir.join(format!("{i}.job")), data)?;
            total += data.len();
            Ok(())
        })?;
        println!(
            "temporary public jobs={} bytes={total}, retain originals",
            p.count()
        );
        return Ok(());
    }
    let id = Digest::from_hex(&rest[0])?;
    if op == "tree-root" {
        let t = std::time::Instant::now();
        let root = complete.context("missing bootstrap")?.wallet_root(id)?;
        println!(
            "Expected claim only. No proof. root={root} reconstruct_us={}",
            t.elapsed().as_micros()
        );
        return Ok(());
    }
    if op == "tree-merge" || op == "tree-attach" {
        let plan = complete.context("missing bootstrap")?;
        let dst = Path::new(rest.last().context("missing destination")?);
        ensure!(!dst.try_exists()?, "destination exists");
        let t = std::time::Instant::now();
        let bytes = if op == "tree-merge" {
            plan.aggregate_wallets(id, Path::new(&rest[1]), |i| {
                read(Path::new(&rest[2]).join(format!("{i}.leaf")), 2 << 20)
            })?
        } else {
            plan.attach_union(id, &read(&rest[1], 2 << 20)?)?
        };
        let charged = bytes.len() + genesis::EXTRA;
        if charged < 5000 * p.count() {
            genesis::replay_tree(plan.pin(), id, trust.end_height, &bytes)?;
            println!("Verified recursive payment replay within budget. Retain originals.");
        } else {
            println!("Calibration only. Budget failed. Retain originals.");
        }
        write_new(dst, &bytes)?;
        println!(
            "charged_bytes={charged} merge_and_check_ms={}",
            t.elapsed().as_millis()
        );
        return Ok(());
    }
    if op == "calibrate" {
        let data = complete
            .context("missing bootstrap")?
            .calibrate(id, &read(&rest[1], 2 << 20)?)?;
        write_new(Path::new(&rest[2]), &data)?;
        println!(
            "Calibration only. {} bytes including all charges. No budget clearance.",
            data.len() + genesis::EXTRA
        );
        return Ok(());
    }
    let runner = runner(id, &rest[1], &rest[2])?;
    if op == "tree-execute" {
        let t = std::time::Instant::now();
        let mut cycles = 0u64;
        p.visit_wallets(|i, leaf| {
            let result = runner.execute(&leaf)?;
            cycles = cycles.checked_add(result).context("cycle sum")?;
            println!("slot={i} user_cycles={result}");
            Ok(())
        })?;
        println!(
            "execution only, independent leaves={} cycles={cycles} elapsed_ms={}",
            p.count(),
            t.elapsed().as_millis()
        );
        return Ok(());
    }
    if op == "tree-leaf" {
        let index = rest[3].parse()?;
        return prove_job(
            &runner,
            id,
            index,
            p.wallet_leaf(index)?,
            &rest[4],
            &rest[5],
            &rest[6],
        );
    }
    if op == "resume" {
        let dst = Path::new(&rest[5]);
        ensure!(!dst.try_exists()?, "destination exists");
        let Some(receipt) = runner.resume(&p, Path::new(&rest[3]), rest[4].parse()?)? else {
            println!("Partial proof only. No archive produced.");
            return Ok(());
        };
        let plan = complete.context("bootstrap")?;
        let bundle = plan.calibrate(id, &bincode::serialize(&receipt)?)?;
        write_new(dst, &bundle)?;
        let fetched = read(dst, genesis::LIMIT)?;
        ensure!(fetched == bundle);
        genesis::check_calibration(plan.pin(), id, trust.end_height, &fetched)?;
        if bundle.len() + genesis::EXTRA < 5000 * p.count() {
            genesis::replay(plan.pin(), id, trust.end_height, &fetched)?;
            println!("Verified cold payment replay within budget. Retain originals.");
        } else {
            println!("Verified calibration only. Over budget. Retain originals.");
        }
        return Ok(());
    }
    if op == "execute" {
        println!("execution only, {} user cycles", runner.execute(&p)?);
        return Ok(());
    }
    ensure!(
        complete
            .as_ref()
            .map_or_else(|| p.remaining_receipt_bytes(), |c| c.allowance())
            > 0,
        "already over budget"
    );
    let dst = Path::new(&rest[3]);
    ensure!(!dst.try_exists()?, "destination exists");
    let receipt = runner.prove(&p)?;
    if let Some(plan) = complete {
        let bytes = plan.finish(id, &receipt)?;
        write_new(dst, &bytes)?;
        let fetched = read(dst, genesis::LIMIT)?;
        ensure!(fetched == bytes);
        genesis::replay(plan.pin(), id, trust.end_height, &fetched)?;
        println!(
            "Verified complete payment archive, {} bytes charged. Retain all originals.",
            bytes.len() + genesis::EXTRA
        );
        return Ok(());
    }
    let frame = p.finish(&trust, id, &receipt)?;
    write_new(dst, &frame)?;
    let fetched = read(dst, MAX_SEGMENT)?;
    ensure!(fetched == frame);
    verify(&trust, id, &fetched).context("unverified file, keep originals")?;
    println!(
        "Verified history projection only, {} charged bytes. Retain all originals.",
        frame.len() + FRAME_OVERHEAD
    );
    Ok(())
}
fn write_new(dst: &Path, frame: &[u8]) -> Result<()> {
    let mut f = File::options().create_new(true).write(true).open(dst)?;
    f.write_all(frame)?;
    f.sync_all()?;
    Ok(())
}
