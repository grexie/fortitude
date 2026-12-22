//! Offline only. No wallet secrets, network services or pruning commands.
use anyhow::{ensure, Context, Result};
use fort_archive_independent::{
    genesis,
    local::{image, Runner},
    prepare, verify, Trust, FRAME_OVERHEAD, MAX_INPUT, MAX_ROWS, MAX_SEGMENT, PIN_LIMIT,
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
fn main() -> Result<()> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    if let [op, user] = args.as_slice() {
        ensure!(op == "image-id");
        println!("{}", image(&read(user, 16 << 20)?)?.1);
        return Ok(());
    }
    if let [op, file, genesis_pin, image_id, height] = args.as_slice() {
        if op == "replay" || op == "check-calibration" {
            let data = read(file, genesis::LIMIT)?;
            let pin = <[u8; 32]>::from_hex(genesis_pin)?;
            let id = Digest::from_hex(image_id)?;
            let h = height.parse()?;
            if op == "check-calibration" {
                genesis::check_calibration(pin, id, h, &data)?;
                println!("Calibration only. Verified and reconstructed through height {h}. No budget clearance.");
            } else {
                let rebuilt = genesis::replay(pin, id, h, &data)?;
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
        "budget" | "calibrate" | "prove-genesis" | "resume"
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
    let id = Digest::from_hex(&rest[0])?;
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
    let runner = Runner::new(Path::new(&rest[2]), &read(&rest[1], 16 << 20)?, id)?;
    let runner = match std::env::var_os("FORT_SEGMENT_PO2") {
        None => runner,
        Some(v) => runner.with_segment_limit(v.to_str().context("invalid exponent")?.parse()?)?,
    };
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
