//! Offline only. No wallet secrets, network services or pruning commands.
use anyhow::{ensure, Context, Result};
use fort_archive_independent::{
    local::{image, Runner},
    prepare, verify, Trust, FRAME_OVERHEAD, PIN_LIMIT,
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
    let [op, pins, src, rest @ ..] = args.as_slice() else {
        anyhow::bail!("image-id GUEST | verify PINS FRAME ID | measure PINS SOURCE_DIR | execute PINS SOURCE_DIR ID GUEST R0VM | prove PINS SOURCE_DIR ID GUEST R0VM NEW_FRAME")
    };
    let trust: Trust = serde_json::from_slice(&read(pins, PIN_LIMIT)?)?;
    if op == "verify" {
        ensure!(rest.len() == 1);
        let frame = read(src, 512 * 5000)?;
        let records = verify(&trust, Digest::from_hex(&rest[0])?, &frame)?;
        println!(
            "verified through height {}, charged bytes {}",
            records.finality.height,
            frame.len() + FRAME_OVERHEAD
        );
        return Ok(());
    }
    ensure!(matches!(
        (op.as_str(), rest.len()),
        ("measure", 0) | ("execute", 3) | ("prove", 4)
    ));
    ensure!(matches!(
        trust.end_height.checked_sub(trust.prior_height),
        Some(1..=128)
    ));
    let root = Path::new(src);
    let cert = serde_json::from_slice(&read(root.join("certificate.json"), 128 << 10)?)?;
    let mut remaining = 64 << 20;
    let mut blocks = vec![];
    let mut count = 0;
    for h in trust.prior_height + 1..=trust.end_height {
        let frame = read(root.join(format!("{h}.fort")), remaining)?;
        remaining -= frame.len();
        let b = fort_node::packed::decode_archive(&frame)?;
        count += b.txs.len();
        ensure!(!b.txs.is_empty() && count <= 512);
        blocks.push(b);
    }
    let p = prepare(&trust, &blocks, &cert)?;
    drop(blocks);
    println!("original proof checks passed, payments {} charged before receipt {} remaining receipt allowance {} bytes",p.count(),p.history_bytes()+FRAME_OVERHEAD,p.remaining_receipt_bytes());
    if op == "measure" {
        return Ok(());
    }
    let id = Digest::from_hex(&rest[0])?;
    let runner = Runner::new(Path::new(&rest[2]), &read(&rest[1], 16 << 20)?, id)?;
    if op == "execute" {
        println!("execution only, {} user cycles", runner.execute(&p)?);
        return Ok(());
    }
    ensure!(p.remaining_receipt_bytes() > 0, "already over budget");
    let dst = Path::new(&rest[3]);
    ensure!(!dst.try_exists()?, "destination exists");
    let receipt = runner.prove(&p)?;
    let frame = p.finish(&trust, id, &receipt)?;
    let mut f = File::options().create_new(true).write(true).open(dst)?;
    f.write_all(&frame)?;
    f.sync_all()?;
    drop(f);
    let fetched = read(dst, 512 * 5000)?;
    ensure!(fetched == frame);
    verify(&trust, id, &fetched).context("unverified file, keep originals")?;
    println!(
        "verified archive {} bytes with overhead, retain all sources",
        frame.len() + FRAME_OVERHEAD
    );
    Ok(())
}
