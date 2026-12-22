use anyhow::{ensure, Result};
use std::{env, fs, io::Write, time::Instant};
fn main() -> Result<()> {
    let a: Vec<_> = env::args().collect();
    ensure!(
        (4..=5).contains(&a.len()),
        "fort-auth check|negative|prove OUTPUT_OR_DASH JOB [JOB]"
    );
    ensure!(matches!(a[1].as_str(), "check" | "prove" | "negative"));
    let mut rows = vec![];
    for (index, path) in a[3..].iter().enumerate() {
        ensure!(fs::metadata(path)?.len() <= 100000);
        let bytes = fs::read(path)?;
        ensure!(bytes.len() > 397);
        let num = |i| u32::from_le_bytes(bytes[i..i + 4].try_into().unwrap()) as usize;
        ensure!(
            num(0) >= a.len() - 3
                && (a.len() == 4 || num(0) == 2 && num(4) == index)
                && num(393) == bytes.len() - 397
        );
        rows.push((bytes[8..393].try_into()?, bytes[397..].to_vec()));
    }
    let start = Instant::now();
    let seal = fort_auth::run(&rows, a[1] == "prove", a[1] == "negative")?;
    if !seal.is_empty() {
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&a[2])?
            .write_all(&seal)?;
    }
    println!(
        "{}",
        serde_json::json!({"mode":a[1],"wallets":rows.len(),"receipt_bytes":seal.len(),"total_s":start.elapsed().as_secs_f64()})
    );
    Ok(())
}
