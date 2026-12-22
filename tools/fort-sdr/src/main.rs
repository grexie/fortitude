use anyhow::{ensure, Result};

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    ensure!(
        args.len() == 2 && args[0] == "--synthetic-32gib",
        "usage: fort-sdr --synthetic-32gib NEW_DIRECTORY (requires > 490 GiB free)"
    );
    fort_sdr::full_trial(std::path::Path::new(&args[1]))
}
