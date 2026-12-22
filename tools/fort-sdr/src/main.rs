use anyhow::{ensure, Result};

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() == 4
        && matches!(
            args[0].to_str(),
            Some("--repair-fixture" | "--repair-8mib" | "--repair-32gib")
        )
    {
        let mut digest = [0; 32];
        hex::decode_to_slice(args[3].to_str().unwrap_or_default(), &mut digest)?;
        if args[0] != "--repair-fixture" {
            return fort_sdr::repair_padded(
                std::path::Path::new(&args[1]),
                std::path::Path::new(&args[2]),
                digest,
                args[0] == "--repair-32gib",
            );
        }
        return fort_sdr::repair_fixture(
            std::path::Path::new(&args[1]),
            std::path::Path::new(&args[2]),
            digest,
        );
    }
    ensure!(
        args.len() == 2 && args[0] == "--synthetic-32gib",
        "usage: fort-sdr --synthetic-32gib NEW_DIRECTORY (requires > 490 GiB free) or (--repair-fixture | --repair-8mib | --repair-32gib) NEW_DIRECTORY PACKED_PREFIX COMM_D"
    );
    fort_sdr::full_trial(std::path::Path::new(&args[1]))
}
