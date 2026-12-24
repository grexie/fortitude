use anyhow::Result;
use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "forc",
    version,
    about = "Forlica (.for) smart contract compiler — Solidity-style integer-only compiler targeting Fortitude WASI Preview 2 contracts"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Compile a `.for` Forlica contract into a deployable `.wasm` component and/or `.solid` envelope.
    Build {
        /// Path to the `.for` source file.
        input: PathBuf,
        /// Optional contract name (defaults to the last contract in the file).
        #[arg(long)]
        contract: Option<String>,
        /// Output path for the WASI Preview 2 `.wasm` component (defaults to `<stem>.wasm`).
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// Optional output path for a `.solid` signed/packaged envelope.
        #[arg(long)]
        solid: Option<PathBuf>,
        /// Optional output path for the FIP-4 JSON ABI.
        #[arg(long)]
        abi: Option<PathBuf>,
        /// New V7 deployments use slots. Chain 4080 requires legacy.
        #[arg(long, value_enum, default_value = "legacy")]
        storage: forc::StorageTarget,
        /// Export V7 field names, canonical types, base slots and packed offsets.
        #[arg(long, requires = "storage")]
        layout: Option<PathBuf>,
        /// Optional output path for the generated integer-only WAT disassembly.
        #[arg(long)]
        wat: Option<PathBuf>,
        /// Optional output path for compiled FIP-114 Level 2 KoalaBear STARK circuit artifacts (`.zkcirc.json`).
        #[arg(long)]
        circuits: Option<PathBuf>,
    },
    /// Parse & validate a `.for` file and print its FIP-4 selectors & FRC-165 interface IDs.
    Selectors {
        input: PathBuf,
        #[arg(long)]
        contract: Option<String>,
    },
    /// Print the FIP-4 JSON ABI for a `.for` contract.
    Abi {
        input: PathBuf,
        #[arg(long)]
        contract: Option<String>,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Build {
            input,
            contract,
            out,
            solid,
            abi,
            wat,
            circuits,
            storage,
            layout,
        } => {
            let src = std::fs::read_to_string(&input)?;
            anyhow::ensure!(
                layout.is_none() || storage == forc::StorageTarget::Slots,
                "--layout requires --storage slots"
            );
            let compiled = forc::compile_for(&src, contract.as_deref(), storage)?;
            if let Some(p) = layout {
                let manifest = serde_json::json!({"format":"forlica-slots-v1","protocol":7,"contract":compiled.contract_name,"storage":compiled.layout});
                std::fs::write(p, serde_json::to_string_pretty(&manifest)?)?;
            }
            let wasm_path = out.unwrap_or_else(|| input.with_extension("wasm"));
            std::fs::write(&wasm_path, &compiled.component_wasm)?;
            println!(
                "Compiled `{}` -> {} ({} bytes WASI P2 component, integer-only)",
                compiled.contract_name,
                wasm_path.display(),
                compiled.component_wasm.len()
            );
            if let Some(p) = solid {
                std::fs::write(&p, &compiled.solid_bytes)?;
                println!(
                    "Packaged .solid envelope -> {} ({} bytes)",
                    p.display(),
                    compiled.solid_bytes.len()
                );
            }
            if let Some(p) = abi {
                std::fs::write(&p, serde_json::to_string_pretty(&compiled.abi)?)?;
                println!("Wrote FIP-4 ABI JSON -> {}", p.display());
            }
            if let Some(p) = wat {
                std::fs::write(&p, &compiled.wat)?;
                println!("Wrote integer-only WAT -> {}", p.display());
            }
            if let Some(p) = circuits {
                std::fs::write(&p, serde_json::to_string_pretty(&compiled.circuits)?)?;
                println!(
                    "Wrote {} FIP-114 Level 2 circuit(s) -> {}",
                    compiled.circuits.len(),
                    p.display()
                );
            }
        }
        Commands::Selectors { input, contract } => {
            let src = std::fs::read_to_string(&input)?;
            let compiled = forc::compile_source(&src, contract.as_deref())?;
            println!("Contract: {}", compiled.contract_name);
            println!("FRC-165 Interface IDs:");
            for (name, id) in &compiled.abi.interface_ids {
                println!("  {name:<16} {id}");
            }
            println!("\nFIP-4 Method Selectors (SHA3-256[0..4]):");
            for entry in &compiled.abi.entries {
                println!("  {}  {}", entry.selector, entry.signature);
            }
        }
        Commands::Abi { input, contract } => {
            let src = std::fs::read_to_string(&input)?;
            let compiled = forc::compile_source(&src, contract.as_deref())?;
            println!("{}", serde_json::to_string_pretty(&compiled.abi)?);
        }
    }
    Ok(())
}
