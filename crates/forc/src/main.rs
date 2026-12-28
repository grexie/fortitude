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
        /// New V7+ deployments use slots (default). Historical Chain 4080 V1–V6 replay uses legacy.
        #[arg(long, value_enum, default_value = "slots")]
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
        /// Additional include directories for multi-file `import` resolution (repeatable).
        #[arg(short = 'I', long = "include")]
        include: Vec<PathBuf>,
    },
    /// Parse & validate a `.for` file and print its FIP-4 selectors & FRC-165 interface IDs.
    Selectors {
        input: PathBuf,
        #[arg(long)]
        contract: Option<String>,
        #[arg(long, value_enum, default_value = "slots")]
        storage: forc::StorageTarget,
        #[arg(short = 'I', long = "include")]
        include: Vec<PathBuf>,
    },
    /// Print the FIP-4 JSON ABI for a `.for` contract.
    Abi {
        input: PathBuf,
        #[arg(long)]
        contract: Option<String>,
        #[arg(long, value_enum, default_value = "slots")]
        storage: forc::StorageTarget,
        #[arg(short = 'I', long = "include")]
        include: Vec<PathBuf>,
    },
    /// Verify `FIP-1967` V7 slot storage-layout upgrade compatibility between two `.for` contracts.
    CheckUpgrade {
        /// Path to the currently deployed implementation `.for` file.
        old: PathBuf,
        /// Path to the candidate upgraded implementation `.for` file.
        new: PathBuf,
        /// Optional contract name in the old file.
        #[arg(long)]
        old_contract: Option<String>,
        /// Optional contract name in the new file.
        #[arg(long)]
        new_contract: Option<String>,
        #[arg(short = 'I', long = "include")]
        include: Vec<PathBuf>,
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
            include,
        } => {
            let src = std::fs::read_to_string(&input)?;
            anyhow::ensure!(
                layout.is_none() || storage == forc::StorageTarget::Slots,
                "--layout requires --storage slots"
            );
            let compiled = forc::compile_for_with_imports(
                &src,
                Some(&input),
                &include,
                contract.as_deref(),
                storage,
            )?;
            if storage == forc::StorageTarget::Slots
                && compiled.wat.contains("\"delegate-call\"")
                && !compiled.layout.is_empty()
            {
                eprintln!(
                    "warning: `{}` uses `delegatecall` while declaring {} slot-based state variable(s) starting at slot 0. \
                     Because `delegatecall` executes target code in the caller's storage, any colliding slot written by the target \
                     (e.g. a non-zero `tag32` overwriting a `bytes` slot) will trap with `invalid FIP-4 bytes header`. \
                     Match storage layouts explicitly or store proxy metadata in FIP-1967 hash-derived slots.",
                    compiled.contract_name,
                    compiled.layout.len()
                );
            }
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
        Commands::Selectors {
            input,
            contract,
            storage,
            include,
        } => {
            let src = std::fs::read_to_string(&input)?;
            let compiled = forc::compile_for_with_imports(
                &src,
                Some(&input),
                &include,
                contract.as_deref(),
                storage,
            )?;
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
        Commands::Abi {
            input,
            contract,
            storage,
            include,
        } => {
            let src = std::fs::read_to_string(&input)?;
            let compiled = forc::compile_for_with_imports(
                &src,
                Some(&input),
                &include,
                contract.as_deref(),
                storage,
            )?;
            println!("{}", serde_json::to_string_pretty(&compiled.abi)?);
        }
        Commands::CheckUpgrade {
            old,
            new,
            old_contract,
            new_contract,
            include,
        } => {
            let old_src = std::fs::read_to_string(&old)?;
            let new_src = std::fs::read_to_string(&new)?;
            let old_c = forc::compile_for_with_imports(
                &old_src,
                Some(&old),
                &include,
                old_contract.as_deref(),
                forc::StorageTarget::Slots,
            )?;
            let new_c = forc::compile_for_with_imports(
                &new_src,
                Some(&new),
                &include,
                new_contract.as_deref(),
                forc::StorageTarget::Slots,
            )?;
            let conflicts = forc::layout::check_upgrade_layout(&old_c.layout, &new_c.layout);
            if conflicts.is_empty() {
                println!(
                    "OK: `{}` ({} slots/fields) -> `{}` ({} slots/fields) is storage-layout compatible",
                    old_c.contract_name,
                    old_c.layout.len(),
                    new_c.contract_name,
                    new_c.layout.len()
                );
            } else {
                eprintln!(
                    "ERROR: storage-layout upgrade conflict(s) detected ({} -> {}):",
                    old_c.contract_name, new_c.contract_name
                );
                for c in &conflicts {
                    eprintln!("  - {}: {}", c.field, c.reason);
                }
                anyhow::bail!("storage-layout upgrade check failed ({} conflict(s))", conflicts.len());
            }
        }
    }
    Ok(())
}
