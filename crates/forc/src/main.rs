mod fortscan;
mod runner;

use anyhow::{bail, Result};
use clap::{Parser, Subcommand};
use serde_json::json;
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "forc",
    version,
    about = "Forlica (.for) & Solidity (.sol) smart contract compiler — deterministic integer-only compiler targeting Fortitude WASI Preview 2 contracts"
)]
struct Cli {
    /// Allow cleartext `http://` to non-loopback Fortscan endpoints (dev/testing only; default requires `https://` TLS 1.3 + X25519MLKEM768 or loopback).
    #[arg(long, env = "FORT_ALLOW_INSECURE_HTTP", global = true, default_value_t = false)]
    allow_insecure_http: bool,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Compile a `.for` Forlica or `.sol` Solidity contract (including inline Yul assembly) into a deployable `.wasm` component and/or `.solid` envelope.
    Build {
        /// Path to the `.for` or `.sol` source file.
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
    /// Compile and execute `test*()` / `testFail*()` unit tests in-process on FortVm (no devnet required).
    Test {
        /// Path to the `.for` or `.sol` test contract file.
        input: PathBuf,
        /// Optional contract name (defaults to the last contract in the file).
        #[arg(long)]
        contract: Option<String>,
        /// Run only test functions whose name or signature contains this substring.
        #[arg(long = "match")]
        filter: Option<String>,
        /// Storage layout target (`slots` or `legacy`).
        #[arg(long, value_enum, default_value = "slots")]
        storage: forc::StorageTarget,
        /// Per-test VM fuel/gas limit (default 10,000,000, matching consensus per-tx ceiling).
        #[arg(long, default_value_t = 10_000_000)]
        gas_limit: u64,
        /// Additional include directories for multi-file `import` resolution (repeatable).
        #[arg(short = 'I', long = "include")]
        include: Vec<PathBuf>,
        /// Show return data hex for passing tests.
        #[arg(short, long, default_value_t = false)]
        verbose: bool,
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
    /// Deterministically compile a `.for` contract and verify/publish its source, ABI & layout on Fortscan.
    Verify {
        /// Deployed Bech32m `fort1...` contract address.
        address: String,
        /// Path to the entry `.for` source file.
        input: PathBuf,
        /// Optional contract name (defaults to the last contract in the file).
        #[arg(long)]
        contract: Option<String>,
        /// Target Fortitude chain ID (`4314` = Maranaia Testnet, `4134` = Mainnet).
        #[arg(long, env = "FORT_CHAIN_ID", default_value_t = 4314)]
        chain: u64,
        /// Storage layout mode matching deployment (`slots` or `legacy`).
        #[arg(long, value_enum, default_value = "slots")]
        storage: forc::StorageTarget,
        /// Additional include directories for multi-file `import` resolution (repeatable).
        #[arg(short = 'I', long = "include")]
        include: Vec<PathBuf>,
        /// Optional display name override in Fortscan directory.
        #[arg(long)]
        name: Option<String>,
        /// Optional token symbol (e.g. `tFRC20`).
        #[arg(long)]
        symbol: Option<String>,
        /// Optional human-readable description.
        #[arg(long)]
        description: Option<String>,
        /// Optional constructor `init` (`0x00000000`) encoded arguments hex.
        #[arg(long)]
        init_args: Option<String>,
        /// Optional deployment block height.
        #[arg(long)]
        deploy_height: Option<u64>,
        /// Optional deployment transaction hash.
        #[arg(long)]
        deploy_tx: Option<String>,
        /// Fortscan base URL.
        #[arg(long, env = "FORTSCAN_URL", default_value = fortscan::DEFAULT_FORTSCAN_URL)]
        fortscan_url: String,
        /// Fortscan `verify`-scoped API key (`fs_live_...`).
        #[arg(long, env = "FORTSCAN_API_KEY")]
        api_key: Option<String>,
    },
    /// Query Fortscan REST API & Streamable HTTP MCP (contracts, verified `.for` sources, blocks, txs).
    Fortscan {
        #[arg(long, env = "FORTSCAN_URL", default_value = fortscan::DEFAULT_FORTSCAN_URL)]
        url: String,
        #[arg(long, env = "FORTSCAN_API_KEY")]
        api_key: Option<String>,
        #[arg(long, env = "FORT_CHAIN_ID", default_value_t = 4314)]
        chain: u64,
        #[command(subcommand)]
        action: FortscanAction,
    },
}

#[derive(Subcommand)]
enum FortscanAction {
    /// Query network status, FIP-104 supply, and indexer watermark via Fortscan MCP.
    Status,
    /// List verified & indexed contracts (optionally filtered by FRC-165 standard).
    Contracts {
        #[arg(long, default_value = "ALL")]
        category: String,
        #[arg(long, default_value_t = 50)]
        limit: u64,
    },
    /// Inspect contract metadata, detected FRC-165 standards, and FIP-115 custody.
    Contract { address: String },
    /// Fetch verified Forlica (`.for`) source files, FIP-4 ABI, and `forlica-slots-v1` layout.
    Source {
        address: String,
        /// Optional directory to extract verified `.for` source files into.
        #[arg(long)]
        out_dir: Option<PathBuf>,
        /// Omit source file bodies and return ABI/layout metadata only.
        #[arg(long, default_value_t = false)]
        abi_only: bool,
    },
    /// Search Fortscan across contracts, token names, commitments, nullifiers, and `tag32`.
    Search { query: String },
    /// Invoke any Fortscan Streamable HTTP MCP tool directly with JSON arguments.
    Mcp {
        /// MCP tool name (e.g. `fortscan_list_contracts`, `fortscan_get_verified_source`).
        tool: String,
        /// JSON object string of tool arguments.
        #[arg(long, default_value = "{}")]
        args: String,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    fortscan::set_allow_insecure_http(cli.allow_insecure_http);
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
                let manifest = forc::layout::layout_manifest_json(
                    &compiled.contract_name,
                    &compiled.layout,
                    &compiled.abi.deferred_opcodes,
                );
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
        Commands::Test {
            input,
            contract,
            filter,
            storage,
            gas_limit,
            include,
            verbose,
        } => {
            runner::run_tests(runner::TestRunConfig {
                input: &input,
                contract: contract.as_deref(),
                filter: filter.as_deref(),
                storage,
                include: &include,
                gas_limit,
                verbose,
            })?;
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
            let conflicts = forc::layout::check_upgrade_abi_and_layout(
                &old_c.layout,
                &old_c.abi,
                &new_c.layout,
                &new_c.abi,
            );
            if conflicts.is_empty() {
                println!(
                    "OK: `{}` ({} slots/fields, {} defer(s), {} circuit(s)) -> `{}` ({} slots/fields, {} defer(s), {} circuit(s)) is upgrade compatible",
                    old_c.contract_name,
                    old_c.layout.len(),
                    old_c.abi.deferred_opcodes.len(),
                    old_c.abi.circuits.len(),
                    new_c.contract_name,
                    new_c.layout.len(),
                    new_c.abi.deferred_opcodes.len(),
                    new_c.abi.circuits.len(),
                );
            } else {
                eprintln!(
                    "ERROR: upgrade compatibility conflict(s) detected ({} -> {}):",
                    old_c.contract_name, new_c.contract_name
                );
                for c in &conflicts {
                    eprintln!("  - {}: {}", c.field, c.reason);
                }
                anyhow::bail!("upgrade compatibility check failed ({} conflict(s))", conflicts.len());
            }
        }
        Commands::Verify {
            address,
            input,
            contract,
            chain,
            storage,
            include,
            name,
            symbol,
            description,
            init_args,
            deploy_height,
            deploy_tx,
            fortscan_url,
            api_key,
        } => {
            fortscan::run_verify(fortscan::VerifyArgs {
                address,
                input,
                contract,
                chain_id: chain,
                storage,
                include,
                name,
                symbol,
                description,
                init_args_hex: init_args,
                deploy_height,
                deploy_tx,
                fortscan_url,
                api_key,
            })?;
        }
        Commands::Fortscan {
            url,
            api_key,
            chain,
            action,
        } => {
            let res = match action {
                FortscanAction::Status => {
                    fortscan::run_mcp_tool(&url, api_key.as_deref(), "fortscan_status", json!({ "chain_id": chain }))?
                }
                FortscanAction::Contracts { category, limit } => fortscan::run_mcp_tool(
                    &url,
                    api_key.as_deref(),
                    "fortscan_list_contracts",
                    json!({ "chain_id": chain, "category": category, "limit": limit }),
                )?,
                FortscanAction::Contract { address } => fortscan::run_mcp_tool(
                    &url,
                    api_key.as_deref(),
                    "fortscan_get_contract",
                    json!({ "chain_id": chain, "address": address }),
                )?,
                FortscanAction::Source {
                    address,
                    out_dir,
                    abi_only,
                } => {
                    let bundle = fortscan::run_mcp_tool(
                        &url,
                        api_key.as_deref(),
                        "fortscan_get_verified_source",
                        json!({
                            "chain_id": chain,
                            "address": address,
                            "include_files": !abi_only
                        }),
                    )?;
                    if let Some(dir) = out_dir {
                        let count = fortscan::write_verified_files_to_dir(&bundle, &dir)?;
                        eprintln!("Extracted {count} verified source file(s) into {}", dir.display());
                    }
                    bundle
                }
                FortscanAction::Search { query } => fortscan::run_mcp_tool(
                    &url,
                    api_key.as_deref(),
                    "fortscan_search",
                    json!({ "chain_id": chain, "query": query }),
                )?,
                FortscanAction::Mcp { tool, args } => {
                    let parsed: serde_json::Value = serde_json::from_str(&args)?;
                    if !parsed.is_object() {
                        bail!("--args must be a JSON object");
                    }
                    fortscan::run_mcp_tool(&url, api_key.as_deref(), &tool, parsed)?
                }
            };
            println!("{}", serde_json::to_string_pretty(&res)?);
        }
    }
    Ok(())
}
