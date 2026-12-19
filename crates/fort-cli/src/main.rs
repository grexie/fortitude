use anyhow::{anyhow, Context, Result};
use bytes::Bytes;
use clap::{Parser, Subcommand};
use fort_crypto::{
    compute_value_commitment, random_bytes, Address, EncryptedNote, HashShieldedEngine,
    NoteMerklePath, PqKeypair, ShieldedPaymentAddress, ShieldedWallet, SigAlg, SpendWitness,
    NATIVE_FORT_ASSET_ID,
};
use fort_node::{
    default_genesis_hash, start_rpc_server, FortNode, NodeConfig, PublicTxBody, RpcQueueConfig,
    ShieldedTxBody, TxBody, TxEnvelope, TxKind, TxWitness, DEFAULT_CHAIN_ID,
};
use fort_state::{MemoryStateProvider, ShieldedNoteRecord, SqliteStateProvider, StateProvider};
use fort_vm::FortVm;
use http::{Method, Request};
use http_body_util::{BodyExt, Full};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use serde_json::Value;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

#[derive(Parser)]
#[command(
    name = "fort",
    version,
    about = "Fortitude (FORT) — Quantum-Resistant, Privacy-Preserving Solid Chain CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate a NIST Post-Quantum signing keypair (ML-DSA-65, ML-DSA-87, or SLH-DSA).
    Keygen {
        #[arg(long, default_value = "ml-dsa-65")]
        alg: String,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Generate a full privacy-preserving ShieldedWallet (spend key + ML-KEM-768 viewing key).
    WalletInit {
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Scan encrypted notes from RPC privately on-device and compute your shielded balance.
    Scan {
        #[arg(long)]
        wallet: PathBuf,
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
    },
    /// Submit an unlinkable shielded FORT transfer (hides sender, recipient, and amount).
    ShieldedSend {
        #[arg(long)]
        wallet: PathBuf,
        /// Path to recipient's ShieldedPaymentAddress JSON file.
        #[arg(long)]
        to_address: PathBuf,
        #[arg(long)]
        leaf_index: u64,
        #[arg(long)]
        amount: u128,
        #[arg(long, default_value_t = 5_000_000)]
        fee: u128,
        #[arg(long, default_value = "")]
        memo: String,
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
    },
    /// Validate (integer-only gate), sign, and deploy a `.solid` / `.wasm` / `.wat` contract.
    Deploy {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        contract: PathBuf,
        #[arg(long, default_value_t = 0)]
        nonce: u64,
        #[arg(long, default_value_t = 2_000_000)]
        gas_limit: u64,
        #[arg(long, default_value_t = 100)]
        gas_price: u128,
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
    },
    /// Invoke a deployed contract anonymously via a shielded transaction (never exposes user address).
    Call {
        #[arg(long)]
        wallet: PathBuf,
        #[arg(long)]
        contract: String,
        #[arg(long)]
        leaf_index: u64,
        #[arg(long, default_value = "")]
        payload_hex: String,
        #[arg(long, default_value_t = 0)]
        value: u128,
        /// Use contract-scoped pseudonym instead of fresh one-time unlinkable caller_tag.
        #[arg(long, default_value_t = false)]
        scoped: bool,
        #[arg(long, default_value_t = 20_000_000)]
        fee: u128,
        #[arg(long, default_value_t = 2_000_000)]
        gas_limit: u64,
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
    },
    /// Query public account balance & nonce.
    Balance {
        address: String,
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
    },
    /// Query node status and latest Merkle roots.
    Status {
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
    },
    /// Start a Fortitude PoA validator & bounded-queue JSON-RPC / REST server.
    Node {
        #[arg(long, default_value = "127.0.0.1:8545")]
        bind: SocketAddr,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long, default_value_t = 300)]
        slot_ms: u64,
        #[arg(long, default_value_t = 256)]
        max_inflight: usize,
        #[arg(long, default_value_t = 16)]
        max_per_client: usize,
    },
}

async fn write_secret_file(path: &PathBuf, contents: &str) -> Result<()> {
    std::fs::write(path, contents)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

async fn http_get_json(url: &str) -> Result<Value> {
    let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
    let req = Request::builder()
        .method(Method::GET)
        .uri(url)
        .body(Full::new(Bytes::new()))?;
    let resp = client.request(req).await.context("HTTP GET failed")?;
    let status = resp.status();
    let body = resp.into_body().collect().await?.to_bytes();
    if !status.is_success() {
        return Err(anyhow!(
            "HTTP {status}: {}",
            String::from_utf8_lossy(&body)
        ));
    }
    Ok(serde_json::from_slice(&body)?)
}

async fn http_post_json(url: &str, payload: &impl serde::Serialize) -> Result<Value> {
    let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
    let bytes = serde_json::to_vec(payload)?;
    let req = Request::builder()
        .method(Method::POST)
        .uri(url)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(bytes)))?;
    let resp = client.request(req).await.context("HTTP POST failed")?;
    let status = resp.status();
    let body = resp.into_body().collect().await?.to_bytes();
    if !status.is_success() {
        return Err(anyhow!(
            "HTTP {status}: {}",
            String::from_utf8_lossy(&body)
        ));
    }
    Ok(serde_json::from_slice(&body)?)
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let cli = Cli::parse();

    match cli.command {
        Commands::Keygen { alg, out } => {
            let sig_alg = SigAlg::parse(&alg)?;
            let kp = PqKeypair::generate(sig_alg)?;
            let addr = kp.address();
            if let Some(path) = out {
                write_secret_file(&path, &serde_json::to_string_pretty(&kp)?).await?;
                println!(
                    "Saved {} keypair (mode 0600) to {}",
                    sig_alg.as_str(),
                    path.display()
                );
            } else {
                println!("{}", serde_json::to_string_pretty(&kp)?);
            }
            println!("Address: {}", addr.to_bech32m());
        }

        Commands::WalletInit { out } => {
            let wallet = ShieldedWallet::generate()?;
            let pay_addr = wallet.payment_address();
            if let Some(path) = out {
                write_secret_file(&path, &serde_json::to_string_pretty(&wallet)?).await?;
                let pub_path = path.with_extension("pub.json");
                std::fs::write(&pub_path, serde_json::to_string_pretty(&pay_addr)?)?;
                println!(
                    "Saved private ShieldedWallet (mode 0600) to {}",
                    path.display()
                );
                println!("Saved shareable PaymentAddress to {}", pub_path.display());
            } else {
                println!("{}", serde_json::to_string_pretty(&wallet)?);
            }
            println!("Payment Display ID: {}", pay_addr.display_id.to_bech32m());
        }

        Commands::Scan { wallet, rpc } => {
            let w: ShieldedWallet = serde_json::from_slice(&std::fs::read(&wallet)?)?;
            let notes_val = http_get_json(&format!("{rpc}/notes?from=0&limit=1000")).await?;
            let records: Vec<ShieldedNoteRecord> = serde_json::from_value(notes_val)?;
            let mut total: u128 = 0;
            let mut owned = 0usize;
            for rec in records {
                if let Some(note) = w.try_open_note(&rec.commitment, &rec.encrypted_note) {
                    owned += 1;
                    total = total.saturating_add(note.value);
                    println!(
                        "leaf={} value={} cm={}",
                        rec.leaf_index,
                        note.value,
                        hex::encode(rec.commitment)
                    );
                }
            }
            println!("Owned notes: {owned} | Total private balance: {total} base units");
        }

        Commands::ShieldedSend {
            wallet,
            to_address,
            leaf_index,
            amount,
            fee,
            memo,
            rpc,
        } => {
            let w: ShieldedWallet = serde_json::from_slice(&std::fs::read(&wallet)?)?;
            let recipient: ShieldedPaymentAddress =
                serde_json::from_slice(&std::fs::read(&to_address)?)?;

            let notes_val = http_get_json(&format!("{rpc}/notes?from={leaf_index}&limit=1")).await?;
            let recs: Vec<ShieldedNoteRecord> = serde_json::from_value(notes_val)?;
            let rec = recs
                .into_iter()
                .next()
                .ok_or_else(|| anyhow!("note leaf {leaf_index} not found"))?;
            let spend_note = w
                .try_open_note(&rec.commitment, &rec.encrypted_note)
                .ok_or_else(|| anyhow!("wallet does not own note leaf {leaf_index}"))?;

            let path_val = http_get_json(&format!("{rpc}/note-path/{leaf_index}")).await?;
            let anchor_hex = path_val["note_root"]
                .as_str()
                .ok_or_else(|| anyhow!("missing note_root"))?;
            let anchor_root: [u8; 32] = hex::decode(anchor_hex)?
                .try_into()
                .map_err(|_| anyhow!("invalid note_root length"))?;
            let merkle_path: NoteMerklePath = serde_json::from_value(path_val["path"].clone())?;

            let change = spend_note
                .value
                .checked_sub(amount.saturating_add(fee))
                .ok_or_else(|| anyhow!("insufficient shielded note value"))?;

            let (out_recip, enc_recip) =
                EncryptedNote::seal(&recipient, amount, NATIVE_FORT_ASSET_ID, memo.as_bytes())?;
            let (out_change, enc_change) = if change > 0 {
                EncryptedNote::seal(&w.payment_address(), change, NATIVE_FORT_ASSET_ID, b"change")?
            } else {
                EncryptedNote::seal_decoy()?
            };

            let nf = w.nullifier_for(&spend_note);
            let val_blinding = random_bytes::<32>()?;
            let val_cm = compute_value_commitment(0, &val_blinding);
            let caller_tag = random_bytes::<32>()?;

            let body = TxBody {
                chain_id: DEFAULT_CHAIN_ID,
                gas_limit: 200_000,
                gas_price: 100,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::Shielded(ShieldedTxBody {
                    anchor_root,
                    nullifiers: vec![nf],
                    output_commitments: vec![out_recip.commitment(), out_change.commitment()],
                    encrypted_notes: vec![enc_recip, enc_change],
                    attached_value_commitment: val_cm,
                    disclosed_value: None,
                    fee,
                    caller_tag,
                    target_contract: None,
                    deploy_salt: None,
                    payload: vec![],
                }),
            };
            let pub_inputs = body
                .shielded_public_inputs(default_genesis_hash(DEFAULT_CHAIN_ID))
                .unwrap();
            let proof = HashShieldedEngine::prove(
                &w,
                &[SpendWitness {
                    note: spend_note,
                    merkle_path,
                }],
                &[out_recip, out_change],
                0,
                &val_blinding,
                &pub_inputs,
            )?;

            let env = TxEnvelope {
                body,
                witness: TxWitness::Shielded(proof),
            };
            let resp = http_post_json(&format!("{rpc}/tx"), &env).await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }

        Commands::Deploy {
            key,
            contract,
            nonce,
            gas_limit,
            gas_price,
            rpc,
        } => {
            let kp: PqKeypair = serde_json::from_slice(&std::fs::read(&key)?)?;
            let raw = std::fs::read(&contract)?;
            // Pre-validate locally via FortVm integer-only gate before paying gas!
            let vm = FortVm::with_defaults()?;
            let prepared = vm.prepare_contract(&raw)?;
            println!(
                "Validated integer-only contract (code_hash={})",
                hex::encode(prepared.code_hash)
            );

            let body = TxBody {
                chain_id: DEFAULT_CHAIN_ID,
                gas_limit,
                gas_price,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::Public(PublicTxBody {
                    nonce,
                    to: None,
                    value: 0,
                    data: prepared.component_bytes,
                }),
            };
            let env = TxEnvelope::sign_public(body, &kp)?;
            let resp = http_post_json(&format!("{rpc}/tx"), &env).await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }

        Commands::Call {
            wallet,
            contract,
            leaf_index,
            payload_hex,
            value,
            scoped,
            fee,
            gas_limit,
            rpc,
        } => {
            let w: ShieldedWallet = serde_json::from_slice(&std::fs::read(&wallet)?)?;
            let contract_addr = Address::parse(&contract)?;
            let payload = if payload_hex.is_empty() {
                vec![]
            } else {
                hex::decode(payload_hex.trim_start_matches("0x"))?
            };

            let notes_val = http_get_json(&format!("{rpc}/notes?from={leaf_index}&limit=1")).await?;
            let recs: Vec<ShieldedNoteRecord> = serde_json::from_value(notes_val)?;
            let rec = recs
                .into_iter()
                .next()
                .ok_or_else(|| anyhow!("note leaf {leaf_index} not found"))?;
            let spend_note = w
                .try_open_note(&rec.commitment, &rec.encrypted_note)
                .ok_or_else(|| anyhow!("wallet does not own note leaf {leaf_index}"))?;

            let path_val = http_get_json(&format!("{rpc}/note-path/{leaf_index}")).await?;
            let anchor_root: [u8; 32] = hex::decode(path_val["note_root"].as_str().unwrap_or(""))?
                .try_into()
                .map_err(|_| anyhow!("invalid note_root"))?;
            let merkle_path: NoteMerklePath = serde_json::from_value(path_val["path"].clone())?;

            let change = spend_note
                .value
                .checked_sub(value.saturating_add(fee))
                .ok_or_else(|| anyhow!("insufficient shielded note value for value + fee"))?;

            let (out_change, enc_change) =
                EncryptedNote::seal(&w.payment_address(), change, NATIVE_FORT_ASSET_ID, b"change")?;
            let (out_decoy, enc_decoy) = EncryptedNote::seal_decoy()?;

            let nf = w.nullifier_for(&spend_note);
            let val_blinding = random_bytes::<32>()?;
            let val_cm = compute_value_commitment(value, &val_blinding);
            let caller_tag = if scoped {
                w.derive_caller_tag(&contract_addr, None)
            } else {
                w.derive_caller_tag(&contract_addr, Some(random_bytes::<32>()?))
            };

            let body = TxBody {
                chain_id: DEFAULT_CHAIN_ID,
                gas_limit,
                gas_price: 100,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::Shielded(ShieldedTxBody {
                    anchor_root,
                    nullifiers: vec![nf],
                    output_commitments: vec![out_change.commitment(), out_decoy.commitment()],
                    encrypted_notes: vec![enc_change, enc_decoy],
                    attached_value_commitment: val_cm,
                    disclosed_value: None,
                    fee,
                    caller_tag,
                    target_contract: Some(contract_addr),
                    deploy_salt: None,
                    payload,
                }),
            };
            let pub_inputs = body
                .shielded_public_inputs(default_genesis_hash(DEFAULT_CHAIN_ID))
                .unwrap();
            let proof = HashShieldedEngine::prove(
                &w,
                &[SpendWitness {
                    note: spend_note,
                    merkle_path,
                }],
                &[out_change, out_decoy],
                value,
                &val_blinding,
                &pub_inputs,
            )?;

            let env = TxEnvelope {
                body,
                witness: TxWitness::Shielded(proof),
            };
            let resp = http_post_json(&format!("{rpc}/tx"), &env).await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }

        Commands::Balance { address, rpc } => {
            let val = http_get_json(&format!("{rpc}/account/{address}")).await?;
            println!("{}", serde_json::to_string_pretty(&val)?);
        }

        Commands::Status { rpc } => {
            let val = http_get_json(&format!("{rpc}/status")).await?;
            println!("{}", serde_json::to_string_pretty(&val)?);
        }

        Commands::Node {
            bind,
            db,
            slot_ms,
            max_inflight,
            max_per_client,
        } => {
            let provider: Arc<dyn StateProvider> = match db {
                Some(path) => Arc::new(SqliteStateProvider::open(path)?),
                None => Arc::new(MemoryStateProvider::new()),
            };
            let mut cfg = NodeConfig::devnet_default()?;
            cfg.slot_interval = Duration::from_millis(slot_ms);
            let vm = FortVm::with_defaults()?;
            let node = FortNode::new(cfg, provider, vm);

            let _producer = node.start_block_producer(false);
            let rpc = start_rpc_server(
                node.clone(),
                bind,
                RpcQueueConfig {
                    max_global_inflight: max_inflight,
                    max_inflight_per_client: max_per_client,
                    ..Default::default()
                },
            )
            .await?;

            tracing::info!(
                "Fortitude (FORT) node listening on http://{} (slot={}ms, validator={})",
                rpc.local_addr(),
                slot_ms,
                node.validator_address().to_bech32m()
            );

            tokio::signal::ctrl_c().await?;
            rpc.shutdown().await;
            _producer.shutdown().await;
        }
    }

    Ok(())
}
