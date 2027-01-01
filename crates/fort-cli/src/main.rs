mod cli_http;
mod fortscan;
mod legacy_mint;
mod privacy_sync;
mod prover_daemon;
use anyhow::{anyhow, Context, Result};
use bytes::Bytes;
use clap::{Parser, Subcommand};
use cli_http::{
    http_get_json, http_post_binary, http_post_json, http_request_raw, is_insecure_http_allowed,
    set_allow_insecure_http,
};
use fort_crypto::{
    compute_value_commitment, random_bytes, randomize_shielded_outputs, sha3_256, Address,
    EncryptedNote, PqKeypair, ShieldedPaymentAddress, ShieldedWallet, SigAlg, SpendWitness,
    StarkShieldedEngine, NATIVE_FORT_ASSET_ID,
};
use fort_node::{
    bootstrap_from_archive, bootstrap_from_quorum_with_archive, default_genesis_hash,
    start_rpc_server, start_sync_server_with_upstream, BlockArchiver, FaucetConfig,
    FinalityCertificate, FortNode, NodeConfig, NoopArchiver, RpcQueueConfig, S3ArchiveConfig,
    S3RequesterPaysArchiver, ShieldedTxBody, TestnetFaucet, TxBody, TxEnvelope, TxKind, TxWitness,
    DEFAULT_CHAIN_ID,
};
use fort_state::{MemoryStateProvider, SqliteStateProvider, StateProvider};
use fort_vm::FortVm;
use http::Method;
use privacy_sync::{
    build_randomized_shielded_tx_for_protocol, collect_spent_nullifiers_bulk,
    load_seed_bytes_secure, open_note_compat, seal_note_for_recipient, seal_recipient_input,
    sync_and_find_commitment, sync_and_prepare_spend_leaf, sync_note_tree_bulk,
    ShieldedTxBuildParams, STANDARD_SHIELDED_GAS_PRICE,
};
use serde_json::Value;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

const DEFAULT_CLI_PROTOCOL_VERSION: u32 = 17;
const DEFAULT_DEPLOY_INIT_GAS_LIMIT: u64 = 5_000_000;
/// Exact FIP-100 `fixed-fort-v1` base fee floor for a `5_000_000`-fuel creator-init call (`LIVE-006`):
/// `CALL * (DEFAULT_DEPLOY_INIT_GAS_LIMIT / SIMPLE_CALL_FUEL) = 5_000_000_000_000` base units.
const DEFAULT_DEPLOY_INIT_FEE: u128 = fort_node::economics::CALL
    * (DEFAULT_DEPLOY_INIT_GAS_LIMIT as u128 / fort_node::economics::SIMPLE_CALL_FUEL as u128);

/// Builds a protocol-aware `FortVm` for local CLI contract prevalidation (`LIVE-005`), ensuring
/// Protocol V15+ `FIP-117` (`solid:chain-ctx/deferred@0.1.0`) and earlier host imports link cleanly.
fn prevalidate_vm_for_protocol(
    protocol_version: u32,
    chain_id: u64,
    genesis_hash: [u8; 32],
) -> Result<FortVm> {
    Ok(FortVm::with_defaults()?
        .for_protocol(protocol_version)
        .with_chain_context(chain_id, genesis_hash))
}

#[derive(Parser)]
#[command(
    name = "fort",
    version,
    about = "Fortitude (FORT) — Quantum-Resistant, Privacy-Preserving Solid Chain CLI"
)]
struct Cli {
    /// Explicitly allow plaintext `http://` to non-loopback endpoints (insecure; dev/test only, `PQ-006`).
    #[arg(long, global = true, env = "FORT_ALLOW_INSECURE_HTTP", default_value_t = false)]
    allow_insecure_http: bool,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Offline FIP-100 mainnet simulation. No wallet, network access or transaction.
    FeePreview {
        #[arg(long, value_parser = ["transfer", "call", "deploy"])]
        operation: String,
        #[arg(long, default_value_t = 100_000)]
        call_fuel: u64,
        #[arg(long, default_value_t = 65_536)]
        code_bytes: u64,
        /// Optional tip in FORT base units.
        #[arg(long, default_value_t = 0)]
        tip: u128,
        /// Reject a total above this many FORT base units.
        #[arg(long)]
        max_total: u128,
    },
    /// Generate a NIST Post-Quantum signing keypair (ML-DSA-65, ML-DSA-87, or SLH-DSA).
    Keygen {
        #[arg(long, default_value = "ml-dsa-65")]
        alg: String,
        #[arg(long)]
        out: Option<PathBuf>,
        /// Read 32-byte hex seed from a mode-0600 file (`NETWORK-016` safe secret input).
        #[arg(long)]
        seed_file: Option<PathBuf>,
        /// Read 32-byte hex seed from stdin (`NETWORK-016` safe secret input).
        #[arg(long, default_value_t = false)]
        seed_stdin: bool,
        /// DEPRECATED in CLI argv (`NETWORK-016`): hex seed for deterministic keypair derivation;
        /// prefer `--seed-file` (mode 0600), `--seed-stdin`, or `FORT_KEYGEN_SEED_HEX` env var.
        #[arg(long, env = "FORT_KEYGEN_SEED_HEX", hide = true)]
        seed_hex: Option<String>,
    },
    /// Generate a full privacy-preserving ShieldedWallet (spend key + ML-KEM-1024 viewing key, FIP-118).
    WalletInit {
        #[arg(long)]
        out: Option<PathBuf>,
        /// Optional mode-0600 file containing a 32-byte hex master seed (uses KDF-v2 by default, `PQ-010`).
        #[arg(long)]
        seed_file: Option<PathBuf>,
        /// Read 32-byte hex master seed from stdin (`NETWORK-016`).
        #[arg(long, default_value_t = false)]
        seed_stdin: bool,
        /// DEPRECATED in CLI argv (`NETWORK-016`): prefer `--seed-file`, `--seed-stdin`, or `FORT_WALLET_SEED_HEX`.
        #[arg(long, env = "FORT_WALLET_SEED_HEX", hide = true)]
        seed_hex: Option<String>,
        /// Use legacy v1 master-seed derivation (`ShieldedWallet::from_master_seed`) for historical recovery (`PQ-010`).
        #[arg(long, default_value_t = false)]
        legacy_v1: bool,
    },
    /// Derive an unlinkable per-alias ML-DSA-65 `ownerPk` keypair for `FRC-135` alias registration (`PRIVACY-008`).
    AliasKey {
        #[arg(long)]
        wallet: PathBuf,
        /// Alias identifier / context string (e.g. `alice.fort`).
        #[arg(long)]
        alias: String,
        /// Optional output path to save the derived ML-DSA-65 keypair (atomic mode 0600).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Scan encrypted notes from RPC privately on-device via bulk `/notes` (zero per-note RPC probes, `PRIVACY-001`).
    Scan {
        #[arg(long)]
        wallet: PathBuf,
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
        #[arg(long, env = "FORT_CHAIN_ID", default_value_t = DEFAULT_CHAIN_ID)]
        chain_id: u64,
        /// Skip bulk block nullifier scanning (faster offline listing; all notes show `spent=false`).
        #[arg(long, default_value_t = false)]
        skip_spent: bool,
        /// Legacy flag (spent-nullifier checking via batched `/blocks` is now enabled by default, `QS-4`).
        #[arg(long, default_value_t = false, hide = true)]
        check_spent: bool,
    },
    /// Submit an unlinkable shielded FORT transfer (hides sender, recipient, and amount; bulk local Merkle sync).
    ShieldedSend {
        #[arg(long)]
        wallet: PathBuf,
        /// Recipient `forts3:...` shielded payment address (FIP-118 ML-KEM-1024) OR path to ShieldedPaymentAddress JSON file.
        #[arg(long)]
        to_address: String,
        #[arg(long)]
        leaf_index: u64,
        #[arg(long)]
        amount: u128,
        /// Shielded fee in base units (defaults to the FIP-100 transfer base fee floor: 50,000,000,000).
        #[arg(long, default_value_t = fort_node::economics::TRANSFER)]
        fee: u128,
        #[arg(long, default_value = "")]
        memo: String,
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
        #[arg(long, env = "FORT_CHAIN_ID", default_value_t = DEFAULT_CHAIN_ID)]
        chain_id: u64,
        /// Optional path to a canonical `GenesisDocument` JSON file (`PQ-008` / `CONSENSUS-006`).
        #[arg(long, env = "FORT_GENESIS_FILE")]
        genesis_file: Option<PathBuf>,
        /// Opt in to chain- & commitment-bound v2 note encryption (`PQ-009`; defaults to v1 for libfortitude/Honeypot wallet compatibility).
        #[arg(long, default_value_t = false)]
        note_v2: bool,
    },
    /// Validate (integer-only gate) and deploy a `.solid` / `.wasm` contract anonymously via ZK-STARK (`[P0-14]`).
    Deploy {
        #[arg(long)]
        wallet: PathBuf,
        #[arg(long)]
        contract: PathBuf,
        #[arg(long)]
        leaf_index: u64,
        /// Shielded fee in base units (defaults to the FIP-100 deploy base fee floor for the contract size).
        #[arg(long)]
        fee: Option<u128>,
        #[arg(long, default_value_t = 5_000_000)]
        gas_limit: u64,
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
        #[arg(long, env = "FORT_CHAIN_ID", default_value_t = DEFAULT_CHAIN_ID)]
        chain_id: u64,
        /// Optional path to a canonical `GenesisDocument` JSON file (`PQ-008` / `CONSENSUS-006`).
        #[arg(long, env = "FORT_GENESIS_FILE")]
        genesis_file: Option<PathBuf>,
        /// Lock `0x00000000` creator-only initialization (`FORTDEP1`) to this wallet's contract-scoped
        /// caller tag so the contract can be initialized after deployment (auto-enabled by `--init-calldata`).
        #[arg(long, default_value_t = false)]
        creator_init: bool,
        /// Optional FIP-4 constructor `init` calldata hex starting with `0x00000000` to automatically
        /// execute immediately after the deploy transaction confirms (implies `--creator-init`).
        #[arg(long, conflicts_with = "init_calldata_file")]
        init_calldata: Option<String>,
        /// Optional path to raw binary (or 0x-hex) FIP-4 constructor `init` calldata starting with
        /// `0x00000000` to automatically execute immediately after deploy (implies `--creator-init`).
        #[arg(long, conflicts_with = "init_calldata")]
        init_calldata_file: Option<PathBuf>,
        /// Gas limit for the follow-up `--init-calldata` transaction (default 5,000,000).
        #[arg(long, default_value_t = DEFAULT_DEPLOY_INIT_GAS_LIMIT)]
        init_gas_limit: u64,
        /// Shielded fee in base units for the follow-up `--init-calldata` transaction
        /// (default 5,000,000,000,000 — exact FIP-100 base fee floor for `init_gas_limit = 5,000,000`).
        #[arg(long, default_value_t = DEFAULT_DEPLOY_INIT_FEE)]
        init_fee: u128,
        /// Optional 32-byte (64-hex) deterministic deploy salt (random if omitted).
        #[arg(long)]
        deploy_salt: Option<String>,
        /// Automatically verify & publish Forlica source, ABI, layout, and L2 circuits on Fortscan after deployment.
        #[arg(long, default_value_t = false)]
        verify: bool,
        /// Path to entry `.for` source file (auto-discovers `<contract_stem>.for` if omitted).
        #[arg(long)]
        source: Option<PathBuf>,
        /// Optional path to FIP-4 JSON ABI file (auto-discovers `<contract_stem>.abi.json` if omitted).
        #[arg(long)]
        abi: Option<PathBuf>,
        /// Optional path to `forlica-slots-v1` layout manifest (auto-discovers `<contract_stem>.layout.json`).
        #[arg(long)]
        layout: Option<PathBuf>,
        /// Optional path to compiled FIP-114 L2 circuits JSON (auto-discovers `<contract_stem>.circuits.json`).
        #[arg(long)]
        circuits: Option<PathBuf>,
        /// Storage mode used when compiling (`slots` or `legacy`).
        #[arg(long, default_value = "slots")]
        storage: String,
        /// Optional contract display name for Fortscan directory.
        #[arg(long)]
        name: Option<String>,
        /// Optional token symbol for Fortscan directory.
        #[arg(long)]
        symbol: Option<String>,
        /// Optional human-readable description for Fortscan.
        #[arg(long)]
        description: Option<String>,
        /// Optional constructor `init` (`0x00000000`) encoded args hex.
        #[arg(long)]
        init_args_hex: Option<String>,
        /// Fortscan base URL for `--verify`.
        #[arg(long, env = "FORTSCAN_URL", default_value = fortscan::DEFAULT_FORTSCAN_URL)]
        fortscan_url: String,
        /// Fortscan `verify`-scoped API key (`fs_live_...`).
        #[arg(long, env = "FORTSCAN_API_KEY")]
        fortscan_api_key: Option<String>,
        /// Opt in to v2 note encryption for change notes (`PQ-009`; defaults to v1 for universal wallet compatibility).
        #[arg(long, default_value_t = false)]
        note_v2: bool,
    },
    /// Invoke a deployed contract anonymously via a shielded transaction (never exposes user address).
    Call {
        #[arg(long)]
        wallet: PathBuf,
        #[arg(long)]
        contract: String,
        #[arg(long)]
        leaf_index: u64,
        #[arg(long, default_value = "", conflicts_with = "payload_file")]
        payload_hex: String,
        /// Optional path to raw binary (or 0x-hex / .hex) calldata file (useful for large FIP-114 Level 2 ZK-STARK proofs).
        #[arg(long, conflicts_with = "payload_hex")]
        payload_file: Option<PathBuf>,
        #[arg(long, default_value_t = 0)]
        value: u128,
        /// Use contract-scoped pseudonym instead of fresh one-time unlinkable caller_tag.
        #[arg(long, default_value_t = false)]
        scoped: bool,
        /// Shielded fee in base units (defaults to the FIP-100 call base fee floor for `--gas-limit`).
        #[arg(long)]
        fee: Option<u128>,
        #[arg(long, default_value_t = 2_000_000)]
        gas_limit: u64,
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
        #[arg(long, env = "FORT_CHAIN_ID", default_value_t = DEFAULT_CHAIN_ID)]
        chain_id: u64,
        /// Optional path to a canonical `GenesisDocument` JSON file (`PQ-008` / `CONSENSUS-006`).
        #[arg(long, env = "FORT_GENESIS_FILE")]
        genesis_file: Option<PathBuf>,
        /// Opt in to v2 note encryption for change notes (`PQ-009`; defaults to v1 for universal wallet compatibility).
        #[arg(long, default_value_t = false)]
        note_v2: bool,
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
    /// Start a Fortitude node (`--role validator` disables public RPC; `--role observer` runs a non-voting standby validator; `--role rpc` runs rate-limited RPC & optional shielded faucet).
    Node {
        /// Fast local single-node devnet preset matching live Maranaia Protocol V14:
        /// sets `--role full --consensus bft --protocol-v14 --bft-produce-empty false --min-quorum 1`
        /// with a compact 1-seal prover tier for low local memory footprint.
        #[arg(long, default_value_t = false)]
        dev: bool,
        /// Node role: `validator` (root consensus node, public RPC OFF!), `observer` (non-voting standby validator, public RPC OFF!), `rpc` (public rate-limited RPC + optional faucet), or `full` (devnet all-in-one).
        #[arg(long, default_value = "full")]
        role: String,
        /// Shorthand alias for `--role observer`: pre-sync and verify BFT finality over P2P without validator roster membership or public RPC (`[NEW-M2]`).
        #[arg(long, env = "FORT_OBSERVER", default_value_t = false)]
        observer: bool,
        #[arg(long, default_value = "0.0.0.0:8545")]
        bind: SocketAddr,
        /// Internal consensus & peer state-sync bind address (exposed on root validators).
        #[arg(long, default_value = "0.0.0.0:9090")]
        sync_bind: SocketAddr,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long, default_value_t = 300)]
        slot_ms: u64,
        #[arg(long, default_value_t = 256)]
        max_inflight: usize,
        #[arg(long, default_value_t = 16)]
        max_per_client: usize,
        /// Rolling one-second budget per client on a public RPC replica.
        #[arg(long, env = "FORT_RPC_REQUESTS_PER_SECOND", default_value_t = 40,
              value_parser = clap::value_parser!(u32).range(1..=120))]
        rpc_requests_per_second: u32,
        /// Optional comma-separated plaintext partner API keys (`label:secret` or `secret`), hashed at startup.
        #[arg(long, env = "FORT_RPC_API_KEYS", value_delimiter = ',', hide = true)]
        rpc_api_keys: Vec<String>,
        /// Optional comma-separated SHA3-256 partner API key hashes (`label:<64-hex>` or `<64-hex>`).
        #[arg(long, env = "FORT_RPC_API_KEY_HASHES", value_delimiter = ',')]
        rpc_api_key_hashes: Vec<String>,
        /// Rolling one-second request budget per authenticated partner API key (default 500 RPS).
        #[arg(long, env = "FORT_RPC_API_KEY_RPS", default_value_t = 500)]
        rpc_api_key_rps: usize,
        /// Maximum concurrent HTTP requests per authenticated partner API key (default 64).
        #[arg(long, env = "FORT_RPC_API_KEY_MAX_INFLIGHT", default_value_t = 64)]
        rpc_api_key_max_inflight: usize,
        /// Maximum concurrent WebSocket connections per authenticated partner API key (default 64).
        #[arg(long, env = "FORT_RPC_API_KEY_MAX_WS", default_value_t = 64)]
        rpc_api_key_max_ws: usize,
        /// Comma-separated root peer sync URLs to bootstrap state via 2/3+ quorum (no historical block replay!).
        #[arg(long, env = "FORT_BOOTSTRAP_PEERS", default_value = "")]
        bootstrap_peers: String,
        /// Minimum agreeing validators required for quorum state bootstrap & finality (`[P0-02]`).
        #[arg(long, env = "FORT_MIN_QUORUM", default_value_t = 1)]
        min_quorum: usize,
        /// Stateless runtime mode: retain a bounded 128-block ring in RAM (full history archived to Requester-Pays S3).
        #[arg(long, default_value_t = false)]
        stateless: bool,
        /// Fail closed on startup if durable single-writer SQLite + signer WAL persistence is unavailable or stale (`[A01]`).
        #[arg(long, env = "FORT_REQUIRE_DURABLE_SIGNER", default_value_t = false)]
        require_durable_signer: bool,
        /// Optional one-shot peer sync URLs used ONLY when a leader starts on an empty DB (height 0)
        /// to hydrate an existing live chain onto durable storage without resetting genesis (`[A01]`).
        #[arg(long, env = "FORT_HYDRATE_FROM_PEERS", default_value = "")]
        hydrate_from_peers: String,
        /// Optional path to a trusted `FinalityCertificate` JSON file for peerless cold restore from S3/HTTP archive (`[A03]`).
        #[arg(long, env = "FORT_ARCHIVE_RESTORE_CERT")]
        archive_restore_cert: Option<PathBuf>,
        /// Optional local cache directory for resumable verified archive downloads (`[A03]`).
        #[arg(long, env = "FORT_ARCHIVE_CACHE_DIR")]
        archive_cache_dir: Option<PathBuf>,
        /// Optional path to a JSON file or directory of historical `FinalityCertificate` backups to
        /// independently verify and import into the local certificate index on startup (`[A02]`).
        #[arg(long, env = "FORT_IMPORT_CERTIFICATES")]
        import_certificates: Option<PathBuf>,
        /// Repair pinned 4080 history on a fenced validator with its existing durable signer.
        #[arg(long, conflicts_with = "import_certificates")]
        repair_4080_history: Option<PathBuf>,
        /// Optional hex-encoded 32-byte seed receiving Protocol V6+ shielded proposer tip notes (`[A16]`);
        /// omitted -> 100% deterministic tip burn. Pass via `FORT_PROPOSER_SHIELDED_SEED_HEX` env/secret (`[NODE-M09]`).
        #[arg(long, env = "FORT_PROPOSER_SHIELDED_SEED_HEX", hide = true)]
        proposer_shielded_seed_hex: Option<String>,
        /// Optional mode-0600 file containing the 64-hex proposer shielded seed (`NETWORK-016`).
        #[arg(long)]
        proposer_shielded_seed_file: Option<PathBuf>,
        /// Optional FIP-1 target protocol version to sign and broadcast a readiness vote for on startup (`[A16]`).
        #[arg(long, env = "FORT_SIGNAL_UPGRADE")]
        signal_upgrade: Option<u32>,
        /// Optional validator seed hex (32 bytes = 64 hex chars) for deterministic root validator identity.
        /// Pass via `FORT_VALIDATOR_SEED_HEX` env/secret or `--validator-seed-file` rather than CLI argv (`[NODE-M09]`, `NETWORK-016`).
        #[arg(long, env = "FORT_VALIDATOR_SEED_HEX", hide = true)]
        validator_seed_hex: Option<String>,
        /// Optional mode-0600 file containing the 64-hex validator seed (`NETWORK-016`).
        #[arg(long)]
        validator_seed_file: Option<PathBuf>,
        /// Optional external HTTPS (or loopback HTTP) Remote Validator Signer URL (`Grok NETWORK-004`, `docs/REMOTE-SIGNER.md`).
        #[arg(long, env = "FORT_REMOTE_SIGNER_URL")]
        remote_signer_url: Option<String>,
        /// Optional mode-0600 file containing bearer auth token for `--remote-signer-url` (`Grok NETWORK-004`).
        #[arg(long, env = "FORT_REMOTE_SIGNER_TOKEN_FILE")]
        remote_signer_token_file: Option<PathBuf>,
        /// Optional PEM file of private CA certificate(s) for verifying `--remote-signer-url` TLS (`NETWORK-005`).
        #[arg(long, env = "FORT_REMOTE_SIGNER_CA_CERT")]
        remote_signer_ca_cert: Option<PathBuf>,
        /// Optional mTLS client certificate chain PEM file for `--remote-signer-url` (`NETWORK-005`).
        #[arg(long, env = "FORT_REMOTE_SIGNER_CLIENT_CERT")]
        remote_signer_client_cert: Option<PathBuf>,
        /// Optional mTLS client private key PEM file for `--remote-signer-url` (`NETWORK-005`).
        #[arg(long, env = "FORT_REMOTE_SIGNER_CLIENT_KEY")]
        remote_signer_client_key: Option<PathBuf>,
        /// Gate public RPC on a recent pinned quorum poll and full history.
        #[arg(long, env = "FORT_REQUIRE_QUORUM_READINESS", default_value_t = false)]
        require_quorum_readiness: bool,
        /// Explicit one-time opt-in to create a fresh `.faucet` claim journal on a brand-new chain bootstrap
        /// (e.g., initial Chain 4314 reset); subsequent restarts MUST omit this so missing journals fail closed (`[NODE-M06]`).
        #[arg(long, env = "FORT_ALLOW_FRESH_FAUCET_JOURNAL", default_value_t = false)]
        allow_fresh_faucet_journal: bool,
        /// Comma-separated CIDRs reserved for trusted, append-mode proxy hops.
        #[arg(long, env = "FORT_TRUSTED_PROXY_CIDRS", value_delimiter = ',')]
        trusted_proxy_cidrs: Vec<fort_node::rpc::ProxyNetwork>,
        /// Enable rate-limited Testnet Faucet (`FORT` + `FIR1`) on `--role rpc` or `--role full`.
        #[arg(long, default_value_t = false)]
        enable_faucet: bool,
        /// Operator opt-in on the existing 4080 writer only. Never retries a reserved call.
        #[arg(long, default_value_t = false)]
        disable_legacy_mint_4080: bool,
        /// Optional genesis faucet ML-DSA-65 seed hex (64 hex chars) funded at testnet genesis.
        /// Pass via `FORT_FAUCET_SEED_HEX` env/secret or `--faucet-seed-file` rather than CLI argv (`[NODE-M09]`).
        /// Under `--consensus bft --role validator`, prefer `--genesis-treasury-address` so validators never hold faucet private keys (`[D-CRIT-02]`).
        #[arg(long, env = "FORT_FAUCET_SEED_HEX", hide = true)]
        faucet_seed_hex: Option<String>,
        /// Optional mode-0600 file containing the 64-hex faucet seed (`NETWORK-016`).
        #[arg(long)]
        faucet_seed_file: Option<PathBuf>,
        /// Optional public shielded payment address (`forts3:...`, FIP-118 ML-KEM-1024) funded deterministically at
        /// height-0 BFT testnet genesis so validators never require the private faucet seed (`[D-CRIT-02]`).
        #[arg(long, env = "FORT_GENESIS_TREASURY_ADDRESS")]
        genesis_treasury_address: Option<String>,
        /// Optional deterministic bulk genesis shielded account count for isolated stress/chaos testnets
        /// (e.g. `250000` accounts × 10 FORT each; strictly prohibited on mainnet Chain 4134).
        #[arg(long, env = "FORT_GENESIS_BULK_ACCOUNTS", default_value_t = 0)]
        genesis_bulk_accounts: u32,
        /// Per-account atomic FORT allocation when `--genesis-bulk-accounts > 0` (default: 10 FORT = 10^19 units).
        #[arg(long, env = "FORT_GENESIS_BULK_AMOUNT", default_value_t = 10_000_000_000_000_000_000u128)]
        genesis_bulk_amount: u128,
        /// 64-char hex seed for deterministic `--genesis-bulk-accounts` derivation across all genesis validators.
        #[arg(long, env = "FORT_GENESIS_BULK_SEED_HEX")]
        genesis_bulk_seed_hex: Option<String>,
        /// Optional path to compiled FRC-20 / FIR1 `.wasm`/`.solid` contract to deploy & initialize at testnet genesis.
        #[arg(long, env = "FORT_FIR1_WASM")]
        fir1_wasm: Option<PathBuf>,
        /// Deterministic UTC millisecond timestamp for `FIP-101` / `FIP-116` genesis vesting contracts
        /// (defaults to `DEFAULT_MARANAIA_VESTING_GENESIS_MS` on Chain 4314).
        #[arg(long, env = "FORT_VESTING_GENESIS_MS")]
        vesting_genesis_ms: Option<u64>,
        /// Public 32-byte hex `caller_tag` of the initial Grexie Grant Authority for `FortitudeGrantsDAO`
        /// (64 hex chars, optional `0x` prefix). Shared publicly across genesis validators (zero secret material).
        #[arg(long, env = "FORT_GRANTS_DAO_AUTHORITY_TAG")]
        grants_dao_authority_tag: Option<String>,
        /// Optional 32-byte hex `sponsor_id` for the Mainnet Block-0 protocol-carved bootstrap FIP-103
        /// sponsor carved strictly out of Pool 4's initial 10% release (`Grok MONETARY-006`).
        #[arg(long, env = "FORT_BOOTSTRAP_SPONSOR_ID")]
        bootstrap_sponsor_id: Option<String>,
        /// Atomic FORT amount carved into `--bootstrap-sponsor-id` at genesis (default 100 FORT;
        /// capped at `ROLE4_INITIAL_RELEASE_FORT`; strictly non-extractable & reclaimable by Grants DAO).
        #[arg(long, env = "FORT_BOOTSTRAP_SPONSOR_AMOUNT")]
        bootstrap_sponsor_amount: Option<u128>,
        /// Comma-separated trusted validator `fort1...` addresses allowed to sign checkpoints & finality certs (`[P0-02]`).
        #[arg(long, env = "FORT_TRUSTED_VALIDATORS", default_value = "")]
        trusted_validators: String,
        /// Consensus engine mode: `poa` (legacy Chain 4080/4314 V8/V9) or `bft` (v0.6.0 Protocol V10 multi-operator BFT).
        #[arg(long, env = "FORT_CONSENSUS", default_value = "poa")]
        consensus: String,
        /// Start directly at Protocol V14 (`v0.8.3` High-Throughput Multi-Batch Proof Network:
        /// up to 4× `Batch1024` = 4,096 shielded txs/block, stripped leaf proofs, 500M block gas).
        #[arg(long, env = "FORT_PROTOCOL_V14", default_value_t = false)]
        protocol_v14: bool,
        /// Start directly at Protocol V15 (`v0.8.8` FIP-117 Native Deferred Execution with
        /// reserved consensus execution slots, defer-context-only continuation opcodes, and
        /// upfront gas escrow).
        #[arg(long, env = "FORT_PROTOCOL_V15", default_value_t = false)]
        protocol_v15: bool,
        /// Start directly at Protocol V16 (`v0.8.9` Hardened Audit Release: mandatory `fort:bft:vote:v3:`
        /// binding, genesis-bound `SystemTx`/evidence, FIP-117 overflow slots/surcharges/callee hardening).
        #[arg(long, env = "FORT_PROTOCOL_V16", default_value_t = false)]
        protocol_v16: bool,
        /// Use Protocol V17 (`0.9.0`) hardened FRI/LogUp/FIP-118/DAO-v090 genesis schedule (`G2.3`).
        #[arg(long, env = "FORT_PROTOCOL_V17", default_value_t = false)]
        protocol_v17: bool,
        /// Use Protocol V18 (`0.9.5`) 128 KiB deploy cap + FIP-119 Liquidity Pool + Wave 1 hardening genesis schedule.
        #[arg(long, env = "FORT_PROTOCOL_V18", default_value_t = false)]
        protocol_v18: bool,
        /// Optional post-quantum `ML-KEM-1024` + `ML-DSA-65` TCP P2P bind address (e.g. `0.0.0.0:9665`).
        #[arg(long, env = "FORT_P2P_BIND")]
        p2p_bind: Option<SocketAddr>,
        /// Optional externally reachable P2P host:port advertised via PEX (e.g. `1.2.3.4:9665`).
        #[arg(long, env = "FORT_P2P_ADVERTISE")]
        p2p_advertise: Option<String>,
        /// Comma-separated static P2P peer `host:port` endpoints for the `ML-KEM-1024` mesh.
        #[arg(long, env = "FORT_P2P_PEERS", default_value = "")]
        p2p_peers: String,
        /// Comma-separated DNS seed `hostname:port` endpoints resolved periodically for P2P discovery.
        /// Comma-separated static P2P peer addresses (`host:port`) appended to `FORT_P2P_PEERS` (e.g. co-located `fort-rpc:9666`).
        #[arg(long, default_value = "")]
        p2p_extra_peers: String,
        /// Comma-separated trusted RPC/follower `fort1...` peer identities allowed onto `PublicFollower` even when `--p2p-allow-public-followers false` (`NETWORK-001`).
        #[arg(long, env = "FORT_TRUSTED_RPC_PEERS", default_value = "")]
        p2p_trusted_rpc_peers: String,
        #[arg(long, env = "FORT_P2P_SEEDS", default_value = "")]
        p2p_seeds: String,
        /// Maximum simultaneous P2P connections allowed from one source IP/prefix (default 8; set 4 on public seeds).
        #[arg(long, env = "FORT_P2P_MAX_PER_IP", default_value_t = 8)]
        p2p_max_per_ip: usize,
        /// Maximum simultaneous public follower P2P peers (default 64).
        #[arg(long, env = "FORT_P2P_MAX_FOLLOWER_PEERS", default_value_t = 64)]
        p2p_max_follower_peers: usize,
        /// Maximum simultaneous validator-plane P2P peers (default 64; set 3 on non-voting followers to cap fanout).
        #[arg(long, env = "FORT_P2P_MAX_VALIDATOR_PEERS", default_value_t = 64)]
        p2p_max_validator_peers: usize,
        /// Sustained per-peer inbound byte rate limit in bytes/sec (default 16 MiB/s).
        #[arg(long, env = "FORT_P2P_PEER_BYTES_PER_SEC", default_value_t = 16 * 1024 * 1024)]
        p2p_peer_bytes_per_sec: u64,
        /// Accept untrusted `PublicFollower` P2P peers. Defaults to `false` on `--role validator` (`NETWORK-001`)
        /// and `true` on `observer`, `rpc`, and `full` nodes.
        #[arg(
            long,
            env = "FORT_P2P_ALLOW_PUBLIC_FOLLOWERS",
            num_args = 0..=1,
            default_missing_value = "true",
            action = clap::ArgAction::Set
        )]
        p2p_allow_public_followers: Option<bool>,
        /// Optional internal-only Prometheus `/metrics` HTTP bind address (e.g. `127.0.0.1:9100`; NEVER public `:8545`).
        #[arg(long, env = "FORT_METRICS_BIND")]
        metrics_bind: Option<SocketAddr>,
        /// Serve verified `FORTAR01` historical blocks & `FORTSS01` snapshots over P2P/sync (zero S3 required).
        /// Defaults to `true` on validators/full nodes and `false` on `--role rpc` unless explicitly enabled (`[D-CRIT-03]`, `[D-MED-04]`).
        #[arg(
            long,
            env = "FORT_SERVE_HISTORY",
            num_args = 0..=1,
            default_missing_value = "true",
            action = clap::ArgAction::Set
        )]
        serve_history: Option<bool>,
        /// Base BFT round timeout in milliseconds before triggering view-change (default `1800`).
        #[arg(long, env = "FORT_BFT_BASE_TIMEOUT_MS", default_value_t = 1_800)]
        bft_base_timeout_ms: u64,
        /// Maximum exponential BFT round timeout in milliseconds (default `12000`).
        #[arg(long, env = "FORT_BFT_MAX_TIMEOUT_MS", default_value_t = 12_000)]
        bft_max_timeout_ms: u64,
        /// Whether BFT validators produce empty heartbeat blocks when mempool is empty (default `true`).
        #[arg(
            long,
            env = "FORT_BFT_PRODUCE_EMPTY",
            default_value_t = true,
            num_args = 0..=1,
            default_missing_value = "true",
            action = clap::ArgAction::Set
        )]
        bft_produce_empty: bool,
        /// Idle interval in milliseconds between empty heartbeat blocks when mempool/pipeline are empty
        /// (default `60000` = 60s heartbeat with instant proposals on transactions; `0` uses normal `slot_ms`).
        #[arg(long, env = "FORT_BFT_EMPTY_BLOCK_INTERVAL_MS", default_value_t = 60_000)]
        bft_empty_block_interval_ms: u64,
        /// Network chain ID (default `4314` for Fortitude v0.5.0 Testnet; set via `--chain-id` or `FORT_CHAIN_ID`).
        #[arg(long, env = "FORT_CHAIN_ID", default_value_t = DEFAULT_CHAIN_ID)]
        chain_id: u64,
        /// Optional path to a canonical `GenesisDocument` JSON file (`Grok CONSENSUS-006`).
        /// When set, derives `genesis_hash = doc.canonical_hash()` and verifies `doc.chain_id == chain_id`.
        #[arg(long, env = "FORT_GENESIS_FILE")]
        genesis_file: Option<PathBuf>,
        /// Legacy v1 opt-in for proposer shielded wallet KDF (`PQ-010`; default uses domain-separated `fort:proposer:shielded:v1:`).
        #[arg(long, default_value_t = false)]
        legacy_v1_proposer_seed: bool,
    },
    /// Isolated multi-host A10 benchmark driver (NEVER run against Chain 4080!).
    /// Measures checkpoint reads alongside completed observation submissions.
    /// This does not measure user transaction finality.
    BenchA10Remote {
        /// Comma-separated `/sync/post-observe` base URLs on isolated drill nodes (e.g. `http://172.31.x.x:9090`).
        #[arg(long)]
        observe_peers: String,
        /// Number of alternating A/B + B/A pairs to run.
        #[arg(long, default_value_t = 4)]
        pairs: usize,
        /// Number of distinct 190,850B PoSt responses per audit arm.
        #[arg(long, default_value_t = 24)]
        responses: usize,
    },
    /// Report CPU SIMD backend (`avx512`, `avx2`, `neon`, `scalar`), logical CPUs, and v0.5.0 Proof Network config.
    ProverInfo,
    /// Aggregate real blinded KoalaBear + Poseidon2 wallet proofs into a verifiable BLAKE3-256 outer batch seal
    /// bound to `--payout` (`FIP-100` / `FIP-110` permissionless Proof Network worker & benchmark).
    ProveBatch {
        /// Batch size (`2`, `16`, `256`, or `1024`).
        #[arg(long, default_value_t = 2)]
        batch_size: usize,
        /// Network chain ID bound into the recursive seal statement (default `4314`).
        #[arg(long, env = "FORT_CHAIN_ID", default_value_t = DEFAULT_CHAIN_ID)]
        chain_id: u64,
        /// Optional `forts3:...` shielded payout address or 64-char hex commitment bound into outer seal context.
        #[arg(long)]
        payout: Option<String>,
        /// Optional file path to write the canonical `postcard`-encoded `KoalaBatchSeal`.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Optional file path to write the compact `<= 4,096 B` `FTDESC01` verifier descriptor.
        #[arg(long)]
        descriptor_out: Option<PathBuf>,
    },
    /// Cold-verify a saved `KoalaBatchSeal` offline against its compact `FTDESC01` verifier descriptor.
    VerifySeal {
        /// Path to the `postcard`-encoded `KoalaBatchSeal` file.
        #[arg(long)]
        seal: PathBuf,
        /// Path to the compact `FTDESC01` verifier descriptor file.
        #[arg(long)]
        descriptor: PathBuf,
    },
    /// Generate a real `FIP-114` Level 2 KoalaBear + Poseidon2-16 ZK-STARK proof from a JSON request
    /// (compatible with `forc --circuits` output and `fort_zk.wasm::fort_zk_prove_l2`).
    ProveL2 {
        /// Path to JSON request file (`{ program, init_regs_hex, digests_hex, values, active_flag, merkle_paths, public_blocks_hex, zk_blinding_seed_hex }`).
        #[arg(long)]
        request: PathBuf,
        /// Optional output path to write raw `FTL2PF02` binary proof bytes.
        #[arg(long)]
        out_proof: Option<PathBuf>,
        /// Optional output path to write raw `FTL2ST02` binary statement envelope bytes.
        #[arg(long)]
        out_statement: Option<PathBuf>,
    },
    /// Cold-verify a `FIP-114` Level 2 `FTL2PF02` proof offline against its `FTL2ST02` statement envelope and pinned `verifier_id`.
    VerifyL2 {
        /// 64-char hex `verifier_id` (`SHA3-256("fort:fip114:l2:verifier:v1:" || FTL2DS01)`).
        #[arg(long)]
        verifier_id: String,
        /// Path to raw `FTL2PF02` binary proof file.
        #[arg(long)]
        proof: PathBuf,
        /// Path to raw `FTL2ST02` binary statement envelope file.
        #[arg(long)]
        statement: PathBuf,
    },
    /// Air-gapped 5-pool `FIP-101` DAO v2 KoalaBear `forts3:` mainnet treasury custody ceremony.
    /// Generates the `grexie_treasury` `forts3:` shielded wallet (`0600` secret file in `--secrets-dir`),
    /// verifies round-trip restore, and writes the public 5-pool `fip101-dao-v2` manifest (1 `grexie_treasury`
    /// `forts3:` pool + 4 `FortitudeGrantsDAO` pools) to `--out-manifest`.
    TreasuryCeremony {
        /// Output path for the public 5-pool `FIP-101` DAO v2 KoalaBear `forts3:` manifest JSON.
        #[arg(long)]
        out_manifest: PathBuf,
        /// Directory where the `grexie_treasury` private custody key file will be created atomically (`0600`).
        #[arg(long)]
        secrets_dir: PathBuf,
    },
    /// Offline verification of a 5-pool `FIP-101` DAO v2 KoalaBear `forts3:` mainnet treasury manifest.
    TreasuryVerify {
        /// Path to the 5-pool `FIP-101` DAO v2 KoalaBear `forts3:` manifest JSON file.
        #[arg(long)]
        manifest: PathBuf,
    },
    /// `FIP-103` Shielded Paymaster / Fee Sponsor utilities (`id`, `sign`, `status`).
    Sponsor {
        #[command(subcommand)]
        action: SponsorCommands,
    },
    /// Offline `FIP-106` / `FIP-110` / `FIP-112` five-pillar emission & reward schedule simulation.
    /// Zero network access or state mutation; verifies exact `60,000,000 FORT` pool cap conservation.
    EmissionSim {
        /// Starting hourly accounting epoch index (default `0`).
        #[arg(long, default_value_t = 0)]
        start_epoch: u64,
        /// Number of hourly accounting epochs to simulate (default `8760` = 1 year; ignored when `--eras` is set).
        #[arg(long, default_value_t = 8760)]
        epochs: u64,
        /// Optional number of 4-year halving eras (`35,040` hourly epochs each, e.g. `--eras 5` = 20 years).
        #[arg(long)]
        eras: Option<u64>,
        /// Prior cumulative emitted rewards in base units (default `0`).
        #[arg(long, default_value_t = 0)]
        already_emitted: u128,
        /// Canonical non-duplicate batch seals credited per epoch (default `12`).
        #[arg(long, default_value_t = 12)]
        seals_per_epoch: usize,
        /// Verified transaction proof weight per seal (default `256`).
        #[arg(long, default_value_t = 256)]
        proof_weight_per_seal: u64,
        /// Whether Pillar 1 (`30%` Verified Storage Capacity) is active (default `true`).
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        storage_active: bool,
        /// Whether Pillar 2 (`25%` Archive Preservation) is active (default `true`).
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        archive_active: bool,
        /// Whether Pillar 4 (`15%` BFT Consensus Attestations) is active (default `true`).
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        bft_active: bool,
        /// Whether Pillar 5 (`10%` Retrieval Audits) is active (default `true`).
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        retrieval_active: bool,
    },
    /// Protocol V13/V14 Proof Network worker (`FIP-100` / `FIP-110`): query status, seal a block JSON,
    /// or run as a live HTTP daemon (`--listen 0.0.0.0:9700 --targets http://val:8545,... --batch-size 1024`)
    /// folding raw shielded wallet transactions into compact binary `SealedBatch`es.
    ProverWorker {
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
        /// Optional path to JSON file containing a `Block` whose shielded txs to aggregate into a `KoalaBatchSeal`.
        #[arg(long)]
        block_json: Option<PathBuf>,
        /// Optional HTTP listen address to run as a live permissionless Prover Worker daemon (e.g. `0.0.0.0:9700`).
        #[arg(long)]
        listen: Option<SocketAddr>,
        /// Comma-separated validator/RPC target URLs to POST folded `SealedBatch`es to (`/prover/submit-batch`).
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        targets: String,
        /// Batch tree size for live daemon folding (`2`, `16`, `256`, or `1024`).
        #[arg(long, default_value_t = 256)]
        batch_size: u32,
        /// Prover ML-DSA-65 `fort1...` payout address or 64-char hex provider ID (`PQ-002`: ClaimProverEscrow requires ML-DSA-65 ownership; do NOT pass a shielded `forts3:` address).
        #[arg(long, default_value = "0101010101010101010101010101010101010101010101010101010101010101")]
        payout_hex: String,
        #[arg(long, env = "FORT_CHAIN_ID", default_value_t = DEFAULT_CHAIN_ID)]
        chain_id: u64,
        /// Optional path to a canonical `GenesisDocument` JSON file (`PQ-008` / `CONSENSUS-006`).
        #[arg(long, env = "FORT_GENESIS_FILE")]
        genesis_file: Option<PathBuf>,
        /// Maximum concurrent HTTP connections to the prover daemon (`NETWORK-010`).
        #[arg(long, default_value_t = prover_daemon::DEFAULT_PROVER_MAX_CONNECTIONS)]
        max_connections: usize,
        /// Maximum concurrent recursive batch folding jobs (`NETWORK-010`).
        #[arg(long, default_value_t = prover_daemon::DEFAULT_PROVER_MAX_CONCURRENT_FOLDS)]
        max_concurrent_folds: usize,
        /// Minimum shielded transaction fee in base units required for batch admission (`NETWORK-010`).
        #[arg(long, default_value_t = fort_node::economics::TRANSFER)]
        min_fee: u128,
        /// Per-IP ingress request rate limit per second (`NETWORK-010`).
        #[arg(long, default_value_t = prover_daemon::DEFAULT_PROVER_RATE_LIMIT_RPS)]
        rate_limit_rps: u32,
        /// Optional bearer / `X-API-Key` authentication token for `POST /submit-tx` (`NETWORK-010`).
        #[arg(long, env = "FORT_PROVER_AUTH_TOKEN", hide = true)]
        auth_token: Option<String>,
    },
    /// Protocol V14 (`v0.8.3`) high-throughput Proof Network `SealedBatch` generator & pacer for Chaos III (1,000+ TPS).
    ChaosBatch {
        /// Action: `seal-to-dir`, `stream-dir`, or `live-fold`.
        #[arg(long)]
        action: String,
        /// Comma-separated validator/RPC target URLs for `stream-dir` / `live-fold`.
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpcs: String,
        #[arg(long, env = "FORT_CHAIN_ID", default_value_t = DEFAULT_CHAIN_ID)]
        chain_id: u64,
        /// 64-char hex seed matching the testnet's `FORT_GENESIS_BULK_SEED_HEX` (prefer `FORT_BULK_SEED_HEX` env).
        #[arg(long, env = "FORT_BULK_SEED_HEX", default_value = "")]
        bulk_seed_hex: String,
        /// Total bulk-seeded genesis accounts (for deterministic local Merkle tree rebuild with zero HTTP calls).
        #[arg(long, default_value_t = 250_000)]
        total_accounts: u32,
        /// Starting bulk account index for this worker slice.
        #[arg(long, default_value_t = 0)]
        start_index: u32,
        /// Number of `SealedBatch`es to generate/fold.
        #[arg(long, default_value_t = 4)]
        batches: u32,
        /// Transactions per `KoalaBatchSeal` (`2`, `16`, `256`, or `1024`).
        #[arg(long, default_value_t = 256)]
        batch_size: u32,
        /// Per-account genesis balance in atomic FORT (default: 10 FORT).
        #[arg(long, default_value_t = 10_000_000_000_000_000_000u128)]
        amount_per_account: u128,
        /// Directory for `seal-to-dir` output or `stream-dir` input (`batch_*.bin` postcard files).
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Target submission TPS during `stream-dir` (e.g. `250`, `500`, `1000`, `1500`).
        #[arg(long, default_value_t = 1000.0)]
        target_tps: f64,
        /// Shielded 32-byte hex `prover_payout` commitment.
        #[arg(long, default_value = "0101010101010101010101010101010101010101010101010101010101010101")]
        payout_hex: String,
        /// Wait for all submitted batches to finalize on-chain and report exact finalised TPS.
        #[arg(long, default_value_t = true)]
        track_finality: bool,
        /// Finality wait timeout in seconds after streaming completes.
        #[arg(long, default_value_t = 90)]
        finality_timeout_secs: u64,
    },
    /// Protocol V13 Proof-of-Storage (`FIP-106` / `FIP-107` / `FIP-109`) status & sector inspector.
    Storage {
        #[command(subcommand)]
        action: StorageAction,
    },
    /// Protocol V13 Distributed `6`-of-`10` Archive (`FIP-108` / `FIP-113`) status & cold shard reconstructor.
    Archive {
        #[command(subcommand)]
        action: ArchiveAction,
    },
    /// Native-speed KoalaBear ZK-STARK load & adversarial transaction generator for bulk-seeded stress testnets.
    ChaosTx {
        /// Target RPC base URL (e.g. `http://1.2.3.4:8545`).
        #[arg(long)]
        rpc: String,
        #[arg(long)]
        chain_id: u64,
        /// 64-char hex seed matching the testnet's `FORT_GENESIS_BULK_SEED_HEX` (prefer `FORT_BULK_SEED_HEX` env).
        #[arg(long, env = "FORT_BULK_SEED_HEX")]
        bulk_seed_hex: String,
        /// Starting bulk account index (`0..250_000`).
        #[arg(long)]
        account_index: u32,
        /// Number of sequential accounts (`account_index..account_index+count`) to execute in parallel (`--mode transfer`).
        #[arg(long, default_value_t = 1)]
        count: u32,
        /// Per-account genesis balance in atomic FORT (default: 10 FORT).
        #[arg(long, default_value_t = 10_000_000_000_000_000_000u128)]
        amount_per_account: u128,
        /// Execution mode: `transfer`, `deploy`, `call`, `bad-proof`, `zero-gas`, `under-fee`, `oversized-deploy`, `double-spend`, `init-frontrun`.
        #[arg(long, default_value = "transfer")]
        mode: String,
        /// Optional path to compiled `.wasm`/`.solid` contract bytes (for `--mode deploy`).
        #[arg(long)]
        contract: Option<PathBuf>,
        /// Optional target contract `fort1...` address (for `--mode call` or `--mode init-frontrun`).
        #[arg(long)]
        target: Option<String>,
        /// Optional hex-encoded calldata payload (for `--mode call`).
        #[arg(long, default_value = "")]
        payload_hex: String,
    },
    /// Decoupled high-throughput parallel KoalaBear STARK prover + bounded-queue multi-RPC load generator
    /// with adaptive pacing, healthy-endpoint failover, and independent finality confirmation tracking.
    ChaosLoad {
        /// Comma-separated RPC base URLs (e.g. `http://1.2.3.4:8545,http://5.6.7.8:8545`).
        #[arg(long)]
        rpcs: String,
        #[arg(long)]
        chain_id: u64,
        /// 64-char hex seed matching the testnet's `FORT_GENESIS_BULK_SEED_HEX` (prefer `FORT_BULK_SEED_HEX` env).
        #[arg(long, env = "FORT_BULK_SEED_HEX")]
        bulk_seed_hex: String,
        /// Starting bulk account index (`0..250_000`).
        #[arg(long)]
        start_index: u32,
        /// Total conflict-free shielded transfers to generate and submit.
        #[arg(long)]
        count: u32,
        /// Per-account genesis balance in atomic FORT (default: 10 FORT).
        #[arg(long, default_value_t = 10_000_000_000_000_000_000u128)]
        amount_per_account: u128,
        /// Number of parallel OS prover worker threads (defaults to available CPUs).
        #[arg(long, default_value_t = 0)]
        prover_workers: usize,
        /// Bounded in-memory queue capacity decoupling provers from RPC submission.
        #[arg(long, default_value_t = 256)]
        queue_capacity: usize,
        /// Offered submission rate in transactions per second (`0.0` = unthrottled max throughput).
        #[arg(long, default_value_t = 10.0)]
        target_tps: f64,
        /// Optional pre-generation buffer size before opening the submission gate (for high-TPS burst tiers).
        #[arg(long, default_value_t = 0)]
        pregen_count: u32,
        /// Max retries across healthy RPC endpoints on transport failure (preserves exact tx identity).
        #[arg(long, default_value_t = 2)]
        max_retries: usize,
        /// Track independent finality confirmation via `/tx-status/{hash}` and report p50/p95/p99 latency.
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        track_finality: bool,
        /// Max seconds to wait after last submission for finality confirmation drainage.
        #[arg(long, default_value_t = 30)]
        finality_timeout_secs: u64,
    },
    /// Independently verifies a node's FinalityCertificate (ML-DSA-65 signatures + V13 weighted supermajority)
    /// against a PINNED validator roster and genesis hash (fails closed if unpinned, `NETWORK-011`).
    VerifyCert {
        /// Target RPC base URL (e.g. `https://rpc.testnet-maranaia.fortitude.grexie.com`).
        #[arg(long)]
        rpc: String,
        /// Height to verify (`0` = latest finalized certificate).
        #[arg(long, default_value_t = 0)]
        height: u64,
        /// Pinned expected chain ID (required unless using built-in chain pin such as `4314`).
        #[arg(long, env = "FORT_CHAIN_ID")]
        chain_id: Option<u64>,
        /// Pinned 64-char hex genesis hash (defaults to built-in pin for known chain `4314`).
        #[arg(long, env = "FORT_GENESIS_HASH")]
        genesis_hash: Option<String>,
        /// Comma-separated pinned trusted validator `fort1...` addresses (defaults to built-in pin for known chain `4314`).
        #[arg(long, env = "FORT_TRUSTED_VALIDATORS")]
        trusted_validators: Option<String>,
        /// Minimum agreeing pinned validators required (defaults to `strict_bft_quorum(roster.len())`).
        #[arg(long, env = "FORT_MIN_QUORUM")]
        min_quorum: Option<usize>,
        /// UNSAFE dev-only escape hatch allowing unpinned RPC-reported committee verification (prints loud warning).
        #[arg(long, default_value_t = false)]
        allow_unpinned: bool,
    },
    /// Verify & publish a deployed contract's Forlica source, ABI, and layout on Fortscan.
    Verify {
        /// Deployed Bech32m `fort1...` contract address.
        address: String,
        /// Path to compiled `.wasm` or `.solid` contract artifact.
        #[arg(long)]
        contract: PathBuf,
        /// Path to entry `.for` source file (auto-discovers `<contract_stem>.for` if omitted).
        #[arg(long)]
        source: Option<PathBuf>,
        /// Optional path to FIP-4 JSON ABI file.
        #[arg(long)]
        abi: Option<PathBuf>,
        /// Optional path to `forlica-slots-v1` layout file.
        #[arg(long)]
        layout: Option<PathBuf>,
        #[arg(long, default_value = "slots")]
        storage: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        symbol: Option<String>,
        #[arg(long)]
        description: Option<String>,
        #[arg(long)]
        init_args_hex: Option<String>,
        #[arg(long, env = "FORT_CHAIN_ID", default_value_t = DEFAULT_CHAIN_ID)]
        chain_id: u64,
        #[arg(long, env = "FORTSCAN_URL", default_value = fortscan::DEFAULT_FORTSCAN_URL)]
        fortscan_url: String,
        #[arg(long, env = "FORTSCAN_API_KEY")]
        fortscan_api_key: Option<String>,
    },
    /// Query Fortscan data (verified contract sources, contracts, blocks, txs, search, or MCP tools).
    Fortscan {
        #[arg(long, env = "FORTSCAN_URL", default_value = fortscan::DEFAULT_FORTSCAN_URL)]
        url: String,
        #[arg(long, env = "FORTSCAN_API_KEY")]
        api_key: Option<String>,
        #[arg(long, env = "FORT_CHAIN_ID", default_value_t = DEFAULT_CHAIN_ID)]
        chain_id: u64,
        #[command(subcommand)]
        action: FortscanCliAction,
    },
}

#[derive(Subcommand)]
enum FortscanCliAction {
    /// Query network status, FIP-104 supply, and indexer cursor.
    Status,
    /// List indexed contracts by FRC-165 standard.
    Contracts {
        #[arg(long, default_value = "ALL")]
        category: String,
        #[arg(long, default_value_t = 50)]
        limit: u64,
    },
    /// Inspect contract metadata, standards, and FIP-115 custody.
    Contract { address: String },
    /// Fetch verified Forlica (`.for`) source files, ABI, and layout from Fortscan `/sources`.
    Source {
        address: String,
        #[arg(long, default_value_t = false)]
        abi_only: bool,
    },
    /// Universal search across contracts, commitments, nullifiers, and `tag40`/`tag32`.
    Search { query: String },
    /// Invoke any Fortscan Streamable HTTP MCP tool directly.
    Mcp {
        tool: String,
        #[arg(long, default_value = "{}")]
        args: String,
    },
}

#[derive(Subcommand)]
enum StorageAction {
    /// Query live `/storage/status`, beacon state, and active/faulty sector counts.
    Status {
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
    },
    /// Query live `/storage/sectors` registry.
    Sectors {
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
    },
    /// Query live `/committee` 100-seat storage-weighted BFT roster.
    Committee {
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
    },
}

#[derive(Subcommand)]
enum ArchiveAction {
    /// Query live `/archive/segments` manifests, shard confirmation counts, and PoR audit stats.
    Status {
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
    },
    /// Cold-reconstruct finalized blocks from `>= 6` erasure-coded shard files and a segment manifest JSON.
    Reconstruct {
        /// Path to `ArchiveSegmentRecord` JSON file.
        #[arg(long)]
        manifest: PathBuf,
        /// Directory containing `shard-<0..9>.bin` files (any 6 surviving shards suffice).
        #[arg(long)]
        shards_dir: PathBuf,
        /// Output path for reconstructed finalized blocks JSON.
        #[arg(long)]
        out: PathBuf,
    },
}

#[derive(Subcommand)]
enum SponsorCommands {
    /// Derive canonical `FIP-103` `sponsor_id` (`SHA3-256("fort:fip103:sponsor-id:v1:" || pk)`) from an ML-DSA-65 keypair.
    Id {
        /// Path to the sponsor `ML-DSA-65` keypair JSON file generated via `fort keygen`.
        #[arg(long)]
        key: PathBuf,
    },
    /// Sign a `FIP-103` `FeeSponsorAuth` (`ML-DSA-65`) over an unsigned shielded `TxEnvelope` JSON file.
    Sign {
        /// Path to the sponsor `ML-DSA-65` keypair JSON file.
        #[arg(long)]
        key: PathBuf,
        /// Path to an unsigned `TxEnvelope` JSON file (`TxKind::Shielded`, `fee == 0`).
        #[arg(long)]
        tx_file: PathBuf,
        /// Unique monotonic sponsor ticket nonce (`U64_LE`).
        #[arg(long)]
        nonce: u64,
        /// Maximum sponsored fee ceiling in base units (`u128`).
        #[arg(long)]
        max_fee: u128,
        /// Block height expiry (`current_height < expiry_height <= current_height + 64`).
        #[arg(long)]
        expiry_height: u64,
        /// Network genesis hash (64-char hex; optional if `--rpc` is provided).
        #[arg(long)]
        genesis_hash: Option<String>,
        /// Optional RPC base URL to fetch `genesis_hash` if `--genesis-hash` is omitted.
        #[arg(long)]
        rpc: Option<String>,
        /// Optional 32-byte hex sponsorship rule profile digest (defaults to all-zero).
        #[arg(long)]
        profile: Option<String>,
        /// Optional `fort1...` target contract scope restriction.
        #[arg(long)]
        target: Option<String>,
        /// Optional output path for the signed sponsored `TxEnvelope` JSON (stdout if omitted).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Query on-chain `FIP-103` sponsor budget via JSON-RPC `fort_getSponsorBudget`.
    Status {
        /// RPC base URL (e.g. `https://rpc.testnet-maranaia.fortitude.grexie.com`).
        #[arg(long, default_value = "https://rpc.testnet-maranaia.fortitude.grexie.com")]
        rpc: String,
        /// 64-char hex `sponsor_id` (mutually exclusive with `--key`).
        #[arg(long)]
        sponsor_id: Option<String>,
        /// Path to the sponsor `ML-DSA-65` keypair JSON file (derives `sponsor_id` automatically).
        #[arg(long)]
        key: Option<PathBuf>,
    },
}

/// Atomically creates a new private key / wallet file with `0600` permissions from creation
/// (and `O_NOFOLLOW` on Unix) so secret material is never world-readable or written through a symlink (`[NODE-M09]`).
async fn write_secret_file(path: &PathBuf, contents: &str) -> Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        #[cfg(target_os = "macos")]
        {
            opts.custom_flags(0x0100); // O_NOFOLLOW
        }
        #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
        {
            opts.custom_flags(0o100000); // O_NOFOLLOW on ARM/AArch64 Linux
        }
        #[cfg(all(target_os = "linux", not(any(target_arch = "aarch64", target_arch = "arm"))))]
        {
            opts.custom_flags(0o400000); // O_NOFOLLOW on x86_64/other Linux
        }
    }
    let mut file = opts.open(path).with_context(|| {
        format!(
            "refusing to overwrite existing file or follow symlink when writing secret {}",
            path.display()
        )
    })?;
    file.write_all(contents.as_bytes())?;
    file.sync_all()?;
    Ok(())
}

/// Built-in pinned validator roster & genesis hash for known Fortitude networks (`NETWORK-011`).
/// Unknown chains MUST supply explicit `--trusted-validators` and `--genesis-hash` pins (fail closed!).
const PINNED_MARANAIA_4314_GENESIS_HASH: [u8; 32] = [
    0x90, 0x52, 0x93, 0x5d, 0x74, 0xfd, 0x61, 0x60,
    0x17, 0x05, 0x9b, 0xa7, 0xfc, 0x7b, 0x08, 0x06,
    0xfa, 0xef, 0x44, 0xe4, 0x62, 0xda, 0x5f, 0x7f,
    0x3a, 0x28, 0xdb, 0x51, 0x66, 0x84, 0x60, 0xec,
];

fn load_secret_json_file<T: serde::de::DeserializeOwned>(
    path: &std::path::Path,
    label: &str,
) -> Result<T> {
    let raw = privacy_sync::read_secret_file_bytes(path, label)?;
    serde_json::from_slice(&raw)
        .with_context(|| format!("failed to parse {label} JSON from {}", path.display()))
}

const PINNED_MARANAIA_4314_VALIDATORS: &[&str] = &[
    "fort1gx2thk34x9a55pddp5j4jqs38knz4wd2n48me3lapwax39t9wz8s4gnkd3",
    "fort12h3t87w2c8rp8e65rcfjdp7c4r422d684wulc9d7ss6r4lwlhy2s7slhwa",
    "fort1h3wsw3jddwd2wu9n8mld4ynr4em46nuux5cj7avarxz3l0tgy7tqx4amkk",
    "fort13s4qh7843n59ajpxtl86uujcplmw7u2qzfrky7rtqr6dmf7fvzws06kmzd",
];

#[derive(Debug, Clone)]
struct VerifyCertPins {
    chain_id: u64,
    genesis_hash: [u8; 32],
    trusted_validators: Vec<Address>,
    min_quorum: usize,
    source: &'static str,
}

fn resolve_verify_cert_pins(
    chain_id_opt: Option<u64>,
    genesis_hex_opt: Option<&str>,
    trusted_csv_opt: Option<&str>,
    min_quorum_opt: Option<usize>,
    rpc_chain_id: u64,
    rpc_genesis_hash: [u8; 32],
    allow_unpinned: bool,
) -> Result<VerifyCertPins> {
    let target_chain_id = chain_id_opt.unwrap_or(rpc_chain_id);
    anyhow::ensure!(
        target_chain_id == rpc_chain_id,
        "NETWORK-011: RPC reported chain_id {rpc_chain_id} != pinned chain_id {target_chain_id}"
    );

    let explicit_roster: Vec<Address> = match trusted_csv_opt
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(csv) => {
            let mut out = Vec::new();
            for item in csv.split(',') {
                let t = item.trim();
                if !t.is_empty() {
                    out.push(Address::parse(t).with_context(|| format!("invalid pinned validator '{t}'"))?);
                }
            }
            out
        }
        None => Vec::new(),
    };

    let explicit_genesis: Option<[u8; 32]> = match genesis_hex_opt
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(h) => {
            let raw = hex::decode(h.trim_start_matches("0x").trim_start_matches("0X"))
                .context("invalid --genesis-hash hex")?;
            let arr: [u8; 32] = raw
                .try_into()
                .map_err(|_| anyhow!("--genesis-hash must be 32 bytes (64 hex chars)"))?;
            Some(arr)
        }
        None => None,
    };

    if !explicit_roster.is_empty() {
        let genesis_hash = explicit_genesis.ok_or_else(|| {
            anyhow!(
                "NETWORK-011: --trusted-validators requires an explicit --genesis-hash pin (or built-in known chain)"
            )
        })?;
        anyhow::ensure!(
            genesis_hash == rpc_genesis_hash,
            "NETWORK-011: RPC reported genesis_hash {} != pinned genesis_hash {}",
            hex::encode(rpc_genesis_hash),
            hex::encode(genesis_hash)
        );
        let min_q = min_quorum_opt.unwrap_or_else(|| fort_node::strict_bft_quorum(explicit_roster.len()));
        anyhow::ensure!(min_q >= 1, "min_quorum must be >= 1");
        return Ok(VerifyCertPins {
            chain_id: target_chain_id,
            genesis_hash,
            trusted_validators: explicit_roster,
            min_quorum: min_q,
            source: "explicit-cli-pin",
        });
    }

    if target_chain_id == DEFAULT_CHAIN_ID {
        let genesis_hash = explicit_genesis.unwrap_or(PINNED_MARANAIA_4314_GENESIS_HASH);
        anyhow::ensure!(
            genesis_hash == rpc_genesis_hash,
            "NETWORK-011: RPC reported genesis_hash {} != pinned Chain {DEFAULT_CHAIN_ID} genesis_hash {}",
            hex::encode(rpc_genesis_hash),
            hex::encode(genesis_hash)
        );
        let trusted_validators: Vec<Address> = PINNED_MARANAIA_4314_VALIDATORS
            .iter()
            .map(|s| Address::from_bech32m(s))
            .collect::<Result<Vec<_>>>()?;
        let min_q = min_quorum_opt
            .unwrap_or_else(|| fort_node::strict_bft_quorum(trusted_validators.len()));
        return Ok(VerifyCertPins {
            chain_id: target_chain_id,
            genesis_hash,
            trusted_validators,
            min_quorum: min_q,
            source: "builtin-maranaia-4314-pin",
        });
    }

    if allow_unpinned {
        eprintln!(
            "SECURITY WARNING (NETWORK-011): --allow-unpinned enabled for chain {target_chain_id}; \
             verifying against RPC-reported committee does NOT protect against a malicious RPC!"
        );
        return Ok(VerifyCertPins {
            chain_id: target_chain_id,
            genesis_hash: explicit_genesis.unwrap_or(rpc_genesis_hash),
            trusted_validators: Vec::new(),
            min_quorum: min_quorum_opt.unwrap_or(1),
            source: "UNSAFE-unpinned-rpc",
        });
    }

    anyhow::bail!(
        "NETWORK-011: refusing unpinned certificate verification for chain {target_chain_id}; \
         supply pinned --trusted-validators and --genesis-hash (built-in pin exists for Chain {DEFAULT_CHAIN_ID})"
    )
}

fn verify_certificate_against_pins(
    cert: &FinalityCertificate,
    pins: &VerifyCertPins,
    rpc_weights: &std::collections::HashMap<Address, u64>,
) -> (bool, bool, u128, u128, usize) {
    let trusted_set: std::collections::HashSet<Address> =
        pins.trusted_validators.iter().copied().collect();
    let trusted_slice: Option<&[Address]> = if pins.trusted_validators.is_empty() {
        None
    } else {
        Some(pins.trusted_validators.as_slice())
    };
    let crypto_ok = cert.verify(
        pins.chain_id,
        pins.genesis_hash,
        trusted_slice,
        pins.min_quorum,
    );

    // NETWORK-011: For pinned equal-weight rosters (`!pins.trusted_validators.is_empty()`),
    // ignore RPC-claimed weight inflation completely and assign equal weight 1 per pinned seat.
    // Only consult `rpc_weights` in explicit `--allow-unpinned` mode.
    let mut total_weight: u128 = 0;
    let mut effective_weights = std::collections::HashMap::<Address, u64>::new();
    if !pins.trusted_validators.is_empty() {
        for &v in &pins.trusted_validators {
            effective_weights.insert(v, 1);
            total_weight = total_weight.saturating_add(1);
        }
    } else {
        for (&v, &w) in rpc_weights {
            if w > 0 {
                effective_weights.insert(v, w);
                total_weight = total_weight.saturating_add(u128::from(w));
            }
        }
    }

    // NETWORK-011: Accumulate `signed_weight` ONLY from cryptographically verified attestations
    // committing to the exact certificate `(height, block_hash, roots, manifest_hash)`.
    let mut signed_weight: u128 = 0;
    let mut seen = std::collections::HashSet::new();
    for att in &cert.attestations {
        if !trusted_set.is_empty() && !trusted_set.contains(&att.validator) {
            continue;
        }
        if att.height != cert.height
            || att.block_hash != cert.block_hash
            || att.roots != cert.roots
            || att.manifest_hash != cert.manifest_hash
        {
            continue;
        }
        if !att.verify(pins.chain_id, pins.genesis_hash) {
            continue;
        }
        if seen.insert(att.validator) {
            if let Some(&w) = effective_weights.get(&att.validator) {
                signed_weight = signed_weight.saturating_add(u128::from(w));
            }
        }
    }
    let quorum_needed = if total_weight == 0 {
        pins.min_quorum.max(1)
    } else {
        ((total_weight * 2) / 3 + 1) as usize
    };
    let weighted_ok = crypto_ok
        && total_weight > 0
        && fort_node::committee::has_weighted_supermajority(signed_weight, total_weight);
    (crypto_ok, weighted_ok, signed_weight, total_weight, quorum_needed)
}

/// Resolves the canonical protocol schedule, refusing `FORT_PROTOCOL_V14_SEALS_TIER` env overrides
/// on canonical Mainnet (`4134`) and Maranaia (`4314`) chains (`Grok CONSENSUS-008`).
#[allow(clippy::too_many_arguments)]
fn resolve_protocol_schedule(
    chain_id: u64,
    protocol_v14: bool,
    protocol_v15: bool,
    protocol_v16: bool,
    protocol_v17: bool,
    protocol_v18: bool,
    is_bft: bool,
    dev: bool,
    env_seals_tier: Option<&str>,
) -> Result<fort_node::ProtocolSchedule> {
    let is_canonical = chain_id == fort_node::MAINNET_CHAIN_ID
        || chain_id == fort_state::treasury::MARANAIA_CHAIN_ID;
    let non_empty_tier = env_seals_tier.map(str::trim).filter(|s| !s.is_empty());
    if let Some(raw) = non_empty_tier {
        if is_canonical {
            anyhow::bail!(
                "CONSENSUS-008: FORT_PROTOCOL_V14_SEALS_TIER={raw} is forbidden on canonical chain {chain_id} \
                 (Mainnet 4134 / Maranaia 4314) so operator env drift can never fork consensus"
            );
        }
    }
    let flags_set = u8::from(protocol_v14)
        + u8::from(protocol_v15)
        + u8::from(protocol_v16)
        + u8::from(protocol_v17)
        + u8::from(protocol_v18);
    if flags_set > 1 && !dev {
        anyhow::bail!(
            "cannot specify multiple of --protocol-v14, --protocol-v15, --protocol-v16, --protocol-v17, --protocol-v18 simultaneously; pick one target genesis protocol"
        );
    }
    if protocol_v18 {
        let mut sched = fort_node::ProtocolSchedule::v18_095_genesis();
        if let Some(raw) = non_empty_tier {
            let tier = raw
                .parse::<usize>()
                .with_context(|| format!("invalid FORT_PROTOCOL_V14_SEALS_TIER='{raw}'"))?;
            let v14 = fort_node::ProtocolSchedule::v14_with_seals_tier(tier).base;
            sched.base.max_txs_per_block = v14.max_txs_per_block;
            sched.base.max_block_gas = v14.max_block_gas;
            for up in &mut sched.upgrades {
                up.params.max_txs_per_block = v14.max_txs_per_block;
                up.params.max_block_gas = v14.max_block_gas;
            }
        }
        Ok(sched)
    } else if protocol_v17 {
        let mut sched = fort_node::ProtocolSchedule::v17_090_genesis();
        if let Some(raw) = non_empty_tier {
            let tier = raw
                .parse::<usize>()
                .with_context(|| format!("invalid FORT_PROTOCOL_V14_SEALS_TIER='{raw}'"))?;
            let v14 = fort_node::ProtocolSchedule::v14_with_seals_tier(tier).base;
            sched.base.max_txs_per_block = v14.max_txs_per_block;
            sched.base.max_block_gas = v14.max_block_gas;
            for up in &mut sched.upgrades {
                up.params.max_txs_per_block = v14.max_txs_per_block;
                up.params.max_block_gas = v14.max_block_gas;
            }
        }
        Ok(sched)
    } else if protocol_v16 {
        let mut sched = fort_node::ProtocolSchedule::v16_089_genesis();
        if let Some(raw) = non_empty_tier {
            let tier = raw
                .parse::<usize>()
                .with_context(|| format!("invalid FORT_PROTOCOL_V14_SEALS_TIER='{raw}'"))?;
            let v14 = fort_node::ProtocolSchedule::v14_with_seals_tier(tier).base;
            sched.base.max_txs_per_block = v14.max_txs_per_block;
            sched.base.max_block_gas = v14.max_block_gas;
            for up in &mut sched.upgrades {
                up.params.max_txs_per_block = v14.max_txs_per_block;
                up.params.max_block_gas = v14.max_block_gas;
            }
        }
        Ok(sched)
    } else if protocol_v15 {
        let mut sched = fort_node::ProtocolSchedule::v15_088_genesis();
        if let Some(raw) = non_empty_tier {
            let tier = raw
                .parse::<usize>()
                .with_context(|| format!("invalid FORT_PROTOCOL_V14_SEALS_TIER='{raw}'"))?;
            let v14 = fort_node::ProtocolSchedule::v14_with_seals_tier(tier).base;
            sched.base.max_txs_per_block = v14.max_txs_per_block;
            sched.base.max_block_gas = v14.max_block_gas;
            for up in &mut sched.upgrades {
                up.params.max_txs_per_block = v14.max_txs_per_block;
                up.params.max_block_gas = v14.max_block_gas;
            }
        }
        Ok(sched)
    } else if protocol_v14 {
        let default_tier = if dev && !is_canonical {
            1
        } else {
            fort_node::prover_network::MAX_BATCH_SEALS_PER_BLOCK
        };
        let tier = match non_empty_tier {
            Some(raw) => raw
                .parse::<usize>()
                .with_context(|| format!("invalid FORT_PROTOCOL_V14_SEALS_TIER='{raw}'"))?,
            None => default_tier,
        };
        Ok(fort_node::ProtocolSchedule::v14_with_seals_tier(tier))
    } else if is_bft {
        Ok(fort_node::ProtocolSchedule::v10_bft_genesis())
    } else {
        Ok(fort_node::ProtocolSchedule::for_chain(chain_id))
    }
}

/// Resolves the genesis vesting timestamp (`MONETARY-006`): uses
/// `fort_state::treasury::default_vesting_genesis_ms_for_chain(chain_id)` and FAILS CLOSED
/// requiring explicit `--vesting-genesis-ms` / `FORT_VESTING_GENESIS_MS` whenever `None`
/// (e.g., Mainnet `4134`).
fn resolve_effective_vesting_genesis_ms(
    chain_id: u64,
    explicit_vesting_genesis_ms: Option<u64>,
) -> Result<u64> {
    if let Some(ms) = explicit_vesting_genesis_ms {
        anyhow::ensure!(
            ms > 0,
            "MONETARY-006: --vesting-genesis-ms / FORT_VESTING_GENESIS_MS must be > 0"
        );
        return Ok(ms);
    }
    fort_state::treasury::default_vesting_genesis_ms_for_chain(chain_id).ok_or_else(|| {
        anyhow!(
            "MONETARY-006: chain {chain_id} has no default vesting genesis timestamp; \
             supply explicit --vesting-genesis-ms / FORT_VESTING_GENESIS_MS (failing closed)"
        )
    })
}

/// Domain label for `PQ-010` domain-separated proposer shielded reward wallet derivation.
const PROPOSER_SHIELDED_KDF_DOMAIN: &[u8] = b"fort:proposer:shielded:v1:";

/// Derives the proposer shielded reward wallet using domain-separated KDF (`PQ-010`), with an
/// explicit `--legacy-v1-proposer-seed` opt-in for pre-v0.8.7 wallet recovery.
fn derive_proposer_shielded_wallet(seed32: &[u8; 32], legacy_v1: bool) -> Result<ShieldedWallet> {
    if legacy_v1 {
        ShieldedWallet::from_master_seed(seed32)
    } else {
        ShieldedWallet::from_master_seed_domain_separated(seed32, PROPOSER_SHIELDED_KDF_DOMAIN)
    }
}

/// Resolves the node `genesis_hash` from an optional `--genesis-file` `GenesisDocument` JSON
/// (`Grok CONSENSUS-006`).
///
/// Mainnet (`chain_id == 4134`) FAILS CLOSED unless an explicit `--genesis-file` is supplied with
/// a non-zero `genesis_nonce`, non-empty `initial_validators`, positive `vesting_genesis_ms`, and a
/// resulting canonical hash distinct from legacy `default_genesis_hash(4134 | 4314 | 4080)`.
fn resolve_node_genesis_hash(
    chain_id: u64,
    genesis_file: Option<&std::path::Path>,
) -> Result<([u8; 32], Option<fort_node::types::GenesisDocument>)> {
    if let Some(path) = genesis_file {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read --genesis-file {}", path.display()))?;
        let doc: fort_node::types::GenesisDocument = serde_json::from_str(&raw)
            .with_context(|| format!("invalid GenesisDocument JSON in {}", path.display()))?;
        anyhow::ensure!(
            doc.chain_id == chain_id,
            "CONSENSUS-006: --genesis-file chain_id {} does not match --chain-id {chain_id}",
            doc.chain_id
        );
        anyhow::ensure!(
            doc.genesis_nonce != [0u8; 32],
            "CONSENSUS-006: --genesis-file genesis_nonce MUST be non-zero"
        );
        if chain_id == 4134 {
            anyhow::ensure!(
                !doc.initial_validators.is_empty(),
                "CONSENSUS-006: Mainnet 4134 --genesis-file requires non-empty initial_validators"
            );
            anyhow::ensure!(
                doc.vesting_genesis_ms > 0,
                "CONSENSUS-006: Mainnet 4134 --genesis-file requires vesting_genesis_ms > 0"
            );
        }
        let gh = doc.canonical_hash();
        anyhow::ensure!(
            gh != default_genesis_hash(4134)
                && gh != default_genesis_hash(4314)
                && gh != default_genesis_hash(4080),
            "CONSENSUS-006: GenesisDocument hash collides with legacy default_genesis_hash"
        );
        return Ok((gh, Some(doc)));
    }
    if chain_id == 4134 {
        anyhow::bail!(
            "CONSENSUS-006: Mainnet (chain_id=4134) requires explicit --genesis-file / FORT_GENESIS_FILE with a unique non-zero genesis_nonce (refusing legacy default_genesis_hash)"
        );
    }
    Ok((default_genesis_hash(chain_id), None))
}

async fn resolve_tx_genesis_and_protocol(
    chain_id: u64,
    genesis_file: Option<&std::path::Path>,
    rpc: &str,
) -> Result<([u8; 32], u32)> {
    let status_url = format!("{}/status", rpc.trim_end_matches('/'));
    let status = http_get_json(&status_url).await.ok();
    if let Some(ref st) = status {
        if let Some(rpc_cid) = st["chain_id"].as_u64() {
            anyhow::ensure!(
                rpc_cid == chain_id,
                "RPC /status reported chain_id {rpc_cid} != --chain-id {chain_id}"
            );
        }
    }
    let live_pv = status
        .as_ref()
        .and_then(|st| st["protocol_version"].as_u64())
        .and_then(|v| u32::try_from(v).ok())
        .filter(|&v| v > 0);
    if let Some(path) = genesis_file {
        let (gh, doc_opt) = resolve_node_genesis_hash(chain_id, Some(path))?;
        let pv = live_pv
            .or_else(|| doc_opt.map(|d| d.initial_protocol_version).filter(|&v| v > 0))
            .unwrap_or(17);
        return Ok((gh, pv));
    }
    if let Some(ref st) = status {
        if let Some(gh_str) = st["genesis_hash"].as_str() {
            let clean = gh_str
                .trim()
                .trim_start_matches("0x")
                .trim_start_matches("0X");
            let bytes = hex::decode(clean).context("invalid genesis_hash hex in RPC /status")?;
            let arr: [u8; 32] = bytes
                .try_into()
                .map_err(|_| anyhow!("RPC /status genesis_hash must be 32 bytes (64 hex chars)"))?;
            return Ok((arr, live_pv.unwrap_or(17)));
        }
    }
    if chain_id == fort_node::MAINNET_CHAIN_ID {
        anyhow::bail!(
            "PQ-008 / CONSENSUS-006: Mainnet (chain_id=4134) requires --genesis-file or reachable RPC /status genesis_hash"
        );
    }
    Ok((default_genesis_hash(chain_id), live_pv.unwrap_or(17)))
}

#[allow(dead_code)]
async fn resolve_tx_genesis_hash(
    chain_id: u64,
    genesis_file: Option<&std::path::Path>,
    rpc: &str,
) -> Result<[u8; 32]> {
    Ok(resolve_tx_genesis_and_protocol(chain_id, genesis_file, rpc).await?.0)
}

async fn resolve_rpc_protocol_version(rpc: &str) -> u32 {
    let status_url = format!("{}/status", rpc.trim_end_matches('/'));
    http_get_json(&status_url)
        .await
        .ok()
        .and_then(|st| st["protocol_version"].as_u64())
        .and_then(|v| u32::try_from(v).ok())
        .filter(|&v| v > 0)
        .unwrap_or(17)
}

/// Late-bound `HistoryTier` adapter (`STORAGE-003` / `STORAGE-012`) that lets
/// `SqliteStateProvider::open_with_history` validate `id()` and `decode()` at open time, then
/// binds `Arc<dyn StateProvider>` immediately after open so `cool_history()` uses
/// `ShardedHistory::with_provider` or `InlineHistoryWithProvider` to rehydrate `FORTBK02:` /
/// `FORTBK03:` compact blocks.
struct LateBoundHistoryTier {
    base: Arc<dyn fort_state::provider::HistoryTier>,
    chain_id: u64,
    sharded_roots: Option<Vec<PathBuf>>,
    bound: std::sync::OnceLock<Arc<dyn fort_state::provider::HistoryTier>>,
}

impl LateBoundHistoryTier {
    fn new(chain_id: u64, sharded_roots: Option<Vec<PathBuf>>) -> Result<Arc<Self>> {
        let base: Arc<dyn fort_state::provider::HistoryTier> = match &sharded_roots {
            Some(roots) => Arc::new(fort_node::history::ShardedHistory::new(
                chain_id,
                roots.clone(),
            )?),
            None => Arc::new(fort_node::history::InlineHistory(chain_id)),
        };
        Ok(Arc::new(Self {
            base,
            chain_id,
            sharded_roots,
            bound: std::sync::OnceLock::new(),
        }))
    }

    fn bind_provider(&self, provider: Arc<dyn StateProvider>) -> Result<()> {
        let bound_tier: Arc<dyn fort_state::provider::HistoryTier> = match &self.sharded_roots {
            Some(roots) => Arc::new(
                fort_node::history::ShardedHistory::new(self.chain_id, roots.clone())?
                    .with_provider(provider),
            ),
            None => Arc::new(fort_node::history::InlineHistoryWithProvider {
                chain: self.chain_id,
                provider,
            }),
        };
        let _ = self.bound.set(bound_tier);
        Ok(())
    }
}

impl fort_state::provider::HistoryTier for LateBoundHistoryTier {
    fn id(&self) -> String {
        self.base.id()
    }

    fn encode(&self, height: u64, json: &str) -> Result<Vec<u8>> {
        match self.bound.get() {
            Some(tier) => tier.encode(height, json),
            None => self.base.encode(height, json),
        }
    }

    fn decode(&self, height: u64, bytes: &[u8]) -> Result<String> {
        self.base.decode(height, bytes)
    }
}

fn parse_prover_payout(payout: &str) -> Result<[u8; 32]> {
    let trimmed = payout.trim();
    if trimmed.starts_with("forts3:")
        || trimmed.starts_with("forts2:")
        || trimmed.starts_with("forts1:")
    {
        anyhow::bail!(
            "PQ-002: refusing shielded payment address `{}` as prover payout: ClaimProverEscrow requires an ML-DSA-65 signature matching the prover's `fort1...` address or 32-byte provider ID (using a shielded `forts3:` spend_pk would permanently strand escrowed prover rewards); pass your `fort1...` address or 64-char hex provider ID instead",
            &trimmed[..trimmed.len().min(16)]
        );
    }
    if trimmed.starts_with("fort1") {
        let addr = Address::from_bech32m(trimmed)
            .context("invalid fort1... ML-DSA-65 prover payout address")?;
        anyhow::ensure!(addr.0 != [0u8; 32], "prover payout address must be non-zero");
        return Ok(addr.0);
    }
    let raw = hex::decode(trimmed.trim_start_matches("0x").trim_start_matches("0X"))
        .context("invalid --payout-hex (expected fort1... ML-DSA-65 address or 64-char hex provider ID)")?;
    let arr: [u8; 32] = raw
        .try_into()
        .map_err(|_| anyhow!("--payout-hex must be 32 bytes (64 hex chars) or a fort1... ML-DSA-65 address"))?;
    anyhow::ensure!(arr != [0u8; 32], "prover payout commitment must be non-zero");
    Ok(arr)
}

fn main() -> Result<()> {
    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .max(4);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_all()
        .build()?;
    rt.block_on(async_main())
}

async fn async_main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let cli = Cli::parse();
    set_allow_insecure_http(cli.allow_insecure_http);

    match cli.command {
        Commands::FeePreview {
            operation, call_fuel, code_bytes, tip, max_total,
        } => {
            use fort_node::economics::{quote, Operation, QuoteRequest, MODEL};
            let op = match operation.as_str() {
                "transfer" => Operation::ShieldedTransfer,
                "call" => Operation::ContractCall { fuel_limit: call_fuel },
                "deploy" => Operation::ContractDeploy { code_bytes },
                _ => return Err(anyhow!("unknown operation")),
            };
            let q = quote(QuoteRequest {
                chain_id: fort_node::MAINNET_CHAIN_ID,
                operation: op, tip, max_total,
            })?;
            println!("{}", serde_json::json!({
                "model": MODEL, "active": false, "decimals": 18,
                "target_chain_id": fort_node::MAINNET_CHAIN_ID, "operation": operation,
                "base_units": q.base.to_string(), "tip_units": q.tip.to_string(),
                "total_units": q.total.to_string(), "maximum_units": max_total.to_string()
            }));
        }
        Commands::Keygen {
            alg,
            out,
            seed_file,
            seed_stdin,
            seed_hex,
        } => {
            let sig_alg = SigAlg::parse(&alg)?;
            let seed_opt = load_seed_bytes_secure(
                seed_file.as_deref(),
                seed_stdin,
                seed_hex.as_deref(),
                "--seed-hex",
            )?;
            let kp = if let Some(seed) = seed_opt {
                PqKeypair::from_seed(sig_alg, &seed)?
            } else {
                PqKeypair::generate(sig_alg)?
            };
            let addr = kp.address();
            if let Some(path) = out {
                let kp_json = zeroize::Zeroizing::new(serde_json::to_string_pretty(&kp)?);
                write_secret_file(&path, &kp_json).await?;
                println!(
                    "Saved {} keypair (mode 0600) to {}",
                    sig_alg.as_str(),
                    path.display()
                );
            } else {
                let kp_json = zeroize::Zeroizing::new(serde_json::to_string_pretty(&kp)?);
                println!("{}", &*kp_json);
            }
            println!("Address: {}", addr.to_bech32m());
        }

        Commands::WalletInit {
            out,
            seed_file,
            seed_stdin,
            seed_hex,
            legacy_v1,
        } => {
            let seed_opt = load_seed_bytes_secure(
                seed_file.as_deref(),
                seed_stdin,
                seed_hex.as_deref(),
                "--seed-hex",
            )?;
            let wallet = if let Some(seed) = seed_opt {
                let seed32: [u8; 32] = seed
                    .as_slice()
                    .try_into()
                    .map_err(|_| anyhow!("master seed must be exactly 32 bytes (64 hex chars)"))?;
                if legacy_v1 {
                    ShieldedWallet::from_master_seed(&seed32)?
                } else {
                    ShieldedWallet::from_master_seed_v2(&seed32)?
                }
            } else {
                ShieldedWallet::generate()?
            };
            let pay_addr = wallet.payment_address();
            if let Some(path) = out {
                let w_json = zeroize::Zeroizing::new(serde_json::to_string_pretty(&wallet)?);
                write_secret_file(&path, &w_json).await?;
                let pub_path = path.with_extension("pub.json");
                std::fs::write(&pub_path, serde_json::to_string_pretty(&pay_addr)?)?;
                println!(
                    "Saved private ShieldedWallet (mode 0600) to {}",
                    path.display()
                );
                println!("Saved shareable PaymentAddress to {}", pub_path.display());
            } else {
                let w_json = zeroize::Zeroizing::new(serde_json::to_string_pretty(&wallet)?);
                println!("{}", &*w_json);
            }
            println!("Payment Display ID: {}", pay_addr.display_id.to_bech32m());
            if let Ok(forts3) = pay_addr.to_forts3() {
                println!("Shielded Address (forts3): {forts3}");
            }
        }

        Commands::AliasKey { wallet, alias, out } => {
            let w: ShieldedWallet = load_secret_json_file(&wallet, "wallet file")?;
            let alias_kp = w.derive_alias_identity_key(alias.as_bytes())?;
            if let Some(path) = out {
                let kp_json = zeroize::Zeroizing::new(serde_json::to_string_pretty(&alias_kp)?);
                write_secret_file(&path, &kp_json).await?;
                println!(
                    "Saved unlinkable FRC-135 alias keypair (mode 0600) to {}",
                    path.display()
                );
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "alias": alias,
                    "sig_alg": alias_kp.alg.as_str(),
                    "address": alias_kp.address().to_bech32m(),
                    "owner_pk_hex": hex::encode(&alias_kp.pubkey),
                }))?
            );
        }

        Commands::Scan {
            wallet,
            rpc,
            chain_id,
            skip_spent,
            check_spent: _check_spent,
        } => {
            let w: ShieldedWallet = load_secret_json_file(&wallet, "wallet file")?;
            let (_tree, records) = sync_note_tree_bulk(&rpc).await?;
            let mut owned_notes = Vec::new();
            for rec in &records {
                if let Some(note) = open_note_compat(&w, chain_id, &rec.commitment, &rec.encrypted_note) {
                    owned_notes.push((rec, note));
                }
            }
            let do_check_spent = !skip_spent && !owned_notes.is_empty();
            let spent_nfs = if do_check_spent {
                let st = http_get_json(&format!("{}/status", rpc.trim_end_matches('/'))).await?;
                let tip = st["finalized_height"]
                    .as_u64()
                    .filter(|&h| h > 0)
                    .or_else(|| st["height"].as_u64())
                    .unwrap_or(0);
                if tip > 0 {
                    collect_spent_nullifiers_bulk(&rpc, 1, tip).await?
                } else {
                    std::collections::HashSet::new()
                }
            } else {
                std::collections::HashSet::new()
            };
            let mut owned_count = 0usize;
            let mut spent_count = 0usize;
            let mut total: u128 = 0;
            for (rec, note) in &owned_notes {
                let nf = w.nullifier_for(note);
                let is_spent = do_check_spent && spent_nfs.contains(&nf);
                if is_spent {
                    spent_count += 1;
                } else {
                    owned_count += 1;
                    total = total.saturating_add(note.value);
                }
                println!(
                    "leaf={} value={} cm={} spent={}",
                    rec.leaf_index,
                    note.value,
                    hex::encode(rec.commitment),
                    is_spent
                );
            }
            println!(
                "Owned unspent notes: {owned_count} (spent: {spent_count}) | Total private balance: {total} base units"
            );
        }

        Commands::ShieldedSend {
            wallet,
            to_address,
            leaf_index,
            amount,
            fee,
            memo,
            rpc,
            chain_id,
            genesis_file,
            note_v2,
        } => {
            let w: ShieldedWallet = load_secret_json_file(&wallet, "wallet file")?;
            let use_v2 = note_v2;
            let (genesis_hash, protocol_version) =
                resolve_tx_genesis_and_protocol(chain_id, genesis_file.as_deref(), &rpc).await?;
            // PRIVACY-001: Sync all notes in bulk pages and compute Merkle path strictly locally!
            let (spend_note, merkle_path, anchor_root) =
                sync_and_prepare_spend_leaf(&rpc, &w, chain_id, leaf_index).await?;

            let change = spend_note
                .value
                .checked_sub(amount.saturating_add(fee))
                .ok_or_else(|| anyhow!("insufficient shielded note value"))?;

            let (out_recip, enc_recip) = seal_recipient_input(
                &to_address,
                chain_id,
                amount,
                NATIVE_FORT_ASSET_ID,
                memo.as_bytes(),
                use_v2,
            )?;
            let (out_change, enc_change) = if change > 0 {
                seal_note_for_recipient(
                    &w.payment_address(),
                    chain_id,
                    change,
                    NATIVE_FORT_ASSET_ID,
                    b"change",
                    use_v2,
                )?
            } else {
                EncryptedNote::seal_decoy()?
            };

            let (dummy_sw, _) = w.dummy_spend()?;
            let tag_salt = random_bytes::<32>()?;
            let env = build_randomized_shielded_tx_for_protocol(
                ShieldedTxBuildParams {
                    wallet: &w,
                    chain_id,
                    genesis_hash,
                    anchor_root,
                    spend_inputs: [SpendWitness::real(spend_note, merkle_path), dummy_sw],
                    outputs: [(out_recip, enc_recip), (out_change, enc_change)],
                    attached_value: 0,
                    disclosed_value: None,
                    fee,
                    gas_limit: 200_000,
                    gas_price: STANDARD_SHIELDED_GAS_PRICE,
                    target_contract: None,
                    deploy_salt: None,
                    tag_salt: Some(tag_salt),
                    payload: vec![],
                },
                protocol_version,
            )?;
            let resp = http_post_json(&format!("{}/tx", rpc.trim_end_matches('/')), &env).await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }

        Commands::Deploy {
            wallet,
            contract,
            leaf_index,
            fee,
            gas_limit,
            rpc,
            chain_id,
            genesis_file,
            creator_init,
            init_calldata,
            init_calldata_file,
            init_gas_limit,
            init_fee,
            deploy_salt: deploy_salt_hex,
            verify,
            source,
            abi,
            layout,
            circuits,
            storage,
            name,
            symbol,
            description,
            init_args_hex,
            fortscan_url,
            fortscan_api_key,
            note_v2,
        } => {
            let w: ShieldedWallet = load_secret_json_file(&wallet, "wallet file")?;
            let use_v2 = note_v2;
            let (genesis_hash, protocol_version) =
                resolve_tx_genesis_and_protocol(chain_id, genesis_file.as_deref(), &rpc).await?;
            let raw = std::fs::read(&contract)?;
            // Pre-validate locally via protocol-aware FortVm integer-only gate before paying gas (`LIVE-005`)!
            let vm = prevalidate_vm_for_protocol(protocol_version, chain_id, genesis_hash)?;
            let prepared = vm.prepare_contract(&raw)?;
            println!(
                "Validated integer-only contract (code_hash={})",
                hex::encode(prepared.code_hash)
            );

            let init_calldata_bytes: Option<Vec<u8>> = if let Some(ref icd_path) = init_calldata_file {
                let raw_icd = std::fs::read(icd_path).with_context(|| {
                    format!("failed to read --init-calldata-file {}", icd_path.display())
                })?;
                let bytes = if raw_icd.starts_with(&fort_crypto::INIT_SELECTOR) {
                    raw_icd
                } else if let Ok(txt) = std::str::from_utf8(&raw_icd) {
                    let t = txt.trim();
                    let clean = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")).unwrap_or(t);
                    hex::decode(clean).context("invalid hex in --init-calldata-file")?
                } else {
                    raw_icd
                };
                anyhow::ensure!(
                    bytes.len() >= 4 && bytes[..4] == fort_crypto::INIT_SELECTOR,
                    "--init-calldata-file must start with the 4-byte FIP-4 init selector 0x00000000"
                );
                Some(bytes)
            } else {
                match init_calldata.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    Some(h) => {
                        let clean = h.trim_start_matches("0x").trim_start_matches("0X");
                        let bytes = hex::decode(clean).context("invalid hex in --init-calldata")?;
                        anyhow::ensure!(
                            bytes.len() >= 4 && bytes[..4] == fort_crypto::INIT_SELECTOR,
                            "--init-calldata must start with the 4-byte FIP-4 init selector 0x00000000"
                        );
                        Some(bytes)
                    }
                    None => None,
                }
            };
            let use_creator_init = creator_init || init_calldata_bytes.is_some();
            // `PQ-005`: Compute default deploy fee on the post-`prepare_contract` component
            // payload length (matching `scheduler.rs` `Operation::ContractDeploy` sizing).
            let fee = match fee {
                Some(f) => f,
                None => {
                    const MAX_DEPLOY_BYTES: usize = fort_vm::MAX_DEPLOY_CODE_BYTES;
                    let deploy_raw_len = if use_creator_init {
                        prepared.component_bytes.len().saturating_add(40)
                    } else {
                        prepared.component_bytes.len()
                    };
                    let code_bytes = if deploy_raw_len > MAX_DEPLOY_BYTES
                        && use_creator_init
                        && deploy_raw_len <= MAX_DEPLOY_BYTES + 40
                    {
                        (deploy_raw_len - 40) as u64
                    } else {
                        deploy_raw_len as u64
                    };
                    fort_node::economics::fixed_base_fee(
                        fort_node::economics::Operation::ContractDeploy { code_bytes },
                    )
                    .unwrap_or(1_000_000_000_000)
                }
            };

            let deploy_salt: [u8; 32] = match deploy_salt_hex.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(h) => {
                    let clean = h.trim_start_matches("0x").trim_start_matches("0X");
                    hex::decode(clean)
                        .context("invalid hex in --deploy-salt")?
                        .try_into()
                        .map_err(|_| anyhow!("--deploy-salt must be exactly 32 bytes (64 hex chars)"))?
                }
                None => random_bytes::<32>()?,
            };

            // PRIVACY-001: Bulk note sync + local Merkle path (ZERO /note-path/ or limit=1 probes!)
            let (spend_note, merkle_path, anchor_root) =
                sync_and_prepare_spend_leaf(&rpc, &w, chain_id, leaf_index).await?;
            let change = spend_note
                .value
                .checked_sub(fee)
                .ok_or_else(|| anyhow!("insufficient shielded note value for deploy fee"))?;
            let (out_change, enc_change) = if change > 0 {
                seal_note_for_recipient(
                    &w.payment_address(),
                    chain_id,
                    change,
                    NATIVE_FORT_ASSET_ID,
                    b"deploy-change",
                    use_v2,
                )?
            } else {
                EncryptedNote::seal_decoy()?
            };
            let change_cm = out_change.commitment();
            let (out_decoy, enc_decoy) = EncryptedNote::seal_decoy()?;
            let (dummy_sw, _) = w.dummy_spend()?;
            let tag_salt = random_bytes::<32>()?;
            let caller_tag = w.derive_caller_tag(&Address::ZERO, Some(tag_salt));
            let derived_addr = Address::derive_contract(&caller_tag, &deploy_salt, &prepared.code_hash);
            let component_bytes_for_verify = prepared.component_bytes.clone();

            // Protocol V12+ creator-only init envelope (`FORTDEP1` || scoped_creator_tag(32B) || bytecode)
            let deploy_payload = if use_creator_init {
                let scoped_creator_tag = w.derive_caller_tag(&derived_addr, None);
                let mut env_bytes = Vec::with_capacity(40 + prepared.component_bytes.len());
                env_bytes.extend_from_slice(b"FORTDEP1");
                env_bytes.extend_from_slice(&scoped_creator_tag);
                env_bytes.extend_from_slice(&prepared.component_bytes);
                env_bytes
            } else {
                prepared.component_bytes
            };

            let env = build_randomized_shielded_tx_for_protocol(
                ShieldedTxBuildParams {
                    wallet: &w,
                    chain_id,
                    genesis_hash,
                    anchor_root,
                    spend_inputs: [SpendWitness::real(spend_note, merkle_path), dummy_sw],
                    outputs: [(out_change, enc_change), (out_decoy, enc_decoy)],
                    attached_value: 0,
                    disclosed_value: None,
                    fee,
                    gas_limit,
                    gas_price: STANDARD_SHIELDED_GAS_PRICE,
                    target_contract: None,
                    deploy_salt: Some(deploy_salt),
                    tag_salt: Some(tag_salt),
                    payload: deploy_payload,
                },
                protocol_version,
            )?;
            let resp = http_post_json(&format!("{}/tx", rpc.trim_end_matches('/')), &env).await?;
            let deployed_addr_str = resp["deployed_contract"]
                .as_str()
                .map(|s| s.to_string())
                .unwrap_or_else(|| derived_addr.to_string());
            let deploy_tx_hash = resp["tx_hash"].as_str().map(|s| s.to_string());
            println!("{}", serde_json::to_string_pretty(&resp)?);
            println!("Contract address: {deployed_addr_str}");
            println!(
                "Creator init:     {}",
                if use_creator_init { "enabled (FORTDEP1 scoped tag)" } else { "disabled (stateless)" }
            );
            println!(
                "Fortscan URL:     {}/contract/{deployed_addr_str}",
                fortscan_url.trim_end_matches('/')
            );

            // Follow-up automatic `0x00000000` creator init transaction when `--init-calldata` is provided!
            if let Some(ref icd) = init_calldata_bytes {
                let dtx = deploy_tx_hash
                    .as_deref()
                    .ok_or_else(|| anyhow!("deploy response missing tx_hash for --init-calldata follow-up"))?;
                println!("Waiting for deploy tx {dtx} receipt before sending creator init...");
                let mut confirmed = false;
                for _ in 0..120 {
                    if let Ok(rcpt) = http_get_json(&format!("{}/receipt/{dtx}", rpc.trim_end_matches('/'))).await {
                        if let Some(st) = rcpt["status"].as_str() {
                            if st.eq_ignore_ascii_case("success") || rcpt["success"].as_bool() == Some(true) {
                                confirmed = true;
                                break;
                            } else if st.eq_ignore_ascii_case("reverted") || st.eq_ignore_ascii_case("failed") {
                                anyhow::bail!("deploy transaction failed on-chain: {rcpt}");
                            }
                        } else if rcpt.get("block_height").is_some() {
                            confirmed = true;
                            break;
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
                anyhow::ensure!(confirmed, "timed out waiting for deploy tx {dtx} receipt");

                // PRIVACY-001: Locate deploy change note via full bulk sync from leaf 0 + local Merkle path!
                let (_init_leaf, init_spend_note, init_merkle, init_anchor) =
                    sync_and_find_commitment(&rpc, &w, chain_id, &change_cm)
                        .await
                        .map_err(|e| {
                            anyhow!(
                                "could not locate deploy change note ({e}) to pay --init-fee; run `fort call --scoped --contract {deployed_addr_str} --payload-hex 0x{}` manually",
                                hex::encode(icd)
                            )
                        })?;
                let init_change = init_spend_note
                    .value
                    .checked_sub(init_fee)
                    .ok_or_else(|| anyhow!("deploy change note insufficient for --init-fee {init_fee}"))?;
                let (io0, ie0) = if init_change > 0 {
                    seal_note_for_recipient(
                        &w.payment_address(),
                        chain_id,
                        init_change,
                        NATIVE_FORT_ASSET_ID,
                        b"init-change",
                        use_v2,
                    )?
                } else {
                    EncryptedNote::seal_decoy()?
                };
                let (io1, ie1) = EncryptedNote::seal_decoy()?;
                let (idummy, _) = w.dummy_spend()?;
                let target_addr = Address::from_bech32m(&deployed_addr_str).unwrap_or(derived_addr);

                let init_env = build_randomized_shielded_tx_for_protocol(
                    ShieldedTxBuildParams {
                        wallet: &w,
                        chain_id,
                        genesis_hash,
                        anchor_root: init_anchor,
                        spend_inputs: [SpendWitness::real(init_spend_note, init_merkle), idummy],
                        outputs: [(io0, ie0), (io1, ie1)],
                        attached_value: 0,
                        disclosed_value: None,
                        fee: init_fee,
                        gas_limit: init_gas_limit,
                        gas_price: STANDARD_SHIELDED_GAS_PRICE,
                        target_contract: Some(target_addr),
                        deploy_salt: None,
                        tag_salt: None, // Scoped tag!
                        payload: icd.clone(),
                    },
                    protocol_version,
                )?;
                let init_resp = http_post_json(&format!("{}/tx", rpc.trim_end_matches('/')), &init_env).await?;
                println!("Creator init submitted:");
                println!("{}", serde_json::to_string_pretty(&init_resp)?);
            }

            if verify {
                let key = fortscan_api_key
                    .as_deref()
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        anyhow!("--verify requires --fortscan-api-key <fs_live_...> or FORTSCAN_API_KEY")
                    })?;
                let effective_init_args = init_args_hex
                    .clone()
                    .or_else(|| init_calldata_bytes.as_ref().map(|b| format!("0x{}", hex::encode(b))));
                let vres = fortscan::publish_verified_contract(fortscan::PublishParams {
                    fortscan_url: &fortscan_url,
                    api_key: key,
                    chain_id,
                    address: &deployed_addr_str,
                    contract_artifact_path: Some(&contract),
                    component_bytes: Some(&component_bytes_for_verify),
                    source_path: source.as_deref(),
                    abi_path: abi.as_deref(),
                    layout_path: layout.as_deref(),
                    circuits_path: circuits.as_deref(),
                    storage_target: &storage,
                    name: name.as_deref(),
                    symbol: symbol.as_deref(),
                    description: description.as_deref(),
                    init_args_hex: effective_init_args.as_deref(),
                    deploy_height: resp["block_height"].as_u64(),
                    deploy_tx: deploy_tx_hash.as_deref(),
                })
                .await?;
                println!("Fortscan verification succeeded:");
                println!("{}", serde_json::to_string_pretty(&vres)?);
            }
        }

        Commands::Call {
            wallet,
            contract,
            leaf_index,
            payload_hex,
            payload_file,
            value,
            scoped,
            fee,
            gas_limit,
            rpc,
            chain_id,
            genesis_file,
            note_v2,
        } => {
            let w: ShieldedWallet = load_secret_json_file(&wallet, "wallet file")?;
            let use_v2 = note_v2;
            let (genesis_hash, protocol_version) =
                resolve_tx_genesis_and_protocol(chain_id, genesis_file.as_deref(), &rpc).await?;
            let contract_addr = Address::parse(&contract)?;
            let payload = if let Some(pf) = payload_file {
                load_calldata_payload_file(&pf)?
            } else if payload_hex.is_empty() {
                vec![]
            } else {
                hex::decode(payload_hex.trim_start_matches("0x"))?
            };
            let fee = match fee {
                Some(f) => f,
                None => fort_node::economics::fixed_base_fee(
                    fort_node::economics::Operation::ContractCall {
                        fuel_limit: gas_limit,
                    },
                )
                .unwrap_or(2_000_000_000_000),
            };

            // PRIVACY-001: Bulk note sync + local Merkle path (ZERO /note-path/ or limit=1 probes!)
            let (spend_note, merkle_path, anchor_root) =
                sync_and_prepare_spend_leaf(&rpc, &w, chain_id, leaf_index).await?;

            let change = spend_note
                .value
                .checked_sub(value.saturating_add(fee))
                .ok_or_else(|| anyhow!("insufficient shielded note value for value + fee"))?;

            let (out_change, enc_change) = if change > 0 {
                seal_note_for_recipient(
                    &w.payment_address(),
                    chain_id,
                    change,
                    NATIVE_FORT_ASSET_ID,
                    b"change",
                    use_v2,
                )?
            } else {
                EncryptedNote::seal_decoy()?
            };
            let (out_decoy, enc_decoy) = EncryptedNote::seal_decoy()?;

            let (dummy_sw, _) = w.dummy_spend()?;
            let tag_salt = if scoped {
                None
            } else {
                Some(random_bytes::<32>()?)
            };

            let env = build_randomized_shielded_tx_for_protocol(
                ShieldedTxBuildParams {
                    wallet: &w,
                    chain_id,
                    genesis_hash,
                    anchor_root,
                    spend_inputs: [SpendWitness::real(spend_note, merkle_path), dummy_sw],
                    outputs: [(out_change, enc_change), (out_decoy, enc_decoy)],
                    attached_value: value,
                    disclosed_value: (value > 0).then_some(value),
                    fee,
                    gas_limit,
                    gas_price: STANDARD_SHIELDED_GAS_PRICE,
                    target_contract: Some(contract_addr),
                    deploy_salt: None,
                    tag_salt,
                    payload,
                },
                protocol_version,
            )?;
            let resp = http_post_json(&format!("{}/tx", rpc.trim_end_matches('/')), &env).await?;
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
            dev,
            mut role,
            observer,
            bind,
            sync_bind,
            db,
            slot_ms,
            max_inflight,
            max_per_client,
            rpc_requests_per_second,
            rpc_api_keys,
            rpc_api_key_hashes,
            rpc_api_key_rps,
            rpc_api_key_max_inflight,
            rpc_api_key_max_ws,
            bootstrap_peers,
            mut min_quorum,
            stateless,
            require_durable_signer,
            hydrate_from_peers,
            archive_restore_cert,
            archive_cache_dir,
            import_certificates,
            repair_4080_history,
            proposer_shielded_seed_hex,
            proposer_shielded_seed_file,
            signal_upgrade,
            validator_seed_hex,
            validator_seed_file,
            remote_signer_url,
            remote_signer_token_file,
            remote_signer_ca_cert,
            remote_signer_client_cert,
            remote_signer_client_key,
            require_quorum_readiness,
            allow_fresh_faucet_journal,
            trusted_proxy_cidrs,
            enable_faucet,
            disable_legacy_mint_4080,
            faucet_seed_hex,
            faucet_seed_file,
            genesis_treasury_address,
            genesis_bulk_accounts,
            genesis_bulk_amount,
            genesis_bulk_seed_hex,
            fir1_wasm,
            vesting_genesis_ms,
            grants_dao_authority_tag,
            bootstrap_sponsor_id,
            bootstrap_sponsor_amount,
            trusted_validators,
            mut consensus,
            mut protocol_v14,
            mut protocol_v15,
            mut protocol_v16,
            mut protocol_v17,
            mut protocol_v18,
            p2p_bind,
            p2p_advertise,
            p2p_peers,
            p2p_extra_peers,
            p2p_trusted_rpc_peers,
            p2p_seeds,
            p2p_max_per_ip,
            p2p_max_follower_peers,
            p2p_max_validator_peers,
            p2p_peer_bytes_per_sec,
            p2p_allow_public_followers,
            metrics_bind,
            serve_history,
            bft_base_timeout_ms,
            bft_max_timeout_ms,
            mut bft_produce_empty,
            bft_empty_block_interval_ms,
            chain_id,
            genesis_file,
            legacy_v1_proposer_seed,
        } => {
            if dev {
                role = "full".to_string();
                consensus = "bft".to_string();
                protocol_v14 = false;
                protocol_v15 = false;
                protocol_v16 = false;
                protocol_v17 = false;
                protocol_v18 = true;
                bft_produce_empty = false;
                min_quorum = 1;
                let eff_tier = fort_node::prover_network::MAX_BATCH_SEALS_PER_BLOCK;
                tracing::info!(
                    "Devnet preset (--dev) active: role=full, consensus=bft, protocol=V18 (0.9.5), bft_produce_empty=false, seals_tier={eff_tier}"
                );
            }
            if std::env::args().any(|a| {
                a.starts_with("--validator-seed-hex")
                    || a.starts_with("--faucet-seed-hex")
                    || a.starts_with("--proposer-shielded-seed-hex")
            }) {
                eprintln!(
                    "DEPRECATION / SECURITY WARNING (NETWORK-016): seed material passed on CLI argv is visible in process listings (`ps aux`); use `--*-seed-file` (mode 0600) or environment variables / AWS Secrets Manager instead"
                );
                tracing::warn!(
                    "SECURITY [NODE-M09 / NETWORK-016]: seed material passed on CLI argv is visible in process listings; use `--*-seed-file` (0600) or environment variables / AWS Secrets Manager instead"
                );
            }
            let validator_seed_bytes = load_seed_bytes_secure(
                validator_seed_file.as_deref(),
                false,
                validator_seed_hex.as_deref(),
                "--validator-seed-hex",
            )?;
            let faucet_seed_bytes = load_seed_bytes_secure(
                faucet_seed_file.as_deref(),
                false,
                faucet_seed_hex.as_deref(),
                "--faucet-seed-hex",
            )?;
            let proposer_shielded_seed_bytes = load_seed_bytes_secure(
                proposer_shielded_seed_file.as_deref(),
                false,
                proposer_shielded_seed_hex.as_deref(),
                "--proposer-shielded-seed-hex",
            )?;
            let role_norm = if observer {
                "observer".to_string()
            } else {
                role.to_ascii_lowercase()
            };
            anyhow::ensure!(
                matches!(role_norm.as_str(), "validator" | "observer" | "rpc" | "full"),
                "--role must be 'validator', 'observer', 'rpc', or 'full' (got '{role}')"
            );
            // NETWORK-008: ALWAYS refuse starting a public-facing `--role rpc` node if a validator
            // consensus seed is present in the environment or CLI args (key isolation guard!).
            anyhow::ensure!(
                !(role_norm == "rpc" && validator_seed_bytes.is_some()),
                "NETWORK-008: refusing to start `--role rpc` with FORT_VALIDATOR_SEED_HEX / --validator-seed-file set! \
                 Never mount validator.env or validator consensus keys into a public RPC container; use rpc.env instead."
            );
            anyhow::ensure!(
                (50..=60_000).contains(&slot_ms),
                "--slot-ms must be between 50 and 60000 ms (got {slot_ms})"
            );
            anyhow::ensure!(
                bft_base_timeout_ms >= 100
                    && bft_base_timeout_ms <= bft_max_timeout_ms
                    && bft_max_timeout_ms <= 120_000,
                "BFT timeouts must satisfy 100 <= base ({bft_base_timeout_ms}) <= max ({bft_max_timeout_ms}) <= 120000 ms"
            );
            let serve_history = serve_history.unwrap_or(role_norm != "rpc");
            if chain_id == fort_node::MAINNET_CHAIN_ID
                && (enable_faucet
                    || faucet_seed_bytes.is_some()
                    || genesis_treasury_address.is_some()
                    || genesis_bulk_accounts > 0)
            {
                anyhow::bail!("Production chain 4134 prohibits testnet faucet keys and bulk funding");
            }
            let public_4080 = require_quorum_readiness && chain_id == 4080;
            // Extend public RPC role-isolation & fail-closed faucet guards to ANY chain when
            // `require_quorum_readiness` is enabled (including Chain 4314 and Chain 4080, `[NODE-M06]`)!
            if require_quorum_readiness {
                anyhow::ensure!(role_norm == "rpc" && validator_seed_bytes.is_none()
                    && proposer_shielded_seed_bytes.is_none() && signal_upgrade.is_none()
                    && hydrate_from_peers.trim().is_empty() && !require_durable_signer,
                    "public RPC cannot carry validator identity, votes or producer configuration");
                anyhow::ensure!(enable_faucet == faucet_seed_bytes.is_some(),
                    "only the fenced writer can carry the funded faucet identity");
                anyhow::ensure!(
                    !(public_4080 && allow_fresh_faucet_journal),
                    "fresh faucet journal creation is prohibited on Chain 4080"
                );
                anyhow::ensure!(
                    !enable_faucet || allow_fresh_faucet_journal || db.as_ref().is_some_and(|p| p.is_file()),
                    "existing writer database required (pass --allow-fresh-faucet-journal only for initial chain bootstrap)"
                );
            }
            if disable_legacy_mint_4080 {
                anyhow::ensure!(chain_id == 4080 && role_norm == "rpc" && require_quorum_readiness
                    && enable_faucet && db.is_some() && fir1_wasm.is_some()
                    && faucet_seed_bytes.is_some(),
                    "mint retirement requires the existing durable quorum-checked Chain 4080 writer");
            }
            let db_label = db
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| ":memory:".to_string());
            let claim_db = db.as_ref().map(|path| {
                let mut name = path.as_os_str().to_owned();
                name.push(".faucet");
                std::path::PathBuf::from(name)
            });
            let mounts = std::env::var_os("FORT_HISTORY_SHARD_DIRS");
            let inline = std::env::var_os("FORT_PACKED_SQLITE");
            anyhow::ensure!(inline.is_none() || (inline.as_deref() == Some(std::ffi::OsStr::new("1")) && mounts.is_none()),
                "use either FORT_PACKED_SQLITE=1 or FORT_HISTORY_SHARD_DIRS");
            let enabled = mounts.is_some() || inline.is_some();
            let rollback = std::env::var_os("FORT_REHYDRATE_HISTORY").is_some();
            anyhow::ensure!(!rollback || enabled, "rehydration needs a history codec");
            anyhow::ensure!(!enabled || (db.is_some() && role_norm == "rpc" && !enable_faucet
                && validator_seed_bytes.is_none()), "history tier requires a dedicated SQLite RPC reader");
            let mut history_worker = None;
            let provider: Arc<dyn StateProvider> = match db {
                Some(path) => {
                    if let Some(parent) = path.parent() {
                        if !parent.as_os_str().is_empty() {
                            std::fs::create_dir_all(parent)?;
                        }
                    }
                    if enabled {
                        // STORAGE-003 / STORAGE-012: Late-bind `StateProvider` into
                        // `ShardedHistory::with_provider` / `InlineHistoryWithProvider` so
                        // `cool_history()` cleanly rehydrates `FORTBK02:` / `FORTBK03:` compact blocks!
                        let sharded_roots = mounts.map(|roots| std::env::split_paths(&roots).collect());
                        let late_tier = LateBoundHistoryTier::new(chain_id, sharded_roots)?;
                        let reader = Arc::new(SqliteStateProvider::open_with_history(
                            path,
                            Some(late_tier.clone()),
                        )?);
                        late_tier.bind_provider(reader.clone())?;
                        if rollback {
                            anyhow::ensure!(std::env::var("FORT_REHYDRATE_HISTORY").as_deref() == Ok("1"),
                                "set FORT_REHYDRATE_HISTORY=1 only for offline rollback");
                            let count = reader.rehydrate_history()?;
                            tracing::info!(count, "rehydrated cold history, exiting before RPC startup");
                            return Ok(());
                        }
                        history_worker = Some(reader.clone());
                        reader
                    } else {
                        Arc::new(SqliteStateProvider::open(path)?)
                    }
                }
                None => {
                    if require_durable_signer {
                        anyhow::bail!(
                            "--require-durable-signer / FORT_REQUIRE_DURABLE_SIGNER=1 requires a persistent --db path; refusing in-memory validator startup"
                        );
                    }
                    Arc::new(MemoryStateProvider::new())
                }
            };
            if require_durable_signer && !provider.is_durable_signer() {
                anyhow::bail!("state provider does not guarantee durable fenced signer persistence");
            }
            let consensus_norm = consensus.to_ascii_lowercase();
            anyhow::ensure!(
                consensus_norm == "poa" || consensus_norm == "bft",
                "--consensus must be 'poa' or 'bft' (got '{consensus}')"
            );
            let is_bft = consensus_norm == "bft";
            let has_remote_signer = remote_signer_url
                .as_deref()
                .map(str::trim)
                .is_some_and(|s| !s.is_empty());
            if has_remote_signer {
                anyhow::ensure!(
                    validator_seed_bytes.is_none(),
                    "NETWORK-004: --remote-signer-url and --validator-seed-file / FORT_VALIDATOR_SEED_HEX are mutually exclusive"
                );
            }
            if role_norm == "validator" && require_durable_signer {
                anyhow::ensure!(
                    validator_seed_bytes.is_some() || has_remote_signer,
                    "--role validator with --require-durable-signer requires explicit FORT_VALIDATOR_SEED_HEX, --validator-seed-file, or --remote-signer-url (refusing ephemeral keypair)"
                );
                if is_bft {
                    anyhow::ensure!(
                        faucet_seed_bytes.is_none(),
                        "durable BFT validators must NOT carry private FORT_FAUCET_SEED_HEX; pass public --genesis-treasury-address / FORT_GENESIS_TREASURY_ADDRESS instead"
                    );
                }
            }
            let mut cfg = if role_norm == "full" {
                NodeConfig::devnet_default()?
            } else {
                NodeConfig::shared_network_default()?
            };
            let (resolved_genesis_hash, genesis_doc_opt) =
                resolve_node_genesis_hash(chain_id, genesis_file.as_deref())?;
            cfg.chain_id = chain_id;
            cfg.genesis_hash = resolved_genesis_hash;
            // CONSENSUS-006: Enforce GenesisDocument initial_protocol_version & vesting_genesis_ms
            // (refusing conflicting CLI flags!).
            if let Some(ref doc) = genesis_doc_opt {
                if let Some(cli_v_ms) = vesting_genesis_ms {
                    if doc.vesting_genesis_ms > 0 && cli_v_ms != doc.vesting_genesis_ms {
                        anyhow::bail!(
                            "CONSENSUS-006: --vesting-genesis-ms ({cli_v_ms}) conflicts with --genesis-file vesting_genesis_ms ({})",
                            doc.vesting_genesis_ms
                        );
                    }
                }
                if doc.initial_protocol_version > 0 {
                    let cli_explicit = if protocol_v18 {
                        Some(18)
                    } else if protocol_v17 {
                        Some(17)
                    } else if protocol_v16 {
                        Some(16)
                    } else if protocol_v15 {
                        Some(15)
                    } else if protocol_v14 {
                        Some(14)
                    } else {
                        None
                    };
                    if let Some(cv) = cli_explicit {
                        anyhow::ensure!(
                            cv == doc.initial_protocol_version,
                            "CONSENSUS-006: CLI --protocol-v{cv} conflicts with --genesis-file initial_protocol_version {}",
                            doc.initial_protocol_version
                        );
                    } else {
                        match doc.initial_protocol_version {
                            18 => protocol_v18 = true,
                            17 => protocol_v17 = true,
                            16 => protocol_v16 = true,
                            15 => protocol_v15 = true,
                            14 => protocol_v14 = true,
                            _ => {}
                        }
                    }
                }
            }
            let env_seals_tier = std::env::var("FORT_PROTOCOL_V14_SEALS_TIER").ok();
            cfg.protocol_schedule = resolve_protocol_schedule(
                chain_id,
                protocol_v14,
                protocol_v15,
                protocol_v16,
                protocol_v17,
                protocol_v18,
                is_bft,
                dev,
                env_seals_tier.as_deref(),
            )?;
            // Ensure local node config limits never silently clamp consensus-governed V14 capacity tiers
            // (e.g., Tier 8/16/32/64 = up to 65,536 txs/block & 8B block gas).
            cfg.max_txs_per_block = cfg
                .max_txs_per_block
                .max(cfg.protocol_schedule.base.max_txs_per_block);
            cfg.max_block_gas = cfg
                .max_block_gas
                .max(cfg.protocol_schedule.base.max_block_gas);
            cfg.slot_interval = Duration::from_millis(slot_ms);
            if enabled { cfg.max_retained_blocks = 16; }
            else if stateless || (role_norm == "validator" && !serve_history) {
                // Keep a tiny 128-block ring (~2 MiB) for incremental `/sync/delta` followers (`[P1-13]`, `[P1-06]`),
                // while S3 Requester-Pays archives full history off-node.
                cfg.max_retained_blocks = 128;
            }
            if !trusted_validators.trim().is_empty() {
                for s in trusted_validators.split(',') {
                    let t = s.trim();
                    if !t.is_empty() {
                        cfg.trusted_validators.push(Address::parse(t)?);
                    }
                }
                if let Some(ref doc) = genesis_doc_opt {
                    if !doc.initial_validators.is_empty() {
                        let mut cli_sorted = cfg.trusted_validators.clone();
                        cli_sorted.sort();
                        cli_sorted.dedup();
                        let mut doc_sorted = doc.initial_validators.clone();
                        doc_sorted.sort();
                        doc_sorted.dedup();
                        anyhow::ensure!(
                            cli_sorted == doc_sorted,
                            "CONSENSUS-006: --trusted-validators conflicts with --genesis-file initial_validators"
                        );
                    }
                }
            } else if let Some(ref doc) = genesis_doc_opt {
                cfg.trusted_validators.extend(doc.initial_validators.iter().copied());
            } else if chain_id == fort_state::treasury::MARANAIA_CHAIN_ID
                && (role_norm == "rpc" || role_norm == "observer")
            {
                // STORAGE-004: Default Maranaia 4314 RPC/observer nodes onto the built-in pinned
                // validator roster so `--bootstrap-peers` can never silently run unpinned!
                for addr_str in PINNED_MARANAIA_4314_VALIDATORS {
                    cfg.trusted_validators.push(Address::from_bech32m(addr_str)?);
                }
            }
            if let Some(ref seed) = validator_seed_bytes {
                cfg.validator_key = PqKeypair::from_seed(SigAlg::MlDsa65, seed)?;
            }
            let remote_signer_arc: Option<Arc<dyn fort_crypto::ValidatorSigner>> =
                if let Some(url) = remote_signer_url
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let token = match remote_signer_token_file.as_deref() {
                        Some(p) => Some(fort_node::RemoteSignerConfig::load_token_file(p)?),
                        None => std::env::var("FORT_REMOTE_SIGNER_TOKEN")
                            .ok()
                            .filter(|s| !s.trim().is_empty()),
                    };
                    let mut rs_cfg = fort_node::RemoteSignerConfig::new(url, token);
                    if let Some(ca_path) = remote_signer_ca_cert.as_deref() {
                        rs_cfg = rs_cfg.with_ca_cert_pem(
                            fort_node::RemoteSignerConfig::load_pem_file(ca_path)?,
                        );
                    }
                    match (
                        remote_signer_client_cert.as_deref(),
                        remote_signer_client_key.as_deref(),
                    ) {
                        (Some(cert_path), Some(key_path)) => {
                            rs_cfg = rs_cfg.with_client_identity_pem(
                                fort_node::RemoteSignerConfig::load_pem_file(cert_path)?,
                                fort_node::RemoteSignerConfig::load_pem_file(key_path)?,
                            );
                        }
                        (None, None) => {}
                        _ => anyhow::bail!(
                            "NETWORK-005: mTLS requires BOTH --remote-signer-client-cert and --remote-signer-client-key"
                        ),
                    }
                    let rs = fort_node::RemoteHttpSigner::connect(rs_cfg)?;
                    tracing::info!(
                        validator = %fort_crypto::ValidatorSigner::address(&rs).to_bech32m(),
                        url,
                        "Connected to external RemoteHttpSigner (NETWORK-004)"
                    );
                    Some(Arc::new(rs))
                } else {
                    None
                };
            let effective_validator_addr = remote_signer_arc
                .as_ref()
                .map(|s| s.address())
                .unwrap_or_else(|| cfg.validator_key.address());
            if is_bft && role_norm == "validator" && require_durable_signer {
                anyhow::ensure!(
                    !cfg.trusted_validators.is_empty(),
                    "durable BFT validator requires explicit --trusted-validators / FORT_TRUSTED_VALIDATORS roster"
                );
                anyhow::ensure!(
                    cfg.trusted_validators.contains(&effective_validator_addr),
                    "durable BFT validator identity {} is not in FORT_TRUSTED_VALIDATORS",
                    effective_validator_addr.to_bech32m()
                );
            }
            if let Some(ref raw) = proposer_shielded_seed_bytes {
                let seed32: [u8; 32] = raw
                    .as_slice()
                    .try_into()
                    .map_err(|_| anyhow!("FORT_PROPOSER_SHIELDED_SEED_HEX must be 32 bytes (64 hex chars)"))?;
                let proposer_wallet =
                    derive_proposer_shielded_wallet(&seed32, legacy_v1_proposer_seed)?;
                cfg.proposer_shielded_address = Some(proposer_wallet.payment_address());
            }
            if let Some(target_ver) = signal_upgrade {
                cfg.protocol_schedule.local_upgrade_signal = Some(target_ver);
            }

            let s3_archive_cfg = S3ArchiveConfig::from_env();
            let archiver: Arc<dyn BlockArchiver> = match s3_archive_cfg.clone().filter(|_| !require_quorum_readiness) {
                Some(s3_cfg) => {
                    tracing::info!(
                        "Enabling async S3 Requester-Pays block archiver -> s3://{}/{}",
                        s3_cfg.bucket,
                        s3_cfg.prefix
                    );
                    S3RequesterPaysArchiver::spawn(s3_cfg)
                }
                None => Arc::new(NoopArchiver),
            };

            let vm = FortVm::with_defaults()?.with_chain_context(cfg.chain_id, cfg.genesis_hash);
            let mut node = FortNode::with_archiver(cfg, provider, vm, archiver);
            if let Some(rs) = remote_signer_arc {
                node = node.with_validator_signer(rs);
            }
            let quorum_freshness_ms = if bft_produce_empty && bft_empty_block_interval_ms > 0 {
                bft_empty_block_interval_ms
                    .saturating_mul(2)
                    .saturating_add(30_000)
                    .max(45_000)
            } else {
                300_000
            };
            node.set_quorum_freshness_window(Duration::from_millis(quorum_freshness_ms));

            // Bind internal Prometheus `/metrics`, `/healthz`, and `/readyz` BEFORE bootstrap loops
            // so operators can inspect bootstrap progress & liveness immediately (`[NEW-M1]`).
            let metrics_srv = if let Some(m_bind) = metrics_bind {
                let m = fort_node::start_metrics_server(m_bind, node.clone(), None, None).await?;
                tracing::info!(
                    "Fortitude internal Prometheus metrics listening on http://{}/metrics (also /healthz, /readyz)",
                    m.local_addr()
                );
                Some(m)
            } else {
                None
            };

            // Parse peer list for quorum state-sync bootstrap and/or upstream tx relay.
            let mut peers: Vec<String> = bootstrap_peers
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            let hydrate_peers: Vec<String> = hydrate_from_peers
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();

            let trusted_opt: Option<Vec<Address>> = if node.trusted_validators().is_empty() {
                None
            } else {
                Some(node.trusted_validators().to_vec())
            };

            let p2p_static_list: Vec<String> = p2p_peers
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            let p2p_seed_list: Vec<String> = p2p_seeds
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            let has_p2p_sources = !p2p_static_list.is_empty() || !p2p_seed_list.is_empty();

            let unique_trusted = node
                .trusted_validators()
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len();
            let unique_peers = peers
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len();
            let expected_min_q = if is_bft {
                fort_node::strict_bft_quorum(unique_trusted)
            } else {
                2
            };
            let peer_topology_ok = if is_bft {
                (peers.is_empty() && has_p2p_sources) || peers.len() >= expected_min_q
            } else {
                unique_trusted == 3 && peers.len() == 3 && min_quorum == 2
            };
            if require_quorum_readiness
                && (role_norm != "rpc"
                    || !node.is_durable_signer()
                    || unique_trusted < 3
                    || unique_trusted != node.trusted_validators().len()
                    || unique_peers != peers.len()
                    || min_quorum < expected_min_q
                    || !peer_topology_ok)
            {
                anyhow::bail!(
                    "quorum readiness requires a durable RPC, pinned validator roster (N={unique_trusted}), min_quorum >= {expected_min_q}, and either HTTP bootstrap peers or (in BFT mode) P2P peers/seeds"
                );
            }

            // Optional peerless cold restore from verified archive (`[A03]`).
            if let Some(cert_path) = archive_restore_cert {
                let archive_cfg = s3_archive_cfg.as_ref().ok_or_else(|| {
                    anyhow!("--archive-restore-cert requires FORT_ARCHIVE_S3_BUCKET to be configured")
                })?;
                let cert: FinalityCertificate = serde_json::from_slice(&std::fs::read(&cert_path)?)?;
                let restored_h = bootstrap_from_archive(
                    &node,
                    archive_cfg,
                    &cert,
                    trusted_opt.as_deref(),
                    min_quorum,
                    archive_cache_dir.as_deref(),
                )
                .await?;
                tracing::info!(
                    "Verified peerless archive restore complete at height={restored_h}"
                );
            }

            let started_empty = node.latest_height() == 0;
            let has_p2p_fallback =
                is_bft && (!p2p_static_list.is_empty() || !p2p_seed_list.is_empty());
            if !peers.is_empty() {
                // Expose `/healthz` (200) and `/readyz` (503) on the RPC port while waiting on HTTP bootstrap quorum (`[NEW-M1]`).
                let bootstrap_probe = if role_norm == "rpc" || role_norm == "full" {
                    fort_node::start_bootstrap_health_probe(bind, node.clone())
                        .await
                        .ok()
                } else {
                    None
                };
                tracing::info!(
                    "Bootstrapping live state from {} consensus peer(s) (min_quorum={}, trusted_set={}, archive={})...",
                    peers.len(),
                    min_quorum,
                    trusted_opt.as_ref().map(|v| v.len()).unwrap_or(0),
                    s3_archive_cfg.is_some(),
                );
                let max_http_attempts = if has_p2p_fallback { 3u32 } else { 30u32 };
                let mut attempts = 0u32;
                let boot_res = loop {
                    match bootstrap_from_quorum_with_archive(
                        &node,
                        &peers,
                        trusted_opt.as_deref(),
                        min_quorum,
                        s3_archive_cfg.as_ref(),
                    )
                    .await
                    {
                        Ok(c) => break Ok(c),
                        Err(e) => {
                            let err_str = format!("{e:#}");
                            let is_404 = err_str.contains("404");
                            if has_p2p_fallback && (is_404 || attempts >= max_http_attempts) {
                                tracing::warn!(
                                    "HTTP --bootstrap-peers did not serve /sync/checkpoint ({err_str}); falling back to ML-KEM-768 P2P FORTSS01 snapshot sync (`[V072-M1]`)"
                                );
                                break Err(e);
                            }
                            if attempts < max_http_attempts {
                                attempts += 1;
                                tracing::warn!(
                                    attempt = attempts,
                                    "Waiting for root consensus peer(s) to become ready: {e}"
                                );
                                tokio::time::sleep(Duration::from_secs(2)).await;
                            } else {
                                break Err(e);
                            }
                        }
                    }
                };
                if let Some(probe) = bootstrap_probe {
                    probe.shutdown().await;
                }
                match boot_res {
                    Ok(ckpt) => {
                        tracing::info!(
                            "Quorum state-sync complete at height={} state_root={}",
                            ckpt.height,
                            hex::encode(ckpt.roots.state_root)
                        );
                    }
                    Err(_) if has_p2p_fallback => {
                        // Switch cleanly to P2P follower mode so P2P listener + FORTSS01 cold-sync run!
                        peers.clear();
                    }
                    Err(e) => return Err(e),
                }
            } else if !hydrate_peers.is_empty() && node.latest_height() == 0 {
                // One-shot zero-reset leader hydration onto fresh durable EFS storage (`[A01]`).
                tracing::info!(
                    "Hydrating empty leader database from {} peer(s) (min_quorum={})...",
                    hydrate_peers.len(),
                    min_quorum,
                );
                let mut attempts = 0u32;
                let ckpt = loop {
                    match bootstrap_from_quorum_with_archive(
                        &node,
                        &hydrate_peers,
                        trusted_opt.as_deref(),
                        min_quorum,
                        s3_archive_cfg.as_ref(),
                    )
                    .await
                    {
                        Ok(c) => break c,
                        Err(e) if attempts < 30 => {
                            attempts += 1;
                            tracing::warn!(
                                attempt = attempts,
                                "Waiting for hydration peer(s) to become ready: {e}"
                            );
                            tokio::time::sleep(Duration::from_secs(2)).await;
                        }
                        Err(e) => return Err(e),
                    }
                };
                tracing::info!(
                    "Leader zero-reset hydration complete at height={} state_root={}",
                    ckpt.height,
                    hex::encode(ckpt.roots.state_root)
                );
            }

            // Optional verified historical finality certificate import from operator backup (`[A02]`).
            if let Some(cert_src) = import_certificates {
                let mut files = Vec::new();
                if cert_src.is_dir() {
                    for entry in std::fs::read_dir(&cert_src)? {
                        let p = entry?.path();
                        if p.extension().and_then(|e| e.to_str()) == Some("json") {
                            files.push(p);
                        }
                    }
                    files.sort();
                } else if cert_src.is_file() {
                    files.push(cert_src);
                }
                let mut imported = 0usize;
                for p in files {
                    let raw = std::fs::read(&p)?;
                    let certs: Vec<FinalityCertificate> =
                        if let Ok(list) = serde_json::from_slice(&raw) {
                            list
                        } else {
                            vec![serde_json::from_slice(&raw)?]
                        };
                    for c in certs {
                        if node.import_verified_finality_certificate(c)? {
                            imported += 1;
                        }
                    }
                }
                tracing::info!("Verified and imported {imported} historical finality certificate(s) [A02]");
            }

            if public_4080 {
                node.verify_4080_archive().context("check historical certificate bundle before serving RPC")?;
                fort_node::sync::audit_4080_sources(&node, &peers).await;
            }

            // Fail-closed startup signer continuity gate (`[A01]`): distinguishes true first startup
            // from lost/wiped signing records and refuses stale or conflicting ledger state!
            if require_durable_signer || role_norm == "validator" {
                let allow_hydration = started_empty && (!peers.is_empty() || !hydrate_peers.is_empty());
                node.verify_signer_continuity_with_mode(allow_hydration)?;
                if let Ok(att) = node.signer_status_summary() {
                    tracing::info!(
                        version = att.build_version,
                        build_git_sha = att.build_git_sha.as_deref().unwrap_or("unknown"),
                        image_digest = att.image_digest.as_deref().unwrap_or("unset"),
                        validator = %att.validator,
                        db_path = %db_label,
                        durable_signer = att.durable_signer,
                        signer_initialized = att.signer_initialized,
                        signed_count = att.signed_count,
                        highest_signed_height = ?att.highest_signed_height,
                        highest_signed_block_hash = att.highest_signed_block_hash.as_deref().unwrap_or("none"),
                        lock_fenced = att.lock_fenced,
                        fencing_token = ?att.fencing_token,
                        lease_holder_id = att.lease_holder_id.as_deref().unwrap_or("none"),
                        "A01 SIGNER ATTESTATION"
                    );
                }
            }

            if let Some(dir) = repair_4080_history {
                anyhow::ensure!(role_norm == "validator" && require_durable_signer
                    && !started_empty && node.is_durable_signer()
                    && node.signer_status_summary()?.lock_fenced,
                    "history repair requires an existing fenced 4080 validator");
                let repaired = node.repair_4080_history(&dir)?;
                tracing::info!(repaired, "4080 pinned validator history checked");
            }

            // Optional FIP-1 signed readiness vote broadcast for scheduled upgrades (e.g. V6 `[A16]`).
            let mut local_signal_vote: Option<fort_node::SignedReadinessVote> = None;
            if let Some(target_ver) = signal_upgrade {
                if role_norm == "validator" || role_norm == "full" {
                    let validator_signer = node.validator_signer();
                    let vote = fort_node::SignedReadinessVote::sign_with_genesis_and_signer(
                        node.chain_id(),
                        Some(node.genesis_hash()),
                        target_ver,
                        node.latest_height(),
                        validator_signer.as_ref(),
                    )?;
                    let _ = node.record_readiness_vote(vote.clone());
                    for peer in &peers {
                        let _ = fort_node::relay_upgrade_vote_to_peer(peer, &vote).await;
                    }
                    local_signal_vote = Some(vote);
                    tracing::info!(
                        target_version = target_ver,
                        validator = %node.validator_address().to_bech32m(),
                        "Recorded & broadcast FIP-1 signed upgrade readiness vote"
                    );
                }
            }

            // Start optional live `ML-KEM-768` + `ML-DSA-65` TCP P2P mesh (`v0.6.0`) BEFORE
            // faucet/RPC wiring so P2P-only BFT RPCs and faucets can gossip txs directly over P2P!
            let effective_p2p_bind = p2p_bind.or_else(|| {
                if is_bft {
                    Some("0.0.0.0:9665".parse().unwrap())
                } else {
                    None
                }
            });
            let mut sentry_snapshot_relay: Option<Arc<fort_node::CachedSnapshotRelay>> = None;
            let p2p_handle = if let Some(p_bind) = effective_p2p_bind {
                let mut p_cfg = fort_node::P2pConfig::default_for_bind(p_bind);
                p_cfg.advertise_addr = p2p_advertise.clone();
                let mut combined_static = p2p_static_list.clone();
                for extra in p2p_extra_peers
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    if !combined_static.iter().any(|existing| existing == extra) {
                        combined_static.push(extra.to_string());
                    }
                }
                p_cfg.static_peers = combined_static;
                p_cfg.dns_seeds = p2p_seed_list.clone();
                p_cfg.validator_allowlist = trusted_opt.clone();
                for raw_rpc_peer in p2p_trusted_rpc_peers
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let addr = Address::parse(raw_rpc_peer).with_context(|| {
                        format!("invalid --p2p-trusted-rpc-peers / FORT_TRUSTED_RPC_PEERS address '{raw_rpc_peer}'")
                    })?;
                    if !p_cfg.trusted_rpc_peers.contains(&addr) {
                        p_cfg.trusted_rpc_peers.push(addr);
                    }
                }
                // NETWORK-001: Default `allow_public_followers = false` on `--role validator` so
                // untrusted internet peers cannot reach validator P2P decoders unless explicitly opted in.
                p_cfg.allow_public_followers =
                    p2p_allow_public_followers.unwrap_or(role_norm != "validator");
                p_cfg.serve_history = serve_history;
                p_cfg.max_per_ip = p2p_max_per_ip.clamp(1, 64);
                p_cfg.max_follower_peers = p2p_max_follower_peers.clamp(1, 512);
                p_cfg.max_validator_peers = p2p_max_validator_peers.clamp(1, 256);
                p_cfg.peer_bytes_per_sec = p2p_peer_bytes_per_sec.clamp(256 * 1024, 512 * 1024 * 1024);
                let h = fort_node::P2pHandle::start(node.clone(), p_cfg).await?;
                if let Some(ref m) = metrics_srv {
                    m.attach_p2p_stats(h.stats());
                }
                // [D-CRIT-03] Only trusted validators/full nodes sign and serve fresh `FORTSS01` manifests.
                // Observer/sentry nodes relay verbatim validator-quorum-signed `FORTSS01` snapshots (`[NEW-H2]`).
                if role_norm == "validator" || role_norm == "full" {
                    let snap_store = fort_node::PinnedSnapshotStore::new(
                        node.clone(),
                        archive_cache_dir.clone(),
                        fort_node::DEFAULT_SNAPSHOT_CHUNK_BYTES,
                        50,
                    );
                    h.attach_snapshot_responder(snap_store);
                } else if role_norm == "observer" && serve_history {
                    let relay = fort_node::CachedSnapshotRelay::new();
                    h.attach_snapshot_responder(relay.clone());
                    sentry_snapshot_relay = Some(relay);
                }
                tracing::info!(
                    "Fortitude v{} ML-KEM-768 P2P mesh listening on {} (static_peers={}, dns_seeds={}, serve_history={})",
                    env!("CARGO_PKG_VERSION"),
                    h.local_addr(),
                    p2p_static_list.len(),
                    p2p_seed_list.len(),
                    serve_history
                );
                Some(h)
            } else {
                None
            };

            // Optional deterministic height-0 BFT shielded treasury funding from PUBLIC payment address
            // (`--genesis-treasury-address` / `FORT_GENESIS_TREASURY_ADDRESS`) so validators never hold
            // the faucet private key (`[D-CRIT-02]`)!
            let parsed_genesis_treasury: Option<ShieldedPaymentAddress> = match genesis_treasury_address {
                Some(ref s) if !s.trim().is_empty() => Some(
                    ShieldedPaymentAddress::from_shielded_str(s.trim()).with_context(|| {
                        "invalid --genesis-treasury-address (expected canonical forts3:... shielded address)"
                    })?,
                ),
                _ => None,
            };

            // Optional testnet genesis faucet funding + FIR1 token deployment!
            // Genesis root validators (`peers.is_empty()`) can fund the genesis faucet account &
            // deploy/initialize FIR1 without mounting the public RPC or faucet HTTP endpoints.
            let mut faucet_opt: Option<TestnetFaucet> = None;
            let faucet_kp_opt: Option<PqKeypair> = if role_norm == "observer" {
                None
            } else {
                match faucet_seed_bytes {
                    Some(ref seed) => Some(PqKeypair::from_seed(SigAlg::MlDsa65, seed)?),
                    None if enable_faucet
                        && role_norm != "validator"
                        && !require_quorum_readiness =>
                    {
                        Some(PqKeypair::generate(SigAlg::MlDsa65)?)
                    }
                    None => None,
                }
            };

            let is_bft_fresh_genesis = is_bft
                && (role_norm == "validator" || role_norm == "full")
                && node.latest_height() == 0
                && node.list_notes(0, 1)?.is_empty();

            // Install deterministic FIP-101 / FIP-116 5-contract vesting pools + FortitudeGrantsDAO
            // at height 0 on Mainnet (4134) and Maranaia Testnet (4314).
            if fort_state::treasury::is_monetary_policy_chain(chain_id)
                && (role_norm == "validator" || role_norm == "full")
                && node.latest_height() == 0
                && (is_bft_fresh_genesis || (!is_bft && peers.is_empty()))
            {
                const EMBEDDED_TREASURY_VESTING_WASM: &[u8] =
                    include_bytes!("../../../contracts/TreasuryVesting.wasm");
                const EMBEDDED_GRANTS_DAO_V0810_WASM: &[u8] =
                    include_bytes!("../../../contracts/FortitudeGrantsDAO.v0810.wasm");
                const EMBEDDED_GRANTS_DAO_V090_WASM: &[u8] =
                    include_bytes!("../../../contracts/FortitudeGrantsDAO.v090.wasm");
                const EMBEDDED_GRANTS_DAO_V095_WASM: &[u8] =
                    include_bytes!("../../../contracts/FortitudeGrantsDAO.wasm");
                let grants_dao_wasm = if protocol_v18
                    || (chain_id == fort_node::MAINNET_CHAIN_ID && !protocol_v17)
                {
                    EMBEDDED_GRANTS_DAO_V095_WASM
                } else if protocol_v17 {
                    EMBEDDED_GRANTS_DAO_V090_WASM
                } else {
                    EMBEDDED_GRANTS_DAO_V0810_WASM
                };
                let effective_vesting_input = vesting_genesis_ms.or_else(|| {
                    genesis_doc_opt
                        .as_ref()
                        .map(|d| d.vesting_genesis_ms)
                        .filter(|&ms| ms > 0)
                });
                let effective_vesting_ms =
                    resolve_effective_vesting_genesis_ms(chain_id, effective_vesting_input)?;
                let authority_tag: [u8; 32] = match grants_dao_authority_tag
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    Some(raw) => {
                        let clean = raw.strip_prefix("0x").unwrap_or(raw);
                        let bytes = hex::decode(clean)
                            .context("invalid --grants-dao-authority-tag hex")?;
                        bytes.try_into().map_err(|_| {
                            anyhow!("--grants-dao-authority-tag must be 32 bytes (64 hex chars)")
                        })?
                    }
                    None => fort_state::treasury::default_grants_dao_authority_tag_for_chain(chain_id)
                        .ok_or_else(|| {
                            anyhow!(
                                "no default Grants DAO grantAuthority tag configured for chain {chain_id}"
                            )
                        })?,
                };
                // `[CRITICAL-1]`: Do NOT carve an unspendable ASCII-hash default 100 FORT Mainnet
                // bootstrap sponsor when `--bootstrap-sponsor-id` is omitted (Role 0 already
                // releases `350,000 FORT` at Block 0 directly into Grexie's shielded note tree!).
                // Only install a protocol-carved Pool 4 bootstrap sponsor when the operator
                // explicitly supplies a real ML-DSA-65-derived `--bootstrap-sponsor-id` (and
                // P2-5 host Pool 4 isolation ensures it can never be hijacked via `bridgePool4ToL1`).
                let bootstrap_sponsor_opt: Option<([u8; 32], u128)> = match bootstrap_sponsor_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    Some(raw) => {
                        let clean = raw.strip_prefix("0x").unwrap_or(raw);
                        let bytes = hex::decode(clean)
                            .context("invalid --bootstrap-sponsor-id hex")?;
                        let sid: [u8; 32] = bytes.try_into().map_err(|_| {
                            anyhow!("--bootstrap-sponsor-id must be 32 bytes (64 hex chars)")
                        })?;
                        anyhow::ensure!(
                            sid != [0u8; 32],
                            "--bootstrap-sponsor-id cannot be all-zero"
                        );
                        anyhow::ensure!(
                            sid != fort_crypto::sha3_256(
                                b"fort:mainnet:4134:genesis:bootstrap-sponsor:v1"
                            ),
                            "CRITICAL-1: refusing deprecated unspendable ASCII-hash bootstrap sponsor ID"
                        );
                        let amt = bootstrap_sponsor_amount
                            .unwrap_or(100 * fort_state::vesting::FORT);
                        Some((sid, amt))
                    }
                    None => None,
                };
                let expected_alloc_root = genesis_doc_opt
                    .as_ref()
                    .map(|d| d.allocations_root)
                    .filter(|r| *r != [0u8; 32]);
                let (dao_addr, v_addrs, alloc_roots, roots) =
                    if let Some((sid, amt)) = bootstrap_sponsor_opt {
                        let per_tx = fort_state::vesting::FORT / 10_000; // 0.0001 FORT/tx
                        let per_epoch = 5 * fort_state::vesting::FORT; // 5 FORT/epoch
                        let expiry_ms = effective_vesting_ms.saturating_add(180 * 86_400 * 1_000);
                        node.install_monetary_policy_genesis_with_bootstrap_sponsor_checked(
                            effective_vesting_ms,
                            EMBEDDED_TREASURY_VESTING_WASM,
                            grants_dao_wasm,
                            authority_tag,
                            sid,
                            amt,
                            per_tx,
                            per_epoch,
                            None,
                            expiry_ms,
                            expected_alloc_root,
                        )
                        .await?
                    } else {
                        node.install_monetary_policy_genesis_checked(
                            effective_vesting_ms,
                            EMBEDDED_TREASURY_VESTING_WASM,
                            grants_dao_wasm,
                            authority_tag,
                            expected_alloc_root,
                        )
                        .await?
                    };
                let dao_impl_addr =
                    fort_state::treasury::dao_implementation_address_for_chain(chain_id);
                let registry_addr =
                    fort_state::treasury::grexie_authority_registry_address_for_chain(chain_id);
                let bug_bounty_addr =
                    fort_state::treasury::bug_bounty_proxy_address_for_chain(chain_id);
                let liquidity_pool_addr =
                    fort_state::treasury::liquidity_pool_address_for_chain(chain_id);
                let advisory_pool_addr =
                    fort_state::treasury::advisory_pool_address_for_chain(chain_id);
                let investor_pool_addr =
                    fort_state::treasury::investor_pool_address_for_chain(chain_id);
                tracing::info!(
                    chain_id,
                    vesting_genesis_ms = effective_vesting_ms,
                    authority_registry_contract = %registry_addr.to_bech32m(),
                    bug_bounty_contract = %bug_bounty_addr.to_bech32m(),
                    dao_contract = %dao_addr.to_bech32m(),
                    dao_impl_contract = %dao_impl_addr.to_bech32m(),
                    liquidity_pool_contract = %liquidity_pool_addr.to_bech32m(),
                    advisory_pool_contract = %advisory_pool_addr.to_bech32m(),
                    investor_pool_contract = %investor_pool_addr.to_bech32m(),
                    initial_authority_tag = %hex::encode(authority_tag),
                    grexie_vesting = %v_addrs[0].to_bech32m(),
                    pool1_ecosystem = %v_addrs[1].to_bech32m(),
                    pool2_community = %v_addrs[2].to_bech32m(),
                    pool3_security = %v_addrs[3].to_bech32m(),
                    pool4_sponsored = %v_addrs[4].to_bech32m(),
                    allocations_root = %hex::encode(alloc_roots.state_root),
                    state_root = %hex::encode(roots.state_root),
                    "Installed deterministic FIP-101 / FIP-116 / FIP-119 / FIP-120 genesis contracts & GrexieAuthorityRegistry at height 0"
                );
            }

            let mut bft_treasury_seeded = false;
            if is_bft_fresh_genesis {
                if genesis_bulk_accounts > 0 {
                    let seed_hex = genesis_bulk_seed_hex
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            anyhow!("--genesis-bulk-accounts requires --genesis-bulk-seed-hex / FORT_GENESIS_BULK_SEED_HEX")
                        })?;
                    let seed_raw = hex::decode(seed_hex).context("invalid --genesis-bulk-seed-hex")?;
                    let bulk_seed: [u8; 32] = seed_raw
                        .try_into()
                        .map_err(|_| anyhow!("--genesis-bulk-seed-hex must be 32 bytes (64 hex chars)"))?;
                    let t0 = std::time::Instant::now();
                    let roots = node.seed_genesis_bulk_shielded_accounts(
                        genesis_bulk_accounts,
                        genesis_bulk_amount,
                        bulk_seed,
                    )?;
                    tracing::info!(
                        "Seeded {} deterministic bulk genesis shielded accounts ({} base units each) in {:.2}s (note_root={})",
                        genesis_bulk_accounts,
                        genesis_bulk_amount,
                        t0.elapsed().as_secs_f64(),
                        hex::encode(roots.note_root)
                    );
                    bft_treasury_seeded = true;
                }
                let target_pay_addr: Option<ShieldedPaymentAddress> =
                    if let Some(addr) = parsed_genesis_treasury {
                        Some(addr)
                    } else if let Some(ref fkp) = faucet_kp_opt {
                        let seed32: [u8; 32] = fkp
                            .seed
                            .as_slice()
                            .try_into()
                            .map_err(|_| anyhow!("faucet key must have a 32-byte seed"))?;
                        // PQ-010: Domain-separated faucet wallet derivation matching `fort-node/src/faucet.rs`.
                        Some(fort_node::faucet::faucet_wallet_from_seed(&seed32)?.payment_address())
                    } else {
                        None
                    };
                if let Some(pay_addr) = target_pay_addr {
                    for slot in 0..4u8 {
                        let memo = format!("fortitude-v0.6.0-bft-treasury-{slot}");
                        // Derive deterministic sealing randomness strictly from public treasury
                        // key material so validators never need the faucet secret seed (`[D-CRIT-02]`)!
                        let mut k_in = Vec::with_capacity(64 + pay_addr.viewing_ek.len());
                        k_in.extend_from_slice(b"fort:genesis:v060:treasury:kem:");
                        k_in.extend_from_slice(&chain_id.to_le_bytes());
                        k_in.push(slot);
                        k_in.extend_from_slice(&pay_addr.spend_pk);
                        k_in.extend_from_slice(&pay_addr.viewing_ek);
                        let kem_seed = sha3_256(&k_in);

                        let mut b_in = Vec::with_capacity(64 + pay_addr.viewing_ek.len());
                        b_in.extend_from_slice(b"fort:genesis:v060:treasury:blind:");
                        b_in.extend_from_slice(&chain_id.to_le_bytes());
                        b_in.push(slot);
                        b_in.extend_from_slice(&pay_addr.spend_pk);
                        b_in.extend_from_slice(&pay_addr.viewing_ek);
                        let blinding = sha3_256(&b_in);

                        let (_, leaf, _) = node.mint_genesis_shielded_note_deterministic(
                            &pay_addr,
                            250_000_000_000_000_000_000_000,
                            memo.as_bytes(),
                            &kem_seed,
                            blinding,
                        )?;
                        tracing::info!(
                            "Seeded deterministic BFT genesis shielded treasury note #{slot} at leaf #{leaf} (250,000 FORT)"
                        );
                    }
                    bft_treasury_seeded = true;
                }
            }

            let mut fir1_addr: Option<Address> = None;
            if let Some(faucet_kp) = faucet_kp_opt {
                let faucet_seed32: [u8; 32] = faucet_kp
                    .seed
                    .as_slice()
                    .try_into()
                    .map_err(|_| anyhow!("faucet key must have a 32-byte seed"))?;
                // PQ-010: Domain-separated faucet wallet derivation matching `fort-node/src/faucet.rs`.
                let faucet_shielded = fort_node::faucet::faucet_wallet_from_seed(&faucet_seed32)?;
                let genesis_deploy_salt = sha3_256(b"fort:genesis:frc20:deploy:v040:");
                let genesis_caller_salt = sha3_256(b"fort:genesis:frc20:caller:v040:");
                let deploy_caller_tag =
                    faucet_shielded.derive_caller_tag(&Address::ZERO, Some(genesis_caller_salt));

                // Strictly ONE-TIME genesis shielded treasury funding for non-BFT PoA (`[P0-03]`, `[P0-14]`):
                let is_fresh_genesis = (role_norm == "validator" || role_norm == "full")
                    && peers.is_empty()
                    && node.latest_height() == 0
                    && node.list_notes(0, 1)?.is_empty();
                if is_fresh_genesis && !bft_treasury_seeded && !is_bft {
                    for slot in 0..4u8 {
                        let memo = format!("fortitude-v0.5.0-shielded-treasury-{slot}");
                        let (_, leaf, _) = node.mint_genesis_shielded_note(
                            &faucet_shielded.payment_address(),
                            250_000_000_000_000_000_000_000,
                            memo.as_bytes(),
                        )?;
                        tracing::info!(
                            "Seeded genesis shielded faucet treasury note #{slot} at leaf #{leaf} (250,000 FORT)"
                        );
                    }
                }
                if let Some(wasm_path) = fir1_wasm {
                    let raw = std::fs::read(&wasm_path)?;
                    let fir1_proto = node
                        .active_protocol_params(node.latest_height())
                        .protocol_version
                        .max(13);
                    let prepared = node.vm().for_protocol(fir1_proto).prepare_contract(&raw)?;
                    // Build a zero-value, shielded call using the existing writer in memory.
                    let build_shielded_tx = |target_contract: Option<Address>,
                                             deploy_salt: Option<[u8; 32]>,
                                             tag_salt: Option<[u8; 32]>,
                                             gas_limit: u64,
                                             fee: u128,
                                             payload: Vec<u8>|
                     -> Result<TxEnvelope> {
                        let notes = node.list_notes(0, 1000)?;
                        let mut chosen = None;
                        for rec in notes.iter().rev() {
                            if let Some(n) =
                                open_note_compat(&faucet_shielded, chain_id, &rec.commitment, &rec.encrypted_note)
                            {
                                let nf = faucet_shielded.nullifier_for(&n);
                                if n.asset_id == NATIVE_FORT_ASSET_ID && n.value >= fee && !node.provider().has_nullifier(&nf)? {
                                    chosen = Some((rec.leaf_index, n, nf));
                                    break;
                                }
                            }
                        }
                        let (leaf_idx, spend_note, nf0) =
                            chosen.ok_or_else(|| anyhow!("missing unspent genesis treasury note"))?;
                        let merkle_path = node
                            .note_merkle_path(leaf_idx)?
                            .ok_or_else(|| anyhow!("missing Merkle path for leaf {leaf_idx}"))?;
                        let anchor_root = node.state_roots()?.note_root;
                        let change = spend_note.value - fee;
                        let (out_change, enc_change) = EncryptedNote::seal(
                            &faucet_shielded.payment_address(),
                            change,
                            NATIVE_FORT_ASSET_ID,
                            b"genesis-bootstrap-change",
                        )?;
                        let (out_decoy, enc_decoy) = EncryptedNote::seal_decoy()?;
                        let ([out0, out1], [enc0, enc1], _) = randomize_shielded_outputs(
                            (out_change, enc_change),
                            (out_decoy, enc_decoy),
                        )?;
                        let (dummy_sw, nf1) = faucet_shielded.dummy_spend()?;
                        let val_blinding = random_bytes::<32>()?;
                        let val_cm = compute_value_commitment(0, &val_blinding);
                        let scope_addr = target_contract.unwrap_or(Address::ZERO);
                        let caller_tag = faucet_shielded.derive_caller_tag(&scope_addr, tag_salt);
                        let body = TxBody {
                            chain_id: node.chain_id(),
                            gas_limit,
                            gas_price: STANDARD_SHIELDED_GAS_PRICE,
                            read_set: vec![],
                            write_set: vec![],
                            kind: TxKind::Shielded(ShieldedTxBody {
                                anchor_root,
                                nullifiers: vec![nf0, nf1],
                                output_commitments: vec![
                                    out0.commitment(),
                                    out1.commitment(),
                                ],
                                encrypted_notes: vec![enc0, enc1],
                                attached_value_commitment: val_cm,
                                disclosed_value: None,
                                has_mode_b_deposit: false,
                                fee,
                                caller_tag,
                                target_contract,
                                deploy_salt,
                                payload,
                                fee_sponsor: None,
                            }),
                        };
                        let pv = node
                            .active_protocol_params(node.latest_height())
                            .protocol_version;
                        let pub_inputs = body
                            .shielded_public_inputs_for_protocol(node.genesis_hash(), pv)
                            .ok_or_else(|| anyhow!("missing shielded public inputs"))?;
                        let proof = StarkShieldedEngine::prove_for_protocol(
                            &faucet_shielded,
                            &[SpendWitness::real(spend_note, merkle_path), dummy_sw],
                            &[out0, out1],
                            0,
                            &val_blinding,
                            tag_salt,
                            &pub_inputs,
                            pv,
                        )?;
                        Ok(TxEnvelope {
                            body,
                            witness: TxWitness::Shielded(proof),
                        })
                    };

                    if disable_legacy_mint_4080 {
                        let addr = Address::derive_contract(
                            &deploy_caller_tag, &genesis_deploy_salt, &prepared.code_hash,
                        );
                        if legacy_mint::pending(&node, &faucet_shielded, addr)? {
                            let journal = claim_db.as_deref().context("missing writer journal")?;
                            anyhow::ensure!(journal.is_file(), "missing existing writer journal");
                            let tx = build_shielded_tx(
                                Some(addr), None, None, 2_000_000, legacy_mint::FEE, legacy_mint::payload(),
                            )?;
                            legacy_mint::submit_once(&tx, journal, &peers[0]).await?;
                        }
                    }
                    if is_fresh_genesis && !is_bft {
                        // 1. Deploy FRC-20 contract anonymously via Winterfell PQ FRI STARK tx!
                        let deploy_tx = build_shielded_tx(
                            None,
                            Some(genesis_deploy_salt),
                            Some(genesis_caller_salt),
                            5_000_000,
                            50_000_000,
                            prepared.component_bytes,
                        )?;
                        node.submit_tx(deploy_tx)?;
                        let blk = node.produce_block_now().await?;
                        if !blk.receipts.first().map(|r| r.success).unwrap_or(false) {
                            anyhow::bail!(
                                "genesis shielded FRC-20 deployment failed: {:?}",
                                blk.receipts.first().map(|r| &r.status)
                            );
                        }
                        if let Some(addr) = blk.receipts[0].deployed_contract {
                            // 2. Initialize core FRC-20 via shielded STARK call!
                            let mut init_pl = Vec::new();
                            init_pl.extend_from_slice(&fort_crypto::fip4_selector(
                                "init(string,string,u8,string,uint256,tag40)",
                            ));
                            let name = b"Fortitude Test Token";
                            init_pl.extend_from_slice(&(name.len() as u16).to_le_bytes());
                            init_pl.extend_from_slice(name);
                            let sym = b"tFRC20";
                            init_pl.extend_from_slice(&(sym.len() as u16).to_le_bytes());
                            init_pl.extend_from_slice(sym);
                            init_pl.push(18u8); // decimals
                            let icon_url = b"https://fortitude.grexie.com/tokens/tfrc20.svg";
                            init_pl.extend_from_slice(&(icon_url.len() as u16).to_le_bytes());
                            init_pl.extend_from_slice(icon_url);
                            init_pl.extend_from_slice(
                                &1_000_000_000_000_000_000_000_000u128.to_le_bytes(),
                            );
                            init_pl.extend_from_slice(&[0u8; 16]);
                            let holder_tag = faucet_shielded.derive_caller_tag(&addr, None);
                            let holder_tag40 = fort_crypto::derive_tag40(holder_tag, chain_id, addr);
                            init_pl.extend_from_slice(&holder_tag40);
                            let init_tx = build_shielded_tx(
                                Some(addr),
                                None,
                                None,
                                1_500_000,
                                20_000_000,
                                init_pl,
                            )?;
                            node.submit_tx(init_tx)?;
                            let init_blk = node.produce_block_now().await?;
                            if !init_blk.receipts.first().map(|r| r.success).unwrap_or(false) {
                                anyhow::bail!(
                                    "genesis shielded FRC-20 init failed: {:?}",
                                    init_blk.receipts.first().map(|r| &r.status)
                                );
                            }

                            // 3. Disable the optional mint on fresh testnets. Verified claims use transfers.
                            let mut cfg_pl = Vec::with_capacity(44);
                            cfg_pl.extend_from_slice(&fort_crypto::fip4_selector(
                                "configureFaucet(uint256,u64)",
                            ));
                            cfg_pl.extend_from_slice(&[0u8; 32]); // zero uint256 disables faucetDrip
                            cfg_pl.extend_from_slice(&2u64.to_le_bytes());
                            let cfg_tx = build_shielded_tx(
                                Some(addr),
                                None,
                                None,
                                1_500_000,
                                20_000_000,
                                cfg_pl,
                            )?;
                            node.submit_tx(cfg_tx)?;
                            let cfg_blk = node.produce_block_now().await?;
                            if !cfg_blk.receipts.first().map(|r| r.success).unwrap_or(false) {
                                anyhow::bail!(
                                    "genesis shielded FRC-20 configureFaucet failed: {:?}",
                                    cfg_blk.receipts.first().map(|r| &r.status)
                                );
                            }
                            tracing::info!(
                                "Deployed, verified & initialized genesis shielded FRC-20 (tFRC20) at {} (code_hash={})",
                                addr.to_bech32m(),
                                hex::encode(prepared.code_hash)
                            );
                            fir1_addr = Some(addr);
                        }
                    } else {
                        // Synced from root validator: derive deterministic shielded genesis FRC-20 address!
                        // Note: on cold-booting P2P RPC nodes using ephemeral storage, P2P FORTSS snapshot
                        // sync completes right after RPC startup, so bind `derived` unconditionally whenever
                        // `--fir1-wasm` is explicitly configured rather than requiring local pre-sync state.
                        let derived = Address::derive_contract(
                            &deploy_caller_tag,
                            &genesis_deploy_salt,
                            &prepared.code_hash,
                        );
                        tracing::info!(
                            "Configured deterministic genesis shielded FRC-20 token contract at {} (locally_synced={})",
                            derived.to_bech32m(),
                            node.get_account(&derived)?.code_hash.is_some()
                        );
                        fir1_addr = Some(derived);
                    }
                }
                if enable_faucet && role_norm != "validator" && role_norm != "observer" {
                    let mut faucet = TestnetFaucet::new(
                        node.clone(),
                        FaucetConfig {
                            faucet_key: faucet_kp,
                            fort_drip_amount: fort_node::faucet::MAX_FORT_DRIP,
                            fir1_contract: fir1_addr,
                            cooldown: Duration::from_secs(30),
                            upstream_sync_peers: if role_norm == "rpc" {
                                peers.clone()
                            } else {
                                Vec::new()
                            },
                        },
                    );
                    if role_norm == "rpc" && peers.is_empty() {
                        if let Some(ref p2p_h) = p2p_handle {
                            faucet = faucet.with_p2p_handle(p2p_h.clone());
                        }
                    }
                    let path = claim_db.as_deref().context("durable claim journal required")?;
                    faucet_opt = Some(if require_quorum_readiness && !allow_fresh_faucet_journal {
                        faucet.resume_gist_verification(path)?
                    } else {
                        faucet.with_gist_verification(path)?
                    });
                }
            }

            // `[SYNC-03]` Always spawn `sentry_relay_handle` whenever `CachedSnapshotRelay` is attached,
            // even if `--bootstrap-peers` was also configured!
            let mut sentry_relay_handle: Option<tokio::task::JoinHandle<()>> = None;
            if is_bft {
                if let (Some(p2p_h), Some(relay)) = (p2p_handle.as_ref(), sentry_snapshot_relay.clone()) {
                    let n_rel = node.clone();
                    let p_rel = p2p_h.clone();
                    let tv_rel = trusted_opt.clone();
                    let q_min = if let Some(ref tv) = tv_rel {
                        fort_node::strict_bft_quorum(tv.len()).max(min_quorum)
                    } else {
                        min_quorum.max(1)
                    };
                    sentry_relay_handle = Some(tokio::spawn(async move {
                        let mut ticker = tokio::time::interval(Duration::from_secs(3));
                        let mut ticks = 0u64;
                        loop {
                            ticker.tick().await;
                            ticks = ticks.wrapping_add(1);
                            if p_rel.validator_peer_count() == 0 {
                                continue;
                            }
                            let cached_h = relay.latest_height();
                            if cached_h > 0 && ticks % 10 != 1 {
                                continue;
                            }
                            match relay
                                .refresh_from_p2p(&n_rel, &p_rel, tv_rel.as_deref(), q_min)
                                .await
                            {
                                Ok(Some(sh)) => {
                                    tracing::info!(
                                        height = sh,
                                        "Refreshed verbatim validator-signed FORTSS01 snapshot cache on sentry/seed"
                                    );
                                }
                                Ok(None) if cached_h == 0 && ticks % 5 == 1 => {
                                    tracing::warn!(
                                        validator_peers = p_rel.validator_peer_count(),
                                        "Sentry FORTSS01 snapshot relay still empty (no verified manifest returned yet)"
                                    );
                                }
                                Ok(None) => {}
                                Err(e) => {
                                    tracing::warn!("Sentry FORTSS01 snapshot cache refresh failed: {e}");
                                }
                            }
                        }
                    }));
                }
            }

            // Zero-S3 P2P cold-join, continuous backfill & quorum-readiness liveness for BFT RPCs and observers (`[D-HIGH-01]`, `[NEW-M2]`):
            let mut p2p_follower_handle: Option<tokio::task::JoinHandle<()>> = None;
            if is_bft && (role_norm == "rpc" || role_norm == "observer") && peers.is_empty() {
                if let Some(ref p2p_h) = p2p_handle {
                    let n_c = node.clone();
                    let p_c = p2p_h.clone();
                    let tv_c = trusted_opt.clone();
                    let q_min = if let Some(ref tv) = tv_c {
                        fort_node::strict_bft_quorum(tv.len()).max(min_quorum)
                    } else {
                        min_quorum.max(1)
                    };
                    let staging = archive_cache_dir.clone();

                    let backfill_in_flight =
                        Arc::new(std::sync::atomic::AtomicBool::new(false));
                    p2p_follower_handle = Some(tokio::spawn(async move {
                        let mut ticker = tokio::time::interval(Duration::from_millis(500));
                        let mut tick_count = 0u64;
                        let mut stalled_ticks = 0u64;
                        let mut last_observed_cert_height = 0u64;
                        loop {
                            ticker.tick().await;
                            tick_count = tick_count.wrapping_add(1);
                            if p_c.peer_count() == 0 {
                                continue;
                            }
                            if n_c.latest_height() == 0 {
                                let started = std::time::Instant::now();
                                match fort_node::sync_chunked_snapshot_from_p2p(
                                    &n_c,
                                    &p_c,
                                    tv_c.as_deref(),
                                    q_min,
                                    staging.as_deref(),
                                )
                                .await
                                {
                                    Ok(m) => {
                                        tracing::info!(
                                            height = m.height,
                                            chunks = m.chunk_count,
                                            bytes = m.total_bytes,
                                            "Cold-synced FORTSS01 snapshot over P2P"
                                        );
                                        n_c.observe_bft_quorum(m.height, m.block_hash, m.roots, started);
                                        // Spawn Block-1 history/certificate backfill asynchronously so tip sync never stalls (`[V072-H1]`)!
                                        if backfill_in_flight
                                            .compare_exchange(
                                                false,
                                                true,
                                                std::sync::atomic::Ordering::AcqRel,
                                                std::sync::atomic::Ordering::Acquire,
                                            )
                                            .is_ok()
                                        {
                                            let n_bf = n_c.clone();
                                            let p_bf = p_c.clone();
                                            let bf_flag = backfill_in_flight.clone();
                                            let h_bf = m.height;
                                            let bh_bf = m.block_hash;
                                            tokio::spawn(async move {
                                                match fort_node::backfill_history_and_certs_from_p2p(
                                                    &n_bf, &p_bf, h_bf, bh_bf,
                                                )
                                                .await
                                                {
                                                    Ok((blks, certs)) => {
                                                        tracing::info!(
                                                            blocks = blks,
                                                            certs = certs,
                                                            "Completed async P2P FORTAR01 history & certificate backfill to Block 1"
                                                        );
                                                    }
                                                    Err(e) => {
                                                        tracing::warn!("Async P2P FORTAR01 history backfill incomplete: {e}");
                                                    }
                                                }
                                                bf_flag.store(false, std::sync::atomic::Ordering::Release);
                                            });
                                        }
                                        continue;
                                    }
                                    Err(e) if tick_count % 10 == 1 => {
                                        tracing::warn!("Waiting for verified FORTSS01 P2P snapshot: {e}");
                                    }
                                    Err(_) => {}
                                }
                            }
                            let mut pulled_any = false;
                            let mut pulled_this_tick = 0usize;
                            while pulled_this_tick < 32 {
                                let next_h = n_c.latest_height() + 1;
                                let Some(blk) = p_c.request_block(next_h).await else {
                                    break;
                                };
                                match n_c.apply_verified_block(blk).await {
                                    Ok(()) => {
                                        pulled_any = true;
                                        pulled_this_tick += 1;
                                        tokio::task::yield_now().await;
                                    }
                                    Err(e) => {
                                        if tick_count % 10 == 1 {
                                            tracing::warn!(
                                                height = next_h,
                                                "P2P follower failed to apply block: {e}"
                                            );
                                        }
                                        break;
                                    }
                                }
                            }
                            if pulled_any {
                                stalled_ticks = 0;
                            } else {
                                stalled_ticks = stalled_ticks.saturating_add(1);
                            }
                            // `[SYNC-01]` If a restarted P2P follower fell >64 blocks behind the ring
                            // buffer (`request_block` stalled for >=20s), recover via `FORTSS01` snapshot!
                            if !pulled_any
                                && n_c.latest_height() > 0
                                && stalled_ticks > 0
                                && stalled_ticks % 40 == 0
                            {
                                let started = std::time::Instant::now();
                                let active_comm = n_c.active_committee();
                                let tv_snap: Option<&[Address]> = if active_comm.is_empty() {
                                    tv_c.as_deref()
                                } else {
                                    Some(active_comm.as_slice())
                                };
                                let q_snap = tv_snap
                                    .map(|tv| fort_node::strict_bft_quorum(tv.len()).max(min_quorum))
                                    .unwrap_or(q_min);
                                // Check that a peer snapshot is genuinely >= 64 blocks ahead before rewriting EFS SQLite!
                                let local_h = n_c.latest_height();
                                let peer_ahead = p_c
                                    .request_all_snapshot_manifests()
                                    .await
                                    .into_iter()
                                    .filter_map(|(_, raw)| {
                                        if raw.len() > 512 * 1024 {
                                            return None;
                                        }
                                        serde_json::from_slice::<fort_node::ChunkedSnapshotManifest>(&raw)
                                            .ok()
                                            .map(|m| m.height)
                                    })
                                    .max()
                                    .unwrap_or(0);
                                if peer_ahead >= local_h.saturating_add(64) {
                                    match fort_node::sync_chunked_snapshot_from_p2p(
                                        &n_c,
                                        &p_c,
                                        tv_snap,
                                        q_snap,
                                        staging.as_deref(),
                                    )
                                    .await
                                    {
                                        Ok(m) => {
                                            tracing::info!(
                                                height = m.height,
                                                "Recovered lagged P2P follower via FORTSS01 snapshot"
                                            );
                                            n_c.observe_bft_quorum(m.height, m.block_hash, m.roots, started);
                                            last_observed_cert_height = m.height;
                                            stalled_ticks = 0;
                                        }
                                        Err(e) => {
                                            tracing::warn!(
                                                local_height = local_h,
                                                peer_ahead = peer_ahead,
                                                "Lagged P2P follower FORTSS01 recovery failed: {e}"
                                            );
                                        }
                                    }
                                }
                            }
                            let tip_h = n_c.latest_height();
                            if tip_h > 0
                                && !n_c.is_history_complete()
                                && (tick_count % 20 == 0)
                                && !backfill_in_flight.load(std::sync::atomic::Ordering::Acquire)
                            {
                                let bh_bf = n_c.last_block_hash();
                                if bh_bf != [0u8; 32] {
                                    if backfill_in_flight
                                        .compare_exchange(
                                            false,
                                            true,
                                            std::sync::atomic::Ordering::AcqRel,
                                            std::sync::atomic::Ordering::Acquire,
                                        )
                                        .is_ok()
                                    {
                                        let n_bf = n_c.clone();
                                        let p_bf = p_c.clone();
                                        let bf_flag = backfill_in_flight.clone();
                                        tracing::info!(
                                            tip = tip_h,
                                            history_floor = n_bf.history_synced_floor(),
                                            "Starting async P2P FORTAR01 history & certificate backfill to Block 1"
                                        );
                                        tokio::spawn(async move {
                                            match fort_node::backfill_history_and_certs_from_p2p(
                                                &n_bf, &p_bf, tip_h, bh_bf,
                                            )
                                            .await
                                            {
                                                Ok((blks, certs)) => {
                                                    tracing::info!(
                                                        tip = tip_h,
                                                        blocks_fetched = blks,
                                                        certs_fetched = certs,
                                                        history_complete = n_bf.is_history_complete(),
                                                        "Resumed P2P FORTAR01 history & certificate backfill to Block 1"
                                                    );
                                                }
                                                Err(e) => {
                                                    tracing::warn!(
                                                        tip = tip_h,
                                                        "Resumed P2P FORTAR01 history backfill incomplete: {e}"
                                                    );
                                                }
                                            }
                                            bf_flag.store(false, std::sync::atomic::Ordering::Release);
                                        });
                                    }
                                }
                            }
                            // `[SYNC-01]` Verify P2P finality certificates against `active_committee()` and
                            // refresh `observe_bft_quorum` when tip advances OR when an idle RPC follower
                            // remains actively connected to a verified quorum (`>= q_eff` distinct committee
                            // validators) with no newer block available (still rejects partitioned followers!).
                            let need_advance_obs = tip_h > last_observed_cert_height
                                && (pulled_any || tick_count % 10 == 0);
                            let need_idle_refresh = tip_h > 0
                                && tip_h == last_observed_cert_height
                                && !n_c.rpc_ready()
                                && tick_count % 20 == 0;
                            if need_advance_obs || need_idle_refresh {
                                let started = std::time::Instant::now();
                                let active_comm = n_c.active_committee();
                                let tv_ref: Option<&[Address]> = if active_comm.is_empty() {
                                    tv_c.as_deref()
                                } else {
                                    Some(active_comm.as_slice())
                                };
                                let q_eff = tv_ref
                                    .map(|tv| fort_node::strict_bft_quorum(tv.len()).max(min_quorum))
                                    .unwrap_or(q_min);
                                let quorum_connected = if need_advance_obs {
                                    true
                                } else {
                                    let connected: std::collections::HashSet<Address> = p_c
                                        .connected_peers()
                                        .into_iter()
                                        .filter(|(addr, _, _)| {
                                            tv_ref.map(|tv| tv.contains(addr)).unwrap_or(true)
                                        })
                                        .map(|(addr, _, _)| addr)
                                        .collect();
                                    connected.len() >= q_eff
                                        && p_c.request_block(tip_h + 1).await.is_none()
                                };
                                let cid = n_c.chain_id();
                                let gh = n_c.genesis_hash();
                                if quorum_connected {
                                    if let Some(raw_cert) = p_c
                                        .request_finality_cert_checked(tip_h, |raw| {
                                            serde_json::from_slice::<FinalityCertificate>(raw)
                                                .ok()
                                                .is_some_and(|c| {
                                                    c.height == tip_h
                                                        && c.verify(cid, gh, tv_ref, q_eff)
                                                })
                                        })
                                        .await
                                    {
                                        if let Ok(cert) =
                                            serde_json::from_slice::<FinalityCertificate>(&raw_cert)
                                        {
                                            let _ =
                                                n_c.import_verified_finality_certificate(cert.clone());
                                            n_c.observe_bft_quorum(
                                                cert.height,
                                                cert.block_hash,
                                                cert.roots,
                                                started,
                                            );
                                            last_observed_cert_height = cert.height;
                                        }
                                    }
                                }
                            }
                        }
                    }));
                }
            }

            // Start role-appropriate consensus engine:
            // - Under `--consensus bft`: run multi-operator 3-phase `BftEngine` over the live `ML-KEM-768` P2P mesh!
            // - Under `--consensus poa` (legacy Chain 4080/4314): retain existing single-leader producer + delta sync!
            let is_primary_producer = !is_bft
                && (role_norm == "full" || (role_norm == "validator" && peers.is_empty()));
            let bft_runner = if is_bft && (role_norm == "validator" || role_norm == "full") {
                let p2p_h = p2p_handle
                    .clone()
                    .ok_or_else(|| anyhow!("--consensus bft requires P2P transport"))?;
                let empty_block_interval = if bft_produce_empty && bft_empty_block_interval_ms > 0 {
                    Some(Duration::from_millis(bft_empty_block_interval_ms))
                } else {
                    None
                };
                let r = fort_node::spawn_bft_p2p_runner(
                    node.clone(),
                    p2p_h,
                    fort_node::BftEngineConfig {
                        slot_interval: Duration::from_millis(slot_ms),
                        base_round_timeout: Duration::from_millis(bft_base_timeout_ms),
                        max_round_timeout: Duration::from_millis(bft_max_timeout_ms),
                        max_clock_drift_ms: 15_000,
                        produce_empty_blocks: bft_produce_empty,
                        empty_block_interval,
                    },
                )?;
                node.attach_bft_stats(r.stats.clone());
                if let Some(ref m) = metrics_srv {
                    m.attach_bft_stats(r.stats.clone());
                }
                tracing::info!(
                    "Fortitude v{} BFT consensus engine ACTIVE (committee={}, quorum={}, base_timeout={}ms, produce_empty={}, empty_interval_ms={:?})",
                    env!("CARGO_PKG_VERSION"),
                    node.active_committee().len(),
                    node.quorum_threshold_for_height(node.latest_height() + 1),
                    bft_base_timeout_ms,
                    bft_produce_empty,
                    empty_block_interval.map(|d| d.as_millis() as u64)
                );
                Some(r)
            } else {
                None
            };
            let producer = if is_primary_producer {
                Some(node.start_block_producer(false))
            } else {
                None
            };

            let sync_srv = if role_norm == "validator" || role_norm == "full" {
                let upstream = if is_primary_producer || is_bft {
                    Vec::new()
                } else {
                    peers.clone()
                };
                let s =
                    start_sync_server_with_upstream(node.clone(), sync_bind, 512, upstream).await?;
                tracing::info!(
                    "Fortitude v{} consensus sync listening on http://{} (consensus={}, leader={}, public_rpc={}, chain_id={})",
                    env!("CARGO_PKG_VERSION"),
                    s.local_addr(),
                    consensus_norm,
                    is_primary_producer,
                    role_norm != "validator",
                    node.chain_id()
                );
                Some(s)
            } else if (role_norm == "rpc" || role_norm == "observer") && serve_history {
                // [D-CRIT-03] Public RPC nodes opting into history serving expose ONLY read-only
                // `/sync/healthz` and `/sync/archive/*` — never validator signing or tx relay endpoints!
                let s = fort_node::start_readonly_history_sync_server(node.clone(), sync_bind, 512)
                    .await?;
                tracing::info!(
                    "Fortitude v{} read-only history sync listening on http://{} (chain_id={})",
                    env!("CARGO_PKG_VERSION"),
                    s.local_addr(),
                    node.chain_id()
                );
                Some(s)
            } else {
                None
            };

            // Incremental delta sync loop with automatic verified archive fallback (`[A03]`, `[P1-13]`):
            // Disabled on active BFT validators so HTTP polling cannot race with BFT consensus (`[D-MED-05]`).
            let follower_handle = if !peers.is_empty() && bft_runner.is_none() {
                let n = node.clone();
                let p = peers.clone();
                let tv = trusted_opt.clone();
                let arch = s3_archive_cfg.clone();
                let vote_opt = local_signal_vote.clone();
                Some(tokio::spawn(async move {
                    let mut ticker = tokio::time::interval(Duration::from_millis(500));
                    let mut consecutive_errs = 0u32;
                    let mut tick_count = 0u64;
                    loop {
                        ticker.tick().await;
                        tick_count = tick_count.wrapping_add(1);
                        if tick_count % 10 == 1 {
                            if let Some(ref v) = vote_opt {
                                for peer in &p {
                                    let _ = fort_node::relay_upgrade_vote_to_peer(peer, v).await;
                                }
                            }
                        }
                        match bootstrap_from_quorum_with_archive(
                            &n,
                            &p,
                            tv.as_deref(),
                            min_quorum,
                            arch.as_ref(),
                        )
                        .await
                        {
                            Ok(_) => {
                                consecutive_errs = 0;
                            }
                            Err(e) => {
                                consecutive_errs = consecutive_errs.saturating_add(1);
                                if consecutive_errs == 1 || consecutive_errs % 20 == 0 {
                                    tracing::warn!(
                                        consecutive_errs,
                                        "incremental follower sync error: {e}"
                                    );
                                }
                            }
                        }
                    }
                }))
            } else {
                None
            };

            let rpc_srv = if role_norm == "rpc" || role_norm == "full" {
                if !rpc_api_keys.is_empty() {
                    if std::env::args()
                        .any(|a| a == "--rpc-api-keys" || a.starts_with("--rpc-api-keys="))
                    {
                        tracing::warn!(
                            "SECURITY WARNING: --rpc-api-keys was supplied via CLI argv (visible in process listings); use FORT_RPC_API_KEY_HASHES with SHA3-256 digests instead"
                        );
                    } else {
                        tracing::warn!(
                            "DEPRECATION WARNING: plaintext FORT_RPC_API_KEYS is deprecated; migrate to FORT_RPC_API_KEY_HASHES with SHA3-256 digests"
                        );
                    }
                }
                let clamped_api_key_rps = rpc_api_key_rps.clamp(1, 5_000);
                if clamped_api_key_rps != rpc_api_key_rps {
                    tracing::warn!(
                        requested = rpc_api_key_rps,
                        clamped = clamped_api_key_rps,
                        "clamped FORT_RPC_API_KEY_RPS into safe bounds 1..=5000"
                    );
                }
                let r = start_rpc_server(
                    node.clone(),
                    bind,
                    RpcQueueConfig {
                        require_quorum_readiness,
                        trusted_proxy_networks: trusted_proxy_cidrs,
                        max_global_inflight: max_inflight,
                        max_inflight_per_client: max_per_client,
                        max_burst_per_client: if role_norm == "rpc" {
                            rpc_requests_per_second as usize
                        } else { RpcQueueConfig::default().max_burst_per_client },
                        allowed_api_keys: rpc_api_keys,
                        allowed_api_key_hashes: rpc_api_key_hashes,
                        api_key_max_burst_per_key: clamped_api_key_rps,
                        api_key_max_inflight_per_key: rpc_api_key_max_inflight,
                        api_key_max_ws_per_key: rpc_api_key_max_ws,
                        faucet: faucet_opt,
                        upstream_sync_peers: if role_norm == "rpc" { peers.clone() } else { Vec::new() },
                        p2p_handle: p2p_handle.clone(),
                        p2p_tx_relay_only: role_norm == "rpc" && peers.is_empty() && p2p_handle.is_some(),
                        ..Default::default()
                    },
                )
                .await?;
                tracing::info!(
                    "Fortitude v{} public rate-limited RPC listening on http://{} (chain_id={}, slot={}ms, validator={})",
                    env!("CARGO_PKG_VERSION"),
                    r.local_addr(),
                    node.chain_id(),
                    slot_ms,
                    node.validator_address().to_bech32m()
                );
                Some(r)
            } else if role_norm == "observer" {
                tracing::info!(
                    "Fortitude v{} OBSERVER / STANDBY VALIDATOR active (public RPC DISABLED, voting DISABLED, chain_id={}, validator_id={})",
                    env!("CARGO_PKG_VERSION"),
                    node.chain_id(),
                    node.validator_address().to_bech32m()
                );
                None
            } else {
                tracing::info!(
                    "Fortitude v{} ROOT VALIDATOR active (public RPC DISABLED, chain_id={}, leader={}, validator={})",
                    env!("CARGO_PKG_VERSION"),
                    node.chain_id(),
                    is_primary_producer,
                    node.validator_address().to_bech32m()
                );
                None
            };

            let history_worker_handle = history_worker.map(|reader| {
                // One bounded job at a time. Never wait for shard IO on an
                // executor thread or while holding the SQLite connection.
                tokio::spawn(async move {
                    loop {
                        let db = reader.clone();
                        let delay = match tokio::task::spawn_blocking(move || db.cool_history(16)).await {
                            Ok(Ok(Some(height))) => {
                                if height == 1 || height % 1024 == 0 {
                                    tracing::info!(height, "verified packed SQLite history");
                                }
                                10
                            }
                            Ok(Ok(None)) => 1000,
                            error => {
                                tracing::warn!(?error, "cold history paused, retaining local copy");
                                30_000
                            }
                        };
                        tokio::time::sleep(Duration::from_millis(delay)).await;
                    }
                })
            });

            // Cross-host signer fencing lease heartbeat (`[A01]`): renews lease inside SQLite &
            // atomic lease file; exits immediately if another writer superseded this fencing token!
            let lease_handle = if node.is_durable_signer() {
                let n = node.clone();
                let ttl_ms = std::env::var("FORT_SIGNER_LEASE_TTL_MS")
                    .ok()
                    .and_then(|s| s.trim().parse::<u64>().ok())
                    .filter(|v| *v >= 500)
                    .unwrap_or(15_000);
                let interval_ms = (ttl_ms / 3).clamp(500, 5_000);
                Some(tokio::spawn(async move {
                    let mut ticker = tokio::time::interval(Duration::from_millis(interval_ms));
                    ticker.tick().await;
                    loop {
                        ticker.tick().await;
                        if let Err(e) = n.provider().refresh_signer_lease() {
                            tracing::error!("A01 SIGNER FENCING LOST — exiting immediately: {e}");
                            std::process::exit(75);
                        }
                    }
                }))
            } else {
                None
            };

            #[cfg(unix)]
            {
                let mut sigterm =
                    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = sigterm.recv() => {}
                }
            }
            #[cfg(not(unix))]
            {
                tokio::signal::ctrl_c().await?;
            }
            // [D-HIGH-02] Graceful shutdown ordering: stop all writers/signers & listeners FIRST
            // while the fencing lease heartbeat remains active, then release the lease LAST so
            // no late signature can ever happen without a valid lease AND restarts don't stall on TTL!
            if let Some(r) = bft_runner {
                r.shutdown().await;
            }
            if let Some(p) = producer {
                p.shutdown().await;
            }
            if let Some(r) = rpc_srv {
                r.shutdown().await;
            }
            if let Some(s) = sync_srv {
                s.shutdown().await;
            }
            if let Some(h) = sentry_relay_handle {
                h.abort();
                let _ = h.await;
            }
            if let Some(h) = p2p_follower_handle {
                h.abort();
                let _ = h.await;
            }
            if let Some(h) = follower_handle {
                h.abort();
                let _ = h.await;
            }
            if let Some(p) = p2p_handle {
                p.shutdown();
            }
            if let Some(m) = metrics_srv {
                m.shutdown().await;
            }
            if let Some(h) = history_worker_handle {
                h.abort();
                let _ = h.await;
            }
            if let Some(h) = lease_handle {
                h.abort();
                let _ = h.await;
            }
            if node.is_durable_signer() {
                if let Err(e) = node.provider().release_signer_lease() {
                    tracing::warn!("failed to release durable signer lease on shutdown: {e}");
                }
            }
        }
        Commands::BenchA10Remote {
            observe_peers,
            pairs,
            responses,
        } => {
            use fort_node::{
                derive_fip107_region_indices, octary_hash8, FIP107_BODY_BYTES,
                FIP107_OPENING_BYTES, FIP107_RESPONSE_BYTES,
            };
            let peers: Vec<String> = observe_peers
                .split(',')
                .map(|s| s.trim().trim_end_matches('/').to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if peers.is_empty() {
                anyhow::bail!("--observe-peers must specify at least one isolated drill peer");
            }
            anyhow::ensure!(pairs > 0 && (1..=32).contains(&responses), "require pairs and 1..=32 observations");
            let mut chain = None;
            for peer in &peers {
                let health = http_get_json(&format!("{peer}/sync/healthz")).await?;
                let id = health["chain_id"].as_u64().context("missing drill chain")?;
                anyhow::ensure!(id != 4080 && chain.unwrap_or(id) == id, "require one isolated test chain");
                chain = Some(id);
                http_get_json(&format!("{peer}/sync/post-observe/stats")).await?;
            }
            // Synthetic 256 KiB observation fixture with 64 distinct regions.
            const REGIONS: usize = 64;
            let mut region_data = vec![[0u8; 4096]; REGIONS];
            for (r, buf) in region_data.iter_mut().enumerate() {
                for (i, b) in buf.iter_mut().enumerate() {
                    *b = ((r * 37 + i * 13) & 0xFF) as u8;
                }
            }
            let kp = PqKeypair::generate(SigAlg::MlDsa65)?;
            let mut lvl: Vec<[u8; 32]> = Vec::with_capacity(REGIONS * 128);
            for buf in &region_data {
                for c in buf.chunks_exact(32) {
                    lvl.push(c.try_into().unwrap());
                }
            }
            // Build levels up to 2^30 equivalent (pad upper levels with deterministic zero sibling)
            let mut levels: Vec<Vec<[u8; 32]>> = Vec::new();
            let mut cur = lvl;
            for _ in 0..10 {
                let pad_to = cur.len().next_power_of_two().max(8);
                let mut next = Vec::with_capacity((pad_to + 7) / 8);
                for i in (0..cur.len()).step_by(8) {
                    let mut ch = [[0u8; 32]; 8];
                    for k in 0..8 {
                        if i + k < cur.len() {
                            ch[k] = cur[i + k];
                        }
                    }
                    next.push(octary_hash8(&ch));
                }
                levels.push(cur);
                cur = next;
            }
            let comm_r = cur[0];
            let mk_sibs = |ri: u32| -> [u8; 55 * 32] {
                let mut out = [0u8; 55 * 32];
                let mut off = 0usize;
                let pair_base = (ri / 4) as usize * 8;
                let pair_pos = ((ri % 4) * 2) as usize;
                for c in 0..8 {
                    if c != pair_pos && c != pair_pos + 1 {
                        if pair_base + c < levels[2].len() {
                            out[off..off + 32].copy_from_slice(&levels[2][pair_base + c]);
                        }
                        off += 32;
                    }
                }
                let mut idx = (ri / 4) as usize;
                for lvl_i in 3..10 {
                    let grp = (idx / 8) * 8;
                    let pos = idx % 8;
                    for c in 0..8 {
                        if c != pos {
                            if grp + c < levels[lvl_i].len() {
                                out[off..off + 32].copy_from_slice(&levels[lvl_i][grp + c]);
                            }
                            off += 32;
                        }
                    }
                    idx /= 8;
                }
                out
            };

            let build_frames = |pair: usize| -> Result<Vec<Bytes>> {
                let mut payloads = Vec::with_capacity(responses);
                for i in 0..responses {
                    let ep = u64::try_from(pair.checked_mul(responses).and_then(|x| x.checked_add(i))
                        .context("observation index overflow")?)?;
                    let seed = sha3_256(&[b"fort:a10:remote:".as_slice(), &ep.to_le_bytes()].concat());
                    let idxs = derive_fip107_region_indices(&seed, (REGIONS as u32) - 1)
                        .ok_or_else(|| anyhow!("failed to derive 32 distinct regions"))?;
                    let mut body = vec![0u8; FIP107_BODY_BYTES];
                    body[0] = 0x01;
                    body[105..113].copy_from_slice(&ep.to_le_bytes());
                    body[117..149].copy_from_slice(&seed);
                    for (q, &ri) in idxs.iter().enumerate() {
                        let off = 149 + q * FIP107_OPENING_BYTES;
                        body[off..off + 4096].copy_from_slice(&region_data[ri as usize]);
                        body[off + 4096..off + FIP107_OPENING_BYTES].copy_from_slice(&mk_sibs(ri));
                    }
                    let mut dig_in = b"fort:post:response:v2:".to_vec();
                    dig_in.extend_from_slice(&body);
                    let sig = kp.sign(&sha3_256(&dig_in))?;
                    let mut full = Vec::with_capacity(FIP107_RESPONSE_BYTES);
                    full.extend_from_slice(&body);
                    full.extend_from_slice(&sig);
                    let job = fort_node::PostVerifyJob {
                        response_bytes: full, provider_pubkey: kp.pubkey.clone(),
                        expected_comm_r: Some(comm_r), region_indices: Some(idxs),
                        arrived_slot: 30, close_slot: 60, valid_opportunities: 24,
                        required_opportunities: 18, enqueued_at: None,
                    };
                    payloads.push(Bytes::from(job.encode_observation().map_err(anyhow::Error::msg)?));
                }

                Ok(payloads)
            };

            let allow_http = is_insecure_http_allowed();
            let http_get_lat = move |url: String| async move {
                let t0 = std::time::Instant::now();
                let (status, _) = http_request_raw(
                    Method::GET,
                    &url,
                    &[],
                    Bytes::new(),
                    Duration::from_secs(30),
                    cli_http::CLI_HTTP_MAX_BODY_BYTES,
                    allow_http,
                )
                .await?;
                anyhow::ensure!((200..300).contains(&status), "HTTP {status}");
                Ok::<u64, anyhow::Error>(t0.elapsed().as_micros() as u64)
            };
            let pct99 = |v: &mut Vec<u64>| -> u64 {
                v.sort_unstable();
                let r = ((v.len() * 99) + 99) / 100;
                v[r.saturating_sub(1).min(v.len() - 1)]
            };

            let mut pass_pairs = 0usize;
            for p_idx in 0..pairs {
                // Every arm uses different signed material, eliminating cross-pair cache reuse.
                let payloads = build_frames(p_idx)?;
                let audit_first = p_idx % 2 == 1;
                let run_probe_arm = |with_post: bool| {
                    let peers = peers.clone();
                    let payloads = &payloads;
                    async move {
                        let t_all = std::time::Instant::now();
                        let observations = async {
                            if with_post {
                                // One serial lane per peer. A slow verifier must not
                                // block the other peers from starting their work.
                                let mut lanes = tokio::task::JoinSet::new();
                                for (lane, peer) in peers.iter().take(payloads.len()).enumerate() {
                                    let frames: Vec<_> = payloads.iter().skip(lane)
                                        .step_by(peers.len()).cloned().collect();
                                    let peer = peer.clone();
                                    lanes.spawn(async move {
                                        for frame in frames {
                                            let (status, body) = http_request_raw(
                                                Method::POST,
                                                &format!("{peer}/sync/post-observe"),
                                                &[("content-type", "application/octet-stream")],
                                                frame,
                                                Duration::from_secs(30),
                                                cli_http::CLI_HTTP_MAX_BODY_BYTES,
                                                allow_http,
                                            )
                                            .await?;
                                            anyhow::ensure!(status == http::StatusCode::ACCEPTED.as_u16(), "observation rejected");
                                            let value: Value = serde_json::from_slice(&body)?;
                                            anyhow::ensure!(value["outcome"] == "Accepted", "observation not verified");
                                        }
                                        Ok::<(), anyhow::Error>(())
                                    });
                                }
                                while let Some(done) = lanes.join_next().await {
                                    done??;
                                }
                            }
                            Ok::<(), anyhow::Error>(())
                        };
                        let checkpoints = async {
                            let started = std::time::Instant::now();
                            let mut lats = Vec::with_capacity(60);
                            for i in 0..60usize {
                                let peer = &peers[i % peers.len()];
                                lats.push(http_get_lat(format!("{peer}/sync/checkpoint")).await?);
                            }
                            Ok::<_, anyhow::Error>((lats, started.elapsed()))
                        };
                        let ((lats, foreground), ()) = tokio::time::timeout(Duration::from_secs(60), async {
                            tokio::try_join!(checkpoints, observations)
                        }).await.context("drill timed out")??;
                        // Only the inner clock measures checkpoint throughput.
                        // Also retain the complete interval through the final verdict.
                        Ok::<_, anyhow::Error>((lats, foreground, t_all.elapsed()))
                    }
                };

                let (base, post) = if audit_first {
                    let post = run_probe_arm(true).await?;
                    (run_probe_arm(false).await?, post)
                } else {
                    let base = run_probe_arm(false).await?;
                    (base, run_probe_arm(true).await?)
                };
                let (mut base_lats, base_dur, base_all) = base;
                let (mut post_lats, post_dur, post_all) = post;
                let bp99 = pct99(&mut base_lats) as f64;
                let pp99 = pct99(&mut post_lats) as f64;
                let br = 60.0 / base_dur.as_secs_f64();
                let pr = 60.0 / post_dur.as_secs_f64();
                let d_p99 = ((pp99 - bp99) / bp99) * 100.0;
                let d_tps = ((br - pr) / br) * 100.0;
                let ok = d_p99 <= 5.0 && d_tps <= 2.0;
                if ok {
                    pass_pairs += 1;
                }
                tracing::info!(
                    pair = p_idx + 1,
                    order = if audit_first { "B/A" } else { "A/B" },
                    base_p99_us = bp99 as u64,
                    post_p99_us = pp99 as u64,
                    p99_delta_pct = format!("{d_p99:+.2}"),
                    base_rps = format!("{br:.2}"),
                    post_rps = format!("{pr:.2}"),
                    rps_loss_pct = format!("{d_tps:+.2}"),
                    base_checkpoint_us = base_dur.as_micros() as u64,
                    post_checkpoint_us = post_dur.as_micros() as u64,
                    base_total_us = base_all.as_micros() as u64,
                    post_total_us = post_all.as_micros() as u64,
                    post_tail_us = post_all.saturating_sub(post_dur).as_micros() as u64,
                    within_target = ok,
                    "A10 REMOTE PAIR"
                );
            }
            for peer in &peers {
                let stats = http_get_json(&format!("{peer}/sync/post-observe/stats")).await?;
                anyhow::ensure!(stats["in_flight_items"] == 0, "undrained observation queue");
                tracing::info!(peer = %peer, stats = %stats, "A10 REMOTE STATS");
            }
            tracing::info!(pass_pairs, total_pairs = pairs, "A10 REMOTE SUMMARY");
        }
        Commands::ProverInfo => {
            let simd = fort_crypto::detect_cpu_simd();
            let leaf_vid = hex::encode(fort_crypto::koala_leaf_verifier_id());
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "version": env!("CARGO_PKG_VERSION"),
                    "default_chain_id": DEFAULT_CHAIN_ID,
                    "zk_stack": "plonky3-koalabear-poseidon2-v3",
                    "arch": simd.arch,
                    "compiled_simd": simd.compiled_simd,
                    "runtime_simd": simd.runtime_simd,
                    "logical_cpus": simd.logical_cpus,
                    "leaf_verifier_id": leaf_vid,
                    "proof_network_pillar_bps": fort_node::economics::PILLAR_PROOF_NETWORK_BPS,
                    "proof_network_useful_work_only": true,
                    "prover_fee_per_weight": fort_node::economics::PROVER_FEE_PER_WEIGHT.to_string(),
                }))?
            );
        }
        Commands::ProveBatch {
            batch_size,
            chain_id,
            payout,
            out,
            descriptor_out,
        } => {
            use fort_zk::koala::{
                aggregate_koala_batch, bytes32_to_koala_hashed, derive_koala_public,
                koala_compute_note_commitment, koala_derive_stealth_pk_hash, p2_sponge,
                prove_koala_shielded_leaf, verify_koala_batch_seal, BatchTreeShape,
                KoalaOutputNote, KoalaSpendInput, KoalaWitness, DOM_SPEND_PK, KOALA_TREE_DEPTH,
            };
            let shape = match batch_size {
                2 => BatchTreeShape::Compact2,
                16 => BatchTreeShape::Standard16,
                256 => BatchTreeShape::Batch256,
                1024 => BatchTreeShape::Batch1024,
                other => anyhow::bail!("unsupported --batch-size {other} (use 2, 16, 256, or 1024)"),
            };
            let prover_payout: [u8; 32] = match payout {
                Some(ref s) => parse_prover_payout(s)?,
                None => [0x77; 32],
            };

            let simd = fort_crypto::detect_cpu_simd();
            let t_leaf = std::time::Instant::now();
            // Generate 2 real distinct blinded wallet leaf proofs (1 payment + 1 contract invocation)
            // and populate the batch with alternating real payment & contract proofs.
            let make_leaf = |seed: u32, is_call: bool| -> Result<(Vec<u8>, fort_zk::koala::KoalaPublic)> {
                let mut sibs0 = [(false, bytes32_to_koala_hashed(&[0u8; 32])); KOALA_TREE_DEPTH];
                let mut sibs1 = [(false, bytes32_to_koala_hashed(&[0u8; 32])); KOALA_TREE_DEPTH];
                for lv in 0..KOALA_TREE_DEPTH {
                    let b0 = [((seed as u8).wrapping_add(lv as u8)); 32];
                    let b1 = [((seed as u8).wrapping_add(lv as u8).wrapping_add(31)); 32];
                    sibs0[lv] = (lv % 2 == 1, bytes32_to_koala_hashed(&b0));
                    sibs1[lv] = (lv % 2 == 0, bytes32_to_koala_hashed(&b1));
                }
                let asset = if is_call {
                    bytes32_to_koala_hashed(&[0x55; 32])
                } else {
                    [fort_zk::koala::u128_to_limbs5(0)[0]; 8]
                };
                let tc = if is_call {
                    bytes32_to_koala_hashed(&[0x66; 32])
                } else {
                    [fort_zk::koala::u128_to_limbs5(0)[0]; 8]
                };
                let fee = fort_node::economics::TRANSFER;
                let attached = if is_call { 2_500_000_000_000_000_000u128 } else { 0 };
                let in0 = 5_000_000_000_000_000_000u128;
                let in1 = if is_call { 1_000_000_000_000_000_000u128 } else { 0 };
                let out0 = 1_500_000_000_000_000_000u128;
                let out1 = in0 + in1 - out0 - fee - attached;
                let sk = bytes32_to_koala_hashed(&[seed as u8; 32]);
                let mut w = KoalaWitness {
                    spend_key: sk,
                    inputs: [
                        KoalaSpendInput {
                            active: true,
                            value: in0,
                            tweak: bytes32_to_koala_hashed(&[seed as u8 ^ 1; 32]),
                            blinding: bytes32_to_koala_hashed(&[seed as u8 ^ 2; 32]),
                            merkle_siblings: sibs0,
                        },
                        KoalaSpendInput {
                            active: is_call,
                            value: in1,
                            tweak: bytes32_to_koala_hashed(&[seed as u8 ^ 3; 32]),
                            blinding: bytes32_to_koala_hashed(&[seed as u8 ^ 4; 32]),
                            merkle_siblings: sibs1,
                        },
                    ],
                    outputs: [
                        KoalaOutputNote {
                            owner_pk: bytes32_to_koala_hashed(&[seed as u8 ^ 5; 32]),
                            value: out0,
                            blinding: bytes32_to_koala_hashed(&[seed as u8 ^ 6; 32]),
                        },
                        KoalaOutputNote {
                            owner_pk: bytes32_to_koala_hashed(&[seed as u8 ^ 7; 32]),
                            value: out1,
                            blinding: bytes32_to_koala_hashed(&[seed as u8 ^ 8; 32]),
                        },
                    ],
                    fee,
                    attached_value: attached,
                    attached_blinding: bytes32_to_koala_hashed(&[seed as u8 ^ 9; 32]),
                    tag_salt: bytes32_to_koala_hashed(&[seed as u8 ^ 10; 32]),
                };
                if is_call {
                    let spk = p2_sponge(DOM_SPEND_PK, &[w.spend_key]);
                    let st0 = koala_derive_stealth_pk_hash(&spk, &w.inputs[0].tweak);
                    let cm0 = koala_compute_note_commitment(in0, &st0, &asset, &w.inputs[0].blinding);
                    let st1 = koala_derive_stealth_pk_hash(&spk, &w.inputs[1].tweak);
                    let cm1 = koala_compute_note_commitment(in1, &st1, &asset, &w.inputs[1].blinding);
                    w.inputs[0].merkle_siblings[0] = (false, cm1);
                    w.inputs[1].merkle_siblings[0] = (true, cm0);
                    for lv in 1..KOALA_TREE_DEPTH {
                        w.inputs[1].merkle_siblings[lv] = w.inputs[0].merkle_siblings[lv];
                    }
                }
                let pub_in = derive_koala_public(
                    &w,
                    asset,
                    tc,
                    if is_call { Some(attached) } else { None },
                    bytes32_to_koala_hashed(&[seed as u8 ^ 0xCC; 32]),
                );
                let pf = prove_koala_shielded_leaf(&w, &pub_in, [seed as u8 ^ 0xEE; 32])
                    .map_err(|e| anyhow!(e))?;
                Ok((pf, pub_in))
            };

            let (pay_pf, pay_pub) = make_leaf(1, false)?;
            let (call_pf, call_pub) = make_leaf(2, true)?;
            let leaf_pair_ms = t_leaf.elapsed().as_secs_f64() * 1000.0;
            let leaf_refs: Vec<(&[u8], &fort_zk::koala::KoalaPublic)> = (0..batch_size)
                .map(|i| {
                    if i % 2 == 0 {
                        (pay_pf.as_slice(), &pay_pub)
                    } else {
                        (call_pf.as_slice(), &call_pub)
                    }
                })
                .collect();

            let ctx_hash = default_genesis_hash(chain_id);
            let t_agg = std::time::Instant::now();
            let (seal, desc) = aggregate_koala_batch(
                chain_id as u32,
                shape,
                &leaf_refs,
                ctx_hash,
                prover_payout,
            )?;
            let agg_wall_ms = t_agg.elapsed().as_secs_f64() * 1000.0;

            let t_ver = std::time::Instant::now();
            verify_koala_batch_seal(&desc, &seal)?;
            let cold_verify_ms = t_ver.elapsed().as_secs_f64() * 1000.0;

            if let Some(ref p) = out {
                std::fs::write(p, postcard::to_allocvec(&seal)?)?;
            }
            if let Some(ref p) = descriptor_out {
                std::fs::write(p, &desc)?;
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "ok": true,
                    "chain_id": chain_id,
                    "batch_size": batch_size,
                    "arch": simd.arch,
                    "compiled_simd": simd.compiled_simd,
                    "runtime_simd": simd.runtime_simd,
                    "logical_cpus": simd.logical_cpus,
                    "leaf_payment_bytes": pay_pf.len(),
                    "leaf_contract_bytes": call_pf.len(),
                    "leaf_pair_wall_ms": (leaf_pair_ms * 10.0).round() / 10.0,
                    "aggregate_wall_ms": (agg_wall_ms * 10.0).round() / 10.0,
                    "seal_bytes": seal.seal_bytes.len(),
                    "descriptor_bytes": desc.len(),
                    "cold_verify_ms": (cold_verify_ms * 100.0).round() / 100.0,
                    "verifier_id": hex::encode(seal.verifier_id),
                    "prover_payout": hex::encode(seal.prover_payout),
                }))?
            );
        }
        Commands::VerifySeal { seal, descriptor } => {
            let seal_bytes = std::fs::read(&seal)?;
            let desc_bytes = std::fs::read(&descriptor)?;
            let parsed: fort_crypto::KoalaBatchSeal = postcard::from_bytes(&seal_bytes)?;
            let t0 = std::time::Instant::now();
            fort_crypto::verify_koala_batch_seal(&desc_bytes, &parsed)?;
            let ms = t0.elapsed().as_secs_f64() * 1000.0;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "ok": true,
                    "chain_id": parsed.chain_id,
                    "batch_size": parsed.batch_size,
                    "verifier_id": hex::encode(parsed.verifier_id),
                    "prover_payout": hex::encode(parsed.prover_payout),
                    "cold_verify_ms": (ms * 100.0).round() / 100.0,
                }))?
            );
        }
        Commands::ProveL2 {
            request,
            out_proof,
            out_statement,
        } => {
            let req_json = std::fs::read_to_string(&request)
                .with_context(|| format!("failed to read {}", request.display()))?;
            let t0 = std::time::Instant::now();
            let resp_str = fort_zk::wasm_api::exec_l2_prove_json(&req_json);
            let ms = t0.elapsed().as_secs_f64() * 1000.0;
            let mut val: Value = serde_json::from_str(&resp_str)?;
            if val["ok"] != Value::Bool(true) {
                return Err(anyhow!(
                    "FIP-114 L2 prove failed: {}",
                    val["error"].as_str().unwrap_or("unknown error")
                ));
            }
            let pf_bytes = hex::decode(val["proof_hex"].as_str().unwrap_or(""))?;
            let st_bytes = hex::decode(val["statement_envelope_hex"].as_str().unwrap_or(""))?;
            if let Some(p) = out_proof {
                std::fs::write(&p, &pf_bytes)?;
            }
            if let Some(s) = out_statement {
                std::fs::write(&s, &st_bytes)?;
            }
            if let Some(obj) = val.as_object_mut() {
                obj.insert("proof_bytes".into(), serde_json::json!(pf_bytes.len()));
                obj.insert("statement_bytes".into(), serde_json::json!(st_bytes.len()));
                obj.insert("prove_wall_ms".into(), serde_json::json!((ms * 10.0).round() / 10.0));
            }
            println!("{}", serde_json::to_string_pretty(&val)?);
        }
        Commands::VerifyL2 {
            verifier_id,
            proof,
            statement,
        } => {
            let vid_raw = hex::decode(verifier_id.trim().trim_start_matches("0x"))?;
            let vid: [u8; 32] = vid_raw
                .try_into()
                .map_err(|_| anyhow!("--verifier-id must be 32 bytes (64 hex chars)"))?;
            let pf_bytes = std::fs::read(&proof)?;
            let st_bytes = std::fs::read(&statement)?;
            let t0 = std::time::Instant::now();
            let weight = fort_crypto::verify_fip114_l2_cold(&vid, &pf_bytes, &st_bytes)
                .map_err(|e| anyhow!("FIP-114 L2 verification failed: {e}"))?;
            let ms = t0.elapsed().as_secs_f64() * 1000.0;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "ok": true,
                    "verifier_id": hex::encode(vid),
                    "proof_bytes": pf_bytes.len(),
                    "statement_bytes": st_bytes.len(),
                    "proof_weight": weight,
                    "cold_verify_ms": (ms * 100.0).round() / 100.0,
                }))?
            );
        }
        Commands::TreasuryCeremony {
            out_manifest,
            secrets_dir,
        } => {
            use fort_state::treasury::{
                Fip101DaoV2BeneficiaryPool, Fip101DaoV2DaoPool, Fip101DaoV2GrexiePool,
                Fip101DaoV2LiquidityPool, Fip101DaoV2Manifest, Fip101DaoV2Pools,
            };
            const FIP101_TEMPLATE_MANIFEST: &str =
                include_str!("../../../specs/FIP-101-treasuries.json");
            use fort_state::vesting::{
                POOL_CLIFF_MS_30D, TERM_MS_10Y, TERM_MS_180D, TERM_MS_20Y, TERM_MS_4Y,
            };
            use zeroize::Zeroizing;

            let secret_path = secrets_dir.join("grexie_treasury.wallet.json");
            anyhow::ensure!(
                !secret_path.exists(),
                "refusing to overwrite existing treasury secret file {}",
                secret_path.display()
            );
            #[cfg(unix)]
            {
                use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
                std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(&secrets_dir)?;
                std::fs::set_permissions(&secrets_dir, std::fs::Permissions::from_mode(0o700))?;
            }
            #[cfg(not(unix))]
            {
                std::fs::create_dir_all(&secrets_dir)?;
            }

            let wallet = ShieldedWallet::generate()?;
            let addr = wallet.payment_address();
            addr.validate_active_v16_keys()?;
            let forts3 = addr.to_forts3()?;
            let secret_json = Zeroizing::new(serde_json::to_string_pretty(&wallet)?);
            write_secret_file(&secret_path, &secret_json).await?;
            // Self-verify private restore from disk (with PRIVACY-004 0600 + zeroizing guard)
            let restored: ShieldedWallet =
                load_secret_json_file(&secret_path, "treasury secret file")?;
            anyhow::ensure!(
                restored.payment_address().to_forts3()? == forts3,
                "ceremony self-restore mismatch for grexie_treasury"
            );

            let template: Fip101DaoV2Manifest = serde_json::from_str(FIP101_TEMPLATE_MANIFEST)
                .context("parse embedded canonical FIP-101 DAO v2 template")?;
            let manifest = Fip101DaoV2Manifest {
                schedule_version: "fip101-dao-v2".to_string(),
                total_allocation_fort: 40_000_000,
                pools: Fip101DaoV2Pools {
                    grexie_treasury: Fip101DaoV2GrexiePool {
                        role_index: 0,
                        allocation_fort: 8_000_000,
                        initial_release_fort: 350_000,
                        vesting_years: 10,
                        term_ms: TERM_MS_10Y.to_string(),
                        beneficiary_kind: "shielded_wallet".to_string(),
                        dao_pool_id: None,
                        address_sha3_256: hex::encode(fort_crypto::sha3_256(forts3.as_bytes())),
                        display_id: addr.display_id.to_bech32m(),
                        spend_pk: hex::encode(addr.spend_pk),
                        address: forts3.clone(),
                    },
                    grexie_liquidity_pool: Fip101DaoV2LiquidityPool {
                        allocation_fort: 500_000,
                        immediate_genesis_unlock: true,
                        public_disclosure_required: true,
                        immutable: true,
                        beneficiary_kind: "grexie_liquidity_pool".to_string(),
                    },
                    grexie_advisory_pool: Fip101DaoV2BeneficiaryPool {
                        allocation_fort: 500_000,
                        cliff_days_mainnet: 30,
                        cliff_ms_mainnet: POOL_CLIFF_MS_30D.to_string(),
                        term_days: 1460,
                        term_ms: TERM_MS_4Y.to_string(),
                        revocable_unvested: true,
                        beneficiary_kind: "grexie_advisory_pool".to_string(),
                    },
                    grexie_investor_pool: Fip101DaoV2BeneficiaryPool {
                        allocation_fort: 1_000_000,
                        cliff_days_mainnet: 30,
                        cliff_ms_mainnet: POOL_CLIFF_MS_30D.to_string(),
                        term_days: 180,
                        term_ms: TERM_MS_180D.to_string(),
                        revocable_unvested: false,
                        beneficiary_kind: "grexie_investor_pool".to_string(),
                    },
                    ecosystem_grants: Fip101DaoV2DaoPool {
                        role_index: 1,
                        allocation_fort: 15_000_000,
                        vesting_years: 20,
                        term_ms: TERM_MS_20Y.to_string(),
                        beneficiary_kind: "grants_dao_pool".to_string(),
                        dao_pool_id: 1,
                        fip120_host_split: None,
                    },
                    community_adoption: Fip101DaoV2DaoPool {
                        role_index: 2,
                        allocation_fort: 6_000_000,
                        vesting_years: 20,
                        term_ms: TERM_MS_20Y.to_string(),
                        beneficiary_kind: "grants_dao_pool".to_string(),
                        dao_pool_id: 2,
                        fip120_host_split: None,
                    },
                    security_research: Fip101DaoV2DaoPool {
                        role_index: 3,
                        allocation_fort: 7_000_000,
                        vesting_years: 20,
                        term_ms: TERM_MS_20Y.to_string(),
                        beneficiary_kind: "grants_dao_pool".to_string(),
                        dao_pool_id: 3,
                        fip120_host_split: Some(fort_state::Fip120HostSplit {
                            dao_audits_split_bps: 7000,
                            bug_bounty_split_bps: 3000,
                            dao_audits_allocation_fort: 4_900_000,
                            bug_bounty_allocation_fort: 2_100_000,
                            genesis_dao_audits_fort: 490_000,
                            genesis_bug_bounty_fort: 210_000,
                            genesis_bug_bounty_pre_mainnet_fort: 105_000,
                            genesis_bug_bounty_post_mainnet_fort: 105_000,
                        }),
                    },
                    sponsored_transactions: Fip101DaoV2DaoPool {
                        role_index: 4,
                        allocation_fort: 2_000_000,
                        vesting_years: 20,
                        term_ms: TERM_MS_20Y.to_string(),
                        beneficiary_kind: "grants_dao_pool".to_string(),
                        dao_pool_id: 4,
                        fip120_host_split: None,
                    },
                },
                legacy_pre_dao_v07_recipients: template.legacy_pre_dao_v07_recipients,
            };
            let manifest_json = serde_json::to_string_pretty(&manifest)?;
            let parsed_check: Fip101DaoV2Manifest = serde_json::from_str(&manifest_json)?;
            anyhow::ensure!(parsed_check == manifest, "manifest JSON roundtrip mismatch");
            if let Some(parent) = out_manifest.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            std::fs::write(&out_manifest, format!("{manifest_json}\n"))?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "ok": true,
                    "schedule_version": manifest.schedule_version,
                    "total_allocation_fort": manifest.total_allocation_fort,
                    "manifest": out_manifest.display().to_string(),
                    "secrets_dir": secrets_dir.display().to_string(),
                    "pools": {
                        "grexie_treasury": manifest.pools.grexie_treasury.display_id,
                        "ecosystem_grants_dao_pool": manifest.pools.ecosystem_grants.dao_pool_id,
                        "community_adoption_dao_pool": manifest.pools.community_adoption.dao_pool_id,
                        "security_research_dao_pool": manifest.pools.security_research.dao_pool_id,
                        "sponsored_transactions_dao_pool": manifest.pools.sponsored_transactions.dao_pool_id,
                    }
                }))?
            );
        }
        Commands::TreasuryVerify { manifest } => {
            let raw = std::fs::read_to_string(&manifest)?;
            let (parsed, grexie_addr) = fort_state::treasury::verify_fip101_dao_v2_manifest(&raw)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "ok": true,
                    "schedule_version": parsed.schedule_version,
                    "total_allocation_fort": parsed.total_allocation_fort,
                    "pools": {
                        "grexie_treasury": grexie_addr.display_id.to_bech32m(),
                        "ecosystem_grants": format!("grants_dao_pool:{}", parsed.pools.ecosystem_grants.dao_pool_id),
                        "community_adoption": format!("grants_dao_pool:{}", parsed.pools.community_adoption.dao_pool_id),
                        "security_research": format!("grants_dao_pool:{}", parsed.pools.security_research.dao_pool_id),
                        "sponsored_transactions": format!("grants_dao_pool:{}", parsed.pools.sponsored_transactions.dao_pool_id),
                    }
                }))?
            );
        }
        Commands::Sponsor { action } => match action {
            SponsorCommands::Id { key } => {
                let kp: PqKeypair = load_secret_json_file(&key, "sponsor key file")?;
                if kp.alg != SigAlg::MlDsa65 {
                    return Err(anyhow!(
                        "FIP-103 sponsor key must use ML-DSA-65, got {}",
                        kp.alg.as_str()
                    ));
                }
                let sponsor_id = fort_node::FeeSponsorAuth::derive_sponsor_id(&kp.pubkey);
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "sponsor_id": hex::encode(sponsor_id),
                        "address": kp.address().to_bech32m(),
                        "sig_alg": kp.alg.as_str(),
                        "pubkey_bytes": kp.pubkey.len(),
                    }))?
                );
            }
            SponsorCommands::Sign {
                key,
                tx_file,
                nonce,
                max_fee,
                expiry_height,
                genesis_hash,
                rpc,
                profile,
                target,
                out,
            } => {
                let kp: PqKeypair = load_secret_json_file(&key, "sponsor key file")?;
                let mut tx: TxEnvelope =
                    serde_json::from_str(&std::fs::read_to_string(&tx_file)?)?;
                let (ghash, protocol_version): ([u8; 32], u32) = if let Some(gh_hex) = genesis_hash {
                    let bytes = hex::decode(gh_hex.trim_start_matches("0x"))?;
                    let gh: [u8; 32] = bytes
                        .try_into()
                        .map_err(|_| anyhow!("--genesis-hash must be 32 bytes (64 hex chars)"))?;
                    let pv = if let Some(rpc_url) = rpc.as_deref() {
                        http_get_json(&format!("{}/status", rpc_url.trim_end_matches('/')))
                            .await
                            .ok()
                            .and_then(|st| st["protocol_version"].as_u64())
                            .map(|v| v as u32)
                            .unwrap_or(fort_node::upgrade::PROTOCOL_VERSION_V17_090)
                    } else {
                        fort_node::upgrade::PROTOCOL_VERSION_V17_090
                    };
                    (gh, pv)
                } else if let Some(rpc_url) = rpc {
                    let status = http_get_json(&format!(
                        "{}/status",
                        rpc_url.trim_end_matches('/')
                    ))
                    .await?;
                    let gh_str = status["genesis_hash"]
                        .as_str()
                        .ok_or_else(|| anyhow!("RPC /status missing genesis_hash"))?;
                    let bytes = hex::decode(gh_str.trim_start_matches("0x"))?;
                    let gh: [u8; 32] = bytes
                        .try_into()
                        .map_err(|_| anyhow!("RPC /status returned malformed genesis_hash"))?;
                    let pv = status["protocol_version"]
                        .as_u64()
                        .map(|v| v as u32)
                        .unwrap_or(fort_node::upgrade::PROTOCOL_VERSION_V17_090);
                    (gh, pv)
                } else {
                    return Err(anyhow!(
                        "must specify either --genesis-hash or --rpc to bind FIP-103 sponsor digest"
                    ));
                };
                let profile_bytes: [u8; 32] = match profile {
                    Some(p) => {
                        let bytes = hex::decode(p.trim_start_matches("0x"))?;
                        bytes
                            .try_into()
                            .map_err(|_| anyhow!("--profile must be 32 bytes (64 hex chars)"))?
                    }
                    None => [0u8; 32],
                };
                let target_scope = match target {
                    Some(t) => Some(Address::from_bech32m(&t)?),
                    None => None,
                };
                let auth = sign_sponsored_tx_envelope_for_protocol(
                    &mut tx,
                    ghash,
                    profile_bytes,
                    nonce,
                    max_fee,
                    expiry_height,
                    target_scope,
                    &kp,
                    protocol_version,
                )?;
                let out_json = serde_json::to_string_pretty(&tx)?;
                if let Some(path) = out {
                    std::fs::write(&path, &out_json)?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "ok": true,
                            "out": path.display().to_string(),
                            "tx_hash": hex::encode(tx.tx_hash()),
                            "sponsor_id": hex::encode(auth.sponsor_id),
                            "sponsor_nonce": auth.sponsor_nonce,
                            "max_sponsored_fee": auth.max_sponsored_fee.to_string(),
                            "expiry_height": auth.expiry_height,
                        }))?
                    );
                } else {
                    println!("{out_json}");
                }
            }
            SponsorCommands::Status {
                rpc,
                sponsor_id,
                key,
            } => {
                let sid_hex = match (sponsor_id, key) {
                    (Some(s), None) => {
                        let clean = s.trim_start_matches("0x").to_string();
                        if clean.len() != 64 || hex::decode(&clean).is_err() {
                            return Err(anyhow!("--sponsor-id must be 64 hex chars"));
                        }
                        clean
                    }
                    (None, Some(kpath)) => {
                        let kp: PqKeypair = load_secret_json_file(&kpath, "sponsor key file")?;
                        hex::encode(fort_node::FeeSponsorAuth::derive_sponsor_id(&kp.pubkey))
                    }
                    _ => {
                        return Err(anyhow!(
                            "specify exactly one of --sponsor-id or --key"
                        ));
                    }
                };
                let resp = http_post_json(
                    rpc.trim_end_matches('/'),
                    &serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "fort_getSponsorBudget",
                        "params": [sid_hex],
                    }),
                )
                .await?;
                println!("{}", serde_json::to_string_pretty(&resp)?);
            }
        },
        Commands::EmissionSim {
            start_epoch,
            epochs,
            eras,
            already_emitted,
            seals_per_epoch,
            proof_weight_per_seal,
            storage_active,
            archive_active,
            bft_active,
            retrieval_active,
        } => {
            let total_epochs = match eras {
                Some(e) => e.saturating_mul(fort_node::economics::ERA_EPOCHS),
                None => epochs,
            };
            let report = run_fip112_emission_simulation(
                start_epoch,
                total_epochs,
                already_emitted,
                seals_per_epoch,
                proof_weight_per_seal,
                storage_active,
                archive_active,
                bft_active,
                retrieval_active,
            )?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Commands::ProverWorker {
            rpc,
            block_json,
            listen,
            targets,
            batch_size,
            payout_hex,
            chain_id,
            genesis_file,
            max_connections,
            max_concurrent_folds,
            min_fee,
            rate_limit_rps,
            auth_token,
        } => {
            if let Some(listen_addr) = listen {
                let prover_payout = parse_prover_payout(&payout_hex)?;
                let shape = fort_node::prover_network::shape_for_batch_size(batch_size)?;
                let target_urls: Vec<String> = targets
                    .split(',')
                    .map(|s| s.trim().trim_end_matches('/').to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                let status_rpc = target_urls.first().map(String::as_str).unwrap_or(&rpc);
                let (genesis_hash, protocol_version) =
                    resolve_tx_genesis_and_protocol(chain_id, genesis_file.as_deref(), status_rpc)
                        .await?;
                let workers = std::thread::available_parallelism()
                    .map(|n| n.get())
                    .unwrap_or(4);
                prover_daemon::run_prover_daemon(prover_daemon::ProverDaemonConfig {
                    listen_addr,
                    target_urls,
                    worker_config: fort_node::ProverWorkerConfig {
                        chain_id,
                        genesis_hash,
                        shape,
                        prover_payout,
                    },
                    min_fee,
                    max_connections,
                    max_concurrent_folds,
                    max_concurrent_verifies: workers.clamp(2, 16),
                    rate_limit_rps,
                    auth_token,
                    protocol_version,
                })
                .await?;
            } else if let Some(block_path) = block_json {
                let raw = std::fs::read(&block_path)
                    .with_context(|| format!("read block json {}", block_path.display()))?;
                let block: fort_node::Block = serde_json::from_slice(&raw)?;
                let prover_payout = parse_prover_payout(&payout_hex)?;
                let shielded_cnt = block
                    .txs
                    .iter()
                    .filter(|t| matches!(t.kind, TxKind::Shielded(_)))
                    .count();
                let shape = fort_node::prover_network::shape_for_batch_size(shielded_cnt as u32)?;
                let (genesis_hash, protocol_version) =
                    resolve_tx_genesis_and_protocol(chain_id, genesis_file.as_deref(), &rpc)
                        .await?;
                let worker = fort_node::ProverWorker::new(fort_node::ProverWorkerConfig {
                    chain_id,
                    genesis_hash,
                    shape,
                    prover_payout,
                });
                let (desc_bytes, seal) = worker.seal_block_txs_for_protocol(
                    block.header.height,
                    block.header.parent_hash,
                    &block.txs,
                    &block.witnesses,
                    protocol_version,
                )?;
                let seal_root = fort_node::compute_batch_seal_root(&seal);
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "batch_seal_root": hex::encode(seal_root),
                        "verifier_id": hex::encode(seal.verifier_id),
                        "batch_size": seal.batch_size,
                        "descriptor_bytes": desc_bytes.len(),
                        "seal_bytes": seal.seal_bytes.len(),
                        "seal": seal,
                    }))?
                );
            } else {
                let url = format!("{}/prover/status", rpc.trim_end_matches('/'));
                let v = http_get_json(&url).await?;
                println!("{}", serde_json::to_string_pretty(&v)?);
            }
        }
        Commands::ChaosBatch {
            action,
            rpcs,
            chain_id,
            bulk_seed_hex,
            total_accounts,
            start_index,
            batches,
            batch_size,
            amount_per_account,
            dir,
            target_tps,
            payout_hex,
            track_finality,
            finality_timeout_secs,
        } => {
            use rayon::prelude::*;
            let rpc_list: Vec<String> = rpcs
                .split(',')
                .map(|s| s.trim().trim_end_matches('/').to_string())
                .filter(|s| !s.is_empty())
                .collect();
            let payout_vec = hex::decode(payout_hex.trim_start_matches("0x"))?;
            let prover_payout: [u8; 32] = payout_vec
                .try_into()
                .map_err(|_| anyhow!("--payout-hex must be 32 bytes (64 hex chars)"))?;
            let genesis_hash = default_genesis_hash(chain_id);

            if action == "seal-to-dir" || action == "live-fold" {
                let shape = fort_node::prover_network::shape_for_batch_size(batch_size)?;
                let seed_raw = hex::decode(bulk_seed_hex.trim()).context("invalid --bulk-seed-hex")?;
                let bulk_seed: [u8; 32] = seed_raw
                    .try_into()
                    .map_err(|_| anyhow!("--bulk-seed-hex must be 32 bytes (64 hex chars)"))?;
                let t_tree = std::time::Instant::now();
                let commitments: Vec<[u8; 32]> = (0..total_accounts)
                    .into_par_iter()
                    .map(|idx| {
                        let (note, _, _) = fort_node::FortNode::derive_bulk_genesis_account(
                            chain_id,
                            &bulk_seed,
                            idx,
                            amount_per_account,
                        );
                        note.commitment()
                    })
                    .collect();
                let tree = fort_state::NoteCommitmentTree::from_leaves_fast(commitments);
                let anchor_root = tree.root();
                let tree_secs = t_tree.elapsed().as_secs_f64();

                let protocol_version = if let Some(first_rpc) = rpc_list.first() {
                    resolve_rpc_protocol_version(first_rpc).await
                } else {
                    17
                };
                // Warm up canonical recursive circuit stages once
                let t_warm = std::time::Instant::now();
                let _ = fort_crypto::canonical_koala_descriptor_for_protocol(
                    chain_id as u32,
                    shape,
                    protocol_version,
                )?;
                let warm_secs = t_warm.elapsed().as_secs_f64();

                if let Some(ref d) = dir {
                    std::fs::create_dir_all(d)?;
                }
                let worker = fort_node::ProverWorker::new(fort_node::ProverWorkerConfig {
                    chain_id,
                    genesis_hash,
                    shape,
                    prover_payout,
                });
                let fee: u128 = 65_000_000_000; // 50B base burned + 15B validator proposer tip (+ 10B/tx prover escrow credit)
                let send_amt: u128 = 1_000_000_000_000_000;
                let mut total_leaf_secs = 0.0f64;
                let mut total_fold_secs = 0.0f64;
                let mut total_bytes = 0usize;
                let mut submitted_ok = 0u64;
                let mut submitted_err = 0u64;
                let mut batch_ids: Vec<String> = Vec::with_capacity(batches as usize);

                for b in 0..batches {
                    let b_start = start_index.saturating_add(b.saturating_mul(batch_size));
                    let t_leaf = std::time::Instant::now();
                    let envs: Vec<TxEnvelope> = (0..batch_size)
                        .into_par_iter()
                        .map(|off| -> Result<TxEnvelope> {
                            let idx = b_start + off;
                            let mp = tree
                                .merkle_path(idx as u64)
                                .ok_or_else(|| anyhow!("missing merkle path for {idx}"))?;
                            let (spend_note, master_seed, _) =
                                fort_node::FortNode::derive_bulk_genesis_account(
                                    chain_id,
                                    &bulk_seed,
                                    idx,
                                    amount_per_account,
                                );
                            let w = ShieldedWallet::from_master_seed(&master_seed)?;
                            let (_, dst_seed, _) =
                                fort_node::FortNode::derive_bulk_genesis_account(
                                    chain_id,
                                    &bulk_seed,
                                    idx.wrapping_add(1) % total_accounts,
                                    amount_per_account,
                                );
                            let dst_w = ShieldedWallet::from_master_seed(&dst_seed)?;
                            let (out_recip, enc_recip) = EncryptedNote::seal(
                                &dst_w.payment_address(),
                                send_amt,
                                NATIVE_FORT_ASSET_ID,
                                b"chaos3",
                            )?;
                            let change = amount_per_account
                                .checked_sub(send_amt.saturating_add(fee))
                                .ok_or_else(|| anyhow!("insufficient genesis balance"))?;
                            let (out_change, enc_change) = EncryptedNote::seal(
                                &w.payment_address(),
                                change,
                                NATIVE_FORT_ASSET_ID,
                                b"chg",
                            )?;
                            let ([out0, out1], [enc0, enc1], _) = randomize_shielded_outputs(
                                (out_recip, enc_recip),
                                (out_change, enc_change),
                            )?;
                            let (dummy_sw, nf1) = w.dummy_spend()?;
                            let nf = w.nullifier_for(&spend_note);
                            let val_blinding = random_bytes::<32>()?;
                            let val_cm = compute_value_commitment(0, &val_blinding);
                            let tag_salt = random_bytes::<32>()?;
                            let caller_tag = w.derive_caller_tag(&Address::ZERO, Some(tag_salt));
                            let body = TxBody {
                                chain_id,
                                gas_limit: 100_000,
                                gas_price: STANDARD_SHIELDED_GAS_PRICE,
                                read_set: vec![],
                                write_set: vec![],
                                kind: TxKind::Shielded(ShieldedTxBody {
                                    anchor_root,
                                    nullifiers: vec![nf, nf1],
                                    output_commitments: vec![
                                        out0.commitment(),
                                        out1.commitment(),
                                    ],
                                    encrypted_notes: vec![enc0, enc1],
                                    attached_value_commitment: val_cm,
                                    disclosed_value: None,
                                    has_mode_b_deposit: false,
                                    fee,
                                    caller_tag,
                                    target_contract: None,
                                    deploy_salt: None,
                                    payload: Vec::new(),
                                    fee_sponsor: None,
                                }),
                            };
                            let pub_inputs = body
                                .shielded_public_inputs_for_protocol(genesis_hash, protocol_version)
                                .unwrap();
                            let proof = StarkShieldedEngine::prove_for_protocol(
                                &w,
                                &[SpendWitness::real(spend_note, mp), dummy_sw],
                                &[out0, out1],
                                0,
                                &val_blinding,
                                Some(tag_salt),
                                &pub_inputs,
                                protocol_version,
                            )?;
                            Ok(TxEnvelope {
                                body,
                                witness: TxWitness::Shielded(proof),
                            })
                        })
                        .collect::<Result<Vec<_>>>()?;
                    total_leaf_secs += t_leaf.elapsed().as_secs_f64();

                    let t_fold = std::time::Instant::now();
                    let sb = worker.seal_mempool_txs_for_protocol(&envs, protocol_version)?;
                    total_fold_secs += t_fold.elapsed().as_secs_f64();
                    let bid = fort_node::compute_block_batch_id(
                        chain_id,
                        &sb.seal.statements_root,
                        &sb.seal.context_hash,
                    );
                    let wire = postcard::to_allocvec(&sb)?;
                    total_bytes += wire.len();
                    batch_ids.push(hex::encode(bid));

                    if action == "seal-to-dir" {
                        let out_dir = dir
                            .as_ref()
                            .ok_or_else(|| anyhow!("--dir required for seal-to-dir"))?;
                        let path = out_dir.join(format!("batch_{b:04}.bin"));
                        std::fs::write(&path, &wire)?;
                    } else {
                        let mut ok = false;
                        for off in 0..rpc_list.len().min(3) {
                            let url = format!(
                                "{}/prover/submit-batch",
                                rpc_list[(b as usize + off) % rpc_list.len()]
                            );
                            if http_post_binary(&url, wire.clone()).await.is_ok() {
                                ok = true;
                                break;
                            }
                        }
                        if ok {
                            submitted_ok += 1;
                        } else {
                            submitted_err += 1;
                        }
                    }
                }
                let total_txs = (batches as u64) * (batch_size as u64);
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "action": action,
                        "chain_id": chain_id,
                        "anchor_root": hex::encode(anchor_root),
                        "batches": batches,
                        "batch_size": batch_size,
                        "total_txs": total_txs,
                        "tree_build_secs": (tree_secs * 1000.0).round() / 1000.0,
                        "circuit_warmup_secs": (warm_secs * 1000.0).round() / 1000.0,
                        "leaf_prove_secs": (total_leaf_secs * 1000.0).round() / 1000.0,
                        "leaf_prove_tps": (total_txs as f64 / total_leaf_secs.max(1e-6) * 100.0).round() / 100.0,
                        "fold_secs": (total_fold_secs * 1000.0).round() / 1000.0,
                        "fold_tps": (total_txs as f64 / total_fold_secs.max(1e-6) * 100.0).round() / 100.0,
                        "avg_sealed_batch_bytes": total_bytes / (batches.max(1) as usize),
                        "submitted_ok": submitted_ok,
                        "submitted_err": submitted_err,
                        "batch_ids": batch_ids,
                    }))?
                );
            } else if action == "stream-dir" {
                let in_dir = dir
                    .as_ref()
                    .ok_or_else(|| anyhow!("--dir required for stream-dir"))?;
                let mut files: Vec<PathBuf> = std::fs::read_dir(in_dir)?
                    .filter_map(|e| e.ok().map(|x| x.path()))
                    .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("bin"))
                    .collect();
                files.sort();
                anyhow::ensure!(!files.is_empty(), "no batch_*.bin files in {}", in_dir.display());
                // Read prover/status baseline BEFORE streaming
                let base_prover = http_get_json(&format!("{}/prover/status", rpc_list[0]))
                    .await
                    .unwrap_or_default();
                let base_seals = base_prover["total_seals_verified"].as_u64().unwrap_or(0);
                let base_weight = base_prover["total_proof_weight_verified"].as_u64().unwrap_or(0);
                let base_status = http_get_json(&format!("{}/status", rpc_list[0]))
                    .await
                    .unwrap_or_default();
                let base_height = base_status["height"].as_u64().unwrap_or(0);

                // Preload files into RAM so disk I/O never stalls pacing
                let payloads: Vec<(String, Vec<u8>, u64)> = files
                    .iter()
                    .map(|p| -> Result<(String, Vec<u8>, u64)> {
                        let bytes = std::fs::read(p)?;
                        let sb: fort_node::SealedBatch = postcard::from_bytes(&bytes)?;
                        Ok((p.display().to_string(), bytes, sb.txs.len() as u64))
                    })
                    .collect::<Result<Vec<_>>>()?;
                let total_txs: u64 = payloads.iter().map(|(_, _, n)| *n).sum();
                let total_batches = payloads.len() as u64;
                let t_stream = std::time::Instant::now();
                let mut accepted_batches = 0u64;
                let mut accepted_txs = 0u64;
                let mut rejected_batches = 0u64;
                let mut sent_txs = 0u64;
                let mut futs = Vec::with_capacity(payloads.len());

                for (i, (_name, wire, n_txs)) in payloads.into_iter().enumerate() {
                    if target_tps > 0.0 && sent_txs > 0 {
                        let due = Duration::from_secs_f64(sent_txs as f64 / target_tps);
                        let el = t_stream.elapsed();
                        if due > el {
                            tokio::time::sleep(due - el).await;
                        }
                    }
                    sent_txs += n_txs;
                    let rpcs_c = rpc_list.clone();
                    futs.push(tokio::spawn(async move {
                        for attempt in 0..rpcs_c.len().min(4) {
                            let url = format!(
                                "{}/prover/submit-batch",
                                rpcs_c[(i + attempt) % rpcs_c.len()]
                            );
                            if let Ok(v) = http_post_binary(&url, wire.clone()).await {
                                if v["ok"].as_bool().unwrap_or(false) {
                                    return Ok::<u64, String>(n_txs);
                                }
                            }
                        }
                        Err("all target endpoints rejected batch".to_string())
                    }));
                }
                for f in futs {
                    match f.await {
                        Ok(Ok(n)) => {
                            accepted_batches += 1;
                            accepted_txs += n;
                        }
                        _ => rejected_batches += 1,
                    }
                }
                let submit_secs = t_stream.elapsed().as_secs_f64();

                let mut finalised_seals = 0u64;
                let mut finalised_txs = 0u64;
                let mut end_height = base_height;
                let mut finalised_secs = submit_secs;
                if track_finality && accepted_batches > 0 {
                    let deadline =
                        std::time::Instant::now() + Duration::from_secs(finality_timeout_secs);
                    while std::time::Instant::now() < deadline {
                        if let Ok(ps) =
                            http_get_json(&format!("{}/prover/status", rpc_list[0])).await
                        {
                            let cur_seals = ps["total_seals_verified"].as_u64().unwrap_or(base_seals);
                            let cur_w = ps["total_proof_weight_verified"]
                                .as_u64()
                                .unwrap_or(base_weight);
                            finalised_seals = cur_seals.saturating_sub(base_seals);
                            finalised_txs = cur_w.saturating_sub(base_weight);
                            finalised_secs = t_stream.elapsed().as_secs_f64();
                            if finalised_seals >= accepted_batches {
                                break;
                            }
                        }
                        tokio::time::sleep(Duration::from_millis(250)).await;
                    }
                    if let Ok(st) = http_get_json(&format!("{}/status", rpc_list[0])).await {
                        end_height = st["height"].as_u64().unwrap_or(base_height);
                    }
                }
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "action": "stream-dir",
                        "total_batches": total_batches,
                        "total_txs": total_txs,
                        "target_tps": target_tps,
                        "accepted_batches": accepted_batches,
                        "accepted_txs": accepted_txs,
                        "rejected_batches": rejected_batches,
                        "submit_secs": (submit_secs * 1000.0).round() / 1000.0,
                        "accepted_tps": (accepted_txs as f64 / submit_secs.max(1e-6) * 100.0).round() / 100.0,
                        "finalised_seals": finalised_seals,
                        "finalised_txs": finalised_txs,
                        "finalised_secs": (finalised_secs * 1000.0).round() / 1000.0,
                        "finalised_tps": (finalised_txs as f64 / finalised_secs.max(1e-6) * 100.0).round() / 100.0,
                        "start_height": base_height,
                        "end_height": end_height,
                        "blocks_spanned": end_height.saturating_sub(base_height),
                    }))?
                );
            } else {
                anyhow::bail!("unknown --action '{action}' (expected seal-to-dir, stream-dir, or live-fold)");
            }
        }
        Commands::Storage { action } => match action {
            StorageAction::Status { rpc } => {
                let url = format!("{}/storage/status", rpc.trim_end_matches('/'));
                let v = http_get_json(&url).await?;
                println!("{}", serde_json::to_string_pretty(&v)?);
            }
            StorageAction::Sectors { rpc } => {
                let url = format!("{}/storage/sectors", rpc.trim_end_matches('/'));
                let v = http_get_json(&url).await?;
                println!("{}", serde_json::to_string_pretty(&v)?);
            }
            StorageAction::Committee { rpc } => {
                let url = format!("{}/committee", rpc.trim_end_matches('/'));
                let v = http_get_json(&url).await?;
                println!("{}", serde_json::to_string_pretty(&v)?);
            }
        },
        Commands::Archive { action } => match action {
            ArchiveAction::Status { rpc } => {
                let url = format!("{}/archive/segments", rpc.trim_end_matches('/'));
                let v = http_get_json(&url).await?;
                println!("{}", serde_json::to_string_pretty(&v)?);
            }
            ArchiveAction::Reconstruct {
                manifest,
                shards_dir,
                out,
            } => {
                let rec: fort_node::ArchiveSegmentRecord =
                    serde_json::from_slice(&std::fs::read(&manifest)?)?;
                let mut shards = Vec::new();
                for idx in 0..fort_node::ARCHIVE_TOTAL_SHARDS {
                    let p = shards_dir.join(format!("shard-{idx}.bin"));
                    if p.exists() {
                        shards.push((idx, std::fs::read(&p)?));
                    }
                }
                let blocks = fort_node::reconstruct_segment_from_shards(&rec, &shards)?;
                std::fs::write(&out, serde_json::to_vec_pretty(&blocks)?)?;
                println!(
                    "Reconstructed {} blocks ({}..={}) from {} surviving shards -> {}",
                    blocks.len(),
                    rec.start_height,
                    rec.end_height,
                    shards.len(),
                    out.display()
                );
            }
        },
        Commands::ChaosTx {
            rpc,
            chain_id,
            bulk_seed_hex,
            account_index,
            count,
            amount_per_account,
            mode,
            contract,
            target,
            payload_hex,
        } => {
            let rpc = rpc.trim_end_matches('/').to_string();
            let seed_raw = hex::decode(bulk_seed_hex.trim()).context("invalid --bulk-seed-hex")?;
            let bulk_seed: [u8; 32] = seed_raw
                .try_into()
                .map_err(|_| anyhow!("--bulk-seed-hex must be 32 bytes (64 hex chars)"))?;
            let genesis_hash = default_genesis_hash(chain_id);
            let protocol_version = resolve_rpc_protocol_version(&rpc).await;
            let mode_l = mode.to_ascii_lowercase();

            // PRIVACY-001: Sync bulk notes once and compute Merkle paths strictly client-side (zero /note-path/ probes!).
            let (local_tree, _) = sync_note_tree_bulk(&rpc).await?;
            let anchor_root = local_tree.root();

            let mut results = Vec::with_capacity(count as usize);
            for offset in 0..count {
                let idx = account_index.saturating_add(offset);
                let (spend_note, master_seed, _cm) = fort_node::FortNode::derive_bulk_genesis_account(
                    chain_id,
                    &bulk_seed,
                    idx,
                    amount_per_account,
                );
                let w = ShieldedWallet::from_master_seed(&master_seed)?;

                let merkle_path = local_tree
                    .merkle_path(idx as u64)
                    .ok_or_else(|| anyhow!("missing local Merkle path for leaf {idx}"))?;

                let mut gas_limit: u64 = 200_000;
                let mut gas_price: u128 = STANDARD_SHIELDED_GAS_PRICE;
                let mut fee: u128 = 50_000_000_000;
                let mut send_amt: u128 = 1_000_000_000_000_000; // 0.001 FORT
                let mut target_contract: Option<Address> = None;
                let mut deploy_salt: Option<[u8; 32]> = None;
                let mut payload: Vec<u8> = Vec::new();
                let mut tamper_proof = false;
                let mut do_double_spend = false;
                let mut wrong_chain_id = false;
                let mut tamper_output_cm = false;
                let mut force_attached_value = false;

                match mode_l.as_str() {
                    "transfer" => {}
                    "bad-proof" => {
                        tamper_proof = true;
                    }
                    "bad-witness" => {
                        tamper_output_cm = true;
                    }
                    "cross-network-replay" => {
                        wrong_chain_id = true;
                    }
                    "zero-gas" => {
                        gas_price = 0;
                    }
                    "under-fee" => {
                        fee = 10;
                    }
                    "double-spend" => {
                        do_double_spend = true;
                    }
                    "oversized-deploy" => {
                        gas_limit = 5_000_000;
                        fee = 400_000_000_000;
                        send_amt = 0;
                        deploy_salt = Some(random_bytes::<32>()?);
                        payload = vec![0x00u8; 70_000];
                    }
                    "malformed-wasm" => {
                        gas_limit = 5_000_000;
                        fee = 400_000_000_000;
                        send_amt = 0;
                        deploy_salt = Some(random_bytes::<32>()?);
                        payload = b"\x00asm\xde\xad\xbe\xefINVALID_WASM_PAYLOAD".to_vec();
                    }
                    "custody-unauth" => {
                        let tstr = target
                            .as_deref()
                            .ok_or_else(|| anyhow!("--mode custody-unauth requires --target <fort1...>"))?;
                        target_contract = Some(Address::from_bech32m(tstr)?);
                        // Bogus selector with non-zero attachedValue -> FIP-115 must reject reverting attachedValue > 0!
                        payload = vec![0xde, 0xad, 0xbe, 0xef];
                        gas_limit = 1_500_000;
                        fee = 800_000_000_000;
                        send_amt = 0;
                        force_attached_value = true;
                    }
                    "bad-system-tx" => {
                        // Send an invalid TxKind::System (non-zero gas_price + bad sig) to POST /system-tx
                        let kp = PqKeypair::generate(SigAlg::MlDsa65)?;
                        let sys_body = fort_node::types::SystemTxBody {
                            sender: kp.address(),
                            epoch: 1,
                            seq: 1,
                            genesis_hash: None,
                            action: fort_node::types::SystemTxAction::DeclareRecovery {
                                pc_id: [0xAB; 32],
                                epoch: 1,
                            },
                        };
                        let env = TxEnvelope {
                            body: TxBody {
                                chain_id,
                                gas_limit: 500_000,
                                gas_price: 100, // illegal: TxKind::System must have gas_price == 0
                                read_set: vec![],
                                write_set: vec![],
                                kind: TxKind::System(sys_body),
                            },
                            witness: TxWitness::PqSig {
                                sig_alg: SigAlg::MlDsa65,
                                pubkey: kp.pubkey.clone(),
                                signature: vec![0u8; 64],
                            },
                        };
                        let submit_res = http_post_json(&format!("{rpc}/system-tx"), &env).await;
                        results.push(serde_json::json!({
                            "account_index": idx,
                            "mode": mode_l,
                            "rpc": rpc,
                            "ok": submit_res.is_ok(),
                            "response": match submit_res {
                                Ok(v) => v,
                                Err(e) => serde_json::json!({ "error": e.to_string() }),
                            },
                        }));
                        continue;
                    }
                    "deploy" => {
                        let cpath = contract
                            .as_ref()
                            .ok_or_else(|| anyhow!("--mode deploy requires --contract <path>"))?;
                        let wasm = std::fs::read(cpath)?;
                        gas_limit = 5_000_000;
                        fee = 350_000_000_000u128.saturating_add((wasm.len() as u128) * 1_000_000);
                        send_amt = 0;
                        deploy_salt = Some(random_bytes::<32>()?);
                        payload = wasm;
                    }
                    "call" => {
                        let tstr = target
                            .as_deref()
                            .ok_or_else(|| anyhow!("--mode call requires --target <fort1...>"))?;
                        target_contract = Some(Address::from_bech32m(tstr)?);
                        payload = hex::decode(payload_hex.trim().trim_start_matches("0x"))?;
                        gas_limit = 2_000_000;
                        fee = 800_000_000_000;
                        send_amt = 0;
                    }
                    "init-frontrun" => {
                        let tstr = target
                            .as_deref()
                            .ok_or_else(|| anyhow!("--mode init-frontrun requires --target <fort1...>"))?;
                        target_contract = Some(Address::from_bech32m(tstr)?);
                        payload = fort_crypto::INIT_SELECTOR.to_vec();
                        gas_limit = 1_000_000;
                        fee = 800_000_000_000;
                        send_amt = 0;
                    }
                    other => anyhow::bail!("unknown --mode `{other}`"),
                }

                let attached_val: u128 = if force_attached_value { 1_000_000_000_000 } else { 0 };
                let (out_recip, enc_recip) = if send_amt > 0 {
                    let (_, dst_seed, _) = fort_node::FortNode::derive_bulk_genesis_account(
                        chain_id,
                        &bulk_seed,
                        idx.wrapping_add(1) % 250_000,
                        amount_per_account,
                    );
                    let dst_w = ShieldedWallet::from_master_seed(&dst_seed)?;
                    EncryptedNote::seal(
                        &dst_w.payment_address(),
                        send_amt,
                        NATIVE_FORT_ASSET_ID,
                        b"chaos",
                    )?
                } else {
                    EncryptedNote::seal_decoy()?
                };
                let change = amount_per_account
                    .checked_sub(send_amt.saturating_add(fee).saturating_add(attached_val))
                    .ok_or_else(|| anyhow!("insufficient genesis balance"))?;
                let (out_change, enc_change) = if change > 0 {
                    EncryptedNote::seal(&w.payment_address(), change, NATIVE_FORT_ASSET_ID, b"chg")?
                } else {
                    EncryptedNote::seal_decoy()?
                };
                let ([out0, out1], [enc0, enc1], _) = randomize_shielded_outputs(
                    (out_recip, enc_recip),
                    (out_change, enc_change),
                )?;

                let (dummy_sw, nf1) = w.dummy_spend()?;
                let nf = w.nullifier_for(&spend_note);
                let val_blinding = random_bytes::<32>()?;
                let val_cm = compute_value_commitment(attached_val, &val_blinding);
                let tag_salt = random_bytes::<32>()?;
                let caller_tag = match target_contract {
                    Some(addr) => w.derive_caller_tag(&addr, None),
                    None => w.derive_caller_tag(&Address::ZERO, Some(tag_salt)),
                };
                let derived_deploy_addr = deploy_salt.map(|salt| {
                    let mut pre = Vec::with_capacity(80);
                    pre.extend_from_slice(b"fort:contract:addr:v1:");
                    pre.extend_from_slice(&caller_tag);
                    pre.extend_from_slice(&salt);
                    Address(sha3_256(&pre))
                });

                let prove_chain_id = if wrong_chain_id { chain_id.wrapping_add(777) } else { chain_id };
                let prove_genesis = if wrong_chain_id { default_genesis_hash(prove_chain_id) } else { genesis_hash };
                let mut body = TxBody {
                    chain_id: prove_chain_id,
                    gas_limit,
                    gas_price,
                    read_set: vec![],
                    write_set: vec![],
                    kind: TxKind::Shielded(ShieldedTxBody {
                        anchor_root,
                        nullifiers: vec![nf, nf1],
                        output_commitments: vec![out0.commitment(), out1.commitment()],
                        encrypted_notes: vec![enc0, enc1],
                        attached_value_commitment: val_cm,
                        disclosed_value: if force_attached_value { Some(attached_val) } else { None },
                        has_mode_b_deposit: false,
                        fee,
                        caller_tag,
                        target_contract,
                        deploy_salt,
                        payload,
                        fee_sponsor: None,
                    }),
                };
                let pub_inputs = body
                    .shielded_public_inputs_for_protocol(prove_genesis, protocol_version)
                    .unwrap();
                let mut proof = StarkShieldedEngine::prove_for_protocol(
                    &w,
                    &[SpendWitness::real(spend_note, merkle_path), dummy_sw],
                    &[out0, out1],
                    attached_val,
                    &val_blinding,
                    if target_contract.is_some() { None } else { Some(tag_salt) },
                    &pub_inputs,
                    protocol_version,
                )?;
                if tamper_proof && !proof.stark_proof.is_empty() {
                    let mid = proof.stark_proof.len() / 2;
                    proof.stark_proof[mid] ^= 0xFF;
                }
                if tamper_output_cm {
                    if let TxKind::Shielded(ref mut s) = body.kind {
                        s.output_commitments[0][0] ^= 0x01;
                    }
                }
                if wrong_chain_id {
                    // Also test rewritten chain_id replay against target chain!
                    body.chain_id = chain_id;
                }
                let env = TxEnvelope {
                    body,
                    witness: TxWitness::Shielded(proof),
                };
                let submit_res = http_post_json(&format!("{rpc}/tx"), &env).await;
                let second_res = if do_double_spend {
                    Some(http_post_json(&format!("{rpc}/tx"), &env).await)
                } else {
                    None
                };
                results.push(serde_json::json!({
                    "account_index": idx,
                    "mode": mode_l,
                    "rpc": rpc,
                    "deployed_address": derived_deploy_addr.map(|a| a.to_bech32m()),
                    "ok": submit_res.is_ok(),
                    "response": match submit_res {
                        Ok(v) => v,
                        Err(e) => serde_json::json!({ "error": e.to_string() }),
                    },
                    "second_double_spend_rejected": second_res.map(|r| r.is_err()),
                }));
            }
            println!("{}", serde_json::to_string_pretty(&results)?);
        }
        Commands::ChaosLoad {
            rpcs,
            chain_id,
            bulk_seed_hex,
            start_index,
            count,
            amount_per_account,
            prover_workers,
            queue_capacity,
            target_tps,
            pregen_count,
            max_retries,
            track_finality,
            finality_timeout_secs,
        } => {
            let rpc_list: Vec<String> = rpcs
                .split(',')
                .map(|s| s.trim().trim_end_matches('/').to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if rpc_list.is_empty() {
                anyhow::bail!("--rpcs must list at least one RPC URL");
            }
            let seed_raw = hex::decode(bulk_seed_hex.trim()).context("invalid --bulk-seed-hex")?;
            let bulk_seed: [u8; 32] = seed_raw
                .try_into()
                .map_err(|_| anyhow!("--bulk-seed-hex must be 32 bytes (64 hex chars)"))?;
            let genesis_hash = default_genesis_hash(chain_id);
            let protocol_version = resolve_rpc_protocol_version(&rpc_list[0]).await;
            let workers = if prover_workers == 0 {
                std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4)
            } else {
                prover_workers
            };
            let q_cap = queue_capacity.max(16).max(pregen_count as usize + 16);

            // Step 1: Sync bulk notes once and compute all Merkle paths locally (ZERO /note-path/ probes, PRIVACY-001!)
            let (local_tree, _) = sync_note_tree_bulk(&rpc_list[0]).await?;
            let anchor_root = local_tree.root();
            let mut path_items: Vec<(u32, [u8; 32], fort_crypto::NoteMerklePath)> =
                Vec::with_capacity(count as usize);
            let mut proof_gen_failed: u64 = 0;
            for offset in 0..count {
                let idx = start_index.saturating_add(offset);
                if let Some(mp) = local_tree.merkle_path(idx as u64) {
                    path_items.push((idx, anchor_root, mp));
                } else {
                    proof_gen_failed += 1;
                }
            }

            // Step 2: Decoupled parallel OS prover worker pool -> bounded channel
            let (tx_ch, mut rx_ch) =
                tokio::sync::mpsc::channel::<(u32, TxEnvelope, String)>(q_cap);
            let next_pos = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let proof_ok_cnt = Arc::new(std::sync::atomic::AtomicU64::new(0));
            let proof_err_cnt = Arc::new(std::sync::atomic::AtomicU64::new(proof_gen_failed));
            let max_q_depth = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let items_arc = Arc::new(path_items);
            let prove_started = std::time::Instant::now();

            let mut prover_handles = Vec::with_capacity(workers);
            for _ in 0..workers {
                let items_c = items_arc.clone();
                let pos_c = next_pos.clone();
                let ok_c = proof_ok_cnt.clone();
                let err_c = proof_err_cnt.clone();
                let tx_c = tx_ch.clone();
                prover_handles.push(std::thread::spawn(move || {
                    let fee: u128 = 50_000_000_000;
                    let send_amt: u128 = 1_000_000_000_000_000;
                    loop {
                        let i = pos_c.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if i >= items_c.len() {
                            break;
                        }
                        let (idx, anchor_root, ref merkle_path) = items_c[i];
                        let res = (|| -> Result<(TxEnvelope, String)> {
                            let (spend_note, master_seed, _) =
                                fort_node::FortNode::derive_bulk_genesis_account(
                                    chain_id,
                                    &bulk_seed,
                                    idx,
                                    amount_per_account,
                                );
                            let w = ShieldedWallet::from_master_seed(&master_seed)?;
                            let (_, dst_seed, _) =
                                fort_node::FortNode::derive_bulk_genesis_account(
                                    chain_id,
                                    &bulk_seed,
                                    idx.wrapping_add(1) % 250_000,
                                    amount_per_account,
                                );
                            let dst_w = ShieldedWallet::from_master_seed(&dst_seed)?;
                            let (out_recip, enc_recip) = EncryptedNote::seal(
                                &dst_w.payment_address(),
                                send_amt,
                                NATIVE_FORT_ASSET_ID,
                                b"chaos2",
                            )?;
                            let change = amount_per_account
                                .checked_sub(send_amt.saturating_add(fee))
                                .ok_or_else(|| anyhow!("insufficient balance"))?;
                            let (out_change, enc_change) = EncryptedNote::seal(
                                &w.payment_address(),
                                change,
                                NATIVE_FORT_ASSET_ID,
                                b"chg",
                            )?;
                            let ([out0, out1], [enc0, enc1], _) = randomize_shielded_outputs(
                                (out_recip, enc_recip),
                                (out_change, enc_change),
                            )?;
                            let (dummy_sw, nf1) = w.dummy_spend()?;
                            let nf = w.nullifier_for(&spend_note);
                            let val_blinding = random_bytes::<32>()?;
                            let val_cm = compute_value_commitment(0, &val_blinding);
                            let tag_salt = random_bytes::<32>()?;
                            let caller_tag = w.derive_caller_tag(&Address::ZERO, Some(tag_salt));
                            let body = TxBody {
                                chain_id,
                                gas_limit: 200_000,
                                gas_price: STANDARD_SHIELDED_GAS_PRICE,
                                read_set: vec![],
                                write_set: vec![],
                                kind: TxKind::Shielded(ShieldedTxBody {
                                    anchor_root,
                                    nullifiers: vec![nf, nf1],
                                    output_commitments: vec![
                                        out0.commitment(),
                                        out1.commitment(),
                                    ],
                                    encrypted_notes: vec![enc0, enc1],
                                    attached_value_commitment: val_cm,
                                    disclosed_value: None,
                                    has_mode_b_deposit: false,
                                    fee,
                                    caller_tag,
                                    target_contract: None,
                                    deploy_salt: None,
                                    payload: Vec::new(),
                                    fee_sponsor: None,
                                }),
                            };
                            let pub_inputs = body
                                .shielded_public_inputs_for_protocol(genesis_hash, protocol_version)
                                .unwrap();
                            let proof = StarkShieldedEngine::prove_for_protocol(
                                &w,
                                &[SpendWitness::real(spend_note, merkle_path.clone()), dummy_sw],
                                &[out0, out1],
                                0,
                                &val_blinding,
                                Some(tag_salt),
                                &pub_inputs,
                                protocol_version,
                            )?;
                            let env = TxEnvelope {
                                body,
                                witness: TxWitness::Shielded(proof),
                            };
                            let tx_hash = hex::encode(env.tx_hash());
                            Ok((env, tx_hash))
                        })();
                        match res {
                            Ok((env, tx_hash)) => {
                                ok_c.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                if tx_c.blocking_send((idx, env, tx_hash)).is_err() {
                                    break;
                                }
                            }
                            Err(_) => {
                                err_c.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            }
                        }
                    }
                }));
            }
            drop(tx_ch);

            // Optional pre-generation buffer so high-TPS tiers (50/100/250 TPS) burst cleanly!
            let target_pregen = (pregen_count as usize).min(items_arc.len());
            let mut pregen_buf = Vec::with_capacity(target_pregen);
            while pregen_buf.len() < target_pregen {
                match rx_ch.recv().await {
                    Some(item) => pregen_buf.push(item),
                    None => break,
                }
            }
            let prove_pregen_secs = prove_started.elapsed().as_secs_f64();

            // Step 3: Adaptive token-bucket multi-RPC submitter with bounded retries & tx identity tracking
            let submit_started = std::time::Instant::now();
            let submitted_cnt = Arc::new(std::sync::atomic::AtomicU64::new(0));
            let transport_fail_cnt = Arc::new(std::sync::atomic::AtomicU64::new(0));
            let rpc_reject_cnt = Arc::new(std::sync::atomic::AtomicU64::new(0));
            let mempool_ok_cnt = Arc::new(std::sync::atomic::AtomicU64::new(0));
            let dup_cnt = Arc::new(std::sync::atomic::AtomicU64::new(0));
            let accepted_records: Arc<tokio::sync::Mutex<Vec<(String, std::time::Instant)>>> =
                Arc::new(tokio::sync::Mutex::new(Vec::new()));
            let submit_sem = Arc::new(tokio::sync::Semaphore::new(64));
            let mut submit_futs = Vec::new();
            let mut dispatched: u64 = 0;

            let mut pregen_iter = pregen_buf.into_iter();
            loop {
                let next_item = if let Some(item) = pregen_iter.next() {
                    Some(item)
                } else {
                    let qd = rx_ch.len();
                    max_q_depth.fetch_max(qd, std::sync::atomic::Ordering::Relaxed);
                    rx_ch.recv().await
                };
                let Some((idx, env, tx_hash)) = next_item else {
                    break;
                };
                if target_tps > 0.0 {
                    let expected_elapsed = (dispatched as f64) / target_tps;
                    let actual_elapsed = submit_started.elapsed().as_secs_f64();
                    if expected_elapsed > actual_elapsed {
                        tokio::time::sleep(Duration::from_secs_f64(
                            expected_elapsed - actual_elapsed,
                        ))
                        .await;
                    }
                }
                dispatched += 1;
                let rpcs_c = rpc_list.clone();
                let sem_c = submit_sem.clone();
                let sub_c = submitted_cnt.clone();
                let tr_c = transport_fail_cnt.clone();
                let rej_c = rpc_reject_cnt.clone();
                let ok_c = mempool_ok_cnt.clone();
                let d_c = dup_cnt.clone();
                let acc_c = accepted_records.clone();
                submit_futs.push(tokio::spawn(async move {
                    let _permit = sem_c.acquire().await.ok();
                    sub_c.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let t_sub = std::time::Instant::now();
                    let tries = max_retries.saturating_add(1).min(rpcs_c.len().max(1) * 2);
                    for attempt in 0..tries {
                        let rpc = &rpcs_c[(idx as usize + attempt) % rpcs_c.len()];
                        match http_post_json(&format!("{rpc}/tx"), &env).await {
                            Ok(_) => {
                                ok_c.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                acc_c.lock().await.push((tx_hash, t_sub));
                                return;
                            }
                            Err(e) => {
                                let msg = e.to_string();
                                if msg.contains("duplicate") || msg.contains("already in mempool") {
                                    d_c.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                    return;
                                }
                                let is_transport = msg.contains("connect")
                                    || msg.contains("Connection")
                                    || msg.contains("timed out")
                                    || msg.contains("HTTP 502")
                                    || msg.contains("HTTP 503")
                                    || msg.contains("HTTP 504")
                                    || msg.contains("HTTP 429");
                                if is_transport && attempt + 1 < tries {
                                    tokio::time::sleep(Duration::from_millis(
                                        80 * (attempt as u64 + 1),
                                    ))
                                    .await;
                                    continue;
                                }
                                if is_transport {
                                    tr_c.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                } else {
                                    rej_c.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                }
                                return;
                            }
                        }
                    }
                }));
            }
            for f in submit_futs {
                let _ = f.await;
            }
            let submit_elapsed_secs = submit_started.elapsed().as_secs_f64().max(0.001);
            for h in prover_handles {
                let _ = h.join();
            }
            let prove_total_secs = prove_started.elapsed().as_secs_f64().max(0.001);

            // Step 4: Independent finality confirmation tracking (NEVER count RPC accept as finalised!)
            let accepted_list = accepted_records.lock().await.clone();
            let mut finalised: u64 = 0;
            let mut expired_unresolved: u64 = 0;
            let mut latencies_ms: Vec<u64> = Vec::new();
            let fin_started = std::time::Instant::now();
            if track_finality && !accepted_list.is_empty() {
                let mut pending: Vec<(String, std::time::Instant)> = accepted_list;
                let deadline = std::time::Instant::now() + Duration::from_secs(finality_timeout_secs);
                let mut poll_round: usize = 0;
                while !pending.is_empty() && std::time::Instant::now() < deadline {
                    let mut still_pending = Vec::new();
                    let check_sem = Arc::new(tokio::sync::Semaphore::new(32));
                    let mut check_futs = Vec::new();
                    for (i, (txh, t_sub)) in pending.into_iter().enumerate() {
                        let rpc = rpc_list[(i + poll_round) % rpc_list.len()].clone();
                        let s = check_sem.clone();
                        check_futs.push(tokio::spawn(async move {
                            let _p = s.acquire().await.ok();
                            let ok = http_get_json(&format!("{rpc}/tx-status/{txh}"))
                                .await
                                .map(|v| {
                                    v["status"].as_str() == Some("finalized")
                                        || v["finalized"].as_bool() == Some(true)
                                        || v["block_height"].as_u64().is_some()
                                })
                                .unwrap_or(false);
                            (txh, t_sub, ok)
                        }));
                    }
                    for f in check_futs {
                        if let Ok((txh, t_sub, ok)) = f.await {
                            if ok {
                                finalised += 1;
                                latencies_ms.push(t_sub.elapsed().as_millis() as u64);
                            } else {
                                still_pending.push((txh, t_sub));
                            }
                        }
                    }
                    pending = still_pending;
                    poll_round += 1;
                    if !pending.is_empty() {
                        tokio::time::sleep(Duration::from_millis(500)).await;
                    }
                }
                expired_unresolved = pending.len() as u64;
            }
            let total_fin_secs = submit_started.elapsed().as_secs_f64().max(0.001);
            latencies_ms.sort_unstable();
            let pct = |p: f64| -> u64 {
                if latencies_ms.is_empty() {
                    0
                } else {
                    let idx = (((latencies_ms.len() - 1) as f64) * p).round() as usize;
                    latencies_ms[idx.min(latencies_ms.len() - 1)]
                }
            };
            let p_ok = proof_ok_cnt.load(std::sync::atomic::Ordering::Relaxed);
            let p_err = proof_err_cnt.load(std::sync::atomic::Ordering::Relaxed);
            let s_cnt = submitted_cnt.load(std::sync::atomic::Ordering::Relaxed);
            let m_ok = mempool_ok_cnt.load(std::sync::atomic::Ordering::Relaxed);

            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "target_tps": target_tps,
                    "prover_workers": workers,
                    "queue_capacity": q_cap,
                    "max_queue_depth": max_q_depth.load(std::sync::atomic::Ordering::Relaxed),
                    "pregen_count": target_pregen,
                    "pregen_secs": (prove_pregen_secs * 100.0).round() / 100.0,
                    "proof_gen_ok": p_ok,
                    "proof_gen_failed": p_err,
                    "proof_gen_tps": ((p_ok as f64 / prove_total_secs) * 100.0).round() / 100.0,
                    "submitted": s_cnt,
                    "submitted_tps": ((s_cnt as f64 / submit_elapsed_secs) * 100.0).round() / 100.0,
                    "transport_failed": transport_fail_cnt.load(std::sync::atomic::Ordering::Relaxed),
                    "rpc_rejected": rpc_reject_cnt.load(std::sync::atomic::Ordering::Relaxed),
                    "mempool_accepted": m_ok,
                    "mempool_accepted_tps": ((m_ok as f64 / submit_elapsed_secs) * 100.0).round() / 100.0,
                    "duplicate_submissions": dup_cnt.load(std::sync::atomic::Ordering::Relaxed),
                    "finalised": finalised,
                    "finalised_tps": ((finalised as f64 / total_fin_secs) * 100.0).round() / 100.0,
                    "expired_unresolved": expired_unresolved,
                    "finality_poll_secs": (fin_started.elapsed().as_secs_f64() * 100.0).round() / 100.0,
                    "finality_latency_ms": {
                        "p50": pct(0.50),
                        "p95": pct(0.95),
                        "p99": pct(0.99),
                        "max": latencies_ms.last().copied().unwrap_or(0),
                    },
                }))?
            );
        }
        Commands::VerifyCert {
            rpc,
            height,
            chain_id,
            genesis_hash,
            trusted_validators,
            min_quorum,
            allow_unpinned,
        } => {
            let rpc = rpc.trim_end_matches('/');
            let status = http_get_json(&format!("{rpc}/status")).await?;
            let rpc_chain_id = status["chain_id"]
                .as_u64()
                .ok_or_else(|| anyhow!("missing chain_id in /status"))?;
            let genesis_hex = status["genesis_hash"]
                .as_str()
                .ok_or_else(|| anyhow!("missing genesis_hash in /status"))?;
            let rpc_genesis_hash: [u8; 32] = hex::decode(genesis_hex.trim_start_matches("0x"))?
                .try_into()
                .map_err(|_| anyhow!("bad genesis_hash len"))?;

            // NETWORK-011: Resolve pinned validator roster & genesis hash (FAILS CLOSED if unpinned!).
            let pins = resolve_verify_cert_pins(
                chain_id,
                genesis_hash.as_deref(),
                trusted_validators.as_deref(),
                min_quorum,
                rpc_chain_id,
                rpc_genesis_hash,
                allow_unpinned,
            )?;

            let comm_val = http_get_json(&format!("{rpc}/committee"))
                .await
                .unwrap_or_else(|_| serde_json::json!({}));
            let mut rpc_weights = std::collections::HashMap::<Address, u64>::new();
            if let Some(seats) = comm_val["seats"].as_array() {
                for s in seats {
                    if let (Some(addr_s), Some(w)) = (s["validator"].as_str(), s["weight"].as_u64()) {
                        if let Ok(a) = Address::from_bech32m(addr_s) {
                            rpc_weights.insert(a, w);
                        }
                    }
                }
            }
            let cert_url = if height == 0 {
                format!("{rpc}/finality/latest")
            } else {
                format!("{rpc}/finality/at/{height}")
            };
            let cert_val = http_get_json(&cert_url).await?;
            let cert: FinalityCertificate = serde_json::from_value(
                cert_val.get("certificate").cloned().unwrap_or(cert_val),
            )?;
            let (crypto_ok, weighted_ok, signed_weight, total_weight, quorum_needed) =
                verify_certificate_against_pins(&cert, &pins, &rpc_weights);
            let ok = crypto_ok && weighted_ok;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "ok": ok,
                    "pin_source": pins.source,
                    "pinned_validators_count": pins.trusted_validators.len(),
                    "pinned_min_quorum": pins.min_quorum,
                    "crypto_verified": crypto_ok,
                    "weighted_supermajority": weighted_ok,
                    "height": cert.height,
                    "block_hash": hex::encode(cert.block_hash),
                    "protocol_version": cert.attestations.first().map(|a| a.protocol_version),
                    "signatures_count": cert.attestations.len(),
                    "signed_weight": signed_weight.to_string(),
                    "total_weight": total_weight.to_string(),
                    "quorum_weight": quorum_needed,
                }))?
            );
            if !ok {
                std::process::exit(1);
            }
        }
        Commands::Verify {
            address,
            contract,
            source,
            abi,
            layout,
            storage,
            name,
            symbol,
            description,
            init_args_hex,
            chain_id,
            fortscan_url,
            fortscan_api_key,
        } => {
            let key = fortscan_api_key
                .as_deref()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    anyhow!(
                        "missing Fortscan API key: pass --fortscan-api-key <fs_live_...> or set FORTSCAN_API_KEY"
                    )
                })?;
            let raw = std::fs::read(&contract)?;
            let vm = prevalidate_vm_for_protocol(
                DEFAULT_CLI_PROTOCOL_VERSION,
                chain_id,
                default_genesis_hash(chain_id),
            )?;
            let prepared = vm.prepare_contract(&raw)?;
            let res = fortscan::publish_verified_contract(fortscan::PublishParams {
                fortscan_url: &fortscan_url,
                api_key: key,
                chain_id,
                address: &address,
                contract_artifact_path: Some(&contract),
                component_bytes: Some(&prepared.component_bytes),
                source_path: source.as_deref(),
                abi_path: abi.as_deref(),
                layout_path: layout.as_deref(),
                circuits_path: None,
                storage_target: &storage,
                name: name.as_deref(),
                symbol: symbol.as_deref(),
                description: description.as_deref(),
                init_args_hex: init_args_hex.as_deref(),
                deploy_height: None,
                deploy_tx: None,
            })
            .await?;
            println!("{}", serde_json::to_string_pretty(&res)?);
        }
        Commands::Fortscan {
            url,
            api_key,
            chain_id,
            action,
        } => {
            let res = match action {
                FortscanCliAction::Status => fortscan::call_mcp_tool(
                    &url,
                    api_key.as_deref(),
                    "fortscan_status",
                    serde_json::json!({ "chain_id": chain_id }),
                )
                .await?,
                FortscanCliAction::Contracts { category, limit } => fortscan::call_mcp_tool(
                    &url,
                    api_key.as_deref(),
                    "fortscan_list_contracts",
                    serde_json::json!({
                        "chain_id": chain_id,
                        "category": category,
                        "limit": limit
                    }),
                )
                .await?,
                FortscanCliAction::Contract { address } => fortscan::call_mcp_tool(
                    &url,
                    api_key.as_deref(),
                    "fortscan_get_contract",
                    serde_json::json!({ "chain_id": chain_id, "address": address }),
                )
                .await?,
                FortscanCliAction::Source { address, abi_only } => fortscan::call_mcp_tool(
                    &url,
                    api_key.as_deref(),
                    "fortscan_get_verified_source",
                    serde_json::json!({
                        "chain_id": chain_id,
                        "address": address,
                        "include_files": !abi_only
                    }),
                )
                .await?,
                FortscanCliAction::Search { query } => fortscan::call_mcp_tool(
                    &url,
                    api_key.as_deref(),
                    "fortscan_search",
                    serde_json::json!({ "chain_id": chain_id, "query": query }),
                )
                .await?,
                FortscanCliAction::Mcp { tool, args } => {
                    let parsed: serde_json::Value = serde_json::from_str(&args)?;
                    if !parsed.is_object() {
                        return Err(anyhow!("--args must be a JSON object"));
                    }
                    fortscan::call_mcp_tool(&url, api_key.as_deref(), &tool, parsed).await?
                }
            };
            println!("{}", serde_json::to_string_pretty(&res)?);
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn sign_sponsored_tx_envelope(
    tx: &mut TxEnvelope,
    genesis_hash: [u8; 32],
    profile: [u8; 32],
    nonce: u64,
    max_fee: u128,
    expiry_height: u64,
    target_scope: Option<Address>,
    sponsor_kp: &PqKeypair,
) -> Result<fort_node::FeeSponsorAuth> {
    sign_sponsored_tx_envelope_for_protocol(
        tx,
        genesis_hash,
        profile,
        nonce,
        max_fee,
        expiry_height,
        target_scope,
        sponsor_kp,
        fort_node::upgrade::PROTOCOL_VERSION_V17_090,
    )
}

#[allow(clippy::too_many_arguments)]
fn sign_sponsored_tx_envelope_for_protocol(
    tx: &mut TxEnvelope,
    genesis_hash: [u8; 32],
    profile: [u8; 32],
    nonce: u64,
    max_fee: u128,
    expiry_height: u64,
    target_scope: Option<Address>,
    sponsor_kp: &PqKeypair,
    protocol_version: u32,
) -> Result<fort_node::FeeSponsorAuth> {
    if sponsor_kp.alg != SigAlg::MlDsa65 {
        return Err(anyhow!(
            "FIP-103 sponsor authorization requires ML-DSA-65, got {}",
            sponsor_kp.alg.as_str()
        ));
    }
    let chain_id = tx.body.chain_id;
    {
        let TxKind::Shielded(ref mut s) = tx.body.kind else {
            return Err(anyhow!(
                "FIP-103 fee sponsorship applies only to TxKind::Shielded transactions"
            ));
        };
        if s.fee != 0 {
            return Err(anyhow!(
                "FIP-103 single-payer invariant requires shielded tx fee == 0, got {}",
                s.fee
            ));
        }
        s.fee_sponsor = None;
    }
    let unsigned_digest = tx
        .body
        .unsigned_sponsored_body_digest_for_protocol(protocol_version)
        .ok_or_else(|| anyhow!("failed to compute unsigned FIP-103 sponsored body digest"))?;
    let auth = fort_node::FeeSponsorAuth::sign(
        chain_id,
        genesis_hash,
        profile,
        nonce,
        max_fee,
        expiry_height,
        target_scope,
        &unsigned_digest,
        sponsor_kp,
    )?;
    if !auth.verify(chain_id, genesis_hash, &unsigned_digest) {
        return Err(anyhow!("FIP-103 sponsor signature self-verification failed"));
    }
    if let TxKind::Shielded(ref mut s) = tx.body.kind {
        s.fee_sponsor = Some(auth.clone());
    }
    Ok(auth)
}

#[allow(clippy::too_many_arguments)]
fn run_fip112_emission_simulation(
    start_epoch: u64,
    total_epochs: u64,
    already_emitted: u128,
    seals_per_epoch: usize,
    proof_weight_per_seal: u64,
    storage_active: bool,
    archive_active: bool,
    bft_active: bool,
    retrieval_active: bool,
) -> Result<serde_json::Value> {
    use fort_node::economics::{
        compute_five_pillar_emission, EpochParticipation, VerifiedSealWork,
        DEFAULT_MAX_PROVER_EMISSION_PER_WEIGHT, ERA_EPOCHS, REWARDS_POOL_CAP,
    };
    const MAX_SIM_EPOCHS: u64 = ERA_EPOCHS * 20;
    if total_epochs == 0 || total_epochs > MAX_SIM_EPOCHS {
        return Err(anyhow!(
            "simulation epochs must be in 1..={MAX_SIM_EPOCHS}, got {total_epochs}"
        ));
    }
    let seals_capped = seals_per_epoch.min(256);
    let seals: Vec<VerifiedSealWork> = (0..seals_capped)
        .map(|idx| {
            let mut batch_id = [0u8; 32];
            batch_id[..8].copy_from_slice(&(idx as u64 + 1).to_le_bytes());
            let mut payout = [0u8; 32];
            payout[0] = (idx as u8).wrapping_add(1);
            VerifiedSealWork {
                batch_id,
                prover_payout: payout,
                verified_proof_weight: proof_weight_per_seal,
            }
        })
        .collect();
    let input = EpochParticipation {
        has_verified_storage_capacity: storage_active,
        has_useful_archive_bytes: archive_active,
        has_bft_consensus_attestations: bft_active,
        has_verified_retrieval_audits: retrieval_active,
        accepted_batch_seals: seals,
        max_prover_emission_per_weight: DEFAULT_MAX_PROVER_EMISSION_PER_WEIGHT,
    };

    let mut cumulative = already_emitted;
    let mut total_ceiling: u128 = 0;
    let mut total_accrued: u128 = 0;
    let mut total_unminted: u128 = 0;
    let mut p_storage: u128 = 0;
    let mut p_archive: u128 = 0;
    let mut p_proof: u128 = 0;
    let mut p_bft: u128 = 0;
    let mut p_retrieval: u128 = 0;
    let mut per_era: std::collections::BTreeMap<u64, (u64, u128, u128, u128)> =
        std::collections::BTreeMap::new();

    for offset in 0..total_epochs {
        let ep = start_epoch.saturating_add(offset);
        let b = compute_five_pillar_emission(ep, cumulative, 0, &input);
        cumulative = cumulative.saturating_add(b.total_accrued);
        total_ceiling = total_ceiling.saturating_add(b.epoch_ceiling);
        total_accrued = total_accrued.saturating_add(b.total_accrued);
        total_unminted = total_unminted.saturating_add(b.unminted_remainder);
        p_storage = p_storage.saturating_add(b.storage_capacity_share);
        p_archive = p_archive.saturating_add(b.archive_preservation_share);
        p_proof = p_proof.saturating_add(b.proof_network_share);
        p_bft = p_bft.saturating_add(b.bft_consensus_share);
        p_retrieval = p_retrieval.saturating_add(b.retrieval_audits_share);
        let era = ep / ERA_EPOCHS;
        let entry = per_era.entry(era).or_insert((0, 0, 0, 0));
        entry.0 += 1;
        entry.1 = entry.1.saturating_add(b.epoch_ceiling);
        entry.2 = entry.2.saturating_add(b.total_accrued);
        entry.3 = entry.3.saturating_add(b.unminted_remainder);
    }

    let invariants_ok = total_accrued.saturating_add(total_unminted) == total_ceiling
        && cumulative <= REWARDS_POOL_CAP
        && p_storage
            .saturating_add(p_archive)
            .saturating_add(p_proof)
            .saturating_add(p_bft)
            .saturating_add(p_retrieval)
            == total_accrued;

    let eras_json: Vec<serde_json::Value> = per_era
        .into_iter()
        .map(|(era, (cnt, ceil, acc, unm))| {
            serde_json::json!({
                "era": era,
                "epochs": cnt,
                "ceiling_units": ceil.to_string(),
                "accrued_units": acc.to_string(),
                "unminted_units": unm.to_string(),
            })
        })
        .collect();

    Ok(serde_json::json!({
        "mode": "offline_simulation",
        "spec": ["FIP-106", "FIP-110", "FIP-112"],
        "start_epoch": start_epoch,
        "epochs_simulated": total_epochs,
        "rewards_pool_cap_units": REWARDS_POOL_CAP.to_string(),
        "starting_emitted_units": already_emitted.to_string(),
        "ending_emitted_units": cumulative.to_string(),
        "remaining_headroom_units": REWARDS_POOL_CAP.saturating_sub(cumulative).to_string(),
        "total_ceiling_units": total_ceiling.to_string(),
        "total_accrued_units": total_accrued.to_string(),
        "total_unminted_units": total_unminted.to_string(),
        "pillars": {
            "storage_capacity_30pct": p_storage.to_string(),
            "archive_preservation_25pct": p_archive.to_string(),
            "proof_network_20pct": p_proof.to_string(),
            "bft_consensus_15pct": p_bft.to_string(),
            "retrieval_audits_10pct": p_retrieval.to_string(),
        },
        "eras": eras_json,
        "invariants_ok": invariants_ok,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn node_m09_write_secret_file_atomic_0600_and_refuses_overwrite_or_symlink() {
        let dir = std::env::temp_dir().join(format!(
            "fort-cli-secret-test-{}",
            hex::encode(random_bytes::<8>().unwrap())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let secret_path = dir.join("wallet.json");
        write_secret_file(&secret_path, "{\"secret\":true}").await.unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&secret_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "secret file MUST be created atomically with mode 0600");
        }
        // Refuses overwriting existing file.
        assert!(write_secret_file(&secret_path, "overwrite").await.is_err());

        // Refuses writing through symlink.
        #[cfg(unix)]
        {
            let target = dir.join("target.txt");
            let link = dir.join("link.json");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            assert!(write_secret_file(&link, "via-symlink").await.is_err());
            assert!(!target.exists());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fip103_sponsor_cli_sign_and_fip112_emission_sim_invariants() {
        let kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let target = Address([0x42; 32]);
        let genesis_hash = [0xAB; 32];
        let mut tx = TxEnvelope {
            body: TxBody {
                chain_id: 4314,
                gas_limit: 500_000,
                gas_price: 1_000_000,
                read_set: Vec::new(),
                write_set: Vec::new(),
                kind: TxKind::Shielded(ShieldedTxBody {
                    anchor_root: [0x11; 32],
                    nullifiers: Vec::new(),
                    output_commitments: Vec::new(),
                    encrypted_notes: Vec::new(),
                    attached_value_commitment: [0u8; 32],
                    disclosed_value: None,
                    has_mode_b_deposit: false,
                    fee: 0,
                    caller_tag: [0u8; 32],
                    target_contract: Some(target),
                    deploy_salt: None,
                    payload: vec![0xDE, 0xAD, 0xBE, 0xEF],
                    fee_sponsor: None,
                }),
            },
            witness: TxWitness::Shielded(fort_crypto::ShieldedProof {
                version: 3,
                stark_proof: Vec::new(),
            }),
        };

        let auth = sign_sponsored_tx_envelope(
            &mut tx,
            genesis_hash,
            [0x01; 32],
            7,
            500_000_000_000,
            100,
            Some(target),
            &kp,
        )
        .unwrap();
        assert_eq!(auth.sponsor_nonce, 7);
        assert_eq!(
            auth.sponsor_id,
            fort_node::FeeSponsorAuth::derive_sponsor_id(&kp.pubkey)
        );
        let unsigned = tx
            .body
            .unsigned_sponsored_body_digest_for_protocol(fort_node::upgrade::PROTOCOL_VERSION_V17_090)
            .unwrap();
        assert!(auth.verify(4314, genesis_hash, &unsigned));

        // Offline FIP-112 five-pillar emission simulation across 5 eras (20 years) must obey 60M FORT cap.
        let sim = run_fip112_emission_simulation(
            0,
            fort_node::economics::ERA_EPOCHS * 5,
            0,
            12,
            256,
            true,
            true,
            true,
            true,
        )
        .unwrap();
        assert_eq!(sim["invariants_ok"], serde_json::json!(true));
        assert_eq!(sim["eras"].as_array().unwrap().len(), 5);
        let ending: u128 = sim["ending_emitted_units"].as_str().unwrap().parse().unwrap();
        assert!(ending > 0 && ending <= fort_node::economics::REWARDS_POOL_CAP);
    }

    #[test]
    fn network011_verify_cert_fails_closed_unpinned_and_rejects_self_signed_rogue_committee() {
        let gh_unknown = default_genesis_hash(99999);
        // 1. Unknown chain without explicit --trusted-validators + --genesis-hash MUST fail closed!
        assert!(resolve_verify_cert_pins(None, None, None, None, 99999, gh_unknown, false).is_err());

        // 2. Built-in Chain 4314 pin rejects a forged genesis hash from a malicious RPC!
        assert!(
            resolve_verify_cert_pins(None, None, None, None, 4314, [0xEE; 32], false).is_err()
        );
        let built_in = resolve_verify_cert_pins(
            None,
            None,
            None,
            None,
            4314,
            PINNED_MARANAIA_4314_GENESIS_HASH,
            false,
        )
        .unwrap();
        assert_eq!(built_in.trusted_validators.len(), 4);
        assert_eq!(built_in.min_quorum, 3);

        // 3. Explicit pin rejects a rogue self-signed certificate even when the malicious RPC's
        //    /committee response lists the attacker as weight 100!
        let v1 = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let v2 = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let v3 = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let v4 = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let rogue = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let roster_csv = [v1.address(), v2.address(), v3.address(), v4.address()]
            .iter()
            .map(|a| a.to_bech32m())
            .collect::<Vec<_>>()
            .join(",");
        let gh_hex = hex::encode(gh_unknown);
        let pins = resolve_verify_cert_pins(
            Some(99999),
            Some(&gh_hex),
            Some(&roster_csv),
            None,
            99999,
            gh_unknown,
            false,
        )
        .unwrap();
        assert_eq!(pins.min_quorum, 3);

        let roots = fort_state::StateRoots::default();
        let mk_ckpt = |kp: &PqKeypair| {
            fort_node::StateCheckpoint {
                chain_id: 99999,
                genesis_hash: gh_unknown,
                protocol_version: 14,
                height: 42,
                timestamp_ms: 1_700_000_000_000,
                block_hash: [0xAB; 32],
                roots,
                manifest_hash: [0xCD; 32],
                validator: kp.address(),
                sig_alg: SigAlg::MlDsa65,
                pubkey: kp.pubkey.clone(),
                signature: Vec::new(),
            }
            .sign(kp)
            .unwrap()
        };

        let rogue_cert = FinalityCertificate {
            chain_id: 99999,
            genesis_hash: gh_unknown,
            height: 42,
            block_hash: [0xAB; 32],
            roots,
            manifest_hash: [0xCD; 32],
            attestations: vec![mk_ckpt(&rogue)],
        };
        let mut rogue_rpc_weights = std::collections::HashMap::new();
        rogue_rpc_weights.insert(rogue.address(), 100);
        let (crypto_ok, weighted_ok, _, _, _) =
            verify_certificate_against_pins(&rogue_cert, &pins, &rogue_rpc_weights);
        assert!(
            !(crypto_ok && weighted_ok),
            "NETWORK-011: rogue self-signed cert MUST fail against pinned roster"
        );

        // 4. Genuine 3-of-4 certificate from pinned roster passes!
        let honest_cert = FinalityCertificate {
            chain_id: 99999,
            genesis_hash: gh_unknown,
            height: 42,
            block_hash: [0xAB; 32],
            roots,
            manifest_hash: [0xCD; 32],
            attestations: vec![mk_ckpt(&v1), mk_ckpt(&v2), mk_ckpt(&v3)],
        };
        let (crypto_ok2, weighted_ok2, signed_w, total_w, _) =
            verify_certificate_against_pins(&honest_cert, &pins, &std::collections::HashMap::new());
        assert!(crypto_ok2 && weighted_ok2);
        assert_eq!(signed_w, 3);
        assert_eq!(total_w, 4);

        // 5. NETWORK-011: Forged signature on a pinned validator attestation MUST NOT accrue signed_weight!
        let mut forged_att = mk_ckpt(&v1);
        forged_att.signature[0] ^= 0xFF;
        let forged_cert = FinalityCertificate {
            chain_id: 99999,
            genesis_hash: gh_unknown,
            height: 42,
            block_hash: [0xAB; 32],
            roots,
            manifest_hash: [0xCD; 32],
            attestations: vec![forged_att],
        };
        let (f_crypto, f_weighted, f_signed_w, _, _) =
            verify_certificate_against_pins(&forged_cert, &pins, &std::collections::HashMap::new());
        assert!(!f_crypto && !f_weighted);
        assert_eq!(
            f_signed_w, 0,
            "NETWORK-011: unverified attestation MUST contribute 0 signed_weight"
        );

        // 6. NETWORK-011: Untrusted RPC weight inflation (v1: 1000) MUST be ignored for pinned rosters!
        let single_honest = FinalityCertificate {
            chain_id: 99999,
            genesis_hash: gh_unknown,
            height: 42,
            block_hash: [0xAB; 32],
            roots,
            manifest_hash: [0xCD; 32],
            attestations: vec![mk_ckpt(&v1)],
        };
        let mut inflated_rpc_weights = std::collections::HashMap::new();
        inflated_rpc_weights.insert(v1.address(), 1000);
        let (i_crypto, i_weighted, i_signed_w, i_total_w, _) =
            verify_certificate_against_pins(&single_honest, &pins, &inflated_rpc_weights);
        assert!(!i_crypto && !i_weighted);
        assert_eq!(i_signed_w, 1);
        assert_eq!(i_total_w, 4);
    }

    #[test]
    fn monetary006_mainnet_4134_requires_explicit_vesting_genesis_ms() {
        // Mainnet 4134 MUST fail closed if no explicit --vesting-genesis-ms / FORT_VESTING_GENESIS_MS is provided!
        let err = resolve_effective_vesting_genesis_ms(fort_node::MAINNET_CHAIN_ID, None)
            .expect_err("MONETARY-006: Mainnet 4134 without explicit vesting_genesis_ms must fail closed");
        assert!(err.to_string().contains("MONETARY-006"));
        // Zero timestamp also rejected.
        assert!(resolve_effective_vesting_genesis_ms(fort_node::MAINNET_CHAIN_ID, Some(0)).is_err());
        // Explicit Mainnet timestamp succeeds.
        assert_eq!(
            resolve_effective_vesting_genesis_ms(fort_node::MAINNET_CHAIN_ID, Some(1_800_000_000_000))
                .unwrap(),
            1_800_000_000_000
        );
        // Maranaia 4314 uses its canonical default when omitted.
        assert_eq!(
            resolve_effective_vesting_genesis_ms(fort_state::treasury::MARANAIA_CHAIN_ID, None)
                .unwrap(),
            fort_state::treasury::DEFAULT_MARANAIA_VESTING_GENESIS_MS
        );
    }

    #[test]
    fn consensus008_rejects_seals_tier_override_on_canonical_4134_and_4314() {
        // Canonical Mainnet (4134) & Maranaia (4314) MUST reject FORT_PROTOCOL_V14_SEALS_TIER env override!
        assert!(
            resolve_protocol_schedule(fort_node::MAINNET_CHAIN_ID, true, false, false, false, false, true, false, Some("64"))
                .unwrap_err()
                .to_string()
                .contains("CONSENSUS-008")
        );
        assert!(
            resolve_protocol_schedule(fort_state::treasury::MARANAIA_CHAIN_ID, true, false, false, false, false, true, false, Some("16"))
                .unwrap_err()
                .to_string()
                .contains("CONSENSUS-008")
        );
        // Without override, canonical chains resolve cleanly.
        assert!(
            resolve_protocol_schedule(fort_node::MAINNET_CHAIN_ID, true, false, false, false, false, true, false, None).is_ok()
        );
        assert!(
            resolve_protocol_schedule(fort_state::treasury::MARANAIA_CHAIN_ID, true, false, false, false, false, true, false, None)
                .is_ok()
        );
        // Non-canonical dev/chaos chain 431404 MAY pass the flag cleanly (clamped by protocol params).
        let dev_sched =
            resolve_protocol_schedule(431404, true, false, false, false, false, true, false, Some("64")).unwrap();
        assert_eq!(dev_sched.base.protocol_version, 14);
        assert!(dev_sched.base.effective_max_batch_seals() >= 1);
        let v15_sched =
            resolve_protocol_schedule(431404, false, true, false, false, false, true, true, None).unwrap();
        assert_eq!(v15_sched.base.protocol_version, 15);
        assert!(v15_sched.base.allow_deferred_execution);
        let v16_sched =
            resolve_protocol_schedule(fort_state::treasury::MARANAIA_CHAIN_ID, false, false, true, false, false, true, false, None).unwrap();
        assert_eq!(v16_sched.base.protocol_version, 16);
        assert!(v16_sched.base.allow_deferred_execution);
        let v17_sched =
            resolve_protocol_schedule(fort_state::treasury::MARANAIA_CHAIN_ID, false, false, false, true, false, true, false, None).unwrap();
        assert_eq!(v17_sched.base.protocol_version, 17);
        assert!(v17_sched.base.allow_deferred_execution);
        let v18_sched =
            resolve_protocol_schedule(fort_state::treasury::MARANAIA_CHAIN_ID, false, false, false, false, true, true, false, None).unwrap();
        assert_eq!(v18_sched.base.protocol_version, 18);
        assert_eq!(v18_sched.base.max_deploy_code_bytes(), 131_072);
    }

    #[test]
    fn privacy004_wallet_and_key_loader_rejects_permissive_mode_and_symlinks() {
        let dir = std::env::temp_dir().join(format!(
            "fort-priv004-test-{}",
            hex::encode(random_bytes::<8>().unwrap())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let w = ShieldedWallet::generate().unwrap();
        let p = dir.join("wallet.json");
        std::fs::write(&p, serde_json::to_string_pretty(&w).unwrap()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(load_secret_json_file::<ShieldedWallet>(&p, "wallet file").is_err());
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
            let loaded: ShieldedWallet = load_secret_json_file(&p, "wallet file").unwrap();
            assert_eq!(loaded.spend_key, w.spend_key);

            let link = dir.join("wallet.link.json");
            std::os::unix::fs::symlink(&p, &link).unwrap();
            assert!(load_secret_json_file::<ShieldedWallet>(&link, "wallet file").is_err());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pq002_prover_payout_rejects_forts3_and_accepts_fort1_and_deploy_init_calldata_file_flag() {
        let w = ShieldedWallet::generate().unwrap();
        let f3 = w.payment_address().to_forts3().unwrap();
        // `PQ-002`: Shielded `forts3:` spend_pk CANNOT claim prover escrow via ML-DSA-65 `ClaimProverEscrow`!
        let err = parse_prover_payout(&f3).unwrap_err();
        assert!(
            err.to_string().contains("PQ-002") && err.to_string().contains("fort1"),
            "expected actionable PQ-002 error rejecting forts3:, got: {err}"
        );
        // `fort1...` ML-DSA-65 address and 64-char hex provider ID MUST be accepted!
        let kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let addr = Address::from_pubkey(&kp.pubkey);
        assert_eq!(parse_prover_payout(&addr.to_bech32m()).unwrap(), addr.0);
        assert_eq!(parse_prover_payout(&hex::encode(addr.0)).unwrap(), addr.0);
        assert!(parse_prover_payout(&hex::encode([0u8; 32])).is_err());
        std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(|| {
                let parsed = Cli::try_parse_from([
                    "fort",
                    "deploy",
                    "--wallet",
                    "/tmp/w.json",
                    "--contract",
                    "/tmp/c.wasm",
                    "--leaf-index",
                    "0",
                    "--init-calldata-file",
                    "/tmp/init.bin",
                ])
                .unwrap();
                match parsed.command {
                    Commands::Deploy { init_calldata_file, .. } => {
                        assert_eq!(init_calldata_file.unwrap(), PathBuf::from("/tmp/init.bin"));
                    }
                    _ => panic!("expected Commands::Deploy"),
                }
            })
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    fn pq009_cli_defaults_to_v1_outbound_and_accepts_both_v2_and_v1_inbound() {
        // Clap's full `Cli` parser frame can exceed Rust's 2 MiB default test-thread stack in debug builds.
        let note_v2 = std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(|| {
                let parsed = Cli::try_parse_from([
                    "fort",
                    "shielded-send",
                    "--wallet",
                    "/tmp/w.json",
                    "--to-address",
                    "forts2:dummy",
                    "--leaf-index",
                    "0",
                    "--amount",
                    "1000",
                ])
                .unwrap();
                let Commands::ShieldedSend { note_v2, .. } = parsed.command else {
                    panic!("expected ShieldedSend");
                };
                note_v2
            })
            .unwrap()
            .join()
            .unwrap();
        assert!(
            !note_v2,
            "PQ-009: outbound CLI sends MUST default to v1 (note_v2=false) for libfortitude/Honeypot wallet compatibility"
        );

        let recip = ShieldedWallet::generate().unwrap();
        let forts3 = recip.payment_address().to_forts3().unwrap();
        // Default outbound (use_v2=false) MUST be openable by standard ShieldedWallet::try_open_note!
        let (n_default, e_default) =
            seal_recipient_input(&forts3, 4314, 55_000, NATIVE_FORT_ASSET_ID, b"compat", false)
                .unwrap();
        assert_eq!(
            recip.try_open_note(&n_default.commitment(), &e_default),
            Some(n_default.clone())
        );
        assert_eq!(
            open_note_compat(&recip, 4314, &n_default.commitment(), &e_default),
            Some(n_default)
        );
        // Explicit --note-v2 (use_v2=true) opens via open_note_compat on matching chain_id!
        let (n_v2, e_v2) =
            seal_recipient_input(&forts3, 4314, 77_000, NATIVE_FORT_ASSET_ID, b"v2", true)
                .unwrap();
        assert_eq!(
            open_note_compat(&recip, 4314, &n_v2.commitment(), &e_v2),
            Some(n_v2)
        );
    }

    #[test]
    fn consensus006_genesis_file_derives_canonical_hash_and_rejects_chain_mismatch() {
        let dir = std::env::temp_dir().join(format!(
            "fort-genesis-doc-test-{}",
            hex::encode(random_bytes::<8>().unwrap())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let doc1 = fort_node::types::GenesisDocument {
            chain_id: 4314,
            genesis_nonce: [0x11; 32],
            initial_validators: vec![kp.address()],
            initial_protocol_version: 14,
            vesting_genesis_ms: 1_776_729_600_000,
            allocations_root: [0x22; 32],
        };
        let mut doc2 = doc1.clone();
        doc2.genesis_nonce = [0x99; 32];
        let p1 = dir.join("genesis1.json");
        let p2 = dir.join("genesis2.json");
        std::fs::write(&p1, serde_json::to_string_pretty(&doc1).unwrap()).unwrap();
        std::fs::write(&p2, serde_json::to_string_pretty(&doc2).unwrap()).unwrap();

        let (h_default, none_doc) = resolve_node_genesis_hash(4314, None).unwrap();
        assert_eq!(h_default, default_genesis_hash(4314));
        assert!(none_doc.is_none());

        let (h1, loaded1) = resolve_node_genesis_hash(4314, Some(&p1)).unwrap();
        let (h2, _) = resolve_node_genesis_hash(4314, Some(&p2)).unwrap();
        assert_eq!(h1, doc1.canonical_hash());
        assert_eq!(h2, doc2.canonical_hash());
        assert_ne!(h1, h2, "CONSENSUS-006: custom genesis_nonce MUST change genesis_hash");
        assert_ne!(h1, h_default);
        assert_eq!(loaded1.unwrap().initial_validators, vec![kp.address()]);

        // Chain ID mismatch and Mainnet without explicit --genesis-file MUST fail closed.
        assert!(resolve_node_genesis_hash(4134, Some(&p1)).is_err());
        assert!(
            resolve_node_genesis_hash(4134, None).is_err(),
            "CONSENSUS-006: Mainnet 4134 MUST refuse legacy default_genesis_hash without --genesis-file"
        );
        // Zero genesis_nonce MUST fail closed.
        let zero_doc = fort_node::types::GenesisDocument::new(
            4314,
            [0u8; 32],
            vec![kp.address()],
            17,
            fort_state::treasury::DEFAULT_MARANAIA_VESTING_GENESIS_MS,
            [0x11u8; 32],
        );
        let p_zero = dir.join("genesis_zero.json");
        std::fs::write(&p_zero, serde_json::to_string_pretty(&zero_doc).unwrap()).unwrap();
        assert!(resolve_node_genesis_hash(4314, Some(&p_zero)).is_err());

        // Committed Maranaia v0.9.4 GenesisDocument MUST resolve to a unique non-legacy genesis_hash!
        let v094_genesis = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../deploy/genesis/maranaia-v0.9.4.json");
        let (h_v094, doc_v094) = resolve_node_genesis_hash(4314, Some(&v094_genesis)).unwrap();
        assert_ne!(h_v094, default_genesis_hash(4314));
        let doc_v094 = doc_v094.unwrap();
        assert_eq!(doc_v094.initial_validators.len(), 4);
        assert_eq!(doc_v094.initial_protocol_version, 17);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pq010_proposer_shielded_wallet_uses_domain_separated_kdf() {
        let seed = [0x44u8; 32];
        let proposer_v2 = derive_proposer_shielded_wallet(&seed, false).unwrap();
        let proposer_legacy = derive_proposer_shielded_wallet(&seed, true).unwrap();
        let faucet_v2 = fort_node::faucet::faucet_wallet_from_seed(&seed).unwrap();
        assert_ne!(proposer_v2.spend_key, proposer_legacy.spend_key);
        assert_ne!(proposer_v2.spend_key, faucet_v2.spend_key);
        assert_eq!(
            proposer_legacy.spend_key,
            ShieldedWallet::from_master_seed(&seed).unwrap().spend_key
        );
    }

    #[test]
    fn storage012_late_bound_history_tier_binds_provider_for_compact_blocks() {
        use fort_state::provider::HistoryTier;
        let tier = LateBoundHistoryTier::new(4314, None).unwrap();
        assert_eq!(tier.id(), "packed-v1/4314");
        let mem: Arc<dyn StateProvider> = Arc::new(MemoryStateProvider::new());
        tier.bind_provider(mem).unwrap();
        assert!(tier.bound.get().is_some());
    }

    #[test]
    fn fir1_call_contract_component_prepares_under_v13_to_v17_and_rejects_v12() {
        let base_vm = FortVm::with_defaults()
            .unwrap()
            .with_chain_context(4314, default_genesis_hash(4314));
        let wat = r#"
        (component
          (import "solid:chain-ctx/context@0.1.0"
            (instance $ctx
              (export "call-contract"
                (func (param "target" (list u8)) (param "payload" (list u8)) (param "value" (list u8)) (result (result (list u8) (error string))))
              )
            )
          )
          (alias export $ctx "call-contract" (func $cc))
          (core module $mem_mod
            (memory (export "memory") 20 32)
            (global $bump (mut i32) (i32.const 65536))
            (func (export "cabi_realloc") (param i32 i32 i32 i32) (result i32)
              (local $ptr i32)
              (local.set $ptr (global.get $bump))
              (global.set $bump (i32.add (local.get $ptr) (local.get 3)))
              (local.get $ptr)
            )
          )
          (core instance $mem_inst (instantiate $mem_mod))
          (alias core export $mem_inst "memory" (core memory $mem))
          (alias core export $mem_inst "cabi_realloc" (core func $realloc))
          (core func $c_cc (canon lower (func $cc) (memory $mem) (realloc $realloc)))
          (core module $logic
            (import "env" "memory" (memory 20 32))
            (import "host" "call-contract" (func $call_contract (param i32 i32 i32 i32 i32 i32 i32)))
            (func (export "execute") (param i32 i32) (result i32)
              (i32.store (i32.const 4096) (i32.const 0))
              (i32.store (i32.const 4100) (i32.const 0))
              (i32.store (i32.const 4104) (i32.const 0))
              (i32.const 4096)
            )
          )
          (core instance $logic_inst (instantiate $logic
            (with "env" (instance (export "memory" (memory $mem))))
            (with "host" (instance (export "call-contract" (func $c_cc))))
          ))
          (func $exec (param "payload" (list u8)) (result (result (list u8) (error string)))
            (canon lift (core func $logic_inst "execute") (memory $mem) (realloc $realloc))
          )
          (export "execute" (func $exec))
        )"#;

        assert!(
            base_vm.prepare_contract(wat.as_bytes()).is_err(),
            "unversioned base VM (protocol=0) must reject solid:chain-ctx/context@0.1.0 call-contract"
        );
        assert!(
            base_vm.for_protocol(12).prepare_contract(wat.as_bytes()).is_err(),
            "protocol=12 VM must reject V13+ call-contract import"
        );
        for pv in [13u32, 16, 17] {
            base_vm
                .for_protocol(pv)
                .prepare_contract(wat.as_bytes())
                .unwrap_or_else(|e| panic!("protocol={pv} must prepare call-contract component: {e}"));
        }

        let fir1_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../examples/fir1-token/target/wasm32-wasip2/release/fir1_token.wasm");
        if fir1_path.is_file() {
            let fir1_raw = std::fs::read(&fir1_path).unwrap();
            assert!(base_vm.prepare_contract(&fir1_raw).is_err());
            base_vm
                .for_protocol(16)
                .prepare_contract(&fir1_raw)
                .expect("fir1_token.wasm must prepare cleanly on protocol=16");
        }
    }

    #[test]
    fn live005_fip117_deferred_contract_prevalidates_under_v15_to_v17_and_rejects_v13() {
        let wat = r#"
        (component
          (import "solid:chain-ctx/deferred@0.1.0"
            (instance $def
              (export "in-deferred-context" (func (result bool)))
              (export "enter-deferred-opcode" (func (param "opcode" u32) (result bool)))
              (export "deferred"
                (func
                  (param "timestamp" u64)
                  (param "guard-opcode" (option u32))
                  (param "body-opcode" u32)
                  (param "parameters" (list u8))
                  (param "gas-limit" u64)
                  (result (result (list u8) (error string)))
                )
              )
            )
          )
          (alias export $def "in-deferred-context" (func $in_def))
          (alias export $def "enter-deferred-opcode" (func $enter_op))
          (alias export $def "deferred" (func $defer_fn))
          (core module $mem_mod
            (memory (export "memory") 20 32)
            (global $bump (mut i32) (i32.const 65536))
            (func (export "cabi_realloc") (param i32 i32 i32 i32) (result i32)
              (local $ptr i32)
              (local.set $ptr (global.get $bump))
              (global.set $bump (i32.add (local.get $ptr) (local.get 3)))
              (local.get $ptr)
            )
          )
          (core instance $mem_inst (instantiate $mem_mod))
          (alias core export $mem_inst "memory" (core memory $mem))
          (alias core export $mem_inst "cabi_realloc" (core func $realloc))
          (core func $c_in_def (canon lower (func $in_def)))
          (core func $c_enter_op (canon lower (func $enter_op)))
          (core func $c_defer (canon lower (func $defer_fn) (memory $mem) (realloc $realloc)))
          (core module $logic
            (import "env" "memory" (memory 20 32))
            (import "host" "in-deferred-context" (func $in_deferred_context (result i32)))
            (import "host" "enter-deferred-opcode" (func $enter_deferred_opcode (param i32) (result i32)))
            (import "host" "deferred" (func $deferred (param i64 i32 i32 i32 i32 i32 i64 i32)))
            (func (export "execute") (param i32 i32) (result i32)
              (drop (call $in_deferred_context))
              (drop (call $enter_deferred_opcode (i32.const 1)))
              (i32.store (i32.const 4096) (i32.const 0))
              (i32.store (i32.const 4100) (i32.const 0))
              (i32.store (i32.const 4104) (i32.const 0))
              (i32.const 4096)
            )
          )
          (core instance $logic_inst (instantiate $logic
            (with "env" (instance (export "memory" (memory $mem))))
            (with "host" (instance
              (export "in-deferred-context" (func $c_in_def))
              (export "enter-deferred-opcode" (func $c_enter_op))
              (export "deferred" (func $c_defer))
            ))
          ))
          (func $exec (param "payload" (list u8)) (result (result (list u8) (error string)))
            (canon lift (core func $logic_inst "execute") (memory $mem) (realloc $realloc))
          )
          (export "execute" (func $exec))
        )"#;

        let gh = default_genesis_hash(4314);
        for old_pv in [13u32, 14] {
            let vm_old = prevalidate_vm_for_protocol(old_pv, 4314, gh).unwrap();
            assert!(
                vm_old.prepare_contract(wat.as_bytes()).is_err(),
                "protocol={old_pv} must reject FIP-117 deferred@0.1.0 imports"
            );
        }
        for pv in [15u32, 16, DEFAULT_CLI_PROTOCOL_VERSION] {
            let vm = prevalidate_vm_for_protocol(pv, 4314, gh).unwrap();
            vm.prepare_contract(wat.as_bytes()).unwrap_or_else(|e| {
                panic!("protocol={pv} must link solid:chain-ctx/deferred@0.1.0 cleanly: {e}")
            });
        }
    }

    #[test]
    fn live006_deploy_default_init_fee_meets_fip100_call_fee_floor() {
        let (init_gas_limit, init_fee) = std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(|| {
                let parsed = Cli::try_parse_from([
                    "fort",
                    "deploy",
                    "--wallet",
                    "/tmp/w.json",
                    "--contract",
                    "/tmp/c.wasm",
                    "--leaf-index",
                    "0",
                    "--creator-init",
                ])
                .unwrap();
                match parsed.command {
                    Commands::Deploy {
                        init_gas_limit,
                        init_fee,
                        ..
                    } => (init_gas_limit, init_fee),
                    _ => panic!("expected Commands::Deploy"),
                }
            })
            .unwrap()
            .join()
            .unwrap();

        let fip100_floor = fort_node::economics::fixed_base_fee(
            fort_node::economics::Operation::ContractCall {
                fuel_limit: init_gas_limit,
            },
        )
        .unwrap();
        assert_eq!(init_gas_limit, 5_000_000);
        assert_eq!(fip100_floor, 5_000_000_000_000);
        assert_eq!(init_fee, fip100_floor);
        assert!(
            init_fee >= (init_gas_limit as u128) * STANDARD_SHIELDED_GAS_PRICE,
            "default --init-fee must also satisfy legacy gas_limit * gas_price floor"
        );
    }

    #[test]
    fn qs2_qs5_cli_default_fees_and_payload_file_hex_or_raw_bytes() {
        let (send_fee, deploy_fee, call_fee) = std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(|| {
                let s = Cli::try_parse_from([
                    "fort",
                    "shielded-send",
                    "--wallet",
                    "/tmp/w.json",
                    "--to-address",
                    "forts3:dummy",
                    "--leaf-index",
                    "0",
                    "--amount",
                    "1",
                ])
                .unwrap();
                let d = Cli::try_parse_from([
                    "fort",
                    "deploy",
                    "--wallet",
                    "/tmp/w.json",
                    "--contract",
                    "/tmp/c.solid",
                    "--leaf-index",
                    "0",
                ])
                .unwrap();
                let c = Cli::try_parse_from([
                    "fort",
                    "call",
                    "--wallet",
                    "/tmp/w.json",
                    "--contract",
                    "fort1dummy",
                    "--leaf-index",
                    "0",
                ])
                .unwrap();
                let sf = match s.command {
                    Commands::ShieldedSend { fee, .. } => fee,
                    _ => unreachable!(),
                };
                let df = match d.command {
                    Commands::Deploy { fee, .. } => fee,
                    _ => unreachable!(),
                };
                let cf = match c.command {
                    Commands::Call { fee, .. } => fee,
                    _ => unreachable!(),
                };
                (sf, df, cf)
            })
            .unwrap()
            .join()
            .unwrap();
        assert_eq!(send_fee, fort_node::economics::TRANSFER);
        assert!(deploy_fee.is_none(), "deploy fee computes dynamic FIP-100 floor when omitted");
        assert!(call_fee.is_none(), "call fee computes dynamic FIP-100 floor when omitted");

        let dir = std::env::temp_dir().join(format!(
            "fort-cli-payload-{}",
            hex::encode(random_bytes::<8>().unwrap())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        // Raw binary .bin file stays raw bytes
        let bin_p = dir.join("call.bin");
        let raw_bytes = vec![0x94, 0xf4, 0x1d, 0x7f, 0x01, 0x02];
        std::fs::write(&bin_p, &raw_bytes).unwrap();
        assert_eq!(load_calldata_payload_file(&bin_p).unwrap(), raw_bytes);

        // 0x-prefixed hex text file is automatically decoded (QS-5)
        let hex0x_p = dir.join("call.txt");
        std::fs::write(&hex0x_p, "0x94f41d7f0102\n").unwrap();
        assert_eq!(load_calldata_payload_file(&hex0x_p).unwrap(), raw_bytes);

        // Plain hex text in a .hex file is automatically decoded (QS-5)
        let hex_p = dir.join("call.hex");
        std::fs::write(&hex_p, "94f41d7f0102\n").unwrap();
        assert_eq!(load_calldata_payload_file(&hex_p).unwrap(), raw_bytes);

        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Reads `--payload-file` accepting raw binary `.bin` files as well as `0x`-prefixed hex text
/// or `.hex` files (`QS-5`).
fn load_calldata_payload_file(path: &std::path::Path) -> Result<Vec<u8>> {
    let raw = std::fs::read(path)
        .with_context(|| format!("failed to read --payload-file {}", path.display()))?;
    if let Ok(txt) = std::str::from_utf8(&raw) {
        let trimmed = txt.trim();
        if let Some(hex_str) = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
        {
            if !hex_str.is_empty()
                && hex_str.len() % 2 == 0
                && hex_str.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return hex::decode(hex_str)
                    .with_context(|| format!("invalid hex in --payload-file {}", path.display()));
            }
        }
        let is_hex_ext = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("hex"));
        if is_hex_ext
            && !trimmed.is_empty()
            && trimmed.len() % 2 == 0
            && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return hex::decode(trimmed)
                .with_context(|| format!("invalid hex in --payload-file {}", path.display()));
        }
    }
    Ok(raw)
}
