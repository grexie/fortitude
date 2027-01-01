use crate::archive::{BlockArchiver, NoopArchiver};
use crate::bft::{
    active_bft_committee, compute_committee_root, compute_evidence_root, deterministic_proposer,
    BftVoteType, EquivocationEvidence, QuorumCertificate,
};
use crate::fee::LocalFeeMarket;
use crate::scheduler::{
    current_consensus_epoch, execute_block_staged_with_committee,
    execute_block_staged_with_seals, parallel_pre_verify_full_for_protocol,
    required_shielded_base_fee, required_shielded_base_fee_with_hotspot_for_protocol,
    BlockExecutionOutput, ProposerTipPolicy,
};
use crate::sync::{DeltaSyncBundle, FinalityCertificate, StateCheckpoint, StateSyncBundle};
use crate::types::{
    compute_list_root, default_genesis_hash, Block, BlockHeader, TxEnvelope, TxKind, TxReceipt,
    DEFAULT_CHAIN_ID, MAX_TX_GAS, MAX_TX_SERIALIZED_BYTES,
};
use crate::upgrade::{
    effective_quorum_threshold, ProtocolParams, ProtocolSchedule, SignedReadinessVote,
    PROTOCOL_VERSION_V10_BFT,
};
use anyhow::{anyhow, bail, ensure, Result};
use fort_crypto::{
    Address, EncryptedNote, NoteMerklePath, PqKeypair, ShieldedNote, ShieldedPaymentAddress,
    SigAlg, NATIVE_FORT_ASSET_ID,
};
use fort_state::{
    AccessScope, Account, BftLockState, BlockOverlay, ChainMeta, FullStateSnapshot,
    ShieldedNoteRecord, StateProvider, StateRoots, StateWriteBatch,
};
use fort_vm::{ChainCallContext, FortVm, VmStatus};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::oneshot;

/// Default hard byte budget for the in-memory mempool (32 MiB — fits safely in 512 MiB Fargate tasks, `[P1-13]`).
pub const DEFAULT_MAX_MEMPOOL_BYTES: usize = 32 * 1024 * 1024;

/// Structured per-root signer continuity and build attestation summary (`[A01]`).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SignerStatusSummary {
    pub validator: String,
    pub durable_signer: bool,
    pub lock_fenced: bool,
    pub fencing_token: Option<u64>,
    pub lease_holder_id: Option<String>,
    pub signer_initialized: bool,
    pub signed_count: usize,
    pub highest_signed_height: Option<u64>,
    pub highest_signed_block_hash: Option<String>,
    pub build_version: String,
    pub build_git_sha: Option<String>,
    pub image_digest: Option<String>,
}

/// Explicit per-pool admin/issuer caller tags for Block-0 Grexie pools (`[CRITICAL-2]`).
/// Used by synthetic testnets (Maranaia `4314` tests) so test wallets can supply contract-scoped
/// tags without ever copying `initial_authority_tag` across pools. Mainnet `4134` strictly
/// enforces its pinned Grexie Treasury defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GenesisPoolAdminTags {
    pub advisory: [u8; 32],
    pub investor: [u8; 32],
    pub liquidity: [u8; 32],
}

/// Optional V18 (`v0.9.5`) genesis authority overrides for synthetic Maranaia (`4314`) tests
/// (Mainnet `4134` unconditionally enforces pinned Grexie operational tags).
#[derive(Debug, Clone)]
pub struct GenesisV18AuthorityConfig {
    pub registry_op_tag: [u8; 32],
    pub bounty_op_tag: [u8; 32],
    pub bounty_backend_pubkey: Vec<u8>,
    pub recovery_threshold: u8,
    pub recovery_pubkeys: Vec<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct NodeConfig {
    pub chain_id: u64,
    /// Deterministic genesis hash bound into shielded proofs & P2P handshakes (`[H-04]`, `[L-02]`).
    pub genesis_hash: [u8; 32],
    /// Target PoA/leader block slot interval (250ms–500ms).
    pub slot_interval: Duration,
    pub max_txs_per_block: usize,
    /// Hard block gas budget protecting sub-second 250–500ms slot liveness (`[N-02]`).
    pub max_block_gas: u64,
    /// Hard mempool entry cap preventing memory-exhaustion DoS (`[H-05]`).
    pub max_mempool_txs: usize,
    /// Hard measured mempool byte cap preventing OOM under large ML-DSA-65 envelopes (`[P1-13]`).
    pub max_mempool_bytes: usize,
    /// Bounded in-memory block ring window (`0` = stateless runtime archiving blocks to S3 — `[S-03]`).
    pub max_retained_blocks: usize,
    /// Bounded in-memory receipt cache cap (`[S-03]`).
    pub max_retained_receipts: usize,
    /// Height & signaling-gated consensus protocol upgrade schedule (`[U-01]`–`[U-04]`, `[P1-10]`).
    pub protocol_schedule: ProtocolSchedule,
    /// Enables Plonky3 KoalaBear PQ FRI ZK-STARK shielded transactions (`true` by default;
    /// zero mock verifier exists — every shielded tx MUST pass full STARK verification!).
    pub allow_shielded: bool,
    /// Explicit authenticated validator set (`[P0-02]`). Empty = single-authority local devnet mode.
    pub trusted_validators: Vec<Address>,
    pub validator_key: PqKeypair,
    /// Optional shielded payment address to receive Protocol V6+ proposer priority tip notes (`[A16]`).
    /// When `None` under V6+, 100% of priority tips are deterministically burned (zero public credit!).
    pub proposer_shielded_address: Option<ShieldedPaymentAddress>,
    /// Number of blocks per FIP-103 sponsor epoch for per-epoch cap renewal (`[A15]`).
    pub sponsor_epoch_blocks: u64,
    /// Optional canonical `GenesisDocument` (`CONSENSUS-006`) whose SHA3-256 hash overrides the
    /// default chain-ID-only `genesis_hash` when provided.
    pub genesis_document: Option<crate::types::GenesisDocument>,
}

impl NodeConfig {
    /// Local isolated devnet / v0.5.0 testnet configuration (Chain `4314`, Protocol V8 from genesis:
    /// native KoalaBear + Poseidon2 STARKs, V7 word slots, `FIP-114` Level 1, `FIP-1967` proxy).
    pub fn devnet_default() -> Result<Self> {
        Ok(Self {
            chain_id: DEFAULT_CHAIN_ID,
            genesis_hash: default_genesis_hash(DEFAULT_CHAIN_ID),
            slot_interval: Duration::from_millis(300),
            max_txs_per_block: 4_096,
            max_block_gas: 500_000_000,
            max_mempool_txs: 2_048,
            max_mempool_bytes: DEFAULT_MAX_MEMPOOL_BYTES,
            max_retained_blocks: 4_096,
            max_retained_receipts: 65_536,
            protocol_schedule: ProtocolSchedule::for_chain(DEFAULT_CHAIN_ID),
            allow_shielded: true,
            trusted_validators: Vec::new(),
            validator_key: PqKeypair::generate(SigAlg::MlDsa65)?,
            proposer_shielded_address: None,
            sponsor_epoch_blocks: 12_000,
            genesis_document: None,
        })
    }

    /// Attaches a canonical `GenesisDocument` (`CONSENSUS-006`) and binds `genesis_hash` to its hash.
    pub fn with_genesis_document(mut self, doc: crate::types::GenesisDocument) -> Self {
        self.genesis_hash = doc.canonical_hash();
        self.genesis_document = Some(doc);
        self
    }

    /// Shared network configuration (`--role validator`, `--role follower`, `--role rpc`).
    pub fn shared_network_default() -> Result<Self> {
        Self::devnet_default()
    }
}

struct MempoolState {
    queue: VecDeque<(TxEnvelope, usize)>,
    seen_hashes: HashSet<[u8; 32]>,
    pending_nullifiers: HashSet<[u8; 32]>,
    pending_sponsor_nonces: HashSet<([u8; 32], u64)>,
    reserved_sponsor_fees: HashMap<[u8; 32], u128>,
    total_bytes: usize,
}

impl MempoolState {
    fn track_tx(&mut self, tx: &TxEnvelope) {
        if let TxKind::Shielded(ref s) = tx.body.kind {
            for nf in &s.nullifiers {
                self.pending_nullifiers.insert(*nf);
            }
            if let Some(ref sp) = s.fee_sponsor {
                self.pending_sponsor_nonces
                    .insert((sp.sponsor_id, sp.sponsor_nonce));
                let e = self.reserved_sponsor_fees.entry(sp.sponsor_id).or_insert(0);
                *e = e.saturating_add(sp.max_sponsored_fee);
            }
        }
    }

    fn untrack_tx(&mut self, tx: &TxEnvelope) {
        if let TxKind::Shielded(ref s) = tx.body.kind {
            for nf in &s.nullifiers {
                self.pending_nullifiers.remove(nf);
            }
            if let Some(ref sp) = s.fee_sponsor {
                self.pending_sponsor_nonces
                    .remove(&(sp.sponsor_id, sp.sponsor_nonce));
                if let Some(rem) = self.reserved_sponsor_fees.get_mut(&sp.sponsor_id) {
                    *rem = rem.saturating_sub(sp.max_sponsored_fee);
                    if *rem == 0 {
                        self.reserved_sponsor_fees.remove(&sp.sponsor_id);
                    }
                }
            }
        }
    }

    fn rebuild_indexes(&mut self) {
        self.pending_nullifiers.clear();
        self.pending_sponsor_nonces.clear();
        self.reserved_sponsor_fees.clear();
        self.total_bytes = 0;
        for (tx, sz) in &self.queue {
            self.total_bytes = self.total_bytes.saturating_add(*sz);
            if let TxKind::Shielded(ref s) = tx.body.kind {
                for nf in &s.nullifiers {
                    self.pending_nullifiers.insert(*nf);
                }
                if let Some(ref sp) = s.fee_sponsor {
                    self.pending_sponsor_nonces
                        .insert((sp.sponsor_id, sp.sponsor_nonce));
                    let e = self.reserved_sponsor_fees.entry(sp.sponsor_id).or_insert(0);
                    *e = e.saturating_add(sp.max_sponsored_fee);
                }
            }
        }
    }
}

/// Maximum number of `FinalityCertificate` records retained in the hot in-memory `BTreeMap` cache (`[A07]`).
/// Older persisted certificates remain indexed in SQLite and are queried directly via `load_nearest_finality_certificate_json`.
const MAX_CACHED_FINALITY_CERTS: usize = 256;
/// Maximum number of `EquivocationEvidence` items included in a single BFT block (`v0.6.0`).
pub const MAX_EVIDENCE_PER_BLOCK: usize = 16;
/// Maximum age in blocks for on-chain `EquivocationEvidence` inclusion (`[A-M02]`).
pub const MAX_EVIDENCE_AGE_BLOCKS: u64 = 256;

/// Read-only staged BFT block proposal produced by `build_block_proposal` or `validate_block_proposal`
/// and committed atomically ONLY upon receiving a verified strict `> 2N/3` Commit QC (`v0.6.0`).
#[derive(Debug, Clone)]
pub struct StagedBlockProposal {
    pub block: Block,
    pub batch: Arc<StateWriteBatch>,
    pub fee_market_after: LocalFeeMarket,
    pub next_activated: BTreeMap<u32, u64>,
    pub active_protocol_version: u32,
    pub roots: StateRoots,
    pub manifest_hash: [u8; 32],
    pub parallel_waves: usize,
    pub max_wave_width: usize,
    pub newly_excluded: Vec<Address>,
    /// Phase 0 `FIP-117` deferred execution receipts persisted on block commit (`CONSENSUS-011`).
    pub deferred_receipts: Vec<fort_state::DeferredExecutionReceipt>,
}

/// Counts per-seal verified weight strictly from covered shielded transactions that burned
/// `base_fee_burned > 0` during execution so zero-fee/failing batches earn zero Proof Network
/// escrow or emissions (`[HIGH-01]`).
fn paid_seal_weights(
    verified_seals: &[([u8; 32], u64)],
    receipts: &[TxReceipt],
) -> Vec<([u8; 32], u64)> {
    let mut out = Vec::with_capacity(verified_seals.len());
    let mut offset = 0usize;
    for &(bid, raw_weight) in verified_seals {
        let len = raw_weight as usize;
        let end = offset.saturating_add(len).min(receipts.len());
        let paid_count = receipts[offset..end]
            .iter()
            .filter(|r| r.base_fee_burned > 0)
            .count() as u64;
        out.push((bid, paid_count));
        offset = end;
    }
    out
}

/// Real memory estimate for a `SealedBatch` including actual tx payloads and encrypted notes (`[H-05]`).
fn exact_sealed_batch_bytes(sb: &crate::prover_network::SealedBatch) -> usize {
    let tx_bytes: usize = sb
        .txs
        .iter()
        .map(|b| match &b.kind {
            TxKind::Shielded(s) => {
                256usize
                    .saturating_add(s.payload.len())
                    .saturating_add(
                        s.encrypted_notes
                            .iter()
                            .map(|n| n.kem_ciphertext.len() + n.ciphertext.len() + 64)
                            .sum::<usize>(),
                    )
            }
            _ => 256,
        })
        .sum();
    sb.seal.seal_bytes.len().saturating_add(tx_bytes)
}

const MAX_COMMITTED_NULLIFIER_HEIGHTS: usize = 16_384;

struct BlockHistory {
    // Volatile. A durable tip alone is not evidence of a recent quorum poll.
    quorum_observation: Option<(std::time::Instant, u64, [u8; 32], StateRoots)>,
    latest_height: u64,
    last_block_hash: [u8; 32],
    last_timestamp_ms: Option<u64>,
    finalized_height: u64,
    finalized_block_hash: [u8; 32],
    history_synced_floor: u64,
    activated_upgrades: BTreeMap<u32, u64>,
    excluded_validators: Vec<Address>,
    readiness_votes: Vec<SignedReadinessVote>,
    recent_headers: VecDeque<BlockHeader>,
    blocks: HashMap<u64, Block>,
    block_hashes: HashMap<[u8; 32], u64>,
    block_order: VecDeque<u64>,
    receipts: HashMap<[u8; 32], TxReceipt>,
    receipt_order: VecDeque<[u8; 32]>,
    /// Lightweight per-height committed-nullifiers cache (`NETWORK-002`) recording ONLY nullifiers
    /// from executed/committed shielded txs (`receipt.gas_paid > 0`) so `GET /blocks?fields=nullifiers`
    /// avoids deserializing full blocks + STARK witnesses and never emits rejected-tx nullifiers.
    committed_nullifiers: HashMap<u64, Arc<Vec<[u8; 32]>>>,
    committed_nullifiers_order: VecDeque<u64>,
    finality_certs: BTreeMap<u64, FinalityCertificate>,
    latest_finality_cert: Option<FinalityCertificate>,
    latest_bft_qc: Option<QuorumCertificate>,
    last_bft_qc_statement_hash: Option<[u8; 32]>,
    cached_checkpoint: Option<(u64, [u8; 32], StateCheckpoint)>,
}

/// Real-time chain head/block event pushed to WebSocket subscribers.
#[derive(Debug, Clone, serde::Serialize)]
pub struct BlockEvent {
    pub event: &'static str,
    pub chain_id: u64,
    pub height: u64,
    pub finalized_height: u64,
    pub timestamp_ms: u64,
    pub state_root: String,
    pub accounts_root: String,
    pub note_root: String,
    pub nullifier_root: String,
    pub tx_count: usize,
}

/// Deterministic Fortitude v0.2.0 node with durable ChainMeta recovery (`[P0-03]`),
/// authenticated snapshot manifest verification (`[P0-04]`), O(N) parallel wave scheduling (`[P1-12]`),
/// sender-bound transaction IDs (`[P1-05]`), read-only contract calls (`[P1-07]`), and delta sync (`[P1-13]`).
#[derive(Clone)]
pub struct FortNode {
    config: Arc<NodeConfig>,
    validator_signer: Arc<dyn fort_crypto::ValidatorSigner>,
    provider: Arc<dyn StateProvider>,
    vm: FortVm,
    archiver: Arc<dyn BlockArchiver>,
    mempool: Arc<Mutex<MempoolState>>,
    fee_market: Arc<RwLock<LocalFeeMarket>>,
    history: Arc<RwLock<BlockHistory>>,
    last_wave_stats: Arc<RwLock<(usize, usize)>>,
    events_tx: tokio::sync::broadcast::Sender<BlockEvent>,
    finality_tx: tokio::sync::broadcast::Sender<FinalityCertificate>,
    pending_tx_tx: tokio::sync::broadcast::Sender<[u8; 32]>,
    sealed_batches: Arc<Mutex<VecDeque<([u8; 32], Arc<crate::prover_network::SealedBatch>)>>>,
    sealed_batch_cache: Arc<Mutex<(VecDeque<[u8; 32]>, HashMap<[u8; 32], Arc<crate::prover_network::SealedBatch>>)>>,
    sealed_batch_tx_hashes: Arc<Mutex<HashMap<[u8; 32], Arc<Vec<[u8; 32]>>>>>,
    sealed_batch_notify: Arc<tokio::sync::Notify>,
    seen_sealed_batch_ids: Arc<Mutex<(VecDeque<[u8; 32]>, HashSet<[u8; 32]>)>>,
    pending_sealed_batch_tx: tokio::sync::broadcast::Sender<crate::prover_network::SealedBatch>,
    pending_bft_blocks: Arc<RwLock<HashMap<u64, Block>>>,
    /// Uncommitted Chained HotStuff ancestor proposals mirrored from `BftEngine` for
    /// pipelined `p2p_net` committee admission (`CONSENSUS-004`).
    pipelined_ancestors: Arc<RwLock<Vec<StagedBlockProposal>>>,
    /// Certified epoch-handover links (`epoch -> EpochHandoverLink`) recorded at epoch boundaries (`STORAGE-004`).
    epoch_handovers: Arc<RwLock<BTreeMap<u64, crate::snapshot::EpochHandoverLink>>>,
    bft_stats: Arc<std::sync::OnceLock<Arc<crate::bft_engine::BftRuntimeStats>>>,
    recent_block_timings: Arc<Mutex<VecDeque<serde_json::Value>>>,
    /// Grace window (ms) during which a verified BFT/HTTP quorum observation keeps `/readyz`
    /// and WebSocket streams healthy between idle heartbeat blocks.
    quorum_freshness_window_ms: Arc<std::sync::atomic::AtomicU64>,
}

impl FortNode {
    pub fn new(config: NodeConfig, provider: Arc<dyn StateProvider>, vm: FortVm) -> Self {
        Self::with_archiver(config, provider, vm, Arc::new(NoopArchiver))
    }

    pub fn with_archiver(
        mut config: NodeConfig,
        provider: Arc<dyn StateProvider>,
        vm: FortVm,
        archiver: Arc<dyn BlockArchiver>,
    ) -> Self {
        if let Some(ref doc) = config.genesis_document {
            if config.genesis_hash == default_genesis_hash(config.chain_id) {
                config.genesis_hash = doc.canonical_hash();
            }
        }
        // `ZK-005`: Always bind the node's exact `(chain_id, genesis_hash)` into the live `FortVm`
        // so zero contract/read-only/genesis executions ever run with hardcoded `(4314, [0; 32])`.
        let vm = vm.with_chain_context(config.chain_id, config.genesis_hash);
        let validator_signer: Arc<dyn fort_crypto::ValidatorSigner> =
            Arc::new(fort_crypto::LocalKeypairSigner::new(config.validator_key.clone()));
        // Hydrate durable ChainMeta (height, parent_hash, timestamp, local fee map, activations, finality)
        // directly from `StateProvider` on startup so SQLite reopens at exact committed state (`[P0-03]`)!
        let persisted_meta = provider.get_chain_meta().unwrap_or_default();
        let fee_market = LocalFeeMarket::from_persisted(
            persisted_meta.min_base_fee,
            persisted_meta.hotspot_base_fees.clone(),
        );
        // Hydrate persisted signed readiness votes across restarts (`[P1-10]`, `NETWORK-003`):
        // check roster & pubkey->address BEFORE PQ signature verification, and bind genesis_hash!
        let mut persisted_votes = Vec::new();
        for vj in &persisted_meta.pending_upgrade_votes_json {
            if let Ok(v) = serde_json::from_str::<SignedReadinessVote>(vj) {
                if (config.trusted_validators.is_empty()
                    || config.trusted_validators.contains(&v.validator))
                    && Address::from_pubkey(&v.pubkey) == v.validator
                    && v.verify_with_genesis(config.chain_id, Some(config.genesis_hash))
                {
                    persisted_votes.push(v);
                }
            }
        }
        // Hydrate latest persisted finality certificate across restarts (`[P0-02]`, `[P0-04]`)
        let mut finality_certs = BTreeMap::new();
        let latest_finality_cert = provider
            .load_latest_finality_certificate_json()
            .ok()
            .flatten()
            .and_then(|j| serde_json::from_str::<FinalityCertificate>(&j).ok());
        if let Some(ref c) = latest_finality_cert {
            finality_certs.insert(c.height, c.clone());
        }
        // `BENCH-004` / `STORAGE-003`: Hydrate `latest_bft_qc` and `recent_headers` via header-only
        // compact decoder (with provider-backed fallback) so `FORTBK02`/`FORTBK03` restart cleanly.
        let latest_bft_qc = if persisted_meta.height > 0 {
            provider
                .load_persisted_block_json(persisted_meta.height)
                .ok()
                .flatten()
                .and_then(|j| {
                    crate::packed::decode_block_header_and_qc_storage(&j)
                        .ok()
                        .map(|(_, qc)| qc)
                        .or_else(|| {
                            crate::packed::decode_block_storage_with_provider(
                                &j,
                                Some(provider.as_ref()),
                            )
                            .ok()
                            .map(|b| b.bft_qc)
                        })
                })
                .flatten()
        } else {
            None
        };
        let last_bft_qc_statement_hash = persisted_meta
            .last_bft_qc_statement_hash
            .or_else(|| latest_bft_qc.as_ref().map(|q| q.statement_hash()));
        // Hydrate up to the last 256 persisted block headers so restarting a validator or follower
        // mid-signaling-window preserves the exact on-chain `recent_headers` ring.
        let mut recent_headers = VecDeque::new();
        if persisted_meta.height > 0 {
            let start_h = persisted_meta.height.saturating_sub(255).max(1);
            for h in start_h..=persisted_meta.height {
                if let Ok(Some(j)) = provider.load_persisted_block_json(h) {
                    if let Ok((hdr, _)) = crate::packed::decode_block_header_and_qc_storage(&j) {
                        recent_headers.push_back(hdr);
                    } else if let Ok(b) = crate::packed::decode_block_storage_with_provider(
                        &j,
                        Some(provider.as_ref()),
                    ) {
                        recent_headers.push_back(b.header);
                    }
                }
            }
        }
        let persisted_epoch_handovers = {
            let mut map = BTreeMap::new();
            let active_epoch = provider
                .get_chain_meta_ext()
                .ok()
                .and_then(|e| e.active_committee.map(|c| c.epoch))
                .unwrap_or(0);
            for ep in 1..=active_epoch.min(65_536) {
                let key = Self::epoch_handover_storage_key(config.genesis_hash, ep);
                if let Ok(Some(json)) = provider.load_persisted_receipt_json(&key) {
                    if let Ok(link) = serde_json::from_str::<crate::snapshot::EpochHandoverLink>(&json) {
                        if link.epoch == ep {
                            map.insert(ep, link);
                        }
                    }
                }
            }
            Arc::new(RwLock::new(map))
        };
        let node = Self {
            config: Arc::new(config),
            validator_signer,
            provider,
            vm,
            archiver,
            mempool: Arc::new(Mutex::new(MempoolState {
                queue: VecDeque::new(),
                seen_hashes: HashSet::new(),
                pending_nullifiers: HashSet::new(),
                pending_sponsor_nonces: HashSet::new(),
                reserved_sponsor_fees: HashMap::new(),
                total_bytes: 0,
            })),
            fee_market: Arc::new(RwLock::new(fee_market)),
            history: Arc::new(RwLock::new(BlockHistory {
                quorum_observation: None,
                latest_height: persisted_meta.height,
                last_block_hash: persisted_meta.last_block_hash,
                last_timestamp_ms: persisted_meta.last_timestamp_ms,
                finalized_height: persisted_meta.finalized_height,
                finalized_block_hash: persisted_meta.finalized_block_hash,
                history_synced_floor: persisted_meta.history_synced_floor,
                activated_upgrades: persisted_meta.activated_upgrades,
                excluded_validators: persisted_meta.excluded_validators,
                readiness_votes: persisted_votes,
                recent_headers,
                blocks: HashMap::new(),
                block_hashes: HashMap::new(),
                block_order: VecDeque::new(),
                receipts: HashMap::new(),
                receipt_order: VecDeque::new(),
                committed_nullifiers: HashMap::new(),
                committed_nullifiers_order: VecDeque::new(),
                finality_certs,
                latest_finality_cert,
                latest_bft_qc,
                last_bft_qc_statement_hash,
                cached_checkpoint: None,
            })),
            last_wave_stats: Arc::new(RwLock::new((0, 0))),
            events_tx: tokio::sync::broadcast::channel(128).0,
            finality_tx: tokio::sync::broadcast::channel(128).0,
            pending_tx_tx: tokio::sync::broadcast::channel(512).0,
            sealed_batches: Arc::new(Mutex::new(VecDeque::new())),
            sealed_batch_cache: Arc::new(Mutex::new((VecDeque::new(), HashMap::new()))),
            sealed_batch_tx_hashes: Arc::new(Mutex::new(HashMap::new())),
            sealed_batch_notify: Arc::new(tokio::sync::Notify::new()),
            seen_sealed_batch_ids: Arc::new(Mutex::new((VecDeque::new(), HashSet::new()))),
            pending_sealed_batch_tx: tokio::sync::broadcast::channel(128).0,
            pending_bft_blocks: Arc::new(RwLock::new(HashMap::new())),
            pipelined_ancestors: Arc::new(RwLock::new(Vec::new())),
            epoch_handovers: persisted_epoch_handovers,
            bft_stats: Arc::new(std::sync::OnceLock::new()),
            recent_block_timings: Arc::new(Mutex::new(VecDeque::with_capacity(64))),
            quorum_freshness_window_ms: Arc::new(std::sync::atomic::AtomicU64::new(150_000)),
        };
        let warmup_v14 = std::env::var("FORT_V14_SEAL_WARMUP")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        if warmup_v14
            && node
                .active_protocol_params(persisted_meta.height + 1)
                .enable_multi_batch_seal()
        {
            let warm_cid = node.config.chain_id as u32;
            let _ = std::thread::Builder::new()
                .name("v14-seal-warmup".to_string())
                .spawn(move || {
                    let _ = fort_crypto::canonical_koala_descriptor(
                        warm_cid,
                        fort_crypto::BatchTreeShape::Batch1024,
                    );
                    let _ = fort_crypto::canonical_koala_descriptor(
                        warm_cid,
                        fort_crypto::BatchTreeShape::Batch256,
                    );
                });
        }
        node
    }

    /// Looks up a recently admitted `SealedBatch` by its canonical `batch_id` for compact BFT proposal reconstruction.
    pub fn get_cached_sealed_batch(
        &self,
        batch_id: &[u8; 32],
    ) -> Option<crate::prover_network::SealedBatch> {
        self.sealed_batch_cache
            .lock()
            .unwrap()
            .1
            .get(batch_id)
            .map(|b| (**b).clone())
    }

    /// Registers an uncommitted QC-certified Chained HotStuff block so `PeerPlane::Validator`
    /// peers that missed `Proposal(H)` can fetch it via `GetBlock` (`[C-03]` Trigger B).
    pub fn register_pending_bft_block(&self, height: u64, block: Block) {
        let mut map = self.pending_bft_blocks.write().unwrap();
        map.insert(height, block);
        if map.len() > 8 {
            let min_h = map.keys().copied().min();
            if let Some(mh) = min_h {
                map.remove(&mh);
            }
        }
    }

    pub fn prune_pending_bft_blocks(&self, up_to_height: u64) {
        self.pending_bft_blocks
            .write()
            .unwrap()
            .retain(|&h, _| h > up_to_height);
        self.pipelined_ancestors
            .write()
            .unwrap()
            .retain(|a| a.block.header.height > up_to_height);
    }

    pub fn get_pending_bft_block(&self, height: u64) -> Option<Block> {
        self.pending_bft_blocks.read().unwrap().get(&height).cloned()
    }

    /// Updates uncommitted Chained HotStuff ancestors for pipelined `p2p_net` committee admission (`CONSENSUS-004`).
    pub fn set_pipelined_ancestors(&self, ancestors: Vec<StagedBlockProposal>) {
        *self.pipelined_ancestors.write().unwrap() = ancestors;
    }

    /// Returns the union of committed and pipelined `pending_chain` committee members (`CONSENSUS-004`).
    pub fn pipelined_admission_committee(&self) -> Vec<Address> {
        let ancestors = self.pipelined_ancestors.read().unwrap().clone();
        let mut union = self.active_committee();
        if !ancestors.is_empty() {
            for len in 1..=ancestors.len() {
                for addr in self.active_committee_with_ancestors(&ancestors[..len]) {
                    if !union.contains(&addr) {
                        union.push(addr);
                    }
                }
            }
            union.sort();
            union.dedup();
        }
        union
    }

    /// Returns the active committee for `height`, applying pipelined `pending_chain` ancestors `< height` (`CONSENSUS-004`).
    pub fn pipelined_committee_for_height(&self, height: u64) -> Vec<Address> {
        let ancestors: Vec<StagedBlockProposal> = self
            .pipelined_ancestors
            .read()
            .unwrap()
            .iter()
            .filter(|a| a.block.header.height < height)
            .cloned()
            .collect();
        if ancestors.is_empty() {
            self.active_committee()
        } else {
            self.active_committee_with_ancestors(&ancestors)
        }
    }

    /// Returns expected deterministic proposer for `(height, round)` applying pipelined ancestors `< height` (`CONSENSUS-004`).
    pub fn expected_proposer_for_pipelined_height(
        &self,
        height: u64,
        round: u32,
    ) -> Option<Address> {
        let ancestors: Vec<StagedBlockProposal> = self
            .pipelined_ancestors
            .read()
            .unwrap()
            .iter()
            .filter(|a| a.block.header.height < height)
            .cloned()
            .collect();
        if ancestors.is_empty() {
            return self.expected_proposer_for_height(height, round);
        }
        let mut excluded = self.excluded_validators();
        for anc in &ancestors {
            for addr in &anc.newly_excluded {
                if !excluded.contains(addr) {
                    excluded.push(*addr);
                }
            }
        }
        excluded.sort();
        excluded.dedup();
        let active_params = self.active_protocol_params_with_ancestors(height, &ancestors);
        let overlay: Arc<dyn StateProvider> = match fort_state::ChainedStateOverlay::new(
            self.provider.clone(),
            ancestors
                .iter()
                .map(|a| (a.batch.clone(), a.roots))
                .collect(),
        ) {
            Ok(ov) => Arc::new(ov),
            Err(_) => self.provider.clone(),
        };
        self.expected_proposer_for_height_with_provider(
            height,
            round,
            &active_params,
            overlay,
            &excluded,
        )
    }

    /// Verifies a QC for `qc.height` against committed + pipelined ancestors `< qc.height` (`CONSENSUS-004`).
    pub fn verify_qc_for_pipelined_height(&self, qc: &QuorumCertificate) -> Result<()> {
        let ancestors: Vec<StagedBlockProposal> = self
            .pipelined_ancestors
            .read()
            .unwrap()
            .iter()
            .filter(|a| a.block.header.height < qc.height)
            .cloned()
            .collect();
        if ancestors.is_empty() {
            let comm = self.active_committee();
            return self.verify_qc_for_height(qc, &comm);
        }
        let mut excluded = self.excluded_validators();
        for anc in &ancestors {
            for addr in &anc.newly_excluded {
                if !excluded.contains(addr) {
                    excluded.push(*addr);
                }
            }
        }
        excluded.sort();
        excluded.dedup();
        let overlay: Arc<dyn StateProvider> = match fort_state::ChainedStateOverlay::new(
            self.provider.clone(),
            ancestors
                .iter()
                .map(|a| (a.batch.clone(), a.roots))
                .collect(),
        ) {
            Ok(ov) => Arc::new(ov),
            Err(_) => self.provider.clone(),
        };
        let comm = self.active_committee_with_ancestors(&ancestors);
        self.verify_qc_for_height_with_ancestors(qc, &comm, overlay, &excluded, &ancestors)
    }

    /// Verifies a TC for `tc.height` against committed + pipelined ancestors `< tc.height` (`CONSENSUS-004`, `CONSENSUS-005`).
    pub fn verify_tc_for_pipelined_height(&self, tc: &crate::bft::TimeoutCertificate) -> Result<()> {
        let ancestors: Vec<StagedBlockProposal> = self
            .pipelined_ancestors
            .read()
            .unwrap()
            .iter()
            .filter(|a| a.block.header.height < tc.height)
            .cloned()
            .collect();
        if ancestors.is_empty() {
            let comm = self.active_committee();
            return self.verify_tc_for_height(tc, &comm);
        }
        let mut excluded = self.excluded_validators();
        for anc in &ancestors {
            for addr in &anc.newly_excluded {
                if !excluded.contains(addr) {
                    excluded.push(*addr);
                }
            }
        }
        excluded.sort();
        excluded.dedup();
        let overlay: Arc<dyn StateProvider> = match fort_state::ChainedStateOverlay::new(
            self.provider.clone(),
            ancestors
                .iter()
                .map(|a| (a.batch.clone(), a.roots))
                .collect(),
        ) {
            Ok(ov) => Arc::new(ov),
            Err(_) => self.provider.clone(),
        };
        let comm = self.active_committee_with_ancestors(&ancestors);
        self.verify_tc_for_height_with_ancestors(tc, &comm, overlay, &excluded, &ancestors)
    }

    fn epoch_handover_storage_key(genesis_hash: [u8; 32], epoch: u64) -> [u8; 32] {
        let mut buf = Vec::with_capacity(64);
        buf.extend_from_slice(b"fort:storage_004:epoch_handover:v1:");
        buf.extend_from_slice(&genesis_hash);
        buf.extend_from_slice(&epoch.to_le_bytes());
        fort_crypto::sha3_256(&buf)
    }

    fn persist_epoch_handover_link(&self, link: &crate::snapshot::EpochHandoverLink) {
        let Ok(json) = serde_json::to_string(link) else {
            return;
        };
        let key = Self::epoch_handover_storage_key(self.config.genesis_hash, link.epoch);
        let (store_height, block_json) = match self.provider.load_persisted_block_json(link.settlement_height) {
            Ok(Some(existing)) => (link.settlement_height, existing),
            _ => (
                0,
                self.provider
                    .load_persisted_block_json(0)
                    .ok()
                    .flatten()
                    .unwrap_or_default(),
            ),
        };
        let _ = self
            .provider
            .persist_block_and_receipts(store_height, &block_json, &[(key, json)]);
    }

    /// Records a certified epoch-handover link at an epoch boundary (`STORAGE-004`).
    pub fn record_epoch_handover_link(&self, link: crate::snapshot::EpochHandoverLink) {
        self.persist_epoch_handover_link(&link);
        self.epoch_handovers.write().unwrap().insert(link.epoch, link);
    }

    /// Returns the certified epoch-handover chain ordered by epoch (`STORAGE-004`).
    pub fn collect_epoch_handover_chain(&self) -> Vec<crate::snapshot::EpochHandoverLink> {
        self.epoch_handovers.read().unwrap().values().cloned().collect()
    }

    /// Hydrates recorded epoch-handover links (e.g., from a verified snapshot manifest, `STORAGE-004`).
    pub fn hydrate_epoch_handover_chain(&self, links: Vec<crate::snapshot::EpochHandoverLink>) {
        let mut persist_list = Vec::with_capacity(links.len());
        {
            let mut guard = self.epoch_handovers.write().unwrap();
            for l in links {
                persist_list.push(l.clone());
                guard.insert(l.epoch, l);
            }
        }
        for l in &persist_list {
            self.persist_epoch_handover_link(l);
        }
    }

    /// Compares persisted `ChainMetaExt` before and after a block commit; if an epoch rotation
    /// occurred with a certified `FinalityCertificate`, records the `EpochHandoverLink` (`STORAGE-004`).
    fn maybe_record_epoch_handover(
        &self,
        height: u64,
        before_ext: Option<&fort_state::ChainMetaExt>,
        cert: crate::sync::FinalityCertificate,
    ) {
        let Ok(after_meta) = self.provider.get_chain_meta() else {
            return;
        };
        let Ok(after_ext) = self.provider.get_chain_meta_ext() else {
            return;
        };
        let Some(ref next_snap) = after_ext.active_committee else {
            return;
        };
        let prev_epoch_key = before_ext
            .and_then(|e| e.active_committee.as_ref())
            .map(|c| (c.epoch, &c.seats));
        if prev_epoch_key == Some((next_snap.epoch, &next_snap.seats)) {
            return;
        }
        let prev_committee = if let Some(ref prev_snap) = after_ext.prev_committee {
            crate::committee::SelectedCommittee::seats_from_persisted(prev_snap)
        } else {
            let tv = self.trusted_validators();
            if tv.is_empty() {
                return;
            }
            tv.iter()
                .map(|&validator| crate::committee::WeightedSeat {
                    validator,
                    operator_id: validator.0,
                    weight: 1,
                })
                .collect()
        };
        let next_committee = crate::committee::SelectedCommittee::seats_from_persisted(next_snap);
        if prev_committee.is_empty() || next_committee.is_empty() {
            return;
        }
        let known_note_roots = self
            .provider
            .known_note_root_window()
            .map(|(fifo, _)| fifo)
            .unwrap_or_default();
        let historical_epoch_digests: Vec<(u64, [u8; 32], [u8; 32])> = self
            .provider
            .list_historical_epoch_summaries()
            .unwrap_or_default()
            .into_iter()
            .map(|(ep, root, _cnt, digest)| (ep, root, digest))
            .collect();
        let clear_meta_batch = StateWriteBatch {
            meta: Some(ChainMeta {
                active_protocol_version: 1,
                ..ChainMeta::default()
            }),
            chain_meta_ext: Some(fort_state::ChainMetaExt::default()),
            ..Default::default()
        };
        let Ok(pre_roots) = self.provider.preview_batch_roots(&clear_meta_batch) else {
            return;
        };
        self.record_epoch_handover_link(crate::snapshot::EpochHandoverLink {
            epoch: next_snap.epoch,
            settlement_height: height,
            prev_committee,
            next_committee,
            finality_cert: cert,
            pre_chain_meta_state_root: pre_roots.state_root,
            chain_meta: after_meta,
            known_note_roots,
            historical_epoch_digests,
            chain_meta_ext: after_ext,
        });
    }

    /// Returns the async notification handle signaled whenever a new verified `SealedBatch` is cached.
    pub fn sealed_batch_notify(&self) -> Arc<tokio::sync::Notify> {
        self.sealed_batch_notify.clone()
    }

    /// Subscribes to newly admitted cold-verified `SealedBatch`es for binary P2P broadcast.
    pub fn subscribe_sealed_batches(
        &self,
    ) -> tokio::sync::broadcast::Receiver<crate::prover_network::SealedBatch> {
        self.pending_sealed_batch_tx.subscribe()
    }

    /// Returns recent large-block stage timing entries (`>= 1024` txs) for `/prover/status` telemetry.
    pub fn recent_block_timings(&self) -> Vec<serde_json::Value> {
        self.recent_block_timings
            .lock()
            .unwrap()
            .iter()
            .cloned()
            .collect()
    }

    fn record_block_timing(&self, entry: serde_json::Value) {
        let mut ring = self.recent_block_timings.lock().unwrap();
        if ring.len() >= 64 {
            ring.pop_front();
        }
        ring.push_back(entry);
    }

    /// Returns the number of queued cold-verified `SealedBatch`es waiting for block inclusion.
    pub fn sealed_batch_queue_len(&self) -> usize {
        self.sealed_batches.lock().unwrap().len()
    }

    /// Cold-verifies and enqueues a Protocol V14+ `SealedBatch` (`N` stripped shielded txs covered
    /// by one `~163 KiB` outer `KoalaBatchSeal`) from a permissionless Prover Worker or P2P peer.
    /// Returns `(batch_id, verified_tx_count, is_new)`.
    pub fn submit_sealed_batch(
        &self,
        batch: crate::prover_network::SealedBatch,
    ) -> Result<([u8; 32], u64, bool)> {
        let next_h = self.latest_height() + 1;
        let active_params = self.active_protocol_params(next_h);
        ensure!(
            active_params.enable_multi_batch_seal(),
            "sealed batch submission requires Protocol V14+ (current protocol_version={})",
            active_params.protocol_version
        );
        let batch_id = crate::prover_network::compute_block_batch_id(
            self.config.chain_id,
            &batch.seal.statements_root,
            &batch.seal.context_hash,
        );
        {
            let seen = self.seen_sealed_batch_ids.lock().unwrap();
            if seen.1.contains(&batch_id) {
                return Ok((batch_id, batch.txs.len() as u64, false));
            }
        }
        // `NETWORK-006` / `ZK-001` / `Grok MONETARY-005` / `MONETARY-013`: Perform ALL O(1)/O(N)
        // cheap structural, queue-capacity, deployment, sponsor, fee-floor (with local hotspot
        // multiplier), anchor, nullifier, and duplicate/historical output-commitment checks
        // STRICTLY BEFORE running expensive outer STARK verification!
        const MAX_QUEUED_SEALED_BATCHES: usize = 256;
        const MAX_SEALED_BATCH_QUEUE_BYTES: usize = 512 * 1024 * 1024;
        const MAX_SEALED_BATCH_CACHE_BYTES: usize = 768 * 1024 * 1024;
        let incoming_bytes = exact_sealed_batch_bytes(&batch);
        {
            let q = self.sealed_batches.lock().unwrap();
            let queued_bytes: usize = q.iter().map(|(_, sb)| exact_sealed_batch_bytes(sb)).sum();
            if q.len() >= MAX_QUEUED_SEALED_BATCHES
                || queued_bytes.saturating_add(incoming_bytes) > MAX_SEALED_BATCH_QUEUE_BYTES
            {
                bail!(
                    "sealed batch queue full ({} batches, {} MiB)",
                    q.len(),
                    queued_bytes / (1024 * 1024)
                );
            }
        }
        ensure!(
            !batch.txs.is_empty() && batch.txs.len() <= active_params.max_txs_per_block,
            "sealed batch tx count {} out of bounds (1..={})",
            batch.txs.len(),
            active_params.max_txs_per_block
        );
        let mut batch_nfs: HashSet<[u8; 32]> = HashSet::with_capacity(batch.txs.len() * 2);
        let mut batch_cms: HashSet<[u8; 32]> = HashSet::with_capacity(batch.txs.len() * 2);
        let mut batch_gas: u64 = 0;
        let pq_cost = self.vm.pq_fuel().shielded_proof_verify;
        let fm_snap = self.fee_market.read().unwrap().clone();
        for (i, body) in batch.txs.iter().enumerate() {
            ensure!(
                body.chain_id == self.config.chain_id,
                "sealed batch tx[{i}] chain_id mismatch"
            );
            ensure!(
                body.gas_limit > 0 && body.gas_limit <= active_params.max_tx_gas,
                "sealed batch tx[{i}] gas_limit out of bounds"
            );
            batch_gas = batch_gas
                .checked_add(body.gas_limit)
                .ok_or_else(|| anyhow!("sealed batch gas overflow"))?;
            active_params
                .check_deployment(&body.kind)
                .map_err(|e| anyhow!("sealed batch tx[{i}] deployment policy rejected: {e}"))?;
            let TxKind::Shielded(ref s) = body.kind else {
                bail!("sealed batch tx[{i}] is not shielded");
            };
            ensure!(
                !(s.deploy_salt.is_some() && s.target_contract.is_some()),
                "ZK-001: sealed batch tx[{i}] cannot set both deploy_salt and target_contract"
            );
            // `ZK-001`, `PQ-001`, & `Grok MONETARY-005`: Enforce protocol-aware sealed-batch
            // shielded tx field invariants (including active `FIP-118` single-KEM check) and
            // unique/uncommitted output commitments at admission before STARK verify!
            fort_crypto::validate_sealed_batch_tx_fields_for_protocol(
                &s.nullifiers,
                &s.output_commitments,
                &s.encrypted_notes,
                s.fee,
                body.gas_limit,
                s.disclosed_value,
                s.has_mode_b_deposit,
                self.vm.pq_fuel(),
                active_params.protocol_version,
            )
            .map_err(|e| anyhow!("sealed batch tx[{i}] violates ZK-001 invariants: {e}"))?;
            fort_crypto::validate_unique_output_commitments(&s.output_commitments)
                .map_err(|e| anyhow!("sealed batch tx[{i}] duplicate output commitment: {e}"))?;
            for cm in &s.output_commitments {
                ensure!(
                    batch_cms.insert(*cm),
                    "sealed batch contains duplicate output commitment across txs"
                );
                ensure!(
                    !self.provider.has_note_commitment(cm)?,
                    "sealed batch tx[{i}] duplicates an already-committed note commitment"
                );
            }
            ensure!(
                s.fee_sponsor.is_none(),
                "sealed batch tx[{i}] cannot carry fee_sponsor"
            );
            ensure!(
                s.target_contract != Some(Address::ZERO),
                "sealed batch tx[{i}] cannot use Address::ZERO target_contract"
            );
            // `[HIGH-01]` + `MONETARY-013`: Enforce shielded fee floor with local hotspot multiplier!
            let base_fee = fm_snap.base_fee_for(s.target_contract);
            let hotspot_bps = fm_snap.hotspot_multiplier_bps(s.target_contract);
            let min_fee_needed = required_shielded_base_fee_with_hotspot_for_protocol(
                active_params.protocol_version,
                active_params.fixed_resource_fees,
                base_fee,
                hotspot_bps,
                body.gas_limit,
                pq_cost,
                s,
            )?;
            ensure!(
                s.fee >= min_fee_needed,
                "sealed batch tx[{i}] fee {} below required floor {min_fee_needed}",
                s.fee
            );
            ensure!(
                self.provider.is_known_note_root(&s.anchor_root)?,
                "sealed batch tx[{i}] references unknown note anchor"
            );
            for nf in &s.nullifiers {
                ensure!(
                    batch_nfs.insert(*nf),
                    "sealed batch contains duplicate nullifier"
                );
                ensure!(
                    !self.provider.has_nullifier(nf)?,
                    "sealed batch tx[{i}] spends already-used nullifier"
                );
            }
        }
        ensure!(
            batch_gas <= active_params.max_block_gas,
            "sealed batch gas {batch_gas} exceeds max_block_gas {}",
            active_params.max_block_gas
        );

        let pne = crate::prover_network::ProverNetworkEngine::new(self.provider.clone());
        let (verified_id, weight) = pne.verify_mempool_sealed_batch_for_protocol(
            self.config.chain_id,
            self.config.genesis_hash,
            &batch,
            active_params.protocol_version,
        )?;
        ensure!(verified_id == batch_id, "sealed batch id mismatch");

        let precomputed_hashes: Arc<Vec<[u8; 32]>> = {
            use rayon::prelude::*;
            Arc::new(batch.txs.par_iter().map(|body| body.tx_hash()).collect())
        };
        let batch_arc = Arc::new(batch);

        let inserted = {
            let mut seen = self.seen_sealed_batch_ids.lock().unwrap();
            if !seen.1.insert(batch_id) {
                false
            } else {
                seen.0.push_back(batch_id);
                const MAX_SEEN_SEALED_BATCH_IDS: usize = 16_384;
                while seen.0.len() > MAX_SEEN_SEALED_BATCH_IDS {
                    if let Some(old_id) = seen.0.pop_front() {
                        seen.1.remove(&old_id);
                    }
                }
                let mut q = self.sealed_batches.lock().unwrap();
                let queued_bytes: usize = q.iter().map(|(_, sb)| exact_sealed_batch_bytes(sb)).sum();
                if q.len() >= MAX_QUEUED_SEALED_BATCHES
                    || queued_bytes.saturating_add(incoming_bytes) > MAX_SEALED_BATCH_QUEUE_BYTES
                {
                    seen.1.remove(&batch_id);
                    bail!(
                        "sealed batch queue full ({} batches, {} MiB)",
                        q.len(),
                        queued_bytes / (1024 * 1024)
                    );
                }
                q.push_back((batch_id, batch_arc.clone()));
                {
                    let mut cache = self.sealed_batch_cache.lock().unwrap();
                    let mut hcache = self.sealed_batch_tx_hashes.lock().unwrap();
                    if !cache.1.contains_key(&batch_id) {
                        cache.0.push_back(batch_id);
                        cache.1.insert(batch_id, batch_arc.clone());
                        hcache.insert(batch_id, precomputed_hashes);
                        let mut cache_bytes: usize =
                            cache.1.values().map(|sb| exact_sealed_batch_bytes(sb)).sum();
                        while cache.0.len() > 256 || cache_bytes > MAX_SEALED_BATCH_CACHE_BYTES {
                            if let Some(old) = cache.0.pop_front() {
                                hcache.remove(&old);
                                if let Some(evicted) = cache.1.remove(&old) {
                                    cache_bytes = cache_bytes
                                        .saturating_sub(exact_sealed_batch_bytes(&evicted));
                                }
                            } else {
                                break;
                            }
                        }
                    }
                }
                true
            }
        };
        if inserted {
            self.sealed_batch_notify.notify_waiters();
            if self.pending_sealed_batch_tx.receiver_count() > 0 {
                let _ = self.pending_sealed_batch_tx.send((*batch_arc).clone());
            }
        }
        Ok((batch_id, weight, inserted))
    }

    pub fn attach_bft_stats(&self, stats: Arc<crate::bft_engine::BftRuntimeStats>) {
        let _ = self.bft_stats.set(stats);
    }

    pub fn bft_stats(&self) -> Option<&Arc<crate::bft_engine::BftRuntimeStats>> {
        self.bft_stats.get()
    }

    /// Returns the raw bootstrap BFT committee (`trusted_validators \ excluded`, or `[local_validator]`
    /// in solo `N = 1` mode), used strictly as the fallback roster when `< 10` storage operators exist.
    pub fn bootstrap_committee_with_excluded(&self, excluded: &[Address]) -> Vec<Address> {
        if self.config.trusted_validators.is_empty() {
            vec![self.validator_address()]
        } else {
            active_bft_committee(&self.config.trusted_validators, excluded)
        }
    }

    /// Evaluates a fresh epoch-handover weighted committee from `EpochEngine` state using explicit
    /// `prev_seats` (called strictly at epoch settlement or before any epoch has settled).
    fn select_weighted_committee_for_settlement_static(
        chain_id: u64,
        provider: Arc<dyn StateProvider>,
        excluded: &[Address],
        prev_seats: &[crate::committee::WeightedSeat],
        bootstrap_active: &[Address],
    ) -> crate::committee::SelectedCommittee {
        let excluded_set: HashSet<Address> = excluded.iter().copied().collect();
        let epoch_eng = crate::epoch::EpochEngine::new(
            provider,
            crate::epoch::EpochConfig {
                chain_id,
                ..Default::default()
            },
        );
        let epoch_st = epoch_eng.load_state().unwrap_or_default();
        let policy = crate::committee::CommitteeHandoverPolicy::for_chain(chain_id);
        let counts = epoch_st.warmed_active_sector_counts_by_provider(
            epoch_st.last_settled_epoch,
            policy.min_sector_warmup_epochs,
        );
        let candidates: Vec<crate::committee::StorageCandidate> = epoch_st
            .providers
            .values()
            .map(|p| crate::committee::StorageCandidate {
                validator: p.address,
                operator_id: p.operator_id,
                verified_active_sectors: counts.get(&p.provider_id).copied().unwrap_or(0),
                equivocated: p.equivocated || excluded_set.contains(&p.address),
            })
            .collect();
        crate::committee::select_weighted_committee_with_policy(
            epoch_st.last_settled_epoch,
            &candidates,
            prev_seats,
            bootstrap_active,
            policy,
        )
    }

    /// Evaluates the deterministic V13 `FIP-109` 100-seat weighted BFT committee (`CONSENSUS-001`,
    /// `CONSENSUS-003`). Once an epoch has settled, the persisted `ChainMetaExt.active_committee`
    /// is the SINGLE frozen source of truth for the entire next epoch — keeping `seats` and
    /// `total_weight` immutable mid-epoch even when an equivocator is excluded (callers pass
    /// `excluded` to `verify_weighted_with_excluded` so equivocators cannot vote WITHOUT shrinking
    /// the epoch quorum denominator!).
    pub fn selected_weighted_committee(&self) -> crate::committee::SelectedCommittee {
        let excluded = self.excluded_validators();
        self.selected_weighted_committee_with_provider(self.provider.clone(), &excluded)
    }

    pub fn selected_weighted_committee_with_provider(
        &self,
        provider: Arc<dyn StateProvider>,
        excluded: &[Address],
    ) -> crate::committee::SelectedCommittee {
        let bootstrap = self.bootstrap_committee_with_excluded(excluded);
        let meta_ext = provider.get_chain_meta_ext().unwrap_or_default();
        if let Some(ref persisted) = meta_ext.active_committee {
            let mut seats: Vec<crate::committee::WeightedSeat> =
                crate::committee::SelectedCommittee::seats_from_persisted(persisted)
                    .into_iter()
                    .filter(|s| s.weight > 0)
                    .collect();
            seats.sort_by_key(|s| s.validator);
            if !seats.is_empty() {
                let total_weight: u128 = seats.iter().map(|s| u128::from(s.weight)).sum();
                let committee_root = crate::committee::compute_weighted_committee_root(&seats);
                return crate::committee::SelectedCommittee {
                    epoch: persisted.epoch,
                    seats,
                    total_weight,
                    committee_root,
                    frozen_fallback: persisted.frozen_fallback,
                    is_bootstrap_committee: persisted.is_bootstrap_committee,
                    churn_replaced: 0,
                };
            }
        }
        let prev_seats: Vec<crate::committee::WeightedSeat> = meta_ext
            .prev_committee
            .as_ref()
            .filter(|c| !c.is_bootstrap_committee)
            .map(crate::committee::SelectedCommittee::seats_from_persisted)
            .unwrap_or_default();
        Self::select_weighted_committee_for_settlement_static(
            self.config.chain_id,
            provider,
            excluded,
            &prev_seats,
            &bootstrap,
        )
    }

    /// Evaluates the active weighted committee layered over uncommitted Chained HotStuff `ancestors`
    /// so epoch settlements and equivocation exclusions in uncommitted pipeline entries apply cleanly.
    pub fn selected_weighted_committee_with_ancestors(
        &self,
        ancestors: &[StagedBlockProposal],
    ) -> crate::committee::SelectedCommittee {
        let mut excluded = self.excluded_validators();
        for anc in ancestors {
            for addr in &anc.newly_excluded {
                if !excluded.contains(addr) {
                    excluded.push(*addr);
                }
            }
        }
        excluded.sort();
        excluded.dedup();
        if ancestors.is_empty() {
            return self.selected_weighted_committee_with_provider(self.provider.clone(), &excluded);
        }
        let overlay: Arc<dyn StateProvider> = match fort_state::ChainedStateOverlay::new(
            self.provider.clone(),
            ancestors
                .iter()
                .map(|a| (a.batch.clone(), a.roots))
                .collect(),
        ) {
            Ok(ov) => Arc::new(ov),
            Err(_) => self.provider.clone(),
        };
        self.selected_weighted_committee_with_provider(overlay, &excluded)
    }

    /// Returns a `FortNode` clone wired with an external `ValidatorSigner` (e.g. HSM/KMS, `PQ-007`).
    pub fn with_validator_signer(
        mut self,
        signer: Arc<dyn fort_crypto::ValidatorSigner>,
    ) -> Self {
        self.validator_signer = signer;
        self
    }

    /// Returns the active `ValidatorSigner` used for BFT proposals, votes, and headers (`PQ-007`).
    pub fn validator_signer(&self) -> Arc<dyn fort_crypto::ValidatorSigner> {
        self.validator_signer.clone()
    }

    /// Returns `(quorum_weight, total_weight)` satisfying exact integer `signed_weight * 3 > total_weight * 2`.
    pub fn weighted_quorum_threshold(&self) -> (u128, u128) {
        let sel = self.selected_weighted_committee();
        let total = sel.total_weight;
        let quorum = if total == 0 {
            0
        } else {
            (total.saturating_mul(2) / 3).saturating_add(1)
        };
        (quorum, total)
    }

    pub fn allow_shielded(&self) -> bool {
        self.config.allow_shielded
    }

    pub fn sponsor_epoch_blocks(&self) -> u64 {
        self.config.sponsor_epoch_blocks.max(1)
    }

    pub fn trusted_validators(&self) -> &[Address] {
        &self.config.trusted_validators
    }

    /// Returns the sorted, deduplicated active BFT validator committee (`CONSENSUS-001`):
    /// includes non-bootstrap elected seats from persisted `meta_ext.active_committee` whenever
    /// weighted BFT is active (`!frozen_fallback`), otherwise falls back to `bootstrap \ excluded`.
    pub fn active_committee(&self) -> Vec<Address> {
        let excluded = self.history.read().unwrap().excluded_validators.clone();
        self.active_committee_with_excluded(&excluded)
    }

    pub fn active_committee_with_excluded(&self, excluded: &[Address]) -> Vec<Address> {
        self.active_committee_with_provider(self.provider.clone(), excluded)
    }

    pub fn active_committee_with_provider(
        &self,
        provider: Arc<dyn StateProvider>,
        excluded: &[Address],
    ) -> Vec<Address> {
        let excluded_set: HashSet<Address> = excluded.iter().copied().collect();
        let sel = self.selected_weighted_committee_with_provider(provider, excluded);
        if !sel.seats.is_empty() {
            let mut addrs: Vec<Address> = sel
                .seats
                .iter()
                .map(|s| s.validator)
                .filter(|v| !excluded_set.contains(v))
                .collect();
            addrs.sort();
            addrs.dedup();
            if !addrs.is_empty() {
                return addrs;
            }
        }
        self.bootstrap_committee_with_excluded(excluded)
    }

    pub fn active_committee_with_ancestors(&self, ancestors: &[StagedBlockProposal]) -> Vec<Address> {
        let mut excluded = self.excluded_validators();
        for anc in ancestors {
            for addr in &anc.newly_excluded {
                if !excluded.contains(addr) {
                    excluded.push(*addr);
                }
            }
        }
        excluded.sort();
        excluded.dedup();
        let excluded_set: HashSet<Address> = excluded.iter().copied().collect();
        let sel = self.selected_weighted_committee_with_ancestors(ancestors);
        if !sel.seats.is_empty() {
            let mut addrs: Vec<Address> = sel
                .seats
                .iter()
                .map(|s| s.validator)
                .filter(|v| !excluded_set.contains(v))
                .collect();
            addrs.sort();
            addrs.dedup();
            if !addrs.is_empty() {
                return addrs;
            }
        }
        self.bootstrap_committee_with_excluded(&excluded)
    }

    /// Unified canonical `BlockHeader.committee_root` matching `selected_weighted_committee` when
    /// weighted BFT is active (`!frozen_fallback`) and `compute_committee_root` otherwise (`CONSENSUS-001`).
    pub fn expected_committee_root_for_height_with_provider(
        &self,
        active_params: &ProtocolParams,
        provider: Arc<dyn StateProvider>,
        excluded: &[Address],
    ) -> [u8; 32] {
        if active_params.enable_weighted_bft_committee() {
            let sel = self.selected_weighted_committee_with_provider(provider.clone(), excluded);
            if (!sel.frozen_fallback
                || !sel.is_bootstrap_committee
                || active_params.protocol_version >= crate::upgrade::PROTOCOL_VERSION_V16_089)
                && !sel.seats.is_empty()
            {
                return sel.committee_root;
            }
        }
        let comm = self.active_committee_with_provider(provider, excluded);
        compute_committee_root(&comm)
    }

    /// Unified canonical proposer for `(height, round)` matching `weighted_deterministic_proposer`
    /// whenever weighted BFT is active (`!frozen_fallback || !is_bootstrap_committee`) and
    /// equal-weight `deterministic_proposer` otherwise (`CONSENSUS-001`, `CONSENSUS-003`).
    pub fn expected_proposer_for_height_with_provider(
        &self,
        height: u64,
        round: u32,
        active_params: &ProtocolParams,
        provider: Arc<dyn StateProvider>,
        excluded: &[Address],
    ) -> Option<Address> {
        if active_params.enable_weighted_bft_committee() {
            let sel = self.selected_weighted_committee_with_provider(provider.clone(), excluded);
            let ex_set: HashSet<Address> = excluded.iter().copied().collect();
            let eligible: Vec<crate::committee::WeightedSeat> = sel
                .seats
                .into_iter()
                .filter(|s| !ex_set.contains(&s.validator))
                .collect();
            if (!sel.frozen_fallback || !sel.is_bootstrap_committee) && !eligible.is_empty() {
                return crate::committee::weighted_deterministic_proposer(&eligible, height, round);
            }
        }
        let comm = self.active_committee_with_provider(provider, excluded);
        deterministic_proposer(&comm, height, round)
    }

    /// Convenience wrapper over [`Self::expected_proposer_for_height_with_provider`] at committed state.
    pub fn expected_proposer_for_height(&self, height: u64, round: u32) -> Option<Address> {
        let active_params = self.active_protocol_params(height);
        let excluded = self.excluded_validators();
        self.expected_proposer_for_height_with_provider(
            height,
            round,
            &active_params,
            self.provider.clone(),
            &excluded,
        )
    }

    pub fn excluded_validators(&self) -> Vec<Address> {
        self.history.read().unwrap().excluded_validators.clone()
    }

    /// Returns the persisted `FIP-104` `SupplySnapshot` (or deterministic genesis baseline pre-V11).
    pub fn supply_snapshot(&self) -> crate::economics::SupplySnapshot {
        self.provider
            .get_chain_meta()
            .ok()
            .and_then(|m| m.supply_snapshot)
            .map(crate::economics::SupplySnapshot::from)
            .unwrap_or_else(|| crate::economics::SupplySnapshot::genesis_baseline(self.config.chain_id))
    }

    /// Resolves signaling-gated protocol upgrade activations deterministically before `next_height`.
    /// - Always evaluates committed on-chain `BlockHeader.upgrade_signal` across `recent_headers`.
    /// - For pre-V10 single-leader PoA chains (where replicas cannot propose blocks), also consults
    ///   gossiped `SignedReadinessVote`s.
    /// - Once V10+ rotating-leader BFT is active, every validator proposes on-chain every `N` blocks,
    ///   so off-chain `readiness_votes` are NOT consulted — guaranteeing 100% deterministic activation
    ///   across validators, P2P/delta RPC followers, and historical archive replay!
    fn resolve_signaling_activations(
        &self,
        next_height: u64,
        recent_headers: &[BlockHeader],
        votes: &[SignedReadinessVote],
        next_activated: &mut BTreeMap<u32, u64>,
    ) {
        let excluded = self.excluded_validators();
        self.resolve_signaling_activations_with_provider(
            self.provider.clone(),
            &excluded,
            next_height,
            recent_headers,
            votes,
            next_activated,
        );
    }

    fn resolve_signaling_activations_with_provider(
        &self,
        provider: Arc<dyn StateProvider>,
        excluded_now: &[Address],
        next_height: u64,
        recent_headers: &[BlockHeader],
        votes: &[SignedReadinessVote],
        next_activated: &mut BTreeMap<u32, u64>,
    ) {
        let tv = if self.config.trusted_validators.is_empty() {
            None
        } else {
            Some(self.config.trusted_validators.as_slice())
        };
        let prev_bft_active = next_height > 1
            && self
                .config
                .protocol_schedule
                .params_for_height_with_activations(next_height - 1, next_activated)
                .enable_bft_consensus();
        if prev_bft_active {
            // `CONSENSUS-005`: Merge persisted `ChainMetaExt.signaling_voters` with `recent_headers`
            // and evaluate strict `> 2/3` weighted committee quorum + grace delay so snapshot-hydrated,
            // stateless, and pipelined nodes activate upgrades at the EXACT same height!
            let meta_ext = provider.get_chain_meta_ext().unwrap_or_default();
            let mut merged: BTreeMap<u32, std::collections::BTreeSet<Address>> = BTreeMap::new();
            for (&ver, voters) in &meta_ext.signaling_voters {
                merged
                    .entry(ver)
                    .or_default()
                    .extend(voters.keys().copied());
            }
            for h in recent_headers {
                if let Some(sig_ver) = h.upgrade_signal {
                    merged.entry(sig_ver).or_default().insert(h.proposer);
                }
            }
            // `CONSENSUS-006`: Strip mid-epoch excluded equivocators from signaling voters
            // while keeping `D(e)` intact over all `selected.seats`!
            if !excluded_now.is_empty() {
                let ex_set: HashSet<Address> = excluded_now.iter().copied().collect();
                for voters in merged.values_mut() {
                    voters.retain(|addr| !ex_set.contains(addr));
                }
            }
            let selected = self.selected_weighted_committee_with_provider(provider, excluded_now);
            let grace = if self
                .config
                .protocol_schedule
                .params_for_height_with_activations(next_height - 1, next_activated)
                .enable_multi_batch_seal()
            {
                crate::upgrade::upgrade_activation_grace_blocks_for_chain(self.config.chain_id)
            } else {
                0
            };
            self.config
                .protocol_schedule
                .evaluate_signaling_activations_weighted(
                    &merged,
                    &selected.seats,
                    next_height,
                    grace,
                    next_activated,
                );
            return;
        }
        self.config.protocol_schedule.evaluate_signaling_activations(
            recent_headers,
            tv,
            next_height,
            next_activated,
        );
        if let Some(roster) = tv {
            for u in &self.config.protocol_schedule.upgrades {
                if u.require_signaling
                    && next_height >= u.activation_height
                    && !next_activated.contains_key(&u.params.protocol_version)
                    && ProtocolSchedule::signed_roster_quorum_reached_with_genesis(
                        votes,
                        self.config.chain_id,
                        Some(self.config.genesis_hash),
                        u.params.protocol_version,
                        roster,
                        u.quorum_num,
                        u.quorum_den,
                    )
                {
                    next_activated.insert(u.params.protocol_version, next_height);
                }
            }
        }
    }

    /// Computes updated `ChainMetaExt` (`signaling_voters`, `prev_committee`, `active_committee`)
    /// to commit atomically inside `StateWriteBatch.chain_meta_ext` (`CONSENSUS-005`, `CONSENSUS-009`).
    /// When `epoch_settled == true`, passes the former `active_committee` directly as `prev_seats`
    /// into `select_weighted_committee` so Epoch 2+ strictly enforces `MAX_CHURN_SEATS` (`CONSENSUS-001`)!
    fn compute_next_chain_meta_ext_static(
        chain_id: u64,
        provider: Arc<dyn StateProvider>,
        height: u64,
        proposer: Address,
        upgrade_signal: Option<u32>,
        next_excluded: &[Address],
        bootstrap_active: &[Address],
        epoch_settled: bool,
    ) -> fort_state::ChainMetaExt {
        let mut ext = provider.get_chain_meta_ext().unwrap_or_default();
        if let Some(ver) = upgrade_signal {
            ext.signaling_voters
                .entry(ver)
                .or_default()
                .entry(proposer)
                .or_insert(height);
        }
        if epoch_settled {
            // CONSENSUS-003: Pass empty `prev_seats` ONLY when transitioning out of the
            // pre-handover bootstrap committee (`is_bootstrap_committee == true`).
            // Post-handover frozen epochs preserve `prev_seats` and `MAX_CHURN_SEATS`!
            let prev_seats: Vec<crate::committee::WeightedSeat> = ext
                .active_committee
                .as_ref()
                .filter(|c| !c.is_bootstrap_committee)
                .map(crate::committee::SelectedCommittee::seats_from_persisted)
                .unwrap_or_default();
            ext.prev_committee = ext.active_committee.take();
            let selected = Self::select_weighted_committee_for_settlement_static(
                chain_id,
                provider,
                next_excluded,
                &prev_seats,
                bootstrap_active,
            );
            ext.active_committee = Some(selected.to_persisted_snapshot());
        }
        ext
    }

    /// Computes the next `FIP-104` `(header.supply_root, ChainMeta.supply_snapshot)` for a block transition,
    /// binding `SupplyStateExt` (`unspent_sponsor_budgets` & `testnet_genesis_liquid`) into `supply_root_with_ext`
    /// (`MONETARY-008`, `MONETARY-011`).
    #[allow(clippy::too_many_arguments)]
    fn next_supply_commitment(
        &self,
        active_params: &ProtocolParams,
        prev_meta: &ChainMeta,
        next_supply_ext: &fort_state::SupplyStateExt,
        base_fee_burned: u128,
        priority_tips_paid: u128,
        vesting_releases: [u128; 5],
        contract_burned: u128,
        custody_credit: u128,
        custody_debit: u128,
    ) -> Result<(Option<[u8; 32]>, Option<fort_state::SupplyState>)> {
        if !active_params.enable_fip104_supply_root() {
            return Ok((None, prev_meta.supply_snapshot.clone()));
        }
        let prev = prev_meta
            .supply_snapshot
            .clone()
            .map(crate::economics::SupplySnapshot::from)
            .unwrap_or_else(|| crate::economics::SupplySnapshot::genesis_baseline(self.config.chain_id));
        let next = prev.apply_block_transition_full(
            self.config.chain_id,
            base_fee_burned,
            priority_tips_paid,
            vesting_releases,
            contract_burned,
            custody_credit,
            custody_debit,
        )?;
        let st = fort_state::SupplyState::from(next);
        let root = st.supply_root_with_ext(next_supply_ext);
        Ok((Some(root), Some(st)))
    }

    pub fn latest_bft_qc(&self) -> Option<QuorumCertificate> {
        self.history.read().unwrap().latest_bft_qc.clone()
    }

    /// Returns the deterministic expected `BlockHeader.parent_qc_hash` for `target_height` (`[A-H05]`).
    /// Returns `None` for height 1 or immediately after a pre-V10 block, and otherwise returns the
    /// verified Commit QC `statement_hash` of `target_height - 1` (surviving both snapshot hydration
    /// and `max_retained_blocks == 0` restarts!).
    pub fn expected_parent_qc_hash(&self, target_height: u64) -> Option<[u8; 32]> {
        if target_height <= 1 {
            return None;
        }
        if !self
            .active_protocol_params(target_height - 1)
            .enable_bft_consensus()
        {
            return None;
        }
        let hist = self.history.read().unwrap();
        if let Some(ref qc) = hist.latest_bft_qc {
            if qc.height + 1 == target_height {
                return Some(qc.statement_hash());
            }
        }
        if hist.latest_height + 1 == target_height {
            hist.last_bft_qc_statement_hash
        } else {
            None
        }
    }

    /// Returns the canonical quorum threshold for `height`, applying strict `> 2/3` (`floor(2N/3) + 1`)
    /// for V10+ BFT networks and preserving legacy `2`-of-`3` for Chain `4080` and pre-BFT Chain `4314`.
    pub fn quorum_threshold_for_height(&self, height: u64) -> usize {
        let proto = self.active_protocol_params(height).protocol_version;
        let roster_len = if self.config.trusted_validators.is_empty() {
            0
        } else if proto >= PROTOCOL_VERSION_V10_BFT {
            self.active_committee().len()
        } else {
            self.config.trusted_validators.len()
        };
        effective_quorum_threshold(self.config.chain_id, proto, roster_len)
    }

    /// Durably records and fsyncs a BFT vote `(height, round, vote_type, block_hash)` under the
    /// cross-host signer lease BEFORE emitting the vote onto the network (`v0.6.0`, `CONSENSUS-002`).
    /// Does NOT burn a height-only checkpoint watermark during multi-round `Commit` vote casting —
    /// height-only watermarks are written strictly upon `CommitQC` finalization via
    /// `record_finalized_checkpoint` so legitimate higher-round unlocks are never blocked!
    pub fn record_bft_vote_durably(
        &self,
        height: u64,
        round: u32,
        vote_type: BftVoteType,
        block_hash: [u8; 32],
    ) -> Result<()> {
        let val = self.validator_address();
        self.provider.record_bft_vote(
            self.config.chain_id,
            &val,
            height,
            round,
            vote_type.wal_tag(),
            block_hash,
        )
    }

    /// Cryptographically verifies that any replacement of an existing durable `locked_block_hash`
    /// carries a genuinely valid higher-round `Prepare`/`PreCommit` `QuorumCertificate` for that
    /// height (`CONSENSUS-009` + `CONSENSUS-001` defense-in-depth above `fort-state`).
    fn verify_bft_lock_replacement(&self, lock: &BftLockState) -> Result<()> {
        let val = self.validator_address();
        let prev = self
            .provider
            .load_bft_lock_state_for_height(self.config.chain_id, &val, lock.height)?
            .or_else(|| {
                self.provider
                    .load_bft_lock_state(self.config.chain_id, &val)
                    .ok()
                    .flatten()
                    .filter(|l| l.height == lock.height)
            });
        if let Some(prev_lock) = prev {
            if let (Some(prev_lr), Some(prev_bh)) =
                (prev_lock.locked_round, prev_lock.locked_block_hash)
            {
                if lock.locked_block_hash != Some(prev_bh) {
                    let hqc_json = lock.high_qc_json.as_deref().ok_or_else(|| {
                        anyhow!("CONSENSUS-009: replacing durable BFT lock at height {} requires verified higher-round PreCommit high_qc_json", lock.height)
                    })?;
                    let hqc: QuorumCertificate = serde_json::from_str(hqc_json).map_err(|e| {
                        anyhow!("CONSENSUS-009: invalid high_qc_json while replacing lock: {e}")
                    })?;
                    // `CONSENSUS-001`: Forbid overwriting a durable Commit-stage lock with a bare
                    // 1-phase `PrepareQC` — replacing an existing durable lock requires `PreCommitQC`!
                    ensure!(
                        hqc.height == lock.height
                            && hqc.vote_type == BftVoteType::PreCommit
                            && hqc.round > prev_lr,
                        "CONSENSUS-001: replacing durable Commit-stage lock at height {} round {prev_lr} requires higher-round PreCommitQC (got {:?} at round {})",
                        hqc.height,
                        hqc.vote_type,
                        hqc.round
                    );
                    if let Some(new_bh) = lock.locked_block_hash {
                        ensure!(
                            hqc.block_hash == new_bh,
                            "CONSENSUS-009: justifying QC block_hash does not match replacement locked_block_hash"
                        );
                    }
                    let comm = self.active_committee();
                    self.verify_qc_for_height(&hqc, &comm)?;
                }
            }
        }
        Ok(())
    }

    /// Atomically persists per-height `BftLockState` AND records the `(height, round, "commit")`
    /// BFT vote BEFORE emitting a `Commit` vote (`CONSENSUS-002`, `CONSENSUS-003`, `CONSENSUS-009`).
    pub fn record_bft_commit_vote_with_lock(
        &self,
        height: u64,
        round: u32,
        block_hash: [u8; 32],
        lock: &BftLockState,
    ) -> Result<()> {
        ensure!(
            lock.height == height,
            "record_bft_commit_vote_with_lock height mismatch: lock.height={} != {height}",
            lock.height
        );
        self.verify_bft_lock_replacement(lock)?;
        let val = self.validator_address();
        self.provider.record_bft_commit_vote_with_lock(
            self.config.chain_id,
            &val,
            lock,
            round,
            block_hash,
        )
    }

    /// Durably records and fsyncs a BFT block proposal `(height, round, "proposal", block_hash)`
    /// BEFORE emitting the proposal envelope onto the P2P network (`[A-C06]`).
    pub fn record_bft_proposal_durably(
        &self,
        height: u64,
        round: u32,
        block_hash: [u8; 32],
    ) -> Result<()> {
        let val = self.validator_address();
        self.provider.record_bft_vote(
            self.config.chain_id,
            &val,
            height,
            round,
            "proposal",
            block_hash,
        )
    }

    pub fn load_bft_lock_state(&self) -> Result<Option<BftLockState>> {
        let val = self.validator_address();
        self.provider.load_bft_lock_state(self.config.chain_id, &val)
    }

    pub fn save_bft_lock_state(&self, lock: &BftLockState) -> Result<()> {
        let val = self.validator_address();
        self.provider
            .save_bft_lock_state(self.config.chain_id, &val, lock)
    }

    pub fn load_bft_lock_state_for_height(&self, height: u64) -> Result<Option<BftLockState>> {
        let val = self.validator_address();
        self.provider
            .load_bft_lock_state_for_height(self.config.chain_id, &val, height)
    }

    pub fn save_bft_lock_state_for_height(&self, lock: &BftLockState) -> Result<()> {
        self.verify_bft_lock_replacement(lock)?;
        let val = self.validator_address();
        self.provider
            .save_bft_lock_state_for_height(self.config.chain_id, &val, lock)
    }

    pub fn prune_bft_lock_states_below(&self, min_keep_height: u64) -> Result<usize> {
        let val = self.validator_address();
        self.provider
            .prune_bft_lock_states_below(self.config.chain_id, &val, min_keep_height)
    }

    /// Durably persists pending BFT equivocation evidence across validator restarts (`CONSENSUS-011`).
    pub fn persist_pending_evidence(&self, ev: &EquivocationEvidence) -> Result<()> {
        let rec = fort_state::PendingEvidenceRecord {
            evidence_id: ev.evidence_id(),
            height: ev.height(),
            offender: ev.offender(),
            evidence_json: serde_json::to_string(ev)?,
        };
        self.provider.persist_pending_evidence(rec)
    }

    /// Loads persisted pending BFT equivocation evidence records (`CONSENSUS-011`).
    pub fn list_pending_evidence(&self) -> Result<Vec<EquivocationEvidence>> {
        let recs = self.provider.list_pending_evidence()?;
        let mut out = Vec::with_capacity(recs.len());
        for rec in recs {
            if let Ok(ev) = serde_json::from_str::<EquivocationEvidence>(&rec.evidence_json) {
                out.push(ev);
            }
        }
        Ok(out)
    }

    pub fn remove_pending_evidence(&self, evidence_id: &[u8; 32]) -> Result<bool> {
        self.provider.remove_pending_evidence(evidence_id)
    }

    pub fn prune_pending_evidence_below(&self, min_height: u64) -> Result<usize> {
        self.provider.prune_pending_evidence_below(min_height)
    }

    /// Records and durably persists a cryptographically verified validator readiness vote
    /// from the pinned roster (`[P1-10]`, `NETWORK-003`), checking roster membership and
    /// `pubkey -> validator` derivation BEFORE expensive PQ verification, binding `genesis_hash`,
    /// and committing durably BEFORE mutating live RAM (`[P0-03]`)!
    /// Returns `Ok(true)` iff the vote was newly inserted (`[NODE-01]`).
    pub fn record_readiness_vote(&self, vote: SignedReadinessVote) -> Result<bool> {
        if !self.config.trusted_validators.is_empty()
            && !self.config.trusted_validators.contains(&vote.validator)
        {
            bail!("readiness vote signer not in trusted_validators roster");
        }
        if Address::from_pubkey(&vote.pubkey) != vote.validator {
            bail!("readiness vote pubkey does not derive validator address");
        }
        if !vote.verify_with_genesis(self.config.chain_id, Some(self.config.genesis_hash)) {
            bail!("invalid or wrong-genesis signed readiness vote signature");
        }
        let candidate_votes = {
            let hist = self.history.read().unwrap();
            if hist
                .readiness_votes
                .iter()
                .any(|v| v.validator == vote.validator && v.target_version == vote.target_version)
            {
                return Ok(false);
            }
            let mut v = hist.readiness_votes.clone();
            v.push(vote.clone());
            v
        };
        let votes_json: Vec<String> = candidate_votes
            .iter()
            .map(serde_json::to_string)
            .collect::<std::result::Result<Vec<_>, _>>()?;
        self.provider.update_chain_meta(&mut |meta| {
            meta.pending_upgrade_votes_json = votes_json.clone();
            true
        })?;
        let mut hist = self.history.write().unwrap();
        if !hist
            .readiness_votes
            .iter()
            .any(|v| v.validator == vote.validator && v.target_version == vote.target_version)
        {
            hist.readiness_votes.push(vote);
            return Ok(true);
        }
        Ok(false)
    }

    pub fn pending_readiness_votes(&self) -> Vec<SignedReadinessVote> {
        self.history.read().unwrap().readiness_votes.clone()
    }

    pub fn history_synced_floor(&self) -> u64 {
        self.history.read().unwrap().history_synced_floor
    }

    /// Immutable sparse checkpoint list for the public 4080 deployment.
    /// Verify what was actually persisted, including pre-existing rows on EFS.
    pub fn verify_4080_archive(&self) -> Result<()> {
        anyhow::ensure!(self.chain_id() == 4080 && self.trusted_validators().len() == 3);
        for &(height, expected) in ARCHIVE_4080 {
            let raw = self.provider.load_finality_certificate_json(height)?
                .ok_or_else(|| anyhow!("missing required checkpoint {height}"))?;
            let cert: FinalityCertificate = serde_json::from_str(&raw)?;
            anyhow::ensure!(cert.height == height && hex::encode(cert.block_hash) == expected,
                "checkpoint {height} differs from the pinned public history");
            // Full quorum, canonical block, parent and roots before the duplicate check.
            anyhow::ensure!(self.matches_recovery_pin(&cert), "checkpoint manifest differs at {height}");
            self.validate_historical_statement(&cert)?;
        }
        Ok(())
    }

    /// Called only after verifying a quorum against this node's pinned roster.
    /// Time the whole request, so a stalled backfill cannot renew a stale sample.
    pub(crate) fn observe_rpc_quorum(&self, ckpt: &StateCheckpoint, started: std::time::Instant) {
        if ckpt.height == 0 || self.state_roots().ok() != Some(ckpt.roots) {
            return;
        }
        // Check the persistent index once per poll, never per request. A later
        // reconciliation watermark alone does not prove earlier rows survived.
        if self.chain_id() == 4080 && !self.provider
            .first_certificate_heights(38)
            .is_ok_and(|rows| archive_present(&rows))
        {
            self.history.write().unwrap().quorum_observation = None;
            return;
        }
        let mut h = self.history.write().unwrap();
        if h.latest_height == ckpt.height && h.last_block_hash == ckpt.block_hash
            && h.finalized_height == ckpt.height && h.finalized_block_hash == ckpt.block_hash
        {
            h.quorum_observation = Some((started, ckpt.height, ckpt.block_hash, ckpt.roots.clone()));
        }
    }

    /// Records a freshly verified `> 2N/3` BFT quorum observation so P2P-only BFT validators
    /// and BFT RPC followers report `/readyz = 200 OK` without HTTP polling (`[D-HIGH-01]`).
    pub fn observe_bft_quorum(
        &self,
        height: u64,
        block_hash: [u8; 32],
        roots: StateRoots,
        started: std::time::Instant,
    ) {
        if height == 0 || self.state_roots().ok() != Some(roots) {
            return;
        }
        let mut h = self.history.write().unwrap();
        if h.latest_height == height
            && h.last_block_hash == block_hash
            && h.finalized_height == height
            && h.finalized_block_hash == block_hash
        {
            h.quorum_observation = Some((started, height, block_hash, roots));
        }
    }

    /// Sets the quorum observation freshness window used by `/readyz` and WebSocket head streams.
    /// Clamped to at least 45 seconds so transient P2P jitter or idle heartbeat intervals never
    /// spuriously flap `/readyz` to 503.
    pub fn set_quorum_freshness_window(&self, window: Duration) {
        let ms = (window.as_millis() as u64).max(45_000);
        self.quorum_freshness_window_ms
            .store(ms, std::sync::atomic::Ordering::Relaxed);
    }

    /// Readiness is local routing state, independent of the block production rate (`[NEW-O1]`):
    /// allows a configurable quorum observation grace window (default 150s, >= 2x idle heartbeat
    /// interval + 30s) and up to 2 newly finalized blocks in flight so transient P2P jitter,
    /// idle heartbeat spacing, or concurrent block commits never flap `/readyz` to 503.
    fn observed_tip(&self) -> Option<(u64, StateRoots)> {
        let h = self.history.read().unwrap();
        let (when, height, hash, roots) = h.quorum_observation.as_ref()?;
        let window_ms = self
            .quorum_freshness_window_ms
            .load(std::sync::atomic::Ordering::Relaxed)
            .max(45_000);
        let fresh_enough = when.elapsed() < std::time::Duration::from_millis(window_ms);
        let tip_aligned = (*height == h.latest_height
            && *height == h.finalized_height
            && *hash == h.last_block_hash
            && *hash == h.finalized_block_hash)
            || (h.finalized_height >= *height
                && h.finalized_height.saturating_sub(*height) <= 2
                && h.latest_height == h.finalized_height
                && h.last_block_hash == h.finalized_block_hash);
        if !(fresh_enough && tip_aligned) {
            return None;
        }
        let tip_roots = if h.finalized_height == *height {
            roots.clone()
        } else {
            self.provider.state_roots().unwrap_or_else(|_| roots.clone())
        };
        Some((h.finalized_height, tip_roots))
    }

    pub fn rpc_ready(&self) -> bool {
        self.observed_tip().is_some()
    }

    pub(crate) fn ready_head(&self) -> Option<BlockEvent> {
        let (height, roots) = self.observed_tip()?;
        let timestamp_ms = self.history.read().unwrap().last_timestamp_ms.unwrap_or(0);
        Some(BlockEvent {
            event: "head", chain_id: self.chain_id(), height, finalized_height: height,
            timestamp_ms,
            state_root: hex::encode(roots.state_root), accounts_root: hex::encode(roots.accounts_root),
            note_root: hex::encode(roots.note_root), nullifier_root: hex::encode(roots.nullifier_root),
            tx_count: 0,
        })
    }

    pub fn is_history_complete(&self) -> bool {
        let hist = self.history.read().unwrap();
        hist.latest_height == 0 || hist.history_synced_floor <= 1
    }

    /// Records and durably persists a locally verified multi-validator `FinalityCertificate`
    /// by height (`[P0-02]`, `[P0-04]`, `[P1-06]`), surfacing storage errors BEFORE mutating RAM!
    pub fn record_finality_certificate(&self, cert: FinalityCertificate) -> Result<()> {
        let h = cert.height;
        let bh = cert.block_hash;
        let cert_json = serde_json::to_string(&cert)?;
        self.provider.persist_finality_certificate(h, &cert_json)?;
        let current_finalized = self.history.read().unwrap().finalized_height;
        if h >= current_finalized {
            self.provider.update_chain_meta(&mut |meta| {
                if h >= meta.finalized_height {
                    meta.finalized_height = h;
                    meta.finalized_block_hash = bh;
                    true
                } else {
                    false
                }
            })?;
        }
        let mut hist = self.history.write().unwrap();
        hist.finality_certs.insert(h, cert.clone());
        while hist.finality_certs.len() > MAX_CACHED_FINALITY_CERTS {
            if let Some(oldest) = hist.finality_certs.keys().next().copied() {
                hist.finality_certs.remove(&oldest);
            } else {
                break;
            }
        }
        if h >= hist.finalized_height {
            hist.finalized_height = h;
            hist.finalized_block_hash = bh;
            hist.latest_finality_cert = Some(cert.clone());
        }
        drop(hist);
        let _ = self.finality_tx.send(cert);
        Ok(())
    }

    pub fn latest_finality_certificate(&self) -> Option<FinalityCertificate> {
        if let Some(c) = self.history.read().unwrap().latest_finality_cert.clone() {
            return Some(c);
        }
        self.provider
            .load_latest_finality_certificate_json()
            .ok()
            .flatten()
            .and_then(|j| serde_json::from_str::<FinalityCertificate>(&j).ok())
    }

    pub fn get_finality_certificate(&self, height: u64) -> Option<FinalityCertificate> {
        if let Some(c) = self.history.read().unwrap().finality_certs.get(&height).cloned() {
            return Some(c);
        }
        self.provider
            .load_finality_certificate_json(height)
            .ok()
            .flatten()
            .and_then(|j| serde_json::from_str::<FinalityCertificate>(&j).ok())
    }

    /// Returns the `FinalityCertificate` at the smallest height `>= min_height` across BOTH
    /// the bounded in-memory `BTreeMap` cache AND the indexed SQLite store (`[A02]`, `[P1-06]`),
    /// ensuring restarts/evictions always return the true nearest checkpoint!
    pub fn get_nearest_finality_certificate(&self, min_height: u64) -> Option<FinalityCertificate> {
        let mem_candidate = self
            .history
            .read()
            .unwrap()
            .finality_certs
            .range(min_height..)
            .next()
            .map(|(_, c)| c.clone());
        let disk_candidate = self
            .provider
            .load_nearest_finality_certificate_json(min_height)
            .ok()
            .flatten()
            .and_then(|j| serde_json::from_str::<FinalityCertificate>(&j).ok());
        match (mem_candidate, disk_candidate) {
            (Some(m), Some(d)) => {
                if d.height <= m.height {
                    Some(d)
                } else {
                    Some(m)
                }
            }
            (Some(m), None) => Some(m),
            (None, Some(d)) => Some(d),
            (None, None) => None,
        }
    }

    /// Subscribes to real-time `BlockEvent` notifications for WebSocket clients.
    pub fn subscribe_blocks(&self) -> tokio::sync::broadcast::Receiver<BlockEvent> {
        self.events_tx.subscribe()
    }

    /// Subscribes to real-time verified `FinalityCertificate` notifications for WebSocket clients.
    pub fn subscribe_finality(&self) -> tokio::sync::broadcast::Receiver<FinalityCertificate> {
        self.finality_tx.subscribe()
    }

    /// Subscribes to real-time pending transaction hash notifications for WebSocket clients.
    pub fn subscribe_pending_txs(&self) -> tokio::sync::broadcast::Receiver<[u8; 32]> {
        self.pending_tx_tx.subscribe()
    }

    /// Emits a pending transaction notification (used by `--role rpc` replicas after relaying a validated tx upstream).
    pub fn notify_relayed_pending_tx(&self, tx_hash: [u8; 32]) {
        let _ = self.pending_tx_tx.send(tx_hash);
    }

    /// Returns a snapshot `BlockEvent` describing the current chain tip.
    pub fn current_head_event(&self) -> Result<BlockEvent> {
        let roots = self.provider.state_roots()?;
        let (height, finalized_height, timestamp_ms) = {
            let h = self.history.read().unwrap();
            (h.latest_height, h.finalized_height, h.last_timestamp_ms.unwrap_or(0))
        };
        Ok(BlockEvent {
            event: "head",
            chain_id: self.config.chain_id,
            height,
            finalized_height,
            timestamp_ms,
            state_root: hex::encode(roots.state_root),
            accounts_root: hex::encode(roots.accounts_root),
            note_root: hex::encode(roots.note_root),
            nullifier_root: hex::encode(roots.nullifier_root),
            tx_count: 0,
        })
    }

    pub fn protocol_schedule(&self) -> &ProtocolSchedule {
        &self.config.protocol_schedule
    }

    /// Centralized V10–V14 QuorumCertificate verifier dispatching uniformly to storage-weighted
    /// `verify_weighted` when `enable_weighted_bft_committee()` is active (`CONSENSUS-001`, `[C-05]`).
    pub fn verify_qc_for_height(
        &self,
        qc: &QuorumCertificate,
        committee: &[Address],
    ) -> Result<()> {
        let excluded = self.excluded_validators();
        self.verify_qc_for_height_with_ancestors(qc, committee, self.provider.clone(), &excluded, &[])
    }

    pub fn verify_qc_for_height_with_provider(
        &self,
        qc: &QuorumCertificate,
        committee: &[Address],
        provider: Arc<dyn StateProvider>,
        excluded: &[Address],
    ) -> Result<()> {
        self.verify_qc_for_height_with_ancestors(qc, committee, provider, excluded, &[])
    }

    pub fn verify_qc_for_height_with_ancestors(
        &self,
        qc: &QuorumCertificate,
        committee: &[Address],
        provider: Arc<dyn StateProvider>,
        excluded: &[Address],
        ancestors: &[StagedBlockProposal],
    ) -> Result<()> {
        let params = self.active_protocol_params_with_ancestors(qc.height, ancestors);
        if params.protocol_version >= crate::upgrade::PROTOCOL_VERSION_V16_089 {
            ensure!(
                qc.profile == Some(params.consensus_profile_digest()),
                "DOCS-001: Protocol V16+ QC profile digest mismatch"
            );
        }
        if params.enable_weighted_bft_committee() {
            let seats = self
                .selected_weighted_committee_with_provider(provider, excluded)
                .seats;
            qc.verify_weighted_with_excluded(
                self.config.chain_id,
                self.config.genesis_hash,
                &seats,
                excluded,
            )
        } else {
            qc.verify(self.config.chain_id, self.config.genesis_hash, committee)
        }
    }

    /// Centralized V10–V14 TimeoutCertificate verifier dispatching uniformly to storage-weighted
    /// `verify_weighted` when `enable_weighted_bft_committee()` is active (`CONSENSUS-001`, `[C-05]`).
    pub fn verify_tc_for_height(
        &self,
        tc: &crate::bft::TimeoutCertificate,
        committee: &[Address],
    ) -> Result<()> {
        let excluded = self.excluded_validators();
        self.verify_tc_for_height_with_ancestors(tc, committee, self.provider.clone(), &excluded, &[])
    }

    pub fn verify_tc_for_height_with_provider(
        &self,
        tc: &crate::bft::TimeoutCertificate,
        committee: &[Address],
        provider: Arc<dyn StateProvider>,
        excluded: &[Address],
    ) -> Result<()> {
        self.verify_tc_for_height_with_ancestors(tc, committee, provider, excluded, &[])
    }

    pub fn verify_tc_for_height_with_ancestors(
        &self,
        tc: &crate::bft::TimeoutCertificate,
        committee: &[Address],
        provider: Arc<dyn StateProvider>,
        excluded: &[Address],
        ancestors: &[StagedBlockProposal],
    ) -> Result<()> {
        let params = self.active_protocol_params_with_ancestors(tc.height, ancestors);
        ensure!(
            tc.protocol_version == params.protocol_version,
            "CONSENSUS-005: TC protocol_version {} != active V{}",
            tc.protocol_version,
            params.protocol_version
        );
        if params.protocol_version >= crate::upgrade::PROTOCOL_VERSION_V16_089 {
            let expected_prof = params.consensus_profile_digest();
            let expected_croot = if params.enable_weighted_bft_committee() {
                let seats = self
                    .selected_weighted_committee_with_provider(provider.clone(), excluded)
                    .seats;
                if !seats.is_empty() {
                    crate::committee::compute_weighted_committee_root(&seats)
                } else {
                    compute_committee_root(committee)
                }
            } else {
                compute_committee_root(committee)
            };
            for v in &tc.votes {
                ensure!(
                    v.committee_root == Some(expected_croot) && v.profile == Some(expected_prof),
                    "CONSENSUS-005: V16+ TC vote (committee_root, profile) mismatch"
                );
            }
        }
        if params.enable_weighted_bft_committee() {
            let seats = self
                .selected_weighted_committee_with_provider(provider, excluded)
                .seats;
            tc.verify_weighted_with_excluded(
                self.config.chain_id,
                self.config.genesis_hash,
                &seats,
                excluded,
            )
        } else {
            tc.verify(self.config.chain_id, self.config.genesis_hash, committee)
        }
    }

    /// Unified finality certificate verification enforcing immutable `D(e)` weighted `> 2/3`
    /// supermajority on weighted V13+ committees and strict BFT quorum otherwise (`STORAGE-003`).
    pub fn verify_finality_certificate_for_height(
        &self,
        cert: &FinalityCertificate,
    ) -> Result<()> {
        let params = self.active_protocol_params(cert.height);
        let excluded = self.excluded_validators();
        let excluded_set: HashSet<Address> = excluded.iter().copied().collect();
        if params.enable_weighted_bft_committee() {
            ensure!(
                cert.chain_id == self.config.chain_id
                    && cert.genesis_hash == self.config.genesis_hash,
                "weighted finality certificate network domain mismatch"
            );
            ensure!(
                cert.attestations.len() <= 256,
                "weighted finality certificate too many attestations ({})",
                cert.attestations.len()
            );
            let sel = self.selected_weighted_committee();
            if (!sel.frozen_fallback || !sel.is_bootstrap_committee) && !sel.seats.is_empty() {
                let weight_map: HashMap<Address, u128> = sel
                    .seats
                    .iter()
                    .map(|s| (s.validator, u128::from(s.weight)))
                    .collect();
                let total_weight: u128 = sel.seats.iter().map(|s| u128::from(s.weight)).sum();
                ensure!(
                    total_weight > 0,
                    "weighted finality certificate total_weight must be > 0"
                );
                let mut seen = HashSet::new();
                let mut signed_weight: u128 = 0;
                for att in &cert.attestations {
                    ensure!(
                        att.height == cert.height
                            && att.block_hash == cert.block_hash
                            && att.roots == cert.roots
                            && att.manifest_hash == cert.manifest_hash
                            && att.verify(self.config.chain_id, self.config.genesis_hash),
                        "weighted finality certificate contains invalid attestation"
                    );
                    if excluded_set.contains(&att.validator) {
                        continue;
                    }
                    if seen.insert(att.validator) {
                        if let Some(&w) = weight_map.get(&att.validator) {
                            signed_weight = signed_weight.saturating_add(w);
                        }
                    }
                }
                ensure!(
                    crate::committee::has_weighted_supermajority(signed_weight, total_weight),
                    "weighted finality certificate insufficient quorum ({signed_weight}/{total_weight})"
                );
                return Ok(());
            }
        }
        if !self.config.trusted_validators.is_empty() || params.enable_bft_consensus() {
            let roster: Vec<Address> = if params.enable_bft_consensus() {
                self.active_committee()
            } else {
                self.config.trusted_validators.clone()
            };
            let min_q = crate::upgrade::effective_quorum_threshold(
                self.config.chain_id,
                params.protocol_version,
                roster.len(),
            )
            .max(1);
            cert.check_quorum(
                self.config.chain_id,
                self.config.genesis_hash,
                Some(&roster),
                min_q,
            )
            .map_err(|reason| anyhow!("invalid sync certificate: {reason}"))?;
        }
        Ok(())
    }

    /// Deterministic post-execution V13/V14 consensus subsystem staging & `STORAGE-002` canonical
    /// pre-header `batch.meta`/`batch.chain_meta_ext`/`batch.supply_ext` finalization (`MONETARY-001`,
    /// `MONETARY-004`, `MONETARY-008/011`, `STORAGE-002`, `STORAGE-014`, `CONSENSUS-001/012`).
    ///
    /// Shared identically across `build_block_proposal_with_ancestors`,
    /// `validate_block_proposal_with_ancestors`, `apply_verified_block`, and `replay_block_with_policy`.
    /// Populates `batch.meta`, `batch.chain_meta_ext`, and `batch.supply_ext` STRICTLY BEFORE calling
    /// `preview_batch_roots_staged(batch)` so `BlockHeader.state_root` matches post-commit
    /// `provider.state_roots().state_root` bit-for-bit across upgrade signals, fee updates,
    /// equivocations, and epoch settlements!
    #[allow(clippy::too_many_arguments)]
    fn stage_post_exec_subsystems(
        base_provider: Arc<dyn StateProvider>,
        chain_id: u64,
        genesis_hash: [u8; 32],
        height: u64,
        proposer: Address,
        upgrade_signal: Option<u32>,
        active_params: &ProtocolParams,
        excluded_now: &[Address],
        next_excluded: &[Address],
        bootstrap_next_active: &[Address],
        proposer_bft_weight: u128,
        post_fee_supply: Option<crate::economics::SupplySnapshot>,
        next_supply_ext: fort_state::SupplyStateExt,
        mut consensus_meta_base: ChainMeta,
        effective_verified_seals: &[([u8; 32], u64)],
        attached_seals: &[&fort_crypto::KoalaBatchSeal],
        exec_roots: StateRoots,
        batch: &mut StateWriteBatch,
    ) -> Result<(
        StateRoots,
        Option<[u8; 32]>,
        Option<[u8; 32]>,
        Option<[u8; 32]>,
        Option<fort_state::SupplyState>,
        Option<[u8; 32]>,
        bool,
    )> {
        let epoch_cfg = crate::epoch::EpochConfig {
            chain_id,
            ..Default::default()
        };
        let is_v13 = active_params.protocol_version >= crate::upgrade::PROTOCOL_VERSION_V13_080;
        let is_epoch_boundary = is_v13
            && active_params.allow_storage_consensus
            && height > 0
            && epoch_cfg.blocks_per_epoch > 0
            && height % epoch_cfg.blocks_per_epoch == 0;

        let mut drained_seal_work: Vec<crate::economics::VerifiedSealWork> = Vec::new();
        if !effective_verified_seals.is_empty() || is_epoch_boundary {
            let overlay: Arc<dyn StateProvider> = Arc::new(fort_state::ChainedStateOverlay::new(
                base_provider.clone(),
                vec![(Arc::new(batch.clone()), exec_roots)],
            )?);
            let pne = crate::prover_network::ProverNetworkEngine::new(overlay);
            // `MONETARY-004`: Fund prover escrow strictly from explicit user prover fees (`0` here;
            // never conjure unbacked FORT!) and align work draining strictly with epoch settlement.
            let (work, maybe_pne_batch) = pne.stage_block_seals_with_settlement_drain(
                height,
                is_epoch_boundary,
                effective_verified_seals,
                attached_seals,
                0,
            )?;
            drained_seal_work = work;
            if let Some(sbatch) = maybe_pne_batch {
                if !sbatch.storage.is_empty() {
                    for (k, v) in sbatch.storage {
                        batch.storage.insert(k, v);
                    }
                }
            }
        }

        let mut final_supply = post_fee_supply;
        let mut epoch_settled = false;
        let mut new_notes_grew = false;
        if is_v13 && active_params.allow_storage_consensus {
            let overlay: Arc<dyn StateProvider> = if batch.storage.is_empty() {
                base_provider.clone()
            } else {
                Arc::new(fort_state::ChainedStateOverlay::new(
                    base_provider.clone(),
                    vec![(Arc::new(batch.clone()), exec_roots)],
                )?)
            };
            let epoch_eng = crate::epoch::EpochEngine::new(overlay.clone(), epoch_cfg.clone());
            let epoch_st = epoch_eng.load_state().unwrap_or_default();
            // `MONETARY-001` / `CONSENSUS-012`: Use the unified synchronized epoch helper shared with `scheduler.rs`!
            let current_epoch = current_consensus_epoch(
                overlay.clone(),
                chain_id,
                height,
                epoch_cfg.blocks_per_epoch,
            );
            // Record deterministic BFT attestation weight for registered storage providers (no-op if unregistered).
            if proposer_bft_weight > 0 && !epoch_st.providers.is_empty() {
                let att_batch = epoch_eng.stage_record_bft_attestation_weights(
                    current_epoch,
                    &[(proposer, proposer_bft_weight)],
                )?;
                if !att_batch.storage.is_empty() {
                    for (k, v) in att_batch.storage {
                        batch.storage.insert(k, v);
                    }
                }
            }
            if is_epoch_boundary {
                let post_att_overlay: Arc<dyn StateProvider> =
                    Arc::new(fort_state::ChainedStateOverlay::new(
                        base_provider.clone(),
                        vec![(Arc::new(batch.clone()), exec_roots)],
                    )?);
                let beacon_eng =
                    crate::beacon::BeaconEngine::new(post_att_overlay.clone(), genesis_hash);
                let committee_weights: Vec<(Address, u64)> = post_att_overlay
                    .get_chain_meta_ext()
                    .ok()
                    .and_then(|ext| {
                        ext.active_committee
                            .filter(|c| !c.is_bootstrap_committee && !c.seats.is_empty())
                            .map(|c| {
                                c.seats
                                    .into_iter()
                                    .map(|s| (s.validator, s.weight.max(1)))
                                    .collect::<Vec<_>>()
                            })
                    })
                    .unwrap_or_else(|| {
                        bootstrap_next_active
                            .iter()
                            .map(|&a| (a, 1u64))
                            .collect()
                    });
                let committee_len = committee_weights.len();
                let min_reveals = if active_params.enable_v17_hardening() {
                    crate::beacon::dynamic_min_beacon_reveals(
                        committee_len,
                        epoch_cfg.min_beacon_reveals,
                    )
                } else {
                    epoch_cfg.min_beacon_reveals
                };
                // `CONSENSUS-003`: Under V17+, weight beacon quorum by FIP-109 committee weight
                // (`revealed_weight * 3 > total_committee_weight`) in addition to `min_reveals`.
                let (beacon_rec, beacon_batch) = if active_params.enable_v17_hardening() {
                    beacon_eng.stage_finalize_epoch_weighted(
                        current_epoch,
                        min_reveals,
                        Some(&committee_weights),
                    )?
                } else {
                    beacon_eng.stage_finalize_epoch(current_epoch, min_reveals)?
                };
                if !beacon_batch.storage.is_empty() {
                    for (k, v) in beacon_batch.storage {
                        batch.storage.insert(k, v);
                    }
                }
                let epoch_eng2 =
                    crate::epoch::EpochEngine::new(post_att_overlay.clone(), epoch_cfg.clone());
                let arch_svc = crate::archive_service::ArchiveService::new(post_att_overlay.clone());
                let por_eng = crate::por::PorAuditEngine::new(post_att_overlay.clone());
                let pne2 =
                    crate::prover_network::ProverNetworkEngine::new(post_att_overlay.clone());
                let mut prover_payout_addresses = pne2
                    .payout_addresses_for_work(&drained_seal_work)
                    .unwrap_or_default();
                // `MONETARY-004` / `PRIVACY-002`: Also resolve registered `forts2:` addresses for
                // prior-epoch maturing `ProofNetwork` pending liabilities (even if the prover did
                // not submit new seals in the maturity epoch).
                if let Ok(ep_st_pending) = epoch_eng2.load_state() {
                    for liab in &ep_st_pending.pending_liabilities {
                        if !liab.matured
                            && !liab.cancelled
                            && liab.pillar == crate::RewardPillar::ProofNetwork
                            && !prover_payout_addresses.contains_key(&liab.payout_commitment)
                        {
                            if let Ok(Some(addr)) =
                                pne2.get_prover_payout_address(&liab.payout_commitment)
                            {
                                prover_payout_addresses.insert(liab.payout_commitment, addr);
                            }
                        }
                    }
                }
                let work_weights = crate::epoch::EpochWorkWeights {
                    archive_shards_by_provider: arch_svc
                        .confirmed_shards_by_provider()
                        .unwrap_or_default(),
                    bft_weight_by_provider: epoch_eng2
                        .bft_attestation_weights_for_epoch(current_epoch)
                        .unwrap_or_default(),
                    por_audits_by_provider: por_eng
                        .por_passed_credits_for_epoch(current_epoch)
                        .unwrap_or_default(),
                    prover_payout_addresses,
                };
                let base_supply = final_supply
                    .clone()
                    .unwrap_or_else(|| crate::economics::SupplySnapshot::genesis_baseline(chain_id));
                let (receipt, epoch_batch) = epoch_eng2.stage_settle_epoch(
                    current_epoch,
                    &beacon_rec,
                    drained_seal_work,
                    &work_weights,
                    excluded_now,
                    &base_supply,
                )?;
                for (k, v) in epoch_batch.storage {
                    batch.storage.insert(k, v);
                }
                if !epoch_batch.new_notes.is_empty() {
                    batch.new_notes.extend(epoch_batch.new_notes);
                    new_notes_grew = true;
                }
                // `STORAGE-014`: Prune settled epoch PoR challenge & credit keys cleanly.
                if let Ok(prune_batch) = por_eng.stage_prune_epoch(current_epoch) {
                    for (k, v) in prune_batch.storage {
                        batch.storage.insert(k, v);
                    }
                }
                final_supply = Some(receipt.next_supply_snapshot);
                epoch_settled = true;
            }
        }

        // `MONETARY-008/011`: Verify supply invariants with `next_supply_ext` and bind `supply_root_with_ext`!
        let (final_supply_state, final_supply_root) = if active_params.enable_fip104_supply_root() {
            let sup = final_supply
                .unwrap_or_else(|| crate::economics::SupplySnapshot::genesis_baseline(chain_id));
            sup.verify_invariants_for_chain_with_ext(chain_id, &next_supply_ext)?;
            let st = fort_state::SupplyState::from(sup);
            let sroot = st.supply_root_with_ext(&next_supply_ext);
            (Some(st), Some(sroot))
        } else {
            (consensus_meta_base.supply_snapshot.clone(), None)
        };
        consensus_meta_base.supply_snapshot = final_supply_state.clone();
        consensus_meta_base.excluded_validators = next_excluded.to_vec();

        // Compute `next_meta_ext` over the post-subsystem overlay so an epoch settlement that JUST
        // ran immediately reflects updated `EpochEngine` state and passes former `active_committee`
        // as `prev_committee` (`CONSENSUS-001` / `STORAGE-002`)!
        let post_sub_overlay: Arc<dyn StateProvider> =
            if epoch_settled || !batch.storage.is_empty() {
                Arc::new(fort_state::ChainedStateOverlay::new(
                    base_provider.clone(),
                    vec![(Arc::new(batch.clone()), exec_roots)],
                )?)
            } else {
                base_provider.clone()
            };
        let next_meta_ext = Self::compute_next_chain_meta_ext_static(
            chain_id,
            post_sub_overlay,
            height,
            proposer,
            upgrade_signal,
            next_excluded,
            bootstrap_next_active,
            epoch_settled,
        );
        if new_notes_grew {
            batch.precomputed_transition = None;
        }
        // `STORAGE-002`: Populate `batch.meta`, `batch.chain_meta_ext`, and `batch.supply_ext`
        // STRICTLY BEFORE computing `final_roots` via `preview_batch_roots_staged(batch)`!
        // Always persist `Some(next_supply_ext)` when FIP-104 supply tracking or deferred/sponsor
        // mutations are present so draining escrow/budgets back to 0 explicitly zeroes `supply_ext`
        // across Chained HotStuff overlays and `commit_batch` (`CRITICAL-01`).
        batch.meta = Some(consensus_meta_base);
        batch.chain_meta_ext = if next_meta_ext.is_empty() {
            None
        } else {
            Some(next_meta_ext)
        };
        batch.supply_ext = if active_params.enable_fip104_supply_root()
            || !next_supply_ext.is_empty()
            || !batch.deferred_updates.is_empty()
            || !batch.sponsor_updates.is_empty()
        {
            Some(next_supply_ext)
        } else {
            None
        };

        let final_roots = base_provider.preview_batch_roots_staged(batch)?;

        let (beacon_root, storage_root, archive_manifest_root) = if is_v13 {
            let final_overlay: Arc<dyn StateProvider> = if batch.storage.is_empty() {
                base_provider
            } else {
                Arc::new(fort_state::ChainedStateOverlay::new(
                    base_provider,
                    vec![(Arc::new(batch.clone()), final_roots)],
                )?)
            };
            let br = crate::beacon::BeaconEngine::new(final_overlay.clone(), genesis_hash)
                .beacon_root()?;
            let sr = crate::epoch::EpochEngine::new(final_overlay.clone(), epoch_cfg)
                .storage_root()?;
            let ar = crate::archive_service::ArchiveService::new(final_overlay)
                .archive_manifest_root()?;
            (Some(br), Some(sr), Some(ar))
        } else {
            (None, None, None)
        };

        Ok((
            final_roots,
            beacon_root,
            storage_root,
            archive_manifest_root,
            final_supply_state,
            final_supply_root,
            epoch_settled,
        ))
    }

    pub fn active_protocol_params(&self, height: u64) -> ProtocolParams {
        self.active_protocol_params_with_ancestors(height, &[])
    }

    /// Resolves active `ProtocolParams` at `height` taking uncommitted Chained HotStuff ancestor
    /// headers into account so upgrade signaling activations agree across `BftEngine` and `node.rs` (`[H-04]`).
    pub fn active_protocol_params_with_ancestors(
        &self,
        height: u64,
        ancestors: &[StagedBlockProposal],
    ) -> ProtocolParams {
        let (latest_height, mut act, mut recent, votes, mut excluded_now) = {
            let h = self.history.read().unwrap();
            (
                h.latest_height,
                h.activated_upgrades.clone(),
                h.recent_headers.iter().cloned().collect::<Vec<_>>(),
                h.readiness_votes.clone(),
                h.excluded_validators.clone(),
            )
        };
        for anc in ancestors {
            if anc.block.header.height > latest_height {
                recent.push(anc.block.header.clone());
                if recent.len() > 256 {
                    recent.remove(0);
                }
                for (&v, &h) in &anc.next_activated {
                    act.entry(v).or_insert(h);
                }
                for addr in &anc.newly_excluded {
                    if !excluded_now.contains(addr) {
                        excluded_now.push(*addr);
                    }
                }
            }
        }
        excluded_now.sort();
        excluded_now.dedup();
        let active_provider: Arc<dyn StateProvider> = if ancestors.is_empty() {
            self.provider.clone()
        } else {
            fort_state::ChainedStateOverlay::new(
                self.provider.clone(),
                ancestors
                    .iter()
                    .map(|a| (a.batch.clone(), a.roots))
                    .collect(),
            )
            .map(|o| Arc::new(o) as Arc<dyn StateProvider>)
            .unwrap_or_else(|_| self.provider.clone())
        };
        if height > latest_height {
            self.resolve_signaling_activations_with_provider(
                active_provider,
                &excluded_now,
                height,
                &recent,
                &votes,
                &mut act,
            );
        }
        self.config
            .protocol_schedule
            .params_for_height_with_activations(height, &act)
            .clone()
    }

    pub fn is_durable_signer(&self) -> bool {
        self.provider.is_durable_signer()
    }

    /// Returns a structured per-root signer continuity & build attestation summary (`[A01]`).
    pub fn signer_status_summary(&self) -> Result<SignerStatusSummary> {
        let validator = self.validator_address();
        let durable_signer = self.provider.is_durable_signer();
        let fencing = self.provider.signer_fencing_info();
        let lock_fenced = durable_signer && fencing.is_some();
        let signer_initialized = self
            .provider
            .is_signer_initialized(self.config.chain_id, &validator)?;
        let recorded = self
            .provider
            .get_signed_checkpoint_hashes(self.config.chain_id, &validator)?;
        let signed_count = recorded.len();
        let last = recorded.iter().next_back();
        Ok(SignerStatusSummary {
            validator: validator.to_bech32m(),
            durable_signer,
            lock_fenced,
            fencing_token: fencing.as_ref().map(|(_, t)| *t),
            lease_holder_id: fencing.map(|(h, _)| h),
            signer_initialized,
            signed_count,
            highest_signed_height: last.map(|(h, _)| *h),
            highest_signed_block_hash: last.map(|(_, hash)| hex::encode(hash)),
            build_version: env!("CARGO_PKG_VERSION").to_string(),
            build_git_sha: option_env!("FORT_GIT_SHA").map(str::to_string),
            image_digest: std::env::var("FORT_IMAGE_DIGEST").ok().filter(|s| !s.trim().is_empty()),
        })
    }

    /// Returns the durable per-peer certificate sync cursor (`[A07]`).
    pub fn cert_sync_peer_cursor(&self, peer_base_url: &str) -> u64 {
        let key = peer_base_url.trim_end_matches('/');
        self.provider
            .get_chain_meta()
            .ok()
            .and_then(|m| m.cert_sync_peer_cursors.get(key).copied())
            .unwrap_or(0)
    }

    /// Persists the durable per-peer certificate sync cursor inside `ChainMeta` without affecting
    /// cross-validator `manifest_hash` (`[A07]`).
    pub fn set_cert_sync_peer_cursor(&self, peer_base_url: &str, cursor: u64) -> Result<()> {
        let key = peer_base_url.trim_end_matches('/').to_string();
        self.provider.update_chain_meta(&mut |meta| {
            let cur = meta.cert_sync_peer_cursors.get(&key).copied().unwrap_or(0);
            if cursor > cur {
                meta.cert_sync_peer_cursors.insert(key.clone(), cursor);
                if cursor > meta.cert_sync_cursor {
                    meta.cert_sync_cursor = cursor;
                }
                true
            } else {
                false
            }
        })
    }

    pub(crate) fn certificate_index(&self) -> Result<fort_state::provider::CertificateIndex> {
        self.provider.certificate_index()
    }

    pub(crate) fn mark_reconciled(&self, height: u64) -> Result<()> {
        self.provider.mark_reconciled(height)
    }

    /// Returns the durable per-peer rotating certificate reconciliation cursor (`[A07]`).
    pub fn cert_reconcile_peer_cursor(&self, peer_base_url: &str) -> u64 {
        let key = peer_base_url.trim_end_matches('/');
        self.provider
            .get_chain_meta()
            .ok()
            .and_then(|m| m.cert_reconcile_peer_cursors.get(key).copied())
            .unwrap_or(0)
    }

    /// Persists the durable per-peer rotating reconciliation cursor (permits wrapping back to `0` at EOF `[A07]`).
    pub fn set_cert_reconcile_peer_cursor(&self, peer_base_url: &str, cursor: u64) -> Result<()> {
        let key = peer_base_url.trim_end_matches('/').to_string();
        self.provider.update_chain_meta(&mut |meta| {
            let prev = meta
                .cert_reconcile_peer_cursors
                .get(&key)
                .copied()
                .unwrap_or(0);
            if cursor != prev {
                meta.cert_reconcile_peer_cursors.insert(key.clone(), cursor);
                true
            } else {
                false
            }
        })
    }

    /// Registers or replaces a FIP-103 fee-sponsor budget durably (`[A15]`).
    pub fn register_sponsor_budget(&self, budget: fort_state::SponsorBudget) -> Result<()> {
        self.provider.register_sponsor_budget(budget)
    }

    /// Returns a bounded page of persisted finality certificate heights strictly above `after_height`
    /// plus the total indexed count (`[A07]`).
    pub fn list_finality_certificate_heights_paged(
        &self,
        after_height: u64,
        limit: usize,
    ) -> Result<(Vec<u64>, u64)> {
        let capped = limit.clamp(1, 1000);
        let (mut page, total) = self
            .provider
            .list_finality_certificate_heights_paged(after_height, capped)?;
        // Include any in-memory certificates not yet persisted above `after_height`, bounded by `capped`.
        let mem_heights: Vec<u64> = self
            .history
            .read()
            .unwrap()
            .finality_certs
            .keys()
            .copied()
            .filter(|h| *h > after_height)
            .collect();
        let mut extra = 0u64;
        for h in mem_heights {
            if !page.contains(&h) {
                page.push(h);
                if page.len() <= capped {
                    extra += 1;
                }
            }
        }
        page.sort_unstable();
        page.dedup();
        page.truncate(capped);
        Ok((page, total.max(total.saturating_add(extra))))
    }

    /// Returns a bounded page of full `FinalityCertificate` objects strictly above `after_height` (`[A07]`).
    pub fn list_finality_certificates_paged(
        &self,
        after_height: u64,
        limit: usize,
    ) -> Result<Vec<FinalityCertificate>> {
        let capped = limit.clamp(1, 256);
        let mut by_height: BTreeMap<u64, FinalityCertificate> = BTreeMap::new();
        for (h, j) in self
            .provider
            .list_finality_certificate_jsons_paged(after_height, capped)?
        {
            if let Ok(c) = serde_json::from_str::<FinalityCertificate>(&j) {
                by_height.insert(h, c);
            }
        }
        for (h, c) in &self.history.read().unwrap().finality_certs {
            if *h > after_height {
                by_height.entry(*h).or_insert_with(|| c.clone());
            }
        }
        Ok(by_height.into_values().take(capped).collect())
    }

    /// Lists ALL persisted `FinalityCertificate`s in ascending height order (`[A02]`).
    pub fn list_finality_certificates(&self) -> Result<Vec<FinalityCertificate>> {
        let mut by_height: BTreeMap<u64, FinalityCertificate> = BTreeMap::new();
        for (h, j) in self.provider.list_finality_certificate_jsons()? {
            if let Ok(c) = serde_json::from_str::<FinalityCertificate>(&j) {
                by_height.insert(h, c);
            }
        }
        for (h, c) in &self.history.read().unwrap().finality_certs {
            by_height.entry(*h).or_insert_with(|| c.clone());
        }
        Ok(by_height.into_values().collect())
    }

    /// Independently validates an externally provided historical `FinalityCertificate` against:
    /// 1. Trusted validator roster, quorum threshold (`>= 2` when roster >= 3, else `>= 1`), chain ID, and genesis hash;
    /// 2. Local canonical block header at `cert.height` (`block_hash`, `state_root`, `accounts_root`, `note_root`, `nullifier_root`);
    /// 3. Parent linkage to canonical height `cert.height - 1` (or genesis at height 1) (`[A02]`).
    /// Never recreates or synthesizes signatures; rejects unverified or mismatched certificates!
    pub fn import_verified_finality_certificate(&self, cert: FinalityCertificate) -> Result<bool> {
        if cert.height > self.latest_height() {
            bail!(
                "cannot import finality certificate at future height {} above local height {}",
                cert.height,
                self.latest_height()
            );
        }
        self.validate_historical_statement(&cert)?;
        if let Some(old) = self.provider.load_finality_certificate_json(cert.height)? {
            let previous = serde_json::from_str::<FinalityCertificate>(&old).ok();
            let reason = match &previous {
                Some(prior) if prior.height == cert.height => {
                    if self.validate_historical_statement(prior).is_ok() {
                        // Different quorum sets may certify the same statement.
                        anyhow::ensure!(prior.manifest_hash == cert.manifest_hash,
                            "conflicting verified manifests at {}", cert.height);
                        return Ok(false);
                    }
                    prior.check_quorum(self.chain_id(), self.genesis_hash(),
                        Some(self.trusted_validators()), 2).err().unwrap_or("canonical_mismatch")
                }
                Some(_) => "stored_height",
                None => "stored_encoding",
            };
            // An untrusted incoming record cannot trigger an unrestricted rewrite.
            // Restrict repairs to pinned 4080 history, no later than the finalised tip,
            // with the exact release statement checked against the local chain.
            let height = cert.height;
            anyhow::ensure!(self.chain_id() == 4080 && self.trusted_validators().len() == 3
                && self.covered_by_finality(&cert) && self.matches_recovery_pin(&cert),
                "invalid persisted certificate requires pinned recovery at {height}");
            let new = serde_json::to_string(&cert)?;
            anyhow::ensure!(self.provider.repair_finality_row(height, &old, &new)?,
                            "historical certificate repair conflict at {height}");
            let mut history = self.history.write().unwrap();
            if let Some(row) = history.finality_certs.get_mut(&height) {
                *row = cert.clone();
            }
            if history.latest_finality_cert.as_ref().is_some_and(|c| c.height == height) {
                history.latest_finality_cert = Some(cert);
            }
            tracing::info!(height, reason, "repaired pinned historical certificate");
            return Ok(true);
        }
        if self.get_finality_certificate(cert.height).is_some() {
            // A cache entry cannot stand in for a missing durable historical row.
            if self.covered_by_finality(&cert) && self.matches_recovery_pin(&cert) {
                self.provider.persist_finality_certificate(cert.height, &serde_json::to_string(&cert)?)?;
                return Ok(true);
            }
            return Ok(false);
        }
        self.record_finality_certificate(cert)?;
        Ok(true)
    }

    fn covered_by_finality(&self, cert: &FinalityCertificate) -> bool {
        let history = self.history.read().unwrap();
        cert.height < history.finalized_height || (cert.height == history.finalized_height
            && cert.block_hash == history.finalized_block_hash)
    }

    /// Explicit operator repair. Preflight the entire immutable bundle before
    /// touching a row. Do not initialise a signer or advance either watermark.
    pub fn repair_4080_history(&self, dir: &std::path::Path) -> Result<usize> {
        anyhow::ensure!(self.chain_id() == 4080 && self.trusted_validators().len() == 3
            && self.trusted_validators().iter().collect::<std::collections::HashSet<_>>().len() == 3,
            "expected three pinned 4080 validators");
        let mut rows = Vec::new();
        for &(height, _) in ARCHIVE_4080 {
            let raw = std::fs::read(dir.join(format!("height-{height}.json")))?;
            let cert: FinalityCertificate = serde_json::from_slice(&raw)?;
            anyhow::ensure!(cert.height == height && self.matches_recovery_pin(&cert)
                && self.covered_by_finality(&cert), "checkpoint {height} outside pinned finality");
            self.validate_historical_statement(&cert)?;
            if let Some(old) = self.provider.load_finality_certificate_json(height)? {
                if let Ok(prior) = serde_json::from_str::<FinalityCertificate>(&old) {
                    if prior.height == height && self.validate_historical_statement(&prior).is_ok() {
                        anyhow::ensure!(prior.manifest_hash == cert.manifest_hash,
                            "conflicting verified manifests at {height}");
                        continue;
                    }
                }
            }
            rows.push(cert);
        }
        let mut repaired = 0;
        for row in rows {
            repaired += usize::from(self.import_verified_finality_certificate(row)?);
        }
        self.verify_4080_archive()?;
        Ok(repaired)
    }

    pub(crate) fn matches_recovery_pin(&self, cert: &FinalityCertificate) -> bool {
        self.chain_id() == 4080 && ARCHIVE_4080.iter().any(|(h, digest)|
            *h == cert.height && hex::encode(cert.block_hash) == *digest)
            && RECOVERY_MANIFESTS.iter().any(|(h, digest)|
                *h == cert.height && hex::encode(cert.manifest_hash) == *digest)
    }

    pub(crate) fn validate_historical_statement(&self, cert: &FinalityCertificate) -> Result<()> {
        let blk = self.get_block(cert.height).ok_or_else(|| {
            anyhow!(
                "cannot import finality certificate at height {}: canonical local block missing",
                cert.height
            )
        })?;
        // [A-H04] Under V10+ BFT, validate certificates against the active committee matching
        // `blk.header.committee_root` (excluding equivocators), never un-excluded `trusted_validators`!
        let active_params_cert = self.active_protocol_params(cert.height);
        let v10_bft = active_params_cert.enable_bft_consensus();
        let weighted_bft = active_params_cert.enable_weighted_bft_committee();
        let selected_weighted = if weighted_bft {
            Some(self.selected_weighted_committee())
        } else {
            None
        };
        let active_comm_owned: Option<Vec<Address>> = if self.config.trusted_validators.is_empty()
            && selected_weighted
                .as_ref()
                .map(|s| s.frozen_fallback)
                .unwrap_or(true)
        {
            None
        } else if v10_bft {
            let cur_active = self.active_committee();
            let weighted_root_match = selected_weighted.as_ref().and_then(|sel| {
                let expected = if (!sel.frozen_fallback
                    || !sel.is_bootstrap_committee
                    || blk.header.protocol_version >= crate::upgrade::PROTOCOL_VERSION_V16_089)
                    && !sel.seats.is_empty()
                {
                    crate::committee::compute_weighted_committee_root(&sel.seats)
                } else {
                    compute_committee_root(&cur_active)
                };
                if blk.header.committee_root == Some(expected) {
                    let mut v: Vec<Address> = sel.seats.iter().map(|s| s.validator).collect();
                    v.sort();
                    v.dedup();
                    Some(v)
                } else {
                    None
                }
            });
            if let Some(w_addrs) = weighted_root_match {
                Some(w_addrs)
            } else if blk.header.committee_root == Some(compute_committee_root(&cur_active)) {
                Some(cur_active)
            } else {
                None
            }
            .or_else(|| {
                let mut prior_excluded: Vec<Address> = Vec::new();
                let mut complete_walk = true;
                for h in 1..cert.height {
                    if let Some(prev_blk) = self.get_block(h) {
                        for ev in &prev_blk.equivocation_evidence {
                            let off = ev.offender();
                            if !prior_excluded.contains(&off) {
                                prior_excluded.push(off);
                            }
                        }
                    } else {
                        complete_walk = false;
                        break;
                    }
                }
                let hist_comm = active_bft_committee(&self.config.trusted_validators, &prior_excluded);
                let hist_root_matches = if !complete_walk {
                    false
                } else if blk.header.committee_root == Some(compute_committee_root(&hist_comm)) {
                    true
                } else if blk.header.protocol_version >= crate::upgrade::PROTOCOL_VERSION_V16_089
                    && !hist_comm.is_empty()
                {
                    let mut fallback_seats: Vec<crate::committee::WeightedSeat> = hist_comm
                        .iter()
                        .map(|&v| crate::committee::WeightedSeat {
                            validator: v,
                            operator_id: fort_crypto::sha3_256(v.as_bytes()),
                            weight: 1,
                        })
                        .collect();
                    fallback_seats.sort_by_key(|s| s.validator);
                    fallback_seats.dedup_by_key(|s| s.validator);
                    blk.header.committee_root
                        == Some(crate::committee::compute_weighted_committee_root(
                            &fallback_seats,
                        ))
                } else {
                    false
                };
                if hist_root_matches {
                    Some(hist_comm)
                } else {
                    None
                }
            })
            .ok_or_else(|| {
                anyhow!(
                    "historical V10+ finality certificate at height {}: cannot verify committee_root against active committee",
                    cert.height
                )
            })
            .map(Some)?
        } else {
            Some(self.config.trusted_validators.clone())
        };
        if weighted_bft {
            // `CONSENSUS-001`: Under V13+ weighted BFT, validate attestations STRICTLY against
            // exact weighted `> 2/3` seat quorum (NO equal-weight fallback when weighted seats are active!).
            let sel = selected_weighted.unwrap_or_else(|| self.selected_weighted_committee());
            let seats = sel.seats;
            let weight_map: HashMap<Address, u128> =
                seats.iter().map(|s| (s.validator, u128::from(s.weight))).collect();
            let total_weight: u128 = seats.iter().map(|s| u128::from(s.weight)).sum();
            let mut seen_signers = HashSet::new();
            let mut signed_weight: u128 = 0;
            for att in &cert.attestations {
                ensure!(
                    att.height == cert.height
                        && att.block_hash == cert.block_hash
                        && att.roots == cert.roots
                        && att.manifest_hash == cert.manifest_hash
                        && att.verify(self.config.chain_id, self.config.genesis_hash),
                    "historical weighted finality certificate height={} invalid attestation",
                    cert.height
                );
                if seen_signers.insert(att.validator) {
                    if let Some(&w) = weight_map.get(&att.validator) {
                        signed_weight = signed_weight.saturating_add(w);
                    }
                }
            }
            if (!sel.frozen_fallback || !sel.is_bootstrap_committee) && !seats.is_empty() {
                ensure!(
                    crate::committee::has_weighted_supermajority(signed_weight, total_weight),
                    "historical weighted finality certificate height={} insufficient weighted quorum ({signed_weight}/{total_weight})",
                    cert.height
                );
            } else if total_weight > 0
                && crate::committee::has_weighted_supermajority(signed_weight, total_weight)
            {
                // Equal-weight bootstrap fallback passed weighted supermajority!
            } else {
                let min_quorum = match (&active_comm_owned, v10_bft) {
                    (Some(comm), true) => crate::upgrade::strict_bft_quorum(comm.len()),
                    _ => self.quorum_threshold_for_height(cert.height),
                };
                cert.check_quorum(
                    self.config.chain_id,
                    self.config.genesis_hash,
                    active_comm_owned.as_deref(),
                    min_quorum,
                )
                .map_err(|reason| {
                    anyhow!(
                        "historical finality certificate height={} reason={} attestations={} threshold={}",
                        cert.height,
                        reason,
                        cert.attestations.len(),
                        min_quorum
                    )
                })?;
            }
        } else {
            let min_quorum = match (&active_comm_owned, v10_bft) {
                (Some(comm), true) => crate::upgrade::strict_bft_quorum(comm.len()),
                _ => self.quorum_threshold_for_height(cert.height),
            };
            cert.check_quorum(
                self.config.chain_id,
                self.config.genesis_hash,
                active_comm_owned.as_deref(),
                min_quorum,
            )
            .map_err(|reason| {
                anyhow!(
                    "historical finality certificate height={} reason={} attestations={} threshold={}",
                    cert.height,
                    reason,
                    cert.attestations.len(),
                    min_quorum
                )
            })?;
        }
        if blk.header.chain_id != cert.chain_id || blk.header.height != cert.height {
            bail!(
                "historical finality certificate chain/height mismatch at height {}",
                cert.height
            );
        }
        if blk.header.block_hash() != cert.block_hash {
            bail!(
                "historical finality certificate block_hash {} != canonical block {}",
                hex::encode(cert.block_hash),
                hex::encode(blk.header.block_hash())
            );
        }
        if blk.header.state_root != cert.roots.state_root
            || blk.header.accounts_root != cert.roots.accounts_root
            || blk.header.note_root != cert.roots.note_root
            || blk.header.nullifier_root != cert.roots.nullifier_root
        {
            bail!(
                "historical finality certificate roots do not match canonical block {} header",
                cert.height
            );
        }
        if cert.height > 1 {
            if let Some(prev) = self.get_block(cert.height - 1) {
                if blk.header.parent_hash != prev.header.block_hash() {
                    bail!(
                        "historical finality certificate parent linkage broken between height {} and {}",
                        cert.height - 1,
                        cert.height
                    );
                }
            }
        } else if blk.header.parent_hash != [0u8; 32]
            && blk.header.parent_hash != self.config.genesis_hash
        {
            bail!("historical finality certificate height-1 parent_hash does not link to genesis");
        }
        Ok(())
    }

    pub fn note_tree_epoch(&self) -> u64 {
        self.provider.note_tree_epoch()
    }

    pub fn set_note_tree_epoch_capacity(&self, capacity: u64) {
        self.provider.set_note_tree_epoch_capacity(capacity);
    }

    pub fn list_epoch_notes(
        &self,
        epoch: u64,
        from_index: u64,
        limit: usize,
    ) -> Result<Vec<ShieldedNoteRecord>> {
        self.provider.list_epoch_notes(epoch, from_index, limit)
    }

    pub fn historical_note_merkle_path(
        &self,
        epoch: u64,
        local_index: u64,
    ) -> Result<Option<(NoteMerklePath, [u8; 32])>> {
        self.provider.historical_note_merkle_path(epoch, local_index)
    }

    pub fn rollover_note_tree_epoch(&self) -> Result<(u64, [u8; 32])> {
        self.provider.rollover_note_tree_epoch()
    }

    /// Startup signer continuity check (`[A01]`):
    /// Distinguishes true first startup (`height == 0`, fresh identity -> writes durable `init` sentinel)
    /// from lost/wiped signing records (`height > 0` with empty signing history -> fails closed unless
    /// explicitly bootstrapping a newly attached durable volume via `verify_signer_continuity_with_mode`),
    /// and rejects stale or conflicting local ledger state against the highest recorded decision!
    pub fn verify_signer_continuity(&self) -> Result<()> {
        self.verify_signer_continuity_with_mode(false)
    }

    pub fn verify_signer_continuity_with_mode(&self, allow_initial_hydration: bool) -> Result<()> {
        let validator = self.validator_address();
        let recorded = self
            .provider
            .get_signed_checkpoint_hashes(self.config.chain_id, &validator)?;
        // [A-H01 / CONSENSUS-003] Inspect checkpoint watermarks, BFT vote WAL, AND per-height BFT lock
        // records so pipelined Chained HotStuff validators survive restarts cleanly while failing closed
        // on any unbacked gap, gap > MAX_CHAINED_PIPELINE_DEPTH, or conflicting-hash regression!
        let bft_votes = self
            .provider
            .get_bft_votes(self.config.chain_id, &validator)?;
        let bft_lock = self
            .provider
            .load_bft_lock_state(self.config.chain_id, &validator)?;
        let per_height_locks = self
            .provider
            .list_bft_lock_states(self.config.chain_id, &validator)?;
        let local_h = self.latest_height();
        let initialized = self
            .provider
            .is_signer_initialized(self.config.chain_id, &validator)?;

        if recorded.is_empty()
            && bft_votes.is_empty()
            && bft_lock.is_none()
            && per_height_locks.is_empty()
        {
            if local_h == 0 {
                // True first startup on a clean genesis volume: persist durable identity sentinel.
                if self.is_durable_signer() && !initialized {
                    self.provider
                        .mark_signer_initialized(self.config.chain_id, &validator)?;
                }
                return Ok(());
            }
            if !allow_initial_hydration {
                bail!(
                    "signer continuity violation [A01]: local ledger is at height {local_h} > 0, but validator {} has no durable signing records on disk (refusing to sign with lost/wiped history)",
                    validator.to_bech32m(),
                );
            }
            if self.is_durable_signer() && !initialized {
                self.provider
                    .mark_signer_initialized(self.config.chain_id, &validator)?;
            }
            return Ok(());
        }

        if let Some((&highest_h, &highest_hash)) = recorded.iter().next_back() {
            // `CONSENSUS-002`: Height-only checkpoints are now recorded strictly on finalization,
            // while still preserving backward-compatible single-height recovery for pre-v0.8.7 disks.
            let in_flight_bft_commit = highest_h == local_h.saturating_add(1)
                && bft_votes.iter().any(|((h, _, vt), bh)| {
                    *h == highest_h && vt == "commit" && *bh == highest_hash
                });
            if local_h < highest_h && !in_flight_bft_commit {
                bail!(
                    "signer continuity violation: validator {} previously signed height {highest_h} (block {}), but local ledger is at stale height {local_h}",
                    validator.to_bech32m(),
                    hex::encode(highest_hash),
                );
            }
            if let Some(blk) = self.get_block(highest_h) {
                let actual = blk.header.block_hash();
                if actual != highest_hash {
                    bail!(
                        "signer continuity violation: validator {} previously signed block {} at height {highest_h}, but local ledger contains conflicting block {}",
                        validator.to_bech32m(),
                        hex::encode(highest_hash),
                        hex::encode(actual),
                    );
                }
            }
        }
        if let Some(((highest_commit_h, _, _), &commit_hash)) = bft_votes
            .iter()
            .filter(|((_, _, vt), _)| vt == "commit")
            .max_by_key(|((h, r, _), _)| (*h, *r))
        {
            const MAX_PIPELINE_GAP: u64 = 3;
            let gap = highest_commit_h.saturating_sub(local_h);
            let backed_by_durable_pipeline = gap <= MAX_PIPELINE_GAP
                && (local_h.saturating_add(1)..=*highest_commit_h).all(|h| {
                    let has_commit = bft_votes
                        .iter()
                        .any(|((vh, _, vt), _)| *vh == h && vt == "commit");
                    let has_lock = per_height_locks
                        .get(&h)
                        .and_then(|l| l.locked_block_hash)
                        .is_some();
                    has_commit && (gap <= 1 || has_lock)
                });
            if *highest_commit_h > local_h && !backed_by_durable_pipeline {
                bail!(
                    "signer continuity violation: validator {} previously emitted BFT Commit for height {highest_commit_h}, but local ledger is at stale height {local_h}",
                    validator.to_bech32m(),
                );
            }
            if let Some(blk) = self.get_block(*highest_commit_h) {
                let actual = blk.header.block_hash();
                if actual != commit_hash {
                    bail!(
                        "signer continuity violation: validator {} previously emitted BFT Commit for {} at height {highest_commit_h}, but local ledger contains conflicting block {}",
                        validator.to_bech32m(),
                        hex::encode(commit_hash),
                        hex::encode(actual),
                    );
                }
            }
        }
        Ok(())
    }

    pub fn finalized_height(&self) -> u64 {
        self.history.read().unwrap().finalized_height
    }

    pub fn record_finalized_head(&self, height: u64, block_hash: [u8; 32]) {
        let advanced = {
            let mut hist = self.history.write().unwrap();
            if height > hist.finalized_height {
                hist.finalized_height = height;
                hist.finalized_block_hash = block_hash;
                true
            } else {
                false
            }
        };
        if advanced {
            let _ = self.provider.update_chain_meta(&mut |meta| {
                if height > meta.finalized_height {
                    meta.finalized_height = height;
                    meta.finalized_block_hash = block_hash;
                    true
                } else {
                    false
                }
            });
        }
    }

    /// Produces (and caches per committed `(height, block_hash)`) a validator-signed consensus
    /// checkpoint over the current tip, 4 Merkle roots, and immutable `manifest_hash` (`[P0-04]`, `[P1-13]`).
    pub fn signed_checkpoint(&self) -> Result<StateCheckpoint> {
        for _attempt in 0..3 {
            let (height, block_hash, timestamp_ms, activated, cached) = {
                let hist = self.history.read().unwrap();
                let hit = if hist.latest_height > 0 {
                    hist.cached_checkpoint.as_ref().and_then(|(ch, cbh, ck)| {
                        if *ch == hist.latest_height && *cbh == hist.last_block_hash {
                            Some(ck.clone())
                        } else {
                            None
                        }
                    })
                } else {
                    None
                };
                (
                    hist.latest_height,
                    hist.last_block_hash,
                    hist.last_timestamp_ms.unwrap_or(0),
                    hist.activated_upgrades.clone(),
                    hit,
                )
            };
            if let Some(ck) = cached {
                return Ok(ck);
            }
            let (snap_height, snap_hash, roots, manifest_hash) =
                self.provider.compute_manifest_snapshot_header()?;
            if snap_height != height || snap_hash != block_hash {
                // Concurrent block commit in progress; retry so header, roots, and manifest stay consistent.
                continue;
            }
            // Isolated durable anti-equivocation & signer-continuity guard (`[P0-02]`):
            // Uses the dedicated `validator_signer_watermarks` store (independent of ledger snapshot
            // imports & DB replacement) so local signing history can NEVER be erased or bypassed!
            if height > 0 {
                let validator = self.validator_address();
                let recorded = self
                    .provider
                    .get_signed_checkpoint_hashes(self.config.chain_id, &validator)?;
                if let Some(&prev_hash) = recorded.get(&height) {
                    if prev_hash != block_hash {
                        bail!(
                            "equivocation guard: validator {} already signed block {} at height {}, refusing conflicting block {}",
                            validator.to_bech32m(),
                            hex::encode(prev_hash),
                            height,
                            hex::encode(block_hash)
                        );
                    }
                } else {
                    if let Some((&highest_h, &highest_hash)) = recorded.iter().next_back() {
                        if height < highest_h {
                            bail!(
                                "signer continuity guard: validator {} previously signed height {highest_h} ({}), refusing to regress and sign lower height {height}",
                                validator.to_bech32m(),
                                hex::encode(highest_hash),
                            );
                        }
                        if self.config.max_retained_blocks > 0 {
                            let continuity_ok = if height == highest_h + 1 {
                                match self.get_block(height) {
                                    Some(b) => b.header.parent_hash == highest_hash,
                                    None => self
                                        .get_block(highest_h)
                                        .map(|b| b.header.block_hash() == highest_hash)
                                        .unwrap_or(false),
                                }
                            } else {
                                let anchor_matches = self
                                    .get_block(highest_h)
                                    .map(|b| b.header.block_hash() == highest_hash)
                                    .unwrap_or(false);
                                if !anchor_matches {
                                    false
                                } else if let Some(tip_blk) = self.get_block(height) {
                                    let mut cur_h = height;
                                    let mut cur_parent = tip_blk.header.parent_hash;
                                    let mut linked = false;
                                    while cur_h > highest_h {
                                        let prev_h = cur_h - 1;
                                        if prev_h == highest_h {
                                            linked = cur_parent == highest_hash;
                                            break;
                                        }
                                        match self.get_block(prev_h) {
                                            Some(prev_blk) if prev_blk.header.block_hash() == cur_parent => {
                                                cur_parent = prev_blk.header.parent_hash;
                                                cur_h = prev_h;
                                            }
                                            _ => break,
                                        }
                                    }
                                    linked
                                } else {
                                    false
                                }
                            };
                            if !continuity_ok {
                                bail!(
                                    "signer continuity guard: validator {} cannot verify canonical chain continuity from previously signed height {highest_h} ({}) to height {height}",
                                    validator.to_bech32m(),
                                    hex::encode(highest_hash),
                                );
                            }
                        }
                    }
                    self.provider.record_signed_checkpoint(
                        self.config.chain_id,
                        &validator,
                        height,
                        block_hash,
                    )?;
                }
            }
            let protocol_version = self
                .config
                .protocol_schedule
                .params_for_height_with_activations(height, &activated)
                .protocol_version;
            let signed = StateCheckpoint {
                chain_id: self.config.chain_id,
                genesis_hash: self.config.genesis_hash,
                protocol_version,
                height,
                timestamp_ms,
                block_hash,
                roots,
                manifest_hash,
                validator: self.validator_address(),
                sig_alg: self.validator_signer.sig_alg(),
                pubkey: Vec::new(),
                signature: Vec::new(),
            }
            .sign_with_signer(self.validator_signer.as_ref())?;
            if height > 0 {
                let mut hist = self.history.write().unwrap();
                if hist.latest_height == height && hist.last_block_hash == block_hash {
                    hist.cached_checkpoint = Some((height, block_hash, signed.clone()));
                }
            }
            return Ok(signed);
        }
        bail!("concurrent state commit prevented consistent checkpoint signing; retry")
    }

    /// Exports the live state snapshot + signed checkpoint for peer quorum state-sync,
    /// routing through `signed_checkpoint()` (or the already-committed `FinalityCertificate`
    /// attestation at `snapshot.meta.height` so rapid BFT block commits never race with SQLite
    /// snapshot export!) and verifying exact `(height, block_hash, manifest_hash)` consistency (`[NODE-H05]`).
    pub fn export_sync_bundle(&self) -> Result<StateSyncBundle> {
        let local_val = self.validator_address();
        for _attempt in 0..3 {
            let snapshot = self.provider.export_snapshot()?;
            // Fast, race-free path: if this validator already signed a finalized checkpoint at
            // `snapshot.meta.height` (always true on live BFT validators), reuse that exact
            // attestation so concurrent 300-400ms block commits never invalidate the export!
            if snapshot.meta.height > 0 {
                if let Some(cert) = self.get_finality_certificate(snapshot.meta.height) {
                    if let Some(att) = cert
                        .attestations
                        .into_iter()
                        .find(|a| a.validator == local_val)
                    {
                        if att.block_hash == snapshot.meta.last_block_hash
                            && snapshot.compute_manifest_hash(&att.roots) == att.manifest_hash
                            && att.verify(self.config.chain_id, self.config.genesis_hash)
                        {
                            return Ok(StateSyncBundle {
                                checkpoint: att,
                                snapshot,
                            });
                        }
                    }
                }
            }
            let checkpoint = self.signed_checkpoint()?;
            if snapshot.meta.height == checkpoint.height
                && snapshot.meta.last_block_hash == checkpoint.block_hash
                && snapshot.compute_manifest_hash(&checkpoint.roots) == checkpoint.manifest_hash
            {
                return Ok(StateSyncBundle {
                    checkpoint,
                    snapshot,
                });
            }
        }
        bail!("concurrent state commit prevented consistent sync bundle export; retry")
    }

    /// Budget additional blocks by encoded size. One whole block may exceed the
    /// soft page target. Packed transport also enforces a hard wire limit.
    pub fn export_delta_bundle(
        &self, from_height: u64, limit: usize, max_bytes: usize,
    ) -> Result<DeltaSyncBundle> {
        self.delta_page(from_height, limit, max_bytes, false, false)
    }

    /// End at the requested height so reverse backfill anchors to the certified tip.
    pub fn export_delta_bundle_ending_at(
        &self, to_height: u64, limit: usize, max_bytes: usize,
    ) -> Result<DeltaSyncBundle> {
        self.delta_page(to_height, limit, max_bytes, true, false)
    }

    pub(crate) fn delta_page(
        &self, anchor: u64, limit: usize, max_bytes: usize, reverse: bool, packed: bool,
    ) -> Result<DeltaSyncBundle> {
        let checkpoint = self.signed_checkpoint()?;
        let mut blocks = Vec::new();
        let cap = limit.clamp(1, 64) as u64;
        let byte_budget = max_bytes.clamp(512 * 1024, 12 * 1024 * 1024);
        let mut used_bytes = 8 * 1024usize;
        for offset in 0..cap {
            let height = if reverse {
                anchor.checked_sub(offset).filter(|h| *h > 0)
            } else {
                anchor.checked_add(offset)
            };
            let Some(mut block) = height.and_then(|h| self.get_block(h)) else { break };
            // No sizing pass needed for a single-block request.
            if cap > 1 {
                let len = if packed {
                    crate::packed::page_bytes(&mut block)?
                } else {
                    serde_json::to_vec(&block)?.len()
                };
                used_bytes = used_bytes.saturating_add(len);
                if !blocks.is_empty() && used_bytes > byte_budget { break; }
            }
            blocks.push(block);
            if used_bytes >= byte_budget { break; }
        }
        if reverse { blocks.reverse(); }
        let from_height = blocks.first().map(|b| b.header.height).unwrap_or(anchor);
        Ok(DeltaSyncBundle { checkpoint, from_height, blocks })
    }

    /// Hydrates this node from a quorum-verified snapshot, requiring a verified `manifest_hash`
    /// for all v3+ checkpoints and separating verified state from local finality (`[P0-03]`, `[P0-04]`).
    pub fn hydrate_from_verified_snapshot(
        &self,
        snapshot: FullStateSnapshot,
        checkpoint: StateCheckpoint,
    ) -> Result<()> {
        self.hydrate_from_verified_snapshot_with_committee(snapshot, checkpoint, None)
    }

    /// Hydrates this node from a snapshot verified either against the local active/trusted roster
    /// (`verified_committee == None`) or against the cryptographically proven terminal committee
    /// of a contiguous `epoch_handover_chain` (`verified_committee == Some(roster)`, `STORAGE-003`),
    /// allowing cold nodes to hydrate even after >1/3 or 100% committee rotation off genesis!
    pub fn hydrate_from_verified_snapshot_with_committee(
        &self,
        snapshot: FullStateSnapshot,
        checkpoint: StateCheckpoint,
        verified_committee: Option<&[Address]>,
    ) -> Result<()> {
        if crate::sync::is_canonical_network(self.config.chain_id) {
            ensure!(
                !self.config.trusted_validators.is_empty(),
                "STORAGE-004: snapshot hydration on canonical chain {} requires pinned trusted_validators",
                self.config.chain_id
            );
            if let Some(verified_roster) = verified_committee.filter(|r| !r.is_empty()) {
                ensure!(
                    verified_roster.contains(&checkpoint.validator),
                    "STORAGE-003: snapshot checkpoint signer {} is not in verified handover target committee",
                    checkpoint.validator.to_bech32m()
                );
            } else {
                let active = self.active_committee();
                ensure!(
                    active.contains(&checkpoint.validator)
                        || self.config.trusted_validators.contains(&checkpoint.validator),
                    "STORAGE-004: snapshot checkpoint signer {} is not in active/trusted validator roster",
                    checkpoint.validator.to_bech32m()
                );
            }
        }
        ensure!(
            !snapshot.meta.excluded_validators.contains(&checkpoint.validator),
            "STORAGE-003: snapshot checkpoint signer {} is excluded in snapshot metadata",
            checkpoint.validator.to_bech32m()
        );
        if !checkpoint.verify(self.config.chain_id, self.config.genesis_hash) {
            bail!("checkpoint signature verification failed");
        }
        if snapshot.meta.height != checkpoint.height {
            bail!(
                "snapshot metadata height {} does not match checkpoint height {}",
                snapshot.meta.height,
                checkpoint.height
            );
        }
        if snapshot.meta.last_block_hash != checkpoint.block_hash {
            bail!("snapshot metadata block_hash does not match checkpoint block_hash");
        }
        if checkpoint.protocol_version >= 3 && checkpoint.manifest_hash == [0u8; 32] {
            bail!("shared v3+ snapshot checkpoint MUST provide a non-zero manifest_hash [P0-04]");
        }
        let expected_manifest = if checkpoint.manifest_hash == [0u8; 32] {
            None
        } else {
            Some(checkpoint.manifest_hash)
        };
        // [C-C2] Reject snapshot rollback to an older or equal height (`snapshot.meta.height <= latest_height`).
        let cur_h = self.latest_height();
        if checkpoint.height <= cur_h && cur_h > 0 {
            bail!(
                "snapshot height {} does not advance beyond local height {}",
                checkpoint.height,
                cur_h
            );
        }
        // `[M-05]` Enforce permanent V13 non-downgrade floor on snapshot hydration too!
        if let Ok(cur_meta) = self.provider.get_chain_meta() {
            crate::upgrade::ProtocolSchedule::enforce_v13_no_downgrade(
                cur_meta.active_protocol_version,
                checkpoint.protocol_version,
            )?;
        }
        let meta = snapshot.meta.clone();
        // [A-H05] + `STORAGE-005/010`: Derive exact Commit QC `statement_hash` for V10+ snapshot
        // checkpoints and import BOTH snapshot + `last_bft_qc_statement_hash` in ONE atomic transaction!
        let hydrated_qc_stmt_hash = if checkpoint.protocol_version >= PROTOCOL_VERSION_V10_BFT
            && checkpoint.height > 0
        {
            Some(QuorumCertificate::statement_hash_from_checkpoint(&checkpoint))
        } else {
            None
        };
        self.provider.import_snapshot_verified_with_qc_hash(
            snapshot,
            checkpoint.roots,
            expected_manifest,
            hydrated_qc_stmt_hash,
        )?;

        // Atomically restore LocalFeeMarket & BlockHistory from verified durable ChainMeta (`[P0-03]`),
        // keeping local finality SEPARATE from untrusted snapshot metadata (`[P0-04]`)!
        *self.fee_market.write().unwrap() =
            LocalFeeMarket::from_persisted(meta.min_base_fee, meta.hotspot_base_fees.clone());

        let prev_height = {
            let mut hist = self.history.write().unwrap();
            let prev = hist.latest_height;
            hist.latest_height = checkpoint.height;
            hist.last_block_hash = checkpoint.block_hash;
            hist.last_timestamp_ms = meta.last_timestamp_ms.or(Some(checkpoint.timestamp_ms));
            hist.activated_upgrades = meta.activated_upgrades.clone();
            hist.excluded_validators = meta.excluded_validators.clone();
            hist.latest_bft_qc = None;
            hist.last_bft_qc_statement_hash = hydrated_qc_stmt_hash;
            hist.history_synced_floor = if checkpoint.height > 0 {
                checkpoint.height + 1
            } else {
                0
            };
            for vj in &meta.pending_upgrade_votes_json {
                if let Ok(v) = serde_json::from_str::<SignedReadinessVote>(vj) {
                    if v.verify(self.config.chain_id)
                        && (self.config.trusted_validators.is_empty()
                            || self.config.trusted_validators.contains(&v.validator))
                        && !hist
                            .readiness_votes
                            .iter()
                            .any(|x| x.validator == v.validator && x.target_version == v.target_version)
                    {
                        hist.readiness_votes.push(v);
                    }
                }
            }
            hist.cached_checkpoint = None;
            prev
        };
        if checkpoint.height > prev_height {
            let _ = self.events_tx.send(BlockEvent {
                event: "block",
                chain_id: self.config.chain_id,
                height: checkpoint.height,
                finalized_height: self.finalized_height(),
                timestamp_ms: checkpoint.timestamp_ms,
                state_root: hex::encode(checkpoint.roots.state_root),
                accounts_root: hex::encode(checkpoint.roots.accounts_root),
                note_root: hex::encode(checkpoint.roots.note_root),
                nullifier_root: hex::encode(checkpoint.roots.nullifier_root),
                tx_count: 0,
            });
        }
        Ok(())
    }

    /// Verifies and backfills historical blocks & receipts anchored strictly to `certified_tip_hash`
    /// (`[P1-06]`, `[P1-13]`): checks proposer sig, trusted membership, `txs_root`, `witness_root`,
    /// `receipts_root`, AND contiguous `parent_hash` chain linking back from `certified_tip_hash`!
    /// Persists each verified block & receipt to SQLite and updates `history_synced_floor` durably,
    /// returning `Some((lowest_height, lowest_parent_hash))` so callers can page backwards cleanly.
    pub fn import_verified_history_blocks(
        &self,
        mut blocks: Vec<Block>,
        certified_tip_hash: [u8; 32],
    ) -> Option<(u64, [u8; 32])> {
        if blocks.is_empty() {
            return None;
        }
        blocks.sort_by_key(|b| b.header.height);
        let mut expected_hash = certified_tip_hash;
        let mut anchored: Vec<Block> = Vec::new();
        for blk in blocks.into_iter().rev() {
            if blk.header.block_hash() != expected_hash {
                break;
            }
            if !blk.header.verify_proposer_sig() {
                break;
            }
            if blk.txs.len() != blk.witnesses.len() || blk.txs.len() != blk.receipts.len() {
                break;
            }
            let tx_hashes: Vec<[u8; 32]> = blk
                .txs
                .iter()
                .zip(blk.witnesses.iter())
                .map(|(b, w)| TxEnvelope::tx_hash_parts(b, w))
                .collect();
            let wit_hashes: Vec<[u8; 32]> = blk.witnesses.iter().map(|w| w.digest()).collect();
            let rcpt_hashes: Vec<[u8; 32]> = blk.receipts.iter().map(|r| r.digest()).collect();
            if compute_list_root(&tx_hashes) != blk.header.txs_root
                || compute_list_root(&wit_hashes) != blk.header.witness_root
                || compute_list_root(&rcpt_hashes) != blk.header.receipts_root
            {
                break;
            }
            expected_hash = blk.header.parent_hash;
            anchored.push(blk);
        }
        if anchored.is_empty() {
            return None;
        }
        let lowest = anchored.last().unwrap().header.height;
        let lowest_parent = anchored.last().unwrap().header.parent_hash;
        for blk in anchored.into_iter().rev() {
            self.record_block_and_receipts_in_history(blk, true);
        }
        let next_floor = if lowest <= 1 { 0 } else { lowest };
        {
            let mut hist = self.history.write().unwrap();
            if hist.history_synced_floor == 0 || next_floor < hist.history_synced_floor {
                hist.history_synced_floor = next_floor;
            }
        }
        let _ = self.provider.update_chain_meta(&mut |meta| {
            if meta.history_synced_floor == 0 || next_floor < meta.history_synced_floor {
                meta.history_synced_floor = next_floor;
                true
            } else {
                false
            }
        });
        Some((lowest, lowest_parent))
    }

    /// Lowers `history_synced_floor` once reverse hash-chain verification has linked down to `floor`
    /// (e.g. `0` after confirming existing local blocks link continuously to Block 1 -> genesis).
    pub fn mark_history_synced_floor(&self, floor: u64) {
        {
            let mut hist = self.history.write().unwrap();
            if hist.history_synced_floor == 0 || floor < hist.history_synced_floor {
                hist.history_synced_floor = floor;
            }
        }
        let _ = self.provider.update_chain_meta(&mut |meta| {
            if meta.history_synced_floor == 0 || floor < meta.history_synced_floor {
                meta.history_synced_floor = floor;
                true
            } else {
                false
            }
        });
    }

    /// Cold-restores and verifies an entire contiguous chain of archived blocks (`1..=N`)
    /// from genesis, checking every proposer sig, parent link, protocol version, receipts root,
    /// and deterministic re-executed state root (`[P1-13]`).
    pub async fn restore_from_archive_blocks(&self, mut blocks: Vec<Block>) -> Result<u64> {
        blocks.sort_by_key(|b| b.header.height);
        let mut applied = 0u64;
        for blk in blocks {
            if blk.header.height <= self.latest_height() {
                continue;
            }
            self.apply_verified_block(blk).await?;
            applied += 1;
        }
        Ok(applied)
    }

    /// Verifies and applies the next sequential `Block` during incremental follower delta sync (`[P1-06]`, `[P1-13]`):
    /// validates proposer signature, trusted membership, parent link, protocol version, tx/witness roots,
    /// deterministically executes the block, asserts exact state/receipt/fee root equality, and commits!
    pub async fn apply_verified_block(&self, block: Block) -> Result<()> {
        Box::pin(self.apply_verified_block_inner(block)).await
    }

    async fn apply_verified_block_inner(&self, block: Block) -> Result<()> {
        let (expected_height, expected_parent, prev_ts, activated) = {
            let hist = self.history.read().unwrap();
            (
                hist.latest_height + 1,
                hist.last_block_hash,
                hist.last_timestamp_ms,
                hist.activated_upgrades.clone(),
            )
        };
        if block.header.chain_id != self.config.chain_id {
            bail!("delta block chain_id mismatch");
        }
        if let Some(hdr_gen) = block.header.genesis_hash {
            ensure!(
                hdr_gen == self.config.genesis_hash,
                "delta block {expected_height} genesis_hash mismatch (CONSENSUS-010)"
            );
        }
        if block.header.height != expected_height {
            bail!(
                "delta block height {} != expected {}",
                block.header.height,
                expected_height
            );
        }
        if block.header.parent_hash != expected_parent {
            bail!("delta block parent_hash mismatch at height {expected_height}");
        }
        if let Some(prev) = prev_ts {
            if block.header.timestamp_ms <= prev {
                bail!(
                    "delta block timestamp {} is not strictly greater than parent timestamp {} at height {expected_height}",
                    block.header.timestamp_ms,
                    prev
                );
            }
        }
        if !block.header.verify_proposer_sig() {
            bail!("invalid proposer signature on delta block {expected_height}");
        }
        // `CONSENSUS-001`: Allow proposers from the active committee (which includes dynamically
        // elected non-bootstrap V13+ weighted seats) as well as static `trusted_validators` pre-V13!
        let pre_active_comm = self.active_committee();
        if !self.config.trusted_validators.is_empty()
            && !pre_active_comm.contains(&block.header.proposer)
            && !self.config.trusted_validators.contains(&block.header.proposer)
        {
            bail!(
                "untrusted proposer {} on delta block {expected_height}",
                block.header.proposer.to_bech32m()
            );
        }

        // Resolve protocol rules BEFORE executing block (`[P1-10]`)
        let mut next_activated = activated;
        {
            let (recent, votes) = {
                let h = self.history.read().unwrap();
                (
                    h.recent_headers.iter().cloned().collect::<Vec<_>>(),
                    h.readiness_votes.clone(),
                )
            };
            self.resolve_signaling_activations(expected_height, &recent, &votes, &mut next_activated);
        }
        // Hardcoded permanent non-downgrade floor: once Protocol V13 has been achieved,
        // NEVER accept or validate any block/proposal downgrading below V13 under any circumstances!
        crate::upgrade::ProtocolSchedule::enforce_v13_no_downgrade(
            self.provider.get_chain_meta()?.active_protocol_version,
            block.header.protocol_version,
        )?;
        self.config
            .protocol_schedule
            .validate_header_version(&block.header, &next_activated)?;

        let active_params = self
            .config
            .protocol_schedule
            .params_for_height_with_activations(expected_height, &next_activated)
            .clone();
        if active_params.protocol_version >= crate::upgrade::PROTOCOL_VERSION_V16_089 {
            ensure!(
                block.header.genesis_hash == Some(self.config.genesis_hash),
                "CONSENSUS-004: Protocol V16+ delta block {expected_height} requires genesis_hash bound to active network"
            );
        }

        // Validate V10+ BFT header commitments, committee membership, equivocation proofs & MANDATORY Commit QC (`[A-C01]`, `[D-CRIT-01]`).
        let mut newly_excluded: Vec<Address> = Vec::new();
        let mut verified_bft_cert: Option<(QuorumCertificate, FinalityCertificate)> = None;
        if active_params.enable_bft_consensus() {
            let excluded_now = self.excluded_validators();
            let active_comm = self.active_committee_with_excluded(&excluded_now);
            let expected_comm_root = self.expected_committee_root_for_height_with_provider(
                &active_params,
                self.provider.clone(),
                &excluded_now,
            );
            ensure!(
                block.header.committee_root == Some(expected_comm_root),
                "delta BFT block {expected_height} committee_root mismatch"
            );
            let expected_pqc = self.expected_parent_qc_hash(expected_height);
            ensure!(
                block.header.parent_qc_hash == expected_pqc,
                "delta BFT block {expected_height} parent_qc_hash mismatch"
            );
            if let Some(expected_proposer) = self.expected_proposer_for_height_with_provider(
                expected_height,
                block.header.round,
                &active_params,
                self.provider.clone(),
                &excluded_now,
            ) {
                ensure!(
                    block.header.proposer == expected_proposer,
                    "delta BFT block {expected_height} round {} proposer {} != expected {}",
                    block.header.round,
                    block.header.proposer.to_bech32m(),
                    expected_proposer.to_bech32m()
                );
            }
            ensure!(
                block.equivocation_evidence.len() <= MAX_EVIDENCE_PER_BLOCK,
                "delta BFT block {expected_height} exceeds MAX_EVIDENCE_PER_BLOCK"
            );
            let expected_ev_root = compute_evidence_root(&block.equivocation_evidence);
            ensure!(
                block.header.evidence_root == Some(expected_ev_root),
                "delta BFT block {expected_height} evidence_root mismatch"
            );
            let already_excluded: HashSet<Address> =
                self.excluded_validators().into_iter().collect();
            let mut seen_ev_ids = HashSet::new();
            let mut seen_offenders = HashSet::new();
            for ev in &block.equivocation_evidence {
                ensure!(
                    seen_ev_ids.insert(ev.evidence_id()),
                    "delta BFT block {expected_height} contains duplicate EquivocationEvidence"
                );
                ensure!(
                    ev.height() <= expected_height
                        && expected_height.saturating_sub(ev.height()) <= MAX_EVIDENCE_AGE_BLOCKS,
                    "delta BFT block {expected_height} EquivocationEvidence height {} outside valid window",
                    ev.height()
                );
                ev.verify_for_protocol(
                    self.config.chain_id,
                    self.config.genesis_hash,
                    &active_comm,
                    active_params.protocol_version,
                )?;
                let offender = ev.offender();
                ensure!(
                    !already_excluded.contains(&offender),
                    "delta BFT block {expected_height} replays evidence for already-excluded validator"
                );
                ensure!(
                    seen_offenders.insert(offender),
                    "delta BFT block {expected_height} contains duplicate EquivocationEvidence for same offender"
                );
                newly_excluded.push(offender);
            }
            // [A-C01 / D-CRIT-01 / C-05] V10+ BFT blocks MUST unconditionally carry a verified Commit QC!
            let qc = block.bft_qc.as_ref().ok_or_else(|| {
                anyhow!(
                    "delta BFT block {expected_height} missing mandatory Commit bft_qc [A-C01]"
                )
            })?;
            self.verify_qc_for_height(qc, &active_comm)?;
            ensure!(
                qc.vote_type == BftVoteType::Commit
                    && qc.height == expected_height
                    && qc.protocol_version == block.header.protocol_version
                    && qc.timestamp_ms == block.header.timestamp_ms
                    && qc.block_hash == block.header.block_hash(),
                "delta BFT block {expected_height} attached QC statement mismatch"
            );
            let cert = qc.to_finality_certificate()?;
            verified_bft_cert = Some((qc.clone(), cert));
        } else {
            // [A-L01] Pre-V10 blocks MUST NOT populate V10+ BFT header or body fields.
            ensure!(
                block.header.round == 0
                    && block.header.parent_qc_hash.is_none()
                    && block.header.evidence_root.is_none()
                    && block.header.committee_root.is_none()
                    && block.equivocation_evidence.is_empty()
                    && block.bft_qc.is_none(),
                "pre-V10 block {expected_height} cannot carry BFT header fields, QC, or equivocation_evidence"
            );
        }

        if !active_params.enable_fip104_supply_root() {
            ensure!(
                block.header.supply_root.is_none(),
                "pre-V11 delta block {expected_height} cannot carry FIP-104 supply_root"
            );
        }
        if active_params.protocol_version < crate::upgrade::PROTOCOL_VERSION_V13_080 {
            ensure!(
                block.header.batch_seal_root.is_none()
                    && block.header.beacon_root.is_none()
                    && block.header.storage_root.is_none()
                    && block.header.archive_manifest_root.is_none(),
                "pre-V13 delta block {expected_height} cannot carry V13 header commitments"
            );
        }

        // Complete structural, count, gas, and root validation (`[NODE-H01]`)
        if block.txs.len() != block.witnesses.len() || block.txs.len() != block.receipts.len() {
            bail!(
                "delta block {expected_height} has mismatched txs/witnesses/receipts lengths ({}/{}/{})",
                block.txs.len(),
                block.witnesses.len(),
                block.receipts.len()
            );
        }
        if block.txs.len() > active_params.max_txs_per_block {
            bail!(
                "delta block {expected_height} tx count {} exceeds max_txs_per_block {}",
                block.txs.len(),
                active_params.max_txs_per_block
            );
        }
        let mut total_declared_gas: u64 = 0;
        for body in &block.txs {
            active_params.check_deployment(&body.kind)?;
            total_declared_gas = total_declared_gas
                .checked_add(body.gas_limit)
                .ok_or_else(|| anyhow!("delta block {expected_height} gas_limit sum overflow"))?;
        }
        if total_declared_gas > active_params.max_block_gas {
            bail!(
                "delta block {expected_height} declared gas {total_declared_gas} exceeds max_block_gas {}",
                active_params.max_block_gas
            );
        }
        let envs: Vec<TxEnvelope> = block
            .txs
            .iter()
            .cloned()
            .zip(block.witnesses.iter().cloned())
            .map(|(body, witness)| TxEnvelope { body, witness })
            .collect();

        // Validate body & witness roots uniformly via `env.tx_hash()` before executing (`[NODE-H01]`)
        let tx_hashes: Vec<[u8; 32]> = envs.iter().map(|e| e.tx_hash()).collect();
        let wit_hashes: Vec<[u8; 32]> = block.witnesses.iter().map(|w| w.digest()).collect();
        if compute_list_root(&tx_hashes) != block.header.txs_root
            || compute_list_root(&wit_hashes) != block.header.witness_root
        {
            bail!("delta block tx/witness root mismatch at height {expected_height}");
        }

        let mut fm_snapshot = self.fee_market.read().unwrap().clone();
        fm_snapshot.set_min_base_fee(active_params.min_base_fee);
        let allow_shielded = self.config.allow_shielded;

        // Verify V13/V14 Proof Network `batch_seal` / `batch_seals` cold against header commitment;
        // stage ProverNetwork escrow/work mutations AFTER execution strictly from paid txs (`[HIGH-01]`).
        let mut verified_seals_for_staging: Vec<([u8; 32], u64)> = Vec::new();
        let mut covered_shielded_count: usize = 0;
        let attached_seals = block.all_batch_seals()?;
        if !attached_seals.is_empty() {
            if active_params.protocol_version < crate::upgrade::PROTOCOL_VERSION_V13_080
                || !active_params.allow_storage_consensus
            {
                bail!(
                    "delta block {expected_height} attached unverified batch_seal (rejected before V13 activation)"
                );
            }
            let expected_root = crate::prover_network::compute_batch_seals_root(&attached_seals);
            ensure!(
                block.header.batch_seal_root == Some(expected_root),
                "delta block {expected_height} batch_seal_root mismatch"
            );
            let pne = crate::prover_network::ProverNetworkEngine::new(self.provider.clone());
            let (verified_seals, covered) = pne.verify_block_seals_for_protocol(
                self.config.chain_id,
                self.config.genesis_hash,
                block.header.height,
                block.header.parent_hash,
                &block.txs,
                &attached_seals,
                active_params.enable_multi_batch_seal(),
                active_params.effective_max_batch_seals(),
                active_params.protocol_version,
            )?;
            verified_seals_for_staging = verified_seals;
            covered_shielded_count = if active_params.enable_multi_batch_seal() {
                covered
            } else {
                0
            };
        } else if active_params.protocol_version >= crate::upgrade::PROTOCOL_VERSION_V13_080 {
            ensure!(
                block.header.batch_seal_root.is_none(),
                "delta block {expected_height} sets batch_seal_root without attached batch_seal"
            );
        }

        let tip_policy = if active_params.shielded_proposer_tips {
            ProposerTipPolicy::V6Verify(block.proposer_tip_note.as_ref())
        } else {
            if block.proposer_tip_note.is_some() {
                bail!(
                    "delta block {expected_height} attached proposer_tip_note before protocol v6 activation"
                );
            }
            ProposerTipPolicy::LegacyPublicAccount
        };

        // Stage execution WITHOUT mutating SQLite or RAM, verify ALL roots/receipts/fees FIRST,
        // then commit ledger + ChainMeta + block + receipts in ONE atomic SQLite transaction (`[P0-03]`)!
        let (exec_out, mut batch) = execute_block_staged_with_committee(
            self.config.chain_id,
            self.config.genesis_hash,
            block.header.height,
            block.header.timestamp_ms,
            block.header.proposer,
            &envs,
            self.provider.clone(),
            &self.vm.for_protocol(active_params.protocol_version),
            &fm_snapshot,
            active_params.max_tx_gas,
            allow_shielded,
            active_params.shielded_only,
            active_params.allow_fee_sponsorship,
            self.config.sponsor_epoch_blocks,
            active_params.fixed_resource_fees,
            active_params.allow_fip115_custody,
            tip_policy,
            covered_shielded_count,
            None,
            Some(&self.config.trusted_validators),
        )
        .await?;

        fm_snapshot.update_after_block(&exec_out.gas_by_target);
        let prev_meta = self.provider.get_chain_meta().unwrap_or_default();
        let next_supply_ext = Self::compute_next_supply_ext(
            self.provider.get_supply_ext()?,
            exec_out.total_sponsor_funded,
            exec_out.total_sponsor_debited,
            exec_out.total_deferred_escrowed,
            exec_out.total_deferred_released,
        )?;
        let (_, post_fee_supply_state) = self.next_supply_commitment(
            &active_params,
            &prev_meta,
            &next_supply_ext,
            exec_out.total_base_fee_burned,
            exec_out.total_priority_tips,
            exec_out.vesting_releases,
            exec_out.total_contract_burned,
            exec_out.total_custody_credit,
            exec_out.total_custody_debit,
        )?;
        let excluded_now = self.excluded_validators();
        let mut next_excluded = prev_meta.excluded_validators.clone();
        for addr in &newly_excluded {
            if !next_excluded.contains(addr) {
                next_excluded.push(*addr);
            }
        }
        next_excluded.sort();
        next_excluded.dedup();
        let bootstrap_next_active = self.bootstrap_committee_with_excluded(&next_excluded);
        let (mut finalized_height, mut finalized_block_hash, pending_votes_json, history_synced_floor) = {
            let hist = self.history.read().unwrap();
            let votes_j = hist
                .readiness_votes
                .iter()
                .filter(|v| !next_activated.contains_key(&v.target_version))
                .filter_map(|v| serde_json::to_string(v).ok())
                .collect::<Vec<_>>();
            (
                hist.finalized_height,
                hist.finalized_block_hash,
                votes_j,
                hist.history_synced_floor,
            )
        };
        let block_hash = block.header.block_hash();
        let next_qc_stmt_hash = verified_bft_cert
            .as_ref()
            .map(|(qc, _)| qc.statement_hash())
            .or(prev_meta.last_bft_qc_statement_hash);
        if verified_bft_cert.is_some() && expected_height > finalized_height {
            finalized_height = expected_height;
            finalized_block_hash = block_hash;
        }
        let consensus_meta_base = ChainMeta {
            height: block.header.height,
            last_block_hash: block_hash,
            last_timestamp_ms: Some(block.header.timestamp_ms),
            active_protocol_version: active_params.protocol_version,
            min_base_fee: fm_snapshot.min_base_fee,
            hotspot_base_fees: fm_snapshot.hotspot_base_fees(),
            activated_upgrades: next_activated.clone(),
            finalized_height,
            finalized_block_hash,
            pending_upgrade_votes_json: pending_votes_json.clone(),
            history_synced_floor,
            signed_checkpoint_hashes: prev_meta.signed_checkpoint_hashes.clone(),
            note_tree_epoch: prev_meta.note_tree_epoch,
            retained_epoch_note_roots: prev_meta.retained_epoch_note_roots.clone(),
            cert_sync_cursor: prev_meta.cert_sync_cursor,
            cert_sync_peer_cursors: prev_meta.cert_sync_peer_cursors.clone(),
            cert_reconcile_peer_cursors: prev_meta.cert_reconcile_peer_cursors.clone(),
            excluded_validators: next_excluded.clone(),
            last_bft_qc_statement_hash: next_qc_stmt_hash,
            supply_snapshot: post_fee_supply_state.clone(),
        };
        let proposer_bft_weight = self
            .selected_weighted_committee()
            .seats
            .iter()
            .find(|s| s.validator == block.header.proposer)
            .map(|s| u128::from(s.weight))
            .unwrap_or(1);
        let (
            final_roots,
            mut batch,
            computed_receipts_root,
            expected_beacon_root,
            expected_storage_root,
            expected_archive_root,
            expected_supply_root,
        ) = {
            let provider_c = self.provider.clone();
            let chain_id = self.config.chain_id;
            let genesis_hash = self.config.genesis_hash;
            let exec_roots = exec_out.roots;
            let rcpts_c = exec_out.receipts.clone();
            let active_params_c = active_params.clone();
            let excluded_c = excluded_now;
            let next_excluded_c = next_excluded.clone();
            let bootstrap_c = bootstrap_next_active;
            let blk_height = block.header.height;
            let blk_proposer = block.header.proposer;
            let blk_upgrade_sig = block.header.upgrade_signal;
            let post_fee_supply_opt = post_fee_supply_state
                .clone()
                .map(crate::economics::SupplySnapshot::from);
            let seals_owned: Vec<fort_crypto::KoalaBatchSeal> =
                attached_seals.iter().map(|s| (*s).clone()).collect();
            let next_supply_ext_c = next_supply_ext.clone();
            tokio::task::spawn_blocking(move || -> Result<_> {
                use rayon::prelude::*;
                let effective_verified = if !verified_seals_for_staging.is_empty() {
                    paid_seal_weights(&verified_seals_for_staging, &rcpts_c)
                } else {
                    Vec::new()
                };
                let seal_refs: Vec<&fort_crypto::KoalaBatchSeal> =
                    seals_owned.iter().collect();
                let (
                    final_roots,
                    br,
                    sr,
                    ar,
                    _final_sup_st,
                    final_sup_root,
                    _epoch_settled,
                ) = FortNode::stage_post_exec_subsystems(
                    provider_c,
                    chain_id,
                    genesis_hash,
                    blk_height,
                    blk_proposer,
                    blk_upgrade_sig,
                    &active_params_c,
                    &excluded_c,
                    &next_excluded_c,
                    &bootstrap_c,
                    proposer_bft_weight,
                    post_fee_supply_opt,
                    next_supply_ext_c,
                    consensus_meta_base,
                    &effective_verified,
                    &seal_refs,
                    exec_roots,
                    &mut batch,
                )?;
                let receipt_hashes: Vec<[u8; 32]> =
                    rcpts_c.par_iter().map(|r| r.digest()).collect();
                let rroot = compute_list_root(&receipt_hashes);
                Ok((final_roots, batch, rroot, br, sr, ar, final_sup_root))
            })
            .await
            .map_err(|e| anyhow!("apply_verified_block root worker panicked: {e}"))??
        };
        if active_params.protocol_version >= crate::upgrade::PROTOCOL_VERSION_V13_080 {
            ensure!(
                block.header.beacon_root == expected_beacon_root
                    && block.header.storage_root == expected_storage_root
                    && block.header.archive_manifest_root == expected_archive_root,
                "V13 delta block {expected_height} beacon/storage/archive header roots mismatch"
            );
        }
        // `[VM-AUD-06]` / `CONSENSUS-012`: Mirror proposal validation's zero-gas reverting deposit check!
        for (env, rcpt) in envs.iter().zip(exec_out.receipts.iter()) {
            if let TxKind::Shielded(ref s) = env.body.kind {
                if (s.disclosed_value.unwrap_or(0) > 0 || s.has_mode_b_deposit)
                    && !rcpt.success
                    && rcpt.gas_paid == 0
                {
                    bail!(
                        "delta block {expected_height} contains reverting FIP-115 deposit transaction with zero gas_paid"
                    );
                }
            }
        }
        if final_roots.state_root != block.header.state_root
            || final_roots.accounts_root != block.header.accounts_root
            || final_roots.note_root != block.header.note_root
            || final_roots.nullifier_root != block.header.nullifier_root
            || computed_receipts_root != block.header.receipts_root
            || exec_out.total_base_fee_burned != block.header.base_fee_burned
            || exec_out.total_priority_tips != block.header.priority_tips
        {
            bail!("delta block execution roots/receipts/fees diverged from signed header at height {expected_height}");
        }
        // Verify supplied `block.receipts` match deterministically re-executed `exec_out.receipts`
        // BEFORE persisting `batch.block_record` or populating in-memory receipt cache (`[NODE-C01]`)!
        if block.receipts.len() != exec_out.receipts.len() || block.receipts != exec_out.receipts {
            bail!(
                "delta block supplied receipts do not match locally executed receipts at height {expected_height} (NODE-C01)"
            );
        }
        ensure!(
            block.header.supply_root == expected_supply_root,
            "delta block {expected_height} FIP-104 supply_root mismatch"
        );
        if let Some((ref qc, _)) = verified_bft_cert {
            // Verify QC's manifest_hash matches deterministic post-commit manifest!
            let expected_manifest = self
                .provider
                .preview_batch_manifest_hash(&batch, &final_roots)?;
            ensure!(
                qc.manifest_hash == expected_manifest && qc.roots == final_roots,
                "delta BFT block {expected_height} Commit QC manifest/roots mismatch"
            );
        }
        if let Some((_, ref cert)) = verified_bft_cert {
            if let Ok(cert_json) = serde_json::to_string(cert) {
                batch.finality_cert_record = Some((expected_height, cert_json));
            }
        }
        if self.config.max_retained_blocks > 0 {
            let note_epoch_start = Self::compact_block_note_layout(
                &block,
                &batch,
                self.provider.active_note_epoch_and_len().ok(),
            );
            if let Ok(blk_json) =
                crate::packed::encode_block_storage_with_note_layout(&block, None, note_epoch_start)
            {
                let rcpt_pairs: Vec<([u8; 32], String)> = block
                    .receipts
                    .iter()
                    .filter_map(|r| serde_json::to_string(r).ok().map(|j| (r.tx_hash, j)))
                    .collect();
                batch.block_record = Some((block.header.height, blk_json, rcpt_pairs));
            }
        }
        // `staged_seal_batch` and consensus `batch.meta`/`batch.chain_meta_ext` were already
        // populated BEFORE computing `final_roots` (`STORAGE-002`); verify exact post-commit parity!
        let prev_ext_for_handover = self.provider.get_chain_meta_ext().ok();
        let committed_roots = self.provider.commit_batch(batch)?;
        ensure!(
            committed_roots.state_root == block.header.state_root,
            "STORAGE-002: post-commit state_root diverged from block header at height {expected_height}"
        );
        if let Some((_, ref cert)) = verified_bft_cert {
            self.maybe_record_epoch_handover(
                expected_height,
                prev_ext_for_handover.as_ref(),
                cert.clone(),
            );
        }
        if !exec_out.deferred_receipts.is_empty() {
            self.provider
                .store_deferred_receipts(expected_height, &exec_out.deferred_receipts)?;
        }
        *self.fee_market.write().unwrap() = fm_snapshot;

        // Clear any included transactions (and conflicting spent nullifiers/sponsor nonces) from local mempool
        {
            let mut mp = self.mempool.lock().unwrap();
            let mut spent_nfs: HashSet<[u8; 32]> = HashSet::new();
            let mut spent_sponsor_nonces: HashSet<([u8; 32], u64)> = HashSet::new();
            for env in &envs {
                let h = env.tx_hash();
                mp.seen_hashes.remove(&h);
                if let TxKind::Shielded(ref s) = env.body.kind {
                    spent_nfs.extend(s.nullifiers.iter().copied());
                    if let Some(ref sp) = s.fee_sponsor {
                        spent_sponsor_nonces.insert((sp.sponsor_id, sp.sponsor_nonce));
                    }
                }
            }
            {
                let MempoolState {
                    queue, seen_hashes, ..
                } = &mut *mp;
                queue.retain(|(q, _)| {
                    let h = q.tx_hash();
                    if !seen_hashes.contains(&h) {
                        return false;
                    }
                    if let TxKind::Shielded(ref s) = q.body.kind {
                        if s.nullifiers.iter().any(|nf| spent_nfs.contains(nf)) {
                            seen_hashes.remove(&h);
                            return false;
                        }
                        if let Some(ref sp) = s.fee_sponsor {
                            if spent_sponsor_nonces.contains(&(sp.sponsor_id, sp.sponsor_nonce)) {
                                seen_hashes.remove(&h);
                                return false;
                            }
                        }
                    }
                    true
                });
            }
            mp.rebuild_indexes();
        }
        // Evict committed `SealedBatch`es and any queued batch with a now-spent nullifier
        {
            let mut committed_ids: HashSet<[u8; 32]> = HashSet::new();
            if let Ok(seals) = block.all_batch_seals() {
                for s in seals {
                    committed_ids.insert(crate::prover_network::compute_block_batch_id(
                        self.config.chain_id,
                        &s.statements_root,
                        &s.context_hash,
                    ));
                }
            }
            let mut spent_nfs: HashSet<[u8; 32]> = HashSet::new();
            for body in &block.txs {
                if let TxKind::Shielded(ref s) = body.kind {
                    spent_nfs.extend(s.nullifiers.iter().copied());
                }
            }
            if !committed_ids.is_empty() || !spent_nfs.is_empty() {
                let mut q = self.sealed_batches.lock().unwrap();
                q.retain(|(bid, sb)| {
                    if committed_ids.contains(bid) {
                        return false;
                    }
                    !sb.txs.iter().any(|b| match &b.kind {
                        TxKind::Shielded(s) => s.nullifiers.iter().any(|nf| spent_nfs.contains(nf)),
                        _ => false,
                    })
                });
            }
        }

        let tx_count = block.txs.len();
        // `[LOW-01]` Emit `final_roots` (including staged Proof Network storage roots), not pre-seal `exec_out.roots`!
        let roots = final_roots;
        {
            let mut hist = self.history.write().unwrap();
            hist.latest_height = block.header.height;
            hist.last_block_hash = block_hash;
            hist.last_timestamp_ms = Some(block.header.timestamp_ms);
            hist.activated_upgrades = next_activated;
            hist.excluded_validators = next_excluded;
            hist.cached_checkpoint = None;
            if let Some((qc, cert)) = verified_bft_cert.clone() {
                if expected_height >= hist.finalized_height {
                    hist.finalized_height = expected_height;
                    hist.finalized_block_hash = block_hash;
                    hist.latest_finality_cert = Some(cert.clone());
                    hist.last_bft_qc_statement_hash = Some(qc.statement_hash());
                    hist.latest_bft_qc = Some(qc);
                }
                hist.finality_certs.insert(expected_height, cert);
                while hist.finality_certs.len() > MAX_CACHED_FINALITY_CERTS {
                    if let Some(oldest) = hist.finality_certs.keys().next().copied() {
                        hist.finality_certs.remove(&oldest);
                    }
                }
            }
            hist.recent_headers.push_back(block.header.clone());
            while hist.recent_headers.len() > 256 {
                hist.recent_headers.pop_front();
            }
        }
        let block_ts_ms = block.header.timestamp_ms;
        self.record_block_and_receipts_in_history(block, false);
        if let Some((_, cert)) = verified_bft_cert {
            self.observe_bft_quorum(expected_height, block_hash, roots, std::time::Instant::now());
            let _ = self.finality_tx.send(cert);
        }
        let _ = self.events_tx.send(BlockEvent {
            event: "block",
            chain_id: self.config.chain_id,
            height: expected_height,
            finalized_height: self.finalized_height(),
            timestamp_ms: block_ts_ms,
            state_root: hex::encode(roots.state_root),
            accounts_root: hex::encode(roots.accounts_root),
            note_root: hex::encode(roots.note_root),
            nullifier_root: hex::encode(roots.nullifier_root),
            tx_count,
        });
        Ok(())
    }

    /// Earliest block height at which this node has indexed historical account/storage/custody state.
    pub fn earliest_historical_state_height(&self) -> Result<Option<u64>> {
        self.provider.earliest_historical_state_height()
    }

    /// Resolves `(height, timestamp_ms, state_root, is_latest)` for an optional historical target height.
    pub fn resolve_historical_context(
        &self,
        target_height: Option<u64>,
    ) -> Result<(u64, u64, [u8; 32], bool)> {
        let (latest_h, latest_ts) = {
            let hist = self.history.read().unwrap();
            (hist.latest_height, hist.last_timestamp_ms.unwrap_or(0))
        };
        let latest_root = self.provider.state_roots()?.state_root;
        match target_height {
            None => Ok((latest_h, latest_ts, latest_root, true)),
            Some(h) if h == latest_h => Ok((latest_h, latest_ts, latest_root, true)),
            Some(h) => {
                ensure!(
                    h <= latest_h,
                    "requested block height {h} exceeds latest finalized height {latest_h}"
                );
                if let Some(earliest) = self.provider.earliest_historical_state_height()? {
                    ensure!(
                        h >= earliest,
                        "historical state at height {h} is before earliest available height {earliest}"
                    );
                }
                if h == 0 {
                    // Height 0 (genesis): block timestamp 0 and genesis state_root if stored.
                    let root = self
                        .get_block(0)
                        .map(|b| b.header.state_root)
                        .unwrap_or(latest_root);
                    return Ok((0, 0, root, false));
                }
                let blk = self.get_block(h).ok_or_else(|| {
                    anyhow!("historical block header at height {h} is not retained on this node")
                })?;
                Ok((h, blk.header.timestamp_ms, blk.header.state_root, false))
            }
        }
    }

    /// Reads an `Account` as of optional historical block `target_height`.
    pub fn get_account_at(
        &self,
        addr: &Address,
        target_height: Option<u64>,
    ) -> Result<(Option<fort_state::Account>, u64, [u8; 32])> {
        let (h, _, root, is_latest) = self.resolve_historical_context(target_height)?;
        let acct = if is_latest {
            self.provider.get_account(addr)?
        } else {
            self.provider.get_account_at(addr, h)?
        };
        Ok((acct, h, root))
    }

    /// Reads a contract storage slot as of optional historical block `target_height`.
    pub fn get_storage_at(
        &self,
        contract: &Address,
        key: &[u8],
        target_height: Option<u64>,
    ) -> Result<(Option<Vec<u8>>, u64, [u8; 32])> {
        let (h, _, root, is_latest) = self.resolve_historical_context(target_height)?;
        let val = if is_latest {
            self.provider.get_storage(contract, key)?
        } else {
            self.provider.get_storage_at(contract, key, h)?
        };
        Ok((val, h, root))
    }

    /// Reads `FIP-115` `ContractCustodyState` as of optional historical block `target_height`.
    pub fn get_custody_state_at(
        &self,
        contract: &Address,
        target_height: Option<u64>,
    ) -> Result<(Option<fort_state::ContractCustodyState>, u64)> {
        let (h, _, _, is_latest) = self.resolve_historical_context(target_height)?;
        let cs = if is_latest {
            self.provider.get_custody_state(contract)?
        } else {
            self.provider.get_custody_state_at(contract, h)?
        };
        Ok((cs, h))
    }

    /// Reads `FIP-115` `ReservedBucket` as of optional historical block `target_height`.
    pub fn get_custody_bucket_at(
        &self,
        contract: &Address,
        bucket_id: &[u8; 32],
        target_height: Option<u64>,
    ) -> Result<(Option<fort_state::ReservedBucket>, u64)> {
        let (h, _, _, is_latest) = self.resolve_historical_context(target_height)?;
        let b = if is_latest {
            self.provider.get_custody_bucket(contract, bucket_id)?
        } else {
            self.provider.get_custody_bucket_at(contract, bucket_id, h)?
        };
        Ok((b, h))
    }

    /// Executes a deterministic **read-only** contract view call (`POST /call` / `fort_call`, `[P1-07]`)
    /// directly inside `FortVm` against an immutable snapshot at `target_height` (or latest if `None`)
    /// without mutating ledger state!
    pub async fn call_contract_readonly_at(
        &self,
        contract: Address,
        caller_tag: [u8; 32],
        payload: Vec<u8>,
        target_height: Option<u64>,
    ) -> Result<(Vec<u8>, u64, [u8; 32])> {
        let (height, ts, state_root, is_latest) = self.resolve_historical_context(target_height)?;
        let view_provider: Arc<dyn StateProvider> = if is_latest {
            self.provider.clone()
        } else {
            Arc::new(fort_state::HistoricalStateView::new(
                self.provider.clone(),
                height,
            ))
        };
        let acct = view_provider
            .get_account(&contract)?
            .ok_or_else(|| anyhow!("contract account {} not found at height {height}", contract.to_bech32m()))?;
        let code_hash = acct
            .code_hash
            .ok_or_else(|| anyhow!("address {} has no deployed contract code at height {height}", contract.to_bech32m()))?;
        let code_bytes = view_provider
            .get_code(&code_hash)?
            .ok_or_else(|| anyhow!("contract bytecode missing for {}", hex::encode(code_hash)))?;

        // Protocol V12+: mirror live creator-only `init` (`0x00000000`) enforcement in dry-runs
        // so `POST /call` / `fort_call` matches live execution for uninitialized / non-creator calls.
        let proto_ver = self.active_protocol_params(height).protocol_version;
        if proto_ver >= 12 {
            let is_init = payload.len() >= 4 && payload[..4] == fort_crypto::INIT_SELECTOR;
            let (sys_init_addr, sys_init_key) = fort_state::pending_creator_init_key(&contract);
            let pending_creator = view_provider.get_storage(&sys_init_addr, &sys_init_key)?;
            if is_init {
                match pending_creator {
                    Some(expected) if expected.as_slice() == caller_tag.as_slice() => {}
                    Some(_) => {
                        bail!("contract call reverted: init (0x00000000) may only be called by the contract creator/copier");
                    }
                    None => {
                        bail!("contract call reverted: init (0x00000000) is disabled or already initialized on this contract");
                    }
                }
            } else if pending_creator.is_some() {
                bail!("contract call reverted: contract is awaiting creator initialization (0x00000000)");
            }
        }

        let overlay = BlockOverlay::new(view_provider);
        let snap = overlay.snapshot();
        let call_ctx = ChainCallContext {
            block_height: height,
            block_timestamp: ts,
            caller_tag,
            contract_address: contract,
            attached_value_commitment: [0u8; 32],
            disclosed_value: None,
            has_mode_b_deposit: false,
            tx_hash: [0u8; 32],
        };
        let res = self
            .vm
            .for_protocol(proto_ver)
            .execute_contract(
                code_hash,
                &code_bytes,
                call_ctx,
                payload,
                2_000_000,
                snap,
                AccessScope::Unrestricted,
                0,
            )
            .await?;
        match res.status {
            VmStatus::Success(out) => Ok((out, height, state_root)),
            VmStatus::Reverted(reason) => bail!("contract call reverted: {reason}"),
            VmStatus::OutOfFuel => bail!("contract view call exceeded gas budget"),
            VmStatus::Trapped(msg) => bail!("contract call trapped: {msg}"),
        }
    }

    /// Executes a deterministic **read-only** contract view call at the latest finalized height.
    pub async fn call_contract_readonly(
        &self,
        contract: Address,
        caller_tag: [u8; 32],
        payload: Vec<u8>,
    ) -> Result<Vec<u8>> {
        let (out, _, _) = self
            .call_contract_readonly_at(contract, caller_tag, payload, None)
            .await?;
        Ok(out)
    }

    pub fn chain_id(&self) -> u64 {
        self.config.chain_id
    }

    pub fn genesis_hash(&self) -> [u8; 32] {
        self.config.genesis_hash
    }

    pub fn slot_interval(&self) -> Duration {
        self.config.slot_interval
    }

    pub fn validator_address(&self) -> Address {
        self.validator_signer.address()
    }

    pub fn validator_key(&self) -> &PqKeypair {
        &self.config.validator_key
    }

    pub fn vm(&self) -> &FortVm {
        &self.vm
    }

    pub fn provider(&self) -> &Arc<dyn StateProvider> {
        &self.provider
    }

    /// Determines whether `FORTBK03:` compact note-stripping is safe for `block` given `batch`
    /// (`Pass 2 NEW-HIGH-01`). Returns `None` (forcing lossless `FORTBK01:`) whenever Phase 0
    /// deferred execution or any non-tx subsystem appended/touched notes so user tx note leaf
    /// offsets can NEVER shift relative to `base_note_epoch_len`!
    fn compact_block_note_layout(
        block: &Block,
        batch: &StateWriteBatch,
        base_note_epoch_len: Option<(u64, u64)>,
    ) -> Option<(u64, u64)> {
        let base = base_note_epoch_len?;
        if !batch.deferred_updates.is_empty() {
            return None;
        }
        let mut expected_user_tx_notes: usize = 0;
        for (tx, rcpt) in block.txs.iter().zip(block.receipts.iter()) {
            if !rcpt.success {
                return None;
            }
            if let TxKind::Shielded(s) = &tx.kind {
                expected_user_tx_notes =
                    expected_user_tx_notes.saturating_add(s.encrypted_notes.len());
            }
        }
        if batch.new_notes.len() != expected_user_tx_notes {
            return None;
        }
        Some(base)
    }

    /// Checked transition for `SupplyStateExt` (`FIP-103` sponsor budgets & `FIP-117` deferred escrow).
    /// Fails closed on any overflow or underflow instead of silently saturating.
    fn compute_next_supply_ext(
        prev: fort_state::SupplyStateExt,
        sponsor_funded: u128,
        sponsor_debited: u128,
        deferred_escrowed: u128,
        deferred_released: u128,
    ) -> Result<fort_state::SupplyStateExt> {
        let unspent_sponsor_budgets = prev
            .unspent_sponsor_budgets
            .checked_add(sponsor_funded)
            .ok_or_else(|| anyhow::anyhow!("FIP-103 supply_ext unspent_sponsor_budgets overflow"))?
            .checked_sub(sponsor_debited)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "FIP-103 supply_ext unspent_sponsor_budgets underflow ({} + {} < {})",
                    prev.unspent_sponsor_budgets,
                    sponsor_funded,
                    sponsor_debited
                )
            })?;
        let deferred_escrow_total = prev
            .deferred_escrow_total
            .checked_add(deferred_escrowed)
            .ok_or_else(|| anyhow::anyhow!("FIP-117 supply_ext deferred_escrow_total overflow"))?
            .checked_sub(deferred_released)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "FIP-117 supply_ext deferred_escrow_total underflow ({} + {} < {})",
                    prev.deferred_escrow_total,
                    deferred_escrowed,
                    deferred_released
                )
            })?;
        Ok(fort_state::SupplyStateExt {
            unspent_sponsor_budgets,
            deferred_escrow_total,
            ..prev
        })
    }

    /// Returns `true` if Protocol V15 (`FIP-117`) is active at `height` and at least one
    /// consensus-committed deferred execution is due at `timestamp_ms`, taking into account any
    /// uncommitted Chained HotStuff ancestor batches (`ancestor_layers`) WITHOUT cloning full
    /// `ChainedStateOverlay` maps on the 40ms BFT tick hot path.
    pub fn has_due_deferred_at(
        &self,
        height: u64,
        timestamp_ms: u64,
        ancestor_layers: &[(Arc<StateWriteBatch>, StateRoots)],
    ) -> bool {
        if !self
            .active_protocol_params(height)
            .enable_deferred_execution()
        {
            return false;
        }
        let due_slot = fort_state::block_timestamp_to_due_slot(timestamp_ms);
        if ancestor_layers.is_empty() {
            return self
                .provider
                .list_due_deferred(due_slot, 1, u64::MAX)
                .map(|v| !v.is_empty())
                .unwrap_or(false);
        }
        let mut overlay_due: std::collections::BTreeMap<(u64, u64), bool> =
            std::collections::BTreeMap::new();
        for (batch, _) in ancestor_layers {
            for (&key, val) in &batch.deferred_updates {
                if key.0 <= due_slot {
                    overlay_due.insert(key, val.is_some());
                }
            }
        }
        if overlay_due.values().any(|&present| present) {
            return true;
        }
        let due_deletions = overlay_due.values().filter(|&&present| !present).count();
        let fetch_limit = due_deletions.saturating_add(1);
        let Ok(base_due) = self.provider.list_due_deferred(due_slot, fetch_limit, u64::MAX) else {
            return false;
        };
        base_due
            .into_iter()
            .any(|entry| !overlay_due.contains_key(&entry.key()))
    }

    /// Returns `true` when at least one deferred execution is currently due at wall-clock `now_ms`.
    pub fn has_due_deferred_now(&self) -> bool {
        let next_height = self.latest_height() + 1;
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        self.has_due_deferred_at(next_height, now_ms, &[])
    }

    /// Mints a genesis shielded note privately for `recipient` (local devnet/testnet genesis only —
    /// strictly forbidden on Mainnet `Chain 4134` or after height `0` per `MONETARY-006` / `MONETARY-011`).
    pub fn mint_genesis_shielded_note(
        &self,
        recipient: &ShieldedPaymentAddress,
        value: u128,
        memo: &[u8],
    ) -> Result<(ShieldedNote, u64, StateRoots)> {
        fort_state::ensure_genesis_liquid_mint_allowed(self.config.chain_id)?;
        ensure!(
            self.latest_height() == 0,
            "genesis minting is only permitted at height 0 (current height {})",
            self.latest_height()
        );
        let (note, enc) = EncryptedNote::seal(recipient, value, NATIVE_FORT_ASSET_ID, memo)?;
        let cm = note.commitment();
        let before_len = self.provider.list_notes(0, usize::MAX)?.len() as u64;
        let mut batch = StateWriteBatch::default();
        batch.new_notes.push((cm, enc));
        let mut supply_ext = self.provider.get_supply_ext().unwrap_or_default();
        supply_ext.testnet_genesis_liquid = supply_ext
            .testnet_genesis_liquid
            .checked_add(value)
            .ok_or_else(|| anyhow!("testnet_genesis_liquid overflow"))?;
        batch.supply_ext = Some(supply_ext);
        let roots = self.provider.commit_batch(batch)?;
        self.history.write().unwrap().cached_checkpoint = None;
        Ok((note, before_len, roots))
    }

    /// Deterministically mints a genesis shielded note across all multi-validator BFT genesis nodes
    /// so every validator computes the exact same height-0 `state_root` and `note_root` (`v0.6.0`).
    /// Strictly forbidden on Mainnet `Chain 4134` or after height `0` (`MONETARY-006` / `MONETARY-011`).
    pub fn mint_genesis_shielded_note_deterministic(
        &self,
        recipient: &ShieldedPaymentAddress,
        value: u128,
        memo: &[u8],
        kem_seed: &[u8; 32],
        blinding: [u8; 32],
    ) -> Result<(ShieldedNote, u64, StateRoots)> {
        fort_state::ensure_genesis_liquid_mint_allowed(self.config.chain_id)?;
        ensure!(
            self.latest_height() == 0,
            "genesis minting is only permitted at height 0 (current height {})",
            self.latest_height()
        );
        let (note, enc) = EncryptedNote::seal_deterministic(
            recipient,
            value,
            NATIVE_FORT_ASSET_ID,
            memo,
            kem_seed,
            blinding,
        )?;
        let cm = note.commitment();
        let before_len = self.provider.list_notes(0, usize::MAX)?.len() as u64;
        let mut batch = StateWriteBatch::default();
        batch.new_notes.push((cm, enc));
        let mut supply_ext = self.provider.get_supply_ext().unwrap_or_default();
        supply_ext.testnet_genesis_liquid = supply_ext
            .testnet_genesis_liquid
            .checked_add(value)
            .ok_or_else(|| anyhow!("testnet_genesis_liquid overflow"))?;
        batch.supply_ext = Some(supply_ext);
        let roots = self.provider.commit_batch(batch)?;
        self.history.write().unwrap().cached_checkpoint = None;
        Ok((note, before_len, roots))
    }

    /// Canonical Block-0 Mainnet `4134` / Maranaia `4314` monetary policy genesis installer WITH
    /// a deterministic `FIP-103` bootstrap sponsor carved strictly out of Role 4 Pool 4's initial 10%
    /// release (`MONETARY-006`, `MONETARY-012`, `Grok MONETARY-004`) so zero-liquid-supply Mainnet
    /// genesis can pay gas for the very first vesting claim & governance calls cleanly.
    #[allow(clippy::too_many_arguments)]
    pub async fn install_monetary_policy_genesis_with_bootstrap_sponsor(
        &self,
        genesis_ms: u64,
        vesting_wasm: &[u8],
        grants_dao_wasm: &[u8],
        initial_authority_tag: [u8; 32],
        bootstrap_sponsor_id: [u8; 32],
        bootstrap_amount: u128,
        max_fee_per_tx: u128,
        max_spend_per_epoch: u128,
        target_contract: Option<Address>,
        expires_at_ms: u64,
    ) -> Result<(Address, [Address; 5], StateRoots)> {
        let (dao_addr, vesting_addrs, _alloc_roots, final_roots) = self
            .install_monetary_policy_genesis_with_bootstrap_sponsor_checked(
                genesis_ms,
                vesting_wasm,
                grants_dao_wasm,
                initial_authority_tag,
                bootstrap_sponsor_id,
                bootstrap_amount,
                max_fee_per_tx,
                max_spend_per_epoch,
                target_contract,
                expires_at_ms,
                None,
            )
            .await?;
        Ok((dao_addr, vesting_addrs, final_roots))
    }

    /// Variant of [`Self::install_monetary_policy_genesis_with_bootstrap_sponsor`] that verifies
    /// `expected_allocations_root` (when non-zero) against the pre-`genesisHash`-binding canonical
    /// allocations state root and returns `(dao_addr, vesting_addrs, allocations_roots, final_roots)`.
    #[allow(clippy::too_many_arguments)]
    pub async fn install_monetary_policy_genesis_with_bootstrap_sponsor_checked(
        &self,
        genesis_ms: u64,
        vesting_wasm: &[u8],
        grants_dao_wasm: &[u8],
        initial_authority_tag: [u8; 32],
        bootstrap_sponsor_id: [u8; 32],
        bootstrap_amount: u128,
        max_fee_per_tx: u128,
        max_spend_per_epoch: u128,
        target_contract: Option<Address>,
        expires_at_ms: u64,
        expected_allocations_root: Option<[u8; 32]>,
    ) -> Result<(Address, [Address; 5], StateRoots, StateRoots)> {
        self.install_monetary_policy_genesis_inner(
            genesis_ms,
            vesting_wasm,
            grants_dao_wasm,
            initial_authority_tag,
            None,
            None,
            Some((
                bootstrap_sponsor_id,
                bootstrap_amount,
                max_fee_per_tx,
                max_spend_per_epoch,
                target_contract,
                expires_at_ms,
            )),
            expected_allocations_root,
        )
        .await
    }

    /// Deterministically installs the `FIP-101` / `FIP-116` / `FIP-119` monetary policy genesis
    /// contracts (Mainnet `4134` and Maranaia Testnet `4314`) at height `0`:
    /// - 5 immutable vesting contracts (`[8.0M/10y Grexie (350K genesis + 7.65M linear),
    ///   15M/20y Ecosystem, 6M/20y Community, 7M/20y Security, 2M/20y Sponsored Transactions]`),
    /// - 3 immutable Block-0 Grexie pools (`500K` `FortitudeLiquidityPool` + `500K` Advisory Pool
    ///   + `1M` Investor Pool = `2.0M FORT` custody, total `40,000,000 FORT`), and
    /// - In Protocol V17+: the immutable self-governed `FIP-1967` `DaoUpgradeProxy` at
    ///   `dao_treasury_address_for_chain(chain_id)` delegating to the locked `FortitudeGrantsDAO`
    ///   implementation at `dao_implementation_address_for_chain(chain_id)`.
    /// - In Legacy Protocol V16 (Maranaia `4314` historical replay ONLY; hard-blocked on Mainnet `4134`):
    ///   raw `FortitudeGrantsDAO` directly at `dao_treasury_address_for_chain(chain_id)`.
    pub async fn install_monetary_policy_genesis(
        &self,
        genesis_ms: u64,
        vesting_wasm: &[u8],
        grants_dao_wasm: &[u8],
        initial_authority_tag: [u8; 32],
    ) -> Result<(Address, [Address; 5], StateRoots)> {
        let (dao_addr, vesting_addrs, _alloc_roots, final_roots) = self
            .install_monetary_policy_genesis_checked(
                genesis_ms,
                vesting_wasm,
                grants_dao_wasm,
                initial_authority_tag,
                None,
            )
            .await?;
        Ok((dao_addr, vesting_addrs, final_roots))
    }

    /// Variant of [`Self::install_monetary_policy_genesis`] that verifies `expected_allocations_root`
    /// (when non-zero) against the pre-`genesisHash`-binding canonical allocations state root and
    /// returns `(dao_addr, vesting_addrs, allocations_roots, final_roots)`.
    pub async fn install_monetary_policy_genesis_checked(
        &self,
        genesis_ms: u64,
        vesting_wasm: &[u8],
        grants_dao_wasm: &[u8],
        initial_authority_tag: [u8; 32],
        expected_allocations_root: Option<[u8; 32]>,
    ) -> Result<(Address, [Address; 5], StateRoots, StateRoots)> {
        self.install_monetary_policy_genesis_inner(
            genesis_ms,
            vesting_wasm,
            grants_dao_wasm,
            initial_authority_tag,
            None,
            None,
            None,
            expected_allocations_root,
        )
        .await
    }

    /// Explicit per-pool admin/issuer tag variant of [`Self::install_monetary_policy_genesis_checked`]
    /// for synthetic testnets (Maranaia `4314` tests) so custom test wallets can supply properly
    /// contract-scoped caller tags for Advisory, Investor, and Liquidity pools without ever copying
    /// `initial_authority_tag` (`[CRITICAL-2]`). Mainnet `4134` unconditionally enforces its exact
    /// pinned Grexie Treasury tags.
    pub async fn install_monetary_policy_genesis_with_pool_tags_checked(
        &self,
        genesis_ms: u64,
        vesting_wasm: &[u8],
        grants_dao_wasm: &[u8],
        initial_authority_tag: [u8; 32],
        pool_admin_tags: GenesisPoolAdminTags,
        expected_allocations_root: Option<[u8; 32]>,
    ) -> Result<(Address, [Address; 5], StateRoots, StateRoots)> {
        self.install_monetary_policy_genesis_inner(
            genesis_ms,
            vesting_wasm,
            grants_dao_wasm,
            initial_authority_tag,
            Some(pool_admin_tags),
            None,
            None,
            expected_allocations_root,
        )
        .await
    }

    /// Explicit V18 authority/bounty/recovery override variant for Maranaia (`4314`) integration tests.
    #[allow(clippy::too_many_arguments)]
    pub async fn install_monetary_policy_genesis_with_authority_config_checked(
        &self,
        genesis_ms: u64,
        vesting_wasm: &[u8],
        grants_dao_wasm: &[u8],
        initial_authority_tag: [u8; 32],
        pool_admin_tags: Option<GenesisPoolAdminTags>,
        v18_auth_config: GenesisV18AuthorityConfig,
        expected_allocations_root: Option<[u8; 32]>,
    ) -> Result<(Address, [Address; 5], StateRoots, StateRoots)> {
        self.install_monetary_policy_genesis_inner(
            genesis_ms,
            vesting_wasm,
            grants_dao_wasm,
            initial_authority_tag,
            pool_admin_tags,
            Some(v18_auth_config),
            None,
            expected_allocations_root,
        )
        .await
    }

    #[allow(clippy::type_complexity, clippy::too_many_arguments)]
    async fn install_monetary_policy_genesis_inner(
        &self,
        genesis_ms: u64,
        vesting_wasm: &[u8],
        grants_dao_wasm: &[u8],
        initial_authority_tag: [u8; 32],
        pool_admin_tags: Option<GenesisPoolAdminTags>,
        v18_auth_config: Option<GenesisV18AuthorityConfig>,
        bootstrap_sponsor: Option<([u8; 32], u128, u128, u128, Option<Address>, u64)>,
        expected_allocations_root: Option<[u8; 32]>,
    ) -> Result<(Address, [Address; 5], StateRoots, StateRoots)> {
        const EMBEDDED_DAO_UPGRADE_PROXY_WASM: &[u8] =
            include_bytes!("../../../contracts/DaoUpgradeProxy.wasm");
        const EMBEDDED_REGISTRY_PROXY_WASM: &[u8] =
            include_bytes!("../../../contracts/GrexieAuthorityRegistryProxy.wasm");
        const EMBEDDED_REGISTRY_IMPL_WASM: &[u8] =
            include_bytes!("../../../contracts/GrexieAuthorityRegistry.wasm");
        const EMBEDDED_BOUNTY_PROXY_WASM: &[u8] =
            include_bytes!("../../../contracts/FortitudeBugBountyProxy.wasm");
        const EMBEDDED_BOUNTY_IMPL_WASM: &[u8] =
            include_bytes!("../../../contracts/FortitudeBugBountyPayout.wasm");
        const EMBEDDED_GREXIE_VESTING_POOL_WASM: &[u8] =
            include_bytes!("../../../contracts/GrexieVestingPool.wasm");
        const EMBEDDED_LIQUIDITY_POOL_WASM: &[u8] =
            include_bytes!("../../../contracts/FortitudeLiquidityPool.wasm");
        const EMBEDDED_GREXIE_VESTING_POOL_V094_WASM: &[u8] =
            include_bytes!("../../../contracts/GrexieVestingPool.v094.wasm");
        const EMBEDDED_LIQUIDITY_POOL_V094_WASM: &[u8] =
            include_bytes!("../../../contracts/FortitudeLiquidityPool.v094.wasm");

        let chain_id = self.config.chain_id;
        anyhow::ensure!(
            fort_state::treasury::is_monetary_policy_chain(chain_id),
            "install_monetary_policy_genesis only applies to Mainnet (4134) and Maranaia (4314)"
        );
        // Unconditionally enforce Block-0-only genesis installation across ALL paths!
        anyhow::ensure!(
            self.latest_height() == 0,
            "genesis installation is only permitted at height 0"
        );
        anyhow::ensure!(
            initial_authority_tag != [0u8; 32],
            "initial_authority_tag must be non-zero"
        );

        let pinned_dao_auth =
            fort_state::treasury::default_grants_dao_authority_tag_for_chain(chain_id)
                .ok_or_else(|| anyhow!("missing pinned Grants DAO authority tag for chain {chain_id}"))?;
        let pinned_advisory =
            fort_state::treasury::default_advisory_pool_admin_tag_for_chain(chain_id)
                .ok_or_else(|| anyhow!("missing pinned Advisory Pool admin tag for chain {chain_id}"))?;
        let pinned_investor =
            fort_state::treasury::default_investor_pool_admin_tag_for_chain(chain_id)
                .ok_or_else(|| anyhow!("missing pinned Investor Pool admin tag for chain {chain_id}"))?;
        let pinned_liquidity =
            fort_state::treasury::default_liquidity_pool_admin_tag_for_chain(chain_id)
                .ok_or_else(|| anyhow!("missing pinned Liquidity Pool issuer tag for chain {chain_id}"))?;
        let pinned_registry_op =
            fort_state::treasury::default_registry_op_tag_for_chain(chain_id)
                .ok_or_else(|| anyhow!("missing pinned Registry operational tag for chain {chain_id}"))?;
        let pinned_bounty_op =
            fort_state::treasury::default_bug_bounty_op_tag_for_chain(chain_id)
                .ok_or_else(|| anyhow!("missing pinned Bug Bounty operational tag for chain {chain_id}"))?;

        let (advisory_admin_tag, investor_admin_tag, liquidity_issuer_tag) =
            if chain_id == fort_state::treasury::MAINNET_CHAIN_ID {
                anyhow::ensure!(
                    initial_authority_tag == pinned_dao_auth,
                    "CRITICAL-2: Mainnet (4134) requires the exact pinned Grexie Treasury Grants DAO authority tag"
                );
                if let Some(custom) = pool_admin_tags {
                    anyhow::ensure!(
                        custom.advisory == pinned_advisory
                            && custom.investor == pinned_investor
                            && custom.liquidity == pinned_liquidity,
                        "CRITICAL-2: Mainnet (4134) rejects custom non-pinned Grexie pool admin/issuer tags"
                    );
                }
                (pinned_advisory, pinned_investor, pinned_liquidity)
            } else if let Some(custom) = pool_admin_tags {
                anyhow::ensure!(
                    custom.advisory != [0u8; 32]
                        && custom.investor != [0u8; 32]
                        && custom.liquidity != [0u8; 32],
                    "CRITICAL-2: custom pool admin/issuer tags must all be non-zero"
                );
                (custom.advisory, custom.investor, custom.liquidity)
            } else {
                (pinned_advisory, pinned_investor, pinned_liquidity)
            };

        let (default_rec_thresh, default_rec_keys) =
            fort_state::treasury::default_recovery_set_for_chain(chain_id);
        let default_backend_pk =
            fort_state::treasury::default_bounty_backend_pubkey_for_chain(chain_id)
                .ok_or_else(|| anyhow!("missing default bounty backend pubkey for chain {chain_id}"))?;
        let (registry_op_tag, bounty_op_tag, bounty_backend_pk, rec_threshold, rec_keys) =
            if let Some(custom) = v18_auth_config {
                if chain_id == fort_state::treasury::MAINNET_CHAIN_ID {
                    anyhow::ensure!(
                        custom.registry_op_tag == pinned_registry_op
                            && custom.bounty_op_tag == pinned_bounty_op,
                        "CRITICAL-2: Mainnet (4134) rejects custom non-pinned Registry/Bounty operational tags"
                    );
                } else {
                    anyhow::ensure!(
                        custom.registry_op_tag != [0u8; 32] && custom.bounty_op_tag != [0u8; 32],
                        "custom Registry/Bounty operational tags must be non-zero"
                    );
                }
                anyhow::ensure!(
                    custom.bounty_backend_pubkey.len() == 1952,
                    "bounty_backend_pubkey must be 1952 bytes (ML-DSA-65)"
                );
                (
                    custom.registry_op_tag,
                    custom.bounty_op_tag,
                    custom.bounty_backend_pubkey,
                    custom.recovery_threshold,
                    custom.recovery_pubkeys,
                )
            } else {
                (
                    pinned_registry_op,
                    pinned_bounty_op,
                    default_backend_pk,
                    default_rec_thresh,
                    default_rec_keys,
                )
            };

        let dao_addr = fort_state::treasury::dao_treasury_address_for_chain(chain_id);
        let vesting_addrs = [
            fort_state::treasury::vesting_contract_address_for_chain(chain_id, 0),
            fort_state::treasury::vesting_contract_address_for_chain(chain_id, 1),
            fort_state::treasury::vesting_contract_address_for_chain(chain_id, 2),
            fort_state::treasury::vesting_contract_address_for_chain(chain_id, 3),
            fort_state::treasury::vesting_contract_address_for_chain(chain_id, 4),
        ];
        if self.provider.get_account(&dao_addr)?.is_some() {
            let roots = self.provider.state_roots()?;
            return Ok((dao_addr, vesting_addrs, roots, roots));
        }

        let active_params = self.active_protocol_params(0);
        let is_v18 = active_params.enable_v18_features();
        let active_vm = self
            .vm
            .for_protocol(active_params.protocol_version)
            .with_chain_context(chain_id, self.genesis_hash());
        let prep_vest = active_vm.prepare_contract(vesting_wasm)?;
        let prep_dao = active_vm.prepare_contract(grants_dao_wasm)?;
        let prep_pool = active_vm.prepare_contract(if is_v18 {
            EMBEDDED_GREXIE_VESTING_POOL_WASM
        } else {
            EMBEDDED_GREXIE_VESTING_POOL_V094_WASM
        })?;
        let prep_liq = active_vm.prepare_contract(if is_v18 {
            EMBEDDED_LIQUIDITY_POOL_WASM
        } else {
            EMBEDDED_LIQUIDITY_POOL_V094_WASM
        })?;
        let grexie_recipient = fort_state::treasury::MainnetTreasury::GrexieTreasury.recipient()?;

        let mut batch = if let Some((
            bootstrap_sponsor_id,
            bootstrap_amount,
            max_fee_per_tx,
            max_spend_per_epoch,
            target_contract,
            expires_at_ms,
        )) = bootstrap_sponsor
        {
            if is_v18 {
                fort_state::treasury::vesting_genesis_dao_v2_with_bootstrap_sponsor_v18(
                    chain_id,
                    genesis_ms,
                    &prep_vest.component_bytes,
                    prep_vest.code_hash,
                    &grexie_recipient,
                    dao_addr,
                    bootstrap_sponsor_id,
                    bootstrap_amount,
                    max_fee_per_tx,
                    max_spend_per_epoch,
                    target_contract,
                    expires_at_ms,
                )?
            } else {
                fort_state::treasury::vesting_genesis_dao_v2_with_bootstrap_sponsor(
                    chain_id,
                    genesis_ms,
                    &prep_vest.component_bytes,
                    prep_vest.code_hash,
                    &grexie_recipient,
                    dao_addr,
                    bootstrap_sponsor_id,
                    bootstrap_amount,
                    max_fee_per_tx,
                    max_spend_per_epoch,
                    target_contract,
                    expires_at_ms,
                )?
            }
        } else if is_v18 {
            fort_state::treasury::vesting_genesis_dao_v2_v18(
                chain_id,
                genesis_ms,
                &prep_vest.component_bytes,
                prep_vest.code_hash,
                &grexie_recipient,
                dao_addr,
            )?
        } else {
            fort_state::treasury::vesting_genesis_dao_v2(
                chain_id,
                genesis_ms,
                &prep_vest.component_bytes,
                prep_vest.code_hash,
                &grexie_recipient,
                dao_addr,
            )?
        };

        let voting_period_ms = 7 * 86_400_000u64;
        let timelock_ms = if chain_id == fort_state::treasury::MAINNET_CHAIN_ID {
            7 * 86_400_000u64
        } else {
            3 * 86_400_000u64
        };

        let liquidity_pool_addr = fort_state::treasury::liquidity_pool_address_for_chain(chain_id);
        let advisory_pool_addr = fort_state::treasury::advisory_pool_address_for_chain(chain_id);
        let investor_pool_addr = fort_state::treasury::investor_pool_address_for_chain(chain_id);
        let pool_cliff_ms = fort_state::treasury::grexie_pool_cliff_ms_for_chain(chain_id);
        batch
            .code
            .insert(prep_pool.code_hash, prep_pool.component_bytes.clone());
        batch
            .code
            .insert(prep_liq.code_hash, prep_liq.component_bytes.clone());
        for pool_addr in [advisory_pool_addr, investor_pool_addr] {
            if let Some(acct) = batch.accounts.get_mut(&pool_addr) {
                acct.code_hash = Some(prep_pool.code_hash);
            }
        }
        if let Some(acct) = batch.accounts.get_mut(&liquidity_pool_addr) {
            acct.code_hash = Some(prep_liq.code_hash);
        }
        let grexie_pools_spec = [
            (
                "advisory",
                advisory_pool_addr,
                advisory_admin_tag,
                fort_state::vesting::ADVISORY_POOL_CAP,
                pool_cliff_ms,
                fort_state::vesting::TERM_MS_4Y,
                true,
            ),
            (
                "investor",
                investor_pool_addr,
                investor_admin_tag,
                fort_state::vesting::INVESTOR_POOL_CAP,
                pool_cliff_ms,
                fort_state::vesting::TERM_MS_180D,
                false,
            ),
        ];

        if is_v18 {
            let reg_addr =
                fort_state::treasury::grexie_authority_registry_address_for_chain(chain_id);
            let reg_impl_addr =
                fort_state::treasury::grexie_authority_registry_impl_address_for_chain(chain_id);
            let bounty_addr = fort_state::treasury::bug_bounty_proxy_address_for_chain(chain_id);
            let bounty_impl_addr =
                fort_state::treasury::bug_bounty_impl_address_for_chain(chain_id);
            let dao_impl_addr =
                fort_state::treasury::dao_implementation_address_for_chain(chain_id);

            let prep_reg_proxy = active_vm.prepare_contract(EMBEDDED_REGISTRY_PROXY_WASM)?;
            let prep_reg_impl = active_vm.prepare_contract(EMBEDDED_REGISTRY_IMPL_WASM)?;
            let prep_bty_proxy = active_vm.prepare_contract(EMBEDDED_BOUNTY_PROXY_WASM)?;
            let prep_bty_impl = active_vm.prepare_contract(EMBEDDED_BOUNTY_IMPL_WASM)?;
            let prep_dao_proxy = active_vm.prepare_contract(EMBEDDED_DAO_UPGRADE_PROXY_WASM)?;

            batch
                .code
                .insert(prep_reg_impl.code_hash, prep_reg_impl.component_bytes.clone());
            batch.accounts.insert(
                reg_impl_addr,
                Account {
                    balance: 0,
                    code_hash: Some(prep_reg_impl.code_hash),
                    ..Default::default()
                },
            );
            batch
                .code
                .insert(prep_reg_proxy.code_hash, prep_reg_proxy.component_bytes.clone());
            batch.accounts.insert(
                reg_addr,
                Account {
                    balance: 0,
                    code_hash: Some(prep_reg_proxy.code_hash),
                    ..Default::default()
                },
            );

            batch
                .code
                .insert(prep_bty_impl.code_hash, prep_bty_impl.component_bytes.clone());
            batch.accounts.insert(
                bounty_impl_addr,
                Account {
                    balance: 0,
                    code_hash: Some(prep_bty_impl.code_hash),
                    ..Default::default()
                },
            );
            batch
                .code
                .insert(prep_bty_proxy.code_hash, prep_bty_proxy.component_bytes.clone());
            if let Some(acct) = batch.accounts.get_mut(&bounty_addr) {
                acct.code_hash = Some(prep_bty_proxy.code_hash);
            } else {
                anyhow::bail!("missing prefunded FortitudeBugBountyProxy account in V18 genesis batch");
            }

            batch
                .code
                .insert(prep_dao.code_hash, prep_dao.component_bytes.clone());
            batch.accounts.insert(
                dao_impl_addr,
                Account {
                    balance: 0,
                    code_hash: Some(prep_dao.code_hash),
                    ..Default::default()
                },
            );
            batch
                .code
                .insert(prep_dao_proxy.code_hash, prep_dao_proxy.component_bytes.clone());
            if let Some(acct) = batch.accounts.get_mut(&dao_addr) {
                acct.code_hash = Some(prep_dao_proxy.code_hash);
            } else {
                anyhow::bail!("missing prefunded FortitudeGrantsDAO account in V18 genesis batch");
            }

            macro_rules! run_genesis_step {
                ($label:expr, $prep:expr, $target:expr, $caller:expr, $tx_dom:expr, $payload:expr, $gas:expr) => {{
                    let st_roots = self.provider.preview_batch_roots_staged(&mut batch)?;
                    let st_overlay: Arc<dyn StateProvider> =
                        Arc::new(fort_state::ChainedStateOverlay::new(
                            self.provider.clone(),
                            vec![(Arc::new(batch.clone()), st_roots)],
                        )?);
                    let res = active_vm
                        .execute_contract(
                            $prep.code_hash,
                            &$prep.component_bytes,
                            fort_vm::ChainCallContext {
                                block_height: 0,
                                block_timestamp: genesis_ms,
                                tx_hash: fort_crypto::sha3_256($tx_dom.as_bytes()),
                                caller_tag: $caller,
                                contract_address: $target,
                                attached_value_commitment: [0u8; 32],
                                disclosed_value: None,
                                has_mode_b_deposit: false,
                            },
                            $payload,
                            $gas,
                            fort_state::StateSnapshot::from_provider(st_overlay),
                            fort_state::AccessScope::Unrestricted,
                            0,
                        )
                        .await?;
                    match res.status {
                        fort_vm::VmStatus::Success(_) => {
                            if let Some(wb) = res.write_batch {
                                batch.merge(wb);
                            }
                        }
                        other => anyhow::bail!("genesis {} failed: {other:?}", $label),
                    }
                }};
            }

            // 1. Lock bare GrexieAuthorityRegistry impl & initialize GrexieAuthorityRegistryProxy FIRST
            let mut lock_u64 = Vec::with_capacity(12);
            lock_u64.extend_from_slice(&fort_crypto::INIT_SELECTOR);
            lock_u64.extend_from_slice(&0u64.to_le_bytes());
            run_genesis_step!(
                "GrexieAuthorityRegistry bare-impl lock",
                prep_reg_impl,
                reg_impl_addr,
                registry_op_tag,
                format!("fort:{chain_id}:grexie:authority-impl:lock:v1:"),
                lock_u64.clone(),
                2_000_000
            );

            let mut dev_dest = Vec::with_capacity(1601);
            dev_dest.extend_from_slice(&grexie_recipient.spend_pk);
            dev_dest.push(grexie_recipient.kem_alg.to_byte());
            dev_dest.extend_from_slice(&grexie_recipient.viewing_ek);
            anyhow::ensure!(dev_dest.len() == 1601, "invalid devTreasuryDestination length");

            let entries = [
                (reg_addr, registry_op_tag),
                (bounty_addr, bounty_op_tag),
                (liquidity_pool_addr, liquidity_issuer_tag),
                (advisory_pool_addr, advisory_admin_tag),
                (investor_pool_addr, investor_admin_tag),
                (dao_addr, initial_authority_tag),
            ];
            let mut packed_entries = Vec::with_capacity(entries.len() * 72);
            for (c_addr, raw_op) in entries {
                packed_entries.extend_from_slice(c_addr.as_bytes());
                let t40 = fort_crypto::derive_tag40(raw_op, chain_id, c_addr);
                packed_entries.extend_from_slice(&t40);
            }
            let mut packed_rec_keys = Vec::with_capacity(rec_keys.len() * 1952);
            for rk in &rec_keys {
                anyhow::ensure!(rk.len() == 1952, "recovery ML-DSA-65 pubkey must be 1952 bytes");
                packed_rec_keys.extend_from_slice(rk);
            }

            let mut reg_init = Vec::new();
            reg_init.extend_from_slice(&fort_crypto::fip4_selector(
                "initGenesis(u64,bytes,bytes,u8,bytes)",
            ));
            reg_init.extend_from_slice(&chain_id.to_le_bytes());
            reg_init.extend_from_slice(&(dev_dest.len() as u16).to_le_bytes());
            reg_init.extend_from_slice(&dev_dest);
            reg_init.extend_from_slice(&(packed_entries.len() as u16).to_le_bytes());
            reg_init.extend_from_slice(&packed_entries);
            reg_init.push(rec_threshold);
            reg_init.extend_from_slice(&(packed_rec_keys.len() as u16).to_le_bytes());
            reg_init.extend_from_slice(&packed_rec_keys);

            let mut reg_proxy_ctor = Vec::with_capacity(4 + 32 + 2 + reg_init.len());
            reg_proxy_ctor.extend_from_slice(&fort_crypto::INIT_SELECTOR);
            reg_proxy_ctor.extend_from_slice(reg_impl_addr.as_bytes());
            reg_proxy_ctor.extend_from_slice(&(reg_init.len() as u16).to_le_bytes());
            reg_proxy_ctor.extend_from_slice(&reg_init);
            run_genesis_step!(
                "GrexieAuthorityRegistryProxy init",
                prep_reg_proxy,
                reg_addr,
                registry_op_tag,
                format!("fort:{chain_id}:grexie:authority:init:v1:"),
                reg_proxy_ctor,
                10_000_000
            );

            // 1b. Initialize pinned hardware-backed Honeypot recovery `tag40` multisig (1-of-3 normal / 2-of-3 emergency)
            let (rec_tag_norm, rec_tag_em, rec_tag_raws) =
                fort_state::treasury::default_recovery_tag_set_for_chain(chain_id);
            if !rec_tag_raws.is_empty() {
                let mut packed_rec_tags = Vec::with_capacity(rec_tag_raws.len() * 40);
                for raw in &rec_tag_raws {
                    let t40 = fort_crypto::derive_tag40(*raw, chain_id, reg_addr);
                    packed_rec_tags.extend_from_slice(&t40);
                }
                let mut init_rt = Vec::with_capacity(4 + 1 + 1 + 2 + packed_rec_tags.len());
                init_rt.extend_from_slice(&fort_crypto::fip4_selector(
                    "initRecoveryTags(u8,u8,bytes)",
                ));
                init_rt.push(rec_tag_norm);
                init_rt.push(rec_tag_em);
                init_rt.extend_from_slice(&(packed_rec_tags.len() as u16).to_le_bytes());
                init_rt.extend_from_slice(&packed_rec_tags);
                run_genesis_step!(
                    "GrexieAuthorityRegistryProxy initRecoveryTags",
                    prep_reg_proxy,
                    reg_addr,
                    registry_op_tag,
                    format!("fort:{chain_id}:grexie:authority:init-recovery-tags:v1:"),
                    init_rt,
                    4_000_000
                );
            }

            // 2. Lock bare FortitudeBugBountyPayout impl & initialize FortitudeBugBountyProxy (105K + 105K)
            run_genesis_step!(
                "FortitudeBugBountyPayout bare-impl lock",
                prep_bty_impl,
                bounty_impl_addr,
                bounty_op_tag,
                format!("fort:{chain_id}:fip120:bounty-impl:lock:v1:"),
                lock_u64,
                2_000_000
            );
            let mut bty_init = Vec::new();
            bty_init.extend_from_slice(&fort_crypto::fip4_selector(
                "initProxyCore(u64,address,address,u64,uint128,uint128,bytes)",
            ));
            bty_init.extend_from_slice(&chain_id.to_le_bytes());
            bty_init.extend_from_slice(reg_addr.as_bytes());
            bty_init.extend_from_slice(dao_addr.as_bytes());
            bty_init.extend_from_slice(&genesis_ms.to_le_bytes());
            bty_init.extend_from_slice(
                &fort_state::vesting::BUG_BOUNTY_GENESIS_PRE_MAINNET_FORT.to_le_bytes(),
            );
            bty_init.extend_from_slice(
                &fort_state::vesting::BUG_BOUNTY_GENESIS_POST_MAINNET_FORT.to_le_bytes(),
            );
            bty_init.extend_from_slice(&(bounty_backend_pk.len() as u16).to_le_bytes());
            bty_init.extend_from_slice(&bounty_backend_pk);

            let mut bty_proxy_ctor = Vec::with_capacity(4 + 32 + 2 + bty_init.len());
            bty_proxy_ctor.extend_from_slice(&fort_crypto::INIT_SELECTOR);
            bty_proxy_ctor.extend_from_slice(bounty_impl_addr.as_bytes());
            bty_proxy_ctor.extend_from_slice(&(bty_init.len() as u16).to_le_bytes());
            bty_proxy_ctor.extend_from_slice(&bty_init);
            run_genesis_step!(
                "FortitudeBugBountyProxy init",
                prep_bty_proxy,
                bounty_addr,
                bounty_op_tag,
                format!("fort:{chain_id}:fip120:bounty:init:v1:"),
                bty_proxy_ctor,
                10_000_000
            );

            // 3. Initialize immutable FortitudeLiquidityPool (500K, wired to GrexieAuthorityRegistry)
            let mut liq_ctor = Vec::with_capacity(4 + 8 + 32 + 16);
            liq_ctor.extend_from_slice(&fort_crypto::INIT_SELECTOR);
            liq_ctor.extend_from_slice(&chain_id.to_le_bytes());
            liq_ctor.extend_from_slice(reg_addr.as_bytes());
            liq_ctor.extend_from_slice(&fort_state::vesting::LIQUIDITY_POOL_CAP.to_le_bytes());
            run_genesis_step!(
                "FortitudeLiquidityPool init",
                prep_liq,
                liquidity_pool_addr,
                liquidity_issuer_tag,
                format!("fort:{chain_id}:fip119:liquidity:init:v1:"),
                liq_ctor,
                2_000_000
            );

            // 4. Initialize immutable GrexieAdvisoryPool (500K) & GrexieInvestorPool (1M)
            for (kind, pool_addr, pool_admin, pool_cap, cliff_ms, term_ms, revocable) in
                grexie_pools_spec
            {
                let mut pool_ctor = Vec::with_capacity(4 + 8 + 32 + 16 + 8 + 8 + 1);
                pool_ctor.extend_from_slice(&fort_crypto::INIT_SELECTOR);
                pool_ctor.extend_from_slice(&chain_id.to_le_bytes());
                pool_ctor.extend_from_slice(reg_addr.as_bytes());
                pool_ctor.extend_from_slice(&pool_cap.to_le_bytes());
                pool_ctor.extend_from_slice(&cliff_ms.to_le_bytes());
                pool_ctor.extend_from_slice(&term_ms.to_le_bytes());
                pool_ctor.push(u8::from(revocable));
                run_genesis_step!(
                    format!("GrexieVestingPool ({kind}) init"),
                    prep_pool,
                    pool_addr,
                    pool_admin,
                    format!("fort:{chain_id}:fip101:{kind}:init:v1:"),
                    pool_ctor,
                    2_000_000
                );
            }

            // 5. Lock bare FortitudeGrantsDAO impl & initialize DaoUpgradeProxy (490K Pool 3 custody)
            let mut dao_lock = Vec::with_capacity(4 + 28);
            dao_lock.extend_from_slice(&fort_crypto::INIT_SELECTOR);
            dao_lock.extend_from_slice(&[0u8; 28]);
            run_genesis_step!(
                "FortitudeGrantsDAO bare-impl lock",
                prep_dao,
                dao_impl_addr,
                initial_authority_tag,
                format!("fort:{chain_id}:fip116:dao-impl:lock:v1:"),
                dao_lock,
                2_000_000
            );

            let mut dao_inner_init = Vec::with_capacity(4 + 8 + 8 + 8 + 2 + 2);
            dao_inner_init.extend_from_slice(&fort_crypto::fip4_selector(
                "initProxyCore(u64,u64,u64,u16,u16)",
            ));
            dao_inner_init.extend_from_slice(&chain_id.to_le_bytes());
            dao_inner_init.extend_from_slice(&voting_period_ms.to_le_bytes());
            dao_inner_init.extend_from_slice(&timelock_ms.to_le_bytes());
            dao_inner_init.extend_from_slice(&1500u16.to_le_bytes());
            dao_inner_init.extend_from_slice(&5500u16.to_le_bytes());

            let mut dao_proxy_ctor = Vec::with_capacity(4 + 32 + 2 + dao_inner_init.len());
            dao_proxy_ctor.extend_from_slice(&fort_crypto::INIT_SELECTOR);
            dao_proxy_ctor.extend_from_slice(dao_impl_addr.as_bytes());
            dao_proxy_ctor.extend_from_slice(&(dao_inner_init.len() as u16).to_le_bytes());
            dao_proxy_ctor.extend_from_slice(&dao_inner_init);
            run_genesis_step!(
                "DaoUpgradeProxy init",
                prep_dao_proxy,
                dao_addr,
                initial_authority_tag,
                format!("fort:{chain_id}:fip116:dao:init:v1:"),
                dao_proxy_ctor,
                4_000_000
            );

            // 6. Snapshot canonical pre-`genesisHash`-binding `allocations_root` (`CONSENSUS-006`)
            let allocations_roots = self.provider.preview_batch_roots_staged(&mut batch)?;
            if let Some(exp_root) = expected_allocations_root.filter(|r| *r != [0u8; 32]) {
                anyhow::ensure!(
                    allocations_roots.state_root == exp_root,
                    "CONSENSUS-006: genesis state_root {} != --genesis-file allocations_root {}",
                    hex::encode(allocations_roots.state_root),
                    hex::encode(exp_root)
                );
            }

            // 7. Stage 3: Bind canonical `self.genesis_hash()` irreversibly across ALL 6 contracts!
            let mut bind32_payload = Vec::with_capacity(4 + 32);
            bind32_payload
                .extend_from_slice(&fort_crypto::fip4_selector("initWithGenesis(bytes32)"));
            bind32_payload.extend_from_slice(&self.genesis_hash());

            run_genesis_step!(
                "GrexieAuthorityRegistryProxy initWithGenesis",
                prep_reg_proxy,
                reg_addr,
                registry_op_tag,
                format!("fort:{chain_id}:grexie:authority:bind-genesis:v1:"),
                bind32_payload.clone(),
                2_000_000
            );
            run_genesis_step!(
                "FortitudeBugBountyProxy initWithGenesis",
                prep_bty_proxy,
                bounty_addr,
                bounty_op_tag,
                format!("fort:{chain_id}:fip120:bounty:bind-genesis:v1:"),
                bind32_payload.clone(),
                2_000_000
            );
            let dao_bind_payload = self.build_dao_genesis_init_payload(chain_id, timelock_ms);
            run_genesis_step!(
                "DaoUpgradeProxy initWithGenesis",
                prep_dao_proxy,
                dao_addr,
                initial_authority_tag,
                format!("fort:{chain_id}:fip116:dao:bind-genesis:v1:"),
                dao_bind_payload,
                2_000_000
            );
            for (kind, pool_addr, pool_admin, _, _, _, _) in grexie_pools_spec {
                run_genesis_step!(
                    format!("GrexieVestingPool ({kind}) initWithGenesis"),
                    prep_pool,
                    pool_addr,
                    pool_admin,
                    format!("fort:{chain_id}:fip101:{kind}:bind-genesis:v1:"),
                    bind32_payload.clone(),
                    2_000_000
                );
            }
            run_genesis_step!(
                "FortitudeLiquidityPool initWithGenesis",
                prep_liq,
                liquidity_pool_addr,
                liquidity_issuer_tag,
                format!("fort:{chain_id}:fip119:liquidity:bind-genesis:v1:"),
                bind32_payload,
                2_000_000
            );

            let final_roots = self.provider.commit_batch(batch)?;
            self.history.write().unwrap().cached_checkpoint = None;
            return Ok((dao_addr, vesting_addrs, allocations_roots, final_roots));
        }

        if active_params.enable_v17_hardening() {
            // Protocol V17+ (`v0.9.4` / `FIP-116` §6 / `FIP-1967`):
            // Install locked `FortitudeGrantsDAO` implementation at `dao_impl_addr` and
            // self-governed immutable `DaoUpgradeProxy` at `dao_addr` atomically at Block 0.
            let dao_impl_addr =
                fort_state::treasury::dao_implementation_address_for_chain(chain_id);
            let prep_proxy = active_vm.prepare_contract(EMBEDDED_DAO_UPGRADE_PROXY_WASM)?;
            batch
                .code
                .insert(prep_dao.code_hash, prep_dao.component_bytes.clone());
            batch.accounts.insert(
                dao_impl_addr,
                Account {
                    balance: 0,
                    code_hash: Some(prep_dao.code_hash),
                    ..Default::default()
                },
            );
            batch
                .code
                .insert(prep_proxy.code_hash, prep_proxy.component_bytes.clone());
            batch.accounts.insert(
                dao_addr,
                Account {
                    balance: 0,
                    code_hash: Some(prep_proxy.code_hash),
                    ..Default::default()
                },
            );

            // Stage 1: Lock bare `FortitudeGrantsDAO` implementation (`PROXY-M01` / `FORLICA-009`).
            let pre_lock_roots = self.provider.preview_batch_roots_staged(&mut batch)?;
            let pre_lock_overlay: Arc<dyn StateProvider> =
                Arc::new(fort_state::ChainedStateOverlay::new(
                    self.provider.clone(),
                    vec![(Arc::new(batch.clone()), pre_lock_roots)],
                )?);
            let mut lock_payload = Vec::with_capacity(4 + 28);
            lock_payload.extend_from_slice(&fort_crypto::INIT_SELECTOR);
            lock_payload.extend_from_slice(&[0u8; 28]);
            let lock_ctx = fort_vm::ChainCallContext {
                block_height: 0,
                block_timestamp: genesis_ms,
                tx_hash: fort_crypto::sha3_256(
                    format!("fort:{chain_id}:fip116:dao-impl:lock:v1:").as_bytes(),
                ),
                caller_tag: initial_authority_tag,
                contract_address: dao_impl_addr,
                attached_value_commitment: [0u8; 32],
                disclosed_value: None,
                has_mode_b_deposit: false,
            };
            let lock_res = active_vm
                .execute_contract(
                    prep_dao.code_hash,
                    &prep_dao.component_bytes,
                    lock_ctx,
                    lock_payload,
                    2_000_000,
                    fort_state::StateSnapshot::from_provider(pre_lock_overlay),
                    fort_state::AccessScope::Unrestricted,
                    0,
                )
                .await?;
            match lock_res.status {
                fort_vm::VmStatus::Success(_) => {
                    if let Some(lock_batch) = lock_res.write_batch {
                        batch.merge(lock_batch);
                    }
                }
                other => {
                    anyhow::bail!(
                        "genesis FortitudeGrantsDAO bare-implementation lock failed: {other:?}"
                    );
                }
            }

            // Stage 2: Execute `DaoUpgradeProxy` constructor at `dao_addr` (verifies `proxiableUUID()`,
            // writes `FIP1967_IMPL_SLOT = dao_impl_addr` & `FIP1967_ADMIN_SLOT = dao_addr`, and
            // atomically initializes proxy DAO storage via `delegatecall`).
            let pre_proxy_roots = self.provider.preview_batch_roots_staged(&mut batch)?;
            let pre_proxy_overlay: Arc<dyn StateProvider> =
                Arc::new(fort_state::ChainedStateOverlay::new(
                    self.provider.clone(),
                    vec![(Arc::new(batch.clone()), pre_proxy_roots)],
                )?);
            let mut inner_init = Vec::with_capacity(4 + 8 + 8 + 8 + 2 + 2);
            inner_init.extend_from_slice(&fort_crypto::fip4_selector(
                "initProxyCore(u64,u64,u64,u16,u16)",
            ));
            inner_init.extend_from_slice(&chain_id.to_le_bytes());
            inner_init.extend_from_slice(&voting_period_ms.to_le_bytes());
            inner_init.extend_from_slice(&timelock_ms.to_le_bytes());
            inner_init.extend_from_slice(&1500u16.to_le_bytes());
            inner_init.extend_from_slice(&5500u16.to_le_bytes());

            let mut proxy_ctor = Vec::with_capacity(4 + 32 + 2 + inner_init.len());
            proxy_ctor.extend_from_slice(&fort_crypto::INIT_SELECTOR);
            proxy_ctor.extend_from_slice(dao_impl_addr.as_bytes());
            proxy_ctor.extend_from_slice(&(inner_init.len() as u16).to_le_bytes());
            proxy_ctor.extend_from_slice(&inner_init);

            let proxy_ctx = fort_vm::ChainCallContext {
                block_height: 0,
                block_timestamp: genesis_ms,
                tx_hash: fort_crypto::sha3_256(
                    format!("fort:{chain_id}:fip116:dao:init:v1:").as_bytes(),
                ),
                caller_tag: initial_authority_tag,
                contract_address: dao_addr,
                attached_value_commitment: [0u8; 32],
                disclosed_value: None,
                has_mode_b_deposit: false,
            };
            let proxy_res = active_vm
                .execute_contract(
                    prep_proxy.code_hash,
                    &prep_proxy.component_bytes,
                    proxy_ctx,
                    proxy_ctor,
                    4_000_000,
                    fort_state::StateSnapshot::from_provider(pre_proxy_overlay),
                    fort_state::AccessScope::Unrestricted,
                    0,
                )
                .await?;
            match proxy_res.status {
                fort_vm::VmStatus::Success(_) => {
                    if let Some(proxy_batch) = proxy_res.write_batch {
                        batch.merge(proxy_batch);
                    }
                }
                other => {
                    anyhow::bail!("genesis DaoUpgradeProxy init failed: {other:?}");
                }
            }

            // Stage 2b: Initialize both immutable Grexie beneficiary pools (`500K` Advisory + `1M` Investor)
            // BEFORE snapshotting `allocations_root` so their caps, cliffs, terms, revocability, and
            // admin tags are cryptographically committed inside `GenesisDocument::allocations_root`.
            for (kind, pool_addr, pool_admin, pool_cap, cliff_ms, term_ms, revocable) in
                grexie_pools_spec
            {
                let pre_pool_roots = self.provider.preview_batch_roots_staged(&mut batch)?;
                let pre_pool_overlay: Arc<dyn StateProvider> =
                    Arc::new(fort_state::ChainedStateOverlay::new(
                        self.provider.clone(),
                        vec![(Arc::new(batch.clone()), pre_pool_roots)],
                    )?);
                let mut pool_ctor = Vec::with_capacity(4 + 8 + 40 + 16 + 8 + 8 + 1);
                pool_ctor.extend_from_slice(&fort_crypto::INIT_SELECTOR);
                pool_ctor.extend_from_slice(&chain_id.to_le_bytes());
                let pool_admin_tag40 = fort_crypto::derive_tag40(pool_admin, chain_id, pool_addr);
                pool_ctor.extend_from_slice(&pool_admin_tag40);
                pool_ctor.extend_from_slice(&pool_cap.to_le_bytes());
                pool_ctor.extend_from_slice(&cliff_ms.to_le_bytes());
                pool_ctor.extend_from_slice(&term_ms.to_le_bytes());
                pool_ctor.push(u8::from(revocable));
                let pool_ctx = fort_vm::ChainCallContext {
                    block_height: 0,
                    block_timestamp: genesis_ms,
                    tx_hash: fort_crypto::sha3_256(
                        format!("fort:{chain_id}:fip101:{kind}:init:v1:").as_bytes(),
                    ),
                    caller_tag: pool_admin,
                    contract_address: pool_addr,
                    attached_value_commitment: [0u8; 32],
                    disclosed_value: None,
                    has_mode_b_deposit: false,
                };
                let pool_res = active_vm
                    .execute_contract(
                        prep_pool.code_hash,
                        &prep_pool.component_bytes,
                        pool_ctx,
                        pool_ctor,
                        2_000_000,
                        fort_state::StateSnapshot::from_provider(pre_pool_overlay),
                        fort_state::AccessScope::Unrestricted,
                        0,
                    )
                    .await?;
                match pool_res.status {
                    fort_vm::VmStatus::Success(_) => {
                        if let Some(pool_batch) = pool_res.write_batch {
                            batch.merge(pool_batch);
                        }
                    }
                    other => {
                        anyhow::bail!("genesis GrexieVestingPool ({kind}) init failed: {other:?}");
                    }
                }
            }

            // Stage 2c: Initialize immutable `FIP-119` `FortitudeLiquidityPool` (`500K FORT`)
            // BEFORE snapshotting `allocations_root` so its pinned issuer & cap are committed.
            {
                let pre_liq_roots = self.provider.preview_batch_roots_staged(&mut batch)?;
                let pre_liq_overlay: Arc<dyn StateProvider> =
                    Arc::new(fort_state::ChainedStateOverlay::new(
                        self.provider.clone(),
                        vec![(Arc::new(batch.clone()), pre_liq_roots)],
                    )?);
                let mut liq_ctor = Vec::with_capacity(4 + 8 + 40 + 16);
                liq_ctor.extend_from_slice(&fort_crypto::INIT_SELECTOR);
                liq_ctor.extend_from_slice(&chain_id.to_le_bytes());
                let liq_issuer_tag40 =
                    fort_crypto::derive_tag40(liquidity_issuer_tag, chain_id, liquidity_pool_addr);
                liq_ctor.extend_from_slice(&liq_issuer_tag40);
                liq_ctor.extend_from_slice(&fort_state::vesting::LIQUIDITY_POOL_CAP.to_le_bytes());
                let liq_ctx = fort_vm::ChainCallContext {
                    block_height: 0,
                    block_timestamp: genesis_ms,
                    tx_hash: fort_crypto::sha3_256(
                        format!("fort:{chain_id}:fip119:liquidity:init:v1:").as_bytes(),
                    ),
                    caller_tag: liquidity_issuer_tag,
                    contract_address: liquidity_pool_addr,
                    attached_value_commitment: [0u8; 32],
                    disclosed_value: None,
                    has_mode_b_deposit: false,
                };
                let liq_res = active_vm
                    .execute_contract(
                        prep_liq.code_hash,
                        &prep_liq.component_bytes,
                        liq_ctx,
                        liq_ctor,
                        2_000_000,
                        fort_state::StateSnapshot::from_provider(pre_liq_overlay),
                        fort_state::AccessScope::Unrestricted,
                        0,
                    )
                    .await?;
                match liq_res.status {
                    fort_vm::VmStatus::Success(_) => {
                        if let Some(liq_batch) = liq_res.write_batch {
                            batch.merge(liq_batch);
                        }
                    }
                    other => {
                        anyhow::bail!("genesis FortitudeLiquidityPool init failed: {other:?}");
                    }
                }
            }

            // Canonical pre-`genesisHash`-binding `allocations_root` (`CONSENSUS-006`):
            // commits to all 5 vesting contracts, 3 Grexie pools (40M FORT total), Role 0 genesis note,
            // locked FortitudeGrantsDAO impl, DaoUpgradeProxy, FIP-1967 slots, grantAuthority & params,
            // cleanly breaking any circular dependency with `GenesisDocument::canonical_hash()`.
            let allocations_roots = self.provider.preview_batch_roots_staged(&mut batch)?;
            if let Some(exp_root) = expected_allocations_root.filter(|r| *r != [0u8; 32]) {
                anyhow::ensure!(
                    allocations_roots.state_root == exp_root,
                    "CONSENSUS-006: genesis state_root {} != --genesis-file allocations_root {}",
                    hex::encode(allocations_roots.state_root),
                    hex::encode(exp_root)
                );
            }

            // Stage 3: Bind canonical `self.genesis_hash()` irreversibly across `DaoUpgradeProxy`
            // and both `GrexieVestingPool` contracts atomically in Block 0.
            let pre_bind_overlay: Arc<dyn StateProvider> =
                Arc::new(fort_state::ChainedStateOverlay::new(
                    self.provider.clone(),
                    vec![(Arc::new(batch.clone()), allocations_roots)],
                )?);
            let bind_payload = self.build_dao_genesis_init_payload(chain_id, timelock_ms);
            let bind_ctx = fort_vm::ChainCallContext {
                block_height: 0,
                block_timestamp: genesis_ms,
                tx_hash: fort_crypto::sha3_256(
                    format!("fort:{chain_id}:fip116:dao:bind-genesis:v1:").as_bytes(),
                ),
                caller_tag: initial_authority_tag,
                contract_address: dao_addr,
                attached_value_commitment: [0u8; 32],
                disclosed_value: None,
                has_mode_b_deposit: false,
            };
            let bind_res = active_vm
                .execute_contract(
                    prep_proxy.code_hash,
                    &prep_proxy.component_bytes,
                    bind_ctx,
                    bind_payload,
                    2_000_000,
                    fort_state::StateSnapshot::from_provider(pre_bind_overlay),
                    fort_state::AccessScope::Unrestricted,
                    0,
                )
                .await?;
            match bind_res.status {
                fort_vm::VmStatus::Success(_) => {
                    if let Some(bind_batch) = bind_res.write_batch {
                        batch.merge(bind_batch);
                    }
                }
                other => {
                    anyhow::bail!(
                        "genesis DaoUpgradeProxy initWithGenesis binding failed: {other:?}"
                    );
                }
            }

            let mut pool_bind_payload = Vec::with_capacity(4 + 32);
            pool_bind_payload
                .extend_from_slice(&fort_crypto::fip4_selector("initWithGenesis(bytes32)"));
            pool_bind_payload.extend_from_slice(&self.genesis_hash());
            for (kind, pool_addr, pool_admin, _, _, _, _) in grexie_pools_spec {
                let cur_roots = self.provider.preview_batch_roots_staged(&mut batch)?;
                let pool_bind_overlay: Arc<dyn StateProvider> =
                    Arc::new(fort_state::ChainedStateOverlay::new(
                        self.provider.clone(),
                        vec![(Arc::new(batch.clone()), cur_roots)],
                    )?);
                let pbind_ctx = fort_vm::ChainCallContext {
                    block_height: 0,
                    block_timestamp: genesis_ms,
                    tx_hash: fort_crypto::sha3_256(
                        format!("fort:{chain_id}:fip101:{kind}:bind-genesis:v1:").as_bytes(),
                    ),
                    caller_tag: pool_admin,
                    contract_address: pool_addr,
                    attached_value_commitment: [0u8; 32],
                    disclosed_value: None,
                    has_mode_b_deposit: false,
                };
                let pbind_res = active_vm
                    .execute_contract(
                        prep_pool.code_hash,
                        &prep_pool.component_bytes,
                        pbind_ctx,
                        pool_bind_payload.clone(),
                        2_000_000,
                        fort_state::StateSnapshot::from_provider(pool_bind_overlay),
                        fort_state::AccessScope::Unrestricted,
                        0,
                    )
                    .await?;
                match pbind_res.status {
                    fort_vm::VmStatus::Success(_) => {
                        if let Some(pbind_batch) = pbind_res.write_batch {
                            batch.merge(pbind_batch);
                        }
                    }
                    other => {
                        anyhow::bail!(
                            "genesis GrexieVestingPool ({kind}) initWithGenesis failed: {other:?}"
                        );
                    }
                }
            }

            // Stage 3b: Bind canonical `self.genesis_hash()` irreversibly in `FortitudeLiquidityPool`.
            {
                let cur_roots = self.provider.preview_batch_roots_staged(&mut batch)?;
                let liq_bind_overlay: Arc<dyn StateProvider> =
                    Arc::new(fort_state::ChainedStateOverlay::new(
                        self.provider.clone(),
                        vec![(Arc::new(batch.clone()), cur_roots)],
                    )?);
                let lbind_ctx = fort_vm::ChainCallContext {
                    block_height: 0,
                    block_timestamp: genesis_ms,
                    tx_hash: fort_crypto::sha3_256(
                        format!("fort:{chain_id}:fip119:liquidity:bind-genesis:v1:").as_bytes(),
                    ),
                    caller_tag: liquidity_issuer_tag,
                    contract_address: liquidity_pool_addr,
                    attached_value_commitment: [0u8; 32],
                    disclosed_value: None,
                    has_mode_b_deposit: false,
                };
                let lbind_res = active_vm
                    .execute_contract(
                        prep_liq.code_hash,
                        &prep_liq.component_bytes,
                        lbind_ctx,
                        pool_bind_payload,
                        2_000_000,
                        fort_state::StateSnapshot::from_provider(liq_bind_overlay),
                        fort_state::AccessScope::Unrestricted,
                        0,
                    )
                    .await?;
                match lbind_res.status {
                    fort_vm::VmStatus::Success(_) => {
                        if let Some(lbind_batch) = lbind_res.write_batch {
                            batch.merge(lbind_batch);
                        }
                    }
                    other => {
                        anyhow::bail!(
                            "genesis FortitudeLiquidityPool initWithGenesis failed: {other:?}"
                        );
                    }
                }
            }

            let final_roots = self.provider.commit_batch(batch)?;
            self.history.write().unwrap().cached_checkpoint = None;
            return Ok((dao_addr, vesting_addrs, allocations_roots, final_roots));
        }

        // Legacy Protocol V16 path (Maranaia historical replay compatibility ONLY):
        // Hard-block Mainnet (4134) from EVER installing the raw non-proxy V16 DAO!
        anyhow::ensure!(
            chain_id != fort_state::treasury::MAINNET_CHAIN_ID,
            "Mainnet (chain_id=4134) strictly requires Protocol V17+ DaoUpgradeProxy genesis; legacy V16 raw-DAO path is forbidden"
        );
        batch
            .code
            .insert(prep_dao.code_hash, prep_dao.component_bytes.clone());
        batch.accounts.insert(
            dao_addr,
            Account {
                balance: 0,
                code_hash: Some(prep_dao.code_hash),
                ..Default::default()
            },
        );
        let pre_init_roots = self.provider.preview_batch_roots_staged(&mut batch)?;
        let pre_init_overlay: Arc<dyn StateProvider> =
            Arc::new(fort_state::ChainedStateOverlay::new(
                self.provider.clone(),
                vec![(Arc::new(batch.clone()), pre_init_roots)],
            )?);
        let init_payload = self.build_dao_genesis_init_payload(chain_id, timelock_ms);
        let init_ctx = fort_vm::ChainCallContext {
            block_height: 0,
            block_timestamp: genesis_ms,
            tx_hash: fort_crypto::sha3_256(
                format!("fort:{chain_id}:fip116:dao:init:v1:").as_bytes(),
            ),
            caller_tag: initial_authority_tag,
            contract_address: dao_addr,
            attached_value_commitment: [0u8; 32],
            disclosed_value: None,
            has_mode_b_deposit: false,
        };
        let snap = fort_state::StateSnapshot::from_provider(pre_init_overlay);
        let init_res = active_vm
            .execute_contract(
                prep_dao.code_hash,
                &prep_dao.component_bytes,
                init_ctx,
                init_payload,
                2_000_000,
                snap,
                fort_state::AccessScope::Unrestricted,
                0,
            )
            .await?;
        match init_res.status {
            fort_vm::VmStatus::Success(_) => {
                if let Some(init_batch) = init_res.write_batch {
                    batch.merge(init_batch);
                }
            }
            other => {
                anyhow::bail!("genesis FortitudeGrantsDAO init failed: {other:?}");
            }
        }
        for (kind, pool_addr, pool_admin, pool_cap, cliff_ms, term_ms, revocable) in
            grexie_pools_spec
        {
            let cur_roots = self.provider.preview_batch_roots_staged(&mut batch)?;
            let pool_overlay: Arc<dyn StateProvider> =
                Arc::new(fort_state::ChainedStateOverlay::new(
                    self.provider.clone(),
                    vec![(Arc::new(batch.clone()), cur_roots)],
                )?);
            let mut pool_ctor = Vec::with_capacity(4 + 8 + 40 + 16 + 8 + 8 + 1);
            pool_ctor.extend_from_slice(&fort_crypto::INIT_SELECTOR);
            pool_ctor.extend_from_slice(&chain_id.to_le_bytes());
            let pool_admin_tag40 = fort_crypto::derive_tag40(pool_admin, chain_id, pool_addr);
            pool_ctor.extend_from_slice(&pool_admin_tag40);
            pool_ctor.extend_from_slice(&pool_cap.to_le_bytes());
            pool_ctor.extend_from_slice(&cliff_ms.to_le_bytes());
            pool_ctor.extend_from_slice(&term_ms.to_le_bytes());
            pool_ctor.push(u8::from(revocable));
            let pool_res = active_vm
                .execute_contract(
                    prep_pool.code_hash,
                    &prep_pool.component_bytes,
                    fort_vm::ChainCallContext {
                        block_height: 0,
                        block_timestamp: genesis_ms,
                        tx_hash: fort_crypto::sha3_256(
                            format!("fort:{chain_id}:fip101:{kind}:init:v1:").as_bytes(),
                        ),
                        caller_tag: pool_admin,
                        contract_address: pool_addr,
                        attached_value_commitment: [0u8; 32],
                        disclosed_value: None,
                        has_mode_b_deposit: false,
                    },
                    pool_ctor,
                    2_000_000,
                    fort_state::StateSnapshot::from_provider(pool_overlay),
                    fort_state::AccessScope::Unrestricted,
                    0,
                )
                .await?;
            match pool_res.status {
                fort_vm::VmStatus::Success(_) => {
                    if let Some(pb) = pool_res.write_batch {
                        batch.merge(pb);
                    }
                }
                other => anyhow::bail!("genesis GrexieVestingPool ({kind}) init failed: {other:?}"),
            }
        }
        {
            let cur_roots = self.provider.preview_batch_roots_staged(&mut batch)?;
            let liq_overlay: Arc<dyn StateProvider> =
                Arc::new(fort_state::ChainedStateOverlay::new(
                    self.provider.clone(),
                    vec![(Arc::new(batch.clone()), cur_roots)],
                )?);
            let mut liq_ctor = Vec::with_capacity(4 + 8 + 40 + 16);
            liq_ctor.extend_from_slice(&fort_crypto::INIT_SELECTOR);
            liq_ctor.extend_from_slice(&chain_id.to_le_bytes());
            let liq_issuer_tag40 =
                fort_crypto::derive_tag40(liquidity_issuer_tag, chain_id, liquidity_pool_addr);
            liq_ctor.extend_from_slice(&liq_issuer_tag40);
            liq_ctor.extend_from_slice(&fort_state::vesting::LIQUIDITY_POOL_CAP.to_le_bytes());
            let liq_res = active_vm
                .execute_contract(
                    prep_liq.code_hash,
                    &prep_liq.component_bytes,
                    fort_vm::ChainCallContext {
                        block_height: 0,
                        block_timestamp: genesis_ms,
                        tx_hash: fort_crypto::sha3_256(
                            format!("fort:{chain_id}:fip119:liquidity:init:v1:").as_bytes(),
                        ),
                        caller_tag: liquidity_issuer_tag,
                        contract_address: liquidity_pool_addr,
                        attached_value_commitment: [0u8; 32],
                        disclosed_value: None,
                        has_mode_b_deposit: false,
                    },
                    liq_ctor,
                    2_000_000,
                    fort_state::StateSnapshot::from_provider(liq_overlay),
                    fort_state::AccessScope::Unrestricted,
                    0,
                )
                .await?;
            match liq_res.status {
                fort_vm::VmStatus::Success(_) => {
                    if let Some(lb) = liq_res.write_batch {
                        batch.merge(lb);
                    }
                }
                other => anyhow::bail!("genesis FortitudeLiquidityPool init failed: {other:?}"),
            }
        }
        let final_roots = self.provider.commit_batch(batch)?;
        if let Some(exp_root) = expected_allocations_root.filter(|r| *r != [0u8; 32]) {
            anyhow::ensure!(
                final_roots.state_root == exp_root,
                "CONSENSUS-006: genesis state_root {} != --genesis-file allocations_root {}",
                hex::encode(final_roots.state_root),
                hex::encode(exp_root)
            );
        }
        self.history.write().unwrap().cached_checkpoint = None;
        Ok((dao_addr, vesting_addrs, final_roots, final_roots))
    }

    fn build_dao_genesis_init_payload(&self, chain_id: u64, timelock_ms: u64) -> Vec<u8> {
        let voting_period_ms = 7 * 86_400_000u64;
        if self.active_protocol_params(0).enable_v17_hardening() {
            let mut payload = Vec::with_capacity(4 + 8 + 32 + 8 + 8 + 2 + 2);
            payload.extend_from_slice(&fort_crypto::fip4_selector(
                "initWithGenesis(u64,bytes32,u64,u64,u16,u16)",
            ));
            payload.extend_from_slice(&chain_id.to_le_bytes());
            payload.extend_from_slice(&self.genesis_hash());
            payload.extend_from_slice(&voting_period_ms.to_le_bytes());
            payload.extend_from_slice(&timelock_ms.to_le_bytes());
            payload.extend_from_slice(&1500u16.to_le_bytes());
            payload.extend_from_slice(&5500u16.to_le_bytes());
            payload
        } else {
            let mut payload = Vec::with_capacity(4 + 8 + 8 + 8 + 2 + 2);
            payload.extend_from_slice(&fort_crypto::INIT_SELECTOR);
            payload.extend_from_slice(&chain_id.to_le_bytes());
            payload.extend_from_slice(&voting_period_ms.to_le_bytes());
            payload.extend_from_slice(&timelock_ms.to_le_bytes());
            payload.extend_from_slice(&1500u16.to_le_bytes());
            payload.extend_from_slice(&5500u16.to_le_bytes());
            payload
        }
    }

    /// Deterministically derives the `index`-th bulk genesis shielded account `(ShieldedNote, master_seed, commitment)`
    /// for high-scale stress/chaos testnets (e.g. 250,000 individual accounts × 10 FORT).
    pub fn derive_bulk_genesis_account(
        chain_id: u64,
        bulk_seed: &[u8; 32],
        index: u32,
        amount: u128,
    ) -> (ShieldedNote, [u8; 32], [u8; 32]) {
        let mut m_in = Vec::with_capacity(72);
        m_in.extend_from_slice(b"fort:genesis:bulk:acct:v1:");
        m_in.extend_from_slice(&chain_id.to_le_bytes());
        m_in.extend_from_slice(bulk_seed);
        m_in.extend_from_slice(&index.to_le_bytes());
        let master_seed = fort_crypto::sha3_256(&m_in);
        let spend_key_bytes = fort_crypto::shake256_xof(&master_seed, 32);
        let spend_key: [u8; 32] = spend_key_bytes.try_into().unwrap();
        let owner_spend_pk = fort_crypto::derive_spend_pk(&spend_key);

        let mut b_in = Vec::with_capacity(72);
        b_in.extend_from_slice(b"fort:genesis:bulk:blind:v1:");
        b_in.extend_from_slice(&chain_id.to_le_bytes());
        b_in.extend_from_slice(bulk_seed);
        b_in.extend_from_slice(&index.to_le_bytes());
        let blinding = fort_crypto::sha3_256(&b_in);

        let shared_secret = [0u8; 32];
        let stealth_pk_hash =
            fort_crypto::derive_stealth_pk_hash(&owner_spend_pk, &shared_secret, &blinding);
        let note = ShieldedNote {
            value: amount,
            stealth_pk_hash,
            asset_id: NATIVE_FORT_ASSET_ID,
            blinding,
            memo: Vec::new(),
            shared_secret,
        };
        let cm = note.commitment();
        (note, master_seed, cm)
    }

    /// Deterministically seeds `count` individual shielded genesis accounts (each with `amount_per_account`
    /// atomic FORT) in a SINGLE atomic `StateWriteBatch` using Rayon parallel derivation + `append_bulk`.
    /// Strictly forbidden on Mainnet `Chain 4134` or after height `0` (`MONETARY-006` / `MONETARY-011`).
    pub fn seed_genesis_bulk_shielded_accounts(
        &self,
        count: u32,
        amount_per_account: u128,
        bulk_seed: [u8; 32],
    ) -> Result<StateRoots> {
        use rayon::prelude::*;
        let chain_id = self.config.chain_id;
        fort_state::ensure_genesis_liquid_mint_allowed(chain_id)?;
        ensure!(
            self.latest_height() == 0,
            "bulk genesis seeding is only permitted at height 0"
        );
        let total_minted = u128::from(count)
            .checked_mul(amount_per_account)
            .ok_or_else(|| anyhow!("bulk genesis liquid mint overflow"))?;
        let entries: Vec<([u8; 32], EncryptedNote)> = (0..count)
            .into_par_iter()
            .map(|i| {
                let (_note, _seed, cm) =
                    Self::derive_bulk_genesis_account(chain_id, &bulk_seed, i, amount_per_account);
                let enc = EncryptedNote {
                    kem_alg: fort_crypto::KEM_ALG_ML_KEM_1024,
                    kem_ciphertext: Vec::new(),
                    ephemeral_tag: [cm[0], cm[1], cm[2], cm[3]],
                    ciphertext: Vec::new(),
                    mac: cm,
                };
                (cm, enc)
            })
            .collect();
        let mut batch = StateWriteBatch::default();
        batch.new_notes = entries;
        let mut supply_ext = self.provider.get_supply_ext().unwrap_or_default();
        supply_ext.testnet_genesis_liquid = supply_ext
            .testnet_genesis_liquid
            .checked_add(total_minted)
            .ok_or_else(|| anyhow!("testnet_genesis_liquid overflow"))?;
        batch.supply_ext = Some(supply_ext);
        let roots = self.provider.commit_batch(batch)?;
        self.history.write().unwrap().cached_checkpoint = None;
        Ok(roots)
    }

    /// Credits a genesis transparent account (local devnet/testnet genesis only — strictly forbidden
    /// on Mainnet `Chain 4134` or after height `0` per `MONETARY-006`).
    pub fn credit_genesis_account(&self, addr: Address, amount: u128) -> Result<StateRoots> {
        fort_state::ensure_genesis_liquid_mint_allowed(self.config.chain_id)?;
        ensure!(
            self.latest_height() == 0,
            "credit_genesis_account is only permitted at height 0"
        );
        let mut acct = self.provider.get_account(&addr)?.unwrap_or_default();
        acct.balance = acct.balance.saturating_add(amount);
        let mut batch = StateWriteBatch::default();
        batch.accounts.insert(addr, acct);
        let mut supply_ext = self.provider.get_supply_ext().unwrap_or_default();
        supply_ext.testnet_genesis_liquid = supply_ext
            .testnet_genesis_liquid
            .checked_add(amount)
            .ok_or_else(|| anyhow!("testnet_genesis_liquid overflow"))?;
        batch.supply_ext = Some(supply_ext);
        let roots = self.provider.commit_batch(batch)?;
        self.history.write().unwrap().cached_checkpoint = None;
        Ok(roots)
    }

    /// Full admission pre-validation shared identically by `submit_tx`, RPC relay (`rpc.rs`),
    /// and consensus sync relay (`sync.rs`) (`[NODE-H02]`, `[NODE-H03]`, `[NODE-M04]`).
    /// Returns exact serialized wire byte size on success.
    pub fn validate_tx_for_admission(&self, tx: &TxEnvelope) -> Result<usize> {
        if tx.body.chain_id != self.config.chain_id {
            return Err(anyhow!(
                "wrong chain_id {}, expected {}",
                tx.body.chain_id,
                self.config.chain_id
            ));
        }
        let next_height = self.latest_height() + 1;
        let active_params = self.active_protocol_params(next_height);
        // Hard network-level shielded-only gate (`[P0-14]`): reject ALL non-anonymous transactions
        // and any positive `disclosed_value` immediately at admission BEFORE entering the mempool!
        if active_params.shielded_only {
            match &tx.body.kind {
                TxKind::Public(_) => {
                    return Err(anyhow!(
                        "non-anonymous public transactions are disabled at protocol v5+ (P0-14)"
                    ));
                }
                TxKind::Shielded(s) if s.disclosed_value.unwrap_or(0) > 0 => {
                    if !active_params.allow_fip115_custody {
                        return Err(anyhow!(
                            "positive disclosed_value on shielded transactions is prohibited at protocol v5+ (P0-14)"
                        ));
                    }
                    let target = s.target_contract.ok_or_else(|| {
                        anyhow!("FIP-115 positive attached_value requires deployed target_contract")
                    })?;
                    if s.deploy_salt.is_some() || target == Address::ZERO {
                        return Err(anyhow!(
                            "FIP-115 positive attached_value is forbidden on deploy or zero address"
                        ));
                    }
                    if fort_state::is_fip101_vesting_contract(&target) {
                        return Err(anyhow!(
                            "FIP-101 vesting contracts are forbidden as FIP-115 custody targets"
                        ));
                    }
                    if fort_state::is_fip103_sponsor_registry(&target) {
                        if !active_params.allow_fee_sponsorship {
                            return Err(anyhow!(
                                "FIP-103 sponsor registry is disabled at protocol v{}",
                                active_params.protocol_version
                            ));
                        }
                        if s.fee_sponsor.is_some() {
                            return Err(anyhow!(
                                "FIP-103 sponsor budget funding cannot itself be gas-sponsored"
                            ));
                        }
                        if s.has_mode_b_deposit {
                            return Err(anyhow!(
                                "FIP-103 sponsor budget funding requires disclosed_value (not Mode B)"
                            ));
                        }
                        if s.payload.starts_with(fort_state::FIP103_SPONSOR_RECLAIM_MAGIC) {
                            return Err(anyhow!(
                                "MONETARY-008: FORT103R reclaim must not attach value"
                            ));
                        }
                        fort_state::parse_fip103_sponsor_fund_payload_v2(&s.payload)
                            .map_err(|e| anyhow!("{e}"))?;
                    } else {
                        let has_code = self
                            .provider
                            .get_account(&target)?
                            .and_then(|a| a.code_hash)
                            .is_some();
                        if !has_code {
                            return Err(anyhow!(
                                "FIP-115 target_contract {} has no deployed code",
                                target.to_bech32m()
                            ));
                        }
                    }
                }
                TxKind::Shielded(_) => {}
                TxKind::System(_) => {
                    if !active_params.allow_storage_consensus {
                        return Err(anyhow!(
                            "TxKind::System is disabled before Protocol V13 activation"
                        ));
                    }
                }
            }
        } else if matches!(tx.body.kind, TxKind::System(_)) && !active_params.allow_storage_consensus {
            return Err(anyhow!(
                "TxKind::System is disabled before Protocol V13 activation"
            ));
        }
        active_params.check_deployment(&tx.body.kind)?;
        let gas_cap = active_params.max_tx_gas.min(MAX_TX_GAS);
        if tx.body.gas_limit == 0 || tx.body.gas_limit > gas_cap {
            return Err(anyhow!(
                "gas_limit {} out of bounds (1..={gas_cap})",
                tx.body.gas_limit
            ));
        }
        // Measure exact serialized JSON wire bytes for the 32 MiB mempool cap (`[P1-13]`)!
        let exact_wire_bytes = serde_json::to_vec(tx)
            .map(|v| v.len())
            .unwrap_or_else(|_| tx.estimated_size_bytes());
        let is_porep_tx = matches!(&tx.body.kind, TxKind::System(sys) if sys.action.is_porep());
        let (max_binary_bytes, max_json_bytes) = if is_porep_tx {
            (
                crate::types::MAX_POREP_TX_SERIALIZED_BYTES,
                crate::types::MAX_POREP_TX_JSON_BYTES,
            )
        } else if active_params.enable_fip114_level2() {
            (MAX_TX_SERIALIZED_BYTES, crate::types::MAX_TX_JSON_BYTES_V9)
        } else {
            (MAX_TX_SERIALIZED_BYTES, MAX_TX_SERIALIZED_BYTES)
        };
        if tx.estimated_size_bytes() > max_binary_bytes || exact_wire_bytes > max_json_bytes {
            return Err(anyhow!(
                "transaction serialized size {exact_wire_bytes} (binary {}) exceeds cap ({max_json_bytes} JSON / {max_binary_bytes} binary)",
                tx.estimated_size_bytes()
            ));
        }

        let allow_shielded = self.config.allow_shielded;
        match &tx.body.kind {
            TxKind::System(sys) => {
                if tx.body.gas_price != 0 {
                    return Err(anyhow!("TxKind::System must have gas_price == 0"));
                }
                if let Some(gh) = sys.genesis_hash {
                    if gh != self.config.genesis_hash {
                        return Err(anyhow!(
                            "CONSENSUS-006: TxKind::System genesis_hash mismatch"
                        ));
                    }
                } else if active_params.protocol_version
                    >= crate::upgrade::PROTOCOL_VERSION_V16_089
                {
                    return Err(anyhow!(
                        "CONSENSUS-006: Protocol V16+ requires TxKind::System genesis_hash binding"
                    ));
                }
                let sender_pk = match &tx.witness {
                    crate::types::TxWitness::PqSig {
                        sig_alg,
                        pubkey,
                        signature,
                    } => {
                        if *sig_alg != fort_crypto::SigAlg::MlDsa65 {
                            return Err(anyhow!("TxKind::System requires ML-DSA-65 signature"));
                        }
                        if Address::from_pubkey(pubkey) != sys.sender {
                            return Err(anyhow!(
                                "TxKind::System sender does not match ML-DSA-65 pubkey"
                            ));
                        }
                        if !fort_crypto::verify_signature(
                            *sig_alg,
                            pubkey,
                            &tx.body.tx_hash(),
                            signature,
                        ) {
                            return Err(anyhow!("invalid ML-DSA-65 signature on TxKind::System"));
                        }
                        pubkey.as_slice()
                    }
                    _ => return Err(anyhow!("TxKind::System requires PqSig witness")),
                };
                // NETWORK-001: Reject invalid, replayed, rate-limited, or unauthorized SystemTx
                // BEFORE mempool admission so zero-fee spam can never fill mempool slots!
                let next_h = self.latest_height().saturating_add(1);
                let bpe = crate::epoch::EpochConfig {
                    chain_id: self.config.chain_id,
                    ..Default::default()
                }
                .blocks_per_epoch
                .max(1);
                let cur_epoch = crate::scheduler::current_consensus_epoch(
                    self.provider.clone(),
                    self.config.chain_id,
                    next_h,
                    bpe,
                );
                if sys.epoch != cur_epoch {
                    return Err(anyhow!(
                        "NETWORK-001: TxKind::System epoch {} != active epoch {cur_epoch}",
                        sys.epoch
                    ));
                }
                let reg = crate::scheduler::system_tx_registry_address();
                let mut seq_key = Vec::with_capacity(36);
                seq_key.extend_from_slice(b"seq:");
                seq_key.extend_from_slice(sys.sender.as_bytes());
                let prev_seq = self
                    .provider
                    .get_storage(&reg, &seq_key)?
                    .and_then(|v| v.try_into().ok().map(u64::from_le_bytes))
                    .unwrap_or(0);
                if sys.seq <= prev_seq {
                    return Err(anyhow!(
                        "NETWORK-001: TxKind::System seq {} <= committed seq {prev_seq}",
                        sys.seq
                    ));
                }
                let mut epoch_cnt_key = Vec::with_capacity(44);
                epoch_cnt_key.extend_from_slice(b"cnt:");
                epoch_cnt_key.extend_from_slice(sys.sender.as_bytes());
                epoch_cnt_key.extend_from_slice(&sys.epoch.to_le_bytes());
                let epoch_cnt = self
                    .provider
                    .get_storage(&reg, &epoch_cnt_key)?
                    .and_then(|v| v.try_into().ok().map(u64::from_le_bytes))
                    .unwrap_or(0);
                if epoch_cnt >= crate::scheduler::MAX_SYSTEM_TXS_PER_EPOCH_PER_SENDER {
                    return Err(anyhow!(
                        "NETWORK-001: TxKind::System per-epoch sender quota exceeded"
                    ));
                }
                let epoch_eng = crate::epoch::EpochEngine::new(
                    self.provider.clone(),
                    crate::epoch::EpochConfig {
                        chain_id: self.config.chain_id,
                        ..Default::default()
                    },
                );
                let epoch_st = epoch_eng.load_state().unwrap_or_default();
                let sender_registered = epoch_st
                    .providers
                    .values()
                    .any(|p| p.address == sys.sender && !p.equivocated);
                let sender_in_committee = self.active_committee().contains(&sys.sender);
                let is_self_auth = matches!(
                    sys.action,
                    crate::types::SystemTxAction::RegisterValidator { .. }
                        | crate::types::SystemTxAction::RegisterProverPayoutAddress { .. }
                        | crate::types::SystemTxAction::ClaimProverEscrow { .. }
                );
                if !is_self_auth && !sender_registered && !sender_in_committee {
                    return Err(anyhow!(
                        "NETWORK-001: TxKind::System sender is not a registered non-equivocated validator/provider"
                    ));
                }
                if matches!(
                    sys.action,
                    crate::types::SystemTxAction::RegisterValidator { .. }
                ) && !sender_registered
                    && !sender_in_committee
                {
                    let mut reg_cnt_key = Vec::with_capacity(16);
                    reg_cnt_key.extend_from_slice(b"reg_cnt:");
                    reg_cnt_key.extend_from_slice(&cur_epoch.to_le_bytes());
                    let prev_reg_cnt = self
                        .provider
                        .get_storage(&reg, &reg_cnt_key)?
                        .and_then(|v| v.try_into().ok().map(u64::from_le_bytes))
                        .unwrap_or(0);
                    if prev_reg_cnt >= crate::scheduler::MAX_NEW_PROVIDERS_PER_EPOCH {
                        return Err(anyhow!(
                            "NETWORK-001: per-epoch RegisterValidator admission limit reached"
                        ));
                    }
                }
                if let crate::types::SystemTxAction::RegisterProverPayoutAddress {
                    prover_payout,
                    ..
                } = &sys.action
                {
                    let derived_pid = crate::porep::derive_provider_id(sender_pk);
                    if *prover_payout != derived_pid && *prover_payout != sys.sender.0 {
                        return Err(anyhow!(
                            "MONETARY-004: RegisterProverPayoutAddress must be signed by the prover owning prover_payout"
                        ));
                    }
                    let prover_eng =
                        crate::prover_network::ProverNetworkEngine::new(self.provider.clone());
                    let already_reg = prover_eng
                        .get_prover_payout_address(prover_payout)
                        .ok()
                        .flatten()
                        .is_some();
                    if !already_reg && !sender_registered && !sender_in_committee {
                        let mut pkey = Vec::with_capacity(24);
                        pkey.extend_from_slice(b"prover_reg_cnt:");
                        pkey.extend_from_slice(&cur_epoch.to_le_bytes());
                        let prev_cnt = self
                            .provider
                            .get_storage(&reg, &pkey)?
                            .and_then(|v| v.try_into().ok().map(u64::from_le_bytes))
                            .unwrap_or(0);
                        if prev_cnt >= crate::scheduler::MAX_NEW_PROVIDERS_PER_EPOCH {
                            return Err(anyhow!(
                                "NETWORK-001: per-epoch RegisterProverPayoutAddress admission limit reached"
                            ));
                        }
                    }
                }
            }
            TxKind::Public(p) => {
                let base_fee = self.base_fee_for(p.to);
                if tx.body.gas_price < base_fee {
                    return Err(anyhow!(
                        "public tx gas_price {} below local base_fee {}",
                        tx.body.gas_price,
                        base_fee
                    ));
                }
            }
            TxKind::Shielded(s) => {
                if s.target_contract == Some(Address::ZERO) {
                    return Err(anyhow!(
                        "shielded target_contract cannot be Address::ZERO (NODE-H03)"
                    ));
                }
                if let Some(target_addr) = s.target_contract {
                    if fort_state::is_fip103_sponsor_registry(&target_addr) {
                        if !active_params.allow_fee_sponsorship {
                            return Err(anyhow!(
                                "FIP-103 sponsor registry is disabled at protocol v{}",
                                active_params.protocol_version
                            ));
                        }
                        if s.fee_sponsor.is_some() {
                            return Err(anyhow!(
                                "FIP-103 sponsor budget funding cannot itself be gas-sponsored"
                            ));
                        }
                        if s.payload.starts_with(fort_state::FIP103_SPONSOR_RECLAIM_MAGIC) {
                            if s.disclosed_value.unwrap_or(0) != 0 || s.has_mode_b_deposit {
                                return Err(anyhow!(
                                    "FIP-103 sponsor reclamation cannot attach disclosed_value or Mode B deposit"
                                ));
                            }
                            fort_state::parse_fip103_sponsor_reclaim_payload(&s.payload)
                                .map_err(|e| anyhow!("{e}"))?;
                        } else {
                            if s.disclosed_value.unwrap_or(0) == 0 || s.has_mode_b_deposit {
                                return Err(anyhow!(
                                    "FIP-103 sponsor budget funding requires positive disclosed_value"
                                ));
                            }
                            fort_state::parse_fip103_sponsor_fund_payload_v2(&s.payload)
                                .map_err(|e| anyhow!("{e}"))?;
                        }
                    }
                    if active_params.allow_clone_and_creator_init {
                        let is_init_opcode =
                            s.payload.len() >= 4 && s.payload[..4] == fort_crypto::INIT_SELECTOR;
                        let (sys_addr, sys_key) = fort_state::pending_creator_init_key(&target_addr);
                        let pending = self.provider.get_storage(&sys_addr, &sys_key)?;
                        if is_init_opcode {
                            match pending {
                                Some(ref expected)
                                    if s.caller_tag.as_slice() == expected.as_slice() => {}
                                Some(_) => {
                                    return Err(anyhow!(
                                        "init (0x00000000) restricted to contract creator"
                                    ));
                                }
                                None => {
                                    return Err(anyhow!(
                                        "init (0x00000000) blocked: contract is not awaiting creator initialization"
                                    ));
                                }
                            }
                        } else if pending.is_some() {
                            return Err(anyhow!("contract awaiting creator init (0x00000000)"));
                        }
                    }
                }
                let is_zero_note_sponsored = s.fee_sponsor.is_some()
                    && s.nullifiers.is_empty()
                    && s.output_commitments.is_empty();
                let is_mode_a = is_zero_note_sponsored && s.caller_tag == [0u8; 32];
                let is_mode_b0 = is_zero_note_sponsored && s.caller_tag != [0u8; 32];
                if is_mode_a {
                    // `[ZK-01 / VM-AUD-01]` Mode A zero-note sponsored call has no user STARK proof,
                    // so `caller_tag` MUST be zero and it MUST NOT invoke creator-only `init` (`0x00000000`)!
                    if s.payload.len() >= 4 && s.payload[..4] == fort_crypto::INIT_SELECTOR {
                        return Err(anyhow!(
                            "FIP-103 Mode A zero-note sponsored call cannot invoke creator init (0x00000000)"
                        ));
                    }
                } else if is_mode_b0 {
                    // Mode B0 zero-note authenticated `caller_tag` call carries a real 256-row KoalaBear
                    // FRI STARK (`version: 4`), proving `caller_tag` ownership without spending notes.
                    if !s.encrypted_notes.is_empty() {
                        return Err(anyhow!(
                            "FIP-103 Mode B0 zero-note sponsored call cannot include encrypted_notes"
                        ));
                    }
                    if s.disclosed_value.is_some()
                        || s.has_mode_b_deposit
                        || s.attached_value_commitment != [0u8; 32]
                    {
                        return Err(anyhow!(
                            "FIP-103 Mode B0 zero-note sponsored call cannot attach native value"
                        ));
                    }
                }
                // `[NEG-M1]` Reject zero `gas_price` on shielded tx RPC/mempool admission (while preserving
                // deterministic replay of historical Chain 4314 blocks in `validate_block_proposal`).
                if tx.body.gas_price == 0 {
                    return Err(anyhow!(
                        "shielded tx gas_price must be non-zero"
                    ));
                }
                let (base_fee, hotspot_bps) = {
                    let fm = self.fee_market.read().unwrap();
                    (
                        fm.base_fee_for(s.target_contract),
                        fm.hotspot_multiplier_bps(s.target_contract),
                    )
                };
                let pq_cost = if is_mode_a {
                    self.vm.pq_fuel().ml_dsa_65_verify
                } else if s.fee_sponsor.is_some() {
                    self.vm
                        .pq_fuel()
                        .shielded_proof_verify
                        .saturating_add(self.vm.pq_fuel().ml_dsa_65_verify)
                } else {
                    self.vm.pq_fuel().shielded_proof_verify
                };
                if let Some(ref sp) = s.fee_sponsor {
                    if !active_params.allow_fee_sponsorship {
                        return Err(anyhow!(
                            "FIP-103 fee sponsorship is inactive at protocol v{}",
                            active_params.protocol_version
                        ));
                    }
                    if sp.sig_alg != fort_crypto::SigAlg::MlDsa65 {
                        return Err(anyhow!(
                            "FIP-103 sponsor authorization must use ML-DSA-65"
                        ));
                    }
                    let min_fee_needed = required_shielded_base_fee_with_hotspot_for_protocol(
                        active_params.protocol_version,
                        active_params.fixed_resource_fees,
                        base_fee,
                        hotspot_bps,
                        tx.body.gas_limit,
                        pq_cost,
                        s,
                    )?;
                    if sp.max_sponsored_fee < min_fee_needed {
                        return Err(anyhow!(
                            "FIP-103 max_sponsored_fee {} below base fee floor {}",
                            sp.max_sponsored_fee,
                            min_fee_needed
                        ));
                    }
                    let cur_h = self.latest_height();
                    if sp.expiry_height <= cur_h || sp.expiry_height > cur_h.saturating_add(64) {
                        return Err(anyhow!(
                            "FIP-103 sponsor expiry_height {} outside ({cur_h}, {}]",
                            sp.expiry_height,
                            cur_h.saturating_add(64)
                        ));
                    }
                    if self.provider.has_sponsor_nonce(&sp.sponsor_id, sp.sponsor_nonce)? {
                        return Err(anyhow!("FIP-103 sponsor nonce already consumed"));
                    }
                    let budget = self
                        .provider
                        .get_sponsor_budget(&sp.sponsor_id)?
                        .ok_or_else(|| anyhow!("FIP-103 unknown sponsor_id"))?;
                    // `DAO-001` / `MONETARY-008`: Enforce persisted `SponsorBudgetMeta` expiry and
                    // `target_contract` scoping right at mempool admission!
                    if let Some(meta) = self.provider.get_sponsor_budget_meta(&sp.sponsor_id)? {
                        let ref_ts = self
                            .history
                            .read()
                            .unwrap()
                            .last_timestamp_ms
                            .unwrap_or_else(|| {
                                SystemTime::now()
                                    .duration_since(UNIX_EPOCH)
                                    .unwrap_or_default()
                                    .as_millis() as u64
                            });
                        if meta.is_expired(ref_ts) {
                            return Err(anyhow!("FIP-103 sponsor budget has expired"));
                        }
                        if let Some(scoped_target) = meta.target_contract {
                            if s.target_contract != Some(scoped_target) {
                                return Err(anyhow!(
                                    "FIP-103 sponsor budget is scoped to target_contract {}",
                                    scoped_target.to_bech32m()
                                ));
                            }
                        }
                    }
                    if sp.max_sponsored_fee > budget.max_fee_per_tx {
                        return Err(anyhow!(
                            "FIP-103 max_sponsored_fee {} exceeds sponsor cap {}",
                            sp.max_sponsored_fee,
                            budget.max_fee_per_tx
                        ));
                    }
                    if sp.max_sponsored_fee > budget.remaining_budget {
                        return Err(anyhow!("FIP-103 insufficient sponsor remaining budget"));
                    }
                    let epoch_blocks = self.config.sponsor_epoch_blocks.max(1);
                    let cur_epoch = cur_h.saturating_add(1) / epoch_blocks;
                    let last_epoch = self.provider.get_sponsor_epoch(&sp.sponsor_id)?;
                    let eff_spent =
                        crate::scheduler::effective_sponsor_epoch_spent(&budget, last_epoch, cur_epoch);
                    if eff_spent.saturating_add(sp.max_sponsored_fee) > budget.max_spend_per_epoch {
                        return Err(anyhow!("FIP-103 sponsor epoch spending cap exceeded"));
                    }
                } else {
                    // Enforce fee floor with local hotspot multiplier matching scheduler execution (`[NODE-H02]`, `MONETARY-013`).
                    let min_fee_needed = required_shielded_base_fee_with_hotspot_for_protocol(
                        active_params.protocol_version,
                        active_params.fixed_resource_fees,
                        base_fee,
                        hotspot_bps,
                        tx.body.gas_limit,
                        pq_cost,
                        s,
                    )?;
                    if s.fee < min_fee_needed {
                        return Err(anyhow!(
                            "insufficient shielded fee: {} < base fee floor {}",
                            s.fee,
                            min_fee_needed
                        ));
                    }
                }
                // `Grok MONETARY-005`: Reject duplicate/historical output commitments at mempool admission!
                fort_crypto::validate_unique_output_commitments(&s.output_commitments)
                    .map_err(|e| anyhow!("duplicate output commitment in shielded tx: {e}"))?;
                for cm in &s.output_commitments {
                    if self.provider.has_note_commitment(cm)? {
                        return Err(anyhow!(
                            "shielded output commitment already exists in note tree (MONETARY-005)"
                        ));
                    }
                }
                // Check known note anchor_root & spent nullifiers BEFORE entering mempool (`[NODE-H02]`).
                if !s.nullifiers.is_empty() || s.fee_sponsor.is_none() {
                    if !self.provider.is_known_note_root(&s.anchor_root)? {
                        return Err(anyhow!("unknown shielded anchor_root"));
                    }
                    for nf in &s.nullifiers {
                        if self.provider.has_nullifier(nf)? {
                            return Err(anyhow!(
                                "shielded note double-spend (nullifier already spent)"
                            ));
                        }
                    }
                }
            }
        }
        let outcomes = parallel_pre_verify_full_for_protocol(
            std::slice::from_ref(tx),
            self.config.chain_id,
            self.config.genesis_hash,
            self.vm.pq_fuel(),
            gas_cap,
            allow_shielded,
            active_params.shielded_only,
            active_params.allow_fee_sponsorship,
            active_params.allow_fip115_custody,
            active_params.protocol_version,
        );
        if let Some(out) = outcomes.first() {
            if !out.valid {
                return Err(anyhow!(
                    "mempool rejected invalid transaction: {}",
                    out.reason.as_deref().unwrap_or("verification failed")
                ));
            }
        }
        Ok(exact_wire_bytes)
    }

    /// Validates and admits a signed transaction (`TxEnvelope`) to the bounded mempool (`[H-05]`, `[P0-01]`, `[P1-05]`, `[P1-13]`).
    pub fn submit_tx(&self, tx: TxEnvelope) -> Result<[u8; 32]> {
        let exact_wire_bytes = self.validate_tx_for_admission(&tx)?;
        self.submit_tx_prevalidated(tx, exact_wire_bytes)
    }

    /// Admits a transaction that has ALREADY passed [`Self::validate_tx_for_admission`] (and any
    /// attached-value preflight) without running Plonky3 STARK verification a second time.
    pub fn submit_tx_prevalidated(&self, tx: TxEnvelope, exact_wire_bytes: usize) -> Result<[u8; 32]> {
        let hash = tx.tx_hash();
        let mut mp = self.mempool.lock().unwrap();
        if mp.seen_hashes.contains(&hash) {
            return Err(anyhow!("duplicate transaction already in mempool"));
        }
        if let TxKind::System(ref sys) = tx.body.kind {
            // `NETWORK-001`: Bound zero-fee `TxKind::System` mempool occupancy per sender and globally,
            // and reject duplicate pending `(sender, seq)` before entering the queue!
            const MAX_MEMPOOL_SYSTEM_TXS_PER_SENDER: usize = 16;
            const MAX_MEMPOOL_SYSTEM_TXS_TOTAL: usize = 256;
            let mut sender_sys_pending = 0usize;
            let mut total_sys_pending = 0usize;
            for (qtx, _) in &mp.queue {
                if let TxKind::System(ref qsys) = qtx.body.kind {
                    total_sys_pending += 1;
                    if qsys.sender == sys.sender {
                        if qsys.seq == sys.seq {
                            return Err(anyhow!(
                                "NETWORK-001: duplicate pending TxKind::System seq {} for sender",
                                sys.seq
                            ));
                        }
                        sender_sys_pending += 1;
                    }
                }
            }
            if sender_sys_pending >= MAX_MEMPOOL_SYSTEM_TXS_PER_SENDER {
                return Err(anyhow!(
                    "NETWORK-001: TxKind::System per-sender pending mempool cap ({MAX_MEMPOOL_SYSTEM_TXS_PER_SENDER}) reached"
                ));
            }
            if total_sys_pending >= MAX_MEMPOOL_SYSTEM_TXS_TOTAL {
                return Err(anyhow!(
                    "NETWORK-001: TxKind::System global pending mempool cap ({MAX_MEMPOOL_SYSTEM_TXS_TOTAL}) reached"
                ));
            }
        }
        if let TxKind::Shielded(ref s) = tx.body.kind {
            for nf in &s.nullifiers {
                if mp.pending_nullifiers.contains(nf) {
                    return Err(anyhow!("conflicting shielded nullifier already pending in mempool"));
                }
            }
            if let Some(ref sp) = s.fee_sponsor {
                if mp
                    .pending_sponsor_nonces
                    .contains(&(sp.sponsor_id, sp.sponsor_nonce))
                {
                    return Err(anyhow!(
                        "FIP-103 duplicate pending sponsor nonce already in mempool"
                    ));
                }
                // `NETWORK-015`: Per-sponsor pending mempool slot cap prevents one sponsor from
                // monopolizing the entire mempool queue.
                const MAX_MEMPOOL_TXS_PER_SPONSOR: usize = 64;
                let sponsor_pending_count = mp
                    .pending_sponsor_nonces
                    .iter()
                    .filter(|(sid, _)| *sid == sp.sponsor_id)
                    .count();
                if sponsor_pending_count >= MAX_MEMPOOL_TXS_PER_SPONSOR {
                    return Err(anyhow!(
                        "FIP-103 sponsor pending mempool slot cap ({MAX_MEMPOOL_TXS_PER_SPONSOR}) reached"
                    ));
                }
                let budget = self
                    .provider
                    .get_sponsor_budget(&sp.sponsor_id)?
                    .ok_or_else(|| anyhow!("FIP-103 unknown sponsor_id"))?;
                let reserved = mp
                    .reserved_sponsor_fees
                    .get(&sp.sponsor_id)
                    .copied()
                    .unwrap_or(0);
                let total_reserved = reserved.saturating_add(sp.max_sponsored_fee);
                if total_reserved > budget.remaining_budget {
                    return Err(anyhow!(
                        "FIP-103 pending mempool sponsor fees exceed remaining budget"
                    ));
                }
                let cur_h = self.latest_height();
                let epoch_blocks = self.config.sponsor_epoch_blocks.max(1);
                let cur_epoch = cur_h.saturating_add(1) / epoch_blocks;
                let last_epoch = self.provider.get_sponsor_epoch(&sp.sponsor_id)?;
                let eff_spent =
                    crate::scheduler::effective_sponsor_epoch_spent(&budget, last_epoch, cur_epoch);
                if eff_spent.saturating_add(total_reserved) > budget.max_spend_per_epoch {
                    return Err(anyhow!(
                        "FIP-103 pending mempool sponsor fees exceed epoch spending cap"
                    ));
                }
            }
        }
        // `NETWORK-015`: Atomic fee-priority RBF eviction — pre-compute whether strictly lower-fee
        // transactions free enough count AND bytes BEFORE mutating mempool state!
        let fixed_fees = self
            .active_protocol_params(self.latest_height() + 1)
            .fixed_resource_fees;
        let incoming_prio = tx_mempool_priority(&tx, fixed_fees);
        if mp.queue.len() >= self.config.max_mempool_txs
            || mp.total_bytes.saturating_add(exact_wire_bytes) > self.config.max_mempool_bytes
        {
            if exact_wire_bytes > self.config.max_mempool_bytes {
                return Err(anyhow!(
                    "transaction wire size ({exact_wire_bytes} bytes) exceeds mempool byte budget ({})",
                    self.config.max_mempool_bytes
                ));
            }
            let mut evictable: Vec<(usize, (u128, u128), usize)> = mp
                .queue
                .iter()
                .enumerate()
                .filter_map(|(i, (qtx, sz))| {
                    let prio = tx_mempool_priority(qtx, fixed_fees);
                    if incoming_prio > prio {
                        Some((i, prio, *sz))
                    } else {
                        None
                    }
                })
                .collect();
            evictable.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));

            let mut projected_len = mp.queue.len();
            let mut projected_bytes = mp.total_bytes;
            let mut to_evict_indices: Vec<usize> = Vec::new();
            for (idx, _prio, sz) in evictable {
                if projected_len < self.config.max_mempool_txs
                    && projected_bytes.saturating_add(exact_wire_bytes)
                        <= self.config.max_mempool_bytes
                {
                    break;
                }
                projected_len = projected_len.saturating_sub(1);
                projected_bytes = projected_bytes.saturating_sub(sz);
                to_evict_indices.push(idx);
            }
            if projected_len >= self.config.max_mempool_txs {
                return Err(anyhow!(
                    "mempool capacity ({}) exceeded; retry shortly",
                    self.config.max_mempool_txs
                ));
            }
            if projected_bytes.saturating_add(exact_wire_bytes) > self.config.max_mempool_bytes {
                return Err(anyhow!(
                    "mempool byte budget ({} bytes) exceeded; retry shortly",
                    self.config.max_mempool_bytes
                ));
            }
            // All capacity checks passed — remove selected indices in reverse order cleanly.
            to_evict_indices.sort_unstable_by(|a, b| b.cmp(a));
            for idx in to_evict_indices {
                if let Some((evicted, ev_sz)) = mp.queue.remove(idx) {
                    mp.seen_hashes.remove(&evicted.tx_hash());
                    mp.untrack_tx(&evicted);
                    mp.total_bytes = mp.total_bytes.saturating_sub(ev_sz);
                }
            }
        }
        mp.seen_hashes.insert(hash);
        mp.track_tx(&tx);
        mp.total_bytes = mp.total_bytes.saturating_add(exact_wire_bytes);
        mp.queue.push_back((tx, exact_wire_bytes));
        drop(mp);
        let _ = self.pending_tx_tx.send(hash);
        Ok(hash)
    }

    /// Directly enqueues a raw transaction WITHOUT ingress signature check (for local unit tests).
    #[doc(hidden)]
    pub fn submit_tx_unchecked_for_test(&self, tx: TxEnvelope) -> Result<[u8; 32]> {
        let hash = tx.tx_hash();
        let sz = serde_json::to_vec(&tx)
            .map(|v| v.len())
            .unwrap_or_else(|_| tx.estimated_size_bytes());
        let mut mp = self.mempool.lock().unwrap();
        mp.seen_hashes.insert(hash);
        mp.track_tx(&tx);
        mp.total_bytes = mp.total_bytes.saturating_add(sz);
        mp.queue.push_back((tx, sz));
        Ok(hash)
    }

    pub fn mempool_len(&self) -> usize {
        self.mempool.lock().unwrap().queue.len()
    }

    pub fn mempool_bytes(&self) -> usize {
        self.mempool.lock().unwrap().total_bytes
    }

    pub fn is_tx_pending(&self, tx_hash: &[u8; 32]) -> bool {
        self.mempool.lock().unwrap().seen_hashes.contains(tx_hash)
    }

    /// Returns up to `limit` pending transaction hashes currently queued in the local mempool.
    pub fn pending_tx_hashes(&self, limit: usize) -> Vec<[u8; 32]> {
        let mp = self.mempool.lock().unwrap();
        mp.queue
            .iter()
            .take(limit)
            .map(|(tx, _)| tx.tx_hash())
            .collect()
    }

    /// Looks up a pending transaction in the local mempool by exact 32-byte `tx_hash` (for P2P `GetTx`).
    pub fn get_mempool_tx_by_hash(&self, tx_hash: &[u8; 32]) -> Option<TxEnvelope> {
        let mp = self.mempool.lock().unwrap();
        if !mp.seen_hashes.contains(tx_hash) {
            return None;
        }
        mp.queue
            .iter()
            .find(|(tx, _)| &tx.tx_hash() == tx_hash)
            .map(|(tx, _)| tx.clone())
    }

    /// Resolves all mempool txs matching a BIP-152 compact-block 8-byte short ID (returning multiple on collision).
    pub fn get_mempool_txs_by_short_id(
        &self,
        header_hash: &[u8; 32],
        short_id: [u8; 8],
    ) -> Vec<TxEnvelope> {
        let mp = self.mempool.lock().unwrap();
        mp.queue
            .iter()
            .filter(|(tx, _)| {
                crate::p2p::CompactBlockAnnouncement::short_id(header_hash, &tx.tx_hash())
                    == short_id
            })
            .map(|(tx, _)| tx.clone())
            .collect()
    }

    pub fn latest_height(&self) -> u64 {
        self.history.read().unwrap().latest_height
    }

    pub fn last_block_hash(&self) -> [u8; 32] {
        self.history.read().unwrap().last_block_hash
    }

    pub fn state_roots(&self) -> Result<StateRoots> {
        self.provider.state_roots()
    }

    pub fn get_block(&self, height: u64) -> Option<Block> {
        if height == 0 {
            return None;
        }
        if let Some(b) = self.history.read().unwrap().blocks.get(&height).cloned() {
            return Some(b);
        }
        // Fallback to durable SQLite block store on restart (`[P0-03]`, `[CRIT-04]` FORTBK02 rehydration)!
        if let Ok(Some(json)) = self.provider.load_persisted_block_json(height) {
            if let Ok(b) = crate::packed::decode_block_storage_with_provider(
                &json,
                Some(self.provider.as_ref()),
            ) {
                return Some(b);
            }
        }
        None
    }

    /// `NETWORK-002`: Extracts ONLY nullifiers from executed/committed shielded transactions
    /// in `block` (`receipt.success || receipt.gas_paid > 0`), filtering out pre-execution
    /// rejections (`gas_paid == 0 && !success`) whose nullifiers were NOT committed to state!
    pub(crate) fn extract_committed_nullifiers_from_block(block: &Block) -> Vec<[u8; 32]> {
        let mut nfs = Vec::new();
        for (i, tx) in block.txs.iter().enumerate() {
            if let TxKind::Shielded(s) = &tx.kind {
                let committed = block
                    .receipts
                    .get(i)
                    .is_some_and(|r| r.success || r.gas_paid > 0);
                if committed {
                    nfs.extend_from_slice(&s.nullifiers);
                }
            }
        }
        nfs
    }

    /// `NETWORK-002`: Returns committed nullifiers for block `height`, hitting the lightweight
    /// in-memory per-height index first (avoiding full STARK witness deserialization) and falling
    /// back to durable block storage on cold cache misses.
    pub fn get_committed_nullifiers_for_height(&self, height: u64) -> Option<Arc<Vec<[u8; 32]>>> {
        if height == 0 {
            return None;
        }
        if let Some(cached) = self
            .history
            .read()
            .unwrap()
            .committed_nullifiers
            .get(&height)
            .cloned()
        {
            return Some(cached);
        }
        let block = self.get_block(height)?;
        let nfs = Arc::new(Self::extract_committed_nullifiers_from_block(&block));
        let mut hist = self.history.write().unwrap();
        if hist.committed_nullifiers.insert(height, nfs.clone()).is_none() {
            hist.committed_nullifiers_order.push_back(height);
        }
        while hist.committed_nullifiers_order.len() > MAX_COMMITTED_NULLIFIER_HEIGHTS {
            if let Some(old_h) = hist.committed_nullifiers_order.pop_front() {
                hist.committed_nullifiers.remove(&old_h);
            }
        }
        Some(nfs)
    }

    /// Resolves a block by its 32-byte canonical `BlockHeader::block_hash()`.
    /// Uses O(1) hot cache + finalized/tip checks + bounded reverse lookup on durable storage.
    pub fn get_block_by_hash(&self, block_hash: &[u8; 32]) -> Option<Block> {
        let (cached_height, latest_h, last_hash, fin_h, fin_hash) = {
            let hist = self.history.read().unwrap();
            (
                hist.block_hashes.get(block_hash).copied(),
                hist.latest_height,
                hist.last_block_hash,
                hist.finalized_height,
                hist.finalized_block_hash,
            )
        };
        if let Some(h) = cached_height {
            if let Some(b) = self.get_block(h) {
                if &b.header.block_hash() == block_hash {
                    return Some(b);
                }
            }
        }
        if latest_h > 0 && &last_hash == block_hash {
            if let Some(b) = self.get_block(latest_h) {
                if &b.header.block_hash() == block_hash {
                    return Some(b);
                }
            }
        }
        if fin_h > 0 && &fin_hash == block_hash {
            if let Some(b) = self.get_block(fin_h) {
                if &b.header.block_hash() == block_hash {
                    return Some(b);
                }
            }
        }
        if let Ok(Some(h)) = self.provider.load_block_height_by_hash(block_hash) {
            if let Some(b) = self.get_block(h) {
                if &b.header.block_hash() == block_hash {
                    return Some(b);
                }
            }
        }
        None
    }

    /// Resolves a finalized/included transaction, its enclosing block, index, and receipt in O(1).
    pub fn get_tx_by_hash(&self, tx_hash: &[u8; 32]) -> Option<(Block, usize, TxReceipt)> {
        let receipt = self.get_receipt(tx_hash)?;
        let block = self.get_block(receipt.block_height)?;
        let idx = receipt.tx_index as usize;
        if idx < block.txs.len() {
            Some((block, idx, receipt))
        } else {
            None
        }
    }

    /// Returns `(code_hash, wasm_or_solid_bytecode)` for a deployed contract account, if present.
    pub fn get_code(&self, addr: &Address) -> Result<Option<([u8; 32], Vec<u8>)>> {
        let acct = self.get_account(addr)?;
        let Some(code_hash) = acct.code_hash else {
            return Ok(None);
        };
        if code_hash == [0u8; 32] {
            return Ok(None);
        }
        let code = self.provider.get_code(&code_hash)?;
        Ok(code.map(|bytes| (code_hash, bytes)))
    }

    /// Returns raw contract bytecode by its 32-byte `code_hash`.
    pub fn get_code_by_hash(&self, code_hash: &[u8; 32]) -> Result<Option<Vec<u8>>> {
        self.provider.get_code(code_hash)
    }

    /// Returns the sparse Merkle proof for an account leaf against `accounts_root`.
    pub fn prove_account_smt(&self, addr: &Address) -> Result<Option<Vec<(bool, [u8; 32])>>> {
        self.provider.prove_account_smt(addr)
    }

    /// Returns the sparse Merkle proof for a contract storage slot against `account.storage_root`.
    pub fn prove_storage_smt(
        &self,
        addr: &Address,
        key: &[u8],
    ) -> Result<Option<Vec<(bool, [u8; 32])>>> {
        self.provider.prove_storage_smt(addr, key)
    }

    pub fn get_receipt(&self, tx_hash: &[u8; 32]) -> Option<TxReceipt> {
        if let Some(r) = self.history.read().unwrap().receipts.get(tx_hash).cloned() {
            return Some(r);
        }
        // Fallback to durable SQLite receipt store on restart (`[P0-03]`)!
        if let Ok(Some(raw)) = self.provider.load_persisted_receipt_json(tx_hash) {
            if let Ok(r) = crate::packed::decode_receipt_storage(&raw) {
                return Some(r);
            }
        }
        None
    }

    pub fn get_account(&self, addr: &Address) -> Result<Account> {
        Ok(self.provider.get_account(addr)?.unwrap_or_default())
    }

    pub fn get_storage(&self, contract: &Address, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.provider.get_storage(contract, key)
    }

    pub fn list_notes(&self, from_index: u64, limit: usize) -> Result<Vec<ShieldedNoteRecord>> {
        self.provider.list_notes(from_index, limit)
    }

    pub fn note_merkle_path(&self, leaf_index: u64) -> Result<Option<NoteMerklePath>> {
        self.provider.note_merkle_path(leaf_index)
    }

    pub fn last_wave_stats(&self) -> (usize, usize) {
        *self.last_wave_stats.read().unwrap()
    }

    pub fn base_fee_for(&self, target: Option<Address>) -> u128 {
        self.fee_market.read().unwrap().base_fee_for(target)
    }

    /// Returns the effective per-fuel base fee for RPC/fee-estimation endpoints (`M-2`).
    /// Under Protocol V11+ (`fixed_resource_fees == true`), returns the canonical `FIP-100`
    /// per-fuel floor (`CALL / SIMPLE_CALL_FUEL == 1_000_000` base units/fuel); under V1–V10
    /// returns the `FIP-1559` local fee-market rate.
    pub fn effective_base_fee_for(&self, target: Option<Address>) -> u128 {
        let params = self.active_protocol_params(self.latest_height().saturating_add(1));
        if params.fixed_resource_fees {
            crate::economics::CALL / u128::from(crate::economics::SIMPLE_CALL_FUEL)
        } else {
            self.base_fee_for(target)
        }
    }

    /// Reads the host-owned `FIP-115` aggregate custody record for `contract`.
    pub fn get_custody_state(
        &self,
        contract: &Address,
    ) -> Result<Option<fort_state::ContractCustodyState>> {
        self.provider.get_custody_state(contract)
    }

    /// Reads a single host-owned `FIP-115` `ReservedBucket` for `(contract, bucket_id)`.
    pub fn get_custody_bucket(
        &self,
        contract: &Address,
        bucket_id: &[u8; 32],
    ) -> Result<Option<fort_state::ReservedBucket>> {
        self.provider.get_custody_bucket(contract, bucket_id)
    }

    /// Runs a bounded pre-flight simulation for shielded contract calls carrying positive
    /// `disclosed_value > 0` (`FIP-115` Mode A) BEFORE admitting/relaying to the mempool (`[H-1]`).
    /// Blocks free-execution DoS where a reverting attached-value call rolls back nullifiers
    /// and pays 0 gas to preserve `FIP-115` §2.1 No-Trapped-Funds.
    pub async fn preflight_attached_value_call(&self, tx: &TxEnvelope) -> Result<()> {
        let TxKind::Shielded(s) = &tx.body.kind else {
            return Ok(());
        };
        let attached_value = s.disclosed_value.unwrap_or(0);
        if attached_value == 0 {
            return Ok(());
        }
        let target = s.target_contract.ok_or_else(|| {
            anyhow!("FIP-115 positive attached_value requires deployed target_contract")
        })?;
        let next_height = self.latest_height().saturating_add(1);
        let active_params = self.active_protocol_params(next_height);
        if !active_params.allow_fip115_custody {
            return Err(anyhow!(
                "FIP-115 positive attached_value is disabled at protocol v{}",
                active_params.protocol_version
            ));
        }
        if fort_state::is_fip103_sponsor_registry(&target) {
            if !active_params.allow_fee_sponsorship {
                return Err(anyhow!(
                    "FIP-103 sponsor registry is disabled at protocol v{}",
                    active_params.protocol_version
                ));
            }
            if s.fee_sponsor.is_some() {
                return Err(anyhow!(
                    "FIP-103 sponsor budget funding cannot itself be gas-sponsored"
                ));
            }
            if s.has_mode_b_deposit {
                return Err(anyhow!(
                    "FIP-103 sponsor budget funding requires disclosed_value"
                ));
            }
            let parsed = fort_state::parse_fip103_sponsor_fund_payload_v2(&s.payload)
                .map_err(|e| anyhow!("{e}"))?;
            let pq_fuel = self.vm.pq_fuel().shielded_proof_verify;
            if pq_fuel.saturating_add(50_000) > tx.body.gas_limit {
                return Err(anyhow!("FIP-103 sponsor fund preflight rejected: OutOfFuel"));
            }
            if let Some(prev) = self.provider.get_sponsor_budget(&parsed.sponsor_id)? {
                // `[HIGH-4]`: Mirror `scheduler.rs:4830–4945` (`DAO-002`, `MONETARY-002`, `MONETARY-008`)
                // so reverting top-level `FORT103F` updates are rejected before mempool admission!
                let existing_meta = self.provider.get_sponsor_budget_meta(&parsed.sponsor_id)?;
                let existing_admin = self.provider.get_storage(&target, &parsed.sponsor_id)?;
                prev.remaining_budget
                    .checked_add(attached_value)
                    .ok_or_else(|| anyhow!("FIP-103 sponsor remaining_budget overflow"))?;
                let mut reclaiming_contract_slot = false;
                if let Some(ref prev_meta) = existing_meta {
                    if prev_meta.funder_contract.is_some() {
                        return Err(anyhow!(
                            "DAO-002: top-level FORT103F cannot deposit into or take over a contract-funded sponsor budget (reclaim via contract FORT103R first)"
                        ));
                    }
                    if prev_meta.last_funder_contract.is_some() {
                        if prev.remaining_budget > 0 {
                            return Err(anyhow!(
                                "MONETARY-002: cannot transition non-zero contract-funded sponsor slot to EOA"
                            ));
                        }
                        let Some((ref pk, ref sig)) = parsed.pop else {
                            return Err(anyhow!(
                                "MONETARY-002: EOA FORT103F cannot take over reclaimed contract-funded sponsor slot without ML-DSA-65 Proof-of-Possession"
                            ));
                        };
                        fort_crypto::verify_fip103_sponsor_pop(
                            self.config.chain_id,
                            &self.config.genesis_hash,
                            &parsed.sponsor_id,
                            pk,
                            &s.caller_tag,
                            parsed.max_fee_per_tx,
                            parsed.max_spend_per_epoch,
                            parsed.target_contract,
                            sig,
                        )?;
                        reclaiming_contract_slot = true;
                    }
                }
                if !reclaiming_contract_slot {
                    let is_admin = existing_admin
                        .as_deref()
                        .map(|a| a == s.caller_tag.as_slice())
                        .unwrap_or(false)
                        || existing_meta
                            .as_ref()
                            .and_then(|m| m.admin_tag)
                            .is_some_and(|t| t == s.caller_tag);
                    let meta_changed = existing_meta.as_ref().is_some_and(|m| {
                        parsed.target_contract != m.target_contract
                            || parsed.expires_at_ms != m.expires_at_ms
                    });
                    let caps_changed = parsed.max_fee_per_tx != prev.max_fee_per_tx
                        || parsed.max_spend_per_epoch != prev.max_spend_per_epoch
                        || meta_changed;
                    if caps_changed {
                        if !is_admin {
                            return Err(anyhow!(
                                "MONETARY-008: non-admin top-up cannot modify sponsor caps or metadata"
                            ));
                        }
                        let Some((ref pk, ref sig)) = parsed.pop else {
                            return Err(anyhow!(
                                "MONETARY-008: FORT103F cap/metadata update requires ML-DSA-65 Proof-of-Possession"
                            ));
                        };
                        fort_crypto::verify_fip103_sponsor_pop(
                            self.config.chain_id,
                            &self.config.genesis_hash,
                            &parsed.sponsor_id,
                            pk,
                            &s.caller_tag,
                            parsed.max_fee_per_tx,
                            parsed.max_spend_per_epoch,
                            parsed.target_contract,
                            sig,
                        )?;
                    }
                }
            } else {
                // `MONETARY-008`: Initial sponsor registration requires valid ML-DSA-65 PoP!
                let Some((ref pk, ref sig)) = parsed.pop else {
                    return Err(anyhow!(
                        "MONETARY-008: FORT103F initial sponsor registration requires ML-DSA-65 Proof-of-Possession"
                    ));
                };
                fort_crypto::verify_fip103_sponsor_pop(
                    self.config.chain_id,
                    &self.config.genesis_hash,
                    &parsed.sponsor_id,
                    pk,
                    &s.caller_tag,
                    parsed.max_fee_per_tx,
                    parsed.max_spend_per_epoch,
                    parsed.target_contract,
                    sig,
                )?;
            }
            return Ok(());
        }
        let is_vesting_target = fort_state::is_fip101_vesting_contract(&target);
        if is_vesting_target {
            return Err(anyhow!(
                "FIP-115 positive attached_value cannot target immutable FIP-101 vesting contract"
            ));
        }
        let contract_acct = self.provider.get_account(&target)?.unwrap_or_default();
        let code_hash = contract_acct.code_hash.ok_or_else(|| {
            anyhow!(
                "FIP-115 target_contract {} has no deployed code",
                target.to_bech32m()
            )
        })?;
        let code_bytes = self
            .provider
            .get_code(&code_hash)?
            .ok_or_else(|| anyhow!("FIP-115 contract code missing"))?;
        let pq_fuel = self.vm.pq_fuel().shielded_proof_verify;
        if pq_fuel >= tx.body.gas_limit {
            return Err(anyhow!("FIP-115 preflight rejected: OutOfFuel"));
        }
        let vm_gas_limit = tx.body.gas_limit - pq_fuel;
        let snapshot = fort_state::StateSnapshot::from_provider(self.provider.clone());
        let active_vm = self
            .vm
            .for_protocol(active_params.protocol_version)
            .with_chain_context(self.config.chain_id, self.config.genesis_hash);
        // `[HIGH-4]`: Align `payout_budget` with `scheduler.rs:5125`: on V11+ (`FIP-115`), NEVER
        // include unaccepted `attached_value` in legacy `payout_budget`!
        let payout_budget = if active_vm.v11_fip115() && !is_vesting_target {
            contract_acct.balance
        } else {
            contract_acct.balance.saturating_add(attached_value)
        };
        let block_timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let ctx = fort_vm::ChainCallContext {
            block_height: next_height,
            block_timestamp,
            tx_hash: tx.tx_hash(),
            caller_tag: s.caller_tag,
            contract_address: target,
            attached_value_commitment: s.attached_value_commitment,
            disclosed_value: s.disclosed_value,
            has_mode_b_deposit: false,
        };
        let access_scope = crate::scheduler::build_access_scope(tx, target);
        let res = active_vm
            .execute_contract(
                code_hash,
                &code_bytes,
                ctx,
                s.payload.clone(),
                vm_gas_limit,
                snapshot,
                access_scope,
                payout_budget,
            )
            .await?;
        match res.status {
            fort_vm::VmStatus::Success(_) => Ok(()),
            fort_vm::VmStatus::Reverted(reason) => Err(anyhow!(
                "FIP-115 preflight rejected reverting attached-value call: {reason}"
            )),
            fort_vm::VmStatus::OutOfFuel => Err(anyhow!(
                "FIP-115 preflight rejected attached-value call: OutOfFuel"
            )),
            fort_vm::VmStatus::Trapped(reason) => Err(anyhow!(
                "FIP-115 preflight rejected trapped attached-value call: {reason}"
            )),
        }
    }

    fn record_block_and_receipts_in_history(&self, block: Block, also_persist_disk: bool) {
        let height = block.header.height;
        let bh = block.header.block_hash();
        if also_persist_disk && self.config.max_retained_blocks > 0 {
            if let Ok(blk_encoded) = crate::packed::encode_block_storage(&block) {
                let rcpt_pairs: Vec<([u8; 32], String)> = block
                    .receipts
                    .iter()
                    .filter_map(|r| {
                        crate::packed::encode_receipt_storage(r)
                            .ok()
                            .map(|enc| (r.tx_hash, enc))
                    })
                    .collect();
                let _ = self
                    .provider
                    .persist_block_and_receipts(height, &blk_encoded, &rcpt_pairs);
            }
        }
        // Persist block_hash index AFTER persisting the block row so SQLite UPDATE always hits an existing row (`[RPC-02]`).
        let _ = self.provider.persist_block_hash_index(height, bh);
        let mut hist = self.history.write().unwrap();
        // `NETWORK-002`: Cache ONLY committed shielded nullifiers (`receipt.gas_paid > 0`) on commit!
        {
            const MAX_COMMITTED_NULLIFIER_HEIGHTS: usize = 16_384;
            let nfs = Arc::new(Self::extract_committed_nullifiers_from_block(&block));
            if hist.committed_nullifiers.insert(height, nfs).is_none() {
                hist.committed_nullifiers_order.push_back(height);
            }
            while hist.committed_nullifiers_order.len() > MAX_COMMITTED_NULLIFIER_HEIGHTS {
                if let Some(old_h) = hist.committed_nullifiers_order.pop_front() {
                    hist.committed_nullifiers.remove(&old_h);
                }
            }
        }
        if self.config.max_retained_blocks > 0 {
            if hist.blocks.insert(height, block.clone()).is_none() {
                hist.block_order.push_back(height);
            }
            hist.block_hashes.insert(bh, height);
            // `[HIGH-01]` Enforce both count cap and ~256 MiB approximate RAM cap on `BlockHistory.blocks`
            // so high-TPS Tier-16..64 blocks never OOM validators while keeping recent blocks hot.
            const MAX_RETAINED_BLOCK_TXS: usize = 96_000;
            let mut retained_txs: usize = hist.blocks.values().map(|b| b.txs.len()).sum();
            while hist.block_order.len() > self.config.max_retained_blocks
                || (hist.block_order.len() > 8 && retained_txs > MAX_RETAINED_BLOCK_TXS)
            {
                if let Some(evicted_h) = hist.block_order.pop_front() {
                    if let Some(evicted_blk) = hist.blocks.remove(&evicted_h) {
                        retained_txs = retained_txs.saturating_sub(evicted_blk.txs.len());
                        hist.block_hashes.remove(&evicted_blk.header.block_hash());
                    }
                }
            }
        }
        if self.config.max_retained_receipts > 0 {
            for r in &block.receipts {
                if hist.receipts.insert(r.tx_hash, r.clone()).is_none() {
                    hist.receipt_order.push_back(r.tx_hash);
                }
            }
            while hist.receipt_order.len() > self.config.max_retained_receipts {
                if let Some(evicted_tx) = hist.receipt_order.pop_front() {
                    hist.receipts.remove(&evicted_tx);
                }
            }
        }
    }

    /// Produces a single deterministic block immediately from pending mempool transactions
    /// using an explicit `timestamp_ms`, resolving protocol rules BEFORE execution and committing
    /// ledger + `ChainMeta` + block + receipts in ONE crash-safe atomic SQLite transaction (`[P0-03]`, `[P1-10]`).
    pub async fn produce_block_with_timestamp(&self, timestamp_ms: u64) -> Result<Block> {
        let (height, parent_hash, prev_ts, mut next_activated, recent_headers, votes) = {
            let guard = self.history.read().unwrap();
            (
                guard.latest_height + 1,
                guard.last_block_hash,
                guard.last_timestamp_ms,
                guard.activated_upgrades.clone(),
                guard.recent_headers.iter().cloned().collect::<Vec<_>>(),
                guard.readiness_votes.clone(),
            )
        };

        // Resolve signaling-gated protocol rules BEFORE selecting/executing any transaction (`[P1-10]`)!
        self.resolve_signaling_activations(height, &recent_headers, &votes, &mut next_activated);
        let active_params = self
            .config
            .protocol_schedule
            .params_for_height_with_activations(height, &next_activated)
            .clone();
        // [A-M05] Refuse legacy PoA single-node block production once Protocol V10+ BFT activates!
        if active_params.enable_bft_consensus() {
            bail!(
                "legacy PoA produce_block_with_timestamp is disabled under Protocol V{} BFT consensus [A-M05]",
                active_params.protocol_version
            );
        }
        let effective_block_gas = self.config.max_block_gas.min(active_params.max_block_gas);
        let allow_shielded = self.config.allow_shielded;

        // Enforce strictly monotonic block timestamps (`[L-03]`).
        let effective_ts = match prev_ts {
            Some(prev) if timestamp_ms <= prev => prev.saturating_add(1),
            _ => timestamp_ms,
        };

        let mut fm_snapshot = self.fee_market.read().unwrap().clone();
        fm_snapshot.set_min_base_fee(active_params.min_base_fee);

        let mut drained = Vec::new();
        let fixed_fees = active_params.fixed_resource_fees;
        {
            let mut mp = self.mempool.lock().unwrap();
            if !mp.queue.is_empty() {
                let mut candidates: Vec<(usize, (u128, u128), TxEnvelope, usize)> = mp
                    .queue
                    .drain(..)
                    .enumerate()
                    .map(|(arrival_idx, (tx, wire_sz))| {
                        let priority = tx_mempool_priority(&tx, fixed_fees);
                        (arrival_idx, priority, tx, wire_sz)
                    })
                    .collect();

                candidates.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

                let effective_max_txs = self
                    .config
                    .max_txs_per_block
                    .min(active_params.max_txs_per_block);
                // Hard per-block serialized wire byte cap (`[AUDIT-H02]`): keeps every produced
                // block strictly below `packed::DELTA_LIMIT` (16 MiB) even with 2 MiB V9 L2 txs.
                const MAX_BLOCK_WIRE_BYTES: usize = 10 * 1024 * 1024;
                let mut block_gas_used: u64 = 0;
                let mut block_wire_bytes: usize = 0;
                let mut deferred: Vec<(usize, TxEnvelope, usize)> = Vec::new();
                for (arrival_idx, _prio, tx, wire_sz) in candidates {
                    // A pending deployment admitted before activation may no longer fit.
                    if active_params.check_deployment(&tx.body.kind).is_err() {
                        mp.seen_hashes.remove(&tx.tx_hash());
                        mp.untrack_tx(&tx);
                        mp.total_bytes = mp.total_bytes.saturating_sub(wire_sz);
                        continue;
                    }
                    // Drop any mempool tx that became prohibited across a V4 -> V5 activation boundary (`[P0-14]`)!
                    if active_params.shielded_only {
                        let prohibited = match &tx.body.kind {
                            TxKind::Public(_) => true,
                            TxKind::Shielded(s) => {
                                s.disclosed_value.unwrap_or(0) > 0
                                    && !active_params.allow_fip115_custody
                            }
                            TxKind::System(_) => !active_params.allow_storage_consensus,
                        };
                        if prohibited {
                            mp.seen_hashes.remove(&tx.tx_hash());
                            mp.untrack_tx(&tx);
                            mp.total_bytes = mp.total_bytes.saturating_sub(wire_sz);
                            continue;
                        }
                    }
                    let gas = tx.body.gas_limit;
                    let fits_gas = drained.is_empty()
                        || block_gas_used.saturating_add(gas) <= effective_block_gas;
                    let fits_wire = drained.is_empty()
                        || block_wire_bytes.saturating_add(wire_sz) <= MAX_BLOCK_WIRE_BYTES;
                    if drained.len() < effective_max_txs && fits_gas && fits_wire {
                        block_gas_used = block_gas_used.saturating_add(gas);
                        block_wire_bytes = block_wire_bytes.saturating_add(wire_sz);
                        mp.seen_hashes.remove(&tx.tx_hash());
                        mp.untrack_tx(&tx);
                        mp.total_bytes = mp.total_bytes.saturating_sub(wire_sz);
                        drained.push(tx);
                    } else {
                        deferred.push((arrival_idx, tx, wire_sz));
                    }
                }
                deferred.sort_by_key(|(idx, _, _)| *idx);
                for (_, tx, wire_sz) in deferred {
                    mp.queue.push_back((tx, wire_sz));
                }
                mp.rebuild_indexes();
            }
        }
        let proposer = self.validator_address();

        let tip_policy = if active_params.shielded_proposer_tips {
            ProposerTipPolicy::V6Produce(self.config.proposer_shielded_address.as_ref())
        } else {
            ProposerTipPolicy::LegacyPublicAccount
        };

        // Stage execution WITHOUT committing yet so ledger + ChainMeta + block + receipts commit
        // in ONE single crash-safe atomic SQLite transaction (`[P0-03]`)!
        let (mut exec_out, mut batch) = execute_block_staged_with_committee(
            self.config.chain_id,
            self.config.genesis_hash,
            height,
            effective_ts,
            proposer,
            &drained,
            self.provider.clone(),
            &self.vm.for_protocol(active_params.protocol_version),
            &fm_snapshot,
            active_params.max_tx_gas,
            allow_shielded,
            active_params.shielded_only,
            active_params.allow_fee_sponsorship,
            self.config.sponsor_epoch_blocks,
            active_params.fixed_resource_fees,
            active_params.allow_fip115_custody,
            tip_policy.clone(),
            0,
            None,
            Some(&self.config.trusted_validators),
        )
        .await?;

        // [H-1] Never include an unsponsored `FIP-115` `disclosed_value > 0` tx that reverted
        // with `gas_paid == 0` in an honest block (free-execution DoS guard); drop it and re-stage.
        let drop_indices: std::collections::HashSet<usize> = drained
            .iter()
            .zip(exec_out.receipts.iter())
            .enumerate()
            .filter_map(|(i, (tx, rcpt))| {
                if !rcpt.success && rcpt.gas_paid == 0 {
                    if let TxKind::Shielded(s) = &tx.body.kind {
                        if s.fee_sponsor.is_none()
                            && (s.disclosed_value.unwrap_or(0) > 0 || s.has_mode_b_deposit)
                        {
                            return Some(i);
                        }
                    }
                }
                None
            })
            .collect();
        if !drop_indices.is_empty() {
            let mut idx = 0usize;
            drained.retain(|_| {
                let keep = !drop_indices.contains(&idx);
                idx += 1;
                keep
            });
            let (rerun_out, rerun_batch) = execute_block_staged_with_committee(
                self.config.chain_id,
                self.config.genesis_hash,
                height,
                effective_ts,
                proposer,
                &drained,
                self.provider.clone(),
                &self.vm.for_protocol(active_params.protocol_version),
                &fm_snapshot,
                active_params.max_tx_gas,
                allow_shielded,
                active_params.shielded_only,
                active_params.allow_fee_sponsorship,
                self.config.sponsor_epoch_blocks,
                active_params.fixed_resource_fees,
                active_params.allow_fip115_custody,
                tip_policy,
                0,
                None,
                Some(&self.config.trusted_validators),
            )
            .await?;
            exec_out = rerun_out;
            batch = rerun_batch;
        }

        fm_snapshot.update_after_block(&exec_out.gas_by_target);
        *self.last_wave_stats.write().unwrap() =
            (exec_out.parallel_waves, exec_out.max_wave_width);

        let mut tx_bodies = Vec::with_capacity(drained.len());
        let mut witnesses = Vec::with_capacity(drained.len());
        let mut tx_hashes = Vec::with_capacity(drained.len());
        let mut wit_hashes = Vec::with_capacity(drained.len());
        for env in drained {
            tx_hashes.push(env.tx_hash());
            wit_hashes.push(env.witness.digest());
            tx_bodies.push(env.body);
            witnesses.push(env.witness);
        }

        let receipt_hashes: Vec<[u8; 32]> = exec_out.receipts.iter().map(|r| r.digest()).collect();
        let prev_meta = self.provider.get_chain_meta().unwrap_or_default();
        let next_supply_ext = Self::compute_next_supply_ext(
            self.provider.get_supply_ext()?,
            exec_out.total_sponsor_funded,
            exec_out.total_sponsor_debited,
            exec_out.total_deferred_escrowed,
            exec_out.total_deferred_released,
        )?;
        let (_, post_fee_supply_state) = self.next_supply_commitment(
            &active_params,
            &prev_meta,
            &next_supply_ext,
            exec_out.total_base_fee_burned,
            exec_out.total_priority_tips,
            exec_out.vesting_releases,
            exec_out.total_contract_burned,
            exec_out.total_custody_credit,
            exec_out.total_custody_debit,
        )?;
        let (finalized_height, finalized_block_hash_prev, pending_votes_json, history_synced_floor) = {
            let hist = self.history.read().unwrap();
            let votes_j = hist
                .readiness_votes
                .iter()
                .filter(|v| !next_activated.contains_key(&v.target_version))
                .filter_map(|v| serde_json::to_string(v).ok())
                .collect::<Vec<_>>();
            if self.config.trusted_validators.len() <= 1 {
                (height, [0u8; 32], votes_j, hist.history_synced_floor)
            } else {
                (
                    hist.finalized_height,
                    hist.finalized_block_hash,
                    votes_j,
                    hist.history_synced_floor,
                )
            }
        };
        let excluded_now = prev_meta.excluded_validators.clone();
        let bootstrap_next_active = self.bootstrap_committee_with_excluded(&excluded_now);
        let proposer_bft_weight = self
            .selected_weighted_committee()
            .seats
            .iter()
            .find(|s| s.validator == proposer)
            .map(|s| u128::from(s.weight))
            .unwrap_or(1);
        let consensus_meta_base = ChainMeta {
            height,
            last_block_hash: [0u8; 32],
            last_timestamp_ms: Some(effective_ts),
            active_protocol_version: active_params.protocol_version,
            min_base_fee: fm_snapshot.min_base_fee,
            hotspot_base_fees: fm_snapshot.hotspot_base_fees(),
            activated_upgrades: next_activated.clone(),
            finalized_height,
            finalized_block_hash: finalized_block_hash_prev,
            pending_upgrade_votes_json: pending_votes_json,
            history_synced_floor,
            signed_checkpoint_hashes: prev_meta.signed_checkpoint_hashes,
            note_tree_epoch: prev_meta.note_tree_epoch,
            retained_epoch_note_roots: prev_meta.retained_epoch_note_roots,
            cert_sync_cursor: prev_meta.cert_sync_cursor,
            cert_sync_peer_cursors: prev_meta.cert_sync_peer_cursors,
            cert_reconcile_peer_cursors: prev_meta.cert_reconcile_peer_cursors,
            excluded_validators: excluded_now.clone(),
            last_bft_qc_statement_hash: prev_meta.last_bft_qc_statement_hash,
            supply_snapshot: post_fee_supply_state.clone(),
        };
        let (
            final_roots,
            hdr_beacon_root,
            hdr_storage_root,
            hdr_archive_root,
            _final_supply_state,
            hdr_supply_root,
            _epoch_settled,
        ) = FortNode::stage_post_exec_subsystems(
            self.provider.clone(),
            self.config.chain_id,
            self.config.genesis_hash,
            height,
            proposer,
            self.config.protocol_schedule.local_upgrade_signal,
            &active_params,
            &excluded_now,
            &excluded_now,
            &bootstrap_next_active,
            proposer_bft_weight,
            post_fee_supply_state.map(crate::economics::SupplySnapshot::from),
            next_supply_ext,
            consensus_meta_base,
            &[],
            &[],
            exec_out.roots,
            &mut batch,
        )?;

        let mut header = BlockHeader {
            chain_id: self.config.chain_id,
            genesis_hash: if active_params.enable_bft_consensus() {
                Some(self.config.genesis_hash)
            } else {
                None
            },
            protocol_version: active_params.protocol_version,
            upgrade_signal: self.config.protocol_schedule.local_upgrade_signal,
            height,
            timestamp_ms: effective_ts,
            parent_hash,
            state_root: final_roots.state_root,
            accounts_root: final_roots.accounts_root,
            note_root: final_roots.note_root,
            nullifier_root: final_roots.nullifier_root,
            txs_root: compute_list_root(&tx_hashes),
            witness_root: compute_list_root(&wit_hashes),
            receipts_root: compute_list_root(&receipt_hashes),
            base_fee_burned: exec_out.total_base_fee_burned,
            priority_tips: exec_out.total_priority_tips,
            proposer,
            proposer_sig_alg: self.validator_signer.sig_alg(),
            proposer_pubkey: self.validator_signer.pubkey().to_vec(),
            proposer_sig: Vec::new(),
            round: 0,
            parent_qc_hash: None,
            evidence_root: None,
            committee_root: None,
            supply_root: hdr_supply_root,
            batch_seal_root: None,
            beacon_root: hdr_beacon_root,
            storage_root: hdr_storage_root,
            archive_manifest_root: hdr_archive_root,
        };
        header.sign_with_signer(self.validator_signer.as_ref())?;

        let block_hash = header.block_hash();
        let finalized_block_hash = if self.config.trusted_validators.len() <= 1 {
            block_hash
        } else {
            finalized_block_hash_prev
        };
        if let Some(ref mut meta) = batch.meta {
            meta.last_block_hash = block_hash;
            meta.finalized_height = finalized_height;
            meta.finalized_block_hash = finalized_block_hash;
        }

        let block = Block {
            header: header.clone(),
            txs: tx_bodies,
            witnesses,
            receipts: exec_out.receipts,
            proposer_tip_note: exec_out.proposer_tip_note,
            batch_seal: None,
            batch_seals: Vec::new(),
            bft_qc: None,
            equivocation_evidence: Vec::new(),
        };

        // Single crash-safe atomic commit of ledger + ChainMeta + block + receipts (`[P0-03]`, `STORAGE-002`)!
        if self.config.max_retained_blocks > 0 {
            let note_epoch_start = Self::compact_block_note_layout(
                &block,
                &batch,
                self.provider.active_note_epoch_and_len().ok(),
            );
            if let Ok(blk_json) =
                crate::packed::encode_block_storage_with_note_layout(&block, None, note_epoch_start)
            {
                let rcpt_pairs: Vec<([u8; 32], String)> = block
                    .receipts
                    .iter()
                    .filter_map(|r| serde_json::to_string(r).ok().map(|j| (r.tx_hash, j)))
                    .collect();
                batch.block_record = Some((height, blk_json, rcpt_pairs));
            }
        }
        let committed_roots = self.provider.commit_batch(batch)?;
        ensure!(
            committed_roots.state_root == header.state_root,
            "STORAGE-002: post-commit state_root diverged from block header at height {height}"
        );
        if !exec_out.deferred_receipts.is_empty() {
            self.provider
                .store_deferred_receipts(height, &exec_out.deferred_receipts)?;
        }
        *self.fee_market.write().unwrap() = fm_snapshot;
        self.archiver.enqueue_block(block.clone());

        {
            let mut hist = self.history.write().unwrap();
            hist.latest_height = height;
            hist.last_block_hash = block_hash;
            hist.last_timestamp_ms = Some(effective_ts);
            hist.finalized_height = finalized_height;
            hist.finalized_block_hash = finalized_block_hash;
            hist.activated_upgrades = next_activated;
            hist.cached_checkpoint = None;
            hist.recent_headers.push_back(header);
            while hist.recent_headers.len() > 256 {
                hist.recent_headers.pop_front();
            }
        }
        self.record_block_and_receipts_in_history(block.clone(), false);

        let _ = self.events_tx.send(BlockEvent {
            event: "block",
            chain_id: self.config.chain_id,
            height,
            finalized_height,
            timestamp_ms: block.header.timestamp_ms,
            state_root: hex::encode(block.header.state_root),
            accounts_root: hex::encode(block.header.accounts_root),
            note_root: hex::encode(block.header.note_root),
            nullifier_root: hex::encode(block.header.nullifier_root),
            tx_count: block.txs.len(),
        });
        Ok(block)
    }

    /// Produces a block immediately using the current wall-clock millisecond timestamp.
    pub async fn produce_block_now(&self) -> Result<Block> {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        self.produce_block_with_timestamp(now_ms).await
    }

    /// BFT Stage 1 (`v0.6.0`): Builds a candidate block proposal WITHOUT mutating SQLite,
    /// RAM history, or the mempool (transactions are only drained upon `commit_finalized_block`!).
    pub async fn build_block_proposal(
        &self,
        round: u32,
        timestamp_ms: u64,
        parent_qc_hash: Option<[u8; 32]>,
        candidate_evidence: Vec<EquivocationEvidence>,
    ) -> Result<StagedBlockProposal> {
        self.build_block_proposal_with_ancestors(
            round,
            timestamp_ms,
            parent_qc_hash,
            candidate_evidence,
            &[],
        )
        .await
    }

    /// Chained HotStuff (`v0.8.3`): builds a candidate block proposal layered cleanly on top of
    /// 0..=K uncommitted QC-certified ancestor `StagedBlockProposal`s via `ChainedStateOverlay`.
    pub async fn build_block_proposal_with_ancestors(
        &self,
        round: u32,
        timestamp_ms: u64,
        parent_qc_hash: Option<[u8; 32]>,
        candidate_evidence: Vec<EquivocationEvidence>,
        ancestors: &[StagedBlockProposal],
    ) -> Result<StagedBlockProposal> {
        Box::pin(self.build_block_proposal_with_ancestors_inner(
            round,
            timestamp_ms,
            parent_qc_hash,
            candidate_evidence,
            ancestors,
        ))
        .await
    }

    async fn build_block_proposal_with_ancestors_inner(
        &self,
        round: u32,
        timestamp_ms: u64,
        parent_qc_hash: Option<[u8; 32]>,
        candidate_evidence: Vec<EquivocationEvidence>,
        ancestors: &[StagedBlockProposal],
    ) -> Result<StagedBlockProposal> {
        let build_t0 = std::time::Instant::now();
        let (
            mut height,
            mut parent_hash,
            mut prev_ts,
            mut next_activated,
            mut recent_headers,
            votes,
            mut excluded_now,
        ) = {
            let guard = self.history.read().unwrap();
            (
                guard.latest_height + 1,
                guard.last_block_hash,
                guard.last_timestamp_ms,
                guard.activated_upgrades.clone(),
                guard.recent_headers.iter().cloned().collect::<Vec<_>>(),
                guard.readiness_votes.clone(),
                guard.excluded_validators.clone(),
            )
        };
        let mut fm_snapshot = self.fee_market.read().unwrap().clone();
        let active_provider: Arc<dyn StateProvider> = if ancestors.is_empty() {
            self.provider.clone()
        } else {
            let committed_h = height.saturating_sub(1);
            for anc in ancestors {
                if anc.block.header.height > committed_h {
                    recent_headers.push(anc.block.header.clone());
                    if recent_headers.len() > 256 {
                        recent_headers.remove(0);
                    }
                }
                for addr in &anc.newly_excluded {
                    if !excluded_now.contains(addr) {
                        excluded_now.push(*addr);
                    }
                }
            }
            excluded_now.sort();
            excluded_now.dedup();
            let top = ancestors.last().unwrap();
            height = top.block.header.height + 1;
            parent_hash = top.block.header.block_hash();
            prev_ts = Some(top.block.header.timestamp_ms);
            next_activated = top.next_activated.clone();
            fm_snapshot = top.fee_market_after.clone();
            Arc::new(fort_state::ChainedStateOverlay::new(
                self.provider.clone(),
                ancestors
                    .iter()
                    .map(|a| (a.batch.clone(), a.roots))
                    .collect(),
            )?)
        };
        self.resolve_signaling_activations_with_provider(
            active_provider.clone(),
            &excluded_now,
            height,
            &recent_headers,
            &votes,
            &mut next_activated,
        );
        let active_params = self
            .config
            .protocol_schedule
            .params_for_height_with_activations(height, &next_activated)
            .clone();
        let active_comm = self.active_committee_with_provider(active_provider.clone(), &excluded_now);
        let selected_weighted_now =
            self.selected_weighted_committee_with_provider(active_provider.clone(), &excluded_now);
        let expected_comm_root = self.expected_committee_root_for_height_with_provider(
            &active_params,
            active_provider.clone(),
            &excluded_now,
        );
        let proposer = self.validator_address();
        if active_params.enable_bft_consensus() {
            if let Some(expected) = self.expected_proposer_for_height_with_provider(
                height,
                round,
                &active_params,
                active_provider.clone(),
                &excluded_now,
            ) {
                ensure!(
                    proposer == expected,
                    "local validator {} is not deterministic proposer {} for (h={height}, r={round})",
                    proposer.to_bech32m(),
                    expected.to_bech32m()
                );
            }
        }

        // `Grok CONSENSUS-007`: Track uncommitted ancestor tx hashes and sponsor nonces so pipelined
        // proposals NEVER re-include a tx or sponsor nonce already present in an uncommitted ancestor!
        let mut ancestor_tx_hashes: HashSet<[u8; 32]> = HashSet::new();
        let mut ancestor_sponsor_nonces: HashSet<([u8; 32], u64)> = HashSet::new();
        for anc in ancestors {
            for (b, w) in anc.block.txs.iter().zip(anc.block.witnesses.iter()) {
                ancestor_tx_hashes.insert(TxEnvelope::tx_hash_parts(b, w));
                if let TxKind::Shielded(ref s) = b.kind {
                    if let Some(ref sp) = s.fee_sponsor {
                        ancestor_sponsor_nonces.insert((sp.sponsor_id, sp.sponsor_nonce));
                    }
                }
            }
        }

        // Filter & deduplicate valid new equivocation evidence (effective at height + 1!)
        let already_excluded: HashSet<Address> = excluded_now.iter().copied().collect();
        let mut valid_evidence: Vec<EquivocationEvidence> = Vec::new();
        let mut seen_ev_ids: HashSet<[u8; 32]> = HashSet::new();
        let mut seen_offenders: HashSet<Address> = HashSet::new();
        let mut newly_excluded: Vec<Address> = Vec::new();
        if active_params.enable_bft_consensus() {
            for ev in candidate_evidence {
                if valid_evidence.len() >= MAX_EVIDENCE_PER_BLOCK {
                    break;
                }
                let offender = ev.offender();
                if already_excluded.contains(&offender)
                    || ev.height() > height
                    || height.saturating_sub(ev.height()) > MAX_EVIDENCE_AGE_BLOCKS
                    || !seen_ev_ids.insert(ev.evidence_id())
                    || !seen_offenders.insert(offender)
                {
                    continue;
                }
                if ev
                    .verify_for_protocol(
                        self.config.chain_id,
                        self.config.genesis_hash,
                        &active_comm,
                        active_params.protocol_version,
                    )
                    .is_ok()
                {
                    newly_excluded.push(offender);
                    valid_evidence.push(ev);
                }
            }
        }

        let effective_ts = match prev_ts {
            Some(prev) if timestamp_ms <= prev => prev.saturating_add(1),
            _ => timestamp_ms,
        };
        let effective_block_gas = self.config.max_block_gas.min(active_params.max_block_gas);
        let effective_max_txs = self
            .config
            .max_txs_per_block
            .min(active_params.max_txs_per_block);
        fm_snapshot.set_min_base_fee(active_params.min_base_fee);

        // Non-destructive selection: under Protocol V14+, first pack up to `MAX_BATCH_SEALS_PER_BLOCK`
        // cold-verified `SealedBatch`es (with stripped ~54 KiB inline leaf proofs for 1,000+ TPS!),
        // then append any remaining non-conflicting unbatched mempool transactions within budget.
        let fixed_fees = active_params.fixed_resource_fees;
        let mut selected: Vec<TxEnvelope> = Vec::new();
        let mut precomputed_tx_hashes: Vec<[u8; 32]> = Vec::new();
        let mut included_seals: Vec<fort_crypto::KoalaBatchSeal> = Vec::new();
        let mut included_seal_meta: Vec<([u8; 32], u64)> = Vec::new();
        let mut covered_shielded_count: usize = 0;
        let mut block_gas_used: u64 = 0;
        let mut used_block_nfs: HashSet<[u8; 32]> = HashSet::new();
        let mut used_block_cms: HashSet<[u8; 32]> = HashSet::new();
        let mut used_block_tx_hashes: HashSet<[u8; 32]> = ancestor_tx_hashes.clone();
        let mut used_sponsor_nonces: HashSet<([u8; 32], u64)> = ancestor_sponsor_nonces.clone();

        if active_params.enable_multi_batch_seal() {
            let pne = crate::prover_network::ProverNetworkEngine::new(active_provider.clone());
            let mut seen_stmt_roots: HashSet<[u8; 32]> = HashSet::new();
            let mut seen_batch_ids: HashSet<[u8; 32]> = HashSet::new();
            let mut evict_bad_batch_ids: HashSet<[u8; 32]> = HashSet::new();
            let candidates: Vec<([u8; 32], Arc<crate::prover_network::SealedBatch>)> = {
                let q = self.sealed_batches.lock().unwrap();
                q.iter().cloned().collect()
            };
            let active_max_seals = active_params.effective_max_batch_seals();
            let max_seals = if round == 0 {
                active_max_seals
            } else {
                // Halve seals on recovery rounds (`round > 0`) for rapid view-change finality
                (active_max_seals >> round.min(4)).max(1)
            };
            const MAX_SEALED_BLOCK_WIRE_BYTES: usize = 224 * 1024 * 1024;
            let mut sealed_wire_bytes: usize = 0;
            let pq_cost = self.vm.pq_fuel().shielded_proof_verify;
            for (batch_id, sb) in candidates {
                if included_seals.len() >= max_seals {
                    break;
                }
                let est_sb_bytes = exact_sealed_batch_bytes(&sb);
                if !included_seals.is_empty()
                    && sealed_wire_bytes.saturating_add(est_sb_bytes) > MAX_SEALED_BLOCK_WIRE_BYTES
                {
                    break;
                }
                if selected.len().saturating_add(sb.txs.len()) > effective_max_txs {
                    continue;
                }
                if !seen_batch_ids.insert(batch_id)
                    || !seen_stmt_roots.insert(sb.seal.statements_root)
                {
                    continue;
                }
                if pne.is_batch_seen(&batch_id).unwrap_or(true)
                    || pne
                        .is_statements_root_seen(&sb.seal.statements_root)
                        .unwrap_or(true)
                {
                    evict_bad_batch_ids.insert(batch_id);
                    continue;
                }
                let mut sb_gas: u64 = 0;
                let mut sb_ok = true;
                let mut sb_perm_bad = false;
                let mut sb_nfs: Vec<[u8; 32]> = Vec::with_capacity(sb.txs.len() * 2);
                let mut sb_cms: Vec<[u8; 32]> = Vec::with_capacity(sb.txs.len() * 2);
                let mut sb_local_cms: HashSet<[u8; 32]> = HashSet::with_capacity(sb.txs.len() * 2);
                for body in &sb.txs {
                    sb_gas = sb_gas.saturating_add(body.gas_limit);
                    if active_params.check_deployment(&body.kind).is_err() {
                        sb_ok = false;
                        sb_perm_bad = true;
                        break;
                    }
                    let TxKind::Shielded(ref s) = body.kind else {
                        sb_ok = false;
                        sb_perm_bad = true;
                        break;
                    };
                    if s.deploy_salt.is_some() && s.target_contract.is_some() {
                        sb_ok = false;
                        sb_perm_bad = true;
                        break;
                    }
                    // `ZK-001`, `PQ-001`, & `Grok MONETARY-005`: Auto-evict invalid sealed batches cleanly!
                    if fort_crypto::validate_sealed_batch_tx_fields_for_protocol(
                        &s.nullifiers,
                        &s.output_commitments,
                        &s.encrypted_notes,
                        s.fee,
                        body.gas_limit,
                        s.disclosed_value,
                        s.has_mode_b_deposit,
                        self.vm.pq_fuel(),
                        active_params.protocol_version,
                    )
                    .is_err()
                        || fort_crypto::validate_unique_output_commitments(&s.output_commitments)
                            .is_err()
                    {
                        sb_ok = false;
                        sb_perm_bad = true;
                        break;
                    }
                    if s.fee_sponsor.is_some() || s.target_contract == Some(Address::ZERO) {
                        sb_ok = false;
                        sb_perm_bad = true;
                        break;
                    }
                    for cm in &s.output_commitments {
                        if used_block_cms.contains(cm)
                            || !sb_local_cms.insert(*cm)
                            || active_provider.has_note_commitment(cm).unwrap_or(true)
                        {
                            sb_ok = false;
                            if self.provider.has_note_commitment(cm).unwrap_or(false) {
                                sb_perm_bad = true;
                            }
                            break;
                        }
                        sb_cms.push(*cm);
                    }
                    if !sb_ok {
                        break;
                    }
                    let base_fee = fm_snapshot.base_fee_for(s.target_contract);
                    let hotspot_bps = fm_snapshot.hotspot_multiplier_bps(s.target_contract);
                    let min_fee = required_shielded_base_fee_with_hotspot_for_protocol(
                        active_params.protocol_version,
                        active_params.fixed_resource_fees,
                        base_fee,
                        hotspot_bps,
                        body.gas_limit,
                        pq_cost,
                        s,
                    )
                    .unwrap_or(u128::MAX);
                    if s.fee < min_fee {
                        sb_ok = false;
                        break;
                    }
                    if !active_provider.is_known_note_root(&s.anchor_root).unwrap_or(false) {
                        sb_ok = false;
                        sb_perm_bad = true;
                        break;
                    }
                    for nf in &s.nullifiers {
                        if used_block_nfs.contains(nf)
                            || active_provider.has_nullifier(nf).unwrap_or(true)
                        {
                            sb_ok = false;
                            if self.provider.has_nullifier(nf).unwrap_or(false) {
                                sb_perm_bad = true;
                            }
                            break;
                        }
                        sb_nfs.push(*nf);
                    }
                    if !sb_ok {
                        break;
                    }
                }
                if !sb_ok || block_gas_used.saturating_add(sb_gas) > effective_block_gas {
                    if sb_perm_bad {
                        evict_bad_batch_ids.insert(batch_id);
                    }
                    continue;
                }
                let weight = sb.txs.len() as u64;
                let cached_hashes_opt = self
                    .sealed_batch_tx_hashes
                    .lock()
                    .unwrap()
                    .get(&batch_id)
                    .cloned();
                let batch_hashes: Vec<[u8; 32]> =
                    if let Some(ch) = cached_hashes_opt.filter(|v| v.len() == sb.txs.len()) {
                        (*ch).clone()
                    } else {
                        sb.txs.iter().map(|body| body.tx_hash()).collect()
                    };
                if batch_hashes
                    .iter()
                    .any(|h| used_block_tx_hashes.contains(h))
                {
                    continue;
                }
                for h in &batch_hashes {
                    used_block_tx_hashes.insert(*h);
                }
                for nf in sb_nfs {
                    used_block_nfs.insert(nf);
                }
                for cm in sb_cms {
                    used_block_cms.insert(cm);
                }
                precomputed_tx_hashes.extend_from_slice(&batch_hashes);
                for body in &sb.txs {
                    selected.push(TxEnvelope {
                        body: body.clone(),
                        witness: crate::types::TxWitness::Shielded(fort_crypto::ShieldedProof {
                            version: 3,
                            stark_proof: Vec::new(),
                        }),
                    });
                }
                block_gas_used = block_gas_used.saturating_add(sb_gas);
                sealed_wire_bytes = sealed_wire_bytes.saturating_add(est_sb_bytes);
                covered_shielded_count = covered_shielded_count.saturating_add(weight as usize);
                included_seal_meta.push((batch_id, weight));
                included_seals.push(sb.seal.clone());
            }
            if !evict_bad_batch_ids.is_empty() {
                let mut q = self.sealed_batches.lock().unwrap();
                q.retain(|(bid, _)| !evict_bad_batch_ids.contains(bid));
            }
        }

        {
            let mp = self.mempool.lock().unwrap();
            if !mp.queue.is_empty() && selected.len() < effective_max_txs {
                let mut candidates: Vec<(usize, (u128, u128), TxEnvelope, usize)> = mp
                    .queue
                    .iter()
                    .enumerate()
                    .map(|(arrival_idx, (tx, wire_sz))| {
                        let priority = tx_mempool_priority(tx, fixed_fees);
                        (arrival_idx, priority, tx.clone(), *wire_sz)
                    })
                    .collect();
                candidates.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

                let base_block_wire_bytes: usize = std::env::var("FORT_MAX_BLOCK_WIRE_BYTES")
                    .ok()
                    .and_then(|v| v.parse::<usize>().ok())
                    .map(|v| v.clamp(256 * 1024, 10 * 1024 * 1024))
                    .unwrap_or(4 * 1024 * 1024);
                let max_block_wire_bytes: usize =
                    (base_block_wire_bytes >> round.min(2)).max(256 * 1024);
                let mut block_wire_bytes: usize = 0;
                for (_idx, _prio, tx, wire_sz) in candidates {
                    let txh = tx.tx_hash();
                    if used_block_tx_hashes.contains(&txh) {
                        continue;
                    }
                    if active_params.check_deployment(&tx.body.kind).is_err() {
                        continue;
                    }
                    if active_params.shielded_only {
                        let prohibited = match &tx.body.kind {
                            TxKind::Public(_) => true,
                            TxKind::Shielded(s) => {
                                s.disclosed_value.unwrap_or(0) > 0
                                    && !active_params.allow_fip115_custody
                            }
                            TxKind::System(_) => !active_params.allow_storage_consensus,
                        };
                        if prohibited {
                            continue;
                        }
                    }
                    if let TxKind::Shielded(ref s) = tx.body.kind {
                        if s.nullifiers.iter().any(|nf| {
                            used_block_nfs.contains(nf)
                                || active_provider.has_nullifier(nf).unwrap_or(true)
                        }) {
                            continue;
                        }
                        if fort_crypto::validate_unique_output_commitments(&s.output_commitments)
                            .is_err()
                            || s.output_commitments.iter().any(|cm| {
                                used_block_cms.contains(cm)
                                    || active_provider.has_note_commitment(cm).unwrap_or(true)
                            })
                        {
                            continue;
                        }
                        if let Some(ref sp) = s.fee_sponsor {
                            if used_sponsor_nonces.contains(&(sp.sponsor_id, sp.sponsor_nonce))
                                || active_provider
                                    .has_sponsor_nonce(&sp.sponsor_id, sp.sponsor_nonce)
                                    .unwrap_or(true)
                            {
                                continue;
                            }
                        }
                    }
                    let gas = tx.body.gas_limit;
                    let fits_gas = selected.is_empty()
                        || block_gas_used.saturating_add(gas) <= effective_block_gas;
                    let fits_wire = selected.is_empty()
                        || block_wire_bytes.saturating_add(wire_sz) <= max_block_wire_bytes;
                    if selected.len() < effective_max_txs && fits_gas && fits_wire {
                        if let TxKind::Shielded(ref s) = tx.body.kind {
                            used_block_nfs.extend(s.nullifiers.iter().copied());
                            used_block_cms.extend(s.output_commitments.iter().copied());
                            if let Some(ref sp) = s.fee_sponsor {
                                used_sponsor_nonces.insert((sp.sponsor_id, sp.sponsor_nonce));
                            }
                        }
                        used_block_tx_hashes.insert(txh);
                        block_gas_used = block_gas_used.saturating_add(gas);
                        block_wire_bytes = block_wire_bytes.saturating_add(wire_sz);
                        precomputed_tx_hashes.push(txh);
                        selected.push(tx);
                    }
                }
            }
        }

        let tip_policy = if active_params.shielded_proposer_tips {
            ProposerTipPolicy::V6Produce(self.config.proposer_shielded_address.as_ref())
        } else {
            ProposerTipPolicy::LegacyPublicAccount
        };

        let (mut exec_out, mut batch) = execute_block_staged_with_committee(
            self.config.chain_id,
            self.config.genesis_hash,
            height,
            effective_ts,
            proposer,
            &selected,
            active_provider.clone(),
            &self.vm.for_protocol(active_params.protocol_version),
            &fm_snapshot,
            active_params.max_tx_gas,
            self.config.allow_shielded,
            active_params.shielded_only,
            active_params.allow_fee_sponsorship,
            self.config.sponsor_epoch_blocks,
            active_params.fixed_resource_fees,
            active_params.allow_fip115_custody,
            tip_policy.clone(),
            covered_shielded_count,
            if precomputed_tx_hashes.len() == selected.len() {
                Some(precomputed_tx_hashes.clone())
            } else {
                None
            },
            Some(&self.config.trusted_validators),
        )
        .await?;

        // `ZK-001` (#9): If any included sealed batch yielded `paid_count == 0` during execution,
        // skip & evict that batch cleanly instead of aborting proposal construction!
        let mut need_rerun = false;
        if !included_seal_meta.is_empty() {
            let paid_weights = paid_seal_weights(&included_seal_meta, &exec_out.receipts);
            let mut zero_paid_batches: HashSet<[u8; 32]> = HashSet::new();
            for (&(bid, _orig_w), &(_, paid_w)) in
                included_seal_meta.iter().zip(paid_weights.iter())
            {
                if paid_w == 0 {
                    zero_paid_batches.insert(bid);
                }
            }
            if !zero_paid_batches.is_empty() {
                need_rerun = true;
                let mut new_selected: Vec<TxEnvelope> = Vec::with_capacity(selected.len());
                let mut new_pre_hashes: Vec<[u8; 32]> = Vec::with_capacity(precomputed_tx_hashes.len());
                let mut new_seals: Vec<fort_crypto::KoalaBatchSeal> = Vec::new();
                let mut new_seal_meta: Vec<([u8; 32], u64)> = Vec::new();
                let mut new_covered = 0usize;
                let mut cursor = 0usize;
                for ((bid, w), seal) in included_seal_meta
                    .into_iter()
                    .zip(included_seals.into_iter())
                {
                    let end = (cursor + w as usize).min(selected.len());
                    if !zero_paid_batches.contains(&bid) {
                        new_selected.extend_from_slice(&selected[cursor..end]);
                        if precomputed_tx_hashes.len() == selected.len() {
                            new_pre_hashes.extend_from_slice(&precomputed_tx_hashes[cursor..end]);
                        }
                        new_seals.push(seal);
                        new_seal_meta.push((bid, w));
                        new_covered = new_covered.saturating_add(end - cursor);
                    }
                    cursor = end;
                }
                if cursor < selected.len() {
                    new_selected.extend_from_slice(&selected[cursor..]);
                    if precomputed_tx_hashes.len() == selected.len() {
                        new_pre_hashes.extend_from_slice(&precomputed_tx_hashes[cursor..]);
                    }
                }
                selected = new_selected;
                precomputed_tx_hashes = new_pre_hashes;
                included_seals = new_seals;
                included_seal_meta = new_seal_meta;
                covered_shielded_count = new_covered;
                let mut q = self.sealed_batches.lock().unwrap();
                q.retain(|(bid, _)| !zero_paid_batches.contains(bid));
            }
        }

        // [H-1] Never propose a BFT block containing an unsponsored `FIP-115` `disclosed_value > 0`
        // tx that reverted with `gas_paid == 0`; evict it from the mempool and re-stage cleanly.
        let drop_indices: std::collections::HashSet<usize> = if !need_rerun {
            selected
                .iter()
                .zip(exec_out.receipts.iter())
                .enumerate()
                .filter_map(|(i, (tx, rcpt))| {
                    // Only drop trailing unbatched mempool txs (sealed batches never carry disclosed_value > 0)
                    if i >= covered_shielded_count && !rcpt.success && rcpt.gas_paid == 0 {
                        if let TxKind::Shielded(s) = &tx.body.kind {
                            if s.fee_sponsor.is_none()
                                && (s.disclosed_value.unwrap_or(0) > 0 || s.has_mode_b_deposit)
                            {
                                return Some(i);
                            }
                        }
                    }
                    None
                })
                .collect()
        } else {
            std::collections::HashSet::new()
        };
        if !drop_indices.is_empty() || need_rerun {
            if !drop_indices.is_empty() {
                let dropped_hashes: std::collections::HashSet<[u8; 32]> = drop_indices
                    .iter()
                    .map(|&i| selected[i].tx_hash())
                    .collect();
                let mut idx = 0usize;
                selected.retain(|_| {
                    let keep = !drop_indices.contains(&idx);
                    idx += 1;
                    keep
                });
                precomputed_tx_hashes.clear();
                {
                    let mut mp = self.mempool.lock().unwrap();
                    mp.queue
                        .retain(|(t, _)| !dropped_hashes.contains(&t.tx_hash()));
                    for h in &dropped_hashes {
                        mp.seen_hashes.remove(h);
                    }
                    mp.rebuild_indexes();
                }
            }
            let (rerun_out, rerun_batch) = execute_block_staged_with_committee(
                self.config.chain_id,
                self.config.genesis_hash,
                height,
                effective_ts,
                proposer,
                &selected,
                active_provider.clone(),
                &self.vm.for_protocol(active_params.protocol_version),
                &fm_snapshot,
                active_params.max_tx_gas,
                self.config.allow_shielded,
                active_params.shielded_only,
                active_params.allow_fee_sponsorship,
                self.config.sponsor_epoch_blocks,
                active_params.fixed_resource_fees,
                active_params.allow_fip115_custody,
                tip_policy,
                covered_shielded_count,
                None,
                Some(&self.config.trusted_validators),
            )
            .await?;
            exec_out = rerun_out;
            batch = rerun_batch;
        }

        // Stage ProverNetworkRegistry + Epoch/Beacon settlement + consensus `ChainMeta`/`ChainMetaExt`
        // & compute post-block roots off Tokio workers BEFORE header signing (`STORAGE-002`)!
        fm_snapshot.update_after_block(&exec_out.gas_by_target);
        let prev_meta = active_provider.get_chain_meta().unwrap_or_default();
        let next_supply_ext = Self::compute_next_supply_ext(
            active_provider.get_supply_ext()?,
            exec_out.total_sponsor_funded,
            exec_out.total_sponsor_debited,
            exec_out.total_deferred_escrowed,
            exec_out.total_deferred_released,
        )?;
        let (_, post_fee_supply_state) = self.next_supply_commitment(
            &active_params,
            &prev_meta,
            &next_supply_ext,
            exec_out.total_base_fee_burned,
            exec_out.total_priority_tips,
            exec_out.vesting_releases,
            exec_out.total_contract_burned,
            exec_out.total_custody_credit,
            exec_out.total_custody_debit,
        )?;
        let pending_votes_json = {
            let hist = self.history.read().unwrap();
            hist.readiness_votes
                .iter()
                .filter(|v| !next_activated.contains_key(&v.target_version))
                .filter_map(|v| serde_json::to_string(v).ok())
                .collect::<Vec<_>>()
        };
        let mut next_excluded = excluded_now.clone();
        for addr in &newly_excluded {
            if !next_excluded.contains(addr) {
                next_excluded.push(*addr);
            }
        }
        next_excluded.sort();
        next_excluded.dedup();
        let bootstrap_next_active = self.bootstrap_committee_with_excluded(&next_excluded);
        let consensus_meta_base = ChainMeta {
            height,
            last_block_hash: [0u8; 32],
            last_timestamp_ms: Some(effective_ts),
            active_protocol_version: active_params.protocol_version,
            min_base_fee: fm_snapshot.min_base_fee,
            hotspot_base_fees: fm_snapshot.hotspot_base_fees(),
            activated_upgrades: next_activated.clone(),
            finalized_height: height,
            finalized_block_hash: [0u8; 32],
            pending_upgrade_votes_json: pending_votes_json,
            history_synced_floor: self.history_synced_floor(),
            signed_checkpoint_hashes: prev_meta.signed_checkpoint_hashes,
            note_tree_epoch: prev_meta.note_tree_epoch,
            retained_epoch_note_roots: prev_meta.retained_epoch_note_roots,
            cert_sync_cursor: prev_meta.cert_sync_cursor,
            cert_sync_peer_cursors: prev_meta.cert_sync_peer_cursors,
            cert_reconcile_peer_cursors: prev_meta.cert_reconcile_peer_cursors,
            excluded_validators: next_excluded.clone(),
            last_bft_qc_statement_hash: prev_meta.last_bft_qc_statement_hash,
            supply_snapshot: post_fee_supply_state.clone(),
        };
        let proposer_bft_weight = selected_weighted_now
            .seats
            .iter()
            .find(|s| s.validator == proposer)
            .map(|s| u128::from(s.weight))
            .unwrap_or(1);
        let provider_c = active_provider.clone();
        let chain_id_c = self.config.chain_id;
        let genesis_hash_c = self.config.genesis_hash;
        let exec_roots_orig = exec_out.roots;
        let receipts_for_hash = exec_out.receipts.clone();
        let active_params_c = active_params.clone();
        let excluded_c = excluded_now;
        let next_excluded_c = next_excluded;
        let bootstrap_c = bootstrap_next_active;
        let local_upgrade_sig = self.config.protocol_schedule.local_upgrade_signal;
        let post_fee_supply_opt = post_fee_supply_state
            .clone()
            .map(crate::economics::SupplySnapshot::from);
        let (
            hdr_batch_seal_root,
            block_batch_seal,
            block_batch_seals,
            final_roots,
            hdr_beacon_root,
            hdr_storage_root,
            hdr_archive_root,
            hdr_supply_root,
            mut batch,
            tx_bodies,
            witnesses,
            txs_root,
            witness_root,
            receipts_root,
        ) = tokio::task::spawn_blocking(move || -> Result<_> {
            use rayon::prelude::*;
            let seal_refs: Vec<&fort_crypto::KoalaBatchSeal> =
                included_seals.iter().collect();
            let effective_seal_meta = if !included_seals.is_empty() {
                paid_seal_weights(&included_seal_meta, &receipts_for_hash)
            } else {
                Vec::new()
            };
            let (
                updated_roots,
                hdr_beacon_root,
                hdr_storage_root,
                hdr_archive_root,
                _final_supply_state,
                hdr_supply_root,
                _epoch_settled,
            ) = FortNode::stage_post_exec_subsystems(
                provider_c,
                chain_id_c,
                genesis_hash_c,
                height,
                proposer,
                local_upgrade_sig,
                &active_params_c,
                &excluded_c,
                &next_excluded_c,
                &bootstrap_c,
                proposer_bft_weight,
                post_fee_supply_opt,
                next_supply_ext,
                consensus_meta_base,
                &effective_seal_meta,
                &seal_refs,
                exec_roots_orig,
                &mut batch,
            )?;
            let (hdr_batch_seal_root, block_batch_seal, block_batch_seals, final_roots) =
                if !included_seals.is_empty() {
                    let root = crate::prover_network::compute_batch_seals_root(&seal_refs);
                    if included_seals.len() == 1 {
                        (
                            Some(root),
                            included_seals.into_iter().next(),
                            Vec::new(),
                            updated_roots,
                        )
                    } else {
                        (Some(root), None, included_seals, updated_roots)
                    }
                } else {
                    (None, None, Vec::new(), updated_roots)
                };

            let tx_hashes: Vec<[u8; 32]> = if precomputed_tx_hashes.len() == selected.len() {
                precomputed_tx_hashes
            } else {
                selected.par_iter().map(|e| e.tx_hash()).collect()
            };
            let empty_shielded_wit_digest = crate::types::TxWitness::Shielded(
                fort_crypto::ShieldedProof {
                    version: 3,
                    stark_proof: Vec::new(),
                },
            )
            .digest();
            let wit_hashes: Vec<[u8; 32]> = if covered_shielded_count == selected.len() {
                vec![empty_shielded_wit_digest; selected.len()]
            } else {
                let mut v = vec![empty_shielded_wit_digest; covered_shielded_count];
                v.extend(
                    selected[covered_shielded_count..]
                        .par_iter()
                        .map(|e| e.witness.digest())
                        .collect::<Vec<_>>(),
                );
                v
            };
            let receipt_hashes: Vec<[u8; 32]> =
                receipts_for_hash.par_iter().map(|r| r.digest()).collect();
            let txs_root = compute_list_root(&tx_hashes);
            let witness_root = compute_list_root(&wit_hashes);
            let receipts_root = compute_list_root(&receipt_hashes);
            let mut tx_bodies = Vec::with_capacity(selected.len());
            let mut witnesses = Vec::with_capacity(selected.len());
            for env in selected {
                tx_bodies.push(env.body);
                witnesses.push(env.witness);
            }
            Ok((
                hdr_batch_seal_root,
                block_batch_seal,
                block_batch_seals,
                final_roots,
                hdr_beacon_root,
                hdr_storage_root,
                hdr_archive_root,
                hdr_supply_root,
                batch,
                tx_bodies,
                witnesses,
                txs_root,
                witness_root,
                receipts_root,
            ))
        })
        .await
        .map_err(|e| anyhow!("build_block_proposal blocking stage failed: {e}"))??;

        let (hdr_parent_qc, hdr_ev_root, hdr_comm_root) = if active_params.enable_bft_consensus() {
            (
                parent_qc_hash,
                Some(compute_evidence_root(&valid_evidence)),
                Some(expected_comm_root),
            )
        } else {
            (None, None, None)
        };

        let mut header = BlockHeader {
            chain_id: self.config.chain_id,
            genesis_hash: if active_params.enable_bft_consensus() {
                Some(self.config.genesis_hash)
            } else {
                None
            },
            protocol_version: active_params.protocol_version,
            upgrade_signal: self.config.protocol_schedule.local_upgrade_signal,
            height,
            timestamp_ms: effective_ts,
            parent_hash,
            state_root: final_roots.state_root,
            accounts_root: final_roots.accounts_root,
            note_root: final_roots.note_root,
            nullifier_root: final_roots.nullifier_root,
            txs_root,
            witness_root,
            receipts_root,
            base_fee_burned: exec_out.total_base_fee_burned,
            priority_tips: exec_out.total_priority_tips,
            proposer,
            proposer_sig_alg: self.validator_signer.sig_alg(),
            proposer_pubkey: self.validator_signer.pubkey().to_vec(),
            proposer_sig: Vec::new(),
            round: if active_params.enable_bft_consensus() {
                round
            } else {
                0
            },
            parent_qc_hash: hdr_parent_qc,
            evidence_root: hdr_ev_root,
            committee_root: hdr_comm_root,
            supply_root: hdr_supply_root,
            batch_seal_root: hdr_batch_seal_root,
            beacon_root: hdr_beacon_root,
            storage_root: hdr_storage_root,
            archive_manifest_root: hdr_archive_root,
        };
        header.sign_with_signer(self.validator_signer.as_ref())?;
        let block_hash = header.block_hash();

        // `STORAGE-002`: Consensus fields of `batch.meta`, `batch.chain_meta_ext`, and `batch.supply_ext`
        // were already finalized BEFORE computing `final_roots`! Update ONLY non-consensus fields here.
        if let Some(ref mut meta) = batch.meta {
            meta.last_block_hash = block_hash;
            meta.finalized_height = height;
            meta.finalized_block_hash = block_hash;
        }
        let batch_arc = Arc::new(batch);
        let manifest_hash = {
            let prov_c = active_provider.clone();
            let b_c = batch_arc.clone();
            tokio::task::spawn_blocking(move || prov_c.preview_batch_manifest_hash(&b_c, &final_roots))
                .await
                .map_err(|e| anyhow!("build_block_proposal manifest worker panicked: {e}"))??
        };
        if tx_bodies.len() >= 1024 {
            let build_ms = build_t0.elapsed().as_millis() as u64;
            self.record_block_timing(serde_json::json!({
                "stage": "build",
                "height": height,
                "txs": tx_bodies.len(),
                "ms": build_ms,
            }));
            tracing::info!(
                height,
                txs = tx_bodies.len(),
                build_ms,
                "BFT_STAGE_TIMING build_block_proposal"
            );
        }

        let block = Block {
            header,
            txs: tx_bodies,
            witnesses,
            receipts: exec_out.receipts,
            proposer_tip_note: exec_out.proposer_tip_note,
            batch_seal: block_batch_seal,
            batch_seals: block_batch_seals,
            bft_qc: None,
            equivocation_evidence: valid_evidence,
        };

        Ok(StagedBlockProposal {
            block,
            batch: batch_arc,
            fee_market_after: fm_snapshot,
            next_activated,
            active_protocol_version: active_params.protocol_version,
            roots: final_roots,
            manifest_hash,
            parallel_waves: exec_out.parallel_waves,
            max_wave_width: exec_out.max_wave_width,
            newly_excluded,
            deferred_receipts: exec_out.deferred_receipts,
        })
    }

    /// BFT Stage 2 (`v0.6.0`): Validates a peer's block proposal WITHOUT mutating SQLite or RAM,
    /// returning a `StagedBlockProposal` ready for voting and later atomic commit.
    pub async fn validate_block_proposal(
        &self,
        block: &Block,
        max_clock_drift_ms: u64,
    ) -> Result<StagedBlockProposal> {
        self.validate_block_proposal_with_ancestors(block, max_clock_drift_ms, &[], None)
            .await
    }

    /// Chained HotStuff (`v0.8.3`): validates a peer's block proposal layered on top of
    /// 0..=K uncommitted QC-certified ancestor `StagedBlockProposal`s via `ChainedStateOverlay`.
    pub async fn validate_block_proposal_with_ancestors(
        &self,
        block: &Block,
        max_clock_drift_ms: u64,
        ancestors: &[StagedBlockProposal],
        expected_parent_qc_override: Option<Option<[u8; 32]>>,
    ) -> Result<StagedBlockProposal> {
        Box::pin(self.validate_block_proposal_with_ancestors_inner(
            block,
            max_clock_drift_ms,
            ancestors,
            expected_parent_qc_override,
        ))
        .await
    }

    async fn validate_block_proposal_with_ancestors_inner(
        &self,
        block: &Block,
        max_clock_drift_ms: u64,
        ancestors: &[StagedBlockProposal],
        expected_parent_qc_override: Option<Option<[u8; 32]>>,
    ) -> Result<StagedBlockProposal> {
        let (
            mut expected_height,
            mut expected_parent,
            mut prev_ts,
            mut next_activated,
            mut recent_headers,
            votes,
            mut excluded_now,
            latest_qc,
        ) = {
            let hist = self.history.read().unwrap();
            (
                hist.latest_height + 1,
                hist.last_block_hash,
                hist.last_timestamp_ms,
                hist.activated_upgrades.clone(),
                hist.recent_headers.iter().cloned().collect::<Vec<_>>(),
                hist.readiness_votes.clone(),
                hist.excluded_validators.clone(),
                hist.latest_bft_qc.clone(),
            )
        };
        let mut fm_snapshot = self.fee_market.read().unwrap().clone();
        let active_provider: Arc<dyn StateProvider> = if ancestors.is_empty() {
            self.provider.clone()
        } else {
            let committed_h = expected_height.saturating_sub(1);
            for anc in ancestors {
                if anc.block.header.height > committed_h {
                    recent_headers.push(anc.block.header.clone());
                    if recent_headers.len() > 256 {
                        recent_headers.remove(0);
                    }
                }
                for addr in &anc.newly_excluded {
                    if !excluded_now.contains(addr) {
                        excluded_now.push(*addr);
                    }
                }
            }
            excluded_now.sort();
            excluded_now.dedup();
            let top = ancestors.last().unwrap();
            expected_height = top.block.header.height + 1;
            expected_parent = top.block.header.block_hash();
            prev_ts = Some(top.block.header.timestamp_ms);
            next_activated = top.next_activated.clone();
            fm_snapshot = top.fee_market_after.clone();
            Arc::new(fort_state::ChainedStateOverlay::new(
                self.provider.clone(),
                ancestors
                    .iter()
                    .map(|a| (a.batch.clone(), a.roots))
                    .collect(),
            )?)
        };
        ensure!(
            block.header.chain_id == self.config.chain_id,
            "proposal chain_id mismatch"
        );
        if let Some(hdr_gen) = block.header.genesis_hash {
            ensure!(
                hdr_gen == self.config.genesis_hash,
                "proposal genesis_hash mismatch at height {expected_height} (CONSENSUS-010)"
            );
        }
        ensure!(
            block.header.height == expected_height,
            "proposal height {} != expected {expected_height}",
            block.header.height
        );
        ensure!(
            block.header.parent_hash == expected_parent,
            "proposal parent_hash mismatch at height {expected_height}"
        );
        if let Some(prev) = prev_ts {
            ensure!(
                block.header.timestamp_ms > prev,
                "proposal timestamp {} <= parent timestamp {prev}",
                block.header.timestamp_ms
            );
        }
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        // [A-M04] Allow `prev_ts + 1` even if the parent block itself had positive clock drift so
        // monotonic timestamps never wedge liveness across slightly skewed validators!
        let max_allowed_ts = now_ms
            .saturating_add(max_clock_drift_ms)
            .max(prev_ts.unwrap_or(0).saturating_add(1));
        ensure!(
            block.header.timestamp_ms <= max_allowed_ts,
            "proposal timestamp {} exceeds clock drift ceiling {max_allowed_ts}",
            block.header.timestamp_ms
        );
        ensure!(
            block.header.verify_proposer_sig(),
            "proposal proposer PQ signature invalid at height {expected_height}"
        );

        self.resolve_signaling_activations_with_provider(
            active_provider.clone(),
            &excluded_now,
            expected_height,
            &recent_headers,
            &votes,
            &mut next_activated,
        );
        // Hardcoded permanent non-downgrade floor: once Protocol V13 has been achieved,
        // NEVER accept or validate any block/proposal downgrading below V13 under any circumstances!
        crate::upgrade::ProtocolSchedule::enforce_v13_no_downgrade(
            active_provider.get_chain_meta()?.active_protocol_version,
            block.header.protocol_version,
        )?;
        self.config
            .protocol_schedule
            .validate_header_version(&block.header, &next_activated)?;
        let active_params = self
            .config
            .protocol_schedule
            .params_for_height_with_activations(expected_height, &next_activated)
            .clone();
        if active_params.protocol_version >= crate::upgrade::PROTOCOL_VERSION_V16_089 {
            ensure!(
                block.header.genesis_hash == Some(self.config.genesis_hash),
                "CONSENSUS-004: Protocol V16+ delta block {expected_height} requires genesis_hash bound to active network"
            );
        }

        let active_comm = self.active_committee_with_provider(active_provider.clone(), &excluded_now);
        let mut newly_excluded: Vec<Address> = Vec::new();
        if active_params.enable_bft_consensus() {
            let expected_comm_root = self.expected_committee_root_for_height_with_provider(
                &active_params,
                active_provider.clone(),
                &excluded_now,
            );
            ensure!(
                block.header.committee_root == Some(expected_comm_root),
                "proposal committee_root mismatch at height {expected_height}"
            );
            if let Some(expected_proposer) = self.expected_proposer_for_height_with_provider(
                expected_height,
                block.header.round,
                &active_params,
                active_provider.clone(),
                &excluded_now,
            ) {
                ensure!(
                    block.header.proposer == expected_proposer,
                    "proposal proposer {} != deterministic proposer {} at (h={expected_height}, r={})",
                    block.header.proposer.to_bech32m(),
                    expected_proposer.to_bech32m(),
                    block.header.round
                );
            }
            let expected_pqc = expected_parent_qc_override
                .unwrap_or_else(|| self.expected_parent_qc_hash(expected_height));
            ensure!(
                block.header.parent_qc_hash == expected_pqc,
                "proposal parent_qc_hash mismatch at height {expected_height}"
            );
            let _ = latest_qc;
            ensure!(
                block.equivocation_evidence.len() <= MAX_EVIDENCE_PER_BLOCK,
                "proposal exceeds MAX_EVIDENCE_PER_BLOCK"
            );
            ensure!(
                block.header.evidence_root == Some(compute_evidence_root(&block.equivocation_evidence)),
                "proposal evidence_root mismatch"
            );
            let already_excluded: HashSet<Address> = excluded_now.iter().copied().collect();
            let mut seen_ev_ids = HashSet::new();
            let mut seen_offenders = HashSet::new();
            for ev in &block.equivocation_evidence {
                ensure!(
                    seen_ev_ids.insert(ev.evidence_id()),
                    "proposal contains duplicate EquivocationEvidence"
                );
                ensure!(
                    ev.height() <= expected_height
                        && expected_height.saturating_sub(ev.height()) <= MAX_EVIDENCE_AGE_BLOCKS,
                    "proposal EquivocationEvidence height {} outside valid window",
                    ev.height()
                );
                ev.verify_for_protocol(
                    self.config.chain_id,
                    self.config.genesis_hash,
                    &active_comm,
                    active_params.protocol_version,
                )?;
                let offender = ev.offender();
                ensure!(
                    !already_excluded.contains(&offender),
                    "proposal replays EquivocationEvidence for already-excluded validator"
                );
                ensure!(
                    seen_offenders.insert(offender),
                    "proposal contains duplicate EquivocationEvidence for same offender"
                );
                newly_excluded.push(offender);
            }
        } else {
            ensure!(
                block.header.round == 0
                    && block.header.parent_qc_hash.is_none()
                    && block.header.evidence_root.is_none()
                    && block.header.committee_root.is_none()
                    && block.equivocation_evidence.is_empty()
                    && block.bft_qc.is_none(),
                "pre-V10 proposal cannot carry BFT header fields, QC, or equivocation_evidence"
            );
            ensure!(
                self.config.trusted_validators.is_empty()
                    || self.config.trusted_validators.contains(&block.header.proposer),
                "proposal from untrusted proposer"
            );
        }

        if !active_params.enable_fip104_supply_root() {
            ensure!(
                block.header.supply_root.is_none(),
                "pre-V11 proposal at height {expected_height} cannot carry FIP-104 supply_root"
            );
        }
        if active_params.protocol_version < crate::upgrade::PROTOCOL_VERSION_V13_080 {
            ensure!(
                block.header.batch_seal_root.is_none()
                    && block.header.beacon_root.is_none()
                    && block.header.storage_root.is_none()
                    && block.header.archive_manifest_root.is_none(),
                "pre-V13 proposal at height {expected_height} cannot carry V13 header commitments"
            );
        }

        ensure!(
            block.txs.len() == block.witnesses.len() && block.txs.len() == block.receipts.len(),
            "proposal txs/witnesses/receipts length mismatch"
        );
        ensure!(
            block.txs.len() <= active_params.max_txs_per_block,
            "proposal exceeds max_txs_per_block"
        );
        let mut total_declared_gas: u64 = 0;
        for body in &block.txs {
            active_params.check_deployment(&body.kind)?;
            total_declared_gas = total_declared_gas
                .checked_add(body.gas_limit)
                .ok_or_else(|| anyhow!("proposal gas_limit overflow"))?;
        }
        ensure!(
            total_declared_gas <= active_params.max_block_gas,
            "proposal declared gas exceeds max_block_gas"
        );
        // Offload CPU-heavy seal verification & parallel tx/witness root hashing off Tokio workers!
        let val_t0 = std::time::Instant::now();
        let (verified_seals_for_staging, attached_seals_owned, covered_shielded_count, envs, validated_tx_hashes) = {
            let provider_c = active_provider.clone();
            let chain_id = self.config.chain_id;
            let genesis_hash = self.config.genesis_hash;
            let block_c = block.clone();
            let pv = active_params.protocol_version;
            let allow_storage = active_params.allow_storage_consensus;
            let enable_multi = active_params.enable_multi_batch_seal();
            let max_seals = active_params.effective_max_batch_seals();
            let seal_cache_arc = self.sealed_batch_cache.clone();
            let tx_hash_cache_arc = self.sealed_batch_tx_hashes.clone();
            tokio::task::spawn_blocking(move || -> Result<_> {
                use rayon::prelude::*;
                let mut verified_seals_for_staging: Vec<([u8; 32], u64)> = Vec::new();
                let mut attached_seals_owned: Vec<fort_crypto::KoalaBatchSeal> = Vec::new();
                let mut covered_shielded_count: usize = 0;
                let mut cached_tx_hashes_opt: Option<Vec<[u8; 32]>> = None;
                let attached_seals = block_c.all_batch_seals()?;
                if !attached_seals.is_empty() {
                    ensure!(
                        pv >= crate::upgrade::PROTOCOL_VERSION_V13_080 && allow_storage,
                        "proposal carries unverified batch_seal before V13 activation"
                    );
                    let expected_root =
                        crate::prover_network::compute_batch_seals_root(&attached_seals);
                    ensure!(
                        block_c.header.batch_seal_root == Some(expected_root),
                        "proposal batch_seal_root mismatch at height {expected_height}"
                    );
                    // `[HIGH-04]` Snapshot matching `Arc<SealedBatch>` handles under a microsecond lock
                    // and DROP `sealed_batch_cache.lock()` BEFORE calling `verify_block_seals_with_cache_detailed`!
                    let cache_snapshot: HashMap<[u8; 32], Arc<crate::prover_network::SealedBatch>> = {
                        let cache_guard = seal_cache_arc.lock().unwrap();
                        let mut snap = HashMap::with_capacity(attached_seals.len());
                        for seal in &attached_seals {
                            let bid = crate::prover_network::compute_block_batch_id(
                                chain_id,
                                &seal.statements_root,
                                &seal.context_hash,
                            );
                            if let Some(sb) = cache_guard.1.get(&bid) {
                                snap.insert(bid, sb.clone());
                            }
                        }
                        snap
                    };
                    let pne = crate::prover_network::ProverNetworkEngine::new(provider_c);
                    let (verified_seals, covered, all_cache_hits) = pne
                        .verify_block_seals_with_cache_detailed_for_protocol(
                            chain_id,
                            genesis_hash,
                            block_c.header.height,
                            block_c.header.parent_hash,
                            &block_c.txs,
                            &attached_seals,
                            enable_multi,
                            max_seals,
                            Some(&cache_snapshot),
                            pv,
                        )?;
                    // `[CRIT-03]` Only reuse `tx_hash_cache_arc` when EVERY seal passed exact byte-equality cache hit!
                    if enable_multi && all_cache_hits && covered == block_c.txs.len() {
                        let hguard = tx_hash_cache_arc.lock().unwrap();
                        let mut acc: Vec<[u8; 32]> = Vec::with_capacity(covered);
                        let mut all_hit = true;
                        for (bid, weight) in &verified_seals {
                            if let Some(ch) = hguard.get(bid) {
                                if ch.len() == *weight as usize {
                                    acc.extend_from_slice(ch);
                                    continue;
                                }
                            }
                            all_hit = false;
                            break;
                        }
                        if all_hit && acc.len() == block_c.txs.len() {
                            cached_tx_hashes_opt = Some(acc);
                        }
                    }
                    verified_seals_for_staging = verified_seals;
                    attached_seals_owned = attached_seals.iter().map(|s| (*s).clone()).collect();
                    covered_shielded_count = if enable_multi { covered } else { 0 };
                } else if pv >= crate::upgrade::PROTOCOL_VERSION_V13_080 {
                    ensure!(
                        block_c.header.batch_seal_root.is_none(),
                        "proposal sets batch_seal_root without attached batch_seal at height {expected_height}"
                    );
                }

                let envs: Vec<TxEnvelope> = block_c
                    .txs
                    .into_iter()
                    .zip(block_c.witnesses.into_iter())
                    .map(|(body, witness)| TxEnvelope { body, witness })
                    .collect();
                let tx_hashes: Vec<[u8; 32]> = if let Some(ch) = cached_tx_hashes_opt {
                    ch
                } else {
                    envs.par_iter().map(|e| e.tx_hash()).collect()
                };
                let empty_shielded_wit_digest = crate::types::TxWitness::Shielded(
                    fort_crypto::ShieldedProof {
                        version: 3,
                        stark_proof: Vec::new(),
                    },
                )
                .digest();
                let all_stripped_empty = covered_shielded_count == envs.len()
                    && envs.iter().all(|e| {
                        matches!(
                            &e.witness,
                            crate::types::TxWitness::Shielded(p)
                                if p.version == 3 && p.stark_proof.is_empty()
                        )
                    });
                let wit_hashes: Vec<[u8; 32]> = if all_stripped_empty {
                    vec![empty_shielded_wit_digest; envs.len()]
                } else {
                    envs.par_iter().map(|e| e.witness.digest()).collect()
                };
                ensure!(
                    compute_list_root(&tx_hashes) == block_c.header.txs_root
                        && compute_list_root(&wit_hashes) == block_c.header.witness_root,
                    "proposal tx/witness root mismatch at height {expected_height}"
                );
                Ok((
                    verified_seals_for_staging,
                    attached_seals_owned,
                    covered_shielded_count,
                    envs,
                    tx_hashes,
                ))
            })
            .await
            .map_err(|e| anyhow!("validate_block_proposal seal/hash worker panicked: {e}"))??
        };

        // `Grok CONSENSUS-007`: Reject any tx already included in an uncommitted ancestor or
        // duplicated inside this proposal (strictly deterministic across pruned & archival nodes —
        // NEVER reject based on local-only receipt retention!).
        {
            let mut seen_tx_hashes: HashSet<[u8; 32]> = HashSet::with_capacity(validated_tx_hashes.len());
            for anc in ancestors {
                for (b, w) in anc.block.txs.iter().zip(anc.block.witnesses.iter()) {
                    seen_tx_hashes.insert(TxEnvelope::tx_hash_parts(b, w));
                }
            }
            for &txh in &validated_tx_hashes {
                ensure!(
                    seen_tx_hashes.insert(txh),
                    "proposal at height {expected_height} duplicates transaction {} from same block or uncommitted ancestor (CONSENSUS-007)",
                    hex::encode(txh)
                );
            }
        }

        fm_snapshot.set_min_base_fee(active_params.min_base_fee);
        let tip_policy = if active_params.shielded_proposer_tips {
            ProposerTipPolicy::V6Verify(block.proposer_tip_note.as_ref())
        } else {
            ensure!(
                block.proposer_tip_note.is_none(),
                "proposal attached proposer_tip_note before V6"
            );
            ProposerTipPolicy::LegacyPublicAccount
        };

        let (exec_out, mut batch) = execute_block_staged_with_committee(
            self.config.chain_id,
            self.config.genesis_hash,
            block.header.height,
            block.header.timestamp_ms,
            block.header.proposer,
            &envs,
            active_provider.clone(),
            &self.vm.for_protocol(active_params.protocol_version),
            &fm_snapshot,
            active_params.max_tx_gas,
            self.config.allow_shielded,
            active_params.shielded_only,
            active_params.allow_fee_sponsorship,
            self.config.sponsor_epoch_blocks,
            active_params.fixed_resource_fees,
            active_params.allow_fip115_custody,
            tip_policy,
            covered_shielded_count,
            Some(validated_tx_hashes),
            Some(&self.config.trusted_validators),
        )
        .await?;

        fm_snapshot.update_after_block(&exec_out.gas_by_target);
        let prev_meta = active_provider.get_chain_meta().unwrap_or_default();
        let next_supply_ext = Self::compute_next_supply_ext(
            active_provider.get_supply_ext()?,
            exec_out.total_sponsor_funded,
            exec_out.total_sponsor_debited,
            exec_out.total_deferred_escrowed,
            exec_out.total_deferred_released,
        )?;
        let (_, post_fee_supply_state) = self.next_supply_commitment(
            &active_params,
            &prev_meta,
            &next_supply_ext,
            exec_out.total_base_fee_burned,
            exec_out.total_priority_tips,
            exec_out.vesting_releases,
            exec_out.total_contract_burned,
            exec_out.total_custody_credit,
            exec_out.total_custody_debit,
        )?;
        let pending_votes_json = {
            let hist = self.history.read().unwrap();
            hist.readiness_votes
                .iter()
                .filter(|v| !next_activated.contains_key(&v.target_version))
                .filter_map(|v| serde_json::to_string(v).ok())
                .collect::<Vec<_>>()
        };
        let mut next_excluded = excluded_now.clone();
        for addr in &newly_excluded {
            if !next_excluded.contains(addr) {
                next_excluded.push(*addr);
            }
        }
        next_excluded.sort();
        next_excluded.dedup();
        let bootstrap_next_active = self.bootstrap_committee_with_excluded(&next_excluded);
        let block_hash = block.header.block_hash();
        let consensus_meta_base = ChainMeta {
            height: expected_height,
            last_block_hash: block_hash,
            last_timestamp_ms: Some(block.header.timestamp_ms),
            active_protocol_version: active_params.protocol_version,
            min_base_fee: fm_snapshot.min_base_fee,
            hotspot_base_fees: fm_snapshot.hotspot_base_fees(),
            activated_upgrades: next_activated.clone(),
            finalized_height: expected_height,
            finalized_block_hash: block_hash,
            pending_upgrade_votes_json: pending_votes_json,
            history_synced_floor: self.history_synced_floor(),
            signed_checkpoint_hashes: prev_meta.signed_checkpoint_hashes,
            note_tree_epoch: prev_meta.note_tree_epoch,
            retained_epoch_note_roots: prev_meta.retained_epoch_note_roots,
            cert_sync_cursor: prev_meta.cert_sync_cursor,
            cert_sync_peer_cursors: prev_meta.cert_sync_peer_cursors,
            cert_reconcile_peer_cursors: prev_meta.cert_reconcile_peer_cursors,
            excluded_validators: next_excluded.clone(),
            last_bft_qc_statement_hash: prev_meta.last_bft_qc_statement_hash,
            supply_snapshot: post_fee_supply_state.clone(),
        };
        let proposer_bft_weight = self
            .selected_weighted_committee_with_provider(active_provider.clone(), &excluded_now)
            .seats
            .iter()
            .find(|s| s.validator == block.header.proposer)
            .map(|s| u128::from(s.weight))
            .unwrap_or(1);
        let (
            final_roots,
            batch,
            computed_receipts_root,
            expected_beacon_root,
            expected_storage_root,
            expected_archive_root,
            expected_supply_root,
        ) = {
            let provider_c = active_provider.clone();
            let chain_id = self.config.chain_id;
            let genesis_hash = self.config.genesis_hash;
            let exec_roots = exec_out.roots;
            let rcpts_c = exec_out.receipts.clone();
            let active_params_c = active_params.clone();
            let excluded_c = excluded_now;
            let next_excluded_c = next_excluded;
            let bootstrap_c = bootstrap_next_active;
            let blk_height = block.header.height;
            let blk_proposer = block.header.proposer;
            let blk_upgrade_sig = block.header.upgrade_signal;
            let post_fee_supply_opt = post_fee_supply_state
                .clone()
                .map(crate::economics::SupplySnapshot::from);
            tokio::task::spawn_blocking(move || -> Result<_> {
                use rayon::prelude::*;
                let effective_verified = if !verified_seals_for_staging.is_empty() {
                    paid_seal_weights(&verified_seals_for_staging, &rcpts_c)
                } else {
                    Vec::new()
                };
                let seal_refs: Vec<&fort_crypto::KoalaBatchSeal> =
                    attached_seals_owned.iter().collect();
                let (
                    final_roots,
                    br,
                    sr,
                    ar,
                    _final_sup_st,
                    final_sup_root,
                    _epoch_settled,
                ) = FortNode::stage_post_exec_subsystems(
                    provider_c,
                    chain_id,
                    genesis_hash,
                    blk_height,
                    blk_proposer,
                    blk_upgrade_sig,
                    &active_params_c,
                    &excluded_c,
                    &next_excluded_c,
                    &bootstrap_c,
                    proposer_bft_weight,
                    post_fee_supply_opt,
                    next_supply_ext,
                    consensus_meta_base,
                    &effective_verified,
                    &seal_refs,
                    exec_roots,
                    &mut batch,
                )?;
                let receipt_hashes: Vec<[u8; 32]> =
                    rcpts_c.par_iter().map(|r| r.digest()).collect();
                let rroot = compute_list_root(&receipt_hashes);
                Ok((final_roots, batch, rroot, br, sr, ar, final_sup_root))
            })
            .await
            .map_err(|e| anyhow!("validate_block_proposal root worker panicked: {e}"))??
        };
        if active_params.protocol_version >= crate::upgrade::PROTOCOL_VERSION_V13_080 {
            ensure!(
                block.header.beacon_root == expected_beacon_root
                    && block.header.storage_root == expected_storage_root
                    && block.header.archive_manifest_root == expected_archive_root,
                "V13 proposal at height {expected_height} beacon/storage/archive header roots mismatch"
            );
        }
        // `[VM-AUD-06]` Reject blocks packing zero-fee reverting `disclosed_value > 0` calls
        // (prevents Byzantine proposers from replaying 0-gas reverting txs in every block).
        for (env, rcpt) in envs.iter().zip(exec_out.receipts.iter()) {
            if let TxKind::Shielded(ref s) = env.body.kind {
                if (s.disclosed_value.unwrap_or(0) > 0 || s.has_mode_b_deposit)
                    && !rcpt.success
                    && rcpt.gas_paid == 0
                {
                    bail!(
                        "proposal contains reverting FIP-115 deposit transaction with zero gas_paid at height {expected_height}"
                    );
                }
            }
        }
        ensure!(
            final_roots.state_root == block.header.state_root
                && final_roots.accounts_root == block.header.accounts_root
                && final_roots.note_root == block.header.note_root
                && final_roots.nullifier_root == block.header.nullifier_root
                && computed_receipts_root == block.header.receipts_root
                && exec_out.total_base_fee_burned == block.header.base_fee_burned
                && exec_out.total_priority_tips == block.header.priority_tips
                && block.receipts == exec_out.receipts,
            "proposal execution roots/receipts/fees diverged from signed header at height {expected_height}"
        );
        ensure!(
            block.header.supply_root == expected_supply_root,
            "proposal FIP-104 supply_root mismatch at height {expected_height}"
        );
        let batch_arc = Arc::new(batch);
        let manifest_hash = {
            let prov_c = active_provider.clone();
            let b_c = batch_arc.clone();
            tokio::task::spawn_blocking(move || prov_c.preview_batch_manifest_hash(&b_c, &final_roots))
                .await
                .map_err(|e| anyhow!("validate_block_proposal manifest worker panicked: {e}"))??
        };
        if block.txs.len() >= 1024 {
            let validate_ms = val_t0.elapsed().as_millis() as u64;
            self.record_block_timing(serde_json::json!({
                "stage": "validate",
                "height": expected_height,
                "txs": block.txs.len(),
                "ms": validate_ms,
            }));
            tracing::info!(
                height = expected_height,
                txs = block.txs.len(),
                validate_ms,
                "BFT_STAGE_TIMING validate_block_proposal"
            );
        }

        Ok(StagedBlockProposal {
            block: block.clone(),
            batch: batch_arc,
            fee_market_after: fm_snapshot,
            next_activated,
            active_protocol_version: active_params.protocol_version,
            roots: final_roots,
            manifest_hash,
            parallel_waves: exec_out.parallel_waves,
            max_wave_width: exec_out.max_wave_width,
            newly_excluded,
            deferred_receipts: exec_out.deferred_receipts,
        })
    }

    /// BFT Stage 3 (`v0.6.0`): Atomically commits a validated `StagedBlockProposal` together with
    /// its strict `> 2N/3` Commit `QuorumCertificate` and paired `FinalityCertificate` in ONE
    /// SQLite transaction — guaranteeing `certificates_complete: true` from Block 1!
    pub async fn commit_finalized_block(
        &self,
        mut staged: StagedBlockProposal,
        commit_qc: QuorumCertificate,
    ) -> Result<FinalityCertificate> {
        let height = staged.block.header.height;
        let block_hash = staged.block.header.block_hash();
        ensure!(
            height == self.latest_height() + 1,
            "commit_finalized_block height {height} != latest_height + 1 ({})",
            self.latest_height() + 1
        );
        // Verify QC against the pre-commit active committee (weighted on V13+ `[C-05]`).
        let active_comm = self.active_committee();
        self.verify_qc_for_height(&commit_qc, &active_comm)?;
        ensure!(
            commit_qc.vote_type == BftVoteType::Commit
                && commit_qc.height == height
                && commit_qc.block_hash == block_hash
                && commit_qc.roots == staged.roots
                && commit_qc.manifest_hash == staged.manifest_hash,
            "commit_qc statement does not match staged block at height {height}"
        );
        let cert = commit_qc.to_finality_certificate()?;
        let cert_json = serde_json::to_string(&cert)?;
        let cert_for_handover = cert.clone();
        let prev_ext_for_handover = self.provider.get_chain_meta_ext().ok();
        let qc_stmt_hash = commit_qc.statement_hash();

        let mut owned_batch = Arc::unwrap_or_clone(staged.batch);
        // [A-M06 / A-H05] Refresh local-only `ChainMeta` fields right before committing so
        // concurrent cert sync / history backfill / checkpoint watermarks are never overwritten,
        // and persist `last_bft_qc_statement_hash` durably for zero-retention restarts!
        if let Some(ref mut meta) = owned_batch.meta {
            if let Ok(fresh_meta) = self.provider.get_chain_meta() {
                meta.signed_checkpoint_hashes = fresh_meta.signed_checkpoint_hashes;
                meta.history_synced_floor = self.history_synced_floor();
                meta.cert_sync_cursor = fresh_meta.cert_sync_cursor;
                meta.cert_sync_peer_cursors = fresh_meta.cert_sync_peer_cursors;
                meta.cert_reconcile_peer_cursors = fresh_meta.cert_reconcile_peer_cursors;
            }
            meta.last_bft_qc_statement_hash = Some(qc_stmt_hash);
        }

        staged.block.bft_qc = Some(commit_qc.clone());
        let next_excluded = owned_batch
            .meta
            .as_ref()
            .map(|m| m.excluded_validators.clone())
            .unwrap_or_default();
        owned_batch.finality_cert_record = Some((height, cert_json));

        // Capture exact pre-commit `(note_epoch, leaf_offset)` so `FORTBK03:` compact blocks
        // transparently rehydrate & verify `encrypted_notes` across epoch rollovers (`STORAGE-003`),
        // disabling `FORTBK03:` whenever Phase 0 deferred / non-tx notes exist (`NEW-HIGH-01`).
        let pre_commit_note_epoch_len = Self::compact_block_note_layout(
            &staged.block,
            &owned_batch,
            self.provider
                .active_note_epoch_and_len()
                .ok()
                .or_else(|| {
                    owned_batch
                        .precomputed_transition
                        .as_ref()
                        .map(|pt| (self.provider.note_tree_epoch(), pt.base_note_len as u64))
                }),
        );

        // Offload block/receipt serialization AND durable SQLite `commit_batch` onto the blocking
        // thread pool so Tokio async worker threads driving HTTP RPC (`/status`, `/prover/status`,
        // `/healthz`) and BFT timers never stall during large block commits.
        let commit_t0 = std::time::Instant::now();
        let tx_count_log = staged.block.txs.len();
        let provider_for_commit = self.provider.clone();
        let retain_blocks = self.config.max_retained_blocks > 0;
        let block_for_commit = staged.block.clone();
        let committed_ev_ids: Vec<[u8; 32]> = staged
            .block
            .equivocation_evidence
            .iter()
            .map(|e| e.evidence_id())
            .collect();
        let local_val = self.validator_address();
        let deferred_receipts_for_commit = staged.deferred_receipts.clone();
        let signed_commit_qc = commit_qc.signatures.iter().any(|v| v.validator == local_val)
            || active_comm.contains(&local_val);
        let chain_id_commit = self.config.chain_id;
        let hist_for_commit = self.history.clone();
        let (encode_ms, sqlite_ms) = tokio::task::spawn_blocking(move || -> Result<(u64, u64)> {
            let enc_t0 = std::time::Instant::now();
            if retain_blocks {
                if let Ok(blk_json) = crate::packed::encode_block_storage_with_note_layout(
                    &block_for_commit,
                    None,
                    pre_commit_note_epoch_len,
                ) {
                    use rayon::prelude::*;
                    let rcpt_pairs: Vec<([u8; 32], String)> = block_for_commit
                        .receipts
                        .par_iter()
                        .filter_map(|r| {
                            crate::packed::encode_receipt_storage(r)
                                .ok()
                                .map(|j| (r.tx_hash, j))
                        })
                        .collect();
                    owned_batch.block_record = Some((height, blk_json, rcpt_pairs));
                }
            }
            let encode_ms = enc_t0.elapsed().as_millis() as u64;
            let sql_t0 = std::time::Instant::now();
            // Single crash-safe atomic commit of ledger + ChainMeta + block + receipts + finality_certificate!
            let committed_roots = provider_for_commit.commit_batch(owned_batch)?;
            ensure!(
                committed_roots.state_root == block_for_commit.header.state_root,
                "STORAGE-002: committed state_root diverged from finalized block header at height {height}"
            );
            // `Grok NETWORK-002`: Record block in hot history cache AND advance finalized head
            // watermark synchronously inside the same write lock so concurrent readers polling
            // `latest_height()` never observe `H > latest_height` or `get_block(H) == None`.
            {
                let mut hist = hist_for_commit.write().unwrap();
                {
                    const MAX_COMMITTED_NULLIFIER_HEIGHTS: usize = 16_384;
                    let nfs = Arc::new(Self::extract_committed_nullifiers_from_block(
                        &block_for_commit,
                    ));
                    if hist.committed_nullifiers.insert(height, nfs).is_none() {
                        hist.committed_nullifiers_order.push_back(height);
                    }
                    while hist.committed_nullifiers_order.len() > MAX_COMMITTED_NULLIFIER_HEIGHTS {
                        if let Some(old_h) = hist.committed_nullifiers_order.pop_front() {
                            hist.committed_nullifiers.remove(&old_h);
                        }
                    }
                }
                if retain_blocks {
                    if hist.blocks.insert(height, block_for_commit.clone()).is_none() {
                        hist.block_order.push_back(height);
                    }
                    hist.block_hashes.insert(block_hash, height);
                }
                if height >= hist.latest_height {
                    hist.latest_height = height;
                    hist.last_block_hash = block_hash;
                }
                if height >= hist.finalized_height {
                    hist.finalized_height = height;
                    hist.finalized_block_hash = block_hash;
                }
            }
            // `CONSENSUS-011`: Persist Phase 0 deferred execution receipts & emitted events!
            if !deferred_receipts_for_commit.is_empty() {
                provider_for_commit
                    .store_deferred_receipts(height, &deferred_receipts_for_commit)?;
            }
            // `CONSENSUS-002`: Write height-only finalized checkpoint watermark STRICTLY on CommitQC
            // finalization (never during multi-round Commit voting!).
            if signed_commit_qc {
                let _ = provider_for_commit.record_finalized_checkpoint(
                    chain_id_commit,
                    &local_val,
                    height,
                    block_hash,
                );
            }
            let _ = provider_for_commit.prune_bft_lock_states_below(
                chain_id_commit,
                &local_val,
                height.saturating_sub(4),
            );
            // `CONSENSUS-011`: Remove committed equivocation evidence from durable SQLite pool!
            for ev_id in &committed_ev_ids {
                let _ = provider_for_commit.remove_pending_evidence(ev_id);
            }
            let sqlite_ms = sql_t0.elapsed().as_millis() as u64;
            Ok((encode_ms, sqlite_ms))
        })
        .await
        .map_err(|e| anyhow::anyhow!("commit_finalized_block worker panicked: {e}"))??;
        self.maybe_record_epoch_handover(
            height,
            prev_ext_for_handover.as_ref(),
            cert_for_handover,
        );
        self.prune_pending_bft_blocks(height);
        if tx_count_log >= 1024 {
            let commit_total_ms = commit_t0.elapsed().as_millis() as u64;
            self.record_block_timing(serde_json::json!({
                "stage": "commit",
                "height": height,
                "txs": tx_count_log,
                "encode_ms": encode_ms,
                "sqlite_ms": sqlite_ms,
                "ms": commit_total_ms,
            }));
            tracing::info!(
                height,
                txs = tx_count_log,
                encode_ms,
                sqlite_ms,
                commit_total_ms,
                "BFT_STAGE_TIMING commit_finalized_block"
            );
        }
        *self.fee_market.write().unwrap() = staged.fee_market_after;
        *self.last_wave_stats.write().unwrap() = (staged.parallel_waves, staged.max_wave_width);
        if self.archiver.is_enabled() {
            self.archiver.enqueue_block(staged.block.clone());
        }

        // Remove committed txs and conflicting nullifiers/sponsor nonces from local mempool
        {
            let mut mp = self.mempool.lock().unwrap();
            if !mp.queue.is_empty() || !mp.seen_hashes.is_empty() {
                let mut spent_nfs: HashSet<[u8; 32]> = HashSet::new();
                let mut spent_sponsor_nonces: HashSet<([u8; 32], u64)> = HashSet::new();
                for (body, wit) in staged.block.txs.iter().zip(staged.block.witnesses.iter()) {
                    let h = TxEnvelope::tx_hash_parts(body, wit);
                    mp.seen_hashes.remove(&h);
                    if let TxKind::Shielded(ref s) = body.kind {
                        spent_nfs.extend(s.nullifiers.iter().copied());
                        if let Some(ref sp) = s.fee_sponsor {
                            spent_sponsor_nonces.insert((sp.sponsor_id, sp.sponsor_nonce));
                        }
                    }
                }
                {
                    let MempoolState {
                        queue, seen_hashes, ..
                    } = &mut *mp;
                    queue.retain(|(q, _)| {
                        let h = q.tx_hash();
                        if !seen_hashes.contains(&h) {
                            return false;
                        }
                        if let TxKind::Shielded(ref s) = q.body.kind {
                            if s.nullifiers.iter().any(|nf| spent_nfs.contains(nf)) {
                                seen_hashes.remove(&h);
                                return false;
                            }
                            if let Some(ref sp) = s.fee_sponsor {
                                if spent_sponsor_nonces.contains(&(sp.sponsor_id, sp.sponsor_nonce)) {
                                    seen_hashes.remove(&h);
                                    return false;
                                }
                            }
                        }
                        true
                    });
                }
                mp.rebuild_indexes();
            }
        }
        // Evict committed `SealedBatch`es and any queued batch with a now-spent nullifier
        {
            let mut committed_ids: HashSet<[u8; 32]> = HashSet::new();
            if let Ok(seals) = staged.block.all_batch_seals() {
                for s in seals {
                    committed_ids.insert(crate::prover_network::compute_block_batch_id(
                        self.config.chain_id,
                        &s.statements_root,
                        &s.context_hash,
                    ));
                }
            }
            let mut spent_nfs: HashSet<[u8; 32]> = HashSet::new();
            for body in &staged.block.txs {
                if let TxKind::Shielded(ref s) = body.kind {
                    spent_nfs.extend(s.nullifiers.iter().copied());
                }
            }
            if !committed_ids.is_empty() || !spent_nfs.is_empty() {
                let mut q = self.sealed_batches.lock().unwrap();
                q.retain(|(bid, sb)| {
                    if committed_ids.contains(bid) {
                        return false;
                    }
                    !sb.txs.iter().any(|b| match &b.kind {
                        TxKind::Shielded(s) => s.nullifiers.iter().any(|nf| spent_nfs.contains(nf)),
                        _ => false,
                    })
                });
            }
        }

        let tx_count = staged.block.txs.len();
        {
            let mut hist = self.history.write().unwrap();
            hist.latest_height = height;
            hist.last_block_hash = block_hash;
            hist.last_timestamp_ms = Some(staged.block.header.timestamp_ms);
            hist.finalized_height = height;
            hist.finalized_block_hash = block_hash;
            hist.activated_upgrades = staged.next_activated;
            hist.excluded_validators = next_excluded;
            hist.cached_checkpoint = None;
            hist.last_bft_qc_statement_hash = Some(qc_stmt_hash);
            hist.latest_bft_qc = Some(commit_qc);
            hist.latest_finality_cert = Some(cert.clone());
            hist.finality_certs.insert(height, cert.clone());
            while hist.finality_certs.len() > MAX_CACHED_FINALITY_CERTS {
                if let Some(oldest) = hist.finality_certs.keys().next().copied() {
                    hist.finality_certs.remove(&oldest);
                }
            }
            hist.recent_headers.push_back(staged.block.header.clone());
            while hist.recent_headers.len() > 256 {
                hist.recent_headers.pop_front();
            }
        }
        let block_ts_ms = staged.block.header.timestamp_ms;
        self.record_block_and_receipts_in_history(staged.block, false);
        self.observe_bft_quorum(height, block_hash, staged.roots, std::time::Instant::now());

        let _ = self.events_tx.send(BlockEvent {
            event: "block",
            chain_id: self.config.chain_id,
            height,
            finalized_height: height,
            timestamp_ms: block_ts_ms,
            state_root: hex::encode(staged.roots.state_root),
            accounts_root: hex::encode(staged.roots.accounts_root),
            note_root: hex::encode(staged.roots.note_root),
            nullifier_root: hex::encode(staged.roots.nullifier_root),
            tx_count,
        });
        let _ = self.finality_tx.send(cert.clone());
        Ok(cert)
    }

    /// Starts the background leader block producer ticking every `slot_interval` (250ms–500ms).
    pub fn start_block_producer(&self, produce_empty_blocks: bool) -> BlockProducerHandle {
        let (tx, mut rx) = oneshot::channel::<()>();
        let node = self.clone();
        let interval = self.config.slot_interval;

        let join = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = &mut rx => break,
                    _ = ticker.tick() => {
                        if produce_empty_blocks || node.mempool_len() > 0 || node.has_due_deferred_now() {
                            if let Err(e) = node.produce_block_now().await {
                                tracing::warn!("block production error: {e}");
                            }
                        }
                    }
                }
            }
        });

        BlockProducerHandle {
            shutdown: Some(tx),
            join: Some(join),
        }
    }

    /// Replays and authenticates a witness-separated `Block` against `provider`, verifying the
    /// proposer signature, tx/witness roots, protocol schedule version, and all 4 state roots +
    /// receipt/fee commitments (`[P1-10]`, `[P0-01]`).
    pub async fn replay_block(
        block: &Block,
        genesis_hash: [u8; 32],
        provider: Arc<dyn StateProvider>,
        vm: &FortVm,
        fee_market: &LocalFeeMarket,
    ) -> Result<BlockExecutionOutput> {
        Self::replay_block_with_policy(
            block,
            genesis_hash,
            provider,
            vm,
            fee_market,
            &ProtocolSchedule::default(),
            &BTreeMap::new(),
            true,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn replay_block_with_policy(
        block: &Block,
        genesis_hash: [u8; 32],
        provider: Arc<dyn StateProvider>,
        vm: &FortVm,
        fee_market: &LocalFeeMarket,
        schedule: &ProtocolSchedule,
        activated_upgrades: &BTreeMap<u32, u64>,
        allow_shielded: bool,
    ) -> Result<BlockExecutionOutput> {
        Self::replay_block_with_committee(
            block,
            genesis_hash,
            provider,
            vm,
            fee_market,
            schedule,
            activated_upgrades,
            allow_shielded,
            &[],
        )
        .await
    }

    /// Replays and verifies a block with full V10–V14 BFT parity (`committee_root`, weighted or
    /// equal-weight proposer, `bft_qc` quorum & signatures, `equivocation_evidence`, `proposer_bft_weight`,
    /// `ChainMetaExt`, `SupplyStateExt`, and `STORAGE-002` post-commit `state_root` parity)
    /// (`MONETARY-001`, `CONSENSUS-012`, `STORAGE-002`).
    #[allow(clippy::too_many_arguments)]
    pub async fn replay_block_with_committee(
        block: &Block,
        genesis_hash: [u8; 32],
        provider: Arc<dyn StateProvider>,
        vm: &FortVm,
        fee_market: &LocalFeeMarket,
        schedule: &ProtocolSchedule,
        activated_upgrades: &BTreeMap<u32, u64>,
        allow_shielded: bool,
        trusted_validators: &[Address],
    ) -> Result<BlockExecutionOutput> {
        if !block.header.verify_proposer_sig() {
            bail!("replay rejected block with invalid proposer signature");
        }
        schedule.validate_header_version(&block.header, activated_upgrades)?;
        let active_params = schedule
            .params_for_height_with_activations(block.header.height, activated_upgrades)
            .clone();
        if active_params.protocol_version >= crate::upgrade::PROTOCOL_VERSION_V16_089 {
            ensure!(
                block.header.genesis_hash == Some(genesis_hash),
                "replay rejected V16 block {} missing or mismatched mandatory genesis_hash (CONSENSUS-004)",
                block.header.height
            );
        } else if let Some(hdr_gen) = block.header.genesis_hash {
            ensure!(
                hdr_gen == genesis_hash,
                "replay rejected block {} with mismatched genesis_hash (CONSENSUS-010)",
                block.header.height
            );
        }

        let prev_meta = provider.get_chain_meta().unwrap_or_default();
        let excluded_now = prev_meta.excluded_validators.clone();
        let excluded_set: HashSet<Address> = excluded_now.iter().copied().collect();
        let bootstrap_now = if trusted_validators.is_empty() {
            vec![block.header.proposer]
        } else {
            active_bft_committee(trusted_validators, &excluded_now)
        };
        let selected_now = {
            let meta_ext = provider.get_chain_meta_ext().unwrap_or_default();
            if let Some(ref persisted) = meta_ext.active_committee {
                // CONSENSUS-003: Keep persisted epoch seats unfiltered so the epoch quorum
                // denominator and `committee_root` stay immutable mid-epoch; `excluded_now` is
                // applied at vote/proposer verification time.
                let mut seats: Vec<crate::committee::WeightedSeat> =
                    crate::committee::SelectedCommittee::seats_from_persisted(persisted)
                        .into_iter()
                        .filter(|s| s.weight > 0)
                        .collect();
                seats.sort_by_key(|s| s.validator);
                if !seats.is_empty() {
                    let total_weight: u128 = seats.iter().map(|s| u128::from(s.weight)).sum();
                    let committee_root = crate::committee::compute_weighted_committee_root(&seats);
                    crate::committee::SelectedCommittee {
                        epoch: persisted.epoch,
                        seats,
                        total_weight,
                        committee_root,
                        frozen_fallback: persisted.frozen_fallback,
                        is_bootstrap_committee: persisted.is_bootstrap_committee,
                        churn_replaced: 0,
                    }
                } else {
                    Self::select_weighted_committee_for_settlement_static(
                        block.header.chain_id,
                        provider.clone(),
                        &excluded_now,
                        &[],
                        &bootstrap_now,
                    )
                }
            } else {
                let prev_seats: Vec<crate::committee::WeightedSeat> = meta_ext
                    .prev_committee
                    .as_ref()
                    .filter(|c| !c.is_bootstrap_committee)
                    .map(crate::committee::SelectedCommittee::seats_from_persisted)
                    .unwrap_or_default();
                Self::select_weighted_committee_for_settlement_static(
                    block.header.chain_id,
                    provider.clone(),
                    &excluded_now,
                    &prev_seats,
                    &bootstrap_now,
                )
            }
        };
        let eligible_seats: Vec<crate::committee::WeightedSeat> = selected_now
            .seats
            .iter()
            .filter(|s| !excluded_set.contains(&s.validator))
            .cloned()
            .collect();
        let active_comm: Vec<Address> =
            if (!selected_now.frozen_fallback || !selected_now.is_bootstrap_committee)
                && !eligible_seats.is_empty()
            {
                let mut v: Vec<Address> = eligible_seats.iter().map(|s| s.validator).collect();
                v.sort();
                v.dedup();
                v
            } else {
                bootstrap_now.clone()
            };

        // `CONSENSUS-012`: Mirror V10+ BFT checks (`committee_root`, weighted/unweighted proposer,
        // `equivocation_evidence`, and mandatory Commit `bft_qc`) identically to `apply_verified_block`!
        let mut newly_excluded: Vec<Address> = Vec::new();
        let mut verified_bft_cert: Option<(QuorumCertificate, FinalityCertificate)> = None;
        let have_pinned_roster = !trusted_validators.is_empty()
            || !selected_now.frozen_fallback
            || !selected_now.is_bootstrap_committee;
        if active_params.enable_bft_consensus()
            && (block.header.committee_root.is_some() || have_pinned_roster)
        {
            if have_pinned_roster {
                let expected_comm_root = if active_params.enable_weighted_bft_committee()
                    && (!selected_now.frozen_fallback
                        || !selected_now.is_bootstrap_committee
                        || active_params.protocol_version >= crate::upgrade::PROTOCOL_VERSION_V16_089)
                    && !selected_now.seats.is_empty()
                {
                    selected_now.committee_root
                } else {
                    compute_committee_root(&active_comm)
                };
                ensure!(
                    block.header.committee_root == Some(expected_comm_root),
                    "replay BFT block {} committee_root mismatch (CONSENSUS-012)",
                    block.header.height
                );
                let expected_proposer = if active_params.enable_weighted_bft_committee()
                    && (!selected_now.frozen_fallback || !selected_now.is_bootstrap_committee)
                    && !eligible_seats.is_empty()
                {
                    crate::committee::weighted_deterministic_proposer(
                        &eligible_seats,
                        block.header.height,
                        block.header.round,
                    )
                } else {
                    deterministic_proposer(&active_comm, block.header.height, block.header.round)
                };
                if let Some(exp_prop) = expected_proposer {
                    ensure!(
                        block.header.proposer == exp_prop,
                        "replay BFT block {} round {} proposer {} != expected {}",
                        block.header.height,
                        block.header.round,
                        block.header.proposer.to_bech32m(),
                        exp_prop.to_bech32m()
                    );
                }
            }
            ensure!(
                block.equivocation_evidence.len() <= MAX_EVIDENCE_PER_BLOCK,
                "replay BFT block {} exceeds MAX_EVIDENCE_PER_BLOCK",
                block.header.height
            );
            ensure!(
                block.header.evidence_root
                    == Some(compute_evidence_root(&block.equivocation_evidence)),
                "replay BFT block {} evidence_root mismatch",
                block.header.height
            );
            let already_excluded: HashSet<Address> = excluded_now.iter().copied().collect();
            let mut seen_ev_ids = HashSet::new();
            let mut seen_offenders = HashSet::new();
            for ev in &block.equivocation_evidence {
                ensure!(
                    seen_ev_ids.insert(ev.evidence_id()),
                    "replay BFT block {} duplicate EquivocationEvidence",
                    block.header.height
                );
                ensure!(
                    ev.height() <= block.header.height
                        && block.header.height.saturating_sub(ev.height())
                            <= MAX_EVIDENCE_AGE_BLOCKS,
                    "replay BFT block {} EquivocationEvidence outside valid window",
                    block.header.height
                );
                let ev_comm: &[Address] = if have_pinned_roster {
                    &active_comm
                } else {
                    &[]
                };
                ev.verify_for_protocol(
                    block.header.chain_id,
                    genesis_hash,
                    ev_comm,
                    active_params.protocol_version,
                )?;
                let offender = ev.offender();
                ensure!(
                    !already_excluded.contains(&offender),
                    "replay BFT block {} replays already-excluded validator evidence",
                    block.header.height
                );
                ensure!(
                    seen_offenders.insert(offender),
                    "replay BFT block {} duplicate EquivocationEvidence offender",
                    block.header.height
                );
                newly_excluded.push(offender);
            }
            let qc = block.bft_qc.as_ref().ok_or_else(|| {
                anyhow!(
                    "replay BFT block {} missing mandatory Commit bft_qc (CONSENSUS-012)",
                    block.header.height
                )
            })?;
            if active_params.protocol_version >= crate::upgrade::PROTOCOL_VERSION_V16_089 {
                let expected_profile = active_params.consensus_profile_digest();
                ensure!(
                    qc.profile == Some(expected_profile),
                    "replay V16 BFT block {} Commit QC profile mismatch (CONSENSUS-004)",
                    block.header.height
                );
            }
            if active_params.enable_weighted_bft_committee() && have_pinned_roster {
                qc.verify_weighted_with_excluded(
                    block.header.chain_id,
                    genesis_hash,
                    &selected_now.seats,
                    &excluded_now,
                )?;
            } else {
                let qc_comm: &[Address] = if have_pinned_roster { &active_comm } else { &[] };
                qc.verify(block.header.chain_id, genesis_hash, qc_comm)?;
            }
            ensure!(
                qc.vote_type == BftVoteType::Commit
                    && qc.height == block.header.height
                    && qc.protocol_version == block.header.protocol_version
                    && qc.timestamp_ms == block.header.timestamp_ms
                    && qc.block_hash == block.header.block_hash(),
                "replay BFT block {} attached QC statement mismatch",
                block.header.height
            );
            let cert = qc.to_finality_certificate()?;
            verified_bft_cert = Some((qc.clone(), cert));
        } else if !active_params.enable_bft_consensus() {
            ensure!(
                block.header.round == 0
                    && block.header.parent_qc_hash.is_none()
                    && block.header.evidence_root.is_none()
                    && block.header.committee_root.is_none()
                    && block.equivocation_evidence.is_empty()
                    && block.bft_qc.is_none(),
                "pre-V10 replay block {} cannot carry BFT header fields, QC, or equivocation_evidence",
                block.header.height
            );
        }

        if block.txs.len() != block.witnesses.len() || block.txs.len() != block.receipts.len() {
            bail!(
                "replay rejected block {} with mismatched txs/witnesses/receipts lengths",
                block.header.height
            );
        }
        if block.txs.len() > active_params.max_txs_per_block {
            bail!(
                "replay rejected block {} exceeding max_txs_per_block {}",
                block.header.height,
                active_params.max_txs_per_block
            );
        }
        let mut total_declared_gas: u64 = 0;
        for body in &block.txs {
            active_params.check_deployment(&body.kind)?;
            total_declared_gas = total_declared_gas
                .checked_add(body.gas_limit)
                .ok_or_else(|| anyhow!("replay block gas_limit sum overflow"))?;
        }
        if total_declared_gas > active_params.max_block_gas {
            bail!(
                "replay rejected block {} exceeding max_block_gas {}",
                block.header.height,
                active_params.max_block_gas
            );
        }
        let mut verified_seals_for_staging: Vec<([u8; 32], u64)> = Vec::new();
        let mut covered_shielded_count: usize = 0;
        let attached_seals = block.all_batch_seals()?;
        if !attached_seals.is_empty() {
            if active_params.protocol_version < crate::upgrade::PROTOCOL_VERSION_V13_080
                || !active_params.allow_storage_consensus
            {
                bail!(
                    "replay rejected block {} with unverified batch_seal before V13",
                    block.header.height
                );
            }
            let expected_root = crate::prover_network::compute_batch_seals_root(&attached_seals);
            ensure!(
                block.header.batch_seal_root == Some(expected_root),
                "replay block {} batch_seal_root mismatch",
                block.header.height
            );
            let pne = crate::prover_network::ProverNetworkEngine::new(provider.clone());
            let (verified_seals, covered) = pne.verify_block_seals_for_protocol(
                block.header.chain_id,
                genesis_hash,
                block.header.height,
                block.header.parent_hash,
                &block.txs,
                &attached_seals,
                active_params.enable_multi_batch_seal(),
                active_params.effective_max_batch_seals(),
                active_params.protocol_version,
            )?;
            verified_seals_for_staging = verified_seals;
            covered_shielded_count = if active_params.enable_multi_batch_seal() {
                covered
            } else {
                0
            };
        } else if active_params.protocol_version >= crate::upgrade::PROTOCOL_VERSION_V13_080 {
            ensure!(
                block.header.batch_seal_root.is_none(),
                "replay block {} sets batch_seal_root without attached batch_seal",
                block.header.height
            );
        }
        let envs: Vec<TxEnvelope> = block
            .txs
            .iter()
            .cloned()
            .zip(block.witnesses.iter().cloned())
            .map(|(body, witness)| TxEnvelope { body, witness })
            .collect();

        let tx_hashes: Vec<[u8; 32]> = envs.iter().map(|e| e.tx_hash()).collect();
        let wit_hashes: Vec<[u8; 32]> = block.witnesses.iter().map(|w| w.digest()).collect();
        if compute_list_root(&tx_hashes) != block.header.txs_root
            || compute_list_root(&wit_hashes) != block.header.witness_root
        {
            bail!("replay rejected block with tampered tx or witness root");
        }

        let tip_policy = if active_params.shielded_proposer_tips {
            ProposerTipPolicy::V6Verify(block.proposer_tip_note.as_ref())
        } else {
            if block.proposer_tip_note.is_some() {
                bail!(
                    "replay rejected block {} with proposer_tip_note before protocol v6 activation",
                    block.header.height
                );
            }
            ProposerTipPolicy::LegacyPublicAccount
        };

        let mut fm_next = fee_market.clone();
        fm_next.set_min_base_fee(active_params.min_base_fee);
        let bound_vm = vm
            .for_protocol(active_params.protocol_version)
            .with_chain_context(block.header.chain_id, genesis_hash);
        let (out, mut batch) = execute_block_staged_with_seals(
            block.header.chain_id,
            genesis_hash,
            block.header.height,
            block.header.timestamp_ms,
            block.header.proposer,
            &envs,
            provider.clone(),
            &bound_vm,
            &fm_next,
            active_params.max_tx_gas,
            allow_shielded,
            active_params.shielded_only,
            active_params.allow_fee_sponsorship,
            12_000,
            active_params.fixed_resource_fees,
            active_params.allow_fip115_custody,
            tip_policy,
            covered_shielded_count,
        )
        .await?;

        // `[VM-AUD-06]` / `CONSENSUS-012`: Mirror proposal validation's reverting zero-gas deposit check!
        for (env, rcpt) in envs.iter().zip(out.receipts.iter()) {
            if let TxKind::Shielded(ref s) = env.body.kind {
                if (s.disclosed_value.unwrap_or(0) > 0 || s.has_mode_b_deposit)
                    && !rcpt.success
                    && rcpt.gas_paid == 0
                {
                    bail!(
                        "replay rejected block {} containing reverting FIP-115 deposit with zero gas_paid",
                        block.header.height
                    );
                }
            }
        }
        fm_next.update_after_block(&out.gas_by_target);
        let next_supply_ext = Self::compute_next_supply_ext(
            provider.get_supply_ext()?,
            out.total_sponsor_funded,
            out.total_sponsor_debited,
            out.total_deferred_escrowed,
            out.total_deferred_released,
        )?;
        let post_fee_supply = if active_params.enable_fip104_supply_root() {
            let prev = prev_meta
                .supply_snapshot
                .clone()
                .map(crate::economics::SupplySnapshot::from)
                .unwrap_or_else(|| {
                    crate::economics::SupplySnapshot::genesis_baseline(block.header.chain_id)
                });
            Some(prev.apply_block_transition_full(
                block.header.chain_id,
                out.total_base_fee_burned,
                out.total_priority_tips,
                out.vesting_releases,
                out.total_contract_burned,
                out.total_custody_credit,
                out.total_custody_debit,
            )?)
        } else {
            None
        };
        let mut next_excluded = excluded_now.clone();
        for addr in &newly_excluded {
            if !next_excluded.contains(addr) {
                next_excluded.push(*addr);
            }
        }
        next_excluded.sort();
        next_excluded.dedup();
        let bootstrap_next = if trusted_validators.is_empty() {
            vec![block.header.proposer]
        } else {
            active_bft_committee(trusted_validators, &next_excluded)
        };
        let proposer_bft_weight = selected_now
            .seats
            .iter()
            .find(|s| s.validator == block.header.proposer)
            .map(|s| u128::from(s.weight))
            .unwrap_or(1);
        let block_hash = block.header.block_hash();
        let finalized_height = if verified_bft_cert.is_some()
            && block.header.height > prev_meta.finalized_height
        {
            block.header.height
        } else {
            prev_meta.finalized_height
        };
        let finalized_block_hash = if verified_bft_cert.is_some()
            && block.header.height > prev_meta.finalized_height
        {
            block_hash
        } else {
            prev_meta.finalized_block_hash
        };
        let next_qc_stmt_hash = verified_bft_cert
            .as_ref()
            .map(|(qc, _)| qc.statement_hash())
            .or(prev_meta.last_bft_qc_statement_hash);
        let consensus_meta_base = ChainMeta {
            height: block.header.height,
            last_block_hash: block_hash,
            last_timestamp_ms: Some(block.header.timestamp_ms),
            active_protocol_version: active_params.protocol_version,
            min_base_fee: fm_next.min_base_fee,
            hotspot_base_fees: fm_next.hotspot_base_fees(),
            activated_upgrades: activated_upgrades.clone(),
            finalized_height,
            finalized_block_hash,
            pending_upgrade_votes_json: prev_meta.pending_upgrade_votes_json,
            history_synced_floor: prev_meta.history_synced_floor,
            signed_checkpoint_hashes: prev_meta.signed_checkpoint_hashes,
            note_tree_epoch: prev_meta.note_tree_epoch,
            retained_epoch_note_roots: prev_meta.retained_epoch_note_roots,
            cert_sync_cursor: prev_meta.cert_sync_cursor,
            cert_sync_peer_cursors: prev_meta.cert_sync_peer_cursors,
            cert_reconcile_peer_cursors: prev_meta.cert_reconcile_peer_cursors,
            excluded_validators: next_excluded.clone(),
            last_bft_qc_statement_hash: next_qc_stmt_hash,
            supply_snapshot: post_fee_supply.clone().map(fort_state::SupplyState::from),
        };
        let effective_verified = if !verified_seals_for_staging.is_empty() {
            paid_seal_weights(&verified_seals_for_staging, &out.receipts)
        } else {
            Vec::new()
        };
        let (
            final_roots,
            expected_beacon_root,
            expected_storage_root,
            expected_archive_root,
            _final_supply_state,
            expected_supply_root,
            _epoch_settled,
        ) = FortNode::stage_post_exec_subsystems(
            provider.clone(),
            block.header.chain_id,
            genesis_hash,
            block.header.height,
            block.header.proposer,
            block.header.upgrade_signal,
            &active_params,
            &excluded_now,
            &next_excluded,
            &bootstrap_next,
            proposer_bft_weight,
            post_fee_supply,
            next_supply_ext,
            consensus_meta_base,
            &effective_verified,
            &attached_seals,
            out.roots,
            &mut batch,
        )?;
        if active_params.protocol_version >= crate::upgrade::PROTOCOL_VERSION_V13_080 {
            ensure!(
                block.header.beacon_root == expected_beacon_root
                    && block.header.storage_root == expected_storage_root
                    && block.header.archive_manifest_root == expected_archive_root,
                "replay mismatch at height {}: V13 beacon/storage/archive roots diverged from header",
                block.header.height
            );
        }

        let rcpt_hashes: Vec<[u8; 32]> = out.receipts.iter().map(|r| r.digest()).collect();
        if final_roots.state_root != block.header.state_root
            || final_roots.accounts_root != block.header.accounts_root
            || final_roots.note_root != block.header.note_root
            || final_roots.nullifier_root != block.header.nullifier_root
            || compute_list_root(&rcpt_hashes) != block.header.receipts_root
            || out.total_base_fee_burned != block.header.base_fee_burned
            || out.total_priority_tips != block.header.priority_tips
        {
            bail!(
                "replay mismatch at height {}: state_root or fee/receipt commitment diverged from header",
                block.header.height
            );
        }
        if active_params.enable_fip104_supply_root()
            && expected_supply_root != block.header.supply_root
        {
            bail!(
                "replay mismatch at height {}: FIP-104 supply_root diverged from header",
                block.header.height
            );
        }
        if block.receipts != out.receipts {
            bail!(
                "replay mismatch at height {}: supplied receipts differ from executed receipts",
                block.header.height
            );
        }
        if let Some((ref qc, ref cert)) = verified_bft_cert {
            let expected_manifest = provider.preview_batch_manifest_hash(&batch, &final_roots)?;
            ensure!(
                qc.manifest_hash == expected_manifest && qc.roots == final_roots,
                "replay BFT block {} Commit QC manifest/roots mismatch",
                block.header.height
            );
            if let Ok(cert_json) = serde_json::to_string(cert) {
                batch.finality_cert_record = Some((block.header.height, cert_json));
            }
        }
        let committed_roots = provider.commit_batch(batch)?;
        ensure!(
            committed_roots.state_root == block.header.state_root,
            "STORAGE-002: replay post-commit state_root diverged from header at height {}",
            block.header.height
        );
        if !out.deferred_receipts.is_empty() {
            provider.store_deferred_receipts(block.header.height, &out.deferred_receipts)?;
        }

        Ok(out)
    }
}

pub struct BlockProducerHandle {
    shutdown: Option<oneshot::Sender<()>>,
    join: Option<tokio::task::JoinHandle<()>>,
}

impl BlockProducerHandle {
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(j) = self.join.take() {
            let _ = j.await;
        }
    }
}


pub(crate) const ARCHIVE_4080: &[(u64, &str)] = &[
    (3, "55f83f3f47784525f986c6e616d4a61903cc1d1a3f554d412384309e347ab7e3"),
    (10, "d5bc0d055c90e642686e17239d436160e99ef7b86d639d6f606bfc2b0878dc1a"),
    (20, "5deff14a1170c918bbdc573c4cbf7fa1ff57a44c722f99fde19608e3bd02a094"),
    (21, "3ed67833e44c2496f77a950540db559c3aaae8b009c1946247f59c998a1e10ae"),
    (22, "ed20e8e9e0358df2ecbece0741e5a8a0afcff4f4e895490be7a5f70f6761ac4f"),
    (23, "beb8f36da3b9bd29ce1272e69039635026adcdffe961401ecc438717d9438e9d"),
    (24, "9e936fadbc9cbdbb009152a6ace4d6318eb36e536eb6763a7667081024ecea62"),
    (25, "242b22d79c0179bea48a9d0e737e992ff7776fe1f5c2b7878feafd9a59022be6"),
    (26, "55e7c01555c0ed4a9ae9fdf3403d4d79a320471708bf8d4d96a4e59dd2968d35"),
    (27, "57895ae37980bdb7cc7a04afc5928208bde28f90ffa8009310c519b549e6b2e5"),
    (28, "7be331e96e5c6474706493e77079d4ec1cb3ac0bc119deee48324b6470175d71"),
    (29, "11b50bd3d28098b75699967eb4c48b2a9957c9f2bbe31ce09426abe923a4c02a"),
    (30, "1393c25000698eb49cf397b945665d62fa0a2059a4f88fe9ab8fd5255c5c96c9"),
    (31, "264f2f2276834cc8460f96ed350c74870653d7f637936693838fcc4179a7df71"),
    (32, "0fc84eb7b7ebd5817a51fa4f8c83fceba0e52e4a6585c864aa817a3c2c00da05"),
    (33, "73013902ad3c43371e55afb20fcbf366c2fdd0eaa6822529b489be12f7764044"),
    (34, "1329967cdf0984f56cccdab8b508a8352dd812b2d1d617093bb8beaf9f1570a2"),
    (35, "7b43b4a8413bb6f11ef44017da459c39ef97cbffa27068cef0554b9ec9e8bcec"),
    (36, "8e130bed2a6d45cb06bc52d4cdc40926a95a348c7bd77d91684a38fd702d83d8"),
    (37, "e0a45b1594a568767d70de715f92a6bb94e0ce24bb9ba1ccc1be689d0ea2e20b"),
    (38, "68340631db5a178933672b83e91c31cc9e5925ddf0fec405fb3839d456861839"),
];

const RECOVERY_MANIFESTS: &[(u64, &str)] = &[
    (3, "228002586b9399acb13bf684c6d1faccecd327a1e5bb46e10b88f68f716d1594"),
    (10, "ec1f04682ae1c018b00989aae145fd1c7fb836e18ca0ca5669db1bf97a2164fb"),
    (20, "c7912d0cc8cab38013f1f0deac18827812da795037f8ad70ff987785a145e1dc"),
    (21, "b3c8fe468bed1a4f8ed6b47c6c5b5a6c999472c0ff20594eb9a297195031385a"),
    (22, "7c6da2b0b56113f65a3dad468bf62754a82e4cf44d3a96db1f7f2778d91eb3e0"),
    (23, "796fc69305ef973fc74d063401af204d7d9a4de103b22319382afdf69834a360"),
    (24, "c94bb3f1dd3b55d95064f446c55d7b447e61d0977fb40b63924160e463dcdff0"),
    (25, "faeda3f9a470f88eb18ca4fc36975a7648fc987a6a1462b20a0cb82d2433e229"),
    (26, "6af11e1ae2a9cbefe98e1a2ad06fbc55f8be0a8554ec8b623cf91ee8fb4a3730"),
    (27, "631064945a02d22cc421dcd33a95ae35a70269e3fd96bcea95cb637b787d8efa"),
    (28, "08e94b9e6c4ad42053db43596d726b118b88cd72e6451a951dd43e4b01294134"),
    (29, "af565994829d2d377f2d53b2b0b374c8437920adb09c1d6d93df65b5a6998d8c"),
    (30, "1fbda5cb6c7fcab0440c3a8fb15877fe627edd1593694a91699850e56dffc1c8"),
    (31, "0ad8da163c81b1ff8dc4bec78e9052786eefdf3c2b9af530bf127980029a3f49"),
    (32, "e67218039024ad74e70b79fc286cc004eadec7c4253b23743cf2a6efe0df8a74"),
    (33, "ffda9f04b5b35e0b928e24c1ce5e05968f3a2c8d73f115194ffccc713e9f1a2f"),
    (34, "43d5fb565c1a1ec3d6a6fe87aa9f3e33b20e3a2c0248ee4f5bcec55c894b57cd"),
    (35, "ce316205430d9b1a234c45a6d552afcf287da4885183ea240a9b475eae7899cb"),
    (36, "5b04b35fc3edf2095d31c6978c7a4896814e4c741101878543a9ab24cd436689"),
    (37, "c6ab024737192daf278234fd4fbce34038bdabf2130a5c2c915aadaf4af73a96"),
    (38, "63f880237228b674499dc998597d27d428006743e0d79fe174608be61db5f9d9"),
];

fn archive_present(rows: &[u64]) -> bool {
    ARCHIVE_4080.iter().all(|(h, _)| rows.binary_search(h).is_ok())
}

#[test]
fn sparse_public_index_preserves_every_checkpoint() {
    let mut rows: Vec<_> = ARCHIVE_4080.iter().map(|p| p.0).collect();
    assert!(archive_present(&rows));
    rows.retain(|h| *h != 35);
    rows.push(39);
    assert!(!archive_present(&rows));
    rows.push(35);
    rows.extend([1, 2]);
    rows.sort_unstable();
    assert!(archive_present(&rows));
}

/// Computes mempool ordering priority `(tip_per_gas, raw_tip)`.
///
/// `[WAVE-H01]` Under `FIP-100` (`fixed_resource_fees == true`, Protocol V11+), burned base fees
/// are strictly subtracted BEFORE dividing by `gas_limit` so attackers cannot front-run honest
/// zero-tip users at zero extra cost by shrinking `gas_limit`, and burned base fees on calls/deploys
/// can never invert priority against real proposer tips. Zero-tip transactions tie at `(0, 0)` and
/// preserve strict FIFO arrival order.
fn tx_mempool_priority(tx: &TxEnvelope, fixed_resource_fees: bool) -> (u128, u128) {
    let gl = (tx.body.gas_limit.max(1)) as u128;
    match &tx.body.kind {
        TxKind::Shielded(s) => {
            if fixed_resource_fees {
                if s.fee_sponsor.is_some() {
                    return (0, 0);
                }
                let base = required_shielded_base_fee(true, 0, tx.body.gas_limit, 0, s)
                    .unwrap_or(u128::MAX);
                let tip = s.fee.saturating_sub(base);
                (tip / gl, tip)
            } else {
                (s.fee / gl, s.fee)
            }
        }
        TxKind::Public(_) => (tx.body.gas_price, tx.body.gas_price),
        // Fee-free `TxKind::System` gets bounded low priority (never u128::MAX censorship over paying users!).
        TxKind::System(_) => (1, 0),
    }
}

#[cfg(test)]
mod v051_audit_tests {
    use super::*;
    use crate::scheduler::partition_parallel_waves;
    use crate::types::{FeeSponsorAuth, ShieldedTxBody, TxBody, TxWitness};
    use fort_crypto::{
        compute_value_commitment, random_bytes, ShieldedProof, ShieldedWallet, SpendWitness,
        StarkShieldedEngine,
    };
    use fort_state::{MemoryStateProvider, SponsorBudget};

    fn mk_sponsored_tx(
        chain_id: u64,
        genesis: [u8; 32],
        sponsor_kp: &PqKeypair,
        target: Address,
        nonce: u64,
        max_fee: u128,
        gas_limit: u64,
        expiry_height: u64,
    ) -> TxEnvelope {
        let mut body = TxBody {
            chain_id,
            gas_limit,
            gas_price: 10,
            read_set: vec![],
            write_set: vec![],
            kind: TxKind::Shielded(ShieldedTxBody {
                anchor_root: [0; 32],
                nullifiers: vec![],
                output_commitments: vec![],
                encrypted_notes: vec![],
                attached_value_commitment: [0; 32],
                disclosed_value: None,
                has_mode_b_deposit: false,
                fee: 0,
                caller_tag: [0u8; 32],
                target_contract: Some(target),
                deploy_salt: None,
                payload: vec![1, 2, 3, 4],
                fee_sponsor: None,
            }),
        };
        let digest = body.unsigned_sponsored_body_digest().unwrap();
        let auth = FeeSponsorAuth::sign(
            chain_id,
            genesis,
            [0xAA; 32],
            nonce,
            max_fee,
            expiry_height,
            Some(target),
            &digest,
            sponsor_kp,
        )
        .unwrap();
        if let TxKind::Shielded(ref mut s) = body.kind {
            s.fee_sponsor = Some(auth);
        }
        TxEnvelope {
            body,
            witness: TxWitness::Shielded(ShieldedProof {
                version: 3,
                stark_proof: vec![],
            }),
        }
    }

    #[tokio::test]
    async fn node_c01_and_h01_reject_tampered_receipts_batch_seal_and_timestamp() {
        let val_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let mut cfg = NodeConfig::devnet_default().unwrap();
        cfg.validator_key = val_kp.clone();
        cfg.trusted_validators = vec![val_kp.address()];
        let leader = FortNode::new(cfg.clone(), Arc::new(MemoryStateProvider::new()), FortVm::with_defaults().unwrap());
        let follower = FortNode::new(cfg, Arc::new(MemoryStateProvider::new()), FortVm::with_defaults().unwrap());

        let alice = ShieldedWallet::from_master_seed_with_kem(
            &fort_crypto::random_bytes::<32>().unwrap(),
            fort_crypto::KemAlg::MlKem768,
        )
        .unwrap();
        let bob = ShieldedWallet::from_master_seed_with_kem(
            &fort_crypto::random_bytes::<32>().unwrap(),
            fort_crypto::KemAlg::MlKem768,
        )
        .unwrap();
        let (note, leaf, _) = leader
            .mint_genesis_shielded_note(&alice.payment_address(), 1_000_000_000, b"gen")
            .unwrap();
        // Mirror identical genesis note into follower.
        let rec = leader.list_notes(0, 1).unwrap().pop().unwrap();
        let mut gb = StateWriteBatch::default();
        gb.new_notes.push((rec.commitment, rec.encrypted_note));
        follower.provider().commit_batch(gb).unwrap();

        let path = leader.note_merkle_path(leaf).unwrap().unwrap();
        let anchor_root = path.compute_root(&note.commitment());
        let (o0, e0) = EncryptedNote::seal(&bob.payment_address(), 100_000, NATIVE_FORT_ASSET_ID, b"p").unwrap();
        let (o1, e1) = EncryptedNote::seal(&alice.payment_address(), note.value - 100_000 - 5_000_000, NATIVE_FORT_ASSET_ID, b"c").unwrap();
        let (dsw, nf1) = alice.dummy_spend().unwrap();
        let vb = random_bytes::<32>().unwrap();
        let body = TxBody {
            chain_id: leader.chain_id(),
            gas_limit: 200_000,
            gas_price: 10,
            read_set: vec![],
            write_set: vec![],
            kind: TxKind::Shielded(ShieldedTxBody {
                anchor_root,
                nullifiers: vec![alice.nullifier_for(&note), nf1],
                output_commitments: vec![o0.commitment(), o1.commitment()],
                encrypted_notes: vec![e0, e1],
                attached_value_commitment: compute_value_commitment(0, &vb),
                disclosed_value: None,
                has_mode_b_deposit: false,
                fee: 5_000_000,
                caller_tag: alice.derive_caller_tag(&Address::ZERO, None),
                target_contract: None,
                deploy_salt: None,
                payload: vec![],
                fee_sponsor: None,
            }),
        };
        let proto = leader.active_protocol_params(1).protocol_version;
        let pi = body.shielded_public_inputs_for_protocol(leader.genesis_hash(), proto).unwrap();
        let pf = StarkShieldedEngine::prove_for_protocol(&alice, &[SpendWitness::real(note, path), dsw], &[o0, o1], 0, &vb, None, &pi, proto).unwrap();
        let env = TxEnvelope { body, witness: TxWitness::Shielded(pf) };
        let tx_hash = env.tx_hash();
        leader.submit_tx(env).unwrap();
        let blk1 = leader.produce_block_with_timestamp(1000).await.unwrap();

        // [NODE-C01] Tampering `block.receipts` while keeping signed header intact MUST be rejected!
        let mut tampered_rcpt = blk1.clone();
        tampered_rcpt.receipts[0].status = "ForgedStatus".into();
        assert!(follower.apply_verified_block(tampered_rcpt).await.is_err());
        assert_eq!(follower.latest_height(), 0);
        assert!(follower.get_receipt(&tx_hash).is_none());

        // [NODE-H01] Attaching unverified `batch_seal` MUST be rejected!
        let mut with_seal = blk1.clone();
        with_seal.batch_seal = Some(fort_crypto::KoalaBatchSeal {
            chain_id: leader.chain_id() as u32,
            batch_size: 2,
            statements_root: [1; 32],
            context_hash: [2; 32],
            prover_payout: [3; 32],
            verifier_id: [4; 32],
            seal_bytes: vec![9; 32],
        });
        assert!(follower.apply_verified_block(with_seal).await.is_err());

        // Valid block 1 applies cleanly.
        follower.apply_verified_block(blk1.clone()).await.unwrap();
        assert_eq!(follower.latest_height(), 1);

        // [NODE-H01] Non-monotonic timestamp on block 2 MUST be rejected!
        let mut blk2 = leader.produce_block_with_timestamp(2000).await.unwrap();
        blk2.header.timestamp_ms = 1000; // <= parent timestamp 1000!
        blk2.header.proposer_sig = val_kp.sign(&blk2.header.signing_digest()).unwrap();
        assert!(follower.apply_verified_block(blk2).await.is_err());
    }

    #[tokio::test]
    async fn node_c02_and_h07_sponsor_wave_serialization_mempool_flood_and_early_fail_nonce() {
        let mut cfg = NodeConfig::devnet_default().unwrap();
        cfg.protocol_schedule = ProtocolSchedule {
            base: ProtocolParams::v7_draft_sponsored(),
            upgrades: vec![],
            local_upgrade_signal: None,
        };
        let node = FortNode::new(cfg, Arc::new(MemoryStateProvider::new()), FortVm::with_defaults().unwrap());
        let sponsor = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let sponsor_id = FeeSponsorAuth::derive_sponsor_id(&sponsor.pubkey);
        node.register_sponsor_budget(SponsorBudget {
            sponsor_id,
            remaining_budget: 15_000_000,
            max_fee_per_tx: 10_000_000,
            max_spend_per_epoch: 15_000_000,
            epoch_spent: 0,
        })
        .unwrap();

        let target_a = Address([0xA1; 32]);
        let target_b = Address([0xB2; 32]);
        let tx1 = mk_sponsored_tx(node.chain_id(), node.genesis_hash(), &sponsor, target_a, 1, 10_000_000, 500_000, 10);
        let tx2 = mk_sponsored_tx(node.chain_id(), node.genesis_hash(), &sponsor, target_b, 2, 10_000_000, 500_000, 10);

        // [NODE-C02] Even with disjoint target contracts, same sponsor MUST serialize into 2 waves!
        let waves = partition_parallel_waves(&[tx1.clone(), tx2.clone()]);
        assert_eq!(waves.len(), 2, "same-sponsor txs MUST serialize across waves");

        // [NODE-H07] gas_limit <= pq_fuel MUST be rejected at pre-verification!
        let low_gas = mk_sponsored_tx(node.chain_id(), node.genesis_hash(), &sponsor, target_a, 99, 10_000_000, 10_000, 10);
        assert!(node.submit_tx(low_gas).is_err());

        // [NODE-H03] target_contract == Some(Address::ZERO) MUST be rejected!
        let zero_target = mk_sponsored_tx(node.chain_id(), node.genesis_hash(), &sponsor, Address::ZERO, 98, 10_000_000, 500_000, 10);
        assert!(node.submit_tx(zero_target).is_err());

        // [ZK-01 / VM-AUD-01] Mode A zero-note sponsored calls MUST reject non-zero caller_tag and `0x00000000` init!
        {
            let mut spoof = mk_sponsored_tx(node.chain_id(), node.genesis_hash(), &sponsor, target_a, 97, 10_000_000, 500_000, 10);
            if let TxKind::Shielded(ref mut s) = spoof.body.kind {
                s.caller_tag = [0x42; 32];
                s.fee_sponsor = None;
            }
            let digest = spoof.body.unsigned_sponsored_body_digest().unwrap();
            let auth = FeeSponsorAuth::sign(node.chain_id(), node.genesis_hash(), [0xAA; 32], 97, 10_000_000, 10, Some(target_a), &digest, &sponsor).unwrap();
            if let TxKind::Shielded(ref mut s) = spoof.body.kind { s.fee_sponsor = Some(auth); }
            assert!(node.submit_tx(spoof).is_err(), "Mode A with non-zero caller_tag must be rejected");

            let mut init_call = mk_sponsored_tx(node.chain_id(), node.genesis_hash(), &sponsor, target_a, 96, 10_000_000, 500_000, 10);
            if let TxKind::Shielded(ref mut s) = init_call.body.kind {
                s.payload = vec![0, 0, 0, 0, 1, 2];
                s.fee_sponsor = None;
            }
            let digest2 = init_call.body.unsigned_sponsored_body_digest().unwrap();
            let auth2 = FeeSponsorAuth::sign(node.chain_id(), node.genesis_hash(), [0xAA; 32], 96, 10_000_000, 10, Some(target_a), &digest2, &sponsor).unwrap();
            if let TxKind::Shielded(ref mut s) = init_call.body.kind { s.fee_sponsor = Some(auth2); }
            assert!(node.submit_tx(init_call).is_err(), "Mode A calling 0x00000000 init must be rejected");
        }

        // [NODE-C02] Admit tx1 (reserves 10M of 15M budget). Duplicate nonce 1 OR over-budget tx2 (10M + 10M > 15M) MUST fail!
        node.submit_tx(tx1.clone()).unwrap();
        let dup_nonce = mk_sponsored_tx(node.chain_id(), node.genesis_hash(), &sponsor, target_b, 1, 5_000_000, 500_000, 10);
        assert!(node.submit_tx(dup_nonce).is_err(), "duplicate pending sponsor nonce must be rejected");
        assert!(node.submit_tx(tx2).is_err(), "over-budget pending sponsor fees must be rejected");

        // [NODE-H07] Executing tx1 against missing contract (`ContractNotFound`) MUST consume sponsor nonce 1 and debit fee!
        let blk = node.produce_block_now().await.unwrap();
        assert!(!blk.receipts[0].success);
        assert_eq!(blk.receipts[0].status, "ContractNotFound");
        assert!(blk.receipts[0].gas_paid > 0, "sponsored early failure MUST debit sponsor fee");
        assert!(
            node.provider().has_sponsor_nonce(&sponsor_id, 1).unwrap(),
            "sponsored early failure MUST consume sponsor nonce to prevent free replay"
        );
        // Replaying tx1 is now strictly rejected!
        assert!(node.submit_tx(tx1).is_err());
    }

    #[tokio::test]
    async fn node_h02_and_h05_mempool_guards_and_export_sync_anti_equivocation() {
        let kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let mut cfg = NodeConfig::devnet_default().unwrap();
        cfg.validator_key = kp.clone();
        let provider = Arc::new(MemoryStateProvider::new());
        let node = FortNode::new(cfg, provider.clone(), FortVm::with_defaults().unwrap());

        // Mint genesis test note at height 0 before producing Block 1 (`MONETARY-006`).
        let alice = ShieldedWallet::from_master_seed_with_kem(
            &fort_crypto::random_bytes::<32>().unwrap(),
            fort_crypto::KemAlg::MlKem768,
        )
        .unwrap();
        let bob = ShieldedWallet::from_master_seed_with_kem(
            &fort_crypto::random_bytes::<32>().unwrap(),
            fort_crypto::KemAlg::MlKem768,
        )
        .unwrap();
        let (note, leaf, _) = node
            .mint_genesis_shielded_note(&alice.payment_address(), 500_000_000, b"h02")
            .unwrap();

        let blk1 = node.produce_block_with_timestamp(1000).await.unwrap();
        // Record conflicting hash at height 1 in signer watermark store -> export_sync_bundle MUST fail closed!
        provider
            .record_signed_checkpoint(node.chain_id(), &kp.address(), 1, [0xEE; 32])
            .unwrap();
        assert!(
            node.export_sync_bundle().is_err(),
            "export_sync_bundle MUST enforce anti-equivocation watermark"
        );
        assert_eq!(blk1.header.height, 1);

        // [NODE-H02] Unknown anchor_root and duplicate pending nullifiers rejected at submit_tx.
        let path = node.note_merkle_path(leaf).unwrap().unwrap();
        let good_root = path.compute_root(&note.commitment());
        let (o0, e0) = EncryptedNote::seal(&bob.payment_address(), 1000, NATIVE_FORT_ASSET_ID, b"1").unwrap();
        let (o1, e1) = EncryptedNote::seal(&alice.payment_address(), note.value - 1000 - 5_000_000, NATIVE_FORT_ASSET_ID, b"c").unwrap();
        let (dsw, nf1) = alice.dummy_spend().unwrap();
        let vb = random_bytes::<32>().unwrap();
        let mut body = TxBody {
            chain_id: node.chain_id(),
            gas_limit: 200_000,
            gas_price: 10,
            read_set: vec![],
            write_set: vec![],
            kind: TxKind::Shielded(ShieldedTxBody {
                anchor_root: [0x99; 32], // unknown root
                nullifiers: vec![alice.nullifier_for(&note), nf1],
                output_commitments: vec![o0.commitment(), o1.commitment()],
                encrypted_notes: vec![e0.clone(), e1.clone()],
                attached_value_commitment: compute_value_commitment(0, &vb),
                disclosed_value: None,
                has_mode_b_deposit: false,
                fee: 5_000_000,
                caller_tag: alice.derive_caller_tag(&Address::ZERO, None),
                target_contract: None,
                deploy_salt: None,
                payload: vec![],
                fee_sponsor: None,
            }),
        };
        assert!(node.submit_tx(TxEnvelope {
            body: body.clone(),
            witness: TxWitness::Shielded(ShieldedProof { version: 3, stark_proof: vec![] }),
        }).is_err());

        // Valid tx enters mempool; second tx spending the same nullifier while pending MUST be rejected!
        if let TxKind::Shielded(ref mut s) = body.kind {
            s.anchor_root = good_root;
        }
        let proto = node.active_protocol_params(1).protocol_version;
        let pi = body.shielded_public_inputs_for_protocol(node.genesis_hash(), proto).unwrap();
        let pf = StarkShieldedEngine::prove_for_protocol(&alice, &[SpendWitness::real(note.clone(), path.clone()), dsw], &[o0, o1], 0, &vb, None, &pi, proto).unwrap();
        node.submit_tx(TxEnvelope { body: body.clone(), witness: TxWitness::Shielded(pf) }).unwrap();

        // Build distinct tx (different dummy nullifier/change) spending the SAME real note nullifier!
        let (o2, e2) = EncryptedNote::seal(&bob.payment_address(), 2000, NATIVE_FORT_ASSET_ID, b"2").unwrap();
        let (o3, e3) = EncryptedNote::seal(&alice.payment_address(), note.value - 2000 - 5_000_000, NATIVE_FORT_ASSET_ID, b"c2").unwrap();
        let (dsw2, nf2) = alice.dummy_spend().unwrap();
        let vb2 = random_bytes::<32>().unwrap();
        let body2 = TxBody {
            chain_id: node.chain_id(),
            gas_limit: 200_000,
            gas_price: 10,
            read_set: vec![],
            write_set: vec![],
            kind: TxKind::Shielded(ShieldedTxBody {
                anchor_root: good_root,
                nullifiers: vec![alice.nullifier_for(&note), nf2],
                output_commitments: vec![o2.commitment(), o3.commitment()],
                encrypted_notes: vec![e2, e3],
                attached_value_commitment: compute_value_commitment(0, &vb2),
                disclosed_value: None,
                has_mode_b_deposit: false,
                fee: 5_000_000,
                caller_tag: alice.derive_caller_tag(&Address::ZERO, None),
                target_contract: None,
                deploy_salt: None,
                payload: vec![],
                fee_sponsor: None,
            }),
        };
        let pi2 = body2.shielded_public_inputs_for_protocol(node.genesis_hash(), proto).unwrap();
        let pf2 = StarkShieldedEngine::prove_for_protocol(&alice, &[SpendWitness::real(note, path), dsw2], &[o2, o3], 0, &vb2, None, &pi2, proto).unwrap();
        let err = node.submit_tx(TxEnvelope { body: body2, witness: TxWitness::Shielded(pf2) }).unwrap_err();
        assert!(err.to_string().contains("nullifier already pending"));
    }

    #[tokio::test]
    async fn v11_fip104_supply_root_header_commitment_and_tamper_rejection() {
        use crate::bft::BftVote;
        let kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let addr = kp.address();
        let mut cfg = NodeConfig::devnet_default().unwrap();
        cfg.validator_key = kp.clone();
        cfg.trusted_validators = vec![addr];
        cfg.protocol_schedule = ProtocolSchedule {
            base: ProtocolParams::v11_070_genesis_econ(),
            upgrades: vec![],
            local_upgrade_signal: None,
        };
        let node = FortNode::new(
            cfg.clone(),
            Arc::new(MemoryStateProvider::new()),
            FortVm::with_defaults().unwrap(),
        );
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;

        // Block 1 under V11 commits FIP-104 supply_root into BlockHeader (b"fort:blk:hdr:v5:")
        let staged = node
            .build_block_proposal(0, now_ms, None, vec![])
            .await
            .unwrap();
        assert_eq!(staged.block.header.protocol_version, 11);
        let expected_root =
            crate::economics::SupplySnapshot::genesis_baseline(node.chain_id()).supply_root();
        assert_eq!(staged.block.header.supply_root, Some(expected_root));

        // Tampering supply_root and re-signing MUST fail validate_block_proposal
        let mut follower_cfg = cfg.clone();
        follower_cfg.validator_key = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let follower = FortNode::new(
            follower_cfg,
            Arc::new(MemoryStateProvider::new()),
            FortVm::with_defaults().unwrap(),
        );
        let mut tampered = staged.block.clone();
        tampered.header.supply_root = Some([0xFF; 32]);
        let d = tampered.header.signing_digest();
        tampered.header.proposer_sig = kp.sign(&d).unwrap();
        let err = follower
            .validate_block_proposal(&tampered, 60_000)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("supply_root mismatch"),
            "unexpected error: {err}"
        );

        // Valid proposal validates & commits cleanly on follower, preserving SupplyState across snapshot!
        let f_staged = follower
            .validate_block_proposal(&staged.block, 60_000)
            .await
            .unwrap();
        let vote = BftVote::sign(
            follower.chain_id(),
            follower.genesis_hash(),
            11,
            1,
            0,
            BftVoteType::Commit,
            staged.block.header.block_hash(),
            staged.block.header.timestamp_ms,
            f_staged.roots,
            f_staged.manifest_hash,
            None,
            &kp,
        )
        .unwrap();
        let qc = QuorumCertificate::from_votes(&[vote]).unwrap();
        follower.commit_finalized_block(f_staged, qc).await.unwrap();
        assert_eq!(follower.supply_snapshot().supply_root(), expected_root);
        let snap = follower.provider().export_snapshot().unwrap();
        assert!(snap.meta.supply_snapshot.is_some());

        // Pre-V11 (V10) follower MUST reject any block carrying supply_root
        let mut v10_cfg = cfg;
        v10_cfg.protocol_schedule = ProtocolSchedule {
            base: ProtocolParams::v10_060_bft(),
            upgrades: vec![],
            local_upgrade_signal: None,
        };
        let v10_node = FortNode::new(
            v10_cfg,
            Arc::new(MemoryStateProvider::new()),
            FortVm::with_defaults().unwrap(),
        );
        let mut v10_staged = v10_node
            .build_block_proposal(0, now_ms, None, vec![])
            .await
            .unwrap();
        assert!(v10_staged.block.header.supply_root.is_none());
        v10_staged.block.header.supply_root = Some(expected_root);
        let d10 = v10_staged.block.header.signing_digest();
        v10_staged.block.header.proposer_sig = kp.sign(&d10).unwrap();
        let err10 = v10_node
            .validate_block_proposal(&v10_staged.block, 60_000)
            .await
            .unwrap_err();
        assert!(
            err10.to_string().contains("cannot carry FIP-104 supply_root"),
            "unexpected error: {err10}"
        );
    }

    #[test]
    fn bft_in_flight_commit_restart_continuity_allows_h_plus_1_and_rejects_gap_2() {
        let kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let mut cfg = NodeConfig::devnet_default().unwrap();
        cfg.validator_key = kp.clone();
        cfg.trusted_validators = vec![kp.address()];
        cfg.protocol_schedule = ProtocolSchedule::v10_bft_genesis();
        let provider: Arc<dyn StateProvider> = Arc::new(MemoryStateProvider::new());
        let node = FortNode::new(cfg, provider.clone(), FortVm::with_defaults().unwrap());
        assert_eq!(node.latest_height(), 0);

        // Simulate SIGTERM right after durably recording a BFT Commit vote for height 1 (= local_h + 1)
        // before committing block 1 to the local ledger: continuity MUST allow catching up height 1!
        let h1_hash = [0xAA; 32];
        node.record_bft_vote_durably(1, 0, BftVoteType::Commit, h1_hash)
            .unwrap();
        node.verify_signer_continuity()
            .expect("in-flight BFT commit at local_h + 1 must be allowed on restart");

        // A gap >= 2 (recorded height 2 while local_h == 0) MUST still fail closed!
        let h2_hash = [0xBB; 32];
        node.record_bft_vote_durably(2, 0, BftVoteType::Commit, h2_hash)
            .unwrap();
        let err = node.verify_signer_continuity().unwrap_err();
        assert!(
            err.to_string().contains("signer continuity violation"),
            "gap >= 2 must fail closed, got: {err}"
        );
    }

    #[tokio::test]
    async fn fip103_mode_b0_and_sponsor_registry_end_to_end() {
        use fort_crypto::{
            compute_value_commitment, fip4_selector, random_bytes, EncryptedNote, PqKeypair,
            ShieldedWallet, SigAlg, SpendWitness, StarkShieldedEngine, NATIVE_FORT_ASSET_ID,
            SHIELDED_CALLER_TAG_PROOF_VERSION,
        };
        use fort_state::{fip103_sponsor_registry_address, MemoryStateProvider};

        let kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let mut cfg = NodeConfig::devnet_default().unwrap();
        cfg.chain_id = 4314;
        cfg.genesis_hash = crate::default_genesis_hash(4314);
        cfg.validator_key = kp.clone();
        cfg.trusted_validators = vec![kp.address()];
        cfg.allow_shielded = true;
        cfg.protocol_schedule = ProtocolSchedule {
            base: ProtocolParams::v16_089_hardened(),
            upgrades: vec![],
            local_upgrade_signal: None,
        };
        let provider: Arc<dyn StateProvider> = Arc::new(MemoryStateProvider::new());
        let node = FortNode::new(cfg, provider.clone(), FortVm::with_defaults().unwrap());

        // Install deterministic Maranaia 5-pool vesting + FortitudeGrantsDAO at genesis
        const VESTING_WASM: &[u8] = include_bytes!("../../../contracts/TreasuryVesting.wasm");
        const DAO_WASM: &[u8] = include_bytes!("../../../contracts/FortitudeGrantsDAO.v0810.wasm");
        let auth_wallet = ShieldedWallet::generate().unwrap();
        let dao_addr = fort_state::treasury::dao_treasury_address_for_chain(4314);
        let auth_tag = auth_wallet.derive_caller_tag(&dao_addr, None);
        node.install_monetary_policy_genesis(
            fort_state::treasury::DEFAULT_MARANAIA_VESTING_GENESIS_MS,
            VESTING_WASM,
            DAO_WASM,
            auth_tag,
        )
        .await
        .unwrap();

        // Fund a treasury wallet with 100 FORT (shielded note) via canonical testnet genesis helper (`MONETARY-011`)
        let funder = ShieldedWallet::generate().unwrap();
        let hundred_fort: u128 = 100 * 1_000_000_000_000_000_000u128;
        let (seed_note, _seed_leaf, _) = node
            .mint_genesis_shielded_note(&funder.payment_address(), hundred_fort, b"sponsor-seed")
            .unwrap();

        // Paymaster keypair (ML-DSA-65)
        let sponsor_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let sponsor_id = FeeSponsorAuth::derive_sponsor_id(&sponsor_kp.pubkey);
        let deposit: u128 = 10 * 1_000_000_000_000_000_000u128; // 10 FORT
        let max_fee_per_tx: u128 = 50_000_000_000_000_000u128; // 0.05 FORT
        let max_spend_per_epoch: u128 = 5 * 1_000_000_000_000_000_000u128; // 5 FORT

        // 1. Fund sponsor budget on-chain via Layer 1 FIP-103 Sponsor Registry precompile
        let registry_addr = fip103_sponsor_registry_address();
        let leaf_idx = provider.list_notes(0, 100).unwrap().last().unwrap().leaf_index;
        let path = provider.note_merkle_path(leaf_idx).unwrap().unwrap();
        let anchor_root = path.compute_root(&seed_note.commitment());
        let gas_limit = 1_500_000u64;
        let fee: u128 = 50_000_000_000_000u128; // 0.00005 FORT (> 1.5M fuel fixed fee floor)
        let change = hundred_fort - deposit - fee;
        let (out_chg, enc_chg) = EncryptedNote::seal(
            &funder.payment_address(),
            change,
            NATIVE_FORT_ASSET_ID,
            b"chg",
        )
        .unwrap();
        let (out_dec, enc_dec) = EncryptedNote::seal_decoy().unwrap();
        let (dummy_sw, nf1) = funder.dummy_spend().unwrap();
        let nf0 = funder.nullifier_for(&seed_note);
        let val_blind = random_bytes::<32>().unwrap();
        let val_cm = compute_value_commitment(deposit, &val_blind);
        let funder_tag = funder.derive_caller_tag(&registry_addr, None);
        // `MONETARY-008`: Initial FORT103F sponsor registration requires ML-DSA-65 Proof-of-Possession!
        let pop_digest = fort_crypto::compute_fip103_sponsor_pop_digest(
            4314,
            &node.genesis_hash(),
            &sponsor_id,
            &funder_tag,
            max_fee_per_tx,
            max_spend_per_epoch,
            None,
        );
        let pop_sig = sponsor_kp.sign(&pop_digest).unwrap();
        let fund_payload = fort_state::encode_fip103_sponsor_fund_payload_with_pop(
            &sponsor_id,
            max_fee_per_tx,
            max_spend_per_epoch,
            None,
            0,
            &sponsor_kp.pubkey,
            &pop_sig,
        )
        .unwrap();
        let fund_body = TxBody {
            chain_id: 4314,
            gas_limit,
            gas_price: 1_000_000,
            read_set: vec![],
            write_set: vec![],
            kind: TxKind::Shielded(ShieldedTxBody {
                anchor_root,
                nullifiers: vec![nf0, nf1],
                output_commitments: vec![out_chg.commitment(), out_dec.commitment()],
                encrypted_notes: vec![enc_chg, enc_dec],
                attached_value_commitment: val_cm,
                disclosed_value: Some(deposit),
                has_mode_b_deposit: false,
                fee,
                caller_tag: funder_tag,
                target_contract: Some(registry_addr),
                deploy_salt: None,
                payload: fund_payload,
                fee_sponsor: None,
            }),
        };
        let proto = node.active_protocol_params(1).protocol_version;
        let fund_pi = fund_body.shielded_public_inputs_for_protocol(node.genesis_hash(), proto).unwrap();
        let fund_proof = StarkShieldedEngine::prove_for_protocol(
            &funder,
            &[SpendWitness::real(seed_note, path), dummy_sw],
            &[out_chg, out_dec],
            deposit,
            &val_blind,
            None,
            &fund_pi,
            proto,
        )
        .unwrap();
        let fund_env = TxEnvelope {
            body: fund_body,
            witness: TxWitness::Shielded(fund_proof),
        };
        let prev_qc = std::sync::Arc::new(std::sync::Mutex::new(None));
        let commit_bft_block = |ts_ms: u64| {
            let node = node.clone();
            let kp = kp.clone();
            let prev_qc = prev_qc.clone();
            async move {
                let pqc = *prev_qc.lock().unwrap();
                let staged = node
                    .build_block_proposal(0, ts_ms, pqc, vec![])
                    .await
                    .unwrap();
                let h = staged.block.header.height;
                let params = node.active_protocol_params(h);
                let prof = params.consensus_profile_digest();
                let sel = node.selected_weighted_committee();
                let croot = if !sel.seats.is_empty() {
                    crate::committee::compute_weighted_committee_root(&sel.seats)
                } else {
                    crate::bft::compute_committee_root(&node.active_committee())
                };
                let signer = fort_crypto::LocalKeypairSigner::new(kp.clone());
                let vote = crate::BftVote::sign_with_signer(
                    4314,
                    node.genesis_hash(),
                    staged.block.header.protocol_version,
                    Some(croot),
                    Some(prof),
                    h,
                    0,
                    crate::BftVoteType::Commit,
                    staged.block.header.block_hash(),
                    staged.block.header.timestamp_ms,
                    staged.roots,
                    staged.manifest_hash,
                    None,
                    &signer,
                )
                .unwrap();
                let qc = crate::QuorumCertificate::from_votes(&[vote]).unwrap();
                *prev_qc.lock().unwrap() = Some(qc.statement_hash());
                let blk = staged.block.clone();
                node.commit_finalized_block(staged, qc).await.unwrap();
                blk
            }
        };
        let base_ts = fort_state::treasury::DEFAULT_MARANAIA_VESTING_GENESIS_MS + 60_000;

        node.preflight_attached_value_call(&fund_env).await.unwrap();
        node.submit_tx(fund_env).unwrap();
        let blk1 = commit_bft_block(base_ts).await;
        assert!(blk1.receipts[0].success, "sponsor funding tx must succeed: {:?}", blk1.receipts[0]);
        let budget = provider.get_sponsor_budget(&sponsor_id).unwrap().unwrap();
        assert_eq!(budget.remaining_budget, deposit);
        assert_eq!(budget.max_fee_per_tx, max_fee_per_tx);
        assert_eq!(budget.max_spend_per_epoch, max_spend_per_epoch);

        // 2. Brand-new 0-FORT / 0-note wallet calls FortitudeGrantsDAO::registerParticipant via Mode B0 (v4)!
        let zero_balance_user = ShieldedWallet::generate().unwrap();
        let user_tag = zero_balance_user.derive_caller_tag(&dao_addr, None);
        let user_pay = zero_balance_user.payment_address();
        let forts3_str = user_pay.to_forts3().unwrap();
        // Extract raw 4-byte checksum matching _setRecv (`fort:forts3:v1: || 0x02 || spend_pk || viewing_ek`)
        let mut checksum_hash_in = Vec::with_capacity(15 + 1 + 32 + 1568);
        checksum_hash_in.extend_from_slice(b"fort:forts3:v1:");
        checksum_hash_in.push(fort_crypto::KEM_ALG_ML_KEM_1024);
        checksum_hash_in.extend_from_slice(&user_pay.spend_pk);
        checksum_hash_in.extend_from_slice(&user_pay.viewing_ek);
        let cksum = &fort_crypto::sha3_256(&checksum_hash_in)[0..4];
        assert!(forts3_str.starts_with("forts3:"));

        let mut reg_payload = Vec::new();
        reg_payload.extend_from_slice(&fip4_selector(
            "registerParticipant(string,string,bytes32,bytes32,bytes,bytes4)",
        ));
        let handle = b"zero_fort_builder";
        reg_payload.extend_from_slice(&(handle.len() as u16).to_le_bytes());
        reg_payload.extend_from_slice(handle);
        let uri = b"https://fortitude.grexie.com";
        reg_payload.extend_from_slice(&(uri.len() as u16).to_le_bytes());
        reg_payload.extend_from_slice(uri);
        reg_payload.extend_from_slice(&[0u8; 32]); // display_id linked via PoP in linkDisplayAddress
        reg_payload.extend_from_slice(&user_pay.spend_pk);
        reg_payload.extend_from_slice(&(user_pay.viewing_ek.len() as u16).to_le_bytes());
        reg_payload.extend_from_slice(&user_pay.viewing_ek);
        reg_payload.extend_from_slice(cksum);

        let build_mode_b0_tx = |wallet: &ShieldedWallet,
                                claimed_tag: [u8; 32],
                                payload: Vec<u8>,
                                nonce: u64,
                                target_scope: Option<Address>|
         -> TxEnvelope {
            let mut body = TxBody {
                chain_id: 4314,
                gas_limit: 1_500_000,
                gas_price: 1_000_000,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::Shielded(ShieldedTxBody {
                    anchor_root: [0u8; 32],
                    nullifiers: vec![],
                    output_commitments: vec![],
                    encrypted_notes: vec![],
                    attached_value_commitment: [0u8; 32],
                    disclosed_value: None,
                    has_mode_b_deposit: false,
                    fee: 0,
                    caller_tag: claimed_tag,
                    target_contract: Some(dao_addr),
                    deploy_salt: None,
                    payload,
                    fee_sponsor: None,
                }),
            };
            let proto_tag = node.active_protocol_params(node.latest_height() + 1).protocol_version;
            let pi = body.shielded_public_inputs_for_protocol(node.genesis_hash(), proto_tag).unwrap();
            let proof = StarkShieldedEngine::prove_caller_tag_for_protocol(wallet, None, &pi, proto_tag).unwrap();
            assert_eq!(proof.version, SHIELDED_CALLER_TAG_PROOF_VERSION);
            let unsigned = body.unsigned_sponsored_body_digest().unwrap();
            let auth = FeeSponsorAuth::sign(
                4314,
                node.genesis_hash(),
                fort_crypto::sha3_256(b"fort:grants:sponsor:v1:"),
                nonce,
                max_fee_per_tx,
                node.latest_height() + 32,
                target_scope,
                &unsigned,
                &sponsor_kp,
            )
            .unwrap();
            if let TxKind::Shielded(ref mut s) = body.kind {
                s.fee_sponsor = Some(auth);
            }
            TxEnvelope {
                body,
                witness: TxWitness::Shielded(proof),
            }
        };

        let tx_ok = build_mode_b0_tx(
            &zero_balance_user,
            user_tag,
            reg_payload.clone(),
            1,
            Some(dao_addr),
        );
        // Adversarial A: tampering payload after proving MUST fail!
        let mut tampered_payload = tx_ok.clone();
        if let TxKind::Shielded(ref mut s) = tampered_payload.body.kind {
            s.payload.push(0xFF);
            s.fee_sponsor = None;
        }
        let d_tamper = tampered_payload.body.unsigned_sponsored_body_digest().unwrap();
        let auth_tamper = FeeSponsorAuth::sign(
            4314,
            node.genesis_hash(),
            fort_crypto::sha3_256(b"fort:grants:sponsor:v1:"),
            2,
            max_fee_per_tx,
            node.latest_height() + 32,
            Some(dao_addr),
            &d_tamper,
            &sponsor_kp,
        )
        .unwrap();
        if let TxKind::Shielded(ref mut s) = tampered_payload.body.kind {
            s.fee_sponsor = Some(auth_tamper);
        }
        assert!(
            node.submit_tx(tampered_payload).is_err(),
            "Mode B0 proof must reject tampered payload"
        );

        // Adversarial B: wrong target_scope MUST fail!
        let bad_scope = build_mode_b0_tx(
            &zero_balance_user,
            user_tag,
            reg_payload.clone(),
            3,
            Some(Address([0xCC; 32])),
        );
        assert!(
            node.submit_tx(bad_scope).is_err(),
            "Mode B0 with mismatched target_scope must be rejected"
        );

        // Submit valid 0-FORT / 0-note Mode B0 registration!
        node.submit_tx(tx_ok.clone()).unwrap();
        let blk2 = commit_bft_block(base_ts + 2_000).await;
        assert!(
            blk2.receipts[0].success,
            "0-FORT Mode B0 registerParticipant must succeed: {:?}",
            blk2.receipts[0]
        );
        assert!(blk2.receipts[0].base_fee_burned > 0);
        assert_eq!(blk2.receipts[0].priority_tip, 0);

        let budget_after = provider.get_sponsor_budget(&sponsor_id).unwrap().unwrap();
        assert_eq!(
            budget_after.remaining_budget,
            deposit - blk2.receipts[0].base_fee_burned
        );
        assert!(provider.has_sponsor_nonce(&sponsor_id, 1).unwrap());
        // Replay of nonce 1 MUST fail!
        assert!(node.submit_tx(tx_ok).is_err());

        // Link display address via ML-DSA-65 proof-of-possession (`linkDisplayAddress`) and verify
        // on-chain DAO state recorded the exact authenticated non-zero caller_tag!
        let user_disp_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let mut disp_pre = Vec::with_capacity(13 + user_disp_kp.pubkey.len());
        disp_pre.extend_from_slice(b"fort:addr:v1:");
        disp_pre.extend_from_slice(&user_disp_kp.pubkey);
        let disp_bytes = fort_crypto::sha3_256(&disp_pre);
        let mut pop_pre = Vec::new();
        pop_pre.extend_from_slice(b"fort:grants:pop:v1:");
        pop_pre.extend_from_slice(&4314u64.to_le_bytes());
        pop_pre.extend_from_slice(dao_addr.as_bytes());
        pop_pre.extend_from_slice(&user_tag);
        pop_pre.extend_from_slice(&disp_bytes);
        let pop_sig = user_disp_kp.sign(&fort_crypto::sha3_256(&pop_pre)).unwrap();
        let mut link_pl = Vec::new();
        link_pl.extend_from_slice(&fip4_selector("linkDisplayAddress(bytes32,bytes,bytes)"));
        link_pl.extend_from_slice(&disp_bytes);
        link_pl.extend_from_slice(&(user_disp_kp.pubkey.len() as u16).to_le_bytes());
        link_pl.extend_from_slice(&user_disp_kp.pubkey);
        link_pl.extend_from_slice(&(pop_sig.len() as u16).to_le_bytes());
        link_pl.extend_from_slice(&pop_sig);
        let tx_link = build_mode_b0_tx(&zero_balance_user, user_tag, link_pl, 2, Some(dao_addr));
        node.submit_tx(tx_link).unwrap();
        let blk_link = commit_bft_block(base_ts + 3_000).await;
        assert!(
            blk_link.receipts[0].success,
            "Mode B0 linkDisplayAddress must succeed: {:?}",
            blk_link.receipts[0]
        );
        let budget_after = provider.get_sponsor_budget(&sponsor_id).unwrap().unwrap();

        let mut lookup_call = Vec::with_capacity(36);
        lookup_call.extend_from_slice(&fip4_selector("tagByDisplayAddr(bytes32)"));
        lookup_call.extend_from_slice(&disp_bytes);
        let view_res = node
            .call_contract_readonly(dao_addr, [0u8; 32], lookup_call)
            .await
            .unwrap();
        assert_eq!(view_res.as_slice(), user_tag.as_slice());

        // 3. Reverting Mode B0 call (e.g. non-authority calling setReputation) MUST still debit sponsor & consume nonce!
        let mut bad_auth_call = Vec::new();
        bad_auth_call.extend_from_slice(&fip4_selector("setReputation(tag32,u16,u64,u16)"));
        bad_auth_call.extend_from_slice(&user_tag);
        bad_auth_call.extend_from_slice(&10000u16.to_le_bytes());
        bad_auth_call.extend_from_slice(&1u64.to_le_bytes());
        bad_auth_call.extend_from_slice(&10000u16.to_le_bytes());
        let tx_revert = build_mode_b0_tx(
            &zero_balance_user,
            user_tag,
            bad_auth_call,
            4,
            Some(dao_addr),
        );
        node.submit_tx(tx_revert).unwrap();
        let blk3 = commit_bft_block(base_ts + 4_000).await;
        assert!(!blk3.receipts[0].success, "unauthorized setReputation must revert");
        assert!(blk3.receipts[0].base_fee_burned > 0);
        let budget_after_rev = provider.get_sponsor_budget(&sponsor_id).unwrap().unwrap();
        assert_eq!(
            budget_after_rev.remaining_budget,
            budget_after.remaining_budget - blk3.receipts[0].base_fee_burned
        );
        assert!(provider.has_sponsor_nonce(&sponsor_id, 4).unwrap());
    }

    #[test]
    fn network_003_readiness_vote_requires_trusted_roster_and_matching_genesis() {
        let trusted_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let untrusted_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let mut sched = crate::upgrade::ProtocolSchedule::v16_089_genesis();
        sched.local_upgrade_signal = Some(crate::upgrade::PROTOCOL_VERSION_V17_090);
        let mut cfg = NodeConfig::devnet_default().unwrap();
        cfg.chain_id = crate::FINAL_TESTNET_CHAIN_ID;
        cfg.genesis_hash = [0x11u8; 32];
        cfg.validator_key = trusted_kp.clone();
        cfg.trusted_validators = vec![trusted_kp.address()];
        cfg.protocol_schedule = sched;
        let node = FortNode::new(
            cfg,
            Arc::new(fort_state::MemoryStateProvider::new()),
            fort_vm::FortVm::with_defaults().unwrap(),
        );

        // Wrong genesis MUST fail pre-check before verification passes!
        let bad_gen_vote = crate::upgrade::SignedReadinessVote::sign_with_genesis(
            crate::FINAL_TESTNET_CHAIN_ID,
            Some([0x22u8; 32]),
            crate::upgrade::PROTOCOL_VERSION_V17_090,
            1,
            &trusted_kp,
        )
        .unwrap();
        assert!(
            node.record_readiness_vote(bad_gen_vote).is_err(),
            "NETWORK-003: wrong genesis hash must fail"
        );

        // Non-validator with correct genesis MUST be rejected BEFORE acceptance!
        let untrusted_vote = crate::upgrade::SignedReadinessVote::sign_with_genesis(
            crate::FINAL_TESTNET_CHAIN_ID,
            Some([0x11u8; 32]),
            crate::upgrade::PROTOCOL_VERSION_V17_090,
            1,
            &untrusted_kp,
        )
        .unwrap();
        assert!(
            node.record_readiness_vote(untrusted_vote).is_err(),
            "NETWORK-003: vote outside trusted_validators must be rejected"
        );

        // Valid vote from trusted roster on exact genesis succeeds.
        let valid_vote = crate::upgrade::SignedReadinessVote::sign_with_genesis(
            crate::FINAL_TESTNET_CHAIN_ID,
            Some([0x11u8; 32]),
            crate::upgrade::PROTOCOL_VERSION_V17_090,
            1,
            &trusted_kp,
        )
        .unwrap();
        assert!(node.record_readiness_vote(valid_vote).unwrap());
    }

    #[test]
    fn consensus_006_excluded_voter_is_stripped_from_signaling_activations() {
        let kps: Vec<PqKeypair> = (0..4)
            .map(|_| PqKeypair::generate(SigAlg::MlDsa65).unwrap())
            .collect();
        let roster: Vec<Address> = kps.iter().map(|k| k.address()).collect();
        let mut sched = crate::upgrade::ProtocolSchedule::v16_089_genesis();
        sched.local_upgrade_signal = Some(crate::upgrade::PROTOCOL_VERSION_V17_090);
        let mut cfg = NodeConfig::devnet_default().unwrap();
        cfg.chain_id = crate::FINAL_TESTNET_CHAIN_ID;
        cfg.genesis_hash = [0x33u8; 32];
        cfg.validator_key = kps[0].clone();
        cfg.trusted_validators = roster.clone();
        cfg.protocol_schedule = sched;
        let provider = Arc::new(fort_state::MemoryStateProvider::new());
        let mut voters = BTreeMap::new();
        voters.insert(roster[0], 1);
        voters.insert(roster[1], 2);
        voters.insert(roster[2], 3);
        let mut ext = fort_state::ChainMetaExt::default();
        ext.signaling_voters
            .insert(crate::upgrade::PROTOCOL_VERSION_V17_090, voters);
        let mut batch = fort_state::StateWriteBatch::default();
        batch.chain_meta_ext = Some(ext);
        provider.commit_batch(batch).unwrap();
        let node = FortNode::new(
            cfg,
            provider.clone(),
            fort_vm::FortVm::with_defaults().unwrap(),
        );
        // If roster[2] was equivocated/excluded before activation threshold completes, ONLY 2
        // eligible voters remain (< 3/4 quorum), so V17 must NOT activate via phantom voter!
        let mut next_activated = BTreeMap::new();
        node.resolve_signaling_activations_with_provider(
            provider,
            &[roster[2]],
            10,
            &[],
            &[],
            &mut next_activated,
        );
        assert!(
            next_activated.is_empty(),
            "CONSENSUS-006: excluded equivocator must not count toward signaling quorum: {next_activated:?}"
        );
    }

    #[tokio::test]
    async fn v090_dao_genesis_init_with_genesis_binds_genesis_hash_on_v17_while_preserving_v16_allocations_root() {
        use fort_crypto::{fip4_selector, PqKeypair, ShieldedWallet, SigAlg};
        use fort_state::MemoryStateProvider;

        const VESTING_WASM: &[u8] = include_bytes!("../../../contracts/TreasuryVesting.wasm");
        const DAO_LEGACY_WASM: &[u8] = include_bytes!("../../../contracts/FortitudeGrantsDAO.v0810.wasm");
        const DAO_V090_WASM: &[u8] = include_bytes!("../../../contracts/FortitudeGrantsDAO.v090.wasm");

        let kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let auth_wallet = ShieldedWallet::generate().unwrap();
        let dao_addr = fort_state::treasury::dao_treasury_address_for_chain(4314);
        let auth_tag = auth_wallet.derive_caller_tag(&dao_addr, None);

        // 1. V16 legacy path (maranaia-v0.8.10.json): uses 5-arg init() and keeps exact deterministic roots
        //    even across distinct genesis_hash values!
        let mut cfg_v16_a = NodeConfig::devnet_default().unwrap();
        cfg_v16_a.chain_id = 4314;
        cfg_v16_a.genesis_hash = [0x11u8; 32];
        cfg_v16_a.validator_key = kp.clone();
        cfg_v16_a.trusted_validators = vec![kp.address()];
        cfg_v16_a.protocol_schedule = ProtocolSchedule::v16_089_genesis();
        let node_v16_a = FortNode::new(cfg_v16_a, Arc::new(MemoryStateProvider::new()), FortVm::with_defaults().unwrap());
        let (_, _, roots_v16_a) = node_v16_a
            .install_monetary_policy_genesis(
                fort_state::treasury::DEFAULT_MARANAIA_VESTING_GENESIS_MS,
                VESTING_WASM,
                DAO_LEGACY_WASM,
                auth_tag,
            )
            .await
            .unwrap();

        let mut cfg_v16_b = NodeConfig::devnet_default().unwrap();
        cfg_v16_b.chain_id = 4314;
        cfg_v16_b.genesis_hash = [0x22u8; 32];
        cfg_v16_b.validator_key = kp.clone();
        cfg_v16_b.trusted_validators = vec![kp.address()];
        cfg_v16_b.protocol_schedule = ProtocolSchedule::v16_089_genesis();
        let node_v16_b = FortNode::new(cfg_v16_b, Arc::new(MemoryStateProvider::new()), FortVm::with_defaults().unwrap());
        let (_, _, roots_v16_b) = node_v16_b
            .install_monetary_policy_genesis(
                fort_state::treasury::DEFAULT_MARANAIA_VESTING_GENESIS_MS,
                VESTING_WASM,
                DAO_LEGACY_WASM,
                auth_tag,
            )
            .await
            .unwrap();
        assert_eq!(
            roots_v16_a, roots_v16_b,
            "V16 legacy install_monetary_policy_genesis must preserve exact maranaia-v0.8.10 allocations_root"
        );

        // 2. V17 hardened path (e.g., Mainnet 4134 / V17 genesis): binds self.genesis_hash() via initWithGenesis!
        let mut cfg_v17 = NodeConfig::devnet_default().unwrap();
        cfg_v17.chain_id = fort_state::treasury::MAINNET_CHAIN_ID;
        cfg_v17.genesis_hash = [0xABu8; 32];
        cfg_v17.validator_key = kp.clone();
        cfg_v17.trusted_validators = vec![kp.address()];
        cfg_v17.protocol_schedule = ProtocolSchedule::v17_090_genesis();
        let node_v17 = FortNode::new(cfg_v17, Arc::new(MemoryStateProvider::new()), FortVm::with_defaults().unwrap());
        let mainnet_auth_tag =
            fort_state::treasury::default_grants_dao_authority_tag_for_chain(
                fort_state::treasury::MAINNET_CHAIN_ID,
            )
            .unwrap();
        let (dao_4134, _, _) = node_v17
            .install_monetary_policy_genesis(
                fort_state::treasury::DEFAULT_MARANAIA_VESTING_GENESIS_MS,
                VESTING_WASM,
                DAO_V090_WASM,
                mainnet_auth_tag,
            )
            .await
            .unwrap();
        let res = node_v17
            .call_contract_readonly(dao_4134, [0u8; 32], fip4_selector("genesisHash()").to_vec())
            .await
            .unwrap();
        assert_eq!(
            res.as_slice(),
            &[0xABu8; 32],
            "V17 install_monetary_policy_genesis must bind genesisHash via initWithGenesis"
        );
    }

    #[test]
    fn zk_004_porep_10mib_wire_cap_allows_precommit_and_rejects_normal_tx() {
        use crate::types::{ShieldedTxBody, SystemTxAction, SystemTxBody, TxBody, TxWitness};
        use fort_crypto::{PqKeypair, ShieldedProof, SigAlg};
        use fort_state::MemoryStateProvider;

        let kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let mut cfg = NodeConfig::devnet_default().unwrap();
        cfg.chain_id = crate::FINAL_TESTNET_CHAIN_ID;
        cfg.genesis_hash = [0x44u8; 32];
        cfg.validator_key = kp.clone();
        cfg.trusted_validators = vec![kp.address()];
        cfg.allow_shielded = true;
        cfg.protocol_schedule = ProtocolSchedule::v17_090_genesis();
        let node = FortNode::new(
            cfg,
            Arc::new(MemoryStateProvider::new()),
            FortVm::with_defaults().unwrap(),
        );

        let ten_mib = 10 * 1024 * 1024usize;
        // 1. A 10 MiB normal shielded tx MUST fail the standard wire cap!
        let big_shielded_tx = TxEnvelope {
            body: TxBody {
                chain_id: node.chain_id(),
                gas_limit: 500_000,
                gas_price: 10,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::Shielded(ShieldedTxBody {
                    anchor_root: [0u8; 32],
                    nullifiers: vec![],
                    output_commitments: vec![],
                    encrypted_notes: vec![],
                    attached_value_commitment: [0u8; 32],
                    disclosed_value: None,
                    has_mode_b_deposit: false,
                    fee: 0,
                    caller_tag: [0u8; 32],
                    target_contract: Some(kp.address()),
                    deploy_salt: None,
                    payload: vec![0xAAu8; ten_mib],
                    fee_sponsor: None,
                }),
            },
            witness: TxWitness::Shielded(ShieldedProof {
                version: 3,
                stark_proof: vec![],
            }),
        };
        let pub_err = node
            .validate_tx_for_admission(&big_shielded_tx)
            .unwrap_err()
            .to_string();
        assert!(
            pub_err.contains("exceeds cap"),
            "normal 10 MiB tx must be rejected by wire size cap, got: {pub_err}"
        );

        // 2. A 10 MiB PoRep `PreCommitSector` system tx MUST pass the PoRep wire cap gate
        //    (subsequently failing PoRep/signature validation, never `exceeds cap`)!
        let porep_tx = TxEnvelope {
            body: TxBody {
                chain_id: node.chain_id(),
                gas_limit: 500_000,
                gas_price: 0,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::System(SystemTxBody {
                    sender: kp.address(),
                    epoch: 0,
                    seq: 0,
                    genesis_hash: Some(node.genesis_hash()),
                    action: SystemTxAction::PreCommitSector {
                        record: crate::porep::Fip106SectorRecord {
                            chain_id: node.chain_id(),
                            genesis_hash: node.genesis_hash(),
                            profile: [0x11u8; 32],
                            provider_pubkey: kp.pubkey.clone(),
                            sector_number: 1,
                            reg_epoch: 0,
                            reg_anchor: [0x22u8; 32],
                            beacon_0: [0x33u8; 32],
                            kind: 0,
                            assignment_id: [0u8; 32],
                            comm_d: [0x44u8; 32],
                            comm_c: [0x55u8; 32],
                            comm_r: [0x66u8; 32],
                            replaces_pc_id: [0u8; 32],
                            precommit_height: 1,
                            min_delay: 10,
                            prove_window: 100,
                        },
                        claimed_pc_id: [0x77u8; 32],
                        openings: vec![],
                        proof_bytes: vec![0xBBu8; ten_mib],
                        porep_signature: vec![0u8; 64],
                    },
                }),
            },
            witness: TxWitness::PqSig {
                sig_alg: kp.alg,
                pubkey: kp.pubkey.clone(),
                signature: vec![0u8; 64],
            },
        };
        let porep_err = node
            .validate_tx_for_admission(&porep_tx)
            .unwrap_err()
            .to_string();
        assert!(
            !porep_err.contains("exceeds cap"),
            "ZK-004: 10 MiB PoRep PreCommitSector must bypass standard cap and reach PoRep verification, got: {porep_err}"
        );
    }

    #[test]
    fn storage_004_epoch_handovers_persist_across_sqlite_restart_and_bind_state_root() {
        let dir = std::env::temp_dir().join(format!(
            "fort_storage_004_restart_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("node.sqlite");

        let gen_kps: Vec<PqKeypair> = (0..4)
            .map(|_| PqKeypair::generate(SigAlg::MlDsa65).unwrap())
            .collect();
        let gen_roster: Vec<Address> = gen_kps.iter().map(|k| k.address()).collect();
        let new_kps: Vec<PqKeypair> = (0..4)
            .map(|_| PqKeypair::generate(SigAlg::MlDsa65).unwrap())
            .collect();
        let mut cfg = NodeConfig::devnet_default().unwrap();
        cfg.trusted_validators = gen_roster.clone();
        cfg.validator_key = gen_kps[0].clone();
        cfg.protocol_schedule = ProtocolSchedule::v16_089_genesis();

        let prev_seats: Vec<crate::committee::WeightedSeat> = gen_kps
            .iter()
            .map(|k| crate::committee::WeightedSeat {
                validator: k.address(),
                operator_id: k.address().0,
                weight: 1,
            })
            .collect();
        let next_seats: Vec<crate::committee::WeightedSeat> = new_kps
            .iter()
            .map(|k| crate::committee::WeightedSeat {
                validator: k.address(),
                operator_id: k.address().0,
                weight: 250,
            })
            .collect();
        let to_persisted = |ep: u64, seats: &[crate::committee::WeightedSeat]| {
            fort_state::PersistedCommitteeSnapshot {
                epoch: ep,
                total_weight: seats.iter().map(|s| s.weight).sum(),
                frozen_fallback: false,
                is_bootstrap_committee: false,
                seats: seats
                    .iter()
                    .map(|s| fort_state::PersistedCommitteeSeat {
                        validator: s.validator,
                        operator_id: Address(s.operator_id),
                        weight: s.weight,
                    })
                    .collect(),
            }
        };

        {
            let provider = Arc::new(
                fort_state::SqliteStateProvider::open(&db_path).unwrap(),
            );
            let mut batch = StateWriteBatch::default();
            batch.meta = Some(ChainMeta {
                height: 10,
                active_protocol_version: crate::upgrade::PROTOCOL_VERSION_V16_089,
                ..ChainMeta::default()
            });
            batch.chain_meta_ext = Some(fort_state::ChainMetaExt {
                signaling_voters: std::collections::BTreeMap::new(),
                prev_committee: Some(to_persisted(0, &prev_seats)),
                active_committee: Some(to_persisted(1, &next_seats)),
            });
            let committed_roots = provider.commit_batch(batch).unwrap();
            let bh = [10u8; 32];
            let mh = [11u8; 32];
            let attestations = gen_kps[..3]
                .iter()
                .map(|kp| {
                    crate::sync::StateCheckpoint {
                        chain_id: cfg.chain_id,
                        genesis_hash: cfg.genesis_hash,
                        protocol_version: crate::upgrade::PROTOCOL_VERSION_V16_089,
                        height: 10,
                        timestamp_ms: 0,
                        block_hash: bh,
                        roots: committed_roots,
                        manifest_hash: mh,
                        validator: kp.address(),
                        sig_alg: kp.alg,
                        pubkey: kp.pubkey.clone(),
                        signature: Vec::new(),
                    }
                    .sign(kp)
                    .unwrap()
                })
                .collect();
            let cert = FinalityCertificate {
                chain_id: cfg.chain_id,
                genesis_hash: cfg.genesis_hash,
                height: 10,
                block_hash: bh,
                roots: committed_roots,
                manifest_hash: mh,
                attestations,
            };
            let node = FortNode::new(cfg.clone(), provider, FortVm::with_defaults().unwrap());
            node.maybe_record_epoch_handover(10, None, cert);
            let chain = node.collect_epoch_handover_chain();
            assert_eq!(chain.len(), 1);
            assert_eq!(chain[0].epoch, 1);
        }

        // Reopen DB from disk in a fresh FortNode instance and verify the handover chain survived
        // AND still verifies cryptographically!
        {
            let provider = Arc::new(
                fort_state::SqliteStateProvider::open(&db_path).unwrap(),
            );
            let node = FortNode::new(cfg.clone(), provider, FortVm::with_defaults().unwrap());
            let restarted_chain = node.collect_epoch_handover_chain();
            assert_eq!(
                restarted_chain.len(),
                1,
                "STORAGE-004: epoch_handovers must persist and reload across SqliteStateProvider restarts"
            );
            assert_eq!(restarted_chain[0].next_committee, next_seats);
            let verified = crate::snapshot::verify_epoch_handover_chain_weighted(
                cfg.chain_id,
                cfg.genesis_hash,
                20,
                &restarted_chain,
                Some(&gen_roster),
                None,
            )
            .expect("STORAGE-004: restarted handover chain must pass cryptographic state_root binding");
            assert_eq!(verified, next_seats);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
