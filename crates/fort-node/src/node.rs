use crate::archive::{BlockArchiver, NoopArchiver};
use crate::fee::LocalFeeMarket;
use crate::scheduler::{execute_block, parallel_pre_verify, BlockExecutionOutput};
use crate::sync::{DeltaSyncBundle, StateCheckpoint, StateSyncBundle};
use crate::types::{
    compute_list_root, default_genesis_hash, Block, BlockHeader, TxEnvelope, TxKind, TxReceipt,
    DEFAULT_CHAIN_ID, MAX_TX_GAS, MAX_TX_SERIALIZED_BYTES,
};
use crate::upgrade::{ProtocolParams, ProtocolSchedule};
use anyhow::{anyhow, bail, Result};
use fort_crypto::{
    Address, EncryptedNote, NoteMerklePath, PqKeypair, ShieldedNote, ShieldedPaymentAddress,
    SigAlg, NATIVE_FORT_ASSET_ID,
};
use fort_state::{
    AccessScope, Account, BlockOverlay, ChainMeta, FullStateSnapshot, ShieldedNoteRecord,
    StateProvider, StateRoots, StateWriteBatch,
};
use fort_vm::{ChainCallContext, FortVm, VmStatus};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::oneshot;

/// Default hard byte budget for the in-memory mempool (32 MiB — fits safely in 512 MiB Fargate tasks, `[P1-13]`).
pub const DEFAULT_MAX_MEMPOOL_BYTES: usize = 32 * 1024 * 1024;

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
    /// Explicit dev-only toggle for mock shielded proof verification (`[P0-01]`).
    /// MUST be `false` on any shared testnet/mainnet node until production PQ-ZK verifier ships!
    pub allow_devnet_mock_shielded: bool,
    /// Explicit authenticated validator set (`[P0-02]`). Empty = single-authority local devnet mode.
    pub trusted_validators: Vec<Address>,
    pub validator_key: PqKeypair,
}

impl NodeConfig {
    /// Local isolated devnet configuration (permits mock shielded proof fixtures for local unit tests).
    pub fn devnet_default() -> Result<Self> {
        let mut schedule = ProtocolSchedule::default();
        // Local isolated devnet runs v2 rules where mock shielded fixtures are permitted for local tests.
        schedule.upgrades.retain(|u| u.params.protocol_version <= 2);
        Ok(Self {
            chain_id: DEFAULT_CHAIN_ID,
            genesis_hash: default_genesis_hash(DEFAULT_CHAIN_ID),
            slot_interval: Duration::from_millis(300),
            max_txs_per_block: 1024,
            max_block_gas: 50_000_000,
            max_mempool_txs: 2_048,
            max_mempool_bytes: DEFAULT_MAX_MEMPOOL_BYTES,
            max_retained_blocks: 4_096,
            max_retained_receipts: 65_536,
            protocol_schedule: schedule,
            allow_devnet_mock_shielded: true,
            trusted_validators: Vec::new(),
            validator_key: PqKeypair::generate(SigAlg::MlDsa65)?,
        })
    }

    /// Shared network configuration (`--role validator`, `--role follower`, `--role rpc`):
    /// strictly rejects mock shielded transactions (`[P0-01]`) and enforces v0.2.0 consensus rules.
    pub fn shared_network_default() -> Result<Self> {
        let mut cfg = Self::devnet_default()?;
        cfg.protocol_schedule = ProtocolSchedule::default();
        cfg.allow_devnet_mock_shielded = false;
        Ok(cfg)
    }
}

struct MempoolState {
    queue: VecDeque<TxEnvelope>,
    seen_hashes: HashSet<[u8; 32]>,
    total_bytes: usize,
}

struct BlockHistory {
    latest_height: u64,
    last_block_hash: [u8; 32],
    last_timestamp_ms: Option<u64>,
    finalized_height: u64,
    finalized_block_hash: [u8; 32],
    activated_upgrades: BTreeMap<u32, u64>,
    recent_headers: VecDeque<BlockHeader>,
    blocks: HashMap<u64, Block>,
    block_order: VecDeque<u64>,
    receipts: HashMap<[u8; 32], TxReceipt>,
    receipt_order: VecDeque<[u8; 32]>,
}

/// Real-time chain head/block event pushed to WebSocket subscribers.
#[derive(Debug, Clone, serde::Serialize)]
pub struct BlockEvent {
    pub event: &'static str,
    pub chain_id: u64,
    pub height: u64,
    pub finalized_height: u64,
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
    provider: Arc<dyn StateProvider>,
    vm: FortVm,
    archiver: Arc<dyn BlockArchiver>,
    mempool: Arc<Mutex<MempoolState>>,
    fee_market: Arc<RwLock<LocalFeeMarket>>,
    history: Arc<RwLock<BlockHistory>>,
    last_wave_stats: Arc<RwLock<(usize, usize)>>,
    events_tx: tokio::sync::broadcast::Sender<BlockEvent>,
}

impl FortNode {
    pub fn new(config: NodeConfig, provider: Arc<dyn StateProvider>, vm: FortVm) -> Self {
        Self::with_archiver(config, provider, vm, Arc::new(NoopArchiver))
    }

    pub fn with_archiver(
        config: NodeConfig,
        provider: Arc<dyn StateProvider>,
        vm: FortVm,
        archiver: Arc<dyn BlockArchiver>,
    ) -> Self {
        // Hydrate durable ChainMeta (height, parent_hash, timestamp, local fee map, activations, finality)
        // directly from `StateProvider` on startup so SQLite reopens at exact committed state (`[P0-03]`)!
        let persisted_meta = provider.get_chain_meta().unwrap_or_default();
        let fee_market = LocalFeeMarket::from_persisted(
            persisted_meta.min_base_fee,
            persisted_meta.hotspot_base_fees.clone(),
        );
        Self {
            config: Arc::new(config),
            provider,
            vm,
            archiver,
            mempool: Arc::new(Mutex::new(MempoolState {
                queue: VecDeque::new(),
                seen_hashes: HashSet::new(),
                total_bytes: 0,
            })),
            fee_market: Arc::new(RwLock::new(fee_market)),
            history: Arc::new(RwLock::new(BlockHistory {
                latest_height: persisted_meta.height,
                last_block_hash: persisted_meta.last_block_hash,
                last_timestamp_ms: persisted_meta.last_timestamp_ms,
                finalized_height: persisted_meta.finalized_height,
                finalized_block_hash: persisted_meta.finalized_block_hash,
                activated_upgrades: persisted_meta.activated_upgrades,
                recent_headers: VecDeque::new(),
                blocks: HashMap::new(),
                block_order: VecDeque::new(),
                receipts: HashMap::new(),
                receipt_order: VecDeque::new(),
            })),
            last_wave_stats: Arc::new(RwLock::new((0, 0))),
            events_tx: tokio::sync::broadcast::channel(128).0,
        }
    }

    pub fn allow_devnet_mock_shielded(&self) -> bool {
        self.config.allow_devnet_mock_shielded
    }

    pub fn trusted_validators(&self) -> &[Address] {
        &self.config.trusted_validators
    }

    /// Subscribes to real-time `BlockEvent` notifications for WebSocket clients.
    pub fn subscribe_blocks(&self) -> tokio::sync::broadcast::Receiver<BlockEvent> {
        self.events_tx.subscribe()
    }

    /// Returns a snapshot `BlockEvent` describing the current chain tip.
    pub fn current_head_event(&self) -> Result<BlockEvent> {
        let roots = self.provider.state_roots()?;
        let (height, finalized_height) = {
            let h = self.history.read().unwrap();
            (h.latest_height, h.finalized_height)
        };
        Ok(BlockEvent {
            event: "head",
            chain_id: self.config.chain_id,
            height,
            finalized_height,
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

    pub fn active_protocol_params(&self, height: u64) -> ProtocolParams {
        let act = self.history.read().unwrap().activated_upgrades.clone();
        self.config
            .protocol_schedule
            .params_for_height_with_activations(height, &act)
            .clone()
    }

    pub fn finalized_height(&self) -> u64 {
        self.history.read().unwrap().finalized_height
    }

    pub fn record_finalized_head(&self, height: u64, block_hash: [u8; 32]) {
        let mut hist = self.history.write().unwrap();
        if height > hist.finalized_height {
            hist.finalized_height = height;
            hist.finalized_block_hash = block_hash;
            if let Ok(mut meta) = self.provider.get_chain_meta() {
                meta.finalized_height = height;
                meta.finalized_block_hash = block_hash;
                let _ = self.provider.commit_chain_meta(meta);
            }
        }
    }

    /// Produces a validator-signed consensus checkpoint over the current tip, 4 Merkle roots,
    /// AND the immutable `manifest_hash` binding code, notes, root history, and `ChainMeta` (`[P0-04]`).
    pub fn signed_checkpoint(&self) -> Result<StateCheckpoint> {
        let roots = self.provider.state_roots()?;
        let snapshot = self.provider.export_snapshot()?;
        let manifest_hash = snapshot.compute_manifest_hash(&roots);
        let (height, block_hash, timestamp_ms, activated) = {
            let hist = self.history.read().unwrap();
            (
                hist.latest_height,
                hist.last_block_hash,
                hist.last_timestamp_ms.unwrap_or(0),
                hist.activated_upgrades.clone(),
            )
        };
        let protocol_version = self
            .config
            .protocol_schedule
            .params_for_height_with_activations(height, &activated)
            .protocol_version;
        let ckpt = StateCheckpoint {
            chain_id: self.config.chain_id,
            genesis_hash: self.config.genesis_hash,
            protocol_version,
            height,
            timestamp_ms,
            block_hash,
            roots,
            manifest_hash,
            validator: self.validator_address(),
            sig_alg: self.config.validator_key.alg,
            pubkey: Vec::new(),
            signature: Vec::new(),
        };
        ckpt.sign(&self.config.validator_key)
    }

    /// Exports the live state snapshot + signed checkpoint for peer quorum state-sync.
    pub fn export_sync_bundle(&self) -> Result<StateSyncBundle> {
        let roots = self.provider.state_roots()?;
        let snapshot = self.provider.export_snapshot()?;
        let manifest_hash = snapshot.compute_manifest_hash(&roots);
        let (height, block_hash, timestamp_ms, activated) = {
            let hist = self.history.read().unwrap();
            (
                hist.latest_height,
                hist.last_block_hash,
                hist.last_timestamp_ms.unwrap_or(0),
                hist.activated_upgrades.clone(),
            )
        };
        let protocol_version = self
            .config
            .protocol_schedule
            .params_for_height_with_activations(height, &activated)
            .protocol_version;
        let checkpoint = StateCheckpoint {
            chain_id: self.config.chain_id,
            genesis_hash: self.config.genesis_hash,
            protocol_version,
            height,
            timestamp_ms,
            block_hash,
            roots,
            manifest_hash,
            validator: self.validator_address(),
            sig_alg: self.config.validator_key.alg,
            pubkey: Vec::new(),
            signature: Vec::new(),
        }
        .sign(&self.config.validator_key)?;
        Ok(StateSyncBundle {
            checkpoint,
            snapshot,
        })
    }

    /// Exports up to `limit` contiguous blocks starting at `from_height` for incremental delta sync (`[P1-13]`).
    pub fn export_delta_bundle(&self, from_height: u64, limit: usize) -> Result<DeltaSyncBundle> {
        let checkpoint = self.signed_checkpoint()?;
        let mut blocks = Vec::new();
        let cap = limit.clamp(1, 64) as u64;
        for h in from_height..from_height.saturating_add(cap) {
            if let Some(blk) = self.get_block(h) {
                blocks.push(blk);
            } else {
                break;
            }
        }
        Ok(DeltaSyncBundle {
            checkpoint,
            from_height,
            blocks,
        })
    }

    /// Hydrates this node from a quorum-verified snapshot, authenticating all 4 Merkle roots,
    /// code hashes, note order, root history, `ChainMeta` (fee map + tip), and `manifest_hash` (`[P0-03]`, `[P0-04]`).
    pub fn hydrate_from_verified_snapshot(
        &self,
        snapshot: FullStateSnapshot,
        checkpoint: StateCheckpoint,
    ) -> Result<()> {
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
        let expected_manifest = if checkpoint.manifest_hash == [0u8; 32] {
            None
        } else {
            Some(checkpoint.manifest_hash)
        };
        let meta = snapshot.meta.clone();
        self.provider
            .import_snapshot_verified(snapshot, checkpoint.roots, expected_manifest)?;

        // Atomically restore LocalFeeMarket & BlockHistory from verified durable ChainMeta (`[P0-03]`)!
        *self.fee_market.write().unwrap() =
            LocalFeeMarket::from_persisted(meta.min_base_fee, meta.hotspot_base_fees.clone());

        let prev_height = {
            let mut hist = self.history.write().unwrap();
            let prev = hist.latest_height;
            hist.latest_height = checkpoint.height;
            hist.last_block_hash = checkpoint.block_hash;
            hist.last_timestamp_ms = meta.last_timestamp_ms.or(Some(checkpoint.timestamp_ms));
            hist.activated_upgrades = meta.activated_upgrades.clone();
            hist.finalized_height = meta.finalized_height.max(hist.finalized_height);
            hist.finalized_block_hash = if meta.finalized_height > 0 {
                meta.finalized_block_hash
            } else {
                hist.finalized_block_hash
            };
            prev
        };
        if checkpoint.height > prev_height {
            let _ = self.events_tx.send(BlockEvent {
                event: "block",
                chain_id: self.config.chain_id,
                height: checkpoint.height,
                finalized_height: self.finalized_height(),
                state_root: hex::encode(checkpoint.roots.state_root),
                accounts_root: hex::encode(checkpoint.roots.accounts_root),
                note_root: hex::encode(checkpoint.roots.note_root),
                nullifier_root: hex::encode(checkpoint.roots.nullifier_root),
                tx_count: 0,
            });
        }
        Ok(())
    }

    /// Backfills verified recent historical blocks & receipts into follower caches (`[P1-06]`).
    pub fn import_verified_history_blocks(&self, blocks: Vec<Block>) {
        for blk in blocks {
            if !blk.header.verify_proposer_sig() {
                continue;
            }
            if !self.config.trusted_validators.is_empty()
                && !self.config.trusted_validators.contains(&blk.header.proposer)
            {
                continue;
            }
            self.record_block_and_receipts_in_history(blk);
        }
    }

    /// Verifies and applies the next sequential `Block` during incremental follower delta sync (`[P1-06]`, `[P1-13]`):
    /// validates proposer signature, trusted membership, parent link, protocol version, tx/witness roots,
    /// deterministically executes the block, asserts exact state/receipt/fee root equality, and commits!
    pub async fn apply_verified_block(&self, block: Block) -> Result<()> {
        let (expected_height, expected_parent, activated) = {
            let hist = self.history.read().unwrap();
            (
                hist.latest_height + 1,
                hist.last_block_hash,
                hist.activated_upgrades.clone(),
            )
        };
        if block.header.chain_id != self.config.chain_id {
            bail!("delta block chain_id mismatch");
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
        if !block.header.verify_proposer_sig() {
            bail!("invalid proposer signature on delta block {expected_height}");
        }
        if !self.config.trusted_validators.is_empty()
            && !self.config.trusted_validators.contains(&block.header.proposer)
        {
            bail!(
                "untrusted proposer {} on delta block {expected_height}",
                block.header.proposer.to_bech32m()
            );
        }

        // Resolve protocol rules BEFORE executing block (`[P1-10]`)!
        let mut next_activated = activated;
        {
            let recent: Vec<BlockHeader> = self
                .history
                .read()
                .unwrap()
                .recent_headers
                .iter()
                .cloned()
                .collect();
            let tv = if self.config.trusted_validators.is_empty() {
                None
            } else {
                Some(self.config.trusted_validators.as_slice())
            };
            self.config.protocol_schedule.evaluate_signaling_activations(
                &recent,
                tv,
                expected_height,
                &mut next_activated,
            );
        }
        self.config
            .protocol_schedule
            .validate_header_version(&block.header, &next_activated)?;

        let active_params = self
            .config
            .protocol_schedule
            .params_for_height_with_activations(expected_height, &next_activated)
            .clone();

        // Validate body & witness roots before executing
        let tx_hashes: Vec<[u8; 32]> = block.txs.iter().map(|b| b.tx_hash()).collect();
        let wit_hashes: Vec<[u8; 32]> = block.witnesses.iter().map(|w| w.digest()).collect();
        if compute_list_root(&tx_hashes) != block.header.txs_root
            || compute_list_root(&wit_hashes) != block.header.witness_root
        {
            bail!("delta block tx/witness root mismatch at height {expected_height}");
        }

        let envs: Vec<TxEnvelope> = block
            .txs
            .iter()
            .cloned()
            .zip(block.witnesses.iter().cloned())
            .map(|(body, witness)| TxEnvelope { body, witness })
            .collect();

        let mut fm_snapshot = self.fee_market.read().unwrap().clone();
        fm_snapshot.set_min_base_fee(active_params.min_base_fee);
        let allow_shielded =
            self.config.allow_devnet_mock_shielded && !active_params.require_stark_proofs;

        // Re-execute deterministically on an in-memory overlay? Actually execute_block commits once valid;
        // validate against current provider (only fails if corrupted peer).
        let exec_out = execute_block(
            self.config.chain_id,
            self.config.genesis_hash,
            block.header.height,
            block.header.timestamp_ms,
            block.header.proposer,
            &envs,
            self.provider.clone(),
            &self.vm,
            &fm_snapshot,
            active_params.max_tx_gas,
            allow_shielded,
        )
        .await?;

        let receipt_hashes: Vec<[u8; 32]> = exec_out.receipts.iter().map(|r| r.digest()).collect();
        if exec_out.roots.state_root != block.header.state_root
            || exec_out.roots.accounts_root != block.header.accounts_root
            || exec_out.roots.note_root != block.header.note_root
            || exec_out.roots.nullifier_root != block.header.nullifier_root
            || compute_list_root(&receipt_hashes) != block.header.receipts_root
            || exec_out.total_base_fee_burned != block.header.base_fee_burned
            || exec_out.total_priority_tips != block.header.priority_tips
        {
            bail!("delta block execution roots/receipts/fees diverged from signed header at height {expected_height}");
        }

        fm_snapshot.update_after_block(&exec_out.gas_by_target);
        let block_hash = block.header.block_hash();
        let new_meta = ChainMeta {
            height: block.header.height,
            last_block_hash: block_hash,
            last_timestamp_ms: Some(block.header.timestamp_ms),
            active_protocol_version: active_params.protocol_version,
            min_base_fee: fm_snapshot.min_base_fee,
            hotspot_base_fees: fm_snapshot.hotspot_base_fees(),
            activated_upgrades: next_activated.clone(),
            finalized_height: self.finalized_height(),
            finalized_block_hash: self.history.read().unwrap().finalized_block_hash,
        };
        self.provider.commit_chain_meta(new_meta)?;
        *self.fee_market.write().unwrap() = fm_snapshot;

        // Clear any included transactions from local mempool
        {
            let mut mp = self.mempool.lock().unwrap();
            for env in &envs {
                let h = env.tx_hash();
                if mp.seen_hashes.remove(&h) {
                    mp.queue.retain(|q| q.tx_hash() != h);
                }
            }
            mp.total_bytes = mp.queue.iter().map(|t| t.estimated_size_bytes()).sum();
        }

        let tx_count = block.txs.len();
        let roots = exec_out.roots;
        {
            let mut hist = self.history.write().unwrap();
            hist.latest_height = block.header.height;
            hist.last_block_hash = block_hash;
            hist.last_timestamp_ms = Some(block.header.timestamp_ms);
            hist.activated_upgrades = next_activated;
            hist.recent_headers.push_back(block.header.clone());
            while hist.recent_headers.len() > 256 {
                hist.recent_headers.pop_front();
            }
        }
        self.record_block_and_receipts_in_history(block);
        let _ = self.events_tx.send(BlockEvent {
            event: "block",
            chain_id: self.config.chain_id,
            height: expected_height,
            finalized_height: self.finalized_height(),
            state_root: hex::encode(roots.state_root),
            accounts_root: hex::encode(roots.accounts_root),
            note_root: hex::encode(roots.note_root),
            nullifier_root: hex::encode(roots.nullifier_root),
            tx_count,
        });
        Ok(())
    }

    /// Executes a deterministic **read-only** contract view call (`POST /call` / `fort_call`, `[P1-07]`)
    /// directly inside `FortVm` against an immutable snapshot without mutating ledger state!
    pub async fn call_contract_readonly(
        &self,
        contract: Address,
        caller_tag: [u8; 32],
        payload: Vec<u8>,
    ) -> Result<Vec<u8>> {
        let acct = self
            .provider
            .get_account(&contract)?
            .ok_or_else(|| anyhow!("contract account {} not found", contract.to_bech32m()))?;
        let code_hash = acct
            .code_hash
            .ok_or_else(|| anyhow!("address {} has no deployed contract code", contract.to_bech32m()))?;
        let code_bytes = self
            .provider
            .get_code(&code_hash)?
            .ok_or_else(|| anyhow!("contract bytecode missing for {}", hex::encode(code_hash)))?;

        let (height, ts) = {
            let hist = self.history.read().unwrap();
            (hist.latest_height, hist.last_timestamp_ms.unwrap_or(0))
        };
        let overlay = BlockOverlay::new(self.provider.clone());
        let snap = overlay.snapshot();
        let call_ctx = ChainCallContext {
            block_height: height,
            block_timestamp: ts,
            caller_tag,
            contract_address: contract,
            attached_value_commitment: [0u8; 32],
            disclosed_value: None,
            tx_hash: [0u8; 32],
        };
        let res = self
            .vm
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
            VmStatus::Success(out) => Ok(out),
            VmStatus::Reverted(reason) => bail!("contract call reverted: {reason}"),
            VmStatus::OutOfFuel => bail!("contract view call exceeded gas budget"),
            VmStatus::Trapped(msg) => bail!("contract call trapped: {msg}"),
        }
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
        self.config.validator_key.address()
    }

    pub fn vm(&self) -> &FortVm {
        &self.vm
    }

    pub fn provider(&self) -> &Arc<dyn StateProvider> {
        &self.provider
    }

    /// Mints a genesis shielded note privately for `recipient` (local devnet/genesis only!).
    pub fn mint_genesis_shielded_note(
        &self,
        recipient: &ShieldedPaymentAddress,
        value: u128,
        memo: &[u8],
    ) -> Result<(ShieldedNote, u64, StateRoots)> {
        let (note, enc) = EncryptedNote::seal(recipient, value, NATIVE_FORT_ASSET_ID, memo)?;
        let cm = note.commitment();
        let before_len = self.provider.list_notes(0, usize::MAX)?.len() as u64;
        let mut batch = StateWriteBatch::default();
        batch.new_notes.push((cm, enc));
        let roots = self.provider.commit_batch(batch)?;
        Ok((note, before_len, roots))
    }

    /// Credits a genesis transparent account (for validator/bootstrap/testing).
    pub fn credit_genesis_account(&self, addr: Address, amount: u128) -> Result<StateRoots> {
        let mut acct = self.provider.get_account(&addr)?.unwrap_or_default();
        acct.balance = acct.balance.saturating_add(amount);
        let mut batch = StateWriteBatch::default();
        batch.accounts.insert(addr, acct);
        self.provider.commit_batch(batch)
    }

    /// Validates and admits a signed transaction (`TxEnvelope`) to the bounded mempool (`[H-05]`, `[P0-01]`, `[P1-05]`, `[P1-13]`).
    pub fn submit_tx(&self, tx: TxEnvelope) -> Result<[u8; 32]> {
        if tx.body.chain_id != self.config.chain_id {
            return Err(anyhow!(
                "wrong chain_id {}, expected {}",
                tx.body.chain_id,
                self.config.chain_id
            ));
        }
        let next_height = self.latest_height() + 1;
        let active_params = self.active_protocol_params(next_height);
        let gas_cap = active_params.max_tx_gas.min(MAX_TX_GAS);
        if tx.body.gas_limit == 0 || tx.body.gas_limit > gas_cap {
            return Err(anyhow!(
                "gas_limit {} out of bounds (1..={gas_cap})",
                tx.body.gas_limit
            ));
        }
        let approx_size = tx.estimated_size_bytes();
        if approx_size > MAX_TX_SERIALIZED_BYTES {
            return Err(anyhow!(
                "transaction wire size {approx_size} exceeds {MAX_TX_SERIALIZED_BYTES} bytes"
            ));
        }

        // Reject mock shielded proofs at admission on shared builds (`[P0-01]`).
        let allow_shielded =
            self.config.allow_devnet_mock_shielded && !active_params.require_stark_proofs;
        if matches!(tx.body.kind, TxKind::Shielded(_)) && !allow_shielded {
            return Err(anyhow!(
                "shielded transactions are disabled on shared v0.2.0 networks until production PQ-ZK verifier is activated"
            ));
        }

        let outcomes = parallel_pre_verify(
            std::slice::from_ref(&tx),
            self.config.chain_id,
            self.config.genesis_hash,
            self.vm.pq_fuel(),
            gas_cap,
            allow_shielded,
        );
        if let Some(out) = outcomes.first() {
            if !out.valid {
                return Err(anyhow!(
                    "mempool rejected invalid transaction: {}",
                    out.reason.as_deref().unwrap_or("verification failed")
                ));
            }
        }

        let hash = tx.tx_hash();
        let mut mp = self.mempool.lock().unwrap();
        if mp.seen_hashes.contains(&hash) {
            return Err(anyhow!("duplicate transaction already in mempool"));
        }
        if mp.queue.len() >= self.config.max_mempool_txs {
            return Err(anyhow!(
                "mempool capacity ({}) exceeded; retry shortly",
                self.config.max_mempool_txs
            ));
        }
        if mp.total_bytes.saturating_add(approx_size) > self.config.max_mempool_bytes {
            return Err(anyhow!(
                "mempool byte budget ({} bytes) exceeded; retry shortly",
                self.config.max_mempool_bytes
            ));
        }
        mp.seen_hashes.insert(hash);
        mp.total_bytes = mp.total_bytes.saturating_add(approx_size);
        mp.queue.push_back(tx);
        Ok(hash)
    }

    /// Directly enqueues a raw transaction WITHOUT ingress signature check (for local unit tests).
    #[doc(hidden)]
    pub fn submit_tx_unchecked_for_test(&self, tx: TxEnvelope) -> Result<[u8; 32]> {
        let hash = tx.tx_hash();
        let sz = tx.estimated_size_bytes();
        let mut mp = self.mempool.lock().unwrap();
        mp.seen_hashes.insert(hash);
        mp.total_bytes = mp.total_bytes.saturating_add(sz);
        mp.queue.push_back(tx);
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

    pub fn latest_height(&self) -> u64 {
        self.history.read().unwrap().latest_height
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
        // Fallback to durable SQLite block store on restart (`[P0-03]`)!
        if let Ok(Some(json)) = self.provider.load_persisted_block_json(height) {
            if let Ok(b) = serde_json::from_str::<Block>(&json) {
                return Some(b);
            }
        }
        None
    }

    pub fn get_receipt(&self, tx_hash: &[u8; 32]) -> Option<TxReceipt> {
        if let Some(r) = self.history.read().unwrap().receipts.get(tx_hash).cloned() {
            return Some(r);
        }
        // Fallback to durable SQLite receipt store on restart (`[P0-03]`)!
        if let Ok(Some(json)) = self.provider.load_persisted_receipt_json(tx_hash) {
            if let Ok(r) = serde_json::from_str::<TxReceipt>(&json) {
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

    fn record_block_and_receipts_in_history(&self, block: Block) {
        let height = block.header.height;
        if self.config.max_retained_blocks > 0 {
            if let Ok(blk_json) = serde_json::to_string(&block) {
                let rcpt_pairs: Vec<([u8; 32], String)> = block
                    .receipts
                    .iter()
                    .filter_map(|r| serde_json::to_string(r).ok().map(|j| (r.tx_hash, j)))
                    .collect();
                let _ = self
                    .provider
                    .persist_block_and_receipts(height, &blk_json, &rcpt_pairs);
            }
        }
        let mut hist = self.history.write().unwrap();
        if self.config.max_retained_blocks > 0 {
            if hist.blocks.insert(height, block.clone()).is_none() {
                hist.block_order.push_back(height);
            }
            while hist.block_order.len() > self.config.max_retained_blocks {
                if let Some(evicted_h) = hist.block_order.pop_front() {
                    hist.blocks.remove(&evicted_h);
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
    /// using an explicit `timestamp_ms` (resolving protocol rules BEFORE execution and persisting
    /// `ChainMeta` durably with the ledger — `[P0-03]`, `[P1-10]`).
    pub async fn produce_block_with_timestamp(&self, timestamp_ms: u64) -> Result<Block> {
        let (height, parent_hash, prev_ts, mut next_activated, recent_headers) = {
            let guard = self.history.read().unwrap();
            (
                guard.latest_height + 1,
                guard.last_block_hash,
                guard.last_timestamp_ms,
                guard.activated_upgrades.clone(),
                guard.recent_headers.iter().cloned().collect::<Vec<_>>(),
            )
        };

        // Resolve signaling-gated protocol rules BEFORE selecting/executing any transaction (`[P1-10]`)!
        let tv = if self.config.trusted_validators.is_empty() {
            None
        } else {
            Some(self.config.trusted_validators.as_slice())
        };
        self.config.protocol_schedule.evaluate_signaling_activations(
            &recent_headers,
            tv,
            height,
            &mut next_activated,
        );
        let active_params = self
            .config
            .protocol_schedule
            .params_for_height_with_activations(height, &next_activated)
            .clone();
        let effective_block_gas = self.config.max_block_gas.min(active_params.max_block_gas);
        let allow_shielded =
            self.config.allow_devnet_mock_shielded && !active_params.require_stark_proofs;

        // Enforce strictly monotonic block timestamps (`[L-03]`).
        let effective_ts = match prev_ts {
            Some(prev) if timestamp_ms <= prev => prev.saturating_add(1),
            _ => timestamp_ms,
        };

        let mut fm_snapshot = self.fee_market.read().unwrap().clone();
        fm_snapshot.set_min_base_fee(active_params.min_base_fee);

        let mut drained = Vec::new();
        {
            let mut mp = self.mempool.lock().unwrap();
            if !mp.queue.is_empty() {
                let mut candidates: Vec<(usize, u128, TxEnvelope)> = mp
                    .queue
                    .drain(..)
                    .enumerate()
                    .map(|(arrival_idx, tx)| {
                        let priority = match &tx.body.kind {
                            TxKind::Shielded(s) => {
                                let gl = (tx.body.gas_limit.max(1)) as u128;
                                s.fee / gl
                            }
                            TxKind::Public(_) => tx.body.gas_price,
                        };
                        (arrival_idx, priority, tx)
                    })
                    .collect();

                candidates.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

                let mut block_gas_used: u64 = 0;
                let mut deferred: Vec<(usize, TxEnvelope)> = Vec::new();
                for (arrival_idx, _prio, tx) in candidates {
                    let gas = tx.body.gas_limit;
                    let fits_gas = drained.is_empty()
                        || block_gas_used.saturating_add(gas) <= effective_block_gas;
                    if drained.len() < self.config.max_txs_per_block && fits_gas {
                        block_gas_used = block_gas_used.saturating_add(gas);
                        mp.seen_hashes.remove(&tx.tx_hash());
                        mp.total_bytes = mp.total_bytes.saturating_sub(tx.estimated_size_bytes());
                        drained.push(tx);
                    } else {
                        deferred.push((arrival_idx, tx));
                    }
                }
                deferred.sort_by_key(|(idx, _)| *idx);
                for (_, tx) in deferred {
                    mp.queue.push_back(tx);
                }
            }
        }
        let proposer = self.validator_address();

        let exec_out: BlockExecutionOutput = execute_block(
            self.config.chain_id,
            self.config.genesis_hash,
            height,
            effective_ts,
            proposer,
            &drained,
            self.provider.clone(),
            &self.vm,
            &fm_snapshot,
            active_params.max_tx_gas,
            allow_shielded,
        )
        .await?;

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

        let mut header = BlockHeader {
            chain_id: self.config.chain_id,
            protocol_version: active_params.protocol_version,
            upgrade_signal: self.config.protocol_schedule.local_upgrade_signal,
            height,
            timestamp_ms: effective_ts,
            parent_hash,
            state_root: exec_out.roots.state_root,
            accounts_root: exec_out.roots.accounts_root,
            note_root: exec_out.roots.note_root,
            nullifier_root: exec_out.roots.nullifier_root,
            txs_root: compute_list_root(&tx_hashes),
            witness_root: compute_list_root(&wit_hashes),
            receipts_root: compute_list_root(&receipt_hashes),
            base_fee_burned: exec_out.total_base_fee_burned,
            priority_tips: exec_out.total_priority_tips,
            proposer,
            proposer_sig_alg: self.config.validator_key.alg,
            proposer_pubkey: self.config.validator_key.pubkey.clone(),
            proposer_sig: Vec::new(),
        };
        let digest = header.signing_digest();
        header.proposer_sig = self.config.validator_key.sign(&digest)?;

        let block_hash = header.block_hash();

        // Persist complete ChainMeta durably BEFORE exposing replacement in-memory fee/head caches (`[P0-03]`)!
        let (finalized_height, finalized_block_hash) = if self.config.trusted_validators.len() <= 1
        {
            (height, block_hash)
        } else {
            let hist = self.history.read().unwrap();
            (hist.finalized_height, hist.finalized_block_hash)
        };
        let next_meta = ChainMeta {
            height,
            last_block_hash: block_hash,
            last_timestamp_ms: Some(effective_ts),
            active_protocol_version: active_params.protocol_version,
            min_base_fee: fm_snapshot.min_base_fee,
            hotspot_base_fees: fm_snapshot.hotspot_base_fees(),
            activated_upgrades: next_activated.clone(),
            finalized_height,
            finalized_block_hash,
        };
        self.provider.commit_chain_meta(next_meta)?;
        *self.fee_market.write().unwrap() = fm_snapshot;

        let block = Block {
            header: header.clone(),
            txs: tx_bodies,
            witnesses,
            receipts: exec_out.receipts,
        };
        self.archiver.enqueue_block(block.clone());

        {
            let mut hist = self.history.write().unwrap();
            hist.latest_height = height;
            hist.last_block_hash = block_hash;
            hist.last_timestamp_ms = Some(effective_ts);
            hist.finalized_height = finalized_height;
            hist.finalized_block_hash = finalized_block_hash;
            hist.activated_upgrades = next_activated;
            hist.recent_headers.push_back(header);
            while hist.recent_headers.len() > 256 {
                hist.recent_headers.pop_front();
            }
        }
        self.record_block_and_receipts_in_history(block.clone());

        let _ = self.events_tx.send(BlockEvent {
            event: "block",
            chain_id: self.config.chain_id,
            height,
            finalized_height,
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
                        if produce_empty_blocks || node.mempool_len() > 0 {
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
            &ProtocolSchedule {
                upgrades: ProtocolSchedule::default()
                    .upgrades
                    .into_iter()
                    .filter(|u| u.params.protocol_version <= 2)
                    .collect(),
                ..ProtocolSchedule::default()
            },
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
        allow_devnet_mock_shielded: bool,
    ) -> Result<BlockExecutionOutput> {
        if !block.header.verify_proposer_sig() {
            bail!("replay rejected block with invalid proposer signature");
        }
        schedule.validate_header_version(&block.header, activated_upgrades)?;
        let active_params = schedule
            .params_for_height_with_activations(block.header.height, activated_upgrades)
            .clone();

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

        let allow_shielded = allow_devnet_mock_shielded && !active_params.require_stark_proofs;
        let out = execute_block(
            block.header.chain_id,
            genesis_hash,
            block.header.height,
            block.header.timestamp_ms,
            block.header.proposer,
            &envs,
            provider,
            vm,
            fee_market,
            active_params.max_tx_gas,
            allow_shielded,
        )
        .await?;

        let rcpt_hashes: Vec<[u8; 32]> = out.receipts.iter().map(|r| r.digest()).collect();
        if out.roots.state_root != block.header.state_root
            || out.roots.accounts_root != block.header.accounts_root
            || out.roots.note_root != block.header.note_root
            || out.roots.nullifier_root != block.header.nullifier_root
            || compute_list_root(&rcpt_hashes) != block.header.receipts_root
            || out.total_base_fee_burned != block.header.base_fee_burned
            || out.total_priority_tips != block.header.priority_tips
        {
            bail!(
                "replay mismatch at height {}: state_root or fee/receipt commitment diverged from header",
                block.header.height
            );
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
