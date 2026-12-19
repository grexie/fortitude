use crate::fee::LocalFeeMarket;
use crate::scheduler::{execute_block, parallel_pre_verify, BlockExecutionOutput};
use crate::types::{
    compute_list_root, default_genesis_hash, Block, BlockHeader, TxEnvelope, TxReceipt,
    DEFAULT_CHAIN_ID, MAX_TX_GAS, MAX_TX_SERIALIZED_BYTES,
};
use anyhow::{anyhow, Result};
use fort_crypto::{
    Address, EncryptedNote, NoteMerklePath, PqKeypair, ShieldedNote, ShieldedPaymentAddress,
    SigAlg, NATIVE_FORT_ASSET_ID,
};
use fort_state::{Account, ShieldedNoteRecord, StateProvider, StateRoots, StateWriteBatch};
use fort_vm::FortVm;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::oneshot;

#[derive(Debug, Clone)]
pub struct NodeConfig {
    pub chain_id: u64,
    /// Deterministic genesis hash bound into shielded proofs & P2P handshakes (`[H-04]`, `[L-02]`).
    pub genesis_hash: [u8; 32],
    /// Target PoA block slot interval (250ms–500ms).
    pub slot_interval: Duration,
    pub max_txs_per_block: usize,
    /// Hard mempool capacity cap preventing memory-exhaustion DoS (`[H-05]`).
    pub max_mempool_txs: usize,
    pub validator_key: PqKeypair,
}

impl NodeConfig {
    pub fn devnet_default() -> Result<Self> {
        Ok(Self {
            chain_id: DEFAULT_CHAIN_ID,
            genesis_hash: default_genesis_hash(DEFAULT_CHAIN_ID),
            slot_interval: Duration::from_millis(300),
            max_txs_per_block: 1024,
            max_mempool_txs: 10_000,
            validator_key: PqKeypair::generate(SigAlg::MlDsa65)?,
        })
    }
}

struct MempoolState {
    queue: VecDeque<TxEnvelope>,
    seen_hashes: HashSet<[u8; 32]>,
}

/// Phase 1 Proof-of-Authority deterministic Fortitude node with bounded & authenticated mempool,
/// parallel scheduler, shielded note pool, and 250ms–500ms block production.
#[derive(Clone)]
pub struct FortNode {
    config: Arc<NodeConfig>,
    provider: Arc<dyn StateProvider>,
    vm: FortVm,
    mempool: Arc<Mutex<MempoolState>>,
    fee_market: Arc<RwLock<LocalFeeMarket>>,
    blocks: Arc<RwLock<Vec<Block>>>,
    receipts: Arc<RwLock<HashMap<[u8; 32], TxReceipt>>>,
    last_wave_stats: Arc<RwLock<(usize, usize)>>,
}

impl FortNode {
    pub fn new(config: NodeConfig, provider: Arc<dyn StateProvider>, vm: FortVm) -> Self {
        Self {
            config: Arc::new(config),
            provider,
            vm,
            mempool: Arc::new(Mutex::new(MempoolState {
                queue: VecDeque::new(),
                seen_hashes: HashSet::new(),
            })),
            fee_market: Arc::new(RwLock::new(LocalFeeMarket::default())),
            blocks: Arc::new(RwLock::new(Vec::new())),
            receipts: Arc::new(RwLock::new(HashMap::new())),
            last_wave_stats: Arc::new(RwLock::new((0, 0))),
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

    /// Mints a genesis shielded note privately for `recipient` (zero public balance!).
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

    /// Validates and admits a signed transaction (`TxEnvelope`) to the bounded mempool (`[H-05]`).
    ///
    /// Enforces chain_id, gas_limit cap, serialized size cap, deduplication by `tx_hash`,
    /// mempool capacity cap, and stateless PQ signature / shielded proof verification at ingress!
    pub fn submit_tx(&self, tx: TxEnvelope) -> Result<[u8; 32]> {
        if tx.body.chain_id != self.config.chain_id {
            return Err(anyhow!(
                "wrong chain_id {}, expected {}",
                tx.body.chain_id,
                self.config.chain_id
            ));
        }
        if tx.body.gas_limit == 0 || tx.body.gas_limit > MAX_TX_GAS {
            return Err(anyhow!(
                "gas_limit {} out of bounds (1..={MAX_TX_GAS})",
                tx.body.gas_limit
            ));
        }
        let approx_size = serde_json::to_vec(&tx).map(|v| v.len()).unwrap_or(usize::MAX);
        if approx_size > MAX_TX_SERIALIZED_BYTES {
            return Err(anyhow!(
                "serialized transaction size {approx_size} exceeds {MAX_TX_SERIALIZED_BYTES} bytes"
            ));
        }

        // Stateless PQ signature / shielded proof verification at mempool ingress (`[H-05]`).
        let outcomes = parallel_pre_verify(
            std::slice::from_ref(&tx),
            self.config.chain_id,
            self.config.genesis_hash,
            self.vm.pq_fuel(),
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
        mp.seen_hashes.insert(hash);
        mp.queue.push_back(tx);
        Ok(hash)
    }

    /// Directly enqueues a raw transaction WITHOUT ingress signature check (for testing block-level
    /// rejection paths such as invalid-signature receipts or deterministic replay tests).
    #[doc(hidden)]
    pub fn submit_tx_unchecked_for_test(&self, tx: TxEnvelope) -> Result<[u8; 32]> {
        let hash = tx.tx_hash();
        let mut mp = self.mempool.lock().unwrap();
        mp.seen_hashes.insert(hash);
        mp.queue.push_back(tx);
        Ok(hash)
    }

    pub fn mempool_len(&self) -> usize {
        self.mempool.lock().unwrap().queue.len()
    }

    pub fn latest_height(&self) -> u64 {
        self.blocks.read().unwrap().len() as u64
    }

    pub fn state_roots(&self) -> Result<StateRoots> {
        self.provider.state_roots()
    }

    pub fn get_block(&self, height: u64) -> Option<Block> {
        if height == 0 {
            return None;
        }
        self.blocks
            .read()
            .unwrap()
            .get((height - 1) as usize)
            .cloned()
    }

    pub fn get_receipt(&self, tx_hash: &[u8; 32]) -> Option<TxReceipt> {
        self.receipts.read().unwrap().get(tx_hash).cloned()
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

    /// Produces a single deterministic block immediately from pending mempool transactions
    /// using an explicit `timestamp_ms` (enables 100% deterministic replay!).
    pub async fn produce_block_with_timestamp(&self, timestamp_ms: u64) -> Result<Block> {
        let (height, parent_hash, prev_ts) = {
            let guard = self.blocks.read().unwrap();
            let h = (guard.len() as u64) + 1;
            let parent = guard
                .last()
                .map(|b| b.header.block_hash())
                .unwrap_or([0u8; 32]);
            let prev_ts = guard.last().map(|b| b.header.timestamp_ms);
            (h, parent, prev_ts)
        };

        // Enforce strictly monotonic block timestamps (`[L-03]`).
        let effective_ts = match prev_ts {
            Some(prev) if timestamp_ms <= prev => prev.saturating_add(1),
            _ => timestamp_ms,
        };

        let mut drained = Vec::new();
        {
            let mut mp = self.mempool.lock().unwrap();
            while drained.len() < self.config.max_txs_per_block {
                if let Some(tx) = mp.queue.pop_front() {
                    mp.seen_hashes.remove(&tx.tx_hash());
                    drained.push(tx);
                } else {
                    break;
                }
            }
        }

        let fm_snapshot = self.fee_market.read().unwrap().clone();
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
        )
        .await?;

        self.fee_market
            .write()
            .unwrap()
            .update_after_block(&exec_out.gas_by_target);
        *self.last_wave_stats.write().unwrap() =
            (exec_out.parallel_waves, exec_out.max_wave_width);

        // Build witness-separated block using canonical binary digests (`[L-03]`).
        let mut tx_bodies = Vec::with_capacity(drained.len());
        let mut witnesses = Vec::with_capacity(drained.len());
        let mut tx_hashes = Vec::with_capacity(drained.len());
        let mut wit_hashes = Vec::with_capacity(drained.len());
        for env in drained {
            tx_hashes.push(env.body.tx_hash());
            wit_hashes.push(env.witness.digest());
            tx_bodies.push(env.body);
            witnesses.push(env.witness);
        }

        let receipt_hashes: Vec<[u8; 32]> = exec_out.receipts.iter().map(|r| r.digest()).collect();

        let mut header = BlockHeader {
            chain_id: self.config.chain_id,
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

        {
            let mut rmap = self.receipts.write().unwrap();
            for r in &exec_out.receipts {
                rmap.insert(r.tx_hash, r.clone());
            }
        }

        let block = Block {
            header,
            txs: tx_bodies,
            witnesses,
            receipts: exec_out.receipts,
        };
        self.blocks.write().unwrap().push(block.clone());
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

    /// Starts the Phase 1 PoA background block producer ticking every `slot_interval` (250ms–500ms).
    /// Only produces non-empty blocks when `produce_empty_blocks == false` (or every slot if `true`).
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

    /// Replays a witness-separated `Block` against a fresh `StateProvider` to verify bit-for-bit
    /// deterministic execution (`state_root`, `fuel_consumed`, and all `TxReceipt`s).
    pub async fn replay_block(
        block: &Block,
        genesis_hash: [u8; 32],
        provider: Arc<dyn StateProvider>,
        vm: &FortVm,
        fee_market: &LocalFeeMarket,
    ) -> Result<BlockExecutionOutput> {
        let envs: Vec<TxEnvelope> = block
            .txs
            .iter()
            .cloned()
            .zip(block.witnesses.iter().cloned())
            .map(|(body, witness)| TxEnvelope { body, witness })
            .collect();

        execute_block(
            block.header.chain_id,
            genesis_hash,
            block.header.height,
            block.header.timestamp_ms,
            block.header.proposer,
            &envs,
            provider,
            vm,
            fee_market,
        )
        .await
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
