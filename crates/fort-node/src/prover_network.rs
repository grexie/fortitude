//! Protocol V13 (`v0.8.0`) Proof Network `batch_seal` Consensus & Permissionless Prover Worker
//! (`FIP-100` / `FIP-110`).
//!
//! Responsibilities:
//! - Deterministic `batch_seal_root` header commitment (`BlockHeader.batch_seal_root`).
//! - Canonical block `batch_id` & `context_hash` derivation binding `(chain_id, genesis_hash, height, parent_hash)`.
//! - Cold verification of `KoalaBatchSeal` against the block's shielded transactions (`verify_koala_batch_seal`).
//! - Duplicate `batch_id` / `statements_root` replay prevention persisted in `StateProvider`.
//! - `prover_fee` escrow accumulation and `VerifiedSealWork` tracking for `FIP-110` 20% Proof Network emissions.
//! - Permissionless `ProverWorker` aggregator backing `fort prover-worker`.

use crate::economics::{VerifiedSealWork, PROVER_FEE_PER_WEIGHT};
use crate::types::{TxBody, TxKind, TxWitness};
use anyhow::{bail, ensure, Result};
use fort_crypto::{
    aggregate_koala_batch, compute_batch_statements_root, decode_koala_descriptor,
    descriptor_verifier_id, koala_digest_to_bytes32, sha3_256, verify_koala_batch_seal, Address,
    BatchTreeShape, KoalaBatchSeal, KoalaPublic,
};
use fort_state::{StateProvider, StateWriteBatch};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use std::collections::BTreeMap;
use std::sync::Arc;

/// Hard size cap on registered `FTDESC01` verifier descriptors (16 KiB).
pub const MAX_DESCRIPTOR_BYTES: usize = 16 * 1024;
/// Hard size cap on outer `KoalaBatchSeal.seal_bytes` (512 KiB).
pub const MAX_OUTER_SEAL_BYTES: usize = 512 * 1024;
/// KoalaBear prime modulus (`2^31 - 2^24 + 1`).
const KOALABEAR_MODULUS_U64: u64 = 2_130_706_433;

/// Durable state namespace for V13 Proof Network registry (seen batch seals, descriptors, escrow).
pub fn prover_registry_address() -> Address {
    Address(sha3_256(b"fort:v13:prover:registry:v1"))
}

/// Computes the canonical `BlockHeader.batch_seal_root` commitment for an attached `KoalaBatchSeal`
/// via streaming SHA3-256 (zero heap copy of `seal_bytes`).
pub fn compute_batch_seal_root(seal: &KoalaBatchSeal) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"fort:batch-seal:root:v1:");
    h.update(seal.chain_id.to_le_bytes());
    h.update(seal.batch_size.to_le_bytes());
    h.update(seal.statements_root);
    h.update(seal.context_hash);
    h.update(seal.prover_payout);
    h.update(seal.verifier_id);
    h.update((seal.seal_bytes.len() as u32).to_le_bytes());
    h.update(&seal.seal_bytes);
    h.finalize().into()
}

/// Canonical context hash bound into a block's `KoalaBatchSeal.context_hash`.
pub fn compute_block_seal_context(
    chain_id: u64,
    genesis_hash: &[u8; 32],
    height: u64,
    parent_hash: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"fort:batch-seal:ctx:v1:");
    h.update(chain_id.to_le_bytes());
    h.update(genesis_hash);
    h.update(height.to_le_bytes());
    h.update(parent_hash);
    h.finalize().into()
}

/// Canonical deduplication `batch_id` preventing duplicate Proof Network rewards (`FIP-110`).
pub fn compute_block_batch_id(
    chain_id: u64,
    statements_root: &[u8; 32],
    context_hash: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"fort:batch-seal:id:v1:");
    h.update(chain_id.to_le_bytes());
    h.update(statements_root);
    h.update(context_hash);
    h.finalize().into()
}

/// Resolves the canonical `BatchTreeShape` for a `batch_size`.
pub fn shape_for_batch_size(batch_size: u32) -> Result<BatchTreeShape> {
    match batch_size {
        2 => Ok(BatchTreeShape::Compact2),
        16 => Ok(BatchTreeShape::Standard16),
        256 => Ok(BatchTreeShape::Batch256),
        1024 => Ok(BatchTreeShape::Batch1024),
        _ => bail!("unsupported KoalaBatchSeal batch_size {batch_size}"),
    }
}

/// Extracts ordered `KoalaPublic` statements from a block's shielded transactions.
pub fn extract_shielded_koala_publics(
    txs: &[TxBody],
    genesis_hash: [u8; 32],
) -> Result<Vec<KoalaPublic>> {
    let mut pubs = Vec::new();
    for body in txs {
        if let TxKind::Shielded(_) = &body.kind {
            if let Some(spi) = body.shielded_public_inputs(genesis_hash) {
                let kp = spi.to_koala_inputs()?;
                pubs.push(kp);
            }
        }
    }
    Ok(pubs)
}

/// Persisted snapshot of Proof Network consensus state (escrow, accepted epoch seals, payout totals).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProverNetworkState {
    pub current_epoch: u64,
    pub escrow_balance: u128,
    pub total_seals_verified: u64,
    pub total_proof_weight_verified: u64,
    pub total_escrow_paid: u128,
    /// Seals accepted in the current epoch (consumed by `EpochEngine::transition`).
    pub epoch_seals: Vec<VerifiedSealWork>,
    /// Cumulative escrowed `prover_fee` payouts credited per `prover_payout` commitment (hex).
    pub escrow_credits_by_payout: BTreeMap<String, u128>,
}

/// Durable Proof Network consensus manager backed by `StateProvider`.
pub struct ProverNetworkEngine {
    provider: Arc<dyn StateProvider>,
    reg_addr: Address,
}

impl ProverNetworkEngine {
    pub fn new(provider: Arc<dyn StateProvider>) -> Self {
        Self {
            provider,
            reg_addr: prover_registry_address(),
        }
    }

    fn key(prefix: &[u8], id: &[u8; 32]) -> Vec<u8> {
        let mut k = Vec::with_capacity(prefix.len() + 32);
        k.extend_from_slice(prefix);
        k.extend_from_slice(id);
        k
    }

    /// Registers a canonical `FTDESC01` outer batch-seal verifier descriptor by its `verifier_id`.
    pub fn register_descriptor(&self, descriptor_bytes: &[u8]) -> Result<[u8; 32]> {
        ensure!(
            !descriptor_bytes.is_empty() && descriptor_bytes.len() <= MAX_DESCRIPTOR_BYTES,
            "descriptor size {} out of bounds (1..={MAX_DESCRIPTOR_BYTES})",
            descriptor_bytes.len()
        );
        // Validate canonical FTDESC01 syntax before persisting to state!
        let _ = decode_koala_descriptor(descriptor_bytes)
            .map_err(|e| anyhow::anyhow!("invalid FTDESC01 verifier descriptor: {e}"))?;
        let vid = descriptor_verifier_id(descriptor_bytes);
        let mut batch = StateWriteBatch::default();
        batch.storage.insert(
            (self.reg_addr, Self::key(b"desc:", &vid)),
            Some(descriptor_bytes.to_vec()),
        );
        self.provider.commit_batch(batch)?;
        Ok(vid)
    }

    pub fn get_escrow_credit(&self, prover_payout: &[u8; 32]) -> Result<u128> {
        if let Some(raw) = self
            .provider
            .get_storage(&self.reg_addr, &Self::key(b"escrow:", prover_payout))?
        {
            if raw.len() == 16 {
                return Ok(u128::from_le_bytes(raw.try_into().unwrap()));
            }
        }
        let st = self.load_state()?;
        Ok(st
            .escrow_credits_by_payout
            .get(&hex::encode(prover_payout))
            .copied()
            .unwrap_or(0))
    }

    pub fn get_descriptor(&self, verifier_id: &[u8; 32]) -> Result<Option<Vec<u8>>> {
        self.provider
            .get_storage(&self.reg_addr, &Self::key(b"desc:", verifier_id))
    }

    pub fn is_batch_seen(&self, batch_id: &[u8; 32]) -> Result<bool> {
        Ok(self
            .provider
            .get_storage(&self.reg_addr, &Self::key(b"seen:", batch_id))?
            .is_some())
    }

    pub fn is_statements_root_seen(&self, statements_root: &[u8; 32]) -> Result<bool> {
        Ok(self
            .provider
            .get_storage(&self.reg_addr, &Self::key(b"stmt:", statements_root))?
            .is_some())
    }

    pub fn load_state(&self) -> Result<ProverNetworkState> {
        let Some(raw) = self.provider.get_storage(&self.reg_addr, b"state")? else {
            return Ok(ProverNetworkState::default());
        };
        Ok(serde_json::from_slice(&raw)?)
    }

    /// Verifies a `Block.batch_seal` cold against the registered descriptor, block shielded
    /// statements, context hash, and duplicate replay sets. Returns `(batch_id, verified_weight)`.
    pub fn verify_block_seal(
        &self,
        chain_id: u64,
        genesis_hash: [u8; 32],
        height: u64,
        parent_hash: [u8; 32],
        txs: &[TxBody],
        seal: &KoalaBatchSeal,
    ) -> Result<([u8; 32], u64)> {
        ensure!(
            chain_id < KOALABEAR_MODULUS_U64,
            "chain_id {chain_id} exceeds KoalaBear prime modulus"
        );
        let chain_id_u32 = u32::try_from(chain_id)
            .map_err(|_| anyhow::anyhow!("chain_id {chain_id} overflows u32"))?;
        ensure!(
            seal.chain_id == chain_id_u32,
            "batch_seal chain_id {} != {chain_id_u32}",
            seal.chain_id
        );
        ensure!(
            seal.prover_payout != [0u8; 32],
            "batch_seal prover_payout must be non-zero"
        );
        ensure!(
            !seal.seal_bytes.is_empty() && seal.seal_bytes.len() <= MAX_OUTER_SEAL_BYTES,
            "batch_seal seal_bytes size {} out of bounds (1..={MAX_OUTER_SEAL_BYTES})",
            seal.seal_bytes.len()
        );
        let shape = shape_for_batch_size(seal.batch_size)?;
        let expected_ctx = compute_block_seal_context(chain_id, &genesis_hash, height, &parent_hash);
        ensure!(
            seal.context_hash == expected_ctx,
            "batch_seal context_hash mismatch at height {height}"
        );

        // Cheap replay & descriptor lookup BEFORE hashing all block statements or verifying STARK!
        let batch_id = compute_block_batch_id(chain_id, &seal.statements_root, &seal.context_hash);
        if self.is_batch_seen(&batch_id)? || self.is_statements_root_seen(&seal.statements_root)? {
            bail!("duplicate batch_seal replay rejected");
        }
        let Some(desc_bytes) = self.get_descriptor(&seal.verifier_id)? else {
            bail!(
                "unregistered batch_seal verifier_id {}",
                hex::encode(seal.verifier_id)
            );
        };

        let pubs = extract_shielded_koala_publics(txs, genesis_hash)?;
        ensure!(
            !pubs.is_empty(),
            "batch_seal attached to block with zero shielded transactions"
        );
        ensure!(
            pubs.len() == seal.batch_size as usize,
            "batch_seal batch_size {} != shielded tx count {}",
            seal.batch_size,
            pubs.len()
        );
        let expected_stmt_root = koala_digest_to_bytes32(
            &compute_batch_statements_root(seal.chain_id, shape, &pubs)?,
        );
        ensure!(
            seal.statements_root == expected_stmt_root,
            "batch_seal statements_root does not match block shielded transactions"
        );

        verify_koala_batch_seal(&desc_bytes, seal)
            .map_err(|e| anyhow::anyhow!("cold KoalaBatchSeal verification failed: {e}"))?;

        Ok((batch_id, pubs.len() as u64))
    }

    /// Builds the `StateWriteBatch` entries for a verified block seal so callers (`node.rs`) can commit
    /// seal state atomically inside the block's single SQLite transaction!
    pub fn stage_verified_seal_batch(
        &self,
        batch_id: [u8; 32],
        seal: &KoalaBatchSeal,
        verified_weight: u64,
        escrow_added: u128,
    ) -> Result<(ProverNetworkState, StateWriteBatch)> {
        ensure!(
            seal.prover_payout != [0u8; 32],
            "batch_seal prover_payout must be non-zero"
        );
        ensure!(verified_weight > 0, "verified_weight must be > 0");
        if self.is_batch_seen(&batch_id)? || self.is_statements_root_seen(&seal.statements_root)? {
            bail!("duplicate batch_seal replay rejected in record_verified_seal");
        }

        let mut st = self.load_state()?;
        st.escrow_balance = st
            .escrow_balance
            .checked_add(escrow_added)
            .ok_or_else(|| anyhow::anyhow!("prover escrow_balance overflow"))?;
        let payout_amount = PROVER_FEE_PER_WEIGHT
            .saturating_mul(u128::from(verified_weight))
            .min(st.escrow_balance);
        st.escrow_balance = st.escrow_balance.saturating_sub(payout_amount);
        st.total_escrow_paid = st
            .total_escrow_paid
            .checked_add(payout_amount)
            .ok_or_else(|| anyhow::anyhow!("prover total_escrow_paid overflow"))?;
        st.total_seals_verified = st.total_seals_verified.saturating_add(1);
        st.total_proof_weight_verified = st
            .total_proof_weight_verified
            .saturating_add(verified_weight);

        // Persist per-payout escrow credit under dedicated key `escrow:<32B>` (avoiding unbounded JSON growth)
        // while keeping a bounded summary entry for small maps.
        let prev_credit = self.get_escrow_credit(&seal.prover_payout)?;
        let next_credit = prev_credit
            .checked_add(payout_amount)
            .ok_or_else(|| anyhow::anyhow!("prover payout credit overflow"))?;
        let key_hex = hex::encode(seal.prover_payout);
        if st.escrow_credits_by_payout.len() < 1024
            || st.escrow_credits_by_payout.contains_key(&key_hex)
        {
            st.escrow_credits_by_payout.insert(key_hex, next_credit);
        }

        st.epoch_seals.push(VerifiedSealWork {
            batch_id,
            prover_payout: seal.prover_payout,
            verified_proof_weight: verified_weight,
        });

        let mut batch = StateWriteBatch::default();
        batch
            .storage
            .insert((self.reg_addr, Self::key(b"seen:", &batch_id)), Some(vec![1]));
        batch.storage.insert(
            (self.reg_addr, Self::key(b"stmt:", &seal.statements_root)),
            Some(vec![1]),
        );
        batch.storage.insert(
            (self.reg_addr, Self::key(b"escrow:", &seal.prover_payout)),
            Some(next_credit.to_le_bytes().to_vec()),
        );
        batch
            .storage
            .insert((self.reg_addr, b"state".to_vec()), Some(serde_json::to_vec(&st)?));
        Ok((st, batch))
    }

    /// Commits a verified block seal + accrued prover fee escrow into durable state.
    pub fn record_verified_seal(
        &self,
        batch_id: [u8; 32],
        seal: &KoalaBatchSeal,
        verified_weight: u64,
        escrow_added: u128,
    ) -> Result<ProverNetworkState> {
        let (st, batch) =
            self.stage_verified_seal_batch(batch_id, seal, verified_weight, escrow_added)?;
        self.provider.commit_batch(batch)?;
        Ok(st)
    }

    /// Drains accepted seals for epoch settlement and advances `current_epoch` strictly monotonically.
    pub fn drain_epoch_seals(&self, next_epoch: u64) -> Result<Vec<VerifiedSealWork>> {
        let mut st = self.load_state()?;
        ensure!(
            next_epoch > st.current_epoch,
            "drain_epoch_seals next_epoch {next_epoch} must be > current_epoch {}",
            st.current_epoch
        );
        let drained = std::mem::take(&mut st.epoch_seals);
        st.current_epoch = next_epoch;
        let mut batch = StateWriteBatch::default();
        batch
            .storage
            .insert((self.reg_addr, b"state".to_vec()), Some(serde_json::to_vec(&st)?));
        self.provider.commit_batch(batch)?;
        Ok(drained)
    }
}

/// Configuration for a permissionless `fort prover-worker` aggregator.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProverWorkerConfig {
    pub chain_id: u64,
    pub genesis_hash: [u8; 32],
    pub shape: BatchTreeShape,
    /// Shielded payout commitment bound into every generated outer seal (anti-front-running!).
    pub prover_payout: [u8; 32],
}

/// Permissionless Proof Network worker aggregating shielded leaf proofs into a compact `KoalaBatchSeal`.
pub struct ProverWorker {
    pub config: ProverWorkerConfig,
}

impl ProverWorker {
    pub fn new(config: ProverWorkerConfig) -> Self {
        Self { config }
    }

    /// Aggregates a batch of `(TxBody, TxWitness)` shielded transactions for block `(height, parent_hash)`
    /// into `(descriptor_bytes, KoalaBatchSeal)`.
    pub fn seal_block_txs(
        &self,
        height: u64,
        parent_hash: [u8; 32],
        txs: &[TxBody],
        witnesses: &[TxWitness],
    ) -> Result<(Vec<u8>, KoalaBatchSeal)> {
        ensure!(txs.len() == witnesses.len(), "txs/witnesses length mismatch");
        ensure!(
            self.config.chain_id < KOALABEAR_MODULUS_U64,
            "ProverWorker chain_id {} exceeds KoalaBear prime modulus",
            self.config.chain_id
        );
        let chain_id_u32 = u32::try_from(self.config.chain_id)
            .map_err(|_| anyhow::anyhow!("ProverWorker chain_id overflows u32"))?;
        let mut leaf_proofs: Vec<&[u8]> = Vec::new();
        let mut pubs: Vec<KoalaPublic> = Vec::new();
        for (body, wit) in txs.iter().zip(witnesses.iter()) {
            if let (TxKind::Shielded(_), TxWitness::Shielded(proof)) = (&body.kind, wit) {
                let spi = body
                    .shielded_public_inputs(self.config.genesis_hash)
                    .ok_or_else(|| anyhow::anyhow!("missing shielded public inputs"))?;
                let kp = spi.to_koala_inputs()?;
                leaf_proofs.push(proof.stark_proof.as_slice());
                pubs.push(kp);
            }
        }
        ensure!(
            leaf_proofs.len() == self.config.shape.batch_size(),
            "ProverWorker {:?} expects {} shielded txs, got {}",
            self.config.shape,
            self.config.shape.batch_size(),
            leaf_proofs.len()
        );
        let ctx = compute_block_seal_context(
            self.config.chain_id,
            &self.config.genesis_hash,
            height,
            &parent_hash,
        );
        let leaf_refs: Vec<(&[u8], &KoalaPublic)> = leaf_proofs
            .into_iter()
            .zip(pubs.iter())
            .collect();
        let (seal, desc_bytes) = aggregate_koala_batch(
            chain_id_u32,
            self.config.shape,
            &leaf_refs,
            ctx,
            self.config.prover_payout,
        )?;
        Ok((desc_bytes, seal))
    }
}
