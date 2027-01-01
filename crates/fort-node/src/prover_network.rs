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
use crate::types::{TxBody, TxEnvelope, TxKind, TxWitness};
use anyhow::{bail, ensure, Result};
use fort_crypto::{
    aggregate_koala_batch_for_protocol, compute_batch_statements_root, decode_koala_descriptor,
    descriptor_verifier_id, koala_digest_to_bytes32,
    resolve_canonical_koala_descriptor_cold_for_protocol, seal_spendable_forts2_reward_note,
    sha3_256, verify_koala_batch_seal_for_protocol, Address, BatchTreeShape, KoalaBatchSeal,
    KoalaPublic, PqFuelSchedule, ShieldedPaymentAddress,
};
use fort_state::{StateProvider, StateWriteBatch};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

/// Hard size cap on registered `FTDESC01` verifier descriptors (4 KiB, matching `fort-zk`).
pub const MAX_DESCRIPTOR_BYTES: usize = 4 * 1024;
/// Hard size cap on outer `KoalaBatchSeal.seal_bytes` (512 KiB, matching `fort-zk`).
pub const MAX_OUTER_SEAL_BYTES: usize = 512 * 1024;
/// Default day-one active `KoalaBatchSeal` cap for Protocol V14 (`4 × Batch1024 = 4,096` txs/block).
pub const MAX_BATCH_SEALS_PER_BLOCK: usize = 4;
/// Hard Protocol V14 consensus ceiling for elastic capacity tiers (`4 / 8 / 16 / 32 / 64`;
/// `64 × Batch1024 = 65,536` shielded transactions per block).
pub const MAX_BATCH_SEALS_PER_BLOCK_CEILING: usize = 64;
/// KoalaBear prime modulus (`2^31 - 2^24 + 1`).
const KOALABEAR_MODULUS_U64: u64 = 2_130_706_433;

/// Compact Proof Network submission: `N` shielded `TxBody` payloads (with their ~54 KiB inline
/// leaf STARK proofs stripped) covered by one cold-verifiable `~163 KiB` outer `KoalaBatchSeal`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedBatch {
    pub txs: Vec<TxBody>,
    pub seal: KoalaBatchSeal,
}

/// Computes the canonical `BlockHeader.batch_seal_root` over `1..=MAX_BATCH_SEALS_PER_BLOCK` seals.
/// For a single seal, returns `compute_batch_seal_root(seals[0])` bit-for-bit identically to V13.
pub fn compute_batch_seals_root(seals: &[&KoalaBatchSeal]) -> [u8; 32] {
    if seals.len() == 1 {
        return compute_batch_seal_root(seals[0]);
    }
    let mut h = Sha3_256::new();
    h.update(b"fort:batch-seals:multi:v1:");
    h.update((seals.len() as u32).to_le_bytes());
    for seal in seals {
        h.update(compute_batch_seal_root(seal));
    }
    h.finalize().into()
}

/// Decoupled mempool `KoalaBatchSeal` context hash (`Protocol V14+`): binds strictly to
/// `(chain_id, genesis_hash)` so Prover Workers can fold mempool batches continuously across
/// `0.4–2 s` BFT slots and view changes without expiring mid-fold, while `batch_id` +
/// `statements_root` replay sets prevent any batch from ever being applied twice.
pub fn compute_mempool_seal_context(chain_id: u64, genesis_hash: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"fort:batch-seal:mempool:v1:");
    h.update(chain_id.to_le_bytes());
    h.update(genesis_hash);
    h.finalize().into()
}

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

/// Extracts ordered `KoalaPublic` statements from a contiguous slice of shielded transactions
/// while enforcing ALL `ZK-001` & `Grok MONETARY-005` sealed-batch transaction invariants:
/// - Rejects `fee_sponsor.is_some()` and `target_contract == Some(Address::ZERO)` (`[CRIT-03]`).
/// - Rejects empty `encrypted_notes`, `gas_limit <= shielded_proof_verify`, `disclosed_value > 0`,
///   `has_mode_b_deposit`, duplicate `output_commitments`, and non-canonical encrypted note sizes (`ZK-001`).
pub fn extract_shielded_koala_publics(
    txs: &[TxBody],
    genesis_hash: [u8; 32],
) -> Result<Vec<KoalaPublic>> {
    extract_shielded_koala_publics_for_protocol(txs, genesis_hash, 17)
}

/// Protocol-version-aware variant of [`extract_shielded_koala_publics`] (`G2.1` / `PQ-010`).
pub fn extract_shielded_koala_publics_for_protocol(
    txs: &[TxBody],
    genesis_hash: [u8; 32],
    protocol_version: u32,
) -> Result<Vec<KoalaPublic>> {
    let pq_fuel = PqFuelSchedule::default();
    let mut pubs = Vec::new();
    for (i, body) in txs.iter().enumerate() {
        if let TxKind::Shielded(ref s) = &body.kind {
            ensure!(
                s.fee_sponsor.is_none(),
                "batch-sealed shielded tx[{i}] cannot carry fee_sponsor"
            );
            ensure!(
                s.target_contract != Some(Address::ZERO),
                "batch-sealed shielded tx[{i}] cannot use Address::ZERO target_contract"
            );
            ensure!(
                !(s.deploy_salt.is_some() && s.target_contract.is_some()),
                "ZK-001: batch-sealed shielded tx[{i}] cannot set both deploy_salt and target_contract"
            );
            if let Some(spi) = body.shielded_public_inputs_for_protocol(genesis_hash, protocol_version)
            {
                fort_crypto::validate_sealed_batch_tx_fields_for_protocol(
                    &s.nullifiers,
                    &s.output_commitments,
                    &s.encrypted_notes,
                    spi.fee,
                    spi.gas_limit,
                    spi.disclosed_value,
                    spi.has_mode_b_deposit,
                    &pq_fuel,
                    protocol_version,
                )
                .map_err(|e| {
                    anyhow::anyhow!("ZK-001: batch-sealed shielded tx[{i}] invalid: {e}")
                })?;
                ensure!(
                    spi.encrypted_notes_hash
                        == fort_crypto::hash_encrypted_notes_for_protocol(
                            &s.encrypted_notes,
                            protocol_version,
                        ),
                    "ZK-001/PQ-010: SealedBatch tx[{i}] encrypted_notes_hash mismatch"
                );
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
    /// Legacy pre-v0.9 inline seal list (kept empty on v0.9+ writes; active epoch work is sharded
    /// per `(epoch, prover_payout)` in keyed storage slots `ep_work:` / `ep_provers:` `[CRIT-03]`).
    #[serde(default)]
    pub epoch_seals: Vec<VerifiedSealWork>,
    /// O(1) count of verified seals accepted in `current_epoch` (`[CRIT-03]`).
    #[serde(default)]
    pub epoch_seal_count: u64,
    /// O(1) sum of verified proof weight accepted in `current_epoch` (`[CRIT-03]`).
    #[serde(default)]
    pub epoch_total_weight: u64,
    /// Cumulative escrowed `prover_fee` payouts credited per `prover_payout` commitment (hex).
    pub escrow_credits_by_payout: BTreeMap<String, u128>,
}

/// Deterministic block interval between automatic `ProverNetworkEngine` epoch-seal drains (`[CRIT-03]`).
pub const PROVER_EPOCH_BLOCKS: u64 = 1_800;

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

    fn epoch_provers_key(epoch: u64) -> Vec<u8> {
        let mut k = Vec::with_capacity(11 + 8);
        k.extend_from_slice(b"ep_provers:");
        k.extend_from_slice(&epoch.to_le_bytes());
        k
    }

    fn epoch_work_key(epoch: u64, prover_payout: &[u8; 32]) -> Vec<u8> {
        let mut k = Vec::with_capacity(8 + 8 + 32);
        k.extend_from_slice(b"ep_work:");
        k.extend_from_slice(&epoch.to_le_bytes());
        k.extend_from_slice(prover_payout);
        k
    }

    fn load_epoch_provers(&self, epoch: u64) -> Result<Vec<[u8; 32]>> {
        let Some(raw) = self
            .provider
            .get_storage(&self.reg_addr, &Self::epoch_provers_key(epoch))?
        else {
            return Ok(Vec::new());
        };
        ensure!(
            raw.len() % 32 == 0,
            "corrupt ep_provers blob length {} for epoch {epoch}",
            raw.len()
        );
        let mut out = Vec::with_capacity(raw.len() / 32);
        for chunk in raw.chunks_exact(32) {
            out.push(chunk.try_into().unwrap());
        }
        Ok(out)
    }

    fn load_epoch_work(&self, epoch: u64, prover_payout: &[u8; 32]) -> Result<u64> {
        let Some(raw) = self
            .provider
            .get_storage(&self.reg_addr, &Self::epoch_work_key(epoch, prover_payout))?
        else {
            return Ok(0);
        };
        let arr: [u8; 8] = raw
            .try_into()
            .map_err(|_| anyhow::anyhow!("corrupt ep_work u64 in prover registry"))?;
        Ok(u64::from_le_bytes(arr))
    }

    /// Returns aggregated verified proof work per `prover_payout` in the current epoch (`[CRIT-03]`).
    pub fn current_epoch_work_summary(&self) -> Result<Vec<VerifiedSealWork>> {
        let st = self.load_state()?;
        let mut by_payout: BTreeMap<[u8; 32], u64> = BTreeMap::new();
        for w in &st.epoch_seals {
            *by_payout.entry(w.prover_payout).or_insert(0) = by_payout
                .get(&w.prover_payout)
                .copied()
                .unwrap_or(0)
                .saturating_add(w.verified_proof_weight);
        }
        for payout in self.load_epoch_provers(st.current_epoch)? {
            let wt = self.load_epoch_work(st.current_epoch, &payout)?;
            if wt > 0 {
                *by_payout.entry(payout).or_insert(0) = by_payout
                    .get(&payout)
                    .copied()
                    .unwrap_or(0)
                    .saturating_add(wt);
            }
        }
        Ok(by_payout
            .into_iter()
            .map(|(prover_payout, verified_proof_weight)| {
                let mut pre = Vec::with_capacity(64);
                pre.extend_from_slice(b"fort:v14:epoch-seal-agg:");
                pre.extend_from_slice(&st.current_epoch.to_le_bytes());
                pre.extend_from_slice(&prover_payout);
                VerifiedSealWork {
                    batch_id: sha3_256(&pre),
                    prover_payout,
                    verified_proof_weight,
                }
            })
            .collect())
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

    /// Stages registration of a spendable `forts2:` payout address for `prover_payout`
    /// (`PRIVACY-002`, `MONETARY-004`) inside a `StateWriteBatch`.
    pub fn stage_register_prover_payout_address(
        &self,
        prover_payout: [u8; 32],
        forts2_address: &str,
    ) -> Result<StateWriteBatch> {
        ensure!(prover_payout != [0u8; 32], "prover_payout must be non-zero");
        let parsed = ShieldedPaymentAddress::from_shielded_str(forts2_address)?;
        parsed.validate_active_v16_keys()?;
        let canonical = parsed.to_forts3()?;
        let mut batch = StateWriteBatch::default();
        batch.storage.insert(
            (self.reg_addr, Self::key(b"payout_addr:", &prover_payout)),
            Some(canonical.into_bytes()),
        );
        Ok(batch)
    }

    /// Registers a `forts2:` payout address for a `prover_payout` commitment (`PRIVACY-002`, `MONETARY-004`)
    /// so both escrowed prover fees and matured 20% Proof Network epoch rewards mint spendable shielded notes!
    pub fn register_prover_payout_address(
        &self,
        prover_payout: [u8; 32],
        forts2_address: &str,
    ) -> Result<()> {
        let batch = self.stage_register_prover_payout_address(prover_payout, forts2_address)?;
        self.provider.commit_batch(batch)?;
        Ok(())
    }

    pub fn get_prover_payout_address(&self, prover_payout: &[u8; 32]) -> Result<Option<String>> {
        let Some(raw) = self
            .provider
            .get_storage(&self.reg_addr, &Self::key(b"payout_addr:", prover_payout))?
        else {
            return Ok(None);
        };
        Ok(String::from_utf8(raw).ok())
    }

    /// Collects registered `forts2:` payout addresses for a list of `VerifiedSealWork` provers (`PRIVACY-002`).
    pub fn payout_addresses_for_work(
        &self,
        work: &[VerifiedSealWork],
    ) -> Result<BTreeMap<[u8; 32], String>> {
        let mut out = BTreeMap::new();
        for w in work {
            if !out.contains_key(&w.prover_payout) {
                if let Some(addr) = self.get_prover_payout_address(&w.prover_payout)? {
                    out.insert(w.prover_payout, addr);
                }
            }
        }
        Ok(out)
    }

    /// Stages a spendable shielded payout claim of accumulated user-funded `prover_fee` escrow
    /// (`MONETARY-004`, `PRIVACY-002`, `PRIVACY-003`), emitting a spendable `forts3:` note into
    /// `batch.new_notes` and debiting `escrow:<prover_payout>` to `0`.
    ///
    /// # Privacy Boundary (`PRIVACY-003` — Transparent Coinbase / Consensus-Push Note)
    /// Because every validator MUST independently derive the exact same `note_commitment` and
    /// `EncryptedNote` when replaying `stage_claim_prover_escrow`, `seal_spendable_forts2_reward_note`
    /// derives KEM & blinding deterministically from `(claim_height, prover_payout)` with an empty
    /// memo (sensitive user memos are strictly forbidden here). Prover operators requiring recipient
    /// confidentiality MUST auto-churn claimed reward notes via `seal_koala_for_payment_address`
    /// (which uses fresh OS CSPRNG entropy) prior to downstream spending.
    pub fn stage_claim_prover_escrow(
        &self,
        prover_payout: [u8; 32],
        claim_height: u64,
    ) -> Result<(u128, StateWriteBatch)> {
        let credit = self.get_escrow_credit(&prover_payout)?;
        ensure!(credit > 0, "no claimable prover escrow credit for payout key");
        let forts2 = self
            .get_prover_payout_address(&prover_payout)?
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "PRIVACY-002: register a forts2: payout address before claiming prover escrow"
                )
            })?;
        let mut ctx = Vec::with_capacity(64);
        ctx.extend_from_slice(b"fort:v14:prover-escrow-claim:v1:");
        ctx.extend_from_slice(&claim_height.to_le_bytes());
        ctx.extend_from_slice(&prover_payout);
        let (note, enc) = seal_spendable_forts2_reward_note(&forts2, credit, &ctx)?;
        let mut st = self.load_state()?;
        st.escrow_credits_by_payout
            .remove(&hex::encode(prover_payout));
        let mut batch = StateWriteBatch::default();
        batch.storage.insert(
            (self.reg_addr, Self::key(b"escrow:", &prover_payout)),
            Some(0u128.to_le_bytes().to_vec()),
        );
        batch.storage.insert(
            (self.reg_addr, b"state".to_vec()),
            Some(serde_json::to_vec(&st)?),
        );
        batch.new_notes.push((note.commitment(), enc));
        Ok((credit, batch))
    }

    pub fn get_descriptor(&self, verifier_id: &[u8; 32]) -> Result<Option<Vec<u8>>> {
        self.provider
            .get_storage(&self.reg_addr, &Self::key(b"desc:", verifier_id))
    }

    /// Resolves a verified `FTDESC01` descriptor from on-chain registry state or, when
    /// `allow_canonical_builtin` is enabled (Protocol V14+), via `Grok ZK-002` cold O(1) lookup
    /// parameterized by `protocol_version`.
    pub fn resolve_descriptor_for_protocol(
        &self,
        chain_id: u32,
        shape: BatchTreeShape,
        verifier_id: &[u8; 32],
        allow_canonical_builtin: bool,
        protocol_version: u32,
    ) -> Result<Vec<u8>> {
        if let Some(desc_bytes) = self.get_descriptor(verifier_id)? {
            return Ok(desc_bytes);
        }
        if allow_canonical_builtin {
            return resolve_canonical_koala_descriptor_cold_for_protocol(
                chain_id,
                shape,
                verifier_id,
                protocol_version,
            );
        }
        bail!(
            "unregistered batch_seal verifier_id {}",
            hex::encode(verifier_id)
        );
    }

    /// Resolves a verified `FTDESC01` descriptor from on-chain registry state or canonical builtin
    /// (supporting both V17 and historical V16 `FTDESC01` verifier IDs for cold replay).
    pub fn resolve_descriptor(
        &self,
        chain_id: u32,
        shape: BatchTreeShape,
        verifier_id: &[u8; 32],
        allow_canonical_builtin: bool,
    ) -> Result<Vec<u8>> {
        if let Some(desc_bytes) = self.get_descriptor(verifier_id)? {
            return Ok(desc_bytes);
        }
        if allow_canonical_builtin {
            if let Ok(desc) = resolve_canonical_koala_descriptor_cold_for_protocol(
                chain_id,
                shape,
                verifier_id,
                17,
            ) {
                return Ok(desc);
            }
            return resolve_canonical_koala_descriptor_cold_for_protocol(
                chain_id,
                shape,
                verifier_id,
                16,
            );
        }
        bail!(
            "unregistered batch_seal verifier_id {}",
            hex::encode(verifier_id)
        );
    }

    /// Verifies `1..=MAX_BATCH_SEALS_PER_BLOCK` attached `KoalaBatchSeal`s cold in parallel via
    /// Rayon against the block's leading shielded transactions under V17 protocol semantics (`G2.1`).
    ///
    /// Returns `(verified_seals: Vec<([u8; 32], u64)>, covered_shielded_count: usize)`.
    /// Any shielded transaction at ordinal `< covered_shielded_count` is cryptographically verified
    /// by its covering `KoalaBatchSeal` and may carry a stripped inline leaf witness under V14+.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_block_seals(
        &self,
        chain_id: u64,
        genesis_hash: [u8; 32],
        height: u64,
        parent_hash: [u8; 32],
        txs: &[TxBody],
        seals: &[&KoalaBatchSeal],
        allow_multi_batch_seal: bool,
        max_batch_seals: usize,
    ) -> Result<(Vec<([u8; 32], u64)>, usize)> {
        self.verify_block_seals_for_protocol(
            chain_id,
            genesis_hash,
            height,
            parent_hash,
            txs,
            seals,
            allow_multi_batch_seal,
            max_batch_seals,
            crate::upgrade::PROTOCOL_VERSION_V17_090,
        )
    }

    /// Protocol-version-aware variant of [`ProverNetworkEngine::verify_block_seals`] (`G2.1` / `PQ-010`).
    #[allow(clippy::too_many_arguments)]
    pub fn verify_block_seals_for_protocol(
        &self,
        chain_id: u64,
        genesis_hash: [u8; 32],
        height: u64,
        parent_hash: [u8; 32],
        txs: &[TxBody],
        seals: &[&KoalaBatchSeal],
        allow_multi_batch_seal: bool,
        max_batch_seals: usize,
        protocol_version: u32,
    ) -> Result<(Vec<([u8; 32], u64)>, usize)> {
        let (res, covered, _) = self.verify_block_seals_with_cache_detailed_for_protocol(
            chain_id,
            genesis_hash,
            height,
            parent_hash,
            txs,
            seals,
            allow_multi_batch_seal,
            max_batch_seals,
            None,
            protocol_version,
        )?;
        Ok((res, covered))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn verify_block_seals_with_cache_detailed(
        &self,
        chain_id: u64,
        genesis_hash: [u8; 32],
        height: u64,
        parent_hash: [u8; 32],
        txs: &[TxBody],
        seals: &[&KoalaBatchSeal],
        allow_multi_batch_seal: bool,
        max_batch_seals: usize,
        preverified_cache: Option<&std::collections::HashMap<[u8; 32], Arc<SealedBatch>>>,
    ) -> Result<(Vec<([u8; 32], u64)>, usize, bool)> {
        self.verify_block_seals_with_cache_detailed_for_protocol(
            chain_id,
            genesis_hash,
            height,
            parent_hash,
            txs,
            seals,
            allow_multi_batch_seal,
            max_batch_seals,
            preverified_cache,
            crate::upgrade::PROTOCOL_VERSION_V17_090,
        )
    }

    /// Protocol-version-aware variant of [`ProverNetworkEngine::verify_block_seals_with_cache_detailed`]
    /// (`G2.1` / `PQ-010`). Strictly rejects legacy `< 17` seals when `protocol_version >= 17`.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_block_seals_with_cache_detailed_for_protocol(
        &self,
        chain_id: u64,
        genesis_hash: [u8; 32],
        height: u64,
        parent_hash: [u8; 32],
        txs: &[TxBody],
        seals: &[&KoalaBatchSeal],
        allow_multi_batch_seal: bool,
        max_batch_seals: usize,
        preverified_cache: Option<&std::collections::HashMap<[u8; 32], Arc<SealedBatch>>>,
        protocol_version: u32,
    ) -> Result<(Vec<([u8; 32], u64)>, usize, bool)> {
        if seals.is_empty() {
            return Ok((Vec::new(), 0, true));
        }
        if !allow_multi_batch_seal {
            ensure!(
                seals.len() == 1,
                "multiple batch_seals ({}) require Protocol V14+",
                seals.len()
            );
            let (bid, w) = self.verify_block_seal_for_protocol(
                chain_id,
                genesis_hash,
                height,
                parent_hash,
                txs,
                seals[0],
                protocol_version,
            )?;
            return Ok((vec![(bid, w)], w as usize, false));
        }
        let active_cap = max_batch_seals.clamp(1, MAX_BATCH_SEALS_PER_BLOCK_CEILING);
        ensure!(
            seals.len() <= active_cap,
            "block carries {} batch_seals exceeding active consensus tier cap {active_cap}",
            seals.len()
        );
        ensure!(
            chain_id < KOALABEAR_MODULUS_U64,
            "chain_id {chain_id} exceeds KoalaBear prime modulus"
        );
        let chain_id_u32 = u32::try_from(chain_id)
            .map_err(|_| anyhow::anyhow!("chain_id {chain_id} overflows u32"))?;

        let block_ctx = compute_block_seal_context(chain_id, &genesis_hash, height, &parent_hash);
        let mempool_ctx = compute_mempool_seal_context(chain_id, &genesis_hash);

        let total_covered: usize = seals.iter().map(|s| s.batch_size as usize).sum();
        ensure!(
            total_covered > 0 && total_covered <= txs.len(),
            "batch_seals total batch_size {total_covered} out of bounds for {} txs",
            txs.len()
        );
        // `[CRIT-01]` + `ZK-001`: All batch-sealed transactions MUST form a contiguous all-shielded
        // prefix `txs[0..total_covered]` satisfying `validate_sealed_batch_tx_invariants_for_protocol`
        // BEFORE accepting even cached seals!
        for (i, body) in txs[..total_covered].iter().enumerate() {
            let TxKind::Shielded(ref s) = body.kind else {
                bail!(
                    "batch_seals require contiguous shielded tx prefix 0..{total_covered}; tx[{i}] is not shielded"
                );
            };
            ensure!(
                s.fee_sponsor.is_none(),
                "batch-sealed tx[{i}] cannot carry fee_sponsor"
            );
            ensure!(
                s.target_contract != Some(Address::ZERO),
                "batch-sealed tx[{i}] cannot use Address::ZERO target_contract"
            );
        }

        let mut seen_batch_ids = HashSet::with_capacity(seals.len());
        let mut seen_stmt_roots = HashSet::with_capacity(seals.len());
        // `[CRIT-02]` Pre-allocate slot array indexed by seal position `0..seals.len()` so mixed
        // cache hits and cold-verified misses ALWAYS preserve exact deterministic `seals` order!
        let mut ordered_results: Vec<Option<([u8; 32], u64)>> = vec![None; seals.len()];
        let mut all_cache_hits = true;
        let mut work_items: Vec<(
            usize,
            BatchTreeShape,
            [u8; 32],
            Vec<u8>,
            &KoalaBatchSeal,
            Vec<KoalaPublic>,
        )> = Vec::new();
        let mut offset = 0usize;
        for (idx, seal) in seals.iter().enumerate() {
            ensure!(
                seal.chain_id == chain_id_u32,
                "batch_seal[{idx}] chain_id {} != {chain_id_u32}",
                seal.chain_id
            );
            ensure!(
                seal.prover_payout != [0u8; 32],
                "batch_seal[{idx}] prover_payout must be non-zero"
            );
            ensure!(
                !seal.seal_bytes.is_empty() && seal.seal_bytes.len() <= MAX_OUTER_SEAL_BYTES,
                "batch_seal[{idx}] seal_bytes size {} out of bounds",
                seal.seal_bytes.len()
            );
            ensure!(
                seal.context_hash == block_ctx || seal.context_hash == mempool_ctx,
                "batch_seal[{idx}] context_hash mismatch at height {height}"
            );
            let shape = shape_for_batch_size(seal.batch_size)?;
            let batch_id =
                compute_block_batch_id(chain_id, &seal.statements_root, &seal.context_hash);
            ensure!(
                seen_batch_ids.insert(batch_id)
                    && seen_stmt_roots.insert(seal.statements_root)
                    && !self.is_batch_seen(&batch_id)?
                    && !self.is_statements_root_seen(&seal.statements_root)?,
                "duplicate batch_seal[{idx}] replay rejected"
            );
            let len = seal.batch_size as usize;
            let slice_pubs = extract_shielded_koala_publics_for_protocol(
                &txs[offset..offset + len],
                genesis_hash,
                protocol_version,
            )?;
            ensure!(
                slice_pubs.len() == len,
                "batch_seal[{idx}] batch_size {len} != extracted shielded count {}",
                slice_pubs.len()
            );
            let desc_bytes = self.resolve_descriptor_for_protocol(
                chain_id_u32,
                shape,
                &seal.verifier_id,
                true,
                protocol_version,
            )?;
            if seal.context_hash == mempool_ctx {
                if let Some(cached) = preverified_cache.and_then(|c| c.get(&batch_id)) {
                    if cached.seal == **seal && cached.txs.as_slice() == &txs[offset..offset + len] {
                        ordered_results[idx] = Some((batch_id, len as u64));
                        offset += len;
                        continue;
                    }
                }
            }
            all_cache_hits = false;
            work_items.push((idx, shape, batch_id, desc_bytes, *seal, slice_pubs));
            offset += len;
        }

        if !work_items.is_empty() {
            // Parallel cold verification across all non-cached outer seals.
            let verified: Vec<(usize, ([u8; 32], u64))> = work_items
                .into_par_iter()
                .map(|(orig_idx, shape, batch_id, desc_bytes, seal, slice_pubs)| {
                    let expected_stmt_root = koala_digest_to_bytes32(
                        &compute_batch_statements_root(seal.chain_id, shape, &slice_pubs)?,
                    );
                    ensure!(
                        seal.statements_root == expected_stmt_root,
                        "batch_seal[{orig_idx}] statements_root does not match block shielded transactions"
                    );
                    verify_koala_batch_seal_for_protocol(&desc_bytes, seal, protocol_version)
                        .map_err(|e| {
                            anyhow::anyhow!(
                                "cold KoalaBatchSeal[{orig_idx}] verification failed: {e}"
                            )
                        })?;
                    Ok((orig_idx, (batch_id, slice_pubs.len() as u64)))
                })
                .collect::<Result<Vec<_>>>()?;

            for (orig_idx, res) in verified {
                ordered_results[orig_idx] = Some(res);
            }
        }

        let final_results: Vec<([u8; 32], u64)> = ordered_results
            .into_iter()
            .map(|opt| opt.expect("every seal index populated"))
            .collect();
        Ok((final_results, total_covered, all_cache_hits))
    }

    /// Cold-verifies a standalone mempool `SealedBatch` on RPC/P2P admission under V17 semantics.
    pub fn verify_mempool_sealed_batch(
        &self,
        chain_id: u64,
        genesis_hash: [u8; 32],
        batch: &SealedBatch,
    ) -> Result<([u8; 32], u64)> {
        self.verify_mempool_sealed_batch_for_protocol(
            chain_id,
            genesis_hash,
            batch,
            crate::upgrade::PROTOCOL_VERSION_V17_090,
        )
    }

    /// Protocol-version-aware variant of [`ProverNetworkEngine::verify_mempool_sealed_batch`]
    /// (`G2.1` / `PQ-010`). Strictly rejects legacy `< 17` seals when `protocol_version >= 17`.
    pub fn verify_mempool_sealed_batch_for_protocol(
        &self,
        chain_id: u64,
        genesis_hash: [u8; 32],
        batch: &SealedBatch,
        protocol_version: u32,
    ) -> Result<([u8; 32], u64)> {
        ensure!(
            chain_id < KOALABEAR_MODULUS_U64,
            "chain_id {chain_id} exceeds KoalaBear prime modulus"
        );
        let chain_id_u32 = u32::try_from(chain_id)
            .map_err(|_| anyhow::anyhow!("chain_id {chain_id} overflows u32"))?;
        let seal = &batch.seal;
        ensure!(
            seal.chain_id == chain_id_u32,
            "sealed batch chain_id {} != {chain_id_u32}",
            seal.chain_id
        );
        ensure!(
            seal.prover_payout != [0u8; 32],
            "sealed batch prover_payout must be non-zero"
        );
        ensure!(
            !seal.seal_bytes.is_empty() && seal.seal_bytes.len() <= MAX_OUTER_SEAL_BYTES,
            "sealed batch seal_bytes size {} out of bounds",
            seal.seal_bytes.len()
        );
        let mempool_ctx = compute_mempool_seal_context(chain_id, &genesis_hash);
        ensure!(
            seal.context_hash == mempool_ctx,
            "mempool sealed batch context_hash mismatch"
        );
        let shape = shape_for_batch_size(seal.batch_size)?;
        ensure!(
            batch.txs.len() == seal.batch_size as usize,
            "sealed batch tx count {} != batch_size {}",
            batch.txs.len(),
            seal.batch_size
        );
        let batch_id = compute_block_batch_id(chain_id, &seal.statements_root, &seal.context_hash);
        if self.is_batch_seen(&batch_id)? || self.is_statements_root_seen(&seal.statements_root)? {
            bail!("duplicate sealed batch replay rejected");
        }
        let desc_bytes = self.resolve_descriptor_for_protocol(
            chain_id_u32,
            shape,
            &seal.verifier_id,
            true,
            protocol_version,
        )?;
        let pubs = extract_shielded_koala_publics_for_protocol(
            &batch.txs,
            genesis_hash,
            protocol_version,
        )?;
        ensure!(
            pubs.len() == batch.txs.len(),
            "sealed batch contains non-shielded transactions"
        );
        let expected_stmt_root = koala_digest_to_bytes32(&compute_batch_statements_root(
            seal.chain_id,
            shape,
            &pubs,
        )?);
        ensure!(
            seal.statements_root == expected_stmt_root,
            "sealed batch statements_root mismatch"
        );
        verify_koala_batch_seal_for_protocol(&desc_bytes, seal, protocol_version)
            .map_err(|e| anyhow::anyhow!("cold mempool KoalaBatchSeal verification failed: {e}"))?;
        Ok((batch_id, pubs.len() as u64))
    }

    /// Stages state mutations for `1..=MAX_BATCH_SEALS_PER_BLOCK` verified seals atomically into
    /// one `StateWriteBatch` using ONLY explicitly funded `user_prover_fees_collected` (`MONETARY-004`).
    /// Never conjures unbacked escrow credits!
    pub fn stage_verified_seals_batch_with_funding(
        &self,
        verified: &[([u8; 32], u64)],
        seals: &[&KoalaBatchSeal],
        user_prover_fees_collected: u128,
    ) -> Result<(ProverNetworkState, StateWriteBatch)> {
        ensure!(verified.len() == seals.len(), "verified/seals length mismatch");
        let mut st = self.load_state()?;
        let epoch = st.current_epoch;
        let mut batch = StateWriteBatch::default();
        let mut local_payout_credits: BTreeMap<[u8; 32], u128> = BTreeMap::new();
        let mut local_epoch_work: BTreeMap<[u8; 32], u64> = BTreeMap::new();
        let mut epoch_provers: std::collections::BTreeSet<[u8; 32]> = self
            .load_epoch_provers(epoch)?
            .into_iter()
            .collect();
        let initial_provers_len = epoch_provers.len();
        // MONETARY-004: Fund prover escrow strictly from actual user-paid prover fees collected in the block!
        st.escrow_balance = st
            .escrow_balance
            .checked_add(user_prover_fees_collected)
            .ok_or_else(|| anyhow::anyhow!("prover escrow_balance overflow"))?;
        for (&(batch_id, verified_weight), &seal) in verified.iter().zip(seals.iter()) {
            ensure!(
                seal.prover_payout != [0u8; 32],
                "batch_seal prover_payout must be non-zero"
            );
            ensure!(verified_weight > 0, "verified_weight must be > 0");
            if self.is_batch_seen(&batch_id)?
                || self.is_statements_root_seen(&seal.statements_root)?
            {
                bail!("duplicate batch_seal replay rejected in stage_verified_seals_batch");
            }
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
            st.epoch_seal_count = st.epoch_seal_count.saturating_add(1);
            st.epoch_total_weight = st.epoch_total_weight.saturating_add(verified_weight);

            let prev_credit = if let Some(&c) = local_payout_credits.get(&seal.prover_payout) {
                c
            } else {
                self.get_escrow_credit(&seal.prover_payout)?
            };
            let next_credit = prev_credit
                .checked_add(payout_amount)
                .ok_or_else(|| anyhow::anyhow!("prover payout credit overflow"))?;
            local_payout_credits.insert(seal.prover_payout, next_credit);
            let key_hex = hex::encode(seal.prover_payout);
            if st.escrow_credits_by_payout.len() < 1024
                || st.escrow_credits_by_payout.contains_key(&key_hex)
            {
                st.escrow_credits_by_payout.insert(key_hex, next_credit);
            }
            // `[CRIT-03]` Aggregate per-epoch prover work into sharded keyed slots (constant-size `state`!).
            let prev_w = if let Some(&w) = local_epoch_work.get(&seal.prover_payout) {
                w
            } else {
                self.load_epoch_work(epoch, &seal.prover_payout)?
            };
            local_epoch_work.insert(seal.prover_payout, prev_w.saturating_add(verified_weight));
            epoch_provers.insert(seal.prover_payout);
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
        }
        for (payout, total_w) in local_epoch_work {
            batch.storage.insert(
                (self.reg_addr, Self::epoch_work_key(epoch, &payout)),
                Some(total_w.to_le_bytes().to_vec()),
            );
        }
        if epoch_provers.len() != initial_provers_len {
            let mut blob = Vec::with_capacity(epoch_provers.len() * 32);
            for p in &epoch_provers {
                blob.extend_from_slice(p);
            }
            batch.storage.insert(
                (self.reg_addr, Self::epoch_provers_key(epoch)),
                Some(blob),
            );
        }
        batch.storage.insert(
            (self.reg_addr, b"state".to_vec()),
            Some(serde_json::to_vec(&st)?),
        );
        Ok((st, batch))
    }

    /// Backwards-compatible wrapper staging verified seals with zero conjured escrow (`MONETARY-004`).
    /// Callers collecting user fees MUST call `stage_verified_seals_batch_with_funding`.
    pub fn stage_verified_seals_batch(
        &self,
        verified: &[([u8; 32], u64)],
        seals: &[&KoalaBatchSeal],
    ) -> Result<(ProverNetworkState, StateWriteBatch)> {
        self.stage_verified_seals_batch_with_funding(verified, seals, 0)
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
        self.verify_block_seal_for_protocol(
            chain_id,
            genesis_hash,
            height,
            parent_hash,
            txs,
            seal,
            crate::upgrade::PROTOCOL_VERSION_V17_090,
        )
    }

    /// Protocol-version-aware variant of [`ProverNetworkEngine::verify_block_seal`] (`G2.1` / `PQ-010`).
    pub fn verify_block_seal_for_protocol(
        &self,
        chain_id: u64,
        genesis_hash: [u8; 32],
        height: u64,
        parent_hash: [u8; 32],
        txs: &[TxBody],
        seal: &KoalaBatchSeal,
        protocol_version: u32,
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
        let desc_bytes = self.resolve_descriptor_for_protocol(
            chain_id_u32,
            shape,
            &seal.verifier_id,
            false,
            protocol_version,
        )?;

        let pubs = extract_shielded_koala_publics_for_protocol(txs, genesis_hash, protocol_version)?;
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

        verify_koala_batch_seal_for_protocol(&desc_bytes, seal, protocol_version)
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
        st.epoch_seal_count = st.epoch_seal_count.saturating_add(1);
        st.epoch_total_weight = st.epoch_total_weight.saturating_add(verified_weight);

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

        let epoch = st.current_epoch;
        let prev_w = self.load_epoch_work(epoch, &seal.prover_payout)?;
        let mut epoch_provers: std::collections::BTreeSet<[u8; 32]> = self
            .load_epoch_provers(epoch)?
            .into_iter()
            .collect();
        let added_prover = epoch_provers.insert(seal.prover_payout);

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
        batch.storage.insert(
            (self.reg_addr, Self::epoch_work_key(epoch, &seal.prover_payout)),
            Some(prev_w.saturating_add(verified_weight).to_le_bytes().to_vec()),
        );
        if added_prover {
            let mut blob = Vec::with_capacity(epoch_provers.len() * 32);
            for p in &epoch_provers {
                blob.extend_from_slice(p);
            }
            batch.storage.insert(
                (self.reg_addr, Self::epoch_provers_key(epoch)),
                Some(blob),
            );
        }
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

    /// Stages an atomic epoch-seal drain (`[CRIT-03]`): collects aggregated per-prover work from
    /// sharded `ep_provers:`/`ep_work:` slots (plus any legacy `epoch_seals`), deletes those keys,
    /// resets per-epoch counters, and advances `current_epoch` to `next_epoch`.
    pub fn stage_drain_epoch_seals(
        &self,
        next_epoch: u64,
    ) -> Result<(Vec<VerifiedSealWork>, StateWriteBatch)> {
        let mut st = self.load_state()?;
        ensure!(
            next_epoch > st.current_epoch,
            "drain_epoch_seals next_epoch {next_epoch} must be > current_epoch {}",
            st.current_epoch
        );
        let cur_epoch = st.current_epoch;
        let drained = self.current_epoch_work_summary()?;
        let provers = self.load_epoch_provers(cur_epoch)?;
        st.epoch_seals.clear();
        st.epoch_seal_count = 0;
        st.epoch_total_weight = 0;
        st.current_epoch = next_epoch;

        let mut batch = StateWriteBatch::default();
        for p in provers {
            batch
                .storage
                .insert((self.reg_addr, Self::epoch_work_key(cur_epoch, &p)), None);
        }
        batch
            .storage
            .insert((self.reg_addr, Self::epoch_provers_key(cur_epoch)), None);
        batch
            .storage
            .insert((self.reg_addr, b"state".to_vec()), Some(serde_json::to_vec(&st)?));
        Ok((drained, batch))
    }

    /// Drains accepted seals for epoch settlement and advances `current_epoch` strictly monotonically.
    pub fn drain_epoch_seals(&self, next_epoch: u64) -> Result<Vec<VerifiedSealWork>> {
        let (drained, batch) = self.stage_drain_epoch_seals(next_epoch)?;
        self.provider.commit_batch(batch)?;
        Ok(drained)
    }

    /// Unified deterministic per-block staging hook (`MONETARY-004`, `[CRIT-03]`):
    /// stages any verified block seals funded by `user_prover_fees_collected` AND, when called
    /// at an epoch settlement boundary (`drain_for_settlement == true`), drains and RETURNS
    /// `Vec<VerifiedSealWork>` so `EpochEngine::stage_settle_epoch` distributes the 20% Proof Network
    /// pillar — NEVER silently deleting prover work without settlement!
    pub fn stage_block_seals_with_settlement_drain(
        &self,
        height: u64,
        drain_for_settlement: bool,
        verified: &[([u8; 32], u64)],
        seals: &[&KoalaBatchSeal],
        user_prover_fees_collected: u128,
    ) -> Result<(Vec<VerifiedSealWork>, Option<StateWriteBatch>)> {
        let mut st_and_batch = if !verified.is_empty() {
            Some(self.stage_verified_seals_batch_with_funding(
                verified,
                seals,
                user_prover_fees_collected,
            )?)
        } else {
            None
        };
        if drain_for_settlement && height > 0 && height % PROVER_EPOCH_BLOCKS == 0 {
            let target_epoch = height / PROVER_EPOCH_BLOCKS;
            let (mut st, mut batch) = match st_and_batch.take() {
                Some(pair) => pair,
                None => (self.load_state()?, StateWriteBatch::default()),
            };
            if st.current_epoch < target_epoch {
                let cur_epoch = st.current_epoch;
                let mut by_payout: BTreeMap<[u8; 32], u64> = BTreeMap::new();
                for w in &st.epoch_seals {
                    *by_payout.entry(w.prover_payout).or_insert(0) += w.verified_proof_weight;
                }
                let mut provers: std::collections::BTreeSet<[u8; 32]> =
                    self.load_epoch_provers(cur_epoch)?.into_iter().collect();
                for p in &provers {
                    let wt = self.load_epoch_work(cur_epoch, p)?;
                    if wt > 0 {
                        *by_payout.entry(*p).or_insert(0) += wt;
                    }
                }
                for (&(_, verified_w), &seal) in verified.iter().zip(seals.iter()) {
                    provers.insert(seal.prover_payout);
                    *by_payout.entry(seal.prover_payout).or_insert(0) += verified_w;
                }
                let drained: Vec<VerifiedSealWork> = by_payout
                    .into_iter()
                    .filter(|(_, w)| *w > 0)
                    .map(|(prover_payout, verified_proof_weight)| {
                        let mut pre = Vec::with_capacity(64);
                        pre.extend_from_slice(b"fort:v14:epoch-seal-agg:");
                        pre.extend_from_slice(&cur_epoch.to_le_bytes());
                        pre.extend_from_slice(&prover_payout);
                        VerifiedSealWork {
                            batch_id: sha3_256(&pre),
                            prover_payout,
                            verified_proof_weight,
                        }
                    })
                    .collect();
                for p in provers {
                    batch
                        .storage
                        .insert((self.reg_addr, Self::epoch_work_key(cur_epoch, &p)), None);
                }
                batch
                    .storage
                    .insert((self.reg_addr, Self::epoch_provers_key(cur_epoch)), None);
                st.epoch_seals.clear();
                st.epoch_seal_count = 0;
                st.epoch_total_weight = 0;
                st.current_epoch = target_epoch;
                batch.storage.insert(
                    (self.reg_addr, b"state".to_vec()),
                    Some(serde_json::to_vec(&st)?),
                );
                return Ok((drained, Some(batch)));
            }
            if !batch.storage.is_empty() {
                return Ok((Vec::new(), Some(batch)));
            }
            return Ok((Vec::new(), None));
        }
        Ok((Vec::new(), st_and_batch.map(|(_, b)| b)))
    }

    /// Backwards-compatible wrapper that NEVER silently drops work when `enable_auto_drain` is called
    /// without an attached epoch settlement (`MONETARY-004`).
    pub fn stage_block_seals_and_epoch_rollover(
        &self,
        height: u64,
        _enable_auto_drain: bool,
        verified: &[([u8; 32], u64)],
        seals: &[&KoalaBatchSeal],
    ) -> Result<Option<StateWriteBatch>> {
        let (_, batch) = self.stage_block_seals_with_settlement_drain(
            height,
            false,
            verified,
            seals,
            0,
        )?;
        Ok(batch)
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
    /// into `(descriptor_bytes, KoalaBatchSeal)` under current V17 protocol parameters.
    pub fn seal_block_txs(
        &self,
        height: u64,
        parent_hash: [u8; 32],
        txs: &[TxBody],
        witnesses: &[TxWitness],
    ) -> Result<(Vec<u8>, KoalaBatchSeal)> {
        self.seal_block_txs_for_protocol(
            height,
            parent_hash,
            txs,
            witnesses,
            crate::upgrade::PROTOCOL_VERSION_V17_090,
        )
    }

    /// Protocol-version-aware variant of [`ProverWorker::seal_block_txs`] (`G2.1`).
    pub fn seal_block_txs_for_protocol(
        &self,
        height: u64,
        parent_hash: [u8; 32],
        txs: &[TxBody],
        witnesses: &[TxWitness],
        protocol_version: u32,
    ) -> Result<(Vec<u8>, KoalaBatchSeal)> {
        ensure!(txs.len() == witnesses.len(), "txs/witnesses length mismatch");
        ensure!(
            self.config.chain_id < KOALABEAR_MODULUS_U64,
            "ProverWorker chain_id {} exceeds KoalaBear prime modulus",
            self.config.chain_id
        );
        let chain_id_u32 = u32::try_from(self.config.chain_id)
            .map_err(|_| anyhow::anyhow!("ProverWorker chain_id overflows u32"))?;
        let pq_fuel = PqFuelSchedule::default();
        let mut leaf_proofs: Vec<&[u8]> = Vec::new();
        let mut pubs: Vec<KoalaPublic> = Vec::new();
        for (i, (body, wit)) in txs.iter().zip(witnesses.iter()).enumerate() {
            if let (TxKind::Shielded(ref s), TxWitness::Shielded(proof)) = (&body.kind, wit) {
                let spi = body
                    .shielded_public_inputs_for_protocol(self.config.genesis_hash, protocol_version)
                    .ok_or_else(|| anyhow::anyhow!("missing shielded public inputs"))?;
                fort_crypto::validate_sealed_batch_tx_fields_for_protocol(
                    &s.nullifiers,
                    &s.output_commitments,
                    &s.encrypted_notes,
                    spi.fee,
                    spi.gas_limit,
                    spi.disclosed_value,
                    spi.has_mode_b_deposit,
                    &pq_fuel,
                    protocol_version,
                )
                .map_err(|e| {
                    anyhow::anyhow!("PQ-001: ProverWorker shielded tx[{i}] invalid: {e}")
                })?;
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
        let (seal, desc_bytes) = aggregate_koala_batch_for_protocol(
            chain_id_u32,
            self.config.shape,
            &leaf_refs,
            ctx,
            self.config.prover_payout,
            protocol_version,
        )?;
        Ok((desc_bytes, seal))
    }

    /// Aggregates `shape.batch_size()` mempool shielded `TxEnvelope`s into a decoupled Protocol V14+
    /// `SealedBatch` (`Vec<TxBody>` + compact outer `KoalaBatchSeal`, stripping ~54 KiB leaf proofs)
    /// under current V17 protocol parameters.
    pub fn seal_mempool_txs(&self, envs: &[TxEnvelope]) -> Result<SealedBatch> {
        self.seal_mempool_txs_for_protocol(envs, crate::upgrade::PROTOCOL_VERSION_V17_090)
    }

    /// Protocol-version-aware variant of [`ProverWorker::seal_mempool_txs`] (`G2.1` / `PQ-010`).
    pub fn seal_mempool_txs_for_protocol(
        &self,
        envs: &[TxEnvelope],
        protocol_version: u32,
    ) -> Result<SealedBatch> {
        ensure!(
            self.config.chain_id < KOALABEAR_MODULUS_U64,
            "ProverWorker chain_id {} exceeds KoalaBear prime modulus",
            self.config.chain_id
        );
        let chain_id_u32 = u32::try_from(self.config.chain_id)
            .map_err(|_| anyhow::anyhow!("ProverWorker chain_id overflows u32"))?;
        let pq_fuel = PqFuelSchedule::default();
        let mut txs: Vec<TxBody> = Vec::with_capacity(self.config.shape.batch_size());
        let mut leaf_proofs: Vec<&[u8]> = Vec::with_capacity(self.config.shape.batch_size());
        let mut pubs: Vec<KoalaPublic> = Vec::with_capacity(self.config.shape.batch_size());
        for (i, env) in envs.iter().enumerate() {
            if let (TxKind::Shielded(ref s), TxWitness::Shielded(proof)) = (&env.body.kind, &env.witness) {
                let spi = env
                    .body
                    .shielded_public_inputs_for_protocol(self.config.genesis_hash, protocol_version)
                    .ok_or_else(|| anyhow::anyhow!("missing shielded public inputs"))?;
                fort_crypto::validate_sealed_batch_tx_fields_for_protocol(
                    &s.nullifiers,
                    &s.output_commitments,
                    &s.encrypted_notes,
                    spi.fee,
                    spi.gas_limit,
                    spi.disclosed_value,
                    spi.has_mode_b_deposit,
                    &pq_fuel,
                    protocol_version,
                )
                .map_err(|e| {
                    anyhow::anyhow!("PQ-001: ProverWorker mempool tx[{i}] invalid: {e}")
                })?;
                let kp = spi.to_koala_inputs()?;
                txs.push(env.body.clone());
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
        let ctx = compute_mempool_seal_context(self.config.chain_id, &self.config.genesis_hash);
        let leaf_refs: Vec<(&[u8], &KoalaPublic)> = leaf_proofs.into_iter().zip(pubs.iter()).collect();
        let (seal, _desc_bytes) = aggregate_koala_batch_for_protocol(
            chain_id_u32,
            self.config.shape,
            &leaf_refs,
            ctx,
            self.config.prover_payout,
            protocol_version,
        )?;
        Ok(SealedBatch { txs, seal })
    }
}

#[cfg(test)]
mod privacy_tests {
    use fort_crypto::{EncryptedNote, ShieldedWallet};

    #[test]
    fn privacy_003_user_seal_uses_csprng_not_deterministic_public_seeds() {
        let w = ShieldedWallet::from_master_seed(&[0x11; 32]).unwrap();
        let addr = w.payment_address();
        let (n1, e1) =
            EncryptedNote::seal(&addr, 1_000, fort_crypto::NATIVE_FORT_ASSET_ID, b"hi").unwrap();
        let (n2, e2) =
            EncryptedNote::seal(&addr, 1_000, fort_crypto::NATIVE_FORT_ASSET_ID, b"hi").unwrap();
        assert_ne!(
            n1.commitment(),
            n2.commitment(),
            "PRIVACY-003: user EncryptedNote::seal must use CSPRNG blinding"
        );
        assert_ne!(
            e1.kem_ciphertext, e2.kem_ciphertext,
            "PRIVACY-003: user EncryptedNote::seal must use CSPRNG KEM encapsulation"
        );
    }
}
