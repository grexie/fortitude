//! Protocol V13 (`v0.8.0`) Deterministic Epoch Transition Engine (`FIP-107` / `FIP-110` / `FIP-111` / `FIP-112`).
//!
//! Persists durable validator/provider consensus state under `epoch_registry_address()` and executes
//! deterministic epoch boundary transitions:
//! 1. **60-cohort `PoSt` settlement:** assigns each active sector to a deterministic cohort in `0..60`,
//!    verifies `SubmitPoSt` submissions (`verify_fip107_response_bytes`), and marks windows
//!    `PostAuditOutcome::Unassessed` whenever the randomness beacon stalled (zero false slashing!).
//! 2. **`FIP-111` fault, recovery, termination & equivocation enforcement:**
//!    - Missed `PoSt` -> `Faulty` (increments `consecutive_faults`).
//!    - `DeclareRecovery` + passing next `PoSt` -> restored to `Active`.
//!    - `consecutive_faults >= fault_termination_epochs` -> `Terminated` + pending storage liabilities cancelled.
//!    - BFT equivocation -> immediately cancels all unmatured pending liabilities for that validator.
//! 3. **`FIP-110` / `FIP-112` five-pillar emission accrual:** invokes `compute_five_pillar_emission`,
//!    creating `PendingRewardLiability` entries maturing after `maturity_epochs` (`168` hours in prod).
//! 4. **168-epoch shielded reward maturity minting:** mints matured non-cancelled liabilities directly
//!    into shielded `NoteCommitmentTree` notes (`EncryptedNote::seal`) and updates `FIP-104`
//!    `SupplySnapshot`, strictly enforcing `REWARDS_POOL_CAP` and `MAX_SUPPLY_CAP`.

use crate::beacon::BeaconEpochRecord;
use crate::economics::{
    compute_five_pillar_emission, EpochEmissionBreakdown, EpochParticipation, SupplySnapshot,
    VerifiedSealWork, DEFAULT_MAX_PROVER_EMISSION_PER_WEIGHT, MATURITY_EPOCHS,
};
use crate::porep::derive_provider_id;
use crate::post_pipeline::{
    verify_fip107_binary_poseidon2_response_bytes, verify_fip107_octary_response_bytes,
    PostAuditOutcome,
};
use anyhow::{bail, ensure, Result};
use fort_crypto::{
    seal_spendable_forts2_reward_note, sha3_256, Address, EncryptedNote, ShieldedPaymentAddress,
};
use fort_state::{NoteCommitmentTree, StateProvider, StateWriteBatch};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// Derives the canonical `FIP-107` PoSt challenge seed from the finalized epoch beacon, epoch,
/// cohort, and sector `pc_id` (`MONETARY-003`).
pub fn derive_post_challenge_seed(
    beacon_value: &[u8; 32],
    epoch: u64,
    cohort: u32,
    pc_id: &[u8; 32],
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(112);
    buf.extend_from_slice(b"fort:post:seed:v2:");
    buf.extend_from_slice(beacon_value);
    buf.extend_from_slice(&epoch.to_le_bytes());
    buf.extend_from_slice(&cohort.to_le_bytes());
    buf.extend_from_slice(pc_id);
    sha3_256(&buf)
}

/// Verified per-pillar work weights supplied to `EpochEngine::stage_settle_epoch` (`MONETARY-002`, `PRIVACY-002`).
/// Zero-work identities receive strictly `0` rewards across all 5 pillars.
#[derive(Debug, Clone, Default)]
pub struct EpochWorkWeights {
    /// Confirmed + PoR-verified Archive Capacity shards per `provider_id`.
    pub archive_shards_by_provider: BTreeMap<[u8; 32], u64>,
    /// Verified BFT CommitQC seat-weight attestations per `provider_id`.
    pub bft_weight_by_provider: BTreeMap<[u8; 32], u128>,
    /// Verified passed `FIP-113` PoR audits per `provider_id`.
    pub por_audits_by_provider: BTreeMap<[u8; 32], u64>,
    /// Registered `forts2:` payout addresses for `ProofNetwork` `prover_payout` commitments (`PRIVACY-002`).
    pub prover_payout_addresses: BTreeMap<[u8; 32], String>,
}

/// Durable state namespace for V13 epoch consensus, PoSt tracking, and reward maturity ledger.
pub fn epoch_registry_address() -> Address {
    Address(sha3_256(b"fort:epoch:registry:v1"))
}

/// Deterministic cohort assignment (`0..cohorts_per_epoch`) from sector `pc_id`.
pub fn sector_cohort(pc_id: &[u8; 32], cohorts_per_epoch: u32) -> u32 {
    let denom = cohorts_per_epoch.max(1);
    let w = u32::from_le_bytes([pc_id[0], pc_id[1], pc_id[2], pc_id[3]]);
    w % denom
}

/// Configuration for `EpochEngine`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EpochConfig {
    pub chain_id: u64,
    /// Number of blocks per accounting epoch (production: 1,800 blocks = 1 hour at 2s/block).
    pub blocks_per_epoch: u64,
    /// Number of PoSt challenge cohorts per epoch (`FIP-107`: 60).
    pub cohorts_per_epoch: u32,
    /// Reward maturity delay in epochs (`FIP-112`: `MATURITY_EPOCHS = 168`).
    pub maturity_epochs: u64,
    /// Consecutive missed PoSt epochs before sector termination (`FIP-111`: 14).
    pub fault_termination_epochs: u32,
    /// Minimum beacon reveals before epoch beacon stalls (`Unassessed` PoSt protection).
    pub min_beacon_reveals: usize,
}

impl Default for EpochConfig {
    fn default() -> Self {
        Self {
            chain_id: crate::FINAL_TESTNET_CHAIN_ID,
            blocks_per_epoch: 1_800,
            cohorts_per_epoch: 60,
            maturity_epochs: MATURITY_EPOCHS,
            fault_termination_epochs: 14,
            min_beacon_reveals: 1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SectorPostStatus {
    Active,
    Faulty,
    Recovering,
    Terminated,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderConsensusRecord {
    pub provider_id: [u8; 32],
    pub address: Address,
    pub operator_id: [u8; 32],
    pub pubkey: Vec<u8>,
    /// Canonical JSON-encoded `ShieldedPaymentAddress` for matured shielded reward notes.
    pub reward_payment_address: Vec<u8>,
    pub equivocated: bool,
    pub retrieval_fault_strikes: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SectorPostRecord {
    pub pc_id: [u8; 32],
    pub provider_id: [u8; 32],
    pub comm_r: [u8; 32],
    /// `0` = Reserved Capacity (`RC`), `1` = Archive Capacity (`AC`).
    pub kind: u8,
    pub cohort: u32,
    pub activated_epoch: u64,
    pub status: SectorPostStatus,
    pub consecutive_faults: u32,
    pub last_verified_post_epoch: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RewardPillar {
    StorageCapacity,
    ArchivePreservation,
    ProofNetwork,
    BftConsensus,
    RetrievalAudits,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingRewardLiability {
    pub id: [u8; 32],
    pub epoch_earned: u64,
    pub maturity_epoch: u64,
    pub pillar: RewardPillar,
    /// Provider ID (`[0; 32]` for Proof Network payout commitments).
    pub provider_id: [u8; 32],
    /// Direct shielded commitment/recipient key (used for Proof Network seals when no provider record).
    pub payout_commitment: [u8; 32],
    /// Optional recipient `ShieldedPaymentAddress` bytes for `EncryptedNote::seal`.
    pub reward_payment_address: Vec<u8>,
    pub amount: u128,
    pub cancelled: bool,
    pub matured: bool,
}

/// Complete durable epoch state persisted under `epoch_registry_address()`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct EpochConsensusState {
    pub last_settled_epoch: u64,
    /// Keyed by hex-encoded `provider_id`.
    pub providers: BTreeMap<String, ProviderConsensusRecord>,
    /// Keyed by hex-encoded `pc_id`.
    pub sectors: BTreeMap<String, SectorPostRecord>,
    /// Verified `SubmitPoSt` set for the currently open epoch (`epoch_str -> set of hex pc_id`).
    pub verified_posts_in_epoch: BTreeMap<String, BTreeSet<String>>,
    pub pending_liabilities: Vec<PendingRewardLiability>,
    pub total_rewards_matured: u128,
    pub total_liabilities_cancelled: u128,
    /// Mid-epoch cancellations (e.g. `mark_equivocated`) not yet reflected in `SupplySnapshot`.
    #[serde(default)]
    pub unsettled_cancelled_for_supply: u128,
}

impl EpochConsensusState {
    pub fn get_provider(&self, provider_id: &[u8; 32]) -> Option<&ProviderConsensusRecord> {
        self.providers.get(&hex::encode(provider_id))
    }

    pub fn get_sector(&self, pc_id: &[u8; 32]) -> Option<&SectorPostRecord> {
        self.sectors.get(&hex::encode(pc_id))
    }

    /// Returns verified active sector counts per `provider_id` (`Active` sectors only; faulty/terminated = 0).
    pub fn active_sector_counts_by_provider(&self) -> BTreeMap<[u8; 32], u64> {
        self.warmed_active_sector_counts_by_provider(self.last_settled_epoch, 0)
    }

    /// Returns verified active sector counts per `provider_id` restricted to sectors that have
    /// completed at least `min_warmup_epochs` settled epochs since activation (`CONSENSUS-003`, `FIP-109`).
    pub fn warmed_active_sector_counts_by_provider(
        &self,
        current_epoch: u64,
        min_warmup_epochs: u64,
    ) -> BTreeMap<[u8; 32], u64> {
        let mut counts = BTreeMap::new();
        for sec in self.sectors.values() {
            if sec.status == SectorPostStatus::Active
                && current_epoch.saturating_sub(sec.activated_epoch) >= min_warmup_epochs
            {
                if let Some(p) = self.providers.get(&hex::encode(sec.provider_id)) {
                    if !p.equivocated {
                        *counts.entry(sec.provider_id).or_insert(0) += 1;
                    }
                }
            }
        }
        counts
    }

    /// Canonical SHA3-256 commitment placed in V13 `BlockHeader.storage_root`.
    /// Commits ALL consensus-critical storage/provider/PoSt/liability fields deterministically.
    pub fn storage_root(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(
            256 + self.sectors.len() * 88 + self.pending_liabilities.len() * 96,
        );
        buf.extend_from_slice(b"fort:storage:root:v1:");
        buf.extend_from_slice(&self.last_settled_epoch.to_le_bytes());
        buf.extend_from_slice(&(self.providers.len() as u32).to_le_bytes());
        for p in self.providers.values() {
            buf.extend_from_slice(&p.provider_id);
            buf.extend_from_slice(p.address.as_bytes());
            buf.extend_from_slice(&p.operator_id);
            buf.push(if p.equivocated { 1 } else { 0 });
            buf.extend_from_slice(&p.retrieval_fault_strikes.to_le_bytes());
        }
        buf.extend_from_slice(&(self.sectors.len() as u32).to_le_bytes());
        for s in self.sectors.values() {
            buf.extend_from_slice(&s.pc_id);
            buf.extend_from_slice(&s.provider_id);
            buf.extend_from_slice(&s.comm_r);
            buf.push(s.kind);
            buf.extend_from_slice(&s.cohort.to_le_bytes());
            buf.extend_from_slice(&s.activated_epoch.to_le_bytes());
            buf.push(match s.status {
                SectorPostStatus::Active => 1,
                SectorPostStatus::Faulty => 2,
                SectorPostStatus::Recovering => 3,
                SectorPostStatus::Terminated => 4,
            });
            buf.extend_from_slice(&s.consecutive_faults.to_le_bytes());
            buf.extend_from_slice(&s.last_verified_post_epoch.unwrap_or(0).to_le_bytes());
        }
        buf.extend_from_slice(&(self.verified_posts_in_epoch.len() as u32).to_le_bytes());
        for (ep_s, pcs) in &self.verified_posts_in_epoch {
            buf.extend_from_slice(&(ep_s.len() as u16).to_le_bytes());
            buf.extend_from_slice(ep_s.as_bytes());
            buf.extend_from_slice(&(pcs.len() as u32).to_le_bytes());
            for pc in pcs {
                buf.extend_from_slice(&(pc.len() as u16).to_le_bytes());
                buf.extend_from_slice(pc.as_bytes());
            }
        }
        buf.extend_from_slice(&(self.pending_liabilities.len() as u32).to_le_bytes());
        for l in &self.pending_liabilities {
            buf.extend_from_slice(&l.id);
            buf.extend_from_slice(&l.epoch_earned.to_le_bytes());
            buf.extend_from_slice(&l.maturity_epoch.to_le_bytes());
            buf.extend_from_slice(&l.provider_id);
            buf.extend_from_slice(&l.payout_commitment);
            buf.extend_from_slice(&l.amount.to_le_bytes());
            buf.push(if l.cancelled { 1 } else { 0 });
            buf.push(if l.matured { 1 } else { 0 });
        }
        buf.extend_from_slice(&self.total_rewards_matured.to_le_bytes());
        buf.extend_from_slice(&self.total_liabilities_cancelled.to_le_bytes());
        buf.extend_from_slice(&self.unsettled_cancelled_for_supply.to_le_bytes());
        sha3_256(&buf)
    }
}

/// Shielded reward note minted upon `MATURITY_EPOCHS` maturity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MintedRewardNote {
    pub liability_id: [u8; 32],
    pub pillar: RewardPillar,
    pub amount: u128,
    pub commitment: [u8; 32],
    pub encrypted_note: Option<EncryptedNote>,
}

/// Deterministic summary emitted by `EpochEngine::settle_epoch`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EpochSettlementReceipt {
    pub epoch: u64,
    pub beacon_stalled: bool,
    pub post_outcomes_by_sector: BTreeMap<String, String>,
    pub newly_faulted_sectors: Vec<[u8; 32]>,
    pub newly_recovered_sectors: Vec<[u8; 32]>,
    pub newly_terminated_sectors: Vec<[u8; 32]>,
    pub emission_breakdown: EpochEmissionBreakdown,
    pub newly_accrued_pending: u128,
    pub newly_matured_total: u128,
    pub newly_cancelled_total: u128,
    pub minted_notes: Vec<MintedRewardNote>,
    pub next_supply_snapshot: SupplySnapshot,
    pub storage_root: [u8; 32],
}

/// Durable V13 Deterministic Epoch Transition Engine.
pub struct EpochEngine {
    provider: Arc<dyn StateProvider>,
    reg_addr: Address,
    pub config: EpochConfig,
    sector_depth: usize,
}

/// Compact binary `postcard` storage prefix for `EpochConsensusState` (`[CRIT-03]`),
/// eliminating ~7.5 KiB JSON integer-array pubkey bloat while keeping legacy JSON read compat.
const EPOCH_REG_BIN_MAGIC: &[u8; 8] = b"FORTEP01";

impl EpochEngine {
    pub fn new(provider: Arc<dyn StateProvider>, config: EpochConfig) -> Self {
        Self {
            provider,
            reg_addr: epoch_registry_address(),
            config,
            sector_depth: 30,
        }
    }

    pub fn with_sector_depth(mut self, depth: usize) -> Self {
        self.sector_depth = depth.clamp(7, 30);
        self
    }

    pub fn sector_depth(&self) -> usize {
        self.sector_depth
    }

    pub fn load_state(&self) -> Result<EpochConsensusState> {
        let Some(raw) = self.provider.get_storage(&self.reg_addr, b"state")? else {
            return Ok(EpochConsensusState::default());
        };
        if let Some(bin) = raw.strip_prefix(EPOCH_REG_BIN_MAGIC) {
            return Ok(postcard::from_bytes(bin)?);
        }
        Ok(serde_json::from_slice(&raw)?)
    }

    fn build_state_batch(&self, st: &EpochConsensusState) -> Result<StateWriteBatch> {
        let mut batch = StateWriteBatch::default();
        let mut bin = Vec::with_capacity(EPOCH_REG_BIN_MAGIC.len() + 256);
        bin.extend_from_slice(EPOCH_REG_BIN_MAGIC);
        bin.extend_from_slice(&postcard::to_allocvec(st)?);
        batch.storage.insert((self.reg_addr, b"state".to_vec()), Some(bin));
        batch.storage.insert(
            (self.reg_addr, b"root".to_vec()),
            Some(st.storage_root().to_vec()),
        );
        Ok(batch)
    }

    fn save_state(&self, st: &EpochConsensusState) -> Result<()> {
        let batch = self.build_state_batch(st)?;
        self.provider.commit_batch(batch)?;
        Ok(())
    }

    fn bft_att_key(epoch: u64) -> Vec<u8> {
        let mut k = Vec::with_capacity(12 + 8);
        k.extend_from_slice(b"bft_weights:");
        k.extend_from_slice(&epoch.to_le_bytes());
        k
    }

    /// Stages per-block verified BFT CommitQC seat weights for `epoch` (`MONETARY-002`).
    pub fn stage_record_bft_attestation_weights(
        &self,
        epoch: u64,
        signer_weights: &[(Address, u128)],
    ) -> Result<StateWriteBatch> {
        let st = self.load_state()?;
        let mut weights: BTreeMap<String, u128> = self
            .provider
            .get_storage(&self.reg_addr, &Self::bft_att_key(epoch))?
            .and_then(|raw| serde_json::from_slice(&raw).ok())
            .unwrap_or_default();
        let mut changed = false;
        for (addr, w) in signer_weights {
            if *w == 0 {
                continue;
            }
            if let Some(prov) = st
                .providers
                .values()
                .find(|p| p.address == *addr && !p.equivocated)
            {
                let pid_hex = hex::encode(prov.provider_id);
                let cur = weights.get(&pid_hex).copied().unwrap_or(0);
                weights.insert(pid_hex, cur.saturating_add(*w));
                changed = true;
            }
        }
        let mut batch = StateWriteBatch::default();
        if changed {
            batch.storage.insert(
                (self.reg_addr, Self::bft_att_key(epoch)),
                Some(serde_json::to_vec(&weights)?),
            );
        }
        Ok(batch)
    }

    /// Loads accumulated BFT CommitQC attestation weights per `provider_id` for `epoch` (`MONETARY-002`).
    pub fn bft_attestation_weights_for_epoch(&self, epoch: u64) -> Result<BTreeMap<[u8; 32], u128>> {
        let Some(raw) = self
            .provider
            .get_storage(&self.reg_addr, &Self::bft_att_key(epoch))?
        else {
            return Ok(BTreeMap::new());
        };
        let map: BTreeMap<String, u128> = serde_json::from_slice(&raw)?;
        let mut out = BTreeMap::new();
        for (k, v) in map {
            if let Ok(bytes) = hex::decode(&k) {
                if let Ok(pid) = <[u8; 32]>::try_from(bytes) {
                    if v > 0 {
                        out.insert(pid, v);
                    }
                }
            }
        }
        Ok(out)
    }

    pub fn storage_root(&self) -> Result<[u8; 32]> {
        // `[CRIT-03]` O(1) cached 32-byte root slot avoids per-block state deserialization!
        if let Some(raw) = self.provider.get_storage(&self.reg_addr, b"root")? {
            if let Ok(arr) = <[u8; 32]>::try_from(raw) {
                return Ok(arr);
            }
        }
        Ok(self.load_state()?.storage_root())
    }

    /// Stages provider registration into a `StateWriteBatch` (`MONETARY-001`).
    pub fn stage_register_provider(
        &self,
        address: Address,
        operator_id: [u8; 32],
        pubkey: Vec<u8>,
        reward_payment_address: Vec<u8>,
    ) -> Result<([u8; 32], StateWriteBatch)> {
        ensure!(
            pubkey.len() == 1952,
            "FIP-106/109 requires canonical 1,952-byte ML-DSA-65 pubkey"
        );
        ensure!(
            Address::from_pubkey(&pubkey) == address,
            "provider address does not match ML-DSA-65 pubkey"
        );
        let provider_id = derive_provider_id(&pubkey);
        let pid_hex = hex::encode(provider_id);
        let mut st = self.load_state()?;
        // `[AUD-EPOCH-01]` Never let re-registration wipe `equivocated` or `retrieval_fault_strikes`!
        let (prev_equiv, prev_strikes) = st
            .providers
            .get(&pid_hex)
            .map(|p| (p.equivocated, p.retrieval_fault_strikes))
            .unwrap_or((false, 0));
        st.providers.insert(
            pid_hex,
            ProviderConsensusRecord {
                provider_id,
                address,
                operator_id,
                pubkey,
                reward_payment_address,
                equivocated: prev_equiv,
                retrieval_fault_strikes: prev_strikes,
            },
        );
        let batch = self.build_state_batch(&st)?;
        Ok((provider_id, batch))
    }

    /// Registers a validator / storage provider with its ML-DSA-65 pubkey, operator ID, and shielded reward address.
    pub fn register_provider(
        &self,
        address: Address,
        operator_id: [u8; 32],
        pubkey: Vec<u8>,
        reward_payment_address: Vec<u8>,
    ) -> Result<[u8; 32]> {
        let (pid, batch) =
            self.stage_register_provider(address, operator_id, pubkey, reward_payment_address)?;
        self.provider.commit_batch(batch)?;
        Ok(pid)
    }

    /// Stages sector activation into a `StateWriteBatch` (`MONETARY-001`).
    pub fn stage_activate_sector(
        &self,
        pc_id: [u8; 32],
        provider_id: [u8; 32],
        comm_r: [u8; 32],
        kind: u8,
        epoch: u64,
    ) -> Result<(SectorPostRecord, StateWriteBatch)> {
        let mut st = self.load_state()?;
        ensure!(
            st.providers.contains_key(&hex::encode(provider_id)),
            "cannot activate sector for unregistered provider"
        );
        let cohort = sector_cohort(&pc_id, self.config.cohorts_per_epoch);
        let rec = SectorPostRecord {
            pc_id,
            provider_id,
            comm_r,
            kind,
            cohort,
            activated_epoch: epoch,
            status: SectorPostStatus::Active,
            consecutive_faults: 0,
            last_verified_post_epoch: Some(epoch),
        };
        st.sectors.insert(hex::encode(pc_id), rec.clone());
        let batch = self.build_state_batch(&st)?;
        Ok((rec, batch))
    }

    /// Activates an admitted `FIP-106` sector in the deterministic PoSt consensus schedule.
    pub fn activate_sector(
        &self,
        pc_id: [u8; 32],
        provider_id: [u8; 32],
        comm_r: [u8; 32],
        kind: u8,
        epoch: u64,
    ) -> Result<SectorPostRecord> {
        let (rec, batch) = self.stage_activate_sector(pc_id, provider_id, comm_r, kind, epoch)?;
        self.provider.commit_batch(batch)?;
        Ok(rec)
    }

    /// Stages a verified `FIP-107` `SubmitPoSt` response into a `StateWriteBatch` (`MONETARY-003`).
    ///
    /// Parses the canonical 149-byte `FIP-107` header at exact byte offsets:
    /// `version[0]==1`, `chain_id[1..9]`, `genesis_hash[9..41]`, `profile[41..73]`,
    /// `pc_id[73..105]`, `epoch[105..113]`, `cohort[113..117]`, `seed[117..149]`,
    /// and verifies `seed == derive_post_challenge_seed(&beacon, epoch, cohort, &pc_id)` when
    /// `finalized_beacon` is supplied!
    #[allow(clippy::too_many_arguments)]
    pub fn stage_submit_post_verified(
        &self,
        pc_id: [u8; 32],
        epoch: u64,
        cohort: u32,
        response_bytes: &[u8],
        expected_region_indices: &[u32; 32],
        expected_genesis_hash: Option<[u8; 32]>,
        finalized_beacon: Option<[u8; 32]>,
    ) -> Result<StateWriteBatch> {
        self.stage_submit_post_verified_for_protocol(
            pc_id,
            epoch,
            cohort,
            response_bytes,
            expected_region_indices,
            expected_genesis_hash,
            finalized_beacon,
            true,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn stage_submit_post_verified_for_protocol(
        &self,
        pc_id: [u8; 32],
        epoch: u64,
        cohort: u32,
        response_bytes: &[u8],
        expected_region_indices: &[u32; 32],
        expected_genesis_hash: Option<[u8; 32]>,
        finalized_beacon: Option<[u8; 32]>,
        use_binary_poseidon2: bool,
    ) -> Result<StateWriteBatch> {
        let mut st = self.load_state()?;
        let pc_hex = hex::encode(pc_id);
        let Some(sec) = st.sectors.get(&pc_hex) else {
            bail!("unknown sector pc_id for SubmitPoSt");
        };
        if sec.status == SectorPostStatus::Terminated {
            bail!("cannot submit PoSt for terminated sector");
        }
        ensure!(
            sec.cohort == cohort,
            "SubmitPoSt cohort {cohort} != assigned cohort {}",
            sec.cohort
        );
        let Some(prov) = st.providers.get(&hex::encode(sec.provider_id)) else {
            bail!("missing provider record for sector");
        };
        // MONETARY-003: Exact canonical 149-byte FIP-107 header parsing!
        ensure!(
            response_bytes.len() == crate::post_pipeline::FIP107_RESPONSE_BYTES,
            "MONETARY-003: FIP-107 PoSt response length {} != {}",
            response_bytes.len(),
            crate::post_pipeline::FIP107_RESPONSE_BYTES
        );
        ensure!(
            response_bytes[0] == 0x01,
            "MONETARY-003: unsupported FIP-107 PoSt header version {}",
            response_bytes[0]
        );
        let resp_chain_id = u64::from_le_bytes(response_bytes[1..9].try_into().unwrap());
        ensure!(
            resp_chain_id == self.config.chain_id,
            "MONETARY-003: FIP-107 PoSt response chain_id {resp_chain_id} != {}",
            self.config.chain_id
        );
        if let Some(exp_gen) = expected_genesis_hash {
            ensure!(
                response_bytes[9..41] == exp_gen,
                "MONETARY-003: FIP-107 PoSt response genesis_hash mismatch"
            );
        }
        // `MONETARY-003`: Verify canonical `profile [41..73]` matches registered `FTSEAL03` PoRep profile!
        let resp_profile: [u8; 32] = response_bytes[41..73].try_into().unwrap();
        let expected_profile = crate::porep::fip106_koala_sdr_seal_profile_v3();
        ensure!(
            resp_profile == expected_profile,
            "MONETARY-003: FIP-107 PoSt response profile mismatch (expected canonical FTSEAL03 profile)"
        );
        ensure!(
            response_bytes[73..105] == pc_id,
            "MONETARY-003: FIP-107 PoSt response pc_id mismatch"
        );
        let resp_epoch = u64::from_le_bytes(response_bytes[105..113].try_into().unwrap());
        ensure!(
            resp_epoch == epoch,
            "MONETARY-003: FIP-107 PoSt response epoch {resp_epoch} != {epoch}"
        );
        let resp_cohort = u32::from_le_bytes(response_bytes[113..117].try_into().unwrap());
        ensure!(
            resp_cohort == cohort,
            "MONETARY-003: FIP-107 PoSt response cohort {resp_cohort} != {cohort}"
        );
        let resp_seed: [u8; 32] = response_bytes[117..149].try_into().unwrap();
        if let Some(beacon_val) = finalized_beacon {
            let expected_seed = derive_post_challenge_seed(&beacon_val, epoch, cohort, &pc_id);
            ensure!(
                resp_seed == expected_seed,
                "MONETARY-003: FIP-107 PoSt response seed does not match finalized beacon derivation"
            );
        }
        let ok = if use_binary_poseidon2 {
            verify_fip107_binary_poseidon2_response_bytes(
                response_bytes,
                &prov.pubkey,
                Some(&sec.comm_r),
                Some(expected_region_indices),
                self.sector_depth,
            )
        } else {
            verify_fip107_octary_response_bytes(
                response_bytes,
                &prov.pubkey,
                Some(&sec.comm_r),
                Some(expected_region_indices),
            )
        };
        if !ok {
            bail!("FIP-107 PoSt verification failed");
        }
        st.verified_posts_in_epoch
            .entry(epoch.to_string())
            .or_default()
            .insert(pc_hex);
        self.build_state_batch(&st)
    }

    /// Verifies and records a `FIP-107` `SubmitPoSt` response for `pc_id` in `epoch`.
    pub fn submit_post(
        &self,
        pc_id: [u8; 32],
        epoch: u64,
        cohort: u32,
        response_bytes: &[u8],
        expected_region_indices: &[u32; 32],
    ) -> Result<()> {
        let batch = self.stage_submit_post_verified(
            pc_id,
            epoch,
            cohort,
            response_bytes,
            expected_region_indices,
            None,
            None,
        )?;
        self.provider.commit_batch(batch)?;
        Ok(())
    }

    /// Records a verified PoSt directly (used when off-path `PostAuditPipeline` already verified the response).
    pub fn record_preverified_post(&self, pc_id: [u8; 32], epoch: u64) -> Result<()> {
        let mut st = self.load_state()?;
        let pc_hex = hex::encode(pc_id);
        let Some(sec) = st.sectors.get(&pc_hex) else {
            bail!("unknown sector pc_id");
        };
        if sec.status == SectorPostStatus::Terminated {
            bail!("cannot record PoSt for terminated sector");
        }
        st.verified_posts_in_epoch
            .entry(epoch.to_string())
            .or_default()
            .insert(pc_hex);
        self.save_state(&st)?;
        Ok(())
    }

    /// Stages `DeclareRecovery` into a `StateWriteBatch` (`MONETARY-001`).
    pub fn stage_declare_recovery(
        &self,
        pc_id: [u8; 32],
        sender: Address,
    ) -> Result<StateWriteBatch> {
        let mut st = self.load_state()?;
        let pc_hex = hex::encode(pc_id);
        let Some(sec) = st.sectors.get_mut(&pc_hex) else {
            bail!("unknown sector pc_id for DeclareRecovery");
        };
        let Some(prov) = st.providers.get(&hex::encode(sec.provider_id)) else {
            bail!("unknown provider for sector");
        };
        ensure!(prov.address == sender, "only sector owner can DeclareRecovery");
        ensure!(
            sec.status == SectorPostStatus::Faulty,
            "DeclareRecovery requires Faulty status, got {:?}",
            sec.status
        );
        sec.status = SectorPostStatus::Recovering;
        self.build_state_batch(&st)
    }

    /// Submits `DeclareRecovery` for a `Faulty` sector (`FIP-111`), transitioning it to `Recovering`.
    pub fn declare_recovery(&self, pc_id: [u8; 32], sender: Address) -> Result<()> {
        let batch = self.stage_declare_recovery(pc_id, sender)?;
        self.provider.commit_batch(batch)?;
        Ok(())
    }

    /// Stages equivocation marking & pending liability cancellation into a `StateWriteBatch`.
    pub fn stage_mark_equivocated(&self, offender: Address) -> Result<(u128, StateWriteBatch)> {
        let mut st = self.load_state()?;
        let mut cancelled = 0u128;
        let mut offender_pids = BTreeSet::new();
        for prov in st.providers.values_mut() {
            if prov.address == offender {
                prov.equivocated = true;
                offender_pids.insert(prov.provider_id);
            }
        }
        for liab in &mut st.pending_liabilities {
            if !liab.cancelled && !liab.matured && offender_pids.contains(&liab.provider_id) {
                liab.cancelled = true;
                cancelled = cancelled.saturating_add(liab.amount);
            }
        }
        st.total_liabilities_cancelled = st.total_liabilities_cancelled.saturating_add(cancelled);
        st.unsettled_cancelled_for_supply =
            st.unsettled_cancelled_for_supply.saturating_add(cancelled);
        let batch = self.build_state_batch(&st)?;
        Ok((cancelled, batch))
    }

    /// Marks a provider as equivocated (`FIP-111`), cancelling all unmatured pending liabilities.
    pub fn mark_equivocated(&self, offender: Address) -> Result<u128> {
        let (cancelled, batch) = self.stage_mark_equivocated(offender)?;
        self.provider.commit_batch(batch)?;
        Ok(cancelled)
    }

    /// Stages a `FIP-113` retrieval audit failure strike into a `StateWriteBatch` (`MONETARY-001`).
    pub fn stage_record_retrieval_fault_strike(
        &self,
        provider_id: [u8; 32],
    ) -> Result<(u32, StateWriteBatch)> {
        let mut st = self.load_state()?;
        let strikes = {
            let Some(prov) = st.providers.get_mut(&hex::encode(provider_id)) else {
                bail!("unknown provider for retrieval strike");
            };
            prov.retrieval_fault_strikes = prov.retrieval_fault_strikes.saturating_add(1);
            prov.retrieval_fault_strikes
        };
        if strikes >= 3 {
            for sec in st.sectors.values_mut() {
                if sec.provider_id == provider_id
                    && sec.kind == 1
                    && sec.status == SectorPostStatus::Active
                {
                    sec.status = SectorPostStatus::Faulty;
                    sec.consecutive_faults = sec.consecutive_faults.saturating_add(1);
                }
            }
        }
        let batch = self.build_state_batch(&st)?;
        Ok((strikes, batch))
    }

    /// Escalates a `FIP-113` retrieval audit failure (`por.rs`); 3 strikes fault the provider's AC sectors.
    pub fn record_retrieval_fault_strike(&self, provider_id: [u8; 32]) -> Result<u32> {
        let (strikes, batch) = self.stage_record_retrieval_fault_strike(provider_id)?;
        self.provider.commit_batch(batch)?;
        Ok(strikes)
    }

    /// Pure staged deterministic epoch boundary transition (`MONETARY-001`, `MONETARY-002`,
    /// `MONETARY-005`, `PRIVACY-002`):
    /// - Returns `(EpochSettlementReceipt, StateWriteBatch)` so block execution commits epoch
    ///   state + matured reward `new_notes` atomically in one transaction (NEVER wiping `note_tree`!).
    /// - Distributes ALL 5 pillars strictly pro-rata by verified work (zero-work Sybil identities earn `0`!).
    /// - Pays `0` `StorageCapacity` on `BeaconStatus::Stalled` (`Unassessed`) epochs (`MONETARY-005`).
    /// - Seals spendable `forts2:` notes via `seal_spendable_forts2_reward_note` (`PRIVACY-002`).
    #[allow(clippy::too_many_arguments)]
    pub fn stage_settle_epoch(
        &self,
        epoch: u64,
        beacon: &BeaconEpochRecord,
        accepted_batch_seals: Vec<VerifiedSealWork>,
        work_weights: &EpochWorkWeights,
        excluded_equivocators: &[Address],
        supply_snapshot: &SupplySnapshot,
    ) -> Result<(EpochSettlementReceipt, StateWriteBatch)> {
        let mut st = self.load_state()?;
        ensure!(
            epoch == st.last_settled_epoch.saturating_add(1),
            "settle_epoch must advance monotonically: got epoch {epoch}, expected {}",
            st.last_settled_epoch.saturating_add(1)
        );
        ensure!(
            beacon.epoch == epoch,
            "settle_epoch beacon.epoch {} != {epoch}",
            beacon.epoch
        );
        let beacon_stalled = beacon.is_stalled();
        let passed_set = st
            .verified_posts_in_epoch
            .remove(&epoch.to_string())
            .unwrap_or_default();

        // 1. Equivocation + beacon non-revealer liability cancellation
        let mid_epoch_cancelled = std::mem::take(&mut st.unsettled_cancelled_for_supply);
        let mut newly_cancelled: u128 = 0;
        let mut offender_pids = BTreeSet::new();
        for addr in excluded_equivocators {
            for prov in st.providers.values_mut() {
                if prov.address == *addr {
                    prov.equivocated = true;
                    offender_pids.insert(prov.provider_id);
                }
            }
        }
        // CONSENSUS-006: Penalize beacon committers who withheld their reveal by excluding them from this epoch's rewards.
        let non_revealer_pids: BTreeSet<[u8; 32]> = st
            .providers
            .values()
            .filter(|p| beacon.non_revealers.contains(&p.address))
            .map(|p| p.provider_id)
            .collect();

        // 2. 60-cohort PoSt settlement
        let mut post_outcomes_by_sector = BTreeMap::new();
        let mut newly_faulted_sectors = Vec::new();
        let mut newly_recovered_sectors = Vec::new();
        let mut newly_terminated_sectors = Vec::new();
        let mut terminated_providers = BTreeSet::new();

        for (pc_hex, sec) in st.sectors.iter_mut() {
            if sec.status == SectorPostStatus::Terminated {
                continue;
            }
            if beacon_stalled {
                post_outcomes_by_sector
                    .insert(pc_hex.clone(), PostAuditOutcome::Unassessed.as_str().to_string());
                continue;
            }
            if passed_set.contains(pc_hex) {
                let was_recovering = sec.status == SectorPostStatus::Recovering;
                sec.status = SectorPostStatus::Active;
                sec.consecutive_faults = 0;
                sec.last_verified_post_epoch = Some(epoch);
                post_outcomes_by_sector
                    .insert(pc_hex.clone(), PostAuditOutcome::Accepted.as_str().to_string());
                if was_recovering {
                    newly_recovered_sectors.push(sec.pc_id);
                }
            } else if sec.activated_epoch > epoch {
                post_outcomes_by_sector
                    .insert(pc_hex.clone(), PostAuditOutcome::Unassessed.as_str().to_string());
            } else {
                sec.consecutive_faults = sec.consecutive_faults.saturating_add(1);
                post_outcomes_by_sector
                    .insert(pc_hex.clone(), PostAuditOutcome::Invalid.as_str().to_string());
                if sec.consecutive_faults >= self.config.fault_termination_epochs {
                    sec.status = SectorPostStatus::Terminated;
                    newly_terminated_sectors.push(sec.pc_id);
                    terminated_providers.insert(sec.provider_id);
                } else {
                    if sec.status != SectorPostStatus::Faulty {
                        newly_faulted_sectors.push(sec.pc_id);
                    }
                    sec.status = SectorPostStatus::Faulty;
                }
            }
        }

        // `CONSENSUS-003`: Forfeit pending epoch reward liabilities for equivocators,
        // beacon non-revealers (`non_revealer_pids`, closing zero-penalty last-revealer grinding),
        // and providers whose storage sectors were terminated.
        for liab in &mut st.pending_liabilities {
            if !liab.cancelled
                && !liab.matured
                && (offender_pids.contains(&liab.provider_id)
                    || non_revealer_pids.contains(&liab.provider_id)
                    || (liab.pillar == RewardPillar::StorageCapacity
                        && terminated_providers.contains(&liab.provider_id)))
            {
                liab.cancelled = true;
                newly_cancelled = newly_cancelled.saturating_add(liab.amount);
            }
        }

        // 3. FIP-110 / FIP-112 work-weighted five-pillar emission accrual (`MONETARY-002`, `MONETARY-005`)
        let is_eligible_pid = |pid: &[u8; 32]| -> bool {
            st.providers
                .get(&hex::encode(pid))
                .map(|p| !p.equivocated && !non_revealer_pids.contains(pid))
                .unwrap_or(false)
        };

        // MONETARY-005: Unassessed/stalled beacon epochs pay ZERO StorageCapacity emissions!
        let storage_weights: BTreeMap<[u8; 32], u128> = if beacon_stalled {
            BTreeMap::new()
        } else {
            st.active_sector_counts_by_provider()
                .into_iter()
                .filter(|(pid, c)| *c > 0 && is_eligible_pid(pid))
                .map(|(pid, c)| (pid, u128::from(c)))
                .collect()
        };
        let archive_weights: BTreeMap<[u8; 32], u128> = work_weights
            .archive_shards_by_provider
            .iter()
            .filter(|(pid, c)| **c > 0 && is_eligible_pid(pid))
            .map(|(pid, c)| (*pid, u128::from(*c)))
            .collect();
        let bft_weights: BTreeMap<[u8; 32], u128> = work_weights
            .bft_weight_by_provider
            .iter()
            .filter(|(pid, w)| **w > 0 && is_eligible_pid(pid))
            .map(|(pid, w)| (*pid, *w))
            .collect();
        let por_weights: BTreeMap<[u8; 32], u128> = work_weights
            .por_audits_by_provider
            .iter()
            .filter(|(pid, c)| **c > 0 && is_eligible_pid(pid))
            .map(|(pid, c)| (*pid, u128::from(*c)))
            .collect();

        let total_storage_w: u128 = storage_weights.values().copied().sum();
        let total_archive_w: u128 = archive_weights.values().copied().sum();
        let total_bft_w: u128 = bft_weights.values().copied().sum();
        let total_por_w: u128 = por_weights.values().copied().sum();

        let participation = EpochParticipation {
            has_verified_storage_capacity: !beacon_stalled && total_storage_w > 0,
            has_useful_archive_bytes: total_archive_w > 0,
            has_bft_consensus_attestations: total_bft_w > 0,
            has_verified_retrieval_audits: total_por_w > 0,
            accepted_batch_seals,
            max_prover_emission_per_weight: DEFAULT_MAX_PROVER_EMISSION_PER_WEIGHT,
        };
        let total_cancelled_for_supply = newly_cancelled.saturating_add(mid_epoch_cancelled);
        let effective_pending = supply_snapshot
            .validator_pending_liabilities
            .saturating_sub(total_cancelled_for_supply);
        let emission = compute_five_pillar_emission(
            epoch,
            supply_snapshot.validator_rewards_emitted,
            effective_pending,
            &participation,
        );

        let maturity_epoch = epoch.saturating_add(self.config.maturity_epochs);
        let mut newly_accrued_pending: u128 = 0;

        let make_liab_id = |pillar_tag: u8, key: &[u8; 32], idx: u32| -> [u8; 32] {
            let mut b = Vec::with_capacity(64);
            b.extend_from_slice(b"fort:liab:v1:");
            b.extend_from_slice(&epoch.to_le_bytes());
            b.push(pillar_tag);
            b.extend_from_slice(key);
            b.extend_from_slice(&idx.to_le_bytes());
            sha3_256(&b)
        };

        // MONETARY-002: Strictly work-weighted pro-rata allocation across Storage, Archive, BFT, and Retrieval!
        for (pillar, tag, total_share, weights_map, total_w) in [
            (
                RewardPillar::StorageCapacity,
                1u8,
                emission.storage_capacity_share,
                &storage_weights,
                total_storage_w,
            ),
            (
                RewardPillar::ArchivePreservation,
                2u8,
                emission.archive_preservation_share,
                &archive_weights,
                total_archive_w,
            ),
            (
                RewardPillar::BftConsensus,
                4u8,
                emission.bft_consensus_share,
                &bft_weights,
                total_bft_w,
            ),
            (
                RewardPillar::RetrievalAudits,
                5u8,
                emission.retrieval_audits_share,
                &por_weights,
                total_por_w,
            ),
        ] {
            if total_share == 0 || total_w == 0 {
                continue;
            }
            for (i, (pid, w)) in weights_map.iter().enumerate() {
                // Exact u128 proportional share (prevents overflow via saturating/high-precision division).
                let share = ((total_share / total_w).saturating_mul(*w))
                    .saturating_add(((total_share % total_w).saturating_mul(*w)) / total_w);
                if share > 0 {
                    let raddr = st
                        .providers
                        .get(&hex::encode(pid))
                        .map(|p| p.reward_payment_address.clone())
                        .unwrap_or_default();
                    st.pending_liabilities.push(PendingRewardLiability {
                        id: make_liab_id(tag, pid, i as u32),
                        epoch_earned: epoch,
                        maturity_epoch,
                        pillar,
                        provider_id: *pid,
                        payout_commitment: *pid,
                        reward_payment_address: raddr,
                        amount: share,
                        cancelled: false,
                        matured: false,
                    });
                    newly_accrued_pending = newly_accrued_pending.saturating_add(share);
                }
            }
        }

        // `[CRIT-03]` + `PRIVACY-002`: Aggregate Proof Network payouts per `(epoch, prover_payout)`
        // and carry the registered `forts2:` payout address so matured rewards are spendable!
        let mut prover_totals: BTreeMap<[u8; 32], u128> = BTreeMap::new();
        for (_batch_id, prover_payout, share) in &emission.proof_network_payouts {
            if *share > 0 {
                *prover_totals.entry(*prover_payout).or_insert(0) = prover_totals
                    .get(prover_payout)
                    .copied()
                    .unwrap_or(0)
                    .saturating_add(*share);
            }
        }
        for (i, (prover_payout, share)) in prover_totals.into_iter().enumerate() {
            if share > 0 {
                let raddr = work_weights
                    .prover_payout_addresses
                    .get(&prover_payout)
                    .map(|s| s.as_bytes().to_vec())
                    .or_else(|| {
                        st.providers
                            .get(&hex::encode(prover_payout))
                            .map(|p| p.reward_payment_address.clone())
                    })
                    .unwrap_or_default();
                st.pending_liabilities.push(PendingRewardLiability {
                    id: make_liab_id(3, &prover_payout, i as u32),
                    epoch_earned: epoch,
                    maturity_epoch,
                    pillar: RewardPillar::ProofNetwork,
                    provider_id: [0u8; 32],
                    payout_commitment: prover_payout,
                    reward_payment_address: raddr,
                    amount: share,
                    cancelled: false,
                    matured: false,
                });
                newly_accrued_pending = newly_accrued_pending.saturating_add(share);
            }
        }

        // 4. 168-epoch shielded reward maturity minting via `StateWriteBatch.new_notes`
        //    (`MONETARY-004`, `MONETARY-005`, `PRIVACY-002`):
        //    NEVER increment `validator_rewards_emitted` / `total_emitted` unless a spendable
        //    encrypted `forts2:` note is actually pushed to `batch.new_notes`! Unaddressed
        //    liabilities remain pending (`matured = false`) until a valid `forts2:` payout
        //    address is registered (via `RegisterValidator` or `RegisterProverPayoutAddress`).
        let mut newly_matured_total: u128 = 0;
        let mut minted_notes = Vec::new();
        let mut batch_new_notes: Vec<([u8; 32], EncryptedNote)> = Vec::new();
        for liab in &mut st.pending_liabilities {
            if !liab.cancelled && !liab.matured && liab.maturity_epoch <= epoch {
                let mut ctx_bytes = Vec::with_capacity(64);
                ctx_bytes.extend_from_slice(b"fort:v13:epoch-reward:v2:");
                ctx_bytes.extend_from_slice(&epoch.to_le_bytes());
                ctx_bytes.extend_from_slice(&liab.id);

                // Resolve live spendable `forts3:` address (`FIP-118` ML-KEM-1024; preferring
                // stored address, then newly registered prover payout or provider reward address).
                let parse_reward_addr = |raw: &[u8]| -> Option<String> {
                    if raw.is_empty() {
                        return None;
                    }
                    if let Ok(s) = std::str::from_utf8(raw) {
                        if s.starts_with("forts3:") {
                            return Some(s.to_string());
                        }
                    }
                    serde_json::from_slice::<ShieldedPaymentAddress>(raw)
                        .ok()
                        .and_then(|a| a.to_forts3().ok())
                };
                let mut resolved_forts2 = parse_reward_addr(&liab.reward_payment_address);
                if resolved_forts2.is_none() && liab.pillar == RewardPillar::ProofNetwork {
                    if let Some(live_addr) = work_weights
                        .prover_payout_addresses
                        .get(&liab.payout_commitment)
                    {
                        resolved_forts2 = parse_reward_addr(live_addr.as_bytes());
                    }
                }
                if resolved_forts2.is_none() && liab.provider_id != [0u8; 32] {
                    if let Some(prov) = st.providers.get(&hex::encode(liab.provider_id)) {
                        resolved_forts2 = parse_reward_addr(&prov.reward_payment_address);
                    }
                }

                let Some(forts2_str) = resolved_forts2 else {
                    // Hold unaddressed liability pending — zero phantom emission!
                    continue;
                };
                let Ok((note, enc)) =
                    seal_spendable_forts2_reward_note(&forts2_str, liab.amount, &ctx_bytes)
                else {
                    // Invalid address bytes — hold pending without inflating `total_emitted`!
                    continue;
                };
                let commitment = note.commitment();
                liab.matured = true;
                liab.reward_payment_address = forts2_str.into_bytes();
                newly_matured_total = newly_matured_total.saturating_add(liab.amount);
                batch_new_notes.push((commitment, enc.clone()));
                minted_notes.push(MintedRewardNote {
                    liability_id: liab.id,
                    pillar: liab.pillar,
                    amount: liab.amount,
                    commitment,
                    encrypted_note: Some(enc),
                });
            }
        }

        // Prune settled liabilities, old PoSt epoch maps, and terminated sectors with no remaining liabilities.
        st.pending_liabilities.retain(|l| !l.matured && !l.cancelled);
        st.verified_posts_in_epoch
            .retain(|ep_s, _| ep_s.parse::<u64>().map_or(false, |e| e > epoch));
        let providers_with_pending: BTreeSet<[u8; 32]> = st
            .pending_liabilities
            .iter()
            .map(|l| l.provider_id)
            .collect();
        st.sectors.retain(|_, sec| {
            sec.status != SectorPostStatus::Terminated
                || providers_with_pending.contains(&sec.provider_id)
        });
        st.total_rewards_matured = st.total_rewards_matured.saturating_add(newly_matured_total);
        st.total_liabilities_cancelled = st
            .total_liabilities_cancelled
            .saturating_add(newly_cancelled);
        st.last_settled_epoch = epoch;

        let next_supply_snapshot = supply_snapshot.apply_epoch_rewards_transition(
            self.config.chain_id,
            newly_accrued_pending,
            newly_matured_total,
            total_cancelled_for_supply,
        )?;

        let storage_root = st.storage_root();
        let mut batch = self.build_state_batch(&st)?;
        batch.new_notes.extend(batch_new_notes);
        // `STORAGE-006`: Clear `ac_active:` index in `Fip106AdmissionEngine` for every terminated AC sector!
        if !newly_terminated_sectors.is_empty() {
            let porep = crate::porep::Fip106AdmissionEngine::new(self.provider.clone());
            for term_pc_id in &newly_terminated_sectors {
                if let Ok(clear_batch) = porep.stage_clear_ac_active_for_pc_id(term_pc_id) {
                    batch.storage.extend(clear_batch.storage);
                }
            }
        }
        // Clean up settled epoch's BFT attestation weight bucket (`STORAGE-014`).
        batch
            .storage
            .insert((self.reg_addr, Self::bft_att_key(epoch)), None);

        Ok((
            EpochSettlementReceipt {
                epoch,
                beacon_stalled,
                post_outcomes_by_sector,
                newly_faulted_sectors,
                newly_recovered_sectors,
                newly_terminated_sectors,
                emission_breakdown: emission,
                newly_accrued_pending,
                newly_matured_total,
                newly_cancelled_total: newly_cancelled,
                minted_notes,
                next_supply_snapshot,
                storage_root,
            },
            batch,
        ))
    }

    /// Executes the deterministic epoch boundary transition (standalone helper committing directly;
    /// block execution uses `stage_settle_epoch` for atomic single-transaction commits!).
    #[allow(clippy::too_many_arguments)]
    pub fn settle_epoch(
        &self,
        epoch: u64,
        beacon: &BeaconEpochRecord,
        accepted_batch_seals: Vec<VerifiedSealWork>,
        has_useful_archive_bytes: bool,
        has_bft_attestations: bool,
        has_retrieval_audits: bool,
        excluded_equivocators: &[Address],
        supply_snapshot: &SupplySnapshot,
        note_tree: &mut NoteCommitmentTree,
    ) -> Result<EpochSettlementReceipt> {
        let st = self.load_state()?;
        let active_counts = st.active_sector_counts_by_provider();
        let mut work = EpochWorkWeights::default();
        // Work-weighted fallback: only providers with verified active work earn Archive/BFT/PoR shares!
        if has_useful_archive_bytes {
            work.archive_shards_by_provider = active_counts.clone();
        }
        if has_bft_attestations {
            work.bft_weight_by_provider = active_counts
                .iter()
                .map(|(pid, c)| (*pid, u128::from(*c)))
                .collect();
        }
        if has_retrieval_audits {
            work.por_audits_by_provider = active_counts;
        }
        let (receipt, batch) = self.stage_settle_epoch(
            epoch,
            beacon,
            accepted_batch_seals,
            &work,
            excluded_equivocators,
            supply_snapshot,
        )?;
        // Append matured notes to caller's in-memory `note_tree` safely without wiping history.
        for mn in &receipt.minted_notes {
            if note_tree.len() < fort_state::trie::MAX_NOTE_TREE_LEAVES {
                note_tree.append(mn.commitment);
            }
        }
        self.provider.commit_batch(batch)?;
        Ok(receipt)
    }
}
