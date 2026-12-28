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
use crate::post_pipeline::{verify_fip107_response_bytes, PostAuditOutcome};
use anyhow::{bail, ensure, Result};
use fort_crypto::{
    compute_note_commitment, sha3_256, Address, EncryptedNote, ShieldedPaymentAddress,
    NATIVE_FORT_ASSET_ID,
};
use fort_state::{NoteCommitmentTree, StateProvider, StateWriteBatch};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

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
        let mut counts = BTreeMap::new();
        for sec in self.sectors.values() {
            if sec.status == SectorPostStatus::Active {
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
        }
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

    fn save_state(&self, st: &EpochConsensusState) -> Result<()> {
        let mut batch = StateWriteBatch::default();
        let mut bin = Vec::with_capacity(EPOCH_REG_BIN_MAGIC.len() + 256);
        bin.extend_from_slice(EPOCH_REG_BIN_MAGIC);
        bin.extend_from_slice(&postcard::to_allocvec(st)?);
        batch.storage.insert((self.reg_addr, b"state".to_vec()), Some(bin));
        batch.storage.insert(
            (self.reg_addr, b"root".to_vec()),
            Some(st.storage_root().to_vec()),
        );
        self.provider.commit_batch(batch)?;
        Ok(())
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

    /// Registers a validator / storage provider with its ML-DSA-65 pubkey, operator ID, and shielded reward address.
    pub fn register_provider(
        &self,
        address: Address,
        operator_id: [u8; 32],
        pubkey: Vec<u8>,
        reward_payment_address: Vec<u8>,
    ) -> Result<[u8; 32]> {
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
        self.save_state(&st)?;
        Ok(provider_id)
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
        self.save_state(&st)?;
        Ok(rec)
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
        // `[AUD-EPOCH-02]` Verify canonical FIP-107 response header fields (`chain_id`, `pc_id`, `epoch`, `cohort`)!
        ensure!(
            response_bytes.len() >= 96,
            "FIP-107 PoSt response too short to contain canonical header"
        );
        let resp_chain_id = u64::from_le_bytes(response_bytes[16..24].try_into().unwrap());
        ensure!(
            resp_chain_id == self.config.chain_id,
            "FIP-107 PoSt response chain_id {resp_chain_id} != {}",
            self.config.chain_id
        );
        let resp_pc_id = &response_bytes[56..88];
        ensure!(
            resp_pc_id == pc_id.as_slice(),
            "FIP-107 PoSt response pc_id mismatch"
        );
        if !verify_fip107_response_bytes(
            response_bytes,
            &prov.pubkey,
            Some(&sec.comm_r),
            Some(expected_region_indices),
        ) {
            bail!("FIP-107 PoSt verification failed");
        }
        st.verified_posts_in_epoch
            .entry(epoch.to_string())
            .or_default()
            .insert(pc_hex);
        self.save_state(&st)?;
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

    /// Submits `DeclareRecovery` for a `Faulty` sector (`FIP-111`), transitioning it to `Recovering`.
    pub fn declare_recovery(&self, pc_id: [u8; 32], sender: Address) -> Result<()> {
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
        self.save_state(&st)?;
        Ok(())
    }

    /// Marks a provider as equivocated (`FIP-111`), cancelling all unmatured pending liabilities
    /// on the next epoch settlement (or immediately via `cancel_equivocator_liabilities`).
    pub fn mark_equivocated(&self, offender: Address) -> Result<u128> {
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
        self.save_state(&st)?;
        Ok(cancelled)
    }

    /// Escalates a `FIP-113` retrieval audit failure (`por.rs`); 3 strikes fault the provider's AC sectors.
    pub fn record_retrieval_fault_strike(&self, provider_id: [u8; 32]) -> Result<u32> {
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
        self.save_state(&st)?;
        Ok(strikes)
    }

    /// Executes the deterministic epoch boundary transition:
    /// - 60-cohort `PoSt` settlement (with `BeaconStatus::Stalled` -> `Unassessed` safe fallback),
    /// - `FIP-111` fault/recovery/termination & equivocation pending-liability cancellation,
    /// - `FIP-110` / `FIP-112` five-pillar accrual,
    /// - `MATURITY_EPOCHS` (168-epoch) shielded reward maturity minting into `note_tree` & `supply_snapshot`.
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

        // 1. Equivocation liability cancellation (include any mid-epoch `mark_equivocated` cancellations!)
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
                // Sector activated for a future epoch is not yet due for PoSt assessment.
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

        for liab in &mut st.pending_liabilities {
            if !liab.cancelled
                && !liab.matured
                && (offender_pids.contains(&liab.provider_id)
                    || (liab.pillar == RewardPillar::StorageCapacity
                        && terminated_providers.contains(&liab.provider_id)))
            {
                liab.cancelled = true;
                newly_cancelled = newly_cancelled.saturating_add(liab.amount);
            }
        }

        // 3. FIP-110 / FIP-112 five-pillar emission accrual
        let active_counts = st.active_sector_counts_by_provider();
        let total_active_sectors: u64 = active_counts.values().copied().sum();
        let participation = EpochParticipation {
            has_verified_storage_capacity: total_active_sectors > 0,
            has_useful_archive_bytes,
            has_bft_consensus_attestations: has_bft_attestations,
            has_verified_retrieval_audits: has_retrieval_audits,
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

        // Allocate Storage Capacity pro-rata across active non-equivocated providers
        if emission.storage_capacity_share > 0 && total_active_sectors > 0 {
            for (i, (pid, count)) in active_counts.iter().enumerate() {
                let share = emission.storage_capacity_share * u128::from(*count)
                    / u128::from(total_active_sectors);
                if share > 0 {
                    let raddr = st
                        .providers
                        .get(&hex::encode(pid))
                        .map(|p| p.reward_payment_address.clone())
                        .unwrap_or_default();
                    st.pending_liabilities.push(PendingRewardLiability {
                        id: make_liab_id(1, pid, i as u32),
                        epoch_earned: epoch,
                        maturity_epoch,
                        pillar: RewardPillar::StorageCapacity,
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

        // `[CRIT-03]` Aggregate Proof Network payouts per `(epoch, prover_payout)` so `pending_liabilities`
        // grows O(active_provers) instead of O(total_seals_per_week = 30M+ at 50k TPS)!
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
                st.pending_liabilities.push(PendingRewardLiability {
                    id: make_liab_id(3, &prover_payout, i as u32),
                    epoch_earned: epoch,
                    maturity_epoch,
                    pillar: RewardPillar::ProofNetwork,
                    provider_id: [0u8; 32],
                    payout_commitment: prover_payout,
                    reward_payment_address: Vec::new(),
                    amount: share,
                    cancelled: false,
                    matured: false,
                });
                newly_accrued_pending = newly_accrued_pending.saturating_add(share);
            }
        }

        // Allocate Archive / BFT / Retrieval shares equally across eligible active providers
        let eligible_providers: Vec<([u8; 32], Vec<u8>)> = st
            .providers
            .values()
            .filter(|p| !p.equivocated)
            .map(|p| (p.provider_id, p.reward_payment_address.clone()))
            .collect();
        if !eligible_providers.is_empty() {
            let n = u128::from(eligible_providers.len() as u64);
            for (pillar, tag, total_share) in [
                (RewardPillar::ArchivePreservation, 2u8, emission.archive_preservation_share),
                (RewardPillar::BftConsensus, 4u8, emission.bft_consensus_share),
                (RewardPillar::RetrievalAudits, 5u8, emission.retrieval_audits_share),
            ] {
                if total_share == 0 {
                    continue;
                }
                let each = total_share / n;
                if each == 0 {
                    continue;
                }
                for (i, (pid, raddr)) in eligible_providers.iter().enumerate() {
                    st.pending_liabilities.push(PendingRewardLiability {
                        id: make_liab_id(tag, pid, i as u32),
                        epoch_earned: epoch,
                        maturity_epoch,
                        pillar,
                        provider_id: *pid,
                        payout_commitment: *pid,
                        reward_payment_address: raddr.clone(),
                        amount: each,
                        cancelled: false,
                        matured: false,
                    });
                    newly_accrued_pending = newly_accrued_pending.saturating_add(each);
                }
            }
        }

        // 4. 168-epoch shielded reward maturity minting into NoteCommitmentTree
        let mut newly_matured_total: u128 = 0;
        let mut minted_notes = Vec::new();
        for liab in &mut st.pending_liabilities {
            if !liab.cancelled && !liab.matured && liab.maturity_epoch <= epoch {
                liab.matured = true;
                newly_matured_total = newly_matured_total.saturating_add(liab.amount);

                let (commitment, encrypted_note) = if !liab.reward_payment_address.is_empty() {
                    if let Ok(addr) =
                        serde_json::from_slice::<ShieldedPaymentAddress>(&liab.reward_payment_address)
                    {
                        // `[AUD-EPOCH-03]` 100% consensus-deterministic ML-KEM-768 encapsulation
                        // (zero OS RNG!) so every validator computes the exact same `note_root`!
                        let mut kem_in = Vec::with_capacity(64);
                        kem_in.extend_from_slice(b"fort:v13:reward:kem:v1:");
                        kem_in.extend_from_slice(&epoch.to_le_bytes());
                        kem_in.extend_from_slice(&liab.id);
                        let kem_seed = sha3_256(&kem_in);
                        let mut blind_in = Vec::with_capacity(64);
                        blind_in.extend_from_slice(b"fort:v13:reward:blind:v1:");
                        blind_in.extend_from_slice(&epoch.to_le_bytes());
                        blind_in.extend_from_slice(&liab.id);
                        let blinding = sha3_256(&blind_in);
                        let (note, enc) = EncryptedNote::seal_deterministic(
                            &addr,
                            liab.amount,
                            NATIVE_FORT_ASSET_ID,
                            b"fort:v13:epoch-reward",
                            &kem_seed,
                            blinding,
                        )?;
                        (note.commitment(), Some(enc))
                    } else {
                        let blinding = sha3_256(&[b"fort:v13:reward:blind:".as_slice(), &liab.id].concat());
                        let cm = compute_note_commitment(
                            liab.amount,
                            &liab.payout_commitment,
                            &NATIVE_FORT_ASSET_ID,
                            &blinding,
                        );
                        (cm, None)
                    }
                } else {
                    let blinding = sha3_256(&[b"fort:v13:reward:blind:".as_slice(), &liab.id].concat());
                    let cm = compute_note_commitment(
                        liab.amount,
                        &liab.payout_commitment,
                        &NATIVE_FORT_ASSET_ID,
                        &blinding,
                    );
                    (cm, None)
                };

                // `[CRIT-02]` Guard against `MAX_NOTE_TREE_LEAVES` panic if matured reward notes
                // cross the depth-20 note-tree epoch boundary!
                if note_tree.len() >= fort_state::trie::MAX_NOTE_TREE_LEAVES {
                    *note_tree = fort_state::NoteCommitmentTree::default();
                }
                note_tree.append(commitment);
                minted_notes.push(MintedRewardNote {
                    liability_id: liab.id,
                    pillar: liab.pillar,
                    amount: liab.amount,
                    commitment,
                    encrypted_note,
                });
            }
        }

        // Prune settled liabilities, old PoSt epoch maps, and terminated sectors with no remaining
        // active liabilities so `EpochConsensusState` stays bounded over years of operation (`[CRIT-03]`).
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
        self.save_state(&st)?;

        Ok(EpochSettlementReceipt {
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
        })
    }
}
