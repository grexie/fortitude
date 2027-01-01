//! Protocol V13 (`v0.8.0`) Post-Quantum Commit-Reveal Randomness Beacon (`FIP-105` / `FIP-106` / `FIP-107`).
//!
//! Provides a deterministic epoch randomness beacon with bounded penalized withholding bias using
//! ML-DSA-65 signed validator commit-reveal:
//! - Commit phase: validators submit `commitment = SHA3-256("fort:beacon:commit:v1:" || epoch || secret || pubkey)`.
//! - Reveal phase: validators submit `secret`, verified against their prior epoch commit.
//! - Finalization: if `reveals.len() >= min_reveals`, derives
//!     `beacon(e) = SHA3-256("fort:beacon:v1:" || epoch || prev_beacon || sorted_reveals)`.
//! - Safe stall fallback: if `reveals.len() < min_reveals`, marks the epoch `BeaconStatus::Stalled`
//!   so `EpochEngine` marks all `PoSt` windows `Unassessed` (zero false provider slashing on stall!).

use anyhow::{bail, ensure, Result};
use fort_crypto::{sha3_256, Address};
use fort_state::{StateProvider, StateWriteBatch};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// Block-height window schedule for non-overlapping commit and reveal phases (`CONSENSUS-006`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeaconWindowConfig {
    /// Total blocks per beacon epoch (aligned with `EpochConfig.blocks_per_epoch`, default `1_800`).
    pub blocks_per_epoch: u64,
    /// Commit phase spans `[0, commit_window_blocks)` within each epoch.
    pub commit_window_blocks: u64,
    /// Reveal phase spans `[commit_window_blocks, commit_window_blocks + reveal_window_blocks)`.
    pub reveal_window_blocks: u64,
}

impl Default for BeaconWindowConfig {
    fn default() -> Self {
        Self {
            blocks_per_epoch: 1_800,
            commit_window_blocks: 900,
            reveal_window_blocks: 900,
        }
    }
}

impl BeaconWindowConfig {
    /// Offset within the epoch for `height` (`0..blocks_per_epoch`).
    pub fn offset_in_epoch(&self, height: u64) -> u64 {
        let bpe = self.blocks_per_epoch.max(2);
        height % bpe
    }

    /// Epoch number corresponding to `height` (`1`-indexed so height `1..=bpe` maps to epoch `1`).
    pub fn epoch_for_height(&self, height: u64) -> u64 {
        let bpe = self.blocks_per_epoch.max(2);
        if height == 0 {
            0
        } else {
            ((height - 1) / bpe) + 1
        }
    }

    pub fn is_commit_window(&self, height: u64) -> bool {
        let off = self.offset_in_epoch(height.saturating_sub(1));
        off < self.commit_window_blocks.max(1)
    }

    pub fn is_reveal_window(&self, height: u64) -> bool {
        let cw = self.commit_window_blocks.max(1);
        let rw = self.reveal_window_blocks.max(1);
        let off = self.offset_in_epoch(height.saturating_sub(1));
        off >= cw && off < cw.saturating_add(rw)
    }
}

/// Durable state namespace for the V13 PQ commit-reveal randomness beacon.
pub fn beacon_registry_address() -> Address {
    Address(sha3_256(b"fort:beacon:registry:v1"))
}

/// Computes canonical commit digest `SHA3-256("fort:beacon:commit:v1:" || epoch_le || secret || pubkey)`.
pub fn compute_beacon_commitment(epoch: u64, secret: &[u8; 32], pubkey: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(64 + pubkey.len());
    buf.extend_from_slice(b"fort:beacon:commit:v1:");
    buf.extend_from_slice(&epoch.to_le_bytes());
    buf.extend_from_slice(secret);
    buf.extend_from_slice(pubkey);
    sha3_256(&buf)
}

/// Derives deterministic epoch beacon output from sorted `(sender, secret)` reveals.
pub fn derive_epoch_beacon(
    epoch: u64,
    prev_beacon: &[u8; 32],
    reveals: &BTreeMap<Address, [u8; 32]>,
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(64 + reveals.len() * 64);
    buf.extend_from_slice(b"fort:beacon:v1:");
    buf.extend_from_slice(&epoch.to_le_bytes());
    buf.extend_from_slice(prev_beacon);
    for (addr, secret) in reveals {
        buf.extend_from_slice(addr.as_bytes());
        buf.extend_from_slice(secret);
    }
    sha3_256(&buf)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BeaconStatus {
    Open,
    /// Commit window closed; only reveals matching prior commits are accepted (`[AUD-BCN-01]`).
    RevealOpen,
    Finalized,
    Stalled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeaconEpochRecord {
    pub epoch: u64,
    pub status: BeaconStatus,
    pub prev_beacon: [u8; 32],
    pub beacon_value: [u8; 32],
    pub commits: BTreeMap<Address, [u8; 32]>,
    pub reveals: BTreeMap<Address, [u8; 32]>,
    /// Committee members who submitted a commit for `epoch` but failed to reveal before
    /// finalization (`CONSENSUS-006`: penalized / excluded from epoch rewards).
    #[serde(default)]
    pub non_revealers: BTreeSet<Address>,
}

impl BeaconEpochRecord {
    pub fn new(epoch: u64, prev_beacon: [u8; 32]) -> Self {
        Self {
            epoch,
            status: BeaconStatus::Open,
            prev_beacon,
            beacon_value: prev_beacon,
            commits: BTreeMap::new(),
            reveals: BTreeMap::new(),
            non_revealers: BTreeSet::new(),
        }
    }

    pub fn is_stalled(&self) -> bool {
        self.status == BeaconStatus::Stalled
    }
}

/// Computes the scaled minimum beacon reveals required to finalize an epoch beacon without stalling
/// (`CONSENSUS-008`): scales dynamically to `>= (committee_len / 3) + 1` when `committee_len >= 4`
/// so a single colluder cannot unilaterally finalize a biased epoch beacon.
pub fn dynamic_min_beacon_reveals(committee_len: usize, configured_min: usize) -> usize {
    if committee_len >= 4 {
        configured_min.max((committee_len / 3) + 1)
    } else {
        configured_min.max(1)
    }
}

/// Durable summary tracked for `BlockHeader.beacon_root`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeaconStateSummary {
    pub latest_epoch: u64,
    pub latest_beacon: [u8; 32],
    pub latest_stalled: bool,
    pub current_commit_count: u32,
    pub current_reveal_count: u32,
}

impl BeaconStateSummary {
    pub fn genesis(genesis_hash: [u8; 32]) -> Self {
        let seed = sha3_256(&[b"fort:beacon:genesis:v1:".as_slice(), &genesis_hash].concat());
        Self {
            latest_epoch: 0,
            latest_beacon: seed,
            latest_stalled: false,
            current_commit_count: 0,
            current_reveal_count: 0,
        }
    }

    /// Canonical SHA3-256 commitment placed in V13 `BlockHeader.beacon_root`.
    pub fn beacon_root(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(64);
        buf.extend_from_slice(b"fort:beacon:root:v1:");
        buf.extend_from_slice(&self.latest_epoch.to_le_bytes());
        buf.extend_from_slice(&self.latest_beacon);
        buf.push(if self.latest_stalled { 1 } else { 0 });
        buf.extend_from_slice(&self.current_commit_count.to_le_bytes());
        buf.extend_from_slice(&self.current_reveal_count.to_le_bytes());
        sha3_256(&buf)
    }
}

/// Durable PQ Commit-Reveal Randomness Beacon engine backed by `StateProvider`.
pub struct BeaconEngine {
    provider: Arc<dyn StateProvider>,
    reg_addr: Address,
    genesis_hash: [u8; 32],
}

impl BeaconEngine {
    pub fn new(provider: Arc<dyn StateProvider>, genesis_hash: [u8; 32]) -> Self {
        Self {
            provider,
            reg_addr: beacon_registry_address(),
            genesis_hash,
        }
    }

    fn epoch_key(epoch: u64) -> Vec<u8> {
        let mut k = Vec::with_capacity(14);
        k.extend_from_slice(b"epoch:");
        k.extend_from_slice(&epoch.to_le_bytes());
        k
    }

    pub fn load_summary(&self) -> Result<BeaconStateSummary> {
        let Some(raw) = self.provider.get_storage(&self.reg_addr, b"summary")? else {
            return Ok(BeaconStateSummary::genesis(self.genesis_hash));
        };
        Ok(serde_json::from_slice(&raw)?)
    }

    pub fn load_epoch(&self, epoch: u64) -> Result<BeaconEpochRecord> {
        if let Some(raw) = self.provider.get_storage(&self.reg_addr, &Self::epoch_key(epoch))? {
            return Ok(serde_json::from_slice(&raw)?);
        }
        let summary = self.load_summary()?;
        Ok(BeaconEpochRecord::new(epoch, summary.latest_beacon))
    }

    pub fn beacon_root(&self) -> Result<[u8; 32]> {
        // `[CRIT-03]` O(1) cached 32-byte root slot avoids per-block JSON deserialization!
        if let Some(raw) = self.provider.get_storage(&self.reg_addr, b"root")? {
            if let Ok(arr) = <[u8; 32]>::try_from(raw) {
                return Ok(arr);
            }
        }
        Ok(self.load_summary()?.beacon_root())
    }

    /// Stages a committee- & window-enforced beacon commit into a `StateWriteBatch` without
    /// committing directly (`CONSENSUS-006`, `MONETARY-001`), enabling atomic block execution!
    pub fn stage_submit_commit_with_policy(
        &self,
        epoch: u64,
        sender: Address,
        commitment: [u8; 32],
        current_height: Option<u64>,
        window_cfg: Option<BeaconWindowConfig>,
        committee: Option<&[Address]>,
    ) -> Result<(BeaconEpochRecord, StateWriteBatch)> {
        ensure!(commitment != [0u8; 32], "beacon commitment must be non-zero");
        if let Some(roster) = committee {
            ensure!(
                roster.contains(&sender),
                "CONSENSUS-006: beacon commit sender {} is not in active committee",
                sender.to_bech32m()
            );
        }
        if let (Some(h), Some(wcfg)) = (current_height, window_cfg) {
            ensure!(
                wcfg.is_commit_window(h),
                "CONSENSUS-006: beacon commit at height {h} is outside commit window"
            );
        }
        let mut summary = self.load_summary()?;
        ensure!(
            epoch == summary.latest_epoch.saturating_add(1),
            "beacon commit epoch {epoch} must equal next epoch {}",
            summary.latest_epoch.saturating_add(1)
        );
        let mut rec = self.load_epoch(epoch)?;
        if rec.status != BeaconStatus::Open {
            bail!(
                "beacon epoch {epoch} commit phase is closed ({:?})",
                rec.status
            );
        }
        if rec.commits.contains_key(&sender) {
            bail!(
                "duplicate beacon commit from {} for epoch {epoch}",
                sender.to_bech32m()
            );
        }
        rec.commits.insert(sender, commitment);

        summary.current_commit_count = rec.commits.len() as u32;
        summary.current_reveal_count = rec.reveals.len() as u32;

        let mut batch = StateWriteBatch::default();
        batch.storage.insert(
            (self.reg_addr, Self::epoch_key(epoch)),
            Some(serde_json::to_vec(&rec)?),
        );
        batch.storage.insert(
            (self.reg_addr, b"summary".to_vec()),
            Some(serde_json::to_vec(&summary)?),
        );
        batch.storage.insert(
            (self.reg_addr, b"root".to_vec()),
            Some(summary.beacon_root().to_vec()),
        );
        Ok((rec, batch))
    }

    /// Submits a validator's commit for `epoch`. Rejects duplicate commits, closed/reveal-phase
    /// epochs (preventing offline grinding!), or non-sequential epochs.
    pub fn submit_commit(
        &self,
        epoch: u64,
        sender: Address,
        commitment: [u8; 32],
    ) -> Result<BeaconEpochRecord> {
        let (rec, batch) =
            self.stage_submit_commit_with_policy(epoch, sender, commitment, None, None, None)?;
        self.provider.commit_batch(batch)?;
        Ok(rec)
    }

    /// Explicitly closes the commit window for `epoch` and opens the reveal window.
    pub fn open_reveal_phase(&self, epoch: u64) -> Result<BeaconEpochRecord> {
        let mut rec = self.load_epoch(epoch)?;
        if rec.status == BeaconStatus::Open {
            rec.status = BeaconStatus::RevealOpen;
            let mut batch = StateWriteBatch::default();
            batch.storage.insert(
                (self.reg_addr, Self::epoch_key(epoch)),
                Some(serde_json::to_vec(&rec)?),
            );
            self.provider.commit_batch(batch)?;
        }
        Ok(rec)
    }

    /// Stages a committee- & window-enforced beacon reveal into a `StateWriteBatch` without
    /// committing directly (`CONSENSUS-006`, `MONETARY-001`). Enforces hard separation between
    /// commit and reveal windows when `current_height` + `window_cfg` are supplied so no early
    /// reveal can prematurely close the commit phase for honest validators!
    #[allow(clippy::too_many_arguments)]
    pub fn stage_submit_reveal_with_policy(
        &self,
        epoch: u64,
        sender: Address,
        pubkey: &[u8],
        secret: [u8; 32],
        current_height: Option<u64>,
        window_cfg: Option<BeaconWindowConfig>,
        committee: Option<&[Address]>,
    ) -> Result<(BeaconEpochRecord, StateWriteBatch)> {
        ensure!(
            Address::from_pubkey(pubkey) == sender,
            "beacon reveal pubkey does not derive sender address"
        );
        if let Some(roster) = committee {
            ensure!(
                roster.contains(&sender),
                "CONSENSUS-006: beacon reveal sender {} is not in active committee",
                sender.to_bech32m()
            );
        }
        if let (Some(h), Some(wcfg)) = (current_height, window_cfg) {
            ensure!(
                wcfg.is_reveal_window(h),
                "CONSENSUS-006: beacon reveal at height {h} is outside reveal window (cannot reveal during commit window)"
            );
        }
        let mut summary = self.load_summary()?;
        ensure!(
            epoch == summary.latest_epoch.saturating_add(1),
            "beacon reveal epoch {epoch} must equal next epoch {}",
            summary.latest_epoch.saturating_add(1)
        );
        let mut rec = self.load_epoch(epoch)?;
        if !matches!(rec.status, BeaconStatus::Open | BeaconStatus::RevealOpen) {
            bail!("beacon epoch {epoch} is already closed ({:?})", rec.status);
        }
        let Some(&expected_commit) = rec.commits.get(&sender) else {
            bail!(
                "beacon reveal without prior commit from {} in epoch {epoch}",
                sender.to_bech32m()
            );
        };
        if rec.reveals.contains_key(&sender) {
            bail!(
                "duplicate beacon reveal from {} for epoch {epoch}",
                sender.to_bech32m()
            );
        }
        let computed = compute_beacon_commitment(epoch, &secret, pubkey);
        if computed != expected_commit {
            bail!("beacon reveal preimage does not match prior commitment");
        }
        // Close commit phase permanently once reveal phase begins.
        rec.status = BeaconStatus::RevealOpen;
        rec.reveals.insert(sender, secret);

        summary.current_commit_count = rec.commits.len() as u32;
        summary.current_reveal_count = rec.reveals.len() as u32;

        let mut batch = StateWriteBatch::default();
        batch.storage.insert(
            (self.reg_addr, Self::epoch_key(epoch)),
            Some(serde_json::to_vec(&rec)?),
        );
        batch.storage.insert(
            (self.reg_addr, b"summary".to_vec()),
            Some(serde_json::to_vec(&summary)?),
        );
        batch.storage.insert(
            (self.reg_addr, b"root".to_vec()),
            Some(summary.beacon_root().to_vec()),
        );
        Ok((rec, batch))
    }

    /// Submits a validator's reveal for `epoch`, verifying `Address::from_pubkey(pubkey) == sender`
    /// and exact preimage commitment binding.
    pub fn submit_reveal(
        &self,
        epoch: u64,
        sender: Address,
        pubkey: &[u8],
        secret: [u8; 32],
    ) -> Result<BeaconEpochRecord> {
        let (rec, batch) =
            self.stage_submit_reveal_with_policy(epoch, sender, pubkey, secret, None, None, None)?;
        self.provider.commit_batch(batch)?;
        Ok(rec)
    }

    /// Stages deterministic epoch beacon finalization into a `StateWriteBatch` without committing
    /// directly (`CONSENSUS-006`, `CONSENSUS-003`), recording any committers who withheld their
    /// reveal in `rec.non_revealers` for slashing / reward cancellation.
    ///
    /// When `committee_weights` is `Some(weights)` and non-empty (`CONSENSUS-003` / `FIP-109`),
    /// finalization requires BOTH `rec.reveals.len() >= min_reveals` AND strictly `> 1/3` of
    /// total active committee weight (`revealed_weight * 3 > total_weight`), preventing a minority
    /// of low-weight seats from unilaterally finalizing a biased epoch beacon.
    pub fn stage_finalize_epoch_weighted(
        &self,
        epoch: u64,
        min_reveals: usize,
        committee_weights: Option<&[(Address, u64)]>,
    ) -> Result<(BeaconEpochRecord, StateWriteBatch)> {
        let mut rec = self.load_epoch(epoch)?;
        if matches!(rec.status, BeaconStatus::Finalized | BeaconStatus::Stalled) {
            return Ok((rec, StateWriteBatch::default()));
        }
        let mut summary = self.load_summary()?;
        ensure!(
            epoch == summary.latest_epoch.saturating_add(1),
            "beacon finalize epoch {epoch} must equal next epoch {}",
            summary.latest_epoch.saturating_add(1)
        );
        rec.prev_beacon = summary.latest_beacon;
        rec.non_revealers = rec
            .commits
            .keys()
            .filter(|addr| !rec.reveals.contains_key(*addr))
            .copied()
            .collect();
        let weight_quorum_met = match committee_weights.filter(|w| !w.is_empty()) {
            Some(weights) => {
                let total_weight: u128 = weights.iter().map(|(_, w)| u128::from((*w).max(1))).sum();
                let revealed_weight: u128 = weights
                    .iter()
                    .filter(|(addr, _)| rec.reveals.contains_key(addr))
                    .map(|(_, w)| u128::from((*w).max(1)))
                    .sum();
                total_weight > 0 && revealed_weight.saturating_mul(3) > total_weight
            }
            None => true,
        };
        if rec.reveals.len() >= min_reveals && weight_quorum_met {
            rec.beacon_value = derive_epoch_beacon(epoch, &rec.prev_beacon, &rec.reveals);
            rec.status = BeaconStatus::Finalized;
            summary.latest_stalled = false;
        } else {
            rec.beacon_value = rec.prev_beacon;
            rec.status = BeaconStatus::Stalled;
            summary.latest_stalled = true;
        }
        summary.latest_epoch = epoch;
        summary.latest_beacon = rec.beacon_value;
        summary.current_commit_count = 0;
        summary.current_reveal_count = 0;

        let mut batch = StateWriteBatch::default();
        batch.storage.insert(
            (self.reg_addr, Self::epoch_key(epoch)),
            Some(serde_json::to_vec(&rec)?),
        );
        batch.storage.insert(
            (self.reg_addr, b"summary".to_vec()),
            Some(serde_json::to_vec(&summary)?),
        );
        batch.storage.insert(
            (self.reg_addr, b"root".to_vec()),
            Some(summary.beacon_root().to_vec()),
        );
        Ok((rec, batch))
    }

    /// Stages deterministic epoch beacon finalization into a `StateWriteBatch` without committing
    /// directly (`CONSENSUS-006`), recording any committers who withheld their reveal in
    /// `rec.non_revealers` for slashing / reward cancellation.
    pub fn stage_finalize_epoch(
        &self,
        epoch: u64,
        min_reveals: usize,
    ) -> Result<(BeaconEpochRecord, StateWriteBatch)> {
        self.stage_finalize_epoch_weighted(epoch, min_reveals, None)
    }

    /// Finalizes `epoch`: derives fresh beacon if `reveals.len() >= min_reveals`, or marks
    /// `BeaconStatus::Stalled` (preserving `prev_beacon` and triggering safe `Unassessed` PoSt!).
    pub fn finalize_epoch(&self, epoch: u64, min_reveals: usize) -> Result<BeaconEpochRecord> {
        let (rec, batch) = self.stage_finalize_epoch(epoch, min_reveals)?;
        if !batch.storage.is_empty() {
            self.provider.commit_batch(batch)?;
        }
        Ok(rec)
    }

    /// Committee-scaled variant of [`Self::stage_finalize_epoch`] (`CONSENSUS-008`).
    pub fn stage_finalize_epoch_for_committee(
        &self,
        epoch: u64,
        configured_min_reveals: usize,
        committee_len: usize,
    ) -> Result<(BeaconEpochRecord, StateWriteBatch)> {
        let threshold = dynamic_min_beacon_reveals(committee_len, configured_min_reveals);
        self.stage_finalize_epoch(epoch, threshold)
    }

    /// Committee-scaled variant of [`Self::finalize_epoch`] (`CONSENSUS-008`).
    pub fn finalize_epoch_for_committee(
        &self,
        epoch: u64,
        configured_min_reveals: usize,
        committee_len: usize,
    ) -> Result<BeaconEpochRecord> {
        let (rec, batch) =
            self.stage_finalize_epoch_for_committee(epoch, configured_min_reveals, committee_len)?;
        if !batch.storage.is_empty() {
            self.provider.commit_batch(batch)?;
        }
        Ok(rec)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fort_crypto::{PqKeypair, SigAlg};
    use fort_state::MemoryStateProvider;

    #[test]
    fn consensus_008_dynamic_min_beacon_reveals_stalls_single_reveal_in_10_seat_committee() {
        assert_eq!(dynamic_min_beacon_reveals(1, 1), 1);
        assert_eq!(dynamic_min_beacon_reveals(3, 1), 1);
        assert_eq!(dynamic_min_beacon_reveals(4, 1), 2);
        assert_eq!(dynamic_min_beacon_reveals(10, 1), 4);
        assert_eq!(dynamic_min_beacon_reveals(100, 1), 34);

        let prov = Arc::new(MemoryStateProvider::new());
        let eng = BeaconEngine::new(prov, [0x77; 32]);
        let validators: Vec<PqKeypair> = (0..10)
            .map(|_| PqKeypair::generate(SigAlg::MlDsa65).unwrap())
            .collect();

        // Epoch 1: only 1 reveal in a 10-seat committee -> MUST stall (`< (10 / 3) + 1 = 4`).
        let s0 = [0x11u8; 32];
        eng.submit_commit(
            1,
            validators[0].address(),
            compute_beacon_commitment(1, &s0, &validators[0].pubkey),
        )
        .unwrap();
        eng.submit_reveal(1, validators[0].address(), &validators[0].pubkey, s0)
            .unwrap();
        let rec1 = eng.finalize_epoch_for_committee(1, 1, validators.len()).unwrap();
        assert_eq!(rec1.status, BeaconStatus::Stalled);
        assert!(rec1.is_stalled());

        // Epoch 2: 4 reveals (`>= (10 / 3) + 1`) -> MUST finalize!
        for (i, kp) in validators.iter().take(4).enumerate() {
            let sec = [(i as u8) + 0x20; 32];
            eng.submit_commit(2, kp.address(), compute_beacon_commitment(2, &sec, &kp.pubkey))
                .unwrap();
        }
        for (i, kp) in validators.iter().take(4).enumerate() {
            let sec = [(i as u8) + 0x20; 32];
            eng.submit_reveal(2, kp.address(), &kp.pubkey, sec).unwrap();
        }
        let rec2 = eng.finalize_epoch_for_committee(2, 1, validators.len()).unwrap();
        assert_eq!(rec2.status, BeaconStatus::Finalized);
        assert!(!rec2.is_stalled());
    }
}
