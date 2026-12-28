//! Protocol V13 (`v0.8.0`) Post-Quantum Commit-Reveal Randomness Beacon (`FIP-105` / `FIP-106` / `FIP-107`).
//!
//! Provides an unbiasable epoch randomness beacon using ML-DSA-65 signed validator commit-reveal:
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
use std::collections::BTreeMap;
use std::sync::Arc;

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
        }
    }

    pub fn is_stalled(&self) -> bool {
        self.status == BeaconStatus::Stalled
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

    /// Submits a validator's commit for `epoch`. Rejects duplicate commits, closed/reveal-phase
    /// epochs (preventing offline grinding!), or non-sequential epochs.
    pub fn submit_commit(
        &self,
        epoch: u64,
        sender: Address,
        commitment: [u8; 32],
    ) -> Result<BeaconEpochRecord> {
        ensure!(commitment != [0u8; 32], "beacon commitment must be non-zero");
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

    /// Submits a validator's reveal for `epoch`, verifying `Address::from_pubkey(pubkey) == sender`
    /// and exact preimage commitment binding. Automatically closes the commit window (`RevealOpen`)
    /// so no late commits can grind against published reveals!
    pub fn submit_reveal(
        &self,
        epoch: u64,
        sender: Address,
        pubkey: &[u8],
        secret: [u8; 32],
    ) -> Result<BeaconEpochRecord> {
        ensure!(
            Address::from_pubkey(pubkey) == sender,
            "beacon reveal pubkey does not derive sender address"
        );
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
        // Close commit phase permanently once any reveal is published (prevents offline grinding!).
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
        self.provider.commit_batch(batch)?;
        Ok(rec)
    }

    /// Finalizes `epoch`: derives fresh beacon if `reveals.len() >= min_reveals`, or marks
    /// `BeaconStatus::Stalled` (preserving `prev_beacon` and triggering safe `Unassessed` PoSt!).
    pub fn finalize_epoch(&self, epoch: u64, min_reveals: usize) -> Result<BeaconEpochRecord> {
        let mut rec = self.load_epoch(epoch)?;
        if matches!(rec.status, BeaconStatus::Finalized | BeaconStatus::Stalled) {
            return Ok(rec);
        }
        let mut summary = self.load_summary()?;
        ensure!(
            epoch == summary.latest_epoch.saturating_add(1),
            "beacon finalize epoch {epoch} must equal next epoch {}",
            summary.latest_epoch.saturating_add(1)
        );
        rec.prev_beacon = summary.latest_beacon;
        if rec.reveals.len() >= min_reveals {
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
        self.provider.commit_batch(batch)?;
        Ok(rec)
    }
}
