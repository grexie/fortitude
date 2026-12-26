//! FIP-115: General Shielded Contract Custody & Exclusive Reservation Buckets (`v0.7.0`, Protocol V11).
//!
//! Host-owned, tamper-proof custody accounting and exclusive `ReservedBucket` primitives completely
//! separate from Wasm contract `kv`/`slots` storage so bytecode can never forge balances or violate
//! conservation.

use anyhow::{bail, ensure, Result};
use fort_crypto::{sha3_256, Address};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Hard ceiling on `final_reclaim_height - acceptance_expiry` (~7 days at 300ms slots).
pub const MAX_EXTENSION_WINDOW: u64 = 2_016_000;
/// Maximum operations per atomic `rebalance-buckets-batch` invocation.
pub const MAX_REBALANCE_OPS: usize = 64;
/// Maximum simultaneous `Active | Draining` buckets per contract (anti-state-bloat cap).
pub const MAX_BUCKETS_PER_CONTRACT: u32 = 4_096;
/// Minimum initial balance when creating or recycling a bucket (`10^-6 FORT`, matching `FIP-101` dust floor).
pub const MIN_BUCKET_AMOUNT: u128 = 1_000_000_000_000;
/// Maximum authenticated ciphertext payload inside a caller-sealed `SealedNoteEnvelope`.
pub const MAX_SEALED_AEAD_BYTES: usize = 512;
/// Exact FIPS 203 ML-KEM-768 ciphertext byte length.
pub const ML_KEM_768_CT_BYTES: usize = 1_088;

/// Deterministic fuel weights for `solid:chain-ctx/custody@0.1.0` host operations (`FIP-115` §3.2).
pub const FUEL_CUSTODY_READ: u64 = 2_000;
pub const FUEL_CUSTODY_MUTATE: u64 = 5_000;
pub const FUEL_CUSTODY_RESIZE_RECYCLE: u64 = 10_000;
pub const FUEL_CUSTODY_RESERVE_NEW: u64 = 25_000;
pub const FUEL_CUSTODY_REBALANCE_BASE: u64 = 5_000;
pub const FUEL_CUSTODY_REBALANCE_PER_OP: u64 = 8_000;
pub const FUEL_CUSTODY_SEALED_PAYOUT: u64 = 15_000;
pub const FUEL_CUSTODY_PUSH_PAYOUT: u64 = 50_000;

/// Canonical `FIP-2930` access-list key for a contract's host custody record (`FIP-115` §3.3).
pub fn custody_state_key(contract: &Address) -> [u8; 32] {
    let mut buf = Vec::with_capacity(23 + 32);
    buf.extend_from_slice(b"fort:fip115:custody:v1:");
    buf.extend_from_slice(contract.as_bytes());
    sha3_256(&buf)
}

/// Canonical `FIP-2930` access-list key for a contract's `ReservedBucket` (`FIP-115` §3.3).
pub fn bucket_state_key(contract: &Address, bucket_id: &[u8; 32]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(22 + 64);
    buf.extend_from_slice(b"fort:fip115:bucket:v1:");
    buf.extend_from_slice(contract.as_bytes());
    buf.extend_from_slice(bucket_id);
    sha3_256(&buf)
}

/// Canonical host-reserved storage key (`Address::ZERO`, inaccessible to Wasm `solid:chain-state`)
/// storing the 32-byte authorized creator/copier tag for a newly deployed or cloned contract
/// awaiting its first `init(...)` call (`Protocol V12`). Cleared atomically once the creator's
/// first call succeeds.
pub fn pending_creator_init_key(contract: &Address) -> (Address, Vec<u8>) {
    let mut k = Vec::with_capacity(24 + 32);
    k.extend_from_slice(b"fort:sys:creator-init:v1:");
    k.extend_from_slice(contract.as_bytes());
    (Address::ZERO, k)
}

/// Returns `true` iff `addr` is one of the 4 immutable `FIP-101` mainnet vesting contract addresses,
/// which are strictly forbidden as `FIP-115` custody ingress or mutation targets (`FIP-115` §2.1).
pub fn is_fip101_vesting_contract(addr: &Address) -> bool {
    (0u8..4).any(|i| crate::treasury::vesting_contract_address(i) == *addr)
}

/// Host-owned per-contract aggregate custody accounting (`FIP-115` §2.2).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractCustodyState {
    /// Total native FORT held in custody by this contract (`free_balance + reserved_total`).
    pub custody_balance: u128,
    /// Exact sum of balances across all Active/Draining `ReservedBucket`s owned by this contract.
    pub reserved_total: u128,
    /// Exact count of non-Closed buckets (`<= MAX_BUCKETS_PER_CONTRACT`).
    pub active_bucket_count: u32,
}

impl ContractCustodyState {
    pub fn free_balance(&self) -> Result<u128> {
        self.custody_balance
            .checked_sub(self.reserved_total)
            .ok_or_else(|| anyhow::anyhow!("corrupt custody state: reserved_total > custody_balance"))
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.reserved_total <= self.custody_balance,
            "custody invariant violated: reserved_total ({}) > custody_balance ({})",
            self.reserved_total,
            self.custody_balance
        );
        ensure!(
            self.active_bucket_count <= MAX_BUCKETS_PER_CONTRACT,
            "custody active_bucket_count {} exceeds cap {}",
            self.active_bucket_count,
            MAX_BUCKETS_PER_CONTRACT
        );
        Ok(())
    }
}

/// Lifecycle state of a `FIP-115` `ReservedBucket`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum BucketState {
    Active = 0,
    Draining = 1,
    Closed = 2,
}

/// Host-owned exclusive balance-reservation bucket (`FIP-115` §2.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReservedBucket {
    pub bucket_id: [u8; 32],
    /// Monotonic recycling epoch (starts at 1; incremented on `recycle-bucket`).
    pub epoch: u64,
    /// 32-byte blinded party commitment for the bucket owner (never raw `spend_pk`/`viewing_ek`/`fort1`).
    pub owner_id: [u8; 32],
    /// 32-byte blinded party commitment for the exclusive beneficiary.
    pub beneficiary_id: [u8; 32],
    /// Remaining exclusively allocated native FORT.
    pub balance: u128,
    /// Subset of `balance` locked by active claims or open disputes (`<= balance`).
    pub encumbered_balance: u128,
    /// Consensus `block_height` after which bucket effectively transitions to `Draining`.
    pub acceptance_expiry: u64,
    /// Consensus `block_height >= acceptance_expiry` after which `expire-encumbrance` may clear claims.
    pub final_reclaim_height: u64,
    pub state: BucketState,
}

impl ReservedBucket {
    /// Returns the effective lifecycle state at consensus `block_height`.
    pub fn effective_state(&self, block_height: u64) -> BucketState {
        match self.state {
            BucketState::Closed => BucketState::Closed,
            BucketState::Draining => BucketState::Draining,
            BucketState::Active => {
                if block_height >= self.acceptance_expiry {
                    BucketState::Draining
                } else {
                    BucketState::Active
                }
            }
        }
    }

    pub fn unencumbered_balance(&self) -> Result<u128> {
        self.balance
            .checked_sub(self.encumbered_balance)
            .ok_or_else(|| anyhow::anyhow!("corrupt bucket: encumbered_balance > balance"))
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(self.epoch >= 1, "bucket epoch must be >= 1");
        ensure!(
            self.encumbered_balance <= self.balance,
            "bucket encumbered_balance ({}) > balance ({})",
            self.encumbered_balance,
            self.balance
        );
        ensure!(
            self.final_reclaim_height >= self.acceptance_expiry,
            "bucket final_reclaim_height ({}) < acceptance_expiry ({})",
            self.final_reclaim_height,
            self.acceptance_expiry
        );
        ensure!(
            self.final_reclaim_height
                <= self
                    .acceptance_expiry
                    .saturating_add(MAX_EXTENSION_WINDOW),
            "bucket final_reclaim_height exceeds MAX_EXTENSION_WINDOW"
        );
        if self.state == BucketState::Closed {
            ensure!(
                self.balance == 0 && self.encumbered_balance == 0,
                "closed bucket must have zero balance and zero encumbered_balance"
            );
        }
        Ok(())
    }
}

/// Single entry inside an atomic `rebalance-buckets-batch` call (`FIP-115` §3.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RebalanceOp {
    pub bucket_id: [u8; 32],
    pub is_expand: bool,
    pub delta: u128,
    pub new_acceptance_expiry: Option<u64>,
}

/// Deterministic cryptographic commitment over all `FIP-115` custody states and buckets.
/// Returns `None` when both maps are empty so V1–V10 historical `state_root` and `manifest_hash`
/// remain 100% bit-for-bit identical.
pub fn compute_custody_commitment(
    custody_states: &BTreeMap<Address, ContractCustodyState>,
    custody_buckets: &BTreeMap<(Address, [u8; 32]), ReservedBucket>,
) -> Option<[u8; 32]> {
    if custody_states.is_empty() && custody_buckets.is_empty() {
        return None;
    }
    let mut buf = Vec::with_capacity(
        32 + custody_states.len() * 68 + custody_buckets.len() * 168,
    );
    buf.extend_from_slice(b"fort:fip115:root:v1:");
    buf.extend_from_slice(&(custody_states.len() as u32).to_le_bytes());
    for (addr, cs) in custody_states {
        buf.extend_from_slice(addr.as_bytes());
        buf.extend_from_slice(&cs.custody_balance.to_le_bytes());
        buf.extend_from_slice(&cs.reserved_total.to_le_bytes());
        buf.extend_from_slice(&cs.active_bucket_count.to_le_bytes());
    }
    buf.extend_from_slice(&(custody_buckets.len() as u32).to_le_bytes());
    for ((addr, bid), b) in custody_buckets {
        buf.extend_from_slice(addr.as_bytes());
        buf.extend_from_slice(bid);
        buf.extend_from_slice(&b.epoch.to_le_bytes());
        buf.extend_from_slice(&b.owner_id);
        buf.extend_from_slice(&b.beneficiary_id);
        buf.extend_from_slice(&b.balance.to_le_bytes());
        buf.extend_from_slice(&b.encumbered_balance.to_le_bytes());
        buf.extend_from_slice(&b.acceptance_expiry.to_le_bytes());
        buf.extend_from_slice(&b.final_reclaim_height.to_le_bytes());
        buf.push(b.state as u8);
    }
    Some(sha3_256(&buf))
}

/// Folds `custody_root` into `base_state_root` when any `FIP-115` custody state exists.
/// Identity function when `custody_root.is_none()` (preserving V1–V10 roots verbatim).
pub fn fold_custody_into_state_root(
    base_state_root: [u8; 32],
    custody_root: Option<[u8; 32]>,
) -> [u8; 32] {
    match custody_root {
        None => base_state_root,
        Some(cr) => {
            let mut buf = Vec::with_capacity(22 + 64);
            buf.extend_from_slice(b"fort:state:v2:custody:");
            buf.extend_from_slice(&base_state_root);
            buf.extend_from_slice(&cr);
            sha3_256(&buf)
        }
    }
}

/// Validates global cross-record consistency between `custody_states` and `custody_buckets`
/// (used on portable snapshot import so tampered snapshots fail closed).
pub fn validate_custody_snapshot_invariants(
    custody_states: &BTreeMap<Address, ContractCustodyState>,
    custody_buckets: &BTreeMap<(Address, [u8; 32]), ReservedBucket>,
) -> Result<()> {
    let mut sum_by_contract: BTreeMap<Address, (u128, u32)> = BTreeMap::new();
    for ((addr, bid), b) in custody_buckets {
        if is_fip101_vesting_contract(addr) {
            bail!("FIP-101 vesting contract cannot hold FIP-115 buckets");
        }
        ensure!(
            &b.bucket_id == bid,
            "snapshot bucket_id key mismatch for {}",
            addr.to_bech32m()
        );
        b.validate()?;
        let entry = sum_by_contract.entry(*addr).or_insert((0, 0));
        if b.state != BucketState::Closed {
            entry.0 = entry
                .0
                .checked_add(b.balance)
                .ok_or_else(|| anyhow::anyhow!("bucket balance sum overflow"))?;
            entry.1 = entry
                .1
                .checked_add(1)
                .ok_or_else(|| anyhow::anyhow!("active_bucket_count overflow"))?;
        }
    }
    for (addr, cs) in custody_states {
        if is_fip101_vesting_contract(addr) {
            bail!("FIP-101 vesting contract cannot hold FIP-115 custody state");
        }
        cs.validate()?;
        let (expected_reserved, expected_active) =
            sum_by_contract.get(addr).copied().unwrap_or((0, 0));
        ensure!(
            cs.reserved_total == expected_reserved,
            "snapshot reserved_total mismatch for {}: {} != {}",
            addr.to_bech32m(),
            cs.reserved_total,
            expected_reserved
        );
        ensure!(
            cs.active_bucket_count == expected_active,
            "snapshot active_bucket_count mismatch for {}: {} != {}",
            addr.to_bech32m(),
            cs.active_bucket_count,
            expected_active
        );
    }
    for addr in sum_by_contract.keys() {
        ensure!(
            custody_states.contains_key(addr),
            "snapshot bucket references missing ContractCustodyState for {}",
            addr.to_bech32m()
        );
    }
    Ok(())
}
