//! Protocol V13 (`v0.8.0`) `FIP-109` 100-Seat Storage-Weighted BFT Committee Selection.
//!
//! Deterministic epoch committee derivation from verified `PoRep` / `PoSt` active sector counts:
//! - Up to `MAX_COMMITTEE_SEATS = 100` active seats, sorted deterministically by `validator` address.
//! - `1×` uniform base weight per verified active sector (both `RC` and `AC`).
//! - Iterative **10% single-operator weight cap** (`MAX_OPERATOR_WEIGHT_BPS = 1_000` / `10_000`)
//!   computed via exact integer fixed-point iteration whenever `>= MIN_OPERATORS_FOR_WEIGHTED_CAP` (`10`)
//!   distinct operators are active!
//! - **`< 10` seat freeze rule**: when fewer than `10` distinct eligible operators hold verified
//!   storage, falls back safely to the frozen bootstrap validator committee (equal weight `1` per seat)
//!   so small testnets/bootstrap clusters never drop below BFT safety thresholds!
//! - **Epoch churn cap**: `MAX_CHURN_SEATS = max(1, floor(prev.len() / 10))` seats replaced per epoch
//!   handover (preventing abrupt eclipse takeovers across a single epoch boundary).
//! - Weighted deterministic proposer selection proportional to seat `weight` (`weighted_deterministic_proposer`).

use fort_crypto::{sha3_256, Address};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Hard maximum active BFT committee size (`FIP-109`).
pub const MAX_COMMITTEE_SEATS: usize = 100;
/// Minimum distinct operators required to activate storage-weighted 10% cap selection (`FIP-109` freeze rule).
pub const MIN_OPERATORS_FOR_WEIGHTED_CAP: usize = 10;
/// Single-operator maximum weight share in basis points (`10% = 1,000 / 10,000`).
pub const MAX_OPERATOR_WEIGHT_BPS: u128 = 1_000;
pub const COMMITTEE_BPS_DENOM: u128 = 10_000;
/// Mainnet `FIP-109` hand-over capacity floor (`320` × 32 GiB sectors = 10 TiB total verified storage, `CONSENSUS-003`).
pub const MAINNET_MIN_HANDOVER_TOTAL_SECTORS: u64 = 320;
/// Mainnet `FIP-109` 24-epoch rolling warm-up window before sectors count toward committee hand-over (`CONSENSUS-003`).
pub const MAINNET_MIN_HANDOVER_WARMUP_EPOCHS: u64 = 24;
/// Testnet `FIP-109` hand-over capacity floor (`32` × 32 GiB sectors = 1 TiB, `CONSENSUS-003`).
pub const TESTNET_MIN_HANDOVER_TOTAL_SECTORS: u64 = 32;
/// Testnet `FIP-109` warm-up window (`2` epochs, `CONSENSUS-003`).
pub const TESTNET_MIN_HANDOVER_WARMUP_EPOCHS: u64 = 2;

/// Consensus-enforced `FIP-109` bootstrap-to-weighted committee hand-over safeguards (`CONSENSUS-003`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommitteeHandoverPolicy {
    /// Minimum aggregate verified active sectors across eligible candidates before leaving bootstrap.
    pub min_total_sectors: u64,
    /// Minimum settled epochs a sector must have been continuously active (`epoch - activated_epoch >= warmup`).
    pub min_sector_warmup_epochs: u64,
    /// Earliest settled epoch permitted to activate weighted committee hand-over.
    pub min_handover_epoch: u64,
}

impl CommitteeHandoverPolicy {
    /// Permissive policy for isolated unit tests & synthetic devnets (`min_total_sectors = 10`, 0 warm-up).
    pub const fn permissive() -> Self {
        Self {
            min_total_sectors: MIN_OPERATORS_FOR_WEIGHTED_CAP as u64,
            min_sector_warmup_epochs: 0,
            min_handover_epoch: 0,
        }
    }

    /// Canonical network policy (`4134` Mainnet: 10 TiB floor + 24-epoch warm-up; `4314` Testnet: 1 TiB + 2 epochs).
    pub const fn for_chain(chain_id: u64) -> Self {
        match chain_id {
            fort_state::treasury::MAINNET_CHAIN_ID => Self {
                min_total_sectors: MAINNET_MIN_HANDOVER_TOTAL_SECTORS,
                min_sector_warmup_epochs: MAINNET_MIN_HANDOVER_WARMUP_EPOCHS,
                min_handover_epoch: MAINNET_MIN_HANDOVER_WARMUP_EPOCHS,
            },
            crate::FINAL_TESTNET_CHAIN_ID => Self {
                min_total_sectors: TESTNET_MIN_HANDOVER_TOTAL_SECTORS,
                min_sector_warmup_epochs: TESTNET_MIN_HANDOVER_WARMUP_EPOCHS,
                min_handover_epoch: TESTNET_MIN_HANDOVER_WARMUP_EPOCHS,
            },
            _ => Self::permissive(),
        }
    }
}

/// One active seat in the V13 storage-weighted BFT committee.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WeightedSeat {
    pub validator: Address,
    #[serde(with = "fort_crypto::hex_serde::bytes32")]
    pub operator_id: [u8; 32],
    /// Strictly positive integer voting weight (`>= 1`).
    pub weight: u64,
}

/// Raw storage-backed validator candidate entering epoch committee selection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageCandidate {
    pub validator: Address,
    pub operator_id: [u8; 32],
    pub verified_active_sectors: u64,
    pub equivocated: bool,
}

/// Output of deterministic `FIP-109` epoch committee selection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectedCommittee {
    pub epoch: u64,
    pub seats: Vec<WeightedSeat>,
    pub total_weight: u128,
    #[serde(with = "fort_crypto::hex_serde::bytes32")]
    pub committee_root: [u8; 32],
    /// True when `< 10` distinct eligible operators, storage floor, or churn-loss freeze
    /// kept the prior/bootstrap committee frozen for this epoch.
    pub frozen_fallback: bool,
    /// True ONLY when this committee is still the pre-handover bootstrap committee (`CONSENSUS-003`).
    /// Post-handover frozen epochs set `frozen_fallback = true, is_bootstrap_committee = false`
    /// so weighted leader selection, QC/TC, `committee_root`, and `MAX_CHURN_SEATS` remain intact!
    #[serde(default)]
    pub is_bootstrap_committee: bool,
    pub churn_replaced: usize,
}

/// Canonical SHA3-256 commitment over a sorted V13 weighted committee.
pub fn compute_weighted_committee_root(seats: &[WeightedSeat]) -> [u8; 32] {
    let mut sorted: Vec<&WeightedSeat> = seats.iter().collect();
    sorted.sort_by_key(|s| s.validator);
    let mut buf = Vec::with_capacity(32 + sorted.len() * 72);
    buf.extend_from_slice(b"fort:bft:wcomm:v2:");
    buf.extend_from_slice(&(sorted.len() as u32).to_le_bytes());
    for s in sorted {
        buf.extend_from_slice(s.validator.as_bytes());
        buf.extend_from_slice(&s.operator_id);
        buf.extend_from_slice(&s.weight.to_le_bytes());
    }
    sha3_256(&buf)
}

/// Exact integer `> 2/3` weighted supermajority check (`signed_weight * 3 > total_weight * 2`).
#[inline]
pub fn has_weighted_supermajority(signed_weight: u128, total_weight: u128) -> bool {
    if total_weight == 0 {
        return false;
    }
    signed_weight.saturating_mul(3) > total_weight.saturating_mul(2)
}

/// Exact integer `> 1/3` weighted `f + 1` threshold check (`signed_weight * 3 > total_weight`)
/// for weighted BFT round catch-up (`CONSENSUS-001`).
#[inline]
pub fn has_weighted_one_third_plus_one(signed_weight: u128, total_weight: u128) -> bool {
    if total_weight == 0 {
        return false;
    }
    signed_weight.saturating_mul(3) > total_weight
}

impl SelectedCommittee {
    /// Converts to durable `fort_state::PersistedCommitteeSnapshot` for `ChainMetaExt` persistence
    /// across epochs, restarts, and snapshots (`CONSENSUS-001`, `CONSENSUS-009`).
    pub fn to_persisted_snapshot(&self) -> fort_state::PersistedCommitteeSnapshot {
        fort_state::PersistedCommitteeSnapshot {
            epoch: self.epoch,
            total_weight: self.total_weight.min(u64::MAX as u128) as u64,
            frozen_fallback: self.frozen_fallback,
            is_bootstrap_committee: self.is_bootstrap_committee,
            seats: self
                .seats
                .iter()
                .map(|s| fort_state::PersistedCommitteeSeat {
                    validator: s.validator,
                    operator_id: Address(s.operator_id),
                    weight: s.weight,
                })
                .collect(),
        }
    }

    /// Reconstructs `Vec<WeightedSeat>` from a persisted `ChainMetaExt` snapshot.
    pub fn seats_from_persisted(snap: &fort_state::PersistedCommitteeSnapshot) -> Vec<WeightedSeat> {
        snap.seats
            .iter()
            .map(|s| WeightedSeat {
                validator: s.validator,
                operator_id: s.operator_id.0,
                weight: s.weight,
            })
            .collect()
    }
}

/// Deterministic weighted round-robin proposer selection proportional to `seat.weight`.
/// Seats are canonically sorted by `validator` address; selects the seat containing slot
/// `(height * 31 + round as u64) % total_weight` (using `u128` modular arithmetic).
pub fn weighted_deterministic_proposer(
    seats: &[WeightedSeat],
    height: u64,
    round: u32,
) -> Option<Address> {
    if seats.is_empty() {
        return None;
    }
    let mut sorted: Vec<&WeightedSeat> = seats.iter().filter(|s| s.weight > 0).collect();
    if sorted.is_empty() {
        return None;
    }
    sorted.sort_by_key(|s| s.validator);
    let total_weight: u128 = sorted.iter().map(|s| u128::from(s.weight)).sum();
    if total_weight == 0 {
        return None;
    }
    let slot_hash = {
        let mut b = Vec::with_capacity(28);
        b.extend_from_slice(b"fort:bft:wprop:v2:");
        b.extend_from_slice(&height.to_le_bytes());
        b.extend_from_slice(&round.to_le_bytes());
        sha3_256(&b)
    };
    let mut lo = [0u8; 16];
    lo.copy_from_slice(&slot_hash[..16]);
    let target = u128::from_le_bytes(lo) % total_weight;
    let mut acc = 0u128;
    for s in &sorted {
        acc += u128::from(s.weight);
        if target < acc {
            return Some(s.validator);
        }
    }
    sorted.last().map(|s| s.validator)
}

/// Applies the `FIP-109` exact water-filling + fixed-point 10% single-operator weight cap
/// across `seats` in exact integer arithmetic (`CONSENSUS-001`, `CONSENSUS-009`).
///
/// Guarantees that for ANY sector disparity (even `1,000,000 : 1` or multi-seat skew) when
/// `>= 10` distinct operators are present in `seats`, EVERY operator's combined post-cap weight
/// strictly satisfies `op_weight * 10 <= total_weight` (<= 10%), while every active seat retains
/// weight `>= 1`.
fn apply_ten_percent_operator_cap(seats: &mut [WeightedSeat]) {
    if seats.is_empty() {
        return;
    }
    // `CONSENSUS-001` / `CONSENSUS-009`: Perform scaling + water-filling in exact `u128` fixed-point
    // (`SCALE = 1_000_000`) BEFORE downscaling into `u64` so a `u64::MAX` outlier NEVER collapses
    // `scale` to `1` and breaks multi-seat headroom or the `<= 10%` single-operator cap!
    const FIXED_SCALE: u128 = 1_000_000;
    let mut work_w: Vec<u128> = seats
        .iter()
        .map(|s| u128::from(s.weight).saturating_mul(FIXED_SCALE).max(1))
        .collect();
    let distinct_ops: std::collections::BTreeSet<[u8; 32]> =
        seats.iter().map(|s| s.operator_id).collect();
    let m = distinct_ops.len();
    if m < MIN_OPERATORS_FOR_WEIGHTED_CAP {
        // Still normalize safely into `u64` headroom (`sum <= u64::MAX`).
        let max_w = work_w.iter().copied().max().unwrap_or(1);
        let safe_max_seat = (u64::MAX as u128) / (seats.len().max(1) as u128).saturating_mul(16);
        let div = if max_w > safe_max_seat {
            max_w.div_ceil(safe_max_seat.max(1))
        } else {
            1
        };
        for (s, w) in seats.iter_mut().zip(work_w.into_iter()) {
            s.weight = (w / div).max(1).min(u64::MAX as u128) as u64;
        }
        return;
    }

    // Iterate exact `u128` water-filling until EVERY operator satisfies `op_weight * 10 <= total_weight`.
    for _iter in 0..32 {
        let mut cur_ops: BTreeMap<[u8; 32], u128> = BTreeMap::new();
        let mut total_w: u128 = 0;
        for (s, &w) in seats.iter().zip(work_w.iter()) {
            *cur_ops.entry(s.operator_id).or_insert(0) += w;
            total_w = total_w.saturating_add(w);
        }
        let max_w = cur_ops.values().copied().max().unwrap_or(0);
        if max_w.saturating_mul(COMMITTEE_BPS_DENOM)
            <= total_w.saturating_mul(MAX_OPERATOR_WEIGHT_BPS)
        {
            break;
        }

        let mut ops_sorted: Vec<([u8; 32], u128)> = cur_ops.into_iter().collect();
        ops_sorted.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));

        let mut prefix_sum: u128 = 0;
        let mut cap_threshold: Option<u128> = None;
        for uncapped_count in 1..=m {
            prefix_sum = prefix_sum.saturating_add(ops_sorted[uncapped_count - 1].1);
            let capped_count = m - uncapped_count;
            if capped_count == 0 {
                break;
            }
            if capped_count >= 10 {
                continue;
            }
            let denom = (10 - capped_count) as u128;
            let cand_cap = (prefix_sum / denom).max(1);
            let highest_uncapped = ops_sorted[uncapped_count - 1].1;
            let lowest_capped = ops_sorted[uncapped_count].1;
            if highest_uncapped <= cand_cap && cand_cap <= lowest_capped {
                cap_threshold = Some(cand_cap);
                break;
            }
        }
        let final_cap = cap_threshold.unwrap_or_else(|| ops_sorted[0].1.max(1));

        for (op_id, op_sum) in ops_sorted {
            if op_sum <= final_cap {
                continue;
            }
            let op_seat_indices: Vec<usize> = seats
                .iter()
                .enumerate()
                .filter_map(|(i, s)| if s.operator_id == op_id { Some(i) } else { None })
                .collect();
            let seat_count = op_seat_indices.len() as u128;
            let target_sum = final_cap.max(seat_count);
            let mut allocated = 0u128;
            for (k, &idx) in op_seat_indices.iter().enumerate() {
                let remaining_seats = (op_seat_indices.len() - k - 1) as u128;
                let max_for_this = target_sum
                    .saturating_sub(allocated)
                    .saturating_sub(remaining_seats)
                    .max(1);
                let old_w = work_w[idx];
                // Overflow-safe exact proportional division using checked_mul fallback
                let prop = old_w
                    .checked_mul(target_sum)
                    .map(|num| num / op_sum)
                    .unwrap_or_else(|| {
                        let q = old_w / op_sum;
                        let r = old_w % op_sum;
                        q.saturating_mul(target_sum)
                            .saturating_add(r.saturating_mul(target_sum) / op_sum)
                    })
                    .max(1);
                let new_w = prop.min(max_for_this).max(1);
                work_w[idx] = new_w;
                allocated = allocated.saturating_add(new_w);
            }
        }
    }

    // Downscale post-cap `u128` weights uniformly ONLY if needed to fit safely inside `u64`
    // (preserving `total_weight <= u64::MAX` in `PersistedCommitteeSnapshot` with wide headroom).
    let max_post = work_w.iter().copied().max().unwrap_or(1);
    let safe_max_seat = (u64::MAX as u128) / (seats.len().max(1) as u128).saturating_mul(16);
    let div = if max_post > safe_max_seat {
        max_post.div_ceil(safe_max_seat.max(1))
    } else {
        1
    };
    for (s, w) in seats.iter_mut().zip(work_w.into_iter()) {
        s.weight = (w / div).max(1).min(u64::MAX as u128) as u64;
    }

    // Final exact integer trim pass in `u64`: if rounding left any operator 1..N units above
    // `floor(total / 10)`, shave excess down to strict `op_weight * 10 <= total_weight`.
    for _ in 0..64 {
        let mut cur_ops: BTreeMap<[u8; 32], Vec<usize>> = BTreeMap::new();
        let mut total_w: u128 = 0;
        for (i, s) in seats.iter().enumerate() {
            cur_ops.entry(s.operator_id).or_default().push(i);
            total_w = total_w.saturating_add(u128::from(s.weight));
        }
        let max_allowed = total_w / 10;
        let mut changed = false;
        for idxs in cur_ops.values() {
            let op_sum: u128 = idxs.iter().map(|&i| u128::from(seats[i].weight)).sum();
            if op_sum.saturating_mul(10) > total_w {
                let mut excess = op_sum.saturating_sub(max_allowed).max(1);
                let mut sorted_idxs = idxs.clone();
                sorted_idxs.sort_by(|&a, &b| seats[b].weight.cmp(&seats[a].weight));
                for idx in sorted_idxs {
                    if excess == 0 {
                        break;
                    }
                    let reducible = u128::from(seats[idx].weight).saturating_sub(1);
                    if reducible > 0 {
                        let take = reducible.min(excess);
                        seats[idx].weight -= take as u64;
                        excess -= take;
                        changed = true;
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }
}

/// Deterministic `FIP-109` 100-seat storage-weighted BFT committee selection for `epoch`.
///
/// - Filters out equivocated validators and zero-sector candidates.
/// - Applies `< 10` distinct-operator freeze rule (retaining `prev_committee` or `bootstrap_fallback`).
/// - Ranks eligible candidates by `(verified_active_sectors DESC, validator ASC)` up to `MAX_COMMITTEE_SEATS = 100`.
/// - Enforces epoch churn limit `MAX_CHURN_SEATS = max(1, floor(prev_committee.len() / 10))` when
///   transitioning from an existing non-empty weighted committee.
/// - Enforces iterative 10% single-operator weight cap via exact integer fixed-point arithmetic.
pub fn select_weighted_committee(
    epoch: u64,
    candidates: &[StorageCandidate],
    prev_committee: &[WeightedSeat],
    bootstrap_fallback: &[Address],
) -> SelectedCommittee {
    select_weighted_committee_with_policy(
        epoch,
        candidates,
        prev_committee,
        bootstrap_fallback,
        CommitteeHandoverPolicy::permissive(),
    )
}

/// Deterministic `FIP-109` 100-seat storage-weighted BFT committee selection enforcing explicit
/// bootstrap hand-over capacity floor, warm-up window, and incumbent-loss freeze safeguards (`CONSENSUS-003`).
pub fn select_weighted_committee_with_policy(
    epoch: u64,
    candidates: &[StorageCandidate],
    prev_committee: &[WeightedSeat],
    bootstrap_fallback: &[Address],
    policy: CommitteeHandoverPolicy,
) -> SelectedCommittee {
    let mut eligible: Vec<&StorageCandidate> = candidates
        .iter()
        .filter(|c| !c.equivocated && c.verified_active_sectors > 0)
        .collect();

    let make_frozen_fallback = || -> SelectedCommittee {
        let equiv_set: BTreeSet<Address> = candidates
            .iter()
            .filter(|c| c.equivocated)
            .map(|c| c.validator)
            .collect();
        let (frozen, is_bootstrap) = if !prev_committee.is_empty() {
            let kept: Vec<WeightedSeat> = prev_committee
                .iter()
                .filter(|s| !equiv_set.contains(&s.validator))
                .cloned()
                .collect();
            if !kept.is_empty() {
                (kept, false)
            } else {
                (
                    bootstrap_fallback
                        .iter()
                        .filter(|a| !equiv_set.contains(a))
                        .map(|&validator| WeightedSeat {
                            validator,
                            operator_id: sha3_256(validator.as_bytes()),
                            weight: 1,
                        })
                        .collect(),
                    true,
                )
            }
        } else {
            (
                bootstrap_fallback
                    .iter()
                    .filter(|a| !equiv_set.contains(a))
                    .map(|&validator| WeightedSeat {
                        validator,
                        operator_id: sha3_256(validator.as_bytes()),
                        weight: 1,
                    })
                    .collect(),
                true,
            )
        };
        let mut frozen = frozen;
        frozen.sort_by_key(|s| s.validator);
        frozen.dedup_by_key(|s| s.validator);
        let total_weight: u128 = frozen.iter().map(|s| u128::from(s.weight)).sum();
        let committee_root = compute_weighted_committee_root(&frozen);
        SelectedCommittee {
            epoch,
            seats: frozen,
            total_weight,
            committee_root,
            frozen_fallback: true,
            is_bootstrap_committee: is_bootstrap,
            churn_replaced: 0,
        }
    };

    // `CONSENSUS-003`: Enforce hand-over epoch warm-up and aggregate network storage floor before
    // transitioning off the bootstrap set (or sustaining weighted selection).
    if prev_committee.is_empty() && epoch < policy.min_handover_epoch {
        return make_frozen_fallback();
    }
    let total_eligible_sectors: u128 = eligible
        .iter()
        .map(|c| u128::from(c.verified_active_sectors))
        .sum();
    if total_eligible_sectors < u128::from(policy.min_total_sectors) {
        return make_frozen_fallback();
    }

    let distinct_ops: BTreeSet<[u8; 32]> = eligible.iter().map(|c| c.operator_id).collect();
    if distinct_ops.len() < MIN_OPERATORS_FOR_WEIGHTED_CAP {
        return make_frozen_fallback();
    }

    // Rank candidates deterministically: highest verified storage first, then lexicographical validator address.
    eligible.sort_by(|a, b| {
        b.verified_active_sectors
            .cmp(&a.verified_active_sectors)
            .then_with(|| a.validator.cmp(&b.validator))
    });
    // Deduplicate by validator address
    let mut seen_vals = BTreeSet::new();
    eligible.retain(|c| seen_vals.insert(c.validator));

    let desired_top: Vec<&StorageCandidate> = eligible.into_iter().take(MAX_COMMITTEE_SEATS).collect();
    let mut churn_replaced = 0usize;

    let mut chosen: Vec<WeightedSeat> = if prev_committee.is_empty() {
        desired_top
            .iter()
            .map(|c| WeightedSeat {
                validator: c.validator,
                operator_id: c.operator_id,
                weight: c.verified_active_sectors,
            })
            .collect()
    } else {
        // Apply epoch churn cap: `MAX_CHURN_SEATS = max(1, floor(prev.len() / 10))` new entrants per epoch.
        let max_churn = (prev_committee.len() / 10).max(1);
        let prev_set: BTreeSet<Address> = prev_committee.iter().map(|s| s.validator).collect();
        let cand_by_addr: BTreeMap<Address, &StorageCandidate> =
            desired_top.iter().map(|&c| (c.validator, c)).collect();
        let all_eligible_by_addr: BTreeMap<Address, &StorageCandidate> = candidates
            .iter()
            .filter(|c| !c.equivocated && c.verified_active_sectors > 0)
            .map(|c| (c.validator, c))
            .collect();

        // Keep incumbents that are still eligible (and still in desired_top first)
        let mut next_seats: Vec<WeightedSeat> = Vec::with_capacity(MAX_COMMITTEE_SEATS);
        let mut added_addrs: BTreeSet<Address> = BTreeSet::new();

        // 1. Incumbents who remain in desired_top
        for c in &desired_top {
            if prev_set.contains(&c.validator) && added_addrs.insert(c.validator) {
                next_seats.push(WeightedSeat {
                    validator: c.validator,
                    operator_id: c.operator_id,
                    weight: c.verified_active_sectors,
                });
            }
        }
        // 2. Admit up to `max_churn` new entrants from desired_top
        for c in &desired_top {
            if next_seats.len() >= MAX_COMMITTEE_SEATS {
                break;
            }
            if !prev_set.contains(&c.validator) && churn_replaced < max_churn {
                if added_addrs.insert(c.validator) {
                    next_seats.push(WeightedSeat {
                        validator: c.validator,
                        operator_id: c.operator_id,
                        weight: c.verified_active_sectors,
                    });
                    churn_replaced += 1;
                }
            }
        }
        // 3. Retain remaining eligible incumbents if seats remain (protected by churn cap!)
        let mut remaining_incumbents: Vec<&StorageCandidate> = prev_committee
            .iter()
            .filter_map(|s| {
                if added_addrs.contains(&s.validator) || cand_by_addr.contains_key(&s.validator) {
                    None
                } else {
                    all_eligible_by_addr.get(&s.validator).copied()
                }
            })
            .collect();
        remaining_incumbents.sort_by(|a, b| {
            b.verified_active_sectors
                .cmp(&a.verified_active_sectors)
                .then_with(|| a.validator.cmp(&b.validator))
        });
        for inc in remaining_incumbents {
            if next_seats.len() >= MAX_COMMITTEE_SEATS {
                break;
            }
            if added_addrs.insert(inc.validator) {
                next_seats.push(WeightedSeat {
                    validator: inc.validator,
                    operator_id: inc.operator_id,
                    weight: inc.verified_active_sectors,
                });
            }
        }
        // `CONSENSUS-002` & `CONSENSUS-003`: Instead of permanently freezing the entire committee
        // whenever `> max_churn` incumbents retire to `0` active sectors, gradually drain retired
        // non-equivocated `0`-sector incumbents at up to `max_churn` seats per epoch!
        // Retain at least `non_equiv_prev.len() - max_churn` incumbents (sorted by active weight
        // first, then prior seat weight DESC, validator ASC) so churn NEVER exceeds `max_churn`
        // in any single epoch AND retired `0`-sector incumbents drain cleanly in
        // `ceil(retired / max_churn)` epochs!
        let equiv_set: BTreeSet<Address> = candidates
            .iter()
            .filter(|c| c.equivocated)
            .map(|c| c.validator)
            .collect();
        let non_equiv_prev: Vec<&WeightedSeat> = prev_committee
            .iter()
            .filter(|s| !equiv_set.contains(&s.validator))
            .collect();
        let min_retained = non_equiv_prev.len().saturating_sub(max_churn);
        let mut retained_incumbents = next_seats
            .iter()
            .filter(|s| prev_set.contains(&s.validator))
            .count();
        if retained_incumbents < min_retained {
            let mut retired_incumbents: Vec<&WeightedSeat> = non_equiv_prev
                .iter()
                .copied()
                .filter(|s| !added_addrs.contains(&s.validator))
                .collect();
            // Deterministically retain highest prior-weight retired incumbents first (evicting the
            // lowest-weight `max_churn` retired seats this epoch and draining the rest on subsequent epochs).
            retired_incumbents.sort_by(|a, b| {
                b.weight
                    .cmp(&a.weight)
                    .then_with(|| a.validator.cmp(&b.validator))
            });
            let needed = min_retained.saturating_sub(retained_incumbents);
            for ret in retired_incumbents.into_iter().take(needed) {
                if next_seats.len() >= MAX_COMMITTEE_SEATS {
                    // Trim the last newly admitted entrant to keep `next_seats.len() <= MAX_COMMITTEE_SEATS`
                    // while strictly upholding the incumbent retention floor.
                    if let Some(pos) = next_seats
                        .iter()
                        .rposition(|s| !prev_set.contains(&s.validator))
                    {
                        let removed = next_seats.remove(pos);
                        added_addrs.remove(&removed.validator);
                        churn_replaced = churn_replaced.saturating_sub(1);
                    } else {
                        break;
                    }
                }
                if added_addrs.insert(ret.validator) {
                    next_seats.push(WeightedSeat {
                        validator: ret.validator,
                        operator_id: ret.operator_id,
                        weight: 1, // Minimal draining weight until retired seat exits on subsequent epoch
                    });
                    retained_incumbents += 1;
                }
            }
        }
        if retained_incumbents < min_retained {
            return make_frozen_fallback();
        }
        next_seats
    };

    // `[AUD-COMM-01]` Re-verify `>= 10` distinct operators AFTER `take(MAX_COMMITTEE_SEATS)` & churn capping
    // so a single operator registering 100 Sybil keys with high sector counts can NEVER push honest operators
    // out of the top 100 and bypass the 10% cap!
    let chosen_distinct_ops: BTreeSet<[u8; 32]> = chosen.iter().map(|s| s.operator_id).collect();
    if chosen_distinct_ops.len() < MIN_OPERATORS_FOR_WEIGHTED_CAP {
        return make_frozen_fallback();
    }

    apply_ten_percent_operator_cap(&mut chosen);
    chosen.sort_by_key(|s| s.validator);
    let total_weight: u128 = chosen.iter().map(|s| u128::from(s.weight)).sum();
    let committee_root = compute_weighted_committee_root(&chosen);

    SelectedCommittee {
        epoch,
        seats: chosen,
        total_weight,
        committee_root,
        frozen_fallback: false,
        is_bootstrap_committee: false,
        churn_replaced,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_addr(seed: u8, idx: u16) -> Address {
        let mut b = [0u8; 32];
        b[0] = seed;
        b[1..3].copy_from_slice(&idx.to_le_bytes());
        Address(sha3_256(&b))
    }

    #[test]
    fn consensus_003_post_handover_frozen_epoch_preserves_weighted_committee_and_enforces_churn() {
        let bootstrap: Vec<Address> = (0..4).map(|i| mk_addr(1, i)).collect();
        // Epoch 1: 100 weighted incumbent seats across 100 distinct operators (10 sectors each).
        let incumbents: Vec<StorageCandidate> = (0..100)
            .map(|i| {
                let v = mk_addr(2, i);
                StorageCandidate {
                    validator: v,
                    operator_id: sha3_256(v.as_bytes()),
                    verified_active_sectors: 10,
                    equivocated: false,
                }
            })
            .collect();
        let ep1 = select_weighted_committee_with_policy(
            1,
            &incumbents,
            &[],
            &bootstrap,
            CommitteeHandoverPolicy::permissive(),
        );
        assert!(!ep1.frozen_fallback);
        assert!(!ep1.is_bootstrap_committee);
        assert_eq!(ep1.seats.len(), 100);
        let ep1_persisted = ep1.to_persisted_snapshot();
        assert!(!ep1_persisted.is_bootstrap_committee);

        // Epoch 2 (settlement at end of E): 11 of 100 incumbents drop to 0 sectors (> max_churn = 10),
        // while 100 challengers with 50 sectors each are ready.
        let mut ep2_cands = Vec::new();
        for (i, c) in incumbents.iter().enumerate() {
            ep2_cands.push(StorageCandidate {
                validator: c.validator,
                operator_id: c.operator_id,
                verified_active_sectors: if i < 11 { 0 } else { 10 },
                equivocated: false,
            });
        }
        let challengers: Vec<StorageCandidate> = (0..100)
            .map(|i| {
                let v = mk_addr(3, i);
                StorageCandidate {
                    validator: v,
                    operator_id: sha3_256(v.as_bytes()),
                    verified_active_sectors: 50,
                    equivocated: false,
                }
            })
            .collect();
        ep2_cands.extend(challengers.clone());

        let ep2 = select_weighted_committee_with_policy(
            2,
            &ep2_cands,
            &SelectedCommittee::seats_from_persisted(&ep1_persisted),
            &bootstrap,
            CommitteeHandoverPolicy::permissive(),
        );
        // `CONSENSUS-002`: Instead of permanently freezing, Epoch 2 gradually drains up to
        // `max_churn = 10` retired 0-sector incumbents (retaining 90 incumbents >= prev - max_churn
        // and admitting 10 active challengers), keeping `frozen_fallback == false`!
        assert!(!ep2.frozen_fallback);
        assert!(!ep2.is_bootstrap_committee);
        assert_eq!(ep2.seats.len(), 100);
        assert_eq!(ep2.churn_replaced, 10);
        let ep2_persisted = ep2.to_persisted_snapshot();
        assert!(!ep2_persisted.is_bootstrap_committee);

        // Epoch 3 (E+2): incumbents recover sectors; prev_seats MUST come from ep2 (NOT empty!),
        // strictly capping challenger admission at churn_replaced <= 10!
        let mut ep3_cands = incumbents.clone();
        ep3_cands.extend(challengers);
        let prev_for_ep3 = if !ep2_persisted.is_bootstrap_committee {
            SelectedCommittee::seats_from_persisted(&ep2_persisted)
        } else {
            Vec::new()
        };
        let ep3 = select_weighted_committee_with_policy(
            3,
            &ep3_cands,
            &prev_for_ep3,
            &bootstrap,
            CommitteeHandoverPolicy::permissive(),
        );
        assert!(!ep3.frozen_fallback);
        assert!(!ep3.is_bootstrap_committee);
        assert!(
            ep3.churn_replaced <= 10,
            "CONSENSUS-003: churn_replaced {} exceeded 10% cap after gradual drain epoch",
            ep3.churn_replaced
        );
        assert_eq!(ep3.churn_replaced, 10);
    }

    #[test]
    fn consensus_002_gradual_drain_retired_zero_sector_incumbents_across_epochs() {
        let bootstrap: Vec<Address> = (0..4).map(|i| mk_addr(1, i)).collect();
        // 20 incumbents across 20 distinct operators (max_churn = 20 / 10 = 2).
        let incumbents: Vec<StorageCandidate> = (0..20)
            .map(|i| {
                let v = mk_addr(10, i);
                StorageCandidate {
                    validator: v,
                    operator_id: sha3_256(v.as_bytes()),
                    verified_active_sectors: 20,
                    equivocated: false,
                }
            })
            .collect();
        let challengers: Vec<StorageCandidate> = (0..10)
            .map(|i| {
                let v = mk_addr(11, i);
                StorageCandidate {
                    validator: v,
                    operator_id: sha3_256(v.as_bytes()),
                    verified_active_sectors: 40,
                    equivocated: false,
                }
            })
            .collect();

        let ep1 = select_weighted_committee_with_policy(
            1,
            &incumbents,
            &[],
            &bootstrap,
            CommitteeHandoverPolicy::permissive(),
        );
        assert_eq!(ep1.seats.len(), 20);
        assert!(!ep1.frozen_fallback);

        // Permanently retire 5 incumbents (max_churn + 3 = 5) to 0 sectors!
        let retired_set: BTreeSet<Address> = incumbents.iter().take(5).map(|c| c.validator).collect();
        let mut cands: Vec<StorageCandidate> = incumbents
            .iter()
            .map(|c| StorageCandidate {
                validator: c.validator,
                operator_id: c.operator_id,
                verified_active_sectors: if retired_set.contains(&c.validator) {
                    0
                } else {
                    c.verified_active_sectors
                },
                equivocated: false,
            })
            .collect();
        cands.extend(challengers.clone());

        // Epoch 2: drains 2 retired seats (3 remain temporarily at weight 1), admits 2 challengers.
        let ep2 = select_weighted_committee_with_policy(
            2,
            &cands,
            &ep1.seats,
            &bootstrap,
            CommitteeHandoverPolicy::permissive(),
        );
        assert!(!ep2.frozen_fallback, "CONSENSUS-002: must not freeze when > max_churn retire");
        assert_eq!(ep2.churn_replaced, 2);
        let rem_ep2 = ep2.seats.iter().filter(|s| retired_set.contains(&s.validator)).count();
        assert_eq!(rem_ep2, 3, "Epoch 2 should drain max_churn=2 retired incumbents");

        // Epoch 3: drains 2 more retired seats (1 remains), admits 2 challengers.
        let ep3 = select_weighted_committee_with_policy(
            3,
            &cands,
            &ep2.seats,
            &bootstrap,
            CommitteeHandoverPolicy::permissive(),
        );
        assert!(!ep3.frozen_fallback);
        assert_eq!(ep3.churn_replaced, 2);
        let rem_ep3 = ep3.seats.iter().filter(|s| retired_set.contains(&s.validator)).count();
        assert_eq!(rem_ep3, 1, "Epoch 3 should drain 2 more retired incumbents");

        // Epoch 4: drains the last retired seat (0 retired remain!).
        let ep4 = select_weighted_committee_with_policy(
            4,
            &cands,
            &ep3.seats,
            &bootstrap,
            CommitteeHandoverPolicy::permissive(),
        );
        assert!(!ep4.frozen_fallback);
        let rem_ep4 = ep4.seats.iter().filter(|s| retired_set.contains(&s.validator)).count();
        assert_eq!(rem_ep4, 0, "Epoch 4 must finish draining all retired 0-sector incumbents");
    }
}
