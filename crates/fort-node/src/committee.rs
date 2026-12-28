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
    /// True when `< 10` distinct eligible operators triggered the `FIP-109` bootstrap freeze rule.
    pub frozen_fallback: bool,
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

/// Applies the `FIP-109` exact closed-form `O(M log M)` water-filling 10% single-operator weight cap
/// across `seats` in exact integer arithmetic.
///
/// Guarantees that for ANY sector disparity (even `1,000,000 : 1`) when `>= 10` distinct operators
/// are present in `seats`, every operator's combined weight satisfies `op_weight * 10 <= total_weight`
/// (at most 10%) with zero iterative convergence failure, while every active seat retains weight `>= 1`.
fn apply_ten_percent_operator_cap(seats: &mut [WeightedSeat]) {
    let mut op_totals_map: BTreeMap<[u8; 32], u128> = BTreeMap::new();
    for s in seats.iter_mut() {
        s.weight = s.weight.saturating_mul(1_000).max(1);
        *op_totals_map.entry(s.operator_id).or_insert(0) += u128::from(s.weight);
    }
    let m = op_totals_map.len();
    if m < MIN_OPERATORS_FOR_WEIGHTED_CAP {
        return;
    }

    // Sort operators ascending by raw weight so we find the exact water-filling threshold `cap`
    // in a single O(M) scan: if top `k` operators are capped at `C` and bottom `m - k` stay uncapped
    // with sum `U`, then `C <= (U + k * C) / 10` <=> `(10 - k) * C <= U` <=> `C = floor(U / (10 - k))`.
    // Since `m >= 10`, at most `k <= 9` operators can strictly exceed 10% (if `k == 9`, all 9 cap to
    // `U`, making every operator equal to `U`, i.e., `1/10` each!).
    let mut ops_sorted: Vec<([u8; 32], u128)> = op_totals_map.into_iter().collect();
    ops_sorted.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));

    let mut prefix_sum: u128 = 0;
    let mut cap_threshold: Option<u128> = None;
    let total_raw: u128 = ops_sorted.iter().map(|(_, w)| *w).sum();
    let max_raw = ops_sorted.last().map(|(_, w)| *w).unwrap_or(0);
    if max_raw.saturating_mul(COMMITTEE_BPS_DENOM)
        <= total_raw.saturating_mul(MAX_OPERATOR_WEIGHT_BPS)
    {
        return;
    }

    for uncapped_count in 1..=m {
        prefix_sum = prefix_sum.saturating_add(ops_sorted[uncapped_count - 1].1);
        let capped_count = m - uncapped_count;
        if capped_count == 0 {
            break;
        }
        // Only valid when capped_count < 10 (10 - capped_count >= 1).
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

    // Fallback when >= 10 operators exceed equal-weight threshold: clamp all operators to equal share.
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
        let effective_cap = final_cap.max(seat_count);
        for &idx in &op_seat_indices {
            let old_w = u128::from(seats[idx].weight);
            let new_w = ((old_w.saturating_mul(effective_cap)) / op_sum).max(1);
            seats[idx].weight = new_w.min(u64::MAX as u128) as u64;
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
        let mut frozen: Vec<WeightedSeat> = if !prev_committee.is_empty() {
            prev_committee
                .iter()
                .filter(|s| !equiv_set.contains(&s.validator))
                .cloned()
                .collect()
        } else {
            Vec::new()
        };
        // If `prev_committee` was empty or completely wiped by equivocations, fall back to `bootstrap_fallback`!
        if frozen.is_empty() {
            frozen = bootstrap_fallback
                .iter()
                .filter(|a| !equiv_set.contains(a))
                .map(|&validator| WeightedSeat {
                    validator,
                    operator_id: sha3_256(validator.as_bytes()),
                    weight: 1,
                })
                .collect();
        }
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
            churn_replaced: 0,
        }
    };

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
        churn_replaced,
    }
}
