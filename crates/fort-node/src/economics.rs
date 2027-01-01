//! FIP-100 fixed FORT fees, Proof Network fee splits, FIP-110 / FIP-112 five-pillar
//! useful-work-only emissions schedule, and FIP-104 verifiable aggregate `SupplySnapshot`.

use crate::{FINAL_TESTNET_CHAIN_ID, MAX_TX_GAS};
use anyhow::{ensure, Context, Result};
use fort_state::{treasury::MAINNET_CHAIN_ID, vesting::FORT};
use fort_vm::MAX_DEPLOY_CODE_BYTES;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;

pub const MODEL: &str = "fixed-fort-v1";
pub const SIMPLE_CALL_FUEL: u64 = 100_000;
pub const TRANSFER: u128 = 50_000_000_000;
pub const CALL: u128 = 100_000_000_000;
pub const DEPLOY: u128 = 250_000_000_000;
pub const PER_BYTE: u128 = 1_000_000;
const EXAMPLE_BYTES: u64 = 64 * 1024;

/// Hard lifetime supply ceiling: 100,000,000 FORT (`10^26` base units, `FIP-100` / `FIP-101`).
pub const MAX_SUPPLY_CAP: u128 = 100_000_000 * FORT;
/// Immutable genesis vesting allocations across the 5 `FIP-101` treasury pools (40,000,000 FORT).
pub const GENESIS_VESTING_CAP: u128 = 40_000_000 * FORT;
/// Capped Validator & Network Rewards pool across all 5 pillars (60,000,000 FORT).
pub const REWARDS_POOL_CAP: u128 = 60_000_000 * FORT;
/// Lifetime upper bound of the 20% Proof Network pillar (12,000,000 FORT, useful verified work only).
pub const PROOF_NETWORK_LIFETIME_CAP: u128 = 12_000_000 * FORT;

/// `FIP-112` halving schedule constants (1-hour accounting epochs).
pub const ERA_EPOCHS: u64 = 35_040; // 4 nominal years × 8,760 hourly epochs
pub const ERA_0_TOTAL: u128 = 30_000_000 * FORT;
pub const MATURITY_EPOCHS: u64 = 168; // 7 days

/// `FIP-110` five-pillar allocation basis points (exact integer denominators summing to 10,000).
pub const PILLAR_STORAGE_CAPACITY_BPS: u128 = 3_000; // 30%
pub const PILLAR_ARCHIVE_PRESERVATION_BPS: u128 = 2_500; // 25%
pub const PILLAR_PROOF_NETWORK_BPS: u128 = 2_000; // 20% (useful verified seals only)
pub const PILLAR_BFT_CONSENSUS_BPS: u128 = 1_500; // 15%
pub const PILLAR_RETRIEVAL_AUDITS_BPS: u128 = 1_000; // 10%
pub const BPS_DENOMINATOR: u128 = 10_000;

/// Default per-unit-proof-weight escrow fee (base units) charged per transaction (`FIP-100` v0.5+).
/// Standard 512-row wallet payment/contract call has `proof_weight = 1` (0.00000001 FORT = 10^10 base units).
pub const PROVER_FEE_PER_WEIGHT: u128 = 10_000_000_000;

/// Maximum bootstrap emission credited per verified unit proof weight in an epoch (`2.5 × 10^-8 FORT/weight`).
/// `[AUD-02]` Strictly `< TRANSFER_BASE` (`5 × 10^-8 FORT`) so self-transfer Proof Network wash-spam
/// is ALWAYS strictly net-negative (burned base fee exceeds maximum prover emission per weight):
/// `proof_network_accrued = min(pillar_ceiling, total_verified_weight * max_emission_per_weight)`.
pub const DEFAULT_MAX_PROVER_EMISSION_PER_WEIGHT: u128 = 25_000_000_000;

#[derive(Debug, Clone, Copy)]
pub enum Operation {
    ShieldedTransfer,
    ContractCall { fuel_limit: u64 },
    ContractDeploy { code_bytes: u64 },
}

#[derive(Debug, Clone, Copy)]
pub struct QuoteRequest {
    pub chain_id: u64,
    pub operation: Operation,
    pub tip: u128,
    pub max_total: u128,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Quote {
    pub base: u128,
    pub tip: u128,
    pub total: u128,
}

/// v0.5.0 Proof Network fee breakdown separating validator/DA burn, escrowed `prover_fee`, and tip.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofNetworkQuote {
    pub validator_base: u128,
    pub proof_weight: u64,
    pub prover_fee_escrow: u128,
    pub tip: u128,
    pub total: u128,
}

/// All prices are base units. The operation and explicit tip determine the total.
/// The user's maximum is a guard, never permission to spend the difference.
pub fn quote(request: QuoteRequest) -> Result<Quote> {
    ensure!(
        request.chain_id == MAINNET_CHAIN_ID,
        "draft targets chain 4134"
    );
    let base = operation_base(request.operation)?;
    let total = base
        .checked_add(request.tip)
        .context("total fee overflow")?;
    ensure!(total <= request.max_total, "fee exceeds user maximum");
    Ok(Quote {
        base,
        tip: request.tip,
        total,
    })
}

/// Deterministic `FIP-100` `fixed-fort-v1` base resource fee for a single operation (V11+).
pub fn fixed_base_fee(operation: Operation) -> Result<u128> {
    operation_base_with_max_code(operation, MAX_DEPLOY_CODE_BYTES)
}

/// Protocol-aware `FIP-100` `fixed-fort-v1` base resource fee preserving the `65_536`-byte deploy
/// cap for V11–V17 historical replay and raising it to `131_072` bytes (`128 KiB`) on V18+.
pub fn fixed_base_fee_for_protocol(protocol_version: u32, operation: Operation) -> Result<u128> {
    operation_base_with_max_code(
        operation,
        fort_vm::max_deploy_code_bytes_for_protocol(protocol_version),
    )
}

fn operation_base(operation: Operation) -> Result<u128> {
    operation_base_with_max_code(operation, MAX_DEPLOY_CODE_BYTES)
}

fn operation_base_with_max_code(operation: Operation, max_code_bytes: usize) -> Result<u128> {
    match operation {
        Operation::ShieldedTransfer => Ok(TRANSFER),
        Operation::ContractDeploy { code_bytes } => {
            ensure!(
                (1..=max_code_bytes as u64).contains(&code_bytes),
                "invalid code size"
            );
            PER_BYTE
                .checked_mul(u128::from(code_bytes))
                .and_then(|bytes| DEPLOY.checked_add(bytes))
                .context("deployment fee overflow")
        }
        Operation::ContractCall { fuel_limit } => {
            ensure!((1..=MAX_TX_GAS).contains(&fuel_limit), "invalid fuel limit");
            Ok(CALL
                .checked_mul(fuel_limit.max(SIMPLE_CALL_FUEL).into())
                .context("fee overflow")?
                .div_ceil(u128::from(SIMPLE_CALL_FUEL)))
        }
    }
}

/// Quotes a v0.5.0+ transaction on Chain `4314` (testnet) or `4134` (mainnet) with explicit
/// `proof_weight` scaling (`1` for standard shielded payment/call; `> 1` for heavier `FIP-114` L2 circuits).
pub fn quote_v05(request: QuoteRequest, proof_weight: u64) -> Result<ProofNetworkQuote> {
    ensure!(
        request.chain_id == FINAL_TESTNET_CHAIN_ID || request.chain_id == MAINNET_CHAIN_ID,
        "v0.5.0 proof-network fee quote targets chain 4314 or 4134"
    );
    ensure!(proof_weight >= 1, "proof_weight must be >= 1");
    let validator_base = operation_base(request.operation)?;
    let prover_fee_escrow = PROVER_FEE_PER_WEIGHT
        .checked_mul(u128::from(proof_weight))
        .context("prover fee overflow")?;
    let total = validator_base
        .checked_add(prover_fee_escrow)
        .and_then(|s| s.checked_add(request.tip))
        .context("total fee overflow")?;
    ensure!(total <= request.max_total, "fee exceeds user maximum");
    Ok(ProofNetworkQuote {
        validator_base,
        proof_weight,
        prover_fee_escrow,
        tip: request.tip,
        total,
    })
}

// ================================================================================================
// FIP-112 / FIP-110 Five-Pillar Useful-Work-Only Emission Accounting
// ================================================================================================

/// Exact `FIP-112` hourly `epoch_ceiling(e)` in `u128` base units (floor division, zero catch-up).
pub fn epoch_ceiling(
    epoch_index: u64,
    already_emitted: u128,
    pending_liabilities: u128,
) -> u128 {
    let era = epoch_index / ERA_EPOCHS;
    if era >= 64 {
        return 0;
    }
    let committed = already_emitted.saturating_add(pending_liabilities);
    let remaining_headroom = REWARDS_POOL_CAP.saturating_sub(committed);
    let era_budget = ERA_0_TOTAL >> era;
    let hourly = era_budget / u128::from(ERA_EPOCHS);
    hourly.min(remaining_headroom)
}

/// Hard per-seal proof weight cap preventing `saturating_mul` pro-rata distortion (`[NODE-L01]`).
pub const MAX_SEAL_VERIFIED_PROOF_WEIGHT: u64 = 1_000_000;

/// Exact overflow-free `floor(a * b / denom)` for `u128` operands.
#[inline]
fn mul_div_floor_u128(a: u128, b: u128, denom: u128) -> u128 {
    if denom == 0 || a == 0 || b == 0 {
        return 0;
    }
    if let Some(prod) = a.checked_mul(b) {
        return prod / denom;
    }
    // Split `a = q * denom + r` so `a * b / denom = q * b + floor(r * b / denom)`.
    let q = a / denom;
    let r = a % denom;
    let term1 = q.saturating_mul(b);
    let term2 = match r.checked_mul(b) {
        Some(rb) => rb / denom,
        None => {
            // `r < denom`; split `b = qb * denom + rb`
            let qb = b / denom;
            let rb = b % denom;
            r.saturating_mul(qb).saturating_add(r.saturating_mul(rb) / denom)
        }
    };
    term1.saturating_add(term2)
}

/// Verified non-duplicate batch seal credit submitted for an epoch (`FIP-110`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedSealWork {
    /// Canonical batch identifier (e.g., `SHA3-256(chain_id || batch_range || statements_root)`).
    /// Duplicate seals for the same `batch_id` earn `0`.
    pub batch_id: [u8; 32],
    /// Winning prover's payout commitment bound inside the outer seal's transcript context.
    pub prover_payout: [u8; 32],
    /// Total verified transaction proof weight covered by this canonical seal (must be > 0).
    pub verified_proof_weight: u64,
}

/// Participation summary for an hourly accounting epoch across all 5 `FIP-110` pillars.
#[derive(Debug, Clone, Default)]
pub struct EpochParticipation {
    pub has_verified_storage_capacity: bool,
    pub has_useful_archive_bytes: bool,
    pub has_bft_consensus_attestations: bool,
    pub has_verified_retrieval_audits: bool,
    /// Accepted outer batch seals landed during this epoch (deduplicated by `batch_id`).
    pub accepted_batch_seals: Vec<VerifiedSealWork>,
    /// Per-unit-proof-weight bootstrap emission ceiling (defaults to `DEFAULT_MAX_PROVER_EMISSION_PER_WEIGHT`).
    pub max_prover_emission_per_weight: u128,
}

/// Deterministic five-pillar epoch emission breakdown (exact `u128`, empty/capped remainder unminted).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochEmissionBreakdown {
    pub epoch_ceiling: u128,
    pub storage_capacity_share: u128,
    pub archive_preservation_share: u128,
    pub proof_network_share: u128,
    pub bft_consensus_share: u128,
    pub retrieval_audits_share: u128,
    /// Exact per-seal pro-rata payouts `(batch_id, prover_payout, emission_share)` — duplicates excluded!
    pub proof_network_payouts: Vec<([u8; 32], [u8; 32], u128)>,
    pub unique_verified_proof_weight: u128,
    pub total_accrued: u128,
    /// Permanently unminted budget (empty pillars + useful-work cap headroom + integer floor dust).
    pub unminted_remainder: u128,
}

/// Computes exact `FIP-110` / `FIP-112` five-pillar epoch emission accruals.
///
/// Guarantees:
/// 1. Empty pillars accrue `0` and remain permanently unminted.
/// 2. The `20%` Proof Network pillar rewards **ONLY useful, independently verified non-duplicate
///    outer batch seals** (zero reward for idle CPU capacity or competing duplicate seals).
/// 3. Proof Network emission is bounded by BOTH the `20%` hourly ceiling AND
///    `unique_verified_proof_weight * max_prover_emission_per_weight` so low-volume epochs never
///    over-subsidize sparse transactions.
/// 4. `total_accrued + unminted_remainder == epoch_ceiling` ALWAYS holds without overflow.
pub fn compute_five_pillar_emission(
    epoch_index: u64,
    already_emitted: u128,
    pending_liabilities: u128,
    input: &EpochParticipation,
) -> EpochEmissionBreakdown {
    let ceiling = epoch_ceiling(epoch_index, already_emitted, pending_liabilities);

    let storage_capacity_share = if input.has_verified_storage_capacity {
        ceiling * PILLAR_STORAGE_CAPACITY_BPS / BPS_DENOMINATOR
    } else {
        0
    };
    let archive_preservation_share = if input.has_useful_archive_bytes {
        ceiling * PILLAR_ARCHIVE_PRESERVATION_BPS / BPS_DENOMINATOR
    } else {
        0
    };
    let bft_consensus_share = if input.has_bft_consensus_attestations {
        ceiling * PILLAR_BFT_CONSENSUS_BPS / BPS_DENOMINATOR
    } else {
        0
    };
    let retrieval_audits_share = if input.has_verified_retrieval_audits {
        ceiling * PILLAR_RETRIEVAL_AUDITS_BPS / BPS_DENOMINATOR
    } else {
        0
    };

    // Deduplicate batch seals by `batch_id` (first canonical winning seal per batch earns credit;
    // duplicate or zero-weight seals earn 0). Cap per-seal weight to `MAX_SEAL_VERIFIED_PROOF_WEIGHT`
    // (`[NODE-L01]`) so extreme weights can never distort pro-rata division via `saturating_mul`.
    let mut seen_batches = BTreeSet::new();
    let mut canonical_seals = Vec::new();
    let mut total_weight: u128 = 0;
    for seal in &input.accepted_batch_seals {
        if seal.verified_proof_weight == 0 || !seen_batches.insert(seal.batch_id) {
            continue;
        }
        let capped_w = seal.verified_proof_weight.min(MAX_SEAL_VERIFIED_PROOF_WEIGHT);
        total_weight = total_weight.saturating_add(u128::from(capped_w));
        canonical_seals.push((seal, capped_w));
    }

    let proof_pillar_cap = ceiling * PILLAR_PROOF_NETWORK_BPS / BPS_DENOMINATOR;
    let per_weight_cap = if input.max_prover_emission_per_weight == 0 {
        DEFAULT_MAX_PROVER_EMISSION_PER_WEIGHT
    } else {
        input.max_prover_emission_per_weight
    };
    let useful_work_budget = proof_pillar_cap.min(total_weight.saturating_mul(per_weight_cap));

    let mut proof_network_payouts = Vec::with_capacity(canonical_seals.len());
    let mut proof_network_share: u128 = 0;
    if total_weight > 0 && useful_work_budget > 0 {
        for (seal, capped_w) in canonical_seals {
            // Exact integer floor share per canonical seal without intermediate overflow (remainder stays unminted!)
            let share = mul_div_floor_u128(useful_work_budget, u128::from(capped_w), total_weight);
            if share > 0 {
                proof_network_share = proof_network_share.saturating_add(share);
                proof_network_payouts.push((seal.batch_id, seal.prover_payout, share));
            }
        }
    }

    let total_accrued = storage_capacity_share
        .saturating_add(archive_preservation_share)
        .saturating_add(proof_network_share)
        .saturating_add(bft_consensus_share)
        .saturating_add(retrieval_audits_share);
    let unminted_remainder = ceiling.saturating_sub(total_accrued);

    EpochEmissionBreakdown {
        epoch_ceiling: ceiling,
        storage_capacity_share,
        archive_preservation_share,
        proof_network_share,
        bft_consensus_share,
        retrieval_audits_share,
        proof_network_payouts,
        unique_verified_proof_weight: total_weight,
        total_accrued,
        unminted_remainder,
    }
}

// ================================================================================================
// FIP-104 Publicly Verifiable Aggregate Supply Snapshot (`supply_root`)
// ================================================================================================

/// Canonical `FIP-104` aggregate supply commitment verified at every block transition.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SupplySnapshot {
    pub genesis_initial_minted: u128,
    pub validator_rewards_emitted: u128,
    pub validator_pending_liabilities: u128,
    pub ecosystem_grants_emitted: u128,
    pub community_adoption_emitted: u128,
    pub grexie_treasury_emitted: u128,
    pub security_research_emitted: u128,
    #[serde(default)]
    pub sponsored_transactions_emitted: u128,
    pub total_base_fee_burned: u128,
    #[serde(default)]
    pub total_contract_burned: u128,
    #[serde(default)]
    pub total_contract_custody: u128,
    pub total_priority_tips_paid: u128,
    pub legacy_v5_frozen_public_tips: u128,
    pub total_emitted: u128,
    pub issued_net_of_burns: u128,
}

impl SupplySnapshot {
    /// Clean genesis baseline for `chain_id`.
    ///
    /// Unvested `FIP-101` vesting schedules (`40,000,000 FORT` across 5 immutable contracts on
    /// Mainnet `4134` and Maranaia Testnet `4314`) are NOT pre-minted into `total_emitted` or
    /// `issued_net_of_burns` at Block 0; tokens enter certified emitted supply only as each
    /// vesting contract vests and releases via `release()`.
    pub fn genesis_baseline(_chain_id: u64) -> Self {
        Self::default()
    }

    /// Cumulative `FIP-101` / `FIP-116` vested releases across all five treasury vesting contracts.
    pub fn treasury_vested_emitted(&self) -> Result<u128> {
        self.grexie_treasury_emitted
            .checked_add(self.ecosystem_grants_emitted)
            .and_then(|v| v.checked_add(self.community_adoption_emitted))
            .and_then(|v| v.checked_add(self.security_research_emitted))
            .and_then(|v| v.checked_add(self.sponsored_transactions_emitted))
            .context("treasury_vested_emitted overflow")
    }

    /// Canonical `FIP-104` `supply_root` (`fort:supply:v1:` when `sponsored_transactions_emitted == 0`,
    /// `fort:supply:v2:` when `sponsored_transactions_emitted > 0`).
    pub fn supply_root(&self) -> [u8; 32] {
        fort_state::SupplyState::from(self.clone()).supply_root()
    }

    /// Explicit `FIP-104` v2 `supply_root` committing all 15 `u128` counters including `sponsored_transactions_emitted`.
    pub fn supply_root_v2(&self) -> [u8; 32] {
        fort_state::SupplyState::from(self.clone()).supply_root_v2()
    }

    /// Verifies every hard `FIP-104` / `FIP-100` / `FIP-101` / `FIP-116` monetary supply invariant.
    pub fn verify_invariants(&self) -> Result<()> {
        let treasury_vested = self.treasury_vested_emitted()?;
        ensure!(
            self.genesis_initial_minted <= GENESIS_VESTING_CAP,
            "genesis_initial_minted exceeds 40M FORT cap"
        );
        ensure!(
            treasury_vested <= GENESIS_VESTING_CAP,
            "treasury_vested_emitted exceeds 40M FORT cap"
        );
        ensure!(
            self.grexie_treasury_emitted <= 10_000_000 * FORT,
            "grexie_treasury_emitted exceeds 10M FORT cap"
        );
        ensure!(
            self.ecosystem_grants_emitted <= 15_000_000 * FORT,
            "ecosystem_grants_emitted exceeds 15M FORT cap"
        );
        ensure!(
            self.community_adoption_emitted <= 6_000_000 * FORT,
            "community_adoption_emitted exceeds 6M FORT cap"
        );
        ensure!(
            self.security_research_emitted <= 7_000_000 * FORT,
            "security_research_emitted exceeds 7M FORT cap"
        );
        ensure!(
            self.sponsored_transactions_emitted <= 2_000_000 * FORT,
            "sponsored_transactions_emitted exceeds 2M FORT cap"
        );
        let rewards_committed = self
            .validator_rewards_emitted
            .checked_add(self.validator_pending_liabilities)
            .context("rewards commitment overflow")?;
        ensure!(
            rewards_committed <= REWARDS_POOL_CAP,
            "validator rewards + pending liabilities exceed 60M FORT pool cap"
        );
        let expected_emitted = if self.genesis_initial_minted > 0 {
            self.genesis_initial_minted
                .checked_add(self.validator_rewards_emitted)
                .context("total_emitted overflow")?
        } else {
            treasury_vested
                .checked_add(self.validator_rewards_emitted)
                .context("total_emitted overflow")?
        };
        ensure!(
            self.total_emitted == expected_emitted,
            "total_emitted != expected emitted supply"
        );
        let total_committed = self
            .total_emitted
            .checked_add(self.validator_pending_liabilities)
            .context("total supply commitment overflow")?;
        ensure!(
            total_committed <= MAX_SUPPLY_CAP,
            "total_emitted + pending_liabilities exceed 100M FORT lifetime cap"
        );
        let total_burns = self
            .total_base_fee_burned
            .checked_add(self.total_contract_burned)
            .context("total_burns overflow")?;
        let expected_net = self
            .total_emitted
            .checked_sub(total_burns)
            .context("total burns exceed total_emitted")?;
        ensure!(
            self.issued_net_of_burns == expected_net,
            "issued_net_of_burns != total_emitted - total_base_fee_burned - total_contract_burned"
        );
        ensure!(
            self.total_contract_custody <= self.issued_net_of_burns,
            "total_contract_custody exceeds issued_net_of_burns"
        );
        Ok(())
    }

    /// Chain-aware `FIP-104` + `SupplyStateExt` conservation check (`MONETARY-006`, `MONETARY-008`, `MONETARY-011`):
    /// - Enforces all caps (`40M` vesting, `60M` rewards pool, `100M` lifetime ceiling).
    /// - On Mainnet (`4134`): enforces `ext.testnet_genesis_liquid == 0`, strict
    ///   `total_burns <= total_emitted`, and `total_contract_custody + ext.unspent_sponsor_budgets <= issued_net_of_burns`.
    /// - On Testnet/Devnet (`4314`, etc.): tracks `available_supply = issued_net_of_burns + ext.testnet_genesis_liquid`
    ///   and enforces `total_contract_custody + ext.unspent_sponsor_budgets <= available_supply`.
    pub fn verify_invariants_for_chain_with_ext(
        &self,
        chain_id: u64,
        ext: &fort_state::SupplyStateExt,
    ) -> Result<()> {
        let treasury_vested = self.treasury_vested_emitted()?;
        ensure!(
            self.genesis_initial_minted <= GENESIS_VESTING_CAP,
            "genesis_initial_minted exceeds 40M FORT cap"
        );
        ensure!(
            treasury_vested <= GENESIS_VESTING_CAP,
            "treasury_vested_emitted exceeds 40M FORT cap"
        );
        ensure!(
            self.grexie_treasury_emitted <= 10_000_000 * FORT,
            "grexie_treasury_emitted exceeds 10M FORT cap"
        );
        ensure!(
            self.ecosystem_grants_emitted <= 15_000_000 * FORT,
            "ecosystem_grants_emitted exceeds 15M FORT cap"
        );
        ensure!(
            self.community_adoption_emitted <= 6_000_000 * FORT,
            "community_adoption_emitted exceeds 6M FORT cap"
        );
        ensure!(
            self.security_research_emitted <= 7_000_000 * FORT,
            "security_research_emitted exceeds 7M FORT cap"
        );
        ensure!(
            self.sponsored_transactions_emitted <= 2_000_000 * FORT,
            "sponsored_transactions_emitted exceeds 2M FORT cap"
        );
        let rewards_committed = self
            .validator_rewards_emitted
            .checked_add(self.validator_pending_liabilities)
            .context("rewards commitment overflow")?;
        ensure!(
            rewards_committed <= REWARDS_POOL_CAP,
            "validator rewards + pending liabilities exceed 60M FORT pool cap"
        );
        let expected_emitted = if self.genesis_initial_minted > 0 {
            self.genesis_initial_minted
                .checked_add(self.validator_rewards_emitted)
                .context("total_emitted overflow")?
        } else {
            treasury_vested
                .checked_add(self.validator_rewards_emitted)
                .context("total_emitted overflow")?
        };
        ensure!(
            self.total_emitted == expected_emitted,
            "total_emitted != expected emitted supply"
        );
        let total_committed = self
            .total_emitted
            .checked_add(self.validator_pending_liabilities)
            .context("total supply commitment overflow")?;
        ensure!(
            total_committed <= MAX_SUPPLY_CAP,
            "total_emitted + pending_liabilities exceed 100M FORT lifetime cap"
        );
        let total_burns = self
            .total_base_fee_burned
            .checked_add(self.total_contract_burned)
            .context("total_burns overflow")?;
        let expected_net = if chain_id == fort_state::treasury::MAINNET_CHAIN_ID {
            self.total_emitted
                .checked_sub(total_burns)
                .context("total burns exceed total_emitted on mainnet")?
        } else {
            self.total_emitted.saturating_sub(total_burns)
        };
        ensure!(
            self.issued_net_of_burns == expected_net,
            "MONETARY-003: issued_net_of_burns ({}) != expected ({expected_net})",
            self.issued_net_of_burns
        );
        fort_state::SupplyState::from(self.clone())
            .verify_conservation_with_ext(chain_id, ext)
            .map_err(|e| anyhow::anyhow!("{e}"))
    }

    /// Chain-aware `FIP-104` invariant verification:
    /// - On mainnet (`4134`), strictly enforces `total_base_fee_burned + total_contract_burned <= total_emitted`.
    /// - On testnets/devnets (where faucet notes may burn gas before vesting releases), enforces all caps
    ///   and verifies `issued_net_of_burns == total_emitted.saturating_sub(total_burns)`.
    pub fn verify_invariants_for_chain(&self, chain_id: u64) -> Result<()> {
        if chain_id == fort_state::treasury::MAINNET_CHAIN_ID {
            return self.verify_invariants();
        }
        let treasury_vested = self.treasury_vested_emitted()?;
        ensure!(
            self.genesis_initial_minted <= GENESIS_VESTING_CAP,
            "genesis_initial_minted exceeds 40M FORT cap"
        );
        ensure!(
            treasury_vested <= GENESIS_VESTING_CAP,
            "treasury_vested_emitted exceeds 40M FORT cap"
        );
        ensure!(
            self.grexie_treasury_emitted <= 10_000_000 * FORT,
            "grexie_treasury_emitted exceeds 10M FORT cap"
        );
        ensure!(
            self.ecosystem_grants_emitted <= 15_000_000 * FORT,
            "ecosystem_grants_emitted exceeds 15M FORT cap"
        );
        ensure!(
            self.community_adoption_emitted <= 6_000_000 * FORT,
            "community_adoption_emitted exceeds 6M FORT cap"
        );
        ensure!(
            self.security_research_emitted <= 7_000_000 * FORT,
            "security_research_emitted exceeds 7M FORT cap"
        );
        ensure!(
            self.sponsored_transactions_emitted <= 2_000_000 * FORT,
            "sponsored_transactions_emitted exceeds 2M FORT cap"
        );
        let rewards_committed = self
            .validator_rewards_emitted
            .checked_add(self.validator_pending_liabilities)
            .context("rewards commitment overflow")?;
        ensure!(
            rewards_committed <= REWARDS_POOL_CAP,
            "validator rewards + pending liabilities exceed 60M FORT pool cap"
        );
        let expected_emitted = if self.genesis_initial_minted > 0 {
            self.genesis_initial_minted
                .checked_add(self.validator_rewards_emitted)
                .context("total_emitted overflow")?
        } else {
            treasury_vested
                .checked_add(self.validator_rewards_emitted)
                .context("total_emitted overflow")?
        };
        ensure!(
            self.total_emitted == expected_emitted,
            "total_emitted != expected emitted supply"
        );
        let total_committed = self
            .total_emitted
            .checked_add(self.validator_pending_liabilities)
            .context("total supply commitment overflow")?;
        ensure!(
            total_committed <= MAX_SUPPLY_CAP,
            "total_emitted + pending_liabilities exceed 100M FORT lifetime cap"
        );
        let total_burns = self
            .total_base_fee_burned
            .checked_add(self.total_contract_burned)
            .context("total_burns overflow")?;
        let expected_net = self.total_emitted.saturating_sub(total_burns);
        ensure!(
            self.issued_net_of_burns == expected_net,
            "issued_net_of_burns mismatch on testnet"
        );
        // Note: On testnets/devnets, `total_contract_custody + unspent_sponsor_budgets <=
        // issued_net_of_burns + testnet_genesis_liquid` is strictly enforced via
        // `verify_invariants_for_chain_with_ext` (while mainnet enforces `total_contract_custody
        // <= issued_net_of_burns` unconditionally in `verify_invariants()` above).
        Ok(())
    }

    /// Computes the deterministic next `FIP-104` `SupplySnapshot` for a V11+ block transition.
    pub fn apply_block_transition(
        &self,
        chain_id: u64,
        base_fee_burned: u128,
        priority_tips_paid: u128,
    ) -> Result<Self> {
        self.apply_block_transition_with_releases(
            chain_id,
            base_fee_burned,
            priority_tips_paid,
            [0u128; 5],
        )
    }

    /// Computes the deterministic next `FIP-104` `SupplySnapshot` including any `FIP-101`
    /// immutable vesting contract releases
    /// (`[grexie, ecosystem, community, security, sponsored_transactions]`) settled in the block.
    /// Per `FIP-104` Rule 4, vesting releases transfer prefunded principal out of vesting contracts
    /// and NEVER increase `total_emitted`.
    pub fn apply_block_transition_with_releases(
        &self,
        chain_id: u64,
        base_fee_burned: u128,
        priority_tips_paid: u128,
        vesting_releases: [u128; 5],
    ) -> Result<Self> {
        self.apply_block_transition_full(
            chain_id,
            base_fee_burned,
            priority_tips_paid,
            vesting_releases,
            0,
            0,
            0,
        )
    }

    /// Computes the deterministic next `FIP-104` `SupplySnapshot` including `FIP-101` vesting
    /// releases and `FIP-115` contract custody credits/debits and permanent contract burns.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_block_transition_full(
        &self,
        chain_id: u64,
        base_fee_burned: u128,
        priority_tips_paid: u128,
        vesting_releases: [u128; 5],
        contract_burned: u128,
        custody_credit: u128,
        custody_debit: u128,
    ) -> Result<Self> {
        let mut next = self.clone();
        next.grexie_treasury_emitted = next
            .grexie_treasury_emitted
            .checked_add(vesting_releases[0])
            .context("grexie_treasury_emitted overflow")?;
        next.ecosystem_grants_emitted = next
            .ecosystem_grants_emitted
            .checked_add(vesting_releases[1])
            .context("ecosystem_grants_emitted overflow")?;
        next.community_adoption_emitted = next
            .community_adoption_emitted
            .checked_add(vesting_releases[2])
            .context("community_adoption_emitted overflow")?;
        next.security_research_emitted = next
            .security_research_emitted
            .checked_add(vesting_releases[3])
            .context("security_research_emitted overflow")?;
        next.sponsored_transactions_emitted = next
            .sponsored_transactions_emitted
            .checked_add(vesting_releases[4])
            .context("sponsored_transactions_emitted overflow")?;
        next.total_base_fee_burned = next
            .total_base_fee_burned
            .checked_add(base_fee_burned)
            .context("total_base_fee_burned overflow")?;
        next.total_contract_burned = next
            .total_contract_burned
            .checked_add(contract_burned)
            .context("total_contract_burned overflow")?;
        next.total_contract_custody = next
            .total_contract_custody
            .checked_add(custody_credit)
            .context("total_contract_custody credit overflow")?
            .checked_sub(custody_debit)
            .context("total_contract_custody debit underflow")?;
        next.total_priority_tips_paid = next
            .total_priority_tips_paid
            .checked_add(priority_tips_paid)
            .context("total_priority_tips_paid overflow")?;
        let treasury_vested = next.treasury_vested_emitted()?;
        next.total_emitted = if next.genesis_initial_minted > 0 {
            next.genesis_initial_minted
                .checked_add(next.validator_rewards_emitted)
                .context("total_emitted overflow")?
        } else {
            treasury_vested
                .checked_add(next.validator_rewards_emitted)
                .context("total_emitted overflow")?
        };
        let total_burns = next
            .total_base_fee_burned
            .checked_add(next.total_contract_burned)
            .context("total_burns overflow")?;
        next.issued_net_of_burns = if chain_id == fort_state::treasury::MAINNET_CHAIN_ID {
            next.total_emitted
                .checked_sub(total_burns)
                .context("total burns exceed total_emitted on mainnet")?
        } else {
            next.total_emitted.saturating_sub(total_burns)
        };
        next.verify_invariants_for_chain(chain_id)?;
        Ok(next)
    }

    /// Protocol V13: applies deterministic `FIP-110` / `FIP-112` epoch emission accrual,
    /// `FIP-111` equivocation/fault pending-liability cancellation, and `MATURITY_EPOCHS` (168-epoch)
    /// shielded reward maturity minting while strictly enforcing `REWARDS_POOL_CAP` and `MAX_SUPPLY_CAP`.
    pub fn apply_epoch_rewards_transition(
        &self,
        chain_id: u64,
        newly_accrued_pending: u128,
        newly_matured: u128,
        cancelled_pending: u128,
    ) -> Result<Self> {
        let mut next = self.clone();
        next.validator_pending_liabilities = next
            .validator_pending_liabilities
            .checked_add(newly_accrued_pending)
            .context("validator_pending_liabilities accrual overflow")?
            .checked_sub(newly_matured)
            .context("matured rewards exceed validator_pending_liabilities")?
            .checked_sub(cancelled_pending)
            .context("cancelled liabilities exceed validator_pending_liabilities")?;
        next.validator_rewards_emitted = next
            .validator_rewards_emitted
            .checked_add(newly_matured)
            .context("validator_rewards_emitted overflow")?;
        let treasury_vested = next.treasury_vested_emitted()?;
        next.total_emitted = if next.genesis_initial_minted > 0 {
            next.genesis_initial_minted
                .checked_add(next.validator_rewards_emitted)
                .context("total_emitted overflow")?
        } else {
            treasury_vested
                .checked_add(next.validator_rewards_emitted)
                .context("total_emitted overflow")?
        };
        let total_burns = next
            .total_base_fee_burned
            .checked_add(next.total_contract_burned)
            .context("total_burns overflow")?;
        next.issued_net_of_burns = if chain_id == fort_state::treasury::MAINNET_CHAIN_ID {
            next.total_emitted
                .checked_sub(total_burns)
                .context("total burns exceed total_emitted on mainnet")?
        } else {
            next.total_emitted.saturating_sub(total_burns)
        };
        next.verify_invariants_for_chain(chain_id)?;
        Ok(next)
    }

    pub fn to_json_strings(&self) -> Value {
        json!({
            "genesis_initial_minted": self.genesis_initial_minted.to_string(),
            "validator_rewards_emitted": self.validator_rewards_emitted.to_string(),
            "validator_pending_liabilities": self.validator_pending_liabilities.to_string(),
            "ecosystem_grants_emitted": self.ecosystem_grants_emitted.to_string(),
            "community_adoption_emitted": self.community_adoption_emitted.to_string(),
            "grexie_treasury_emitted": self.grexie_treasury_emitted.to_string(),
            "security_research_emitted": self.security_research_emitted.to_string(),
            "sponsored_transactions_emitted": self.sponsored_transactions_emitted.to_string(),
            "total_base_fee_burned": self.total_base_fee_burned.to_string(),
            "total_contract_burned": self.total_contract_burned.to_string(),
            "total_contract_custody": self.total_contract_custody.to_string(),
            "total_priority_tips_paid": self.total_priority_tips_paid.to_string(),
            "legacy_v5_frozen_public_tips": self.legacy_v5_frozen_public_tips.to_string(),
            "total_emitted": self.total_emitted.to_string(),
            "issued_net_of_burns": self.issued_net_of_burns.to_string(),
        })
    }
}

impl From<fort_state::SupplyState> for SupplySnapshot {
    fn from(s: fort_state::SupplyState) -> Self {
        Self {
            genesis_initial_minted: s.genesis_initial_minted,
            validator_rewards_emitted: s.validator_rewards_emitted,
            validator_pending_liabilities: s.validator_pending_liabilities,
            ecosystem_grants_emitted: s.ecosystem_grants_emitted,
            community_adoption_emitted: s.community_adoption_emitted,
            grexie_treasury_emitted: s.grexie_treasury_emitted,
            security_research_emitted: s.security_research_emitted,
            sponsored_transactions_emitted: s.sponsored_transactions_emitted,
            total_base_fee_burned: s.total_base_fee_burned,
            total_contract_burned: s.total_contract_burned,
            total_contract_custody: s.total_contract_custody,
            total_priority_tips_paid: s.total_priority_tips_paid,
            legacy_v5_frozen_public_tips: s.legacy_v5_frozen_public_tips,
            total_emitted: s.total_emitted,
            issued_net_of_burns: s.issued_net_of_burns,
        }
    }
}

impl From<SupplySnapshot> for fort_state::SupplyState {
    fn from(s: SupplySnapshot) -> Self {
        Self {
            genesis_initial_minted: s.genesis_initial_minted,
            validator_rewards_emitted: s.validator_rewards_emitted,
            validator_pending_liabilities: s.validator_pending_liabilities,
            ecosystem_grants_emitted: s.ecosystem_grants_emitted,
            community_adoption_emitted: s.community_adoption_emitted,
            grexie_treasury_emitted: s.grexie_treasury_emitted,
            security_research_emitted: s.security_research_emitted,
            sponsored_transactions_emitted: s.sponsored_transactions_emitted,
            total_base_fee_burned: s.total_base_fee_burned,
            total_contract_burned: s.total_contract_burned,
            total_contract_custody: s.total_contract_custody,
            total_priority_tips_paid: s.total_priority_tips_paid,
            legacy_v5_frozen_public_tips: s.legacy_v5_frozen_public_tips,
            total_emitted: s.total_emitted,
            issued_net_of_burns: s.issued_net_of_burns,
        }
    }
}

/// Publish strings for monetary amounts so all clients preserve integer precision.
pub fn preview(serving_chain: u64) -> Value {
    preview_with_active(serving_chain, false)
}

pub fn preview_with_active(serving_chain: u64, active: bool) -> Value {
    use fort_state::{
        treasury::GREXIE_PRIVATE_SALE_CAP,
        vesting::{CAPS, FORT, ROLE0_INITIAL_RELEASE_FORT},
    };
    json!({
        "model": MODEL, "active": active, "serving_chain_id": serving_chain,
        "target_chain_id": MAINNET_CHAIN_ID,
        "status": if active { "active_v11" } else { "draft" },
        "automatic_repricing": false,
        "fees": {
            "unit": "FORT base units", "decimals": 18, "transfer": TRANSFER.to_string(),
            "simple_call": CALL.to_string(), "simple_call_fuel": SIMPLE_CALL_FUEL,
            "deploy_base": DEPLOY.to_string(), "per_code_byte": PER_BYTE.to_string(),
            "max_code_bytes": MAX_DEPLOY_CODE_BYTES, "example_code_bytes": EXAMPLE_BYTES,
            "example_deploy": (DEPLOY + PER_BYTE * EXAMPLE_BYTES as u128).to_string(),
            "prover_fee_per_weight": PROVER_FEE_PER_WEIGHT.to_string(),
        },
        "emission_pillars_bps": {
            "storage_capacity": PILLAR_STORAGE_CAPACITY_BPS,
            "archive_preservation": PILLAR_ARCHIVE_PRESERVATION_BPS,
            "proof_network": PILLAR_PROOF_NETWORK_BPS,
            "bft_consensus": PILLAR_BFT_CONSENSUS_BPS,
            "retrieval_audits": PILLAR_RETRIEVAL_AUDITS_BPS,
            "proof_network_lifetime_cap_fort": PROOF_NETWORK_LIFETIME_CAP / FORT,
            "proof_network_useful_work_only": true,
            "max_prover_emission_per_weight": DEFAULT_MAX_PROVER_EMISSION_PER_WEIGHT.to_string(),
        },
        "grexie_private_sale": {
            "source": "grexie_treasury", "unit": "FORT",
            "treasury": CAPS[0] / FORT, "initial": ROLE0_INITIAL_RELEASE_FORT / FORT,
            "maximum": GREXIE_PRIVATE_SALE_CAP / FORT, "additional_issuance": 0,
        },
        "monetary_policy": {
            "max_supply_fort": 100_000_000u64,
            "applies_to_chains": [FINAL_TESTNET_CHAIN_ID, MAINNET_CHAIN_ID],
            "permissionless_network_rewards_fort": 60_000_000u64,
            "fortitude_grants_dao": {
                "portal_url": "https://grants.fortitude.grexie.com",
                "total_fort": 27_900_000u64,
                "vesting_years": 20u32,
                "genesis_unlock_fort": 2_790_000u64,
                "annual_vesting_fort": 1_255_500u64,
                "monthly_vesting_fort": 104_625u64,
                "pools": {
                    "ecosystem_grants_fort": 15_000_000u64,
                    "community_adoption_fort": 6_000_000u64,
                    "security_research_fort": 4_900_000u64,
                    "sponsored_transactions_fort": 2_000_000u64,
                }
            },
            "fortitude_bug_bounty": {
                "total_fort": 2_100_000u64,
                "pool3_share_bps": 3000u32,
                "vesting_years": 20u32,
                "genesis_unlock_fort": 210_000u64,
                "genesis_pre_mainnet_fort": 105_000u64,
                "genesis_post_mainnet_fort": 105_000u64,
                "annual_vesting_fort": 94_500u64,
            },
            "grexie_development_treasury": {
                "total_fort": 8_000_000u64,
                "vesting_years": 10u32,
                "genesis_unlock_fort": 350_000u64,
                "annual_vesting_fort": 765_000u64,
                "monthly_vesting_fort": 63_750u64,
            },
            "grexie_liquidity_pool": {
                "total_fort": 500_000u64,
                "share_of_grexie_pct": 5u32,
                "immediate_genesis_unlock": true,
                "public_disclosure_required": true,
                "immutable": true,
            },
            "grexie_advisory_pool": {
                "total_fort": 500_000u64,
                "share_of_grexie_pct": 5u32,
                "vesting_years": 4u32,
                "cliff_days_mainnet": 30u32,
                "cliff_days_maranaia": 0u32,
                "initial_unlock_fort": 0u64,
                "revocable_unvested": true,
            },
            "grexie_investor_pool": {
                "total_fort": 1_000_000u64,
                "share_of_grexie_pct": 10u32,
                "vesting_days": 180u32,
                "cliff_days_mainnet": 30u32,
                "cliff_days_maranaia": 0u32,
                "initial_unlock_fort": 0u64,
                "revocable_unvested": false,
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use Operation::*;

    fn request(operation: Operation) -> QuoteRequest {
        QuoteRequest {
            chain_id: 4134,
            operation,
            tip: 0,
            max_total: u128::MAX,
        }
    }

    #[test]
    fn fixed_rates_and_budget_limits() {
        for (op, expected) in [
            (ShieldedTransfer, 50_000_000_000),
            (ContractCall { fuel_limit: 1 }, 100_000_000_000),
            (
                ContractCall {
                    fuel_limit: 100_000,
                },
                100_000_000_000,
            ),
            (
                ContractCall {
                    fuel_limit: 100_001,
                },
                100_001_000_000,
            ),
            (
                ContractCall {
                    fuel_limit: MAX_TX_GAS,
                },
                10_000_000_000_000,
            ),
            (ContractDeploy { code_bytes: 1 }, 250_001_000_000),
            (ContractDeploy { code_bytes: 65_536 }, 315_536_000_000),
            (ContractDeploy { code_bytes: 131_072 }, 381_072_000_000),
        ] {
            let q = request(op);
            assert_eq!(quote(q).unwrap().total, expected);
            assert!(quote(QuoteRequest {
                max_total: expected - 1,
                ..q
            })
            .is_err());
            let with_tip = QuoteRequest {
                max_total: expected + 3,
                tip: 3,
                ..q
            };
            assert_eq!(quote(with_tip).unwrap().total, expected + 3);
            assert!(quote(QuoteRequest { tip: 4, ..with_tip }).is_err());
        }
    }

    #[test]
    fn rejects_invalid_or_overflowing_requests() {
        let q = request(ShieldedTransfer);
        for bad in [
            QuoteRequest {
                tip: u128::MAX,
                ..q
            },
            QuoteRequest {
                chain_id: 4080,
                ..q
            },
            QuoteRequest {
                chain_id: 4314,
                ..q
            },
            request(ContractCall { fuel_limit: 0 }),
            request(ContractCall {
                fuel_limit: MAX_TX_GAS + 1,
            }),
            request(ContractDeploy { code_bytes: 0 }),
            request(ContractDeploy {
                code_bytes: MAX_DEPLOY_CODE_BYTES as u64 + 1,
            }),
        ] {
            assert!(quote(bad).is_err());
        }
    }

    #[test]
    fn prices_are_scenarios_only() {
        let fee = quote(request(ShieldedTransfer)).unwrap().total;
        let call = quote(request(ContractCall {
            fuel_limit: 100_000,
        }))
        .unwrap()
        .total;
        let deploy = quote(request(ContractDeploy { code_bytes: 65_536 }))
            .unwrap()
            .total;
        for (usd, totals) in [
            (10u128, [5000, 10000, 31554]),
            (80_000, [40_000_000, 80_000_000, 252_428_800]),
            (100_000, [50_000_000, 100_000_000, 315_536_000]),
        ] {
            assert_eq!(
                [fee, call, deploy].map(|v| (v * usd).div_ceil(100_000_000)),
                totals
            );
        }
        let p = preview(4080);
        assert_eq!(p["active"], false);
        assert_eq!(p["fees"]["example_deploy"], "315536000000");
        assert_eq!(p["grexie_private_sale"]["maximum"], 400000);
        assert_eq!(p["emission_pillars_bps"]["proof_network"], 2000);
        assert_eq!(p["emission_pillars_bps"]["proof_network_useful_work_only"], true);
    }

    #[test]
    fn proof_network_emissions_require_useful_non_duplicate_work_and_respect_caps() {
        // 1. Era 0 hourly ceiling matches FIP-112 exact floor: 30M * 10^18 / 35040
        let era0_hourly = epoch_ceiling(0, 0, 0);
        assert_eq!(era0_hourly, 856_164_383_561_643_835_616);

        // 2. Zero accepted batch seals -> ZERO Proof Network emission (idle CPU earns 0!).
        let idle = compute_five_pillar_emission(
            0,
            0,
            0,
            &EpochParticipation {
                has_verified_storage_capacity: true,
                ..Default::default()
            },
        );
        assert_eq!(idle.proof_network_share, 0);
        assert_eq!(idle.storage_capacity_share, 256_849_315_068_493_150_684);
        assert_eq!(idle.total_accrued + idle.unminted_remainder, era0_hourly);

        // 3. Low-volume epoch (10 txs) is bounded by useful-work per-weight cap (NOT full 171.23 FORT!),
        //    and duplicate competing seals for the SAME batch_id are ignored!
        let low_vol = compute_five_pillar_emission(
            0,
            0,
            0,
            &EpochParticipation {
                accepted_batch_seals: vec![
                    VerifiedSealWork {
                        batch_id: [1u8; 32],
                        prover_payout: [0xAA; 32],
                        verified_proof_weight: 10,
                    },
                    // Competing duplicate seal for the SAME batch_id -> MUST earn 0!
                    VerifiedSealWork {
                        batch_id: [1u8; 32],
                        prover_payout: [0xBB; 32],
                        verified_proof_weight: 10,
                    },
                ],
                ..Default::default()
            },
        );
        assert_eq!(low_vol.unique_verified_proof_weight, 10);
        assert_eq!(low_vol.proof_network_payouts.len(), 1);
        assert_eq!(low_vol.proof_network_payouts[0].1, [0xAA; 32]);
        assert_eq!(
            low_vol.proof_network_share,
            10 * DEFAULT_MAX_PROVER_EMISSION_PER_WEIGHT
        );
        assert!(low_vol.proof_network_share < era0_hourly * 20 / 100);

        // 4. High-volume epoch (>= 20,000 verified txs across 2 distinct provers) hits exact 20% cap.
        let high_vol = compute_five_pillar_emission(
            0,
            0,
            0,
            &EpochParticipation {
                has_verified_storage_capacity: true,
                has_useful_archive_bytes: true,
                has_bft_consensus_attestations: true,
                has_verified_retrieval_audits: true,
                accepted_batch_seals: vec![
                    VerifiedSealWork {
                        batch_id: [1u8; 32],
                        prover_payout: [0xAA; 32],
                        verified_proof_weight: 15_000,
                    },
                    VerifiedSealWork {
                        batch_id: [2u8; 32],
                        prover_payout: [0xBB; 32],
                        verified_proof_weight: 5_000,
                    },
                ],
                ..Default::default()
            },
        );
        let max_p20 = era0_hourly * PILLAR_PROOF_NETWORK_BPS / BPS_DENOMINATOR;
        assert!(high_vol.proof_network_share <= max_p20);
        assert_eq!(high_vol.proof_network_payouts.len(), 2);
        // Prover AA did 3x the verified work of BB -> earns 3x up to floor-division rounding (<= 2 base units)!
        assert!(
            high_vol.proof_network_payouts[0]
                .2
                .abs_diff(high_vol.proof_network_payouts[1].2 * 3)
                <= 2
        );
        assert_eq!(
            high_vol.proof_network_payouts[0].2 + high_vol.proof_network_payouts[1].2,
            high_vol.proof_network_share
        );
        assert_eq!(high_vol.total_accrued + high_vol.unminted_remainder, era0_hourly);

        // 5. Cumulative across all 64 halving eras NEVER exceeds 60M FORT!
        let mut total_64_eras: u128 = 0;
        for era in 0..64u64 {
            let hourly = epoch_ceiling(era * ERA_EPOCHS, total_64_eras, 0);
            total_64_eras += hourly * u128::from(ERA_EPOCHS);
        }
        assert!(total_64_eras <= REWARDS_POOL_CAP);
        assert_eq!(REWARDS_POOL_CAP - total_64_eras, 4_235_520);
    }

    #[test]
    fn fip104_supply_snapshot_invariants_and_v05_quote() {
        let mut s = SupplySnapshot::genesis_baseline(MAINNET_CHAIN_ID);
        assert!(s.verify_invariants().is_ok());
        assert_eq!(s.genesis_initial_minted, 0);
        assert_eq!(s.total_emitted, 0);
        assert_eq!(s.issued_net_of_burns, 0);

        // Vested release enters certified supply only as vesting contracts release
        let released = 1_000_000 * FORT;
        let s_rel = s
            .apply_block_transition_with_releases(MAINNET_CHAIN_ID, 0, 0, [released, 0, 0, 0, 0])
            .unwrap();
        assert_eq!(s_rel.grexie_treasury_emitted, released);
        assert_eq!(s_rel.total_emitted, released);
        assert_eq!(s_rel.issued_net_of_burns, released);

        // Exceeding 60M validator cap MUST fail!
        s.validator_pending_liabilities = REWARDS_POOL_CAP + 1;
        assert!(s.verify_invariants().is_err());

        // v0.5 quote scales prover_fee linearly with proof_weight on 4314 & 4134
        let q1 = quote_v05(
            QuoteRequest {
                chain_id: FINAL_TESTNET_CHAIN_ID,
                operation: ShieldedTransfer,
                tip: 5,
                max_total: u128::MAX,
            },
            1,
        )
        .unwrap();
        let q4 = quote_v05(
            QuoteRequest {
                chain_id: FINAL_TESTNET_CHAIN_ID,
                operation: ShieldedTransfer,
                tip: 5,
                max_total: u128::MAX,
            },
            4,
        )
        .unwrap();
        assert_eq!(q4.prover_fee_escrow, q1.prover_fee_escrow * 4);
        assert_eq!(q1.total, TRANSFER + PROVER_FEE_PER_WEIGHT + 5);
    }

    #[test]
    fn node_l01_pro_rata_caps_extreme_proof_weight_without_overflow_distortion() {
        let out = compute_five_pillar_emission(
            0,
            0,
            0,
            &EpochParticipation {
                accepted_batch_seals: vec![
                    VerifiedSealWork {
                        batch_id: [1u8; 32],
                        prover_payout: [0x11; 32],
                        verified_proof_weight: u64::MAX,
                    },
                    VerifiedSealWork {
                        batch_id: [2u8; 32],
                        prover_payout: [0x22; 32],
                        verified_proof_weight: MAX_SEAL_VERIFIED_PROOF_WEIGHT,
                    },
                ],
                ..Default::default()
            },
        );
        // Both seals are capped at MAX_SEAL_VERIFIED_PROOF_WEIGHT -> equal 50/50 split!
        assert_eq!(out.unique_verified_proof_weight, 2 * u128::from(MAX_SEAL_VERIFIED_PROOF_WEIGHT));
        assert_eq!(out.proof_network_payouts.len(), 2);
        assert_eq!(out.proof_network_payouts[0].2, out.proof_network_payouts[1].2);
        assert_eq!(out.total_accrued + out.unminted_remainder, out.epoch_ceiling);
    }

    #[test]
    fn monetary_003_verify_invariants_for_chain_with_ext_checks_issued_net_of_burns() {
        let mut s = SupplySnapshot::genesis_baseline(MAINNET_CHAIN_ID);
        s.grexie_treasury_emitted = 1_000;
        s.total_emitted = 1_000;
        s.total_base_fee_burned = 100;
        s.issued_net_of_burns = 950; // drifted from 1000 - 100 = 900!
        let ext = fort_state::SupplyStateExt::default();
        assert!(
            s.verify_invariants_for_chain_with_ext(MAINNET_CHAIN_ID, &ext)
                .is_err(),
            "MONETARY-003: verify_invariants_for_chain_with_ext must reject issued_net_of_burns != total_emitted - total_burns"
        );
        s.issued_net_of_burns = 900;
        assert!(s
            .verify_invariants_for_chain_with_ext(MAINNET_CHAIN_ID, &ext)
            .is_ok());
    }
}
