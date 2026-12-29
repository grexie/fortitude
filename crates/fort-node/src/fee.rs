use fort_crypto::Address;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// EIP-1559-style Local Fee Market computed strictly in `u128` integer arithmetic.
///
/// Tracks congestion per hot account / contract address so one busy dApp cannot spike
/// gas costs for unrelated transactions or native `FORT` transfers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalFeeMarket {
    pub min_base_fee: u128,
    pub target_gas_per_hotspot: u64,
    pub max_change_denominator: u128,
    hotspot_base_fees: BTreeMap<Address, u128>,
}

impl Default for LocalFeeMarket {
    fn default() -> Self {
        Self {
            min_base_fee: 10, // ultra-low gas: fractions of a cent in base units
            target_gas_per_hotspot: 5_000_000,
            max_change_denominator: 8, // +/- 12.5% per block
            hotspot_base_fees: BTreeMap::new(),
        }
    }
}

impl LocalFeeMarket {
    /// Reconstructs a `LocalFeeMarket` from persisted durable `ChainMeta` (`[P0-03]`).
    pub fn from_persisted(min_base_fee: u128, hotspot_base_fees: BTreeMap<Address, u128>) -> Self {
        Self {
            min_base_fee: min_base_fee.max(1),
            hotspot_base_fees,
            ..Self::default()
        }
    }

    /// Returns a cloned sorted map of active hotspot base fees for durable persistence.
    pub fn hotspot_base_fees(&self) -> BTreeMap<Address, u128> {
        self.hotspot_base_fees.clone()
    }

    /// Applies an activated protocol upgrade's minimum base fee floor.
    pub fn set_min_base_fee(&mut self, min_base_fee: u128) {
        self.min_base_fee = min_base_fee.max(1);
        self.hotspot_base_fees.retain(|_, fee| *fee > self.min_base_fee);
    }

    /// Returns the current base fee per gas unit for `target` (or global minimum if cold).
    pub fn base_fee_for(&self, target: Option<Address>) -> u128 {
        match target {
            Some(addr) => self
                .hotspot_base_fees
                .get(&addr)
                .copied()
                .unwrap_or(self.min_base_fee),
            None => self.min_base_fee,
        }
    }

    /// Bounded per-contract hotspot congestion multiplier in basis points (`10_000` = 1.0× up to
    /// `100_000` = 10.0×), enabling local hotspot surge pricing even under V11+ `fixed_resource_fees`
    /// without penalizing unrelated cold contracts or pure shielded transfers (`MONETARY-013`).
    pub fn hotspot_multiplier_bps(&self, target: Option<Address>) -> u128 {
        const BPS_BASE: u128 = 10_000;
        const MAX_HOTSPOT_BPS: u128 = 100_000; // capped at 10×
        let Some(addr) = target else {
            return BPS_BASE;
        };
        let Some(&hot_fee) = self.hotspot_base_fees.get(&addr) else {
            return BPS_BASE;
        };
        let min_f = self.min_base_fee.max(1);
        if hot_fee <= min_f {
            return BPS_BASE;
        }
        hot_fee
            .saturating_mul(BPS_BASE)
            .checked_div(min_f)
            .unwrap_or(MAX_HOTSPOT_BPS)
            .clamp(BPS_BASE, MAX_HOTSPOT_BPS)
    }

    /// Computes `(gas_paid, base_fee_burned, priority_tip)` strictly in `u128` integer math.
    pub fn split_fee(&self, target: Option<Address>, fuel_consumed: u64, gas_price: u128) -> (u128, u128, u128) {
        let base_fee = self.base_fee_for(target);
        let effective_price = gas_price.max(base_fee);
        let gas_u128 = fuel_consumed as u128;
        let total = effective_price.saturating_mul(gas_u128);
        let burned = base_fee.saturating_mul(gas_u128).min(total);
        let tip = total.saturating_sub(burned);
        (total, burned, tip)
    }

    /// Updates local hotspot base fees after a block executes (strictly integer `u128` math).
    pub fn update_after_block(&mut self, gas_by_target: &BTreeMap<Address, u64>) {
        let target_gas = self.target_gas_per_hotspot.max(1) as u128;
        let denom = self.max_change_denominator.max(1);

        // Cool down any previously hot targets not touched in this block.
        let tracked: Vec<Address> = self.hotspot_base_fees.keys().copied().collect();
        for addr in tracked {
            let used = gas_by_target.get(&addr).copied().unwrap_or(0) as u128;
            let cur = self.hotspot_base_fees.get(&addr).copied().unwrap_or(self.min_base_fee);
            let next = Self::adjust_fee(cur, used, target_gas, denom, self.min_base_fee);
            if next <= self.min_base_fee {
                self.hotspot_base_fees.remove(&addr);
            } else {
                self.hotspot_base_fees.insert(addr, next);
            }
        }

        // Heat up newly congested targets.
        for (addr, used) in gas_by_target {
            if !self.hotspot_base_fees.contains_key(addr) && (*used as u128) > target_gas {
                let next = Self::adjust_fee(
                    self.min_base_fee,
                    *used as u128,
                    target_gas,
                    denom,
                    self.min_base_fee,
                );
                if next > self.min_base_fee {
                    self.hotspot_base_fees.insert(*addr, next);
                }
            }
        }
    }

    fn adjust_fee(cur: u128, used: u128, target: u128, denom: u128, min_fee: u128) -> u128 {
        if used > target {
            let delta = cur
                .saturating_mul(used - target)
                / target
                / denom;
            cur.saturating_add(delta.max(1))
        } else if used < target {
            let delta = cur
                .saturating_mul(target - used)
                / target
                / denom;
            // Ensure integer truncation never stalls `cur` permanently above `min_fee` (`MONETARY-013`).
            cur.saturating_sub(delta.max(1)).max(min_fee)
        } else {
            cur
        }
    }
}
