//! FIP-100 draft resource pricing. No network lookup or wall clock in fee calculation.
//! These quotes are for calibration only until a separate upgrade activates a schedule.
use crate::{LocalFeeMarket, MAX_TX_GAS, MAX_TX_SERIALIZED_BYTES};
use anyhow::{ensure, Context, Result};
use fort_crypto::Address;
use fort_state::treasury::MAINNET_CHAIN_ID;
use serde_json::{json, Value};

pub const MODEL: &str = "resource-v1";
pub const SIMPLE_CALL_FUEL: u64 = 100_000;
// Each target is in 10^-7 USD. Never interpret these numbers as FORT base units.
const TRANSFER: u128 = 5;
const CALL: u128 = 10;
const DEPLOY: u128 = 25_000;
const PER_BYTE: u128 = 1;
const EXAMPLE_BYTES: u64 = 64 * 1024;

#[derive(Debug, Clone, Copy)]
pub enum Operation {
    ShieldedTransfer,
    ContractCall { target: Address, fuel_limit: u64 },
    ContractDeploy { code_bytes: u64 },
}

/// Only integer FORT rates and the activation window belong in a future approved schedule.
#[derive(Debug, Clone, Copy)]
pub struct Schedule {
    pub revision: u64,
    pub valid_from: u64,
    pub valid_until: u64,
    pub transfer: u128,
    pub simple_call: u128,
    pub deploy: u128,
    pub per_byte: u128,
}

#[derive(Debug, Clone, Copy)]
pub struct QuoteRequest {
    pub chain_id: u64,
    pub height: u64,
    pub revision: u64,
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

fn ceil_ratio(value: u128, factor: u128, divisor: u128) -> Result<u128> {
    ensure!(divisor > 0, "zero divisor");
    Ok(value
        .checked_mul(factor)
        .context("fee overflow")?
        .div_ceil(divisor))
}

/// Client-side spending limit. Budget in 1e-7 USD, independent observation in microdollars/FORT.
/// Round down, including when the budget cannot buy one base unit. Never used by consensus.
pub fn budget_cap(budget: u64, observed_micros: u64) -> Result<u128> {
    ensure!(observed_micros > 0, "missing price for spending limit");
    Ok(u128::from(budget) * 100_000_000_000_000_000 / u128::from(observed_micros))
}

impl Schedule {
    /// Offline tool input in millionths of USD per FORT. Never read in block execution.
    pub fn calibrate(
        revision: u64,
        valid_from: u64,
        valid_until: u64,
        micros: u64,
    ) -> Result<Self> {
        let rate = |x| ceil_ratio(x, 100_000_000_000_000_000, u128::from(micros));
        let schedule = Self {
            revision,
            valid_from,
            valid_until,
            transfer: rate(TRANSFER)?,
            simple_call: rate(CALL)?,
            deploy: rate(DEPLOY)?,
            per_byte: rate(PER_BYTE)?,
        };
        schedule.validate()?;
        Ok(schedule)
    }

    fn validate(&self) -> Result<()> {
        ensure!(
            self.revision > 0 && self.valid_from <= self.valid_until,
            "invalid schedule"
        );
        ensure!(
            [self.transfer, self.simple_call, self.deploy, self.per_byte]
                .into_iter()
                .all(|rate| rate > 0),
            "unpriced resource"
        );
        Ok(())
    }

    /// Use one schedule and one pre-block snapshot. Charge only a call's own hotspot.
    pub fn quote(&self, market: &LocalFeeMarket, request: QuoteRequest) -> Result<Quote> {
        self.validate()?;
        ensure!(
            request.chain_id == MAINNET_CHAIN_ID,
            "draft targets chain 4134"
        );
        ensure!(
            request.revision == self.revision
                && (self.valid_from..=self.valid_until).contains(&request.height),
            "stale schedule"
        );
        let base = match request.operation {
            Operation::ShieldedTransfer => self.transfer,
            Operation::ContractDeploy { code_bytes } => {
                ensure!(
                    (1..=MAX_TX_SERIALIZED_BYTES as u64).contains(&code_bytes),
                    "invalid code size"
                );
                self.per_byte
                    .checked_mul(u128::from(code_bytes))
                    .and_then(|bytes| self.deploy.checked_add(bytes))
                    .context("deployment fee overflow")?
            }
            Operation::ContractCall { target, fuel_limit } => {
                ensure!((1..=MAX_TX_GAS).contains(&fuel_limit), "invalid fuel limit");
                let metered = ceil_ratio(
                    self.simple_call,
                    fuel_limit.max(SIMPLE_CALL_FUEL).into(),
                    SIMPLE_CALL_FUEL.into(),
                )?;
                let local = market.base_fee_for(Some(target));
                ensure!(local >= market.min_base_fee, "invalid local fee");
                ceil_ratio(metered, local, market.min_base_fee)?
            }
        };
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
}

/// Read-only reference values, deliberately independent of the serving chain's active fees.
pub fn preview(serving_chain: u64) -> Value {
    use fort_state::{
        treasury::GREXIE_PRIVATE_SALE_CAP,
        vesting::{CAPS, FORT},
    };
    json!({
        "model": MODEL, "active": false, "serving_chain_id": serving_chain,
        "target_chain_id": MAINNET_CHAIN_ID, "calibration_phase": "v0.7",
        "status": "provisional_targets", "automatic_repricing": false,
        "ordinary_load": {
            "unit": "1e-7 USD", "transfer": TRANSFER, "simple_call": CALL,
            "simple_call_fuel": SIMPLE_CALL_FUEL, "deploy_base": DEPLOY, "per_code_byte": PER_BYTE,
            "example_code_bytes": EXAMPLE_BYTES, "example_deploy": DEPLOY + PER_BYTE * EXAMPLE_BYTES as u128,
        },
        "grexie_private_sale": {
            "source": "grexie_treasury", "unit": "FORT",
            "treasury": CAPS[0] / FORT, "initial": CAPS[0] / 10 / FORT,
            "maximum": GREXIE_PRIVATE_SALE_CAP / FORT, "additional_issuance": 0,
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
            revision: 7,
            height: 100,
            operation,
            tip: 0,
            max_total: u128::MAX,
        }
    }

    #[test]
    fn calibration_and_precision() {
        let m = LocalFeeMarket::default();
        let target = Address([1; 32]);
        for (micros, transfer, call, deploy) in [
            (
                10_000_000,
                50_000_000_000,
                100_000_000_000,
                905_360_000_000_000,
            ),
            (80_000_000_000, 6_250_000, 12_500_000, 113_170_000_000),
        ] {
            let s = Schedule::calibrate(7, 100, 101, micros).unwrap();
            for (op, expected) in [
                (ShieldedTransfer, transfer),
                (
                    ContractCall {
                        target,
                        fuel_limit: SIMPLE_CALL_FUEL,
                    },
                    call,
                ),
                (
                    ContractDeploy {
                        code_bytes: EXAMPLE_BYTES,
                    },
                    deploy,
                ),
            ] {
                assert_eq!(s.quote(&m, request(op)).unwrap().total, expected);
            }
        }
        let p = preview(4080);
        assert_eq!(p["active"], false);
        assert_eq!(p["ordinary_load"]["example_deploy"], 90536);
        assert_eq!(p["grexie_private_sale"]["maximum"], 400000);
        assert_eq!(
            Schedule::calibrate(7, 100, 101, 3).unwrap().per_byte,
            33_333_333_333_333_334
        );
        assert!(Schedule::calibrate(0, 100, 101, 1).is_err());
        assert!(Schedule::calibrate(7, 101, 100, 1).is_err());
        assert!(Schedule::calibrate(7, 100, 101, 0).is_err());
    }

    #[test]
    fn price_jump_requires_repricing_or_refusal() {
        let m = LocalFeeMarket::default();
        let old = Schedule::calibrate(7, 100, 101, 10_000_000).unwrap();
        let new = Schedule::calibrate(8, 102, 103, 100_000_000_000).unwrap();
        for (op, budget, expected) in [
            (ShieldedTransfer, 5, 5_000_000),
            (
                ContractCall {
                    target: Address([1; 32]),
                    fuel_limit: SIMPLE_CALL_FUEL,
                },
                10,
                10_000_000,
            ),
        ] {
            let max_total = budget_cap(budget, 100_000_000_000).unwrap();
            assert_eq!(max_total, expected);
            let q = QuoteRequest {
                max_total,
                ..request(op)
            };
            assert!(old.quote(&m, q).is_err());
            let updated = QuoteRequest {
                height: 102,
                revision: 8,
                ..q
            };
            assert_eq!(new.quote(&m, updated).unwrap().total, expected);
            assert!(new.quote(&m, QuoteRequest { tip: 1, ..updated }).is_err());
        }
        assert_eq!(budget_cap(1, 3).unwrap(), 33_333_333_333_333_333);
        assert!(budget_cap(1, 0).is_err());
        assert_eq!(budget_cap(1, u64::MAX).unwrap(), 0);
    }

    #[test]
    fn local_congestion_and_limits() {
        let hot = Address([1; 32]);
        let cold = Address([2; 32]);
        let m = LocalFeeMarket::from_persisted(10, [(hot, 15)].into_iter().collect());
        let s = Schedule::calibrate(7, 99, 100, 10_000_000).unwrap();
        let call = |target| {
            request(ContractCall {
                target,
                fuel_limit: 150_000,
            })
        };
        assert_eq!(s.quote(&m, call(hot)).unwrap().total, 225_000_000_000);
        assert_eq!(s.quote(&m, call(cold)).unwrap().total, 150_000_000_000);
        let q = QuoteRequest {
            tip: 3,
            max_total: s.transfer + 3,
            ..request(ShieldedTransfer)
        };
        assert_eq!(s.quote(&m, q).unwrap().total, q.max_total);
        for bad in [
            QuoteRequest {
                max_total: q.max_total - 1,
                ..q
            },
            QuoteRequest {
                tip: u128::MAX,
                ..q
            },
            QuoteRequest { height: 98, ..q },
            QuoteRequest { height: 101, ..q },
            QuoteRequest { revision: 8, ..q },
            QuoteRequest {
                chain_id: 4080,
                ..q
            },
            QuoteRequest {
                chain_id: 4314,
                ..q
            },
            request(ContractCall {
                target: hot,
                fuel_limit: 0,
            }),
            request(ContractCall {
                target: hot,
                fuel_limit: MAX_TX_GAS + 1,
            }),
            request(ContractDeploy { code_bytes: 0 }),
            request(ContractDeploy {
                code_bytes: MAX_TX_SERIALIZED_BYTES as u64 + 1,
            }),
        ] {
            assert!(s.quote(&m, bad).is_err());
        }
        let overflow = Schedule {
            per_byte: u128::MAX,
            ..s
        };
        assert!(overflow
            .quote(&m, request(ContractDeploy { code_bytes: 2 }))
            .is_err());
        let rounding = Schedule {
            simple_call: 3,
            ..s
        };
        assert_eq!(
            rounding
                .quote(
                    &m,
                    request(ContractCall {
                        target: hot,
                        fuel_limit: 100_001
                    })
                )
                .unwrap()
                .base,
            6
        );
    }
}
