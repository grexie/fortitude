//! FIP-100 draft fixed FORT fees. Preview only. No V6 settlement changes.
use crate::MAX_TX_GAS;
use anyhow::{ensure, Context, Result};
use fort_state::treasury::MAINNET_CHAIN_ID;
use fort_vm::MAX_DEPLOY_CODE_BYTES;
use serde_json::{json, Value};

pub const MODEL: &str = "fixed-fort-v1";
pub const SIMPLE_CALL_FUEL: u64 = 100_000;
pub const TRANSFER: u128 = 50_000_000_000;
pub const CALL: u128 = 100_000_000_000;
pub const DEPLOY: u128 = 250_000_000_000;
pub const PER_BYTE: u128 = 1_000_000;
const EXAMPLE_BYTES: u64 = 64 * 1024;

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

/// All prices are base units. The operation and explicit tip determine the total.
/// The user's maximum is a guard, never permission to spend the difference.
pub fn quote(request: QuoteRequest) -> Result<Quote> {
    ensure!(
        request.chain_id == MAINNET_CHAIN_ID,
        "draft targets chain 4134"
    );
    let base = match request.operation {
        Operation::ShieldedTransfer => TRANSFER,
        Operation::ContractDeploy { code_bytes } => {
            ensure!(
                (1..=MAX_DEPLOY_CODE_BYTES as u64).contains(&code_bytes),
                "invalid code size"
            );
            PER_BYTE
                .checked_mul(u128::from(code_bytes))
                .and_then(|bytes| DEPLOY.checked_add(bytes))
                .context("deployment fee overflow")?
        }
        Operation::ContractCall { fuel_limit } => {
            ensure!((1..=MAX_TX_GAS).contains(&fuel_limit), "invalid fuel limit");
            CALL.checked_mul(fuel_limit.max(SIMPLE_CALL_FUEL).into())
                .context("fee overflow")?
                .div_ceil(u128::from(SIMPLE_CALL_FUEL))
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

/// Publish strings for monetary amounts so all clients preserve integer precision.
pub fn preview(serving_chain: u64) -> Value {
    use fort_state::{
        treasury::GREXIE_PRIVATE_SALE_CAP,
        vesting::{CAPS, FORT},
    };
    json!({
        "model": MODEL, "active": false, "serving_chain_id": serving_chain,
        "target_chain_id": MAINNET_CHAIN_ID, "status": "draft", "automatic_repricing": false,
        "fees": {
            "unit": "FORT base units", "decimals": 18, "transfer": TRANSFER.to_string(),
            "simple_call": CALL.to_string(), "simple_call_fuel": SIMPLE_CALL_FUEL,
            "deploy_base": DEPLOY.to_string(), "per_code_byte": PER_BYTE.to_string(),
            "max_code_bytes": MAX_DEPLOY_CODE_BYTES, "example_code_bytes": EXAMPLE_BYTES,
            "example_deploy": (DEPLOY + PER_BYTE * EXAMPLE_BYTES as u128).to_string(),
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
        // USD in ten-billionths. Only the display conversion uses a price.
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
    }
}
