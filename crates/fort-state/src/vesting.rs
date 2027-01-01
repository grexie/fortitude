//! FIP-101 / FIP-116 shared integer multi-horizon vesting schedule (Mainnet 4134 & Maranaia 4314),
//! also compiled into the WASI vesting component.
//!
//! - Role `0` (`grexie_treasury`): `8,500,000 FORT` (`8.5%`, `85%` of Grexie's 10M share),
//!   **10-year** linear vesting (`TERM_MS_10Y`), sole exception retaining a 10-year horizon.
//! - Grexie Advisory Pool (`grexie_advisory_pool`, immutable `GrexieVestingPool`): `500,000 FORT`
//!   (`0.5%`, `5%` of Grexie's 10M share), per-advisor **0% initial**, **30-day cliff** on Mainnet
//!   `4134` (`0` ms cliff on Maranaia `4314`), **4-year** linear vesting (`TERM_MS_4Y`), revocable
//!   unvested only (already-vested FORT permanently protected).
//! - Grexie Investor Pool (`grexie_investor_pool`, immutable `GrexieVestingPool`): `1,000,000 FORT`
//!   (`1.0%`, `10%` of Grexie's 10M share), per-investor **0% initial**, **30-day cliff** on Mainnet
//!   `4134` (`0` ms cliff on Maranaia `4314`), **180-day** linear vesting (`TERM_MS_180D`),
//!   strictly irrevocable once added.
//! - Role `1` (`ecosystem_grants`): `15,000,000 FORT` (`15%`), **20-year** linear vesting (`TERM_MS_20Y`).
//! - Role `2` (`community_adoption`): `6,000,000 FORT` (`6%`), **20-year** linear vesting (`TERM_MS_20Y`).
//! - Role `3` (`security_research`): `7,000,000 FORT` (`7%`), **20-year** linear vesting (`TERM_MS_20Y`).
//! - Role `4` (`sponsored_transactions`): `2,000,000 FORT` (`2%`), **20-year** linear vesting (`TERM_MS_20Y`).
//!
//! Total genesis allocation: `40,000,000 FORT` (`850k` Grexie Dev initial 10% automatically released
//! at Block 0 directly into the genesis shielded note tree + `500k` Grexie Advisory Pool custody +
//! `1M` Grexie Investor Pool custody + `7.65M` Grexie Dev locked over 10y + `30M` Fortitude Grants
//! DAO across 4 contracts: `3M` immediately claimable at genesis + `27M` locked over 20y).
pub const CONFIG: &[u8] = b"fip101:v1:config";
pub const RELEASED: &[u8] = b"fip101:v1:released";
/// 30 nominal days in milliseconds (Mainnet 4134 cliff for Grexie Advisory & Investor pools).
pub const POOL_CLIFF_MS_30D: u64 = 2_592_000_000;
/// 180 nominal days in milliseconds (Grexie Investor Pool linear vesting term).
pub const TERM_MS_180D: u64 = 15_552_000_000;
/// 4 nominal 365-day years in milliseconds (Grexie Advisory Pool linear vesting term).
pub const TERM_MS_4Y: u64 = 126_144_000_000;
/// 10 nominal 365-day years in milliseconds (`grexie_treasury`, role `0`).
pub const TERM_MS_10Y: u64 = 315_360_000_000;
/// 20 nominal 365-day years in milliseconds (Fortitude Grants DAO pools, roles `1..=4`).
pub const TERM_MS_20Y: u64 = 630_720_000_000;
/// Alias for the 10-year Grexie Development Treasury term (`TERM_MS_10Y`).
pub const TERM_MS: u64 = TERM_MS_10Y;
pub const FORT: u128 = 1_000_000_000_000_000_000;
/// Total genesis vesting & pool principal across all FIP-101 / FIP-116 genesis allocations (`40,000,000 FORT`).
pub const TOTAL_GENESIS_VESTING_FORT: u128 = 40_000_000 * FORT;
/// Grexie Advisory Pool principal (`5%` of 10M Grexie Treasury = `500,000 FORT`).
pub const ADVISORY_POOL_CAP: u128 = 500_000 * FORT;
/// Grexie Investor Pool principal (`10%` of 10M Grexie Treasury = `1,000,000 FORT`).
pub const INVESTOR_POOL_CAP: u128 = 1_000_000 * FORT;
/// Combined Grexie Advisory + Investor Pool principal (`15%` of 10M Grexie Treasury = `1,500,000 FORT`).
pub const GREXIE_POOLS_TOTAL_CAP: u128 = ADVISORY_POOL_CAP + INVESTOR_POOL_CAP;
pub const CAPS: [u128; 5] = [
    8_500_000 * FORT,  // 0: grexie_treasury (8.5% = 85% of 10M Grexie share, 10y)
    15_000_000 * FORT, // 1: ecosystem_grants (15%, 20y)
    6_000_000 * FORT,  // 2: community_adoption (6%, 20y)
    7_000_000 * FORT,  // 3: security_research (7%, 20y)
    2_000_000 * FORT,  // 4: sponsored_transactions (2%, 20y)
];
/// Initial 10% tranche of Role 0 Grexie Development Treasury (`850,000 FORT`), automatically
/// released at Block 0 directly into the genesis shielded note tree for `fort-fip101-grexie-treasury`
/// so Mainnet (`4134`) has zero Block-1 gas bootstrap deadlock without any premine.
pub const ROLE0_INITIAL_RELEASE_FORT: u128 = CAPS[0] / 10;
/// Total Block-0 Grexie emission counted in `SupplyState.grexie_treasury_emitted` (`2,350,000 FORT`):
/// `850,000` Role 0 genesis note + `500,000` Advisory Pool custody + `1,000,000` Investor Pool custody.
/// Lifetime Role 0 releases (`7,650,000`) bring lifetime `grexie_treasury_emitted` to exactly `10,000,000 FORT`.
pub const GREXIE_GENESIS_EMITTED_FORT: u128 = ROLE0_INITIAL_RELEASE_FORT + GREXIE_POOLS_TOTAL_CAP;
/// Initial 10% releasable slice of Role 4 Pool 4 (`200,000 FORT`), upper bound for Mainnet Block-0
/// protocol-carved bootstrap sponsor allowance (`MONETARY-006`).
pub const ROLE4_INITIAL_RELEASE_FORT: u128 = CAPS[4] / 10;

const _: () = assert!(
    CAPS[0] + GREXIE_POOLS_TOTAL_CAP == 10_000_000 * FORT,
    "Grexie Development (8.5M) + Advisory (500K) + Investor (1M) must sum to 10,000,000 FORT"
);
const _: () = assert!(
    CAPS[0] + GREXIE_POOLS_TOTAL_CAP + CAPS[1] + CAPS[2] + CAPS[3] + CAPS[4]
        == TOTAL_GENESIS_VESTING_FORT,
    "FIP-101/116 CAPS + Grexie pools must sum to exactly 40,000,000 FORT"
);

/// Returns the deterministic vesting horizon in milliseconds for `role`:
/// - `0` (`grexie_treasury`): `TERM_MS_10Y` (10 years)
/// - `1..=4` (Fortitude Grants DAO pools): `TERM_MS_20Y` (20 years)
pub const fn term_ms(role: u8) -> Option<u64> {
    match role {
        0 => Some(TERM_MS_10Y),
        1..=4 => Some(TERM_MS_20Y),
        _ => None,
    }
}

/// Cumulative entitlement at the consensus timestamp. The largest numerator
/// is `13.5M * 10^18 * TERM_MS_20Y = 8.51472e36`, well below `u128::MAX` (~3.40e38).
/// No per-call rounding drift.
pub fn vested(role: u8, genesis_ms: u64, block_ms: u64) -> Option<u128> {
    let cap = *CAPS.get(usize::from(role))?;
    let term = term_ms(role)?;
    if block_ms < genesis_ms {
        return Some(0);
    }
    let elapsed = (block_ms - genesis_ms).min(term);
    let initial = cap / 10;
    Some(initial + (cap - initial) * u128::from(elapsed) / u128::from(term))
}
