//! FIP-101 / FIP-116 shared integer multi-horizon vesting schedule (Mainnet 4134 & Maranaia 4314),
//! also compiled into the WASI vesting component.
//!
//! - Role `0` (`grexie_treasury`): `10,000,000 FORT` (`10%`), **10-year** linear vesting (`TERM_MS_10Y`),
//!   sole exception retaining a 10-year horizon.
//! - Role `1` (`ecosystem_grants`): `15,000,000 FORT` (`15%`), **20-year** linear vesting (`TERM_MS_20Y`).
//! - Role `2` (`community_adoption`): `6,000,000 FORT` (`6%`), **20-year** linear vesting (`TERM_MS_20Y`).
//! - Role `3` (`security_research`): `7,000,000 FORT` (`7%`), **20-year** linear vesting (`TERM_MS_20Y`).
//! - Role `4` (`sponsored_transactions`): `2,000,000 FORT` (`2%`), **20-year** linear vesting (`TERM_MS_20Y`).
//!
//! Total genesis vesting principal: `40,000,000 FORT` (`1M` Grexie initial 10% automatically released
//! at Block 0 directly into the genesis shielded note tree + `3M` Fortitude Grants DAO immediately
//! claimable at genesis; `36M` time-locked: `9M` Grexie over 10y + `27M` DAO over 20y).
pub const CONFIG: &[u8] = b"fip101:v1:config";
pub const RELEASED: &[u8] = b"fip101:v1:released";
/// 10 nominal 365-day years in milliseconds (`grexie_treasury`, role `0`).
pub const TERM_MS_10Y: u64 = 315_360_000_000;
/// 20 nominal 365-day years in milliseconds (Fortitude Grants DAO pools, roles `1..=4`).
pub const TERM_MS_20Y: u64 = 630_720_000_000;
/// Alias for the 10-year Grexie Development Treasury term (`TERM_MS_10Y`).
pub const TERM_MS: u64 = TERM_MS_10Y;
pub const FORT: u128 = 1_000_000_000_000_000_000;
/// Total genesis vesting principal across all 5 `FIP-101` / `FIP-116` contracts (`40,000,000 FORT`).
pub const TOTAL_GENESIS_VESTING_FORT: u128 = 40_000_000 * FORT;
pub const CAPS: [u128; 5] = [
    10_000_000 * FORT, // 0: grexie_treasury (10%, 10y)
    15_000_000 * FORT, // 1: ecosystem_grants (15%, 20y)
    6_000_000 * FORT,  // 2: community_adoption (6%, 20y)
    7_000_000 * FORT,  // 3: security_research (7%, 20y)
    2_000_000 * FORT,  // 4: sponsored_transactions (2%, 20y)
];
/// Initial 10% tranche of Role 0 Grexie Development Treasury (`1,000,000 FORT`), automatically
/// released at Block 0 directly into the genesis shielded note tree for `fort-fip101-grexie-treasury`
/// so Mainnet (`4134`) has zero Block-1 gas bootstrap deadlock without any premine.
pub const ROLE0_INITIAL_RELEASE_FORT: u128 = CAPS[0] / 10;
/// Initial 10% releasable slice of Role 4 Pool 4 (`200,000 FORT`), upper bound for Mainnet Block-0
/// protocol-carved bootstrap sponsor allowance (`MONETARY-006`).
pub const ROLE4_INITIAL_RELEASE_FORT: u128 = CAPS[4] / 10;

const _: () = assert!(
    CAPS[0] + CAPS[1] + CAPS[2] + CAPS[3] + CAPS[4] == TOTAL_GENESIS_VESTING_FORT,
    "FIP-101/116 CAPS must sum to exactly 40,000,000 FORT"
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
