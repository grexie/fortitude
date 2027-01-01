//! FIP-101 / FIP-116 / FIP-119 shared integer multi-horizon vesting schedule (Mainnet 4134 &
//! Maranaia 4314), also compiled into the WASI vesting component.
//!
//! - Role `0` (`grexie_treasury`): `8,000,000 FORT` (`8.0%`, `80%` of Grexie's 10M share),
//!   **350,000 FORT** automatic genesis release (`ROLE0_INITIAL_RELEASE_FORT`) + **7,650,000 FORT**
//!   **10-year** linear vesting (`TERM_MS_10Y`), sole exception retaining a 10-year horizon.
//! - Grexie Genesis Liquidity Pool (`grexie_liquidity_pool`, immutable `FortitudeLiquidityPool`,
//!   `FIP-119`): `500,000 FORT` (`0.5%`, `5%` of Grexie's 10M share), immediate at genesis in
//!   host-owned FIP-115 custody; strictly requires mandatory 4-field public on-chain disclosure
//!   (including pinned GitHub commit rationale URL & SHA3-256 hash) for every outflow.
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
//! - Role `3` (`security_research`): `7,000,000 FORT` (`7%`), **20-year** linear vesting (`TERM_MS_20Y`),
//!   split **70% / 30%** at the protocol host (`FIP-120`, Protocol V18+):
//!   * **70% (`4,900,000 FORT` lifetime; `490,000 FORT` Block-0; `220,500 FORT/yr`)** -> Grants DAO Pool 3 (Community Audits)
//!   * **30% (`2,100,000 FORT` lifetime; `210,000 FORT` Block-0 split 50/50 into `105,000` pre-mainnet + `105,000` post-mainnet; `94,500 FORT/yr`)** -> `FortitudeBugBountyProxy`
//! - Role `4` (`sponsored_transactions`): `2,000,000 FORT` (`2%`), **20-year** linear vesting (`TERM_MS_20Y`).
//!
//! Total genesis allocation: `40,000,000 FORT` (`350k` Grexie Dev initial release automatically
//! released at Block 0 directly into the genesis shielded note tree + `500k` Grexie Genesis
//! Liquidity Pool custody + `500k` Grexie Advisory Pool custody + `1M` Grexie Investor Pool custody
//! + `7.65M` Grexie Dev locked over 10y + `30M` security/ecosystem/community/sponsored across 4
//! contracts: `2.79M` Grants DAO + `210k` Bug Bounty = `3M` immediately available at genesis + `27M`
//! locked over 20y). Total genesis float: `3,850,000 FORT`
//! (`350k` Grexie Dev + `500k` Liquidity Pool + `2.79M` Grants DAO + `210k` Bug Bounty).
pub const CONFIG: &[u8] = b"fip101:v1:config";
pub const RELEASED: &[u8] = b"fip101:v1:released";
/// Host-only storage key on Role 3 vesting contract tracking any DAO Pool 3 audits share already
/// credited to `dao_addr` custody by a `FortitudeBugBountyProxy` `FORT101V(3)` pull, drained on
/// the next `FortitudeGrantsDAO._pullV(3)` call so `poolAvailable[3]` stays exact to 1 base unit.
pub const POOL3_DAO_PENDING_CREDIT: &[u8] = b"fip120:v1:dao_pool3_pending";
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
/// Total genesis vesting & pool principal across all FIP-101 / FIP-116 / FIP-119 genesis allocations (`40,000,000 FORT`).
pub const TOTAL_GENESIS_VESTING_FORT: u128 = 40_000_000 * FORT;
/// Grexie Genesis Liquidity Pool principal (`5%` of 10M Grexie Treasury = `500,000 FORT`, `FIP-119`).
pub const LIQUIDITY_POOL_CAP: u128 = 500_000 * FORT;
/// Grexie Advisory Pool principal (`5%` of 10M Grexie Treasury = `500,000 FORT`).
pub const ADVISORY_POOL_CAP: u128 = 500_000 * FORT;
/// Grexie Investor Pool principal (`10%` of 10M Grexie Treasury = `1,000,000 FORT`).
pub const INVESTOR_POOL_CAP: u128 = 1_000_000 * FORT;
/// Combined Grexie Liquidity + Advisory + Investor Pool principal (`20%` of 10M Grexie Treasury = `2,000,000 FORT`).
pub const GREXIE_POOLS_TOTAL_CAP: u128 =
    LIQUIDITY_POOL_CAP + ADVISORY_POOL_CAP + INVESTOR_POOL_CAP;
pub const CAPS: [u128; 5] = [
    8_000_000 * FORT,  // 0: grexie_treasury (8.0% = 80% of 10M Grexie share, 350K genesis + 7.65M over 10y)
    15_000_000 * FORT, // 1: ecosystem_grants (15%, 20y)
    6_000_000 * FORT,  // 2: community_adoption (6%, 20y)
    7_000_000 * FORT,  // 3: security_research (7%, 20y)
    2_000_000 * FORT,  // 4: sponsored_transactions (2%, 20y)
];
/// Initial genesis release tranche of Role 0 Grexie Development Treasury (`350,000 FORT`, NOT `CAPS[0] / 10`),
/// automatically released at Block 0 directly into the genesis shielded note tree for
/// `fort-fip101-grexie-treasury` so Mainnet (`4134`) has zero Block-1 gas bootstrap deadlock
/// without any premine. The remaining `500,000 FORT` of the historical `850,000 FORT` initial
/// tranche is ring-fenced inside the immutable `FIP-119` `FortitudeLiquidityPool`.
pub const ROLE0_INITIAL_RELEASE_FORT: u128 = 350_000 * FORT;
/// Total Block-0 Grexie emission counted in `SupplyState.grexie_treasury_emitted` (`2,350,000 FORT`):
/// `350,000` Role 0 genesis note + `500,000` Liquidity Pool custody + `500,000` Advisory Pool custody
/// + `1,000,000` Investor Pool custody.
/// Lifetime Role 0 linear releases (`7,650,000`) bring lifetime `grexie_treasury_emitted` to exactly `10,000,000 FORT`.
pub const GREXIE_GENESIS_EMITTED_FORT: u128 = ROLE0_INITIAL_RELEASE_FORT + GREXIE_POOLS_TOTAL_CAP;
/// Initial 10% releasable slice of Role 3 (`security_research`, `700,000 FORT`), split 70/30 at
/// Block 0 on Protocol V18+ (`490,000` Grants DAO Pool 3 + `210,000` `FortitudeBugBountyProxy`).
pub const ROLE3_INITIAL_RELEASE_FORT: u128 = CAPS[3] / 10;
/// `FIP-120` Protocol V18+ Bug Bounty lifetime cap (`30%` of Role 3 = `2,100,000 FORT`).
pub const BUG_BOUNTY_LIFETIME_CAP: u128 = 2_100_000 * FORT;
/// `FIP-120` Protocol V18+ Grants DAO Pool 3 Community Audits lifetime cap (`70%` of Role 3 = `4,900,000 FORT`).
pub const DAO_POOL3_AUDITS_LIFETIME_CAP: u128 = 4_900_000 * FORT;
/// `FIP-120` Block-0 Bug Bounty total custody (`30%` of `700,000` = `210,000 FORT`).
pub const BUG_BOUNTY_GENESIS_FORT: u128 = 210_000 * FORT;
/// `FIP-120` Block-0 Bug Bounty pre-mainnet bucket (`50%` of `210,000` = `105,000 FORT`).
pub const BUG_BOUNTY_GENESIS_PRE_MAINNET_FORT: u128 = 105_000 * FORT;
/// `FIP-120` Block-0 Bug Bounty post-mainnet bucket (`50%` of `210,000` = `105,000 FORT`).
pub const BUG_BOUNTY_GENESIS_POST_MAINNET_FORT: u128 = 105_000 * FORT;
/// `FIP-120` Block-0 Grants DAO Pool 3 Community Audits custody (`70%` of `700,000` = `490,000 FORT`).
pub const DAO_POOL3_AUDITS_GENESIS_FORT: u128 = 490_000 * FORT;
/// Initial 10% releasable slice of Role 4 Pool 4 (`200,000 FORT`), upper bound for Mainnet Block-0
/// protocol-carved bootstrap sponsor allowance (`MONETARY-006`).
pub const ROLE4_INITIAL_RELEASE_FORT: u128 = CAPS[4] / 10;

/// Exact overflow-safe `FIP-120` Pool 3 host split for any `due: u128`:
/// - Returns `(bounty_share, audits_share)` where:
///   * `bounty_share = floor(due * 3 / 10)` (**30%** -> `FortitudeBugBountyProxy`)
///   * `audits_share = due - bounty_share` (**70%** -> Grants DAO Pool 3)
/// - Exact conservation invariant: `bounty_share + audits_share == due` for EVERY `u128`!
pub const fn split_pool3_release(due: u128) -> (u128, u128) {
    let bounty_share = (due / 10) * 3 + ((due % 10) * 3) / 10;
    let audits_share = due - bounty_share;
    (bounty_share, audits_share)
}

const _: () = assert!(
    ROLE3_INITIAL_RELEASE_FORT == 700_000 * FORT,
    "Role 3 initial release must be 700,000 FORT"
);
const _: () = assert!(
    BUG_BOUNTY_GENESIS_PRE_MAINNET_FORT + BUG_BOUNTY_GENESIS_POST_MAINNET_FORT
        == BUG_BOUNTY_GENESIS_FORT,
    "Bug Bounty genesis buckets must sum to 210,000 FORT (105K + 105K)"
);
const _: () = assert!(
    BUG_BOUNTY_GENESIS_FORT + DAO_POOL3_AUDITS_GENESIS_FORT == ROLE3_INITIAL_RELEASE_FORT,
    "Role 3 Block-0 split (210K Bounty + 490K DAO Audits) must equal 700,000 FORT"
);
const _: () = assert!(
    BUG_BOUNTY_LIFETIME_CAP + DAO_POOL3_AUDITS_LIFETIME_CAP == CAPS[3],
    "Role 3 lifetime split (2.1M Bounty + 4.9M DAO Audits) must equal 7,000,000 FORT"
);
const _: () = assert!(
    split_pool3_release(ROLE3_INITIAL_RELEASE_FORT).0 == BUG_BOUNTY_GENESIS_FORT
        && split_pool3_release(ROLE3_INITIAL_RELEASE_FORT).1 == DAO_POOL3_AUDITS_GENESIS_FORT,
    "split_pool3_release(700K) must yield exact (210K, 490K)"
);
const _: () = assert!(
    split_pool3_release(CAPS[3]).0 == BUG_BOUNTY_LIFETIME_CAP
        && split_pool3_release(CAPS[3]).1 == DAO_POOL3_AUDITS_LIFETIME_CAP,
    "split_pool3_release(7M) must yield exact (2.1M, 4.9M)"
);

const _: () = assert!(
    ROLE0_INITIAL_RELEASE_FORT == 350_000 * FORT,
    "Role 0 initial release must be explicitly 350,000 FORT"
);
const _: () = assert!(
    GREXIE_POOLS_TOTAL_CAP == 2_000_000 * FORT,
    "Grexie pools (500K Liquidity + 500K Advisory + 1M Investor) must sum to 2,000,000 FORT"
);
const _: () = assert!(
    GREXIE_GENESIS_EMITTED_FORT == 2_350_000 * FORT,
    "Grexie Block-0 emitted total (350K Dev + 500K Liquidity + 500K Advisory + 1M Investor) must equal 2,350,000 FORT"
);
const _: () = assert!(
    CAPS[0] + GREXIE_POOLS_TOTAL_CAP == 10_000_000 * FORT,
    "Grexie Development (8.0M) + Liquidity (500K) + Advisory (500K) + Investor (1M) must sum to 10,000,000 FORT"
);
const _: () = assert!(
    CAPS[0] + GREXIE_POOLS_TOTAL_CAP + CAPS[1] + CAPS[2] + CAPS[3] + CAPS[4]
        == TOTAL_GENESIS_VESTING_FORT,
    "FIP-101/116/119 CAPS + Grexie pools must sum to exactly 40,000,000 FORT"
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
///
/// - Role `0` (`grexie_treasury`): starts at `ROLE0_INITIAL_RELEASE_FORT` (`350,000 FORT` at
///   genesis), vesting linearly over `TERM_MS_10Y` (`4,175,000 FORT` at 5y, `8,000,000 FORT` at 10y).
/// - Roles `1..=4` (Fortitude Grants DAO): starts at `cap / 10` (10% at genesis), vesting linearly
///   over `TERM_MS_20Y`.
pub fn vested(role: u8, genesis_ms: u64, block_ms: u64) -> Option<u128> {
    let cap = *CAPS.get(usize::from(role))?;
    let term = term_ms(role)?;
    if block_ms < genesis_ms {
        return Some(0);
    }
    let elapsed = (block_ms - genesis_ms).min(term);
    let initial = if role == 0 {
        ROLE0_INITIAL_RELEASE_FORT
    } else {
        cap / 10
    };
    Some(initial + (cap - initial) * u128::from(elapsed) / u128::from(term))
}
