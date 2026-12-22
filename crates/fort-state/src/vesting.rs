//! FIP-101 shared integer schedule, also compiled into the WASI component.
pub const CONFIG: &[u8] = b"fip101:v1:config";
pub const RELEASED: &[u8] = b"fip101:v1:released";
pub const TERM_MS: u64 = 315_360_000_000;
pub const FORT: u128 = 1_000_000_000_000_000_000;
pub const CAPS: [u128; 4] = [
    10_000_000 * FORT,
    15_000_000 * FORT,
    10_000_000 * FORT,
    5_000_000 * FORT,
];

/// Cumulative entitlement at the consensus timestamp. The largest numerator
/// is 13.5M * 10^18 * TERM_MS, below u128::MAX. No per-call rounding drift.
pub fn vested(role: u8, genesis_ms: u64, block_ms: u64) -> Option<u128> {
    let cap = *CAPS.get(usize::from(role))?;
    if block_ms < genesis_ms {
        return Some(0);
    }
    let elapsed = (block_ms - genesis_ms).min(TERM_MS);
    let initial = cap / 10;
    Some(initial + (cap - initial) * u128::from(elapsed) / u128::from(TERM_MS))
}
