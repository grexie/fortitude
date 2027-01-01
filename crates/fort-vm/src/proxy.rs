//! FIP-1967 Standard Upgradeable Proxy & Deterministic `delegate-call` constants & guards.
//!
//! **Intentional Difference from Ethereum EIP-1967 (`SHA3-256` vs `Keccak-256`):**
//! Ethereum EIP-1967 derives its reserved slots using pre-standard `Keccak-256` minus 1.
//! Fortitude's `FIP-1967` deliberately uses standardized **NIST FIPS 202 `SHA3-256`** with
//! explicit `"fort:proxy:*:v1:"` domain prefixes, matching `FIP-4` selector hashing and
//! `solid:crypto-pq` host primitives.

use fort_crypto::{
    Address, FIP1967_ADMIN_SLOT, FIP1967_FROZEN_SLOT, FIP1967_IMPLEMENTATION_SLOT,
    FIP1967_TIMELOCK_SLOT,
};

/// Maximum nested `delegate-call` recursion depth per transaction (`FIP-1967` §2.3).
pub const MAX_DELEGATE_DEPTH: u8 = 8;

/// Maximum calldata payload passed into a single `delegate-call` in Protocol V8–V17 (64 KiB).
pub const MAX_DELEGATE_PAYLOAD_BYTES: usize = 65_536;

/// Maximum calldata payload passed into a single `delegate-call` in Protocol V18+ (512 KiB).
/// Matches `MAX_TX_SERIALIZED_BYTES` so `FIP-1967` upgradeable proxies (such as `DaoUpgradeProxy`
/// fronting `FortitudeGrantsDAO`) can forward `FIP-114` shielded L2 STARK proofs (`<= 256 KiB`).
pub const MAX_DELEGATE_PAYLOAD_BYTES_V18: usize = 512 * 1024;

/// Returns the consensus `delegate-call` payload cap for the active protocol feature gate.
pub const fn max_delegate_payload_bytes(v18_features: bool) -> usize {
    if v18_features {
        MAX_DELEGATE_PAYLOAD_BYTES_V18
    } else {
        MAX_DELEGATE_PAYLOAD_BYTES
    }
}

/// Canonical `SHA3-256("fort:proxy:implementation:v1:")` storage slot.
pub const PROXY_IMPLEMENTATION_SLOT: [u8; 32] = FIP1967_IMPLEMENTATION_SLOT;

/// Canonical `SHA3-256("fort:proxy:admin:v1:")` storage slot.
pub const PROXY_ADMIN_SLOT: [u8; 32] = FIP1967_ADMIN_SLOT;

/// Canonical `SHA3-256("fort:proxy:timelock:v1:")` storage slot.
pub const PROXY_TIMELOCK_SLOT: [u8; 32] = FIP1967_TIMELOCK_SLOT;

/// Canonical `SHA3-256("fort:proxy:frozen:v1:")` storage slot (irreversible immutability lock).
pub const PROXY_FROZEN_SLOT: [u8; 32] = FIP1967_FROZEN_SLOT;

/// Canonical `SHA3-256("fort:proxy:upgrade-eta:v1:")` storage slot used by `GrexieAuthorityRegistryProxy`
/// and `FortitudeBugBountyProxy` to enforce host-level minimum upgrade timelock ETAs (`30d` Mainnet / `1h` Maranaia).
pub fn proxy_upgrade_eta_slot() -> [u8; 32] {
    fort_crypto::sha3_256(b"fort:proxy:upgrade-eta:v1:")
}

/// Canonical `SHA3-256("fort:proxy:bounty-registry:v1:")` immutable slot on `FortitudeBugBountyProxy`
/// pinning its `GrexieAuthorityRegistryProxy` address so no upgrade can ever repoint it.
pub fn bounty_registry_slot() -> [u8; 32] {
    fort_crypto::sha3_256(b"fort:proxy:bounty-registry:v1:")
}

/// Minimum host-enforced upgrade timelock (ms) for `GrexieAuthorityRegistryProxy` and
/// `FortitudeBugBountyProxy`:
/// - Mainnet (`4134`): `30` days (`2_592_000_000` ms)
/// - Maranaia (`4314`) / test chains: `1` hour (`3_600_000` ms)
pub const fn min_genesis_proxy_upgrade_timelock_ms(chain_id: u64) -> u64 {
    if chain_id == fort_state::treasury::MAINNET_CHAIN_ID {
        2_592_000_000
    } else {
        3_600_000
    }
}

/// Returns `true` if `addr` is one of the five permanently immutable `FIP-101` vesting contracts
/// on Mainnet (`4134`) or Maranaia Testnet (`4314`).
pub fn is_immutable_vesting_contract(addr: &Address) -> bool {
    fort_state::is_fip101_vesting_contract(addr)
}

/// Returns `true` if `addr` is any of the **8** permanently immutable genesis contracts on Mainnet
/// (`4134`) or Maranaia Testnet (`4314`):
/// - The 5 `FIP-101` `TreasuryVesting` contracts (Roles `0..=4`)
/// - The `FIP-101` `GrexieAdvisoryPool` (`GrexieVestingPool`)
/// - The `FIP-101` `GrexieInvestorPool` (`GrexieVestingPool`)
/// - The `FIP-119` `FortitudeLiquidityPool`
///
/// Per `FIP-1967` §4 & `FIP-119`, NONE of these 8 contracts may EVER participate in proxy
/// `delegate-call` (either as caller or as implementation target). Note that the 3 Grexie custody
/// pools are intentionally NOT included in `fort_state::is_fip101_vesting_contract` so they retain
/// full `FIP-115` host custody support.
pub fn is_immutable_genesis_contract(addr: &Address) -> bool {
    if fort_state::is_fip101_vesting_contract(addr) {
        return true;
    }
    for chain_id in [
        fort_state::treasury::MAINNET_CHAIN_ID,
        fort_state::treasury::MARANAIA_CHAIN_ID,
    ] {
        if *addr == fort_state::treasury::advisory_pool_address_for_chain(chain_id)
            || *addr == fort_state::treasury::investor_pool_address_for_chain(chain_id)
            || *addr == fort_state::treasury::liquidity_pool_address_for_chain(chain_id)
        {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use fort_crypto::sha3_256;

    #[test]
    fn fip1967_slots_match_nist_sha3_256_not_keccak() {
        assert_eq!(
            PROXY_IMPLEMENTATION_SLOT,
            sha3_256(b"fort:proxy:implementation:v1:")
        );
        assert_eq!(PROXY_ADMIN_SLOT, sha3_256(b"fort:proxy:admin:v1:"));
        assert_eq!(PROXY_TIMELOCK_SLOT, sha3_256(b"fort:proxy:timelock:v1:"));
        assert_eq!(PROXY_FROZEN_SLOT, sha3_256(b"fort:proxy:frozen:v1:"));

        // Explicitly confirm they differ from Ethereum's Keccak-256 EIP-1967 implementation slot.
        let eth_eip1967_impl = hex::decode(
            "360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc",
        )
        .unwrap();
        assert_ne!(PROXY_IMPLEMENTATION_SLOT.as_slice(), eth_eip1967_impl.as_slice());

        // Confirm all 5 FIP-101 vesting contracts AND all 3 Grexie pools (8 total) on Mainnet
        // (4134) and Maranaia (4314) are protected against delegate-call, while the 3 Grexie pools
        // remain outside `is_immutable_vesting_contract` so they retain FIP-115 custody!
        for chain_id in [
            fort_state::treasury::MAINNET_CHAIN_ID,
            fort_state::treasury::MARANAIA_CHAIN_ID,
        ] {
            for i in 0..5 {
                let v = fort_state::treasury::vesting_contract_address_for_chain(chain_id, i);
                assert!(is_immutable_vesting_contract(&v));
                assert!(is_immutable_genesis_contract(&v));
            }
            for pool in [
                fort_state::treasury::advisory_pool_address_for_chain(chain_id),
                fort_state::treasury::investor_pool_address_for_chain(chain_id),
                fort_state::treasury::liquidity_pool_address_for_chain(chain_id),
            ] {
                assert!(
                    !is_immutable_vesting_contract(&pool),
                    "Grexie custody pools must remain outside is_fip101_vesting_contract for FIP-115 custody"
                );
                assert!(
                    is_immutable_genesis_contract(&pool),
                    "Grexie custody pools must be covered by is_immutable_genesis_contract"
                );
            }
            let dao = fort_state::treasury::dao_treasury_address_for_chain(chain_id);
            assert!(!is_immutable_genesis_contract(&dao));
        }
        assert!(!is_immutable_vesting_contract(&Address([0x11; 32])));
        assert!(!is_immutable_genesis_contract(&Address([0x11; 32])));
    }
}
