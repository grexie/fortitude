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

/// Maximum calldata payload passed into a single `delegate-call` (64 KiB).
pub const MAX_DELEGATE_PAYLOAD_BYTES: usize = 65_536;

/// Canonical `SHA3-256("fort:proxy:implementation:v1:")` storage slot.
pub const PROXY_IMPLEMENTATION_SLOT: [u8; 32] = FIP1967_IMPLEMENTATION_SLOT;

/// Canonical `SHA3-256("fort:proxy:admin:v1:")` storage slot.
pub const PROXY_ADMIN_SLOT: [u8; 32] = FIP1967_ADMIN_SLOT;

/// Canonical `SHA3-256("fort:proxy:timelock:v1:")` storage slot.
pub const PROXY_TIMELOCK_SLOT: [u8; 32] = FIP1967_TIMELOCK_SLOT;

/// Canonical `SHA3-256("fort:proxy:frozen:v1:")` storage slot (irreversible immutability lock).
pub const PROXY_FROZEN_SLOT: [u8; 32] = FIP1967_FROZEN_SLOT;

/// Returns `true` if `addr` is one of the five permanently immutable `FIP-101` vesting contracts
/// on Mainnet (`4134`) or Maranaia Testnet (`4314`). Per `FIP-1967` §4, these contracts MUST NEVER
/// participate in proxy `delegate-call`.
pub fn is_immutable_vesting_contract(addr: &Address) -> bool {
    fort_state::is_fip101_vesting_contract(addr)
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

        // Confirm all 5 FIP-101 vesting contracts on Mainnet (4134) and Maranaia (4314) are protected.
        for i in 0..5 {
            assert!(is_immutable_vesting_contract(
                &fort_state::treasury::vesting_contract_address(i)
            ));
            assert!(is_immutable_vesting_contract(
                &fort_state::treasury::vesting_contract_address_for_chain(
                    fort_state::treasury::MARANAIA_CHAIN_ID,
                    i,
                )
            ));
        }
        assert!(!is_immutable_vesting_contract(&Address([0x11; 32])));
    }
}
