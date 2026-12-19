//! Consensus Protocol Upgradeability & Height-Gated Activation Schedule (`[U-01]`–`[U-04]`).
//!
//! Ensures every validator and historical block replay resolves the exact same gas caps,
//! fee floor, and verifier ruleset for any block height, preventing accidental forks across
//! runtime or cryptographic upgrades (e.g., transitioning from Phase 1 devnet to Phase 3 Plonky3 FRI).

use crate::types::{BlockHeader, MAX_TX_GAS};
use serde::{Deserialize, Serialize};

pub const PROTOCOL_VERSION_V1: u32 = 1;
pub const PROTOCOL_VERSION_V2_TESTNET: u32 = 2;

/// Consensus-critical parameters resolved deterministically for a given block height (`[U-02]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolParams {
    pub protocol_version: u32,
    pub max_tx_gas: u64,
    pub max_block_gas: u64,
    pub min_base_fee: u128,
    /// When `true`, blocks MUST carry full post-quantum Plonky3/FRI ZK proofs (mainnet gate).
    pub require_stark_proofs: bool,
}

impl ProtocolParams {
    pub fn v1_devnet() -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION_V1,
            max_tx_gas: MAX_TX_GAS,
            max_block_gas: 50_000_000,
            min_base_fee: 10,
            require_stark_proofs: false,
        }
    }

    pub fn v2_testnet() -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION_V2_TESTNET,
            max_tx_gas: MAX_TX_GAS,
            max_block_gas: 50_000_000,
            min_base_fee: 10,
            require_stark_proofs: false,
        }
    }
}

/// Scheduled protocol upgrade activated deterministically at `activation_height` (`[U-01]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpgradeActivation {
    pub name: String,
    pub activation_height: u64,
    pub params: ProtocolParams,
    /// Optional validator signaling threshold in basis points (e.g. `6667` = 2/3 supermajority).
    pub min_quorum_bps: u16,
}

/// Height-ordered upgrade schedule shared by all consensus validators (`[U-02]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtocolSchedule {
    pub base: ProtocolParams,
    pub upgrades: Vec<UpgradeActivation>,
    /// Optional next protocol version this validator signals readiness for in `BlockHeader.upgrade_signal`.
    pub local_upgrade_signal: Option<u32>,
}

impl Default for ProtocolSchedule {
    fn default() -> Self {
        Self {
            base: ProtocolParams::v1_devnet(),
            upgrades: vec![UpgradeActivation {
                name: "fortitude-v0.1.2-testnet".into(),
                activation_height: 1,
                params: ProtocolParams::v2_testnet(),
                min_quorum_bps: 6667,
            }],
            local_upgrade_signal: None,
        }
    }
}

impl ProtocolSchedule {
    /// Resolves the exact active `ProtocolParams` for `block_height` deterministically.
    pub fn params_for_height(&self, block_height: u64) -> &ProtocolParams {
        let mut active = &self.base;
        for u in &self.upgrades {
            if block_height >= u.activation_height {
                active = &u.params;
            }
        }
        active
    }

    /// Checks whether a sliding window of recent `BlockHeader`s reached `min_quorum_bps`
    /// signaling for `target_version` (`[U-01]` safe coordinated soft/hard-fork activation).
    pub fn signaling_quorum_reached(
        recent_headers: &[BlockHeader],
        target_version: u32,
        min_quorum_bps: u16,
    ) -> bool {
        if recent_headers.is_empty() {
            return false;
        }
        let votes = recent_headers
            .iter()
            .filter(|h| h.upgrade_signal == Some(target_version) || h.protocol_version >= target_version)
            .count();
        // Integer-only basis-point check: votes * 10_000 >= total * min_quorum_bps
        (votes as u128).saturating_mul(10_000)
            >= (recent_headers.len() as u128).saturating_mul(min_quorum_bps as u128)
    }

    /// Validates that a peer's `BlockHeader.protocol_version` matches the expected height ruleset.
    pub fn validate_header_version(&self, header: &BlockHeader) -> anyhow::Result<()> {
        let expected = self.params_for_height(header.height).protocol_version;
        if header.protocol_version != expected {
            anyhow::bail!(
                "consensus protocol_version mismatch at height {}: got {}, expected {}",
                header.height,
                header.protocol_version,
                expected
            );
        }
        Ok(())
    }
}
