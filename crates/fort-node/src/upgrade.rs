//! Consensus Protocol Upgradeability, Exact 2/3 Validator Signaling & Pre-Execution Policy (`[U-01]`–`[U-04]`, `[P1-10]`).
//!
//! Ensures every validator, follower, and historical block replay resolves the exact same gas caps,
//! fee floor, and verifier ruleset BEFORE processing a block, gated on BOTH height AND deduplicated
//! distinct-validator >2/3 supermajority signaling (`unique_signers * 3 > validator_set_size * 2`).

use crate::types::{BlockHeader, MAX_TX_GAS};
use fort_crypto::{sha3_256, verify_signature, Address, PqKeypair, SigAlg};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

pub const PROTOCOL_VERSION_V1: u32 = 1;
pub const PROTOCOL_VERSION_V2_TESTNET: u32 = 2;
pub const PROTOCOL_VERSION_V3_020: u32 = 3;
pub const PROTOCOL_VERSION_V4_030: u32 = 4;
pub const PROTOCOL_VERSION_V5_040: u32 = 5;
pub const PROTOCOL_VERSION_V6_042: u32 = 6;
/// Draft Protocol Version 7 enabling canonical FIP-103 fee sponsorship & EVM word slots.
pub const PROTOCOL_VERSION_V7_DRAFT_SPONSORED: u32 = 7;
/// Fortitude v0.5.0 Protocol Version 8 (fresh Chain `4314` testnet / `4134` mainnet):
/// native KoalaBear + Poseidon2 STARKs, V7 word slots + 64 KiB deploy cap,
/// FIP-114 Level 1 host ZK primitives, and FIP-1967 proxy `delegate-call`.
pub const PROTOCOL_VERSION_V8_050_KOALA: u32 = 8;
/// Protocol Version 9 activating `FIP-114` Level 2 programmable `external shielded`
/// KoalaBear ZK-STARK circuits and proof-weight-metered verification (`v0.5.3`+, Chain `4314`).
pub const PROTOCOL_VERSION_V9_FIP114_L2: u32 = 9;
/// Protocol Version 10 (`v0.6.0`, Phase 1 of Option A Mainnet Path):
/// Deterministic leader-rotating multi-operator BFT consensus (`Propose`/`Prepare`/`PreCommit`/`Commit`/`Timeout`),
/// strict `> 2/3` quorum (`floor(2N/3) + 1`), per-height QCs from Block 1 (`certificates_complete: true`),
/// `b"fort:blk:hdr:v4:"` header binding (`round`, `parent_qc_hash`, `evidence_root`, `committee_root`),
/// and on-chain `EquivocationEvidence` validator exclusion.
pub const PROTOCOL_VERSION_V10_BFT: u32 = 10;
/// Protocol Version 11 (`v0.7.0` target): FIP-101 KoalaBear genesis economics, FIP-104 `supply_root`,
/// FIP-100/1559 fee reconciliation, and FIP-114 L2 `noteset` ring-buffer rollover.
pub const PROTOCOL_VERSION_V11_GENESIS_ECON: u32 = 11;
/// Protocol Version 12 (`v0.7.1`): Creator/copier-only contract `init` (`FORTDEP1`, `pending_creator_init`),
/// code-copy deployment from existing contract addresses (`FORTCLN1`), and factory `clone-contract` / `init-cloned`.
pub const PROTOCOL_VERSION_V12_CLONE_INIT: u32 = 12;
/// Protocol Version 13 (`v0.8.0` Feature Freeze):
/// - `FIP-114` Level 3 cross-contract calls (`call-contract` / `static-call`)
/// - `FIP-115` Mode B hidden-amount `CustodyNote` STARKs & cross-contract custody forwarding
/// - Proof Network block-level `batch_seal` consensus (`FIP-100`/`FIP-110`)
/// - Unified KoalaBear Proof-of-Storage (`FIP-102`, `FIP-105`–`112`), distributed archive & `PoR` (`FIP-108`/`113`),
///   and 100-seat storage-weighted BFT (`FIP-109`).
pub const PROTOCOL_VERSION_V13_080: u32 = 13;
/// Protocol Version 14 (`v0.8.3` High-Throughput Proof Network):
/// - Decoupled mempool `KoalaBatchSeal` context (`fort:batch-seal:mempool:v1:`)
/// - Multi-batch block seals (`Block.batch_seals`, up to 4× `Batch1024` = 4,096 shielded txs/block)
/// - Stripped inline leaf proofs under cold-verified `KoalaBatchSeal`s (36× wire reduction)
/// - Auto-resolved deterministic canonical `FTDESC01` verifier descriptors
/// - Expanded `max_txs_per_block = 4,096` and `max_block_gas = 500,000,000` for 1,000+ global TPS
pub const PROTOCOL_VERSION_V14_083: u32 = 14;
/// Protocol Version 15 (`v0.8.8`, `FIP-117` Native Deferred Execution + `STATE_ROOT_V2`):
/// - Native consensus-enforced `defer(timestamp[, gasLimit]) [if (guard)] { ... }`
/// - Reserved consensus execution slots (`1_000 ms/slot`, `32` entries / `16M` fuel per slot)
///   with bounded batch catch-up (`64` entries / `32M` fuel per block) executed in Phase 0
/// - Two-layer defer-context-only continuation opcode authorization with single-entry `FIP-1967` proxy passthrough
/// - Exact `FIP-100`/`FIP-104` deferred escrow accounting (`SupplyStateExt.deferred_escrow_total`)
pub const PROTOCOL_VERSION_V15_088: u32 = 15;
/// Protocol Version 16 (`v0.8.9`, Audit Hardening):
/// - Mandatory `fort:bft:vote:v3:` binding active `committee_root` and consensus `profile` (`DOCS-001`)
/// - Mandatory genesis-bound `DoubleProposal`/`DoubleEnvelope` evidence and v2 proposal envelopes (`CONSENSUS-004`)
/// - Mandatory `genesis_hash` binding on `SystemTx` (`CONSENSUS-006`)
/// - Reject FIP-117 deferred scheduling inside FIP-103 sponsored txs & root-only custody nested defer (`MONETARY-008`)
/// - FIP-117 bounded forward slot-overflow spill & non-refundable horizon/occupancy surcharges (`CONSENSUS-010`)
pub const PROTOCOL_VERSION_V16_089: u32 = 16;
/// Protocol Version 17 (`v0.9.0`, Ecosystem Hardening):
/// - `DEFERRED-001` Option 1: 100% burn of unused `prepaid_fort` on wallet/sponsor-funded timers;
///   custody refund strictly on nested timers funded from contract custody (`funded_from_custody`)
/// - `DEFERRED-002`: subtract `deferred_surcharge_fuel` from EIP-3529 slot-clear rebates
/// - `ZK-001` / `ZK-003`: regenerated V17 `FTDESC01` descriptors with LogUp PoW bits
/// - `ZK-002` / `ZK-004`: unified binary Poseidon2-16 PoRep/PoSt `comm_r` & exact PoRep chunk bounds
/// - `STORAGE-001` / `STORAGE-006`: post-challenge epoch beacon & v2 `kem_alg`-bound note hashing
/// - `PQ-010` / `CONSENSUS-008`: v2 `EncryptedNote::canonical_hash` & scaled `min_beacon_reveals`
pub const PROTOCOL_VERSION_V17_090: u32 = 17;
/// Protocol Version 18 (`v0.9.5`, Wave 1 Hardening & FIP-119 Genesis Liquidity Pool):
/// - Raises inclusive contract deployment bytecode ceiling from `64 KiB` (`65_536` bytes, V7–V17)
///   to `128 KiB` (`131_072` bytes) while preserving exact `65_536` byte enforcement on V7–V17 replay
/// - `FIP-119` immutable Block-0 `FortitudeLiquidityPool` (`500,000 FORT`) and `FIP-101`
///   `8.0M / 350K initial / 500K Liquidity / 500K Advisory / 1M Investor` Grexie treasury split
/// - `P2-5` host Pool 4 sponsorship isolation (unique DAO `sponsor_id` identity & strict `FORT103R` target match)
/// - Host-level `FIP-1967` canonical DAO proxy upgrade immutability guard & 8-contract genesis delegate-call block
pub const PROTOCOL_VERSION_V18_095: u32 = 18;
/// Hardcoded earliest protocol version permitted once Protocol V13 has been achieved (`v0.8.0`).
/// Historical pre-V13 blocks still replay under V1–V12, but once a chain reaches Protocol V13
/// downgrading below V13 is unconditionally prohibited under any circumstances.
pub const MIN_PROTOCOL_VERSION_ONCE_V13_ACHIEVED: u32 = PROTOCOL_VERSION_V13_080;
/// Backwards-compatible alias pointing to `PROTOCOL_VERSION_V13_080`.
pub const PROTOCOL_VERSION_V12_PROOF_NETWORK: u32 = PROTOCOL_VERSION_V13_080;
/// Backwards-compatible alias pointing to `PROTOCOL_VERSION_V13_080`.
pub const PROTOCOL_VERSION_V10_PROOF_NETWORK: u32 = PROTOCOL_VERSION_V13_080;

/// Strict Byzantine Fault Tolerant supermajority quorum (`> 2N/3`):
/// `floor(2N/3) + 1` (`N=1 -> 1`, `N=2 -> 2`, `N=3 -> 3`, `N=4 -> 3`, `N=7 -> 5`, `N=10 -> 7`, `N=21 -> 15`).
pub fn strict_bft_quorum(n: usize) -> usize {
    if n == 0 {
        return 0;
    }
    (2 * n) / 3 + 1
}

/// Resolves the canonical quorum threshold for a given `(chain_id, protocol_version, roster_len)`:
/// - Under Protocol V10+ BFT: strict `> 2/3` (`floor(2N/3) + 1`), scaling cleanly across `N = 1..=21+`.
/// - Under legacy Chain `4080` and pre-BFT `V1..=V9` 3-node PoA (`Chain 4314` v0.5.x): preserves historical `2`-of-`3`.
pub fn effective_quorum_threshold(chain_id: u64, protocol_version: u32, roster_len: usize) -> usize {
    if roster_len == 0 {
        return 1;
    }
    if protocol_version >= PROTOCOL_VERSION_V10_BFT {
        strict_bft_quorum(roster_len)
    } else if chain_id == crate::LEGACY_TESTNET_4080_CHAIN_ID || roster_len <= 3 {
        // [D-MED-03] Preserve legacy 2-of-3 on 3-node PoA while never weakening N=2 to 1-of-2!
        if roster_len == 3 {
            2
        } else {
            strict_bft_quorum(roster_len)
        }
    } else {
        strict_bft_quorum(roster_len)
    }
}

/// Canonical minimum grace delay (`CONSENSUS-005`) for local/devnet chains (`>= MAX_CHAINED_PIPELINE_DEPTH + 1`).
pub const UPGRADE_ACTIVATION_GRACE_BLOCKS: u64 = 4;
/// Operator reaction grace delay on Mainnet Chain `4134` (`1,800` blocks ≈ 1 full epoch / ~1 hour, `CONSENSUS-008`).
pub const UPGRADE_ACTIVATION_GRACE_BLOCKS_MAINNET: u64 = 1_800;
/// Operator reaction grace delay on Testnet Chain `4314` (`16` blocks, `CONSENSUS-008`).
pub const UPGRADE_ACTIVATION_GRACE_BLOCKS_TESTNET: u64 = 16;

/// Returns the deterministic upgrade activation grace delay (blocks) for `chain_id` (`CONSENSUS-008`).
pub const fn upgrade_activation_grace_blocks_for_chain(chain_id: u64) -> u64 {
    match chain_id {
        fort_state::treasury::MAINNET_CHAIN_ID => UPGRADE_ACTIVATION_GRACE_BLOCKS_MAINNET,
        crate::FINAL_TESTNET_CHAIN_ID => UPGRADE_ACTIVATION_GRACE_BLOCKS_TESTNET,
        _ => UPGRADE_ACTIVATION_GRACE_BLOCKS,
    }
}

pub const DEFAULT_MAX_TXS_PER_BLOCK: usize = 1024;

fn default_max_txs_per_block() -> usize {
    DEFAULT_MAX_TXS_PER_BLOCK
}

/// Consensus-critical parameters resolved deterministically BEFORE executing a block (`[U-02]`, `[P1-10]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolParams {
    pub protocol_version: u32,
    pub max_tx_gas: u64,
    pub max_block_gas: u64,
    #[serde(default = "default_max_txs_per_block")]
    pub max_txs_per_block: usize,
    pub min_base_fee: u128,
    /// When `true`, blocks MUST reject mock shielded proofs (production / shared-network gate — `[P0-01]`).
    pub require_stark_proofs: bool,
    /// When `true` (Protocol Version 5+, `[P0-14]`), ALL non-anonymous (`TxKind::Public`) transactions
    /// AND any shielded transaction with positive `disclosed_value > 0` are strictly prohibited at
    /// admission, relay, proposal, and block validation/replay!
    #[serde(default)]
    pub shielded_only: bool,
    /// When `true` (Protocol Version 6+, `[A16]`), proposer priority tips NEVER credit the proposer's
    /// transparent public `Account.balance`; instead, tips settle as either a single verified shielded
    /// proposer note (`Block.proposer_tip_note`) or a deterministic 100% protocol burn!
    #[serde(default)]
    pub shielded_proposer_tips: bool,
    /// When `true` (Draft Protocol Version 7+, `[A15]`), canonical `FIP-103` `fee_sponsor`
    /// transactions are permitted. Strictly `false` across live Chain `4080` (`V1..=V6`).
    #[serde(default)]
    pub allow_fee_sponsorship: bool,
    /// When `true` (Protocol V11+, `FIP-100`), transaction base fees follow deterministic
    /// `fixed-fort-v1` resource pricing instead of `FIP-1559` dynamic local fee markets.
    #[serde(default)]
    pub fixed_resource_fees: bool,
    /// When `true` (Protocol V11+, `FIP-115`), shielded transactions targeting deployed non-`FIP-101`
    /// smart contracts may attach positive `disclosed_value` accepted explicitly via `accept-custody()`.
    #[serde(default)]
    pub allow_fip115_custody: bool,
    /// When `true` (Protocol V12+, `v0.7.1`), enables creator-only contract `init` (`FORTDEP1`),
    /// code-copy deploy from existing contract addresses (`FORTCLN1`), and factory `clone-contract`/`init-cloned`.
    #[serde(default)]
    pub allow_clone_and_creator_init: bool,
    /// When `true` (Protocol V13+, `v0.8.0`), enables `FIP-114` Level 3 cross-contract calls (`call-contract` / `static-call`).
    #[serde(default)]
    pub allow_cross_contract_calls: bool,
    /// When `true` (Protocol V13+, `v0.8.0`), enables `FIP-115` Mode B hidden-amount `CustodyNote` STARKs & forwarding.
    #[serde(default)]
    pub allow_fip115_mode_b: bool,
    /// When `true` (Protocol V13+, `v0.8.0`), enables consensus Proof-of-Storage (`FIP-102`/`105`/`106`/`107`/`111`),
    /// distributed erasure-coded archive & `PoR` (`FIP-108`/`113`), and five-pillar epoch emissions (`FIP-110`/`112`).
    #[serde(default)]
    pub allow_storage_consensus: bool,
    /// When `true` (Protocol V13+, `v0.8.0`), enables `FIP-109` 100-seat storage-weighted BFT committee selection.
    #[serde(default)]
    pub allow_weighted_bft_committee: bool,
    /// When `true` (Protocol V14+, `v0.8.3`), enables multi-batch Proof Network `KoalaBatchSeal`s
    /// (up to 4× `Batch1024` = 4,096 txs/block), mempool-context seals, stripped leaf witnesses
    /// under verified seals, and auto-resolved canonical `FTDESC01` verifier descriptors.
    #[serde(default)]
    pub allow_multi_batch_seal: bool,
    /// When `true` (Protocol V15+, `v0.8.8`, `FIP-117`), enables native deferred execution
    /// (`solid:chain-ctx/deferred@0.1.0`), reserved consensus execution slots, and Phase 0 processing.
    #[serde(default)]
    pub allow_deferred_execution: bool,
}

impl ProtocolParams {
    /// Resolve from the schedule, never from a transaction or a local flag.
    pub(crate) fn check_deployment(&self, kind: &crate::TxKind) -> anyhow::Result<()> {
        if self.protocol_version < PROTOCOL_VERSION_V7_DRAFT_SPONSORED {
            return Ok(());
        }
        match kind {
            crate::TxKind::Shielded(s) if s.deploy_salt.is_some() => {
                if self.allow_clone_and_creator_init {
                    if s.payload.starts_with(b"FORTCLN1") {
                        anyhow::ensure!(
                            s.payload.len() == 72,
                            "FORTCLN1 clone deploy payload must be exactly 72 bytes"
                        );
                        return Ok(());
                    }
                    if s.payload.starts_with(b"FORTDEP1") {
                        anyhow::ensure!(
                            s.payload.len() > 40,
                            "FORTDEP1 deploy envelope missing bytecode"
                        );
                        return fort_vm::check_deploy_code_size_for_protocol(
                            self.protocol_version,
                            &s.payload[40..],
                        );
                    }
                }
                fort_vm::check_deploy_code_size_for_protocol(self.protocol_version, &s.payload)
            }
            crate::TxKind::Public(p) if p.to.is_none() => {
                fort_vm::check_deploy_code_size_for_protocol(self.protocol_version, &p.data)
            }
            _ => Ok(()),
        }
    }

    /// Inclusive consensus contract deployment bytecode ceiling for this protocol version:
    /// `65_536` bytes (`64 KiB`) on V7–V17 historical replay; `131_072` bytes (`128 KiB`) on V18+.
    pub const fn max_deploy_code_bytes(&self) -> usize {
        fort_vm::max_deploy_code_bytes_for_protocol(self.protocol_version)
    }

    pub fn v1_devnet() -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION_V1,
            max_tx_gas: MAX_TX_GAS,
            max_block_gas: 50_000_000,
            max_txs_per_block: DEFAULT_MAX_TXS_PER_BLOCK,
            min_base_fee: 10,
            require_stark_proofs: false,
            shielded_only: false,
            shielded_proposer_tips: false,
            allow_fee_sponsorship: false,
            fixed_resource_fees: false,
            allow_fip115_custody: false,
            allow_clone_and_creator_init: false,
            allow_cross_contract_calls: false,
            allow_fip115_mode_b: false,
            allow_storage_consensus: false,
            allow_weighted_bft_committee: false,
            allow_multi_batch_seal: false,
            allow_deferred_execution: false,
        }
    }

    pub fn v2_testnet() -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION_V2_TESTNET,
            max_tx_gas: MAX_TX_GAS,
            max_block_gas: 50_000_000,
            max_txs_per_block: DEFAULT_MAX_TXS_PER_BLOCK,
            min_base_fee: 10,
            require_stark_proofs: false,
            shielded_only: false,
            shielded_proposer_tips: false,
            allow_fee_sponsorship: false,
            fixed_resource_fees: false,
            allow_fip115_custody: false,
            allow_clone_and_creator_init: false,
            allow_cross_contract_calls: false,
            allow_fip115_mode_b: false,
            allow_storage_consensus: false,
            allow_weighted_bft_committee: false,
            allow_multi_batch_seal: false,
            allow_deferred_execution: false,
        }
    }

    pub fn v3_testnet_020() -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION_V3_020,
            max_tx_gas: MAX_TX_GAS,
            max_block_gas: 50_000_000,
            max_txs_per_block: DEFAULT_MAX_TXS_PER_BLOCK,
            min_base_fee: 10,
            require_stark_proofs: true,
            shielded_only: false,
            shielded_proposer_tips: false,
            allow_fee_sponsorship: false,
            fixed_resource_fees: false,
            allow_fip115_custody: false,
            allow_clone_and_creator_init: false,
            allow_cross_contract_calls: false,
            allow_fip115_mode_b: false,
            allow_storage_consensus: false,
            allow_weighted_bft_committee: false,
            allow_multi_batch_seal: false,
            allow_deferred_execution: false,
        }
    }

    pub fn v4_testnet_030_stark() -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION_V4_030,
            max_tx_gas: MAX_TX_GAS,
            max_block_gas: 50_000_000,
            max_txs_per_block: DEFAULT_MAX_TXS_PER_BLOCK,
            min_base_fee: 10,
            require_stark_proofs: true,
            shielded_only: false,
            shielded_proposer_tips: false,
            allow_fee_sponsorship: false,
            fixed_resource_fees: false,
            allow_fip115_custody: false,
            allow_clone_and_creator_init: false,
            allow_cross_contract_calls: false,
            allow_fip115_mode_b: false,
            allow_storage_consensus: false,
            allow_weighted_bft_committee: false,
            allow_multi_batch_seal: false,
            allow_deferred_execution: false,
        }
    }

    pub fn v5_testnet_040_shielded_only() -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION_V5_040,
            max_tx_gas: MAX_TX_GAS,
            max_block_gas: 50_000_000,
            max_txs_per_block: DEFAULT_MAX_TXS_PER_BLOCK,
            min_base_fee: 10,
            require_stark_proofs: true,
            shielded_only: true,
            shielded_proposer_tips: false,
            allow_fee_sponsorship: false,
            fixed_resource_fees: false,
            allow_fip115_custody: false,
            allow_clone_and_creator_init: false,
            allow_cross_contract_calls: false,
            allow_fip115_mode_b: false,
            allow_storage_consensus: false,
            allow_weighted_bft_committee: false,
            allow_multi_batch_seal: false,
            allow_deferred_execution: false,
        }
    }

    pub fn v6_testnet_042_shielded_tips() -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION_V6_042,
            max_tx_gas: MAX_TX_GAS,
            max_block_gas: 50_000_000,
            max_txs_per_block: DEFAULT_MAX_TXS_PER_BLOCK,
            min_base_fee: 10,
            require_stark_proofs: true,
            shielded_only: true,
            shielded_proposer_tips: true,
            allow_fee_sponsorship: false,
            fixed_resource_fees: false,
            allow_fip115_custody: false,
            allow_clone_and_creator_init: false,
            allow_cross_contract_calls: false,
            allow_fip115_mode_b: false,
            allow_storage_consensus: false,
            allow_weighted_bft_committee: false,
            allow_multi_batch_seal: false,
            allow_deferred_execution: false,
        }
    }

    /// True when Protocol V8 (`v0.5.0` KoalaBear + Poseidon2) rules are active.
    pub fn is_v05_koala(&self) -> bool {
        self.protocol_version >= PROTOCOL_VERSION_V8_050_KOALA
    }

    /// True when `FIP-114` Level 1 (`poseidon2`, `zk.verify`, shielded helpers) host primitives are active.
    pub fn enable_fip114_level1(&self) -> bool {
        self.protocol_version >= PROTOCOL_VERSION_V8_050_KOALA
    }

    /// True when `FIP-1967` deterministic `delegate-call` proxying is active.
    pub fn enable_fip1967_proxy(&self) -> bool {
        self.protocol_version >= PROTOCOL_VERSION_V8_050_KOALA
    }

    /// True when `FIP-114` Level 2 programmable `external shielded` circuit verification is active (V9+).
    pub fn enable_fip114_level2(&self) -> bool {
        self.protocol_version >= PROTOCOL_VERSION_V9_FIP114_L2
    }

    /// True when Multi-Operator BFT Consensus (`v0.6.0`, `FIP-109` / `b"fort:blk:hdr:v4:"`) is active (V10+).
    pub fn enable_bft_consensus(&self) -> bool {
        self.protocol_version >= PROTOCOL_VERSION_V10_BFT
    }

    /// True when Protocol V11 (`v0.7.0`, `FIP-104` `BlockHeader.supply_root` / `b"fort:blk:hdr:v5:"`) is active (V11+).
    pub fn enable_fip104_supply_root(&self) -> bool {
        self.protocol_version >= PROTOCOL_VERSION_V11_GENESIS_ECON
    }

    /// True when Permissionless Proof Network block-level batch seal accounting (`FIP-100`/`FIP-110`) is active (V13+).
    pub fn enable_proof_network(&self) -> bool {
        self.protocol_version >= PROTOCOL_VERSION_V13_080
    }

    /// True when `FIP-114` Level 3 cross-contract calls (`call-contract` / `static-call`) are active (V13+).
    pub fn enable_fip114_level3(&self) -> bool {
        self.allow_cross_contract_calls || self.protocol_version >= PROTOCOL_VERSION_V13_080
    }

    /// True when `FIP-115` Mode B hidden-amount `CustodyNote` STARKs & forwarding are active (V13+).
    pub fn enable_fip115_mode_b(&self) -> bool {
        self.allow_fip115_mode_b || self.protocol_version >= PROTOCOL_VERSION_V13_080
    }

    /// True when V13 Proof-of-Storage / Distributed Archive / PoR / Five-Pillar emissions are active.
    pub fn enable_storage_consensus(&self) -> bool {
        self.allow_storage_consensus || self.protocol_version >= PROTOCOL_VERSION_V13_080
    }

    /// True when V13 `FIP-109` 100-seat storage-weighted BFT committee selection is active.
    pub fn enable_weighted_bft_committee(&self) -> bool {
        self.allow_weighted_bft_committee || self.protocol_version >= PROTOCOL_VERSION_V13_080
    }

    /// True when V14 (`v0.8.3`) multi-batch Proof Network sealing & stripped leaf witnesses are active.
    pub fn enable_multi_batch_seal(&self) -> bool {
        self.allow_multi_batch_seal || self.protocol_version >= PROTOCOL_VERSION_V14_083
    }

    /// True when V15 (`v0.8.8`, `FIP-117`) native deferred execution is active.
    pub fn enable_deferred_execution(&self) -> bool {
        self.allow_deferred_execution || self.protocol_version >= PROTOCOL_VERSION_V15_088
    }

    /// True when V16 (`v0.8.9`) audit hardening rules are active (`DOCS-001`, `CONSENSUS-004`,
    /// `CONSENSUS-006`, `MONETARY-008`, `CONSENSUS-010`).
    pub fn enable_v16_audit_hardening(&self) -> bool {
        self.protocol_version >= PROTOCOL_VERSION_V16_089
    }

    /// True when V17 (`v0.9.0`) hardening rules are active (`DEFERRED-001` Option 1,
    /// `DEFERRED-002`, V17 `FTDESC01`, unified PoRep/PoSt `comm_r`, `STORAGE-001/006`, `PQ-010`).
    pub fn enable_v17_hardening(&self) -> bool {
        self.protocol_version >= PROTOCOL_VERSION_V17_090
    }

    /// True when V18 (`v0.9.5`) rules are active (`128 KiB` deploy cap, FIP-119 Liquidity Pool,
    /// P2-5 Pool 4 sponsor isolation, host DAO proxy immutability guard).
    pub fn enable_v18_features(&self) -> bool {
        self.protocol_version >= PROTOCOL_VERSION_V18_095
    }

    /// Canonical SHA3-256 consensus profile digest bound into `fort:bft:vote:v3:` votes (`FIP-109`, `DOCS-001`).
    pub fn consensus_profile_digest(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(96);
        buf.extend_from_slice(b"fort:bft:profile:v1:");
        buf.extend_from_slice(&self.protocol_version.to_le_bytes());
        buf.extend_from_slice(&self.max_tx_gas.to_le_bytes());
        buf.extend_from_slice(&self.max_block_gas.to_le_bytes());
        buf.extend_from_slice(&(self.max_txs_per_block as u64).to_le_bytes());
        buf.extend_from_slice(&self.min_base_fee.to_le_bytes());
        let flags: u16 = (self.require_stark_proofs as u16)
            | ((self.shielded_only as u16) << 1)
            | ((self.shielded_proposer_tips as u16) << 2)
            | ((self.allow_fee_sponsorship as u16) << 3)
            | ((self.fixed_resource_fees as u16) << 4)
            | ((self.allow_fip115_custody as u16) << 5)
            | ((self.allow_clone_and_creator_init as u16) << 6)
            | ((self.allow_cross_contract_calls as u16) << 7)
            | ((self.allow_fip115_mode_b as u16) << 8)
            | ((self.allow_storage_consensus as u16) << 9)
            | ((self.allow_weighted_bft_committee as u16) << 10)
            | ((self.allow_multi_batch_seal as u16) << 11)
            | ((self.allow_deferred_execution as u16) << 12);
        buf.extend_from_slice(&flags.to_le_bytes());
        sha3_256(&buf)
    }

    /// Consensus-governed maximum `KoalaBatchSeal` count per block for the active capacity tier
    /// (`1` on V13; `4` by default on V14, scaling deterministically across `4/8/16/32/64` tiers
    /// up to `MAX_BATCH_SEALS_PER_BLOCK_CEILING = 64`).
    pub fn effective_max_batch_seals(&self) -> usize {
        if !self.enable_multi_batch_seal() {
            return 1;
        }
        let derived = (self.max_txs_per_block / 1024).max(1);
        derived.min(crate::prover_network::MAX_BATCH_SEALS_PER_BLOCK_CEILING)
    }

    /// Draft V7 parameters enabling canonical FIP-103 fee sponsorship in isolated testing only.
    pub fn v7_draft_sponsored() -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION_V7_DRAFT_SPONSORED,
            max_tx_gas: MAX_TX_GAS,
            max_block_gas: 50_000_000,
            max_txs_per_block: DEFAULT_MAX_TXS_PER_BLOCK,
            min_base_fee: 10,
            require_stark_proofs: true,
            shielded_only: true,
            shielded_proposer_tips: true,
            allow_fee_sponsorship: true,
            fixed_resource_fees: false,
            allow_fip115_custody: false,
            allow_clone_and_creator_init: false,
            allow_cross_contract_calls: false,
            allow_fip115_mode_b: false,
            allow_storage_consensus: false,
            allow_weighted_bft_committee: false,
            allow_multi_batch_seal: false,
            allow_deferred_execution: false,
        }
    }

    /// Fortitude v0.5.0 Protocol V8 parameters (Chain `4314` testnet & `4134` mainnet candidate).
    pub fn v8_050_koala() -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION_V8_050_KOALA,
            max_tx_gas: MAX_TX_GAS,
            max_block_gas: 50_000_000,
            max_txs_per_block: DEFAULT_MAX_TXS_PER_BLOCK,
            min_base_fee: 10,
            require_stark_proofs: true,
            shielded_only: true,
            shielded_proposer_tips: true,
            allow_fee_sponsorship: false,
            fixed_resource_fees: false,
            allow_fip115_custody: false,
            allow_clone_and_creator_init: false,
            allow_cross_contract_calls: false,
            allow_fip115_mode_b: false,
            allow_storage_consensus: false,
            allow_weighted_bft_committee: false,
            allow_multi_batch_seal: false,
            allow_deferred_execution: false,
        }
    }

    /// Fortitude v0.5.3+ Protocol V9 parameters activating `FIP-114` Level 2 programmable
    /// `external shielded` KoalaBear ZK-STARK verification and proof-weight-metered fees.
    pub fn v9_053_fip114_l2() -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION_V9_FIP114_L2,
            max_tx_gas: MAX_TX_GAS,
            max_block_gas: 50_000_000,
            max_txs_per_block: DEFAULT_MAX_TXS_PER_BLOCK,
            min_base_fee: 10,
            require_stark_proofs: true,
            shielded_only: true,
            shielded_proposer_tips: true,
            allow_fee_sponsorship: false,
            fixed_resource_fees: false,
            allow_fip115_custody: false,
            allow_clone_and_creator_init: false,
            allow_cross_contract_calls: false,
            allow_fip115_mode_b: false,
            allow_storage_consensus: false,
            allow_weighted_bft_committee: false,
            allow_multi_batch_seal: false,
            allow_deferred_execution: false,
        }
    }

    /// Fortitude v0.6.0 Protocol V10 parameters activating Multi-Operator BFT Consensus
    /// (`strict_bft_quorum`, `b"fort:blk:hdr:v4:"`, per-height QCs, and `EquivocationEvidence` exclusion).
    pub fn v10_060_bft() -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION_V10_BFT,
            max_tx_gas: MAX_TX_GAS,
            max_block_gas: 50_000_000,
            max_txs_per_block: DEFAULT_MAX_TXS_PER_BLOCK,
            min_base_fee: 10,
            require_stark_proofs: true,
            shielded_only: true,
            shielded_proposer_tips: true,
            allow_fee_sponsorship: false,
            fixed_resource_fees: false,
            allow_fip115_custody: false,
            allow_clone_and_creator_init: false,
            allow_cross_contract_calls: false,
            allow_fip115_mode_b: false,
            allow_storage_consensus: false,
            allow_weighted_bft_committee: false,
            allow_multi_batch_seal: false,
            allow_deferred_execution: false,
        }
    }

    /// Fortitude v0.7.0 Protocol V11 parameters activating `FIP-104` `BlockHeader.supply_root`
    /// (`b"fort:blk:hdr:v5:"`), certified `/supply`, reconciled `FIP-100` fixed resource fees,
    /// and `FIP-103` shielded fee sponsorship.
    pub fn v11_070_genesis_econ() -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION_V11_GENESIS_ECON,
            max_tx_gas: MAX_TX_GAS,
            max_block_gas: 50_000_000,
            max_txs_per_block: DEFAULT_MAX_TXS_PER_BLOCK,
            min_base_fee: 10,
            require_stark_proofs: true,
            shielded_only: true,
            shielded_proposer_tips: true,
            allow_fee_sponsorship: true,
            fixed_resource_fees: true,
            allow_fip115_custody: true,
            allow_clone_and_creator_init: false,
            allow_cross_contract_calls: false,
            allow_fip115_mode_b: false,
            allow_storage_consensus: false,
            allow_weighted_bft_committee: false,
            allow_multi_batch_seal: false,
            allow_deferred_execution: false,
        }
    }

    /// Fortitude v0.7.1 Protocol V12 parameters activating creator-only contract `init` (`FORTDEP1`),
    /// code-copy deployment from existing contract addresses (`FORTCLN1`), and factory `clone-contract` / `init-cloned`.
    pub fn v12_071_clone_init() -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION_V12_CLONE_INIT,
            max_tx_gas: MAX_TX_GAS,
            max_block_gas: 50_000_000,
            max_txs_per_block: DEFAULT_MAX_TXS_PER_BLOCK,
            min_base_fee: 10,
            require_stark_proofs: true,
            shielded_only: true,
            shielded_proposer_tips: true,
            allow_fee_sponsorship: true,
            fixed_resource_fees: true,
            allow_fip115_custody: true,
            allow_clone_and_creator_init: true,
            allow_cross_contract_calls: false,
            allow_fip115_mode_b: false,
            allow_storage_consensus: false,
            allow_weighted_bft_committee: false,
            allow_multi_batch_seal: false,
            allow_deferred_execution: false,
        }
    }

    /// Fortitude v0.8.0 Protocol V13 (Feature Freeze) parameters activating `FIP-114` Level 3
    /// cross-contract calls, `FIP-115` Mode B `CustodyNote` STARKs, Proof Network `batch_seal`,
    /// unified KoalaBear Proof-of-Storage, distributed archive & `PoR`, and 100-seat weighted BFT.
    pub fn v13_080_feature_freeze() -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION_V13_080,
            max_tx_gas: MAX_TX_GAS,
            max_block_gas: 50_000_000,
            max_txs_per_block: DEFAULT_MAX_TXS_PER_BLOCK,
            min_base_fee: 10,
            require_stark_proofs: true,
            shielded_only: true,
            shielded_proposer_tips: true,
            allow_fee_sponsorship: true,
            fixed_resource_fees: true,
            allow_fip115_custody: true,
            allow_clone_and_creator_init: true,
            allow_cross_contract_calls: true,
            allow_fip115_mode_b: true,
            allow_storage_consensus: true,
            allow_weighted_bft_committee: true,
            allow_multi_batch_seal: false,
            allow_deferred_execution: false,
        }
    }

    /// Fortitude v0.8.3 Protocol V14 parameters activating multi-batch Proof Network sealing
    /// at the default day-one tier (`4 × Batch1024 = 4,096` shielded txs/block).
    pub fn v14_083_batch_throughput() -> Self {
        Self::v14_with_seals_tier(crate::prover_network::MAX_BATCH_SEALS_PER_BLOCK)
    }

    /// Protocol V14 parameters locked to the canonical V14 capacity tier (`4` `Batch1024` seals/block).
    ///
    /// `CONSENSUS-008`: Local environment overrides (`FORT_PROTOCOL_V14_SEALS_TIER`) MUST NEVER alter
    /// consensus-critical `max_txs_per_block` or `max_block_gas` under an identical `protocol_version = 14`.
    /// Higher capacity tiers require a dedicated governance-activated protocol version (`V15+`).
    pub fn v14_with_seals_tier(seals_tier: usize) -> Self {
        let canonical_tier = crate::prover_network::MAX_BATCH_SEALS_PER_BLOCK;
        if seals_tier != canonical_tier {
            tracing::warn!(
                requested_tier = seals_tier,
                canonical_tier,
                "CONSENSUS-008: ignoring non-canonical V14 seals tier override to prevent consensus fork under protocol_version=14"
            );
        }
        let tier = canonical_tier;
        Self {
            protocol_version: PROTOCOL_VERSION_V14_083,
            max_tx_gas: MAX_TX_GAS,
            max_block_gas: (tier as u64).saturating_mul(125_000_000),
            max_txs_per_block: tier.saturating_mul(1_024),
            min_base_fee: 10,
            require_stark_proofs: true,
            shielded_only: true,
            shielded_proposer_tips: true,
            allow_fee_sponsorship: true,
            fixed_resource_fees: true,
            allow_fip115_custody: true,
            allow_clone_and_creator_init: true,
            allow_cross_contract_calls: true,
            allow_fip115_mode_b: true,
            allow_storage_consensus: true,
            allow_weighted_bft_committee: true,
            allow_multi_batch_seal: true,
            allow_deferred_execution: false,
        }
    }

    /// Fortitude v0.8.8 Protocol V15 parameters activating `FIP-117` Native Deferred Execution
    /// alongside all V14 multi-batch Proof Network capabilities.
    pub fn v15_088_deferred() -> Self {
        let mut p = Self::v14_083_batch_throughput();
        p.protocol_version = PROTOCOL_VERSION_V15_088;
        p.allow_deferred_execution = true;
        p
    }

    /// Fortitude v0.8.9 Protocol V16 parameters activating v3 BFT vote binding, strict genesis-bound
    /// equivocation & system transactions, and FIP-117 sponsorship/DoS hardening.
    pub fn v16_089_hardened() -> Self {
        let mut p = Self::v15_088_deferred();
        p.protocol_version = PROTOCOL_VERSION_V16_089;
        p
    }

    /// Fortitude v0.9.0 Protocol V17 parameters activating ecosystem-wide v0.9.0 hardening.
    pub fn v17_090_hardened() -> Self {
        let mut p = Self::v16_089_hardened();
        p.protocol_version = PROTOCOL_VERSION_V17_090;
        p
    }

    /// Fortitude v0.9.5 Protocol V18 parameters raising contract deploy ceiling to `128 KiB`
    /// (`131_072` bytes) and activating Wave 1 hardening & FIP-119 Genesis Liquidity Pool.
    pub fn v18_095_hardened() -> Self {
        let mut p = Self::v17_090_hardened();
        p.protocol_version = PROTOCOL_VERSION_V18_095;
        p
    }
}

/// Cryptographically signed validator upgrade readiness vote (`[P1-10]`, `CONSENSUS-010`), allowing
/// attesting replicas on a pinned roster (not just the single active leader!) to cast independent
/// strict `> 2/3` votes bound to `(chain_id, optional genesis_hash)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedReadinessVote {
    pub chain_id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "fort_crypto::hex_serde::opt_bytes32")]
    pub genesis_hash: Option<[u8; 32]>,
    pub target_version: u32,
    pub height: u64,
    pub validator: Address,
    pub sig_alg: SigAlg,
    #[serde(with = "fort_crypto::hex_serde::bytes")]
    pub pubkey: Vec<u8>,
    #[serde(with = "fort_crypto::hex_serde::bytes")]
    pub signature: Vec<u8>,
}

impl SignedReadinessVote {
    pub fn signing_hash(
        chain_id: u64,
        target_version: u32,
        height: u64,
        validator: &Address,
    ) -> [u8; 32] {
        Self::signing_hash_with_genesis(chain_id, None, target_version, height, validator)
    }

    pub fn signing_hash_with_genesis(
        chain_id: u64,
        genesis_hash: Option<[u8; 32]>,
        target_version: u32,
        height: u64,
        validator: &Address,
    ) -> [u8; 32] {
        let mut buf = Vec::with_capacity(112);
        if let Some(gh) = genesis_hash {
            buf.extend_from_slice(b"fort:upgrade:vote:v2:");
            buf.extend_from_slice(&gh);
        } else {
            buf.extend_from_slice(b"fort:upgrade:vote:v1:");
        }
        buf.extend_from_slice(&chain_id.to_le_bytes());
        buf.extend_from_slice(&target_version.to_le_bytes());
        buf.extend_from_slice(&height.to_le_bytes());
        buf.extend_from_slice(validator.as_bytes());
        sha3_256(&buf)
    }

    pub fn sign(chain_id: u64, target_version: u32, height: u64, kp: &PqKeypair) -> anyhow::Result<Self> {
        Self::sign_with_genesis(chain_id, None, target_version, height, kp)
    }

    pub fn sign_with_genesis(
        chain_id: u64,
        genesis_hash: Option<[u8; 32]>,
        target_version: u32,
        height: u64,
        kp: &PqKeypair,
    ) -> anyhow::Result<Self> {
        let validator = kp.address();
        let digest = Self::signing_hash_with_genesis(
            chain_id,
            genesis_hash,
            target_version,
            height,
            &validator,
        );
        let signature = kp.sign(&digest)?;
        Ok(Self {
            chain_id,
            genesis_hash,
            target_version,
            height,
            validator,
            sig_alg: kp.alg,
            pubkey: kp.pubkey.clone(),
            signature,
        })
    }

    /// Canonical HSM/KMS `ValidatorSigner`-compatible preimage (`DOMAIN_BFT_VOTE_V3` sub-domain)
    /// binding `(genesis_hash, chain_id, target_version, height, validator)` (`CONSENSUS-005`, `PQ-007`).
    pub fn signing_preimage_v3(
        chain_id: u64,
        genesis_hash: Option<[u8; 32]>,
        target_version: u32,
        height: u64,
        validator: &Address,
    ) -> Vec<u8> {
        let mut buf = Vec::with_capacity(128);
        buf.extend_from_slice(b"fort:bft:vote:v3:upgrade-readiness:");
        match genesis_hash {
            Some(gh) => {
                buf.push(1);
                buf.extend_from_slice(&gh);
            }
            None => buf.push(0),
        }
        buf.extend_from_slice(&chain_id.to_le_bytes());
        buf.extend_from_slice(&target_version.to_le_bytes());
        buf.extend_from_slice(&height.to_le_bytes());
        buf.extend_from_slice(validator.as_bytes());
        buf
    }

    pub fn sign_with_genesis_and_signer(
        chain_id: u64,
        genesis_hash: Option<[u8; 32]>,
        target_version: u32,
        height: u64,
        signer: &dyn fort_crypto::ValidatorSigner,
    ) -> anyhow::Result<Self> {
        let validator = signer.address();
        let preimage = Self::signing_preimage_v3(
            chain_id,
            genesis_hash,
            target_version,
            height,
            &validator,
        );
        let signature = signer.sign_bft_vote_preimage(&preimage)?;
        Ok(Self {
            chain_id,
            genesis_hash,
            target_version,
            height,
            validator,
            sig_alg: signer.sig_alg(),
            pubkey: signer.pubkey().to_vec(),
            signature,
        })
    }

    pub fn verify(&self, expected_chain_id: u64) -> bool {
        self.verify_with_genesis(expected_chain_id, None)
    }

    pub fn verify_with_genesis(
        &self,
        expected_chain_id: u64,
        expected_genesis_hash: Option<[u8; 32]>,
    ) -> bool {
        if self.chain_id != expected_chain_id {
            return false;
        }
        // `CONSENSUS-005`: Fail closed when caller requires a specific `genesis_hash` and
        // the vote omits `genesis_hash` (prevents cross-genesis downgrade via `genesis_hash: None`).
        if let Some(expected_gh) = expected_genesis_hash {
            match self.genesis_hash {
                Some(actual_gh) if actual_gh == expected_gh => {}
                _ => return false,
            }
        }
        if Address::from_pubkey(&self.pubkey) != self.validator {
            return false;
        }
        let digest = Self::signing_hash_with_genesis(
            self.chain_id,
            self.genesis_hash,
            self.target_version,
            self.height,
            &self.validator,
        );
        if verify_signature(self.sig_alg, &self.pubkey, &digest, &self.signature) {
            return true;
        }
        let v3_digest = sha3_256(&Self::signing_preimage_v3(
            self.chain_id,
            self.genesis_hash,
            self.target_version,
            self.height,
            &self.validator,
        ));
        verify_signature(self.sig_alg, &self.pubkey, &v3_digest, &self.signature)
    }
}

/// Scheduled protocol upgrade gated by `activation_height` and optional distinct-validator signaling (`[P1-10]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpgradeActivation {
    pub name: String,
    pub activation_height: u64,
    pub params: ProtocolParams,
    /// Exact supermajority ratio numerator/denominator (default `2/3`: `votes * 3 >= total * 2`).
    pub quorum_num: u64,
    pub quorum_den: u64,
    /// When `true`, upgrade ONLY activates after `signaling_quorum_reached` is persisted in `ChainMeta`!
    pub require_signaling: bool,
}

/// Height-ordered upgrade schedule shared by all consensus validators (`[U-02]`, `[P1-10]`).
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
            upgrades: vec![
                UpgradeActivation {
                    name: "fortitude-testnet-maranaia".into(),
                    activation_height: 1,
                    params: ProtocolParams::v2_testnet(),
                    quorum_num: 2,
                    quorum_den: 3,
                    require_signaling: false,
                },
                UpgradeActivation {
                    name: "fortitude-v0.2.0-testnet".into(),
                    activation_height: 1,
                    params: ProtocolParams::v3_testnet_020(),
                    quorum_num: 2,
                    quorum_den: 3,
                    require_signaling: false,
                },
                UpgradeActivation {
                    name: "fortitude-v0.3.0-zk-stark".into(),
                    activation_height: 1,
                    params: ProtocolParams::v4_testnet_030_stark(),
                    quorum_num: 2,
                    quorum_den: 3,
                    require_signaling: false,
                },
                UpgradeActivation {
                    name: "fortitude-v0.4.0-shielded-only".into(),
                    activation_height: 1,
                    params: ProtocolParams::v5_testnet_040_shielded_only(),
                    quorum_num: 2,
                    quorum_den: 3,
                    require_signaling: false,
                },
                UpgradeActivation {
                    name: "fortitude-v0.4.2-shielded-tips".into(),
                    activation_height: 24,
                    params: ProtocolParams::v6_testnet_042_shielded_tips(),
                    quorum_num: 2,
                    quorum_den: 3,
                    require_signaling: true,
                },
            ],
            local_upgrade_signal: None,
        }
    }
}

impl ProtocolSchedule {
    /// Clean genesis schedule for Fortitude `v0.5.x` (Chain `4314` testnet / `4134` mainnet):
    /// - Activates Protocol V8 (`KoalaBear` + `Poseidon2`, V7 slots, `FIP-114` Level 1, `FIP-1967`,
    ///   64 KiB deploy cap) directly from height 1 with zero Chain `4080` baggage.
    /// - Schedules Protocol V9 (`FIP-114` Level 2 programmable `external shielded` circuits &
    ///   proof-weight verification metering) gated by 2/3 FIP-1 validator signaling (`activation_height = 10`)
    ///   so existing Chain `4314` blocks `1..=9` replay bit-for-bit under V8 and upgrade cleanly in place!
    pub fn v8_050_genesis() -> Self {
        Self {
            base: ProtocolParams::v8_050_koala(),
            upgrades: vec![
                UpgradeActivation {
                    name: "fortitude-v0.5.0-koala-genesis".into(),
                    activation_height: 1,
                    params: ProtocolParams::v8_050_koala(),
                    quorum_num: 2,
                    quorum_den: 3,
                    require_signaling: false,
                },
                UpgradeActivation {
                    name: "fortitude-v0.5.3-fip114-l2".into(),
                    activation_height: 10,
                    params: ProtocolParams::v9_053_fip114_l2(),
                    quorum_num: 2,
                    quorum_den: 3,
                    require_signaling: true,
                },
                UpgradeActivation {
                    name: "fortitude-v0.6.0-bft".into(),
                    activation_height: 100,
                    params: ProtocolParams::v10_060_bft(),
                    quorum_num: 2,
                    quorum_den: 3,
                    require_signaling: true,
                },
                UpgradeActivation {
                    name: "fortitude-v0.7.0-genesis-econ-custody".into(),
                    activation_height: 200,
                    params: ProtocolParams::v11_070_genesis_econ(),
                    quorum_num: 2,
                    quorum_den: 3,
                    require_signaling: true,
                },
                UpgradeActivation {
                    name: "fortitude-v0.7.1-clone-creator-init".into(),
                    activation_height: 250,
                    params: ProtocolParams::v12_071_clone_init(),
                    quorum_num: 2,
                    quorum_den: 3,
                    require_signaling: true,
                },
                UpgradeActivation {
                    name: "fortitude-v0.8.0-feature-freeze".into(),
                    activation_height: 300,
                    params: ProtocolParams::v13_080_feature_freeze(),
                    quorum_num: 2,
                    quorum_den: 3,
                    require_signaling: true,
                },
                UpgradeActivation {
                    name: "fortitude-v0.8.3-batch-throughput".into(),
                    activation_height: 400,
                    params: ProtocolParams::v14_083_batch_throughput(),
                    quorum_num: 2,
                    quorum_den: 3,
                    require_signaling: true,
                },
                UpgradeActivation {
                    name: "fortitude-v0.8.8-deferred-execution".into(),
                    activation_height: 450,
                    params: ProtocolParams::v15_088_deferred(),
                    quorum_num: 2,
                    quorum_den: 3,
                    require_signaling: true,
                },
                UpgradeActivation {
                    name: "fortitude-v0.8.9-audit-hardening".into(),
                    activation_height: 500,
                    params: ProtocolParams::v16_089_hardened(),
                    quorum_num: 2,
                    quorum_den: 3,
                    require_signaling: true,
                },
                UpgradeActivation {
                    name: "fortitude-v0.9.0-hardening".into(),
                    activation_height: 550,
                    params: ProtocolParams::v17_090_hardened(),
                    quorum_num: 2,
                    quorum_den: 3,
                    require_signaling: true,
                },
                UpgradeActivation {
                    name: "fortitude-v0.9.5-v18-deploy128k".into(),
                    activation_height: 600,
                    params: ProtocolParams::v18_095_hardened(),
                    quorum_num: 2,
                    quorum_den: 3,
                    require_signaling: true,
                },
            ],
            local_upgrade_signal: None,
        }
    }

    /// Direct Protocol V10 (`v0.6.0` BFT) schedule active from Block 1 for clean multi-operator BFT testnets
    /// (`N = 1`, `N = 4`, `N = 10..21`), ensuring `certificates_complete: true` from Block 1.
    /// Includes signaling-gated Protocol V11 (`v0.7.0`), Protocol V12 (`v0.7.1`), and Protocol V13 (`v0.8.0`).
    pub fn v10_bft_genesis() -> Self {
        Self {
            base: ProtocolParams::v10_060_bft(),
            upgrades: vec![
                UpgradeActivation {
                    name: "fortitude-v0.6.0-bft-genesis".into(),
                    activation_height: 1,
                    params: ProtocolParams::v10_060_bft(),
                    quorum_num: 2,
                    quorum_den: 3,
                    require_signaling: false,
                },
                UpgradeActivation {
                    name: "fortitude-v0.7.0-genesis-econ-custody".into(),
                    activation_height: 10,
                    params: ProtocolParams::v11_070_genesis_econ(),
                    quorum_num: 2,
                    quorum_den: 3,
                    require_signaling: true,
                },
                UpgradeActivation {
                    name: "fortitude-v0.7.1-clone-creator-init".into(),
                    activation_height: 20,
                    params: ProtocolParams::v12_071_clone_init(),
                    quorum_num: 2,
                    quorum_den: 3,
                    require_signaling: true,
                },
                UpgradeActivation {
                    name: "fortitude-v0.8.0-feature-freeze".into(),
                    activation_height: 30,
                    params: ProtocolParams::v13_080_feature_freeze(),
                    quorum_num: 2,
                    quorum_den: 3,
                    require_signaling: true,
                },
                UpgradeActivation {
                    name: "fortitude-v0.8.3-batch-throughput".into(),
                    activation_height: 40,
                    params: ProtocolParams::v14_083_batch_throughput(),
                    quorum_num: 2,
                    quorum_den: 3,
                    require_signaling: true,
                },
                UpgradeActivation {
                    name: "fortitude-v0.8.8-deferred-execution".into(),
                    activation_height: 50,
                    params: ProtocolParams::v15_088_deferred(),
                    quorum_num: 2,
                    quorum_den: 3,
                    require_signaling: true,
                },
                UpgradeActivation {
                    name: "fortitude-v0.8.9-audit-hardening".into(),
                    activation_height: 60,
                    params: ProtocolParams::v16_089_hardened(),
                    quorum_num: 2,
                    quorum_den: 3,
                    require_signaling: true,
                },
                UpgradeActivation {
                    name: "fortitude-v0.9.0-hardening".into(),
                    activation_height: 70,
                    params: ProtocolParams::v17_090_hardened(),
                    quorum_num: 2,
                    quorum_den: 3,
                    require_signaling: true,
                },
                UpgradeActivation {
                    name: "fortitude-v0.9.5-v18-deploy128k".into(),
                    activation_height: 80,
                    params: ProtocolParams::v18_095_hardened(),
                    quorum_num: 2,
                    quorum_den: 3,
                    require_signaling: true,
                },
            ],
            local_upgrade_signal: None,
        }
    }

    /// Direct Protocol V13 (`v0.8.0` Feature Freeze) schedule active from height 1 for isolated devnets/tests,
    /// including the signaling-gated Protocol V14 upgrade activation (`[I-01]`).
    pub fn v13_080_genesis() -> Self {
        Self {
            base: ProtocolParams::v13_080_feature_freeze(),
            upgrades: vec![
                UpgradeActivation {
                    name: "fortitude-v0.8.0-feature-freeze-genesis".into(),
                    activation_height: 1,
                    params: ProtocolParams::v13_080_feature_freeze(),
                    quorum_num: 2,
                    quorum_den: 3,
                    require_signaling: false,
                },
                UpgradeActivation {
                    name: "fortitude-v0.8.3-batch-throughput".into(),
                    activation_height: 2,
                    params: ProtocolParams::v14_083_batch_throughput(),
                    quorum_num: 2,
                    quorum_den: 3,
                    require_signaling: true,
                },
                UpgradeActivation {
                    name: "fortitude-v0.8.8-deferred-execution".into(),
                    activation_height: 3,
                    params: ProtocolParams::v15_088_deferred(),
                    quorum_num: 2,
                    quorum_den: 3,
                    require_signaling: true,
                },
                UpgradeActivation {
                    name: "fortitude-v0.8.9-audit-hardening".into(),
                    activation_height: 4,
                    params: ProtocolParams::v16_089_hardened(),
                    quorum_num: 2,
                    quorum_den: 3,
                    require_signaling: true,
                },
                UpgradeActivation {
                    name: "fortitude-v0.9.0-hardening".into(),
                    activation_height: 5,
                    params: ProtocolParams::v17_090_hardened(),
                    quorum_num: 2,
                    quorum_den: 3,
                    require_signaling: true,
                },
                UpgradeActivation {
                    name: "fortitude-v0.9.5-v18-deploy128k".into(),
                    activation_height: 6,
                    params: ProtocolParams::v18_095_hardened(),
                    quorum_num: 2,
                    quorum_den: 3,
                    require_signaling: true,
                },
            ],
            local_upgrade_signal: None,
        }
    }

    /// Direct Protocol V14 (`v0.8.3` High-Throughput Multi-Batch Proof Network) schedule active from height 1.
    pub fn v14_083_genesis() -> Self {
        Self::v14_with_seals_tier(crate::prover_network::MAX_BATCH_SEALS_PER_BLOCK)
    }

    /// Direct Protocol V14 schedule active from height 1 at an explicit consensus-governed
    /// capacity tier (`4`, `8`, `16`, `32`, or `64` `Batch1024` seals/block).
    pub fn v14_with_seals_tier(seals_tier: usize) -> Self {
        let params = ProtocolParams::v14_with_seals_tier(seals_tier);
        Self {
            base: params.clone(),
            upgrades: vec![
                UpgradeActivation {
                    name: format!(
                        "fortitude-v0.8.3-batch-throughput-tier{}-genesis",
                        params.effective_max_batch_seals()
                    ),
                    activation_height: 1,
                    params,
                    quorum_num: 2,
                    quorum_den: 3,
                    require_signaling: false,
                },
                UpgradeActivation {
                    name: "fortitude-v0.8.8-deferred-execution".into(),
                    activation_height: 1,
                    params: ProtocolParams::v15_088_deferred(),
                    quorum_num: 2,
                    quorum_den: 3,
                    require_signaling: true,
                },
                UpgradeActivation {
                    name: "fortitude-v0.8.9-audit-hardening".into(),
                    activation_height: 1,
                    params: ProtocolParams::v16_089_hardened(),
                    quorum_num: 2,
                    quorum_den: 3,
                    require_signaling: true,
                },
                UpgradeActivation {
                    name: "fortitude-v0.9.0-hardening".into(),
                    activation_height: 1,
                    params: ProtocolParams::v17_090_hardened(),
                    quorum_num: 2,
                    quorum_den: 3,
                    require_signaling: true,
                },
                UpgradeActivation {
                    name: "fortitude-v0.9.5-v18-deploy128k".into(),
                    activation_height: 1,
                    params: ProtocolParams::v18_095_hardened(),
                    quorum_num: 2,
                    quorum_den: 3,
                    require_signaling: true,
                },
            ],
            local_upgrade_signal: None,
        }
    }

    /// Direct Protocol V15 (`v0.8.8`, `FIP-117` Native Deferred Execution) schedule active from height 1,
    /// with signaling-gated forward upgrade path to Protocol V16 (`v0.8.9`) and V17 (`v0.9.0`).
    pub fn v15_088_genesis() -> Self {
        let params = ProtocolParams::v15_088_deferred();
        Self {
            base: params.clone(),
            upgrades: vec![
                UpgradeActivation {
                    name: "fortitude-v0.8.8-deferred-execution-genesis".into(),
                    activation_height: 1,
                    params,
                    quorum_num: 2,
                    quorum_den: 3,
                    require_signaling: false,
                },
                UpgradeActivation {
                    name: "fortitude-v0.8.9-audit-hardening".into(),
                    activation_height: 1,
                    params: ProtocolParams::v16_089_hardened(),
                    quorum_num: 2,
                    quorum_den: 3,
                    require_signaling: true,
                },
                UpgradeActivation {
                    name: "fortitude-v0.9.0-hardening".into(),
                    activation_height: 1,
                    params: ProtocolParams::v17_090_hardened(),
                    quorum_num: 2,
                    quorum_den: 3,
                    require_signaling: true,
                },
                UpgradeActivation {
                    name: "fortitude-v0.9.5-v18-deploy128k".into(),
                    activation_height: 1,
                    params: ProtocolParams::v18_095_hardened(),
                    quorum_num: 2,
                    quorum_den: 3,
                    require_signaling: true,
                },
            ],
            local_upgrade_signal: None,
        }
    }

    /// Direct Protocol V16 (`v0.8.9`, Audit Hardening) schedule active from height 1,
    /// with signaling-gated forward upgrade path to Protocol V17 (`v0.9.0`, `activation_height: 1`
    /// so Maranaia `4314` upgrades in-place after 16-block grace).
    pub fn v16_089_genesis() -> Self {
        let params = ProtocolParams::v16_089_hardened();
        Self {
            base: params.clone(),
            upgrades: vec![
                UpgradeActivation {
                    name: "fortitude-v0.8.9-audit-hardening-genesis".into(),
                    activation_height: 1,
                    params,
                    quorum_num: 2,
                    quorum_den: 3,
                    require_signaling: false,
                },
                UpgradeActivation {
                    name: "fortitude-v0.9.0-hardening".into(),
                    activation_height: 1,
                    params: ProtocolParams::v17_090_hardened(),
                    quorum_num: 2,
                    quorum_den: 3,
                    require_signaling: true,
                },
                UpgradeActivation {
                    name: "fortitude-v0.9.5-v18-deploy128k".into(),
                    activation_height: 1,
                    params: ProtocolParams::v18_095_hardened(),
                    quorum_num: 2,
                    quorum_den: 3,
                    require_signaling: true,
                },
            ],
            local_upgrade_signal: None,
        }
    }

    /// Direct Protocol V17 (`v0.9.0`, Hardened) schedule active from height 1,
    /// with signaling-gated forward upgrade path to Protocol V18 (`v0.9.5`, `128 KiB` deploy cap).
    pub fn v17_090_genesis() -> Self {
        let params = ProtocolParams::v17_090_hardened();
        Self {
            base: params.clone(),
            upgrades: vec![
                UpgradeActivation {
                    name: "fortitude-v0.9.0-hardening-genesis".into(),
                    activation_height: 1,
                    params,
                    quorum_num: 2,
                    quorum_den: 3,
                    require_signaling: false,
                },
                UpgradeActivation {
                    name: "fortitude-v0.9.5-v18-deploy128k".into(),
                    activation_height: 1,
                    params: ProtocolParams::v18_095_hardened(),
                    quorum_num: 2,
                    quorum_den: 3,
                    require_signaling: true,
                },
            ],
            local_upgrade_signal: None,
        }
    }

    /// Direct Protocol V18 (`v0.9.5`, 128 KiB deploy cap + FIP-119 + Wave 1 hardening) schedule active from height 1.
    pub fn v18_095_genesis() -> Self {
        let params = ProtocolParams::v18_095_hardened();
        Self {
            base: params.clone(),
            upgrades: vec![UpgradeActivation {
                name: "fortitude-v0.9.5-v18-deploy128k-genesis".into(),
                activation_height: 1,
                params,
                quorum_num: 2,
                quorum_den: 3,
                require_signaling: false,
            }],
            local_upgrade_signal: None,
        }
    }

    /// Canonical SHA3-256 digest of this upgrade schedule (excluding `local_upgrade_signal`)
    /// so peers can verify schedule agreement during handshake (`CONSENSUS-008`).
    pub fn canonical_digest(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(64 + self.upgrades.len() * 48);
        buf.extend_from_slice(b"fort:upgrade:schedule:v1:");
        buf.extend_from_slice(&self.base.consensus_profile_digest());
        buf.extend_from_slice(&(self.upgrades.len() as u32).to_le_bytes());
        for u in &self.upgrades {
            buf.extend_from_slice(&u.activation_height.to_le_bytes());
            buf.extend_from_slice(&u.params.consensus_profile_digest());
            buf.extend_from_slice(&u.quorum_num.to_le_bytes());
            buf.extend_from_slice(&u.quorum_den.to_le_bytes());
            buf.push(if u.require_signaling { 1 } else { 0 });
        }
        sha3_256(&buf)
    }

    /// Direct Protocol V9 schedule (`FIP-114` Level 2 active from height 1) for isolated tests/devnets.
    pub fn v9_fip114_l2_genesis() -> Self {
        Self {
            base: ProtocolParams::v9_053_fip114_l2(),
            upgrades: vec![UpgradeActivation {
                name: "fortitude-v0.5.3-fip114-l2-genesis".into(),
                activation_height: 1,
                params: ProtocolParams::v9_053_fip114_l2(),
                quorum_num: 2,
                quorum_den: 3,
                require_signaling: false,
            }],
            local_upgrade_signal: None,
        }
    }

    /// Resolves the canonical protocol schedule for a given `chain_id`.
    /// - Chain `4314` (`v0.5.0` testnet) and `4134` (`v1.0` mainnet): clean `v8_050_genesis()`.
    /// - Chain `4080` (retired legacy testnet): historical `V1..V6` schedule.
    pub fn for_chain(chain_id: u64) -> Self {
        if chain_id == crate::LEGACY_TESTNET_4080_CHAIN_ID {
            Self::default()
        } else {
            Self::v8_050_genesis()
        }
    }

    /// Schedule starting at Protocol V5 and transitioning to Protocol V6 (shielded proposer tips / burn)
    /// at `v6_height`, optionally gated by 2/3 FIP-1 validator signaling (`[A16]`).
    pub fn v5_to_v6_at(v6_height: u64, require_signaling: bool) -> Self {
        Self {
            base: ProtocolParams::v1_devnet(),
            upgrades: vec![
                UpgradeActivation {
                    name: "fortitude-v0.4.0-shielded-only".into(),
                    activation_height: 1,
                    params: ProtocolParams::v5_testnet_040_shielded_only(),
                    quorum_num: 2,
                    quorum_den: 3,
                    require_signaling: false,
                },
                UpgradeActivation {
                    name: "fortitude-v0.4.2-shielded-tips".into(),
                    activation_height: v6_height,
                    params: ProtocolParams::v6_testnet_042_shielded_tips(),
                    quorum_num: 2,
                    quorum_den: 3,
                    require_signaling,
                },
            ],
            local_upgrade_signal: None,
        }
    }
    /// Historical v4-only schedule (for legacy replay & pre-V5 upgrade-boundary tests).
    pub fn legacy_v4() -> Self {
        Self {
            base: ProtocolParams::v1_devnet(),
            upgrades: vec![UpgradeActivation {
                name: "fortitude-v0.3.0-zk-stark".into(),
                activation_height: 1,
                params: ProtocolParams::v4_testnet_030_stark(),
                quorum_num: 2,
                quorum_den: 3,
                require_signaling: false,
            }],
            local_upgrade_signal: None,
        }
    }

    /// Schedule starting at Protocol V4 and activating Shielded-Only V5 at `v5_height` (`[P0-14]`).
    pub fn v4_to_v5_at(v5_height: u64) -> Self {
        Self {
            base: ProtocolParams::v1_devnet(),
            upgrades: vec![
                UpgradeActivation {
                    name: "fortitude-v0.3.0-zk-stark".into(),
                    activation_height: 1,
                    params: ProtocolParams::v4_testnet_030_stark(),
                    quorum_num: 2,
                    quorum_den: 3,
                    require_signaling: false,
                },
                UpgradeActivation {
                    name: "fortitude-v0.4.0-shielded-only".into(),
                    activation_height: v5_height,
                    params: ProtocolParams::v5_testnet_040_shielded_only(),
                    quorum_num: 2,
                    quorum_den: 3,
                    require_signaling: false,
                },
            ],
            local_upgrade_signal: None,
        }
    }
    /// Resolves the exact active `ProtocolParams` for `block_height` using persisted signaling
    /// activation heights (`activated_upgrades: version -> activated_at_height`, `[P1-10]`).
    ///
    /// Enforces strict monotonicity: upgrades can NEVER lower `protocol_version`, and once
    /// Protocol V13 (`MIN_PROTOCOL_VERSION_ONCE_V13_ACHIEVED`) has been achieved at or before
    /// `block_height`, no lower protocol version can ever be selected.
    pub fn params_for_height_with_activations(
        &self,
        block_height: u64,
        activated_upgrades: &BTreeMap<u32, u64>,
    ) -> &ProtocolParams {
        let mut active = &self.base;
        for u in &self.upgrades {
            if block_height < u.activation_height {
                continue;
            }
            if u.params.protocol_version < active.protocol_version {
                continue;
            }
            if u.require_signaling {
                match activated_upgrades.get(&u.params.protocol_version) {
                    Some(&act_h) if block_height >= act_h => {
                        active = &u.params;
                    }
                    _ => continue,
                }
            } else {
                active = &u.params;
            }
        }
        active
    }

    /// Hardcoded non-downgrade guard: once a chain has achieved Protocol V13 (`>= 13`),
    /// downgrading to any protocol version `< 13` is unconditionally prohibited under any circumstances.
    pub fn enforce_v13_no_downgrade(
        achieved_version: u32,
        candidate_version: u32,
    ) -> anyhow::Result<()> {
        if achieved_version >= MIN_PROTOCOL_VERSION_ONCE_V13_ACHIEVED
            && candidate_version < MIN_PROTOCOL_VERSION_ONCE_V13_ACHIEVED
        {
            anyhow::bail!(
                "protocol downgrade rejected: chain has already achieved Protocol V{achieved_version} (minimum supported once achieved is V{MIN_PROTOCOL_VERSION_ONCE_V13_ACHIEVED}), refusing V{candidate_version}"
            );
        }
        Ok(())
    }

    /// Returns true if Protocol V13 (`>= 13`) has been achieved at or before `block_height`.
    pub fn is_v13_achieved_at(
        &self,
        block_height: u64,
        activated_upgrades: &BTreeMap<u32, u64>,
    ) -> bool {
        if self.base.protocol_version >= MIN_PROTOCOL_VERSION_ONCE_V13_ACHIEVED {
            return true;
        }
        if activated_upgrades
            .iter()
            .any(|(&v, &h)| v >= MIN_PROTOCOL_VERSION_ONCE_V13_ACHIEVED && block_height >= h)
        {
            return true;
        }
        self.upgrades.iter().any(|u| {
            !u.require_signaling
                && u.params.protocol_version >= MIN_PROTOCOL_VERSION_ONCE_V13_ACHIEVED
                && block_height >= u.activation_height
        })
    }

    /// Convenience helper resolving height-only upgrades when no signaling-gated upgrades are pending.
    pub fn params_for_height(&self, block_height: u64) -> &ProtocolParams {
        let empty = BTreeMap::new();
        self.params_for_height_with_activations(block_height, &empty)
    }

    /// Strict deduplicated distinct-validator supermajority signaling quorum check (`CONSENSUS-005`, `[P1-10]`):
    /// - Counts **distinct `proposer` addresses** (a single proposer repeating headers counts ONCE!).
    /// - If `trusted_validators` is non-empty, only counts signers in `trusted_validators` and uses
    ///   `trusted_validators.len()` as denominator; otherwise uses distinct proposers seen in `recent_headers`.
    /// - Uses strict integer supermajority `votes * quorum_den > total * quorum_num` (`> 2/3` BFT safety:
    ///   4 of 6 -> `12 > 12` FALSE, 5 of 6 -> `15 > 12` TRUE; 2 of 3 -> `6 > 6` FALSE, 3 of 3 -> `9 > 6` TRUE;
    ///   3 of 4 -> `9 > 8` TRUE).
    pub fn signaling_quorum_reached(
        recent_headers: &[BlockHeader],
        target_version: u32,
        trusted_validators: Option<&[Address]>,
        quorum_num: u64,
        quorum_den: u64,
    ) -> bool {
        if recent_headers.is_empty() || quorum_den == 0 || quorum_num == 0 {
            return false;
        }
        let trusted_set: Option<HashSet<Address>> = trusted_validators
            .filter(|vs| !vs.is_empty())
            .map(|vs| vs.iter().copied().collect());
        let mut distinct_voters: HashSet<Address> = HashSet::new();
        let mut distinct_all: HashSet<Address> = HashSet::new();

        for h in recent_headers {
            if let Some(ref set) = trusted_set {
                if !set.contains(&h.proposer) {
                    continue;
                }
            }
            distinct_all.insert(h.proposer);
            if h.upgrade_signal == Some(target_version) || h.protocol_version >= target_version {
                distinct_voters.insert(h.proposer);
            }
        }

        let total = match trusted_set {
            Some(ref set) if !set.is_empty() => set.len() as u128,
            _ => distinct_all.len() as u128,
        };
        if total == 0 {
            return false;
        }
        let votes = distinct_voters.len() as u128;
        votes.saturating_mul(quorum_den as u128) > total.saturating_mul(quorum_num as u128)
    }

    /// Strict weighted supermajority check (`signed_weight * quorum_den > total_weight * quorum_num`)
    /// over persisted `signaling_voters` and the active committee seats (`CONSENSUS-005`).
    pub fn signaling_quorum_reached_weighted(
        signaling_voters: &std::collections::BTreeSet<Address>,
        seats: &[crate::committee::WeightedSeat],
        quorum_num: u64,
        quorum_den: u64,
    ) -> bool {
        if seats.is_empty() || quorum_den == 0 || quorum_num == 0 {
            return false;
        }
        let total_weight: u128 = seats.iter().map(|s| u128::from(s.weight)).sum();
        if total_weight == 0 {
            return false;
        }
        let signed_weight: u128 = seats
            .iter()
            .filter(|s| signaling_voters.contains(&s.validator))
            .map(|s| u128::from(s.weight))
            .sum();
        signed_weight.saturating_mul(quorum_den as u128)
            > total_weight.saturating_mul(quorum_num as u128)
    }

    /// Evaluates cryptographically signed readiness votes from a pinned `trusted_validators` roster
    /// (`CONSENSUS-005`, `[P1-10]`), enforcing strict `> 2/3` supermajority
    /// (`votes * quorum_den > roster.len() * quorum_num`).
    pub fn signed_roster_quorum_reached(
        votes: &[SignedReadinessVote],
        expected_chain_id: u64,
        target_version: u32,
        trusted_validators: &[Address],
        quorum_num: u64,
        quorum_den: u64,
    ) -> bool {
        Self::signed_roster_quorum_reached_with_genesis(
            votes,
            expected_chain_id,
            None,
            target_version,
            trusted_validators,
            quorum_num,
            quorum_den,
        )
    }

    /// Genesis-bound variant of `signed_roster_quorum_reached` (`CONSENSUS-005`, `CONSENSUS-010`).
    pub fn signed_roster_quorum_reached_with_genesis(
        votes: &[SignedReadinessVote],
        expected_chain_id: u64,
        expected_genesis_hash: Option<[u8; 32]>,
        target_version: u32,
        trusted_validators: &[Address],
        quorum_num: u64,
        quorum_den: u64,
    ) -> bool {
        if trusted_validators.is_empty() || quorum_den == 0 || quorum_num == 0 {
            return false;
        }
        let trusted_set: HashSet<Address> = trusted_validators.iter().copied().collect();
        let mut verified_voters: HashSet<Address> = HashSet::new();
        for v in votes {
            if v.target_version == target_version
                && trusted_set.contains(&v.validator)
                && v.verify_with_genesis(expected_chain_id, expected_genesis_hash)
            {
                verified_voters.insert(v.validator);
            }
        }
        let count = verified_voters.len() as u128;
        let total = trusted_set.len() as u128;
        count.saturating_mul(quorum_den as u128) > total.saturating_mul(quorum_num as u128)
    }

    /// Evaluates whether any `require_signaling` upgrades reached strict `> 2/3` quorum on
    /// `recent_headers` and records their activation height into `activated_upgrades`.
    pub fn evaluate_signaling_activations(
        &self,
        recent_headers: &[BlockHeader],
        trusted_validators: Option<&[Address]>,
        next_height: u64,
        activated_upgrades: &mut BTreeMap<u32, u64>,
    ) {
        for u in &self.upgrades {
            if !u.require_signaling
                || next_height < u.activation_height
                || activated_upgrades.contains_key(&u.params.protocol_version)
            {
                continue;
            }
            if Self::signaling_quorum_reached(
                recent_headers,
                u.params.protocol_version,
                trusted_validators,
                u.quorum_num,
                u.quorum_den,
            ) {
                activated_upgrades.insert(u.params.protocol_version, next_height);
            }
        }
    }

    /// Evaluates persisted `signaling_voters` (from `ChainMetaExt`) against the active weighted
    /// committee (`CONSENSUS-005`) and schedules activation after `grace_blocks`
    /// (`>= UPGRADE_ACTIVATION_GRACE_BLOCKS` in pipelined BFT) so in-flight pipelined blocks
    /// never race a protocol boundary.
    pub fn evaluate_signaling_activations_weighted(
        &self,
        signaling_voters: &BTreeMap<u32, std::collections::BTreeSet<Address>>,
        seats: &[crate::committee::WeightedSeat],
        next_height: u64,
        grace_blocks: u64,
        activated_upgrades: &mut BTreeMap<u32, u64>,
    ) {
        for u in &self.upgrades {
            if !u.require_signaling
                || next_height < u.activation_height
                || activated_upgrades.contains_key(&u.params.protocol_version)
            {
                continue;
            }
            let Some(voters) = signaling_voters.get(&u.params.protocol_version) else {
                continue;
            };
            if Self::signaling_quorum_reached_weighted(voters, seats, u.quorum_num, u.quorum_den) {
                let effective_h = next_height
                    .saturating_add(grace_blocks)
                    .max(u.activation_height);
                activated_upgrades.insert(u.params.protocol_version, effective_h);
            }
        }
    }

    /// Validates that a peer's `BlockHeader.protocol_version` matches the expected height ruleset
    /// and never downgrades below `MIN_PROTOCOL_VERSION_ONCE_V13_ACHIEVED` once V13 is achieved.
    pub fn validate_header_version(
        &self,
        header: &BlockHeader,
        activated_upgrades: &BTreeMap<u32, u64>,
    ) -> anyhow::Result<()> {
        if self.is_v13_achieved_at(header.height, activated_upgrades) {
            Self::enforce_v13_no_downgrade(
                MIN_PROTOCOL_VERSION_ONCE_V13_ACHIEVED,
                header.protocol_version,
            )?;
        }
        let expected = self
            .params_for_height_with_activations(header.height, activated_upgrades)
            .protocol_version;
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

#[cfg(test)]
mod deployment_limits {
    use super::ProtocolParams;
    use crate::{ShieldedTxBody, TxKind};
    use fort_vm::{MAX_DEPLOY_CODE_BYTES_V17, MAX_DEPLOY_CODE_BYTES_V18};

    #[test]
    fn deployment_code_cap_is_inclusive_and_versioned() {
        let v6 = ProtocolParams::v6_testnet_042_shielded_tips();
        let v7 = ProtocolParams::v7_draft_sponsored();
        let v17 = ProtocolParams::v17_090_hardened();
        let v18 = ProtocolParams::v18_095_hardened();
        assert_eq!(v17.max_deploy_code_bytes(), MAX_DEPLOY_CODE_BYTES_V17);
        assert_eq!(v18.max_deploy_code_bytes(), MAX_DEPLOY_CODE_BYTES_V18);
        let mut body = ShieldedTxBody {
            anchor_root: [0; 32],
            nullifiers: vec![],
            output_commitments: vec![],
            encrypted_notes: vec![],
            attached_value_commitment: [0; 32],
            disclosed_value: None,
            has_mode_b_deposit: false,
            fee: 0,
            caller_tag: [0; 32],
            target_contract: None,
            deploy_salt: Some([0; 32]),
            payload: vec![0; MAX_DEPLOY_CODE_BYTES_V17],
            fee_sponsor: None,
        };
        // V7–V17 enforce exact 65,536-byte cap (historical replay compatibility).
        assert!(v7.check_deployment(&TxKind::Shielded(body.clone())).is_ok());
        assert!(v17.check_deployment(&TxKind::Shielded(body.clone())).is_ok());
        assert!(v18.check_deployment(&TxKind::Shielded(body.clone())).is_ok());
        body.payload.push(0); // 65,537 bytes
        let over_v17 = TxKind::Shielded(body.clone());
        assert!(v6.check_deployment(&over_v17).is_ok());
        assert!(v7.check_deployment(&over_v17).is_err());
        assert!(v17.check_deployment(&over_v17).is_err());
        assert!(v18.check_deployment(&over_v17).is_ok());

        // V18 enforces exact 131,072-byte (128 KiB) cap.
        body.payload.resize(MAX_DEPLOY_CODE_BYTES_V18, 0);
        assert!(v18.check_deployment(&TxKind::Shielded(body.clone())).is_ok());
        body.payload.push(0); // 131,073 bytes
        let over_v18 = TxKind::Shielded(body.clone());
        assert!(v6.check_deployment(&over_v18).is_ok());
        assert!(v18.check_deployment(&over_v18).is_err());

        body.deploy_salt = None;
        body.target_contract = Some(fort_crypto::Address::ZERO);
        assert!(v7.check_deployment(&TxKind::Shielded(body.clone())).is_ok());
        assert!(v18.check_deployment(&TxKind::Shielded(body)).is_ok());
    }

    #[test]
    fn wrapping_a_core_module_can_exceed_the_code_cap() {
        // V17 (64 KiB): Valid core module with custom section of length 65,524 (LEB128).
        let mut input_v17 = b"\0asm\x01\0\0\0\0\xf4\xff\x03".to_vec();
        input_v17.resize(MAX_DEPLOY_CODE_BYTES_V17, 0);
        let err_v17 = fort_vm::check_deploy_code_size_for_protocol(17, &input_v17).unwrap_err();
        assert!(err_v17.to_string().contains("wrapped contract"));
        assert!(fort_vm::check_deploy_code_size_for_protocol(18, &input_v17).is_ok());

        // V18 (128 KiB): Valid core module with custom section of length 131,060 (LEB128: 0xf4 0xff 0x07).
        let mut input_v18 = b"\0asm\x01\0\0\0\0\xf4\xff\x07".to_vec();
        input_v18.resize(MAX_DEPLOY_CODE_BYTES_V18, 0);
        let err_v18 = fort_vm::check_deploy_code_size_for_protocol(18, &input_v18).unwrap_err();
        assert!(err_v18.to_string().contains("wrapped contract"));
    }

    #[test]
    fn node_l01_signaling_quorum_deduplicates_trusted_validators() {
        use super::ProtocolSchedule;
        use crate::types::BlockHeader;
        use fort_crypto::{Address, SigAlg};

        let a = Address([1u8; 32]);
        let b = Address([2u8; 32]);
        let c = Address([3u8; 32]);
        let mk_hdr = |proposer: Address| BlockHeader {
            chain_id: 4314,
            protocol_version: 8,
            upgrade_signal: Some(9),
            height: 1,
            timestamp_ms: 1,
            parent_hash: [0; 32],
            state_root: [0; 32],
            accounts_root: [0; 32],
            note_root: [0; 32],
            nullifier_root: [0; 32],
            txs_root: [0; 32],
            witness_root: [0; 32],
            receipts_root: [0; 32],
            base_fee_burned: 0,
            priority_tips: 0,
            proposer,
            proposer_sig_alg: SigAlg::MlDsa65,
            proposer_pubkey: vec![],
            proposer_sig: vec![],
            round: 0,
            parent_qc_hash: None,
            evidence_root: None,
            committee_root: None,
            supply_root: None,
            batch_seal_root: None,
            beacon_root: None,
            storage_root: None,
            archive_manifest_root: None,
            genesis_hash: None,
        };
        // CONSENSUS-005: Strict `> 2/3` supermajority with deduplicated trusted roster.
        // Duplicate `a` in trusted_validators slice still deduplicates to 3 unique validators:
        // 2/3 is NOT strictly greater than 2/3, whereas 3/3 IS strictly greater than 2/3.
        let dup_roster = [a, a, b, c];
        let two_headers = [mk_hdr(a), mk_hdr(b)];
        assert!(!ProtocolSchedule::signaling_quorum_reached(
            &two_headers,
            9,
            Some(&dup_roster),
            2,
            3
        ));
        let three_headers = [mk_hdr(a), mk_hdr(b), mk_hdr(c)];
        assert!(ProtocolSchedule::signaling_quorum_reached(
            &three_headers,
            9,
            Some(&dup_roster),
            2,
            3
        ));
        // For N=6: 4/6 is NOT strictly > 2/3; 5/6 IS strictly > 2/3.
        let roster6 = [
            a,
            b,
            c,
            Address([4u8; 32]),
            Address([5u8; 32]),
            Address([6u8; 32]),
        ];
        let four_headers = [mk_hdr(roster6[0]), mk_hdr(roster6[1]), mk_hdr(roster6[2]), mk_hdr(roster6[3])];
        assert!(!ProtocolSchedule::signaling_quorum_reached(
            &four_headers,
            9,
            Some(&roster6),
            2,
            3
        ));
        let five_headers = [
            mk_hdr(roster6[0]),
            mk_hdr(roster6[1]),
            mk_hdr(roster6[2]),
            mk_hdr(roster6[3]),
            mk_hdr(roster6[4]),
        ];
        assert!(ProtocolSchedule::signaling_quorum_reached(
            &five_headers,
            9,
            Some(&roster6),
            2,
            3
        ));
    }

    #[test]
    fn spec_03_fip114_l2_v9_and_proof_network_v10() {
        let v8 = ProtocolParams::v8_050_koala();
        assert!(v8.is_v05_koala());
        assert!(v8.enable_fip114_level1());
        assert!(v8.enable_fip1967_proxy());
        assert!(!v8.enable_fip114_level2());
        assert!(!v8.enable_bft_consensus());
        assert!(!v8.enable_proof_network());

        let v9 = ProtocolParams::v9_053_fip114_l2();
        assert!(v9.enable_fip114_level2());
        assert!(!v9.enable_bft_consensus());
        assert!(!v9.enable_proof_network());

        let v10 = ProtocolParams::v10_060_bft();
        assert!(v10.enable_fip114_level2());
        assert!(v10.enable_bft_consensus());
        assert!(!v10.enable_proof_network());

        let mut v12 = v10;
        v12.protocol_version = super::PROTOCOL_VERSION_V12_PROOF_NETWORK;
        assert!(v12.enable_fip114_level2());
        assert!(v12.enable_bft_consensus());
        assert!(v12.enable_proof_network());

        // Strict > 2/3 BFT quorum verification across N = 1..21
        assert_eq!(super::strict_bft_quorum(0), 0);
        assert_eq!(super::strict_bft_quorum(1), 1);
        assert_eq!(super::strict_bft_quorum(2), 2);
        assert_eq!(super::strict_bft_quorum(3), 3);
        assert_eq!(super::strict_bft_quorum(4), 3);
        assert_eq!(super::strict_bft_quorum(7), 5);
        assert_eq!(super::strict_bft_quorum(10), 7);
        assert_eq!(super::strict_bft_quorum(21), 15);
        // Legacy 4080 & pre-BFT 4314 retain 2-of-3; V10 BFT enforces strict > 2/3
        assert_eq!(super::effective_quorum_threshold(4080, 6, 3), 2);
        assert_eq!(super::effective_quorum_threshold(4314, 9, 3), 2);
        assert_eq!(super::effective_quorum_threshold(4314, 10, 3), 3);
        assert_eq!(super::effective_quorum_threshold(4314, 10, 4), 3);
        assert_eq!(super::effective_quorum_threshold(4314, 10, 10), 7);
    }

    #[test]
    fn v13_non_downgrade_floor_is_permanent_once_achieved() {
        use super::{ProtocolSchedule, MIN_PROTOCOL_VERSION_ONCE_V13_ACHIEVED};
        use crate::types::BlockHeader;
        use fort_crypto::{Address, SigAlg};
        use std::collections::BTreeMap;

        let sched = ProtocolSchedule::v8_050_genesis();
        let mut activated = BTreeMap::new();
        activated.insert(9, 10);
        activated.insert(10, 100);
        activated.insert(11, 200);
        activated.insert(12, 250);
        activated.insert(13, 300);

        // Historical pre-V13 replay (heights < 300) still resolves V8..V12 cleanly!
        assert!(!sched.is_v13_achieved_at(299, &activated));
        assert_eq!(sched.params_for_height_with_activations(299, &activated).protocol_version, 12);

        // Once V13 is achieved at height 300, V13 is permanently the earliest supported protocol!
        assert!(sched.is_v13_achieved_at(300, &activated));
        assert!(sched.is_v13_achieved_at(50_000, &activated));
        assert!(ProtocolSchedule::enforce_v13_no_downgrade(13, 12).is_err());
        assert!(ProtocolSchedule::enforce_v13_no_downgrade(13, 10).is_err());
        assert!(ProtocolSchedule::enforce_v13_no_downgrade(14, 12).is_err());
        assert!(ProtocolSchedule::enforce_v13_no_downgrade(13, MIN_PROTOCOL_VERSION_ONCE_V13_ACHIEVED).is_ok());
        assert!(ProtocolSchedule::enforce_v13_no_downgrade(12, 12).is_ok());

        let mut hdr = BlockHeader {
            chain_id: 4314,
            protocol_version: 12, // attempted downgrade at height 301!
            upgrade_signal: None,
            height: 301,
            timestamp_ms: 1,
            parent_hash: [0; 32],
            state_root: [0; 32],
            accounts_root: [0; 32],
            note_root: [0; 32],
            nullifier_root: [0; 32],
            txs_root: [0; 32],
            witness_root: [0; 32],
            receipts_root: [0; 32],
            base_fee_burned: 0,
            priority_tips: 0,
            proposer: Address::ZERO,
            proposer_sig_alg: SigAlg::MlDsa65,
            proposer_pubkey: vec![],
            proposer_sig: vec![],
            round: 0,
            parent_qc_hash: None,
            evidence_root: None,
            committee_root: None,
            supply_root: None,
            batch_seal_root: None,
            beacon_root: None,
            storage_root: None,
            archive_manifest_root: None,
            genesis_hash: None,
        };
        let err = sched.validate_header_version(&hdr, &activated).unwrap_err();
        assert!(err.to_string().contains("protocol downgrade rejected"));
        hdr.protocol_version = 13;
        assert!(sched.validate_header_version(&hdr, &activated).is_ok());
    }

    #[tokio::test]
    async fn v16_to_v17_signaling_upgrade_16_block_grace_and_full_replay() {
        use super::{
            ProtocolParams, ProtocolSchedule, PROTOCOL_VERSION_V16_089, PROTOCOL_VERSION_V17_090,
            UPGRADE_ACTIVATION_GRACE_BLOCKS_TESTNET,
        };
        use crate::bft::{deterministic_proposer, BftVote, BftVoteType, QuorumCertificate};
        use crate::node::{FortNode, NodeConfig};
        use fort_crypto::{PqKeypair, SigAlg};
        use fort_state::MemoryStateProvider;
        use fort_vm::FortVm;
        use std::sync::Arc;

        // Verify schedule constants and helper predicates across all genesis constructors.
        assert!(ProtocolParams::v17_090_hardened().enable_v17_hardening());
        assert!(!ProtocolParams::v16_089_hardened().enable_v17_hardening());
        assert_eq!(
            ProtocolSchedule::v17_090_genesis()
                .params_for_height(1)
                .protocol_version,
            PROTOCOL_VERSION_V17_090
        );
        for sched in [
            ProtocolSchedule::v8_050_genesis(),
            ProtocolSchedule::v10_bft_genesis(),
            ProtocolSchedule::v13_080_genesis(),
            ProtocolSchedule::v14_083_genesis(),
            ProtocolSchedule::v15_088_genesis(),
            ProtocolSchedule::v16_089_genesis(),
        ] {
            let v17_act = sched
                .upgrades
                .iter()
                .find(|u| u.params.protocol_version == PROTOCOL_VERSION_V17_090)
                .expect("every schedule constructor must include V17 UpgradeActivation");
            assert_eq!(v17_act.name, "fortitude-v0.9.0-hardening");
            assert!(v17_act.require_signaling);
            assert_eq!(v17_act.quorum_num, 2);
            assert_eq!(v17_act.quorum_den, 3);
        }
        let v16_sched = ProtocolSchedule::v16_089_genesis();
        let v16_v17_act = v16_sched
            .upgrades
            .iter()
            .find(|u| u.params.protocol_version == PROTOCOL_VERSION_V17_090)
            .unwrap();
        assert_eq!(
            v16_v17_act.activation_height, 1,
            "v16_089_genesis MUST schedule V17 at activation_height: 1 so Maranaia 4314 upgrades in-place"
        );

        // Run a 4-validator Chain 4314 network starting on v16_089_genesis with local_upgrade_signal = Some(17).
        let kps: Vec<PqKeypair> = (0..4)
            .map(|_| PqKeypair::generate(SigAlg::MlDsa65).unwrap())
            .collect();
        let mut roster: Vec<fort_crypto::Address> = kps.iter().map(|k| k.address()).collect();
        roster.sort();

        let make_val_node = |kp: PqKeypair| {
            let mut cfg = NodeConfig::devnet_default().unwrap();
            cfg.chain_id = crate::FINAL_TESTNET_CHAIN_ID; // 4314 -> 16-block grace!
            cfg.validator_key = kp;
            cfg.trusted_validators = roster.clone();
            let mut sched = ProtocolSchedule::v16_089_genesis();
            sched.local_upgrade_signal = Some(PROTOCOL_VERSION_V17_090);
            cfg.protocol_schedule = sched;
            FortNode::new(
                cfg,
                Arc::new(MemoryStateProvider::new()),
                FortVm::with_v13_defaults().unwrap(),
            )
        };
        let nodes: Vec<FortNode> = kps.iter().cloned().map(make_val_node).collect();

        // Produce blocks 1..=25:
        // - Distinct proposers signal V17 on blocks 1..=4; at block 3 (3/4 > 2/3), V17 schedules at
        //   effective_h = 4 + 16 = 20 (`UPGRADE_ACTIVATION_GRACE_BLOCKS_TESTNET = 16`).
        // - Blocks 1..=19 MUST remain Protocol V16.
        // - Blocks 20..=25 MUST activate Protocol V17!
        let mut prev_qc_hash = None;
        let mut recorded_blocks = Vec::new();
        for h in 1..=25u64 {
            let proposer_addr = deterministic_proposer(&roster, h, 0).unwrap();
            let prop_idx = kps.iter().position(|k| k.address() == proposer_addr).unwrap();
            let staged = nodes[prop_idx]
                .build_block_proposal(0, 1_700_000_000_000 + h * 1000, prev_qc_hash, vec![])
                .await
                .unwrap();
            let proto = staged.active_protocol_version;
            if h < 4 + UPGRADE_ACTIVATION_GRACE_BLOCKS_TESTNET {
                assert_eq!(proto, PROTOCOL_VERSION_V16_089, "height {h} must stay V16 during grace");
            } else {
                assert_eq!(proto, PROTOCOL_VERSION_V17_090, "height {h} must activate V17 after 16-block grace");
            }
            let params = nodes[prop_idx].active_protocol_params(h);
            let prof = params.consensus_profile_digest();
            let sel = nodes[prop_idx].selected_weighted_committee();
            let croot = if !sel.seats.is_empty() {
                crate::committee::compute_weighted_committee_root(&sel.seats)
            } else {
                let committee = nodes[prop_idx].active_committee();
                crate::bft::compute_committee_root(&committee)
            };
            let bh = staged.block.header.block_hash();
            let mut votes = Vec::new();
            for kp in &kps[..3] {
                let signer = fort_crypto::LocalKeypairSigner::new(kp.clone());
                votes.push(
                    BftVote::sign_with_signer(
                        crate::FINAL_TESTNET_CHAIN_ID,
                        nodes[0].genesis_hash(),
                        proto,
                        Some(croot),
                        Some(prof),
                        h,
                        0,
                        BftVoteType::Commit,
                        bh,
                        staged.block.header.timestamp_ms,
                        staged.roots,
                        staged.manifest_hash,
                        None,
                        &signer,
                    )
                    .unwrap(),
                );
            }
            let commit_qc = QuorumCertificate::from_votes(&votes).unwrap();
            prev_qc_hash = Some(commit_qc.statement_hash());
            let mut finalized_blk = staged.block.clone();
            finalized_blk.bft_qc = Some(commit_qc.clone());
            for n in &nodes {
                n.apply_verified_block(finalized_blk.clone()).await.unwrap();
            }
            recorded_blocks.push(finalized_blk);
        }

        // Full block-1-to-tip replay on a fresh follower node must match state_root at every height.
        let mut replay_cfg = NodeConfig::devnet_default().unwrap();
        replay_cfg.chain_id = crate::FINAL_TESTNET_CHAIN_ID;
        replay_cfg.trusted_validators = roster.clone();
        replay_cfg.protocol_schedule = ProtocolSchedule::v16_089_genesis();
        let replay_node = FortNode::new(
            replay_cfg,
            Arc::new(MemoryStateProvider::new()),
            FortVm::with_v13_defaults().unwrap(),
        );
        for blk in &recorded_blocks {
            replay_node.apply_verified_block(blk.clone()).await.unwrap();
            let h = blk.header.height;
            let blk_hdr = nodes[0].get_block(h).unwrap().header;
            assert_eq!(
                replay_node.state_roots().unwrap(),
                fort_state::StateRoots {
                    state_root: blk_hdr.state_root,
                    accounts_root: blk_hdr.accounts_root,
                    note_root: blk_hdr.note_root,
                    nullifier_root: blk_hdr.nullifier_root,
                },
                "replay state_roots mismatch at height {h}"
            );
        }
        assert_eq!(
            replay_node.active_protocol_params(25).protocol_version,
            PROTOCOL_VERSION_V17_090
        );
    }
}
