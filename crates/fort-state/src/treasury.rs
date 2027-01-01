//! Public recipients for the FIP-101 mainnet draft. No issuance or testnet state changes.
use anyhow::{ensure, Context, Result};
use fort_crypto::{sha3_256, ShieldedPaymentAddress};

const MANIFEST: &str = include_str!("../../../specs/FIP-101-treasuries.json");

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MainnetTreasury {
    GrexieTreasury,
    EcosystemGrants,
    CommunityAdoption,
    SecurityResearch,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fip101DaoV2GrexiePool {
    pub role_index: u8,
    pub allocation_fort: u64,
    pub initial_release_fort: u64,
    pub vesting_years: u64,
    pub term_ms: String,
    pub beneficiary_kind: String,
    pub dao_pool_id: Option<u8>,
    pub address: String,
    pub display_id: String,
    pub address_sha3_256: String,
    pub spend_pk: String,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fip101DaoV2LiquidityPool {
    pub allocation_fort: u64,
    pub immediate_genesis_unlock: bool,
    pub public_disclosure_required: bool,
    pub immutable: bool,
    pub beneficiary_kind: String,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fip101DaoV2BeneficiaryPool {
    pub allocation_fort: u64,
    pub cliff_days_mainnet: u64,
    pub cliff_ms_mainnet: String,
    pub term_days: u64,
    pub term_ms: String,
    pub revocable_unvested: bool,
    pub beneficiary_kind: String,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fip120HostSplit {
    pub dao_audits_split_bps: u16,
    pub bug_bounty_split_bps: u16,
    pub dao_audits_allocation_fort: u64,
    pub bug_bounty_allocation_fort: u64,
    pub genesis_dao_audits_fort: u64,
    pub genesis_bug_bounty_fort: u64,
    pub genesis_bug_bounty_pre_mainnet_fort: u64,
    pub genesis_bug_bounty_post_mainnet_fort: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fip101DaoV2DaoPool {
    pub role_index: u8,
    pub allocation_fort: u64,
    pub vesting_years: u64,
    pub term_ms: String,
    pub beneficiary_kind: String,
    pub dao_pool_id: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fip120_host_split: Option<Fip120HostSplit>,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fip101DaoV2Pools {
    pub grexie_treasury: Fip101DaoV2GrexiePool,
    pub grexie_liquidity_pool: Fip101DaoV2LiquidityPool,
    pub grexie_advisory_pool: Fip101DaoV2BeneficiaryPool,
    pub grexie_investor_pool: Fip101DaoV2BeneficiaryPool,
    pub ecosystem_grants: Fip101DaoV2DaoPool,
    pub community_adoption: Fip101DaoV2DaoPool,
    pub security_research: Fip101DaoV2DaoPool,
    pub sponsored_transactions: Fip101DaoV2DaoPool,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyTreasuryPin {
    pub historical_allocation_fort: u64,
    pub retired_for_mainnet_genesis: bool,
    pub address: String,
    pub display_id: String,
    pub address_sha3_256: String,
    pub spend_pk: String,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyPreDaoRecipients {
    pub historical_scope: String,
    pub grexie_treasury: LegacyTreasuryPin,
    pub ecosystem_grants: LegacyTreasuryPin,
    pub community_adoption: LegacyTreasuryPin,
    pub security_research: LegacyTreasuryPin,
}

/// Canonical 5-pool `40,000,000 FORT` `fip101-dao-v2` mainnet treasury manifest (`MONETARY-012`),
/// matching `specs/FIP-101-treasuries.json` and `libfortitude/src/FIP-101-treasuries.json`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fip101DaoV2Manifest {
    pub schedule_version: String,
    pub total_allocation_fort: u64,
    pub pools: Fip101DaoV2Pools,
    pub legacy_pre_dao_v07_recipients: LegacyPreDaoRecipients,
}

impl Fip101DaoV2Manifest {
    /// Extracts the 4 historical ceremony `KoalaTreasuryPin` records (with `grexie_treasury`
    /// sourced from active `pools.grexie_treasury`) for legacy 4-role compatibility checks.
    pub fn to_legacy_koala_manifest(&self) -> KoalaTreasuryManifest {
        KoalaTreasuryManifest {
            grexie_treasury: KoalaTreasuryPin {
                allocation_fort: self
                    .pools
                    .grexie_treasury
                    .allocation_fort
                    .saturating_add(self.pools.grexie_liquidity_pool.allocation_fort)
                    .saturating_add(self.pools.grexie_advisory_pool.allocation_fort)
                    .saturating_add(self.pools.grexie_investor_pool.allocation_fort),
                address: self.pools.grexie_treasury.address.clone(),
                address_sha3_256: self.pools.grexie_treasury.address_sha3_256.clone(),
                display_id: self.pools.grexie_treasury.display_id.clone(),
                spend_pk: self.pools.grexie_treasury.spend_pk.clone(),
            },
            ecosystem_grants: KoalaTreasuryPin {
                allocation_fort: self
                    .legacy_pre_dao_v07_recipients
                    .ecosystem_grants
                    .historical_allocation_fort,
                address: self
                    .legacy_pre_dao_v07_recipients
                    .ecosystem_grants
                    .address
                    .clone(),
                address_sha3_256: self
                    .legacy_pre_dao_v07_recipients
                    .ecosystem_grants
                    .address_sha3_256
                    .clone(),
                display_id: self
                    .legacy_pre_dao_v07_recipients
                    .ecosystem_grants
                    .display_id
                    .clone(),
                spend_pk: self
                    .legacy_pre_dao_v07_recipients
                    .ecosystem_grants
                    .spend_pk
                    .clone(),
            },
            community_adoption: KoalaTreasuryPin {
                allocation_fort: self
                    .legacy_pre_dao_v07_recipients
                    .community_adoption
                    .historical_allocation_fort,
                address: self
                    .legacy_pre_dao_v07_recipients
                    .community_adoption
                    .address
                    .clone(),
                address_sha3_256: self
                    .legacy_pre_dao_v07_recipients
                    .community_adoption
                    .address_sha3_256
                    .clone(),
                display_id: self
                    .legacy_pre_dao_v07_recipients
                    .community_adoption
                    .display_id
                    .clone(),
                spend_pk: self
                    .legacy_pre_dao_v07_recipients
                    .community_adoption
                    .spend_pk
                    .clone(),
            },
            security_research: KoalaTreasuryPin {
                allocation_fort: self
                    .legacy_pre_dao_v07_recipients
                    .security_research
                    .historical_allocation_fort,
                address: self
                    .legacy_pre_dao_v07_recipients
                    .security_research
                    .address
                    .clone(),
                address_sha3_256: self
                    .legacy_pre_dao_v07_recipients
                    .security_research
                    .address_sha3_256
                    .clone(),
                display_id: self
                    .legacy_pre_dao_v07_recipients
                    .security_research
                    .display_id
                    .clone(),
                spend_pk: self
                    .legacy_pre_dao_v07_recipients
                    .security_research
                    .spend_pk
                    .clone(),
            },
        }
    }
}

impl MainnetTreasury {
    /// Resolve a treasury payment destination. Grants and sponsor budgets
    /// have their own authorization and routing under FIP-101 and FIP-103.
    pub fn recipient(self) -> Result<ShieldedPaymentAddress> {
        let parsed: Fip101DaoV2Manifest =
            serde_json::from_str(MANIFEST).context("parse embedded FIP-101-treasuries.json")?;
        self.resolve_v2(&parsed)
    }

    fn resolve_v2(self, manifest: &Fip101DaoV2Manifest) -> Result<ShieldedPaymentAddress> {
        validate_fip101_dao_v2_structure(manifest)?;
        let legacy = manifest.to_legacy_koala_manifest();
        self.resolve(legacy)
    }

    fn resolve(self, pins: KoalaTreasuryManifest) -> Result<ShieldedPaymentAddress> {
        // Independent pins prevent swapping two otherwise valid wallet records.
        let (pin, cap, digest) = match self {
            Self::GrexieTreasury => (
                pins.grexie_treasury,
                10_000_000,
                "535ab3f37381e9e7b6e9a9ebf19af5610c66eaae35eea4cc10617d578db6a99a",
            ),
            Self::EcosystemGrants => (
                pins.ecosystem_grants,
                15_000_000,
                "0c48a1a1192295a5c9897cc01418d31d7eb572e889ba2bfddb9291f850cf3abd",
            ),
            Self::CommunityAdoption => (
                pins.community_adoption,
                10_000_000,
                "0cf276457395f9dde3a7df98efba7f473d393709bf481506aa3e1645dd516c50",
            ),
            Self::SecurityResearch => (
                pins.security_research,
                5_000_000,
                "af11ae43bb0e5bbb4c0f785aa25f7b57e803c1ae3d119eb9b4f4623d6ffe3864",
            ),
        };
        ensure!(pin.allocation_fort == cap, "wrong FIP-101 cap");
        ensure!(
            pin.address_sha3_256 == digest
                && hex::encode(sha3_256(pin.address.as_bytes())) == digest,
            "wrong FIP-101 recipient"
        );
        let address = if self == Self::GrexieTreasury {
            let a = ShieldedPaymentAddress::from_forts3(&pin.address)?;
            a.validate_active_v16_keys()?;
            ensure!(
                a.to_forts3()? == pin.address
                    && a.display_id.to_bech32m() == pin.display_id
                    && hex::encode(a.spend_pk) == pin.spend_pk,
                "inconsistent FIP-101 forts3 public keys"
            );
            a
        } else {
            let a = ShieldedPaymentAddress::from_forts2(&pin.address)?;
            a.validate_koala_spend_pk()?;
            ensure!(
                a.to_forts2()? == pin.address
                    && a.display_id.to_bech32m() == pin.display_id
                    && hex::encode(a.spend_pk) == pin.spend_pk,
                "inconsistent FIP-101 public keys"
            );
            a
        };
        Ok(address)
    }
}

fn validate_fip101_dao_v2_structure(m: &Fip101DaoV2Manifest) -> Result<()> {
    use crate::vesting::{POOL_CLIFF_MS_30D, TERM_MS_10Y, TERM_MS_180D, TERM_MS_20Y, TERM_MS_4Y};
    ensure!(
        m.schedule_version == "fip101-dao-v2",
        "unexpected FIP-101 schedule_version '{}'",
        m.schedule_version
    );
    ensure!(
        m.total_allocation_fort == 40_000_000,
        "FIP-101 total_allocation_fort {} != 40,000,000",
        m.total_allocation_fort
    );
    let g = &m.pools.grexie_treasury;
    ensure!(
        g.role_index == 0
            && g.allocation_fort == 8_000_000
            && g.initial_release_fort == 350_000
            && g.vesting_years == 10
            && g.term_ms == TERM_MS_10Y.to_string()
            && g.beneficiary_kind == "shielded_wallet"
            && g.dao_pool_id.is_none(),
        "invalid FIP-101 Role 0 grexie_treasury pool parameters"
    );
    let liq = &m.pools.grexie_liquidity_pool;
    ensure!(
        liq.allocation_fort == 500_000
            && liq.immediate_genesis_unlock
            && liq.public_disclosure_required
            && liq.immutable
            && liq.beneficiary_kind == "grexie_liquidity_pool",
        "invalid FIP-119 grexie_liquidity_pool parameters"
    );
    let adv = &m.pools.grexie_advisory_pool;
    ensure!(
        adv.allocation_fort == 500_000
            && adv.cliff_days_mainnet == 30
            && adv.cliff_ms_mainnet == POOL_CLIFF_MS_30D.to_string()
            && adv.term_days == 1460
            && adv.term_ms == TERM_MS_4Y.to_string()
            && adv.revocable_unvested
            && adv.beneficiary_kind == "grexie_advisory_pool",
        "invalid FIP-101 grexie_advisory_pool parameters"
    );
    let inv = &m.pools.grexie_investor_pool;
    ensure!(
        inv.allocation_fort == 1_000_000
            && inv.cliff_days_mainnet == 30
            && inv.cliff_ms_mainnet == POOL_CLIFF_MS_30D.to_string()
            && inv.term_days == 180
            && inv.term_ms == TERM_MS_180D.to_string()
            && !inv.revocable_unvested
            && inv.beneficiary_kind == "grexie_investor_pool",
        "invalid FIP-101 grexie_investor_pool parameters"
    );
    let grexie_total = g
        .allocation_fort
        .saturating_add(liq.allocation_fort)
        .saturating_add(adv.allocation_fort)
        .saturating_add(inv.allocation_fort);
    ensure!(
        grexie_total == 10_000_000,
        "Grexie treasury split sum {grexie_total} != 10,000,000"
    );
    let dao_pools = [
        ("ecosystem_grants", 1u8, 15_000_000u64, &m.pools.ecosystem_grants),
        ("community_adoption", 2u8, 6_000_000u64, &m.pools.community_adoption),
        ("security_research", 3u8, 7_000_000u64, &m.pools.security_research),
        ("sponsored_transactions", 4u8, 2_000_000u64, &m.pools.sponsored_transactions),
    ];
    let mut sum_fort = grexie_total;
    for (name, expected_role, expected_alloc, p) in dao_pools {
        ensure!(
            p.role_index == expected_role
                && p.allocation_fort == expected_alloc
                && p.vesting_years == 20
                && p.term_ms == TERM_MS_20Y.to_string()
                && p.beneficiary_kind == "grants_dao_pool"
                && p.dao_pool_id == expected_role,
            "invalid FIP-101 DAO pool '{name}' parameters"
        );
        if expected_role == 3 {
            if let Some(ref split) = p.fip120_host_split {
                ensure!(
                    split.dao_audits_split_bps == 7000
                        && split.bug_bounty_split_bps == 3000
                        && split.dao_audits_allocation_fort == 4_900_000
                        && split.bug_bounty_allocation_fort == 2_100_000
                        && split.genesis_dao_audits_fort == 490_000
                        && split.genesis_bug_bounty_fort == 210_000
                        && split.genesis_bug_bounty_pre_mainnet_fort == 105_000
                        && split.genesis_bug_bounty_post_mainnet_fort == 105_000,
                    "invalid FIP-120 Pool 3 70/30 host split parameters"
                );
            }
        } else {
            ensure!(
                p.fip120_host_split.is_none(),
                "fip120_host_split only applies to Role 3 security_research"
            );
        }
        sum_fort = sum_fort.saturating_add(p.allocation_fort);
    }
    ensure!(
        sum_fort == m.total_allocation_fort,
        "FIP-101 8-pool sum {sum_fort} != total_allocation_fort {}",
        m.total_allocation_fort
    );
    let lg = &m.legacy_pre_dao_v07_recipients.grexie_treasury;
    ensure!(
        lg.retired_for_mainnet_genesis
            && lg.historical_allocation_fort == grexie_total
            && lg.address.starts_with("forts2:")
            && lg.address_sha3_256
                == "fa6ac04af6b0615190926da2f476bcbbca01f23ff48c102518f0e58c3f1cd16b",
        "legacy pre-FIP-118 grexie_treasury entry must carry retired_for_mainnet_genesis = true and historical forts2 pin"
    );
    ensure!(
        m.legacy_pre_dao_v07_recipients
            .ecosystem_grants
            .retired_for_mainnet_genesis
            && m.legacy_pre_dao_v07_recipients
                .community_adoption
                .retired_for_mainnet_genesis
            && m.legacy_pre_dao_v07_recipients
                .security_research
                .retired_for_mainnet_genesis,
        "retired pre-DAO ceremony pools 1..=3 must carry retired_for_mainnet_genesis = true"
    );
    Ok(())
}

/// Strictly verifies a canonical 5-pool `40,000,000 FORT` `fip101-dao-v2` treasury manifest,
/// returning `(parsed_manifest, verified_grexie_treasury_recipient)` (`MONETARY-012`).
pub fn verify_fip101_dao_v2_manifest(
    json_str: &str,
) -> Result<(Fip101DaoV2Manifest, ShieldedPaymentAddress)> {
    let manifest: Fip101DaoV2Manifest =
        serde_json::from_str(json_str).context("parse FIP-101 fip101-dao-v2 treasury manifest")?;
    validate_fip101_dao_v2_structure(&manifest)?;
    let legacy = manifest.to_legacy_koala_manifest();
    let verified = verify_legacy_koala_manifest_struct(&legacy)?;
    Ok((manifest, verified[0].clone()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_swapped_equal_cap_treasuries_and_inconsistent_metadata() {
        let v2_manifest = || serde_json::from_str::<Fip101DaoV2Manifest>(MANIFEST).unwrap();
        let legacy_manifest = || v2_manifest().to_legacy_koala_manifest();
        let role = MainnetTreasury::GrexieTreasury;
        let mut pins = legacy_manifest();
        std::mem::swap(&mut pins.grexie_treasury, &mut pins.community_adoption);
        assert!(role.resolve(pins).is_err());
        let mut pins = legacy_manifest();
        pins.grexie_treasury.display_id = pins.security_research.display_id.clone();
        assert!(role.resolve(pins).is_err());
        let mut pins = legacy_manifest();
        pins.grexie_treasury.allocation_fort += 1;
        assert!(role.resolve(pins).is_err());

        // Tampering any 5-pool fip101-dao-v2 schedule field MUST fail closed!
        let mut bad_v2 = v2_manifest();
        bad_v2.pools.sponsored_transactions.allocation_fort -= 1;
        assert!(role.resolve_v2(&bad_v2).is_err());
        let mut bad_v2_mismatch = v2_manifest();
        bad_v2_mismatch.legacy_pre_dao_v07_recipients.grexie_treasury.address_sha3_256 =
            bad_v2_mismatch.legacy_pre_dao_v07_recipients.security_research.address_sha3_256.clone();
        assert!(role.resolve_v2(&bad_v2_mismatch).is_err());
    }

    #[test]
    fn vesting_genesis_succeeds_with_koala_forts2_pins_and_rejects_tampering() {
        // 1. Canonical 5-pool fip101-dao-v2 manifest verifies verbatim!
        let (v2_manifest, grexie_v2) =
            verify_fip101_dao_v2_manifest(MANIFEST).expect("5-pool fip101-dao-v2 manifest verifies");
        assert_eq!(v2_manifest.schedule_version, "fip101-dao-v2");
        assert_eq!(v2_manifest.total_allocation_fort, 40_000_000);
        assert_eq!(
            v2_manifest.pools.grexie_treasury.allocation_fort
                + v2_manifest.pools.grexie_liquidity_pool.allocation_fort
                + v2_manifest.pools.grexie_advisory_pool.allocation_fort
                + v2_manifest.pools.grexie_investor_pool.allocation_fort
                + v2_manifest.pools.ecosystem_grants.allocation_fort
                + v2_manifest.pools.community_adoption.allocation_fort
                + v2_manifest.pools.security_research.allocation_fort
                + v2_manifest.pools.sponsored_transactions.allocation_fort,
            40_000_000
        );

        // 2. All 4 pinned Vault recipients resolve cleanly as canonical KoalaBear forts2: addresses.
        let mut seen = std::collections::HashSet::new();
        for role in [
            MainnetTreasury::GrexieTreasury,
            MainnetTreasury::EcosystemGrants,
            MainnetTreasury::CommunityAdoption,
            MainnetTreasury::SecurityResearch,
        ] {
            let addr = role.recipient().expect("pinned KoalaBear forts2: treasury resolves");
            addr.validate_koala_spend_pk().expect("canonical KoalaBear spend_pk");
            assert!(seen.insert(addr.spend_pk), "duplicate spend_pk across roles");
        }
        assert_eq!(MainnetTreasury::GrexieTreasury.recipient().unwrap(), grexie_v2);

        // 3. verify_koala_treasury_manifest accepts BOTH the canonical 5-pool v2 JSON AND legacy 4-key JSON.
        let verified = verify_koala_treasury_manifest(MANIFEST).expect("v2 manifest verifies");
        assert_eq!(verified.len(), 4);
        assert_eq!(verified[0], grexie_v2);
        let legacy_json = serde_json::to_string(&v2_manifest.to_legacy_koala_manifest()).unwrap();
        let verified_legacy =
            verify_koala_treasury_manifest(&legacy_json).expect("legacy 4-key manifest verifies");
        assert_eq!(verified_legacy, verified);

        // 4. Chain 4134 legacy vesting_genesis builders now delegate to the canonical 5-contract
        //    40,000,000 FORT layout (fixing MONETARY-012 5M shortfall!) with Role 0's 10% (1M FORT)
        //    automatically released into the genesis shielded note tree at Block 0.
        let fake_wasm = b"\0asm\x01\x00\x00\x00";
        let hash = sha3_256(fake_wasm);
        #[allow(deprecated)]
        let batch = vesting_genesis(MAINNET_CHAIN_ID, 1_900_000_000_000, fake_wasm, hash)
            .expect("vesting_genesis must succeed with canonical 8-account 40M layout");
        assert_eq!(batch.accounts.len(), 8);
        assert_eq!(batch.custody_updates.len(), 3);
        assert_eq!(batch.new_notes.len(), 1);
        assert_eq!(
            batch.accounts.values().map(|a| a.balance).sum::<u128>()
                + crate::vesting::ROLE0_INITIAL_RELEASE_FORT,
            crate::vesting::TOTAL_GENESIS_VESTING_FORT
        );
        #[allow(deprecated)]
        let batch2 = vesting_genesis_from_koala_manifest(
            MAINNET_CHAIN_ID,
            1_900_000_000_000,
            fake_wasm,
            hash,
            MANIFEST,
        )
        .expect("vesting_genesis_from_koala_manifest must succeed with 8-account 40M layout");
        assert_eq!(batch2.accounts.len(), 8);
        assert_eq!(batch2.custody_updates.len(), 3);
        assert_eq!(batch2.new_notes.len(), 1);
        assert_eq!(
            batch2.accounts.values().map(|a| a.balance).sum::<u128>()
                + crate::vesting::ROLE0_INITIAL_RELEASE_FORT,
            crate::vesting::TOTAL_GENESIS_VESTING_FORT
        );

        // 5. Tampered checksum, duplicate role, or legacy forts1: prefix MUST fail closed!
        let mut bad = v2_manifest.to_legacy_koala_manifest();
        let mut addr_bytes = bad.grexie_treasury.address.clone().into_bytes();
        addr_bytes[20] = if addr_bytes[20] == b'A' { b'B' } else { b'A' };
        bad.grexie_treasury.address = String::from_utf8(addr_bytes).unwrap();
        bad.grexie_treasury.address_sha3_256 =
            hex::encode(sha3_256(bad.grexie_treasury.address.as_bytes()));
        assert!(verify_koala_treasury_manifest(&serde_json::to_string(&bad).unwrap()).is_err());

        let mut dup = v2_manifest.to_legacy_koala_manifest();
        dup.community_adoption = dup.grexie_treasury.clone();
        assert!(verify_koala_treasury_manifest(&serde_json::to_string(&dup).unwrap()).is_err());

        let mut bad_v2 = v2_manifest.clone();
        bad_v2.pools.grexie_treasury.address = bad.grexie_treasury.address.clone();
        bad_v2.pools.grexie_treasury.address_sha3_256 = bad.grexie_treasury.address_sha3_256.clone();
        assert!(verify_koala_treasury_manifest(&serde_json::to_string(&bad_v2).unwrap()).is_err());
        assert!(verify_fip101_dao_v2_manifest(&serde_json::to_string(&bad_v2).unwrap()).is_err());

        // Wrong chain ID must fail closed for legacy mainnet-only helper
        #[allow(deprecated)]
        {
            assert!(vesting_genesis(4314, 1_900_000_000_000, fake_wasm, hash).is_err());
        }

        // 5. Updated FIP-101/FIP-116 5-pool multi-horizon vesting applies to BOTH Mainnet (4134) & Maranaia (4314)
        let grexie = MainnetTreasury::GrexieTreasury.recipient().unwrap();
        for cid in [MAINNET_CHAIN_ID, MARANAIA_CHAIN_ID] {
            let dao_addr = dao_treasury_address_for_chain(cid);
            let dao_batch = vesting_genesis_dao_v2(
                cid,
                1_900_000_000_000,
                fake_wasm,
                hash,
                &grexie,
                dao_addr,
            )
            .expect("8-account DAO + Grexie pools vesting genesis must succeed on 4134 & 4314");
            assert_eq!(dao_batch.accounts.len(), 8);
            assert_eq!(dao_batch.custody_updates.len(), 3);
            assert_eq!(dao_batch.new_notes.len(), 1);
            let total_genesis: u128 = dao_batch.accounts.values().map(|a| a.balance).sum::<u128>()
                + crate::vesting::ROLE0_INITIAL_RELEASE_FORT;
            assert_eq!(total_genesis, 40_000_000 * crate::vesting::FORT);
        }
        assert!(vesting_genesis_dao_v2(
            4080,
            1_900_000_000_000,
            fake_wasm,
            hash,
            &grexie,
            dao_treasury_address_for_chain(MAINNET_CHAIN_ID)
        )
        .is_err());
        // Verify exact 10-year Grexie Development (8.0M: 350K genesis + 7.65M over 10y) vs 20-year DAO (30M)
        use crate::vesting::{vested, FORT, TERM_MS_10Y, TERM_MS_20Y};
        let g = 1_900_000_000_000u64;
        assert_eq!(vested(0, g, g).unwrap(), 350_000 * FORT);
        assert_eq!(vested(0, g, g + TERM_MS_10Y / 2).unwrap(), 4_175_000 * FORT);
        assert_eq!(vested(0, g, g + TERM_MS_10Y).unwrap(), 8_000_000 * FORT);
        let dao_at = |t: u64| -> u128 { (1u8..=4).map(|r| vested(r, g, t).unwrap()).sum() };
        assert_eq!(dao_at(g), 3_000_000 * FORT);
        assert_eq!(dao_at(g + TERM_MS_20Y / 4), 9_750_000 * FORT); // Year 5
        assert_eq!(dao_at(g + TERM_MS_20Y / 2), 16_500_000 * FORT); // Year 10
        assert_eq!(dao_at(g + TERM_MS_20Y), 30_000_000 * FORT); // Year 20

        // Verify deterministic FIP-119 Liquidity Pool addresses
        assert_eq!(
            liquidity_pool_address_for_chain(MAINNET_CHAIN_ID).to_bech32m(),
            "fort1tmu5mxja8grslgllewr44qfrep3jqdjmyzx64q7y4cpvrua24jtq4yvspe"
        );
        assert_eq!(
            liquidity_pool_address_for_chain(MARANAIA_CHAIN_ID).to_bech32m(),
            "fort1dna0l5eg33frxtcvzlmwfxhju9qlwz55rj25a78pd4fseq9mwlmqtxfjgh"
        );

        // 6. Verify pinned default Grexie Development Grants DAO authority & Vesting/Liquidity Pool admin tags are canonical KoalaBear digests
        let mainnet_auth = default_grants_dao_authority_tag_for_chain(MAINNET_CHAIN_ID)
            .expect("mainnet default authority tag");
        let maranaia_auth = default_grants_dao_authority_tag_for_chain(MARANAIA_CHAIN_ID)
            .expect("maranaia default authority tag");
        let mainnet_adv = default_advisory_pool_admin_tag_for_chain(MAINNET_CHAIN_ID)
            .expect("mainnet advisory admin tag");
        let maranaia_adv = default_advisory_pool_admin_tag_for_chain(MARANAIA_CHAIN_ID)
            .expect("maranaia advisory admin tag");
        let mainnet_inv = default_investor_pool_admin_tag_for_chain(MAINNET_CHAIN_ID)
            .expect("mainnet investor admin tag");
        let maranaia_inv = default_investor_pool_admin_tag_for_chain(MARANAIA_CHAIN_ID)
            .expect("maranaia investor admin tag");
        let mainnet_liq = default_liquidity_pool_admin_tag_for_chain(MAINNET_CHAIN_ID)
            .expect("mainnet liquidity issuer tag");
        let maranaia_liq = default_liquidity_pool_admin_tag_for_chain(MARANAIA_CHAIN_ID)
            .expect("maranaia liquidity issuer tag");
        assert_eq!(
            hex::encode(mainnet_auth),
            "46ce390a28846455b902784411ac03421d4f4844d28bd131540b963b99056d41"
        );
        assert_eq!(
            hex::encode(maranaia_auth),
            "39a81709cb75a268b8fd282e9135b814657c1a797672483130e9ef31e8595e7a"
        );
        assert_eq!(
            hex::encode(mainnet_adv),
            "fe1c5e06d433180f7d0bf256a7754673c6db415831550d73e53035188b27c012"
        );
        assert_eq!(
            hex::encode(mainnet_inv),
            "9f2ee95591c8bb5c1ed234218de94939cc9dd756eb7e3f4e480395417cd1df2e"
        );
        assert_eq!(
            hex::encode(maranaia_adv),
            "789deb4f44f66363ffd4063cee76172af8a68f46cdf672572172db42616ca93b"
        );
        assert_eq!(
            hex::encode(maranaia_inv),
            "6d252a3eae68c666ef4e0d242d326b4720c9da6554ca5f5caa881863d151513a"
        );
        assert_eq!(
            hex::encode(mainnet_liq),
            "32faa023c0b5c879834ccb397402be00e643a4733155231d908b2e1d6559603f"
        );
        assert_eq!(
            hex::encode(maranaia_liq),
            "2ca6906989cba724f9c85a0ff5cd555d02e2bb12fbc0a957c286632a1b29d82a"
        );
        let all_tags = [
            mainnet_auth,
            maranaia_auth,
            mainnet_adv,
            maranaia_adv,
            mainnet_inv,
            maranaia_inv,
            mainnet_liq,
            maranaia_liq,
        ];
        for i in 0..all_tags.len() {
            for j in (i + 1)..all_tags.len() {
                assert_ne!(all_tags[i], all_tags[j], "all contract-scoped tags must be distinct");
            }
        }
        assert!(default_grants_dao_authority_tag_for_chain(4080).is_none());
        assert!(default_advisory_pool_admin_tag_for_chain(4080).is_none());
        assert!(default_investor_pool_admin_tag_for_chain(4080).is_none());
        assert!(default_liquidity_pool_admin_tag_for_chain(4080).is_none());
        const KOALABEAR_PRIME: u32 = 0x7f00_0001;
        for tag in all_tags {
            assert_ne!(tag, [0u8; 32]);
            for chunk in tag.chunks_exact(4) {
                let limb = u32::from_le_bytes(chunk.try_into().unwrap());
                assert!(limb < KOALABEAR_PRIME, "non-canonical KoalaBear limb {limb:#x}");
            }
        }

        // 7. Verify exact deterministic FIP-120 Bug Bounty & GrexieAuthorityRegistry addresses
        //    and Tim's 4 real pinned Grexie Treasury tag40s!
        let m_reg = grexie_authority_registry_address_for_chain(MAINNET_CHAIN_ID);
        let t_reg = grexie_authority_registry_address_for_chain(MARANAIA_CHAIN_ID);
        let m_bty = bug_bounty_proxy_address_for_chain(MAINNET_CHAIN_ID);
        let t_bty = bug_bounty_proxy_address_for_chain(MARANAIA_CHAIN_ID);
        assert_eq!(
            m_reg.to_bech32m(),
            "fort12wvfpwlpfy7xt8cq4444jwk3y0xj4k5s208mrdm4hyl5a6rj7qqsdjjz5c"
        );
        assert_eq!(
            t_reg.to_bech32m(),
            "fort19x42eyx3wuur2sk8p5a32h8dzxva76k5nstjylprpz8jlnam8fwsqm2jm8"
        );
        assert_eq!(
            m_bty.to_bech32m(),
            "fort1ja9y5gvgepeukplu5p9s2lwfag47m57u9erugzt69tzsswwcjtjq5a5g96"
        );
        assert_eq!(
            t_bty.to_bech32m(),
            "fort14u9kp22prsuqd2q6vrau5dpfpvd4du896ypn5rccmsuq9dezds5seykwre"
        );

        let pinned_new = [
            (
                MAINNET_CHAIN_ID,
                m_reg,
                default_registry_op_tag_for_chain(MAINNET_CHAIN_ID).unwrap(),
                "ef0bc75b695131307485651725d75c5f505c29494da62e07763e547c12867434b96d0a3171e15787",
                "ft1n70919q2snfmds9anlcsc33a8h27b1qd9yt9tbgi0za0wl0z01daygx82nb0qv",
            ),
            (
                MAINNET_CHAIN_ID,
                m_bty,
                default_bug_bounty_op_tag_for_chain(MAINNET_CHAIN_ID).unwrap(),
                "af48ce4473ad06239c6b02006091ed5952c7f843c5db0b165bc9f8696e2222417f107b9c5a0c870e",
                "ft1h0a659928no772m1z9c7wyo37emfcm9wk6v7ccvu5suk8erqw6175hins6cgzy",
            ),
            (
                MARANAIA_CHAIN_ID,
                t_reg,
                default_registry_op_tag_for_chain(MARANAIA_CHAIN_ID).unwrap(),
                "5ae2ff79da29912cb11872782f0caa197726b96d83d0976ed0f99e3144a2801d097010a1b748dce6",
                "ft18th3315iq8tqro4u1bzxyt9jholc4qrvxt1zvtstivvzdwu4ygzvu1rkah5aee",
            ),
            (
                MARANAIA_CHAIN_ID,
                t_bty,
                default_bug_bounty_op_tag_for_chain(MARANAIA_CHAIN_ID).unwrap(),
                "025d8f53ca7740736be7c87d340a80382ad8187e0359595fd365e47c2f5b273d92d498dc502a9347",
                "ft1089gjumo4scg6wt80kjdsog6k2kragsfyefj4p784b9y0tn20b450arjrntbnr",
            ),
        ];
        for (cid, contract_addr, raw_tag32, expected_hex, expected_ft1) in pinned_new {
            for chunk in raw_tag32.chunks_exact(4) {
                let limb = u32::from_le_bytes(chunk.try_into().unwrap());
                assert!(limb < KOALABEAR_PRIME, "non-canonical KoalaBear limb {limb:#x}");
            }
            let tag40 = fort_crypto::derive_tag40(raw_tag32, cid, contract_addr);
            assert_eq!(hex::encode(tag40), expected_hex);
            assert_eq!(fort_crypto::encode_tag40_base36(&tag40), expected_ft1);
            assert!(fort_crypto::verify_tag40(&tag40, cid, contract_addr));
        }

        // 8. Verify Pool 3 70/30 exact overflow-safe split & V18 genesis batch conservation!
        use crate::vesting::{
            split_pool3_release, BUG_BOUNTY_GENESIS_FORT, DAO_POOL3_AUDITS_GENESIS_FORT,
            ROLE0_INITIAL_RELEASE_FORT, ROLE3_INITIAL_RELEASE_FORT, TOTAL_GENESIS_VESTING_FORT,
        };
        for due in [
            0u128,
            1,
            2,
            3,
            4,
            7,
            9,
            10,
            11,
            99,
            100,
            1_000_000_000_000_000_001,
            ROLE3_INITIAL_RELEASE_FORT,
            7_000_000 * FORT,
            u128::MAX,
        ] {
            let (bounty, audits) = split_pool3_release(due);
            assert_eq!(bounty.checked_add(audits), Some(due));
        }
        assert_eq!(split_pool3_release(10), (3, 7));
        assert_eq!(split_pool3_release(11), (3, 8));
        assert_eq!(split_pool3_release(700_000 * FORT), (210_000 * FORT, 490_000 * FORT));

        for cid in [MAINNET_CHAIN_ID, MARANAIA_CHAIN_ID] {
            let dao_addr = dao_treasury_address_for_chain(cid);
            let v18_batch = vesting_genesis_dao_v2_v18(
                cid,
                1_900_000_000_000,
                fake_wasm,
                hash,
                &grexie,
                dao_addr,
            )
            .expect("V18 genesis batch");
            assert_eq!(v18_batch.accounts.len(), 10);
            assert_eq!(v18_batch.custody_updates.len(), 5);
            assert_eq!(
                v18_batch.custody_updates[&bug_bounty_proxy_address_for_chain(cid)].custody_balance,
                BUG_BOUNTY_GENESIS_FORT
            );
            assert_eq!(
                v18_batch.custody_updates[&dao_addr].custody_balance,
                DAO_POOL3_AUDITS_GENESIS_FORT
            );
            let tot: u128 = v18_batch.accounts.values().map(|a| a.balance).sum::<u128>()
                + ROLE0_INITIAL_RELEASE_FORT;
            assert_eq!(tot, TOTAL_GENESIS_VESTING_FORT);
        }
        assert_eq!(default_recovery_set_for_chain(MAINNET_CHAIN_ID).0, 0);
        assert!(default_recovery_set_for_chain(MAINNET_CHAIN_ID).1.is_empty());
        assert_eq!(default_recovery_set_for_chain(MARANAIA_CHAIN_ID).0, 2);
        assert_eq!(default_recovery_set_for_chain(MARANAIA_CHAIN_ID).1.len(), 3);
        for cid in [MAINNET_CHAIN_ID, MARANAIA_CHAIN_ID] {
            let bpk = default_bounty_backend_pubkey_for_chain(cid).unwrap();
            assert_eq!(bpk.len(), 1952);
            assert_eq!(
                hex::encode(fort_crypto::sha3_256(&bpk)),
                "7aae0c18487fe0b7e88c9c4a09a90ce7811f74738808053853534df620900a0c",
                "unified production ML-DSA-65 backend pubkey SHA3-256 mismatch on chain {cid}"
            );
        }

        // Verify ALL 6 pinned hardware-backed Honeypot recovery tag40s (3 Mainnet + 3 Maranaia):
        // exact FIP-4 base36 encodings, canonical KoalaBear limbs, strict pairwise distinctness,
        // and strict distinctness from each chain's registry operational key!
        let expected_mainnet_rec = [
            "ft1lr2zkcpd2uijopm7g6rcy56rq361zjnjyncuugqaqlpexnub6ws1jg1g4xwwsu",
            "ft1c2ohv0lid8x2ze32drkdvgindmd7nap99x1ob9c2gvdt099vqut99a08cbp492",
            "ft1jyg50a11h34g7xm2l8wl1lasip1fxg8t8i8yzxsg6kgy33m2g7mgh4sh8v0tlz",
        ];
        let expected_maranaia_rec = [
            "ft1mocvoc36zfwnpdri6ozz8sg8a24sta78l8tw1u792vybjmz5ze2ebbdeq5ap2u",
            "ft17pwcz0e44k63ywz6tarok4suo8pt7mvwwdql01rikajhj5qpmtjaa41ftd3dhk",
            "ft17zjlz5har00jrm8bbyvdmxx5bfcytin8dyaejccdnya6haeojshv8azc9v4bsm",
        ];
        for (cid, expected_strs) in [
            (MAINNET_CHAIN_ID, expected_mainnet_rec),
            (MARANAIA_CHAIN_ID, expected_maranaia_rec),
        ] {
            let (norm, em, raws) = default_recovery_tag_set_for_chain(cid);
            assert_eq!(norm, DEFAULT_RECOVERY_TAG_NORMAL_THRESHOLD);
            assert_eq!(em, DEFAULT_RECOVERY_TAG_EMERGENCY_THRESHOLD);
            assert_eq!((norm, em, raws.len()), (1, 2, 3));
            let reg_addr = grexie_authority_registry_address_for_chain(cid);
            let op_raw = default_registry_op_tag_for_chain(cid).unwrap();
            for (i, raw) in raws.iter().enumerate() {
                assert_ne!(*raw, op_raw, "recovery tag {i} must differ from operational tag");
                for j in 0..i {
                    assert_ne!(*raw, raws[j], "recovery tags {i} and {j} must be distinct");
                }
                assert!(
                    fort_zk::koala::bytes32_to_koala_strict(raw).is_ok(),
                    "recovery tag {i} on chain {cid} must have canonical KoalaBear limbs"
                );
                let t40 = fort_crypto::derive_tag40(*raw, cid, reg_addr);
                assert_eq!(fort_crypto::encode_tag40_base36(&t40), expected_strs[i]);
            }
        }
    }
}

pub const MAINNET_CHAIN_ID: u64 = 4134;
pub const MARANAIA_CHAIN_ID: u64 = 4314;

/// Default initial `FortitudeGrantsDAO` `grantAuthority` `tag32` for Mainnet (`Chain 4134`):
/// Grexie Development (`fort-fip101-grexie-treasury-mlkem1024`) scoped to `dao_treasury_address_for_chain(4134)`
/// (`fort1sngsy2vfvywy290mjtsdcps6nmatn96hjk8rasw3lj8gfw75vngsxdwlcg`).
pub const DEFAULT_MAINNET_GRANTS_DAO_AUTHORITY_TAG: [u8; 32] = [
    0x46, 0xce, 0x39, 0x0a, 0x28, 0x84, 0x64, 0x55,
    0xb9, 0x02, 0x78, 0x44, 0x11, 0xac, 0x03, 0x42,
    0x1d, 0x4f, 0x48, 0x44, 0xd2, 0x8b, 0xd1, 0x31,
    0x54, 0x0b, 0x96, 0x3b, 0x99, 0x05, 0x6d, 0x41,
];

/// Default initial `FortitudeGrantsDAO` `grantAuthority` `tag32` for Maranaia Testnet (`Chain 4314`):
/// Grexie Development (`fort-fip101-grexie-treasury-mlkem1024`) scoped to `dao_treasury_address_for_chain(4314)`
/// (`fort1y58r73t770q4scmjg5mr68p0gdes5qm9xvm8nwxk8cdfu7a6w4eq7a4f3h`).
pub const DEFAULT_MARANAIA_GRANTS_DAO_AUTHORITY_TAG: [u8; 32] = [
    0x39, 0xa8, 0x17, 0x09, 0xcb, 0x75, 0xa2, 0x68,
    0xb8, 0xfd, 0x28, 0x2e, 0x91, 0x35, 0xb8, 0x14,
    0x65, 0x7c, 0x1a, 0x79, 0x76, 0x72, 0x48, 0x31,
    0x30, 0xe9, 0xef, 0x31, 0xe8, 0x59, 0x5e, 0x7a,
];

/// Returns the default Grexie Development bootstrap `grantAuthority` `tag32` for monetary-policy chains.
pub const fn default_grants_dao_authority_tag_for_chain(chain_id: u64) -> Option<[u8; 32]> {
    match chain_id {
        MAINNET_CHAIN_ID => Some(DEFAULT_MAINNET_GRANTS_DAO_AUTHORITY_TAG),
        MARANAIA_CHAIN_ID => Some(DEFAULT_MARANAIA_GRANTS_DAO_AUTHORITY_TAG),
        _ => None,
    }
}

/// Default Grexie Development `GrexieAdvisoryPool` admin `tag32` for Mainnet (`Chain 4134`),
/// scoped to `advisory_pool_address_for_chain(4134)` (`fort1cv77rm0pape4vwwkzjusz9mxdk2hkmkgjzvaxzgqnrj2y8543pgs4l68x3`).
pub const DEFAULT_MAINNET_ADVISORY_POOL_ADMIN_TAG: [u8; 32] = [
    0xfe, 0x1c, 0x5e, 0x06, 0xd4, 0x33, 0x18, 0x0f,
    0x7d, 0x0b, 0xf2, 0x56, 0xa7, 0x75, 0x46, 0x73,
    0xc6, 0xdb, 0x41, 0x58, 0x31, 0x55, 0x0d, 0x73,
    0xe5, 0x30, 0x35, 0x18, 0x8b, 0x27, 0xc0, 0x12,
];

/// Default Grexie Development `GrexieAdvisoryPool` admin `tag32` for Maranaia (`Chain 4314`),
/// scoped to `advisory_pool_address_for_chain(4314)` (`fort1gwf3n5e83anvjfshezm6emh8lvye54acydph3plw5q08v8q6gasqzww66g`).
pub const DEFAULT_MARANAIA_ADVISORY_POOL_ADMIN_TAG: [u8; 32] = [
    0x78, 0x9d, 0xeb, 0x4f, 0x44, 0xf6, 0x63, 0x63,
    0xff, 0xd4, 0x06, 0x3c, 0xee, 0x76, 0x17, 0x2a,
    0xf8, 0xa6, 0x8f, 0x46, 0xcd, 0xf6, 0x72, 0x57,
    0x21, 0x72, 0xdb, 0x42, 0x61, 0x6c, 0xa9, 0x3b,
];

/// Default Grexie Development `GrexieInvestorPool` admin `tag32` for Mainnet (`Chain 4134`),
/// scoped to `investor_pool_address_for_chain(4134)` (`fort1ayt4g8ulcshgwjjwnm8r6az9ztjk5tsv8py2aaqz3967zk2j29us8rdghv`).
pub const DEFAULT_MAINNET_INVESTOR_POOL_ADMIN_TAG: [u8; 32] = [
    0x9f, 0x2e, 0xe9, 0x55, 0x91, 0xc8, 0xbb, 0x5c,
    0x1e, 0xd2, 0x34, 0x21, 0x8d, 0xe9, 0x49, 0x39,
    0xcc, 0x9d, 0xd7, 0x56, 0xeb, 0x7e, 0x3f, 0x4e,
    0x48, 0x03, 0x95, 0x41, 0x7c, 0xd1, 0xdf, 0x2e,
];

/// Default Grexie Development `GrexieInvestorPool` admin `tag32` for Maranaia (`Chain 4314`),
/// scoped to `investor_pool_address_for_chain(4314)` (`fort12gnftuytx3x4ktqynkrmavq7chvpa3jpe7ceqwc0lssvcyre5d0s5arcxu`).
pub const DEFAULT_MARANAIA_INVESTOR_POOL_ADMIN_TAG: [u8; 32] = [
    0x6d, 0x25, 0x2a, 0x3e, 0xae, 0x68, 0xc6, 0x66,
    0xef, 0x4e, 0x0d, 0x24, 0x2d, 0x32, 0x6b, 0x47,
    0x20, 0xc9, 0xda, 0x65, 0x54, 0xca, 0x5f, 0x5c,
    0xaa, 0x88, 0x18, 0x63, 0xd1, 0x51, 0x51, 0x3a,
];

/// Default Grexie Development `FortitudeLiquidityPool` issuer `tag32` for Mainnet (`Chain 4134`),
/// scoped to `liquidity_pool_address_for_chain(4134)` (`fort1tmu5mxja8grslgllewr44qfrep3jqdjmyzx64q7y4cpvrua24jtq4yvspe`).
pub const DEFAULT_MAINNET_LIQUIDITY_POOL_ADMIN_TAG: [u8; 32] = [
    0x32, 0xfa, 0xa0, 0x23, 0xc0, 0xb5, 0xc8, 0x79,
    0x83, 0x4c, 0xcb, 0x39, 0x74, 0x02, 0xbe, 0x00,
    0xe6, 0x43, 0xa4, 0x73, 0x31, 0x55, 0x23, 0x1d,
    0x90, 0x8b, 0x2e, 0x1d, 0x65, 0x59, 0x60, 0x3f,
];

/// Default Grexie Development `FortitudeLiquidityPool` issuer `tag32` for Maranaia (`Chain 4314`),
/// scoped to `liquidity_pool_address_for_chain(4314)` (`fort1dna0l5eg33frxtcvzlmwfxhju9qlwz55rj25a78pd4fseq9mwlmqtxfjgh`).
pub const DEFAULT_MARANAIA_LIQUIDITY_POOL_ADMIN_TAG: [u8; 32] = [
    0x2c, 0xa6, 0x90, 0x69, 0x89, 0xcb, 0xa7, 0x24,
    0xf9, 0xc8, 0x5a, 0x0f, 0xf5, 0xcd, 0x55, 0x5d,
    0x02, 0xe2, 0xbb, 0x12, 0xfb, 0xc0, 0xa9, 0x57,
    0xc2, 0x86, 0x63, 0x2a, 0x1b, 0x29, 0xd8, 0x2a,
];

/// Pinned Grexie Development `GrexieAuthorityRegistryProxy` operational `raw_tag32` for Mainnet (`Chain 4134`),
/// scoped to `grexie_authority_registry_address_for_chain(4134)` (`fort12wvfpwlpfy7xt8cq4444jwk3y0xj4k5s208mrdm4hyl5a6rj7qqsdjjz5c`,
/// `tag40` = `ft1n70919q2snfmds9anlcsc33a8h27b1qd9yt9tbgi0za0wl0z01daygx82nb0qv`).
pub const DEFAULT_MAINNET_REGISTRY_OP_TAG: [u8; 32] = [
    0xef, 0x0b, 0xc7, 0x5b, 0x69, 0x51, 0x31, 0x30,
    0x74, 0x85, 0x65, 0x17, 0x25, 0xd7, 0x5c, 0x5f,
    0x50, 0x5c, 0x29, 0x49, 0x4d, 0xa6, 0x2e, 0x07,
    0x76, 0x3e, 0x54, 0x7c, 0x12, 0x86, 0x74, 0x34,
];

/// Pinned Grexie Development `GrexieAuthorityRegistryProxy` operational `raw_tag32` for Maranaia (`Chain 4314`),
/// scoped to `grexie_authority_registry_address_for_chain(4314)` (`fort19x42eyx3wuur2sk8p5a32h8dzxva76k5nstjylprpz8jlnam8fwsqm2jm8`,
/// `tag40` = `ft18th3315iq8tqro4u1bzxyt9jholc4qrvxt1zvtstivvzdwu4ygzvu1rkah5aee`).
pub const DEFAULT_MARANAIA_REGISTRY_OP_TAG: [u8; 32] = [
    0x5a, 0xe2, 0xff, 0x79, 0xda, 0x29, 0x91, 0x2c,
    0xb1, 0x18, 0x72, 0x78, 0x2f, 0x0c, 0xaa, 0x19,
    0x77, 0x26, 0xb9, 0x6d, 0x83, 0xd0, 0x97, 0x6e,
    0xd0, 0xf9, 0x9e, 0x31, 0x44, 0xa2, 0x80, 0x1d,
];

/// Pinned Grexie Development `FortitudeBugBountyProxy` operational `raw_tag32` for Mainnet (`Chain 4134`),
/// scoped to `bug_bounty_proxy_address_for_chain(4134)` (`fort1ja9y5gvgepeukplu5p9s2lwfag47m57u9erugzt69tzsswwcjtjq5a5g96`,
/// `tag40` = `ft1h0a659928no772m1z9c7wyo37emfcm9wk6v7ccvu5suk8erqw6175hins6cgzy`).
pub const DEFAULT_MAINNET_BOUNTY_OP_TAG: [u8; 32] = [
    0xaf, 0x48, 0xce, 0x44, 0x73, 0xad, 0x06, 0x23,
    0x9c, 0x6b, 0x02, 0x00, 0x60, 0x91, 0xed, 0x59,
    0x52, 0xc7, 0xf8, 0x43, 0xc5, 0xdb, 0x0b, 0x16,
    0x5b, 0xc9, 0xf8, 0x69, 0x6e, 0x22, 0x22, 0x41,
];

/// Pinned Grexie Development `FortitudeBugBountyProxy` operational `raw_tag32` for Maranaia (`Chain 4314`),
/// scoped to `bug_bounty_proxy_address_for_chain(4314)` (`fort14u9kp22prsuqd2q6vrau5dpfpvd4du896ypn5rccmsuq9dezds5seykwre`,
/// `tag40` = `ft1089gjumo4scg6wt80kjdsog6k2kragsfyefj4p784b9y0tn20b450arjrntbnr`).
pub const DEFAULT_MARANAIA_BOUNTY_OP_TAG: [u8; 32] = [
    0x02, 0x5d, 0x8f, 0x53, 0xca, 0x77, 0x40, 0x73,
    0x6b, 0xe7, 0xc8, 0x7d, 0x34, 0x0a, 0x80, 0x38,
    0x2a, 0xd8, 0x18, 0x7e, 0x03, 0x59, 0x59, 0x5f,
    0xd3, 0x65, 0xe4, 0x7c, 0x2f, 0x5b, 0x27, 0x3d,
];

const fn hex_nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => panic!("invalid hex nibble"),
    }
}

const fn decode_hex_1952(s: &str) -> [u8; 1952] {
    let b = s.as_bytes();
    assert!(b.len() == 3904, "expected 3904 hex chars for ML-DSA-65 pubkey");
    let mut out = [0u8; 1952];
    let mut i = 0usize;
    while i < 1952 {
        out[i] = (hex_nibble(b[i * 2]) << 4) | hex_nibble(b[i * 2 + 1]);
        i += 1;
    }
    out
}

/// Pinned unified production `ML-DSA-65` public key (`1,952` bytes) for `bounty.fortitude.grexie.com`
/// (shared across pre-mainnet, Mainnet `4134`, and Maranaia `4314`):
/// - `kid`: `sig-v1`
/// - `fingerprint`: `757a0abeaf6378a5311fe293c9dd14f0a8c8cc7a3596483ae1fd5cd7ea0591bd`
/// - `SHA3-256(pk)`: `7aae0c18487fe0b7e88c9c4a09a90ce7811f74738808053853534df620900a0c`
pub const DEFAULT_BOUNTY_BACKEND_MLDSA65_PUBKEY: [u8; 1952] = decode_hex_1952(
    "cf15cf529c12727af214aeda1d90f0a4d42217881354cafa05903200eac5a1f4\
     ad291eb2160942eabd4675e2653a641fa21982d609b6f2bcc9adc4bd8465b2e4\
     364ede5d162744df19219dafe7b44aa1565cbd88eb14448c2338e1bb998be522\
     08ec07a38fc0f32ff691f3130da91ddfb9955f382533e5acdf03f207ed4b6c48\
     c3d31ba9e0e6e5de771245b83cd34460b1cca0f9153b49b72c01bf0ee5ba0912\
     78bfa73de3ac923f831cce112b36664789600321f36391dfb303b9f45f6b3adf\
     1e70bf49ec74e5d09f133ee10cbed4bac90e174fb471a10ec44fba963b78ca91\
     e81060815af8c5d5dd3f3ff53ea391ded82fd95b2e0df788ef0b1af2306e3b6b\
     cbd2cd6a6c8ed08fed540eb5d428bb7514637fe6cac080588d16366ca6c3c10a\
     6f2ca8dfba0539de3db12a704dc993bdce9a8312fb1e6fd7dd71a46f6259024c\
     1c450a36b750ea1b704815f7404820eac6bdd84b9b6d9cc5f617dccb0a0a6630\
     59ab44c3d1f1e62b981c03a1d63aba05a787b5e007a2ed78bd28378d5b434f71\
     d1ab3ef652c5ee3ab09b26cf8dd70772f027af21338250aca61750d1c8c53344\
     bdfdfe964e67f71f94559c88eaa8af622c81e49c149f21edfe99debe589ca94f\
     09e1c5646bcc20902e61a2b89d32524df8433844aac6a99d5f5fa4ab841126b8\
     b286a80bd0c48bdde56671fd394dac0bb903202561d669985ecfeeceba918dcd\
     9db2a19f384fadbf6a732c39da89c04e1d629d512f51a75e70b0263bd2be121d\
     bd120c0ff774aa45bc6adeab111e9491955d59fd8e672ebb05749b5d69ee34c5\
     5bd251cb43561b4038bf2f823d566803c56886fa7aeca19ebb06680dd7aef5e5\
     f524e10dccf71d7f5757fe2eb383594e427c3d2637102503ffb584079c106578\
     358a5ef4737d663006671b214253fda167308ccf13838378a4ee8bef37bf3c13\
     4638684b68d66cb80349f9c1f4e0693c6d26bbcb433f950d96fc779172c3073e\
     57a28cbb93d9de3218c56da8f714ec406ec549d0310372719e0b579c64d27350\
     dffefbb0c736e26e5fb8c08d2ec8b0ab41631e3227f46f5ea7b97fd0c31171ed\
     a792e1431c55d08bb0a858fdceb77604848622eb34da12d7977dc4e26daf280a\
     283bd732dbaf29939a0eee5c23fd2b1da44414e0e9d9b45fa4b228ebfee0203e\
     8e041f6860c8803d221de4634ecfca66fe4c5c03550924adbd5faa35df4a24dd\
     03a05a874d8d4c17edaf3385e7424b8008b1a1ecac47684c16d58c3e6839b2ff\
     9844feb952e5cfae455dd6aeb111b025684199d60f1f8225dd1592801f8a3dd4\
     04d8f75fad8ff63e8683ea671816a62173880237759f9f225be004e27f731cef\
     585dc02fc3567fcfe1bef2d3b23f823aaabb73bff0d7ca24161edafd3a179b1d\
     4b8a18e126cc64c42932e8e62bfab41b3e4dedbe4b6b1551b3bdb16354b1a52f\
     609e93fc51ecece282cd08130b6f8992857179705fde9c7733a1dcf785842f31\
     8122c3ff940eb43c493ade3f3e1b12817c5654da1188fb584d9e4ef4a2d070ea\
     e3723560f4c764f2f863edaf52da553aaa77d9fdce066c283c6b7eb2479db4dd\
     6c9dbbe8682b3aad419d578010e18c2eb4bf5427779a2ee1561c3a3c77d7d401\
     135429317d21240fffdf1ca6a9d627e1e57585d9e7efa0a715e3e8e88742e65c\
     bf3c34760b3d074a5b3ac44ec09c527ba15d51993f5667b7df6ddfb49560c2f0\
     370e93134f412b2c7eb62ea92857a9f5591efbe4734820b33e1ca0f7819bff5a\
     0f7f8f0fd6dbfe76c2cc08dc55dbc3103a70d81f2e5e93430528317d7e9c8642\
     182eca37b671988711f541e873d9cf6e2e03b142ddc83530bb8dfc8b16b7c9c7\
     e2ab6f34699392c46f9d1f98d878a032855cac39b421afb9a61d001502ec3d7c\
     4d73d77f06946c6cc2eeb36510ce7eef86d25bb426078e8ada5162dd2280f123\
     fc87abd75ca2134a6bb46fe460cf67a897e08aa140e89c3dd764964e57d7e2a9\
     d346fe4e90be1414e657fe60965eebf224c19809cc4098db059ba36f356dcaac\
     e23a5560df7cf4a31ab3b5d2af0b83351f25a6d5fd090c476253e00be28e5c92\
     25b7add886be5549a9dc2d85c462a8c56e1ae7b8e09360192993ec1ca36ef01b\
     7c1c46cb961fabab454472bcdf474076b9eeff5976e9b672904ea1b0e34ab758\
     a815610e742aca79fe345f39f3d16ee634169ff206ec476394114ceddad4b867\
     bc79b5ca3bb512b33cc6104156968dcfda849a8ede241ea749c57e272a8a091f\
     c433590e52e80457d2ceb4efb779d3555a9c5927b7022c02aa1d30b75335a94f\
     e4b671283cc24bcf8cc1528618069c5ee02c25b40112b5ffb5e9c5a35e878cc8\
     e96acfae95884bc18c5a10163c7f5b0c5dd130a32274fc9f50d1f8a96b6fd50a\
     5482c2af1a64bf30b47664e957961d92fa5449b2c91208f0c667420ac0156104\
     753f8ef50b296675d204b9fe6a59c5695be049e9928c57c826314a6ee388dfea\
     7303933e72f1f76fab53691898fa33d7beee8ad27e0e2a6d3aa1b4290287f224\
     71e7000b960d7dd7de7f22143df778c246af56a2c4ecc2ea7aee4b7c99b7e420\
     24fdf5cee2a371c164c2bb11ee4fd9dc249b509bad9c16e2f962ab77e4c0b361\
     5a8eb92f67a7e911bc3687f1824d9dc3db70dee70cc48866ebe111f157a22647\
     94c1f984157203f93273ee7ac656aecdb1cf4b2c03906854c707076689a31177\
     6a0fa3cef186b316c3823af1a1459296cd1c446c8ea839dde384990096045ab9",
);

pub const DEFAULT_BOUNTY_BACKEND_MLDSA65_PUBKEY_OVERRIDE: Option<&[u8]> =
    Some(&DEFAULT_BOUNTY_BACKEND_MLDSA65_PUBKEY);

/// Deterministic ML-DSA-65 test seed used to derive the unified Bug Bounty backend public key
/// until `DEFAULT_BOUNTY_BACKEND_MLDSA65_PUBKEY_OVERRIDE` is pinned to the Solid-Hosted key.
pub const DEFAULT_BOUNTY_BACKEND_MLDSA65_SEED: [u8; 32] = [
    0x66, 0x6f, 0x72, 0x74, 0x3a, 0x66, 0x69, 0x70,
    0x31, 0x32, 0x30, 0x3a, 0x62, 0x61, 0x63, 0x6b,
    0x65, 0x6e, 0x64, 0x3a, 0x6d, 0x6c, 0x64, 0x73,
    0x61, 0x36, 0x35, 0x3a, 0x76, 0x30, 0x39, 0x35,
];

/// Maranaia (`Chain 4314`) 2-of-3 testnet ML-DSA-65 recovery set threshold for `GrexieAuthorityRegistry`.
/// Mainnet (`Chain 4134`) leaves the recovery set empty/unset (`threshold = 0`, `keys = []`) at genesis
/// by default until explicitly populated in the `v1.0.0` Mainnet genesis ceremony.
pub const DEFAULT_MARANAIA_RECOVERY_THRESHOLD: u8 = 2;

/// Deterministic 3-signer ML-DSA-65 seeds for the Maranaia (`Chain 4314`) 2-of-3 testnet recovery set.
pub const DEFAULT_MARANAIA_RECOVERY_SEEDS: [[u8; 32]; 3] = [
    [
        0x4d, 0x41, 0x52, 0x41, 0x4e, 0x41, 0x49, 0x41,
        0x5f, 0x52, 0x45, 0x43, 0x4f, 0x56, 0x45, 0x52,
        0x59, 0x5f, 0x53, 0x49, 0x47, 0x4e, 0x45, 0x52,
        0x5f, 0x30, 0x31, 0x5f, 0x76, 0x30, 0x39, 0x35,
    ],
    [
        0x4d, 0x41, 0x52, 0x41, 0x4e, 0x41, 0x49, 0x41,
        0x5f, 0x52, 0x45, 0x43, 0x4f, 0x56, 0x45, 0x52,
        0x59, 0x5f, 0x53, 0x49, 0x47, 0x4e, 0x45, 0x52,
        0x5f, 0x30, 0x32, 0x5f, 0x76, 0x30, 0x39, 0x35,
    ],
    [
        0x4d, 0x41, 0x52, 0x41, 0x4e, 0x41, 0x49, 0x41,
        0x5f, 0x52, 0x45, 0x43, 0x4f, 0x56, 0x45, 0x52,
        0x59, 0x5f, 0x53, 0x49, 0x47, 0x4e, 0x45, 0x52,
        0x5f, 0x30, 0x33, 0x5f, 0x76, 0x30, 0x39, 0x35,
    ],
];

pub const fn default_registry_op_tag_for_chain(chain_id: u64) -> Option<[u8; 32]> {
    match chain_id {
        MAINNET_CHAIN_ID => Some(DEFAULT_MAINNET_REGISTRY_OP_TAG),
        MARANAIA_CHAIN_ID => Some(DEFAULT_MARANAIA_REGISTRY_OP_TAG),
        _ => None,
    }
}

pub const fn default_bug_bounty_op_tag_for_chain(chain_id: u64) -> Option<[u8; 32]> {
    match chain_id {
        MAINNET_CHAIN_ID => Some(DEFAULT_MAINNET_BOUNTY_OP_TAG),
        MARANAIA_CHAIN_ID => Some(DEFAULT_MARANAIA_BOUNTY_OP_TAG),
        _ => None,
    }
}

/// Returns the unified 1,952-byte ML-DSA-65 Bug Bounty backend public key for monetary-policy chains.
pub fn default_bounty_backend_pubkey_for_chain(chain_id: u64) -> Option<Vec<u8>> {
    if !is_monetary_policy_chain(chain_id) {
        return None;
    }
    if let Some(pinned) = DEFAULT_BOUNTY_BACKEND_MLDSA65_PUBKEY_OVERRIDE {
        return Some(pinned.to_vec());
    }
    let kp = fort_crypto::PqKeypair::from_seed(
        fort_crypto::SigAlg::MlDsa65,
        &DEFAULT_BOUNTY_BACKEND_MLDSA65_SEED,
    )
    .expect("deterministic ML-DSA-65 backend keypair");
    Some(kp.pubkey.clone())
}

/// Locked recovery `tag40` normal-proposal quorum (`1`-of-`3` for `30d` Mainnet / `1h` Maranaia).
pub const DEFAULT_RECOVERY_TAG_NORMAL_THRESHOLD: u8 = 1;

/// Locked recovery `tag40` emergency-rotation quorum (`2`-of-`3` for `48h` Mainnet / `10m` Maranaia).
pub const DEFAULT_RECOVERY_TAG_EMERGENCY_THRESHOLD: u8 = 2;

/// Pinned hardware-backed Honeypot recovery `tag32`s for Mainnet (`Chain 4134`)
/// `GrexieAuthorityRegistryProxy` (`fort12wvfpwlpfy7xt8cq4444jwk3y0xj4k5s208mrdm4hyl5a6rj7qqsdjjz5c`):
/// 1. `ft1lr2zkcpd2uijopm7g6rcy56rq361zjnjyncuugqaqlpexnub6ws1jg1g4xwwsu`
/// 2. `ft1c2ohv0lid8x2ze32drkdvgindmd7nap99x1ob9c2gvdt099vqut99a08cbp492`
/// 3. `ft1jyg50a11h34g7xm2l8wl1lasip1fxg8t8i8yzxsg6kgy33m2g7mgh4sh8v0tlz`
pub const DEFAULT_MAINNET_RECOVERY_TAGS: [[u8; 32]; 3] = [
    [
        0xe0, 0x2e, 0x63, 0x43, 0x86, 0x88, 0xc0, 0x0f,
        0x63, 0x42, 0xa4, 0x6d, 0x96, 0x50, 0xc4, 0x06,
        0x0e, 0xc0, 0x55, 0x17, 0x7a, 0xbc, 0x0a, 0x3c,
        0x80, 0xa1, 0xb5, 0x37, 0x3b, 0x21, 0x20, 0x10,
    ],
    [
        0x7c, 0x70, 0xc0, 0x11, 0x29, 0x2a, 0xe8, 0x3a,
        0x67, 0x94, 0x5a, 0x5e, 0xb3, 0x96, 0x18, 0x39,
        0xfd, 0xb1, 0xb5, 0x41, 0xd0, 0xb0, 0x46, 0x62,
        0xaa, 0x33, 0x6a, 0x37, 0x43, 0xf3, 0x4e, 0x75,
    ],
    [
        0xcd, 0xad, 0x75, 0x01, 0x2b, 0xa2, 0xdd, 0x0f,
        0x7c, 0x71, 0x55, 0x34, 0xde, 0x31, 0x27, 0x2e,
        0x7e, 0xa1, 0x11, 0x63, 0x2b, 0xb3, 0xc3, 0x31,
        0xa9, 0x74, 0xa8, 0x43, 0x77, 0x85, 0xcc, 0x69,
    ],
];

/// Pinned hardware-backed Honeypot recovery `tag32`s for Maranaia (`Chain 4314`)
/// `GrexieAuthorityRegistryProxy` (`fort19x42eyx3wuur2sk8p5a32h8dzxva76k5nstjylprpz8jlnam8fwsqm2jm8`):
/// 1. `ft1mocvoc36zfwnpdri6ozz8sg8a24sta78l8tw1u792vybjmz5ze2ebbdeq5ap2u`
/// 2. `ft17pwcz0e44k63ywz6tarok4suo8pt7mvwwdql01rikajhj5qpmtjaa41ftd3dhk`
/// 3. `ft17zjlz5har00jrm8bbyvdmxx5bfcytin8dyaejccdnya6haeojshv8azc9v4bsm`
pub const DEFAULT_MARANAIA_RECOVERY_TAGS: [[u8; 32]; 3] = [
    [
        0xe9, 0xb5, 0x05, 0x68, 0xbf, 0xeb, 0x06, 0x1e,
        0x68, 0x57, 0x96, 0x58, 0x5e, 0x73, 0x8b, 0x27,
        0xc7, 0x18, 0xed, 0x6c, 0x4e, 0x40, 0xb6, 0x59,
        0x81, 0x60, 0xae, 0x2f, 0x27, 0xf9, 0xcd, 0x05,
    ],
    [
        0x4f, 0x8e, 0x95, 0x77, 0x7c, 0xcc, 0x95, 0x28,
        0x8b, 0xd3, 0x76, 0x4a, 0x5c, 0x20, 0x61, 0x41,
        0x1d, 0x9c, 0x8d, 0x22, 0xd2, 0x92, 0xfa, 0x50,
        0x1c, 0x81, 0x6e, 0x10, 0x91, 0xb9, 0x28, 0x0b,
    ],
    [
        0x52, 0x51, 0x81, 0x65, 0xbb, 0x22, 0x34, 0x29,
        0xaf, 0xc1, 0x2d, 0x46, 0x12, 0x46, 0xa7, 0x09,
        0xdf, 0xf1, 0xe3, 0x53, 0xf0, 0xa5, 0x0d, 0x16,
        0x1b, 0x52, 0xf4, 0x05, 0xb6, 0xfd, 0x21, 0x55,
    ],
];

/// Returns the pinned hardware-backed Honeypot recovery tag set `(normal_threshold, emergency_threshold, raw_tag32s)`:
/// `1`-of-`3` normal (`30d` Mainnet / `1h` Maranaia) and `2`-of-`3` emergency (`48h` Mainnet / `10m` Maranaia).
pub fn default_recovery_tag_set_for_chain(chain_id: u64) -> (u8, u8, Vec<[u8; 32]>) {
    match chain_id {
        MAINNET_CHAIN_ID => (
            DEFAULT_RECOVERY_TAG_NORMAL_THRESHOLD,
            DEFAULT_RECOVERY_TAG_EMERGENCY_THRESHOLD,
            DEFAULT_MAINNET_RECOVERY_TAGS.to_vec(),
        ),
        MARANAIA_CHAIN_ID => (
            DEFAULT_RECOVERY_TAG_NORMAL_THRESHOLD,
            DEFAULT_RECOVERY_TAG_EMERGENCY_THRESHOLD,
            DEFAULT_MARANAIA_RECOVERY_TAGS.to_vec(),
        ),
        _ => (0, 0, Vec::new()),
    }
}

/// Returns the default genesis `(threshold, recovery_pubkeys)` for `GrexieAuthorityRegistry`:
/// - Maranaia (`4314`): `2`-of-`3` testnet ML-DSA-65 recovery set
/// - Mainnet (`4134`): `(0, [])` (empty/unset at genesis by default; explicitly supplied at `v1.0.0` ceremony)
pub fn default_recovery_set_for_chain(chain_id: u64) -> (u8, Vec<Vec<u8>>) {
    match chain_id {
        MARANAIA_CHAIN_ID => {
            let keys = DEFAULT_MARANAIA_RECOVERY_SEEDS
                .iter()
                .map(|seed| {
                    fort_crypto::PqKeypair::from_seed(fort_crypto::SigAlg::MlDsa65, seed)
                        .expect("deterministic Maranaia ML-DSA-65 recovery key")
                        .pubkey
                        .clone()
                })
                .collect();
            (DEFAULT_MARANAIA_RECOVERY_THRESHOLD, keys)
        }
        _ => (0, Vec::new()),
    }
}

pub const fn default_advisory_pool_admin_tag_for_chain(chain_id: u64) -> Option<[u8; 32]> {
    match chain_id {
        MAINNET_CHAIN_ID => Some(DEFAULT_MAINNET_ADVISORY_POOL_ADMIN_TAG),
        MARANAIA_CHAIN_ID => Some(DEFAULT_MARANAIA_ADVISORY_POOL_ADMIN_TAG),
        _ => None,
    }
}

pub const fn default_investor_pool_admin_tag_for_chain(chain_id: u64) -> Option<[u8; 32]> {
    match chain_id {
        MAINNET_CHAIN_ID => Some(DEFAULT_MAINNET_INVESTOR_POOL_ADMIN_TAG),
        MARANAIA_CHAIN_ID => Some(DEFAULT_MARANAIA_INVESTOR_POOL_ADMIN_TAG),
        _ => None,
    }
}

pub const fn default_liquidity_pool_admin_tag_for_chain(chain_id: u64) -> Option<[u8; 32]> {
    match chain_id {
        MAINNET_CHAIN_ID => Some(DEFAULT_MAINNET_LIQUIDITY_POOL_ADMIN_TAG),
        MARANAIA_CHAIN_ID => Some(DEFAULT_MARANAIA_LIQUIDITY_POOL_ADMIN_TAG),
        _ => None,
    }
}

/// Deterministic chain-scoped Grexie Genesis Liquidity Pool (`5%` of Grexie = `500,000 FORT`, `FIP-119`)
/// immutable contract address (`FortitudeLiquidityPool`).
pub fn liquidity_pool_address_for_chain(chain_id: u64) -> fort_crypto::Address {
    let prefix = format!("fort:{chain_id}:fip119:liquidity:v1:");
    fort_crypto::Address(sha3_256(prefix.as_bytes()))
}

/// Deterministic chain-scoped Grexie Advisory Pool (`5%` of Grexie = `500,000 FORT`) contract address.
pub fn advisory_pool_address_for_chain(chain_id: u64) -> fort_crypto::Address {
    let prefix = format!("fort:{chain_id}:fip101:advisory:v1:");
    fort_crypto::Address(sha3_256(prefix.as_bytes()))
}

/// Deterministic chain-scoped Grexie Investor Pool (`10%` of Grexie = `1,000,000 FORT`) contract address.
pub fn investor_pool_address_for_chain(chain_id: u64) -> fort_crypto::Address {
    let prefix = format!("fort:{chain_id}:fip101:investor:v1:");
    fort_crypto::Address(sha3_256(prefix.as_bytes()))
}

/// Cliff duration in ms for Grexie Advisory & Investor pools:
/// - Mainnet (`4134`): `30` days (`POOL_CLIFF_MS_30D`)
/// - Maranaia Testnet (`4314`): `0` ms (immediate day-one withdrawal testing)
pub const fn grexie_pool_cliff_ms_for_chain(chain_id: u64) -> u64 {
    match chain_id {
        MAINNET_CHAIN_ID => crate::vesting::POOL_CLIFF_MS_30D,
        _ => 0,
    }
}

/// Returns `true` iff `chain_id` uses the active `60% / 30% (20y DAO) / 10% (10y Grexie)`
/// monetary policy (`Mainnet 4134` and `Maranaia Testnet 4314`).
pub const fn is_monetary_policy_chain(chain_id: u64) -> bool {
    chain_id == MAINNET_CHAIN_ID || chain_id == MARANAIA_CHAIN_ID
}

/// Deterministic Maranaia Testnet (`Chain 4314`) `FIP-101` / `FIP-116` vesting genesis timestamp
/// (`2027-01-01T09:00:00Z` UTC in milliseconds — `v0.9.4` clean reset). Overridable via `FORT_VESTING_GENESIS_MS`.
pub const DEFAULT_MARANAIA_VESTING_GENESIS_MS: u64 = 1_798_794_000_000;

/// Returns the default vesting genesis timestamp for `chain_id`.
/// Mainnet (`4134`) intentionally returns `None` so mainnet launches MUST supply an explicit
/// canonical genesis timestamp and never inherit Maranaia testnet defaults (`Grok MONETARY-004`).
pub const fn default_vesting_genesis_ms_for_chain(chain_id: u64) -> Option<u64> {
    match chain_id {
        MARANAIA_CHAIN_ID => Some(DEFAULT_MARANAIA_VESTING_GENESIS_MS),
        _ => None,
    }
}

/// Hard-forbids unauthorized genesis liquid FORT minting on Mainnet (`Chain 4134`, `MONETARY-006`).
pub fn ensure_genesis_liquid_mint_allowed(chain_id: u64) -> Result<()> {
    ensure!(
        chain_id != MAINNET_CHAIN_ID,
        "MONETARY-006: unauthorized genesis liquid FORT minting is strictly forbidden on Mainnet (chain_id=4134)"
    );
    Ok(())
}

/// Deterministic chain-scoped `FIP-101` immutable genesis vesting contract address for role `index` (`0..=4`):
/// - `0`: `grexie_treasury` (`10M`, 10-year linear)
/// - `1`: `ecosystem_grants` (`15M`, 20-year linear -> Fortitude Grants DAO Pool 1)
/// - `2`: `community_adoption` (`6M`, 20-year linear -> Fortitude Grants DAO Pool 2)
/// - `3`: `security_research` (`7M`, 20-year linear -> Fortitude Grants DAO Pool 3)
/// - `4`: `sponsored_transactions` (`2M`, 20-year linear -> Fortitude Grants DAO Pool 4)
pub fn vesting_contract_address_for_chain(chain_id: u64, index: u8) -> fort_crypto::Address {
    let prefix = format!("fort:{chain_id}:fip101:vesting:v1:");
    fort_crypto::Address(sha3_256(&[prefix.as_bytes(), &[index]].concat()))
}

/// Deterministic chain-scoped `GrexieAuthorityRegistryProxy` contract address (`v0.9.5` / Protocol V18).
/// - Mainnet `4134`: `fort12wvfpwlpfy7xt8cq4444jwk3y0xj4k5s208mrdm4hyl5a6rj7qqsdjjz5c`
/// - Maranaia `4314`: `fort19x42eyx3wuur2sk8p5a32h8dzxva76k5nstjylprpz8jlnam8fwsqm2jm8`
pub fn grexie_authority_registry_address_for_chain(chain_id: u64) -> fort_crypto::Address {
    let prefix = format!("fort:{chain_id}:grexie:authority:v1:");
    fort_crypto::Address(sha3_256(prefix.as_bytes()))
}

/// Deterministic chain-scoped Block-0 `GrexieAuthorityRegistry` implementation address.
pub fn grexie_authority_registry_impl_address_for_chain(chain_id: u64) -> fort_crypto::Address {
    let prefix = format!("fort:{chain_id}:grexie:authority-impl:v1:");
    fort_crypto::Address(sha3_256(prefix.as_bytes()))
}

/// Deterministic chain-scoped `FIP-120` `FortitudeBugBountyProxy` contract address (`v0.9.5` / Protocol V18).
/// - Mainnet `4134`: `fort1ja9y5gvgepeukplu5p9s2lwfag47m57u9erugzt69tzsswwcjtjq5a5g96`
/// - Maranaia `4314`: `fort14u9kp22prsuqd2q6vrau5dpfpvd4du896ypn5rccmsuq9dezds5seykwre`
pub fn bug_bounty_proxy_address_for_chain(chain_id: u64) -> fort_crypto::Address {
    let prefix = format!("fort:{chain_id}:fip120:bounty:v1:");
    fort_crypto::Address(sha3_256(prefix.as_bytes()))
}

/// Deterministic chain-scoped Block-0 `FIP-120` `FortitudeBugBountyPayout` implementation address.
pub fn bug_bounty_impl_address_for_chain(chain_id: u64) -> fort_crypto::Address {
    let prefix = format!("fort:{chain_id}:fip120:bounty-impl:v1:");
    fort_crypto::Address(sha3_256(prefix.as_bytes()))
}

/// Returns `true` iff `addr` is the canonical `GrexieAuthorityRegistryProxy` address for `chain_id`.
pub fn is_grexie_authority_registry_address(chain_id: u64, addr: &fort_crypto::Address) -> bool {
    *addr == grexie_authority_registry_address_for_chain(chain_id)
}

/// Returns `true` iff `addr` is the canonical `FIP-120` `FortitudeBugBountyProxy` address for `chain_id`.
pub fn is_fip120_bug_bounty_address(chain_id: u64, addr: &fort_crypto::Address) -> bool {
    *addr == bug_bounty_proxy_address_for_chain(chain_id)
}

/// Deterministic chain-scoped `FIP-116` Fortitude Grants DAO contract address
/// (holds `DaoUpgradeProxy` at Block 0 in Protocol V17+).
pub fn dao_treasury_address_for_chain(chain_id: u64) -> fort_crypto::Address {
    let prefix = format!("fort:{chain_id}:fip116:dao:v1:");
    fort_crypto::Address(sha3_256(prefix.as_bytes()))
}

/// Deterministic chain-scoped Block-0 `FortitudeGrantsDAO` implementation address
/// delegated to by `DaoUpgradeProxy` at `dao_treasury_address_for_chain(chain_id)` (`FIP-116` §6).
pub fn dao_implementation_address_for_chain(chain_id: u64) -> fort_crypto::Address {
    let prefix = format!("fort:{chain_id}:fip116:dao-impl:v1:");
    fort_crypto::Address(sha3_256(prefix.as_bytes()))
}

/// Returns `true` iff `addr` is the canonical `FIP-116` `FortitudeGrantsDAO` contract address
/// for `chain_id` (`MONETARY-008`, `DAO-001`).
pub fn is_fip116_grants_dao_address(chain_id: u64, addr: &fort_crypto::Address) -> bool {
    *addr == dao_treasury_address_for_chain(chain_id)
}

/// Mainnet (`4134`) legacy wrapper now delegating to the canonical 5-contract `40,000,000 FORT`
/// `FIP-101` / `FIP-116` layout (`MONETARY-012`: eliminates the 5M FORT 4-role shortfall!).
#[deprecated(
    note = "use vesting_genesis_dao_v2; legacy 4-role layout underfunded genesis by 5M FORT (MONETARY-012)"
)]
pub fn vesting_genesis(
    chain_id: u64,
    genesis_ms: u64,
    component: &[u8],
    expected_code_hash: [u8; 32],
) -> Result<crate::StateWriteBatch> {
    ensure!(
        chain_id == MAINNET_CHAIN_ID,
        "vesting genesis belongs to Fortitude production 4134"
    );
    let grexie = MainnetTreasury::GrexieTreasury.recipient()?;
    let dao_contract = dao_treasury_address_for_chain(chain_id);
    vesting_genesis_dao_v2(
        chain_id,
        genesis_ms,
        component,
        expected_code_hash,
        &grexie,
        dao_contract,
    )
}

/// Updated `FIP-101` / `FIP-116` 5-contract multi-horizon genesis batch for **Mainnet (`4134`)**
/// and **Maranaia Testnet (`4314`)**:
/// - `0`: Grexie Development Treasury (`10M`, **10-year** linear vesting -> pinned Grexie `forts3:`)
/// - `1`: Ecosystem Development (`15M`, **20-year** linear vesting -> Fortitude Grants DAO Pool `1`)
/// - `2`: Community Adoption (`6M`, **20-year** linear vesting -> Fortitude Grants DAO Pool `2`)
/// - `3`: Security Audits, Research & Bug Bounties (`7M`, **20-year** linear vesting -> DAO Pool `3`)
/// - `4`: Sponsored Transaction Pool (`2M`, **20-year** linear vesting -> DAO Pool `4`)
pub fn vesting_genesis_dao_v2(
    chain_id: u64,
    genesis_ms: u64,
    component: &[u8],
    expected_code_hash: [u8; 32],
    grexie_recipient: &ShieldedPaymentAddress,
    dao_contract: fort_crypto::Address,
) -> Result<crate::StateWriteBatch> {
    use crate::vesting::{
        ADVISORY_POOL_CAP, CAPS, CONFIG, GREXIE_GENESIS_EMITTED_FORT, GREXIE_POOLS_TOTAL_CAP,
        INVESTOR_POOL_CAP, LIQUIDITY_POOL_CAP, RELEASED, ROLE0_INITIAL_RELEASE_FORT, TERM_MS_20Y,
        TOTAL_GENESIS_VESTING_FORT,
    };
    ensure!(
        is_monetary_policy_chain(chain_id),
        "FIP-101/116 multi-horizon vesting applies to Mainnet (4134) and Maranaia Testnet (4314)"
    );
    ensure!(genesis_ms.checked_add(TERM_MS_20Y).is_some(), "invalid genesis time");
    ensure!(
        component.starts_with(b"\0asm") && sha3_256(component) == expected_code_hash,
        "wrong genesis vesting component"
    );
    grexie_recipient
        .validate_active_v16_keys()
        .context("grexie_treasury recipient must be canonical FIP-118 ML-KEM-1024 forts3: address")?;
    ensure!(dao_contract != fort_crypto::Address::ZERO, "zero DAO treasury contract address");

    let mut batch = crate::StateWriteBatch::default();
    batch.code.insert(expected_code_hash, component.to_vec());
    let mut total_funded: u128 = 0;
    for (i, &cap) in CAPS.iter().enumerate() {
        let address = vesting_contract_address_for_chain(chain_id, i as u8);
        let (config, initial_balance, initial_released) = if i == 0 {
            let mut c = vec![0u8];
            c.extend_from_slice(&genesis_ms.to_le_bytes());
            c.extend_from_slice(&grexie_recipient.spend_pk);
            c.push(grexie_recipient.kem_alg.to_byte());
            c.extend_from_slice(&grexie_recipient.viewing_ek);
            ensure!(c.len() == 1610, "invalid grexie treasury config length");

            // Automatically release Role 0's 10% (1,000,000 FORT) genesis tranche directly into
            // the genesis shielded note tree for `grexie_recipient` so Mainnet (4134) has zero
            // chicken-and-egg Block-1 gas bootstrap deadlock without any extra premine.
            let mut kem_in = Vec::with_capacity(80);
            kem_in.extend_from_slice(b"fort:fip101:genesis:role0:kem:v1:");
            kem_in.extend_from_slice(&chain_id.to_le_bytes());
            kem_in.extend_from_slice(&genesis_ms.to_le_bytes());
            kem_in.extend_from_slice(address.as_bytes());
            let kem_seed = sha3_256(&kem_in);

            let mut blind_in = Vec::with_capacity(82);
            blind_in.extend_from_slice(b"fort:fip101:genesis:role0:blind:v1:");
            blind_in.extend_from_slice(&chain_id.to_le_bytes());
            blind_in.extend_from_slice(&genesis_ms.to_le_bytes());
            blind_in.extend_from_slice(address.as_bytes());
            let blinding = sha3_256(&blind_in);

            let (note, enc) = fort_crypto::EncryptedNote::seal_deterministic(
                grexie_recipient,
                ROLE0_INITIAL_RELEASE_FORT,
                fort_crypto::NATIVE_FORT_ASSET_ID,
                b"fip101:genesis:grexie_treasury",
                &kem_seed,
                blinding,
            )
            .context("seal deterministic Block-0 Grexie Development Treasury genesis note")?;
            batch.new_notes.push((note.commitment(), enc));

            let remaining = cap
                .checked_sub(ROLE0_INITIAL_RELEASE_FORT)
                .ok_or_else(|| anyhow::anyhow!("Role 0 balance underflow"))?;
            (c, remaining, ROLE0_INITIAL_RELEASE_FORT)
        } else {
            // DAO vesting feed config: role(1) || genesis_ms(8) || dao_contract(32) || pool_id(1)
            let mut c = Vec::with_capacity(42);
            c.push(i as u8);
            c.extend_from_slice(&genesis_ms.to_le_bytes());
            c.extend_from_slice(dao_contract.as_bytes());
            c.push(i as u8);
            (c, cap, 0u128)
        };
        batch.accounts.insert(
            address,
            crate::Account {
                balance: initial_balance,
                code_hash: Some(expected_code_hash),
                ..Default::default()
            },
        );
        total_funded = total_funded
            .checked_add(initial_balance)
            .ok_or_else(|| anyhow::anyhow!("vesting genesis sum overflow"))?;
        batch.storage.insert((address, CONFIG.to_vec()), Some(config));
        batch.storage.insert(
            (address, RELEASED.to_vec()),
            Some(initial_released.to_le_bytes().to_vec()),
        );
    }

    // Prefund the three physically ring-fenced Grexie pools at Block 0
    // (5% = 500,000 FORT Genesis Liquidity Pool + 5% = 500,000 FORT Advisory Pool +
    //  10% = 1,000,000 FORT Investor Pool = 2,000,000 FORT) directly in host-owned FIP-115
    // custody. `fort-node` attaches `FortitudeLiquidityPool.wasm` and `GrexieVestingPool.wasm`
    // and initializes immutable pool parameters atomically at Block 0.
    for (pool_addr, pool_cap) in [
        (liquidity_pool_address_for_chain(chain_id), LIQUIDITY_POOL_CAP),
        (advisory_pool_address_for_chain(chain_id), ADVISORY_POOL_CAP),
        (investor_pool_address_for_chain(chain_id), INVESTOR_POOL_CAP),
    ] {
        batch.accounts.insert(
            pool_addr,
            crate::Account {
                balance: pool_cap,
                ..Default::default()
            },
        );
        batch.custody_updates.insert(
            pool_addr,
            crate::ContractCustodyState {
                custody_balance: pool_cap,
                reserved_total: 0,
                active_bucket_count: 0,
            },
        );
        total_funded = total_funded
            .checked_add(pool_cap)
            .ok_or_else(|| anyhow::anyhow!("vesting genesis sum overflow"))?;
    }

    // Initialize ChainMeta.supply_snapshot with the Block-0 Role 0 release (350K) plus
    // Grexie Liquidity (500K), Advisory (500K), and Investor (1M) pool custody (total 2,350,000 FORT
    // emitted, of which 2,000,000 FORT is locked in FIP-115 contract custody) so FIP-104 supply
    // accounting matches the shielded note tree and custody map from Block 0 onward.
    let mut meta = batch.meta.unwrap_or_default();
    let supply = crate::SupplyState {
        grexie_treasury_emitted: GREXIE_GENESIS_EMITTED_FORT,
        total_contract_custody: GREXIE_POOLS_TOTAL_CAP,
        total_emitted: GREXIE_GENESIS_EMITTED_FORT,
        issued_net_of_burns: GREXIE_GENESIS_EMITTED_FORT,
        ..Default::default()
    };
    let supply_ext = batch.supply_ext.clone().unwrap_or_default();
    supply.verify_conservation_with_ext(chain_id, &supply_ext)?;
    meta.supply_snapshot = Some(supply);
    batch.meta = Some(meta);

    ensure!(
        batch.accounts.len() == 8
            && batch.custody_updates.len() == 3
            && batch.new_notes.len() == 1
            && total_funded
                .checked_add(ROLE0_INITIAL_RELEASE_FORT)
                .is_some_and(|tot| tot == TOTAL_GENESIS_VESTING_FORT),
        "MONETARY-012: genesis vesting must account for exactly 40,000,000 FORT across 5 vesting contracts + 3 Grexie pools + Block-0 Role 0 release, got {total_funded} + {ROLE0_INITIAL_RELEASE_FORT}"
    );
    Ok(batch)
}

/// Protocol V18 (`v0.9.5` / `FIP-120`) multi-horizon genesis batch for **Mainnet (`4134`)**
/// and **Maranaia Testnet (`4314`)**:
/// - Splits Role 3 (`security_research`) Block-0 `700,000 FORT` initial unlock **70% / 30%**:
///   * **`490,000 FORT` (70%)** -> `FortitudeGrantsDAO` (`dao_contract`) FIP-115 custody (Pool 3 Community Audits)
///   * **`210,000 FORT` (30%)** -> `FortitudeBugBountyProxy` FIP-115 custody (`105,000` pre-mainnet + `105,000` post-mainnet)
///   * Role 3 vesting contract retains `6,300,000 FORT` (`RELEASED = 700,000 FORT`), linearly vesting over 20y
///     with every future release split **70% DAO Pool 3 / 30% Bug Bounty Proxy** at the protocol host!
/// - Preserves exact `40,000,000 FORT` total genesis cap and `3,850,000 FORT` total genesis float:
///   `2,790,000` Grants DAO + `210,000` Bug Bounty + `350,000` Grexie Dev + `500,000` Liquidity Pool.
pub fn vesting_genesis_dao_v2_v18(
    chain_id: u64,
    genesis_ms: u64,
    component: &[u8],
    expected_code_hash: [u8; 32],
    grexie_recipient: &ShieldedPaymentAddress,
    dao_contract: fort_crypto::Address,
) -> Result<crate::StateWriteBatch> {
    use crate::vesting::{
        BUG_BOUNTY_GENESIS_FORT, DAO_POOL3_AUDITS_GENESIS_FORT, GREXIE_GENESIS_EMITTED_FORT,
        GREXIE_POOLS_TOTAL_CAP, RELEASED, ROLE0_INITIAL_RELEASE_FORT, ROLE3_INITIAL_RELEASE_FORT,
        TOTAL_GENESIS_VESTING_FORT,
    };
    let mut batch = vesting_genesis_dao_v2(
        chain_id,
        genesis_ms,
        component,
        expected_code_hash,
        grexie_recipient,
        dao_contract,
    )?;

    // Carve Role 3's Block-0 10% unlock (`700,000 FORT`) directly into 70% DAO Pool 3 (`490,000 FORT`)
    // and 30% FIP-120 `FortitudeBugBountyProxy` (`210,000 FORT`).
    let role3_addr = vesting_contract_address_for_chain(chain_id, 3);
    let role3_acct = batch
        .accounts
        .get_mut(&role3_addr)
        .ok_or_else(|| anyhow::anyhow!("missing Role 3 vesting contract"))?;
    role3_acct.balance = role3_acct
        .balance
        .checked_sub(ROLE3_INITIAL_RELEASE_FORT)
        .ok_or_else(|| anyhow::anyhow!("Role 3 balance underflow"))?;
    batch.storage.insert(
        (role3_addr, RELEASED.to_vec()),
        Some(ROLE3_INITIAL_RELEASE_FORT.to_le_bytes().to_vec()),
    );

    let bounty_addr = bug_bounty_proxy_address_for_chain(chain_id);
    for (addr, amount) in [
        (bounty_addr, BUG_BOUNTY_GENESIS_FORT),
        (dao_contract, DAO_POOL3_AUDITS_GENESIS_FORT),
    ] {
        batch.accounts.insert(
            addr,
            crate::Account {
                balance: amount,
                ..Default::default()
            },
        );
        batch.custody_updates.insert(
            addr,
            crate::ContractCustodyState {
                custody_balance: amount,
                reserved_total: 0,
                active_bucket_count: 0,
            },
        );
    }

    let total_emitted = GREXIE_GENESIS_EMITTED_FORT
        .checked_add(ROLE3_INITIAL_RELEASE_FORT)
        .ok_or_else(|| anyhow::anyhow!("total_emitted overflow"))?;
    let total_custody = GREXIE_POOLS_TOTAL_CAP
        .checked_add(ROLE3_INITIAL_RELEASE_FORT)
        .ok_or_else(|| anyhow::anyhow!("total_contract_custody overflow"))?;
    let mut meta = batch.meta.unwrap_or_default();
    let supply = crate::SupplyState {
        grexie_treasury_emitted: GREXIE_GENESIS_EMITTED_FORT,
        security_research_emitted: ROLE3_INITIAL_RELEASE_FORT,
        total_contract_custody: total_custody,
        total_emitted,
        issued_net_of_burns: total_emitted,
        ..Default::default()
    };
    let supply_ext = batch.supply_ext.clone().unwrap_or_default();
    supply.verify_conservation_with_ext(chain_id, &supply_ext)?;
    meta.supply_snapshot = Some(supply);
    batch.meta = Some(meta);

    let total_funded: u128 = batch.accounts.values().map(|a| a.balance).sum();
    ensure!(
        batch.accounts.len() == 10
            && batch.custody_updates.len() == 5
            && batch.new_notes.len() == 1
            && total_funded
                .checked_add(ROLE0_INITIAL_RELEASE_FORT)
                .is_some_and(|tot| tot == TOTAL_GENESIS_VESTING_FORT),
        "FIP-120: V18 genesis vesting must account for exactly 40,000,000 FORT across 5 vesting contracts + 5 custody pools + Block-0 Role 0 note, got {total_funded} + {ROLE0_INITIAL_RELEASE_FORT}"
    );
    Ok(batch)
}

/// Protocol V18 (`v0.9.5` / `FIP-120`) variant of [`vesting_genesis_dao_v2_with_bootstrap_sponsor`].
#[allow(clippy::too_many_arguments)]
pub fn vesting_genesis_dao_v2_with_bootstrap_sponsor_v18(
    chain_id: u64,
    genesis_ms: u64,
    component: &[u8],
    expected_code_hash: [u8; 32],
    grexie_recipient: &ShieldedPaymentAddress,
    dao_contract: fort_crypto::Address,
    bootstrap_sponsor_id: [u8; 32],
    bootstrap_amount: u128,
    max_fee_per_tx: u128,
    max_spend_per_epoch: u128,
    target_contract: Option<fort_crypto::Address>,
    expires_at_ms: u64,
) -> Result<crate::StateWriteBatch> {
    use crate::vesting::{
        RELEASED, ROLE0_INITIAL_RELEASE_FORT, ROLE4_INITIAL_RELEASE_FORT,
        TOTAL_GENESIS_VESTING_FORT,
    };
    ensure!(bootstrap_sponsor_id != [0u8; 32], "bootstrap_sponsor_id cannot be all-zero");
    ensure!(
        bootstrap_amount > 0 && bootstrap_amount <= ROLE4_INITIAL_RELEASE_FORT,
        "MONETARY-006: bootstrap sponsor amount {bootstrap_amount} must be in 1..={ROLE4_INITIAL_RELEASE_FORT}"
    );
    ensure!(max_fee_per_tx > 0, "bootstrap max_fee_per_tx must be > 0");
    ensure!(
        max_spend_per_epoch >= max_fee_per_tx,
        "bootstrap max_spend_per_epoch must be >= max_fee_per_tx"
    );
    ensure!(
        expires_at_ms > genesis_ms,
        "bootstrap sponsor expires_at_ms ({expires_at_ms}) must be > genesis_ms ({genesis_ms})"
    );

    let mut batch = vesting_genesis_dao_v2_v18(
        chain_id,
        genesis_ms,
        component,
        expected_code_hash,
        grexie_recipient,
        dao_contract,
    )?;

    let role4_addr = vesting_contract_address_for_chain(chain_id, 4);
    let role4_acct = batch
        .accounts
        .get_mut(&role4_addr)
        .ok_or_else(|| anyhow::anyhow!("missing Role 4 vesting contract"))?;
    role4_acct.balance = role4_acct
        .balance
        .checked_sub(bootstrap_amount)
        .ok_or_else(|| anyhow::anyhow!("Role 4 balance underflow"))?;
    batch.storage.insert(
        (role4_addr, RELEASED.to_vec()),
        Some(bootstrap_amount.to_le_bytes().to_vec()),
    );

    batch.sponsor_updates.insert(
        bootstrap_sponsor_id,
        crate::SponsorBudget {
            sponsor_id: bootstrap_sponsor_id,
            remaining_budget: bootstrap_amount,
            max_fee_per_tx,
            max_spend_per_epoch,
            epoch_spent: 0,
        },
    );
    batch.sponsor_meta_updates.insert(
        bootstrap_sponsor_id,
        Some(crate::SponsorBudgetMeta {
            funder_contract: Some(dao_contract),
            last_funder_contract: None,
            admin_tag: None,
            target_contract,
            expires_at_ms,
            pop_verified: true,
        }),
    );
    let mut supply_ext = batch.supply_ext.unwrap_or_default();
    supply_ext.unspent_sponsor_budgets = bootstrap_amount;
    batch.supply_ext = Some(supply_ext.clone());

    let mut meta = batch.meta.unwrap_or_default();
    let mut supply = meta.supply_snapshot.unwrap_or_default();
    supply.sponsored_transactions_emitted = supply
        .sponsored_transactions_emitted
        .checked_add(bootstrap_amount)
        .ok_or_else(|| anyhow::anyhow!("sponsored_transactions_emitted overflow"))?;
    supply.total_emitted = supply
        .total_emitted
        .checked_add(bootstrap_amount)
        .ok_or_else(|| anyhow::anyhow!("total_emitted overflow"))?;
    supply.issued_net_of_burns = supply
        .issued_net_of_burns
        .checked_add(bootstrap_amount)
        .ok_or_else(|| anyhow::anyhow!("issued_net_of_burns overflow"))?;
    supply.verify_conservation_with_ext(chain_id, &supply_ext)?;
    meta.supply_snapshot = Some(supply);
    batch.meta = Some(meta);

    let remaining_vesting: u128 = batch.accounts.values().map(|a| a.balance).sum();
    ensure!(
        remaining_vesting
            .checked_add(ROLE0_INITIAL_RELEASE_FORT)
            .and_then(|v| v.checked_add(bootstrap_amount))
            .is_some_and(|tot| tot == TOTAL_GENESIS_VESTING_FORT),
        "MONETARY-006: V18 genesis conservation invariant violated"
    );
    Ok(batch)
}

/// Mainnet (`4134`) / Maranaia (`4314`) canonical 5-contract genesis batch with an auditable
/// Block-0 bootstrap `FORT103F` sponsor budget carved strictly out of Role 4 Pool 4's initial
/// `200,000 FORT` release (`MONETARY-006`).
///
/// Resolves the Mainnet Block-1 gas bootstrap deadlock with ZERO unauthorized premine:
/// `sum(vesting_balances) + bootstrap_sponsor.remaining_budget == 40,000,000 FORT` and Role 4's
/// `RELEASED` storage counter starts at `bootstrap_amount` so total lifetime releases never exceed
/// `CAPS[4]`. Unspent bootstrap budget is reclaimable back to `dao_contract` on expiry.
#[allow(clippy::too_many_arguments)]
pub fn vesting_genesis_dao_v2_with_bootstrap_sponsor(
    chain_id: u64,
    genesis_ms: u64,
    component: &[u8],
    expected_code_hash: [u8; 32],
    grexie_recipient: &ShieldedPaymentAddress,
    dao_contract: fort_crypto::Address,
    bootstrap_sponsor_id: [u8; 32],
    bootstrap_amount: u128,
    max_fee_per_tx: u128,
    max_spend_per_epoch: u128,
    target_contract: Option<fort_crypto::Address>,
    expires_at_ms: u64,
) -> Result<crate::StateWriteBatch> {
    use crate::vesting::{
        RELEASED, ROLE0_INITIAL_RELEASE_FORT, ROLE4_INITIAL_RELEASE_FORT,
        TOTAL_GENESIS_VESTING_FORT,
    };
    ensure!(bootstrap_sponsor_id != [0u8; 32], "bootstrap_sponsor_id cannot be all-zero");
    ensure!(
        bootstrap_amount > 0 && bootstrap_amount <= ROLE4_INITIAL_RELEASE_FORT,
        "MONETARY-006: bootstrap sponsor amount {bootstrap_amount} must be in 1..={ROLE4_INITIAL_RELEASE_FORT}"
    );
    ensure!(max_fee_per_tx > 0, "bootstrap max_fee_per_tx must be > 0");
    ensure!(
        max_spend_per_epoch >= max_fee_per_tx,
        "bootstrap max_spend_per_epoch must be >= max_fee_per_tx"
    );
    ensure!(
        expires_at_ms > genesis_ms,
        "bootstrap sponsor expires_at_ms ({expires_at_ms}) must be > genesis_ms ({genesis_ms})"
    );

    let mut batch = vesting_genesis_dao_v2(
        chain_id,
        genesis_ms,
        component,
        expected_code_hash,
        grexie_recipient,
        dao_contract,
    )?;

    // Carve `bootstrap_amount` strictly out of Role 4 Pool 4's initial 10% release.
    let role4_addr = vesting_contract_address_for_chain(chain_id, 4);
    let role4_acct = batch
        .accounts
        .get_mut(&role4_addr)
        .ok_or_else(|| anyhow::anyhow!("missing Role 4 vesting contract"))?;
    role4_acct.balance = role4_acct
        .balance
        .checked_sub(bootstrap_amount)
        .ok_or_else(|| anyhow::anyhow!("Role 4 balance underflow"))?;
    batch.storage.insert(
        (role4_addr, RELEASED.to_vec()),
        Some(bootstrap_amount.to_le_bytes().to_vec()),
    );

    batch.sponsor_updates.insert(
        bootstrap_sponsor_id,
        crate::SponsorBudget {
            sponsor_id: bootstrap_sponsor_id,
            remaining_budget: bootstrap_amount,
            max_fee_per_tx,
            max_spend_per_epoch,
            epoch_spent: 0,
        },
    );
    batch.sponsor_meta_updates.insert(
        bootstrap_sponsor_id,
        Some(crate::SponsorBudgetMeta {
            funder_contract: Some(dao_contract),
            last_funder_contract: None,
            admin_tag: None,
            target_contract,
            expires_at_ms,
            pop_verified: true,
        }),
    );
    let mut supply_ext = batch.supply_ext.unwrap_or_default();
    supply_ext.unspent_sponsor_budgets = bootstrap_amount;
    batch.supply_ext = Some(supply_ext.clone());

    // `MONETARY-006`: Add the Block-0 Role 4 bootstrap release onto the existing `ChainMeta.supply_snapshot`
    // (preserving `grexie_treasury_emitted = ROLE0_INITIAL_RELEASE_FORT` from Block-0 Role 0 release!)
    // so Mainnet `4134` Block 1 satisfies `verify_invariants_for_chain_with_ext`.
    let mut meta = batch.meta.unwrap_or_default();
    let mut supply = meta.supply_snapshot.unwrap_or_default();
    supply.sponsored_transactions_emitted = supply
        .sponsored_transactions_emitted
        .checked_add(bootstrap_amount)
        .ok_or_else(|| anyhow::anyhow!("sponsored_transactions_emitted overflow"))?;
    supply.total_emitted = supply
        .total_emitted
        .checked_add(bootstrap_amount)
        .ok_or_else(|| anyhow::anyhow!("total_emitted overflow"))?;
    supply.issued_net_of_burns = supply
        .issued_net_of_burns
        .checked_add(bootstrap_amount)
        .ok_or_else(|| anyhow::anyhow!("issued_net_of_burns overflow"))?;
    supply.verify_conservation_with_ext(chain_id, &supply_ext)?;
    meta.supply_snapshot = Some(supply);
    batch.meta = Some(meta);

    let remaining_vesting: u128 = batch.accounts.values().map(|a| a.balance).sum();
    ensure!(
        remaining_vesting
            .checked_add(ROLE0_INITIAL_RELEASE_FORT)
            .and_then(|v| v.checked_add(bootstrap_amount))
            .is_some_and(|tot| tot == TOTAL_GENESIS_VESTING_FORT),
        "MONETARY-006: genesis conservation invariant violated"
    );
    Ok(batch)
}

pub fn vesting_contract_address(index: u8) -> fort_crypto::Address {
    vesting_contract_address_for_chain(MAINNET_CHAIN_ID, index)
}

/// Public KoalaBear `forts2:` treasury record produced by `fort treasury-ceremony` (`v0.7.0`, `FIP-101`).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KoalaTreasuryPin {
    pub allocation_fort: u64,
    pub address: String,
    pub address_sha3_256: String,
    pub display_id: String,
    pub spend_pk: String,
}

/// Complete 4-role mainnet KoalaBear `forts2:` treasury manifest (`FIP-101`).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KoalaTreasuryManifest {
    pub grexie_treasury: KoalaTreasuryPin,
    pub ecosystem_grants: KoalaTreasuryPin,
    pub community_adoption: KoalaTreasuryPin,
    pub security_research: KoalaTreasuryPin,
}

/// Strictly verifies a `FIP-101` KoalaBear `forts2:` mainnet treasury manifest, supporting BOTH:
/// - Canonical 5-pool `40,000,000 FORT` `fip101-dao-v2` schema (`pools` + `legacy_pre_dao_v07_recipients`)
/// - Legacy 4-key `KoalaTreasuryManifest` ceremony output (`fort treasury-ceremony`)
///
/// Checks exact lifetime caps, strict checksummed `forts2:` decoding (`validate_koala_spend_pk`),
/// exact `address_sha3_256` / `display_id` / `spend_pk` consistency, and zero duplicate keys across roles.
pub fn verify_koala_treasury_manifest(json_str: &str) -> Result<[ShieldedPaymentAddress; 4]> {
    if let Ok(v2) = serde_json::from_str::<Fip101DaoV2Manifest>(json_str) {
        validate_fip101_dao_v2_structure(&v2)?;
        let legacy = v2.to_legacy_koala_manifest();
        return verify_legacy_koala_manifest_struct(&legacy);
    }
    let manifest: KoalaTreasuryManifest =
        serde_json::from_str(json_str).context("parse FIP-101 KoalaBear treasury manifest")?;
    verify_legacy_koala_manifest_struct(&manifest)
}

fn verify_legacy_koala_manifest_struct(
    manifest: &KoalaTreasuryManifest,
) -> Result<[ShieldedPaymentAddress; 4]> {
    let expected = [
        ("grexie_treasury", 10_000_000u64, &manifest.grexie_treasury),
        ("ecosystem_grants", 15_000_000u64, &manifest.ecosystem_grants),
        ("community_adoption", 10_000_000u64, &manifest.community_adoption),
        ("security_research", 5_000_000u64, &manifest.security_research),
    ];
    let mut resolved = Vec::with_capacity(4);
    let mut seen_spk = std::collections::HashSet::new();
    let mut seen_ek = std::collections::HashSet::new();
    let mut seen_id = std::collections::HashSet::new();
    for (role_name, cap, pin) in expected {
        ensure!(
            pin.allocation_fort == cap,
            "FIP-101 role {role_name} allocation_fort {} != expected {cap}",
            pin.allocation_fort
        );
        ensure!(
            pin.address.starts_with("forts3:") || pin.address.starts_with("forts2:"),
            "FIP-101 role {role_name} must use checksummed KoalaBear forts3: (or legacy forts2:) address"
        );
        let computed_digest = hex::encode(sha3_256(pin.address.as_bytes()));
        ensure!(
            pin.address_sha3_256 == computed_digest,
            "FIP-101 role {role_name} address_sha3_256 mismatch"
        );
        let addr = if pin.address.starts_with("forts3:") {
            let a = ShieldedPaymentAddress::from_forts3(&pin.address)
                .with_context(|| format!("invalid forts3: address for role {role_name}"))?;
            a.validate_active_v16_keys()
                .with_context(|| format!("non-canonical FIP-118 forts3 key for role {role_name}"))?;
            ensure!(
                a.to_forts3()? == pin.address
                    && a.display_id.to_bech32m() == pin.display_id
                    && hex::encode(a.spend_pk) == pin.spend_pk,
                "FIP-101 role {role_name} public key / display_id mismatch"
            );
            a
        } else {
            let a = ShieldedPaymentAddress::from_forts2(&pin.address)
                .with_context(|| format!("invalid forts2: address for role {role_name}"))?;
            a.validate_koala_spend_pk()
                .with_context(|| format!("non-canonical KoalaBear spend_pk for role {role_name}"))?;
            ensure!(
                a.to_forts2()? == pin.address
                    && a.display_id.to_bech32m() == pin.display_id
                    && hex::encode(a.spend_pk) == pin.spend_pk,
                "FIP-101 role {role_name} public key / display_id mismatch"
            );
            a
        };
        ensure!(
            seen_spk.insert(addr.spend_pk),
            "FIP-101 duplicate spend_pk across treasury roles ({role_name})"
        );
        ensure!(
            seen_ek.insert(addr.viewing_ek.clone()),
            "FIP-101 duplicate viewing_ek across treasury roles ({role_name})"
        );
        ensure!(
            seen_id.insert(addr.display_id),
            "FIP-101 duplicate display_id across treasury roles ({role_name})"
        );
        resolved.push(addr);
    }
    Ok(resolved.try_into().expect("exactly 4 roles"))
}

/// Legacy Chain `4134` genesis wrapper from an audited KoalaBear `forts2:` ceremony manifest;
/// delegates to the canonical 5-contract `40,000,000 FORT` `vesting_genesis_dao_v2` layout so it
/// can never underfund Mainnet genesis by 5M FORT (`MONETARY-012`).
#[deprecated(
    note = "use vesting_genesis_dao_v2; legacy 4-role layout underfunded genesis by 5M FORT (MONETARY-012)"
)]
pub fn vesting_genesis_from_koala_manifest(
    chain_id: u64,
    genesis_ms: u64,
    component: &[u8],
    expected_code_hash: [u8; 32],
    manifest_json: &str,
) -> Result<crate::StateWriteBatch> {
    ensure!(
        chain_id == MAINNET_CHAIN_ID,
        "vesting genesis belongs to Fortitude production 4134"
    );
    let recipients = verify_koala_treasury_manifest(manifest_json)?;
    let dao_contract = dao_treasury_address_for_chain(chain_id);
    vesting_genesis_dao_v2(
        chain_id,
        genesis_ms,
        component,
        expected_code_hash,
        &recipients[0],
        dao_contract,
    )
}

/// FIP-101 company inventory limit in base units, within Grexie's first release.
/// This is a planning constraint, never a new genesis allocation or a mint.
pub const GREXIE_PRIVATE_SALE_CAP: u128 = 400_000 * crate::vesting::FORT;

/// Inputs must come from a reconciled company ledger and finalized releases.
/// Sold and outstanding reservations are counted once, including pending deliveries.
/// Other commitments include fees charged to the original tranche.
#[derive(Debug, Clone, Copy)]
pub struct GenesisInventory {
    pub released: u128,
    pub other_committed: u128,
    pub sold_or_reserved: u128,
}

impl GenesisInventory {
    /// Remaining delivery capacity after the requested reservation. No chain write.
    pub fn remaining_after(
        &self,
        chain_id: u64,
        source: MainnetTreasury,
        genesis_ms: u64,
        block_ms: u64,
        requested: u128,
    ) -> Result<u128> {
        use crate::vesting::{vested, ROLE0_INITIAL_RELEASE_FORT, TERM_MS};
        ensure!(chain_id == MAINNET_CHAIN_ID && source == MainnetTreasury::GrexieTreasury,
            "only the Grexie development treasury on 4134");
        ensure!(genesis_ms.checked_add(TERM_MS).is_some() && block_ms >= genesis_ms,
            "outside mainnet history");
        ensure!(self.released <= vested(0, genesis_ms, block_ms).unwrap(), "release exceeds vesting");
        let inventory = self.released.min(ROLE0_INITIAL_RELEASE_FORT)
            .checked_sub(self.other_committed).ok_or_else(|| anyhow::anyhow!("insufficient initial release"))?;
        let available = GREXIE_PRIVATE_SALE_CAP.min(inventory);
        available.checked_sub(self.sold_or_reserved)
            .and_then(|free| free.checked_sub(requested))
            .ok_or_else(|| anyhow::anyhow!("private sale exceeds remaining inventory"))
    }
}

/// Canonical `FIP-103` native Layer 1 Sponsor Registry precompile funding magic (`FORT103F`).
pub const FIP103_SPONSOR_FUND_MAGIC: &[u8; 8] = b"FORT103F";
/// Canonical `FIP-103` / `DAO-001` native Layer 1 Sponsor Registry reclamation magic (`FORT103R`).
pub const FIP103_SPONSOR_RECLAIM_MAGIC: &[u8; 8] = b"FORT103R";
/// Exact payload length for legacy `FIP-103` sponsor budget funding:
/// `FORT103F (8B) || sponsor_id (32B) || max_fee_per_tx (u128 LE, 16B) || max_spend_per_epoch (u128 LE, 16B)`.
pub const FIP103_SPONSOR_FUND_PAYLOAD_LEN: usize = 8 + 32 + 16 + 16;
/// Exact payload length for `v2` (`DAO-001`) target-scoped + expiry-enforced `FORT103F` funding:
/// `FORT103F (8B) || sponsor_id (32B) || max_fee_per_tx (u128 LE, 16B) || max_spend_per_epoch (u128 LE, 16B) || target_contract (32B) || expires_at_ms (u64 LE, 8B)`.
pub const FIP103_SPONSOR_FUND_V2_PAYLOAD_LEN: usize = 8 + 32 + 16 + 16 + 32 + 8;
/// Exact payload length for `DAO-001` `FORT103R` unspent sponsor budget reclamation:
/// `FORT103R (8B) || sponsor_id (32B) || target_contract (32B)`.
pub const FIP103_SPONSOR_RECLAIM_PAYLOAD_LEN: usize = 8 + 32 + 32;

/// Deterministic Layer 1 `FIP-103` native Sponsor Registry precompile address.
/// Accepts STARK-proven shielded FORT deposits (`disclosed_value > 0`) and `DAO-001` L1 custody
/// bridges (`FORT103F` / `FORT103R`) to register, top up, or reclaim `SponsorBudget` entries
/// with 1-for-1 `FIP-104` supply conservation.
pub fn fip103_sponsor_registry_address() -> fort_crypto::Address {
    fort_crypto::Address(sha3_256(b"fort:fip103:sponsor-registry:v1:"))
}

/// Returns `true` iff `addr` is the canonical Layer 1 `FIP-103` native Sponsor Registry precompile.
pub fn is_fip103_sponsor_registry(addr: &fort_crypto::Address) -> bool {
    *addr == fip103_sponsor_registry_address()
}

/// Parsed legacy 72-byte payload for funding/configuring an on-chain `FIP-103` `SponsorBudget`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedSponsorFundPayload {
    pub sponsor_id: [u8; 32],
    pub max_fee_per_tx: u128,
    pub max_spend_per_epoch: u128,
}

/// Parsed `v2` / PoP-authenticated payload for funding an on-chain `FIP-103` / `DAO-001` `FeeSponsorBudget`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSponsorFundPayloadV2 {
    pub sponsor_id: [u8; 32],
    pub max_fee_per_tx: u128,
    pub max_spend_per_epoch: u128,
    /// Optional target contract scoping (`None` when all-zero `[0u8; 32]`).
    pub target_contract: Option<fort_crypto::Address>,
    /// Optional expiry timestamp in milliseconds (`0` = no expiry).
    pub expires_at_ms: u64,
    /// Optional ML-DSA-65 Proof-of-Possession `(sponsor_pubkey_1952B, pop_signature)` (`MONETARY-008`).
    pub pop: Option<(Vec<u8>, Vec<u8>)>,
}

/// Parsed 72-byte `FORT103R` payload for reclaiming unspent sponsor funds (`DAO-001`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedSponsorReclaimPayload {
    pub sponsor_id: [u8; 32],
    pub target_contract: fort_crypto::Address,
}

/// Encodes a canonical 72-byte `FORT103F` sponsor budget funding payload.
pub fn encode_fip103_sponsor_fund_payload(
    sponsor_id: &[u8; 32],
    max_fee_per_tx: u128,
    max_spend_per_epoch: u128,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(FIP103_SPONSOR_FUND_PAYLOAD_LEN);
    out.extend_from_slice(FIP103_SPONSOR_FUND_MAGIC);
    out.extend_from_slice(sponsor_id);
    out.extend_from_slice(&max_fee_per_tx.to_le_bytes());
    out.extend_from_slice(&max_spend_per_epoch.to_le_bytes());
    out
}

/// Encodes a canonical 112-byte `v2` (`DAO-001`) `FORT103F` sponsor budget funding payload
/// matching `FortitudeGrantsDAO.for::bridgePool4ToL1` byte-for-byte.
pub fn encode_fip103_sponsor_fund_payload_v2(
    sponsor_id: &[u8; 32],
    max_fee_per_tx: u128,
    max_spend_per_epoch: u128,
    target_contract: Option<fort_crypto::Address>,
    expires_at_ms: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(FIP103_SPONSOR_FUND_V2_PAYLOAD_LEN);
    out.extend_from_slice(FIP103_SPONSOR_FUND_MAGIC);
    out.extend_from_slice(sponsor_id);
    out.extend_from_slice(&max_fee_per_tx.to_le_bytes());
    out.extend_from_slice(&max_spend_per_epoch.to_le_bytes());
    out.extend_from_slice(target_contract.unwrap_or(fort_crypto::Address::ZERO).as_bytes());
    out.extend_from_slice(&expires_at_ms.to_le_bytes());
    out
}

/// Encodes a PoP-authenticated `FORT103F` payload carrying ML-DSA-65 `(sponsor_pubkey, pop_signature)`
/// (`MONETARY-008`: blocks unauthenticated 1-wei front-running admin hijack!).
pub fn encode_fip103_sponsor_fund_payload_with_pop(
    sponsor_id: &[u8; 32],
    max_fee_per_tx: u128,
    max_spend_per_epoch: u128,
    target_contract: Option<fort_crypto::Address>,
    expires_at_ms: u64,
    sponsor_pubkey: &[u8],
    pop_signature: &[u8],
) -> Result<Vec<u8>> {
    let pk_len = u16::try_from(sponsor_pubkey.len())
        .map_err(|_| anyhow::anyhow!("sponsor_pubkey length exceeds u16"))?;
    let sig_len = u16::try_from(pop_signature.len())
        .map_err(|_| anyhow::anyhow!("pop_signature length exceeds u16"))?;
    ensure!(pk_len > 0 && sig_len > 0, "PoP pubkey and signature must be non-empty");
    let mut out = encode_fip103_sponsor_fund_payload_v2(
        sponsor_id,
        max_fee_per_tx,
        max_spend_per_epoch,
        target_contract,
        expires_at_ms,
    );
    out.extend_from_slice(&pk_len.to_le_bytes());
    out.extend_from_slice(sponsor_pubkey);
    out.extend_from_slice(&sig_len.to_le_bytes());
    out.extend_from_slice(pop_signature);
    Ok(out)
}

/// Strictly parses and validates a 72-byte `FORT103F` sponsor budget funding payload.
pub fn parse_fip103_sponsor_fund_payload(
    payload: &[u8],
) -> std::result::Result<ParsedSponsorFundPayload, String> {
    if payload.len() != FIP103_SPONSOR_FUND_PAYLOAD_LEN {
        return Err(format!(
            "FIP-103 sponsor fund payload must be {} bytes, got {}",
            FIP103_SPONSOR_FUND_PAYLOAD_LEN,
            payload.len()
        ));
    }
    if &payload[0..8] != FIP103_SPONSOR_FUND_MAGIC {
        return Err("FIP-103 sponsor fund payload missing FORT103F magic".into());
    }
    let mut sponsor_id = [0u8; 32];
    sponsor_id.copy_from_slice(&payload[8..40]);
    if sponsor_id == [0u8; 32] {
        return Err("FIP-103 sponsor_id cannot be all-zero".into());
    }
    let max_fee_per_tx = u128::from_le_bytes(payload[40..56].try_into().unwrap());
    let max_spend_per_epoch = u128::from_le_bytes(payload[56..72].try_into().unwrap());
    if max_fee_per_tx == 0 {
        return Err("FIP-103 max_fee_per_tx must be positive".into());
    }
    if max_spend_per_epoch < max_fee_per_tx {
        return Err("FIP-103 max_spend_per_epoch must be >= max_fee_per_tx".into());
    }
    Ok(ParsedSponsorFundPayload {
        sponsor_id,
        max_fee_per_tx,
        max_spend_per_epoch,
    })
}

/// Parses a legacy 72B, `DAO-001` 112B, or `MONETARY-008` PoP-authenticated `FORT103F` payload.
pub fn parse_fip103_sponsor_fund_payload_v2(
    payload: &[u8],
) -> std::result::Result<ParsedSponsorFundPayloadV2, String> {
    if payload.len() == FIP103_SPONSOR_FUND_PAYLOAD_LEN {
        let v1 = parse_fip103_sponsor_fund_payload(payload)?;
        return Ok(ParsedSponsorFundPayloadV2 {
            sponsor_id: v1.sponsor_id,
            max_fee_per_tx: v1.max_fee_per_tx,
            max_spend_per_epoch: v1.max_spend_per_epoch,
            target_contract: None,
            expires_at_ms: 0,
            pop: None,
        });
    }
    if payload.len() < FIP103_SPONSOR_FUND_V2_PAYLOAD_LEN {
        return Err(format!(
            "FIP-103 v2 sponsor fund payload must be {} bytes (or >= {} with PoP), got {}",
            FIP103_SPONSOR_FUND_V2_PAYLOAD_LEN,
            FIP103_SPONSOR_FUND_V2_PAYLOAD_LEN + 4,
            payload.len()
        ));
    }
    let base = parse_fip103_sponsor_fund_payload(&payload[..FIP103_SPONSOR_FUND_PAYLOAD_LEN])?;
    let mut target_raw = [0u8; 32];
    target_raw.copy_from_slice(&payload[72..104]);
    let target_contract = if target_raw == [0u8; 32] {
        None
    } else {
        Some(fort_crypto::Address(target_raw))
    };
    let expires_at_ms = u64::from_le_bytes(payload[104..112].try_into().unwrap());
    if payload.len() == FIP103_SPONSOR_FUND_V2_PAYLOAD_LEN {
        return Ok(ParsedSponsorFundPayloadV2 {
            sponsor_id: base.sponsor_id,
            max_fee_per_tx: base.max_fee_per_tx,
            max_spend_per_epoch: base.max_spend_per_epoch,
            target_contract,
            expires_at_ms,
            pop: None,
        });
    }
    let mut off = FIP103_SPONSOR_FUND_V2_PAYLOAD_LEN;
    if payload.len() < off + 2 {
        return Err("FIP-103 PoP payload truncated at pubkey length".into());
    }
    let pk_len = u16::from_le_bytes(payload[off..off + 2].try_into().unwrap()) as usize;
    off += 2;
    if pk_len == 0 || payload.len() < off + pk_len + 2 {
        return Err("FIP-103 PoP payload invalid or truncated pubkey".into());
    }
    let pk = payload[off..off + pk_len].to_vec();
    off += pk_len;
    let sig_len = u16::from_le_bytes(payload[off..off + 2].try_into().unwrap()) as usize;
    off += 2;
    if sig_len == 0 || payload.len() != off + sig_len {
        return Err("FIP-103 PoP payload invalid signature length or trailing bytes".into());
    }
    let sig = payload[off..off + sig_len].to_vec();
    Ok(ParsedSponsorFundPayloadV2 {
        sponsor_id: base.sponsor_id,
        max_fee_per_tx: base.max_fee_per_tx,
        max_spend_per_epoch: base.max_spend_per_epoch,
        target_contract,
        expires_at_ms,
        pop: Some((pk, sig)),
    })
}

/// Encodes a canonical 72-byte `FORT103R` sponsor reclamation payload (`DAO-001`),
/// matching `FortitudeGrantsDAO.for::_p4Rec` byte-for-byte.
pub fn encode_fip103_sponsor_reclaim_payload(
    sponsor_id: &[u8; 32],
    target_contract: &fort_crypto::Address,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(FIP103_SPONSOR_RECLAIM_PAYLOAD_LEN);
    out.extend_from_slice(FIP103_SPONSOR_RECLAIM_MAGIC);
    out.extend_from_slice(sponsor_id);
    out.extend_from_slice(target_contract.as_bytes());
    out
}

/// Strictly parses and validates a 72-byte `FORT103R` sponsor reclamation payload (`DAO-001`).
pub fn parse_fip103_sponsor_reclaim_payload(
    payload: &[u8],
) -> std::result::Result<ParsedSponsorReclaimPayload, String> {
    if payload.len() != FIP103_SPONSOR_RECLAIM_PAYLOAD_LEN {
        return Err(format!(
            "FIP-103 sponsor reclaim payload must be {} bytes, got {}",
            FIP103_SPONSOR_RECLAIM_PAYLOAD_LEN,
            payload.len()
        ));
    }
    if &payload[0..8] != FIP103_SPONSOR_RECLAIM_MAGIC {
        return Err("FIP-103 sponsor reclaim payload missing FORT103R magic".into());
    }
    let mut sponsor_id = [0u8; 32];
    sponsor_id.copy_from_slice(&payload[8..40]);
    if sponsor_id == [0u8; 32] {
        return Err("FIP-103 reclaim sponsor_id cannot be all-zero".into());
    }
    let mut target_raw = [0u8; 32];
    target_raw.copy_from_slice(&payload[40..72]);
    if target_raw == [0u8; 32] {
        return Err("FIP-103 reclaim target_contract cannot be all-zero".into());
    }
    Ok(ParsedSponsorReclaimPayload {
        sponsor_id,
        target_contract: fort_crypto::Address(target_raw),
    })
}

/// Encodes the canonical 16-byte `u128 LE` return value for `FORT103R` reclamation (`DAO-001`).
pub fn encode_fip103_reclaim_return(reclaimed: u128) -> [u8; 16] {
    reclaimed.to_le_bytes()
}
