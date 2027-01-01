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
pub struct Fip101DaoV2DaoPool {
    pub role_index: u8,
    pub allocation_fort: u64,
    pub vesting_years: u64,
    pub term_ms: String,
    pub beneficiary_kind: String,
    pub dao_pool_id: u8,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fip101DaoV2Pools {
    pub grexie_treasury: Fip101DaoV2GrexiePool,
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
            && g.allocation_fort == 8_500_000
            && g.vesting_years == 10
            && g.term_ms == TERM_MS_10Y.to_string()
            && g.beneficiary_kind == "shielded_wallet"
            && g.dao_pool_id.is_none(),
        "invalid FIP-101 Role 0 grexie_treasury pool parameters"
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
        sum_fort = sum_fort.saturating_add(p.allocation_fort);
    }
    ensure!(
        sum_fort == m.total_allocation_fort,
        "FIP-101 7-pool sum {sum_fort} != total_allocation_fort {}",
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
            .expect("vesting_genesis must succeed with canonical 7-account 40M layout");
        assert_eq!(batch.accounts.len(), 7);
        assert_eq!(batch.custody_updates.len(), 2);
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
        .expect("vesting_genesis_from_koala_manifest must succeed with 7-account 40M layout");
        assert_eq!(batch2.accounts.len(), 7);
        assert_eq!(batch2.custody_updates.len(), 2);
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
            .expect("7-account DAO + Grexie pools vesting genesis must succeed on 4134 & 4314");
            assert_eq!(dao_batch.accounts.len(), 7);
            assert_eq!(dao_batch.custody_updates.len(), 2);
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
        // Verify exact 10-year Grexie Development (8.5M) vs 20-year DAO (30M) multi-horizon curve
        use crate::vesting::{vested, FORT, TERM_MS_10Y, TERM_MS_20Y};
        let g = 1_900_000_000_000u64;
        assert_eq!(vested(0, g, g).unwrap(), 850_000 * FORT);
        assert_eq!(vested(0, g, g + TERM_MS_10Y / 2).unwrap(), 4_675_000 * FORT);
        assert_eq!(vested(0, g, g + TERM_MS_10Y).unwrap(), 8_500_000 * FORT);
        let dao_at = |t: u64| -> u128 { (1u8..=4).map(|r| vested(r, g, t).unwrap()).sum() };
        assert_eq!(dao_at(g), 3_000_000 * FORT);
        assert_eq!(dao_at(g + TERM_MS_20Y / 4), 9_750_000 * FORT); // Year 5
        assert_eq!(dao_at(g + TERM_MS_20Y / 2), 16_500_000 * FORT); // Year 10
        assert_eq!(dao_at(g + TERM_MS_20Y), 30_000_000 * FORT); // Year 20

        // 6. Verify pinned default Grexie Development Grants DAO authority & Vesting Pool admin tags are canonical KoalaBear digests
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
        let all_tags = [
            mainnet_auth,
            maranaia_auth,
            mainnet_adv,
            maranaia_adv,
            mainnet_inv,
            maranaia_inv,
        ];
        for i in 0..all_tags.len() {
            for j in (i + 1)..all_tags.len() {
                assert_ne!(all_tags[i], all_tags[j], "all contract-scoped tags must be distinct");
            }
        }
        assert!(default_grants_dao_authority_tag_for_chain(4080).is_none());
        assert!(default_advisory_pool_admin_tag_for_chain(4080).is_none());
        assert!(default_investor_pool_admin_tag_for_chain(4080).is_none());
        const KOALABEAR_PRIME: u32 = 0x7f00_0001;
        for tag in all_tags {
            assert_ne!(tag, [0u8; 32]);
            for chunk in tag.chunks_exact(4) {
                let limb = u32::from_le_bytes(chunk.try_into().unwrap());
                assert!(limb < KOALABEAR_PRIME, "non-canonical KoalaBear limb {limb:#x}");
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
        INVESTOR_POOL_CAP, RELEASED, ROLE0_INITIAL_RELEASE_FORT, TERM_MS_20Y,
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

    // Prefund the two physically ring-fenced Grexie beneficiary vesting pools at Block 0
    // (5% = 500,000 FORT Advisory Pool + 10% = 1,000,000 FORT Investor Pool = 1,500,000 FORT)
    // directly in host-owned FIP-115 custody. `fort-node` attaches `GrexieVestingPool.wasm`
    // and initializes immutable pool parameters atomically at Block 0.
    for (pool_addr, pool_cap) in [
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

    // Initialize ChainMeta.supply_snapshot with the Block-0 Role 0 release (850K) plus
    // Grexie Advisory (500K) and Investor (1M) pool custody (total 2,350,000 FORT emitted,
    // of which 1,500,000 FORT is locked in FIP-115 contract custody) so FIP-104 supply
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
        batch.accounts.len() == 7
            && batch.custody_updates.len() == 2
            && batch.new_notes.len() == 1
            && total_funded
                .checked_add(ROLE0_INITIAL_RELEASE_FORT)
                .is_some_and(|tot| tot == TOTAL_GENESIS_VESTING_FORT),
        "MONETARY-012: genesis vesting must account for exactly 40,000,000 FORT across 5 vesting contracts + 2 Grexie pools + Block-0 Role 0 release, got {total_funded} + {ROLE0_INITIAL_RELEASE_FORT}"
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
        use crate::vesting::{vested, CAPS, TERM_MS};
        ensure!(chain_id == MAINNET_CHAIN_ID && source == MainnetTreasury::GrexieTreasury,
            "only the Grexie development treasury on 4134");
        ensure!(genesis_ms.checked_add(TERM_MS).is_some() && block_ms >= genesis_ms,
            "outside mainnet history");
        ensure!(self.released <= vested(0, genesis_ms, block_ms).unwrap(), "release exceeds vesting");
        let inventory = self.released.min(CAPS[0] / 10)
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
