//! Public recipients for the FIP-101 mainnet draft. No issuance or testnet state changes.
use anyhow::{ensure, Context, Result};
use fort_crypto::{sha3_256, ShieldedPaymentAddress};
use serde::Deserialize;

const MANIFEST: &str = include_str!("../../../specs/FIP-101-treasuries.json");

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MainnetTreasury {
    GrexieTreasury,
    EcosystemGrants,
    CommunityAdoption,
    SecurityResearch,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    grexie_treasury: Pin,
    ecosystem_grants: Pin,
    community_adoption: Pin,
    security_research: Pin,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pin {
    allocation_fort: u64,
    address: String,
    address_sha3_256: String,
    display_id: String,
    spend_pk: String,
}

impl MainnetTreasury {
    /// Resolve a treasury payment destination. Grants and sponsor budgets
    /// have their own authorization and routing under FIP-101 and FIP-103.
    pub fn recipient(self) -> Result<ShieldedPaymentAddress> {
        self.resolve(serde_json::from_str(MANIFEST)?)
    }

    fn resolve(self, pins: Manifest) -> Result<ShieldedPaymentAddress> {
        // Independent pins prevent swapping two otherwise valid wallet records.
        let (pin, cap, digest) = match self {
            Self::GrexieTreasury => (
                pins.grexie_treasury,
                10_000_000,
                "fa6ac04af6b0615190926da2f476bcbbca01f23ff48c102518f0e58c3f1cd16b",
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
        let address = ShieldedPaymentAddress::from_forts2(&pin.address)?;
        address.validate_koala_spend_pk()?;
        ensure!(
            address.to_forts2()? == pin.address
                && address.display_id.to_bech32m() == pin.display_id
                && hex::encode(address.spend_pk) == pin.spend_pk,
            "inconsistent FIP-101 public keys"
        );
        Ok(address)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_swapped_equal_cap_treasuries_and_inconsistent_metadata() {
        let manifest = || serde_json::from_str::<Manifest>(MANIFEST).unwrap();
        let role = MainnetTreasury::GrexieTreasury;
        let mut pins = manifest();
        std::mem::swap(&mut pins.grexie_treasury, &mut pins.community_adoption);
        assert!(role.resolve(pins).is_err());
        let mut pins = manifest();
        pins.grexie_treasury.display_id = pins.security_research.display_id.clone();
        assert!(role.resolve(pins).is_err());
        let mut pins = manifest();
        pins.grexie_treasury.allocation_fort += 1;
        assert!(role.resolve(pins).is_err());
    }

    #[test]
    fn vesting_genesis_succeeds_with_koala_forts2_pins_and_rejects_tampering() {
        // 1. All 4 pinned Vault recipients resolve cleanly as canonical KoalaBear forts2: addresses.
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
        // 2. verify_koala_treasury_manifest accepts the pinned manifest verbatim.
        let verified = verify_koala_treasury_manifest(MANIFEST).expect("manifest verifies");
        assert_eq!(verified.len(), 4);

        // 3. Chain 4134 vesting_genesis succeeds with the pinned KoalaBear forts2: recipients.
        let fake_wasm = b"\0asm\x01\x00\x00\x00";
        let hash = sha3_256(fake_wasm);
        let batch = vesting_genesis(MAINNET_CHAIN_ID, 1_900_000_000_000, fake_wasm, hash)
            .expect("vesting_genesis must succeed with canonical KoalaBear forts2: pins");
        assert_eq!(batch.accounts.len(), 4);
        let batch2 = vesting_genesis_from_koala_manifest(
            MAINNET_CHAIN_ID,
            1_900_000_000_000,
            fake_wasm,
            hash,
            MANIFEST,
        )
        .expect("vesting_genesis_from_koala_manifest must succeed");
        assert_eq!(batch2.accounts.len(), 4);

        // 4. Tampered checksum, duplicate role, or legacy forts1: prefix MUST fail closed!
        let mut bad: KoalaTreasuryManifest = serde_json::from_str(MANIFEST).unwrap();
        let mut addr_bytes = bad.grexie_treasury.address.clone().into_bytes();
        addr_bytes[20] = if addr_bytes[20] == b'A' { b'B' } else { b'A' };
        bad.grexie_treasury.address = String::from_utf8(addr_bytes).unwrap();
        bad.grexie_treasury.address_sha3_256 =
            hex::encode(sha3_256(bad.grexie_treasury.address.as_bytes()));
        assert!(verify_koala_treasury_manifest(&serde_json::to_string(&bad).unwrap()).is_err());

        let mut dup: KoalaTreasuryManifest = serde_json::from_str(MANIFEST).unwrap();
        dup.community_adoption = dup.grexie_treasury.clone();
        assert!(verify_koala_treasury_manifest(&serde_json::to_string(&dup).unwrap()).is_err());

        // Wrong chain ID must fail closed for legacy mainnet-only helper
        assert!(vesting_genesis(4314, 1_900_000_000_000, fake_wasm, hash).is_err());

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
            .expect("5-pool DAO vesting genesis must succeed on 4134 & 4314");
            assert_eq!(dao_batch.accounts.len(), 5);
            let total_genesis: u128 = dao_batch.accounts.values().map(|a| a.balance).sum();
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
        // Verify exact 10-year Grexie vs 20-year DAO multi-horizon curve
        use crate::vesting::{vested, FORT, TERM_MS_10Y, TERM_MS_20Y};
        let g = 1_900_000_000_000u64;
        assert_eq!(vested(0, g, g).unwrap(), 1_000_000 * FORT);
        assert_eq!(vested(0, g, g + TERM_MS_10Y / 2).unwrap(), 5_500_000 * FORT);
        assert_eq!(vested(0, g, g + TERM_MS_10Y).unwrap(), 10_000_000 * FORT);
        let dao_at = |t: u64| -> u128 { (1u8..=4).map(|r| vested(r, g, t).unwrap()).sum() };
        assert_eq!(dao_at(g), 3_000_000 * FORT);
        assert_eq!(dao_at(g + TERM_MS_20Y / 4), 9_750_000 * FORT); // Year 5
        assert_eq!(dao_at(g + TERM_MS_20Y / 2), 16_500_000 * FORT); // Year 10
        assert_eq!(dao_at(g + TERM_MS_20Y), 30_000_000 * FORT); // Year 20

        // 6. Verify pinned default Grexie Development Grants DAO authority tags are canonical KoalaBear digests
        let mainnet_auth = default_grants_dao_authority_tag_for_chain(MAINNET_CHAIN_ID)
            .expect("mainnet default authority tag");
        let maranaia_auth = default_grants_dao_authority_tag_for_chain(MARANAIA_CHAIN_ID)
            .expect("maranaia default authority tag");
        assert_eq!(
            hex::encode(mainnet_auth),
            "3262b727f46de60095b6a8408ac30d41134fe869aec877612d24e42357747854"
        );
        assert_eq!(
            hex::encode(maranaia_auth),
            "ac544e65ad76ed6d448cb6112521c543225e42681e61152924964a27f738d847"
        );
        assert_ne!(mainnet_auth, maranaia_auth);
        assert!(default_grants_dao_authority_tag_for_chain(4080).is_none());
        const KOALABEAR_PRIME: u32 = 0x7f00_0001;
        for tag in [mainnet_auth, maranaia_auth] {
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
/// Grexie Development (`fort-fip101-grexie-treasury`) scoped to `dao_treasury_address_for_chain(4134)`
/// (`fort1sngsy2vfvywy290mjtsdcps6nmatn96hjk8rasw3lj8gfw75vngsxdwlcg`).
pub const DEFAULT_MAINNET_GRANTS_DAO_AUTHORITY_TAG: [u8; 32] = [
    0x32, 0x62, 0xb7, 0x27, 0xf4, 0x6d, 0xe6, 0x00,
    0x95, 0xb6, 0xa8, 0x40, 0x8a, 0xc3, 0x0d, 0x41,
    0x13, 0x4f, 0xe8, 0x69, 0xae, 0xc8, 0x77, 0x61,
    0x2d, 0x24, 0xe4, 0x23, 0x57, 0x74, 0x78, 0x54,
];

/// Default initial `FortitudeGrantsDAO` `grantAuthority` `tag32` for Maranaia Testnet (`Chain 4314`):
/// Grexie Development (`fort-fip101-grexie-treasury`) scoped to `dao_treasury_address_for_chain(4314)`
/// (`fort1y58r73t770q4scmjg5mr68p0gdes5qm9xvm8nwxk8cdfu7a6w4eq7a4f3h`).
pub const DEFAULT_MARANAIA_GRANTS_DAO_AUTHORITY_TAG: [u8; 32] = [
    0xac, 0x54, 0x4e, 0x65, 0xad, 0x76, 0xed, 0x6d,
    0x44, 0x8c, 0xb6, 0x11, 0x25, 0x21, 0xc5, 0x43,
    0x22, 0x5e, 0x42, 0x68, 0x1e, 0x61, 0x15, 0x29,
    0x24, 0x96, 0x4a, 0x27, 0xf7, 0x38, 0xd8, 0x47,
];

/// Returns the default Grexie Development bootstrap `grantAuthority` `tag32` for monetary-policy chains.
pub const fn default_grants_dao_authority_tag_for_chain(chain_id: u64) -> Option<[u8; 32]> {
    match chain_id {
        MAINNET_CHAIN_ID => Some(DEFAULT_MAINNET_GRANTS_DAO_AUTHORITY_TAG),
        MARANAIA_CHAIN_ID => Some(DEFAULT_MARANAIA_GRANTS_DAO_AUTHORITY_TAG),
        _ => None,
    }
}

/// Returns `true` iff `chain_id` uses the active `60% / 30% (20y DAO) / 10% (10y Grexie)`
/// monetary policy (`Mainnet 4134` and `Maranaia Testnet 4314`).
pub const fn is_monetary_policy_chain(chain_id: u64) -> bool {
    chain_id == MAINNET_CHAIN_ID || chain_id == MARANAIA_CHAIN_ID
}

/// Deterministic Maranaia Testnet (`Chain 4314`) `FIP-101` / `FIP-116` vesting genesis timestamp
/// (`2026-12-28T19:00:00Z` UTC in milliseconds). Overridable via `FORT_VESTING_GENESIS_MS`.
pub const DEFAULT_MARANAIA_VESTING_GENESIS_MS: u64 = 1_798_484_400_000;

/// Deterministic chain-scoped `FIP-101` immutable genesis vesting contract address for role `index` (`0..=4`):
/// - `0`: `grexie_treasury` (`10M`, 10-year linear)
/// - `1`: `ecosystem_grants` (`15M`, 20-year linear -> Fortitude Grants DAO Pool 1)
/// - `2`: `community_adoption` (`5M`, 20-year linear -> Fortitude Grants DAO Pool 2)
/// - `3`: `security_research` (`5M`, 20-year linear -> Fortitude Grants DAO Pool 3)
/// - `4`: `sponsored_transactions` (`5M`, 20-year linear -> Fortitude Grants DAO Pool 4)
pub fn vesting_contract_address_for_chain(chain_id: u64, index: u8) -> fort_crypto::Address {
    let prefix = format!("fort:{chain_id}:fip101:vesting:v1:");
    fort_crypto::Address(sha3_256(&[prefix.as_bytes(), &[index]].concat()))
}

/// Deterministic chain-scoped `FIP-116` Fortitude Grants DAO contract address.
pub fn dao_treasury_address_for_chain(chain_id: u64) -> fort_crypto::Address {
    let prefix = format!("fort:{chain_id}:fip116:dao:v1:");
    fort_crypto::Address(sha3_256(prefix.as_bytes()))
}

/// Mainnet (`4134`) legacy 4-role vesting genesis helper retained for existing `v0.7`–`v0.8.3` test fixtures.
pub fn vesting_genesis(
    chain_id: u64,
    genesis_ms: u64,
    component: &[u8],
    expected_code_hash: [u8; 32],
) -> Result<crate::StateWriteBatch> {
    use crate::vesting::{CAPS, CONFIG, RELEASED, TERM_MS_20Y};
    use MainnetTreasury::*;
    ensure!(chain_id == MAINNET_CHAIN_ID, "vesting genesis belongs to Fortitude production 4134");
    ensure!(genesis_ms.checked_add(TERM_MS_20Y).is_some(), "invalid genesis time");
    ensure!(component.starts_with(b"\0asm") && sha3_256(component) == expected_code_hash,
        "wrong genesis vesting component");
    let mut batch = crate::StateWriteBatch::default();
    batch.code.insert(expected_code_hash, component.to_vec());
    for (i, role) in [GrexieTreasury, EcosystemGrants, CommunityAdoption, SecurityResearch]
        .into_iter().enumerate() {
        let address = vesting_contract_address(i as u8);
        let receiver = role.recipient()?;
        receiver.validate_koala_spend_pk().context(
            "FIP-101 mainnet treasury addresses carry legacy Goldilocks spend_pk and must be re-derived on KoalaBear before mainnet genesis",
        )?;
        let mut config = vec![i as u8];
        config.extend_from_slice(&genesis_ms.to_le_bytes());
        config.extend_from_slice(&receiver.spend_pk);
        config.extend_from_slice(&receiver.viewing_ek);
        ensure!(config.len() == 1225, "invalid treasury address");
        batch.accounts.insert(address, crate::Account {
            balance: CAPS[i], code_hash: Some(expected_code_hash), ..Default::default()
        });
        batch.storage.insert((address, CONFIG.to_vec()), Some(config));
        batch.storage.insert((address, RELEASED.to_vec()), Some(0u128.to_le_bytes().to_vec()));
    }
    Ok(batch)
}

/// Updated `FIP-101` / `FIP-116` 5-contract multi-horizon genesis batch for **Mainnet (`4134`)**
/// and **Maranaia Testnet (`4314`)**:
/// - `0`: Grexie Development Treasury (`10M`, **10-year** linear vesting -> pinned Grexie `forts2:`)
/// - `1`: Ecosystem Development (`15M`, **20-year** linear vesting -> Fortitude Grants DAO Pool `1`)
/// - `2`: Community Adoption (`5M`, **20-year** linear vesting -> Fortitude Grants DAO Pool `2`)
/// - `3`: Security Audits, Research & Bug Bounties (`5M`, **20-year** linear vesting -> DAO Pool `3`)
/// - `4`: Sponsored Transaction Pool (`5M`, **20-year** linear vesting -> DAO Pool `4`)
pub fn vesting_genesis_dao_v2(
    chain_id: u64,
    genesis_ms: u64,
    component: &[u8],
    expected_code_hash: [u8; 32],
    grexie_recipient: &ShieldedPaymentAddress,
    dao_contract: fort_crypto::Address,
) -> Result<crate::StateWriteBatch> {
    use crate::vesting::{CAPS, CONFIG, RELEASED, TERM_MS_20Y};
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
        .validate_koala_spend_pk()
        .context("grexie_treasury recipient must have canonical KoalaBear spend_pk")?;
    ensure!(dao_contract != fort_crypto::Address::ZERO, "zero DAO treasury contract address");

    let mut batch = crate::StateWriteBatch::default();
    batch.code.insert(expected_code_hash, component.to_vec());
    for (i, &cap) in CAPS.iter().enumerate() {
        let address = vesting_contract_address_for_chain(chain_id, i as u8);
        let config = if i == 0 {
            let mut c = vec![0u8];
            c.extend_from_slice(&genesis_ms.to_le_bytes());
            c.extend_from_slice(&grexie_recipient.spend_pk);
            c.extend_from_slice(&grexie_recipient.viewing_ek);
            ensure!(c.len() == 1225, "invalid grexie treasury config length");
            c
        } else {
            // DAO vesting feed config: role(1) || genesis_ms(8) || dao_contract(32) || pool_id(1)
            let mut c = Vec::with_capacity(42);
            c.push(i as u8);
            c.extend_from_slice(&genesis_ms.to_le_bytes());
            c.extend_from_slice(dao_contract.as_bytes());
            c.push(i as u8);
            c
        };
        batch.accounts.insert(
            address,
            crate::Account {
                balance: cap,
                code_hash: Some(expected_code_hash),
                ..Default::default()
            },
        );
        batch.storage.insert((address, CONFIG.to_vec()), Some(config));
        batch
            .storage
            .insert((address, RELEASED.to_vec()), Some(0u128.to_le_bytes().to_vec()));
    }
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

/// Strictly verifies a 4-role KoalaBear `forts2:` `FIP-101` mainnet treasury manifest:
/// - Exact lifetime caps (`10M / 15M / 10M / 5M FORT`)
/// - Strict checksummed `forts2:` decoding (`validate_koala_spend_pk` + canonical `ML-KEM-768` `viewing_ek`)
/// - Exact `address_sha3_256`, `display_id`, and `spend_pk` consistency
/// - Zero duplicate `spend_pk`, `viewing_ek`, or `display_id` across the 4 independent roles.
pub fn verify_koala_treasury_manifest(json_str: &str) -> Result<[ShieldedPaymentAddress; 4]> {
    let manifest: KoalaTreasuryManifest =
        serde_json::from_str(json_str).context("parse FIP-101 KoalaBear treasury manifest")?;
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
            pin.address.starts_with("forts2:"),
            "FIP-101 role {role_name} must use checksummed KoalaBear forts2: address"
        );
        let computed_digest = hex::encode(sha3_256(pin.address.as_bytes()));
        ensure!(
            pin.address_sha3_256 == computed_digest,
            "FIP-101 role {role_name} address_sha3_256 mismatch"
        );
        let addr = ShieldedPaymentAddress::from_forts2(&pin.address)
            .with_context(|| format!("invalid forts2: address for role {role_name}"))?;
        addr.validate_koala_spend_pk()
            .with_context(|| format!("non-canonical KoalaBear spend_pk for role {role_name}"))?;
        ensure!(
            addr.to_forts2()? == pin.address
                && addr.display_id.to_bech32m() == pin.display_id
                && hex::encode(addr.spend_pk) == pin.spend_pk,
            "FIP-101 role {role_name} public key / display_id mismatch"
        );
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

/// Builds a fresh Chain `4134` genesis `StateWriteBatch` from an audited KoalaBear `forts2:`
/// `FIP-101` ceremony manifest (`v0.7.0`).
pub fn vesting_genesis_from_koala_manifest(
    chain_id: u64,
    genesis_ms: u64,
    component: &[u8],
    expected_code_hash: [u8; 32],
    manifest_json: &str,
) -> Result<crate::StateWriteBatch> {
    use crate::vesting::{CAPS, CONFIG, RELEASED, TERM_MS};
    ensure!(
        chain_id == MAINNET_CHAIN_ID,
        "vesting genesis belongs to Fortitude production 4134"
    );
    ensure!(
        genesis_ms.checked_add(TERM_MS).is_some(),
        "invalid genesis time"
    );
    ensure!(
        component.starts_with(b"\0asm") && sha3_256(component) == expected_code_hash,
        "wrong genesis vesting component"
    );
    let recipients = verify_koala_treasury_manifest(manifest_json)?;
    let mut batch = crate::StateWriteBatch::default();
    batch.code.insert(expected_code_hash, component.to_vec());
    for (i, receiver) in recipients.iter().enumerate() {
        let address = vesting_contract_address(i as u8);
        let mut config = vec![i as u8];
        config.extend_from_slice(&genesis_ms.to_le_bytes());
        config.extend_from_slice(&receiver.spend_pk);
        config.extend_from_slice(&receiver.viewing_ek);
        ensure!(config.len() == 1225, "invalid treasury config length");
        batch.accounts.insert(
            address,
            crate::Account {
                balance: CAPS[i],
                code_hash: Some(expected_code_hash),
                ..Default::default()
            },
        );
        batch.storage.insert((address, CONFIG.to_vec()), Some(config));
        batch
            .storage
            .insert((address, RELEASED.to_vec()), Some(0u128.to_le_bytes().to_vec()));
    }
    Ok(batch)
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
/// Exact payload length for `FIP-103` sponsor budget funding:
/// `FORT103F (8B) || sponsor_id (32B) || max_fee_per_tx (u128 LE, 16B) || max_spend_per_epoch (u128 LE, 16B)`.
pub const FIP103_SPONSOR_FUND_PAYLOAD_LEN: usize = 8 + 32 + 16 + 16;

/// Deterministic Layer 1 `FIP-103` native Sponsor Registry precompile address.
/// Accepts STARK-proven shielded FORT deposits (`disclosed_value > 0`) to register or top up
/// non-extractable on-chain `SponsorBudget` entries with 1-for-1 `FIP-104` supply conservation.
pub fn fip103_sponsor_registry_address() -> fort_crypto::Address {
    fort_crypto::Address(sha3_256(b"fort:fip103:sponsor-registry:v1:"))
}

/// Returns `true` iff `addr` is the canonical Layer 1 `FIP-103` native Sponsor Registry precompile.
pub fn is_fip103_sponsor_registry(addr: &fort_crypto::Address) -> bool {
    *addr == fip103_sponsor_registry_address()
}

/// Parsed payload for funding/configuring an on-chain `FIP-103` `SponsorBudget`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedSponsorFundPayload {
    pub sponsor_id: [u8; 32],
    pub max_fee_per_tx: u128,
    pub max_spend_per_epoch: u128,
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
