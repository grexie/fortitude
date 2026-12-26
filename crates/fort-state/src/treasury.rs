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

        // Wrong chain ID must fail closed
        assert!(vesting_genesis(4314, 1_900_000_000_000, fake_wasm, hash).is_err());
    }
}

pub const MAINNET_CHAIN_ID: u64 = 4134;

/// Mainnet draft only. Produce a fresh genesis batch, never a startup migration.
/// The caller checks this component against the approved genesis code digest.
/// Normal transaction dispatch cannot initialize or reconfigure a treasury.
pub fn vesting_genesis(
    chain_id: u64,
    genesis_ms: u64,
    component: &[u8],
    expected_code_hash: [u8; 32],
) -> Result<crate::StateWriteBatch> {
    use crate::vesting::{CAPS, CONFIG, RELEASED, TERM_MS};
    use MainnetTreasury::*;
    ensure!(chain_id == MAINNET_CHAIN_ID, "vesting genesis belongs to Fortitude production 4134");
    ensure!(genesis_ms.checked_add(TERM_MS).is_some(), "invalid genesis time");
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

pub fn vesting_contract_address(index: u8) -> fort_crypto::Address {
    fort_crypto::Address(sha3_256(&[b"fort:4134:fip101:vesting:v1:".as_slice(), &[index]].concat()))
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
