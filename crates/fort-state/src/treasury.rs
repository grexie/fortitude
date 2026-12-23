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
                "715998e8ebe624aaecad8b9b139284ec7d588246fc2d8f9ec6261ff68f550f52",
            ),
            Self::EcosystemGrants => (
                pins.ecosystem_grants,
                15_000_000,
                "acad103abde6a10e6875d808b9e59f701e2e0306d0ccfbd3ad4d544363fd36ac",
            ),
            Self::CommunityAdoption => (
                pins.community_adoption,
                10_000_000,
                "0a8012098db56f39ce362f207a81aaa5fb6315c4c098b386b8d994073c88fbdf",
            ),
            Self::SecurityResearch => (
                pins.security_research,
                5_000_000,
                "ea1fa26f0ccddecad2f9795cc7269459e11ad412e96f85c31d2f9c60e5b94647",
            ),
        };
        ensure!(pin.allocation_fort == cap, "wrong FIP-101 cap");
        ensure!(
            pin.address_sha3_256 == digest
                && hex::encode(sha3_256(pin.address.as_bytes())) == digest,
            "wrong FIP-101 recipient"
        );
        let address = ShieldedPaymentAddress::from_forts1_legacy(&pin.address)?;
        ensure!(
            address.to_forts1_legacy()? == pin.address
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
    fn vesting_genesis_fails_closed_on_legacy_goldilocks_pins() {
        // Archived draft manifest can still be inspected via recipient() (using legacy decoder)
        for role in [
            MainnetTreasury::GrexieTreasury,
            MainnetTreasury::EcosystemGrants,
            MainnetTreasury::CommunityAdoption,
            MainnetTreasury::SecurityResearch,
        ] {
            let addr = role.recipient().expect("archived draft pin resolves");
            // Draft pins carry legacy Goldilocks spend_pk and fail strict KoalaBear validation
            assert!(addr.validate_koala_spend_pk().is_err());
        }
        // Mainnet Chain 4134 genesis MUST fail closed until custody keys are re-derived on KoalaBear!
        let fake_wasm = b"\0asm\x01\x00\x00\x00";
        let hash = sha3_256(fake_wasm);
        let err = vesting_genesis(MAINNET_CHAIN_ID, 1_900_000_000_000, fake_wasm, hash)
            .expect_err("vesting_genesis must fail closed on legacy Goldilocks treasury pins");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("KoalaBear") && msg.contains("Goldilocks"),
            "unexpected error: {msg}"
        );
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
