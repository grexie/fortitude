//! Public recipients for the FIP-101 mainnet draft. No issuance or testnet state changes.
use anyhow::{ensure, Result};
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
        let address = ShieldedPaymentAddress::from_forts1(&pin.address)?;
        ensure!(
            address.to_forts1()? == pin.address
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
}
