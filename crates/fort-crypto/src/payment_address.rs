//! Canonical public receiving addresses for wallet and custody integrations.
use crate::{Address, ShieldedPaymentAddress};
use anyhow::{ensure, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ml_kem::{EncapsulationKey, MlKem768};

impl ShieldedPaymentAddress {
    /// Recompute the display identifier from both public keys. This is a
    /// format check. Key ownership requires a separate wallet restore test.
    pub fn validate_public_keys(&self) -> Result<()> {
        let valid_koala = fort_zk::koala::bytes32_to_koala_strict(&self.spend_pk).is_ok();
        let valid_legacy = fort_zk::bytes32_to_felts_strict(&self.spend_pk).is_ok();
        ensure!(valid_koala || valid_legacy, "noncanonical spend key");
        let ek = ml_kem::Key::<EncapsulationKey<MlKem768>>::try_from(self.viewing_ek.as_slice())
            .map_err(|_| anyhow::anyhow!("wrong viewing key length"))?;
        EncapsulationKey::<MlKem768>::new(&ek)
            .map_err(|_| anyhow::anyhow!("invalid viewing key"))?;
        let public = [&self.spend_pk[..], self.viewing_ek.as_slice()].concat();
        ensure!(
            Address::from_pubkey(&public) == self.display_id,
            "display ID mismatch"
        );
        Ok(())
    }

    /// Strictly checks that `spend_pk` is a canonical v0.5.0 KoalaBear 8×31-bit digest.
    pub fn validate_koala_spend_pk(&self) -> Result<()> {
        let _ = fort_zk::koala::bytes32_to_koala_strict(&self.spend_pk)
            .map_err(|_| anyhow::anyhow!("noncanonical v0.5.0 KoalaBear spend key"))?;
        Ok(())
    }

    pub fn to_forts1(&self) -> Result<String> {
        self.validate_public_keys()?;
        let public = [&self.spend_pk[..], self.viewing_ek.as_slice()].concat();
        Ok(format!("forts1:{}", URL_SAFE_NO_PAD.encode(public)))
    }

    pub fn from_forts1(s: &str) -> Result<Self> {
        ensure!(
            s.len() == 1629 && s.starts_with("forts1:"),
            "invalid shielded address"
        );
        let public = URL_SAFE_NO_PAD.decode(&s[7..])?;
        ensure!(public.len() == 1216, "invalid payment key lengths");
        let result = Self {
            display_id: Address::from_pubkey(&public),
            spend_pk: public[..32].try_into()?,
            viewing_ek: public[32..].to_vec(),
        };
        result.validate_public_keys()?;
        Ok(result)
    }
}

#[test]
fn wallet_restore_matches_public_record() {
    let a = crate::ShieldedWallet::from_master_seed(&[19; 32])
        .unwrap()
        .payment_address();
    let s = a.to_forts1().unwrap();
    assert_eq!(s.len(), 1629);
    assert_eq!(a, ShieldedPaymentAddress::from_forts1(&s).unwrap());
    assert!(ShieldedPaymentAddress::from_forts1(&format!("{s}=")).is_err());
    assert!(ShieldedPaymentAddress::from_forts1(&a.display_id.to_bech32m()).is_err());
    let mut bad = a.clone();
    bad.spend_pk = [255; 32];
    assert!(bad.to_forts1().is_err());
    bad = a.clone();
    bad.viewing_ek[0..3].fill(255);
    assert!(bad.to_forts1().is_err());
    bad = a;
    bad.display_id = Address::ZERO;
    assert!(bad.to_forts1().is_err());
}
