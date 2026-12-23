//! Canonical public receiving addresses for wallet and custody integrations.
use crate::{sha3_256, Address, ShieldedPaymentAddress};
use anyhow::{ensure, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ml_kem::{EncapsulationKey, MlKem768};
use subtle::ConstantTimeEq;

const FORTS2_CHECKSUM_DOMAIN: &[u8] = b"fort:forts2:v1:";
const FORTS1_RAW_LEN: usize = 32 + 1184; // 1216 bytes
const FORTS1_STR_LEN: usize = 7 + 1622; // "forts1:" + base64url(1216B) = 1629 chars
const FORTS2_RAW_LEN: usize = FORTS1_RAW_LEN + 4; // 1220 bytes
const FORTS2_STR_LEN: usize = 7 + 1627; // "forts2:" + base64url(1220B) = 1634 chars

fn forts2_checksum(public: &[u8]) -> [u8; 4] {
    let mut buf = Vec::with_capacity(FORTS2_CHECKSUM_DOMAIN.len() + public.len());
    buf.extend_from_slice(FORTS2_CHECKSUM_DOMAIN);
    buf.extend_from_slice(public);
    let h = sha3_256(&buf);
    [h[0], h[1], h[2], h[3]]
}

impl ShieldedPaymentAddress {
    fn validate_viewing_and_display(&self) -> Result<()> {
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

    /// Strictly validates that `spend_pk` is a canonical v0.5.1 KoalaBear 8×31-bit digest,
    /// `viewing_ek` is a valid ML-KEM-768 encapsulation key, and `display_id` matches both (`ZK-H01`).
    pub fn validate_public_keys(&self) -> Result<()> {
        self.validate_koala_spend_pk()?;
        self.validate_viewing_and_display()
    }

    /// Validates a legacy v0.4 Goldilocks (or KoalaBear) payment address ONLY for reading
    /// archived historical Chain 4080 / draft FIP-101 records. Never use for sealing new notes!
    pub fn validate_legacy_goldilocks_public_keys(&self) -> Result<()> {
        let valid_koala = fort_zk::koala::bytes32_to_koala_strict(&self.spend_pk).is_ok();
        let valid_legacy = fort_zk::bytes32_to_felts_strict(&self.spend_pk).is_ok();
        ensure!(valid_koala || valid_legacy, "noncanonical legacy spend key");
        self.validate_viewing_and_display()
    }

    /// Strictly checks that `spend_pk` is a canonical v0.5.1 KoalaBear 8×31-bit digest.
    pub fn validate_koala_spend_pk(&self) -> Result<()> {
        let _ = fort_zk::koala::bytes32_to_koala_strict(&self.spend_pk)
            .map_err(|_| anyhow::anyhow!("noncanonical v0.5.1 KoalaBear spend key"))?;
        Ok(())
    }

    /// Encodes as canonical `forts1:<base64url(spend_pk || viewing_ek)>` (strict KoalaBear `spend_pk`).
    pub fn to_forts1(&self) -> Result<String> {
        self.validate_public_keys()?;
        let public = [&self.spend_pk[..], self.viewing_ek.as_slice()].concat();
        Ok(format!("forts1:{}", URL_SAFE_NO_PAD.encode(public)))
    }

    /// Encodes an archived legacy Goldilocks payment address as `forts1:...`.
    pub fn to_forts1_legacy(&self) -> Result<String> {
        self.validate_legacy_goldilocks_public_keys()?;
        let public = [&self.spend_pk[..], self.viewing_ek.as_slice()].concat();
        Ok(format!("forts1:{}", URL_SAFE_NO_PAD.encode(public)))
    }

    /// Strictly decodes `forts1:...`, requiring canonical KoalaBear `spend_pk` (`ZK-H01`).
    pub fn from_forts1(s: &str) -> Result<Self> {
        ensure!(
            s.len() == FORTS1_STR_LEN && s.starts_with("forts1:"),
            "invalid shielded address"
        );
        let public = URL_SAFE_NO_PAD.decode(&s[7..])?;
        ensure!(public.len() == FORTS1_RAW_LEN, "invalid payment key lengths");
        let result = Self {
            display_id: Address::from_pubkey(&public),
            spend_pk: public[..32].try_into()?,
            viewing_ek: public[32..].to_vec(),
        };
        result.validate_public_keys()?;
        ensure!(result.to_forts1()? == s, "non-canonical forts1 encoding");
        Ok(result)
    }

    /// Decodes an archived historical Chain 4080 / draft FIP-101 `forts1:...` address allowing
    /// legacy Goldilocks `spend_pk`. Never seal funds to an address without `validate_koala_spend_pk()`.
    pub fn from_forts1_legacy(s: &str) -> Result<Self> {
        ensure!(
            s.len() == FORTS1_STR_LEN && s.starts_with("forts1:"),
            "invalid shielded address"
        );
        let public = URL_SAFE_NO_PAD.decode(&s[7..])?;
        ensure!(public.len() == FORTS1_RAW_LEN, "invalid payment key lengths");
        let result = Self {
            display_id: Address::from_pubkey(&public),
            spend_pk: public[..32].try_into()?,
            viewing_ek: public[32..].to_vec(),
        };
        result.validate_legacy_goldilocks_public_keys()?;
        ensure!(
            result.to_forts1_legacy()? == s,
            "non-canonical forts1 encoding"
        );
        Ok(result)
    }

    /// Encodes as checksummed `forts2:<base64url(public || sha3_256("fort:forts2:v1:" || public)[0..4])>`
    /// (detects single-character typos / truncation with 32-bit integrity protection, `ZK-M02`).
    pub fn to_forts2(&self) -> Result<String> {
        self.validate_public_keys()?;
        let mut payload = Vec::with_capacity(FORTS2_RAW_LEN);
        payload.extend_from_slice(&self.spend_pk);
        payload.extend_from_slice(&self.viewing_ek);
        let cksum = forts2_checksum(&payload);
        payload.extend_from_slice(&cksum);
        Ok(format!("forts2:{}", URL_SAFE_NO_PAD.encode(payload)))
    }

    /// Strictly decodes checksummed `forts2:...` requiring canonical KoalaBear `spend_pk` and valid checksum.
    pub fn from_forts2(s: &str) -> Result<Self> {
        ensure!(
            s.len() == FORTS2_STR_LEN && s.starts_with("forts2:"),
            "invalid forts2 shielded address"
        );
        let payload = URL_SAFE_NO_PAD.decode(&s[7..])?;
        ensure!(payload.len() == FORTS2_RAW_LEN, "invalid forts2 key lengths");
        let (public, cksum) = payload.split_at(FORTS1_RAW_LEN);
        let expected = forts2_checksum(public);
        ensure!(
            bool::from(cksum.ct_eq(&expected)),
            "invalid forts2 checksum"
        );
        let result = Self {
            display_id: Address::from_pubkey(public),
            spend_pk: public[..32].try_into()?,
            viewing_ek: public[32..].to_vec(),
        };
        result.validate_public_keys()?;
        ensure!(result.to_forts2()? == s, "non-canonical forts2 encoding");
        Ok(result)
    }

    /// Parses either checksummed `forts2:...` (preferred) or strict KoalaBear `forts1:...`.
    pub fn from_shielded_str(s: &str) -> Result<Self> {
        if s.starts_with("forts2:") {
            Self::from_forts2(s)
        } else {
            Self::from_forts1(s)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wallet_restore_matches_public_record() {
        let a = crate::ShieldedWallet::from_master_seed(&[19; 32])
            .unwrap()
            .payment_address();
        let s = a.to_forts1().unwrap();
        assert_eq!(s.len(), 1629);
        assert_eq!(a, ShieldedPaymentAddress::from_forts1(&s).unwrap());
        assert_eq!(a, ShieldedPaymentAddress::from_shielded_str(&s).unwrap());
        assert!(ShieldedPaymentAddress::from_forts1(&format!("{s}=")).is_err());
        assert!(ShieldedPaymentAddress::from_forts1(&a.display_id.to_bech32m()).is_err());

        // Checksummed forts2 roundtrip & typo detection
        let s2 = a.to_forts2().unwrap();
        assert_eq!(s2.len(), 1634);
        assert_eq!(a, ShieldedPaymentAddress::from_forts2(&s2).unwrap());
        assert_eq!(a, ShieldedPaymentAddress::from_shielded_str(&s2).unwrap());
        // Flip a character inside the base64url payload -> checksum mismatch!
        let mut tampered = s2.clone().into_bytes();
        tampered[20] = if tampered[20] == b'A' { b'B' } else { b'A' };
        assert!(ShieldedPaymentAddress::from_forts2(std::str::from_utf8(&tampered).unwrap()).is_err());

        // Legacy Goldilocks (non-KoalaBear) spend_pk MUST be rejected by strict validate_public_keys / from_forts1!
        let mut legacy = a.clone();
        // Valid Goldilocks (< 2^64 - 2^32 + 1) but invalid KoalaBear (MSB bit 31 set in lane 0 >= 0x7f000001)
        let mut legacy_spk = [0u8; 32];
        legacy_spk[0..4].copy_from_slice(&0x8000_0001u32.to_le_bytes());
        legacy.spend_pk = legacy_spk;
        let pub_bytes = [&legacy.spend_pk[..], legacy.viewing_ek.as_slice()].concat();
        legacy.display_id = Address::from_pubkey(&pub_bytes);
        assert!(legacy.validate_public_keys().is_err());
        assert!(legacy.to_forts1().is_err());
        assert!(legacy.to_forts2().is_err());
        let legacy_str = legacy.to_forts1_legacy().unwrap();
        assert!(ShieldedPaymentAddress::from_forts1(&legacy_str).is_err());
        assert_eq!(
            legacy,
            ShieldedPaymentAddress::from_forts1_legacy(&legacy_str).unwrap()
        );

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
}
