//! Canonical public receiving addresses for wallet and custody integrations (`FIP-118` §4).
use crate::pq::{
    KemAlg, KemKeypair, ACTIVE_KEM_ALG, KEM_ALG_ML_KEM_1024, ML_KEM_1024_EK_LEN, ML_KEM_768_EK_LEN,
};
use crate::{sha3_256, Address, ShieldedPaymentAddress};
use anyhow::{ensure, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use subtle::ConstantTimeEq;

const FORTS2_CHECKSUM_DOMAIN: &[u8] = b"fort:forts2:v1:";
const FORTS3_CHECKSUM_DOMAIN: &[u8] = b"fort:forts3:v1:";

const FORTS1_RAW_LEN: usize = 32 + ML_KEM_768_EK_LEN; // 1216 bytes
const FORTS1_STR_LEN: usize = 7 + 1622; // "forts1:" + base64url(1216B) = 1629 chars
const FORTS2_RAW_LEN: usize = FORTS1_RAW_LEN + 4; // 1220 bytes
const FORTS2_STR_LEN: usize = 7 + 1627; // "forts2:" + base64url(1220B) = 1634 chars

/// Canonical FIP-118 `forts3:` raw public payload: `kem_alg(1 = 0x02) || spend_pk(32) || viewing_ek(1568) = 1601 bytes`.
pub const FORTS3_PUBLIC_LEN: usize = 1 + 32 + ML_KEM_1024_EK_LEN;
/// Canonical FIP-118 `forts3:` checksummed payload: `public(1601) || checksum(4) = 1605 bytes`.
pub const FORTS3_RAW_LEN: usize = FORTS3_PUBLIC_LEN + 4;
/// Canonical FIP-118 `forts3:` string length: `"forts3:"(7) + base64url_nopad(1605)(2140) = 2147 chars`.
pub const FORTS3_STR_LEN: usize = 7 + 2140;

fn forts2_checksum(public: &[u8]) -> [u8; 4] {
    let mut buf = Vec::with_capacity(FORTS2_CHECKSUM_DOMAIN.len() + public.len());
    buf.extend_from_slice(FORTS2_CHECKSUM_DOMAIN);
    buf.extend_from_slice(public);
    let h = sha3_256(&buf);
    [h[0], h[1], h[2], h[3]]
}

pub fn forts3_checksum(public: &[u8]) -> [u8; 4] {
    let mut buf = Vec::with_capacity(FORTS3_CHECKSUM_DOMAIN.len() + public.len());
    buf.extend_from_slice(FORTS3_CHECKSUM_DOMAIN);
    buf.extend_from_slice(public);
    let h = sha3_256(&buf);
    [h[0], h[1], h[2], h[3]]
}

impl ShieldedPaymentAddress {
    /// Returns the canonical public byte preimage hashed into `display_id`:
    /// - For `KemAlg::MlKem1024` (`forts3:`): `kem_alg(1 = 0x02) || spend_pk(32) || viewing_ek(1568)`.
    /// - For legacy `KemAlg::MlKem768` (`forts2:` / `forts1:`): `spend_pk(32) || viewing_ek(1184)`.
    pub fn canonical_public_payload(&self) -> Vec<u8> {
        match self.kem_alg {
            KemAlg::MlKem1024 => {
                let mut out = Vec::with_capacity(1 + 32 + self.viewing_ek.len());
                out.push(self.kem_alg.to_byte());
                out.extend_from_slice(&self.spend_pk);
                out.extend_from_slice(&self.viewing_ek);
                out
            }
            KemAlg::MlKem768 => {
                let mut out = Vec::with_capacity(32 + self.viewing_ek.len());
                out.extend_from_slice(&self.spend_pk);
                out.extend_from_slice(&self.viewing_ek);
                out
            }
        }
    }

    fn validate_viewing_and_display(&self) -> Result<()> {
        KemKeypair::validate_encapsulation_key(self.kem_alg, &self.viewing_ek)?;
        let public = self.canonical_public_payload();
        ensure!(
            Address::from_pubkey(&public) == self.display_id,
            "display ID mismatch"
        );
        Ok(())
    }

    /// Strictly validates that `spend_pk` is a canonical v0.5.1 KoalaBear 8×31-bit digest,
    /// `viewing_ek` is a valid FIPS 203 encapsulation key for `self.kem_alg`, and `display_id`
    /// commits to `(kem_alg, spend_pk, viewing_ek)` (`ZK-H01`, `FIP-118`).
    pub fn validate_public_keys(&self) -> Result<()> {
        self.validate_koala_spend_pk()?;
        self.validate_viewing_and_display()
    }

    /// Strictly validates that this address uses the active Protocol V16 KEM (`ML-KEM-1024`)
    /// per the `FIP-118` Single-KEM-Per-Epoch Anonymity-Set Rule.
    pub fn validate_active_v16_keys(&self) -> Result<()> {
        ensure!(
            self.kem_alg == ACTIVE_KEM_ALG,
            "FIP-118: active Protocol V16 requires {} (forts3:), got {}",
            ACTIVE_KEM_ALG.as_str(),
            self.kem_alg.as_str()
        );
        self.validate_public_keys()
    }

    /// Validates a legacy v0.4 Goldilocks (or KoalaBear) ML-KEM-768 payment address ONLY for reading
    /// archived historical Chain 4080 / draft FIP-101 records. Never use for sealing new V16 notes!
    pub fn validate_legacy_goldilocks_public_keys(&self) -> Result<()> {
        const GOLDILOCKS_MODULUS: u64 = 0xFFFF_FFFF_0000_0001;
        ensure!(
            self.kem_alg == KemAlg::MlKem768,
            "legacy Goldilocks address must use ML-KEM-768"
        );
        let valid_koala = fort_zk::koala::bytes32_to_koala_strict(&self.spend_pk).is_ok();
        let valid_legacy = self
            .spend_pk
            .chunks_exact(8)
            .all(|c| u64::from_le_bytes(c.try_into().unwrap()) < GOLDILOCKS_MODULUS);
        ensure!(valid_koala || valid_legacy, "noncanonical legacy spend key");
        self.validate_viewing_and_display()
    }

    /// Strictly checks that `spend_pk` is a non-zero canonical v0.5.1 KoalaBear 8×31-bit digest
    /// (`FIP-118` §4 Rule 4, `PQ-009`).
    pub fn validate_koala_spend_pk(&self) -> Result<()> {
        ensure!(
            self.spend_pk != [0u8; 32],
            "PQ-009: canonical KoalaBear spend_pk cannot be all-zero"
        );
        let _ = fort_zk::koala::bytes32_to_koala_strict(&self.spend_pk)
            .map_err(|_| anyhow::anyhow!("noncanonical v0.5.1 KoalaBear spend key"))?;
        Ok(())
    }

    /// Encodes as canonical FIP-118 `forts3:<base64url(0x02 || spend_pk || viewing_ek_1568 || sha3_256("fort:forts3:v1:" || public)[0..4])>`
    /// (2,147 characters, binding the KEM algorithm ID into display_id, checksum, and payload).
    pub fn to_forts3(&self) -> Result<String> {
        self.validate_active_v16_keys()?;
        let public = self.canonical_public_payload();
        ensure!(
            public.len() == FORTS3_PUBLIC_LEN,
            "unexpected forts3 public payload length"
        );
        let mut payload = Vec::with_capacity(FORTS3_RAW_LEN);
        payload.extend_from_slice(&public);
        let cksum = forts3_checksum(&public);
        payload.extend_from_slice(&cksum);
        Ok(format!("forts3:{}", URL_SAFE_NO_PAD.encode(payload)))
    }

    /// Strictly decodes canonical FIP-118 `forts3:...`, enforcing `kem_alg == 0x02` (`ML-KEM-1024`),
    /// canonical KoalaBear `spend_pk`, valid FIPS 203 ML-KEM-1024 EK, and exact 32-bit checksum.
    pub fn from_forts3(s: &str) -> Result<Self> {
        ensure!(
            s.len() == FORTS3_STR_LEN && s.starts_with("forts3:"),
            "invalid forts3 shielded address (expected 2147-char forts3:... ML-KEM-1024 address)"
        );
        let payload = URL_SAFE_NO_PAD.decode(&s[7..])?;
        ensure!(payload.len() == FORTS3_RAW_LEN, "invalid forts3 key lengths");
        let (public, cksum) = payload.split_at(FORTS3_PUBLIC_LEN);
        let expected = forts3_checksum(public);
        ensure!(
            bool::from(cksum.ct_eq(&expected)),
            "invalid forts3 checksum"
        );
        ensure!(
            public[0] == KEM_ALG_ML_KEM_1024,
            "unsupported forts3 KEM algorithm ID 0x{:02x} (expected 0x02 ML-KEM-1024)",
            public[0]
        );
        let result = Self {
            kem_alg: KemAlg::MlKem1024,
            display_id: Address::from_pubkey(public),
            spend_pk: public[1..33].try_into()?,
            viewing_ek: public[33..].to_vec(),
        };
        result.validate_active_v16_keys()?;
        ensure!(result.to_forts3()? == s, "non-canonical forts3 encoding");
        Ok(result)
    }

    /// Legacy Protocol V8–V15 `forts1:` encoder (ML-KEM-768 only).
    pub fn to_forts1(&self) -> Result<String> {
        ensure!(
            self.kem_alg == KemAlg::MlKem768,
            "forts1: only supports legacy ML-KEM-768; use to_forts3() for ML-KEM-1024"
        );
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

    /// Legacy Protocol V8–V15 `forts1:` decoder (ML-KEM-768 only; rejected on active V16 chains).
    pub fn from_forts1(s: &str) -> Result<Self> {
        ensure!(
            s.len() == FORTS1_STR_LEN && s.starts_with("forts1:"),
            "invalid shielded address"
        );
        let public = URL_SAFE_NO_PAD.decode(&s[7..])?;
        ensure!(public.len() == FORTS1_RAW_LEN, "invalid payment key lengths");
        let result = Self {
            kem_alg: KemAlg::MlKem768,
            display_id: Address::from_pubkey(&public),
            spend_pk: public[..32].try_into()?,
            viewing_ek: public[32..].to_vec(),
        };
        result.validate_public_keys()?;
        ensure!(result.to_forts1()? == s, "non-canonical forts1 encoding");
        Ok(result)
    }

    /// Decodes an archived historical Chain 4080 / draft FIP-101 `forts1:...` address allowing
    /// legacy Goldilocks `spend_pk`. Never seal funds to an address without `validate_active_v16_keys()`.
    pub fn from_forts1_legacy(s: &str) -> Result<Self> {
        ensure!(
            s.len() == FORTS1_STR_LEN && s.starts_with("forts1:"),
            "invalid shielded address"
        );
        let public = URL_SAFE_NO_PAD.decode(&s[7..])?;
        ensure!(public.len() == FORTS1_RAW_LEN, "invalid payment key lengths");
        let result = Self {
            kem_alg: KemAlg::MlKem768,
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

    /// Legacy Protocol V8–V15 `forts2:` encoder (ML-KEM-768 only).
    pub fn to_forts2(&self) -> Result<String> {
        ensure!(
            self.kem_alg == KemAlg::MlKem768,
            "forts2: only supports legacy ML-KEM-768; use to_forts3() for ML-KEM-1024"
        );
        self.validate_public_keys()?;
        let mut payload = Vec::with_capacity(FORTS2_RAW_LEN);
        payload.extend_from_slice(&self.spend_pk);
        payload.extend_from_slice(&self.viewing_ek);
        let cksum = forts2_checksum(&payload);
        payload.extend_from_slice(&cksum);
        Ok(format!("forts2:{}", URL_SAFE_NO_PAD.encode(payload)))
    }

    /// Legacy Protocol V8–V15 `forts2:` decoder (ML-KEM-768 only; rejected on active V16 chains).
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
            kem_alg: KemAlg::MlKem768,
            display_id: Address::from_pubkey(public),
            spend_pk: public[..32].try_into()?,
            viewing_ek: public[32..].to_vec(),
        };
        result.validate_public_keys()?;
        ensure!(result.to_forts2()? == s, "non-canonical forts2 encoding");
        Ok(result)
    }

    /// Strictly parses an active Protocol V16 shielded receiving address (`forts3:...`, `ML-KEM-1024`).
    ///
    /// Per `FIP-118` §4, legacy `forts2:` and `forts1:` (`ML-KEM-768`) prefixes are explicitly
    /// rejected so wallets and contracts cannot send funds to an undecryptable address on V16 chains.
    pub fn from_shielded_str(s: &str) -> Result<Self> {
        if s.starts_with("forts2:") || s.starts_with("forts1:") {
            anyhow::bail!(
                "FIP-118: legacy ML-KEM-768 address prefix ({}) is rejected on Protocol V16; use a canonical forts3: (ML-KEM-1024) address",
                &s[..7]
            );
        }
        Self::from_forts3(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fip118_forts3_roundtrip_kem_binding_and_legacy_rejection() {
        let w = crate::ShieldedWallet::from_master_seed(&[19; 32]).unwrap();
        let a = w.payment_address();
        assert_eq!(a.kem_alg, KemAlg::MlKem1024);
        assert_eq!(a.viewing_ek.len(), ML_KEM_1024_EK_LEN);

        let s3 = a.to_forts3().unwrap();
        assert_eq!(s3.len(), FORTS3_STR_LEN);
        assert!(s3.starts_with("forts3:"));
        assert_eq!(a, ShieldedPaymentAddress::from_forts3(&s3).unwrap());
        assert_eq!(a, ShieldedPaymentAddress::from_shielded_str(&s3).unwrap());
        assert!(ShieldedPaymentAddress::from_forts3(&format!("{s3}=")).is_err());
        assert!(ShieldedPaymentAddress::from_forts3(&a.display_id.to_bech32m()).is_err());

        // Single-char typo in forts3: checksummed address MUST be rejected
        let mut tampered = s3.clone().into_bytes();
        tampered[20] = if tampered[20] == b'A' { b'B' } else { b'A' };
        assert!(ShieldedPaymentAddress::from_forts3(std::str::from_utf8(&tampered).unwrap()).is_err());

        // Downgrading the embedded KEM ID byte (0x02 -> 0x01) even with a freshly recomputed
        // checksum MUST be rejected by from_forts3!
        let mut raw = URL_SAFE_NO_PAD.decode(&s3[7..]).unwrap();
        raw[0] = crate::KEM_ALG_ML_KEM_768;
        let bad_ck = forts3_checksum(&raw[..FORTS3_PUBLIC_LEN]);
        raw[FORTS3_PUBLIC_LEN..].copy_from_slice(&bad_ck);
        let bad_alg_s3 = format!("forts3:{}", URL_SAFE_NO_PAD.encode(&raw));
        assert!(ShieldedPaymentAddress::from_forts3(&bad_alg_s3).is_err());

        // PQ-009: all-zero spend_pk = [0u8; 32] with valid viewing_ek and valid checksum MUST be rejected!
        let mut zero_spk_raw = URL_SAFE_NO_PAD.decode(&s3[7..]).unwrap();
        zero_spk_raw[1..33].fill(0);
        let zero_ck = forts3_checksum(&zero_spk_raw[..FORTS3_PUBLIC_LEN]);
        zero_spk_raw[FORTS3_PUBLIC_LEN..].copy_from_slice(&zero_ck);
        let zero_spk_s3 = format!("forts3:{}", URL_SAFE_NO_PAD.encode(&zero_spk_raw));
        assert!(
            ShieldedPaymentAddress::from_forts3(&zero_spk_s3).is_err(),
            "PQ-009: from_forts3 must reject all-zero spend_pk"
        );
        let mut zero_addr = a.clone();
        zero_addr.spend_pk = [0u8; 32];
        zero_addr.display_id = Address::from_pubkey(&zero_addr.canonical_public_payload());
        assert!(
            zero_addr.validate_koala_spend_pk().is_err(),
            "PQ-009: validate_koala_spend_pk must reject all-zero spend_pk"
        );

        // Legacy forts2: / forts1: ML-KEM-768 wallet addresses MUST be rejected by from_shielded_str!
        let w_legacy = crate::ShieldedWallet::from_master_seed_with_kem(&[19; 32], KemAlg::MlKem768).unwrap();
        let a_legacy = w_legacy.payment_address();
        let s2 = a_legacy.to_forts2().unwrap();
        assert_eq!(s2.len(), 1634);
        assert_eq!(a_legacy, ShieldedPaymentAddress::from_forts2(&s2).unwrap());
        assert!(ShieldedPaymentAddress::from_shielded_str(&s2).is_err());
        let s1 = a_legacy.to_forts1().unwrap();
        assert!(ShieldedPaymentAddress::from_shielded_str(&s1).is_err());
    }

    #[test]
    fn vault_go_koala_forts2_legacy_cross_vector_parity() {
        // Legacy ML-KEM-768 cross-vector parity retained for historical Vault records.
        let w0 = crate::ShieldedWallet::from_master_seed_with_kem(&[0x11; 32], KemAlg::MlKem768).unwrap();
        let s2_0 = w0.payment_address().to_forts2().unwrap();
        assert_eq!(
            s2_0,
            "forts2:dA6sKtWpTxoUB8clONXDWWzNs2wKI7Rrwu33YH9lpQ279VQHWSqBNc3w4mQKSxs4WTBPBX98J5tPYz6xRl0RDCxuJp6eGYSDxHYNBoJWkxWzM27GkM0bBopzBIs2toWnWKYjdmzceWj1A8rMqHxQsI1UIRzSWbaHccaTEU56sQGzBLWG50QXcLQ0sm6ca6bwhpCWcn-AGrZH431JRJK5xz95FsEwISM8MaBzOq5sEX2wXCT0C5PyuwPTsMHwmzWZarOg5MFzQ77yiAyWKqUTAJXINnNuMiK7NzTY12YdqcMPJmc_lhjqbALZUray-SrVIxK_LFTRuRWZC5meeo3KOQCNdr84aqmoaYQV00GIQT_vhbL86LxulbYxLC-Hc5wF_AAook6mUwslATtgemLIx0MCSgDE9qKMZpVFtX7DIUCuGCT8bALaWiN7MUEfXGRiOVO_vJViSUUpgZ9ZWzlJZxNLWUc7eDU-lKZP1Rxd88d0KiapAlPjACi2CrMjrGZughEmyHts8pbg8WIK10rw9hTzC4aHTFg-hk1UmE3I0zW4sGIEQWgN6Qjjljyr92dwKABl0Vn2pFeQ0GZdx5WOsQ7BBpq_ZIftc8Ti1i6xNgswWj9CiRzA9YGmCU1u8ppn-Ejxaa_0c3L112zMCHC8Am0r93ne4AlzOq5G685LU2g68CmB232ZUGd4AbH_GxCtVAEjdF_P5QviOA-8FRClgFGW5kyx7Ma9ybprUpNoCIy0UazwOJpcoCAc5g5QIcFUmIsVx1E_5HeaXFmbKqUpsnJuNrXix2aPObUyWHTnRylG9DsElSzBVc9eqjWRUBAOuDs_9X9jUUaoe6oYEpx-GVSGolVr3IHSkjXtJn6my0rms5_Jxp2kuW6UFqD4igUSxppjU51qKXRPyMDkQpk1FSCdknBANUi00TQP2KXBywvT9xUlRKJ7cKSNiAA_WkJ9W0a00DXboBaKW8VXMolCBrw8CEuIAyxXRGkgRMjqWT5iijFh5Ae7CFLClEvQeRPg1hWWKQjsVVgRt3p-8Che9s_4sjQxp3CVKpWEK4G45ENvS65mcA4_3Kd2FSDZqxn1-WNC0oig5hc-41a2RX9qdkmMMGPIkBzndIEXoS-GtXznEo91eEi1xbuwiHqc_KwRRlDhdTduQpNCI75YxqRjwS7f989VKEeYcHfs2iXP6HZ7ka6qFWQ79WBvjGx5-ziBOFaQ5MAf1FtABJ48aJs3hXEd8UxOLADZpGJfNl87KG96C15DOavf5wsINFdqcRLkMzPi0aSNF58GyLAZ-pAQ2oWDhw_Sy0OdihsXKXAeEF8AqTPNMY6PUysCrKeA0Y8jG6XnXLm7LDFmamHUsAdJZ6HryiGIonuvws-0NVgyYLvmKZfYKqxx2rSy95LMgme_5X04_GSVzIoo24SsrE6hcwwu7Ka1Z3x6MhrdJJROskp_6Ya2yaoXMEugpY8pjDpuoSKv6g8FdDt5AgemK7b0IwKOWTdiOG0wt6f84kNEy3qlBV_KB5Rzh0FmoZD15GidmJt7m5gFaAgv17j8KLLP6DEZy35og4ffqKIXcC6dGy9AZz2SOxN4p50QvTSARCtyW_RcnlTw3XN6z3JgXkGZp-YlN0s"
        );
    }
}
