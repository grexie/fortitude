//! FIP-4337: Frozen `v1` WebAuthn PRF deterministic post-quantum wallet derivation.
//!
//! Matches `libfortitude/src/webauthn-prf.ts` and `specs/FIXTURES.json` (`fip4337_v1_vectors`)
//! bit-for-bit, expanding a 32-byte hardware Passkey PRF secret + `u32` LE account index via
//! domain-separated FIPS 202 `SHAKE256` XOF into:
//!   1. ML-DSA-65 identity keypair (`fort1...`)
//!   2. ML-KEM-768 viewing keypair (shielded note decryption)
//!   3. 32-byte KoalaBear shielded `spend_key`

use crate::pq::{shake256_xof, KemKeypair, PqKeypair, SigAlg};
use crate::privacy::ShieldedWallet;
use anyhow::{ensure, Result};
use zeroize::Zeroizing;

/// Frozen `v1` WebAuthn PRF evaluation salt (`prf.eval.first`).
pub const WEBAUTHN_PRF_SALT_V1: &[u8] = b"fortitude:webauthn:prf:v1";

const DERIV_IDENTITY_DOMAIN: &[u8] = b"fort:wallet:mldsa65:v1:";
const DERIV_VIEWING_DOMAIN: &[u8] = b"fort:wallet:mlkem768:v1:";
const DERIV_SPEND_DOMAIN: &[u8] = b"fort:wallet:spend:v1:";

fn expand_domain_subkey(domain: &[u8], prf_secret: &[u8; 32], account_index: u32, out_len: usize) -> Zeroizing<Vec<u8>> {
    let mut input = Zeroizing::new(Vec::with_capacity(domain.len() + 32 + 4));
    input.extend_from_slice(domain);
    input.extend_from_slice(prf_secret);
    input.extend_from_slice(&account_index.to_le_bytes());
    Zeroizing::new(shake256_xof(&input, out_len))
}

/// Deterministically derives a complete post-quantum `ShieldedWallet` from a 32-byte
/// WebAuthn PRF secret and `account_index` per `FIP-4337` (`v1`).
pub fn derive_webauthn_prf_v1_wallet(
    prf_secret: &[u8; 32],
    account_index: u32,
) -> Result<ShieldedWallet> {
    ensure!(
        prf_secret.iter().any(|&b| b != 0),
        "FIP-4337 WebAuthn PRF secret must not be all-zero"
    );
    let id_seed = expand_domain_subkey(DERIV_IDENTITY_DOMAIN, prf_secret, account_index, 32);
    let view_seed = expand_domain_subkey(DERIV_VIEWING_DOMAIN, prf_secret, account_index, 64);
    let spend_vec = expand_domain_subkey(DERIV_SPEND_DOMAIN, prf_secret, account_index, 32);

    let mut spend_key = [0u8; 32];
    spend_key.copy_from_slice(&spend_vec);

    let identity_key = PqKeypair::from_seed(SigAlg::MlDsa65, &id_seed)?;
    let viewing_key = KemKeypair::from_seed(&view_seed)?;
    Ok(ShieldedWallet {
        spend_key,
        viewing_key,
        identity_key,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fip4337_v1_matches_specs_fixtures_golden_vectors() {
        let secret = [0x5au8; 32];
        let w0 = derive_webauthn_prf_v1_wallet(&secret, 0).unwrap();
        let w1 = derive_webauthn_prf_v1_wallet(&secret, 1).unwrap();

        assert_eq!(
            w0.identity_key.address().to_bech32m(),
            "fort1tpswku9fxx297338ffwuh025pa4ee0yh5qkds9sc7lwt4rd4c3cq58w877"
        );
        assert_eq!(
            hex::encode(w0.identity_key.address().0),
            "5860eb70a931945f46274a5dcbbd540f6b9cbc97a02cd81618f7dcba8db5c470"
        );
        assert_eq!(
            w1.identity_key.address().to_bech32m(),
            "fort1hnqegpcj6gtee2rtmsvrr0eh4krzm7fm88k6fl0nld5tyk2rcfjsf8ezt5"
        );
        assert_eq!(
            hex::encode(w1.identity_key.address().0),
            "bcc1940712d2179ca86bdc1831bf37ad862df93b39eda4fdf3fb68b25943c265"
        );
        // Derived shielded payment address must be valid canonical KoalaBear forts2:
        let f2 = w0.payment_address().to_forts2().unwrap();
        assert!(f2.starts_with("forts2:") && f2.len() == 1634);
        assert_ne!(w0.spend_key, w1.spend_key);
        assert_ne!(
            w0.viewing_key.encapsulation_key,
            w1.viewing_key.encapsulation_key
        );

        // Zero secret must fail closed
        assert!(derive_webauthn_prf_v1_wallet(&[0u8; 32], 0).is_err());
    }
}
