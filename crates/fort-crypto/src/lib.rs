//! Post-quantum cryptography, Bech32m `fort1...` addresses, and privacy-preserving
//! unlinkable shielded note primitives for Fortitude (`FORT`).

pub mod address;
pub mod fuel;
pub mod pq;
pub mod privacy;
mod payment_address;

pub use fort_zk::{
    compute_storage_seal_sample, digest32_to_u32_limbs, prove_storage_seal_stark,
    storage_seal_proof_options, verify_storage_seal_stark, StorageSealAir,
    StorageSealPublicInputs, StorageSealSampleOpening, StorageSealSampleWitness,
    MAX_SEAL_INDEX_DRAWS, MAX_STORAGE_SEAL_PROOF_BYTES, STORAGE_SEAL_SAMPLES,
};

pub use address::{Address, FORT_ADDRESS_HRP};
pub use fuel::PqFuelSchedule;
pub use pq::{
    batch_verify, blake3_hash, random_bytes, sha3_256, shake256_xof, verify_signature,
    BatchVerifyItem, ExpandedKemDecapsulator, KemKeypair, PqKeypair, SigAlg, FORT_SIG_CONTEXT,
};
pub use privacy::{
    compute_note_commitment, compute_value_commitment, derive_spend_pk, hash_encrypted_notes,
    EncryptedNote, NoteMerklePath, NoteScanner, ShieldedNote, ShieldedPaymentAddress,
    ShieldedProof, ShieldedProofVerifier, ShieldedPublicInputs, ShieldedWallet, SpendWitness,
    StarkShieldedEngine, CANONICAL_MIN_OUTPUTS, CANONICAL_SHIELDED_INPUTS,
    FIXED_NOTE_PLAINTEXT_LEN, NATIVE_FORT_ASSET_ID, SHIELDED_STARK_PROOF_VERSION,
};

/// Computes the canonical FIP-4 4-byte method selector: `SHA3-256(UTF8(signature))[0..4]`.
pub fn fip4_selector(signature: &str) -> [u8; 4] {
    let digest = sha3_256(signature.as_bytes());
    [digest[0], digest[1], digest[2], digest[3]]
}

/// Computes the canonical FRC-165 4-byte interface ID (bitwise XOR of all member FIP-4 selectors).
pub fn frc165_interface_id(signatures: &[&str]) -> [u8; 4] {
    let mut id = [0u8; 4];
    for sig in signatures {
        let sel = fip4_selector(sig);
        for i in 0..4 {
            id[i] ^= sel[i];
        }
    }
    id
}

/// Derives the contract-scoped 32-byte `caller_tag` passed to `solid:chain-ctx::caller_tag()`
/// for a public ML-DSA-65 account calling `contract_addr`.
pub fn derive_public_caller_tag(sender: &Address, contract: &Address) -> [u8; 32] {
    let mut buf = Vec::with_capacity(84);
    buf.extend_from_slice(b"fort:pub-calltag:v1:");
    buf.extend_from_slice(sender.as_bytes());
    buf.extend_from_slice(contract.as_bytes());
    sha3_256(&buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ml_dsa_65_87_and_slh_dsa_roundtrip_and_batch_verify() {
        let kp65 = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let kp87 = PqKeypair::generate(SigAlg::MlDsa87).unwrap();
        let kpslh = PqKeypair::generate(SigAlg::SlhDsaShake128f).unwrap();

        let msg = b"fortitude post-quantum block";
        let sig65 = kp65.sign(msg).unwrap();
        let sig87 = kp87.sign(msg).unwrap();
        let sigslh = kpslh.sign(msg).unwrap();

        let results = batch_verify(&[
            BatchVerifyItem {
                alg: SigAlg::MlDsa65,
                pubkey: &kp65.pubkey,
                msg,
                sig: &sig65,
            },
            BatchVerifyItem {
                alg: SigAlg::MlDsa87,
                pubkey: &kp87.pubkey,
                msg,
                sig: &sig87,
            },
            BatchVerifyItem {
                alg: SigAlg::SlhDsaShake128f,
                pubkey: &kpslh.pubkey,
                msg,
                sig: &sigslh,
            },
            BatchVerifyItem {
                alg: SigAlg::MlDsa65,
                pubkey: &kp65.pubkey,
                msg: b"tampered",
                sig: &sig65,
            },
        ]);
        assert_eq!(results, vec![true, true, true, false]);

        // Bech32m fort1... address roundtrip.
        let addr = kp65.address();
        let encoded = addr.to_bech32m();
        assert!(encoded.starts_with("fort1"));
        assert_eq!(Address::from_bech32m(&encoded).unwrap(), addr);
    }

    #[test]
    fn ml_kem_768_and_unlinkable_encrypted_notes() {
        let alice = ShieldedWallet::generate().unwrap();
        let bob = ShieldedWallet::generate().unwrap();

        // Two payments to the SAME recipient (Bob) must produce completely unlinkable ciphertexts,
        // ephemeral tags, stealth owner hashes, and commitments — with identical byte sizes!
        let (note1, enc1) =
            EncryptedNote::seal(&bob.payment_address(), 1_000, NATIVE_FORT_ASSET_ID, b"hi").unwrap();
        let (note2, enc2) = EncryptedNote::seal(
            &bob.payment_address(),
            1_000,
            NATIVE_FORT_ASSET_ID,
            b"hi",
        )
        .unwrap();
        let (note_alice, enc_alice) = EncryptedNote::seal(
            &alice.payment_address(),
            5_000_000,
            NATIVE_FORT_ASSET_ID,
            b"a much longer private memo payload that must pad uniformly",
        )
        .unwrap();

        assert_ne!(note1.stealth_pk_hash, note2.stealth_pk_hash);
        assert_ne!(note1.commitment(), note2.commitment());
        assert_ne!(enc1.kem_ciphertext, enc2.kem_ciphertext);
        assert_ne!(enc1.ciphertext, enc2.ciphertext);
        // Fixed uniform sizes prevent correlation by payload length!
        assert_eq!(enc1.ciphertext.len(), enc_alice.ciphertext.len());
        assert_eq!(enc1.kem_ciphertext.len(), enc_alice.kem_ciphertext.len());

        // Only Bob can open Bob's notes; Alice cannot!
        assert_eq!(bob.try_open_note(&note1.commitment(), &enc1), Some(note1.clone()));
        assert_eq!(bob.try_open_note(&note2.commitment(), &enc2), Some(note2.clone()));
        assert_eq!(alice.try_open_note(&note1.commitment(), &enc1), None);
        assert_eq!(
            alice.try_open_note(&note_alice.commitment(), &enc_alice),
            Some(note_alice)
        );
    }

    #[test]
    fn anonymous_caller_tags_are_unlinkable_across_contracts() {
        let user = ShieldedWallet::generate().unwrap();
        let contract_a = Address([0xAA; 32]);
        let contract_b = Address([0xBB; 32]);

        // Scoped pseudonyms differ across contracts and never equal the user's address.
        let tag_a = user.derive_caller_tag(&contract_a, None);
        let tag_b = user.derive_caller_tag(&contract_b, None);
        assert_ne!(tag_a, tag_b);
        assert_ne!(&tag_a, user.payment_address().display_id.as_bytes());
        assert_ne!(&tag_a, user.identity_key.address().as_bytes());

        // Ephemeral tags differ even on repeated calls to the same contract!
        let salt1 = random_bytes::<32>().unwrap();
        let salt2 = random_bytes::<32>().unwrap();
        assert_ne!(
            user.derive_caller_tag(&contract_a, Some(salt1)),
            user.derive_caller_tag(&contract_a, Some(salt2))
        );
    }
}
