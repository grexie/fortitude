//! Post-quantum cryptography, Bech32m `fort1...` addresses, and privacy-preserving
//! unlinkable shielded note primitives for Fortitude (`FORT`).

pub mod address;
pub mod fuel;
pub mod hex_serde;
pub mod pq;
pub mod privacy;
pub mod signer;
pub mod webauthn_prf;
mod payment_address;

pub use fort_zk::koala::{
    caller_tag_auth_l2_program, compile_l2_program, compiled_caller_tag_auth_circuit,
    compute_koala_storage_merkle_root, compute_koala_storage_seal_sample,
    custody_transform_verifier_id, decode_custody_transform_proof, decode_koala_storage_seal_proof,
    decode_l2_descriptor, decode_l2_proof, decode_l2_statement_envelope,
    derive_custody_transform_public, detect_cpu_simd, encode_custody_transform_proof,
    encode_koala_storage_seal_proof, encode_l2_descriptor, encode_l2_proof,
    encode_l2_statement_envelope, hash_bytes_to_koala_bytes32,
    koala_compute_custody_note_commitment, koala_digest_to_bytes32,
    koala_empty_note_tree_root_bytes, koala_empty_subtree_hashes, koala_leaf_verifier_id,
    koala_merkle_hash_bytes32_strict, koala_storage_seal_verifier_id, l2_descriptor_verifier_id,
    l2_proof_weight, peek_l2_proof_weight, prove_custody_transform, prove_fip114_l2,
    prove_koala_caller_tag_auth, prove_koala_storage_seal,
    try_koala_compute_custody_note_commitment_bytes, validate_custody_transform_witness,
    verify_custody_transform, verify_fip114_l2_cold, verify_host_stark, verify_host_stark_with_l2,
    verify_koala_caller_tag_auth, verify_koala_storage_merkle_proof, verify_koala_storage_seal,
    verify_koala_storage_seal_openings, CompiledL2Circuit, CpuSimdInfo, CustodyNoteWitness,
    CustodyTransformAir, CustodyTransformPublic, CustodyTransformWitness, CustodyUserOutputWitness,
    DigestSrc, FieldAluOp, Fip114L2Descriptor, Fip114L2Witness, Fip114Op, Fip114Program,
    KoalaPublic, KoalaStorageMerkleProof, KoalaStorageSealAir, KoalaStorageSealPublicInputs,
    KoalaStorageSealSampleOpening, KoalaStorageSealSampleWitness, CALLER_TAG_AUTH_PROGRAM_NAME,
    CUSTODY_PROOF_MAGIC, CUSTODY_PUB_N, DOM_CUSTODY_NOTE, DOM_FRC2634_CONSUME_NF, DOM_FRC2634_NF,
    DOM_FRC2634_PERMIT, DOM_FRC2634_SPEND, DOM_FRC2634_SPENDER, DOM_FRC3455_ENTRY,
    DOM_FRC3455_MINT_NF, DOM_FRC3455_NF, DOM_FRC34_CTX, DOM_FRC34_ENTRY, DOM_FRC34_KV,
    DOM_FRC34_KV_INIT, DOM_FRC34_MAP, DOM_FRC34_MINT_NF, DOM_FRC34_NF, DOM_FRC34_OWNER,
    DOM_FRC4634_CLAIM, DOM_FRC4634_CLAIM_NF, DOM_FRC4634_DEPOSIT_NF, DOM_FRC4634_NF,
    DOM_FRC4634_SHARE, DOM_FRC4634_YIELD_NF, DOM_FRC734_NF, DOM_FRC734_NFT, DOM_SEAL_COLUMN,
    DOM_SEAL_ENCODE, DOM_SEAL_LABEL, DOM_SPEND_PK, KOALABEAR_MODULUS, KOALA_SEAL_PROOF_MAGIC,
    KOALA_SEAL_SAMPLES, KOALA_TREE_DEPTH, L2_DESCRIPTOR_BYTES, L2_DESC_MAGIC, L2_PROOF_MAGIC,
    L2_STMT_MAGIC, MAX_CUSTODY_TRANSFORM_PROOF_BYTES, MAX_KOALA_STORAGE_MERKLE_DEPTH,
    MAX_KOALA_STORAGE_SEAL_PROOF_BYTES, MAX_L2_LOG_ROWS, MAX_L2_PROOF_BYTES, MAX_L2_PUBLIC_BLOCKS,
    MIN_L2_LOG_ROWS,
};
#[cfg(not(target_arch = "wasm32"))]
pub use fort_zk::koala::{
    aggregate_koala_batch, canonical_koala_descriptor, compute_batch_statements_root,
    decode_host_stark_seal_public_inputs,
    decode_koala_descriptor, descriptor_verifier_id, encode_host_stark_seal_public_inputs,
    verify_koala_batch_seal, BatchTreeShape, KoalaBatchSeal, STMT_WIRE_MAGIC,
};
pub use fort_zk::{
    compute_storage_merkle_root, compute_storage_seal_sample, digest32_to_u32_limbs,
    prove_storage_seal_stark, storage_seal_proof_options, verify_storage_merkle_proof,
    verify_storage_seal_openings, verify_storage_seal_stark, StorageSealAir,
    StorageSealMerkleProof, StorageSealPublicInputs, StorageSealSampleOpening,
    StorageSealSampleWitness, MAX_SEAL_INDEX_DRAWS, MAX_STORAGE_MERKLE_DEPTH,
    MAX_STORAGE_SEAL_PROOF_BYTES, STORAGE_SEAL_SAMPLES,
};

pub use address::{Address, FORT_ADDRESS_HRP};
pub use signer::{LocalKeypairSigner, ValidatorSigner};
pub use fuel::PqFuelSchedule;
pub use webauthn_prf::{derive_webauthn_prf_v1_wallet, WEBAUTHN_PRF_SALT_V1};
pub use pq::{
    batch_verify, blake3_hash, random_bytes, sha3_256, shake256_xof, verify_signature,
    BatchVerifyItem, ExpandedKemDecapsulator, KemKeypair, PqKeypair, SigAlg, FORT_SIG_CONTEXT,
};
pub use privacy::{
    compute_note_commitment, compute_value_commitment, derive_spend_pk, derive_stealth_pk_hash, hash_encrypted_notes,
    EncryptedNote, NoteMerklePath, NoteScanner, ShieldedNote, ShieldedPaymentAddress,
    ShieldedProof, ShieldedProofVerifier, ShieldedPublicInputs, ShieldedWallet, SpendWitness,
    StarkShieldedEngine, CANONICAL_MIN_OUTPUTS, CANONICAL_SHIELDED_INPUTS,
    FIXED_NOTE_PLAINTEXT_LEN, NATIVE_FORT_ASSET_ID, SHIELDED_CALLER_TAG_PROOF_VERSION,
    SHIELDED_STARK_PROOF_VERSION,
};

/// Canonical FIP-1967 reserved proxy storage slot keys (NIST FIPS 202 `SHA3-256`,
/// intentionally distinct from Ethereum EIP-1967's pre-standard `Keccak-256` slots).
pub const FIP1967_IMPLEMENTATION_SLOT: [u8; 32] = [
    0xfe, 0x7c, 0x99, 0xbe, 0x73, 0x14, 0x11, 0xeb, 0x58, 0xa6, 0x5c, 0x94, 0x7e, 0xa8, 0x65, 0x09,
    0x0a, 0x5e, 0x34, 0xb1, 0xe3, 0xd6, 0x95, 0x9f, 0x7e, 0x5d, 0x84, 0xb8, 0xed, 0xf0, 0x35, 0x19,
];
pub const FIP1967_ADMIN_SLOT: [u8; 32] = [
    0x70, 0x20, 0x1c, 0x2c, 0x8c, 0x39, 0xf0, 0xb5, 0xac, 0x9f, 0x79, 0x0a, 0x5c, 0x9e, 0xed, 0x00,
    0x7b, 0x20, 0xc9, 0x97, 0x49, 0x66, 0x1e, 0xb6, 0xbc, 0x3a, 0xb4, 0xa3, 0x40, 0x1a, 0xf2, 0xa2,
];
pub const FIP1967_TIMELOCK_SLOT: [u8; 32] = [
    0x6e, 0x6f, 0xcb, 0xd3, 0xe9, 0x08, 0xea, 0xb4, 0xf3, 0xe2, 0xe6, 0x5f, 0x65, 0xf4, 0x48, 0x3e,
    0x77, 0xeb, 0x55, 0x30, 0x43, 0x5d, 0x2b, 0x14, 0x19, 0x04, 0x78, 0xd6, 0x4d, 0xe5, 0x89, 0x5d,
];
pub const FIP1967_FROZEN_SLOT: [u8; 32] = [
    0xec, 0xe5, 0x57, 0xf6, 0x64, 0x1d, 0x26, 0xd6, 0x7f, 0xc1, 0x88, 0x91, 0xf4, 0x77, 0xdb, 0x65,
    0x3f, 0xcc, 0x31, 0x06, 0x2a, 0xf7, 0x43, 0xd0, 0xad, 0x08, 0x70, 0x58, 0xce, 0xca, 0x3b, 0xd8,
];

/// Canonical reserved 4-byte constructor / `init` opcode selector (`0x00000000`, never SHA3-hashed).
/// Enables universal host-level creator/copier enforcement on `init` across all contracts (`Protocol V12`).
pub const INIT_SELECTOR: [u8; 4] = [0x00, 0x00, 0x00, 0x00];

/// Computes the canonical FIP-4 4-byte method selector:
/// - Special-cased constructor opcode `0x00000000` for `init` / `init(...)` (never SHA3-hashed).
/// - `SHA3-256(UTF8(signature))[0..4]` for all other methods.
pub fn fip4_selector(signature: &str) -> [u8; 4] {
    if signature == "init" || signature.starts_with("init(") {
        return INIT_SELECTOR;
    }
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

    #[test]
    fn audit_bech32m_strict_encrypted_note_and_fuel_schedule() {
        // 1. Strict Bech32m address decoding rejects Bech32 v0, uppercase, and wrong HRP
        let addr = Address([0xAB; 32]);
        let canon = addr.to_bech32m();
        assert_eq!(Address::from_bech32m(&canon).unwrap(), addr);
        assert!(Address::from_bech32m(&canon.to_ascii_uppercase()).is_err());
        let hrp = bech32::Hrp::parse_unchecked(FORT_ADDRESS_HRP);
        let legacy_bech32_v0 = bech32::encode::<bech32::Bech32>(hrp, addr.as_bytes()).unwrap();
        assert!(Address::from_bech32m(&legacy_bech32_v0).is_err());
        let wrong_hrp = bech32::encode::<bech32::Bech32m>(
            bech32::Hrp::parse_unchecked("bc"),
            addr.as_bytes(),
        )
        .unwrap();
        assert!(Address::from_bech32m(&wrong_hrp).is_err());

        // 2. EncryptedNote::seal & seal_deterministic reject non-KoalaBear spend_pk and memo > 64 bytes
        let bob = ShieldedWallet::generate().unwrap();
        let bob_addr = bob.payment_address();
        assert!(EncryptedNote::seal(&bob_addr, 100, NATIVE_FORT_ASSET_ID, &[0x41; 64]).is_ok());
        assert!(EncryptedNote::seal(&bob_addr, 100, NATIVE_FORT_ASSET_ID, &[0x41; 65]).is_err());
        assert!(EncryptedNote::seal_deterministic(
            &bob_addr,
            100,
            NATIVE_FORT_ASSET_ID,
            &[0x41; 65],
            &[0x11; 32],
            [0x22; 32]
        )
        .is_err());

        let mut non_koala = bob_addr.clone();
        non_koala.spend_pk[0..4].copy_from_slice(&fort_zk::koala::KOALABEAR_MODULUS.to_le_bytes());
        assert!(EncryptedNote::seal(&non_koala, 100, NATIVE_FORT_ASSET_ID, b"hi").is_err());
        assert!(EncryptedNote::seal_deterministic(
            &non_koala,
            100,
            NATIVE_FORT_ASSET_ID,
            b"hi",
            &[0x11; 32],
            [0x22; 32]
        )
        .is_err());

        // 3. Single-note hash is domain-separated from list hash
        let (_, enc) =
            EncryptedNote::seal(&bob_addr, 100, NATIVE_FORT_ASSET_ID, b"domain-sep").unwrap();
        assert_ne!(enc.canonical_hash(), hash_encrypted_notes(&[enc.clone()]));

        // 4. StarkShieldedEngine::prove rejects inactive spend with non-zero note.value
        let (mut dummy, nf1) = bob.dummy_spend().unwrap();
        dummy.note.value = 1; // invalid for active == false!
        let (real_note, _) =
            EncryptedNote::seal(&bob_addr, 100, NATIVE_FORT_ASSET_ID, b"in0").unwrap();
        let nf0 = bob.nullifier_for(&real_note);
        let (out0, enc0) =
            EncryptedNote::seal(&bob_addr, 90, NATIVE_FORT_ASSET_ID, b"out0").unwrap();
        let (out1, enc1) = EncryptedNote::seal_decoy().unwrap();
        let zero_path = NoteMerklePath {
            leaf_index: 0,
            siblings: vec![(true, [0u8; 32]); fort_zk::koala::KOALA_TREE_DEPTH],
        };
        let pub_in = ShieldedPublicInputs {
            chain_id: 4314,
            genesis_hash: [0u8; 32],
            anchor_root: zero_path.compute_root(&real_note.commitment()),
            nullifiers: vec![nf0, nf1],
            output_commitments: vec![out0.commitment(), out1.commitment()],
            encrypted_notes_hash: hash_encrypted_notes(&[enc0, enc1]),
            attached_value_commitment: compute_value_commitment(0, &[0x33; 32]),
            disclosed_value: None,
            has_mode_b_deposit: false,
            fee: 10,
            gas_limit: 0,
            gas_price: 0,
            access_list_hash: [0u8; 32],
            caller_tag: bob.derive_caller_tag(&Address::ZERO, None),
            target_contract: Address::ZERO,
            deploy_salt: None,
            payload_hash: [0u8; 32],
        };
        assert!(StarkShieldedEngine::prove(
            &bob,
            &[SpendWitness::real(real_note, zero_path), dummy],
            &[out0, out1],
            0,
            &[0x33; 32],
            None,
            &pub_in,
        )
        .is_err());

        // 5. Fuel schedule recalibration and overflow-safe div_ceil on usize::MAX
        let fuel = PqFuelSchedule::default();
        assert_eq!(fuel.shielded_proof_verify, 75_000);
        assert_eq!(fuel.verify_stark_base, 65_000);
        assert!(fuel.sha3_256_cost(usize::MAX) >= fuel.sha3_256_base);
        assert!(fuel.blake3_cost(usize::MAX) >= fuel.blake3_base);
        assert!(fuel.verify_stark_cost(usize::MAX) >= fuel.verify_stark_base);
    }
}
