//! Fortitude (`FORT`) v0.5.4 Post-Quantum FRI ZK-STARK Shielded Prover, `FIP-114` Level 2 Engine, Recursive Aggregator & Verifier.
//!
//! - **Primary Stack (`koala`):** Native 31-bit KoalaBear (`p = 2^31 - 2^24 + 1`) +
//!   `Poseidon2-16` unified payment & contract invocation AIR (`FortV05KoalaAir`), `FIP-114` Level 2
//!   programmable circuit AIR (`Fip114L2Air`), ZK-blinded wallet leaves (`HidingFriPcs` +
//!   `MerkleTreeHidingMmcs`), 4-level Plonky3 recursive aggregation into compact `BLAKE3-256` outer
//!   batch seals, and `FIP-114` Level 1/2 host STARK verification.
//! - **Legacy Modules (`air`, `hash`, `prover`, `storage_seal`):** Retained for `FIP-106` `PoRep`
//!   `StorageSealAir` and legacy Goldilocks `v0.4.x` address compatibility.

#[cfg(feature = "legacy-winterfell")]
pub mod air;
#[cfg(feature = "legacy-winterfell")]
pub mod hash;
pub mod koala;
#[cfg(feature = "legacy-winterfell")]
pub mod prover;
#[cfg(feature = "legacy-winterfell")]
pub mod storage_seal;
pub mod wasm_api;

#[cfg(feature = "legacy-winterfell")]
pub use air::{ShieldedStarkPublicInputs, ShieldedTxAir, TRACE_LEN, TRACE_WIDTH};
#[cfg(feature = "legacy-winterfell")]
#[allow(deprecated)]
pub use storage_seal::{
    compute_storage_merkle_root, compute_storage_seal_sample, digest32_to_u32_limbs,
    prove_storage_seal_stark, storage_seal_proof_options, verify_storage_merkle_proof,
    verify_storage_seal_openings, verify_storage_seal_stark, StorageSealAir,
    StorageSealMerkleProof, StorageSealPublicInputs, StorageSealSampleOpening,
    StorageSealSampleWitness, CAP_SEAL_COLUMN, CAP_SEAL_ENCODE, CAP_SEAL_LABEL,
    MAX_SEAL_INDEX_DRAWS, MAX_STORAGE_MERKLE_DEPTH, MAX_STORAGE_SEAL_PROOF_BYTES,
    STORAGE_SEAL_SAMPLES,
};
/// Depth of the global shielded note commitment Merkle tree (`2^20 = 1,048,576` notes).
/// Exported unconditionally so `fort-state` does not depend on the deprecated `legacy-winterfell` feature.
pub const SHIELDED_TREE_DEPTH: usize = 20;

#[cfg(feature = "legacy-winterfell")]
pub use hash::{
    asset_id_to_felts, bytes32_to_felts_hashed, bytes32_to_felts_strict,
    compute_note_commitment_bytes, compute_note_commitment_felts, compute_nullifier_bytes,
    compute_nullifier_felts, compute_value_commitment_bytes, compute_value_commitment_felts,
    derive_caller_tag_bytes, derive_caller_tag_felts, derive_spend_pk_bytes, derive_spend_pk_felts,
    derive_stealth_pk_hash_bytes, derive_stealth_pk_hash_felts, derive_stealth_tweak_felts,
    empty_note_tree_root_bytes, empty_subtree_hashes, felts_to_bytes32, hash_bytes_to_felts,
    limbs_to_u128, merkle_hash_bytes32, merkle_hash_felts, rp_hash_8, tag_salt_to_felts,
    target_contract_to_felts, u128_to_limbs, Felt4, GOLDILOCKS_MODULUS,
};
#[cfg(feature = "legacy-winterfell")]
#[allow(deprecated)]
pub use prover::{
    build_shielded_trace, compute_merkle_root_felts, default_proof_options,
    derive_expected_public_outputs, prove_shielded_stark, verify_shielded_stark,
    OutputNoteWitness, ShieldedStarkWitness, SpendInputWitness, MIN_CONJECTURED_SECURITY_BITS,
};
pub use wasm_api::{exec_hash_op_json, exec_prove_json, WasmHashOp, WasmProveRequest};

#[cfg(all(test, feature = "legacy-winterfell"))]
#[allow(deprecated)]
mod tests {
    use super::*;
    use winterfell::math::fields::f64::BaseElement;
    use winterfell::math::FieldElement;

    fn make_valid_fixture(
        in0_val: u128,
        in1_active: bool,
        in1_val: u128,
        out0_val: u128,
        out1_val: u128,
        fee: u128,
        attached: u128,
        disclosed: Option<u128>,
    ) -> (ShieldedStarkWitness, ShieldedStarkPublicInputs) {
        let asset_id = [BaseElement::ZERO; 4];
        let zeros = empty_subtree_hashes();

        let sk0 = bytes32_to_felts_hashed(&[0x11; 32]);
        let sk1 = bytes32_to_felts_hashed(&[0x22; 32]);
        let (_, spk0) = derive_spend_pk_felts(&[0x11; 32]);
        let (_, spk1) = derive_spend_pk_felts(&[0x22; 32]);
        let tweak0 = derive_stealth_tweak_felts(&[0x33; 32], &[0x44; 32]);
        let tweak1 = derive_stealth_tweak_felts(&[0x55; 32], &[0x66; 32]);
        let blind0 = bytes32_to_felts_hashed(&[0x44; 32]);
        let blind1 = bytes32_to_felts_hashed(&[0x66; 32]);

        let stealth0 = derive_stealth_pk_hash_felts(&spk0, &tweak0);
        let stealth1 = derive_stealth_pk_hash_felts(&spk1, &tweak1);
        let (_, _, cm0) = compute_note_commitment_felts(in0_val, &stealth0, &asset_id, &blind0);
        let (_, _, cm1) = compute_note_commitment_felts(
            if in1_active { in1_val } else { 0 },
            &stealth1,
            &asset_id,
            &blind1,
        );

        // Place cm0 at leaf index 0, and (if active) cm1 at leaf index 1 of depth-20 tree!
        let mut sibs0 = [(true, [BaseElement::ZERO; 4]); SHIELDED_TREE_DEPTH];
        let mut sibs1 = [(false, [BaseElement::ZERO; 4]); SHIELDED_TREE_DEPTH];
        sibs0[0] = (true, if in1_active { cm1 } else { zeros[0] });
        sibs1[0] = (false, cm0);
        for lvl in 1..SHIELDED_TREE_DEPTH {
            sibs0[lvl] = (true, zeros[lvl]);
            sibs1[lvl] = (true, zeros[lvl]);
        }
        let anchor_root = compute_merkle_root_felts(&cm0, &sibs0);
        if in1_active {
            assert_eq!(anchor_root, compute_merkle_root_felts(&cm1, &sibs1));
        }

        let target_contract = target_contract_to_felts(&[0xAA; 32]);
        let tag_salt = [BaseElement::ZERO; 4];

        let witness = ShieldedStarkWitness {
            inputs: [
                SpendInputWitness {
                    active: true,
                    spend_key: sk0,
                    stealth_tweak: tweak0,
                    value: in0_val,
                    blinding: blind0,
                    merkle_siblings: sibs0,
                },
                SpendInputWitness {
                    active: in1_active,
                    spend_key: sk1,
                    stealth_tweak: tweak1,
                    value: if in1_active { in1_val } else { 0 },
                    blinding: blind1,
                    merkle_siblings: sibs1,
                },
            ],
            outputs: [
                OutputNoteWitness {
                    value: out0_val,
                    stealth_pk_hash: bytes32_to_felts_hashed(&[0x77; 32]),
                    blinding: bytes32_to_felts_hashed(&[0x88; 32]),
                },
                OutputNoteWitness {
                    value: out1_val,
                    stealth_pk_hash: bytes32_to_felts_hashed(&[0x99; 32]),
                    blinding: bytes32_to_felts_hashed(&[0xAB; 32]),
                },
            ],
            attached_value: attached,
            attached_value_blinding: bytes32_to_felts_hashed(&[0xCD; 32]),
            tag_salt,
            zk_blinding_seed: [0xFE; 32],
        };

        let (nullifiers, output_commitments, val_cm, caller_tag) =
            derive_expected_public_outputs(&witness, &asset_id, &target_contract);

        let pub_inputs = ShieldedStarkPublicInputs {
            anchor_root,
            nullifiers,
            output_commitments,
            attached_value_commitment: val_cm,
            fee_limbs: u128_to_limbs(fee),
            asset_id,
            target_contract,
            caller_tag,
            has_disclosed_value: disclosed.is_some(),
            disclosed_limbs: u128_to_limbs(disclosed.unwrap_or(0)),
            pub_inputs_digest: bytes32_to_felts_hashed(&[0x42; 32]),
        };
        (witness, pub_inputs)
    }

    #[test]
    fn stark_proves_and_verifies_1in_2out_18dec_transfer() {
        let ten_fort = 10_000_000_000_000_000_000u128; // 10 FORT (18 decimals, > 2^63!)
        let send_amt = 1_500_000_000_000_000_000u128; // 1.5 FORT
        let fee = 5_000_000u128;
        let change = ten_fort - send_amt - fee;

        let (witness, pub_inputs) =
            make_valid_fixture(ten_fort, false, 0, send_amt, change, fee, 0, None);
        let t0 = std::time::Instant::now();
        let proof = prove_shielded_stark(&witness, &pub_inputs).expect("valid STARK must prove");
        let prove_ms = t0.elapsed().as_millis();

        let t1 = std::time::Instant::now();
        verify_shielded_stark(&proof, &pub_inputs).expect("valid STARK must verify");
        let verify_ms = t1.elapsed().as_millis();
        println!(
            "Fortitude PQ FRI STARK (1-in/2-out, depth-20, 18-dec u128): size={} bytes, prove={}ms, verify={}ms",
            proof.len(),
            prove_ms,
            verify_ms
        );

        // Adversarial checks against the verified proof:
        // 1. Tampering with anchor_root MUST fail verification!
        let mut bad = pub_inputs.clone();
        bad.anchor_root[0] += BaseElement::ONE;
        assert!(verify_shielded_stark(&proof, &bad).is_err());

        // 2. Tampering with nullifier MUST fail!
        let mut bad = pub_inputs.clone();
        bad.nullifiers[0][0] += BaseElement::ONE;
        assert!(verify_shielded_stark(&proof, &bad).is_err());

        // 3. Tampering with output_commitment MUST fail!
        let mut bad = pub_inputs.clone();
        bad.output_commitments[0][0] += BaseElement::ONE;
        assert!(verify_shielded_stark(&proof, &bad).is_err());

        // 4. Tampering with fee (conservation violation!) MUST fail!
        let mut bad = pub_inputs.clone();
        bad.fee_limbs[0] += BaseElement::ONE;
        assert!(verify_shielded_stark(&proof, &bad).is_err());

        // 5. Spoofing caller_tag MUST fail!
        let mut bad = pub_inputs.clone();
        bad.caller_tag[0] += BaseElement::ONE;
        assert!(verify_shielded_stark(&proof, &bad).is_err());

        // 6. Tampering with pub_inputs_digest (encrypted_notes_hash / payload_hash / chain_id) MUST fail!
        let mut bad = pub_inputs.clone();
        bad.pub_inputs_digest[0] += BaseElement::ONE;
        assert!(verify_shielded_stark(&proof, &bad).is_err());

        // 7. Flipping a single bit in proof bytes MUST fail!
        let mut bad_proof = proof.clone();
        let mid = bad_proof.len() / 2;
        bad_proof[mid] ^= 0x01;
        assert!(verify_shielded_stark(&bad_proof, &pub_inputs).is_err());
    }

    #[test]
    fn stark_proves_and_verifies_2in_2out_merge_and_disclosed_contract_call() {
        let a = 3_000_000_000_000_000_000u128; // 3 FORT
        let b = 7_000_000_000_000_000_000u128; // 7 FORT
        let attached = 2_500_000_000_000_000_000u128; // 2.5 FORT attached to contract
        let fee = 10_000_000u128;
        let out0 = 5_000_000_000_000_000_000u128;
        let out1 = (a + b) - out0 - fee - attached;

        let (witness, pub_inputs) =
            make_valid_fixture(a, true, b, out0, out1, fee, attached, Some(attached));
        let proof = prove_shielded_stark(&witness, &pub_inputs).expect("2-in/2-out must prove");
        verify_shielded_stark(&proof, &pub_inputs).expect("2-in/2-out must verify");

        // Wrong disclosed value MUST fail verification!
        let mut bad = pub_inputs.clone();
        bad.disclosed_limbs = u128_to_limbs(attached + 1);
        assert!(verify_shielded_stark(&proof, &bad).is_err());
    }

    #[test]
    fn stark_rejects_inflation_wrong_spend_key_and_forged_merkle_root() {
        let ten_fort = 10_000_000_000_000_000_000u128;
        // 1. +1 base unit inflation MUST be rejected at witness/trace build!
        let (mut w_inf, pi_inf) = make_valid_fixture(ten_fort, false, 0, ten_fort - 100, 0, 100, 0, None);
        w_inf.outputs[0].value += 1;
        assert!(prove_shielded_stark(&w_inf, &pi_inf).is_err());

        // 2. Wrong spend_key trying to spend Alice's note MUST be rejected!
        let (mut w_sk, pi_sk) = make_valid_fixture(ten_fort, false, 0, ten_fort - 100, 0, 100, 0, None);
        w_sk.inputs[0].spend_key = bytes32_to_felts_hashed(&[0x99; 32]);
        assert!(prove_shielded_stark(&w_sk, &pi_sk).is_err());

        // 3. Forged Merkle path MUST be rejected!
        let (mut w_mk, pi_mk) = make_valid_fixture(ten_fort, false, 0, ten_fort - 100, 0, 100, 0, None);
        w_mk.inputs[0].merkle_siblings[0].1[0] += BaseElement::ONE;
        assert!(prove_shielded_stark(&w_mk, &pi_mk).is_err());

        // 4. Out-of-range fee_limbs / disclosed_limbs (> u32::MAX) MUST be rejected by verifier!
        let (_, mut bad_fee_pi) = make_valid_fixture(ten_fort, false, 0, ten_fort - 100, 0, 100, 0, None);
        bad_fee_pi.fee_limbs[0] = BaseElement::new((u32::MAX as u64) + 1);
        assert!(verify_shielded_stark(&[1u8; 64], &bad_fee_pi).is_err());
        let (_, mut bad_disc_pi) = make_valid_fixture(ten_fort, false, 0, ten_fort - 100, 0, 100, 0, Some(0));
        bad_disc_pi.disclosed_limbs[0] = BaseElement::new((u32::MAX as u64) + 1);
        assert!(verify_shielded_stark(&[1u8; 64], &bad_disc_pi).is_err());
    }

    #[test]
    fn zk01_shielded_stark_trace_info_panic_guard() {
        let ten_fort = 10_000_000_000_000_000_000u128;
        let (witness, pub_inputs) =
            make_valid_fixture(ten_fort, false, 0, ten_fort - 100, 0, 100, 0, None);
        let valid_bytes = prove_shielded_stark(&witness, &pub_inputs).unwrap();

        let mut wrong_width = valid_bytes.clone();
        wrong_width[0] = (TRACE_WIDTH + 1) as u8;
        assert!(winterfell::Proof::from_bytes(&wrong_width).is_ok());
        assert!(verify_shielded_stark(&wrong_width, &pub_inputs).is_err());

        let mut wrong_len = valid_bytes.clone();
        wrong_len[3] += 1;
        assert!(winterfell::Proof::from_bytes(&wrong_len).is_ok());
        assert!(verify_shielded_stark(&wrong_len, &pub_inputs).is_err());

        let mut multi_seg = valid_bytes.clone();
        multi_seg[1] = 1;
        multi_seg[2] = 1;
        assert!(verify_shielded_stark(&multi_seg, &pub_inputs).is_err());

        let mut with_meta = Vec::with_capacity(valid_bytes.len() + 1);
        with_meta.extend_from_slice(&valid_bytes[..4]);
        with_meta.extend_from_slice(&1u16.to_le_bytes());
        with_meta.push(0xBB);
        with_meta.extend_from_slice(&valid_bytes[6..]);
        assert!(winterfell::Proof::from_bytes(&with_meta).is_ok());
        assert!(verify_shielded_stark(&with_meta, &pub_inputs).is_err());

        // [ZK-01] Malformed field_modulus_bytes (len >= 15 would panic Context::to_elements)
        assert_eq!(valid_bytes[6], 8);
        let mut bad_mod = Vec::with_capacity(valid_bytes.len() + 12);
        bad_mod.extend_from_slice(&valid_bytes[..6]);
        bad_mod.push(20);
        bad_mod.extend_from_slice(&[0x55u8; 20]);
        bad_mod.extend_from_slice(&valid_bytes[15..]);
        assert!(winterfell::Proof::from_bytes(&bad_mod).is_ok());
        assert!(verify_shielded_stark(&bad_mod, &pub_inputs).is_err());

        // [ZK-01] num_unique_queries == 0
        let valid_proof = winterfell::Proof::from_bytes(&valid_bytes).unwrap();
        let mut zero_q = valid_proof.clone();
        zero_q.num_unique_queries = 0;
        let zero_q_bytes = zero_q.to_bytes();
        assert!(winterfell::Proof::from_bytes(&zero_q_bytes).is_ok());
        assert!(verify_shielded_stark(&zero_q_bytes, &pub_inputs).is_err());

        // [ZK-01] Overflowing fri_proof.num_partitions (>= 64 would overflow 2usize.pow)
        let mut bad_parts = valid_bytes.clone();
        let part_idx = bad_parts.len() - 9;
        bad_parts[part_idx] = 64;
        assert!(winterfell::Proof::from_bytes(&bad_parts).is_ok());
        assert!(verify_shielded_stark(&bad_parts, &pub_inputs).is_err());

        // [ZK-01] Malformed ood_frame (default / wrong frame_size != 2 would panic OodFrame::parse)
        let mut bad_ood = valid_proof.clone();
        bad_ood.ood_frame = Default::default();
        let bad_ood_bytes = bad_ood.to_bytes();
        assert!(winterfell::Proof::from_bytes(&bad_ood_bytes).is_ok());
        assert!(verify_shielded_stark(&bad_ood_bytes, &pub_inputs).is_err());
    }
}
