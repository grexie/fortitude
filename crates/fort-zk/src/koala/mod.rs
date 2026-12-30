//! Fortitude v0.5.0 Native KoalaBear (`p = 2^31 - 2^24 + 1`) + Poseidon2-16 ZK Stack.

#[cfg(not(target_arch = "wasm32"))]
pub mod agg;
pub mod air;
pub mod custody_air;
pub mod hash;
pub mod hex_serde;
pub mod l2;
pub mod prover;
pub mod storage_seal;

pub use air::{
    build_main_trace_unchecked, build_prep_trace, derive_koala_public, validate_koala_witness,
    FortV05KoalaAir, KoalaOutputNote, KoalaPublic, KoalaSpendInput, KoalaWitness, ACTIVE_ROWS,
    LOG_ROWS, MAIN_W, PREP_W, PUB_N, ROWS,
};
pub use custody_air::{
    compute_custody_transform_context_hash_v2_raw, compute_custody_transform_context_hash_v3_raw,
    custody_transform_verifier_id, custody_transform_verifier_id_for_protocol,
    decode_custody_transform_proof, derive_custody_transform_public,
    encode_custody_transform_proof, prove_custody_transform, prove_custody_transform_for_protocol,
    validate_custody_transform_witness, verify_custody_transform,
    verify_custody_transform_for_protocol, CustodyNoteWitness, CustodyTransformAir,
    CustodyTransformPublic, CustodyTransformWitness, CustodyUserOutputWitness,
    CUSTODY_CONTEXT_DOMAIN_V2, CUSTODY_CONTEXT_DOMAIN_V3, CUSTODY_LOG_ROWS, CUSTODY_PROOF_MAGIC,
    CUSTODY_PUB_N, CUSTODY_ROWS, MAX_CUSTODY_TRANSFORM_PROOF_BYTES,
};
pub use hash::{
    bytes32_to_koala_hashed, bytes32_to_koala_strict, hash_bytes_to_koala,
    hash_bytes_to_koala_bytes32, koala_asset_id_to_digest, koala_compute_custody_note_commitment,
    koala_compute_note_commitment, koala_compute_note_commitment_bytes, koala_compute_nullifier,
    koala_compute_nullifier_bytes, koala_compute_value_commitment,
    koala_compute_value_commitment_bytes, koala_compute_value_commitment_for_asset_bytes,
    koala_derive_caller_tag, koala_derive_caller_tag_bytes, koala_derive_spend_pk,
    koala_derive_spend_pk_bytes, koala_derive_stealth_pk_hash, koala_derive_stealth_pk_hash_bytes,
    koala_derive_stealth_tweak, koala_digest_to_bytes32, koala_empty_note_tree_root_bytes,
    koala_empty_subtree_hashes, koala_merkle_hash_bytes32, koala_merkle_hash_bytes32_strict,
    koala_tag_salt_to_digest, koala_target_contract_to_digest, limbs5_pad8, limbs5_to_u128,
    p2_merkle, p2_sponge, p2_sponge_felts_v2, p2_sponge_v2, poseidon2_16_permute,
    try_koala_compute_custody_note_commitment_bytes, try_koala_compute_note_commitment_bytes,
    try_koala_compute_nullifier_bytes, try_koala_derive_stealth_pk_hash_bytes, try_limbs5_to_u128,
    u128_to_limbs5, KoalaDigest, DOM_BYTES_HASH, DOM_CALLER_TAG, DOM_CUSTODY_NOTE,
    DOM_FRC2634_CONSUME_NF, DOM_FRC2634_NF, DOM_FRC2634_PERMIT, DOM_FRC2634_SPEND,
    DOM_FRC2634_SPENDER, DOM_FRC3455_ENTRY, DOM_FRC3455_MINT_NF, DOM_FRC3455_NF, DOM_FRC34_CTX,
    DOM_FRC34_ENTRY, DOM_FRC34_KV, DOM_FRC34_KV_INIT, DOM_FRC34_MAP, DOM_FRC34_MINT_NF,
    DOM_FRC34_NF, DOM_FRC34_OWNER, DOM_FRC4634_CLAIM, DOM_FRC4634_CLAIM_NF,
    DOM_FRC4634_DEPOSIT_NF, DOM_FRC4634_NF, DOM_FRC4634_SHARE, DOM_FRC4634_YIELD_NF,
    DOM_FRC734_NF, DOM_FRC734_NFT, DOM_NOTE_CM, DOM_NULLIFIER, DOM_SEAL_COLUMN,
    DOM_SEAL_COLUMN_V3, DOM_SEAL_ENCODE, DOM_SEAL_ENCODE_V3, DOM_SEAL_LABEL, DOM_SEAL_LABEL_V3,
    DOM_SEAL_PARENTS_V3, DOM_SPEND_PK, DOM_STEALTH_PK, DOM_TAG_CTX, DOM_VAL_CM, KOALABEAR_MODULUS,
    KOALA_TREE_DEPTH,
};
#[allow(deprecated)]
pub use storage_seal::{
    compute_koala_sdr_layer_label, compute_koala_sdr_layer_parents_digest,
    compute_koala_storage_merkle_root, compute_koala_storage_seal_sample,
    decode_koala_sdr_seal_proof, decode_koala_storage_seal_proof,
    derive_koala_sdr_challenge_indices, encode_koala_sdr_seal_proof,
    encode_koala_storage_seal_proof, expected_koala_sdr_drg_parents,
    expected_koala_sdr_expander_parents, koala_sdr_seal_verifier_id,
    koala_sdr_seal_verifier_id_for_protocol, koala_storage_seal_verifier_id,
    koala_storage_seal_verifier_id_for_protocol, prove_koala_sdr_seal,
    prove_koala_sdr_seal_for_protocol, prove_koala_storage_seal, seal_koala_sdr_sector,
    verify_koala_sdr_seal, verify_koala_sdr_seal_batch, verify_koala_sdr_seal_batch_for_protocol,
    verify_koala_sdr_seal_batch_with_min_depth,
    verify_koala_sdr_seal_batch_with_min_depth_for_protocol, verify_koala_sdr_seal_for_protocol,
    verify_koala_sdr_seal_openings, verify_koala_storage_merkle_proof, verify_koala_storage_seal,
    verify_koala_storage_seal_for_protocol, verify_koala_storage_seal_openings, KoalaSdrBatchProof,
    KoalaSdrPublicInputs, KoalaSdrSampleOpening, KoalaSdrSealAir, KoalaStorageMerkleProof,
    KoalaStorageSealAir, KoalaStorageSealPublicInputs, KoalaStorageSealSampleOpening,
    KoalaStorageSealSampleWitness, SealedKoalaSdrSector, KOALA_SDR_DRG_PARENTS,
    KOALA_SDR_EXP_PARENTS, KOALA_SDR_GRAPH_SEED, KOALA_SDR_LAYERS, KOALA_SDR_LOG_ROWS,
    KOALA_SDR_MIN_ADMISSION_SAMPLES, KOALA_SDR_PROOF_MAGIC, KOALA_SDR_SAMPLES_PER_PROOF,
    KOALA_SEAL_PROOF_MAGIC, KOALA_SEAL_SAMPLES, MAX_KOALA_SDR_SEAL_PROOF_BYTES,
    MAX_KOALA_STORAGE_MERKLE_DEPTH, MAX_KOALA_STORAGE_SEAL_PROOF_BYTES, MIN_KOALA_SDR_MERKLE_DEPTH,
};
pub use l2::{
    build_l2_main_trace, build_l2_prep_trace, caller_tag_auth_l2_program, compile_l2_program,
    compile_l2_program_for_protocol, compiled_caller_tag_auth_circuit, compute_l2_domain_context,
    decode_l2_descriptor, decode_l2_proof, decode_l2_proof_v2, decode_l2_statement_envelope,
    decode_l2_statement_envelope_v2, encode_l2_descriptor, encode_l2_proof, encode_l2_proof_v2,
    encode_l2_statement_envelope, encode_l2_statement_envelope_v2, l2_descriptor_verifier_id,
    l2_proof_weight, peek_l2_proof_weight, prove_fip114_l2, prove_fip114_l2_for_protocol,
    prove_fip114_l2_v2, prove_fip114_l2_v2_for_protocol, prove_koala_caller_tag_auth,
    prove_koala_caller_tag_auth_for_protocol, verify_fip114_l2_cold,
    verify_fip114_l2_cold_for_protocol, verify_fip114_l2_cold_v2,
    verify_fip114_l2_cold_v2_for_protocol, verify_koala_caller_tag_auth,
    verify_koala_caller_tag_auth_for_protocol, CompiledL2Circuit, DigestSrc, FieldAluOp,
    Fip114L2Air, Fip114L2Descriptor, Fip114L2Witness, Fip114Op, Fip114Program,
    CALLER_TAG_AUTH_PROGRAM_NAME, L2_CAP_ROOTS, L2_DESCRIPTOR_BYTES, L2_DESC_MAGIC, L2_PROOF_MAGIC,
    L2_PROOF_MAGIC_V2, L2_STMT_MAGIC, L2_STMT_MAGIC_V2, MAX_L2_LOG_ROWS, MAX_L2_OPS,
    MAX_L2_PROOF_BYTES, MAX_L2_PUBLIC_BLOCKS, MAX_L2_REGS, MAX_L2_SPONGE_INPUTS, MAX_L2_VALS,
    MIN_L2_LOG_ROWS,
};
pub use prover::{
    decode_koala_leaf_proof, encode_koala_leaf_proof, koala_leaf_preprocessed_vk,
    koala_leaf_verifier_id, koala_leaf_verifier_id_for_protocol, make_leaf_config,
    make_leaf_config_for_protocol, make_standalone_stark_config,
    make_standalone_stark_config_for_protocol, prove_koala_shielded_leaf,
    prove_koala_shielded_leaf_for_protocol, verify_koala_shielded_leaf,
    verify_koala_shielded_leaf_for_protocol, ChaCha12Rng, LeafCfg, LeafProof, KOALA_LEAF_MAGIC,
    LEAF_BATCH_POW_BITS, LEAF_COMMIT_POW_BITS, LEAF_LOG_BLOWUP, LEAF_NUM_QUERIES,
    LEAF_NUM_QUERIES_V16, LEAF_OOD_POW_BITS, LEAF_POW_BITS, MAX_KOALA_LEAF_BYTES,
    STANDALONE_BATCH_POW_BITS, STANDALONE_OOD_POW_BITS,
};

#[cfg(not(target_arch = "wasm32"))]
pub use agg::{
    aggregate_koala_batch, aggregate_koala_batch_for_protocol, benchmark_koala_1024_stages,
    benchmark_koala_end_to_end_batch, benchmark_l1_worker_loop, canonical_koala_descriptor,
    canonical_koala_descriptor_for_protocol, clear_cold_verifier_cache,
    compute_batch_statements_root, compute_outer_statement, decode_host_stark_seal_public_inputs,
    decode_koala_descriptor, decode_koala_descriptor_for_protocol, decode_outer_seal,
    descriptor_verifier_id, embedded_koala_descriptor, embedded_koala_descriptor_for_protocol,
    embedded_koala_verifier_id, embedded_koala_verifier_id_for_protocol,
    encode_host_stark_seal_public_inputs, encode_koala_descriptor, encode_outer_seal,
    get_or_decode_koala_descriptor, hash_leaf_statement_native, hash_node_native,
    is_known_canonical_verifier_id, is_known_canonical_verifier_id_for_protocol, make_out_cfg,
    make_out_cfg_for_protocol, make_out_cfg_v16, resolve_canonical_koala_descriptor_cold,
    resolve_canonical_koala_descriptor_cold_for_protocol, verify_koala_batch_seal,
    verify_koala_batch_seal_for_protocol, verify_koala_batch_seal_uncached,
    verify_koala_batch_seal_uncached_for_protocol, BatchTreeShape, ColdOuterSealVerifier,
    KoalaBatchSeal, KoalaEndToEndBatchMetrics, KoalaStageEconomics, OuterSealProof,
    OuterSealVerifier, CANONICAL_CHAIN_ID_DEVNET, CANONICAL_CHAIN_ID_MAINNET,
    CANONICAL_CHAIN_ID_TESTNET, DESC_WIRE_MAGIC, L1_BIN_BATCH_POW_BITS, L1_BIN_LOOKUP_POW_BITS,
    L1_QUAT_BATCH_POW_BITS, L1_QUAT_LOOKUP_POW_BITS, L2_QUAT_BATCH_POW_BITS,
    L2_QUAT_LOOKUP_POW_BITS, L3_BIN_BATCH_POW_BITS, L3_BIN_LOOKUP_POW_BITS, MAX_DESCRIPTOR_BYTES,
    MAX_OUTER_SEAL_BYTES, OUTER_BATCH_POW_BITS, OUTER_BATCH_POW_BITS_V16, OUTER_COMMIT_POW_BITS,
    OUTER_LOG_BLOWUP, OUTER_LOOKUP_POW_BITS, OUTER_NUM_QUERIES, OUTER_OOD_POW_BITS,
    OUTER_POW_BITS, SEAL_WIRE_MAGIC, STMT_WIRE_MAGIC,
};

/// Detected CPU SIMD vectorization profile for Proof Network aggregation workers (AVX-512 / AVX2 / NEON).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CpuSimdInfo {
    pub arch: &'static str,
    pub compiled_simd: &'static str,
    pub runtime_simd: &'static str,
    pub logical_cpus: usize,
}

/// Reports compile-time & runtime SIMD instruction sets available for Plonky3 `KoalaBear` proving.
pub fn detect_cpu_simd() -> CpuSimdInfo {
    let arch = std::env::consts::ARCH;
    let compiled_simd = {
        #[cfg(all(target_arch = "x86_64", target_feature = "avx512f"))]
        {
            "avx512"
        }
        #[cfg(all(
            target_arch = "x86_64",
            not(target_feature = "avx512f"),
            target_feature = "avx2"
        ))]
        {
            "avx2"
        }
        #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
        {
            "neon"
        }
        #[cfg(not(any(
            all(target_arch = "x86_64", target_feature = "avx512f"),
            all(target_arch = "x86_64", target_feature = "avx2"),
            all(target_arch = "aarch64", target_feature = "neon"),
        )))]
        {
            "scalar"
        }
    };
    let runtime_simd = {
        #[cfg(target_arch = "x86_64")]
        {
            if std::arch::is_x86_feature_detected!("avx512f") {
                "avx512"
            } else if std::arch::is_x86_feature_detected!("avx2") {
                "avx2"
            } else {
                "sse2"
            }
        }
        #[cfg(target_arch = "aarch64")]
        {
            "neon"
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            "scalar"
        }
    };
    let logical_cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    CpuSimdInfo {
        arch,
        compiled_simd,
        runtime_simd,
        logical_cpus,
    }
}

/// `FIP-114` Level 1/2 Host STARK Verification entry point (`solid:crypto-pq/primitives::verify-stark`).
///
/// Supports:
/// 1. Built-in `koala_leaf_verifier_id()` (Level 1, V8+): verifies a canonical `FTKOAL01` `FortV05KoalaAir`
///    proof against 368-byte (`92 × u32 LE`) public inputs.
/// 2. Statement-bound `FTSTMT01` outer batch seals (Level 1, V8+ native): `public_inputs` MUST be a
///    canonical `FTSTMT01` envelope binding `(desc, chain_id, batch_size, statements_root,
///    context_hash, prover_payout)` whose embedded `FTDESC01` descriptor hashes to `verifier_id`.
/// 3. Programmable `FIP-114` Level 2 circuit proofs:
///    - `FTL2ST02` + `FTL2PF02` (`ZK-010`, Protocol V15+): automatically binds `(chain_id,
///      contract_address)` inside the STARK Fiat-Shamir public inputs without requiring contracts to
///      manually pass `this_address` / `chain_id`.
///    - Legacy `FTL2ST01` + `FTL2PF01` (Protocol V9–V14): permitted when `require_l2_v2 == false`.
pub fn verify_host_stark_with_l2_and_context(
    verifier_id: &[u8; 32],
    proof: &[u8],
    public_inputs: &[u8],
    enable_l2: bool,
    chain_id: u64,
    contract_address: &[u8; 32],
    require_l2_v2: bool,
) -> bool {
    verify_host_stark_with_l2_and_context_for_protocol(
        verifier_id,
        proof,
        public_inputs,
        enable_l2,
        chain_id,
        contract_address,
        require_l2_v2,
        17,
    )
}

/// Protocol-version-aware `verify_host_stark_with_l2_and_context` (`G2.1`: `< 17` enforces V16
/// `q = 52` / V16 `OutConfig`, `>= 17` enforces V17 `q = 54` / V17 `OutConfig`).
#[allow(clippy::too_many_arguments)]
pub fn verify_host_stark_with_l2_and_context_for_protocol(
    verifier_id: &[u8; 32],
    proof: &[u8],
    public_inputs: &[u8],
    enable_l2: bool,
    chain_id: u64,
    contract_address: &[u8; 32],
    require_l2_v2: bool,
    protocol_version: u32,
) -> bool {
    if enable_l2 && public_inputs.starts_with(L2_STMT_MAGIC_V2) {
        return verify_fip114_l2_cold_v2_for_protocol(
            verifier_id,
            proof,
            public_inputs,
            chain_id,
            contract_address,
            protocol_version,
        )
        .is_ok();
    }
    if enable_l2 && public_inputs.starts_with(L2_STMT_MAGIC) {
        if require_l2_v2 {
            return false;
        }
        return verify_fip114_l2_cold_for_protocol(
            verifier_id,
            proof,
            public_inputs,
            protocol_version,
        )
        .is_ok();
    }
    verify_host_stark_with_l2_for_protocol(verifier_id, proof, public_inputs, false, protocol_version)
}

/// `FIP-114` Level 1/2 Host STARK Verification entry point (backward-compatible V8–V14 signature).
///
/// For Protocol V15+ hostcalls with automatic `(chain_id, contract_address)` domain binding (`ZK-010`),
/// use [`verify_host_stark_with_l2_and_context`].
pub fn verify_host_stark_with_l2(
    verifier_id: &[u8; 32],
    proof: &[u8],
    public_inputs: &[u8],
    enable_l2: bool,
) -> bool {
    verify_host_stark_with_l2_for_protocol(verifier_id, proof, public_inputs, enable_l2, 17)
}

/// Protocol-version-aware `verify_host_stark_with_l2` (`G2.1`).
pub fn verify_host_stark_with_l2_for_protocol(
    verifier_id: &[u8; 32],
    proof: &[u8],
    public_inputs: &[u8],
    enable_l2: bool,
    protocol_version: u32,
) -> bool {
    if *verifier_id == koala_leaf_verifier_id_for_protocol(protocol_version) {
        let Ok(pub_in) = KoalaPublic::from_bytes(public_inputs) else {
            return false;
        };
        return verify_koala_shielded_leaf_for_protocol(proof, &pub_in, protocol_version).is_ok();
    }
    if enable_l2 && public_inputs.starts_with(L2_STMT_MAGIC) {
        return verify_fip114_l2_cold_for_protocol(
            verifier_id,
            proof,
            public_inputs,
            protocol_version,
        )
        .is_ok();
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        if proof.is_empty() || proof.len() > MAX_OUTER_SEAL_BYTES + 256 {
            return false;
        }
        if !public_inputs.starts_with(STMT_WIRE_MAGIC) {
            return false;
        }
        let Ok((desc, chain_id, batch_size, statements_root, context_hash, prover_payout)) =
            decode_host_stark_seal_public_inputs(public_inputs)
        else {
            return false;
        };
        if descriptor_verifier_id(desc) != *verifier_id {
            return false;
        }
        let Ok(seal) = postcard::from_bytes::<KoalaBatchSeal>(proof) else {
            return false;
        };
        let Ok(canonical_proof) = postcard::to_allocvec(&seal) else {
            return false;
        };
        if canonical_proof.as_slice() != proof {
            return false;
        }
        if seal.verifier_id != *verifier_id
            || seal.chain_id != chain_id
            || seal.batch_size != batch_size
            || seal.statements_root != statements_root
            || seal.context_hash != context_hash
            || seal.prover_payout != prover_payout
        {
            return false;
        }
        return verify_koala_batch_seal_for_protocol(desc, &seal, protocol_version).is_ok();
    }
    #[cfg(target_arch = "wasm32")]
    {
        false
    }
}

/// Level 1 convenience wrapper (`enable_l2 = false`, exact Protocol V8 semantics).
pub fn verify_host_stark(verifier_id: &[u8; 32], proof: &[u8], public_inputs: &[u8]) -> bool {
    verify_host_stark_with_l2(verifier_id, proof, public_inputs, false)
}

/// Protocol-version-aware `verify_host_stark` (`G2.1`).
pub fn verify_host_stark_for_protocol(
    verifier_id: &[u8; 32],
    proof: &[u8],
    public_inputs: &[u8],
    protocol_version: u32,
) -> bool {
    verify_host_stark_with_l2_for_protocol(verifier_id, proof, public_inputs, false, protocol_version)
}

#[cfg(test)]
mod tests {
    use super::*;
    use p3_field::PrimeCharacteristicRing;
    use p3_koala_bear::{default_koalabear_poseidon2_16, KoalaBear as F};
    use p3_symmetric::Permutation;

    fn sample_digest(seed: u32) -> KoalaDigest {
        std::array::from_fn(|i| F::from_u32(seed * 97 + i as u32 + 1))
    }

    fn make_tx(seed: u32, is_contract_call: bool) -> (KoalaWitness, KoalaPublic) {
        let mut sibs0 = [(false, [F::ZERO; 8]); KOALA_TREE_DEPTH];
        let mut sibs1 = [(false, [F::ZERO; 8]); KOALA_TREE_DEPTH];
        for i in 0..KOALA_TREE_DEPTH {
            sibs0[i] = (
                (i + seed as usize) % 2 == 1,
                sample_digest(seed * 100 + i as u32 + 10),
            );
            sibs1[i] = (
                (i + seed as usize) % 2 == 0,
                sample_digest(seed * 100 + i as u32 + 50),
            );
        }
        let asset_id = if is_contract_call {
            sample_digest(777)
        } else {
            [F::ZERO; 8]
        };
        let target_contract = if is_contract_call {
            sample_digest(888)
        } else {
            [F::ZERO; 8]
        };
        let fee = 50_000_000_000u128;
        let attached = if is_contract_call {
            2_500_000_000_000_000_000u128
        } else {
            0u128
        };
        let in0_val = 5_000_000_000_000_000_000u128;
        let in1_val = if is_contract_call {
            1_000_000_000_000_000_000u128
        } else {
            0u128
        };
        let out0_val = 1_500_000_000_000_000_000u128;
        let out1_val = in0_val + in1_val - out0_val - fee - attached;

        let mut w = KoalaWitness {
            spend_key: sample_digest(seed + 1),
            inputs: [
                KoalaSpendInput {
                    active: true,
                    value: in0_val,
                    tweak: sample_digest(seed + 2),
                    blinding: sample_digest(seed + 3),
                    merkle_siblings: sibs0,
                },
                KoalaSpendInput {
                    active: is_contract_call,
                    value: in1_val,
                    tweak: sample_digest(seed + 4),
                    blinding: sample_digest(seed + 5),
                    merkle_siblings: sibs1,
                },
            ],
            outputs: [
                KoalaOutputNote {
                    owner_pk: sample_digest(seed + 6),
                    value: out0_val,
                    blinding: sample_digest(seed + 7),
                },
                KoalaOutputNote {
                    owner_pk: sample_digest(seed + 8),
                    value: out1_val,
                    blinding: sample_digest(seed + 9),
                },
            ],
            fee,
            attached_value: attached,
            attached_blinding: sample_digest(seed + 10),
            tag_salt: sample_digest(seed + 11),
        };
        if is_contract_call {
            let spk = p2_sponge(DOM_SPEND_PK, &[w.spend_key]);
            let st0 = koala_derive_stealth_pk_hash(&spk, &w.inputs[0].tweak);
            let cm0 = koala_compute_note_commitment(in0_val, &st0, &asset_id, &w.inputs[0].blinding);
            let st1 = koala_derive_stealth_pk_hash(&spk, &w.inputs[1].tweak);
            let cm1 = koala_compute_note_commitment(in1_val, &st1, &asset_id, &w.inputs[1].blinding);
            w.inputs[0].merkle_siblings[0] = (false, cm1);
            w.inputs[1].merkle_siblings[0] = (true, cm0);
            for lv in 1..KOALA_TREE_DEPTH {
                w.inputs[1].merkle_siblings[lv] = w.inputs[0].merkle_siblings[lv];
            }
        }
        let disclosed = if is_contract_call {
            Some(attached)
        } else {
            None
        };
        let pub_in = derive_koala_public(
            &w,
            asset_id,
            target_contract,
            disclosed,
            sample_digest(seed + 999),
        );
        (w, pub_in)
    }

    #[test]
    fn poseidon2_air_matches_plonky3_permutation_bit_for_bit() {
        let perm16 = default_koalabear_poseidon2_16();
        let ref_in: [F; 16] = std::array::from_fn(|i| F::from_u32((i as u32 + 1) * 1234567));
        let mut ref_out = ref_in;
        perm16.permute_mut(&mut ref_out);
        let mut tmp = F::zero_vec(ROWS * MAIN_W);
        let air_out = air::fill_poseidon2_slot(&mut tmp, 0, ref_in);
        assert_eq!(air_out, ref_out);
    }

    #[test]
    fn koala_leaf_proves_payment_contract_and_rejects_forgeries() {
        let (w_pay, p_pay) = make_tx(1, false);
        let (w_call, p_call) = make_tx(2, true);

        let pay_proof = prove_koala_shielded_leaf(&w_pay, &p_pay, [0x11; 32]).unwrap();
        verify_koala_shielded_leaf(&pay_proof, &p_pay).unwrap();
        assert!(verify_host_stark(
            &koala_leaf_verifier_id(),
            &pay_proof,
            &p_pay.to_bytes()
        ));

        let call_proof = prove_koala_shielded_leaf(&w_call, &p_call, [0x22; 32]).unwrap();
        verify_koala_shielded_leaf(&call_proof, &p_call).unwrap();

        // 1. Wrong pub_inputs_digest (relayer malleability) MUST fail!
        let mut bad_digest = p_pay.clone();
        bad_digest.pub_inputs_digest[0] += F::ONE;
        assert!(verify_koala_shielded_leaf(&pay_proof, &bad_digest).is_err());

        // 2. Forged caller_tag MUST fail!
        let mut bad_tag = p_call.clone();
        bad_tag.caller_tag[0] += F::ONE;
        assert!(verify_koala_shielded_leaf(&call_proof, &bad_tag).is_err());

        // 3. Value inflation (+1) MUST fail cryptographically even if unchecked!
        let mut bad_w = w_pay.clone();
        bad_w.outputs[1].value += 1;
        let bad_pub = derive_koala_public(&bad_w, [F::ZERO; 8], [F::ZERO; 8], None, p_pay.pub_inputs_digest);
        if let Ok(bad_proof) = prover::prove_koala_shielded_leaf_unchecked(&bad_w, &bad_pub, [0x33; 32]) {
            assert!(verify_koala_shielded_leaf(&bad_proof, &bad_pub).is_err());
        } else {
            assert!(cfg!(debug_assertions));
        }

        // 4. Wrong disclosed_value MUST fail cryptographically!
        let mut bad_disc = p_call.clone();
        bad_disc.disclosed_limbs = u128_to_limbs5(w_call.attached_value + 1);
        if let Ok(bad_p2) = prover::prove_koala_shielded_leaf_unchecked(&w_call, &bad_disc, [0x44; 32]) {
            assert!(verify_koala_shielded_leaf(&bad_p2, &bad_disc).is_err());
        } else {
            assert!(cfg!(debug_assertions));
        }

        // 5. Trailing malleable byte MUST be rejected!
        let mut trailing = pay_proof.clone();
        trailing.push(0x00);
        assert!(verify_koala_shielded_leaf(&trailing, &p_pay).is_err());

        // 6. `[CRIT-2]` Explicit Mode B hidden deposit bit soundness:
        //    - Positive hidden attached_value with `has_mode_b_deposit == 1` proves & verifies cleanly.
        //    - Forging `has_mode_b_deposit == 0` when `attached_value > 0` (`disclosed == None`) MUST fail AIR!
        //    - Setting BOTH `has_disclosed_value == 1` and `has_mode_b_deposit == 1` MUST fail AIR!
        let mut w_mode_b = w_call.clone();
        let p_mode_b = derive_koala_public(
            &w_mode_b,
            p_call.asset_id,
            p_call.target_contract,
            None,
            p_call.pub_inputs_digest,
        );
        assert_eq!(p_mode_b.has_disclosed_value, F::ZERO);
        assert_eq!(p_mode_b.has_mode_b_deposit, F::ONE);
        let mb_proof = prove_koala_shielded_leaf(&w_mode_b, &p_mode_b, [0x55; 32]).unwrap();
        verify_koala_shielded_leaf(&mb_proof, &p_mode_b).unwrap();

        let mut forged_zero_bit = p_mode_b.clone();
        forged_zero_bit.has_mode_b_deposit = F::ZERO;
        assert!(validate_koala_witness(&w_mode_b, &forged_zero_bit).is_err());
        if let Ok(forged_pf) =
            prover::prove_koala_shielded_leaf_unchecked(&w_mode_b, &forged_zero_bit, [0x66; 32])
        {
            assert!(verify_koala_shielded_leaf(&forged_pf, &forged_zero_bit).is_err());
        } else {
            assert!(cfg!(debug_assertions));
        }

        let mut forged_both = p_call.clone();
        forged_both.has_mode_b_deposit = F::ONE;
        assert!(validate_koala_witness(&w_call, &forged_both).is_err());
        if let Ok(forged_both_pf) =
            prover::prove_koala_shielded_leaf_unchecked(&w_call, &forged_both, [0x77; 32])
        {
            assert!(verify_koala_shielded_leaf(&forged_both_pf, &forged_both).is_err());
        } else {
            assert!(cfg!(debug_assertions));
        }
        w_mode_b.attached_value = 0; // silence unused mut if needed
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn recursive_outer_seal_aggregates_payment_and_contract_with_payout_binding() {
        let (w_pay, p_pay) = make_tx(10, false);
        let (w_call, p_call) = make_tx(11, true);
        let pf0 = prove_koala_shielded_leaf(&w_pay, &p_pay, [0xA1; 32]).unwrap();
        let pf1 = prove_koala_shielded_leaf(&w_call, &p_call, [0xB2; 32]).unwrap();

        let ctx_hash = [0x42; 32];
        let prover_payout = [0x77; 32];
        let (seal, desc) = aggregate_koala_batch(
            4314,
            BatchTreeShape::Compact2,
            &[(&pf0, &p_pay), (&pf1, &p_call)],
            ctx_hash,
            prover_payout,
        )
        .expect("aggregate compact 2-tx batch");

        assert!(desc.len() <= MAX_DESCRIPTOR_BYTES);
        verify_koala_batch_seal(&desc, &seal).expect("cold descriptor verification must pass");

        // FIP-114 host verify_stark requires statement-bound FTSTMT01 envelope (rejects raw FTDESC01)!
        let seal_wire = postcard::to_allocvec(&seal).unwrap();
        assert!(
            !verify_host_stark(&seal.verifier_id, &seal_wire, &desc),
            "raw unbound FTDESC01 MUST be rejected by verify_host_stark"
        );
        let stmt_env = encode_host_stark_seal_public_inputs(
            &desc,
            seal.chain_id,
            seal.batch_size,
            seal.statements_root,
            seal.context_hash,
            seal.prover_payout,
        )
        .unwrap();
        assert!(verify_host_stark(&seal.verifier_id, &seal_wire, &stmt_env));

        // Non-canonical trailing byte on seal_wire MUST be rejected!
        let mut trailing_seal = seal_wire.clone();
        trailing_seal.push(0x00);
        assert!(!verify_host_stark(&seal.verifier_id, &trailing_seal, &stmt_env));

        // Statement mismatch in FTSTMT01 envelope MUST be rejected!
        let mut bad_root = seal.statements_root;
        bad_root[0] ^= 0x01;
        let bad_stmt_env = encode_host_stark_seal_public_inputs(
            &desc,
            seal.chain_id,
            seal.batch_size,
            bad_root,
            seal.context_hash,
            seal.prover_payout,
        )
        .unwrap();
        assert!(!verify_host_stark(&seal.verifier_id, &seal_wire, &bad_stmt_env));

        // Anti-front-running check: swapping prover_payout MUST fail verification!
        let mut stolen = seal.clone();
        stolen.prover_payout[0] ^= 0x01;
        assert!(verify_koala_batch_seal(&desc, &stolen).is_err());

        // Swapping context_hash MUST fail verification!
        let mut bad_ctx = seal.clone();
        bad_ctx.context_hash[0] ^= 0x01;
        assert!(verify_koala_batch_seal(&desc, &bad_ctx).is_err());

        // Cold verifier cache returns the same Arc on repeated lookups (ZK-M05)
        let (_, _, v1) = get_or_decode_koala_descriptor(&desc).unwrap();
        let (_, _, v2) = get_or_decode_koala_descriptor(&desc).unwrap();
        assert!(std::sync::Arc::ptr_eq(&v1, &v2));

        println!(
            "V051_IDS leaf_vid={} compact2_seal_vid={} leaf_bytes={} seal_bytes={} desc_bytes={}",
            hex::encode(koala_leaf_verifier_id()),
            hex::encode(seal.verifier_id),
            pf0.len(),
            seal.seal_bytes.len(),
            desc.len()
        );
    }

    #[test]
    fn koala_audit_checks_zero_seed_duplicate_nf_strict_hash_and_chacha12() {
        use rand::{SeedableRng, TryRng};

        // 1. Portable ChaCha12Rng determinism & RFC 8439 sanity
        let mut r1 = ChaCha12Rng::from_seed([0x42; 32]);
        let mut r2 = ChaCha12Rng::from_seed([0x42; 32]);
        let mut r3 = ChaCha12Rng::from_seed([0x43; 32]);
        let mut b1 = [0u8; 128];
        let mut b2 = [0u8; 128];
        let mut b3 = [0u8; 128];
        r1.try_fill_bytes(&mut b1).unwrap();
        r2.try_fill_bytes(&mut b2).unwrap();
        r3.try_fill_bytes(&mut b3).unwrap();
        assert_eq!(b1, b2);
        assert_ne!(b1, b3);
        assert_ne!(b1, [0u8; 128]);

        // 2. Zero zk_seed MUST be rejected by prove_koala_shielded_leaf (ZK-H03)
        let (w_pay, p_pay) = make_tx(5, false);
        assert!(prove_koala_shielded_leaf(&w_pay, &p_pay, [0u8; 32]).is_err());

        // 3. Duplicate nullifiers (nf0 == nf1) MUST be rejected by validate & verify
        let mut dup_pub = p_pay.clone();
        dup_pub.nf1 = dup_pub.nf0;
        assert!(validate_koala_witness(&w_pay, &dup_pub).is_err());
        let valid_pf = prove_koala_shielded_leaf(&w_pay, &p_pay, [0x55; 32]).unwrap();
        assert!(verify_koala_shielded_leaf(&valid_pf, &dup_pub).is_err());

        // 3b. [MONETARY-005] Duplicate output commitments (out_cm0 == out_cm1) MUST be rejected!
        let mut dup_cm_pub = p_pay.clone();
        dup_cm_pub.out_cm1 = dup_cm_pub.out_cm0;
        assert!(validate_koala_witness(&w_pay, &dup_cm_pub).is_err());
        assert!(verify_koala_shielded_leaf(&valid_pf, &dup_cm_pub).is_err());

        // 4. Strict hash helpers reject non-canonical KoalaBear inputs (>= KOALABEAR_MODULUS)
        let mut bad_bytes = [0u8; 32];
        bad_bytes[0..4].copy_from_slice(&KOALABEAR_MODULUS.to_le_bytes());
        assert!(try_koala_derive_stealth_pk_hash_bytes(&bad_bytes, &[1; 32], &[2; 32]).is_err());
        assert!(try_koala_compute_note_commitment_bytes(10, &bad_bytes, &[0; 32], &[2; 32]).is_err());
        assert!(try_koala_compute_nullifier_bytes(&[1; 32], &bad_bytes).is_err());
    }

    #[test]
    fn zk007_p2_sponge_v2_blocks_zero_extension_and_length_ambiguity() {
        let a = sample_digest(11);
        let z = [F::ZERO; 8];
        // Length framing prevents trailing-zero extension collisions (`[a]` vs `[a, 0]`).
        assert_ne!(p2_sponge_v2(DOM_BYTES_HASH, &[a]), p2_sponge_v2(DOM_BYTES_HASH, &[a, z]));
        // Empty vs single-zero block MUST differ.
        assert_ne!(p2_sponge_v2(DOM_BYTES_HASH, &[]), p2_sponge_v2(DOM_BYTES_HASH, &[z]));
        // Domain separation works on v2.
        assert_ne!(p2_sponge_v2(DOM_BYTES_HASH, &[a]), p2_sponge_v2(DOM_NOTE_CM, &[a]));
        // Distinct from legacy v1 sponge (mode tag separation).
        assert_ne!(p2_sponge_v2(DOM_BYTES_HASH, &[a]), p2_sponge(DOM_BYTES_HASH, &[a]));
        // Felt-level v2 sponge distinguishes trailing zero felts and partial vs full blocks.
        assert_ne!(
            p2_sponge_felts_v2(DOM_BYTES_HASH, &[F::ONE]),
            p2_sponge_felts_v2(DOM_BYTES_HASH, &[F::ONE, F::ZERO])
        );
        assert_ne!(
            p2_sponge_felts_v2(DOM_BYTES_HASH, &[]),
            p2_sponge_felts_v2(DOM_BYTES_HASH, &[F::ZERO])
        );
        // Full 8-felt block in p2_sponge_felts_v2 matches p2_sponge_v2? No, distinct mode tag (`1` vs `2`)
        // prevents felt-stream vs block-stream cross-protocol confusion!
        assert_ne!(
            p2_sponge_felts_v2(DOM_BYTES_HASH, &a),
            p2_sponge_v2(DOM_BYTES_HASH, &[a])
        );
    }

    #[test]
    fn zk010_host_stark_enforces_l2_v2_domain_binding_and_require_v2_gate() {
        let prog = Fip114Program {
            name: "host_l2_v2_gate".into(),
            log_rows: 8,
            num_public_blocks: 1,
            num_witness_digests: 0,
            num_merkle_paths: 0,
            ops: vec![Fip114Op::Poseidon2Sponge {
                dom: DOM_SPEND_PK,
                inputs: vec![DigestSrc::Reg(0)],
                out_reg: None,
                bind_pub: Some(0),
                bind_pub_if_active: None,
            }],
        };
        let sk = bytes32_to_koala_hashed(&[0x11; 32]);
        let spk = p2_sponge(DOM_SPEND_PK, &[sk]);
        let mut init_regs = [[F::ZERO; 8]; MAX_L2_REGS];
        init_regs[0] = sk;
        let witness = Fip114L2Witness {
            init_regs,
            digests: vec![],
            values: [0u128; MAX_L2_VALS],
            active_flag: false,
            merkle_paths: vec![],
        };
        let chain_id = 4314u64;
        let contract = [0x99u8; 32];
        let (proof_v2, env_v2, _desc_v2, vid_v2) =
            prove_fip114_l2_v2(&prog, &witness, &[spk], chain_id, &contract, [0x42; 32]).unwrap();
        assert!(verify_host_stark_with_l2_and_context(
            &vid_v2,
            &proof_v2,
            &env_v2,
            true,
            chain_id,
            &contract,
            true,
        ));
        // Wrong contract address MUST fail!
        let mut other_contract = contract;
        other_contract[0] ^= 1;
        assert!(!verify_host_stark_with_l2_and_context(
            &vid_v2,
            &proof_v2,
            &env_v2,
            true,
            chain_id,
            &other_contract,
            true,
        ));
        // Wrong chain_id MUST fail!
        assert!(!verify_host_stark_with_l2_and_context(
            &vid_v2,
            &proof_v2,
            &env_v2,
            true,
            chain_id + 1,
            &contract,
            true,
        ));
        // Legacy FTL2ST01 rejected when require_l2_v2 == true, accepted when false!
        let (proof_v1, env_v1, _desc_v1, vid_v1) =
            prove_fip114_l2(&prog, &witness, &[spk], [0x43; 32]).unwrap();
        assert_eq!(vid_v1, vid_v2);
        assert!(!verify_host_stark_with_l2_and_context(
            &vid_v1,
            &proof_v1,
            &env_v1,
            true,
            chain_id,
            &contract,
            true,
        ));
        assert!(verify_host_stark_with_l2_and_context(
            &vid_v1,
            &proof_v1,
            &env_v1,
            true,
            chain_id,
            &contract,
            false,
        ));
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    #[ignore]
    fn batch1024_stage_economics_and_verifier_id() {
        let econ = benchmark_koala_1024_stages().expect("batch1024 4-level recursion must succeed");
        println!("BATCH1024_ECON={}", serde_json::to_string(&econ).unwrap());
    }
}
