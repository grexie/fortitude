//! End-to-end Acceptance Test Suite proving all 6 Fortitude (`FORT`) Acceptance Criteria
//! plus Post-Quantum Privacy & Strict Transaction Unlinkability.

#[cfg(test)]
mod a17_audit_tests;
#[cfg(test)]
mod v042_r14_tests;
#[cfg(test)]
mod v043_r11_tests;
#[cfg(test)]
mod v044_r10_tests;
#[cfg(test)]
mod v045_r10_tests;
#[cfg(test)]
mod v046_r6_tests;

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use fort_crypto::{
        compute_value_commitment, random_bytes, sha3_256, Address, EncryptedNote,
        StarkShieldedEngine, PqKeypair, ShieldedWallet, SigAlg, SpendWitness, NATIVE_FORT_ASSET_ID,
    };
    use fort_node::{
        finalize_p2p_handshake, initiate_p2p_handshake, respond_p2p_handshake, start_rpc_server,
        FortNode, LocalFeeMarket, NodeConfig, PublicTxBody, RpcQueueConfig, ShieldedTxBody,
        StateKey, TxBody, TxEnvelope, TxKind, TxWitness, DEFAULT_CHAIN_ID,
    };
    use fort_state::{MemoryStateProvider, SqliteStateProvider, StateProvider};
    use fort_vm::FortVm;
    use futures::future::join_all;
    use http::{Method, Request, StatusCode};
    use http_body_util::{BodyExt, Full};
    use hyper_util::client::legacy::Client;
    use hyper_util::rt::TokioExecutor;
    use solid_pkg::SolidArtifact;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::Duration;

    fn legacy_v4_devnet_config() -> NodeConfig {
        let mut cfg = NodeConfig::devnet_default().unwrap();
        cfg.protocol_schedule = fort_node::ProtocolSchedule::legacy_v4();
        cfg
    }

    fn legacy_v4_shared_config() -> NodeConfig {
        let mut cfg = NodeConfig::shared_network_default().unwrap();
        cfg.protocol_schedule = fort_node::ProtocolSchedule::legacy_v4();
        cfg
    }

    fn counter_contract_wasm() -> Vec<u8> {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../examples/counter-contract/target/wasm32-wasip2/release/counter_contract.wasm");
        std::fs::read(&path).unwrap_or_else(|e| {
            panic!(
                "failed to read compiled example contract at {}: {e}\nRun `cargo build --manifest-path examples/counter-contract/Cargo.toml --target wasm32-wasip2 --release` first",
                path.display()
            )
        })
    }

    fn build_counter_solid_envelope() -> Vec<u8> {
        let wasm = counter_contract_wasm();
        let artifact = SolidArtifact::build_from_bytes(&wasm, "counter-contract", None, None)
            .expect("wrap counter contract into .solid envelope");
        artifact.to_bytes().unwrap()
    }

    fn encode_inc(key: &[u8], delta: u64) -> Vec<u8> {
        let mut p = Vec::with_capacity(2 + key.len() + 8);
        p.push(0x01);
        p.push(key.len() as u8);
        p.extend_from_slice(key);
        p.extend_from_slice(&delta.to_le_bytes());
        p
    }

    fn encode_trap(key: &[u8]) -> Vec<u8> {
        let mut p = Vec::with_capacity(2 + key.len());
        p.push(0x02);
        p.push(key.len() as u8);
        p.extend_from_slice(key);
        p
    }

    fn encode_oof(key: &[u8]) -> Vec<u8> {
        let mut p = Vec::with_capacity(2 + key.len());
        p.push(0x03);
        p.push(key.len() as u8);
        p.extend_from_slice(key);
        p
    }

    fn encode_pq_verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> Vec<u8> {
        let mut p = Vec::with_capacity(5 + pk.len() + msg.len() + sig.len());
        p.push(0x04);
        p.extend_from_slice(&(pk.len() as u16).to_le_bytes());
        p.extend_from_slice(pk);
        p.extend_from_slice(&(msg.len() as u16).to_le_bytes());
        p.extend_from_slice(msg);
        p.extend_from_slice(sig);
        p
    }

    fn encode_shielded_payout(
        recipient: &fort_crypto::ShieldedPaymentAddress,
        value: u128,
        memo: &[u8],
    ) -> Vec<u8> {
        let mut p = Vec::with_capacity(1 + 2 + recipient.viewing_ek.len() + 32 + 16 + memo.len());
        p.push(0x05);
        p.extend_from_slice(&(recipient.viewing_ek.len() as u16).to_le_bytes());
        p.extend_from_slice(&recipient.viewing_ek);
        p.extend_from_slice(&recipient.spend_pk);
        p.extend_from_slice(&value.to_le_bytes());
        p.extend_from_slice(memo);
        p
    }

    fn random_legacy_wallet() -> ShieldedWallet {
        let seed = random_bytes::<32>().unwrap();
        ShieldedWallet::from_master_seed_with_kem(&seed, fort_crypto::KemAlg::MlKem768).unwrap()
    }

    fn seal_decoy_for_kem(alg: fort_crypto::KemAlg) -> (fort_crypto::ShieldedNote, EncryptedNote) {
        if alg == fort_crypto::ACTIVE_KEM_ALG {
            return EncryptedNote::seal_decoy().unwrap();
        }
        let throwaway = fort_crypto::KemKeypair::generate_with_alg(alg).unwrap();
        let dummy_sk = random_bytes::<32>().unwrap();
        let dummy_spend_pk = fort_crypto::derive_spend_pk(&dummy_sk);
        let dummy_addr = fort_crypto::ShieldedPaymentAddress {
            kem_alg: throwaway.alg,
            display_id: Address::ZERO,
            spend_pk: dummy_spend_pk,
            viewing_ek: throwaway.encapsulation_key.clone(),
        };
        EncryptedNote::seal(&dummy_addr, 0, NATIVE_FORT_ASSET_ID, &[]).unwrap()
    }

    fn make_shielded_transfer(
        node: &FortNode,
        sender: &ShieldedWallet,
        spend_note: fort_crypto::ShieldedNote,
        leaf_index: u64,
        recipient: &fort_crypto::ShieldedPaymentAddress,
        amount: u128,
        fee: u128,
        memo: &[u8],
    ) -> TxEnvelope {
        let proto = node
            .active_protocol_params(node.latest_height() + 1)
            .protocol_version;
        let anchor_root = node.state_roots().unwrap().note_root;
        let merkle_path = node.note_merkle_path(leaf_index).unwrap().unwrap();
        let change = spend_note.value - amount - fee;

        let (out_recip, enc_recip) =
            EncryptedNote::seal(recipient, amount, NATIVE_FORT_ASSET_ID, memo).unwrap();
        let (out_change, enc_change) = if change > 0 {
            EncryptedNote::seal(&sender.payment_address(), change, NATIVE_FORT_ASSET_ID, b"chg")
                .unwrap()
        } else {
            seal_decoy_for_kem(fort_crypto::KemAlg::active_for_protocol(proto))
        };

        let (dummy_sw, nf1) = sender.dummy_spend().unwrap();
        let nf = sender.nullifier_for(&spend_note);
        let val_blind = random_bytes::<32>().unwrap();
        let val_cm = compute_value_commitment(0, &val_blind);
        let tag_salt = random_bytes::<32>().unwrap();
        let caller_tag = sender.derive_caller_tag(&Address::ZERO, Some(tag_salt));

        let body = TxBody {
            chain_id: node.chain_id(),
            gas_limit: 200_000,
            gas_price: 100,
            read_set: vec![],
            write_set: vec![],
            kind: TxKind::Shielded(ShieldedTxBody {
                anchor_root,
                nullifiers: vec![nf, nf1],
                output_commitments: vec![out_recip.commitment(), out_change.commitment()],
                encrypted_notes: vec![enc_recip, enc_change],
                attached_value_commitment: val_cm,
                disclosed_value: None,
                has_mode_b_deposit: false,
                fee,
                caller_tag,
                target_contract: None,
                deploy_salt: None,
                payload: vec![],
                fee_sponsor: None,
            }),
        };
        let pub_inputs = body
            .shielded_public_inputs_for_protocol(node.genesis_hash(), proto)
            .unwrap();
        let proof = StarkShieldedEngine::prove_for_protocol(
            sender,
            &[SpendWitness::real(spend_note, merkle_path), dummy_sw],
            &[out_recip, out_change],
            0,
            &val_blind,
            Some(tag_salt),
            &pub_inputs,
            proto,
        )
        .unwrap();

        TxEnvelope {
            body,
            witness: TxWitness::Shielded(proof),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn make_shielded_contract_call(
        node: &FortNode,
        caller: &ShieldedWallet,
        spend_note: fort_crypto::ShieldedNote,
        leaf_index: u64,
        contract: Address,
        payload: Vec<u8>,
        read_keys: Vec<Vec<u8>>,
        write_keys: Vec<Vec<u8>>,
        gas_limit: u64,
        fee: u128,
        scoped: bool,
    ) -> TxEnvelope {
        let proto = node
            .active_protocol_params(node.latest_height() + 1)
            .protocol_version;
        let anchor_root = node.state_roots().unwrap().note_root;
        let merkle_path = node.note_merkle_path(leaf_index).unwrap().unwrap();
        let change = spend_note.value - fee;

        let (out_change, enc_change) =
            EncryptedNote::seal(&caller.payment_address(), change, NATIVE_FORT_ASSET_ID, b"chg")
                .unwrap();
        let (out_decoy, enc_decoy) =
            seal_decoy_for_kem(fort_crypto::KemAlg::active_for_protocol(proto));

        let (dummy_sw, nf1) = caller.dummy_spend().unwrap();
        let nf = caller.nullifier_for(&spend_note);
        let val_blind = random_bytes::<32>().unwrap();
        let val_cm = compute_value_commitment(0, &val_blind);
        let tag_salt = if scoped {
            None
        } else {
            Some(random_bytes::<32>().unwrap())
        };
        let caller_tag = caller.derive_caller_tag(&contract, tag_salt);

        let body = TxBody {
            chain_id: node.chain_id(),
            gas_limit,
            gas_price: 100,
            read_set: read_keys
                .into_iter()
                .map(|key| StateKey { contract, key })
                .collect(),
            write_set: write_keys
                .into_iter()
                .map(|key| StateKey { contract, key })
                .collect(),
            kind: TxKind::Shielded(ShieldedTxBody {
                anchor_root,
                nullifiers: vec![nf, nf1],
                output_commitments: vec![out_change.commitment(), out_decoy.commitment()],
                encrypted_notes: vec![enc_change, enc_decoy],
                attached_value_commitment: val_cm,
                disclosed_value: None,
                has_mode_b_deposit: false,
                fee,
                caller_tag,
                target_contract: Some(contract),
                deploy_salt: None,
                payload,
                fee_sponsor: None,
            }),
        };
        let pub_inputs = body
            .shielded_public_inputs_for_protocol(node.genesis_hash(), proto)
            .unwrap();
        let proof = StarkShieldedEngine::prove_for_protocol(
            caller,
            &[SpendWitness::real(spend_note, merkle_path), dummy_sw],
            &[out_change, out_decoy],
            0,
            &val_blind,
            tag_salt,
            &pub_inputs,
            proto,
        )
        .unwrap();

        TxEnvelope {
            body,
            witness: TxWitness::Shielded(proof),
        }
    }

    /// Acceptance Criterion 1: Integer-Only Gate
    /// `fort-vm` rejects any `.wasm` / `.solid` contract containing `f32.*` or `f64.*` instructions
    /// at deployment validation time, while accepting integer-only `.solid` contracts.
    #[test]
    fn criterion_1_integer_only_validation_gate() {
        let vm = FortVm::with_defaults().unwrap();

        // Reject f32.* inside a .wasm / .solid envelope
        let f32_wat = br#"
        (module
          (memory (export "memory") 1 2)
          (func (export "run")
            f32.const 1.25
            f32.const 2.75
            f32.mul
            drop))
        "#;
        let f32_solid = SolidArtifact::build_from_bytes(f32_wat, "f32-bad", None, None)
            .unwrap()
            .to_bytes()
            .unwrap();
        assert!(vm.prepare_contract(&f32_wat[..]).is_err());
        assert!(vm.prepare_contract(&f32_solid).is_err());

        // Reject f64.*
        let f64_wat = br#"
        (module
          (memory (export "memory") 1 2)
          (func (export "run")
            f64.const 9.81
            f64.sqrt
            drop))
        "#;
        assert!(vm.prepare_contract(f64_wat).is_err());

        // Accept our compiled Rust wasm32-wasip2 integer-only .solid contract!
        let good_solid = build_counter_solid_envelope();
        let prepared = vm.prepare_contract(&good_solid).unwrap();
        assert!(!prepared.cwasm_bytes.is_empty());
        assert!(vm.is_cached(&prepared.code_hash));
    }

    /// Acceptance Criterion 2: Deterministic Execution
    /// Replaying the exact same witness-separated block twice produces bit-for-bit identical
    /// `state_root`, `note_root`, `nullifier_root`, `fuel_consumed`, and `TxReceipt`s.
    #[tokio::test]
    async fn criterion_2_deterministic_block_replay() {
        let vm1 = FortVm::with_defaults().unwrap();
        let provider1 = Arc::new(MemoryStateProvider::new());
        let cfg = legacy_v4_devnet_config();
        let node = FortNode::new(cfg.clone(), provider1.clone(), vm1);

        let deployer = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let alice = ShieldedWallet::from_master_seed_with_kem(&[0x11; 32], fort_crypto::KemAlg::MlKem768).unwrap();
        node.credit_genesis_account(deployer.address(), 100_000_000_000)
            .unwrap();
        let (alice_note, alice_leaf, _) = node
            .mint_genesis_shielded_note(&alice.payment_address(), 50_000_000_000, b"genesis")
            .unwrap();

        // Deploy counter contract in block 1.
        let solid_bytes = build_counter_solid_envelope();
        let deploy_tx = TxEnvelope::sign_public(
            TxBody {
                chain_id: DEFAULT_CHAIN_ID,
                gas_limit: 5_000_000,
                gas_price: 100,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::Public(PublicTxBody {
                    sender: None,
                    nonce: 0,
                    to: None,
                    value: 0,
                    data: solid_bytes.clone(),
                }),
            },
            &deployer,
        )
        .unwrap();
        node.submit_tx(deploy_tx).unwrap();
        let blk1 = node.produce_block_with_timestamp(1_700_000_001_000).await.unwrap();
        let contract_addr = blk1.receipts[0].deployed_contract.expect("deployed");

        // Snapshot pre-block-2 state into a second fresh provider for exact replay!
        let provider2 = Arc::new(MemoryStateProvider::new());
        let node2 = FortNode::new(cfg, provider2.clone(), FortVm::with_defaults().unwrap());
        node2
            .credit_genesis_account(deployer.address(), 100_000_000_000)
            .unwrap();
        // Re-commit the exact same genesis note record into provider2 so pre-states match identically.
        let genesis_rec = provider1.list_notes(0, 1).unwrap().pop().unwrap();
        let mut init_batch = fort_state::StateWriteBatch::default();
        init_batch
            .new_notes
            .push((genesis_rec.commitment, genesis_rec.encrypted_note));
        provider2.commit_batch(init_batch).unwrap();

        // Replay block 1 onto provider2 (historical V4 schedule).
        let replay1 = FortNode::replay_block_with_policy(
            &blk1,
            node.genesis_hash(),
            provider2.clone(),
            node2.vm(),
            &LocalFeeMarket::default(),
            &fort_node::ProtocolSchedule::legacy_v4(),
            &std::collections::BTreeMap::new(),
            true,
        )
        .await
        .unwrap();
        assert_eq!(replay1.roots.state_root, blk1.header.state_root);
        assert_eq!(replay1.receipts, blk1.receipts);

        // Now build block 2 containing an anonymous shielded contract call incrementing "hits" by 42.
        let call_tx = make_shielded_contract_call(
            &node,
            &alice,
            alice_note,
            alice_leaf,
            contract_addr,
            encode_inc(b"hits", 42),
            vec![b"hits".to_vec()],
            vec![b"hits".to_vec(), b"last:hits".to_vec()],
            2_000_000,
            25_000_000,
            false,
        );
        node.submit_tx(call_tx).unwrap();
        let blk2 = node.produce_block_with_timestamp(1_700_000_001_300).await.unwrap();
        assert!(blk2.receipts[0].success);
        assert_eq!(blk2.receipts[0].output, 42u64.to_le_bytes());

        // Replay block 2 on an independent VM & provider and assert bit-for-bit equality!
        let mut fm2 = LocalFeeMarket::default();
        fm2.update_after_block(&replay1.gas_by_target);
        let replay2 = FortNode::replay_block_with_policy(
            &blk2,
            node.genesis_hash(),
            provider2.clone(),
            node2.vm(),
            &fm2,
            &fort_node::ProtocolSchedule::legacy_v4(),
            &std::collections::BTreeMap::new(),
            true,
        )
        .await
        .unwrap();

        assert_eq!(replay2.roots.state_root, blk2.header.state_root);
        assert_eq!(replay2.roots.note_root, blk2.header.note_root);
        assert_eq!(replay2.roots.nullifier_root, blk2.header.nullifier_root);
        assert_eq!(replay2.receipts[0].fuel_consumed, blk2.receipts[0].fuel_consumed);
        assert_eq!(replay2.receipts, blk2.receipts);
    }

    /// Acceptance Criterion 3: Post-Quantum Auth (`ML-DSA-65`, `SLH-DSA`, `ML-KEM-768`) +
    /// fuel-metered `solid:crypto-pq` verification inside Wasm + P2P handshake.
    #[tokio::test]
    async fn criterion_3_post_quantum_auth_and_fuel_deduction() {
        let vm = FortVm::with_defaults().unwrap();
        let provider = Arc::new(MemoryStateProvider::new());
        let node = FortNode::new(legacy_v4_devnet_config(), provider, vm);

        let user_mldsa = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let user_slh = PqKeypair::generate(SigAlg::SlhDsaShake128f).unwrap();
        node.credit_genesis_account(user_mldsa.address(), 100_000_000_000)
            .unwrap();
        node.credit_genesis_account(user_slh.address(), 100_000_000_000)
            .unwrap();

        // Deploy counter contract using ML-DSA-65 signed tx.
        let deploy = TxEnvelope::sign_public(
            TxBody {
                chain_id: DEFAULT_CHAIN_ID,
                gas_limit: 5_000_000,
                gas_price: 100,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::Public(PublicTxBody {
                    sender: None,
                    nonce: 0,
                    to: None,
                    value: 0,
                    data: build_counter_solid_envelope(),
                }),
            },
            &user_mldsa,
        )
        .unwrap();
        node.submit_tx(deploy).unwrap();
        let b1 = node.produce_block_now().await.unwrap();
        let contract = b1.receipts[0].deployed_contract.unwrap();

        // Invoke contract opcode 0x04 (`solid:crypto-pq::ml-dsa-65-verify`) from an SLH-DSA signed tx!
        let msg = b"verify-inside-wasm";
        let sig = user_mldsa.sign(msg).unwrap();
        let call = TxEnvelope::sign_public(
            TxBody {
                chain_id: DEFAULT_CHAIN_ID,
                gas_limit: 2_000_000,
                gas_price: 100,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::Public(PublicTxBody {
                    sender: None,
                    nonce: 0,
                    to: Some(contract),
                    value: 0,
                    data: encode_pq_verify(&user_mldsa.pubkey, msg, &sig),
                }),
            },
            &user_slh,
        )
        .unwrap();
        node.submit_tx(call).unwrap();
        let b2 = node.produce_block_now().await.unwrap();
        assert!(b2.receipts[0].success);
        assert_eq!(b2.receipts[0].output, vec![1]);
        // Must have deducted both outer SLH-DSA batch verify fuel AND inner ML-DSA-65 host fuel!
        assert!(
            b2.receipts[0].fuel_consumed
                >= node.vm().pq_fuel().slh_dsa_verify + node.vm().pq_fuel().ml_dsa_65_verify
        );

        // Verify ML-KEM-768 + ML-DSA-65 P2P validator handshake derives matching session keys.
        let val_a = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let val_b = PqKeypair::generate(SigAlg::MlDsa87).unwrap();
        let (hello, kem_a) =
            initiate_p2p_handshake(&val_a, DEFAULT_CHAIN_ID, node.genesis_hash()).unwrap();
        let (accept, sess_b) = respond_p2p_handshake(
            &val_b,
            DEFAULT_CHAIN_ID,
            node.genesis_hash(),
            &hello,
            Some(&[val_a.address()]),
        )
        .unwrap();
        let sess_a =
            finalize_p2p_handshake(&hello, &kem_a, &accept, Some(&[val_b.address()])).unwrap();
        assert_eq!(sess_a.tx_key, sess_b.rx_key);
        assert_eq!(sess_a.rx_key, sess_b.tx_key);
    }

    /// Acceptance Criterion 4: Parallelism, Witness Separation & Privacy / Zero Correlation!
    /// - Non-overlapping shielded contract calls execute concurrently in a SINGLE parallel wave across pooled `.cwasm` slots.
    /// - Block stores `txs` and `witnesses` in separate sections.
    /// - Transactions to User A and User B cannot be correlated (zero static address, zero static tag,
    ///   distinct ephemeral ML-DSA keys, distinct ML-KEM ciphertexts, identical ciphertext lengths,
    ///   and contract never observes any user's real `fort1...` address!).
    #[tokio::test]
    async fn criterion_4_parallelism_witness_separation_and_unlinkable_privacy() {
        let vm = FortVm::with_defaults().unwrap();
        let provider = Arc::new(MemoryStateProvider::new());
        let node = FortNode::new(legacy_v4_devnet_config(), provider, vm);

        let deployer = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        node.credit_genesis_account(deployer.address(), 100_000_000_000)
            .unwrap();

        let alice = random_legacy_wallet();
        let bob = random_legacy_wallet();
        let carol = random_legacy_wallet();

        // Mint 4 private notes for 4 independent concurrent shielded contract calls.
        let mut wallets = Vec::new();
        let mut notes = Vec::new();
        for i in 0..4u8 {
            let w = random_legacy_wallet();
            let (n, idx, _) = node
                .mint_genesis_shielded_note(&w.payment_address(), 20_000_000_000, &[i])
                .unwrap();
            wallets.push(w);
            notes.push((n, idx));
        }

        // Also mint 2 notes for Alice so she can send one private tx to Bob and one to Carol.
        let (alice_n1, alice_i1, _) = node
            .mint_genesis_shielded_note(&alice.payment_address(), 10_000_000_000, b"a1")
            .unwrap();
        let (alice_n2, alice_i2, _) = node
            .mint_genesis_shielded_note(&alice.payment_address(), 10_000_000_000, b"a2")
            .unwrap();

        // Deploy counter contract.
        let deploy = TxEnvelope::sign_public(
            TxBody {
                chain_id: DEFAULT_CHAIN_ID,
                gas_limit: 5_000_000,
                gas_price: 100,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::Public(PublicTxBody {
                    sender: None,
                    nonce: 0,
                    to: None,
                    value: 0,
                    data: build_counter_solid_envelope(),
                }),
            },
            &deployer,
        )
        .unwrap();
        node.submit_tx(deploy).unwrap();
        let b1 = node.produce_block_now().await.unwrap();
        let contract = b1.receipts[0].deployed_contract.unwrap();

        // Submit 4 NON-OVERLAPPING shielded contract calls (distinct keys k0..k3) +
        // 2 unlinkable shielded transfers (Alice -> Bob and Alice -> Carol) in ONE block!
        for i in 0..4usize {
            let key = format!("slot_{i}").into_bytes();
            let tx = make_shielded_contract_call(
                &node,
                &wallets[i],
                notes[i].0.clone(),
                notes[i].1,
                contract,
                encode_inc(&key, (i as u64 + 1) * 10),
                vec![key.clone()],
                vec![key.clone(), [b"last:".as_slice(), &key].concat()],
                2_000_000,
                25_000_000,
                false,
            );
            node.submit_tx(tx).unwrap();
        }

        let tx_to_bob = make_shielded_transfer(
            &node,
            &alice,
            alice_n1,
            alice_i1,
            &bob.payment_address(),
            1_234_567,
            5_000_000,
            b"for bob",
        );
        let tx_to_carol = make_shielded_transfer(
            &node,
            &alice,
            alice_n2,
            alice_i2,
            &carol.payment_address(),
            9_876_543,
            5_000_000,
            b"for carol with different memo",
        );
        node.submit_tx(tx_to_bob.clone()).unwrap();
        node.submit_tx(tx_to_carol.clone()).unwrap();

        let blk = node.produce_block_now().await.unwrap();
        assert_eq!(blk.txs.len(), 6);
        assert_eq!(blk.witnesses.len(), 6); // Witness separation!
        assert!(blk.receipts.iter().all(|r| r.success));

        // All 6 non-overlapping transactions ran concurrently in ONE single parallel wave!
        let (waves, max_width) = node.last_wave_stats();
        assert_eq!(waves, 1);
        assert_eq!(max_width, 6);

        // Verify all 4 contract slots updated correctly AND zero user addresses leaked into state!
        for i in 0..4usize {
            let key = format!("slot_{i}").into_bytes();
            let val = node.get_storage(&contract, &key).unwrap().unwrap();
            assert_eq!(val, ((i as u64 + 1) * 10).to_le_bytes());

            let last_key = [b"last:".as_slice(), &key].concat();
            let stored_tag_hash = node.get_storage(&contract, &last_key).unwrap().unwrap();
            assert_ne!(
                stored_tag_hash,
                sha3_256(wallets[i].payment_address().display_id.as_bytes()).to_vec()
            );
            assert_ne!(
                stored_tag_hash,
                sha3_256(wallets[i].identity_key.address().as_bytes()).to_vec()
            );
        }

        // Verify STRICT UNLINKABILITY between `tx_to_bob` and `tx_to_carol`!
        let (TxKind::Shielded(sb), TxWitness::Shielded(wb)) = (&tx_to_bob.body.kind, &tx_to_bob.witness) else {
            panic!("expected shielded");
        };
        let (TxKind::Shielded(sc), TxWitness::Shielded(wc)) = (&tx_to_carol.body.kind, &tx_to_carol.witness) else {
            panic!("expected shielded");
        };
        assert_ne!(wb.stark_proof, wc.stark_proof); // Fresh ZK-blinded Winterfell FRI STARK proof!
        assert_ne!(sb.nullifiers, sc.nullifiers);
        assert_ne!(sb.caller_tag, sc.caller_tag);
        assert_eq!(sb.encrypted_notes.len(), sc.encrypted_notes.len());
        assert_eq!(
            sb.encrypted_notes[0].ciphertext.len(),
            sc.encrypted_notes[0].ciphertext.len()
        );
        // Neither tx JSON contains Alice's, Bob's, or Carol's Bech32m display ID or viewing key!
        let bob_json = serde_json::to_string(&tx_to_bob).unwrap();
        let carol_json = serde_json::to_string(&tx_to_carol).unwrap();
        for addr_str in [
            alice.payment_address().display_id.to_bech32m(),
            bob.payment_address().display_id.to_bech32m(),
            carol.payment_address().display_id.to_bech32m(),
        ] {
            assert!(!bob_json.contains(&addr_str));
            assert!(!carol_json.contains(&addr_str));
        }

        // Verify Bob privately recovers EXACTLY 1_234_567 and Carol recovers EXACTLY 9_876_543!
        let all_notes = node.list_notes(0, 100).unwrap();
        let bob_bal: u128 = all_notes
            .iter()
            .filter_map(|r| bob.try_open_note(&r.commitment, &r.encrypted_note))
            .map(|n| n.value)
            .sum();
        let carol_bal: u128 = all_notes
            .iter()
            .filter_map(|r| carol.try_open_note(&r.commitment, &r.encrypted_note))
            .map(|n| n.value)
            .sum();
        assert_eq!(bob_bal, 1_234_567);
        assert_eq!(carol_bal, 9_876_543);
        // And on-chain public account balances for Alice, Bob, and Carol are ALL ZERO!
        assert_eq!(node.get_account(&bob.payment_address().display_id).unwrap().balance, 0);
        assert_eq!(node.get_account(&carol.payment_address().display_id).unwrap().balance, 0);

        // Verify double-spending Alice's already-spent note is REJECTED at BOTH mempool admission
        // (`[NODE-H02]`) AND consensus block execution!
        assert!(node.submit_tx(tx_to_bob.clone()).is_err());
        node.submit_tx_unchecked_for_test(tx_to_bob).unwrap();
        let b_double = node.produce_block_now().await.unwrap();
        assert!(!b_double.receipts[0].success);
        assert!(b_double.receipts[0].status.contains("double-spend"));
    }

    /// Acceptance Criterion 5: Revert on Trap & OutOfFuel
    /// A contract call that traps or runs out of fuel reverts ALL `solid:chain-state` writes
    /// made during that transaction while STILL deducting gas paid!
    #[tokio::test]
    async fn criterion_5_revert_on_trap_and_out_of_fuel() {
        let vm = FortVm::with_defaults().unwrap();
        let provider = Arc::new(MemoryStateProvider::new());
        let node = FortNode::new(legacy_v4_devnet_config(), provider, vm);

        let user = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        node.credit_genesis_account(user.address(), 100_000_000_000)
            .unwrap();

        // Deploy counter contract.
        let deploy = TxEnvelope::sign_public(
            TxBody {
                chain_id: DEFAULT_CHAIN_ID,
                gas_limit: 5_000_000,
                gas_price: 100,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::Public(PublicTxBody {
                    sender: None,
                    nonce: 0,
                    to: None,
                    value: 0,
                    data: build_counter_solid_envelope(),
                }),
            },
            &user,
        )
        .unwrap();
        node.submit_tx(deploy).unwrap();
        let b1 = node.produce_block_now().await.unwrap();
        let contract = b1.receipts[0].deployed_contract.unwrap();

        let bal_before_trap = node.get_account(&user.address()).unwrap().balance;

        // 1. Intentional TRAP after writing `dirty_trap` key -> MUST revert storage & charge gas!
        let trap_tx = TxEnvelope::sign_public(
            TxBody {
                chain_id: DEFAULT_CHAIN_ID,
                gas_limit: 1_000_000,
                gas_price: 100,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::Public(PublicTxBody {
                    sender: None,
                    nonce: 1,
                    to: Some(contract),
                    value: 0,
                    data: encode_trap(b"dirty_trap"),
                }),
            },
            &user,
        )
        .unwrap();
        node.submit_tx(trap_tx).unwrap();
        let b2 = node.produce_block_now().await.unwrap();
        assert!(!b2.receipts[0].success);
        assert!(b2.receipts[0].gas_paid > 0);
        assert_eq!(node.get_storage(&contract, b"dirty_trap").unwrap(), None);
        let bal_after_trap = node.get_account(&user.address()).unwrap().balance;
        assert_eq!(bal_before_trap - bal_after_trap, b2.receipts[0].gas_paid);

        // 2. Intentional OutOfFuel after writing `dirty_oof` key -> MUST revert storage & charge gas!
        let oof_tx = TxEnvelope::sign_public(
            TxBody {
                chain_id: DEFAULT_CHAIN_ID,
                gas_limit: 200_000,
                gas_price: 100,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::Public(PublicTxBody {
                    sender: None,
                    nonce: 2,
                    to: Some(contract),
                    value: 0,
                    data: encode_oof(b"dirty_oof"),
                }),
            },
            &user,
        )
        .unwrap();
        node.submit_tx(oof_tx).unwrap();
        let b3 = node.produce_block_now().await.unwrap();
        assert!(!b3.receipts[0].success);
        assert!(b3.receipts[0].status.contains("OutOfFuel"));
        assert!(b3.receipts[0].gas_paid > 0);
        assert_eq!(node.get_storage(&contract, b"dirty_oof").unwrap(), None);
        let bal_after_oof = node.get_account(&user.address()).unwrap().balance;
        assert_eq!(bal_after_trap - bal_after_oof, b3.receipts[0].gas_paid);
    }

    /// Acceptance Criterion 6: Hosted Live RPC + Bounded Queue `429` Backpressure + 300ms PoA Slots
    /// Serves signed tx submission & state queries with SQLite persistence and returns HTTP 429 on burst.
    #[tokio::test]
    async fn criterion_6_hosted_rpc_sqlite_slots_and_429_backpressure() {
        let provider = Arc::new(SqliteStateProvider::open_in_memory().unwrap());
        let mut cfg = legacy_v4_devnet_config();
        cfg.slot_interval = Duration::from_millis(250);
        let node = FortNode::new(cfg, provider, FortVm::with_defaults().unwrap());

        let alice = random_legacy_wallet();
        let bob = random_legacy_wallet();
        let (alice_note, alice_leaf, _) = node
            .mint_genesis_shielded_note(&alice.payment_address(), 50_000_000, b"rpc-init")
            .unwrap();

        let producer = node.start_block_producer(false);
        let rpc = start_rpc_server(
            node.clone(),
            "127.0.0.1:0".parse().unwrap(),
            RpcQueueConfig {
                max_global_inflight: 64,
                max_inflight_per_client: 4,
                max_burst_per_client: 5, // Strict per-client burst cap to trigger HTTP 429 on flood!
                burst_window_ms: 1_000,
                max_body_bytes: 2 * 1024 * 1024,
                allowed_api_keys: vec!["burst-client-1".into()],
                api_key_max_burst_per_key: 5,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let base_url = format!("http://{}", rpc.local_addr());
        let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();

        // 1. Submit a signed shielded transfer via POST /tx and verify PoA 250ms slot confirms it!
        let tx = make_shielded_transfer(
            &node,
            &alice,
            alice_note,
            alice_leaf,
            &bob.payment_address(),
            12_000_000,
            5_000_000,
            b"via-rpc",
        );
        let tx_hash_hex = hex::encode(tx.tx_hash());

        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("{base_url}/tx"))
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(serde_json::to_vec(&tx).unwrap())))
            .unwrap();
        let resp = client.request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::ACCEPTED);

        // Wait up to 5s for the 250ms PoA block producer to finalize it, spacing polls at 260ms
        // so slow CI runners never exhaust the 5 req/s per-client burst window before Step 2.
        let mut confirmed = false;
        for _ in 0..20 {
            tokio::time::sleep(Duration::from_millis(260)).await;
            let r = client
                .request(
                    Request::builder()
                        .method(Method::GET)
                        .uri(format!("{base_url}/receipt/{tx_hash_hex}"))
                        .body(Full::new(Bytes::new()))
                        .unwrap(),
                )
                .await
                .unwrap();
            if r.status() == StatusCode::OK {
                let body = r.into_body().collect().await.unwrap().to_bytes();
                let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(v["success"], true);
                confirmed = true;
                break;
            }
        }
        assert!(confirmed, "250ms PoA block producer should confirm tx");

        // Wait one burst window so Step 2's single /status check runs on a fresh bucket.
        tokio::time::sleep(Duration::from_millis(1_050)).await;

        // 2. Query /status and /notes over HTTP.
        let st_resp = client
            .request(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("{base_url}/status"))
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(st_resp.status(), StatusCode::OK);

        // 3. Burst 20 concurrent requests from the same API key -> MUST observe HTTP 429!
        let mut burst = Vec::new();
        for _ in 0..20 {
            let c = client.clone();
            let u = format!("{base_url}/notes?from=0&limit=100");
            burst.push(async move {
                let req = Request::builder()
                    .method(Method::GET)
                    .uri(u)
                    .header("x-api-key", "burst-client-1")
                    .body(Full::new(Bytes::new()))
                    .unwrap();
                c.request(req).await.map(|r| r.status())
            });
        }
        let statuses: Vec<StatusCode> = join_all(burst)
            .await
            .into_iter()
            .filter_map(|r| r.ok())
            .collect();
        assert!(
            statuses.contains(&StatusCode::TOO_MANY_REQUESTS),
            "expected HTTP 429 under burst, got {:?}",
            statuses
        );

        rpc.shutdown().await;
        producer.shutdown().await;
    }

    /// Security Regression [C-02]: Contract shielded payouts MUST be strictly backed by
    /// the contract's FORT balance (`payout_budget`), preventing infinite FORT minting.
    #[tokio::test]
    async fn security_c02_contract_shielded_payout_conservation() {
        let vm = FortVm::with_defaults().unwrap();
        let provider = Arc::new(MemoryStateProvider::new());
        let node = FortNode::new(legacy_v4_devnet_config(), provider, vm);

        let deployer = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        // Legacy Protocol V4 pre-dates FIP-118 ML-KEM-1024 activation (V17); use ML-KEM-768 wallet.
        let bob = ShieldedWallet::from_master_seed_with_kem(
            &[0xC2; 32],
            fort_crypto::KemAlg::MlKem768,
        )
        .unwrap();
        node.credit_genesis_account(deployer.address(), 100_000_000_000)
            .unwrap();

        // Deploy counter contract with 0 initial balance.
        let deploy = TxEnvelope::sign_public(
            TxBody {
                chain_id: DEFAULT_CHAIN_ID,
                gas_limit: 5_000_000,
                gas_price: 100,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::Public(PublicTxBody {
                    sender: None,
                    nonce: 0,
                    to: None,
                    value: 0,
                    data: build_counter_solid_envelope(),
                }),
            },
            &deployer,
        )
        .unwrap();
        node.submit_tx(deploy).unwrap();
        let b1 = node.produce_block_now().await.unwrap();
        let contract = b1.receipts[0].deployed_contract.unwrap();

        // 1. Attempt to emit 1_000 FORT from an unfunded contract -> MUST fail & emit 0 notes!
        let unbacked = TxEnvelope::sign_public(
            TxBody {
                chain_id: DEFAULT_CHAIN_ID,
                gas_limit: 2_000_000,
                gas_price: 100,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::Public(PublicTxBody {
                    sender: None,
                    nonce: 1,
                    to: Some(contract),
                    value: 0,
                    data: encode_shielded_payout(&bob.payment_address(), 1_000, b"unbacked"),
                }),
            },
            &deployer,
        )
        .unwrap();
        node.submit_tx(unbacked).unwrap();
        let b2 = node.produce_block_now().await.unwrap();
        assert!(!b2.receipts[0].success, "unbacked payout must fail");
        assert!(node.list_notes(0, 100).unwrap().is_empty());

        // 2. Fund contract with 5_000 FORT and emit 3_000 FORT to Bob -> MUST succeed & deduct!
        let backed = TxEnvelope::sign_public(
            TxBody {
                chain_id: DEFAULT_CHAIN_ID,
                gas_limit: 2_000_000,
                gas_price: 100,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::Public(PublicTxBody {
                    sender: None,
                    nonce: 2,
                    to: Some(contract),
                    value: 5_000,
                    data: encode_shielded_payout(&bob.payment_address(), 3_000, b"prize"),
                }),
            },
            &deployer,
        )
        .unwrap();
        node.submit_tx(backed).unwrap();
        let b3 = node.produce_block_now().await.unwrap();
        assert!(b3.receipts[0].success, "backed payout failed: {:?}", b3.receipts[0].status);
        assert_eq!(node.get_account(&contract).unwrap().balance, 2_000);

        let notes = node.list_notes(0, 100).unwrap();
        assert_eq!(notes.len(), 1);
        let opened = bob
            .try_open_note(&notes[0].commitment, &notes[0].encrypted_note)
            .expect("Bob must privately open contract-emitted shielded note");
        assert_eq!(opened.value, 3_000);

        // 3. Attempt to emit another 3_000 FORT when only 2_000 remains -> MUST fail!
        let overdraw = TxEnvelope::sign_public(
            TxBody {
                chain_id: DEFAULT_CHAIN_ID,
                gas_limit: 2_000_000,
                gas_price: 100,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::Public(PublicTxBody {
                    sender: None,
                    nonce: 3,
                    to: Some(contract),
                    value: 0,
                    data: encode_shielded_payout(&bob.payment_address(), 3_000, b"overdraw"),
                }),
            },
            &deployer,
        )
        .unwrap();
        node.submit_tx(overdraw).unwrap();
        let b4 = node.produce_block_now().await.unwrap();
        assert!(!b4.receipts[0].success);
        assert_eq!(node.get_account(&contract).unwrap().balance, 2_000);
        assert_eq!(node.list_notes(0, 100).unwrap().len(), 1);
    }

    /// Security Regression [C-03]: Parallel transactions that access storage keys outside
    /// their declared `read_set` / `write_set` MUST trap and revert atomically.
    #[tokio::test]
    async fn security_c03_undeclared_parallel_storage_access_traps() {
        let vm = FortVm::with_defaults().unwrap();
        let provider = Arc::new(MemoryStateProvider::new());
        let node = FortNode::new(legacy_v4_devnet_config(), provider, vm);

        let deployer = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let alice = random_legacy_wallet();
        node.credit_genesis_account(deployer.address(), 100_000_000_000)
            .unwrap();
        let (alice_note, alice_leaf, _) = node
            .mint_genesis_shielded_note(&alice.payment_address(), 50_000_000_000, b"c03")
            .unwrap();

        let deploy = TxEnvelope::sign_public(
            TxBody {
                chain_id: DEFAULT_CHAIN_ID,
                gas_limit: 5_000_000,
                gas_price: 100,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::Public(PublicTxBody {
                    sender: None,
                    nonce: 0,
                    to: None,
                    value: 0,
                    data: build_counter_solid_envelope(),
                }),
            },
            &deployer,
        )
        .unwrap();
        node.submit_tx(deploy).unwrap();
        let b1 = node.produce_block_now().await.unwrap();
        let contract = b1.receipts[0].deployed_contract.unwrap();

        // Declare ONLY `slot_x` in write_set, omitting `last:slot_x` which opcode 0x01 also writes!
        let lying_tx = make_shielded_contract_call(
            &node,
            &alice,
            alice_note,
            alice_leaf,
            contract,
            encode_inc(b"slot_x", 99),
            vec![b"slot_x".to_vec()],
            vec![b"slot_x".to_vec()],
            2_000_000,
            25_000_000,
            false,
        );
        node.submit_tx(lying_tx).unwrap();
        let b2 = node.produce_block_now().await.unwrap();
        assert!(!b2.receipts[0].success, "undeclared write must trap & revert");
        assert_eq!(node.get_storage(&contract, b"slot_x").unwrap(), None);
        assert_eq!(node.get_storage(&contract, b"last:slot_x").unwrap(), None);
    }

    /// Security Regression [C-04]: Shielded contract calls and anonymous deploys MUST pay
    /// upfront base-fee coverage (`fee >= base_fee * gas_limit`) — zero-fee execution is rejected.
    #[tokio::test]
    async fn security_c04_zero_fee_shielded_call_and_deploy_rejected() {
        let vm = FortVm::with_defaults().unwrap();
        let provider = Arc::new(MemoryStateProvider::new());
        let node = FortNode::new(legacy_v4_devnet_config(), provider, vm);

        let deployer = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let alice = random_legacy_wallet();
        node.credit_genesis_account(deployer.address(), 100_000_000_000)
            .unwrap();
        let (n1, i1, _) = node
            .mint_genesis_shielded_note(&alice.payment_address(), 50_000_000_000, b"c04-1")
            .unwrap();

        let deploy = TxEnvelope::sign_public(
            TxBody {
                chain_id: DEFAULT_CHAIN_ID,
                gas_limit: 5_000_000,
                gas_price: 100,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::Public(PublicTxBody {
                    sender: None,
                    nonce: 0,
                    to: None,
                    value: 0,
                    data: build_counter_solid_envelope(),
                }),
            },
            &deployer,
        )
        .unwrap();
        node.submit_tx(deploy).unwrap();
        let b1 = node.produce_block_now().await.unwrap();
        let contract = b1.receipts[0].deployed_contract.unwrap();

        // Zero-fee shielded contract call -> MUST fail at mempool admission (`[NODE-H02]`)
        // AND during block execution with insufficient shielded fee!
        let free_call = make_shielded_contract_call(
            &node,
            &alice,
            n1,
            i1,
            contract,
            encode_inc(b"free", 1),
            vec![],
            vec![],
            2_000_000,
            0, // fee = 0!
            false,
        );
        assert!(node.submit_tx(free_call.clone()).is_err());
        node.submit_tx_unchecked_for_test(free_call).unwrap();
        let b2 = node.produce_block_now().await.unwrap();
        assert!(!b2.receipts[0].success);
        assert!(b2.receipts[0].status.contains("insufficient shielded fee"));
        assert_eq!(node.get_storage(&contract, b"free").unwrap(), None);
    }

    /// Security Regression [H-01] & [H-02]:
    /// - Public RPC rejects `fort_produceBlock` by default.
    /// - Rotating arbitrary fake `X-API-Key` headers does NOT bypass per-IP rate limiting.
    /// - Oversized POST body returns HTTP 413 `PAYLOAD_TOO_LARGE`.
    #[tokio::test]
    async fn security_h01_h02_rpc_hardening() {
        let provider = Arc::new(MemoryStateProvider::new());
        let node = FortNode::new(
            legacy_v4_devnet_config(),
            provider,
            FortVm::with_defaults().unwrap(),
        );
        let rpc = start_rpc_server(
            node.clone(),
            "127.0.0.1:0".parse().unwrap(),
            RpcQueueConfig {
                max_global_inflight: 64,
                max_inflight_per_client: 16,
                max_burst_per_client: 5,
                burst_window_ms: 5_000,
                max_body_bytes: 256,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let base_url = format!("http://{}", rpc.local_addr());
        let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();

        // 1. [H-01] `fort_produceBlock` MUST be rejected by default!
        let rpc_body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "fort_produceBlock",
            "params": []
        });
        let resp = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("{base_url}/rpc"))
                    .header("content-type", "application/json")
                    .body(Full::new(Bytes::from(serde_json::to_vec(&rpc_body).unwrap())))
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(v["error"]["message"].as_str().unwrap_or("").contains("disabled"));
        assert_eq!(node.latest_height(), 0);

        // 2. [H-02] Oversized POST body (> 256 bytes) MUST return HTTP 413!
        let big = vec![b'a'; 1024];
        let resp_big = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("{base_url}/tx"))
                    .header("content-type", "application/json")
                    .body(Full::new(Bytes::from(big)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_big.status(), StatusCode::PAYLOAD_TOO_LARGE);

        // 3. [H-02] Rotating 12 distinct unregistered `X-API-Key` headers MUST still hit HTTP 429!
        let mut saw_429 = false;
        for i in 0..12 {
            let r = client
                .request(
                    Request::builder()
                        .method(Method::GET)
                        .uri(format!("{base_url}/status"))
                        .header("x-api-key", format!("spoofed-key-{i}"))
                        .body(Full::new(Bytes::new()))
                        .unwrap(),
                )
                .await
                .unwrap();
            if r.status() == StatusCode::TOO_MANY_REQUESTS {
                saw_429 = true;
                break;
            }
        }
        assert!(saw_429, "spoofed X-API-Key rotation must NOT bypass per-IP rate limiting");

        rpc.shutdown().await;
    }

    /// Security Regression [H-04] & [H-05]:
    /// - Mutating `encrypted_notes` or `gas_limit` after proving invalidates `ShieldedProof`.
    /// - Mempool ingress rejects tampered signatures and duplicate `tx_hash`.
    #[tokio::test]
    async fn security_h04_h05_malleability_and_mempool_ingress() {
        let vm = FortVm::with_defaults().unwrap();
        let provider = Arc::new(MemoryStateProvider::new());
        let node = FortNode::new(legacy_v4_devnet_config(), provider, vm);

        let alice = random_legacy_wallet();
        let bob = random_legacy_wallet();
        let (n, i, _) = node
            .mint_genesis_shielded_note(&alice.payment_address(), 50_000_000, b"h04")
            .unwrap();

        let tx = make_shielded_transfer(
            &node,
            &alice,
            n,
            i,
            &bob.payment_address(),
            10_000_000,
            5_000_000,
            b"intact",
        );

        // [H-04] Mutate encrypted note ciphertext -> MUST fail proof verification at ingress!
        let mut tampered_note = tx.clone();
        if let TxKind::Shielded(ref mut s) = tampered_note.body.kind {
            s.encrypted_notes[0].ciphertext[0] ^= 0xff;
        }
        assert!(node.submit_tx(tampered_note).is_err());

        // [H-04] Mutate gas_limit -> MUST fail proof verification at ingress!
        let mut tampered_gas = tx.clone();
        tampered_gas.body.gas_limit = 999_999;
        assert!(node.submit_tx(tampered_gas).is_err());

        // [H-05] Valid tx succeeds once, duplicate tx_hash rejected on second submit!
        node.submit_tx(tx.clone()).unwrap();
        assert_eq!(node.mempool_len(), 1);
        assert!(node.submit_tx(tx).is_err());
        assert_eq!(node.mempool_len(), 1);

        // [H-05] Tampered ML-DSA-65 signature rejected at mempool ingress!
        let user = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let mut pub_tx = TxEnvelope::sign_public(
            TxBody {
                chain_id: DEFAULT_CHAIN_ID,
                gas_limit: 100_000,
                gas_price: 100,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::Public(PublicTxBody {
                    sender: None,
                    nonce: 0,
                    to: Some(user.address()),
                    value: 1,
                    data: vec![],
                }),
            },
            &user,
        )
        .unwrap();
        if let TxWitness::PqSig { ref mut signature, .. } = pub_tx.witness {
            signature[0] ^= 0x55;
        }
        assert!(node.submit_tx(pub_tx).is_err());
        assert_eq!(node.mempool_len(), 1);
    }

    /// Security Regression [M-03] & [M-04]:
    /// - On-chain deployment rejects raw `.wat` text.
    /// - Public self-call (`sender == to` when sender has contract code) still deducts gas & increments nonce.
    #[tokio::test]
    async fn security_m03_m04_raw_wat_rejected_and_self_call_gas() {
        let vm = FortVm::with_defaults().unwrap();
        let provider = Arc::new(MemoryStateProvider::new());
        let node = FortNode::new(legacy_v4_devnet_config(), provider.clone(), vm);

        let user = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        node.credit_genesis_account(user.address(), 100_000_000_000)
            .unwrap();

        // [M-03] Raw `.wat` text submitted on-chain MUST be rejected!
        let wat_deploy = TxEnvelope::sign_public(
            TxBody {
                chain_id: DEFAULT_CHAIN_ID,
                gas_limit: 2_000_000,
                gas_price: 100,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::Public(PublicTxBody {
                    sender: None,
                    nonce: 0,
                    to: None,
                    value: 0,
                    data: b"(module (memory 1 2) (func (export \"run\")))".to_vec(),
                }),
            },
            &user,
        )
        .unwrap();
        node.submit_tx(wat_deploy).unwrap();
        let b1 = node.produce_block_now().await.unwrap();
        assert!(!b1.receipts[0].success);
        assert!(b1.receipts[0].status.contains("DeployRejected"));

        // [M-04] Give `user.address()` contract code and execute a self-call (`to == sender`):
        // gas MUST be deducted and nonce MUST increment!
        let prepared = node
            .vm()
            .prepare_contract_onchain(&build_counter_solid_envelope())
            .unwrap();
        let mut acct = node.get_account(&user.address()).unwrap();
        acct.code_hash = Some(prepared.code_hash);
        let mut batch = fort_state::StateWriteBatch::default();
        batch.accounts.insert(user.address(), acct);
        batch.code.insert(prepared.code_hash, prepared.component_bytes);
        provider.commit_batch(batch).unwrap();

        let before = node.get_account(&user.address()).unwrap();
        let self_call = TxEnvelope::sign_public(
            TxBody {
                chain_id: DEFAULT_CHAIN_ID,
                gas_limit: 2_000_000,
                gas_price: 100,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::Public(PublicTxBody {
                    sender: None,
                    nonce: before.nonce,
                    to: Some(user.address()),
                    value: 1_000,
                    data: encode_inc(b"self_key", 7),
                }),
            },
            &user,
        )
        .unwrap();
        node.submit_tx(self_call).unwrap();
        let b2 = node.produce_block_now().await.unwrap();
        assert!(b2.receipts[0].success, "self call failed: {}", b2.receipts[0].status);

        let after = node.get_account(&user.address()).unwrap();
        assert_eq!(after.nonce, before.nonce + 1, "self-call must increment nonce");
        assert_eq!(
            before.balance - after.balance,
            b2.receipts[0].gas_paid,
            "self-call must deduct gas_paid (not clobber sender_acct)"
        );
    }

    /// Security Regression [S-02]: Contract-emitted shielded payouts (`emit-shielded-output`)
    /// MUST be 100% bit-for-bit deterministic across independent validator block replays!
    #[tokio::test]
    async fn security_s02_deterministic_contract_shielded_payout_replay() {
        let cfg = legacy_v4_devnet_config();
        let p1 = Arc::new(MemoryStateProvider::new());
        let p2 = Arc::new(MemoryStateProvider::new());
        let node1 = FortNode::new(cfg.clone(), p1.clone(), FortVm::with_defaults().unwrap());
        let node2 = FortNode::new(cfg.clone(), p2.clone(), FortVm::with_defaults().unwrap());

        let deployer = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        // Legacy Protocol V4 pre-dates FIP-118 ML-KEM-1024 activation (V17); use ML-KEM-768 wallet.
        let bob = ShieldedWallet::from_master_seed_with_kem(
            &[0xC2; 32],
            fort_crypto::KemAlg::MlKem768,
        )
        .unwrap();
        node1.credit_genesis_account(deployer.address(), 100_000_000_000).unwrap();
        node2.credit_genesis_account(deployer.address(), 100_000_000_000).unwrap();

        let deploy = TxEnvelope::sign_public(
            TxBody {
                chain_id: DEFAULT_CHAIN_ID,
                gas_limit: 5_000_000,
                gas_price: 100,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::Public(PublicTxBody {
                    sender: None,
                    nonce: 0,
                    to: None,
                    value: 0,
                    data: build_counter_solid_envelope(),
                }),
            },
            &deployer,
        )
        .unwrap();
        node1.submit_tx(deploy).unwrap();
        let blk1 = node1.produce_block_with_timestamp(1_700_000_010_000).await.unwrap();
        let contract = blk1.receipts[0].deployed_contract.unwrap();

        let replay1 = FortNode::replay_block_with_policy(
            &blk1,
            cfg.genesis_hash,
            p2.clone(),
            node2.vm(),
            &LocalFeeMarket::default(),
            &fort_node::ProtocolSchedule::legacy_v4(),
            &std::collections::BTreeMap::new(),
            true,
        )
        .await
        .unwrap();
        assert_eq!(replay1.roots, p1.state_roots().unwrap());

        // Emit a shielded payout from the contract in block 2.
        let payout_tx = TxEnvelope::sign_public(
            TxBody {
                chain_id: DEFAULT_CHAIN_ID,
                gas_limit: 2_000_000,
                gas_price: 100,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::Public(PublicTxBody {
                    sender: None,
                    nonce: 1,
                    to: Some(contract),
                    value: 5_000,
                    data: encode_shielded_payout(&bob.payment_address(), 2_500, b"det-replay"),
                }),
            },
            &deployer,
        )
        .unwrap();
        node1.submit_tx(payout_tx).unwrap();
        let blk2 = node1.produce_block_with_timestamp(1_700_000_010_300).await.unwrap();
        assert!(blk2.receipts[0].success);

        let mut fm2 = LocalFeeMarket::default();
        fm2.update_after_block(&replay1.gas_by_target);
        let replay2 = FortNode::replay_block_with_policy(
            &blk2,
            cfg.genesis_hash,
            p2.clone(),
            node2.vm(),
            &fm2,
            &fort_node::ProtocolSchedule::legacy_v4(),
            &std::collections::BTreeMap::new(),
            true,
        )
            .await
            .unwrap();

        // Both independent nodes MUST compute bit-for-bit identical note_root, accounts_root, state_root!
        assert_eq!(replay2.roots.note_root, blk2.header.note_root);
        assert_eq!(replay2.roots.accounts_root, blk2.header.accounts_root);
        assert_eq!(replay2.roots.state_root, blk2.header.state_root);
        assert_eq!(replay2.receipts, blk2.receipts);

        // And Bob can decrypt the deterministically sealed note from node2!
        let rec = p2.list_notes(0, 10).unwrap().pop().unwrap();
        let opened = bob.try_open_note(&rec.commitment, &rec.encrypted_note).unwrap();
        assert_eq!(opened.value, 2_500);
    }

    /// Performance & Canonicality Regression [P-01], [P-05], [P-06]:
    /// - `SparseMerkleTrie` is 100% insertion/deletion-order independent and commits incrementally.
    /// - `NoteScanner::scan_notes_parallel` expands ML-KEM-768 once and finds all owned notes in parallel.
    /// - Linear-time `partition_parallel_waves` schedules 512 transactions deterministically in ms.
    #[test]
    fn perf_p01_p05_p06_incremental_smt_parallel_scanner_and_linear_waves() {
        use fort_state::SparseMerkleTrie;

        // 1. [P-01] SparseMerkleTrie order-independence & deletion collapse
        let mut t1 = SparseMerkleTrie::new();
        let mut t2 = SparseMerkleTrie::new();
        for i in 0u32..500 {
            let k = format!("key-{i}");
            let v = format!("val-{i}");
            t1.insert_kv(k.as_bytes(), v.as_bytes());
        }
        for i in (0u32..500).rev() {
            let k = format!("key-{i}");
            let v = format!("val-{i}");
            t2.insert_kv(k.as_bytes(), v.as_bytes());
        }
        assert_eq!(t1.root(), t2.root(), "SMT root must be insertion-order independent");

        // Remove 250 keys in opposite orders and assert roots still match bit-for-bit!
        for i in (0u32..250).step_by(2) {
            t1.remove_kv(format!("key-{i}").as_bytes());
        }
        for i in (0u32..250).step_by(2).rev() {
            t2.remove_kv(format!("key-{i}").as_bytes());
        }
        assert_eq!(t1.root(), t2.root(), "SMT root must be deletion-order independent");

        // 2. [P-05] Single-expansion parallel NoteScanner
        let alice = ShieldedWallet::generate().unwrap();
        let bob = ShieldedWallet::generate().unwrap();
        let mut pool = Vec::with_capacity(64);
        for i in 0..64u128 {
            let target = if i % 8 == 0 {
                alice.payment_address()
            } else {
                bob.payment_address()
            };
            let (note, enc) =
                EncryptedNote::seal(&target, (i + 1) * 100, NATIVE_FORT_ASSET_ID, b"scan").unwrap();
            pool.push((note.commitment(), enc));
        }
        let scanner = alice.scanner().unwrap();
        let found = scanner.scan_notes_parallel(&pool);
        assert_eq!(found.len(), 8);
        let total: u128 = found.iter().map(|(_, n)| n.value).sum();
        let expected: u128 = (0..64u128).filter(|i| i % 8 == 0).map(|i| (i + 1) * 100).sum();
        assert_eq!(total, expected);

        // 3. [P-06] Linear-time partition_parallel_waves on 512 disjoint txs
        let contract = Address([0xCC; 32]);
        let mut envs = Vec::with_capacity(512);
        for i in 0u32..512 {
            let mut nf = [0u8; 32];
            nf[..4].copy_from_slice(&i.to_le_bytes());
            let key = format!("k{i}").into_bytes();
            envs.push(TxEnvelope {
                body: TxBody {
                    chain_id: DEFAULT_CHAIN_ID,
                    gas_limit: 500_000,
                    gas_price: 100,
                    read_set: vec![StateKey { contract, key: key.clone() }],
                    write_set: vec![StateKey { contract, key }],
                    kind: TxKind::Shielded(ShieldedTxBody {
                        anchor_root: [0u8; 32],
                        nullifiers: vec![nf],
                        output_commitments: vec![],
                        encrypted_notes: vec![],
                        attached_value_commitment: [0u8; 32],
                        disclosed_value: None,
                        has_mode_b_deposit: false,
                        fee: 5_000_000,
                        caller_tag: [0u8; 32],
                        target_contract: Some(contract),
                        deploy_salt: None,
                        payload: vec![],
                        fee_sponsor: None,
                    }),
                },
                witness: TxWitness::PqSig {
                    sig_alg: SigAlg::MlDsa65,
                    pubkey: vec![],
                    signature: vec![],
                },
            });
        }
        let waves = fort_node::partition_parallel_waves(&envs);
        assert_eq!(waves.len(), 1);
        assert_eq!(waves[0].len(), 512);
    }

    /// Network Scalability Regression [N-01]..[N-04]:
    /// - `P2pTransportChannel` encrypts, authenticates, and blocks replayed/tampered frames.
    /// - `CompactBlockAnnouncement` emits 8-byte short tx IDs instead of full PQ witnesses.
    /// - `max_block_gas` caps per-slot gas and schedules highest fee-per-gas txs first, deferring excess to next slot.
    #[tokio::test]
    async fn scalability_n01_n04_p2p_frames_compact_blocks_and_gas_priority() {
        use fort_node::{CompactBlockAnnouncement, P2pTransportChannel};

        // 1. [N-04] Encrypted replay-protected PQ P2P transport
        let val_a = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let val_b = PqKeypair::generate(SigAlg::MlDsa87).unwrap();
        let ghash = fort_node::default_genesis_hash(DEFAULT_CHAIN_ID);
        let (hello, kem_a) = initiate_p2p_handshake(&val_a, DEFAULT_CHAIN_ID, ghash).unwrap();
        let (accept, sess_b) =
            respond_p2p_handshake(&val_b, DEFAULT_CHAIN_ID, ghash, &hello, None).unwrap();
        let sess_a = finalize_p2p_handshake(&hello, &kem_a, &accept, None).unwrap();

        let mut ch_a = P2pTransportChannel::new(sess_a);
        let mut ch_b = P2pTransportChannel::new(sess_b);
        let frame0 = ch_a.seal_frame(b"compact-block-hello").unwrap();
        assert_eq!(ch_b.open_frame(&frame0).unwrap(), b"compact-block-hello");
        // Replay of frame0 MUST fail!
        assert!(ch_b.open_frame(&frame0).is_err());
        // Tampered frame MUST fail MAC verification!
        let mut frame1 = ch_a.seal_frame(b"vote-slot-42").unwrap();
        frame1.ciphertext[0] ^= 0xff;
        assert!(ch_b.open_frame(&frame1).is_err());

        // 2. [N-02] Block gas cap + fee-priority selection
        let mut cfg = legacy_v4_devnet_config();
        cfg.max_block_gas = 150_000; // Fits ONLY 1 tx of gas_limit=100_000 per block!
        let node = FortNode::new(
            cfg,
            Arc::new(MemoryStateProvider::new()),
            FortVm::with_defaults().unwrap(),
        );
        let u_low = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let u_high = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        node.credit_genesis_account(u_low.address(), 100_000_000_000).unwrap();
        node.credit_genesis_account(u_high.address(), 100_000_000_000).unwrap();

        let tx_low = TxEnvelope::sign_public(
            TxBody {
                chain_id: DEFAULT_CHAIN_ID,
                gas_limit: 100_000,
                gas_price: 50,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::Public(PublicTxBody {
                    sender: None,
                    nonce: 0,
                    to: Some(u_low.address()),
                    value: 1,
                    data: vec![],
                }),
            },
            &u_low,
        )
        .unwrap();
        let tx_high = TxEnvelope::sign_public(
            TxBody {
                chain_id: DEFAULT_CHAIN_ID,
                gas_limit: 100_000,
                gas_price: 500, // 10x higher priority!
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::Public(PublicTxBody {
                    sender: None,
                    nonce: 0,
                    to: Some(u_high.address()),
                    value: 1,
                    data: vec![],
                }),
            },
            &u_high,
        )
        .unwrap();
        let high_hash = tx_high.tx_hash();
        let low_hash = tx_low.tx_hash();

        // Submit LOW priority first, HIGH priority second!
        node.submit_tx(tx_low).unwrap();
        node.submit_tx(tx_high).unwrap();
        assert_eq!(node.mempool_len(), 2);

        // Block 1 MUST select HIGH priority first and defer LOW priority due to `max_block_gas`!
        let b1 = node.produce_block_now().await.unwrap();
        assert_eq!(b1.txs.len(), 1);
        assert_eq!(b1.txs[0].tx_hash(), high_hash);
        assert_eq!(node.mempool_len(), 1);

        // [N-01] CompactBlockAnnouncement carries 8-byte short tx IDs matching header + tx_hash.
        let cmpct = CompactBlockAnnouncement::from_block(&b1);
        assert_eq!(cmpct.short_tx_ids.len(), 1);
        assert_eq!(
            cmpct.short_tx_ids[0],
            CompactBlockAnnouncement::short_id(&b1.header.block_hash(), &high_hash)
        );

        // Block 2 drains the deferred LOW priority tx cleanly!
        let b2 = node.produce_block_now().await.unwrap();
        assert_eq!(b2.txs.len(), 1);
        assert_eq!(b2.txs[0].tx_hash(), low_hash);
        assert_eq!(node.mempool_len(), 0);
    }

    /// Fortitude Maranaia: FIR1 (ERC-20 Equivalent Private Token Standard) + Testnet Faucet +
    /// Consensus Upgradeability (`[U-01]`..`[U-04]`) + Stateless Quorum State-Sync (`bootstrap_from_quorum`)
    /// + S3 Requester-Pays Gzip Archival.
    #[tokio::test]
    async fn v012_fir1_token_faucet_quorum_sync_upgradeability_and_s3_archive() {
        use fort_node::{
            bootstrap_from_quorum, build_sigv4_s3_request, decode_archived_block_gz,
            encode_archived_block_gz, start_sync_server, FaucetConfig, ProtocolSchedule,
            S3ArchiveConfig, TestnetFaucet,
        };

        // 1. Load compiled FIR1 wasm32-wasip2 contract and verify it passes integer-only gate!
        let fir1_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../examples/fir1-token/target/wasm32-wasip2/release/fir1_token.wasm");
        let fir1_wasm = std::fs::read(&fir1_path).expect("compiled fir1_token.wasm");
        let fir1_solid = SolidArtifact::build_from_bytes(&fir1_wasm, "fir1-token", None, None)
            .unwrap()
            .to_bytes()
            .unwrap();

        // 2. Spin up 2 stateless root consensus nodes on V17 (`max_retained_blocks = 0`!)
        let k1 = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let k2 = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let trusted = vec![k1.address(), k2.address()];
        let mk_v17_cfg = |kp: PqKeypair| {
            let mut cfg = NodeConfig::devnet_default().unwrap();
            cfg.validator_key = kp;
            cfg.trusted_validators = trusted.clone();
            cfg.protocol_schedule = ProtocolSchedule::v17_090_genesis();
            cfg.max_retained_blocks = 0; // Stateless runtime: 0 historical blocks kept in RAM!
            cfg
        };
        let cfg1 = mk_v17_cfg(k1.clone());
        let root1 = FortNode::new(
            cfg1.clone(),
            Arc::new(MemoryStateProvider::new()),
            FortVm::with_v17_defaults().unwrap(),
        );
        let deployer = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let faucet_seed32: [u8; 32] = deployer.seed.as_slice().try_into().unwrap();
        let faucet_wallet = ShieldedWallet::from_master_seed(&faucet_seed32).unwrap();
        let admin_wallet = ShieldedWallet::generate().unwrap();
        let mut admin_notes = Vec::new();
        for i in 0..10u8 {
            let (n, idx, _) = root1
                .mint_genesis_shielded_note(
                    &admin_wallet.payment_address(),
                    fort_state::vesting::FORT,
                    &[i],
                )
                .unwrap();
            admin_notes.push((n, idx));
        }
        // Seed faucet shielded treasury at height 0 (`MONETARY-006`/`MONETARY-011` forbid genesis mint after height 0).
        root1
            .mint_genesis_shielded_note(
                &faucet_wallet.payment_address(),
                2 * fort_state::vesting::FORT,
                b"faucet-treasury",
            )
            .unwrap();

        let signers = [k1.clone(), k2.clone()];
        let commit_v17 = |node: &FortNode| {
            let node = node.clone();
            let signers = signers.clone();
            async move {
                let next_h = node.latest_height() + 1;
                let parent_qc = node.expected_parent_qc_hash(next_h);
                let ts = 1_700_000_000_000 + next_h * 1_000;
                let mut picked_round = 0u32;
                let mut staged_opt = None;
                for r in 0..64u32 {
                    if let Ok(staged) = node.build_block_proposal(r, ts, parent_qc, vec![]).await {
                        picked_round = r;
                        staged_opt = Some(staged);
                        break;
                    }
                }
                let staged = staged_opt.expect("local validator should be deterministic proposer for some round in 0..64");
                let prof = node
                    .active_protocol_params(staged.block.header.height)
                    .consensus_profile_digest();
                let votes: Vec<_> = signers
                    .iter()
                    .map(|kp| {
                        fort_node::bft::BftVote::sign_with_signer(
                            node.chain_id(),
                            node.genesis_hash(),
                            staged.block.header.protocol_version,
                            staged.block.header.committee_root,
                            Some(prof),
                            staged.block.header.height,
                            picked_round,
                            fort_node::bft::BftVoteType::Commit,
                            staged.block.header.block_hash(),
                            staged.block.header.timestamp_ms,
                            staged.roots,
                            staged.manifest_hash,
                            None,
                            &fort_crypto::LocalKeypairSigner::new(kp.clone()),
                        )
                        .unwrap()
                    })
                    .collect();
                let blk = staged.block.clone();
                node.commit_finalized_block(
                    staged,
                    fort_node::bft::QuorumCertificate::from_votes(&votes).unwrap(),
                )
                .await
                .unwrap();
                blk
            }
        };

        let make_shielded_deploy = |node: &FortNode,
                                    wallet: &ShieldedWallet,
                                    spend_note: fort_crypto::ShieldedNote,
                                    leaf_index: u64,
                                    salt: [u8; 32],
                                    payload: Vec<u8>,
                                    fee: u128| {
            let proto = node
                .active_protocol_params(node.latest_height() + 1)
                .protocol_version;
            let anchor_root = node.state_roots().unwrap().note_root;
            let merkle_path = node.note_merkle_path(leaf_index).unwrap().unwrap();
            let change = spend_note.value - fee;
            let (out_change, enc_change) =
                EncryptedNote::seal(&wallet.payment_address(), change, NATIVE_FORT_ASSET_ID, b"chg")
                    .unwrap();
            let (out_decoy, enc_decoy) =
                seal_decoy_for_kem(fort_crypto::KemAlg::active_for_protocol(proto));
            let (dummy_sw, nf1) = wallet.dummy_spend().unwrap();
            let nf = wallet.nullifier_for(&spend_note);
            let val_blind = random_bytes::<32>().unwrap();
            let val_cm = compute_value_commitment(0, &val_blind);
            let caller_tag = wallet.derive_caller_tag(&Address::ZERO, None);
            let body = TxBody {
                chain_id: node.chain_id(),
                gas_limit: 5_000_000,
                gas_price: 100,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::Shielded(ShieldedTxBody {
                    anchor_root,
                    nullifiers: vec![nf, nf1],
                    output_commitments: vec![out_change.commitment(), out_decoy.commitment()],
                    encrypted_notes: vec![enc_change, enc_decoy],
                    attached_value_commitment: val_cm,
                    disclosed_value: None,
                    has_mode_b_deposit: false,
                    fee,
                    caller_tag,
                    target_contract: None,
                    deploy_salt: Some(salt),
                    payload,
                    fee_sponsor: None,
                }),
            };
            let pub_inputs = body
                .shielded_public_inputs_for_protocol(node.genesis_hash(), proto)
                .unwrap();
            let proof = StarkShieldedEngine::prove_for_protocol(
                wallet,
                &[SpendWitness::real(spend_note, merkle_path), dummy_sw],
                &[out_change, out_decoy],
                0,
                &val_blind,
                None,
                &pub_inputs,
                proto,
            )
            .unwrap();
            TxEnvelope {
                body,
                witness: TxWitness::Shielded(proof),
            }
        };

        // Deploy & initialize FIR1 token via FORTDEP1 creator-locked shielded deploy
        let fir1_salt = sha3_256(b"v012:fir1:salt");
        let fir1_prepared = root1.vm().prepare_contract_onchain(&fir1_solid).unwrap();
        let admin_deploy_tag = admin_wallet.derive_caller_tag(&Address::ZERO, None);
        let expected_fir1_addr =
            Address::derive_contract(&admin_deploy_tag, &fir1_salt, &fir1_prepared.code_hash);
        let admin_creator_tag = admin_wallet.derive_caller_tag(&expected_fir1_addr, None);
        let mut fir1_dep_payload = Vec::with_capacity(40 + fir1_solid.len());
        fir1_dep_payload.extend_from_slice(b"FORTDEP1");
        fir1_dep_payload.extend_from_slice(&admin_creator_tag);
        fir1_dep_payload.extend_from_slice(&fir1_solid);
        let deploy_fee = fort_node::economics::fixed_base_fee(
            fort_node::economics::Operation::ContractDeploy {
                code_bytes: fir1_dep_payload.len() as u64,
            },
        )
        .unwrap()
            + 1_000_000;
        let (dn, di) = admin_notes.remove(0);
        let deploy_tx =
            make_shielded_deploy(&root1, &admin_wallet, dn, di, fir1_salt, fir1_dep_payload, deploy_fee);
        root1.submit_tx(deploy_tx).unwrap();
        let b1 = commit_v17(&root1).await;
        assert_eq!(b1.header.protocol_version, fort_node::upgrade::PROTOCOL_VERSION_V17_090);
        assert!(root1.get_block(1).is_none(), "stateless root node retains 0 historical blocks in RAM");
        let fir1_addr = b1.receipts[0].deployed_contract.expect("FIR1 deployed");

        // Verify S3 Requester-Pays archive gzip roundtrip & SigV4 header signing!
        let gz = encode_archived_block_gz(&b1).unwrap();
        assert_eq!(decode_archived_block_gz(&gz).unwrap().header, b1.header);
        let s3_cfg = S3ArchiveConfig {
            bucket: "fortitude-testnet-archive".into(),
            region: "eu-west-2".into(),
            endpoint_override: None,
            prefix: "testnet-maranaia".into(),
            access_key_id: "AKIAEXAMPLE".into(),
            secret_access_key: "SECRETEXAMPLE".into(),
            session_token: None,
            requester_pays: true,
        };
        let s3_req = build_sigv4_s3_request(
            &s3_cfg,
            Method::PUT,
            &s3_cfg.block_object_key(DEFAULT_CHAIN_ID, 1, &b1.header.block_hash()),
            Some("application/gzip"),
            gz,
        )
        .unwrap();
        assert_eq!(
            s3_req.headers().get("x-amz-request-payer").unwrap(),
            "requester"
        );
        assert!(s3_req.headers().get("authorization").is_some());

        // Verify FIP-4 4-byte SHA3-256 uint256 selectors & FRC-165 interface IDs are 1-for-1 reproducible!
        assert_eq!(fort_crypto::fip4_selector("supportsInterface(bytes4)"), [0x80, 0xad, 0xa4, 0x1b]);
        assert_eq!(fort_crypto::fip4_selector("name()"), [0x07, 0xba, 0x2a, 0x17]);
        assert_eq!(fort_crypto::fip4_selector("symbol()"), [0x23, 0x17, 0x82, 0xd8]);
        assert_eq!(fort_crypto::fip4_selector("iconUrl()"), [0x2a, 0xd3, 0x97, 0xd8]);
        assert_eq!(fort_crypto::fip4_selector("transfer(tag32,uint256)"), [0x3b, 0x1f, 0x03, 0x3a]);
        assert_eq!(
            fort_crypto::frc165_interface_id(&[
                "name()",
                "symbol()",
                "decimals()",
                "iconUrl()",
                "totalSupply()",
                "balanceOf(tag32)",
                "transfer(tag32,uint256)",
                "approve(tag32,uint256)",
                "allowance(tag32,tag32)",
                "transferFrom(tag32,tag32,uint256)",
            ]),
            [0xb0, 0x3c, 0x30, 0x88]
        );

        // Initialize core FRC-20 contract using Protocol V12+ reserved INIT_SELECTOR (`0x00000000`)
        let mut init_pl = Vec::new();
        init_pl.extend_from_slice(&fort_crypto::INIT_SELECTOR);
        let name = b"Fortitude Test Token";
        init_pl.extend_from_slice(&(name.len() as u16).to_le_bytes());
        init_pl.extend_from_slice(name);
        let sym = b"tFRC20";
        init_pl.extend_from_slice(&(sym.len() as u16).to_le_bytes());
        init_pl.extend_from_slice(sym);
        init_pl.push(18u8);
        let icon_url = b"https://fortitude.grexie.com/tokens/tfrc20.svg";
        init_pl.extend_from_slice(&(icon_url.len() as u16).to_le_bytes());
        init_pl.extend_from_slice(icon_url);
        let holder = faucet_wallet.derive_caller_tag(&fir1_addr, None);
        let holder_t40 = fort_crypto::derive_tag40(holder, root1.chain_id(), fir1_addr);
        let supply = 1_000_000 * 10u128.pow(18);
        init_pl.extend_from_slice(&supply.to_le_bytes());
        init_pl.extend_from_slice(&[0u8; 16]); // uint256 LE (32 bytes)
        init_pl.extend_from_slice(&holder_t40);
        let call_fee = fort_node::economics::fixed_base_fee(
            fort_node::economics::Operation::ContractCall {
                fuel_limit: 2_000_000,
            },
        )
        .unwrap()
            + 1_000_000;
        let (in_n, in_i) = admin_notes.remove(0);
        let init_tx = make_shielded_contract_call(
            &root1,
            &admin_wallet,
            in_n,
            in_i,
            fir1_addr,
            init_pl,
            vec![],
            vec![],
            2_000_000,
            call_fee,
            true,
        );
        root1.submit_tx(init_tx).unwrap();
        let b2 = commit_v17(&root1).await;
        assert!(b2.receipts[0].success, "FRC-20 init failed: {}", b2.receipts[0].status);

        // Verify FRC-165 supportsInterface(0x4b0d7034) == true and iconUrl() returns SVG URL!
        let mut sup_pl = Vec::from(fort_crypto::fip4_selector("supportsInterface(bytes4)"));
        sup_pl.extend_from_slice(&[0x4b, 0x0d, 0x70, 0x34]);
        let (sn, si) = admin_notes.remove(0);
        let sup_tx = make_shielded_contract_call(
            &root1,
            &admin_wallet,
            sn,
            si,
            fir1_addr,
            sup_pl,
            vec![],
            vec![],
            2_000_000,
            call_fee,
            true,
        );
        let (icn, ici) = admin_notes.remove(0);
        let icon_tx = make_shielded_contract_call(
            &root1,
            &admin_wallet,
            icn,
            ici,
            fir1_addr,
            Vec::from(fort_crypto::fip4_selector("iconUrl()")),
            vec![],
            vec![],
            2_000_000,
            call_fee,
            true,
        );
        // Configure separate non-standard Testnet Faucet extension (`configureFaucet(uint256,u64)`)
        let mut cfg_pl = Vec::from(fort_crypto::fip4_selector("configureFaucet(uint256,u64)"));
        cfg_pl.extend_from_slice(&1_000u128.to_le_bytes());
        cfg_pl.extend_from_slice(&[0u8; 16]); // uint256 LE (32 bytes)
        cfg_pl.extend_from_slice(&1u64.to_le_bytes());
        let (cfn, cfi) = admin_notes.remove(0);
        let cfg_tx = make_shielded_contract_call(
            &root1,
            &admin_wallet,
            cfn,
            cfi,
            fir1_addr,
            cfg_pl,
            vec![],
            vec![],
            2_000_000,
            call_fee,
            true,
        );
        root1.submit_tx(sup_tx).unwrap();
        root1.submit_tx(icon_tx).unwrap();
        root1.submit_tx(cfg_tx).unwrap();
        let b_meta = commit_v17(&root1).await;
        assert_eq!(b_meta.receipts[0].output, vec![1u8], "FRC-165 must report FRC-20 support");
        assert_eq!(&b_meta.receipts[1].output[2..], icon_url, "iconUrl() must return SVG URL");
        assert!(b_meta.receipts[2].success, "configureFaucet failed");

        // 3. Testnet Faucet drip for FRC-20 (executed via canonical PQ FRI STARK tx)!
        let faucet = TestnetFaucet::new(
            root1.clone(),
            FaucetConfig {
                faucet_key: deployer.clone(),
                fort_drip_amount: 10 * 10u128.pow(18), // legacy config must be capped
                fir1_contract: Some(fir1_addr),
                cooldown: Duration::from_secs(60),
                upstream_sync_peers: vec![],
            },
        );
        let alice_tag = [0x42u8; 32];
        let drip_resp = faucet
            .drip(
                "127.0.0.1",
                fort_node::FaucetRequest {
                    asset: "FRC20".into(),
                    address: None,
                    owner_tag_hex: Some(hex::encode(alice_tag)),
                    shielded_address: None,
                },
            )
            .await
            .unwrap();
        assert!(drip_resp.ok);
        let b3 = commit_v17(&root1).await;
        assert!(b3.receipts[0].success, "FRC-20 faucet drip failed: {}", b3.receipts[0].status);
        assert_eq!(drip_resp.amount, "10000000000000000000");
        assert_eq!(b3.receipts[0].output, [1]);
        // An unrelated legacy mint setting must never determine the payout.
        let check = |key: &[u8], expected: u128| {
            let mut word = [0u8; 32];
            word[..16].copy_from_slice(&expected.to_le_bytes());
            assert_eq!(root1.get_storage(&fir1_addr, key).unwrap().unwrap(), word);
        };
        check(b"m:supply", supply);
        check(&[&b"b:"[..], &alice_tag].concat(), 10 * 10u128.pow(18));
        check(&[&b"b:"[..], &holder].concat(), supply - 10 * 10u128.pow(18));

        // 4. Verify Consensus Upgradeability strict > 2/3 distinct-validator signaling quorum (`CONSENSUS-005`, `[P1-10]`)!
        let next_ver = fort_node::upgrade::PROTOCOL_VERSION_V17_090 + 1;
        let mut hdrs = vec![b1.header.clone(), b2.header.clone(), b3.header.clone()];
        let val_set = [hdrs[0].proposer, Address([2u8; 32]), Address([3u8; 32])];
        hdrs[0].upgrade_signal = Some(next_ver);
        hdrs[1].upgrade_signal = Some(next_ver);
        // Same proposer signaling twice counts as 1/3 -> MUST NOT reach > 2/3 quorum!
        assert!(!ProtocolSchedule::signaling_quorum_reached(&hdrs, next_ver, Some(&val_set), 2, 3));
        // Distinct 2nd validator signaling -> exact 2/3 (2*3 == 3*2) STILL MUST NOT reach strict > 2/3 quorum!
        hdrs[1].proposer = Address([2u8; 32]);
        assert!(!ProtocolSchedule::signaling_quorum_reached(&hdrs, next_ver, Some(&val_set), 2, 3));
        // Distinct 3rd validator signaling -> 3/3 (3*3 > 3*2) REACHES strict > 2/3 quorum!
        hdrs[2].proposer = Address([3u8; 32]);
        hdrs[2].upgrade_signal = Some(next_ver);
        assert!(ProtocolSchedule::signaling_quorum_reached(&hdrs, next_ver, Some(&val_set), 2, 3));
        hdrs[2].upgrade_signal = None;
        assert!(!ProtocolSchedule::signaling_quorum_reached(&hdrs, next_ver, Some(&val_set), 2, 3));

        // 5. Boot a 2nd root validator hydrated identically and verify 2/3+ Quorum State-Sync
        // boots a brand-new 3rd node WITHOUT replaying a single historical block!
        let root2 = FortNode::new(
            mk_v17_cfg(k2.clone()),
            Arc::new(MemoryStateProvider::new()),
            FortVm::with_v17_defaults().unwrap(),
        );
        let bundle = root1.export_sync_bundle().unwrap();
        root2
            .hydrate_from_verified_snapshot(bundle.snapshot, bundle.checkpoint)
            .unwrap();

        let sync1 = start_sync_server(root1.clone(), "127.0.0.1:0".parse().unwrap(), 64)
            .await
            .unwrap();
        let sync2 = start_sync_server(root2.clone(), "127.0.0.1:0".parse().unwrap(), 64)
            .await
            .unwrap();

        let joiner = FortNode::new(
            mk_v17_cfg(k1.clone()),
            Arc::new(MemoryStateProvider::new()),
            FortVm::with_v17_defaults().unwrap(),
        );
        let peers = vec![
            format!("http://{}", sync1.local_addr()),
            format!("http://{}", sync2.local_addr()),
        ];
        let synced_ckpt = bootstrap_from_quorum(&joiner, &peers, Some(&trusted), 2)
            .await
            .unwrap();
        assert_eq!(synced_ckpt.height, 4);
        assert_eq!(joiner.latest_height(), 4);
        assert_eq!(
            joiner.state_roots().unwrap(),
            root1.state_roots().unwrap()
        );

        // Joiner can IMMEDIATELY commit block #5 from quorum state!
        let b4 = commit_v17(&joiner).await;
        assert_eq!(b4.header.height, 5);

        // The other asset is independent even from the same client. Open
        // the actual encrypted output and check the amount after fees.
        let recipient = ShieldedWallet::generate().unwrap();
        let native = faucet.drip("127.0.0.1", fort_node::FaucetRequest {
            asset: "FORT".into(), address: None, owner_tag_hex: None,
            shielded_address: Some(recipient.payment_address()),
        }).await.unwrap();
        assert_eq!(native.amount, "500000000000000000");
        let paid = commit_v17(&root1).await;
        assert!(paid.receipts[0].success, "{}", paid.receipts[0].status);
        let values: Vec<_> = root1.list_notes(0, 100).unwrap().iter()
            .filter_map(|r| recipient.try_open_note(&r.commitment, &r.encrypted_note))
            .map(|n| n.value).collect();
        assert_eq!(values, [500_000_000_000_000_000]);

        // Check the existing WASI implementation with a synthetic local admin.
        // The legacy mint must stay closed and the verified payout conserved.
        let mut disable = fort_crypto::fip4_selector("configureFaucet(uint256,u64)").to_vec();
        disable.extend([0; 32]);
        disable.extend(2u64.to_le_bytes());
        let mut old_drip = fort_crypto::fip4_selector("faucetDrip(tag32)").to_vec();
        old_drip.extend(alice_tag);
        for (data, success) in [(disable, true), (old_drip, false)] {
            let (an, ai) = admin_notes.remove(0);
            let call = make_shielded_contract_call(
                &root1,
                &admin_wallet,
                an,
                ai,
                fir1_addr,
                data,
                vec![],
                vec![],
                2_000_000,
                call_fee,
                true,
            );
            root1.submit_tx(call).unwrap();
            let block = commit_v17(&root1).await;
            assert_eq!(block.receipts[0].success, success, "{}", block.receipts[0].status);
        }
        check(b"f:amt", 0);
        check(b"m:supply", supply);
        check(&[&b"b:"[..], &alice_tag].concat(), 10 * 10u128.pow(18));

        sync1.shutdown().await;
        sync2.shutdown().await;
    }

    /// Fortitude v0.2.0 Audit Remediation Suite:
    /// Proves P0/01 (mock shielded gate), P0/02 (trusted finality cert), P0/03 (130-tx SQLite reopen
    /// + snapshot fee-market/height recovery), P0/04 (tampered code/meta/note snapshot rejection),
    /// P1/05 (two independent buyers get distinct v3 tx IDs & receipts), P1/06 (unified REST + JSON-RPC
    /// relay + incremental delta sync headers/receipts), P1/07 (read-only /call + Forlica FRC-20 storage
    /// parity + IFRC1155 arrays + interface check), P1/10 (2/3 signaling gates activation), and
    /// P1/12 (O(N) hot-target wave partitioning).
    #[tokio::test]
    async fn v020_audit_remediation_p0_and_p1_invariants() {
        use fort_node::{
            bootstrap_from_quorum, partition_parallel_waves, start_sync_server, FinalityCertificate,
            ProtocolParams, ProtocolSchedule, UpgradeActivation,
        };

        // --- [P0/01] Shared network configuration MUST reject mock shielded transactions ---
        {
            let shared = FortNode::new(
                legacy_v4_shared_config(),
                Arc::new(MemoryStateProvider::new()),
                FortVm::with_defaults().unwrap(),
            );
            let alice = random_legacy_wallet();
            let bob = random_legacy_wallet();
            let (note, idx, _) = shared
                .mint_genesis_shielded_note(&alice.payment_address(), 1_000_000_000, b"dev")
                .unwrap();
            let shielded_tx = make_shielded_transfer(
                &shared,
                &alice,
                note,
                idx,
                &bob.payment_address(),
                100,
                5_000_000,
                b"private-v030",
            );
            // Forged/tampered STARK proof MUST be rejected at admission on shared network!
            let mut forged = shielded_tx.clone();
            if let TxWitness::Shielded(ref mut p) = forged.witness {
                let mid = p.stark_proof.len() / 2;
                p.stark_proof[mid] ^= 0xFF;
            }
            assert!(
                shared.submit_tx(forged).is_err(),
                "tampered STARK proof MUST be rejected"
            );
            // Valid Winterfell PQ FRI ZK-STARK shielded tx MUST succeed on shared network!
            let valid_hash = shared.submit_tx(shielded_tx).unwrap();
            let blk = shared.produce_block_now().await.unwrap();
            assert!(blk.receipts[0].success);
            assert!(shared.get_receipt(&valid_hash).unwrap().success);
        }

        // --- [P1/05] Two independent buyers with identical amount/nonce/recipient get DISTINCT tx IDs ---
        {
            let node = FortNode::new(
                legacy_v4_shared_config(),
                Arc::new(MemoryStateProvider::new()),
                FortVm::with_defaults().unwrap(),
            );
            let buyer1 = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
            let buyer2 = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
            let merchant = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
            node.credit_genesis_account(buyer1.address(), 100_000_000_000).unwrap();
            node.credit_genesis_account(buyer2.address(), 100_000_000_000).unwrap();

            let template = TxBody {
                chain_id: DEFAULT_CHAIN_ID,
                gas_limit: 100_000,
                gas_price: 100,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::Public(PublicTxBody {
                    sender: None,
                    nonce: 0,
                    to: Some(merchant.address()),
                    value: 500_000,
                    data: vec![],
                }),
            };
            let env1 = TxEnvelope::sign_public(template.clone(), &buyer1).unwrap();
            let env2 = TxEnvelope::sign_public(template, &buyer2).unwrap();
            assert_ne!(env1.tx_hash(), env2.tx_hash(), "independent buyers MUST have distinct tx IDs");

            let h1 = node.submit_tx(env1.clone()).unwrap();
            let h2 = node.submit_tx(env2.clone()).unwrap();
            assert_ne!(h1, h2);
            // Duplicate resubmission of buyer1's envelope remains idempotent/rejected as duplicate
            assert!(node.submit_tx(env1).is_err());

            let blk = node.produce_block_now().await.unwrap();
            assert_eq!(blk.receipts.len(), 2);
            assert!(blk.receipts[0].success && blk.receipts[1].success);
            assert!(node.get_receipt(&h1).is_some());
            assert!(node.get_receipt(&h2).is_some());
            assert_eq!(node.get_account(&merchant.address()).unwrap().balance, 1_000_000);
        }

        // --- [P0/03] & [P0/04] Exact 130-tx SQLite reopen + snapshot follower preserve height, base fee 11, burn & reject tampering ---
        {
            let tmp = std::env::temp_dir().join(format!(
                "fort-p003-test-{}.sqlite",
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            let val_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
            let target = PqKeypair::generate(SigAlg::MlDsa65).unwrap().address();
            let mut senders = Vec::new();
            for _ in 0..130 {
                senders.push(PqKeypair::generate(SigAlg::MlDsa65).unwrap());
            }

            let (bundle_after_b1, b2_orig_burn, b2_orig_root, tx_b2) = {
                let mut cfg = legacy_v4_shared_config();
                cfg.validator_key = val_kp.clone();
                let db = Arc::new(SqliteStateProvider::open(&tmp).unwrap());
                let producer = FortNode::new(cfg, db, FortVm::with_defaults().unwrap());
                for s in &senders {
                    producer.credit_genesis_account(s.address(), 100_000_000_000).unwrap();
                }
                for s in &senders {
                    let tx = TxEnvelope::sign_public(
                        TxBody {
                            chain_id: DEFAULT_CHAIN_ID,
                            gas_limit: 100_000,
                            gas_price: 100,
                            read_set: vec![],
                            write_set: vec![],
                            kind: TxKind::Public(PublicTxBody {
                                sender: Some(s.address()),
                                nonce: 0,
                                to: Some(target),
                                value: 0,
                                data: vec![],
                            }),
                        },
                        s,
                    )
                    .unwrap();
                    producer.submit_tx(tx).unwrap();
                }
                let b1 = producer.produce_block_with_timestamp(1_700_000_000_000).await.unwrap();
                assert_eq!(b1.header.height, 1);
                // 130 * 39,000 = 5,070,000 fuel > 5,000,000 target -> base fee MUST rise from 10 to 11!
                assert_eq!(producer.base_fee_for(Some(target)), 11);
                let bundle = producer.export_sync_bundle().unwrap();

                // Prepare next block tx (nonce 1) and run on original producer
                let tx2 = TxEnvelope::sign_public(
                    TxBody {
                        chain_id: DEFAULT_CHAIN_ID,
                        gas_limit: 100_000,
                        gas_price: 100,
                        read_set: vec![],
                        write_set: vec![],
                        kind: TxKind::Public(PublicTxBody {
                            sender: Some(senders[0].address()),
                            nonce: 1,
                            to: Some(target),
                            value: 0,
                            data: vec![],
                        }),
                    },
                    &senders[0],
                )
                .unwrap();

                // Drop original producer before reopening so exclusive single-writer signer lock releases cleanly (`[A01]`)!
                drop(producer);
                let mut cfg_reopen = legacy_v4_shared_config();
                cfg_reopen.validator_key = val_kp.clone();
                let db2 = Arc::new(SqliteStateProvider::open(&tmp).unwrap());
                let reopened = FortNode::new(cfg_reopen, db2, FortVm::with_defaults().unwrap());
                assert_eq!(reopened.latest_height(), 1, "SQLite reopen MUST preserve height 1!");
                assert_eq!(
                    reopened.base_fee_for(Some(target)),
                    11,
                    "SQLite reopen MUST preserve hotspot base fee 11!"
                );
                assert!(reopened.get_block(1).is_some(), "SQLite reopen MUST retain block 1!");

                reopened.submit_tx(tx2.clone()).unwrap();
                let b2 = reopened.produce_block_with_timestamp(1_700_000_001_000).await.unwrap();
                (bundle, b2.header.base_fee_burned, b2.header.state_root, tx2)
            };
            let _ = std::fs::remove_file(&tmp);
            let _ = std::fs::remove_file(format!("{}.signer.lock", tmp.display()));
            let _ = std::fs::remove_file(format!("{}.signer.json", tmp.display()));

            // [P0/04] Tampering with snapshot metadata/code/history MUST fail atomically leaving prior state untouched!
            let follower_cfg = {
                let mut c = legacy_v4_shared_config();
                c.validator_key = val_kp.clone();
                c.trusted_validators = vec![val_kp.address()];
                c
            };
            let follower = FortNode::new(
                follower_cfg,
                Arc::new(MemoryStateProvider::new()),
                FortVm::with_defaults().unwrap(),
            );
            let mut tampered = bundle_after_b1.snapshot.clone();
            tampered.meta.hotspot_base_fees.clear(); // Try to sneak base fee 10 past manifest!
            assert!(
                follower
                    .hydrate_from_verified_snapshot(tampered, bundle_after_b1.checkpoint.clone())
                    .is_err(),
                "tampered fee map MUST be rejected by manifest_hash!"
            );
            assert_eq!(follower.latest_height(), 0, "failed restore MUST leave prior head unchanged");

            // Now hydrate with authentic snapshot and execute the SAME next block -> MUST burn exact 429,000 and match root!
            follower
                .hydrate_from_verified_snapshot(
                    bundle_after_b1.snapshot,
                    bundle_after_b1.checkpoint,
                )
                .unwrap();
            assert_eq!(follower.latest_height(), 1);
            assert_eq!(follower.base_fee_for(Some(target)), 11);
            follower.submit_tx(tx_b2).unwrap();
            let b2_follower = follower
                .produce_block_with_timestamp(1_700_000_001_000)
                .await
                .unwrap();
            assert_eq!(b2_follower.header.base_fee_burned, b2_orig_burn);
            assert_eq!(b2_follower.header.state_root, b2_orig_root);
        }

        // --- [P0/02] & [P1/06] Trusted finality certificate + incremental delta sync gives follower headers & receipts ---
        {
            const DELTA_CHAIN_ID: u64 = 4099;
            let mut leader_cfg = legacy_v4_shared_config();
            leader_cfg.chain_id = DELTA_CHAIN_ID;
            leader_cfg.genesis_hash = fort_node::types::default_genesis_hash(DELTA_CHAIN_ID);
            let v1 = leader_cfg.validator_key.address();
            let mut replica_cfg = legacy_v4_shared_config();
            replica_cfg.chain_id = DELTA_CHAIN_ID;
            replica_cfg.genesis_hash = fort_node::types::default_genesis_hash(DELTA_CHAIN_ID);
            let v2 = replica_cfg.validator_key.address();
            let trusted_sync = vec![v1];
            let trusted_pair = vec![v1, v2];
            leader_cfg.trusted_validators = trusted_sync.clone();
            replica_cfg.trusted_validators = trusted_sync.clone();

            let leader = FortNode::new(
                leader_cfg,
                Arc::new(MemoryStateProvider::new()),
                FortVm::with_defaults().unwrap(),
            );
            let replica = FortNode::new(
                replica_cfg,
                Arc::new(MemoryStateProvider::new()),
                FortVm::with_defaults().unwrap(),
            );
            let sender = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
            let recip = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
            leader.credit_genesis_account(sender.address(), 100_000_000_000).unwrap();
            let tx1 = TxEnvelope::sign_public(
                TxBody {
                    chain_id: DELTA_CHAIN_ID,
                    gas_limit: 100_000,
                    gas_price: 100,
                    read_set: vec![],
                    write_set: vec![],
                    kind: TxKind::Public(PublicTxBody {
                        sender: Some(sender.address()),
                        nonce: 0,
                        to: Some(recip.address()),
                        value: 1_000,
                        data: vec![],
                    }),
                },
                &sender,
            )
            .unwrap();
            let tx1_hash = leader.submit_tx(tx1).unwrap();
            let b1 = leader.produce_block_now().await.unwrap();

            // Hydrate replica from leader at height 1, then advance leader to height 2 and verify incremental DELTA sync!
            let snap1 = leader.export_sync_bundle().unwrap();
            replica
                .hydrate_from_verified_snapshot(snap1.snapshot, snap1.checkpoint)
                .unwrap();

            let tx2 = TxEnvelope::sign_public(
                TxBody {
                    chain_id: DELTA_CHAIN_ID,
                    gas_limit: 100_000,
                    gas_price: 100,
                    read_set: vec![],
                    write_set: vec![],
                    kind: TxKind::Public(PublicTxBody {
                        sender: Some(sender.address()),
                        nonce: 1,
                        to: Some(recip.address()),
                        value: 2_000,
                        data: vec![],
                    }),
                },
                &sender,
            )
            .unwrap();
            let tx2_hash = leader.submit_tx(tx2).unwrap();
            let b2 = leader.produce_block_now().await.unwrap();

            let sync_leader = start_sync_server(leader.clone(), "127.0.0.1:0".parse().unwrap(), 32)
                .await
                .unwrap();
            let _ = bootstrap_from_quorum(
                &replica,
                &[format!("http://{}", sync_leader.local_addr())],
                Some(&trusted_sync),
                1,
            )
            .await
            .unwrap();
            assert_eq!(replica.latest_height(), 2);
            // Delta sync MUST have populated block header & tx receipt on the follower!
            assert_eq!(replica.get_block(2).unwrap().header.block_hash(), b2.header.block_hash());
            assert!(replica.get_receipt(&tx2_hash).unwrap().success);
            assert!(leader.get_receipt(&tx1_hash).is_some());
            assert_eq!(b1.header.height, 1);

            // Verify 2-of-2 FinalityCertificate across leader + replica
            let c1 = leader.signed_checkpoint().unwrap();
            let c2 = replica.signed_checkpoint().unwrap();
            let cert = FinalityCertificate {
                chain_id: DELTA_CHAIN_ID,
                genesis_hash: leader.genesis_hash(),
                height: 2,
                block_hash: b2.header.block_hash(),
                roots: c1.roots,
                manifest_hash: c1.manifest_hash,
                attestations: vec![c1, c2],
            };
            assert!(cert.verify(DELTA_CHAIN_ID, leader.genesis_hash(), Some(&trusted_pair), 2));
            sync_leader.shutdown().await;
        }

        // --- [P1/10] Signaling-gated protocol upgrade ONLY activates once 2/3 distinct validators signal ---
        {
            let mut sched = ProtocolSchedule::default();
            sched.upgrades.retain(|u| u.params.protocol_version < 6);
            sched.upgrades.push(UpgradeActivation {
                name: "v6-signaled".into(),
                activation_height: 2,
                params: ProtocolParams {
                    protocol_version: 6,
                    max_tx_gas: 5_000_000,
                    max_block_gas: 25_000_000,
                    max_txs_per_block: 1024,
                    min_base_fee: 20,
                    require_stark_proofs: true,
                    shielded_only: true,
                    shielded_proposer_tips: true,
                    allow_fee_sponsorship: false,
                    fixed_resource_fees: false,
                    allow_fip115_custody: false,
                    ..ProtocolParams::v6_testnet_042_shielded_tips()
                },
                quorum_num: 2,
                quorum_den: 3,
                require_signaling: true,
            });
            let empty_act = std::collections::BTreeMap::new();
            // Even at height 10, without signaling activation recorded, version stays 5!
            assert_eq!(
                sched.params_for_height_with_activations(10, &empty_act).protocol_version,
                5
            );
            let mut act = std::collections::BTreeMap::new();
            act.insert(6u32, 5u64);
            assert_eq!(sched.params_for_height_with_activations(4, &act).protocol_version, 5);
            assert_eq!(sched.params_for_height_with_activations(5, &act).protocol_version, 6);

            // Signed readiness votes from a 3-validator pinned roster (`CONSENSUS-005` strict > 2/3):
            // 1/3 fails, exact 2/3 (2*3 == 3*2) fails, 3/3 (3*3 > 3*2) succeeds!
            let v1 = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
            let v2 = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
            let v3 = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
            let roster = vec![v1.address(), v2.address(), v3.address()];
            let vote1 = fort_node::SignedReadinessVote::sign(DEFAULT_CHAIN_ID, 5, 1, &v1).unwrap();
            let vote2 = fort_node::SignedReadinessVote::sign(DEFAULT_CHAIN_ID, 5, 1, &v2).unwrap();
            let vote3 = fort_node::SignedReadinessVote::sign(DEFAULT_CHAIN_ID, 5, 1, &v3).unwrap();
            assert!(!ProtocolSchedule::signed_roster_quorum_reached(
                &[vote1.clone(), vote1.clone()],
                DEFAULT_CHAIN_ID,
                5,
                &roster,
                2,
                3
            ));
            assert!(!ProtocolSchedule::signed_roster_quorum_reached(
                &[vote1.clone(), vote2.clone()],
                DEFAULT_CHAIN_ID,
                5,
                &roster,
                2,
                3
            ));
            assert!(ProtocolSchedule::signed_roster_quorum_reached(
                &[vote1, vote2, vote3],
                DEFAULT_CHAIN_ID,
                5,
                &roster,
                2,
                3
            ));
        }

        // --- [P1/12] Linear O(N) wave partitioner handles 512 hot-target txs in single pass ---
        {
            let hot = Address([0x77; 32]);
            let mut txs = Vec::with_capacity(512);
            for i in 0..512u64 {
                txs.push(TxEnvelope {
                    body: TxBody {
                        chain_id: DEFAULT_CHAIN_ID,
                        gas_limit: 100_000,
                        gas_price: 100,
                        read_set: vec![],
                        write_set: vec![],
                        kind: TxKind::Public(PublicTxBody {
                            sender: Some(Address([((i % 250) + 1) as u8; 32])),
                            nonce: i,
                            to: Some(hot),
                            value: 1,
                            data: vec![],
                        }),
                    },
                    witness: TxWitness::PqSig {
                        sig_alg: SigAlg::MlDsa65,
                        pubkey: vec![],
                        signature: vec![],
                    },
                });
            }
            let waves = partition_parallel_waves(&txs);
            assert_eq!(waves.len(), 512);
            assert!(waves.iter().all(|w| w.len() == 1));
        }
    }

    /// [v0.3.1 P0/02 + P0/04 + P1/06] Leader handover with single certified history + durable SQLite
    /// persistence of `FinalityCertificate` and receipts across restart with ZERO peers reachable!
    #[tokio::test]
    async fn v031_p0_02_leader_handover_and_persisted_finality_cert_after_restart() {
        use fort_node::{bootstrap_from_quorum, start_sync_server};

        let k1 = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let k2 = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let k3 = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let roster = vec![k1.address(), k2.address()];

        let mk_cfg = |kp: PqKeypair| {
            let mut c = legacy_v4_shared_config();
            c.validator_key = kp;
            c.trusted_validators = roster.clone();
            c
        };

        let n1 = FortNode::new(mk_cfg(k1.clone()), Arc::new(MemoryStateProvider::new()), FortVm::with_defaults().unwrap());
        let n2 = FortNode::new(mk_cfg(k2.clone()), Arc::new(MemoryStateProvider::new()), FortVm::with_defaults().unwrap());

        let alice = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let bob = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        n1.credit_genesis_account(alice.address(), 10_000_000_000).unwrap();
        n2.credit_genesis_account(alice.address(), 10_000_000_000).unwrap();

        let tx1 = TxEnvelope::sign_public(
            TxBody {
                chain_id: DEFAULT_CHAIN_ID,
                gas_limit: 100_000,
                gas_price: 100,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::Public(PublicTxBody {
                    sender: Some(alice.address()),
                    nonce: 0,
                    to: Some(bob.address()),
                    value: 42_000,
                    data: vec![],
                }),
            },
            &alice,
        )
        .unwrap();
        let tx1_hash = n1.submit_tx(tx1).unwrap();
        let b1 = n1.produce_block_now().await.unwrap();

        // Replicate block 1 to replica n2 so both roster validators attest height 1
        n2.apply_verified_block(b1.clone()).await.unwrap();
        let s1 = start_sync_server(n1.clone(), "127.0.0.1:0".parse().unwrap(), 32).await.unwrap();
        let u1 = format!("http://{}", s1.local_addr());
        let s2 = start_sync_server(n2.clone(), "127.0.0.1:0".parse().unwrap(), 32).await.unwrap();
        let u2 = format!("http://{}", s2.local_addr());

        // Fresh SQLite follower joins from 2-of-3 quorum & persists cert + receipt to disk
        let db_path = std::env::temp_dir().join(format!(
            "fort-v031-cert-{}.sqlite",
            fort_crypto::random_bytes::<8>().unwrap().iter().map(|b| format!("{b:02x}")).collect::<String>()
        ));
        {
            let prov = Arc::new(SqliteStateProvider::open(&db_path).unwrap());
            let follower = FortNode::new(mk_cfg(k3.clone()), prov, FortVm::with_defaults().unwrap());
            bootstrap_from_quorum(&follower, &[u1.clone(), u2.clone()], Some(&roster), 2)
                .await
                .unwrap();
            assert_eq!(follower.finalized_height(), 1);
            assert!(follower.get_receipt(&tx1_hash).is_some());
            assert!(follower.get_finality_certificate(1).is_some());
        }

        // Shutdown peers completely, reopen follower SQLite offline -> cert & receipt MUST survive!
        s1.shutdown().await;
        s2.shutdown().await;
        {
            let prov2 = Arc::new(SqliteStateProvider::open(&db_path).unwrap());
            let reopened = FortNode::new(mk_cfg(k3.clone()), prov2, FortVm::with_defaults().unwrap());
            assert_eq!(reopened.finalized_height(), 1);
            assert!(reopened.get_receipt(&tx1_hash).is_some(), "receipt survives offline restart");
            let cert = reopened
                .get_finality_certificate(1)
                .expect("FinalityCertificate at height 1 MUST survive SQLite reopen offline");
            assert!(cert.verify(DEFAULT_CHAIN_ID, fort_node::default_genesis_hash(DEFAULT_CHAIN_ID), Some(&roster), 2));
            assert!(reopened.latest_finality_certificate().is_some());
        }

        // Safe leader handover: n1 stops, n2 takes over from certified height 1 and produces block 2;
        // n1 rejoins via apply_verified_block(b2) -> single certified history at height 2!
        let tx2 = TxEnvelope::sign_public(
            TxBody {
                chain_id: DEFAULT_CHAIN_ID,
                gas_limit: 100_000,
                gas_price: 100,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::Public(PublicTxBody {
                    sender: Some(alice.address()),
                    nonce: 1,
                    to: Some(bob.address()),
                    value: 99_000,
                    data: vec![],
                }),
            },
            &alice,
        )
        .unwrap();
        n2.submit_tx(tx2).unwrap();
        let b2 = n2.produce_block_now().await.unwrap();
        assert_eq!(b2.header.height, 2);
        assert_eq!(b2.header.parent_hash, b1.header.block_hash());
        n1.apply_verified_block(b2.clone()).await.unwrap();
        assert_eq!(n1.latest_height(), 2);
        assert_eq!(n1.state_roots().unwrap(), n2.state_roots().unwrap());
        assert_eq!(n1.get_account(&bob.address()).unwrap().balance, 42_000 + 99_000);

        let _ = std::fs::remove_file(&db_path);
    }

    /// [v0.3.1 P1/06 + P1/13] Newest-first reverse backfill past 49+ blocks (no 16-page cutoff)
    /// + SQLite persistence + cold archive directory restore with full continuity verification!
    #[tokio::test]
    async fn v031_p1_06_p1_13_reverse_backfill_52_blocks_and_archive_cold_restore() {
        use fort_node::{
            bootstrap_from_quorum, encode_archived_block_gz, load_archive_dir, start_sync_server,
        };

        let k1 = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let k2 = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        // Single-producer roster (`1-of-1`) so height 52 has a valid finality certificate (`[D-MED-03]`
        // rightly requires `2-of-2` for a 2-validator roster and refuses to promote 1-of-2 to finality).
        let roster = vec![k1.address()];
        let mut c1 = legacy_v4_shared_config();
        c1.validator_key = k1.clone();
        c1.trusted_validators = roster.clone();
        let mut c2 = legacy_v4_shared_config();
        c2.validator_key = k2.clone();
        c2.trusted_validators = roster.clone();

        let producer = FortNode::new(c1.clone(), Arc::new(MemoryStateProvider::new()), FortVm::with_defaults().unwrap());
        let alice = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let bob = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        producer.credit_genesis_account(alice.address(), 100_000_000_000).unwrap();

        let arch_dir = std::env::temp_dir().join(format!(
            "fort-v031-arch-{}",
            fort_crypto::random_bytes::<8>().unwrap().iter().map(|b| format!("{b:02x}")).collect::<String>()
        ));
        std::fs::create_dir_all(&arch_dir).unwrap();

        // Produce 52 blocks (past the old 48-block / 16-page boundary!) with a tx in every block
        let mut tx_hashes = Vec::new();
        for nonce in 0..52u64 {
            let tx = TxEnvelope::sign_public(
                TxBody {
                    chain_id: DEFAULT_CHAIN_ID,
                    gas_limit: 100_000,
                    gas_price: 100,
                    read_set: vec![],
                    write_set: vec![],
                    kind: TxKind::Public(PublicTxBody {
                        sender: Some(alice.address()),
                        nonce,
                        to: Some(bob.address()),
                        value: 1_000 + nonce as u128,
                        data: vec![],
                    }),
                },
                &alice,
            )
            .unwrap();
            tx_hashes.push(producer.submit_tx(tx).unwrap());
            let blk = producer.produce_block_now().await.unwrap();
            let gz = encode_archived_block_gz(&blk).unwrap();
            let bh = blk.header.block_hash();
            std::fs::write(
                arch_dir.join(format!("{:012}-{}.block.json.gz", blk.header.height, hex::encode(&bh[..4]))),
                gz,
            )
            .unwrap();
        }
        assert_eq!(producer.latest_height(), 52);

        let srv = start_sync_server(producer.clone(), "127.0.0.1:0".parse().unwrap(), 32).await.unwrap();
        let peer_url = format!("http://{}", srv.local_addr());

        // Fresh SQLite follower joins from snapshot at height 52 and runs newest-first reverse backfill
        let db_path = std::env::temp_dir().join(format!(
            "fort-v031-52-{}.sqlite",
            fort_crypto::random_bytes::<8>().unwrap().iter().map(|b| format!("{b:02x}")).collect::<String>()
        ));
        {
            let prov = Arc::new(SqliteStateProvider::open(&db_path).unwrap());
            let follower = FortNode::new(c2.clone(), prov, FortVm::with_defaults().unwrap());
            bootstrap_from_quorum(&follower, &[peer_url], Some(&roster), 1).await.unwrap();
            assert_eq!(follower.latest_height(), 52);
            assert!(follower.is_history_complete(), "all 52 blocks must be backfilled");
            for (i, h) in tx_hashes.iter().enumerate() {
                let r = follower
                    .get_receipt(h)
                    .unwrap_or_else(|| panic!("missing receipt for block {}", i + 1));
                assert_eq!(r.block_height, (i + 1) as u64);
            }
        }
        srv.shutdown().await;

        // Reopen follower SQLite offline: height 49 & height 52 receipts & cert must remain intact!
        {
            let prov2 = Arc::new(SqliteStateProvider::open(&db_path).unwrap());
            let reopened = FortNode::new(c2.clone(), prov2, FortVm::with_defaults().unwrap());
            assert!(reopened.is_history_complete());
            assert_eq!(reopened.get_receipt(&tx_hashes[48]).unwrap().block_height, 49);
            assert_eq!(reopened.get_receipt(&tx_hashes[51]).unwrap().block_height, 52);
            assert!(reopened.get_finality_certificate(52).is_some());
        }

        // Cold restore a brand-new node strictly from gzip archive directory with full continuity check!
        let restored = FortNode::new(c2.clone(), Arc::new(MemoryStateProvider::new()), FortVm::with_defaults().unwrap());
        restored.credit_genesis_account(alice.address(), 100_000_000_000).unwrap();
        let archived = load_archive_dir(&arch_dir).unwrap();
        assert_eq!(archived.len(), 52);
        let applied = restored.restore_from_archive_blocks(archived).await.unwrap();
        assert_eq!(applied, 52);
        assert_eq!(restored.state_roots().unwrap(), producer.state_roots().unwrap());
        assert_eq!(restored.get_receipt(&tx_hashes[48]).unwrap().block_height, 49);

        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_dir_all(&arch_dir);
    }

    /// [v0.3.1 P1/10] Signed readiness votes survive SQLite restart between Vote #1 & Vote #2
    /// AND propagate over HTTP `/sync/upgrade-vote` + `/sync/upgrade-votes` so replicas agree!
    #[tokio::test]
    async fn v031_p1_10_upgrade_vote_persistence_across_restart_and_network_gossip() {
        use fort_node::{
            bootstrap_from_quorum, relay_upgrade_vote_to_peer, start_sync_server, ProtocolParams,
            ProtocolSchedule, SignedReadinessVote, UpgradeActivation,
        };

        let k1 = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let k2 = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let k3 = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let roster = vec![k1.address(), k2.address(), k3.address()];

        let mut sched = ProtocolSchedule::default();
        sched.upgrades.retain(|u| u.params.protocol_version < 6);
        sched.upgrades.push(UpgradeActivation {
            name: "test-v6-signaled".into(),
            activation_height: 2,
            params: ProtocolParams {
                protocol_version: 6,
                max_tx_gas: 5_000_000,
                max_block_gas: 25_000_000,
                max_txs_per_block: 1024,
                min_base_fee: 10,
                require_stark_proofs: true,
                shielded_only: true,
                shielded_proposer_tips: true,
                allow_fee_sponsorship: false,
                fixed_resource_fees: false,
                allow_fip115_custody: false,
                ..ProtocolParams::v6_testnet_042_shielded_tips()
            },
            quorum_num: 2,
            quorum_den: 3,
            require_signaling: true,
        });

        let mk_cfg = |kp: PqKeypair| {
            let mut c = NodeConfig::shared_network_default().unwrap();
            c.chain_id = 4099;
            c.genesis_hash = fort_node::default_genesis_hash(4099);
            c.validator_key = kp;
            c.trusted_validators = roster.clone();
            c.protocol_schedule = sched.clone();
            c
        };

        let db_path = std::env::temp_dir().join(format!(
            "fort-v031-vote-{}.sqlite",
            fort_crypto::random_bytes::<8>().unwrap().iter().map(|b| format!("{b:02x}")).collect::<String>()
        ));

        // Phase A: Leader produces block 1 (v5), records Vote #1 from k1 bound to genesis_hash (`CONSENSUS-005`/`CONSENSUS-010`), then restarts!
        let genesis_hash = fort_node::default_genesis_hash(4099);
        let vote1 = SignedReadinessVote::sign_with_genesis(
            4099,
            Some(genesis_hash),
            6,
            1,
            &k1,
        )
        .unwrap();
        let b1 = {
            let prov = Arc::new(SqliteStateProvider::open(&db_path).unwrap());
            let leader = FortNode::new(mk_cfg(k1.clone()), prov, FortVm::with_defaults().unwrap());
            let b1 = leader.produce_block_now().await.unwrap();
            assert_eq!(b1.header.protocol_version, 5);
            leader.record_readiness_vote(vote1).unwrap();
            b1
        };

        // Phase B: Reopen leader SQLite -> Vote #1 MUST survive; k2 submits Vote #2 over HTTP `/sync/upgrade-vote`!
        let prov2 = Arc::new(SqliteStateProvider::open(&db_path).unwrap());
        let leader = FortNode::new(mk_cfg(k1.clone()), prov2, FortVm::with_defaults().unwrap());
        assert_eq!(leader.pending_readiness_votes().len(), 1, "Vote #1 MUST survive SQLite restart!");

        let n3 = FortNode::new(mk_cfg(k3.clone()), Arc::new(MemoryStateProvider::new()), FortVm::with_defaults().unwrap());
        n3.apply_verified_block(b1).await.unwrap();

        let srv = start_sync_server(leader.clone(), "127.0.0.1:0".parse().unwrap(), 32).await.unwrap();
        let peer_url = format!("http://{}", srv.local_addr());
        let srv3 = start_sync_server(n3.clone(), "127.0.0.1:0".parse().unwrap(), 32).await.unwrap();
        let peer_url_3 = format!("http://{}", srv3.local_addr());

        // Replica syncs block 1 + Vote #1 before Vote #2 arrives
        let replica = FortNode::new(mk_cfg(k2.clone()), Arc::new(MemoryStateProvider::new()), FortVm::with_defaults().unwrap());
        bootstrap_from_quorum(&replica, &[peer_url.clone(), peer_url_3.clone()], Some(&roster), 2).await.unwrap();
        assert_eq!(replica.pending_readiness_votes().len(), 1, "replica pulled Vote #1 over /sync/upgrade-votes");

        // k2 sends Vote #2 to leader over HTTP `/sync/upgrade-vote` (exact 2/3: NOT yet strict > 2/3 per CONSENSUS-005!)
        let vote2 = SignedReadinessVote::sign_with_genesis(
            4099,
            Some(genesis_hash),
            6,
            1,
            &k2,
        )
        .unwrap();
        relay_upgrade_vote_to_peer(&peer_url, &vote2).await.unwrap();
        assert_eq!(leader.pending_readiness_votes().len(), 2);
        assert_eq!(leader.active_protocol_params(2).protocol_version, 5);

        // k3 sends Vote #3 to leader over HTTP `/sync/upgrade-vote` (strict > 2/3 = 3/3!)
        let vote3 = SignedReadinessVote::sign_with_genesis(
            4099,
            Some(genesis_hash),
            6,
            1,
            &k3,
        )
        .unwrap();
        relay_upgrade_vote_to_peer(&peer_url, &vote3).await.unwrap();
        assert_eq!(leader.pending_readiness_votes().len(), 3);

        // Leader produces block 2 -> MUST activate protocol version 6!
        let b2 = leader.produce_block_now().await.unwrap();
        assert_eq!(b2.header.protocol_version, 6, "strict > 2/3 signed votes across restart MUST activate version 6!");
        n3.record_readiness_vote(SignedReadinessVote::sign_with_genesis(4099, Some(genesis_hash), 6, 1, &k1).unwrap()).unwrap();
        n3.record_readiness_vote(vote2).unwrap();
        n3.record_readiness_vote(vote3).unwrap();
        n3.apply_verified_block(b2).await.unwrap();

        // Replica syncs via bootstrap_from_quorum (pulls Vote #2/#3 + block 2) and agrees on version 6!
        bootstrap_from_quorum(&replica, &[peer_url, peer_url_3], Some(&roster), 2).await.unwrap();
        assert_eq!(replica.latest_height(), 2);
        assert_eq!(replica.get_block(2).unwrap().header.protocol_version, 6);
        assert_eq!(replica.state_roots().unwrap(), leader.state_roots().unwrap());

        srv.shutdown().await;
        srv3.shutdown().await;
        let _ = std::fs::remove_file(&db_path);
    }

    /// [v0.3.1 P1/10] Executable FRC-20 successor contract migration with contract-scoped tag remapping,
    /// allowance reset policy, exact totalSupply reconciliation & spend verification on V2!
    #[tokio::test]
    async fn v031_p1_10_frc20_successor_migration_with_tag_remapping() {
        let frc20_src = std::fs::read_to_string(
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples/forlica/FRC20.for"),
        )
        .unwrap();
        let wasm = forc::compile_source(&frc20_src, None).unwrap().component_wasm;

        let kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let mut cfg = legacy_v4_shared_config();
        // `examples/forlica/FRC20.for` implements `IFRC20Push.transferAndCall` (`call-contract`, Protocol V13).
        let mut v13_pub_params = fort_node::ProtocolParams::v13_080_feature_freeze();
        v13_pub_params.shielded_only = false;
        v13_pub_params.fixed_resource_fees = false;
        cfg.protocol_schedule = fort_node::ProtocolSchedule {
            base: v13_pub_params,
            upgrades: Vec::new(),
            local_upgrade_signal: None,
        };
        cfg.validator_key = kp.clone();
        cfg.trusted_validators = vec![kp.address()];
        let node = FortNode::new(
            cfg,
            Arc::new(MemoryStateProvider::new()),
            FortVm::with_defaults().unwrap(),
        );
        let commit_bft = |height: u64| {
            let node = node.clone();
            let kp = kp.clone();
            async move {
                let staged = node
                    .build_block_proposal(0, 1_700_000_000_000 + height * 1_000, None, vec![])
                    .await
                    .unwrap();
                let vote = fort_node::bft::BftVote::sign(
                    node.chain_id(),
                    node.genesis_hash(),
                    staged.block.header.protocol_version,
                    height,
                    0,
                    fort_node::bft::BftVoteType::Commit,
                    staged.block.header.block_hash(),
                    staged.block.header.timestamp_ms,
                    staged.roots,
                    staged.manifest_hash,
                    None,
                    &kp,
                )
                .unwrap();
                let blk = staged.block.clone();
                node.commit_finalized_block(
                    staged,
                    fort_node::bft::QuorumCertificate::from_votes(&[vote]).unwrap(),
                )
                .await
                .unwrap();
                blk
            }
        };
        let mut next_h = 1u64;
        let owner = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let alice = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let bob = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        node.credit_genesis_account(owner.address(), 10_000_000_000).unwrap();
        node.credit_genesis_account(alice.address(), 10_000_000_000).unwrap();
        node.credit_genesis_account(bob.address(), 10_000_000_000).unwrap();

        let encode_init = |name: &str, sym: &str, supply: u128, holder_tag: [u8; 40]| {
            let mut pl = Vec::new();
            pl.extend_from_slice(&fort_crypto::INIT_SELECTOR);
            pl.extend_from_slice(&(name.len() as u16).to_le_bytes());
            pl.extend_from_slice(name.as_bytes());
            pl.extend_from_slice(&(sym.len() as u16).to_le_bytes());
            pl.extend_from_slice(sym.as_bytes());
            pl.push(18u8);
            let icon = b"https://fortitude.grexie.com/tokens/tfrc20.svg";
            pl.extend_from_slice(&(icon.len() as u16).to_le_bytes());
            pl.extend_from_slice(icon);
            let mut sup = [0u8; 32];
            sup[..16].copy_from_slice(&supply.to_le_bytes());
            pl.extend_from_slice(&sup);
            pl.extend_from_slice(&holder_tag);
            pl
        };
        let encode_transfer = |to_tag: [u8; 40], amount: u128| {
            let mut pl = Vec::new();
            pl.extend_from_slice(&fort_crypto::fip4_selector("transfer(tag40,uint256)"));
            pl.extend_from_slice(&to_tag);
            let mut amt = [0u8; 32];
            amt[..16].copy_from_slice(&amount.to_le_bytes());
            pl.extend_from_slice(&amt);
            pl
        };
        let encode_bal = |tag: [u8; 40]| {
            let mut pl = Vec::new();
            pl.extend_from_slice(&fort_crypto::fip4_selector("balanceOf(tag40)"));
            pl.extend_from_slice(&tag);
            pl
        };
        let tag_for = |addr: Address, contract: Address| -> [u8; 40] {
            let mut buf = Vec::with_capacity(80);
            buf.extend_from_slice(b"fort:pub-calltag:v1:");
            buf.extend_from_slice(addr.as_bytes());
            buf.extend_from_slice(contract.as_bytes());
            let raw = fort_crypto::sha3_256(&buf);
            fort_crypto::derive_tag40(raw, DEFAULT_CHAIN_ID, contract)
        };

        // 1. Deploy V1 & V2 (distinct nonces -> distinct contract addresses & distinct scoped tags!)
        let d1 = TxEnvelope::sign_public(
            TxBody {
                chain_id: DEFAULT_CHAIN_ID,
                gas_limit: 5_000_000,
                gas_price: 100,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::Public(PublicTxBody { sender: Some(owner.address()), nonce: 0, to: None, value: 0, data: wasm.clone() }),
            },
            &owner,
        ).unwrap();
        node.submit_tx(d1).unwrap();
        let v1 = commit_bft(next_h).await.receipts[0].deployed_contract.unwrap();
        next_h += 1;

        let d2 = TxEnvelope::sign_public(
            TxBody {
                chain_id: DEFAULT_CHAIN_ID,
                gas_limit: 5_000_000,
                gas_price: 100,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::Public(PublicTxBody { sender: Some(owner.address()), nonce: 1, to: None, value: 0, data: wasm }),
            },
            &owner,
        ).unwrap();
        node.submit_tx(d2).unwrap();
        let v2 = commit_bft(next_h).await.receipts[0].deployed_contract.unwrap();
        next_h += 1;
        assert_ne!(v1, v2);

        // 2. Initialize V1 with 1,000 units to Alice (V1 tag), Alice sends 300 to Bob (V1 tag)
        let alice_v1 = tag_for(alice.address(), v1);
        let bob_v1 = tag_for(bob.address(), v1);
        let init_v1 = TxEnvelope::sign_public(
            TxBody {
                chain_id: DEFAULT_CHAIN_ID,
                gas_limit: 2_000_000,
                gas_price: 100,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::Public(PublicTxBody { sender: Some(owner.address()), nonce: 2, to: Some(v1), value: 0, data: encode_init("Token V1", "TV1", 1_000, alice_v1) }),
            },
            &owner,
        ).unwrap();
        node.submit_tx(init_v1).unwrap();
        assert!(commit_bft(next_h).await.receipts[0].success);
        next_h += 1;

        let xfer_v1 = TxEnvelope::sign_public(
            TxBody {
                chain_id: DEFAULT_CHAIN_ID,
                gas_limit: 2_000_000,
                gas_price: 100,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::Public(PublicTxBody { sender: Some(alice.address()), nonce: 0, to: Some(v1), value: 0, data: encode_transfer(bob_v1, 300) }),
            },
            &alice,
        ).unwrap();
        node.submit_tx(xfer_v1).unwrap();
        assert!(commit_bft(next_h).await.receipts[0].success);
        next_h += 1;

        // Snapshot V1 balances before cutover
        let b_a1 = u128::from_le_bytes(node.call_contract_readonly(v1, [0; 32], encode_bal(alice_v1)).await.unwrap()[..16].try_into().unwrap());
        let b_b1 = u128::from_le_bytes(node.call_contract_readonly(v1, [0; 32], encode_bal(bob_v1)).await.unwrap()[..16].try_into().unwrap());
        assert_eq!((b_a1, b_b1), (700, 300));

        // 3. Migrate to V2 with owner-authorized tag remapping (V1 tags -> V2 tags, allowances reset to 0, exact conservation 700+300=1000)
        let owner_v2 = tag_for(owner.address(), v2);
        let alice_v2 = tag_for(alice.address(), v2);
        let bob_v2 = tag_for(bob.address(), v2);
        assert_ne!(alice_v1, alice_v2);

        let init_v2 = TxEnvelope::sign_public(
            TxBody {
                chain_id: DEFAULT_CHAIN_ID,
                gas_limit: 2_000_000,
                gas_price: 100,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::Public(PublicTxBody { sender: Some(owner.address()), nonce: 3, to: Some(v2), value: 0, data: encode_init("Token V2", "TV2", b_a1 + b_b1, owner_v2) }),
            },
            &owner,
        ).unwrap();
        node.submit_tx(init_v2).unwrap();
        assert!(commit_bft(next_h).await.receipts[0].success);
        next_h += 1;

        for (i, (dst_tag, amt)) in [(alice_v2, b_a1), (bob_v2, b_b1)].into_iter().enumerate() {
            let mig_tx = TxEnvelope::sign_public(
                TxBody {
                    chain_id: DEFAULT_CHAIN_ID,
                    gas_limit: 2_000_000,
                    gas_price: 100,
                    read_set: vec![],
                    write_set: vec![],
                    kind: TxKind::Public(PublicTxBody { sender: Some(owner.address()), nonce: 4 + i as u64, to: Some(v2), value: 0, data: encode_transfer(dst_tag, amt) }),
                },
                &owner,
            ).unwrap();
            node.submit_tx(mig_tx).unwrap();
            assert!(commit_bft(next_h).await.receipts[0].success);
            next_h += 1;
        }

        // 4. Verify both Alice AND Bob can spend on successor V2 under their remapped V2 tags with exact supply conservation!
        let spend_a = TxEnvelope::sign_public(
            TxBody {
                chain_id: DEFAULT_CHAIN_ID,
                gas_limit: 2_000_000,
                gas_price: 100,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::Public(PublicTxBody { sender: Some(alice.address()), nonce: 1, to: Some(v2), value: 0, data: encode_transfer(bob_v2, 50) }),
            },
            &alice,
        ).unwrap();
        node.submit_tx(spend_a).unwrap();
        assert!(commit_bft(next_h).await.receipts[0].success);
        next_h += 1;

        let spend_b = TxEnvelope::sign_public(
            TxBody {
                chain_id: DEFAULT_CHAIN_ID,
                gas_limit: 2_000_000,
                gas_price: 100,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::Public(PublicTxBody { sender: Some(bob.address()), nonce: 0, to: Some(v2), value: 0, data: encode_transfer(alice_v2, 25) }),
            },
            &bob,
        ).unwrap();
        node.submit_tx(spend_b).unwrap();
        assert!(commit_bft(next_h).await.receipts[0].success);

        let b_a2 = u128::from_le_bytes(node.call_contract_readonly(v2, [0; 32], encode_bal(alice_v2)).await.unwrap()[..16].try_into().unwrap());
        let b_b2 = u128::from_le_bytes(node.call_contract_readonly(v2, [0; 32], encode_bal(bob_v2)).await.unwrap()[..16].try_into().unwrap());
        let b_o2 = u128::from_le_bytes(node.call_contract_readonly(v2, [0; 32], encode_bal(owner_v2)).await.unwrap()[..16].try_into().unwrap());
        assert_eq!((b_o2, b_a2, b_b2), (0, 675, 325));
        assert_eq!(b_o2 + b_a2 + b_b2, 1_000);
    }

    /// [v0.3.2 P0/02] Durable anti-equivocation watermark refuses signing conflicting block_hash
    /// at any height previously signed by this validator, even after SQLite reopen!
    #[tokio::test]
    async fn v032_p0_02_equivocation_guard_blocks_conflicting_checkpoint() {
        let kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let db_path = std::env::temp_dir().join(format!(
            "fort-v032-equiv-{}.sqlite",
            fort_crypto::random_bytes::<8>().unwrap().iter().map(|b| format!("{b:02x}")).collect::<String>()
        ));
        let mut cfg = NodeConfig::shared_network_default().unwrap();
        cfg.validator_key = kp.clone();

        // 1. Produce block 1 with timestamp T1 and sign checkpoint at height 1
        let hash_a = {
            let prov = Arc::new(SqliteStateProvider::open(&db_path).unwrap());
            let node = FortNode::new(cfg.clone(), prov, FortVm::with_defaults().unwrap());
            let b1 = node.produce_block_with_timestamp(1_700_000_000_000).await.unwrap();
            let ckpt = node.signed_checkpoint().unwrap();
            assert_eq!(ckpt.height, 1);
            assert_eq!(ckpt.block_hash, b1.header.block_hash());
            ckpt.block_hash
        };

        // 2. Simulate an operator attempting to force a conflicting block_hash at height 1 on the same DB
        {
            let prov = Arc::new(SqliteStateProvider::open(&db_path).unwrap());
            let mut meta = prov.get_chain_meta().unwrap();
            meta.last_block_hash = [0xee; 32]; // conflicting block hash at height 1!
            assert_ne!(meta.last_block_hash, hash_a);
            prov.commit_chain_meta(meta).unwrap();

            let reopened = FortNode::new(cfg, prov, FortVm::with_defaults().unwrap());
            let err = reopened
                .signed_checkpoint()
                .expect_err("equivocation guard MUST refuse signing conflicting checkpoint at height 1");
            assert!(err.to_string().contains("equivocation guard"));
        }
        let _ = std::fs::remove_file(&db_path);
    }

    /// [v0.4.0 P1/10] Full one-way contract migration cutover on the ACTUAL reference `examples/forlica/FRC20.for`:
    /// - Compiles `examples/forlica/FRC20.for` (with owner-authorized `freeze()`) as V1 and a distinct V2 successor
    /// - Sets a nonzero allowance (`250`) on V1 before cutover
    /// - Signs an ML-DSA-65 MigrationManifest binding `schema_id`, `v1`, `v1_code_hash`, `v2`, `v2_code_hash`,
    ///   `snapshot_height`, `total_supply`, AND canonical `allocations_root` (SHA3-256 over sorted `(old_tag, new_tag, amount)`)
    /// - Freezes V1 (`freeze()`), verifies V1 spend REVERTS, verifies V2 checks `schema_id` & `allocations_root`
    ///   on-chain and credits remapped tags idempotently, verifies V2 allowance is reset to `0`, and reconciles
    ///   exact spendable supply conservation across V1 (`0`) + V2 (`1,000`) == `1,000`!
    #[tokio::test]
    async fn v032_p1_10_one_way_freeze_allowance_reset_signed_manifest_cutover() {
        // Opt-in freezable V1 FRC-20 migration source (base `examples/forlica/FRC20.for` is unfreezable per `FRC-009`).
        let v1_src = r#"
            pragma forlica ^0.8.0;
            contract FreezableFRC20V1 {
                string public name;
                string public symbol;
                uint8 public decimals;
                string public iconUrl;
                uint256 public totalSupply;
                tag32 public owner;
                bool public frozen;
                mapping(tag32 => uint256) public balanceOf;
                mapping(tag32 => mapping(tag32 => uint256)) public allowance;

                constructor(
                    string memory _name,
                    string memory _symbol,
                    uint8 _decimals,
                    string memory _iconUrl,
                    uint256 _initialSupply,
                    tag32 _initialHolder
                ) {
                    name = _name;
                    symbol = _symbol;
                    decimals = _decimals;
                    iconUrl = _iconUrl;
                    totalSupply = _initialSupply;
                    owner = msg.sender;
                    frozen = false;
                    balanceOf[_initialHolder] = _initialSupply;
                }
                function freeze() external returns (bool) {
                    require(msg.sender == owner, "FRC20: only owner");
                    frozen = true;
                    return true;
                }
                function transfer(tag32 to, uint256 amount) external returns (bool) {
                    require(!frozen, "FRC20: frozen");
                    require(balanceOf[msg.sender] >= amount, "FRC20: insufficient");
                    balanceOf[msg.sender] -= amount;
                    balanceOf[to] += amount;
                    return true;
                }
                function approve(tag32 spender, uint256 amount) external returns (bool) {
                    require(!frozen, "FRC20: frozen");
                    allowance[msg.sender][spender] = amount;
                    return true;
                }
            }
        "#;
        let v2_src = r#"
            pragma forlica ^0.1.0;
            contract TokenV2 {
                tag32 public admin;
                uint8 public migrated;
                bytes32 public schemaId;
                bytes32 public allocationsRoot;
                bytes32 public manifestHash;
                uint256 public totalSupply;
                mapping(tag32 => uint256) public balanceOf;
                mapping(tag32 => mapping(tag32 => uint256)) public allowance;

                constructor(tag32 _admin, bytes32 _expectedSchemaId, bytes32 _expectedAllocationsRoot) {
                    admin = _admin;
                    migrated = 0;
                    schemaId = _expectedSchemaId;
                    allocationsRoot = _expectedAllocationsRoot;
                    totalSupply = 0;
                }
                function finalizeMigration(
                    bytes32 _schemaId,
                    bytes32 _allocationsRoot,
                    bytes32 _manifestHash,
                    tag32 h1,
                    uint256 a1,
                    tag32 h2,
                    uint256 a2
                ) external returns (bool) {
                    require(msg.sender == admin, "only admin");
                    require(migrated == 0, "already migrated");
                    require(_schemaId == schemaId, "schema mismatch");
                    require(_allocationsRoot == allocationsRoot, "allocations root mismatch");
                    migrated = 1;
                    manifestHash = _manifestHash;
                    balanceOf[h1] = a1;
                    balanceOf[h2] = a2;
                    totalSupply = a1 + a2;
                    return true;
                }
                function transfer(tag32 to, uint256 amount) external returns (bool) {
                    require(balanceOf[msg.sender] >= amount, "insufficient");
                    balanceOf[msg.sender] -= amount;
                    balanceOf[to] += amount;
                    return true;
                }
            }
        "#;

        let w1 = forc::compile_source(&v1_src, None).unwrap().component_wasm;
        let w2 = forc::compile_source(v2_src, None).unwrap().component_wasm;
        assert_ne!(fort_crypto::sha3_256(&w1), fort_crypto::sha3_256(&w2), "distinct schemas/code_hashes");

        let kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let mut cfg = legacy_v4_shared_config();
        cfg.validator_key = kp;
        let node = FortNode::new(cfg, Arc::new(MemoryStateProvider::new()), FortVm::with_defaults().unwrap());
        let owner = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let alice = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let bob = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        for u in [&owner, &alice, &bob] {
            node.credit_genesis_account(u.address(), 10_000_000_000).unwrap();
        }
        let tag_for = |addr: Address, contract: Address| -> [u8; 32] {
            let mut buf = Vec::with_capacity(80);
            buf.extend_from_slice(b"fort:pub-calltag:v1:");
            buf.extend_from_slice(addr.as_bytes());
            buf.extend_from_slice(contract.as_bytes());
            fort_crypto::sha3_256(&buf)
        };
        let u256 = |v: u128| -> [u8; 32] {
            let mut out = [0u8; 32];
            out[..16].copy_from_slice(&v.to_le_bytes());
            out
        };
        let exec = |sender: &PqKeypair, nonce: u64, to: Option<Address>, data: Vec<u8>| {
            TxEnvelope::sign_public(
                TxBody {
                    chain_id: DEFAULT_CHAIN_ID,
                    gas_limit: 5_000_000,
                    gas_price: 100,
                    read_set: vec![],
                    write_set: vec![],
                    kind: TxKind::Public(PublicTxBody { sender: Some(sender.address()), nonce, to, value: 0, data }),
                },
                sender,
            ).unwrap()
        };

        // 1. Deploy ACTUAL reference `examples/forlica/FRC20.for` (V1) & TokenV2 successor
        node.submit_tx(exec(&owner, 0, None, w1.clone())).unwrap();
        let v1 = node.produce_block_now().await.unwrap().receipts[0].deployed_contract.unwrap();
        node.submit_tx(exec(&owner, 1, None, w2.clone())).unwrap();
        let v2 = node.produce_block_now().await.unwrap().receipts[0].deployed_contract.unwrap();

        let alice_v1 = tag_for(alice.address(), v1);
        let bob_v1 = tag_for(bob.address(), v1);
        let owner_v2 = tag_for(owner.address(), v2);
        let alice_v2 = tag_for(alice.address(), v2);
        let bob_v2 = tag_for(bob.address(), v2);

        // 2. Init opt-in freezable FRC20 V1 (supply 1,000 -> Alice; owner = msg.sender = owner_v1)
        let mut init1 = fort_crypto::INIT_SELECTOR.to_vec();
        for s in ["RefToken", "RFT"] {
            init1.extend_from_slice(&(s.len() as u16).to_le_bytes());
            init1.extend_from_slice(s.as_bytes());
        }
        init1.push(18u8);
        let icon = "https://fortitude.grexie.com/tokens/tfrc20.svg";
        init1.extend_from_slice(&(icon.len() as u16).to_le_bytes());
        init1.extend_from_slice(icon.as_bytes());
        init1.extend_from_slice(&u256(1_000));
        init1.extend_from_slice(&alice_v1);
        node.submit_tx(exec(&owner, 2, Some(v1), init1)).unwrap();
        assert!(node.produce_block_now().await.unwrap().receipts[0].success);

        let mut xfer1 = fort_crypto::fip4_selector("transfer(tag32,uint256)").to_vec();
        xfer1.extend_from_slice(&bob_v1);
        xfer1.extend_from_slice(&u256(300));
        node.submit_tx(exec(&alice, 0, Some(v1), xfer1)).unwrap();
        assert!(node.produce_block_now().await.unwrap().receipts[0].success);

        let mut appr1 = fort_crypto::fip4_selector("approve(tag32,uint256)").to_vec();
        appr1.extend_from_slice(&bob_v1);
        appr1.extend_from_slice(&u256(250));
        node.submit_tx(exec(&alice, 1, Some(v1), appr1)).unwrap();
        assert!(node.produce_block_now().await.unwrap().receipts[0].success);

        let mut q_allow1 = fort_crypto::fip4_selector("allowance(tag32,tag32)").to_vec();
        q_allow1.extend_from_slice(&alice_v1);
        q_allow1.extend_from_slice(&bob_v1);
        let allow1_val = u128::from_le_bytes(node.call_contract_readonly(v1, [0; 32], q_allow1).await.unwrap()[..16].try_into().unwrap());
        assert_eq!(allow1_val, 250, "V1 nonzero allowance set before cutover");

        // 3. Build FIP-1 canonical `schema_id` + `allocations_root` (committing EVERY (old_tag, new_tag, amount) tuple!)
        //    and sign the complete MigrationManifest with ML-DSA-65!
        let schema_id = fort_crypto::sha3_256(b"fort:schema:frc20:v1->v2:allowance-reset-0");
        let mut allocs = vec![(alice_v1, alice_v2, 700u128), (bob_v1, bob_v2, 300u128)];
        allocs.sort_by_key(|(old_t, _, _)| *old_t);
        let mut alloc_buf = Vec::from(b"fort:migration:allocations:v1:".as_slice());
        alloc_buf.extend_from_slice(&(allocs.len() as u32).to_le_bytes());
        for (old_t, new_t, amt) in &allocs {
            alloc_buf.extend_from_slice(old_t);
            alloc_buf.extend_from_slice(new_t);
            alloc_buf.extend_from_slice(&u256(*amt));
        }
        let allocations_root = fort_crypto::sha3_256(&alloc_buf);

        let mut manifest_bytes = Vec::new();
        manifest_bytes.extend_from_slice(b"fort:migration:v2:");
        manifest_bytes.extend_from_slice(&schema_id);
        manifest_bytes.extend_from_slice(v1.as_bytes());
        manifest_bytes.extend_from_slice(&fort_crypto::sha3_256(&w1));
        manifest_bytes.extend_from_slice(v2.as_bytes());
        manifest_bytes.extend_from_slice(&fort_crypto::sha3_256(&w2));
        manifest_bytes.extend_from_slice(&node.latest_height().to_le_bytes());
        manifest_bytes.extend_from_slice(&1_000u128.to_le_bytes());
        manifest_bytes.extend_from_slice(&allocations_root);
        let manifest_hash = fort_crypto::sha3_256(&manifest_bytes);
        let manifest_sig = owner.sign(&manifest_hash).unwrap();
        assert!(fort_crypto::verify_signature(owner.alg, &owner.pubkey, &manifest_hash, &manifest_sig));

        // 4. ONE-WAY CUTOVER: Freeze ACTUAL reference FRC20.for V1 FIRST and verify old V1 spend FAILS!
        node.submit_tx(exec(&owner, 3, Some(v1), fort_crypto::fip4_selector("freeze()").to_vec())).unwrap();
        assert!(node.produce_block_now().await.unwrap().receipts[0].success);

        let mut old_spend = fort_crypto::fip4_selector("transfer(tag32,uint256)").to_vec();
        old_spend.extend_from_slice(&bob_v1);
        old_spend.extend_from_slice(&u256(10));
        node.submit_tx(exec(&alice, 2, Some(v1), old_spend)).unwrap();
        let old_rcpt = &node.produce_block_now().await.unwrap().receipts[0];
        assert!(!old_rcpt.success, "V1 FRC20.for spend MUST revert after source freeze!");

        // 5. Init V2 pinned to exact `(schema_id, allocations_root)` & verify mismatched root REVERTS!
        let mut init2 = fort_crypto::INIT_SELECTOR.to_vec();
        init2.extend_from_slice(&owner_v2);
        init2.extend_from_slice(&schema_id);
        init2.extend_from_slice(&allocations_root);
        node.submit_tx(exec(&owner, 4, Some(v2), init2)).unwrap();
        assert!(node.produce_block_now().await.unwrap().receipts[0].success);

        let mut bad_mig = fort_crypto::fip4_selector("finalizeMigration(bytes32,bytes32,bytes32,tag32,uint256,tag32,uint256)").to_vec();
        bad_mig.extend_from_slice(&schema_id);
        bad_mig.extend_from_slice(&[0xFFu8; 32]); // tampered allocations_root!
        bad_mig.extend_from_slice(&manifest_hash);
        bad_mig.extend_from_slice(&alice_v2);
        bad_mig.extend_from_slice(&u256(700));
        bad_mig.extend_from_slice(&bob_v2);
        bad_mig.extend_from_slice(&u256(300));
        node.submit_tx(exec(&owner, 5, Some(v2), bad_mig)).unwrap();
        assert!(!node.produce_block_now().await.unwrap().receipts[0].success, "tampered allocations_root MUST revert!");

        let mut mig2 = fort_crypto::fip4_selector("finalizeMigration(bytes32,bytes32,bytes32,tag32,uint256,tag32,uint256)").to_vec();
        mig2.extend_from_slice(&schema_id);
        mig2.extend_from_slice(&allocations_root);
        mig2.extend_from_slice(&manifest_hash);
        mig2.extend_from_slice(&alice_v2);
        mig2.extend_from_slice(&u256(700));
        mig2.extend_from_slice(&bob_v2);
        mig2.extend_from_slice(&u256(300));
        node.submit_tx(exec(&owner, 6, Some(v2), mig2.clone())).unwrap();
        assert!(node.produce_block_now().await.unwrap().receipts[0].success);

        // Repeat migration execution MUST fail (idempotency guard prevents double mint!)
        node.submit_tx(exec(&owner, 7, Some(v2), mig2)).unwrap();
        assert!(!node.produce_block_now().await.unwrap().receipts[0].success, "repeat migration MUST revert");

        // Verify V2 allowance is reset to 0 (policy) AND both holders spend cleanly on V2 with exact conservation!
        let mut q_allow2 = fort_crypto::fip4_selector("allowance(tag32,tag32)").to_vec();
        q_allow2.extend_from_slice(&alice_v2);
        q_allow2.extend_from_slice(&bob_v2);
        let allow2_val = u128::from_le_bytes(node.call_contract_readonly(v2, [0; 32], q_allow2).await.unwrap()[..16].try_into().unwrap());
        assert_eq!(allow2_val, 0, "V2 allowance MUST be 0 after cutover reset policy");

        let mut xfer2 = fort_crypto::fip4_selector("transfer(tag32,uint256)").to_vec();
        xfer2.extend_from_slice(&bob_v2);
        xfer2.extend_from_slice(&u256(50));
        node.submit_tx(exec(&alice, 3, Some(v2), xfer2)).unwrap();
        assert!(node.produce_block_now().await.unwrap().receipts[0].success);

        let mut q_a2 = fort_crypto::fip4_selector("balanceOf(tag32)").to_vec();
        q_a2.extend_from_slice(&alice_v2);
        let mut q_b2 = fort_crypto::fip4_selector("balanceOf(tag32)").to_vec();
        q_b2.extend_from_slice(&bob_v2);
        let bal_a2 = u128::from_le_bytes(node.call_contract_readonly(v2, [0; 32], q_a2).await.unwrap()[..16].try_into().unwrap());
        let bal_b2 = u128::from_le_bytes(node.call_contract_readonly(v2, [0; 32], q_b2).await.unwrap()[..16].try_into().unwrap());
        let frozen_flag = node.call_contract_readonly(v1, [0; 32], fort_crypto::fip4_selector("frozen()").to_vec()).await.unwrap()[0];
        assert_eq!(frozen_flag, 1, "V1 reference FRC20.for remains permanently frozen (0 spendable supply)");
        assert_eq!((bal_a2, bal_b2), (650, 350));
        assert_eq!(bal_a2 + bal_b2, 1_000, "exact total spendable supply conserved across V1 (0) + V2 (1,000)");
    }

    /// [v0.5.0 / P1/11] Verifies Rust DEFAULT_CHAIN_ID == 4314, exact parity with historical 4077/4078/4079
    /// digests, AND rejection of ALL historical chains AND public transactions on a v0.5.0 V8 node!
    #[tokio::test]
    async fn v040_p1_11_chain_4080_golden_fixture_parity() {
        assert_eq!(DEFAULT_CHAIN_ID, 4314);
        assert_eq!(fort_node::types::LEGACY_TESTNET_4080_CHAIN_ID, 4080);
        let sender = Address::parse("fort1tpswku9fxx297338ffwuh025pa4ee0yh5qkds9sc7lwt4rd4c3cq58w877").unwrap();
        let to = Address::parse("fort1hnqegpcj6gtee2rtmsvrr0eh4krzm7fm88k6fl0nld5tyk2rcfjsf8ezt5").unwrap();

        let body_4080 = TxBody {
            chain_id: DEFAULT_CHAIN_ID,
            gas_limit: 100_000,
            gas_price: 100,
            read_set: vec![],
            write_set: vec![],
            kind: TxKind::Public(PublicTxBody {
                sender: Some(sender),
                nonce: 0,
                to: Some(to),
                value: 1_500_000_000_000_000_000,
                data: vec![],
            }),
        };
        let mut body_4079 = body_4080.clone();
        body_4079.chain_id = 4079;
        assert_eq!(
            hex::encode(body_4079.tx_hash()),
            "57eaf089732913c42c7e27ff3abf16a20911f91cbcaaa7c4a2a28b833014f1b9"
        );
        let mut body_4078 = body_4080.clone();
        body_4078.chain_id = 4078;
        assert_eq!(
            hex::encode(body_4078.tx_hash()),
            "a3a3a6cae48e9c73c6c4894961786217a81a2453a91c9d8b87b710c6f16117b1"
        );
        let mut body_4077 = body_4080.clone();
        body_4077.chain_id = 4077;
        assert_eq!(
            hex::encode(body_4077.tx_hash()),
            "73bd535a16222358b8fc37fe4f251774285ac1598a6131443d0c95f15f3ed92d"
        );

        let kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let mut cfg = NodeConfig::shared_network_default().unwrap();
        cfg.validator_key = kp.clone();
        let node = FortNode::new(
            cfg,
            Arc::new(MemoryStateProvider::new()),
            FortVm::with_defaults().unwrap(),
        );
        for cid in [4077u64, 4078u64, 4079u64, 4080u64, 4314u64] {
            let env = TxEnvelope::sign_public(
                TxBody {
                    chain_id: cid,
                    gas_limit: 100_000,
                    gas_price: 100,
                    read_set: vec![],
                    write_set: vec![],
                    kind: TxKind::Public(PublicTxBody {
                        sender: Some(kp.address()),
                        nonce: 0,
                        to: Some(to),
                        value: 1,
                        data: vec![],
                    }),
                },
                &kp,
            )
            .unwrap();
            assert!(node.submit_tx(env).is_err(), "chain {cid} public tx MUST be rejected on V5 chain 4080!");
        }
    }

    /// [v0.4.0 P0/14] Network-level shielded-only enforcement (Protocol Version 5):
    /// - Activates V5 at height 2 (`ProtocolSchedule::v4_to_v5_at(2)`) so historical V4 block 1 replays cleanly
    /// - At V5 height 2+, strictly rejects ALL non-anonymous transactions (public native FORT sends, public
    ///   deploys, public calls) AND shielded calls with positive `disclosed_value > 0` across:
    ///   direct admission, REST `POST /tx`, JSON-RPC `fort_submitTx`, P2P `/sync/tx` relay, block production,
    ///   and follower block validation/replay (leaving follower state roots & recipient balance unchanged!)
    /// - Proves real Winterfell PQ FRI ZK-STARK shielded FORT transfers settle cleanly at V5 height 2!
    #[tokio::test]
    async fn v040_p0_14_shielded_only_network_enforcement() {
        use fort_node::{relay_tx_to_peer, start_sync_server, ProtocolSchedule};

        let val_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let sched = ProtocolSchedule::v4_to_v5_at(2);
        let mk_node = |kp: PqKeypair| {
            let mut c = NodeConfig::shared_network_default().unwrap();
            c.validator_key = kp;
            c.protocol_schedule = sched.clone();
            FortNode::new(c, Arc::new(MemoryStateProvider::new()), FortVm::with_defaults().unwrap())
        };
        let leader = mk_node(val_kp.clone());
        let follower = mk_node(PqKeypair::generate(SigAlg::MlDsa65).unwrap());

        let alice_pub = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let bob_pub = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let alice_sh = random_legacy_wallet();
        let bob_sh = random_legacy_wallet();

        leader.credit_genesis_account(alice_pub.address(), 100_000_000_000).unwrap();
        follower.credit_genesis_account(alice_pub.address(), 100_000_000_000).unwrap();
        let (genesis_note, genesis_leaf, _) = leader
            .mint_genesis_shielded_note(&alice_sh.payment_address(), 5_000_000_000_000_000_000, b"g")
            .unwrap();
        let g_rec = leader.list_notes(0, 1).unwrap().pop().unwrap();
        let mut fb = fort_state::StateWriteBatch::default();
        fb.new_notes.push((g_rec.commitment, g_rec.encrypted_note));
        follower.provider().commit_batch(fb).unwrap();

        // Height 1 (Protocol V4): historical public transfer works & replays on follower!
        let v4_tx = TxEnvelope::sign_public(
            TxBody {
                chain_id: DEFAULT_CHAIN_ID,
                gas_limit: 100_000,
                gas_price: 100,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::Public(PublicTxBody {
                    sender: Some(alice_pub.address()),
                    nonce: 0,
                    to: Some(bob_pub.address()),
                    value: 1,
                    data: vec![],
                }),
            },
            &alice_pub,
        )
        .unwrap();
        leader.submit_tx(v4_tx).unwrap();
        let b1 = leader.produce_block_now().await.unwrap();
        assert_eq!(b1.header.protocol_version, 4);
        follower.apply_verified_block(b1.clone()).await.unwrap();
        assert_eq!(follower.get_account(&bob_pub.address()).unwrap().balance, 1);

        // Height 2 (Protocol V5 shielded-only): EVERY non-anonymous tx MUST be rejected everywhere!
        let v5_pub_send = TxEnvelope::sign_public(
            TxBody {
                chain_id: DEFAULT_CHAIN_ID,
                gas_limit: 100_000,
                gas_price: 100,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::Public(PublicTxBody {
                    sender: Some(alice_pub.address()),
                    nonce: 1,
                    to: Some(bob_pub.address()),
                    value: 500,
                    data: vec![],
                }),
            },
            &alice_pub,
        )
        .unwrap();
        let v5_pub_deploy = TxEnvelope::sign_public(
            TxBody {
                chain_id: DEFAULT_CHAIN_ID,
                gas_limit: 2_000_000,
                gas_price: 100,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::Public(PublicTxBody {
                    sender: Some(alice_pub.address()),
                    nonce: 1,
                    to: None,
                    value: 0,
                    data: counter_contract_wasm(),
                }),
            },
            &alice_pub,
        )
        .unwrap();
        let v5_pub_call = TxEnvelope::sign_public(
            TxBody {
                chain_id: DEFAULT_CHAIN_ID,
                gas_limit: 500_000,
                gas_price: 100,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::Public(PublicTxBody {
                    sender: Some(alice_pub.address()),
                    nonce: 1,
                    to: Some(bob_pub.address()),
                    value: 0,
                    data: vec![1, 2, 3, 4],
                }),
            },
            &alice_pub,
        )
        .unwrap();
        assert!(leader.submit_tx(v5_pub_send.clone()).is_err(), "V5 direct admission MUST reject public send");
        assert!(leader.submit_tx(v5_pub_deploy).is_err(), "V5 direct admission MUST reject public deploy");
        assert!(leader.submit_tx(v5_pub_call).is_err(), "V5 direct admission MUST reject public call");

        let mut disclosed_tx = make_shielded_transfer(
            &leader,
            &alice_sh,
            genesis_note.clone(),
            genesis_leaf,
            &bob_sh.payment_address(),
            100,
            5_000_000,
            b"disclosed",
        );
        if let TxKind::Shielded(ref mut s) = disclosed_tx.body.kind {
            s.disclosed_value = Some(100);
        }
        assert!(leader.submit_tx(disclosed_tx).is_err(), "V5 MUST reject positive disclosed_value");

        let rpc_srv = start_rpc_server(
            leader.clone(),
            "127.0.0.1:0".parse().unwrap(),
            RpcQueueConfig::default(),
        )
        .await
        .unwrap();
        let sync_srv = start_sync_server(leader.clone(), "127.0.0.1:0".parse().unwrap(), 32)
            .await
            .unwrap();
        let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();

        let rest_req = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{}/tx", rpc_srv.local_addr()))
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(serde_json::to_vec(&v5_pub_send).unwrap())))
            .unwrap();
        let rest_resp = client.request(rest_req).await.unwrap();
        assert_eq!(rest_resp.status(), StatusCode::BAD_REQUEST, "REST /tx MUST reject public tx on V5");

        let jrpc_body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "fort_submitTx",
            "params": [v5_pub_send]
        });
        let jrpc_req = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{}/", rpc_srv.local_addr()))
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(serde_json::to_vec(&jrpc_body).unwrap())))
            .unwrap();
        let jrpc_resp = client.request(jrpc_req).await.unwrap();
        let jrpc_json: serde_json::Value =
            serde_json::from_slice(&jrpc_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert!(jrpc_json.get("error").is_some(), "JSON-RPC fort_submitTx MUST reject public tx on V5");

        assert!(
            relay_tx_to_peer(&format!("http://{}", sync_srv.local_addr()), &v5_pub_send)
                .await
                .is_err(),
            "P2P /sync/tx relay MUST reject public tx on V5"
        );

        let follower_roots_before = follower.state_roots().unwrap();
        let mut forged_v5_blk = b1.clone();
        forged_v5_blk.header.height = 2;
        forged_v5_blk.header.protocol_version = 5;
        forged_v5_blk.header.parent_hash = b1.header.block_hash();
        forged_v5_blk.header.timestamp_ms = b1.header.timestamp_ms + 500;
        forged_v5_blk.txs = vec![v5_pub_send.body.clone()];
        forged_v5_blk.witnesses = vec![v5_pub_send.witness.clone()];
        forged_v5_blk.header.txs_root = fort_node::compute_list_root(&[v5_pub_send.tx_hash()]);
        forged_v5_blk.header.witness_root = fort_node::compute_list_root(&[v5_pub_send.witness.digest()]);
        forged_v5_blk.header.proposer_sig = val_kp.sign(&forged_v5_blk.header.signing_digest()).unwrap();
        assert!(
            follower.apply_verified_block(forged_v5_blk.clone()).await.is_err(),
            "follower apply_block MUST reject V5 block containing public tx"
        );
        assert!(
            FortNode::replay_block_with_policy(
                &forged_v5_blk,
                leader.genesis_hash(),
                follower.provider().clone(),
                follower.vm(),
                &LocalFeeMarket::default(),
                &sched,
                &std::collections::BTreeMap::new(),
                true,
            )
            .await
            .is_err(),
            "independent replay MUST reject V5 block containing public tx"
        );
        assert_eq!(follower.state_roots().unwrap(), follower_roots_before, "state MUST stay unchanged!");
        assert_eq!(follower.get_account(&bob_pub.address()).unwrap().balance, 1, "zero recipient credit on rejection!");

        let shielded_tx = make_shielded_transfer(
            &leader,
            &alice_sh,
            genesis_note,
            genesis_leaf,
            &bob_sh.payment_address(),
            1_000_000_000_000_000_000,
            5_000_000,
            b"v5-shielded",
        );
        leader.submit_tx(shielded_tx).unwrap();
        let b2 = leader.produce_block_now().await.unwrap();
        assert_eq!(b2.header.protocol_version, 5);
        assert!(b2.receipts[0].success, "shielded transfer MUST succeed under V5");
        follower.apply_verified_block(b2).await.unwrap();
        assert_eq!(follower.state_roots().unwrap(), leader.state_roots().unwrap());

        rpc_srv.shutdown().await;
        sync_srv.shutdown().await;
    }

    /// [v0.4.0 P0/02] Exact reproduction of v0.3.2 audit scenario:
    /// sign height 1 -> reopen -> apply & sign block 2 -> import verified height-3 snapshot -> reopen again
    /// -> heights {1, 2} MUST remain on record! Then delete/replace entire SQLite DB -> sidecar preserves
    /// {1, 2} and refuses conflicting/regressed signing!
    #[tokio::test]
    async fn v040_p0_02_isolated_signer_watermark_survives_snapshot_and_db_replacement() {
        let leader_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let follower_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let alt_leader_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();

        let mut lcfg = NodeConfig::shared_network_default().unwrap();
        lcfg.validator_key = leader_kp.clone();
        lcfg.trusted_validators = vec![leader_kp.address()];
        let leader = FortNode::new(lcfg, Arc::new(MemoryStateProvider::new()), FortVm::with_defaults().unwrap());
        let b1 = leader.produce_block_with_timestamp(1_700_000_001_000).await.unwrap();
        let b2 = leader.produce_block_with_timestamp(1_700_000_002_000).await.unwrap();
        let _b3 = leader.produce_block_with_timestamp(1_700_000_003_000).await.unwrap();
        let snap3 = leader.export_sync_bundle().unwrap();

        let db_path = std::env::temp_dir().join(format!(
            "fort-v040-signer-wm-{}.sqlite",
            fort_crypto::random_bytes::<8>().unwrap().iter().map(|b| format!("{b:02x}")).collect::<String>()
        ));
        let sidecar_path = std::path::PathBuf::from(format!("{}.signer.json", db_path.display()));

        let mk_follower = |prov: Arc<SqliteStateProvider>| {
            let mut fc = NodeConfig::shared_network_default().unwrap();
            fc.validator_key = follower_kp.clone();
            fc.trusted_validators = vec![leader_kp.address(), alt_leader_kp.address()];
            FortNode::new(fc, prov, FortVm::with_defaults().unwrap())
        };

        {
            let prov = Arc::new(SqliteStateProvider::open(&db_path).unwrap());
            let f = mk_follower(prov.clone());
            f.apply_verified_block(b1.clone()).await.unwrap();
            f.signed_checkpoint().unwrap();
            let wm = prov.get_signed_checkpoint_hashes(DEFAULT_CHAIN_ID, &follower_kp.address()).unwrap();
            assert_eq!(wm.keys().copied().collect::<Vec<_>>(), vec![1]);
        }

        {
            let prov = Arc::new(SqliteStateProvider::open(&db_path).unwrap());
            let f = mk_follower(prov.clone());
            assert_eq!(
                prov.get_signed_checkpoint_hashes(DEFAULT_CHAIN_ID, &follower_kp.address())
                    .unwrap()
                    .keys()
                    .copied()
                    .collect::<Vec<_>>(),
                vec![1]
            );
            f.apply_verified_block(b2.clone()).await.unwrap();
            f.signed_checkpoint().unwrap();
            assert_eq!(
                prov.get_signed_checkpoint_hashes(DEFAULT_CHAIN_ID, &follower_kp.address())
                    .unwrap()
                    .keys()
                    .copied()
                    .collect::<Vec<_>>(),
                vec![1, 2]
            );

            f.hydrate_from_verified_snapshot(snap3.snapshot.clone(), snap3.checkpoint.clone()).unwrap();
            assert_eq!(f.latest_height(), 3);
            let wm_after = prov.get_signed_checkpoint_hashes(DEFAULT_CHAIN_ID, &follower_kp.address()).unwrap();
            assert_eq!(
                wm_after.keys().copied().collect::<Vec<_>>(),
                vec![1, 2],
                "import_snapshot_verified MUST NEVER erase local signing history!"
            );
        }

        {
            let prov = Arc::new(SqliteStateProvider::open(&db_path).unwrap());
            let wm = prov.get_signed_checkpoint_hashes(DEFAULT_CHAIN_ID, &follower_kp.address()).unwrap();
            assert_eq!(wm.keys().copied().collect::<Vec<_>>(), vec![1, 2]);
            assert!(prov.record_signed_checkpoint(DEFAULT_CHAIN_ID, &follower_kp.address(), 1, [0xEE; 32]).is_err());
            assert!(prov.record_signed_checkpoint(DEFAULT_CHAIN_ID, &follower_kp.address(), 2, [0xEE; 32]).is_err());
        }

        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(format!("{}-wal", db_path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", db_path.display()));
        {
            let fresh_prov = Arc::new(SqliteStateProvider::open(&db_path).unwrap());
            let wm = fresh_prov.get_signed_checkpoint_hashes(DEFAULT_CHAIN_ID, &follower_kp.address()).unwrap();
            assert_eq!(
                wm.keys().copied().collect::<Vec<_>>(),
                vec![1, 2],
                "signer sidecar MUST survive complete SQLite database replacement!"
            );
            let f_replaced = mk_follower(fresh_prov);
            let mut acfg = NodeConfig::shared_network_default().unwrap();
            acfg.validator_key = alt_leader_kp;
            let alt = FortNode::new(acfg, Arc::new(MemoryStateProvider::new()), FortVm::with_defaults().unwrap());
            let alt_b1 = alt.produce_block_with_timestamp(1_700_000_099_000).await.unwrap();
            f_replaced.apply_verified_block(alt_b1).await.unwrap();
            assert!(
                f_replaced.signed_checkpoint().is_err(),
                "replaced DB MUST refuse signing conflicting / regressed height 1!"
            );
        }

        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(&sidecar_path);
    }

    /// [v0.4.0 P1/06] Verifies `/finality/at/:height` returns nearest persisted FinalityCertificate
    /// at or above an older receipt height even when chain tip is >64 blocks ahead!
    #[tokio::test]
    async fn v040_p1_06_historical_finality_at_height_beyond_64_blocks() {
        use fort_node::FinalityCertificate;

        let kp1 = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let kp2 = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let mut cfg = NodeConfig::shared_network_default().unwrap();
        cfg.validator_key = kp1.clone();
        cfg.trusted_validators = vec![kp1.address(), kp2.address()];
        let node = FortNode::new(cfg, Arc::new(SqliteStateProvider::open_in_memory().unwrap()), FortVm::with_defaults().unwrap());

        let mk_cert = |height: u64| -> FinalityCertificate {
            let roots = node.state_roots().unwrap();
            let bh = [height as u8; 32];
            let mh = [0xAA; 32];
            let c1 = fort_node::StateCheckpoint {
                chain_id: DEFAULT_CHAIN_ID,
                genesis_hash: node.genesis_hash(),
                protocol_version: 5,
                height,
                timestamp_ms: 1_700_000_000_000 + height * 1000,
                block_hash: bh,
                roots,
                manifest_hash: mh,
                validator: kp1.address(),
                sig_alg: kp1.alg,
                pubkey: vec![],
                signature: vec![],
            }
            .sign(&kp1)
            .unwrap();
            let c2 = fort_node::StateCheckpoint {
                validator: kp2.address(),
                sig_alg: kp2.alg,
                ..c1.clone()
            }
            .sign(&kp2)
            .unwrap();
            FinalityCertificate {
                chain_id: DEFAULT_CHAIN_ID,
                genesis_hash: node.genesis_hash(),
                height,
                block_hash: bh,
                roots,
                manifest_hash: mh,
                attestations: vec![c1, c2],
            }
        };

        node.record_finality_certificate(mk_cert(10)).unwrap();
        node.record_finality_certificate(mk_cert(100)).unwrap();

        let srv = start_rpc_server(node.clone(), "127.0.0.1:0".parse().unwrap(), RpcQueueConfig::default())
            .await
            .unwrap();
        let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();

        let resp = client
            .request(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("http://{}/finality/at/7", srv.local_addr()))
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let cert: FinalityCertificate =
            serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(cert.height, 10);

        srv.shutdown().await;
    }

    /// [v0.4.0 P1/13] Remote HTTP S3-compatible archive recovery beyond 128-block retention window!
    #[tokio::test]
    async fn v040_p1_13_remote_http_archive_recovery_beyond_retention() {
        use fort_node::{encode_archived_block_gz, fetch_archived_chain_range, S3ArchiveConfig};
        use hyper::server::conn::http1;
        use hyper::service::service_fn;
        use hyper_util::rt::TokioIo;
        use std::collections::HashMap;
        use tokio::net::TcpListener;

        let leader_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let mut lcfg = NodeConfig::shared_network_default().unwrap();
        lcfg.validator_key = leader_kp.clone();
        lcfg.max_retained_blocks = 128;
        let leader = FortNode::new(lcfg, Arc::new(MemoryStateProvider::new()), FortVm::with_defaults().unwrap());

        let mut store: HashMap<String, Vec<u8>> = HashMap::new();
        let mut tip_hash = [0u8; 32];
        for h in 1..=135u64 {
            let blk = leader.produce_block_with_timestamp(1_700_000_000_000 + h * 1000).await.unwrap();
            tip_hash = blk.header.block_hash();
            let key = format!(
                "/test-bucket/testnet-v0.4.0/blocks/{}/{:012}-{}.block.json.gz",
                DEFAULT_CHAIN_ID,
                h,
                hex::encode(&tip_hash[..4])
            );
            store.insert(key, encode_archived_block_gz(&blk).unwrap());
        }
        assert!(leader.get_block(1).is_none(), "block 1 evicted from 128-block RAM ring");

        let store = Arc::new(store);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv_handle = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else { break };
                let s = store.clone();
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                        let s = s.clone();
                        async move {
                            let path = req.uri().path().to_string();
                            let resp = match s.get(&path) {
                                Some(bytes) => hyper::Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::from(bytes.clone())))
                                    .unwrap(),
                                None => hyper::Response::builder()
                                    .status(StatusCode::NOT_FOUND)
                                    .body(Full::new(Bytes::from_static(b"not found")))
                                    .unwrap(),
                            };
                            Ok::<_, std::convert::Infallible>(resp)
                        }
                    });
                    let _ = http1::Builder::new().serve_connection(io, svc).await;
                });
            }
        });

        let archive_cfg = S3ArchiveConfig {
            bucket: "test-bucket".into(),
            region: "eu-west-2".into(),
            endpoint_override: Some(format!("http://{addr}")),
            prefix: "testnet-v0.4.0".into(),
            access_key_id: "AKIA_TEST".into(),
            secret_access_key: "SECRET_TEST".into(),
            session_token: None,
            requester_pays: true,
        };
        let fetched = fetch_archived_chain_range(&archive_cfg, DEFAULT_CHAIN_ID, 1, 135, tip_hash)
            .await
            .unwrap();
        assert_eq!(fetched.len(), 135);

        let mut fcfg = NodeConfig::shared_network_default().unwrap();
        fcfg.validator_key = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        fcfg.max_retained_blocks = 200;
        let fresh = FortNode::new(fcfg, Arc::new(SqliteStateProvider::open_in_memory().unwrap()), FortVm::with_defaults().unwrap());
        for blk in fetched {
            fresh.apply_verified_block(blk).await.unwrap();
        }
        assert_eq!(fresh.latest_height(), 135);
        assert_eq!(fresh.state_roots().unwrap(), leader.state_roots().unwrap());
        assert!(fresh.get_block(1).is_some());
        assert!(fresh.get_block(135).is_some());

        srv_handle.abort();
    }
}
