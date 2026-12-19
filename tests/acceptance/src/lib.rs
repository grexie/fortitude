//! End-to-end Acceptance Test Suite proving all 6 Fortitude (`FORT`) Acceptance Criteria
//! plus Post-Quantum Privacy & Strict Transaction Unlinkability.

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use fort_crypto::{
        compute_value_commitment, random_bytes, sha3_256, Address, EncryptedNote,
        HashShieldedEngine, PqKeypair, ShieldedWallet, SigAlg, SpendWitness, NATIVE_FORT_ASSET_ID,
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
        let anchor_root = node.state_roots().unwrap().note_root;
        let merkle_path = node.note_merkle_path(leaf_index).unwrap().unwrap();
        let change = spend_note.value - amount - fee;

        let (out_recip, enc_recip) =
            EncryptedNote::seal(recipient, amount, NATIVE_FORT_ASSET_ID, memo).unwrap();
        let (out_change, enc_change) = if change > 0 {
            EncryptedNote::seal(&sender.payment_address(), change, NATIVE_FORT_ASSET_ID, b"chg")
                .unwrap()
        } else {
            EncryptedNote::seal_decoy().unwrap()
        };

        let nf = sender.nullifier_for(&spend_note);
        let val_blind = random_bytes::<32>().unwrap();
        let val_cm = compute_value_commitment(0, &val_blind);
        let caller_tag = random_bytes::<32>().unwrap();

        let body = TxBody {
            chain_id: DEFAULT_CHAIN_ID,
            gas_limit: 200_000,
            gas_price: 100,
            read_set: vec![],
            write_set: vec![],
            kind: TxKind::Shielded(ShieldedTxBody {
                anchor_root,
                nullifiers: vec![nf],
                output_commitments: vec![out_recip.commitment(), out_change.commitment()],
                encrypted_notes: vec![enc_recip, enc_change],
                attached_value_commitment: val_cm,
                disclosed_value: None,
                fee,
                caller_tag,
                target_contract: None,
                deploy_salt: None,
                payload: vec![],
            }),
        };
        let pub_inputs = body.shielded_public_inputs().unwrap();
        let proof = HashShieldedEngine::prove(
            sender,
            &[SpendWitness {
                note: spend_note,
                merkle_path,
            }],
            &[out_recip, out_change],
            0,
            &val_blind,
            &pub_inputs,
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
        let anchor_root = node.state_roots().unwrap().note_root;
        let merkle_path = node.note_merkle_path(leaf_index).unwrap().unwrap();
        let change = spend_note.value - fee;

        let (out_change, enc_change) =
            EncryptedNote::seal(&caller.payment_address(), change, NATIVE_FORT_ASSET_ID, b"chg")
                .unwrap();
        let (out_decoy, enc_decoy) = EncryptedNote::seal_decoy().unwrap();

        let nf = caller.nullifier_for(&spend_note);
        let val_blind = random_bytes::<32>().unwrap();
        let val_cm = compute_value_commitment(0, &val_blind);
        let caller_tag = if scoped {
            caller.derive_caller_tag(&contract, None)
        } else {
            caller.derive_caller_tag(&contract, Some(random_bytes::<32>().unwrap()))
        };

        let body = TxBody {
            chain_id: DEFAULT_CHAIN_ID,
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
                nullifiers: vec![nf],
                output_commitments: vec![out_change.commitment(), out_decoy.commitment()],
                encrypted_notes: vec![enc_change, enc_decoy],
                attached_value_commitment: val_cm,
                disclosed_value: None,
                fee,
                caller_tag,
                target_contract: Some(contract),
                deploy_salt: None,
                payload,
            }),
        };
        let pub_inputs = body.shielded_public_inputs().unwrap();
        let proof = HashShieldedEngine::prove(
            caller,
            &[SpendWitness {
                note: spend_note,
                merkle_path,
            }],
            &[out_change, out_decoy],
            0,
            &val_blind,
            &pub_inputs,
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
        let cfg = NodeConfig::devnet_default().unwrap();
        let node = FortNode::new(cfg.clone(), provider1.clone(), vm1);

        let deployer = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let alice = ShieldedWallet::from_master_seed(&[0x11; 32]).unwrap();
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

        // Replay block 1 onto provider2.
        let replay1 = FortNode::replay_block(
            &blk1,
            provider2.clone(),
            node2.vm(),
            &LocalFeeMarket::default(),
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
            vec![b"hits".to_vec()],
            2_000_000,
            10_000_000,
            false,
        );
        node.submit_tx(call_tx).unwrap();
        let blk2 = node.produce_block_with_timestamp(1_700_000_001_300).await.unwrap();
        assert!(blk2.receipts[0].success);
        assert_eq!(blk2.receipts[0].output, 42u64.to_le_bytes());

        // Replay block 2 on an independent VM & provider and assert bit-for-bit equality!
        let mut fm2 = LocalFeeMarket::default();
        fm2.update_after_block(&replay1.gas_by_target);
        let replay2 = FortNode::replay_block(&blk2, provider2.clone(), node2.vm(), &fm2)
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
        let node = FortNode::new(NodeConfig::devnet_default().unwrap(), provider, vm);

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
        let (hello, kem_a) = initiate_p2p_handshake(&val_a).unwrap();
        let (accept, sess_b) = respond_p2p_handshake(&val_b, &hello).unwrap();
        let sess_a = finalize_p2p_handshake(&kem_a, &accept).unwrap();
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
        let node = FortNode::new(NodeConfig::devnet_default().unwrap(), provider, vm);

        let deployer = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        node.credit_genesis_account(deployer.address(), 100_000_000_000)
            .unwrap();

        let alice = ShieldedWallet::generate().unwrap();
        let bob = ShieldedWallet::generate().unwrap();
        let carol = ShieldedWallet::generate().unwrap();

        // Mint 4 private notes for 4 independent concurrent shielded contract calls.
        let mut wallets = Vec::new();
        let mut notes = Vec::new();
        for i in 0..4u8 {
            let w = ShieldedWallet::generate().unwrap();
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
                10_000_000,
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
        assert_ne!(wb.ephemeral_pubkey, wc.ephemeral_pubkey); // Fresh one-time signing key!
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

        // Verify double-spending Alice's already-spent note is REJECTED!
        node.submit_tx(tx_to_bob).unwrap();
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
        let node = FortNode::new(NodeConfig::devnet_default().unwrap(), provider, vm);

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
        let mut cfg = NodeConfig::devnet_default().unwrap();
        cfg.slot_interval = Duration::from_millis(250);
        let node = FortNode::new(cfg, provider, FortVm::with_defaults().unwrap());

        let alice = ShieldedWallet::generate().unwrap();
        let bob = ShieldedWallet::generate().unwrap();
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

        // Wait up to 1s for the 250ms PoA block producer to finalize it.
        let mut confirmed = false;
        for _ in 0..10 {
            tokio::time::sleep(Duration::from_millis(120)).await;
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
}
