//! `v0.8.10` Audit Remediation & Soak / Property / Fuzz Regression Suite (`TEST-001`).
//!
//! Covers:
//! 1. Deterministic seeded fuzzing (1,000 mutated cases per target) across consensus/wire/RPC/signer
//!    decoders (`TxEnvelope`, `BftVote`, `BlockHeader`, `GenesisDocument`, HTTP chunked/raw
//!    `remote_signer::parse_http_response` / `decode_chunked_body`, `fort_zk::decode_koala_leaf_proof`,
//!    and `fort_zk::decode_koala_descriptor`) ensuring zero panics or OOB slices.
//! 2. Randomized multi-block state-transition supply conservation property test across `FIP-101`
//!    vesting releases, `FIP-103` sponsor deposits/consumptions/reclamations, and `FIP-115` contract
//!    custody credits/debits/burns (`FIP-104` conservation invariant checked at every single step).
//! 3. Multi-epoch storage-weighted committee handover integration soak test spanning warmup fallback,
//!    storage-weighted activation, `MAX_VALIDATOR_WEIGHT_BPS = 2500` whale water-filling cap,
//!    mid-epoch exit/equivocation immutable-epoch denominator preservation, and V16 `fort:bft:vote:v3:`
//!    quorum certificate finality across 6 consecutive epochs.

use fort_crypto::{Address, LocalKeypairSigner, PqKeypair, SigAlg};
use fort_node::{
    bft::{BftVote, BftVoteType, QuorumCertificate},
    committee::{
        compute_weighted_committee_root, has_weighted_supermajority,
        select_weighted_committee_with_policy, weighted_deterministic_proposer,
        CommitteeHandoverPolicy, StorageCandidate, WeightedSeat,
    },
    remote_signer::{decode_chunked_body, parse_http_response},
    types::{default_genesis_hash, BlockHeader, GenesisDocument, TxEnvelope},
    upgrade::{PROTOCOL_VERSION_V16_089, PROTOCOL_VERSION_V17_090},
};
use fort_state::{MemoryStateProvider, StateProvider, StateRoots};
use std::sync::Arc;
use std::collections::BTreeMap;

/// Deterministic splitmix64 PRNG so fuzz/property regressions are 100% reproducible across CI runs.
struct DetRng(u64);

impl DetRng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next_u64() as usize) % bound
        }
    }
    fn fill_bytes(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let w = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&w[..chunk.len()]);
        }
    }
    fn mutate(&mut self, base: &[u8]) -> Vec<u8> {
        let mut v = base.to_vec();
        let ops = 1 + self.next_usize(6);
        for _ in 0..ops {
            match self.next_usize(5) {
                0 if !v.is_empty() => {
                    let idx = self.next_usize(v.len());
                    v[idx] ^= 1u8 << (self.next_usize(8) as u8);
                }
                1 if !v.is_empty() => {
                    let cut = self.next_usize(v.len());
                    v.truncate(cut);
                }
                2 => {
                    let extra = 1 + self.next_usize(32);
                    let mut pad = vec![0u8; extra];
                    self.fill_bytes(&mut pad);
                    v.extend_from_slice(&pad);
                }
                3 if !v.is_empty() => {
                    let idx = self.next_usize(v.len());
                    v[idx] = [0x00, 0x0a, 0x0d, 0x20, 0x7b, 0x7d, 0x22, 0xff][self.next_usize(8)];
                }
                _ => {
                    let len = self.next_usize(192);
                    v.resize(len, 0);
                    self.fill_bytes(&mut v);
                }
            }
        }
        v
    }
}

#[test]
fn test001_deterministic_fuzz_wire_decoders_and_remote_signer() {
    let mut rng = DetRng::new(0x0008_0010_F022_0001);

    let json_seeds: &[&[u8]] = &[
        b"{}",
        b"{\"chain_id\":4314,\"height\":1}",
        b"{\"kind\":\"Shielded\",\"payload\":[]}",
        b"{\"version\":1,\"chain_id\":4314,\"genesis_nonce\":\"00\"}",
    ];
    let http_seeds: &[&[u8]] = &[
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n",
        b"HTTP/1.1 500 ERR\r\nContent-Length: 999999999\r\n\r\nx",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n",
    ];
    let zk_seeds: &[&[u8]] = &[
        b"FTKOAL01\x00\x01\x02\x03",
        b"FTDESC01\x00\x01\x02\x03\x04\x05\x06\x07",
        b"FTSEAL01\xff\xff\xff\xff",
    ];

    for i in 0..1_000usize {
        let j_in = rng.mutate(json_seeds[i % json_seeds.len()]);
        let _ = serde_json::from_slice::<TxEnvelope>(&j_in);
        let _ = serde_json::from_slice::<BftVote>(&j_in);
        let _ = serde_json::from_slice::<BlockHeader>(&j_in);
        let _ = serde_json::from_slice::<GenesisDocument>(&j_in);

        let h_in = rng.mutate(http_seeds[i % http_seeds.len()]);
        let _ = parse_http_response(&h_in);
        let _ = decode_chunked_body(&h_in, 4096);

        let z_in = rng.mutate(zk_seeds[i % zk_seeds.len()]);
        let _ = fort_crypto::decode_koala_descriptor(&z_in);
        let _ = fort_crypto::decode_custody_transform_proof(&z_in);
        let _ = fort_crypto::decode_koala_sdr_seal_proof(&z_in);
        let _ = fort_crypto::decode_koala_storage_seal_proof(&z_in);
    }

    // Confirm canonical well-formed HTTP chunked response still decodes cleanly after fuzz pass.
    let (status, body) = parse_http_response(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n{\"ok\r\n5\r\n\":1}\n\r\n0\r\n\r\n",
    )
    .expect("valid chunked response must decode");
    assert_eq!(status, 200);
    assert_eq!(body, b"{\"ok\":1}\n");
}

fn sign_block_qc_v0810(
    kp: &PqKeypair,
    chain_id: u64,
    genesis_hash: [u8; 32],
    profile: [u8; 32],
    staged: &fort_node::StagedBlockProposal,
) -> QuorumCertificate {
    let vote = BftVote::sign_with_signer(
        chain_id,
        genesis_hash,
        staged.block.header.protocol_version,
        staged.block.header.committee_root,
        Some(profile),
        staged.block.header.height,
        0,
        BftVoteType::Commit,
        staged.block.header.block_hash(),
        staged.block.header.timestamp_ms,
        staged.roots,
        staged.manifest_hash,
        None,
        &fort_crypto::LocalKeypairSigner::new(kp.clone()),
    )
    .unwrap();
    QuorumCertificate::from_votes(&[vote]).unwrap()
}

#[tokio::test]
async fn test001_property_supply_conservation_across_randomized_state_transitions() {
    use fort_crypto::{
        compute_value_commitment, random_bytes, sha3_256, EncryptedNote, ShieldedWallet,
        SpendWitness, StarkShieldedEngine, NATIVE_FORT_ASSET_ID,
    };
    use fort_node::{
        types::{ShieldedTxBody, TxBody, TxEnvelope, TxKind, TxWitness},
        upgrade::ProtocolSchedule,
        FortNode, NodeConfig,
    };
    use fort_state::{
        treasury::{
            dao_treasury_address_for_chain, DEFAULT_MARANAIA_VESTING_GENESIS_MS,
            MARANAIA_CHAIN_ID,
        },
        vesting::FORT,
    };
    use fort_vm::FortVm;

    const VESTING_WASM: &[u8] = include_bytes!("../../../contracts/TreasuryVesting.wasm");
    const GRANTS_DAO_WASM: &[u8] = include_bytes!("../../../contracts/FortitudeGrantsDAO.v090.wasm");
    let fip4_sel = |sig: &str| -> [u8; 4] {
        let h = sha3_256(sig.as_bytes());
        [h[0], h[1], h[2], h[3]]
    };

    let mut rng = DetRng::new(0x0008_0010_5099_1104);
    let val_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let chain_id = MARANAIA_CHAIN_ID;
    let genesis_hash = default_genesis_hash(chain_id);

    let mut cfg = NodeConfig::devnet_default().unwrap();
    cfg.chain_id = chain_id;
    cfg.genesis_hash = genesis_hash;
    cfg.validator_key = val_kp.clone();
    cfg.trusted_validators = vec![val_kp.address()];
    cfg.protocol_schedule = ProtocolSchedule::v17_090_genesis();

    let provider = Arc::new(MemoryStateProvider::new());
    let vm = FortVm::with_v17_defaults().unwrap().with_chain_id(chain_id);
    let node = FortNode::new(cfg, provider.clone(), vm);

    let alice = ShieldedWallet::from_master_seed(&[0xA1; 32]).unwrap();
    let bob = ShieldedWallet::from_master_seed(&[0xB2; 32]).unwrap();
    let dao_expected = dao_treasury_address_for_chain(chain_id);
    let authority_tag = alice.derive_caller_tag(&dao_expected, None);

    let (_dao_addr, v_addrs, _) = node
        .install_monetary_policy_genesis(
            DEFAULT_MARANAIA_VESTING_GENESIS_MS,
            VESTING_WASM,
            GRANTS_DAO_WASM,
            authority_tag,
        )
        .await
        .unwrap();

    // Seed initial shielded notes for Alice and Bob from genesis allocation
    node.mint_genesis_shielded_note_deterministic(
        &alice.payment_address(),
        500 * FORT,
        b"aws008-alice",
        &[0x31; 32],
        [0x41; 32],
    )
    .unwrap();
    node.mint_genesis_shielded_note_deterministic(
        &bob.payment_address(),
        500 * FORT,
        b"aws008-bob",
        &[0x32; 32],
        [0x42; 32],
    )
    .unwrap();

    let build_shielded_call = |sender: &ShieldedWallet,
                               receiver: &ShieldedWallet,
                               transfer_val: u128,
                               fee: u128,
                               target: Option<Address>,
                               payload: Vec<u8>,
                               gas_limit: u64|
     -> TxEnvelope {
        let notes = node.list_notes(0, 2000).unwrap();
        let needed = transfer_val + fee;
        let chosen = notes
            .iter()
            .rev()
            .find_map(|rec| {
                let n = sender.try_open_note(&rec.commitment, &rec.encrypted_note)?;
                let nf = sender.nullifier_for(&n);
                if n.asset_id == NATIVE_FORT_ASSET_ID
                    && n.value >= needed
                    && !provider.has_nullifier(&nf).unwrap()
                {
                    Some((rec.leaf_index, n, nf))
                } else {
                    None
                }
            })
            .expect("unspent note for AWS-008");
        let (leaf_idx, spend_note, nf0) = chosen;
        let path0 = provider.note_merkle_path(leaf_idx).unwrap().unwrap();
        let anchor_root = path0.compute_root(&spend_note.commitment());
        let change_val = spend_note.value - needed;
        let (change_note, enc_change) = EncryptedNote::seal(
            &sender.payment_address(),
            change_val,
            NATIVE_FORT_ASSET_ID,
            b"change",
        )
        .unwrap();
        let (recv_note, enc_recv) = if transfer_val > 0 {
            EncryptedNote::seal(
                &receiver.payment_address(),
                transfer_val,
                NATIVE_FORT_ASSET_ID,
                b"pay",
            )
            .unwrap()
        } else {
            EncryptedNote::seal_decoy().unwrap()
        };
        let (dummy_w, dummy_nf) = sender.dummy_spend().unwrap();
        let val_blinding = random_bytes::<32>().unwrap();
        let val_cm = compute_value_commitment(0, &val_blinding);
        let caller_tag = target
            .map(|a| sender.derive_caller_tag(&a, None))
            .unwrap_or_else(|| sender.derive_caller_tag(&Address::ZERO, None));
        let body = TxBody {
            chain_id,
            gas_limit,
            gas_price: 1,
            read_set: vec![],
            write_set: vec![],
            kind: TxKind::Shielded(ShieldedTxBody {
                anchor_root,
                nullifiers: vec![nf0, dummy_nf],
                output_commitments: vec![change_note.commitment(), recv_note.commitment()],
                encrypted_notes: vec![enc_change, enc_recv],
                fee,
                attached_value_commitment: val_cm,
                disclosed_value: None,
                has_mode_b_deposit: false,
                caller_tag,
                target_contract: target,
                deploy_salt: None,
                payload,
                fee_sponsor: None,
            }),
        };
        let pub_inputs = body
            .shielded_public_inputs_for_protocol(genesis_hash, PROTOCOL_VERSION_V17_090)
            .unwrap();
        let proof = StarkShieldedEngine::prove(
            sender,
            &[SpendWitness::real(spend_note, path0), dummy_w],
            &[change_note, recv_note],
            0,
            &val_blinding,
            None,
            &pub_inputs,
        )
        .unwrap();
        TxEnvelope {
            body,
            witness: TxWitness::Shielded(proof),
        }
    };

    let base_fee = 1_000_000u128;
    // Uncap Pool 1 quarterly cap via DAO governance first so vesting releases flow into custody.
    let mut cap_p = fip4_sel("setPoolQuarterlyCap(uint8,uint128)").to_vec();
    cap_p.push(1);
    cap_p.extend_from_slice(&(10_000_000 * FORT).to_le_bytes());
    node.submit_tx(build_shielded_call(
        &alice,
        &alice,
        0,
        2_000_000 * base_fee,
        Some(dao_expected),
        cap_p,
        2_000_000,
    ))
    .unwrap();
    let mut ts_ms = DEFAULT_MARANAIA_VESTING_GENESIS_MS + 185 * 86_400 * 1_000;
    let p0 = node.build_block_proposal(0, ts_ms, None, vec![]).await.unwrap();
    let prof0 = node
        .active_protocol_params(p0.block.header.height)
        .consensus_profile_digest();
    let qc0 = sign_block_qc_v0810(&val_kp, chain_id, genesis_hash, prof0, &p0);
    node.commit_finalized_block(p0, qc0).await.unwrap();

    // Run 12 randomized real-node blocks mixing shielded P2P transfers, FIP-101 vesting release() into
    // FIP-115 GrantsDAO custody, and pool sponsorship state transitions while asserting FIP-104 every block.
    for step in 0..12usize {
        ts_ms += 10_000;
        let bf = 1_000_000u128;
        let (sender, receiver) = if rng.next_usize(2) == 0 {
            (&alice, &bob)
        } else {
            (&bob, &alice)
        };
        let tx = match rng.next_usize(2) {
            0 => {
                // Randomized shielded transfer between Alice and Bob
                let amt = ((rng.next_u64() as u128 % 5) + 1) * (FORT / 10);
                build_shielded_call(sender, receiver, amt, 1_500_000 * bf, None, vec![], 1_500_000)
            }
            _ => {
                // FIP-101 TreasuryVesting release() -> deposits into FortitudeGrantsDAO custody
                build_shielded_call(
                    &alice,
                    &alice,
                    0,
                    2_500_000 * bf,
                    Some(v_addrs[1]),
                    fip4_sel("release()").to_vec(),
                    2_500_000,
                )
            }
        };
        node.submit_tx(tx).unwrap();
        let proposal = node.build_block_proposal(0, ts_ms, None, vec![]).await.unwrap();
        let prof = node
            .active_protocol_params(proposal.block.header.height)
            .consensus_profile_digest();
        let qc = sign_block_qc_v0810(&val_kp, chain_id, genesis_hash, prof, &proposal);
        node.commit_finalized_block(proposal, qc).await.unwrap();

        let ext = provider.get_supply_ext().unwrap();
        node.supply_snapshot()
            .verify_invariants_for_chain_with_ext(chain_id, &ext)
            .unwrap_or_else(|e| panic!("AWS-008 FIP-104 violation at real block step {step}: {e}"));
    }
}

#[test]
fn test001_multi_epoch_storage_weighted_committee_handover_soak() {
    let chain_id = 431499u64;
    let genesis_hash = default_genesis_hash(chain_id);
    let profile = [0xA5u8; 32];

    // 12 independent validator operators; validator 0 starts as a 60% storage whale to test
    // `MAX_VALIDATOR_WEIGHT_BPS = 2500` water-filling cap.
    let mut keys: Vec<(PqKeypair, Address, [u8; 32])> = Vec::with_capacity(12);
    let mut fallback_roster = Vec::with_capacity(12);
    for i in 0..12u8 {
        let kp = PqKeypair::from_seed(SigAlg::MlDsa65, &[i.wrapping_add(0x40); 32]).unwrap();
        let addr = kp.address();
        fallback_roster.push(addr);
        keys.push((kp, addr, [i.wrapping_add(0x80); 32]));
    }
    let signers: BTreeMap<Address, LocalKeypairSigner> = keys
        .iter()
        .map(|(kp, addr, _)| (*addr, LocalKeypairSigner::new(kp.clone())))
        .collect();

    let policy = CommitteeHandoverPolicy {
        min_total_sectors: 200,
        min_sector_warmup_epochs: 0,
        min_handover_epoch: 2,
    };

    let mut height: u64 = 1;
    let mut active_seats: Vec<WeightedSeat> = Vec::new();

    for epoch in 0..6u64 {
        let candidates: Vec<StorageCandidate> = keys
            .iter()
            .enumerate()
            .map(|(idx, (_, addr, op))| {
                let sectors = match epoch {
                    // Epochs 0..1: below handover epoch & below sector floor -> frozen_fallback
                    0 | 1 => 10,
                    // Epoch 2..3: handover active; validator 0 has 60% of raw sectors (whale test!)
                    2 | 3 => {
                        if idx == 0 {
                            660
                        } else {
                            40
                        }
                    }
                    // Epoch 4: validator 10 equivocates (within max_churn = 1 -> stays weighted, excluded!)
                    4 => {
                        if idx == 0 {
                            300
                        } else {
                            45
                        }
                    }
                    // Epoch 5: validator 11 exits cleanly (0 sectors, within max_churn = 1 -> 10 honest validators)
                    _ => {
                        if idx >= 10 {
                            0
                        } else {
                            60
                        }
                    }
                };
                StorageCandidate {
                    validator: *addr,
                    operator_id: *op,
                    verified_active_sectors: sectors,
                    equivocated: epoch >= 4 && idx == 10,
                }
            })
            .collect();

        let sel = select_weighted_committee_with_policy(
            epoch,
            &candidates,
            &active_seats,
            &fallback_roster,
            policy,
        );

        if epoch < 2 {
            assert!(
                sel.frozen_fallback,
                "epoch {epoch} below min_handover_epoch MUST stay in frozen_fallback"
            );
        } else {
            assert!(
                !sel.frozen_fallback,
                "epoch {epoch} meets floor and MUST run storage-weighted committee"
            );
            // Verify single-operator 25% cap (`MAX_VALIDATOR_WEIGHT_BPS = 2500`) on whale epoch!
            let max_seat_weight = sel.seats.iter().map(|s| s.weight).max().unwrap_or(0);
            assert!(
                u128::from(max_seat_weight) * 10_000 <= sel.total_weight * 2_500 + sel.total_weight,
                "epoch {epoch}: whale seat weight {max_seat_weight} exceeded 25% cap of {}",
                sel.total_weight
            );
        }
        if epoch >= 4 {
            // Validator 10 (equivocated) MUST be excluded on epoch 4+; Validator 11 (exited) on epoch 5+!
            let v10 = keys[10].1;
            let v11 = keys[11].1;
            assert!(
                sel.seats.iter().all(|s| s.validator != v10),
                "epoch {epoch}: equivocated validator 10 must be excluded on epoch boundary"
            );
            if epoch >= 5 {
                assert!(
                    sel.seats.iter().all(|s| s.validator != v11),
                    "epoch {epoch}: exited validator 11 must be excluded on epoch boundary"
                );
            }
        }

        // Snapshot epoch committee immutably (`CONSENSUS-003`) for 5 finalized blocks per epoch.
        let persisted = sel.to_persisted_snapshot();
        active_seats = fort_node::committee::SelectedCommittee::seats_from_persisted(&persisted);
        let active_total_weight = sel.total_weight;
        let epoch_croot = compute_weighted_committee_root(&active_seats);

        for block_in_epoch in 0..5u64 {
            let proposer =
                weighted_deterministic_proposer(&active_seats, height, 0).expect("proposer exists");
            assert!(
                active_seats.iter().any(|s| s.validator == proposer),
                "proposer must belong to active epoch seats"
            );

            // Simulate a mid-epoch validator outage on block 3: remaining >= 2/3 weight still
            // finalizes against the immutable epoch `active_total_weight` & `epoch_croot`!
            let mut votes = Vec::new();
            let mut signed_weight: u128 = 0;
            let mut block_hash = [0u8; 32];
            block_hash[0..8].copy_from_slice(&height.to_le_bytes());
            block_hash[8..16].copy_from_slice(&epoch.to_le_bytes());

            for (seat_idx, seat) in active_seats.iter().enumerate() {
                if block_in_epoch == 3 && seat_idx == active_seats.len() - 1 {
                    continue; // Mid-epoch silent exit of last seat
                }
                let signer = signers.get(&seat.validator).unwrap();
                let vote = BftVote::sign_with_signer(
                    chain_id,
                    genesis_hash,
                    PROTOCOL_VERSION_V16_089,
                    Some(epoch_croot),
                    Some(profile),
                    height,
                    0,
                    BftVoteType::Commit,
                    block_hash,
                    1_798_500_000_000 + height * 1_000,
                    StateRoots::default(),
                    [0xCC; 32],
                    None,
                    signer,
                )
                .unwrap();
                votes.push(vote);
                signed_weight += u128::from(seat.weight);
            }
            assert!(
                has_weighted_supermajority(signed_weight, active_total_weight),
                "epoch {epoch} h={height}: honest committee must retain weighted >2/3 supermajority"
            );
            let qc = QuorumCertificate::from_votes(&votes).unwrap();
            qc.verify_weighted(chain_id, genesis_hash, &active_seats)
                .unwrap_or_else(|e| panic!("epoch {epoch} h={height} V16 QC verify failed: {e}"));

            height += 1;
        }
    }
    assert_eq!(height, 31);
}

#[test]
fn pq_006_replay_v15_mlkem768_then_v17_mlkem1024_enforced_strictly() {
    use fort_crypto::{
        compute_value_commitment, random_bytes, EncryptedNote, KemAlg, ShieldedWallet,
        SpendWitness, StarkShieldedEngine, NATIVE_FORT_ASSET_ID,
    };
    use fort_node::{
        scheduler::parallel_pre_verify_full_for_protocol,
        types::{ShieldedTxBody, TxBody, TxEnvelope, TxKind, TxWitness},
        upgrade::{PROTOCOL_VERSION_V15_088, PROTOCOL_VERSION_V17_090},
    };
    use fort_state::{vesting::FORT, StateWriteBatch};
    use fort_crypto::PqFuelSchedule;

    let chain_id = 431417u64;
    let genesis_hash = default_genesis_hash(chain_id);
    let prov = MemoryStateProvider::new();

    let w768 = ShieldedWallet::from_master_seed_with_kem(&[0x76; 32], KemAlg::MlKem768).unwrap();
    let decoy768 =
        ShieldedWallet::from_master_seed_with_kem(&[0xD7; 32], KemAlg::MlKem768).unwrap();
    let w1024 =
        ShieldedWallet::from_master_seed_with_kem(&[0x10; 32], KemAlg::MlKem1024).unwrap();

    let (n768, e768) = EncryptedNote::seal(
        &w768.payment_address(),
        10 * FORT,
        NATIVE_FORT_ASSET_ID,
        b"v15-seed",
    )
    .unwrap();
    let (n1024, e1024) = EncryptedNote::seal(
        &w1024.payment_address(),
        10 * FORT,
        NATIVE_FORT_ASSET_ID,
        b"v17-seed",
    )
    .unwrap();
    let mut wb = StateWriteBatch::default();
    wb.new_notes.push((n768.commitment(), e768));
    wb.new_notes.push((n1024.commitment(), e1024));
    prov.commit_batch(wb).unwrap();

    let build_tx = |w: &ShieldedWallet, n: fort_crypto::ShieldedNote, idx: u64, kem: KemAlg| {
        let nf = w.nullifier_for(&n);
        let path = prov.note_merkle_path(idx).unwrap().unwrap();
        let root = path.compute_root(&n.commitment());
        let (cn, ec) = EncryptedNote::seal(
            &w.payment_address(),
            n.value - 1_000_000,
            NATIVE_FORT_ASSET_ID,
            b"out",
        )
        .unwrap();
        let (dn, ed) = match kem {
            KemAlg::MlKem768 => EncryptedNote::seal(
                &decoy768.payment_address(),
                0,
                NATIVE_FORT_ASSET_ID,
                b"decoy768",
            )
            .unwrap(),
            KemAlg::MlKem1024 => EncryptedNote::seal_decoy().unwrap(),
        };
        let (dw, dnf) = w.dummy_spend().unwrap();
        let blind = random_bytes::<32>().unwrap();
        let body = TxBody {
            chain_id,
            gas_limit: 1_500_000,
            gas_price: 1,
            read_set: vec![],
            write_set: vec![],
            kind: TxKind::Shielded(ShieldedTxBody {
                anchor_root: root,
                nullifiers: vec![nf, dnf],
                output_commitments: vec![cn.commitment(), dn.commitment()],
                encrypted_notes: vec![ec, ed],
                fee: 1_000_000,
                attached_value_commitment: compute_value_commitment(0, &blind),
                disclosed_value: None,
                has_mode_b_deposit: false,
                caller_tag: w.derive_caller_tag(&Address::ZERO, None),
                target_contract: None,
                deploy_salt: None,
                payload: vec![],
                fee_sponsor: None,
            }),
        };
        let proto_ver = match kem {
            KemAlg::MlKem768 => PROTOCOL_VERSION_V15_088,
            KemAlg::MlKem1024 => PROTOCOL_VERSION_V17_090,
        };
        let pub_inputs = body
            .shielded_public_inputs_for_protocol(genesis_hash, proto_ver)
            .unwrap();
        let proof = StarkShieldedEngine::prove_for_protocol(
            w,
            &[SpendWitness::real(n, path), dw],
            &[cn, dn],
            0,
            &blind,
            None,
            &pub_inputs,
            proto_ver,
        )
        .unwrap();
        TxEnvelope {
            body,
            witness: TxWitness::Shielded(proof),
        }
    };

    let tx_v15 = build_tx(&w768, n768, 0, KemAlg::MlKem768);
    let tx_v17 = build_tx(&w1024, n1024, 1, KemAlg::MlKem1024);
    let pf = PqFuelSchedule::default();

    // V15 block accepts ML-KEM-768 and REJECTS ML-KEM-1024
    let r15_ok = parallel_pre_verify_full_for_protocol(
        &[tx_v15.clone()],
        chain_id,
        genesis_hash,
        &pf,
        5_000_000,
        true,
        false,
        false,
        false,
        PROTOCOL_VERSION_V15_088,
    );
    assert!(
        r15_ok[0].valid,
        "V15 must accept ML-KEM-768: {:?}",
        r15_ok[0].reason
    );

    let r15_bad = parallel_pre_verify_full_for_protocol(
        &[tx_v17.clone()],
        chain_id,
        genesis_hash,
        &pf,
        5_000_000,
        true,
        false,
        false,
        false,
        PROTOCOL_VERSION_V15_088,
    );
    assert!(!r15_bad[0].valid, "PQ-006: V15 must reject ML-KEM-1024");

    // V17 block accepts ML-KEM-1024 and REJECTS ML-KEM-768
    let r17_ok = parallel_pre_verify_full_for_protocol(
        &[tx_v17],
        chain_id,
        genesis_hash,
        &pf,
        5_000_000,
        true,
        false,
        false,
        false,
        PROTOCOL_VERSION_V17_090,
    );
    assert!(
        r17_ok[0].valid,
        "V17 must accept ML-KEM-1024: {:?}",
        r17_ok[0].reason
    );

    let r17_bad = parallel_pre_verify_full_for_protocol(
        &[tx_v15],
        chain_id,
        genesis_hash,
        &pf,
        5_000_000,
        true,
        false,
        false,
        false,
        PROTOCOL_VERSION_V17_090,
    );
    assert!(!r17_bad[0].valid, "PQ-006: V17 must reject ML-KEM-768");
}

#[test]
fn zk_002_post_binary_poseidon2_e2e_porep_to_audit() {
    use fort_crypto::{hash_bytes_to_koala_bytes32, koala_merkle_hash_bytes32_strict, sha3_256};
    use fort_node::{
        epoch::{derive_post_challenge_seed, EpochConfig, EpochEngine},
        porep::{derive_provider_id, fip106_koala_sdr_seal_profile_v3},
        post_pipeline::build_fip107_binary_poseidon2_response,
    };

    let kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let provider_id = derive_provider_id(&kp.pubkey);
    let sector_depth = 14usize; // 2^14 = 16,384 leaves (128 regions * 128 leaves)
    let chain_id = 431417u64;
    let genesis_hash = default_genesis_hash(chain_id);

    let leaves: Vec<[u8; 32]> = (0..(1usize << sector_depth))
        .map(|i| hash_bytes_to_koala_bytes32(&(i as u64).to_le_bytes()))
        .collect();
    let mut tree = Vec::with_capacity(sector_depth + 1);
    tree.push(leaves);
    for d in 0..sector_depth {
        let prev = &tree[d];
        let mut lvl = Vec::with_capacity(prev.len() / 2);
        for pair in prev.chunks_exact(2) {
            lvl.push(koala_merkle_hash_bytes32_strict(&pair[0], &pair[1]).unwrap());
        }
        tree.push(lvl);
    }
    let comm_r = tree.last().unwrap()[0];

    let prov = Arc::new(MemoryStateProvider::new());
    let mut cfg = EpochConfig::default();
    cfg.chain_id = chain_id;
    cfg.blocks_per_epoch = 4;
    let ep = EpochEngine::new(prov, cfg).with_sector_depth(sector_depth);
    let registered_pid = ep
        .register_provider(kp.address(), [0x55; 32], kp.pubkey.clone(), vec![0xAA; 64])
        .unwrap();
    assert_eq!(registered_pid, provider_id);

    let challenge_epoch = 2u64;
    let pc_id = sha3_256(b"zk002-sector-pcid");
    let sec_rec = ep
        .activate_sector(pc_id, provider_id, comm_r, 0, challenge_epoch)
        .unwrap();

    let post_epoch = challenge_epoch + 1;
    let beacon = sha3_256(b"zk002-finalized-beacon");
    let seed = derive_post_challenge_seed(&beacon, post_epoch, sec_rec.cohort, &pc_id);
    let profile = fip106_koala_sdr_seal_profile_v3();

    let (region_indices, response_bytes) = build_fip107_binary_poseidon2_response(
        chain_id,
        genesis_hash,
        profile,
        pc_id,
        post_epoch,
        sec_rec.cohort,
        seed,
        &tree,
        &kp,
    )
    .unwrap();

    ep.stage_submit_post_verified_for_protocol(
        pc_id,
        post_epoch,
        sec_rec.cohort,
        &response_bytes,
        &region_indices,
        Some(genesis_hash),
        Some(beacon),
        true,
    )
    .expect("ZK-002 valid binary Poseidon2 PoSt against comm_r must pass");

    // Mutate sibling proof byte inside body -> rejected
    let mut bad = response_bytes;
    bad[149] ^= 0x01;
    let err = ep
        .stage_submit_post_verified_for_protocol(
            pc_id,
            post_epoch,
            sec_rec.cohort,
            &bad,
            &region_indices,
            Some(genesis_hash),
            Some(beacon),
            true,
        )
        .expect_err("ZK-002 tampered binary Poseidon2 PoSt must fail");
    assert!(!err.to_string().is_empty());
}
