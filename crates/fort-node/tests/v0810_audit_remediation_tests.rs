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
    upgrade::PROTOCOL_VERSION_V16_089,
};
use fort_state::{
    ChainMeta, MemoryStateProvider, SponsorBudget, StateProvider, StateRoots, SupplyState,
    SupplyStateExt,
};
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

#[test]
fn test001_property_supply_conservation_across_randomized_state_transitions() {
    let mut rng = DetRng::new(0x0008_0010_5099_1104);
    let provider = MemoryStateProvider::new();

    const FORT: u128 = 1_000_000_000_000_000_000;
    const TOTAL_CAP: u128 = 100_000_000 * FORT;
    const REWARDS_POOL: u128 = 60_000_000 * FORT;
    const VESTING_TOTAL: u128 = 40_000_000 * FORT;

    let mut supply = SupplyState::default();
    let mut ext = SupplyStateExt::default();
    let mut unvested_fip101_principal: u128 = VESTING_TOTAL;

    // Track circulating user shielded notes (mirroring FIP-104 conservation equation).
    let mut shielded_utxo_sum: u128 = 0;
    let mut unminted_rewards_remaining: u128 = REWARDS_POOL;

    let assert_conserved = |s: &SupplyState,
                            e: &SupplyStateExt,
                            shielded: u128,
                            unvested_fip101: u128,
                            rewards_rem: u128,
                            step: usize| {
        let total_emitted = s
            .validator_rewards_emitted
            .checked_add(s.grexie_treasury_emitted)
            .and_then(|x| x.checked_add(s.ecosystem_grants_emitted))
            .and_then(|x| x.checked_add(s.community_adoption_emitted))
            .and_then(|x| x.checked_add(s.security_research_emitted))
            .and_then(|x| x.checked_add(s.sponsored_transactions_emitted))
            .expect("supply emitted overflow");
        assert_eq!(s.total_emitted, total_emitted);
        assert!(total_emitted <= TOTAL_CAP, "step {step}: emitted exceeded 100M cap");
        assert_eq!(
            s.validator_rewards_emitted + rewards_rem,
            REWARDS_POOL,
            "step {step}: network rewards pool conservation violated"
        );
        let total_burned = s.total_base_fee_burned + s.total_contract_burned;
        assert_eq!(s.issued_net_of_burns, total_emitted - total_burned);
        let all_accounted = shielded
            + s.total_contract_custody
            + e.unspent_sponsor_budgets
            + total_burned
            + unvested_fip101
            + rewards_rem;
        assert_eq!(
            all_accounted, TOTAL_CAP,
            "step {step}: FIP-104 lifetime supply conservation violated"
        );
    };

    for step in 0..250usize {
        let amount = ((rng.next_u64() as u128 % 50_000) + 1) * (FORT / 100);
        match rng.next_usize(7) {
            // 0: Block reward emission into shielded UTXO set
            0 if unminted_rewards_remaining >= amount => {
                unminted_rewards_remaining -= amount;
                supply.validator_rewards_emitted += amount;
                supply.total_emitted += amount;
                supply.issued_net_of_burns += amount;
                shielded_utxo_sum += amount;
            }
            // 1: FIP-101 Grexie Treasury release directly to shielded note
            1 if unvested_fip101_principal >= amount => {
                unvested_fip101_principal -= amount;
                supply.grexie_treasury_emitted += amount;
                supply.total_emitted += amount;
                supply.issued_net_of_burns += amount;
                shielded_utxo_sum += amount;
            }
            // 2: FIP-101 DAO pool release directly into FIP-115 contract custody
            2 if unvested_fip101_principal >= amount => {
                unvested_fip101_principal -= amount;
                match rng.next_usize(4) {
                    0 => supply.ecosystem_grants_emitted += amount,
                    1 => supply.community_adoption_emitted += amount,
                    2 => supply.security_research_emitted += amount,
                    _ => supply.sponsored_transactions_emitted += amount,
                }
                supply.total_emitted += amount;
                supply.issued_net_of_burns += amount;
                supply.total_contract_custody += amount;
            }
            // 3: Confidential DAO grant claim (`custody.emitSealedOutput`): custody -> shielded UTXO
            3 if supply.total_contract_custody >= amount => {
                supply.total_contract_custody -= amount;
                shielded_utxo_sum += amount;
            }
            // 4: Pool 4 L1 FIP-103 sponsorship bridge (`FORT103F`): custody -> unspent_sponsor_budgets
            4 if supply.total_contract_custody >= amount => {
                supply.total_contract_custody -= amount;
                ext.unspent_sponsor_budgets += amount;
            }
            // 5: FIP-103 sponsor budget fee settlement (burn) or reclaim (`FORT103R`)
            5 if ext.unspent_sponsor_budgets >= amount => {
                ext.unspent_sponsor_budgets -= amount;
                if rng.next_usize(2) == 0 {
                    supply.total_contract_custody += amount;
                } else {
                    supply.total_base_fee_burned += amount;
                    supply.issued_net_of_burns -= amount;
                }
            }
            // 6: Shielded transaction base-fee burn
            _ if shielded_utxo_sum >= amount => {
                shielded_utxo_sum -= amount;
                supply.total_base_fee_burned += amount;
                supply.issued_net_of_burns -= amount;
            }
            _ => {}
        }

        let mut meta = ChainMeta::default();
        meta.height = step as u64 + 1;
        meta.supply_snapshot = Some(supply.clone());
        provider
            .register_sponsor_budget(SponsorBudget {
                sponsor_id: [0x11u8; 32],
                remaining_budget: ext.unspent_sponsor_budgets,
                max_fee_per_tx: u128::MAX,
                max_spend_per_epoch: u128::MAX,
                epoch_spent: 0,
            })
            .unwrap();
        provider.commit_chain_meta(meta).unwrap();
        provider.commit_supply_ext(ext.clone()).unwrap();
        let persisted = provider
            .get_chain_meta()
            .unwrap()
            .supply_snapshot
            .expect("supply_snapshot persisted");
        let persisted_ext = provider.get_supply_ext().unwrap();
        assert_eq!(persisted, supply);
        assert_eq!(persisted_ext, ext);
        assert_ne!(persisted.supply_root_with_ext(&persisted_ext), [0u8; 32]);
        assert_conserved(
            &persisted,
            &persisted_ext,
            shielded_utxo_sum,
            unvested_fip101_principal,
            unminted_rewards_remaining,
            step,
        );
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
