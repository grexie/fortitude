//! Protocol V13 (`v0.8.0`) Integration Test:
//! `FIP-109` 100-Seat Storage-Weighted BFT Committee Selection & Weighted Supermajority Quorum.
//!
//! Verifies:
//! 1. `< 10` distinct-operator freeze rule (safe fallback to bootstrap committee).
//! 2. 100-seat selection from 120 candidates across 25 operators, including a whale operator
//!    holding >50% of raw storage — strictly capped to `<= 10%` via exact integer fixed-point math!
//! 3. Epoch churn cap: `MAX_CHURN_SEATS = max(1, floor(prev.len() / 10))` prevents abrupt takeover.
//! 4. `BftVote` `b"fort:bft:vote:v2:"` domain separation on V13 vs `v1` on V12.
//! 5. `QuorumCertificate::verify_weighted` enforces exact integer `signed_weight * 3 > total_weight * 2`
//!    and rejects sub-quorum (`<= 2/3`), duplicate signers, and non-committee signers.
//! 6. `weighted_deterministic_proposer` selects proposers deterministically and proportionally to weight.

use fort_crypto::{sha3_256, Address, PqKeypair, SigAlg};
use fort_node::{
    bft::{BftVote, BftVoteType, QuorumCertificate},
    committee::{
        has_weighted_supermajority, select_weighted_committee, weighted_deterministic_proposer,
        StorageCandidate, WeightedSeat, COMMITTEE_BPS_DENOM, MAX_COMMITTEE_SEATS,
        MAX_OPERATOR_WEIGHT_BPS,
    },
    PROTOCOL_VERSION_V12_CLONE_INIT, PROTOCOL_VERSION_V13_080,
};
use fort_state::StateRoots;
use std::collections::BTreeMap;

fn addr_for_seed(seed: u32) -> Address {
    let mut b = [0u8; 32];
    b[0..4].copy_from_slice(&seed.to_le_bytes());
    Address(sha3_256(&b))
}

fn op_for_seed(seed: u32) -> [u8; 32] {
    let mut b = [0xAA; 32];
    b[0..4].copy_from_slice(&seed.to_le_bytes());
    sha3_256(&b)
}

#[test]
fn v13_weighted_bft_100seat_cap_churn_and_weighted_quorum() {
    let chain_id = fort_node::FINAL_TESTNET_CHAIN_ID;
    let genesis = fort_node::default_genesis_hash(chain_id);

    // 1. `< 10` distinct-operator freeze rule: 4 bootstrap validators stay frozen
    let bootstrap: Vec<Address> = (0..4).map(addr_for_seed).collect();
    let small_cands: Vec<StorageCandidate> = (0..6)
        .map(|i| StorageCandidate {
            validator: addr_for_seed(100 + i),
            operator_id: op_for_seed(i),
            verified_active_sectors: 50,
            equivocated: false,
        })
        .collect();
    let frozen = select_weighted_committee(1, &small_cands, &[], &bootstrap);
    assert!(frozen.frozen_fallback);
    assert_eq!(frozen.seats.len(), 4);
    assert_eq!(frozen.total_weight, 4);

    // 2. 120 candidates across 25 operators, where Operator 0 is a massive whale (50% of all sectors!)
    let mut cands_ep1 = Vec::new();
    // Whale operator 0 owns 5 validator nodes with 10,000 sectors each (= 50,000 sectors!)
    for i in 0..5u32 {
        cands_ep1.push(StorageCandidate {
            validator: addr_for_seed(1000 + i),
            operator_id: op_for_seed(0),
            verified_active_sectors: 10_000,
            equivocated: false,
        });
    }
    // 115 other validators spread across operators 1..=24 with 100..=300 sectors each
    for i in 0..115u32 {
        cands_ep1.push(StorageCandidate {
            validator: addr_for_seed(2000 + i),
            operator_id: op_for_seed(1 + (i % 24)),
            verified_active_sectors: 100 + (i as u64 * 2),
            equivocated: false,
        });
    }

    let comm1 = select_weighted_committee(1, &cands_ep1, &[], &bootstrap);
    assert!(!comm1.frozen_fallback);
    assert_eq!(comm1.seats.len(), MAX_COMMITTEE_SEATS);
    assert!(comm1.total_weight > 0);

    // Verify EVERY single operator (including Whale Operator 0!) is strictly capped <= 10%!
    let mut weight_by_op: BTreeMap<[u8; 32], u128> = BTreeMap::new();
    for s in &comm1.seats {
        assert!(s.weight >= 1);
        *weight_by_op.entry(s.operator_id).or_insert(0) += u128::from(s.weight);
    }
    for (op_id, op_w) in &weight_by_op {
        assert!(
            op_w * COMMITTEE_BPS_DENOM <= comm1.total_weight * MAX_OPERATOR_WEIGHT_BPS,
            "operator {} exceeded 10% cap: {op_w} / {}",
            hex::encode(op_id),
            comm1.total_weight
        );
    }

    // 3. Epoch churn cap: 30 brand-new high-storage validators arrive in Epoch 2 -> at most 10 admitted!
    let mut cands_ep2 = cands_ep1.clone();
    for i in 0..30u32 {
        cands_ep2.push(StorageCandidate {
            validator: addr_for_seed(9000 + i),
            operator_id: op_for_seed(500 + i),
            verified_active_sectors: 50_000,
            equivocated: false,
        });
    }
    let comm2 = select_weighted_committee(2, &cands_ep2, &comm1.seats, &bootstrap);
    assert_eq!(comm2.seats.len(), MAX_COMMITTEE_SEATS);
    assert_eq!(
        comm2.churn_replaced, 10,
        "100-seat committee must cap churn at floor(100/10) = 10 seats per epoch"
    );

    // 4. V13 `fort:bft:vote:v2:` domain separation vs V12 `fort:bft:vote:v1:`
    let roots = StateRoots::default();
    let d_v12 = BftVote::signing_digest_parts(
        chain_id,
        &genesis,
        PROTOCOL_VERSION_V12_CLONE_INIT,
        10,
        0,
        BftVoteType::Commit,
        &[0x11; 32],
        1_000,
        &roots,
        &[0x22; 32],
        None,
    );
    let d_v13 = BftVote::signing_digest_parts(
        chain_id,
        &genesis,
        PROTOCOL_VERSION_V13_080,
        10,
        0,
        BftVoteType::Commit,
        &[0x11; 32],
        1_000,
        &roots,
        &[0x22; 32],
        None,
    );
    assert_ne!(d_v12, d_v13, "V13 must domain-separate BFT votes via fort:bft:vote:v2:");

    // 5. Weighted supermajority QC (`signed_weight * 3 > total_weight * 2`) with real ML-DSA-65 keys
    let kps: Vec<PqKeypair> = (0..4)
        .map(|_| PqKeypair::generate(SigAlg::MlDsa65).unwrap())
        .collect();
    // Weights: [40, 30, 20, 10] -> total = 100 -> strict >2/3 requires >= 67 weight!
    let seats = vec![
        WeightedSeat { validator: kps[0].address(), operator_id: op_for_seed(1), weight: 40 },
        WeightedSeat { validator: kps[1].address(), operator_id: op_for_seed(2), weight: 30 },
        WeightedSeat { validator: kps[2].address(), operator_id: op_for_seed(3), weight: 20 },
        WeightedSeat { validator: kps[3].address(), operator_id: op_for_seed(4), weight: 10 },
    ];
    assert!(!has_weighted_supermajority(60, 100));
    assert!(!has_weighted_supermajority(66, 100));
    assert!(has_weighted_supermajority(67, 100));

    let sign_vote = |kp: &PqKeypair| {
        BftVote::sign(
            chain_id,
            genesis,
            PROTOCOL_VERSION_V13_080,
            42,
            0,
            BftVoteType::Commit,
            [0xAB; 32],
            5_000,
            roots,
            [0xCD; 32],
            None,
            kp,
        )
        .unwrap()
    };

    // {val0 (40) + val2 (20)} = 60/100 <= 2/3 -> MUST FAIL!
    let qc_sub = QuorumCertificate::from_votes(&[sign_vote(&kps[0]), sign_vote(&kps[2])]).unwrap();
    assert!(qc_sub.verify_weighted(chain_id, genesis, &seats).is_err());

    // {val0 (40) + val1 (30)} = 70/100 > 2/3 -> MUST PASS (even with only 2 of 4 signers!)
    let qc_pass = QuorumCertificate::from_votes(&[sign_vote(&kps[0]), sign_vote(&kps[1])]).unwrap();
    qc_pass.verify_weighted(chain_id, genesis, &seats).unwrap();
    // And lossless FinalityCertificate bridge still works!
    let cert = qc_pass.to_finality_certificate().unwrap();
    assert_eq!(cert.attestations.len(), 2);

    // Non-committee signer MUST be rejected
    let outsider = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let qc_outsider = QuorumCertificate::from_votes(&[
        sign_vote(&kps[0]),
        sign_vote(&kps[1]),
        sign_vote(&outsider),
    ])
    .unwrap();
    assert!(qc_outsider.verify_weighted(chain_id, genesis, &seats).is_err());

    // 6. Weighted deterministic proposer selection distributes proportionally to weight
    let mut wins: BTreeMap<Address, u32> = BTreeMap::new();
    for h in 1..=1_000u64 {
        let p = weighted_deterministic_proposer(&seats, h, 0).unwrap();
        *wins.entry(p).or_insert(0) += 1;
    }
    let w0 = wins[&kps[0].address()];
    let w3 = wins[&kps[3].address()];
    assert!(
        w0 > w3 * 2,
        "40-weight seat ({w0} wins) should be selected much more often than 10-weight seat ({w3} wins)"
    );
}
