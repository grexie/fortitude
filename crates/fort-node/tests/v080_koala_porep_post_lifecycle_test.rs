//! Protocol V13 (`v0.8.7`) Integration Test:
//! 11-layer Stacked DRG + Expander Plonky3 KoalaBear `KoalaSdrSealAir` (`FTSEAL03`) `FIP-106` PoRep
//! lifecycle (`STORAGE-001`, `ZK-004`), PQ Commit-Reveal Randomness Beacon (`BeaconEngine`, finalized
//! + safe `Stalled` fallback), and `EpochEngine` 60-cohort PoSt settlement, `FIP-111` fault/recovery/
//! termination & equivocation pending-liability cancellation, `FIP-110`/`112` 5-pillar emission accrual,
//! and spendable shielded maturity minting into `NoteCommitmentTree` + `FIP-104` `SupplySnapshot`.

use fort_crypto::{
    prove_koala_sdr_seal, seal_koala_sdr_sector, KoalaSdrBatchProof, KoalaSdrPublicInputs,
    PqKeypair, ShieldedWallet, SigAlg, KOALA_SDR_SAMPLES_PER_PROOF,
};
use fort_node::{
    beacon::{compute_beacon_commitment, BeaconEngine, BeaconStatus},
    derive_fip106_challenge_indices_masked, derive_provider_id,
    economics::{SupplySnapshot, VerifiedSealWork, MAX_SUPPLY_CAP, REWARDS_POOL_CAP},
    encode_precommit_unsigned_body, encode_provecommit_unsigned_body,
    epoch::{EpochConfig, EpochEngine, SectorPostStatus},
    fip106_koala_reserved_comm_d, fip106_koala_sdr_seal_profile_v3, porep_hash,
    Fip106AdmissionEngine, Fip106SectorRecord, Fip106SectorStatus,
};
use fort_state::{MemoryStateProvider, NoteCommitmentTree};
use std::sync::Arc;

#[test]
fn v13_koala_porep_beacon_epoch_post_and_shielded_reward_maturity() {
    let chain_id = fort_node::FINAL_TESTNET_CHAIN_ID;
    let genesis_hash = fort_node::default_genesis_hash(chain_id);
    let provider = Arc::new(MemoryStateProvider::new());
    let depth = 6usize; // 64 leaves for fast 11-layer SDR+Expander integration test (min depth = 6)
    let n_leaves = 1usize << depth;
    let mask = ((1u64 << depth) - 1) as u32;

    // 1. 11-layer Stacked DRG + Expander Plonky3 KoalaBear FIP-106 PoRep Admission (FTSEAL03)
    let porep = Fip106AdmissionEngine::new_for_network(provider.clone(), chain_id, genesis_hash)
        .with_sector_depth(depth)
        .with_min_sdr_samples(KOALA_SDR_SAMPLES_PER_PROOF);
    let profile = fip106_koala_sdr_seal_profile_v3();
    porep.register_profile(profile).unwrap();

    let prov_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let prov_wallet = ShieldedWallet::generate().unwrap();
    let prov_reward_addr_bytes = serde_json::to_vec(&prov_wallet.payment_address()).unwrap();

    let rc_comm_d = fip106_koala_reserved_comm_d(depth);
    let mut rec = Fip106SectorRecord {
        chain_id,
        genesis_hash,
        profile,
        provider_pubkey: prov_kp.pubkey.clone(),
        sector_number: 1,
        reg_epoch: 1,
        reg_anchor: [0x10; 32],
        beacon_0: [0x20; 32],
        kind: 0, // Reserved Capacity
        assignment_id: [0u8; 32],
        comm_d: rc_comm_d,
        comm_c: [1u8; 32],
        comm_r: [1u8; 32],
        replaces_pc_id: [0u8; 32],
        precommit_height: 10,
        min_delay: 5,
        prove_window: 20,
    };

    let replica_id = rec.replica_id().unwrap();
    let sealed = seal_koala_sdr_sector(replica_id, vec![[0u8; 32]; n_leaves]).unwrap();
    assert_eq!(sealed.comm_d, rc_comm_d);
    rec.comm_c = sealed.comm_c;
    rec.comm_r = sealed.comm_r;

    let (_, ctx, ticket, pc_id) = rec.derive_ids().unwrap();
    let screen_seed = rec.screen_seed().unwrap();
    let screen_idx_vec =
        derive_fip106_challenge_indices_masked(&screen_seed, KOALA_SDR_SAMPLES_PER_PROOF, mask)
            .unwrap();
    let screen_indices: [u32; KOALA_SDR_SAMPLES_PER_PROOF] =
        std::array::from_fn(|i| screen_idx_vec[i]);
    let screen_openings = std::array::from_fn(|i| sealed.opening_for(screen_indices[i]).unwrap());

    let screen_pi = KoalaSdrPublicInputs {
        stage: 0,
        profile,
        pc_id,
        ticket,
        replica_id,
        comm_d: rec.comm_d,
        comm_c: rec.comm_c,
        comm_r: rec.comm_r,
        stage_seed: screen_seed,
        beacon: rec.beacon_0,
        precommit_height: rec.precommit_height,
        challenge_height: rec.precommit_height + rec.min_delay,
        indices: screen_indices,
        openings: screen_openings,
    };
    let screen_proof = prove_koala_sdr_seal(&screen_pi, [0xA1; 32]).unwrap();
    let screen_batch = KoalaSdrBatchProof {
        chunks: vec![(screen_pi, screen_proof.clone())],
    };
    let pre_unsigned = encode_precommit_unsigned_body(
        &ctx,
        &rec.provider_pubkey,
        &rec.comm_c,
        &rec.comm_r,
        &screen_proof,
    )
    .unwrap();
    let pre_sig = prov_kp.sign(&porep_hash("message", &pre_unsigned)).unwrap();

    let pre_entry = porep
        .precommit_koala_sdr(
            &rec,
            pc_id,
            &screen_batch,
            &screen_proof,
            &pre_sig,
            Some((rec.precommit_height, rec.reg_epoch, rec.beacon_0)),
        )
        .unwrap();
    assert_eq!(pre_entry.status, Fip106SectorStatus::Pending);

    // 2. PQ Commit-Reveal Randomness Beacon (Epoch 1 Finalized -> beacon_1)
    let beacon_eng = BeaconEngine::new(provider.clone(), genesis_hash);
    let secret1 = [0x99u8; 32];
    let commit1 = compute_beacon_commitment(1, &secret1, &prov_kp.pubkey);
    beacon_eng.submit_commit(1, prov_kp.address(), commit1).unwrap();
    // Mismatched reveal MUST fail
    assert!(beacon_eng.submit_reveal(1, prov_kp.address(), &prov_kp.pubkey, [0x00; 32]).is_err());
    beacon_eng.submit_reveal(1, prov_kp.address(), &prov_kp.pubkey, secret1).unwrap();
    let beacon1_rec = beacon_eng.finalize_epoch(1, 1).unwrap();
    assert_eq!(beacon1_rec.status, BeaconStatus::Finalized);
    assert!(!beacon1_rec.is_stalled());

    // 3. Stage-1 ProveCommitSector using real beacon_1 (FTSEAL03)
    let chal_seed = rec.challenge_seed(&beacon1_rec.beacon_value).unwrap();
    let chal_idx_vec =
        derive_fip106_challenge_indices_masked(&chal_seed, KOALA_SDR_SAMPLES_PER_PROOF, mask)
            .unwrap();
    let chal_indices: [u32; KOALA_SDR_SAMPLES_PER_PROOF] =
        std::array::from_fn(|i| chal_idx_vec[i]);
    let chal_openings = std::array::from_fn(|i| sealed.opening_for(chal_indices[i]).unwrap());
    let chal_pi = KoalaSdrPublicInputs {
        stage: 1,
        profile,
        pc_id,
        ticket,
        replica_id,
        comm_d: rec.comm_d,
        comm_c: rec.comm_c,
        comm_r: rec.comm_r,
        stage_seed: chal_seed,
        beacon: beacon1_rec.beacon_value,
        precommit_height: rec.precommit_height,
        challenge_height: rec.precommit_height + rec.min_delay,
        indices: chal_indices,
        openings: chal_openings,
    };
    let chal_proof = prove_koala_sdr_seal(&chal_pi, [0xB2; 32]).unwrap();
    let chal_batch = KoalaSdrBatchProof {
        chunks: vec![(chal_pi, chal_proof.clone())],
    };
    let prove_unsigned =
        encode_provecommit_unsigned_body(chain_id, &genesis_hash, &profile, &pc_id, &chal_proof)
            .unwrap();
    let prove_sig = prov_kp.sign(&porep_hash("message", &prove_unsigned)).unwrap();

    let active_entry = porep
        .prove_commit_koala_sdr(
            pc_id,
            20,
            beacon1_rec.beacon_value,
            &chal_batch,
            &chal_proof,
            &prove_sig,
        )
        .unwrap();
    assert_eq!(active_entry.status, Fip106SectorStatus::Active);
    assert_eq!(porep.credited_lineage_count().unwrap(), 1);

    // 4. EpochEngine: register provider, activate sector, test BeaconStalled safe fallback,
    //    fault -> DeclareRecovery -> pass recovery, 5-pillar emission accrual & shielded maturity minting!
    let epoch_eng = EpochEngine::new(
        provider.clone(),
        EpochConfig {
            chain_id,
            blocks_per_epoch: 10,
            cohorts_per_epoch: 60,
            maturity_epochs: 2, // fast test maturity (2 epochs)
            fault_termination_epochs: 3,
            min_beacon_reveals: 1,
        },
    );
    let pid = epoch_eng
        .register_provider(
            prov_kp.address(),
            [0x77; 32],
            prov_kp.pubkey.clone(),
            prov_reward_addr_bytes,
        )
        .unwrap();
    assert_eq!(pid, derive_provider_id(&prov_kp.pubkey));
    epoch_eng.activate_sector(pc_id, pid, rec.comm_r, 0, 1).unwrap();

    let mut supply = SupplySnapshot::genesis_baseline(chain_id);
    let mut note_tree = NoteCommitmentTree::new();

    // Epoch 1: Sector passes PoSt + 1 verified batch seal -> accrues pending liabilities (not yet matured)
    epoch_eng.record_preverified_post(pc_id, 1).unwrap();
    let seal_work = VerifiedSealWork {
        batch_id: [0xD1; 32],
        prover_payout: pid,
        verified_proof_weight: 2,
    };
    let r1 = epoch_eng
        .settle_epoch(
            1,
            &beacon1_rec,
            vec![seal_work],
            true,
            true,
            true,
            &[],
            &supply,
            &mut note_tree,
        )
        .unwrap();
    assert!(!r1.beacon_stalled);
    assert!(r1.newly_faulted_sectors.is_empty());
    assert!(r1.newly_accrued_pending > 0);
    assert_eq!(r1.newly_matured_total, 0);
    assert_eq!(note_tree.len(), 0);
    supply = r1.next_supply_snapshot;
    assert!(supply.validator_pending_liabilities > 0);
    assert_eq!(supply.validator_rewards_emitted, 0);

    // Epoch 2: Beacon STALLS (0 reveals < min_reveals=1) -> PoSt window MUST be Unassessed (ZERO false fault!)
    let beacon2_stalled = beacon_eng.finalize_epoch(2, 1).unwrap();
    assert_eq!(beacon2_stalled.status, BeaconStatus::Stalled);
    let r2 = epoch_eng
        .settle_epoch(2, &beacon2_stalled, vec![], false, true, false, &[], &supply, &mut note_tree)
        .unwrap();
    assert!(r2.beacon_stalled);
    assert_eq!(r2.post_outcomes_by_sector.get(&hex::encode(pc_id)).map(|s| s.as_str()), Some("Unassessed"));
    assert!(r2.newly_faulted_sectors.is_empty());
    assert_eq!(epoch_eng.load_state().unwrap().get_sector(&pc_id).unwrap().status, SectorPostStatus::Active);
    supply = r2.next_supply_snapshot;

    // Epoch 3: Normal beacon, sector misses PoSt -> Faulty; AND Epoch 1 rewards mature (1 + 2 = 3) into NoteCommitmentTree!
    let secret3 = [0x33u8; 32];
    beacon_eng
        .submit_commit(3, prov_kp.address(), compute_beacon_commitment(3, &secret3, &prov_kp.pubkey))
        .unwrap();
    beacon_eng.submit_reveal(3, prov_kp.address(), &prov_kp.pubkey, secret3).unwrap();
    let beacon3 = beacon_eng.finalize_epoch(3, 1).unwrap();
    let r3 = epoch_eng
        .settle_epoch(3, &beacon3, vec![], false, true, false, &[], &supply, &mut note_tree)
        .unwrap();
    assert_eq!(r3.newly_faulted_sectors, vec![pc_id]);
    assert_eq!(epoch_eng.load_state().unwrap().get_sector(&pc_id).unwrap().status, SectorPostStatus::Faulty);
    assert!(r3.newly_matured_total > 0);
    assert!(!r3.minted_notes.is_empty());
    assert_eq!(note_tree.len() as usize, r3.minted_notes.len());
    supply = r3.next_supply_snapshot;
    assert_eq!(supply.validator_rewards_emitted, r3.newly_matured_total);
    assert!(supply.validator_rewards_emitted + supply.validator_pending_liabilities <= REWARDS_POOL_CAP);
    assert!(supply.total_emitted + supply.validator_pending_liabilities <= MAX_SUPPLY_CAP);

    // Verify provider can decrypt their matured shielded reward note with their viewing key!
    let decrypted_any = r3.minted_notes.iter().any(|mn| {
        mn.encrypted_note
            .as_ref()
            .and_then(|enc| prov_wallet.try_open_note(&mn.commitment, enc))
            .map(|n| n.value == mn.amount)
            .unwrap_or(false)
    });
    assert!(decrypted_any, "provider must decrypt matured shielded reward note");

    // Epoch 4: DeclareRecovery + passing PoSt -> sector restored to Active!
    epoch_eng.declare_recovery(pc_id, prov_kp.address()).unwrap();
    assert_eq!(epoch_eng.load_state().unwrap().get_sector(&pc_id).unwrap().status, SectorPostStatus::Recovering);
    epoch_eng.record_preverified_post(pc_id, 4).unwrap();
    let secret4 = [0x44u8; 32];
    beacon_eng
        .submit_commit(4, prov_kp.address(), compute_beacon_commitment(4, &secret4, &prov_kp.pubkey))
        .unwrap();
    beacon_eng.submit_reveal(4, prov_kp.address(), &prov_kp.pubkey, secret4).unwrap();
    let beacon4 = beacon_eng.finalize_epoch(4, 1).unwrap();
    let r4 = epoch_eng
        .settle_epoch(4, &beacon4, vec![], false, true, false, &[], &supply, &mut note_tree)
        .unwrap();
    assert_eq!(r4.newly_recovered_sectors, vec![pc_id]);
    assert_eq!(epoch_eng.load_state().unwrap().get_sector(&pc_id).unwrap().status, SectorPostStatus::Active);
    supply = r4.next_supply_snapshot;

    // Epoch 5: Equivocation cancels ALL remaining unmatured pending liabilities for the offender!
    let pending_before = supply.validator_pending_liabilities;
    assert!(pending_before > 0);
    let secret5 = [0x55u8; 32];
    beacon_eng
        .submit_commit(5, prov_kp.address(), compute_beacon_commitment(5, &secret5, &prov_kp.pubkey))
        .unwrap();
    beacon_eng.submit_reveal(5, prov_kp.address(), &prov_kp.pubkey, secret5).unwrap();
    let beacon5 = beacon_eng.finalize_epoch(5, 1).unwrap();
    let r5 = epoch_eng
        .settle_epoch(
            5,
            &beacon5,
            vec![],
            false,
            false,
            false,
            &[prov_kp.address()],
            &supply,
            &mut note_tree,
        )
        .unwrap();
    assert!(r5.newly_cancelled_total > 0);
    assert_eq!(r5.next_supply_snapshot.validator_pending_liabilities, 0);
}
