//! Protocol V13 (`v0.8.0`) Integration Test:
//! Unified Plonky3 KoalaBear `StorageSealAir` (`FTSEAL02`) `FIP-106` PoRep lifecycle,
//! PQ Commit-Reveal Randomness Beacon (`BeaconEngine`, finalized + safe `Stalled` fallback),
//! and `EpochEngine` 60-cohort PoSt settlement, `FIP-111` fault/recovery/termination & equivocation
//! pending-liability cancellation, `FIP-110`/`112` 5-pillar emission accrual, and shielded maturity
//! minting into `NoteCommitmentTree` + `FIP-104` `SupplySnapshot`.

use fort_crypto::{
    compute_koala_storage_seal_sample, hash_bytes_to_koala_bytes32,
    koala_merkle_hash_bytes32_strict, prove_koala_storage_seal, KoalaStorageMerkleProof,
    KoalaStorageSealPublicInputs, KoalaStorageSealSampleOpening, KoalaStorageSealSampleWitness,
    PqKeypair, ShieldedWallet, SigAlg, KOALA_SEAL_SAMPLES,
};
use fort_node::{
    beacon::{compute_beacon_commitment, BeaconEngine, BeaconStatus},
    derive_fip106_challenge_indices_masked, derive_provider_id,
    economics::{SupplySnapshot, VerifiedSealWork, MAX_SUPPLY_CAP, REWARDS_POOL_CAP},
    encode_precommit_unsigned_body, encode_provecommit_unsigned_body,
    epoch::{EpochConfig, EpochEngine, SectorPostStatus},
    fip106_koala_storage_seal_profile_v2, porep_hash, Fip106AdmissionEngine, Fip106SectorRecord,
    Fip106SectorStatus,
};
use fort_state::{MemoryStateProvider, NoteCommitmentTree};
use std::sync::Arc;

fn build_koala_merkle_tree(leaves: &[[u8; 32]]) -> Vec<Vec<[u8; 32]>> {
    assert!(leaves.len().is_power_of_two());
    let mut levels = vec![leaves.to_vec()];
    while levels.last().unwrap().len() > 1 {
        let prev = levels.last().unwrap();
        let mut next = Vec::with_capacity(prev.len() / 2);
        for pair in prev.chunks_exact(2) {
            next.push(koala_merkle_hash_bytes32_strict(&pair[0], &pair[1]).unwrap());
        }
        levels.push(next);
    }
    levels
}

fn koala_merkle_proof(levels: &[Vec<[u8; 32]>], idx: u32) -> KoalaStorageMerkleProof {
    let mut cur = idx as usize;
    let mut siblings = Vec::with_capacity(levels.len() - 1);
    for lvl in 0..levels.len() - 1 {
        siblings.push(levels[lvl][cur ^ 1]);
        cur >>= 1;
    }
    KoalaStorageMerkleProof {
        leaf_index: idx,
        siblings,
    }
}

struct SealedKoalaSector {
    data_leaves: Vec<[u8; 32]>,
    col_leaves: Vec<[u8; 32]>,
    rep_leaves: Vec<[u8; 32]>,
    tree_d: Vec<Vec<[u8; 32]>>,
    tree_c: Vec<Vec<[u8; 32]>>,
    tree_r: Vec<Vec<[u8; 32]>>,
    comm_d: [u8; 32],
    comm_c: [u8; 32],
    comm_r: [u8; 32],
}

fn seal_test_sector_koala(depth: usize, replica_id: &[u8; 32], seed_byte: u8) -> SealedKoalaSector {
    let n = 1usize << depth;
    let mut data_leaves = Vec::with_capacity(n);
    let mut col_leaves = Vec::with_capacity(n);
    let mut rep_leaves = Vec::with_capacity(n);

    data_leaves.push(hash_bytes_to_koala_bytes32(&[seed_byte; 32]));
    col_leaves.push(hash_bytes_to_koala_bytes32(&[seed_byte ^ 0x11; 32]));
    rep_leaves.push(hash_bytes_to_koala_bytes32(&[seed_byte ^ 0x22; 32]));

    for i in 1..n {
        let mut raw = [seed_byte; 32];
        raw[0..4].copy_from_slice(&(i as u32).to_le_bytes());
        let d = hash_bytes_to_koala_bytes32(&raw);
        let parent = i - 1;
        let w = KoalaStorageSealSampleWitness {
            index: i as u32,
            parent_col_digest: col_leaves[parent],
            data_digest: d,
        };
        let (_, _, col, rep) = compute_koala_storage_seal_sample(replica_id, &w).unwrap();
        data_leaves.push(d);
        col_leaves.push(col);
        rep_leaves.push(rep);
    }

    let tree_d = build_koala_merkle_tree(&data_leaves);
    let tree_c = build_koala_merkle_tree(&col_leaves);
    let tree_r = build_koala_merkle_tree(&rep_leaves);
    let comm_d = *tree_d.last().unwrap().first().unwrap();
    let comm_c = *tree_c.last().unwrap().first().unwrap();
    let comm_r = *tree_r.last().unwrap().first().unwrap();

    SealedKoalaSector {
        data_leaves,
        col_leaves,
        rep_leaves,
        tree_d,
        tree_c,
        tree_r,
        comm_d,
        comm_c,
        comm_r,
    }
}

impl SealedKoalaSector {
    fn openings_for(&self, indices: [u32; KOALA_SEAL_SAMPLES]) -> [KoalaStorageSealSampleOpening; KOALA_SEAL_SAMPLES] {
        std::array::from_fn(|s| {
            let idx = indices[s];
            let parent = idx - 1;
            KoalaStorageSealSampleOpening {
                index: idx,
                parent_index: parent,
                parent_col_digest: self.col_leaves[parent as usize],
                data_digest: self.data_leaves[idx as usize],
                col_leaf: self.col_leaves[idx as usize],
                replica_leaf: self.rep_leaves[idx as usize],
                col_merkle_proof: koala_merkle_proof(&self.tree_c, idx),
                replica_merkle_proof: koala_merkle_proof(&self.tree_r, idx),
                data_merkle_proof: koala_merkle_proof(&self.tree_d, idx),
                parent_merkle_proof: koala_merkle_proof(&self.tree_c, parent),
            }
        })
    }
}

#[test]
fn v13_koala_porep_beacon_epoch_post_and_shielded_reward_maturity() {
    let chain_id = fort_node::FINAL_TESTNET_CHAIN_ID;
    let genesis_hash = fort_node::default_genesis_hash(chain_id);
    let provider = Arc::new(MemoryStateProvider::new());
    let depth = 6usize;
    let mask = ((1u64 << depth) - 1) as u32;

    // 1. Unified Plonky3 KoalaBear FIP-106 PoRep Admission (FTSEAL02)
    let porep = Fip106AdmissionEngine::new_for_network(provider.clone(), chain_id, genesis_hash)
        .with_sector_depth(depth);
    let profile = fip106_koala_storage_seal_profile_v2();
    porep.register_profile(profile).unwrap();

    let prov_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let prov_wallet = ShieldedWallet::generate().unwrap();
    let prov_reward_addr_bytes = serde_json::to_vec(&prov_wallet.payment_address()).unwrap();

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
        comm_d: [1u8; 32], // placeholder before seal
        comm_c: [1u8; 32],
        comm_r: [1u8; 32],
        replaces_pc_id: [0u8; 32],
        precommit_height: 10,
        min_delay: 5,
        prove_window: 20,
    };

    // First compute real comm_d from data leaves, then replica_id (depends on comm_d), then seal!
    let pre_data = seal_test_sector_koala(depth, &[0x01; 32], 0x33);
    rec.comm_d = pre_data.comm_d;
    let replica_id = rec.replica_id().unwrap();
    let sealed = seal_test_sector_koala(depth, &replica_id, 0x33);
    assert_eq!(sealed.comm_d, rec.comm_d);
    rec.comm_c = sealed.comm_c;
    rec.comm_r = sealed.comm_r;

    let (_, ctx, ticket, pc_id) = rec.derive_ids().unwrap();
    let screen_seed = rec.screen_seed().unwrap();
    let screen_idx_vec = derive_fip106_challenge_indices_masked(&screen_seed, KOALA_SEAL_SAMPLES, mask).unwrap();
    let screen_indices: [u32; KOALA_SEAL_SAMPLES] = std::array::from_fn(|i| screen_idx_vec[i]);
    let screen_openings = sealed.openings_for(screen_indices);

    let screen_pi = KoalaStorageSealPublicInputs {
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
        openings: screen_openings.clone(),
    };
    let screen_proof = prove_koala_storage_seal(&screen_pi, [0xA1; 32]).unwrap();
    let pre_unsigned =
        encode_precommit_unsigned_body(&ctx, &rec.provider_pubkey, &rec.comm_c, &rec.comm_r, &screen_proof).unwrap();
    let pre_sig = prov_kp.sign(&porep_hash("message", &pre_unsigned)).unwrap();

    let pre_entry = porep
        .precommit_koala(&rec, pc_id, screen_openings, &screen_proof, &pre_sig)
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

    // 3. Stage-1 ProveCommitSector using real beacon_1
    let chal_seed = rec.challenge_seed(&beacon1_rec.beacon_value).unwrap();
    let chal_idx_vec = derive_fip106_challenge_indices_masked(&chal_seed, KOALA_SEAL_SAMPLES, mask).unwrap();
    let chal_indices: [u32; KOALA_SEAL_SAMPLES] = std::array::from_fn(|i| chal_idx_vec[i]);
    let chal_openings = sealed.openings_for(chal_indices);
    let chal_pi = KoalaStorageSealPublicInputs {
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
        openings: chal_openings.clone(),
    };
    let chal_proof = prove_koala_storage_seal(&chal_pi, [0xB2; 32]).unwrap();
    let prove_unsigned =
        encode_provecommit_unsigned_body(chain_id, &genesis_hash, &profile, &pc_id, &chal_proof).unwrap();
    let prove_sig = prov_kp.sign(&porep_hash("message", &prove_unsigned)).unwrap();

    let active_entry = porep
        .prove_commit_koala(pc_id, 20, beacon1_rec.beacon_value, chal_openings, &chal_proof, &prove_sig)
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
        prover_payout: [0xE1; 32],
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
