//! Protocol V13 (`v0.8.0`) Integration Test:
//! Distributed `6`-of-`10` Erasure-Coded Archive Automation (`ArchiveService`),
//! Pruning-Floor Halt, Peer-Only Cold Reconstruction from any 6 Surviving Shards,
//! and `FIP-113` Proof-of-Retrievability (`PorAuditEngine`) with Dual-Signed `fort:por:v1:`
//! Receipts and 3-Strike `FIP-111` AC Sector Fault Escalation.

use fort_crypto::{Address, PqKeypair, SigAlg};
use fort_node::{
    archive::fip113_build_chunk_proof,
    archive_service::{
        package_blocks_to_erasure_segment, reconstruct_segment_from_shards, ArchiveService,
        DEFAULT_ARCHIVE_CHUNK_BYTES,
    },
    beacon::{compute_beacon_commitment, BeaconEngine},
    epoch::{EpochConfig, EpochEngine, SectorPostStatus},
    por::{derive_por_challenge, PorAuditEngine, PorChunkResponse, RetrievalAuditReceipt},
    Block, BlockHeader, PROTOCOL_VERSION_V13_080,
};
use fort_state::{MemoryStateProvider, StateProvider};
use std::sync::Arc;

fn make_dummy_finalized_block(chain_id: u64, height: u64, parent_hash: [u8; 32], kp: &PqKeypair) -> Block {
    let mut header = BlockHeader {
        chain_id,
        genesis_hash: None,
        protocol_version: PROTOCOL_VERSION_V13_080,
        upgrade_signal: None,
        height,
        timestamp_ms: 1_700_000_000_000 + height * 2_000,
        parent_hash,
        state_root: [height as u8; 32],
        accounts_root: [0x11; 32],
        note_root: [0x22; 32],
        nullifier_root: [0x33; 32],
        txs_root: [0; 32],
        witness_root: [0; 32],
        receipts_root: [0; 32],
        base_fee_burned: 0,
        priority_tips: 0,
        proposer: kp.address(),
        proposer_sig_alg: kp.alg,
        proposer_pubkey: kp.pubkey.clone(),
        proposer_sig: Vec::new(),
        round: 0,
        parent_qc_hash: None,
        evidence_root: Some([0; 32]),
        committee_root: Some([0x44; 32]),
        supply_root: Some([0x55; 32]),
        batch_seal_root: None,
        beacon_root: Some([0x66; 32]),
        storage_root: Some([0x77; 32]),
        archive_manifest_root: Some([0x88; 32]),
    };
    let d = header.signing_digest();
    header.proposer_sig = kp.sign(&d).unwrap();
    Block {
        header,
        txs: vec![],
        witnesses: vec![],
        receipts: vec![],
        proposer_tip_note: None,
        batch_seal: None,
        batch_seals: Vec::new(),
        bft_qc: None,
        equivocation_evidence: vec![],
    }
}

#[test]
fn v13_archive_6_of_10_pruning_floor_cold_reconstruct_and_por_3strike_fault() {
    let chain_id = fort_node::FINAL_TESTNET_CHAIN_ID;
    let genesis_hash = fort_node::default_genesis_hash(chain_id);
    let provider = Arc::new(MemoryStateProvider::new());
    let proposer_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();

    // 1. Build 8 contiguous finalized V13 blocks
    let mut blocks = Vec::new();
    let mut prev = genesis_hash;
    for h in 1..=8u64 {
        let blk = make_dummy_finalized_block(chain_id, h, prev, &proposer_kp);
        prev = blk.header.block_hash();
        blocks.push(blk);
    }

    // 2. Package into 6-of-10 erasure-coded segment
    let packaged = package_blocks_to_erasure_segment(
        chain_id,
        genesis_hash,
        &blocks,
        DEFAULT_ARCHIVE_CHUNK_BYTES,
    )
    .unwrap();
    let seg_id = packaged.record.segment_id;

    let arch_svc = ArchiveService::new(provider.clone());
    arch_svc.register_segment(packaged.record.clone()).unwrap();
    assert_ne!(arch_svc.archive_manifest_root().unwrap(), [0u8; 32]);

    // 3. Pruning-floor halt: MUST refuse local prune at 0..=5 confirmed shards!
    assert!(arch_svc.authorize_local_prune(&seg_id).is_err());
    assert!(!arch_svc.has_useful_archive_bytes().unwrap());

    for s in 0..5u8 {
        let pid = [s + 1; 32];
        arch_svc
            .confirm_shard_placement(&seg_id, s, &pid, &packaged.record.shard_roots[s as usize])
            .unwrap();
        assert!(
            arch_svc.authorize_local_prune(&seg_id).is_err(),
            "must still halt pruning with only {} shards confirmed",
            s + 1
        );
    }

    // Wrong shard root confirmation MUST fail
    assert!(arch_svc
        .confirm_shard_placement(&seg_id, 5, &[6; 32], &[0xFF; 32])
        .is_err());

    // 6th confirmed shard without PoR MUST STILL halt pruning (`STORAGE-006`),
    // and PoR verification across 6 shards unlocks both pruning floor AND Archive Preservation pillar!
    arch_svc
        .confirm_shard_placement(&seg_id, 5, &[6; 32], &packaged.record.shard_roots[5])
        .unwrap();
    assert!(
        arch_svc.authorize_local_prune(&seg_id).is_err(),
        "STORAGE-006: 6 confirmed shards without PoR must still halt pruning"
    );
    for s in 0..6u8 {
        let (_rec, b) = arch_svc
            .stage_record_por_verification(&seg_id, s, &[s + 1; 32])
            .unwrap();
        provider.commit_batch(b).unwrap();
    }
    assert!(arch_svc.has_useful_archive_bytes().unwrap());
    arch_svc.authorize_local_prune(&seg_id).unwrap();

    // 4. Peer-only cold reconstruction from 6 surviving shards (2 data + all 4 parity shards: 0, 3, 6, 7, 8, 9)
    let surviving: Vec<(usize, Vec<u8>)> = [0usize, 3, 6, 7, 8, 9]
        .into_iter()
        .map(|i| (i, packaged.shards[i].clone()))
        .collect();
    let reconstructed = reconstruct_segment_from_shards(&packaged.record, &surviving).unwrap();
    assert_eq!(reconstructed.len(), blocks.len());
    for (orig, rec) in blocks.iter().zip(reconstructed.iter()) {
        assert_eq!(orig.header.block_hash(), rec.header.block_hash());
        assert_eq!(orig.header.height, rec.header.height);
    }

    // Corrupted shard MUST be rejected by FIP-113 Merkle root verification
    let mut bad_surviving = surviving.clone();
    bad_surviving[2].1[0] ^= 0xFF;
    assert!(reconstruct_segment_from_shards(&packaged.record, &bad_surviving).is_err());

    // 5. FIP-113 Proof-of-Retrievability (PoR) with Beacon + Dual-Signed Receipt + 3-Strike Escalation
    let beacon_eng = BeaconEngine::new(provider.clone(), genesis_hash);
    let challenger_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let storage_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();

    let sec = [0x42u8; 32];
    beacon_eng
        .submit_commit(
            1,
            challenger_kp.address(),
            compute_beacon_commitment(1, &sec, &challenger_kp.pubkey),
        )
        .unwrap();
    beacon_eng
        .submit_reveal(1, challenger_kp.address(), &challenger_kp.pubkey, sec)
        .unwrap();
    let beacon1 = beacon_eng.finalize_epoch(1, 1).unwrap();

    let epoch_eng = EpochEngine::new(
        provider.clone(),
        EpochConfig {
            chain_id,
            ..Default::default()
        },
    );
    let sp_id = epoch_eng
        .register_provider(storage_kp.address(), [0x10; 32], storage_kp.pubkey.clone(), vec![])
        .unwrap();
    let _chal_pid = epoch_eng
        .register_provider(
            challenger_kp.address(),
            [0x11; 32],
            challenger_kp.pubkey.clone(),
            vec![],
        )
        .unwrap();
    let ac_pc_id = [0xAA; 32];
    epoch_eng
        .activate_sector(ac_pc_id, sp_id, [0xBB; 32], 1 /* AC */, 1)
        .unwrap();

    // Confirm shard 6 with `sp_id` (real assigned provider) so PoR ownership checks verify cleanly!
    arch_svc
        .confirm_shard_placement(&seg_id, 6, &sp_id, &packaged.record.shard_roots[6])
        .unwrap();

    let por_eng = PorAuditEngine::new(provider.clone());
    let chal = derive_por_challenge(
        1,
        &beacon1.beacon_value,
        seg_id,
        6,
        packaged.record.chunks_per_shard,
        challenger_kp.address(),
        sp_id,
    )
    .unwrap();

    // Honest provider responds with exact chunk + FIP-113 Merkle proof
    let ci = chal.chunk_index as usize;
    let csz = packaged.record.chunk_size as usize;
    let start = ci * csz;
    let end = (start + csz).min(packaged.shards[6].len());
    let chunk_bytes = packaged.shards[6][start..end].to_vec();
    let proof = fip113_build_chunk_proof(&packaged.shard_leaf_hashes[6], ci);
    let resp = PorChunkResponse::sign(&chal, chunk_bytes.clone(), proof, &storage_kp).unwrap();
    assert!(resp.verify_against_root(&packaged.record.shard_roots[6]));

    let passed_rcpt =
        RetrievalAuditReceipt::create_passed(chal.clone(), &chunk_bytes, &challenger_kp, &storage_kp)
            .unwrap();
    let strike = por_eng
        .submit_receipt(&passed_rcpt, Some(&resp), &arch_svc, &epoch_eng)
        .unwrap();
    assert!(strike.is_none());
    assert_eq!(por_eng.load_state().unwrap().verified_passed_audits, 1);

    // Duplicate replay of same challenge MUST fail
    assert!(por_eng
        .submit_receipt(&passed_rcpt, Some(&resp), &arch_svc, &epoch_eng)
        .is_err());

    // 3 failed PoR audits escalate into FIP-111 AC sector Fault!
    for ep in 2..=4u64 {
        let ep_sec = [ep as u8; 32];
        beacon_eng
            .submit_commit(
                ep,
                challenger_kp.address(),
                compute_beacon_commitment(ep, &ep_sec, &challenger_kp.pubkey),
            )
            .unwrap();
        beacon_eng
            .submit_reveal(ep, challenger_kp.address(), &challenger_kp.pubkey, ep_sec)
            .unwrap();
        let b_ep = beacon_eng.finalize_epoch(ep, 1).unwrap();
        let f_chal = derive_por_challenge(
            ep,
            &b_ep.beacon_value,
            seg_id,
            6,
            packaged.record.chunks_per_shard,
            challenger_kp.address(),
            sp_id,
        )
        .unwrap();
        let failed_rcpt = RetrievalAuditReceipt::create_failed(f_chal, &challenger_kp).unwrap();
        let strikes = por_eng
            .submit_receipt(&failed_rcpt, None, &arch_svc, &epoch_eng)
            .unwrap();
        assert_eq!(strikes, Some((ep - 1) as u32));
    }
    assert_eq!(
        epoch_eng.load_state().unwrap().get_sector(&ac_pc_id).unwrap().status,
        SectorPostStatus::Faulty
    );

    // Archive appeal persistence
    let appeal = por_eng
        .submit_appeal(seg_id, 2, Address::ZERO, "unreachable shard peer".into())
        .unwrap();
    assert_eq!(por_eng.load_state().unwrap().appeals.len(), 1);
    assert_eq!(appeal.shard_index, 2);
}
