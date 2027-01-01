//! Comprehensive v0.8.7 adversarial audit regression suite for `fort-state`.
//!
//! Covers every state, storage, snapshot, Merkle, BFT lock/evidence, receipt idempotency,
//! treasury/vesting, and DAO/sponsor-budget finding scoped to `crates/fort-state/`.

use fort_crypto::{sha3_256, Address, EncryptedNote, PqKeypair, SigAlg};
use fort_state::custody::{is_fip101_vesting_contract, ContractCustodyState};
use fort_state::treasury::{
    self, dao_treasury_address_for_chain, default_vesting_genesis_ms_for_chain,
    encode_fip103_reclaim_return, encode_fip103_sponsor_fund_payload_v2,
    encode_fip103_sponsor_fund_payload_with_pop, encode_fip103_sponsor_reclaim_payload,
    ensure_genesis_liquid_mint_allowed, parse_fip103_sponsor_fund_payload_v2,
    parse_fip103_sponsor_reclaim_payload, vesting_contract_address_for_chain,
    vesting_genesis_dao_v2, vesting_genesis_dao_v2_with_bootstrap_sponsor, MainnetTreasury,
    FIP103_SPONSOR_FUND_V2_PAYLOAD_LEN, FIP103_SPONSOR_RECLAIM_PAYLOAD_LEN, MAINNET_CHAIN_ID,
    MARANAIA_CHAIN_ID,
};
use fort_state::vesting::{ROLE4_INITIAL_RELEASE_FORT, TOTAL_GENESIS_VESTING_FORT};
use fort_state::{
    decode_base_shell_chunk, extract_header_json_from_block_storage,
    extract_parent_hash_from_block_storage, smt_value_hash, verify_manifest_quorum_weighted,
    verify_smt_proof_hashed, verify_smt_proof_kv, AccessScope, Account, BftLockState, BlockOverlay,
    ChainMeta, ChainMetaExt, ChainedStateOverlay, FeeSponsorBudget, ManifestAttestation,
    MemoryStateProvider, PendingEvidenceRecord, PersistedCommitteeSeat, PersistedCommitteeSnapshot,
    SnapshotChunkDescriptor, SnapshotChunkKind, SponsorBudget, SponsorBudgetMeta,
    SqliteStateProvider, StateProvider, StateWriteBatch, SupplyState, TxOverlay,
    VerifiedSnapshotChunkCache, WeightedCommitteeMember, MAX_RETAINED_NOTE_ROOTS,
    STATE_ROOT_V2_PROTOCOL_VERSION,
};
use rusqlite::{params, Connection};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "fort-v087-{tag}-{}-{}",
        std::process::id(),
        hex::encode(fort_crypto::random_bytes::<6>().unwrap())
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn dummy_note(seed: u64) -> ([u8; 32], EncryptedNote) {
    let cm = sha3_256(&[b"note-cm:".as_slice(), &seed.to_le_bytes()].concat());
    let enc = EncryptedNote {
        kem_alg: fort_crypto::KEM_ALG_ML_KEM_1024,
        ephemeral_tag: (seed as u32).to_le_bytes(),
        kem_ciphertext: vec![(seed & 0xff) as u8; 64],
        ciphertext: vec![((seed >> 8) & 0xff) as u8; 144],
        mac: sha3_256(&[b"note-mac:".as_slice(), &seed.to_le_bytes()].concat()),
    };
    (cm, enc)
}

#[test]
fn storage_002_sponsor_and_chain_meta_roots_committed_in_state_root() {
    let dir = temp_dir("storage002");
    let db = SqliteStateProvider::open(dir.join("state.sqlite")).unwrap();
    let base_roots = db.state_roots().unwrap();

    // 1. Mutating FIP-103 sponsor_budgets MUST change state_root (and match preview == commit).
    let sponsor_id = sha3_256(b"sponsor-1");
    let mut b1 = StateWriteBatch::default();
    b1.sponsor_updates.insert(
        sponsor_id,
        SponsorBudget {
            sponsor_id,
            remaining_budget: 50_000,
            max_fee_per_tx: 500,
            max_spend_per_epoch: 10_000,
            epoch_spent: 0,
        },
    );
    let preview1 = db.preview_batch_roots(&b1).unwrap();
    let r1 = db.commit_batch(b1).unwrap();
    assert_eq!(preview1, r1);
    assert_ne!(
        r1.state_root, base_roots.state_root,
        "STORAGE-002: adding sponsor_budget must change state_root"
    );

    // 2. Consuming a sponsor nonce MUST change state_root.
    let mut b2 = StateWriteBatch::default();
    b2.sponsor_nonces.push((sponsor_id, 1));
    let r2 = db.commit_batch(b2).unwrap();
    assert_ne!(
        r2.state_root, r1.state_root,
        "STORAGE-002: sponsor_used_nonces must change state_root"
    );

    // 3. Updating sponsor_meta MUST change state_root.
    let mut b3 = StateWriteBatch::default();
    b3.sponsor_meta_updates.insert(
        sponsor_id,
        Some(SponsorBudgetMeta {
            funder_contract: Some(Address([0x33; 32])),
            admin_tag: None,
            target_contract: Some(Address([0x44; 32])),
            expires_at_ms: 9_999_999,
            pop_verified: true,
            last_funder_contract: None,
        }),
    );
    let r3 = db.commit_batch(b3).unwrap();
    assert_ne!(
        r3.state_root, r2.state_root,
        "STORAGE-002: sponsor_meta must change state_root"
    );

    // 4. At Protocol V15 (`STATE_ROOT_V2_PROTOCOL_VERSION`), ChainMeta execution params &
    //    ChainMetaExt MUST change state_root, while local-only finalized_height / last_block_hash
    //    MUST NOT create circularity!
    let mut meta_v15 = db.get_chain_meta().unwrap();
    meta_v15.active_protocol_version = STATE_ROOT_V2_PROTOCOL_VERSION;
    meta_v15.height = 10;
    meta_v15.min_base_fee = 100;
    let mut b4 = StateWriteBatch::default();
    b4.meta = Some(meta_v15.clone());
    let r4 = db.commit_batch(b4).unwrap();
    assert_ne!(r4.state_root, r3.state_root);

    let mut meta_fee_bump = meta_v15.clone();
    meta_fee_bump.min_base_fee = 250;
    let mut b5 = StateWriteBatch::default();
    b5.meta = Some(meta_fee_bump.clone());
    let p5 = db.preview_batch_roots(&b5).unwrap();
    let r5 = db.commit_batch(b5).unwrap();
    assert_eq!(p5, r5);
    assert_ne!(
        r5.state_root, r4.state_root,
        "STORAGE-002: mutating V15 min_base_fee must change state_root"
    );

    // Mutating local-only finality watermarks & last_block_hash MUST leave state_root identical!
    let mut meta_local_only = meta_fee_bump.clone();
    meta_local_only.last_block_hash = [0xAB; 32];
    meta_local_only.finalized_height = 10;
    meta_local_only.finalized_block_hash = [0xAB; 32];
    let mut b6 = StateWriteBatch::default();
    b6.meta = Some(meta_local_only);
    let r6 = db.commit_batch(b6).unwrap();
    assert_eq!(
        r6.state_root, r5.state_root,
        "last_block_hash / local finality watermarks must not create header-hash circularity"
    );

    // Mutating ChainMetaExt (signaling_voters) MUST change state_root and survive snapshot round-trip!
    let mut ext = ChainMetaExt::default();
    ext.signaling_voters
        .entry(16)
        .or_default()
        .insert(Address([0x99; 32]), 10);
    let mut b7 = StateWriteBatch::default();
    b7.chain_meta_ext = Some(ext.clone());
    let r7 = db.commit_batch(b7).unwrap();
    assert_ne!(
        r7.state_root, r6.state_root,
        "STORAGE-002/CONSENSUS-005: ChainMetaExt signaling_voters must commit into state_root"
    );

    let (snap, roots) = db.export_snapshot_with_roots().unwrap();
    let manifest = db.compute_manifest_hash().unwrap();
    let db2 = SqliteStateProvider::open(dir.join("restored.sqlite")).unwrap();
    let imported = db2
        .import_snapshot_verified(snap, roots, Some(manifest))
        .unwrap();
    assert_eq!(imported, r7);
    assert_eq!(db2.get_chain_meta_ext().unwrap(), ext);

    drop(db);
    drop(db2);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn storage_003_epoch_and_index_note_rehydration_across_rollover() {
    let dir = temp_dir("storage003");
    let db = SqliteStateProvider::open(dir.join("state.sqlite")).unwrap();
    let mem = MemoryStateProvider::new();
    db.set_note_tree_epoch_capacity(4);
    mem.set_note_tree_epoch_capacity(4);

    let mut b = StateWriteBatch::default();
    let notes: Vec<_> = (0..7u64).map(dummy_note).collect();
    b.new_notes = notes.clone();
    db.commit_batch(b.clone()).unwrap();
    mem.commit_batch(b).unwrap();

    // Epoch 0 rolled over with 4 notes (0..4); active epoch 1 has 3 notes (0..3).
    assert_eq!(db.active_note_epoch_and_len().unwrap(), (1, 3));
    assert_eq!(mem.active_note_epoch_and_len().unwrap(), (1, 3));

    // Fetch arbitrary non-sequential indices from historical epoch 0 and active epoch 1.
    let hist_sql = db.list_notes_by_epoch_and_indices(0, &[3, 0, 2]).unwrap();
    let hist_mem = mem.list_notes_by_epoch_and_indices(0, &[3, 0, 2]).unwrap();
    assert_eq!(hist_sql.len(), 3);
    assert_eq!(hist_sql, hist_mem);
    assert_eq!(hist_sql[0].commitment, notes[3].0);
    assert_eq!(hist_sql[1].commitment, notes[0].0);
    assert_eq!(hist_sql[2].commitment, notes[2].0);

    let act_sql = db.list_notes_by_epoch_and_indices(1, &[2, 0]).unwrap();
    let act_mem = mem.list_notes_by_epoch_and_indices(1, &[2, 0]).unwrap();
    assert_eq!(act_sql, act_mem);
    assert_eq!(act_sql[0].commitment, notes[6].0);
    assert_eq!(act_sql[1].commitment, notes[4].0);

    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn storage_005_and_010_streaming_fortss02_quorum_and_chunk_hash_verification() {
    let dir = temp_dir("storage005_010");
    let src_path = dir.join("src.sqlite");
    let dst_path = dir.join("dst.sqlite");
    let src = SqliteStateProvider::open(&src_path).unwrap();
    src.set_note_tree_epoch_capacity(8);

    // Populate 30 notes (3 rolled-over epochs + active epoch 3), 40 nullifiers, accounts,
    // storage, sponsor budget+meta, and ChainMetaExt!
    let contract = Address([0x12; 32]);
    let sponsor_id = sha3_256(b"stream-sponsor");
    let mut b = StateWriteBatch::default();
    b.accounts.insert(
        contract,
        Account {
            balance: 77_000,
            nonce: 3,
            ..Default::default()
        },
    );
    b.storage
        .insert((contract, b"hello".to_vec()), Some(b"world".to_vec()));
    for i in 0..40u64 {
        b.nullifiers.push(sha3_256(&[b"nf:".as_slice(), &i.to_le_bytes()].concat()));
    }
    for i in 0..30u64 {
        b.new_notes.push(dummy_note(1000 + i));
    }
    b.sponsor_updates.insert(
        sponsor_id,
        SponsorBudget {
            sponsor_id,
            remaining_budget: 9_000,
            max_fee_per_tx: 100,
            max_spend_per_epoch: 5_000,
            epoch_spent: 200,
        },
    );
    b.sponsor_meta_updates.insert(
        sponsor_id,
        Some(SponsorBudgetMeta {
            funder_contract: Some(contract),
            admin_tag: None,
            target_contract: Some(Address([0x22; 32])),
            expires_at_ms: 888_888,
            pop_verified: true,
            last_funder_contract: None,
        }),
    );
    let mut ext = ChainMetaExt::default();
    ext.signaling_voters
        .entry(16)
        .or_default()
        .insert(Address([0xAA; 32]), 55);
    b.chain_meta_ext = Some(ext.clone());
    let mut meta = src.get_chain_meta().unwrap();
    meta.height = 55;
    meta.last_block_hash = [0x55; 32];
    meta.active_protocol_version = STATE_ROOT_V2_PROTOCOL_VERSION;
    b.meta = Some(meta);
    let expected_roots = src.commit_batch(b).unwrap();
    let expected_manifest_hash = src.compute_manifest_hash().unwrap();

    // Stream-export with tiny chunk sizes to force multiple chunks per section & per epoch!
    let mut exported_chunks: Vec<(SnapshotChunkDescriptor, Vec<u8>)> = Vec::new();
    let manifest = src
        .export_snapshot_streaming(4314, 5, 11, |desc, bytes| {
            exported_chunks.push((desc.clone(), bytes));
            Ok(())
        })
        .unwrap();

    assert_eq!(manifest.note_tree_epoch, 3);
    assert_eq!(manifest.historical_epochs.len(), 3);
    assert_eq!(manifest.active_note_count, 6);
    assert_eq!(manifest.nullifier_count, 40);
    assert_eq!(manifest.state_manifest_hash, expected_manifest_hash);
    assert!(
        manifest
            .chunks
            .iter()
            .any(|c| matches!(c.kind, SnapshotChunkKind::HistoricalEpochNotes { epoch: 2, .. })),
        "STORAGE-005: historical epochs must be streamed as separate binary chunks"
    );

    // Verify chunk 0 BaseShell JSON does NOT inline notes, nullifiers, or historical_epochs!
    let shell = decode_base_shell_chunk(&exported_chunks[0].1).unwrap();
    assert!(shell.notes.is_empty());
    assert!(shell.nullifiers.is_empty());
    assert!(shell.historical_epochs.is_empty());

    // STORAGE-010: Weighted ML-DSA-65 quorum verification over StreamingSnapshotManifest!
    let kps: Vec<PqKeypair> = (0..4)
        .map(|_| PqKeypair::generate(SigAlg::MlDsa65).unwrap())
        .collect();
    let weights = [40u128, 30, 20, 10]; // total = 100 -> strict > 2/3 requires weight >= 67!
    let committee: Vec<WeightedCommitteeMember> = kps
        .iter()
        .zip(weights)
        .map(|(kp, w)| WeightedCommitteeMember {
            address: kp.address(),
            pubkey: kp.pubkey.clone(),
            weight: w,
        })
        .collect();
    let digest = manifest.signing_digest();
    let sign_by = |idx: usize| ManifestAttestation {
        validator: kps[idx].address(),
        signature: kps[idx].sign(&digest).unwrap(),
    };

    // 40 + 20 = 60 (<= 66.6) MUST fail weighted quorum!
    assert!(
        verify_manifest_quorum_weighted(&manifest, &[sign_by(0), sign_by(2)], &committee, &[])
            .is_err(),
        "STORAGE-010: 60/100 weight must fail >2/3 weighted quorum"
    );
    // 20 + 10 + 30 = 60 (3 out of 4 unweighted validators, but only 60/100 weight!) MUST fail!
    assert!(
        verify_manifest_quorum_weighted(
            &manifest,
            &[sign_by(1), sign_by(2), sign_by(3)],
            &committee,
            &[]
        )
        .is_err(),
        "STORAGE-010: 3 low-weight validators with 60/100 weight must fail weighted quorum"
    );
    // Excluding validator 0 rejects its attestation!
    assert!(
        verify_manifest_quorum_weighted(
            &manifest,
            &[sign_by(0), sign_by(1)],
            &committee,
            &[kps[0].address()]
        )
        .is_err(),
        "STORAGE-010: excluded validator signature must be rejected"
    );
    // 40 + 30 = 70 (> 66.6) SUCCEEDS!
    let mut cache = VerifiedSnapshotChunkCache::from_verified_quorum(
        manifest.clone(),
        &[sign_by(0), sign_by(1)],
        &committee,
        &[],
    )
    .unwrap();

    // Byzantine peer serves a corrupted chunk (1 flipped byte) -> rejected BEFORE caching!
    let mut bad_chunk = exported_chunks[1].1.clone();
    bad_chunk[0] ^= 0xFF;
    assert!(
        cache.put_verified_chunk(1, bad_chunk).is_err(),
        "STORAGE-010: mismatched SHA3-256 chunk must fail before caching"
    );
    assert!(
        cache.get_chunk(1).is_none(),
        "STORAGE-010: rejected Byzantine chunk must NOT poison relay cache"
    );
    // Oversized bomb chunk rejected BEFORE caching!
    let tiny_cap_cache = VerifiedSnapshotChunkCache::from_trusted_manifest(manifest.clone())
        .unwrap()
        .with_max_chunk_bytes(8);
    let mut tiny = tiny_cap_cache;
    assert!(tiny.put_verified_chunk(0, exported_chunks[0].1.clone()).is_err());

    // Honest peer supplies all chunks -> cache completes cleanly!
    for (i, (_, bytes)) in exported_chunks.iter().enumerate() {
        cache.put_verified_chunk(i, bytes.clone()).unwrap();
    }
    assert!(cache.is_complete());

    // Stream-import into a brand-new SQLite DB and verify roots, manifest, historical paths & reopen!
    let dst = SqliteStateProvider::open(&dst_path).unwrap();
    let imported_roots = dst
        .import_snapshot_streaming_verified(&manifest, |idx, _desc| {
            Ok(cache.get_chunk(idx).unwrap().to_vec())
        })
        .unwrap();
    assert_eq!(imported_roots, expected_roots);
    assert_eq!(dst.compute_manifest_hash().unwrap(), expected_manifest_hash);
    assert_eq!(dst.get_chain_meta_ext().unwrap(), ext);
    assert_eq!(dst.total_unspent_sponsor_budgets().unwrap(), 9_000);
    for ep in 0..3u64 {
        assert!(
            dst.historical_note_merkle_path(ep, 4).unwrap().is_some(),
            "historical epoch {ep} note path missing after streaming import"
        );
    }
    assert!(dst.note_merkle_path(5).unwrap().is_some());

    drop(src);
    drop(dst);
    let reopened = SqliteStateProvider::open(&dst_path).unwrap();
    assert_eq!(reopened.state_roots().unwrap(), expected_roots);
    assert_eq!(
        reopened.compute_manifest_hash().unwrap(),
        expected_manifest_hash
    );
    assert!(reopened.historical_note_merkle_path(1, 3).unwrap().is_some());
    drop(reopened);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn storage_009_concurrent_commit_and_export_snapshot_zero_torn_reads() {
    let dir = temp_dir("storage009");
    let db = Arc::new(SqliteStateProvider::open(dir.join("live.sqlite")).unwrap());
    db.set_note_tree_epoch_capacity(32);

    let done = Arc::new(AtomicBool::new(false));
    let mut readers = Vec::new();
    for r_id in 0..2usize {
        let db_r = db.clone();
        let done_r = done.clone();
        let dir_r = dir.clone();
        readers.push(std::thread::spawn(move || {
            let mut verified_count = 0usize;
            let scratch = SqliteStateProvider::open(dir_r.join(format!("verify_{r_id}.sqlite")))
                .unwrap();
            while !done_r.load(Ordering::Relaxed) || verified_count < 5 {
                let (snap, roots) = db_r.export_snapshot_with_roots().unwrap();
                let manifest = snap.compute_manifest_hash(&roots);
                let got = scratch
                    .import_snapshot_verified(snap, roots, Some(manifest))
                    .expect("STORAGE-009: concurrent export_snapshot_with_roots produced torn snapshot!");
                assert_eq!(got, roots);
                verified_count += 1;
            }
            verified_count
        }));
    }

    for h in 1..=80u64 {
        let mut b = StateWriteBatch::default();
        let addr = Address([(h % 16) as u8; 32]);
        b.accounts.insert(
            addr,
            Account {
                balance: h as u128 * 100,
                nonce: h,
                ..Default::default()
            },
        );
        b.storage.insert(
            (addr, b"k".to_vec()),
            Some(h.to_le_bytes().to_vec()),
        );
        for j in 0..8u64 {
            b.nullifiers
                .push(sha3_256(&[b"c-nf:".as_slice(), &h.to_le_bytes(), &j.to_le_bytes()].concat()));
        }
        b.new_notes.push(dummy_note(h * 10));
        let mut meta = db.get_chain_meta().unwrap();
        meta.height = h;
        meta.last_block_hash = sha3_256(&h.to_le_bytes());
        b.meta = Some(meta);
        db.commit_batch(b).unwrap();
    }
    done.store(true, Ordering::Relaxed);

    for handle in readers {
        let count = handle.join().unwrap();
        assert!(count >= 5, "expected concurrent snapshot verifications");
    }
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn storage_012_backfill_block_hashes_decodes_fortbk01_and_fortbk02() {
    let dir = temp_dir("storage012");
    let db_path = dir.join("legacy.sqlite");
    let bh1 = [0x11; 32];
    let bh2 = [0x22; 32];
    let bh3 = [0x33; 32];

    // Construct exact `BlockStorageEnvelope` (`FORTBK01:`) and `CompactBlockStorageEnvelope`
    // (`FORTBK02:` v1 and epoch-tagged v2) prefixes matching `fort-node/src/packed.rs`!
    let b1_json = serde_json::json!({"header": {"height": 1, "parent_hash": vec![0u8; 32]}}).to_string();
    let h2_json = serde_json::json!({"height": 2, "parent_hash": hex::encode(bh1)}).to_string();
    let b2_packed = format!(
        "FORTBK01:{}",
        hex::encode(postcard::to_allocvec(&(h2_json.as_bytes().to_vec(), vec![1u8, 2, 3])).unwrap())
    );
    let h3_json = serde_json::json!({"height": 3, "parent_hash": bh2.to_vec()}).to_string();
    let b3_packed = format!(
        "FORTBK02:{}",
        hex::encode(postcard::to_allocvec(&(0u64, 64u64, h3_json.as_bytes().to_vec())).unwrap())
    );
    let h4_json = serde_json::json!({"height": 4, "parent_hash": hex::encode(bh3)}).to_string();
    let b4_packed_v2 = format!(
        "FORTBK02:{}",
        hex::encode(
            postcard::to_allocvec(&(1u64, 0u64, 64u64, h4_json.as_bytes().to_vec())).unwrap()
        )
    );

    assert_eq!(
        extract_header_json_from_block_storage(&b2_packed).unwrap()["height"],
        2
    );
    assert_eq!(
        extract_header_json_from_block_storage(&b3_packed).unwrap()["height"],
        3
    );
    assert_eq!(
        extract_header_json_from_block_storage(&b4_packed_v2).unwrap()["height"],
        4
    );
    assert_eq!(extract_parent_hash_from_block_storage(&b2_packed), Some(bh1));
    assert_eq!(extract_parent_hash_from_block_storage(&b3_packed), Some(bh2));
    assert_eq!(extract_parent_hash_from_block_storage(&b4_packed_v2), Some(bh3));

    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE blocks (height INTEGER PRIMARY KEY, block_json TEXT NOT NULL);
             CREATE TABLE chain_meta (id INTEGER PRIMARY KEY CHECK (id = 1), meta_json TEXT NOT NULL);",
        )
        .unwrap();
        conn.execute("INSERT INTO blocks (height, block_json) VALUES (1, ?1)", params![b1_json]).unwrap();
        conn.execute("INSERT INTO blocks (height, block_json) VALUES (2, ?1)", params![b2_packed]).unwrap();
        conn.execute("INSERT INTO blocks (height, block_json) VALUES (3, ?1)", params![b3_packed]).unwrap();
        let mut m = ChainMeta::default();
        m.height = 3;
        m.last_block_hash = bh3;
        conn.execute(
            "INSERT INTO chain_meta (id, meta_json) VALUES (1, ?1)",
            params![serde_json::to_string(&m).unwrap()],
        )
        .unwrap();
    }

    let db = SqliteStateProvider::open(&db_path).unwrap();
    assert_eq!(db.load_block_height_by_hash(&bh1).unwrap(), Some(1));
    assert_eq!(db.load_block_height_by_hash(&bh2).unwrap(), Some(2));
    assert_eq!(db.load_block_height_by_hash(&bh3).unwrap(), Some(3));

    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn storage_013_and_014_smt_proof_verify_paged_proof_lease_and_chained_fifo() {
    let dir = temp_dir("storage013_014");
    let db_path = dir.join("state.sqlite");
    let db = Arc::new(SqliteStateProvider::open(&db_path).unwrap());

    // 1. STORAGE-014 + STORAGE-013: prove_nullifier_smt on disk-paged SMT + verify_smt_proof_hashed!
    let mut b = StateWriteBatch::default();
    let mut sample_nfs = Vec::new();
    for i in 0..1_024u64 {
        let nf = sha3_256(&[b"paged-nf:".as_slice(), &i.to_le_bytes()].concat());
        if i % 128 == 0 {
            sample_nfs.push(nf);
        }
        b.nullifiers.push(nf);
    }
    let addr = Address([0x51; 32]);
    b.storage
        .insert((addr, b"slot".to_vec()), Some(b"val".to_vec()));
    let roots = db.commit_batch(b).unwrap();

    let present_val = smt_value_hash(&[1u8]);
    for nf in &sample_nfs {
        let steps = db
            .prove_nullifier_smt(nf)
            .unwrap()
            .expect("STORAGE-014: prove_nullifier_smt must succeed on paged SMT");
        assert!(verify_smt_proof_hashed(
            nf,
            &present_val,
            &steps,
            &roots.nullifier_root
        ));
        // Flipping `is_right_sibling` MUST be rejected (`STORAGE-013`)!
        let mut flipped = steps.clone();
        flipped[0].0 = !flipped[0].0;
        assert!(
            !verify_smt_proof_hashed(nf, &present_val, &flipped, &roots.nullifier_root),
            "STORAGE-013: flipped is_right_sibling must be rejected"
        );
        // Oversized proof (`steps.len() == 257`) MUST be rejected (`STORAGE-013`)!
        let mut oversized = steps.clone();
        while oversized.len() < 257 {
            oversized.push((true, [0u8; 32]));
        }
        assert!(
            !verify_smt_proof_hashed(nf, &present_val, &oversized, &roots.nullifier_root),
            "STORAGE-013: steps.len() > 256 must be rejected"
        );
    }
    let acct = db.get_account(&addr).unwrap().unwrap();
    let st_proof = db.prove_storage_smt(&addr, b"slot").unwrap().unwrap();
    assert!(verify_smt_proof_kv(b"slot", b"val", &st_proof, &acct.storage_root));
    assert!(!verify_smt_proof_kv(b"slot", b"wrong", &st_proof, &acct.storage_root));

    // 2. STORAGE-013: ChainedStateOverlay simulates EXACT 1,024-root FIFO eviction + rollover roots!
    let base: Arc<dyn StateProvider> = Arc::new(MemoryStateProvider::new());
    let oldest_root = base.state_roots().unwrap().note_root;
    let mut seed_roots = vec![oldest_root];
    for i in 1..MAX_RETAINED_NOTE_ROOTS {
        let mut nb = StateWriteBatch::default();
        nb.new_notes.push(dummy_note(50_000 + i as u64));
        let r = base.commit_batch(nb).unwrap();
        seed_roots.push(r.note_root);
    }
    assert!(base.is_known_note_root(&oldest_root).unwrap());
    // Now add 2 uncommitted ancestor blocks in ChainedStateOverlay -> oldest_root (idx 0) and
    // seed_roots[1] MUST be evicted from the 1,024-root window identically to sequential commit!
    let mut anc1 = StateWriteBatch::default();
    anc1.new_notes.push(dummy_note(90_001));
    anc1.meta = Some(ChainMeta { height: 1024, ..Default::default() });
    let r_anc1 = base.preview_batch_roots_staged(&mut anc1).unwrap();
    let ov1 = ChainedStateOverlay::new(base.clone(), vec![(Arc::new(anc1.clone()), r_anc1)]).unwrap();
    assert!(
        !ov1.is_known_note_root(&oldest_root).unwrap(),
        "STORAGE-013: ChainedStateOverlay must evict root H-1024 identically to committed state"
    );
    assert!(ov1.is_known_note_root(&seed_roots[1]).unwrap());
    assert!(ov1.is_known_note_root(&r_anc1.note_root).unwrap());

    let mut anc2 = StateWriteBatch::default();
    anc2.new_notes.push(dummy_note(90_002));
    anc2.meta = Some(ChainMeta { height: 1025, ..Default::default() });
    let r_anc2 = ov1.preview_batch_roots_staged(&mut anc2).unwrap();
    let ov2 = ChainedStateOverlay::new(
        base.clone(),
        vec![(Arc::new(anc1.clone()), r_anc1), (Arc::new(anc2.clone()), r_anc2)],
    )
    .unwrap();
    assert!(!ov2.is_known_note_root(&seed_roots[1]).unwrap());
    assert!(ov2.is_known_note_root(&r_anc2.note_root).unwrap());
    // Commit sequentially and assert identical visibility!
    base.commit_batch(anc1).unwrap();
    base.commit_batch(anc2).unwrap();
    assert!(!base.is_known_note_root(&oldest_root).unwrap());
    assert!(!base.is_known_note_root(&seed_roots[1]).unwrap());
    assert!(base.is_known_note_root(&r_anc2.note_root).unwrap());

    // 3. STORAGE-013: Cross-host lease fencing enforced on commit_batch, commit_chain_meta,
    //    persist_block_and_receipts, and import_snapshot_verified!
    let snap = db.export_snapshot().unwrap();
    let snap_roots = db.state_roots().unwrap();
    let snap_manifest = db.compute_manifest_hash().unwrap();
    db.release_signer_lease().unwrap();
    assert!(
        db.commit_batch(StateWriteBatch::default()).is_err(),
        "STORAGE-013: commit_batch must fail closed after lease release"
    );
    assert!(
        db.commit_chain_meta(ChainMeta::default()).is_err(),
        "STORAGE-013: commit_chain_meta must fail closed after lease release"
    );
    assert!(
        db.persist_block_and_receipts(99, "{}", &[]).is_err(),
        "STORAGE-013: persist_block_and_receipts must fail closed after lease release"
    );
    assert!(
        db.import_snapshot_verified(snap, snap_roots, Some(snap_manifest))
            .is_err(),
        "STORAGE-013: import_snapshot_verified must fail closed after lease release"
    );
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn grok_consensus_007_receipt_insert_or_ignore_never_overwrites() {
    let dir = temp_dir("grok_consensus007");
    let db = SqliteStateProvider::open(dir.join("rcpt.sqlite")).unwrap();
    let tx_a = sha3_256(b"tx-a");
    let tx_b = sha3_256(b"tx-b");
    let confirmed_a = r#"{"status":"confirmed","block":1,"tx":"a"}"#.to_string();
    let confirmed_b = r#"{"status":"confirmed","block":1,"tx":"b"}"#.to_string();
    let failed_dup = r#"{"status":"failed_duplicate","block":2}"#.to_string();

    // Commit > 256 receipts in block 1 so BOTH chunked (`RCPT_CHUNK=256`) and remainder paths execute!
    let mut rcpts1 = vec![(tx_a, confirmed_a.clone())];
    for i in 0..260u32 {
        rcpts1.push((
            sha3_256(&[b"pad:".as_slice(), &i.to_le_bytes()].concat()),
            format!("{{\"i\":{i}}}"),
        ));
    }
    rcpts1.push((tx_b, confirmed_b.clone()));
    let mut b1 = StateWriteBatch::default();
    b1.block_record = Some((1, "{}".to_string(), rcpts1));
    db.commit_batch(b1).unwrap();

    // Attempt to overwrite via commit_batch (both chunked & remainder!) AND persist_block_and_receipts!
    let mut rcpts2 = vec![(tx_a, failed_dup.clone())];
    for i in 0..260u32 {
        rcpts2.push((
            sha3_256(&[b"pad2:".as_slice(), &i.to_le_bytes()].concat()),
            format!("{{\"j\":{i}}}"),
        ));
    }
    rcpts2.push((tx_b, failed_dup.clone()));
    let mut b2 = StateWriteBatch::default();
    b2.block_record = Some((2, "{}".to_string(), rcpts2));
    db.commit_batch(b2).unwrap();
    db.persist_block_and_receipts(3, "{}", &[(tx_a, failed_dup.clone()), (tx_b, failed_dup)])
        .unwrap();

    assert_eq!(
        db.load_persisted_receipt_json(&tx_a).unwrap().as_deref(),
        Some(confirmed_a.as_str()),
        "Grok CONSENSUS-007: existing confirmed receipt (chunked path) must NEVER be overwritten"
    );
    assert_eq!(
        db.load_persisted_receipt_json(&tx_b).unwrap().as_deref(),
        Some(confirmed_b.as_str()),
        "Grok CONSENSUS-007: existing confirmed receipt (remainder path) must NEVER be overwritten"
    );

    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn consensus_per_height_locks_unlock_liveness_chain_meta_ext_and_evidence_pool() {
    let dir = temp_dir("consensus_bft");
    let db_path = dir.join("bft.sqlite");
    let val = Address([0xAA; 32]);
    let bh10 = sha3_256(b"blk-10");
    let bh11 = sha3_256(b"blk-11");
    let bh12 = sha3_256(b"blk-12");
    let bh20_r0 = sha3_256(b"blk-20-r0");
    let bh20_r2 = sha3_256(b"blk-20-r2");

    let ev1 = PendingEvidenceRecord {
        evidence_id: sha3_256(b"ev-1"),
        height: 15,
        offender: Address([0xEE; 32]),
        evidence_json: r#"{"offender":"ee","h":15}"#.to_string(),
    };
    let ev2 = PendingEvidenceRecord {
        evidence_id: sha3_256(b"ev-2"),
        height: 25,
        offender: Address([0xDD; 32]),
        evidence_json: r#"{"offender":"dd","h":25}"#.to_string(),
    };
    let mut ext = ChainMetaExt::default();
    ext.signaling_voters.entry(16).or_default().insert(val, 20);
    ext.prev_committee = Some(PersistedCommitteeSnapshot {
        epoch: 4,
        total_weight: 100,
        frozen_fallback: false,
        is_bootstrap_committee: false,
        seats: vec![PersistedCommitteeSeat {
            validator: val,
            operator_id: Address([0x42; 32]),
            weight: 100,
        }],
    });

    {
        let db = SqliteStateProvider::open(&db_path).unwrap();
        // 1. CONSENSUS-003: Concurrent per-height locks (10, 11, 12) do not overwrite one another!
        for (h, bh) in [(10u64, bh10), (11, bh11), (12, bh12)] {
            let lock = BftLockState {
                height: h,
                highest_round: 0,
                locked_round: Some(0),
                locked_block_hash: Some(bh),
                ..Default::default()
            };
            db.save_bft_lock_state_for_height(4314, &val, &lock).unwrap();
        }
        assert_eq!(db.list_bft_lock_states(4314, &val).unwrap().len(), 3);
        // Same-height conflicting locked_block_hash at same locked_round MUST fail!
        let bad_conflict = BftLockState {
            height: 11,
            highest_round: 0,
            locked_round: Some(0),
            locked_block_hash: Some([0xFF; 32]),
            ..Default::default()
        };
        assert!(db
            .save_bft_lock_state_for_height(4314, &val, &bad_conflict)
            .is_err());

        // 2. CONSENSUS-002 + CONSENSUS-003: record_bft_commit_vote_with_lock supports lawful
        //    multi-round unlock (round 0 -> round 2 on different block) WITHOUT height-only deadlock!
        let lock20_r0 = BftLockState {
            height: 20,
            highest_round: 0,
            locked_round: Some(0),
            locked_block_hash: Some(bh20_r0),
            ..Default::default()
        };
        db.record_bft_commit_vote_with_lock(4314, &val, &lock20_r0, 0, bh20_r0)
            .unwrap();
        // Equivocating in the SAME round 0 MUST fail closed!
        assert!(db
            .record_bft_commit_vote_with_lock(4314, &val, &lock20_r0, 0, bh20_r2)
            .is_err());
        // CONSENSUS-001: 1-phase PrepareQC MUST NOT overwrite an existing Commit-stage lock!
        let bad_prepare_unlock = BftLockState {
            height: 20,
            highest_round: 2,
            locked_round: Some(2),
            locked_block_hash: Some(bh20_r2),
            high_qc_json: Some(
                serde_json::json!({
                    "height": 20,
                    "round": 2,
                    "vote_type": "prepare",
                    "block_hash": hex::encode(bh20_r2),
                    "signatures": [{"validator": "val1", "sig": "aa"}]
                })
                .to_string(),
            ),
            ..Default::default()
        };
        assert!(
            db.record_bft_commit_vote_with_lock(4314, &val, &bad_prepare_unlock, 2, bh20_r2)
                .is_err(),
            "CONSENSUS-001: PrepareQC must NOT overwrite an existing Commit-stage lock"
        );
        // Lawful unlock in round 2 on `bh20_r2` WITH justifying higher-round PreCommitQC MUST succeed!
        let lock20_r2 = BftLockState {
            height: 20,
            highest_round: 2,
            locked_round: Some(2),
            locked_block_hash: Some(bh20_r2),
            high_qc_json: Some(
                serde_json::json!({
                    "height": 20,
                    "round": 2,
                    "vote_type": "pre_commit",
                    "block_hash": hex::encode(bh20_r2),
                    "signatures": [{"validator": "val1", "sig": "aa"}]
                })
                .to_string(),
            ),
            ..Default::default()
        };
        db.record_bft_commit_vote_with_lock(4314, &val, &lock20_r2, 2, bh20_r2)
            .unwrap();
        // Finalized CommitQC checkpoint records height-only watermark and refuses conflicting height!
        db.record_finalized_checkpoint(4314, &val, 20, bh20_r2)
            .unwrap();
        assert!(db
            .record_finalized_checkpoint(4314, &val, 20, bh20_r0)
            .is_err());

        // 3. CONSENSUS-005 / 009: ChainMetaExt persistence
        db.commit_chain_meta_ext(ext.clone()).unwrap();

        // 4. CONSENSUS-011: Durable evidence_pool persistence
        db.persist_pending_evidence(ev1.clone()).unwrap();
        db.persist_pending_evidence(ev2.clone()).unwrap();
    }

    // Reopen from disk: ALL per-height locks, votes, ChainMetaExt, and pending_evidence MUST survive!
    {
        let db = SqliteStateProvider::open(&db_path).unwrap();
        assert_eq!(
            db.load_bft_lock_state_for_height(4314, &val, 10)
                .unwrap()
                .unwrap()
                .locked_block_hash,
            Some(bh10)
        );
        assert_eq!(
            db.load_bft_lock_state_for_height(4314, &val, 11)
                .unwrap()
                .unwrap()
                .locked_block_hash,
            Some(bh11)
        );
        assert_eq!(
            db.load_bft_lock_state_for_height(4314, &val, 12)
                .unwrap()
                .unwrap()
                .locked_block_hash,
            Some(bh12)
        );
        assert_eq!(
            db.load_bft_lock_state_for_height(4314, &val, 20)
                .unwrap()
                .unwrap()
                .locked_round,
            Some(2)
        );
        assert_eq!(db.get_chain_meta_ext().unwrap(), ext);
        assert_eq!(db.list_pending_evidence().unwrap(), vec![ev1.clone(), ev2.clone()]);

        // Snapshot import MUST preserve pending_evidence and per-height locks!
        let (snap, roots) = db.export_snapshot_with_roots().unwrap();
        let manifest = db.compute_manifest_hash().unwrap();
        db.import_snapshot_verified(snap, roots, Some(manifest))
            .unwrap();
        assert_eq!(db.list_pending_evidence().unwrap().len(), 2);
        assert_eq!(db.list_bft_lock_states(4314, &val).unwrap().len(), 4);

        // Pruning & removal
        assert_eq!(db.prune_pending_evidence_below(20).unwrap(), 1);
        assert_eq!(db.list_pending_evidence().unwrap(), vec![ev2.clone()]);
        assert!(db.remove_pending_evidence(&ev2.evidence_id).unwrap());
        assert!(db.list_pending_evidence().unwrap().is_empty());
        assert_eq!(db.prune_bft_lock_states_below(4314, &val, 12).unwrap(), 2);
        assert_eq!(db.list_bft_lock_states(4314, &val).unwrap().len(), 2);
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn monetary_005_duplicate_note_commitments_rejected_everywhere() {
    let dir = temp_dir("monetary005");
    let db = Arc::new(SqliteStateProvider::open(dir.join("notes.sqlite")).unwrap());
    db.set_note_tree_epoch_capacity(2);

    let (cm0, enc0) = dummy_note(1);
    let (cm1, enc1) = dummy_note(2);
    let (cm2, enc2) = dummy_note(3);

    // 1. Intra-batch duplicate MUST fail closed!
    let mut dup_batch = StateWriteBatch::default();
    dup_batch.new_notes.push((cm0, enc0.clone()));
    dup_batch.new_notes.push((cm0, enc0.clone()));
    assert!(db.preview_batch_roots(&dup_batch).is_err());
    assert!(db.commit_batch(dup_batch).is_err());

    // 2. Commit cm0, cm1, cm2 -> triggers epoch 0 rollover (cm0, cm1 historical; cm2 active).
    let mut b1 = StateWriteBatch::default();
    b1.new_notes = vec![(cm0, enc0.clone()), (cm1, enc1.clone()), (cm2, enc2.clone())];
    db.commit_batch(b1).unwrap();
    assert!(db.has_note_commitment(&cm0).unwrap());
    assert!(db.has_note_commitment(&cm2).unwrap());

    // 3. Re-emitting active-epoch cm2 MUST fail closed!
    let mut dup_active = StateWriteBatch::default();
    dup_active.new_notes.push((cm2, enc2.clone()));
    assert!(db.preview_batch_roots(&dup_active).is_err());
    assert!(db.commit_batch(dup_active).is_err());

    // 4. Re-emitting historical-epoch cm0 MUST fail closed!
    let mut dup_hist = StateWriteBatch::default();
    dup_hist.new_notes.push((cm0, enc0.clone()));
    assert!(db.preview_batch_roots(&dup_hist).is_err());
    assert!(db.commit_batch(dup_hist).is_err());

    // 5. TxOverlay MUST reject emitting a duplicate note commitment (both existing & intra-tx)!
    let block = BlockOverlay::new(db.clone());
    let snap = block.snapshot();
    let vesting_addr = vesting_contract_address_for_chain(MAINNET_CHAIN_ID, 0);
    let mut tx = TxOverlay::new_scoped(vesting_addr, snap, AccessScope::Unrestricted, 1_000);
    assert!(tx.emit_shielded_output(100, cm0, enc0.clone()).is_err());
    let (cm_fresh, enc_fresh) = dummy_note(999);
    tx.emit_shielded_output(100, cm_fresh, enc_fresh.clone())
        .unwrap();
    assert!(tx
        .emit_shielded_output(100, cm_fresh, enc_fresh)
        .is_err());

    // 6. Snapshot import MUST reject duplicate commitment across active/historical epochs!
    let mut bad_snap = db.export_snapshot().unwrap();
    let roots = db.state_roots().unwrap();
    bad_snap.notes[0].commitment = cm0;
    let db2 = SqliteStateProvider::open(dir.join("dup_snap.sqlite")).unwrap();
    assert!(db2.import_snapshot_verified(bad_snap, roots, None).is_err());

    drop(db);
    drop(db2);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn monetary_006_012_vesting_genesis_40m_parity_and_mainnet_guards() {
    let t0 = 1_770_000_000_000u64;
    let wasm = b"\0asm\x01\x00\x00\x00";
    let code_hash = sha3_256(wasm);
    let grexie = MainnetTreasury::GrexieTreasury.recipient().unwrap();
    let dao_addr = dao_treasury_address_for_chain(MAINNET_CHAIN_ID);

    #[allow(deprecated)]
    let legacy = treasury::vesting_genesis(MAINNET_CHAIN_ID, t0, wasm, code_hash).unwrap();
    let v2 = vesting_genesis_dao_v2(
        MAINNET_CHAIN_ID,
        t0,
        wasm,
        code_hash,
        &grexie,
        dao_addr,
    )
    .unwrap();
    let boot_sponsor_id = [0x77; 32];
    let v2_boot = vesting_genesis_dao_v2_with_bootstrap_sponsor(
        MAINNET_CHAIN_ID,
        t0,
        wasm,
        code_hash,
        &grexie,
        dao_addr,
        boot_sponsor_id,
        10_000,
        100,
        1_000,
        None,
        t0 + 86_400_000,
    )
    .unwrap();

    for (name, batch) in [
        ("vesting_genesis", &legacy),
        ("vesting_genesis_dao_v2", &v2),
    ] {
        assert_eq!(batch.accounts.len(), 8, "{name}: must fund 5 FIP-101/116 vesting contracts + 3 Grexie pools");
        assert_eq!(batch.custody_updates.len(), 3, "{name}: must prefund Liquidity (500K), Advisory (500K), and Investor (1M) custody");
        assert_eq!(
            batch.new_notes.len(),
            1,
            "{name}: must automatically emit 1 Block-0 shielded note for Role 0 Grexie Treasury"
        );
        let sum: u128 = batch.accounts.values().map(|a| a.balance).sum::<u128>()
            + fort_state::vesting::ROLE0_INITIAL_RELEASE_FORT;
        assert_eq!(
            sum, TOTAL_GENESIS_VESTING_FORT,
            "{name}: total allocation (contracts + Block-0 Role 0 release) must equal exact 40,000,000 FORT"
        );
    }
    assert_eq!(legacy.accounts, v2.accounts);
    assert_eq!(legacy.new_notes.len(), 1);
    assert_eq!(v2.new_notes.len(), 1);
    assert_eq!(legacy.new_notes[0].0, v2.new_notes[0].0);

    // Bootstrap sponsor batch preserves exact 40,000,000 FORT conservation!
    let boot_accts_sum: u128 = v2_boot.accounts.values().map(|a| a.balance).sum();
    let boot_sponsor = v2_boot.sponsor_updates.get(&boot_sponsor_id).unwrap();
    assert_eq!(boot_sponsor.remaining_budget, 10_000);
    assert_eq!(
        boot_accts_sum
            + fort_state::vesting::ROLE0_INITIAL_RELEASE_FORT
            + boot_sponsor.remaining_budget,
        TOTAL_GENESIS_VESTING_FORT
    );
    let r4_addr = vesting_contract_address_for_chain(MAINNET_CHAIN_ID, 4);
    assert_eq!(
        v2_boot.accounts.get(&r4_addr).unwrap().balance,
        v2.accounts.get(&r4_addr).unwrap().balance - 10_000
    );
    // Rejecting bootstrap amount > ROLE4_INITIAL_RELEASE_FORT (500,000 FORT)!
    assert!(vesting_genesis_dao_v2_with_bootstrap_sponsor(
        MAINNET_CHAIN_ID,
        t0,
        wasm,
        code_hash,
        &grexie,
        dao_addr,
        boot_sponsor_id,
        ROLE4_INITIAL_RELEASE_FORT + 1,
        100,
        1_000,
        None,
        t0 + 86_400_000,
    )
    .is_err());

    // Mainnet (4134) guards (`MONETARY-006`, Grok `MONETARY-004`)!
    assert_eq!(default_vesting_genesis_ms_for_chain(MAINNET_CHAIN_ID), None);
    assert!(default_vesting_genesis_ms_for_chain(MARANAIA_CHAIN_ID).is_some());
    assert!(
        ensure_genesis_liquid_mint_allowed(MAINNET_CHAIN_ID).is_err(),
        "MONETARY-006: mainnet (4134) MUST reject any unauthorized liquid genesis mint"
    );
    assert!(ensure_genesis_liquid_mint_allowed(MARANAIA_CHAIN_ID).is_ok());
}

#[test]
fn dao_001_monetary_008_fort103f_fort103r_lifecycle_and_supply_conservation() {
    // 1. Wire format verification matching `FortitudeGrantsDAO.for::bridgePool4ToL1` & `_p4Rec`!
    let sponsor_id = sha3_256(b"dao-pool4-sponsor");
    let target = Address([0x91; 32]);
    let expires_at_ms = 5_000u64;
    let payload_v2 =
        encode_fip103_sponsor_fund_payload_v2(&sponsor_id, 50, 1_000, Some(target), expires_at_ms);
    assert_eq!(payload_v2.len(), FIP103_SPONSOR_FUND_V2_PAYLOAD_LEN);
    assert_eq!(&payload_v2[0..8], b"FORT103F");
    assert_eq!(&payload_v2[8..40], &sponsor_id);
    assert_eq!(&payload_v2[40..56], &50u128.to_le_bytes());
    assert_eq!(&payload_v2[56..72], &1_000u128.to_le_bytes());
    assert_eq!(&payload_v2[72..104], target.as_bytes());
    assert_eq!(&payload_v2[104..112], &expires_at_ms.to_le_bytes());
    let parsed_v2 = parse_fip103_sponsor_fund_payload_v2(&payload_v2).unwrap();
    assert_eq!(parsed_v2.sponsor_id, sponsor_id);
    assert_eq!(parsed_v2.max_fee_per_tx, 50);
    assert_eq!(parsed_v2.max_spend_per_epoch, 1_000);
    assert_eq!(parsed_v2.target_contract, Some(target));
    assert_eq!(parsed_v2.expires_at_ms, expires_at_ms);
    assert!(parsed_v2.pop.is_none());

    // PoP v3 payload round-trip!
    let kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let fake_sig = vec![0xAB; 64];
    let pop_payload = encode_fip103_sponsor_fund_payload_with_pop(
        &sponsor_id,
        50,
        1_000,
        Some(target),
        expires_at_ms,
        &kp.pubkey,
        &fake_sig,
    )
    .unwrap();
    let parsed_pop = parse_fip103_sponsor_fund_payload_v2(&pop_payload).unwrap();
    assert_eq!(
        parsed_pop.pop,
        Some((kp.pubkey.clone(), fake_sig.clone()))
    );

    // FORT103R reclaim payload & return encoding!
    let rec_payload = encode_fip103_sponsor_reclaim_payload(&sponsor_id, &target);
    assert_eq!(rec_payload.len(), FIP103_SPONSOR_RECLAIM_PAYLOAD_LEN);
    assert_eq!(&rec_payload[0..8], b"FORT103R");
    let parsed_rec = parse_fip103_sponsor_reclaim_payload(&rec_payload).unwrap();
    assert_eq!(parsed_rec.sponsor_id, sponsor_id);
    assert_eq!(parsed_rec.target_contract, target);
    assert_eq!(encode_fip103_reclaim_return(2_200), 2_200u128.to_le_bytes());

    // 2. Full Pool 4 custody -> L1 sponsor -> spend -> expiry/revocation reclaim lifecycle!
    let dir = temp_dir("dao001_lifecycle");
    let db_path = dir.join("dao.sqlite");
    let db = Arc::new(SqliteStateProvider::open(&db_path).unwrap());
    let dao_addr = Address([0x41; 32]);
    let attacker_addr = Address([0x99; 32]);
    assert!(!is_fip101_vesting_contract(&dao_addr));

    // Seed DAO contract with 10,000 FORT in FIP-115 custody.
    let mut seed = StateWriteBatch::default();
    seed.accounts.insert(
        dao_addr,
        Account {
            balance: 10_000,
            nonce: 0,
            ..Default::default()
        },
    );
    seed.custody_updates.insert(
        dao_addr,
        ContractCustodyState {
            custody_balance: 10_000,
            reserved_total: 0,
            active_bucket_count: 0,
        },
    );
    db.commit_batch(seed).unwrap();

    // Bridge 3,000 FORT from DAO custody to L1 sponsor budget via TxOverlay!
    let mut block = BlockOverlay::new(db.clone());
    let snap = block.snapshot();
    let mut tx = TxOverlay::new_scoped(dao_addr, snap, AccessScope::Unrestricted, 0)
        .with_fip115_active(true)
        .with_fip115_context(0, true);
    let funded = tx
        .fund_sponsor_budget_from_custody(sponsor_id, 3_000, 50, 1_000, Some(target), 5_000, 1_000)
        .unwrap();
    assert_eq!(funded.remaining_budget, 3_000);
    assert_eq!(funded.funder_contract, Some(dao_addr));
    let mut commit = tx.into_write_batch_with_custody();
    assert_eq!(commit.sponsor_custody_funded, 3_000);
    assert_eq!(commit.custody_final_balance, Some(7_000));
    commit.batch.accounts.insert(
        dao_addr,
        Account {
            balance: 7_000,
            nonce: 1,
            ..Default::default()
        },
    );
    block.apply_tx_batch(commit.batch);
    block.commit().unwrap();

    assert_eq!(db.get_custody_state(&dao_addr).unwrap().unwrap().custody_balance, 7_000);
    assert_eq!(db.total_unspent_sponsor_budgets().unwrap(), 3_000);
    assert_eq!(db.get_supply_ext().unwrap().unspent_sponsor_budgets, 3_000);

    // Supply conservation check after funding!
    let supply_funded = SupplyState {
        ecosystem_grants_emitted: 10_000,
        total_contract_custody: 7_000,
        total_emitted: 10_000,
        issued_net_of_burns: 10_000,
        ..Default::default()
    };
    let ext_funded = db.get_supply_ext().unwrap();
    supply_funded
        .verify_conservation_with_ext(MAINNET_CHAIN_ID, &ext_funded)
        .unwrap();
    assert_ne!(supply_funded.supply_root_with_ext(&ext_funded), supply_funded.supply_root());

    // Simulate 800 FORT spent on sponsored fees (remaining = 2,200).
    let mut spent_b = StateWriteBatch::default();
    let mut sb = db.get_sponsor_budget(&sponsor_id).unwrap().unwrap();
    sb.remaining_budget = 2_200;
    sb.epoch_spent = 800;
    spent_b.sponsor_updates.insert(sponsor_id, sb);
    db.commit_batch(spent_b).unwrap();
    assert_eq!(db.total_unspent_sponsor_budgets().unwrap(), 2_200);

    // Unauthorized caller, wrong target_contract, and pre-expiry non-revoked reclaim MUST all fail!
    assert!(db
        .reclaim_sponsor_budget(&sponsor_id, &attacker_addr, &target, 6_000, true)
        .is_err());
    assert!(db
        .reclaim_sponsor_budget(&sponsor_id, &dao_addr, &Address([0x01; 32]), 6_000, true)
        .is_err());
    assert!(db
        .reclaim_sponsor_budget(&sponsor_id, &dao_addr, &target, 4_999, false)
        .is_err());

    // Reclaim after expiry via StateProvider::reclaim_sponsor_budget -> returns exact 2,200!
    let reclaimed = db
        .reclaim_sponsor_budget(&sponsor_id, &dao_addr, &target, 5_000, false)
        .unwrap();
    assert_eq!(reclaimed, 2_200);
    assert_eq!(db.total_unspent_sponsor_budgets().unwrap(), 0);
    assert_eq!(db.get_custody_state(&dao_addr).unwrap().unwrap().custody_balance, 9_200);
    assert_eq!(db.get_account(&dao_addr).unwrap().unwrap().balance, 9_200);

    // Verify supply conservation after spend (800 burned/paid) + reclaim (2,200 returned to custody)!
    let supply_reclaimed = SupplyState {
        ecosystem_grants_emitted: 10_000,
        sponsored_transactions_emitted: 800,
        total_base_fee_burned: 800,
        total_contract_custody: 9_200,
        total_emitted: 10_000,
        issued_net_of_burns: 9_200,
        ..Default::default()
    };
    supply_reclaimed
        .verify_conservation_with_ext(MAINNET_CHAIN_ID, &db.get_supply_ext().unwrap())
        .unwrap();

    // Test direct `FeeSponsorBudget` registration + `TxOverlay::reclaim_sponsor_budget_to_custody` with `force_revoke = true`!
    let sponsor_id2 = sha3_256(b"dao-pool4-sponsor-revoke");
    db.register_fee_sponsor_budget(FeeSponsorBudget {
        sponsor_id: sponsor_id2,
        remaining_budget: 500,
        max_fee_per_tx: 50,
        max_spend_per_epoch: 500,
        epoch_spent: 0,
        funder_contract: Some(dao_addr),
        last_funder_contract: None,
        admin_tag: None,
        target_contract: Some(target),
        expires_at_ms: 99_999,
        pop_verified: true,
    })
    .unwrap();
    assert_eq!(db.total_unspent_sponsor_budgets().unwrap(), 500);
    let mut block2 = BlockOverlay::new(db.clone());
    let mut tx2 = TxOverlay::new_scoped(dao_addr, block2.snapshot(), AccessScope::Unrestricted, 0)
        .with_fip115_active(true)
        .with_fip115_context(0, true);
    let rev_amt = tx2
        .reclaim_sponsor_budget_to_custody(sponsor_id2, target, 1_000, true)
        .unwrap();
    assert_eq!(rev_amt, 500);
    let mut c2 = tx2.into_write_batch_with_custody();
    assert_eq!(c2.sponsor_custody_reclaimed, 500);
    assert_eq!(c2.custody_final_balance, Some(9_700));
    c2.batch.accounts.insert(
        dao_addr,
        Account {
            balance: 9_700,
            nonce: 2,
            ..Default::default()
        },
    );
    block2.apply_tx_batch(c2.batch);
    block2.commit().unwrap();
    assert_eq!(db.total_unspent_sponsor_budgets().unwrap(), 0);

    // Cold reopen preserves reclaimed balances & metadata!
    let expected_roots = db.state_roots().unwrap();
    drop(db);
    let reopened = SqliteStateProvider::open(&db_path).unwrap();
    assert_eq!(reopened.state_roots().unwrap(), expected_roots);
    assert_eq!(reopened.total_unspent_sponsor_budgets().unwrap(), 0);
    assert_eq!(
        reopened
            .get_custody_state(&dao_addr)
            .unwrap()
            .unwrap()
            .custody_balance,
        9_700
    );
    drop(reopened);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn monetary_009_disjoint_vesting_root_and_custody_child_emissions() {
    let db = Arc::new(MemoryStateProvider::new());
    let vesting_root = vesting_contract_address_for_chain(MAINNET_CHAIN_ID, 1);
    assert!(is_fip101_vesting_contract(&vesting_root));
    let child_contract = Address([0x66; 32]);
    assert!(!is_fip101_vesting_contract(&child_contract));

    let block = BlockOverlay::new(db);
    let snap = block.snapshot();
    // Top-level FIP-101 vesting root with payout_budget = 1,000, FIP-115 active.
    let mut tx = TxOverlay::new_scoped(vesting_root, snap, AccessScope::Unrestricted, 1_000)
        .with_fip115_active(true)
        .with_fip115_context(0, true);

    // 1. Root forwards 400 to FIP-115 child contract (`debit_for_forward`).
    tx.debit_for_forward(400).unwrap();
    assert_eq!(tx.payout_budget_remaining(), 600);

    // 2. Switch into nested FIP-115 child frame receiving 400 attached value, accept custody,
    //    and emit 350 shielded note from child's free custody!
    let save = tx.push_call_frame(child_contract, 400, None, false);
    let accepted = tx.accept_custody().unwrap();
    assert_eq!(accepted, 400);
    let (child_cm, child_enc) = dummy_note(7001);
    tx.emit_from_free_custody(350, child_cm, child_enc).unwrap();
    assert_eq!(tx.custody_emitted_total(), 350);
    assert_eq!(tx.legacy_root_emitted_total(), 0);
    tx.pop_call_frame(save);

    // 3. MONETARY-009: Returning to vesting root, `payout_budget_remaining()` MUST be 600
    //    (1,000 - 400 forwarded), NOT 250 (1,000 - 400 - 350 double-debit)!
    assert_eq!(
        tx.payout_budget_remaining(),
        600,
        "MONETARY-009: child FIP-115 custody emission must NOT double-debit vesting root payout_budget"
    );
    assert!(tx.can_emit_value(600));
    assert!(!tx.can_emit_value(601));

    // Emit the remaining 600 directly from vesting root -> succeeds cleanly!
    let (root_cm, root_enc) = dummy_note(7002);
    tx.emit_shielded_output(600, root_cm, root_enc).unwrap();
    assert_eq!(tx.payout_budget_remaining(), 0);

    // Verify commit totals are cleanly disjoint and exact!
    let commit = tx.into_write_batch_with_custody();
    assert_eq!(commit.legacy_root_emitted_total, 600);
    assert_eq!(commit.custody_emitted_total, 350);
    assert_eq!(commit.vesting_forwarded_total, 400);
    assert_eq!(commit.emitted_value_total, 950);
    assert_eq!(commit.custody_final_balances.get(&child_contract), Some(&50));
}

#[test]
fn storage_005_pass1_streaming_import_lock_free_fetch_and_o1_hot_ring_over_262k_nullifiers() {
    use fort_state::{
        encode_base_shell_chunk, FullStateSnapshot, NoteCommitmentTree, SparseMerkleTrie,
        StateRoots, StreamingSnapshotManifest, FORTSS02_STREAM_MAGIC, FORTSS02_STREAM_VERSION,
    };
    use std::sync::atomic::AtomicUsize;

    let dir = temp_dir("storage005_pass1");
    let src_path = dir.join("src.sqlite");
    let dst_path = dir.join("dst.sqlite");

    // Part A: Deterministically prove `fetch_chunk` runs COMPLETELY LOCK-FREE (holding NEITHER
    // `cache.inner.write()`, `snapshot_barrier.write()`, NOR `writer_lock`!), so slow/blocking
    // network chunk fetches NEVER stall concurrent RPC readers or snapshot readers!
    {
        let src = SqliteStateProvider::open(&src_path).unwrap();
        src.set_note_tree_epoch_capacity(4);
        let mut b = StateWriteBatch::default();
        for i in 0..7u64 {
            b.new_notes.push(dummy_note(20_000 + i));
        }
        for i in 0..16u64 {
            b.nullifiers
                .push(sha3_256(&[b"lf-nf:".as_slice(), &i.to_le_bytes()].concat()));
        }
        let mut meta = src.get_chain_meta().unwrap();
        meta.height = 7;
        meta.last_block_hash = [0x77; 32];
        b.meta = Some(meta);
        let expected_roots = src.commit_batch(b).unwrap();

        let mut chunks: Vec<Vec<u8>> = Vec::new();
        let manifest = src
            .export_snapshot_streaming(4314, 3, 5, |_desc, bytes| {
                chunks.push(bytes);
                Ok(())
            })
            .unwrap();
        assert!(chunks.len() >= 6);

        let dst = Arc::new(SqliteStateProvider::open(&dst_path).unwrap());
        let fetched_with_live_reads = AtomicUsize::new(0);
        let imported_roots = dst
            .import_snapshot_streaming_verified(&manifest, |idx, _desc| {
                // Spawn a concurrent thread performing RPC & snapshot reads while `fetch_chunk`
                // is actively blocked waiting for it — would DEADLOCK immediately if ANY of
                // `cache.inner.write()`, `snapshot_barrier.write()`, or `writer_lock` were held!
                let dst_r = dst.clone();
                std::thread::spawn(move || {
                    let _ = dst_r.state_roots().unwrap();
                    let _ = dst_r.get_chain_meta().unwrap();
                    let _ = dst_r.export_snapshot_with_roots().unwrap();
                })
                .join()
                .expect("STORAGE-005: concurrent RPC & snapshot reads must not deadlock during fetch_chunk");
                fetched_with_live_reads.fetch_add(1, Ordering::Relaxed);
                Ok(chunks[idx].clone())
            })
            .unwrap();
        assert_eq!(imported_roots, expected_roots);
        assert_eq!(fetched_with_live_reads.load(Ordering::Relaxed), chunks.len());
    }

    // Part B: Verify `import_snapshot_streaming_verified` handles > MAX_HOT_NULLIFIERS (262,144)
    // using O(1) `VecDeque` eviction without quadratic Vec::remove(0) hang!
    let total_nfs: usize = 266_000;
    let present = smt_value_hash(&[1u8]);
    let mut sorted_nfs: Vec<[u8; 32]> = (0..total_nfs as u32)
        .map(|i| {
            // Deterministic strictly-ascending 32-byte nullifiers (big-endian counter in prefix).
            let mut nf = [0u8; 32];
            nf[0..4].copy_from_slice(&i.to_be_bytes());
            nf[31] = 0xA5;
            nf
        })
        .collect();
    // Already strictly ascending!
    debug_assert!(sorted_nfs.windows(2).all(|w| w[0] < w[1]));

    let mut nf_trie = SparseMerkleTrie::new();
    let entries: Vec<([u8; 32], [u8; 32])> = sorted_nfs.iter().map(|&nf| (nf, present)).collect();
    nf_trie.insert_batch_hashed(entries);
    let nullifier_root = nf_trie.root();
    let empty_note_root = NoteCommitmentTree::default().root();
    let state_root =
        fort_state::compute_unified_state_root(&[0u8; 32], &empty_note_root, &nullifier_root);
    let roots = StateRoots {
        state_root,
        accounts_root: [0u8; 32],
        note_root: empty_note_root,
        nullifier_root,
    };

    let mut shell = FullStateSnapshot::default();
    shell.known_note_roots.push(empty_note_root);
    shell.meta.height = 1;
    shell.meta.last_block_hash = [0x11; 32];
    let state_manifest_hash = shell.compute_manifest_hash(&roots);

    let shell_bytes = encode_base_shell_chunk(&shell).unwrap();
    let mut chunk_descs = vec![SnapshotChunkDescriptor {
        kind: SnapshotChunkKind::BaseShell,
        byte_len: shell_bytes.len() as u64,
        sha3_256: sha3_256(&shell_bytes),
    }];
    let mut chunk_payloads = vec![shell_bytes];

    const NF_PER_CHUNK: usize = 65_536;
    for (seq, slice) in sorted_nfs.chunks(NF_PER_CHUNK).enumerate() {
        let mut raw = Vec::with_capacity(17 + slice.len() * 32);
        raw.extend_from_slice(FORTSS02_STREAM_MAGIC);
        raw.push(2u8); // CHUNK_TAG_NULLIFIERS
        raw.extend_from_slice(&(seq as u32).to_le_bytes());
        raw.extend_from_slice(&(slice.len() as u32).to_le_bytes());
        for nf in slice {
            raw.extend_from_slice(nf);
        }
        chunk_descs.push(SnapshotChunkDescriptor {
            kind: SnapshotChunkKind::Nullifiers {
                chunk_seq: seq as u32,
                count: slice.len() as u32,
            },
            byte_len: raw.len() as u64,
            sha3_256: sha3_256(&raw),
        });
        chunk_payloads.push(raw);
    }

    let manifest = StreamingSnapshotManifest {
        version: FORTSS02_STREAM_VERSION,
        chain_id: 4314,
        height: 1,
        block_hash: [0x11; 32],
        roots,
        state_manifest_hash,
        note_tree_epoch: 0,
        active_note_count: 0,
        nullifier_count: total_nfs as u64,
        historical_epochs: Vec::new(),
        chunks: chunk_descs,
    };

    let big_db = SqliteStateProvider::open(dir.join("big_nf.sqlite")).unwrap();
    let t0 = std::time::Instant::now();
    let imported = big_db
        .import_snapshot_streaming_verified(&manifest, |idx, _desc| Ok(chunk_payloads[idx].clone()))
        .unwrap();
    let elapsed = t0.elapsed();
    assert_eq!(imported, roots);
    // Verify BOTH evicted cold nullifier (`sorted_nfs[0]`) and newest hot nullifier (`sorted_nfs[total_nfs - 1]`)!
    assert!(big_db.has_nullifier(&sorted_nfs[0]).unwrap());
    assert!(big_db.has_nullifier(sorted_nfs.last().unwrap()).unwrap());
    assert!(!big_db.has_nullifier(&[0xFF; 32]).unwrap());
    eprintln!(
        "STORAGE-005 266,000-nullifier streaming import completed in {:?}",
        elapsed
    );

    sorted_nfs.clear();
    drop(big_db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn storage_011_pass1_chained_overlay_rollover_uses_commitments_not_list_notes() {
    use fort_state::{Account, FullStateSnapshot, ShieldedNoteRecord, StateRoots};
    use std::sync::atomic::AtomicUsize;

    struct SpyProvider {
        inner: Arc<SqliteStateProvider>,
        list_notes_calls: AtomicUsize,
        commitments_calls: AtomicUsize,
    }

    impl StateProvider for SpyProvider {
        fn get_account(&self, addr: &Address) -> anyhow::Result<Option<Account>> {
            self.inner.get_account(addr)
        }
        fn get_storage(&self, c: &Address, k: &[u8]) -> anyhow::Result<Option<Vec<u8>>> {
            self.inner.get_storage(c, k)
        }
        fn get_code(&self, h: &[u8; 32]) -> anyhow::Result<Option<Vec<u8>>> {
            self.inner.get_code(h)
        }
        fn has_nullifier(&self, nf: &[u8; 32]) -> anyhow::Result<bool> {
            self.inner.has_nullifier(nf)
        }
        fn is_known_note_root(&self, root: &[u8; 32]) -> anyhow::Result<bool> {
            self.inner.is_known_note_root(root)
        }
        fn known_note_root_window(&self) -> anyhow::Result<(Vec<[u8; 32]>, Vec<[u8; 32]>)> {
            self.inner.known_note_root_window()
        }
        fn active_note_epoch_and_len(&self) -> anyhow::Result<(u64, u64)> {
            self.inner.active_note_epoch_and_len()
        }
        fn active_note_commitments(&self) -> anyhow::Result<Vec<[u8; 32]>> {
            self.commitments_calls.fetch_add(1, Ordering::Relaxed);
            self.inner.active_note_commitments()
        }
        fn note_merkle_path(&self, i: u64) -> anyhow::Result<Option<fort_crypto::NoteMerklePath>> {
            self.inner.note_merkle_path(i)
        }
        fn list_notes(&self, from: u64, limit: usize) -> anyhow::Result<Vec<ShieldedNoteRecord>> {
            self.list_notes_calls.fetch_add(1, Ordering::Relaxed);
            self.inner.list_notes(from, limit)
        }
        fn note_tree_epoch_capacity(&self) -> u64 {
            self.inner.note_tree_epoch_capacity()
        }
        fn state_roots(&self) -> anyhow::Result<StateRoots> {
            self.inner.state_roots()
        }
        fn get_chain_meta(&self) -> anyhow::Result<ChainMeta> {
            self.inner.get_chain_meta()
        }
        fn commit_chain_meta(&self, m: ChainMeta) -> anyhow::Result<()> {
            self.inner.commit_chain_meta(m)
        }
        fn preview_batch_roots(&self, b: &StateWriteBatch) -> anyhow::Result<StateRoots> {
            self.inner.preview_batch_roots(b)
        }
        fn certificate_index(&self) -> anyhow::Result<fort_state::provider::CertificateIndex> {
            self.inner.certificate_index()
        }
        fn mark_reconciled(&self, h: u64) -> anyhow::Result<()> {
            self.inner.mark_reconciled(h)
        }
        fn commit_batch(&self, b: StateWriteBatch) -> anyhow::Result<StateRoots> {
            self.inner.commit_batch(b)
        }
        fn export_snapshot(&self) -> anyhow::Result<FullStateSnapshot> {
            self.inner.export_snapshot()
        }
        fn import_snapshot_verified(
            &self,
            s: FullStateSnapshot,
            r: StateRoots,
            m: Option<[u8; 32]>,
        ) -> anyhow::Result<StateRoots> {
            self.inner.import_snapshot_verified(s, r, m)
        }
    }

    let dir = temp_dir("storage011_pass1");
    let sql = Arc::new(SqliteStateProvider::open(dir.join("roll.sqlite")).unwrap());
    sql.set_note_tree_epoch_capacity(4);

    // Commit 3 notes into epoch 0 (one short of rollover).
    let mut seed = StateWriteBatch::default();
    let mut expected_cms = Vec::new();
    for i in 0..3u64 {
        let (cm, enc) = dummy_note(80_000 + i);
        expected_cms.push(cm);
        seed.new_notes.push((cm, enc));
    }
    sql.commit_batch(seed).unwrap();
    assert_eq!(sql.active_note_commitments().unwrap(), expected_cms);

    // Uncommitted ancestor adds 2 notes -> triggers epoch 0 -> epoch 1 rollover!
    let mut anc = StateWriteBatch::default();
    anc.new_notes.push(dummy_note(80_010));
    anc.new_notes.push(dummy_note(80_011));
    anc.meta = Some(ChainMeta { height: 2, ..Default::default() });
    let anc_roots = sql.preview_batch_roots_staged(&mut anc).unwrap();

    let spy = Arc::new(SpyProvider {
        inner: sql.clone(),
        list_notes_calls: AtomicUsize::new(0),
        commitments_calls: AtomicUsize::new(0),
    });
    let ov = ChainedStateOverlay::new(spy.clone(), vec![(Arc::new(anc.clone()), anc_roots)]).unwrap();

    assert_eq!(
        spy.list_notes_calls.load(Ordering::Relaxed),
        0,
        "STORAGE-011: ChainedStateOverlay::new must NOT clone full EncryptedNotes via list_notes()"
    );
    assert_eq!(
        spy.commitments_calls.load(Ordering::Relaxed),
        1,
        "STORAGE-011: ChainedStateOverlay::new must use lightweight active_note_commitments()"
    );

    // Verify exact rollover roots match sequential commit bit-for-bit!
    let committed_roots = sql.commit_batch(anc).unwrap();
    assert_eq!(committed_roots, anc_roots);
    let archived_root = sql.get_chain_meta().unwrap().retained_epoch_note_roots[0];
    assert!(ov.is_known_note_root(&archived_root).unwrap());
    assert!(ov.is_known_note_root(&anc_roots.note_root).unwrap());
    assert_eq!(ov.active_note_epoch_and_len().unwrap(), (1, 1));

    drop(ov);
    drop(spy);
    drop(sql);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn consensus_003_pass1_pipelined_lock_never_poisons_legacy_slot_on_restart() {
    let dir = temp_dir("consensus003_pass1");
    let db_path = dir.join("bft_pipe.sqlite");
    let val = Address([0xC1; 32]);
    let bh10_r0 = sha3_256(b"blk-10-r0");
    let bh10_r1 = sha3_256(b"blk-10-r1");
    let bh11_r0 = sha3_256(b"blk-11-r0");

    // Test MemoryStateProvider first: committed height = 9 (H-1), pipelined commit vote at 11 (H+1).
    {
        let mem = MemoryStateProvider::new();
        mem.commit_chain_meta(ChainMeta {
            height: 9,
            ..Default::default()
        })
        .unwrap();
        let lock_11 = BftLockState {
            height: 11,
            highest_round: 0,
            locked_round: Some(0),
            locked_block_hash: Some(bh11_r0),
            ..Default::default()
        };
        mem.record_bft_commit_vote_with_lock(4314, &val, &lock_11, 0, bh11_r0)
            .unwrap();
        // Legacy slot MUST NOT have been poisoned to height 11!
        assert!(mem.load_bft_lock_state(4314, &val).unwrap().is_none());
        assert_eq!(
            mem.load_bft_lock_state_for_height(4314, &val, 11)
                .unwrap()
                .unwrap()
                .locked_block_hash,
            Some(bh11_r0)
        );
        // Restarting at height 10 (`H`) and advancing round 0 -> round 1 MUST succeed!
        let lock_10_r0 = BftLockState {
            height: 10,
            highest_round: 0,
            locked_round: Some(0),
            locked_block_hash: Some(bh10_r0),
            ..Default::default()
        };
        let lock_10_r1 = BftLockState {
            height: 10,
            highest_round: 1,
            locked_round: Some(1),
            locked_block_hash: Some(bh10_r1),
            high_qc_json: Some(
                serde_json::json!({
                    "height": 10,
                    "round": 1,
                    "vote_type": "pre_commit",
                    "block_hash": hex::encode(bh10_r1),
                    "signatures": [{"validator": "val1", "sig": "aa"}]
                })
                .to_string(),
            ),
            ..Default::default()
        };
        mem.save_bft_lock_state(4314, &val, &lock_10_r0).unwrap();
        mem.save_bft_lock_state(4314, &val, &lock_10_r1).unwrap();
        // Round regression at height 10 MUST still fail closed!
        assert!(mem.save_bft_lock_state(4314, &val, &lock_10_r0).is_err());
        // Conflicting lock at pipelined height 11 MUST still fail closed!
        let bad_11 = BftLockState {
            height: 11,
            highest_round: 0,
            locked_round: Some(0),
            locked_block_hash: Some([0xFF; 32]),
            ..Default::default()
        };
        assert!(mem.save_bft_lock_state_for_height(4314, &val, &bad_11).is_err());
    }

    // Test SqliteStateProvider across a real crash + cold reopen!
    {
        let db = SqliteStateProvider::open(&db_path).unwrap();
        db.commit_chain_meta(ChainMeta {
            height: 9,
            ..Default::default()
        })
        .unwrap();
        let lock_11 = BftLockState {
            height: 11,
            highest_round: 0,
            locked_round: Some(0),
            locked_block_hash: Some(bh11_r0),
            ..Default::default()
        };
        db.record_bft_commit_vote_with_lock(4314, &val, &lock_11, 0, bh11_r0)
            .unwrap();
        assert!(db.load_bft_lock_state(4314, &val).unwrap().is_none());
    }
    // Cold reopen at committed height 9, restarting consensus at height 10 (`H`).
    {
        let db = SqliteStateProvider::open(&db_path).unwrap();
        assert_eq!(db.get_chain_meta().unwrap().height, 9);
        assert_eq!(
            db.load_bft_lock_state_for_height(4314, &val, 11)
                .unwrap()
                .unwrap()
                .locked_block_hash,
            Some(bh11_r0)
        );
        let lock_10_r0 = BftLockState {
            height: 10,
            highest_round: 0,
            locked_round: Some(0),
            locked_block_hash: Some(bh10_r0),
            ..Default::default()
        };
        let lock_10_r1 = BftLockState {
            height: 10,
            highest_round: 1,
            locked_round: Some(1),
            locked_block_hash: Some(bh10_r1),
            high_qc_json: Some(
                serde_json::json!({
                    "height": 10,
                    "round": 1,
                    "vote_type": "pre_commit",
                    "block_hash": hex::encode(bh10_r1),
                    "signatures": [{"validator": "val1", "sig": "aa"}]
                })
                .to_string(),
            ),
            ..Default::default()
        };
        db.save_bft_lock_state(4314, &val, &lock_10_r0).unwrap();
        db.save_bft_lock_state(4314, &val, &lock_10_r1).unwrap();
        // Round regression at height 10 and conflicting lock at height 11 MUST both fail closed!
        assert!(db.save_bft_lock_state(4314, &val, &lock_10_r0).is_err());
        let bad_11 = BftLockState {
            height: 11,
            highest_round: 0,
            locked_round: Some(0),
            locked_block_hash: Some([0xEE; 32]),
            ..Default::default()
        };
        assert!(db.save_bft_lock_state_for_height(4314, &val, &bad_11).is_err());
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn monetary_006_pass1_mainnet_bootstrap_sponsor_supply_snapshot_and_block1_invariants() {
    use fort_state::vesting::FORT;
    let t0 = 1_800_000_000_000u64;
    let wasm = b"\0asm\x01\x00\x00\x00";
    let code_hash = sha3_256(wasm);
    let grexie = MainnetTreasury::GrexieTreasury.recipient().unwrap();
    let dao_addr = dao_treasury_address_for_chain(MAINNET_CHAIN_ID);
    let sponsor_id = sha3_256(b"mainnet-bootstrap-sponsor");
    let bootstrap_amount = 100_000 * FORT;

    let batch = vesting_genesis_dao_v2_with_bootstrap_sponsor(
        MAINNET_CHAIN_ID,
        t0,
        wasm,
        code_hash,
        &grexie,
        dao_addr,
        sponsor_id,
        bootstrap_amount,
        1_000,
        10_000_000,
        None,
        t0 + 86_400_000,
    )
    .unwrap();

    // Block-0 genesis supply_snapshot MUST reflect Role 0's automatic 850K release + 1.5M Grexie pools custody + bootstrap_amount!
    let grexie_init = fort_state::vesting::GREXIE_GENESIS_EMITTED_FORT;
    let pools_custody = fort_state::vesting::GREXIE_POOLS_TOTAL_CAP;
    let meta = batch.meta.as_ref().expect("bootstrap batch must populate ChainMeta");
    let supply0 = meta
        .supply_snapshot
        .as_ref()
        .expect("bootstrap batch must initialize SupplyState");
    let ext0 = batch
        .supply_ext
        .as_ref()
        .expect("bootstrap batch must initialize SupplyStateExt");
    assert_eq!(supply0.grexie_treasury_emitted, grexie_init);
    assert_eq!(supply0.total_contract_custody, pools_custody);
    assert_eq!(supply0.sponsored_transactions_emitted, bootstrap_amount);
    assert_eq!(supply0.total_emitted, grexie_init + bootstrap_amount);
    assert_eq!(supply0.issued_net_of_burns, grexie_init + bootstrap_amount);
    assert_eq!(ext0.unspent_sponsor_budgets, bootstrap_amount);
    assert_eq!(ext0.testnet_genesis_liquid, 0);
    supply0
        .verify_conservation_with_ext(MAINNET_CHAIN_ID, ext0)
        .unwrap();

    // Commit to SqliteStateProvider and verify Block 1 sponsored spend preserves invariants!
    let db = SqliteStateProvider::open_in_memory().unwrap();
    db.commit_batch(batch).unwrap();
    assert_eq!(db.total_unspent_sponsor_budgets().unwrap(), bootstrap_amount);

    let spent = 500u128;
    let mut b1 = StateWriteBatch::default();
    let mut sb = db.get_sponsor_budget(&sponsor_id).unwrap().unwrap();
    sb.remaining_budget -= spent;
    sb.epoch_spent += spent;
    b1.sponsor_updates.insert(sponsor_id, sb);
    let mut m1 = db.get_chain_meta().unwrap();
    m1.height = 1;
    let mut s1 = m1.supply_snapshot.clone().unwrap();
    s1.total_base_fee_burned += spent;
    s1.issued_net_of_burns -= spent;
    m1.supply_snapshot = Some(s1.clone());
    b1.meta = Some(m1);
    db.commit_batch(b1).unwrap();

    let ext1 = db.get_supply_ext().unwrap();
    assert_eq!(ext1.unspent_sponsor_budgets, bootstrap_amount - spent);
    s1.verify_conservation_with_ext(MAINNET_CHAIN_ID, &ext1)
        .unwrap();
}

#[test]
fn monetary_008_dao_001_pass1_truthful_pop_verified_dao_helper_and_atomic_reclaim_credit() {
    use fort_state::{credit_custody_reclaim_in_batch, is_fip116_grants_dao_address};

    // 1. Canonical FIP-116 Grants DAO address helper!
    let dao_mainnet = dao_treasury_address_for_chain(MAINNET_CHAIN_ID);
    let dao_maranaia = dao_treasury_address_for_chain(MARANAIA_CHAIN_ID);
    assert!(is_fip116_grants_dao_address(MAINNET_CHAIN_ID, &dao_mainnet));
    assert!(!is_fip116_grants_dao_address(MAINNET_CHAIN_ID, &dao_maranaia));
    assert!(is_fip116_grants_dao_address(MARANAIA_CHAIN_ID, &dao_maranaia));
    assert!(!is_fip116_grants_dao_address(MAINNET_CHAIN_ID, &Address([0x11; 32])));

    // 2. Truthful `pop_verified` in TxOverlay::fund_sponsor_budget_from_custody*!
    let db = Arc::new(MemoryStateProvider::new());
    let mut seed = StateWriteBatch::default();
    let code_hash = sha3_256(b"\0asm\x01\x00\x00\x00");
    seed.code
        .insert(code_hash, b"\0asm\x01\x00\x00\x00".to_vec());
    seed.accounts.insert(
        dao_mainnet,
        Account {
            balance: 10_000,
            nonce: 0,
            code_hash: Some(code_hash),
            ..Default::default()
        },
    );
    seed.custody_updates.insert(
        dao_mainnet,
        ContractCustodyState {
            custody_balance: 10_000,
            reserved_total: 0,
            active_bucket_count: 0,
        },
    );
    db.commit_batch(seed).unwrap();

    let block = BlockOverlay::new(db.clone());
    let mut tx = TxOverlay::new_scoped(dao_mainnet, block.snapshot(), AccessScope::Unrestricted, 0)
        .with_fip115_active(true)
        .with_fip115_context(0, true);
    let sid_unverified = sha3_256(b"no-pop-sponsor");
    let b_unverified = tx
        .fund_sponsor_budget_from_custody(sid_unverified, 1_000, 10, 500, None, 5_000, 1_000)
        .unwrap();
    assert!(
        !b_unverified.pop_verified,
        "MONETARY-008: fund_sponsor_budget_from_custody MUST NOT fabricate pop_verified = true"
    );

    let sid_verified = sha3_256(b"pop-verified-sponsor");
    let b_verified = tx
        .fund_sponsor_budget_from_custody_with_pop(
            sid_verified,
            1_000,
            10,
            500,
            None,
            5_000,
            1_000,
            true,
        )
        .unwrap();
    assert!(b_verified.pop_verified);
    // Subsequent top-up without re-sending PoP preserves `prev_meta.pop_verified || pop_verified`!
    let b_topup = tx
        .fund_sponsor_budget_from_custody_with_pop(
            sid_verified,
            500,
            10,
            500,
            None,
            6_000,
            1_000,
            false,
        )
        .unwrap();
    assert!(b_topup.pop_verified);
    assert_eq!(b_topup.remaining_budget, 1_500);

    // 3. `credit_custody_reclaim_in_batch`: atomically updates Account.balance + ContractCustodyState
    //    for FIP-115 contracts (and Account-only for EOAs), preserving snapshot invariants!
    let eoa = Address([0x7E; 32]);
    let mut reclaim_batch = StateWriteBatch::default();
    credit_custody_reclaim_in_batch(db.as_ref(), &mut reclaim_batch, &dao_mainnet, 2_500).unwrap();
    credit_custody_reclaim_in_batch(db.as_ref(), &mut reclaim_batch, &eoa, 750).unwrap();
    let roots = db.commit_batch(reclaim_batch).unwrap();
    assert_eq!(db.get_account(&dao_mainnet).unwrap().unwrap().balance, 12_500);
    assert_eq!(
        db.get_custody_state(&dao_mainnet)
            .unwrap()
            .unwrap()
            .custody_balance,
        12_500
    );
    assert_eq!(db.get_account(&eoa).unwrap().unwrap().balance, 750);
    assert!(db.get_custody_state(&eoa).unwrap().is_none());

    // Snapshot verification MUST pass cleanly (proving Account.balance == custody_balance!).
    let snap = db.export_snapshot().unwrap();
    let manifest = db.compute_manifest_hash().unwrap();
    let db2 = MemoryStateProvider::new();
    db2.import_snapshot_verified(snap, roots, Some(manifest))
        .unwrap();
}

#[test]
fn storage_003_pass1_fortbk03_header_extraction_and_backfill_block_hashes() {
    let dir = temp_dir("storage003_fortbk03");
    let db_path = dir.join("fortbk03.sqlite");
    let bh1 = [0xA1; 32];
    let bh2 = [0xB2; 32];

    let b1_json =
        serde_json::json!({"header": {"height": 1, "parent_hash": vec![0u8; 32]}}).to_string();
    let h2_json = serde_json::json!({"height": 2, "parent_hash": hex::encode(bh1)}).to_string();
    // Exact CompactBlockStorageEnvelopeV3 wire format: `(note_tree_epoch: u64, note_positions: Vec<(u64, u64)>, header_json: Vec<u8>)`!
    let positions: Vec<(u64, u64)> = vec![(0, 0), (0, 1), (1, 0)];
    let b2_fortbk03 = format!(
        "FORTBK03:{}",
        hex::encode(
            postcard::to_allocvec(&(1u64, positions, h2_json.as_bytes().to_vec(), vec![0u8; 4]))
                .unwrap()
        )
    );

    assert_eq!(
        extract_header_json_from_block_storage(&b2_fortbk03).unwrap()["height"],
        2
    );
    assert_eq!(
        extract_parent_hash_from_block_storage(&b2_fortbk03),
        Some(bh1)
    );

    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE blocks (height INTEGER PRIMARY KEY, block_json TEXT NOT NULL);
             CREATE TABLE chain_meta (id INTEGER PRIMARY KEY CHECK (id = 1), meta_json TEXT NOT NULL);",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO blocks (height, block_json) VALUES (1, ?1)",
            params![b1_json],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO blocks (height, block_json) VALUES (2, ?1)",
            params![b2_fortbk03],
        )
        .unwrap();
        let mut m = ChainMeta::default();
        m.height = 2;
        m.last_block_hash = bh2;
        conn.execute(
            "INSERT INTO chain_meta (id, meta_json) VALUES (1, ?1)",
            params![serde_json::to_string(&m).unwrap()],
        )
        .unwrap();
    }

    let db = SqliteStateProvider::open(&db_path).unwrap();
    assert_eq!(db.load_block_height_by_hash(&bh1).unwrap(), Some(1));
    assert_eq!(db.load_block_height_by_hash(&bh2).unwrap(), Some(2));
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn storage_010_pass1_atomic_last_bft_qc_statement_hash_on_snapshot_and_streaming_import() {
    let dir = temp_dir("storage010_qc_hash");
    let src_path = dir.join("src.sqlite");
    let dst_full_path = dir.join("dst_full.sqlite");
    let dst_stream_path = dir.join("dst_stream.sqlite");
    let qc_stmt_hash = sha3_256(b"checkpoint-qc-statement-h12");

    let src = SqliteStateProvider::open(&src_path).unwrap();
    let mut b = StateWriteBatch::default();
    b.new_notes.push(dummy_note(42));
    b.nullifiers.push(sha3_256(b"nf-42"));
    let mut meta = src.get_chain_meta().unwrap();
    meta.height = 12;
    meta.last_block_hash = [0x12; 32];
    b.meta = Some(meta);
    let expected_roots = src.commit_batch(b).unwrap();
    let expected_manifest = src.compute_manifest_hash().unwrap();

    // 1. Atomic FullStateSnapshot import with `last_bft_qc_statement_hash`!
    let snap = src.export_snapshot().unwrap();
    assert!(snap.meta.last_bft_qc_statement_hash.is_none());
    {
        let dst = SqliteStateProvider::open(&dst_full_path).unwrap();
        let r = dst
            .import_snapshot_verified_with_qc_hash(
                snap.clone(),
                expected_roots,
                Some(expected_manifest),
                Some(qc_stmt_hash),
            )
            .unwrap();
        assert_eq!(r, expected_roots);
        assert_eq!(
            dst.get_chain_meta().unwrap().last_bft_qc_statement_hash,
            Some(qc_stmt_hash)
        );
    }
    // Cold reopen MUST preserve `last_bft_qc_statement_hash` atomically!
    {
        let reopened = SqliteStateProvider::open(&dst_full_path).unwrap();
        assert_eq!(
            reopened.get_chain_meta().unwrap().last_bft_qc_statement_hash,
            Some(qc_stmt_hash)
        );
        assert_eq!(reopened.state_roots().unwrap(), expected_roots);
    }

    // Also test MemoryStateProvider!
    let mem = MemoryStateProvider::new();
    mem.import_snapshot_verified_with_qc_hash(
        snap,
        expected_roots,
        Some(expected_manifest),
        Some(qc_stmt_hash),
    )
    .unwrap();
    assert_eq!(
        mem.get_chain_meta().unwrap().last_bft_qc_statement_hash,
        Some(qc_stmt_hash)
    );

    // 2. Atomic streaming FORTSS02 import with `last_bft_qc_statement_hash`!
    let mut chunks = Vec::new();
    let stream_manifest = src
        .export_snapshot_streaming(4314, 4, 4, |_desc, bytes| {
            chunks.push(bytes);
            Ok(())
        })
        .unwrap();
    {
        let dst_s = SqliteStateProvider::open(&dst_stream_path).unwrap();
        let r = dst_s
            .import_snapshot_streaming_verified_with_qc_hash(
                &stream_manifest,
                Some(qc_stmt_hash),
                |idx, _desc| Ok(chunks[idx].clone()),
            )
            .unwrap();
        assert_eq!(r, expected_roots);
        assert_eq!(
            dst_s.get_chain_meta().unwrap().last_bft_qc_statement_hash,
            Some(qc_stmt_hash)
        );
    }
    {
        let reopened = SqliteStateProvider::open(&dst_stream_path).unwrap();
        assert_eq!(
            reopened.get_chain_meta().unwrap().last_bft_qc_statement_hash,
            Some(qc_stmt_hash)
        );
        assert_eq!(reopened.state_roots().unwrap(), expected_roots);
    }

    drop(src);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sqlite_drop_checkpoints_wal_so_main_file_copy_preserves_state() {
    let dir = temp_dir("sqlite_drop_wal_checkpoint");
    let db_path = dir.join("node.sqlite");
    let copied_path = dir.join("copied.sqlite");
    let val = Address([0x42; 32]);
    let acct_addr = Address([0x77; 32]);
    let bh = sha3_256(b"wal-drop-block-5");

    let expected_roots = {
        let db = SqliteStateProvider::open(&db_path).unwrap();
        let mut batch = StateWriteBatch::default();
        batch.accounts.insert(
            acct_addr,
            Account {
                balance: 987_654_321,
                nonce: 3,
                ..Default::default()
            },
        );
        batch.meta = Some(ChainMeta {
            height: 5,
            last_block_hash: bh,
            finalized_height: 5,
            finalized_block_hash: bh,
            ..Default::default()
        });
        let roots = db.commit_batch(batch).unwrap();
        db.record_signed_checkpoint(4314, &val, 5, bh).unwrap();
        roots
        // `db` drops here: must release lease, close ro_conns, checkpoint WAL, and close `conn` last!
    };

    // Main `.sqlite` file MUST already contain all committed writes without relying on `-wal`!
    let wal_path = dir.join("node.sqlite-wal");
    if wal_path.exists() {
        assert_eq!(
            std::fs::metadata(&wal_path).unwrap().len(),
            0,
            "graceful drop must truncate .sqlite-wal to 0 bytes"
        );
    }

    // Copy ONLY the main `.sqlite` file (no `-wal`, no `-shm`, no `.signer.json`) and verify state!
    std::fs::copy(&db_path, &copied_path).unwrap();
    let reopened = SqliteStateProvider::open(&copied_path).unwrap();
    assert_eq!(reopened.get_chain_meta().unwrap().height, 5);
    assert_eq!(reopened.get_chain_meta().unwrap().last_block_hash, bh);
    assert_eq!(
        reopened.get_account(&acct_addr).unwrap().unwrap().balance,
        987_654_321
    );
    assert_eq!(
        reopened
            .get_signed_checkpoint_hashes(4314, &val)
            .unwrap()
            .get(&5)
            .copied(),
        Some(bh)
    );
    assert_eq!(reopened.state_roots().unwrap(), expected_roots);

    drop(reopened);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sqlite_cool_history_reclaims_main_db_pages_immediately_under_wal() {
    use fort_state::provider::HistoryTier;

    struct TinyTestTier(std::sync::Mutex<std::collections::HashMap<u64, String>>);
    impl HistoryTier for TinyTestTier {
        fn id(&self) -> String {
            "tiny-test-tier-v1".to_string()
        }
        fn encode(&self, height: u64, json: &str) -> anyhow::Result<Vec<u8>> {
            self.0.lock().unwrap().insert(height, json.to_string());
            Ok(height.to_le_bytes().to_vec())
        }
        fn decode(&self, height: u64, blob: &[u8]) -> anyhow::Result<String> {
            anyhow::ensure!(blob == height.to_le_bytes(), "corrupt token");
            self.0
                .lock()
                .unwrap()
                .get(&height)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("missing height {height}"))
        }
    }

    let used_bytes = |p: &std::path::Path| -> usize {
        let header = std::fs::read(p).unwrap();
        let free = u32::from_be_bytes(header[36..40].try_into().unwrap()) as usize;
        let pg = u16::from_be_bytes(header[16..18].try_into().unwrap()) as usize;
        header.len() - free * (if pg == 1 { 65536 } else { pg })
    };

    let dir = temp_dir("sqlite_cool_history_wal_reclaim");
    let db_path = dir.join("history.sqlite");
    let tier = Arc::new(TinyTestTier(std::sync::Mutex::new(
        std::collections::HashMap::new(),
    )));
    let db = SqliteStateProvider::open_with_history(&db_path, Some(tier.clone())).unwrap();

    db.commit_chain_meta(ChainMeta {
        height: 17,
        finalized_height: 1,
        ..Default::default()
    })
    .unwrap();

    // Persist a ~128 KiB block JSON and immediately measure main DB used pages (no drop!).
    let large_block_json = format!(r#"{{"payload":"{}"}}"#, "X".repeat(131_072));
    db.persist_block_and_receipts(1, &large_block_json, &[])
        .unwrap();
    let before = used_bytes(&db_path);
    assert!(
        before >= 131_072,
        "persist_block_and_receipts with history tier must checkpoint block pages into main .sqlite (got {before})"
    );

    assert_eq!(db.cool_history(16).unwrap(), Some(1));
    let after = used_bytes(&db_path);
    assert!(
        after < before,
        "cool_history must checkpoint WAL so freed block pages are reclaimed immediately (before={before}, after={after})"
    );
    assert_eq!(
        db.load_persisted_block_json(1).unwrap().as_deref(),
        Some(large_block_json.as_str())
    );

    // Rehydrate back to hot text and verify legacy open without tier works after drop.
    assert_eq!(db.rehydrate_history().unwrap(), 1);
    drop(db);
    let legacy = SqliteStateProvider::open(&db_path).unwrap();
    assert_eq!(
        legacy.load_persisted_block_json(1).unwrap().as_deref(),
        Some(large_block_json.as_str())
    );

    drop(legacy);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_v091_atomic_update_chain_meta_no_lost_supply_snapshot_under_concurrent_backfill() {
    let dir = temp_dir("atomic_update_chain_meta_race");
    let db_path = dir.join("state.sqlite");
    let db = Arc::new(SqliteStateProvider::open(&db_path).unwrap());

    db.commit_chain_meta(ChainMeta {
        height: 100,
        finalized_height: 100,
        history_synced_floor: 100,
        supply_snapshot: Some(SupplyState {
            total_base_fee_burned: 100,
            ..Default::default()
        }),
        ..Default::default()
    })
    .unwrap();

    // Direct stale commit_chain_meta MUST fail closed rather than regressing height/supply_snapshot.
    assert!(
        db.commit_chain_meta(ChainMeta {
            height: 99,
            history_synced_floor: 50,
            ..Default::default()
        })
        .is_err(),
        "commit_chain_meta must refuse height regression"
    );

    // Concurrent block commits (advancing height + supply_snapshot) vs async FORTAR01 history
    // backfill lowering history_synced_floor via update_chain_meta MUST never lose a supply update.
    let db_blocks = db.clone();
    let db_backfill = db.clone();
    let t_blocks = std::thread::spawn(move || {
        for h in 101u64..=160 {
            let mut batch = StateWriteBatch::default();
            let mut meta = db_blocks.get_chain_meta().unwrap();
            meta.height = h;
            meta.finalized_height = h;
            meta.supply_snapshot = Some(SupplyState {
                total_base_fee_burned: u128::from(h),
                ..Default::default()
            });
            batch.meta = Some(meta);
            db_blocks.commit_batch(batch).unwrap();
        }
    });
    let t_backfill = std::thread::spawn(move || {
        for floor in (1u64..100).rev() {
            db_backfill
                .update_chain_meta(&mut |meta| {
                    if meta.history_synced_floor == 0 || floor < meta.history_synced_floor {
                        meta.history_synced_floor = floor;
                        true
                    } else {
                        false
                    }
                })
                .unwrap();
        }
    });

    t_blocks.join().unwrap();
    t_backfill.join().unwrap();

    let final_meta = db.get_chain_meta().unwrap();
    assert_eq!(final_meta.height, 160);
    assert_eq!(final_meta.history_synced_floor, 1);
    assert_eq!(
        final_meta.supply_snapshot.as_ref().unwrap().total_base_fee_burned,
        160,
        "concurrent history_synced_floor updates must never clobber latest supply_snapshot"
    );

    drop(db);
    let reopened = SqliteStateProvider::open(&db_path).unwrap();
    let persisted = reopened.get_chain_meta().unwrap();
    assert_eq!(persisted.height, 160);
    assert_eq!(persisted.history_synced_floor, 1);
    assert_eq!(
        persisted.supply_snapshot.as_ref().unwrap().total_base_fee_burned,
        160
    );
    drop(reopened);
    let _ = std::fs::remove_dir_all(&dir);
}
