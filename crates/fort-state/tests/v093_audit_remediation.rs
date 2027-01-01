//! `v0.9.3` Audit Remediation Tests for `fort-state`:
//! - `STORAGE-002`: `SqliteStateProvider` vs `MemoryStateProvider` bit-for-bit `state_root` and
//!   `manifest_hash` parity across `V16 -> V17` activation when `note_tree_epoch >= 1`, including
//!   SQLite cold reopen.
//! - `STORAGE-004`: `ChainMeta` merge monotonicity (`max(finalized_height)`, preserving
//!   `pending_upgrade_votes_json`, unioning `signed_checkpoint_hashes`, `max` on
//!   `cert_reconcile_peer_cursors`) and monotonic guard in `MemoryStateProvider::update_chain_meta`
//!   + `SqliteStateProvider::update_chain_meta`.
//! - `DEFERRED-001`: V16→V17 `funded_from_custody` invariant (`!v17_entry => !funded_from_custody`)
//!   in `TxOverlay::schedule_deferred`, `DeferredExecution::validate()`, and `FORTSS02` streaming
//!   snapshot decoding.

use fort_crypto::{sha3_256, Address, EncryptedNote, KemAlg, ShieldedWallet, NATIVE_FORT_ASSET_ID};
use fort_state::{
    snapshot_stream::{decode_deferred_chunk, encode_deferred_chunk},
    ChainMeta, ContractCustodyState, MemoryStateProvider, SqliteStateProvider, StateProvider,
    StateSnapshot, StateWriteBatch, TxOverlay,
};
use std::collections::BTreeMap;
use std::sync::Arc;

fn make_note(seed: u8, val: u128) -> ([u8; 32], EncryptedNote) {
    let w = ShieldedWallet::from_master_seed_with_kem(&[seed; 32], KemAlg::MlKem1024).unwrap();
    let (note, enc) = EncryptedNote::seal(
        &w.payment_address(),
        val,
        NATIVE_FORT_ASSET_ID,
        &[seed],
    )
    .unwrap();
    (note.commitment(), enc)
}

#[test]
fn storage_002_v16_to_v17_archived_epoch_digest_parity_memory_sqlite_and_reopen() {
    let tmp = std::env::temp_dir().join(format!(
        "fort_storage002_v17_epoch_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp).unwrap();
    let db_path = tmp.join("state.sqlite");

    let mem = MemoryStateProvider::new();
    let sql = SqliteStateProvider::open(&db_path).unwrap();

    // 1. Seed identical V16 genesis notes in Epoch 0 and roll over to Epoch 1 (`note_tree_epoch == 1`).
    let (cm0, enc0) = make_note(0x11, 100_000);
    let (cm1, enc1) = make_note(0x22, 200_000);
    let mut b1 = StateWriteBatch::default();
    let mut meta1 = ChainMeta::default();
    meta1.height = 1;
    meta1.active_protocol_version = 16;
    b1.meta = Some(meta1);
    b1.new_notes.push((cm0, enc0.clone()));
    b1.new_notes.push((cm1, enc1.clone()));

    let r1_mem = mem.commit_batch(b1.clone()).unwrap();
    let r1_sql = sql.commit_batch(b1).unwrap();
    assert_eq!(r1_mem, r1_sql, "block 1 V16 roots must match");

    // Trigger note-tree epoch rollover on BOTH providers so Epoch 0 is archived (`note_tree_epoch == 1`)!
    let ep_mem = mem.rollover_note_tree_epoch().unwrap();
    let ep_sql = sql.rollover_note_tree_epoch().unwrap();
    assert_eq!(ep_mem, ep_sql);
    assert_eq!(mem.get_chain_meta().unwrap().note_tree_epoch, 1);
    assert_eq!(sql.get_chain_meta().unwrap().note_tree_epoch, 1);

    // Commit another note in Epoch 1 while still on V16.
    let (cm2, enc2) = make_note(0x33, 300_000);
    let mut b2 = StateWriteBatch::default();
    let mut meta2 = mem.get_chain_meta().unwrap();
    meta2.height = 2;
    meta2.active_protocol_version = 16;
    b2.meta = Some(meta2);
    b2.new_notes.push((cm2, enc2));
    assert_eq!(
        mem.commit_batch(b2.clone()).unwrap(),
        sql.commit_batch(b2).unwrap()
    );

    // 2. Cross `H_v17` activation (`active_protocol_version: 16 -> 17`) with an archived epoch!
    let mut b3 = StateWriteBatch::default();
    let mut meta3 = mem.get_chain_meta().unwrap();
    meta3.height = 3;
    meta3.active_protocol_version = 17;
    b3.meta = Some(meta3);

    let prev_mem = mem.preview_batch_roots(&b3).unwrap();
    let prev_sql = sql.preview_batch_roots(&b3).unwrap();
    assert_eq!(
        prev_mem, prev_sql,
        "STORAGE-002: preview_batch_roots at H_v17 MUST match bit-for-bit between Memory and SQLite"
    );

    let commit_mem = mem.commit_batch(b3.clone()).unwrap();
    let commit_sql = sql.commit_batch(b3).unwrap();
    assert_eq!(
        commit_mem, prev_mem,
        "STORAGE-002: Memory preview must match committed roots at H_v17"
    );
    assert_eq!(
        commit_sql, commit_mem,
        "STORAGE-002: SQLite committed roots at H_v17 MUST match Memory bit-for-bit"
    );
    assert_eq!(
        mem.compute_manifest_hash().unwrap(),
        sql.compute_manifest_hash().unwrap(),
        "STORAGE-002: manifest_hash at H_v17 must match between Memory and SQLite"
    );

    // 3. Reopen SQLite from disk -> roots and archived-epoch digests MUST persist identically!
    drop(sql);
    let reopened = SqliteStateProvider::open(&db_path).unwrap();
    assert_eq!(
        reopened.state_roots().unwrap(),
        commit_mem,
        "STORAGE-002: reopened SQLite state_roots after H_v17 must match Memory bit-for-bit"
    );
    assert_eq!(
        reopened.compute_manifest_hash().unwrap(),
        mem.compute_manifest_hash().unwrap(),
        "STORAGE-002: reopened SQLite manifest_hash must match Memory bit-for-bit"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn storage_004_chain_meta_merge_preserves_monotonic_fields_and_rejects_regression() {
    let tmp = std::env::temp_dir().join(format!(
        "fort_storage004_meta_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp).unwrap();
    let db_path = tmp.join("state.sqlite");

    let mem = MemoryStateProvider::new();
    let sql = SqliteStateProvider::open(&db_path).unwrap();

    // Seed rich local ChainMeta at height 10 with finalized_height=10, upgrade votes, checkpoint
    // hashes, and reconcile peer cursors.
    let mut initial = ChainMeta::default();
    initial.height = 10;
    initial.finalized_height = 10;
    initial.finalized_block_hash = [0xAA; 32];
    initial.pending_upgrade_votes_json = vec![r#"{"17":["fort1a"]}"#.to_string()];
    initial.signed_checkpoint_hashes.insert(10, [0xBB; 32]);
    initial
        .cert_reconcile_peer_cursors
        .insert("peer-1".to_string(), 10);
    mem.update_chain_meta(&mut |m| {
        *m = initial.clone();
        true
    })
    .unwrap();
    sql.update_chain_meta(&mut |m| {
        *m = initial.clone();
        true
    })
    .unwrap();

    // Direct `update_chain_meta` with regressed height or finalized_height MUST fail closed
    // without mutating state in BOTH MemoryStateProvider and SqliteStateProvider!
    assert!(mem
        .update_chain_meta(&mut |m| {
            m.height = 9;
            true
        })
        .is_err());
    assert!(sql
        .update_chain_meta(&mut |m| {
            m.height = 9;
            true
        })
        .is_err());
    assert_eq!(mem.get_chain_meta().unwrap().height, 10);

    assert!(mem
        .update_chain_meta(&mut |m| {
            m.finalized_height = 9;
            true
        })
        .is_err());
    assert!(sql
        .update_chain_meta(&mut |m| {
            m.finalized_height = 9;
            true
        })
        .is_err());
    assert_eq!(mem.get_chain_meta().unwrap().finalized_height, 10);

    // Now commit block 11 carrying a stale/partial `batch.meta` (e.g., finalized_height=8,
    // pending_upgrade_votes_json=[], peer-1 cursor=5, peer-2 cursor=11, checkpoint hash for 11).
    let mut stale_meta = ChainMeta::default();
    stale_meta.height = 11;
    stale_meta.finalized_height = 8;
    stale_meta.finalized_block_hash = [0x11; 32];
    stale_meta.pending_upgrade_votes_json = Vec::new();
    stale_meta.signed_checkpoint_hashes.insert(11, [0xCC; 32]);
    stale_meta
        .cert_reconcile_peer_cursors
        .insert("peer-1".to_string(), 5);
    stale_meta
        .cert_reconcile_peer_cursors
        .insert("peer-2".to_string(), 11);

    let mut batch = StateWriteBatch::default();
    batch.meta = Some(stale_meta);
    mem.commit_batch(batch.clone()).unwrap();
    sql.commit_batch(batch).unwrap();

    for (label, m) in [
        ("memory", mem.get_chain_meta().unwrap()),
        ("sqlite", sql.get_chain_meta().unwrap()),
    ] {
        assert_eq!(m.height, 11, "{label}: height must advance to 11");
        assert_eq!(
            m.finalized_height, 10,
            "{label}: STORAGE-004 must preserve monotonic max(finalized_height)"
        );
        assert_eq!(
            m.finalized_block_hash, [0xAA; 32],
            "{label}: STORAGE-004 must preserve finalized_block_hash matching preserved finalized_height"
        );
        assert_eq!(
            m.pending_upgrade_votes_json,
            vec![r#"{"17":["fort1a"]}"#.to_string()],
            "{label}: STORAGE-004 must preserve pending_upgrade_votes_json"
        );
        assert_eq!(
            m.signed_checkpoint_hashes.get(&10),
            Some(&[0xBB; 32]),
            "{label}: STORAGE-004 must union existing signed_checkpoint_hashes"
        );
        assert_eq!(
            m.signed_checkpoint_hashes.get(&11),
            Some(&[0xCC; 32]),
            "{label}: STORAGE-004 must include new signed_checkpoint_hashes"
        );
        assert_eq!(
            m.cert_reconcile_peer_cursors,
            BTreeMap::from([("peer-1".to_string(), 10), ("peer-2".to_string(), 11)]),
            "{label}: STORAGE-004 must take max() across cert_reconcile_peer_cursors"
        );
    }

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn deferred_001_v16_funded_from_custody_flag_and_fortss02_malleability_rejected() {
    let provider = Arc::new(MemoryStateProvider::new());
    let contract = Address([0x44; 32]);
    let mut seed = StateWriteBatch::default();
    seed.custody_updates.insert(
        contract,
        ContractCustodyState {
            custody_balance: 50_000_000_000_000,
            reserved_total: 0,
            active_bucket_count: 0,
        },
    );
    provider.commit_batch(seed).unwrap();

    // 1. Under V16 (`v17_deferred_hardening = false`), scheduling from contract custody MUST set
    //    `v17_entry = false` AND `funded_from_custody = false` so V16→V17 live & snapshot nodes agree!
    let mut ov_v16 = TxOverlay::new(contract, StateSnapshot::from_provider(provider.clone()))
        .with_deferred_context(4314, [0x11; 32], 10)
        .with_v17_deferred_hardening(false);
    let _id16 = ov_v16
        .schedule_deferred(
            1_700_000_010_000,
            1_700_000_000_000,
            None,
            0xAABBCCDD,
            vec![1, 2, 3],
            500_000,
            true, // from_contract_custody
        )
        .unwrap();
    let (wb16, _) = ov_v16.into_write_batch();
    assert_eq!(wb16.deferred_updates.len(), 1);
    let e16 = wb16
        .deferred_updates
        .values()
        .next()
        .unwrap()
        .as_ref()
        .unwrap();
    assert!(!e16.v17_entry);
    assert!(
        !e16.funded_from_custody,
        "DEFERRED-001: V16 entries must never set funded_from_custody=true"
    );
    assert!(e16.validate().is_ok());

    // 2. Under V17 (`v17_deferred_hardening = true`), scheduling from contract custody sets BOTH
    //    `v17_entry = true` AND `funded_from_custody = true` (which IS committed in entry:v2: hash!).
    let mut ov_v17 = TxOverlay::new(contract, StateSnapshot::from_provider(provider))
        .with_deferred_context(4314, [0x22; 32], 11)
        .with_v17_deferred_hardening(true);
    let _id17 = ov_v17
        .schedule_deferred(
            1_700_000_010_000,
            1_700_000_000_000,
            None,
            0xAABBCCDD,
            vec![1, 2, 3],
            500_000,
            true,
        )
        .unwrap();
    let (wb17, _) = ov_v17.into_write_batch();
    let e17 = wb17
        .deferred_updates
        .values()
        .next()
        .unwrap()
        .as_ref()
        .unwrap();
    assert!(e17.v17_entry && e17.funded_from_custody);
    assert!(e17.validate().is_ok());

    // 3. Malleated V16 entry (`v17_entry = false && funded_from_custody = true`) MUST fail BOTH
    //    `DeferredExecution::validate()` AND `FORTSS02` chunk decoding!
    let mut forged = e16.clone();
    forged.funded_from_custody = true;
    // Notice v1 entry_commitment doesn't hash `funded_from_custody`, which is why FORTSS02 decode
    // MUST enforce `validate()`!
    assert_eq!(forged.entry_commitment(), e16.entry_commitment());
    assert!(
        forged.validate().is_err(),
        "DEFERRED-001: validate() must reject !v17_entry && funded_from_custody"
    );
    let forged_chunk = encode_deferred_chunk(0, &[&forged]).unwrap();
    let dec_err = decode_deferred_chunk(&forged_chunk, 0, 1).unwrap_err();
    let dec_msg = format!("{dec_err:#}");
    assert!(
        dec_msg.contains("DEFERRED-001") || dec_msg.contains("funded_from_custody"),
        "DEFERRED-001: FORTSS02 decode must reject malleated !v17_entry && funded_from_custody, got: {dec_msg}"
    );
    let _ = sha3_256(b"ok");
}
