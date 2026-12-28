//! Transactional Merkleized state (`solid:chain-state`), depth-20 KoalaBear Poseidon2-16 shielded note commitment tree,
//! nullifier set, and pluggable `StateProvider` backends (`MemoryStateProvider`, `SqliteStateProvider`).

pub mod custody;
pub mod overlay;
pub mod provider;
pub mod treasury;
pub mod vesting;
pub mod trie;

pub use custody::{
    bucket_state_key, compute_custody_commitment, compute_custody_notes_commitment,
    custody_note_state_key, custody_state_key, fold_custody_into_state_root,
    fold_custody_notes_into_state_root, is_fip101_vesting_contract, pending_creator_init_key,
    validate_custody_snapshot_invariants, BucketState, ContractCustodyState, CustodyNoteRecord,
    RebalanceOp, ReservedBucket, FUEL_CUSTODY_MUTATE, FUEL_CUSTODY_NOTE_ACCEPT,
    FUEL_CUSTODY_NOTE_READ, FUEL_CUSTODY_PUSH_PAYOUT, FUEL_CUSTODY_READ,
    FUEL_CUSTODY_REBALANCE_BASE, FUEL_CUSTODY_REBALANCE_PER_OP, FUEL_CUSTODY_RESERVE_NEW,
    FUEL_CUSTODY_RESIZE_RECYCLE, FUEL_CUSTODY_SEALED_PAYOUT, FUEL_CUSTODY_TRANSFORM_BASE,
    FUEL_CUSTODY_TRANSFORM_PER_KIB, MAX_BUCKETS_PER_CONTRACT, MAX_CUSTODY_PROOF_BYTES,
    MAX_EXTENSION_WINDOW, MAX_REBALANCE_OPS, MAX_SEALED_AEAD_BYTES, MIN_BUCKET_AMOUNT,
    ML_KEM_768_CT_BYTES,
};
pub use overlay::{
    AccessScope, BlockOverlay, FrameCustodySavepoint, StateSnapshot, TxOverlay, TxOverlayCommit,
};
pub use provider::{
    ArchivedEpochSnapshot, BftLockState, ChainMeta, ChainedStateOverlay, FullStateSnapshot,
    HistoricalStateView, MemoryStateProvider, SponsorBudget, SqliteStateProvider,
    StateFuelSchedule, StateProvider, StateRoots, StateWriteBatch, SupplyState,
    DEFAULT_NOTE_TREE_EPOCH_CAPACITY, MAX_RETAINED_NOTE_ROOTS,
};
pub use treasury::{
    encode_fip103_sponsor_fund_payload, fip103_sponsor_registry_address,
    is_fip103_sponsor_registry, parse_fip103_sponsor_fund_payload, ParsedSponsorFundPayload,
    FIP103_SPONSOR_FUND_MAGIC, FIP103_SPONSOR_FUND_PAYLOAD_LEN,
};
pub use trie::{
    compute_accounts_root, compute_hash_set_root, compute_kv_merkle_root,
    compute_unified_state_root, smt_key_hash, smt_value_hash, Account, NoteCommitmentTree,
    ShieldedNoteRecord, SparseMerkleTrie, NOTE_TREE_DEPTH,
};

#[cfg(test)]
mod tests {
    use super::*;
    use fort_crypto::{Address, EncryptedNote, ShieldedWallet, NATIVE_FORT_ASSET_ID};
    use std::sync::Arc;

    #[test]
    fn note_tree_merkle_paths_match_root_and_sqlite_persists() {
        let alice = ShieldedWallet::generate().unwrap();
        let (note0, enc0) =
            EncryptedNote::seal(&alice.payment_address(), 100, NATIVE_FORT_ASSET_ID, b"n0")
                .unwrap();
        let (note1, enc1) =
            EncryptedNote::seal(&alice.payment_address(), 250, NATIVE_FORT_ASSET_ID, b"n1")
                .unwrap();

        let tmp = std::env::temp_dir().join(format!(
            "fort-state-test-{}.sqlite",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));

        let roots1 = {
            let db = SqliteStateProvider::open(&tmp).unwrap();
            let mut batch = StateWriteBatch::default();
            batch.new_notes.push((note0.commitment(), enc0.clone()));
            batch.new_notes.push((note1.commitment(), enc1.clone()));
            batch
                .storage
                .insert((Address([7u8; 32]), b"counter".to_vec()), Some(vec![1, 0, 0, 0]));
            let roots = db.commit_batch(batch).unwrap();

            let path0 = db.note_merkle_path(0).unwrap().unwrap();
            let path1 = db.note_merkle_path(1).unwrap().unwrap();
            assert_eq!(path0.compute_root(&note0.commitment()), roots.note_root);
            assert_eq!(path1.compute_root(&note1.commitment()), roots.note_root);
            roots
        };

        // Reopen from disk and confirm bit-for-bit identical state_root!
        let db2 = SqliteStateProvider::open(&tmp).unwrap();
        assert_eq!(db2.state_roots().unwrap(), roots1);
        assert_eq!(
            db2.get_storage(&Address([7u8; 32]), b"counter").unwrap(),
            Some(vec![1, 0, 0, 0])
        );
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn tx_overlay_reverts_cleanly_when_dropped() {
        let provider = Arc::new(MemoryStateProvider::new());
        let contract = Address([9u8; 32]);
        let mut block = BlockOverlay::new(provider.clone());
        let snap = block.snapshot();

        // Simulate a trapping tx that writes storage, then drops its TxOverlay.
        {
            let mut tx = TxOverlay::new(contract, snap.clone());
            tx.set(b"k".to_vec(), b"dirty".to_vec()).unwrap();
            assert_eq!(tx.get(b"k").unwrap(), Some(b"dirty".to_vec()));
            // Dropped without applying!
        }

        // Block state remains untouched.
        assert_eq!(block.get_storage(&contract, b"k").unwrap(), None);

        // Now commit a valid tx.
        let mut tx_ok = TxOverlay::new(contract, snap);
        tx_ok.set(b"k".to_vec(), b"clean".to_vec()).unwrap();
        let (batch, emitted) = tx_ok.into_write_batch();
        assert_eq!(emitted, 0);
        block.apply_tx_batch(batch);
        let _roots = block.commit().unwrap();
        assert_eq!(
            provider.get_storage(&contract, b"k").unwrap(),
            Some(b"clean".to_vec())
        );
    }
}
