//! Transactional Merkleized state (`solid:chain-state`), depth-20 KoalaBear Poseidon2-16 shielded note commitment tree,
//! nullifier set, and pluggable `StateProvider` backends (`MemoryStateProvider`, `SqliteStateProvider`).

pub mod custody;
pub mod deferred;
pub mod overlay;
pub mod provider;
pub mod snapshot_stream;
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
    ML_KEM_1024_CT_BYTES, ML_KEM_768_CT_BYTES, SEALED_KEM_HEADER_CT_BYTES,
};
pub use deferred::{
    block_timestamp_to_due_slot, compute_deferred_commitment,
    compute_deferred_commitment_from_trie, deferred_leaf_key, deferred_prepaid_fort_for_gas,
    deferred_scheduling_surcharge_fuel, derive_defer_id, fold_deferred_into_state_root,
    timestamp_to_target_slot, validate_deferred_snapshot_invariants,
    validate_deferred_snapshot_invariants_arc, DeferredEventLog, DeferredExecution,
    DeferredExecutionReceipt, ScheduleDeferredError, DEFAULT_DEFERRED_GAS_LIMIT,
    DEFERRED_FEE_PER_FUEL, DEFERRED_HORIZON_FUEL_PER_HOUR,
    DEFERRED_OCCUPANCY_CONGESTION_START_PCT, DEFERRED_OCCUPANCY_FUEL_QUAD_UNIT,
    DEFERRED_SCHEDULE_OVERHEAD_FUEL, DEFERRED_SLOT_INTERVAL_MS, FUEL_DEFERRED_CANCEL,
    FUEL_DEFERRED_ENTER_OPCODE, FUEL_DEFERRED_IN_CONTEXT, FUEL_DEFERRED_IS_PENDING,
    MAX_DEFERRED_GAS_LIMIT, MAX_DEFERRED_GAS_PER_BLOCK,
    MAX_DEFERRED_GAS_PER_SLOT, MAX_DEFERRED_HORIZON_SLOTS, MAX_DEFERRED_INLINE_DEPTH,
    MAX_DEFERRED_OVERFLOW_SLOTS, MAX_DEFERRED_PARAMS_BYTES, MAX_DEFERRED_PER_BLOCK,
    MAX_DEFERRED_PER_SLOT, MAX_PENDING_DEFERRED_PER_CONTRACT, MAX_TOTAL_PENDING_DEFERRED,
    MIN_DEFERRED_GAS_LIMIT,
};
pub use overlay::{
    find_fatal_storage_io_error, AccessScope, BlockOverlay, FatalStorageIoError,
    FrameCustodySavepoint, StateSnapshot, TxOverlay, TxOverlayCommit,
};
pub use provider::{
    compute_sponsor_commitment, credit_custody_reclaim_in_batch,
    credit_deferred_unused_custody_in_batch,
    extract_header_json_from_block_storage, extract_parent_hash_from_block_storage,
    fold_chain_meta_into_state_root, fold_sponsor_into_state_root,
    ArchivedEpochSnapshot, BftLockState, ChainMeta, ChainMetaExt, ChainedStateOverlay,
    DeferredOverlayStats, FeeSponsorBudget, FullStateSnapshot, HistoricalStateView,
    MemoryStateProvider, PendingEvidenceRecord, PersistedCommitteeSeat, PersistedCommitteeSnapshot,
    SponsorBudget, SponsorBudgetMeta, SqliteStateProvider, StateFuelSchedule, StateProvider,
    StateRoots, StateWriteBatch, SupplyState, SupplyStateExt, DEFAULT_NOTE_TREE_EPOCH_CAPACITY,
    MAX_RETAINED_NOTE_ROOTS, STATE_ROOT_V2_PROTOCOL_VERSION,
};
pub use snapshot_stream::{
    decode_base_shell_chunk, encode_base_shell_chunk, verify_manifest_quorum_weighted,
    HistoricalEpochDescriptor, ManifestAttestation, SnapshotChunkDescriptor, SnapshotChunkKind,
    StreamingSnapshotManifest, VerifiedSnapshotChunkCache, WeightedCommitteeMember,
    DEFAULT_STREAM_NOTES_PER_CHUNK, DEFAULT_STREAM_NULLIFIERS_PER_CHUNK, FORTSS02_STREAM_MAGIC,
    FORTSS02_STREAM_VERSION, MAX_STREAM_CHUNK_BYTES, MAX_STREAM_MANIFEST_BYTES,
    STREAM_MANIFEST_ATTEST_DOMAIN,
};
pub use treasury::{
    advisory_pool_address_for_chain, bug_bounty_impl_address_for_chain,
    bug_bounty_proxy_address_for_chain, dao_implementation_address_for_chain,
    dao_treasury_address_for_chain, default_advisory_pool_admin_tag_for_chain,
    default_bounty_backend_pubkey_for_chain, default_bug_bounty_op_tag_for_chain,
    default_investor_pool_admin_tag_for_chain, default_liquidity_pool_admin_tag_for_chain,
    default_recovery_set_for_chain, default_registry_op_tag_for_chain,
    default_vesting_genesis_ms_for_chain, encode_fip103_reclaim_return,
    encode_fip103_sponsor_fund_payload, encode_fip103_sponsor_fund_payload_v2,
    encode_fip103_sponsor_fund_payload_with_pop, encode_fip103_sponsor_reclaim_payload,
    ensure_genesis_liquid_mint_allowed, fip103_sponsor_registry_address,
    grexie_authority_registry_address_for_chain,
    grexie_authority_registry_impl_address_for_chain, grexie_pool_cliff_ms_for_chain,
    investor_pool_address_for_chain, is_fip103_sponsor_registry, is_fip116_grants_dao_address,
    is_fip120_bug_bounty_address, is_grexie_authority_registry_address,
    liquidity_pool_address_for_chain, parse_fip103_sponsor_fund_payload,
    parse_fip103_sponsor_fund_payload_v2, parse_fip103_sponsor_reclaim_payload,
    vesting_genesis_dao_v2_v18, vesting_genesis_dao_v2_with_bootstrap_sponsor,
    vesting_genesis_dao_v2_with_bootstrap_sponsor_v18, Fip120HostSplit, ParsedSponsorFundPayload,
    ParsedSponsorFundPayloadV2, ParsedSponsorReclaimPayload, FIP103_SPONSOR_FUND_MAGIC,
    FIP103_SPONSOR_FUND_PAYLOAD_LEN, FIP103_SPONSOR_FUND_V2_PAYLOAD_LEN,
    FIP103_SPONSOR_RECLAIM_MAGIC, FIP103_SPONSOR_RECLAIM_PAYLOAD_LEN,
};
pub use trie::{
    compute_accounts_root, compute_hash_set_root, compute_kv_merkle_root,
    compute_unified_state_root, compute_unified_state_root_v2, smt_key_hash, smt_value_hash,
    verify_smt_proof_hashed, verify_smt_proof_kv, Account, NoteCommitmentTree, ShieldedNoteRecord,
    SparseMerkleTrie, NOTE_TREE_DEPTH,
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
