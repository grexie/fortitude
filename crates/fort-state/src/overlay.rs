use crate::provider::{StateProvider, StateWriteBatch};
use crate::trie::Account;
use anyhow::{bail, Result};
use fort_crypto::{Address, EncryptedNote};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// Read-only view of committed state + in-progress block overlay used by parallel transaction waves.
pub struct BlockOverlay {
    base: Arc<dyn StateProvider>,
    pending: StateWriteBatch,
    pending_nullifiers: BTreeSet<[u8; 32]>,
}

impl BlockOverlay {
    pub fn new(base: Arc<dyn StateProvider>) -> Self {
        Self {
            base,
            pending: StateWriteBatch::default(),
            pending_nullifiers: BTreeSet::new(),
        }
    }

    pub fn base(&self) -> &Arc<dyn StateProvider> {
        &self.base
    }

    pub fn get_account(&self, addr: &Address) -> Result<Account> {
        if let Some(a) = self.pending.accounts.get(addr) {
            return Ok(a.clone());
        }
        Ok(self.base.get_account(addr)?.unwrap_or_default())
    }

    pub fn get_storage(&self, contract: &Address, key: &[u8]) -> Result<Option<Vec<u8>>> {
        if let Some(entry) = self.pending.storage.get(&(*contract, key.to_vec())) {
            return Ok(entry.clone());
        }
        self.base.get_storage(contract, key)
    }

    pub fn get_code(&self, code_hash: &[u8; 32]) -> Result<Option<Vec<u8>>> {
        if let Some(bytes) = self.pending.code.get(code_hash) {
            return Ok(Some(bytes.clone()));
        }
        self.base.get_code(code_hash)
    }

    pub fn has_nullifier(&self, nf: &[u8; 32]) -> Result<bool> {
        if self.pending_nullifiers.contains(nf) {
            return Ok(true);
        }
        self.base.has_nullifier(nf)
    }

    pub fn is_known_note_root(&self, root: &[u8; 32]) -> Result<bool> {
        self.base.is_known_note_root(root)
    }

    pub fn get_sponsor_budget(
        &self,
        sponsor_id: &[u8; 32],
    ) -> Result<Option<crate::provider::SponsorBudget>> {
        if let Some(b) = self.pending.sponsor_updates.get(sponsor_id) {
            return Ok(Some(b.clone()));
        }
        self.base.get_sponsor_budget(sponsor_id)
    }

    pub fn get_sponsor_epoch(&self, sponsor_id: &[u8; 32]) -> Result<u64> {
        if let Some(&ep) = self.pending.sponsor_epoch_updates.get(sponsor_id) {
            return Ok(ep);
        }
        self.base.get_sponsor_epoch(sponsor_id)
    }

    pub fn has_sponsor_nonce(&self, sponsor_id: &[u8; 32], nonce: u64) -> Result<bool> {
        if self
            .pending
            .sponsor_nonces
            .iter()
            .any(|(id, n)| id == sponsor_id && *n == nonce)
        {
            return Ok(true);
        }
        self.base.has_sponsor_nonce(sponsor_id, nonce)
    }

    /// Creates an immutable zero-copy `Arc`-backed snapshot for concurrent parallel wave execution (`[P-03]`).
    pub fn snapshot(&self) -> StateSnapshot {
        StateSnapshot {
            base: self.base.clone(),
            overlay: Arc::new(SnapshotOverlay {
                accounts: self.pending.accounts.clone(),
                storage: self.pending.storage.clone(),
                code: self.pending.code.clone(),
                sponsors: self.pending.sponsor_updates.clone(),
                sponsor_epochs: self.pending.sponsor_epoch_updates.clone(),
            }),
        }
    }

    /// Applies an accepted transaction's write batch into this block overlay.
    pub fn apply_tx_batch(&mut self, batch: StateWriteBatch) {
        for nf in &batch.nullifiers {
            self.pending_nullifiers.insert(*nf);
        }
        self.pending.merge(batch);
    }

    /// Consumes this block overlay and commits all accumulated writes once to the underlying trie/DB.
    pub fn commit(self) -> Result<crate::provider::StateRoots> {
        self.base.commit_batch(self.pending)
    }

    /// Consumes this block overlay and returns the staged write batch without committing yet (`[P0-03]`).
    pub fn into_batch(self) -> StateWriteBatch {
        self.pending
    }
}

#[derive(Default)]
struct SnapshotOverlay {
    accounts: BTreeMap<Address, Account>,
    storage: BTreeMap<(Address, Vec<u8>), Option<Vec<u8>>>,
    code: BTreeMap<[u8; 32], Vec<u8>>,
    sponsors: BTreeMap<[u8; 32], crate::provider::SponsorBudget>,
    sponsor_epochs: BTreeMap<[u8; 32], u64>,
}

/// Immutable read snapshot shared safely (`Send + Sync`) via `Arc` across concurrent pooled
/// Wasmtime slots during a parallel execution wave (`O(1)` clone — `[P-03]`).
#[derive(Clone)]
pub struct StateSnapshot {
    base: Arc<dyn StateProvider>,
    overlay: Arc<SnapshotOverlay>,
}

impl StateSnapshot {
    pub fn from_provider(base: Arc<dyn StateProvider>) -> Self {
        Self {
            base,
            overlay: Arc::new(SnapshotOverlay::default()),
        }
    }

    pub fn get_storage(&self, contract: &Address, key: &[u8]) -> Result<Option<Vec<u8>>> {
        if let Some(entry) = self.overlay.storage.get(&(*contract, key.to_vec())) {
            return Ok(entry.clone());
        }
        self.base.get_storage(contract, key)
    }

    pub fn get_account(&self, addr: &Address) -> Result<Account> {
        if let Some(a) = self.overlay.accounts.get(addr) {
            return Ok(a.clone());
        }
        Ok(self.base.get_account(addr)?.unwrap_or_default())
    }

    pub fn get_code(&self, code_hash: &[u8; 32]) -> Result<Option<Vec<u8>>> {
        if let Some(bytes) = self.overlay.code.get(code_hash) {
            return Ok(Some(bytes.clone()));
        }
        self.base.get_code(code_hash)
    }

    pub fn get_sponsor_budget(
        &self,
        sponsor_id: &[u8; 32],
    ) -> Result<Option<crate::provider::SponsorBudget>> {
        if let Some(b) = self.overlay.sponsors.get(sponsor_id) {
            return Ok(Some(b.clone()));
        }
        self.base.get_sponsor_budget(sponsor_id)
    }

    pub fn get_sponsor_epoch(&self, sponsor_id: &[u8; 32]) -> Result<u64> {
        if let Some(&ep) = self.overlay.sponsor_epochs.get(sponsor_id) {
            return Ok(ep);
        }
        self.base.get_sponsor_epoch(sponsor_id)
    }
}

/// Storage access policy enforced by `TxOverlay` during parallel wave execution (`[C-03]`).
#[derive(Debug, Clone)]
pub enum AccessScope {
    /// Transaction locked `ContractWhole(contract)` (serialized safely against other calls on this contract).
    Unrestricted,
    /// Transaction declared explicit `read_set` / `write_set` / `delegate_targets` for parallel
    /// key-level concurrency; any read outside `reads ∪ writes`, any write/delete outside `writes`,
    /// or any cross-contract `delegate-call` outside `delegate_targets` traps & reverts!
    Restricted {
        reads: BTreeSet<Vec<u8>>,
        writes: BTreeSet<Vec<u8>>,
        delegate_targets: BTreeSet<Address>,
    },
}

/// Per-transaction transactional KV & shielded-output overlay with atomic revert-on-trap semantics,
/// strict `AccessScope` enforcement (`[C-03]`), and contract payout value conservation (`[C-02]`).
///
/// If a contract call traps or hits `OutOfFuel`, the host simply drops this `TxOverlay` —
/// zero storage writes and zero emitted shielded notes touch the block state!
pub struct TxOverlay {
    contract: Address,
    snapshot: StateSnapshot,
    access_scope: AccessScope,
    payout_budget: u128,
    emitted_value_total: u128,
    emit_seq: u32,
    writes: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    emitted_notes: Vec<([u8; 32], EncryptedNote)>,
}

/// Rollback checkpoint for nested `FIP-1967` `delegate-call` frames inside a single transaction.
#[derive(Clone)]
pub struct TxOverlayCheckpoint {
    emitted_value_total: u128,
    emit_seq: u32,
    writes: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    emitted_notes_len: usize,
}

impl TxOverlay {
    pub fn new(contract: Address, snapshot: StateSnapshot) -> Self {
        Self::new_scoped(contract, snapshot, AccessScope::Unrestricted, 0)
    }

    pub fn new_scoped(
        contract: Address,
        snapshot: StateSnapshot,
        access_scope: AccessScope,
        payout_budget: u128,
    ) -> Self {
        Self {
            contract,
            snapshot,
            access_scope,
            payout_budget,
            emitted_value_total: 0,
            emit_seq: 0,
            writes: BTreeMap::new(),
            emitted_notes: Vec::new(),
        }
    }

    /// Captures a deterministic savepoint before entering a nested `FIP-1967` `delegate-call`.
    pub fn checkpoint(&self) -> TxOverlayCheckpoint {
        TxOverlayCheckpoint {
            emitted_value_total: self.emitted_value_total,
            emit_seq: self.emit_seq,
            writes: self.writes.clone(),
            emitted_notes_len: self.emitted_notes.len(),
        }
    }

    /// Atomically restores all storage writes and emitted shielded notes to a prior savepoint
    /// if a nested `FIP-1967` `delegate-call` reverts or traps.
    pub fn rollback(&mut self, cp: TxOverlayCheckpoint) {
        self.emitted_value_total = cp.emitted_value_total;
        self.emit_seq = cp.emit_seq;
        self.writes = cp.writes;
        self.emitted_notes.truncate(cp.emitted_notes_len);
    }

    /// Exposes the read-only `StateSnapshot` so host `delegate-call` can resolve `impl_addr` code.
    pub fn snapshot(&self) -> &StateSnapshot {
        &self.snapshot
    }

    pub fn next_emit_seq(&mut self) -> u32 {
        let s = self.emit_seq;
        self.emit_seq = self.emit_seq.saturating_add(1);
        s
    }

    pub fn peek_emit_seq(&self) -> u32 {
        self.emit_seq
    }

    pub fn advance_emit_seq(&mut self) {
        self.emit_seq = self.emit_seq.saturating_add(1);
    }

    pub fn access_scope(&self) -> &AccessScope {
        &self.access_scope
    }

    pub fn payout_budget_remaining(&self) -> u128 {
        self.payout_budget.saturating_sub(self.emitted_value_total)
    }

    pub fn can_emit_value(&self, value: u128) -> bool {
        self.emitted_value_total
            .checked_add(value)
            .is_some_and(|total| total <= self.payout_budget)
    }

    pub fn contract(&self) -> Address {
        self.contract
    }

    pub fn emitted_value_total(&self) -> u128 {
        self.emitted_value_total
    }

    fn check_read_allowed(&self, key: &[u8]) -> Result<()> {
        if let AccessScope::Restricted { reads, writes, .. } = &self.access_scope {
            if !reads.contains(key) && !writes.contains(key) {
                bail!(
                    "undeclared storage read on key 0x{} outside transaction read_set/write_set",
                    hex::encode(key)
                );
            }
        }
        Ok(())
    }

    /// Check even a no-op SSTORE against the scheduler's declared footprint.
    pub fn check_write_allowed(&self, key: &[u8]) -> Result<()> {
        if let AccessScope::Restricted { writes, .. } = &self.access_scope {
            if !writes.contains(key) {
                bail!(
                    "undeclared storage write on key 0x{} outside transaction write_set",
                    hex::encode(key)
                );
            }
        }
        Ok(())
    }

    pub fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.check_read_allowed(key)?;
        if let Some(v) = self.writes.get(key) {
            return Ok(v.clone());
        }
        self.snapshot.get_storage(&self.contract, key)
    }

    /// A slot restored to its pre-call value no longer needs a persistent write.
    pub fn discard_write(&mut self, key: &[u8]) -> Result<()> {
        self.check_write_allowed(key)?;
        self.writes.remove(key);
        Ok(())
    }

    pub fn set(&mut self, key: Vec<u8>, value: Vec<u8>) -> Result<()> {
        self.check_write_allowed(&key)?;
        self.writes.insert(key, Some(value));
        Ok(())
    }

    pub fn delete(&mut self, key: Vec<u8>) -> Result<()> {
        self.check_write_allowed(&key)?;
        self.writes.insert(key, None);
        Ok(())
    }

    /// Emits a balance-checked shielded output note backed by `payout_budget` (`[C-02]`).
    pub fn emit_shielded_output(
        &mut self,
        value: u128,
        commitment: [u8; 32],
        encrypted_note: EncryptedNote,
    ) -> Result<()> {
        let next_total = self
            .emitted_value_total
            .checked_add(value)
            .ok_or_else(|| anyhow::anyhow!("shielded payout value overflow"))?;
        if next_total > self.payout_budget {
            bail!(
                "insufficient contract balance for shielded payout: requested {next_total}, budget {}",
                self.payout_budget
            );
        }
        self.emitted_value_total = next_total;
        self.emitted_notes.push((commitment, encrypted_note));
        Ok(())
    }

    /// Converts all buffered writes & emitted shielded notes into a `StateWriteBatch` on success,
    /// returning `(batch, total_shielded_value_emitted)`.
    pub fn into_write_batch(self) -> (StateWriteBatch, u128) {
        let mut batch = StateWriteBatch::default();
        for (k, v) in self.writes {
            batch.storage.insert((self.contract, k), v);
        }
        batch.new_notes = self.emitted_notes;
        (batch, self.emitted_value_total)
    }
}
