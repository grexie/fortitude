use crate::provider::{StateProvider, StateWriteBatch};
use crate::trie::Account;
use anyhow::Result;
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

    /// Creates an immutable snapshot clone for concurrent parallel wave execution.
    pub fn snapshot(&self) -> StateSnapshot {
        StateSnapshot {
            base: self.base.clone(),
            accounts: self.pending.accounts.clone(),
            storage: self.pending.storage.clone(),
            code: self.pending.code.clone(),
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
}

/// Immutable read snapshot shared safely (`Send + Sync`) across concurrent pooled Wasmtime slots
/// during a parallel execution wave.
#[derive(Clone)]
pub struct StateSnapshot {
    base: Arc<dyn StateProvider>,
    accounts: BTreeMap<Address, Account>,
    storage: BTreeMap<(Address, Vec<u8>), Option<Vec<u8>>>,
    code: BTreeMap<[u8; 32], Vec<u8>>,
}

impl StateSnapshot {
    pub fn from_provider(base: Arc<dyn StateProvider>) -> Self {
        Self {
            base,
            accounts: BTreeMap::new(),
            storage: BTreeMap::new(),
            code: BTreeMap::new(),
        }
    }

    pub fn get_storage(&self, contract: &Address, key: &[u8]) -> Result<Option<Vec<u8>>> {
        if let Some(entry) = self.storage.get(&(*contract, key.to_vec())) {
            return Ok(entry.clone());
        }
        self.base.get_storage(contract, key)
    }

    pub fn get_account(&self, addr: &Address) -> Result<Account> {
        if let Some(a) = self.accounts.get(addr) {
            return Ok(a.clone());
        }
        Ok(self.base.get_account(addr)?.unwrap_or_default())
    }

    pub fn get_code(&self, code_hash: &[u8; 32]) -> Result<Option<Vec<u8>>> {
        if let Some(bytes) = self.code.get(code_hash) {
            return Ok(Some(bytes.clone()));
        }
        self.base.get_code(code_hash)
    }
}

/// Per-transaction transactional KV & shielded-output overlay with atomic revert-on-trap semantics.
///
/// If a contract call traps or hits `OutOfFuel`, the host simply drops this `TxOverlay` —
/// zero storage writes and zero emitted shielded notes touch the block state!
pub struct TxOverlay {
    contract: Address,
    snapshot: StateSnapshot,
    writes: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    emitted_notes: Vec<([u8; 32], EncryptedNote)>,
}

impl TxOverlay {
    pub fn new(contract: Address, snapshot: StateSnapshot) -> Self {
        Self {
            contract,
            snapshot,
            writes: BTreeMap::new(),
            emitted_notes: Vec::new(),
        }
    }

    pub fn contract(&self) -> Address {
        self.contract
    }

    pub fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        if let Some(v) = self.writes.get(key) {
            return Ok(v.clone());
        }
        self.snapshot.get_storage(&self.contract, key)
    }

    pub fn set(&mut self, key: Vec<u8>, value: Vec<u8>) {
        self.writes.insert(key, Some(value));
    }

    pub fn delete(&mut self, key: Vec<u8>) {
        self.writes.insert(key, None);
    }

    pub fn emit_shielded_output(&mut self, commitment: [u8; 32], encrypted_note: EncryptedNote) {
        self.emitted_notes.push((commitment, encrypted_note));
    }

    /// Converts all buffered writes & emitted shielded notes into a `StateWriteBatch` on success.
    pub fn into_write_batch(self) -> StateWriteBatch {
        let mut batch = StateWriteBatch::default();
        for (k, v) in self.writes {
            batch.storage.insert((self.contract, k), v);
        }
        batch.new_notes = self.emitted_notes;
        batch
    }
}
