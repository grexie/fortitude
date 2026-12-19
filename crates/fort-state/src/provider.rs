use crate::trie::{
    compute_unified_state_root, smt_key_hash, smt_value_hash, Account, NoteCommitmentTree,
    ShieldedNoteRecord, SparseMerkleTrie,
};
use anyhow::{Context, Result};
use fort_crypto::{Address, EncryptedNote, NoteMerklePath};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};

/// Rolling retention window for historical `note_root` anchors (`[L-03]` bounded state memory).
pub const MAX_RETAINED_NOTE_ROOTS: usize = 1024;

/// Calibrated deterministic fuel costs for `solid:chain-state` KV operations.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateFuelSchedule {
    pub read_base: u64,
    pub read_per_byte: u64,
    pub write_base: u64,
    pub write_per_byte: u64,
    pub delete_base: u64,
    pub emit_note_cost: u64,
}

impl Default for StateFuelSchedule {
    fn default() -> Self {
        Self {
            read_base: 200,
            read_per_byte: 2,
            write_base: 800,
            write_per_byte: 10,
            delete_base: 300,
            emit_note_cost: 2_500,
        }
    }
}

impl StateFuelSchedule {
    pub fn read_cost(&self, key_len: usize, val_len: usize) -> u64 {
        self.read_base
            .saturating_add((key_len as u64 + val_len as u64).saturating_mul(self.read_per_byte))
    }

    pub fn write_cost(&self, key_len: usize, val_len: usize) -> u64 {
        self.write_base
            .saturating_add((key_len as u64 + val_len as u64).saturating_mul(self.write_per_byte))
    }
}

/// Complete committed snapshot of state roots returned after committing a block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct StateRoots {
    pub state_root: [u8; 32],
    pub accounts_root: [u8; 32],
    pub note_root: [u8; 32],
    pub nullifier_root: [u8; 32],
}

/// Complete portable state snapshot exchanged during consensus quorum bootstrap (`[U-03]`)
/// so new low-RAM nodes sync current state directly without replaying historical blocks.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FullStateSnapshot {
    pub accounts: Vec<(Address, Account)>,
    pub storage: Vec<(Address, Vec<u8>, Vec<u8>)>,
    pub code: Vec<([u8; 32], Vec<u8>)>,
    pub nullifiers: Vec<[u8; 32]>,
    pub notes: Vec<ShieldedNoteRecord>,
    pub known_note_roots: Vec<[u8; 32]>,
}

/// Atomic changeset produced by a single transaction or block.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StateWriteBatch {
    pub accounts: BTreeMap<Address, Account>,
    /// `Some(bytes)` = insert/update; `None` = delete.
    pub storage: BTreeMap<(Address, Vec<u8>), Option<Vec<u8>>>,
    /// Newly deployed contract portable component bytes keyed by `code_hash`.
    pub code: BTreeMap<[u8; 32], Vec<u8>>,
    /// Newly spent shielded note nullifiers.
    pub nullifiers: Vec<[u8; 32]>,
    /// Newly created shielded notes `(commitment, encrypted_note)`.
    pub new_notes: Vec<([u8; 32], EncryptedNote)>,
}

impl StateWriteBatch {
    pub fn merge(&mut self, other: StateWriteBatch) {
        for (addr, acct) in other.accounts {
            self.accounts.insert(addr, acct);
        }
        for (k, v) in other.storage {
            self.storage.insert(k, v);
        }
        for (h, bytes) in other.code {
            self.code.insert(h, bytes);
        }
        self.nullifiers.extend(other.nullifiers);
        self.new_notes.extend(other.new_notes);
    }
}

/// Pluggable storage backend trait (following the same provider abstraction pattern as `solid-db`).
pub trait StateProvider: Send + Sync {
    fn get_account(&self, addr: &Address) -> Result<Option<Account>>;
    fn get_storage(&self, contract: &Address, key: &[u8]) -> Result<Option<Vec<u8>>>;
    fn get_code(&self, code_hash: &[u8; 32]) -> Result<Option<Vec<u8>>>;
    fn has_nullifier(&self, nullifier: &[u8; 32]) -> Result<bool>;
    fn is_known_note_root(&self, root: &[u8; 32]) -> Result<bool>;
    fn note_merkle_path(&self, leaf_index: u64) -> Result<Option<NoteMerklePath>>;
    fn list_notes(&self, from_index: u64, limit: usize) -> Result<Vec<ShieldedNoteRecord>>;
    fn state_roots(&self) -> Result<StateRoots>;
    fn commit_batch(&self, batch: StateWriteBatch) -> Result<StateRoots>;
    /// Exports complete live state for quorum checkpoint sync (zero historical blocks needed).
    fn export_snapshot(&self) -> Result<FullStateSnapshot>;
    /// Hydrates live state from `snapshot` and cryptographically verifies all 4 Merkle roots
    /// match `expected_roots` before committing (`[U-03]` — rejects any tampered peer!).
    fn import_snapshot_verified(
        &self,
        snapshot: FullStateSnapshot,
        expected_roots: StateRoots,
    ) -> Result<StateRoots>;
}

#[derive(Default)]
struct MemoryStateInner {
    accounts: BTreeMap<Address, Account>,
    /// Storage partitioned per contract for `O(log K)` lookups & incremental trie updates (`[P-01]`).
    storage: BTreeMap<Address, BTreeMap<Vec<u8>, Vec<u8>>>,
    /// Incremental per-contract storage SMTs (`[P-01]`).
    storage_tries: BTreeMap<Address, SparseMerkleTrie>,
    /// Incremental global accounts SMT (`[P-01]`).
    accounts_trie: SparseMerkleTrie,
    code: BTreeMap<[u8; 32], Vec<u8>>,
    nullifiers: BTreeSet<[u8; 32]>,
    /// Incremental spent nullifiers SMT (`[P-01]`).
    nullifier_trie: SparseMerkleTrie,
    note_tree: NoteCommitmentTree,
    notes: Vec<ShieldedNoteRecord>,
    known_note_roots: BTreeSet<[u8; 32]>,
    note_root_history: VecDeque<[u8; 32]>,
    roots: StateRoots,
}

impl MemoryStateInner {
    fn record_note_root(&mut self, root: [u8; 32]) {
        if self.known_note_roots.insert(root) {
            self.note_root_history.push_back(root);
            while self.note_root_history.len() > MAX_RETAINED_NOTE_ROOTS {
                if let Some(evicted) = self.note_root_history.pop_front() {
                    self.known_note_roots.remove(&evicted);
                }
            }
        }
    }

    /// Incrementally commits a batch updating ONLY dirty storage keys, accounts, and nullifiers
    /// in `O(K * log N)` time instead of full-state `O(N log N)` re-hashing (`[P-01]`).
    /// Returns `(roots, start_leaf_index, updated_accounts)`.
    fn apply_batch_incremental(
        &mut self,
        batch: &StateWriteBatch,
    ) -> (StateRoots, u64, Vec<(Address, Account)>) {
        let mut dirty_accounts: BTreeSet<Address> = BTreeSet::new();

        for (addr, acct) in &batch.accounts {
            let prev_storage_root = self
                .storage_tries
                .get(addr)
                .map(|t| t.root())
                .unwrap_or([0u8; 32]);
            let mut updated = acct.clone();
            updated.storage_root = prev_storage_root;
            self.accounts.insert(*addr, updated);
            dirty_accounts.insert(*addr);
        }

        for ((contract, key), val) in &batch.storage {
            let contract_kv = self.storage.entry(*contract).or_default();
            let contract_trie = self.storage_tries.entry(*contract).or_default();
            match val {
                Some(bytes) => {
                    contract_kv.insert(key.clone(), bytes.clone());
                    contract_trie.insert_kv(key, bytes);
                }
                None => {
                    contract_kv.remove(key);
                    contract_trie.remove_kv(key);
                }
            }
            dirty_accounts.insert(*contract);
        }

        for (h, bytes) in &batch.code {
            self.code.insert(*h, bytes.clone());
        }

        let present_val = smt_value_hash(&[1u8]);
        for nf in &batch.nullifiers {
            if self.nullifiers.insert(*nf) {
                self.nullifier_trie.insert_hashed(*nf, present_val);
            }
        }

        let start_leaf_index = self.note_tree.len() as u64;
        for (cm, enc) in &batch.new_notes {
            let leaf_index = self.note_tree.append(*cm);
            self.notes.push(ShieldedNoteRecord {
                leaf_index,
                commitment: *cm,
                encrypted_note: enc.clone(),
            });
        }

        // Update ONLY dirty accounts in `accounts_trie` (`O(|dirty| * log N)`).
        let mut updated_accounts = Vec::with_capacity(dirty_accounts.len());
        for addr in dirty_accounts {
            let sroot = self
                .storage_tries
                .get(&addr)
                .map(|t| t.root())
                .unwrap_or([0u8; 32]);
            let acct = self.accounts.entry(addr).or_default();
            acct.storage_root = sroot;
            let commitment = acct.commitment();
            updated_accounts.push((addr, acct.clone()));
            self.accounts_trie
                .insert_hashed(smt_key_hash(addr.as_bytes()), commitment);
        }

        let accounts_root = self.accounts_trie.root();
        let note_root = self.note_tree.root();
        self.record_note_root(note_root);
        let nullifier_root = self.nullifier_trie.root();
        let state_root = compute_unified_state_root(&accounts_root, &note_root, &nullifier_root);

        self.roots = StateRoots {
            state_root,
            accounts_root,
            note_root,
            nullifier_root,
        };
        (self.roots, start_leaf_index, updated_accounts)
    }
}

/// Fast in-memory `StateProvider` with `O(K log N)` incremental Sparse Merkle Tries (`[P-01]`).
#[derive(Clone)]
pub struct MemoryStateProvider {
    inner: Arc<RwLock<MemoryStateInner>>,
}

impl Default for MemoryStateProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryStateProvider {
    pub fn new() -> Self {
        let mut inner = MemoryStateInner::default();
        let note_root = inner.note_tree.root();
        inner.record_note_root(note_root);
        inner.roots = StateRoots {
            state_root: compute_unified_state_root(&[0u8; 32], &note_root, &[0u8; 32]),
            accounts_root: [0u8; 32],
            note_root,
            nullifier_root: [0u8; 32],
        };
        Self {
            inner: Arc::new(RwLock::new(inner)),
        }
    }
}

impl StateProvider for MemoryStateProvider {
    fn get_account(&self, addr: &Address) -> Result<Option<Account>> {
        Ok(self.inner.read().unwrap().accounts.get(addr).cloned())
    }

    fn get_storage(&self, contract: &Address, key: &[u8]) -> Result<Option<Vec<u8>>> {
        Ok(self
            .inner
            .read()
            .unwrap()
            .storage
            .get(contract)
            .and_then(|m| m.get(key))
            .cloned())
    }

    fn get_code(&self, code_hash: &[u8; 32]) -> Result<Option<Vec<u8>>> {
        Ok(self.inner.read().unwrap().code.get(code_hash).cloned())
    }

    fn has_nullifier(&self, nullifier: &[u8; 32]) -> Result<bool> {
        Ok(self.inner.read().unwrap().nullifiers.contains(nullifier))
    }

    fn is_known_note_root(&self, root: &[u8; 32]) -> Result<bool> {
        Ok(self.inner.read().unwrap().known_note_roots.contains(root))
    }

    fn note_merkle_path(&self, leaf_index: u64) -> Result<Option<NoteMerklePath>> {
        Ok(self.inner.read().unwrap().note_tree.merkle_path(leaf_index))
    }

    fn list_notes(&self, from_index: u64, limit: usize) -> Result<Vec<ShieldedNoteRecord>> {
        let guard = self.inner.read().unwrap();
        let start = from_index as usize;
        if start >= guard.notes.len() {
            return Ok(Vec::new());
        }
        let end = (start + limit).min(guard.notes.len());
        Ok(guard.notes[start..end].to_vec())
    }

    fn state_roots(&self) -> Result<StateRoots> {
        Ok(self.inner.read().unwrap().roots)
    }

    fn commit_batch(&self, batch: StateWriteBatch) -> Result<StateRoots> {
        let mut guard = self.inner.write().unwrap();
        let (roots, _, _) = guard.apply_batch_incremental(&batch);
        Ok(roots)
    }

    fn export_snapshot(&self) -> Result<FullStateSnapshot> {
        let guard = self.inner.read().unwrap();
        let accounts = guard.accounts.iter().map(|(a, acct)| (*a, acct.clone())).collect();
        let mut storage = Vec::new();
        for (addr, kv) in &guard.storage {
            for (k, v) in kv {
                storage.push((*addr, k.clone(), v.clone()));
            }
        }
        let code = guard.code.iter().map(|(h, b)| (*h, b.clone())).collect();
        let nullifiers = guard.nullifiers.iter().copied().collect();
        let notes = guard.notes.clone();
        let known_note_roots = guard.note_root_history.iter().copied().collect();
        Ok(FullStateSnapshot {
            accounts,
            storage,
            code,
            nullifiers,
            notes,
            known_note_roots,
        })
    }

    fn import_snapshot_verified(
        &self,
        snapshot: FullStateSnapshot,
        expected_roots: StateRoots,
    ) -> Result<StateRoots> {
        let mut next = MemoryStateInner::default();
        for (addr, acct) in snapshot.accounts {
            next.accounts.insert(addr, acct);
        }
        for (addr, k, v) in snapshot.storage {
            next.storage_tries.entry(addr).or_default().insert_kv(&k, &v);
            next.storage.entry(addr).or_default().insert(k, v);
        }
        for (h, b) in snapshot.code {
            next.code.insert(h, b);
        }
        let present = smt_value_hash(&[1u8]);
        for nf in snapshot.nullifiers {
            if next.nullifiers.insert(nf) {
                next.nullifier_trie.insert_hashed(nf, present);
            }
        }
        let mut notes = snapshot.notes;
        notes.sort_by_key(|n| n.leaf_index);
        let leaves: Vec<[u8; 32]> = notes.iter().map(|n| n.commitment).collect();
        next.note_tree = NoteCommitmentTree::from_leaves(leaves);
        next.notes = notes;
        for r in snapshot.known_note_roots {
            next.record_note_root(r);
        }

        let mut all_addrs: BTreeSet<Address> = next.accounts.keys().copied().collect();
        for addr in next.storage_tries.keys() {
            all_addrs.insert(*addr);
        }
        for addr in all_addrs {
            let sroot = next
                .storage_tries
                .get(&addr)
                .map(|t| t.root())
                .unwrap_or([0u8; 32]);
            let acct = next.accounts.entry(addr).or_default();
            acct.storage_root = sroot;
            let cm = acct.commitment();
            next.accounts_trie
                .insert_hashed(smt_key_hash(addr.as_bytes()), cm);
        }

        let accounts_root = next.accounts_trie.root();
        let note_root = next.note_tree.root();
        next.record_note_root(note_root);
        let nullifier_root = next.nullifier_trie.root();
        let state_root = compute_unified_state_root(&accounts_root, &note_root, &nullifier_root);
        let computed = StateRoots {
            state_root,
            accounts_root,
            note_root,
            nullifier_root,
        };

        if computed != expected_roots {
            anyhow::bail!(
                "state snapshot verification failed: computed state_root {} != quorum expected {}",
                hex::encode(computed.state_root),
                hex::encode(expected_roots.state_root)
            );
        }
        next.roots = computed;
        *self.inner.write().unwrap() = next;
        Ok(computed)
    }
}

/// Embedded SQLite-backed `StateProvider` for `node-1` and local persistent devnets.
///
/// Uses `O(K log N)` incremental Sparse Merkle Tries in RAM + prepared-statement SQLite
/// transactions with zero batch cloning (`[P-01]`, `[P-02]`).
pub struct SqliteStateProvider {
    conn: Mutex<Connection>,
    cache: MemoryStateProvider,
}

impl SqliteStateProvider {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let conn = Connection::open(path).context("failed to open SQLite state DB")?;
        Self::init_with_conn(conn)
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory().context("failed to open in-memory SQLite DB")?;
        Self::init_with_conn(conn)
    }

    fn init_with_conn(conn: Connection) -> Result<Self> {
        conn.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            CREATE TABLE IF NOT EXISTS accounts (
                address BLOB PRIMARY KEY,
                account_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS storage (
                contract BLOB NOT NULL,
                key BLOB NOT NULL,
                value BLOB NOT NULL,
                PRIMARY KEY (contract, key)
            );
            CREATE TABLE IF NOT EXISTS code (
                code_hash BLOB PRIMARY KEY,
                bytecode BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS nullifiers (
                nullifier BLOB PRIMARY KEY
            );
            CREATE TABLE IF NOT EXISTS shielded_notes (
                leaf_index INTEGER PRIMARY KEY,
                commitment BLOB NOT NULL,
                encrypted_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS note_roots (
                root BLOB PRIMARY KEY
            );
            "#,
        )
        .context("failed to initialize SQLite state tables")?;

        // Hydrate deterministic in-memory incremental SMT cache from SQLite on boot.
        let cache = MemoryStateProvider::new();
        {
            let mut inner = cache.inner.write().unwrap();

            let mut stmt = conn.prepare("SELECT address, account_json FROM accounts")?;
            let rows = stmt.query_map([], |row| {
                let addr_bytes: Vec<u8> = row.get(0)?;
                let json: String = row.get(1)?;
                Ok((addr_bytes, json))
            })?;
            for row in rows {
                let (addr_bytes, json) = row?;
                if let Ok(arr) = <[u8; 32]>::try_from(addr_bytes) {
                    let acct: Account = serde_json::from_str(&json)?;
                    inner.accounts.insert(Address(arr), acct);
                }
            }

            let mut stmt = conn.prepare("SELECT contract, key, value FROM storage")?;
            let rows = stmt.query_map([], |row| {
                let c: Vec<u8> = row.get(0)?;
                let k: Vec<u8> = row.get(1)?;
                let v: Vec<u8> = row.get(2)?;
                Ok((c, k, v))
            })?;
            for row in rows {
                let (c, k, v) = row?;
                if let Ok(arr) = <[u8; 32]>::try_from(c) {
                    let addr = Address(arr);
                    inner
                        .storage_tries
                        .entry(addr)
                        .or_default()
                        .insert_kv(&k, &v);
                    inner.storage.entry(addr).or_default().insert(k, v);
                }
            }

            let mut stmt = conn.prepare("SELECT code_hash, bytecode FROM code")?;
            let rows = stmt.query_map([], |row| {
                let h: Vec<u8> = row.get(0)?;
                let b: Vec<u8> = row.get(1)?;
                Ok((h, b))
            })?;
            for row in rows {
                let (h, b) = row?;
                if let Ok(arr) = <[u8; 32]>::try_from(h) {
                    inner.code.insert(arr, b);
                }
            }

            let present_val = smt_value_hash(&[1u8]);
            let mut stmt = conn.prepare("SELECT nullifier FROM nullifiers")?;
            let rows = stmt.query_map([], |row| row.get::<_, Vec<u8>>(0))?;
            for row in rows {
                if let Ok(arr) = <[u8; 32]>::try_from(row?) {
                    if inner.nullifiers.insert(arr) {
                        inner.nullifier_trie.insert_hashed(arr, present_val);
                    }
                }
            }

            let mut stmt = conn.prepare(
                "SELECT leaf_index, commitment, encrypted_json FROM shielded_notes ORDER BY leaf_index ASC",
            )?;
            let rows = stmt.query_map([], |row| {
                let idx: i64 = row.get(0)?;
                let cm: Vec<u8> = row.get(1)?;
                let enc: String = row.get(2)?;
                Ok((idx as u64, cm, enc))
            })?;
            let mut leaves = Vec::new();
            for row in rows {
                let (leaf_index, cm_vec, enc_json) = row?;
                let cm: [u8; 32] = cm_vec
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("corrupt note commitment in SQLite"))?;
                let encrypted_note: EncryptedNote = serde_json::from_str(&enc_json)?;
                leaves.push(cm);
                inner.notes.push(ShieldedNoteRecord {
                    leaf_index,
                    commitment: cm,
                    encrypted_note,
                });
            }
            inner.note_tree = NoteCommitmentTree::from_leaves(leaves);

            let mut stmt = conn.prepare("SELECT root FROM note_roots")?;
            let rows = stmt.query_map([], |row| row.get::<_, Vec<u8>>(0))?;
            for row in rows {
                if let Ok(arr) = <[u8; 32]>::try_from(row?) {
                    inner.record_note_root(arr);
                }
            }

            // Build incremental accounts SMT from hydrated accounts + storage_tries.
            let mut all_addrs: BTreeSet<Address> = inner.accounts.keys().copied().collect();
            for addr in inner.storage_tries.keys() {
                all_addrs.insert(*addr);
            }
            for addr in all_addrs {
                let sroot = inner
                    .storage_tries
                    .get(&addr)
                    .map(|t| t.root())
                    .unwrap_or([0u8; 32]);
                let acct = inner.accounts.entry(addr).or_default();
                acct.storage_root = sroot;
                let cm = acct.commitment();
                inner
                    .accounts_trie
                    .insert_hashed(smt_key_hash(addr.as_bytes()), cm);
            }

            let accounts_root = inner.accounts_trie.root();
            let note_root = inner.note_tree.root();
            inner.record_note_root(note_root);
            let nullifier_root = inner.nullifier_trie.root();
            let state_root =
                compute_unified_state_root(&accounts_root, &note_root, &nullifier_root);
            inner.roots = StateRoots {
                state_root,
                accounts_root,
                note_root,
                nullifier_root,
            };
        }

        // Persist initial empty note root if absent.
        let initial_note_root = cache.state_roots()?.note_root;
        let exists: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM note_roots WHERE root = ?1",
                params![initial_note_root.as_slice()],
                |r| r.get(0),
            )
            .optional()?;
        if exists.is_none() {
            conn.execute(
                "INSERT OR IGNORE INTO note_roots (root) VALUES (?1)",
                params![initial_note_root.as_slice()],
            )?;
        }

        Ok(Self {
            conn: Mutex::new(conn),
            cache,
        })
    }
}

impl StateProvider for SqliteStateProvider {
    fn get_account(&self, addr: &Address) -> Result<Option<Account>> {
        self.cache.get_account(addr)
    }

    fn get_storage(&self, contract: &Address, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.cache.get_storage(contract, key)
    }

    fn get_code(&self, code_hash: &[u8; 32]) -> Result<Option<Vec<u8>>> {
        self.cache.get_code(code_hash)
    }

    fn has_nullifier(&self, nullifier: &[u8; 32]) -> Result<bool> {
        self.cache.has_nullifier(nullifier)
    }

    fn is_known_note_root(&self, root: &[u8; 32]) -> Result<bool> {
        self.cache.is_known_note_root(root)
    }

    fn note_merkle_path(&self, leaf_index: u64) -> Result<Option<NoteMerklePath>> {
        self.cache.note_merkle_path(leaf_index)
    }

    fn list_notes(&self, from_index: u64, limit: usize) -> Result<Vec<ShieldedNoteRecord>> {
        self.cache.list_notes(from_index, limit)
    }

    fn state_roots(&self) -> Result<StateRoots> {
        self.cache.state_roots()
    }

    fn commit_batch(&self, batch: StateWriteBatch) -> Result<StateRoots> {
        // Apply incrementally to in-memory SMT without cloning `batch` (`[P-01]`, `[P-02]`).
        let (roots, start_leaf_index, updated_accounts) = {
            let mut guard = self.cache.inner.write().unwrap();
            guard.apply_batch_incremental(&batch)
        };

        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;

        {
            let mut acct_stmt = tx.prepare_cached(
                "INSERT OR REPLACE INTO accounts (address, account_json) VALUES (?1, ?2)",
            )?;
            for (addr, acct) in &updated_accounts {
                let json = serde_json::to_string(acct)?;
                acct_stmt.execute(params![addr.as_bytes().as_slice(), json])?;
            }
        }
        {
            let mut put_stmt = tx.prepare_cached(
                "INSERT OR REPLACE INTO storage (contract, key, value) VALUES (?1, ?2, ?3)",
            )?;
            let mut del_stmt =
                tx.prepare_cached("DELETE FROM storage WHERE contract = ?1 AND key = ?2")?;
            for ((contract, key), val) in &batch.storage {
                match val {
                    Some(bytes) => {
                        put_stmt.execute(params![
                            contract.as_bytes().as_slice(),
                            key.as_slice(),
                            bytes.as_slice()
                        ])?;
                    }
                    None => {
                        del_stmt.execute(params![contract.as_bytes().as_slice(), key.as_slice()])?;
                    }
                }
            }
        }
        {
            let mut code_stmt = tx
                .prepare_cached("INSERT OR IGNORE INTO code (code_hash, bytecode) VALUES (?1, ?2)")?;
            for (h, bytes) in &batch.code {
                code_stmt.execute(params![h.as_slice(), bytes.as_slice()])?;
            }
        }
        {
            let mut nf_stmt =
                tx.prepare_cached("INSERT OR IGNORE INTO nullifiers (nullifier) VALUES (?1)")?;
            for nf in &batch.nullifiers {
                nf_stmt.execute(params![nf.as_slice()])?;
            }
        }
        {
            let mut note_stmt = tx.prepare_cached(
                "INSERT OR REPLACE INTO shielded_notes (leaf_index, commitment, encrypted_json) VALUES (?1, ?2, ?3)",
            )?;
            for (offset, (cm, enc)) in batch.new_notes.iter().enumerate() {
                let idx = (start_leaf_index + offset as u64) as i64;
                let enc_json = serde_json::to_string(enc)?;
                note_stmt.execute(params![idx, cm.as_slice(), enc_json])?;
            }
        }
        {
            let mut root_stmt =
                tx.prepare_cached("INSERT OR IGNORE INTO note_roots (root) VALUES (?1)")?;
            root_stmt.execute(params![roots.note_root.as_slice()])?;
        }

        tx.commit()?;
        Ok(roots)
    }

    fn export_snapshot(&self) -> Result<FullStateSnapshot> {
        self.cache.export_snapshot()
    }

    fn import_snapshot_verified(
        &self,
        snapshot: FullStateSnapshot,
        expected_roots: StateRoots,
    ) -> Result<StateRoots> {
        // Verify cryptographically in RAM first before touching SQLite!
        let roots = self
            .cache
            .import_snapshot_verified(snapshot.clone(), expected_roots)?;

        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        tx.execute_batch(
            "DELETE FROM accounts; DELETE FROM storage; DELETE FROM code; DELETE FROM nullifiers; DELETE FROM shielded_notes; DELETE FROM note_roots;",
        )?;
        {
            let mut stmt = tx.prepare_cached(
                "INSERT INTO accounts (address, account_json) VALUES (?1, ?2)",
            )?;
            for (addr, acct) in &snapshot.accounts {
                let json = serde_json::to_string(acct)?;
                stmt.execute(params![addr.as_bytes().as_slice(), json])?;
            }
        }
        {
            let mut stmt = tx.prepare_cached(
                "INSERT INTO storage (contract, key, value) VALUES (?1, ?2, ?3)",
            )?;
            for (addr, k, v) in &snapshot.storage {
                stmt.execute(params![addr.as_bytes().as_slice(), k.as_slice(), v.as_slice()])?;
            }
        }
        {
            let mut stmt =
                tx.prepare_cached("INSERT INTO code (code_hash, bytecode) VALUES (?1, ?2)")?;
            for (h, b) in &snapshot.code {
                stmt.execute(params![h.as_slice(), b.as_slice()])?;
            }
        }
        {
            let mut stmt =
                tx.prepare_cached("INSERT INTO nullifiers (nullifier) VALUES (?1)")?;
            for nf in &snapshot.nullifiers {
                stmt.execute(params![nf.as_slice()])?;
            }
        }
        {
            let mut stmt = tx.prepare_cached(
                "INSERT INTO shielded_notes (leaf_index, commitment, encrypted_json) VALUES (?1, ?2, ?3)",
            )?;
            for rec in &snapshot.notes {
                let json = serde_json::to_string(&rec.encrypted_note)?;
                stmt.execute(params![rec.leaf_index as i64, rec.commitment.as_slice(), json])?;
            }
        }
        {
            let mut stmt =
                tx.prepare_cached("INSERT OR IGNORE INTO note_roots (root) VALUES (?1)")?;
            for r in &snapshot.known_note_roots {
                stmt.execute(params![r.as_slice()])?;
            }
            stmt.execute(params![roots.note_root.as_slice()])?;
        }
        tx.commit()?;
        Ok(roots)
    }
}
