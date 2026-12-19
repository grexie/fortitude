use crate::trie::{
    compute_accounts_root, compute_hash_set_root, compute_unified_state_root, Account,
    NoteCommitmentTree, ShieldedNoteRecord,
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
}

#[derive(Default)]
struct MemoryStateInner {
    accounts: BTreeMap<Address, Account>,
    storage: BTreeMap<(Address, Vec<u8>), Vec<u8>>,
    code: BTreeMap<[u8; 32], Vec<u8>>,
    nullifiers: BTreeSet<[u8; 32]>,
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
}

/// Fast in-memory `StateProvider` for tests, parallel simulation, and ephemeral devnets.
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
            .get(&(*contract, key.to_vec()))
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
        for (addr, acct) in batch.accounts {
            guard.accounts.insert(addr, acct);
        }
        for (k, v) in batch.storage {
            match v {
                Some(bytes) => {
                    guard.storage.insert(k, bytes);
                }
                None => {
                    guard.storage.remove(&k);
                }
            }
        }
        for (h, bytes) in batch.code {
            guard.code.insert(h, bytes);
        }
        for nf in batch.nullifiers {
            guard.nullifiers.insert(nf);
        }
        for (cm, enc) in batch.new_notes {
            let leaf_index = guard.note_tree.append(cm);
            guard.notes.push(ShieldedNoteRecord {
                leaf_index,
                commitment: cm,
                encrypted_note: enc,
            });
        }

        let (accounts_root, storage_roots) =
            compute_accounts_root(&guard.accounts, &guard.storage);
        for (addr, sroot) in storage_roots {
            guard.accounts.entry(addr).or_default().storage_root = sroot;
        }
        let note_root = guard.note_tree.root();
        guard.record_note_root(note_root);
        let nullifier_root = compute_hash_set_root(&guard.nullifiers);
        let state_root = compute_unified_state_root(&accounts_root, &note_root, &nullifier_root);

        guard.roots = StateRoots {
            state_root,
            accounts_root,
            note_root,
            nullifier_root,
        };
        Ok(guard.roots)
    }
}

/// Embedded SQLite-backed `StateProvider` for `node-1` and local persistent devnets.
///
/// Mirrors the `SqliteStateProvider` design from `FORTITUDE.md`: persists accounts,
/// contract KV storage, deployed `.solid`/Wasm bytecode, shielded note commitments &
/// encrypted notes, nullifiers, and historical note roots with atomic SQLite transactions.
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

        // Hydrate deterministic in-memory Merkle cache from SQLite on boot.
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
                    inner.storage.insert((Address(arr), k), v);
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

            let mut stmt = conn.prepare("SELECT nullifier FROM nullifiers")?;
            let rows = stmt.query_map([], |row| row.get::<_, Vec<u8>>(0))?;
            for row in rows {
                if let Ok(arr) = <[u8; 32]>::try_from(row?) {
                    inner.nullifiers.insert(arr);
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

            let (accounts_root, _) = compute_accounts_root(&inner.accounts, &inner.storage);
            let note_root = inner.note_tree.root();
            inner.record_note_root(note_root);
            let nullifier_root = compute_hash_set_root(&inner.nullifiers);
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
        let start_leaf_index = self.cache.inner.read().unwrap().note_tree.len() as u64;
        let roots = self.cache.commit_batch(batch.clone())?;

        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;

        for (addr, acct) in &batch.accounts {
            let final_acct = self.cache.get_account(addr)?.unwrap_or_else(|| acct.clone());
            let json = serde_json::to_string(&final_acct)?;
            tx.execute(
                "INSERT OR REPLACE INTO accounts (address, account_json) VALUES (?1, ?2)",
                params![addr.as_bytes().as_slice(), json],
            )?;
        }
        for ((contract, key), val) in &batch.storage {
            match val {
                Some(bytes) => {
                    tx.execute(
                        "INSERT OR REPLACE INTO storage (contract, key, value) VALUES (?1, ?2, ?3)",
                        params![contract.as_bytes().as_slice(), key.as_slice(), bytes.as_slice()],
                    )?;
                }
                None => {
                    tx.execute(
                        "DELETE FROM storage WHERE contract = ?1 AND key = ?2",
                        params![contract.as_bytes().as_slice(), key.as_slice()],
                    )?;
                }
            }
        }
        for (h, bytes) in &batch.code {
            tx.execute(
                "INSERT OR IGNORE INTO code (code_hash, bytecode) VALUES (?1, ?2)",
                params![h.as_slice(), bytes.as_slice()],
            )?;
        }
        for nf in &batch.nullifiers {
            tx.execute(
                "INSERT OR IGNORE INTO nullifiers (nullifier) VALUES (?1)",
                params![nf.as_slice()],
            )?;
        }
        for (offset, (cm, enc)) in batch.new_notes.iter().enumerate() {
            let idx = (start_leaf_index + offset as u64) as i64;
            let enc_json = serde_json::to_string(enc)?;
            tx.execute(
                "INSERT OR REPLACE INTO shielded_notes (leaf_index, commitment, encrypted_json) VALUES (?1, ?2, ?3)",
                params![idx, cm.as_slice(), enc_json],
            )?;
        }
        tx.execute(
            "INSERT OR IGNORE INTO note_roots (root) VALUES (?1)",
            params![roots.note_root.as_slice()],
        )?;

        tx.commit()?;
        Ok(roots)
    }
}
