use fort_crypto::{sha3_256, Address, EncryptedNote, NoteMerklePath};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

const SMT_LEAF_DOMAIN: &[u8] = b"fort:smt:leaf:v2:";
const SMT_NODE_DOMAIN: &[u8] = b"fort:smt:node:v2:";
const SMT_KEY_DOMAIN: &[u8] = b"fort:smt:key:v2:";
const SMT_VAL_DOMAIN: &[u8] = b"fort:smt:val:v2:";
const STATE_ROOT_DOMAIN: &[u8] = b"fort:state-root:v1:";

/// Depth of the global append-only shielded note commitment tree (`2^20 = 1,048,576` notes),
/// matching `fort-zk`'s v0.5.0 KoalaBear + Poseidon2-16 STARK AIR bit-for-bit.
pub const NOTE_TREE_DEPTH: usize = fort_zk::SHIELDED_TREE_DEPTH;
/// Maximum leaves storable in a single depth-`NOTE_TREE_DEPTH` shielded note commitment tree (`2^20`).
pub const MAX_NOTE_TREE_LEAVES: usize = 1usize << NOTE_TREE_DEPTH;

/// Account state record stored in the state trie.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Account {
    pub nonce: u64,
    pub balance: u128,
    pub code_hash: Option<[u8; 32]>,
    pub storage_root: [u8; 32],
}

impl Account {
    pub fn commitment(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(8 + 16 + 1 + 32 + 32);
        buf.extend_from_slice(&self.nonce.to_le_bytes());
        buf.extend_from_slice(&self.balance.to_le_bytes());
        match self.code_hash {
            Some(h) => {
                buf.push(1);
                buf.extend_from_slice(&h);
            }
            None => buf.push(0),
        }
        buf.extend_from_slice(&self.storage_root);
        sha3_256(&buf)
    }
}

#[inline]
fn bit_at(hash: &[u8; 32], depth: usize) -> bool {
    ((hash[depth >> 3] >> (7 - (depth & 7))) & 1) != 0
}

fn smt_hash_leaf(key_hash: &[u8; 32], value_hash: &[u8; 32]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(SMT_LEAF_DOMAIN.len() + 64);
    buf.extend_from_slice(SMT_LEAF_DOMAIN);
    buf.extend_from_slice(key_hash);
    buf.extend_from_slice(value_hash);
    sha3_256(&buf)
}

fn smt_hash_internal(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(SMT_NODE_DOMAIN.len() + 64);
    buf.extend_from_slice(SMT_NODE_DOMAIN);
    buf.extend_from_slice(left);
    buf.extend_from_slice(right);
    sha3_256(&buf)
}

pub fn smt_key_hash(raw_key: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(SMT_KEY_DOMAIN.len() + raw_key.len());
    buf.extend_from_slice(SMT_KEY_DOMAIN);
    buf.extend_from_slice(raw_key);
    sha3_256(&buf)
}

pub fn smt_value_hash(raw_val: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(SMT_VAL_DOMAIN.len() + raw_val.len());
    buf.extend_from_slice(SMT_VAL_DOMAIN);
    buf.extend_from_slice(raw_val);
    sha3_256(&buf)
}

// A preview shares immutable siblings with committed state. Only nodes on
// the changed path need fresh hashes. This does not affect proof encoding.
#[derive(Debug, Clone)]
enum SmtNode {
    Empty,
    Leaf {
        key_hash: [u8; 32],
        value_hash: [u8; 32],
        hash: [u8; 32],
    },
    Internal {
        left: Arc<SmtNode>,
        right: Arc<SmtNode>,
        hash: [u8; 32],
    },
}

impl SmtNode {
    #[inline]
    fn hash(&self) -> [u8; 32] {
        match self {
            SmtNode::Empty => [0u8; 32],
            SmtNode::Leaf { hash, .. } | SmtNode::Internal { hash, .. } => *hash,
        }
    }

    fn insert(self, key_hash: [u8; 32], value_hash: [u8; 32], depth: usize) -> Self {
        match self {
            SmtNode::Empty => SmtNode::Leaf {
                key_hash,
                value_hash,
                hash: smt_hash_leaf(&key_hash, &value_hash),
            },
            SmtNode::Leaf {
                key_hash: existing_k,
                value_hash: existing_v,
                ..
            } => {
                if existing_k == key_hash {
                    return SmtNode::Leaf {
                        key_hash,
                        value_hash,
                        hash: smt_hash_leaf(&key_hash, &value_hash),
                    };
                }
                debug_assert!(depth < 256);
                let existing_leaf = SmtNode::Leaf {
                    key_hash: existing_k,
                    value_hash: existing_v,
                    hash: smt_hash_leaf(&existing_k, &existing_v),
                };
                let (left, right) = match (bit_at(&existing_k, depth), bit_at(&key_hash, depth)) {
                    (false, false) => (
                        existing_leaf.insert(key_hash, value_hash, depth + 1),
                        SmtNode::Empty,
                    ),
                    (true, true) => (
                        SmtNode::Empty,
                        existing_leaf.insert(key_hash, value_hash, depth + 1),
                    ),
                    (false, true) => (
                        existing_leaf,
                        SmtNode::Leaf {
                            key_hash,
                            value_hash,
                            hash: smt_hash_leaf(&key_hash, &value_hash),
                        },
                    ),
                    (true, false) => (
                        SmtNode::Leaf {
                            key_hash,
                            value_hash,
                            hash: smt_hash_leaf(&key_hash, &value_hash),
                        },
                        existing_leaf,
                    ),
                };
                let hash = smt_hash_internal(&left.hash(), &right.hash());
                SmtNode::Internal {
                    left: Arc::new(left),
                    right: Arc::new(right),
                    hash,
                }
            }
            SmtNode::Internal { left, right, .. } => {
                let (new_left, new_right) = if !bit_at(&key_hash, depth) {
                    (Arc::new(Arc::unwrap_or_clone(left).insert(key_hash, value_hash, depth + 1)), right)
                } else {
                    (left, Arc::new(Arc::unwrap_or_clone(right).insert(key_hash, value_hash, depth + 1)))
                };
                let hash = smt_hash_internal(&new_left.hash(), &new_right.hash());
                SmtNode::Internal {
                    left: new_left,
                    right: new_right,
                    hash,
                }
            }
        }
    }

    fn remove(self, key_hash: &[u8; 32], depth: usize) -> Self {
        match self {
            SmtNode::Empty => SmtNode::Empty,
            SmtNode::Leaf {
                key_hash: existing_k,
                ..
            } => {
                if &existing_k == key_hash {
                    SmtNode::Empty
                } else {
                    self
                }
            }
            SmtNode::Internal { left, right, .. } => {
                let (l, r) = if !bit_at(key_hash, depth) {
                    (Arc::new(Arc::unwrap_or_clone(left).remove(key_hash, depth + 1)), right)
                } else {
                    (left, Arc::new(Arc::unwrap_or_clone(right).remove(key_hash, depth + 1)))
                };
                // Share the entire untouched sibling and preserve canonical collapse.
                match (l.as_ref(), r.as_ref()) {
                    (SmtNode::Empty, SmtNode::Empty) => SmtNode::Empty,
                    (leaf @ SmtNode::Leaf { .. }, SmtNode::Empty)
                    | (SmtNode::Empty, leaf @ SmtNode::Leaf { .. }) => leaf.clone(),
                    _ => {
                        let hash = smt_hash_internal(&l.hash(), &r.hash());
                        SmtNode::Internal { left: l, right: r, hash }
                    }
                }
            }
        }
    }
}

/// Canonical, insertion-order-independent incremental Sparse Merkle Trie (SMT) (`[P-01]`).
///
/// - `insert` / `remove`: `O(log N)` SHA3-256 hashes (only touches the modified root-to-leaf path!)
/// - `root`: `O(1)`
/// - Canonical shape: identical root for any set of `(key, value)` entries regardless of insertion/deletion order.
#[derive(Debug, Clone)]
pub struct SparseMerkleTrie {
    root: SmtNode,
}

impl Default for SparseMerkleTrie {
    fn default() -> Self {
        Self::new()
    }
}

impl SparseMerkleTrie {
    pub fn new() -> Self {
        Self {
            root: SmtNode::Empty,
        }
    }

    pub fn is_empty(&self) -> bool {
        matches!(self.root, SmtNode::Empty)
    }

    #[inline]
    pub fn root(&self) -> [u8; 32] {
        self.root.hash()
    }

    pub fn insert_hashed(&mut self, key_hash: [u8; 32], value_hash: [u8; 32]) {
        let cur = std::mem::replace(&mut self.root, SmtNode::Empty);
        self.root = cur.insert(key_hash, value_hash, 0);
    }

    pub fn remove_hashed(&mut self, key_hash: &[u8; 32]) {
        let cur = std::mem::replace(&mut self.root, SmtNode::Empty);
        self.root = cur.remove(key_hash, 0);
    }

    pub fn insert_kv(&mut self, key: &[u8], value: &[u8]) {
        self.insert_hashed(smt_key_hash(key), smt_value_hash(value));
    }

    pub fn remove_kv(&mut self, key: &[u8]) {
        let kh = smt_key_hash(key);
        self.remove_hashed(&kh);
    }

    /// Generates a compact bottom-up inclusion proof `(is_right_sibling, sibling_hash)` for an
    /// existing `key_hash` in this canonical Sparse Merkle Trie (`[A11]`).
    pub fn prove_hashed(&self, key_hash: &[u8; 32]) -> Option<Vec<(bool, [u8; 32])>> {
        fn descend(
            node: &SmtNode,
            key_hash: &[u8; 32],
            depth: usize,
            acc: &mut Vec<(bool, [u8; 32])>,
        ) -> bool {
            match node {
                SmtNode::Empty => false,
                SmtNode::Leaf {
                    key_hash: existing_k,
                    ..
                } => existing_k == key_hash,
                SmtNode::Internal { left, right, .. } => {
                    if !bit_at(key_hash, depth) {
                        if descend(left, key_hash, depth + 1, acc) {
                            acc.push((true, right.hash()));
                            true
                        } else {
                            false
                        }
                    } else if descend(right, key_hash, depth + 1, acc) {
                        acc.push((false, left.hash()));
                        true
                    } else {
                        false
                    }
                }
            }
        }
        let mut steps = Vec::new();
        if descend(&self.root, key_hash, 0, &mut steps) {
            Some(steps)
        } else {
            None
        }
    }

    /// Generates a compact bottom-up inclusion proof for raw `key` (`[A11]`).
    pub fn prove_kv(&self, key: &[u8]) -> Option<Vec<(bool, [u8; 32])>> {
        self.prove_hashed(&smt_key_hash(key))
    }
}

/// Computes a deterministic SHA3-256 Sparse Merkle Trie root over key-value pairs.
pub fn compute_kv_merkle_root<'a, I>(entries: I) -> [u8; 32]
where
    I: IntoIterator<Item = (&'a [u8], &'a [u8])>,
{
    let mut trie = SparseMerkleTrie::new();
    for (k, v) in entries {
        trie.insert_kv(k, v);
    }
    trie.root()
}

/// Computes a deterministic Sparse Merkle Trie root over a set of 32-byte hashes (e.g., nullifier set).
pub fn compute_hash_set_root(hashes: &BTreeSet<[u8; 32]>) -> [u8; 32] {
    let mut trie = SparseMerkleTrie::new();
    let present = smt_value_hash(&[1u8]);
    for h in hashes {
        trie.insert_hashed(*h, present);
    }
    trie.root()
}

/// Computes the unified block `state_root` committing to:
/// - `accounts_root` (contracts, validator accounts, contract `storage_root`s)
/// - `note_root` (shielded note commitment tree)
/// - `nullifier_root` (spent shielded note nullifier set)
pub fn compute_unified_state_root(
    accounts_root: &[u8; 32],
    note_root: &[u8; 32],
    nullifier_root: &[u8; 32],
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(STATE_ROOT_DOMAIN.len() + 96);
    buf.extend_from_slice(STATE_ROOT_DOMAIN);
    buf.extend_from_slice(accounts_root);
    buf.extend_from_slice(note_root);
    buf.extend_from_slice(nullifier_root);
    sha3_256(&buf)
}

/// Stored shielded note entry on chain (zero plaintext sender, recipient, or amount).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShieldedNoteRecord {
    pub leaf_index: u64,
    pub commitment: [u8; 32],
    pub encrypted_note: EncryptedNote,
}

/// Depth-20 (`NOTE_TREE_DEPTH`) append-only KoalaBear Poseidon2-16 Merkle tree for shielded note
/// commitments with incremental cached internal levels:
/// - `append`: `O(depth)` = 20 hashes (no full-tree rehashing!)
/// - `root`: `O(1)`
/// - `merkle_path`: `O(depth)` = 20 lookups (zero cloning!)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NoteCommitmentTree {
    /// Cached node hashes per depth (`levels[0]` = leaves, `levels[NOTE_TREE_DEPTH][0]` = root).
    levels: Vec<Vec<[u8; 32]>>,
    zero_hashes: Vec<[u8; 32]>,
}

impl Default for NoteCommitmentTree {
    fn default() -> Self {
        Self::new()
    }
}

impl NoteCommitmentTree {
    pub fn new() -> Self {
        let zero_hashes = Self::precompute_zero_hashes();
        let levels = vec![Vec::new(); NOTE_TREE_DEPTH + 1];
        Self {
            levels,
            zero_hashes,
        }
    }

    pub fn from_leaves(leaves: Vec<[u8; 32]>) -> Self {
        Self::from_leaves_fast(leaves)
    }

    /// Bottom-up `O(2N)` Merkle tree construction (much faster than repeated depth-20 appends for
    /// large epochs such as `2^20 = 1,048,576` leaves — `[A07]`).
    pub fn from_leaves_fast(leaves: Vec<[u8; 32]>) -> Self {
        assert!(
            leaves.len() <= MAX_NOTE_TREE_LEAVES,
            "NoteCommitmentTree::from_leaves_fast leaf count {} exceeds depth-{} capacity {}",
            leaves.len(),
            NOTE_TREE_DEPTH,
            MAX_NOTE_TREE_LEAVES
        );
        let zero_hashes = Self::precompute_zero_hashes();
        let mut levels = vec![Vec::new(); NOTE_TREE_DEPTH + 1];
        if leaves.is_empty() {
            return Self {
                levels,
                zero_hashes,
            };
        }
        levels[0] = leaves;
        for depth in 0..NOTE_TREE_DEPTH {
            let prev = &levels[depth];
            let zero = zero_hashes[depth];
            let parent_len = (prev.len() + 1) / 2;
            let mut next = Vec::with_capacity(parent_len);
            let mut i = 0usize;
            while i < prev.len() {
                let left = &prev[i];
                let right = prev.get(i + 1).unwrap_or(&zero);
                next.push(Self::hash_pair(left, right));
                i += 2;
            }
            levels[depth + 1] = next;
        }
        Self {
            levels,
            zero_hashes,
        }
    }

    fn precompute_zero_hashes() -> Vec<[u8; 32]> {
        let mut zeros = Vec::with_capacity(NOTE_TREE_DEPTH + 1);
        zeros.push([0u8; 32]);
        for level in 0..NOTE_TREE_DEPTH {
            let prev = zeros[level];
            zeros.push(Self::hash_pair(&prev, &prev));
        }
        zeros
    }

    fn hash_pair(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
        fort_zk::koala::koala_merkle_hash_bytes32(left, right)
    }

    pub fn len(&self) -> usize {
        self.levels[0].len()
    }

    pub fn is_empty(&self) -> bool {
        self.levels[0].is_empty()
    }

    /// Exposes cached node levels (`levels[0]` = leaves, `levels[NOTE_TREE_DEPTH][0]` = root)
    /// for atomic SQLite epoch indexing (`[A07]`).
    pub fn levels(&self) -> &[Vec<[u8; 32]>] {
        &self.levels
    }

    /// Exposes precomputed zero hashes for `depth = 0..=NOTE_TREE_DEPTH`.
    pub fn zero_hashes(&self) -> &[[u8; 32]] {
        &self.zero_hashes
    }

    /// Appends `commitment` and incrementally updates only the `NOTE_TREE_DEPTH` ancestor nodes (`O(depth)`).
    pub fn append(&mut self, commitment: [u8; 32]) -> u64 {
        let idx = self.levels[0].len();
        assert!(
            idx < MAX_NOTE_TREE_LEAVES,
            "NoteCommitmentTree::append capacity {} exceeded",
            MAX_NOTE_TREE_LEAVES
        );
        self.levels[0].push(commitment);

        let mut cur_idx = idx;
        for depth in 0..NOTE_TREE_DEPTH {
            let parent_idx = cur_idx / 2;
            let left_idx = parent_idx * 2;
            let right_idx = left_idx + 1;
            let zero = self.zero_hashes[depth];

            let left = self.levels[depth][left_idx];
            let right = self.levels[depth].get(right_idx).copied().unwrap_or(zero);
            let parent_hash = Self::hash_pair(&left, &right);

            if parent_idx < self.levels[depth + 1].len() {
                self.levels[depth + 1][parent_idx] = parent_hash;
            } else {
                self.levels[depth + 1].push(parent_hash);
            }
            cur_idx = parent_idx;
        }

        idx as u64
    }

    /// Appends a large batch of commitments in `O(batch.len() + depth)` bottom-up (32× faster than
    /// calling `append` in a loop for 250,000+ genesis accounts) while producing the exact same
    /// bit-for-bit `levels` and `root()`. Returns the starting `leaf_index` of the first appended leaf.
    pub fn append_bulk(&mut self, commitments: &[[u8; 32]]) -> u64 {
        let start_idx = self.levels[0].len();
        if commitments.is_empty() {
            return start_idx as u64;
        }
        assert!(
            start_idx.saturating_add(commitments.len()) <= MAX_NOTE_TREE_LEAVES,
            "NoteCommitmentTree::append_bulk capacity {} exceeded",
            MAX_NOTE_TREE_LEAVES
        );
        self.levels[0].extend_from_slice(commitments);
        let mut lo = start_idx;
        let mut hi = self.levels[0].len() - 1;
        for depth in 0..NOTE_TREE_DEPTH {
            let p_lo = lo / 2;
            let p_hi = hi / 2;
            let zero = self.zero_hashes[depth];
            if self.levels[depth + 1].len() <= p_hi {
                self.levels[depth + 1].resize(p_hi + 1, [0u8; 32]);
            }
            for p_idx in p_lo..=p_hi {
                let left = self.levels[depth][p_idx * 2];
                let right = self.levels[depth]
                    .get(p_idx * 2 + 1)
                    .copied()
                    .unwrap_or(zero);
                self.levels[depth + 1][p_idx] = Self::hash_pair(&left, &right);
            }
            lo = p_lo;
            hi = p_hi;
        }
        start_idx as u64
    }

    /// Computes the exact post-append root of `self.append_bulk(commitments)` in `O(K + depth)`
    /// time and `O(K)` memory WITHOUT cloning `self.levels` (`16+ MB` on 250k-note chains!).
    pub fn preview_root_with_appends(&self, commitments: &[[u8; 32]]) -> [u8; 32] {
        if commitments.is_empty() {
            return self.root();
        }
        let start_idx = self.levels[0].len();
        assert!(
            start_idx.saturating_add(commitments.len()) <= MAX_NOTE_TREE_LEAVES,
            "NoteCommitmentTree::preview_root_with_appends capacity {} exceeded",
            MAX_NOTE_TREE_LEAVES
        );
        let mut lo = start_idx;
        let mut cur: Vec<[u8; 32]> = commitments.to_vec();
        for depth in 0..NOTE_TREE_DEPTH {
            let hi = lo + cur.len() - 1;
            let p_lo = lo / 2;
            let p_hi = hi / 2;
            let zero = self.zero_hashes[depth];
            let base_level = &self.levels[depth];
            let mut next = Vec::with_capacity(p_hi - p_lo + 1);
            let get_node = |idx: usize| -> [u8; 32] {
                if idx >= lo && idx <= hi {
                    cur[idx - lo]
                } else {
                    base_level.get(idx).copied().unwrap_or(zero)
                }
            };
            for p_idx in p_lo..=p_hi {
                let left = get_node(p_idx * 2);
                let right = get_node(p_idx * 2 + 1);
                next.push(Self::hash_pair(&left, &right));
            }
            lo = p_lo;
            cur = next;
        }
        cur[0]
    }

    /// Returns the current depth-32 note commitment tree root in `O(1)`.
    pub fn root(&self) -> [u8; 32] {
        self.levels[NOTE_TREE_DEPTH]
            .first()
            .copied()
            .unwrap_or(self.zero_hashes[NOTE_TREE_DEPTH])
    }

    /// Returns the Merkle authentication path for `leaf_index` in `O(depth)` without cloning.
    pub fn merkle_path(&self, leaf_index: u64) -> Option<NoteMerklePath> {
        let idx = leaf_index as usize;
        if idx >= self.levels[0].len() {
            return None;
        }

        let mut siblings = Vec::with_capacity(NOTE_TREE_DEPTH);
        let mut cur_idx = idx;

        for depth in 0..NOTE_TREE_DEPTH {
            let zero = self.zero_hashes[depth];
            let is_right_sibling = (cur_idx & 1) == 0;
            let sibling_idx = if is_right_sibling {
                cur_idx + 1
            } else {
                cur_idx - 1
            };
            let sibling_hash = self.levels[depth]
                .get(sibling_idx)
                .copied()
                .unwrap_or(zero);
            siblings.push((is_right_sibling, sibling_hash));
            cur_idx /= 2;
        }

        Some(NoteMerklePath {
            leaf_index,
            siblings,
        })
    }
}

/// Computes `accounts_root` over all accounts after updating each contract's `storage_root`.
pub fn compute_accounts_root(
    accounts: &BTreeMap<Address, Account>,
    storage: &BTreeMap<(Address, Vec<u8>), Vec<u8>>,
) -> ([u8; 32], BTreeMap<Address, [u8; 32]>) {
    let mut per_contract: BTreeMap<Address, SparseMerkleTrie> = BTreeMap::new();
    for ((addr, key), val) in storage {
        per_contract.entry(*addr).or_default().insert_kv(key, val);
    }

    let mut storage_roots = BTreeMap::new();
    let mut all_addrs: BTreeSet<Address> = accounts.keys().copied().collect();
    for addr in per_contract.keys() {
        all_addrs.insert(*addr);
    }

    let mut acct_trie = SparseMerkleTrie::new();
    for addr in all_addrs {
        let mut acct = accounts.get(&addr).cloned().unwrap_or_default();
        let sroot = per_contract
            .get(&addr)
            .map(|t| t.root())
            .unwrap_or([0u8; 32]);
        acct.storage_root = sroot;
        storage_roots.insert(addr, sroot);
        acct_trie.insert_hashed(smt_key_hash(addr.as_bytes()), acct.commitment());
    }

    (acct_trie.root(), storage_roots)
}
