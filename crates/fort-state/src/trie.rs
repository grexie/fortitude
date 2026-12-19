use fort_crypto::{sha3_256, Address, EncryptedNote, NoteMerklePath};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const SMT_LEAF_DOMAIN: &[u8] = b"fort:smt:leaf:v1:";
const SMT_NODE_DOMAIN: &[u8] = b"fort:smt:node:v1:";
const NOTE_TREE_NODE_DOMAIN: &[u8] = b"fort:note-tree:node:v1:";
const STATE_ROOT_DOMAIN: &[u8] = b"fort:state-root:v1:";

pub const NOTE_TREE_DEPTH: usize = 32;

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

/// Computes a deterministic SHA3-256 Jellyfish/Sparse Merkle Trie root over sorted key-value pairs.
///
/// Using a canonical sorted binary Merkle commitment over `SHA3-256(leaf_domain || key || value)`
/// guarantees bit-for-bit identical roots across every CPU architecture regardless of insertion order.
pub fn compute_kv_merkle_root<'a, I>(entries: I) -> [u8; 32]
where
    I: IntoIterator<Item = (&'a [u8], &'a [u8])>,
{
    let mut leaves: BTreeMap<&'a [u8], [u8; 32]> = BTreeMap::new();
    for (k, v) in entries {
        let mut buf = Vec::with_capacity(SMT_LEAF_DOMAIN.len() + 8 + k.len() + v.len());
        buf.extend_from_slice(SMT_LEAF_DOMAIN);
        buf.extend_from_slice(&(k.len() as u32).to_le_bytes());
        buf.extend_from_slice(k);
        buf.extend_from_slice(&(v.len() as u32).to_le_bytes());
        buf.extend_from_slice(v);
        leaves.insert(k, sha3_256(&buf));
    }

    if leaves.is_empty() {
        return [0u8; 32];
    }

    let mut level: Vec<[u8; 32]> = leaves.into_values().collect();
    while level.len() > 1 {
        let mut next = Vec::with_capacity((level.len() + 1) / 2);
        let mut i = 0;
        while i < level.len() {
            let left = level[i];
            let right = if i + 1 < level.len() {
                level[i + 1]
            } else {
                [0u8; 32]
            };
            let mut buf = Vec::with_capacity(SMT_NODE_DOMAIN.len() + 64);
            buf.extend_from_slice(SMT_NODE_DOMAIN);
            buf.extend_from_slice(&left);
            buf.extend_from_slice(&right);
            next.push(sha3_256(&buf));
            i += 2;
        }
        level = next;
    }
    level[0]
}

/// Computes a deterministic Merkle root over a sorted set of 32-byte hashes (e.g., nullifier set).
pub fn compute_hash_set_root(hashes: &BTreeSet<[u8; 32]>) -> [u8; 32] {
    if hashes.is_empty() {
        return [0u8; 32];
    }
    let empty: &[u8] = &[];
    compute_kv_merkle_root(hashes.iter().map(|h| (h.as_slice(), empty)))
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

/// Depth-32 append-only SHA3-256 Merkle tree for shielded note commitments with
/// incremental cached internal levels:
/// - `append`: `O(depth)` = 32 hashes (no full-tree rehashing!)
/// - `root`: `O(1)`
/// - `merkle_path`: `O(depth)` = 32 lookups (zero cloning!)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NoteCommitmentTree {
    /// Cached node hashes per depth (`levels[0]` = leaves, `levels[32][0]` = root).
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
        let mut tree = Self::new();
        for leaf in leaves {
            tree.append(leaf);
        }
        tree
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
        let mut buf = Vec::with_capacity(NOTE_TREE_NODE_DOMAIN.len() + 64);
        buf.extend_from_slice(NOTE_TREE_NODE_DOMAIN);
        buf.extend_from_slice(left);
        buf.extend_from_slice(right);
        sha3_256(&buf)
    }

    pub fn len(&self) -> usize {
        self.levels[0].len()
    }

    pub fn is_empty(&self) -> bool {
        self.levels[0].is_empty()
    }

    /// Appends `commitment` and incrementally updates only the 32 ancestor nodes (`O(depth)`).
    pub fn append(&mut self, commitment: [u8; 32]) -> u64 {
        let idx = self.levels[0].len();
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
    // Group storage entries per contract address.
    let mut per_contract: BTreeMap<Address, Vec<(&[u8], &[u8])>> = BTreeMap::new();
    for ((addr, key), val) in storage {
        per_contract
            .entry(*addr)
            .or_default()
            .push((key.as_slice(), val.as_slice()));
    }

    let mut storage_roots = BTreeMap::new();
    let mut all_addrs: BTreeSet<Address> = accounts.keys().copied().collect();
    for addr in per_contract.keys() {
        all_addrs.insert(*addr);
    }

    let mut account_commitments: Vec<(Address, [u8; 32])> = Vec::with_capacity(all_addrs.len());
    for addr in all_addrs {
        let mut acct = accounts.get(&addr).cloned().unwrap_or_default();
        let sroot = per_contract
            .get(&addr)
            .map(|entries| compute_kv_merkle_root(entries.iter().copied()))
            .unwrap_or([0u8; 32]);
        acct.storage_root = sroot;
        storage_roots.insert(addr, sroot);
        account_commitments.push((addr, acct.commitment()));
    }

    let root = compute_kv_merkle_root(
        account_commitments
            .iter()
            .map(|(a, c)| (a.as_bytes().as_slice(), c.as_slice())),
    );
    (root, storage_roots)
}
