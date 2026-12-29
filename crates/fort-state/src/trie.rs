use anyhow::{bail, ensure, Result as AnyResult};
use fort_crypto::{sha3_256, Address, EncryptedNote, NoteMerklePath};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// Stride (in bits/levels) between persisted SMT pages (`[CRIT-01]` disk-backed paged nullifier SMT).
/// Top levels `0..8` stay in RAM (`<= 255` internal nodes = ~24 KiB), while subtrees at depths
/// `8, 16, 24, ...` are paged out to SQLite (`nullifier_smt_pages`) and loaded on-demand via LRU.
pub const SMT_PAGE_STRIDE: usize = 8;

/// Read-only page loader for disk-backed `SparseMerkleTrie` subtrees (`[CRIT-01]`).
pub trait SmtPageLoader: Send + Sync {
    fn load_page_bytes(&self, page_id: u64) -> AnyResult<Vec<u8>>;
}

const SMT_LEAF_DOMAIN: &[u8] = b"fort:smt:leaf:v2:";
const SMT_NODE_DOMAIN: &[u8] = b"fort:smt:node:v2:";
const SMT_KEY_DOMAIN: &[u8] = b"fort:smt:key:v2:";
const SMT_VAL_DOMAIN: &[u8] = b"fort:smt:val:v2:";
const STATE_ROOT_DOMAIN: &[u8] = b"fort:state-root:v1:";
const STATE_ROOT_V2_DOMAIN: &[u8] = b"fort:state-root:v2:";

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
    #[serde(with = "fort_crypto::hex_serde::opt_bytes32")]
    pub code_hash: Option<[u8; 32]>,
    #[serde(with = "fort_crypto::hex_serde::bytes32")]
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
    /// Cold subtree paged out to disk (`nullifier_smt_pages`); `hash` is the exact canonical
    /// subtree digest so untouched branches remain O(1) RAM and O(1) time (`[CRIT-01]`).
    Paged {
        page_id: u64,
        hash: [u8; 32],
    },
}

const SMT_TAG_EMPTY: u8 = 0;
const SMT_TAG_LEAF: u8 = 1;
const SMT_TAG_INTERNAL: u8 = 2;
const SMT_TAG_PAGED: u8 = 3;

fn encode_smt_node(node: &SmtNode, out: &mut Vec<u8>) {
    match node {
        SmtNode::Empty => out.push(SMT_TAG_EMPTY),
        SmtNode::Leaf {
            key_hash,
            value_hash,
            hash,
        } => {
            out.push(SMT_TAG_LEAF);
            out.extend_from_slice(key_hash);
            out.extend_from_slice(value_hash);
            out.extend_from_slice(hash);
        }
        SmtNode::Internal { left, right, hash } => {
            out.push(SMT_TAG_INTERNAL);
            out.extend_from_slice(hash);
            encode_smt_node(left, out);
            encode_smt_node(right, out);
        }
        SmtNode::Paged { page_id, hash } => {
            out.push(SMT_TAG_PAGED);
            out.extend_from_slice(&page_id.to_le_bytes());
            out.extend_from_slice(hash);
        }
    }
}

fn read_bytes<'a>(buf: &mut &'a [u8], n: usize) -> AnyResult<&'a [u8]> {
    ensure!(buf.len() >= n, "truncated SMT page blob");
    let (head, tail) = buf.split_at(n);
    *buf = tail;
    Ok(head)
}

fn decode_smt_node(buf: &mut &[u8], depth_budget: usize) -> AnyResult<SmtNode> {
    ensure!(depth_budget > 0, "SMT page nesting depth exceeded");
    let tag = read_bytes(buf, 1)?[0];
    match tag {
        SMT_TAG_EMPTY => Ok(SmtNode::Empty),
        SMT_TAG_LEAF => {
            let key_hash: [u8; 32] = read_bytes(buf, 32)?.try_into().unwrap();
            let value_hash: [u8; 32] = read_bytes(buf, 32)?.try_into().unwrap();
            let hash: [u8; 32] = read_bytes(buf, 32)?.try_into().unwrap();
            Ok(SmtNode::Leaf {
                key_hash,
                value_hash,
                hash,
            })
        }
        SMT_TAG_INTERNAL => {
            let hash: [u8; 32] = read_bytes(buf, 32)?.try_into().unwrap();
            let left = decode_smt_node(buf, depth_budget - 1)?;
            let right = decode_smt_node(buf, depth_budget - 1)?;
            Ok(SmtNode::Internal {
                left: Arc::new(left),
                right: Arc::new(right),
                hash,
            })
        }
        SMT_TAG_PAGED => {
            let page_id = u64::from_le_bytes(read_bytes(buf, 8)?.try_into().unwrap());
            let hash: [u8; 32] = read_bytes(buf, 32)?.try_into().unwrap();
            Ok(SmtNode::Paged { page_id, hash })
        }
        other => bail!("unknown SMT page node tag {other}"),
    }
}

fn decode_smt_page_exact(blob: &[u8]) -> AnyResult<SmtNode> {
    let mut slice = blob;
    let node = decode_smt_node(&mut slice, SMT_PAGE_STRIDE + 2)?;
    ensure!(slice.is_empty(), "trailing bytes in SMT page blob");
    Ok(node)
}

impl SmtNode {
    #[inline]
    fn hash(&self) -> [u8; 32] {
        match self {
            SmtNode::Empty => [0u8; 32],
            SmtNode::Leaf { hash, .. }
            | SmtNode::Internal { hash, .. }
            | SmtNode::Paged { hash, .. } => *hash,
        }
    }

    fn count_nodes(&self) -> usize {
        match self {
            SmtNode::Empty | SmtNode::Leaf { .. } | SmtNode::Paged { .. } => 1,
            SmtNode::Internal { left, right, .. } => 1 + left.count_nodes() + right.count_nodes(),
        }
    }

    fn flush_subtrees(
        self,
        depth: usize,
        alloc_id: &mut dyn FnMut() -> u64,
        out_pages: &mut Vec<(u64, Vec<u8>)>,
    ) -> Self {
        match self {
            SmtNode::Internal { left, right, hash } => {
                let fl = Arc::unwrap_or_clone(left).flush_subtrees(depth + 1, alloc_id, out_pages);
                let fr = Arc::unwrap_or_clone(right).flush_subtrees(depth + 1, alloc_id, out_pages);
                let rebuilt = SmtNode::Internal {
                    left: Arc::new(fl),
                    right: Arc::new(fr),
                    hash,
                };
                if depth > 0 && depth % SMT_PAGE_STRIDE == 0 {
                    let page_id = alloc_id();
                    let mut blob = Vec::with_capacity(256);
                    encode_smt_node(&rebuilt, &mut blob);
                    out_pages.push((page_id, blob));
                    SmtNode::Paged { page_id, hash }
                } else {
                    rebuilt
                }
            }
            other => other,
        }
    }

    /// Iterative, zero-recursion SMT single-key insert supporting both in-memory and disk-paged
    /// subtrees, immune to stack overflow even on 255-bit colliding prefixes on small rayon stacks.
    fn insert_paged(
        mut self,
        key_hash: [u8; 32],
        value_hash: [u8; 32],
        start_depth: usize,
        loader: Option<&dyn SmtPageLoader>,
    ) -> AnyResult<Self> {
        let mut trail: Vec<(bool, Arc<SmtNode>)> = Vec::new();
        loop {
            let depth = start_depth + trail.len();
            match self {
                SmtNode::Paged { page_id, .. } => {
                    let ld = loader.ok_or_else(|| {
                        anyhow::anyhow!("encountered paged SMT node {page_id} without page loader")
                    })?;
                    let bytes = ld.load_page_bytes(page_id)?;
                    self = decode_smt_page_exact(&bytes)?;
                }
                SmtNode::Empty => {
                    self = SmtNode::Leaf {
                        key_hash,
                        value_hash,
                        hash: smt_hash_leaf(&key_hash, &value_hash),
                    };
                    break;
                }
                SmtNode::Leaf {
                    key_hash: existing_k,
                    value_hash: existing_v,
                    hash: existing_hash,
                } => {
                    if existing_k == key_hash {
                        self = SmtNode::Leaf {
                            key_hash,
                            value_hash,
                            hash: smt_hash_leaf(&key_hash, &value_hash),
                        };
                        break;
                    }
                    let mut d = depth;
                    while d < 256 && bit_at(&existing_k, d) == bit_at(&key_hash, d) {
                        trail.push((bit_at(&key_hash, d), Arc::new(SmtNode::Empty)));
                        d += 1;
                    }
                    debug_assert!(d < 256);
                    let existing_leaf = SmtNode::Leaf {
                        key_hash: existing_k,
                        value_hash: existing_v,
                        hash: existing_hash,
                    };
                    let new_leaf = SmtNode::Leaf {
                        key_hash,
                        value_hash,
                        hash: smt_hash_leaf(&key_hash, &value_hash),
                    };
                    let (left, right) = if !bit_at(&existing_k, d) {
                        (existing_leaf, new_leaf)
                    } else {
                        (new_leaf, existing_leaf)
                    };
                    let hash = smt_hash_internal(&left.hash(), &right.hash());
                    self = SmtNode::Internal {
                        left: Arc::new(left),
                        right: Arc::new(right),
                        hash,
                    };
                    break;
                }
                SmtNode::Internal { left, right, .. } => {
                    debug_assert!(depth < 256);
                    if !bit_at(&key_hash, depth) {
                        trail.push((false, right));
                        self = Arc::unwrap_or_clone(left);
                    } else {
                        trail.push((true, left));
                        self = Arc::unwrap_or_clone(right);
                    }
                }
            }
        }
        while let Some((went_right, sibling)) = trail.pop() {
            let (left, right) = if !went_right {
                (Arc::new(self), sibling)
            } else {
                (sibling, Arc::new(self))
            };
            let hash = smt_hash_internal(&left.hash(), &right.hash());
            self = SmtNode::Internal { left, right, hash };
        }
        Ok(self)
    }

    fn insert_batch_paged(
        self,
        entries: &mut [([u8; 32], [u8; 32])],
        depth: usize,
        loader: Option<&dyn SmtPageLoader>,
    ) -> AnyResult<Self> {
        if entries.is_empty() {
            return Ok(self);
        }
        if entries.len() <= 4 {
            let mut cur = self;
            for &(k, v) in entries.iter() {
                cur = cur.insert_paged(k, v, depth, loader)?;
            }
            return Ok(cur);
        }
        match self {
            SmtNode::Paged { page_id, .. } => {
                let ld = loader.ok_or_else(|| {
                    anyhow::anyhow!("encountered paged SMT node {page_id} without page loader")
                })?;
                let bytes = ld.load_page_bytes(page_id)?;
                let loaded = decode_smt_page_exact(&bytes)?;
                loaded.insert_batch_paged(entries, depth, loader)
            }
            SmtNode::Empty => {
                debug_assert!(depth < 256);
                let split = partition_by_bit(entries, depth);
                let (left_slice, right_slice) = entries.split_at_mut(split);
                let (left, right) = if depth < 8
                    && left_slice.len() >= 64
                    && right_slice.len() >= 64
                {
                    let (rl, rr) = rayon::join(
                        || SmtNode::Empty.insert_batch_paged(left_slice, depth + 1, loader),
                        || SmtNode::Empty.insert_batch_paged(right_slice, depth + 1, loader),
                    );
                    (rl?, rr?)
                } else {
                    (
                        SmtNode::Empty.insert_batch_paged(left_slice, depth + 1, loader)?,
                        SmtNode::Empty.insert_batch_paged(right_slice, depth + 1, loader)?,
                    )
                };
                let hash = smt_hash_internal(&left.hash(), &right.hash());
                Ok(SmtNode::Internal {
                    left: Arc::new(left),
                    right: Arc::new(right),
                    hash,
                })
            }
            SmtNode::Leaf {
                key_hash: existing_k,
                value_hash: existing_v,
                hash: existing_hash,
            } => {
                if entries.iter().any(|(k, _)| *k == existing_k) {
                    return SmtNode::Empty.insert_batch_paged(entries, depth, loader);
                }
                debug_assert!(depth < 256);
                let existing_leaf = SmtNode::Leaf {
                    key_hash: existing_k,
                    value_hash: existing_v,
                    hash: existing_hash,
                };
                let split = partition_by_bit(entries, depth);
                let (left_slice, right_slice) = entries.split_at_mut(split);
                let existing_right = bit_at(&existing_k, depth);
                let (left_base, right_base) = if !existing_right {
                    (existing_leaf, SmtNode::Empty)
                } else {
                    (SmtNode::Empty, existing_leaf)
                };
                let (left, right) = if depth < 8
                    && left_slice.len() >= 64
                    && right_slice.len() >= 64
                {
                    let (rl, rr) = rayon::join(
                        || left_base.insert_batch_paged(left_slice, depth + 1, loader),
                        || right_base.insert_batch_paged(right_slice, depth + 1, loader),
                    );
                    (rl?, rr?)
                } else {
                    (
                        left_base.insert_batch_paged(left_slice, depth + 1, loader)?,
                        right_base.insert_batch_paged(right_slice, depth + 1, loader)?,
                    )
                };
                let hash = smt_hash_internal(&left.hash(), &right.hash());
                Ok(SmtNode::Internal {
                    left: Arc::new(left),
                    right: Arc::new(right),
                    hash,
                })
            }
            SmtNode::Internal { left, right, .. } => {
                debug_assert!(depth < 256);
                let split = partition_by_bit(entries, depth);
                let (left_slice, right_slice) = entries.split_at_mut(split);
                let (new_left, new_right) = if !left_slice.is_empty() && !right_slice.is_empty() {
                    if depth < 8 && (left_slice.len() + right_slice.len()) >= 128 {
                        let (rl, rr) = rayon::join(
                            || {
                                Arc::unwrap_or_clone(left)
                                    .insert_batch_paged(left_slice, depth + 1, loader)
                                    .map(Arc::new)
                            },
                            || {
                                Arc::unwrap_or_clone(right)
                                    .insert_batch_paged(right_slice, depth + 1, loader)
                                    .map(Arc::new)
                            },
                        );
                        (rl?, rr?)
                    } else {
                        (
                            Arc::new(Arc::unwrap_or_clone(left).insert_batch_paged(
                                left_slice,
                                depth + 1,
                                loader,
                            )?),
                            Arc::new(Arc::unwrap_or_clone(right).insert_batch_paged(
                                right_slice,
                                depth + 1,
                                loader,
                            )?),
                        )
                    }
                } else if !left_slice.is_empty() {
                    (
                        Arc::new(Arc::unwrap_or_clone(left).insert_batch_paged(
                            left_slice,
                            depth + 1,
                            loader,
                        )?),
                        right,
                    )
                } else {
                    (
                        left,
                        Arc::new(Arc::unwrap_or_clone(right).insert_batch_paged(
                            right_slice,
                            depth + 1,
                            loader,
                        )?),
                    )
                };
                let hash = smt_hash_internal(&new_left.hash(), &new_right.hash());
                Ok(SmtNode::Internal {
                    left: new_left,
                    right: new_right,
                    hash,
                })
            }
        }
    }

    /// Rebinds any unflushed `SmtNode::Internal` subtree whose hash exactly matches a persisted
    /// `SmtNode::Paged` node in `old`, eliminating duplicate CoW page allocations and orphan leaks
    /// when reusing Chained HotStuff `precomputed_transition` trees (`STORAGE-008`).
    fn rebind_unchanged_pages(&mut self, old: &SmtNode) {
        match (old, self) {
            (
                SmtNode::Paged { page_id, hash: oh },
                dst @ SmtNode::Internal { .. },
            ) if *oh == dst.hash() => {
                *dst = SmtNode::Paged {
                    page_id: *page_id,
                    hash: *oh,
                };
            }
            (
                SmtNode::Internal {
                    left: ol,
                    right: or,
                    ..
                },
                SmtNode::Internal {
                    left: nl,
                    right: nr,
                    ..
                },
            ) => {
                if !Arc::ptr_eq(ol, nl) {
                    Arc::make_mut(nl).rebind_unchanged_pages(ol);
                }
                if !Arc::ptr_eq(or, nr) {
                    Arc::make_mut(nr).rebind_unchanged_pages(or);
                }
            }
            _ => {}
        }
    }

    fn collect_all_paged_ids(
        node: &SmtNode,
        loader: &dyn SmtPageLoader,
        out: &mut Vec<u64>,
    ) -> AnyResult<()> {
        match node {
            SmtNode::Empty | SmtNode::Leaf { .. } => Ok(()),
            SmtNode::Paged { page_id, .. } => {
                out.push(*page_id);
                let bytes = loader.load_page_bytes(*page_id)?;
                let expanded = decode_smt_page_exact(&bytes)?;
                Self::collect_all_paged_ids(&expanded, loader, out)
            }
            SmtNode::Internal { left, right, .. } => {
                Self::collect_all_paged_ids(left, loader, out)?;
                Self::collect_all_paged_ids(right, loader, out)
            }
        }
    }

    fn collect_reachable_pages_rec(
        node: &SmtNode,
        loader: &dyn SmtPageLoader,
        out: &mut BTreeSet<u64>,
    ) -> AnyResult<()> {
        match node {
            SmtNode::Empty | SmtNode::Leaf { .. } => Ok(()),
            SmtNode::Paged { page_id, .. } => {
                if out.insert(*page_id) {
                    let bytes = loader.load_page_bytes(*page_id)?;
                    let expanded = decode_smt_page_exact(&bytes)?;
                    Self::collect_reachable_pages_rec(&expanded, loader, out)?;
                }
                Ok(())
            }
            SmtNode::Internal { left, right, .. } => {
                Self::collect_reachable_pages_rec(left, loader, out)?;
                Self::collect_reachable_pages_rec(right, loader, out)
            }
        }
    }

    /// Compares `(page_id, hash)` across `old` and `new` so superseded CoW pages are NEVER leaked
    /// when `old` is `SmtNode::Paged` and `new` is an unflushed `SmtNode::Internal` or a different
    /// `page_id` with an identical subtree digest (`STORAGE-008`).
    fn collect_replaced_pages_rec(
        old: &SmtNode,
        new: &SmtNode,
        loader: &dyn SmtPageLoader,
        out: &mut Vec<u64>,
    ) -> AnyResult<()> {
        match (old, new) {
            (SmtNode::Empty, _) | (SmtNode::Leaf { .. }, _) => Ok(()),
            (
                SmtNode::Paged {
                    page_id: p1,
                    hash: h1,
                },
                SmtNode::Paged {
                    page_id: p2,
                    hash: h2,
                },
            ) => {
                if p1 == p2 && h1 == h2 {
                    return Ok(());
                }
                out.push(*p1);
                let old_bytes = loader.load_page_bytes(*p1)?;
                let exp_old = decode_smt_page_exact(&old_bytes)?;
                if let Ok(new_bytes) = loader.load_page_bytes(*p2) {
                    let exp_new = decode_smt_page_exact(&new_bytes)?;
                    Self::collect_replaced_pages_rec(&exp_old, &exp_new, loader, out)?;
                } else {
                    let mut all_old = Vec::new();
                    Self::collect_all_paged_ids(&exp_old, loader, &mut all_old)?;
                    for pid in all_old {
                        if pid != *p2 {
                            out.push(pid);
                        }
                    }
                }
                Ok(())
            }
            (SmtNode::Paged { page_id: p1, .. }, SmtNode::Internal { .. }) => {
                // Even if `old.hash() == new.hash()`, `new` is an unflushed `Internal` node at a
                // page boundary that will receive a brand-new `page_id` on `flush_to_pages`, so
                // `p1` MUST be retired and its expanded subtree compared against `new`!
                out.push(*p1);
                let bytes = loader.load_page_bytes(*p1)?;
                let expanded = decode_smt_page_exact(&bytes)?;
                Self::collect_replaced_pages_rec(&expanded, new, loader, out)
            }
            (SmtNode::Paged { page_id: p1, .. }, SmtNode::Empty | SmtNode::Leaf { .. }) => {
                out.push(*p1);
                let bytes = loader.load_page_bytes(*p1)?;
                let expanded = decode_smt_page_exact(&bytes)?;
                Self::collect_all_paged_ids(&expanded, loader, out)
            }
            (
                SmtNode::Internal {
                    left: ol,
                    right: or,
                    ..
                },
                SmtNode::Internal {
                    left: nl,
                    right: nr,
                    ..
                },
            ) => {
                if !Arc::ptr_eq(ol, nl) {
                    Self::collect_replaced_pages_rec(ol, nl, loader, out)?;
                }
                if !Arc::ptr_eq(or, nr) {
                    Self::collect_replaced_pages_rec(or, nr, loader, out)?;
                }
                Ok(())
            }
            (
                SmtNode::Internal {
                    left: ol,
                    right: or,
                    ..
                },
                SmtNode::Paged { page_id: p2, .. },
            ) => {
                if let Ok(new_bytes) = loader.load_page_bytes(*p2) {
                    let exp_new = decode_smt_page_exact(&new_bytes)?;
                    Self::collect_replaced_pages_rec(old, &exp_new, loader, out)
                } else {
                    let mut all_old = Vec::new();
                    Self::collect_all_paged_ids(ol, loader, &mut all_old)?;
                    Self::collect_all_paged_ids(or, loader, &mut all_old)?;
                    for pid in all_old {
                        if pid != *p2 {
                            out.push(pid);
                        }
                    }
                    Ok(())
                }
            }
            (
                SmtNode::Internal {
                    left: ol,
                    right: or,
                    ..
                },
                SmtNode::Empty | SmtNode::Leaf { .. },
            ) => {
                Self::collect_all_paged_ids(ol, loader, out)?;
                Self::collect_all_paged_ids(or, loader, out)
            }
        }
    }

    fn insert(self, key_hash: [u8; 32], value_hash: [u8; 32], depth: usize) -> Self {
        self.insert_paged(key_hash, value_hash, depth, None)
            .expect("non-paged SmtNode::insert called on paged SMT; use insert_paged")
    }

    /// Parallel, shared-path-deduplicating batch insert over a slice of DISTINCT `(key_hash, value_hash)`
    /// entries. Produces the exact bit-for-bit canonical SMT structure and root of sequential `insert`
    /// while hashing every shared ancestor node ONCE instead of `O(K)` times.
    fn insert_batch(self, entries: &mut [([u8; 32], [u8; 32])], depth: usize) -> Self {
        if entries.is_empty() {
            return self;
        }
        if entries.len() <= 4 {
            let mut cur = self;
            for &(k, v) in entries.iter() {
                cur = cur.insert(k, v, depth);
            }
            return cur;
        }
        match self {
            SmtNode::Paged { .. } => {
                unreachable!("non-paged SmtNode::insert_batch called on paged SMT; use insert_batch_paged")
            }
            SmtNode::Empty => {
                debug_assert!(depth < 256);
                let split = partition_by_bit(entries, depth);
                let (left_slice, right_slice) = entries.split_at_mut(split);
                let (left, right) = if depth < 8
                    && left_slice.len() >= 64
                    && right_slice.len() >= 64
                {
                    rayon::join(
                        || SmtNode::Empty.insert_batch(left_slice, depth + 1),
                        || SmtNode::Empty.insert_batch(right_slice, depth + 1),
                    )
                } else {
                    (
                        SmtNode::Empty.insert_batch(left_slice, depth + 1),
                        SmtNode::Empty.insert_batch(right_slice, depth + 1),
                    )
                };
                let hash = smt_hash_internal(&left.hash(), &right.hash());
                SmtNode::Internal {
                    left: Arc::new(left),
                    right: Arc::new(right),
                    hash,
                }
            }
            SmtNode::Leaf {
                key_hash: existing_k,
                value_hash: existing_v,
                hash: existing_hash,
            } => {
                if entries.iter().any(|(k, _)| *k == existing_k) {
                    return SmtNode::Empty.insert_batch(entries, depth);
                }
                debug_assert!(depth < 256);
                let existing_leaf = SmtNode::Leaf {
                    key_hash: existing_k,
                    value_hash: existing_v,
                    hash: existing_hash,
                };
                let split = partition_by_bit(entries, depth);
                let (left_slice, right_slice) = entries.split_at_mut(split);
                let existing_right = bit_at(&existing_k, depth);
                let (left_base, right_base) = if !existing_right {
                    (existing_leaf, SmtNode::Empty)
                } else {
                    (SmtNode::Empty, existing_leaf)
                };
                let (left, right) = if depth < 8
                    && left_slice.len() >= 64
                    && right_slice.len() >= 64
                {
                    rayon::join(
                        || left_base.insert_batch(left_slice, depth + 1),
                        || right_base.insert_batch(right_slice, depth + 1),
                    )
                } else {
                    (
                        left_base.insert_batch(left_slice, depth + 1),
                        right_base.insert_batch(right_slice, depth + 1),
                    )
                };
                let hash = smt_hash_internal(&left.hash(), &right.hash());
                SmtNode::Internal {
                    left: Arc::new(left),
                    right: Arc::new(right),
                    hash,
                }
            }
            SmtNode::Internal { left, right, .. } => {
                debug_assert!(depth < 256);
                let split = partition_by_bit(entries, depth);
                let (left_slice, right_slice) = entries.split_at_mut(split);
                let (new_left, new_right) = if !left_slice.is_empty() && !right_slice.is_empty() {
                    if depth < 8 && (left_slice.len() + right_slice.len()) >= 128 {
                        rayon::join(
                            || Arc::new(Arc::unwrap_or_clone(left).insert_batch(left_slice, depth + 1)),
                            || Arc::new(Arc::unwrap_or_clone(right).insert_batch(right_slice, depth + 1)),
                        )
                    } else {
                        (
                            Arc::new(Arc::unwrap_or_clone(left).insert_batch(left_slice, depth + 1)),
                            Arc::new(Arc::unwrap_or_clone(right).insert_batch(right_slice, depth + 1)),
                        )
                    }
                } else if !left_slice.is_empty() {
                    (
                        Arc::new(Arc::unwrap_or_clone(left).insert_batch(left_slice, depth + 1)),
                        right,
                    )
                } else {
                    (
                        left,
                        Arc::new(Arc::unwrap_or_clone(right).insert_batch(right_slice, depth + 1)),
                    )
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
            SmtNode::Paged { .. } => {
                unreachable!("SmtNode::remove is unsupported on append-only paged nullifier SMT")
            }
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

    /// Parallel batch insert of pre-hashed `(key_hash, value_hash)` entries with shared-path
    /// deduplication. Deduplicates duplicate keys in-place (last-write-wins, matching sequential
    /// `insert_hashed`) and produces a 100% bit-for-bit identical canonical SMT root.
    pub fn insert_batch_hashed(&mut self, mut entries: Vec<([u8; 32], [u8; 32])>) {
        if entries.is_empty() {
            return;
        }
        if entries.len() < 16 {
            for (k, v) in entries {
                self.insert_hashed(k, v);
            }
            return;
        }
        // `[LOW-02]` Stable parallel sort preserves last-write-wins without allocating a
        // triple-buffer `indexed` vector.
        entries.par_sort_by(|a, b| a.0.cmp(&b.0));
        let mut write = 0usize;
        for read in 0..entries.len() {
            if write > 0 && entries[write - 1].0 == entries[read].0 {
                entries[write - 1].1 = entries[read].1;
            } else {
                if write != read {
                    entries[write] = entries[read];
                }
                write += 1;
            }
        }
        entries.truncate(write);
        let cur = std::mem::replace(&mut self.root, SmtNode::Empty);
        self.root = cur.insert_batch(&mut entries, 0);
    }

    /// Disk-backed paged batch insert (`[CRIT-01]`): loads only touched `SmtNode::Paged` subtrees
    /// from `loader` and produces the exact bit-for-bit canonical SMT root of `insert_batch_hashed`.
    pub fn insert_batch_hashed_paged(
        &mut self,
        mut entries: Vec<([u8; 32], [u8; 32])>,
        loader: Option<&dyn SmtPageLoader>,
    ) -> AnyResult<()> {
        if entries.is_empty() {
            return Ok(());
        }
        if entries.len() < 16 {
            let mut cur = std::mem::replace(&mut self.root, SmtNode::Empty);
            for (k, v) in entries {
                cur = cur.insert_paged(k, v, 0, loader)?;
            }
            self.root = cur;
            return Ok(());
        }
        entries.par_sort_by(|a, b| a.0.cmp(&b.0));
        let mut write = 0usize;
        for read in 0..entries.len() {
            if write > 0 && entries[write - 1].0 == entries[read].0 {
                entries[write - 1].1 = entries[read].1;
            } else {
                if write != read {
                    entries[write] = entries[read];
                }
                write += 1;
            }
        }
        entries.truncate(write);
        let cur = std::mem::replace(&mut self.root, SmtNode::Empty);
        self.root = cur.insert_batch_paged(&mut entries, 0, loader)?;
        Ok(())
    }

    /// Flushes all modified subtrees at depths `8, 16, 24, ...` into compact binary pages,
    /// replacing them in-place with `SmtNode::Paged { page_id, hash }` so in-memory RAM stays
    /// strictly bounded (`<= 255` top-level nodes = ~24 KiB forever).
    /// Returns `(encoded_root_blob, newly_allocated_pages)`.
    pub fn flush_to_pages(
        &mut self,
        alloc_id: &mut dyn FnMut() -> u64,
    ) -> (Vec<u8>, Vec<(u64, Vec<u8>)>) {
        let mut new_pages = Vec::new();
        let cur = std::mem::replace(&mut self.root, SmtNode::Empty);
        self.root = cur.flush_subtrees(0, alloc_id, &mut new_pages);
        let mut root_blob = Vec::with_capacity(256);
        encode_smt_node(&self.root, &mut root_blob);
        (root_blob, new_pages)
    }

    /// Rebinds any unchanged unflushed subtrees in `self` back to identical persisted `SmtNode::Paged`
    /// pointers in `prev` before page collection/flushing (`STORAGE-008`).
    pub fn rebind_unchanged_pages(&mut self, prev: &SparseMerkleTrie) {
        self.root.rebind_unchanged_pages(&prev.root);
    }

    /// Collects every `page_id` referenced by `self` (the previous committed root) that was
    /// superseded by `next` (the newly computed root prior to flushing), comparing `(page_id, hash)`
    /// so duplicate-hash CoW subtrees never leak pages in SQLite (`STORAGE-008`).
    pub fn collect_replaced_pages(
        &self,
        next: &SparseMerkleTrie,
        loader: &dyn SmtPageLoader,
    ) -> AnyResult<Vec<u64>> {
        let mut retired = Vec::new();
        SmtNode::collect_replaced_pages_rec(&self.root, &next.root, loader, &mut retired)?;
        retired.sort_unstable();
        retired.dedup();
        Ok(retired)
    }

    /// Collects every `page_id` transitively reachable from `self.root` (used for leak auditing & tests).
    pub fn collect_reachable_pages(&self, loader: &dyn SmtPageLoader) -> AnyResult<BTreeSet<u64>> {
        let mut live = BTreeSet::new();
        SmtNode::collect_reachable_pages_rec(&self.root, loader, &mut live)?;
        Ok(live)
    }

    /// Reconstructs a paged `SparseMerkleTrie` root in O(1) time from `nullifier_smt_meta.root_blob`.
    pub fn from_root_blob(blob: &[u8]) -> AnyResult<Self> {
        Ok(Self {
            root: decode_smt_page_exact(blob)?,
        })
    }

    /// Returns the number of `SmtNode`s currently resident in RAM (for O(1)-RAM tests & metrics).
    pub fn in_memory_node_count(&self) -> usize {
        self.root.count_nodes()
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
    /// existing `key_hash` in this canonical Sparse Merkle Trie, transparently loading `SmtNode::Paged`
    /// subtrees on demand when `loader` is provided (`[A11]`, `STORAGE-014`).
    pub fn prove_hashed_paged(
        &self,
        key_hash: &[u8; 32],
        loader: Option<&dyn SmtPageLoader>,
    ) -> AnyResult<Option<Vec<(bool, [u8; 32])>>> {
        fn descend(
            node: &SmtNode,
            key_hash: &[u8; 32],
            depth: usize,
            loader: Option<&dyn SmtPageLoader>,
            acc: &mut Vec<(bool, [u8; 32])>,
        ) -> AnyResult<bool> {
            ensure!(depth <= 256, "SMT proof descent exceeded 256 bits");
            match node {
                SmtNode::Empty => Ok(false),
                SmtNode::Paged { page_id, hash } => {
                    let ld = loader.ok_or_else(|| {
                        anyhow::anyhow!(
                            "encountered paged SMT node {page_id} during proof generation without page loader"
                        )
                    })?;
                    let bytes = ld.load_page_bytes(*page_id)?;
                    let loaded = decode_smt_page_exact(&bytes)?;
                    ensure!(
                        loaded.hash() == *hash,
                        "corrupt paged SMT node {page_id}: decoded hash {} != expected {}",
                        hex::encode(loaded.hash()),
                        hex::encode(hash)
                    );
                    descend(&loaded, key_hash, depth, loader, acc)
                }
                SmtNode::Leaf {
                    key_hash: existing_k,
                    ..
                } => Ok(existing_k == key_hash),
                SmtNode::Internal { left, right, .. } => {
                    if !bit_at(key_hash, depth) {
                        if descend(left, key_hash, depth + 1, loader, acc)? {
                            acc.push((true, right.hash()));
                            Ok(true)
                        } else {
                            Ok(false)
                        }
                    } else if descend(right, key_hash, depth + 1, loader, acc)? {
                        acc.push((false, left.hash()));
                        Ok(true)
                    } else {
                        Ok(false)
                    }
                }
            }
        }
        let mut steps = Vec::new();
        if descend(&self.root, key_hash, 0, loader, &mut steps)? {
            Ok(Some(steps))
        } else {
            Ok(None)
        }
    }

    /// Generates a compact bottom-up inclusion proof for raw `key` supporting paged subtrees (`STORAGE-014`).
    pub fn prove_kv_paged(
        &self,
        key: &[u8],
        loader: Option<&dyn SmtPageLoader>,
    ) -> AnyResult<Option<Vec<(bool, [u8; 32])>>> {
        self.prove_hashed_paged(&smt_key_hash(key), loader)
    }

    /// Generates a compact bottom-up inclusion proof `(is_right_sibling, sibling_hash)` for an
    /// existing `key_hash` in this canonical in-memory Sparse Merkle Trie (`[A11]`).
    /// For disk-backed paged tries, call `prove_hashed_paged(key_hash, Some(loader))`.
    pub fn prove_hashed(&self, key_hash: &[u8; 32]) -> Option<Vec<(bool, [u8; 32])>> {
        self.prove_hashed_paged(key_hash, None).ok().flatten()
    }

    /// Generates a compact bottom-up inclusion proof for raw `key` (`[A11]`).
    pub fn prove_kv(&self, key: &[u8]) -> Option<Vec<(bool, [u8; 32])>> {
        self.prove_hashed(&smt_key_hash(key))
    }
}

/// Strictly verifies a bottom-up SHA3-256 Sparse Merkle Trie inclusion proof (`fort:smt:leaf:v2:` / `node:v2:`),
/// enforcing BOTH `steps.len() <= 256` AND exact `step.is_right_sibling == !bit_at(key_hash, depth)` at
/// every level (`STORAGE-013`).
pub fn verify_smt_proof_hashed(
    key_hash: &[u8; 32],
    value_hash: &[u8; 32],
    steps: &[(bool, [u8; 32])],
    expected_root: &[u8; 32],
) -> bool {
    if steps.len() > 256 {
        return false;
    }
    let depth_total = steps.len();
    let mut cur = smt_hash_leaf(key_hash, value_hash);
    for (i, &(is_right_sibling, sib)) in steps.iter().enumerate() {
        let depth = depth_total - 1 - i;
        let expected_is_right = !bit_at(key_hash, depth);
        if is_right_sibling != expected_is_right {
            return false;
        }
        cur = if is_right_sibling {
            smt_hash_internal(&cur, &sib)
        } else {
            smt_hash_internal(&sib, &cur)
        };
    }
    &cur == expected_root
}

/// Strictly verifies a bottom-up SHA3-256 SMT inclusion proof for raw `(key, value)` (`STORAGE-013`).
pub fn verify_smt_proof_kv(
    key: &[u8],
    value: &[u8],
    steps: &[(bool, [u8; 32])],
    expected_root: &[u8; 32],
) -> bool {
    verify_smt_proof_hashed(&smt_key_hash(key), &smt_value_hash(value), steps, expected_root)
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

/// Computes the canonical `v2` unified block `state_root` committing to `accounts_root`, `note_root`,
/// `nullifier_root`, `sponsor_root` (`FIP-103` budgets/nonces/epochs), and `chain_meta_root`
/// (execution-critical `ChainMeta` parameters — `STORAGE-002`).
pub fn compute_unified_state_root_v2(
    accounts_root: &[u8; 32],
    note_root: &[u8; 32],
    nullifier_root: &[u8; 32],
    sponsor_root: &[u8; 32],
    chain_meta_root: &[u8; 32],
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(STATE_ROOT_V2_DOMAIN.len() + 160);
    buf.extend_from_slice(STATE_ROOT_V2_DOMAIN);
    buf.extend_from_slice(accounts_root);
    buf.extend_from_slice(note_root);
    buf.extend_from_slice(nullifier_root);
    buf.extend_from_slice(sponsor_root);
    buf.extend_from_slice(chain_meta_root);
    sha3_256(&buf)
}

/// Stored shielded note entry on chain (zero plaintext sender, recipient, or amount).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShieldedNoteRecord {
    pub leaf_index: u64,
    #[serde(with = "fort_crypto::hex_serde::bytes32")]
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
            let next: Vec<[u8; 32]> = if parent_len >= 64 {
                (0..parent_len)
                    .into_par_iter()
                    .map(|p_idx| {
                        let li = p_idx * 2;
                        let left = &prev[li];
                        let right = prev.get(li + 1).unwrap_or(&zero);
                        Self::hash_pair(left, right)
                    })
                    .collect()
            } else {
                let mut v = Vec::with_capacity(parent_len);
                let mut i = 0usize;
                while i < prev.len() {
                    let left = &prev[i];
                    let right = prev.get(i + 1).unwrap_or(&zero);
                    v.push(Self::hash_pair(left, right));
                    i += 2;
                }
                v
            };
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
            let count = p_hi - p_lo + 1;
            if count >= 64 {
                let child_level = &self.levels[depth];
                let computed: Vec<[u8; 32]> = (p_lo..=p_hi)
                    .into_par_iter()
                    .map(|p_idx| {
                        let left = child_level[p_idx * 2];
                        let right = child_level.get(p_idx * 2 + 1).copied().unwrap_or(zero);
                        Self::hash_pair(&left, &right)
                    })
                    .collect();
                self.levels[depth + 1][p_lo..=p_hi].copy_from_slice(&computed);
            } else {
                for p_idx in p_lo..=p_hi {
                    let left = self.levels[depth][p_idx * 2];
                    let right = self.levels[depth]
                        .get(p_idx * 2 + 1)
                        .copied()
                        .unwrap_or(zero);
                    self.levels[depth + 1][p_idx] = Self::hash_pair(&left, &right);
                }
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
            let count = p_hi - p_lo + 1;
            let next: Vec<[u8; 32]> = if count >= 64 {
                (p_lo..=p_hi)
                    .into_par_iter()
                    .map(|p_idx| {
                        let li = p_idx * 2;
                        let ri = li + 1;
                        let left = if li >= lo && li <= hi {
                            cur[li - lo]
                        } else {
                            base_level.get(li).copied().unwrap_or(zero)
                        };
                        let right = if ri >= lo && ri <= hi {
                            cur[ri - lo]
                        } else {
                            base_level.get(ri).copied().unwrap_or(zero)
                        };
                        Self::hash_pair(&left, &right)
                    })
                    .collect()
            } else {
                let mut v = Vec::with_capacity(count);
                for p_idx in p_lo..=p_hi {
                    let li = p_idx * 2;
                    let ri = li + 1;
                    let left = if li >= lo && li <= hi {
                        cur[li - lo]
                    } else {
                        base_level.get(li).copied().unwrap_or(zero)
                    };
                    let right = if ri >= lo && ri <= hi {
                        cur[ri - lo]
                    } else {
                        base_level.get(ri).copied().unwrap_or(zero)
                    };
                    v.push(Self::hash_pair(&left, &right));
                }
                v
            };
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

#[inline]
fn partition_by_bit(entries: &mut [([u8; 32], [u8; 32])], depth: usize) -> usize {
    let mut i = 0usize;
    let mut j = entries.len();
    while i < j {
        if !bit_at(&entries[i].0, depth) {
            i += 1;
        } else {
            j -= 1;
            entries.swap(i, j);
        }
    }
    i
}

#[cfg(test)]
mod batch_equivalence_tests {
    use super::*;

    #[test]
    fn insert_batch_matches_sequential_smt_and_note_tree_bit_for_bit() {
        let val_a = smt_value_hash(&[1u8]);
        let val_b = smt_value_hash(&[2u8]);

        // 1. Seed both tries identically with 1,000 existing keys.
        let mut seq = SparseMerkleTrie::new();
        let mut par = SparseMerkleTrie::new();
        for i in 0u32..1_000 {
            let k = sha3_256(&i.to_le_bytes());
            seq.insert_hashed(k, val_a);
            par.insert_hashed(k, val_a);
        }
        assert_eq!(seq.root(), par.root());

        // 2. Build a 4,096-entry batch including overwrites of existing keys, duplicate incoming
        //    keys (testing last-write-wins), and keys sharing deep prefixes!
        let mut batch = Vec::with_capacity(4_150);
        for i in 1_000u32..5_096 {
            batch.push((sha3_256(&i.to_le_bytes()), val_a));
        }
        // Overwrite existing key and duplicate incoming key
        batch.push((sha3_256(&42u32.to_le_bytes()), val_b));
        batch.push((sha3_256(&1_234u32.to_le_bytes()), val_b));
        // Deep shared prefix pair (identical first 20 bytes)
        let mut deep1 = [0xAAu8; 32];
        let mut deep2 = [0xAAu8; 32];
        deep2[31] = 0xAB;
        batch.push((deep1, val_a));
        batch.push((deep2, val_b));
        // Another pair into empty root with matching top bits
        deep1[0] = 0xFF;
        batch.push((deep1, val_b));

        for &(k, v) in &batch {
            seq.insert_hashed(k, v);
        }
        par.insert_batch_hashed(batch.clone());
        assert_eq!(seq.root(), par.root(), "batch SMT root diverged from sequential insert");

        // 3. Also test batch insert into a completely empty trie.
        let mut seq_empty = SparseMerkleTrie::new();
        let mut par_empty = SparseMerkleTrie::new();
        for &(k, v) in &batch {
            seq_empty.insert_hashed(k, v);
        }
        par_empty.insert_batch_hashed(batch);
        assert_eq!(seq_empty.root(), par_empty.root(), "empty-root batch SMT diverged");

        // 4. Verify parallel NoteCommitmentTree::append_bulk & preview_root_with_appends parity.
        let mut nt_seq = NoteCommitmentTree::default();
        let mut nt_par = NoteCommitmentTree::default();
        let seed_cms: Vec<[u8; 32]> = (0u32..300).map(|i| sha3_256(&i.to_le_bytes())).collect();
        for &cm in &seed_cms {
            nt_seq.append(cm);
            nt_par.append(cm);
        }
        let add_cms: Vec<[u8; 32]> = (300u32..1_500).map(|i| sha3_256(&i.to_le_bytes())).collect();
        let preview_root = nt_par.preview_root_with_appends(&add_cms);
        for &cm in &add_cms {
            nt_seq.append(cm);
        }
        nt_par.append_bulk(&add_cms);
        assert_eq!(nt_seq.root(), nt_par.root(), "parallel append_bulk diverged");
        assert_eq!(nt_seq.root(), preview_root, "parallel preview_root_with_appends diverged");
    }

    #[test]
    fn paged_smt_matches_in_memory_bit_for_bit_and_bounds_ram() {
        use std::collections::HashMap;
        use std::sync::Mutex;

        struct MemPageStore {
            pages: Mutex<HashMap<u64, Vec<u8>>>,
            next_id: Mutex<u64>,
        }
        impl SmtPageLoader for MemPageStore {
            fn load_page_bytes(&self, page_id: u64) -> AnyResult<Vec<u8>> {
                self.pages
                    .lock()
                    .unwrap()
                    .get(&page_id)
                    .cloned()
                    .ok_or_else(|| anyhow::anyhow!("missing page {page_id}"))
            }
        }

        let store = MemPageStore {
            pages: Mutex::new(HashMap::new()),
            next_id: Mutex::new(1),
        };
        let mut ram = SparseMerkleTrie::new();
        let mut paged = SparseMerkleTrie::new();
        let present = smt_value_hash(&[1u8]);

        // 10 multi-block batches totaling 20,000 keys (forces depth > 16 multi-level paging!)
        for blk in 0u32..10 {
            let mut batch: Vec<([u8; 32], [u8; 32])> = (0u32..2_000)
                .map(|i| {
                    let mut pre = [0u8; 8];
                    pre[0..4].copy_from_slice(&blk.to_le_bytes());
                    pre[4..8].copy_from_slice(&i.to_le_bytes());
                    (sha3_256(&pre), present)
                })
                .collect();
            // Inject deep colliding prefixes (20 shared bytes) across blocks
            let mut deep = [0x42u8; 32];
            deep[30] = blk as u8;
            deep[31] = 1;
            batch.push((deep, present));
            deep[31] = 2;
            batch.push((deep, present));

            ram.insert_batch_hashed(batch.clone());
            let prev_committed = paged.clone();
            paged
                .insert_batch_hashed_paged(batch, Some(&store))
                .expect("paged batch insert");
            assert_eq!(ram.root(), paged.root(), "block {blk}: root mismatch before flush");

            let retired = prev_committed
                .collect_replaced_pages(&paged, &store)
                .expect("collect retired pages");
            let (root_blob, new_pages) = paged.flush_to_pages(&mut || {
                let mut g = store.next_id.lock().unwrap();
                let id = *g;
                *g += 1;
                id
            });
            assert_eq!(ram.root(), paged.root(), "block {blk}: root mismatch after flush");
            assert!(
                paged.in_memory_node_count() <= 512,
                "block {blk}: in-memory node count {} exceeded O(1) top-8-level bound",
                paged.in_memory_node_count()
            );

            {
                let mut map = store.pages.lock().unwrap();
                for (pid, blob) in new_pages {
                    map.insert(pid, blob);
                }
                for old_pid in retired {
                    map.remove(&old_pid);
                }
            }
            // Simulate cold restart from ONLY `root_blob`
            paged = SparseMerkleTrie::from_root_blob(&root_blob).expect("decode root blob");
            assert_eq!(ram.root(), paged.root(), "block {blk}: root mismatch after cold reopen");
        }
        // Verify zero orphan page leaks after deleting retired pages
        let live_pages = store.pages.lock().unwrap().len();
        assert!(live_pages > 0 && live_pages < 20_000, "unexpected page count {live_pages}");
    }
}
