//! Independent input checks for the FIP-106 research profile.
//! These functions authenticate the data tree only. No binding profile exists.
//! Pin: rust-fil-proofs 4412ffd917d59c017c08aecf42801ee45588539d,
//! stacked/vanilla/params.rs::generate_replica_id, filecoin-hashers/src/sha256.rs.
use sha2::{Digest, Sha256};

pub const DATA_DEPTH: usize = 30;
pub const GRAPH_SEED: [u8; 32] = {
    let mut s = [0; 32];
    s[0] = 8;
    s
};

fn fr32(mut hash: [u8; 32]) -> [u8; 32] {
    hash[31] &= 0x3f;
    hash
}

pub fn replica_id(
    provider: &[u8; 32],
    sector: u64,
    ticket: &[u8; 32],
    comm_d: &[u8; 32],
) -> [u8; 32] {
    fr32(
        Sha256::new()
            .chain_update(provider)
            .chain_update(sector.to_be_bytes())
            .chain_update(ticket)
            .chain_update(comm_d)
            .chain_update(GRAPH_SEED)
            .finalize()
            .into(),
    )
}

fn parent(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    fr32(
        Sha256::new()
            .chain_update(left)
            .chain_update(right)
            .finalize()
            .into(),
    )
}

/// Compute the root of 2^30 identical padded zero leaves in 30 operations.
/// This is a commitment calculation. No physical capacity is inferred.
pub fn reserved_comm_d() -> [u8; 32] {
    (0..DATA_DEPTH).fold([0; 32], |node, _| parent(&node, &node))
}

pub fn verify_source(
    root: &[u8; 32],
    index: u32,
    mut leaf: [u8; 32],
    path: &[[u8; 32]; DATA_DEPTH],
) -> bool {
    if index >= 1 << DATA_DEPTH || leaf[31] > 63 {
        return false;
    }
    for (level, other) in path.iter().enumerate() {
        if other[31] > 63 {
            return false;
        }
        leaf = if (index >> level) & 1 == 0 {
            parent(&leaf, other)
        } else {
            parent(other, &leaf)
        };
    }
    &leaf == root
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reference_inputs() {
        assert_eq!(
            hex::encode(replica_id(&[1; 32], 42, &[2; 32], &[3; 32])),
            "f050b35daef7ee40858ab23c9524b8336e2e378fb5bc867f02d07bc59f5fc43a"
        );
        assert_eq!(
            hex::encode(reserved_comm_d()),
            "077e5fde35c50a9303a55009e3498a4ebedff39c42b710b730d8ec7ac7afa63e"
        );
        let mut node = [0; 32];
        let path = std::array::from_fn(|_| {
            let prev = node;
            node = parent(&node, &node);
            prev
        });
        assert!(verify_source(&node, (1 << 30) - 1, [0; 32], &path));
        assert!(!verify_source(&node, 1 << 30, [0; 32], &path));
        assert!(!verify_source(&node, 0, [1; 32], &path));
        let mut asymmetric = path;
        asymmetric[0] = [1; 32];
        let root = asymmetric
            .iter()
            .fold([0; 32], |left, right| parent(&left, right));
        assert!(verify_source(&root, 0, [0; 32], &asymmetric));
        assert!(!verify_source(&root, 1, [0; 32], &asymmetric));
    }
}

/// One canonical Fr32 group, matching rust-fil-proofs fr32/src/reader.rs.
/// Each little-endian field element carries 254 consecutive input bits.
pub fn pack_fr32(raw: &[u8; 127]) -> [[u8; 32]; 4] {
    std::array::from_fn(|n| {
        let mut out = [0u8; 32];
        for (j, byte) in out.iter_mut().enumerate() {
            let bit = 254 * n + 8 * j;
            let low = raw[bit / 8] as u16;
            let high = raw.get(bit / 8 + 1).copied().unwrap_or(0) as u16;
            *byte = ((low | (high << 8)) >> (bit % 8)) as u8;
        }
        fr32(out)
    })
}

const PADDED_BYTES: u64 = 1 << 35;
type Node = [u8; 32];

/// O(depth) memory for the sector tree. Large gaps use the canonical zero
/// subtrees. No zero-filled sector is allocated or counted as physical data.
struct Frontier {
    slots: [Option<Node>; DATA_DEPTH + 1],
    zeros: [Node; DATA_DEPTH + 1],
    next: u64,
}

impl Frontier {
    fn new() -> Self {
        let mut zeros = [[0; 32]; DATA_DEPTH + 1];
        for d in 1..=DATA_DEPTH {
            zeros[d] = parent(&zeros[d - 1], &zeros[d - 1]);
        }
        Self {
            slots: [None; DATA_DEPTH + 1],
            zeros,
            next: 0,
        }
    }

    fn append(&mut self, mut level: usize, mut hash: Node) {
        self.next += 1u64 << level;
        while let Some(left) = self.slots[level].take() {
            hash = parent(&left, &hash);
            level += 1;
        }
        self.slots[level] = Some(hash);
    }

    fn pad(&mut self, target: u64) {
        while self.next < target {
            let d = self
                .next
                .trailing_zeros()
                .min(63 - (target - self.next).leading_zeros());
            self.append(d as usize, self.zeros[d as usize]);
        }
    }
}

/// Ordered, already authenticated FIP-108 placements for one provider's sector.
/// Offsets count padded bytes. Callers must supply the finalised manifest's
/// expected identifiers, range lengths and FIP-113 roots, never provider claims.
#[derive(Clone, Copy)]
pub struct ArchivePiece<'a> {
    pub segment: Node,
    pub shard: u16,
    pub offset: u64,
    pub useful_len: u64,
    pub root: Node,
    pub bytes: &'a [u8],
}

/// Compute the data root only (using default 4 KiB FIP-113 chunking). Membership, payment and seals are separate.
pub fn archive_comm_d(pieces: &[ArchivePiece<'_>]) -> anyhow::Result<Node> {
    archive_comm_d_with_chunk_bytes(pieces, crate::archive_service::DEFAULT_ARCHIVE_CHUNK_BYTES)
}

/// Parameterized `archive_comm_d` verifying each shard's FIP-113 Merkle root with `chunk_bytes` (`STORAGE-007`).
pub fn archive_comm_d_with_chunk_bytes(
    pieces: &[ArchivePiece<'_>],
    chunk_bytes: usize,
) -> anyhow::Result<Node> {
    use anyhow::ensure;
    ensure!(chunk_bytes > 0, "chunk_bytes must be > 0");
    ensure!(!pieces.is_empty(), "empty archive assignment");
    let mut seen = std::collections::BTreeSet::new();
    let mut tree = Frontier::new();
    for p in pieces {
        ensure!(
            p.shard < 10 && seen.insert((p.segment, p.shard)),
            "invalid or duplicate placement"
        );
        ensure!(
            p.useful_len > 0 && p.useful_len == p.bytes.len() as u64,
            "wrong raw length"
        );
        ensure!(
            p.offset % 128 == 0 && p.offset >= tree.next * 32 && p.offset < PADDED_BYTES,
            "unaligned or overlapping range"
        );
        ensure!(
            p.useful_len.div_ceil(127) <= (PADDED_BYTES - p.offset) / 128,
            "sector overflow"
        );
        ensure!(
            crate::archive::fip113_merkle_root_chunks(p.bytes, chunk_bytes).0 == p.root,
            "wrong shard root"
        );
        tree.pad(p.offset / 32);
        for chunk in p.bytes.chunks(127) {
            let mut block = [0; 127];
            block[..chunk.len()].copy_from_slice(chunk);
            for leaf in pack_fr32(&block) {
                tree.append(0, leaf);
            }
        }
    }
    tree.pad(1 << DATA_DEPTH);
    Ok(tree.slots[DATA_DEPTH].expect("exactly one full tree"))
}

#[cfg(test)]
mod archive_tests {
    use super::*;
    #[test]
    fn range_boundaries_and_padding() {
        assert_eq!(pack_fr32(&[255; 127]), [fr32([255; 32]); 4]);
        let raw: Vec<u8> = (0..255).collect();
        let tail = [255; 127];
        let a = ArchivePiece {
            segment: [1; 32],
            shard: 3,
            offset: 128,
            useful_len: 255,
            root: crate::archive::fip113_merkle_root_chunks(&raw, 4096).0,
            bytes: &raw,
        };
        let b = ArchivePiece {
            segment: [2; 32],
            shard: 3,
            offset: PADDED_BYTES - 128,
            useful_len: 127,
            root: crate::archive::fip113_merkle_root_chunks(&tail, 4096).0,
            bytes: &tail,
        };
        // Independent bit-integer packing and sparse-map reduction.
        assert_eq!(
            hex::encode(archive_comm_d(&[a, b]).unwrap()),
            "a5904e708d6274b074028ae63ac18d69d8f59709c18a835b71a8870263ca410c"
        );
        for bad in [
            ArchivePiece { offset: 384, ..b },
            ArchivePiece { offset: 513, ..b },
            ArchivePiece {
                offset: PADDED_BYTES,
                ..b
            },
            ArchivePiece { root: a.root, ..b },
            ArchivePiece {
                useful_len: 126,
                ..b
            },
            ArchivePiece {
                segment: a.segment,
                ..b
            },
            ArchivePiece { shard: 10, ..b },
        ] {
            assert!(archive_comm_d(&[a, bad]).is_err());
        }
        assert!(archive_comm_d(&[b, a]).is_err());
        assert!(archive_comm_d(&[ArchivePiece {
            offset: b.offset,
            ..a
        }])
        .is_err());
        let zeros = [0; 128];
        let z = ArchivePiece {
            bytes: &zeros,
            useful_len: 128,
            root: crate::archive::fip113_merkle_root_chunks(&zeros, 4096).0,
            ..a
        };
        assert_eq!(archive_comm_d(&[z]).unwrap(), reserved_comm_d());
    }
}
