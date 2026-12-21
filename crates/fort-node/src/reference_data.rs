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
