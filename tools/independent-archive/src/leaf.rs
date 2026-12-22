//! Shared by the independent leaf prover and the cold verifier.
//! Union sorts sibling claims. Commit the slot inside the verified statement.
use super::statement::{Encoded, MAX_ROWS};
use sha2::{Digest, Sha256};

pub(crate) fn journal(
    total: usize,
    slot: usize,
    statement: &Encoded,
    witness: [u8; 32],
) -> [u8; 32] {
    assert!((2..=MAX_ROWS).contains(&total) && slot < total);
    let mut h = Sha256::new();
    h.update(b"fort:4099:v6:wallet-leaf:v1:");
    h.update((total as u32).to_le_bytes());
    h.update((slot as u32).to_le_bytes());
    h.update(statement);
    h.update(witness);
    h.finalize().into()
}
