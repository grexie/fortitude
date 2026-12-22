#![no_main]
// This image verifies one existing public Winterfell proof. It has no
// aggregation, recursion, private input or alternate verification mode.
#[path = "../../../src/cached.rs"]
mod cached;
#[path = "../../../src/leaf.rs"]
mod leaf;
#[allow(dead_code)]
#[path = "../../../src/statement.rs"]
mod statement;
use risc0_zkvm::guest::env;
use statement::*;
risc0_zkvm::guest::entry!(main);

fn word() -> usize {
    let mut bytes = [0; 4];
    env::read_slice(&mut bytes);
    u32::from_le_bytes(bytes) as usize
}

fn main() {
    let count = word();
    let slot = word();
    assert!((2..=MAX_ROWS).contains(&count) && slot < count);
    let mut raw = [0; INPUT_LEN];
    env::read_slice(&mut raw);
    let public = decode(&raw).expect("invalid statement");
    let size = word();
    assert!((1..=MAX_PROOF).contains(&size));
    let mut proof = vec![0; size];
    env::read_slice(&mut proof);
    assert!(cached::verify(&proof, public), "wallet proof rejected");
    env::commit_slice(&leaf::journal(count, slot, &raw, witness_hash(&proof)));
}
