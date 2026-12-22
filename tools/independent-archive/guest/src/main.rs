#![no_main]
#[path = "../../src/cached.rs"]
mod cached;
#[path = "../../src/statement.rs"]
mod statement;
use risc0_zkvm::guest::env;
use statement::*;
risc0_zkvm::guest::entry!(main);
fn word() -> usize {
    let mut x = [0u8; 4];
    env::read_slice(&mut x);
    u32::from_le_bytes(x) as usize
}
fn main() {
    let n = word();
    let mut transcript = Transcript::new(n);
    for _ in 0..n {
        let mut raw = [0; INPUT_LEN];
        env::read_slice(&mut raw);
        let public = decode(&raw).expect("invalid statement");
        let len = word();
        assert!((1..=MAX_PROOF).contains(&len));
        let mut proof = vec![0u8; len];
        env::read_slice(&mut proof);
        assert!(cached::verify(&proof, public), "invalid individual proof");
        transcript.push(&raw, witness_hash(&proof));
    }
    env::commit_slice(&transcript.finish());
}
