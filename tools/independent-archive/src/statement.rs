//! Shared canonical encoding. The guest receives only public inputs and existing
//! financial transaction proofs. It never receives keys, note openings or traces.
use fort_zk::{bytes32_to_felts_strict, felts_to_bytes32, ShieldedStarkPublicInputs as Inputs};
use sha2::{Digest, Sha256};
use sha3::Sha3_256;
pub const MAX_ROWS: usize = 1024;
pub const MAX_PROOF: usize = 512 * 1024;
pub const INPUT_LEN: usize = 12 * 32 + 1;
pub type Encoded = [u8; INPUT_LEN];

pub fn encode(x: &Inputs) -> Encoded {
    let mut out = [0u8; INPUT_LEN];
    let fields = [
        x.anchor_root,
        x.nullifiers[0],
        x.nullifiers[1],
        x.output_commitments[0],
        x.output_commitments[1],
        x.attached_value_commitment,
        x.fee_limbs,
        x.asset_id,
        x.target_contract,
        x.caller_tag,
        x.disclosed_limbs,
        x.pub_inputs_digest,
    ];
    for (dst, f) in out.chunks_exact_mut(32).zip(fields) {
        dst.copy_from_slice(&felts_to_bytes32(&f));
    }
    out[INPUT_LEN - 1] = u8::from(x.has_disclosed_value);
    out
}
pub fn decode(buf: &Encoded) -> Result<Inputs, String> {
    let f = |n: usize| bytes32_to_felts_strict(buf[32 * n..32 * n + 32].try_into().unwrap());
    let x = Inputs {
        anchor_root: f(0)?,
        nullifiers: [f(1)?, f(2)?],
        output_commitments: [f(3)?, f(4)?],
        attached_value_commitment: f(5)?,
        fee_limbs: f(6)?,
        asset_id: f(7)?,
        target_contract: f(8)?,
        caller_tag: f(9)?,
        disclosed_limbs: f(10)?,
        pub_inputs_digest: f(11)?,
        has_disclosed_value: buf[INPUT_LEN - 1] == 1,
    };
    if x.nullifiers[0] == x.nullifiers[1] || encode(&x) != *buf {
        return Err("invalid public inputs".into());
    }
    Ok(x)
}
/// Match TxWitness::Shielded::digest for v2.
pub fn witness_hash(proof: &[u8]) -> [u8; 32] {
    assert!((1..=MAX_PROOF).contains(&proof.len()));
    let mut d = Sha3_256::new();
    d.update(b"fort:tx:wit:v2:");
    d.update([1, 2]);
    d.update((proof.len() as u32).to_le_bytes());
    d.update(proof);
    d.finalize().into()
}
pub struct Transcript {
    h: Sha256,
    remaining: usize,
}
impl Transcript {
    pub fn new(n: usize) -> Self {
        assert!((1..=MAX_ROWS).contains(&n));
        let mut h = Sha256::new();
        h.update(b"fort:independent:v1:winterfell-v2:");
        h.update((n as u32).to_le_bytes());
        Self { h, remaining: n }
    }
    pub fn push(&mut self, input: &Encoded, witness: [u8; 32]) {
        assert!(self.remaining > 0);
        self.h.update(input);
        self.h.update(witness);
        self.remaining -= 1;
    }
    pub fn finish(self) -> [u8; 32] {
        assert_eq!(self.remaining, 0);
        self.h.finalize().into()
    }
}
