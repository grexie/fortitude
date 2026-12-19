use serde::{Deserialize, Serialize};

/// Calibrated deterministic fuel schedule for `solid:crypto-pq` host calls.
///
/// Every call deducts an exact fixed integer fuel cost from the caller's Wasmtime `Store`
/// so post-quantum verification cannot be used to DoS validators.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqFuelSchedule {
    pub sha3_256_base: u64,
    pub sha3_256_per_kib: u64,
    pub blake3_base: u64,
    pub blake3_per_kib: u64,
    pub ml_dsa_65_verify: u64,
    pub ml_dsa_87_verify: u64,
    pub slh_dsa_verify: u64,
    pub verify_note_commitment: u64,
    pub shielded_proof_verify: u64,
}

impl Default for PqFuelSchedule {
    fn default() -> Self {
        Self {
            sha3_256_base: 400,
            sha3_256_per_kib: 120,
            blake3_base: 250,
            blake3_per_kib: 60,
            ml_dsa_65_verify: 18_000,
            ml_dsa_87_verify: 28_000,
            slh_dsa_verify: 85_000,
            verify_note_commitment: 600,
            shielded_proof_verify: 24_000,
        }
    }
}

impl PqFuelSchedule {
    pub fn sha3_256_cost(&self, len: usize) -> u64 {
        let kib = ((len + 1023) / 1024) as u64;
        self.sha3_256_base
            .saturating_add(kib.saturating_mul(self.sha3_256_per_kib))
    }

    pub fn blake3_cost(&self, len: usize) -> u64 {
        let kib = ((len + 1023) / 1024) as u64;
        self.blake3_base
            .saturating_add(kib.saturating_mul(self.blake3_per_kib))
    }
}
