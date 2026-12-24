use serde::{Deserialize, Serialize};

fn default_poseidon2_base() -> u64 {
    180
}
fn default_poseidon2_per_perm() -> u64 {
    90
}
fn default_verify_stark_base() -> u64 {
    65_000
}
fn default_verify_stark_per_kib() -> u64 {
    500
}
fn default_verify_l2_per_weight() -> u64 {
    15_000
}
fn default_delegate_call_base() -> u64 {
    2_600
}

/// Calibrated deterministic fuel schedule for `solid:crypto-pq` and `FIP-1967` host calls.
///
/// Every call deducts an exact fixed integer fuel cost from the caller's Wasmtime `Store`
/// so post-quantum verification and delegate execution cannot be used to DoS validators.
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
    /// FIP-114 Level 1: base fuel for KoalaBear width-16 Poseidon2 sponge/compress.
    #[serde(default = "default_poseidon2_base")]
    pub poseidon2_base: u64,
    /// FIP-114 Level 1: per-permutation fuel for Poseidon2-16 (each 24-byte/8-felt block).
    #[serde(default = "default_poseidon2_per_perm")]
    pub poseidon2_per_perm: u64,
    /// FIP-114 Level 1: base fuel for host Plonky3 STARK verification (`zk.verify`).
    #[serde(default = "default_verify_stark_base")]
    pub verify_stark_base: u64,
    /// FIP-114 Level 1: per-KiB fuel over `(proof.len() + public_inputs.len())`.
    #[serde(default = "default_verify_stark_per_kib")]
    pub verify_stark_per_kib: u64,
    /// FIP-114 Level 2 (V9+): additional deterministic fuel per circuit `proof_weight` unit
    /// (`weight = 1 << (log_rows - 8)` so heavier 1,024/2,048-row circuits pay proportionally more gas).
    #[serde(default = "default_verify_l2_per_weight")]
    pub verify_l2_per_weight: u64,
    /// FIP-1967: base fuel for deterministic host `delegate-call` invocation.
    #[serde(default = "default_delegate_call_base")]
    pub delegate_call_base: u64,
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
            shielded_proof_verify: 75_000,
            poseidon2_base: default_poseidon2_base(),
            poseidon2_per_perm: default_poseidon2_per_perm(),
            verify_stark_base: default_verify_stark_base(),
            verify_stark_per_kib: default_verify_stark_per_kib(),
            verify_l2_per_weight: default_verify_l2_per_weight(),
            delegate_call_base: default_delegate_call_base(),
        }
    }
}

impl PqFuelSchedule {
    pub fn sha3_256_cost(&self, len: usize) -> u64 {
        let kib = len.div_ceil(1024) as u64;
        self.sha3_256_base
            .saturating_add(kib.saturating_mul(self.sha3_256_per_kib))
    }

    pub fn blake3_cost(&self, len: usize) -> u64 {
        let kib = len.div_ceil(1024) as u64;
        self.blake3_base
            .saturating_add(kib.saturating_mul(self.blake3_per_kib))
    }

    /// Deterministic fuel cost for `poseidon2-hash(data)` (8 × 3-byte = 24 bytes per permutation).
    pub fn poseidon2_hash_cost(&self, len: usize) -> u64 {
        let felts = 2usize.saturating_add(len.div_ceil(3));
        let perms = felts.div_ceil(8).max(1) as u64;
        self.poseidon2_base
            .saturating_add(perms.saturating_mul(self.poseidon2_per_perm))
    }

    /// Deterministic fuel cost for single-permutation `poseidon2-compress(left, right)`.
    pub fn poseidon2_compress_cost(&self) -> u64 {
        self.poseidon2_base.saturating_add(self.poseidon2_per_perm)
    }

    /// Deterministic fuel cost for `verify-stark(verifier_id, proof, public_inputs)`.
    pub fn verify_stark_cost(&self, total_bytes: usize) -> u64 {
        let kib = total_bytes.div_ceil(1024) as u64;
        self.verify_stark_base
            .saturating_add(kib.saturating_mul(self.verify_stark_per_kib))
    }

    /// Deterministic fuel cost for `FIP-114` Level 2 `verify-stark` scaling with `proof_weight`.
    pub fn verify_l2_stark_cost(&self, proof_weight: u16, total_bytes: usize) -> u64 {
        let weight = u64::from(proof_weight.max(1));
        self.verify_stark_cost(total_bytes)
            .saturating_add(weight.saturating_mul(self.verify_l2_per_weight))
    }
}
