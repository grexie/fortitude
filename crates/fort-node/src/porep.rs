//! FIP-106 v2 Proof-of-Replication (`PoRep`) Envelope Codecs & Durable Admission Engine (`[A08]`).
//!
//! Persists 100% of uniqueness and lifecycle state atomically in `Arc<dyn StateProvider>`
//! (SQLite or Memory) under `FIP106_REGISTRY_ADDRESS` so fresh processes reload:
//! - strictly increasing per-provider `sector_number` high-water marks (`hw:<provider>`),
//! - permanently reserved `comm_r` roots across ALL providers including expired/retired (`res_r:<comm_r>`),
//! - authorized Archive Capacity (`AC`) assignments (`asgn:<assignment_id>`),
//! - registered proof profiles (`prof:<profile>`),
//! - pending replacement exclusivity (`pend_rep:<pred_pc_id>`),
//! - exact challenge/expiry heights and sector status (`pc:<pc_id>`),
//! - single-lineage credit accounting (`lin:<lineage_id>`, `lin_count`).
//!
//! NOTE: Observation/draft module only; binding storage weight, rewards, and penalties remain
//! inactive on live Chain `4080`.

use anyhow::{bail, ensure, Result};
use fort_crypto::{
    fip106_replica_id, sha3_256, shake256_xof, validate_fip106_sector_comm_d,
    verify_koala_sdr_seal_batch_for_protocol, verify_koala_sdr_seal_for_protocol, verify_signature,
    Address, KoalaSdrBatchProof, KoalaStorageSealSampleOpening, SigAlg,
    KOALA_SDR_MIN_ADMISSION_SAMPLES, KOALA_SDR_SAMPLES_PER_PROOF, KOALA_SEAL_SAMPLES,
};
use fort_state::{StateProvider, StateWriteBatch};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::Arc;

/// Maximum SHAKE256 index draws used by FIP-106 §3.2 PoRep challenge derivation (`Grok ZK-001`).
pub const MAX_POREP_INDEX_DRAWS: usize = 8_192;
/// Maximum serialized byte size allowed for a signed `PreCommitSector` / `ProveCommitSector` proof payload (`ZK-004`).
pub const MAX_POREP_PROOF_BYTES: usize = crate::types::MAX_POREP_TX_SERIALIZED_BYTES;

/// Canonical state namespace for durable FIP-106 v2 admission records.
pub fn fip106_registry_address() -> Address {
    Address(sha3_256(b"fort:fip106:registry:v2"))
}

/// Canonical registered proof profile ID for legacy Winterfell `StorageSealAir` v2 (retired — fails closed under `STORAGE-001`).
pub fn fip106_storage_seal_profile_v2() -> [u8; 32] {
    sha3_256(b"fort:porep:profile:winterfell-rp64-v2")
}

/// Canonical registered proof profile ID for legacy 2-layer KoalaBear `FTSEAL02` (retired — fails closed under `STORAGE-001`).
pub fn fip106_koala_storage_seal_profile_v2() -> [u8; 32] {
    sha3_256(b"fort:porep:profile:koala-p2-v2")
}

/// Canonical `FIP-106` Reserve Capacity (`kind == 0`) zero-data Poseidon2 `comm_d` at `depth`
/// (`ZK-004` + `STORAGE-001`): folds `depth` levels of `koala_merkle_hash_bytes32_strict(node, node)`
/// starting from the all-zero canonical KoalaBear leaf `[0u8; 32]`.
pub fn fip106_koala_reserved_comm_d(depth: usize) -> [u8; 32] {
    let mut node = [0u8; 32];
    for _ in 0..depth {
        node = fort_crypto::koala_merkle_hash_bytes32_strict(&node, &node)
            .expect("zero KoalaBear leaf is strictly canonical");
    }
    node
}

/// Canonical registered proof profile ID for `STORAGE-001` 11-layer Stacked DRG + Expander
/// `KoalaSdrSealAir` (`FTSEAL03`, `>= 176` distinct samples).
pub fn fip106_koala_sdr_seal_profile_v3() -> [u8; 32] {
    sha3_256(b"fort:porep:profile:koala-sdr-v3")
}

/// FIP-106 §3.1 domain-separated SHA3-256 helper: `SHA3-256("fort:porep:" || tag || ":v2:" || x)`.
pub fn porep_hash(tag: &str, x: &[u8]) -> [u8; 32] {
    let mut b = Vec::with_capacity(16 + tag.len() + x.len());
    b.extend_from_slice(b"fort:porep:");
    b.extend_from_slice(tag.as_bytes());
    b.extend_from_slice(b":v2:");
    b.extend_from_slice(x);
    sha3_256(&b)
}

/// FIP-106 §3.1 provider digest from canonical 1,952-byte ML-DSA-65 public key.
pub fn derive_provider_id(pubkey: &[u8]) -> [u8; 32] {
    porep_hash("provider", pubkey)
}

/// FIP-106 §3.2 deterministic challenge index drawer (`SHAKE256("fort:porep:indices:v2:" || seed)`).
/// Keeps low 30 bits, discards index `0` and duplicates, preserves first-seen order.
pub fn derive_fip106_challenge_indices(seed: &[u8; 32], count: usize) -> Option<Vec<u32>> {
    derive_fip106_challenge_indices_masked(seed, count, 0x3FFF_FFFF)
}

/// Mask-parameterized FIP-106 §3.2 deterministic challenge index drawer (`mask = (1 << depth) - 1`).
pub fn derive_fip106_challenge_indices_masked(
    seed: &[u8; 32],
    count: usize,
    mask: u32,
) -> Option<Vec<u32>> {
    let mut pre = Vec::with_capacity(22 + 32);
    pre.extend_from_slice(b"fort:porep:indices:v2:");
    pre.extend_from_slice(seed);
    let words = shake256_xof(&pre, MAX_POREP_INDEX_DRAWS * 4);
    let mut out = Vec::with_capacity(count);
    for w in words.chunks_exact(4) {
        let idx = u32::from_le_bytes([w[0], w[1], w[2], w[3]]) & mask;
        if idx == 0 || out.contains(&idx) {
            continue;
        }
        out.push(idx);
        if out.len() == count {
            return Some(out);
        }
    }
    None
}

/// FIP-106 §3.1 sector registration record.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Fip106SectorRecord {
    pub chain_id: u64,
    pub genesis_hash: [u8; 32],
    pub profile: [u8; 32],
    pub provider_pubkey: Vec<u8>,
    pub sector_number: u64,
    pub reg_epoch: u64,
    pub reg_anchor: [u8; 32],
    pub beacon_0: [u8; 32],
    /// `0` = Reserved Capacity (`RC`), `1` = Archive Capacity (`AC`).
    pub kind: u8,
    pub assignment_id: [u8; 32],
    pub comm_d: [u8; 32],
    pub comm_c: [u8; 32],
    pub comm_r: [u8; 32],
    pub replaces_pc_id: [u8; 32],
    pub precommit_height: u64,
    pub min_delay: u64,
    pub prove_window: u64,
}

impl Fip106SectorRecord {
    /// Encodes the exact 281-byte FIP-106 §3.1 `context` and derives `(provider, ticket, pc_id)`.
    pub fn derive_ids(&self) -> Result<([u8; 32], Vec<u8>, [u8; 32], [u8; 32])> {
        if self.provider_pubkey.len() != 1952 {
            bail!(
                "FIP-106 requires canonical 1,952-byte ML-DSA-65 pubkey, got {}",
                self.provider_pubkey.len()
            );
        }
        let provider = derive_provider_id(&self.provider_pubkey);
        let mut ctx = Vec::with_capacity(281);
        ctx.extend_from_slice(&self.chain_id.to_le_bytes());
        ctx.extend_from_slice(&self.genesis_hash);
        ctx.extend_from_slice(&self.profile);
        ctx.extend_from_slice(&provider);
        ctx.extend_from_slice(&self.sector_number.to_le_bytes());
        ctx.extend_from_slice(&self.reg_epoch.to_le_bytes());
        ctx.extend_from_slice(&self.reg_anchor);
        ctx.extend_from_slice(&self.beacon_0);
        ctx.push(self.kind);
        ctx.extend_from_slice(&self.assignment_id);
        ctx.extend_from_slice(&self.comm_d);
        ctx.extend_from_slice(&self.replaces_pc_id);
        if ctx.len() != 281 {
            bail!("FIP-106 context must be 281 bytes, got {}", ctx.len());
        }
        let ticket = porep_hash("ticket", &ctx);
        let mut pc_in = Vec::with_capacity(96);
        pc_in.extend_from_slice(&ticket);
        pc_in.extend_from_slice(&self.comm_c);
        pc_in.extend_from_slice(&self.comm_r);
        let pc_id = porep_hash("precommit", &pc_in);
        Ok((provider, ctx, ticket, pc_id))
    }

    /// Canonical `FIP-106` §3.1 `replica_id` (`SHA-256` + `FIP106_GRAPH_SEED` + `Fr32`, `ZK-004`).
    pub fn replica_id(&self) -> Result<[u8; 32]> {
        let (provider, _, ticket, _) = self.derive_ids()?;
        Ok(fip106_replica_id(
            &provider,
            self.sector_number,
            &ticket,
            &self.comm_d,
        ))
    }

    pub fn screen_seed(&self) -> Result<[u8; 32]> {
        let (_, _, _, pc_id) = self.derive_ids()?;
        let mut b = Vec::with_capacity(64);
        b.extend_from_slice(&pc_id);
        b.extend_from_slice(&self.beacon_0);
        Ok(porep_hash("screen", &b))
    }

    pub fn challenge_seed(&self, beacon_1: &[u8; 32]) -> Result<[u8; 32]> {
        let (_, _, _, pc_id) = self.derive_ids()?;
        let h_chal = self
            .precommit_height
            .checked_add(self.min_delay)
            .ok_or_else(|| anyhow::anyhow!("challenge height overflow"))?;
        let mut b = Vec::with_capacity(80);
        b.extend_from_slice(&pc_id);
        b.extend_from_slice(&self.precommit_height.to_le_bytes());
        b.extend_from_slice(&h_chal.to_le_bytes());
        b.extend_from_slice(beacon_1);
        Ok(porep_hash("challenge", &b))
    }
}

/// Encodes canonical FIP-106 §3.3 `PreCommitSector` unsigned body (for signing over `H("message", body)`).
pub fn encode_precommit_unsigned_body(
    context281: &[u8],
    pubkey: &[u8],
    comm_c: &[u8; 32],
    comm_r: &[u8; 32],
    proof_bytes: &[u8],
) -> Result<Vec<u8>> {
    if context281.len() != 281 || pubkey.len() != 1952 || proof_bytes.len() > MAX_POREP_PROOF_BYTES {
        bail!("invalid PreCommitSector field lengths");
    }
    let mut b = Vec::with_capacity(1 + 281 + 1952 + 64 + 4 + proof_bytes.len());
    b.push(0x01);
    b.extend_from_slice(context281);
    b.extend_from_slice(pubkey);
    b.extend_from_slice(comm_c);
    b.extend_from_slice(comm_r);
    b.extend_from_slice(&(proof_bytes.len() as u32).to_le_bytes());
    b.extend_from_slice(proof_bytes);
    Ok(b)
}

/// Encodes canonical FIP-106 §3.3 `ProveCommitSector` unsigned body (for signing over `H("message", body)`).
pub fn encode_provecommit_unsigned_body(
    chain_id: u64,
    genesis_hash: &[u8; 32],
    profile: &[u8; 32],
    pc_id: &[u8; 32],
    proof_bytes: &[u8],
) -> Result<Vec<u8>> {
    if proof_bytes.len() > MAX_POREP_PROOF_BYTES {
        bail!("invalid ProveCommitSector proof length");
    }
    let mut b = Vec::with_capacity(1 + 40 + 64 + 4 + proof_bytes.len());
    b.push(0x02);
    b.extend_from_slice(&chain_id.to_le_bytes());
    b.extend_from_slice(genesis_hash);
    b.extend_from_slice(profile);
    b.extend_from_slice(pc_id);
    b.extend_from_slice(&(proof_bytes.len() as u32).to_le_bytes());
    b.extend_from_slice(proof_bytes);
    Ok(b)
}

/// Sector lifecycle state persisted atomically in SQLite / `StateProvider`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum Fip106SectorStatus {
    Pending,
    Active,
    Retired,
    Expired,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Fip106SectorEntry {
    pub record: Fip106SectorRecord,
    pub provider_id: [u8; 32],
    pub ticket: [u8; 32],
    pub pc_id: [u8; 32],
    pub lineage_id: [u8; 32],
    pub status: Fip106SectorStatus,
    pub challenge_height: u64,
    pub expiry_height: u64,
    pub activated_height: Option<u64>,
}

/// Single-use Archive Capacity (`AC`) assignment record bound to `(provider_id, expected_comm_d)` (`STORAGE-007`, `ZK-004`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AcAssignmentRecord {
    pub assignment_id: [u8; 32],
    pub provider_id: [u8; 32],
    pub expected_comm_d: [u8; 32],
    pub used: bool,
}

/// Durable FIP-106 v2/v3 admission engine backed directly by `Arc<dyn StateProvider>`.
pub struct Fip106AdmissionEngine {
    provider: Arc<dyn StateProvider>,
    reg_addr: Address,
    /// Optional pinned `(chain_id, genesis_hash)` network identity (`[NODE-M10]`).
    expected_network: Option<(u64, [u8; 32])>,
    /// Sector Merkle tree depth (production 32 GiB = `30`; reduced fixtures may configure `6..=30`).
    sector_depth: usize,
    /// Minimum distinct challenge samples required per `FTSEAL03` admission proof
    /// (defaults strictly to `KOALA_SDR_MIN_ADMISSION_SAMPLES = 176`, `STORAGE-001`).
    min_sdr_samples: usize,
}

impl Fip106AdmissionEngine {
    pub fn new(provider: Arc<dyn StateProvider>) -> Self {
        Self {
            provider,
            reg_addr: fip106_registry_address(),
            expected_network: None,
            sector_depth: 30,
            min_sdr_samples: KOALA_SDR_MIN_ADMISSION_SAMPLES,
        }
    }

    /// Creates a network-bound FIP-106 admission engine rejecting any sector record whose
    /// `(chain_id, genesis_hash)` differs from the pinned network (`[NODE-M10]`).
    pub fn new_for_network(
        provider: Arc<dyn StateProvider>,
        chain_id: u64,
        genesis_hash: [u8; 32],
    ) -> Self {
        Self {
            provider,
            reg_addr: fip106_registry_address(),
            expected_network: Some((chain_id, genesis_hash)),
            sector_depth: 30,
            min_sdr_samples: KOALA_SDR_MIN_ADMISSION_SAMPLES,
        }
    }

    /// Configures a reduced sector tree depth (`6..=30`) for bounded acceptance/unit fixtures.
    pub fn with_sector_depth(mut self, depth: usize) -> Self {
        self.sector_depth = depth.clamp(6, 30);
        self
    }

    /// Configures minimum `FTSEAL03` samples for bounded depth fixtures (production always keeps
    /// default `KOALA_SDR_MIN_ADMISSION_SAMPLES = 176`).
    pub fn with_min_sdr_samples(mut self, min_samples: usize) -> Self {
        self.min_sdr_samples = min_samples.max(KOALA_SDR_SAMPLES_PER_PROOF);
        self
    }

    pub fn sector_depth(&self) -> usize {
        self.sector_depth
    }

    pub fn min_sdr_samples(&self) -> usize {
        self.min_sdr_samples
    }

    fn key(prefix: &[u8], id: &[u8; 32]) -> Vec<u8> {
        let mut k = Vec::with_capacity(prefix.len() + 32);
        k.extend_from_slice(prefix);
        k.extend_from_slice(id);
        k
    }

    pub(crate) fn ac_active_key(provider_id: &[u8; 32], comm_d: &[u8; 32]) -> Vec<u8> {
        let mut k = Vec::with_capacity(10 + 64);
        k.extend_from_slice(b"ac_active:");
        k.extend_from_slice(provider_id);
        k.extend_from_slice(comm_d);
        k
    }

    /// Stages removal of an `ac_active:` index entry when an `AC` sector terminates (`STORAGE-006`).
    pub fn stage_clear_ac_active_for_pc_id(&self, pc_id: &[u8; 32]) -> Result<StateWriteBatch> {
        let mut batch = StateWriteBatch::default();
        if let Some(mut entry) = self.get_entry(pc_id)? {
            if entry.record.kind == 1 {
                batch.storage.insert(
                    (
                        self.reg_addr,
                        Self::ac_active_key(&entry.provider_id, &entry.record.comm_d),
                    ),
                    None,
                );
            }
            if entry.status != Fip106SectorStatus::Retired {
                entry.status = Fip106SectorStatus::Retired;
                batch.storage.insert(
                    (self.reg_addr, Self::key(b"pc:", pc_id)),
                    Some(serde_json::to_vec(&entry)?),
                );
            }
        }
        Ok(batch)
    }

    pub fn register_profile(&self, profile: [u8; 32]) -> Result<()> {
        if profile != fip106_koala_sdr_seal_profile_v3() {
            bail!(
                "STORAGE-001: only canonical 11-layer KoalaSdrSealAir (FTSEAL03) profile is accepted for FIP-106 admission"
            );
        }
        let mut batch = StateWriteBatch::default();
        batch
            .storage
            .insert((self.reg_addr, Self::key(b"prof:", &profile)), Some(vec![1]));
        self.provider.commit_batch(batch)?;
        Ok(())
    }

    /// Authorizes a single-use Archive Capacity (`AC`) assignment bound to `(provider_id, expected_comm_d)` (`STORAGE-007`, `ZK-004`).
    pub fn authorize_assignment_for(
        &self,
        assignment_id: [u8; 32],
        provider_id: [u8; 32],
        expected_comm_d: [u8; 32],
    ) -> Result<()> {
        ensure!(assignment_id != [0u8; 32], "AC assignment_id must be non-zero");
        ensure!(provider_id != [0u8; 32], "AC provider_id must be non-zero");
        validate_fip106_sector_comm_d(1, &assignment_id, &expected_comm_d, Some(&expected_comm_d))?;
        let rec = AcAssignmentRecord {
            assignment_id,
            provider_id,
            expected_comm_d,
            used: false,
        };
        let mut batch = StateWriteBatch::default();
        batch.storage.insert(
            (self.reg_addr, Self::key(b"asgn_meta:", &assignment_id)),
            Some(serde_json::to_vec(&rec)?),
        );
        batch.storage.insert(
            (self.reg_addr, Self::key(b"asgn:", &assignment_id)),
            Some(vec![1]),
        );
        self.provider.commit_batch(batch)?;
        Ok(())
    }

    pub fn authorize_assignment(&self, assignment_id: [u8; 32]) -> Result<()> {
        let mut batch = StateWriteBatch::default();
        batch.storage.insert((self.reg_addr, Self::key(b"asgn:", &assignment_id)), Some(vec![1]));
        self.provider.commit_batch(batch)?;
        Ok(())
    }

    pub fn get_assignment_record(&self, id: &[u8; 32]) -> Result<Option<AcAssignmentRecord>> {
        let Some(raw) = self
            .provider
            .get_storage(&self.reg_addr, &Self::key(b"asgn_meta:", id))?
        else {
            return Ok(None);
        };
        Ok(Some(serde_json::from_slice(&raw)?))
    }

    /// Returns `true` iff `provider_id` holds an active `FIP-106` `AC` (`kind == 1`) sector
    /// committing to `comm_d` (`STORAGE-006`).
    pub fn has_active_ac_sector_for_comm_d(
        &self,
        provider_id: &[u8; 32],
        comm_d: &[u8; 32],
    ) -> Result<bool> {
        Ok(self
            .provider
            .get_storage(&self.reg_addr, &Self::ac_active_key(provider_id, comm_d))?
            .is_some())
    }

    pub fn is_profile_registered(&self, profile: &[u8; 32]) -> Result<bool> {
        // `MONETARY-001` / `STORAGE-001`: Canonical 11-layer `KoalaSdrSealAir` (`FTSEAL03`)
        // profile is built into V13+ genesis consensus so live admission works without a manual
        // bootstrap registration tx, while all legacy/unknown profiles still fail closed!
        if *profile == fip106_koala_sdr_seal_profile_v3() {
            return Ok(true);
        }
        Ok(self.provider.get_storage(&self.reg_addr, &Self::key(b"prof:", profile))?.is_some())
    }

    pub fn is_assignment_authorized(&self, id: &[u8; 32]) -> Result<bool> {
        Ok(self.provider.get_storage(&self.reg_addr, &Self::key(b"asgn:", id))?.is_some())
    }

    pub fn high_water_sector(&self, provider_id: &[u8; 32]) -> Result<Option<u64>> {
        Ok(self
            .provider
            .get_storage(&self.reg_addr, &Self::key(b"hw:", provider_id))?
            .and_then(|v| v.try_into().ok().map(u64::from_le_bytes)))
    }

    pub fn is_comm_r_reserved(&self, comm_r: &[u8; 32]) -> Result<bool> {
        Ok(self.provider.get_storage(&self.reg_addr, &Self::key(b"res_r:", comm_r))?.is_some())
    }

    pub fn get_entry(&self, pc_id: &[u8; 32]) -> Result<Option<Fip106SectorEntry>> {
        let Some(raw) = self.provider.get_storage(&self.reg_addr, &Self::key(b"pc:", pc_id))? else {
            return Ok(None);
        };
        Ok(Some(serde_json::from_slice(&raw)?))
    }

    pub fn credited_lineage_count(&self) -> Result<u64> {
        Ok(self
            .provider
            .get_storage(&self.reg_addr, b"lin_count")?
            .and_then(|v| v.try_into().ok().map(u64::from_le_bytes))
            .unwrap_or(0))
    }

    /// Expires a pending precommit past its deadline while PERMANENTLY retaining `hw` and `res_r`.
    pub fn expire_pending(&self, pc_id: [u8; 32], current_height: u64) -> Result<Fip106SectorEntry> {
        let Some(mut entry) = self.get_entry(&pc_id)? else {
            bail!("unknown precommit_id");
        };
        if entry.status != Fip106SectorStatus::Pending {
            bail!("sector is not pending");
        }
        if current_height <= entry.expiry_height {
            bail!("precommit has not expired yet at height {current_height}");
        }
        entry.status = Fip106SectorStatus::Expired;
        let mut batch = StateWriteBatch::default();
        batch.storage.insert(
            (self.reg_addr, Self::key(b"pc:", &pc_id)),
            Some(serde_json::to_vec(&entry)?),
        );
        if entry.record.replaces_pc_id != [0u8; 32] {
            batch.storage.insert(
                (self.reg_addr, Self::key(b"pend_rep:", &entry.record.replaces_pc_id)),
                None,
            );
        }
        self.provider.commit_batch(batch)?;
        Ok(entry)
    }

    /// Legacy 2-layer 1D `KoalaStorageSealAir` (`FTSEAL02`) is permanently disabled (`STORAGE-001`).
    pub fn precommit_koala(
        &self,
        _rec: &Fip106SectorRecord,
        _claimed_pc_id: [u8; 32],
        _openings: [KoalaStorageSealSampleOpening; KOALA_SEAL_SAMPLES],
        _proof_bytes: &[u8],
        _signature: &[u8],
    ) -> Result<Fip106SectorEntry> {
        bail!(
            "STORAGE-001: legacy 2-layer 1D FTSEAL02 PoRep is disabled; use precommit_koala_sdr (FTSEAL03)"
        )
    }

    /// Legacy 2-layer 1D `KoalaStorageSealAir` (`FTSEAL02`) is permanently disabled (`STORAGE-001`).
    pub fn prove_commit_koala(
        &self,
        _pc_id: [u8; 32],
        _inclusion_height: u64,
        _beacon_1: [u8; 32],
        _openings: [KoalaStorageSealSampleOpening; KOALA_SEAL_SAMPLES],
        _proof_bytes: &[u8],
        _signature: &[u8],
    ) -> Result<Fip106SectorEntry> {
        bail!(
            "STORAGE-001: legacy 2-layer 1D FTSEAL02 ProveCommitSector is disabled; use prove_commit_koala_sdr (FTSEAL03)"
        )
    }

    fn verify_sdr_batch_against_record(
        &self,
        rec: &Fip106SectorRecord,
        stage: u8,
        expected_beacon: [u8; 32],
        expected_stage_seed: [u8; 32],
        expected_challenge_height: u64,
        batch_proof: &KoalaSdrBatchProof,
        protocol_version: u32,
    ) -> Result<()> {
        let (_, _, ticket, pc_id) = rec.derive_ids()?;
        let replica_id = rec.replica_id()?;
        let needed_samples = self.min_sdr_samples.max(KOALA_SDR_SAMPLES_PER_PROOF);
        let mask = ((1u64 << self.sector_depth) - 1) as u32;
        let expected_indices =
            derive_fip106_challenge_indices_masked(&expected_stage_seed, needed_samples, mask)
                .ok_or_else(|| anyhow::anyhow!("FIP-106 SDR challenge index derivation exhausted"))?;

        let expected_chunks = needed_samples.div_ceil(KOALA_SDR_SAMPLES_PER_PROOF);
        ensure!(
            !batch_proof.chunks.is_empty()
                && batch_proof.chunks.len() == expected_chunks
                && batch_proof.chunks.len() <= crate::types::MAX_POREP_BATCH_CHUNKS,
            "ZK-004: FTSEAL03 KoalaSdrBatchProof chunk count {} != expected {expected_chunks} (cap {})",
            batch_proof.chunks.len(),
            crate::types::MAX_POREP_BATCH_CHUNKS
        );
        let mut cursor = 0usize;
        let mut seen = HashSet::new();
        for (ci, (pi, _proof_bytes)) in batch_proof.chunks.iter().enumerate() {
            ensure!(
                pi.stage == stage
                    && pi.profile == rec.profile
                    && pi.pc_id == pc_id
                    && pi.ticket == ticket
                    && pi.replica_id == replica_id
                    && pi.comm_d == rec.comm_d
                    && pi.comm_c == rec.comm_c
                    && pi.comm_r == rec.comm_r
                    && pi.stage_seed == expected_stage_seed
                    && pi.beacon == expected_beacon
                    && pi.precommit_height == rec.precommit_height
                    && pi.challenge_height == expected_challenge_height,
                "STORAGE-001: FTSEAL03 chunk {ci} public inputs do not match sector record / chain beacon"
            );
            for s in 0..KOALA_SDR_SAMPLES_PER_PROOF {
                let idx = pi.indices[s];
                ensure!(
                    pi.openings[s].col_merkle_proof.siblings.len() == self.sector_depth,
                    "STORAGE-001: FTSEAL03 chunk {ci} sample {s} Merkle depth != {}",
                    self.sector_depth
                );
                if cursor < expected_indices.len() {
                    ensure!(
                        idx == expected_indices[cursor],
                        "STORAGE-001: FTSEAL03 chunk {ci} sample {s} index {idx} != derived index {}",
                        expected_indices[cursor]
                    );
                }
                ensure!(
                    seen.insert(idx),
                    "STORAGE-001: duplicate SDR challenged index {idx} across batch chunks"
                );
                cursor += 1;
            }
        }
        if needed_samples >= KOALA_SDR_MIN_ADMISSION_SAMPLES {
            verify_koala_sdr_seal_batch_for_protocol(batch_proof, needed_samples, protocol_version)
                .map_err(|e| anyhow::anyhow!("STORAGE-001: KoalaSdrSealAir (FTSEAL03) rejected: {e}"))?;
        } else {
            // Bounded-depth fixture override (explicit `with_min_sdr_samples`): still enforces
            // full chunk count + real Plonky3 `KoalaSdrSealAir` verification on every chunk.
            let total_samples = batch_proof
                .chunks
                .len()
                .saturating_mul(KOALA_SDR_SAMPLES_PER_PROOF);
            ensure!(
                total_samples >= needed_samples,
                "STORAGE-001: SDR batch has only {total_samples} samples, minimum required is {needed_samples}"
            );
            for (ci, (pi, proof_bytes)) in batch_proof.chunks.iter().enumerate() {
                verify_koala_sdr_seal_for_protocol(proof_bytes, pi, protocol_version).map_err(
                    |e| {
                        anyhow::anyhow!(
                            "STORAGE-001: KoalaSdrSealAir (FTSEAL03) chunk {ci} rejected: {e}"
                        )
                    },
                )?;
            }
        }
        Ok(())
    }

    /// Stages a canonical `STORAGE-001` / `STORAGE-007` / `ZK-004` `PreCommitSector` admission
    /// using 11-layer `KoalaSdrSealAir` (`FTSEAL03`) into a `StateWriteBatch` (defaults to V17).
    #[allow(clippy::too_many_arguments)]
    pub fn stage_precommit_koala_sdr(
        &self,
        rec: &Fip106SectorRecord,
        claimed_pc_id: [u8; 32],
        batch_proof: &KoalaSdrBatchProof,
        proof_commitment_bytes: &[u8],
        signature: &[u8],
        chain_context: Option<(u64, u64, [u8; 32])>,
    ) -> Result<(Fip106SectorEntry, StateWriteBatch)> {
        self.stage_precommit_koala_sdr_for_protocol(
            rec,
            claimed_pc_id,
            batch_proof,
            proof_commitment_bytes,
            signature,
            chain_context,
            0,
            false,
            crate::upgrade::PROTOCOL_VERSION_V17_090,
        )
    }

    /// Protocol-version-aware `PreCommitSector` admission (`STORAGE-001` / `G2.1`): when
    /// `v17_hardening` is `true` and `chain_context` is supplied, enforces
    /// `rec.min_delay >= blocks_per_epoch.max(1)` so `beacon_1` strictly originates from a
    /// post-challenge finalized epoch (`> reg_epoch`), and binds `FTSEAL03` FRI verification
    /// strictly to `protocol_version`.
    #[allow(clippy::too_many_arguments)]
    pub fn stage_precommit_koala_sdr_for_protocol(
        &self,
        rec: &Fip106SectorRecord,
        claimed_pc_id: [u8; 32],
        batch_proof: &KoalaSdrBatchProof,
        proof_commitment_bytes: &[u8],
        signature: &[u8],
        chain_context: Option<(u64, u64, [u8; 32])>,
        blocks_per_epoch: u64,
        v17_hardening: bool,
        protocol_version: u32,
    ) -> Result<(Fip106SectorEntry, StateWriteBatch)> {
        if rec.chain_id == 0 || rec.genesis_hash == [0u8; 32] {
            bail!("FIP-106 requires non-zero (chain_id, genesis_hash)");
        }
        if let Some((exp_chain, exp_gen)) = self.expected_network {
            if rec.chain_id != exp_chain || rec.genesis_hash != exp_gen {
                bail!(
                    "FIP-106 network identity mismatch: got chain {}, expected {}",
                    rec.chain_id,
                    exp_chain
                );
            }
        }
        if let Some((cur_height, cur_epoch, exp_beacon_0)) = chain_context {
            ensure!(
                rec.precommit_height == cur_height,
                "STORAGE-007: precommit_height {} must equal chain inclusion height {cur_height}",
                rec.precommit_height
            );
            ensure!(
                rec.reg_epoch == cur_epoch,
                "STORAGE-007: reg_epoch {} must equal current chain epoch {cur_epoch}",
                rec.reg_epoch
            );
            ensure!(
                rec.reg_anchor != [0u8; 32],
                "STORAGE-007: reg_anchor must commit to a non-zero chain anchor"
            );
            ensure!(
                rec.beacon_0 == exp_beacon_0 && exp_beacon_0 != [0u8; 32],
                "STORAGE-007: beacon_0 does not match finalized chain randomness beacon"
            );
        }
        let mut net_bytes = [0u8; 40];
        net_bytes[..8].copy_from_slice(&rec.chain_id.to_le_bytes());
        net_bytes[8..40].copy_from_slice(&rec.genesis_hash);
        if let Some(bound_net) = self.provider.get_storage(&self.reg_addr, b"net_id")? {
            if bound_net.as_slice() != net_bytes.as_slice() {
                bail!("FIP-106 sector (chain_id, genesis_hash) does not match registry network");
            }
        }
        if rec.comm_d == [0u8; 32] || rec.comm_c == [0u8; 32] || rec.comm_r == [0u8; 32] {
            bail!("FIP-106 sector commitments (comm_d, comm_c, comm_r) must be non-zero");
        }
        if rec.min_delay == 0 || rec.prove_window == 0 {
            bail!("FIP-106 requires strictly positive min_delay and prove_window");
        }
        if v17_hardening && chain_context.is_some() {
            let min_required_delay = blocks_per_epoch.max(1);
            ensure!(
                rec.min_delay >= min_required_delay,
                "STORAGE-001: PoRep min_delay ({}) must be >= blocks_per_epoch ({min_required_delay}) for unpredictable beacon_1",
                rec.min_delay
            );
        }
        if rec.profile != fip106_koala_sdr_seal_profile_v3()
            || !self.is_profile_registered(&rec.profile)?
        {
            bail!("STORAGE-001: unregistered or non-FTSEAL03 FIP-106 proof profile");
        }

        let (provider_id, ctx, ticket, pc_id) = rec.derive_ids()?;
        if claimed_pc_id != pc_id {
            bail!("pc_id mismatch for submitted sector record");
        }

        // ZK-004 + STORAGE-007: Validate RC vs AC comm_d and single-use AC assignment ownership!
        let mut consumed_assignment: Option<AcAssignmentRecord> = None;
        let koala_rc_comm_d = fip106_koala_reserved_comm_d(self.sector_depth);
        if rec.kind == 1 {
            let Some(mut asgn) = self.get_assignment_record(&rec.assignment_id)? else {
                bail!("STORAGE-007: unauthorized or missing AC assignment metadata");
            };
            ensure!(
                !asgn.used,
                "STORAGE-007: AC assignment_id has already been consumed (single-use)"
            );
            ensure!(
                asgn.provider_id == provider_id,
                "STORAGE-007: AC assignment_id is bound to a different provider_id"
            );
            ensure!(
                rec.comm_d != koala_rc_comm_d,
                "ZK-004: AC sector cannot use reserved RC zero-data comm_d"
            );
            validate_fip106_sector_comm_d(
                rec.kind,
                &rec.assignment_id,
                &rec.comm_d,
                Some(&asgn.expected_comm_d),
            )?;
            asgn.used = true;
            consumed_assignment = Some(asgn);
        } else if rec.kind == 0 {
            ensure!(
                rec.assignment_id == [0u8; 32],
                "ZK-004: RC sector must have all-zero assignment_id"
            );
            ensure!(
                rec.comm_d == koala_rc_comm_d,
                "ZK-004: RC sector comm_d must equal canonical fip106_koala_reserved_comm_d(depth={})",
                self.sector_depth
            );
        } else {
            bail!("invalid sector kind {}", rec.kind);
        }

        // Strict signature check BEFORE STARK verification (FIP-106 §3.3).
        let unsigned = encode_precommit_unsigned_body(
            &ctx,
            &rec.provider_pubkey,
            &rec.comm_c,
            &rec.comm_r,
            proof_commitment_bytes,
        )?;
        let msg_digest = porep_hash("message", &unsigned);
        if !verify_signature(SigAlg::MlDsa65, &rec.provider_pubkey, &msg_digest, signature) {
            bail!("invalid ML-DSA-65 PreCommitSector signature");
        }

        if let Some(hw) = self.high_water_sector(&provider_id)? {
            if rec.sector_number <= hw {
                bail!(
                    "sector_number {} not strictly greater than high-water mark {hw}",
                    rec.sector_number
                );
            }
        }
        if self.is_comm_r_reserved(&rec.comm_r)? {
            bail!("comm_r is permanently reserved (including expired or retired sectors)");
        }

        let h_chal = rec
            .precommit_height
            .checked_add(rec.min_delay)
            .ok_or_else(|| anyhow::anyhow!("challenge height overflow"))?;
        let h_exp = h_chal
            .checked_add(rec.prove_window)
            .ok_or_else(|| anyhow::anyhow!("expiry height overflow"))?;

        let lineage_id = if rec.replaces_pc_id != [0u8; 32] {
            let Some(pred) = self.get_entry(&rec.replaces_pc_id)? else {
                bail!("replacement target unknown");
            };
            if pred.status != Fip106SectorStatus::Active
                || pred.provider_id != provider_id
                || pred.record.kind != 0
            {
                bail!("replacement target must be an active RC sector owned by same provider");
            }
            if self
                .provider
                .get_storage(&self.reg_addr, &Self::key(b"pend_rep:", &rec.replaces_pc_id))?
                .is_some()
            {
                bail!("replacement target already has a pending successor");
            }
            pred.lineage_id
        } else {
            pc_id
        };

        let screen_seed = rec.screen_seed()?;
        self.verify_sdr_batch_against_record(
            rec,
            0,
            rec.beacon_0,
            screen_seed,
            h_chal,
            batch_proof,
            protocol_version,
        )?;

        let entry = Fip106SectorEntry {
            record: rec.clone(),
            provider_id,
            ticket,
            pc_id,
            lineage_id,
            status: Fip106SectorStatus::Pending,
            challenge_height: h_chal,
            expiry_height: h_exp,
            activated_height: None,
        };

        let mut batch = StateWriteBatch::default();
        batch
            .storage
            .insert((self.reg_addr, b"net_id".to_vec()), Some(net_bytes.to_vec()));
        batch.storage.insert(
            (self.reg_addr, Self::key(b"hw:", &provider_id)),
            Some(rec.sector_number.to_le_bytes().to_vec()),
        );
        batch
            .storage
            .insert((self.reg_addr, Self::key(b"res_r:", &rec.comm_r)), Some(vec![1]));
        batch.storage.insert(
            (self.reg_addr, Self::key(b"pc:", &pc_id)),
            Some(serde_json::to_vec(&entry)?),
        );
        if let Some(asgn) = consumed_assignment {
            batch.storage.insert(
                (self.reg_addr, Self::key(b"asgn_meta:", &asgn.assignment_id)),
                Some(serde_json::to_vec(&asgn)?),
            );
        }
        if rec.replaces_pc_id != [0u8; 32] {
            batch.storage.insert(
                (self.reg_addr, Self::key(b"pend_rep:", &rec.replaces_pc_id)),
                Some(pc_id.to_vec()),
            );
        }
        Ok((entry, batch))
    }

    /// Commits a `STORAGE-001` 11-layer `KoalaSdrSealAir` (`FTSEAL03`) `PreCommitSector`.
    pub fn precommit_koala_sdr(
        &self,
        rec: &Fip106SectorRecord,
        claimed_pc_id: [u8; 32],
        batch_proof: &KoalaSdrBatchProof,
        proof_commitment_bytes: &[u8],
        signature: &[u8],
        chain_context: Option<(u64, u64, [u8; 32])>,
    ) -> Result<Fip106SectorEntry> {
        let (entry, batch) = self.stage_precommit_koala_sdr(
            rec,
            claimed_pc_id,
            batch_proof,
            proof_commitment_bytes,
            signature,
            chain_context,
        )?;
        self.provider.commit_batch(batch)?;
        Ok(entry)
    }

    /// Stages a canonical `STORAGE-001` `ProveCommitSector` admission using 11-layer
    /// `KoalaSdrSealAir` (`FTSEAL03`), atomically activating the sector (and indexing `ac_active:`
    /// for `STORAGE-006` archive shard confirmation) under V17 protocol semantics.
    #[allow(clippy::too_many_arguments)]
    pub fn stage_prove_commit_koala_sdr(
        &self,
        pc_id: [u8; 32],
        inclusion_height: u64,
        beacon_1: [u8; 32],
        batch_proof: &KoalaSdrBatchProof,
        proof_commitment_bytes: &[u8],
        signature: &[u8],
    ) -> Result<(Fip106SectorEntry, StateWriteBatch)> {
        self.stage_prove_commit_koala_sdr_for_protocol(
            pc_id,
            inclusion_height,
            beacon_1,
            batch_proof,
            proof_commitment_bytes,
            signature,
            crate::upgrade::PROTOCOL_VERSION_V17_090,
        )
    }

    /// Protocol-version-aware `ProveCommitSector` admission (`STORAGE-001` / `G2.1`).
    #[allow(clippy::too_many_arguments)]
    pub fn stage_prove_commit_koala_sdr_for_protocol(
        &self,
        pc_id: [u8; 32],
        inclusion_height: u64,
        beacon_1: [u8; 32],
        batch_proof: &KoalaSdrBatchProof,
        proof_commitment_bytes: &[u8],
        signature: &[u8],
        protocol_version: u32,
    ) -> Result<(Fip106SectorEntry, StateWriteBatch)> {
        let Some(mut entry) = self.get_entry(&pc_id)? else {
            bail!("unknown precommit_id");
        };
        if entry.status != Fip106SectorStatus::Pending {
            bail!("precommit is not pending (status={:?})", entry.status);
        }
        if entry.record.profile != fip106_koala_sdr_seal_profile_v3()
            || !self.is_profile_registered(&entry.record.profile)?
        {
            bail!("STORAGE-001: unavailable FTSEAL03 KoalaSdrSealAir profile");
        }
        if inclusion_height <= entry.challenge_height || inclusion_height > entry.expiry_height {
            bail!(
                "inclusion_height {inclusion_height} outside strict window ({}, {}]",
                entry.challenge_height,
                entry.expiry_height
            );
        }

        let unsigned = encode_provecommit_unsigned_body(
            entry.record.chain_id,
            &entry.record.genesis_hash,
            &entry.record.profile,
            &pc_id,
            proof_commitment_bytes,
        )?;
        let msg_digest = porep_hash("message", &unsigned);
        if !verify_signature(
            SigAlg::MlDsa65,
            &entry.record.provider_pubkey,
            &msg_digest,
            signature,
        ) {
            bail!("invalid ML-DSA-65 ProveCommitSector signature");
        }

        let chal_seed = entry.record.challenge_seed(&beacon_1)?;
        self.verify_sdr_batch_against_record(
            &entry.record,
            1,
            beacon_1,
            chal_seed,
            entry.challenge_height,
            batch_proof,
            protocol_version,
        )?;

        let mut batch = StateWriteBatch::default();
        let cur_lin_count = self.credited_lineage_count()?;
        let next_lin_count = if entry.record.replaces_pc_id != [0u8; 32] {
            let Some(mut pred) = self.get_entry(&entry.record.replaces_pc_id)? else {
                bail!("predecessor vanished before replacement activation");
            };
            if pred.status != Fip106SectorStatus::Active || pred.provider_id != entry.provider_id {
                bail!("predecessor is no longer active for replacement");
            }
            pred.status = Fip106SectorStatus::Retired;
            batch.storage.insert(
                (self.reg_addr, Self::key(b"pc:", &pred.pc_id)),
                Some(serde_json::to_vec(&pred)?),
            );
            batch.storage.insert(
                (self.reg_addr, Self::key(b"pend_rep:", &pred.pc_id)),
                None,
            );
            cur_lin_count
        } else {
            cur_lin_count.saturating_add(1)
        };

        entry.status = Fip106SectorStatus::Active;
        entry.activated_height = Some(inclusion_height);
        batch.storage.insert(
            (self.reg_addr, Self::key(b"pc:", &pc_id)),
            Some(serde_json::to_vec(&entry)?),
        );
        if entry.record.kind == 1 {
            batch.storage.insert(
                (
                    self.reg_addr,
                    Self::ac_active_key(&entry.provider_id, &entry.record.comm_d),
                ),
                Some(pc_id.to_vec()),
            );
        }
        batch.storage.insert(
            (self.reg_addr, Self::key(b"lin:", &entry.lineage_id)),
            Some(pc_id.to_vec()),
        );
        batch.storage.insert(
            (self.reg_addr, b"lin_count".to_vec()),
            Some(next_lin_count.to_le_bytes().to_vec()),
        );
        Ok((entry, batch))
    }

    /// Commits a `STORAGE-001` 11-layer `KoalaSdrSealAir` (`FTSEAL03`) `ProveCommitSector` (defaults to V17).
    pub fn prove_commit_koala_sdr(
        &self,
        pc_id: [u8; 32],
        inclusion_height: u64,
        beacon_1: [u8; 32],
        batch_proof: &KoalaSdrBatchProof,
        proof_commitment_bytes: &[u8],
        signature: &[u8],
    ) -> Result<Fip106SectorEntry> {
        self.prove_commit_koala_sdr_for_protocol(
            pc_id,
            inclusion_height,
            beacon_1,
            batch_proof,
            proof_commitment_bytes,
            signature,
            crate::upgrade::PROTOCOL_VERSION_V17_090,
        )
    }

    /// Protocol-version-aware `ProveCommitSector` commit helper (`G2.1`).
    #[allow(clippy::too_many_arguments)]
    pub fn prove_commit_koala_sdr_for_protocol(
        &self,
        pc_id: [u8; 32],
        inclusion_height: u64,
        beacon_1: [u8; 32],
        batch_proof: &KoalaSdrBatchProof,
        proof_commitment_bytes: &[u8],
        signature: &[u8],
        protocol_version: u32,
    ) -> Result<Fip106SectorEntry> {
        let (entry, batch) = self.stage_prove_commit_koala_sdr_for_protocol(
            pc_id,
            inclusion_height,
            beacon_1,
            batch_proof,
            proof_commitment_bytes,
            signature,
            protocol_version,
        )?;
        self.provider.commit_batch(batch)?;
        Ok(entry)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fort_crypto::PqKeypair;
    use fort_state::MemoryStateProvider;

    #[test]
    fn node_m10_porep_rejects_wrong_network_and_ac_reserved_comm_d() {
        let provider = Arc::new(MemoryStateProvider::new());
        let eng = Fip106AdmissionEngine::new_for_network(provider, 4314, [0x42; 32])
            .with_sector_depth(6)
            .with_min_sdr_samples(4);
        let profile = fip106_koala_sdr_seal_profile_v3();
        eng.register_profile(profile).unwrap();
        let kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let provider_id = derive_provider_id(&kp.pubkey);
        let assignment = [0xAA; 32];
        eng.authorize_assignment_for(assignment, provider_id, [3u8; 32])
            .unwrap();

        let empty_batch = KoalaSdrBatchProof { chunks: vec![] };

        // Wrong chain_id MUST be rejected.
        let wrong_net = Fip106SectorRecord {
            chain_id: 4080,
            genesis_hash: [0x42; 32],
            profile,
            provider_pubkey: kp.pubkey.clone(),
            sector_number: 1,
            reg_epoch: 1,
            reg_anchor: [1; 32],
            beacon_0: [2; 32],
            kind: 1,
            assignment_id: assignment,
            comm_d: [3; 32],
            comm_c: [4; 32],
            comm_r: [5; 32],
            replaces_pc_id: [0; 32],
            precommit_height: 10,
            min_delay: 5,
            prove_window: 10,
        };
        let (_, _, _, pc_wrong) = wrong_net.derive_ids().unwrap();
        let err = eng
            .precommit_koala_sdr(&wrong_net, pc_wrong, &empty_batch, &[1], &[1], None)
            .unwrap_err();
        assert!(err.to_string().contains("network identity mismatch"));

        // AC sector using reserved_comm_d() MUST be rejected (ZK-004).
        let ac_reserved = Fip106SectorRecord {
            chain_id: 4314,
            comm_d: fort_crypto::fip106_reserved_comm_d(),
            ..wrong_net
        };
        let (_, _, _, pc_res) = ac_reserved.derive_ids().unwrap();
        let err2 = eng
            .precommit_koala_sdr(&ac_reserved, pc_res, &empty_batch, &[1], &[1], None)
            .unwrap_err();
        assert!(err2.to_string().contains("reserved_comm_d"));

        // Legacy profiles MUST fail closed (STORAGE-001).
        assert!(eng.register_profile(fip106_storage_seal_profile_v2()).is_err());
        assert!(eng.register_profile(fip106_koala_storage_seal_profile_v2()).is_err());
    }

    #[test]
    fn storage_001_v17_rejects_short_min_delay_and_zk004_rejects_excess_chunks() {
        let provider = Arc::new(MemoryStateProvider::new());
        let eng = Fip106AdmissionEngine::new_for_network(provider, 4314, [0x42; 32]);
        let kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let profile = fip106_koala_sdr_seal_profile_v3();
        let short_rec = Fip106SectorRecord {
            chain_id: 4314,
            genesis_hash: [0x42; 32],
            profile,
            provider_pubkey: kp.pubkey.clone(),
            sector_number: 1,
            reg_epoch: 1,
            reg_anchor: [1; 32],
            beacon_0: [2; 32],
            kind: 0,
            assignment_id: [0; 32],
            comm_d: fip106_koala_reserved_comm_d(eng.sector_depth()),
            comm_c: [4; 32],
            comm_r: [5; 32],
            replaces_pc_id: [0; 32],
            precommit_height: 10,
            min_delay: 1,
            prove_window: 10,
        };
        let (_, _, _, pc_id) = short_rec.derive_ids().unwrap();
        let err = eng
            .stage_precommit_koala_sdr_for_protocol(
                &short_rec,
                pc_id,
                &KoalaSdrBatchProof { chunks: vec![] },
                &[1],
                &[1],
                Some((10, 1, [2; 32])),
                10,
                true,
                crate::upgrade::PROTOCOL_VERSION_V17_090,
            )
            .unwrap_err();
        assert!(err.to_string().contains("STORAGE-001") && err.to_string().contains("min_delay"));

        // ZK-004: 176 samples -> exact 44 chunks; non-44 chunk count MUST be rejected before STARK verify!
        let bad_chunks = KoalaSdrBatchProof { chunks: vec![] };
        let chunk_err = eng
            .verify_sdr_batch_against_record(
                &short_rec,
                0,
                short_rec.beacon_0,
                short_rec.screen_seed().unwrap(),
                20,
                &bad_chunks,
                crate::upgrade::PROTOCOL_VERSION_V17_090,
            )
            .unwrap_err();
        assert!(chunk_err.to_string().contains("ZK-004"));
        assert_eq!(crate::types::MAX_POREP_BATCH_CHUNKS, 44);
    }

    #[test]
    fn g2_1_v16_q52_ftseal03_porep_passes_under_v16_and_fails_under_v17() {
        use fort_crypto::{
            prove_koala_sdr_seal_for_protocol, seal_koala_sdr_sector, KoalaSdrPublicInputs,
        };

        let provider = Arc::new(MemoryStateProvider::new());
        let depth = 6usize;
        let chain_id = 4314u64;
        let genesis_hash = [0x42; 32];
        let eng = Fip106AdmissionEngine::new_for_network(provider.clone(), chain_id, genesis_hash)
            .with_sector_depth(depth)
            .with_min_sdr_samples(KOALA_SDR_SAMPLES_PER_PROOF);
        let kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let profile = fip106_koala_sdr_seal_profile_v3();
        eng.register_profile(profile).unwrap();

        let rc_comm_d = fip106_koala_reserved_comm_d(depth);
        let mut rec = Fip106SectorRecord {
            chain_id,
            genesis_hash,
            profile,
            provider_pubkey: kp.pubkey.clone(),
            sector_number: 1,
            reg_epoch: 1,
            reg_anchor: [0x11; 32],
            beacon_0: [0x22; 32],
            kind: 0,
            assignment_id: [0; 32],
            comm_d: rc_comm_d,
            comm_c: [0; 32],
            comm_r: [0; 32],
            replaces_pc_id: [0; 32],
            precommit_height: 10,
            min_delay: 5,
            prove_window: 10,
        };
        let replica_id = rec.replica_id().unwrap();
        let sealed = seal_koala_sdr_sector(replica_id, vec![[0u8; 32]; 1usize << depth]).unwrap();
        rec.comm_d = sealed.comm_d;
        rec.comm_c = sealed.comm_c;
        rec.comm_r = sealed.comm_r;
        let (_, pre_ctx, ticket, pc_id) = rec.derive_ids().unwrap();
        let screen_seed = rec.screen_seed().unwrap();
        let mask = ((1u64 << depth) - 1) as u32;
        let s_idx =
            derive_fip106_challenge_indices_masked(&screen_seed, KOALA_SDR_SAMPLES_PER_PROOF, mask)
                .unwrap();
        let screen_indices: [u32; KOALA_SDR_SAMPLES_PER_PROOF] =
            std::array::from_fn(|i| s_idx[i]);
        let screen_openings = std::array::from_fn(|i| sealed.opening_for(screen_indices[i]).unwrap());
        let screen_pi = KoalaSdrPublicInputs {
            stage: 0,
            profile,
            pc_id,
            ticket,
            replica_id,
            comm_d: rec.comm_d,
            comm_c: rec.comm_c,
            comm_r: rec.comm_r,
            stage_seed: screen_seed,
            beacon: rec.beacon_0,
            precommit_height: rec.precommit_height,
            challenge_height: rec.precommit_height + rec.min_delay,
            indices: screen_indices,
            openings: screen_openings,
        };

        // Prove Stage-0 with V16 q=52 FRI parameters
        let pf16 = prove_koala_sdr_seal_for_protocol(
            &screen_pi,
            [0x61; 32],
            crate::upgrade::PROTOCOL_VERSION_V16_089,
        )
        .unwrap();
        let batch16 = KoalaSdrBatchProof {
            chunks: vec![(screen_pi.clone(), pf16.clone())],
        };
        let pre_unsigned = encode_precommit_unsigned_body(
            &pre_ctx,
            &rec.provider_pubkey,
            &rec.comm_c,
            &rec.comm_r,
            &pf16,
        )
        .unwrap();
        let pre_sig = kp.sign(&porep_hash("message", &pre_unsigned)).unwrap();

        // Must FAIL under V17 (q=54)
        let err_v17 = eng
            .stage_precommit_koala_sdr_for_protocol(
                &rec,
                pc_id,
                &batch16,
                &pf16,
                &pre_sig,
                Some((rec.precommit_height, rec.reg_epoch, rec.beacon_0)),
                0,
                false,
                crate::upgrade::PROTOCOL_VERSION_V17_090,
            )
            .unwrap_err();
        assert!(
            err_v17.to_string().contains("KoalaSdrSealAir"),
            "V16 q=52 PoRep must be rejected under V17, got: {err_v17}"
        );

        // Must PASS under V16 (q=52) and advance to ProveCommitSector verification
        let (_, pre_batch) = eng
            .stage_precommit_koala_sdr_for_protocol(
                &rec,
                pc_id,
                &batch16,
                &pf16,
                &pre_sig,
                Some((rec.precommit_height, rec.reg_epoch, rec.beacon_0)),
                0,
                false,
                crate::upgrade::PROTOCOL_VERSION_V16_089,
            )
            .expect("V16 q=52 PreCommitSector PoRep must pass under protocol 16");
        provider.commit_batch(pre_batch).unwrap();

        let beacon_1 = [0x33; 32];
        let chal_seed = rec.challenge_seed(&beacon_1).unwrap();
        let c_idx =
            derive_fip106_challenge_indices_masked(&chal_seed, KOALA_SDR_SAMPLES_PER_PROOF, mask)
                .unwrap();
        let chal_indices: [u32; KOALA_SDR_SAMPLES_PER_PROOF] =
            std::array::from_fn(|i| c_idx[i]);
        let chal_openings = std::array::from_fn(|i| sealed.opening_for(chal_indices[i]).unwrap());
        let chal_pi = KoalaSdrPublicInputs {
            stage: 1,
            profile,
            pc_id,
            ticket,
            replica_id,
            comm_d: rec.comm_d,
            comm_c: rec.comm_c,
            comm_r: rec.comm_r,
            stage_seed: chal_seed,
            beacon: beacon_1,
            precommit_height: rec.precommit_height,
            challenge_height: rec.precommit_height + rec.min_delay,
            indices: chal_indices,
            openings: chal_openings,
        };
        let chal_pf16 = prove_koala_sdr_seal_for_protocol(
            &chal_pi,
            [0x62; 32],
            crate::upgrade::PROTOCOL_VERSION_V16_089,
        )
        .unwrap();
        let chal_batch16 = KoalaSdrBatchProof {
            chunks: vec![(chal_pi, chal_pf16.clone())],
        };
        let prove_unsigned =
            encode_provecommit_unsigned_body(chain_id, &genesis_hash, &profile, &pc_id, &chal_pf16)
                .unwrap();
        let prove_sig = kp.sign(&porep_hash("message", &prove_unsigned)).unwrap();

        // Stage-1 V16 q=52 ProveCommitSector MUST fail under V17 and PASS under V16!
        assert!(eng
            .stage_prove_commit_koala_sdr_for_protocol(
                pc_id,
                20,
                beacon_1,
                &chal_batch16,
                &chal_pf16,
                &prove_sig,
                crate::upgrade::PROTOCOL_VERSION_V17_090,
            )
            .is_err());
        let (active, _) = eng
            .stage_prove_commit_koala_sdr_for_protocol(
                pc_id,
                20,
                beacon_1,
                &chal_batch16,
                &chal_pf16,
                &prove_sig,
                crate::upgrade::PROTOCOL_VERSION_V16_089,
            )
            .expect("V16 q=52 ProveCommitSector PoRep must pass under protocol 16");
        assert_eq!(active.status, Fip106SectorStatus::Active);
    }
}
