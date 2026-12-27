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

use anyhow::{bail, Result};
use fort_crypto::{
    sha3_256, shake256_xof, verify_koala_storage_seal, verify_signature, verify_storage_seal_stark,
    Address, KoalaStorageSealPublicInputs, KoalaStorageSealSampleOpening, SigAlg,
    StorageSealPublicInputs, StorageSealSampleOpening, KOALA_SEAL_SAMPLES, MAX_SEAL_INDEX_DRAWS,
    MAX_STORAGE_SEAL_PROOF_BYTES, STORAGE_SEAL_SAMPLES,
};
use fort_state::{StateProvider, StateWriteBatch};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// Canonical state namespace for durable FIP-106 v2 admission records.
pub fn fip106_registry_address() -> Address {
    Address(sha3_256(b"fort:fip106:registry:v2"))
}

/// Canonical registered proof profile ID for legacy Winterfell `StorageSealAir` v2.
pub fn fip106_storage_seal_profile_v2() -> [u8; 32] {
    sha3_256(b"fort:porep:profile:winterfell-rp64-v2")
}

/// Canonical registered proof profile ID for Protocol V13 unified Plonky3 KoalaBear `StorageSealAir` (`FTSEAL02`).
pub fn fip106_koala_storage_seal_profile_v2() -> [u8; 32] {
    sha3_256(b"fort:porep:profile:koala-p2-v2")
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
    let words = shake256_xof(&pre, MAX_SEAL_INDEX_DRAWS * 4);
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

    /// Legacy, reduced Winterfell fixture only. The reference graph uses
    /// reference_data::replica_id. Never reinterpret old commitments.
    pub fn replica_id(&self) -> Result<[u8; 32]> {
        let (provider, _, ticket, _) = self.derive_ids()?;
        let mut b = Vec::with_capacity(104);
        b.extend_from_slice(&provider);
        b.extend_from_slice(&self.sector_number.to_be_bytes());
        b.extend_from_slice(&ticket);
        b.extend_from_slice(&self.comm_d);
        Ok(porep_hash("replica-id", &b))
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
    if context281.len() != 281 || pubkey.len() != 1952 || proof_bytes.len() > MAX_STORAGE_SEAL_PROOF_BYTES {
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
    if proof_bytes.len() > MAX_STORAGE_SEAL_PROOF_BYTES {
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

/// Durable FIP-106 v2 admission engine backed directly by `Arc<dyn StateProvider>`.
pub struct Fip106AdmissionEngine {
    provider: Arc<dyn StateProvider>,
    reg_addr: Address,
    /// Optional pinned `(chain_id, genesis_hash)` network identity (`[NODE-M10]`).
    expected_network: Option<(u64, [u8; 32])>,
    /// Sector Merkle tree depth (production 32 GiB = `30`; reduced fixtures may configure `6..=30`).
    sector_depth: usize,
}

impl Fip106AdmissionEngine {
    pub fn new(provider: Arc<dyn StateProvider>) -> Self {
        Self {
            provider,
            reg_addr: fip106_registry_address(),
            expected_network: None,
            sector_depth: 30,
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
        }
    }

    /// Configures a reduced sector tree depth (`6..=30`) for bounded acceptance/unit fixtures.
    pub fn with_sector_depth(mut self, depth: usize) -> Self {
        self.sector_depth = depth.clamp(6, 30);
        self
    }

    fn key(prefix: &[u8], id: &[u8; 32]) -> Vec<u8> {
        let mut k = Vec::with_capacity(prefix.len() + 32);
        k.extend_from_slice(prefix);
        k.extend_from_slice(id);
        k
    }

    pub fn register_profile(&self, profile: [u8; 32]) -> Result<()> {
        if profile != fip106_storage_seal_profile_v2()
            && profile != fip106_koala_storage_seal_profile_v2()
        {
            bail!("unsupported FIP-106 proof profile");
        }
        let mut batch = StateWriteBatch::default();
        batch.storage.insert((self.reg_addr, Self::key(b"prof:", &profile)), Some(vec![1]));
        self.provider.commit_batch(batch)?;
        Ok(())
    }

    pub fn authorize_assignment(&self, assignment_id: [u8; 32]) -> Result<()> {
        let mut batch = StateWriteBatch::default();
        batch.storage.insert((self.reg_addr, Self::key(b"asgn:", &assignment_id)), Some(vec![1]));
        self.provider.commit_batch(batch)?;
        Ok(())
    }

    pub fn is_profile_registered(&self, profile: &[u8; 32]) -> Result<bool> {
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

    fn build_public_inputs(
        &self,
        rec: &Fip106SectorRecord,
        stage: u8,
        beacon: [u8; 32],
        stage_seed: [u8; 32],
        challenge_height: u64,
        openings: [StorageSealSampleOpening; STORAGE_SEAL_SAMPLES],
    ) -> Result<StorageSealPublicInputs> {
        let (_, _, ticket, pc_id) = rec.derive_ids()?;
        let replica_id = rec.replica_id()?;
        let mask = ((1u64 << self.sector_depth) - 1) as u32;
        let derived = derive_fip106_challenge_indices_masked(&stage_seed, STORAGE_SEAL_SAMPLES, mask)
            .ok_or_else(|| anyhow::anyhow!("FIP-106 index derivation exhausted"))?;
        let indices: [u32; STORAGE_SEAL_SAMPLES] = std::array::from_fn(|i| derived[i]);
        for i in 0..STORAGE_SEAL_SAMPLES {
            if openings[i].index != indices[i] {
                bail!("opening {i} index {} != derived index {}", openings[i].index, indices[i]);
            }
            if openings[i].col_merkle_proof.siblings.len() != self.sector_depth {
                bail!(
                    "opening {i} Merkle depth {} != expected sector depth {}",
                    openings[i].col_merkle_proof.siblings.len(),
                    self.sector_depth
                );
            }
        }
        Ok(StorageSealPublicInputs {
            stage,
            profile: rec.profile,
            pc_id,
            ticket,
            replica_id,
            comm_d: rec.comm_d,
            comm_c: rec.comm_c,
            comm_r: rec.comm_r,
            stage_seed,
            beacon,
            precommit_height: rec.precommit_height,
            challenge_height,
            indices,
            openings,
        })
    }

    /// Admits a signed `PreCommitSector` envelope with real Winterfell `StorageSealAir` stage-0 verification.
    pub fn precommit(
        &self,
        rec: &Fip106SectorRecord,
        claimed_pc_id: [u8; 32],
        openings: [StorageSealSampleOpening; STORAGE_SEAL_SAMPLES],
        proof_bytes: &[u8],
        signature: &[u8],
    ) -> Result<Fip106SectorEntry> {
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
        // Durable registry-wide network binding (`[NODE-M10]`): once bound, a registry cannot mix networks.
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
        if rec.profile != fip106_storage_seal_profile_v2() || !self.is_profile_registered(&rec.profile)? {
            bail!("unregistered FIP-106 proof profile");
        }
        if rec.kind == 1 {
            if rec.assignment_id == [0u8; 32] || !self.is_assignment_authorized(&rec.assignment_id)? {
                bail!("unauthorized AC assignment_id");
            }
            if rec.comm_d == crate::reference_data::reserved_comm_d() {
                bail!("AC sector cannot claim reserved zero-data comm_d");
            }
        } else if rec.kind == 0 {
            if rec.assignment_id != [0u8; 32] {
                bail!("RC sector must carry zero assignment_id");
            }
        } else {
            bail!("invalid sector kind {}", rec.kind);
        }

        let (provider_id, ctx, ticket, pc_id) = rec.derive_ids()?;
        if claimed_pc_id != pc_id {
            bail!("pc_id mismatch for submitted sector record");
        }

        // Strict signature check BEFORE STARK verification (FIP-106 §3.3).
        let unsigned = encode_precommit_unsigned_body(&ctx, &rec.provider_pubkey, &rec.comm_c, &rec.comm_r, proof_bytes)?;
        let msg_digest = porep_hash("message", &unsigned);
        if !verify_signature(SigAlg::MlDsa65, &rec.provider_pubkey, &msg_digest, signature) {
            bail!("invalid ML-DSA-65 PreCommitSector signature");
        }

        // Durable uniqueness checks.
        if let Some(hw) = self.high_water_sector(&provider_id)? {
            if rec.sector_number <= hw {
                bail!("sector_number {} not strictly greater than high-water mark {hw}", rec.sector_number);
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
            if pred.status != Fip106SectorStatus::Active || pred.provider_id != provider_id || pred.record.kind != 0 {
                bail!("replacement target must be an active RC sector owned by same provider");
            }
            if self.provider.get_storage(&self.reg_addr, &Self::key(b"pend_rep:", &rec.replaces_pc_id))?.is_some() {
                bail!("replacement target already has a pending successor");
            }
            pred.lineage_id
        } else {
            pc_id
        };

        // Verify Winterfell StorageSealAir stage-0 screening proof with pinned OptionSet.
        let screen_seed = rec.screen_seed()?;
        let pi = self.build_public_inputs(rec, 0, rec.beacon_0, screen_seed, h_chal, openings)?;
        verify_storage_seal_stark(proof_bytes, &pi)
            .map_err(|e| anyhow::anyhow!("PreCommitSector StorageSealAir rejected: {e}"))?;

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
        batch.storage.insert((self.reg_addr, b"net_id".to_vec()), Some(net_bytes.to_vec()));
        batch.storage.insert(
            (self.reg_addr, Self::key(b"hw:", &provider_id)),
            Some(rec.sector_number.to_le_bytes().to_vec()),
        );
        batch.storage.insert((self.reg_addr, Self::key(b"res_r:", &rec.comm_r)), Some(vec![1]));
        batch.storage.insert(
            (self.reg_addr, Self::key(b"pc:", &pc_id)),
            Some(serde_json::to_vec(&entry)?),
        );
        if rec.replaces_pc_id != [0u8; 32] {
            batch.storage.insert(
                (self.reg_addr, Self::key(b"pend_rep:", &rec.replaces_pc_id)),
                Some(pc_id.to_vec()),
            );
        }
        self.provider.commit_batch(batch)?;
        Ok(entry)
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

    /// Admits a signed `ProveCommitSector` envelope within strict `(h_chal, h_exp]`, verifying
    /// the fresh stage-1 Winterfell `StorageSealAir` proof and atomically retiring any predecessor.
    pub fn prove_commit(
        &self,
        pc_id: [u8; 32],
        inclusion_height: u64,
        beacon_1: [u8; 32],
        openings: [StorageSealSampleOpening; STORAGE_SEAL_SAMPLES],
        proof_bytes: &[u8],
        signature: &[u8],
    ) -> Result<Fip106SectorEntry> {
        let Some(mut entry) = self.get_entry(&pc_id)? else {
            bail!("unknown precommit_id");
        };
        if entry.status != Fip106SectorStatus::Pending {
            bail!("precommit is not pending (status={:?})", entry.status);
        }
        if entry.record.profile != fip106_storage_seal_profile_v2()
            || !self.is_profile_registered(&entry.record.profile)? {
            bail!("unavailable observation profile");
        }
        if inclusion_height <= entry.challenge_height || inclusion_height > entry.expiry_height {
            bail!(
                "inclusion_height {inclusion_height} outside strict window ({}, {}]",
                entry.challenge_height,
                entry.expiry_height
            );
        }

        // Strict signature check BEFORE STARK verification (FIP-106 §3.3).
        let unsigned = encode_provecommit_unsigned_body(
            entry.record.chain_id,
            &entry.record.genesis_hash,
            &entry.record.profile,
            &pc_id,
            proof_bytes,
        )?;
        let msg_digest = porep_hash("message", &unsigned);
        if !verify_signature(SigAlg::MlDsa65, &entry.record.provider_pubkey, &msg_digest, signature) {
            bail!("invalid ML-DSA-65 ProveCommitSector signature");
        }

        let chal_seed = entry.record.challenge_seed(&beacon_1)?;
        let pi = self.build_public_inputs(
            &entry.record,
            1,
            beacon_1,
            chal_seed,
            entry.challenge_height,
            openings,
        )?;
        verify_storage_seal_stark(proof_bytes, &pi)
            .map_err(|e| anyhow::anyhow!("ProveCommitSector StorageSealAir rejected: {e}"))?;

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
        batch.storage.insert(
            (self.reg_addr, Self::key(b"lin:", &entry.lineage_id)),
            Some(pc_id.to_vec()),
        );
        batch.storage.insert(
            (self.reg_addr, b"lin_count".to_vec()),
            Some(next_lin_count.to_le_bytes().to_vec()),
        );
        self.provider.commit_batch(batch)?;
        Ok(entry)
    }

    fn build_koala_public_inputs(
        &self,
        rec: &Fip106SectorRecord,
        stage: u8,
        beacon: [u8; 32],
        stage_seed: [u8; 32],
        challenge_height: u64,
        openings: [KoalaStorageSealSampleOpening; KOALA_SEAL_SAMPLES],
    ) -> Result<KoalaStorageSealPublicInputs> {
        let (_, _, ticket, pc_id) = rec.derive_ids()?;
        let replica_id = rec.replica_id()?;
        let mask = ((1u64 << self.sector_depth) - 1) as u32;
        let derived = derive_fip106_challenge_indices_masked(&stage_seed, KOALA_SEAL_SAMPLES, mask)
            .ok_or_else(|| anyhow::anyhow!("FIP-106 index derivation exhausted"))?;
        let indices: [u32; KOALA_SEAL_SAMPLES] = std::array::from_fn(|i| derived[i]);
        for i in 0..KOALA_SEAL_SAMPLES {
            if openings[i].index != indices[i] {
                bail!(
                    "Koala opening {i} index {} != derived index {}",
                    openings[i].index,
                    indices[i]
                );
            }
            if openings[i].col_merkle_proof.siblings.len() != self.sector_depth {
                bail!(
                    "Koala opening {i} Merkle depth {} != expected sector depth {}",
                    openings[i].col_merkle_proof.siblings.len(),
                    self.sector_depth
                );
            }
        }
        Ok(KoalaStorageSealPublicInputs {
            stage,
            profile: rec.profile,
            pc_id,
            ticket,
            replica_id,
            comm_d: rec.comm_d,
            comm_c: rec.comm_c,
            comm_r: rec.comm_r,
            stage_seed,
            beacon,
            precommit_height: rec.precommit_height,
            challenge_height,
            indices,
            openings,
        })
    }

    /// Protocol V13: Admits a signed `PreCommitSector` envelope with unified Plonky3 KoalaBear
    /// `KoalaStorageSealAir` (`FTSEAL02`) stage-0 screening proof verification.
    pub fn precommit_koala(
        &self,
        rec: &Fip106SectorRecord,
        claimed_pc_id: [u8; 32],
        openings: [KoalaStorageSealSampleOpening; KOALA_SEAL_SAMPLES],
        proof_bytes: &[u8],
        signature: &[u8],
    ) -> Result<Fip106SectorEntry> {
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
        if rec.profile != fip106_koala_storage_seal_profile_v2()
            || !self.is_profile_registered(&rec.profile)?
        {
            bail!("unregistered FIP-106 KoalaBear proof profile");
        }
        if rec.kind == 1 {
            if rec.assignment_id == [0u8; 32] || !self.is_assignment_authorized(&rec.assignment_id)? {
                bail!("unauthorized AC assignment_id");
            }
            if rec.comm_d == crate::reference_data::reserved_comm_d() {
                bail!("AC sector cannot claim reserved zero-data comm_d");
            }
        } else if rec.kind == 0 {
            if rec.assignment_id != [0u8; 32] {
                bail!("RC sector must carry zero assignment_id");
            }
        } else {
            bail!("invalid sector kind {}", rec.kind);
        }

        let (provider_id, ctx, ticket, pc_id) = rec.derive_ids()?;
        if claimed_pc_id != pc_id {
            bail!("pc_id mismatch for submitted sector record");
        }

        // Strict signature check BEFORE STARK verification (FIP-106 §3.3).
        let unsigned = encode_precommit_unsigned_body(
            &ctx,
            &rec.provider_pubkey,
            &rec.comm_c,
            &rec.comm_r,
            proof_bytes,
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
        let pi = self.build_koala_public_inputs(
            rec,
            0,
            rec.beacon_0,
            screen_seed,
            h_chal,
            openings,
        )?;
        verify_koala_storage_seal(proof_bytes, &pi)
            .map_err(|e| anyhow::anyhow!("PreCommitSector KoalaStorageSealAir rejected: {e}"))?;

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
        if rec.replaces_pc_id != [0u8; 32] {
            batch.storage.insert(
                (self.reg_addr, Self::key(b"pend_rep:", &rec.replaces_pc_id)),
                Some(pc_id.to_vec()),
            );
        }
        self.provider.commit_batch(batch)?;
        Ok(entry)
    }

    /// Protocol V13: Admits a signed `ProveCommitSector` envelope within strict `(h_chal, h_exp]`,
    /// verifying the fresh stage-1 unified KoalaBear `KoalaStorageSealAir` (`FTSEAL02`) proof.
    pub fn prove_commit_koala(
        &self,
        pc_id: [u8; 32],
        inclusion_height: u64,
        beacon_1: [u8; 32],
        openings: [KoalaStorageSealSampleOpening; KOALA_SEAL_SAMPLES],
        proof_bytes: &[u8],
        signature: &[u8],
    ) -> Result<Fip106SectorEntry> {
        let Some(mut entry) = self.get_entry(&pc_id)? else {
            bail!("unknown precommit_id");
        };
        if entry.status != Fip106SectorStatus::Pending {
            bail!("precommit is not pending (status={:?})", entry.status);
        }
        if entry.record.profile != fip106_koala_storage_seal_profile_v2()
            || !self.is_profile_registered(&entry.record.profile)?
        {
            bail!("unavailable KoalaBear storage seal profile");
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
            proof_bytes,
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
        let pi = self.build_koala_public_inputs(
            &entry.record,
            1,
            beacon_1,
            chal_seed,
            entry.challenge_height,
            openings,
        )?;
        verify_koala_storage_seal(proof_bytes, &pi)
            .map_err(|e| anyhow::anyhow!("ProveCommitSector KoalaStorageSealAir rejected: {e}"))?;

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
        batch.storage.insert(
            (self.reg_addr, Self::key(b"lin:", &entry.lineage_id)),
            Some(pc_id.to_vec()),
        );
        batch.storage.insert(
            (self.reg_addr, b"lin_count".to_vec()),
            Some(next_lin_count.to_le_bytes().to_vec()),
        );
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
            .with_sector_depth(6);
        let profile = fip106_storage_seal_profile_v2();
        eng.register_profile(profile).unwrap();
        let assignment = [0xAA; 32];
        eng.authorize_assignment(assignment).unwrap();
        let kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();

        let dummy_openings: [StorageSealSampleOpening; STORAGE_SEAL_SAMPLES] =
            std::array::from_fn(|i| StorageSealSampleOpening {
                index: (i + 1) as u32,
                parent_index: 0,
                parent_col_digest: [0; 32],
                data_node: [0; 32],
                col_leaf: Default::default(),
                replica_leaf: Default::default(),
                col_merkle_proof: fort_crypto::StorageSealMerkleProof {
                    leaf_index: (i + 1) as u32,
                    siblings: vec![],
                },
                replica_merkle_proof: fort_crypto::StorageSealMerkleProof {
                    leaf_index: (i + 1) as u32,
                    siblings: vec![],
                },
                data_merkle_proof: fort_crypto::StorageSealMerkleProof {
                    leaf_index: (i + 1) as u32,
                    siblings: vec![],
                },
                parent_merkle_proof: fort_crypto::StorageSealMerkleProof {
                    leaf_index: 0,
                    siblings: vec![],
                },
            });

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
            .precommit(&wrong_net, pc_wrong, dummy_openings.clone(), &[1], &[1])
            .unwrap_err();
        assert!(err.to_string().contains("network identity mismatch"));

        // AC sector using reserved_comm_d() MUST be rejected.
        let ac_reserved = Fip106SectorRecord {
            chain_id: 4314,
            comm_d: crate::reference_data::reserved_comm_d(),
            ..wrong_net
        };
        let (_, _, _, pc_res) = ac_reserved.derive_ids().unwrap();
        let err2 = eng
            .precommit(&ac_reserved, pc_res, dummy_openings, &[1], &[1])
            .unwrap_err();
        assert!(err2.to_string().contains("reserved zero-data comm_d"));
    }
}
