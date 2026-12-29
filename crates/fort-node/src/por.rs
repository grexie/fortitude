//! Protocol V13 (`v0.8.0`) `FIP-113` Proof-of-Retrievability (`PoR`) Audit Engine & Dual-Signed Receipts.
//!
//! Responsibilities:
//! - Deterministic epoch `PoR` challenge derivation from `beacon.rs` randomness.
//! - P2P challenge/response envelopes (`PorChallenge`, `PorChunkResponse`).
//! - Dual-signed `fort:por:v1:` `RetrievalAuditReceipt` (`Passed` or `Failed`).
//! - Verification of `FIP-113` chunk Merkle proofs (`verify_fip113_chunk_proof`) against registered
//!   `ArchiveSegmentRecord.shard_roots[shard_index]`.
//! - 3-failure fault escalation into `EpochEngine::record_retrieval_fault_strike` (`FIP-111`)
//!   and `SubmitArchiveAppeal` dispute persistence.

use crate::archive::verify_fip113_chunk_proof;
use crate::archive_service::{ArchiveService, ARCHIVE_TOTAL_SHARDS};
use crate::epoch::EpochEngine;
use anyhow::{bail, ensure, Result};
use fort_crypto::{sha3_256, verify_signature, Address, PqKeypair, SigAlg};
use fort_state::{StateProvider, StateWriteBatch};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;

/// Maximum length of a `SubmitArchiveAppeal` reason string (bytes).
pub const MAX_APPEAL_REASON_BYTES: usize = 512;

/// Durable state namespace for V13 `FIP-113` retrieval audit receipts and appeals.
pub fn por_registry_address() -> Address {
    Address(sha3_256(b"fort:v13:por:registry:v1"))
}

/// Deterministic `FIP-113` PoR challenge derived from the finalized epoch beacon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PorChallenge {
    pub challenge_id: [u8; 32],
    pub epoch: u64,
    pub segment_id: [u8; 32],
    pub shard_index: u8,
    pub chunk_index: u32,
    pub challenger: Address,
    pub target_provider_id: [u8; 32],
}

/// Derives a deterministic `FIP-113` PoR challenge from the epoch beacon and segment metadata.
pub fn derive_por_challenge(
    epoch: u64,
    beacon_value: &[u8; 32],
    segment_id: [u8; 32],
    shard_index: u8,
    chunks_per_shard: u32,
    challenger: Address,
    target_provider_id: [u8; 32],
) -> Result<PorChallenge> {
    ensure!(
        (shard_index as usize) < ARCHIVE_TOTAL_SHARDS,
        "invalid shard_index {shard_index}"
    );
    ensure!(chunks_per_shard > 0, "chunks_per_shard must be > 0");
    let mut buf = Vec::with_capacity(128);
    buf.extend_from_slice(b"fort:por:chal:v1:");
    buf.extend_from_slice(&epoch.to_le_bytes());
    buf.extend_from_slice(beacon_value);
    buf.extend_from_slice(&segment_id);
    buf.push(shard_index);
    buf.extend_from_slice(challenger.as_bytes());
    buf.extend_from_slice(&target_provider_id);
    let challenge_id = sha3_256(&buf);
    let word = u32::from_le_bytes([
        challenge_id[0],
        challenge_id[1],
        challenge_id[2],
        challenge_id[3],
    ]);
    let chunk_index = word % chunks_per_shard;
    Ok(PorChallenge {
        challenge_id,
        epoch,
        segment_id,
        shard_index,
        chunk_index,
        challenger,
        target_provider_id,
    })
}

/// P2P chunk response carrying the challenged shard slice and its `FIP-113` Merkle proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PorChunkResponse {
    pub challenge_id: [u8; 32],
    pub chunk_index: u32,
    pub chunk_bytes: Vec<u8>,
    pub merkle_proof: Vec<(bool, [u8; 32])>,
    pub provider_pubkey: Vec<u8>,
    pub provider_signature: Vec<u8>,
}

impl PorChunkResponse {
    pub fn response_digest(
        challenge_id: &[u8; 32],
        chunk_index: u32,
        chunk_bytes: &[u8],
    ) -> [u8; 32] {
        let mut buf = Vec::with_capacity(64 + 32);
        buf.extend_from_slice(b"fort:por:resp:v1:");
        buf.extend_from_slice(challenge_id);
        buf.extend_from_slice(&chunk_index.to_le_bytes());
        buf.extend_from_slice(&sha3_256(chunk_bytes));
        sha3_256(&buf)
    }

    pub fn sign(
        challenge: &PorChallenge,
        chunk_bytes: Vec<u8>,
        merkle_proof: Vec<(bool, [u8; 32])>,
        provider_kp: &PqKeypair,
    ) -> Result<Self> {
        let digest = Self::response_digest(&challenge.challenge_id, challenge.chunk_index, &chunk_bytes);
        let sig = provider_kp.sign(&digest)?;
        Ok(Self {
            challenge_id: challenge.challenge_id,
            chunk_index: challenge.chunk_index,
            chunk_bytes,
            merkle_proof,
            provider_pubkey: provider_kp.pubkey.clone(),
            provider_signature: sig,
        })
    }

    pub fn verify_against_root(&self, expected_shard_root: &[u8; 32]) -> bool {
        let digest = Self::response_digest(&self.challenge_id, self.chunk_index, &self.chunk_bytes);
        if !verify_signature(
            SigAlg::MlDsa65,
            &self.provider_pubkey,
            &digest,
            &self.provider_signature,
        ) {
            return false;
        }
        verify_fip113_chunk_proof(
            self.chunk_index,
            &self.chunk_bytes,
            &self.merkle_proof,
            None,
            expected_shard_root,
        )
    }
}

/// Dual-signed `fort:por:v1:` `RetrievalAuditReceipt` submitted on-chain via `SubmitRetrievalAudit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetrievalAuditReceipt {
    pub challenge: PorChallenge,
    pub passed: bool,
    pub chunk_hash: [u8; 32],
    pub challenger_pubkey: Vec<u8>,
    pub challenger_signature: Vec<u8>,
    /// Required when `passed == true` (dual-signed receipt proving honest retrieval!).
    pub provider_pubkey: Vec<u8>,
    pub provider_signature: Vec<u8>,
}

impl RetrievalAuditReceipt {
    /// Canonical `fort:por:v1:` signing digest bound to both challenger and provider.
    pub fn signing_digest(&self) -> [u8; 32] {
        Self::digest_parts(&self.challenge, self.passed, &self.chunk_hash)
    }

    pub fn digest_parts(challenge: &PorChallenge, passed: bool, chunk_hash: &[u8; 32]) -> [u8; 32] {
        let mut buf = Vec::with_capacity(160);
        buf.extend_from_slice(b"fort:por:v1:");
        buf.extend_from_slice(&challenge.challenge_id);
        buf.extend_from_slice(&challenge.epoch.to_le_bytes());
        buf.extend_from_slice(&challenge.segment_id);
        buf.push(challenge.shard_index);
        buf.extend_from_slice(&challenge.chunk_index.to_le_bytes());
        buf.extend_from_slice(challenge.challenger.as_bytes());
        buf.extend_from_slice(&challenge.target_provider_id);
        buf.push(if passed { 1 } else { 0 });
        buf.extend_from_slice(chunk_hash);
        sha3_256(&buf)
    }

    /// Creates a dual-signed `Passed` receipt after verifying `PorChunkResponse`.
    pub fn create_passed(
        challenge: PorChallenge,
        chunk_bytes: &[u8],
        challenger_kp: &PqKeypair,
        provider_kp: &PqKeypair,
    ) -> Result<Self> {
        let chunk_hash = sha3_256(chunk_bytes);
        let d = Self::digest_parts(&challenge, true, &chunk_hash);
        let challenger_signature = challenger_kp.sign(&d)?;
        let provider_signature = provider_kp.sign(&d)?;
        Ok(Self {
            challenge,
            passed: true,
            chunk_hash,
            challenger_pubkey: challenger_kp.pubkey.clone(),
            challenger_signature,
            provider_pubkey: provider_kp.pubkey.clone(),
            provider_signature,
        })
    }

    /// Creates a challenger-signed `Failed` receipt (provider timed out or served corrupted chunk).
    pub fn create_failed(challenge: PorChallenge, challenger_kp: &PqKeypair) -> Result<Self> {
        let chunk_hash = [0u8; 32];
        let d = Self::digest_parts(&challenge, false, &chunk_hash);
        let challenger_signature = challenger_kp.sign(&d)?;
        Ok(Self {
            challenge,
            passed: false,
            chunk_hash,
            challenger_pubkey: challenger_kp.pubkey.clone(),
            challenger_signature,
            provider_pubkey: Vec::new(),
            provider_signature: Vec::new(),
        })
    }

    /// Verifies cryptographic signatures, non-self-audit invariant, and challenger/provider identity bindings.
    pub fn verify_signatures(&self) -> Result<()> {
        ensure!(
            Address::from_pubkey(&self.challenger_pubkey) == self.challenge.challenger,
            "PoR receipt challenger_pubkey does not match challenger address"
        );
        // `[AUD-POR-01]` Forbid self-auditing so a provider cannot farm Passed receipts on itself!
        ensure!(
            crate::porep::derive_provider_id(&self.challenger_pubkey)
                != self.challenge.target_provider_id,
            "PoR self-audit rejected: challenger cannot audit its own provider_id"
        );
        let d = self.signing_digest();
        ensure!(
            verify_signature(
                SigAlg::MlDsa65,
                &self.challenger_pubkey,
                &d,
                &self.challenger_signature
            ),
            "invalid ML-DSA-65 challenger signature on fort:por:v1 receipt"
        );
        if self.passed {
            let derived_pid = crate::porep::derive_provider_id(&self.provider_pubkey);
            ensure!(
                derived_pid == self.challenge.target_provider_id,
                "PoR passed receipt provider_pubkey does not match target_provider_id"
            );
            ensure!(
                verify_signature(
                    SigAlg::MlDsa65,
                    &self.provider_pubkey,
                    &d,
                    &self.provider_signature
                ),
                "invalid ML-DSA-65 provider signature on dual-signed fort:por:v1 receipt"
            );
        }
        Ok(())
    }
}

/// Persisted `SubmitArchiveAppeal` dispute record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PorArchiveAppeal {
    pub appeal_id: [u8; 32],
    pub segment_id: [u8; 32],
    pub shard_index: u8,
    pub challenger: Address,
    pub reason: String,
    pub resolved: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PorRegistryState {
    pub verified_passed_audits: u64,
    pub verified_failed_audits: u64,
    /// Seen `challenge_id` hex strings preventing receipt replay.
    pub seen_challenges: BTreeMap<String, bool>,
    pub appeals: BTreeMap<String, PorArchiveAppeal>,
}

/// Default number of protocol-assigned PoR auditors selected per `(epoch, segment_id, shard_index)` (`MONETARY-007`).
pub const POR_ASSIGNED_AUDITORS_PER_SHARD: usize = 3;
/// Minimum challenge-response timeout blocks before a `Failed` PoR strike may be recorded (`MONETARY-007`).
pub const POR_FAILURE_TIMEOUT_BLOCKS: u64 = 15;

/// Deterministically selects `min(max_auditors, eligible_non_target.len())` protocol-assigned
/// PoR auditors from sorted eligible non-equivocated providers (excluding `target_addr`) using
/// the finalized epoch beacon (`MONETARY-007`).
pub fn select_expected_por_auditors(
    beacon_value: &[u8; 32],
    segment_id: &[u8; 32],
    shard_index: u8,
    eligible_providers: &[Address],
    target_addr: Address,
    max_auditors: usize,
) -> Vec<Address> {
    let mut pool: Vec<Address> = eligible_providers
        .iter()
        .copied()
        .filter(|a| *a != target_addr)
        .collect();
    pool.sort();
    pool.dedup();
    if pool.is_empty() || max_auditors == 0 {
        return Vec::new();
    }
    let want = max_auditors.min(pool.len());
    let mut scored: Vec<([u8; 32], Address)> = pool
        .into_iter()
        .map(|addr| {
            let mut buf = Vec::with_capacity(112);
            buf.extend_from_slice(b"fort:por:auditor-rank:v1:");
            buf.extend_from_slice(beacon_value);
            buf.extend_from_slice(segment_id);
            buf.push(shard_index);
            buf.extend_from_slice(addr.as_bytes());
            (sha3_256(&buf), addr)
        })
        .collect();
    scored.sort_by_key(|(h, _)| *h);
    scored.into_iter().take(want).map(|(_, a)| a).collect()
}

/// Durable V13 `FIP-113` PoR Audit Engine.
pub struct PorAuditEngine {
    provider: Arc<dyn StateProvider>,
    reg_addr: Address,
}

impl PorAuditEngine {
    pub fn new(provider: Arc<dyn StateProvider>) -> Self {
        Self {
            provider,
            reg_addr: por_registry_address(),
        }
    }

    fn seen_chal_key(epoch: u64, challenge_id: &[u8; 32]) -> Vec<u8> {
        let mut k = Vec::with_capacity(5 + 8 + 32);
        k.extend_from_slice(b"chal:");
        k.extend_from_slice(&epoch.to_le_bytes());
        k.extend_from_slice(challenge_id);
        k
    }

    fn epoch_credits_key(epoch: u64) -> Vec<u8> {
        let mut k = Vec::with_capacity(12 + 8);
        k.extend_from_slice(b"por_credits:");
        k.extend_from_slice(&epoch.to_le_bytes());
        k
    }

    fn epoch_chal_list_key(epoch: u64) -> Vec<u8> {
        let mut k = Vec::with_capacity(10 + 8);
        k.extend_from_slice(b"chal_list:");
        k.extend_from_slice(&epoch.to_le_bytes());
        k
    }

    /// Stages deletion of all per-epoch PoR challenge replay & credit keys after `epoch` settles
    /// (`STORAGE-014` — bounds per-epoch PoR storage growth!).
    pub fn stage_prune_epoch(&self, epoch: u64) -> Result<StateWriteBatch> {
        let mut batch = StateWriteBatch::default();
        batch
            .storage
            .insert((self.reg_addr, Self::epoch_credits_key(epoch)), None);
        let list_key = Self::epoch_chal_list_key(epoch);
        if let Some(raw) = self.provider.get_storage(&self.reg_addr, &list_key)? {
            if let Ok(ids) = serde_json::from_slice::<Vec<String>>(&raw) {
                for id_hex in ids {
                    if let Ok(bytes) = hex::decode(&id_hex) {
                        if let Ok(cid) = <[u8; 32]>::try_from(bytes) {
                            batch
                                .storage
                                .insert((self.reg_addr, Self::seen_chal_key(epoch, &cid)), None);
                        }
                    }
                }
            }
            batch.storage.insert((self.reg_addr, list_key), None);
        }
        Ok(batch)
    }

    /// Returns passed PoR audit work counts per `provider_id` in `epoch` (`MONETARY-002`).
    pub fn por_passed_credits_for_epoch(&self, epoch: u64) -> Result<BTreeMap<[u8; 32], u64>> {
        let Some(raw) = self
            .provider
            .get_storage(&self.reg_addr, &Self::epoch_credits_key(epoch))?
        else {
            return Ok(BTreeMap::new());
        };
        let map: BTreeMap<String, u64> = serde_json::from_slice(&raw)?;
        let mut out = BTreeMap::new();
        for (k, v) in map {
            if let Ok(bytes) = hex::decode(&k) {
                if let Ok(pid) = <[u8; 32]>::try_from(bytes) {
                    if v > 0 {
                        out.insert(pid, v);
                    }
                }
            }
        }
        Ok(out)
    }

    fn is_challenge_seen(&self, epoch: u64, challenge_id: &[u8; 32], st: &PorRegistryState) -> Result<bool> {
        if self
            .provider
            .get_storage(&self.reg_addr, &Self::seen_chal_key(epoch, challenge_id))?
            .is_some()
        {
            return Ok(true);
        }
        Ok(st.seen_challenges.contains_key(&hex::encode(challenge_id)))
    }

    pub fn load_state(&self) -> Result<PorRegistryState> {
        let Some(raw) = self.provider.get_storage(&self.reg_addr, b"state")? else {
            return Ok(PorRegistryState::default());
        };
        Ok(serde_json::from_slice(&raw)?)
    }

    /// Stages a `FIP-113` `RetrievalAuditReceipt` verification + archive PoR credit + optional
    /// fault strike atomically into a `StateWriteBatch` (`MONETARY-007`, `STORAGE-006`, `STORAGE-014`).
    ///
    /// Fails closed if:
    /// 1. The epoch beacon does not exist or is not `BeaconStatus::Finalized`.
    /// 2. The shard is not confirmed in `ArchiveService` or `confirmed_provider != target_provider_id`.
    /// 3. The challenger is not a registered non-equivocated provider selected by `select_expected_por_auditors`.
    /// 4. A `Failed` receipt is submitted before `challenge_issued_height + timeout_blocks` when height gating is supplied.
    #[allow(clippy::too_many_arguments)]
    pub fn stage_submit_receipt_at_height(
        &self,
        receipt: &RetrievalAuditReceipt,
        chunk_response: Option<&PorChunkResponse>,
        archive_svc: &ArchiveService,
        epoch_eng: &EpochEngine,
        timeout_gate: Option<(u64, u64, u64)>,
    ) -> Result<(Option<u32>, StateWriteBatch)> {
        receipt.verify_signatures()?;
        let arch_st = archive_svc.load_state()?;
        let Some(seg) = arch_st.get_segment(&receipt.challenge.segment_id) else {
            bail!("PoR receipt references unknown archive segment");
        };
        ensure!(
            (receipt.challenge.shard_index as usize) < ARCHIVE_TOTAL_SHARDS,
            "PoR receipt invalid shard_index"
        );
        // MONETARY-007: Fail closed unless the shard is confirmed AND held by target_provider_id!
        let shard_key = receipt.challenge.shard_index.to_string();
        let target_pid_hex = hex::encode(receipt.challenge.target_provider_id);
        let Some(confirmed_pid) = seg.confirmed_shards.get(&shard_key) else {
            bail!(
                "MONETARY-007: PoR shard {} of segment is not confirmed in ArchiveService",
                receipt.challenge.shard_index
            );
        };
        ensure!(
            confirmed_pid == &target_pid_hex,
            "PoR target_provider_id does not hold shard {} of segment",
            receipt.challenge.shard_index
        );
        // MONETARY-007: Fail closed unless the epoch beacon exists and is strictly Finalized!
        let mut bkey = Vec::with_capacity(14);
        bkey.extend_from_slice(b"epoch:");
        bkey.extend_from_slice(&receipt.challenge.epoch.to_le_bytes());
        let raw_b = self
            .provider
            .get_storage(&crate::beacon::beacon_registry_address(), &bkey)?
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "MONETARY-007: missing randomness beacon for PoR epoch {}",
                    receipt.challenge.epoch
                )
            })?;
        let brec: crate::beacon::BeaconEpochRecord = serde_json::from_slice(&raw_b)?;
        ensure!(
            brec.status == crate::beacon::BeaconStatus::Finalized,
            "MONETARY-007: PoR epoch {} beacon is {:?}, must be Finalized",
            receipt.challenge.epoch,
            brec.status
        );
        let expected_chal = derive_por_challenge(
            receipt.challenge.epoch,
            &brec.beacon_value,
            receipt.challenge.segment_id,
            receipt.challenge.shard_index,
            seg.chunks_per_shard,
            receipt.challenge.challenger,
            receipt.challenge.target_provider_id,
        )?;
        ensure!(
            expected_chal == receipt.challenge,
            "PoR challenge does not match finalized epoch beacon derivation"
        );

        // MONETARY-007: Enforce registered non-equivocated challenger, unsettled epoch (blocks
        // cross-epoch replay after `stage_prune_epoch` clears `chal:<epoch>:*`), & protocol-selected auditor!
        let ep_st = epoch_eng.load_state()?;
        ensure!(
            receipt.challenge.epoch > ep_st.last_settled_epoch,
            "MONETARY-007: PoR receipt epoch {} already settled (<= {})",
            receipt.challenge.epoch,
            ep_st.last_settled_epoch
        );
        let eligible_addrs: Vec<Address> = ep_st
            .providers
            .values()
            .filter(|p| !p.equivocated)
            .map(|p| p.address)
            .collect();
        let target_addr = ep_st
            .get_provider(&receipt.challenge.target_provider_id)
            .map(|p| p.address)
            .unwrap_or(Address::ZERO);
        let selected_auditors = select_expected_por_auditors(
            &brec.beacon_value,
            &receipt.challenge.segment_id,
            receipt.challenge.shard_index,
            &eligible_addrs,
            target_addr,
            POR_ASSIGNED_AUDITORS_PER_SHARD,
        );
        ensure!(
            selected_auditors.contains(&receipt.challenge.challenger),
            "MONETARY-007: PoR challenger {} is not a protocol-selected auditor for this shard/epoch",
            receipt.challenge.challenger.to_bech32m()
        );

        let expected_root = &seg.shard_roots[receipt.challenge.shard_index as usize];
        let mut st = self.load_state()?;
        if self.is_challenge_seen(receipt.challenge.epoch, &receipt.challenge.challenge_id, &st)? {
            bail!(
                "duplicate PoR challenge_id {} replay rejected",
                hex::encode(receipt.challenge.challenge_id)
            );
        }

        let mut batch = StateWriteBatch::default();
        if receipt.passed {
            let Some(resp) = chunk_response else {
                bail!("PoR passed receipt requires PorChunkResponse with FIP-113 Merkle proof");
            };
            ensure!(
                resp.challenge_id == receipt.challenge.challenge_id
                    && resp.chunk_index == receipt.challenge.chunk_index,
                "PoR chunk response does not match receipt challenge"
            );
            ensure!(
                crate::porep::derive_provider_id(&resp.provider_pubkey)
                    == receipt.challenge.target_provider_id,
                "PoR chunk response provider_pubkey does not match target_provider_id"
            );
            ensure!(
                !resp.chunk_bytes.is_empty() && resp.chunk_bytes.len() <= seg.chunk_size as usize,
                "PoR chunk response length {} out of bounds (1..={})",
                resp.chunk_bytes.len(),
                seg.chunk_size
            );
            let expected_depth = if seg.chunks_per_shard <= 1 {
                0usize
            } else {
                (seg.chunks_per_shard as usize)
                    .next_power_of_two()
                    .trailing_zeros() as usize
            };
            ensure!(
                resp.merkle_proof.len() == expected_depth,
                "PoR chunk Merkle proof depth {} != expected {expected_depth}",
                resp.merkle_proof.len()
            );
            ensure!(
                sha3_256(&resp.chunk_bytes) == receipt.chunk_hash,
                "PoR chunk response bytes do not match receipt chunk_hash"
            );
            ensure!(
                resp.verify_against_root(expected_root),
                "PoR chunk Merkle proof failed verification against registered shard_root"
            );
            st.verified_passed_audits = st.verified_passed_audits.saturating_add(1);
            // STORAGE-014: Store seen challenge in sharded per-epoch key + per-epoch index for pruning!
            batch.storage.insert(
                (
                    self.reg_addr,
                    Self::seen_chal_key(receipt.challenge.epoch, &receipt.challenge.challenge_id),
                ),
                Some(vec![1]),
            );
            let mut chal_list: Vec<String> = self
                .provider
                .get_storage(&self.reg_addr, &Self::epoch_chal_list_key(receipt.challenge.epoch))?
                .and_then(|raw| serde_json::from_slice(&raw).ok())
                .unwrap_or_default();
            chal_list.push(hex::encode(receipt.challenge.challenge_id));
            batch.storage.insert(
                (self.reg_addr, Self::epoch_chal_list_key(receipt.challenge.epoch)),
                Some(serde_json::to_vec(&chal_list)?),
            );
            // MONETARY-002: Credit verified PoR work to both auditor and responding provider for this epoch.
            let mut credits: BTreeMap<String, u64> = self
                .provider
                .get_storage(&self.reg_addr, &Self::epoch_credits_key(receipt.challenge.epoch))?
                .and_then(|raw| serde_json::from_slice(&raw).ok())
                .unwrap_or_default();
            let challenger_pid_hex =
                hex::encode(crate::porep::derive_provider_id(&receipt.challenger_pubkey));
            *credits.entry(challenger_pid_hex).or_insert(0) += 1;
            *credits.entry(target_pid_hex).or_insert(0) += 1;
            batch.storage.insert(
                (self.reg_addr, Self::epoch_credits_key(receipt.challenge.epoch)),
                Some(serde_json::to_vec(&credits)?),
            );
            batch.storage.insert(
                (self.reg_addr, b"state".to_vec()),
                Some(serde_json::to_vec(&st)?),
            );
            // STORAGE-006: Mark shard PoR-verified in ArchiveService!
            let (_, arch_batch) = archive_svc.stage_record_por_verification(
                &receipt.challenge.segment_id,
                receipt.challenge.shard_index,
                &receipt.challenge.target_provider_id,
            )?;
            batch.storage.extend(arch_batch.storage);
            Ok((None, batch))
        } else {
            if let Some((cur_h, issued_h, timeout_blocks)) = timeout_gate {
                ensure!(
                    cur_h >= issued_h.saturating_add(timeout_blocks),
                    "MONETARY-007: PoR failure receipt submitted before challenge timeout window ({cur_h} < {} + {timeout_blocks})",
                    issued_h
                );
            }
            st.verified_failed_audits = st.verified_failed_audits.saturating_add(1);
            batch.storage.insert(
                (
                    self.reg_addr,
                    Self::seen_chal_key(receipt.challenge.epoch, &receipt.challenge.challenge_id),
                ),
                Some(vec![0]),
            );
            let mut chal_list: Vec<String> = self
                .provider
                .get_storage(&self.reg_addr, &Self::epoch_chal_list_key(receipt.challenge.epoch))?
                .and_then(|raw| serde_json::from_slice(&raw).ok())
                .unwrap_or_default();
            chal_list.push(hex::encode(receipt.challenge.challenge_id));
            batch.storage.insert(
                (self.reg_addr, Self::epoch_chal_list_key(receipt.challenge.epoch)),
                Some(serde_json::to_vec(&chal_list)?),
            );
            batch.storage.insert(
                (self.reg_addr, b"state".to_vec()),
                Some(serde_json::to_vec(&st)?),
            );
            let (strikes, ep_batch) =
                epoch_eng.stage_record_retrieval_fault_strike(receipt.challenge.target_provider_id)?;
            batch.storage.extend(ep_batch.storage);
            Ok((Some(strikes), batch))
        }
    }

    /// Verifies and commits a `RetrievalAuditReceipt` atomically (`MONETARY-007`, `STORAGE-006`).
    pub fn submit_receipt(
        &self,
        receipt: &RetrievalAuditReceipt,
        chunk_response: Option<&PorChunkResponse>,
        archive_svc: &ArchiveService,
        epoch_eng: &EpochEngine,
    ) -> Result<Option<u32>> {
        let (strikes, batch) = self.stage_submit_receipt_at_height(
            receipt,
            chunk_response,
            archive_svc,
            epoch_eng,
            None,
        )?;
        self.provider.commit_batch(batch)?;
        Ok(strikes)
    }

    pub fn stage_submit_appeal(
        &self,
        segment_id: [u8; 32],
        shard_index: u8,
        challenger: Address,
        reason: String,
    ) -> Result<(PorArchiveAppeal, StateWriteBatch)> {
        ensure!(
            (shard_index as usize) < ARCHIVE_TOTAL_SHARDS,
            "invalid appeal shard_index {shard_index}"
        );
        ensure!(
            !reason.is_empty() && reason.len() <= MAX_APPEAL_REASON_BYTES,
            "appeal reason length {} out of bounds (1..={MAX_APPEAL_REASON_BYTES})",
            reason.len()
        );
        let mut buf = Vec::with_capacity(80 + reason.len());
        buf.extend_from_slice(b"fort:por:appeal:v1:");
        buf.extend_from_slice(&segment_id);
        buf.push(shard_index);
        buf.extend_from_slice(challenger.as_bytes());
        buf.extend_from_slice(reason.as_bytes());
        let appeal_id = sha3_256(&buf);

        let appeal = PorArchiveAppeal {
            appeal_id,
            segment_id,
            shard_index,
            challenger,
            reason,
            resolved: false,
        };
        let mut st = self.load_state()?;
        st.appeals.insert(hex::encode(appeal_id), appeal.clone());
        let mut batch = StateWriteBatch::default();
        batch.storage.insert(
            (self.reg_addr, b"state".to_vec()),
            Some(serde_json::to_vec(&st)?),
        );
        Ok((appeal, batch))
    }

    pub fn submit_appeal(
        &self,
        segment_id: [u8; 32],
        shard_index: u8,
        challenger: Address,
        reason: String,
    ) -> Result<PorArchiveAppeal> {
        let (appeal, batch) = self.stage_submit_appeal(segment_id, shard_index, challenger, reason)?;
        self.provider.commit_batch(batch)?;
        Ok(appeal)
    }
}
