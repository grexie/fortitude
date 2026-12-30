//! Multi-Operator Post-Quantum BFT Consensus Primitives (`v0.6.0`, `FIP-109`, `FIP-111`).
//!
//! Defines deterministic committee ordering, `ML-DSA-65`/`ML-DSA-87`/`SLH-DSA` consensus votes
//! signed over `b"fort:bft:vote:v1:"`, `QuorumCertificate` (`> 2N/3`), `TimeoutCertificate`,
//! `EquivocationEvidence` (for both double-votes and double-proposals), and a lossless
//! cryptographic bridge to `FinalityCertificate` (`b"fort:ckpt:v2:"`) so all existing RPC/SDK
//! consumers verify BFT finality seamlessly from Block 1.

use crate::sync::{FinalityCertificate, StateCheckpoint};
use crate::types::{compute_list_root, BlockHeader};
use crate::upgrade::{strict_bft_quorum, PROTOCOL_VERSION_V10_BFT};
use anyhow::{bail, ensure, Result};
use fort_crypto::{sha3_256, verify_signature, Address, PqKeypair, SigAlg, ValidatorSigner};
use fort_state::StateRoots;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// Upper bound on signatures accepted inside a QC or TC when no explicit committee roster is set (`[A-M01]`).
const MAX_UNPINNED_BFT_SIGNATURES: usize = 256;

/// BFT 3-phase HotStuff / Tendermint vote phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BftVoteType {
    Prepare,
    PreCommit,
    Commit,
    Timeout,
}

impl BftVoteType {
    pub fn wire_tag(self) -> u8 {
        match self {
            BftVoteType::Prepare => 1,
            BftVoteType::PreCommit => 2,
            BftVoteType::Commit => 3,
            BftVoteType::Timeout => 4,
        }
    }

    pub fn wal_tag(self) -> &'static str {
        match self {
            BftVoteType::Prepare => "prepare",
            BftVoteType::PreCommit => "precommit",
            BftVoteType::Commit => "commit",
            BftVoteType::Timeout => "timeout",
        }
    }
}

/// Authenticated validator PQ signature attached to BFT consensus votes and certificates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatorSignature {
    pub validator: Address,
    pub sig_alg: SigAlg,
    #[serde(with = "fort_crypto::hex_serde::bytes")]
    pub pubkey: Vec<u8>,
    #[serde(with = "fort_crypto::hex_serde::bytes")]
    pub signature: Vec<u8>,
    /// On `BftVoteType::Commit` votes, carries the matching `b"fort:ckpt:v2:"` signature over
    /// the exact same `(chain_id, genesis_hash, protocol_version, height, timestamp_ms, block_hash, roots, manifest_hash)`
    /// so `QuorumCertificate::to_finality_certificate()` yields a 100% standard `FinalityCertificate`
    /// with zero extra round-trips.
    #[serde(default, skip_serializing_if = "Vec::is_empty", with = "fort_crypto::hex_serde::bytes")]
    pub checkpoint_sig: Vec<u8>,
}

/// Individual validator BFT vote signed over `b"fort:bft:vote:v1:"` / `v2:` / `v3:` (`CONSENSUS-010`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BftVote {
    pub chain_id: u64,
    #[serde(deserialize_with = "fort_crypto::hex_serde::deserialize_bytes32")]
    pub genesis_hash: [u8; 32],
    pub protocol_version: u32,
    /// Optional `FIP-109` active `committee_root` bound into `fort:bft:vote:v3:` (`CONSENSUS-010`).
    #[serde(default, skip_serializing_if = "Option::is_none", with = "fort_crypto::hex_serde::opt_bytes32")]
    pub committee_root: Option<[u8; 32]>,
    /// Optional `FIP-109` consensus profile digest bound into `fort:bft:vote:v3:` (`CONSENSUS-010`).
    #[serde(default, skip_serializing_if = "Option::is_none", with = "fort_crypto::hex_serde::opt_bytes32")]
    pub profile: Option<[u8; 32]>,
    pub height: u64,
    pub round: u32,
    pub vote_type: BftVoteType,
    #[serde(deserialize_with = "fort_crypto::hex_serde::deserialize_bytes32")]
    pub block_hash: [u8; 32],
    #[serde(default)]
    pub timestamp_ms: u64,
    #[serde(default)]
    pub roots: StateRoots,
    #[serde(default, deserialize_with = "fort_crypto::hex_serde::deserialize_bytes32")]
    pub manifest_hash: [u8; 32],
    /// On `Timeout` votes, optionally advertises the highest QC round observed by this validator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub high_qc_round: Option<u32>,
    pub sig: ValidatorSignature,
}

impl BftVote {
    /// Canonical `FIP-109` BFT vote signing preimage (`v1`, `v2`, or `v3` when `committee_root` + `profile` are set).
    #[allow(clippy::too_many_arguments)]
    pub fn signing_preimage_parts(
        chain_id: u64,
        genesis_hash: &[u8; 32],
        protocol_version: u32,
        committee_root: Option<&[u8; 32]>,
        profile: Option<&[u8; 32]>,
        height: u64,
        round: u32,
        vote_type: BftVoteType,
        block_hash: &[u8; 32],
        timestamp_ms: u64,
        roots: &StateRoots,
        manifest_hash: &[u8; 32],
        high_qc_round: Option<u32>,
    ) -> Vec<u8> {
        if let (Some(croot), Some(prof)) = (committee_root, profile) {
            return fort_crypto::bft_vote_v3_preimage(&fort_crypto::BftVoteV3Fields {
                chain_id,
                genesis_hash,
                protocol_version,
                committee_root: croot,
                profile: prof,
                height,
                round,
                vote_type: vote_type.wire_tag(),
                block_hash,
                timestamp_ms,
                state_root: &roots.state_root,
                accounts_root: &roots.accounts_root,
                note_root: &roots.note_root,
                nullifier_root: &roots.nullifier_root,
                manifest_hash,
                high_qc_round,
            });
        }
        let mut buf = Vec::with_capacity(288);
        if protocol_version >= crate::upgrade::PROTOCOL_VERSION_V13_080 {
            buf.extend_from_slice(b"fort:bft:vote:v2:");
        } else {
            buf.extend_from_slice(b"fort:bft:vote:v1:");
        }
        buf.extend_from_slice(&chain_id.to_le_bytes());
        buf.extend_from_slice(genesis_hash);
        buf.extend_from_slice(&protocol_version.to_le_bytes());
        buf.extend_from_slice(&height.to_le_bytes());
        buf.extend_from_slice(&round.to_le_bytes());
        buf.push(vote_type.wire_tag());
        buf.extend_from_slice(block_hash);
        buf.extend_from_slice(&timestamp_ms.to_le_bytes());
        buf.extend_from_slice(&roots.state_root);
        buf.extend_from_slice(&roots.accounts_root);
        buf.extend_from_slice(&roots.note_root);
        buf.extend_from_slice(&roots.nullifier_root);
        buf.extend_from_slice(manifest_hash);
        match high_qc_round {
            Some(r) => {
                buf.push(1);
                buf.extend_from_slice(&r.to_le_bytes());
            }
            None => buf.push(0),
        }
        buf
    }

    /// Canonical `FIP-109` BFT vote signing digest (`v1`/`v2`).
    #[allow(clippy::too_many_arguments)]
    pub fn signing_digest_parts(
        chain_id: u64,
        genesis_hash: &[u8; 32],
        protocol_version: u32,
        height: u64,
        round: u32,
        vote_type: BftVoteType,
        block_hash: &[u8; 32],
        timestamp_ms: u64,
        roots: &StateRoots,
        manifest_hash: &[u8; 32],
        high_qc_round: Option<u32>,
    ) -> [u8; 32] {
        sha3_256(&Self::signing_preimage_parts(
            chain_id,
            genesis_hash,
            protocol_version,
            None,
            None,
            height,
            round,
            vote_type,
            block_hash,
            timestamp_ms,
            roots,
            manifest_hash,
            high_qc_round,
        ))
    }

    pub fn signing_preimage(&self) -> Vec<u8> {
        Self::signing_preimage_parts(
            self.chain_id,
            &self.genesis_hash,
            self.protocol_version,
            self.committee_root.as_ref(),
            self.profile.as_ref(),
            self.height,
            self.round,
            self.vote_type,
            &self.block_hash,
            self.timestamp_ms,
            &self.roots,
            &self.manifest_hash,
            self.high_qc_round,
        )
    }

    pub fn signing_digest(&self) -> [u8; 32] {
        sha3_256(&self.signing_preimage())
    }

    /// Canonical SHA3-256 key over the full voted statement `(protocol_version, committee_root,
    /// profile, block_hash, timestamp_ms, roots, manifest_hash)` so vote pools cannot be poisoned by
    /// mismatched roots, committee roots, profiles, or timestamps under the same `block_hash` (`[A-C04]`, `[A-M02]`, `CONSENSUS-002`).
    pub fn statement_key(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(320);
        buf.extend_from_slice(b"fort:bft:stmt-key:v2:");
        buf.extend_from_slice(&self.protocol_version.to_le_bytes());
        match self.committee_root {
            Some(ref croot) => {
                buf.push(1);
                buf.extend_from_slice(croot);
            }
            None => buf.push(0),
        }
        match self.profile {
            Some(ref prof) => {
                buf.push(1);
                buf.extend_from_slice(prof);
            }
            None => buf.push(0),
        }
        buf.extend_from_slice(&self.block_hash);
        buf.extend_from_slice(&self.timestamp_ms.to_le_bytes());
        buf.extend_from_slice(&self.roots.state_root);
        buf.extend_from_slice(&self.roots.accounts_root);
        buf.extend_from_slice(&self.roots.note_root);
        buf.extend_from_slice(&self.roots.nullifier_root);
        buf.extend_from_slice(&self.manifest_hash);
        sha3_256(&buf)
    }

    /// Signs a BFT vote via `ValidatorSigner` (`PQ-007`), optionally binding `(committee_root, profile)` (`CONSENSUS-010`).
    #[allow(clippy::too_many_arguments)]
    pub fn sign_with_signer(
        chain_id: u64,
        genesis_hash: [u8; 32],
        protocol_version: u32,
        committee_root: Option<[u8; 32]>,
        profile: Option<[u8; 32]>,
        height: u64,
        round: u32,
        vote_type: BftVoteType,
        block_hash: [u8; 32],
        timestamp_ms: u64,
        roots: StateRoots,
        manifest_hash: [u8; 32],
        high_qc_round: Option<u32>,
        signer: &dyn ValidatorSigner,
    ) -> Result<Self> {
        let preimage = Self::signing_preimage_parts(
            chain_id,
            &genesis_hash,
            protocol_version,
            committee_root.as_ref(),
            profile.as_ref(),
            height,
            round,
            vote_type,
            &block_hash,
            timestamp_ms,
            &roots,
            &manifest_hash,
            high_qc_round,
        );
        let signature = signer.sign_bft_vote_preimage(&preimage)?;
        let checkpoint_sig = if vote_type == BftVoteType::Commit {
            let ckpt = StateCheckpoint {
                chain_id,
                genesis_hash,
                protocol_version,
                height,
                timestamp_ms,
                block_hash,
                roots,
                manifest_hash,
                validator: signer.address(),
                sig_alg: signer.sig_alg(),
                pubkey: signer.pubkey().to_vec(),
                signature: Vec::new(),
            };
            let ckpt_pre = ckpt.signing_preimage();
            signer.sign_checkpoint_preimage(&ckpt_pre)?
        } else {
            Vec::new()
        };
        Ok(Self {
            chain_id,
            genesis_hash,
            protocol_version,
            committee_root,
            profile,
            height,
            round,
            vote_type,
            block_hash,
            timestamp_ms,
            roots,
            manifest_hash,
            high_qc_round,
            sig: ValidatorSignature {
                validator: signer.address(),
                sig_alg: signer.sig_alg(),
                pubkey: signer.pubkey().to_vec(),
                signature,
                checkpoint_sig,
            },
        })
    }

    /// Signs a BFT vote with `kp`. For `BftVoteType::Commit`, also signs the paired
    /// `StateCheckpoint` digest so the resulting `QuorumCertificate` produces a standard
    /// `FinalityCertificate` with zero extra round-trips.
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        chain_id: u64,
        genesis_hash: [u8; 32],
        protocol_version: u32,
        height: u64,
        round: u32,
        vote_type: BftVoteType,
        block_hash: [u8; 32],
        timestamp_ms: u64,
        roots: StateRoots,
        manifest_hash: [u8; 32],
        high_qc_round: Option<u32>,
        kp: &PqKeypair,
    ) -> Result<Self> {
        let signer = fort_crypto::LocalKeypairSigner::new(kp.clone());
        Self::sign_with_signer(
            chain_id,
            genesis_hash,
            protocol_version,
            None,
            None,
            height,
            round,
            vote_type,
            block_hash,
            timestamp_ms,
            roots,
            manifest_hash,
            high_qc_round,
            &signer,
        )
    }

    pub fn verify(&self, expected_chain_id: u64, expected_genesis: [u8; 32]) -> bool {
        if self.chain_id != expected_chain_id || self.genesis_hash != expected_genesis {
            return false;
        }
        // Reject half-populated v3 fields (`committee_root` and `profile` must be both Some or both None).
        if self.committee_root.is_some() != self.profile.is_some() {
            return false;
        }
        // DOCS-001 / V16: Protocol V16+ requires mandatory `fort:bft:vote:v3:` binding
        // (`committee_root` + `profile` MUST be present on all V16+ votes!).
        if self.protocol_version >= crate::upgrade::PROTOCOL_VERSION_V16_089
            && (self.committee_root.is_none() || self.profile.is_none())
        {
            return false;
        }
        // [A-C04] Only `Timeout` votes may carry `high_qc_round`; non-Timeout votes with
        // `Some(high_qc_round)` would sign a different digest than `QuorumCertificate::verify`.
        if self.vote_type != BftVoteType::Timeout && self.high_qc_round.is_some() {
            return false;
        }
        if Address::from_pubkey(&self.sig.pubkey) != self.sig.validator {
            return false;
        }
        let digest = self.signing_digest();
        if !verify_signature(
            self.sig.sig_alg,
            &self.sig.pubkey,
            &digest,
            &self.sig.signature,
        ) {
            return false;
        }
        // [A-C04] Every `Commit` vote MUST carry a valid paired `StateCheckpoint` signature so
        // `to_finality_certificate()` can never fail on an assembled Commit QC!
        if self.vote_type == BftVoteType::Commit {
            if self.sig.checkpoint_sig.is_empty() {
                return false;
            }
            let ckpt = self.to_state_checkpoint();
            if !ckpt.verify(expected_chain_id, expected_genesis) {
                return false;
            }
        }
        true
    }

    pub fn to_state_checkpoint(&self) -> StateCheckpoint {
        StateCheckpoint {
            chain_id: self.chain_id,
            genesis_hash: self.genesis_hash,
            protocol_version: self.protocol_version,
            height: self.height,
            timestamp_ms: self.timestamp_ms,
            block_hash: self.block_hash,
            roots: self.roots,
            manifest_hash: self.manifest_hash,
            validator: self.sig.validator,
            sig_alg: self.sig.sig_alg,
            pubkey: self.sig.pubkey.clone(),
            signature: self.sig.checkpoint_sig.clone(),
        }
    }
}

/// Strict `> 2N/3` BFT Quorum Certificate aggregating validator signatures for one `(height, round, vote_type, block_hash)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuorumCertificate {
    pub chain_id: u64,
    #[serde(with = "fort_crypto::hex_serde::bytes32")]
    pub genesis_hash: [u8; 32],
    pub protocol_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "fort_crypto::hex_serde::opt_bytes32")]
    pub committee_root: Option<[u8; 32]>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "fort_crypto::hex_serde::opt_bytes32")]
    pub profile: Option<[u8; 32]>,
    pub height: u64,
    pub round: u32,
    pub vote_type: BftVoteType,
    #[serde(with = "fort_crypto::hex_serde::bytes32")]
    pub block_hash: [u8; 32],
    pub timestamp_ms: u64,
    pub roots: StateRoots,
    #[serde(with = "fort_crypto::hex_serde::bytes32")]
    pub manifest_hash: [u8; 32],
    pub signatures: Vec<ValidatorSignature>,
}

impl QuorumCertificate {
    /// Signer-subset-independent SHA3-256 commitment to the finalized QC statement
    /// `(chain_id, genesis_hash, protocol_version, height, vote_type, block_hash, timestamp_ms, roots, manifest_hash)`.
    /// Used in `BlockHeader.parent_qc_hash` so validators collecting different `> 2N/3` subsets
    /// for the same finalized block agree deterministically on the next height's `parent_qc_hash`.
    pub fn statement_hash(&self) -> [u8; 32] {
        Self::statement_hash_parts(
            self.chain_id,
            &self.genesis_hash,
            self.protocol_version,
            self.height,
            self.vote_type,
            &self.block_hash,
            self.timestamp_ms,
            &self.roots,
            &self.manifest_hash,
        )
    }

    /// Canonical statement key matching `BftVote::statement_key()` for `RoundVotePool::emitted_qcs` (`[L-01]`, `CONSENSUS-002`).
    pub fn statement_key(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(320);
        buf.extend_from_slice(b"fort:bft:stmt-key:v2:");
        buf.extend_from_slice(&self.protocol_version.to_le_bytes());
        match self.committee_root {
            Some(ref croot) => {
                buf.push(1);
                buf.extend_from_slice(croot);
            }
            None => buf.push(0),
        }
        match self.profile {
            Some(ref prof) => {
                buf.push(1);
                buf.extend_from_slice(prof);
            }
            None => buf.push(0),
        }
        buf.extend_from_slice(&self.block_hash);
        buf.extend_from_slice(&self.timestamp_ms.to_le_bytes());
        buf.extend_from_slice(&self.roots.state_root);
        buf.extend_from_slice(&self.roots.accounts_root);
        buf.extend_from_slice(&self.roots.note_root);
        buf.extend_from_slice(&self.roots.nullifier_root);
        buf.extend_from_slice(&self.manifest_hash);
        sha3_256(&buf)
    }

    /// Returns the canonical `Commit` QC `statement_hash()` for this QC's statement fields.
    /// Under Protocol V14 Chained HotStuff, `B_{H+1}` commits to `prepare_qc_h.commit_statement_hash()`
    /// in `BlockHeader.parent_qc_hash` so once `B_H` finalizes with its genuine `Commit` QC,
    /// `B_{H+1}.header.parent_qc_hash` matches `CommitQC(H).statement_hash()` bit-for-bit across
    /// all followers, archive replays, and `FORTSS02` snapshots.
    pub fn commit_statement_hash(&self) -> [u8; 32] {
        Self::statement_hash_parts(
            self.chain_id,
            &self.genesis_hash,
            self.protocol_version,
            self.height,
            BftVoteType::Commit,
            &self.block_hash,
            self.timestamp_ms,
            &self.roots,
            &self.manifest_hash,
        )
    }

    /// Computes the Commit QC `statement_hash` directly from a verified `StateCheckpoint`,
    /// enabling snapshot-hydrated V10+ nodes to recover the exact `parent_qc_hash` (`[A-H05]`).
    pub fn statement_hash_from_checkpoint(ckpt: &StateCheckpoint) -> [u8; 32] {
        Self::statement_hash_parts(
            ckpt.chain_id,
            &ckpt.genesis_hash,
            ckpt.protocol_version,
            ckpt.height,
            BftVoteType::Commit,
            &ckpt.block_hash,
            ckpt.timestamp_ms,
            &ckpt.roots,
            &ckpt.manifest_hash,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn statement_hash_parts(
        chain_id: u64,
        genesis_hash: &[u8; 32],
        protocol_version: u32,
        height: u64,
        vote_type: BftVoteType,
        block_hash: &[u8; 32],
        timestamp_ms: u64,
        roots: &StateRoots,
        manifest_hash: &[u8; 32],
    ) -> [u8; 32] {
        let mut buf = Vec::with_capacity(288);
        buf.extend_from_slice(b"fort:bft:qc-stmt:v1:");
        buf.extend_from_slice(&chain_id.to_le_bytes());
        buf.extend_from_slice(genesis_hash);
        buf.extend_from_slice(&protocol_version.to_le_bytes());
        buf.extend_from_slice(&height.to_le_bytes());
        buf.push(vote_type.wire_tag());
        buf.extend_from_slice(block_hash);
        buf.extend_from_slice(&timestamp_ms.to_le_bytes());
        buf.extend_from_slice(&roots.state_root);
        buf.extend_from_slice(&roots.accounts_root);
        buf.extend_from_slice(&roots.note_root);
        buf.extend_from_slice(&roots.nullifier_root);
        buf.extend_from_slice(manifest_hash);
        sha3_256(&buf)
    }

    /// Deterministic SHA3-256 identifier of this specific QC instance (including round & signer set).
    pub fn qc_hash(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(288 + self.signatures.len() * 64);
        buf.extend_from_slice(b"fort:bft:qc:v1:");
        buf.extend_from_slice(&self.chain_id.to_le_bytes());
        buf.extend_from_slice(&self.genesis_hash);
        buf.extend_from_slice(&self.protocol_version.to_le_bytes());
        buf.extend_from_slice(&self.height.to_le_bytes());
        buf.extend_from_slice(&self.round.to_le_bytes());
        buf.push(self.vote_type.wire_tag());
        buf.extend_from_slice(&self.block_hash);
        buf.extend_from_slice(&self.timestamp_ms.to_le_bytes());
        buf.extend_from_slice(&self.roots.state_root);
        buf.extend_from_slice(&self.roots.accounts_root);
        buf.extend_from_slice(&self.roots.note_root);
        buf.extend_from_slice(&self.roots.nullifier_root);
        buf.extend_from_slice(&self.manifest_hash);
        // Sort validator addresses canonically so identical signer sets yield deterministic hashes
        let mut sigs: Vec<&ValidatorSignature> = self.signatures.iter().collect();
        sigs.sort_by_key(|s| s.validator);
        buf.extend_from_slice(&(sigs.len() as u32).to_le_bytes());
        for s in sigs {
            buf.extend_from_slice(s.validator.as_bytes());
            buf.extend_from_slice(&sha3_256(&s.signature));
        }
        sha3_256(&buf)
    }

    /// Assembles a QC from verified votes sharing identical statement fields.
    pub fn from_votes(votes: &[BftVote]) -> Result<Self> {
        let first = votes
            .first()
            .ok_or_else(|| anyhow::anyhow!("cannot build QuorumCertificate from empty vote list"))?;
        ensure!(
            first.vote_type != BftVoteType::Timeout,
            "cannot build QuorumCertificate from Timeout votes"
        );
        let mut seen = HashSet::new();
        let mut signatures = Vec::with_capacity(votes.len());
        for v in votes {
            ensure!(
                v.high_qc_round.is_none(),
                "non-Timeout vote in QuorumCertificate cannot carry high_qc_round"
            );
            if first.vote_type == BftVoteType::Commit {
                ensure!(
                    !v.sig.checkpoint_sig.is_empty(),
                    "Commit vote in QuorumCertificate missing paired checkpoint_sig"
                );
            }
            ensure!(
                v.chain_id == first.chain_id
                    && v.genesis_hash == first.genesis_hash
                    && v.protocol_version == first.protocol_version
                    && v.committee_root == first.committee_root
                    && v.profile == first.profile
                    && v.height == first.height
                    && v.round == first.round
                    && v.vote_type == first.vote_type
                    && v.block_hash == first.block_hash
                    && v.timestamp_ms == first.timestamp_ms
                    && v.roots == first.roots
                    && v.manifest_hash == first.manifest_hash,
                "votes in QuorumCertificate do not match canonical statement"
            );
            if seen.insert(v.sig.validator) {
                signatures.push(v.sig.clone());
            }
        }
        signatures.sort_by_key(|s| s.validator);
        Ok(Self {
            chain_id: first.chain_id,
            genesis_hash: first.genesis_hash,
            protocol_version: first.protocol_version,
            committee_root: first.committee_root,
            profile: first.profile,
            height: first.height,
            round: first.round,
            vote_type: first.vote_type,
            block_hash: first.block_hash,
            timestamp_ms: first.timestamp_ms,
            roots: first.roots,
            manifest_hash: first.manifest_hash,
            signatures,
        })
    }

    /// Verifies that `self` carries `>= strict_bft_quorum(committee.len())` distinct valid PQ signatures
    /// from `active_committee` (or at least 1 valid signature when `active_committee` is empty in devnet mode).
    pub fn verify(
        &self,
        expected_chain_id: u64,
        expected_genesis: [u8; 32],
        active_committee: &[Address],
    ) -> Result<()> {
        ensure!(self.chain_id == expected_chain_id, "QC chain_id mismatch");
        ensure!(
            self.genesis_hash == expected_genesis,
            "QC genesis_hash mismatch"
        );
        ensure!(
            self.vote_type != BftVoteType::Timeout,
            "QC cannot carry Timeout vote_type"
        );
        let committee_set: Option<HashSet<Address>> = if active_committee.is_empty() {
            None
        } else {
            Some(active_committee.iter().copied().collect())
        };
        let max_sigs = match &committee_set {
            Some(set) => set.len(),
            None => MAX_UNPINNED_BFT_SIGNATURES,
        };
        ensure!(
            self.signatures.len() <= max_sigs,
            "QC carries {} signatures exceeding maximum {}",
            self.signatures.len(),
            max_sigs
        );
        let threshold = match &committee_set {
            Some(set) => strict_bft_quorum(set.len()),
            None => 1,
        };
        ensure!(
            self.committee_root.is_some() == self.profile.is_some(),
            "QC has mismatched committee_root / profile presence"
        );
        if self.protocol_version >= crate::upgrade::PROTOCOL_VERSION_V16_089 {
            ensure!(
                self.committee_root.is_some() && self.profile.is_some(),
                "DOCS-001: Protocol V16+ QC requires fort:bft:vote:v3: committee_root and profile"
            );
        }
        if let Some(croot) = self.committee_root {
            if !active_committee.is_empty() {
                ensure!(
                    croot == compute_committee_root(active_committee),
                    "CONSENSUS-010: QC committee_root mismatch against active committee"
                );
            }
        }
        let digest = sha3_256(&BftVote::signing_preimage_parts(
            self.chain_id,
            &self.genesis_hash,
            self.protocol_version,
            self.committee_root.as_ref(),
            self.profile.as_ref(),
            self.height,
            self.round,
            self.vote_type,
            &self.block_hash,
            self.timestamp_ms,
            &self.roots,
            &self.manifest_hash,
            None,
        ));
        let mut valid_signers = HashSet::new();
        for s in &self.signatures {
            if let Some(ref set) = committee_set {
                if !set.contains(&s.validator) {
                    bail!(
                        "QC signer {} is not in active committee",
                        s.validator.to_bech32m()
                    );
                }
            }
            if !valid_signers.insert(s.validator) {
                bail!(
                    "QC contains duplicate signature from validator {}",
                    s.validator.to_bech32m()
                );
            }
            if Address::from_pubkey(&s.pubkey) != s.validator {
                bail!("QC signer pubkey does not derive validator address");
            }
            if !verify_signature(s.sig_alg, &s.pubkey, &digest, &s.signature) {
                bail!(
                    "QC PQ signature invalid for validator {}",
                    s.validator.to_bech32m()
                );
            }
            if self.vote_type == BftVoteType::Commit {
                ensure!(
                    !s.checkpoint_sig.is_empty(),
                    "Commit QC signer {} missing paired checkpoint_sig",
                    s.validator.to_bech32m()
                );
                let ckpt = StateCheckpoint {
                    chain_id: self.chain_id,
                    genesis_hash: self.genesis_hash,
                    protocol_version: self.protocol_version,
                    height: self.height,
                    timestamp_ms: self.timestamp_ms,
                    block_hash: self.block_hash,
                    roots: self.roots,
                    manifest_hash: self.manifest_hash,
                    validator: s.validator,
                    sig_alg: s.sig_alg,
                    pubkey: s.pubkey.clone(),
                    signature: s.checkpoint_sig.clone(),
                };
                if !ckpt.verify(expected_chain_id, expected_genesis) {
                    bail!(
                        "QC paired checkpoint_sig invalid for validator {}",
                        s.validator.to_bech32m()
                    );
                }
            }
        }
        ensure!(
            valid_signers.len() >= threshold,
            "QC has {} distinct valid signatures, need strict BFT quorum {}",
            valid_signers.len(),
            threshold
        );
        Ok(())
    }

    /// Protocol V13 (`FIP-109`): verifies exact integer storage-weighted supermajority
    /// `signed_weight * 3 > total_weight * 2` over a 100-seat `WeightedSeat` committee
    /// using domain `b"fort:bft:vote:v2:"` (when `protocol_version >= 13`).
    pub fn verify_weighted(
        &self,
        expected_chain_id: u64,
        expected_genesis: [u8; 32],
        seats: &[crate::committee::WeightedSeat],
    ) -> Result<()> {
        self.verify_weighted_with_excluded(expected_chain_id, expected_genesis, seats, &[])
    }

    /// Protocol V13+ (`FIP-109`, `CONSENSUS-003`): verifies exact integer storage-weighted
    /// supermajority `signed_weight * 3 > total_weight * 2` over the immutable epoch `seats`
    /// denominator while rejecting any vote signed by a mid-epoch `excluded` equivocator!
    pub fn verify_weighted_with_excluded(
        &self,
        expected_chain_id: u64,
        expected_genesis: [u8; 32],
        seats: &[crate::committee::WeightedSeat],
        excluded: &[Address],
    ) -> Result<()> {
        ensure!(self.chain_id == expected_chain_id, "QC chain_id mismatch");
        ensure!(
            self.genesis_hash == expected_genesis,
            "QC genesis_hash mismatch"
        );
        ensure!(
            self.protocol_version >= crate::upgrade::PROTOCOL_VERSION_V13_080,
            "weighted QC requires Protocol V13+, got V{}",
            self.protocol_version
        );
        ensure!(
            self.vote_type != BftVoteType::Timeout,
            "QC cannot carry Timeout vote_type"
        );
        ensure!(!seats.is_empty(), "weighted committee cannot be empty");
        ensure!(
            self.signatures.len() <= seats.len(),
            "weighted QC carries {} signatures exceeding committee size {}",
            self.signatures.len(),
            seats.len()
        );
        let excluded_set: HashSet<Address> = excluded.iter().copied().collect();
        let mut weight_by_val: std::collections::HashMap<Address, u64> =
            std::collections::HashMap::with_capacity(seats.len());
        let mut total_weight: u128 = 0;
        for s in seats {
            ensure!(s.weight > 0, "weighted committee seat must have positive weight");
            ensure!(
                weight_by_val.insert(s.validator, s.weight).is_none(),
                "weighted committee contains duplicate validator {}",
                s.validator.to_bech32m()
            );
            total_weight = total_weight.saturating_add(u128::from(s.weight));
        }
        ensure!(total_weight > 0, "weighted committee total_weight must be > 0");
        ensure!(
            self.committee_root.is_some() == self.profile.is_some(),
            "weighted QC has mismatched committee_root / profile presence"
        );
        if self.protocol_version >= crate::upgrade::PROTOCOL_VERSION_V16_089 {
            ensure!(
                self.committee_root.is_some() && self.profile.is_some(),
                "DOCS-001: Protocol V16+ weighted QC requires fort:bft:vote:v3: committee_root and profile"
            );
        }
        if let Some(croot) = self.committee_root {
            let expected_croot = crate::committee::compute_weighted_committee_root(seats);
            ensure!(
                croot == expected_croot,
                "CONSENSUS-010: weighted QC committee_root mismatch against active weighted committee"
            );
        }

        let digest = sha3_256(&BftVote::signing_preimage_parts(
            self.chain_id,
            &self.genesis_hash,
            self.protocol_version,
            self.committee_root.as_ref(),
            self.profile.as_ref(),
            self.height,
            self.round,
            self.vote_type,
            &self.block_hash,
            self.timestamp_ms,
            &self.roots,
            &self.manifest_hash,
            None,
        ));
        let mut seen_signers = HashSet::new();
        let mut signed_weight: u128 = 0;
        for s in &self.signatures {
            if excluded_set.contains(&s.validator) {
                bail!(
                    "CONSENSUS-003: weighted QC signer {} is excluded for equivocation",
                    s.validator.to_bech32m()
                );
            }
            let Some(&seat_weight) = weight_by_val.get(&s.validator) else {
                bail!(
                    "weighted QC signer {} is not in active weighted committee",
                    s.validator.to_bech32m()
                );
            };
            if !seen_signers.insert(s.validator) {
                bail!(
                    "weighted QC contains duplicate signature from validator {}",
                    s.validator.to_bech32m()
                );
            }
            if Address::from_pubkey(&s.pubkey) != s.validator {
                bail!("weighted QC signer pubkey does not derive validator address");
            }
            if !verify_signature(s.sig_alg, &s.pubkey, &digest, &s.signature) {
                bail!(
                    "weighted QC PQ signature invalid for validator {}",
                    s.validator.to_bech32m()
                );
            }
            if self.vote_type == BftVoteType::Commit {
                ensure!(
                    !s.checkpoint_sig.is_empty(),
                    "Commit QC signer {} missing paired checkpoint_sig",
                    s.validator.to_bech32m()
                );
                let ckpt = StateCheckpoint {
                    chain_id: self.chain_id,
                    genesis_hash: self.genesis_hash,
                    protocol_version: self.protocol_version,
                    height: self.height,
                    timestamp_ms: self.timestamp_ms,
                    block_hash: self.block_hash,
                    roots: self.roots,
                    manifest_hash: self.manifest_hash,
                    validator: s.validator,
                    sig_alg: s.sig_alg,
                    pubkey: s.pubkey.clone(),
                    signature: s.checkpoint_sig.clone(),
                };
                if !ckpt.verify(expected_chain_id, expected_genesis) {
                    bail!(
                        "weighted QC paired checkpoint_sig invalid for validator {}",
                        s.validator.to_bech32m()
                    );
                }
            }
            signed_weight = signed_weight.saturating_add(u128::from(seat_weight));
        }
        ensure!(
            crate::committee::has_weighted_supermajority(signed_weight, total_weight),
            "weighted QC signed_weight {signed_weight} / {total_weight} does not meet strict > 2/3 supermajority"
        );
        Ok(())
    }

    /// Converts a Commit QC carrying paired `checkpoint_sig`s into a standard `FinalityCertificate`
    /// accepted by all legacy/existing `/finality/*`, `libfortitude`, and explorer verifiers.
    pub fn to_finality_certificate(&self) -> Result<FinalityCertificate> {
        ensure!(
            self.vote_type == BftVoteType::Commit,
            "only Commit QCs can be exported as FinalityCertificate"
        );
        let mut attestations = Vec::with_capacity(self.signatures.len());
        for s in &self.signatures {
            ensure!(
                !s.checkpoint_sig.is_empty(),
                "Commit QC signature from {} missing paired checkpoint_sig",
                s.validator.to_bech32m()
            );
            attestations.push(StateCheckpoint {
                chain_id: self.chain_id,
                genesis_hash: self.genesis_hash,
                protocol_version: self.protocol_version,
                height: self.height,
                timestamp_ms: self.timestamp_ms,
                block_hash: self.block_hash,
                roots: self.roots,
                manifest_hash: self.manifest_hash,
                validator: s.validator,
                sig_alg: s.sig_alg,
                pubkey: s.pubkey.clone(),
                signature: s.checkpoint_sig.clone(),
            });
        }
        Ok(FinalityCertificate {
            chain_id: self.chain_id,
            genesis_hash: self.genesis_hash,
            height: self.height,
            block_hash: self.block_hash,
            roots: self.roots,
            manifest_hash: self.manifest_hash,
            attestations,
        })
    }
}

/// Strict `> 2N/3` Timeout Certificate proving quorum agreed to advance past `(height, round)` to `round + 1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeoutCertificate {
    pub chain_id: u64,
    #[serde(deserialize_with = "fort_crypto::hex_serde::deserialize_bytes32")]
    pub genesis_hash: [u8; 32],
    pub protocol_version: u32,
    pub height: u64,
    pub round: u32,
    pub votes: Vec<BftVote>,
}

impl TimeoutCertificate {
    pub fn max_high_qc_round(&self) -> Option<u32> {
        self.votes.iter().filter_map(|v| v.high_qc_round).max()
    }

    /// Canonical SHA3-256 digest of this `TimeoutCertificate` for binding in `BftProposalEnvelope` v2 (`CONSENSUS-010`).
    pub fn digest(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(96 + self.votes.len() * 64);
        buf.extend_from_slice(b"fort:bft:tc:v1:");
        buf.extend_from_slice(&self.chain_id.to_le_bytes());
        buf.extend_from_slice(&self.genesis_hash);
        buf.extend_from_slice(&self.protocol_version.to_le_bytes());
        buf.extend_from_slice(&self.height.to_le_bytes());
        buf.extend_from_slice(&self.round.to_le_bytes());
        let mut vs: Vec<&BftVote> = self.votes.iter().collect();
        vs.sort_by_key(|v| v.sig.validator);
        buf.extend_from_slice(&(vs.len() as u32).to_le_bytes());
        for v in vs {
            buf.extend_from_slice(v.sig.validator.as_bytes());
            buf.extend_from_slice(&v.signing_digest());
        }
        sha3_256(&buf)
    }

    pub fn verify(
        &self,
        expected_chain_id: u64,
        expected_genesis: [u8; 32],
        active_committee: &[Address],
    ) -> Result<()> {
        ensure!(self.chain_id == expected_chain_id, "TC chain_id mismatch");
        ensure!(
            self.genesis_hash == expected_genesis,
            "TC genesis_hash mismatch"
        );
        let committee_set: Option<HashSet<Address>> = if active_committee.is_empty() {
            None
        } else {
            Some(active_committee.iter().copied().collect())
        };
        let max_votes = match &committee_set {
            Some(set) => set.len(),
            None => MAX_UNPINNED_BFT_SIGNATURES,
        };
        ensure!(
            self.votes.len() <= max_votes,
            "TC carries {} votes exceeding maximum {}",
            self.votes.len(),
            max_votes
        );
        let threshold = match &committee_set {
            Some(set) => strict_bft_quorum(set.len()),
            None => 1,
        };
        let expected_croot = if !active_committee.is_empty()
            && self.protocol_version >= crate::upgrade::PROTOCOL_VERSION_V16_089
        {
            Some(compute_committee_root(active_committee))
        } else {
            None
        };
        let mut expected_profile: Option<[u8; 32]> = None;
        let mut valid_signers = HashSet::new();
        for v in &self.votes {
            ensure!(
                v.vote_type == BftVoteType::Timeout
                    && v.height == self.height
                    && v.round == self.round
                    && v.protocol_version == self.protocol_version,
                "TC contains mismatched vote entry"
            );
            if let Some(exp_cr) = expected_croot {
                ensure!(
                    v.committee_root == Some(exp_cr),
                    "CONSENSUS-005: V16+ TC vote committee_root mismatch against active committee"
                );
            }
            if self.protocol_version >= crate::upgrade::PROTOCOL_VERSION_V16_089 {
                let Some(prof) = v.profile else {
                    bail!("CONSENSUS-005: V16+ TC vote missing profile digest");
                };
                match expected_profile {
                    Some(exp_p) => ensure!(
                        prof == exp_p,
                        "CONSENSUS-005: V16+ TC contains mixed profile digests"
                    ),
                    None => expected_profile = Some(prof),
                }
            }
            if let Some(ref set) = committee_set {
                ensure!(
                    set.contains(&v.sig.validator),
                    "TC vote from validator outside active committee"
                );
            }
            ensure!(
                valid_signers.insert(v.sig.validator),
                "TC contains duplicate timeout vote from validator {}",
                v.sig.validator.to_bech32m()
            );
            ensure!(
                v.verify(expected_chain_id, expected_genesis),
                "TC contains invalid PQ vote signature"
            );
        }
        ensure!(
            valid_signers.len() >= threshold,
            "TC has {} distinct valid timeout votes, need strict BFT quorum {}",
            valid_signers.len(),
            threshold
        );
        Ok(())
    }

    /// Protocol V13 (`FIP-109`): verifies exact integer storage-weighted supermajority
    /// `signed_weight * 3 > total_weight * 2` on a `TimeoutCertificate` over a `WeightedSeat` committee.
    pub fn verify_weighted(
        &self,
        expected_chain_id: u64,
        expected_genesis: [u8; 32],
        seats: &[crate::committee::WeightedSeat],
    ) -> Result<()> {
        self.verify_weighted_with_excluded(expected_chain_id, expected_genesis, seats, &[])
    }

    /// Protocol V13+ (`FIP-109`, `CONSENSUS-003`): verifies weighted TC over immutable epoch
    /// `seats` denominator while rejecting votes from mid-epoch `excluded` validators!
    pub fn verify_weighted_with_excluded(
        &self,
        expected_chain_id: u64,
        expected_genesis: [u8; 32],
        seats: &[crate::committee::WeightedSeat],
        excluded: &[Address],
    ) -> Result<()> {
        ensure!(self.chain_id == expected_chain_id, "TC chain_id mismatch");
        ensure!(
            self.genesis_hash == expected_genesis,
            "TC genesis_hash mismatch"
        );
        ensure!(
            self.protocol_version >= crate::upgrade::PROTOCOL_VERSION_V13_080,
            "weighted TC requires Protocol V13+, got V{}",
            self.protocol_version
        );
        ensure!(!seats.is_empty(), "weighted committee cannot be empty");
        ensure!(
            self.votes.len() <= seats.len(),
            "weighted TC carries {} votes exceeding committee size {}",
            self.votes.len(),
            seats.len()
        );
        let excluded_set: HashSet<Address> = excluded.iter().copied().collect();
        let mut weight_by_val: std::collections::HashMap<Address, u64> =
            std::collections::HashMap::with_capacity(seats.len());
        let mut total_weight: u128 = 0;
        for s in seats {
            ensure!(s.weight > 0, "weighted committee seat must have positive weight");
            ensure!(
                weight_by_val.insert(s.validator, s.weight).is_none(),
                "weighted committee contains duplicate validator {}",
                s.validator.to_bech32m()
            );
            total_weight = total_weight.saturating_add(u128::from(s.weight));
        }
        ensure!(total_weight > 0, "weighted committee total_weight must be > 0");

        let expected_croot = if self.protocol_version >= crate::upgrade::PROTOCOL_VERSION_V16_089 {
            Some(crate::committee::compute_weighted_committee_root(seats))
        } else {
            None
        };
        let mut expected_profile: Option<[u8; 32]> = None;
        let mut seen_signers = HashSet::new();
        let mut signed_weight: u128 = 0;
        for v in &self.votes {
            ensure!(
                v.vote_type == BftVoteType::Timeout
                    && v.height == self.height
                    && v.round == self.round
                    && v.protocol_version == self.protocol_version,
                "weighted TC contains mismatched vote entry"
            );
            if let Some(exp_cr) = expected_croot {
                ensure!(
                    v.committee_root == Some(exp_cr),
                    "CONSENSUS-005: V16+ weighted TC vote committee_root mismatch against active weighted committee"
                );
            }
            if self.protocol_version >= crate::upgrade::PROTOCOL_VERSION_V16_089 {
                let Some(prof) = v.profile else {
                    bail!("CONSENSUS-005: V16+ weighted TC vote missing profile digest");
                };
                match expected_profile {
                    Some(exp_p) => ensure!(
                        prof == exp_p,
                        "CONSENSUS-005: V16+ weighted TC contains mixed profile digests"
                    ),
                    None => expected_profile = Some(prof),
                }
            }
            if excluded_set.contains(&v.sig.validator) {
                bail!(
                    "CONSENSUS-003: weighted TC voter {} is excluded for equivocation",
                    v.sig.validator.to_bech32m()
                );
            }
            let Some(&seat_weight) = weight_by_val.get(&v.sig.validator) else {
                bail!(
                    "weighted TC voter {} is not in active weighted committee",
                    v.sig.validator.to_bech32m()
                );
            };
            ensure!(
                seen_signers.insert(v.sig.validator),
                "weighted TC contains duplicate timeout vote from validator {}",
                v.sig.validator.to_bech32m()
            );
            ensure!(
                v.verify(expected_chain_id, expected_genesis),
                "weighted TC contains invalid PQ vote signature"
            );
            signed_weight = signed_weight.saturating_add(u128::from(seat_weight));
        }
        ensure!(
            crate::committee::has_weighted_supermajority(signed_weight, total_weight),
            "weighted TC signed_weight {signed_weight} / {total_weight} does not meet strict > 2/3 supermajority"
        );
        Ok(())
    }
}

/// Compact self-verifying attestation extracted from a `BftProposalEnvelope` (`b"fort:bft:prop:v1:"`),
/// enabling on-chain slashing/exclusion of a round-`r > 0` leader that emits conflicting re-proposal
/// and fresh-proposal envelopes at the same `(height, round)` (`[A-C05]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProposalEnvelopeAttestation {
    pub chain_id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "fort_crypto::hex_serde::opt_bytes32")]
    pub genesis_hash: Option<[u8; 32]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_version: Option<u32>,
    pub height: u64,
    pub round: u32,
    #[serde(with = "fort_crypto::hex_serde::bytes32")]
    pub block_hash: [u8; 32],
    #[serde(default, skip_serializing_if = "Option::is_none", with = "fort_crypto::hex_serde::opt_bytes32")]
    pub justify_qc_hash: Option<[u8; 32]>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "fort_crypto::hex_serde::opt_bytes32")]
    pub justify_tc_hash: Option<[u8; 32]>,
    pub sender: Address,
    pub sender_sig_alg: SigAlg,
    #[serde(with = "fort_crypto::hex_serde::bytes")]
    pub sender_pubkey: Vec<u8>,
    #[serde(with = "fort_crypto::hex_serde::bytes")]
    pub sender_sig: Vec<u8>,
}

impl ProposalEnvelopeAttestation {
    pub fn signing_preimage(&self) -> Vec<u8> {
        if let (Some(ref gh), Some(pv)) = (self.genesis_hash, self.protocol_version) {
            let mut buf = fort_crypto::bft_proposal_envelope_v2_preimage(
                &fort_crypto::BftProposalEnvelopeV2Fields {
                    chain_id: self.chain_id,
                    genesis_hash: gh,
                    protocol_version: pv,
                    height: self.height,
                    round: self.round,
                    block_hash: &self.block_hash,
                    justify_tc_hash: self.justify_tc_hash.as_ref(),
                    proposer: self.sender,
                },
            );
            // `CONSENSUS-010`: Bind `justify_qc_hash` into v2 envelope signing preimage as well!
            match self.justify_qc_hash {
                Some(qch) => {
                    buf.push(1);
                    buf.extend_from_slice(&qch);
                }
                None => buf.push(0),
            }
            return buf;
        }
        let mut buf = Vec::with_capacity(144);
        buf.extend_from_slice(b"fort:bft:prop:v1:");
        buf.extend_from_slice(&self.chain_id.to_le_bytes());
        buf.extend_from_slice(&self.height.to_le_bytes());
        buf.extend_from_slice(&self.round.to_le_bytes());
        buf.extend_from_slice(&self.block_hash);
        match self.justify_qc_hash {
            Some(qch) => {
                buf.push(1);
                buf.extend_from_slice(&qch);
            }
            None => buf.push(0),
        }
        buf.extend_from_slice(self.sender.as_bytes());
        buf
    }

    pub fn signing_digest(&self) -> [u8; 32] {
        sha3_256(&self.signing_preimage())
    }

    pub fn verify(&self) -> bool {
        // `CONSENSUS-010`: Reject half-populated v2 fields (`genesis_hash` and `protocol_version`
        // must either both be present for v2 or both absent for legacy v1!).
        if self.genesis_hash.is_some() != self.protocol_version.is_some() {
            return false;
        }
        if Address::from_pubkey(&self.sender_pubkey) != self.sender {
            return false;
        }
        let d = self.signing_digest();
        verify_signature(self.sender_sig_alg, &self.sender_pubkey, &d, &self.sender_sig)
    }
}

/// Cryptographic proof of Byzantine equivocation (double-voting, double-proposing, or sending
/// conflicting signed proposal envelopes at the exact same `(chain_id, height, round)`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EquivocationEvidence {
    /// Two conflicting valid BFT votes by the same validator at the same `(height, round, vote_type)`.
    DoubleVote {
        vote_a: BftVote,
        vote_b: BftVote,
    },
    /// Two conflicting valid signed block proposals by the same proposer at the same `(height, round)`.
    DoubleProposal {
        header_a: BlockHeader,
        header_b: BlockHeader,
    },
    /// Two conflicting signed proposal envelopes by the same round leader at `(height, round)` (`[A-C05]`).
    DoubleEnvelope {
        env_a: ProposalEnvelopeAttestation,
        env_b: ProposalEnvelopeAttestation,
    },
}

impl EquivocationEvidence {
    pub fn offender(&self) -> Address {
        match self {
            EquivocationEvidence::DoubleVote { vote_a, .. } => vote_a.sig.validator,
            EquivocationEvidence::DoubleProposal { header_a, .. } => header_a.proposer,
            EquivocationEvidence::DoubleEnvelope { env_a, .. } => env_a.sender,
        }
    }

    pub fn height(&self) -> u64 {
        match self {
            EquivocationEvidence::DoubleVote { vote_a, .. } => vote_a.height,
            EquivocationEvidence::DoubleProposal { header_a, .. } => header_a.height,
            EquivocationEvidence::DoubleEnvelope { env_a, .. } => env_a.height,
        }
    }

    pub fn round(&self) -> u32 {
        match self {
            EquivocationEvidence::DoubleVote { vote_a, .. } => vote_a.round,
            EquivocationEvidence::DoubleProposal { header_a, .. } => header_a.round,
            EquivocationEvidence::DoubleEnvelope { env_a, .. } => env_a.round,
        }
    }

    /// Canonical SHA3-256 identifier independent of `(a, b)` ordering.
    pub fn evidence_id(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(144);
        buf.extend_from_slice(b"fort:bft:equiv:v1:");
        match self {
            EquivocationEvidence::DoubleVote { vote_a, vote_b } => {
                buf.push(1);
                buf.extend_from_slice(vote_a.sig.validator.as_bytes());
                buf.extend_from_slice(&vote_a.height.to_le_bytes());
                buf.extend_from_slice(&vote_a.round.to_le_bytes());
                buf.push(vote_a.vote_type.wire_tag());
                let ka = vote_a.statement_key();
                let kb = vote_b.statement_key();
                let (h1, h2) = if ka <= kb { (ka, kb) } else { (kb, ka) };
                buf.extend_from_slice(&h1);
                buf.extend_from_slice(&h2);
            }
            EquivocationEvidence::DoubleProposal { header_a, header_b } => {
                buf.push(2);
                buf.extend_from_slice(header_a.proposer.as_bytes());
                buf.extend_from_slice(&header_a.height.to_le_bytes());
                buf.extend_from_slice(&header_a.round.to_le_bytes());
                let ha = header_a.block_hash();
                let hb = header_b.block_hash();
                let (h1, h2) = if ha <= hb { (ha, hb) } else { (hb, ha) };
                buf.extend_from_slice(&h1);
                buf.extend_from_slice(&h2);
            }
            EquivocationEvidence::DoubleEnvelope { env_a, env_b } => {
                buf.push(3);
                buf.extend_from_slice(env_a.sender.as_bytes());
                buf.extend_from_slice(&env_a.height.to_le_bytes());
                buf.extend_from_slice(&env_a.round.to_le_bytes());
                let (h1, h2) = if env_a.block_hash <= env_b.block_hash {
                    (env_a.block_hash, env_b.block_hash)
                } else {
                    (env_b.block_hash, env_a.block_hash)
                };
                buf.extend_from_slice(&h1);
                buf.extend_from_slice(&h2);
            }
        }
        sha3_256(&buf)
    }

    /// Verifies cryptographic validity of the equivocation proof against `(chain_id, genesis_hash, active_committee)`.
    pub fn verify(
        &self,
        expected_chain_id: u64,
        expected_genesis: [u8; 32],
        active_committee: &[Address],
    ) -> Result<()> {
        self.verify_for_protocol(expected_chain_id, expected_genesis, active_committee, 0)
    }

    /// Protocol-aware equivocation verification (`CONSENSUS-004`): rejects legacy genesis-less
    /// (`genesis_hash == None`) `DoubleProposal` and `DoubleEnvelope` evidence once Protocol V16
    /// (`v0.8.9`) is active (or whenever `header.protocol_version >= V15`).
    pub fn verify_for_protocol(
        &self,
        expected_chain_id: u64,
        expected_genesis: [u8; 32],
        active_committee: &[Address],
        protocol_version: u32,
    ) -> Result<()> {
        let require_genesis_binding =
            protocol_version >= crate::upgrade::PROTOCOL_VERSION_V16_089;
        let offender = self.offender();
        if !active_committee.is_empty() && !active_committee.contains(&offender) {
            bail!(
                "equivocation offender {} is not in active committee",
                offender.to_bech32m()
            );
        }
        match self {
            EquivocationEvidence::DoubleVote { vote_a, vote_b } => {
                ensure!(
                    vote_a.sig.validator == vote_b.sig.validator,
                    "DoubleVote validators differ"
                );
                ensure!(
                    vote_a.chain_id == expected_chain_id
                        && vote_b.chain_id == expected_chain_id
                        && vote_a.genesis_hash == expected_genesis
                        && vote_b.genesis_hash == expected_genesis,
                    "DoubleVote network domain mismatch"
                );
                ensure!(
                    vote_a.protocol_version >= PROTOCOL_VERSION_V10_BFT
                        && vote_a.protocol_version == vote_b.protocol_version,
                    "DoubleVote must carry matching V10+ protocol_version"
                );
                ensure!(
                    vote_a.height == vote_b.height
                        && vote_a.round == vote_b.round
                        && vote_a.vote_type == vote_b.vote_type,
                    "DoubleVote must share identical (height, round, vote_type)"
                );
                ensure!(
                    vote_a.vote_type != BftVoteType::Timeout,
                    "Timeout votes are not conflicting block votes"
                );
                ensure!(
                    vote_a.statement_key() != vote_b.statement_key(),
                    "DoubleVote must commit to two distinct canonical statements"
                );
                ensure!(
                    vote_a.verify(expected_chain_id, expected_genesis)
                        && vote_b.verify(expected_chain_id, expected_genesis),
                    "DoubleVote carries invalid PQ signature"
                );
                Ok(())
            }
            EquivocationEvidence::DoubleProposal { header_a, header_b } => {
                ensure!(
                    header_a.proposer == header_b.proposer,
                    "DoubleProposal proposers differ"
                );
                ensure!(
                    header_a.chain_id == expected_chain_id
                        && header_b.chain_id == expected_chain_id,
                    "DoubleProposal chain_id mismatch"
                );
                // CONSENSUS-004 / CONSENSUS-010: Reject mismatched, cross-genesis, or V15+/V16+ genesis-less DoubleProposal!
                ensure!(
                    header_a.genesis_hash == header_b.genesis_hash,
                    "CONSENSUS-010: DoubleProposal genesis_hash mismatch between headers"
                );
                if require_genesis_binding
                    || header_a.protocol_version >= crate::upgrade::PROTOCOL_VERSION_V15_088
                {
                    ensure!(
                        header_a.genesis_hash == Some(expected_genesis),
                        "CONSENSUS-004: DoubleProposal requires genesis_hash bound to active network"
                    );
                } else if let Some(gh) = header_a.genesis_hash {
                    ensure!(
                        gh == expected_genesis,
                        "CONSENSUS-010: DoubleProposal genesis_hash mismatch (cross-genesis replay rejected)"
                    );
                }
                ensure!(
                    header_a.protocol_version >= PROTOCOL_VERSION_V10_BFT
                        && header_b.protocol_version >= PROTOCOL_VERSION_V10_BFT
                        && header_a.protocol_version == header_b.protocol_version,
                    "DoubleProposal must carry matching V10+ protocol_version"
                );
                ensure!(
                    header_a.height == header_b.height && header_a.round == header_b.round,
                    "DoubleProposal must share identical (height, round)"
                );
                ensure!(
                    header_a.block_hash() != header_b.block_hash(),
                    "DoubleProposal must contain two distinct block hashes"
                );
                ensure!(
                    header_a.verify_proposer_sig() && header_b.verify_proposer_sig(),
                    "DoubleProposal carries invalid proposer PQ signature"
                );
                Ok(())
            }
            EquivocationEvidence::DoubleEnvelope { env_a, env_b } => {
                ensure!(
                    env_a.sender == env_b.sender,
                    "DoubleEnvelope senders differ"
                );
                ensure!(
                    env_a.chain_id == expected_chain_id && env_b.chain_id == expected_chain_id,
                    "DoubleEnvelope chain_id mismatch"
                );
                // CONSENSUS-004 / CONSENSUS-010: Reject mismatched, cross-genesis, or V16+ genesis-less DoubleEnvelope!
                ensure!(
                    env_a.genesis_hash == env_b.genesis_hash,
                    "CONSENSUS-010: DoubleEnvelope genesis_hash mismatch between envelopes"
                );
                if require_genesis_binding
                    || env_a
                        .protocol_version
                        .is_some_and(|pv| pv >= crate::upgrade::PROTOCOL_VERSION_V15_088)
                {
                    ensure!(
                        env_a.genesis_hash == Some(expected_genesis),
                        "CONSENSUS-004: DoubleEnvelope requires genesis_hash bound to active network"
                    );
                } else if let Some(gh) = env_a.genesis_hash {
                    ensure!(
                        gh == expected_genesis,
                        "CONSENSUS-010: DoubleEnvelope genesis_hash mismatch (cross-genesis replay rejected)"
                    );
                }
                ensure!(
                    env_a.height == env_b.height && env_a.round == env_b.round,
                    "DoubleEnvelope must share identical (height, round)"
                );
                ensure!(
                    env_a.block_hash != env_b.block_hash,
                    "DoubleEnvelope must commit to two distinct block hashes"
                );
                ensure!(
                    env_a.verify() && env_b.verify(),
                    "DoubleEnvelope carries invalid leader PQ signature"
                );
                Ok(())
            }
        }
    }
}

/// Computes the canonical `evidence_root` committed in `BlockHeader.evidence_root`.
pub fn compute_evidence_root(evidence: &[EquivocationEvidence]) -> [u8; 32] {
    if evidence.is_empty() {
        return [0u8; 32];
    }
    let ids: Vec<[u8; 32]> = evidence.iter().map(|e| e.evidence_id()).collect();
    compute_list_root(&ids)
}

/// Computes the sorted, deduplicated active validator committee (`roster \ excluded`).
///
/// Safety guard: never excludes down to an empty set if all validators were somehow flagged
/// (retains deterministic sorted roster fallback only if `roster \ excluded` would be empty).
pub fn active_bft_committee(roster: &[Address], excluded: &[Address]) -> Vec<Address> {
    let excluded_set: HashSet<Address> = excluded.iter().copied().collect();
    let mut active: Vec<Address> = roster
        .iter()
        .copied()
        .filter(|a| !excluded_set.contains(a))
        .collect();
    active.sort();
    active.dedup();
    if active.is_empty() && !roster.is_empty() {
        let mut fallback = roster.to_vec();
        fallback.sort();
        fallback.dedup();
        return fallback;
    }
    active
}

/// Deterministic SHA3-256 commitment over the sorted active validator committee (`BlockHeader.committee_root`).
pub fn compute_committee_root(active: &[Address]) -> [u8; 32] {
    let mut sorted = active.to_vec();
    sorted.sort();
    sorted.dedup();
    let mut buf = Vec::with_capacity(32 + sorted.len() * 32);
    buf.extend_from_slice(b"fort:bft:committee:v1:");
    buf.extend_from_slice(&(sorted.len() as u32).to_le_bytes());
    for addr in &sorted {
        buf.extend_from_slice(addr.as_bytes());
    }
    sha3_256(&buf)
}

/// Deterministic round-robin proposer selection (`active[(height + round) % active.len()]`).
pub fn deterministic_proposer(active: &[Address], height: u64, round: u32) -> Option<Address> {
    if active.is_empty() {
        return None;
    }
    let idx = ((height as u128).saturating_add(round as u128) % (active.len() as u128)) as usize;
    Some(active[idx])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::default_genesis_hash;
    use crate::upgrade::PROTOCOL_VERSION_V10_BFT;

    #[test]
    fn bft_qc_tc_equivocation_and_finality_bridge() {
        let chain_id = 4314u64;
        let genesis = default_genesis_hash(chain_id);
        let kps: Vec<PqKeypair> = (0..4)
            .map(|_| PqKeypair::generate(SigAlg::MlDsa65).unwrap())
            .collect();
        let committee = active_bft_committee(
            &kps.iter().map(|k| k.address()).collect::<Vec<_>>(),
            &[],
        );
        assert_eq!(committee.len(), 4);
        assert_eq!(strict_bft_quorum(committee.len()), 3);

        let bh = [0xAB; 32];
        let roots = StateRoots {
            state_root: [0x11; 32],
            accounts_root: [0x22; 32],
            note_root: [0x33; 32],
            nullifier_root: [0x44; 32],
        };
        let manifest = [0x55; 32];

        // 2-of-4 must FAIL strict > 2/3 quorum; 3-of-4 must PASS!
        let mut votes = Vec::new();
        for kp in &kps[0..2] {
            votes.push(
                BftVote::sign(
                    chain_id,
                    genesis,
                    PROTOCOL_VERSION_V10_BFT,
                    1,
                    0,
                    BftVoteType::Commit,
                    bh,
                    1_700_000_000_000,
                    roots,
                    manifest,
                    None,
                    kp,
                )
                .unwrap(),
            );
        }
        let qc2 = QuorumCertificate::from_votes(&votes).unwrap();
        assert!(qc2.verify(chain_id, genesis, &committee).is_err());

        votes.push(
            BftVote::sign(
                chain_id,
                genesis,
                PROTOCOL_VERSION_V10_BFT,
                1,
                0,
                BftVoteType::Commit,
                bh,
                1_700_000_000_000,
                roots,
                manifest,
                None,
                &kps[2],
            )
            .unwrap(),
        );
        let qc3 = QuorumCertificate::from_votes(&votes).unwrap();
        qc3.verify(chain_id, genesis, &committee).unwrap();

        // Lossless conversion to standard FinalityCertificate verified under strict 3-of-4!
        let cert = qc3.to_finality_certificate().unwrap();
        cert.check_quorum(chain_id, genesis, Some(&committee), 3)
            .unwrap();

        // TimeoutCertificate (3-of-4)
        let tvotes: Vec<BftVote> = kps[0..3]
            .iter()
            .enumerate()
            .map(|(i, kp)| {
                BftVote::sign(
                    chain_id,
                    genesis,
                    PROTOCOL_VERSION_V10_BFT,
                    2,
                    0,
                    BftVoteType::Timeout,
                    [0u8; 32],
                    0,
                    StateRoots::default(),
                    [0u8; 32],
                    Some(i as u32),
                    kp,
                )
                .unwrap()
            })
            .collect();
        let tc = TimeoutCertificate {
            chain_id,
            genesis_hash: genesis,
            protocol_version: PROTOCOL_VERSION_V10_BFT,
            height: 2,
            round: 0,
            votes: tvotes,
        };
        tc.verify(chain_id, genesis, &committee).unwrap();
        assert_eq!(tc.max_high_qc_round(), Some(2));

        // EquivocationEvidence (DoubleVote)
        let v_a = BftVote::sign(
            chain_id,
            genesis,
            PROTOCOL_VERSION_V10_BFT,
            2,
            1,
            BftVoteType::Prepare,
            [0xAA; 32],
            100,
            roots,
            manifest,
            None,
            &kps[3],
        )
        .unwrap();
        let v_b = BftVote::sign(
            chain_id,
            genesis,
            PROTOCOL_VERSION_V10_BFT,
            2,
            1,
            BftVoteType::Prepare,
            [0xBB; 32],
            100,
            roots,
            manifest,
            None,
            &kps[3],
        )
        .unwrap();
        let ev_ab = EquivocationEvidence::DoubleVote {
            vote_a: v_a.clone(),
            vote_b: v_b.clone(),
        };
        let ev_ba = EquivocationEvidence::DoubleVote {
            vote_a: v_b,
            vote_b: v_a,
        };
        ev_ab.verify(chain_id, genesis, &committee).unwrap();
        assert_eq!(ev_ab.evidence_id(), ev_ba.evidence_id());
        assert_eq!(ev_ab.offender(), kps[3].address());

        // Excluding offender shrinks committee from 4 -> 3 with new committee_root
        let next_committee = active_bft_committee(&committee, &[ev_ab.offender()]);
        assert_eq!(next_committee.len(), 3);
        assert_ne!(
            compute_committee_root(&committee),
            compute_committee_root(&next_committee)
        );
    }

    #[test]
    fn consensus_002_and_005_statement_key_includes_profile_and_tc_validates_v16_v17_bindings() {
        use crate::upgrade::{ProtocolParams, PROTOCOL_VERSION_V16_089, PROTOCOL_VERSION_V17_090};
        let chain_id = 4314u64;
        let genesis = default_genesis_hash(chain_id);
        let kps: Vec<PqKeypair> = (0..4)
            .map(|_| PqKeypair::generate(SigAlg::MlDsa65).unwrap())
            .collect();
        let committee = active_bft_committee(
            &kps.iter().map(|k| k.address()).collect::<Vec<_>>(),
            &[],
        );
        let croot = compute_committee_root(&committee);
        let prof_a = ProtocolParams::v16_089_hardened().consensus_profile_digest();
        let prof_b = [0xEE; 32];
        let signer = fort_crypto::LocalKeypairSigner::new(kps[0].clone());
        let v_a = BftVote::sign_with_signer(
            chain_id,
            genesis,
            PROTOCOL_VERSION_V16_089,
            Some(croot),
            Some(prof_a),
            1,
            0,
            BftVoteType::Prepare,
            [0x11; 32],
            1000,
            StateRoots::default(),
            [0x22; 32],
            None,
            &signer,
        )
        .unwrap();
        let v_b = BftVote::sign_with_signer(
            chain_id,
            genesis,
            PROTOCOL_VERSION_V16_089,
            Some(croot),
            Some(prof_b),
            1,
            0,
            BftVoteType::Prepare,
            [0x11; 32],
            1000,
            StateRoots::default(),
            [0x22; 32],
            None,
            &signer,
        )
        .unwrap();
        assert_ne!(
            v_a.statement_key(),
            v_b.statement_key(),
            "CONSENSUS-002: statement_key MUST distinguish differing profiles"
        );

        // CONSENSUS-005: V16/V17 TC rejects wrong committee_root or mixed profiles.
        for proto in [PROTOCOL_VERSION_V16_089, PROTOCOL_VERSION_V17_090] {
            let tvotes: Vec<BftVote> = kps[0..3]
                .iter()
                .map(|kp| {
                    let s = fort_crypto::LocalKeypairSigner::new(kp.clone());
                    BftVote::sign_with_signer(
                        chain_id,
                        genesis,
                        proto,
                        Some(croot),
                        Some(prof_a),
                        5,
                        1,
                        BftVoteType::Timeout,
                        [0u8; 32],
                        0,
                        StateRoots::default(),
                        [0u8; 32],
                        None,
                        &s,
                    )
                    .unwrap()
                })
                .collect();
            let valid_tc = TimeoutCertificate {
                chain_id,
                genesis_hash: genesis,
                protocol_version: proto,
                height: 5,
                round: 1,
                votes: tvotes.clone(),
            };
            valid_tc.verify(chain_id, genesis, &committee).unwrap();

            let mut wrong_croot_votes = tvotes.clone();
            let s2 = fort_crypto::LocalKeypairSigner::new(kps[2].clone());
            wrong_croot_votes[2] = BftVote::sign_with_signer(
                chain_id,
                genesis,
                proto,
                Some([0x99; 32]),
                Some(prof_a),
                5,
                1,
                BftVoteType::Timeout,
                [0u8; 32],
                0,
                StateRoots::default(),
                [0u8; 32],
                None,
                &s2,
            )
            .unwrap();
            let bad_tc = TimeoutCertificate {
                chain_id,
                genesis_hash: genesis,
                protocol_version: proto,
                height: 5,
                round: 1,
                votes: wrong_croot_votes,
            };
            assert!(bad_tc.verify(chain_id, genesis, &committee).is_err());
        }
    }
}
