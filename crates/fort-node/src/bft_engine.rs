//! Multi-Operator 3-Phase Post-Quantum BFT Consensus Engine (`v0.6.0`, `FIP-109`).
//!
//! Implements a deterministic leader-rotating HotStuff/Tendermint consensus state machine:
//! - Phases: `Propose` -> `Prepare` -> `PreCommit` (durable lock) -> `Commit` (atomic finalization)
//! - View-change: exponential round timeout -> `Timeout` vote -> `TimeoutCertificate` (`> 2N/3`) -> `round + 1`
//! - Scaling: identical engine across `N = 1` (zero-hop fast path, `1`-of-`1` QC), `N = 4` (`3`-of-`4`),
//!   and `N = 10..21` (`floor(2N/3) + 1`).
//! - Safety: durable fsync of `(height, round, vote_type, block_hash)` and `BftLockState` BEFORE any
//!   outbound vote transmission, plus live equivocation detection feeding on-chain `EquivocationEvidence`.

use crate::bft::{
    deterministic_proposer, BftVote, BftVoteType, EquivocationEvidence,
    ProposalEnvelopeAttestation, QuorumCertificate, TimeoutCertificate,
};
use crate::node::{FortNode, StagedBlockProposal, MAX_EVIDENCE_AGE_BLOCKS, MAX_EVIDENCE_PER_BLOCK};
use crate::types::Block;
use crate::upgrade::strict_bft_quorum;
use anyhow::{bail, Result};
use fort_crypto::{sha3_256, verify_signature, Address, PqKeypair, SigAlg};
use fort_state::{BftLockState, StateRoots};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Maximum uncommitted QC-certified blocks allowed in the V14 Chained HotStuff pipeline
/// (2 active pipeline slots + up to 1 front block committing asynchronously to SQLite).
const MAX_CHAINED_PIPELINE_DEPTH: usize = 3;

/// One QC-certified uncommitted block in the Protocol V14 Chained HotStuff pipeline.
struct PendingChainedBlock {
    height: u64,
    round: u32,
    block_hash: [u8; 32],
    staged: StagedBlockProposal,
    prepare_qc: QuorumCertificate,
    /// `true` once this validator has durably WAL-recorded & broadcast its `PreCommit` vote
    /// after observing a 2-chain child QC (`QC(height + 1)`).
    voted_precommit: bool,
    /// Cached signed `PreCommit` vote for periodic rebroadcast if PreCommit QC is delayed.
    local_precommit_vote: Option<BftVote>,
    /// Verified `PreCommit` QC (`> 2N/3` `PreCommit` signatures) required before durable lock
    /// replacement and casting `Commit` (`CONSENSUS-001`).
    precommit_qc: Option<QuorumCertificate>,
    /// `true` once this validator has durably WAL-recorded & broadcast its `Commit` vote
    /// after observing `PreCommitQC(height)`.
    voted_commit: bool,
    /// Cached signed `Commit` vote for periodic rebroadcast if Commit QC is delayed.
    local_commit_vote: Option<BftVote>,
    /// Verified `Commit` QC (`> 2N/3` genuine `Commit` + `StateCheckpoint` signatures) ready for SQLite commit.
    commit_qc: Option<QuorumCertificate>,
    /// Timestamp when this height entered consensus (for commit latency telemetry).
    started_at: Instant,
}

/// Maximum future round delta accepted into vote/proposal pools for the active height (`[A-M01]`).
const MAX_BFT_ROUND_AHEAD: u32 = 64;

/// Runtime configuration for `BftEngine`.
#[derive(Debug, Clone)]
pub struct BftEngineConfig {
    /// Minimum target slot cadence between consecutive finalized heights.
    pub slot_interval: Duration,
    /// Base round timeout before emitting a `Timeout` vote (doubles per round up to `max_round_timeout`).
    pub base_round_timeout: Duration,
    /// Hard ceiling on exponential round-timeout backoff.
    pub max_round_timeout: Duration,
    /// Maximum tolerated forward timestamp skew on peer proposals.
    pub max_clock_drift_ms: u64,
    /// When `false`, only proposes when mempool or evidence pool is non-empty (default `true` for liveness).
    pub produce_empty_blocks: bool,
    /// Minimum idle interval between consecutive empty heartbeat blocks when mempool/evidence/pipeline
    /// have no pending user work.
    /// - `None`: produce empty blocks at normal `slot_interval` whenever `produce_empty_blocks == true`
    ///   (preserves legacy fast-slot test behavior), or never produce idle empty blocks when `false`.
    /// - `Some(d)`: propose immediately (within `slot_interval`, down to 20ms) whenever a transaction,
    ///   sealed batch, equivocation evidence, or uncommitted tx block needs finalization; otherwise
    ///   wait `d` (e.g., 60s) between empty heartbeat blocks and hold the view-change timer idle.
    pub empty_block_interval: Option<Duration>,
}

impl Default for BftEngineConfig {
    fn default() -> Self {
        Self {
            slot_interval: Duration::from_millis(350),
            base_round_timeout: Duration::from_millis(1_800),
            max_round_timeout: Duration::from_millis(12_000),
            max_clock_drift_ms: 15_000,
            produce_empty_blocks: true,
            empty_block_interval: None,
        }
    }
}

/// Lock-free atomic telemetry counters exposed by `/status` and Prometheus `/metrics`.
#[derive(Debug, Default)]
pub struct BftRuntimeStats {
    pub current_height: AtomicU64,
    pub current_round: AtomicU64,
    pub view_changes: AtomicU64,
    pub proposals_built: AtomicU64,
    pub commits: AtomicU64,
    pub equivocations_detected: AtomicU64,
    pub last_commit_latency_ms: AtomicU64,
}

impl BftRuntimeStats {
    pub fn snapshot(&self) -> (u64, u64, u64, u64, u64, u64, u64) {
        (
            self.current_height.load(Ordering::Relaxed),
            self.current_round.load(Ordering::Relaxed),
            self.view_changes.load(Ordering::Relaxed),
            self.proposals_built.load(Ordering::Relaxed),
            self.commits.load(Ordering::Relaxed),
            self.equivocations_detected.load(Ordering::Relaxed),
            self.last_commit_latency_ms.load(Ordering::Relaxed),
        )
    }
}

/// Signed BFT proposal wrapper enabling safe round `r > 0` re-proposals of a locked/valid block
/// while proving the round-`r` leader's authorization and optional `justify_qc` / `justify_tc`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BftProposalEnvelope {
    pub height: u64,
    pub round: u32,
    pub block: Block,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub justify_qc: Option<QuorumCertificate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub justify_tc: Option<TimeoutCertificate>,
    /// `CONSENSUS-010`: canonical `genesis_hash` bound into `fort:bft:prop:v2:` preimage.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "fort_crypto::hex_serde::opt_bytes32")]
    pub genesis_hash: Option<[u8; 32]>,
    pub sender: Address,
    pub sender_sig_alg: SigAlg,
    pub sender_pubkey: Vec<u8>,
    pub sender_sig: Vec<u8>,
}

impl BftProposalEnvelope {
    pub fn signing_preimage(&self) -> Vec<u8> {
        if let Some(ref gh) = self.genesis_hash {
            let bh = self.block.header.block_hash();
            let tc_hash = self.justify_tc.as_ref().map(|tc| tc.digest());
            let mut buf = fort_crypto::bft_proposal_envelope_v2_preimage(
                &fort_crypto::BftProposalEnvelopeV2Fields {
                    chain_id: self.block.header.chain_id,
                    genesis_hash: gh,
                    protocol_version: self.block.header.protocol_version,
                    height: self.height,
                    round: self.round,
                    block_hash: &bh,
                    justify_tc_hash: tc_hash.as_ref(),
                    proposer: self.sender,
                },
            );
            // `CONSENSUS-010`: Bind `justify_qc` hash into v2 proposal envelope preimage!
            match &self.justify_qc {
                Some(qc) => {
                    buf.push(1);
                    buf.extend_from_slice(&qc.qc_hash());
                }
                None => buf.push(0),
            }
            return buf;
        }
        let mut buf = Vec::with_capacity(144);
        buf.extend_from_slice(b"fort:bft:prop:v1:");
        buf.extend_from_slice(&self.block.header.chain_id.to_le_bytes());
        buf.extend_from_slice(&self.height.to_le_bytes());
        buf.extend_from_slice(&self.round.to_le_bytes());
        buf.extend_from_slice(&self.block.header.block_hash());
        match &self.justify_qc {
            Some(qc) => {
                buf.push(1);
                buf.extend_from_slice(&qc.qc_hash());
            }
            None => buf.push(0),
        }
        buf.extend_from_slice(self.sender.as_bytes());
        buf
    }

    pub fn signing_digest(&self) -> [u8; 32] {
        sha3_256(&self.signing_preimage())
    }

    /// Signs a BFT proposal envelope via `ValidatorSigner` (`PQ-007`), binding `genesis_hash`,
    /// `protocol_version`, and `justify_tc` digest under `fort:bft:prop:v2:` (`CONSENSUS-010`).
    pub fn sign_with_signer(
        height: u64,
        round: u32,
        block: Block,
        justify_qc: Option<QuorumCertificate>,
        justify_tc: Option<TimeoutCertificate>,
        genesis_hash: [u8; 32],
        signer: &dyn fort_crypto::ValidatorSigner,
    ) -> Result<Self> {
        let mut env = Self {
            height,
            round,
            block,
            justify_qc,
            justify_tc,
            genesis_hash: Some(genesis_hash),
            sender: signer.address(),
            sender_sig_alg: signer.sig_alg(),
            sender_pubkey: signer.pubkey().to_vec(),
            sender_sig: Vec::new(),
        };
        let pre = env.signing_preimage();
        env.sender_sig = signer.sign_bft_proposal_preimage(&pre)?;
        Ok(env)
    }

    pub fn sign(
        height: u64,
        round: u32,
        block: Block,
        justify_qc: Option<QuorumCertificate>,
        justify_tc: Option<TimeoutCertificate>,
        kp: &PqKeypair,
    ) -> Result<Self> {
        let mut env = Self {
            height,
            round,
            block,
            justify_qc,
            justify_tc,
            genesis_hash: None,
            sender: kp.address(),
            sender_sig_alg: kp.alg,
            sender_pubkey: kp.pubkey.clone(),
            sender_sig: Vec::new(),
        };
        let d = env.signing_digest();
        env.sender_sig = kp.sign(&d)?;
        Ok(env)
    }

    pub fn verify_sender(&self) -> bool {
        if Address::from_pubkey(&self.sender_pubkey) != self.sender {
            return false;
        }
        let d = self.signing_digest();
        verify_signature(self.sender_sig_alg, &self.sender_pubkey, &d, &self.sender_sig)
    }

    pub fn to_attestation(&self) -> ProposalEnvelopeAttestation {
        ProposalEnvelopeAttestation {
            chain_id: self.block.header.chain_id,
            genesis_hash: self.genesis_hash,
            protocol_version: self.genesis_hash.map(|_| self.block.header.protocol_version),
            height: self.height,
            round: self.round,
            block_hash: self.block.header.block_hash(),
            justify_qc_hash: self.justify_qc.as_ref().map(|q| q.qc_hash()),
            justify_tc_hash: self.justify_tc.as_ref().map(|tc| tc.digest()),
            sender: self.sender,
            sender_sig_alg: self.sender_sig_alg,
            sender_pubkey: self.sender_pubkey.clone(),
            sender_sig: self.sender_sig.clone(),
        }
    }
}

/// Consensus messages emitted by `BftEngine` to the P2P transport layer.
#[derive(Debug, Clone)]
pub enum BftOutboundMsg {
    Proposal(BftProposalEnvelope),
    Vote(BftVote),
    Qc(QuorumCertificate),
    TimeoutCert(TimeoutCertificate),
    Equivocation(EquivocationEvidence),
    /// Emitted when a valid higher-height QC/proposal arrives and we need historical block(s) to catch up.
    NeedBlock { height: u64 },
}

/// Consensus messages delivered from the P2P transport layer into `BftEngine`.
#[derive(Debug, Clone)]
pub enum BftInboundMsg {
    Proposal(BftProposalEnvelope),
    Vote(BftVote),
    Qc(QuorumCertificate),
    TimeoutCert(TimeoutCertificate),
    Equivocation(EquivocationEvidence),
    /// A full finalized block retrieved via P2P catch-up sync.
    SyncedBlock(Block),
    /// Finalized height advertised by an authenticated Validator-plane peer (`Ping`/`Pong`).
    PeerHeight(u64),
}

struct RoundVotePool {
    /// `(round, vote_type, statement_key) -> validator -> BftVote` (`[A-C04]`)
    votes: HashMap<(u32, BftVoteType, [u8; 32]), HashMap<Address, BftVote>>,
    /// `(round, vote_type, validator) -> first seen BftVote` (for live double-vote detection)
    first_vote_by_signer: HashMap<(u32, BftVoteType, Address), BftVote>,
    /// `(round, proposer) -> first seen BlockHeader` (for live double-proposal detection)
    first_header_by_proposer: HashMap<(u32, Address), crate::types::BlockHeader>,
    /// `(round, sender) -> first seen ProposalEnvelopeAttestation` (for live double-envelope detection `[A-C05]`)
    first_envelope_by_sender: HashMap<(u32, Address), ProposalEnvelopeAttestation>,
    /// `(round, protocol_version) -> validator -> Timeout BftVote` (`[A-C04]`)
    timeouts: HashMap<(u32, u32), HashMap<Address, BftVote>>,
    /// Set of `(round, vote_type, statement_key)` QCs already emitted to prevent duplicate broadcasts.
    emitted_qcs: HashSet<(u32, BftVoteType, [u8; 32])>,
    /// Set of `round` TCs already emitted.
    emitted_tcs: HashSet<u32>,
    /// Highest verified round seen from each active committee member for `f + 1` round catch-up (`[A-H02]`).
    highest_round_by_peer: HashMap<Address, u32>,
}

impl Default for RoundVotePool {
    fn default() -> Self {
        Self {
            votes: HashMap::new(),
            first_vote_by_signer: HashMap::new(),
            first_header_by_proposer: HashMap::new(),
            first_envelope_by_sender: HashMap::new(),
            timeouts: HashMap::new(),
            emitted_qcs: HashSet::new(),
            emitted_tcs: HashSet::new(),
            highest_round_by_peer: HashMap::new(),
        }
    }
}

/// Stateful 3-phase BFT consensus driver for one validator (`FortNode`).
pub struct BftEngine {
    node: FortNode,
    config: BftEngineConfig,
    stats: Arc<BftRuntimeStats>,
    /// Target height currently being decided (`node.latest_height() + 1`).
    height: u64,
    /// Current consensus round for `self.height`.
    round: u32,
    /// Timestamp when the current height started (for commit latency telemetry).
    height_started_at: Instant,
    /// Timestamp when the current round started (for exponential round timeout).
    round_started_at: Instant,
    /// Last timestamp a Timeout vote or TC was rebroadcast while waiting for view-change (`[A-H02]`).
    last_timeout_rebroadcast_at: Instant,
    /// Whether we already proposed (as leader) in `(self.height, self.round)`.
    proposed_in_round: bool,
    /// Whether we already sent a `Prepare`, `PreCommit`, `Commit`, or `Timeout` vote in `(self.height, self.round)`.
    voted_prepare: bool,
    voted_precommit: bool,
    voted_commit: bool,
    voted_timeout: bool,
    /// Durable HotStuff/Tendermint lock state for `self.height`.
    lock_state: BftLockState,
    /// Validated staged proposals for `self.height` keyed by `block_hash`.
    staged_proposals: HashMap<[u8; 32], StagedBlockProposal>,
    /// Bounded cache of validated proposals at `self.height` retained across `advance_round` so
    /// out-of-order `TC(r)` before `PrepareQC(r)` never loses the block needed for `r'>r` re-proposal (`CONSENSUS-001`).
    reproposal_staged_cache: HashMap<[u8; 32], StagedBlockProposal>,
    /// Locked/valid candidate block reloaded from WAL on restart, awaiting async validation on first tick (`[A-C07]`).
    pending_locked_block: Option<Block>,
    /// Highest verified Prepare/PreCommit QC observed for `self.height` (for safe re-proposal & unlock).
    high_qc_for_height: Option<QuorumCertificate>,
    /// Verified Commit QC for `self.height` tracked separately so it never clobbers `high_qc_for_height` (`[A-C02]`).
    pending_commit_qc: Option<QuorumCertificate>,
    /// Latest verified TimeoutCertificate justifying `self.round > 0`.
    last_tc_for_height: Option<TimeoutCertificate>,
    /// Vote & equivocation tracker for `self.height`.
    pool: RoundVotePool,
    /// Verified pending `EquivocationEvidence` waiting for on-chain inclusion, keyed by offender (`[A-M01]`).
    evidence_pool: HashMap<Address, EquivocationEvidence>,
    /// Buffered future-round proposals for `self.height` (`round -> proposals`, `[A-H02]`).
    future_round_proposals: HashMap<u32, Vec<BftProposalEnvelope>>,
    /// Buffered future-height messages (verified & bounded to prevent memory DoS).
    future_proposals: HashMap<u64, Vec<BftProposalEnvelope>>,
    future_votes: HashMap<u64, Vec<BftVote>>,
    future_qcs: HashMap<u64, Vec<QuorumCertificate>>,
    future_tcs: HashMap<u64, Vec<TimeoutCertificate>>,
    /// Highest finalized height observed from authenticated validator peers (drives pipelined `NeedBlock` catch-up).
    highest_observed_finalized_height: u64,
    /// Throttle timestamp for periodic `NeedBlock` retries in `tick()`.
    last_need_block_at: Option<Instant>,
    /// Whether persisted restart state (`last_tc_for_height` / `high_qc_for_height`) has been broadcast once.
    startup_state_announced: bool,
    /// Protocol V14 Chained HotStuff (`v0.8.3`): ordered consecutive QC-certified uncommitted blocks
    /// extending `node.latest_height()`.
    pending_chain: VecDeque<PendingChainedBlock>,
    /// Accumulates `PreCommit` votes for 2-chain entries currently in `pending_chain` (`CONSENSUS-001`).
    pending_precommit_votes: HashMap<u64, HashMap<Address, BftVote>>,
    /// Tracks first observed `PreCommit` vote per `(height, round, validator)` in `pending_chain`.
    pending_first_precommit_vote: HashMap<(u64, u32, Address), BftVote>,
    /// Accumulates genuine `Commit` votes for locked heights currently in `pending_chain`.
    pending_commit_votes: HashMap<u64, HashMap<Address, BftVote>>,
    /// Tracks first observed `Commit` vote per `(height, round, validator)` in `pending_chain`
    /// for live double-vote equivocation detection (`[H-01]`).
    pending_first_commit_vote: HashMap<(u64, u32, Address), BftVote>,
    /// At most one background atomic SQLite `commit_finalized_block` task overlapping `H+3` consensus.
    pending_commit_task: Option<(
        u64,
        [u8; 32],
        Instant,
        tokio::task::JoinHandle<Result<crate::sync::FinalityCertificate>>,
    )>,
}

impl BftEngine {
    pub fn new(node: FortNode, config: BftEngineConfig, stats: Arc<BftRuntimeStats>) -> Result<Self> {
        let target_height = node.latest_height() + 1;
        let committee = node.active_committee();
        // CONSENSUS-003: Prefer durable per-height lock slot, falling back to single-slot lock.
        let mut persisted_lock = node
            .load_bft_lock_state_for_height(target_height)?
            .or_else(|| {
                node.load_bft_lock_state()
                    .ok()
                    .flatten()
                    .filter(|l| l.height == target_height)
            })
            .unwrap_or(BftLockState {
                height: target_height,
                highest_round: 0,
                locked_round: None,
                locked_block_hash: None,
                valid_round: None,
                valid_block_hash: None,
                high_qc_json: None,
                locked_block_json: None,
                last_tc_json: None,
            });
        // CONSENSUS-001: Verify persisted high QC & TC through unified weighted/unweighted verifier!
        let target_params = node.active_protocol_params(target_height);
        let weighted_active = target_params.enable_weighted_bft_committee();
        let target_proto = target_params.protocol_version;
        let target_profile = target_params.consensus_profile_digest();
        let excluded_vec = node.excluded_validators();
        let weighted_seats = if weighted_active {
            Some(node.selected_weighted_committee().seats)
        } else {
            None
        };
        let verify_qc_startup = |qc: &QuorumCertificate| -> bool {
            if target_proto >= crate::upgrade::PROTOCOL_VERSION_V16_089
                && qc.profile != Some(target_profile)
            {
                return false;
            }
            if let Some(ref seats) = weighted_seats {
                qc.verify_weighted_with_excluded(
                    node.chain_id(),
                    node.genesis_hash(),
                    seats,
                    &excluded_vec,
                )
                .is_ok()
            } else {
                qc.verify(node.chain_id(), node.genesis_hash(), &committee)
                    .is_ok()
            }
        };
        let verify_tc_startup = |tc: &TimeoutCertificate| -> bool {
            if tc.protocol_version != target_proto {
                return false;
            }
            if target_proto >= crate::upgrade::PROTOCOL_VERSION_V16_089 {
                let expected_croot = if let Some(ref seats) = weighted_seats {
                    crate::committee::compute_weighted_committee_root(seats)
                } else {
                    crate::bft::compute_committee_root(&committee)
                };
                if !tc.votes.iter().all(|v| {
                    v.committee_root == Some(expected_croot) && v.profile == Some(target_profile)
                }) {
                    return false;
                }
            }
            if let Some(ref seats) = weighted_seats {
                tc.verify_weighted_with_excluded(
                    node.chain_id(),
                    node.genesis_hash(),
                    seats,
                    &excluded_vec,
                )
                .is_ok()
            } else {
                tc.verify(node.chain_id(), node.genesis_hash(), &committee)
                    .is_ok()
            }
        };
        let high_qc_for_height = persisted_lock
            .high_qc_json
            .as_deref()
            .and_then(|j| serde_json::from_str::<QuorumCertificate>(j).ok())
            .filter(|qc| {
                qc.height == target_height
                    && matches!(qc.vote_type, BftVoteType::Prepare | BftVoteType::PreCommit)
                    && verify_qc_startup(qc)
            });
        let last_tc_for_height = persisted_lock
            .last_tc_json
            .as_deref()
            .and_then(|j| serde_json::from_str::<TimeoutCertificate>(j).ok())
            .filter(|tc| tc.height == target_height && verify_tc_startup(tc));
        let pending_locked_block = persisted_lock
            .locked_block_json
            .as_deref()
            .and_then(|j| serde_json::from_str::<Block>(j).ok())
            .filter(|b| {
                let bh = b.header.block_hash();
                b.header.height == target_height
                    && (persisted_lock.locked_block_hash == Some(bh)
                        || persisted_lock.valid_block_hash == Some(bh))
            });

        // [A-C06] + CONSENSUS-003: Restore per-round voting/proposal flags from durable WAL AND
        // reconstruct locked_round/locked_block_hash from any persisted `"commit"` vote if missing!
        let mut start_round = persisted_lock.highest_round;
        let me = node.validator_address();
        let wal_votes = node.provider().get_bft_votes(node.chain_id(), &me)?;
        for (&(h, r, ref kind), &bh) in &wal_votes {
            if h == target_height {
                if r > start_round {
                    start_round = r;
                }
                if kind == "commit"
                    && bh != [0u8; 32]
                    && persisted_lock
                        .locked_round
                        .map_or(true, |lr| r >= lr)
                {
                    persisted_lock.locked_round = Some(r);
                    persisted_lock.locked_block_hash = Some(bh);
                }
            }
        }
        persisted_lock.highest_round = persisted_lock.highest_round.max(start_round);

        // CONSENSUS-011: Reload persisted pending equivocation evidence across crashes/restarts!
        let mut evidence_pool = HashMap::new();
        let excluded: HashSet<Address> = excluded_vec.into_iter().collect();
        if let Ok(saved_ev) = node.list_pending_evidence() {
            for ev in saved_ev {
                let offender = ev.offender();
                if !excluded.contains(&offender)
                    && ev.height() <= target_height
                    && target_height.saturating_sub(ev.height()) <= MAX_EVIDENCE_AGE_BLOCKS
                    && ev
                        .verify_for_protocol(
                            node.chain_id(),
                            node.genesis_hash(),
                            &committee,
                            target_proto,
                        )
                        .is_ok()
                    && evidence_pool.len() < 128
                {
                    evidence_pool.entry(offender).or_insert(ev);
                }
            }
        }
        let mut proposed_in_round = wal_votes.contains_key(&(target_height, start_round, "proposal".to_string()));
        let mut voted_prepare = wal_votes.contains_key(&(target_height, start_round, "prepare".to_string()));
        let mut voted_precommit = wal_votes.contains_key(&(target_height, start_round, "precommit".to_string()));
        let mut voted_commit = wal_votes.contains_key(&(target_height, start_round, "commit".to_string()));
        let mut voted_timeout = wal_votes.contains_key(&(target_height, start_round, "timeout".to_string()));

        // Solo N=1 crash recovery: if a prior crash left uncommitted votes in `start_round`,
        // advance cleanly to `start_round + 1` so the solo validator never collides on its own WAL.
        if committee.len() == 1
            && (proposed_in_round || voted_prepare || voted_precommit || voted_commit || voted_timeout)
        {
            if let Some(next_r) = start_round.checked_add(1) {
                start_round = next_r;
                persisted_lock.highest_round = next_r;
                proposed_in_round = false;
                voted_prepare = false;
                voted_precommit = false;
                voted_commit = false;
                voted_timeout = false;
            }
        }

        stats.current_height.store(target_height, Ordering::Relaxed);
        stats.current_round.store(start_round as u64, Ordering::Relaxed);
        let now = Instant::now();
        let latest_h = node.latest_height();
        tracing::info!(
            target_height,
            start_round,
            locked_round = ?persisted_lock.locked_round,
            has_high_qc = high_qc_for_height.is_some(),
            has_locked_block = pending_locked_block.is_some(),
            has_last_tc = last_tc_for_height.is_some(),
            proposed_in_round,
            voted_prepare,
            voted_precommit,
            voted_commit,
            voted_timeout,
            "BFT engine initialized"
        );

        Ok(Self {
            node,
            config,
            stats,
            height: target_height,
            round: start_round,
            height_started_at: now,
            round_started_at: now,
            last_timeout_rebroadcast_at: now,
            proposed_in_round,
            voted_prepare,
            voted_precommit,
            voted_commit,
            voted_timeout,
            lock_state: persisted_lock,
            staged_proposals: HashMap::new(),
            reproposal_staged_cache: HashMap::new(),
            pending_locked_block,
            high_qc_for_height,
            pending_commit_qc: None,
            last_tc_for_height,
            pool: RoundVotePool::default(),
            evidence_pool,
            future_round_proposals: HashMap::new(),
            future_proposals: HashMap::new(),
            future_votes: HashMap::new(),
            future_qcs: HashMap::new(),
            future_tcs: HashMap::new(),
            highest_observed_finalized_height: latest_h,
            last_need_block_at: None,
            startup_state_announced: false,
            pending_chain: VecDeque::new(),
            pending_precommit_votes: HashMap::new(),
            pending_first_precommit_vote: HashMap::new(),
            pending_commit_votes: HashMap::new(),
            pending_first_commit_vote: HashMap::new(),
            pending_commit_task: None,
        })
    }

    pub fn height(&self) -> u64 {
        self.height
    }

    pub fn round(&self) -> u32 {
        self.round
    }

    pub fn stats(&self) -> Arc<BftRuntimeStats> {
        self.stats.clone()
    }

    #[cfg(test)]
    pub(crate) fn expire_round_timer_for_test(&mut self) {
        self.round_started_at = Instant::now() - self.current_round_timeout() - Duration::from_millis(1);
    }

    #[cfg(test)]
    pub(crate) fn backdate_height_timer_for_test(&mut self, delta: Duration) {
        self.height_started_at = Instant::now() - delta;
    }

    /// Computes exponential round timeout: `min(base * 2^round, max_round_timeout)`.
    pub fn current_round_timeout(&self) -> Duration {
        let shift = self.round.min(10);
        let mult = 1u32 << shift;
        let ms = self
            .config
            .base_round_timeout
            .as_millis()
            .saturating_mul(mult as u128)
            .min(self.config.max_round_timeout.as_millis());
        Duration::from_millis(ms as u64)
    }

    fn effective_excluded(&self) -> Vec<Address> {
        let mut ex = self.node.excluded_validators();
        if !self.pending_chain.is_empty() {
            for p in &self.pending_chain {
                for addr in &p.staged.newly_excluded {
                    if !ex.contains(addr) {
                        ex.push(*addr);
                    }
                }
            }
            ex.sort();
            ex.dedup();
        }
        ex
    }

    fn effective_committee(&self) -> Vec<Address> {
        if self.pending_chain.is_empty() {
            self.node.active_committee()
        } else {
            let ancestors = self.ancestor_proposals();
            self.node.active_committee_with_ancestors(&ancestors)
        }
    }

    /// Returns the exact pre-block committee for `pending_chain[pos]` by folding `newly_excluded`
    /// and epoch settlements strictly from earlier entries `pending_chain[0..pos]` (`[H-02]`, `CONSENSUS-001`).
    fn pre_block_committee_for_pending(&self, pos: usize) -> Vec<Address> {
        if pos == 0 {
            return self.node.active_committee();
        }
        let ancestors: Vec<StagedBlockProposal> = self
            .pending_chain
            .iter()
            .take(pos)
            .map(|p| p.staged.clone())
            .collect();
        self.node.active_committee_with_ancestors(&ancestors)
    }

    /// Gracefully drains any in-flight background SQLite commit on `SIGTERM`/shutdown (`CONSENSUS-003`).
    pub async fn drain_for_shutdown(&mut self) {
        if let Err(e) = self.await_pending_commit().await {
            tracing::warn!("BFT shutdown drain of pending_commit_task returned error: {e}");
        }
    }

    fn record_evidence_in_pool(&mut self, ev: EquivocationEvidence) {
        let offender = ev.offender();
        if !self.evidence_pool.contains_key(&offender) && self.evidence_pool.len() < 128 {
            // CONSENSUS-011: Persist verified equivocation evidence durably across restarts!
            if let Err(e) = self.node.persist_pending_evidence(&ev) {
                tracing::warn!("failed to persist pending equivocation evidence: {e}");
            }
            self.evidence_pool.insert(offender, ev);
            self.stats
                .equivocations_detected
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Returns uncommitted `pending_chain` proposals strictly below `height` (`CONSENSUS-003`).
    fn ancestors_below(&self, height: u64) -> Vec<StagedBlockProposal> {
        self.pending_chain
            .iter()
            .filter(|p| p.height < height)
            .map(|p| p.staged.clone())
            .collect()
    }

    /// Returns sorted deduplicated excluded validators strictly prior to `height` (`CONSENSUS-003`).
    fn excluded_for_height(&self, height: u64) -> Vec<Address> {
        let mut ex = self.node.excluded_validators();
        for p in &self.pending_chain {
            if p.height < height {
                for addr in &p.staged.newly_excluded {
                    if !ex.contains(addr) {
                        ex.push(*addr);
                    }
                }
            }
        }
        ex.sort();
        ex.dedup();
        ex
    }

    /// Resolves immutable epoch weighted seats for `height` together with mid-epoch excluded
    /// validators (`CONSENSUS-003`): NEVER shrinks epoch `total_weight` denominator mid-epoch,
    /// and NEVER leaks pipelined `pending_chain` entries at `>= height` across epoch boundaries!
    fn weighted_seats_for_height(
        &self,
        height: u64,
    ) -> (Vec<crate::committee::WeightedSeat>, Vec<Address>, bool, bool) {
        let ancestors = self.ancestors_below(height);
        let excluded = self.excluded_for_height(height);
        let selected = self
            .node
            .selected_weighted_committee_with_ancestors(&ancestors);
        (
            selected.seats,
            excluded,
            selected.frozen_fallback,
            selected.is_bootstrap_committee,
        )
    }

    /// Synchronizes `FortNode`'s pipelined ancestor list for `p2p_net` admission (`CONSENSUS-004`).
    fn sync_pipelined_ancestors(&self) {
        self.node.set_pipelined_ancestors(self.ancestor_proposals());
    }

    /// Computes mandatory `fort:bft:vote:v3:` `(committee_root, profile)` binding for Protocol V16+
    /// (`DOCS-001`), returning `(None, None)` for V10–V15 backward compatibility.
    fn vote_v3_binding_for_height(
        &self,
        height: u64,
        proto: u32,
        committee: &[Address],
    ) -> (Option<[u8; 32]>, Option<[u8; 32]>) {
        if proto < crate::upgrade::PROTOCOL_VERSION_V16_089 {
            return (None, None);
        }
        let ancestors = self.ancestors_below(height);
        let params = self
            .node
            .active_protocol_params_with_ancestors(height, &ancestors);
        let profile = params.consensus_profile_digest();
        let croot = if params.enable_weighted_bft_committee() {
            let (seats, _, _, _) = self.weighted_seats_for_height(height);
            if !seats.is_empty() {
                crate::committee::compute_weighted_committee_root(&seats)
            } else {
                crate::bft::compute_committee_root(committee)
            }
        } else {
            crate::bft::compute_committee_root(committee)
        };
        (Some(croot), Some(profile))
    }

    /// Unified proposer selection for `(height, round)` matching weighted committee when active (`CONSENSUS-001`, `CONSENSUS-003`).
    fn proposer_for_slot(&self, height: u64, round: u32, committee: &[Address]) -> Option<Address> {
        let ancestors = self.ancestors_below(height);
        if self
            .node
            .active_protocol_params_with_ancestors(height, &ancestors)
            .enable_weighted_bft_committee()
        {
            let (seats, excluded, frozen_fallback, is_bootstrap) =
                self.weighted_seats_for_height(height);
            let ex_set: HashSet<Address> = excluded.iter().copied().collect();
            let eligible: Vec<crate::committee::WeightedSeat> = seats
                .into_iter()
                .filter(|s| !ex_set.contains(&s.validator))
                .collect();
            if (!frozen_fallback || !is_bootstrap) && !eligible.is_empty() {
                return crate::committee::weighted_deterministic_proposer(&eligible, height, round);
            }
        }
        deterministic_proposer(committee, height, round)
    }

    /// Evaluates strict quorum for `signers` at `height`, using immutable epoch storage-weighted
    /// supermajority (`signed_weight * 3 > total_weight * 2`) while excluding mid-epoch equivocators
    /// from `signed_weight` WITHOUT shrinking `total_weight` (`CONSENSUS-001`, `CONSENSUS-003`).
    fn meets_quorum_for_height<'a>(
        &self,
        height: u64,
        committee: &[Address],
        signers: impl Iterator<Item = &'a Address>,
    ) -> bool {
        let ancestors = self.ancestors_below(height);
        if self
            .node
            .active_protocol_params_with_ancestors(height, &ancestors)
            .enable_weighted_bft_committee()
        {
            let (seats, excluded, _, _) = self.weighted_seats_for_height(height);
            let ex_set: HashSet<Address> = excluded.iter().copied().collect();
            let total_weight: u128 = seats.iter().map(|s| u128::from(s.weight)).sum();
            let weight_by_val: HashMap<Address, u64> =
                seats.iter().map(|s| (s.validator, s.weight)).collect();
            let mut seen = HashSet::new();
            let mut signed_weight: u128 = 0;
            for addr in signers {
                if !ex_set.contains(addr) && seen.insert(*addr) {
                    if let Some(&w) = weight_by_val.get(addr) {
                        signed_weight = signed_weight.saturating_add(u128::from(w));
                    }
                }
            }
            crate::committee::has_weighted_supermajority(signed_weight, total_weight)
        } else {
            let threshold = strict_bft_quorum(committee.len());
            let mut count = 0usize;
            for _ in signers {
                count += 1;
            }
            count >= threshold
        }
    }

    fn is_active_validator(&self) -> bool {
        let me = self.node.validator_address();
        self.effective_committee().contains(&me)
    }

    /// Returns `true` when Protocol V14 Chained HotStuff pipelining is active (1-RTT Prepare QC
    /// pipelining, 2-chain lock, 3-chain piggybacked Commit QC + background NVMe SQLite commit).
    fn is_chained_hotstuff_active(&self) -> bool {
        let ancestors = self.ancestor_proposals();
        self.effective_committee().len() > 1
            && self
                .node
                .active_protocol_params_with_ancestors(self.height, &ancestors)
                .enable_multi_batch_seal()
    }

    fn ancestor_proposals(&self) -> Vec<StagedBlockProposal> {
        self.pending_chain
            .iter()
            .map(|p| p.staged.clone())
            .collect()
    }

    fn expected_chained_parent_qc_hash(&self) -> Option<[u8; 32]> {
        if let Some(parent) = self.pending_chain.back() {
            Some(parent.prepare_qc.commit_statement_hash())
        } else {
            self.node.expected_parent_qc_hash(self.height)
        }
    }

    /// Non-blocking poll of any in-flight background SQLite commit; pops `pending_chain[0]` once done.
    async fn poll_pending_commit(&mut self) -> Result<()> {
        let finished = self
            .pending_commit_task
            .as_ref()
            .is_some_and(|(_, _, _, h)| h.is_finished());
        if finished {
            self.await_pending_commit().await?;
        }
        self.maybe_spawn_front_commit();
        Ok(())
    }

    /// Awaits any in-flight background SQLite commit and pops its completed front block cleanly.
    async fn await_pending_commit(&mut self) -> Result<()> {
        if let Some((h, bh, started_at, handle)) = self.pending_commit_task.take() {
            let res = handle
                .await
                .map_err(|e| anyhow::anyhow!("chained commit task panicked at height {h}: {e}"))?;
            match res {
                Ok(_) => {
                    let latency = started_at.elapsed().as_millis() as u64;
                    self.stats.commits.fetch_add(1, Ordering::Relaxed);
                    self.stats
                        .last_commit_latency_ms
                        .store(latency, Ordering::Relaxed);
                    if self
                        .pending_chain
                        .front()
                        .is_some_and(|p| p.height == h && p.block_hash == bh)
                    {
                        self.pending_chain.pop_front();
                    }
                    self.pending_precommit_votes.remove(&h);
                    self.pending_first_precommit_vote
                        .retain(|&(vh, _, _), _| vh > h);
                    self.pending_commit_votes.remove(&h);
                    self.pending_first_commit_vote.retain(|&(vh, _, _), _| vh > h);
                    self.sync_pipelined_ancestors();
                    self.highest_observed_finalized_height = self
                        .highest_observed_finalized_height
                        .max(self.node.latest_height());
                    // CONSENSUS-003: Persist per-height lock state advance and propagate errors cleanly!
                    if self.is_active_validator() {
                        let next_h = self.node.latest_height() + 1;
                        let prev_lock = self
                            .node
                            .load_bft_lock_state_for_height(next_h)
                            .ok()
                            .flatten()
                            .or_else(|| {
                                self.node
                                    .load_bft_lock_state()
                                    .ok()
                                    .flatten()
                                    .filter(|l| l.height == next_h)
                            });
                        let lock_to_save = if let Some(front) = self.pending_chain.front().filter(|p| p.height == next_h) {
                            let is_locked = front.precommit_qc.is_some() || front.voted_commit;
                            let mono_highest = prev_lock
                                .as_ref()
                                .map(|l| l.highest_round.max(front.round))
                                .unwrap_or(front.round);
                            let (locked_round, locked_block_hash) = if let Some(plr) =
                                prev_lock.as_ref().and_then(|l| l.locked_round)
                            {
                                if plr > front.round {
                                    (Some(plr), prev_lock.as_ref().and_then(|l| l.locked_block_hash))
                                } else if is_locked {
                                    (Some(front.round), Some(front.block_hash))
                                } else {
                                    (Some(plr), prev_lock.as_ref().and_then(|l| l.locked_block_hash))
                                }
                            } else if is_locked {
                                (Some(front.round), Some(front.block_hash))
                            } else {
                                (None, None)
                            };
                            let high_qc = front.precommit_qc.as_ref().unwrap_or(&front.prepare_qc);
                            BftLockState {
                                height: front.height,
                                highest_round: mono_highest,
                                locked_round,
                                locked_block_hash,
                                valid_round: Some(front.round),
                                valid_block_hash: Some(front.block_hash),
                                high_qc_json: serde_json::to_string(high_qc).ok(),
                                locked_block_json: serde_json::to_string(&front.staged.block).ok(),
                                last_tc_json: prev_lock.and_then(|l| l.last_tc_json),
                            }
                        } else {
                            prev_lock.unwrap_or(BftLockState {
                                height: next_h,
                                highest_round: 0,
                                locked_round: None,
                                locked_block_hash: None,
                                valid_round: None,
                                valid_block_hash: None,
                                high_qc_json: None,
                                locked_block_json: None,
                                last_tc_json: None,
                            })
                        };
                        self.node.save_bft_lock_state_for_height(&lock_to_save)?;
                        let _ = self.node.prune_bft_lock_states_below(next_h);
                    }
                }
                Err(e) => {
                    // `[H-02]` Clear poisoned `commit_qc` rather than infinitely respawning a failing task!
                    tracing::warn!(height = h, "chained commit_finalized_block failed: {e}");
                    if let Some(front) = self.pending_chain.front_mut().filter(|p| p.height == h) {
                        front.commit_qc = None;
                    }
                    self.pending_commit_votes.remove(&h);
                    return Err(e);
                }
            }
        }
        Ok(())
    }

    /// Spawns at most one background atomic SQLite `commit_finalized_block` for `pending_chain[0]`
    /// as soon as its verified `Commit` QC is ready and `height == node.latest_height() + 1`.
    fn maybe_spawn_front_commit(&mut self) {
        if self.pending_commit_task.is_some() {
            return;
        }
        let next_expected = self.node.latest_height() + 1;
        let ready = self
            .pending_chain
            .front()
            .is_some_and(|p| p.height == next_expected && p.commit_qc.is_some());
        if !ready {
            return;
        }
        let front = self.pending_chain.front().unwrap();
        let h = front.height;
        let bh = front.block_hash;
        let started_at = front.started_at;
        let staged = front.staged.clone();
        let qc = front.commit_qc.clone().unwrap();
        let node_c = self.node.clone();
        let handle = tokio::spawn(async move { node_c.commit_finalized_block(staged, qc).await });
        self.pending_commit_task = Some((h, bh, started_at, handle));
    }

    /// Emits `PreCommit` votes for 2-chain entries (`pending_chain.len() >= 2`) and, once
    /// `PreCommitQC` forms (`CONSENSUS-001`), durably records the `PreCommitQC`-backed lock
    /// and emits `Commit` votes (`Commit`-stage locks can NEVER be replaced by bare 1-phase `PrepareQC`!).
    fn emit_chained_commit_votes(&mut self, out: &mut Vec<BftOutboundMsg>) -> Result<()> {
        if !self.is_active_validator() || self.pending_chain.len() < 2 {
            return Ok(());
        }
        let next_commit_h = self.node.latest_height() + 1;
        let locked_end = self.pending_chain.len() - 1;
        let mut newly_signed_precommits: Vec<BftVote> = Vec::new();
        let mut newly_signed_commits: Vec<BftVote> = Vec::new();
        for idx in 0..locked_end {
            let (
                entry_h,
                entry_r,
                entry_bh,
                entry_proto,
                entry_ts,
                entry_roots,
                entry_manifest,
                entry_pcqc_opt,
                entry_blk,
                voted_precommit,
                voted_commit,
                has_commit_qc,
            ) = {
                let entry = &self.pending_chain[idx];
                (
                    entry.height,
                    entry.round,
                    entry.block_hash,
                    entry.staged.active_protocol_version,
                    entry.staged.block.header.timestamp_ms,
                    entry.staged.roots,
                    entry.staged.manifest_hash,
                    entry.precommit_qc.clone(),
                    entry.staged.block.clone(),
                    entry.voted_precommit,
                    entry.voted_commit,
                    entry.commit_qc.is_some(),
                )
            };
            if has_commit_qc || voted_commit {
                continue;
            }
            if entry_pcqc_opt.is_none() && !voted_precommit {
                self.node.record_bft_vote_durably(
                    entry_h,
                    entry_r,
                    BftVoteType::PreCommit,
                    entry_bh,
                )?;
                let pre_comm_c = self.pre_block_committee_for_pending(idx);
                let (vote_croot, vote_prof) =
                    self.vote_v3_binding_for_height(entry_h, entry_proto, &pre_comm_c);
                let pv = BftVote::sign_with_signer(
                    self.node.chain_id(),
                    self.node.genesis_hash(),
                    entry_proto,
                    vote_croot,
                    vote_prof,
                    entry_h,
                    entry_r,
                    BftVoteType::PreCommit,
                    entry_bh,
                    entry_ts,
                    entry_roots,
                    entry_manifest,
                    None,
                    self.node.validator_signer().as_ref(),
                )?;
                let entry = &mut self.pending_chain[idx];
                entry.voted_precommit = true;
                entry.local_precommit_vote = Some(pv.clone());
                out.push(BftOutboundMsg::Vote(pv.clone()));
                newly_signed_precommits.push(pv);
                continue;
            }
            let Some(entry_pcqc) = entry_pcqc_opt else {
                continue;
            };
            let prev_lock = self
                .node
                .load_bft_lock_state_for_height(entry_h)
                .ok()
                .flatten()
                .or_else(|| {
                    if entry_h == next_commit_h {
                        self.node
                            .load_bft_lock_state()
                            .ok()
                            .flatten()
                            .filter(|l| l.height == entry_h)
                    } else {
                        None
                    }
                });
            let mono_highest = prev_lock
                .as_ref()
                .map(|l| l.highest_round.max(entry_r))
                .unwrap_or(entry_r);
            let (locked_round, locked_block_hash) = if let Some(plr) =
                prev_lock.as_ref().and_then(|l| l.locked_round)
            {
                if plr > entry_r {
                    (Some(plr), prev_lock.as_ref().and_then(|l| l.locked_block_hash))
                } else {
                    (Some(entry_r), Some(entry_bh))
                }
            } else {
                (Some(entry_r), Some(entry_bh))
            };
            let durable_lock = BftLockState {
                height: entry_h,
                highest_round: mono_highest,
                locked_round,
                locked_block_hash,
                valid_round: Some(entry_r),
                valid_block_hash: Some(entry_bh),
                high_qc_json: serde_json::to_string(&entry_pcqc).ok(),
                locked_block_json: serde_json::to_string(&entry_blk).ok(),
                last_tc_json: prev_lock.and_then(|l| l.last_tc_json),
            };
            self.node.record_bft_commit_vote_with_lock(
                entry_h,
                entry_r,
                entry_bh,
                &durable_lock,
            )?;
            let pre_comm_c = self.pre_block_committee_for_pending(idx);
            let (vote_croot, vote_prof) =
                self.vote_v3_binding_for_height(entry_h, entry_proto, &pre_comm_c);
            let cv = BftVote::sign_with_signer(
                self.node.chain_id(),
                self.node.genesis_hash(),
                entry_proto,
                vote_croot,
                vote_prof,
                entry_h,
                entry_r,
                BftVoteType::Commit,
                entry_bh,
                entry_ts,
                entry_roots,
                entry_manifest,
                None,
                self.node.validator_signer().as_ref(),
            )?;
            let entry = &mut self.pending_chain[idx];
            entry.voted_commit = true;
            entry.local_commit_vote = Some(cv.clone());
            out.push(BftOutboundMsg::Vote(cv.clone()));
            newly_signed_commits.push(cv);
        }
        for pv in newly_signed_precommits {
            self.handle_pending_precommit_vote(pv, out, true)?;
        }
        for cv in newly_signed_commits {
            self.handle_pending_commit_vote(cv, out, true)?;
        }
        Ok(())
    }

    /// Processes a `PreCommit` vote targeting a 2-chain entry in `pending_chain` (`CONSENSUS-001`, `CONSENSUS-002`).
    fn handle_pending_precommit_vote(
        &mut self,
        vote: BftVote,
        out: &mut Vec<BftOutboundMsg>,
        self_signed: bool,
    ) -> Result<()> {
        if vote.vote_type != BftVoteType::PreCommit {
            return Ok(());
        }
        let Some(pos) = self.pending_chain.iter().position(|p| p.height == vote.height) else {
            return Ok(());
        };
        let committee = self.pre_block_committee_for_pending(pos);
        if !committee.contains(&vote.sig.validator) {
            return Ok(());
        }
        let (target_round, target_proto, target_ts, target_bh, target_roots, target_manifest, already_has_pcqc) = {
            let p = &self.pending_chain[pos];
            (
                p.round,
                p.staged.active_protocol_version,
                p.staged.block.header.timestamp_ms,
                p.block_hash,
                p.staged.roots,
                p.staged.manifest_hash,
                p.precommit_qc.is_some(),
            )
        };
        if vote.protocol_version != target_proto {
            return Ok(());
        }
        let (expected_v3_croot, expected_v3_prof) =
            self.vote_v3_binding_for_height(vote.height, target_proto, &committee);
        if vote.committee_root != expected_v3_croot || vote.profile != expected_v3_prof {
            return Ok(());
        }
        if !self_signed && !vote.verify(self.node.chain_id(), self.node.genesis_hash()) {
            return Ok(());
        }
        let signer_key = (vote.height, vote.round, vote.sig.validator);
        if let Some(prev) = self.pending_first_precommit_vote.get(&signer_key) {
            if prev.statement_key() != vote.statement_key() {
                let ev = EquivocationEvidence::DoubleVote {
                    vote_a: prev.clone(),
                    vote_b: vote.clone(),
                };
                if ev
                    .verify_for_protocol(
                        self.node.chain_id(),
                        self.node.genesis_hash(),
                        &committee,
                        target_proto,
                    )
                    .is_ok()
                {
                    self.record_evidence_in_pool(ev.clone());
                    out.push(BftOutboundMsg::Equivocation(ev));
                }
                return Ok(());
            }
        } else {
            self.pending_first_precommit_vote
                .insert(signer_key, vote.clone());
        }
        if already_has_pcqc
            || vote.round != target_round
            || vote.timestamp_ms != target_ts
            || vote.block_hash != target_bh
            || vote.roots != target_roots
            || vote.manifest_hash != target_manifest
        {
            return Ok(());
        }
        let vh = vote.height;
        let (signers, maybe_votes): (Vec<Address>, Vec<BftVote>) = {
            let bucket = self.pending_precommit_votes.entry(vh).or_default();
            bucket.insert(vote.sig.validator, vote);
            (
                bucket.keys().copied().collect(),
                bucket.values().cloned().collect(),
            )
        };
        if self.meets_quorum_for_height(vh, &committee, signers.iter()) {
            if let Ok(qc) = QuorumCertificate::from_votes(&maybe_votes) {
                if self.verify_qc_for_height_with_comm(&qc, &committee) {
                    if let Some(p) = self.pending_chain.get_mut(pos) {
                        p.precommit_qc = Some(qc.clone());
                    }
                    let should_broadcast = if committee.len() <= 4
                        || self.pending_chain.len() >= MAX_CHAINED_PIPELINE_DEPTH
                    {
                        true
                    } else {
                        let me = self.node.validator_address();
                        let leader = self.proposer_for_slot(qc.height, qc.round, &committee);
                        leader == Some(me)
                    };
                    if should_broadcast {
                        out.push(BftOutboundMsg::Qc(qc));
                    }
                    self.emit_chained_commit_votes(out)?;
                }
            }
        }
        Ok(())
    }

    /// Processes a `Commit` vote targeting a 2-chain-locked height in `pending_chain`.
    /// Enforces exact `(round, timestamp_ms, protocol_version, committee_root, profile)` matching,
    /// pre-block committee membership (`[H-02]`, `CONSENSUS-002`), weighted/unweighted quorum (`[C-05]`),
    /// and live double-vote detection (`[H-01]`).
    fn handle_pending_commit_vote(
        &mut self,
        vote: BftVote,
        out: &mut Vec<BftOutboundMsg>,
        self_signed: bool,
    ) -> Result<()> {
        if vote.vote_type != BftVoteType::Commit {
            return Ok(());
        }
        let Some(pos) = self.pending_chain.iter().position(|p| p.height == vote.height) else {
            return Ok(());
        };
        let committee = self.pre_block_committee_for_pending(pos);
        if !committee.contains(&vote.sig.validator) {
            return Ok(());
        }
        let (target_round, target_proto, target_ts, target_bh, target_roots, target_manifest, already_has_qc) = {
            let p = &self.pending_chain[pos];
            (
                p.round,
                p.staged.active_protocol_version,
                p.staged.block.header.timestamp_ms,
                p.block_hash,
                p.staged.roots,
                p.staged.manifest_hash,
                p.commit_qc.is_some(),
            )
        };
        if vote.protocol_version != target_proto {
            return Ok(());
        }
        // `CONSENSUS-002`: Validate `(vote.committee_root, vote.profile)` against expected binding
        // BEFORE inserting into `pending_first_commit_vote` or `pending_commit_votes`!
        let (expected_v3_croot, expected_v3_prof) =
            self.vote_v3_binding_for_height(vote.height, target_proto, &committee);
        if vote.committee_root != expected_v3_croot || vote.profile != expected_v3_prof {
            return Ok(());
        }
        if !self_signed && !vote.verify(self.node.chain_id(), self.node.genesis_hash()) {
            return Ok(());
        }
        // `[H-01]` Live double-Commit-vote equivocation detection for `pending_chain` heights!
        let signer_key = (vote.height, vote.round, vote.sig.validator);
        if let Some(prev) = self.pending_first_commit_vote.get(&signer_key) {
            if prev.statement_key() != vote.statement_key() {
                let ev = EquivocationEvidence::DoubleVote {
                    vote_a: prev.clone(),
                    vote_b: vote.clone(),
                };
                if ev
                    .verify_for_protocol(
                        self.node.chain_id(),
                        self.node.genesis_hash(),
                        &committee,
                        target_proto,
                    )
                    .is_ok()
                {
                    self.record_evidence_in_pool(ev.clone());
                    out.push(BftOutboundMsg::Equivocation(ev));
                }
                return Ok(());
            }
        } else {
            self.pending_first_commit_vote
                .insert(signer_key, vote.clone());
        }
        if already_has_qc
            || vote.round != target_round
            || vote.timestamp_ms != target_ts
            || vote.block_hash != target_bh
            || vote.roots != target_roots
            || vote.manifest_hash != target_manifest
        {
            return Ok(());
        }
        let vh = vote.height;
        let (signers, maybe_votes): (Vec<Address>, Vec<BftVote>) = {
            let bucket = self.pending_commit_votes.entry(vh).or_default();
            bucket.insert(vote.sig.validator, vote);
            (
                bucket.keys().copied().collect(),
                bucket.values().cloned().collect(),
            )
        };
        if self.meets_quorum_for_height(vh, &committee, signers.iter()) {
            let votes = maybe_votes;
            if let Ok(qc) = QuorumCertificate::from_votes(&votes) {
                if self.verify_qc_for_height_with_comm(&qc, &committee) {
                    if let Some(p) = self.pending_chain.get_mut(pos) {
                        p.commit_qc = Some(qc.clone());
                    }
                    let should_broadcast = if committee.len() <= 4
                        || self.pending_chain.len() >= MAX_CHAINED_PIPELINE_DEPTH
                    {
                        true
                    } else {
                        let me = self.node.validator_address();
                        let leader = deterministic_proposer(&committee, qc.height, qc.round);
                        let is_leader = leader == Some(me);
                        let is_backup = leader
                            .and_then(|l| committee.iter().position(|a| *a == l))
                            .map(|idx| committee[(idx + 1) % committee.len()] == me)
                            .unwrap_or(false);
                        is_leader || is_backup
                    };
                    if should_broadcast {
                        out.push(BftOutboundMsg::Qc(qc));
                    }
                    self.maybe_spawn_front_commit();
                }
            }
        }
        Ok(())
    }

    /// Advances the Chained HotStuff pipeline from `self.height` to `self.height + 1` immediately
    /// upon forming `Prepare` QC for `self.height` (1 RTT!), emitting `Commit` votes for any newly
    /// 2-chain-locked ancestor in the same step.
    fn advance_chained_height(
        &mut self,
        staged: StagedBlockProposal,
        prepare_qc: QuorumCertificate,
        out: &mut Vec<BftOutboundMsg>,
    ) -> Result<()> {
        let h = self.height;
        let bh = prepare_qc.block_hash;
        let r = prepare_qc.round;
        let started_at = self.height_started_at;
        // `[C-03]` Register uncommitted QC-certified block so validator-plane `GetBlock` can
        // serve it to lagging peers that missed `Proposal(h)`.
        self.node.register_pending_bft_block(h, staged.block.clone());
        // `[H-01]` Migrate any early `PreCommit(h)` / `Commit(h)` votes from `self.pool` BEFORE clearing!
        let mut early_precommit_votes: Vec<BftVote> = Vec::new();
        let mut early_commit_votes: Vec<BftVote> = Vec::new();
        for ((_vr, vt, _sk), map) in &self.pool.votes {
            if *vt == BftVoteType::PreCommit {
                for v in map.values() {
                    if v.height == h {
                        early_precommit_votes.push(v.clone());
                    }
                }
            } else if *vt == BftVoteType::Commit {
                for v in map.values() {
                    if v.height == h {
                        early_commit_votes.push(v.clone());
                    }
                }
            }
        }
        self.pending_chain.push_back(PendingChainedBlock {
            height: h,
            round: r,
            block_hash: bh,
            staged,
            prepare_qc,
            voted_precommit: false,
            local_precommit_vote: None,
            precommit_qc: None,
            voted_commit: false,
            local_commit_vote: None,
            commit_qc: None,
            started_at,
        });
        self.sync_pipelined_ancestors();
        self.height = h + 1;
        let now = Instant::now();
        self.height_started_at = now;
        self.round_started_at = now;
        self.last_timeout_rebroadcast_at = now;
        self.staged_proposals.clear();
        self.reproposal_staged_cache.clear();
        self.pending_locked_block = None;
        self.high_qc_for_height = None;
        self.pending_commit_qc = None;
        self.last_tc_for_height = None;
        self.pool = RoundVotePool::default();
        self.future_round_proposals.clear();
        // CONSENSUS-009: ALWAYS restore durable per-height lock, high QC, last TC, locked block,
        // and WAL vote flags when pipelining into `h + 1` so crash-recovery re-entering the
        // pipeline NEVER clears an existing durable lock or equivocates!
        self.restore_durable_state_for_current_height(false)?;
        let excluded: HashSet<Address> = self.effective_excluded().into_iter().collect();
        let cur_h = self.height;
        self.evidence_pool.retain(|offender, ev| {
            !excluded.contains(offender)
                && ev.height() <= cur_h
                && cur_h.saturating_sub(ev.height()) <= MAX_EVIDENCE_AGE_BLOCKS
        });
        self.future_proposals.retain(|&fh, _| fh >= cur_h && fh <= cur_h + 4);
        self.future_votes.retain(|&fh, _| fh >= cur_h && fh <= cur_h + 4);
        self.future_qcs.retain(|&fh, _| fh >= cur_h && fh <= cur_h + 4);
        self.future_tcs.retain(|&fh, _| fh >= cur_h && fh <= cur_h + 4);
        self.stats.current_height.store(self.height, Ordering::Relaxed);
        self.stats
            .current_round
            .store(self.round as u64, Ordering::Relaxed);

        // Immediately persist PreCommit/Commit steps for any 2-chain-locked ancestor!
        self.emit_chained_commit_votes(out)?;
        if let Some(early_pc_map) = self.pending_precommit_votes.remove(&h) {
            for (_, v) in early_pc_map {
                early_precommit_votes.push(v);
            }
        }
        for v in early_precommit_votes {
            self.handle_pending_precommit_vote(v, out, false)?;
        }
        // Replay any early Commit votes migrated from `self.pool` or `pending_commit_votes`
        if let Some(early_map) = self.pending_commit_votes.remove(&h) {
            for (_, v) in early_map {
                early_commit_votes.push(v);
            }
        }
        for v in early_commit_votes {
            self.handle_pending_commit_vote(v, out, false)?;
        }
        self.maybe_spawn_front_commit();
        Ok(())
    }

    /// Restores durable per-height lock, high QC, last TC, locked block, and WAL vote flags
    /// for `self.height` (`CONSENSUS-009`, `CONSENSUS-001`). Shared identically by
    /// `advance_chained_height` (with `persist_fresh_if_missing = false`) and `reset_for_next_height`
    /// (with `persist_fresh_if_missing = true`).
    fn restore_durable_state_for_current_height(
        &mut self,
        persist_fresh_if_missing: bool,
    ) -> Result<()> {
        let me = self.node.validator_address();
        let wal_votes = self
            .node
            .provider()
            .get_bft_votes(self.node.chain_id(), &me)
            .unwrap_or_default();
        let mut start_round = 0u32;
        let mut wal_commit_lock: Option<(u32, [u8; 32])> = None;
        for (&(vh, vr, ref kind), &bh) in &wal_votes {
            if vh == self.height {
                if vr > start_round {
                    start_round = vr;
                }
                if kind == "commit"
                    && bh != [0u8; 32]
                    && wal_commit_lock.map_or(true, |(lr, _)| vr >= lr)
                {
                    wal_commit_lock = Some((vr, bh));
                }
            }
        }
        self.round = start_round;
        self.proposed_in_round =
            wal_votes.contains_key(&(self.height, start_round, "proposal".to_string()));
        self.voted_prepare =
            wal_votes.contains_key(&(self.height, start_round, "prepare".to_string()));
        self.voted_precommit =
            wal_votes.contains_key(&(self.height, start_round, "precommit".to_string()));
        self.voted_commit =
            wal_votes.contains_key(&(self.height, start_round, "commit".to_string()));
        self.voted_timeout =
            wal_votes.contains_key(&(self.height, start_round, "timeout".to_string()));
        self.lock_state = BftLockState {
            height: self.height,
            highest_round: start_round,
            locked_round: wal_commit_lock.map(|(r, _)| r),
            locked_block_hash: wal_commit_lock.map(|(_, bh)| bh),
            valid_round: None,
            valid_block_hash: None,
            high_qc_json: None,
            locked_block_json: None,
            last_tc_json: None,
        };
        if self.is_active_validator() {
            let existing = self
                .node
                .load_bft_lock_state_for_height(self.height)
                .ok()
                .flatten()
                .or_else(|| {
                    self.node
                        .load_bft_lock_state()
                        .ok()
                        .flatten()
                        .filter(|l| l.height == self.height)
                });
            if let Some(mut ex) = existing {
                let comm = self.effective_committee();
                self.round = self.round.max(ex.highest_round);
                self.proposed_in_round =
                    wal_votes.contains_key(&(self.height, self.round, "proposal".to_string()));
                self.voted_prepare =
                    wal_votes.contains_key(&(self.height, self.round, "prepare".to_string()));
                self.voted_precommit =
                    wal_votes.contains_key(&(self.height, self.round, "precommit".to_string()));
                self.voted_commit =
                    wal_votes.contains_key(&(self.height, self.round, "commit".to_string()));
                self.voted_timeout =
                    wal_votes.contains_key(&(self.height, self.round, "timeout".to_string()));
                self.high_qc_for_height = ex
                    .high_qc_json
                    .as_deref()
                    .and_then(|j| serde_json::from_str::<QuorumCertificate>(j).ok())
                    .filter(|qc| {
                        qc.height == self.height
                            && matches!(qc.vote_type, BftVoteType::Prepare | BftVoteType::PreCommit)
                            && self.verify_qc_for_height_with_comm(qc, &comm)
                    });
                self.last_tc_for_height = ex
                    .last_tc_json
                    .as_deref()
                    .and_then(|j| serde_json::from_str::<TimeoutCertificate>(j).ok())
                    .filter(|tc| tc.height == self.height && self.verify_tc_for_height(tc, &comm));
                self.pending_locked_block = ex
                    .locked_block_json
                    .as_deref()
                    .and_then(|j| serde_json::from_str::<Block>(j).ok())
                    .filter(|b| {
                        let bh = b.header.block_hash();
                        b.header.height == self.height
                            && (ex.locked_block_hash == Some(bh) || ex.valid_block_hash == Some(bh))
                    });
                if let Some((w_r, w_bh)) = wal_commit_lock {
                    if ex.locked_round.map_or(true, |lr| w_r >= lr) {
                        ex.locked_round = Some(w_r);
                        ex.locked_block_hash = Some(w_bh);
                    }
                }
                ex.highest_round = ex.highest_round.max(self.round);
                self.lock_state = ex;
            } else if persist_fresh_if_missing {
                self.node.save_bft_lock_state_for_height(&self.lock_state)?;
            }
        }
        Ok(())
    }

    fn reset_for_next_height(&mut self) -> Result<()> {
        self.pending_chain.clear();
        self.pending_precommit_votes.clear();
        self.pending_first_precommit_vote.clear();
        self.pending_commit_votes.clear();
        self.pending_first_commit_vote.clear();
        self.sync_pipelined_ancestors();
        self.height = self.node.latest_height() + 1;
        let now = Instant::now();
        self.height_started_at = now;
        self.round_started_at = now;
        self.last_timeout_rebroadcast_at = now;
        self.staged_proposals.clear();
        self.reproposal_staged_cache.clear();
        self.pending_locked_block = None;
        self.high_qc_for_height = None;
        self.pending_commit_qc = None;
        self.last_tc_for_height = None;
        self.pool = RoundVotePool::default();
        self.future_round_proposals.clear();
        self.restore_durable_state_for_current_height(true)?;
        if self.is_active_validator() {
            let _ = self.node.prune_bft_lock_states_below(self.height);
        }
        // Prune evidence for already-excluded offenders or expired evidence heights (both RAM & SQLite!)
        let excluded: HashSet<Address> = self.node.excluded_validators().into_iter().collect();
        let cur_h = self.height;
        self.evidence_pool.retain(|offender, ev| {
            let keep = !excluded.contains(offender)
                && ev.height() <= cur_h
                && cur_h.saturating_sub(ev.height()) <= MAX_EVIDENCE_AGE_BLOCKS;
            if !keep {
                let _ = self.node.remove_pending_evidence(&ev.evidence_id());
            }
            keep
        });
        let _ = self
            .node
            .prune_pending_evidence_below(cur_h.saturating_sub(MAX_EVIDENCE_AGE_BLOCKS));
        // Prune stale future buffers
        self.future_proposals.retain(|&h, _| h >= cur_h && h <= cur_h + 4);
        self.future_votes.retain(|&h, _| h >= cur_h && h <= cur_h + 4);
        self.future_qcs.retain(|&h, _| h >= cur_h && h <= cur_h + 4);
        self.future_tcs.retain(|&h, _| h >= cur_h && h <= cur_h + 4);

        self.stats.current_height.store(self.height, Ordering::Relaxed);
        self.stats
            .current_round
            .store(self.round as u64, Ordering::Relaxed);
        self.highest_observed_finalized_height = self
            .highest_observed_finalized_height
            .max(self.node.latest_height());
        self.last_need_block_at = None;
        Ok(())
    }

    fn cache_staged_for_reproposal(&mut self, bh: [u8; 32], staged: &StagedBlockProposal) {
        if self.reproposal_staged_cache.len() >= 32
            && !self.reproposal_staged_cache.contains_key(&bh)
        {
            let keep_high = self.high_qc_for_height.as_ref().map(|q| q.block_hash);
            let keep_locked = self.lock_state.locked_block_hash;
            if let Some(evict_k) = self
                .reproposal_staged_cache
                .iter()
                .filter(|(k, _)| Some(**k) != keep_high && Some(**k) != keep_locked)
                .min_by_key(|(_, v)| v.block.header.round)
                .map(|(k, _)| *k)
            {
                self.reproposal_staged_cache.remove(&evict_k);
            }
        }
        self.reproposal_staged_cache.insert(bh, staged.clone());
    }

    fn advance_round(&mut self, new_round: u32, tc: Option<TimeoutCertificate>) -> Result<()> {
        if new_round <= self.round {
            return Ok(());
        }
        // CONSENSUS-009: Persist durable lock state BEFORE mutating `self.round`, `self.lock_state`,
        // or `self.voted_*` so a failed persistence write NEVER leaves in-memory state diverged!
        let mut next_lock = self.lock_state.clone();
        if let Some(ref tc_val) = tc {
            next_lock.last_tc_json = serde_json::to_string(tc_val).ok();
        }
        let need_persist = new_round > next_lock.highest_round;
        if need_persist {
            next_lock.highest_round = new_round;
            if self.is_active_validator() {
                self.node.save_bft_lock_state_for_height(&next_lock)?;
            }
        }
        let old_round = self.round;
        self.round = new_round;
        self.lock_state = next_lock;
        if tc.is_some() {
            self.last_tc_for_height = tc;
        }
        let now = Instant::now();
        self.round_started_at = now;
        self.last_timeout_rebroadcast_at = now;
        let me = self.node.validator_address();
        let wal_votes = self
            .node
            .provider()
            .get_bft_votes(self.node.chain_id(), &me)
            .unwrap_or_default();
        self.proposed_in_round =
            wal_votes.contains_key(&(self.height, new_round, "proposal".to_string()));
        self.voted_prepare =
            wal_votes.contains_key(&(self.height, new_round, "prepare".to_string()));
        self.voted_precommit =
            wal_votes.contains_key(&(self.height, new_round, "precommit".to_string()));
        self.voted_commit =
            wal_votes.contains_key(&(self.height, new_round, "commit".to_string()));
        self.voted_timeout =
            wal_votes.contains_key(&(self.height, new_round, "timeout".to_string()));
        self.future_round_proposals.retain(|&r, _| r >= new_round && r <= new_round.saturating_add(MAX_BFT_ROUND_AHEAD));
        // CONSENSUS-001: Purge stale unlocked prior-round proposals so a withheld prior-round
        // PrepareQC can never advance a node that already moved to `new_round`.
        let keep_high_bh = self.high_qc_for_height.as_ref().map(|q| q.block_hash);
        let keep_locked_bh = self.lock_state.locked_block_hash;
        let keep_valid_bh = self.lock_state.valid_block_hash;
        self.staged_proposals.retain(|bh, staged| {
            staged.block.header.round >= new_round
                || keep_high_bh == Some(*bh)
                || keep_locked_bh == Some(*bh)
                || keep_valid_bh == Some(*bh)
        });
        self.stats.current_round.store(new_round as u64, Ordering::Relaxed);
        self.stats.view_changes.fetch_add(1, Ordering::Relaxed);
        tracing::info!(
            height = self.height,
            from_round = old_round,
            to_round = new_round,
            has_tc = self.last_tc_for_height.is_some(),
            "BFT view-change advanced round"
        );
        Ok(())
    }

    /// Periodic driver tick: handles locked-block re-staging, `N = 1` fast-path, leader proposal emission,
    /// round timeouts, and periodic Timeout/TC re-broadcasts (`[A-C06]`, `[A-C07]`, `[A-H02]`).
    pub async fn tick(&mut self) -> Result<Vec<BftOutboundMsg>> {
        let mut out = Vec::new();
        self.poll_pending_commit().await?;
        // Catch up internal height if node advanced past our entire pipeline via external sync
        if self.node.latest_height() + 1 > self.height {
            self.await_pending_commit().await?;
            self.reset_for_next_height()?;
            self.drain_future_for_current_height(&mut out).await?;
        }
        // Re-stage persisted locked/valid block after crash-restart (`[A-C07]`)
        if let Some(blk) = self.pending_locked_block.take() {
            if blk.header.height == self.height {
                let bh = blk.header.block_hash();
                if !self.staged_proposals.contains_key(&bh) {
                    match self
                        .node
                        .validate_block_proposal(&blk, self.config.max_clock_drift_ms)
                        .await
                    {
                        Ok(staged) => {
                            self.cache_staged_for_reproposal(bh, &staged);
                            self.staged_proposals.insert(bh, staged);
                        }
                        Err(e) => {
                            tracing::warn!(
                                height = self.height,
                                block_hash = %hex::encode(bh),
                                "Failed to re-stage persisted locked/valid block after restart: {e}"
                            );
                        }
                    }
                }
            }
        }
        // On first tick after restart with persisted round > 0 state, immediately announce our
        // verified TC / high QC so peers at lower rounds can converge without waiting a full timeout.
        if !self.startup_state_announced {
            self.startup_state_announced = true;
            if let Some(ref tc) = self.last_tc_for_height {
                out.push(BftOutboundMsg::TimeoutCert(tc.clone()));
            }
            if let Some(ref qc) = self.high_qc_for_height {
                out.push(BftOutboundMsg::Qc(qc.clone()));
            }
        }
        // Continuous catch-up: if authenticated validator peers are ahead, keep pulling missing blocks!
        let missing_high_qc_body = self.is_chained_hotstuff_active()
            && self
                .high_qc_for_height
                .as_ref()
                .is_some_and(|q| {
                    q.height == self.height && !self.staged_proposals.contains_key(&q.block_hash)
                });
        if (self.node.latest_height() < self.highest_observed_finalized_height
            || missing_high_qc_body)
            && self
                .last_need_block_at
                .is_none_or(|t| t.elapsed() >= Duration::from_millis(500))
        {
            self.last_need_block_at = Some(Instant::now());
            if self.node.latest_height() < self.highest_observed_finalized_height {
                out.push(BftOutboundMsg::NeedBlock {
                    height: self.node.latest_height() + 1,
                });
            }
            if missing_high_qc_body || self.height > self.node.latest_height() + 1 {
                out.push(BftOutboundMsg::NeedBlock {
                    height: self.height,
                });
            }
        }
        // Replay any buffered proposals for our current round (`[A-H02]`)
        if let Some(buffered) = self.future_round_proposals.remove(&self.round) {
            for env in buffered {
                let _ = self.handle_proposal_inner(env, &mut out).await;
            }
            if self.try_finalize_from_pool_inner(&mut out).await? {
                self.drain_future_for_current_height(&mut out).await?;
            }
        }
        // If we already witnessed a verified Commit QC for `self.height` without the block body, request it!
        if self.pending_commit_qc.is_some() {
            if self.try_finalize_from_pool_inner(&mut out).await? {
                self.drain_future_for_current_height(&mut out).await?;
                return Ok(out);
            }
            out.push(BftOutboundMsg::NeedBlock { height: self.height });
        }

        if !self.is_active_validator() {
            return Ok(out);
        }
        let committee = self.effective_committee();
        let chained = self.is_chained_hotstuff_active();

        // Backpressure cap in Chained HotStuff: never exceed `MAX_CHAINED_PIPELINE_DEPTH` uncommitted blocks!
        if chained && self.pending_chain.len() >= MAX_CHAINED_PIPELINE_DEPTH {
            if self.pending_commit_task.is_some() {
                self.await_pending_commit().await?;
                self.maybe_spawn_front_commit();
            }
        }

        // Compute whether user/consensus work or an idle heartbeat is due for `(self.height, self.round)`.
        // In Chained HotStuff (V14), committing a non-empty block at the tail of `pending_chain`
        // requires one confirming child block (`needs_chained_confirm_block`); once its child enters
        // `pending_chain` (leaving an empty tail block), the chain goes cleanly idle until either new
        // user transactions arrive or `empty_block_interval` elapses.
        let needs_chained_confirm_block = self.pending_chain.back().is_some_and(|p| {
            p.commit_qc.is_none()
                && (!p.staged.block.txs.is_empty()
                    || !p.staged.block.equivocation_evidence.is_empty()
                    || !p.staged.batch.deferred_updates.is_empty()
                    || p.height == 1)
        });
        let has_uncommitted_work = self.pending_chain.iter().any(|p| {
            p.commit_qc.is_none()
                && (!p.staged.block.txs.is_empty()
                    || !p.staged.block.equivocation_evidence.is_empty()
                    || !p.staged.batch.deferred_updates.is_empty()
                    || p.height == 1)
        });
        let ancestor_layers: Vec<(Arc<fort_state::StateWriteBatch>, fort_state::StateRoots)> = self
            .pending_chain
            .iter()
            .map(|p| (p.staged.batch.clone(), p.staged.roots))
            .collect();
        let now_ms_val = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let has_due_deferred = self
            .node
            .has_due_deferred_at(self.height, now_ms_val, &ancestor_layers);
        let has_propose_work = self.node.mempool_len() > 0
            || self.node.sealed_batch_queue_len() > 0
            || !self.evidence_pool.is_empty()
            || has_due_deferred
            || needs_chained_confirm_block
            || self.high_qc_for_height.is_some()
            || self.lock_state.locked_block_hash.is_some()
            || self.round > 0
            || self.height == 1;
        let has_timeout_work = has_propose_work
            || has_uncommitted_work
            || self.proposed_in_round
            || self.voted_prepare
            || self.voted_precommit
            || self.voted_commit
            || self.voted_timeout
            || !self.pool.timeouts.is_empty();
        let heartbeat_due = if self.config.produce_empty_blocks {
            match self.config.empty_block_interval {
                None => true,
                Some(interval) => self.height_started_at.elapsed() >= interval,
            }
        } else {
            false
        };

        // Check if we are the deterministic proposer for `(self.height, self.round)` (`CONSENSUS-001`)
        let expected_proposer = self.proposer_for_slot(self.height, self.round, &committee);
        let i_am_leader = expected_proposer == Some(self.node.validator_address());

        if i_am_leader
            && !self.proposed_in_round
            && (!chained || self.pending_chain.len() < MAX_CHAINED_PIPELINE_DEPTH)
        {
            let effective_slot = if self.node.mempool_len() > 0
                || self.node.sealed_batch_queue_len() > 0
                || has_due_deferred
                || needs_chained_confirm_block
            {
                self.config.slot_interval.min(Duration::from_millis(20))
            } else {
                self.config.slot_interval
            };
            let slot_elapsed = self.height_started_at.elapsed() >= effective_slot
                || self.height == 1
                || self.round > 0;
            let should_propose = has_propose_work || heartbeat_due;

            if slot_elapsed && should_propose {
                // N = 1 zero-hop fast-path (`1`-of-`1` QC from Block 1!)
                if committee.len() == 1 {
                    let parent_qc_hash = self.node.expected_parent_qc_hash(self.height);
                    let evidence: Vec<EquivocationEvidence> = self
                        .evidence_pool
                        .values()
                        .take(MAX_EVIDENCE_PER_BLOCK)
                        .cloned()
                        .collect();
                    let now_ms = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_millis() as u64;
                    let staged = self
                        .node
                        .build_block_proposal(self.round, now_ms, parent_qc_hash, evidence)
                        .await?;
                    let bh = staged.block.header.block_hash();
                    let proto = staged.active_protocol_version;
                    let ts = staged.block.header.timestamp_ms;
                    let roots = staged.roots;
                    let manifest = staged.manifest_hash;
                    self.node
                        .record_bft_proposal_durably(self.height, self.round, bh)?;
                    self.node.record_bft_vote_durably(
                        self.height,
                        self.round,
                        BftVoteType::Prepare,
                        bh,
                    )?;
                    self.node.record_bft_vote_durably(
                        self.height,
                        self.round,
                        BftVoteType::PreCommit,
                        bh,
                    )?;
                    self.node.record_bft_vote_durably(
                        self.height,
                        self.round,
                        BftVoteType::Commit,
                        bh,
                    )?;
                    let (vote_croot, vote_prof) =
                        self.vote_v3_binding_for_height(self.height, proto, &committee);
                    let commit_vote = BftVote::sign_with_signer(
                        self.node.chain_id(),
                        self.node.genesis_hash(),
                        proto,
                        vote_croot,
                        vote_prof,
                        self.height,
                        self.round,
                        BftVoteType::Commit,
                        bh,
                        ts,
                        roots,
                        manifest,
                        None,
                        self.node.validator_signer().as_ref(),
                    )?;
                    let qc = QuorumCertificate::from_votes(&[commit_vote])?;
                    self.node.commit_finalized_block(staged, qc.clone()).await?;
                    let latency = self.height_started_at.elapsed().as_millis() as u64;
                    self.stats.proposals_built.fetch_add(1, Ordering::Relaxed);
                    self.stats.commits.fetch_add(1, Ordering::Relaxed);
                    self.stats
                        .last_commit_latency_ms
                        .store(latency, Ordering::Relaxed);
                    out.push(BftOutboundMsg::Qc(qc));
                    self.reset_for_next_height()?;
                    return Ok(out);
                }

                // [A-C07] Multi-validator proposal: if we hold a locked/valid block or high QC for
                // this height, re-propose that exact block; NEVER build a conflicting fresh proposal
                // when locked if the locked block body is temporarily missing!
                let target_reproposal_hash = self
                    .high_qc_for_height
                    .as_ref()
                    .map(|q| q.block_hash)
                    .or(self.lock_state.locked_block_hash);
                let proposal_opt = if let Some(target_bh) = target_reproposal_hash {
                    if let Some(staged) = self
                        .staged_proposals
                        .get(&target_bh)
                        .or_else(|| self.reproposal_staged_cache.get(&target_bh))
                        .cloned()
                    {
                        self.staged_proposals.insert(target_bh, staged.clone());
                        let matching_qc = self
                            .high_qc_for_height
                            .clone()
                            .filter(|q| q.block_hash == target_bh);
                    let env = BftProposalEnvelope::sign_with_signer(
                        self.height,
                        self.round,
                        staged.block.clone(),
                        matching_qc,
                        self.last_tc_for_height.clone(),
                        self.node.genesis_hash(),
                        self.node.validator_signer().as_ref(),
                    )?;
                        Some((env, Some(staged)))
                    } else {
                        // `[BFT-01]` Request missing locked block body WITHOUT early return so
                        // the leader still hits the round-timeout check below instead of deadlocking!
                        if self
                            .last_need_block_at
                            .is_none_or(|t| t.elapsed() >= Duration::from_secs(2))
                        {
                            self.last_need_block_at = Some(Instant::now());
                            tracing::warn!(
                                height = self.height,
                                round = self.round,
                                target_bh = %hex::encode(target_bh),
                                "BFT leader missing locked/high-QC block body for re-proposal"
                            );
                        }
                        out.push(BftOutboundMsg::NeedBlock { height: self.height });
                        None
                    }
                } else {
                    Some(self.build_fresh_proposal().await?)
                };

                if let Some((proposal_env, staged_opt)) = proposal_opt {
                    // [A-C06] & `CONSENSUS-001`: If re-proposing a competing candidate justified
                    // by a strictly higher-round `PrepareQC`/`PreCommitQC`, durably persist
                    // `valid_round`/`valid_block_hash`/`high_qc_json` BEFORE `record_bft_proposal_durably`
                    // so the storage-layer lock backstop verifies the justifying QC!
                    let bh = proposal_env.block.header.block_hash();
                    if let (Some(lr), Some(locked_bh)) =
                        (self.lock_state.locked_round, self.lock_state.locked_block_hash)
                    {
                        if locked_bh != bh {
                            if let Some(ref jqc) = proposal_env.justify_qc {
                                if jqc.round > lr && jqc.block_hash == bh {
                                    self.lock_state.highest_round =
                                        self.lock_state.highest_round.max(self.round).max(jqc.round);
                                    if self.lock_state.valid_round.is_none_or(|vr| jqc.round >= vr) {
                                        self.lock_state.valid_round = Some(jqc.round);
                                        self.lock_state.valid_block_hash = Some(jqc.block_hash);
                                        self.lock_state.high_qc_json =
                                            serde_json::to_string(jqc).ok();
                                        self.lock_state.locked_block_json =
                                            serde_json::to_string(&proposal_env.block).ok();
                                    }
                                    self.node.save_bft_lock_state_for_height(&self.lock_state)?;
                                }
                            }
                        }
                    }
                    self.node
                        .record_bft_proposal_durably(self.height, self.round, bh)?;
                    self.proposed_in_round = true;
                    self.stats.proposals_built.fetch_add(1, Ordering::Relaxed);
                    if let Some(staged) = staged_opt {
                        self.cache_staged_for_reproposal(bh, &staged);
                        self.staged_proposals.insert(bh, staged);
                    }
                    out.push(BftOutboundMsg::Proposal(proposal_env.clone()));
                    // Immediately process our own proposal to emit our Prepare vote!
                    self.handle_proposal(proposal_env, &mut out).await?;
                    return Ok(out);
                }
            }
        }

        // Check exponential round timeout & periodic Timeout/TC/QC re-broadcast for partition recovery (`[A-H02]`).
        // When idle (awaiting user work or the next `empty_block_interval` heartbeat), hold the round
        // timeout clock fresh so idle clusters produce zero spurious view-changes while still granting
        // the leader a full `current_round_timeout()` once work or a heartbeat becomes due.
        let timeout_armed = has_timeout_work || heartbeat_due;
        if !timeout_armed {
            self.round_started_at = Instant::now();
        } else if committee.len() > 1 {
            let timeout = self.current_round_timeout();
            if !self.voted_timeout && self.round_started_at.elapsed() >= timeout {
                self.emit_timeout_vote(&mut out)?;
                if let Some(ref tc) = self.last_tc_for_height {
                    out.push(BftOutboundMsg::TimeoutCert(tc.clone()));
                }
                if let Some(ref qc) = self.high_qc_for_height {
                    out.push(BftOutboundMsg::Qc(qc.clone()));
                }
                for p in &self.pending_chain {
                    out.push(BftOutboundMsg::Qc(p.prepare_qc.clone()));
                    if let Some(ref pcqc) = p.precommit_qc {
                        out.push(BftOutboundMsg::Qc(pcqc.clone()));
                    } else if let Some(ref pv) = p.local_precommit_vote {
                        out.push(BftOutboundMsg::Vote(pv.clone()));
                    }
                    if let Some(ref cqc) = p.commit_qc {
                        out.push(BftOutboundMsg::Qc(cqc.clone()));
                    } else if let Some(ref cv) = p.local_commit_vote {
                        out.push(BftOutboundMsg::Vote(cv.clone()));
                    }
                }
            } else if self.voted_timeout && self.last_timeout_rebroadcast_at.elapsed() >= timeout {
                self.emit_timeout_vote(&mut out)?;
                if let Some(ref tc) = self.last_tc_for_height {
                    out.push(BftOutboundMsg::TimeoutCert(tc.clone()));
                }
                if let Some(ref qc) = self.high_qc_for_height {
                    out.push(BftOutboundMsg::Qc(qc.clone()));
                }
                for p in &self.pending_chain {
                    out.push(BftOutboundMsg::Qc(p.prepare_qc.clone()));
                    if let Some(ref pcqc) = p.precommit_qc {
                        out.push(BftOutboundMsg::Qc(pcqc.clone()));
                    } else if let Some(ref pv) = p.local_precommit_vote {
                        out.push(BftOutboundMsg::Vote(pv.clone()));
                    }
                    if let Some(ref cqc) = p.commit_qc {
                        out.push(BftOutboundMsg::Qc(cqc.clone()));
                    } else if let Some(ref cv) = p.local_commit_vote {
                        out.push(BftOutboundMsg::Vote(cv.clone()));
                    }
                }
            }
        }

        Ok(out)
    }

    async fn build_fresh_proposal(&self) -> Result<(BftProposalEnvelope, Option<StagedBlockProposal>)> {
        let ancestors = self.ancestor_proposals();
        let parent_qc_hash = self.expected_chained_parent_qc_hash();
        let evidence: Vec<EquivocationEvidence> = self
            .evidence_pool
            .values()
            .take(MAX_EVIDENCE_PER_BLOCK)
            .cloned()
            .collect();
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let staged = self
            .node
            .build_block_proposal_with_ancestors(
                self.round,
                now_ms,
                parent_qc_hash,
                evidence,
                &ancestors,
            )
            .await?;
        // In Chained HotStuff mode, attach the parent block's verified `Prepare` QC so any
        // peer still at `height - 1` can immediately advance and validate this proposal.
        // In non-chained mode (`pending_chain` empty), fresh proposals pass `justify_qc = None` (`[A-C07]`).
        let justify_qc = self.pending_chain.back().map(|p| p.prepare_qc.clone());
        let env = BftProposalEnvelope::sign_with_signer(
            self.height,
            self.round,
            staged.block.clone(),
            justify_qc,
            self.last_tc_for_height.clone(),
            self.node.genesis_hash(),
            self.node.validator_signer().as_ref(),
        )?;
        Ok((env, Some(staged)))
    }

    fn emit_timeout_vote(&mut self, out: &mut Vec<BftOutboundMsg>) -> Result<()> {
        let ancestors = self.ancestor_proposals();
        let proto = self
            .node
            .active_protocol_params_with_ancestors(self.height, &ancestors)
            .protocol_version;
        let high_qc_round = self.high_qc_for_height.as_ref().map(|q| q.round);
        self.node.record_bft_vote_durably(
            self.height,
            self.round,
            BftVoteType::Timeout,
            [0u8; 32],
        )?;
        let comm = self.effective_committee();
        let (vote_croot, vote_prof) = self.vote_v3_binding_for_height(self.height, proto, &comm);
        let tv = BftVote::sign_with_signer(
            self.node.chain_id(),
            self.node.genesis_hash(),
            proto,
            vote_croot,
            vote_prof,
            self.height,
            self.round,
            BftVoteType::Timeout,
            [0u8; 32],
            0,
            StateRoots::default(),
            [0u8; 32],
            high_qc_round,
            self.node.validator_signer().as_ref(),
        )?;
        let was_voted = self.voted_timeout;
        self.voted_timeout = true;
        self.last_timeout_rebroadcast_at = Instant::now();
        if !was_voted {
            tracing::info!(
                height = self.height,
                round = self.round,
                proposed_in_round = self.proposed_in_round,
                voted_prepare = self.voted_prepare,
                voted_precommit = self.voted_precommit,
                voted_commit = self.voted_commit,
                locked_round = ?self.lock_state.locked_round,
                has_high_qc = self.high_qc_for_height.is_some(),
                has_last_tc = self.last_tc_for_height.is_some(),
                "BFT round timed out; emitted TimeoutVote"
            );
        }
        out.push(BftOutboundMsg::Vote(tv.clone()));
        self.handle_vote_inner(tv, true, out)?;
        Ok(())
    }

    fn is_trusted_or_active(&self, addr: &Address) -> bool {
        // `CONSENSUS-001`: Always accept both active elected weighted-committee seats AND
        // bootstrap `trusted_validators` (never dropping non-bootstrap elected seats!).
        self.effective_committee().contains(addr) || self.node.trusted_validators().contains(addr)
    }

    /// Processes a single inbound BFT message and returns all resulting outbound messages.
    pub async fn on_message(&mut self, msg: BftInboundMsg) -> Result<Vec<BftOutboundMsg>> {
        let mut out = Vec::new();
        self.poll_pending_commit().await?;
        if self.node.latest_height() + 1 > self.height {
            self.await_pending_commit().await?;
            self.reset_for_next_height()?;
        }
        let prev_height = self.height;
        match msg {
            BftInboundMsg::Proposal(env) => {
                if env.height < self.height {
                    return Ok(out);
                }
                // Chained HotStuff fast-advance: if `Proposal(H+1)` arrives carrying a valid
                // `Prepare` QC for `(H, self.round)` compatible with any lock (including unlocking
                // on a strictly higher-round verified `PrepareQC`, `CONSENSUS-001`), adopt `QC(H)`!
                if self.is_chained_hotstuff_active() && env.height == self.height + 1 {
                    if let Some(ref pqc) = env.justify_qc {
                        let lock_compatible = match (
                            self.lock_state.locked_round,
                            self.lock_state.locked_block_hash,
                        ) {
                            (_, None) => true,
                            (_, Some(lbh)) if lbh == pqc.block_hash => true,
                            (Some(lr), Some(_)) => pqc.round > lr,
                            (None, Some(_)) => false,
                        };
                        if pqc.height == self.height
                            && pqc.vote_type == BftVoteType::Prepare
                            && pqc.round == self.round
                            && lock_compatible
                        {
                            let comm = self.effective_committee();
                            if self.verify_qc_for_height_with_comm(pqc, &comm) {
                                if let Some(staged_h) = self.staged_proposals.get(&pqc.block_hash).cloned() {
                                    if self.is_active_validator()
                                        && self
                                            .lock_state
                                            .locked_block_hash
                                            .is_some_and(|lbh| lbh != pqc.block_hash)
                                    {
                                        self.lock_state.highest_round =
                                            self.lock_state.highest_round.max(pqc.round);
                                        if self
                                            .lock_state
                                            .valid_round
                                            .is_none_or(|vr| pqc.round >= vr)
                                        {
                                            self.lock_state.valid_round = Some(pqc.round);
                                            self.lock_state.valid_block_hash = Some(pqc.block_hash);
                                            self.lock_state.high_qc_json =
                                                serde_json::to_string(pqc).ok();
                                            self.lock_state.locked_block_json =
                                                serde_json::to_string(&staged_h.block).ok();
                                        }
                                        self.node
                                            .save_bft_lock_state_for_height(&self.lock_state)?;
                                    }
                                    self.advance_chained_height(staged_h, pqc.clone(), &mut out)?;
                                } else {
                                    // Record verified PrepareQC for `self.height` and fetch its uncommitted block body.
                                    let _ = self.process_verified_qc_sync(pqc.clone(), &mut out);
                                }
                            }
                        }
                    }
                }
                if env.height > self.height {
                    // [A-M01] Verify sender signature & roster membership BEFORE buffering or emitting NeedBlock!
                    if !self.is_trusted_or_active(&env.sender) || !env.verify_sender() {
                        return Ok(out);
                    }
                    self.highest_observed_finalized_height = self
                        .highest_observed_finalized_height
                        .max(env.height.saturating_sub(if self.is_chained_hotstuff_active() { 2 } else { 1 }));
                    if env.height <= self.height + 4 {
                        let q = self.future_proposals.entry(env.height).or_default();
                        if q.len() < 8 {
                            q.push(env);
                        }
                    }
                    self.last_need_block_at = Some(Instant::now());
                    out.push(BftOutboundMsg::NeedBlock {
                        height: self.node.latest_height() + 1,
                    });
                    if self.height > self.node.latest_height() + 1 {
                        out.push(BftOutboundMsg::NeedBlock {
                            height: self.height,
                        });
                    }
                    return Ok(out);
                }
                self.handle_proposal_inner(env, &mut out).await?;
                self.drain_future_for_current_height(&mut out).await?;
            }
            BftInboundMsg::Vote(vote) => {
                if vote.height < self.height {
                    if vote.height > self.node.latest_height() {
                        match vote.vote_type {
                            BftVoteType::PreCommit => {
                                self.handle_pending_precommit_vote(vote, &mut out, false)?;
                            }
                            BftVoteType::Commit => {
                                self.handle_pending_commit_vote(vote, &mut out, false)?;
                            }
                            _ => {}
                        }
                    }
                    return Ok(out);
                }
                if vote.height > self.height {
                    if !self.is_trusted_or_active(&vote.sig.validator)
                        || !vote.verify(self.node.chain_id(), self.node.genesis_hash())
                    {
                        return Ok(out);
                    }
                    self.highest_observed_finalized_height = self
                        .highest_observed_finalized_height
                        .max(vote.height.saturating_sub(if self.is_chained_hotstuff_active() { 2 } else { 1 }));
                    if vote.height <= self.height + 4 {
                        let q = self.future_votes.entry(vote.height).or_default();
                        if q.len() < 128 {
                            q.push(vote);
                        }
                    }
                    self.last_need_block_at = Some(Instant::now());
                    out.push(BftOutboundMsg::NeedBlock {
                        height: self.node.latest_height() + 1,
                    });
                    if self.height > self.node.latest_height() + 1 {
                        out.push(BftOutboundMsg::NeedBlock {
                            height: self.height,
                        });
                    }
                    return Ok(out);
                }
                let prev_round = self.round;
                self.handle_vote(vote, &mut out)?;
                if self.height > prev_height {
                    self.drain_future_for_current_height(&mut out).await?;
                } else {
                    if self.round > prev_round {
                        if let Some(buffered) = self.future_round_proposals.remove(&self.round) {
                            for env in buffered {
                                let _ = self.handle_proposal_inner(env, &mut out).await;
                            }
                        }
                    }
                    if self.try_finalize_from_pool_inner(&mut out).await? {
                        self.drain_future_for_current_height(&mut out).await?;
                    }
                }
            }
            BftInboundMsg::Qc(qc) => {
                if qc.height < self.height {
                    if qc.vote_type == BftVoteType::Prepare && qc.height > self.node.latest_height() {
                        // `[C-03]` Trigger A: if a verified higher-round PrepareQC arrives for an
                        // UNLOCKED entry in `pending_chain`, switch our speculative branch to it!
                        if let Some(pos) = self
                            .pending_chain
                            .iter()
                            .position(|p| p.height == qc.height)
                        {
                            let (
                                entry_round,
                                entry_bh,
                                entry_roots,
                                entry_manifest,
                                entry_unlocked,
                                entry_has_commit_qc,
                            ) = {
                                let e = &self.pending_chain[pos];
                                (
                                    e.round,
                                    e.block_hash,
                                    e.staged.roots,
                                    e.staged.manifest_hash,
                                    !e.voted_precommit
                                        && e.precommit_qc.is_none()
                                        && !e.voted_commit
                                        && e.commit_qc.is_none(),
                                    e.commit_qc.is_some(),
                                )
                            };
                            if entry_unlocked
                                && qc.round > entry_round
                                && qc.block_hash != entry_bh
                            {
                                let comm = self.pre_block_committee_for_pending(pos);
                                if self.verify_qc_for_height_with_comm(&qc, &comm) {
                                    // CONSENSUS-004: Clean Trigger A branch switch — reset lock_state,
                                    // reload WAL flags for `(qc.height, qc.round)`, and prune stale
                                    // pending_precommit_votes / pending_commit_votes at `>= qc.height`!
                                    self.pending_chain.truncate(pos);
                                    self.pending_precommit_votes.retain(|&vh, _| vh < qc.height);
                                    self.pending_first_precommit_vote
                                        .retain(|&(vh, _, _), _| vh < qc.height);
                                    self.pending_commit_votes.retain(|&vh, _| vh < qc.height);
                                    self.pending_first_commit_vote
                                        .retain(|&(vh, _, _), _| vh < qc.height);
                                    self.sync_pipelined_ancestors();
                                    self.height = qc.height;
                                    self.round = qc.round;
                                    let me = self.node.validator_address();
                                    let wal_votes = self
                                        .node
                                        .provider()
                                        .get_bft_votes(self.node.chain_id(), &me)
                                        .unwrap_or_default();
                                    self.proposed_in_round = wal_votes.contains_key(&(
                                        self.height,
                                        self.round,
                                        "proposal".to_string(),
                                    ));
                                    self.voted_prepare = wal_votes.contains_key(&(
                                        self.height,
                                        self.round,
                                        "prepare".to_string(),
                                    ));
                                    self.voted_precommit = wal_votes.contains_key(&(
                                        self.height,
                                        self.round,
                                        "precommit".to_string(),
                                    ));
                                    self.voted_commit = wal_votes.contains_key(&(
                                        self.height,
                                        self.round,
                                        "commit".to_string(),
                                    ));
                                    self.voted_timeout = wal_votes.contains_key(&(
                                        self.height,
                                        self.round,
                                        "timeout".to_string(),
                                    ));
                                    self.staged_proposals.clear();
                                    self.pending_locked_block = None;
                                    self.pending_commit_qc = None;
                                    self.last_tc_for_height = None;
                                    self.future_round_proposals.clear();
                                    self.pool = RoundVotePool::default();
                                    self.lock_state = self
                                        .node
                                        .load_bft_lock_state_for_height(self.height)
                                        .ok()
                                        .flatten()
                                        .unwrap_or(BftLockState {
                                            height: self.height,
                                            highest_round: self.round,
                                            locked_round: None,
                                            locked_block_hash: None,
                                            valid_round: Some(qc.round),
                                            valid_block_hash: Some(qc.block_hash),
                                            high_qc_json: serde_json::to_string(&qc).ok(),
                                            locked_block_json: None,
                                            last_tc_json: None,
                                        });
                                    self.lock_state.highest_round =
                                        self.lock_state.highest_round.max(self.round);
                                    self.high_qc_for_height = Some(qc.clone());
                                    self.stats
                                        .current_height
                                        .store(self.height, Ordering::Relaxed);
                                    self.stats
                                        .current_round
                                        .store(self.round as u64, Ordering::Relaxed);
                                    out.push(BftOutboundMsg::NeedBlock { height: qc.height });
                                }
                            } else if !entry_has_commit_qc
                                && qc.round > entry_round
                                && qc.block_hash == entry_bh
                                && qc.roots == entry_roots
                                && qc.manifest_hash == entry_manifest
                            {
                                // Same block certified at a strictly higher round (e.g. peers re-proposed
                                // after TC under CONSENSUS-001): align pending entry round in-place so
                                // PreCommit/Commit votes converge on the higher round without equivocation.
                                let comm = self.pre_block_committee_for_pending(pos);
                                if self.verify_qc_for_height_with_comm(&qc, &comm) {
                                    let me = self.node.validator_address();
                                    let wal_votes = self
                                        .node
                                        .provider()
                                        .get_bft_votes(self.node.chain_id(), &me)
                                        .unwrap_or_default();
                                    let new_r = qc.round;
                                    let vh = qc.height;
                                    let entry = &mut self.pending_chain[pos];
                                    entry.round = new_r;
                                    entry.prepare_qc = qc;
                                    if entry
                                        .precommit_qc
                                        .as_ref()
                                        .is_some_and(|pc| pc.round < new_r)
                                    {
                                        entry.precommit_qc = None;
                                    }
                                    entry.voted_precommit = wal_votes.contains_key(&(
                                        vh,
                                        new_r,
                                        "precommit".to_string(),
                                    ));
                                    entry.local_precommit_vote = None;
                                    entry.voted_commit = wal_votes.contains_key(&(
                                        vh,
                                        new_r,
                                        "commit".to_string(),
                                    ));
                                    entry.local_commit_vote = None;
                                    if let Some(m) = self.pending_precommit_votes.get_mut(&vh) {
                                        m.retain(|_, v| v.round == new_r);
                                    }
                                    if let Some(m) = self.pending_commit_votes.get_mut(&vh) {
                                        m.retain(|_, v| v.round == new_r);
                                    }
                                    self.emit_chained_commit_votes(&mut out)?;
                                }
                            }
                        }
                    } else if qc.vote_type == BftVoteType::PreCommit && qc.height > self.node.latest_height() {
                        if let Some(pos) = self
                            .pending_chain
                            .iter()
                            .position(|p| p.height == qc.height && p.block_hash == qc.block_hash)
                        {
                            let comm = self.pre_block_committee_for_pending(pos);
                            if self.verify_qc_for_height_with_comm(&qc, &comm) {
                                let vh = qc.height;
                                let new_r = qc.round;
                                let cur_r = self.pending_chain[pos].round;
                                let has_cqc = self.pending_chain[pos].commit_qc.is_some();
                                if new_r >= cur_r && !has_cqc {
                                    if new_r > cur_r {
                                        let me = self.node.validator_address();
                                        let wal_votes = self
                                            .node
                                            .provider()
                                            .get_bft_votes(self.node.chain_id(), &me)
                                            .unwrap_or_default();
                                        let entry = &mut self.pending_chain[pos];
                                        entry.round = new_r;
                                        entry.voted_precommit = wal_votes.contains_key(&(
                                            vh,
                                            new_r,
                                            "precommit".to_string(),
                                        ));
                                        entry.local_precommit_vote = None;
                                        entry.voted_commit = wal_votes.contains_key(&(
                                            vh,
                                            new_r,
                                            "commit".to_string(),
                                        ));
                                        entry.local_commit_vote = None;
                                        if let Some(m) = self.pending_commit_votes.get_mut(&vh) {
                                            m.retain(|_, v| v.round == new_r);
                                        }
                                    }
                                    let should_set = self.pending_chain[pos]
                                        .precommit_qc
                                        .as_ref()
                                        .is_none_or(|cur| new_r >= cur.round);
                                    if should_set {
                                        self.pending_chain[pos].precommit_qc = Some(qc);
                                    }
                                    self.emit_chained_commit_votes(&mut out)?;
                                }
                            }
                        }
                    } else if qc.vote_type == BftVoteType::Commit && qc.height > self.node.latest_height() {
                        if let Some(pos) = self
                            .pending_chain
                            .iter()
                            .position(|p| p.height == qc.height && p.block_hash == qc.block_hash)
                        {
                            let comm = self.pre_block_committee_for_pending(pos);
                            if self.verify_qc_for_height_with_comm(&qc, &comm) {
                                self.pending_chain[pos].commit_qc = Some(qc);
                                self.maybe_spawn_front_commit();
                            }
                        } else {
                            let comm = self.effective_committee();
                            if self.verify_qc_for_height_with_comm(&qc, &comm) {
                                self.await_pending_commit().await?;
                                self.reset_for_next_height()?;
                                out.push(BftOutboundMsg::NeedBlock {
                                    height: self.node.latest_height() + 1,
                                });
                            }
                        }
                    }
                    return Ok(out);
                }
                if qc.height > self.height {
                    // [A-M01 / C-05 / CONSENSUS-001] Verify QC against full active committee (including
                    // non-bootstrap elected weighted seats!) BEFORE buffering or emitting NeedBlock!
                    let comm = self.effective_committee();
                    if !self.verify_qc_for_height_with_comm(&qc, &comm) {
                        return Ok(out);
                    }
                    self.highest_observed_finalized_height = self
                        .highest_observed_finalized_height
                        .max(qc.height.saturating_sub(if self.is_chained_hotstuff_active() { 2 } else { 1 }));
                    if qc.height <= self.height + 4 {
                        let q = self.future_qcs.entry(qc.height).or_default();
                        if q.len() < 16 {
                            q.push(qc);
                        }
                    }
                    self.last_need_block_at = Some(Instant::now());
                    out.push(BftOutboundMsg::NeedBlock {
                        height: self.node.latest_height() + 1,
                    });
                    if self.height > self.node.latest_height() + 1 {
                        out.push(BftOutboundMsg::NeedBlock {
                            height: self.height,
                        });
                    }
                    return Ok(out);
                }
                self.handle_qc_inner(qc, &mut out).await?;
                self.drain_future_for_current_height(&mut out).await?;
            }
            BftInboundMsg::TimeoutCert(tc) => {
                if tc.height < self.height {
                    // Split-round liveness recovery: if a quorum formed `TC(h, r)` for our unconfirmed,
                    // unlocked tail entry `pending_chain.back()` at `entry.round <= tc.round`, rejoin
                    // `(h, tc.round + 1)` carrying `entry.prepare_qc` + `entry.staged` so nodes that
                    // advanced on `PrepareQC(h, r)` and peers that advanced on `TC(h, r)` converge
                    // instead of deadlocking split across `h+1` and `(h, r+1)`!
                    if tc.height > self.node.latest_height()
                        && self.pending_commit_task.as_ref().is_none_or(|(ch, ..)| *ch != tc.height)
                    {
                        if let Some(pos) = self.pending_chain.len().checked_sub(1) {
                            let eligible = {
                                let tail = &self.pending_chain[pos];
                                tail.height == tc.height
                                    && tail.round <= tc.round
                                    && !tail.voted_precommit
                                    && tail.precommit_qc.is_none()
                                    && !tail.voted_commit
                                    && tail.commit_qc.is_none()
                            };
                            if eligible {
                                if let Some(next_r) = tc.round.checked_add(1) {
                                    let comm = self.pre_block_committee_for_pending(pos);
                                    if self.verify_tc_for_height(&tc, &comm) {
                                        let tail = self.pending_chain.pop_back().unwrap();
                                        self.pending_precommit_votes.remove(&tc.height);
                                        self.pending_commit_votes.remove(&tc.height);
                                        self.sync_pipelined_ancestors();
                                        self.height = tc.height;
                                        self.round = next_r;
                                        let now = Instant::now();
                                        self.height_started_at = now;
                                        self.round_started_at = now;
                                        self.last_timeout_rebroadcast_at = now;
                                        let me = self.node.validator_address();
                                        let wal_votes = self
                                            .node
                                            .provider()
                                            .get_bft_votes(self.node.chain_id(), &me)
                                            .unwrap_or_default();
                                        self.proposed_in_round = wal_votes.contains_key(&(
                                            self.height,
                                            self.round,
                                            "proposal".to_string(),
                                        ));
                                        self.voted_prepare = wal_votes.contains_key(&(
                                            self.height,
                                            self.round,
                                            "prepare".to_string(),
                                        ));
                                        self.voted_precommit = wal_votes.contains_key(&(
                                            self.height,
                                            self.round,
                                            "precommit".to_string(),
                                        ));
                                        self.voted_commit = wal_votes.contains_key(&(
                                            self.height,
                                            self.round,
                                            "commit".to_string(),
                                        ));
                                        self.voted_timeout = wal_votes.contains_key(&(
                                            self.height,
                                            self.round,
                                            "timeout".to_string(),
                                        ));
                                        self.staged_proposals.clear();
                                        self.reproposal_staged_cache.clear();
                                        self.pending_locked_block = None;
                                        self.pending_commit_qc = None;
                                        self.future_round_proposals.clear();
                                        self.pool = RoundVotePool::default();
                                        self.cache_staged_for_reproposal(tail.block_hash, &tail.staged);
                                        self.staged_proposals.insert(tail.block_hash, tail.staged.clone());
                                        self.high_qc_for_height = Some(tail.prepare_qc.clone());
                                        self.last_tc_for_height = Some(tc.clone());
                                        let mut next_lock = self
                                            .node
                                            .load_bft_lock_state_for_height(self.height)
                                            .ok()
                                            .flatten()
                                            .unwrap_or(BftLockState {
                                                height: self.height,
                                                highest_round: self.round,
                                                locked_round: None,
                                                locked_block_hash: None,
                                                valid_round: Some(tail.round),
                                                valid_block_hash: Some(tail.block_hash),
                                                high_qc_json: serde_json::to_string(&tail.prepare_qc).ok(),
                                                locked_block_json: serde_json::to_string(&tail.staged.block).ok(),
                                                last_tc_json: serde_json::to_string(&tc).ok(),
                                            });
                                        next_lock.highest_round = next_lock.highest_round.max(self.round);
                                        if next_lock.valid_round.is_none_or(|vr| tail.round >= vr) {
                                            next_lock.valid_round = Some(tail.round);
                                            next_lock.valid_block_hash = Some(tail.block_hash);
                                            next_lock.high_qc_json =
                                                serde_json::to_string(&tail.prepare_qc).ok();
                                            next_lock.locked_block_json =
                                                serde_json::to_string(&tail.staged.block).ok();
                                        }
                                        next_lock.last_tc_json = serde_json::to_string(&tc).ok();
                                        if self.is_active_validator() {
                                            self.node.save_bft_lock_state_for_height(&next_lock)?;
                                        }
                                        self.lock_state = next_lock;
                                        self.stats
                                            .current_height
                                            .store(self.height, Ordering::Relaxed);
                                        self.stats
                                            .current_round
                                            .store(self.round as u64, Ordering::Relaxed);
                                        self.stats.view_changes.fetch_add(1, Ordering::Relaxed);
                                        out.push(BftOutboundMsg::Qc(tail.prepare_qc));
                                        out.push(BftOutboundMsg::TimeoutCert(tc));
                                    }
                                }
                            }
                        }
                    }
                    return Ok(out);
                }
                if tc.height > self.height {
                    let comm = self.effective_committee();
                    if !self.verify_tc_for_height(&tc, &comm) {
                        return Ok(out);
                    }
                    self.highest_observed_finalized_height = self
                        .highest_observed_finalized_height
                        .max(tc.height.saturating_sub(if self.is_chained_hotstuff_active() { 2 } else { 1 }));
                    if tc.height <= self.height + 4 {
                        let q = self.future_tcs.entry(tc.height).or_default();
                        if q.len() < 8 {
                            q.push(tc);
                        }
                    }
                    self.last_need_block_at = Some(Instant::now());
                    out.push(BftOutboundMsg::NeedBlock {
                        height: self.node.latest_height() + 1,
                    });
                    if self.height > self.node.latest_height() + 1 {
                        out.push(BftOutboundMsg::NeedBlock {
                            height: self.height,
                        });
                    }
                    return Ok(out);
                }
                let prev_round = self.round;
                self.handle_tc(tc)?;
                if self.round > prev_round {
                    if let Some(buffered) = self.future_round_proposals.remove(&self.round) {
                        for env in buffered {
                            let _ = self.handle_proposal_inner(env, &mut out).await;
                        }
                    }
                    let _ = self.try_finalize_from_pool_inner(&mut out).await?;
                }
            }
            BftInboundMsg::Equivocation(ev) => {
                self.record_external_equivocation(ev);
            }
            BftInboundMsg::SyncedBlock(blk) => {
                self.await_pending_commit().await?;
                if blk.header.height == self.node.latest_height() + 1 && blk.bft_qc.is_some() {
                    let blk_h = blk.header.height;
                    let blk_hash = blk.header.block_hash();
                    if let Err(e) = self.node.apply_verified_block(blk).await {
                        tracing::warn!("BFT catch-up apply_verified_block rejected: {e}");
                    } else {
                        if self
                            .pending_chain
                            .front()
                            .is_some_and(|p| p.height == blk_h && p.block_hash == blk_hash)
                        {
                            self.pending_chain.pop_front();
                            self.pending_precommit_votes.remove(&blk_h);
                            self.pending_first_precommit_vote
                                .retain(|&(vh, _, _), _| vh > blk_h);
                            self.pending_commit_votes.remove(&blk_h);
                            self.pending_first_commit_vote
                                .retain(|&(vh, _, _), _| vh > blk_h);
                            self.sync_pipelined_ancestors();
                            // CONSENSUS-003: Persist per-height lock advance when SyncedBlock pops front!
                            if self.is_active_validator() {
                                let next_h = self.node.latest_height() + 1;
                                if let Some(front) =
                                    self.pending_chain.front().filter(|p| p.height == next_h)
                                {
                                    let is_locked = front.precommit_qc.is_some() || front.voted_commit;
                                    let high_qc = front.precommit_qc.as_ref().unwrap_or(&front.prepare_qc);
                                    let lock_to_save = self
                                        .node
                                        .load_bft_lock_state_for_height(next_h)
                                        .ok()
                                        .flatten()
                                        .unwrap_or(BftLockState {
                                            height: front.height,
                                            highest_round: front.round,
                                            locked_round: if is_locked {
                                                Some(front.round)
                                            } else {
                                                None
                                            },
                                            locked_block_hash: if is_locked {
                                                Some(front.block_hash)
                                            } else {
                                                None
                                            },
                                            valid_round: Some(front.round),
                                            valid_block_hash: Some(front.block_hash),
                                            high_qc_json: serde_json::to_string(high_qc).ok(),
                                            locked_block_json: serde_json::to_string(
                                                &front.staged.block,
                                            )
                                            .ok(),
                                            last_tc_json: None,
                                        });
                                    self.node.save_bft_lock_state_for_height(&lock_to_save)?;
                                    let _ = self.node.prune_bft_lock_states_below(next_h);
                                }
                            }
                            self.maybe_spawn_front_commit();
                        } else {
                            self.reset_for_next_height()?;
                        }
                        self.drain_future_for_current_height(&mut out).await?;
                        // Pipeline next catch-up block immediately when peers are still ahead!
                        if self.node.latest_height() < self.highest_observed_finalized_height {
                            self.last_need_block_at = Some(Instant::now());
                            out.push(BftOutboundMsg::NeedBlock {
                                height: self.node.latest_height() + 1,
                            });
                        }
                    }
                } else if blk.header.height == self.height
                    && (self.is_chained_hotstuff_active()
                        || self
                            .high_qc_for_height
                            .as_ref()
                            .is_some_and(|q| q.block_hash == blk.header.block_hash())
                        || self.lock_state.locked_block_hash == Some(blk.header.block_hash()))
                {
                    // `[C-03]` Trigger B: received an uncommitted QC-certified block body from
                    // a validator peer while catching up to a `PrepareQC` / lock at `self.height`!
                    let bh = blk.header.block_hash();
                    if !self.staged_proposals.contains_key(&bh) {
                        let ancestors = self.ancestor_proposals();
                        let pqc_override = if ancestors.is_empty() {
                            None
                        } else {
                            Some(self.expected_chained_parent_qc_hash())
                        };
                        if let Ok(staged) = self
                            .node
                            .validate_block_proposal_with_ancestors(
                                &blk,
                                self.config.max_clock_drift_ms,
                                &ancestors,
                                pqc_override,
                            )
                            .await
                        {
                            self.cache_staged_for_reproposal(bh, &staged);
                            self.staged_proposals.insert(bh, staged);
                            if (self
                                .high_qc_for_height
                                .as_ref()
                                .is_some_and(|q| q.block_hash == bh)
                                || self.lock_state.locked_block_hash == Some(bh))
                                && self.lock_state.locked_block_json.is_none()
                            {
                                self.lock_state.locked_block_json =
                                    serde_json::to_string(&blk).ok();
                                if self.is_active_validator() {
                                    let _ = self
                                        .node
                                        .save_bft_lock_state_for_height(&self.lock_state);
                                }
                            }
                            if let Some(qc) = self
                                .high_qc_for_height
                                .clone()
                                .filter(|q| q.block_hash == bh && q.vote_type == BftVoteType::Prepare)
                            {
                                self.process_verified_qc_sync(qc, &mut out)?;
                                self.drain_future_for_current_height(&mut out).await?;
                            }
                        }
                    }
                }
            }
            BftInboundMsg::PeerHeight(peer_h) => {
                if peer_h > self.highest_observed_finalized_height {
                    self.highest_observed_finalized_height = peer_h;
                }
                if self.node.latest_height() < self.highest_observed_finalized_height {
                    self.last_need_block_at = Some(Instant::now());
                    out.push(BftOutboundMsg::NeedBlock {
                        height: self.node.latest_height() + 1,
                    });
                }
            }
        }
        // Chained HotStuff zero-wait leader launch: if we just advanced height and WE are the
        // leader for `(self.height, 0)` with queued batches or active tx blocks in pipeline,
        // emit the next proposal immediately without waiting for the 40ms ticker!
        if self.height > prev_height
            && self.is_chained_hotstuff_active()
            && self.is_active_validator()
            && !self.proposed_in_round
            && self.pending_chain.len() < MAX_CHAINED_PIPELINE_DEPTH
            && (self.node.sealed_batch_queue_len() > 0
                || self.pending_chain.iter().any(|p| {
                    !p.staged.block.txs.is_empty() || !p.staged.batch.deferred_updates.is_empty()
                }))
        {
            let comm = self.effective_committee();
            if self.proposer_for_slot(self.height, self.round, &comm)
                == Some(self.node.validator_address())
            {
                if let Ok((proposal_env, staged_opt)) = self.build_fresh_proposal().await {
                    let bh = proposal_env.block.header.block_hash();
                    if self
                        .node
                        .record_bft_proposal_durably(self.height, self.round, bh)
                        .is_ok()
                    {
                        self.proposed_in_round = true;
                        self.stats.proposals_built.fetch_add(1, Ordering::Relaxed);
                        if let Some(staged) = staged_opt {
                            self.cache_staged_for_reproposal(bh, &staged);
                            self.staged_proposals.insert(bh, staged);
                        }
                        out.push(BftOutboundMsg::Proposal(proposal_env.clone()));
                        let _ = self.handle_proposal_inner(proposal_env, &mut out).await;
                    }
                }
            }
        }
        Ok(out)
    }

    async fn drain_future_for_current_height(&mut self, out: &mut Vec<BftOutboundMsg>) -> Result<()> {
        for _ in 0..8 {
            let h = self.height;
            let tcs = self.future_tcs.remove(&h).unwrap_or_default();
            let props = self.future_proposals.remove(&h).unwrap_or_default();
            let votes = self.future_votes.remove(&h).unwrap_or_default();
            let qcs = self.future_qcs.remove(&h).unwrap_or_default();
            if tcs.is_empty() && props.is_empty() && votes.is_empty() && qcs.is_empty() {
                break;
            }
            for tc in tcs {
                let _ = self.handle_tc(tc);
            }
            for p in props {
                let _ = self.handle_proposal_inner(p, out).await;
            }
            for v in votes {
                let _ = self.handle_vote(v, out);
            }
            for qc in qcs {
                let _ = self.handle_qc_inner(qc, out).await;
            }
            let _ = self.try_finalize_from_pool_inner(out).await?;
            if self.height == h {
                break;
            }
        }
        Ok(())
    }

    fn record_external_equivocation(&mut self, ev: EquivocationEvidence) {
        let committee = self.node.active_committee();
        let excluded: HashSet<Address> = self.node.excluded_validators().into_iter().collect();
        let offender = ev.offender();
        if excluded.contains(&offender)
            || ev.height() > self.height
            || self.height.saturating_sub(ev.height()) > MAX_EVIDENCE_AGE_BLOCKS
        {
            return;
        }
        let active_proto = self
            .node
            .active_protocol_params_with_ancestors(self.height, &self.ancestors_below(self.height))
            .protocol_version;
        if ev
            .verify_for_protocol(
                self.node.chain_id(),
                self.node.genesis_hash(),
                &committee,
                active_proto,
            )
            .is_ok()
        {
            self.record_evidence_in_pool(ev);
        }
    }

    async fn handle_proposal(
        &mut self,
        env: BftProposalEnvelope,
        out: &mut Vec<BftOutboundMsg>,
    ) -> Result<()> {
        self.handle_proposal_inner(env, out).await?;
        self.drain_future_for_current_height(out).await
    }

    async fn handle_proposal_inner(
        &mut self,
        env: BftProposalEnvelope,
        out: &mut Vec<BftOutboundMsg>,
    ) -> Result<()> {
        if env.height != self.height
            || env.round > self.round.saturating_add(MAX_BFT_ROUND_AHEAD)
            || !env.verify_sender()
        {
            return Ok(());
        }
        let committee = self.effective_committee();
        let expected_sender = self.proposer_for_slot(env.height, env.round, &committee);
        if expected_sender != Some(env.sender) {
            return Ok(());
        }
        // CONSENSUS-010: Reject cross-genesis v2 proposal envelopes!
        let active_proto_for_h = self
            .node
            .active_protocol_params_with_ancestors(self.height, &self.ancestors_below(self.height))
            .protocol_version;
        if active_proto_for_h >= crate::upgrade::PROTOCOL_VERSION_V16_089 {
            if env.genesis_hash != Some(self.node.genesis_hash()) {
                return Ok(());
            }
        } else if let Some(gh) = env.genesis_hash {
            if gh != self.node.genesis_hash() {
                return Ok(());
            }
        }

        // Verify optional TC justifying higher round jump (`CONSENSUS-001` unified verifier + checked_add)
        let mut verified_tc_max_high_qc_round: Option<u32> = None;
        if let Some(ref tc) = env.justify_tc {
            if tc.height == self.height
                && tc.round.checked_add(1) == Some(env.round)
                && self.verify_tc_for_height(tc, &committee)
            {
                verified_tc_max_high_qc_round = tc.max_high_qc_round();
                if env.round > self.round {
                    self.advance_round(env.round, Some(tc.clone()))?;
                }
            }
        }

        // [A-C05] Detect conflicting signed proposal envelopes by the round leader at `(height, env.round)`!
        let env_att = env.to_attestation();
        let env_key = (env.round, env.sender);
        if let Some(prev_env) = self.pool.first_envelope_by_sender.get(&env_key) {
            if prev_env.block_hash != env_att.block_hash {
                let ev = EquivocationEvidence::DoubleEnvelope {
                    env_a: prev_env.clone(),
                    env_b: env_att,
                };
                if ev
                    .verify_for_protocol(
                        self.node.chain_id(),
                        self.node.genesis_hash(),
                        &committee,
                        active_proto_for_h,
                    )
                    .is_ok()
                {
                    self.record_evidence_in_pool(ev.clone());
                    out.push(BftOutboundMsg::Equivocation(ev));
                    return Ok(());
                }
            }
        } else {
            self.pool.first_envelope_by_sender.insert(env_key, env_att);
        }

        // Verify optional justify_qc via unified weighted/unweighted verifier (`CONSENSUS-001`)
        let valid_justify_qc = match env.justify_qc {
            Some(ref qc)
                if qc.height == self.height
                    && qc.round < env.round
                    && qc.block_hash == env.block.header.block_hash()
                    && matches!(qc.vote_type, BftVoteType::Prepare | BftVoteType::PreCommit)
                    && self.verify_qc_for_height_with_comm(qc, &committee) =>
            {
                Some(qc.clone())
            }
            _ => None,
        };

        // [A-C05] Strictly pre-validate header domain/height/round/proposer/justify_qc BEFORE
        // inserting into `first_header_by_proposer` so a malicious leader cannot poison or spoof it!
        let hdr = env.block.header.clone();
        if hdr.height == self.height
            && hdr.chain_id == self.node.chain_id()
            && hdr.round <= env.round
            && self.proposer_for_slot(self.height, hdr.round, &committee) == Some(hdr.proposer)
            && (hdr.round == env.round || valid_justify_qc.is_some())
            && hdr.verify_proposer_sig()
        {
            let key = (hdr.round, hdr.proposer);
            if let Some(prev_hdr) = self.pool.first_header_by_proposer.get(&key) {
                if prev_hdr.block_hash() != hdr.block_hash() {
                    let ev = EquivocationEvidence::DoubleProposal {
                        header_a: prev_hdr.clone(),
                        header_b: hdr.clone(),
                    };
                    if ev
                        .verify_for_protocol(
                            self.node.chain_id(),
                            self.node.genesis_hash(),
                            &committee,
                            active_proto_for_h,
                        )
                        .is_ok()
                    {
                        self.record_evidence_in_pool(ev.clone());
                        out.push(BftOutboundMsg::Equivocation(ev));
                        return Ok(());
                    }
                }
            } else {
                self.pool.first_header_by_proposer.insert(key, hdr);
            }
        }

        if env.round > self.round {
            // [A-H02] Buffer valid future-round proposal until we enter `env.round` via TC or `f+1` rule!
            let q = self.future_round_proposals.entry(env.round).or_default();
            if q.len() < 4 && !q.iter().any(|p| p.block.header.block_hash() == env.block.header.block_hash()) {
                q.push(env);
            }
            return Ok(());
        }
        if env.round < self.round {
            // CONSENSUS-004: Missing-body recovery MUST pass `ancestors` and guard lock writes!
            let bh = env.block.header.block_hash();
            let needs_body = (self
                .high_qc_for_height
                .as_ref()
                .map(|q| q.block_hash)
                == Some(bh)
                || self.lock_state.locked_block_hash == Some(bh))
                && !self.staged_proposals.contains_key(&bh);
            if needs_body {
                let ancestors = self.ancestor_proposals();
                let pqc_override = if ancestors.is_empty() {
                    None
                } else {
                    Some(self.expected_chained_parent_qc_hash())
                };
                if let Ok(staged) = self
                    .node
                    .validate_block_proposal_with_ancestors(
                        &env.block,
                        self.config.max_clock_drift_ms,
                        &ancestors,
                        pqc_override,
                    )
                    .await
                {
                    self.staged_proposals.insert(bh, staged);
                    if self.lock_state.locked_block_json.is_none() {
                        self.lock_state.locked_block_json = serde_json::to_string(&env.block).ok();
                        if self.is_active_validator() {
                            let _ = self.node.save_bft_lock_state_for_height(&self.lock_state);
                        }
                    }
                }
            }
            return Ok(());
        }

        // Grok CONSENSUS-005: If the round's verified TC reports a `max_high_qc_round`, the leader
        // MUST justify the proposal with a `justify_qc` of round >= `tc_max_r`!
        let tc_max_r = verified_tc_max_high_qc_round.or_else(|| {
            self.last_tc_for_height
                .as_ref()
                .filter(|tc| tc.round.checked_add(1) == Some(env.round))
                .and_then(|tc| tc.max_high_qc_round())
        });
        if let Some(min_qc_r) = tc_max_r {
            if !valid_justify_qc.as_ref().is_some_and(|qc| qc.round >= min_qc_r) {
                tracing::warn!(
                    height = self.height,
                    round = env.round,
                    min_qc_r,
                    "BFT rejected round leader proposal missing justify_qc >= TC.max_high_qc_round()"
                );
                return Ok(());
            }
        }

        // Validate proposal block (or reuse our already-staged proposal if we built it!)
        let bh = env.block.header.block_hash();
        let staged = if let Some(existing) = self.staged_proposals.get(&bh) {
            existing.clone()
        } else {
            // Re-proposals carry original header.round <= env.round justified by valid_justify_qc
            if env.block.header.round != env.round && valid_justify_qc.is_none() {
                return Ok(());
            }
            let ancestors = self.ancestor_proposals();
            let pqc_override = if ancestors.is_empty() {
                None
            } else {
                Some(self.expected_chained_parent_qc_hash())
            };
            match self
                .node
                .validate_block_proposal_with_ancestors(
                    &env.block,
                    self.config.max_clock_drift_ms,
                    &ancestors,
                    pqc_override,
                )
                .await
            {
                Ok(s) => {
                    self.cache_staged_for_reproposal(bh, &s);
                    self.staged_proposals.insert(bh, s.clone());
                    if (self
                        .high_qc_for_height
                        .as_ref()
                        .map(|q| q.block_hash)
                        == Some(bh)
                        || self.lock_state.locked_block_hash == Some(bh))
                        && self.lock_state.locked_block_json.is_none()
                    {
                        self.lock_state.locked_block_json = serde_json::to_string(&env.block).ok();
                        if self.is_active_validator() {
                            let _ = self.node.save_bft_lock_state_for_height(&self.lock_state);
                        }
                    }
                    s
                }
                Err(e) => {
                    tracing::warn!(
                        height = self.height,
                        round = self.round,
                        "BFT rejected invalid proposal: {e}"
                    );
                    return Ok(());
                }
            }
        };

        // If a Prepare/PreCommit QC for `(self.round, bh)` arrived BEFORE this proposal,
        // process it immediately now that `staged_proposals` has `bh`!
        let height_before_early_qc = self.height;
        if let Some(qc) = self
            .high_qc_for_height
            .clone()
            .filter(|q| q.round == self.round && q.block_hash == bh)
        {
            self.process_verified_qc_sync(qc, out)?;
        }
        if self.height > height_before_early_qc {
            return Ok(());
        }

        if !self.is_active_validator() || self.voted_prepare {
            return Ok(());
        }

        // HotStuff/Tendermint Lock Safety Check before casting Prepare vote!
        let unlocking_with_higher_qc = match (self.lock_state.locked_round, self.lock_state.locked_block_hash) {
            (Some(lr), Some(locked_bh)) if locked_bh != bh => {
                valid_justify_qc.as_ref().filter(|qc| qc.round > lr).cloned()
            }
            _ => None,
        };
        let safe_to_vote = match (self.lock_state.locked_round, self.lock_state.locked_block_hash) {
            (None, _) | (_, None) => true,
            (Some(_), Some(locked_bh)) if locked_bh == bh => true,
            (Some(_), Some(_)) => unlocking_with_higher_qc.is_some(),
        };
        if !safe_to_vote {
            return Ok(());
        }
        // CONSENSUS-009 & CONSENSUS-001: When unlocking to a new candidate via a higher-round
        // Prepare/PreCommit QC, durably persist `high_qc_json` BEFORE `record_bft_vote_durably`
        // so the storage-layer anti-equivocation backstop verifies the justifying higher-round QC!
        if let Some(ref jqc) = unlocking_with_higher_qc {
            self.lock_state.highest_round =
                self.lock_state.highest_round.max(self.round).max(jqc.round);
            if self.lock_state.valid_round.is_none_or(|vr| jqc.round >= vr) {
                self.lock_state.valid_round = Some(jqc.round);
                self.lock_state.valid_block_hash = Some(jqc.block_hash);
                self.lock_state.high_qc_json = serde_json::to_string(jqc).ok();
                self.lock_state.locked_block_json = serde_json::to_string(&staged.block).ok();
            }
            self.node.save_bft_lock_state_for_height(&self.lock_state)?;
        }

        // Durable WAL fsync BEFORE transmitting Prepare vote!
        self.node.record_bft_vote_durably(
            self.height,
            self.round,
            BftVoteType::Prepare,
            bh,
        )?;
        let (vote_croot, vote_prof) = self.vote_v3_binding_for_height(
            self.height,
            staged.active_protocol_version,
            &committee,
        );
        let vote = BftVote::sign_with_signer(
            self.node.chain_id(),
            self.node.genesis_hash(),
            staged.active_protocol_version,
            vote_croot,
            vote_prof,
            self.height,
            self.round,
            BftVoteType::Prepare,
            bh,
            staged.block.header.timestamp_ms,
            staged.roots,
            staged.manifest_hash,
            None,
            self.node.validator_signer().as_ref(),
        )?;
        self.voted_prepare = true;
        out.push(BftOutboundMsg::Vote(vote.clone()));
        self.handle_vote_inner(vote, true, out)?;
        let _ = self.try_finalize_from_pool_inner(out).await?;
        Ok(())
    }

    fn verify_qc_for_height(&self, qc: &QuorumCertificate, committee: &[Address]) -> bool {
        self.verify_qc_for_height_with_comm(qc, committee)
    }

    fn verify_qc_for_height_with_comm(&self, qc: &QuorumCertificate, committee: &[Address]) -> bool {
        let ancestors = self.ancestors_below(qc.height);
        let params = self
            .node
            .active_protocol_params_with_ancestors(qc.height, &ancestors);
        if params.protocol_version >= crate::upgrade::PROTOCOL_VERSION_V16_089
            && qc.profile != Some(params.consensus_profile_digest())
        {
            return false;
        }
        if params.enable_weighted_bft_committee() {
            let (seats, excluded, _, _) = self.weighted_seats_for_height(qc.height);
            qc.verify_weighted_with_excluded(
                self.node.chain_id(),
                self.node.genesis_hash(),
                &seats,
                &excluded,
            )
            .is_ok()
        } else {
            qc.verify(self.node.chain_id(), self.node.genesis_hash(), committee)
                .is_ok()
        }
    }

    fn verify_tc_for_height(&self, tc: &TimeoutCertificate, committee: &[Address]) -> bool {
        let ancestors = self.ancestors_below(tc.height);
        let params = self
            .node
            .active_protocol_params_with_ancestors(tc.height, &ancestors);
        if tc.protocol_version != params.protocol_version {
            return false;
        }
        if params.protocol_version >= crate::upgrade::PROTOCOL_VERSION_V16_089 {
            let expected_prof = params.consensus_profile_digest();
            let expected_croot = if params.enable_weighted_bft_committee() {
                let (seats, _, _, _) = self.weighted_seats_for_height(tc.height);
                if !seats.is_empty() {
                    crate::committee::compute_weighted_committee_root(&seats)
                } else {
                    crate::bft::compute_committee_root(committee)
                }
            } else {
                crate::bft::compute_committee_root(committee)
            };
            if !tc.votes.iter().all(|v| {
                v.committee_root == Some(expected_croot) && v.profile == Some(expected_prof)
            }) {
                return false;
            }
        }
        if params.enable_weighted_bft_committee() {
            let (seats, excluded, _, _) = self.weighted_seats_for_height(tc.height);
            tc.verify_weighted_with_excluded(
                self.node.chain_id(),
                self.node.genesis_hash(),
                &seats,
                &excluded,
            )
            .is_ok()
        } else {
            tc.verify(self.node.chain_id(), self.node.genesis_hash(), committee)
                .is_ok()
        }
    }

    fn handle_vote(&mut self, vote: BftVote, out: &mut Vec<BftOutboundMsg>) -> Result<()> {
        self.handle_vote_inner(vote, false, out)
    }

    fn handle_vote_inner(
        &mut self,
        vote: BftVote,
        self_signed: bool,
        out: &mut Vec<BftOutboundMsg>,
    ) -> Result<()> {
        if vote.height != self.height {
            return Ok(());
        }
        let committee = self.effective_committee();
        if !committee.contains(&vote.sig.validator) {
            return Ok(());
        }
        let threshold = strict_bft_quorum(committee.len());
        let ancestors = self.ancestor_proposals();
        let active_params = self
            .node
            .active_protocol_params_with_ancestors(self.height, &ancestors);
        let expected_proto = active_params.protocol_version;

        // CONSENSUS-001 + CONSENSUS-002 + Grok CONSENSUS-004: Filter mismatched `protocol_version`,
        // `u32::MAX`, and mismatched `(committee_root, profile)` BEFORE signature verification,
        // `f+1` round catch-up, `first_vote_by_signer`, and vote pool bucket insertion!
        if vote.protocol_version != expected_proto || vote.round == u32::MAX {
            return Ok(());
        }
        let (expected_v3_croot, expected_v3_prof) =
            self.vote_v3_binding_for_height(self.height, expected_proto, &committee);
        if vote.committee_root != expected_v3_croot || vote.profile != expected_v3_prof {
            return Ok(());
        }
        // Fast-path duplicate vote suppression BEFORE expensive ML-DSA-65 verification while
        // still verifying any conflicting statement to catch equivocation!
        if vote.vote_type == BftVoteType::Timeout {
            if self
                .pool
                .timeouts
                .get(&(vote.round, vote.protocol_version))
                .is_some_and(|m| m.contains_key(&vote.sig.validator))
            {
                return Ok(());
            }
        } else {
            let signer_key = (vote.round, vote.vote_type, vote.sig.validator);
            if let Some(prev) = self.pool.first_vote_by_signer.get(&signer_key) {
                if prev.statement_key() == vote.statement_key() {
                    return Ok(());
                }
            }
        }
        if !self_signed && !vote.verify(self.node.chain_id(), self.node.genesis_hash()) {
            return Ok(());
        }

        // [A-H02] + CONSENSUS-001: Tendermint `f + 1` (> 1/3 weighted when V13+) round catch-up rule:
        // runs BEFORE the `MAX_BFT_ROUND_AHEAD` vote-pool cap (`highest_round_by_peer` is strictly
        // bounded to `<= committee.len()` entries), using weighted > 1/3 on V13+ so minority
        // low-weight seats cannot force round jumps!
        if committee.len() > 1 && vote.round > self.round {
            self.pool
                .highest_round_by_peer
                .entry(vote.sig.validator)
                .and_modify(|cur| *cur = (*cur).max(vote.round))
                .or_insert(vote.round);
            if active_params.enable_weighted_bft_committee() {
                let (seats, excluded, _, _) = self.weighted_seats_for_height(self.height);
                let ex_set: HashSet<Address> = excluded.iter().copied().collect();
                let total_weight: u128 = seats.iter().map(|s| u128::from(s.weight)).sum();
                let weight_by_val: HashMap<Address, u64> = seats
                    .iter()
                    .filter(|s| !ex_set.contains(&s.validator))
                    .map(|s| (s.validator, s.weight))
                    .collect();
                let mut weighted_rounds: Vec<(u32, u128)> = self
                    .pool
                    .highest_round_by_peer
                    .iter()
                    .filter_map(|(v, &r)| weight_by_val.get(v).map(|&w| (r, u128::from(w))))
                    .collect();
                weighted_rounds.sort_unstable_by(|a, b| b.0.cmp(&a.0));
                let mut cum_w: u128 = 0;
                for (r, w) in weighted_rounds {
                    cum_w = cum_w.saturating_add(w);
                    if crate::committee::has_weighted_one_third_plus_one(cum_w, total_weight) {
                        if r > self.round {
                            self.advance_round(r, None)?;
                        }
                        break;
                    }
                }
            } else {
                let f_plus_1 = committee.len().saturating_sub(threshold).saturating_add(1);
                let mut peer_rounds: Vec<u32> = self
                    .pool
                    .highest_round_by_peer
                    .values()
                    .copied()
                    .collect();
                if peer_rounds.len() >= f_plus_1 {
                    peer_rounds.sort_unstable_by(|a, b| b.cmp(a));
                    let target_r = peer_rounds[f_plus_1 - 1];
                    if target_r > self.round {
                        self.advance_round(target_r, None)?;
                    }
                }
            }
        }

        if vote.round > self.round.saturating_add(MAX_BFT_ROUND_AHEAD) {
            return Ok(());
        }

        // Handle Timeout votes separately (keyed by `(round, protocol_version)` `[A-C04]`)
        if vote.vote_type == BftVoteType::Timeout {
            let r = vote.round;
            let (signers, votes): (Vec<Address>, Vec<BftVote>) = {
                let entry = self
                    .pool
                    .timeouts
                    .entry((r, vote.protocol_version))
                    .or_default();
                entry.insert(vote.sig.validator, vote);
                (
                    entry.keys().copied().collect(),
                    entry.values().cloned().collect(),
                )
            };
            let quorum_met = self.meets_quorum_for_height(self.height, &committee, signers.iter());
            if quorum_met && !self.pool.emitted_tcs.contains(&r) {
                // All votes in `votes` were already individually verified by `vote.verify(...)`
                // and checked for weighted/unweighted quorum via `meets_quorum_for_height`.
                let tc = TimeoutCertificate {
                    chain_id: self.node.chain_id(),
                    genesis_hash: self.node.genesis_hash(),
                    protocol_version: expected_proto,
                    height: self.height,
                    round: r,
                    votes,
                };
                self.pool.emitted_tcs.insert(r);
                let should_broadcast_tc = if committee.len() <= 4 {
                    true
                } else {
                    let me = self.node.validator_address();
                    let next_r = r.saturating_add(1);
                    let next_leader = self.proposer_for_slot(self.height, next_r, &committee);
                    let f_plus_1 = committee.len() / 3 + 1;
                    next_leader
                        .and_then(|l| committee.iter().position(|a| *a == l))
                        .map(|start| {
                            (0..f_plus_1).any(|off| committee[(start + off) % committee.len()] == me)
                        })
                        .unwrap_or(true)
                };
                if should_broadcast_tc {
                    out.push(BftOutboundMsg::TimeoutCert(tc.clone()));
                }
                if let Some(next_r) = r.checked_add(1) {
                    if next_r > self.round {
                        self.advance_round(next_r, Some(tc))?;
                    }
                }
            }
            return Ok(());
        }

        // Live double-vote equivocation detection over canonical `statement_key()` (`[A-M02]`)!
        let stmt_key = vote.statement_key();
        let signer_key = (vote.round, vote.vote_type, vote.sig.validator);
        if let Some(prev) = self.pool.first_vote_by_signer.get(&signer_key) {
            if prev.statement_key() != stmt_key {
                let ev = EquivocationEvidence::DoubleVote {
                    vote_a: prev.clone(),
                    vote_b: vote.clone(),
                };
                let active_proto = self
                    .node
                    .active_protocol_params_with_ancestors(
                        self.height,
                        &self.ancestors_below(self.height),
                    )
                    .protocol_version;
                if ev
                    .verify_for_protocol(
                        self.node.chain_id(),
                        self.node.genesis_hash(),
                        &committee,
                        active_proto,
                    )
                    .is_ok()
                {
                    self.record_evidence_in_pool(ev.clone());
                    out.push(BftOutboundMsg::Equivocation(ev));
                }
                return Ok(());
            }
        } else {
            self.pool
                .first_vote_by_signer
                .insert(signer_key, vote.clone());
        }

        // [A-C04] Key vote pool & emitted QC set by `(round, vote_type, statement_key)`, and mark
        // `emitted_qcs` ONLY AFTER `from_votes` + `verify` succeed!
        let bucket_key = (vote.round, vote.vote_type, stmt_key);
        let (signers, votes): (Vec<Address>, Vec<BftVote>) = {
            let bucket = self.pool.votes.entry(bucket_key).or_default();
            bucket.insert(vote.sig.validator, vote);
            (
                bucket.keys().copied().collect(),
                bucket.values().cloned().collect(),
            )
        };

        let quorum_met = self.meets_quorum_for_height(self.height, &committee, signers.iter());
        if quorum_met && !self.pool.emitted_qcs.contains(&bucket_key) {
            // CONSENSUS-002: Group candidate quorum slice strictly by matching `(committee_root, profile)`
            // so mismatched votes can never poison or mix with honest quorum formation.
            let (expected_v3_croot, expected_v3_prof) = self.vote_v3_binding_for_height(
                self.height,
                active_params.protocol_version,
                &committee,
            );
            let grouped_votes: Vec<BftVote> = votes
                .into_iter()
                .filter(|v| v.committee_root == expected_v3_croot && v.profile == expected_v3_prof)
                .collect();
            let grouped_signers: Vec<Address> = grouped_votes.iter().map(|v| v.sig.validator).collect();
            if !self.meets_quorum_for_height(self.height, &committee, grouped_signers.iter()) {
                return Ok(());
            }
            if let Ok(qc) = QuorumCertificate::from_votes(&grouped_votes) {
                // Every constituent vote was already verified by `vote.verify(...)` (including
                // Commit checkpoint signatures) and checked for quorum via `meets_quorum_for_height`.
                let croot_ok = if active_params.protocol_version
                    >= crate::upgrade::PROTOCOL_VERSION_V16_089
                {
                    qc.committee_root == expected_v3_croot && qc.profile == expected_v3_prof
                } else {
                    match qc.committee_root {
                        None => true,
                        Some(cr) => {
                            if active_params.enable_weighted_bft_committee() {
                                let (seats, _, _, _) = self.weighted_seats_for_height(self.height);
                                if !seats.is_empty() {
                                    cr == crate::committee::compute_weighted_committee_root(&seats)
                                } else {
                                    cr == crate::bft::compute_committee_root(&committee)
                                }
                            } else {
                                cr == crate::bft::compute_committee_root(&committee)
                            }
                        }
                    }
                };
                if croot_ok {
                    self.pool.emitted_qcs.insert(bucket_key);
                    // Avoid N-way duplicate QC storms in larger committees (`N > 4`): every validator
                    // already collects votes directly to advance phases, so only the round proposer
                    // (plus immediate backup `(proposer_idx + 1) % N` on Commit QCs) broadcasts the QC.
                    let should_broadcast_qc = if committee.len() <= 4 {
                        true
                    } else {
                        let me = self.node.validator_address();
                        let leader = self.proposer_for_slot(self.height, qc.round, &committee);
                        let is_leader = leader == Some(me);
                        let is_backup = qc.vote_type == BftVoteType::Commit
                            && leader
                                .and_then(|l| committee.iter().position(|a| *a == l))
                                .map(|idx| committee[(idx + 1) % committee.len()] == me)
                                .unwrap_or(false);
                        is_leader || is_backup
                    };
                    if should_broadcast_qc {
                        out.push(BftOutboundMsg::Qc(qc.clone()));
                    }
                    self.process_verified_qc_sync(qc, out)?;
                }
            }
        }
        Ok(())
    }

    fn process_verified_qc_sync(
        &mut self,
        qc: QuorumCertificate,
        out: &mut Vec<BftOutboundMsg>,
    ) -> Result<()> {
        if qc.height != self.height {
            return Ok(());
        }
        // `[L-01]` Key `emitted_qcs` consistently by `qc.statement_key()` matching `handle_vote`!
        self.pool
            .emitted_qcs
            .insert((qc.round, qc.vote_type, qc.statement_key()));
        // [A-C02] Track highest Prepare/PreCommit QC monotonically (never regress round, never let
        // a Prepare QC overwrite a same-round PreCommit QC, and NEVER let Commit clobber `high_qc_for_height`).
        if matches!(qc.vote_type, BftVoteType::Prepare | BftVoteType::PreCommit) {
            let replace = self
                .high_qc_for_height
                .as_ref()
                .map(|cur| {
                    qc.round > cur.round
                        || (qc.round == cur.round
                            && cur.vote_type == BftVoteType::Prepare
                            && qc.vote_type == BftVoteType::PreCommit)
                })
                .unwrap_or(true);
            if replace {
                self.high_qc_for_height = Some(qc.clone());
                self.lock_state.valid_round = Some(qc.round);
                self.lock_state.valid_block_hash = Some(qc.block_hash);
                self.lock_state.high_qc_json = serde_json::to_string(&qc).ok();
                if let Some(staged) = self
                    .staged_proposals
                    .get(&qc.block_hash)
                    .or_else(|| self.reproposal_staged_cache.get(&qc.block_hash))
                    .cloned()
                {
                    // Restore certified `high_qc` block into `staged_proposals` if `advance_round`
                    // raced ahead of `PrepareQC` arrival, and expose it for peer `NeedBlock` recovery.
                    self.staged_proposals.insert(qc.block_hash, staged.clone());
                    self.node
                        .register_pending_bft_block(qc.height, staged.block.clone());
                    self.lock_state.locked_block_json = serde_json::to_string(&staged.block).ok();
                }
                if self.is_active_validator()
                    && self.lock_state.height == self.node.latest_height() + 1
                {
                    // `[CHAOS7-C01]` / `CONSENSUS-003`: Preserve durable monotonicity if storage
                    // already holds a higher round at this height before `PrepareQC(r)` arrives.
                    if let Some(prev) = self
                        .node
                        .load_bft_lock_state_for_height(self.lock_state.height)
                        .ok()
                        .flatten()
                        .or_else(|| {
                            self.node
                                .load_bft_lock_state()
                                .ok()
                                .flatten()
                                .filter(|l| l.height == self.lock_state.height)
                        })
                    {
                        self.lock_state.highest_round =
                            self.lock_state.highest_round.max(prev.highest_round);
                        if prev.locked_round > self.lock_state.locked_round {
                            self.lock_state.locked_round = prev.locked_round;
                            self.lock_state.locked_block_hash = prev.locked_block_hash;
                        }
                        if prev.valid_round > self.lock_state.valid_round {
                            self.lock_state.valid_round = prev.valid_round;
                            self.lock_state.valid_block_hash = prev.valid_block_hash;
                        }
                        if self.lock_state.last_tc_json.is_none() {
                            self.lock_state.last_tc_json = prev.last_tc_json;
                        }
                    }
                    self.node.save_bft_lock_state_for_height(&self.lock_state)?;
                }
            }
        }

        if !self.is_active_validator() {
            if qc.vote_type == BftVoteType::Commit {
                self.pending_commit_qc = Some(qc);
            }
            return Ok(());
        }
        if qc.round > self.round {
            self.advance_round(qc.round, None)?;
        }

        match qc.vote_type {
            BftVoteType::Prepare => {
                // Protocol V14 Chained HotStuff: 1-RTT Prepare QC advances the pipeline to `height + 1`
                // ONLY when `qc.round == self.round` and `qc.block_hash` is compatible with any durable
                // lock — either matching `locked_block_hash` OR unlocking via a strictly higher-round
                // verified `PrepareQC` (`qc.round > locked_round`, `CONSENSUS-001`), preventing
                // withheld prior-round PrepareQCs from breaking safety while preserving liveness!
                if self.is_chained_hotstuff_active() {
                    if qc.round != self.round {
                        return Ok(());
                    }
                    if let Some(locked_bh) = self.lock_state.locked_block_hash {
                        if locked_bh != qc.block_hash {
                            let can_unlock =
                                self.lock_state.locked_round.is_some_and(|lr| qc.round > lr);
                            if !can_unlock {
                                return Ok(());
                            }
                            if self.is_active_validator()
                                && self.lock_state.height == self.node.latest_height() + 1
                            {
                                self.lock_state.highest_round =
                                    self.lock_state.highest_round.max(qc.round);
                                if self.lock_state.valid_round.is_none_or(|vr| qc.round >= vr) {
                                    self.lock_state.valid_round = Some(qc.round);
                                    self.lock_state.valid_block_hash = Some(qc.block_hash);
                                    self.lock_state.high_qc_json = serde_json::to_string(&qc).ok();
                                    if let Some(st) = self.staged_proposals.get(&qc.block_hash) {
                                        self.lock_state.locked_block_json =
                                            serde_json::to_string(&st.block).ok();
                                    }
                                }
                                self.node.save_bft_lock_state_for_height(&self.lock_state)?;
                            }
                        }
                    }
                    if let Some(staged) = self.staged_proposals.get(&qc.block_hash).cloned() {
                        if staged.roots == qc.roots && staged.manifest_hash == qc.manifest_hash {
                            self.advance_chained_height(staged, qc, out)?;
                            return Ok(());
                        }
                    }
                    // If we haven't received the block body for this Prepare QC yet, keep it in
                    // `high_qc_for_height` and actively request the uncommitted block body from peers.
                    out.push(BftOutboundMsg::NeedBlock {
                        height: self.height,
                    });
                    return Ok(());
                }
                if qc.round == self.round && !self.voted_precommit {
                    if let Some(staged) = self.staged_proposals.get(&qc.block_hash) {
                        if staged.roots == qc.roots && staged.manifest_hash == qc.manifest_hash {
                            self.node.record_bft_vote_durably(
                                self.height,
                                self.round,
                                BftVoteType::PreCommit,
                                qc.block_hash,
                            )?;
                            let (vote_croot, vote_prof) = self.vote_v3_binding_for_height(
                                self.height,
                                staged.active_protocol_version,
                                &self.effective_committee(),
                            );
                            let pc = BftVote::sign_with_signer(
                                self.node.chain_id(),
                                self.node.genesis_hash(),
                                staged.active_protocol_version,
                                vote_croot,
                                vote_prof,
                                self.height,
                                self.round,
                                BftVoteType::PreCommit,
                                qc.block_hash,
                                staged.block.header.timestamp_ms,
                                staged.roots,
                                staged.manifest_hash,
                                None,
                                self.node.validator_signer().as_ref(),
                            )?;
                            self.voted_precommit = true;
                            out.push(BftOutboundMsg::Vote(pc.clone()));
                            self.handle_vote_inner(pc, true, out)?;
                        }
                    }
                }
            }
            BftVoteType::PreCommit => {
                // [A-C02] Monotonic lock update BEFORE emitting Commit vote: never regress `locked_round`
                // and fail closed if a conflicting `block_hash` holds a PreCommit QC at the same round!
                let should_update_lock = match self.lock_state.locked_round {
                    None => true,
                    Some(lr) if qc.round > lr => true,
                    Some(lr) if qc.round == lr => {
                        if let Some(prev_bh) = self.lock_state.locked_block_hash {
                            if prev_bh != qc.block_hash {
                                bail!(
                                    "BFT safety violation: conflicting PreCommit QCs at height {} round {}",
                                    self.height,
                                    qc.round
                                );
                            }
                        }
                        false
                    }
                    Some(_) => false,
                };
                if should_update_lock {
                    self.lock_state.locked_round = Some(qc.round);
                    self.lock_state.locked_block_hash = Some(qc.block_hash);
                    self.lock_state.high_qc_json = serde_json::to_string(&qc).ok();
                    if let Some(staged) = self.staged_proposals.get(&qc.block_hash) {
                        self.lock_state.locked_block_json =
                            serde_json::to_string(&staged.block).ok();
                    }
                    self.node.save_bft_lock_state_for_height(&self.lock_state)?;
                }

                if qc.round == self.round && !self.voted_commit {
                    if let Some(staged) = self.staged_proposals.get(&qc.block_hash) {
                        if staged.roots == qc.roots && staged.manifest_hash == qc.manifest_hash {
                            // CONSENSUS-002: Atomically record Commit WAL + lock WITHOUT writing
                            // height-only `signed_checkpoint_hashes` before CommitQC finalizes!
                            self.node.record_bft_commit_vote_with_lock(
                                self.height,
                                self.round,
                                qc.block_hash,
                                &self.lock_state,
                            )?;
                            let (vote_croot, vote_prof) = self.vote_v3_binding_for_height(
                                self.height,
                                staged.active_protocol_version,
                                &self.effective_committee(),
                            );
                            let cv = BftVote::sign_with_signer(
                                self.node.chain_id(),
                                self.node.genesis_hash(),
                                staged.active_protocol_version,
                                vote_croot,
                                vote_prof,
                                self.height,
                                self.round,
                                BftVoteType::Commit,
                                qc.block_hash,
                                staged.block.header.timestamp_ms,
                                staged.roots,
                                staged.manifest_hash,
                                None,
                                self.node.validator_signer().as_ref(),
                            )?;
                            self.voted_commit = true;
                            out.push(BftOutboundMsg::Vote(cv.clone()));
                            self.handle_vote_inner(cv, true, out)?;
                        }
                    }
                }
            }
            BftVoteType::Commit => {
                // [A-C02] Track verified Commit QC separately from `high_qc_for_height`!
                self.pending_commit_qc = Some(qc);
            }
            BftVoteType::Timeout => {}
        }
        Ok(())
    }

    async fn handle_qc_inner(
        &mut self,
        qc: QuorumCertificate,
        out: &mut Vec<BftOutboundMsg>,
    ) -> Result<()> {
        if qc.height != self.height {
            return Ok(());
        }
        let qc_key = (qc.round, qc.vote_type, qc.statement_key());
        if qc.vote_type != BftVoteType::Commit && self.pool.emitted_qcs.contains(&qc_key) {
            return Ok(());
        }
        let committee = self.effective_committee();
        if !self.verify_qc_for_height(&qc, &committee) {
            return Ok(());
        }
        if qc.vote_type == BftVoteType::Commit {
            // `CONSENSUS-007`: Hold out-of-order `CommitQC(H+1)` pending while `pending_chain` still
            // holds uncommitted `H` instead of attempting a failing commit.
            if qc.height != self.node.latest_height() + 1 {
                self.pending_commit_qc = Some(qc);
                return Ok(());
            }
            // [A-C04] Clone staged proposal rather than removing BEFORE `commit_finalized_block` succeeds!
            if let Some(staged) = self.staged_proposals.get(&qc.block_hash).cloned() {
                self.node.commit_finalized_block(staged, qc).await?;
                let latency = self.height_started_at.elapsed().as_millis() as u64;
                self.stats.commits.fetch_add(1, Ordering::Relaxed);
                self.stats
                    .last_commit_latency_ms
                    .store(latency, Ordering::Relaxed);
                self.reset_for_next_height()?;
            } else {
                // We witnessed a valid Commit QC for our target height but lack the block body -> request catch-up!
                self.pending_commit_qc = Some(qc);
                out.push(BftOutboundMsg::NeedBlock { height: self.height });
            }
            return Ok(());
        }
        self.process_verified_qc_sync(qc, out)?;
        let _ = self.try_finalize_from_pool_inner(out).await?;
        Ok(())
    }

    fn handle_tc(&mut self, tc: TimeoutCertificate) -> Result<()> {
        if tc.height != self.height {
            return Ok(());
        }
        let Some(next_r) = tc.round.checked_add(1) else {
            return Ok(());
        };
        if next_r <= self.round {
            return Ok(());
        }
        let committee = self.effective_committee();
        if self.verify_tc_for_height(&tc, &committee) {
            self.advance_round(next_r, Some(tc))?;
        }
        Ok(())
    }

    async fn try_finalize_from_pool_inner(&mut self, out: &mut Vec<BftOutboundMsg>) -> Result<bool> {
        let committee = self.effective_committee();
        let commit_qc = self
            .pending_commit_qc
            .as_ref()
            .filter(|qc| qc.vote_type == BftVoteType::Commit && qc.height == self.height)
            .cloned()
            .or_else(|| {
                // CONSENSUS-001: Check weighted/unweighted quorum uniformly via `meets_quorum_for_height`!
                // Every constituent vote in `self.pool.votes` was already verified by `vote.verify(...)`
                // (including paired `StateCheckpoint` signatures on Commit votes), so validate `committee_root`
                // here without redundantly re-verifying all `2 * quorum` ML-DSA-65 signatures!
                let ancestors = self.ancestor_proposals();
                let active_params = self
                    .node
                    .active_protocol_params_with_ancestors(self.height, &ancestors);
                for ((_r, vt, _sk), map) in &self.pool.votes {
                    if *vt == BftVoteType::Commit
                        && self.meets_quorum_for_height(self.height, &committee, map.keys())
                    {
                        let votes: Vec<BftVote> = map.values().cloned().collect();
                        if let Ok(qc) = QuorumCertificate::from_votes(&votes) {
                            let (expected_v3_croot, expected_v3_prof) = self
                                .vote_v3_binding_for_height(
                                    self.height,
                                    active_params.protocol_version,
                                    &committee,
                                );
                            let croot_ok = if active_params.protocol_version
                                >= crate::upgrade::PROTOCOL_VERSION_V16_089
                            {
                                qc.committee_root == expected_v3_croot
                                    && qc.profile == expected_v3_prof
                            } else {
                                match qc.committee_root {
                                    None => true,
                                    Some(cr) => {
                                        if active_params.enable_weighted_bft_committee() {
                                            let (seats, _, _, _) =
                                                self.weighted_seats_for_height(self.height);
                                            if !seats.is_empty() {
                                                cr == crate::committee::compute_weighted_committee_root(
                                                    &seats,
                                                )
                                            } else {
                                                cr == crate::bft::compute_committee_root(&committee)
                                            }
                                        } else {
                                            cr == crate::bft::compute_committee_root(&committee)
                                        }
                                    }
                                }
                            };
                            if croot_ok {
                                return Some(qc);
                            }
                        }
                    }
                }
                None
            });
        if let Some(qc) = commit_qc {
            // `CONSENSUS-007`: Attempt direct commit ONLY when `qc.height == latest_height + 1`.
            if qc.height != self.node.latest_height() + 1 {
                self.pending_commit_qc = Some(qc);
                return Ok(false);
            }
            if let Some(staged) = self.staged_proposals.get(&qc.block_hash).cloned() {
                self.node.commit_finalized_block(staged, qc).await?;
                let latency = self.height_started_at.elapsed().as_millis() as u64;
                self.stats.commits.fetch_add(1, Ordering::Relaxed);
                self.stats
                    .last_commit_latency_ms
                    .store(latency, Ordering::Relaxed);
                self.reset_for_next_height()?;
                return Ok(true);
            } else {
                self.pending_commit_qc = Some(qc);
                out.push(BftOutboundMsg::NeedBlock { height: self.height });
            }
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::NodeConfig;
    use crate::upgrade::{ProtocolSchedule, PROTOCOL_VERSION_V10_BFT};
    use fort_state::MemoryStateProvider;
    use fort_vm::FortVm;
    use std::collections::VecDeque;

    fn make_bft_node(kp: PqKeypair, roster: Vec<Address>) -> FortNode {
        let mut cfg = NodeConfig::devnet_default().unwrap();
        cfg.validator_key = kp;
        cfg.trusted_validators = roster;
        cfg.protocol_schedule = ProtocolSchedule::v10_bft_genesis();
        cfg.slot_interval = Duration::from_millis(1);
        FortNode::new(
            cfg,
            Arc::new(MemoryStateProvider::new()),
            FortVm::with_v9_defaults().unwrap(),
        )
    }

    #[tokio::test]
    async fn bft_n1_solo_finalizes_from_block_1_with_certificates_complete() {
        let kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let node = make_bft_node(kp.clone(), vec![kp.address()]);
        let cfg = BftEngineConfig {
            slot_interval: Duration::from_millis(0),
            ..Default::default()
        };
        let mut engine = BftEngine::new(node.clone(), cfg, Arc::new(BftRuntimeStats::default())).unwrap();

        for expected_h in 1..=5u64 {
            let out = engine.tick().await.unwrap();
            assert!(!out.is_empty());
            assert_eq!(node.latest_height(), expected_h);
            assert_eq!(node.finalized_height(), expected_h);
            assert!(node.get_finality_certificate(expected_h).is_some());
        }
        let idx = node.provider().certificate_index().unwrap();
        assert_eq!(idx.first, Some(1));
        assert_eq!(idx.last, Some(5));
        assert_eq!(idx.count, 5);
    }

    #[tokio::test]
    async fn bft_n4_leader_rotation_crash_viewchange_catchup_and_equivocation_exclusion() {
        let kps: Vec<PqKeypair> = (0..4)
            .map(|_| PqKeypair::generate(SigAlg::MlDsa65).unwrap())
            .collect();
        let mut roster: Vec<Address> = kps.iter().map(|k| k.address()).collect();
        roster.sort();

        let mut nodes = Vec::new();
        let mut engines = Vec::new();
        for kp in &kps {
            let n = make_bft_node(kp.clone(), roster.clone());
            let cfg = BftEngineConfig {
                slot_interval: Duration::from_millis(0),
                base_round_timeout: Duration::from_secs(30),
                max_round_timeout: Duration::from_secs(60),
                ..Default::default()
            };
            let eng = BftEngine::new(n.clone(), cfg, Arc::new(BftRuntimeStats::default())).unwrap();
            nodes.push(n);
            engines.push(eng);
        }

        // Helper to deliver broadcast messages among online nodes
        let mut online = [true; 4];
        async fn step_mesh(
            nodes: &[FortNode],
            engines: &mut [BftEngine],
            online: &[bool; 4],
            initial: Vec<(usize, Vec<BftOutboundMsg>)>,
        ) {
            let mut q: VecDeque<(usize, BftOutboundMsg)> = VecDeque::new();
            for (src, msgs) in initial {
                for m in msgs {
                    q.push_back((src, m));
                }
            }
            while let Some((src, msg)) = q.pop_front() {
                match msg {
                    BftOutboundMsg::NeedBlock { height } => {
                        if let Some(blk) = nodes.iter().enumerate().find_map(|(i, n)| {
                            if online[i] { n.get_block(height) } else { None }
                        }) {
                            if online[src] {
                                if let Ok(more) = engines[src].on_message(BftInboundMsg::SyncedBlock(blk)).await {
                                    for mm in more {
                                        q.push_back((src, mm));
                                    }
                                }
                            }
                        }
                    }
                    other => {
                        let inbound = match other {
                            BftOutboundMsg::Proposal(p) => BftInboundMsg::Proposal(p),
                            BftOutboundMsg::Vote(v) => BftInboundMsg::Vote(v),
                            BftOutboundMsg::Qc(qc) => BftInboundMsg::Qc(qc),
                            BftOutboundMsg::TimeoutCert(tc) => BftInboundMsg::TimeoutCert(tc),
                            BftOutboundMsg::Equivocation(e) => BftInboundMsg::Equivocation(e),
                            BftOutboundMsg::NeedBlock { .. } => unreachable!(),
                        };
                        for dst in 0..4 {
                            if dst == src || !online[dst] {
                                continue;
                            }
                            if let Ok(more) = engines[dst].on_message(inbound.clone()).await {
                                for mm in more {
                                    q.push_back((dst, mm));
                                }
                            }
                        }
                    }
                }
            }
        }

        // 1. Produce Blocks 1..=3 with all 4 validators online (rotating leaders, 3-of-4 QCs!)
        for target_h in 1..=3u64 {
            for _ in 0..8 {
                let mut batch = Vec::new();
                for i in 0..4 {
                    if online[i] {
                        batch.push((i, engines[i].tick().await.unwrap()));
                    }
                }
                step_mesh(&nodes, &mut engines, &online, batch).await;
                if nodes.iter().all(|n| n.latest_height() >= target_h) {
                    break;
                }
            }
            for n in &nodes {
                assert_eq!(n.latest_height(), target_h);
                assert_eq!(n.finalized_height(), target_h);
                let cert = n.get_finality_certificate(target_h).unwrap();
                assert!(cert.attestations.len() >= 3);
            }
            // Identical state_root across all 4 nodes
            let r0 = nodes[0].state_roots().unwrap();
            for n in &nodes[1..] {
                assert_eq!(n.state_roots().unwrap(), r0);
            }
        }

        // 2. Kill the deterministic leader for (height = 4, round = 0) -> force timeout view-change to round 1!
        let h4_r0_leader = deterministic_proposer(&roster, 4, 0).unwrap();
        let killed_idx = kps
            .iter()
            .position(|k| k.address() == h4_r0_leader)
            .unwrap();
        online[killed_idx] = false;

        for i in 0..4 {
            if online[i] {
                engines[i].expire_round_timer_for_test();
            }
        }
        for _ in 0..16 {
            let mut batch = Vec::new();
            for i in 0..4 {
                if online[i] {
                    batch.push((i, engines[i].tick().await.unwrap()));
                }
            }
            step_mesh(&nodes, &mut engines, &online, batch).await;
            if (0..4)
                .filter(|&i| online[i])
                .all(|i| nodes[i].latest_height() >= 4)
            {
                break;
            }
        }
        let survivor = (0..4).find(|&i| online[i]).unwrap();
        assert_eq!(nodes[survivor].latest_height(), 4);
        assert_eq!(nodes[survivor].get_block(4).unwrap().header.round, 1);
        assert!(engines[survivor].stats().view_changes.load(Ordering::Relaxed) >= 1);

        // 3. Bring killed node back online & verify QC-driven catch-up to height 5!
        online[killed_idx] = true;
        for _ in 0..12 {
            let mut batch = Vec::new();
            for i in 0..4 {
                batch.push((i, engines[i].tick().await.unwrap()));
            }
            step_mesh(&nodes, &mut engines, &online, batch).await;
            if nodes.iter().all(|n| n.latest_height() >= 5) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        for n in &nodes {
            assert_eq!(n.latest_height(), 5);
            assert_eq!(n.state_roots().unwrap(), nodes[0].state_roots().unwrap());
            let idx = n.provider().certificate_index().unwrap();
            assert_eq!(idx.first, Some(1));
            assert_eq!(idx.last, Some(5));
            assert_eq!(idx.count, 5);
        }

        // 4. Inject conflicting double-vote from rogue node `killed_idx` at height 6 -> on-chain exclusion at height 7!
        let rogue_kp = &kps[killed_idx];
        let v_a = BftVote::sign(
            nodes[0].chain_id(),
            nodes[0].genesis_hash(),
            PROTOCOL_VERSION_V10_BFT,
            6,
            0,
            BftVoteType::Prepare,
            [0x11; 32],
            1_700_000_000_000,
            StateRoots::default(),
            [0x22; 32],
            None,
            rogue_kp,
        )
        .unwrap();
        let v_b = BftVote::sign(
            nodes[0].chain_id(),
            nodes[0].genesis_hash(),
            PROTOCOL_VERSION_V10_BFT,
            6,
            0,
            BftVoteType::Prepare,
            [0x99; 32],
            1_700_000_000_000,
            StateRoots::default(),
            [0x22; 32],
            None,
            rogue_kp,
        )
        .unwrap();
        // Deliver both conflicting votes to all honest nodes
        for i in 0..4 {
            if i != killed_idx {
                let _ = engines[i].on_message(BftInboundMsg::Vote(v_a.clone())).await.unwrap();
                let ev_out = engines[i].on_message(BftInboundMsg::Vote(v_b.clone())).await.unwrap();
                assert!(ev_out.iter().any(|m| matches!(m, BftOutboundMsg::Equivocation(_))));
            }
        }
        // Take rogue offline and finalize height 6 + height 7 with remaining 3 honest validators!
        online[killed_idx] = false;
        for _ in 0..24 {
            // If the killed rogue is scheduled to lead the current round, expire honest timers to view-change past it
            let cur_h = engines[(0..4).find(|&i| online[i]).unwrap()].height();
            let cur_r = engines[(0..4).find(|&i| online[i]).unwrap()].round();
            let cur_comm = nodes[(0..4).find(|&i| online[i]).unwrap()].active_committee();
            if deterministic_proposer(&cur_comm, cur_h, cur_r) == Some(rogue_kp.address()) {
                for i in 0..4 {
                    if online[i] {
                        engines[i].expire_round_timer_for_test();
                    }
                }
            }
            let mut batch = Vec::new();
            for i in 0..4 {
                if online[i] {
                    batch.push((i, engines[i].tick().await.unwrap()));
                }
            }
            step_mesh(&nodes, &mut engines, &online, batch).await;
            if (0..4)
                .filter(|&i| online[i])
                .all(|i| nodes[i].latest_height() >= 7)
            {
                break;
            }
        }
        for i in 0..4 {
            if online[i] {
                assert_eq!(nodes[i].latest_height(), 7);
                assert!(nodes[i].excluded_validators().contains(&rogue_kp.address()));
                assert_eq!(nodes[i].active_committee().len(), 3);
                // Block 6 carried the evidence, Block 7 reflects the shrunk 3-validator committee!
                let blk6 = nodes[i].get_block(6).unwrap();
                assert_eq!(blk6.equivocation_evidence.len(), 1);
                assert_eq!(blk6.equivocation_evidence[0].offender(), rogue_kp.address());
            }
        }
    }

    #[tokio::test]
    async fn v060_pass2_audit_regressions_mandatory_qc_double_envelope_and_f_plus_1() {
        let kps: Vec<PqKeypair> = (0..4)
            .map(|_| PqKeypair::generate(SigAlg::MlDsa65).unwrap())
            .collect();
        let mut roster: Vec<Address> = kps.iter().map(|k| k.address()).collect();
        roster.sort();

        // 1. [D-MED-03] effective_quorum_threshold never drops N=2 to 1-of-2
        assert_eq!(crate::upgrade::effective_quorum_threshold(4314, 9, 2), 2);
        assert_eq!(crate::upgrade::effective_quorum_threshold(4314, 9, 3), 2);
        assert_eq!(crate::upgrade::effective_quorum_threshold(4314, 10, 3), 3);
        assert_eq!(crate::upgrade::effective_quorum_threshold(4314, 10, 4), 3);

        // 2. [A-C01] apply_verified_block rejects V10+ BFT block without mandatory Commit bft_qc
        let leader_h1 = deterministic_proposer(&roster, 1, 0).unwrap();
        let leader_idx = kps.iter().position(|k| k.address() == leader_h1).unwrap();
        let leader_node = make_bft_node(kps[leader_idx].clone(), roster.clone());
        let follower_node = make_bft_node(kps[(leader_idx + 1) % 4].clone(), roster.clone());
        let staged = leader_node
            .build_block_proposal(0, 1_700_000_000_000, None, Vec::new())
            .await
            .unwrap();
        assert!(
            follower_node.apply_verified_block(staged.block.clone()).await.is_err(),
            "A-C01: V10+ block without Commit bft_qc must be rejected"
        );
        // [A-M05] PoA produce_block_with_timestamp must be refused on V10+ BFT schedule
        assert!(
            leader_node.produce_block_with_timestamp(1_700_000_000_000).await.is_err(),
            "A-M05: legacy PoA produce_block must be refused under V10+ BFT"
        );

        // 3. [A-C04] Commit vote with empty checkpoint_sig or non-Timeout vote with high_qc_round MUST fail verify()
        let mut bad_commit = BftVote::sign(
            leader_node.chain_id(),
            leader_node.genesis_hash(),
            PROTOCOL_VERSION_V10_BFT,
            1,
            0,
            BftVoteType::Commit,
            [0x33; 32],
            1_700_000_000_000,
            StateRoots::default(),
            [0x44; 32],
            None,
            &kps[0],
        )
        .unwrap();
        assert!(bad_commit.verify(leader_node.chain_id(), leader_node.genesis_hash()));
        bad_commit.sig.checkpoint_sig.clear();
        assert!(
            !bad_commit.verify(leader_node.chain_id(), leader_node.genesis_hash()),
            "A-C04: Commit vote without checkpoint_sig must fail verify"
        );
        let bad_prep = BftVote::sign(
            leader_node.chain_id(),
            leader_node.genesis_hash(),
            PROTOCOL_VERSION_V10_BFT,
            1,
            0,
            BftVoteType::Prepare,
            [0x33; 32],
            1_700_000_000_000,
            StateRoots::default(),
            [0x44; 32],
            Some(0),
            &kps[0],
        )
        .unwrap();
        assert!(
            !bad_prep.verify(leader_node.chain_id(), leader_node.genesis_hash()),
            "A-C04: non-Timeout vote with high_qc_round must fail verify"
        );

        // 4. [A-H02] f + 1 (= 2 for N=4) verified votes at round 3 advance a lagging validator from round 0 -> 3!
        let mut lagging = BftEngine::new(
            follower_node.clone(),
            BftEngineConfig::default(),
            Arc::new(BftRuntimeStats::default()),
        )
        .unwrap();
        assert_eq!(lagging.round(), 0);
        for signer_i in [0usize, 1usize] {
            let tv = BftVote::sign(
                follower_node.chain_id(),
                follower_node.genesis_hash(),
                PROTOCOL_VERSION_V10_BFT,
                1,
                3,
                BftVoteType::Timeout,
                [0u8; 32],
                0,
                StateRoots::default(),
                [0u8; 32],
                None,
                &kps[signer_i],
            )
            .unwrap();
            let _ = lagging.on_message(BftInboundMsg::Vote(tv)).await.unwrap();
        }
        assert_eq!(
            lagging.round(),
            3,
            "A-H02: f+1 verified round-3 votes must catch up lagging validator from round 0 to 3"
        );
    }

    #[tokio::test]
    async fn v076_bft_lagging_validator_pipelined_catchup_and_large_round_gap_convergence() {
        let kps: Vec<PqKeypair> = (0..4)
            .map(|_| PqKeypair::generate(SigAlg::MlDsa65).unwrap())
            .collect();
        let mut roster: Vec<Address> = kps.iter().map(|k| k.address()).collect();
        roster.sort();

        let mut nodes = Vec::new();
        let mut engines = Vec::new();
        for kp in &kps {
            let n = make_bft_node(kp.clone(), roster.clone());
            let cfg = BftEngineConfig {
                slot_interval: Duration::from_millis(0),
                base_round_timeout: Duration::from_secs(30),
                max_round_timeout: Duration::from_secs(60),
                ..Default::default()
            };
            let eng = BftEngine::new(n.clone(), cfg, Arc::new(BftRuntimeStats::default())).unwrap();
            nodes.push(n);
            engines.push(eng);
        }

        // 1. Take validator 0 offline and finalize 6 blocks with validators 1..=3.
        let mut online = [false, true, true, true];
        for target_h in 1..=6u64 {
            for _ in 0..24 {
                let cur_h = engines[1].height();
                let cur_r = engines[1].round();
                if deterministic_proposer(&roster, cur_h, cur_r) == Some(kps[0].address()) {
                    for i in 1..4 {
                        engines[i].expire_round_timer_for_test();
                    }
                }
                let mut q: VecDeque<(usize, BftOutboundMsg)> = VecDeque::new();
                for i in 1..4 {
                    for m in engines[i].tick().await.unwrap() {
                        q.push_back((i, m));
                    }
                }
                while let Some((src, msg)) = q.pop_front() {
                    if let BftOutboundMsg::NeedBlock { height } = msg {
                        if let Some(blk) = (1..4).find_map(|i| nodes[i].get_block(height)) {
                            for mm in engines[src]
                                .on_message(BftInboundMsg::SyncedBlock(blk))
                                .await
                                .unwrap()
                            {
                                q.push_back((src, mm));
                            }
                        }
                        continue;
                    }
                    let inbound = match msg {
                        BftOutboundMsg::Proposal(p) => BftInboundMsg::Proposal(p),
                        BftOutboundMsg::Vote(v) => BftInboundMsg::Vote(v),
                        BftOutboundMsg::Qc(qc) => BftInboundMsg::Qc(qc),
                        BftOutboundMsg::TimeoutCert(tc) => BftInboundMsg::TimeoutCert(tc),
                        BftOutboundMsg::Equivocation(e) => BftInboundMsg::Equivocation(e),
                        BftOutboundMsg::NeedBlock { .. } => unreachable!(),
                    };
                    for dst in 1..4 {
                        if dst != src {
                            for mm in engines[dst].on_message(inbound.clone()).await.unwrap() {
                                q.push_back((dst, mm));
                            }
                        }
                    }
                }
                if (1..4).all(|i| nodes[i].latest_height() >= target_h) {
                    break;
                }
            }
        }
        assert_eq!(nodes[0].latest_height(), 0);
        for i in 1..4 {
            assert_eq!(nodes[i].latest_height(), 6);
        }

        // 2. Deliver ONLY a single future-height TimeoutVote (height 7, round 80 > MAX_BFT_ROUND_AHEAD!)
        // to lagging validator 0 -> must trigger pipelined NeedBlock catch-up all the way from 0 -> 6!
        let tv_h7_r80_v1 = BftVote::sign(
            nodes[1].chain_id(),
            nodes[1].genesis_hash(),
            PROTOCOL_VERSION_V10_BFT,
            7,
            80,
            BftVoteType::Timeout,
            [0u8; 32],
            0,
            StateRoots::default(),
            [0u8; 32],
            None,
            &kps[1],
        )
        .unwrap();
        let mut q: VecDeque<BftOutboundMsg> = engines[0]
            .on_message(BftInboundMsg::Vote(tv_h7_r80_v1.clone()))
            .await
            .unwrap()
            .into();
        while let Some(msg) = q.pop_front() {
            if let BftOutboundMsg::NeedBlock { height } = msg {
                if let Some(blk) = nodes[1].get_block(height) {
                    for mm in engines[0]
                        .on_message(BftInboundMsg::SyncedBlock(blk))
                        .await
                        .unwrap()
                    {
                        q.push_back(mm);
                    }
                }
            }
        }
        assert_eq!(
            nodes[0].latest_height(),
            6,
            "Lagging validator must pipeline NeedBlock catch-up across all 6 blocks from a single future-height TimeoutVote"
        );
        assert_eq!(engines[0].height(), 7);
        assert_eq!(engines[0].round(), 0);

        // 3. Deliver f+1 (= 2) verified TimeoutVotes at round 80 (> MAX_BFT_ROUND_AHEAD = 64!)
        // -> validator 0 must jump cleanly from round 0 -> round 80!
        let tv_h7_r80_v2 = BftVote::sign(
            nodes[2].chain_id(),
            nodes[2].genesis_hash(),
            PROTOCOL_VERSION_V10_BFT,
            7,
            80,
            BftVoteType::Timeout,
            [0u8; 32],
            0,
            StateRoots::default(),
            [0u8; 32],
            None,
            &kps[2],
        )
        .unwrap();
        let _ = engines[0]
            .on_message(BftInboundMsg::Vote(tv_h7_r80_v1))
            .await
            .unwrap();
        let _ = engines[0]
            .on_message(BftInboundMsg::Vote(tv_h7_r80_v2))
            .await
            .unwrap();
        assert_eq!(
            engines[0].round(),
            80,
            "f+1 catch-up must converge across round gaps > MAX_BFT_ROUND_AHEAD (64)"
        );

        // 4. Bring all 4 online and verify height 7 finalizes cleanly even with validators starting at split rounds!
        online[0] = true;
        // Advance engines[1..=3] to split rounds (80, 79, 0) via verified votes / TCs and prove convergence!
        for _ in 0..32 {
            let mut batch: VecDeque<(usize, BftOutboundMsg)> = VecDeque::new();
            for i in 0..4 {
                if online[i] {
                    engines[i].expire_round_timer_for_test();
                    for m in engines[i].tick().await.unwrap() {
                        batch.push_back((i, m));
                    }
                }
            }
            while let Some((src, msg)) = batch.pop_front() {
                if let BftOutboundMsg::NeedBlock { height } = msg {
                    if let Some(blk) = (0..4).find_map(|i| nodes[i].get_block(height)) {
                        for mm in engines[src]
                            .on_message(BftInboundMsg::SyncedBlock(blk))
                            .await
                            .unwrap()
                        {
                            batch.push_back((src, mm));
                        }
                    }
                    continue;
                }
                let inbound = match msg {
                    BftOutboundMsg::Proposal(p) => BftInboundMsg::Proposal(p),
                    BftOutboundMsg::Vote(v) => BftInboundMsg::Vote(v),
                    BftOutboundMsg::Qc(qc) => BftInboundMsg::Qc(qc),
                    BftOutboundMsg::TimeoutCert(tc) => BftInboundMsg::TimeoutCert(tc),
                    BftOutboundMsg::Equivocation(e) => BftInboundMsg::Equivocation(e),
                    BftOutboundMsg::NeedBlock { .. } => unreachable!(),
                };
                for dst in 0..4 {
                    if dst != src {
                        for mm in engines[dst].on_message(inbound.clone()).await.unwrap() {
                            batch.push_back((dst, mm));
                        }
                    }
                }
            }
            if nodes.iter().all(|n| n.latest_height() >= 7) {
                break;
            }
        }
        for n in &nodes {
            assert_eq!(n.latest_height(), 7, "All 4 validators must converge and finalize height 7");
        }
    }

    #[tokio::test]
    async fn bft_v14_chained_hotstuff_pipelining_failover_and_zero_forks() {
        let kps: Vec<PqKeypair> = (0..4)
            .map(|_| PqKeypair::generate(SigAlg::MlDsa65).unwrap())
            .collect();
        let mut roster: Vec<Address> = kps.iter().map(|k| k.address()).collect();
        roster.sort();

        let mut nodes = Vec::new();
        let mut engines = Vec::new();
        for kp in &kps {
            let mut cfg = NodeConfig::devnet_default().unwrap();
            cfg.validator_key = kp.clone();
            cfg.trusted_validators = roster.clone();
            cfg.protocol_schedule = ProtocolSchedule::v14_083_genesis();
            cfg.slot_interval = Duration::from_millis(0);
            let n = FortNode::new(
                cfg,
                Arc::new(MemoryStateProvider::new()),
                FortVm::with_v13_defaults().unwrap(),
            );
            let bcfg = BftEngineConfig {
                slot_interval: Duration::from_millis(0),
                base_round_timeout: Duration::from_secs(30),
                max_round_timeout: Duration::from_secs(60),
                ..Default::default()
            };
            let eng = BftEngine::new(n.clone(), bcfg, Arc::new(BftRuntimeStats::default())).unwrap();
            assert!(eng.is_chained_hotstuff_active());
            nodes.push(n);
            engines.push(eng);
        }

        let mut online = [true; 4];
        async fn pump_chained(
            nodes: &[FortNode],
            engines: &mut [BftEngine],
            online: &[bool; 4],
            initial: Vec<(usize, Vec<BftOutboundMsg>)>,
        ) {
            let mut q: VecDeque<(usize, BftOutboundMsg)> = VecDeque::new();
            for (src, msgs) in initial {
                for m in msgs {
                    q.push_back((src, m));
                }
            }
            while let Some((src, msg)) = q.pop_front() {
                match msg {
                    BftOutboundMsg::NeedBlock { height } => {
                        if let Some(blk) = nodes.iter().enumerate().find_map(|(i, n)| {
                            if online[i] { n.get_block(height) } else { None }
                        }) {
                            if online[src] {
                                if let Ok(more) =
                                    engines[src].on_message(BftInboundMsg::SyncedBlock(blk)).await
                                {
                                    for mm in more {
                                        q.push_back((src, mm));
                                    }
                                }
                            }
                        }
                    }
                    other => {
                        let inbound = match other {
                            BftOutboundMsg::Proposal(p) => BftInboundMsg::Proposal(p),
                            BftOutboundMsg::Vote(v) => BftInboundMsg::Vote(v),
                            BftOutboundMsg::Qc(qc) => BftInboundMsg::Qc(qc),
                            BftOutboundMsg::TimeoutCert(tc) => BftInboundMsg::TimeoutCert(tc),
                            BftOutboundMsg::Equivocation(e) => BftInboundMsg::Equivocation(e),
                            BftOutboundMsg::NeedBlock { .. } => unreachable!(),
                        };
                        for dst in 0..4 {
                            if dst == src || !online[dst] {
                                continue;
                            }
                            if let Ok(more) = engines[dst].on_message(inbound.clone()).await {
                                for mm in more {
                                    q.push_back((dst, mm));
                                }
                            }
                        }
                    }
                }
            }
        }

        // 0. `[CHAOS7-C01]` Regression guard: simulate validators 0 & 1 timing out to round 2 at
        //    height 1 (persisting `highest_round = 2`) BEFORE receiving `PrepareQC(h=1, r=0)`.
        //    `emit_chained_commit_votes` must preserve `highest_round` monotonically and never
        //    abort `Commit(1)` signing or deadlock `pending_chain` at `cur_h = 4`.
        for i in 0..2 {
            nodes[i]
                .save_bft_lock_state(&BftLockState {
                    height: 1,
                    highest_round: 2,
                    locked_round: None,
                    locked_block_hash: None,
                    valid_round: None,
                    valid_block_hash: None,
                    high_qc_json: None,
                    locked_block_json: None,
                    last_tc_json: None,
                })
                .expect("seed pre-timeout highest_round=2");
        }

        // 1. Run Chained HotStuff across all 4 validators to finalize heights 1..=6!
        for _ in 0..40 {
            let mut batch = Vec::new();
            for i in 0..4 {
                if online[i] {
                    batch.push((i, engines[i].tick().await.unwrap()));
                }
            }
            pump_chained(&nodes, &mut engines, &online, batch).await;
            tokio::task::yield_now().await;
            if nodes.iter().all(|n| n.latest_height() >= 6) {
                break;
            }
        }
        for n in &nodes {
            assert!(
                n.latest_height() >= 6,
                "Chained HotStuff must finalize >= 6 blocks, got {}",
                n.latest_height()
            );
            for h in 1..=6u64 {
                let cert = n
                    .get_finality_certificate(h)
                    .expect("standard FinalityCertificate must exist at every height");
                assert!(cert.attestations.len() >= 3);
                let blk = n.get_block(h).unwrap();
                assert_eq!(blk.header.block_hash(), nodes[0].get_block(h).unwrap().header.block_hash());
                assert_eq!(blk.header.state_root, nodes[0].get_block(h).unwrap().header.state_root);
            }
        }

        // 2. Kill the deterministic leader of the next active pipeline height -> verify TC view-change
        //    and continuous Chained HotStuff finalization with 3 surviving validators!
        let target_h = engines[0].height();
        let next_leader = deterministic_proposer(&roster, target_h, 0).unwrap();
        let killed_idx = kps.iter().position(|k| k.address() == next_leader).unwrap();
        online[killed_idx] = false;
        let goal_h = nodes.iter().map(|n| n.latest_height()).max().unwrap() + 4;

        for step in 0..64 {
            if step % 4 == 0 {
                for i in 0..4 {
                    if online[i] {
                        engines[i].expire_round_timer_for_test();
                    }
                }
            }
            let mut batch = Vec::new();
            for i in 0..4 {
                if online[i] {
                    batch.push((i, engines[i].tick().await.unwrap()));
                }
            }
            pump_chained(&nodes, &mut engines, &online, batch).await;
            tokio::task::yield_now().await;
            if (0..4)
                .filter(|&i| online[i])
                .all(|i| nodes[i].latest_height() >= goal_h)
            {
                break;
            }
        }
        for i in 0..4 {
            if online[i] {
                assert!(
                    nodes[i].latest_height() >= goal_h,
                    "Surviving validator {i} must reach height {goal_h}, got {}",
                    nodes[i].latest_height()
                );
            }
        }

        // 3. Bring killed validator back online -> verify full NeedBlock/SyncedBlock catch-up via
        //    unmodified `apply_verified_block` + bit-for-bit state_root parity!
        online[killed_idx] = true;
        let final_goal = goal_h + 3;
        for step in 0..64 {
            if step % 6 == 0 {
                for i in 0..4 {
                    engines[i].expire_round_timer_for_test();
                }
            }
            let mut batch = Vec::new();
            for i in 0..4 {
                batch.push((i, engines[i].tick().await.unwrap()));
            }
            pump_chained(&nodes, &mut engines, &online, batch).await;
            tokio::task::yield_now().await;
            if nodes.iter().all(|n| n.latest_height() >= final_goal) {
                break;
            }
        }
        for h in 1..=final_goal {
            let ref_blk = nodes[0].get_block(h).unwrap();
            for i in 1..4 {
                let blk = nodes[i].get_block(h).unwrap();
                assert_eq!(blk.header.block_hash(), ref_blk.header.block_hash(), "fork at height {h}");
                assert_eq!(blk.header.state_root, ref_blk.header.state_root, "state_root mismatch at height {h}");
            }
        }
        // Verify a brand-new cold follower can replay EVERY Chained HotStuff block from Block 1 via `apply_verified_block`!
        let mut fcfg = NodeConfig::devnet_default().unwrap();
        fcfg.trusted_validators = roster.clone();
        fcfg.protocol_schedule = ProtocolSchedule::v14_083_genesis();
        let follower = FortNode::new(
            fcfg,
            Arc::new(MemoryStateProvider::new()),
            FortVm::with_v13_defaults().unwrap(),
        );
        for h in 1..=final_goal {
            let blk = nodes[0].get_block(h).unwrap();
            follower
                .apply_verified_block(blk)
                .await
                .expect("cold follower apply_verified_block must accept every Chained HotStuff block");
        }
        assert_eq!(follower.latest_height(), final_goal);
        assert_eq!(
            follower.get_block(final_goal).unwrap().header.state_root,
            nodes[0].get_block(final_goal).unwrap().header.state_root
        );

        // 4. `[C-01 / C-02]` Crash-restart mid-pipeline regression test:
        //    Wait until at least one validator has uncommitted `pending_chain` entries, then drop
        //    and reconstruct ALL 4 `BftEngine`s from their durable `MemoryStateProvider`s and verify
        //    they resume cleanly with ZERO monotonicity errors and ZERO forks!
        let pre_restart_h = nodes.iter().map(|n| n.latest_height()).min().unwrap();
        let mut restarted_engines = Vec::new();
        for n in &nodes {
            let bcfg = BftEngineConfig {
                slot_interval: Duration::from_millis(0),
                base_round_timeout: Duration::from_secs(30),
                max_round_timeout: Duration::from_secs(60),
                ..Default::default()
            };
            restarted_engines.push(
                BftEngine::new(n.clone(), bcfg, Arc::new(BftRuntimeStats::default()))
                    .expect("BftEngine::new must succeed after mid-pipeline crash-restart"),
            );
        }
        let post_restart_goal = pre_restart_h + 4;
        for step in 0..128 {
            if step > 0 && step % 8 == 0 {
                for i in 0..4 {
                    restarted_engines[i].expire_round_timer_for_test();
                }
            }
            let mut batch = Vec::new();
            for i in 0..4 {
                batch.push((
                    i,
                    restarted_engines[i]
                        .tick()
                        .await
                        .expect("tick after crash-restart must never hit lock monotonicity error"),
                ));
            }
            pump_chained(&nodes, &mut restarted_engines, &[true; 4], batch).await;
            tokio::task::yield_now().await;
            if nodes.iter().all(|n| n.latest_height() >= post_restart_goal) {
                break;
            }
        }
        for i in 0..4 {
            assert!(
                nodes[i].latest_height() >= post_restart_goal,
                "restarted validator {i} must advance to {post_restart_goal}, got {}",
                nodes[i].latest_height()
            );
        }
        for h in 1..=post_restart_goal {
            let ref_blk = nodes[0].get_block(h).unwrap();
            for i in 1..4 {
                assert_eq!(
                    nodes[i].get_block(h).unwrap().header.block_hash(),
                    ref_blk.header.block_hash(),
                    "fork after crash-restart at height {h}"
                );
            }
        }
    }

    #[tokio::test]
    async fn bft_chained_v14_idle_heartbeat_suppresses_empty_blocks_and_spurious_view_changes() {
        let kps: Vec<PqKeypair> = (0..4)
            .map(|_| PqKeypair::generate(SigAlg::MlDsa65).unwrap())
            .collect();
        let mut roster: Vec<Address> = kps.iter().map(|k| k.address()).collect();
        roster.sort();

        let mut nodes = Vec::new();
        let mut engines = Vec::new();
        for kp in &kps {
            let mut cfg = NodeConfig::devnet_default().unwrap();
            cfg.validator_key = kp.clone();
            cfg.trusted_validators = roster.clone();
            cfg.protocol_schedule = ProtocolSchedule::v14_083_genesis();
            cfg.slot_interval = Duration::from_millis(0);
            let n = FortNode::new(
                cfg,
                Arc::new(MemoryStateProvider::new()),
                FortVm::with_v13_defaults().unwrap(),
            );
            let bcfg = BftEngineConfig {
                slot_interval: Duration::from_millis(0),
                base_round_timeout: Duration::from_secs(30),
                max_round_timeout: Duration::from_secs(60),
                produce_empty_blocks: true,
                empty_block_interval: Some(Duration::from_secs(60)),
                ..Default::default()
            };
            let eng = BftEngine::new(n.clone(), bcfg, Arc::new(BftRuntimeStats::default())).unwrap();
            assert!(eng.is_chained_hotstuff_active());
            nodes.push(n);
            engines.push(eng);
        }

        async fn pump_all(
            nodes: &[FortNode],
            engines: &mut [BftEngine],
            online: &[bool; 4],
            initial: Vec<(usize, Vec<BftOutboundMsg>)>,
        ) {
            let mut q: VecDeque<(usize, BftOutboundMsg)> = VecDeque::new();
            for (src, msgs) in initial {
                for m in msgs {
                    q.push_back((src, m));
                }
            }
            while let Some((src, msg)) = q.pop_front() {
                if !online[src] {
                    continue;
                }
                if let BftOutboundMsg::NeedBlock { height } = msg {
                    if let Some(blk) = (0..4).find_map(|i| {
                        if online[i] {
                            nodes[i].get_block(height).or_else(|| nodes[i].get_pending_bft_block(height))
                        } else {
                            None
                        }
                    }) {
                        for mm in engines[src]
                            .on_message(BftInboundMsg::SyncedBlock(blk))
                            .await
                            .unwrap()
                        {
                            q.push_back((src, mm));
                        }
                    }
                    continue;
                }
                let inbound = match msg {
                    BftOutboundMsg::Proposal(p) => BftInboundMsg::Proposal(p),
                    BftOutboundMsg::Vote(v) => BftInboundMsg::Vote(v),
                    BftOutboundMsg::Qc(qc) => BftInboundMsg::Qc(qc),
                    BftOutboundMsg::TimeoutCert(tc) => BftInboundMsg::TimeoutCert(tc),
                    BftOutboundMsg::Equivocation(e) => BftInboundMsg::Equivocation(e),
                    BftOutboundMsg::NeedBlock { .. } => unreachable!(),
                };
                for dst in 0..4 {
                    if dst != src && online[dst] {
                        for mm in engines[dst].on_message(inbound.clone()).await.unwrap() {
                            q.push_back((dst, mm));
                        }
                    }
                }
            }
        }

        let all_online = [true; 4];

        // 1. Bootstrap Block 1 + confirming child Block 2 -> commits Block 1 immediately,
        //    leaving empty Block 2 in `pending_chain` and advancing all engines to height 3.
        for _ in 0..16 {
            let mut batch = Vec::new();
            for i in 0..4 {
                batch.push((i, engines[i].tick().await.unwrap()));
            }
            pump_all(&nodes, &mut engines, &all_online, batch).await;
            tokio::task::yield_now().await;
            if nodes.iter().all(|n| n.latest_height() == 1)
                && engines.iter().all(|e| e.height() == 3)
            {
                break;
            }
        }
        assert!(nodes.iter().all(|n| n.latest_height() == 1));
        assert!(engines.iter().all(|e| e.height() == 3));

        // 2. While idle (< 60s empty_block_interval), even after expiring the round timer repeatedly,
        //    MUST produce ZERO empty blocks and ZERO spurious view-changes / Timeout votes!
        for _ in 0..5 {
            for i in 0..4 {
                engines[i].expire_round_timer_for_test();
                let msgs = engines[i].tick().await.unwrap();
                assert!(
                    msgs.is_empty(),
                    "idle validator {i} emitted unexpected BFT messages before 60s heartbeat: {}",
                    msgs.len()
                );
            }
        }
        assert!(nodes.iter().all(|n| n.latest_height() == 1), "no empty block while idle");
        assert!(
            engines.iter().all(|e| e.stats().snapshot().2 == 0),
            "zero spurious view-changes while idle"
        );

        // 3. Advance height timer past 60s empty_block_interval -> exactly ONE heartbeat block
        //    (height 3) proposes and commits height 2, with ZERO view-changes, then goes quiet!
        for i in 0..4 {
            engines[i].backdate_height_timer_for_test(Duration::from_secs(61));
        }
        for _ in 0..12 {
            let mut batch = Vec::new();
            for i in 0..4 {
                batch.push((i, engines[i].tick().await.unwrap()));
            }
            pump_all(&nodes, &mut engines, &all_online, batch).await;
            tokio::task::yield_now().await;
            if nodes.iter().all(|n| n.latest_height() == 2)
                && engines.iter().all(|e| e.height() == 4)
            {
                break;
            }
        }
        assert!(nodes.iter().all(|n| n.latest_height() == 2), "heartbeat must commit height 2");
        assert!(engines.iter().all(|e| e.height() == 4), "heartbeat must advance only 1 height");
        assert!(
            engines.iter().all(|e| e.stats().snapshot().2 == 0),
            "healthy heartbeat must have zero view-changes"
        );
        // Confirm cluster returns cleanly to idle right after the heartbeat
        for i in 0..4 {
            engines[i].expire_round_timer_for_test();
            assert!(
                engines[i].tick().await.unwrap().is_empty(),
                "validator {i} must return to idle immediately after single heartbeat"
            );
        }

        // 4. Verify dead-leader view-change STILL recovers cleanly once the next 60s heartbeat is due!
        let next_leader = deterministic_proposer(&roster, 4, 0).unwrap();
        let dead_idx = (0..4).find(|&i| nodes[i].validator_address() == next_leader).unwrap();
        let mut online = [true; 4];
        online[dead_idx] = false;

        for i in 0..4 {
            if online[i] {
                engines[i].backdate_height_timer_for_test(Duration::from_secs(61));
            }
        }
        for step in 0..16 {
            let mut batch = Vec::new();
            for i in 0..4 {
                if online[i] {
                    if step == 1 {
                        engines[i].expire_round_timer_for_test();
                    }
                    batch.push((i, engines[i].tick().await.unwrap()));
                }
            }
            pump_all(&nodes, &mut engines, &online, batch).await;
            tokio::task::yield_now().await;
            if (0..4).filter(|&i| online[i]).all(|i| nodes[i].latest_height() == 3) {
                break;
            }
        }
        for i in 0..4 {
            if online[i] {
                assert_eq!(
                    nodes[i].latest_height(),
                    3,
                    "surviving validator {i} must view-change past dead heartbeat leader and commit height 3"
                );
            }
        }
    }

    #[tokio::test]
    async fn consensus_001_9_step_partition_restart_attack_refuses_stale_qc_and_1phase_lock_replacement() {
        use crate::upgrade::PROTOCOL_VERSION_V16_089;
        let kps: Vec<PqKeypair> = (0..4)
            .map(|_| PqKeypair::generate(SigAlg::MlDsa65).unwrap())
            .collect();
        let mut roster: Vec<Address> = kps.iter().map(|k| k.address()).collect();
        roster.sort();

        // Map kps ordered by roster so indices are deterministic.
        let mut ordered_kps = Vec::new();
        for addr in &roster {
            let kp = kps.iter().find(|k| k.address() == *addr).unwrap().clone();
            ordered_kps.push(kp);
        }

        let make_v16_node = |kp: PqKeypair| {
            let mut cfg = NodeConfig::devnet_default().unwrap();
            cfg.validator_key = kp;
            cfg.trusted_validators = roster.clone();
            cfg.protocol_schedule = ProtocolSchedule::v16_089_genesis();
            cfg.slot_interval = Duration::from_millis(0);
            FortNode::new(
                cfg,
                Arc::new(MemoryStateProvider::new()),
                FortVm::with_v13_defaults().unwrap(),
            )
        };
        let nodes: Vec<FortNode> = ordered_kps.iter().cloned().map(make_v16_node).collect();
        let mut engines: Vec<BftEngine> = nodes
            .iter()
            .map(|n| {
                BftEngine::new(
                    n.clone(),
                    BftEngineConfig {
                        slot_interval: Duration::from_millis(0),
                        base_round_timeout: Duration::from_secs(30),
                        max_round_timeout: Duration::from_secs(60),
                        ..Default::default()
                    },
                    Arc::new(BftRuntimeStats::default()),
                )
                .unwrap()
            })
            .collect();

        // Step 1: At (H=1, r=0), leader(1, 0) proposes B_A; {V0, V1, V2} vote Prepare(1, 0, B_A);
        // Byzantine V3 collects & withholds PrepareQC(1, 0, B_A).
        let leader0_idx = roster
            .iter()
            .position(|&a| Some(a) == deterministic_proposer(&roster, 1, 0))
            .unwrap();
        let prop0_msgs = engines[leader0_idx].tick().await.unwrap();
        let env_a = prop0_msgs
            .iter()
            .find_map(|m| match m {
                BftOutboundMsg::Proposal(p) => Some(p.clone()),
                _ => None,
            })
            .expect("round 0 leader must emit Proposal B_A");
        let bh_a = env_a.block.header.block_hash();

        let mut prep_votes_a = Vec::new();
        for m in &prop0_msgs {
            if let BftOutboundMsg::Vote(v) = m {
                if v.vote_type == BftVoteType::Prepare {
                    prep_votes_a.push(v.clone());
                }
            }
        }
        // Deliver Proposal B_A to other honest validators {0, 1, 2} (keeping V3 as Byzantine = idx 3, or idx != leader0_idx).
        let byz_idx = if leader0_idx == 3 { 2 } else { 3 };
        let honest_idxs: Vec<usize> = (0..4).filter(|&i| i != byz_idx).collect();
        for &i in &honest_idxs {
            if i != leader0_idx {
                let msgs = engines[i]
                    .on_message(BftInboundMsg::Proposal(env_a.clone()))
                    .await
                    .unwrap();
                for m in msgs {
                    if let BftOutboundMsg::Vote(v) = m {
                        if v.vote_type == BftVoteType::Prepare {
                            prep_votes_a.push(v);
                        }
                    }
                }
            }
        }
        assert_eq!(prep_votes_a.len(), 3);
        let prepare_qc_a = QuorumCertificate::from_votes(&prep_votes_a).unwrap();

        // Step 2: Honest validators time out to (H=1, r=1) unlocked!
        let mut tvotes = Vec::new();
        for &i in &honest_idxs {
            engines[i].expire_round_timer_for_test();
            for m in engines[i].tick().await.unwrap() {
                if let BftOutboundMsg::Vote(v) = m {
                    if v.vote_type == BftVoteType::Timeout {
                        tvotes.push(v);
                    }
                }
            }
        }
        let tc0 = TimeoutCertificate {
            chain_id: nodes[0].chain_id(),
            genesis_hash: nodes[0].genesis_hash(),
            protocol_version: PROTOCOL_VERSION_V16_089,
            height: 1,
            round: 0,
            votes: tvotes,
        };
        for &i in &honest_idxs {
            let _ = engines[i]
                .on_message(BftInboundMsg::TimeoutCert(tc0.clone()))
                .await
                .unwrap();
            assert_eq!(engines[i].round(), 1);
            assert!(
                !engines[i].staged_proposals.contains_key(&bh_a),
                "CONSENSUS-001: advance_round must purge unlocked prior-round proposal B_A"
            );
        }

        // Step 3: At (H=1, r=1), construct distinct B_B and form PrepareQC(1, 1, B_B).
        let leader1_idx = roster
            .iter()
            .position(|&a| Some(a) == deterministic_proposer(&roster, 1, 1))
            .unwrap();
        let staged_b = nodes[leader1_idx]
            .build_block_proposal(1, 1_700_000_099_000, None, vec![])
            .await
            .unwrap();
        let env_b = BftProposalEnvelope::sign_with_signer(
            1,
            1,
            staged_b.block.clone(),
            None,
            Some(tc0.clone()),
            nodes[0].genesis_hash(),
            nodes[leader1_idx].validator_signer().as_ref(),
        )
        .unwrap();
        let bh_b = env_b.block.header.block_hash();
        assert_ne!(bh_a, bh_b);

        // Step 4: Byzantine delivers withheld round-0 PrepareQC(1, 0, B_A) to honest nodes at round 1:
        // Honest nodes MUST refuse advancing pipeline onto stale round-0 PrepareQC!
        for &i in &honest_idxs {
            let _ = engines[i]
                .on_message(BftInboundMsg::Qc(prepare_qc_a.clone()))
                .await
                .unwrap();
            assert_eq!(
                engines[i].height(),
                1,
                "CONSENSUS-001: node at round 1 must NOT advance pipeline on stale round-0 PrepareQC"
            );
        }

        // Steps 5-9: Now test durable Commit-stage lock on a partitioned node V1 across restart vs PrepareQC(1, 1, B_B):
        let v1_idx = honest_idxs[1];
        let v1_node = make_v16_node(kps[v1_idx].clone());
        let commit_lock = BftLockState {
            height: 1,
            highest_round: 0,
            locked_round: Some(0),
            locked_block_hash: Some(bh_a),
            valid_round: Some(0),
            valid_block_hash: Some(bh_a),
            high_qc_json: serde_json::to_string(&prepare_qc_a).ok(),
            locked_block_json: serde_json::to_string(&env_a.block).ok(),
            last_tc_json: None,
        };
        v1_node
            .record_bft_commit_vote_with_lock(1, 0, bh_a, &commit_lock)
            .unwrap();

        // Build PrepareQC(1, 1, B_B) signed by {v1_idx, honest_idxs[2], byz_idx}
        let params = v1_node.active_protocol_params(1);
        let sel = v1_node.selected_weighted_committee();
        let croot = if !sel.seats.is_empty() {
            crate::committee::compute_weighted_committee_root(&sel.seats)
        } else {
            crate::bft::compute_committee_root(&roster)
        };
        let prof = params.consensus_profile_digest();
        let prep_votes_b: Vec<BftVote> = [v1_idx, honest_idxs[2], byz_idx]
            .iter()
            .map(|&idx| {
                BftVote::sign_with_signer(
                    v1_node.chain_id(),
                    v1_node.genesis_hash(),
                    PROTOCOL_VERSION_V16_089,
                    Some(croot),
                    Some(prof),
                    1,
                    1,
                    BftVoteType::Prepare,
                    bh_b,
                    staged_b.block.header.timestamp_ms,
                    staged_b.roots,
                    staged_b.manifest_hash,
                    None,
                    nodes[idx].validator_signer().as_ref(),
                )
                .unwrap()
            })
            .collect();
        let prepare_qc_b = QuorumCertificate::from_votes(&prep_votes_b).unwrap();

        // Restart V1's BftEngine from durable lock state `(0, bh_a)`
        let mut restarted_v1 = BftEngine::new(
            v1_node.clone(),
            BftEngineConfig {
                slot_interval: Duration::from_millis(0),
                ..Default::default()
            },
            Arc::new(BftRuntimeStats::default()),
        )
        .unwrap();
        assert_eq!(restarted_v1.lock_state.locked_block_hash, Some(bh_a));

        // First, a same-round (`r=0 <= locked_round=0`) conflicting `PrepareQC(1, 0, B_B)` MUST
        // be refused by locked `restarted_v1` (safety: cannot unlock without strictly higher round!).
        let same_round_votes_b: Vec<BftVote> = [v1_idx, honest_idxs[2], byz_idx]
            .iter()
            .map(|&idx| {
                BftVote::sign_with_signer(
                    v1_node.chain_id(),
                    v1_node.genesis_hash(),
                    PROTOCOL_VERSION_V16_089,
                    Some(croot),
                    Some(prof),
                    1,
                    0,
                    BftVoteType::Prepare,
                    bh_b,
                    staged_b.block.header.timestamp_ms,
                    staged_b.roots,
                    staged_b.manifest_hash,
                    None,
                    nodes[idx].validator_signer().as_ref(),
                )
                .unwrap()
            })
            .collect();
        let same_round_qc_b = QuorumCertificate::from_votes(&same_round_votes_b).unwrap();
        let _ = restarted_v1
            .on_message(BftInboundMsg::Qc(same_round_qc_b))
            .await
            .unwrap();
        assert_eq!(
            restarted_v1.height(),
            1,
            "CONSENSUS-001 safety: locked V1 must refuse conflicting PrepareQC at round <= locked_round"
        );

        // Next, deliver Proposal(1, 1, B_B) and strictly higher-round PrepareQC(1, 1, B_B) (`1 > 0`):
        // Per `CONSENSUS-001` liveness fix, restarted V1 MUST unlock on verified higher-round
        // `PrepareQC(1, 1, B_B)` and advance the Chained HotStuff pipeline to height 2 (avoiding
        // permanent liveness deadlock when a Byzantine node drops offline after forming PrepareQC)!
        let _ = restarted_v1
            .on_message(BftInboundMsg::Proposal(env_b))
            .await
            .unwrap();
        let _ = restarted_v1
            .on_message(BftInboundMsg::Qc(prepare_qc_b.clone()))
            .await
            .unwrap();
        assert_eq!(
            restarted_v1.height(),
            2,
            "CONSENSUS-001 liveness: locked V1 must unlock and advance pipeline on verified strictly higher-round PrepareQC(1, 1, B_B)"
        );

        // And node.rs:verify_bft_lock_replacement MUST STILL forbid replacing a durable Commit-stage
        // lock (0, bh_a) with a bare 1-phase PrepareQC(1, 1, bh_b) (requires PreCommitQC)!
        let illegal_replace_lock = BftLockState {
            height: 1,
            highest_round: 1,
            locked_round: Some(1),
            locked_block_hash: Some(bh_b),
            valid_round: Some(1),
            valid_block_hash: Some(bh_b),
            high_qc_json: serde_json::to_string(&prepare_qc_b).ok(),
            locked_block_json: None,
            last_tc_json: None,
        };
        assert!(
            v1_node
                .record_bft_commit_vote_with_lock(1, 1, bh_b, &illegal_replace_lock)
                .is_err(),
            "CONSENSUS-001: must forbid overwriting durable Commit-stage lock with bare 1-phase PrepareQC"
        );
    }

    #[tokio::test]
    async fn consensus_002_bogus_profile_and_committee_root_votes_cannot_poison_quorum_v14_to_v17() {
        use crate::upgrade::{
            PROTOCOL_VERSION_V14_083, PROTOCOL_VERSION_V15_088, PROTOCOL_VERSION_V16_089,
            PROTOCOL_VERSION_V17_090,
        };
        for proto in [
            PROTOCOL_VERSION_V14_083,
            PROTOCOL_VERSION_V15_088,
            PROTOCOL_VERSION_V16_089,
            PROTOCOL_VERSION_V17_090,
        ] {
            let kps: Vec<PqKeypair> = (0..4)
                .map(|_| PqKeypair::generate(SigAlg::MlDsa65).unwrap())
                .collect();
            let mut roster: Vec<Address> = kps.iter().map(|k| k.address()).collect();
            roster.sort();

            let sched = match proto {
                PROTOCOL_VERSION_V14_083 => ProtocolSchedule::v14_083_genesis(),
                PROTOCOL_VERSION_V15_088 => ProtocolSchedule::v15_088_genesis(),
                PROTOCOL_VERSION_V16_089 => ProtocolSchedule::v16_089_genesis(),
                _ => ProtocolSchedule::v17_090_genesis(),
            };
            let mut nodes = Vec::new();
            let mut engines = Vec::new();
            for kp in &kps {
                let mut cfg = NodeConfig::devnet_default().unwrap();
                cfg.validator_key = kp.clone();
                cfg.trusted_validators = roster.clone();
                cfg.protocol_schedule = sched.clone();
                cfg.slot_interval = Duration::from_millis(0);
                let n = FortNode::new(
                    cfg,
                    Arc::new(MemoryStateProvider::new()),
                    FortVm::with_v13_defaults().unwrap(),
                );
                let eng = BftEngine::new(
                    n.clone(),
                    BftEngineConfig {
                        slot_interval: Duration::from_millis(0),
                        empty_block_interval: Some(Duration::from_millis(50)),
                        base_round_timeout: Duration::from_secs(30),
                        max_round_timeout: Duration::from_secs(60),
                        ..Default::default()
                    },
                    Arc::new(BftRuntimeStats::default()),
                )
                .unwrap();
                nodes.push(n);
                engines.push(eng);
            }

            // Pick 1 Byzantine validator (`byz_idx`) that injects bogus-profile Prepare(h=1)
            // and bogus-(committee_root, profile) Commit(h=1) votes into the 3 honest nodes' pools!
            let h1_leader = deterministic_proposer(&roster, 1, 0).unwrap();
            let h1_leader_idx = kps
                .iter()
                .position(|k| k.address() == h1_leader)
                .unwrap();
            let byz_idx = kps
                .iter()
                .position(|k| k.address() != h1_leader)
                .unwrap();
            let staged1 = nodes[h1_leader_idx]
                .build_block_proposal(0, 1_700_000_001_000, None, vec![])
                .await
                .unwrap();
            let bogus_croot = [0xFA; 32];
            let bogus_prof = [0xFB; 32];
            let bogus_prep = BftVote::sign_with_signer(
                nodes[byz_idx].chain_id(),
                nodes[byz_idx].genesis_hash(),
                proto,
                Some(bogus_croot),
                Some(bogus_prof),
                1,
                0,
                BftVoteType::Prepare,
                staged1.block.header.block_hash(),
                staged1.block.header.timestamp_ms,
                staged1.roots,
                staged1.manifest_hash,
                None,
                nodes[byz_idx].validator_signer().as_ref(),
            )
            .unwrap();
            let bogus_commit = BftVote::sign_with_signer(
                nodes[byz_idx].chain_id(),
                nodes[byz_idx].genesis_hash(),
                proto,
                Some(bogus_croot),
                Some(bogus_prof),
                1,
                0,
                BftVoteType::Commit,
                staged1.block.header.block_hash(),
                staged1.block.header.timestamp_ms,
                staged1.roots,
                staged1.manifest_hash,
                None,
                nodes[byz_idx].validator_signer().as_ref(),
            )
            .unwrap();
            for i in 0..4 {
                if i != byz_idx {
                    let _ = engines[i]
                        .on_message(BftInboundMsg::Vote(bogus_prep.clone()))
                        .await
                        .unwrap();
                    let _ = engines[i]
                        .on_message(BftInboundMsg::Vote(bogus_commit.clone()))
                        .await
                        .unwrap();
                }
            }

            // Now run the 3 honest validators: they MUST form QCs and finalize height >= 2 cleanly!
            for step in 0..80u64 {
                if step > 0 && step % 6 == 0 {
                    for i in 0..4 {
                        if i != byz_idx {
                            engines[i].expire_round_timer_for_test();
                        }
                    }
                }
                let mut q: VecDeque<(usize, BftOutboundMsg)> = VecDeque::new();
                for i in 0..4 {
                    if i != byz_idx {
                        for m in engines[i].tick().await.unwrap() {
                            q.push_back((i, m));
                        }
                    }
                }
                while let Some((src, msg)) = q.pop_front() {
                    if let BftOutboundMsg::NeedBlock { height } = msg {
                        if let Some(blk) = (0..4)
                            .filter(|&i| i != byz_idx)
                            .find_map(|i| nodes[i].get_block(height))
                        {
                            for mm in engines[src]
                                .on_message(BftInboundMsg::SyncedBlock(blk))
                                .await
                                .unwrap()
                            {
                                q.push_back((src, mm));
                            }
                        }
                        continue;
                    }
                    let inbound = match msg {
                        BftOutboundMsg::Proposal(p) => BftInboundMsg::Proposal(p),
                        BftOutboundMsg::Vote(v) => BftInboundMsg::Vote(v),
                        BftOutboundMsg::Qc(qc) => BftInboundMsg::Qc(qc),
                        BftOutboundMsg::TimeoutCert(tc) => BftInboundMsg::TimeoutCert(tc),
                        BftOutboundMsg::Equivocation(e) => BftInboundMsg::Equivocation(e),
                        BftOutboundMsg::NeedBlock { .. } => unreachable!(),
                    };
                    for dst in 0..4 {
                        if dst != src && dst != byz_idx {
                            for mm in engines[dst].on_message(inbound.clone()).await.unwrap() {
                                q.push_back((dst, mm));
                            }
                        }
                    }
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
                if (0..4).filter(|&i| i != byz_idx).all(|i| nodes[i].latest_height() >= 2) {
                    break;
                }
            }
            for i in 0..4 {
                if i != byz_idx {
                    assert!(
                        nodes[i].latest_height() >= 2,
                        "CONSENSUS-002: V{proto} honest validator {i} stalled after bogus profile/croot injection (height={})",
                        nodes[i].latest_height()
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn consensus_007_out_of_order_commit_qc_keeps_tick_healthy_while_pending_chain_uncommitted() {
        let kps: Vec<PqKeypair> = (0..4)
            .map(|_| PqKeypair::generate(SigAlg::MlDsa65).unwrap())
            .collect();
        let mut roster: Vec<Address> = kps.iter().map(|k| k.address()).collect();
        roster.sort();

        let make_v16_node = |kp: PqKeypair| {
            let mut cfg = NodeConfig::devnet_default().unwrap();
            cfg.validator_key = kp;
            cfg.trusted_validators = roster.clone();
            cfg.protocol_schedule = ProtocolSchedule::v16_089_genesis();
            cfg.slot_interval = Duration::from_millis(0);
            FortNode::new(
                cfg,
                Arc::new(MemoryStateProvider::new()),
                FortVm::with_v13_defaults().unwrap(),
            )
        };
        let nodes: Vec<FortNode> = kps.iter().cloned().map(make_v16_node).collect();
        let mut eng0 = BftEngine::new(
            nodes[0].clone(),
            BftEngineConfig {
                slot_interval: Duration::from_millis(0),
                base_round_timeout: Duration::from_millis(10),
                max_round_timeout: Duration::from_millis(20),
                ..Default::default()
            },
            Arc::new(BftRuntimeStats::default()),
        )
        .unwrap();

        let prop1_addr = deterministic_proposer(&roster, 1, 0).unwrap();
        let prop1_idx = kps.iter().position(|k| k.address() == prop1_addr).unwrap();
        let staged1 = nodes[prop1_idx]
            .build_block_proposal(0, 1_700_000_001_000, None, vec![])
            .await
            .unwrap();
        let params1 = nodes[0].active_protocol_params(1);
        let sel = nodes[0].selected_weighted_committee();
        let croot = if !sel.seats.is_empty() {
            crate::committee::compute_weighted_committee_root(&sel.seats)
        } else {
            crate::bft::compute_committee_root(&roster)
        };
        let prof1 = params1.consensus_profile_digest();
        let prep_votes1: Vec<BftVote> = kps[..3]
            .iter()
            .map(|kp| {
                let s = fort_crypto::LocalKeypairSigner::new(kp.clone());
                BftVote::sign_with_signer(
                    nodes[0].chain_id(),
                    nodes[0].genesis_hash(),
                    params1.protocol_version,
                    Some(croot),
                    Some(prof1),
                    1,
                    0,
                    BftVoteType::Prepare,
                    staged1.block.header.block_hash(),
                    staged1.block.header.timestamp_ms,
                    staged1.roots,
                    staged1.manifest_hash,
                    None,
                    &s,
                )
                .unwrap()
            })
            .collect();
        let pqc1 = QuorumCertificate::from_votes(&prep_votes1).unwrap();
        let mut out_dummy = Vec::new();
        eng0.advance_chained_height(staged1, pqc1.clone(), &mut out_dummy)
            .unwrap();
        assert_eq!(nodes[0].latest_height(), 0);
        assert_eq!(eng0.height(), 2);

        // Deliver out-of-order CommitQC(height=2) while height=1 is still uncommitted in pending_chain!
        let prop2_addr = deterministic_proposer(&roster, 2, 0).unwrap();
        let prop2_idx = kps.iter().position(|k| k.address() == prop2_addr).unwrap();
        let staged2 = nodes[prop2_idx]
            .build_block_proposal_with_ancestors(
                0,
                1_700_000_002_000,
                Some(pqc1.commit_statement_hash()),
                vec![],
                &eng0.ancestor_proposals(),
            )
            .await
            .unwrap();
        eng0.staged_proposals
            .insert(staged2.block.header.block_hash(), staged2.clone());
        let commit_votes2: Vec<BftVote> = kps[..3]
            .iter()
            .map(|kp| {
                let s = fort_crypto::LocalKeypairSigner::new(kp.clone());
                BftVote::sign_with_signer(
                    nodes[0].chain_id(),
                    nodes[0].genesis_hash(),
                    params1.protocol_version,
                    Some(croot),
                    Some(prof1),
                    2,
                    0,
                    BftVoteType::Commit,
                    staged2.block.header.block_hash(),
                    staged2.block.header.timestamp_ms,
                    staged2.roots,
                    staged2.manifest_hash,
                    None,
                    &s,
                )
                .unwrap()
            })
            .collect();
        let commit_qc2 = QuorumCertificate::from_votes(&commit_votes2).unwrap();
        // Must NOT error!
        eng0.on_message(BftInboundMsg::Qc(commit_qc2)).await.unwrap();
        eng0.proposed_in_round = true;
        eng0.expire_round_timer_for_test();
        let tick_out = eng0.tick().await.expect("CONSENSUS-007: tick() must remain Ok with out-of-order CommitQC(H+1)");
        assert!(
            tick_out.iter().any(|m| matches!(m, BftOutboundMsg::Qc(q) if q.height == 1)),
            "tick() must continue rebroadcasting pending height 1 QC"
        );
    }

    #[tokio::test]
    async fn chained_hotstuff_split_tc_and_prepare_qc_converges_without_deadlock() {
        // Reproduces the 2-vs-2 Chained HotStuff liveness split:
        // V0 & V1 advance to height 2 on PrepareQC(1, 0, B), while V2 & V3 advance to (1, 1)
        // on TC(1, 0). Delivering TC(1, 0) to V0 & V1 MUST roll back their unconfirmed unlocked
        // tail entry so all 4 validators rejoin (1, 1) with PrepareQC(1, 0, B), form
        // PrepareQC(1, 1, B), and advance together to height 2 with zero equivocations.
        let kps: Vec<PqKeypair> = (0..4u8)
            .map(|i| PqKeypair::from_seed(SigAlg::MlDsa65, &[0x91u8.wrapping_add(i); 32]).unwrap())
            .collect();
        let mut roster: Vec<Address> = kps.iter().map(|k| k.address()).collect();
        roster.sort();

        let make_v16_node = |kp: PqKeypair| {
            let mut cfg = NodeConfig::devnet_default().unwrap();
            cfg.validator_key = kp;
            cfg.trusted_validators = roster.clone();
            cfg.protocol_schedule = ProtocolSchedule::v16_089_genesis();
            cfg.slot_interval = Duration::from_millis(0);
            FortNode::new(
                cfg,
                Arc::new(MemoryStateProvider::new()),
                FortVm::with_v13_defaults().unwrap(),
            )
        };
        let nodes: Vec<FortNode> = kps.iter().cloned().map(make_v16_node).collect();
        let mut engines: Vec<BftEngine> = nodes
            .iter()
            .map(|n| {
                BftEngine::new(
                    n.clone(),
                    BftEngineConfig {
                        slot_interval: Duration::from_millis(0),
                        base_round_timeout: Duration::from_secs(60),
                        max_round_timeout: Duration::from_secs(60),
                        ..Default::default()
                    },
                    Arc::new(BftRuntimeStats::default()),
                )
                .unwrap()
            })
            .collect();

        let leader0_addr = deterministic_proposer(&roster, 1, 0).unwrap();
        let leader0_idx = kps.iter().position(|k| k.address() == leader0_addr).unwrap();
        let staged1 = nodes[leader0_idx]
            .build_block_proposal(0, 1_700_000_001_000, None, vec![])
            .await
            .unwrap();
        let params1 = nodes[0].active_protocol_params(1);
        let sel = nodes[0].selected_weighted_committee();
        let croot = if !sel.seats.is_empty() {
            crate::committee::compute_weighted_committee_root(&sel.seats)
        } else {
            crate::bft::compute_committee_root(&roster)
        };
        let prof1 = params1.consensus_profile_digest();
        let prep_votes0: Vec<BftVote> = kps[..3]
            .iter()
            .map(|kp| {
                let s = fort_crypto::LocalKeypairSigner::new(kp.clone());
                BftVote::sign_with_signer(
                    nodes[0].chain_id(),
                    nodes[0].genesis_hash(),
                    params1.protocol_version,
                    Some(croot),
                    Some(prof1),
                    1,
                    0,
                    BftVoteType::Prepare,
                    staged1.block.header.block_hash(),
                    staged1.block.header.timestamp_ms,
                    staged1.roots,
                    staged1.manifest_hash,
                    None,
                    &s,
                )
                .unwrap()
            })
            .collect();
        let pqc0 = QuorumCertificate::from_votes(&prep_votes0).unwrap();

        // Build valid TC(1, 0) signed by validators 1, 2, 3.
        let mut tvotes = Vec::new();
        for idx in 1..4 {
            engines[idx].proposed_in_round = true;
            engines[idx].expire_round_timer_for_test();
            for m in engines[idx].tick().await.unwrap() {
                if let BftOutboundMsg::Vote(v) = m {
                    if v.vote_type == BftVoteType::Timeout {
                        tvotes.push(v);
                    }
                }
            }
        }
        assert_eq!(tvotes.len(), 3, "expected 3 timeout votes for TC(1, 0)");
        let tc0 = TimeoutCertificate {
            chain_id: nodes[0].chain_id(),
            genesis_hash: nodes[0].genesis_hash(),
            protocol_version: params1.protocol_version,
            height: 1,
            round: 0,
            votes: tvotes,
        };

        // Split: V0 & V1 advance to height 2 via PrepareQC(1, 0); V2 & V3 advance to (1, 1) via TC(1, 0).
        for idx in 0..2 {
            let mut dummy = Vec::new();
            engines[idx]
                .advance_chained_height(staged1.clone(), pqc0.clone(), &mut dummy)
                .unwrap();
            assert_eq!(engines[idx].height(), 2);
        }
        for idx in 2..4 {
            let _ = engines[idx]
                .on_message(BftInboundMsg::TimeoutCert(tc0.clone()))
                .await
                .unwrap();
            assert_eq!(engines[idx].height(), 1);
            assert_eq!(engines[idx].round(), 1);
        }

        // Deliver TC(1, 0) to V0 & V1: both MUST rejoin (1, 1) preserving PrepareQC(1, 0, B).
        let mut bus: VecDeque<BftOutboundMsg> = VecDeque::new();
        for idx in 0..2 {
            let out = engines[idx]
                .on_message(BftInboundMsg::TimeoutCert(tc0.clone()))
                .await
                .unwrap();
            assert_eq!(
                engines[idx].height(),
                1,
                "V{idx} must pop unconfirmed tail on verified TC(1, 0)"
            );
            assert_eq!(engines[idx].round(), 1);
            bus.extend(out);
        }

        // Drive message bus + ticks until all 4 validators form PrepareQC(1, 1, B) and reach height >= 2!
        // Drain bus first each iteration so PrepareQC(1, 0, B) & TC(1, 0) propagate before round-1 ticks.
        for _ in 0..25 {
            while let Some(msg) = bus.pop_front() {
                let inbound = match msg {
                    BftOutboundMsg::Proposal(p) => Some(BftInboundMsg::Proposal(p)),
                    BftOutboundMsg::Vote(v) => Some(BftInboundMsg::Vote(v)),
                    BftOutboundMsg::Qc(q) => Some(BftInboundMsg::Qc(q)),
                    BftOutboundMsg::TimeoutCert(t) => Some(BftInboundMsg::TimeoutCert(t)),
                    BftOutboundMsg::Equivocation(ev) => {
                        panic!("unexpected equivocation during split-TC convergence: {ev:?}");
                    }
                    BftOutboundMsg::NeedBlock { height } => {
                        if height == 1 {
                            Some(BftInboundMsg::SyncedBlock(staged1.block.clone()))
                        } else {
                            None
                        }
                    }
                };
                if let Some(in_msg) = inbound {
                    for e in &mut engines {
                        bus.extend(e.on_message(in_msg.clone()).await.unwrap());
                    }
                }
            }
            for e in &mut engines {
                bus.extend(e.tick().await.unwrap());
            }
            if engines.iter().all(|e| e.height() >= 2 && e.node.latest_height() >= 1) {
                break;
            }
        }
        assert!(
            engines.iter().all(|e| e.height() >= 2),
            "all 4 validators must converge past height 1 after split TC/PrepareQC: heights={:?} rounds={:?}",
            engines.iter().map(|e| e.height()).collect::<Vec<_>>(),
            engines.iter().map(|e| e.round()).collect::<Vec<_>>()
        );
    }

    #[tokio::test]
    async fn chained_hotstuff_same_block_higher_round_qc_aligns_pending_chain() {
        // Reproduces the 3-of-4 post-SIGKILL split where V0 holds pending_chain[0] = (h=1, r=0, B)
        // while V1 & V3 hold (h=1, r=1, B) after V2 crashed. Delivering PrepareQC(1, 1, B) to V0
        // MUST align V0's pending entry to round 1 so V0, V1, V3 form PreCommitQC(1, 1, B) -> CommitQC(1, 1, B).
        let kps: Vec<PqKeypair> = (0..4)
            .map(|_| PqKeypair::generate(SigAlg::MlDsa65).unwrap())
            .collect();
        let mut roster: Vec<Address> = kps.iter().map(|k| k.address()).collect();
        roster.sort();

        let make_v16_node = |kp: PqKeypair| {
            let mut cfg = NodeConfig::devnet_default().unwrap();
            cfg.validator_key = kp;
            cfg.trusted_validators = roster.clone();
            cfg.protocol_schedule = ProtocolSchedule::v16_089_genesis();
            cfg.slot_interval = Duration::from_millis(0);
            FortNode::new(
                cfg,
                Arc::new(MemoryStateProvider::new()),
                FortVm::with_v13_defaults().unwrap(),
            )
        };
        let nodes: Vec<FortNode> = kps.iter().cloned().map(make_v16_node).collect();
        let mut engines: Vec<BftEngine> = nodes
            .iter()
            .map(|n| {
                BftEngine::new(
                    n.clone(),
                    BftEngineConfig {
                        slot_interval: Duration::from_millis(0),
                        ..Default::default()
                    },
                    Arc::new(BftRuntimeStats::default()),
                )
                .unwrap()
            })
            .collect();

        let leader0_addr = deterministic_proposer(&roster, 1, 0).unwrap();
        let leader0_idx = kps.iter().position(|k| k.address() == leader0_addr).unwrap();
        let staged1 = nodes[leader0_idx]
            .build_block_proposal(0, 1_700_000_001_000, None, vec![])
            .await
            .unwrap();
        let params1 = nodes[0].active_protocol_params(1);
        let sel = nodes[0].selected_weighted_committee();
        let croot = if !sel.seats.is_empty() {
            crate::committee::compute_weighted_committee_root(&sel.seats)
        } else {
            crate::bft::compute_committee_root(&roster)
        };
        let prof1 = params1.consensus_profile_digest();
        let sign_pqc = |round: u32, signers: &[usize]| {
            let votes: Vec<BftVote> = signers
                .iter()
                .map(|&idx| {
                    let s = fort_crypto::LocalKeypairSigner::new(kps[idx].clone());
                    BftVote::sign_with_signer(
                        nodes[0].chain_id(),
                        nodes[0].genesis_hash(),
                        params1.protocol_version,
                        Some(croot),
                        Some(prof1),
                        1,
                        round,
                        BftVoteType::Prepare,
                        staged1.block.header.block_hash(),
                        staged1.block.header.timestamp_ms,
                        staged1.roots,
                        staged1.manifest_hash,
                        None,
                        &s,
                    )
                    .unwrap()
                })
                .collect();
            QuorumCertificate::from_votes(&votes).unwrap()
        };
        let pqc_r0 = sign_pqc(0, &[0, 1, 2]);
        let pqc_r1 = sign_pqc(1, &[1, 2, 3]);

        // V0 pipelines h=1 at r=0; V1 & V3 pipeline h=1 at r=1 (V2 is offline/SIGKILLed).
        let mut dummy = Vec::new();
        engines[0]
            .advance_chained_height(staged1.clone(), pqc_r0.clone(), &mut dummy)
            .unwrap();
        for idx in [1usize, 3usize] {
            engines[idx]
                .advance_chained_height(staged1.clone(), pqc_r1.clone(), &mut dummy)
                .unwrap();
        }
        // Advance all 3 survivors (V0, V1, V3) onto h=2 so h=1 enters 2-chain PreCommit phase!
        let leader2_addr = deterministic_proposer(&roster, 2, 0).unwrap();
        let leader2_idx = kps.iter().position(|k| k.address() == leader2_addr).unwrap();
        let staged2 = nodes[leader2_idx]
            .build_block_proposal_with_ancestors(
                0,
                1_700_000_002_000,
                Some(pqc_r1.commit_statement_hash()),
                vec![],
                &engines[1].ancestor_proposals(),
            )
            .await
            .unwrap();
        let params2 = nodes[0].active_protocol_params(2);
        let prof2 = params2.consensus_profile_digest();
        let pqc2_votes: Vec<BftVote> = [0usize, 1usize, 3usize]
            .iter()
            .map(|&idx| {
                let s = fort_crypto::LocalKeypairSigner::new(kps[idx].clone());
                BftVote::sign_with_signer(
                    nodes[0].chain_id(),
                    nodes[0].genesis_hash(),
                    params2.protocol_version,
                    Some(croot),
                    Some(prof2),
                    2,
                    0,
                    BftVoteType::Prepare,
                    staged2.block.header.block_hash(),
                    staged2.block.header.timestamp_ms,
                    staged2.roots,
                    staged2.manifest_hash,
                    None,
                    &s,
                )
                .unwrap()
            })
            .collect();
        let pqc2 = QuorumCertificate::from_votes(&pqc2_votes).unwrap();

        let mut bus: VecDeque<BftOutboundMsg> = VecDeque::new();
        for idx in [0usize, 1usize, 3usize] {
            let mut out = Vec::new();
            engines[idx]
                .advance_chained_height(staged2.clone(), pqc2.clone(), &mut out)
                .unwrap();
            bus.extend(out);
        }
        // Deliver PrepareQC(1, 1, B) to V0 -> V0 must upgrade pending_chain[0].round 0 -> 1 and vote PreCommit(1, 1, B)!
        bus.push_back(BftOutboundMsg::Qc(pqc_r1));

        for _ in 0..20 {
            while let Some(msg) = bus.pop_front() {
                let inbound = match msg {
                    BftOutboundMsg::Vote(v) => Some(BftInboundMsg::Vote(v)),
                    BftOutboundMsg::Qc(q) => Some(BftInboundMsg::Qc(q)),
                    BftOutboundMsg::Equivocation(ev) => {
                        panic!("unexpected equivocation during same-block round alignment: {ev:?}");
                    }
                    _ => None,
                };
                if let Some(in_msg) = inbound {
                    for idx in [0usize, 1usize, 3usize] {
                        bus.extend(engines[idx].on_message(in_msg.clone()).await.unwrap());
                    }
                }
            }
            for idx in [0usize, 1usize, 3usize] {
                engines[idx].await_pending_commit().await.unwrap();
            }
            if [0usize, 1usize, 3usize]
                .iter()
                .all(|&idx| nodes[idx].latest_height() >= 1)
            {
                break;
            }
        }
        for idx in [0usize, 1usize, 3usize] {
            assert!(
                nodes[idx].latest_height() >= 1,
                "survivor V{idx} must finalize height 1 after same-block round alignment"
            );
        }
    }
}
