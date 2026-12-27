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
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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
}

impl Default for BftEngineConfig {
    fn default() -> Self {
        Self {
            slot_interval: Duration::from_millis(350),
            base_round_timeout: Duration::from_millis(1_800),
            max_round_timeout: Duration::from_millis(12_000),
            max_clock_drift_ms: 15_000,
            produce_empty_blocks: true,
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
    pub sender: Address,
    pub sender_sig_alg: SigAlg,
    pub sender_pubkey: Vec<u8>,
    pub sender_sig: Vec<u8>,
}

impl BftProposalEnvelope {
    pub fn signing_digest(&self) -> [u8; 32] {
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
        sha3_256(&buf)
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
            height: self.height,
            round: self.round,
            block_hash: self.block.header.block_hash(),
            justify_qc_hash: self.justify_qc.as_ref().map(|q| q.qc_hash()),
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
}

impl BftEngine {
    pub fn new(node: FortNode, config: BftEngineConfig, stats: Arc<BftRuntimeStats>) -> Result<Self> {
        let target_height = node.latest_height() + 1;
        let committee = node.active_committee();
        let mut persisted_lock = node
            .load_bft_lock_state()?
            .filter(|l| l.height == target_height)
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
        let high_qc_for_height = persisted_lock
            .high_qc_json
            .as_deref()
            .and_then(|j| serde_json::from_str::<QuorumCertificate>(j).ok())
            .filter(|qc| {
                qc.height == target_height
                    && matches!(qc.vote_type, BftVoteType::Prepare | BftVoteType::PreCommit)
                    && qc
                        .verify(node.chain_id(), node.genesis_hash(), &committee)
                        .is_ok()
            });
        let last_tc_for_height = persisted_lock
            .last_tc_json
            .as_deref()
            .and_then(|j| serde_json::from_str::<TimeoutCertificate>(j).ok())
            .filter(|tc| {
                tc.height == target_height
                    && tc
                        .verify(node.chain_id(), node.genesis_hash(), &committee)
                        .is_ok()
            });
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

        // [A-C06] Restore per-round voting/proposal flags from durable WAL so a crash-restart
        // mid-round NEVER attempts to double-propose or double-vote!
        let mut start_round = persisted_lock.highest_round;
        let me = node.validator_address();
        let wal_votes = node.provider().get_bft_votes(node.chain_id(), &me)?;
        for (&(h, r, _), _) in &wal_votes {
            if h == target_height && r > start_round {
                start_round = r;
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
            pending_locked_block,
            high_qc_for_height,
            pending_commit_qc: None,
            last_tc_for_height,
            pool: RoundVotePool::default(),
            evidence_pool: HashMap::new(),
            future_round_proposals: HashMap::new(),
            future_proposals: HashMap::new(),
            future_votes: HashMap::new(),
            future_qcs: HashMap::new(),
            future_tcs: HashMap::new(),
            highest_observed_finalized_height: latest_h,
            last_need_block_at: None,
            startup_state_announced: false,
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

    fn is_active_validator(&self) -> bool {
        let me = self.node.validator_address();
        self.node.active_committee().contains(&me)
    }

    fn reset_for_next_height(&mut self) -> Result<()> {
        self.height = self.node.latest_height() + 1;
        self.round = 0;
        let now = Instant::now();
        self.height_started_at = now;
        self.round_started_at = now;
        self.last_timeout_rebroadcast_at = now;
        self.proposed_in_round = false;
        self.voted_prepare = false;
        self.voted_precommit = false;
        self.voted_commit = false;
        self.voted_timeout = false;
        self.staged_proposals.clear();
        self.pending_locked_block = None;
        self.high_qc_for_height = None;
        self.pending_commit_qc = None;
        self.last_tc_for_height = None;
        self.pool = RoundVotePool::default();
        self.future_round_proposals.clear();
        self.lock_state = BftLockState {
            height: self.height,
            highest_round: 0,
            locked_round: None,
            locked_block_hash: None,
            valid_round: None,
            valid_block_hash: None,
            high_qc_json: None,
            locked_block_json: None,
            last_tc_json: None,
        };
        if self.is_active_validator() {
            self.node.save_bft_lock_state(&self.lock_state)?;
        }
        // Prune evidence for already-excluded offenders or expired evidence heights
        let excluded: HashSet<Address> = self.node.excluded_validators().into_iter().collect();
        let cur_h = self.height;
        self.evidence_pool.retain(|offender, ev| {
            !excluded.contains(offender)
                && ev.height() <= cur_h
                && cur_h.saturating_sub(ev.height()) <= MAX_EVIDENCE_AGE_BLOCKS
        });
        // Prune stale future buffers
        self.future_proposals.retain(|&h, _| h >= cur_h && h <= cur_h + 4);
        self.future_votes.retain(|&h, _| h >= cur_h && h <= cur_h + 4);
        self.future_qcs.retain(|&h, _| h >= cur_h && h <= cur_h + 4);
        self.future_tcs.retain(|&h, _| h >= cur_h && h <= cur_h + 4);

        self.stats.current_height.store(self.height, Ordering::Relaxed);
        self.stats.current_round.store(0, Ordering::Relaxed);
        self.highest_observed_finalized_height = self
            .highest_observed_finalized_height
            .max(self.node.latest_height());
        self.last_need_block_at = None;
        Ok(())
    }

    fn advance_round(&mut self, new_round: u32, tc: Option<TimeoutCertificate>) -> Result<()> {
        if new_round <= self.round {
            return Ok(());
        }
        let old_round = self.round;
        self.round = new_round;
        let now = Instant::now();
        self.round_started_at = now;
        self.last_timeout_rebroadcast_at = now;
        self.proposed_in_round = false;
        self.voted_prepare = false;
        self.voted_precommit = false;
        self.voted_commit = false;
        self.voted_timeout = false;
        if let Some(ref tc_val) = tc {
            self.lock_state.last_tc_json = serde_json::to_string(tc_val).ok();
            self.last_tc_for_height = tc;
        }
        if new_round > self.lock_state.highest_round {
            self.lock_state.highest_round = new_round;
            if self.is_active_validator() {
                self.node.save_bft_lock_state(&self.lock_state)?;
            }
        }
        self.future_round_proposals.retain(|&r, _| r >= new_round && r <= new_round.saturating_add(MAX_BFT_ROUND_AHEAD));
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
        // Catch up internal height if node advanced via external sync
        if self.node.latest_height() + 1 > self.height {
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
        if self.node.latest_height() < self.highest_observed_finalized_height
            && self
                .last_need_block_at
                .is_none_or(|t| t.elapsed() >= Duration::from_millis(500))
        {
            self.last_need_block_at = Some(Instant::now());
            out.push(BftOutboundMsg::NeedBlock { height: self.height });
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
        let committee = self.node.active_committee();

        // Check if we are the deterministic proposer for `(self.height, self.round)`
        let expected_proposer = deterministic_proposer(&committee, self.height, self.round);
        let i_am_leader = expected_proposer == Some(self.node.validator_address());

        if i_am_leader && !self.proposed_in_round {
            let slot_elapsed = self.height_started_at.elapsed() >= self.config.slot_interval
                || self.height == 1
                || self.round > 0;
            let has_work = self.config.produce_empty_blocks
                || self.node.mempool_len() > 0
                || !self.evidence_pool.is_empty();

            if slot_elapsed && has_work {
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
                    let commit_vote = BftVote::sign(
                        self.node.chain_id(),
                        self.node.genesis_hash(),
                        proto,
                        self.height,
                        self.round,
                        BftVoteType::Commit,
                        bh,
                        ts,
                        roots,
                        manifest,
                        None,
                        self.node.validator_key(),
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
                    if let Some(staged) = self.staged_proposals.get(&target_bh).cloned() {
                        let matching_qc = self
                            .high_qc_for_height
                            .clone()
                            .filter(|q| q.block_hash == target_bh);
                        let env = BftProposalEnvelope::sign(
                            self.height,
                            self.round,
                            staged.block.clone(),
                            matching_qc,
                            self.last_tc_for_height.clone(),
                            self.node.validator_key(),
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
                    // [A-C06] Durably WAL-record our proposal BEFORE broadcasting onto P2P!
                    let bh = proposal_env.block.header.block_hash();
                    self.node
                        .record_bft_proposal_durably(self.height, self.round, bh)?;
                    self.proposed_in_round = true;
                    self.stats.proposals_built.fetch_add(1, Ordering::Relaxed);
                    if let Some(staged) = staged_opt {
                        self.staged_proposals.insert(bh, staged);
                    }
                    out.push(BftOutboundMsg::Proposal(proposal_env.clone()));
                    // Immediately process our own proposal to emit our Prepare vote!
                    self.handle_proposal(proposal_env, &mut out).await?;
                    return Ok(out);
                }
            }
        }

        // Check exponential round timeout & periodic Timeout/TC/QC re-broadcast for partition recovery (`[A-H02]`)
        if committee.len() > 1 {
            let timeout = self.current_round_timeout();
            if !self.voted_timeout && self.round_started_at.elapsed() >= timeout {
                self.emit_timeout_vote(&mut out)?;
                if let Some(ref tc) = self.last_tc_for_height {
                    out.push(BftOutboundMsg::TimeoutCert(tc.clone()));
                }
                if let Some(ref qc) = self.high_qc_for_height {
                    out.push(BftOutboundMsg::Qc(qc.clone()));
                }
            } else if self.voted_timeout && self.last_timeout_rebroadcast_at.elapsed() >= timeout {
                self.emit_timeout_vote(&mut out)?;
                if let Some(ref tc) = self.last_tc_for_height {
                    out.push(BftOutboundMsg::TimeoutCert(tc.clone()));
                }
                if let Some(ref qc) = self.high_qc_for_height {
                    out.push(BftOutboundMsg::Qc(qc.clone()));
                }
            }
        }

        Ok(out)
    }

    async fn build_fresh_proposal(&self) -> Result<(BftProposalEnvelope, Option<StagedBlockProposal>)> {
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
        // [A-C07] Fresh proposals MUST pass `justify_qc = None` (never attach a mismatched QC).
        let env = BftProposalEnvelope::sign(
            self.height,
            self.round,
            staged.block.clone(),
            None,
            self.last_tc_for_height.clone(),
            self.node.validator_key(),
        )?;
        Ok((env, Some(staged)))
    }

    fn emit_timeout_vote(&mut self, out: &mut Vec<BftOutboundMsg>) -> Result<()> {
        let proto = self
            .node
            .active_protocol_params(self.height)
            .protocol_version;
        let high_qc_round = self.high_qc_for_height.as_ref().map(|q| q.round);
        self.node.record_bft_vote_durably(
            self.height,
            self.round,
            BftVoteType::Timeout,
            [0u8; 32],
        )?;
        let tv = BftVote::sign(
            self.node.chain_id(),
            self.node.genesis_hash(),
            proto,
            self.height,
            self.round,
            BftVoteType::Timeout,
            [0u8; 32],
            0,
            StateRoots::default(),
            [0u8; 32],
            high_qc_round,
            self.node.validator_key(),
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
        self.handle_vote(tv, out)?;
        Ok(())
    }

    fn is_trusted_or_active(&self, addr: &Address) -> bool {
        let trusted = self.node.trusted_validators();
        if trusted.is_empty() {
            self.node.active_committee().contains(addr)
        } else {
            trusted.contains(addr)
        }
    }

    /// Processes a single inbound BFT message and returns all resulting outbound messages.
    pub async fn on_message(&mut self, msg: BftInboundMsg) -> Result<Vec<BftOutboundMsg>> {
        let mut out = Vec::new();
        if self.node.latest_height() + 1 > self.height {
            self.reset_for_next_height()?;
        }
        match msg {
            BftInboundMsg::Proposal(env) => {
                if env.height < self.height {
                    return Ok(out);
                }
                if env.height > self.height {
                    // [A-M01] Verify sender signature & roster membership BEFORE buffering or emitting NeedBlock!
                    if !self.is_trusted_or_active(&env.sender) || !env.verify_sender() {
                        return Ok(out);
                    }
                    self.highest_observed_finalized_height = self
                        .highest_observed_finalized_height
                        .max(env.height.saturating_sub(1));
                    if env.height <= self.height + 4 {
                        let q = self.future_proposals.entry(env.height).or_default();
                        if q.len() < 8 {
                            q.push(env);
                        }
                    }
                    self.last_need_block_at = Some(Instant::now());
                    out.push(BftOutboundMsg::NeedBlock { height: self.height });
                    return Ok(out);
                }
                self.handle_proposal_inner(env, &mut out).await?;
                self.drain_future_for_current_height(&mut out).await?;
            }
            BftInboundMsg::Vote(vote) => {
                if vote.height < self.height {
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
                        .max(vote.height.saturating_sub(1));
                    if vote.height <= self.height + 4 {
                        let q = self.future_votes.entry(vote.height).or_default();
                        if q.len() < 128 {
                            q.push(vote);
                        }
                    }
                    self.last_need_block_at = Some(Instant::now());
                    out.push(BftOutboundMsg::NeedBlock { height: self.height });
                    return Ok(out);
                }
                let prev_round = self.round;
                self.handle_vote(vote, &mut out)?;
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
            BftInboundMsg::Qc(qc) => {
                if qc.height < self.height {
                    return Ok(out);
                }
                if qc.height > self.height {
                    // [A-M01] Verify QC against pinned roster BEFORE buffering or emitting NeedBlock!
                    let roster = if self.node.trusted_validators().is_empty() {
                        self.node.active_committee()
                    } else {
                        self.node.trusted_validators().to_vec()
                    };
                    if qc
                        .verify(self.node.chain_id(), self.node.genesis_hash(), &roster)
                        .is_err()
                    {
                        return Ok(out);
                    }
                    self.highest_observed_finalized_height = self
                        .highest_observed_finalized_height
                        .max(qc.height.saturating_sub(1));
                    if qc.height <= self.height + 4 {
                        let q = self.future_qcs.entry(qc.height).or_default();
                        if q.len() < 16 {
                            q.push(qc);
                        }
                    }
                    self.last_need_block_at = Some(Instant::now());
                    out.push(BftOutboundMsg::NeedBlock { height: self.height });
                    return Ok(out);
                }
                self.handle_qc_inner(qc, &mut out).await?;
                self.drain_future_for_current_height(&mut out).await?;
            }
            BftInboundMsg::TimeoutCert(tc) => {
                if tc.height < self.height {
                    return Ok(out);
                }
                if tc.height > self.height {
                    let roster = if self.node.trusted_validators().is_empty() {
                        self.node.active_committee()
                    } else {
                        self.node.trusted_validators().to_vec()
                    };
                    if tc
                        .verify(self.node.chain_id(), self.node.genesis_hash(), &roster)
                        .is_err()
                    {
                        return Ok(out);
                    }
                    self.highest_observed_finalized_height = self
                        .highest_observed_finalized_height
                        .max(tc.height.saturating_sub(1));
                    if tc.height <= self.height + 4 {
                        let q = self.future_tcs.entry(tc.height).or_default();
                        if q.len() < 8 {
                            q.push(tc);
                        }
                    }
                    self.last_need_block_at = Some(Instant::now());
                    out.push(BftOutboundMsg::NeedBlock { height: self.height });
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
                if blk.header.height == self.node.latest_height() + 1 {
                    if let Err(e) = self.node.apply_verified_block(blk).await {
                        tracing::warn!("BFT catch-up apply_verified_block rejected: {e}");
                    } else {
                        self.reset_for_next_height()?;
                        self.drain_future_for_current_height(&mut out).await?;
                        // Pipeline next catch-up block immediately when peers are still ahead!
                        if self.node.latest_height() < self.highest_observed_finalized_height {
                            self.last_need_block_at = Some(Instant::now());
                            out.push(BftOutboundMsg::NeedBlock { height: self.height });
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
                    out.push(BftOutboundMsg::NeedBlock { height: self.height });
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
        if ev
            .verify(self.node.chain_id(), self.node.genesis_hash(), &committee)
            .is_ok()
        {
            if !self.evidence_pool.contains_key(&offender) && self.evidence_pool.len() < 128 {
                self.evidence_pool.insert(offender, ev);
                self.stats
                    .equivocations_detected
                    .fetch_add(1, Ordering::Relaxed);
            }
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
        let committee = self.node.active_committee();
        let expected_sender = deterministic_proposer(&committee, env.height, env.round);
        if expected_sender != Some(env.sender) {
            return Ok(());
        }

        // Verify optional TC justifying higher round jump (`[A-M03]` checked_add)
        if let Some(ref tc) = env.justify_tc {
            if tc.height == self.height
                && tc.round.checked_add(1) == Some(env.round)
                && tc
                    .verify(self.node.chain_id(), self.node.genesis_hash(), &committee)
                    .is_ok()
            {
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
                    .verify(self.node.chain_id(), self.node.genesis_hash(), &committee)
                    .is_ok()
                {
                    let offender = ev.offender();
                    if !self.evidence_pool.contains_key(&offender) && self.evidence_pool.len() < 128 {
                        self.evidence_pool.insert(offender, ev.clone());
                        self.stats
                            .equivocations_detected
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    out.push(BftOutboundMsg::Equivocation(ev));
                    return Ok(());
                }
            }
        } else {
            self.pool.first_envelope_by_sender.insert(env_key, env_att);
        }

        // Verify optional justify_qc (for safe re-proposal / unlock)
        let valid_justify_qc = match env.justify_qc {
            Some(ref qc)
                if qc.height == self.height
                    && qc.round < env.round
                    && qc.block_hash == env.block.header.block_hash()
                    && matches!(qc.vote_type, BftVoteType::Prepare | BftVoteType::PreCommit)
                    && qc
                        .verify(self.node.chain_id(), self.node.genesis_hash(), &committee)
                        .is_ok() =>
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
            && deterministic_proposer(&committee, self.height, hdr.round) == Some(hdr.proposer)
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
                        .verify(self.node.chain_id(), self.node.genesis_hash(), &committee)
                        .is_ok()
                    {
                        let offender = ev.offender();
                        if !self.evidence_pool.contains_key(&offender)
                            && self.evidence_pool.len() < 128
                        {
                            self.evidence_pool.insert(offender, ev.clone());
                            self.stats
                                .equivocations_detected
                                .fetch_add(1, Ordering::Relaxed);
                        }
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
            // If we hold a lock or high QC for this exact block hash without the body, stage it now!
            let bh = env.block.header.block_hash();
            let needs_body = (self
                .high_qc_for_height
                .as_ref()
                .map(|q| q.block_hash)
                == Some(bh)
                || self.lock_state.locked_block_hash == Some(bh))
                && !self.staged_proposals.contains_key(&bh);
            if needs_body {
                if let Ok(staged) = self
                    .node
                    .validate_block_proposal(&env.block, self.config.max_clock_drift_ms)
                    .await
                {
                    self.staged_proposals.insert(bh, staged);
                    if self.lock_state.locked_block_json.is_none() {
                        self.lock_state.locked_block_json = serde_json::to_string(&env.block).ok();
                        if self.is_active_validator() {
                            let _ = self.node.save_bft_lock_state(&self.lock_state);
                        }
                    }
                }
            }
            return Ok(());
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
            match self
                .node
                .validate_block_proposal(&env.block, self.config.max_clock_drift_ms)
                .await
            {
                Ok(s) => {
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
                            let _ = self.node.save_bft_lock_state(&self.lock_state);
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
        if let Some(qc) = self
            .high_qc_for_height
            .clone()
            .filter(|q| q.round == self.round && q.block_hash == bh)
        {
            self.process_verified_qc_sync(qc, out)?;
        }

        if !self.is_active_validator() || self.voted_prepare {
            return Ok(());
        }

        // HotStuff/Tendermint Lock Safety Check before casting Prepare vote!
        let safe_to_vote = match (self.lock_state.locked_round, self.lock_state.locked_block_hash) {
            (None, _) | (_, None) => true,
            (Some(_), Some(locked_bh)) if locked_bh == bh => true,
            (Some(lr), Some(_)) => valid_justify_qc.as_ref().is_some_and(|qc| qc.round > lr),
        };
        if !safe_to_vote {
            return Ok(());
        }

        // Durable WAL fsync BEFORE transmitting Prepare vote!
        self.node.record_bft_vote_durably(
            self.height,
            self.round,
            BftVoteType::Prepare,
            bh,
        )?;
        let vote = BftVote::sign(
            self.node.chain_id(),
            self.node.genesis_hash(),
            staged.active_protocol_version,
            self.height,
            self.round,
            BftVoteType::Prepare,
            bh,
            staged.block.header.timestamp_ms,
            staged.roots,
            staged.manifest_hash,
            None,
            self.node.validator_key(),
        )?;
        self.voted_prepare = true;
        out.push(BftOutboundMsg::Vote(vote.clone()));
        self.handle_vote(vote, out)?;
        let _ = self.try_finalize_from_pool_inner(out).await?;
        Ok(())
    }

    fn verify_qc_for_height(&self, qc: &QuorumCertificate, committee: &[Address]) -> bool {
        if self
            .node
            .active_protocol_params(self.height)
            .enable_weighted_bft_committee()
        {
            let seats = self.node.selected_weighted_committee().seats;
            qc.verify_weighted(self.node.chain_id(), self.node.genesis_hash(), &seats)
                .is_ok()
        } else {
            qc.verify(self.node.chain_id(), self.node.genesis_hash(), committee)
                .is_ok()
        }
    }

    fn verify_tc_for_height(&self, tc: &TimeoutCertificate, committee: &[Address]) -> bool {
        if self
            .node
            .active_protocol_params(self.height)
            .enable_weighted_bft_committee()
        {
            let seats = self.node.selected_weighted_committee().seats;
            tc.verify_weighted(self.node.chain_id(), self.node.genesis_hash(), &seats)
                .is_ok()
        } else {
            tc.verify(self.node.chain_id(), self.node.genesis_hash(), committee)
                .is_ok()
        }
    }

    fn handle_vote(&mut self, vote: BftVote, out: &mut Vec<BftOutboundMsg>) -> Result<()> {
        if vote.height != self.height {
            return Ok(());
        }
        let committee = self.node.active_committee();
        if !committee.contains(&vote.sig.validator) {
            return Ok(());
        }
        if !vote.verify(self.node.chain_id(), self.node.genesis_hash()) {
            return Ok(());
        }
        let threshold = strict_bft_quorum(committee.len());
        let expected_proto = self
            .node
            .active_protocol_params(self.height)
            .protocol_version;

        // [A-H02] Tendermint `f + 1` round catch-up rule: runs BEFORE the `MAX_BFT_ROUND_AHEAD`
        // vote-pool cap (`highest_round_by_peer` is strictly bounded to `<= committee.len()` entries),
        // so a restarted validator >64 rounds behind can ALWAYS converge onto the live quorum's round!
        if committee.len() > 1 && vote.round > self.round {
            self.pool
                .highest_round_by_peer
                .entry(vote.sig.validator)
                .and_modify(|cur| *cur = (*cur).max(vote.round))
                .or_insert(vote.round);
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

        if vote.round > self.round.saturating_add(MAX_BFT_ROUND_AHEAD) {
            return Ok(());
        }

        // `[BFT-02]` Filter mismatched `protocol_version` BEFORE `first_vote_by_signer` / `timeouts`
        // so a Byzantine validator cannot poison `first_vote_by_signer` with a bogus protocol version!
        if vote.protocol_version != expected_proto {
            return Ok(());
        }

        // Handle Timeout votes separately (keyed by `(round, protocol_version)` `[A-C04]`)
        if vote.vote_type == BftVoteType::Timeout {
            let r = vote.round;
            let entry = self
                .pool
                .timeouts
                .entry((r, vote.protocol_version))
                .or_default();
            entry.insert(vote.sig.validator, vote);
            if entry.len() >= threshold && !self.pool.emitted_tcs.contains(&r) {
                let votes: Vec<BftVote> = entry.values().cloned().collect();
                let tc = TimeoutCertificate {
                    chain_id: self.node.chain_id(),
                    genesis_hash: self.node.genesis_hash(),
                    protocol_version: expected_proto,
                    height: self.height,
                    round: r,
                    votes,
                };
                if self.verify_tc_for_height(&tc, &committee) {
                    self.pool.emitted_tcs.insert(r);
                    out.push(BftOutboundMsg::TimeoutCert(tc.clone()));
                    if let Some(next_r) = r.checked_add(1) {
                        if next_r > self.round {
                            self.advance_round(next_r, Some(tc))?;
                        }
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
                if ev
                    .verify(self.node.chain_id(), self.node.genesis_hash(), &committee)
                    .is_ok()
                {
                    let offender = ev.offender();
                    if !self.evidence_pool.contains_key(&offender) && self.evidence_pool.len() < 128
                    {
                        self.evidence_pool.insert(offender, ev.clone());
                        self.stats
                            .equivocations_detected
                            .fetch_add(1, Ordering::Relaxed);
                    }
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
        let bucket = self.pool.votes.entry(bucket_key).or_default();
        bucket.insert(vote.sig.validator, vote);

        if bucket.len() >= threshold && !self.pool.emitted_qcs.contains(&bucket_key) {
            let votes: Vec<BftVote> = bucket.values().cloned().collect();
            if let Ok(qc) = QuorumCertificate::from_votes(&votes) {
                if self.verify_qc_for_height(&qc, &committee) {
                    self.pool.emitted_qcs.insert(bucket_key);
                    // Avoid N-way duplicate QC storms in larger committees (`N > 4`): every validator
                    // already collects votes directly to advance phases, so only the round proposer
                    // (plus immediate backup `(proposer_idx + 1) % N` on Commit QCs) broadcasts the QC.
                    let should_broadcast_qc = if committee.len() <= 4 {
                        true
                    } else {
                        let me = self.node.validator_address();
                        let leader = deterministic_proposer(&committee, self.height, qc.round);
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
        // Mark this `(round, vote_type, statement_hash)` QC phase as already seen so we never
        // re-emit a redundant QC when additional votes arrive later in the same round.
        self.pool
            .emitted_qcs
            .insert((qc.round, qc.vote_type, qc.statement_hash()));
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
                if let Some(staged) = self.staged_proposals.get(&qc.block_hash) {
                    self.lock_state.locked_block_json = serde_json::to_string(&staged.block).ok();
                }
                if self.is_active_validator() {
                    self.node.save_bft_lock_state(&self.lock_state)?;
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
                if qc.round == self.round && !self.voted_precommit {
                    if let Some(staged) = self.staged_proposals.get(&qc.block_hash) {
                        if staged.roots == qc.roots && staged.manifest_hash == qc.manifest_hash {
                            self.node.record_bft_vote_durably(
                                self.height,
                                self.round,
                                BftVoteType::PreCommit,
                                qc.block_hash,
                            )?;
                            let pc = BftVote::sign(
                                self.node.chain_id(),
                                self.node.genesis_hash(),
                                staged.active_protocol_version,
                                self.height,
                                self.round,
                                BftVoteType::PreCommit,
                                qc.block_hash,
                                staged.block.header.timestamp_ms,
                                staged.roots,
                                staged.manifest_hash,
                                None,
                                self.node.validator_key(),
                            )?;
                            self.voted_precommit = true;
                            out.push(BftOutboundMsg::Vote(pc.clone()));
                            self.handle_vote(pc, out)?;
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
                    self.node.save_bft_lock_state(&self.lock_state)?;
                }

                if qc.round == self.round && !self.voted_commit {
                    if let Some(staged) = self.staged_proposals.get(&qc.block_hash) {
                        if staged.roots == qc.roots && staged.manifest_hash == qc.manifest_hash {
                            self.node.record_bft_vote_durably(
                                self.height,
                                self.round,
                                BftVoteType::Commit,
                                qc.block_hash,
                            )?;
                            let cv = BftVote::sign(
                                self.node.chain_id(),
                                self.node.genesis_hash(),
                                staged.active_protocol_version,
                                self.height,
                                self.round,
                                BftVoteType::Commit,
                                qc.block_hash,
                                staged.block.header.timestamp_ms,
                                staged.roots,
                                staged.manifest_hash,
                                None,
                                self.node.validator_key(),
                            )?;
                            self.voted_commit = true;
                            out.push(BftOutboundMsg::Vote(cv.clone()));
                            self.handle_vote(cv, out)?;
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
        let committee = self.node.active_committee();
        if !self.verify_qc_for_height(&qc, &committee) {
            return Ok(());
        }
        if qc.vote_type == BftVoteType::Commit {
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
        let committee = self.node.active_committee();
        if self.verify_tc_for_height(&tc, &committee) {
            if let Some(next_r) = tc.round.checked_add(1) {
                if next_r > self.round {
                    self.advance_round(next_r, Some(tc))?;
                }
            }
        }
        Ok(())
    }

    async fn try_finalize_from_pool_inner(&mut self, out: &mut Vec<BftOutboundMsg>) -> Result<bool> {
        let committee = self.node.active_committee();
        let commit_qc = self
            .pending_commit_qc
            .as_ref()
            .filter(|qc| qc.vote_type == BftVoteType::Commit && qc.height == self.height)
            .cloned()
            .or_else(|| {
                let threshold = strict_bft_quorum(committee.len());
                for ((_r, vt, _sk), map) in &self.pool.votes {
                    if *vt == BftVoteType::Commit && map.len() >= threshold {
                        let votes: Vec<BftVote> = map.values().cloned().collect();
                        if let Ok(qc) = QuorumCertificate::from_votes(&votes) {
                            if self.verify_qc_for_height(&qc, &committee) {
                                return Some(qc);
                            }
                        }
                    }
                }
                None
            });
        if let Some(qc) = commit_qc {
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
}
