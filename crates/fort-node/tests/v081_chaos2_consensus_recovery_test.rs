//! Maranaia Global Chaos Test II — Section 1.1 Consensus Topology & Leader Recovery Verification.
//!
//! Reproduces the overnight 3-validator (`N = 3`, strict quorum `3/3`, `f = 0`) halt locally and
//! verifies the revised 10-validator equally-weighted V13 committee topology (`N = 10`,
//! `MAX_COMMITTEE_SEATS = 100`, strict weighted quorum `7/10`, `f = 3`, max validator weight
//! `10% <= 33.3%`):
//! 1. 3-validator halt reproduction: stopping 1 validator halts safely with 0 forks; restarting resumes.
//! 2. 10-validator V13 weighted committee single-leader failure: automatic view change (`round + 1`),
//!    proposer replacement, and uninterrupted finality.
//! 3. 10-validator `f = 3` survival: 3 validators offline (`7/10` weight online) continues finalizing.
//! 4. 10-validator quorum-loss safe halt (`4` offline, `6/10` weight online): zero commits, zero forks.
//! 5. Quorum restoration (`>= 7/10` then `10/10` online): automatic consensus resumption and lagging
//!    validator catch-up to identical finalized state roots and complete finality certificates.

use fort_crypto::{Address, PqKeypair, SigAlg};
use fort_node::{
    bft::deterministic_proposer,
    bft_engine::{BftEngine, BftEngineConfig, BftInboundMsg, BftOutboundMsg, BftRuntimeStats},
    committee::MAX_COMMITTEE_SEATS,
    FortNode, NodeConfig, ProtocolSchedule, PROTOCOL_VERSION_V13_080,
};
use fort_state::MemoryStateProvider;
use fort_vm::FortVm;
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

fn make_v13_cluster(n: usize) -> (Vec<FortNode>, Vec<BftEngine>, Vec<Arc<BftRuntimeStats>>, Vec<Address>) {
    let kps: Vec<PqKeypair> = (0..n)
        .map(|_| PqKeypair::generate(SigAlg::MlDsa65).unwrap())
        .collect();
    let roster: Vec<Address> = kps.iter().map(|k| k.address()).collect();
    let mut nodes = Vec::with_capacity(n);
    let mut engines = Vec::with_capacity(n);
    let mut stats_vec = Vec::with_capacity(n);
    let shared_vm = FortVm::with_v13_defaults().unwrap();
    for kp in kps {
        let mut cfg = NodeConfig::devnet_default().unwrap();
        cfg.validator_key = kp;
        cfg.trusted_validators = roster.clone();
        cfg.protocol_schedule = ProtocolSchedule::v13_080_genesis();
        cfg.slot_interval = Duration::from_millis(5);
        let node = FortNode::new(
            cfg,
            Arc::new(MemoryStateProvider::new()),
            shared_vm.clone(),
        );
        let stats = Arc::new(BftRuntimeStats::default());
        node.attach_bft_stats(stats.clone());
        // In single-threaded debug builds, a 10-validator round verifies ~280 ML-DSA-65 signatures
        // sequentially (~300-600ms on x86_64 CI runners); give N>4 clusters headroom above verification
        // latency so round 0 commits cleanly without spurious timeouts before Phase B kills a leader.
        let (base_rt_ms, max_rt_ms) = if n > 4 { (1_500, 4_000) } else { (250, 800) };
        let eng = BftEngine::new(
            node.clone(),
            BftEngineConfig {
                slot_interval: Duration::from_millis(0),
                base_round_timeout: Duration::from_millis(base_rt_ms),
                max_round_timeout: Duration::from_millis(max_rt_ms),
                max_clock_drift_ms: 15_000,
                produce_empty_blocks: true,
                empty_block_interval: None,
            },
            stats.clone(),
        )
        .unwrap();
        nodes.push(node);
        engines.push(eng);
        stats_vec.push(stats);
    }
    (nodes, engines, stats_vec, roster)
}

async fn pump_cluster(
    nodes: &[FortNode],
    engines: &mut [BftEngine],
    online: &[bool],
    steps: usize,
    sleep_ms: u64,
) {
    pump_cluster_until(nodes, engines, online, steps, sleep_ms, |_| false).await;
}

async fn pump_cluster_until(
    nodes: &[FortNode],
    engines: &mut [BftEngine],
    online: &[bool],
    steps: usize,
    sleep_ms: u64,
    mut done: impl FnMut(&[FortNode]) -> bool,
) {
    let n = engines.len();
    for _ in 0..steps {
        let mut q: VecDeque<(usize, BftOutboundMsg)> = VecDeque::new();
        for i in 0..n {
            if !online[i] {
                continue;
            }
            for m in engines[i].tick().await.unwrap() {
                q.push_back((i, m));
            }
        }
        let mut guard = 0usize;
        while let Some((src, msg)) = q.pop_front() {
            guard += 1;
            if guard > 10_000 {
                break;
            }
            match msg {
                BftOutboundMsg::NeedBlock { height } => {
                    if let Some(blk) = nodes.iter().enumerate().find_map(|(j, nd)| {
                        if j != src && online[j] {
                            nd.get_block(height)
                                .or_else(|| nd.get_pending_bft_block(height))
                        } else {
                            None
                        }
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
                    for dst in 0..n {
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
        if done(nodes) {
            break;
        }
        if sleep_ms > 0 {
            tokio::time::sleep(Duration::from_millis(sleep_ms)).await;
        }
    }
}

fn assert_no_forks(nodes: &[FortNode]) {
    let max_h = nodes.iter().map(|n| n.latest_height()).max().unwrap_or(0);
    for h in 1..=max_h {
        let mut expected_hash = None;
        for n in nodes {
            if let Some(blk) = n.get_block(h) {
                let bh = blk.header.block_hash();
                match expected_hash {
                    None => expected_hash = Some(bh),
                    Some(exp) => assert_eq!(exp, bh, "FORK DETECTED at height {h}!"),
                }
            }
        }
    }
}

#[tokio::test]
async fn chaos2_reproduce_3validator_halt_and_recovery() {
    let (nodes, mut engines, _stats, _roster) = make_v13_cluster(3);
    assert_eq!(nodes[0].quorum_threshold_for_height(1), 3, "N=3 requires strict 3/3 quorum (f=0)");
    let (qw, tw) = nodes[0].weighted_quorum_threshold();
    assert_eq!((qw, tw), (3, 3));

    // All 3 online -> advance cleanly to height >= 3
    let mut online = vec![true, true, true];
    pump_cluster(&nodes, &mut engines, &online, 5, 5).await;
    let h_before = nodes[0].latest_height();
    assert!(h_before >= 2, "expected 3-node cluster to advance, got {h_before}");
    assert_no_forks(&nodes);

    // Stop 1 validator (reproducing overnight Run 2 Phase 4 leader kill on N=3!)
    online[0] = false;
    let h_at_kill = nodes[1].latest_height().max(nodes[2].latest_height());
    pump_cluster(&nodes, &mut engines, &online, 12, 30).await;
    let h_during_halt = nodes[1].latest_height().max(nodes[2].latest_height());
    assert_eq!(
        h_during_halt, h_at_kill,
        "N=3 with 1 validator offline MUST halt safely (strict quorum 3/3, f=0)"
    );
    assert_no_forks(&nodes);

    // Restore validator 0 -> consensus MUST automatically resume and catch up!
    online[0] = true;
    pump_cluster(&nodes, &mut engines, &online, 25, 35).await;
    let h_after = nodes.iter().map(|n| n.latest_height()).min().unwrap();
    assert!(
        h_after > h_at_kill + 1,
        "N=3 cluster must automatically resume after validator 0 recovers: before={h_at_kill}, after={h_after}"
    );
    assert_no_forks(&nodes);
}

#[tokio::test]
async fn chaos2_10validator_v13_weighted_leader_failover_and_quorum_loss_recovery() {
    let (nodes, mut engines, stats, _roster) = make_v13_cluster(10);

    // Verify V13 100-seat weighted committee invariants on-chain
    let params = nodes[0].active_protocol_params(1);
    assert_eq!(params.protocol_version, PROTOCOL_VERSION_V13_080);
    assert!(params.enable_weighted_bft_committee());
    assert_eq!(MAX_COMMITTEE_SEATS, 100);

    let sel = nodes[0].selected_weighted_committee();
    assert_eq!(sel.seats.len(), 10);
    assert_eq!(sel.total_weight, 10);
    for s in &sel.seats {
        assert_eq!(s.weight, 1);
        // Strictly <= 1/3 (in fact 10% = 1000 bps)
        assert!(u128::from(s.weight) * 3 <= sel.total_weight);
    }
    let (qw, tw) = nodes[0].weighted_quorum_threshold();
    assert_eq!((qw, tw), (7, 10), "N=10 strict weighted quorum MUST be 7/10 (f=3)");

    // Phase A: All 10 online -> advance baseline blocks
    let mut online = vec![true; 10];
    pump_cluster_until(&nodes, &mut engines, &online, 40, 20, |ns| {
        ns.iter().map(|n| n.latest_height()).min().unwrap() >= 2
    })
    .await;
    let h_base = nodes.iter().map(|n| n.latest_height()).min().unwrap();
    assert!(h_base >= 2, "expected 10-validator baseline >= 2, got {h_base}");
    assert_no_forks(&nodes);

    // Phase B: Single-leader failure -> MUST trigger automatic view change & proposer replacement WITHOUT halting!
    let next_h = nodes.iter().map(|n| n.latest_height()).max().unwrap() + 1;
    let active_bft_h = stats
        .iter()
        .map(|s| s.snapshot().0)
        .max()
        .unwrap_or(next_h)
        .max(next_h);
    let active_comm = nodes[0].active_committee();
    let leader_addr = deterministic_proposer(&active_comm, active_bft_h, 0).unwrap();
    let leader_idx = nodes
        .iter()
        .position(|n| n.validator_address() == leader_addr)
        .unwrap();
    online[leader_idx] = false;

    let online_b = online.clone();
    let stats_b = stats.clone();
    pump_cluster_until(&nodes, &mut engines, &online, 80, 120, |ns| {
        let min_h = ns
            .iter()
            .enumerate()
            .filter(|(i, _)| online_b[*i])
            .map(|(_, n)| n.latest_height())
            .min()
            .unwrap();
        let vcs: u64 = stats_b.iter().map(|s| s.snapshot().2).sum();
        min_h >= next_h + 1 && vcs > 0
    })
    .await;
    let h_after_leader_kill = nodes
        .iter()
        .enumerate()
        .filter(|(i, _)| online[*i])
        .map(|(_, n)| n.latest_height())
        .min()
        .unwrap();
    let total_view_changes: u64 = stats
        .iter()
        .map(|s| s.snapshot().2)
        .sum();
    assert!(
        h_after_leader_kill >= next_h + 1,
        "10-validator cluster must tolerate leader kill without halting (next_h={next_h}, got={h_after_leader_kill})"
    );
    assert!(
        total_view_changes > 0,
        "single-leader failure must record at least one automatic BFT view change"
    );
    assert_no_forks(&nodes);

    // Phase C: Triple validator failure (f = 3 -> 7/10 online, exact quorum) -> MUST continue finalizing!
    let mut victims = vec![leader_idx];
    for i in 0..10 {
        if victims.len() == 3 {
            break;
        }
        if !victims.contains(&i) {
            victims.push(i);
            online[i] = false;
        }
    }
    let h_before_f3 = nodes
        .iter()
        .enumerate()
        .filter(|(i, _)| online[*i])
        .map(|(_, n)| n.latest_height())
        .max()
        .unwrap();
    let online_c = online.clone();
    pump_cluster_until(&nodes, &mut engines, &online, 80, 120, |ns| {
        ns.iter()
            .enumerate()
            .filter(|(i, _)| online_c[*i])
            .map(|(_, n)| n.latest_height())
            .min()
            .unwrap()
            > h_before_f3
    })
    .await;
    let h_after_f3 = nodes
        .iter()
        .enumerate()
        .filter(|(i, _)| online[*i])
        .map(|(_, n)| n.latest_height())
        .min()
        .unwrap();
    assert!(
        h_after_f3 > h_before_f3,
        "7/10 online (f=3) must keep advancing: before={h_before_f3}, after={h_after_f3}"
    );
    assert_no_forks(&nodes);

    // Phase D: Quorum loss (4 offline -> 6/10 online < 7/10 quorum) -> MUST halt safely with 0 forks!
    let fourth = (0..10).find(|i| online[*i]).unwrap();
    online[fourth] = false;
    victims.push(fourth);
    // Let any in-flight Commit QC finish on the current height first, then snapshot height
    pump_cluster(&nodes, &mut engines, &online, 2, 5).await;
    let h_at_quorum_loss = nodes
        .iter()
        .enumerate()
        .filter(|(i, _)| online[*i])
        .map(|(_, n)| n.latest_height())
        .max()
        .unwrap();
    pump_cluster(&nodes, &mut engines, &online, 12, 30).await;
    let h_during_quorum_loss = nodes
        .iter()
        .enumerate()
        .filter(|(i, _)| online[*i])
        .map(|(_, n)| n.latest_height())
        .max()
        .unwrap();
    assert_eq!(
        h_during_quorum_loss, h_at_quorum_loss,
        "6/10 online (< 2/3 weight) MUST halt safely without committing sub-quorum blocks"
    );
    assert_no_forks(&nodes);

    // Phase E: Quorum restoration (bring all 4 offline validators back -> 10/10 online) -> MUST auto-recover & converge!
    for &v in &victims {
        online[v] = true;
    }
    pump_cluster_until(&nodes, &mut engines, &online, 80, 120, |ns| {
        ns.iter().map(|n| n.latest_height()).min().unwrap() > h_at_quorum_loss + 1
    })
    .await;
    let min_h_final = nodes.iter().map(|n| n.latest_height()).min().unwrap();
    let max_h_final = nodes.iter().map(|n| n.latest_height()).max().unwrap();
    assert!(
        min_h_final > h_at_quorum_loss + 1,
        "cluster must automatically resume & catch up all 10 validators after quorum restore: halt={h_at_quorum_loss}, min_final={min_h_final}, max_final={max_h_final}"
    );
    assert_no_forks(&nodes);
    // Verify identical finalized state root across all 10 nodes at `min_h_final`
    let ref_root = nodes[0].get_block(min_h_final).unwrap().header.state_root;
    for (idx, n) in nodes.iter().enumerate() {
        let blk = n.get_block(min_h_final).unwrap();
        assert_eq!(
            blk.header.state_root, ref_root,
            "validator {idx} diverged in state_root at height {min_h_final}"
        );
        for ch in 1..=min_h_final {
            assert!(
                n.get_finality_certificate(ch).is_some(),
                "validator {idx} missing finality certificate at height {ch}"
            );
        }
    }
}
