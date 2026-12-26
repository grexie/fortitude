//! End-to-end 4-node BFT live V10 -> V11 signaling-gated upgrade, SQLite restart hydration,
//! and zero-vote follower replay test for Chain `4314` (`v0.7.0`).

use fort_crypto::{Address, PqKeypair, SigAlg};
use fort_node::{
    spawn_bft_p2p_runner, BftEngineConfig, FortNode, NodeConfig, P2pConfig, P2pHandle,
    ProtocolSchedule,
};
use fort_state::{MemoryStateProvider, SqliteStateProvider, StateProvider};
use fort_vm::FortVm;
use std::sync::Arc;
use std::time::Duration;

fn make_bft_node(
    kp: PqKeypair,
    roster: Vec<Address>,
    db: Option<&std::path::Path>,
    signal: Option<u32>,
) -> FortNode {
    let mut cfg = NodeConfig::devnet_default().unwrap();
    cfg.chain_id = 4314;
    cfg.validator_key = kp;
    cfg.trusted_validators = roster;
    cfg.protocol_schedule = ProtocolSchedule::v10_bft_genesis();
    cfg.protocol_schedule.local_upgrade_signal = signal;
    cfg.slot_interval = Duration::from_millis(60);
    let provider: Arc<dyn StateProvider> = match db {
        Some(p) => Arc::new(SqliteStateProvider::open(p).unwrap()),
        None => Arc::new(MemoryStateProvider::new()),
    };
    FortNode::new(cfg, provider, FortVm::with_v9_defaults().unwrap())
}

#[tokio::test]
async fn v070_bft_v10_to_v11_live_signaling_upgrade_restart_and_follower_replay() {
    let dir = std::env::temp_dir().join(format!(
        "fort_v070_bft_upgrade_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();

    let kps: Vec<PqKeypair> = (0..4)
        .map(|_| PqKeypair::generate(SigAlg::MlDsa65).unwrap())
        .collect();
    let mut roster: Vec<Address> = kps.iter().map(|k| k.address()).collect();
    roster.sort();

    // Phase 1: Start 4 SQLite-backed BFT validators where ONLY 2-of-4 signal V11.
    // 2/4 (< 2/3) MUST NOT activate V11 even past activation_height = 10!
    let mut nodes = Vec::new();
    let mut p2ps = Vec::new();
    let mut addrs = Vec::new();
    let mut runners = Vec::new();

    for (i, kp) in kps.iter().enumerate() {
        let sig = if i < 2 { Some(11) } else { None };
        let n = make_bft_node(
            kp.clone(),
            roster.clone(),
            Some(&dir.join(format!("val-{i}.sqlite"))),
            sig,
        );
        let mut pcfg = P2pConfig::default_for_bind("127.0.0.1:0".parse().unwrap());
        pcfg.validator_allowlist = Some(roster.clone());
        pcfg.allow_public_followers = true;
        pcfg.max_per_ip = 64;
        let p = P2pHandle::start(n.clone(), pcfg).await.unwrap();
        addrs.push(p.local_addr().to_string());
        nodes.push(n);
        p2ps.push(p);
    }

    for i in 0..4 {
        for j in (i + 1)..4 {
            let pi = p2ps[i].clone();
            let target = addrs[j].clone();
            tokio::spawn(async move {
                let _ = pi.connect_peer(target).await;
            });
        }
    }
    for _ in 0..80 {
        if p2ps.iter().all(|p| p.validator_peer_count() == 3) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(p2ps.iter().all(|p| p.validator_peer_count() == 3));

    for i in 0..4 {
        let bcfg = BftEngineConfig {
            slot_interval: Duration::from_millis(80),
            base_round_timeout: Duration::from_secs(4),
            max_round_timeout: Duration::from_secs(10),
            ..Default::default()
        };
        runners.push(spawn_bft_p2p_runner(nodes[i].clone(), p2ps[i].clone(), bcfg).unwrap());
    }

    // Advance past activation_height = 10 to height >= 12
    for _ in 0..200 {
        if nodes.iter().all(|n| n.latest_height() >= 12) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        nodes.iter().all(|n| n.latest_height() >= 12),
        "cluster failed to reach height 12 under V10"
    );
    for (i, n) in nodes.iter().enumerate() {
        let h = n.latest_height();
        let params = n.active_protocol_params(h);
        assert_eq!(
            params.protocol_version, 10,
            "val {i} must stay on V10 with only 2-of-4 signaling"
        );
        let blk = n.get_block(h).unwrap();
        assert!(blk.header.supply_root.is_none());
    }

    // Phase 2: Rolling restart validator 2 from SQLite with `local_upgrade_signal = Some(11)`
    // (now 3-of-4 validators signal V11; validator 3 still does NOT signal).
    runners.remove(2).shutdown().await;
    p2ps.remove(2).shutdown();
    drop(nodes.remove(2));
    tokio::time::sleep(Duration::from_millis(150)).await;

    let restarted_v2 = make_bft_node(
        kps[2].clone(),
        roster.clone(),
        Some(&dir.join("val-2.sqlite")),
        Some(11),
    );
    let mut pcfg2 = P2pConfig::default_for_bind("127.0.0.1:0".parse().unwrap());
    pcfg2.validator_allowlist = Some(roster.clone());
    pcfg2.allow_public_followers = true;
    pcfg2.max_per_ip = 64;
    let p2 = P2pHandle::start(restarted_v2.clone(), pcfg2).await.unwrap();
    for (idx, addr) in addrs.iter().enumerate() {
        if idx != 2 {
            let pi = p2.clone();
            let target = addr.clone();
            tokio::spawn(async move {
                let _ = pi.connect_peer(target).await;
            });
        }
    }
    let bcfg2 = BftEngineConfig {
        slot_interval: Duration::from_millis(80),
        base_round_timeout: Duration::from_secs(4),
        max_round_timeout: Duration::from_secs(10),
        ..Default::default()
    };
    let r2 = spawn_bft_p2p_runner(restarted_v2.clone(), p2.clone(), bcfg2).unwrap();

    nodes.insert(2, restarted_v2);
    p2ps.insert(2, p2);
    runners.insert(2, r2);

    // Wait for ALL 4 validators (including non-signaling val 3) to activate V11 and finalize >= 4 V11 blocks!
    let mut v11_ready = false;
    for _ in 0..300 {
        let all_v11 = nodes.iter().all(|n| {
            let h = n.latest_height();
            n.active_protocol_params(h).protocol_version == 11
                && n.get_block(h)
                    .map(|b| b.header.protocol_version == 11 && b.header.supply_root.is_some())
                    .unwrap_or(false)
        });
        if all_v11 {
            let min_h = nodes.iter().map(|n| n.latest_height()).min().unwrap();
            if min_h >= 20 {
                v11_ready = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    for r in runners {
        r.shutdown().await;
    }
    for p in p2ps {
        p.shutdown();
    }
    assert!(
        v11_ready,
        "4-node BFT cluster failed to cleanly activate Protocol V11 after 3-of-4 signaling"
    );

    // Find common finalized tip across all 4 validators and verify exact consensus parity!
    let common_h = nodes.iter().map(|n| n.latest_height()).min().unwrap();
    let ref_blk = nodes[0].get_block(common_h).unwrap();
    assert_eq!(ref_blk.header.protocol_version, 11);
    assert!(ref_blk.header.supply_root.is_some());
    let ref_params = nodes[0].active_protocol_params(common_h);
    assert!(ref_params.fixed_resource_fees);
    assert!(ref_params.allow_fip115_custody);
    assert!(ref_params.allow_fee_sponsorship);

    for (i, n) in nodes.iter().enumerate() {
        let blk = n.get_block(common_h).unwrap();
        assert_eq!(
            blk.header.block_hash(),
            ref_blk.header.block_hash(),
            "val {i} block hash diverged at height {common_h}"
        );
        assert_eq!(
            blk.header.supply_root,
            ref_blk.header.supply_root,
            "val {i} supply_root diverged at height {common_h}"
        );
    }

    // Phase 3: Replay every block 1..=common_h from scratch on a clean follower RPC node
    // with ZERO off-chain readiness_votes and confirm deterministic V10 -> V11 activation!
    let follower_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let follower = make_bft_node(follower_kp, roster.clone(), None, None);
    let mut saw_v10 = false;
    let mut v11_act_h = None;
    for h in 1..=common_h {
        let blk = nodes[0].get_block(h).unwrap();
        if blk.header.protocol_version == 10 {
            saw_v10 = true;
            assert!(blk.header.supply_root.is_none());
        } else if blk.header.protocol_version == 11 {
            if v11_act_h.is_none() {
                v11_act_h = Some(h);
            }
            assert!(blk.header.supply_root.is_some());
        }
        follower
            .apply_verified_block(blk)
            .await
            .unwrap_or_else(|e| panic!("follower replay failed at height {h}: {e}"));
    }
    assert!(saw_v10, "expected pre-activation V10 blocks");
    assert!(
        v11_act_h.unwrap_or(0) > 12,
        "V11 must activate only after 3rd validator signaled (act_h={v11_act_h:?})"
    );
    assert_eq!(follower.latest_height(), common_h);
    assert_eq!(follower.active_protocol_params(common_h).protocol_version, 11);
    assert_eq!(
        Some(follower.supply_snapshot().supply_root()),
        ref_blk.header.supply_root
    );
    assert_eq!(
        follower.get_block(common_h).unwrap().header.block_hash(),
        ref_blk.header.block_hash()
    );

    let _ = std::fs::remove_dir_all(&dir);
}
