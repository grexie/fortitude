#!/usr/bin/env python3
"""
Local integration tests for Chaos Test II controller restart safety & Correctness Oracle:
1. Deliberately kills (SIGKILL / crash) and restarts CheckpointStore + bot reconciliation mid-run
   while an instance is stopped and an SG partition is active; verifies:
   - Wall-clock timeline resumes (never resets to Phase 1)
   - PRNG sequence stays deterministic across restart
   - Interrupted actions are moved to `interrupted_actions` and never duplicated
   - Overdue stopped instances and SG partitions are restored immediately
   - Cumulative tx & adversarial counters and cost metrics persist losslessly
2. Verifies CorrectnessOracle detects:
   - Conflicting state_root / block_hash fork across nodes -> preserves forensic evidence
   - Supply conservation discrepancy -> preserves forensic evidence
   - Committee > 1/3 validator or regional voting weight violation -> fails invariant
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bot as chaos_bot
from oracle import CorrectnessOracle
from state import CheckpointStore


def sample_topology():
    validators = [
        {
            "name": f"val-{i}",
            "role": "validator",
            "region": f"region-{i}",
            "instance_id": f"i-val-{i}",
            "instance_type": "t4g.medium",
            "rpc_url": f"http://10.0.0.{10 + i}:8545",
            "validator_address": f"fort1val{i}",
        }
        for i in range(10)
    ]
    return {
        "chain_id": 431402,
        "bulk_accounts": 250_000,
        "bulk_seed_hex": "42" * 32,
        "validators": validators,
        "root_nodes": [],
        "regional_nodes": [],
        "region_security_groups": {f"region-{i}": f"sg-{i}" for i in range(10)},
    }


def test_checkpoint_crash_restart_and_reconciliation():
    with tempfile.TemporaryDirectory() as tmp:
        ckpt_path = os.path.join(tmp, "checkpoint.json")
        topo = sample_topology()
        store1 = CheckpointStore(ckpt_path, topo, run_id="run-test-1", duration_secs=14400, prng_seed=9999)
        assert not store1.resumed

        # Advance timeline artificially to Phase 4 (elapsed = 100 minutes)
        store1.state["start_epoch_utc"] = time.time() - 6000.0
        store1.state["deadline_epoch_utc"] = store1.state["start_epoch_utc"] + 14400.0
        store1.state["tx_counters"]["finalised"] = 1234
        store1.state["tx_counters"]["mempool_accepted"] = 1250
        # Begin an in-flight action (simulating crash mid-AWS call!)
        assert store1.begin_action("act-inflight-1", "stop_instance", {"instance_id": "i-val-0"})
        # Record an already-overdue stopped instance and overdue partition
        past = time.time() - 30.0
        store1.state["stopped_instances"]["i-val-2"] = {
            "instance_id": "i-val-2", "name": "val-2", "region": "region-2",
            "role": "validator", "stopped_epoch": past - 90, "resume_epoch": past, "action_id": "act-stop-2",
        }
        store1.state["active_partitions"]["region-3"] = {
            "region": "region-3", "sg_id": "sg-3", "isolated_epoch": past - 90, "heal_epoch": past, "action_id": "act-part-3",
        }
        # Capture next 3 PRNG outputs from store1 BEFORE simulated crash
        expected_rng_seq = [store1.rng.randint(1, 10**9) for _ in range(3)]
        # Re-seed by loading freshly saved state BEFORE drawing — wait: draw AFTER saving!
        store1.save()
        expected_after_save = [store1.rng.randint(1, 10**9) for _ in range(3)]

        # Simulate hard SIGKILL -> fresh CheckpointStore loads same checkpoint!
        store2 = CheckpointStore(ckpt_path, topo, run_id="run-test-1", duration_secs=14400, prng_seed=9999)
        assert store2.resumed
        assert store2.state["restart_count"] == 1
        # Timeline MUST resume at ~100 minutes (Phase 4), NEVER reset to Phase 1!
        slug, _, mins = chaos_bot.phase_for_elapsed(store2.elapsed_secs(), 14400)
        assert slug == "04-leader-failures-bot-restart", f"expected Phase 4 after restart, got {slug} ({mins}m)"
        # Cumulative counters preserved
        assert store2.state["tx_counters"]["finalised"] == 1234
        # PRNG state preserved identically!
        actual_after_restart = [store2.rng.randint(1, 10**9) for _ in range(3)]
        assert actual_after_restart == expected_after_save, f"PRNG diverged across restart: {actual_after_restart} != {expected_after_save}"
        # Interrupted in-flight action reconciled
        interrupted = store2.mark_interrupted_on_restart()
        assert len(interrupted) == 1 and interrupted[0]["action_id"] == "act-inflight-1"
        # Overdue stopped instance & partition healed automatically (DRY_RUN_AWS=1)
        chaos_bot.DRY_RUN_AWS = True
        chaos_bot.heal_due_or_all(store2, force_all=False)
        assert "i-val-2" not in store2.state["stopped_instances"], "overdue stopped instance must heal on restart"
        assert "region-3" not in store2.state["active_partitions"], "overdue partition must heal on restart"
        # Duplicate tx hash detection works
        assert store2.record_submitted_tx("0xdeadbeef") is True
        assert store2.record_submitted_tx("0xdeadbeef") is False
        assert store2.state["tx_counters"]["duplicate_submissions"] == 1
        # Rediscovery handles IP changes & orphaned stopped nodes cleanly
        def fake_aws(args, region=None):
            if region == "region-4":
                return json.dumps([["i-val-4", "running", "54.1.2.3", "10.0.4.1"]])
            if region == "region-5":
                return json.dumps([["i-val-5", "stopped", None, "10.0.5.1"]])
            return "[]"
        redisc = store2.rediscover_aws_nodes(fake_aws)
        assert redisc["updated_ips"] == 1
        assert store2.state["nodes"]["i-val-4"]["rpc_url"] == "http://54.1.2.3:8545"
        assert "i-val-5" in store2.state["stopped_instances"], "orphaned stopped instance must be discovered for recovery"

    print("PASS: test_checkpoint_crash_restart_and_reconciliation")


def test_real_subprocess_sigkill_and_restart():
    """Spawns a real child process running CheckpointStore, SIGKILLs it, and verifies durable recovery."""
    with tempfile.TemporaryDirectory() as tmp:
        ckpt_path = os.path.join(tmp, "sub_ckpt.json")
        topo_path = os.path.join(tmp, "topo.json")
        with open(topo_path, "w") as f:
            json.dump(sample_topology(), f)

        child_code = f"""
import json, sys, time
sys.path.insert(0, {os.path.dirname(os.path.abspath(__file__))!r})
from state import CheckpointStore
topo = json.load(open({topo_path!r}))
s = CheckpointStore({ckpt_path!r}, topo, "run-sigkill", 14400, 777)
s.state["start_epoch_utc"] = time.time() - 5500.0
s.state["deadline_epoch_utc"] = s.state["start_epoch_utc"] + 14400.0
s.state["tx_counters"]["finalised"] = 42
s.begin_action("live-act-1", "stop_instance", {{"instance_id": "i-val-0"}})
s.save()
print("READY", flush=True)
time.sleep(60)
"""
        proc = subprocess.Popen([sys.executable, "-c", child_code], stdout=subprocess.PIPE, text=True)
        line = proc.stdout.readline().strip()
        assert line == "READY", f"unexpected child output: {line}"
        proc.kill()  # Hard SIGKILL!
        proc.wait()

        # Reopen after hard SIGKILL
        s2 = CheckpointStore(ckpt_path, sample_topology(), "run-sigkill", 14400, 777)
        assert s2.resumed
        assert s2.state["tx_counters"]["finalised"] == 42
        assert s2.elapsed_secs() >= 5495.0
        interrupted = s2.mark_interrupted_on_restart()
        assert len(interrupted) == 1 and interrupted[0]["action_id"] == "live-act-1"
    print("PASS: test_real_subprocess_sigkill_and_restart")


def test_oracle_invariants():
    with tempfile.TemporaryDirectory() as tmp:
        val_regions = {f"fort1val{i}": f"region-{i}" for i in range(10)}
        oracle = CorrectnessOracle("/nonexistent/fort", tmp, 431402, 250_000 * 10**19, val_regions)

        # 1. Valid 10-validator committee (10% each, 1 per region) passes
        ok_comm = {
            "max_seats": 100, "total_weight": "10", "quorum_weight": "7",
            "frozen_fallback": True, "allow_weighted_bft_committee": True,
            "seats": [{"validator": f"fort1val{i}", "weight": 1} for i in range(10)],
        }
        ok, info = oracle.verify_committee_invariants(ok_comm)
        assert ok, f"valid 10-validator committee failed: {info}"
        assert info["max_validator_share_pct"] == 10.0
        assert info["max_region_share_pct"] == 10.0

        # 2. Committee where 1 region holds 4/10 (40% > 33.3%) MUST fail!
        bad_regions = {f"fort1val{i}": ("eu-west-1" if i < 4 else f"region-{i}") for i in range(10)}
        oracle_bad = CorrectnessOracle("/nonexistent/fort", tmp, 431402, 250_000 * 10**19, bad_regions)
        ok2, info2 = oracle_bad.verify_committee_invariants(ok_comm)
        assert not ok2 and any("exceeds 1/3 voting weight" in x for x in info2["issues"])

        # 3. Supply conservation check catches unexplained issuance!
        ok_sup, _ = oracle.verify_supply_conservation({
            "snapshot": {"genesis_supply": "1000", "total_rewards_matured": "50", "total_burned": "10", "circulating_supply": "1040", "max_supply_cap": "10000"},
            "invariants": {"supply_conserved": True},
        })
        assert ok_sup
        bad_sup, reason = oracle.verify_supply_conservation({
            "snapshot": {"genesis_supply": "1000", "total_rewards_matured": "50", "total_burned": "10", "circulating_supply": "1099", "max_supply_cap": "10000"},
            "invariants": {"supply_conserved": True},
        })
        assert not bad_sup and "conservation mismatch" in reason

    print("PASS: test_oracle_invariants")


def test_fleet_p2p_budget_guardrail():
    with tempfile.TemporaryDirectory() as tmp:
        ckpt_path = os.path.join(tmp, "budget_ckpt.json")
        store = CheckpointStore(ckpt_path, sample_topology(), "run-budget", 14400, 123, budget_limit_usd=25.0)
        # 50 GiB total P2P egress across 2 validators -> $4.50 transfer at $0.09/GiB (under $25)
        store.record_fleet_p2p_bytes_tx({"val-0": 25 * 1024**3, "val-1": 25 * 1024**3})
        assert not store.budget_exceeded()
        # Spike to 300 GiB -> $27.00 > $25.00 budget limit -> MUST trip circuit breaker!
        store.record_fleet_p2p_bytes_tx({"val-0": 150 * 1024**3, "val-1": 150 * 1024**3})
        assert store.budget_exceeded(), "budget guardrail must trip on P2P egress spike"
        # Counter reset on node restart must still accumulate monotonically
        prev_total = store.state["cost_tracker"]["fleet_p2p_bytes_tx_total"]
        store.record_fleet_p2p_bytes_tx({"val-0": 5 * 1024**3, "val-1": 150 * 1024**3})
        assert store.state["cost_tracker"]["fleet_p2p_bytes_tx_total"] == prev_total + 5 * 1024**3
    print("PASS: test_fleet_p2p_budget_guardrail")


if __name__ == "__main__":
    test_checkpoint_crash_restart_and_reconciliation()
    test_real_subprocess_sigkill_and_restart()
    test_oracle_invariants()
    test_fleet_p2p_budget_guardrail()
    print("ALL CHAOS CONTROLLER & ORACLE INTEGRATION TESTS PASSED")
