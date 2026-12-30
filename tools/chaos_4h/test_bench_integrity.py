#!/usr/bin/env python3
"""Regression tests for Chaos III / Planetary I / Oracle benchmark integrity remediations.

Covers:
- BENCH-001 (Adv / Astra / Codex BENCH-002):
  Exact counterexample `[H=10 (tx=0, ts=0), H=11 (tx=64512, ts=3260), H=12 (tx=0, ts=12500)]`
  must compute `6981.82 TPS` using `ts[12] - ts[11]`, NEVER `19,788.96 TPS` via `ts[11] - ts[10]`.
  Also verifies `commit_completed_ms` override, rejection of `< 5.0s` burst windows, and skipping
  incomplete trailing windows lacking `ts[j + 1]`.
- Grokbot BENCH-002:
  * `oracle.py` queries `/finality/{h}` (NEVER `/finality-certificate/{h}`), cross-checks
    `/block/{h}?header_only=true`, and fails closed with `FORK_CHECK_INCOMPLETE` when `>= 2`
    healthy nodes exist at `common_h > 0` but `< 2` hashes were returned.
  * `verify_contiguous_common_heights` checks EVERY contiguous height `start..=common_h`, catches
    mid-range forks that 3-height sampling missed, and fails closed on missing fetches or low quorum.
  * `is_clean_adversarial_rejection` accepts ONLY HTTP `400..=499` (never HTTP `500` or `0`).
- BENCH-003/004/005:
  * `compute_offered_vs_accepted` tracks rejected batches/txs accurately.
  * `planetary1_visa_scale.py` and `chaos3_1000tps.py` default `broadcast_all=False` and
    `FORT_VALIDATOR_COMPACT_BLOCKS=0`, avoid `os.popen(... --seed-hex ...)`, and emit
    `campaign_manifest`.
"""

from __future__ import annotations

import http.server
import json
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path

CHAOS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(CHAOS_DIR))

import bench_metrics as bm
import chaos3_1000tps as chaos3
import planetary1_visa_scale as planetary1
from oracle import CorrectnessOracle


class BenchIntegrityTests(unittest.TestCase):
    def test_bench001_exact_off_by_one_counterexample(self):
        # Exact BENCH-001 counterexample:
        # H=10: 0 tx @ ts=0ms
        # H=11: 64,512 tx @ ts=3260ms (build start; takes 9.24s to execute+commit!)
        # H=12: 0 tx @ ts=12500ms
        # Old buggy formula: 64512 / ((3260 - 0)/1000) = 19,788.96 TPS!
        # Audited formula:   64512 / ((12500 - 3260)/1000) = 6,981.82 TPS!
        series = [
            (10, 0, 0, 0, 0),
            (11, 3260, 64512, 0, 0),
            (12, 12500, 0, 0, 0),
        ]
        tps, detail = bm.compute_sustained_block_window_tps(
            series, min_window_secs=5.0, min_txs_per_block=1024
        )
        self.assertAlmostEqual(tps, 6981.82, places=2)
        self.assertEqual(detail["from_height"], 11)
        self.assertEqual(detail["to_height"], 11)
        self.assertEqual(detail["start_ts_ms"], 3260)
        self.assertEqual(detail["end_ts_ms"], 12500)
        self.assertEqual(detail["elapsed_s"], 9.24)
        self.assertEqual(detail["end_ts_source"], "next_block_timestamp_ms")
        self.assertLess(tps, 7000.0)

    def test_bench001_skips_missing_next_block_and_retires_sub_5s_burst(self):
        # Without H=12, H=11 has no ts[12] and no commit_completed_ms -> MUST return 0.0 (never ts[11]-ts[10])!
        incomplete = [(10, 0, 0), (11, 3260, 64512)]
        tps, detail = bm.compute_sustained_block_window_tps(incomplete, min_window_secs=5.0)
        self.assertEqual(tps, 0.0)
        self.assertEqual(detail, {})

        # A short 0.5s burst must NOT satisfy min_window_secs=5.0
        short_burst = [(10, 0, 0), (11, 1000, 65536), (12, 1500, 0)]
        tps_short, _ = bm.compute_sustained_block_window_tps(short_burst, min_window_secs=5.0)
        self.assertEqual(tps_short, 0.0)

        # Explicit commit_completed_ms is honored cleanly
        explicit = [{"height": 11, "timestamp_ms": 3260, "tx_count": 64512, "commit_completed_ms": 12500}]
        tps_cc, detail_cc = bm.compute_sustained_block_window_tps(explicit, min_window_secs=5.0)
        self.assertAlmostEqual(tps_cc, 6981.82, places=2)
        self.assertEqual(detail_cc["end_ts_source"], "commit_completed_ms")

    def test_grokbot_bench002_contiguous_fork_check_catches_midrange_fork_and_missing_fetches(self):
        vals = [{"name": "v0"}, {"name": "v1"}, {"name": "v2"}, {"name": "v3"}]

        # 1. Clean contiguous range 10..15 passes
        def clean_blk(v, h):
            return {"block_hash": f"bh-{h}", "header": {"state_root": f"sr-{h}"}}

        def clean_cert(v, h):
            return {"height": h, "block_hash": f"bh-{h}", "attestations": [1, 2, 3]}

        ok = bm.verify_contiguous_common_heights(vals, 10, 15, clean_blk, clean_cert, min_quorum=3)
        self.assertTrue(ok["verified_ok"])
        self.assertEqual(ok["heights_expected"], 6)
        self.assertEqual(ok["heights_verified"], 6)
        self.assertEqual(ok["missing_fetches"], 0)
        self.assertEqual(ok["forks"], [])

        # 2. Fork at height 13 (NOT start=10, mid=12, or end=15!) MUST be caught!
        def forked_blk(v, h):
            if h == 13 and v["name"] == "v2":
                return {"block_hash": "bh-13-FORK", "header": {"state_root": "sr-13-FORK"}}
            return clean_blk(v, h)

        forked = bm.verify_contiguous_common_heights(vals, 10, 15, forked_blk, clean_cert, min_quorum=3)
        self.assertFalse(forked["verified_ok"])
        self.assertEqual(forked["forks"], [13])

        # 3. Missing HTTP fetch MUST fail closed (never silently pass!)
        def flaky_blk(v, h):
            if h == 14 and v["name"] == "v3":
                raise RuntimeError("timeout")
            return clean_blk(v, h)

        flaky = bm.verify_contiguous_common_heights(vals, 10, 15, flaky_blk, clean_cert, min_quorum=3)
        self.assertFalse(flaky["verified_ok"])
        self.assertEqual(flaky["missing_fetches"], 1)

        # 4. Weak quorum cert (2 < 3 attestations) MUST fail closed!
        def weak_cert(v, h):
            if h == 11:
                return {"height": h, "block_hash": f"bh-{h}", "attestations": [1, 2]}
            return clean_cert(v, h)

        weak = bm.verify_contiguous_common_heights(vals, 10, 15, clean_blk, weak_cert, min_quorum=3)
        self.assertFalse(weak["verified_ok"])
        self.assertEqual(weak["quorum_violations"], [11])

    def test_grokbot_bench002_oracle_queries_finality_endpoint_and_fails_closed(self):
        seen_paths = []
        mode = {"serve_finality": True}

        class MockNodeHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _json(self, code, obj):
                raw = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                seen_paths.append(self.path)
                if self.path == "/status":
                    self._json(200, {"height": 5, "state_root": "0xaa" * 16, "certificates_complete": True})
                elif self.path == "/readyz":
                    self._json(200, {"ok": True})
                elif self.path == "/supply":
                    self._json(200, {"snapshot": {"genesis_supply": "100", "total_rewards_matured": "0", "total_burned": "0", "circulating_supply": "100", "max_supply_cap": "1000"}, "invariants": {"supply_conserved": True}})
                elif self.path == "/committee":
                    self._json(200, {"max_seats": 4, "total_weight": "4", "quorum_weight": "3", "seats": [{"validator": f"fort1v{i}", "weight": 1} for i in range(4)]})
                elif self.path == "/finality/5":
                    if mode["serve_finality"]:
                        self._json(200, {"height": 5, "block_hash": "bh-5", "attestations": [1, 2, 3]})
                    else:
                        self._json(404, {"error": "not found"})
                elif self.path == "/block/5?header_only=true":
                    self._json(200, {"block_hash": "bh-5", "header": {"state_root": "0xaa" * 16}})
                else:
                    self._json(404, {"error": f"unexpected path {self.path}"})

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MockNodeHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            nodes = [
                {"name": "n0", "region": "r0", "role": "validator", "instance_id": "i-0", "rpc_url": f"http://127.0.0.1:{port}"},
                {"name": "n1", "region": "r1", "role": "validator", "instance_id": "i-1", "rpc_url": f"http://127.0.0.1:{port}"},
            ]
            with tempfile.TemporaryDirectory() as tmp:
                oracle = CorrectnessOracle("/nonexistent/fort", tmp, 4314, 100)
                # 1. With /finality/5 returning 200 -> succeeds and NEVER touches /finality-certificate/!
                res = oracle.run_audit_pass(nodes)
                self.assertEqual(res["block_hashes_checked_count"], 2)
                self.assertEqual(res["critical_failures"], [])
                self.assertTrue(any(p == "/finality/5" for p in seen_paths))
                self.assertFalse(any("finality-certificate" in p for p in seen_paths))

                # 2. When /finality/5 returns 404 -> MUST fail closed with FORK_CHECK_INCOMPLETE!
                mode["serve_finality"] = False
                oracle2 = CorrectnessOracle("/nonexistent/fort", tmp, 4314, 100)
                res2 = oracle2.run_audit_pass(nodes)
                self.assertEqual(res2["block_hashes_checked_count"], 0)
                kinds = [f["kind"] for f in res2["critical_failures"]]
                self.assertIn("FORK_CHECK_INCOMPLETE", kinds)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_grokbot_bench002_adversarial_probes_require_4xx_only(self):
        self.assertTrue(bm.is_clean_adversarial_rejection(400))
        self.assertTrue(bm.is_clean_adversarial_rejection(413))
        self.assertTrue(bm.is_clean_adversarial_rejection(422))
        self.assertFalse(bm.is_clean_adversarial_rejection(404))
        self.assertFalse(bm.is_clean_adversarial_rejection(429))
        self.assertFalse(bm.is_clean_adversarial_rejection(500))
        self.assertFalse(bm.is_clean_adversarial_rejection(503))
        self.assertFalse(bm.is_clean_adversarial_rejection(200))
        self.assertFalse(bm.is_clean_adversarial_rejection(0))
        self.assertIn("UNVERIFIED", bm.format_forks_summary(False, []))
        self.assertNotIn("0", bm.format_forks_summary(False, []))
        self.assertEqual(bm.format_forks_summary(True, []), "0 (verified)")

    def test_bench003_004_005_defaults_and_accounting(self):
        acct = bm.compute_offered_vs_accepted(offered_batches=16, accepted_batches=12, batch_size=1024)
        self.assertEqual(acct["offered_txs"], 16384)
        self.assertEqual(acct["accepted_txs"], 12288)
        self.assertEqual(acct["rejected_batches"], 4)
        self.assertEqual(acct["rejected_txs"], 4096)
        self.assertEqual(acct["rejection_rate_pct"], 25.0)

        # Userdata defaults MUST disable FORT_VALIDATOR_COMPACT_BLOCKS unless opted in!
        ud_p1 = planetary1.build_validator_userdata(
            "img", 431404, "00" * 32, ["fort1a"], [], "11" * 32, "22" * 32
        )
        self.assertIn("FORT_VALIDATOR_COMPACT_BLOCKS=0", ud_p1)
        ud_c3 = chaos3.build_node_userdata(
            "img", "validator", 431403, "00" * 32, 100, ["fort1a"], [], "11" * 32, "22" * 32
        )
        self.assertIn("FORT_VALIDATOR_COMPACT_BLOCKS=0", ud_c3)

        # Neither script may shell out `--seed-hex` via os.popen!
        for script_name in ("planetary1_visa_scale.py", "chaos3_1000tps.py"):
            src = (CHAOS_DIR / script_name).read_text()
            self.assertNotIn("os.popen", src, script_name)
            self.assertNotIn("--seed-hex", src, script_name)
            self.assertIn("campaign_manifest", src, script_name)
            self.assertIn("compute_sustained_block_window_tps", src, script_name)
            self.assertIn("verify_contiguous_common_heights", src, script_name)
            self.assertNotIn("/finality-certificate/", src, script_name)

        manifest = bm.build_campaign_manifest(
            campaign="test",
            run_id="r1",
            image="ghcr.io/grexie/fortitude:v0.8.7",
            chain_id=431404,
            protocol_version=14,
            seals_tier=64,
            slot_ms=300,
            min_quorum=3,
            validator_count=4,
            prover_count=8,
            broadcast_all=False,
            compact_blocks=False,
        )
        self.assertTrue(manifest["pre_sealed"])
        self.assertFalse(manifest["broadcast_all"])
        self.assertFalse(manifest["compact_blocks"])
        self.assertIn("git_sha", manifest)

    def test_bench003_ephemeral_sg_ingress_defaults_to_orchestrator_32_cidr(self):
        # 1. Default resolves orchestrator /32 CIDR cleanly.
        self.assertEqual(
            bm.resolve_ingress_cidr(allow_world_cidr=False, ip_lookup_fn=lambda: "198.51.100.42\n"),
            "198.51.100.42/32",
        )
        # 2. Failed IP lookup MUST fail closed (never silently fall back to 0.0.0.0/0!).
        with self.assertRaises(RuntimeError):
            bm.resolve_ingress_cidr(allow_world_cidr=False, ip_lookup_fn=lambda: (_ for _ in ()).throw(OSError("offline")))
        # 3. Explicit 0.0.0.0/0 without --allow-world-cidr MUST be rejected!
        with self.assertRaises(ValueError):
            bm.resolve_ingress_cidr(allow_world_cidr=False, explicit_cidr="0.0.0.0/0")
        # 4. Explicit --allow-world-cidr opt-in allows 0.0.0.0/0.
        self.assertEqual(bm.resolve_ingress_cidr(allow_world_cidr=True), "0.0.0.0/0")

        # 5. All ephemeral EC2 provisioners require --allow-world-cidr and never hardcode 0.0.0.0/0 ingress!
        for script_name in (
            "deploy_chaos_4h.py",
            "provision_and_watchdog.py",
            "planetary1_visa_scale.py",
            "chaos3_1000tps.py",
        ):
            src = (CHAOS_DIR / script_name).read_text()
            self.assertIn("--allow-world-cidr", src, script_name)
            self.assertIn("resolve_ingress_cidr", src, script_name)
            ingress_section = src.split("revoke-security-group-egress", 1)[0]
            self.assertNotIn('"FromPort": 8545, "ToPort": 8545, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]', ingress_section, script_name)
            self.assertNotIn('"--port", str(port), "--cidr", "0.0.0.0/0"', ingress_section, script_name)


if __name__ == "__main__":
    unittest.main()
