#!/usr/bin/env python3
"""Unit tests for tools/soak_monitor.py."""

import unittest

import soak_monitor as sm


SAMPLE_METRICS = """
# HELP fort_finalized_height Latest finalized block height.
# TYPE fort_finalized_height gauge
fort_finalized_height 6100
fort_certificates_complete 1
fort_bft_active_validators 7
fort_bft_excluded_validators 0
fort_bft_quorum_threshold 5
fort_bft_view_changes_total 2
fort_bft_equivocations_detected_total 0
fort_bft_last_commit_latency_ms 340
fort_p2p_validator_peers_connected 6
fort_p2p_rekeys_completed_total 14
"""


class SoakMonitorTest(unittest.TestCase):
    def test_parse_prometheus_text(self):
        m = sm.parse_prometheus_text(SAMPLE_METRICS)
        self.assertEqual(m["fort_finalized_height"], 6100.0)
        self.assertEqual(m["fort_bft_quorum_threshold"], 5.0)
        self.assertEqual(m["fort_p2p_validator_peers_connected"], 6.0)

    def test_rpc_healthy_and_stall(self):
        tr = sm.EndpointTracker()
        status = {
            "height": 100,
            "finalized_height": 100,
            "certificates_complete": True,
            "history_complete": True,
            "active_validators": 4,
            "quorum_threshold": 3,
        }
        self.assertEqual(sm.evaluate_rpc_status("http://rpc/status", status, tr, 1000.0, 60.0), [])
        # Same height after 65s triggers stall alert
        alerts = sm.evaluate_rpc_status("http://rpc/status", status, tr, 1065.0, 60.0)
        self.assertTrue(any("stalled" in a for a in alerts))
        # Regressing height triggers regression alert
        reg = dict(status, finalized_height=99, height=99)
        alerts2 = sm.evaluate_rpc_status("http://rpc/status", reg, tr, 1070.0, 60.0)
        self.assertTrue(any("regressed" in a for a in alerts2))

    def test_metrics_alerts(self):
        tr = sm.EndpointTracker()
        m = sm.parse_prometheus_text(SAMPLE_METRICS)
        self.assertEqual(sm.evaluate_metrics("http://m/metrics", m, tr, 1000.0, 60.0), [])

        bad = dict(m)
        bad["fort_finalized_height"] = 6101
        bad["fort_bft_equivocations_detected_total"] = 1
        bad["fort_p2p_validator_peers_connected"] = 2  # < quorum-1 (4)
        bad["fort_bft_view_changes_total"] = 6  # +4 in one interval
        alerts = sm.evaluate_metrics("http://m/metrics", bad, tr, 1015.0, 60.0)
        self.assertTrue(any("equivocations" in a for a in alerts))
        self.assertTrue(any("validator P2P peers" in a for a in alerts))
        self.assertTrue(any("view changes" in a for a in alerts))


if __name__ == "__main__":
    unittest.main()
