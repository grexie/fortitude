"""Run offline with python3 -B -m unittest test_throughput."""
import json
import unittest
from datetime import datetime, timezone
from fractions import Fraction

from throughput import backlog, plan


def example():
    cutoff = int(datetime(2026, 1, 1, tzinfo=timezone.utc).timestamp())

    def series(size, seconds):
        rows = [[(cutoff - i * seconds) * 1000, seconds * 100]
                for i in range(size, 0, -1)]
        return {"types": ["unix", "value"], "data": rows}

    return {
        "last_updated_utc": "2026-01-01 00:06:11",
        "details": {
            "source": ["growthepie"],
            "metric_id": "txcount",
            "timeseries": {"daily": series(30, 86400), "hourly": series(168, 3600)},
            "summary": {"last_" + period: {"data": [n * 100]}
                        for period, n in (("30d", 2592000), ("7d", 604800),
                                          ("1d", 86400), ("1h", 3600))},
        },
    }


class TestPlan(unittest.TestCase):
    def test_rates(self):
        doc = example()
        hours = doc["details"]["timeseries"]["hourly"]["data"]
        # 159 hours at 100 TPS, then 101 TPS and eight hours at 200 TPS.
        for row in hours[:8]:
            row[1] = 720000
        hours[8][1] = 363600
        result = plan(json.dumps(doc).encode(), [Fraction(100)])["targets"]
        self.assertEqual(result["base_hourly_p95"]["tps"], 101)
        self.assertEqual(result["base_hourly_max"]["tps"], 200)
        self.assertEqual(result["base_30d"]["seconds_per_1024"], 10.24)
        self.assertEqual(result["two_million_daily"]["seconds_per_1024"], 44.2368)

    def test_missing_duplicate_partial_invalid_or_inconsistent(self):
        for reason in ("gap", "duplicate", "partial", "invalid", "inconsistent"):
            doc = example()
            days = doc["details"]["timeseries"]["daily"]["data"]
            if reason == "gap":
                days.pop(5)
            elif reason == "duplicate":
                days[5] = days[4]
            elif reason == "partial":
                days[-1][0] += 86400000
            elif reason == "invalid":
                days[5][1] = -1
            else:
                days[5][1] += 1
            with self.subTest(reason=reason), self.assertRaises(ValueError):
                plan(json.dumps(doc).encode(), [])

    def test_surplus_does_not_carry_forward(self):
        self.assertEqual(backlog([0, 6000, 1200], Fraction(1)),
                         {"max_hour_end": 2400, "final": 0})
