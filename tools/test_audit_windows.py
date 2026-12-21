import unittest
from audit_windows import summarize, zero_event_upper


def row(n, **overrides):
    r = dict(sector=str(n), hour=n, group=str(n), schedule="pilot", outcome="timely",
             valid=True, hit=False, fault=False, outage=False, case="healthy",
             reads=list(range(32)), scheduled_indices=list(range(32)))
    r["class"] = "HDD-WAN"
    return {**r, **overrides}


class WindowTests(unittest.TestCase):
    def test_sample_boundaries(self):
        self.assertGreater(zero_event_upper(299571), 1e-5)
        self.assertLess(zero_event_upper(299572), 1e-5)
        self.assertGreater(zero_event_upper(58), .05)
        self.assertLess(zero_event_upper(59), .05)

    def test_correlated_and_missed(self):
        s = summarize([row(1), row(2, group="1"), row(3, valid=False, outage=True, outcome="unassessed"),
                       row(4, case="region", hit=True, outcome="missed"),
                       row(5, case="node", hit=True), row(6, case="node", hit=False)])["HDD-WAN"]
        self.assertEqual((s["valid"], s["healthy_groups"], s["outages"]), (5, 1, 1))
        self.assertEqual(s["outcomes"]["missed"], 1)
        self.assertIsNone(s["loss"]["node"]["upper95"])
        self.assertEqual(s["loss"]["region"]["valid_hits"], 1)
        self.assertFalse(s["zero_event_screen"])

    def test_incomplete_records(self):
        for rows in ([], [row(1), row(1)], [row(2, reads=[0]*32)],
                     [row(1, scheduled_indices=list(reversed(range(32))))],
                     [row(3, outage=True)], [row(4, group="")]):
            with self.assertRaises(ValueError):
                summarize(rows)

    def test_false_faults_are_not_pooled_across_classes(self):
        result = summarize([row(1, fault=True, outcome="late"), row(2, **{"class":"SSD-LAN"})])
        self.assertIsNone(result["HDD-WAN"]["upper95"])
        self.assertAlmostEqual(result["SSD-LAN"]["upper95"], .95)
