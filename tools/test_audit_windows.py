import unittest
from audit_windows import FIELDS, summarize, zero_event_upper


def row(n, **overrides):
    r = dict(sector=str(n), hour=n, group=str(n), schedule="pilot", outcome="timely",
             valid=True, hit=False, fault=False, outage=False, case="healthy",
             reads=list(range(32)), scheduled_indices=list(range(32)))
    r["class"] = "HDD-WAN"
    return {**r, **overrides}


def schedule_for(rows):
    return [{k: r[k] for k in FIELDS} for r in rows]


def run_rows(rows):
    return summarize(rows, schedule_for(rows))


class WindowTests(unittest.TestCase):
    def test_sample_boundaries(self):
        self.assertGreater(zero_event_upper(299571), 1e-5)
        self.assertLess(zero_event_upper(299572), 1e-5)
        self.assertGreater(zero_event_upper(58), .05)
        self.assertLess(zero_event_upper(59), .05)

    def test_correlated_and_missed(self):
        s = run_rows([row(1), row(2, group="1"), row(3, valid=False, outage=True, outcome="unassessed"),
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
                run_rows(rows)

    def test_false_faults_are_not_pooled_across_classes(self):
        result = run_rows([row(1, fault=True, outcome="late"), row(2, **{"class":"SSD-LAN"})])
        self.assertIsNone(result["HDD-WAN"]["upper95"])
        self.assertAlmostEqual(result["SSD-LAN"]["upper95"], .95)

    def test_schedule_omissions_duplicates_and_extras(self):
        rows = [row(i) for i in range(4)]
        for observed in (rows[:3], rows[1:], rows[:1]+rows[2:], rows+[row(5)],
                         rows[:2]+rows[1:], rows[::-1]):
            with self.assertRaises(ValueError):
                summarize(observed, schedule_for(rows))
        with self.assertRaises(ValueError):
            run_rows(rows[::-1])

    def test_frozen_inputs(self):
        rows = [row(1)]
        for changes in ({"class": "SSD"}, {"sector": "2"}, {"group": "new"},
                        {"schedule": "other"}, {"case": "node"}, {"hit": True},
                        {"scheduled_indices": list(range(32, 64)), "reads": list(range(32, 64))},
                        {"scheduled_indices": [False] + list(range(1, 32))}):
            with self.assertRaises(ValueError):
                summarize([{**rows[0], **changes}], schedule_for(rows))
        with self.assertRaises(ValueError):
            summarize(rows, rows)

    def test_no_challenge_and_hidden_miss(self):
        no_beacon = row(1, valid=False, outcome="unassessed", scheduled_indices=None, outage=True)
        missed = row(2, outcome="missed", fault=False)
        s = run_rows([no_beacon, missed])["HDD-WAN"]
        self.assertEqual((s["healthy_misses"], s["healthy_groups"], s["outages"]), (1, 1, 1))
        self.assertFalse(s["zero_event_screen"])
        with self.assertRaises(ValueError):
            run_rows([row(3, scheduled_indices=None)])

    def test_withheld_miss_has_no_zero_event_bound(self):
        s = run_rows([row(1, outcome="late", fault=False)])["HDD-WAN"]
        self.assertIsNone(s["upper95"])
        self.assertFalse(s["zero_event_screen"])
        with self.assertRaises(ValueError):
            run_rows([row(1, valid=False, outcome="unassessed", fault=True)])

    def test_recompute_challenge_and_missing_ranges(self):
        from audit_windows import checked_schedule, region_draw
        seed = "01"*32
        draw = region_draw(seed)
        start = draw[0]*4096
        observed = row(2, case="node", hit=True, outcome="missed", scheduled_indices=draw, reads=[])
        scheduled = dict(schedule_for([observed])[0], seed=seed, lost_bytes=[[start+4064, start+4096]])
        result = summarize([observed], checked_schedule([scheduled]))
        self.assertEqual(result["HDD-WAN"]["loss"]["node"]["valid_hits"], 1)
        for change in ({"seed":"02"*32}, {"seed":None}, {"hit":False},
                       {"lost_bytes":[]}, {"lost_bytes":[[start+1,start+33]]},
                       {"lost_bytes":[[0,32],[31,63]]}, {"case":"region"},
                       {"case":"dispersed"}, {"lost_bytes":[[2**35,2**35+32]]}):
            with self.assertRaises(ValueError):
                list(checked_schedule([{**scheduled, **change}]))
        with self.assertRaises(ValueError):
            list(checked_schedule(schedule_for([observed])))
        healthy = dict(schedule_for([row(2, scheduled_indices=None)])[0], seed=None, lost_bytes=[])
        self.assertEqual(len(list(checked_schedule([healthy]))), 1)

    def test_schedule_cannot_treat_booleans_as_indices(self):
        from unittest.mock import patch
        from audit_windows import checked_schedule
        schedule = dict(schedule_for([row(7)])[0], seed="00"*32, lost_bytes=[])
        schedule["scheduled_indices"][0] = False
        with patch("audit_windows.region_draw", return_value=list(range(32))):
            with self.assertRaises(ValueError):
                list(checked_schedule([schedule]))


    def test_censoring_and_independent_exposure_shortfall(self):
        rows = [row(1), row(2, group="1"), row(3, outcome="unassessed", valid=False),
                row(4, case="region", hit=True, outcome="missed"),
                row(5, case="region", outcome="unassessed", valid=False)]
        report = run_rows(rows)["HDD-WAN"]
        self.assertEqual(report["healthy_groups"], 1)
        self.assertEqual(report["healthy_group_shortfall"], 299571)
        self.assertIsNone(report["upper95"])
        self.assertEqual(report["loss"]["region"]["hit_group_shortfall"], 58)
        self.assertIsNone(report["loss"]["region"]["upper95"])
        self.assertFalse(report["zero_event_screen"])

    def test_repeated_json_field_is_ambiguous(self):
        from audit_windows import read_record
        with self.assertRaises(ValueError):
            read_record('{"outcome":"missed","outcome":"timely"}')

    def test_independent_schedule_digest_replay_and_timeline(self):
        import hashlib, io
        from audit_windows import checked_schedule, region_draw, frozen_entries
        raw=b'{"case":"healthy"}\n'
        pin=hashlib.sha256(raw).hexdigest()
        self.assertEqual(list(frozen_entries(io.BytesIO(raw),pin)),[dict(case="healthy")])
        with self.assertRaisesRegex(ValueError,"digest mismatch"):
            list(frozen_entries(io.BytesIO(raw.rstrip()),pin))
        seed="1f"*32
        entry=dict(schedule_for([row(2,scheduled_indices=region_draw(seed))])[0],
                   seed=seed,lost_bytes=[])
        with self.assertRaisesRegex(ValueError,"repeated challenge"):
            list(checked_schedule([entry,dict(entry,hour=3,group="alternate")]))
        with self.assertRaisesRegex(ValueError,"timely"):
            run_rows([row(2,fault=True)])
