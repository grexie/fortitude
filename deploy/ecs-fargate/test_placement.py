import unittest
from placement import check, plan, zone_loss


def role(zone):
    return {"running": [zone], "allowed": [zone], "stable": True}


class PlacementTests(unittest.TestCase):
    def test_rollout(self):
        old = {"signer-1": role("b"), "signer-2": role("c"), "signer-3": role("c"),
               "rpc-1": role("b")}
        self.assertEqual(len(check(old)), 2)
        old.update({"signer-3": role("a"), "rpc-2": role("c")})
        self.assertEqual(check(old), [])
        old["signer-1"]["allowed"].append("c")
        self.assertTrue(check(old))
        old["signer-1"] = role("b")
        old["signer-1"]["running"].append("b")
        self.assertTrue(check(old))

    def test_independent_placement(self):
        names = ["signer-1", "signer-2", "signer-3", "rpc-1", "rpc-2"]
        subnets = [{"State": "available", "AvailabilityZone": zone, "SubnetId": "sub-"+zone,
                    "VpcId": "vpc"} for zone in "abc"]
        result = plan(names, subnets)
        self.assertFalse(check({name: role(r["zone"]) for name, r in result.items()}))
        with self.assertRaises(ValueError):
            plan(names, subnets[:2])
        subnets[0]["VpcId"] = "other"
        with self.assertRaises(ValueError):
            plan(names, subnets)

    def test_zone_loss_and_pinned_order(self):
        live = {"signer-1": ["b"], "signer-2": ["c"], "signer-3": ["b"], "rpc-1": ["b"]}
        self.assertEqual(zone_loss(live)["b"], dict(surviving_signers=1, quorum_possible=False,
                                                    producer_present=False, rpc_services=0))
        self.assertEqual(zone_loss(live)["c"]["surviving_signers"], 2)
        subnets = [dict(State="available", AvailabilityZone=z, SubnetId="sub-"+z, VpcId="v")
                   for z in "abc"]
        names = list(live)+["rpc-2"]
        proposed = plan(names, subnets, ["b", "c", "a"])
        self.assertEqual([v["zone"] for v in proposed.values()], list("bcabc"))
        loss = zone_loss({name: [v["zone"]] for name, v in proposed.items()})
        self.assertTrue(all(x["quorum_possible"] and x["rpc_services"] for x in loss.values()))
        self.assertFalse(loss["b"]["producer_present"])
        for order in (["a", "b", "d"], ["a", "a", "b"]):
            with self.assertRaises(ValueError):
                plan(names, subnets, order)
        with self.assertRaises(ValueError):
            plan(names, subnets + [subnets[0]])

    def test_unknown_or_duplicate_tasks_never_count_as_reserves(self):
        roles = {"signer-1": ["b", "c"], "signer-2": ["c"], "signer-3": [],
                 "rpc-1": [""], "rpc-2": ["b"]}
        self.assertEqual(zone_loss(roles)["b"]["surviving_signers"], 1)
        self.assertEqual(zone_loss(roles)["b"]["rpc_services"], 0)
