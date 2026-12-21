import unittest
from placement import check, plan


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
