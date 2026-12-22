import unittest
from placement import assessment, check, plan, zone_loss, stable_zone_loss, observe


def role(zone):
    return {"running": [zone], "allowed": [zone], "stable": True}


class PlacementTests(unittest.TestCase):
    def test_rollout(self):
        old = {"signer-1": role("b"), "signer-2": role("c"), "signer-3": role("c"),
               "rpc-1": role("b")}
        self.assertEqual(len(check(old)), 2)
        old.update({"signer-3": role("a"), "rpc-2": role("c")})
        self.assertIn("require exactly one RPC in each of the three signer zones", check(old))
        old["rpc-3"] = role("a")
        self.assertEqual(check(old), [])
        old["signer-1"]["allowed"].append("c")
        self.assertTrue(check(old))
        old["signer-1"] = role("b")
        old["signer-1"]["running"].append("b")
        self.assertTrue(check(old))

    def test_independent_placement(self):
        names = ["signer-1", "signer-2", "signer-3", "rpc-1", "rpc-2", "rpc-3"]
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
        names = list(live)+["rpc-2", "rpc-3"]
        proposed = plan(names, subnets, ["b", "c", "a"])
        self.assertEqual([v["zone"] for v in proposed.values()], list("bcabca"))
        loss = zone_loss({name: [v["zone"]] for name, v in proposed.items()})
        self.assertTrue(all(x["quorum_possible"] and x["rpc_services"] == 2 for x in loss.values()))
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

    def test_unstable_roles_and_unknown_health(self):
        from unittest.mock import patch
        import json
        names = ["a", "b", "c", "d", "e"]
        services = [dict(serviceName=name, status="ACTIVE", desiredCount=1,
                         runningCount=1, pendingCount=0, deployments=[{}],
                         networkConfiguration={"awsvpcConfiguration":{"subnets":["s"]}},
                         taskDefinition="current") for name in names]
        def aws(cmd):
            reply = {"describe-services": dict(services=services, failures=[]),
                     "describe-subnets": dict(Subnets=[dict(SubnetId="s", AvailabilityZone="b", State="available")]),
                     "list-tasks": dict(taskArns=["t"]),
                     "describe-tasks": dict(tasks=[dict(lastStatus="RUNNING", healthStatus="UNKNOWN",
                                                         taskDefinitionArn="current", availabilityZone="b")])}
            return json.dumps(reply[cmd[2]])
        with patch("placement.subprocess.check_output", side_effect=aws):
            roles = observe("region", "cluster", names[:3], names[3:])
        self.assertFalse(any(x["stable"] for x in roles.values()))
        roles["signer-2"] = role("c")
        self.assertEqual(stable_zone_loss(roles)["c"]["surviving_signers"], 0)
        self.assertEqual(stable_zone_loss(roles)["c"]["rpc_services"], 0)
        self.assertEqual(stable_zone_loss(roles)["b"]["surviving_signers"], 1)


    def test_separate_signer_and_reader_verdicts(self):
        roles = {"signer-1": role("b"), "signer-2": role("c"), "signer-3": role("a"),
                 "rpc-1": role("b")}
        result = assessment(roles)
        self.assertTrue(result["signers_pinned_across_three_zones"])
        self.assertFalse(result["rpc_pinned_across_multiple_zones"])
        self.assertEqual(result["producer_recovery_required_in"], ["b"])
        self.assertFalse(result["failover_verified"])
        roles["rpc-2"] = role("a")
        self.assertTrue(assessment(roles)["rpc_pinned_across_multiple_zones"])
        self.assertFalse(assessment(roles)["rpc_one_per_zone"])
        roles["rpc-3"] = role("c")
        self.assertTrue(assessment(roles)["rpc_one_per_zone"])
        roles["signer-2"]["allowed"].append("b")
        self.assertFalse(assessment(roles)["signers_pinned_across_three_zones"])

    def test_rollout_or_wrong_service_is_not_stable(self):
        import json
        from unittest.mock import patch
        names = ["r1", "r2", "r3", "rpc"]
        services = [dict(serviceName=k,status="ACTIVE",desiredCount=1,runningCount=1,
                         pendingCount=0,deployments=[dict(rolloutState="COMPLETED")],
                         networkConfiguration={"awsvpcConfiguration":{"subnets":["s"]}},
                         taskDefinition="current") for k in names]
        services[1]["deployments"][0]["rolloutState"] = "IN_PROGRESS"
        def aws(cmd):
            name = cmd[cmd.index("--service-name")+1] if "--service-name" in cmd else cmd[-1]
            tasks = [dict(taskArn=name, desiredStatus="RUNNING", lastStatus="RUNNING",
                          group="service:"+("r1" if name == "r3" else name),
                          healthStatus="HEALTHY",taskDefinitionArn="current",availabilityZone="b")]
            data = {"describe-services": dict(services=services,failures=[]),
                    "describe-subnets": dict(Subnets=[dict(SubnetId="s",AvailabilityZone="b",State="available")]),
                    "list-tasks": dict(taskArns=[name]), "describe-tasks":dict(tasks=tasks)}
            return json.dumps(data[cmd[2]])
        with patch("placement.subprocess.check_output", side_effect=aws):
            roles = observe("region","cluster",names[:3],names[3:])
        self.assertEqual([r["stable"] for r in roles.values()], [True,False,False,True])

    def test_require_explicit_available_subnets(self):
        import json
        from unittest.mock import patch
        names = ["r1", "r2", "r3", "rpc"]
        for ids, state in [([], None), ([""], None), (["s", "s"], None),
                           (["s"], "pending"), (["s"], None)]:
            services = [dict(serviceName=name, networkConfiguration={
                "awsvpcConfiguration": {"subnets": ids}}) for name in names]
            replies = [json.dumps(dict(services=services, failures=[]))]
            if ids == ["s"]:
                replies.append(json.dumps(dict(Subnets=[
                    dict(SubnetId="s", AvailabilityZone="b", State=state)])))
            with self.subTest(ids=ids, state=state), patch(
                    "placement.subprocess.check_output", side_effect=replies) as call:
                with self.assertRaises(ValueError):
                    observe("region", "cluster", names[:3], names[3:])
                self.assertEqual(call.call_count, len(replies))
