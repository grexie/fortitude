import unittest
from reader_stack import template, ref
from placement import check, zone_loss


class ReaderTopology(unittest.TestCase):
    def test_only_distinct_readers_at_private_origin(self):
        stack = template()
        res = stack["Resources"]
        self.assertEqual(len(stack["Rules"]), 3)
        self.assertEqual({k for k,v in res.items() if v["Type"] == "AWS::ECS::Service"},
                         {"ReaderA", "ReaderB"})
        for z in "AB":
            task = res["Task"+z]["Properties"]
            volume = task["Volumes"][0]["EFSVolumeConfiguration"]
            self.assertEqual(volume["FilesystemId"], ref("FileSystem"+z))
            self.assertEqual(volume["AuthorizationConfig"],
                             dict(IAM="ENABLED", AccessPointId=ref("AccessPoint"+z)))
            c, = task["ContainerDefinitions"]
            env = {item["Name"]:item["Value"] for item in c["Environment"]}
            self.assertEqual(env["FORT_TRUSTED_PROXY_CIDRS"], ref("TrustedProxyCidrs"))
            attrs = res["Origin"+z]["Properties"]["LoadBalancerAttributes"]
            self.assertIn(dict(Key="routing.http.xff_header_processing.mode", Value="append"),attrs)
            self.assertNotIn("Secrets", c)
            self.assertNotIn("--enable-faucet", c["Command"])
            self.assertIn("--require-quorum-readiness", c["Command"])
            self.assertTrue(all("SEED" not in x["Name"] for x in c["Environment"]))
            service = res["Reader"+z]["Properties"]
            self.assertEqual(service["DeploymentConfiguration"]["MaximumPercent"], 100)
            net = service["NetworkConfiguration"]["AwsvpcConfiguration"]
            self.assertEqual(net["Subnets"], [ref("Subnet"+z)])
            self.assertEqual(net["AssignPublicIp"], "DISABLED")
            self.assertEqual(res["Targets"+z]["Properties"]["HealthCheckPath"], "/readyz")
            self.assertEqual(res["Origin"+z]["Properties"]["Scheme"], "internal")
            self.assertTrue(res["Record"+z]["Properties"]["AliasTarget"]["EvaluateTargetHealth"])
        self.assertEqual([res["Record"+z]["Properties"]["Failover"] for z in "AB"],
                         ["PRIMARY", "SECONDARY"])

    def test_task_count_does_not_replace_signer_identity(self):
        roles = {k: dict(allowed=[z], running=[z], stable=True)
                 for k,z in zip(("signer-1","signer-2","signer-9","rpc-1","rpc-2"),"abcab")}
        self.assertTrue(check(roles))
        self.assertFalse(zone_loss({k:v["running"] for k,v in roles.items()})["a"]["quorum_possible"])
