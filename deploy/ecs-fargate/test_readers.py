import unittest
from reader_stack import template, ref
from placement import check, zone_loss


class ReaderTopology(unittest.TestCase):
    def test_only_distinct_readers_at_private_origin(self):
        stack = template()
        res = stack["Resources"]
        self.assertEqual(len(stack["Rules"]), 3)
        self.assertEqual({k for k,v in res.items() if v["Type"] == "AWS::ECS::Service"},
                         {"ReaderA", "ReaderB", "ReaderC"})
        for z in "ABC":
            task = res["Task"+z]["Properties"]
            volume = task["Volumes"][0]["EFSVolumeConfiguration"]
            self.assertEqual(volume["FilesystemId"], ref("FileSystem"+z))
            self.assertEqual(volume["AuthorizationConfig"],
                             dict(IAM="ENABLED", AccessPointId=ref("AccessPoint"+z)))
            c, = task["ContainerDefinitions"]
            env = {item["Name"]:item["Value"] for item in c["Environment"]}
            self.assertEqual(env["FORT_TRUSTED_PROXY_CIDRS"], ref("TrustedProxyCidrs"))
            attrs = res["Origin"]["Properties"]["LoadBalancerAttributes"]
            self.assertIn(dict(Key="routing.http.xff_header_processing.mode", Value="append"),attrs)
            # AWS-004: Only FORT_SYNC_AUTH_TOKEN via Secrets Manager; never plaintext in Environment, never FAUCET/SEED!
            self.assertNotIn("FORT_SYNC_AUTH_TOKEN", env)
            self.assertEqual(
                c.get("Secrets"),
                [dict(Name="FORT_SYNC_AUTH_TOKEN", ValueFrom=ref("SyncAuthTokenSecretArn"))],
            )
            self.assertNotIn("--enable-faucet", c["Command"])
            self.assertIn("--require-quorum-readiness", c["Command"])
            self.assertTrue(all("SEED" not in x["Name"] for x in c["Environment"]))
            service = res["Reader"+z]["Properties"]
            self.assertEqual(service["DeploymentConfiguration"]["MaximumPercent"], 100)
            net = service["NetworkConfiguration"]["AwsvpcConfiguration"]
            self.assertEqual(net["Subnets"], [ref("Subnet"+z)])
            self.assertEqual(net["AssignPublicIp"], "DISABLED")
            self.assertEqual(res["Targets"+z]["Properties"]["HealthCheckPath"], "/readyz")
            self.assertEqual(res["Origin"]["Properties"]["Scheme"], "internal")
            self.assertEqual(res["Https"+z]["Properties"]["Port"], 8541+"ABC".index(z))
            self.assertIn("FORT_IMAGE_DIGEST", env)
            self.assertEqual(c["Command"][c["Command"].index("--rpc-requests-per-second")+1], "40")
        self.assertTrue(all(len(r["Assertions"]) == 3 for r in stack["Rules"].values()))
        self.assertEqual(res["ReaderC"]["DependsOn"], ["HttpsC", "ReaderB"])

    def test_edge_budget_and_writer_isolation(self):
        from edge.render import render
        endpoints = ["rpc.test:8541", "rpc.test:8542", "rpc.test:8543"]
        cfg = render(endpoints, ["192.0.2.4/32"], tls=True)
        self.assertIn("verify required", cfg)
        self.assertIn("http_req_rate(1s)", cfg)
        self.assertIn("status 429", cfg)
        # [EDGE-01]: No unauthenticated bare-header 600 RPS bypass; CORS retains Authorization.
        self.assertNotIn("acl has_api_key", cfg)
        self.assertNotIn("acl has_bearer", cfg)
        self.assertNotIn("gt 600", cfg)
        self.assertIn("Authorization", cfg)
        cfg_partner = render(
            endpoints,
            ["192.0.2.4/32"],
            tls=True,
            partner_key_hashes_file="/etc/haproxy/partner-keys.map",
        )
        self.assertIn("map_str(/etc/haproxy/partner-keys.map)", cfg_partner)
        self.assertIn("sha2(256),hex,lower", cfg_partner)
        self.assertIn("valid_partner_key", cfg_partner)
        for bad_map in [
            "/bad path/keys.map",
            "/etc/haproxy/keys.map)",
            "/etc/haproxy/keys(1).map",
            "/etc/haproxy/keys,bad.map",
            "/etc/haproxy/keys'bad.map",
            '/etc/haproxy/keys"bad.map',
            "/etc/haproxy/keys;bad.map",
            "/etc/haproxy/keys\n.map",
            "/etc/haproxy/keys\r.map",
        ]:
            with self.assertRaises(ValueError):
                render(endpoints, partner_key_hashes_file=bad_map)
        faucet = cfg.split("backend faucet\n")[-1]
        self.assertIn("server r1", faucet)
        self.assertNotIn("server r2", faucet)
        self.assertIn("track pool/r1", faucet)
        for invalid in [endpoints[:2], endpoints[:2]+[endpoints[0]], endpoints[:2]+["x\n:23"]]:
            with self.assertRaises(ValueError):
                render(invalid)
        with self.assertRaises(ValueError):
            render(endpoints, ["0.0.0.0/0"])

    def test_task_count_does_not_replace_signer_identity(self):
        roles = {k: dict(allowed=[z], running=[z], stable=True)
                 for k,z in zip(("signer-1","signer-2","signer-9","rpc-1","rpc-2"),"abcab")}
        self.assertTrue(check(roles))
        self.assertFalse(zone_loss({k:v["running"] for k,v in roles.items()})["a"]["quorum_possible"])

    def test_existing_services_do_not_duplicate_tasks(self):
        from reader_stack import origins
        for external in (True, False):
            stack = origins(external)
            self.assertEqual(set(stack['Outputs']), {'TargetsA', 'TargetsB', 'TargetsC','OriginArn','OriginDnsName'})
            self.assertEqual('OriginAddress' in stack['Resources'],not external)
            self.assertEqual('PrivateZone' in stack['Parameters'],not external)
            self.assertEqual('OriginName' in stack['Parameters'],not external)
            self.assertNotIn('HostedZone',stack['Parameters'])
            self.assertEqual(stack['Outputs']['OriginDnsName']['Value'],{'Fn::GetAtt':['Origin','DNSName']})
            for z in "ABC":
                self.assertIn(dict(Key="deregistration_delay.timeout_seconds",Value="20"),
                              stack['Resources']['Targets'+z]['Properties']['TargetGroupAttributes'])
            self.assertIn(dict(Key="idle_timeout.timeout_seconds",Value="180"),
                          stack['Resources']['Origin']['Properties']['LoadBalancerAttributes'])
            self.assertFalse(any('ECS' in v['Type'] for v in stack['Resources'].values()))
            self.assertEqual(stack['Resources']['Origin']['Properties']['Scheme'],
                             "internet-facing" if external else "internal")

    def test_revision_preserves_only_one_writer(self):
        import json
        from pathlib import Path
        from revision import revision
        task = json.loads(Path(__file__).with_name('rpc-node-task-def.json').read_text()
                          .replace('${FORT_ROOT_SYNC_PEERS}', 'a,b,c')
                          .replace('${FORT_TRUSTED_VALIDATORS}', 'x,y,z'))
        c, = task['containerDefinitions']
        # AWS-010: Public RPC task template MUST isolate faucet seeds & --enable-faucet off public nodes.
        self.assertNotIn("--enable-faucet", c["command"])
        self.assertFalse(any("FAUCET" in s.get("name", "") for s in c.get("secrets", [])))
        # Simulate an internal dedicated faucet-writer task definition to verify revision() isolates readers.
        c['command'] = list(c['command']) + ["--enable-faucet"]
        c['secrets'] = [
            dict(name="FORT_SYNC_AUTH_TOKEN", valueFrom="arn:aws:secretsmanager:eu-west-2:123456789012:secret:sync-tok"),
            dict(name="FAUCET", valueFrom="private"),
        ]
        c['environment'].append(dict(name="FORT_RPC_API_KEYS", value="leaked:plaintext"))
        c['environment'].append(dict(name="FORT_SYNC_AUTH_TOKEN", value="leaked:sync"))
        image = "example.test/node@sha256:"+"f"*64
        arguments = (task, image, ["192.0.2.15/32"])
        r = revision(*arguments, "reader-2", "readonly")
        reader, = r["containerDefinitions"]
        reader_env = {item["name"]: item["value"] for item in reader["environment"]}
        self.assertIn("FORT_RPC_API_KEY_HASHES", reader_env)
        self.assertEqual(reader_env["FORT_RPC_API_KEY_RPS"], "500")
        self.assertEqual(reader_env["FORT_RPC_API_KEY_MAX_INFLIGHT"], "64")
        self.assertEqual(reader_env["FORT_RPC_API_KEY_MAX_WS"], "32")
        self.assertNotIn("FORT_RPC_API_KEYS", reader_env)
        self.assertNotIn("FORT_SYNC_AUTH_TOKEN", reader_env)
        self.assertEqual(
            reader.get("secrets"),
            [dict(name="FORT_SYNC_AUTH_TOKEN", valueFrom="arn:aws:secretsmanager:eu-west-2:123456789012:secret:sync-tok")],
        )
        self.assertNotIn("plaintext", json.dumps(r))
        self.assertNotIn("leaked:sync", json.dumps(r))
        self.assertEqual(reader["healthCheck"]["startPeriod"],300)
        self.assertEqual(reader["logConfiguration"]["options"]["awslogs-stream-prefix"],"reader-2")
        self.assertNotEqual(c["logConfiguration"]["options"]["awslogs-stream-prefix"],"reader-2")
        self.assertNotEqual(c["healthCheck"]["startPeriod"],300)
        self.assertNotIn('private', json.dumps(r))
        self.assertNotIn('volumes', r)
        self.assertNotIn('faucet', json.dumps(r))
        self.assertEqual(r["taskRoleArn"],"readonly")
        bare = revision(*arguments, "reader-3", "none")
        self.assertNotIn("taskRoleArn", bare)
        self.assertNotIn("FORT_ARCHIVE", json.dumps(bare))
        self.assertNotIn("private", json.dumps(bare))
        self.assertEqual(task["executionRoleArn"],bare["executionRoleArn"])
        with self.assertRaises(ValueError):
            revision(*arguments, "reader-3", task["executionRoleArn"])
        writer = revision(*arguments)
        self.assertEqual(writer['volumes'], task['volumes'])
        primary, = writer['containerDefinitions']
        primary_env = {item["name"]: item["value"] for item in primary["environment"]}
        self.assertIn("FORT_RPC_API_KEY_HASHES", primary_env)
        self.assertNotIn("FORT_RPC_API_KEYS", primary_env)
        self.assertIn("--enable-faucet", primary["command"])
        self.assertEqual(primary['secrets'],c['secrets'])
        self.assertEqual(primary["command"].count("--rpc-requests-per-second"),1)
        self.assertIn(dict(name="FORT_IMAGE_DIGEST",value=image.split("@")[1]), primary["environment"])
        with self.assertRaises(ValueError):
            revision(task, "example.test/node:latest")
