#!/usr/bin/env python3
"""Security & V17 protocol regression tests for tools/chaos_4h/* and S3 requester-pays policy (G3.1 / AWS-006 / BENCH-003)."""

from __future__ import annotations

import json
import os
import re
import sys
import unittest
from pathlib import Path

CHAOS_DIR = Path(__file__).resolve().parent
REPO_ROOT = CHAOS_DIR.parent.parent
sys.path.insert(0, str(CHAOS_DIR))

import bot as chaos_bot
import chaos3_1000tps as chaos3
import deploy_chaos_4h as deploy4h
import planetary1_visa_scale as planetary1
import provision_and_watchdog as paw

RAW_SEED_ENV_RE = re.compile(
    r"FORT_(?:VALIDATOR_SEED_HEX|GENESIS_BULK_SEED_HEX|PROPOSER_SHIELDED_SEED_HEX|BULK_SEED)\s*=\s*[0-9a-fA-F]{64}"
)
FORBIDDEN_AWS_CRED_RE = re.compile(
    r"(?:AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN)\s*=|aws_env_b64"
)
FORBIDDEN_SET_X_RE = re.compile(r"^\s*set\s+-[a-zA-Z]*x[a-zA-Z]*", re.MULTILINE)


class ChaosSecurityTests(unittest.TestCase):
    def _assert_safe_userdata(self, ud: str, label: str, *, expect_secrets_manager: bool = False) -> None:
        self.assertIsNone(FORBIDDEN_SET_X_RE.search(ud), f"{label} must not enable shell xtrace (set -x)")
        self.assertIsNone(FORBIDDEN_AWS_CRED_RE.search(ud), f"{label} must not embed raw AWS credentials")
        self.assertIsNone(RAW_SEED_ENV_RE.search(ud), f"{label} must not embed raw 64-hex seed secrets in UserData")
        self.assertNotIn("--role full", ud, f"{label} must not launch nodes with --role full")
        self.assertNotIn("--role \"full\"", ud, f"{label} must not launch nodes with --role full")
        if expect_secrets_manager:
            self.assertIn("secretsmanager get-secret-value", ud, f"{label} must fetch secrets via Secrets Manager")

    def test_generated_userdata_security_and_v17_roles(self):
        root_ud = deploy4h.make_root_userdata(
            1,
            "198.51.100.1",
            ["198.51.100.2", "198.51.100.3"],
            "arn:aws:secretsmanager:eu-west-1:123456789012:secret:val1",
            "fort1a,fort1b,fort1c",
            "arn:aws:secretsmanager:eu-west-1:123456789012:secret:bulk",
        )
        self._assert_safe_userdata(root_ud, "deploy_chaos_4h.make_root_userdata", expect_secrets_manager=True)
        self.assertIn("--role validator", root_ud)
        self.assertIn("FORT_PROTOCOL_V17=true", root_ud)

        reg_ud = deploy4h.make_regional_userdata("us-east-1", 1, ["198.51.100.1"], "fort1a,fort1b,fort1c")
        self._assert_safe_userdata(reg_ud, "deploy_chaos_4h.make_regional_userdata")
        self.assertIn("--role rpc", reg_ud)
        self.assertIn("FORT_PROTOCOL_V17=true", reg_ud)

        bot_ud = deploy4h.make_bot_userdata("run-test", "s3://fortitude-chaos-logs/chaos-4h-bundle/run-test")
        self._assert_safe_userdata(bot_ud, "deploy_chaos_4h.make_bot_userdata")
        self.assertIn("Instance Profile", bot_ud)

        paw_val_ud = paw.build_node_userdata(
            "ghcr.io/grexie/fortitude:v0.9.0",
            "validator",
            431402,
            "arn:aws:secretsmanager:eu-west-1:123456789012:secret:bulk",
            100,
            "fort1a",
            "198.51.100.2:9665",
            "arn:aws:secretsmanager:eu-west-1:123456789012:secret:val0",
        )
        self._assert_safe_userdata(paw_val_ud, "paw.build_node_userdata(validator)", expect_secrets_manager=True)
        self.assertIn("--role validator", paw_val_ud)
        self.assertIn("--signal-upgrade 17", paw_val_ud)
        self.assertIn("FORT_PROTOCOL_V17=true", paw_val_ud)

        paw_rpc_ud = paw.build_node_userdata(
            "ghcr.io/grexie/fortitude:v0.9.0",
            "rpc",
            431402,
            "arn:aws:secretsmanager:eu-west-1:123456789012:secret:bulk",
            100,
            "fort1a",
            "198.51.100.2:9665",
            None,
        )
        self._assert_safe_userdata(paw_rpc_ud, "paw.build_node_userdata(rpc)", expect_secrets_manager=True)
        self.assertIn("--role rpc", paw_rpc_ud)

        ctrl_ud = paw.build_controller_userdata(
            "ghcr.io/grexie/fortitude:v0.9.0",
            "run-test",
            "s3://fortitude-chaos-logs/chaos-4h-logs/run-test/_bootstrap",
            25.0,
            14400,
        )
        self._assert_safe_userdata(ctrl_ud, "paw.build_controller_userdata")

        c3_val_ud = chaos3.build_node_userdata(
            "ghcr.io/grexie/fortitude:v0.9.0",
            "validator",
            431403,
            "00" * 32,
            100,
            ["fort1a"],
            [],
            "11" * 32,
            "22" * 32,
            bulk_seed_secret_id="arn:aws:secretsmanager:eu-west-1:123456789012:secret:bulk",
            validator_seed_secret_id="arn:aws:secretsmanager:eu-west-1:123456789012:secret:val0",
            proposer_seed_secret_id="arn:aws:secretsmanager:eu-west-1:123456789012:secret:prop0",
        )
        self._assert_safe_userdata(c3_val_ud, "chaos3.build_node_userdata(validator)", expect_secrets_manager=True)
        self.assertIn("--role validator", c3_val_ud)
        self.assertIn("FORT_PROTOCOL_V17=true", c3_val_ud)

        c3_rpc_ud = chaos3.build_node_userdata(
            "ghcr.io/grexie/fortitude:v0.9.0",
            "rpc",
            431403,
            "00" * 32,
            0,
            ["fort1a"],
            ["198.51.100.1:9665"],
        )
        self._assert_safe_userdata(c3_rpc_ud, "chaos3.build_node_userdata(rpc)")
        self.assertIn("--role rpc", c3_rpc_ud)

        c3_prover_ud = chaos3.build_prover_userdata(
            "ghcr.io/grexie/fortitude:v0.9.0",
            0,
            431403,
            "",
            0,
            16,
            1024,
            "aa" * 32,
            "bb" * 32,
            bulk_seed_secret_id="arn:aws:secretsmanager:eu-west-1:123456789012:secret:bulk",
        )
        self._assert_safe_userdata(c3_prover_ud, "chaos3.build_prover_userdata", expect_secrets_manager=True)
        self.assertNotIn("bb" * 32, c3_prover_ud, "AWS-004: chaos3 prover UserData must not embed plaintext FORT_CTRL_TOKEN")

        p1_val_ud = planetary1.build_validator_userdata(
            "ghcr.io/grexie/fortitude:v0.9.0",
            431404,
            "00" * 32,
            ["fort1a"],
            [],
            "11" * 32,
            "22" * 32,
            bulk_seed_secret_id="arn:aws:secretsmanager:eu-west-1:123456789012:secret:bulk",
            validator_seed_secret_id="arn:aws:secretsmanager:eu-west-1:123456789012:secret:val0",
            proposer_seed_secret_id="arn:aws:secretsmanager:eu-west-1:123456789012:secret:prop0",
        )
        self._assert_safe_userdata(p1_val_ud, "planetary1.build_validator_userdata", expect_secrets_manager=True)
        self.assertIn("--role validator", p1_val_ud)
        self.assertIn("FORT_PROTOCOL_V17=true", p1_val_ud)

        p1_prover_ud = planetary1.build_prover_userdata(
            "ghcr.io/grexie/fortitude:v0.9.0",
            0,
            431404,
            "",
            0,
            16,
            1024,
            "aa" * 32,
            "bb" * 32,
            bulk_seed_secret_id="arn:aws:secretsmanager:eu-west-1:123456789012:secret:bulk",
        )
        self._assert_safe_userdata(p1_prover_ud, "planetary1.build_prover_userdata", expect_secrets_manager=True)
        self.assertNotIn("bb" * 32, p1_prover_ud, "AWS-004: planetary1 prover UserData must not embed plaintext FORT_CTRL_TOKEN")

    def test_no_hardcoded_account_or_stale_rpc_or_v08_defaults(self):
        for name in (
            "deploy_chaos_4h.py",
            "provision_and_watchdog.py",
            "chaos3_1000tps.py",
            "planetary1_visa_scale.py",
            "bot.py",
        ):
            src = (CHAOS_DIR / name).read_text(encoding="utf-8")
            self.assertNotIn("013969385921", src, name)
            self.assertNotIn("pixi-reports-lambda-role", src, name)
            self.assertNotIn("aws_env_b64", src, name)
            self.assertNotIn("eth_blockNumber", src, name)
            self.assertNotIn("ghcr.io/grexie/fortitude:v0.8.", src, name)

        bot_src = (CHAOS_DIR / "bot.py").read_text(encoding="utf-8")
        self.assertIn("fort_blockNumber", bot_src)
        # BENCH-001 / AWS-004: bot.py must never widen SG rules to 0.0.0.0/0,
        # chaos scripts must never chmod 777 /data, pass plaintext FORT_CTRL_TOKEN in UserData,
        # or pass --bulk-seed-hex on CLI argv!
        self.assertNotIn("0.0.0.0/0", bot_src)
        for name in ("bot.py", "chaos3_1000tps.py", "planetary1_visa_scale.py", "provision_and_watchdog.py"):
            src = (CHAOS_DIR / name).read_text(encoding="utf-8")
            self.assertNotIn("chmod 777", src, f"{name}: BENCH-001 forbids chmod 777 /data")
            self.assertNotIn("--bulk-seed-hex", src, f"{name}: AWS-004 forbids --bulk-seed-hex on CLI argv")

        old_env = os.environ.pop("CHAOS_REAPER_ROLE_ARN", None)
        try:
            with self.assertRaises(ValueError):
                paw.deploy_aws_reaper_watchdog("run-test", role_arn=None)
        finally:
            if old_env is not None:
                os.environ["CHAOS_REAPER_ROLE_ARN"] = old_env

    def test_s3_requester_pays_policy_scoped_to_testnet_maranaia_prefix(self):
        policy_path = REPO_ROOT / "deploy" / "ecs-fargate" / "s3-requester-pays.json"
        policy = json.loads(policy_path.read_text(encoding="utf-8"))
        stmts = policy["Statement"]
        self.assertEqual(len(stmts), 2)

        list_stmt = next(s for s in stmts if "s3:ListBucket" in s["Action"])
        self.assertEqual(list_stmt["Resource"], "arn:aws:s3:::testnet-maranaia")
        self.assertEqual(list_stmt["Condition"]["StringLike"]["s3:prefix"], ["testnet-maranaia/*"])

        read_stmt = next(s for s in stmts if "s3:GetObject" in s["Action"])
        self.assertEqual(read_stmt["Resource"], "arn:aws:s3:::testnet-maranaia/testnet-maranaia/*")


if __name__ == "__main__":
    unittest.main()
