#!/usr/bin/env python3
"""Unit tests for tools/validator_onboard.py."""

import tempfile
import unittest
from pathlib import Path

import validator_onboard as vo


LIVE_ROSTER = [
    "fort1gx2thk34x9a55pddp5j4jqs38knz4wd2n48me3lapwax39t9wz8s4gnkd3",
    "fort12h3t87w2c8rp8e65rcfjdp7c4r422d684wulc9d7ss6r4lwlhy2s7slhwa",
    "fort1h3wsw3jddwd2wu9n8mld4ynr4em46nuux5cj7avarxz3l0tgy7tqx4amkk",
    "fort13s4qh7843n59ajpxtl86uujcplmw7u2qzfrky7rtqr6dmf7fvzws06kmzd",
    "fort1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "fort1cccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
    "fort1dddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
]


class ValidatorOnboardTest(unittest.TestCase):
    def test_quorum_math(self):
        self.assertEqual((vo.strict_bft_quorum(4), vo.max_faults(4)), (3, 1))
        self.assertEqual((vo.strict_bft_quorum(7), vo.max_faults(7)), (5, 2))
        self.assertEqual((vo.strict_bft_quorum(10), vo.max_faults(10)), (7, 3))
        self.assertEqual((vo.strict_bft_quorum(21), vo.max_faults(21)), (15, 6))

    def test_seed_hex(self):
        hx = vo.extract_seed_hex({"seed": list(range(32))})
        self.assertEqual(len(hx), 64)
        self.assertTrue(hx.startswith("00010203"))

    def test_render_7_validator_bundle_and_preflight(self):
        manifest = {
            "chain_id": 4314,
            "validators": [
                {"name": f"val-{i+1}", "address": addr, "p2p": f"203.0.113.{10+i}:9665"}
                for i, addr in enumerate(LIVE_ROSTER)
            ],
        }
        with tempfile.TemporaryDirectory() as td:
            out = Path(td)
            summary = vo.render_env_bundle(manifest, out)
            self.assertEqual(summary["validators"], 7)
            self.assertEqual(summary["strict_bft_quorum"], 5)
            self.assertEqual(summary["faults_tolerated"], 2)

            v1_env = out / "val-1.validator.env"
            self.assertTrue(v1_env.exists())
            # Placeholder seed must fail preflight
            errs, _ = vo.run_preflight(v1_env, check_tcp=False, timeout=1.0)
            self.assertTrue(any("FORT_VALIDATOR_SEED_HEX" in e for e in errs))

            # Populating valid 64-hex seed passes preflight
            txt = v1_env.read_text().replace("replace_with_64_hex_chars", "a" * 64)
            v1_env.write_text(txt)
            v1_env.chmod(0o600)
            errs2, warns2 = vo.run_preflight(v1_env, check_tcp=False, timeout=1.0)
            self.assertEqual(errs2, [])
            self.assertEqual(warns2, [])


if __name__ == "__main__":
    unittest.main()
