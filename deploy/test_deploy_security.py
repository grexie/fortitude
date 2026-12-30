"""Security & release-hygiene regression linter for Fortitude v0.8.9 deployment configs.

Enforces:
- NETWORK-008: Public RPC services never mount or load validator.env / validator seeds.
- NETWORK-012: All ECS/Docker/systemd/reader-stack configs enforce BFT consensus with
  strict quorum >= 3 (never --min-quorum 1 or 2) and non-root execution.
- NETWORK-014 / BUILD-001 / RELEASE-001 / NETWORK-003: Dockerfiles pin base images by
  @sha256 digest, pass --locked to cargo build, build standalone from public grexie/solid
  pinned in Cargo.toml & release.json, and Compose/ECS manifests ship v0.8.9.
- BENCH-007: Root solid.toml targets Chain 4314 (never deprecated 4077).
"""

import json
import re
import unittest
from pathlib import Path

DEPLOY_DIR = Path(__file__).resolve().parent
REPO_ROOT = DEPLOY_DIR.parent


class DeploySecurityLinterTests(unittest.TestCase):
    def test_network008_compose_rpc_never_loads_validator_env(self):
        compose = (DEPLOY_DIR / "docker" / "docker-compose.yml").read_text()
        self.assertIn("\n  fort-rpc:\n", compose)
        validator_section, rpc_section = compose.split("\n  fort-rpc:\n", 1)
        self.assertNotIn("validator.env", rpc_section)
        self.assertIn("./rpc.env", rpc_section)
        self.assertIn('user: "65532:65532"', rpc_section)
        self.assertIn("read_only: true", rpc_section)
        self.assertIn("no-new-privileges:true", rpc_section)

        self.assertIn("--p2p-allow-public-followers", validator_section)
        self.assertIn("false", validator_section)
        self.assertIn("--p2p-extra-peers", validator_section)
        self.assertIn("fort-rpc:9666", validator_section)
        self.assertIn('user: "65532:65532"', validator_section)

    def test_network012_ecs_task_definitions_enforce_strict_bft_quorum_and_non_root(self):
        for name in (
            "root-node-task-def.json",
            "root-replica-task-def.json",
            "rpc-node-task-def.json",
        ):
            path = DEPLOY_DIR / "ecs-fargate" / name
            data = json.loads(path.read_text())
            self.assertEqual(len(data["containerDefinitions"]), 1, name)
            container = data["containerDefinitions"][0]
            cmd = container["command"]
            env = {item["name"]: item["value"] for item in container["environment"]}

            # Non-root hardened container execution (no root-owned empty Fargate bind volume shadowing /tmp!)
            self.assertEqual(container.get("user"), "65532:65532", name)
            self.assertEqual(
                container.get("linuxParameters", {}).get("capabilities", {}).get("drop"),
                ["ALL"],
                name,
            )
            for vol in data.get("volumes", []):
                self.assertIn(
                    "efsVolumeConfiguration",
                    vol,
                    f"{name}: empty Fargate bind volume {vol.get('name')} mounts root:root 0755 (unwritable by uid 65532)",
                )
            self.assertEqual(env.get("SQLITE_TMPDIR"), "/data", name)

            # BFT consensus + strict quorum >= 3
            self.assertIn("--consensus", cmd, name)
            self.assertEqual(cmd[cmd.index("--consensus") + 1], "bft", name)
            self.assertIn("--min-quorum", cmd, name)
            quorum_cli = int(cmd[cmd.index("--min-quorum") + 1])
            self.assertGreaterEqual(quorum_cli, 3, f"{name}: weak CLI --min-quorum={quorum_cli}")
            self.assertGreaterEqual(
                int(env["FORT_MIN_QUORUM"]),
                3,
                f"{name}: weak FORT_MIN_QUORUM={env.get('FORT_MIN_QUORUM')}",
            )

            # No validator seed on RPC task definition
            if "rpc" in name:
                secret_names = {s["name"] for s in container.get("secrets", [])}
                self.assertNotIn("FORT_VALIDATOR_SEED_HEX", secret_names)
                self.assertNotIn("FORT_VALIDATOR_SEED_HEX", env)
                self.assertIn("--require-quorum-readiness", cmd)
            else:
                self.assertIn("--p2p-allow-public-followers", cmd, name)
                self.assertEqual(
                    cmd[cmd.index("--p2p-allow-public-followers") + 1], "false", name
                )
                # NETWORK-001: Validator task defs with public followers disabled MUST expose
                # FORT_TRUSTED_RPC_PEERS so managed Maranaia RPC followers can peer cleanly.
                self.assertIn("FORT_TRUSTED_RPC_PEERS", env, name)

            # Updated log prefix (no stale v051)
            prefix = container["logConfiguration"]["options"]["awslogs-stream-prefix"]
            self.assertNotIn("v051", prefix, name)
            self.assertIn("v089", prefix, name)

    def test_network014_dockerfiles_pin_digests_and_enforce_cargo_locked(self):
        digest_re = re.compile(r"^FROM\s+\S+@sha256:[0-9a-f]{64}\b")
        arg_re = re.compile(r"^ARG\s+([A-Z0-9_]+)=(.+)$")
        for rel in ("docker/Dockerfile", "ecs-fargate/Dockerfile"):
            text = (DEPLOY_DIR / rel).read_text()
            args = {}
            from_lines = []
            for raw in text.splitlines():
                line = raw.strip()
                m = arg_re.match(line)
                if m:
                    args[m.group(1)] = m.group(2).strip()
                elif line.startswith("FROM "):
                    resolved = line
                    for k, v in args.items():
                        resolved = resolved.replace(f"${{{k}}}", v).replace(f"${k}", v)
                    from_lines.append(resolved)
            self.assertGreaterEqual(len(from_lines), 2, rel)
            for line in from_lines:
                self.assertRegex(
                    line,
                    digest_re,
                    f"{rel}: unpinned base image FROM line: {line}",
                )
            cargo_builds = [
                line.strip()
                for line in text.splitlines()
                if "cargo build" in line
            ]
            self.assertGreaterEqual(len(cargo_builds), 1, rel)
            for line in cargo_builds:
                self.assertIn("--locked", line, f"{rel}: cargo build missing --locked: {line}")
            self.assertIn("COPY . ./fort", text, rel)
            self.assertNotIn("solid-wasm", text, rel)
            self.assertNotIn("solid_wasm", text, rel)
            self.assertIn("https://github.com/grexie/solid.git", text, rel)
            self.assertIn("SOLID_GIT_SHA", text, rel)
            self.assertIn("USER 65532:65532", text, rel)

        # NETWORK-003: Cargo.toml must pin solid-core & solid-pkg to public grexie/solid at release.json SHA
        rel_meta = json.loads((REPO_ROOT / "release.json").read_text())
        self.assertNotIn("solid_wasm_revision", rel_meta)
        pinned_sha = rel_meta["solid_revision"]
        self.assertRegex(pinned_sha, r"^[0-9a-f]{40}$")
        cargo_toml = (REPO_ROOT / "Cargo.toml").read_text()
        self.assertIn(
            f'solid-core = {{ git = "https://github.com/grexie/solid.git", rev = "{pinned_sha}" }}',
            cargo_toml,
        )
        self.assertIn(
            f'solid-pkg = {{ git = "https://github.com/grexie/solid.git", rev = "{pinned_sha}" }}',
            cargo_toml,
        )

        # NETWORK-003: Pinned Ed25519 release signing public key & active GitHub Actions release provenance workflow
        pub_key_path = REPO_ROOT / "deploy" / "release" / "RELEASE_SIGNING_KEY.pub"
        self.assertTrue(pub_key_path.is_file(), "deploy/release/RELEASE_SIGNING_KEY.pub must be pinned in git")
        pub_pem = pub_key_path.read_text().strip()
        self.assertIn("-----BEGIN PUBLIC KEY-----", pub_pem)
        self.assertIn("-----END PUBLIC KEY-----", pub_pem)
        security_md = (REPO_ROOT / "SECURITY.md").read_text()
        self.assertIn(pub_pem, security_md)
        workflow_path = REPO_ROOT / ".github" / "workflows" / "release.yml"
        self.assertTrue(workflow_path.is_file(), ".github/workflows/release.yml must exist")
        wf = workflow_path.read_text()
        self.assertIn("actions/attest-build-provenance@v2", wf)
        self.assertIn("cosign sign-blob", wf)
        self.assertIn("RELEASE_SIGNING_KEY.pub", wf)
        self.assertNotIn("solid_wasm", wf)

    def test_network012_systemd_units_hardened_and_strict_quorum(self):
        rpc_unit = (DEPLOY_DIR / "systemd" / "fort-rpc.service").read_text()
        self.assertIn("--min-quorum 3", rpc_unit)
        self.assertIn("--require-quorum-readiness", rpc_unit)
        self.assertIn("NoNewPrivileges=true", rpc_unit)
        self.assertIn("ProtectSystem=strict", rpc_unit)
        self.assertIn("v0.8.9", rpc_unit)

        val_unit = (DEPLOY_DIR / "systemd" / "fort-validator.service").read_text()
        self.assertIn("--min-quorum 3", val_unit)
        self.assertIn("--p2p-allow-public-followers false", val_unit)
        self.assertIn("--require-durable-signer", val_unit)
        self.assertIn("NoNewPrivileges=true", val_unit)
        self.assertIn("v0.8.9", val_unit)

    def test_bench007_solid_toml_uses_chain_4314(self):
        solid_toml = (REPO_ROOT / "solid.toml").read_text()
        self.assertIn("chain_id = 4314", solid_toml)
        self.assertNotIn("chain_id = 4077", solid_toml)
        self.assertIn("min_quorum = 3", solid_toml)


if __name__ == "__main__":
    unittest.main()
