"""Security & release-hygiene regression linter for Fortitude v0.9.3 deployment configs.

Enforces:
- NETWORK-008: Public RPC services never mount or load validator.env / validator seeds.
- NETWORK-012: All ECS/Docker/systemd/reader-stack configs enforce BFT consensus with
  strict quorum >= 3 (never --min-quorum 1 or 2) and non-root execution.
- NETWORK-014 / BUILD-001 / RELEASE-001 / NETWORK-003: Dockerfiles pin base images by
  @sha256 digest, pass --locked to cargo build, build standalone from public grexie/solid
  pinned in Cargo.toml & release.json, and Compose/ECS manifests ship v0.9.3.
- NETWORK-002 / NETWORK-005 / AWS-010: Baked maranaia-v0.8.10.json genesis checksum check,
  --genesis-file / FORT_GENESIS_FILE, forts3: payment scheme, localhost-bound :9090 sync,
  FORT_SYNC_AUTH_TOKEN, readonlyRootFilesystem: true + isolated faucet + >=2048/4096 replica.
- BENCH-007: Root solid.toml targets Chain 4314 (never deprecated 4077).
"""

import hashlib
import json
import re
import unittest
from pathlib import Path

DEPLOY_DIR = Path(__file__).resolve().parent
REPO_ROOT = DEPLOY_DIR.parent
EXPECTED_GENESIS_FILE = "/etc/fortitude/genesis/maranaia-v0.8.10.json"


class DeploySecurityLinterTests(unittest.TestCase):
    def test_network008_compose_rpc_never_loads_validator_env(self):
        compose = (DEPLOY_DIR / "docker" / "docker-compose.yml").read_text()
        self.assertIn("\n  fort-rpc:\n", compose)
        self.assertIn(":v0.9.3", compose)
        validator_section, rpc_section = compose.split("\n  fort-rpc:\n", 1)
        self.assertNotIn("validator.env", rpc_section)
        self.assertIn("./rpc.env", rpc_section)
        self.assertIn('user: "65532:65532"', rpc_section)
        self.assertIn("read_only: true", rpc_section)
        self.assertIn("no-new-privileges:true", rpc_section)
        self.assertIn("--genesis-file", rpc_section)
        self.assertIn(EXPECTED_GENESIS_FILE, rpc_section)

        self.assertIn("--p2p-allow-public-followers", validator_section)
        self.assertIn("false", validator_section)
        self.assertIn("--p2p-extra-peers", validator_section)
        self.assertIn("fort-rpc:9666", validator_section)
        self.assertIn('user: "65532:65532"', validator_section)
        self.assertIn("--genesis-file", validator_section)
        self.assertIn(EXPECTED_GENESIS_FILE, validator_section)

        # NETWORK-005: docker-compose.rpc.yml must bind :9090 to 127.0.0.1 only (never 0.0.0.0 / "9090:9090/tcp")
        rpc_compose = (DEPLOY_DIR / "docker" / "docker-compose.rpc.yml").read_text()
        self.assertIn(":v0.9.3", rpc_compose)
        self.assertNotIn('"9090:9090/tcp"', rpc_compose)
        self.assertIn('"127.0.0.1:9090:9090/tcp"', rpc_compose)
        self.assertIn("127.0.0.1:9090", rpc_compose)
        self.assertIn(EXPECTED_GENESIS_FILE, rpc_compose)

        # NETWORK-002 + NETWORK-005: Env examples must use forts3:, FORT_GENESIS_FILE, and FORT_SYNC_AUTH_TOKEN
        val_env = (DEPLOY_DIR / "docker" / "validator.env.example").read_text()
        rpc_env = (DEPLOY_DIR / "docker" / "rpc.env.example").read_text()
        self.assertNotIn("forts2:", val_env)
        self.assertIn("forts3:", val_env)
        for env_txt in (val_env, rpc_env):
            self.assertIn(f"FORT_GENESIS_FILE={EXPECTED_GENESIS_FILE}", env_txt)
            self.assertIn("FORT_SYNC_AUTH_TOKEN=", env_txt)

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
            secret_names = {s["name"] for s in container.get("secrets", [])}

            # Non-root hardened container execution + AWS-010 readonlyRootFilesystem: true
            self.assertEqual(container.get("user"), "65532:65532", name)
            self.assertTrue(container.get("readonlyRootFilesystem"), f"{name}: AWS-010 requires readonlyRootFilesystem: true")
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
            self.assertEqual(env.get("TMPDIR"), "/data", name)

            # NETWORK-002 + NETWORK-005: --genesis-file, FORT_GENESIS_FILE, FORT_SYNC_AUTH_TOKEN
            self.assertIn("--genesis-file", cmd, name)
            self.assertEqual(cmd[cmd.index("--genesis-file") + 1], EXPECTED_GENESIS_FILE, name)
            self.assertEqual(env.get("FORT_GENESIS_FILE"), EXPECTED_GENESIS_FILE, name)
            self.assertIn("FORT_SYNC_AUTH_TOKEN", secret_names | set(env), name)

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

            # AWS-010 / AWS-004: root/rpc >= 1024 CPU / 2048 MiB; root-replica >= 2048 CPU / 4096 MiB
            self.assertGreaterEqual(int(data["cpu"]), 1024, name)
            self.assertGreaterEqual(int(data["memory"]), 2048, name)
            if name == "root-replica-task-def.json":
                self.assertGreaterEqual(int(data["cpu"]), 2048, name)
                self.assertGreaterEqual(int(data["memory"]), 4096, name)
            self.assertNotIn(
                "FORT_SYNC_AUTH_TOKEN",
                env,
                f"{name}: AWS-004 forbids plaintext FORT_SYNC_AUTH_TOKEN in environment",
            )
            self.assertIn(
                "FORT_SYNC_AUTH_TOKEN",
                secret_names,
                f"{name}: AWS-004 requires FORT_SYNC_AUTH_TOKEN via Secrets Manager secrets[]",
            )

            # No validator seed OR faucet seed/flag on public RPC task definition (AWS-010)
            if "rpc" in name:
                self.assertNotIn("FORT_VALIDATOR_SEED_HEX", secret_names)
                self.assertNotIn("FORT_VALIDATOR_SEED_HEX", env)
                self.assertNotIn("FORT_FAUCET_SEED_HEX", secret_names)
                self.assertNotIn("FORT_FAUCET_SEED_HEX", env)
                self.assertNotIn("--enable-faucet", cmd)
                self.assertIn("--require-quorum-readiness", cmd)
            else:
                self.assertIn("--p2p-allow-public-followers", cmd, name)
                self.assertEqual(
                    cmd[cmd.index("--p2p-allow-public-followers") + 1], "false", name
                )
                # NETWORK-001: Validator task defs with public followers disabled MUST expose
                # FORT_TRUSTED_RPC_PEERS so managed Maranaia RPC followers can peer cleanly.
                self.assertIn("FORT_TRUSTED_RPC_PEERS", env, name)

            # Updated log prefix (no stale v051 / v089)
            prefix = container["logConfiguration"]["options"]["awslogs-stream-prefix"]
            self.assertNotIn("v051", prefix, name)
            self.assertIn("v093", prefix, name)

        # NEW-007: Distinct per-validator taskRoleArn placeholders (no shared EFS validator role)
        root_td = json.loads((DEPLOY_DIR / "ecs-fargate" / "root-node-task-def.json").read_text())
        replica_td = json.loads((DEPLOY_DIR / "ecs-fargate" / "root-replica-task-def.json").read_text())
        self.assertNotEqual(
            root_td["taskRoleArn"],
            replica_td["taskRoleArn"],
            "NEW-007: validator task definitions must bind per-validator IAM roles, not a shared role",
        )

        # AWS-010: Verify edge/render.py documents sha3_256 vs sha2(256) hashing parity
        render_py = (DEPLOY_DIR / "ecs-fargate" / "edge" / "render.py").read_text()
        self.assertIn("sha2(256)", render_py)
        self.assertIn("sha3_256", render_py)

    def test_network014_dockerfiles_pin_digests_and_enforce_cargo_locked(self):
        genesis_path = DEPLOY_DIR / "genesis" / "maranaia-v0.8.10.json"
        genesis_sha256 = hashlib.sha256(genesis_path.read_bytes()).hexdigest()
        digest_re = re.compile(r"^FROM\s+\S+@sha256:[0-9a-f]{64}\b")
        arg_re = re.compile(r"^ARG\s+([A-Z0-9_]+)=(.+)$")
        for rel in ("docker/Dockerfile", "ecs-fargate/Dockerfile"):
            text = (DEPLOY_DIR / rel).read_text()
            self.assertIn(genesis_sha256, text, f"{rel}: missing SHA-256 verification for maranaia-v0.8.10.json")
            self.assertIn('version="0.9.3"', text, rel)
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
        self.assertRegex(wf, r"actions/attest-build-provenance@[0-9a-f]{40}\b")
        self.assertIn("cosign sign-blob", wf)
        self.assertIn("RELEASE_SIGNING_KEY.pub", wf)
        self.assertNotIn("solid_wasm", wf)

    def test_network012_systemd_units_hardened_and_strict_quorum(self):
        rpc_unit = (DEPLOY_DIR / "systemd" / "fort-rpc.service").read_text()
        self.assertIn("--min-quorum 3", rpc_unit)
        self.assertIn("--require-quorum-readiness", rpc_unit)
        self.assertIn(f"--genesis-file {EXPECTED_GENESIS_FILE}", rpc_unit)
        self.assertIn("NoNewPrivileges=true", rpc_unit)
        self.assertIn("ProtectSystem=strict", rpc_unit)
        self.assertIn("v0.9.3", rpc_unit)

        val_unit = (DEPLOY_DIR / "systemd" / "fort-validator.service").read_text()
        self.assertIn("--min-quorum 3", val_unit)
        self.assertIn("--p2p-allow-public-followers false", val_unit)
        self.assertIn("--require-durable-signer", val_unit)
        self.assertIn(f"--genesis-file {EXPECTED_GENESIS_FILE}", val_unit)
        self.assertIn("NoNewPrivileges=true", val_unit)
        self.assertIn("v0.9.3", val_unit)

        rpc_env = (DEPLOY_DIR / "systemd" / "fort-rpc.env.example").read_text()
        val_env = (DEPLOY_DIR / "systemd" / "fort-validator.env.example").read_text()
        self.assertNotIn("forts2:", val_env)
        self.assertIn("forts3:", val_env)
        for env_txt in (rpc_env, val_env):
            self.assertIn(f"FORT_GENESIS_FILE={EXPECTED_GENESIS_FILE}", env_txt)
            self.assertIn("FORT_SYNC_AUTH_TOKEN=", env_txt)

    def test_bench007_solid_toml_uses_chain_4314(self):
        solid_toml = (REPO_ROOT / "solid.toml").read_text()
        self.assertIn("chain_id = 4314", solid_toml)
        self.assertNotIn("chain_id = 4077", solid_toml)
        self.assertIn("min_quorum = 3", solid_toml)


if __name__ == "__main__":
    unittest.main()
