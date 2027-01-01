"""CI & release supply-chain security policy tests across all 11 Grexie repositories.

Enforces AWS-007, AWS-008, Codex NETWORK-01, SDK-003, G3.1, G5.1, and G5.3:
- All 11 Grexie repos ship `.github/workflows/ci.yml` triggered on `pull_request` & `push`.
- Every `uses:` across all `.github/workflows/*.yml` in all 11 repos (and `fort/scripts/ci-workflow.yml`)
  is pinned to an immutable 40-char hex git commit SHA (never `@v*`, `@main`, `@master`, `@latest`).
- `fort` and `solid-wasm` PR CI run on both `ubuntu-24.04` (`x86_64`) and `ubuntu-24.04-arm` (`aarch64`).
- `fort/.github/workflows/release.yml` gates `sign-and-publish` on `test`, `build-linux`, and
  `build-darwin` (`macos-15`), includes `darwin-arm64` in `SHA256SUMS.txt` + Cosign + Ed25519
  signatures, validates semver tags, cleans up temp keys via `trap`, fails closed when
  `FORTITUDE_RELEASE_SIGNING_KEY` is missing, scopes job `permissions`, and forbids `--clobber`.
- `libfortitude/.github/workflows/publish.yml` forbids `npm@latest` and runs `npm run build` +
  `fort_zk.wasm` SHA-256 verification before `npm test`.
- `fort/scripts/ci.sh` runs full `fort-zk --lib` with `overflow-checks=on` & `debug-assertions=on`,
  verifies `release.json` / `Cargo.toml` / `fort_zk_wasm_sha256`, and executes all security unit tests.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import unittest
from pathlib import Path

try:
    import yaml  # type: ignore
except ImportError:  # pragma: no cover - optional in bare stdlib environments
    yaml = None

DEPLOY_DIR = Path(__file__).resolve().parent
FORT_ROOT = DEPLOY_DIR.parent
WORKSPACE_ROOT = FORT_ROOT.parent

ALL_11_REPOS = (
    "fort",
    "Plonky3-recursion",
    "solid-wasm",
    "solid-hosted",
    "libfortitude",
    "foundry-fortitude",
    "forlica-template",
    "fortswap-ri",
    "honeypot",
    "fortscan",
    "fortitude-website",
)

USES_RE = re.compile(r"^\s*(?:-\s*)?uses:\s*([^\s#]+)")
PINNED_SHA_USES_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?@[0-9a-f]{40}$")


def _extract_uses(text: str) -> list[str]:
    refs: list[str] = []
    for line in text.splitlines():
        m = USES_RE.match(line)
        if m:
            refs.append(m.group(1).strip("'\""))
    return refs


def _repo_dir(name: str) -> Path | None:
    if name == "fort":
        return FORT_ROOT
    candidate = WORKSPACE_ROOT / name
    if candidate.is_dir():
        return candidate
    if os.environ.get("GITHUB_ACTIONS") == "true":
        return None
    raise AssertionError(f"Expected sibling repo directory {candidate} to exist")


class CiSecurityTests(unittest.TestCase):
    def test_all_11_repos_have_ci_yml_and_pinned_action_shas(self):
        checked_repos = 0
        for repo in ALL_11_REPOS:
            rdir = _repo_dir(repo)
            if rdir is None:
                continue
            checked_repos += 1
            wf_dir = rdir / ".github" / "workflows"
            self.assertTrue(wf_dir.is_dir(), f"{repo}: missing .github/workflows/")
            ci_yml = wf_dir / "ci.yml"
            self.assertTrue(ci_yml.is_file(), f"{repo}: missing .github/workflows/ci.yml")

            ci_text = ci_yml.read_text(encoding="utf-8")
            self.assertIn("pull_request:", ci_text, f"{repo}/ci.yml must trigger on pull_request")
            self.assertIn("push:", ci_text, f"{repo}/ci.yml must trigger on push")
            if yaml is not None:
                parsed = yaml.safe_load(ci_text)
                self.assertIsInstance(parsed, dict, f"{repo}/ci.yml must parse as YAML mapping")
                self.assertIn("jobs", parsed, f"{repo}/ci.yml missing jobs")

            wf_files = sorted(list(wf_dir.glob("*.yml")) + list(wf_dir.glob("*.yaml")))
            self.assertGreaterEqual(len(wf_files), 1, f"{repo}: no workflow YAML files")
            for wf in wf_files:
                text = wf.read_text(encoding="utf-8")
                if yaml is not None:
                    doc = yaml.safe_load(text)
                    self.assertIsInstance(doc, dict, f"{repo}/{wf.name} invalid YAML")
                uses_refs = _extract_uses(text)
                self.assertGreaterEqual(len(uses_refs), 1, f"{repo}/{wf.name} has no uses: entries")
                for ref in uses_refs:
                    self.assertRegex(
                        ref,
                        PINNED_SHA_USES_RE,
                        f"{repo}/{wf.name}: unpinned action reference {ref!r} (must use 40-char hex SHA)",
                    )

        if os.environ.get("GITHUB_ACTIONS") != "true":
            self.assertEqual(checked_repos, 11)

    def test_all_workflows_valid_yaml_syntax(self):
        # Validate YAML syntax via PyYAML if available, or macOS Ruby psych parser.
        import shutil
        import subprocess
        wf_paths: list[Path] = []
        for repo in ALL_11_REPOS:
            rdir = _repo_dir(repo)
            if rdir is None:
                continue
            wf_paths.extend(sorted((rdir / ".github" / "workflows").glob("*.yml")))
            wf_paths.extend(sorted((rdir / ".github" / "workflows").glob("*.yaml")))
        wf_paths.append(FORT_ROOT / "scripts" / "ci-workflow.yml")

        if yaml is not None:
            for p in wf_paths:
                doc = yaml.safe_load(p.read_text(encoding="utf-8"))
                self.assertIsInstance(doc, dict, f"{p}: expected YAML mapping")
        elif shutil.which("ruby"):
            res = subprocess.run(
                [
                    "ruby",
                    "-ryaml",
                    "-e",
                    'ARGV.each { |p| d = YAML.safe_load(File.read(p), aliases: true); raise "invalid #{p}" unless d.is_a?(Hash) && d["jobs"].is_a?(Hash) }',
                    *[str(p) for p in wf_paths],
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 0, f"Ruby YAML validation failed: {res.stderr}")

    def test_cross_arch_runners_for_fort_and_solid_wasm(self):
        for repo in ("fort", "solid-wasm"):
            rdir = _repo_dir(repo)
            if rdir is None:
                continue
            ci_text = (rdir / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
            self.assertIn("ubuntu-24.04\n", ci_text, f"{repo}/ci.yml missing x86_64 runner ubuntu-24.04")
            self.assertIn("ubuntu-24.04-arm", ci_text, f"{repo}/ci.yml missing aarch64 runner ubuntu-24.04-arm")

        # fort/scripts/ci-workflow.yml must stay in sync with fort/.github/workflows/ci.yml
        fort_ci = (FORT_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        scripts_wf = (FORT_ROOT / "scripts" / "ci-workflow.yml").read_text(encoding="utf-8")
        self.assertEqual(fort_ci, scripts_wf, "fort/scripts/ci-workflow.yml must match .github/workflows/ci.yml")
        self.assertIn("./scripts/ci.sh", fort_ci)

    def test_fort_release_workflow_hardened(self):
        rel_yml = (FORT_ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        self.assertNotIn("--clobber", rel_yml, "release.yml must never pass --clobber on release upload")
        self.assertNotIn("continue-on-error: true", rel_yml, "build-darwin must not be best-effort/continue-on-error")
        self.assertIn("macos-15", rel_yml)
        self.assertIn("darwin-arm64", rel_yml)
        self.assertIn("^v[0-9]+\\.[0-9]+\\.[0-9]+(-[0-9A-Za-z.-]+)?$", rel_yml)
        self.assertIn("trap 'rm -f \"$KEYFILE\"' EXIT", rel_yml)
        self.assertIn("FORTITUDE_RELEASE_SIGNING_KEY secret is missing", rel_yml)
        self.assertIn("./scripts/ci.sh", rel_yml)
        # AWS-004: All 4 checkout steps must honor inputs.tag on manual workflow_dispatch,
        # and stale deploy/ci/github-actions-release.yml must be deleted.
        self.assertEqual(
            rel_yml.count("ref: ${{ inputs.tag || github.ref }}"),
            4,
            "AWS-004: all 4 actions/checkout steps in release.yml must set ref: ${{ inputs.tag || github.ref }}",
        )
        self.assertFalse(
            (FORT_ROOT / "deploy" / "ci" / "github-actions-release.yml").exists(),
            "AWS-004: stale deploy/ci/github-actions-release.yml must not exist in tree",
        )

        if yaml is not None:
            doc = yaml.safe_load(rel_yml)
            self.assertEqual(doc.get("permissions"), {}, "top-level permissions must be empty {}")
            jobs = doc["jobs"]
            self.assertIn("test", jobs)
            self.assertIn("build-linux", jobs)
            self.assertIn("build-darwin", jobs)
            self.assertIn("sign-and-publish", jobs)
            self.assertEqual(jobs["test"]["permissions"], {"contents": "read"})
            self.assertEqual(jobs["build-linux"]["needs"], "test")
            self.assertEqual(jobs["build-darwin"]["needs"], "test")
            self.assertEqual(set(jobs["sign-and-publish"]["needs"]), {"test", "build-linux", "build-darwin"})
            self.assertEqual(
                jobs["sign-and-publish"]["permissions"],
                {"contents": "write", "id-token": "write", "attestations": "write"},
            )
            self.assertNotIn("packages", jobs["sign-and-publish"]["permissions"])

        # Ensure SHA256SUMS.txt + darwin-arm64 check happens before Ed25519 signing
        sums_pos = rel_yml.index("sha256sum fortitude-*.tar.gz > SHA256SUMS.txt")
        darwin_check_pos = rel_yml.index("darwin-arm64\\.tar\\.gz$", sums_pos)
        sign_pos = rel_yml.index("openssl pkeyutl -sign", darwin_check_pos)
        self.assertGreater(sign_pos, darwin_check_pos)

    def test_libfortitude_publish_workflow_hardened(self):
        rdir = _repo_dir("libfortitude")
        if rdir is None:
            return
        pub_yml = (rdir / ".github" / "workflows" / "publish.yml").read_text(encoding="utf-8")
        self.assertNotIn("npm@latest", pub_yml)
        self.assertNotIn("npm install -g npm", pub_yml)
        build_pos = pub_yml.index("npm run build")
        wasm_pos = (
            pub_yml.index("npm run verify:provenance")
            if "npm run verify:provenance" in pub_yml
            else pub_yml.index("FORT_ZK_WASM_SHA256")
        )
        test_pos = pub_yml.index("npm test")
        self.assertGreater(wasm_pos, build_pos)
        self.assertGreater(test_pos, wasm_pos)

    def test_fort_ci_sh_and_release_json(self):
        ci_sh = (FORT_ROOT / "scripts" / "ci.sh").read_text(encoding="utf-8")
        self.assertIn(
            'RUSTFLAGS="-C overflow-checks=on -C debug-assertions=on" cargo test -p fort-zk --lib',
            ci_sh,
        )
        cargo_toml = (FORT_ROOT / "Cargo.toml").read_text(encoding="utf-8")
        self.assertNotIn(
            "overflow-checks = false",
            cargo_toml,
            "CAN-006/NEW-003: Cargo.toml must not disable overflow-checks on p3-*/winter-* crates",
        )
        self.assertIn("[profile.release]\noverflow-checks = true", cargo_toml)
        self.assertNotIn("cargo test -p fort-zk --lib koala::custody_air::tests", ci_sh)
        self.assertIn("deploy/test_deploy_security.py", ci_sh)
        self.assertIn("deploy/test_ci_security.py", ci_sh)
        self.assertIn("tools/chaos_4h/test_chaos_security.py", ci_sh)
        self.assertIn("fort_zk_wasm_sha256", ci_sh)
        for ex in ("counter-contract", "fir1-token", "treasury-vesting", "fip115-custody-vault", "frc134-settlement"):
            self.assertIn(ex, ci_sh)
        self.assertIn('(cd "examples/${ex}" && cargo build --target wasm32-wasip2 --release --locked)', ci_sh)
        self.assertNotIn('--manifest-path "examples/${ex}/Cargo.toml"', ci_sh)
        self.assertLess(ci_sh.index("frc134-settlement"), ci_sh.index("cargo test --workspace --all-targets"))

        rel = json.loads((FORT_ROOT / "release.json").read_text(encoding="utf-8"))
        self.assertEqual(rel["version"], "0.9.5")
        self.assertEqual(rel["protocol_version"], 18)
        self.assertEqual(
            rel["fort_zk_wasm_sha256"],
            "4c2f15c523508dffb59af3c3183c78d28ec56125d8eb0b1569d94ee49fc6c0ec",
        )
        self.assertEqual(rel["fort_zk_wasm_bytes"], 1999242)

        lib_dir = _repo_dir("libfortitude")
        if lib_dir is not None:
            wasm_bytes = (lib_dir / "wasm" / "fort_zk.wasm").read_bytes()
            self.assertEqual(len(wasm_bytes), rel["fort_zk_wasm_bytes"])
            self.assertEqual(hashlib.sha256(wasm_bytes).hexdigest(), rel["fort_zk_wasm_sha256"])

        ff_dir = _repo_dir("foundry-fortitude")
        if ff_dir is not None:
            ff_ci = (ff_dir / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
            self.assertIn("-p forge-verify", ff_ci)
            self.assertNotIn("-p foundry-verify", ff_ci)


if __name__ == "__main__":
    unittest.main()
