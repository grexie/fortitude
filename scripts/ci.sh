#!/usr/bin/env bash
# Reproducible local & CI security/protocol gate for Fortitude v0.9.1
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "==> 0/7 Release metadata, dependency pins & fort_zk.wasm provenance gate (G5.3)"
python3 - <<'PY'
import hashlib, json, os, pathlib, re

rel = json.load(open("release.json"))
cargo = open("Cargo.toml").read()
lock = open("Cargo.lock").read()

m = re.search(r"(?m)^version\s*=\s*\"([^\"]+)\"", cargo)
assert m and m.group(1) == rel["version"], f"Cargo.toml {m and m.group(1)} != release.json {rel['version']}"

solid_pin = rel.get("solid_revision", "")
assert re.fullmatch(r"[0-9a-f]{40}", solid_pin), f"invalid solid_revision: {solid_pin!r}"
assert f'solid-core = {{ git = "https://github.com/grexie/solid.git", rev = "{solid_pin}" }}' in cargo
assert f'solid-pkg = {{ git = "https://github.com/grexie/solid.git", rev = "{solid_pin}" }}' in cargo

p3_revs = set(re.findall(
    r'git\s*=\s*"https://github\.com/grexie/Plonky3-recursion\.git",\s*rev\s*=\s*"([0-9a-f]{40})"',
    cargo,
))
assert len(p3_revs) == 1, f"expected exactly 1 pinned Plonky3-recursion rev in Cargo.toml, got {p3_revs}"
p3_pin = next(iter(p3_revs))
if "plonky3_recursion_revision" in rel:
    assert rel["plonky3_recursion_revision"] == p3_pin, (
        f"release.json plonky3_recursion_revision {rel['plonky3_recursion_revision']} != Cargo.toml {p3_pin}"
    )

has_patch = bool(re.search(r"(?m)^\[patch\.", cargo))
if has_patch:
    if os.environ.get("GITHUB_ACTIONS") == "true":
        raise AssertionError("Cargo.toml must not contain [patch.*] in CI/release builds")
    print(f"[warn] local Cargo.toml [patch.*] active pre-push (base pins: solid={solid_pin[:12]}, p3={p3_pin[:12]})")
else:
    assert f"https://github.com/grexie/solid.git?rev={solid_pin}#{solid_pin}" in lock, "Cargo.lock solid rev mismatch"
    assert f"https://github.com/grexie/Plonky3-recursion.git?rev={p3_pin}#{p3_pin}" in lock, "Cargo.lock Plonky3-recursion rev mismatch"

wasm_sha = rel.get("fort_zk_wasm_sha256", "")
assert re.fullmatch(r"[0-9a-f]{64}", wasm_sha), f"invalid fort_zk_wasm_sha256: {wasm_sha!r}"
wasm_bytes = rel.get("fort_zk_wasm_bytes")
assert isinstance(wasm_bytes, int) and wasm_bytes > 0, f"invalid fort_zk_wasm_bytes: {wasm_bytes!r}"
sibling_wasm = pathlib.Path("../libfortitude/wasm/fort_zk.wasm")
if sibling_wasm.is_file():
    raw = sibling_wasm.read_bytes()
    actual_sha = hashlib.sha256(raw).hexdigest()
    assert actual_sha == wasm_sha, f"libfortitude fort_zk.wasm sha256 {actual_sha} != release.json {wasm_sha}"
    assert len(raw) == wasm_bytes, f"libfortitude fort_zk.wasm size {len(raw)} != release.json {wasm_bytes}"

print("release.json + dependency pins + fort_zk.wasm OK:", rel["version"], solid_pin[:12], p3_pin[:12])
PY

echo "==> 1/7 Python deploy, CI & chaos security/benchmark integrity gates"
python3 -m unittest deploy/test_deploy_security.py
python3 -m unittest deploy/test_ci_security.py
python3 -m unittest discover -s deploy/ecs-fargate -p "test_*.py"
python3 -m unittest tools/chaos_4h/test_bench_integrity.py
python3 -m unittest tools/chaos_4h/test_chaos_security.py
python3 tools/chaos_4h/test_restart_and_oracle.py

echo "==> 2/7 Grants portal web & Solid app gates"
(
  cd apps/grants/web
  if [ ! -d node_modules ] || [ "${CI:-}" = "true" ]; then
    npm ci
  fi
  npm test
  npm run build
)
(cd apps/grants/solid-app && cargo test --lib && cargo check --target wasm32-wasip2 --release)
if [ "${GITHUB_ACTIONS:-}" = "true" ]; then
  rm -rf apps/grants/solid-app/target
fi

echo "==> 3/7 ZK-002 Plonky3 FRI Soundness Gate"
cargo test -p fort-zk --lib zk002_p3_security_soundness_gate -- --nocapture

echo "==> 4/7 AWS-008 / ZK-008 Full Overflow- & Debug-Assertion-Checked fort-zk Gate"
RUSTFLAGS="-C overflow-checks=on -C debug-assertions=on" cargo test -p fort-zk --lib
cargo check -p fort-zk --target wasm32-unknown-unknown

echo "==> 5/7 Build WASI Preview 2 example contract fixtures (from inside each example dir so .cargo/config.toml applies)"
for ex in counter-contract fir1-token treasury-vesting fip115-custody-vault frc134-settlement; do
  (cd "examples/${ex}" && cargo build --target wasm32-wasip2 --release --locked)
done

echo "==> 6/7 Full Workspace Protocol & Compiler Test Suite"
cargo test --workspace --all-targets

echo "==> 7/7 CI script complete"
