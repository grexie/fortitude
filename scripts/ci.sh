#!/usr/bin/env bash
# Reproducible local & CI security/protocol gate for Fortitude v0.8.9
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "==> 0/5 Release metadata & pinned public grexie/solid revision gate (NETWORK-003)"
python3 -c '
import json, re
rel = json.load(open("release.json"))
cargo = open("Cargo.toml").read()
m = re.search(r"(?m)^version\s*=\s*\"([^\"]+)\"", cargo)
assert m and m.group(1) == rel["version"], f"Cargo.toml {m and m.group(1)} != release.json {rel[\"version\"]}"
pin = rel.get("solid_wasm_revision", "")
assert len(pin) == 40, f"invalid solid_wasm_revision: {pin!r}"
assert f"solid-core = {{ git = \"https://github.com/grexie/solid.git\", rev = \"{pin}\" }}" in cargo
assert f"solid-pkg = {{ git = \"https://github.com/grexie/solid.git\", rev = \"{pin}\" }}" in cargo
print("release.json + public grexie/solid pin OK:", rel["version"], pin)
'

echo "==> 1/5 Python deploy & chaos benchmark integrity gates"
python3 -m unittest deploy/test_deploy_security.py
python3 -m unittest discover -s deploy/ecs-fargate -p "test_*.py"
python3 -m unittest tools/chaos_4h/test_bench_integrity.py
python3 tools/chaos_4h/test_restart_and_oracle.py

echo "==> 2/5 Grants portal web & Solid app gates"
(cd apps/grants/web && npm test && npm run build)
(cd apps/grants/solid-app && cargo test --lib && cargo check --target wasm32-wasip2 --release)

echo "==> 3/5 ZK-002 Plonky3 FRI Soundness Gate"
cargo test -p fort-zk --lib zk002_p3_security_soundness_gate -- --nocapture

echo "==> 4/5 ZK-008 Overflow- & Debug-Assertion-Checked ZK Gate"
RUSTFLAGS="-C overflow-checks=on -C debug-assertions=on" cargo test -p fort-zk --lib koala::custody_air::tests -- --nocapture
RUSTFLAGS="-C overflow-checks=on -C debug-assertions=on" cargo test -p fort-zk --lib koala::l2::tests -- --nocapture
cargo check -p fort-zk --target wasm32-unknown-unknown

echo "==> 5/5 Full Workspace Protocol & Compiler Test Suite"
cargo test --workspace --all-targets
