#!/usr/bin/env bash
# Reproducible local & CI security/protocol gate for Fortitude v0.8.7
# (Copy scripts/ci-workflow.yml to .github/workflows/ci.yml with a workflow-scoped token to enable in GitHub Actions.)
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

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
