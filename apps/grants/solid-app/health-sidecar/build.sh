#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SOLID_BIN="${SOLID_BIN:-$(command -v solid || echo "$HOME/.local/bin/solid")}"

cd "$ROOT_DIR"
cargo test --locked
cargo build --locked --target wasm32-wasip2 --release
"$SOLID_BIN" build \
  target/wasm32-wasip2/release/fortitude_grants_health_sidecar.wasm \
  -o health-sidecar.solid \
  --name fortitude-grants-health-sidecar
ls -lh "$ROOT_DIR/health-sidecar.solid"
