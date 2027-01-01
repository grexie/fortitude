#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SOLID_BIN="${SOLID_BIN:-$(command -v solid || echo "$HOME/.local/bin/solid")}"

echo "==> 1/5 Running frontend TypeScript check & PQ crypto tests"
(cd "$ROOT_DIR/web" && npx tsc --noEmit && npm test)

echo "==> 2/5 Building bounty.fortitude.grexie.com React SPA"
(cd "$ROOT_DIR/web" && npm run build)

echo "==> 3/5 Running Rust backend unit & integration tests"
(cd "$ROOT_DIR/solid-app" && cargo test)

echo "==> 4/5 Compiling Solid WASI Preview 2 HTTP server & packaging bounty.solid"
(
  cd "$ROOT_DIR/solid-app"
  cargo build --target wasm32-wasip2 --release
  "$SOLID_BIN" build target/wasm32-wasip2/release/fortitude_bounty_server.wasm \
    -o supervisor.solid \
    --name fortitude-bounty
  "$SOLID_BIN" pkg solid.toml --bundle -o bounty.solid
  "$SOLID_BIN" inspect bounty.solid
)

echo "==> 5/5 Building Solid Hosted health sidecar"
SOLID_BIN="$SOLID_BIN" "$ROOT_DIR/solid-app/health-sidecar/build.sh"

echo "Done: $ROOT_DIR/solid-app/bounty.solid"
