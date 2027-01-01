#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SOLID_BIN="${SOLID_BIN:-$(command -v solid || echo "$HOME/.local/bin/solid")}"

echo "==> 1/4 Running frontend codec & vesting tests"
(cd "$ROOT_DIR/web" && npm test)

echo "==> 2/4 Building grants.fortitude.grexie.com React SPA"
(cd "$ROOT_DIR/web" && npm run build)

echo "==> 3/4 Compiling Solid WASI Preview 2 HTTP server"
(cd "$ROOT_DIR/solid-app" && cargo build --target wasm32-wasip2 --release)

echo "==> 4/5 Packaging portable grants.solid artifact"
(
  cd "$ROOT_DIR/solid-app"
  "$SOLID_BIN" build target/wasm32-wasip2/release/fortitude_grants_server.wasm \
    -o supervisor.solid \
    --name fortitude-grants
  "$SOLID_BIN" pkg solid.toml --bundle -o grants.solid
  "$SOLID_BIN" inspect grants.solid
)

echo "==> 5/5 Building Solid Hosted health sidecar"
SOLID_BIN="$SOLID_BIN" "$ROOT_DIR/solid-app/health-sidecar/build.sh"

echo "Done: $ROOT_DIR/solid-app/grants.solid"
