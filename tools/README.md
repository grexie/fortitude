# Verifying the Chain 4080 review build

Use sibling checkouts of fortitude, solid-wasm (grexie/solid at
c9a31bfce787f89138ee3e2178004c28472e4be0), libfortitude and
fortitude-website. Start in fortitude with the wasm32-wasip2 target installed.
The site sync script expects a sibling named fort pointing to fortitude.

```sh
set -eu
for ex in counter-contract fir1-token; do
  (cd "examples/$ex" && cargo build --locked --release --target wasm32-wasip2)
done
cargo build --locked --release --bin forc
export FORT_EXPORT_R6_VECTORS_DIR="$(mktemp -d)"
cargo test --locked --release --workspace -- --test-threads=1
python3 -m unittest discover -s tools
python3 -m unittest discover -s deploy/ecs-fargate
(cd ../libfortitude && npm ci && npm run build &&
 FORT_R6_VECTORS_DIR="$FORT_EXPORT_R6_VECTORS_DIR" FORT_REQUIRE_SEGMENT_CERT=1 npm test)
(cd ../fortitude-website && node scripts/sync-release.cjs --check &&
 node tests/claims.cjs && node tests/faucet.cjs &&
 cargo build --target wasm32-wasip2 --release)
```

## Field evidence

Use `python3 tools/audit_windows.py windows.jsonl --require-class HDD-WAN`.
Repeat the class option for every supported storage/network class. Keep one
row per scheduled sector-hour including interruptions. Use pseudonymous IDs.
The example is an explicitly unassessed observation and must fail the screen.

```json
{"sector":"sector-1","hour":100,"schedule":"pilot-a","class":"HDD-WAN","group":"shared-outage-1","case":"healthy","outcome":"unassessed","valid":false,"hit":false,"fault":false,"outage":true}
```

Use UTC epoch hours. For timely outcomes, supply both the ordered
`scheduled_indices` and actual `reads` arrays of 32 integers. Keep raw
schedule, proof, timing and window records for independent verification.
The group names represent predeclared independent exposure groups.
Shared dependencies must share a group. Reconcile every submitted row
against an independently recorded schedule before using any numbers.
The zero-event screen withholds a positive result on any false fault,
timely response after a loss hit, insufficient observations or unassessed
window. The screen does not establish the conditional bound over all
histories. Performance, hardware diversity, seals, operational failover
and independent review remain separate requirements.
