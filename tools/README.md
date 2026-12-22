# Verifying the Chain 4080 review build

Use sibling checkouts of fortitude, solid-wasm (grexie/solid at
c9a31bfce787f89138ee3e2178004c28472e4be0), libfortitude and
fortitude-website. Start in fortitude with the wasm32-wasip2 target installed.
The site sync script expects a sibling named fort pointing to fortitude.
Record the resolved sibling revision with `git -C ../solid-wasm rev-parse HEAD`.
The pin above is the local audit build. The independent review also ran
against sibling revision `086f3b6`. Keep those builds separate when
comparing results.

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

Use `python3 tools/audit_windows.py windows.jsonl --schedule schedule.jsonl --schedule-sha256 "$EXPECTED" --require-class HDD-WAN`.
Repeat the class option for every supported storage/network class. Keep one
row per scheduled sector-hour including interruptions. Use pseudonymous IDs.
Sort both inputs by ascending integer hour then by sector ID in lexical order.
Use globally unique sector IDs across providers. The separate schedule must
come from an independent record of assigned windows, challenges and designated
losses. It includes exactly these ten fields for each obligation. A missing
challenge uses null indices and cannot record a hit.

```json
{"sector":"sector-1","hour":100,"schedule":"pilot-a","class":"HDD-WAN","group":"shared-outage-1","case":"healthy","hit":false,"scheduled_indices":null,"seed":null,"lost_bytes":[]}
```

The matching observation below is unassessed and must fail the screen.

```json
{"sector":"sector-1","hour":100,"schedule":"pilot-a","class":"HDD-WAN","group":"shared-outage-1","case":"healthy","outcome":"unassessed","valid":false,"hit":false,"scheduled_indices":null,"fault":false,"outage":true}
```

Use UTC epoch hours. For each available challenge, supply the same ordered
`scheduled_indices` array of 32 integers in both files. Timely observations
also require a matching `reads` array. Record the actual final fault separately
from a miss. A healthy miss blocks the zero-event screen even if a fault was
withheld. The checker omits the numeric bound on healthy misses or faults.
Keep raw schedule, proof, timing and window records for independent verification.
The group names represent predeclared independent exposure groups.
Shared dependencies must share a group. Reconcile every submitted row
against an independently recorded schedule before using any numbers.
The zero-event screen withholds a positive result on any false fault,
timely response after a loss hit, insufficient observations or unassessed
window. The screen does not establish the conditional bound over all
histories. Performance, hardware diversity, seals, operational failover
and independent review remain separate requirements.

The field CLI now requires the two evidence fields on every **schedule** row.
Use a 64-character lowercase hex `seed` and `lost_bytes`, a sorted list of
coalesced half-open byte intervals in the padded replica. For a healthy
sector use an empty list. For a missing challenge use a null seed and null
indices. For example, loss of the final 32-byte node is
`"lost_bytes":[[34359738336,34359738368]]`. The CLI replays the draw and
checks interval intersections before joining observations. The lower-level
`summarize` function takes already checked schedules for statistical tests.
An independent collector must verify the source beacon and the actual
loss measurements. Numeric results alone cannot authorise rewards or faults.

Run the A09 and A10 tests sequentially on a disposable local volume with
room for a full 32 GiB file plus build and filesystem headroom. Set
`FORT_A09_FULL_32GIB=1` or `FORT_A10_FULL_32GIB=1` for the matching test.
The latter runs three AB/BA repetitions on the same tree, with new queues
for each arm. The first reads of each repetition can encounter cached data.
Both use synthetic data and the observation hash. Only the macOS path
requests F_NOCACHE. Neither test creates independent field observations.

## Isolated observation transport

Build the release CLI and run
`python3 tools/check_observation.py target/release/fort`. This starts
three disposable loopback validators with fresh local stores on Chain 4099.
It checks 96 signed submissions over four alternating pairs and requires
32 successful uncached verifications per node with no losses or pending work.
The driver refuses a reported Chain 4080 or inconsistent chain IDs.
Use it only on isolated test nodes. The probe measures HTTP checkpoint
reads with prebuilt payloads and waits for completed verification.
It cannot establish transaction finality, wide-area throughput or field time.

The optional observation endpoint accepts JSON and a fixed 192,998-byte
binary transport with media type `application/octet-stream`. The binary
layout is ASCII `FPO1`, 1,952-byte key, 32-byte expected root, 32 ordered
little-endian u32 region indices, four little-endian u64 values (arrival,
close, valid opportunities, required opportunities), and the 190,850-byte
signed response. The server replies with the window digest and outcome
after the worker completes. A 202 status alone does not indicate acceptance
of a proof. Only the observation context is supplied by this test client.
The message cannot authorise any chain decision.

The checkpoint driver reports checkpoint-only reads per second and both
full arm durations. The latter include all background observations through
the last verdict. The reported tail also includes task scheduling overhead.
The four-request HTTP ingress limit is shared by the process. The probe
uses a separate process for each node to match the intended deployment.
No checkpoint timing can substitute for the mixed user transaction test.

## Reference sealing and reporting

The [standalone SDR experiment](fort-sdr/README.md) builds real layer labels and opens authenticated columns using a separate research profile. The testnet binary does not depend on this workspace. The reduced lifecycle fixture remains distinct.

The FIP-107 field report now shows how many independent healthy groups and valid hit groups are still missing from each zero-event screen. Each group counts once within its category. Unassessed observations suppress the corresponding numerical upper limit. Meeting a sample count alone cannot establish independence, the conditional bound or permission to activate.

Use the digest recorded by the independent schedule observer. The tool
checks the exact bytes it reads and rejects a reused challenge seed.
Run `python3 tools/check_sector.py replica --sha256 "$EXPECTED_FILE"`
against a stable, independently pinned file. This limits local I/O to
32 MiB/s by default. It has no network, fault, pruning or reward API.

For a local performance decision use
`FORT_A10_FULL_32GIB=1 FORT_A10_REQUIRE_LOCAL_LIMITS=1 cargo test --release -p fort-acceptance-tests --lib r6_a10_distinct -- --test-threads=1 --nocapture`.
The functional test reports the number of passing pairs. Strict mode
fails if any pair misses either threshold, even if the mean improves.
The separate WAN and independent-device requirements still apply.
