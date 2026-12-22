# Direct Winterfell query verification

**Research measurement on synthetic chain 4099. Keep all original proofs.** This experiment produces real Winterfell STARKs for the DEEP and FRI query equations across independent wallets. The verifier still needs the original proof bytes to reconstruct authenticated public inputs. A fresh process replays the payment history with those bytes included. It cannot replay from the small query proof alone.

## What the circuit checks

The previous [native recursion experiment](NATIVE_RECURSION.md) ran the entire transaction verifier in a general VM per payment and combined receipts in a binary tree. The direct experiment has no VM or per-pair join. The two experiments prove different statements, so the timing difference cannot be reported as a speedup for a complete archive proof.

* [Input derivation](src/direct/inputs.rs) pins the V6 trace dimensions and exact proof options. It requires canonical serialization and the existing minimum conjectured security check. It replays the Winterfell public coin, checks the original shielded AIR out of domain, checks grinding, derives all query indices and verifies the BLAKE3 Merkle multiproofs. It checks the remainder commitment explicitly. It uses the same transcript order and folding conventions as the pinned [Winterfell verifier](https://docs.rs/winter-verifier/0.13.1/src/winter_verifier/lib.rs.html) and [FRI verifier](https://docs.rs/winter-fri/0.13.1/src/winter_fri/verifier/mod.rs.html). Unsupported profiles fail closed.
* [Query AIR](src/direct/circuit.rs) has one row per unique initial query, two trace columns and ten scalar constraints. The two limbs encode the quadratic extension with `u² = u − 2`. The first relation computes the weighted sum S of the 71 trace values and the quotient openings. With the corresponding out-of-domain sums A and B, the second relation enforces `(S−A)(x−zg) + (S−B)(x−z) = y(x−z)(x−zg)`. The input builder rejects zero denominators. The remaining three relations interpolate each four-point coset at its transcript challenge, compare the first two results with the selected lane of the next authenticated row and compare the third with the degree-bounded remainder evaluation. The verifier derives the coordinates, coefficients and selected lanes. All occupied rows precede the exempt final transition. The final trace row is pinned to zero.
* [Batching](src/direct/mod.rs) binds the ordered count, slot, public payment statement and original V2 witness digest, then binds each shard to the full batch, shard index and count. Four workers share one pool. A 224-payment shard fits at most 8,064 queries into 8,192 rows. A suffix above 112 and below 224 splits once. A 1,024-payment run uses six subproofs. The verifier derives the exact partition and rejects trailing data. The 512 KiB limit on the experimental query artifact does not override the archive byte limit.
* [Full replay control](src/genesis/direct.rs) stores the funded bootstrap, roster, range labels, certificates, block and receipt data, ciphertexts, commitments, original proof frames and query artifact in one file. The verifier accepts separately supplied authenticated genesis and terminal height. It reconstructs the public statements, checks the original witness digests against signed history, runs the unchanged transaction verifier, checks every query subproof and repeats the state and finality checks. It shares the [restricted V6 transition](src/genesis.rs) with the existing reader. The command returns measurements only. Neither archive reader accepts this format.

The circuit inputs are public data computed from the original wallet proofs. Workers receive no spending key, note opening, private trace or blinding seed. The query artifact is insufficient to authenticate BLAKE3 paths, the Fiat–Shamir transcript, the V2 SHA3 digest or the out-of-domain check by itself. Authenticating those computations inside a succinct proof is still required before removing the originals. A digest of an unchecked tape or an attestation from the batch builder would change the trust model. No privacy, graph-anonymity or post-quantum composition clearance follows from these tests. No live proof rules or acceptance paths changed.

## Sentinel results on 22 December 2026

An eight-core Apple M2 with 16 GiB ran the release build at low priority with four workers. The earlier bounded proof job remained active, advancing from 93 to 94 verified segments out of 938. No validator or live network was involved. Each row uses different independent-wallet fixtures. A separate process received the complete control file, a funded genesis pin and height. It reconstructed state without a prior snapshot or separate job directory. The archive itself contained the original proofs. The operating system file cache was not flushed.

| Payments | Queries | Shards | Build + check (ms) | Fresh replay (ms) | Query proof bytes | All charged bytes | GB per million |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 2 | 72 | 1 | 34.366 | 15.398 | 16,021 | 178,184 | 89.092 |
| 16 | 575 | 1 | 70.903 | 37.000 | 35,153 | 1,111,975 | 69.498 |
| 32 | 1,148 | 1 | 116.333 | 65.285 | 41,395 | 2,167,131 | 67.723 |
| 64 | 2,302 | 1 | 248.417 | 118.074 | 50,745 | 4,269,698 | 66.714 |
| 128 | 4,599 | 2 | 364.232 | 200.325 | 86,083 | 8,468,365 | 66.159 |
| 256 | 9,196 | 2 | 779.032 | 428.351 | 95,397 | 16,866,076 | 65.883 |
| 512 | 18,394 | 3 | 1,017.149 | 824.281 | 165,419 | 33,711,315 | 65.842 |
| 1,024 | 36,781 | 6 | 2,052.236 | 1,839.308 | 314,432 | 67,347,751 | 65.769 |

**The 1,024-payment control cost 65.769 decimal GB per million payments before replication.** It included 4,546,404 bytes of funded history, index and pins, 62,486,895 bytes of framed wallet proofs, 314,432 bytes of query proofs and 20 bytes of control framing. All 67,347,751 bytes count. The strict ceiling is 5,119,999 bytes for this fixture. Removing original frames failed replay. The smaller sum cannot be reported as a valid archive. The previous [68.52 GB control](THROUGHPUT.md) used a different sample and format. The two numbers are not a like-for-like compression improvement.

Sentinel built the eight-block control in 2.052236 seconds, including reading inputs, original-proof verification, query proving and verification, deterministic transitions, serialization and file sync. A fresh verifier took 1.839308 seconds. All eight serialized controls matched local SHA-256 digests and chain metadata commitments. Each replay also verified signed state roots and manifests at every height. Peak child RSS across this run was 650,493,952 bytes. The 1,024-payment control SHA-256 was `d8874247faa052224de5868df6775b4ee6014ca5365531b65e9b30f31e2ff89d`. The host binary SHA-256 was `8e23256a684b9c1ccc832d6a5f0995bbf5c174222a027097bff91d73146027a6`.

A separate loop rebuilt the **same** 1,024-payment control 22 times in 45.921 seconds. Each fresh builder process wrote a new file and the harness rehashed it and compared its digest. This averaged **490.59 payment equivalents/s** including process startup, checksum and cleanup. In-process build times had a median of 1.951 seconds and nearest-rank p95 of 2.279 seconds. The 250/s batch interval is 4.096 seconds. This stage met that interval for repeated synthetic work. It excludes creating new wallet proofs, new blocks, network traffic and consensus. No sustained network TPS result follows. Replay was measured separately.

Local and Sentinel two-wallet runs rejected all eight malformed controls. An additional local 1,024-wallet test rejected reordered subproofs, a repeated valid subproof in another slot, a missing last subproof and an oversized length. The local release suites passed eight tests with the proving feature and seven with default features, with two and one opt-in tests skipped respectively. Independent fixture runs at 1, 2, 3 and 16 payments and three throughput calculator tests passed. The one-wallet case exercises the existing single-payment behavior only.

## Reproduction

Build inside `tools/independent-archive`. Generate synthetic wallets only. Protect intermediate inputs as usual. The first command below creates a fresh local fixture. The timing starts with individually proved, signed, finalized inputs already available.

```sh
set -eu
umask 077
out=$(mktemp -d)
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
cargo build --locked --release --features prove --bins
cargo test --locked --release --features prove --lib
bin="$CARGO_TARGET_DIR/release"
for n in 2 16 32 64 128 256 512 1024
do
    src="$out/source-$n"
    FORT_PAYMENTS="$n" FORT_SYNTHETIC_EXPORT="$src" cargo test --release --locked \
        --features prove --lib tests::independent -- --exact --nocapture
    "$bin/fort-archive-lab" direct-source "$src/pins.json" "$src" "$out/$n.v6" > "$out/$n.log"
    pin=$(awk '/Funded genesis pin/{print $7}' "$out/$n.log")
    height=$(awk '/Funded genesis pin/{print $9}' "$out/$n.log")
    "$bin/fort-direct" build "$out/$n.v6" "$pin" "$height" "$out/$n.control"
    "$bin/fort-direct" replay "$out/$n.control" "$pin" "$height"
done
```

The test producer is trusted only for its own synthetic pins. A real reader needs independently authenticated pins. For the repeated timing run use the same 1,024-payment source with a fresh destination each time and compare the output digest against the first control. Discard each temporary copy after verification. For a query-only measurement run the existing `tree-split` exporter, then `fort-direct prove JOB_DIRECTORY COUNT NEW_FILE` and `fort-direct verify JOB_DIRECTORY COUNT FILE`. Both commands require all original jobs. They omit genesis and consensus checks.

Tests compare the circuit against freshly generated transactions and the original validator, corrupt the last query while holding the public digest fixed, change transcript inputs, substitute jobs, and check the strict reader boundary. Cold tests cover a wrong pin and height, absent proof, removal of original frames, changes to the original and query proofs, truncation and trailing bytes. Negative tests must reject without returning state. Repeat on new wallets with distinct inputs before interpreting performance changes.

## Release gates

Preserve the independent original verifier and existing replay path. A passing compact format must bind the original proof bytes and ordered public statements to an aggregate with no external opening table, original proof files or trusted builder. Require an independent review of transcript binding, proof composition and privacy, then cold replay with every dependent byte charged. The live target still requires a sustained multi-host run with independent wallet proving, admission, propagation, signed finality, archive publication and a draining proof queue. These experiments do not qualify a mixed chain or a live release.
