# Native wallet proof tree

**Offline experiment on chain 4099. Keep the draft blocked.** There is a working native merge of real STARK receipts and a reader that requires the exact expected root. No complete wallet leaf or full wallet aggregate passed cold replay in these runs. Neither 250 sustained payments/s nor the strict storage target has been established. Keep the original V6 history.

## What runs where

1. Each wallet independently proves its transaction with Winterfell. The offline host checks the original signed history, native proofs, commitments, receipts, encrypted deliveries and state transitions. It can stream one bounded job per payment to a separate worker. Jobs contain the public statement, original proof, count and zero-based slot. No secret key, note opening or trace is requested. These jobs are temporary prover inputs.
2. The [wallet image](guest/src/bin/wallet.rs) checks exactly one existing public Winterfell proof using the original AIR and proof policy. The journal commits to a domain tag, total count, slot, canonical public inputs and the original V2 witness digest. A different job needs another receipt. The image still runs in the general RISC Zero VM. **This leaves the costly Winterfell verification inside each leaf.** The later [shared proof experiment](SHARED.md) measures a direct circuit for this relation separately.
3. The [native tree](src/tree.rs) uses the [RISC Zero union circuit](https://docs.rs/risc0-zkvm/latest/risc0_zkvm/struct.ApiClient.html#method.union) directly, without another VM execution at internal nodes. Each child must match a successful unconditional claim for the independently authenticated wallet image and expected journal. Union sorts its child assumptions. The reader binds positions inside each expected leaf before sorting, so swapping two archive records cannot preserve the expected statement. At every fork the left subtree is the largest power of two strictly smaller than the range. No padding, empty branch or duplicated odd leaf is used.
4. The merger first checks all child receipts. It rechecks them as it loads each subtree and verifies the resulting nodes against the expected claims and pinned control root. The depth-first implementation uses logarithmic live receipt storage and a serial merger. The archive seal is the eight bytes `FORTUN01` followed by one bounded, canonical pruned succinct receipt. The external input is the wallet program image ID, never an archive-selected verifier.
5. The [cold reader](src/genesis.rs) rebuilds the expected claim from authenticated history with no job directory or original proofs. It checks the seal and repeats the genesis transition checks. Only the strict replay command can return state, with the same full accounting as [the previous experiment](MEASUREMENTS.md). Calibration runs the checks but never returns state. The two reader modes do not fall back to one another.

The scope is the existing restricted, single-range, native V6 payment model with authenticated bootstrap, three signers and at most 1,024 payments. It cannot validate an arbitrary mixed chain, determine the latest tip or reconstruct historical wallet proof bytes. Production needs independent evaluation of the wallet proof privacy properties, public metadata and graph linkage, the recursive proof system and security parameters, and differential verification of complete receipts. Keeping the original checks and excluding non-STARK wrappers does not certify post-quantum security.

## Sentinel benchmark on 22 December 2026

Sentinel ran the same two and 16 public wallet fixtures as the local control. The machine was an eight-core Apple M2 with 16 GiB of RAM. The bounded test used low priority, two configured Rust workers and 2^17-cycle segments. Native helpers could also run. A separate, earlier proof job was active throughout. Its verified prefix advanced from 72 to 75 of 938 segments. The following is a contended engineering measurement. No transaction was sent to a live chain.

| Measurement | Observed result |
| --- | ---: |
| Two independent leaf executions, excluding proving | 91,699,952 user cycles in 2.644 s |
| 16 independent leaf executions, excluding proving | 736,198,891 user cycles in 20.448 s |
| First wallet, one segment and verified lift | 97.674 s, 1 of 532 |
| Second wallet, one segment and verified lift | 100.532 s, 1 of 529 |
| Native union and verification of the two partial claims | 41.135 s |
| Raw union proof, partial claims only | 223,061 bytes |
| Separate decode and verification of that union | 14.010, 14.055 and 13.494 ms |
| Full wallet aggregate, charged bytes and sustained TPS | Unmeasured |

Both saved prefixes verified after a restart. The reader refused the genuine partial union as payment evidence. Verification failed after one byte was changed. Sentinel ran the direct leaf command. The separate public-job exporter and worker were added during that run and tested locally. They use the same pinned guest. No new remote process was left running.

At 250 payments/s the input interval is 4 ms per payment, 64 ms for 16 and 4.096 s for 1,024. The serial 16-wallet execution alone used 319.5 times its interval. A 1,024-leaf binary tree requires 1,023 internal merges. A single serial merger would have about 4.004 ms per merge even with free leaves. The measured calibration merge took 41,135 ms. That comparison identifies a second bottleneck. It does not predict a complete proof time or network rate. Merely adding parallel workers would leave the aggregate work per payment high.

The [1,024-payment preflight](THROUGHPUT.md) charges 4,546,404 bytes including funded genesis. The complete seal must occupy at most 573,595 bytes, leaving 573,587 after the eight-byte format tag. A prefix or an unrelated proof of the correct size earns zero credit. Original-proof replay still requires about 68.52 GB per million payments in the 2,560-payment control.

**Decision.** Stop treating this general VM leaf and binary union prover as a throughput candidate on the measured hardware. Keep it as a reference. The next design must address both direct verification of the existing Winterfell relation and the number or cost of internal merges. Require an independently reviewed proof system, two and 16 complete wallet proofs with cold differential replay, then a measured 1,024-payment artifact and a sustained multi-host trial at 250 payments/s with a draining proof queue. The release stays blocked until these are demonstrated.

## Local cross-checks

* The per-slot cycle counts and expected roots matched Sentinel for two and 16 payments. The local program constructed expected roots for 2, 16, 32, 64, 128, 256, 512 and 1,024 payments. These checks are independent of proof generation.
* At 2^18 the two wallets required 220 and 218 segments. The first step of each took 153.955 s and 164.392 s under contention. Merging those interrupted claims took 33.574 s including verification. A separate four-prefix test ran three real merges across two levels in 129.091 s, verified the resulting 223,061-byte raw proof in 23.556 ms and rejected an incorrect grouping. It included two control prefixes from the previous experiment.
* Changed, truncated and extended proofs, duplicate calibration inputs, absent leaves, a union substituted for a leaf and incomplete claims offered as a complete history all failed. Tests cover counts, order, wrong images, altered digests, unsupported sizes, odd tree shapes, corrupted jobs and byte accounting. A valid full wallet aggregate is still required for positive end-to-end testing.
* The one-pass exporter emitted 1,024 distinct public jobs totaling 62,889,327 temporary bytes. Every length and slot was checked. Both split pair jobs independently reopened the same previously verified checkpoints. The cold reader never opens job files.

## Reproduction

Build the host as in [README](README.md#reproduce-the-experiments). For the guest use the same pinned toolchain, target directory and flags in the guest subshell and select the dedicated binary explicitly.

```sh
cargo build --release --locked --bin wallet --config 'profile.release.opt-level=3' \
  --target riscv32im-risc0-zkvm-elf
```

From the host directory set `wallet` to the resulting `wallet` ELF. The measured guest ID was `18c444e075b1c0ce382c233798261a1d0b172e26d2e32277980ce3d9d3cd02d8`. Verify the source, toolchain and image ID independently. A value copied from the archive is insufficient. Use a new private test directory and the public synthetic fixtures generated by the existing independent-wallet test.

```sh
umask 077
test "$("$lab" image-id "$wallet")" = "$WALLET_ID"
src="$PWD/public-2"
pins="$src/pins.json"
"$lab" tree-root "$pins" "$src" "$WALLET_ID"
"$lab" tree-execute "$pins" "$src" "$WALLET_ID" "$wallet" "$FORT_R0VM"
"$lab" tree-split "$pins" "$src" "$PWD/jobs"
mkdir -m 700 leaves spool-0 spool-1
for i in 0 1
do
  "$lab" tree-worker "jobs/$i.job" "$WALLET_ID" "$wallet" "$FORT_R0VM" \
    "spool-$i" 1 "leaves/$i.leaf"
done
```

`tree-root` computes an expectation only. `tree-execute` checks every job without generating proofs. `tree-split` emits each public input once. The worker checks the single input again before executing the guest. For direct input from a full fixture the equivalent command is `tree-leaf PINS SOURCE WALLET_ID ELF R0VM SLOT WORK LIMIT DEST`. Each worker has one writer per spool. Use the same job, image and split on restart. A limit of zero prepares or checks the execution. A positive limit proves at most that many additional segments. An incomplete step produces no leaf. No background job is started by the lab.

Only after **all** complete receipts exist can the following commands succeed. Keep the two-payment run as a calibration. It is already too large for strict replay.

```sh
"$lab" tree-merge "$pins" "$src" "$WALLET_ID" "$FORT_R0VM" leaves candidate.lab
"$lab" tree-calibration candidate.lab "$FUNDED_GENESIS_PIN" "$WALLET_ID" "$HEIGHT"
"$lab" tree-replay candidate.lab "$FUNDED_GENESIS_PIN" "$WALLET_ID" "$HEIGHT"
```

For the circuit-only test use two distinct genuine interrupted execution prefixes. `union-cost R0VM PREFIX_A PREFIX_B OUTPUT` verifies both and runs the native circuit. `union-check PREFIX_A PREFIX_B OUTPUT` independently verifies the result against the expected pair. These diagnostics cannot produce wallet leaves. For a second recursion level place four distinct partial checkpoint files in a private directory as `0.prefix` through `3.prefix` and set `FORT_TEST_PREFIXES` to that directory. Run the optional test with a local `FORT_R0VM`.

```sh
cargo test --release --locked --features prove --lib tree::two_level_calibration \
  -- --exact --ignored --nocapture
```
