# Independent wallet archive experiment

**Offline on chain 4099 only. Keep the original blocks and proofs.** This is a separate Cargo workspace with no import into the validator. Neither a compact projection nor a partial proof can authorize a state transition, pruning or deployment. See [measurements and release gates](MEASUREMENTS.md).

The [native wallet experiment](NATIVE.md) proves the payment directly and recursively verifies the independent proofs. This future-format fixture uses a different signed statement rule. It cannot replace an existing V6 proof. Release remains blocked.

The [shared proof experiment](SHARED.md) pairs independent Merkle checks and binds the whole test history to a single proof. It handles up to 16 wallets. The storage and throughput targets remain open.

The [larger independent-wallet experiment](BATCH.md) compiles wallet circuits separately, produces one shared proof per group and verifies every group from funded genesis. The largest group has eight wallets. This optional format remains over budget. Keep every original.

The [two-wallet authentication circuit](AUTH.md) measures one shared proof and cold replay without the originals for a single synthetic block. It misses the storage target. Sustained throughput, graph privacy and the composed security level remain unqualified. Its optional build uses a temporary wide-index backend.

The earlier [direct query circuit and cold replay control](DIRECT.md) batches DEEP and FRI arithmetic and requires all original proofs.

See the [dedicated wallet image and native recursion experiment](NATIVE_RECURSION.md) for the newer tree, Sentinel timings and rejection tests. The following describes the earlier single-image protocol.

## What the reader checks

The lab accepts contiguous V6 blocks starting at height one. It supports successful, two-output, native shielded payments with no access lists, disclosures, contracts, sponsorship or upgrade votes. The limit is 128 blocks and 1,024 payments per experiment. The funded genesis contains one or more encrypted notes, a fixed three-validator roster, chain ID, genesis hash and V6 activation at height one. The user must independently authenticate the digest of those exact genesis bytes, the reviewed guest image ID and the requested height. A pin computed by an archive supplier cannot establish its own authority.

* A wallet produces its own Winterfell proof. Only public inputs and those proofs enter the prover. The host checks the originals with Fortitude's verifier before spending work on aggregation. No private keys, notes in plaintext, openings or witness traces pass between wallets and the aggregator.
* The guest calls the pinned Winterfell verifier for each proof. It delegates to the original AIR and reuses the interpolation of public periodic columns only when every column matches. It uses the same hash functions, proof options policy and proof size limit as Fortitude. Its ordered journal binds the statement count, public inputs and the original witness hashes.
* The reader reconstructs this journal from the compact payment data. It verifies a [RISC Zero succinct STARK receipt](https://dev.risczero.com/api/3.0/recursion) against the external image ID. A developer-mode result, Groth16 proof, certificate alone, missing proof or partial computation cannot pass this check.
* The cold reader starts with an empty state provider, installs only authenticated genesis notes and recomputes the supported V6 transition independently of the original scheduler. It checks anchors, nullifiers, duplicate commitments, fuel, fees, burns, tip settlement and receipts. Each height requires matching transaction, receipt, witness and state roots, header chain, proposer signature, distinct roster quorum, timestamp and snapshot manifest including encrypted notes. The range labels are untrusted. The authenticated genesis binds the roster and each signed manifest must match replay.
* Only `genesis::replay` returns reconstructed state. It enforces a strict total below 5,000 bytes per payment. `check-calibration` performs the same seal and transition checks on tiny, over-budget research fixtures and returns no state. Neither command accepts an original proof directory, a snapshot or a trusted intermediate state.

This is a restricted payment model. It cannot recreate the original proof bytes, import V6 network blocks from the compressed data, handle arbitrary chain 4080 history or authenticate the latest chain tip by itself. Native differential tests are necessary because the transition code is separate from the scheduler.

## Byte accounting

A `FORTIG01` bundle holds three little-endian u32 length-prefixed fields followed by the payment frame.

1. The funded genesis uses fixed-width chain fields, three 32-byte addresses and a count followed by 1,300 bytes per encrypted genesis note including its commitment.
2. The range labels use canonical JSON with a 1,024-byte cap.
3. All earlier finality certificates use deterministic compression of canonical JSON. The terminal certificate is already inside the frame.

The `FORTIW01` frame stores a u32 payment count and a u32 compressed metadata size, then canonical compressed headers, receipts, proposer notes and the terminal certificate. Each payment takes a 2,808-byte body and 32-byte witness digest. Exactly one fixed-integer bincode receipt completes the frame. The verifier rejects noncanonical bytes, excess lengths, truncated data and trailing bytes.

Charge the entire bundle plus 2,360 bytes for a frontier, 80 for an index branch, 32 each for the independent funded-genesis digest and image ID, and eight for the desired height. The limit is decimal and strict. Fees, initial notes, every checkpoint, delivery ciphertext and verification metadata all count. The bound excludes verifier software, scratch space, replicas, live state, backups, parity and filesystem overhead. Temporary execution data and a small reader cache have different purposes. Neither is a storage estimate for a validator.

The earlier segment-only commands `measure`, `prove`, `verify` and `read_wallet_segment` have different inputs. They require a trusted preceding checkpoint, terminal statement, authorized roster and tip-delivery pin. Their accounting omits funded genesis and intermediate certificates. They cannot qualify a genesis replay. `read_originals` remains available for a separately authenticated packed V6 store and verifies original proofs. Never mix the two store types. A missing or invalid record is an error, never an empty wallet balance.

## Reproduce the experiments

Run inside this directory with the normal Fortitude build dependencies, including the sibling Solid Wasm source. Set `CARGO_TARGET_DIR` to an absolute host build directory. Build the isolated guest with RISC Zero Rust r0.1.97.0, the locked dependencies and an absolute path to local r0vm 3.2.0. The LLVM flags bound compiler analysis during optimization of fort-zk. They leave the verification policy unchanged.

```sh
export CARGO_TARGET_DIR="$PWD/target"
cargo test --release --locked --lib
cargo test --release --locked --features prove --lib
cargo build --release --locked --features prove --bin fort-archive-lab
lab="$CARGO_TARGET_DIR/release/fort-archive-lab"
(
  cd guest
  export CARGO_TARGET_DIR="$PWD/target" RUSTC="$RISC0_RUSTC"
  export CARGO_TARGET_RISCV32IM_RISC0_ZKVM_ELF_RUSTFLAGS='-C llvm-args=--scalar-evolution-max-arith-depth=3 -C llvm-args=--scalar-evolution-max-cast-depth=2 -C llvm-args=--scalar-evolution-huge-expr-threshold=16 -C llvm-args=--scalar-evolution-max-scev-operations-implication-depth=1 -C passes=lower-atomic -C link-arg=-Ttext=0x00200800 -C link-arg=--fatal-warnings -C panic=abort --cfg getrandom_backend="custom"'
  cargo build --release --locked --bin fort-archive-guest --target riscv32im-risc0-zkvm-elf
)
guest="$PWD/guest/target/riscv32im-risc0-zkvm-elf/release/fort-archive-guest"
"$lab" image-id "$guest"
```

Leave `RISC0_DEV_MODE` unset. For a separate reader, authenticate the reviewed image independently. The following generates fresh wallets in memory. Export writes only synthetic public fixtures to a new directory. Keep the originals available. Use a separate directory per batch size.

```sh
for n in 2 32 128 512 1024
do
  src="$PWD/public-$n"
  FORT_PAYMENTS="$n" FORT_SYNTHETIC_EXPORT="$src" \
    cargo test --release --locked --features prove --lib tests::independent -- --exact --nocapture
  "$lab" budget "$src/pins.json" "$src"
  "$lab" execute "$src/pins.json" "$src" "$IMAGE_ID" "$guest" "$FORT_R0VM"
done
```

`budget` rechecks all original proofs and compares reconstructed state with the signed history. It reports the remaining receipt allowance and a disjoint byte breakdown. The sum includes all funded notes, certificates and external pins. `execute` measures the guest, with no proof generation. The tests exercise three independent in-memory node instances, decryption of both outputs per payment, differential verification, replay from public genesis and malformed data rejection. The 80 MiB public input limit, 8 MiB decompression limits and 2 MiB receipt limit apply separately.

## Prove and resume

Use `prove-genesis PINS SOURCE_DIR IMAGE_ID GUEST R0VM NEW_BUNDLE` for one-shot generation when a positive byte allowance exists. For long runs use a private, single-writer working directory. One call to `resume` proves at most the requested number of additional segments. Repeat it with the same arguments until the entire proof finishes. A zero limit verifies existing progress or prepares an execution. Check the message and the existence of the final output. A successful partial step does not create a bundle.

```sh
src="$PWD/public-2"
mkdir -m 700 "$PWD/work"
"$lab" resume "$src/pins.json" "$src" "$IMAGE_ID" "$guest" "$FORT_R0VM" "$PWD/work" 1 "$PWD/result.lab"
"$lab" resume "$src/pins.json" "$src" "$IMAGE_ID" "$guest" "$FORT_R0VM" "$PWD/work" 1 "$PWD/result.lab"
```

The prover records exactly one execution, checks its exit and journal, and stores ordered, hashed segments. Separate executions of the same input can have incompatible intermediate machine states. Reusing only the prefix and rerunning the guest failed the real join test. The corrected path verifies each segment, lifts it to a succinct receipt and joins it to the previous verified prefix. A checkpoint is bound to the execution manifest and is always reverified on restart. The final complete receipt must pass the ordinary pinned-image and ordered-journal checks. This sequential path favors bounded progress over speed. Do not supply an untrusted scratch directory or share it between writers.

Each prover segment defaults to 2^17 cycles including overhead. The offline client accepts `FORT_SEGMENT_PO2` from 17 through 20. Each split has its own work directory. Keep the default on constrained hardware. An execution at 2^20 does not establish sufficient memory to prove at that setting. The local execution file defaults to 4 GiB per job. Set `FORT_PROVER_SPOOL_GIB` to an integer from 1 through 32 to select a different private working-space cap. At most 524,288 segments are supported. Stop on exhausted space or failed verification. No temporary execution data or partial receipt belongs in a wallet archive.

For a complete receipt exported separately by the harness, `calibrate PINS SOURCE_DIR IMAGE_ID RECEIPT NEW_BUNDLE` verifies and combines the parts. A clean process with only the resulting bundle and the independent reader arguments can run the following checks.

```sh
"$lab" check-calibration result.lab "$FUNDED_GENESIS_PIN" "$IMAGE_ID" "$HEIGHT"
"$lab" replay result.lab "$FUNDED_GENESIS_PIN" "$IMAGE_ID" "$HEIGHT"
```

The first command allows measurement of a genuine small proof. The second also enforces the storage limit. The small two-payment fixture must fail the second check even if its proof is correct. Neither command grants production clearance.

## Throughput experiments

[Throughput results and test limits](THROUGHPUT.md) separate the local V6 control, the prover and the cost of replay. For the original-proof baseline run the following from this directory.

```sh
for workers in 1 8
do
  FORT_ROUNDS=40 FORT_BLOCK_WIDTH=32 FORT_WALLET_WORKERS=$workers \
    cargo test --release --locked --features prove --lib tests::sustained_v6 -- --ignored --exact --nocapture
done
for width in 10 52 86 100
do
  FORT_ROUNDS=10 FORT_BLOCK_WIDTH=$width FORT_WALLET_WORKERS=8 \
    cargo test --release --locked --features prove --lib tests::sustained_v6 -- --ignored --exact --nocapture
done
```

Repeat the width loop with `FORT_ISOLATE=1` to finish wallet work before timing each block. This disables overlap, keeps parallel wallet generation and records per-block timings for each stage of leader service and fresh-node replay. The total wall rate in this mode includes the sequential wallet and node stages. Use the isolated timing rows for attribution only.

Use 1 to 8 workers, 1 to 128 payments per block and 1 to 128 blocks, with at most 4,096 payments in total. One worker runs serially. With several workers, the harness overlaps the next block's wallet proofs with application of the previous block by the followers. It admits only finished transactions. The control uses three SQLite stores with signed checkpoints, then a fresh cold database with no payload cache. Development machines simulate separate wallets in one address space. These tests provide no process isolation, network delay, slot pacing or graph privacy evidence.

To reproduce the optimized guest build, append `--config 'profile.release.opt-level=3'` to the guest cargo build command above, use a fresh guest target directory and compute its own image ID. Keep the pinned reader input separate from the archive. To compare execution splits, run `resume` with a zero step limit and a separate private work directory. To measure prefix extension repeat with a one-step limit twice, then zero to recheck the saved prefix. A prefix can never count as a completed proof.

For the load comparison use the [public Base count series](https://api.growthepie.com/v1/metrics/chains/base/txcount.json). Keep the dated JSON and its digest with the result. A later download gives a different window. The calculator reads a local file, assumes the caller has checked the source and never grants release clearance.

```sh
python3 -B -m unittest test_throughput
python3 throughput.py base-count.json 37.384 130 150 214 250
```

Sustained network throughput, graph privacy and cryptographic assurance require separate evidence, including review of [Winterfell's privacy caveat](https://github.com/facebook/winterfell), Fortitude's blinding, public metadata, guest dependencies and recursive composition.
