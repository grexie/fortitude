# Independent shielded wallet archive lab

**Offline on chain 4099 only.** This separate Cargo workspace adds no guest or prover dependency to the node workspace. Keep original blocks, all original proofs and signer records. Never deploy this lab, publish wallet secrets, or use its output to authorize pruning.

## What a wallet can read

* `read_originals` accepts a separately pinned, packed V6 block store and a final certificate. It rechecks the signed range, the original proofs and all transaction, witness and receipt roots. A wallet can scan the returned encrypted notes locally. The test generates a separate sender and receiver per payment. The verifier and archive writer receive public blocks only. Private wallet openings stay within the fixture's wallet operations.
* `read_wallet_segment` verifies a candidate history segment from a separate store. Its index counts segments. Never mix the two store types. A failed read returns an error. Obtain originals through a verified source if recovery is needed. Do not report missing data as an empty balance.
* Both readers require a trusted starting height, time and block, a terminal block and manifest, a trusted three-member roster and a separate tip delivery pin. Derive the tip pin with `pin_tips` from authenticated, executed blocks. Pinning the ciphertext matters because verifying a tip commitment only checks its value. Obtain all pins through a trusted channel independent of the archive. Neither interface establishes chain choice or checks external state for double spends. Never ingest a self-supplied roster or image ID.

## Candidate format

A segment covers 1–128 non-empty contiguous V6 blocks and up to 512 successful plain shielded payments with two outputs each. Contracts, sponsors, disclosed amounts, failed transactions, other versions and unsupported shapes stay on the original path. The host limits proof input to 64 MiB, decompressed metadata to 8 MiB and the complete frame to 2,560,000 bytes. Source arrays, decoded blocks, metadata, verification workspace, wallet outputs, state and host runtime are separate from the retained history cache. This is an offline tool for already validated sources. Bound concurrency and isolate parsing before considering any service integration.

`FORTIW01` precedes a little-endian u32 count, a little-endian u32 compressed metadata size, canonical compressed metadata (headers, receipts, proposer notes, terminal certificate), and one 2,808-byte body plus 32-byte witness digest per payment. The remainder is exactly one fixed-integer bincode receipt. The size gate charges an extra 2,360 bytes for the frontier, 80 for an amortized index branch, 1,024 for range pins and 32 for the authorized image ID. The entire charge must be strictly below 5,000 bytes times the payment count. This gate is necessary but insufficient for the network budget.

The guest calls the original Winterfell verifier over each public statement and original proof. Its journal commits to the number and order of statements and their original witness digests. The host reconstructs these from the payments and the original signed witness roots. It checks the guest image, journal, receipt type and verification result. Only [RISC Zero succinct STARK receipts](https://dev.risczero.com/api/recursion) qualify. No developer mode, mock, Groth16 or certificate-only substitution is accepted. A compact receipt covers public proof verification only. It cannot reproduce original proof bytes, prove execution of the whole chain, or recover an unrecorded state change.

## Reproduce

Use the release Rust toolchain for the host. Build the Fortitude runtime dependencies as for the main workspace, including the sibling Solid Wasm source. Run from this directory. The test cases create synthetic keys in memory. Optional export writes only public data to a new directory.

```sh
cargo test --release --locked --lib -- --nocapture
FORT_PAYMENTS=512 FORT_SYNTHETIC_EXPORT="$PWD/public-fixture" \
  cargo test --release --locked --features prove --lib independent -- --nocapture
cargo run --release --locked --features prove --bin fort-archive-lab -- \
  measure public-fixture/pins.json public-fixture
FORT_ROUNDS=40 cargo test --release --locked --features prove --lib sustained_v6 -- --ignored --nocapture
```

The sustained test uses three separate SQLite stores and keys on a single machine. Each block includes 32 newly proved transactions. Both followers import packed bytes. All three sign matching checkpoints. The harness persists the certificate at all three stores and packs older blocks after the 16-block window. It also writes a separate complete replay fixture with encrypted genesis notes, roster, chain rules, packed blocks and every signed checkpoint. After dropping the original nodes and wallets it loads the authenticated store on a fresh database with zero history cache, applies original blocks, and compares the block, roots and manifest at each height. This charges logical object bytes including the head and index, excluding the verifier software, independent trust anchor, working state, replicas and filesystem overhead. It has no real network, slot delay or distributed resource competition.

For an execution check use the official RISC Zero Rust toolchain r0.1.97.0, the pinned v3.2.0 client and the matching local r0vm. Set RISC0_RUSTC and FORT_R0VM to absolute executable paths. Use an isolated target directory. The release profile disables optimization of the guest's fort-zk crate because optimized guest builds stalled on the test machine.

```sh
export FORT_GUEST_ELF="$PWD/guest/target/riscv32im-risc0-zkvm-elf/release/fort-archive-guest"
(
  cd guest
  export CARGO_TARGET_DIR="$PWD/target" RUSTC="$RISC0_RUSTC"
  export CARGO_TARGET_RISCV32IM_RISC0_ZKVM_ELF_RUSTFLAGS='-C passes=lower-atomic -C link-arg=-Ttext=0x00200800 -C link-arg=--fatal-warnings -C panic=abort --cfg getrandom_backend="custom"'
  cargo build --locked --release --target riscv32im-risc0-zkvm-elf
)
FORT_PAYMENTS=2 cargo test --release --locked --features prove --lib independent -- --nocapture
```

The local test derives its image ID from its own build. For a separate reader, independently authenticate the reviewed build first. The CLI supports `image-id GUEST`, `execute PINS SOURCE_DIR ID GUEST R0VM`, `prove PINS SOURCE_DIR ID GUEST R0VM NEW_FRAME` and `verify PINS FRAME ID`. Use the same reviewed ID for both proving and verification. The CLI refuses an existing output. Treat any partial output as invalid. Verification must succeed independently. Running the guest checks execution only. Generating a real receipt can require substantial time and resources. No full segment receipt, network-wide size or throughput claim follows from the preflight measurements.

An independent review must cover [Winterfell's stated privacy limitations](https://github.com/meta/winterfell), Fortitude's additional blinding, the exact RISC Zero guest and dependencies, the cross-proof transcript, wallet unlinkability, replay, recovery, downgrade handling and actual proving cost. The research code grants no production clearance.
