# Two-wallet authentication and funded genesis replay

**Research only. The storage and throughput gates remain open.** No sign-off, EC2 load test, pruning, deployment or change to 4080.

A fresh reader reproduced the reference state from a V6 archive containing a single joint proof and zero original Winterfell proofs. The fixture has two independent payments, one block and a funded genesis. The benchmark exposes a state commitment only. It establishes neither coverage of mixed production blocks nor sustained capacity.

| Machine | Build and self-check | Cold replay | Receipt bytes | Total charged bytes | Peak sampled RSS |
| --- | ---: | ---: | ---: | ---: | ---: |
| Local | 30.890 s | 15.661 s | 498,568 | 539,660 | 2896 MiB |
| Sentinel | 25.412 s | 15.701 s | 498,568 | 539,660 | 2731 MiB |

Sentinel ran on a shared Apple M2 with 16 GiB and four configured Rayon workers at low priority. Background work continued. The circuit had 5,360,596 gates. Elapsed times from the start of the proof operation were 8.162 s through circuit generation, 8.458 s through constraint checking, 13.671 s through setup and 18.491 s through proof generation. The build column also includes source checks, receipt verification and file output. Peak memory is sampled across child processes. Proof generation uses randomness, so compare verified state commitments across runs.

## Acceptance

* The strict limit is **below 5,000 bytes per payment** before replication. Sentinel charged 38,564 bytes of history, 16 bytes of framing, 2,512 bytes for pins, frontier and index and 498,568 bytes of evidence. The receipt contains two 236-byte headers and a 498,096-byte seal. The total is **269,830 bytes per payment**. The previous full control for this same pair cost 178,184 bytes. This small fixture spends more than its budget on genesis and history alone. It cannot yield a measured million-payment rate.
* The existing 1,024-payment fixture charges 4,546,404 bytes before a receipt. With this format's 16 bytes of framing and 236 bytes per wallet, a single shared seal could use at most **331,915 bytes**. The two-payment seal already exceeds that allowance. This is a budget calculation. The joint circuit is capped at two and no 1,024-wallet proof ran.
* A 250 payment/s service must finish each pair in 8 ms per serial stage on average. The measured build took 25.412 s for two pre-proved payments, or 0.0787 payment equivalents/s, with separate cold replay at 0.1274/s. **Above 250 sustained payments/s is unproven.** Neither the old repeated builder result nor a separate raw V6 load test qualifies. Before the four-node one-hour EC2 run, require both strict thresholds on fresh, independent finalized payments with complete replay and no growing proof backlog. Keep independent privacy and post-quantum review as separate release conditions.

## Evidence

The fresh process matched the control on both hosts. Nineteen archive rejection tests ran on each. They include wrong pin and height, mixed formats, changed history, truncated and extended proofs, altered headers, reordered wallets and changed seal bytes. The single-wallet diagnostic rejected 21 private changes with a matching changed digest and nine public changes. Local checks exercised another four individual proofs. Sparse matrix tests cover a high bit that would be lost by narrowing to u64. Independent cryptographic review remains outstanding.

| Item | Digest |
| --- | --- |
| Funded genesis | `aa057110783772070d3e1d8057fad6fab15120227c0c11530c1b36e5e16d6e9c` |
| Source SHA-256 | `8d6456007a39cc5df870612514876293072e4e7459643d6f38ad25d904d271d0` |
| Binary SHA-256 | `466c1356e938f36dffe8760b2225bd128ad9aafb8300ac9b14fcad0118309adc` |
| Local file SHA-256 | `342be563ba200228f5aa20e38a4dd053a5ab9a81b4280b18f6966ef7bcc66c1e` |
| Sentinel file SHA-256 | `d16b329c45850a8e24bd72001bd77bab89e971679678a3f92eed0c3712cdafbc` |
| Reconstructed state | `f2b63f91c61a81385bf82a25b403e044b42226fc21f65b1383b58493641fdf42` |

## What the reader verifies

The experiment covers exactly two independent V6 native payments beginning at funded genesis on synthetic chain 4099. The producer starts with individually proved and finalized blocks. It checks the original proofs with the native verifier and passes only those proofs and public statements to the circuit. No spending keys, private note openings or wallet traces enter the aggregator.

The reader takes the funded genesis digest, required height and a single file. The file starts with `FTAUTH01`, a length-prefixed history without the original transaction proofs, and one length-prefixed receipt. All frame lengths are little-endian u32. The old control, the ordinary state importer and this measurement path have distinct formats. This path exports a commitment and accounting only.

The reader recomputes the public statements and signed witness digests from the history. It checks the funded genesis, signed blocks, certificates, receipts, anchors, nullifiers, encrypted outputs, tips, burns, state roots and manifests through the existing V6 transition logic. The receipt has one 236-byte header per payment plus one shared proof. Each header encodes the original proof length, a u64 nonce, six 32-byte roots and a 32-byte out-of-domain digest. The reader fixes the proof profile and recompiles the circuit from the public statements and headers. It accepts no serialized circuit, indices, coefficients, intermediate state or external opening table. The proof transcript binds the chain, version, count, positions, canonical statements, witness hashes and headers in order.

* The same private wires feed the domain-separated SHA3-256 V2 witness digest and the entire canonical proof parser. Prefixes, section lengths, context, unique query count, commitments, field encodings, partitions, nonce, padding and full consumption are constrained.
* Both parties derive the public specialization from [Winterfell 0.13.1](https://docs.rs/winter-verifier/0.13.1/src/winter_verifier/lib.rs.html). The circuit constrains BLAKE3 initialization, reseeding, field draws, rejected draws, grinding and query positions. The host sorts, deduplicates and folds the resulting public indices to select the static wiring. The header is untrusted until verification completes.
* Trace, constraint and three FRI multiproofs share the same opened values used in the arithmetic. The circuit hashes each leaf and ordered pair. It derives the lengths of the compressed sibling vectors from each frontier. The out-of-domain frame, shielded AIR transition and boundary composition, DEEP values, selected FRI lanes, all folds and the remainder polynomial are checked on wires. The mirrored AIR expression in `auth/src/ood.rs` needs review against `fort-zk/src/air.rs` on any AIR revision.
* The outer layer uses the [pinned Binius64 ZK implementation](https://github.com/binius-zk/binius64/tree/487127b4af96f5d0c0bf2c960fcd0c706ef13b11) with SHA-256 and log inverse rate 2. The backend's configured 96-bit parameter and the inner verifier's conjectured minimum are separate settings. They do not establish a composed post-quantum security level. The binding, zero knowledge, public metadata, graph privacy, implementation and resource limits need independent review. No production activation or authority to prune follows from successful replay.

## Build and reproduce

The two-wallet circuit needs 65-bit wiring indices. The pinned verifier caps the representation at 63 bits. The ordinary build checks the width before setup and returns an error if it cannot represent the circuit. The temporary overlay in `auth/wide.py` checks the two original source hashes and widens the packed sparse index and all packing casts to u128. It leaves field operations and protocol parameters alone. This is an experimental dependency change. Review the resulting diff. Do not install it globally. The isolated Cargo path override emits dependency-source warnings. A reviewed upstream backend release is needed before this approach could enter a production build.

Run with Python 3, Git, tar, ps and Rust 1.100 from `tools/independent-archive` with the same sibling dependencies as the parent laboratory. Use an empty output directory. A newly generated fixture has different roots and timings.

```sh
set -eu
umask 077
lab=$PWD
out=$(mktemp -d)
export RAYON_NUM_THREADS=4
export CARGO_TARGET_DIR="$out/build"
git clone https://github.com/binius-zk/binius64 "$out/upstream"
python3 auth/wide.py "$out/upstream" "$out/wide"
cfg="$out/wide/paths.toml"
cargo test --release --manifest-path "$out/wide/Cargo.toml" -p binius-math -p binius-verifier --lib -- multilinear::sparse:: protocols::shift::wiring::
cargo test --release --locked --config "$cfg" --manifest-path auth/Cargo.toml --lib
cargo build --release --locked --config "$cfg" --features auth --bin fort-direct
cargo build --release --locked --features prove --bin fort-archive-lab
src="$out/payments"
FORT_PAYMENTS=2 FORT_SYNTHETIC_EXPORT="$src" cargo test --release --locked --features prove --lib tests::independent -- --exact --nocapture
bin="$CARGO_TARGET_DIR/release"
"$bin/fort-archive-lab" direct-source "$src/pins.json" "$src" "$out/source.v6" > "$out/source.log"
pin=$(awk '/Funded genesis pin/{print $7}' "$out/source.log")
height=$(awk '/Funded genesis pin/{print $9}' "$out/source.log")
cd "$out"
python3 "$lab/auth/benchmark.py" "$bin/fort-direct" source.v6 "$pin" "$height"
```

The timing excludes creating wallets and individual proofs, consensus, network distribution and ongoing block production. The cold measurement starts a new process with just the bundle in its current directory, pin and height as arguments. It compares the resulting commitment to the control, checks exact accounting, tests for embedded original proofs and runs negative cases. A separate `fort-auth negative - JOB` diagnostic changes the circuit inputs directly, including matching changed SHA3 digests, without rerunning the producer precheck on the changed data.
