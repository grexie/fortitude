# Native wallet and aggregate proof experiment

**Offline, synthetic chain 4099. No release authorization.** The old reader still needs the original V6 evidence. A signed 4080 block cannot be reinterpreted as native history. Keep the original proofs.

## What the experiment measures

An independent funded wallet sends to a new recipient and receives change. The fixture creates real ML-KEM encrypted notes and checks that both intended wallets can open them. The timed workload uses one active input, a private padding slot and two outputs per payment. A separate correctness test spends two active inputs.

Every payment gets its own proof. An untrusted builder checks the serialized proofs and recursively proves their verification. A new process starts with an externally authenticated funded-genesis digest, expected terminal height, the reader program and one archive. It has no wallet keys, plaintext notes, original proofs, previous state, proving transcript or network. It reconstructs public ledger state. Private balances still require the appropriate wallet keys.

The full fixture uses V6 economics and certificate types with a **different signed witness-root rule**. Each signed entry commits to a domain-separated canonical public statement. The final recursive proof binds the entire signed history. It is replaceable by another valid proof of exactly that history. No 4080 header, protocol schedule or client is changed. A future protocol must explicitly select these rules and specify how availability of a complete aggregate is enforced before pruning.

## Proof boundary

* [Wallet](src/genesis/native/wallet.rs) and [Rescue round](src/genesis/native/round.rs) implement the native-FORT transfer relation directly. They use the same Goldilocks note commitments, spend and stealth derivation, nullifiers, two private depth-20 paths, attached-value commitment and caller tag. One active slot is mandatory. The second may be inactive only at zero value. Both inputs use the wallet's key. Each 128-bit amount is range checked in four limbs, with both sides of conservation compared through the last carry. Calls, sponsorship, disclosure and external assets are excluded.
* All 49 public fields, including the public-input digest derived from the transaction body, enter the leaf. The cold reader recomputes them from the exact bodies. The ledger checks duplicate nullifiers, commitments, known anchors, receipts, fees, burn, encrypted output bytes, tip, proposer signatures, parent links, certified state roots and manifests. The circuit proves knowledge of note openings. It does not prove that every possible ciphertext can be decrypted by an intended recipient.
* [Composition](src/genesis/native/mod.rs) uses the same pinned qp-plonky2 1.6.0 PLONK/FRI implementation at every level. The leaf enables the library's zero-knowledge setting, randomized blinding rows and hidden FRI leaves. No blinding is removed to reach a size target. The internal Merkle hash and transcript use the library's Poseidon configuration. The ordered statement tree uses Poseidon2 with separate leaf, node and outer tags. The final Merkle commitments use full 32-byte Keccak. The Goldilocks quadratic extension, degree-seven Rescue equations and pinned child verifier data are checked in the recursive circuit. The witness generator computes a round, while both native and recursive constraints enforce all twelve output lanes.
* Each child exposes only a root and count. A fixed pair of child verifiers checks the expected counts and ordered roots. The last merge binds the chain, genesis pin, height, full serialized history and ordered root. Only exact powers of two through 1,024 are supported. No duplicate padding, arbitrary verifier keys, trusted checkpoints or consensus-only validity fallback are accepted. A one-wallet archive wraps one leaf.
* The synthetic benchmark runs the wallet calls serially in one program and passes only public rows and serialized proofs to aggregation. [The separate process test](test_native.py) terminates the wallet program, gives the builder only a public job and then gives a fresh reader only the resulting archive. This is a process boundary test on one machine. It does not measure a fleet of remote wallets.
* The optional lab lockfile contains the exact dependency versions required by the proof library, including older serde, rand, log, anyhow, ahash and once_cell versions. The node workspace uses its own unchanged lockfile.

| Setting | Wallet | Internal merge | Last merge |
|---|---:|---:|---:|
| FRI blowup | 16 | 8 | 32 |
| Queries | 27 | 36 | 21 |
| Grinding bits | 16 | 16 | 16 |
| Library security parameter | 120 | 120 | 120 |
| Wallet-private inputs | Yes | No | No |

The parameter is a library setting. It does not certify 120 bits of post-quantum security for this construction. Independent review is still required for the custom gate and both evaluations, blinding and proof shape, recursive composition, transcript and hash choices, concrete soundness, graph privacy, wallet side channels, availability, resource limits and upgrade rules. Do not use this lab with real secrets or funds.

## Exact byte accounting

The public builder job starts with `FTNIN001` and contains signed public history and one fixed 135,083-byte blinded leaf per payment. It is rejected as an archive. At 250 payments/s those leaves alone require 33.77 MB/s before gossip, signatures, retransmissions or transaction bodies. This is a separate bandwidth cost even when the archival target fits.

`FTNAT001` charges an 8-byte tag, two little-endian u32 lengths, full history and a single final proof. The history includes initial funding at 1,300 bytes per sender, two 1,268-byte encrypted outputs per payment, public payment fields, statement tags, headers, receipts, validator roster and every certificate. The charge also includes the 2,512-byte frontier, index and pin allowance used by the existing funded-genesis test. The reader derives its verification programs entirely from code.

`FTNAT002` adds an 8-byte tag, u32 length and a serialized public verifier descriptor to that same archive. Before decoding the descriptor the reader verifies its SHA3-256 digest against the compiled entry for the exact payment count. An additional 32 bytes are charged for that digest. All eleven pins can be rederived independently from the circuit source. This is a verification speed optimization only. No extra ledger evidence or trusted cache is required.

Storage is a decimal normalization of a finite batch before replication. One GB per million corresponds to 1,000 bytes/payment. Local SQLite state, backups, network ingress and retained originals for pre-upgrade blocks are additional costs. A 256-payment test is not a million-payment run or a demonstration of long-term state growth.

## Measured results

The largest Sentinel run charged **1,263,644 bytes for 256 payments**, or **4.936109 decimal GB per million** at the measured density. This is below 5,000 bytes/payment. The end-to-end serial harness produced **0.280 payments/s**. No sustained network throughput claim follows from this run.

Sentinel used an Apple M2 with 16 GiB RAM, four Rayon workers and low process priority. Every row used new independent synthetic wallets. Production and replay columns are measured child wall time. The harness samples memory and polls for completion. The instrumented stage times below exclude process startup and polling.

| Payments | History and pins (B) | Seal and frame (B) | Total (B) | B/payment | Produce (s) | Fresh replay (s) |
|---:|---:|---:|---:|---:|---:|---:|
| 2 | 41,106 | 122,699 | 163,805 | 81,902.50 | 7.272 | 1.626 |
| 16 | 99,890 | 122,699 | 222,589 | 13,911.81 | 60.189 | 5.503 |
| 256 | 1,140,945 | 122,699 | 1,263,644 | 4,936.11 | 915.386 | 10.540 |

| Payments | Wallet proofs (s) | Ingress (s) | Inner prove + check (s) | Last proof (s) | Reader setup (s) | Proof check (ms) | State transitions (ms) |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 2 | 2.149 | 0.011 | 0.000 | 2.808 | 1.582 | 2.470 | 2.305 |
| 16 | 16.337 | 0.071 | 35.300 | 2.478 | 5.402 | 4.543 | 10.152 |
| 256 | 273.608 | 1.250 | 624.892 | 3.630 | 10.325 | 5.813 | 105.890 |

The final 256-wallet FTNAT001 archive had SHA-256 `411173a2860c4e0923b5a1d5452014394e47a8b6ba0cf4beb533809ecac4b72d`. The builder and cold reader agreed on `3b3b9d1de38f37828bed040f274778f8149f9975956803854acb7e75bc043271` at height 2. Every block's certificate, roots and snapshot manifest were checked. This sample contains 256 funded notes and 512 payment outputs, in addition to proposer tips.

### Why the margin matters

This is a dense two-block sample with 128 payments per block. Only 16,355 more bytes would fit under the strict limit for FTNAT001, or 14,402 for the fast reader. Block cadence, utilization, the funding mix and the number of certificates all matter. Sparser blocks could erase the margin. A new network test must include underfilled blocks and multiple batches before treating this as a general storage bound.

### What limits throughput

The builder took 640.254 s including verifier construction and self-check, after the wallets produced their proofs. To exceed 250 payments/s a pipeline must finish an equivalent batch more frequently than once every 1.024 s without accumulating work. Even with wallet proving fully distributed, inner proving alone consumed 2,441.0 ms per payment on this host. The measurements do not establish a viable hardware fleet or finality latency.

The difference in inner proving and self-check time between 16 and 256, divided by 240, was **2,456.6 ms per added payment**. This excludes setup and the final proof.

### Separate local checks

* The second Mac read the downloaded archive with a fresh process. The optional descriptor variant matched state with **1,265,597 charged bytes** and 0.204 s wall time. The base archive and the descriptor version passed. Ten altered variants failed. This reader was added locally after launching the Sentinel build. The Sentinel figures measure FTNAT001 with circuit reconstruction.
* The separate wallet, builder and reader programs reproduced one two-payment history. They rejected seven malformed or misrouted jobs, including reordered, duplicated and truncated inputs. Blinded proofs varied across repeats while lengths stayed identical for one and two active spends. The suite also checked carry overflow, inflation, paths, keys, statement fields and all shape pins.
* On the same 16 proofs, binary inner proving and checking took 40.068 s, compared with 33.824 s for four-way proving. Both produced the same ordered root and count. The comparison excludes the outer seal, uses one run per configuration on a shared machine, and includes a concurrent compatibility build during part of the trial. Four-way verification remains a test-only experiment.
* The native circuit and binary aggregation code were exercised on Sentinel. The later process separation, descriptor reader and four-way experiment were tested locally. No live testnet, user keys or external payment data were used.

## Reproduction

Use the lab workspace and the sibling dependencies described in the [README](README.md). Run only with synthetic data, using a fresh working directory for the harness. The explicit benchmark takes time.

```sh
export RAYON_NUM_THREADS=4
cargo test --release --locked --features native --lib -- --test-threads=1
cargo test --release --locked --features native --lib fan_in -- --ignored --nocapture
cargo build --release --locked --features native --bin fort-native
exe="${CARGO_TARGET_DIR:-target}/release/fort-native"
"$exe" descriptors
python3 test_native.py "$exe"
nice -n 12 python3 -u nativebench.py "$exe" 2 16 256 > run.log
python3 nativecheck.py "$exe" result/best.ftnat run.log
```

The harness limits each child to 4,800 MiB sampled RSS, four Rayon workers and a shared 1,570-second deadline. It runs negative controls on its first case. The separate check can run elsewhere with the same synthetic log and one archive. It reads the expected state from the log solely to compare against the reader's output. In production a genesis pin must come from outside the archive and benchmark log.
