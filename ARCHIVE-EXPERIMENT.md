# Offline archive experiments

The experiments here are independent. Neither changes a network service or enables pruning. No validator should enable the wallet experiment. Keep existing chain 4080 data and recovery pins intact.

## Bounded history reads

A shared immutable directory holds content-addressed data and binary index branches in 4,096 prefix buckets. Reimport any earlier flat-directory test export into a new mount from its verified source. Append consecutive verified frames through a single trusted publisher. The publisher carries equal-size peaks into a parent until a free slot is reached. For n leaves there are n minus popcount(n) branch objects of 80 bytes before filesystem allocation. One 2,360-byte encoded head represents the chain ID, genesis, height and 64 optional peaks. Each lookup reads at most 63 branches and one frame. A failed publication can leave unreferenced objects and must never advance the published head.

Distribute the verified head digest independently of the directory, with a monotonically advancing trusted chain checkpoint. A head digest commits to the storage representation. It does not establish transaction validity, signer quorum or chain choice. The reader verifies append-only storage ancestry at advance. Authenticate the new checkpoint on the correct chain before calling it. Only trust the publisher to write to the mount, which must support hard links and directory sync. Reader mounts should be read-only. Do not substitute a digest found next to an untrusted archive.

A reader uses least-recently-used eviction and keeps at most 16 immutable payloads and at most the selected byte budget, up to 256 MiB. Zero disables caching. Oversize records bypass the cache. An advance clears the window. Caller-owned results, concurrent requests, the small frontier, filesystem cache, runtime overhead, and live state are separate. Bound request concurrency before integration. No reader-side history database or per-height disk index is created. A missing or corrupt object fails a cold read. This requires independent replicas and a repair procedure before use in a service.

### Read the historical 4080 fixture

Use a previously validated export containing block-H.json for heights 1–38 and finality/H.json for 3, 10 and 20–38. Use a new absolute path on a test filesystem. These example commands operate on files only.

```sh
cargo build --locked --release -p fort-node --example bounded-history
reader=${CARGO_TARGET_DIR:-target}/release/examples/bounded-history
pin=$("$reader" import "$EXPORT" "$NEW_DIRECTORY")
"$reader" get "$NEW_DIRECTORY" "$pin" 262144 1 20 38
```

The importer checks proposer signatures, ancestry, transaction, receipt and witness roots, receipt positions, the pinned block and manifest hashes, state roots, and independent roster quorum for all 21 checkpoints. It publishes the head only after a complete cold readback. On failure use a fresh directory. The get command returns a JSON pair of block and certificate or null per height. It checks the supplied head pin and immutable link hashes, then verifies the selected record. This is a historical retrieval tool. It does not execute the state transitions or replace verified chain import. Valid signer subsets can differ across sources, producing distinct object pins for the same statements.

```sh
FORT_4080_EXPORT="$EXPORT" cargo test --locked --release -p fort-acceptance-tests --test archive_reader -- --nocapture
```

## Single-wallet size experiment

```sh
cargo test --release --locked -p fort-acceptance-tests --features archive-lab --test archive_budget -- --nocapture
```

A synthetic wallet on chain 4099 creates 128 homogeneous spends with separate notes and change, one anchor and fee, and no contract data. Private openings stay in the test wallet. The test constructs a normal reference block with individual proofs and checks verified application on a second node. A separate experiment produces a single ordered proof over the wallet inputs, builds a candidate header and three synthetic checkpoint signatures, serializes the record and reads it through three bounded readers. The decoder rechecks the ordered inputs, proof, signatures, receipt and transaction roots and recovery of both outputs. The candidate has its own witness commitment and is never imported as a V6 block. Its synthetic checkpoint reuses reference state information. This is not a new consensus or state-transition implementation.

A 64-payment pilot missed the target at 329,265 bytes. Full 128-payment trials produced about 521–523 kB per frame with two encrypted notes per payment. The budget test also charges a complete 2,360-byte head plus 80 index bytes per batch. This is logical history before replication. Filesystem allocation, live state, snapshots, independent indexes and backup overhead must be measured separately. The target is strictly less than 5,000 bytes per payment, using decimal units.

One wallet cannot aggregate unrelated customers' private openings. This experiment cannot shorten historical blocks, demonstrate privacy under batching, or establish network capacity. At two million payments a day, a full batch would arrive every 5.53 seconds if all payments could be grouped together. The observed single-wallet proof time exceeded this interval. A deployment would require an independently reviewed protocol, inclusion and recovery for ordinary independent senders, explicit wallet consent and privacy review, failure and fallback accounting, replay and bootstrap tests, and measured throughput under contention. Never collect private inputs centrally.

## Independent wallets

[The separate lab](tools/independent-archive/README.md) checks each sender's original proof and supports wallet recovery using full V6 blocks. A second path attempts to compress public verification work into a STARK. This path requires a real, independently verified receipt. The compact history alone cannot reconstruct a V6 block or authorize deleting its original proof.

See the [independent wallet measurements](tools/independent-archive/MEASUREMENTS.md) for the funded-genesis accounting, native proof timings and partial recursive proof results. Only a complete seal and a cold reconstruction within budget can satisfy the payment archive target.

## Review criteria

* Cryptography. Review the complete note construction, commitments, proof system, parameters and implementation independently. ML-DSA signatures and ML-KEM encapsulation are only parts of the protocol.
* Privacy. Review graph linkage, addresses, amounts, fee and sponsorship metadata, caller tags, calldata, timing and network observation. Distinguish private transfers from disclosed contract calls. A proof of correct execution alone gives no guarantee of transaction privacy.
* Storage. Require a byte count for a complete independently replayable history, including genesis, all block types and all required evidence. Include fallback traffic. Report live state, durable signer records, replicas, parity, backup, repair and filesystem costs separately.
* Throughput. Require a sustained independently observed finalized rate under realistic contention, including proof production, validation, storage and recovery. Two million daily payments require an average 23.15 payments per second before peak capacity or retries.
* Pruning. Require safe repair and recovery, root continuity and an operating envelope for non-archive validators. A 32 GiB sector is an admission unit in the proposed storage design. Neither it nor the bounded history window sets a validator disk minimum.
