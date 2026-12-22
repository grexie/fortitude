# Packed history v1

A shielded payment carries a large proof. Encoding its bytes as decimal JSON numbers is expensive even after compression. This transport preserves the complete proof, reconstructs the original block and checks its witness root. Nodes still verify chain identity, parent links, signatures, transactions, execution and roots through the existing import paths. There is no consensus or fee change.

## Peer sync

Request `GET /sync/delta?from_height=1&limit=64&format=packed-v1` for a forward page, or use `to_height` for a page ending at a specific height. Omit the format or use `format=json` for JSON. Unknown and repeated format values return HTTP 400. A new follower accepts JSON from an old server that ignores the parameter. Unknown binary formats fail closed. The default 8 MiB pagination target is soft for the first block. The client hard limit remains 16 MiB. An indivisible larger packed block still requires archive recovery or a future chunk protocol.

The format is `FORTDL01`, followed by a length-prefixed UTF-8 JSON bundle whose shielded proof arrays are empty. All original proofs follow, each length-prefixed, in ascending block and witness order. Lengths are unsigned little-endian u32 bytes. Non-shielded witnesses stay in the metadata. Max 64 blocks, proof length bounded by the transaction envelope cap, no trailing fields. A receiver rejects duplicate inline proofs, inconsistent counts, truncation and witness-root mismatches. The content type is `application/vnd.fortitude.delta-v1`.

## Archive rollout

The default object format and all old keys stay unchanged. Before enabling, upgrade every reader and writer and test a mixed-format cold restore in isolation. Pick one future positive height H shared by all archive clients. Set `FORT_PACKED_ARCHIVE_FROM_HEIGHT=H` only during that coordinated rollout. Persist H across restarts and recovery. Below H use the original gzip objects. At and above H use `<prefix>/packed-v1/<chain>/<height padded to 12 digits>-<full lowercase block hash>.fort`. The object content type is `application/vnd.fortitude.archive-v1`. No outer Content-Encoding applies. A reader with the wrong boundary can miss required history.

The archive framing is `FORTAR01`, one length-prefixed gzip member containing a single block's metadata, then the same raw length-prefixed proofs. Maximum 64 MiB per object and 32 MiB decoded metadata. Old objects, the retry backlog, restore cache, default SQLite records and external JSON APIs retain their prior formats. Before rolling back to a legacy-only reader, reconstruct and verify all affected legacy objects from the packed blocks and prove cold recovery. Never delete the source archive for a format change.

## Reproduction

Run the workspace tests with the standard example Wasm fixtures. For the 100-transfer case run `FORT_PACKED_STRESS=1 cargo test --release --locked -p fort-acceptance-tests --lib r13_packed_history -- --nocapture`. Run `cargo test --release --locked -p fort-acceptance-tests --test mixed_archive` to exercise PUT and GET on a local mock endpoint and recover across a layout boundary.

One isolated V6 block of 100 new payments measured 22,908,559 bytes as a JSON sync page, 7,223,264 packed, 10,500,429 as a gzip archive and 6,587,812 as a packed object. Two recipients of the block independently applied the restored data and reached the producer's roots. Randomized proofs vary between runs. The archive extrapolates to about 65.9 GB per million transfers per copy under this workload. Sustained 100 transfers per second would still add about 569 GB per day. This measures encoding, not sustained network throughput. It does not solve long-term proof volume, state growth or validator replication costs.

## Local RPC history

Use only on a dedicated SQLite RPC reader without a faucet or signing seed. The default remains the original SQLite layout. Select at most one mode.

* `FORT_PACKED_SQLITE=1` keeps each packed frame locally as a SQLite BLOB followed by its 32-byte SHA-256 digest. No new mounts or external trust are required.
* `FORT_HISTORY_SHARD_DIRS` supplies ten ordered absolute, pre-existing paths separated by the OS path separator. Use independently backed, trusted POSIX mounts that support atomic hard links and durable file and directory sync. Validate actual placement and recovery independently. Reusing ten directories on one disk is only a test. Operators must monitor, back up, scrub and repair these mounts. This mode requires separate operational qualification.

One worker converts one finalized height at a time, preserving the newest 16 blocks, while the complete history watermark permits it. The worker reuses the canonical typed JSON serialization. It reads back the packed result, compares the complete original bytes, renews the fence and conditionally switches the exact observed row and cursor in one transaction. Failed conversions retain the original. If finality stalls, IO fails or ingest outruns conversion, the hot backlog grows. Watch free pages and disk headroom. SQLite reuses released pages. Its high-water file size may remain unchanged.

The shared mode splits the packed frame into six equal zero-padded fragments and generates four parity fragments using the FIP-108 Cauchy implementation. Each shard is named by its SHA-256 in the corresponding mount. Writers publish atomically and verify all ten before switching. Duplicate readers reuse files. SQLite records the original length, packet digest and ten shard hashes. Reads require six intact fragments, verify the packet digest, witness root, height and chain, then return the original full block. This is an operator-local replica format. It never authorizes FIP-111 pruning. No automated deletion of files, orphans or source archives occurs.

### Rollback and verification

Stop the reader. Keep the same codec, database, chain, mounts and role. Set `FORT_REHYDRATE_HISTORY=1` on that invocation. It reconstructs original rows in descending order, checkpoints each replacement and exits before serving. Confirm a clean reopen without either history variable before downgrading. For an ephemeral reader, replace its task with an empty disposable database and verify hydration against the pinned quorum. Keep every signer database, faucet journal and original object untouched.

The stress test above also checks three independent SQLite databases, deduplication, insufficient shards, damage, cold reopen, byte equivalence and rollback. For an offline 4080 export containing `block-1.json` through `block-38.json`, run `FORT_4080_EXPORT=/path/to/export cargo test --locked --release -p fort-acceptance-tests --test packed_4080 -- --nocapture`. This checks historical bytes and pins. It does not submit transactions or certify live performance.
