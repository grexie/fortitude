# Packed history v1

A shielded payment carries a large proof. Encoding its bytes as decimal JSON numbers is expensive even after compression. This transport preserves the complete proof, reconstructs the original block and checks its witness root. Nodes still verify chain identity, parent links, signatures, transactions, execution and roots through the existing import paths. There is no consensus or fee change.

## Peer sync

Request `GET /sync/delta?from_height=1&limit=64&format=packed-v1` for a forward page, or use `to_height` for a page ending at a specific height. Omit the format for JSON. A new follower accepts JSON from an old server that ignores the parameter. Unknown binary formats fail closed. The default 8 MiB pagination target is soft for the first block. The client hard limit remains 16 MiB. An indivisible larger packed block still requires archive recovery or a future chunk protocol.

The format is `FORTDL01`, followed by a length-prefixed UTF-8 JSON bundle whose shielded proof arrays are empty. All original proofs follow, each length-prefixed, in ascending block and witness order. Lengths are unsigned little-endian u32 bytes. Non-shielded witnesses stay in the metadata. Max 64 blocks, proof length bounded by the transaction envelope cap, no trailing fields. A receiver rejects duplicate inline proofs, inconsistent counts, truncation and witness-root mismatches. The content type is `application/vnd.fortitude.delta-v1`.

## Archive rollout

The default object format and all old keys stay unchanged. Before enabling, upgrade every reader and writer and test a mixed-format cold restore in isolation. Pick one future positive height H shared by all archive clients. Set `FORT_PACKED_ARCHIVE_FROM_HEIGHT=H` only during that coordinated rollout. Persist H across restarts and recovery. Below H use the original gzip objects. At and above H use `<prefix>/packed-v1/<chain>/<height padded to 12 digits>-<full lowercase block hash>.fort`. The object content type is `application/vnd.fortitude.archive-v1`. No outer Content-Encoding applies. A reader with the wrong boundary can miss required history.

The archive framing is `FORTAR01`, one length-prefixed gzip member containing a single block's metadata, then the same raw length-prefixed proofs. Maximum 64 MiB per object and 32 MiB decoded metadata. Old objects, the retry backlog, restore cache, SQLite records and external JSON APIs retain their prior formats. Before rolling back to a legacy-only reader, reconstruct and verify all affected legacy objects from the packed blocks and prove cold recovery. Never delete the source archive for a format change.

## Reproduction

Run the workspace tests with the standard example Wasm fixtures. For the 100-transfer case run `FORT_PACKED_STRESS=1 cargo test --release --locked -p fort-acceptance-tests --lib r13_packed_history -- --nocapture`. Run `cargo test --release --locked -p fort-acceptance-tests --test mixed_archive` to exercise PUT and GET on a local mock endpoint and recover across a layout boundary.

One isolated V6 block of 100 new payments measured 22,908,559 bytes as a JSON sync page, 7,223,264 packed, 10,500,429 as a gzip archive and 6,587,812 as a packed object. Two recipients of the block independently applied the restored data and reached the producer's roots. Randomized proofs vary between runs. The archive extrapolates to about 65.9 GB per million transfers per copy under this workload. Sustained 100 transfers per second would still add about 569 GB per day. This measures encoding, not sustained network throughput. It does not solve long-term proof volume, state growth or validator replication costs.
