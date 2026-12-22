# One proof for independent wallets

**Experimental. Neither release gate passed.** Sentinel reconstructed the funded genesis and one finalized synthetic V6 block on chain 4099. All 16 independent payments were covered by one proof. A separate process reproduced the state of the original-proof reader. This is a native-payment experiment. Preserve every original and keep chain 4080 unchanged.

## What changed

The previous [grouped experiment](BATCH.md) made a separate proof for each set of up to eight payments. This version combines the constraints of all wallets in the history before making any outer proof. For the same 16 payments, the charged archive fell **42.7%**, from **1,165,162** to **667,458 bytes**. The source with the original proofs and the same external charge costs 1,076,814 bytes. The original-proof control also includes a query proof and costs 1,111,975 bytes.

| Host | Payments | Blocks | Previous B | New B | Receipt B | Saved | New B/payment |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Local | 2 | 1 | 539,660 | 512,364 | 471,272 | 5.1% | 256,182.0 |
| Local | 5 | 3 | 1,049,037 | 641,573 | 530,780 | 38.8% | 128,314.6 |
| Local | 8 | 4 | 684,118 | 684,114 | 532,656 | 0.0% | 85,514.2 |
| Sentinel | 16 | 1 | 1,165,162 | 667,458 | 567,616 | 42.7% | 41,716.1 |

Each comparison uses identical signed input bytes. The two-payment control uses [FTAUTH01](AUTH.md). The other controls use FTAUTH02 with groups of 4+1, 8 and 8+8. The eight-payment control already had a single seal. Both versions used 530,768 B for that seal, with four fewer framing bytes in the new format. The five-payment case exercises an unpaired last wallet and crosses block boundaries. Different block densities affect total bytes.

| Payments | Gates | Private words | Build and check, s | Fresh replay, s | Peak RSS, MiB | Invalid inputs rejected |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 2 | 4,739,054 | 1,860,967 | 23.767 | 15.551 | 2,577 | 15 |
| 5 | 12,236,568 | 4,793,792 | 70.343 | 39.775 | 4,864 | 15 |
| 8 | 19,186,700 | 7,535,055 | 88.299 | 53.708 | 5,229 | 14 |
| 16 | 38,254,818 | 15,022,920 | 319.781 | 129.010 | 3,275 | 14 |

Four Rayon workers, one run per source, sampled child RSS. Sentinel was a shared Apple M2 with 16 GiB of RAM. Host load and local memory pressure varied. These single observations do not establish a repeatable speedup. Tests also rejected an altered funded note, a damaged original proof, a 32-wallet input beyond the circuit cap and two attempts to reuse a valid seal under the other reader's framing. Earlier two- and four-wallet archives still verified with their original state commitments and exact byte counts. Fourteen unit and integration tests passed. The unrelated three-database load test was skipped.

## Why the release stays blocked

* **Storage.** Sentinel counted 97,314 B of complete history, 16 B of framing, 2,512 B of external metadata, 3,776 B of proof headers and one 563,840 B seal. Even the receipt alone costs 35,476.0 B/payment. The full charge is 8.34 times the 80,000 B boundary. A million-payment measurement has not been made.
* **Time.** Assembly took 60.854 s, setup 114.826 s, proving 76.917 s and self-verification 61.956 s. The complete build also includes signed history processing and file operations. It achieved **0.0500 pre-proved payments/s**. Separate replay achieved 0.1240/s. At 250 payments/s the entire serial budget for 16 is 64 ms. The proving step alone consumed 1,202 times this budget. The previous two-proof build took 211.406 s. The single-proof run took 51.3% longer. End-to-end sustained TPS including wallets, propagation, storage and live finality is unmeasured.
* **Scaling.** Pairing reduced the combined 16-wallet gate count from 41,829,614 to 38,254,818 (8.5%). It still performs per-wallet transcript, digest and opening checks. For the [1,024-payment fixture](DIRECT.md), the budget after 4,546,404 B of history and metadata, 16 B of framing and 241,664 B of headers is at most **331,915 B for all seals**. The measured 16-wallet seal exceeds that allowance by 231,925 B. Even in a hypothetical design with zero header bytes, just 9,739 B would remain if the seal size stayed flat across 64 times as many payments. Neither assumption has been demonstrated. This is a byte calculation only. The implementation enforces a maximum of 16 wallets.
* **Qualification.** Require independent review of wallet isolation, graph privacy, signed input binding, circuit completeness, the wide-index dependency and the composed post-quantum security level. The unchanged experimental backend settings do not certify these properties. Require a verified aggregate-only replay under 5 decimal GB per million payments before replication and more than 250 sustained finalized payments/s without a growing proof queue before starting the four-node EC2 test.

### Reproduction hashes

Executable SHA-256 was `e05eccc2b17235a66c51e49d86397fc28d2d5f68133b824b62bf206ce7a9b2d5`. Each fresh generation creates different wallet keys and randomness. The table identifies this run.

| Payments | Archive SHA-256 | Reconstructed commitment |
| ---: | --- | --- |
| 2 | `917035ae889d546365abe4bc7ed6dd56114f6c65c05081dad8e827cd0198b47b` | `f2b63f91c61a81385bf82a25b403e044b42226fc21f65b1383b58493641fdf42` |
| 5 | `036c77bcbc38b9bf7f4c618f3aad682c0376121591b4e3a1d035b3ab1751c3a8` | `8d0d90302ffde71f3bb1f8a519ebe1126036efaaf99f01ad3ef35a9510e26155` |
| 8 | `eb24eb08bfd2b2b9fbc0dad504b8a688574567cdf6f456f2ef38879d9ba74219` | `58216603aed5ab06336b3a9299d2997acee6978f86f26464f025ce723b1d2e7e` |
| 16 | `14d8a7a4063abcdb008a496fd9ce5498495a566222ae30d0c8b906aea494d4b9` | `923f21ac86a80340668a618b58add406d387cdcea5ed09bac01d330f686a0d5c` |

## How evidence is shared

The builder receives finalized signed history and the independent Winterfell proofs. It never requests spending keys, plaintext notes, openings of note commitments or wallet traces. Both parties derive the ordered list of public statements and signed V2 witness digests from the history. The original checks in [AUTH.md](AUTH.md) still apply.

1. **Independent paths.** For each pair of payments the circuit collects all five Merkle multiproofs per wallet. It derives the query indices from each wallet's own transcript. At each depth it pairs ordered child hashes from corresponding trees. A 64-bit word holds one 32-bit word from each of the two BLAKE3 computations. The [pinned two-lane gadget](https://github.com/binius-zk/binius64/blob/487127b4af96f5d0c0bf2c960fcd0c706ef13b11/crates/circuits/src/blake3/compress.rs) evaluates both parents. For an unmatched parent or final wallet the circuit uses the original digest gadget. Every sibling queue must end empty and every computed root must equal its own commitment. Tests compare both lanes with native BLAKE3 and change each expected root independently.
2. **Shared proof.** Pairs are compilation units only. The producer combines the complete constraints into one system with separate wire ranges, checks the assembled witness, and invokes the ZK prover once. The reader derives the identical system from public data and verifies one proof for all payments. No reader accepts a proof of just part of the history. The earlier separate-seal format has its own verifier and transcript domain.
3. **History binding.** The outer message binds the new domain, a SHA3-256 context, count, ordered statements and signed proof digests, and the complete ordered list of proof headers. The context commits to the authenticated funding pin, requested height, payment count, single group width equal to that count, and hash of the serialized history. The reader checks every block, finality certificate, commitment, nullifier, receipt, fee and state transition before returning a measurement. This tool exports no importable state.
4. **Byte format.** `FTAUTH03` is followed by two fields. Each has a little-endian u32 byte length and exactly that many bytes. The first holds the funded history. The second contains a 236-byte header per payment in history order followed by one seal. The circuit shape comes from the history and headers. The receipt supplies no circuit, offsets, alternate proof list, query table or checkpoint. The verifier rejects trailing data and incomplete frames.

### What a history digest cannot replace

A V6 signed witness hash binds the original proof bytes. It does not supply the proof length, nonce, six commitment roots or out-of-domain digest. These determine the transcript and specialized query wiring. A standalone 32-byte history commitment would leave the reader unable to reconstruct that wiring. This implementation therefore charges each header, constrains its contents against the original proof in the circuit, and binds the header list to the outer proof.

A different design could move those headers to private wires in a uniform circuit. It would have to constrain transcript draws, rejection rules, deduplication, dynamic indexing and complete Merkle and FRI paths with the same signed byte binding. That is a separate experiment. A byte saving alone would leave the proving bottleneck unresolved. A future native wallet proof format would also need a separately reviewed activation boundary and preservation of old history.

## Reproduce

Use the isolated pinned build and synthetic source generation in [BATCH.md](BATCH.md). Include 2 in both source-generation loops to reproduce the two-payment control. The benchmark needs fresh directories. After generating `$run/pins.json` and the corresponding original sources, run the following with the absolute paths from those instructions.

```sh
set -eu
umask 077
for n in 2 5 8 16
do
  mkdir "$run/shared-$n"
  (cd "$run/shared-$n" && python3 "$lab/auth/batchbench.py" \
    "$bin/fort-direct" "$run/pins.json" "$n/shared")
done
```

The per-invocation wall limit is 465 seconds. The sampled per-child RSS limit is 5,900 MiB through eight payments and 7,900 MiB above eight. A stopped run is incomplete. The builder command is `fort-direct shared-build SOURCE PIN HEIGHT OUTPUT`. For cold replay supply only `fort-direct shared-replay BUNDLE PIN HEIGHT` in a clean directory with the single file, the independently trusted funding digest and the expected height. Compare against the original-proof reader. Only synthetic data belongs in these offline experiments.

For the five additional negative tests, generate the 32-wallet source in the same way. Use `auth-build` and `shared-build` on the identical two-payment input. Verify both archives first. Then run `python3 auth/substitution.py EXE OLD NEW SOURCE PIN HEIGHT SOURCE32 PIN32 HEIGHT32` from the laboratory directory. The two seal swaps preserve all signed data and the complete header list.

## Next experiment

Keep V6 history on its original rules. Retain this implementation as the control for independently validating that history. Moving the 236-byte headers into private wires would leave a margin of only 9,739 bytes for growth between 16 and 1,024 payments at the measured seal size. The measured seal grew 33,072 bytes between eight and sixteen wallets. The next seal length remains unknown.

For a future format, test an independently reviewed wallet proof and aggregation scheme that use the same proof system throughout. First demonstrate a native payment proof and a shared proof for 16 independent wallets without passing private inputs to the builder. Verify that neither an unavailable wallet nor a dropped proof can silently change the statement. Recheck commitment, fee, double-spend, finality and privacy behavior against V6. A protocol change needs a separate version and an activation boundary. The native experiment has not been implemented or authorized for the live chain.

Measure marginal aggregation time on a declared hardware budget. For P identical independent workers, a necessary idealized condition is less than P/250 seconds of worker time per payment. Even 16 perfectly utilized workers allow less than 64 ms per payment per worker. The observed proving stage alone took 4.81 seconds per payment. Test actual concurrent throughput, publication and backlog under sustained load before claiming capacity. Reject the design if cold state differs, if any hidden proof data is required, or if the full serialized archive reaches the strict limit at the qualification workload.
