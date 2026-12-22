# Independent wallet measurements on chain 4099

**Keep R16 in draft.** The guest experiments below did not yield a complete receipt. The later [shared proof reader](SHARED.md) verified small synthetic archives but exceeded both budgets. No candidate-only replay has passed the size gate. The raw network format remains necessary. These experiments change neither consensus nor retention.

## What fits

Each synthetic sender starts with a separate funded note and pays a distinct receiver. The three nodes apply the original V6 blocks and sign each checkpoint. The preflight checks every original proof and independently recomputes the payment transitions from the public genesis bytes. It compares all four roots and the encrypted snapshot manifest at each height. It recovers both outputs locally. Each batch uses up to 128 transactions per block. A second machine rechecked the same public fixtures. All funded-genesis digests, preflight charges and receipt allowances matched exactly.

| Payments | Blocks | Before seal, bytes | GB per million before seal | Largest seal allowed, bytes | Complete verified size |
| ---: | ---: | ---: | ---: | ---: | --- |
| 32 | 1 | 169,739 | 5.3043 | 0 | Unverified |
| 128 | 1 | 572,259 | 4.4708 | 67,740 | Unverified |
| 512 | 4 | 2,276,130 | 4.4456 | 283,869 | Unverified |
| 1,024 | 8 | 4,546,404 | 4.4398 | 573,595 | Unverified |

The limit is strictly below 5,000 bytes per payment. The 32-payment sample already exceeds it by 9,739 bytes. Larger rows reserve the final byte for the strict inequality. For 1,024 payments the old projection would suggest 2,055,335 bytes of room. Including the complete bootstrap, intermediate certificates and all verification metadata reduces that to **573,595 bytes**. No row counts a missing receipt as zero.

The charged total includes the public funded genesis, every payment, encrypted recipient and change notes, tip deliveries, headers, witness digests, receipts, every signed checkpoint, range labels, reader arguments, a full frontier and an index branch. See the [encoding and reproduction instructions](README.md). These are decimal normalizations of specific samples before replication. No million-payment archive was constructed. Neither this mix nor the restricted payment interpreter covers a mixed production ledger.

## Where time goes

Measured on an eight-core Apple M2 with 16 GiB RAM. Native runs used three Rayon workers and low priority, with a serial sender loop and three separate in-memory nodes. Times are per-call microseconds. Proving measures `StarkShieldedEngine::prove`. Verification measures a separate native `verify_shielded_stark` call on the resulting proof. The original proof column counts only those individual Winterfell proof bytes. These operations exclude network propagation and finality latency.

| Payments | Wallet median / p95 µs | Native verifier median / p95 µs | Individual proof bytes | Preflight reconstruction µs |
| ---: | ---: | ---: | ---: | ---: |
| 32 | 60,761 / 66,579 | 1,208 / 1,374 | 1,955,849 | 19,388 |
| 128 | 61,095 / 65,715 | 1,212 / 1,354 | 7,809,491 | 54,266 |
| 512 | 61,040 / 66,074 | 1,211 / 1,359 | 31,267,698 | 232,262 |
| 1,024 | 61,469 / 66,134 | 1,219 / 1,366 | 62,482,799 | 534,976 |

The following times cover process startup, decoding, native proof prechecks and executing the optimized guest. Each execution matched the expected ordered journal. The wall times include contention with a separate proof job. A successful execution provides no receipt. Completed aggregate bytes, proving time and aggregate-verified TPS remain unknown at all four sizes.

| Payments | Guest user cycles | Command seconds | Full aggregate |
| ---: | ---: | ---: | --- |
| 32 | 998,315,630 | 26.177 | Pending |
| 128 | 3,933,127,077 | 95.331 | Pending |
| 512 | 15,677,355,176 | 330.655 | Pending |
| 1,024 | 31,320,464,104 | 796.949 | Pending |

On one fixed two-payment input on the development Mac, the unoptimized fort-zk build used 272,309,754 guest cycles. Bounding LLVM scalar evolution analysis allowed an optimized build to complete at 94,483,086 cycles. Profiling that build attributed approximately 39% of sampled cycles to FFT interpolation. Caching only exactly equal public periodic columns brought the same input to 80,544,212 cycles. The original and cached verifiers were also compared on 1,024 fresh payments locally. The measured guest ID was `3b8b0d7ef245a7acde3472efed141ec952257071208a315c16f8641e8377ff26`. Review and authenticate the build independently.

## What the two-wallet experiment proves so far

A separate two-payment execution required 80,102,109 user cycles across 938 segments at the 2^17 setting. The temporary execution file used 40,507,126 bytes. The 2^20 setting put the machine under swap pressure and did not finish its first segment during the 218-second trial. Keeping smaller segments allowed measurable progress.

An initial attempt to resume across two executions failed when the prover tried to join them. The new code records a single execution and hashes its ordered segments. Only the exact recorded execution is eligible to resume. The first segment was proven, verified and lifted in 50.975 seconds. A new process verified that saved prefix, proved the second segment and joined them in 73.420 seconds. The joined prefix serialized to 223,154 bytes. This is a temporary intermediate object. It cannot be substituted for a complete archive seal or used to quote a final archive size.

A second machine independently verified the saved four-segment prefix with no prover available. It rejected a changed prefix, a damaged execution segment, a wrong guest ID, and use of incomplete work as a finished bundle. The bounded longer run began on 22 December 2026 at 15:50 UTC with four Rust workers. Native helpers can run concurrently. A brief pause to confirm CPU usage left the original deadline unchanged. At the evidence cutoff it had verified 13 of 938 segments. The two-payment fixture costs 41,076 bytes even before a receipt. Completing it can establish cryptographic and replay functionality only. It can never pass the 10,000-byte cutoff.

## Control and next gates

A separate local three-database control executed 40 blocks of 32 payments each and checked 120 signed checkpoint votes. Fresh replay with every original proof took 4.694 seconds and reproduced the checkpoints. The control used 87,793,044 logical bytes, or 68.59 GB per million at that mix. Its contended serial pipeline ran at 10.439 payments per second. It used a different block width, machine and archive encoding from the compact samples. No network throughput claim follows.

Before release, independently verify a complete receipt and run both cold commands in a fresh process using only the bundle and authenticated arguments. Test the four larger sizes with actual completed receipts. Count fallback traffic and unsupported block types, demonstrate sustained finalized throughput, and repeat on an independently controlled system. Keep the privacy review, transaction-graph linkage tests, cryptographic parameter and composition review, and validator recovery and pruning evidence separate. Do not remove original proofs or silently fall back to a trusted checkpoint.
