# Fortitude throughput and archive costs

**Draft, 22 December 2026.** A local control processed 2,560 shielded payments in 68.479 seconds with every original proof retained. The later [single shared proof](SHARED.md) reconstructed 16 payments from funded genesis. Sustained network throughput with aggregation remains unknown. Retain the original history and keep release blocked.

## What matching Base would require

The [growthepie Base series](https://api.growthepie.com/v1/metrics/chains/base/txcount.json) includes [user and contract activity and excludes system transactions](https://www.growthepie.com/fundamentals/transaction-count). These observed counts define a workload. They do not measure peak capacity or imply equivalent workloads or security properties. One Base transaction becomes one independent shielded payment for this stress test.

| Scenario | Transactions/s | Time available per 1,024 payments | Payments per 400 ms, rounded up |
| --- | ---: | ---: | ---: |
| Two million a day | 23.15 | 44.237 s | 10 |
| Base, 30 complete days | 129.42 | 7.912 s | 52 |
| Base, 7 complete days | 139.60 | 7.335 s | 56 |
| Base, 95th percentile of hourly rates | 213.98 | 4.785 s | 86 |
| Base, busiest hour | 247.91 | 4.131 s | 100 |

These times are mean intervals between finished batches for the whole system. Parallel batches can have longer individual latencies. Every stage must drain at the offered rate. Count network propagation, admission, validation, signed finality, aggregation, verification, publication and catch-up separately. Report the time that original proofs remain outstanding.

The sample was updated at 16:15:03 UTC on 22 December 2026. The 30 days from 22 November through 21 December included 335,445,345 transactions. The last seven full days included 84,429,187. The hourly series covers the distinct 168 hours ending at 16:00 UTC on 22 December. Its nearest-rank p95 is the 160th sorted hour. Snapshot SHA-256 was `c7e640944220a75d29d021c29e8a31fa44ea3eb1da8fa4f945885920cbf85237`. [Reproduction](README.md#throughput-experiments) includes the download URL and the offline calculator.

At a constant 130 TPS, the 168-hour trace ends with 5,424,148 transactions queued. At 214 TPS the largest hourly closing backlog is 183,485 and the queue drains before the end. At 250 TPS no hour ends with a backlog. This idealized calculation starts empty, spreads arrivals evenly within each hour and ignores outages, retries and sub-hour bursts. A 250 TPS stress test is a useful next target. It offers little headroom above the busiest full hour.

## Wallets, nodes and cold replay

On an eight-core M2 with 16 GiB, a bounded wallet pool generated independent V6 proofs. The leader admits only finished envelopes. Proof generation for one future block can overlap follower work after the leader commits the current block. Followers apply the original block and all three nodes sign checkpoints. Cold replay uses a fresh database after shutting down the producing stores.

| Wallet workers | Payments | Blocks | TPS | Slowest rolling 320 payments/s | Block step p95 | Cold replay | Bytes/payment |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 1,280 | 40 | 12.255 | 11.580 | 2.850 s | 5.288 s | 68,574 |
| 8 | 1,280 | 40 | 34.068 | 27.636 | 1.316 s | 7.135 s | 68,546 |
| 8 | 2,560 | 80 | 37.384 | 30.798 | 1.149 s | 9.382 s | 68,519 |

The first two runs used the same workload shape with fresh randomized wallets. Concurrency and overlap together increased the measured rate 2.78 times. These single trials include wallet proof generation and exclude wallet setup, initial funding and subsequent cold replay. All nodes and wallets shared a process. No live traffic, slot pacing or aggregate generation is included. The 80-block run stored 175,408,518 logical bytes including genesis and 156,173,308 bytes of individual proofs. Removing originals without replacement would invalidate the replay test.

## Testing the arrival rate at block scale

The [producer template](../../deploy/ecs-fargate/root-node-task-def.json) specifies a 400 ms slot. This is a comparison interval. Live settings may differ. Each row below uses ten blocks on the same machine with eight workers. Service starts after the wallet envelopes become available and includes submission, production, local followers, votes and history. The full pipeline also includes waiting for the wallets. These are short unpaced tests. Overlapping work competes for the same CPU. The observed intervals do not measure network finality.

| Payments/block | Local TPS | Median service | Service >400 ms | Full steps >400 ms | Cold replay |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 10 | 39.350 | 226 ms | 0/10 | 1/10 | 468 ms |
| 52 | 50.304 | 982 ms | 10/10 | 10/10 | 1531 ms |
| 86 | 51.703 | 1581 ms | 10/10 | 10/10 | 2640 ms |
| 100 | 48.788 | 1774 ms | 10/10 | 10/10 | 2816 ms |

## One node at a time

A follow-up ran the same four block sizes with `FORT_ISOLATE=1`, eight workers and ten blocks each. Each stage finishes before the next starts. Wallet preparation finishes before admission and the leader produces and encodes the block before either follower applies it. The two followers run sequentially. The quorum and history phase includes the three stores. A fresh reader starts after these nodes close. It reads the authenticated original history, checks each quorum, decodes, applies, signs and records. The OS file cache may be warm. All values in the next table are mean milliseconds per block, computed from sums rather than differences of percentiles.

| Payments | Admission | Produce | Encode | Leader total | Followers combined | Quorum and history | Leader over 400 ms |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 10 | 17.2 | 19.8 | 1.2 | 38.1 | 41.1 | 87.1 | 0/10 |
| 52 | 90.1 | 101.2 | 5.3 | 196.7 | 219.8 | 122.8 | 0/10 |
| 86 | 153.0 | 159.8 | 8.4 | 321.2 | 327.3 | 141.3 | 1/10 |
| 100 | 172.5 | 191.5 | 9.6 | 373.6 | 396.2 | 150.2 | 1/10 |

| Payments | Read | Certificate | Decode | Verified apply | Sign and record | Single reader total | Reader over 400 ms |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 10 | 3.1 | 0.8 | 2.1 | 20.0 | 16.8 | 42.8 | 0/10 |
| 52 | 12.3 | 0.8 | 8.9 | 104.2 | 20.2 | 146.4 | 0/10 |
| 86 | 19.8 | 0.8 | 14.9 | 169.6 | 22.3 | 227.3 | 0/10 |
| 100 | 22.4 | 0.7 | 16.2 | 186.3 | 23.2 | 248.8 | 0/10 |

Use the measured single-stage service rates as **optimistic** constant rates against the same hourly Base profile. Both exclude wallet time, network transport and aggregate proving. The leader column also excludes follower and finality work. A zero final queue in this model provides no network capacity guarantee.

| Payments | Leader TPS | Final queue at leader rate | Reader TPS | Final queue at reader rate |
| ---: | ---: | ---: | ---: | ---: |
| 10 | 262.34 | 0 | 233.75 | 0 |
| 52 | 264.42 | 0 | 355.16 | 0 |
| 86 | 267.71 | 0 | 378.37 | 0 |
| 100 | 267.67 | 0 | 402.01 | 0 |

At 52 payments the isolated leader averaged 196.7 ms, of which admission and production took 191.3 ms. On the reader, verified application including state updates averaged 104.2 ms out of 146.4 ms. Raw archive reads averaged 12.3 ms. At 100 payments the leader averaged 373.6 ms and the slowest block took 501.7 ms before quorum. Timing three co-located nodes while wallets contend for CPU overstates the service cost of a single node. Conversely, treating the isolated mean as network TPS omits finality and leaves little room for propagation or jitter. Test separate hosts and measure queue growth on the complete path.

To repeat the queue calculation, divide the number of payments times 1,000,000 by the summed microseconds for each stage. Pass these ratios as exact fractions to `throughput.py`. For example, the 52-payment rows use `520000000/1966559` and `520000000/1464112`.

## Independent archive proof costs

The [original 1,024-payment experiment](MEASUREMENTS.md) took 796.949 seconds under contention to precheck and execute the public Winterfell verifier. That command alone consumed about 101 times the Base mean batch interval. It did no recursive proving. A separate 256-payment run here measured per-wallet proof generation at 62.954 ms median and 70.118 ms p99, with native verification at 1.295 ms median and 1.419 ms p99. These are different operations.

On the same public inputs the guest built with optimization level 3 reduced user cycles from 80,102,109 to 73,294,747 on two payments and from 998,315,630 to 902,275,233 on 32 payments. Both programs matched the expected journal. The experimental image ID was `1d5bfa802cf8aa292557aa43db8fc90eebc87e95fe9db234a9f488648998ff00`. The existing run retains its original image and work files.

| Segment limit | Original segments | Level 3 segments | Level 3 execution scratch bytes | First verified step | Second verified step with join |
| --- | ---: | ---: | ---: | ---: | ---: |
| 2^17 | 938 | 851 | 34,305,143 | 49.519 s | 69.871 s |
| 2^18 | 384 | 350 | 20,833,494 | 78.123 s | 102.031 s |
| 2^19 | 176 | 161 | 14,945,037 | Unmeasured | Unmeasured |
| 2^20 | 84 | 77 | 11,449,253 | Unmeasured | Unmeasured |

This two-payment sweep used a low-priority local worker with four configured Rust threads. Native helpers can use more threads. The steps include proving, integrity checks, lift, applicable join and persistence. The two smaller settings processed 121,350 and 380,164 user cycles respectively over the first two steps. That is 1,016 and 2,110 user cycles/s. This comparison is sensitive to startup, paging and segment position. Neither the ceiling times segment count nor the first two steps give an observed completion time. A fresh process reverified both prefixes and a previous four-step checkpoint with no executor available. Invalid exponents failed and no partial bundle was written.

## Where the archive bytes go

One encrypted funded note per distinct sender costs 1,300 bytes at genesis. Each recurring payment uses 2,536 bytes for the two encrypted outputs, 272 for public fields including commitments, and 32 for its witness digest. Earlier certificates compress together. Headers, receipts, tip data and the final certificate compress together. Assigning individual compressed sizes within a shared stream would be misleading. Other bytes include the 148-byte genesis header, range labels, 36 framing bytes and 2,512 bytes for the index and independent inputs. The lab checks that the components sum to the actual serialized length plus those external charges.

| Payments | Funded notes | Payments and digests | Block data and certificates | Other | Before seal | Maximum seal |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 2 | 2,600 | 5,680 | 29,376 | 3,420 | 41,076 | 0 |
| 16 | 20,800 | 45,440 | 30,158 | 3,428 | 99,826 | 0 |
| 32 | 41,600 | 90,880 | 33,836 | 3,423 | 169,739 | 0 |
| 64 | 83,200 | 181,760 | 35,544 | 3,442 | 303,946 | 16,053 |
| 128 | 166,400 | 363,520 | 38,913 | 3,426 | 572,259 | 67,740 |
| 256 | 332,800 | 727,040 | 77,589 | 3,422 | 1,140,851 | 139,148 |
| 512 | 665,600 | 1,454,080 | 153,023 | 3,427 | 2,276,130 | 283,869 |
| 1,024 | 1,331,200 | 2,908,160 | 303,617 | 3,427 | 4,546,404 | 573,595 |

All values are bytes. Zero allowance means the payment batch already fails. No row has a verified seal. The 1,024-payment fixture contains 150,562 bytes of earlier certificates and 153,055 of joint block metadata. Excluding only funded notes, the remaining pre-seal charges average 3,139.85 bytes per payment. The full gate still includes the funded notes and every certificate. The fixture funds each sender once for one payment. Repeated use could amortize this cost and must be measured with real dependent spends. Extrapolating new senders from genesis to an ongoing network would be unreliable.

## Engineering decision after independent design review

Keep the generic guest as a correctness reference. Segment tuning does not establish a viable path to the desired rate. Screen a dedicated recursive verifier over public wallet proofs. Require exact agreement with native verification, including the ordered statement, transcript, proof digest, allowed proof parameters and all finality and state checks. Any new wallet proof format requires a separately reviewed version, an explicit migration boundary and independent privacy and post-quantum review. Keep private inputs in wallets and original 4080 replay intact.

1. Start with two and 16 independent payments on a declared, uncontended machine. Time from available public inputs through a serialized, verified receipt. Restart in a clean process with only the candidate and authenticated pins. Compare the recovered state and certificates with the original run. Reject altered, missing, duplicate or reordered inputs. The tiny samples are correctness and cost tests only.
2. Use ten minutes per tiny batch as a proposed research cutoff. Report timeouts separately. A marginal cost above 21.6 ms per payment on one machine cannot sustain twice the initial daily rate with that machine at the measured slope. A nonpositive or unstable slope needs more measurements. This screen cannot establish long-run scaling. Retest at 32, 64, 128, 256, 512 and 1,024. Report aggregate bytes, latency, machine-seconds, memory and proof queue depth. No change to the 1,024-payment safety cap.
3. Require strictly below 5,000 bytes per payment at the claimed workload with complete authenticated replay and no hidden original-proof dependency. A diagnostic allowance for recurring costs cannot relax that requirement. Preserve originals throughout testing. Audit graph linkage, network metadata, delivery reliability and proof composition independently.
4. Measure at least 30 minutes of paced, multi-host, independent traffic at 23.15 TPS, then 46.3 TPS and the observed Base profile. Record arrival and verified completion rates, p50/p95/p99 finality, backlog, drain time, restarts and resource cost. Reject unbounded backlog, divergence or missed finality targets. Do not use the short local control as release evidence.
