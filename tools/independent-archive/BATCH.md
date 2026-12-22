# Larger independent-wallet groups

**Neither release threshold passed.** Keep PR #10 in draft. No EC2 run, pruning, consensus change or deployment.

The 16-payment reader on Sentinel verified two separate eight-wallet proofs and matched the original-proof state from funded genesis. Eight is the largest joint proof tested. Sixteen is the largest complete archive tested with this method. The 1,024-payment case tested framing only.

## Measurements

| Host | Payments | Blocks | Group sizes | Build and self-check | Cold replay | All receipts, B | Charged total, B | B/payment | Peak RSS, MiB |
| --- | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Local | 4 | 2 | 4 | 49.026 s | 35.323 s | 499,568 | 578,187 | 144,546.8 | 3,909 |
| Local | 5 | 3 | 4 + 1 | 66.575 s | 45.570 s | 938,236 | 1,049,037 | 209,807.4 | 3,209 |
| Local | 8 | 4 | 8 | 119.840 s | 52.260 s | 532,656 | 684,118 | 85,514.8 | 4,643 |
| Sentinel | 16 | 1 | 8 + 8 | 211.406 s | 109.992 s | 1,065,312 | 1,165,162 | 72,822.6 | 3,623 |

These are single runs with synthetic, independent wallets. Four Rayon workers were configured. Sentinel was a shared 16 GiB Apple M2 running at low priority with background work. Memory is the peak sampled child RSS. The sources differ in block count, so compare evidence sizes separately from total bytes. The five-payment case pays for two proofs, including a final one-payment proof. The benchmark compares every state commitment with a separate cold reader that verifies originals.

* **Storage failed.** The strict target is below 5,000 bytes per payment before replication. The 16-payment result is 72,822.6 bytes per payment. Its complete charge is 97,314 bytes of history, 24 bytes of framing, 2,512 bytes of reader metadata, 3,776 bytes of proof headers and 1,061,536 bytes of seals. Retaining the original source with the same external charge costs 1,076,814 bytes. The reference control including an extra query proof costs 1,111,975 bytes. The experiment is larger than both. No million-payment run took place.
* **The evidence alone exceeds the target.** Even ignoring all history, metadata and framing, the receipts cost 66,582.0 bytes per payment. For the existing 1,024-payment source, 4,546,404 bytes are already charged before any receipt. Subtract another 241,664 for headers and 528 for framing. The 128 seals combined would need to fit in 331,403 bytes, or 2,589 bytes on average. This is a strict budget calculation for that fixture.
* **Throughput failed preflight.** The build processed 0.0757 pre-proved payments/s and the separate replay processed 0.1455/s. A single serial builder would have to finish 16 payments in less than 64 ms to exceed 250/s. This measurement excludes original wallet proving, consensus, dissemination and live finality. Sustained network TPS has not been demonstrated. Require both strict thresholds on fresh finalized payments with no growing proof backlog before any four-node one-hour EC2 test. Keep independent privacy and post-quantum review as separate conditions for sign-off.

### Sentinel stage times

| Group | Gates | Private words | Assembly, s | Setup, s | Prove, s | Self-check, s | Seal, B |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | 20,930,834 | 8,122,140 | 21.803 | 25.334 | 24.409 | 29.107 | 530,768 |
| 1 | 20,898,780 | 8,108,969 | 21.608 | 22.808 | 28.715 | 30.252 | 530,768 |

Assembly includes checking the original proofs and validating the assembled witness. Timings are per group. Source loading, history checks, state replay, cleanup and file I/O also contribute to total wall time. Larger groups amortize seal bytes but each wallet still needs its own transcript, Merkle checks and algebra. This implementation cannot reach the targets simply by putting more groups in a file.

The two proof generation stages alone took 53.124 seconds, 830 times the entire 64 ms budget. Reusing setup alone cannot close the gap. At the 1,024-payment fixture density the measured eight-payment seal would need to shrink about 205-fold. Test any replacement on these same inputs before scaling further. A replacement must share verification evidence across groups, bind each full signed statement and authenticate the complete history without collecting wallet secrets or relying on a trusted builder.

### Comparison on identical local inputs

| Wallets | Private words before | Private words after | Seal before, B | Seal after, B |
| ---: | ---: | ---: | ---: | ---: |
| 4 | 4,340,150 | 4,048,733 | 529,600 | 498,624 |
| 8 | 8,723,873 | 8,140,842 | 562,640 | 530,768 |

The first version assembled the same groups with the original projection and compiler settings. The final version uses delayed field reduction and constant propagation. State commitments agreed for both implementations. Local memory pressure varied, so only counts and bytes are compared.

### Evidence

Binary SHA-256 was `58d5117e235e76c3713f3867941ef70fb3796f262f270264f7195e32b483dd61`. The Sentinel archive SHA-256 was `a89bcfd8bd382f98dd775a66c5320cda078538c78d869b92f296edb7ee51ca5d`. All 47 malformed or mismatched inputs were rejected. The updated reader also reproduced its earlier two-payment state and byte count. Group tests cover wrong genesis, wrong height, wrong reader, missing and extra data, bad widths and malformed frame lengths. Multi-group cases also check reordered, repeated and missing groups. The partial-group case changes the final byte of the last proof.

| Wallets | Source SHA-256 | Reconstructed state | Rejections |
| ---: | --- | --- | ---: |
| 4 | `d54a394e26dd17b4aaa2ec315c6d389736851521333c0cea43418cba37a4eedb` | `e11e4da399ffbaf5c878bc7e0614f0f08a7a78455e12125311ab9cabd541712c` | 10 |
| 5 | `23ef204ed7a5ed7a0f29e01d7aae83610e67bae525aae5838504b7b8e8e16558` | `8d0d90302ffde71f3bb1f8a519ebe1126036efaaf99f01ad3ef35a9510e26155` | 14 |
| 8 | `5564954c716496e8d28aa7e76f286ae04618b06d6fb28dd957215bcc9ffd1913` | `58216603aed5ab06336b3a9299d2997acee6978f86f26464f025ce723b1d2e7e` | 10 |
| 16 | `d6707f3097d3fe78dae480e52f20eb425d9b579e233b7f352895c482570338f0` | `923f21ac86a80340668a618b58add406d387cdcea5ed09bac01d330f686a0d5c` | 13 |

## Scope and checks

This is an optional, offline reader for finalized native V6 payments on chain 4099. Its only output is a measurement and a state commitment. It returns no state for import. Preserve every original on 4080. A supported frame size, successful constraint test or repeated workload cannot establish throughput. Independent security, post-quantum composition and graph privacy review remain open.

The producer takes previously finalized, individually proved payments. It uses the public statements, the original proofs and the witness digests covered by the signed history. It does not receive opening randomness, spending keys, plaintext notes or wallet traces. Both sides keep the [original circuit checks and pinned ZK backend](AUTH.md), including the temporary wide-index overlay. The changes apply to the new format only.

1. Compile each wallet independently, with constant propagation enabled. Compile at most two wallets at a time. Each gets disjoint constant, public and private index ranges. Preserve both word shifts and all zero, AND, integer multiplication and binary multiplication constraints. Reject scratch references and out-of-range operands. Validate the combined constraint system and check the combined witness before proving.
2. For the DEEP projection, accumulate each component in three 64-bit words. Each product contributes less than 2^128. With at most 256 products the top limb fits in eight bits. Reduce once using the Goldilocks identities for 2^64 and 2^128. The native comparison test includes maximal inputs, propagated carries and altered outputs. All openings and canonical limb checks remain in the circuit.
3. Generate one shared zero-knowledge seal per group. Bind the proof transcript to the genesis pin, requested height, digest of the entire history, payment count, group width, group index and ordered public inputs, signed witness digests and headers. Only public inputs determine the verifier layout. The reader derives coverage and rejects absent or extra frames before constructing circuits. It also verifies the last partial group. Reordering, duplicating or mixing receipts between histories changes the expected proof statement.
4. Rebuild the V6 ledger from the authenticated funded genesis. Check all block certificates, transaction and receipt roots, fees, nullifiers, encrypted notes, commitments, manifests and final state. Return the measurement only after every receipt verifies. The benchmark starts a new reader process with the archive as the only file in its working directory. It compares the state with the original-proof control and checks that no original proof is copied into the archive.

## Format and limits

The byte sequence is `FTAUTH02`, a little-endian u32 width, one length-prefixed history, then one length-prefixed receipt per group. Each length is a little-endian u32. Width is 4 or 8. There are at most 1,024 payments. Group sizes and their order come from the decoded history. The last group uses its exact remaining count. Each receipt contains a 236-byte header per payment and one shared seal. The archive charge adds 2,512 bytes for the external pins, height, archive frontier and index. Proof construction streams completed groups to a new file. Discard interrupted outputs, which fail the completeness check. The CLI loads the bounded history file and holds only one group's proving or verification data at a time.

## Reproduction

Start with the pinned wide-index build in [AUTH.md](AUTH.md). Keep its shell variables and set the current directory to `tools/independent-archive`. Use a new directory for each test run. The seed wallets, proofs, genesis pin and resulting archive hashes vary per run. Use synthetic test keys only.

```sh
set -eu
umask 077
run=$(mktemp -d)
for n in 4 5 8 16
do
  src="$run/wallets-$n"
  FORT_PAYMENTS="$n" FORT_SYNTHETIC_EXPORT="$src" cargo test --release --locked \
    --config "$cfg" --features auth --lib tests::independent -- --exact --nocapture
  "$bin/fort-archive-lab" direct-source "$src/pins.json" "$src" "$run/$n.v6" >"$run/$n.log"
done
python3 - "$run" <<'PY'
import json, pathlib, re, sys
root = pathlib.Path(sys.argv[1])
pins = {}
for n in (4,5,8,16):
    text = (root / f"{n}.log").read_text()
    pin, height = re.search(r"Funded genesis pin ([0-9a-f]{64}) height (\d+)", text).groups()
    pins[n] = [pin, int(height)]
(root / "pins.json").write_text(json.dumps(pins))
PY
cd "$run"
python3 "$lab/auth/batchbench.py" "$bin/fort-direct" pins.json 4/4 5/4
```

Use a new working directory and the same absolute manifest path to test other cases such as `8/8` and `16/8`. Each invocation runs for at most 465 seconds with a sampled 5,900 MiB per-child RSS watchdog. A limit stop yields no acceptance result. An untrusted archive should not be served via a live RPC. This research tool may require several GiB of RAM and substantial CPU even for malformed proofs.
