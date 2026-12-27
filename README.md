# Fortitude (`FORT`)

> **Work in Progress** — Pre-mainnet open-source implementation. Not yet audited.

**Fortitude (`FORT`)** is a quantum-resistant, privacy-preserving, deterministic integer-only smart contract network built on **[Solid](https://solid.grexie.com)** (`solid-core` Chain Mode).

- **Website:** https://fortitude.grexie.com (source: https://github.com/grexie/fortitude-website)
- **Technical Brief:** [FORTITUDE.md](./FORTITUDE.md)
- **License:** Dual-licensed under MIT OR Apache-2.0

---

## Key Properties

1. **Bit-for-Bit Determinism (Integer Only):** `solid-core` Chain Mode enforces a `wasmparser` validation gate rejecting all `f32.*` / `f64.*` instructions, float types, SIMD/relaxed-SIMD, threads, and unbounded linear memory at deploy time.
2. **NIST Post-Quantum Native (`solid:crypto-pq` & `fort-zk`):** Pure-Rust FIPS 204 **ML-DSA-65 / ML-DSA-87**, FIPS 205 **SLH-DSA (SHAKE-128f)**, FIPS 203 **ML-KEM-768**, **SHA3-256**, **SHAKE256**, **BLAKE3**, and **Plonky3 KoalaBear + Poseidon2-16 FRI ZK-STARKs** (`120–131`-bit classical / `110–121`-bit Grover-adjusted conjectured + `8`-bit outer commit PoW, `70–75`-bit proven Johnson bound, portable RFC 8439 `ChaCha12Rng`).
3. **Unlinkable Privacy by Default (Protocol V13 Multi-Operator BFT, Maranaia Testnet Chain `4314`, `v0.8.0`):**
   - Balances and transfers live in a versioned depth-20 KoalaBear + Poseidon2-16 shielded note commitment tree (`note_root`, with epoch rollover retaining archived roots) + unlinkable Poseidon2-16 nullifier set (`nullifier_root`).
   - Every output uses a fresh ML-KEM-768 encapsulation + one-time stealth owner hash + fixed-size 144-byte ciphertext padded to canonical 2-in/2-out arity, authenticated by a blinded `~54 KB` (`FTKOAL01`) Plonky3 KoalaBear FRI ZK-STARK proof with zero static sender field and zero public ML-DSA transaction witness—a native `FORT` transfer to one user cannot be correlated with a transfer to another user.
   - Smart contracts never see a user's persistent `fort1...` address; `solid:chain-ctx` provides an on-demand anonymous STARK-proven 32-byte `caller-tag`, a hiding `attached-value-commitment`, active `FIP-115` shielded contract custody & `ReservedBucket`s (Mode A & Mode B), active `FIP-114` Level 1, Level 2, & Level 3 (`call-contract` / `static-call`) ZK host primitives (`poseidon2`, `verify-stark`, `Fip114L2Air` `shielded external` circuits & `shielded mapping` trees backing `FRC-34/734/3455/2634/4634` with zero `caller-tag` imports), active `FIP-1967` `delegate-call`, and reserved `0x00000000` creator/copier-only `init` + `FORTCLN1` / `clone-contract` code-copying.
4. **Sub-Second Parallel Execution:** Conflict-free parallel wave scheduler executing non-overlapping transactions concurrently across pooled zero-JIT `.cwasm` Wasmtime slots, with witness-separated blocks, 300ms–500ms leader-rotating multi-operator BFT slots, and `FIP-100` deterministic fixed resource fees.
5. **Hosted on `solid-hosted`:** Bounded per-IP / per-key concurrency & burst RPC queues returning HTTP `429` on burst, backed by `SqliteStateProvider`.

---

## Workspace Layout

```text
wit/                        # WIT contracts: fort:contract, solid:chain-state, solid:crypto-pq, solid:chain-ctx
crates/
├── fort-zk/                # Plonky3 KoalaBear + Poseidon2-16 FRI ZK-STARK AIR, recursive BLAKE3 outer seals, wasm32 fort_zk.wasm & legacy FIP-106 StorageSealAir
├── fort-crypto/            # StarkShieldedEngine, ML-DSA-65/87, SLH-DSA, ML-KEM-768, fort1.../forts2:/forts1:, NoteScanner & PqFuelSchedule
├── fort-state/             # Incremental SHA3-256 Merkle trie, depth-20 Poseidon2 note tree (epoch rollover), nullifiers, fenced signer WAL & SqliteStateProvider
├── fort-vm/                # solid-core Chain Mode wrapper, integer-only gate, kv/slots hosts, FIP-114 L1 & FIP-1967 delegate-call, .cwasm cache
├── forc/                   # Standalone Forlica (.for -> .wasm/.solid/ABI) compiler supporting legacy kv and V7/V8 slots
├── fort-node/              # Multi-operator BFT consensus (3-of-4 on Chain 4314), FIP-115 custody, FIP-104 /supply, FIP-100 fixed fees, ML-KEM-768 P2P, packed history & bounded-queue RPC
└── fort-cli/               # `fort` CLI (keygen, wallet-init, scan, shielded-send, recursive batch-seal benchmarks, deploy, call, node)
examples/
└── counter-contract/       # 7.4 KiB integer-only no_std wasm32-wasip2 Fortitude smart contract
tests/
└── acceptance/             # End-to-end acceptance suite verifying all 6 criteria + unlinkable privacy
```

## Quick Start

> **Prebuilt Binaries & Workspace Dependency Note:** Prebuilt cross-platform `fort` and `forc` release archives (macOS, Linux, Windows + `SHA256SUMS.txt`) are published on [GitHub Releases](https://github.com/grexie/fortitude/releases). Building the full workspace from source currently expects the companion `solid-wasm` repository (`solid-core` and `solid-pkg`) checked out at `../solid-wasm` alongside this repository (prior to `solid-core` / `solid-pkg` crates.io publication).

```bash
# 1. Build the example integer-only wasm32-wasip2 smart contracts
for contract in counter-contract fir1-token treasury-vesting; do
  (cd "examples/$contract" && cargo build --target wasm32-wasip2 --release --locked)
done

# 2. Run the full workspace & acceptance test suite
cargo test --workspace

# 3. Start a local PoA node + bounded-queue RPC server
cargo run -p fort-cli -- node --bind 127.0.0.1:8545 --slot-ms 300
```

### Verified testnet faucet

Run a single faucet writer with a durable --db volume and private filesystem permissions. Its adjacent .faucet SQLite file contains the verification key and spent-claim journal. Back these up and move them with the writer. Never run a second, independent journal or log request bodies. Permit HTTPS to api.github.com. On Unix the journal is owner-only (0600) with exclusive locking and a rollback journal. GitHub rate limits and outages can suspend claims. Before contacting GitHub, the writer checks the local cooldown and spent code. Lookup attempts, including failures, are limited to one every 30 seconds and six per rolling hour per client IP, with a shared ceiling of 48 per rolling hour. The journal stores a keyed digest of the IP for this accounting. Expired attempt rows are removed on the next admitted lookup.

For either asset, send the usual recipient fields plus `issue_code: true` to POST /faucet. Publish only the returned code as the sole file `fortitude.txt` in a new public GitHub Gist. Within ten minutes send the same recipient, the private `claim_token` and `gist_url`. One verified GitHub account can claim up to **0.5 shielded FORT** and **10 tFRC20** per rolling 24 hours on active Maranaia Testnet Chain 4314 (`v0.8.0` / Protocol V13). Each asset has its own clock. The writer keys the allowance to the numeric GitHub user ID and asset across all recipient addresses, tags and IPs. One submission uses the full allowance for that asset, even when the relay result is uncertain. Network and destination limits also apply. A Gist proves control of a GitHub account only.

The token payment uses the initial holder’s existing balance. Before enabling claims on a legacy network, disable the independent mint with the token administrator and verify the finalized storage value of `f:amt` is zero. Keep the same contract, reserve and claim journal across upgrades. Never restore the old mint as a fallback. The two amounts returned by `/faucet/info` are decimal strings of 18-decimal base units.

The FIP-101 contract package and genesis builder are for chain 4134 only. The production genesis, reviewed code hash and release approval remain separate prerequisites. Never migrate or reset an existing testnet to activate vesting.
