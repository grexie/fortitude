# Fortitude (`FORT`)

> **Pre-Mainnet Open-Source Implementation (`v0.8.8`, Protocol V15)** — Adds `FIP-117` Native Deferred Execution (`defer(timestamp) if (guard) { ... }`) with reserved consensus slots, bounded missed-slot catch-up, and defer-context-only opcode authorization; independent third-party cryptographic and protocol audits are scheduled for `v0.9.0` ahead of `v1.0.0` Mainnet (`Chain 4134`).

**Fortitude (`FORT`)** is a quantum-resistant, privacy-preserving, deterministic integer-only smart contract network built on **[Solid](https://solid.grexie.com)** (`solid-core` Chain Mode).

- **Website:** https://fortitude.grexie.com (source: https://github.com/grexie/fortitude-website)
- **Technical Brief:** [FORTITUDE.md](./FORTITUDE.md)
- **Protocol & Contract Standards:** [specs/README.md](./specs/README.md)
- **Release Manifest:** [release.json](./release.json) (`v0.8.8`, Chain `4314`, Protocol V15, handoff `FORT-4314-v0.8.8-R1`)
- **License:** Dual-licensed under MIT OR Apache-2.0

---

## Key Properties

1. **Bit-for-Bit Determinism (Integer Only):** `solid-core` Chain Mode enforces a `wasmparser` validation gate rejecting all `f32.*` / `f64.*` instructions, float types, SIMD/relaxed-SIMD, threads, and unbounded linear memory at deploy time.
2. **NIST Post-Quantum Native (`solid:crypto-pq` & `fort-zk`):**
   - Pure-Rust **hedged (randomized) FIPS 204 ML-DSA-65 / ML-DSA-87**, **hedged FIPS 205 SLH-DSA (SHAKE-128f)**, **FIPS 203 ML-KEM-768**, **SHA3-256**, **SHAKE256**, **BLAKE3**, and **Plonky3 KoalaBear + Poseidon2-16 FRI ZK-STARKs** hardened in `v0.8.7` and CI-gated under `p3-security`: **`83–98` bits proven Johnson LDR / `98–116` bits conjectured** across wallet leaf, standalone, recursive inner, and outer BLAKE3 seals (`q = 20`, `query_pow = 20`, `commit_pow = 12`, standalone `batch_pow = 18` / `ood_pow = 12`, outer `q = 28` / `commit_pow = 12` / `batch_pow = 18` / `ood_pow = 12` / `lookup_pow = 12`; `248`-bit Poseidon2-16 digests = `124`-bit classical / `82.6`-bit quantum BHT collision; portable RFC 8439 `ChaCha12Rng`).
   - **Post-Quantum vs. Classical Edge Boundary:** L1 consensus, shielded notes, STARKs, and validator P2P mesh transport are post-quantum (`ML-DSA-65/87`, `SLH-DSA`, `ML-KEM-768`, KoalaBear FRI STARKs). External browser/client-edge integrations still include classical dependencies until hybrid PQ browser standards ship: WebAuthn P-256 Passkeys (`FIP-4337` PRF), WalletConnect `X25519` relay E2E encryption, classical browser HTTPS/TLS, and Ed25519 `.solid` package signing.
3. **Shielded Native Balances, Programmable Privacy & Native Deferred Execution (`v0.8.8`, Protocol V15 Chained HotStuff BFT, Maranaia Testnet Chain `4314`):**
   - Native `FORT` balances and transfers live in a versioned depth-20 KoalaBear + Poseidon2-16 shielded note commitment tree (`note_root`, with epoch rollover retaining archived roots) + unlinkable Poseidon2-16 nullifier set (`nullifier_root`).
   - Every output uses a fresh ML-KEM-768 encapsulation + one-time stealth owner hash (`stealth_pk_hash`) + fixed-size 144-byte ciphertext padded to canonical 2-in/2-out arity, authenticated by a blinded `FTKOAL01` Plonky3 KoalaBear FRI ZK-STARK proof with zero static sender field and zero public ML-DSA transaction witness.
   - Smart contracts never see a user's persistent `fort1...` address; `solid:chain-ctx` provides an on-demand contract-scoped STARK-proven 32-byte `caller-tag`, hiding `attached-value-commitment`, `FIP-115` shielded contract custody & `ReservedBucket`s (`custody.emitSealedOutput` in `forc >= 0.8.7`, Mode A & Mode B), `FIP-114` Levels 1–3 ZK host primitives (`poseidon2`, `verify-stark`, `Fip114L2Air` `FTL2ST02` / `FTL2PF02` with automatic `(chain_id, this.address)` domain binding, `MAX_L2_PROOF_BYTES = 262_144`, `call-contract` / `static-call` with gas caps), host-backed `TxOverlay`-checkpointed EIP-1153 `tload`/`tstore`, `FIP-1967` `delegate-call`, reserved `0x00000000` creator/copier-only `init` + `FORTCLN1` / `clone-contract`, and **`FIP-117` Native Deferred Execution** (`solid:chain-ctx/deferred@0.1.0` + Forlica `defer(timestamp, gasLimit?) if (guard?) { ... }` with reserved 1s consensus slots, bounded catch-up batches, self-funding custody recurrence, and VM-enforced defer-context-only continuation opcodes).
   - **Privacy Scope Note:** Public `FRC-20` / `FRC-721` / `FRC-1155` / `FRC-4626` contract calls carry visible calldata linkable within that contract; use `FIP-114` Level 2 standards (`FRC-34`, `FRC-734`, `FRC-3455`, `FRC-2634`, `FRC-4634`) for private contract state. Network-layer timing/IP metadata and untrusted RPC `/note-path` queries remain out-of-band privacy considerations.
4. **Sub-Second Parallel Execution & Proof-of-Storage Architecture:** Conflict-free parallel wave scheduler across pooled zero-JIT `.cwasm` Wasmtime slots, witness-separated blocks, Chained HotStuff BFT slots, `FIP-100` fixed resource fees, `FIP-103` Mode A / Mode B0 fee sponsorship (`FORT103F` PoP & `FORT103R` reclamation), 11-layer Stacked DRG + Feistel Expander `KoalaSdrSealAir` PoRep (`FTSEAL03`, `>= 176` samples), and `FIP-104` `supply_root` (`v1`/`v2`/`v3`) supply accounting.
5. **Hosted on ECS Fargate & `solid-hosted`:** Bounded per-IP / per-key concurrency & burst RPC queues returning HTTP `429` on burst, backed by `SqliteStateProvider`.

---

## Workspace Layout

```text
wit/                        # WIT contracts: fort:contract, solid:chain-state (kv/slots + tload/tstore), solid:crypto-pq, solid:chain-ctx (chain-id + custody)
crates/
├── fort-zk/                # Plonky3 KoalaBear + Poseidon2-16 FRI STARKs (FortV05KoalaAir, Fip114L2Air FTL2ST02, CustodyTransformAir, KoalaSdrSealAir FTSEAL03, recursive BLAKE3 seals, wasm32 fort_zk.wasm)
├── fort-crypto/            # StarkShieldedEngine, hedged ML-DSA-65/87 & SLH-DSA, ML-KEM-768, fort1.../forts2:/forts1:, NoteScanner & PqFuelSchedule
├── fort-state/             # Incremental SHA3-256 Merkle trie, depth-20 Poseidon2 note tree (epoch rollover), nullifiers, FIP-101 5-pool vesting, FIP-104 supply_root v1-v3, fenced signer WAL & SqliteStateProvider
├── fort-vm/                # solid-core Chain Mode wrapper, integer-only gate, kv/slots + host tload/tstore, FIP-114 L1-L3, FIP-115 custody, FIP-1967 delegate-call, .cwasm cache
├── forc/                   # Standalone Forlica (.for -> .wasm/.solid/ABI) compiler (forc >= 0.9.4: native tag40/bytes40/address, FIP-117 defer(...), host tload/tstore, custody.emitSealedOutput, big-endian bytes32, exact non-power-of-2 widths, FTL2ST02)
├── fort-node/              # Chained HotStuff BFT consensus (3-of-4 on Chain 4314), EpochEngine & SystemTxAction execution, FIP-115 custody, FIP-104 /supply, FIP-100 fixed fees, FIP-103 Mode B0/FORT103F/FORT103R, ML-KEM-768 P2P & bounded-queue RPC
└── fort-cli/               # `fort` CLI (keygen, wallet-init, scan, shielded-send, recursive batch-seal benchmarks, deploy, call, prover-daemon, node)
contracts/                  # Production Forlica contracts: FortitudeGrantsDAO.for (FIP-116), FRC135AliasRegistry.for (FRC-135)
examples/
├── counter-contract/       # Integer-only no_std wasm32-wasip2 Fortitude smart contract
├── frc134-settlement/      # Full 16-method IFRC134Settlement (0xb198c790) Rust WASI P2 reference contract
└── forlica/                # Canonical Forlica FRC-20/721/1155/4626/34/734/3455/2634/4634 & FIP-4337/FIP-1967 references
tests/
└── acceptance/             # End-to-end acceptance suite verifying determinism, unlinkable privacy, custody & security invariants
```

## Quick Start

> **Prebuilt Binaries & Source Builds:** Prebuilt cross-platform `fort` and `forc` release archives (`darwin-arm64`, `linux-arm64`, `linux-amd64` + signed `SHA256SUMS.txt`) are published on [GitHub Releases](https://github.com/grexie/fortitude/releases). The full Rust workspace builds standalone from source (`cargo build --release --locked`) with `solid-core` and `solid-pkg` pinned directly to the public open-source [`grexie/solid`](https://github.com/grexie/solid) commit recorded in `release.json`.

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

Run a single faucet writer with a durable `--db` volume and private filesystem permissions. Its adjacent `.faucet` SQLite file contains the verification key and spent-claim journal. Back these up and move them with the writer. Never run a second, independent journal or log request bodies. Permit HTTPS to `api.github.com`. On Unix the journal is owner-only (`0600`) with exclusive locking and a rollback journal. GitHub rate limits and outages can suspend claims. Before contacting GitHub, the writer checks the local cooldown and spent code. Lookup attempts, including failures, are limited to one every 30 seconds and six per rolling hour per client IP, with a shared ceiling of 48 per rolling hour. The journal stores a keyed digest of the IP for this accounting. Expired attempt rows are removed on the next admitted lookup.

For either asset, send the usual recipient fields plus `issue_code: true` to `POST /faucet`. Publish only the returned code as the sole file `fortitude.txt` in a new public GitHub Gist. Within ten minutes send the same recipient, the private `claim_token` and `gist_url`. One verified GitHub account can claim up to **0.5 shielded FORT** and **10 tFRC20** per rolling 24 hours on active Maranaia Testnet Chain `4314` (`v0.8.9` / Protocol V16). Each asset has its own clock. The writer keys the allowance to the numeric GitHub user ID and asset across all recipient addresses, tags and IPs. One submission uses the full allowance for that asset, even when the relay result is uncertain. Network and destination limits also apply. A Gist proves control of a GitHub account only.

The token payment uses the initial holder's existing balance. Before enabling claims on a legacy network, disable the independent mint with the token administrator and verify the finalized storage value of `f:amt` is zero. Keep the same contract, reserve and claim journal across upgrades. Never restore the old mint as a fallback. The two amounts returned by `/faucet/info` are decimal strings of 18-decimal base units.

The FIP-101 5-pool `40M` vesting genesis builder (`vesting_genesis_dao_v2`, matching [specs/FIP-101-treasuries.json](./specs/FIP-101-treasuries.json)) is scoped to Chain `4134` (Mainnet) and Chain `4314` (Maranaia Testnet, strictly isolated with zero conversion to Mainnet). Production Mainnet (`4134`) genesis requires an explicit canonical timestamp, audited code hashes, and release approval. Never migrate or reset an existing network without explicit governance authorization.
