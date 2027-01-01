# Fortitude (`FORT`)

> **Pre-Mainnet Open-Source Implementation (`v0.9.5`, Protocol `V18`)** — Raises `MAX_DEPLOY_CODE_BYTES` to **`128 KiB` (`131,072` B)** and `MAX_DELEGATE_PAYLOAD_BYTES_V18` to **`512 KiB`** (adding `FORTCODE` code-hash pinning & proxy slot guards), ships [`FIP-119`](./specs/FIP-119.md) immutable Block-0 `FortitudeLiquidityPool` (`500,000 FORT` with mandatory 4-field public disclosure), ships [`FIP-120`](./specs/FIP-120.md) Responsible-Disclosure Bug Bounty System (`FortitudeBugBountyProxy` via Pool `3` `70/30` atomic host split: `2.1M` Bounty [`105K` pre + `105K` post genesis, `94.5K/yr`] / `4.9M` DAO Audits, `bounty.fortitude.grexie.com`, `BlockTSA` pre-mainnet timestamping, discretionary tips, & `GrexieAuthorityRegistryProxy` two-tier PQ recovery across all 6 Grexie genesis surfaces), hardens [`FIP-116`](./specs/FIP-116.md) Grants DAO governance (universal `> 1/3` public veto, smart-contract grant splits, voluntary `k == 8` bounty top-ups), and enforces `> 100`-bit proven LogUp-adjusted composite FRI soundness + `FIP-118` single-KEM `ML-KEM-1024` (`forts3:`) ahead of `v1.0.0` Mainnet (`Chain 4134`).

**Fortitude (`FORT`)** is a quantum-resistant, privacy-preserving, deterministic integer-only smart contract network built on **[Solid](https://solid.grexie.com)** (`solid-core` Chain Mode).

- **Website:** https://fortitude.grexie.com (source: https://github.com/grexie/fortitude-website)
- **Bug Bounty Portal:** https://bounty.fortitude.grexie.com ([FIP-120](./specs/FIP-120.md), [SECURITY.md](./SECURITY.md))
- **Technical Brief:** [FORTITUDE.md](./FORTITUDE.md)
- **Protocol & Contract Standards:** [specs/README.md](./specs/README.md)
- **Honeypot Signing Security Requirements:** [docs/HONEYPOT-SIGNING-REQUIREMENTS.md](./docs/HONEYPOT-SIGNING-REQUIREMENTS.md)
- **Release Manifest:** [release.json](./release.json) (`v0.9.5`, Chain `4314`, Protocol `V18`)
- **License:** Dual-licensed under MIT OR Apache-2.0

---

## Key Properties

1. **Bit-for-Bit Determinism (Integer Only):** `solid-core` Chain Mode enforces a `wasmparser` validation gate rejecting all `f32.*` / `f64.*` instructions, float types, SIMD/relaxed-SIMD, threads, and unbounded linear memory at deploy time. Protocol **`V18` (`v0.9.5`)** raises the contract deployment size ceiling from `64 KiB` (`65,536` B, retained for `V7`–`V17` historical replay) to **`128 KiB` (`131,072` B)**.
2. **NIST Post-Quantum Native (`solid:crypto-pq` & `fort-zk`):**
   - Pure-Rust **hedged (randomized) FIPS 204 ML-DSA-65 / ML-DSA-87**, **hedged FIPS 205 SLH-DSA (SHAKE-128f)**, **FIPS 203 ML-KEM-1024** (`FIP-118` single-KEM on-chain shielded notes `forts3:`; `ML-KEM-768` for P2P/TLS hybrid transport), **SHA3-256**, **SHAKE256**, **BLAKE3**, and **Plonky3 KoalaBear + Poseidon2-16 FRI ZK-STARKs** CI-gated under `p3-security`: **`110.92` bits proven Johnson LDR / `114.97` bits conjectured** single-leaf (`q = 54`, `log_blowup = 4`) and **`100.39` bits proven / `104.75` bits conjectured** across the full `Batch1024` composite union sum (in-circuit `batch_pow_bits` + `ood_pow_bits` + `lookup_pow_bits`, `248`-bit Poseidon2-16 digests = `124`-bit classical / `82.6`-bit quantum BHT collision; portable RFC 8439 `ChaCha12Rng`).
   - **Post-Quantum vs. Classical Edge Boundary:** L1 consensus, shielded notes (`ML-KEM-1024`), STARKs, and validator P2P mesh transport are post-quantum, and `.solid` packages carry hybrid **`ML-DSA-65 + Ed25519`** signatures (`solid-pkg`), while Fortitude HTTPS endpoints negotiate TLS 1.3 **`X25519MLKEM768`**. Residual classical cryptography remains only at external browser edges until hybrid PQ browser standards ship: WebAuthn P-256 Passkeys (`FIP-4337` PRF), classical CA TLS server certificates, and the classical leg inside hybrid WalletConnect (`X25519 + ML-KEM-1024`) and `.solid` signing.
3. **Shielded Native Balances, Programmable Privacy, Governance & Native Deferred Execution (`v0.9.5`, Protocol `V18` Chained HotStuff BFT, Maranaia Testnet Chain `4314`):**
   - Native `FORT` balances and transfers live in a versioned depth-20 KoalaBear + Poseidon2-16 shielded note commitment tree (`note_root`, with epoch rollover retaining archived roots) + unlinkable Poseidon2-16 nullifier set (`nullifier_root`).
   - Every output uses a fresh **`ML-KEM-1024`** (`FIP-118`, `kem_alg = 0x02`) encapsulation + one-time stealth owner hash (`stealth_pk_hash`) + fixed-size 144-byte ciphertext padded to canonical 2-in/2-out arity, authenticated by a blinded `FTKOAL01` Plonky3 KoalaBear FRI ZK-STARK proof with zero static sender field and zero public ML-DSA transaction witness.
   - Smart contracts never see a user's persistent `fort1...` address; `solid:chain-ctx` provides contract+chain-checksummed **`tag40`** (`ft1...` Base36) caller tags, hiding `attached-value-commitment`, `FIP-115` shielded contract custody & `ReservedBucket`s (`custody.emitSealedOutput` `1,813` B `ML-KEM-1024` envelopes, Mode A & Mode B `v3`), `FIP-114` Levels 1–3 ZK host primitives (`poseidon2`, `verify-stark`, `Fip114L2Air` `FTL2ST02` / `FTL2PF02`, `MAX_L2_PROOF_BYTES = 262_144`, `call-contract` / `static-call` with gas caps), host-backed `TxOverlay`-checkpointed EIP-1153 `tload`/`tstore`, `FIP-1967` `delegate-call` & `DaoUpgradeProxy`, reserved `0x00000000` creator/copier-only `init` + `FORTCLN1` / `clone-contract`, **`FIP-116` Fortitude Grants DAO** (universal `> 1/3` public veto, `7`-day timelocked bootstrap actions, bounded `2`-cycle milestone disputes, `180`-day clawback), **`FIP-119` Genesis Liquidity Pool** (`500,000 FORT` with mandatory 4-field public disclosure), and **`FIP-117` Native Deferred Execution** (Option 1 burn/refund separation).
   - **Privacy Scope Note:** Public `FRC-20` / `FRC-721` / `FRC-1155` / `FRC-4626` contract calls carry visible calldata linkable within that contract; use `FIP-114` Level 2 standards (`FRC-34`, `FRC-734`, `FRC-3455`, `FRC-2634`, `FRC-4634`) for private contract state. Network-layer timing/IP metadata and untrusted RPC `/note-path` queries remain out-of-band privacy considerations.
4. **Sub-Second Parallel Execution & Proof-of-Storage Architecture:** Conflict-free parallel wave scheduler across pooled zero-JIT `.cwasm` Wasmtime slots, witness-separated blocks, Chained HotStuff BFT slots, `FIP-100` fixed resource fees, `FIP-103` Mode A / Mode B0 fee sponsorship (`FORT103F` PoP with unique Pool `4` sponsorship IDs & `FORT103R` reclamation), 11-layer Stacked DRG + Feistel Expander `KoalaSdrSealAir` PoRep (`FTSEAL03`, `>= 176` samples), and `FIP-104` `supply_root` (`v1`–`v4` + separate `GET /supply` `liquidity_pool_custody`).
5. **Hosted on ECS Fargate & `solid-hosted`:** Bounded per-IP / per-key concurrency & burst RPC queues returning HTTP `429` on burst, backed by `SqliteStateProvider`.

---

## Workspace Layout

```text
wit/                        # WIT contracts: fort:contract, solid:chain-state (kv/slots + tload/tstore), solid:crypto-pq, solid:chain-ctx (chain-id + custody + deferred)
crates/
├── fort-zk/                # Plonky3 KoalaBear + Poseidon2-16 FRI STARKs (FortV05KoalaAir, Fip114L2Air FTL2ST02, CustodyTransformAir, KoalaSdrSealAir FTSEAL03, recursive BLAKE3 seals, wasm32 fort_zk.wasm)
├── fort-crypto/            # StarkShieldedEngine, hedged ML-DSA-65/87 & SLH-DSA, ML-KEM-1024 (forts3:) & tag40 (ft1...), NoteScanner & PqFuelSchedule
├── fort-state/             # Incremental SHA3-256 Merkle trie, depth-20 Poseidon2 note tree (epoch rollover), nullifiers, FIP-101/119 8-account genesis, FIP-104 supply_root v1-v4, fenced signer WAL & SqliteStateProvider
├── fort-vm/                # solid-core Chain Mode wrapper, integer-only gate, V18 128 KiB deploy cap, kv/slots + host tload/tstore, FIP-114 L1-L3, FIP-115 custody, FIP-1967 delegate-call, .cwasm cache
├── forc/                   # Standalone Forlica (.for -> .wasm/.solid/ABI) compiler (forc >= 0.9.5: native tag40/bytes40/address, FIP-117 defer(...), host tload/tstore, custody.emitSealedOutput, big-endian bytes32, exact non-power-of-2 widths, FTL2ST02)
├── fort-node/              # Chained HotStuff BFT consensus (3-of-4 on Chain 4314), EpochEngine & SystemTxAction execution, FIP-115 custody, FIP-104 /supply (with liquidity_pool_custody), FIP-100 fixed fees, FIP-103 Mode B0/FORT103F/FORT103R, ML-KEM-768 P2P & bounded-queue RPC
└── fort-cli/               # `fort` CLI (keygen, wallet-init, scan, shielded-send, recursive batch-seal benchmarks, deploy, call, prover-daemon, node)
contracts/                  # Production Forlica contracts: FortitudeGrantsDAO.for (FIP-116), DaoUpgradeProxy.for (FIP-1967), FortitudeLiquidityPool.for (FIP-119), GrexieVestingPool.for (FIP-101), FRC135AliasRegistry.for (FRC-135)
docs/                       # Operator runbooks, remote signer guide & Honeypot swap/bridge/EVM/Permit2 signing requirements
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

One verified GitHub account can claim up to **0.5 shielded FORT** and **10 tFRC20** per rolling 24 hours on active Maranaia Testnet Chain `4314` (`v0.9.5` / Protocol `V18`) using GitHub OAuth verification. Each asset has its own clock. The writer keys the allowance to the numeric GitHub user ID and asset across all recipient addresses, tags and IPs. One submission uses the full allowance for that asset, even when the relay result is uncertain. Network and destination limits also apply.

The token payment uses the initial holder's existing balance. Before enabling claims on a legacy network, disable the independent mint with the token administrator and verify the finalized storage value of `f:amt` is zero. Keep the same contract, reserve and claim journal across upgrades. Never restore the old mint as a fallback. The two amounts returned by `/faucet/info` are decimal strings of 18-decimal base units.

The `FIP-101` / `FIP-119` / `FIP-120` **10-contract / 4-custody-pool** `40M` genesis builder (`vesting_genesis_dao_v2`, matching [specs/FIP-101-treasuries.json](./specs/FIP-101-treasuries.json): `27.9M` Grants DAO across 4 20y pools [`15M/6M/4.9M Audits/2M`] + `2.1M` `FIP-120` `FortitudeBugBountyProxy` [`210K` genesis split `105K` pre + `105K` post, `94.5K/yr`, zero DAO control] + `GrexieAuthorityRegistryProxy` + `8M` Grexie Dev 10y w/ `350K` Block-0 + `500K` immutable `FortitudeLiquidityPool` + `500K` `GrexieAdvisoryPool` + `1M` `GrexieInvestorPool`; **`3,850,000 FORT`** total genesis float unchanged) is scoped to Chain `4134` (Mainnet) and Chain `4314` (Maranaia Testnet, strictly isolated with zero conversion to Mainnet). Production Mainnet (`4134`) genesis requires an explicit canonical timestamp, audited code hashes, and release approval. Never migrate or reset an existing network without explicit governance authorization.
