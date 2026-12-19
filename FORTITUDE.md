# Fortitude (FORT) — Quantum-Resistant, Privacy-Preserving Solid Chain Brief

**Companion to:** `SPEC.md` & `HOSTED.md` (`github.com:grexie/solid`)  
**Ticker / Native Unit:** `FORT` (smallest indivisible unit: integer `u128`, e.g., `1 FORT = 10^18` base units)  
**Execution Engine:** `solid-core` (deterministic **Chain Mode** profile, **integer arithmetic only**)  
**Hosting & RPC:** Deployed on **`solid-hosted`** (`node-1` bootstrap, behind `bastion` TCPPROXY)  

---

## 1. Vision & Design Principles

**Fortitude (`FORT`)** is an ultra-fast, low-gas, privacy-preserving smart contract network built directly on the **Solid** runtime, engineered around five hard constraints:

1. **Bit-for-Bit Determinism (Integer Only):** Smart contracts are restricted to **integer arithmetic only** (`i32` / `i64` / `i128`-via-emulation). Floating-point opcodes are rejected at deploy/validation time so every validator produces identical state roots and fuel/gas counts across all CPU architectures.
2. **Post-Quantum Security First:** Accounts, transactions, validators, and host crypto primitives use **NIST-standardized post-quantum cryptography** instead of classical `secp256k1` / `ed25519`.
3. **Privacy-Preserving & Unlinkable by Default:** Balances, transfers, and smart-contract invocations use shielded note commitments, unlinkable nullifiers, fresh one-time ML-KEM-768 stealth note encryption, ephemeral one-time ML-DSA-65 tx-binding keys, and anonymous `caller-tag` pseudonyms—so a transaction to one user cannot be correlated with a transaction to another user and contracts never learn a user's real address.
4. **Ultra-Fast & Low Gas:** Sub-second block times, parallel transaction execution across pooled Wasmtime slots, zero-JIT `.cwasm` hot paths, witness separation, and local fee markets keep confirmation fast and costs fractions of a cent.
5. **Runs on `solid-hosted`:** Validator/RPC nodes, block explorers, and dApp frontends run cleanly as `.solid` services on `solid-hosted` (`node-1` initially behind `bastion` TCPPROXY), using `solid:chain-state` for state and `solid-daemon` bounded queues for RPC traffic protection.

---

## 2. Deterministic Chain Mode (`solid-core` Profile)

Fortitude configures `solid-core` with a locked-down `ChainConfig` profile so contracts behave identically on every node:

- **Integer Arithmetic Only (Validation Gate):**
  - Run `wasmparser` over every contract `.solid` module at deployment.
  - **Reject** all floating-point instructions (`f32.*`, `f64.*`, float conversions, float globals/locals/params) and reject `relaxed_simd` / `threads`.
  - Enable `cranelift_nan_canonicalization(true)` as defense-in-depth, though no float opcodes are permitted through validation.
- **Deterministic Metering (Gas = Fuel):**
  - Enable `config.consume_fuel(true)` for exact instruction-level gas accounting.
  - **Disable** `epoch_interruption` inside consensus execution (wall-clock time is non-deterministic across nodes).
  - Set `config.memory_init_cow(false)` so instantiation fuel is identical across platforms.
  - Pin exact Wasmtime version and Wasm proposal feature flags in code.
- **Deterministic Memory & Limits:**
  - Validate fixed or bounded memory limits up front (reject unbounded `memory.grow` / `table.grow` ambiguity).
  - Hard-cap contract bytecode size, max stack depth, max call depth, and max memory per transaction.
- **Zero Ambient Authority:**
  - `FsPolicy::Deny`
  - `NetPolicy::Deny`
  - `MlPolicy::Deny`
  - Only expose: `solid:chain-state` (transactional Merkleized KV), `solid:crypto-pq` (post-quantum primitives), and `solid:chain-ctx` (block height, deterministic block timestamp from consensus header, anonymous `caller-tag`, hiding `attached-value-commitment`, gas remaining, and `emit-shielded-output`).

---

## 3. Post-Quantum Cryptography & Privacy (`solid:crypto-pq`)

Replace classical ECDSA (`secp256k1`) and Ed25519 with NIST post-quantum algorithms exposed as host-accelerated, fuel-metered WIT primitives:

| Role | Algorithm | Notes |
|---|---|---|
| **Account & Tx Signatures** | **ML-DSA-65** (FIPS 204 / Dilithium) | Primary user/contract signing scheme; fresh one-time ephemeral keys bind shielded transactions. |
| **Validator / Block Signatures** | **ML-DSA-65** (or **ML-DSA-87** for higher security margin) | Used by validators to sign block headers and finality votes. |
| **Long-Lived / Fallback Signatures** | **SLH-DSA** (FIPS 205 / SPHINCS+) | Optional stateless hash-based option for high-value multisig/treasury accounts (zero lattice assumption). |
| **Key Encapsulation (Shielded Notes & P2P)** | **ML-KEM-768** (FIPS 203 / Kyber) | Used for unlinkable one-time stealth note encryption and post-quantum validator P2P transport. |
| **Hashing & Merkle Trees** | **SHA-3 (SHA3-256 / SHAKE256)** or **BLAKE3** | Quantum-resistant collision/preimage resistance (256-bit security against Grover's algorithm). |

- **Address Derivation:** `addr = SHA3-256(domain_sep || pubkey_bytes)[0..32]` (32-byte address, hex-encoded with a `fort1...` Bech32m display prefix).
- **Shielded Notes & Unlinkability:**
  - Notes commit via `cm = SHA3-256("fort:note:cm:v1:" || value_le || stealth_pk_hash || asset_id || blinding)` and spend via unlinkable nullifiers `nf = SHA3-256("fort:note:nf:v1:" || spend_key || cm)`.
  - Every output uses a fresh ML-KEM-768 encapsulation + fixed-size SHAKE256-CTR + SHA3-256 MAC ciphertext padded to a canonical minimum output arity (`>= 2`)—no static recipient address, static view tag, or persistent sender address ever appears on-chain.
- **Anonymous Contract Invocations:** `solid:chain-ctx` exposes only an anonymous 32-byte `caller-tag` (one-time random or opt-in contract-scoped pseudonym) and hiding `attached-value-commitment`, never the caller's persistent address.
- **Gas/Fuel Schedule:** Every `solid:crypto-pq` host call deducts a calibrated fixed fuel cost from the caller's `Store` so signature verification cannot DoS validators.

---

## 4. Performance & Low-Gas Architecture

### 4.1 Sub-Second Execution & Parallelism
- **Target Block Time:** **250ms–500ms** slots (Phase 1 PoA on `node-1`; single-slot finality in Phase 2 BFT).
- **Parallel Transaction Scheduler:** Transactions declare `read_set` / `write_set` state keys. Non-overlapping transactions execute **concurrently across all CPU cores** in separate pooled `solid-core` Wasmtime slots.
- **Zero-JIT Hot Path:** Contracts are validated (integer-only gate) and precompiled to **`.cwasm`** once at deploy time. Runtime invocations reuse Wasmtime's **pooling allocator** for sub-millisecond cold starts.

### 4.2 Post-Quantum Efficiency
- **Parallel Pre-Verification:** `ML-DSA-65` / `SLH-DSA` signatures and shielded proofs are batch-verified in parallel on host threads *prior* to Wasm VM execution.
- **Witness Separation:** Signatures and proofs are stored in a separate block witness section so execution payloads and state lookups stay small and fast.
- **Pipelined State Root:** State writes accumulate in an in-memory block overlay and commit to the Merkle trie once per block (pipelined across slots).

### 4.3 Low-Gas Fee Model
- **Flat Transfer Cost:** Native `FORT` transfers (shielded & public) skip Wasm execution entirely and pay a minimal fixed gas fee.
- **Local Fee Markets:** EIP-1559-style dynamic congestion pricing tracks per-account/per-contract hot spots strictly in `u128` integer math so one busy dApp cannot spike gas costs for unrelated transactions.
- **Revert-Safe Metering:** Integer-only fuel metering charges only exact Wasm instructions executed plus calibrated `solid:chain-state` byte writes and `solid:crypto-pq` calls.

---

## 5. State Layer & Consensus

### 5.1 Transactional Merkleized State (`solid:chain-state`)
- **Data Model:** Key-value storage scoped per contract address (`(contract_addr, key) -> value`), plus depth-32 append-only shielded note commitment tree (`note_root`) and spent nullifier set (`nullifier_root`), with atomic snapshots and revert-on-trap semantics.
- **State Commitment:** Unified SHA3-256 `state_root` committing to `(accounts_root, note_root, nullifier_root)`.
- **Storage Backend:** Embedded SQLite (`SqliteStateProvider`) & in-memory (`MemoryStateProvider`) behind a swappable `StateProvider` trait.

### 5.2 Consensus & Block Production
- **Phase 1 (`node-1` bootstrap):** Single-node **Proof-of-Authority (PoA)** producing blocks on a fixed **250ms–500ms** slot interval.
- **Phase 2 (Multi-node):** BFT consensus (**HotStuff** / **CometBFT**-style) with single-slot finality over P2P encrypted with **ML-KEM-768** and authenticated with **ML-DSA-65**.

---

## 6. Workspace Integration & Hosting on `solid-hosted`

```text
crates/
├── fort-crypto/        # ML-DSA, SLH-DSA, ML-KEM, SHA3/BLAKE3, shielded notes & proofs + fuel schedule
├── fort-state/         # Transactional SMT, depth-32 note tree, nullifier set, Block/Tx overlays, SqliteProvider
├── fort-vm/            # solid-core Chain Mode wrapper + integer-only wasmparser gate + .cwasm cache
├── fort-node/          # Parallel scheduler, PoA block producer, mempool, PQ P2P, bounded-queue JSON-RPC
└── fort-cli/           # Keygen, shielded wallet-init/scan/send, deploy (.solid), anonymous call, node
```

### Hosting on `solid-hosted` (`node-1`)
- **RPC Endpoint:** `rpc.fort.solid.grexie.com` routed via `bastion` TCPPROXY → `node-1` → `solid-daemon` (TLS-ALPN-01 / wildcard `*.solid.grexie.com`).
- **Backpressure:** Public RPC sits behind per-IP / per-key bounded concurrency & burst queues (`429` on burst).
- **Contract / dApp Hosting:** Developers deploy frontend UIs and indexers as regular `.solid` apps on `solid-hosted` (`<app>.solid.grexie.com`).
- **Backups:** Nightly snapshots of chain blocks, trie state DB, and validator config to R2/S3-compatible storage.

---

## 7. Acceptance Criteria

1. **Integer-Only Gate:** `fort-vm` rejects any `.wasm` / `.solid` contract containing `f32.*` or `f64.*` instructions during deployment validation.
2. **Deterministic Execution:** Replaying the same block twice produces the exact same `state_root`, `fuel_consumed`, and tx receipts.
3. **Post-Quantum Auth:** `fort-cli` generates ML-DSA-65 keypairs, signs transactions, and `fort-node` batch-verifies them via `solid:crypto-pq` while deducting calibrated fuel.
4. **Parallelism & Speed:** Non-overlapping transactions execute concurrently across pooled `.cwasm` slots with 250ms–500ms block slots and witness-separated payloads.
5. **Revert on Trap:** A contract call that runs out of fuel (`OutOfFuel`) or traps reverts all `solid:chain-state` writes made during that transaction while still deducting gas paid.
6. **Hosted Live:** `rpc.fort.solid.grexie.com` serves signed tx submission and state queries from `node-1` behind `bastion` TCPPROXY with bounded queue protection.
