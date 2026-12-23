# Fortitude (FORT) — Quantum-Resistant, Privacy-Preserving Solid Chain Brief

**Companion to:** `SPEC.md`, `HOSTED.md` (`github.com:grexie/solid`), & `specs/FRC-20.md` (`FRC-20` Token Standard)  
**Release:** `v0.4.6` preserves Chain `4080` and its shielded-only V6 transaction policy. The archive replay, repair and reduced storage experiments below were exercised locally.
**Testnet Network Identity:** `chain_id = 4080` (`genesis_hash = SHA3-256("fort:genesis:v1:" || 4080u64_le)`, S3 archive prefix `testnet-v0.4.0`; `v0.4.6` upgrades Chain `4080` in place without resetting history or balances, isolating `4080` from superseded Chains `4079` [`v0.3.2`] and `4078` [`v0.3.0`/`v0.3.1`]; disposable testnet balances are NOT carried across resets or converted to mainnet)  
**Public Testnet RPC:** `https://rpc-testnet-v0.1.2.fortitude.grexie.com` (rate-limited ECS Fargate; root validators disable public RPC)  
**Active Testnet Validator Roster (2-of-3 Quorum):**
- `root-1` (Leader): `fort1gx2thk34x9a55pddp5j4jqs38knz4wd2n48me3lapwax39t9wz8s4gnkd3`
- `root-2` (Attesting Replica): `fort12h3t87w2c8rp8e65rcfjdp7c4r422d684wulc9d7ss6r4lwlhy2s7slhwa`
- `root-3` (Attesting Replica): `fort1h3wsw3jddwd2wu9n8mld4ynr4em46nuux5cj7avarxz3l0tgy7tqx4amkk`  
**Ticker / Native Unit:** `FORT` (smallest indivisible unit: integer `u128`, `1 FORT = 10^18` base units)  
**Execution Engine:** `solid-core` (deterministic **Chain Mode** profile, **integer arithmetic only**)  
**Hosting & RPC:** Deployed on ECS Fargate (`eu-west-2`) + **`solid-hosted`** (`node-1`)  

---

## 1. Vision & Design Principles

**Fortitude (`FORT`)** is an ultra-fast, low-gas, privacy-preserving smart contract network built directly on the **Solid** runtime, engineered around five hard constraints:

1. **Bit-for-Bit Determinism (Integer Only):** Smart contracts are restricted to **integer arithmetic only** (`i32` / `i64` / `i128`-via-emulation). Floating-point opcodes are rejected at deploy/validation time so every validator produces identical state roots and fuel/gas counts across all CPU architectures.
2. **Post-Quantum Security First:** Accounts, transactions, validators, and host crypto primitives use **NIST-standardized post-quantum cryptography** instead of classical `secp256k1` / `ed25519`.
3. **Shielded Native Balances and Pseudonymous Contract Tags:** Native FORT balances and transfers use shielded Rescue-Prime note commitments, unlinkable nullifiers, fresh one-time ML-KEM-768 stealth note encryption, Winterfell FRI ZK-STARK proofs (`min_conjectured_security = 96` conjectured setting; external PQ audit pending), and pseudonymous caller tags. Reused tags are linkable within a contract. FRC-20 call data remains public.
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
| **Account & Tx Signatures** | **ML-DSA-65** (FIPS 204 / Dilithium) | Used for validator/consensus signing, governance readiness votes, and historical pre-V5 transactions; V5+ shielded transactions authenticate via Winterfell FRI ZK-STARK proofs without public ML-DSA transaction witnesses. |
| **Validator / Block Signatures** | **ML-DSA-65** (or **ML-DSA-87** for higher security margin) | Used by validators to sign block headers and finality votes. |
| **Long-Lived / Fallback Signatures** | **SLH-DSA** (FIPS 205 / SPHINCS+) | Optional stateless hash-based option for high-value multisig/treasury accounts (zero lattice assumption). |
| **Key Encapsulation (Shielded Notes & P2P)** | **ML-KEM-768** (FIPS 203 / Kyber) | Used for unlinkable one-time stealth note encryption and post-quantum validator P2P transport. |
| **Hashing & Merkle Trees** | **SHA-3 (SHA3-256 / SHAKE256)** (NIST FIPS 202); optional host **BLAKE3** (non-NIST) | 256-bit quantum-resistant collision/preimage resistance; consensus SMTs & transcripts use FIPS 202 SHA-3/SHAKE256. |

- **Address Derivation:** `addr = SHA3-256(domain_sep || pubkey_bytes)[0..32]` (32-byte address, hex-encoded with a `fort1...` Bech32m display prefix).
- **Shielded Notes & Unlinkability:**
  - Notes commit via `cm = SHA3-256("fort:note:cm:v1:" || value_le || stealth_pk_hash || asset_id || blinding)` where `stealth_pk_hash = SHA3-256("fort:stealth:v2:" || spend_pk || shared_secret || blinding)` binds the recipient's spend public key `spend_pk = SHA3-256("fort:spend-pk:v1:" || spend_key)` to each note.
  - Notes spend via unlinkable nullifiers `nf = SHA3-256("fort:note:nf:v1:" || spend_key || cm)`.
  - Every output uses a fresh ML-KEM-768 encapsulation + fixed-size SHAKE256-CTR + SHA3-256 MAC ciphertext padded to a canonical minimum output arity (`>= 2`)—no static recipient address, static view tag, or persistent sender address ever appears on-chain.
- **Anonymous Contract Invocations:** `solid:chain-ctx` exposes only an anonymous 32-byte `caller-tag` (one-time random or opt-in contract-scoped pseudonym), hiding `attached-value-commitment`, and host-sealed balance-checked `emit-shielded-output(recipient_ek, spend_pk, value_le, memo)`. Contracts never observe a user's persistent address and cannot forge unbacked shielded notes.
- **Gas/Fuel Schedule:** Every `solid:crypto-pq` host call deducts a calibrated fixed fuel cost from the caller's `Store` so signature verification cannot DoS validators.

### 3.2 Post-Quantum Shielded ZK-STARK Circuit (`fort-zk` · Winterfell 0.13 FRI STARK)

> **Protocol V5/V6 Shielded-Only Enforcement (`v0.4.0`–`v0.4.2`, `[P0-14]`, `[A16]`):** Starting at Protocol Version 5 (`height >= 1` on Chain `4080`), **ALL non-anonymous (`TxKind::Public`) transactions** (transparent native FORT transfers, public contract deploys, and public calls) **AND** any shielded transaction with positive `disclosed_value > 0` are strictly prohibited at the consensus level across direct mempool admission, REST `POST /tx`, JSON-RPC `fort_submitTx`, P2P `/sync/tx` relay, block production, and follower block validation/replay (leaving follower state unchanged). Starting at **Protocol Version 6** (activated via 2-of-3 `FIP-1` validator readiness signaling at `height >= 24`), proposer priority tips **never** credit public transparent `Account.balance` (`delta == 0`) and instead settle as either a single independently value-verified shielded `ProposerTipNote` or a 100% deterministic protocol burn (historical Chain `4080` V5 public proposer tips remain frozen legacy public dust with zero retroactive rewrite). Every transaction on Chain `4080` is proven and verified by **`StarkShieldedEngine`** (`crates/fort-zk`, Winterfell 0.13.1 FRI STARK over Goldilocks `f64` with `QuadExtension`, Blake3-256 Merkle commitments, Rescue-Prime `Rp64_256` algebraic hashing, 536 rows of random ZK blinding, configured with `min_conjectured_security = 96` conjectured setting, zero trusted setup). Proofs are ~60 KB, prove in ~80 ms native / ~230 ms client-side in browser `fort_zk.wasm` (SHA-256 `6118f14fb52e3d2c25d077f289ff4a4b6629848e2eaec750ece6b85778a7710d`), and warm-verify in ~1.2 ms (`p50 = 1.13 ms, p99 = 1.30 ms`). Note that `FRC-20` contract calls carry visible calldata (selector, recipient `tag32`, `uint256` amount) linkable within that contract; independent external cryptographic and post-quantum security review remains required before real-value mainnet use.

#### Public Inputs (`ShieldedPublicInputs` — All Bound via Canonical Binary Digest)
1. `chain_id: u64`, `genesis_hash: [u8; 32]` (cross-chain & cross-fork replay protection)
2. `anchor_root: [u8; 32]` (depth-20 Rescue-Prime note tree root present in the node's rolling 1,024-block `known_note_roots` window)
3. `nullifiers: Vec<[u8; 32]>` (2 input slots; unique within tx and unspent in global `nullifier_root`)
4. `output_commitments: Vec<[u8; 32]>` (2 output slots; padded with decoy note when no change)
5. `encrypted_notes_hash: [u8; 32]` (`SHA3-256` over all ML-KEM-768 `EncryptedNote` envelopes — eliminates relayer ciphertext-corruption malleability)
6. `attached_value_commitment: [u8; 32]`, `disclosed_value: Option<u128>`
7. `fee: u128`, `gas_limit: u64`, `gas_price: u128`, `access_list_hash: [u8; 32]`
8. `caller_tag: [u8; 32]`, `target_contract: Address`, `deploy_salt: Option<[u8; 32]>`, `payload_hash: [u8; 32]`

#### Private Witnesses (Never Leave User Device)
- `spend_key: [u8; 32]` (derives `spend_pk = Rp64_256(DOM_SPEND_PK || spend_key)`)
- For each spent input `i ∈ {0, 1}`: `(active_i, value_i: u128, shared_secret_i: [u8; 32], blinding_i: [u8; 32], merkle_path_i: [(bool, [u8; 32]); 20])`
- For each created output `j ∈ {0, 1}`: `(out_value_j: u128, out_stealth_pk_j: [u8; 32], out_blinding_j: [u8; 32])`
- Contract value witness: `(attached_value: u128, attached_blinding: [u8; 32])`
- Optional pseudonym witness: `tag_salt: Option<[u8; 32]>`

#### Enforced Winterfell AIR Constraints (Goldilocks `p = 2^64 - 2^32 + 1`, Trace Width 34, Length 1024)
1. **Spend Ownership:** For every input `i`, recompute `stealth_pk_i = Rp64_256(DOM_STEALTH || spend_pk || shared_secret_i || blinding_i)` and `cm_i = Rp64_256(DOM_NOTE_CM || value_i || stealth_pk_i || asset_id || blinding_i)`.
2. **Depth-20 Rescue-Prime Merkle Inclusion:** Walking the 20-level `merkle_path_i` from `cm_i` equals `anchor_root` for every active input (`active_i == 1`); inactive dummy slots enforce `value_i == 0`.
3. **Nullifier Correctness:** `nullifiers[i] == Rp64_256(DOM_NULLIFIER || spend_key || cm_i)`.
4. **Output Commitment Integrity:** For every output `j`, `output_commitments[j] == Rp64_256(DOM_NOTE_CM || out_value_j || out_stealth_pk_j || asset_id || out_blinding_j)`.
5. **128-Bit Range Proofs (No Wrap-Around Inflation):** Every `value_i`, `out_value_j`, `attached_value`, and `fee` is decomposed into boolean-constrained bits and reassembled in `u128` (4 × 32-bit limbs) with zero Goldilocks wrap-around.
6. **Exact Value Conservation:**
   $$\sum_{i=0}^{1} \text{value}_i = \sum_{j=0}^{1} \text{out\_value}_j + \text{attached\_value} + \text{fee}$$
7. **Attached Value & Disclosure Binding:** `attached_value_commitment == Rp64_256(DOM_VAL_CM || attached_value || attached_blinding)`; if `disclosed_value == Some(v)` then `attached_value == v`.
8. **Unforgeable Anonymous `caller_tag`:** `caller_tag == Rp64_256(DOM_CALLER_TAG || spend_key || target_contract || tag_salt)` (scoped when `tag_salt == None`, ephemeral when `tag_salt == Some(r)`).
9. **Transcript Binding:** `ShieldedPublicInputs::digest()` is bound as an AIR public input into the Winterfell Fiat-Shamir transcript, preventing any third-party proof or transaction malleation.

#### Testnet Token & Prover Artifact Provenance (`v0.4.1`)
| Component | Source & Compiler | Size | Digest | Role |
|---|---|---|---|---|
| `fir1-token` (Rust) | `examples/fir1-token` (`rustc` WASI P2) | 17,249 bytes | SHA3-256 `431cb73ed35dc58ff036d582622f05dde122d7fbb1bcaa049286d5491a426ccf` | Live deployed Testnet `tFRC20` faucet contract (immutable; burn-and-claim V5 migration verified in `A06`) |
| `FRC20.for` (Forlica) | `examples/forlica/FRC20.for` (`forc v0.4.1`, with `freeze()`) | 11,351 bytes | SHA3-256 `d5d2901731766f187e8470d48aa65699008358de2227f404ac3359c7942e4a09` | Canonical Forlica FRC-20 reference contract (`freeze()` V5 migration verified in `A06`) |
| `fort_zk.wasm` (Browser Prover) | `crates/fort-zk` (`libfortitude/wasm/fort_zk.wasm`) | 1,369,454 bytes | SHA-256 `6118f14fb52e3d2c25d077f289ff4a4b6629848e2eaec750ece6b85778a7710d` | Client-side Winterfell FRI STARK browser prover (`Chain 4080` V5) |

> **Wallet Privacy Note (`[L-04]`):** Wallets that want to hide leaf indices from untrusted RPC nodes should sync note commitments locally and compute `NoteMerklePath` on-device rather than querying `/note-path/<leaf_index>`.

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

### 4.4 Node Roles, Suggested Hardware Requirements & Network Comparisons (`v0.5+` Draft)

> **Design Separation:** In the proposed **`v0.5.0`** KoalaBear + Poseidon2 architecture (**Testnet Chain `4314`**, Mainnet **Chain `4134`** scheduled for `v1.0.0`), **validators do not need to be provers**. Independent wallets prove locally (~1–2 s), stateless permissionless aggregation workers fold 256- to 1,024-tx batches into compact `~135–148 KB` BLAKE3-256 outer seals (binding `prover_payout` inside the outer seal context hash), and ordinary validators verify each batch seal in **`~2.0–4.2 ms`** alongside ML-DSA finality checks and `fort-vm` execution.

#### Suggested Fortitude Hardware Targets (Proposed — Not Yet Production-Validated Minimums)

| Role | CPU | RAM | Storage | Network | Notes |
|---|---|---|---|---|---|
| **Light Node / Wallet** | 2 cores | 4 GB | 20–50 GB SSD | 10–25 Mbps | Header/certificate sync, local note scanning, client-side blinded leaf proving (`~54 KB` leaf, secrets stay local). |
| **Validator** | 4–8 cores | 16–32 GB | 2–4 TB NVMe | 100 Mbps–1 Gbps | Comparable to an Ethereum home validator: verifies batch seals (`~2–4 ms`), executes `fort-vm` calls, updates SMTs, signs `ML-DSA-65` finality votes. |
| **Archive Node** | 8–16 cores | 32–64 GB | 4–24 TB NVMe | 1 Gbps | Stores full genesis-to-tip verifiable history (`~4.58 GB/M` dense payments in local simulation), erasure-coded `FIP-108` shards, and receipts. |
| **Aggregation / Prover Worker** | 32–64+ cores (ARM64 NEON, x86_64 AVX2/AVX-512, or optional GPU) | 16–64 GB *(CPU-bound; `< 2–4 GB` RSS per shard)* | 100 GB NVMe | 1–10 Gbps | Horizontally scalable stateless proving tier funded by the `20%` `FIP-110` Proof Network pillar + escrowed `prover_fee`s. Local Apple M2 NEON simulation measured **`0.305–0.341 core-s/tx`** (`4.0×–4.5×` faster than Goldilocks `1.38 core-s/tx`); 16-wide x86_64 AVX-512 (`c7i`/`c8i`) and GPU workers are expected well below `0.25 core-s/tx` once directly benchmarked. |
| **RPC Gateway** | 4–8 cores | 16 GB | 2–4 TB NVMe | 1 Gbps | Public rate-limited HTTPS/WSS query edge and ephemeral leaf-proof relay to the proving tier. |

#### Cross-Network Comparison (Throughput, Transaction Size, Daily 1M Tx Storage & Node Hardware)

| Network | Typical Throughput | Typical Tx Size | Daily Size @ 1M Tx / Day | Typical Full / Validator Node Hardware | Privacy & PQ Posture |
|---|---|---|---|---|---|
| **Bitcoin** (L1) | ~7 TPS | ~250–400 B | ~0.25–0.40 GB / day | 2–4 cores, 4–8 GB RAM, 1–2 TB SSD, 25+ Mbps | Transparent · Classical (ECDSA/Schnorr) |
| **Ethereum** (L1) | ~15–30 TPS | ~150–400 B | ~0.15–0.40 GB / day | Home validator: 4–8 cores, 16–32 GB RAM, 2–4 TB NVMe (Archive: 16–32 cores, 64–128 GB RAM, 4–24 TB NVMe) | Transparent · Classical (ECDSA/BLS) |
| **Base** (Typical L2) | ~130–250 TPS *(30d mean ~129, peak ~248)* | ~150–300 B *(+ L1 DA blobs)* | ~0.15–0.30 GB / day *(compressed batch)* | 8–16 cores, 32–64 GB RAM, 4+ TB NVMe, 1 Gbps | Transparent · Classical (L1 DA) |
| **Zcash** (Shielded) | ~6–27 TPS | ~2.5–9.0 KB *(Orchard/Sapling)* | ~2.5–9.0 GB / day | 4–8 cores, 8–16 GB RAM, 500 GB–1 TB SSD | Shielded private pool · Classical curves |
| **Fortitude** (`v0.5` Draft) | **250+ TPS target** *(horizontal provers)* | **`~4.58–4.99 KB`** *(full genesis archive)* | **`~4.58–4.99 GB / day`** *(`< 5 GB/M` gate)* | Validator: 4–8 cores, 16–32 GB RAM, 2–4 TB NVMe · Separate horizontal provers (AVX-512 / NEON / GPU) | **Shielded by default · Post-quantum** (120-bit PQ FRI + ML-DSA/ML-KEM; independent audit pending) |

*Caveats:* Bitcoin, Ethereum, Base, and Zcash rows reflect indicative public ranges. Fortitude's `~4.58 GB/M` (`N = 1,024`) and `~4.99 GB/M` (`N = 256`) figures reflect dense synthetic payment batches before replication, SQLite overhead, sparse blocks, or contract calldata/deployment bytes; full genesis cold replay, AWS AVX-512/Graviton benchmarks, and independent cryptographic review remain mandatory before mainnet `v1.0.0`.

---

## 5. State Layer & Consensus

### 5.1 Transactional Merkleized State (`solid:chain-state`)
- **Data Model:** Key-value storage scoped per contract address (`(contract_addr, key) -> value`), plus a **versioned depth-20 append-only shielded note commitment tree** (`note_root`, `1,048,576` leaves per epoch with `rollover_note_tree_epoch` retaining archived epoch roots permanently so old notes remain spendable across rollover) and spent nullifier set (`nullifier_root`), with atomic snapshots and revert-on-trap semantics.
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
├── fort-state/         # Transactional SMT, versioned depth-20 note tree (epoch rollover), nullifier set, fenced signer WAL, SqliteProvider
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

---

## 8. Security Hardening & Consensus Invariants

Following the Phase 1 security audit, the following hard invariants are enforced across `solid-core`, `fort-crypto`, `fort-state`, `fort-vm`, `fort-node`, and `fort-cli`:

- **Strict Integer-Only Wasm Allow-List (`[M-01]`):** `solid-core` validates every Wasm operator against an explicit integer-only allow-list (default-deny for all floats, SIMD, atomics/threads, exceptions, GC, tail-calls) and validates `ImportSection`, `DataSection`, and `ElementSection` init expressions.
- **Host-Sealed Balance-Checked Contract Payouts (`[C-02]`):** `emit-shielded-output` runs host-side ML-KEM-768 sealing against a verified per-call `payout_budget` (`contract.balance + attached_value`, disabled on shared parallel waves) and deducts total emitted value from `Account.balance` on commit.
- **Runtime `AccessScope` Enforcement (`[C-03]`):** Transactions declaring explicit `read_set` / `write_set` for parallel wave execution are restricted by `TxOverlay` to those exact keys; any undeclared read or write traps and reverts atomically.
- **Upfront Shielded Base-Fee Coverage (`[C-04]`):** Shielded deploys and contract invocations must cover `base_fee * gas_limit` (or static deploy gas) upfront before bytecode compilation or Wasmtime instantiation.
- **RPC & Mempool Hardening (`[H-01]`, `[H-02]`, `[H-05]`):** `fort_produceBlock` is disabled by default on public RPC; `X-Forwarded-For` is only trusted from configured proxy IPs; unregistered `X-API-Key` headers cannot bypass per-IP buckets; streaming `Limited` body reads cap allocations; mempool ingress enforces `MAX_TX_GAS`, size limits, deduplication, capacity caps, and stateless PQ signature/proof verification.
- **Bounded Resources & Canonical Consensus Hashing (`[M-02]`, `[M-03]`, `[M-04]`, `[L-01]`–`[L-03]`):** `NoteCommitmentTree` maintains `O(depth)` cached levels; `known_note_roots` uses a 1,024-block rolling window; on-chain deploys reject raw `.wat` text; public self-calls preserve gas/nonce accounting; secret key material is zeroized on `Drop` and saved with `0600` permissions; P2P handshakes bind `(chain_id, genesis_hash, client_nonce, server_nonce)`; all block/tx/witness/receipt digests use canonical little-endian binary encoding (zero JSON hashing); any future on-disk `.cwasm` cache **MUST** be keyed-MAC authenticated (`SHA3-256(node_secret || engine_version || cwasm_bytes)`) before `deserialize_component`.
- **v0.1.1 Security & Performance Hardening (`[S-01]`–`[S-03]`, `[P-01]`–`[P-06]`):**
  - **Deterministic Consensus Payouts (`[S-02]`):** `emit-shielded-output` uses FIPS 203 deterministic ML-KEM-768 encapsulation (`ML-KEM.Encaps_internal`) seeded from `(tx_hash, contract_address, emit_seq)` so every validator and block replay derives bit-for-bit identical `note_root` and `state_root` (for strong recipient privacy on contract payouts, callers supply fresh one-time recipient keys).
  - **Host Crypto Size Caps & Proportional Fuel (`[S-01]`):** `solid:crypto-pq` caps input buffers at 64 KiB and charges `sha3_256_cost(msg.len())` on top of base ML-DSA / SLH-DSA verification fuel.
  - **Incremental `O(K log N)` Sparse Merkle Tries (`[P-01]`):** `accounts_root`, per-contract `storage_root`, and `nullifier_root` use canonical path-compressed binary SMTs updated incrementally per dirty key (eliminating full-state `O(N log N)` rehashing on every 250–500ms slot).
  - **Shared Wave Snapshots, Prepared SQLite & Linear Scheduling (`[P-02]`–`[P-06]`, `[S-03]`):** `StateSnapshot` shares immutable overlays via `Arc`; `SqliteStateProvider` uses `prepare_cached` without cloning batches; `partition_parallel_waves` runs in linear `O(T * K)` time via inverted conflict indices; `FortNode` uses `O(1)` wire-size estimation and bounded ring history for blocks & receipts; `NoteScanner` expands ML-KEM-768 once and scans notes in parallel via `rayon`.
  - **Network Scalability & Bandwidth Protection (`[N-01]`–`[N-04]`):** `CompactBlockAnnouncement` propagates signed headers + 8-byte short tx IDs (slashing PQ witness gossip >99%); `GET /block/{h}?witnesses=false`, `GET /block-header/{h}`, and `GET /notes?compact=1` enable 30× lighter light-client sync and local on-device Merkle proofs; `max_block_gas` + fee-priority mempool ordering protect 250–500ms slot liveness under congestion; RPC enforces bounded concurrent TCP connections (`max_concurrent_connections`) with 5s HTTP/1 header read timeouts; `P2pTransportChannel` adds replay-protected SHAKE256-CTR + SHA3-256 MAC framing capped at 4 MiB.
  - **v0.1.2 Consensus Upgradeability, Stateless Fargate Root Nodes & FIR1 (`[U-01]`–`[U-04]`):**
    - `BlockHeader` commits to `protocol_version: u32` and `upgrade_signal: Option<u32>` inside canonical binary `signing_digest()` (`fort:blk:hdr:v3:`), paired with a height-gated `ProtocolSchedule` & 2/3 supermajority signaling checks (`upgrade.rs`).
    - Root consensus validators run on low-RAM ECS Fargate (`0.25 vCPU / 512 MiB`, `--role validator --stateless`), with **public RPC disabled**, retaining a bounded 128-block in-memory ring (`max_retained_blocks = 128` for fast warm delta catch-up) while exposing ONLY internal `/sync/*` consensus endpoints and archiving finalized gzip blocks asynchronously (with ack-gated `FORT_ARCHIVE_BACKLOG_DIR` retry & remote `fetch_archived_chain_range` recovery beyond 128 blocks) to a public **Requester-Pays S3 bucket** (`archive.rs`). Validators with persistent SQLite also isolate local signing watermarks in both a dedicated `validator_signer_watermarks` table and an independent `<db>.signer.json` sidecar that survives snapshot imports, restarts, and database replacement (`[P0-02]`).
    - New nodes bootstrap directly via `bootstrap_from_quorum` (`sync.rs`): verifying 2/3+ validator-signed `StateCheckpoint`s, downloading `FullStateSnapshot`, independently recomputing all 4 Merkle roots locally, and immediately mining from `height + 1` without historical block replay.
    - The Chain 4080 deployment profile uses three rate-limited RPC tasks across three zones. Only one task runs the faucet. One verified GitHub account can claim up to **0.5 shielded FORT** and **10 tFRC20** per rolling 24 hours on Chain 4080. Each asset has its own clock. The writer keys the allowance to the numeric GitHub user ID and asset across all recipient addresses, tags and IPs. One submission uses the full allowance for that asset, even when the relay result is uncertain. Native FORT remains shielded-only. The public gateway limits each client to 20 requests per second with a burst of 40 for general RPC, and 10 per minute with a burst of 6 for faucet claims. Each RPC task also caps clients at 40 requests per rolling second. The internal ceiling of 120 across three tasks is subject to the stricter public gateway limits. Fewer ready tasks reduce that ceiling. Clients must respect HTTP 429 and Retry-After. Check the receipt before resubmitting a transaction.
    - An RPC task accepts public traffic only after verified history and a matching quorum head. Independent edge availability and producer takeover require separate tests. The deployment profile alone gives no uptime guarantee.

---

## 9. Mainnet Monetary Policy & Proof-of-Storage Consensus Roadmap (`FIP-100`–`FIP-113`, Draft)

> **Status Note:** Live testnet **`v0.4.6`** (`Chain 4080`, **Protocol V6 shielded-only** with shielded proposer tip / deterministic burn settlement, persistent rotating full-archive historical certificate reconciliation, paged `/finality/list`, explicit `/status` block-range vs checkpoint-height coverage fields, cross-host signer lease fencing, and chunked `O(depth)` historical epoch note witnesses) operates with three pinned trusted validators on EFS-backed single-writer fenced storage and disposable testnet balances that do **not** convert to mainnet `FORT`. At the `v0.4.5` capture, all `30` blocks were present with `13` published checkpoint heights (`3, 10, 20–30`). The specifications below define the **proposed Draft `v0.5` → `v1.0`** economics and permissionless Proof-of-Storage research programme; storage-proof credits, penalties, issuance, storage-weighted consensus, and `FIP-103` fee sponsorship remain disabled / observation-only until independent post-quantum cryptographic, timing, and economic reviews (including open `A09` `299,572+` sector-hours/class & `A10` multi-host WAN/HDD load compliance) are completed.

- **No-ICO, Hard-Capped Supply ([FIP-100](./specs/FIP-100.md), [FIP-101](./specs/FIP-101.md), [FIP-104](./specs/FIP-104.md), [FIP-112](./specs/FIP-112.md)):**
  - Fixed maximum supply of **`100,000,000 FORT`** (`10^18` base units per `FORT`): `60%` (`60M`) protocol validator & storage rewards over 20+ years (4-year halvings starting at `7.5M/yr`), `15%` (`15M`) ecosystem grants, `10%` (`10M`) community adoption & `FIP-103` application fee sponsorship (e.g., Honeypot onboarding without open faucets), `10%` (`10M`) **Grexie Development Treasury**, and `5%` (`5M`) security & research.
  - [Four draft mainnet shielded recipients](./specs/FIP-101-treasuries.json) cover the Grexie, ecosystem, community and security treasuries. On production chain 4134 each vesting contract makes 10% available at genesis and releases the remaining 90% linearly over ten years of block timestamps. Grexie controls grants and sponsorship. Chain 4314 is reserved for the final testnet. Chain 4080 remains the current testnet. Use full `forts1:` addresses for payments. Short `fort1` IDs are for display only.
  - No protocol ICO or investor mint. Grexie’s proposed private sale is limited to 400,000 FORT from its own initial 1,000,000 FORT after release. The other treasuries, vesting and supply ceiling are unchanged.
  - The FIP-100 draft fixes fees at 0.00000005 FORT per shielded transfer and 0.0000001 FORT per simple call. A 65,536-byte deployment costs 0.000000315536 FORT. No exchange rate enters the calculation. Use `GET /economics/preview` for draft targets. Testnet V6 still uses the FIP-1559 gas rule. Tips are shielded or burned. The proposed validator emission split is separate.
- **Permissionless Proof of Storage + Fast BFT Finality ([FIP-102](./specs/FIP-102.md), [FIP-105](./specs/FIP-105.md)–[FIP-111](./specs/FIP-111.md), [FIP-113](./specs/FIP-113.md)):**
  - Zero initial `FORT` required to validate (`FIP-102`): operators commit standardized **`32 GiB`** sectors (`Reserved Capacity` atomically replaceable by `Archive Capacity` containing `6`-of-`10` erasure-coded historical blocks, ZK-STARK witnesses, receipts, snapshots, bytecode, encrypted notes, nullifiers, and finality certificates per `FIP-108`).
  - Three working cryptographic layers (`FIP-105`–`FIP-107`, `FIP-113`): post-quantum-compatible **Proof of Replication (`PoRep`)**, asynchronous recurring **Proof of Spacetime (`PoSt`)**, and beacon-audited **Proof of Retrievability (`PoR`)**—decoupled from the `300–500 ms` rotating `100`-seat BFT finality cycle (`> 2/3` uniform `1×` per-GiB voting weight, `< 1/3` Byzantine safety, `FIP-109`).
  - **Shielded Validator & Proof Network Rewards (`FIP-110`):** Paid directly into `forts1:...` shielded notes across five pillars inside the capped `60M` pool (`30%` sustained storage capacity, `25%` useful archive preservation, **`20%` permissionless Proof Network aggregate seals** with anti-front-running `prover_payout` binding, `15%` BFT consensus participation, `10%` verified retrieval; illustrative archive reward multipliers `1×` / `1.25×` / `1.5×` from a capped budget; `7`-day initial reward maturity; `FIP-111` fault suspension & automatic shard reassignment).
  - **Programmable Shielded Contracts & Upgradeability (`FIP-114`, `FIP-1967`):** Draft `FIP-114` exposes fuel-metered `poseidon2` and `zk.verify` host primitives in Forlica at `v0.5.0` (Level 1), opt-in `shielded external` circuits folded by the Proof Network with higher gas and weight-metered `prover_fee`s at `v0.5.1` (Level 2), and post-`v1.0` full private contract state (Level 3). Draft `FIP-1967` specifies EIP-1967 / UUPS-style deterministic `delegate-call` proxying with canonical `SHA3-256` storage slots and opt-in immutability locks (excluding immutable `FIP-101` vesting contracts).
  - **Staged Rollout:** `v0.5` distributed archive & retrieval → `v0.6` storage commitments & proof evaluation → `v0.7` testnet storage rewards & simulations → `v0.8` observation-mode committee selection → `v0.9` permissionless trials & independent PQ/consensus audit → `v1.0` mainnet.


### Checkpoint reporting in the review build

The certificate count and endpoints describe the local index, including entries beyond the first 1,000 heights. An empty index has null endpoints. The reconciliation field reports the greatest endpoint of a peer height page checked against the local index. Zero means no nonempty page has been confirmed. It can lag finality and does not imply a certificate at every height. Use the paged list to inspect sparse coverage. Archive history and certificate coverage are independent.
