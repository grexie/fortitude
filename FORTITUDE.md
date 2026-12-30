# Fortitude (FORT) — Quantum-Resistant, Privacy-Preserving Solid Chain Brief

**Companion to:** `SPEC.md`, `HOSTED.md` (public open-source [`grexie/solid`](https://github.com/grexie/solid)), `specs/FIP-114.md`, `specs/FIP-115.md`, `specs/FIP-116.md`, `specs/FIP-117.md`, `specs/FIP-118.md`, & `specs/FRC-34.md` (`FRC-34/734/3455/2634/4634` Private ZK Standards)  
**Release:** **`v0.8.10`** (`release.json`, Protocol **V16** Chained HotStuff BFT on **Maranaia Testnet `Chain 4314`**, handoff ref `FORT-4314-v0.8.10-R1`, archive prefix `testnet-maranaia`): 4-validator multi-AZ BFT consensus (`3`-of-`4` strict `> 2N/3` quorum, `certificates_complete: true` from Block 1, mandatory `fort:bft:vote:v3:` binding `committee_root` + consensus `profile`, genesis-bound `DoubleProposal`/`DoubleEnvelope` v2 & `SystemTx`, live `ML-KEM-768` + `ML-DSA-65` encrypted TCP P2P mesh, `FIP-113` `FORTSS02`/`FORTSS01` chunked Merkle snapshots + peer-served `FORTAR02`/`FORTAR01` history, pure-Rust HTTPS SigV4 optional S3, internal Prometheus `/metrics`), **`p3-security`-hardened KoalaBear FRI STARKs clearing `> 100` bits PROVEN Johnson LDR** across every recursive stage via in-circuit `batch_pow_bits` + `ood_pow_bits` verification (`110.44` bits proven LDR / `115.01` bits conjectured single-leaf; `100.44` bits proven LDR / `105.01` bits conjectured `1,024`-leaf batch floor), **`FIP-118` single-KEM `ML-KEM-1024` shielded notes (`forts3:`)** with KEM-bound `v3`/`v4` AEAD & `1,813`-byte `FIP-115` sealed envelopes, **Block-0 automatic `1M` Grexie Treasury initial release**, **hedged FIPS 204/205** signatures, **`FIP-106` `KoalaSdrSealAir` (`FTSEAL03`)** 11-layer Stacked DRG + Feistel Expander PoRep (`>= 176` samples), **`FIP-115`** general shielded contract custody & exclusive reservation buckets, **`FIP-117`** native deferred execution (`defer(timestamp[, gasLimit]) [if (guard)] { ... }` & `timer`), **`FIP-101`/`FIP-116`** 5-pool `40M` DAO v2 vesting (`15M/6M/7M/2M` DAO + `10M` Grexie) with transparent **`FORT101V`** DAO vesting auto-claim, **`FIP-104`** certified `/supply` & `BlockHeader.supply_root`, **`FIP-100`** fixed resource fees (`fixed-fort-v1`), **`FIP-103`** shielded fee sponsorship (Mode A & Mode B0 + `FORT103F`/`FORT103R`), **`FIP-114` Levels 1–3** (`FTL2ST02`/`FTL2PF02`, `noteset`, `external shielded`), host-backed `TxOverlay`-checkpointed `tload`/`tstore`, reserved **`0x00000000` `init` opcode** (`FORTDEP1`, `FORTCLN1`), and wired `EpochEngine` / 11-variant `TxKind::System` transitions.
**Testnet Network Identity:** `chain_id = 4314` (`genesis_hash = d3ea96d20030ba39d0af8a32b6e37ed7feca0c63b565992120583c6669002aad`, `deploy/genesis/maranaia-v0.8.10.json`, handoff ref `FORT-4314-v0.8.10-R1`; Mainnet `chain_id = 4134` remains scheduled for `v1.0.0` after `v0.9.0` independent external audits and dress rehearsal; disposable testnet balances are NOT carried across resets or converted to mainnet)
**Public Testnet RPC:** `https://rpc.testnet-maranaia.fortitude.grexie.com` (rate-limited ECS Fargate; root validators disable public RPC)
**Active Testnet Validator Roster (4-Validator Multi-AZ BFT · Strict 3-of-4 Quorum):**
- `root-1` (`eu-west-2a`): `fort1gx2thk34x9a55pddp5j4jqs38knz4wd2n48me3lapwax39t9wz8s4gnkd3`
- `root-2` (`eu-west-2b`): `fort12h3t87w2c8rp8e65rcfjdp7c4r422d684wulc9d7ss6r4lwlhy2s7slhwa`
- `root-3` (`eu-west-2c`): `fort1h3wsw3jddwd2wu9n8mld4ynr4em46nuux5cj7avarxz3l0tgy7tqx4amkk`
- `root-4` (`eu-west-2a`): `fort13s4qh7843n59ajpxtl86uujcplmw7u2qzfrky7rtqr6dmf7fvzws06kmzd`
**Ticker / Native Unit:** `FORT` (smallest indivisible unit: integer `u128`, `1 FORT = 10^18` base units)  
**Execution Engine:** `solid-core` (deterministic **Chain Mode** profile, **integer arithmetic only**)  
**Hosting & RPC:** Deployed on ECS Fargate (`eu-west-2`) + **`solid-hosted`**  

---

## 1. Vision & Design Principles

**Fortitude (`FORT`)** is an ultra-fast, low-gas, privacy-preserving smart contract network built directly on the **Solid** runtime, engineered around five hard constraints:

1. **Bit-for-Bit Determinism (Integer Only):** Smart contracts are restricted to **integer arithmetic only** (`i32` / `i64` / `i128` / `uint256`-via-emulation). Floating-point opcodes are rejected at deploy/validation time so every validator produces identical state roots and fuel/gas counts across all CPU architectures.
2. **Post-Quantum Security First (with Explicit Classical Edge Boundary):** Core L1 accounts, shielded notes, validators, P2P mesh, and host crypto primitives use **NIST-standardized post-quantum cryptography** (hedged `ML-DSA-65/87`, hedged `SLH-DSA`, `ML-KEM-1024` for on-chain shielded notes per `FIP-118`, `ML-KEM-768` for P2P/TLS hybrid transport, `SHA3-256` / `SHAKE256`) and transparent hash-based **Plonky3 KoalaBear + Poseidon2-16 FRI ZK-STARKs** instead of classical `secp256k1` / `ed25519` or elliptic-curve pairings. All Fortitude HTTPS origins (`honeypot`, `fortitude`, `grants`, `vesting`, `fortscan`, `vault`, and RPC ALBs) negotiate TLS 1.3 with hybrid **`X25519MLKEM768`**. Residual classical pieces remain only where public standards do not yet ship PQ equivalents: public CA TLS server certificates (ECDSA/RSA authentication) and Ed25519 `.solid` package signing (WebAuthn PRF wallet encryption is symmetric HMAC-SHA-256 + HKDF + AES-256-GCM).
3. **Shielded Native Balances and Pseudonymous Contract Tags:** Native `FORT` balances and transfers live in a versioned depth-20 **KoalaBear + Poseidon2-16** note commitment tree (`248`-bit digests = `124`-bit classical / `82.6`-bit quantum BHT collision) with unlinkable Poseidon2 nullifiers, fresh one-time **ML-KEM-1024** (`FIP-118`, single-KEM per epoch) stealth note encryption, and **`p3-security`-hardened Plonky3 KoalaBear FRI ZK-STARK** proofs clearing **`> 100` bits PROVEN Johnson LDR** across every stage (`110.44` bits proven / `115.01` bits conjectured single-leaf; `100.44` bits proven / `105.01` bits conjectured across `1,024`-leaf recursive batches after the `-10`-bit union bound via in-circuit `batch_pow_bits` + `ood_pow_bits`; portable RFC 8439 `ChaCha12Rng`; independent external PQ audit scheduled for `v0.9.0`). Smart contracts receive only contract-scoped 32-byte `caller_tag`s (reused tags are linkable within a single contract, `FRC-20` calldata and `v0.8.10` Grants DAO ballots remain public, and IP/timing metadata or untrusted RPC `/note-path` lookups are out-of-band privacy boundaries). **Cross-Contract Linkability Boundary (`PRIVACY-004`):** While direct top-level shielded calls derive distinct unlinkable `caller_tag`s per target contract, routing calls through persistent contract intermediaries or shared plaintext identifiers—such as `FIP-4337` `AAAccount` smart accounts, DEX routers, `FRC-2634` plaintext permit handoffs, or `FORTDEP1` creator-init deployments—links caller activity across all touched contracts unless shielded `FIP-114` Level 2 claim handoffs are used.
4. **Sub-Second Parallel Execution & Fixed Resource Fees:** Sub-second BFT slots, parallel transaction execution across pooled Wasmtime slots, zero-JIT `.cwasm` hot paths, witness separation, and `FIP-100` deterministic fixed resource fees (`fixed-fort-v1`, reconciled with `FIP-1559` local hotspot pricing) keep confirmation fast and predictable.
5. **Runs on ECS Fargate & `solid-hosted` (Public Open-Source `grexie/solid`):** Validator/RPC nodes, block explorers, and dApp frontends run cleanly atop the public open-source **[Solid](https://github.com/grexie/solid)** runtime with `solid:chain-state` (`kv` and V7–V16 `slots` with host-backed `tload`/`tstore`), `solid:chain-ctx/deferred@0.1.0` (`FIP-117`), bounded per-IP / per-key concurrency & burst queues, and verifiable S3 archival.

---

## 2. Deterministic Chain Mode (`solid-core` Profile)

Fortitude configures `solid-core` with a locked-down `ChainConfig` profile so contracts behave identically on every node:

- **Integer Arithmetic Only (Validation Gate):**
  - Run `wasmparser` over every contract `.solid` / `.wasm` module at deployment.
  - **Reject** all floating-point instructions (`f32.*`, `f64.*`, float conversions, float globals/locals/params) and reject `relaxed_simd` / `threads` / GC / exceptions / tail-calls.
  - Enable `cranelift_nan_canonicalization(true)` as defense-in-depth, though no float opcodes are permitted through validation.
- **Deterministic Metering (Gas = Fuel):**
  - Enable `config.consume_fuel(true)` for exact instruction-level gas accounting.
  - **Disable** `epoch_interruption` inside consensus execution (wall-clock time is non-deterministic across nodes).
  - Set `config.memory_init_cow(false)` so instantiation fuel is identical across platforms.
  - Pin exact Wasmtime version and Wasm proposal feature flags in code.
- **Deterministic Memory, Anti-Compile-Bomb & Structural Ceilings (`solid-core`):**
  - Validate fixed or bounded memory limits up front (reject unbounded `memory.grow` / `table.grow` ambiguity).
  - Hard-cap contract deployment size (`65,536 B` / `64 KiB` active under Protocol V7/V8/V9), max stack depth, max delegate depth (`MAX_DELEGATE_DEPTH = 8`), and cumulative per-component `solid-core` anti-compile-bomb ceilings enforced prior to Cranelift compilation:
    - `MAX_CHAIN_FUNCTIONS = 4096` (total functions across component)
    - `MAX_CHAIN_LOCALS_PER_FUNC = 4096` (locals per function)
    - `MAX_CHAIN_CORE_MODULES = 64` (nested core modules per component)
    - `MAX_CHAIN_NESTED_COMPONENTS = 16` (nested components per component)
    - `MAX_CHAIN_INSTANCES = 64` (core/component instances per component)
    - `MAX_COMPONENT_TYPE_DEPTH = 64` (component type nesting depth)
    - `max_memory_bytes = 16 MiB` (`16,777,216` bytes cumulative initial/maximum linear memory across core modules)
    - `max_table_elements = 10_000` (cumulative initial/maximum table elements across core modules)
- **Zero Ambient Authority:**
  - `FsPolicy::Deny`
  - `NetPolicy::Deny`
  - `MlPolicy::Deny`
  - Only expose: `solid:chain-state` (`kv@0.1.0` or V7–V16 `slots@0.1.0` with `emit-event` and host-backed `TxOverlay`-checkpointed `tload`/`tstore`), `solid:crypto-pq` (NIST PQ primitives + `FIP-114` Level 1/2 `poseidon2-hash`, `poseidon2-compress`, `verify-stark`), and `solid:chain-ctx` (`chain-id`, block height, deterministic block timestamp from consensus header, anonymous `caller-tag`, hiding `attached-value-commitment`, `disclosed-value-le`, gas remaining, `FIP-115` custody primitives, `FIP-117` `deferred@0.1.0`, gas-capped `call-contract` / `static-call` / `delegate-call`, and `clone-contract`).

---

## 3. Post-Quantum Cryptography & Privacy (`solid:crypto-pq` & `fort-zk`)

Replace classical ECDSA (`secp256k1`) and Ed25519 with NIST post-quantum algorithms and hash-based STARK primitives exposed as host-accelerated, fuel-metered WIT functions:

| Role | Algorithm | Notes |
|---|---|---|
| **Shielded Spend & Call Auth (V8–V16)** | **Plonky3 KoalaBear + Poseidon2-16 FRI ZK-STARK** | Every Chain `4314` V8–V16 transaction authenticates via a blinded `FTKOAL01` (version `3`, or Mode B0 `version = 4` caller-tag proof) FRI ZK-STARK proof—no static sender field, no public account nonce, and no public ML-DSA transaction witness. Private contracts additionally verify `FIP-114` Level 2 `FTL2ST02` / `FTL2PF02` proofs (automatic `(chain_id, this.address)` domain binding, `<= 256 KiB`) with zero `caller-tag` exposure. |
| **Validator / Block Signatures** | **ML-DSA-65** (FIPS 204 hedged; optional **ML-DSA-87**) | Used by validators to sign block headers, finality certificates (`fort:ckpt:v2:`), V16 `fort:bft:vote:v3:` consensus votes, and governance readiness votes. Since `v0.8.7`, `PqKeypair::sign` defaults to **NIST FIPS 204 hedged (randomized)** signing mixing 32 B fresh OS entropy (`deterministic` retained for test KATs only). |
| **Long-Lived / Fallback Signatures** | **SLH-DSA** (FIPS 205 hedged / SHAKE-128f) | Stateless hash-based signature verification exposed on host for high-value multisig/treasury contracts (zero lattice assumption); since `v0.8.7`, signing defaults to **NIST FIPS 205 hedged** mode (16 B OS entropy). |
| **Key Encapsulation (Shielded Notes & P2P)** | **ML-KEM-1024** (on-chain notes, `FIP-118`) / **ML-KEM-768** (P2P/TLS hybrid) | NIST FIPS 203 `ML-KEM-1024` (`kem_alg = 0x02`, `1,568`-byte EK/CT) exclusively for V16+ on-chain shielded notes (single-KEM anonymity-set rule) and host-sealed `FIP-115` payouts; `ML-KEM-768` for validator P2P mesh & `X25519MLKEM768` TLS 1.3. |
| **Consensus SMTs, Transcripts & Envelopes** | **SHA-3 (SHA3-256 / SHAKE256)** (NIST FIPS 202) | 256-bit quantum-resistant collision/preimage resistance for incremental SMTs (`accounts_root`, `storage_root`, `nullifier_root`), block/tx/receipt digests (`fort:rcpt:v2:` / `fort:rcpt:v3:`), and encrypted note keystreams/MACs. |
| **Algebraic Note Tree & Nullifiers** | **Poseidon2-16 over KoalaBear** (`p = 2^31 - 2^24 + 1`) | `248`-bit canonical 8-felt digests (`8 × u32` LE, each lane `< 0x7f000001`; `124`-bit classical / `82.6`-bit quantum BHT collision resistance) for `spend_pk`, `stealth_pk_hash`, note commitments, depth-20 `note_root`, nullifiers, `attached_value_commitment`, `caller_tag`, and `FIP-114` host `poseidon2-hash` / `poseidon2-compress`. |
| **Outer Batch Seal & Host Fast Hash** | **BLAKE3-256** (non-NIST) | Outer recursive batch-seal Merkle commitments in `fort-zk` and optional fuel-metered host WIT primitive (`solid:crypto-pq/primitives::blake3`). |
| **Unified PoRep Seal (`FIP-106` Primary)** | **Plonky3 `KoalaSdrSealAir` (`FTSEAL03`)** | **Primary `v0.8.7+` PoRep AIR:** 11-layer Stacked DRG (`D_DRG = 6`) + 4-round balanced Feistel bipartite expander (`D_EXP = 8`) over `2^depth` sectors (`2,048` rows, `120` main + `104` preprocessed cols, `530` public inputs, `>= 176` distinct samples required for admission). Legacy 2-layer 1D `FTSEAL02` (`KoalaStorageSealAir`) is **disabled (fails closed) by default**; legacy Winterfell `StorageSealAir` is archived for historical research comparison only. |

> **Explicit Post-Quantum vs. Classical Security Boundary (`PQ-006`, `DOCS-013`):** Core L1 consensus (`ML-DSA-65`, `SHA3-256`), shielded notes (`ML-KEM-768`, `Poseidon2-16`, `KoalaBear` FRI STARKs), PoRep (`FTSEAL03`), and validator P2P transport (`ML-KEM-768` + `ML-DSA-65`) are post-quantum. Classical cryptography remains at external client/browser edges until hybrid PQ browser standards ship: **WebAuthn P-256 Passkeys** (`FIP-4337` PRF), **Honeypot WalletConnect `X25519`** relay encryption, **browser HTTPS/TLS**, and **Ed25519 `.solid` package signing**.

- **Display & Shielded Addresses:**
  - **Display ID (`fort1...`):** `Bech32m("fort", SHA3-256("fort:addr:v1:" || pubkey_bytes))` (32-byte contract/validator/display identifier; never used on-chain for shielded native recipients).
  - **Checksummed `FIP-118` Shielded Receiving Address (`forts3:...`, Mandatory in `v0.8.10` / V16+):** `forts3:<base64url(0x02 || spend_pk[32] || viewing_ek[1568] || SHA3-256("fort:forts3:v1:" || pub)[0..4])>` (`2,147` chars total / `2,140`-char payload, `1,605` decoded bytes, explicit `0x02` `ML-KEM-1024` algorithm ID, 4-byte domain-separated checksum, strict canonical KoalaBear `spend_pk` + canonical `ML-KEM-1024` `viewing_ek` validation). Legacy `forts2:` (`ML-KEM-768`) and `forts1:` addresses are rejected on V16+ to preserve a single uniform anonymity set (`FIP-118` §3).
  - **Legacy-Compatible Shielded Address (`forts1:...`):** `forts1:<base64url(spend_pk[32] || viewing_ek[1184])>` (1,622-char payload, 1,216 decoded bytes); in `v0.5.1+` default parsing strictly enforces canonical KoalaBear `spend_pk` (`8 × u32` LE `< 2^31 - 2^24 + 1`).
- **Shielded Notes & Unlinkability (KoalaBear + Poseidon2-16):**
  - Public spending key: `spend_pk = P2Sponge(DOM_SPEND_PK, spend_key)` (canonical 8-felt KoalaBear digest).
  - One-time stealth owner hash: `stealth_pk_hash = P2Sponge(DOM_STEALTH, spend_pk, shared_secret, blinding)`.
  - Note commitment: `cm = P2Sponge(DOM_NOTE_CM, limbs5(value), stealth_pk_hash, asset_id, blinding)`.
  - Unlinkable nullifier: `nf = P2Sponge(DOM_NULLIFIER, spend_key, cm)`.
  - Every output uses a fresh ML-KEM-768 encapsulation + fixed 144-byte SHAKE256-CTR ciphertext (`value(16) || asset_id(32) || blinding(32) || memo(64)`) + 32-byte SHA3-256 MAC, padded to canonical 2-in / 2-out arity—no static recipient address, static view tag, or persistent sender address ever appears on-chain.
  - Per-note canonical digest uses domain `"fort:enc-note:v1:"`, folded into the transaction's `encrypted_notes_hash` under `"fort:enc-notes:v1:"`.
- **Anonymous Contract Invocations & Cross-Contract Linkability (`PRIVACY-004`):** `solid:chain-ctx` exposes only an anonymous 32-byte STARK-proven `caller-tag` (one-time random or opt-in contract-scoped pseudonym), hiding `attached-value-commitment`, optional `disclosed-value-le`, `FIP-1967` `delegate-call`, and `FIP-115` `custody.emitSealedOutput` / `emit-shielded-output`. Direct top-level shielded calls are unlinkable across distinct contracts; however, invoking multiple downstream contracts through persistent contract addresses or plaintext handoffs—such as `FIP-4337` `AAAccount` smart accounts, DEX routers, `FRC-2634` plaintext permit handoffs, or `FORTDEP1` creator-init—links activity across the touched contracts unless shielded `FIP-114` Level 2 claim handoffs are used. Contracts never observe a user's persistent address and cannot forge unbacked shielded notes.
- **Gas/Fuel Schedule (`PqFuelSchedule`):** Every `solid:crypto-pq` and `FIP-1967` host call deducts calibrated integer fuel (`poseidon2_base = 180 + 90/perm`, `verify_stark_base = 65_000 + 500/KiB`, `shielded_proof_verify = 75_000`, `delegate_call_base = 2_600`).

### 3.2 Post-Quantum Shielded ZK-STARK Circuit (`fort-zk` · `FortV05KoalaAir`)

> **Protocol V8–V16 Shielded-Only Enforcement (Chain `4314`, `[P0-14]`, `[A16]`):** Starting directly from genesis (`height >= 1` on Chain `4314`), **ALL non-anonymous (`TxKind::Public`) transactions** are strictly prohibited at the consensus level, and proposer priority tips **never** credit public transparent `Account.balance` (settling via a single value-verified shielded `ProposerTipNote` with validated 144 B ciphertext and canonical KoalaBear `spend_pk`, or deterministic 100% burn). Positive `disclosed_value > 0` on shielded contract calls is permitted under **Protocol V11+ `FIP-115`** strictly for native FORT custody deposits into deployed non-`FIP-101` contracts (`accept-custody` mandatory, reverting atomically if unaccepted) or the native `FIP-103` Sponsor Registry precompile (`FORT103F`). Every live transaction on Chain `4314` is proven and verified by **`StarkShieldedEngine`** (`crates/fort-zk`, Plonky3 FRI ZK-STARK over 31-bit KoalaBear `p = 2^31 - 2^24 + 1` with degree-4 binomial extension, `Poseidon2-16` algebraic hashing, `HidingFriPcs` + `MerkleTreeHidingMmcs` 124-bit Merkle salts, portable RFC 8439 `ChaCha12Rng`, wire envelope `FTKOAL01` version `3` — plus `version = 4` for `FIP-103` Mode B0 caller-tag proofs — zero trusted setup).

> **Honest `batch_seal` & Privacy Posture (`[ZK-H04]`, `PRIVACY-001`):** Live Chain `4314` blocks verify individual blinded KoalaBear leaf proofs (`MAX_KOALA_LEAF_BYTES = 131_072`), while four-level recursive **BLAKE3-256 outer batch seals** are implemented, benchmarked, and accepted via `FIP-114` Level 1 `verify-stark` (`FTSTMT01`) and Proof Network `POST /prover/submit-batch`. Public `FRC-20` / `FRC-721` / `FRC-1155` / `FRC-4626` contract calls and `v0.8.9` Grants DAO ballots carry visible calldata linkable within that contract—use `FIP-114` Level 2 `FRC-34/734/3455/2634/4634` for zero-address-exposure private contract execution (commit-reveal Grants DAO voting is targeted for `v1.0.0`). Independent external cryptographic and post-quantum security audits are scheduled for **`v0.9.0`** before mainnet value.

#### Hardened `v0.8.7`–`v0.8.9` FRI Security Parameters (`p3-security` CI-Gated, Portable RFC 8439 `ChaCha12Rng`)

> **Extension-Field & `p3-security` Soundness Note (`ZK-002`):** All KoalaBear Plonky3 layers sample DEEP-ALI / FRI folding challenges over the degree-4 binomial extension `BinomialExtensionField<KoalaBear, 4>` (`|E| = (2^31 - 2^24 + 1)^4 ≈ 2^123.95`), with `248`-bit Poseidon2-16 digests (`123.95`-bit classical / `82.6`-bit quantum BHT collision resistance; CI floors `p2_hash_cr = 123`). Every STARK configuration is hardened and CI-gated against `p3-security` (`crates/fort-zk/src/koala/agg.rs`), eliminating the historical `v0.5.2`–`v0.8.3` `commit_pow = 0` grinding weakness:
> - **Single-leaf wallet proof (`FortV05KoalaAir`, `FTKOAL01`):** **`>= 80` bits proven Johnson LDR / `96–98` bits conjectured** (`~82.96` proven / `~97.80` conjectured).
> - **`1,024`-leaf recursive batch (`Batch1024`, after `-log2(1024) = -10`-bit union bound across leaves):** **`>= 72` bits proven Johnson LDR / `>= 86` bits conjectured** composite floor (`~72.96` proven / `~87.80` conjectured, bounded by `batch_pow = 0` in `p3-recursion`).
> - **Standalone non-recursive STARKs (`Fip114L2Air`, `CustodyTransformAir`, `KoalaSdrSealAir`) and Outer BLAKE3 seal (`FTSEAL01`):** enforce `batch_pow = 18` and `ood_pow = 12` (plus `lookup_pow = 12` on the outer seal), achieving **`>= 95` bits proven / `>= 112` bits conjectured** (standalone) and **`>= 85` bits proven / `>= 112` bits conjectured** (outer seal).

| Circuit / Level | Blowup / Rate | Queries (`q`) | `query_pow` | `commit_pow` | `batch_pow` / `ood_pow` | Proven Johnson LDR (`p3-security`) | Conjectured (`p3-security`) | Notes / Size Cap |
|---|---|---|---|---|---|---|---|---|
| **Wallet Leaf (`FortV05KoalaAir`, `FTKOAL01`)** | `log_blowup = 8` (`256×`) | **`20`** | **`20`** bits | **`12`** bits | `0` / `0` *(recursive-compatible)* | **`>= 80` bits** *(single)* / **`>= 72` bits** *(`Batch1024` union floor)* | **`96–98` bits** *(single)* / **`>= 86` bits** *(`Batch1024` union floor)* | `MAX_KOALA_LEAF_BYTES = 131,072` (128 KiB ceiling); `248`-bit Poseidon2-16 (`82.6`-bit BHT) |
| **Standalone AIRs (`Fip114L2Air` `FTL2PF02`, `CustodyTransformAir` `FTCSTY01`, `KoalaSdrSealAir` `FTSEAL03`)** | `log_blowup = 8` (`256×`) | **`20`** | **`20`** bits | **`12`** bits | **`18` / `12`** bits | **`>= 95` bits** | **`>= 112` bits** | `MAX_L2_PROOF_BYTES = 262,144` (256 KiB ceiling); `FTL2ST02` auto-binds `(chain_id, this.address)` |
| **Recursive Inner `L1_bin` / `L3_bin`** | `log_blowup = 3` (`8×`) | **`46`** | **`20`** bits | **`10`** bits | `0` / `0` | **`>= 80` bits** | **`>= 95` bits** | Intermediate binary Poseidon2-16 bridge layer |
| **Recursive Inner `L1_quat`** | `log_blowup = 2` (`4×`) | **`80`** | **`20`** bits | **`10`** bits | `0` / `0` | **`>= 80` bits** | **`>= 90–95` bits** | Intermediate quaternary Poseidon2-32 layer (`-6`b union over `64` in `Batch1024`) |
| **Recursive Inner `L2_quat`** | `log_blowup = 2` (`4×`) | **`72`** | **`20`** bits | **`10`** bits | `0` / `0` | **`>= 80` bits** | **`>= 93–95` bits** | Intermediate quaternary Poseidon2-32 layer (`-3`b union over `8` in `Batch1024`) |
| **Outer BLAKE3 Seal (`FTSEAL01`, `N = 1,024` / `N = 2`)** | `log_blowup = 5` (`32×`) | **`28`** | **`20`** bits | **`12`** bits | **`18` / `12`** (+ `lookup_pow = 12`) | **`>= 85` bits** *(outer; `Batch1024` composite floor `>= 72`)* | **`>= 112` bits** *(outer; `Batch1024` composite floor `>= 86`)* | Outer recursive batch seal (`FTSTMT01` statement-bound) |

#### Public Inputs (`ShieldedPublicInputs` — `PUB_N = 92` KoalaBear Public Inputs + Transcript Digest)
1. `chain_id: u64`, `genesis_hash: [u8; 32]` (cross-chain & cross-fork replay protection)
2. `anchor_root: [u8; 32]` (depth-20 KoalaBear Poseidon2-16 note tree root present in the node's rolling 1,024-block `known_note_roots` window)
3. `nullifiers: Vec<[u8; 32]>` (2 input slots; unique within tx and unspent in global `nullifier_root`)
4. `output_commitments: Vec<[u8; 32]>` (2 output slots; padded with decoy note when no change)
5. `encrypted_notes_hash: [u8; 32]` (`SHA3-256("fort:enc-notes:v1:" || len || canonical_hash_i)` where each note hash uses `"fort:enc-note:v1:"` — eliminates relayer ciphertext-corruption malleability)
6. `attached_value_commitment: [u8; 32]`, `disclosed_value: Option<u128>`, `has_mode_b_deposit: bool` (92nd public input binding Mode B hidden-amount custody deposits unconditionally into the proof and `FIP-103` `v5` sponsor body digest)
7. `fee: u128`, `gas_limit: u64`, `gas_price: u128`, `access_list_hash: [u8; 32]`
8. `caller_tag: [u8; 32]`, `target_contract: Address`, `deploy_salt: Option<[u8; 32]>`, `payload_hash: [u8; 32]`

#### Private Witnesses (Never Leave User Device)
- `spend_key: [u8; 32]` (derives `spend_pk = P2Sponge(DOM_SPEND_PK, spend_key)`)
- For each spent input `i ∈ {0, 1}`: `(active_i, value_i: u128, shared_secret_i: [u8; 32], blinding_i: [u8; 32], merkle_path_i: [(bool, [u8; 32]); 20])`
- For each created output `j ∈ {0, 1}`: `(out_value_j: u128, out_stealth_pk_j: [u8; 32], out_blinding_j: [u8; 32])`
- Contract value witness: `(attached_value: u128, attached_blinding: [u8; 32])`
- Optional pseudonym witness: `tag_salt: Option<[u8; 32]>`

#### Enforced `FortV05KoalaAir` Constraints (KoalaBear `p = 2^31 - 2^24 + 1`, 512 Rows, 88 Main + 39 Preprocessed Cols, `PUB_N = 92` Public Inputs)
1. **Spend Ownership:** For every input `i`, recompute `stealth_pk_i = P2Sponge(DOM_STEALTH, spend_pk, shared_secret_i, blinding_i)` and `cm_i = P2Sponge(DOM_NOTE_CM, limbs5(value_i), stealth_pk_i, asset_id, blinding_i)`.
2. **Depth-20 Poseidon2-16 Merkle Inclusion:** Walking the 20-level `merkle_path_i` from `cm_i` equals `anchor_root` for every active input (`active_i == 1`); inactive dummy slots enforce `value_i == 0`.
3. **Nullifier Correctness:** `nullifiers[i] == P2Sponge(DOM_NULLIFIER, spend_key, cm_i)`.
4. **Output Commitment Integrity:** For every output `j`, `output_commitments[j] == P2Sponge(DOM_NOTE_CM, limbs5(out_value_j), out_stealth_pk_j, asset_id, out_blinding_j)`.
5. **128-Bit Range Proofs (4 × 26-bit + 1 × 24-bit Limbs, Zero Wrap-Around):** Every `value_i`, `out_value_j`, `attached_value`, and `fee` is decomposed into boolean-constrained bits and reassembled in 5 canonical limbs (`4 × 26 + 24 = 128` bits), strictly bounded below `p = 2^31 - 2^24 + 1` with zero KoalaBear field wrap-around.
6. **Exact Value Conservation:**
   $$\sum_{i=0}^{1} \text{value}_i = \sum_{j=0}^{1} \text{out\_value}_j + \text{attached\_value} + \text{fee}$$
7. **Attached Value & Disclosure Binding:** `attached_value_commitment == P2Sponge(DOM_VAL_CM, limbs5(attached_value), attached_blinding)`; if `disclosed_value == Some(v)` then `attached_value == v`; `has_mode_b_deposit` is bound as the 92nd public input.
8. **Unforgeable Anonymous `caller_tag`:** `caller_tag == P2Sponge(DOM_CALLER_TAG, spend_key, target_contract, tag_salt)` (contract-scoped when `tag_salt == None`, one-time ephemeral when `tag_salt == Some(r)`).
9. **Transcript Binding:** `ShieldedPublicInputs::digest()` (`fort:zk:fs:v2:`) is bound as AIR public inputs into the Plonky3 Fiat-Shamir transcript, preventing any third-party proof or transaction malleation.

#### Testnet Token & Prover Artifact Provenance (`v0.8.7`–`v0.8.9`, Chain `4314`)
| Component | Source & Compiler | Size / Digest | Role |
|---|---|---|---|
| `fort_zk.wasm` (Browser Prover) | `crates/fort-zk` (`libfortitude/wasm/fort_zk.wasm`) | `2,015,090` bytes · SHA-256 `bc71ac6d9cccfc0d164343a2e22147599f7ed914cbef0d213f78a166ec65961b` (`q=20` FRI / `FTL2ST02`) | Client-side Plonky3 KoalaBear + Poseidon2-16 FRI STARK leaf, Mode B0 caller-tag, & `FIP-114` Level 2 browser prover |
| `tFRC20` Testnet Faucet Contract | `examples/fir1-token` (`fort1t3quaxxvfrmlk9rtvftddn7wv7khzfsdntv76tq7wnvpz77vhdpq2cy7kj`, live Maranaia in `specs/FIXTURES.json`) | `23,243` bytes · `IFRC20` (`0xb03c3088`) | Chain `4314` `tFRC20` testnet faucet contract (ABI-identical to `FRC20.for`) |
| `FRC20.for` (Forlica) | `examples/forlica/FRC20.for` (`forc >= 0.8.7`, `--storage slots`) | Reference non-custodial unfreezable `FRC-20` + `IFRC20Push` (`0xfd46568b`) | Canonical Forlica `FRC-20` reference contract (`--storage slots` emits `fort:rcpt:v3:` events; no admin `freeze()`) |

> **Wallet Privacy Note (`[L-04]`):** Wallets that want to hide leaf indices from untrusted RPC nodes should sync note commitments locally and compute `NoteMerklePath` on-device rather than querying `/note-path/<leaf_index>`.

---

## 4. Performance & Low-Gas Architecture

### 4.1 Sub-Second Execution & Parallelism
- **Target Block Time:** **250ms–500ms** slots (Phase 1 PoA; single-slot finality in Phase 2 BFT).
- **Parallel Transaction Scheduler:** Transactions declare `read_set` / `write_set` state keys. Non-overlapping transactions execute **concurrently across all CPU cores** in separate pooled `solid-core` Wasmtime slots.
- **Zero-JIT Hot Path:** Contracts are validated (integer-only gate) and precompiled to **`.cwasm`** once at deploy time. Runtime invocations reuse Wasmtime's **pooling allocator** for sub-millisecond cold starts.

### 4.2 Post-Quantum Efficiency
- **Parallel Pre-Verification:** `ML-DSA-65` / `SLH-DSA` validator signatures and shielded KoalaBear FRI STARK proofs are batch-verified in parallel on host threads *prior* to Wasm VM execution.
- **Witness Separation:** Proofs and signatures live in a separate block witness section so execution payloads and state lookups stay small and fast.
- **Pipelined State Root:** State writes accumulate in an in-memory block overlay and commit to the incremental Sparse Merkle Trie once per block.

### 4.3 Low-Gas Fee Model
- **Flat Transfer Cost:** Native shielded `FORT` transfers skip Wasm execution entirely and pay a minimal fixed gas fee.
- **Local Fee Markets:** `FIP-1559` dynamic congestion pricing tracks per-account/per-contract hot spots strictly in `u128` integer math so one busy dApp cannot spike gas costs for unrelated transactions.
- **Revert-Safe Metering:** Integer-only fuel metering charges exact Wasm instructions executed plus calibrated `solid:chain-state` (`kv` or EIP-2200/2929/3529-style `slots`), `solid:crypto-pq`, and `FIP-1967` host calls.

### 4.4 Node Roles, Suggested Hardware Requirements & Network Comparisons (`v0.8.9` / Protocol V16)

> **Design Separation & Benchmark Integrity Caveat (`BENCH-001`–`BENCH-006`):** Live Chain `4314` (`v0.8.9`, Protocol V16 Chained HotStuff BFT) verifies individual blinded KoalaBear leaf proofs per transaction (plus `FIP-114` Level 2 `FTL2PF02` contract proofs), while recursive outer batch seals (`FTSEAL01` / `FTSTMT01`) are implemented in `fort-zk` / `fort-cli` and accepted via `POST /prover/submit-batch`. **Validators do not need to be provers:** independent wallets prove locally, stateless permissionless aggregation workers fold 256- to 1,024-tx batches into compact BLAKE3-256 outer seals (binding `prover_payout` inside the outer seal context hash), and validators verify each batch seal in a few milliseconds alongside ML-DSA finality checks and `fort-vm` execution. Note that the historical single-host prover microbenchmarks below were measured on historical `v0.5.2` / `v0.8.3` parameters (`q = 13`, `commit_pow = 0`) and MUST NOT be read as sustained end-to-end WAN TPS under `v0.8.7+` / `v0.8.9` hardened FRI parameters (`q = 20`, `commit_pow = 12`, outer `q = 28`); fresh `v0.8.9`+ end-to-end WAN measurements are required during `v0.9.0` dress rehearsal.

#### Suggested Fortitude Hardware Targets (Proposed — Not Yet Production-Validated Minimums)

| Role | CPU | RAM | Storage | Network | Notes |
|---|---|---|---|---|---|
| **Light Node / Wallet** | 2 cores | 4 GB | 20–50 GB SSD | 10–25 Mbps | Header/certificate sync, local note scanning, client-side blinded leaf proving (`FTKOAL01` leaf, secrets stay local). |
| **Validator** | 4–8 cores | 16–32 GB | 2–4 TB NVMe | 100 Mbps–1 Gbps | Comparable to an Ethereum home validator: verifies leaf proofs or batch seals, executes `fort-vm` calls, updates SMTs, signs hedged `ML-DSA-65` finality votes. |
| **Archive Node** | 8–16 cores | 32–64 GB | 4–24 TB NVMe | 1 Gbps | Stores full genesis-to-tip verifiable history, erasure-coded `FIP-108` shards, and receipts. |
| **Aggregation / Prover Worker** | 32–64+ cores (ARM64 NEON, x86_64 AVX2/AVX-512, or optional GPU) | 16–64 GB | 100 GB NVMe | 1–10 Gbps | Horizontally scalable stateless proving tier funded by the `20%` `FIP-110` Proof Network pillar + escrowed `prover_fee`s. Prior single-host prover microbenchmarks (`v0.5.2` `q = 13`, `commit_pow = 0` baseline; pre-`v0.8.7` FRI hardening) observed `~0.53–0.55 GiB` RSS per L1-16 shard / `~4.5 GiB` monolithic RSS and sub-3 ms outer seal verification; `v0.8.7` `q = 20` / `commit_pow = 12` proofs increase per-tx proving work and proof size (`<= 128 KiB` leaf ceiling) and require fresh multi-host WAN re-benchmarking in `v0.9.0`. |
| **RPC Gateway** | 4–8 cores | 16 GB | 2–4 TB NVMe | 1 Gbps | Public rate-limited HTTPS/WSS query edge and ephemeral leaf-proof relay to the proving tier. |

#### Cross-Network Comparison (Indicative Architecture & Posture)

| Network | Typical Throughput | Typical Tx Size | Daily Size @ 1M Tx / Day | Typical Full / Validator Node Hardware | Privacy & PQ Posture |
|---|---|---|---|---|---|
| **Bitcoin** (L1) | ~7 TPS | ~250–400 B | ~0.25–0.40 GB / day | 2–4 cores, 4–8 GB RAM, 1–2 TB SSD, 25+ Mbps | Transparent · Classical (ECDSA/Schnorr) |
| **Ethereum** (L1) | ~15–30 TPS | ~150–400 B | ~0.15–0.40 GB / day | Home validator: 4–8 cores, 16–32 GB RAM, 2–4 TB NVMe (Archive: 16–32 cores, 64–128 GB RAM, 4–24 TB NVMe) | Transparent · Classical (ECDSA/BLS) |
| **Base** (Typical L2) | ~130–250 TPS *(30d mean ~129, peak ~248)* | ~150–300 B *(+ L1 DA blobs)* | ~0.15–0.30 GB / day *(compressed batch)* | 8–16 cores, 32–64 GB RAM, 4+ TB NVMe, 1 Gbps | Transparent · Classical (L1 DA) |
| **Zcash** (Shielded) | ~6–27 TPS | ~2.5–9.0 KB *(Orchard/Sapling)* | ~2.5–9.0 GB / day | 4–8 cores, 8–16 GB RAM, 500 GB–1 TB SSD | Shielded private pool · Classical curves |
| **Fortitude** (`v0.8.9` / V16) | **Design target: horizontally scaled provers** *(no unverified WAN TPS claim pending `v0.9.0` trials)* | **Batched archive target `~5 KB`** *(unbatched `q=20` leaf `<= 128 KiB`)* | **Depends on batch density & contract mix** | Validator: 4–8 cores, 16–32 GB RAM, 2–4 TB NVMe · Separate horizontal provers | **Shielded native pool · Post-quantum L1** (`>= 80` bits proven / `96–98` bits conjectured single-leaf; `>= 72` proven / `>= 86` conjectured `1,024`-leaf batch floor under `p3-security` + hedged ML-DSA/SLH-DSA + ML-KEM; classical browser edges disclosed above; `v0.9.0` external audit pending) |

*Caveats:* Bitcoin, Ethereum, Base, and Zcash rows reflect indicative public ranges. Fortitude figures for batched archive density exclude replication, SQLite overhead, sparse blocks, and contract calldata/deployment bytes; sustained multi-host WAN consensus throughput under hardened `q = 20` FRI parameters, full genesis cold replay, and `v0.9.0` independent external cryptographic audits remain mandatory before mainnet `v1.0.0`.

---

## 5. State Layer & Consensus

### 5.1 Transactional Merkleized State (`solid:chain-state`)
- **Data Model:** Per-contract isolated state via either legacy key-value (`solid:chain-state/kv@0.1.0`) or active V7/V8/V9 32-byte word storage (`solid:chain-state/slots@0.1.0` with `emit-event` and `fort:rcpt:v3:` eventful receipts), plus a **versioned depth-20 append-only KoalaBear Poseidon2-16 shielded note commitment tree** (`note_root`, `1,048,576` leaves per epoch with `rollover_note_tree_epoch` retaining archived epoch roots permanently so old notes remain spendable across rollover) and spent nullifier set (`nullifier_root`), with atomic snapshots and revert-on-trap semantics.
- **State Commitment:** Unified SHA3-256 `state_root` committing to `(accounts_root, note_root, nullifier_root)`.
- **Storage Backend:** Embedded SQLite (`SqliteStateProvider`) & in-memory (`MemoryStateProvider`) behind a swappable `StateProvider` trait.

### 5.2 Consensus & Block Production
- **Current Release (`v0.8.9` · Protocol V16 · Maranaia Testnet `Chain 4314`):** 4 multi-AZ ARM64 validators (`eu-west-2a/b/c`) running Chained HotStuff BFT consensus (`3`-of-`4` strict `> 2N/3` quorum, `certificates_complete: true` from Block 1, mandatory `fort:bft:vote:v3:` binding `committee_root` + consensus `profile`, genesis-bound `DoubleProposal`/`DoubleEnvelope` v2 & `SystemTx`, view-change recovery, equivocation exclusion, persisted `PersistedCommitteeSnapshot` for `MAX_CHURN_SEATS` continuity) over a live encrypted **`ML-KEM-768`** + **`ML-DSA-65`** TCP P2P mesh and `FIP-113` `FORTSS02`/`FORTSS01` & `FORTAR02`/`FORTAR01` chunked sync. `v0.8.9` includes the complete feature-frozen Proof-of-Storage, `EpochEngine` / 11-variant `TxKind::System` execution, unified 11-layer DRG + Feistel Expander `KoalaSdrSealAir` (`FTSEAL03`), `FIP-103` Mode B0 + `FORT103F` PoP / `FORT103R` reclamation, `FIP-104` `v1`/`v2`/`v3` `supply_root`, `FIP-114` Levels 1–3 (`FTL2ST02`), `FIP-115` Mode A & Mode B (`v2` ctx), `FIP-116` `FortitudeGrantsDAO.for` with transparent `FORT101V` DAO vesting auto-claim, and `FIP-117` Native Deferred Execution (`STATE_ROOT_V2` + V16 inline `gasLimit` cap, overflow slot spill, non-refundable surcharges, sponsored/nested-defer restrictions & deferred receipts/logs).
- **Audit, Remediations & Mainnet Genesis (`v0.9.0` → `v1.0.0` Mainnet `Chain 4134`):** **`v0.9.0`** is strictly a feature-frozen audit and remediations phase (zero new FIPs or FRCs) covering independent third-party PQ/STARK/storage-proof/VM/BFT/custody/contract audits, `A09`/`A10` compliance, remediations, and Chain `4134` multi-operator dress rehearsal ahead of **`v1.0.0` Mainnet Genesis**.

---

## 6. Workspace Architecture & Deployment

```text
crates/
├── fort-zk/            # Plonky3 FortV05KoalaAir (KoalaBear + Poseidon2-16), 4-level recursive BLAKE3 seals, wasm32 fort_zk.wasm & legacy Winterfell StorageSealAir
├── fort-crypto/        # StarkShieldedEngine, ML-DSA-65/87, SLH-DSA, deterministic ML-KEM-768, forts2:/forts1:, NoteScanner & PqFuelSchedule
├── fort-state/         # Incremental SHA3-256 SMT, depth-20 Poseidon2 note tree (epoch rollover), nullifier set, fenced signer WAL, SqliteStateProvider
├── fort-vm/            # solid-core Chain Mode wrapper, integer-only wasmparser gate, kv/slots hosts, FIP-114 L1 ZK & FIP-1967 delegate-call, .cwasm cache
├── forc/               # Standalone Forlica (.for -> .wasm/.solid/ABI) compiler supporting legacy kv and V7/V8/V9 slots + FIP-114/FIP-1967 intrinsics
├── fort-node/          # Multi-operator BFT consensus (3-of-4 on Chain 4314), FIP-115 custody, FIP-104 /supply, FIP-100 fixed fees, packed history, S3 archival, bounded-queue REST/JSON-RPC
└── fort-cli/           # `fort` CLI (keygen, wallet-init, scan, shielded-send, recursive batch-seal benchmarks, deploy, call, node)
```

### Hosted Testnet Infrastructure (`Chain 4314`)
- **Public RPC Endpoint:** `https://rpc.testnet-maranaia.fortitude.grexie.com` (rate-limited ECS Fargate tasks across three availability zones behind edge HAProxy/ALB rate limits; root validators disable public RPC).
- **Backpressure:** Public RPC enforces tiered per-IP (public) and per-API-key (authenticated partner) bounded concurrency & burst queues (`HTTP 429` with `Retry-After` on burst) and `/readyz` quorum-readiness checks.
- **Contract / dApp Hosting:** Developers deploy frontend UIs and indexers as regular `.solid` apps on `solid-hosted` (`<app>.solid.grexie.com`).
- **Archival:** Finalized blocks archive asynchronously to the public Requester-Pays S3 bucket under prefix `testnet-maranaia` (`archive.rs`, with packed-history `FORTAR01` / `FORTDL01` support).

### 6.1 Explorer JSON-RPC 2.0, REST, WebSocket Subscriptions & Dedicated API Key Tier (`v0.5.2`–`v0.8.9`)

`fort-node` exposes EVM-grade block-explorer and indexer parity across HTTP JSON-RPC 2.0, REST, and WebSockets, backed by an isolated constant-time authenticated API key tier:

- **JSON-RPC 2.0 (`POST /` and `POST /rpc`, Single & Array Batching):**
  - Supports single JSON-RPC 2.0 requests and array batch requests (`public_max_batch_size = 16` for anonymous clients; `api_key_max_batch_size = 64` for authenticated API keys).
  - **Chain & Network:** `fort_status`, `fort_chainId`, `fort_blockNumber`, `fort_finalizedBlockNumber`, `fort_syncing`, `fort_protocolParams`, `fort_getValidators`, `fort_getSupply`, `fort_gasPrice`, `fort_maxPriorityFeePerGas`, `fort_feeHistory`
  - **Blocks & Receipts:** `fort_getBlock`, `fort_getBlockByNumber`, `fort_getBlockByHash`, `fort_getBlockHeader`, `fort_getBlockReceipts`, `fort_getBlocks`
  - **Transactions & Mempool:** `fort_submitTx`, `fort_getTransactionByHash`, `fort_getTransactionByBlockAndIndex`, `fort_getReceipt` (alias `fort_getTransactionReceipt`), `fort_getTxStatus`, `fort_getMempoolInfo`
  - **Contracts, Custody, Sponsors, Logs & SMT Proofs:** `fort_getLogs`, `fort_call`, `fort_getAccount`, `fort_getCode` (bytecode metadata, `FIP-1967` proxy slots & V12 `pending_creator_init`), `fort_getStorageAt`, `fort_getProof` (account and per-contract storage SMT inclusion proofs), `fort_getCustodyInfo`, `fort_getBucket`, `fort_getSponsorBudget`
  - **Finality & Shielded Pool:** `fort_getFinalityCertificate`, `fort_getLatestFinalityCertificate`, `fort_listFinalityHeights`, `fort_getNullifier`, `fort_listNotes`, `fort_getNotePath`, `fort_getEpochNotes`, `fort_getHistoricalNotePath`
  - **Development Only:** `fort_produceBlock` (disabled by default on public RPC nodes; `[H-01]`)
- **Explorer & Node REST Endpoints:**
  - **Health, Status & Network:** `GET /healthz`, `GET /readyz`, `GET /status`, `GET /validators`, `GET /protocol-params`, `GET /supply`, `GET /economics/preview`, `GET /mempool`
  - **Blocks, Transactions & Logs:** `GET /blocks` (batch block range), `GET /block/{height}` (`?witnesses=false` supported), `GET /block/hash/{hash}`, `GET /block/{height}/receipts`, `GET /block-header/{height}`, `GET /tx/{hash}`, `GET /receipt/{hash}`, `GET /tx-status/{hash}`, `GET /logs` (structured event log queries), `POST /tx`
  - **State, Contracts, Custody, Sponsors & Proofs:** `GET /account/{addr}`, `GET /code/{addr}` (bytecode, `FIP-1967` proxy slots & `pending_creator_init`), `GET /storage/{addr}/{key}`, `GET /custody/{addr}`, `GET /custody/{addr}/bucket/{bucket_id}`, `GET /sponsor/{sponsor_id}`, `GET /proof/account/{addr}`, `GET /proof/storage/{addr}/{key}`, `POST /call`
  - **Finality & Shielded Notes:** `GET /finality/latest`, `GET /finality/list` (cursor-paged), `GET /finality/at/{height}`, `GET /finality/{height}`, `GET /nullifier/{nf}`, `GET /notes` (`?compact=1`), `GET /note-path/{index}`, `GET /notes/epoch/{epoch}`, `GET /note-path/epoch/{epoch}/{index}`
  - **Faucet & Governance:** `GET /faucet/info`, `POST /faucet`, `POST /upgrade-vote`
- **WebSocket Subscriptions (`GET /ws`, `/`, `/rpc` with Upgrade):**
  - Supports `fort_subscribe` / `eth_subscribe` and `fort_unsubscribe` / `eth_unsubscribe` emitting `fort_subscription` push notifications for five topics: `newHeads`, `newBlocks`, `logs` (filtered by contract/topics), `finality`, and `newPendingTransactions`.
  - Supports inline JSON-RPC 2.0 method calls over the same WebSocket connection while preserving backward-compatible legacy `BlockEvent` streaming for unsubscribed connections.
- **Dedicated Partner API Key Tier (`FORT_RPC_API_KEY_HASHES`):**
  - Operators configure pre-hashed **SHA3-256** partner credentials on origin `fort-node` via `FORT_RPC_API_KEY_HASHES` (`<64-hex>` or `label:<64-hex>`, comma-separated) so plaintext secrets never reside in node environment variables or config files; candidate keys are hashed with SHA3-256 and compared in constant time (`subtle::ConstantTimeEq`).
  - Clients authenticate via `X-API-Key: <key>` or `Authorization: Bearer <key>` on HTTP REST/JSON-RPC and WebSocket endpoints. Query-string `?api_key=<key>` is accepted **strictly on WebSocket upgrade requests** (and rejected on ordinary HTTP REST/JSON-RPC requests to prevent URL/log credential leakage). Unregistered or invalid keys never bypass public per-IP limits.
  - Authenticated keys run in an isolated concurrency and rate-limit pool (`api_key_max_global_inflight = 256`, `api_key_max_inflight_per_key = 64`, `api_key_max_ws_per_key = 64`, `api_key_max_batch_size = 64`).
- **Origin & Optional Edge Rate-Limit Profiles:**
  - **Origin `fort-node` defaults:** Public anonymous tier caps clients at **`40 RPS`** per IP (default `max_inflight_per_client = 16` in `RpcQueueConfig`, tightened to `--max-per-client 8` in the ECS Fargate task definition; JSON-RPC batch max `16`; faucet claims remain capped at `10/min` burst `6` and `0.5 FORT` / `10 tFRC20` per verified GitHub account per rolling 24h). Authenticated partner API key tier defaults to **`500 RPS`** per key (configurable via `FORT_RPC_API_KEY_RPS`, clamped to `1..=5000`; per-key inflight cap `64`, per-key WS cap `64`, JSON-RPC batch max `64`).
  - **Optional HAProxy edge (`deploy/ecs-fargate/edge/render.py`):** When deployed in front of RPC reader tasks, the HAProxy edge enforces coarse outer ceilings of **`120 RPS`** for anonymous clients and **`600 RPS`** for authenticated partner keys (validated at the edge via `--partner-key-hashes-file` using **`SHA-256`** hashes, distinct from origin `fort-node`'s `SHA3-256` `FORT_RPC_API_KEY_HASHES`).
  - Exceeded limits at either layer return `HTTP 429` with `Retry-After` and `Cache-Control: no-store`.

---

## 7. Acceptance Criteria

1. **Integer-Only Gate:** `fort-vm` rejects any `.wasm` / `.solid` contract containing `f32.*` or `f64.*` instructions, SIMD, threads, or unbounded memory during deployment validation.
2. **Deterministic Execution:** Replaying the same block twice produces the exact same `state_root`, `fuel_consumed`, and `fort:rcpt:v2:` / `fort:rcpt:v3:` receipts across architectures.
3. **Post-Quantum Auth & Shielded STARK Verification:** `fort-cli` and `libfortitude` (`fort_zk.wasm`) generate blinded `FTKOAL01` KoalaBear + Poseidon2-16 FRI ZK-STARK proofs (and `ML-DSA-65` validator finality votes), which `fort-node` batch-verifies in parallel while deducting calibrated fuel.
4. **Parallelism & Speed:** Non-overlapping transactions execute concurrently across pooled `.cwasm` slots with 250ms–500ms block slots and witness-separated payloads.
5. **Revert on Trap:** A contract call (including nested `FIP-1967` `delegate-call` frames) that runs out of fuel (`OutOfFuel`) or traps reverts all `solid:chain-state` writes, pending events, and emitted shielded notes atomically while still deducting gas paid.
6. **Hosted Live:** `https://rpc.testnet-maranaia.fortitude.grexie.com` serves shielded transaction submission, finality certificate verification, and state queries behind bounded queue protection and `/readyz` quorum checks.

---

## 8. Security Hardening & Consensus Invariants

The following hard invariants are enforced across `solid-core`, `fort-zk`, `fort-crypto`, `fort-state`, `fort-vm`, `forc`, `fort-node`, and `fort-cli`:

- **Strict Integer-Only Wasm Allow-List (`[M-01]`):** `solid-core` validates every Wasm operator against an explicit integer-only allow-list (default-deny for all floats, SIMD, atomics/threads, exceptions, GC, tail-calls) and validates `ImportSection`, `DataSection`, and `ElementSection` init expressions.
- **Host-Sealed Balance-Checked Contract Payouts (`[C-02]`):** `emit-shielded-output` runs host-side deterministic FIPS 203 ML-KEM-768 sealing against a verified per-call `payout_budget` (`contract.balance + attached_value`, disabled on shared parallel waves), strictly validates canonical KoalaBear `spend_pk`, and deducts total emitted value from `Account.balance` on commit.
- **Runtime `AccessScope` Enforcement (`[C-03]`):** Transactions declaring explicit `read_set` / `write_set` for parallel wave execution are restricted by `TxOverlay` to those exact keys; any undeclared read or write traps and reverts atomically.
- **Upfront Shielded Base-Fee Coverage (`[C-04]`):** Shielded deploys and contract invocations must cover `base_fee * gas_limit` (or static deploy gas) upfront before bytecode compilation or Wasmtime instantiation.
- **Protocol V7/V8/V9 Storage Slots, `fort:rcpt:v3:`, `FIP-114` Levels 1–2 & `FIP-1967` Proxies:**
  - `solid:chain-state/slots@0.1.0` and `fort:rcpt:v3:` eventful receipts are active on Chain `4314` (`v0.5.0`–`v0.5.4`), with a `65,536`-byte (`64 KiB`) deployment cap and homogeneous storage-mode enforcement (`kv` and `slots` cannot be mixed in a single contract or across a `delegate-call` boundary).
  - `FIP-114` Level 1 (`v0.5.0+`) exposes host-metered `poseidon2-hash`, `poseidon2-compress`, and `verify-stark` (`MAX_STARK_PROOF_BYTES = 256 KiB + 256`, `FTKOAL01` leaves + `FTSTMT01` statement-bound batch seals).
  - `FIP-114` Level 2 (**Active on Chain `4314` Protocol V9–V16**) adds `Fip114L2Air` programmable circuits (`FTL2DS01` / `FTL2ST02` / `FTL2PF02`, automatic `(chain_id, this.address)` domain context `fort:fip114:l2:ctx:v2:`, contract-name-independent canonical `verifier_id`, `<= 256 KiB` proof cap, `64`-entry VK cache, proof-weight-scaled fuel `65,000 + 15,000 * proof_weight + 500 * ceil_kib`), split compilation (`function ... external shielded` + `circuit { ... }` strictly before any state change) & `noteset` 64-root ring-buffer rollover in `forc`, on-demand `caller-tag` imports (zero address/tag exposure), and the five private standards `FRC-34`, `FRC-734`, `FRC-3455`, `FRC-2634` (plus `IFRC2634ScopedPermit` `0x797eaa0c` & `IFRC2634Revocable` `0x32342f83`), and `FRC-4634` (v2 `0xd01e70db` with circuit-bound `minAssetsOut`).
  - `FIP-115` (**Active on Chain `4314` Protocol V11–V16**) adds host-enforced native `FORT` contract custody, exclusive recyclable `ReservedBucket`s, caller-sealed CSPRNG exits (`custody.emitSealedOutput` in `forc >= 0.8.7`, strictly requiring derived `stealth_pk_hash`), auditable `FIP-104` burns, Mode B hidden-amount `CustodyTransformAir` (`FTCSTY01` with `(chain_id, genesis_hash)` `v2` binding), and custody/bucket RPCs.
  - `FIP-117` (**Active on Chain `4314` Protocol V15–V16**) adds native consensus-enforced deferred execution (`defer(timestamp[, gasLimit]) [if (guard)] { ... }`, `solid:chain-ctx/deferred@0.1.0`, reserved 1s slots, bounded catch-up batches, `STATE_ROOT_V2` commitment, and V16 audit hardening: inline `gasLimit` cap, `60`-slot overflow spill, non-refundable horizon/occupancy surcharges, rejection inside `FIP-103` sponsored txs and non-root cross-contract calls, and queryable Phase 0 deferred receipts & logs).
  - `FIP-1967` host `delegate-call` enforces `MAX_DELEGATE_DEPTH = 8`, `FIP-101` vesting immutability locks, homogeneous `kv`/`slots` mode checks, atomic overlay revert (including host-backed EIP-1153 `tload`/`tstore` transient storage), gas-capped cross-contract calls (`call-contract-gas`, `static-call-gas`, `delegate-call-gas`), and reserved `0x00000000` creator/copier-only `init` (now also permitted via STARK-authenticated `FIP-103` Mode B0 when `caller_tag == expected_creator_tag`) + `FORTCLN1` / `clone-contract` code-copying.
- **Strict KoalaBear Address Canonicality & `forts2:` Checksums:** Default shielded address parsing rejects non-canonical `spend_pk` encodings (`lane >= 2^31 - 2^24 + 1`) and invalid ML-KEM-768 coefficients (`>= 3329`), and supports checksummed `forts2:` addresses (`SHA3-256("fort:forts2:v1:" || pub)[0..4]`).
- **RPC & Mempool Hardening (`[H-01]`, `[H-02]`, `[H-05]`):** `fort_produceBlock` is disabled by default on public RPC; `X-Forwarded-For` is only trusted from configured proxy IPs; unregistered `X-API-Key` headers cannot bypass per-IP buckets; streaming `Limited` body reads cap allocations; mempool ingress enforces `MAX_TX_GAS`, size limits, deduplication, capacity caps, and stateless STARK verification.
- **Bounded Resources & Canonical Consensus Hashing (`[M-02]`–`[M-04]`, `[L-01]`–`[L-03]`):** `NoteCommitmentTree` maintains `O(depth)` cached levels; `known_note_roots` uses a 1,024-block rolling window; on-chain deploys reject raw `.wat` text; secret key material is zeroized on `Drop` and saved with `0600` permissions; P2P handshakes bind `(chain_id, genesis_hash, client_nonce, server_nonce)`; all block/tx/witness/receipt digests use canonical little-endian binary encoding (zero JSON hashing); any on-disk `.cwasm` cache **MUST** be keyed-MAC authenticated (`SHA3-256(node_secret || engine_version || cwasm_bytes)`) before `deserialize_component`.
- **Incremental SMTs, Shared Wave Snapshots & Bandwidth Protection (`[S-01]`–`[S-03]`, `[P-01]`–`[P-06]`, `[N-01]`–`[N-04]`):**
  - `accounts_root`, per-contract `storage_root`, and `nullifier_root` use canonical path-compressed binary SMTs updated incrementally (`O(K log N)`).
  - `StateSnapshot` shares immutable overlays via `Arc`; `SqliteStateProvider` uses `prepare_cached`; `partition_parallel_waves` runs in linear `O(T * K)` time; `NoteScanner` expands ML-KEM-768 once and scans notes in parallel via `rayon`.
  - `CompactBlockAnnouncement`, `GET /block/{h}?witnesses=false`, `GET /block-header/{h}`, `GET /notes?compact=1`, and packed history (`FORTDL01` / `FORTAR01`) reduce sync bandwidth; `P2pTransportChannel` adds replay-protected SHAKE256-CTR + SHA3-256 MAC framing capped at 4 MiB for Phase 2 mesh transport.
- **Consensus Upgradeability & Testnet Deployment Profile (`Chain 4314`, `[U-01]`–`[U-04]`):**
  - `BlockHeader` commits to `protocol_version: u32`, `upgrade_signal: Option<u32>`, and `supply_root: Option<[u8; 32]>` inside canonical binary `signing_digest()` (`fort:blk:hdr:v5:` under V11/V12, `v4:` under V10, `v3:` pre-V10), paired with a height-gated `ProtocolSchedule` & 2/3 supermajority signaling checks (`upgrade.rs`).
  - Root consensus validators run on ECS Fargate with **public RPC disabled**, exposing only internal `/sync/*` consensus endpoints, archiving finalized blocks asynchronously to S3 (`testnet-maranaia`), and isolating local signing watermarks in both `validator_signer_watermarks` and an EFS-backed fenced `<db>.signer.json` sidecar (`[P0-02]`).
  - The Chain `4314` public RPC deployment profile uses three rate-limited RPC tasks across three zones (only one task runs the faucet). One verified GitHub account can claim up to **0.5 shielded FORT** and **10 tFRC20** per rolling 24 hours on Chain `4314` (same policy carried forward from retired historical Chain `4080`). Each asset has its own clock. The writer keys the allowance to the numeric GitHub user ID and asset across all recipient addresses, tags and IPs. One submission uses the full allowance for that asset, even when the relay result is uncertain. Native `FORT` remains shielded-only. Origin `fort-node` tasks default to **`40 RPS`** per client IP (`--max-per-client 8` in the ECS task definition; `10/min` burst `6` for faucet claims) and **`500 RPS`** per authenticated partner API key (`FORT_RPC_API_KEY_RPS`, clamped `1..=5000`; `SHA3-256` hashes in `FORT_RPC_API_KEY_HASHES` via `X-API-Key` or `Authorization: Bearer`, with `?api_key=` restricted strictly to WebSocket upgrades), behind an optional HAProxy edge (`120 RPS` public / `600 RPS` partner via `SHA-256` `--partner-key-hashes-file`). Clients must respect HTTP 429 and `Retry-After` and check the receipt before resubmitting.
  - An RPC task accepts public traffic only after verified history and a matching quorum head (`/readyz`). Independent edge availability and producer takeover require separate tests; the deployment profile alone gives no uptime guarantee.

---

## 9. Mainnet Monetary Policy, Fortitude Grants DAO, Shielded Custody, Deferred Execution & Proof-of-Storage Architecture (`FIP-100`–`FIP-117` & `FRC-134`/`FRC-135`)

> **Status Note (`v0.8.9`, Protocol V16):** Fortitude **`v0.8.9`** (`Chain 4314` Maranaia Testnet, Protocol V16 Chained HotStuff BFT, handoff `FORT-4314-v0.8.9-R1`) completes all pre-audit protocol features and internal security remediations across 4 multi-AZ BFT validators (`eu-west-2a/b/c`, strict `3`-of-`4` quorum, `certificates_complete: true` from Block 1) over an encrypted `ML-KEM-768` + `ML-DSA-65` TCP P2P mesh, running atop the public open-source [`grexie/solid`](https://github.com/grexie/solid) runtime. Disposable testnet balances do **not** convert to mainnet `FORT`. **`v0.9.0`** is reserved strictly for independent external security audits, remediations, and Chain `4134` multi-operator dress rehearsal ahead of **`v1.0.0` Mainnet Genesis**. Storage-proof credits, penalties, mainnet emissions, and storage-weighted consensus remain observation-only on Maranaia `Chain 4314` until activated by governance / Chain `4134` mainnet genesis.

- **No-ICO, Hard-Capped Supply & Fortitude Grants DAO ([FIP-100](./specs/FIP-100.md), [FIP-101](./specs/FIP-101.md), [FIP-103](./specs/FIP-103.md), [FIP-104](./specs/FIP-104.md), [FIP-112](./specs/FIP-112.md), [FIP-116](./specs/FIP-116.md)):**
  - Fixed maximum supply of **`100,000,000 FORT`** (`10^18` base units per `FORT`) applied to both **Mainnet (`Chain 4134`)** and **Maranaia Testnet (`Chain 4314`)** (with strict zero-conversion isolation between testnet and mainnet; canonical 5-pool manifest in [specs/FIP-101-treasuries.json](./specs/FIP-101-treasuries.json)):
    - **`60%` (`60M`) Permissionless Network Rewards:** Unminted at genesis; emitted strictly over 20+ years (4-year halvings starting at `7.5M/yr`) across storage capacity, archive preservation, permissionless Proof Network sealing, BFT consensus, and verified retrieval (`FIP-110`, `FIP-112`).
    - **`30%` (`30M`) Fortitude Grants DAO (20-Year Linear Vesting, `FIP-116`):** Funded across four immutable, strictly ring-fenced **20-year** linear vesting contracts (`10%` / `3M` unlocked at genesis, `1.35M/yr` = `112,500/mo` subsequent vesting; `9.75M` after 5y, `16.5M` after 10y, `30M` after 20y): **`15M` (`15%`) Ecosystem & Core Tooling** (Pool 1: `1.5M` genesis, `675K/yr`), **`6M` (`6%`) Community & Adoption** (Pool 2: `600K` genesis, `270K/yr`), **`7M` (`7%`) Security & Research** (Pool 3: `700K` genesis, `315K/yr`), and **`2M` (`2%`) Sponsored Transactions** (Pool 4: `200K` genesis, `90K/yr`, bridging DAO-approved project sponsorship grants into the L1 `FIP-103` Sponsor Registry precompile via `FORT103F` and reclaiming unspent balances via `FORT103R`). Released exclusively into on-chain `FIP-115` DAO custody with zero Grexie spend keys: **`FortitudeGrantsDAO` automatically claims any outstanding linearly-vested funds from its Pool `1..=4` `TreasuryVesting` contracts via the native protocol-enforced `FORT101V` intercept whenever proposals are submitted or awarded** (no manual Release button click on `vesting.fortitude.grexie.com` is required; manual `release()` remains supported as an optional permissionless poke and both paths share the exact same on-chain `RELEASED` counter). In `v0.8.9`, `FortitudeGrantsDAO.for` uses visible on-chain ballots with frozen snapshots, rolling 13-week/52-week caps, hard 180-day bootstrap authority sunset, ML-DSA-65 `linkDisplayAddress` PoP, and `>= 2` reviewer milestones; `FIP-114` L2 commit-reveal private voting and consensus storage-standing oracles target `v1.0.0` Mainnet.
    - **`10%` (`10M`) Grexie Development Treasury (10-Year Linear Vesting Retained):** Sole exception retaining **10-year** vesting (`1M` at genesis, `9M` linearly over 10 years = `900K/yr`), paid strictly to Grexie's pinned KoalaBear `forts2:` shielded wallet (`fort1g4cksmed4xdl9hlzegpa7c5ns6lwq2cw7qtqe8mcdxytlg8r5nystpsduq`).
  - No protocol ICO, mandatory staking purchase, or investor mint. Grexie's proposed private sale is strictly limited to `400,000 FORT` from its own initial `1,000,000 FORT` release within its `10%` Development Treasury. None of the four Fortitude Grants DAO pools or validator rewards can fund it, and the `100M` supply ceiling is unchanged.
  - `FIP-100` (`fixed-fort-v1`, **active on Chain `4314` V11–V16**) fixes base fees at `0.00000005 FORT` (`50,000,000,000` base units) per shielded transfer, `0.0000001 FORT` (`100,000,000,000` base units / `1,000,000` per fuel) per simple call, and `0.00000025 FORT + 1,000,000/byte` per contract deploy (`0.000000315536 FORT` for 64 KiB). No exchange rate enters the calculation; tips above the base floor are settled to a validated shielded proposer note or burned deterministically when no proposer shielded address is configured. `FIP-104` certifies aggregate supply via versioned `BlockHeader.supply_root` (`fort:supply:v1:` -> `v2:` -> `v3:` tracking `unspent_sponsor_budgets`, `deferred_escrow_total`, and testnet-only `testnet_genesis_liquid`, strictly zero on Mainnet `4134`).
- **Permissionless Proof of Storage + Fast BFT Finality ([FIP-102](./specs/FIP-102.md), [FIP-105](./specs/FIP-105.md)–[FIP-111](./specs/FIP-111.md), [FIP-113](./specs/FIP-113.md)):**
  - Zero initial `FORT` required to validate (`FIP-102`): operators commit standardized **`32 GiB`** sectors (`Reserved Capacity` atomically replaceable by `Archive Capacity` containing `6`-of-`10` erasure-coded historical blocks, ZK-STARK witnesses, receipts, snapshots, bytecode, encrypted notes, nullifiers, and finality certificates per `FIP-108`).
  - Three working cryptographic layers (`FIP-105`–`FIP-107`, `FIP-113`): post-quantum **11-layer Stacked DRG + Feistel Expander Proof of Replication (`KoalaSdrSealAir`, `FTSEAL03`, `>= 176` samples)**, asynchronous recurring **Proof of Spacetime (`PoSt`)**, and beacon-audited **Proof of Retrievability (`PoR`)**—decoupled from the rotating `100`-seat BFT finality cycle (`> 2/3` uniform `1×` per-GiB voting weight, `10%` **per-validator-key** cap — a protocol-level key ceiling, not Sybil-resistant single-operator identity — `< 1/3` Byzantine safety, `FIP-109`).
  - **Shielded Validator & Proof Network Rewards (`FIP-110`):** Paid directly into shielded notes across five pillars inside the capped `60M` pool (`30%` sustained storage capacity, `25%` useful archive preservation, **`20%` permissionless Proof Network aggregate seals** with anti-front-running `prover_payout` binding, `15%` BFT consensus participation, `10%` verified retrieval; `7`-day initial reward maturity; zero storage rewards emitted on stalled/unassessed beacons; `FIP-111` fault suspension & automatic shard reassignment; all 11 `SystemTxAction` variants wired inside `execute_system_tx`).
  - **Programmable Shielded Contracts, Custody, Deferred Execution & Upgradeability ([FIP-114](./specs/FIP-114.md), [FIP-115](./specs/FIP-115.md), [FIP-117](./specs/FIP-117.md), [FIP-1967](./specs/FIP-1967.md), [FRC-134](./specs/FRC-134.md), [FRC-135](./specs/FRC-135.md)):** `FIP-114` Levels 1–3 (`poseidon2`, `verify-stark`, `Fip114L2Air` `FTL2ST02`/`FTL2PF02`, 64-root ring-buffer rollover, gas-capped cross-contract `call-contract`/`static-call`), `FIP-115` shielded contract custody (Mode A & Mode B with `v2` domain binding, `custody.emitSealedOutput`, exclusive `ReservedBucket`s), and `FIP-117` native deferred execution (`defer(timestamp[, gasLimit]) [if (guard)] { ... }` with V16 inline `gasLimit` cap, overflow slot spill, non-refundable surcharges, and deferred receipts/logs) are complete in `v0.8.9`, alongside the full 16-method `FRC-134` settlement reference (`0xb198c790`), `FRC-135` `v2` alias registry (`0xfcee43e3`), `FIP-1967` proxies, `FIP-4337` AA (`AAAccount.for`/`EntryPoint.for`), and host-backed `tload`/`tstore` in `forc >= 0.8.7`.
  - **Staged Rollout:** **`v0.8.9`** (Protocol V16 — feature-frozen implementation & finalized internal audit remediations) → **`v0.9.0`** (Independent third-party PQ/STARK/storage-proof/VM/BFT/custody/contract security audits, `A09`/`A10` compliance, remediations, multi-host WAN trials, and Chain `4134` dress-rehearsal testnet) → **`v1.0.0`** (Mainnet Genesis on Chain `4134`).

### Checkpoint reporting in the review build

The certificate count and endpoints describe the local index, including entries beyond the first 1,000 heights. An empty index has null endpoints. The reconciliation field reports the greatest endpoint of a peer height page checked against the local index. Zero means no nonempty page has been confirmed. It can lag finality and does not imply a certificate at every height. Use the paged list to inspect sparse coverage. Archive history and certificate coverage are independent.
