# Fortitude (FORT) — Quantum-Resistant, Privacy-Preserving Solid Chain Brief

**Companion to:** `SPEC.md`, `HOSTED.md` (`https://github.com/grexie/solid`), `specs/FIP-114.md`, & `specs/FRC-34.md` (`FRC-34/734/3455/2634/4634` Private ZK Standards)  
**Release:** `v0.7.2` runs live **Testnet (`Chain 4314`, Protocol V12 — upgraded in-place from V10 → V11 → V12 with zero chain reset)**: 4-validator multi-AZ BFT consensus (`3`-of-`4` strict `> 2N/3` quorum, `certificates_complete: true` from Block 1, live `ML-KEM-768` + `ML-DSA-65` encrypted TCP P2P mesh, `FIP-113` `FORTSS01` chunked Merkle snapshots + peer-served `FORTAR01` history, pure-Rust HTTPS SigV4 optional S3, internal Prometheus `/metrics`), **`FIP-115`** general shielded contract custody & exclusive reservation buckets (`GET /custody/{addr}`), **`FIP-104`** certified `/supply` & `BlockHeader.supply_root`, **`FIP-100`** fixed resource fees (`fixed-fort-v1`), **`FIP-103`** shielded fee sponsorship, **`FIP-114` Level 2** programmable `shielded external` circuits & 64-root ring-buffer rollover, special-cased **`0x00000000` `init` opcode** with host-enforced creator/copier initialization (`FORTDEP1`, `FORTCLN1`, `clone-contract` / `init-cloned`), and decoupled Protocol **V13** gating for future Proof Network `batch_seal` activation.
**Testnet Network Identity:** `chain_id = 4314` (`genesis_hash = SHA3-256("fort:genesis:v1:" || 4314u64_le) = 79c5bed52116e8416992857aa4c56ef8a3523dabb480bcf6d9274554b0cf51cd`, handoff ref `FORT-4314-v0.7.2-R1`; upgraded in-place V10 → V11 at Block `14,815` → V12 on Chain `4314`; Mainnet `chain_id = 4134` remains scheduled for `v1.0.0`; disposable testnet balances are NOT carried across resets or converted to mainnet)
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
2. **Post-Quantum Security First:** Accounts, transactions, validators, and host crypto primitives use **NIST-standardized post-quantum cryptography** (`ML-DSA-65/87`, `SLH-DSA`, `ML-KEM-768`, `SHA3-256` / `SHAKE256`) and transparent hash-based **Plonky3 KoalaBear + Poseidon2-16 FRI ZK-STARKs** instead of classical `secp256k1` / `ed25519` or elliptic-curve pairings.
3. **Shielded Native Balances and Pseudonymous Contract Tags:** Native `FORT` balances and transfers live in a versioned depth-20 **KoalaBear + Poseidon2-16** note commitment tree (`248`-bit digests) with unlinkable Poseidon2 nullifiers, fresh one-time **ML-KEM-768** stealth note encryption, and **Plonky3 KoalaBear FRI ZK-STARK** proofs (wallet leaf `122`-bit classical / `113`-bit Grover-adjusted conjectured, `70`-bit proven Johnson bound; outer BLAKE3 seals `130`-bit classical / `120`-bit Grover-adjusted + `8`-bit commit PoW / `75`-bit Johnson; portable RFC 8439 `ChaCha12Rng`; independent external PQ audit pending). Smart contracts receive only pseudonymous 32-byte `caller_tag`s (reused tags are linkable within a single contract, and `FRC-20` call data remains public).
4. **Ultra-Fast & Low Gas:** Sub-second block times, parallel transaction execution across pooled Wasmtime slots, zero-JIT `.cwasm` hot paths, witness separation, and local fee markets keep confirmation fast and costs low.
5. **Runs on ECS Fargate & `solid-hosted`:** Validator/RPC nodes, block explorers, and dApp frontends run cleanly with `solid:chain-state` (both `kv` and V7/V8/V9 `slots` interfaces), bounded per-IP / per-key concurrency & burst queues, and verifiable S3 archival.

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
  - Only expose: `solid:chain-state` (`kv@0.1.0` or opt-in V7/V8/V9 `slots@0.1.0` with `emit-event`), `solid:crypto-pq` (NIST PQ primitives + `FIP-114` Level 1/2 `poseidon2-hash`, `poseidon2-compress`, `verify-stark`), and `solid:chain-ctx` (block height, deterministic block timestamp from consensus header, anonymous `caller-tag`, hiding `attached-value-commitment`, `disclosed-value-le`, gas remaining, `emit-shielded-output`, and `FIP-1967` `delegate-call`).

---

## 3. Post-Quantum Cryptography & Privacy (`solid:crypto-pq` & `fort-zk`)

Replace classical ECDSA (`secp256k1`) and Ed25519 with NIST post-quantum algorithms and hash-based STARK primitives exposed as host-accelerated, fuel-metered WIT functions:

| Role | Algorithm | Notes |
|---|---|---|
| **Shielded Spend & Call Auth (V8–V9)** | **Plonky3 KoalaBear + Poseidon2-16 FRI ZK-STARK** | Every Chain `4314` V8/V9 transaction authenticates via a blinded `FTKOAL01` (version `3`) FRI ZK-STARK proof—no static sender field, no public account nonce, and no public ML-DSA transaction witness. Private contracts on V9 additionally verify `FIP-114` Level 2 `FTL2PF01` proofs with zero `caller-tag` exposure. |
| **Validator / Block Signatures** | **ML-DSA-65** (FIPS 204; optional **ML-DSA-87**) | Used by validators to sign block headers, finality certificates (`fort:ckpt:v2:`), and governance readiness votes. |
| **Long-Lived / Fallback Signatures** | **SLH-DSA** (FIPS 205 / SHAKE-128f) | Stateless hash-based signature verification exposed on host for high-value multisig/treasury contracts (zero lattice assumption). |
| **Key Encapsulation (Shielded Notes & P2P)** | **ML-KEM-768** (FIPS 203) | Used for unlinkable one-time stealth note encryption (including FIPS 203 deterministic encapsulation for host-sealed contract payouts) and Phase 2 validator P2P transport. |
| **Consensus SMTs, Transcripts & Envelopes** | **SHA-3 (SHA3-256 / SHAKE256)** (NIST FIPS 202) | 256-bit quantum-resistant collision/preimage resistance for incremental SMTs (`accounts_root`, `storage_root`, `nullifier_root`), block/tx/receipt digests (`fort:rcpt:v2:` / `fort:rcpt:v3:`), and encrypted note keystreams/MACs. |
| **Algebraic Note Tree & Nullifiers** | **Poseidon2-16 over KoalaBear** (`p = 2^31 - 2^24 + 1`) | `248`-bit canonical 8-felt digests (`8 × u32` LE, each lane `< 0x7f000001`) for `spend_pk`, `stealth_pk_hash`, note commitments, depth-20 `note_root`, nullifiers, `attached_value_commitment`, `caller_tag`, and `FIP-114` host `poseidon2-hash` / `poseidon2-compress`. |
| **Outer Batch Seal & Host Fast Hash** | **BLAKE3-256** (non-NIST) | Outer recursive batch-seal Merkle commitments in `fort-zk` and optional fuel-metered host WIT primitive (`solid:crypto-pq/primitives::blake3`). |
| **Legacy PoRep Research Profile (`FIP-106`)** | **Winterfell `StorageSealAir`** (Rescue-Prime) | Retained exclusively for the draft `FIP-106` `PoRep` research profile (`blowup = 8`, `num_queries = 36`, `grinding = 16`, `124`-bit conjectured / `70`-bit Johnson, full Rescue-Prime Merkle binding to `comm_d`/`comm_c`/`comm_r`/parent); not used for wallet or V8 transaction proofs. |

- **Display & Shielded Addresses:**
  - **Display ID (`fort1...`):** `Bech32m("fort", SHA3-256("fort:addr:v1:" || pubkey_bytes))` (32-byte contract/validator/display identifier; never used on-chain for shielded native recipients).
  - **Checksummed Shielded Receiving Address (`forts2:...`, Recommended in `v0.5.1+`):** `forts2:<base64url(spend_pk[32] || viewing_ek[1184] || SHA3-256("fort:forts2:v1:" || pub)[0..4])>` (1,627-char payload, 1,220 decoded bytes, 4-byte domain-separated checksum, strict canonical KoalaBear `spend_pk` + canonical ML-KEM-768 `viewing_ek` validation).
  - **Legacy-Compatible Shielded Address (`forts1:...`):** `forts1:<base64url(spend_pk[32] || viewing_ek[1184])>` (1,622-char payload, 1,216 decoded bytes); in `v0.5.1+` default parsing strictly enforces canonical KoalaBear `spend_pk` (`8 × u32` LE `< 2^31 - 2^24 + 1`).
- **Shielded Notes & Unlinkability (KoalaBear + Poseidon2-16):**
  - Public spending key: `spend_pk = P2Sponge(DOM_SPEND_PK, spend_key)` (canonical 8-felt KoalaBear digest).
  - One-time stealth owner hash: `stealth_pk_hash = P2Sponge(DOM_STEALTH, spend_pk, shared_secret, blinding)`.
  - Note commitment: `cm = P2Sponge(DOM_NOTE_CM, limbs5(value), stealth_pk_hash, asset_id, blinding)`.
  - Unlinkable nullifier: `nf = P2Sponge(DOM_NULLIFIER, spend_key, cm)`.
  - Every output uses a fresh ML-KEM-768 encapsulation + fixed 144-byte SHAKE256-CTR ciphertext (`value(16) || asset_id(32) || blinding(32) || memo(64)`) + 32-byte SHA3-256 MAC, padded to canonical 2-in / 2-out arity—no static recipient address, static view tag, or persistent sender address ever appears on-chain.
  - Per-note canonical digest uses domain `"fort:enc-note:v1:"`, folded into the transaction's `encrypted_notes_hash` under `"fort:enc-notes:v1:"`.
- **Anonymous Contract Invocations:** `solid:chain-ctx` exposes only an anonymous 32-byte STARK-proven `caller-tag` (one-time random or opt-in contract-scoped pseudonym), hiding `attached-value-commitment`, optional `disclosed-value-le`, `FIP-1967` `delegate-call`, and host-sealed balance-checked `emit-shielded-output(recipient_ek, spend_pk, value_le, memo)`. Contracts never observe a user's persistent address and cannot forge unbacked shielded notes.
- **Gas/Fuel Schedule (`PqFuelSchedule`):** Every `solid:crypto-pq` and `FIP-1967` host call deducts calibrated integer fuel (`poseidon2_base = 180 + 90/perm`, `verify_stark_base = 65_000 + 500/KiB`, `shielded_proof_verify = 75_000`, `delegate_call_base = 2_600`).

### 3.2 Post-Quantum Shielded ZK-STARK Circuit (`fort-zk` · `FortV05KoalaAir`)

> **Protocol V8–V12 Shielded-Only Enforcement (Chain `4314`, `[P0-14]`, `[A16]`):** Starting directly from genesis (`height >= 1` on Chain `4314`, upgraded in place V10 → V11 at `14,815` → V12 at `18,502`), **ALL non-anonymous (`TxKind::Public`) transactions** are strictly prohibited at the consensus level, and proposer priority tips **never** credit public transparent `Account.balance` (settling via a single value-verified shielded `ProposerTipNote` or deterministic 100% burn). Positive `disclosed_value > 0` on shielded contract calls was prohibited in V8–V10 and unlocked under **Protocol V11+ `FIP-115`** strictly for native FORT custody deposits into deployed non-`FIP-101` contracts (`accept-custody` mandatory, reverting atomically if unaccepted). Every live transaction on Chain `4314` is proven and verified by **`StarkShieldedEngine`** (`crates/fort-zk`, Plonky3 FRI ZK-STARK over 31-bit KoalaBear `p = 2^31 - 2^24 + 1` with degree-4 binomial extension, `Poseidon2-16` algebraic hashing, `HidingFriPcs` + `MerkleTreeHidingMmcs` 124-bit Merkle salts, portable RFC 8439 `ChaCha12Rng`, wire envelope `FTKOAL01` version `3`, zero trusted setup).

> **Honest `batch_seal` Activation Posture (`[ZK-H04]`):** Live Chain `4314` Protocol V12 consensus blocks verify **individual `~54 KB` (`53,213–53,982 B`) KoalaBear leaf proofs** (`koala_leaf_verifier_id = c24a1dc53c90171b53a7dfda5cb673c5db23f89e286c4f493924f17b5beafae9`). Four-level recursive **BLAKE3-256 outer batch seals** (`162,940 B` for `N = 1,024`, `143,073 B` for `N = 2`) are **implemented and benchmarked** in `fort-zk` / `fort-cli` and **verifiable on-chain today** via `FIP-114` Level 1 `verify-stark` (`FTSTMT01` statement-bound envelopes); block-level consensus `batch_seal` activation is targeted at **`v0.8.0` / Protocol V13** (ahead of the `v0.9.0` external audit and remediations phase). Note also that public `FRC-20` contract calls carry visible calldata (selector, recipient `tag32`, `uint256` amount) linkable within that contract—use `FIP-114` Level 2 `FRC-34/734/3455/2634/4634` for zero-address-exposure private contract execution. Independent external cryptographic and post-quantum security review occurs in `v0.9.0` before mainnet value.

#### Upgraded `v0.5.2`–`v0.7.2` FRI Security Parameters (Portable RFC 8439 `ChaCha12Rng`)

> **Extension-Field Soundness Note (`[AUD-11]`):** All KoalaBear Plonky3 layers sample DEEP-ALI / FRI folding challenges over the degree-4 binomial extension `BinomialExtensionField<KoalaBear, 4>` (`|E| = (2^31 - 2^24 + 1)^4 ≈ 2^123.95`). Effective single-instance interactive soundness is bounded by `min(field_sampling_bits, fri_query_and_pow_bits)` (~`110–115` bits over `F_{p^4}` regardless of query count), and Grover's algorithm halves PoW grinding bits on both conjectured and Johnson bounds (`61`-bit Grover-adjusted Johnson bound for the leaf circuit).

| Circuit / Level | Blowup / Rate | Queries | `query_pow` | `commit_pow` | FRI Query + PoW (Classical) | FRI Query + PoW (Grover) | Proven Johnson (Classical / Grover) | Artifact / Verifier ID |
|---|---|---|---|---|---|---|---|---|
| **Wallet Leaf (`FortV05KoalaAir`, `FTKOAL01`)** | `log_blowup = 8` (`256×`) | `13` | `18` bits | `0` | **`122`-bit** (capped by `F_{p^4}`) | **`113`-bit** | **`70`-bit / `61`-bit**, `248`-bit Poseidon2-16 digests | `53,213–53,982 B` · `c24a1dc53c90171b53a7dfda5cb673c5db23f89e286c4f493924f17b5beafae9` |
| **Recursive Inner `L1_quat`** | `log_blowup = 1` (`2×`) | `100` | `20` bits | `0` | `120`-bit (capped by `F_{p^4}`) | `110`-bit | `70`-bit / `60`-bit | Intermediate quaternary Poseidon2-32 layer (`deg=16`) |
| **Recursive Inner `L2_quat`** | `log_blowup = 2` (`4×`) | `55` | `20` bits | `0` | `130`-bit query (capped by `F_{p^4}`) | **`120`-bit** query | `75`-bit / `65`-bit | Intermediate quaternary Poseidon2-32 layer (`deg=18`) |
| **Recursive Inner `L1_bin` / `L3_bin`** | `log_blowup = 3` (`8×`) | `37` | `20` bits | `0` | `131`-bit query (capped by `F_{p^4}`) | **`121`-bit** query | `75`-bit / `65`-bit | Intermediate binary Poseidon2-16 bridge layer |
| **Outer BLAKE3 Seal (`N = 1,024`)** | `log_blowup = 5` (`32×`) | `22` | `20` bits | `8` bits | **`130`-bit** query (capped by `F_{p^4}`) | **`120`-bit** query (+8b commit PoW) | **`75`-bit / `65`-bit** (+8b commit PoW) | `162,940 B` seal, `212 B` desc · `52064301025ba6624a0bea07b675e15071c5de24756958d8dd92df7d47777b51` |
| **Outer BLAKE3 Compact Seal (`N = 2`)** | `log_blowup = 5` (`32×`) | `22` | `20` bits | `8` bits | **`130`-bit** query (capped by `F_{p^4}`) | **`120`-bit** query (+8b commit PoW) | **`75`-bit / `65`-bit** (+8b commit PoW) | `143,073 B` seal, `210 B` desc · `e0f9382a262f21d8e633bb8761c42b5fa48b69ff3cccb8d13d05d433777d8586` |
| **Legacy `FIP-106` `StorageSealAir` (Winterfell)** | `blowup = 8` | `36` | `16` bits (`grinding`) | — | **`124`-bit** | `116`-bit *(research profile)* | **`70`-bit / `62`-bit** + Rescue-Prime Merkle binding | Draft `FIP-106` PoRep research profile only |

#### Public Inputs (`ShieldedPublicInputs` — 91 KoalaBear Public Inputs + Transcript Digest)
1. `chain_id: u64`, `genesis_hash: [u8; 32]` (cross-chain & cross-fork replay protection)
2. `anchor_root: [u8; 32]` (depth-20 KoalaBear Poseidon2-16 note tree root present in the node's rolling 1,024-block `known_note_roots` window)
3. `nullifiers: Vec<[u8; 32]>` (2 input slots; unique within tx and unspent in global `nullifier_root`)
4. `output_commitments: Vec<[u8; 32]>` (2 output slots; padded with decoy note when no change)
5. `encrypted_notes_hash: [u8; 32]` (`SHA3-256("fort:enc-notes:v1:" || len || canonical_hash_i)` where each note hash uses `"fort:enc-note:v1:"` — eliminates relayer ciphertext-corruption malleability)
6. `attached_value_commitment: [u8; 32]`, `disclosed_value: Option<u128>`
7. `fee: u128`, `gas_limit: u64`, `gas_price: u128`, `access_list_hash: [u8; 32]`
8. `caller_tag: [u8; 32]`, `target_contract: Address`, `deploy_salt: Option<[u8; 32]>`, `payload_hash: [u8; 32]`

#### Private Witnesses (Never Leave User Device)
- `spend_key: [u8; 32]` (derives `spend_pk = P2Sponge(DOM_SPEND_PK, spend_key)`)
- For each spent input `i ∈ {0, 1}`: `(active_i, value_i: u128, shared_secret_i: [u8; 32], blinding_i: [u8; 32], merkle_path_i: [(bool, [u8; 32]); 20])`
- For each created output `j ∈ {0, 1}`: `(out_value_j: u128, out_stealth_pk_j: [u8; 32], out_blinding_j: [u8; 32])`
- Contract value witness: `(attached_value: u128, attached_blinding: [u8; 32])`
- Optional pseudonym witness: `tag_salt: Option<[u8; 32]>`

#### Enforced `FortV05KoalaAir` Constraints (KoalaBear `p = 2^31 - 2^24 + 1`, 512 Rows, 88 Main + 39 Preprocessed Cols, 91 Public Inputs)
1. **Spend Ownership:** For every input `i`, recompute `stealth_pk_i = P2Sponge(DOM_STEALTH, spend_pk, shared_secret_i, blinding_i)` and `cm_i = P2Sponge(DOM_NOTE_CM, limbs5(value_i), stealth_pk_i, asset_id, blinding_i)`.
2. **Depth-20 Poseidon2-16 Merkle Inclusion:** Walking the 20-level `merkle_path_i` from `cm_i` equals `anchor_root` for every active input (`active_i == 1`); inactive dummy slots enforce `value_i == 0`.
3. **Nullifier Correctness:** `nullifiers[i] == P2Sponge(DOM_NULLIFIER, spend_key, cm_i)`.
4. **Output Commitment Integrity:** For every output `j`, `output_commitments[j] == P2Sponge(DOM_NOTE_CM, limbs5(out_value_j), out_stealth_pk_j, asset_id, out_blinding_j)`.
5. **128-Bit Range Proofs (4 × 26-bit + 1 × 24-bit Limbs, Zero Wrap-Around):** Every `value_i`, `out_value_j`, `attached_value`, and `fee` is decomposed into boolean-constrained bits and reassembled in 5 canonical limbs (`4 × 26 + 24 = 128` bits), strictly bounded below `p = 2^31 - 2^24 + 1` with zero KoalaBear field wrap-around.
6. **Exact Value Conservation:**
   $$\sum_{i=0}^{1} \text{value}_i = \sum_{j=0}^{1} \text{out\_value}_j + \text{attached\_value} + \text{fee}$$
7. **Attached Value & Disclosure Binding:** `attached_value_commitment == P2Sponge(DOM_VAL_CM, limbs5(attached_value), attached_blinding)`; if `disclosed_value == Some(v)` then `attached_value == v`.
8. **Unforgeable Anonymous `caller_tag`:** `caller_tag == P2Sponge(DOM_CALLER_TAG, spend_key, target_contract, tag_salt)` (contract-scoped when `tag_salt == None`, one-time ephemeral when `tag_salt == Some(r)`).
9. **Transcript Binding:** `ShieldedPublicInputs::digest()` (`fort:zk:fs:v2:`) is bound as AIR public inputs into the Plonky3 Fiat-Shamir transcript, preventing any third-party proof or transaction malleation.

#### Testnet Token & Prover Artifact Provenance (`v0.5.4`, Chain `4314`)
| Component | Source & Compiler | Size | Digest | Role |
|---|---|---|---|---|
| `fort_zk.wasm` (Browser Prover) | `crates/fort-zk` (`libfortitude/wasm/fort_zk.wasm`) | `1,922,845` bytes | SHA-256 `6f0ee89cf20bda1eeee5a9a0f363d67cedede4f4eeb02cf80f32fd39a9c24a51` | Client-side Plonky3 KoalaBear + Poseidon2-16 FRI STARK leaf & `FIP-114` Level 2 browser prover (`Chain 4314` V9, `v0.5.3`–`v0.5.4`) |
| `tFRC20` Live Testnet Contract | `fort1fa6hrevkgns0cdpfhy9jq8saw66wve3mhyncqlwcfler39r38rjsmv87q0` (`examples/fir1-token`, `rustc` WASI P2) | `18,960` bytes | SHA3-256 `35c710215f6f55bf8573c1dec336fe3f24d333c2c765267edbc23c4c33132f66` | Live Chain `4314` `tFRC20` testnet faucet contract (ABI-identical to `FRC20.for`) |
| `FRC20.for` (Forlica) | `examples/forlica/FRC20.for` (`forc`, `--storage slots` & legacy `kv`) | `11,351` bytes (`kv`) | SHA3-256 `d5d2901731766f187e8470d48aa65699008358de2227f404ac3359c7942e4a09` | Canonical Forlica `FRC-20` reference contract (`--storage slots` emits `fort:rcpt:v3:` events) |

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

### 4.4 Node Roles, Suggested Hardware Requirements & Network Comparisons (`v0.6.0` & Proof Network `v0.8.0` / V13 Target)

> **Design Separation:** Live Chain `4314` (`v0.6.0`, Protocol V10 Multi-Operator BFT) verifies individual `~54 KB` (`53,213–53,982 B`) KoalaBear leaf proofs per transaction (plus `FIP-114` Level 2 `FTL2PF01` contract proofs) while recursive outer batch seals (`162,940 B` for `N = 1,024`, `143,073 B` for `N = 2`) are implemented, benchmarked in `fort-zk` / `fort-cli`, and verifiable via `FIP-114` `verify-stark` (`FTSTMT01`). In the **Proof Network (`v0.8.0` / Protocol V13)** phase, **validators do not need to be provers**: independent wallets prove locally (~1.5–2.7 s native), stateless permissionless aggregation workers fold 256- to 1,024-tx batches into compact `162,940 B` BLAKE3-256 outer seals (binding `prover_payout` inside the outer seal context hash), and ordinary validators verify each batch seal in **`1.87–2.81 ms`** alongside ML-DSA finality checks and `fort-vm` execution.

#### Suggested Fortitude Hardware Targets (Proposed — Not Yet Production-Validated Minimums)

| Role | CPU | RAM | Storage | Network | Notes |
|---|---|---|---|---|---|
| **Light Node / Wallet** | 2 cores | 4 GB | 20–50 GB SSD | 10–25 Mbps | Header/certificate sync, local note scanning, client-side blinded leaf proving (`~54 KB` leaf, secrets stay local). |
| **Validator** | 4–8 cores | 16–32 GB | 2–4 TB NVMe | 100 Mbps–1 Gbps | Comparable to an Ethereum home validator: verifies leaf proofs (V8–V10) or batch seals (`1.87–2.81 ms`, `v0.8.0` / V13 Proof Network), executes `fort-vm` calls, updates SMTs, signs `ML-DSA-65` finality votes. |
| **Archive Node** | 8–16 cores | 32–64 GB | 4–24 TB NVMe | 1 Gbps | Stores full genesis-to-tip verifiable history (`~4.6–5.0 GB/M` dense batched payments in Proof Network simulations), erasure-coded `FIP-108` shards, and receipts. |
| **Aggregation / Prover Worker** | 32–64+ cores (ARM64 NEON, x86_64 AVX2/AVX-512, or optional GPU) | 16–64 GB *(measured Linux `VmHWM`: `~0.53–0.55 GiB` peak RSS per L1-16 shard / `~8.3–8.5 GiB` @ 16 parallel shards; `~4.5 GiB` monolithic 4-level prover)* | 100 GB NVMe | 1–10 Gbps | Horizontally scalable stateless proving tier funded by the `20%` `FIP-110` Proof Network pillar + escrowed `prover_fee`s. Direct AWS `us-east-1` single-host `v0.5.2` benchmarks measured `200.62–230.27 core-ms/tx` on x86_64 AVX-512 (`c7a.4xlarge`: `66.88 TPS`, projecting `267.5 TPS` @ 64 vCPU, `$3.41/1M tx` OD / `$1.45/1M tx` Spot, `1.87 ms` cold verify, `537 MiB` shard / `4.50 GiB` monolithic RSS; `c7i.4xlarge`: `44.89 TPS` / `34.57 TPS` on 8 phys cores, projecting `179.6 TPS` @ 64 vCPU, `1.95 ms` cold verify, `537 MiB` shard / `4.48 GiB` monolithic RSS) and `441.83 core-ms/tx` on Graviton4 NEON (`c8g.4xlarge`: `35.68 TPS`, projecting `142.7 TPS` @ 64 vCPU, `2.81 ms` cold verify, `$4.97/1M tx` OD / `$1.82/1M tx` Spot, `563 MiB` shard / `4.50 GiB` monolithic RSS). |
| **RPC Gateway** | 4–8 cores | 16 GB | 2–4 TB NVMe | 1 Gbps | Public rate-limited HTTPS/WSS query edge and ephemeral leaf-proof relay to the proving tier. |

#### Cross-Network Comparison (Throughput, Transaction Size, Daily 1M Tx Storage & Node Hardware)

| Network | Typical Throughput | Typical Tx Size | Daily Size @ 1M Tx / Day | Typical Full / Validator Node Hardware | Privacy & PQ Posture |
|---|---|---|---|---|---|
| **Bitcoin** (L1) | ~7 TPS | ~250–400 B | ~0.25–0.40 GB / day | 2–4 cores, 4–8 GB RAM, 1–2 TB SSD, 25+ Mbps | Transparent · Classical (ECDSA/Schnorr) |
| **Ethereum** (L1) | ~15–30 TPS | ~150–400 B | ~0.15–0.40 GB / day | Home validator: 4–8 cores, 16–32 GB RAM, 2–4 TB NVMe (Archive: 16–32 cores, 64–128 GB RAM, 4–24 TB NVMe) | Transparent · Classical (ECDSA/BLS) |
| **Base** (Typical L2) | ~130–250 TPS *(30d mean ~129, peak ~248)* | ~150–300 B *(+ L1 DA blobs)* | ~0.15–0.30 GB / day *(compressed batch)* | 8–16 cores, 32–64 GB RAM, 4+ TB NVMe, 1 Gbps | Transparent · Classical (L1 DA) |
| **Zcash** (Shielded) | ~6–27 TPS | ~2.5–9.0 KB *(Orchard/Sapling)* | ~2.5–9.0 GB / day | 4–8 cores, 8–16 GB RAM, 500 GB–1 TB SSD | Shielded private pool · Classical curves |
| **Fortitude** (`v0.6.0` / V12 Target) | **250+ TPS target** *(horizontal provers)* | **`~4.6–5.0 KB`** *(batched `v0.8.0` V12 archive; ~54 KB unbatched leaf in live V10)* | **`~4.6–5.0 GB / day`** *(V12 batched `< 5 GB/M` target)* | Validator: 4–8 cores, 16–32 GB RAM, 2–4 TB NVMe · Separate horizontal provers (AVX-512 / NEON / GPU) | **Shielded by default · Post-quantum** (`120–131`-bit classical / `110–121`-bit Grover-adjusted conjectured + 8b outer commit PoW / `70–75`-bit Johnson + ML-DSA/ML-KEM; `v0.9.0` external audit pending) |

*Caveats:* Bitcoin, Ethereum, Base, and Zcash rows reflect indicative public ranges. Fortitude's `~4.6–5.0 GB/M` batched figures reflect dense synthetic payment batches (`N = 1,024` / `N = 256`, `162,940 B` outer seal = `159.1 B/tx`) before replication, SQLite overhead, sparse blocks, or contract calldata/deployment bytes; live Chain `4314` V10 blocks verify individual `~54 KB` leaves pending `v0.8.0` / Protocol V13 Proof Network activation. Full genesis cold replay, multi-host WAN consensus trials, and `v0.9.0` independent external cryptographic review and remediations remain mandatory before mainnet `v1.0.0`.

---

## 5. State Layer & Consensus

### 5.1 Transactional Merkleized State (`solid:chain-state`)
- **Data Model:** Per-contract isolated state via either legacy key-value (`solid:chain-state/kv@0.1.0`) or active V7/V8/V9 32-byte word storage (`solid:chain-state/slots@0.1.0` with `emit-event` and `fort:rcpt:v3:` eventful receipts), plus a **versioned depth-20 append-only KoalaBear Poseidon2-16 shielded note commitment tree** (`note_root`, `1,048,576` leaves per epoch with `rollover_note_tree_epoch` retaining archived epoch roots permanently so old notes remain spendable across rollover) and spent nullifier set (`nullifier_root`), with atomic snapshots and revert-on-trap semantics.
- **State Commitment:** Unified SHA3-256 `state_root` committing to `(accounts_root, note_root, nullifier_root)`.
- **Storage Backend:** Embedded SQLite (`SqliteStateProvider`) & in-memory (`MemoryStateProvider`) behind a swappable `StateProvider` trait.

### 5.2 Consensus & Block Production
- **Current Live Testnet (`Chain 4314` · `v0.6.0` · Protocol V10):** 4 multi-AZ ARM64 validators (`eu-west-2a/b/c`) running leader-rotating 3-phase BFT consensus (`3`-of-`4` strict `> 2N/3` quorum, `certificates_complete: true` from Block 1, view-change recovery, equivocation exclusion) over a live encrypted **`ML-KEM-768`** + **`ML-DSA-65`** TCP P2P mesh and `FIP-113` `FORTSS01`/`FORTAR01` chunked sync.
- **Pre-Audit Feature Completion (`v0.7.0` V11 & `v0.8.0` V12):** **`v0.7.0` (Protocol V11)** ships genesis economics (`FIP-100`/`101`/`104`), `FIP-103` paymasters, `FIP-114` L2 `shielded mapping` 64-root ring-buffer rollover, **`FIP-115`** general shielded contract custody & exclusive reservation buckets, `FIP-1967` UUPS/Transparent stdlib, `FIP-4337` AA, and Draft public FRCs (`FRC-721`/`1155`/`4626`), with **`FRC-134`** moved out of Core as a versioned application-layer reference contract + wire spec on top of `FIP-115`/`FIP-114` (zero L1 consensus changes). **`v0.8.0` (Protocol V13)** completes block-level Proof Network `batch_seal` consensus, P2P erasure-coded archive/`PoR` (`FIP-108`/`113`), unified KoalaBear `32 GiB` `PoRep`/`PoSt`, PQ randomness beacon, `100`-seat storage-weighted BFT consensus & governance (`FIP-102`, `FIP-105`–`112`), and `FIP-114` Level 3.
- **Audit, Remediations & Mainnet Genesis (`v0.9.0` → `v1.0.0` Mainnet `Chain 4134`):** **`v0.9.0`** is strictly a feature-frozen audit and remediations phase (zero new FIPs or FRCs) covering independent external PQ/STARK/storage-proof/VM/BFT/custody/contract audits, `A09`/`A10` compliance, remediations, and Chain `4134` dress rehearsal ahead of **`v1.0.0` Mainnet Genesis**.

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

### 6.1 Explorer JSON-RPC 2.0, REST, WebSocket Subscriptions & Dedicated API Key Tier (`v0.5.2`–`v0.7.2`)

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
  - `FIP-114` Level 2 (**Active on Chain `4314` Protocol V9–V12**) adds `Fip114L2Air` programmable circuits (`FTL2DS01` / `FTL2ST01` / `FTL2PF01`, `verifier_id = SHA3-256("fort:fip114:l2:verifier:v1:" || FTL2DS01)`, `<= 192 KiB` proof cap, `64`-entry VK cache, proof-weight-scaled fuel `65,000 + 15,000 * proof_weight + 500 * ceil_kib`), split compilation & `shielded mapping` 64-root ring-buffer rollover in `forc`, on-demand `caller-tag` imports (zero address/tag exposure), and the five initialized private standards `FRC-34`, `FRC-734`, `FRC-3455`, `FRC-2634`, and `FRC-4634`.
  - `FIP-115` (**Active on Chain `4314` Protocol V11–V12**) adds host-enforced native `FORT` contract custody, exclusive recyclable `ReservedBucket`s, caller-sealed CSPRNG exits, auditable `FIP-104` burns, and custody/bucket RPCs.
  - `FIP-1967` host `delegate-call` enforces `MAX_DELEGATE_DEPTH = 8`, `FIP-101` vesting immutability locks, homogeneous `kv`/`slots` mode checks, atomic overlay revert, and Protocol V12 reserved `0x00000000` creator/copier-only `init` + `FORTCLN1` / `clone-contract` code-copying.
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

## 9. Mainnet Monetary Policy, Fortitude Grants DAO, Shielded Custody & Proof-of-Storage Consensus Roadmap (`FIP-100`–`FIP-116` & `FRC-134`, Draft)

> **Status Note:** Live testnet **`v0.7.2`** (`Chain 4314`, **Protocol V12 multi-operator BFT shielded-only**, upgraded in-place from V10 → V11 at Block `14,815` → V12 at Block `18,502` with zero chain reset) operates with four multi-AZ BFT validators (`eu-west-2a/b/c`, strict `3`-of-`4` quorum, `certificates_complete: true` from Block 1) over an encrypted `ML-KEM-768` + `ML-DSA-65` TCP P2P mesh, with live `FIP-115` shielded contract custody & buckets, `FIP-104` certified `/supply` & `BlockHeader.supply_root`, `FIP-100` fixed resource fees (`fixed-fort-v1`), `FIP-103` shielded fee sponsorship, `FIP-114` Level 2 circuits & 64-root ring-buffer rollover, special-cased `0x00000000` `init` with creator/copier-only enforcement (`FORTDEP1`, `FORTCLN1`, `clone-contract`/`init-cloned`), `FIP-113` `FORTSS01` chunked snapshots + `FORTAR01` history, pure-Rust SigV4, and internal Prometheus `/metrics`. Disposable testnet balances do **not** convert to mainnet `FORT`. Retired historical Chain `4080` (`v0.4.6`) ended at 38 blocks / 21 sparse checkpoints (`3, 10, 20–38`). **`v0.8.0`** (Protocol V13) completes the Proof Network & Proof-of-Storage feature freeze, **`v0.9.0`** is reserved for independent external security audits, remediations, and Chain `4134` dress rehearsal, and **`v1.0.0`** launches Mainnet Genesis. Storage-proof credits, penalties, issuance, and storage-weighted consensus remain observation-only on Chain `4314`.

- **No-ICO, Hard-Capped Supply & Fortitude Grants DAO ([FIP-100](./specs/FIP-100.md), [FIP-101](./specs/FIP-101.md), [FIP-103](./specs/FIP-103.md), [FIP-104](./specs/FIP-104.md), [FIP-112](./specs/FIP-112.md), [FIP-116](./specs/FIP-116.md)):**
  - Fixed maximum supply of **`100,000,000 FORT`** (`10^18` base units per `FORT`) applied to both **Mainnet (`Chain 4134`)** and **Maranaia Testnet (`Chain 4314`)** (with strict zero-conversion isolation between testnet and mainnet):
    - **`60%` (`60M`) Permissionless Network Rewards:** Unminted at genesis; emitted strictly over 20+ years (4-year halvings starting at `7.5M/yr`) across storage capacity, archive preservation, permissionless Proof Network sealing, BFT consensus, and verified retrieval (`FIP-110`, `FIP-112`).
    - **`30%` (`30M`) Fortitude Grants DAO (20-Year Linear Vesting, `FIP-116`):** Prefunded across four immutable, strictly ring-fenced **20-year** linear vesting contracts (`10%` / `3M` unlocked at genesis, `1.35M/yr` = `112,500/mo` subsequent vesting; `9.75M` after 5y, `16.5M` after 10y, `30M` after 20y): **`15M` (`15%`) Ecosystem Development**, **`5M` (`5%`) Community Adoption**, **`5M` (`5%`) Sponsored Transaction Pool** (funding DAO-approved project sponsorship grants via an on-chain Smart Contract Sponsorship Registry strictly from already-vested funds under `FIP-103`), and **`5M` (`5%`) Security Audits, Research & Bug Bounties**. Released exclusively into on-chain `FIP-115` DAO custody with zero Grexie spend keys, implemented using Fortitude's own `FIP-114` Level 2 commit-reveal voting and `FIP-115` shielded milestone payouts (`grants.fortitude.grexie.com` as a stateless public interface), protected by `30`–`180`-day sector maturity weighting, rolling expenditure ceilings, `7`–`30`-day timelocks, a `> 1/3` emergency veto brake, and a sound three-dimensional reputation model (`R_val`, `R_grant`, `R_rev`).
    - **`10%` (`10M`) Grexie Development Treasury (10-Year Linear Vesting Retained):** Sole exception retaining **10-year** vesting (`1M` at genesis, `9M` linearly over 10 years = `900k/yr`), paid strictly to Grexie's pinned KoalaBear `forts2:` shielded wallet (`fort1g4cksmed4xdl9hlzegpa7c5ns6lwq2cw7qtqe8mcdxytlg8r5nystpsduq`).
  - No protocol ICO, mandatory staking purchase, or investor mint. Grexie's proposed private sale is strictly limited to `400,000 FORT` from its own initial `1,000,000 FORT` release within its `10%` Development Treasury. None of the four Fortitude Grants DAO pools or validator rewards can fund it, and the `100M` supply ceiling is unchanged.
  - `FIP-100` (`fixed-fort-v1`, **active on Chain `4314` V11+**) fixes base fees at `0.00000005 FORT` (`50,000,000,000` base units) per shielded transfer, `0.0000001 FORT` (`100,000,000,000` base units / `1,000,000` per fuel) per simple call, and `0.00000025 FORT + 1,000,000/byte` per contract deploy (`0.000000315536 FORT` for 64 KiB). No exchange rate enters the calculation; tips above the base floor are settled to a shielded proposer note or burned deterministically when no proposer shielded address is configured.
- **Permissionless Proof of Storage + Fast BFT Finality ([FIP-102](./specs/FIP-102.md), [FIP-105](./specs/FIP-105.md)–[FIP-111](./specs/FIP-111.md), [FIP-113](./specs/FIP-113.md)):**
  - Zero initial `FORT` required to validate (`FIP-102`): operators commit standardized **`32 GiB`** sectors (`Reserved Capacity` atomically replaceable by `Archive Capacity` containing `6`-of-`10` erasure-coded historical blocks, ZK-STARK witnesses, receipts, snapshots, bytecode, encrypted notes, nullifiers, and finality certificates per `FIP-108`).
  - Three working cryptographic layers (`FIP-105`–`FIP-107`, `FIP-113`): post-quantum-compatible **Proof of Replication (`PoRep`)**, asynchronous recurring **Proof of Spacetime (`PoSt`)**, and beacon-audited **Proof of Retrievability (`PoR`)**—decoupled from the rotating `100`-seat BFT finality cycle (`> 2/3` uniform `1×` per-GiB voting weight, `< 1/3` Byzantine safety, `FIP-109`).
  - **Shielded Validator & Proof Network Rewards (`FIP-110`):** Paid directly into shielded notes across five pillars inside the capped `60M` pool (`30%` sustained storage capacity, `25%` useful archive preservation, **`20%` permissionless Proof Network aggregate seals** with anti-front-running `prover_payout` binding, `15%` BFT consensus participation, `10%` verified retrieval; illustrative archive reward multipliers `1×` / `1.25×` / `1.5×` from a capped budget; `7`-day initial reward maturity; `FIP-111` fault suspension & automatic shard reassignment).
  - **Programmable Shielded Contracts, Custody & Upgradeability ([FIP-114](./specs/FIP-114.md), [FIP-115](./specs/FIP-115.md), [FIP-1967](./specs/FIP-1967.md), [FRC-134](./specs/FRC-134.md)):** `FIP-114` Level 1 (**Active since `v0.5.0`**) exposes fuel-metered `poseidon2-hash`, `poseidon2-compress`, and `verify-stark` (`FTKOAL01` & `FTSTMT01`) host primitives; **Level 2 (Active on Testnet V9–V12)** adds compiler-generated `shielded external` circuits (`Fip114L2Air`, `FTL2ST01`), `shielded mapping` Poseidon2 trees with 64-root ring-buffer rollover, proof-weight-scaled fuel, and the five private contract standards `FRC-34`, `FRC-734`, `FRC-3455`, `FRC-2634`, and `FRC-4634`; **Level 3 (`v0.8.0` / Protocol V13)** targets private cross-contract composability before feature freeze. **`FIP-115` (Active on Testnet V11+)** ships host-enforced shielded contract custody and exclusive `ReservedBucket`s, with **`FRC-134`** decentralised service settlement shipped outside Core as an application-layer reference contract + wire spec. **`FIP-1967`** ships deterministic host `delegate-call` proxying (`MAX_DELEGATE_DEPTH = 8`, 4 canonical `SHA3-256` slots, Forlica stdlib UUPS/Transparent proxies, and `FIP-101` vesting immutability locks), and **Protocol V12 (`v0.7.1`)** adds special-cased `0x00000000` creator/copier-only `init` and contract code-copying (`FORTDEP1`, `FORTCLN1`, `clone-contract` / `init-cloned`).
  - **Staged Rollout (All FIPs & FRCs Pre-`v0.9.0`):** **`v0.6.0`** (Protocol V10: 4-validator multi-AZ BFT, `certificates_complete: true` from Block 1, `ML-KEM-768` + `ML-DSA-65` TCP P2P mesh, `FIP-113` chunked snapshots & `FORTAR01` history) → **`v0.7.0`–`v0.7.2`** (Live Testnet Chain `4314`, Protocol V11 → V12: `FIP-101` KoalaBear treasury custody ceremony & vesting, `FIP-104` `BlockHeader.supply_root` & certified `/supply`, `FIP-100` fixed resource fees, `FIP-103` shielded paymasters, `FIP-114` L2 64-root ring-buffer rollover, Honeypot `FRC-34` support, `FIP-115` general shielded contract custody & exclusive reservation buckets, `FRC-134` application-layer settlement spec & SDK helpers, `FIP-1967` stdlib, `FIP-4337` AA, `FRC-721`/`1155`/`4626`, reserved `0x00000000` creator/copier-only `init` and contract code-copying) → **`v0.8.0`** (Protocol V13 — Feature Freeze: block-level Proof Network `batch_seal` consensus & stateless prover workers, `FIP-108`/`113` P2P erasure-coded archive & `PoR`, unified KoalaBear `32 GiB` `PoRep`/`PoSt`, PQ randomness beacon, `FIP-102`/`105`–`112` permissionless storage-weighted 100-seat BFT & five-pillar emissions, and `FIP-114` Level 3) → **`v0.9.0`** (Feature Freeze — Audit & Remediations: zero new FIPs or FRCs; independent third-party PQ/STARK/storage-proof/VM/BFT/custody/contract security audits, `A09`/`A10` compliance, full remediations, live block explorer & Chain `4134` multi-operator dress-rehearsal testnet) → **`v1.0.0`** (Mainnet Genesis on Chain `4134`: audited public launch of the complete, remediated protocol).

### Checkpoint reporting in the review build

The certificate count and endpoints describe the local index, including entries beyond the first 1,000 heights. An empty index has null endpoints. The reconciliation field reports the greatest endpoint of a peer height page checked against the local index. Zero means no nonempty page has been confirmed. It can lag finality and does not imply a certificate at every height. Use the paged list to inspect sparse coverage. Archive history and certificate coverage are independent.
