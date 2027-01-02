# Forlica & `forc` — Smart Contract Language Specification

- **Category:** Core / Smart Contract Language & Compiler
- **Lifecycle:** Active-Testnet (`Chain 4314`) / Planned-Mainnet (`Chain 4134`)
- **Protocol-Baseline:** `v0.9.5` / Protocol `V18`
- **Status:** Active (`v0.9.5`)
- **File Extensions:** `.for` (Forlica) and `.sol` (Solidity `0.8.x` with bidirectional `.for` ↔ `.sol` imports & inline Yul `assembly { ... }`)
- **Compiler Binary:** `forc >= 0.9.4` (`crates/forc`; supports native Solid VM `tag40` (`ft1...` Base36) contract+chain checksum verification, `bytes40`, distinct 32B `address`, host-backed `tload`/`tstore`, `custody.emitSealedOutput` `1,813` B `FIP-118` envelopes, big-endian `bytes32`, exact non-power-of-2 integer widths, `FTL2ST02` domain binding, and `ValRep::I32`/early-return/UDVT/reproducibility hardening)
- **Target Runtime:** Fortitude Deterministic Integer-Only Chain Mode (`fort:contract@0.1.0`, WASI Preview 2 Component Model)
- **Role:** Canonical base language for all Fortitude **FIP** and **FRC** standards.

> **Normative Language (BCP 14):** The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear in all capitals, as shown here.

---

## 1. Overview
**Forlica** is a Solidity-familiar, statically typed, strictly integer-only smart contract language engineered specifically for the **Fortitude (`FORT`)** Solid Wasm runtime. Its standalone compiler **`forc`** compiles `.for` source files directly into validated WASI Preview 2 `.wasm` components and `.solid` envelopes — with **zero floating-point opcodes** and **zero external toolchain dependencies** (`rustc` is not required).

## 2. Type System (Deterministic Integer-Only)
All numeric types align 1-for-1 with `solid:crypto-pq/types` and `FIP-4`:

| Forlica Type | Canonical FIP-4 Type | Wire Encoding | Notes |
|---|---|---|---|
| `bool` | `bool` | 1 byte (`0x00`/`0x01`) | Boolean |
| `uint8` / `uint16` / `uint32` / `uint64` | `u8` / `u16` / `u32` / `u64` | 1 / 2 / 4 / 8B LE | Native power-of-2 unsigned scalars |
| `int8` / `int16` / `int32` / `int64` | `i8` / `i16` / `i32` / `i64` | 1 / 2 / 4 / 8B LE | Native power-of-2 two's-complement signed scalars |
| `uint24`, `uint40`, ..., `uint248` / `int24`, ..., `int248` | `uint<N>` / `int<N>` | Exact `N/8`B LE | **Exact non-power-of-2 integer widths (`forc >= 0.8.7`):** preserved through AST, ABI, checked arithmetic, range-checked casts, and tight storage packing — never silently widened |
| `uint128` / `int128` | `uint128` / `int128` | 16B LE | Fixed-width 128-bit integers |
| `uint256` (`uint`) / `int256` (`int`) | `uint256` / `int256` | 32B LE (`[u64; 4]`) | Default token/DeFi integer precision |
| `bytes1`..`bytes32` | `bytes1`..`bytes32` | `1`..`32`B **big-endian** | **Canonical big-endian byte arrays (`forc >= 0.8.7`):** left-aligned, `bytes32(x)` / `uint256(b)` preserve big-endian byte order consistent with Solidity, `slots` storage, `sha3`, and `poseidon2`; `bytes4` is FIP-4 selector / FRC-165 ID |
| `tag40` | `tag40` | 40B (`raw_tag[32] \|\| checksum[8]`, `ft1...` Base36) | **Canonical privacy-preserving caller/holder/beneficiary identity (`msg.sender`):** 64-bit `(chain_id, this.address)` SHA3-256 checksum verified automatically at ABI entry via Solid VM `verify-tag40`; occupies 1 single 32B storage slot (`raw_tag` persisted, checksum reconstructed on read via `derive-tag40`). Implicit coercion between `tag40` and `address` is forbidden; built-ins: `tag40(0)`, `tag40(b)`, `tag40.fromBytes(b)`, `tag40.forSelf(x)`, `tag40.forContract(x, target)`, `tag40.verify(b)`, `tag40.verifyFor(b, target)`, `bytes40(t)`, `bytes32(t)`, `address(t)` |
| `bytes40` | `bytes40` | 40B raw | Cross-contract unverified external `tag40` pass-through (e.g. `IFRC20Receiver.onFRC20Received(bytes40 from, ...)` or `FRC4626Vault.withdraw(..., bytes40 receiver, tag40 owner)`) verified on arrival by the target contract |
| `address` | `address` | 32B **big-endian** raw (`fort1...` Bech32m) | Global Fortitude contract, account, or validator address (`this.address`, `ContractRef`, `cloneContract`). Auto-derives callee-scoped `tag40` when passed to a typed external call expecting `tag40` |
| `tag32` *(legacy)* | `tag32` | 32B raw | Deprecated pre-`v0.9.4` unchecksummed caller tag retained only for historical replay |
| `string` / `bytes` | `string` / `bytes` | `u16` LE len + UTF-8/raw | Dynamic data |
| `mapping(K => V)` | Persistent state | Target-specific | Single and nested mappings |
| `noteset` | Private state | Depth-20 Poseidon2 tree + 64-root ring + nullifiers | `FIP-114` Level 2 commitment tree & rolling root history (9 slots, `ty: "noteset"`; top-level private/internal state var only) |
| `merkle20` | Circuit-only (`private`) | 20 × `(bool, bytes32)` | `FIP-114` Level 2 authentication path witness |

Floating-point literals (`1.5`) and floating-point types (`f32`, `f64`, `float`, `double`, `fixed`) are **rejected at lex time** and again by `FortVm`'s integer-only validation gate. All `uint256` arithmetic (`+`, `-`, `*`, `/`, `%`) uses **checked overflow/underflow/div-by-zero** semantics that revert atomically.

## 3. Privacy & Built-in Context
- `msg.sender` (`tag40`): Maps to `solid:chain-ctx/context::caller-tag40()`, returning the `(chain_id, this.address)`-checksummed 40-byte contract-scoped caller tag (`ft1...` Base36). Never exposes the caller's persistent `fort1...` address. **Emitted strictly on demand** — contracts using `FIP-114` Level 2 (`FRC-34`, `FRC-734`, `FRC-3455`, `FRC-2634`, `FRC-4634`) that never reference `msg.sender` / `msg.callerTag` compile with **zero `caller-tag`/`caller-tag40` Wasm imports**.
- `this.address` (`address`): Maps to `solid:chain-ctx/context::contract-address()` (canonical 32-byte `fort1...` address).
- `block.number` (`uint64`): Maps to `solid:chain-ctx/context::block-height()`.
- `block.timestamp` (`uint64`): Maps to `solid:chain-ctx/context::block-timestamp()`.
- `gasleft()` (`uint64`): Maps to `solid:chain-ctx/context::gas-remaining()`.
- `sha3(x)` (`bytes32`): Maps to `solid:crypto-pq/primitives::sha3256(x)`.
- `crypto.poseidon2(x)` / `crypto.poseidon2Compress(l, r)` (`bytes32`): Active `FIP-114` Level 1/2 KoalaBear width-16 Poseidon2 algebraic hash & 2-to-1 compression (`solid:crypto-pq/primitives::poseidon2-hash` / `poseidon2-compress`).
- `zk.verify(verifier_id, proof, public_inputs)` (`bool`): Active `FIP-114` Level 1/2 host Plonky3 STARK verification (`solid:crypto-pq/primitives::verify-stark`), supporting `FTKOAL01` wallet leaves, `FTSTMT01` outer batch seals, and `FTL2ST02` (`v0.8.7`; legacy `FTL2ST01` for historical replay) `Fip114L2Air` contract circuit statements.
- `function <name>(...) external shielded [returns (...)] { ... circuit { ... } ... }`: Active `FIP-114` Level 2 split-compiled zero-knowledge function (`forc >= 0.8.9`, also `public shielded`):
  - **Bi-Directional Explicit `shielded` & Check-Then-Effect Rule:** `shielded` is mandatory whenever a function declares a `circuit { ... }` block or `private` witness parameter, and every `shielded` function MUST contain **exactly one** unconditional top-level `circuit { ... }` block strictly **before any state change** (no storage write, `noteset.insert`/`nullify`, `timer.cancel`, `emit`, `defer`, `assembly`, `try/catch`, mutable call, parameter mutation, or early `return` before `circuit { ... }`; read-only `require(...)` guards and `view`/`pure` helpers are permitted before `circuit { ... }`).
  - **Automatic `(chain_id, this.address)` Domain Binding (`FTL2ST02`, `ZK-010`):** `forc >= 0.8.7` emits `FTL2ST02` envelopes binding `solid:chain-ctx/context::chain-id()` and `this.address` into the host `Fip114L2Air` public domain context automatically—even when the circuit body omits `this.address`.
  - **Contract-Name-Independent Canonical `verifier_id` (`FRC-002`):** `Fip114Program.name` is canonicalized to `<InterfaceName>::<fnName>` when implementing a standard interface (else `fip114::<canonical_signature>`), decoupling cosmetic contract names from `verifier_id` so independent conforming deployments share identical verifier IDs.
  - **Circuit Statement & Literal Rules (`ZK-009`, `ZK-011`, `FORLICA-005`):** `circuit { ... }` supports exact equality/inequality (`==`, `!=`, additive conservation `a + b == c + d` over non-negative `uint128` limbs, `poseidon2(...)`, `merkleRoot(...)`, `bind(...)`); inequality operators (`<=`, `<`, `>=`, `>`) are NOT native circuit ops (express `a <= b` as `b == a + slack` over private `uint128 slack`). Integer literals `>= 2^26` (`67,108,864`) in `u128 != LIT` or `poseidon2(DOM, lit)` are rejected/normalized to canonical `limbs5_pad8` to prevent KoalaBear field truncation. **Every** public parameter — including dynamic `bytes`, `string`, and `T[]` (with the sole exemption of the trailing `bytes memory zkProof` transport argument, matched by both name and `bytes` type) — MUST be bound inside `circuit { ... }` (via constraint, `bind(...)`, or `poseidon2Bytes(...)`, which remain valid even after `require(...)` promotion) or unconditionally committed to a circuit-bound `bytes32` parameter via top-level settlement `require(boundHash == crypto.poseidon2(...))`.
  - **Hardened Proof Size Ceiling (`ZK-002`):** `zkProof` arguments use 4-byte `u32` LE framing up to **`262,144` bytes (`256 KiB`)** in `v0.9.0` (accommodating standalone `FTL2PF02` proofs under `log_blowup = 4`, `q = 54` [`52` in V16], `query_pow = 18`, `commit_pow = 16`, `batch_pow = 20`, `ood_pow = 12`).
- **`FIP-115` Native Custody Builtins (`forc >= 0.9.0`, Exact 6 Builtins):**
  - `custody.accept() -> uint128`: Accepts attached `disclosed_value > 0` into `free_balance`.
  - `custody.balances() -> (uint128 totalCustody, uint128 reservedTotal, uint128 freeBalance)`: Queries host-enforced custody totals as a 3-tuple `(totalCustody, reservedTotal, freeBalance)`.
  - `custody.burn(uint128 amount)` *(returns `void`)*: Permanently burns `amount` from `free_balance` (reflected in `FIP-104` `total_contract_burned`).
  - `custody.emitSealedOutput(uint128 amount, bytes memory envelope) -> bytes32` *(canonical `FIP-118` `1,813`-byte layout)*: Emits a confidential caller-sealed `FIP-115` native `FORT` shielded note from `free_balance` using an exact **`1,813`-byte `SealedNoteEnvelope`** (`stealth_pk_hash[32] || blinding[32] || kem_alg[1=0x02] || kem_ct[1568] || aead_ct[180]`, where `kem_alg` is at byte offset `64`, `aead_ct = ephemeral_tag[4] || mac[32] || ciphertext[144]`, and the first 32 bytes MUST be the derived one-time `stealth_pk_hash`, never raw static `spend_pk`), returning the 32-byte note commitment.
  - `custody.acceptNote() -> bytes32`: Accepts an attached Mode B hidden-amount `CustodyNote` (0 arguments) and returns its 32-byte commitment (`noteCm`).
  - `custody.forwardNote(bytes32 noteCm, address target, bytes memory payload) -> bytes memory`: Atomically forwards Mode B `noteCm` across a cross-contract call to `target` with `payload` and returns the callee's raw response bytes.
  - *Note on Exclusive Reservation Buckets:* Per-bucket primitives (`reserve-bucket`, `encumber-bucket`, `payout-from-bucket-sealed`, `burn-from-bucket`, `release-bucket-to-free`, `rebalance-buckets-batch`) are exposed in the raw Rust WASI Preview 2 WIT interface `solid:chain-ctx/custody@0.1.0` (used by `examples/frc134-settlement`), NOT as `custody.pushPayout` / `custody.reserve` / `custody.release` / `custody.reclaim` Forlica builtins.
- **Contract Cloning (`FORTCLN1`):** `cloneContract(address sourceAddr, bytes32 salt, bytes memory initPayload) -> address` (3-argument builtin cloning deployed bytecode and optionally invoking creator/copier-only `0x00000000` `init`).
- **Gas-Capped Cross-Contract Calls (`forc >= 0.8.7`):** External interface calls support `{gas: g}` (lowering to `call-contract-gas`, `static-call-gas`, and `delegate-call-gas` on `solid:chain-ctx/context@0.1.0`) alongside `{value: v}` custody forwarding.
- **Duplicate Declaration Diagnostics:** `forc >= 0.8.7` rejects conflicting duplicate contract/interface/library/struct/enum declarations across multi-file imports at compile time.
- `msg.attachedCommitment` (`bytes32`), `msg.hasDisclosedValue` (`bool`), `msg.disclosedValue` (`uint128`): Shielded call value context accessors.
- `require(cond, "reason")` / `revert("reason")`: Atomically rolls back storage writes and pending events and returns `Err("reason")`.
- **Automatic FRC-165 Introspection:** Declaring `contract MyToken is IFRC20, IFRC165` automatically synthesizes `supportsInterface(bytes4)` (`0x80ada41b`) returning `true` for `0x80ada41b` and every declared interface's exact XOR ID (e.g. `0x4b0d7034` for `tag40`-native `IFRC20`).

## 4. `forc` CLI Usage
```bash
# Compile a Forlica contract to WASI P2 .wasm + .solid + FIP-4 JSON ABI
forc build examples/forlica/FRC20.for \
  --out frc20.wasm \
  --solid frc20.solid \
  --abi frc20.abi.json

# Compile a Forlica FIP-114 Level 2 shielded contract (.solid + ABI + pinned circuit manifest)
forc build examples/forlica/FRC34.for \
  --storage slots \
  --out frc34.wasm \
  --solid frc34.solid \
  --abi frc34.abi.json \
  --circuits frc34.circuits.json

# Print deterministic FIP-4 SHA3-256 selectors & FRC-165 interface IDs
forc selectors examples/forlica/FRC34.for

# Emit FIP-4 JSON ABI to stdout
forc abi examples/forlica/FRC20.for
```

## 5. Storage targets & Transient Storage (`tload` / `tstore`)

Fortitude **`v0.8.9`** (Protocol V16) defaults `forc build` to **`--storage slots`** (`solid:chain-state/slots@0.1.0`) while retaining opt-in `--storage legacy` (`solid:chain-state/kv@0.1.0`) for historical V6 KV layout replay, alongside `FIP-114` Level 2 `noteset` / `function ... external shielded` + `circuit { ... }` (`FTL2ST02`), `FIP-114` Level 3 gas-capped `call-contract` / `static-call`, `FIP-115` shielded custody (`custody.emitSealedOutput`), `FIP-117` native deferred execution (`defer(timestamp[, gasLimit]) [if (guard)] { ... }`, first-class `timer` handles in state/locals/mappings/structs/arrays with never-reverting `.cancel()`, live consensus truthiness `if (_timer)` / `require(!_timer, ...)`, `public timer` getters returning `bool`, V16 inline `gasLimit` cap, and `v2` upgrade-safe continuation opcodes), host-backed `tload`/`tstore`, `fallback()` raw-return proxy passthrough, and reserved `0x00000000` creator-only `init` + `FORTCLN1` cloning. Build a **slots contract** (explicit flag optional in `v0.8.9`) as follows:

```bash
forc build examples/forlica/FRC20.for --storage slots --layout frc20.layout.json \
  --out frc20.v7.wasm --solid frc20.v7.solid --abi frc20.v7.abi.json
```

The Rust entry point is `compile_for(source, name, StorageTarget::Slots)`. The legacy `compile_source` API is unchanged. Both targets expose identical FIP-4 call parameters, returns and selectors. The V7 compiler bounds the component and packaged deployment at 65,536 bytes each. There is no aggregate mapping size, holder count or contract data quota. Per-call fuel, access declarations and field encodings still apply.

### Layout and upgrades

The slot target imports only `solid:chain-state/slots@0.1.0` for state. A missing word reads as zero and storing zero removes the entry. The Wasm runtime meters first and subsequent accesses, and caps successful refunds at 20% of gross VM fuel. This is a storage model for Solid Wasm. It does not execute EVM bytecode.

The layout file lists fields in declaration order. Slot numbering starts at zero. Consecutive fixed fields share a 32-byte word when they fit. Offsets count bytes from the least significant end. Values are big-endian integers or raw 32-byte tags and byte strings. FIP-4 integers on the call wire remain little-endian. Each mapping and dynamic byte field begins a fresh word. The all-ones slot is reserved for the one-time constructor flag. Keep every existing field's type, base and offset stable. Append new fields only after comparing both layouts. A KV contract needs an explicit successor and verified state migration.

For a fixed-width mapping key and parent word, compute `keccak256(encodedKey || parent)`. Unsigned integers are zero-extended, signed keys are sign-extended, and bytes4 keys are right-padded. Use the result as the parent of the next key in a nested mapping. Dynamic `string` and `bytes` mapping keys use `SHA3-256` key hashing in `--storage slots` mode, and fixed (`T[N]`) and dynamic (`T[]`) storage arrays are supported (see Section 6). This hash is distinct from FIP-4 SHA3-256 selectors.

Strings and bytes use the [Solidity short and long layout](https://docs.soliditylang.org/en/latest/internals/layout_in_storage.html#bytes-and-string). At most 31 bytes go into the high end of the word, with twice the byte count at the low end. Longer values store twice the byte count plus one. Data begins at `keccak256(parent)` and spans successive words. Shrinking clears obsolete words. The FIP-4 length prefix allows 65,535 bytes per value and fuel can impose a smaller practical limit. Each touched word is metered and subject to the declared access scope.

### Transient Storage (`tload` / `tstore` — EIP-1153 Semantics in `forc >= 0.8.7`)

In `forc >= 0.8.7` (`--storage slots`), Yul `tload(slot)` and `tstore(slot, value)` lower directly to host-backed **`solid:chain-state/slots@0.1.0::{tload, tstore}`** backed by `TxOverlay`:
- **Transaction-scoped & contract-isolated:** Transient words persist across nested calls (`call-contract`, `delegate-call`, reentrant callbacks) within the same transaction for the active contract's storage context and are cleared automatically at transaction end.
- **Revert-safe:** Child call reverts/traps roll back transient writes atomically via `TxOverlay` checkpoints.
- **Static-call protected:** `tstore` traps deterministically inside `static-call` frames.
- **Critical Upgrade Warning (`FORLICA-002`):** Pre-`0.8.7` builds of `forc` lowered `tload`/`tstore` to per-invocation guest linear memory, which **reset to zero on reentrant calls** and MUST NOT be used for reentrancy locks. All contracts relying on `tload`/`tstore` MUST be compiled with **`forc >= 0.8.7`**.

### Receipt events

V7 slot contracts emit ordered public event records into successful receipts. The VM charges 375 fuel plus 8 per byte. It permits at most 64 nonempty events totaling 4,096 bytes per transaction. A failed call discards both events and writes. This removes the growing per-transfer event mapping from new token contracts. Token balances and allowances still occupy storage.

Eventless receipts omit `events` and retain the exact `fort:rcpt:v2:` digest. For a receipt with events use `fort:rcpt:v3:`, the same field order through the length-prefixed output, then a little-endian u32 count and a little-endian u32 length followed by the raw bytes of each event in order. The receipt commitment binds both event contents and boundaries. Use a V7-aware client for these receipts.

---

## 6. Forlica `v0.9.4` vs. Solidity `0.8.x` — Feature-for-Feature Comparison & Known Divergences

Forlica `v0.9.4` (Protocol V17) supports a broad Solidity `0.8.x`-familiar subset — including `FIP-117` native `defer(...)`, host-backed `tload`/`tstore`, `custody.emitSealedOutput`, native contract+chain-checksummed `tag40` (`ft1...` Base36), `bytes40`, `address`, canonical big-endian `bytes1..bytes32`, exact non-power-of-2 integer widths, `FTL2ST02` automatic domain binding, gas-capped cross-contract calls, `fallback()` raw-return proxy passthrough, `msg.data` with O(1) `msg.data.length`, strict `abi.decode` trailing-byte rejection, `--storage slots` default, and `forc check-upgrade` — while enforcing Fortitude's deterministic integer-only Wasm execution, post-quantum cryptography, shielded-by-default privacy invariants, and stricter safety semantics where intentional divergences from Solidity exist (documented below).

### Intentional Safety & Semantic Divergences from Solidity `0.8.x` (`FORLICA-004`)
1. **Checked Narrowing & Signed/Unsigned Integer Casts (Revert vs. Silent Truncation):** Unlike Solidity (where explicit narrowing casts such as `uint8(x)` or signed/unsigned casts such as `uint64(int64Val)` / `int8(uint8Val)` silently truncate high bits or reinterpret two's-complement bit patterns), Forlica enforces **checked range and sign bounds** on narrowing and signed↔unsigned integer coercions and casts (both scalar `8..64` and wide `72..256`, including `uint128(bytes32)` high-byte checks), **reverting atomically** on out-of-range or sign-violating values. Fixed-bytes casts (`bytesN(bytesM)`) follow Solidity's left-aligned big-endian truncation/zero-padding semantics.
2. **Implicit Narrowing & Default Fall-Through Returns:** Because `emit_coerce` applies the same checked range/sign conversion across assignment, argument, and return sites, implicit integer narrowing that is a compile error in Solidity may compile in Forlica with a **runtime range check that reverts** if out of bounds; developers should still write explicit casts for portability. Likewise, if control falls off the end of a non-void function without hitting an explicit `return`, Forlica emits the type's deterministic zero/default value (matching Solidity's implicit named-return zero-initialization, even for unnamed returns) rather than rejecting missing return paths at compile time.
3. **No `storage` Reference Pointers (Compile-Time Rejection):** `storage` data-location reference variables, parameters, return values, and tuple declarations for reference types (`struct`, `T[]`, `T[N]`, `mapping`, `bytes`, `string`) are **rejected at compile time** (`FORLICA-001`) instead of silently copying. Mutate state variables directly (e.g., `orders[id].amount = x`) or copy explicitly into `memory`.
4. **By-Value `memory` Struct Semantics & Aliasing / Parameter Mutation Guards:** Forlica lowers `memory` structs into flat field locals rather than heap reference pointers. Consequently:
   - Aliasing a local memory struct (`S memory b = a;` or post-declaration `b = a;`) is **rejected at compile time** so mutations to `b` can never silently fail to update `a`.
   - Mutating a `memory` struct parameter (`t.a = ...`, `t.a += ...`, `t.a++`, `delete t.a`) inside an `internal`, `private`, `public`, or `library` function is **rejected at compile time** (`FORLICA-001`); return the updated struct by value instead (`function update(S memory t) internal pure returns (S memory)`).
5. **Modifier State-Variable Hygiene (`FORLICA-002`):** State-variable references inside a `modifier` body are qualified to `this.<stateVar>` prior to splicing into target functions, preventing target function parameters or locals with the same name (e.g., `function setOwner(address owner) external onlyOwner`) from shadowing contract state.
6. **Exception & Error Handling:** `try`/`catch` supports `catch Error(string memory)`, `catch (bytes memory)`, and bare `catch { ... }`, while `catch Panic(uint256)` is **rejected at compile time** (arithmetic/array traps revert as strings/low-level bytes rather than EVM `Panic(uint256)` ABI selectors).

| Category | Feature | Solidity `0.8.x` | Forlica `v0.8.9` (`forc >= 0.8.7`) | Status / Notes |
|---|---|---|---|---|
| **Arithmetic** | Checked-by-default `+`, `-`, `*`, `/`, `%`, `**`, unary `-` | Reverts (Panic `0x11`/`0x12`) | Reverts deterministically on overflow, underflow, div-by-zero | **Divergent panic encoding** (string/bytes revert, not EVM `Panic(uint256)`) |
| **Arithmetic** | `unchecked { ... }` wrapping blocks | Wraps mod `2^N`; div/mod by 0 still reverts | Wraps mod `2^N` for `+`, `-`, `*`, `**`, unary `-`, `++`, `--`; div/mod by 0 reverts | **Aligned** |
| **Arithmetic** | Narrowing & signed/unsigned integer casts (`uint8(x)`, `int64(u)`, etc.) | Silently truncates / reinterprets bits | **Reverts on out-of-range or negative→unsigned / overflow unsigned→signed values** | **Intentional safety divergence** (`FORLICA-004`) |
| **Arithmetic** | Floating-point (`float`, `f32`, `f64`, `fixed`) | `fixed`/`ufixed` reserved | **Intentionally forbidden** at lex time & VM gate | **Fortitude invariant** (consensus determinism) |
| **Operators** | Precedence (`|| < && < == != < cmp < \| < ^ < & < << >> < +- < */% < **`) | Exact C/Solidity table, right-assoc `**` | Exact Solidity `0.8.x` precedence & right-assoc `**` | **Aligned** |
| **Operators** | Bitwise `&`, `\|`, `^`, `~`, shifts `<<`, `>>`, compound `%=`/`&=`/`\|=`/`^=`/`<<=`/`>>=`, `++`/`--`, ternary `?:` | Full support | Full support on scalar (`8..64`) and wide (`128`/`256`/`bytes32`) | **Aligned** |
| **Control Flow** | `if`/`else`, `while`, `do..while`, general `for (init; cond; post)`, `break`, `continue`, lexical blocks `{ ... }` | Full support (compile error on missing return) | Full support (plus bounded `for` unrolling inside `circuit { ... }`; missing `return` falls through to zero/default value) | **Divergent fall-through return** (`FORLICA-004`) |
| **Types** | `bool`, `uint8..uint256`, `int8..int256`, `bytes1..bytes32`, `string`, `bytes`, `hex"..."` | Full support | Full support (`bytes1..bytes32`, `bytes.length`, `bytes[i]`, `bytes(s)`/`string(b)`, `bytes.concat`/`string.concat`) | **Aligned** (implicit integer narrowing checked at runtime) |
| **Types** | Caller / Contract address type | 20-byte `address` (`msg.sender`, `tx.origin`) | Distinct 40-byte checksummed `tag40` (`msg.sender`, `ft1...` Base36), 40-byte `bytes40` (external pass-through), and 32-byte `address` (`this.address`, `fort1...` Bech32m); **no `tx.origin`** | **Fortitude privacy & anti-misallocation** (`msg.sender` is contract+chain-bound `tag40`) |
| **Types** | `enum`, `type X is Y` (UDVT `.wrap`/`.unwrap`), `type(T).min`/`.max`/`type(I).interfaceId` | Full support | Full support (compile-time folded; runtime range check on `MyEnum(x)`) | **Aligned** |
| **Types** | `struct` (memory + storage + `mapping(K => Struct)` + literals + `delete`) | Heap `memory` & `storage` reference pointers | Flat by-value lowering; **`storage` refs, `S memory b = a` aliasing, and mutating `S memory` params rejected at compile time** | **Intentional divergence** (`FORLICA-001`) |
| **Types** | Fixed `T[N]` & dynamic storage `T[]` (`.push`, `.pop`, `.length`, bounds-checked `[i]`) | Full support (incl. `storage` refs) | Storage arrays + memory `uint256[]` / `tag40[]` / `address[]`; **`storage` refs rejected at compile time** | **Partial** (`FORLICA-001`) |
| **Types** | Dynamic mapping keys `mapping(string => V)` / `mapping(bytes => V)` | Full support | Full support (SHA3-256 key hashing in Slots mode) | **Aligned** |
| **Types** | Multi-return tuples `returns (T1, T2)` & destructuring `(a, , b) = fn()` | Full support | Contiguous FIP-4 tuple encoding (`storage` tuple decls/returns rejected at compile time) | **Aligned** (no `storage` refs) |
| **Errors** | `require`, `assert`, `revert("...")`, custom `error E(...)` + `revert E(...)` | Full support | Atomic state + event rollback (`catch Panic(...)` rejected at compile time) | **Divergent panic handling** |
| **Modularity** | Multi-file `import "./X.for";` / `import "./Y.sol";` / `import {A as B} from "./X.sol";` (`-I <dir>`) | Full support | Cycle-safe bidirectional `.for` ↔ `.sol` import resolver with symbol aliases & root confinement | **Aligned** |
| **Modularity** | `library Lib { ... }` + `using Lib for T;` / `using Lib for *;` / `using {f} for T;` | Internal inlined + external delegate libs | Zero-overhead internal library inlining + `using` receiver binding (no external delegate-linked libs or `storage` ref params) | **Inlined subset** |
| **Modularity** | `modifier name(args) { ... _; ... }` | Full support | Stacked left-to-right expansion with hygienic locals & `this.<stateVar>` qualification | **Aligned** (`FORLICA-002`) |
| **OOP / Inheritance** | `contract B is A`, `abstract contract`, C3 linearization, `virtual`, `override`, `super.foo()`, base constructors | Full support | Enforces `virtual`/`override`, concrete implementation, and transitive base constructors | **Aligned** |
| **Composability** | Typed contract/interface casting `IFRC20(addr).transfer(to, amt)` / `.deposit{value: v}(...)` | `CALL` / `STATICCALL` | Compiles directly to V13 `call-contract` / `static-call` (with `{gas: g}` and `{value: v}`) by mutability | **Aligned** (`FIP-114` Level 3) |
| **Composability** | `try IFRC20(addr).transfer(...) returns (bool ok) { ... } catch Error(string memory r) { ... } catch (bytes memory d) { ... } catch { ... }` | Full support (incl. `catch Panic`) | Isolates child revert/trap without aborting parent (`catch Panic(uint)` rejected at compile time) | **Divergent panic clause** |
| **Composability** | `delegatecall`, `cloneContract` / `initCloned`, `sload` / `sstore` | `DELEGATECALL` / `CREATE2` / `SLOAD` / `SSTORE` | `delegatecall`, `cloneContract` (`FORTCLN1`), `initCloned`, `sload`/`sstore` | **Aligned** (`FIP-1967` + V12 `0x00000000` creator-only `init`) |
| **ABI** | `abi.encode`, `abi.encodePacked`, `abi.encodeWithSelector`, `abi.encodeWithSignature`, `abi.encodeCall`, `abi.decode`, `msg.sig`, `I.fn.selector` | Keccak-256 32B padded ABI | Canonical compact **FIP-4** `SHA3-256` 4B selectors (`0x00000000` reserved for `init`) | **Intentional Fortitude ABI** (`FIP-4`) |
| **PQ & EVM Crypto** | `sha3(x)`, `keccak256(x)`, `crypto.blake3(x)`, `crypto.poseidon2(x)`, `crypto.verifyMlDsa65/87`, `crypto.verifySlhDsa` | `keccak256`, `ecrecover` (pre-quantum ECDSA) | Native host-metered NIST FIPS 202/204/205 + Plonky3 Poseidon2 + on-demand integer-only bit-exact Ethereum `keccak256` | **PQ native + Keccak256** |
| **Native ZK & Custody** | `noteset`, `function ... external shielded` + `circuit { ... }` (1 per fn, strictly before any state change), `zk.verify`, `custody.accept/balances/burn/emitSealedOutput/acceptNote/forwardNote` | Not built into language | Native split-compiled KoalaBear STARKs (`FIP-114` L1/L2/L3, `FTL2ST02`) & `FIP-115` Mode A/B custody (`receive()` / `msg.value` / `address(this).balance` bridged; `custody.emitSealedOutput` for sealed payouts) | **Fortitude-exclusive** |
| **Deployment Cap** | Component / bytecode size ceiling | 24 KiB (`EIP-170`) | 64 KiB (`65,536 B`) WASI P2 component & `.solid` envelope (on-demand helpers) | **Fortitude invariant** |
| **Low-level** | Inline `assembly { ... }` / `assembly ("memory-safe") { ... }` (Yul) | Supported (EVM bytecode) | Lowered directly to deterministic integer-only Solid IR (WASI P2 WAT) with 64 KiB virtual EVM memory, `.slot`/`.offset`, host-backed `TxOverlay` `tload`/`tstore`, `mcopy`, `keccak256`, gas-capped `call`/`staticcall`/`delegatecall`, `log0..log4`, and Fortitude `sha3`/`poseidon2` | **Solid IR subset** (with shielded-chain guards) |

---

## 7. Solidity (`.sol`) Interoperability & EVM ↔ Fortitude IR Differences

`forc` compiles `.sol` files directly alongside `.for` files and supports bidirectional imports (`.for` importing `.sol` and `.sol` importing `.for`). Full guide & Yul opcode reference: [`/forlica/solidity-and-assembly.md`](/forlica/solidity-and-assembly.md).

Key analogies and intentional differences handled by `forc`:
1. **Distinct Identities (`tag40` vs. `address`, No `tx.origin`):** `msg.sender` is Fortitude's 40-byte contract+chain-checksummed `tag40` (`ft1...` Base36) while `address` / `address payable` / `this.address` represent canonical 32-byte `fort1...` contract addresses (never truncated to 20 bytes). `tx.origin` and Yul `origin()` are rejected at compile time because Fortitude is shielded-only.
2. **Millisecond Timestamps (`block.timestamp`):** Fortitude `block.timestamp` (and Yul `timestamp()`) returns Unix **milliseconds** (`uint64`). Solidity time units (`seconds`, `minutes`, `hours`, `days`, `weeks`) automatically scale to milliseconds (`1 days == 86_400_000`) so `block.timestamp + 1 days` is unit-exact. Currency units scale to atomic `FORT` (`1 ether == 1e18 == 1 FORT`).
3. **`FIP-115` Custody Bridging:** `msg.value` and Yul `callvalue()` read `msg.disclosedValue`; `address(this).balance` and Yul `selfbalance()` read `custody.balances().freeBalance`; `receive() external payable` automatically invokes `custody.accept()` when positive disclosed value is attached. Querying another account's balance (`other.balance` / Yul `balance(addr)`) is rejected because user balances are private shielded notes.
4. **`keccak256` vs. `sha3` & FIP-4 Selectors:** `keccak256(...)` computes bit-exact Ethereum `Keccak-256` (`0x01` pad, pure integer-only Wasm, emitted on demand), matching V7 `slots` mapping hashing; `sha3(...)` calls host NIST `SHA3-256` (`0x06` pad). Contract method dispatch ALWAYS uses compact **FIP-4** 4-byte `SHA3-256` selectors (`0x00000000` reserved for creator-only `init`).
5. **Inline Yul Assembly → Solid IR:** Yul `mload`/`mstore`/`mstore8`/`msize`/`mcopy` target a lazily allocated, bounds-checked 64 KiB big-endian virtual EVM memory arena (with `0x40` initialized to `0x80` and outer `bytes`/`string` locals bridged as `[u256_be(len) || payload]`). `sload`/`sstore` bridge LE 256-bit Yul words to V7 big-endian 32-byte storage slots (`var.slot` and `var.offset` match 1-for-1). In `forc >= 0.8.7`, `tload`/`tstore` call host `solid:chain-state/slots@0.1.0::{tload, tstore}` (EIP-1153 `TxOverlay`-checkpointed transient storage, safe across reentrant calls and rolled back on revert). `call`/`staticcall`/`delegatecall` lower to Fortitude's `call-contract-gas`, `static-call-gas`, and `delegate-call-gas` host primitives with `returndatasize()`/`returndatacopy()` and raw `return(p, n)` passthrough.
6. **Rejected Shielded-Incompatible Opcodes:** `origin()`, `selfdestruct()`, `create()`, `create2()`, `balance(other)`, `extcode*`, `prevrandao()`, `coinbase()`, `basefee()`, and floating-point literals/types fail fast at compile time with actionable diagnostics pointing to their Fortitude replacements (`caller()`, `cloneContract` / `FORTCLN1`, `FRC-165`, `FIP-115`, `FIP-1967`).

---

## Native Deferred Execution (`FIP-117`, Protocol V15/V16, `forc >= 0.8.9`)

Forlica supports native, consensus-enforced deferred execution directly in language syntax without off-chain keepers or external transaction relayers (see [FIP-117](./FIP-117.md)):

```solidity
function scheduleNext() internal {
    defer(block.timestamp + 1 hours, 300000) if (!this.paused) {
        rebalance();
        distributeFees();
        scheduleNext();
    }
}
```

- **Forms:** `defer(timestamp) { ... }`, `defer(timestamp, gasLimit) { ... }`, `defer(timestamp) if (guard) { ... }`, and `defer(timestamp, gasLimit) if (guard) { ... }`.
- **Execution, Slots & V16 Overflow Spill (`CONSENSUS-010`):** When `timestamp <= block.timestamp`, executes immediately inline on the active gas meter (`MAX_DEFERRED_INLINE_DEPTH = 4`; under Protocol V16+, explicit `gasLimit > 0` caps inline fuel). Otherwise commits into reserved consensus execution slot `base_slot = ceil(timestamp / 1000)` (`MAX_DEFERRED_PER_SLOT = 32`, `MAX_DEFERRED_GAS_PER_SLOT = 16_000_000`) — spilling forward up to `MAX_DEFERRED_OVERFLOW_SLOTS = 60` s under Protocol V16+ if `base_slot` is full — and executes deterministically in Phase 0 at the start of the first block reaching `target_slot` (with bounded missed-slot catch-up `MAX_DEFERRED_PER_BLOCK = 64` / `MAX_DEFERRED_GAS_PER_BLOCK = 32_000_000`).
- **Execution Context (`msg.sender` / `msg.value`) & First-Class `timer` Handles:** Inside both Phase 0 and inline `defer` executions, `msg.sender == tag40(this.address)` and `msg.value == 0`. To retain the scheduling caller or value, capture them explicitly into local variables before `defer(...)` (e.g. `tag40 caller = msg.sender; defer(ts) { ... caller ... }`). Assigning `defer(...)` to a first-class `timer` lvalue (state variable, local, `mapping(K => timer)`, struct field, or array element) persists its 32-byte `defer_id`: calling `t.cancel()` **never reverts** (safely no-oping on null, already-cancelled, already-fired, or foreign timers; cancelling an active owned entry removes it from the queue, frees its consensus slot, zeroes the writable lvalue, and burns 100% of its `prepaid_fort`), and evaluating `if (t)` / `require(!t, ...)` / `public` `timer` getters queries live consensus pending status (`is-deferred-pending`, returning `false` once fired including OOG/revert/guard-false, cancelled, null, inline, or foreign). Note that `solid:chain-ctx/deferred@0.1.0::in-deferred-context()` is a low-level WIT host intrinsic (for raw Wasm/Rust components) and is not currently bound as a Forlica surface builtin.
- **By-Value Capture & Effective Scope:** Referenced outer locals are captured **by value** into canonical FIP-4 `parameters` (`<= 4,096` bytes). State variables (`this.<stateVar>`) resolve dynamically against the effective contract scope (the proxy address/storage/custody for `FIP-1967` proxies).
- **Defer-Context-Only Opcodes & Proxy Upgrade Stability (`FORLICA-006`):** Generated continuation opcodes are derived from `"fort:defer:" || kind || ":v2:" || contract.name || ":" || enclosing_fn || ":" || canonical_capture_types_sig || ":" || fn_local_idx`, emitted in `abi.deferred_opcodes` metadata for upgrade verification, excluded from public `abi.entries`, and gated by `solid:chain-ctx/deferred@0.1.0::enter-deferred-opcode(op)` (external calls, `call-contract`, `static-call`, and replay `delegatecall` revert unconditionally with `"unauthorized deferred opcode invocation"`). Inserting a `defer` in another function during a `FIP-1967` proxy upgrade cannot collide with or misroute pending V1 entries; changing a defer's capture types deterministically rotates its opcode so stale V1 entries fail closed.
- **Gas, V16 Non-Refundable Surcharge & Legacy Burn Rule:** Wallet-originated future `defer` deducts `25_000 + gasLimit` upfront from the outer tx fuel meter (reverting `OutOfFuel` on insufficient gas) and escrows `gasLimit * 1_000_000` atomic FORT; under Protocol V16+, an additional non-refundable holding-horizon (`500` fuel/hr) and quadratic global queue occupancy (>25% full) surcharge is burned immediately at scheduling time. Unused escrowed gas at execution is credited to the contract's `FIP-115` free custody balance — **except** for contracts with a non-zero legacy pre-custody account balance (`existing_custody.is_none() && acct.balance > 0`), missing code, or immutable `FIP-101` vesting contracts, where unused escrow is **burned**. Nested `defer` scheduled from inside a Phase 0 deferred body self-funds directly from the contract's `FIP-115` free custody.
