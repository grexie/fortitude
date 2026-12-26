# Forlica & `forc` — Smart Contract Language Specification

- **File Extension:** `.for`
- **Compiler Binary:** `forc` (`crates/forc`)
- **Target Runtime:** Fortitude Deterministic Integer-Only Chain Mode (`fort:contract@0.1.0`, WASI Preview 2 Component Model)
- **Role:** Canonical base language for all Fortitude **FIP** and **FRC** standards.

---

## 1. Overview
**Forlica** is a Solidity-familiar, statically typed, strictly integer-only smart contract language engineered specifically for the **Fortitude (`FORT`)** Solid Wasm runtime. Its standalone compiler **`forc`** compiles `.for` source files directly into validated WASI Preview 2 `.wasm` components and `.solid` envelopes — with **zero floating-point opcodes** and **zero external toolchain dependencies** (`rustc` is not required).

## 2. Type System (Deterministic Integer-Only)
All numeric types align 1-for-1 with `solid:crypto-pq/types` and `FIP-4`:

| Forlica Type | Canonical FIP-4 Type | Wire Encoding | Notes |
|---|---|---|---|
| `bool` | `bool` | 1 byte (`0x00`/`0x01`) | Boolean |
| `uint8` / `uint16` / `uint32` / `uint64` | `u8` / `u16` / `u32` / `u64` | 1 / 2 / 4 / 8B LE | Native integer scalars |
| `int8` / `int16` / `int32` / `int64` | `i8` / `i16` / `i32` / `i64` | 1 / 2 / 4 / 8B LE | Two's-complement signed scalars |
| `uint128` / `int128` | `uint128` / `int128` | 16B LE | Fixed-width 128-bit integers |
| `uint256` (`uint`) / `int256` (`int`) | `uint256` / `int256` | 32B LE (`[u64; 4]`) | Default token/DeFi integer precision |
| `bytes4` | `bytes4` | 4B big-endian | FIP-4 selectors & FRC-165 interface IDs |
| `bytes32` | `bytes32` | 32B raw | SHA3-256 / BLAKE3 hashes & commitments |
| `tag32` | `tag32` | 32B raw | Privacy-preserving contract-scoped caller identity (`msg.sender`) |
| `string` / `bytes` | `string` / `bytes` | `u16` LE len + UTF-8/raw | Dynamic data |
| `mapping(K => V)` | Persistent state | Target-specific | Single and nested mappings |
| `shielded mapping(K => V)` | Private state | Depth-20 Poseidon2 tree + nullifiers | `FIP-114` Level 2 commitment tree & rolling root history |
| `merkle20` | Circuit-only (`private`) | 20 × `(bool, bytes32)` | `FIP-114` Level 2 authentication path witness |

Floating-point literals (`1.5`) and floating-point types (`f32`, `f64`, `float`, `double`, `fixed`) are **rejected at lex time** and again by `FortVm`'s integer-only validation gate. All `uint256` arithmetic (`+`, `-`, `*`, `/`, `%`) uses **checked overflow/underflow/div-by-zero** semantics that revert atomically.

## 3. Privacy & Built-in Context
- `msg.sender` (`tag32`): Maps to `solid:chain-ctx/context::caller-tag()`. Never exposes the caller's persistent `fort1...` address. **Emitted strictly on demand** in `v0.5.3+` — contracts using `FIP-114` Level 2 (`FRC-34`, `FRC-734`, `FRC-3455`, `FRC-2634`, `FRC-4634`) that never reference `msg.sender` / `msg.callerTag` compile with **zero `caller-tag` Wasm imports**.
- `block.number` (`uint64`): Maps to `solid:chain-ctx/context::block-height()`.
- `block.timestamp` (`uint64`): Maps to `solid:chain-ctx/context::block-timestamp()`.
- `gasleft()` (`uint64`): Maps to `solid:chain-ctx/context::gas-remaining()`.
- `sha3(x)` (`bytes32`): Maps to `solid:crypto-pq/primitives::sha3256(x)`.
- `crypto.poseidon2(x)` / `crypto.poseidon2Compress(l, r)` (`bytes32`): Active `FIP-114` Level 1/2 KoalaBear width-16 Poseidon2 algebraic hash & 2-to-1 compression (`solid:crypto-pq/primitives::poseidon2-hash` / `poseidon2-compress`).
- `zk.verify(verifier_id, proof, public_inputs)` (`bool`): Active `FIP-114` Level 1/2 host Plonky3 STARK verification (`solid:crypto-pq/primitives::verify-stark`), supporting `FTKOAL01` wallet leaves, `FTSTMT01` outer batch seals, and `FTL2ST01` (`v0.5.3+` / Protocol V9) `Fip114L2Air` contract circuit statements.
- `shielded external function ... { circuit { ... } ... }`: Active `FIP-114` Level 2 (`v0.5.3+` / Protocol V9) split-compiled zero-knowledge function. `forc --circuits out.circuits.json` emits pinned `FTL2DS01` descriptors & `Fip114Program` manifests proved client-side and verified at function entry via `zk.verify`. `zkProof` arguments use 4-byte `u32` LE framing (up to `196,608` bytes).
- `msg.attachedCommitment` (`bytes32`), `msg.hasDisclosedValue` (`bool`), `msg.disclosedValue` (`uint128`): Shielded call value context accessors.
- `require(cond, "reason")` / `revert("reason")`: Atomically rolls back storage writes and pending events and returns `Err("reason")`.
- **Automatic FRC-165 Introspection:** Declaring `contract MyToken is IFRC20, IFRC165` automatically synthesizes `supportsInterface(bytes4)` (`0x80ada41b`) returning `true` for `0x80ada41b` and every declared interface's exact XOR ID (e.g. `0xb03c3088`).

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

## 5. Storage targets

Active Chain `4314` (`v0.7.5`, Protocol V12) supports `--storage legacy` (`solid:chain-state/kv@0.1.0`), `--storage slots` (`solid:chain-state/slots@0.1.0`), `FIP-114` Level 2 `shielded mapping` / `circuit { ... }`, `FIP-115` shielded custody, and Protocol V12 reserved `0x00000000` creator-only `init` + `FORTCLN1` cloning (retired historical Chain `4080` ran V6 with `--storage legacy` only). Use `--storage legacy` to reproduce legacy FRC-20 and FIP-108 KV layouts, or build a **slots contract** as follows:

```bash
forc build examples/forlica/FRC20.for --storage slots --layout frc20.layout.json \
  --out frc20.v7.wasm --solid frc20.v7.solid --abi frc20.v7.abi.json
```

The Rust entry point is `compile_for(source, name, StorageTarget::Slots)`. The legacy `compile_source` API is unchanged. Both targets expose identical FIP-4 call parameters, returns and selectors. The V7 compiler bounds the component and packaged deployment at 65,536 bytes each. There is no aggregate mapping size, holder count or contract data quota. Per-call fuel, access declarations and field encodings still apply.

### Layout and upgrades

The slot target imports only `solid:chain-state/slots@0.1.0` for state. A missing word reads as zero and storing zero removes the entry. The Wasm runtime meters first and subsequent accesses, and caps successful refunds at 20% of gross VM fuel. This is a storage model for Solid Wasm. It does not execute EVM bytecode.

The layout file lists fields in declaration order. Slot numbering starts at zero. Consecutive fixed fields share a 32-byte word when they fit. Offsets count bytes from the least significant end. Values are big-endian integers or raw 32-byte tags and byte strings. FIP-4 integers on the call wire remain little-endian. Each mapping and dynamic byte field begins a fresh word. The all-ones slot is reserved for the one-time constructor flag. Keep every existing field's type, base and offset stable. Append new fields only after comparing both layouts. A KV contract needs an explicit successor and verified state migration.

For a fixed-width mapping key and parent word, compute `keccak256(encodedKey || parent)`. Unsigned integers are zero-extended, signed keys are sign-extended, and bytes4 keys are right-padded. Use the result as the parent of the next key in a nested mapping. Dynamic keys and array state are rejected. This hash is distinct from FIP-4 SHA3-256 selectors.

Strings and bytes use the [Solidity short and long layout](https://docs.soliditylang.org/en/latest/internals/layout_in_storage.html#bytes-and-string). At most 31 bytes go into the high end of the word, with twice the byte count at the low end. Longer values store twice the byte count plus one. Data begins at `keccak256(parent)` and spans successive words. Shrinking clears obsolete words. The FIP-4 length prefix allows 65,535 bytes per value and fuel can impose a smaller practical limit. Each touched word is metered and subject to the declared access scope.

### Receipt events

V7 slot contracts emit ordered public event records into successful receipts. The VM charges 375 fuel plus 8 per byte. It permits at most 64 nonempty events totaling 4,096 bytes per transaction. A failed call discards both events and writes. This removes the growing per-transfer event mapping from new token contracts. Token balances and allowances still occupy storage.

Eventless receipts omit `events` and retain the exact `fort:rcpt:v2:` digest. For a receipt with events use `fort:rcpt:v3:`, the same field order through the length-prefixed output, then a little-endian u32 count and a little-endian u32 length followed by the raw bytes of each event in order. The receipt commitment binds both event contents and boundaries. Use a V7-aware client for these receipts.

---

## `v0.8.0` Roadmap: Solidity Feature-for-Feature Comparison & Parity

Before the `v0.9.0` feature freeze, **`v0.8.0` (Protocol V13)** adds a complete **feature-for-feature comparison and compiler parity pass against Solidity `0.8.x`** (preserving Fortitude's deterministic integer-only Wasm / post-quantum shielded invariants):

- **Libraries & `using ... for`:** Reusable `library` declarations (`internal` zero-overhead inlining and linked/delegate external libraries) plus `using Lib for uint256` / `using Lib for *` method-syntax bindings.
- **Typed Contract / Interface Casting & Cross-Contract Calls:** Casting `address` / `tag32` / contract public keys to typed contract interfaces (e.g., `IFRC20(tokenAddr).transfer(...)`, `IEntryPoint(ep).handleOps(...)`) compiled directly to `v0.8.0` host `call_contract` (invoking target contract storage under `FIP-114` Level 3) alongside existing `delegate-call` (`FIP-1967`) and `clone-contract` (`FORTCLN1`).
- **Checked vs. Unchecked Arithmetic:** Explicit audit and full parity for checked-by-default integer arithmetic (`+`, `-`, `*`, `/`, `%`, `**`, narrowing casts, and signed negation reverting deterministically on overflow, underflow, or divide-by-zero) plus `unchecked { ... }` blocks for intentional wrapping math (loop counters, fixed-width accumulators).
- **Language & Type Completeness Audit:** Side-by-side comparison table and gap closure across Solidity `0.8.x` features including `struct` (storage & memory), `enum`, fixed & dynamic arrays (`T[N]`, `T[]`, `.push`/`.pop`/`.length`), custom `error` declarations + `revert CustomError(...)`, `modifier`s, contract inheritance (`is`, `virtual`/`override`, `super`), `abstract contract` & `interface` conformance checking, `constant` & `immutable` bindings, `try`/`catch` over external `call_contract`, `abi.encode` / `abi.decode` / `abi.encodeWithSelector`, bit/shift semantics, and explicit documentation of intentional Fortitude-only differences (no floating-point opcodes, no `tx.origin` / transparent wallet exposure, `FIP-4` SHA3-256 selectors, `tag32` pseudonymous callers, and native `shielded mapping` / `circuit` ZK blocks).
