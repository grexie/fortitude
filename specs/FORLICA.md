# Forlica & `forc` — Smart Contract Language Specification

- **File Extensions:** `.for` (Forlica) and `.sol` (Solidity `0.8.x` with bidirectional `.for` ↔ `.sol` imports & inline Yul `assembly { ... }`)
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

Fortitude **`v0.8.3`** (Protocol V13 live on Maranaia Chain `4314`, Protocol V14 pre-`v0.9.0` feature freeze) defaults `forc build` to **`--storage slots`** (`solid:chain-state/slots@0.1.0`) while retaining opt-in `--storage legacy` (`solid:chain-state/kv@0.1.0`) for historical V6 KV layout replay, alongside `FIP-114` Level 2 `shielded mapping` / `circuit { ... }`, `FIP-114` Level 3 `call-contract` / `static-call`, `FIP-115` shielded custody, `fallback()` raw-return proxy passthrough, and reserved `0x00000000` creator-only `init` + `FORTCLN1` cloning. Build a **slots contract** (explicit flag optional in `v0.8.3+`) as follows:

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

### Receipt events

V7 slot contracts emit ordered public event records into successful receipts. The VM charges 375 fuel plus 8 per byte. It permits at most 64 nonempty events totaling 4,096 bytes per transaction. A failed call discards both events and writes. This removes the growing per-transfer event mapping from new token contracts. Token balances and allowances still occupy storage.

Eventless receipts omit `events` and retain the exact `fort:rcpt:v2:` digest. For a receipt with events use `fort:rcpt:v3:`, the same field order through the length-prefixed output, then a little-endian u32 count and a little-endian u32 length followed by the raw bytes of each event in order. The receipt commitment binds both event contents and boundaries. Use a V7-aware client for these receipts.

---

## 6. Forlica `v0.8.3` vs. Solidity `0.8.x` — Feature-for-Feature Comparison Matrix

Forlica `v0.8.3` (Protocol V13–V14) achieves full practical developer parity with Solidity `0.8.x` — including `fallback()` raw-return proxy passthrough, `msg.data` with O(1) `msg.data.length`, strict `abi.decode` trailing-byte rejection, `--storage slots` default, and `forc check-upgrade` — while strictly preserving Fortitude's deterministic integer-only Wasm execution, post-quantum cryptography, and shielded-by-default privacy invariants.

| Category | Feature | Solidity `0.8.x` | Forlica `v0.8.3` (`forc`) | Status / Notes |
|---|---|---|---|---|
| **Arithmetic** | Checked-by-default `+`, `-`, `*`, `/`, `%`, `**`, unary `-` | Reverts (Panic `0x11`/`0x12`) | Reverts deterministically on overflow, underflow, div-by-zero | **Full parity** (scalar `8..64` & wide `128`/`256`) |
| **Arithmetic** | `unchecked { ... }` wrapping blocks | Wraps mod `2^N`; div/mod by 0 still reverts | Wraps mod `2^N` for `+`, `-`, `*`, `**`, unary `-`, `++`, `--`; div/mod by 0 reverts | **Full parity** |
| **Arithmetic** | Floating-point (`float`, `f32`, `f64`, `fixed`) | `fixed`/`ufixed` reserved | **Intentionally forbidden** at lex time & VM gate | **Fortitude invariant** (consensus determinism) |
| **Operators** | Precedence (`|| < && < == != < cmp < \| < ^ < & < << >> < +- < */% < **`) | Exact C/Solidity table, right-assoc `**` | Exact Solidity `0.8.x` precedence & right-assoc `**` | **Full parity** |
| **Operators** | Bitwise `&`, `\|`, `^`, `~`, shifts `<<`, `>>`, compound `%=`/`&=`/`\|=`/`^=`/`<<=`/`>>=`, `++`/`--`, ternary `?:` | Full support | Full support on scalar (`8..64`) and wide (`128`/`256`/`bytes32`) | **Full parity** |
| **Control Flow** | `if`/`else`, `while`, `do..while`, general `for (init; cond; post)`, `break`, `continue`, lexical blocks `{ ... }` | Full support | Full support (plus bounded `for` unrolling inside `circuit { ... }`) | **Full parity** |
| **Types** | `bool`, `uint8..uint256`, `int8..int256`, `bytes1..bytes32`, `string`, `bytes`, `hex"..."` | Full support | Full support (`bytes1..bytes32`, `bytes.length`, `bytes[i]`, `bytes(s)`/`string(b)`, `bytes.concat`/`string.concat`) | **Full parity** |
| **Types** | Caller / Contract address type | 20-byte `address` (`msg.sender`, `tx.origin`) | 32-byte `tag32` (with `address` alias); **no `tx.origin`** | **Fortitude privacy** (`msg.sender` is unlinkable/contract-scoped `caller_tag`) |
| **Types** | `enum`, `type X is Y` (UDVT `.wrap`/`.unwrap`), `type(T).min`/`.max`/`type(I).interfaceId` | Full support | Full support (compile-time folded) | **Full parity** |
| **Types** | `struct` (memory + storage + `mapping(K => Struct)` + literals + `delete`) | Full support | Full support (deterministic slot/field lowering, positional & named literals) | **Full parity** |
| **Types** | Fixed `T[N]` & dynamic storage `T[]` (`.push`, `.pop`, `.length`, bounds-checked `[i]`) | Full support | Full support (plus memory `uint256[]` / `tag32[]` for `IFRC1155`) | **Full parity** |
| **Types** | Dynamic mapping keys `mapping(string => V)` / `mapping(bytes => V)` | Full support | Full support (SHA3-256 key hashing in Slots mode) | **Full parity** |
| **Types** | Multi-return tuples `returns (T1, T2)` & destructuring `(a, , b) = fn()` | Full support | Full support (contiguous FIP-4 tuple encoding) | **Full parity** |
| **Errors** | `require`, `assert`, `revert("...")`, custom `error E(...)` + `revert E(...)` | Full support | Full support (atomic state + event rollback) | **Full parity** |
| **Modularity** | Multi-file `import "./X.for";` / `import "./Y.sol";` / `import {A as B} from "./X.sol";` (`-I <dir>`) | Full support | Full support (cycle-safe bidirectional `.for` ↔ `.sol` import resolver with symbol aliases) | **Full parity** |
| **Modularity** | `library Lib { ... }` + `using Lib for T;` / `using Lib for *;` / `using {f} for T;` | Internal inlined + external delegate libs | Zero-overhead internal library inlining + `using` receiver binding | **Full parity** (inlined libs) |
| **Modularity** | `modifier name(args) { ... _; ... }` | Full support | Full support (stacked left-to-right expansion) | **Full parity** |
| **OOP / Inheritance** | `contract B is A`, `abstract contract`, C3 linearization, `virtual`, `override`, `super.foo()`, base constructors | Full support | Full support (enforces `virtual`/`override` & concrete implementation) | **Full parity** |
| **Composability** | Typed contract/interface casting `IFRC20(addr).transfer(to, amt)` / `.deposit{value: v}(...)` | `CALL` / `STATICCALL` | Compiles directly to V13 `call-contract` / `static-call` by mutability | **Full parity** (`FIP-114` Level 3) |
| **Composability** | `try IFRC20(addr).transfer(...) returns (bool ok) { ... } catch Error(string memory r) { ... } catch { ... }` | Full support | Full support (isolates child revert/trap without aborting parent) | **Full parity** |
| **Composability** | `delegatecall`, `cloneContract` / `initCloned`, `sload` / `sstore` | `DELEGATECALL` / `CREATE2` / `SLOAD` / `SSTORE` | `delegatecall`, `cloneContract` (`FORTCLN1`), `initCloned`, `sload`/`sstore` | **Full parity** (`FIP-1967` + V12 `0x00000000` creator-only `init`) |
| **ABI** | `abi.encode`, `abi.encodePacked`, `abi.encodeWithSelector`, `abi.encodeWithSignature`, `abi.encodeCall`, `abi.decode`, `msg.sig`, `I.fn.selector` | Keccak-256 32B padded ABI | Canonical compact **FIP-4** `SHA3-256` 4B selectors (`0x00000000` reserved for `init`) | **Intentional Fortitude ABI** (`FIP-4`) |
| **PQ & EVM Crypto** | `sha3(x)`, `keccak256(x)`, `crypto.blake3(x)`, `crypto.poseidon2(x)`, `crypto.verifyMlDsa65/87`, `crypto.verifySlhDsa` | `keccak256`, `ecrecover` (pre-quantum ECDSA) | Native host-metered NIST FIPS 202/204/205 + Plonky3 Poseidon2 + on-demand integer-only bit-exact Ethereum `keccak256` | **Parity + PQ native** |
| **Native ZK & Custody** | `shielded mapping`, `shielded external` + `circuit { ... }`, `zk.verify`, `custody.accept/balances/burn/acceptNote/forwardNote` | Not built into language | Native split-compiled KoalaBear STARKs (`FIP-114` L1/L2/L3) & `FIP-115` Mode A/B custody (`receive()` / `msg.value` / `address(this).balance` bridged) | **Fortitude-exclusive** |
| **Deployment Cap** | Component / bytecode size ceiling | 24 KiB (`EIP-170`) | 64 KiB (`65,536 B`) WASI P2 component & `.solid` envelope (on-demand helpers) | **Fortitude invariant** |
| **Low-level** | Inline `assembly { ... }` / `assembly ("memory-safe") { ... }` (Yul) | Supported (EVM bytecode) | Supported — lowered directly to deterministic integer-only Solid IR (WASI P2 WAT) with 64 KiB virtual EVM memory, `.slot`/`.offset`, `tload`/`tstore`, `mcopy`, `keccak256`, `call`/`staticcall`/`delegatecall`, `log0..log4`, and Fortitude `sha3`/`poseidon2` | **Full parity** (with shielded-chain guards) |

---

## 7. Solidity (`.sol`) Interoperability & EVM ↔ Fortitude IR Differences

`forc` compiles `.sol` files directly alongside `.for` files and supports bidirectional imports (`.for` importing `.sol` and `.sol` importing `.for`). Full guide & Yul opcode reference: [`/forlica/solidity-and-assembly.md`](/forlica/solidity-and-assembly.md).

Key analogies and intentional differences handled by `forc`:
1. **32-Byte Identities (`address` → `tag32`, No `tx.origin`):** `address` and `address payable` compile to Fortitude's 32-byte `tag32` (never truncate to 20 bytes). `tx.origin` and Yul `origin()` are rejected at compile time because Fortitude is shielded-only.
2. **Millisecond Timestamps (`block.timestamp`):** Fortitude `block.timestamp` (and Yul `timestamp()`) returns Unix **milliseconds** (`uint64`). Solidity time units (`seconds`, `minutes`, `hours`, `days`, `weeks`) automatically scale to milliseconds (`1 days == 86_400_000`) so `block.timestamp + 1 days` is unit-exact. Currency units scale to atomic `FORT` (`1 ether == 1e18 == 1 FORT`).
3. **`FIP-115` Custody Bridging:** `msg.value` and Yul `callvalue()` read `msg.disclosedValue`; `address(this).balance` and Yul `selfbalance()` read `custody.balances().freeBalance`; `receive() external payable` automatically invokes `custody.accept()` when positive disclosed value is attached. Querying another account's balance (`other.balance` / Yul `balance(addr)`) is rejected because user balances are private shielded notes.
4. **`keccak256` vs. `sha3` & FIP-4 Selectors:** `keccak256(...)` computes bit-exact Ethereum `Keccak-256` (`0x01` pad, pure integer-only Wasm, emitted on demand), matching V7 `slots` mapping hashing; `sha3(...)` calls host NIST `SHA3-256` (`0x06` pad). Contract method dispatch ALWAYS uses compact **FIP-4** 4-byte `SHA3-256` selectors (`0x00000000` reserved for creator-only `init`).
5. **Inline Yul Assembly → Solid IR:** Yul `mload`/`mstore`/`mstore8`/`msize`/`mcopy` target a lazily allocated, bounds-checked 64 KiB big-endian virtual EVM memory arena (with `0x40` initialized to `0x80` and outer `bytes`/`string` locals bridged as `[u256_be(len) || payload]`). `sload`/`sstore` bridge LE 256-bit Yul words to V7 big-endian 32-byte storage slots (`var.slot` and `var.offset` match 1-for-1). `tload`/`tstore` implement EIP-1153 transaction-local transient storage. `call`/`staticcall`/`delegatecall` lower to Fortitude's `call-contract`, `static-call`, and `delegate-call` host primitives with `returndatasize()`/`returndatacopy()` and raw `return(p, n)` passthrough.
6. **Rejected Shielded-Incompatible Opcodes:** `origin()`, `selfdestruct()`, `create()`, `create2()`, `balance(other)`, `extcode*`, `prevrandao()`, `coinbase()`, `basefee()`, and floating-point literals/types fail fast at compile time with actionable diagnostics pointing to their Fortitude replacements (`caller()`, `cloneContract` / `FORTCLN1`, `FRC-165`, `FIP-115`, `FIP-1967`).
