# Forlica & `forc` — Smart Contract Language Specification

- **File Extension:** `.for`
- **Compiler Binary:** `forc` (`crates/forc`)
- **Target Runtime:** Fortitude Deterministic Integer-Only Chain Mode (`fort:contract@0.1.0`, WASI Preview 2 Component Model)
- **Role:** Canonical base language for all Fortitude **FIP** and **FRC** standards.

---

## 1. Overview
**Forlica** is a Solidity-familiar, statically typed, strictly integer-only smart contract language engineered specifically for the **Fortitude (`FORT`)** Solid Wasm runtime. Its standalone compiler **`forc`** compiles `.for` source files directly into validated WASI Preview 2 `.wasm` components and `.solid` envelopes — with **zero floating-point opcodes** and **zero external toolchain dependencies** (`rustc` is not required).

## 2. Type System (Deterministic Integer-Only)
All numeric types align 1-for-1 with `solid:crypto/types` and `FIP-4`:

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
| `mapping(K => V)` | *(KV storage)* | `for:m:<name>:<key>` | Single & nested persistent mappings |

Floating-point literals (`1.5`) and floating-point types (`f32`, `f64`, `float`, `double`, `fixed`) are **rejected at lex time** and again by `FortVm`'s integer-only validation gate. All `uint256` arithmetic (`+`, `-`, `*`, `/`, `%`) uses **checked overflow/underflow/div-by-zero** semantics that revert atomically.

## 3. Privacy & Built-in Context
- `msg.sender` (`tag32`): Maps to `solid:chain-ctx/context::caller-tag()`. Never exposes the caller's persistent `fort1...` address.
- `block.number` (`uint64`): Maps to `solid:chain-ctx/context::block-height()`.
- `block.timestamp` (`uint64`): Maps to `solid:chain-ctx/context::block-timestamp()`.
- `gasleft()` (`uint64`): Maps to `solid:chain-ctx/context::gas-remaining()`.
- `sha3(x)` (`bytes32`): Maps to `solid:crypto-pq/primitives::sha3256(x)`.
- `require(cond, "reason")` / `revert("reason")`: Atomically rolls back all `solid:chain-state/kv` writes and returns `Err("reason")`.
- **Automatic FRC-165 Introspection:** Declaring `contract MyToken is IFRC20, IFRC165` automatically synthesizes `supportsInterface(bytes4)` (`0x80ada41b`) returning `true` for `0x80ada41b` and every declared interface's exact XOR ID (e.g. `0xb03c3088`).

## 4. `forc` CLI Usage
```bash
# Compile a Forlica contract to WASI P2 .wasm + .solid + FIP-4 JSON ABI
forc build examples/forlica/FRC20.for \
  --out frc20.wasm \
  --solid frc20.solid \
  --abi frc20.abi.json

# Print deterministic FIP-4 SHA3-256 selectors & FRC-165 interface IDs
forc selectors examples/forlica/FRC20.for

# Emit FIP-4 JSON ABI to stdout
forc abi examples/forlica/FRC20.for
```
