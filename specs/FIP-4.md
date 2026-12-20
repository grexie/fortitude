# FIP-4: Deterministic Binary ABI & 4-Byte SHA3-256 Method Selectors

- **Number:** FIP-4
- **Category:** Interface / ABI
- **Ethereum Analog:** Solidity Contract ABI (4-byte Keccak-256 selectors)
- **Status:** Final

## Abstract
Specifies the canonical binary calling convention for all Fortitude Wasm (`wasm32-wasip2` `solid:chain-contract/guest@0.1.0`) smart contracts so that method selectors are **1-for-1 reproducible** across every FRC specification, SDK, and validator implementation.

## Method Selector Formula
Every contract method is uniquely identified by the first **4 bytes** of the NIST FIPS 202 **SHA3-256** digest of its canonical UTF-8 signature string (no whitespace, canonical type names):

```text
selector(sig) = SHA3-256(UTF8(sig))[0..4]
```

### Canonical Type Names
| Type | Encoding | Size |
|---|---|---|
| `bool` | `0x00` (false) or `0x01` (true) | 1 byte |
| `u8` | Unsigned 8-bit integer | 1 byte |
| `u32` | Little-endian unsigned 32-bit integer | 4 bytes |
| `u64` | Little-endian unsigned 64-bit integer | 8 bytes |
| `u128` | Little-endian unsigned 128-bit integer | 16 bytes |
| `bytes4` | Raw 4-byte fixed array (e.g., selector / interface ID) | 4 bytes |
| `tag32` | 32-byte contract-scoped caller tag or Fortitude address payload | 32 bytes |
| `string` | `u16` LE byte length followed by UTF-8 bytes (`u8` / `u16` length-prefixed; canonical FIP-4 uses `u16` LE) | `2 + len` bytes |
| `bytes` | `u32` LE byte length followed by raw bytes | `4 + len` bytes |
| `T[]` | `u32` LE element count followed by concatenated encoded elements | `4 + sum(T)` |

## Calldata Framing
```text
calldata = selector (4 bytes) || encoded_arg_0 || encoded_arg_1 || ...
```

## Return Data Framing
Contracts return either `Ok(encoded_return_value)` or `Err(utf8_revert_reason)`. On `Err(...)` or Wasm trap, `fort-vm` atomically reverts all `solid:chain-state/kv` writes while retaining gas fees paid.

## Reference Examples (Reproducible Across Rust, TypeScript, Go, Python)
- `SHA3-256("supportsInterface(bytes4)")[0..4]` = **`0x80ada41b`**
- `SHA3-256("name()")[0..4]` = **`0x07ba2a17`**
- `SHA3-256("symbol()")[0..4]` = **`0x231782d8`**
- `SHA3-256("decimals()")[0..4]` = **`0x5d1fb5f9`**
- `SHA3-256("iconUrl()")[0..4]` = **`0x2ad397d8`**
- `SHA3-256("totalSupply()")[0..4]` = **`0x1f1881f8`**
- `SHA3-256("balanceOf(tag32)")[0..4]` = **`0x8dfff6ad`**
- `SHA3-256("transfer(tag32,u128)")[0..4]` = **`0x83aac79f`**
- `SHA3-256("approve(tag32,u128)")[0..4]` = **`0x7334354d`**
- `SHA3-256("allowance(tag32,tag32)")[0..4]` = **`0x9078e1e9`**
- `SHA3-256("transferFrom(tag32,tag32,u128)")[0..4]` = **`0xd90f35e9`**

## Interface ID Derivation (FRC-165)
An interface ID is the bitwise **XOR** of the 4-byte `SHA3-256` selectors of every core function in that interface (excluding constructors/`init`).
