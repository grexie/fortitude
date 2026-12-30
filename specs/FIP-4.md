# FIP-4: Deterministic Binary ABI & 4-Byte SHA3-256 Method Selectors

- **Number:** FIP-4
- **Category:** Interface / ABI
- **Ethereum Analog:** Solidity Contract ABI (4-byte Keccak-256 selectors, `uint256`)
- **Status:** Final
- **Normative Conventions:** The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHALL NOT`, `SHOULD`, `SHOULD NOT`, `RECOMMENDED`, `MAY`, and `OPTIONAL` in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

## Abstract
Specifies the canonical binary calling convention for all Fortitude Wasm (`wasm32-wasip2` `fort:contract/contract@0.1.0` and `fort:contract/contract-slots@0.1.0`) smart contracts so that method selectors are **1-for-1 reproducible** across every FRC specification, SDK, and validator implementation, using canonical **`uint256`** for token quantities and IDs.

## Method Selector Formula
Every regular contract method is uniquely identified by the first **4 bytes** of the NIST FIPS 202 **SHA3-256** digest of its canonical UTF-8 signature string (no whitespace, canonical type names), while the constructor / initialization entrypoint (`init(...)`) is **special-cased to the reserved 4-byte opcode `0x00000000`** (never SHA3-hashed):

```text
selector("init(...)") = 0x00000000   // Reserved constructor opcode (never SHA3-hashed)
selector(sig)         = SHA3-256(UTF8(sig))[0..4]   // All other methods (MUST NOT collide with 0x00000000)
```

### Reserved Constructor Opcode `0x00000000` & Host-Enforced Creator/Copier Init (Protocol V12)
- `0x00000000` is permanently reserved for contract initialization (`init(...)`). `forc` rejects any regular function or public getter whose SHA3-256 selector collides with `0x00000000`.
- Because `init` always uses the universal opcode `0x00000000` regardless of constructor parameter types, the Protocol V12 host enforces creator-only initialization across **every** contract without breaking shielded deployer unlinkability:
  - **Shielded deployer (`FORTDEP1`):** Deploy envelope wire format:
    ```text
    FORTDEP1 (8 B) || creator_tag (32 B; all-zero disables init lock) || component_bytes (1..=65,536 B)
    ```
    Only a call carrying that STARK-proven contract-scoped `caller_tag` (including STARK-authenticated `FIP-103` Mode B0 `version: 4` calls when `caller_tag == expected_creator_tag`) may invoke `0x00000000`; unauthenticated Mode A (`caller_tag == 0`) calls, wrong callers, and all pre-init calls are rejected at both mempool admission and execution. Once `0x00000000` succeeds, the pending-init lock is cleared atomically and `0x00000000` can never be called again.
  - **Top-level code-copying deploy (`FORTCLN1`, exact 72 bytes):**
    ```text
    FORTCLN1 (8 B) || source_contract_addr (32 B, non-zero, non-FIP-101) || creator_tag (32 B; all-zero disables init lock)
    ```
    Copies `source_contract_addr`'s deployed `code_hash` without re-uploading bytecode and binds `pending_creator_init` to `creator_tag`.
  - **Contract-to-contract code-copying (`solid:chain-ctx/context@0.1.0`):**
    ```wit
    clone-contract: func(source-addr: list<u8>, salt: list<u8>, init-payload: list<u8>) -> result<list<u8>, string>;
    init-cloned: func(cloned-addr: list<u8>, init-payload: list<u8>) -> result<list<u8>, string>;
    ```
    When a factory contract copies code from an existing contract address, the host binds `pending_creator_init` to the **copying contract's address**, so only the copying contract can invoke `0x00000000` on the copied contract (atomically via non-empty `init-payload` or deferred via `init-cloned`).
  - **`FIP-1967` proxies:** A proxy's `pending_creator_init` and initialized sentinel slot live in the **proxy's** storage namespace, not the implementation's, so a proxy creator calling `0x00000000` on the proxy initializes proxy state cleanly without touching the implementation's init lock. Under Protocol V12, `delegate-call` rejects `0x00000000` payloads outside an authorized init frame.

### Canonical Type Names (Integer Types up to `uint256` / `int256`)
| Type | Encoding | Size |
|---|---|---|
| `bool` | `0x00` (false) or `0x01` (true) | 1 byte |
| `u8` / `uint8` | Unsigned 8-bit integer (canonical selector name: `u8`) | 1 byte |
| `i8` / `int8` | Signed two's-complement 8-bit integer (canonical selector name: `i8`) | 1 byte |
| `u16` / `uint16` | Little-endian unsigned 16-bit integer (canonical: `u16`) | 2 bytes |
| `i16` / `int16` | Little-endian signed 16-bit integer (canonical: `i16`) | 2 bytes |
| `u32` / `uint32` | Little-endian unsigned 32-bit integer (canonical: `u32`) | 4 bytes |
| `i32` / `int32` | Little-endian signed 32-bit integer (canonical: `i32`) | 4 bytes |
| `u64` / `uint64` | Little-endian unsigned 64-bit integer (canonical: `u64`) | 8 bytes |
| `i64` / `int64` | Little-endian signed 64-bit integer (canonical: `i64`) | 8 bytes |
| `uint<N>` / `int<N>` (`N = 24, 40, ..., 248`) | **Exact non-power-of-2 integer widths (`forc >= 0.8.7`):** little-endian unsigned / two's-complement signed `N`-bit integer (canonical selector name: `uint<N>` / `int<N>`, e.g., `uint24`, `int40`, `uint96`) | `N / 8` bytes |
| `uint128` | Little-endian unsigned 128-bit integer | 16 bytes |
| `int128` | Little-endian signed two's-complement 128-bit integer | 16 bytes |
| `uint256` | Little-endian unsigned 256-bit integer (canonical token amount / ID type) | 32 bytes |
| `int256` | Little-endian signed two's-complement 256-bit integer | 32 bytes |
| `bytes1`..`bytes32` | Raw fixed big-endian byte arrays (`bytes4` = 4B selector / FRC-165 ID; `bytes32` = 32B digest/commitment) | `1`..`32` bytes |
| `tag32` | 32-byte big-endian contract-scoped caller tag or Fortitude address payload | 32 bytes |
| `string` | `u16` LE byte length (0..65535) followed by UTF-8 bytes | `2 + len` bytes |
| `bytes` | `u16` LE byte length (0..65535) followed by raw bytes (or `u32` LE up to **`262,144` bytes** = `256 KiB` in `v0.8.7` for trailing `FIP-114` Level 2 `zkProof` parameters; see below) | `2 + len` (or `4 + len` for `zkProof`) |
| `T[]` | `u16` LE element count followed by concatenated fixed-width elements (`uint256[]`, `int256[]`, `uint128[]`, `int128[]`, `u64[]`, `i64[]`, `u32[]`, `i32[]`, `u16[]`, `i16[]`, `u8[]`, `i8[]`, `bool[]`, `bytes4[]`, `bytes32[]`, `tag32[]`, `address[]`) | `2 + count * sizeof(T)` |

## Calldata Framing
```text
calldata = selector (4 bytes) || encoded_arg_0 || encoded_arg_1 || ...
```

### `FIP-114` Level 2 `external shielded` Extensions (Protocol V9–V17)
1. **`private` Parameter Stripping:** Parameters marked `private` in a Forlica `function ... external shielded` function are client-side STARK witnesses only; they MUST be **excluded** from both the canonical selector signature string and on-chain calldata.
2. **Trailing `zkProof: bytes` Framing (`u32` LE):** Every `external shielded` function MUST append a trailing `bytes` parameter (`zkProof`) in its canonical selector signature and MUST encode `zkProof` on the wire with a **4-byte `u32` LE** byte length prefix (`<= 262,144` bytes = `MAX_L2_PROOF_BYTES` in `v0.9.0` / V17 `q = 54` leaf / `Fip114L2Air` `FTL2PF02` proofs [V16: `q = 52`]; historical V9–V13 limit was `196,608` bytes) followed by the raw `FTL2PF02` / `FTL2PF01` proof bytes. All other `bytes` arguments MUST retain standard 2-byte `u16` LE framing.

## Return Data Framing
Contracts return either `Ok(encoded_return_value)` or `Err(utf8_revert_reason)`. On `Err(...)` or Wasm trap, `fort-vm` atomically reverts all `solid:chain-state/kv` and `solid:chain-state/slots` writes (along with any pending events and emitted shielded outputs) while retaining gas fees paid.

## Reference Examples (Reproducible Across Rust, TypeScript, Go, Python)
- `SHA3-256("supportsInterface(bytes4)")[0..4]` = **`0x80ada41b`**
- `SHA3-256("name()")[0..4]` = **`0x07ba2a17`**
- `SHA3-256("symbol()")[0..4]` = **`0x231782d8`**
- `SHA3-256("decimals()")[0..4]` = **`0x5d1fb5f9`**
- `SHA3-256("iconUrl()")[0..4]` = **`0x2ad397d8`**
- `SHA3-256("totalSupply()")[0..4]` = **`0x1f1881f8`**
- `SHA3-256("balanceOf(tag32)")[0..4]` = **`0x8dfff6ad`**
- `SHA3-256("transfer(tag32,uint256)")[0..4]` = **`0x3b1f033a`**
- `SHA3-256("approve(tag32,uint256)")[0..4]` = **`0x6572bdbb`**
- `SHA3-256("allowance(tag32,tag32)")[0..4]` = **`0x9078e1e9`**
- `SHA3-256("transferFrom(tag32,tag32,uint256)")[0..4]` = **`0xbfaf925b`**

## Interface ID Derivation (FRC-165)
An interface ID is the bitwise **XOR** of the 4-byte `SHA3-256` selectors of every core function in that interface (excluding constructors/`init`).
