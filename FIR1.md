# FIR1 — Fortitude Implementation Reference 1 (Private Fungible Token Standard)

**Status:** Draft Reference Standard (`Fortitude v0.1.2 Testnet`)  
**Analogous To:** Ethereum ERC-20 — redesigned for **integer-only `u128` determinism**, **post-quantum security**, and **anonymous 32-byte `owner_tag` balances** (zero persistent `fort1...` addresses exposed in contract state!).

---

## 1. Motivation & Privacy Guarantees

Classical ERC-20 contracts map persistent public addresses (`address -> uint256`) in plaintext storage, linking every transfer, approval, and balance permanently to a user's wallet.

**FIR1** preserves full ERC-20 composability (`metadata`, `balance_of`, `transfer`, `approve`, `allowance`, `transfer_from`, plus testnet `faucet_drip`) while upholding Fortitude's core constraints:

1. **Integer-Only (`u128`) Arithmetic:** Zero floating-point instructions; compiled against `fort:contract@0.1.0` (`wasm32-wasip2`, bounded memory `<= 4 MiB`, passes `solid-core` strict integer-only allow-list).
2. **Anonymous `owner_tag` Balances:** Every holder is identified solely by a 32-byte `owner_tag` (derived from `solid:chain-ctx/context::caller-tag()` — a contract-scoped pseudonym or one-time stealth tag, never a user's persistent `fort1...` address).
3. **Deterministic Binary ABI:** Little-endian fixed-width binary framing — zero JSON or ambiguous string parsing inside consensus.
4. **Atomic Revert-on-Trap:** Any underflow, overflow, unauthorized transfer, or `OutOfFuel` reverts all `solid:chain-state/kv` writes atomically.

---

## 2. Canonical Storage Layout (`solid:chain-state/kv`)

| Key Prefix | Key Format | Value Format | Description |
|---|---|---|---|
| `m:init` | `b"m:init"` | `[1u8]` | Initialization guard (write-once) |
| `m:name` | `b"m:name"` | UTF-8 bytes (`<= 64B`) | Token display name (e.g., `"Fortitude Test Token"`) |
| `m:sym` | `b"m:sym"` | UTF-8 bytes (`<= 16B`) | Token ticker (e.g., `"tFIR1"`) |
| `m:dec` | `b"m:dec"` | `[decimals: u8]` | Decimal places (e.g., `18`) |
| `m:sup` | `b"m:sup"` | `u128` LE (16 bytes) | Total minted supply |
| `m:famt` | `b"m:famt"` | `u128` LE (16 bytes) | Testnet faucet drip amount (`0` disables faucet) |
| `m:fcd` | `b"m:fcd"` | `u64` LE (8 bytes) | Testnet faucet per-tag block cooldown |
| `b:` | `b"b:" \|\| owner_tag[32]` | `u128` LE (16 bytes) | Token balance for `owner_tag` |
| `a:` | `b"a:" \|\| owner_tag[32] \|\| spender_tag[32]` | `u128` LE (16 bytes) | Delegated spending allowance |
| `f:` | `b"f:" \|\| owner_tag[32]` | `u64` LE (8 bytes) | Last block height of `faucet_drip` for `owner_tag` |

---

## 3. Binary Calldata ABI (`execute(payload: list<u8>) -> result<list<u8>, string>`)

All multi-byte integers are **little-endian**.

| Opcode | Function | Input Payload Layout | Return Bytes |
|---|---|---|---|
| `0x00` | `init` | `[0x00, name_len: u8, name.., sym_len: u8, sym.., decimals: u8, init_supply: u128, holder_tag: [u8;32], faucet_amt: u128, faucet_cd: u64]` | `[1]` |
| `0x01` | `metadata` | `[0x01]` | `[decimals: u8, total_supply: u128, name_len: u8, name.., sym_len: u8, sym..]` |
| `0x02` | `balance_of` | `[0x02, owner_tag: [u8; 32]]` | `[balance: u128]` (16 bytes) |
| `0x03` | `transfer` | `[0x03, to_tag: [u8; 32], amount: u128]` | `[new_sender_balance: u128]` |
| `0x04` | `approve` | `[0x04, spender_tag: [u8; 32], amount: u128]` | `[approved_amount: u128]` |
| `0x05` | `allowance` | `[0x05, owner_tag: [u8; 32], spender_tag: [u8; 32]]` | `[allowance: u128]` (16 bytes) |
| `0x06` | `transfer_from` | `[0x06, from_tag: [u8; 32], to_tag: [u8; 32], amount: u128]` | `[remaining_allowance: u128]` |
| `0x07` | `faucet_drip` | `[0x07, to_tag: [u8; 32]]` | `[new_balance: u128]` |

---

## 4. Security Invariants

- **One-Time Initialization:** `0x00` (`init`) rejects any second invocation (`"FIR1: already initialized"`).
- **Checked `u128` Math:** Every addition and subtraction uses `checked_add` / `checked_sub` — overflow or insufficient balance returns `Err(...)` and atomically reverts all KV writes.
- **Zero Allowance Bypass:** `transfer_from` verifies `allowance >= amount` and deducts `amount` before moving balances.
- **Faucet Rate-Limit (`0x07`):** Disabled permanently on mainnet when `faucet_amt == 0`. On testnet (`faucet_amt > 0`), enforces `block_height - last_drip_height >= faucet_cd` per `to_tag` using deterministic consensus `block-height()`.
- **Parallel Wave Compatibility:** Because balances and allowances are keyed deterministically by `b:<owner_tag>` and `a:<owner_tag><spender_tag>`, disjoint transfers can declare exact `read_set` / `write_set` keys and execute concurrently across pooled `.cwasm` Wasmtime slots!

---

## 5. Reference Implementation

Compiled `#![no_std]` Rust reference contract: [`examples/fir1-token/src/lib.rs`](examples/fir1-token/src/lib.rs)  
TypeScript ABI helpers: [`libfortitude`](https://github.com/grexie/libfortitude) (`encodeFir1Transfer`, `encodeFir1Approve`, `encodeFir1FaucetDrip`, `decodeFir1Balance`)
