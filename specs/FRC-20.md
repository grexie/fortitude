# FRC-20: Fortitude Fungible Token Standard

- **Number:** FRC-20 *(supersedes draft FIR1)*
- **Category:** Application / Token Standard
- **Ethereum Analog:** ERC-20 (enhanced with privacy-preserving `tag32` ownership, SVG `iconUrl()`, and FIP-4 SHA3-256 selectors)
- **FRC-165 Interface ID:** `0x786fdb69`
- **Status:** Final

## Abstract
**FRC-20** is the canonical fungible token standard for the **Fortitude (`FORT`)** deterministic integer-only Solid Wasm VM (`wasm32-wasip2`).

Unlike Ethereum's ERC-20:
- **Zero floating-point math:** All balances, supplies, and allowances are strict integer `u128` values.
- **Privacy-preserving contract-scoped ownership (`tag32`):** Balances and allowances are keyed by 32-byte contract-scoped caller tags (`solid:chain-ctx::caller_tag()`), so token holdings cannot be trivially correlated across distinct contracts. For public ML-DSA-65 wallets, the VM deterministically supplies `SHA3-256("fort:pub-calltag:v1:" || sender_addr || contract_addr)`.
- **Native SVG token icon metadata (`iconUrl()`):** Every FRC-20 contract exposes an SVG icon URL alongside `name()`, `symbol()`, and `decimals()` so wallets and explorers can render token branding deterministically without centralized token lists.
- **Pure Token Standard (No Core Faucet):** Just like ERC-20, **FRC-20 does NOT include a faucet method**. Any faucet minting mechanism is strictly an optional, non-standard **testnet-only extension** (`configureFaucet` / `faucetDrip`) and MUST NEVER be deployed on production mainnet tokens.
- **1-for-1 Reproducible Method Selectors (FIP-4):** Every method uses its canonical 4-byte `SHA3-256(signature)[0..4]` selector.

## Core Interface & Method Selectors (`FIP-4`)

| Selector | Canonical Signature | Arguments | Return Value | Mutating |
|---|---|---|---|---|
| `0x07ba2a17` | `name()` | *(none)* | `string` (`u16` LE len + UTF-8) | Read |
| `0x231782d8` | `symbol()` | *(none)* | `string` (`u16` LE len + UTF-8) | Read |
| `0x5d1fb5f9` | `decimals()` | *(none)* | `u8` (1 byte) | Read |
| `0x2ad397d8` | `iconUrl()` | *(none)* | `string` (`u16` LE len + UTF-8 SVG URL, `https://...` or `data:image/svg+xml;...`) | Read |
| `0x1f1881f8` | `totalSupply()` | *(none)* | `u128` (16 bytes LE) | Read |
| `0x8dfff6ad` | `balanceOf(tag32)` | `owner: tag32` (32B) | `u128` (16 bytes LE) | Read |
| `0x83aac79f` | `transfer(tag32,u128)` | `to: tag32`, `amount: u128` | `bool` (`0x01`) | Write |
| `0x7334354d` | `approve(tag32,u128)` | `spender: tag32`, `amount: u128` | `bool` (`0x01`) | Write |
| `0x9078e1e9` | `allowance(tag32,tag32)` | `owner: tag32`, `spender: tag32` | `u128` (16 bytes LE) | Read |
| `0xd90f35e9` | `transferFrom(tag32,tag32,u128)` | `from: tag32`, `to: tag32`, `amount: u128` | `bool` (`0x01`) | Write |
| `0x80ada41b` | `supportsInterface(bytes4)` | `interfaceId: bytes4` | `bool` (`0x01` for `0x80ada41b` and `0x786fdb69`) | Read |

### Constructor / One-Time Initialization
| Selector | Canonical Signature | Arguments |
|---|---|---|
| `0x889e6831` | `init(string,string,u8,string,u128,tag32)` | `name`, `symbol`, `decimals`, `iconUrl` (SVG URL), `initialSupply: u128`, `initialHolder: tag32` |

`init` MUST revert if the contract has already been initialized (`m:init` key present).

## Canonical Storage Layout (`solid:chain-state/kv`)
Direct RPC storage proofs (`GET /storage/{contract}/{key_hex}`) allow wallets to verify token metadata and balances without executing a transaction:

| KV Key | Value Encoding |
|---|---|
| `m:init` | `[0x01]` |
| `m:name` | Raw UTF-8 bytes of token name |
| `m:sym` | Raw UTF-8 bytes of token symbol |
| `m:dec` | 1-byte `u8` decimals |
| `m:icon` | Raw UTF-8 bytes of SVG `iconUrl` |
| `m:supply` | 16-byte `u128` LE total supply |
| `b:` \|\| `owner_tag (32B)` | 16-byte `u128` LE balance |
| `a:` \|\| `owner_tag (32B)` \|\| `spender_tag (32B)` | 16-byte `u128` LE allowance |

## Security & Conservation Invariants
1. All balance additions/subtractions MUST use `checked_add` / `checked_sub`; overflow or insufficient balance MUST revert atomically.
2. `transfer(to, amount)` debits `caller_tag` and credits `to` with exact conservation (`totalSupply` invariant).
3. `transferFrom(from, to, amount)` MUST verify and deduct `allowance[from][caller_tag]` before debiting `from` and crediting `to`.
4. `iconUrl` MUST be a valid UTF-8 URL (<= 512 bytes) pointing to an SVG resource (`https://...` or `data:image/svg+xml;...`); wallets MUST render it safely in `<img>` (never inline `<script>` injection).

## Non-Standard Testnet Faucet Extension (Testnet Only)
For developer testnets (such as Fortitude v0.1.2 Testnet `tFRC20`), a testnet token contract MAY additionally implement the non-standard faucet extension:
- `0xd434e8e8` — `configureFaucet(u128,u64)` (admin-only one-time/owner configuration of `dripAmount` and `cooldownBlocks`)
- `0x786bbb90` — `faucetDrip(tag32)` (mints `dripAmount` to `toTag` subject to per-recipient `cooldownBlocks`)

This extension is **explicitly excluded** from the FRC-20 interface ID (`0x786fdb69`) and MUST NOT be used on mainnet.
