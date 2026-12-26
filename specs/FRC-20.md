# FRC-20: Fortitude Fungible Token Standard (`uint256`)

- **Number:** FRC-20 *(supersedes draft FIR1)*
- **Category:** Application / Token Standard
- **Ethereum Analog:** ERC-20 (`uint256`, enhanced with pseudonymous `tag32` ownership, SVG `iconUrl()`, and FIP-4 SHA3-256 selectors)
- **FRC-165 Interface ID:** `0xb03c3088`
- **Status:** Final

## Abstract
**FRC-20** is the canonical fungible token standard for the **Fortitude (`FORT`)** deterministic integer-only Solid Wasm VM (`wasm32-wasip2`).

- **Exact `uint256` Integer Arithmetic:** All balances, supplies, and allowances are 32-byte little-endian unsigned 256-bit integers (`uint256`, default `18` decimals, matching ERC-20 and native `FORT`'s 18 decimals) with zero floating-point opcodes.
- **Pseudonymous Contract-Scoped Ownership (`tag32`):** Balances and allowances are keyed by 32-byte contract-scoped caller tags (`solid:chain-ctx::caller_tag()`). Reusing a tag links actions within the contract. Amounts and recipient tags in call data are public. Tag scoping alone cannot guarantee anonymity across contracts. For public ML-DSA-65 wallets, the VM deterministically supplies `SHA3-256("fort:pub-calltag:v1:" || sender_addr || contract_addr)`.
- **Native SVG Token Icon Metadata (`iconUrl()`):** Every FRC-20 contract exposes an SVG icon URL alongside `name()`, `symbol()`, and `decimals()` so wallets and explorers render token branding deterministically without centralized token lists.
- **Pure Token Standard (No Core Faucet):** Just like ERC-20, **FRC-20 does NOT include a faucet method**. Any faucet minting mechanism is strictly an optional, non-standard **testnet-only extension** (`configureFaucet` / `faucetDrip`) and MUST NEVER be deployed on production mainnet tokens.
- **1-for-1 Reproducible Method Selectors (FIP-4):** Every method uses its canonical 4-byte `SHA3-256(signature)[0..4]` selector.

## Canonical Forlica Interface (`IFRC20.for`)

```solidity
pragma forlica ^0.1.0;

interface IFRC20 {
    event Transfer(tag32 indexed from, tag32 indexed to, uint256 value);
    event Approval(tag32 indexed owner, tag32 indexed spender, uint256 value);

    function name() external view returns (string memory);
    function symbol() external view returns (string memory);
    function decimals() external view returns (uint8);
    function iconUrl() external view returns (string memory);
    function totalSupply() external view returns (uint256);
    function balanceOf(tag32 owner) external view returns (uint256);
    function transfer(tag32 to, uint256 amount) external returns (bool);
    function approve(tag32 spender, uint256 amount) external returns (bool);
    function allowance(tag32 owner, tag32 spender) external view returns (uint256);
    function transferFrom(tag32 from, tag32 to, uint256 amount) external returns (bool);
}
```

Compile the full reference implementation with `forc build examples/forlica/FRC20.for --solid frc20.solid`.

## Core Interface & Method Selectors (`FIP-4`)

| Selector | Canonical Signature | Arguments | Return Value | Mutating |
|---|---|---|---|---|
| `0x07ba2a17` | `name()` | *(none)* | `string` (`u16` LE len + UTF-8) | Read |
| `0x231782d8` | `symbol()` | *(none)* | `string` (`u16` LE len + UTF-8) | Read |
| `0x5d1fb5f9` | `decimals()` | *(none)* | `u8` (1 byte; `18` default) | Read |
| `0x2ad397d8` | `iconUrl()` | *(none)* | `string` (`u16` LE len + UTF-8 SVG URL) | Read |
| `0x1f1881f8` | `totalSupply()` | *(none)* | `uint256` (32 bytes LE) | Read |
| `0x8dfff6ad` | `balanceOf(tag32)` | `owner: tag32` (32B) | `uint256` (32 bytes LE) | Read |
| `0x3b1f033a` | `transfer(tag32,uint256)` | `to: tag32`, `amount: uint256` | `bool` (`0x01`) | Write |
| `0x6572bdbb` | `approve(tag32,uint256)` | `spender: tag32`, `amount: uint256` | `bool` (`0x01`) | Write |
| `0x9078e1e9` | `allowance(tag32,tag32)` | `owner: tag32`, `spender: tag32` | `uint256` (32 bytes LE) | Read |
| `0xbfaf925b` | `transferFrom(tag32,tag32,uint256)` | `from: tag32`, `to: tag32`, `amount: uint256` | `bool` (`0x01`) | Write |
| `0x80ada41b` | `supportsInterface(bytes4)` | `interfaceId: bytes4` | `bool` (`0x01` for `0x80ada41b` and `0xb03c3088`) | Read |

### Constructor / One-Time Initialization
| Selector | Canonical Signature | Arguments |
|---|---|---|
| `0x00000000` (V12; legacy pre-V12 `0x012306a7`) | `init(string,string,u8,string,uint256,tag32)` | `name`, `symbol`, `decimals`, `iconUrl` (SVG URL), `initialSupply: uint256`, `initialHolder: tag32` |

`init` MUST revert if the contract has already been initialized (legacy `m:init` or the V7 initialization word).

## Canonical Storage Layout (`solid:chain-state/kv`)
Direct RPC storage proofs (`GET /storage/{contract}/{key_hex}`) allow wallets to verify token metadata and `uint256` balances without executing a transaction:

| KV Key | Value Encoding |
|---|---|
| `m:init` | `[0x01]` |
| `m:name` | Raw UTF-8 bytes of token name |
| `m:sym` | Raw UTF-8 bytes of token symbol |
| `m:dec` | 1-byte `u8` decimals (initially `18`) |
| `m:icon` | Raw UTF-8 bytes of SVG `iconUrl` |
| `m:supply` | 32-byte `uint256` LE total supply |
| `b:` \|\| `owner_tag (32B)` | 32-byte `uint256` LE balance |
| `a:` \|\| `owner_tag (32B)` \|\| `spender_tag (32B)` | 32-byte `uint256` LE allowance |

## Protocol V7/V8/V9 slots reference layout

For a new deployment of the reference example built with [Forlica slots](FORLICA.md) (active on Chain `4314` Protocol V8–V9), slots 0 to 6 hold name, symbol, decimals, icon URL, total supply, owner and frozen status in that order. Balances use `keccak256(ownerTag || word(7))`. Allowances use `keccak256(spenderTag || keccak256(ownerTag || word(8)))`. A word is 32 bytes, with integers in big-endian order. Zero clears an entry. The all-ones word identifies the constructor flag. Events are emitted in `fort:rcpt:v3:` receipts. An existing KV token keeps its original storage and wallet proof keys. A token's own layout manifest controls direct storage lookups. The public getter ABI works across both targets.

## Security & Conservation Invariants
1. All `uint256` additions/subtractions MUST use checked 256-bit arithmetic; overflow or underflow MUST revert atomically.
2. `transfer(to, amount)` debits `caller_tag` and credits `to` with exact conservation (`totalSupply` invariant).
3. `transferFrom(from, to, amount)` MUST verify and deduct `allowance[from][caller_tag]` before debiting `from` and crediting `to`.
4. `iconUrl` MUST be a valid UTF-8 URL (<= 512 bytes) pointing to an SVG resource (`https://...` or `data:image/svg+xml;...`); wallets MUST render it safely in `<img>` (never inline `<script>`).

## Non-Standard Testnet Faucet Extension (Testnet Only)
For isolated developer networks, a testnet token contract MAY additionally implement the non-standard faucet extension:
- `0x052d988e` — `configureFaucet(uint256,u64)` (admin-only configuration of `dripAmount` and `cooldownBlocks`)
- `0x786bbb90` — `faucetDrip(tag32)` (mints `dripAmount` to `toTag` subject to per-recipient `cooldownBlocks`)

This extension is **explicitly excluded** from the FRC-20 interface ID (`0xb03c3088`) and MUST NOT be used on mainnet.

## Verified Testnet distribution (Chain 4314 & historical Chain 4080)

The public testnet MUST keep the optional mint disabled with a zero `dripAmount`. The verified writer transfers **10 tFRC20** from the existing reserve with `transfer(tag32,uint256)`. This debits the reserve by exactly `10000000000000000000` base units and leaves total supply unchanged. The rolling GitHub account limits are specified in [FIP-102](./FIP-102.md).
