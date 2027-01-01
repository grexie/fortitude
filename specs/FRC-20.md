# FRC-20: Fortitude Fungible Token Standard (`uint256`)

- **Number:** FRC-20 *(supersedes draft FIR1)*
- **Category:** Application / Token Standard
- **Ethereum Analog:** ERC-20 (`uint256`, enhanced with pseudonymous `tag32` ownership, SVG `iconUrl()`, and FIP-4 SHA3-256 selectors)
- **FRC-165 Interface ID:** `0xb03c3088` (`IFRC20`), `0xfd46568b` (`IFRC20Push`), `0xc603f90f` (`IFRC20Receiver`)
- **Protocol-Baseline:** `v0.9.3` / Protocol `V17`
- **Status:** Final (`v0.9.3` / Protocol `V17` — non-custodial unfreezable base token + `IFRC20Push` / `IFRC20Receiver` push-callback standard)
- **Normative Conventions:** The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHALL NOT`, `SHOULD`, `SHOULD NOT`, `RECOMMENDED`, `MAY`, and `OPTIONAL` in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

## Abstract
**FRC-20** is the canonical fungible token standard for the **Fortitude (`FORT`)** deterministic integer-only Solid Wasm VM (`wasm32-wasip2`).

- **Exact `uint256` Integer Arithmetic:** All balances, supplies, and allowances are 32-byte little-endian unsigned 256-bit integers (`uint256`, default `18` decimals, matching ERC-20 and native `FORT`'s 18 decimals) with zero floating-point opcodes.
- **Pseudonymous Contract-Scoped Ownership (`tag32`):** Balances and allowances are keyed by 32-byte contract-scoped caller tags (`solid:chain-ctx::caller_tag()`). On shielded-only chains (Protocol V5–V14, Chain `4314` and Mainnet `4134`), EOA wallets authenticate strictly via their STARK-proven Poseidon2 contract-scoped caller tag `P2Sponge(DOM_CALLER_TAG, spend_key, P2Sponge(DOM_TAG_CTX, P2Hash(contract_addr), zero_salt))` — **NEVER** legacy `SHA3-256("fort:pub-calltag:v1:" || addr || contract_addr)` (which only existed for historical pre-V5 `TxKind::Public` wallets; minting or sending tokens to a `pub-calltag:v1` tag on a shielded-only chain permanently strands funds!). Contract callers authenticate as their canonical 32-byte contract address (`this.address`). Reusing a tag links actions within the contract, amounts and recipient tags in call data are public, and tag scoping alone cannot guarantee anonymity across contracts; use [FRC-34](./FRC-34.md) for shielded balances.
- **Non-Custodial & Unfreezable Base Standard (`FRC-009`):** The canonical reference implementation (`examples/forlica/FRC20.for`) has **no admin `freeze()` switch** and no privileged transfer override. Freeze/pause/denylist controls belong strictly in explicit opt-in compliance extensions, never in base `FRC-20`.
- **Single-Tx Push Callbacks (`IFRC20Push` / `IFRC20Receiver`, `FRC-004`):** Because EOA `tag32` identities are contract-scoped (`vault_caller_tag != token_owner_tag`), classic `approve()` + `transferFrom()` cannot pull EOA balances from another contract. Base `FRC20.for` implements `IFRC20Push.transferAndCall(tag32 to, uint256 amount, bytes data)` (`0xfd46568b`), which transfers tokens and atomically invokes `IFRC20Receiver(to).onFRC20Received(sender, amount, data)` (`0xc603f90f`), requiring the exact magic return value **`0x150b7a02`**. (Alternatively, tokens may implement [IFRC2634ScopedPermit](./FRC-2634.md) `0x797eaa0c` for relayer-submitted ZK permits.)
- **Native SVG Token Icon Metadata (`iconUrl()`):** Every FRC-20 contract exposes an SVG icon URL alongside `name()`, `symbol()`, and `decimals()` so wallets and explorers render token branding deterministically without centralized token lists.
- **Pure Token Standard (No Core Faucet):** Just like ERC-20, **FRC-20 does NOT include a faucet method**. Any faucet minting mechanism is strictly an optional, non-standard **testnet-only extension** (`configureFaucet` / `faucetDrip`) and MUST NEVER be deployed on production mainnet tokens.
- **1-for-1 Reproducible Method Selectors (FIP-4):** Every method uses its canonical 4-byte `SHA3-256(signature)[0..4]` selector.

## Canonical Forlica Interfaces (`IFRC20`, `IFRC20Receiver`, `IFRC20Push`)

```solidity
pragma forlica ^0.8.0;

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

interface IFRC20Receiver {
    /// @return Must equal `bytes4(0x150b7a02)` on acceptance; any other return value MUST revert.
    function onFRC20Received(tag32 from, uint256 amount, bytes memory data) external returns (bytes4);
}

interface IFRC20Push {
    function transferAndCall(tag32 to, uint256 amount, bytes memory data) external returns (bool);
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
| `0x80ada41b` | `supportsInterface(bytes4)` | `interfaceId: bytes4` | `bool` (`0x01` for `0x80ada41b`, `0xb03c3088`, and `0xfd46568b` when implementing `IFRC20Push`) | Read |

### Standard Push Extension & Receiver Callback (`IFRC20Push = 0xfd46568b`, `IFRC20Receiver = 0xc603f90f`)
| Selector | Canonical Signature | Arguments | Return Value | Mutating |
|---|---|---|---|---|
| `0xfd46568b` | `transferAndCall(tag32,uint256,bytes)` | `to: tag32`, `amount: uint256`, `data: bytes` | `bool` (`0x01`; reverts unless receiver returns `0x150b7a02`) | Write |
| `0xc603f90f` | `onFRC20Received(tag32,uint256,bytes)` | `from: tag32`, `amount: uint256`, `data: bytes` | `bytes4` (`0x150b7a02` magic on acceptance) | Write |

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

## Protocol V7–V14 Slots Reference Layout (`v0.8.7` `FRC20.for`)

For a deployment of the non-custodial reference `examples/forlica/FRC20.for` built with [Forlica slots](FORLICA.md) (`forc >= 0.8.7 --storage slots`), slots `0` to `4` hold `name`, `symbol`, `decimals`, `iconUrl`, and `totalSupply` in that order (with no `owner` or `frozen` slots). `balanceOf` uses `keccak256(ownerTag || word(5))`. `allowance` uses `keccak256(spenderTag || keccak256(ownerTag || word(6)))`. A word is 32 bytes, with integers in big-endian order. Zero clears an entry. The all-ones word identifies the constructor flag. Events are emitted in `fort:rcpt:v3:` receipts. Existing legacy KV tokens keep their original storage and wallet proof keys. A token's own layout manifest controls direct storage lookups; the public getter ABI works across both targets.

## Security & Conservation Invariants
1. All `uint256` additions/subtractions MUST use checked 256-bit arithmetic; overflow or underflow MUST revert atomically.
2. **Zero-Caller & Zero-Recipient Guards (`FRC-004`):** `transfer`, `approve`, `transferFrom`, and `transferAndCall` MUST reject `msg.sender == tag32(0)` (blocking unauthenticated `FIP-103` Mode A calls from touching `tag32(0)` balances/allowances) and MUST reject `to == tag32(0)` / `spender == tag32(0)`.
3. `transfer(to, amount)` debits `caller_tag` and credits `to` with exact conservation (`totalSupply` invariant).
4. `transferFrom(from, to, amount)` MUST verify and deduct `allowance[from][caller_tag]` before debiting `from` and crediting `to`.
5. `transferAndCall(to, amount, data)` MUST debit `caller_tag` and credit `to` BEFORE invoking `IFRC20Receiver(to).onFRC20Received(sender, amount, data)` and MUST revert if the return value differs from `0x150b7a02`.
6. `iconUrl` MUST be a valid UTF-8 URL (<= 512 bytes) pointing to an SVG resource (`https://...` or `data:image/svg+xml;...`); wallets MUST render it safely in `<img>` (never inline `<script>`).

## Non-Standard Testnet Faucet Extension (Testnet Only)
For isolated developer networks, a testnet token contract MAY additionally implement the non-standard faucet extension:
- `0x052d988e` — `configureFaucet(uint256,u64)` (admin-only configuration of `dripAmount` and `cooldownBlocks`)
- `0x786bbb90` — `faucetDrip(tag32)` (mints `dripAmount` to `toTag` subject to per-recipient `cooldownBlocks`)

This extension is **explicitly excluded** from the FRC-20 interface ID (`0xb03c3088`) and MUST NOT be used on mainnet.

## Verified Testnet distribution (Chain 4314 & historical Chain 4080)

The public testnet MUST keep the optional mint disabled with a zero `dripAmount`. The verified writer transfers **10 tFRC20** from the existing reserve with `transfer(tag32,uint256)`. This debits the reserve by exactly `10000000000000000000` base units and leaves total supply unchanged. The rolling GitHub account limits are specified in [FIP-102](./FIP-102.md).
