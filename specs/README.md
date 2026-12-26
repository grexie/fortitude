# Fortitude Standards — FIPs & FRCs

**Fortitude Improvement Proposals (FIPs)** specify core protocol, VM, consensus, monetary policy, Proof-of-Storage, fee market, and account standards (analogous to Ethereum EIPs).  
**Fortitude Requests for Comment (FRCs)** specify application-level smart contract interfaces and token standards (analogous to Ethereum ERCs), authored in **[Forlica (`.for`)](./FORLICA.md)** and compiled by **`forc`** using canonical **`uint256`** (32-byte little-endian unsigned 256-bit integers) for exact EVM precision parity without floating-point opcodes.

Every contract method across all FRCs uses a **1-for-1 reproducible 4-byte method selector** derived from its canonical signature string via NIST FIPS 202 **SHA3-256** (`SHA3-256(signature)[0..4]`), defined in [FIP-4](./FIP-4.md).

## Language & Compiler
- **[Forlica & `forc` Specification](./FORLICA.md)** — Solidity-style deterministic integer-only smart contract language (`.for`) compiling directly to Fortitude WASI Preview 2 `.wasm`/`.solid` components (supporting legacy `kv` and active V7/V8/V9 `slots` storage).

## Core Protocol Standards (FIPs — Active on `v0.5.4` / Protocol V9)

| Spec | Title | Ethereum Analog | Status |
|---|---|---|---|
| [FIP-1](./FIP-1.md) | FIP & FRC Process, Lifecycle, and Storage-Weighted Governance | EIP-1 | Active |
| [FIP-4](./FIP-4.md) | Deterministic Binary ABI (`uint256`, `FIP-114` L2 `u32` LE `zkProof`) & 4-Byte SHA3-256 Method Selectors | Solidity ABI | Final |
| [FIP-155](./FIP-155.md) | Replay-Protected Chain ID Binding (`fort:tx:body:v3:` public historical, `fort:tx:body:v2:` shielded, draft `v4:sponsored`) | EIP-155 | Final |
| [FIP-1559](./FIP-1559.md) | Local Fee Markets, Per-Contract Base Fee Burn & Priority Tips | EIP-1559 | Final |
| [FIP-1967](./FIP-1967.md) | Standard Upgradeable Proxy Slots & Deterministic `delegate-call` Execution (Host Active; UUPS / Transparent Stdlib Planned) | EIP-1967 | Active (`v0.5.0`–`v0.5.4`) |
| [FIP-2930](./FIP-2930.md) | Explicit State Access Lists (`read_set` / `write_set`) for Parallel Waves | EIP-2930 | Final |
| [FIP-4337](./FIP-4337.md) | Native Post-Quantum Account Abstraction & WebAuthn PRF Wallets | EIP-4337 | Draft |

## Economics, Proof-of-Storage & Phased Mainnet Roadmap (`FIP-100`–`FIP-114`, `v0.5`–`v2.0`)

> **Implementation Posture:** `FIP-100`–`FIP-113` (and `FIP-114` Level 3) are **Draft** protocol specifications sequenced across the phased **`v0.6`–`v0.9` → `v1.0.0` Mainnet → `v1.1` (V10) → `v2.0` (V11)** roadmap. Live `v0.5.4` Testnet (`Chain 4314`, Protocol V9 activated in-place over Protocol V8 blocks `1..=9` via `>= 2/3` supermajority signaling [3-of-3 trusted validators signalled on Chain `4314`] on `testnet-v0.5.1` preserving genesis `79c5bed5...51cd`, KoalaBear + Poseidon2-16 shielded-only) operates with three pinned trusted validators on EFS-backed single-writer fenced storage and disposable testnet balances that do not convert to mainnet `FORT`. **`FIP-114` Level 1 & Level 2** (`Fip114L2Air`, `shielded external` circuits, `shielded mapping` Poseidon2 trees, `FRC-34/734/3455/2634/4634`) and `FIP-1967` host `delegate-call` proxies are active on Chain `4314` (`v0.5.3`–`v0.5.4`). Mainnet **`v1.0.0`** (Chain `4134`) ships audited multi-operator BFT (`ML-KEM-768` P2P mesh, chunked sync), shielded L1 + `FIP-114` L1/L2, `FIP-101` KoalaBear vesting, and `FIP-104` `BlockHeader.supply_root`; block-level Proof Network `batch_seal`, `FIP-103` paymasters, and P2P erasure-coded archive/`PoR` follow in **`v1.1` (Protocol V10)**; unified KoalaBear Proof-of-Storage and 100-seat storage-weighted BFT follow in **`v2.0` (Protocol V11)**. Historical retired Chain `4080` (`v0.4.6`) archived 38 blocks with 21 sparse checkpoints (`3, 10, 20–38`); live `Chain 4314` counts are exposed dynamically via `/status`. Storage-proof credits, penalties, emissions, storage-weighted governance, and `FIP-103` fee sponsorship remain disabled / observation-only pending open `A09`/`A10` field soak and independent PQ review.

| Spec | Title | Target Phase | Status |
|---|---|---|---|
| [FIP-100](./FIP-100.md) | Monetary policy, 100M maximum supply and fixed FORT resource fees | `v0.7`–`v1.0` | Draft |
| [FIP-101](./FIP-101.md) | Genesis allocations, ten-year vesting and private sale from Grexie’s initial release | `v1.0` | Draft |
| [FIP-102](./FIP-102.md) | Permissionless Validator Admission (Zero Initial FORT Required) | `v2.0` (V11) | Draft |
| [FIP-103](./FIP-103.md) | Application-Sponsored Transaction Fees (Shielded Paymaster for Honeypot & dApps) | `v1.1` (V10) | Draft |
| [FIP-104](./FIP-104.md) | Publicly Verifiable Aggregate Supply, Emissions & Burns (`BlockHeader.supply_root`) | `v0.7`–`v1.0` | Draft |
| [FIP-105](./FIP-105.md) | Proof of Storage & Committed Capacity (`32 GiB` Sectors, Atomic Archive Replacement) | `v2.0` (V11) | Draft (Research) |
| [FIP-106](./FIP-106.md) | Proof of Replication (`PoRep`) with Stacked DRG and Winterfell (Transcript v2) | `v2.0` (V11) | Draft (Research Programme) |
| [FIP-107](./FIP-107.md) | Proof of Spacetime (`PoSt`) for Sealed Fortitude Sectors (32-Region Observation Profile, Transcript v2) | `v2.0` (V11) | Draft (Research Programme) |
| [FIP-108](./FIP-108.md) | Distributed Historical Archive & Erasure Coding (`6`-of-`10` Immutable Segments) | `v1.1` (V10) | Draft |
| [FIP-109](./FIP-109.md) | Storage-Weighted BFT Committee Selection, Uniform `1×` Weight & Leader Recovery | `v2.0` (V11) | Draft (Research) |
| [FIP-110](./FIP-110.md) | Shielded Validator & Proof Network Rewards, Five-Pillar Split (`30/25/20/15/10%`) & `7`-Day Maturity | `v1.0`–`v2.0` | Draft |
| [FIP-111](./FIP-111.md) | Storage Faults, Recovery, Equivocation Exclusion & Automatic Reassignment | `v1.1`–`v2.0` | Draft |
| [FIP-112](./FIP-112.md) | Storage & Proof-Network Monetary Emissions (`60M FORT` 20+ Year Declining Halvings) | `v1.0`–`v2.0` | Draft |
| [FIP-113](./FIP-113.md) | Decentralised Snapshot, Proof of Retrievability (`PoR`) & Historical Receipt Recovery | `v0.6` sync / `v1.1` PoR | Draft |
| [FIP-114](./FIP-114.md) | Programmable Shielded Contracts & Forlica ZK Primitives (L1 Active `v0.5.0+`, **L2 Active `v0.5.3+` / Protocol V9**, L3 Post-`v1.0`) | `v0.5.0`–`v1.0+` | L1–L2 Active / L3 Draft |

## Private Shielded ZK Contract Standards (`FIP-114` Level 2 — Zero Wallet Addresses Exposed)

| Spec | Title | Public Analog | Interface ID (`FRC-165`) | Status |
|---|---|---|---|---|
| [FRC-34](./FRC-34.md) | Fully Shielded-Map Fungible Token Standard (hidden addresses/amounts + owner-isolated shielded maps & KV) | FRC-20 / ERC-20 | `0x8aca7b37` | Active on Testnet (`v0.5.3+`) |
| [FRC-734](./FRC-734.md) | Private Non-Fungible Token (NFT) Standard (unlinkable ownership, hidden `tokenIdHash` on transfer) | FRC-721 / ERC-721 | `0x08239655` | Active on Testnet (`v0.5.3+`) |
| [FRC-3455](./FRC-3455.md) | Private Multi-Token Batch Integer Standard (atomic multi-class batch transfers in one STARK) | FRC-1155 / ERC-1155 | `0x3460c4e6` | Active on Testnet (`v0.5.3+`) |
| [FRC-2634](./FRC-2634.md) | Private Gasless Permit Interface (owner-bound permits, deadline-hiding ZK consumption) | FRC-2612 / ERC-2612 | `0xccd20671` | Active on Testnet (`v0.5.3+`) |
| [FRC-4634](./FRC-4634.md) | Private Tokenized Vault Interface (steward-attested deposits, asymmetric virtual offsets, private claims) | FRC-4626 / ERC-4626 | `0x9d48c77a` | Active on Testnet (`v0.5.3+`) |

## Public Application & Contract Standards (FRCs)

| Spec | Title | Ethereum Analog | Interface ID (`FRC-165`) | Status |
|---|---|---|---|---|
| [FRC-20](./FRC-20.md) | Fungible Token Standard (`uint256`, SVG `iconUrl()`, pseudonymous `tag32` balances, visible calldata; no core faucet) | ERC-20 *(supersedes archived FIR1 / retired ID `0x786fdb69`)* | `0xb03c3088` | Final |
| [FRC-165](./FRC-165.md) | Standard Interface Detection (`supportsInterface(bytes4)`) | ERC-165 | `0x80ada41b` | Final |
| [FRC-721](./FRC-721.md) | Non-Fungible Token (NFT) Interface (`uint256` over `tag32`) | ERC-721 | `0x7e275a3a` | Draft |
| [FRC-1155](./FRC-1155.md) | Multi-Token Batch Interface (`uint256`, Integer-Only) | ERC-1155 | `0x08726523` | Draft |
| [FRC-2612](./FRC-2612.md) | ML-DSA-65 Gasless `permit()` Token Approvals (`uint256`, superseded by `FRC-2634` on shielded-only chains) | ERC-2612 | `0x5e0c8e99` | Draft (Superseded by FRC-2634) |
| [FRC-4626](./FRC-4626.md) | Tokenized Vault Interface (`uint256`, nested asset calls await cross-contract host support) | ERC-4626 | `0x8f78cd9b` | Draft |
