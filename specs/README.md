# Fortitude Standards — FIPs & FRCs

**Fortitude Improvement Proposals (FIPs)** specify core protocol, VM, consensus, monetary policy, Proof-of-Storage, fee market, and account standards (analogous to Ethereum EIPs).  
**Fortitude Requests for Comment (FRCs)** specify application-level smart contract interfaces and token standards (analogous to Ethereum ERCs), authored in **[Forlica (`.for`)](./FORLICA.md)** and compiled by **`forc`** using canonical **`uint256`** (32-byte little-endian unsigned 256-bit integers) for exact EVM precision parity without floating-point opcodes.

Every contract method across all FRCs uses a **1-for-1 reproducible 4-byte method selector** derived from its canonical signature string via NIST FIPS 202 **SHA3-256** (`SHA3-256(signature)[0..4]`), defined in [FIP-4](./FIP-4.md).

## Language & Compiler
- **[Forlica & `forc` Specification](./FORLICA.md)** — Solidity-style deterministic integer-only smart contract language (`.for`) compiling directly to Fortitude WASI Preview 2 `.wasm`/`.solid` components (supporting legacy `kv` and active V7/V8/V9 `slots` storage).

## Core Protocol Standards (FIPs — Active on `v0.8.3` / Protocol V13–V14 BFT)

| Spec | Title | Ethereum Analog | Status |
|---|---|---|---|
| [FIP-1](./FIP-1.md) | FIP & FRC Process, Lifecycle, and Storage-Weighted Governance | EIP-1 | Active |
| [FIP-4](./FIP-4.md) | Deterministic Binary ABI (`uint256`, `FIP-114` L2 `u32` LE `zkProof`), Reserved Creator-Only `0x00000000` `init` Opcode & `FORTCLN1` Cloning (V12) | Solidity ABI | Final |
| [FIP-155](./FIP-155.md) | Replay-Protected Chain ID Binding (`fort:tx:body:v3:` public historical, `fort:tx:body:v2:` shielded, `v4:sponsored`) | EIP-155 | Final |
| [FIP-1559](./FIP-1559.md) | Local Fee Markets, Per-Contract Base Fee Burn & Priority Tips (V1–V10; reconciled with `FIP-100` in V11+) | EIP-1559 | Final |
| [FIP-1967](./FIP-1967.md) | Standard Upgradeable Proxy Slots, Deterministic `delegate-call` Execution & UUPS/Transparent Stdlib | EIP-1967 | Active (`v0.5.0`–`v0.8.3`) |
| [FIP-2930](./FIP-2930.md) | Explicit State Access Lists (`read_set` / `write_set`) for Parallel Waves | EIP-2930 | Final |
| [FIP-4337](./FIP-4337.md) | Native Post-Quantum Account Abstraction & WebAuthn PRF Wallets (`EntryPoint.for` cross-contract dispatch in `v0.8.0`) | EIP-4337 | Active Reference (`v0.7.0+`) / EntryPoint `v0.8.0` |

## Economics, Custody, Settlement & Proof-of-Storage Roadmap (`FIP-100`–`FIP-115` & `FRC-134`, All Pre-`v0.9.0`)

> **Implementation Posture:** Every FIP and FRC specification below targets implementation strictly **pre-`v0.9.0`** across **`v0.6.0` (V10) → `v0.7.0`–`v0.7.6` (V11 → V12, Live on Chain `4314`) → `v0.8.0` (V13 Feature Freeze)**, reserving **`v0.9.0`** exclusively for independent external cryptographic, PQ/STARK, storage-proof, VM, BFT, custody, and contract **audits, remediations, and Chain `4134` dress rehearsal** ahead of **`v1.0.0` Mainnet Genesis**. Live **`v0.7.6` Testnet (`Chain 4314`, Protocol V12 Multi-Operator BFT)** upgraded in place with zero chain reset (`V10 → V11` at height `14,815` `→ V12` at height `18,502`) and operates a 4-validator multi-AZ BFT committee (`3`-of-`4` strict `> 2N/3` quorum, `certificates_complete: true` from Block 1 with O(1) `certificate_index_meta`, live `ML-KEM-768` + `ML-DSA-65` encrypted TCP P2P mesh, `FIP-115` shielded contract custody & custody/bucket RPCs, `FIP-100` fixed resource fees, `FIP-103` shielded paymasters & `fort sponsor` CLI, `FIP-104` certified `/supply` & `BlockHeader.supply_root`, `FIP-106`/`110`/`112` offline `fort emission-sim`, Protocol V12 reserved `0x00000000` creator/copier-only `init` + `FORTCLN1`/`clone-contract` code-copying, `FIP-113` `FORTSS01` chunked Merkle snapshots + peer-served `FORTAR01` history, and initialized `FIP-114` Level 2 `FRC-34/734/3455/2634/4634` contracts). **`v0.8.0` (Protocol V13)** completes block-level Proof Network `batch_seal` consensus, `FIP-108`/`113` distributed archive & `PoR`, unified KoalaBear Proof-of-Storage (`FIP-102`, `FIP-105`–`112`), 100-seat storage-weighted BFT, `FIP-114` Level 3 cross-contract calls (`call_contract`, enabling `FIP-4337` `EntryPoint.for` and full nested `FRC-4626` vault composition), **`FIP-115` Mode B / Level 3** (hidden-amount `CustodyNote` / `CustodyTransformAir` STARK custody & cross-contract custody forwarding), and a full **Forlica vs. Solidity `0.8.x` feature-for-feature comparison and compiler parity pass** (libraries, `using ... for`, typed contract/interface casting of addresses/public keys, checked math vs. `unchecked { ... }` blocks, structs/arrays/custom errors/inheritance/try-catch — see [FORLICA.md](./FORLICA.md)). **`v0.9.0`** adds zero new FIPs or FRCs and is dedicated solely to independent third-party audits, remediations, and pre-mainnet trials prior to **`v1.0.0`** (Chain `4134`). Storage-proof credits, penalties, mainnet emissions, and storage-weighted governance remain observation-only pending `v0.8.0` completion, `A09`/`A10` compliance, and `v0.9.0` independent review.

| Spec | Title | Target Phase | Status |
|---|---|---|---|
| [FIP-100](./FIP-100.md) | Monetary policy, 100M maximum supply and fixed FORT resource fees | `v0.7.0+` (V11–V12) | Active on Testnet / Mainnet Draft |
| [FIP-101](./FIP-101.md) | Genesis allocations, ten-year vesting and KoalaBear `forts2:` treasury ceremony | `v0.7.0+` (V11–V12) | Ceremony Complete / Mainnet Genesis |
| [FIP-102](./FIP-102.md) | Permissionless Validator Admission (Zero Initial FORT Required) | `v0.8.0` (V13) | Draft |
| [FIP-103](./FIP-103.md) | Application-Sponsored Transaction Fees (Shielded Paymaster for Honeypot & dApps) | `v0.7.0+` (V11–V12) | Active on Testnet |
| [FIP-104](./FIP-104.md) | Publicly Verifiable Aggregate Supply, Emissions & Burns (`BlockHeader.supply_root`) | `v0.7.0+` (V11–V12) | Active on Testnet |
| [FIP-105](./FIP-105.md) | Proof of Storage & Committed Capacity (`32 GiB` Sectors, Atomic Archive Replacement) | `v0.8.0` (V13) | Draft (Research) |
| [FIP-106](./FIP-106.md) | Proof of Replication (`PoRep`) with Stacked DRG and Winterfell (Transcript v2) | `v0.8.0` impl / `v0.9` trials | Draft (Research Programme) |
| [FIP-107](./FIP-107.md) | Proof of Spacetime (`PoSt`) for Sealed Fortitude Sectors (32-Region Observation Profile, Transcript v2) | `v0.8.0` impl / `v0.9` trials | Draft (Research Programme) |
| [FIP-108](./FIP-108.md) | Distributed Historical Archive & Erasure Coding (`6`-of-`10` Immutable Segments) | `v0.8.0` (V13) | Draft |
| [FIP-109](./FIP-109.md) | Storage-Weighted BFT Committee Selection, Uniform `1×` Weight & Leader Recovery | `v0.8.0` (V13) | Draft (Research) |
| [FIP-110](./FIP-110.md) | Shielded Validator & Proof Network Rewards, Five-Pillar Split (`30/25/20/15/10%`) & `7`-Day Maturity | `v0.8.0` (V13) | Draft |
| [FIP-111](./FIP-111.md) | Storage Faults, Recovery, Equivocation Exclusion & Automatic Reassignment | `v0.8.0` (V13) | Draft |
| [FIP-112](./FIP-112.md) | Storage & Proof-Network Monetary Emissions (`60M FORT` 20+ Year Declining Halvings) | `v0.8.0` (V13) | Draft |
| [FIP-113](./FIP-113.md) | Decentralised Snapshot, Proof of Retrievability (`PoR`) & Historical Receipt Recovery | `v0.6` Sync Active / `v0.8` PoR (V13) | Sync Active / PoR Draft |
| [FIP-114](./FIP-114.md) | Programmable Shielded Contracts & Forlica ZK Primitives (L1–L2 + Rollover Active, L3 `v0.8.0` / V13) | `v0.5.0`–`v0.8.0` | L1–L2 Active / L3 Draft |
| [FIP-115](./FIP-115.md) | General Shielded Contract Custody & Exclusive Reservation Buckets (Mode A Active on `v0.7.x`; Mode B / Level 3 Hidden-Amount `CustodyNote` STARKs & Cross-Contract Custody Forwarding in `v0.8.0` / V13) | `v0.7.0`–`v0.8.0` | Mode A Active / Mode B (L3) `v0.8.0` |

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
| [FRC-721](./FRC-721.md) | Non-Fungible Token (NFT) Interface (`uint256` over `tag32`) | ERC-721 | `0x7e275a3a` | Draft (`v0.7.0`) |
| [FRC-1155](./FRC-1155.md) | Multi-Token Batch Interface (`uint256`, Integer-Only) | ERC-1155 | `0x08726523` | Draft (`v0.7.0`) |
| [FRC-2612](./FRC-2612.md) | ML-DSA-65 Gasless `permit()` Token Approvals (`uint256`, superseded by `FRC-2634` on shielded-only chains) | ERC-2612 | `0x5e0c8e99` | Draft (Superseded by FRC-2634) |
| [FRC-4626](./FRC-4626.md) | Tokenized Vault Interface (`uint256`, nested cross-contract asset calls roll into `v0.8.0` / V13) | ERC-4626 | `0x8f78cd9b` | Draft (`v0.7.0` iface / `v0.8.0` composition) |
| [FRC-134](./FRC-134.md) | Decentralised Service Settlement, Held Tickets & Permissionless Single-Hop Credit Routing (Built on `FIP-115`/`FIP-114`; Zero L1 Consensus Changes; Multi-Hop Deferred) | N/A | Application (`frc134-settlement@0.1.0`) | Draft (Non-Core) |
| [FRC-135](./FRC-135.md) | Fortitude Short Receiving Alias Registry (`forta1` Bech32m Aliases over Validated `forts2`, Caller-Tag & Mode A `ML-DSA-65` Sponsored Registration, Spam Cap & Canonical Discovery; Zero L1 Consensus Changes) | N/A | `0xfcee43e3` | Draft (Non-Core) |
