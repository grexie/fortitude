# Fortitude Standards — FIPs & FRCs

**Fortitude Improvement Proposals (FIPs)** specify core protocol, VM, consensus, monetary policy, Proof-of-Storage, fee market, and account standards (analogous to Ethereum EIPs).  
**Fortitude Requests for Comment (FRCs)** specify application-level smart contract interfaces and token standards (analogous to Ethereum ERCs), authored in **[Forlica (`.for`)](./FORLICA.md)** and compiled by **`forc >= 0.9.4`** using canonical integer types (`uint256`, `uint128`, exact non-power-of-2 integer widths, big-endian `bytes32`, contract+chain checksummed `tag40` (`ft1...` Base36), `bytes40`, and 32-byte `address`) without floating-point opcodes.

Every contract method across all FRCs uses a **1-for-1 reproducible 4-byte method selector** derived from its canonical signature string via NIST FIPS 202 **SHA3-256** (`SHA3-256(signature)[0..4]`), defined in [FIP-4](./FIP-4.md).

> **RFC-2119 & Implementation-Status Discipline (`DOCS-006` / `DOCS-015`):** Throughout `specs/`, `MUST`, `MUST NOT`, `REQUIRED`, `SHOULD`, `SHOULD NOT`, `RECOMMENDED`, `MAY`, and `OPTIONAL` are interpreted per RFC 2119 and RFC 8174. Every specification carries explicit lifecycle metadata and distinguishes three activation tiers:
> 1. **Active on Testnet (`Chain 4314` / `V17`):** Enforced in `v0.9.0` (Protocol V17; Maranaia `Chain 4314` began at `initial_protocol_version = 16`) consensus/VM execution.
> 2. **Wired in `v0.9.0` (Pending Activation / Audit):** Implemented in `fort` `v0.9.0` code, gated behind epoch/chain activation or external audit review prior to `v1.0.0` Mainnet (`Chain 4134`).
> 3. **Mainnet `v1.0.0` Target / Archived:** Planned for `v1.0.0` Mainnet activation or formally superseded.

## Language & Compiler
- **[Forlica & `forc` Specification](./FORLICA.md)** — Solidity-style deterministic integer-only smart contract language (`.for`) compiling via **`forc >= 0.9.4`** to Fortitude WASI Preview 2 `.wasm`/`.solid` components (`FIP-117` native `defer(...)` & `timer`, host-backed `tload`/`tstore`, `custody.emitSealedOutput` `1,813`B `FIP-118` envelopes, `noteset`, `external shielded`, native contract+chain-checksummed `tag40` (`ft1...` Base36), `bytes40`, `address`, big-endian `bytes32`, exact non-power-of-2 widths, `FTL2ST02` automatic `(chain_id, this.address)` domain binding, and contract-name-independent canonical `verifier_id`).

## Core Protocol Standards (FIPs — `v0.9.4` / Protocol V17 BFT)

| Spec | Title | Ethereum Analog | Implementation Status (`v0.9.4`) |
|---|---|---|---|
| [FIP-1](./FIP-1.md) | FIP & FRC Process, Lifecycle, and Storage-Weighted Governance | EIP-1 | Active |
| [FIP-4](./FIP-4.md) | Deterministic Binary ABI (`uint256`, exact non-power-of-2 widths, `FIP-114` L2 `FTL2PF02` up to `262,144 B` leaf / `524,544 B` outer), Reserved Creator-Only `0x00000000` `init` Opcode & `FORTCLN1` Cloning | Solidity ABI | Active (`v0.9.0`) |
| [FIP-155](./FIP-155.md) | Replay-Protected Chain ID Binding (`fort:tx:body:v3:` public historical, `v2:` shielded, `v5:` sponsored) | EIP-155 | Active on Testnet |
| [FIP-1559](./FIP-1559.md) | Local Fee Markets, Per-Contract Base Fee Burn & Priority Tips (V1–V10; reconciled with `FIP-100` in V11–V17) | EIP-1559 | Active on Testnet (Reconciled w/ `FIP-100`) |
| [FIP-1967](./FIP-1967.md) | Standard Upgradeable Proxy Slots, Deterministic `delegate-call` Execution & UUPS/Transparent Stdlib | EIP-1967 | Active (`v0.5.0`–`v0.9.0`) |
| [FIP-2930](./FIP-2930.md) | Explicit State Access Lists (`read_set` / `write_set`) for Parallel Waves | EIP-2930 | Active on Testnet |
| [FIP-4337](./FIP-4337.md) | Native Post-Quantum Account Abstraction & WebAuthn PRF Wallets (`AAAccount.for` & `EntryPoint.for` `userop:v2`, scoped session keys, sealed withdrawal) | EIP-4337 | Active Reference (`v0.9.0`) |

## Economics, Governance, Custody, Deferred Execution & Cryptographic Agility (`FIP-100`–`FIP-118` & `FRC-134`/`FRC-135`)

> **Implementation Posture (`v0.9.4` / Protocol V17):** `FIP-100`–`FIP-118` and `FRC-134`/`FRC-135` reflect **`v0.9.4` (Protocol V17)** cryptographic, governance, and economic hardening: **`>100`-bit honest LogUp-adjusted composite union-sum FRI soundness** across all recursive stages via in-circuit `batch_pow_bits` + `ood_pow_bits` + `lookup_pow_bits` verification (`110.92`b proven / `114.97`b conjectured single-leaf at `q=54, log_blowup=4`; `100.39`b proven / `104.75`b conjectured `1,024`-leaf `Batch1024` composite floor), **`FIP-118` single-KEM `ML-KEM-1024` (`forts3:`)** with KEM-bound `v3`/`v4` AEAD & `1,813`B `FIP-115` envelopes, Block-0 automatic `850K` Grexie Development Treasury release + physically ring-fenced immutable `500K` Grexie Advisory Pool (`4y`, revocable unvested) & `1M` Grexie Investor Pool (`180d`, irrevocable), self-governed `FIP-1967` `DaoUpgradeProxy` with Tier 4 upgrades & freeze, canonical `40M` DAO v2 schedule (`15M/6M/7M/2M` DAO + `8.5M/500K/1M` Grexie) in [FIP-101-treasuries.json](./FIP-101-treasuries.json) with transparent `FORT101V` auto-claim, `FIP-103` Mode B0 + `FORT103F`/`FORT103R`, `FIP-104` `supply_root` (`v4` Option 1 custody delta), `FIP-106` `KoalaSdrSealAir` (`FTSEAL03`), `FIP-114` `FTL2ST02` (`262,144` B L2 proof cap), `FIP-117` deferred execution (Option 1 burn/refund separation), and mandatory `fort:bft:vote:v3:` atop public open-source [`grexie/solid`](https://github.com/grexie/solid) (hybrid PQ `ML-DSA-65 + Ed25519` `.solid` signing). Storage-proof credits, penalties, mainnet emissions, and storage-weighted committee activation remain observation-only on Maranaia `Chain 4314` ahead of **`v1.0.0`** Mainnet (`Chain 4134`).

| Spec | Title | Implementation Status (`v0.9.4`) |
|---|---|---|
| [FIP-100](./FIP-100.md) | Monetary policy (`60%` Rewards / `30%` Grants DAO `15M/6M/7M/2M` / `10%` Grexie, `100M` cap) and fixed FORT resource fees | Active on Testnet (`fixed-fort-v1`) / Mainnet Policy Complete |
| [FIP-101](./FIP-101.md) | Genesis allocations, multi-horizon vesting (`20`-yr DAO `15M/6M/7M/2M` w/ `FORT101V` auto-claim / `10`-yr Grexie) and 5-pool custody separation | Wired in `v0.8.9` (`vesting_genesis_dao_v2`) / Mainnet `v1.0.0` |
| [FIP-102](./FIP-102.md) | Permissionless Validator Admission (Zero Initial FORT Required) | Wired in `v0.8.9` / Observation on Chain `4314` |
| [FIP-103](./FIP-103.md) | Application-Sponsored Transaction Fees (Mode A, Mode B0 `version: 4`, `FORT103F` PoP & `FORT103R` Precompile, `v5` Sponsor Body Digest, V16 no-future-defer guard) | Active on Testnet (`v0.8.9`) |
| [FIP-104](./FIP-104.md) | Publicly Verifiable Aggregate Supply, Emissions & Burns (`BlockHeader.supply_root` `v1` / `v2` / `v3`) | Active on Testnet (`v0.8.9`) |
| [FIP-105](./FIP-105.md) | Proof of Storage & Committed Capacity (`32 GiB` Sectors, Atomic Archive Replacement) | Wired in `v0.8.9` / Observation on Chain `4314` |
| [FIP-106](./FIP-106.md) | Proof of Replication (`PoRep`): 11-Layer Stacked DRG + Feistel Expander `KoalaSdrSealAir` (`FTSEAL03`, `>= 176` samples; legacy `FTSEAL02` disabled) | Wired in `v0.8.9` / Pending `v0.9.0` Audit |
| [FIP-107](./FIP-107.md) | Proof of Spacetime (`PoSt`) for Sealed Fortitude Sectors (149-byte `PostWindowResponse`, Transcript v2) | Wired in `v0.8.9` / Observation on Chain `4314` |
| [FIP-108](./FIP-108.md) | Distributed Historical Archive & Erasure Coding (`6`-of-`10` Immutable `FIP108B2` Binary Segments) | Wired in `v0.8.9` / Observation on Chain `4314` |
| [FIP-109](./FIP-109.md) | Storage-Weighted BFT Committee Selection (`10%` per-validator-key cap, persisted `PersistedCommitteeSnapshot`), Chained HotStuff & Leader Recovery | Wired in `v0.8.9` / Fixed-4 Committee Active on Chain `4314` |
| [FIP-110](./FIP-110.md) | Shielded Validator & Proof Network Rewards, Five-Pillar Split (`30/25/20/15/10%`), `7`-Day Maturity & Zero Stalled-Beacon Emission | Wired in `v0.8.9` / Observation on Chain `4314` |
| [FIP-111](./FIP-111.md) | Storage Faults, Recovery, Equivocation Exclusion & Automatic Reassignment | Wired in `v0.8.9` / Equivocation Exclusion Active |
| [FIP-112](./FIP-112.md) | Storage & Proof-Network Monetary Emissions (`60M FORT` 20+ Year Declining Halvings) | Wired in `v0.8.9` / Mainnet `v1.0.0` |
| [FIP-113](./FIP-113.md) | Decentralised Snapshot (`FORTSS02`/`01`), Proof of Retrievability (`PoR`) & Binary History Recovery (`FORTAR02`/`FORTDL02`) | Sync Active on Testnet / PoR Wired in `v0.8.9` |
| [FIP-114](./FIP-114.md) | Programmable Shielded Contracts & Forlica ZK Primitives (L1–L3, `FTL2ST02`/`FTL2PF02`, `262,144 B` L2 / `524,544 B` outer seal cap, `p3-security` V17 `110.92`b proven / `114.97`b conj single-leaf `q=54`; `100.39`b proven / `104.75`b conj `Batch1024` union sum) | Active (`v0.9.0` / V17) |
| [FIP-115](./FIP-115.md) | General Shielded Contract Custody & Exclusive Reservation Buckets (Mode A & Mode B `v2`, mandatory `stealth_pk_hash`, `262,144 B` transform proof cap, `custody.emitSealedOutput` active in DAO, `FORT103F` precompile exception) | Active (`v0.9.0` / V17) |
| [FIP-116](./FIP-116.md) | Fortitude Grants DAO, Ring-Fenced 20-Year Vesting Treasury (`30M FORT`: `15M/6M/7M/2M`), `FORT101V` Auto-Claim, Confidential `custody.emitSealedOutput` (`1,813`B `forts3:`) Grant Claims (`PRIVACY-001`), Pool 4 `FORT103F`/`FORT103R` Bridge & Governance (`FortitudeGrantsDAO.v090`) | `v0.9.0` Reference Active / `v1.0.0` Target Features Documented |
| [FIP-117](./FIP-117.md) | Native Deferred Execution (`defer(timestamp, gasLimit?) if (guard?) { ... }`, `solid:chain-ctx/deferred@0.1.0`, reserved 1s consensus slots, Option 1 timer-fee burn vs `funded_from_custody` refund, overflow spill, non-refundable surcharges) | Active (`v0.9.0` / Protocol V17) |
| [FIP-118](./FIP-118.md) | Cryptographic Agility, `ML-KEM-1024` (`forts3:`), `SlhDsaShake128f` & Post-Quantum Upgrade Policy (Single-KEM-Per-Epoch Anonymity-Set Rule, KEM-bound `EncryptedNote` `v3`/`v4` & `1,813`-byte `FIP-115` envelopes, `canonical_hash_v2`) | Active (`v0.9.0` / Protocol V17) / Mainnet `4134` Baseline |

## Private Shielded ZK Contract Standards (`FIP-114` Level 2 — Zero Wallet Addresses Exposed)

| Spec | Title | Public Analog | Interface ID (`FRC-165`) | Status (`v0.8.9`) |
|---|---|---|---|---|
| [FRC-34](./FRC-34.md) | Fully Shielded-Map Fungible Token Standard (hidden addresses/amounts + owner-isolated shielded maps & KV) | FRC-20 / ERC-20 | `0x8aca7b37` | Active Reference (`v0.8.9` `FTL2ST02`) |
| [FRC-734](./FRC-734.md) | Private Non-Fungible Token (NFT) Standard (unlinkable ownership, hidden `tokenIdHash` on transfer) | FRC-721 / ERC-721 | `0x08239655` | Active Reference (`v0.8.9` `FTL2ST02`) |
| [FRC-3455](./FRC-3455.md) | Private Multi-Token Batch Integer Standard (atomic multi-class batch transfers in one STARK) | FRC-1155 / ERC-1155 | `0x3460c4e6` | Active Reference (`v0.8.9` `FTL2ST02`) |
| [FRC-2634](./FRC-2634.md) | Private Gasless Permit Interface + `IFRC2634ScopedPermit` (`0x3d5937a6`) + `IFRC2634Revocable` (`0x32342f83`) | FRC-2612 / ERC-2612 | `0xccd20671` (+ `0x3d5937a6`, `0x32342f83`) | Active Reference (`v0.9.4` `FTL2ST02`) |
| [FRC-4634](./FRC-4634.md) | Private Tokenized Vault Interface (v2 with circuit-bound `minAssetsOut`; legacy v1 `0x9d48c77a`) | FRC-4626 / ERC-4626 | **`0xd01e70db`** *(v1: `0x9d48c77a`)* | Active Reference (`v0.9.4` `FTL2ST02`) |

## Public Application & Contract Standards (FRCs — `v0.9.4` `tag40`-Native)

| Spec | Title | Ethereum Analog | Interface ID (`FRC-165`) | Status (`v0.9.4`) |
|---|---|---|---|---|
| [FRC-20](./FRC-20.md) | Fungible Token Standard (unfreezable base `FRC20.for`, `IFRC20Push` `0x5c766278`, `IFRC20Receiver` `0xad537fe0` magic `0x150b7a02`, checksummed contract-scoped `tag40`) | ERC-20 *(supersedes archived FIR1)* | `0x4b0d7034` (+ `0x5c766278`) | Final (`v0.9.4`) |
| [FRC-165](./FRC-165.md) | Standard Interface Detection (`supportsInterface(bytes4)`) | ERC-165 | `0x80ada41b` | Final |
| [FRC-721](./FRC-721.md) | Non-Fungible Token (NFT) Interface (`tag40`, zero-caller guards, `IFRC721Push` `0x58708dd5`, `IFRC721Receiver` `0x1394f8fe`) | ERC-721 | `0xa5c4de59` (+ `0x58708dd5`) | Shipped (`v0.9.4`) |
| [FRC-1155](./FRC-1155.md) | Multi-Token Batch Interface (`TransferBatch`, `IFRC1155Push` `0xa5459cbf`, `IFRC1155Receiver` `0xf2b481dc`) | ERC-1155 | `0x00fa2733` (+ `0xa5459cbf`) | Shipped (`v0.9.4`) |
| [FRC-2612](./FRC-2612.md) | Legacy ML-DSA-65 Gasless `permit()` (Archived / Superseded by `FRC-2634` on shielded-only chains) | ERC-2612 | `0x5e0c8e99` | Archived / Superseded |
| [FRC-4626](./FRC-4626.md) | Tokenized Vault Interface (`FRC4626Vault.for`: `preview*`/`max*`/`syncAssets`, `onFRC20Received` `0x150b7a02`, `tag40` cross-contract protection, `1000:1` virtual offset) | ERC-4626 | `0xa9c00f7e` (+ `0xad537fe0`) | Shipped (`v0.9.4`) |
| [FRC-134](./FRC-134.md) | Decentralised Service Settlement (Full 16-method `IFRC134Settlement`, v2 veto digest binding `genesisHash`/`downstreamBucketId`, PoP `createVault`) | N/A | **`0xb198c790`** *(v1: `0x235169ae`)* | Active Reference (`v0.9.4`, Non-Core) |
| [FRC-135](./FRC-135.md) | Fortitude Short Receiving Alias Registry (`forta1` aliases, `v2` domain tags w/ `genesisHash` & `deadline`, per-alias nonces, `proposeOwnership(bytes32,tag40)` / `acceptOwnership` / `rotateOwnerPk`) | N/A | `0xfcee43e3` | Shipped (`v0.9.4`, Non-Core) |
