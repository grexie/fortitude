# FIP-1: Fortitude Improvement Proposal & FRC Process

- **Number:** FIP-1
- **Category:** Meta / Governance
- **Ethereum Analog:** EIP-1
- **Status:** Active

## Abstract
Defines the structure, numbering, lifecycle, and consensus upgrade gates for **Fortitude Improvement Proposals (FIPs)** and **Fortitude Requests for Comment (FRCs)**—covering both the current bootstrap/testnet pinned-roster governance model (`v0.5.x`, carried forward from `v0.4.0`) and the transition to Sybil-resistant storage-weighted committee governance (`FIP-102`, `FIP-109`).

## Proposal Types
1. **Core FIPs** — Changes to the deterministic integer-only Solid VM profile (`fort-vm`), consensus header format, monetary policy, storage-proof verification, fee market, P2P wire framing, or post-quantum cryptographic suites (`solid:crypto-pq`).
   - **Bootstrap Testnet & Multi-Operator BFT (`v0.5.x`–`v0.8.7`):** Multi-operator BFT validators (`3`-of-`4` on Maranaia Chain `4314`) authorize versioned changes via BOTH height-gated activation AND an explicit **strictly greater than two-thirds (`> 2/3`)** supermajority (`unique_signers * 3 > trusted_validator_count * 2`; legacy `>= 2/3` applied only to retired 3-validator bootstrap testnets) evaluated from deduplicated `BlockHeader.proposer` signals OR cryptographically signed **`SignedReadinessVote`** messages (`fort:upgrade:vote:v1:`). Prior to storage-weighted committee activation (`FIP-109`), storage-weighted committee governance runs in **observation / shadow mode**.
   - **Permissionless Storage-Weighted Phase (`v0.8.7` wired, audited & remediated in `v0.9.0` prior to `v1.0.0` Mainnet):** Once independent PQ/storage-proof security review, `A09`/`A10` field compliance, and participation diversity gates pass (`FIP-102`, `FIP-109`), an explicit height-gated Core FIP activates a **strictly greater than two-thirds (`> 2/3`) active storage-weighted committee supermajority** (`approved_weight * 3 > fixed_epoch_committee_denominator * 2`) over the fixed epoch committee root defined in `FIP-109`. Creating additional validator identities without additional verified `32 GiB` sectors grants zero additional governance weight.
   - **Vote Distribution:** Validators submit and gossip votes via `POST /sync/upgrade-vote` / `POST /upgrade-vote` and pull missing votes via `GET /sync/upgrade-votes` during quorum sync.
   - **Retention & Expiry:** Verified pending votes are persisted durably in SQLite `ChainMeta.pending_upgrade_votes_json` (surviving restarts between votes) and automatically pruned/expired once `target_version` activates at `activation_height`.
   - Active protocol rules are resolved BEFORE executing every block and persisted in durable `ChainMeta`.
2. **Economics, Governance & Consensus Roadmap FIPs (`FIP-100`–`FIP-116`)** — Monetary policy, multi-horizon genesis vesting (`10`-year Grexie / `20`-year Fortitude Grants DAO), permissionless Proof-of-Storage admission, erasure-coded distributed archival, shielded coinbase rewards, DAO-approved smart contract fee sponsorship, shielded contract custody, and the Fortitude Grants DAO (`FIP-116`).
   - **Separation of Core FIPs vs. DAO Treasury Governance (`FIP-116`):** The Fortitude Grants DAO governs only the `30,000,000 FORT` (`30%`) ring-fenced community pools (`ecosystem_grants`, `community_adoption`, `security_research`, and `sponsored_transactions`) under `FIP-116`'s stricter long-horizon maturity, objective reputation (`R_val`), timelock, expenditure-ceiling, and `> 1/3` veto safeguards. DAO governance CANNOT mint `FORT`, exceed the `100,000,000 FORT` supply cap, modify `FIP-112` validator emissions, alter Grexie's `10%` `FIP-101` vesting contract, accelerate `20`-year DAO vesting, or break cross-pool ring-fencing; any protocol-level change requires a `FIP-1` Core FIP.
3. **Interface / Networking FIPs** — JSON-RPC / WebSocket transport, ABI encoding (`FIP-4`), and state-sync checkpoint specifications.
4. **FRCs (Application Standards)** — Smart contract interfaces including public standards (`FRC-20`, `FRC-165`, `FRC-721`, `FRC-1155`, `FRC-2612`, `FRC-4626`) and active `FIP-114` Level 2 zero-address-exposure private standards (`FRC-34`, `FRC-734`, `FRC-3455`, `FRC-2634`, `FRC-4634`).

## Lifecycle
`Idea` -> `Draft` -> `Review` -> `Last Call` -> `Final` (or `Superseded` / `Withdrawn`).

## Determinism & Quantum-Resistance Invariants
Every Core FIP and FRC MUST preserve (with RFC 2119 and RFC 8174 normative keyword semantics):
1. **Strict Integer-Only Execution:** Zero `f32`/`f64` instructions in Wasm contracts; all arithmetic uses exact `u8`..`uint256` / `i8`..`int256` integer operations.
2. **Post-Quantum Cryptography:** NIST FIPS 203 (`ML-KEM-1024` active in V16/V17 `forts3:`; `ML-KEM-768` deprecated pre-V16), FIPS 204 (`ML-DSA-65`/`87`), FIPS 205 (`SLH-DSA`), NIST FIPS 202 (`SHA3-256` / `SHAKE256`), and post-quantum-compatible proof systems with no trusted setup where practicable.
3. **Mandatory Shielded Native Privacy:** Protocol V5+ disables non-anonymous public native transactions at the consensus layer; native transfers, block rewards, and vesting disbursements settle exclusively as shielded notes.
4. **1-for-1 Reproducible Method Selectors:** All FRC contract methods MUST derive their 4-byte selector via `FIP-4` (`SHA3-256(signature)[0..4]`).

## Contract Upgrade & Migration Policy
Contract addresses incorporate `SHA3-256(bytecode)` (`code_hash`), making deployed contracts **immutable by default**. In-place bytecode replacement is intentionally unsupported at L1 (upgradeable applications may opt into deterministic `FIP-1967` proxy delegation active on Protocol V8–V9). Under Protocol V5+ (including active Protocol V9 shielded-only on Chain `4314`), applications migrating to a new standalone contract version MUST execute all migration steps via shielded transactions and:
1. Deploy a versioned successor contract with distinct `code_hash` and `schema_id`.
2. Publish a signed migration manifest committing `(old_addr, old_code_hash, new_addr, new_code_hash, schema_id, snapshot_height, total_supply, allocations_root)` where the successor reconstructs and verifies `allocations_root` **on-chain** over the actual credited `(old_tag, new_tag, amount)` entries (never trusting an unchecked caller-supplied digest).
3. Remap contract-scoped holder tags (`tag_v1 -> tag_v2`, since `caller_tag` is bound to `contract_address`), enforce an explicit allowance policy (default: reset allowances to `0` on successor until holders re-approve), prevent replay (`migrated == 0`), and verify exact spendable supply conservation across V1 + V2.
4. Enforce a one-way cutover: for opt-in compliance contracts that explicitly implement an extension `freeze()` switch, freeze V1 before crediting V2; for non-custodial unfreezable contracts without `freeze()` (including the canonical reference `examples/forlica/FRC20.for` in `v0.8.7` and `examples/fir1-token`), use a holder-driven burn-and-claim retirement path transferring V1 balances to provably unspendable deterministic burn tags `SHA3-256("fort:migration:burn:v1:" || v1_addr || v2_addr || new_holder_tag)` before crediting V2.
