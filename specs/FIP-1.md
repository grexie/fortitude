# FIP-1: Fortitude Improvement Proposal & FRC Process

- **Number:** FIP-1
- **Category:** Meta / Governance
- **Ethereum Analog:** EIP-1
- **Status:** Active

## Abstract
Defines the structure, numbering, lifecycle, and consensus upgrade gates for **Fortitude Improvement Proposals (FIPs)** and **Fortitude Requests for Comment (FRCs)**—covering both the current bootstrap/testnet pinned-roster governance model (`v0.4.0`) and the transition to Sybil-resistant storage-weighted committee governance (`FIP-102`, `FIP-109`).

## Proposal Types
1. **Core FIPs** — Changes to the deterministic integer-only Solid VM profile (`fort-vm`), consensus header format, monetary policy, storage-proof verification, fee market, P2P wire framing, or post-quantum cryptographic suites (`solid:crypto-pq`).
   - **Bootstrap / Testnet Phase (`v0.4.0`):** Requires BOTH height-gated activation AND an exact **2/3 distinct-validator supermajority** (`unique_signers * 3 >= trusted_validator_count * 2`) evaluated from either deduplicated `BlockHeader.proposer` signals OR cryptographically signed **`SignedReadinessVote`** messages (`fort:upgrade:vote:v1:` signed by pinned `trusted_validators` roster members, allowing attesting replicas under single-leader PoA to vote independently).
   - **Permissionless Storage-Weighted Phase (`v0.8`+ / `FIP-109`):** Because counting raw distinct validator identities is vulnerable to Sybil multiplication once admission is permissionless, Core FIP activation transitions to a **strictly greater than two-thirds (`> 2/3`) active storage-weighted committee supermajority** (`approved_weight * 3 > total_active_committee_weight * 2`) across the active BFT committee defined in `FIP-109`. Creating additional validator identities without additional verified storage capacity grants zero additional governance weight.
   - **Vote Distribution:** Validators submit and gossip votes via `POST /sync/upgrade-vote` / `POST /upgrade-vote` and pull missing votes via `GET /sync/upgrade-votes` during quorum sync.
   - **Retention & Expiry:** Verified pending votes are persisted durably in SQLite `ChainMeta.pending_upgrade_votes_json` (surviving restarts between votes) and automatically pruned/expired once `target_version` activates at `activation_height`.
   - Active protocol rules are resolved BEFORE executing every block and persisted in durable `ChainMeta`.
2. **Economics & Consensus Roadmap FIPs (`FIP-100`–`FIP-113`)** — Monetary policy, genesis vesting, permissionless Proof-of-Storage admission, erasure-coded distributed archival, shielded coinbase rewards, and application fee sponsorship.
3. **Interface / Networking FIPs** — JSON-RPC / WebSocket transport, ABI encoding (`FIP-4`), and state-sync checkpoint specifications.
4. **FRCs (Application Standards)** — Smart contract interfaces such as `FRC-20`, `FRC-165`, `FRC-721`, `FRC-1155`, `FRC-2612`, and `FRC-4626`.

## Lifecycle
`Idea` -> `Draft` -> `Review` -> `Last Call` -> `Final` (or `Superseded` / `Withdrawn`).

## Determinism & Quantum-Resistance Invariants
Every Core FIP and FRC MUST preserve:
1. **Strict Integer-Only Execution:** Zero `f32`/`f64` instructions in Wasm contracts; all arithmetic uses exact `u8`..`uint256` / `i8`..`int256` integer operations.
2. **Post-Quantum Cryptography:** NIST FIPS 203 (ML-KEM-768), FIPS 204 (ML-DSA-65/87), FIPS 205 (SLH-DSA), NIST FIPS 202 (SHA3-256 / SHAKE256), and post-quantum-compatible proof systems with no trusted setup where practicable.
3. **Mandatory Shielded Native Privacy:** Protocol V5+ disables non-anonymous public native transactions at the consensus layer; native transfers, block rewards, and vesting disbursements settle exclusively as shielded notes.
4. **1-for-1 Reproducible Method Selectors:** All FRC contract methods MUST derive their 4-byte selector via `FIP-4` (`SHA3-256(signature)[0..4]`).

## Contract Upgrade & Migration Policy
Contract addresses incorporate `SHA3-256(bytecode)` (`code_hash`), making deployed contracts **immutable by default**. In-place bytecode replacement is intentionally unsupported at L1. Applications migrating to a new version MUST deploy a versioned successor contract, publish a signed migration manifest (old/new `code_hash`, `schema_id`, `allocations_root`, snapshot height), remap contract-scoped holder tags (`tag_v1 -> tag_v2`, because `caller_tag` is bound to `contract_address`), apply an explicit allowance policy (default: reset allowances to `0` on successor until holders re-approve), verify exact total supply conservation, and enforce a one-way cutover (freeze/lock v1 via `freeze()` before crediting v2) preventing double counting.
