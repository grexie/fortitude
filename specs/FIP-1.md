# FIP-1: Fortitude Improvement Proposal & FRC Process

- **Number:** FIP-1
- **Category:** Meta / Governance
- **Ethereum Analog:** EIP-1
- **Status:** Active

## Abstract
Defines the structure, numbering, lifecycle, and consensus upgrade gates for **Fortitude Improvement Proposals (FIPs)** and **Fortitude Requests for Comment (FRCs)**.

## Proposal Types
1. **Core FIPs** — Changes to the deterministic integer-only Solid VM profile (`fort-vm`), consensus header format, fee market, P2P wire framing, or post-quantum cryptographic suites (`solid:crypto-pq`). Require height-gated activation and >= 66.67% validator signaling (`upgrade_signal` in `BlockHeader`, see `crates/fort-node/src/upgrade.rs`).
2. **Interface / Networking FIPs** — JSON-RPC / WebSocket transport, ABI encoding (`FIP-4`), and state-sync checkpoint specifications.
3. **FRCs (Application Standards)** — Smart contract interfaces such as `FRC-20`, `FRC-165`, `FRC-721`, `FRC-1155`, `FRC-2612`, and `FRC-4626`.

## Lifecycle
`Idea` -> `Draft` -> `Review` -> `Last Call` -> `Final` (or `Superseded` / `Withdrawn`).

## Determinism & Quantum-Resistance Invariants
Every Core FIP and FRC MUST preserve:
1. **Strict Integer-Only Execution:** Zero `f32`/`f64` instructions in Wasm contracts; all arithmetic uses exact `u8`/`u32`/`u64`/`u128` integer operations.
2. **Post-Quantum Cryptography:** NIST FIPS 203 (ML-KEM-768), FIPS 204 (ML-DSA-65/87), FIPS 205 (SLH-DSA), and FIPS 202 (SHA3-256 / SHAKE256).
3. **1-for-1 Reproducible Method Selectors:** All FRC contract methods MUST derive their 4-byte selector via `FIP-4` (`SHA3-256(signature)[0..4]`).
