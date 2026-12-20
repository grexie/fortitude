# Fortitude Standards — FIPs & FRCs

**Fortitude Improvement Proposals (FIPs)** specify core protocol, VM, consensus, fee market, and account standards (analogous to Ethereum EIPs).  
**Fortitude Requests for Comment (FRCs)** specify application-level smart contract interfaces and token standards (analogous to Ethereum ERCs).

Every contract method across all FRCs uses a **1-for-1 reproducible 4-byte method selector** derived from its canonical signature string via NIST FIPS 202 **SHA3-256** (`SHA3-256(signature)[0..4]`), defined in [FIP-4](./FIP-4.md).

## Core Protocol Standards (FIPs)

| Spec | Title | Ethereum Analog | Status |
|---|---|---|---|
| [FIP-1](./FIP-1.md) | FIP & FRC Process, Lifecycle, and Governance | EIP-1 | Active |
| [FIP-4](./FIP-4.md) | Deterministic Binary ABI & 4-Byte SHA3-256 Method Selectors | Solidity ABI | Final |
| [FIP-155](./FIP-155.md) | Replay-Protected Chain ID Binding (`fort:tx:v1:`) | EIP-155 | Final |
| [FIP-1559](./FIP-1559.md) | Local Fee Markets, Per-Contract Base Fee Burn & Priority Tips | EIP-1559 | Final |
| [FIP-2930](./FIP-2930.md) | Explicit State Access Lists (`read_set` / `write_set`) for Parallel Waves | EIP-2930 | Final |
| [FIP-4337](./FIP-4337.md) | Native Post-Quantum Account Abstraction & WebAuthn PRF Wallets | EIP-4337 | Draft |

## Application & Contract Standards (FRCs)

| Spec | Title | Ethereum Analog | Interface ID (`FRC-165`) | Status |
|---|---|---|---|---|
| [FRC-20](./FRC-20.md) | Private Fungible Token Standard (with SVG `iconUrl()`, no core faucet) | ERC-20 *(supersedes FIR1)* | `0x786fdb69` | Final |
| [FRC-165](./FRC-165.md) | Standard Interface Detection (`supportsInterface(bytes4)`) | ERC-165 | `0x80ada41b` | Final |
| [FRC-721](./FRC-721.md) | Private Non-Fungible Token (NFT) Standard | ERC-721 | `0xebc6c388` | Draft |
| [FRC-1155](./FRC-1155.md) | Multi-Token Batch Standard (Integer-Only) | ERC-1155 | `0xbb46a78d` | Draft |
| [FRC-2612](./FRC-2612.md) | ML-DSA-65 Gasless `permit()` Token Approvals | ERC-2612 | `0xefd6b03d` | Draft |
| [FRC-4626](./FRC-4626.md) | Tokenized Vault Standard (Deterministic Integer Math) | ERC-4626 | `0x46e6de77` | Draft |
