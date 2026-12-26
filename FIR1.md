# FIR1 — Archived / Superseded by FRC-20

> **Notice:** Legacy draft `FIR1` is **archived and superseded** by the canonical **[FRC-20: Fortitude Fungible Token Standard](./specs/FRC-20.md)** and **[FIP-4: Deterministic Binary ABI & 4-Byte SHA3-256 Method Selectors](./specs/FIP-4.md)**. Do not use retired `u128` interface ID `0x786fdb69` for new integrations; the active `uint256` FRC-20 interface ID is **`0xb03c3088`**.

### Key Upgrades from FIR1 → FRC-20
1. **Pure Token Standard (No Core Faucet):** Removed faucet minting from the core fungible token standard (matching ERC-20). Testnet faucet minting (`configureFaucet(uint256,u64)` / `faucetDrip(tag32)`) is an explicitly separate, non-standard **testnet-only extension** (`examples/fir1-token`).
2. **256-Bit Balances & SVG Metadata (`iconUrl()`):** Upgraded balances/allowances to 32-byte little-endian `uint256` (18 decimals) and added `name()`, `symbol()`, `decimals()`, and `iconUrl()` (SVG URL) read methods.
3. **1-for-1 Reproducible 4-Byte `SHA3-256` Selectors (`FIP-4`):** Replaced ad-hoc single-byte opcodes (`0x00..0x07`) with reproducible 4-byte `SHA3-256(signature)[0..4]` selectors and **FRC-165** `supportsInterface(bytes4)` (`0x80ada41b`, active FRC-20 interface ID **`0xb03c3088`**; retired `u128` draft ID `0x786fdb69` is archived only).
4. **Asset Privacy Distinction:**
   - **Native `FORT` (Protocol V8–V9, Chain `4314`):** Shielded-only encrypted notes (`ML-KEM-768` + Plonky3 KoalaBear + Poseidon2-16 FRI ZK-STARK); sender, recipient, and amount are hidden on-chain.
   - **Private `FIP-114` Level 2 Token Standards (Active on Protocol V9, Chain `4314`):** **[FRC-34](./specs/FRC-34.md)**, **[FRC-734](./specs/FRC-734.md)**, **[FRC-3455](./specs/FRC-3455.md)**, **[FRC-2634](./specs/FRC-2634.md)**, and **[FRC-4634](./specs/FRC-4634.md)** hide wallet addresses, balances, and transfer amounts inside contract-level `shielded mapping` Poseidon2 trees with zero `caller-tag` imports.
   - **`FRC-20` Contract Balances:** Stored inside public contract storage (`kv` or active V7/V8/V9 `slots`) keyed by pseudonymous contract-scoped `tag32`; token transfer calldata (selector, recipient `tag32`, `uint256` amount) is visible on-chain and linkable within that contract.

See the full Fortitude Standards Catalog in [specs/README.md](./specs/README.md) and live at [fortitude.grexie.com](https://fortitude.grexie.com).
