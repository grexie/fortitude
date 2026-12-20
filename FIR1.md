# FIR1 — Superseded by FRC-20

> **Notice:** Draft `FIR1` has been superseded by the canonical **[FRC-20: Fortitude Fungible Token Standard](./specs/FRC-20.md)** and **[FIP-4: Deterministic Binary ABI & 4-Byte SHA3-256 Method Selectors](./specs/FIP-4.md)**.

### Key Upgrades from FIR1 → FRC-20
1. **Pure Token Standard (No Core Faucet):** Removed faucet minting from the core fungible token standard (matching ERC-20). Testnet faucet minting (`configureFaucet(u128,u64)` / `faucetDrip(tag32)`) is now an explicitly separate, non-standard **testnet-only extension**.
2. **SVG Token Icon Metadata (`iconUrl()`):** Added canonical `name()`, `symbol()`, `decimals()`, and `iconUrl()` (SVG URL) read methods and `m:icon` KV storage.
3. **1-for-1 Reproducible 4-Byte `SHA3-256` Selectors (`FIP-4`):** Replaced ad-hoc single-byte opcodes (`0x00..0x07`) with globally reproducible 4-byte `SHA3-256(signature)[0..4]` selectors and **FRC-165** `supportsInterface(bytes4)` (`0x80ada41b`, FRC-20 interface ID `0x786fdb69`).

See the full Fortitude Standards Catalog in [specs/README.md](./specs/README.md) and live at [fortitude.grexie.com](https://fortitude.grexie.com).
