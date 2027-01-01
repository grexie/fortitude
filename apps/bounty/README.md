# Fortitude Bug Bounty (`bounty.fortitude.grexie.com`)

Post-quantum encrypted vulnerability disclosure portal, Solid Hosted WASI Preview 2 server, Researcher MCP (`/mcp`), and Grexie Treasury Admin MCP (`/mcp/admin`) for Fortitude **`v0.9.5` (`FIP-120`)**.

## Key Architecture & Security Invariants

- **Strict Security & CSP:** `script-src 'self'` with zero third-origin `<script>` tags, zero analytics/session-replay scripts, zero `dangerouslySetInnerHTML`, and a plain external `<a href="https://hello.grexie.com" target="_blank" rel="noopener noreferrer">Support</a>` link.
- **Double-Layer Encryption & Zero-Downtime Key Rotation:**
  1. **Client-Side PQ Triage Encryption (`fort-bounty-pq-v1`):** Hybrid `ML-KEM-1024 + X25519` + `HKDF-SHA3-256` + `AES-256-GCM` (optional OpenPGP armor supported). Plaintext uploads are rejected fail-closed.
  2. **Separate Database At-Rest Encryption Keyring (`BOUNTY_DB_ENC_KEYRING`):** Independent `kid`-tagged `AES-256-GCM` with 96-bit CSPRNG nonce and record-bound AAD + `POST /api/admin/keys/rewrap-db` (`bounty_rewrap_db_keys`) for zero-downtime migration.
  3. **Backend Signing (`ML-DSA-65`, FIPS 204):** Signs `/.well-known/bounty-keys` (with cross-signed key rotation attestations), researcher receipts, BlockTSA batch manifests, and on-chain payloads.
  4. **Rotatable Session/OAuth HMAC Keyring (`BOUNTY_SESSION_SECRET_KEYRING`).**
- **Pool 3 (70/30) Funding & Reward Bands:**
  - Pool 3 total = `7,000,000 FORT`: `70%` (`4,900,000 FORT`, `490K` genesis, `220,500/yr`) to Grants DAO Pool 3 (Community Audits); `30%` (`2,100,000 FORT`, `210K` genesis, `94,500/yr`) to `FortitudeBugBountyProxy`.
  - Genesis bounty buckets: `105,000 FORT` pre-mainnet + `105,000 FORT` post-mainnet (`210,000 FORT` total at genesis; Year 1 post-mainnet reaches `199,500 FORT`, `304,500 FORT` cumulative).
  - Pre-mainnet bands: Critical `2,500–5,000`, High `800–2,000`, Medium `200–600`, Low `40–150`, Informational `10–20` FORT.
  - Post-mainnet bands: Critical `2,500–5,000`, High `800–2,000`, Medium `100–300`, Low `20–75`, Informational `0` FORT (credit only).
  - Discretionary contributor tips (`<= 5,000 FORT`, mandatory `FIP-119` 4-field disclosure, `7d` Mainnet / `10m` Maranaia timelock).
  - Independent Grants DAO `k == 7` top-ups (`topUpFromDao`) & permissionless `topUpPostMainnet()`.
- **Post-Submission Advisory Severity Assessment (Amazon Bedrock Nova):** Pure-Rust AWS SigV4 Converse client (`solid-app/src/nova.rs`) decrypts `fort-bounty-pq-v1` strictly in memory, strips `payout_address`, salts, amendment keys, and identity metadata, wraps untrusted text in a per-request random nonce XML delimiter, stores the `AiAssessment` encrypted at rest under `BOUNTY_DB_ENC_KEYRING` for Grexie Treasury admins only, and fails open/non-blocking if Bedrock is unavailable (retryable via `POST /api/admin/reports/:id/reassess` or Admin MCP `bounty_reassess_report`).
- **Pre-Mainnet Durability + `BlockTSA` + Mainnet 4134 Cutover:**
  - Pre-mainnet (`chain_binding = 0`) stores durably in `solid-storage` (never on disposable Maranaia testnet), batches commitments into a SHA3-256 Fortitude Merkle tree, timestamps the 64-byte SHA-512 digest via `https://blocktsa.com`, and cuts over cleanly to Mainnet `4134` (`importPreMainnetAnchors` / `finalizePreMainnetImport`).

## Local Development & Verification

```bash
# Frontend typecheck, tests & production build
cd apps/bounty/web && npm install && npx tsc --noEmit && npm test && npm run build

# Backend Rust tests & WASI Preview 2 check
cd ../solid-app && cargo test && cargo check --target wasm32-wasip2

# Full bundle build (SPA + WASI P2 server + health sidecar)
cd .. && ./build.sh
```
