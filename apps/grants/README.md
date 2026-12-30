# Fortitude Grants (`grants.fortitude.grexie.com`)

Stateless, non-custodial web interface and Solid Hosted WASI Preview 2 server for the on-chain **Fortitude Grants DAO** (`FIP-116`, `v0.8.9` / Protocol V16).

- **Zero Custody:** Never holds user private keys, viewing keys, or administrative authority over DAO funds. All registrations, grant proposals, reputation votes, milestone attestations, and shielded payouts are signed in **Honeypot** (`https://honeypot.grexie.com`) over end-to-end encrypted WalletConnect v2 (`X25519` + `HKDF-SHA256` + `AES-256-GCM`).
- **Four Ring-Fenced 20-Year Vesting Pools (`30,000,000 FORT`):**
  - Pool 1 — Ecosystem Development (`15M FORT`, 1.5M genesis, 675k/yr; rolling 13-week quarterly cap `350k FORT`, rolling 52-week annual cap `1M FORT`)
  - Pool 2 — Community Adoption (`6M FORT`, 600k genesis, 270k/yr; rolling 13-week quarterly cap `180k FORT`, rolling 52-week annual cap `540k FORT`)
  - Pool 3 — Security Audits, Research & Bug Bounties (`7M FORT`, 700k genesis, 315k/yr; rolling 13-week quarterly cap `210k FORT`, rolling 52-week annual cap `630k FORT`)
  - Pool 4 — Sponsored Transaction Pool (`2M FORT`, 200k genesis, 90k/yr) backing the DAO-Approved Smart Contract Sponsorship Registry (`FIP-103`) with on-chain `bridgePool4ToL1` (`FORT103F`) / `reclaimExpiredSponsorship` (`FORT103R`) settlement strictly from already-vested funds (transparently auto-claimed via `FORT101V`)
- **Hardened Governance & Security (`v0.8.7`):**
  - **Bounded Bootstrap Authority Sunset:** `bootstrapSunsetMs` enforces an immutable 180-day ceiling; `enablePermissionlessDaoMode()` and `renounceGrantAuthority()` permanently zero `grantAuthority` and disable all bootstrap powers. Governance parameter changes (`setGovernanceParams`) are strictly bounded and staged behind `timelockMs` (`executeGovernanceParams()`).
  - **Snapshot Voting & Permissionless Decay Sync:** Proposal creation snapshots `totalActiveVotingPower` and tier thresholds; anyone can call `syncDecayedReputation(tag32)` to flush decayed inactive voters.
  - **ML-DSA-65 Display Address Proof-of-Possession:** `registerParticipant` requires `fortDisplayAddr == bytes32(0)`. Linking a `fort1...` display address requires an ML-DSA-65 PoP signature via `linkDisplayAddress(bytes32,bytes,bytes)`.
  - **Multi-Reviewer Milestones & Challenge Window:** Milestone unlocks require 2 distinct non-slashed reviewers (`approveMilestone`) plus a 7-day optimistic challenge window (`challengeMilestone` / `voteRevokeGrant`).
  - **Note on Ballot Visibility:** On-chain `castVote` uses visible ballots during Maranaia / `v0.8.7`; full `FIP-114` L2 commit-reveal private voting activates in `v1.0`.

## Build Locally

```bash
cd apps/grants/web
npm install
cd ..
./build.sh
```

To run the packaged `.solid` server locally:

```bash
solid run apps/grants/solid-app/supervisor.solid --bind 127.0.0.1:8080
```

## Deploy & Verify `FortitudeGrantsDAO` (`Chain 4314` / `Chain 4134`)

1. Build the Forlica smart contract with `--storage slots` and verify the `<= 65,536`-byte (`MAX_CONTRACT_WASM_SIZE`) cap and artifact SHA-256 hash:
   ```bash
   ./target/release/forc build contracts/FortitudeGrantsDAO.for --storage slots \
     -o contracts/FortitudeGrantsDAO.wasm --solid contracts/FortitudeGrantsDAO.solid
   wc -c contracts/FortitudeGrantsDAO.wasm contracts/FortitudeGrantsDAO.solid
   shasum -a 256 contracts/FortitudeGrantsDAO.wasm contracts/FortitudeGrantsDAO.solid
   ```
   *(CI must verify the checked-in `.wasm` / `.solid` SHA-256 matches `forc build contracts/FortitudeGrantsDAO.for --storage slots` and stays `<= 65,536` bytes.)*
2. Deploy `contracts/FortitudeGrantsDAO.solid` from the Initial Grant Authority wallet with the 5-argument constructor `init(u64,u64,u64,u16,u16)`:
   ```bash
   # Example Maranaia (chainId=4314, votingPeriod=7d, timelock=3d, quorum=15%, approval=55%)
   # Mainnet (chainId=4134) requires timelock >= 7 days (604800000 ms).
   fort deploy contracts/FortitudeGrantsDAO.solid \
     --init-sig "init(u64,u64,u64,u16,u16)" \
     --init-args 4314 604800000 259200000 1500 5500 \
     --rpc https://rpc.testnet-maranaia.fortitude.grexie.com
   ```
3. Fund each ring-fenced pool from vested treasury releases via `FIP-115` `custody.accept()` (`fundPool(u8)` with attached FORT value for pools `1..=4`).
4. Retire bootstrap authority cleanly via `renounceGrantAuthority()` or `enablePermissionlessDaoMode()` (or automatically after the 180-day `bootstrapSunsetMs` hard sunset).

## Deploy to Solid Hosted (`grants.fortitude.grexie.com`)

Configure environment variables on the Solid Hosted app:
- `FORT_GRANTS_CONTRACT_4314` — deployed Maranaia (`4314`) `FortitudeGrantsDAO` `fort1...` address
- `FORT_GRANTS_CONTRACT_4134` — deployed Mainnet (`4134`) `FortitudeGrantsDAO` `fort1...` address (once live)
- `FORT_RPC_PUBLIC_API_KEY` — read-only unprivileged RPC API key used by the public `/rpc/*` proxy
- `FORT_RPC_API_KEY` — internal backend RPC API key used by sponsor/MCP/comments workers
- `GRANTS_PEPPER_HEX` (recommended write-only secret) — 64-hex-char server pepper for unlinkable `usr_...` author IDs
- `FORT_GRANTS_SPONSOR_SEED` (write-only secret) — 64-hex-char ML-DSA-65 seed for the L1 `FIP-103` paymaster
- `FORT_RPC_4314_URL` / `FORT_RPC_4134_URL` (optional overrides)

Upload `apps/grants/solid-app/grants.solid` to Solid Hosted and bind custom domain `grants.fortitude.grexie.com`.
