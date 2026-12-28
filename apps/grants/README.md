# Fortitude Grants (`grants.fortitude.grexie.com`)

Stateless, non-custodial web interface and Solid Hosted WASI Preview 2 server for the on-chain **Fortitude Grants DAO** (`FIP-116`).

- **Zero Custody:** Never holds private keys, viewing keys, or administrative authority over DAO funds. All registrations, grant proposals, reputation votes, authority actions, and shielded payouts are signed in **Honeypot** (`https://honeypot.grexie.com`) over end-to-end encrypted WalletConnect v2 (`X25519` + `HKDF-SHA256` + `AES-256-GCM`).
- **Four Ring-Fenced 20-Year Vesting Pools (`30,000,000 FORT`):**
  - Pool 1 — Ecosystem Development (`15M FORT`, 1.5M genesis, 675k/yr)
  - Pool 2 — Community Adoption (`5M FORT`, 500k genesis, 225k/yr)
  - Pool 3 — Security Audits, Research & Bug Bounties (`5M FORT`, 500k genesis, 225k/yr)
  - Pool 4 — Sponsored Transaction Pool (`5M FORT`, 500k genesis, 225k/yr) backing the DAO-Approved Smart Contract Sponsorship Registry (`FIP-103`) strictly from already-vested funds
- **Open Participation & Per-Grant Vesting:** Anyone can register with a validated `forts2:` shielded receiving address and propose grants with explicit upfront %, cliff, linear vesting duration, and milestone terms. Anyone with positive on-chain reputation (`R_val`, `R_grant`, `R_rev`) can vote or contribute to the `> 1/3` emergency veto brake. Awarded grants stream directly into recipients' Honeypot shielded wallets via `shielded.emitNote`.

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

## Deploy `FortitudeGrantsDAO` on Maranaia Testnet (`Chain 4314`)

1. Build the Forlica smart contract:
   ```bash
   ./target/release/forc build contracts/FortitudeGrantsDAO.for --storage slots
   ```
2. Deploy `contracts/FortitudeGrantsDAO.solid` (`59,596 bytes <= 65,536-byte cap`) from the Grexie Initial Grant Authority wallet:
   ```bash
   fort deploy contracts/FortitudeGrantsDAO.solid --rpc https://rpc.testnet-maranaia.fortitude.grexie.com
   ```
3. Initialize Grexie as initial grant authority (bootstrap mode enabled for Maranaia rollout; irreversibly transitions via `enablePermissionlessDaoMode()`):
   ```bash
   # Call init(0x0000...0000) to bind msg.sender as initial grantAuthority
   fort call <DAO_CONTRACT_ADDR> "init(tag32)" 0x0000000000000000000000000000000000000000000000000000000000000000
   ```
4. Fund each ring-fenced pool from vested treasury releases via `FIP-115` `custody.accept()` (`fundPool(u8)` with attached FORT value for pools `1..=4`).

## Deploy to Solid Hosted (`grants.fortitude.grexie.com`)

Configure environment variables on the Solid Hosted app:
- `FORT_GRANTS_CONTRACT_4314` — deployed Maranaia (`4314`) `FortitudeGrantsDAO` `fort1...` address
- `FORT_GRANTS_CONTRACT_4134` — deployed Mainnet (`4134`) `FortitudeGrantsDAO` `fort1...` address (once live)
- `FORT_RPC_4314_URL` (optional override; defaults to `https://rpc.testnet-maranaia.fortitude.grexie.com`)
- `FORT_RPC_4134_URL` (optional override; defaults to `https://rpc.mainnet.fortitude.grexie.com`)

Upload `apps/grants/solid-app/grants.solid` to Solid Hosted and bind custom domain `grants.fortitude.grexie.com`.
