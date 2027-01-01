# Fortitude Grants (`grants.fortitude.grexie.com`)

Stateless, non-custodial web interface and Solid Hosted WASI Preview 2 server for the on-chain **Fortitude Grants DAO** (`FIP-116` / `FIP-119` / `FIP-120`, `v0.9.5` / Protocol `V18`).

- **Zero Custody:** Never holds user private keys, viewing keys, or administrative authority over DAO funds. All registrations, grant proposals (including optional smart-contract payout splits via `submitProposalWithSplit`), voluntary Bug Bounty top-ups (`proposeBountyTopUp`, `k == 8`), reputation votes, milestone attestations, bootstrap public vetoes, and shielded payouts are signed in **Honeypot** (`https://honeypot.grexie.com`) over end-to-end encrypted WalletConnect v2 (`X25519` + `ML-KEM-1024` + `HKDF-SHA256` + `AES-256-GCM`).
- **Four Ring-Fenced 20-Year Vesting Pools (`27,900,000 FORT`, `2,790,000 FORT` Block-0):**
  - Pool 1 — Ecosystem Development (`15M FORT`, 1.5M genesis, 675k/yr; `150k FORT` single-proposal cap, rolling 13-week quarterly cap `350k FORT`, rolling 52-week annual cap `1M FORT`)
  - Pool 2 — Community Adoption (`6M FORT`, 600k genesis, 270k/yr; `75k FORT` single-proposal cap, rolling 13-week quarterly cap `180k FORT`, rolling 52-week annual cap `540k FORT`)
  - Pool 3 — Security Audits & Research — **70% of Role 3** (`4.9M FORT`, 490k genesis, 220.5k/yr; `105k FORT` single-proposal cap, rolling 13-week quarterly cap `147k FORT`, rolling 52-week annual cap `441k FORT`). Public audits & formal verification only — **never submit vulnerability reports or exploit proofs to the Grants DAO**.
  - Pool 4 — Sponsored Transaction Pool (`2M FORT`, 200k genesis, 90k/yr; `40k FORT` single-proposal cap) backing the DAO-Approved Smart Contract Sponsorship Registry (`FIP-103`) with permanent global `sponsor_id` binding and on-chain `bridgePool4ToL1` (`FORT103F`) / `reclaimExpiredSponsorship` (`FORT103R`) settlement strictly from already-vested funds (transparently auto-claimed via `FORT101V`)
- **Dedicated Confidential Bug Bounty Program (`2,100,000 FORT` — 30% of Role 3, `FIP-120`):**
  - Flows directly at consensus to `FortitudeBugBountyProxy` (`210,000 FORT` Block-0 split `105,000` pre-mainnet + `105,000` post-mainnet, `94,500 FORT/yr`).
  - Confidential vulnerability disclosure intake lives exclusively at **`https://bounty.fortitude.grexie.com`**.
  - Grants DAO voters may also approve voluntary one-way top-ups from Pool 1, 2, or 3 into `FortitudeBugBountyProxy` via `proposeBountyTopUp(poolId, amount, bucket)`.
- **`v0.9.5` Grexie Treasury Split (`10,000,000 FORT`, `FIP-101` / `FIP-119`):**
  - Grexie Development Treasury (`8,000,000 FORT`, `8.0%`): `350,000 FORT` Block-0 + `7,650,000 FORT` 10-year linear (`765k/yr`)
  - Grexie Genesis Liquidity Pool (`500,000 FORT`, `0.5%`, `FIP-119`): Block-0 FIP-115 custody (`FortitudeLiquidityPool`) with mandatory 4-field commit-pinned public on-chain disclosure
  - Grexie Advisory Pool (`500,000 FORT`, `0.5%`): 4-year linear (`30d` Mainnet / `0d` Maranaia cliff)
  - Grexie Investor Pool (`1,000,000 FORT`, `1.0%`): 180-day linear (`30d` Mainnet / `0d` Maranaia cliff)
  - Total genesis float: `3,850,000 FORT` (`2,790,000` Grants DAO + `210,000` Bug Bounty + `350,000` Grexie Dev + `500,000` Genesis Liquidity Pool) across 10 genesis accounts / 5 custody pools
- **Hardened Governance & Security (`v0.9.5`, Protocol `V18` 128 KiB ceiling):**
  - **G1 Bounded Bootstrap Authority:** All mutating Grexie bootstrap actions enforce a fixed 7-day timelock, 14-day execution expiry, mandatory 4-field commit-pinned GitHub disclosure (`targetName`, `reason`, `https://github.com/<owner>/<repo>/blob/<40-lower-hex>/<path>`, `rationaleHash`), `> 1/3` non-Grexie public veto + 30-day cooldown (`publicVetoBootstrapAction`), pending-revocation claim freeze, immediate Grexie proposal veto (`authorityVetoProposal`), and instant irreversible sunset/renounce cancelling all pending bootstrap actions.
  - **P0-3 Hardened DAO Upgrades (`k == 5`) & Freeze (`k == 6`):** Code-hash pinning via `FORTCODE` (`pendingUpgradeCodeHash`), fixed 30-day Mainnet (`4134`) / 1-hour Maranaia (`4314`) timelock, and `> 1/3` non-Grexie public veto.
  - **G2 Deterministic Paged Tally & Water-Filling Cap:** Decay-adjusted per-voter history and paged voting-end snapshot/tally (`advanceProposalSnapshot` / `advanceProposalTally` / `getProposalTally`) with O(20) water-filling concentration cap.
  - **G3 Proposal Expiry & Renewed Veto Window:** 7-day queue deadline, 14-day execution expiry, unavoidable 3-day renewed veto window when execution is delayed > 24h after `timelockEta`, and permissionless `expireProposal`.
  - **G4 Bounded Milestone Disputes, Challenger Bonds & P2-4 180d Clawback:** Max 2 challenge cycles (fresh Cycle 1 reviewers, terminal Cycle 2 `k == 3` DAO dispute), `requiredChallengeBond` (2% clamped `10..=200 FORT`) held in separate `bondEscrow`, `finalizeMilestone`, confidential `claimChallengeBondRefund`, and permissionless 180-day post-vesting `reclaimExpiredGrant` preserving already-earned claimables.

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

## Deploy & Verify `FortitudeGrantsDAO` (`v0.9.5`, Protocol `V18`)

Protocol `V18` enforces a `128 KiB` (`131,072`-byte) Wasm deployment ceiling. Final Maranaia `v0.9.5` `genesis_hash`: `c75bd28546165c461e1d2d49f44cfd314a4e84cbd72f27852d20c3012bd5f5c7`. Verified `v0.9.5` contract sizes & SHA3-256 code hashes:
- `DaoUpgradeProxy.wasm`: `7,228` B (`f851f592883b82a22bc237fed39abac67ae7a15ba48bac93fb49fc0ec565b2f3`)
- `FortitudeGrantsDAO.wasm`: `129,398` B (`9d8d394e5be7689b06d2b5e1c95f0be132b4db63555f38043a998269e1f65006`)
- `FortitudeBugBountyProxy.wasm`: `7,165` B (`01cfa40c12ec35e64f41ec06f5166e70335bf129682194cab989d60c3a8a32ae`)
- `FortitudeBugBountyPayout.wasm`: `71,971` B (`c8e0660bc4ede90f850ff7746280727c967d8a4b1a6ec4a3f4fe3df50a3ed20f`)
- `GrexieAuthorityRegistryProxy.wasm`: `7,165` B (`ad3dbbccbde3047af0e862e7e1fe9e9803e0b2695572c13d34e1a3d1079515bc`)
- `GrexieAuthorityRegistry.wasm`: `43,750` B (`8f87dcfb5bb3458775bf46404f094bfe8a15ba3e6f71f3e4d4961e588edaffe7`)
- `FortitudeLiquidityPool.wasm`: `35,400` B (`eb988468b3f761c4b1d80679e823c2cf080fc22c641125b26f435aa354981f5e`)
- `GrexieVestingPool.wasm`: `26,381` B (`0b9b7b1b6361832ff0497d22af0299a35163c0c177f8b6fbf8151f67b95999ba`)
- `TreasuryVesting.wasm`: `9,532` B (`5c9dc91d7d203b3e6e0ce76c962610d0ee1850c7821dff6a96dedf562d4358bb`)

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
