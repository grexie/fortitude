# Fortitude `v0.6.0` Validator & Full-Node Operator Runbook

## 1. Overview & Minimum Requirements
Fortitude `v0.6.0` runs multi-operator post-quantum BFT consensus (`Protocol V10`) over an authenticated `ML-KEM-768` + `ML-DSA-65` TCP mesh with `FIP-113` chunked Merkle snapshots (`FORTSS01`) and peer-served `FORTAR01` history. **No AWS account or S3 bucket is required.**

- **CPU:** 2+ vCPU (`arm64` Graviton / Apple Silicon or `x86_64` AVX2/AVX-512)
- **RAM:** 1 GiB minimum (2 GiB recommended for RPC/history nodes)
- **Disk:** 20+ GiB SSD for SQLite ledger + `<db>.signer.json` anti-equivocation WAL
- **Network Ports:**
  - `9665/tcp` — `ML-KEM-768` + `ML-DSA-65` P2P mesh (publicly reachable or VPC-peered)
  - `8545/tcp` — Public JSON-RPC / WebSocket (**RPC nodes only**; strictly disabled on `--role validator`)
  - `9090/tcp` — Internal peer HTTP sync (`/sync/*`, firewall to trusted peers or localhost)
  - `9100/tcp` — Internal Prometheus `/metrics` (**bind to `127.0.0.1:9100` only**)

## 2. Quorum Sizing (`strict_bft_quorum = floor(2N/3) + 1`)
| Validators (`N`) | Quorum Required | Faults Tolerated (`f`) | Notes |
|---:|---:|---:|---|
| 1 | 1 | 0 | Local solo dev (`certificates_complete: true` from Block 1) |
| 4 | 3 | 1 | Smallest fault-tolerant BFT testnet |
| 7 | 5 | 2 | Multi-region staging |
| 10 | 7 | 3 | Multi-operator WAN soak |
| 21 | 15 | 6 | Mainnet launch target |

## 3. Generating a Validator Key
```bash
fort keygen --alg ml-dsa-65 --out /etc/fortitude/validator.key.json
```
Record the printed `fort1...` Bech32m address and share **only** the public `fort1...` address with the roster coordinator. Convert the 32-byte `seed` array in `validator.key.json` to 64 lowercase hex characters and store it in a `0600` secret file as `FORT_VALIDATOR_SEED_HEX` (never pass secrets via CLI argv).

For fresh BFT testnets with a funded shielded treasury, configure validators with the **public** shielded receiving address `FORT_GENESIS_TREASURY_ADDRESS=forts2:...` (never place the private `FORT_FAUCET_SEED_HEX` on validator hosts).

## 4. Running via `systemd`
```bash
sudo useradd --system --home /var/lib/fortitude --shell /usr/sbin/nologin fort
sudo install -d -o fort -g fort -m 0750 /var/lib/fortitude /etc/fortitude
sudo install -m 0755 ./fort /usr/local/bin/fort
sudo cp deploy/systemd/fort-validator.env.example /etc/fortitude/validator.env
sudo chmod 0600 /etc/fortitude/validator.env && sudo chown fort:fort /etc/fortitude/validator.env
# Edit /etc/fortitude/validator.env with your FORT_VALIDATOR_SEED_HEX, FORT_TRUSTED_VALIDATORS, FORT_P2P_PEERS
sudo cp deploy/systemd/fort-validator.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now fort-validator
```

## 5. Graceful Shutdown & Signer Anti-Equivocation WAL
- **NEVER run two validator instances with the same `FORT_VALIDATOR_SEED_HEX` simultaneously.** Double-signing produces cryptographic `EquivocationEvidence` that deterministically excludes your validator on-chain at `height + 1`.
- Every validator maintains both SQLite (`validator_bft_votes`, `validator_bft_locks`) and `<db>.signer.json` + a cross-host fencing lease (`<db>.signer.lease.json`).
- Always stop validators with `SIGTERM` (`systemctl stop fort-validator` or `docker stop -t 30`), allowing `fort` to cleanly stop consensus signing first and release `<db>.signer.lease.json` last.

## 6. Monitoring (`/metrics` & Alerts)
Scrape `http://127.0.0.1:9100/metrics` with Prometheus. Recommended alerts:
- `increase(fort_finalized_height[1m]) == 0` — chain stall or lost quorum
- `fort_certificates_complete == 0` — missing contiguous finality certificates
- `fort_p2p_validator_peers_connected < (fort_bft_quorum_threshold - 1)` — degraded validator mesh
- `increase(fort_bft_equivocations_detected_total[5m]) > 0` — Byzantine double-sign detected
- `increase(fort_bft_view_changes_total[5m]) > 3` — leader instability or WAN packet loss
