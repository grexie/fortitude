# Fortitude `v0.7.6` Validator, Observer & RPC Operator Runbook

## 1. Overview & Minimum Requirements
Fortitude `v0.7.6` runs multi-operator post-quantum BFT consensus (**Protocol V12**, upgraded in place on Chain `4314` from V10 -> V11 at height `14,815` -> V12 at height `18,502`; genesis hash `79c5bed52116e8416992857aa4c56ef8a3523dabb480bcf6d9274554b0cf51cd`) over an authenticated `ML-KEM-768` + `ML-DSA-65` TCP mesh with `FIP-113` chunked Merkle snapshots (`FORTSS01`), peer-served `FORTAR01` history, `FIP-115` shielded contract custody, `FIP-104` certified `/supply`, `FIP-100` fixed resource fees, V12 reserved `0x00000000` creator-only `init` + `FORTCLN1` contract cloning, non-voting `--role observer` standby mode, pure-Rust HTTPS `--bootstrap-peers`, and sentry-hardened public P2P DNS seeds. **No AWS account or S3 bucket is required.**

Official multi-arch Docker image (`linux/amd64` + `linux/arm64`):
```bash
docker pull ghcr.io/grexie/fortitude:v0.8.0
```

- **Public Chain `4314` P2P DNS Seeds (ML-KEM-768 + ML-DSA-65 encrypted TCP):**
  - `seed1.testnet-maranaia.fortitude.grexie.com:9665`
  - `seed.testnet-maranaia.fortitude.grexie.com:9665`
- **CPU:** 2+ vCPU (`arm64` Graviton / Apple Silicon or `x86_64` AVX2/AVX-512; 4+ vCPU recommended for multi-tenant RPC)
- **RAM:** 1 GiB minimum (2-4 GiB recommended for RPC/archive nodes)
- **Disk:** 20+ GiB SSD for SQLite ledger + `<db>.signer.json` anti-equivocation WAL
- **Network Ports:**
  - `9665/tcp`: `ML-KEM-768` + `ML-DSA-65` P2P mesh (publicly reachable on sentry/seed/RPC nodes; keep validator `:9665` private behind sentry nodes!)
  - `8545/tcp`: Public JSON-RPC / WebSocket (**RPC nodes only**; strictly disabled on `--role validator` and `--role observer`)
  - `9090/tcp`: Peer HTTP sync (`/sync/*`; read-only `/sync/archive/*` on `--role rpc`/`--role observer` with `--serve-history true`, firewall to trusted peers on validators)
  - `9100/tcp`: Internal Prometheus `/metrics`, `/healthz`, and `/readyz` (**bind to `127.0.0.1:9100` or private VPC only**; binds immediately before bootstrap loops)

### Quickstart: Independent RPC Node via Docker Compose (`Standard` or `Archive`)
```bash
cd deploy/docker
cp rpc.env.example rpc.env
# rpc.env is pre-configured with Chain 4314's pinned 4-validator roster and public P2P DNS seeds!
docker compose -f docker-compose.rpc.yml --profile standard up -d   # Pruned fast-sync RPC
# OR:
docker compose -f docker-compose.rpc.yml --profile archive up -d    # Full Block-1 archive RPC + FORTAR01
```
*(Do NOT set `FORT_ARCHIVE_S3_BUCKET` unless you own that bucket and want the node to upload blocks.)*

### Pre-Sync & Standby Validator Mode (`--role observer` / `--observer`)
Prospective external validators who are not yet in `FORT_TRUSTED_VALIDATORS` can run a non-voting observer / sentry node to pre-sync Block-1 history, verify `ML-KEM-768` peering, and prove uptime before roster admission (public RPC `:8545` stays closed and no BFT votes are signed):
```bash
fort node --role observer --consensus bft --chain-id 4314 \
  --db /var/lib/fortitude/observer.sqlite \
  --p2p-bind 0.0.0.0:9665 \
  --p2p-seeds seed1.testnet-maranaia.fortitude.grexie.com:9665,seed.testnet-maranaia.fortitude.grexie.com:9665 \
  --metrics-bind 127.0.0.1:9100 \
  --trusted-validators "fort1gx2thk34x9a55pddp5j4jqs38knz4wd2n48me3lapwax39t9wz8s4gnkd3,fort12h3t87w2c8rp8e65rcfjdp7c4r422d684wulc9d7ss6r4lwlhy2s7slhwa,fort1h3wsw3jddwd2wu9n8mld4ynr4em46nuux5cj7avarxz3l0tgy7tqx4amkk,fort13s4qh7843n59ajpxtl86uujcplmw7u2qzfrky7rtqr6dmf7fvzws06kmzd"
```
Observer/sentry nodes connected to private validators automatically cache and relay verbatim validator-quorum-signed `FORTSS01` snapshots without exposing validator keys or private IPs. For public seeds, preserve real client source IPs (direct public IP / EIP or NLB instance target), configure `FORT_P2P_MAX_PER_IP=4`, `FORT_P2P_MAX_FOLLOWER_PEERS=64`, and `FORT_P2P_PEER_BYTES_PER_SEC=4194304`, and point load-balancer health checks at `http://<host>:9100/healthz` (never raw TCP probes to `:9665`).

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

## 6. Onboarding External Validators (`4 → 7–10+` Multi-Operator Ceremony)
In `v0.7.x` (`Protocol V12`), `FORT_TRUSTED_VALIDATORS` is a pinned genesis committee (dynamic storage-weighted committee admission lands in `v0.8.0` / Protocol V13 `FIP-102` + `FIP-109`). Validators should set `FORT_SIGNAL_UPGRADE=13` (and optionally `FORT_PROPOSER_SHIELDED_SEED_HEX=<64-hex-seed>` to receive shielded proposer priority tips rather than burning them):

- **Joining live Chain `4314` today as a verifying RPC / archive follower (`--role rpc`):** Pin `FORT_TRUSTED_VALIDATORS` to the active 4-validator multi-AZ roster:
  ```text
  fort1gx2thk34x9a55pddp5j4jqs38knz4wd2n48me3lapwax39t9wz8s4gnkd3,fort12h3t87w2c8rp8e65rcfjdp7c4r422d684wulc9d7ss6r4lwlhy2s7slhwa,fort1h3wsw3jddwd2wu9n8mld4ynr4em46nuux5cj7avarxz3l0tgy7tqx4amkk,fort13s4qh7843n59ajpxtl86uujcplmw7u2qzfrky7rtqr6dmf7fvzws06kmzd
  ```
- **Expanding from 4 validators to a `7–10+` external-operator soak cluster:**
  1. Each external operator generates a local `ML-DSA-65` key (`fort keygen --alg ml-dsa-65 --out /etc/fortitude/validator.key.json`) and submits **only** their public `fort1...` address and reachable `host:9665` P2P endpoint to the roster manifest JSON (`{"chain_id": 4314, "validators": [{"name": "...", "address": "fort1...", "p2p": "ip:9665"}, ...]}`).
  2. The coordinator validates the manifest (checking unique Bech32m addresses, unique endpoints, and `strict_bft_quorum = floor(2N/3) + 1`) and renders per-operator env templates:
     ```bash
     python3 tools/validator_onboard.py render roster-7.json --out-dir ./operator-bundles
     ```
  3. Each operator populates `FORT_VALIDATOR_SEED_HEX` locally (`python3 tools/validator_onboard.py seed-hex /etc/fortitude/validator.key.json`), sets `chmod 0600`, and runs the preflight check (including TCP `:9665` reachability) before starting `systemd` or `docker compose`:
     ```bash
     python3 tools/validator_onboard.py preflight /etc/fortitude/validator.env --check-tcp
     ```

## 7. Monitoring (`/metrics`, Alerts & Multi-Day Live Soak)
Scrape `http://127.0.0.1:9100/metrics` with Prometheus using the ready-to-use configs in `deploy/monitoring/prometheus.yml` and `deploy/monitoring/prometheus-alerts.yml`. Recommended alerts:
- `increase(fort_finalized_height[1m]) == 0` — chain stall or lost quorum
- `fort_certificates_complete == 0` — missing contiguous finality certificates
- `fort_p2p_validator_peers_connected < (fort_bft_quorum_threshold - 1)` — degraded validator mesh
- `increase(fort_bft_equivocations_detected_total[5m]) > 0` — Byzantine double-sign detected
- `increase(fort_bft_view_changes_total[5m]) > 3` — leader instability or WAN packet loss

For multi-day live soak observation across public RPCs and internal/tunneled Prometheus endpoints:
```bash
# Quick health check against live Chain 4314 RPC:
python3 tools/soak_monitor.py --rpc https://rpc.testnet-maranaia.fortitude.grexie.com --once

# 72-hour soak logging JSONL telemetry every 30s:
python3 tools/soak_monitor.py \
  --rpc https://rpc.testnet-maranaia.fortitude.grexie.com \
  --metrics http://127.0.0.1:9100/metrics \
  --interval 30 --duration 259200 --out soak-4314.jsonl
```
