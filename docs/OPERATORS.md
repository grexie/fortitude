# Fortitude `v0.9.5` Validator, Observer & RPC Operator Runbook

## 1. Overview & Minimum Requirements
Fortitude `v0.9.5` runs multi-operator post-quantum BFT consensus (**Protocol V18** natively from Block 0 on Maranaia Testnet `Chain 4314` genesis `0xc75bd28546165c461e1d2d49f44cfd314a4e84cbd72f27852d20c3012bd5f5c7`, `allocations_root = 4f415fce0b83400ea5f98136779969e00de39e0bc4a63133177c9ebaf0995dc8`, `deploy/genesis/maranaia-v0.9.5.json` SHA-256 `7cdb41e21d4485f9b079a2ff9f309f71a708cc85409fced966609eb116d8d854`, with Block-0 `GrexieAuthorityRegistryProxy`, `FortitudeBugBountyProxy`, `FortitudeLiquidityPool`, and self-governed `FIP-1967` `DaoUpgradeProxy` at `fort1y58r73t770q4scmjg5mr68p0gdes5qm9xvm8nwxk8cdfu7a6w4eq7a4f3h`) over an authenticated **`ML-KEM-1024` + `ML-DSA-65`** TCP mesh (`fort-crypto/src/pq.rs`) with `FIP-113` chunked Merkle snapshots (`FORTSS02`/`FORTSS01`), peer-served `FORTAR02`/`FORTAR01` history, `FIP-115` shielded contract custody (`1,813` B `ML-KEM-1024` `forts3:` envelopes), `FIP-117` Option 1 deferred execution, `FIP-104` `v4` certified `/supply`, `FIP-100` fixed resource fees, `FORTDEP1` creator-only `init` + `FORTCLN1` contract cloning, `FORTCODE` code-hash pinning + `128 KiB` deploy / `512 KiB` delegate-call limits, non-voting `--role observer` standby mode, pure-Rust HTTPS `--bootstrap-peers`, and sentry-hardened public P2P DNS seeds. **No AWS account or S3 bucket is required.**

> **Maranaia `v0.9.5` (`Protocol V18`) Genesis Notes:**
> - **Genesis Document (`--genesis-file`):** Always pass `--genesis-file /etc/fortitude/genesis/maranaia-v0.9.5.json` (or `FORT_GENESIS_FILE=/etc/fortitude/genesis/maranaia-v0.9.5.json`) for Chain `4314` (`genesis_hash = 0xc75bd28546165c461e1d2d49f44cfd314a4e84cbd72f27852d20c3012bd5f5c7`, `allocations_root = 4f415fce0b83400ea5f98136779969e00de39e0bc4a63133177c9ebaf0995dc8`, `file_sha256 = 7cdb41e21d4485f9b079a2ff9f309f71a708cc85409fced966609eb116d8d854`, `initial_protocol_version = 18`).
> - **Block-0 System Contracts (`FIP-116`, `FIP-119`, `FIP-120`):** Block `0` installs `GrexieAuthorityRegistryProxy` (`fort19x42eyx3wuur2sk8p5a32h8dzxva76k5nstjylprpz8jlnam8fwsqm2jm8`), `FortitudeBugBountyProxy` (`fort14u9kp22prsuqd2q6vrau5dpfpvd4du896ypn5rccmsuq9dezds5seykwre`, receiving `30%` Pool `3` host split), immutable `FortitudeLiquidityPool` (`fort1dna0l5eg33frxtcvzlmwfxhju9qlwz55rj25a78pd4fseq9mwlmqtxfjgh`), and self-governed `DaoUpgradeProxy` (`fort1y58r73t770q4scmjg5mr68p0gdes5qm9xvm8nwxk8cdfu7a6w4eq7a4f3h`) delegating to `FortitudeGrantsDAO` (`fort1rfxt8h372nyfnrt8r80hx9r2t24qhvtjxmst2f5zzm8l0muzx8wq860xnh`, Tier 4 governance upgradeable with `1h` testnet / `30d` Mainnet timelock and irreversible freeze).
> - **Verifier IDs (`V16` vs. `V17`/`V18`):** Historical `V16` Maranaia blocks (`q = 52` leaves) replay bit-for-bit against `koala_leaf_verifier_id_v16 = 4e1c8d81a1e2bca57c292b146f56ec4e57e3454b49bf7832f3e13890057aa728` (and V16 `Batch1024 = 69855021...`, `Compact2 = c8d55e97...`); active `V18` blocks (`q = 54` leaves + LogUp PoW `FTDESC01` descriptors) enforce `koala_leaf_verifier_id = 2486bdae7c2066abe348abf729639fc2461f85000c3346f56e716f5d9befdf10` (`Batch1024 = f3ecdffd...`, `Compact2 = 3c3deed7...`).

Official multi-arch Docker image (`linux/amd64` + `linux/arm64`):
```bash
docker pull ghcr.io/grexie/fortitude:v0.9.5
```

- **Public Chain `4314` P2P DNS Seeds (`ML-KEM-1024` + `ML-DSA-65` encrypted TCP):**
  - `seed1.testnet-maranaia.fortitude.grexie.com:9665`
  - `seed.testnet-maranaia.fortitude.grexie.com:9665`
- **CPU:** 2+ vCPU (`arm64` Graviton / Apple Silicon or `x86_64` AVX2/AVX-512; 4+ vCPU recommended for multi-tenant RPC)
- **RAM:** 1 GiB minimum (2-4 GiB recommended for RPC/archive nodes)
- **Disk:** 20+ GiB SSD for SQLite ledger + `<db>.signer.json` anti-equivocation WAL
- **Network Ports:**
  - `9665/tcp`: `ML-KEM-1024` + `ML-DSA-65` P2P mesh (publicly reachable on sentry/seed/RPC nodes; keep validator `:9665` private behind sentry nodes!)
  - `8545/tcp`: Public JSON-RPC / WebSocket (**RPC nodes only**; strictly disabled on `--role validator` and `--role observer`)
  - `9090/tcp`: Peer HTTP sync (`/sync/*`; bind to `127.0.0.1:9090` or private VPC and require `FORT_SYNC_AUTH_TOKEN` on validators; read-only `/sync/archive/*` on `--role rpc`/`--role observer` with `--serve-history true`)
  - `9100/tcp`: Internal Prometheus `/metrics`, `/healthz`, and `/readyz` (**bind to `127.0.0.1:9100` or private VPC only**; binds immediately before bootstrap loops)

### Quickstart: Independent RPC Node via Docker Compose (`Standard` or `Archive`)
```bash
cd deploy/docker
cp rpc.env.example rpc.env
# rpc.env is pre-configured with Chain 4314's pinned 4-validator roster,
# FORT_GENESIS_FILE=/etc/fortitude/genesis/maranaia-v0.9.5.json, and public P2P DNS seeds!
# Set a strong FORT_SYNC_AUTH_TOKEN in rpc.env before starting.
docker compose -f docker-compose.rpc.yml --profile standard up -d   # Pruned fast-sync RPC
# OR:
docker compose -f docker-compose.rpc.yml --profile archive up -d    # Full Block-1 archive RPC + FORTAR02/FORTAR01
```
*(Do NOT set `FORT_ARCHIVE_S3_BUCKET` unless you own that bucket and want the node to upload blocks.)*

### Pre-Sync & Standby Validator Mode (`--role observer` / `--observer`)
Prospective external validators who are not yet in `FORT_TRUSTED_VALIDATORS` can run a non-voting observer / sentry node to pre-sync Block-1 history, verify `ML-KEM-1024` peering, and prove uptime before roster admission (public RPC `:8545` stays closed and no BFT votes are signed):
```bash
fort node --role observer --consensus bft --chain-id 4314 \
  --genesis-file /etc/fortitude/genesis/maranaia-v0.9.5.json \
  --db /var/lib/fortitude/observer.sqlite \
  --p2p-bind 0.0.0.0:9665 \
  --p2p-seeds seed1.testnet-maranaia.fortitude.grexie.com:9665,seed.testnet-maranaia.fortitude.grexie.com:9665 \
  --sync-bind 127.0.0.1:9090 \
  --metrics-bind 127.0.0.1:9100 \
  --trusted-validators "fort1gx2thk34x9a55pddp5j4jqs38knz4wd2n48me3lapwax39t9wz8s4gnkd3,fort12h3t87w2c8rp8e65rcfjdp7c4r422d684wulc9d7ss6r4lwlhy2s7slhwa,fort1h3wsw3jddwd2wu9n8mld4ynr4em46nuux5cj7avarxz3l0tgy7tqx4amkk,fort13s4qh7843n59ajpxtl86uujcplmw7u2qzfrky7rtqr6dmf7fvzws06kmzd"
```
Observer/sentry nodes connected to private validators automatically cache and relay verbatim validator-quorum-signed `FORTSS02`/`FORTSS01` snapshots without exposing validator keys or private IPs. For public seeds, preserve real client source IPs (direct public IP / EIP or NLB instance target), configure `FORT_P2P_MAX_PER_IP=4`, `FORT_P2P_MAX_FOLLOWER_PEERS=64`, and `FORT_P2P_PEER_BYTES_PER_SEC=4194304`, and point load-balancer health checks at `http://<host>:9100/healthz` (never raw TCP probes to `:9665`).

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

For fresh BFT testnets with a funded shielded treasury, configure validators with the **public** `FIP-118` `ML-KEM-1024` shielded receiving address `FORT_GENESIS_TREASURY_ADDRESS=forts3:...` (`forts2:` and `forts1:` are rejected on V16/V17/V18+; never place the private `FORT_FAUCET_SEED_HEX` on validator hosts).

## 4. Running via `systemd`
```bash
sudo useradd --system --home /var/lib/fortitude --shell /usr/sbin/nologin fort
sudo install -d -o fort -g fort -m 0750 /var/lib/fortitude /etc/fortitude /etc/fortitude/genesis
sudo install -m 0755 ./fort /usr/local/bin/fort
sudo cp deploy/genesis/maranaia-v0.9.5.json /etc/fortitude/genesis/maranaia-v0.9.5.json
sudo cp deploy/systemd/fort-validator.env.example /etc/fortitude/validator.env
sudo chmod 0600 /etc/fortitude/validator.env && sudo chown fort:fort /etc/fortitude/validator.env
# Edit /etc/fortitude/validator.env with your FORT_VALIDATOR_SEED_HEX, FORT_SYNC_AUTH_TOKEN, FORT_TRUSTED_VALIDATORS, FORT_P2P_PEERS
sudo cp deploy/systemd/fort-validator.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now fort-validator
```

## 5. Graceful Shutdown & Signer Anti-Equivocation WAL
- **NEVER run two validator instances with the same `FORT_VALIDATOR_SEED_HEX` simultaneously.** Double-signing produces cryptographic `EquivocationEvidence` that deterministically excludes your validator on-chain at `height + 1`.
- Every validator maintains both SQLite (`validator_bft_votes`, `validator_bft_locks`) and `<db>.signer.json` + a cross-host fencing lease (`<db>.signer.lease.json`).
- Always stop validators with `SIGTERM` (`systemctl stop fort-validator` or `docker stop -t 30`), allowing `fort` to cleanly stop consensus signing first and release `<db>.signer.lease.json` last.

## 6. Onboarding External Validators (`4 → 7–10+` Multi-Operator Ceremony & V18 Protocol Alignment)
On Maranaia `Chain 4314`, validators run `--genesis-file /etc/fortitude/genesis/maranaia-v0.9.5.json` (`initial_protocol_version = 18`, `Protocol V18` natively from Block 0; optionally setting `FORT_PROPOSER_SHIELDED_SEED_HEX=<64-hex-seed>` to receive shielded proposer priority tips rather than burning them):

- **Joining live Chain `4314` today as a verifying RPC / archive follower (`--role rpc`):** Pin `FORT_GENESIS_FILE=/etc/fortitude/genesis/maranaia-v0.9.5.json` (`0xc75bd28546165c461e1d2d49f44cfd314a4e84cbd72f27852d20c3012bd5f5c7`) and `FORT_TRUSTED_VALIDATORS` to the active 4-validator multi-AZ roster:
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
