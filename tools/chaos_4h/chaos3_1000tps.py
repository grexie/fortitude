#!/usr/bin/env python3
"""
Fortitude v0.9.0 — Chaos III Global 1,000+ TPS Proof-Network Campaign Orchestrator.

Topology (11 AWS Regions, 5 Continents, Strict $25.00 Budget Cap):
  - 10x c7g.xlarge global Protocol V17 BFT Validators (10 regions, 10% weight each, 7-of-10 quorum,
    `--role validator`, each with its own unique shielded proposer reward wallet).
  - 2x c7g.large eu-west-1 Bootstrap/Archive RPC Followers (--role rpc --p2p-max-validator-peers 4).
  - 4x c7a.16xlarge (64 AMD EPYC Genoa AVX-512 cores each = 256 cores) Spot Prover Workers
    (each with its own unique `prover_payout` address), terminated immediately after Phase 3.
  - 1x t4g.medium true zero-genesis --role rpc FORTSS02 cold-joiner in Phase 4.

Records continuous 10-second time-series telemetry with:
  - Multi-stage cumulative transactions:
      * Proved / Folded (leaf STARKs proved & recursively folded into KoalaBatchSeals)
      * Submitted (dispatched over HTTP to validators)
      * Mempool / Queued (admitted to validator mempool & SealedBatch queue + instantaneous inflight backlog)
      * Finalised (quorum-certified on-chain across all 10 global validators)
  - Role-component cumulative rewards distributed:
      * Validator (shielded proposer priority tips)
      * Prover Worker (FIP-114 batch-seal escrow credits)
      * Archive / Storage (storage & validator emissions/liabilities)
      * Aggregate Total
"""

from __future__ import annotations

import argparse
import base64
import concurrent.futures
import datetime
import hashlib
import json
import os
import secrets
import sys
import threading
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bench_metrics as bm
import provision_and_watchdog as paw

CHAIN_ID = 431403
BULK_ACCOUNTS = 250_000
AMOUNT_ATOMIC = 10_000_000_000_000_000_000  # 10 FORT
S3_BUCKET = os.environ.get("CHAOS_S3_BUCKET", "fortitude-chaos-logs")
S3_PREFIX = os.environ.get("CHAOS_S3_PREFIX", "chaos-3-1000tps")
FORT_ATOMIC = 10**18
BUDGET_SOFT_CAP_USD = 25.0
BUDGET_HARD_CAP_USD = 50.0

PROVER_INSTANCE_TYPE = "c7a.16xlarge"

# Approximate hourly rates (USD/hr) for live spend metering (incl. EBS/IPv4/transfer overhead)
RATES_USD_HR = {
    "c7g.xlarge": 0.145,
    "c7g.large": 0.0725,
    "t4g.medium": 0.0336,
    "c7a.12xlarge_spot": 1.10,
    "c7a.12xlarge_od": 2.46,
    "c7a.16xlarge_spot": 1.45,
    "c7a.16xlarge_od": 3.28,
}


def http_json(
    url: str,
    data: Optional[bytes] = None,
    method: str = "GET",
    timeout: float = 15.0,
    content_type: str = "application/json",
    headers: Optional[Dict[str, str]] = None,
) -> Any:
    req = urllib.request.Request(url, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", content_type)
    if headers:
        for k, v in headers.items():
            req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        err_body = ""
        try:
            err_body = e.read().decode("utf-8", errors="replace")[:500]
        except Exception:
            pass
        raise RuntimeError(f"HTTP {e.code} {method} {url}: {err_body}") from e


def poll_any_rpc(rpcs: List[str], path: str, timeout: float = 10.0, retries: int = 3) -> Any:
    last_err: Optional[Exception] = None
    for _ in range(retries):
        for base in rpcs:
            try:
                return http_json(f"{base}{path}", timeout=timeout)
            except Exception as e:
                last_err = e
        time.sleep(0.5)
    raise RuntimeError(f"All RPCs failed for {path}: {last_err}")


def get_controller_cidr(allow_world_cidr: bool = False) -> str:
    return bm.resolve_ingress_cidr(allow_world_cidr=allow_world_cidr)


def fetch_p2p_bytes_tx(ip: str, timeout: float = 2.0) -> int:
    try:
        with urllib.request.urlopen(f"http://{ip}:9100/metrics", timeout=timeout) as resp:
            text = resp.read().decode("utf-8", errors="replace")
        for line in text.splitlines():
            if line.startswith("fort_p2p_bytes_tx_total "):
                return int(float(line.split()[1]))
    except Exception:
        pass
    return 0


def http_status(
    url: str,
    data: Optional[bytes] = None,
    method: str = "POST",
    timeout: float = 15.0,
    content_type: str = "application/json",
) -> tuple[int, str]:
    req = urllib.request.Request(url, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", content_type)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")[:300]
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", errors="replace")[:300]
    except (urllib.error.URLError, BrokenPipeError, ConnectionResetError, OSError) as e:
        # Grokbot BENCH-002: Never disguise transport resets/timeouts as HTTP 413 rejections.
        return 0, f"transport error: {e}"[:300]


def get_ami(region: str, arch: str = "arm64") -> str:
    param = (
        "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64"
        if arch == "arm64"
        else "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
    )
    return paw.aws(
        ["ssm", "get-parameter", "--name", param, "--query", "Parameter.Value", "--output", "text"],
        region=region,
    )


def ensure_chaos3_sg(region: str, run_id: str, controller_cidr: str, mesh_cidr: Optional[str] = None) -> str:
    sg_name = f"fort-{run_id}"
    vpc_id = paw.aws(
        ["ec2", "describe-vpcs", "--filters", "Name=is-default,Values=true", "--query", "Vpcs[0].VpcId", "--output", "text"],
        region=region,
    )
    existing = paw.aws(
        ["ec2", "describe-security-groups", "--filters", f"Name=group-name,Values={sg_name}", "--query", "SecurityGroups[0].GroupId", "--output", "text"],
        region=region,
    )
    if existing and existing != "None":
        return existing
    sg_id = paw.aws(
        [
            "ec2", "create-security-group",
            "--group-name", sg_name,
            "--description", f"Fortitude Chaos III {run_id}",
            "--vpc-id", vpc_id,
            "--query", "GroupId", "--output", "text",
        ],
        region=region,
    )
    paw.aws(
        [
            "ec2", "create-tags", "--resources", sg_id, "--tags",
            f"Key=RunId,Value={run_id}",
            f"Key=ChaosRunId,Value={run_id}",
            "Key=Project,Value=fortitude-chaos-3",
        ],
        region=region,
    )
    effective_mesh_cidr = mesh_cidr or controller_cidr
    for port in (8545, 9090, 9665):
        paw.aws(
            [
                "ec2", "authorize-security-group-ingress",
                "--group-id", sg_id, "--protocol", "tcp",
                "--port", str(port), "--cidr", effective_mesh_cidr,
            ],
            region=region,
        )
    # Lock prover controller (9750) and Prometheus metrics (9100) strictly to our controller /32 IP!
    for port in (9100, 9750):
        paw.aws(
            [
                "ec2", "authorize-security-group-ingress",
                "--group-id", sg_id, "--protocol", "tcp",
                "--port", str(port), "--cidr", controller_cidr,
            ],
            region=region,
        )
    return sg_id


def build_node_userdata(
    image: str,
    role: str,
    chain_id: int,
    bulk_seed_hex: str,
    bulk_accounts: int,
    trusted_validators: List[str],
    p2p_peers: List[str],
    validator_seed_hex: Optional[str] = None,
    proposer_shielded_seed_hex: Optional[str] = None,
    slot_ms: int = 1000,
    max_lifetime_min: int = 75,
    compact_blocks: bool = False,
    *,
    bulk_seed_secret_id: Optional[str] = None,
    validator_seed_secret_id: Optional[str] = None,
    proposer_seed_secret_id: Optional[str] = None,
    secrets_region: str = paw.BOT_REGION,
) -> str:
    peers_csv = ",".join(p2p_peers)
    roster_csv = ",".join(trusted_validators)
    env_lines = [
        f"FORT_CHAIN_ID={chain_id}",
        "FORT_CONSENSUS=bft",
        "FORT_PROTOCOL_V17=true",
        "FORT_PROTOCOL_V14_SEALS_TIER=16",
        "FORT_SQLITE_WAL=1",
        f"FORT_VALIDATOR_COMPACT_BLOCKS={'1' if compact_blocks else '0'}",
        f"FORT_TRUSTED_VALIDATORS={roster_csv}",
        f"FORT_P2P_PEERS={peers_csv}",
        "FORT_MAX_BLOCK_WIRE_BYTES=104857600",
        "RUST_LOG=info",
    ]
    if bulk_accounts > 0:
        env_lines += [
            f"FORT_GENESIS_BULK_ACCOUNTS={bulk_accounts}",
            f"FORT_GENESIS_BULK_AMOUNT={AMOUNT_ATOMIC}",
        ]

    # Never embed raw seed hex strings in UserData: always resolve via Secrets Manager + IAM Instance Profile.
    secret_fetch_lines = ["umask 077", ": > /etc/fortitude/secrets.env"]
    eff_bulk_sec = bulk_seed_secret_id or (f"fortitude/chaos/{chain_id}/bulk-seed" if bulk_accounts > 0 else None)
    eff_val_sec = validator_seed_secret_id or (f"fortitude/chaos/{chain_id}/validator-seed" if role == "validator" and validator_seed_hex else None)
    eff_prop_sec = proposer_seed_secret_id or (f"fortitude/chaos/{chain_id}/proposer-seed" if role == "validator" and proposer_shielded_seed_hex else None)
    if eff_bulk_sec:
        secret_fetch_lines.append(
            f'echo "FORT_GENESIS_BULK_SEED_HEX=$(aws secretsmanager get-secret-value --region {secrets_region} --secret-id {eff_bulk_sec} --query SecretString --output text)" >> /etc/fortitude/secrets.env'
        )
    if eff_val_sec:
        secret_fetch_lines.append(
            f'echo "FORT_VALIDATOR_SEED_HEX=$(aws secretsmanager get-secret-value --region {secrets_region} --secret-id {eff_val_sec} --query SecretString --output text)" >> /etc/fortitude/secrets.env'
        )
    if eff_prop_sec:
        secret_fetch_lines.append(
            f'echo "FORT_PROPOSER_SHIELDED_SEED_HEX=$(aws secretsmanager get-secret-value --region {secrets_region} --secret-id {eff_prop_sec} --query SecretString --output text)" >> /etc/fortitude/secrets.env'
        )
    secret_fetch_lines.append("chmod 600 /etc/fortitude/secrets.env")
    secret_fetch_block = "\n".join(secret_fetch_lines)

    env_content = "\n".join(env_lines)
    extra_args = []
    if role == "validator":
        extra_args += [
            "--role", "validator",
            "--require-durable-signer",
            "--slot-ms", str(slot_ms),
            "--bft-base-timeout-ms", "6000",
            "--bft-max-timeout-ms", "20000",
            "--serve-history", "true",
            "--sync-bind", "0.0.0.0:9090",
            "--min-quorum", "7",
            "--rpc-requests-per-second", "120",
            "--max-inflight", "128",
            "--max-per-client", "64",
        ]
    else:
        # Non-validator / zero-genesis `--role rpc` follower syncing via FORTSS02 P2P snapshot
        extra_args += [
            "--role", "rpc",
            "--p2p-max-validator-peers", "4",
            "--require-quorum-readiness",
            "--serve-history", "true" if role == "full" else "false",
            "--min-quorum", "7",
            "--rpc-requests-per-second", "120",
        ]

    args_str = " ".join(extra_args)
    return f"""#!/bin/bash
set -euo pipefail
systemd-run --on-active={max_lifetime_min}m /sbin/poweroff || (sleep {max_lifetime_min*60} && /sbin/poweroff) &
dnf install -y docker awscli >/dev/null 2>&1 || yum install -y docker awscli >/dev/null 2>&1
systemctl enable --now docker
mkdir -p /data /etc/fortitude
chown 65532:65532 /data && chmod 750 /data
cat >/etc/fortitude/node.env <<'ENVEOF'
{env_content}
ENVEOF
chmod 600 /etc/fortitude/node.env
{secret_fetch_block}
cat /etc/fortitude/secrets.env >> /etc/fortitude/node.env
rm -f /etc/fortitude/secrets.env
IMDS_TOKEN=$(curl -fsS -X PUT "http://169.254.169.254/latest/api/token" -H "X-aws-ec2-metadata-token-ttl-seconds: 60" || true)
PUB_IP=$(curl -fsS -H "X-aws-ec2-metadata-token: ${{IMDS_TOKEN}}" http://169.254.169.254/latest/meta-data/public-ipv4 || curl -fsS https://checkip.amazonaws.com || true)
PUB_IP=$(echo "$PUB_IP" | tr -d '[:space:]')
ADV_ARG=""
if [ -n "$PUB_IP" ]; then
  ADV_ARG="--p2p-advertise ${{PUB_IP}}:9665"
fi
docker pull "{image}" >/dev/null 2>&1
cat >/etc/systemd/system/fort-node.service <<SVCEOF
[Unit]
Description=Fortitude Chaos III Node ({role})
After=docker.service
Requires=docker.service

[Service]
Restart=always
RestartSec=2
ExecStartPre=-/usr/bin/docker rm -f fort-node
ExecStart=/usr/bin/docker run --rm --name fort-node --network host \\
  -v /data:/data --env-file /etc/fortitude/node.env \\
  "{image}" node \\
  --db /data/fort-chaos3.sqlite \\
  --bind 0.0.0.0:8545 \\
  --p2p-bind 0.0.0.0:9665 \\
  ${{ADV_ARG}} \\
  --metrics-bind 0.0.0.0:9100 \\
  --p2p-peer-bytes-per-sec 268435456 \\
  {args_str}
ExecStop=/usr/bin/docker stop -t 10 fort-node

[Install]
WantedBy=multi-user.target
SVCEOF
systemctl daemon-reload
systemctl enable --now fort-node.service
"""


def build_prover_userdata(
    image: str,
    worker_idx: int,
    chain_id: int,
    bulk_seed_hex: str,
    start_index: int,
    batches: int,
    batch_size: int,
    payout_hex: str,
    ctrl_token: str,
    max_lifetime_min: int = 55,
    *,
    bulk_seed_secret_id: Optional[str] = None,
    ctrl_token_secret_id: Optional[str] = None,
    secrets_region: str = paw.BOT_REGION,
) -> str:
    server_py = r'''
import concurrent.futures, glob, hmac, http.client, http.server, json, os, shutil, subprocess, threading, time, urllib.error, urllib.parse, urllib.request

_TLS = threading.local()

def _post_keepalive(rpc_base, raw_bytes):
    conns = getattr(_TLS, "conns", None)
    if conns is None:
        conns = {}
        _TLS.conns = conns
    parsed = urllib.parse.urlparse(rpc_base)
    host = parsed.hostname
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path = (parsed.path.rstrip("/") if parsed.path else "") + "/prover/submit-batch"
    headers = {
        "Content-Type": "application/octet-stream",
        "Content-Length": str(len(raw_bytes)),
        "Connection": "keep-alive",
    }
    for _attempt in range(3):
        conn = conns.get(rpc_base)
        try:
            if conn is None:
                conn = http.client.HTTPConnection(host, port, timeout=45)
                conns[rpc_base] = conn
            conn.request("POST", path, body=raw_bytes, headers=headers)
            resp = conn.getresponse()
            resp.read()
            if resp.status in (200, 202):
                return True
            if resp.status >= 500:
                try:
                    conn.close()
                except Exception:
                    pass
                conns.pop(rpc_base, None)
                time.sleep(0.15)
                continue
            return False
        except Exception:
            try:
                if conn is not None:
                    conn.close()
            except Exception:
                pass
            conns.pop(rpc_base, None)
            time.sleep(0.15)
    return False

STATE = {
    "status": "booting",
    "seal_result": None,
    "last_stream": None,
    "last_live": None,
    "error": None,
    "submitted_txs": 0,
    "accepted_txs": 0,
    "live_proved_txs": 0,
}
LOCK = threading.Lock()
IMAGE = os.environ["FORT_IMAGE"]
CHAIN_ID = os.environ["FORT_CHAIN_ID"]
BULK_SEED = os.environ["FORT_BULK_SEED"]
START_IDX = int(os.environ["FORT_START_IDX"])
BATCHES = int(os.environ["FORT_BATCHES"])
BATCH_SIZE = int(os.environ["FORT_BATCH_SIZE"])
PAYOUT_HEX = os.environ["FORT_PAYOUT_HEX"]
WORKER_IDX = int(os.environ["FORT_WORKER_IDX"])
BULK_ACCOUNTS = int(os.environ["FORT_BULK_ACCOUNTS"])
CTRL_TOKEN = os.environ["FORT_CTRL_TOKEN"]

def parse_json_tail(text):
    idx = text.rfind("\n{")
    if idx != -1:
        return json.loads(text[idx + 1:])
    idx = text.find("{")
    if idx != -1:
        return json.loads(text[idx:])
    raise ValueError(f"No JSON object found in stdout: {text[-400:]!r}")

def run_seal():
    try:
        STATE["status"] = "sealing"
        os.makedirs("/data/batches", exist_ok=True)
        os.chmod("/data/batches", 0o750)
        cmd = [
            "docker", "run", "--rm", "--network", "host",
            "-e", "FORT_BULK_SEED_HEX",
            "-v", "/data:/data", IMAGE,
            "chaos-batch", "--action", "seal-to-dir",
            "--chain-id", CHAIN_ID,
            "--total-accounts", str(BULK_ACCOUNTS),
            "--start-index", str(START_IDX),
            "--batches", str(BATCHES),
            "--batch-size", str(BATCH_SIZE),
            "--payout-hex", PAYOUT_HEX,
            "--dir", "/data/batches",
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=1800, env={**os.environ, "FORT_BULK_SEED_HEX": BULK_SEED})
        if res.returncode != 0:
            STATE["status"] = "error"
            STATE["error"] = (res.stderr or res.stdout)[-2000:]
            return
        STATE["seal_result"] = parse_json_tail(res.stdout)
        STATE["status"] = "ready"
    except Exception as e:
        STATE["status"] = "error"
        STATE["error"] = str(e)

class Handler(http.server.BaseHTTPRequestHandler):
    def _send(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def _check_auth(self):
        got = self.headers.get("X-Chaos3-Token", "")
        if not hmac.compare_digest(got, CTRL_TOKEN):
            self._send(403, {"error": "forbidden"})
            return False
        return True

    def log_message(self, *args):
        pass

    def do_GET(self):
        if not self._check_auth():
            return
        if self.path == "/status":
            files = sorted(glob.glob("/data/batches/batch_*.bin"))
            with LOCK:
                snap = dict(STATE)
            snap.update({
                "worker_idx": WORKER_IDX,
                "payout_hex": PAYOUT_HEX,
                "batch_size": BATCH_SIZE,
                "batches_on_disk": len(files),
                "proved_txs": len(files) * BATCH_SIZE + snap["live_proved_txs"],
            })
            self._send(200, snap)
        elif self.path == "/sample-batch":
            files = sorted(glob.glob("/data/batches/batch_*.bin"))
            if not files:
                self._send(404, {"error": "no batches"})
                return
            with open(files[0], "rb") as f:
                raw = f.read()
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):
        if not self._check_auth():
            return
        n = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(n) or b"{}")
        if self.path == "/stream":
            start_b = int(body.get("start_batch", 0))
            cnt = int(body.get("count", 4))
            target_tps = float(body.get("target_tps", 250.0))
            rpcs_list = list(body["rpcs"])
            broadcast_all = bool(body.get("broadcast_all", False))
            if broadcast_all:
                batch_files = []
                for i in range(start_b, start_b + cnt):
                    src = f"/data/batches/batch_{i:04d}.bin"
                    if os.path.exists(src):
                        batch_files.append(src)
                with LOCK:
                    STATE["submitted_txs"] += len(batch_files) * BATCH_SIZE
                t_start = time.time()
                accepted_batches = 0
                with concurrent.futures.ThreadPoolExecutor(max_workers=max(12, len(rpcs_list) * 2)) as ex:
                    all_futs = []
                    for idx, bf in enumerate(batch_files):
                        if target_tps > 0 and idx > 0:
                            want_t = t_start + (idx * BATCH_SIZE) / target_tps
                            slp = want_t - time.time()
                            if slp > 0:
                                time.sleep(slp)
                        raw = open(bf, "rb").read()
                        # Proactive global Keep-Alive fanout: upload concurrently to validators over
                        # persistent HTTP/1.1 sockets so every region holds pre-verified batches in RAM!
                        all_futs.append([ex.submit(_post_keepalive, r, raw) for r in rpcs_list])
                    for fgroup in all_futs:
                        if any(f.result() for f in fgroup):
                            accepted_batches += 1
                out = {
                    "offered_batches": len(batch_files),
                    "offered_txs": len(batch_files) * BATCH_SIZE,
                    "accepted_batches": accepted_batches,
                    "accepted_txs": accepted_batches * BATCH_SIZE,
                    "rejected_batches": max(0, len(batch_files) - accepted_batches),
                    "rejected_txs": max(0, len(batch_files) - accepted_batches) * BATCH_SIZE,
                    "broadcast_all": True,
                    "elapsed_secs": round(time.time() - t_start, 3),
                }
                with LOCK:
                    STATE["last_stream"] = out
                    STATE["accepted_txs"] += int(out["accepted_txs"])
                self._send(200, out)
                return
            rpcs = ",".join(rpcs_list)
            track = bool(body.get("track_finality", False))
            sub_dir = f"/data/sub_{start_b}_{cnt}"
            shutil.rmtree(sub_dir, ignore_errors=True)
            os.makedirs(sub_dir, exist_ok=True)
            os.chmod(sub_dir, 0o777)
            actual_files = 0
            for i in range(start_b, start_b + cnt):
                src = f"/data/batches/batch_{i:04d}.bin"
                dst = f"{sub_dir}/batch_{i:04d}.bin"
                if os.path.exists(src):
                    try:
                        os.link(src, dst)
                    except OSError:
                        shutil.copy2(src, dst)
                    actual_files += 1
            with LOCK:
                STATE["submitted_txs"] += actual_files * BATCH_SIZE
            cmd = [
                "docker", "run", "--rm", "--network", "host", "-v", "/data:/data", IMAGE,
                "chaos-batch", "--action", "stream-dir",
                "--chain-id", CHAIN_ID,
                "--rpcs", rpcs,
                "--dir", sub_dir,
                "--target-tps", str(target_tps),
                "--finality-timeout-secs", "90",
            ]
            if track:
                cmd.append("--track-finality")
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=240)
            if res.returncode != 0:
                self._send(500, {"error": (res.stderr or res.stdout)[-1500:]})
                return
            out = parse_json_tail(res.stdout)
            acc_b = int(out.get("accepted_batches", int(out.get("accepted_txs", 0)) // max(BATCH_SIZE, 1)))
            out.setdefault("offered_batches", actual_files)
            out.setdefault("offered_txs", actual_files * BATCH_SIZE)
            out.setdefault("accepted_batches", acc_b)
            out.setdefault("rejected_batches", max(0, actual_files - acc_b))
            out.setdefault("rejected_txs", max(0, actual_files - acc_b) * BATCH_SIZE)
            out["broadcast_all"] = False
            with LOCK:
                STATE["last_stream"] = out
                STATE["accepted_txs"] += int(out.get("accepted_txs", 0))
            self._send(200, out)
        elif self.path == "/live-fold":
            s_idx = int(body["start_index"])
            cnt = int(body.get("batches", 2))
            bsz = int(body.get("batch_size", 256))
            rpcs = ",".join(body["rpcs"])
            cmd = [
                "docker", "run", "--rm", "--network", "host",
                "-e", "FORT_BULK_SEED_HEX",
                "-v", "/data:/data", IMAGE,
                "chaos-batch", "--action", "live-fold",
                "--chain-id", CHAIN_ID,
                "--total-accounts", str(BULK_ACCOUNTS),
                "--start-index", str(s_idx),
                "--batches", str(cnt),
                "--batch-size", str(bsz),
                "--payout-hex", PAYOUT_HEX,
                "--rpcs", rpcs,
            ]
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=300, env={**os.environ, "FORT_BULK_SEED_HEX": BULK_SEED})
            if res.returncode != 0:
                self._send(500, {"error": (res.stderr or res.stdout)[-1500:]})
                return
            out = parse_json_tail(res.stdout)
            with LOCK:
                STATE["last_live"] = out
                STATE["live_proved_txs"] += cnt * bsz
                STATE["submitted_txs"] += cnt * bsz
                STATE["accepted_txs"] += int(out.get("accepted_batches", out.get("submitted_ok", 0))) * bsz
            self._send(200, out)
        else:
            self._send(404, {"error": "not found"})

threading.Thread(target=run_seal, daemon=True).start()
http.server.ThreadingHTTPServer(("0.0.0.0", 9750), Handler).serve_forever()
'''
    srv_b64 = base64.b64encode(server_py.encode()).decode()
    eff_bulk_sec = bulk_seed_secret_id or f"fortitude/chaos/{chain_id}/bulk-seed"
    eff_ctrl_sec = ctrl_token_secret_id or f"fortitude/chaos/{chain_id}/ctrl-token"
    return f"""#!/bin/bash
set -euo pipefail
systemd-run --on-active={max_lifetime_min}m /sbin/poweroff || (sleep {max_lifetime_min*60} && /sbin/poweroff) &
dnf install -y docker python3 awscli >/dev/null 2>&1 || yum install -y docker python3 awscli >/dev/null 2>&1
systemctl enable --now docker
mkdir -p /data /etc/fortitude
chown 65532:65532 /data && chmod 750 /data
docker pull "{image}" >/dev/null 2>&1
echo '{srv_b64}' | base64 -d > /usr/local/bin/prover_ctrl.py
umask 077
{{
  echo "FORT_BULK_SEED=$(aws secretsmanager get-secret-value --region {secrets_region} --secret-id {eff_bulk_sec} --query SecretString --output text)"
  echo "FORT_CTRL_TOKEN=$(aws secretsmanager get-secret-value --region {secrets_region} --secret-id {eff_ctrl_sec} --query SecretString --output text)"
}} > /etc/fortitude/prover-secret.env
chmod 600 /etc/fortitude/prover-secret.env
cat >/etc/systemd/system/prover-ctrl.service <<SVCEOF
[Unit]
Description=Fortitude Chaos III Prover Controller
After=docker.service
Requires=docker.service

[Service]
Restart=always
EnvironmentFile=/etc/fortitude/prover-secret.env
Environment=FORT_IMAGE={image}
Environment=FORT_CHAIN_ID={chain_id}
Environment=FORT_BULK_ACCOUNTS={BULK_ACCOUNTS}
Environment=FORT_START_IDX={start_index}
Environment=FORT_BATCHES={batches}
Environment=FORT_BATCH_SIZE={batch_size}
Environment=FORT_PAYOUT_HEX={payout_hex}
Environment=FORT_WORKER_IDX={worker_idx}
ExecStart=/usr/bin/python3 /usr/local/bin/prover_ctrl.py

[Install]
WantedBy=multi-user.target
SVCEOF
systemctl daemon-reload
systemctl enable --now prover-ctrl.service
"""


def launch_instance(
    region: str,
    ami: str,
    itype: str,
    sg_id: str,
    userdata: str,
    run_id: str,
    name: str,
    role: str,
    ebs_gb: int = 25,
    spot: bool = False,
    iam_profile: Optional[str] = None,
) -> tuple[str, str]:
    import gzip
    ud_b64 = base64.b64encode(gzip.compress(userdata.encode("utf-8"))).decode("ascii")
    args = [
        "ec2", "run-instances",
        "--image-id", ami,
        "--instance-type", itype,
        "--security-group-ids", sg_id,
        "--instance-initiated-shutdown-behavior", "terminate",
        "--block-device-mappings", json.dumps([{"DeviceName": "/dev/xvda", "Ebs": {"VolumeSize": ebs_gb, "VolumeType": "gp3", "DeleteOnTermination": True}}]),
        "--tag-specifications", json.dumps([{"ResourceType": "instance", "Tags": [
            {"Key": "Name", "Value": name},
            {"Key": "RunId", "Value": run_id},
            {"Key": "ChaosRunId", "Value": run_id},
            {"Key": "Role", "Value": role},
            {"Key": "Project", "Value": "fortitude-chaos-3"},
        ]}]),
        "--user-data", ud_b64,
        "--query", "Instances[0].InstanceId",
        "--output", "text",
    ]
    if iam_profile:
        args += ["--iam-instance-profile", f"Name={iam_profile}"]
    if spot:
        try:
            iid = paw.aws(
                args + ["--instance-market-options", json.dumps({"MarketType": "spot", "SpotOptions": {"SpotInstanceType": "one-time", "InstanceInterruptionBehavior": "terminate"}})],
                region=region,
            )
            return iid, "spot"
        except Exception as e:
            print(f"[warn] Spot {itype} in {region} failed ({e}), falling back to On-Demand", flush=True)
    return paw.aws(args, region=region), "on-demand"


def teardown_chaos3(run_id: str) -> dict:
    terminated: Dict[str, List[str]] = {}
    sgs_deleted: List[str] = []
    errors: List[str] = []
    # Remove EventBridge watchdog rule/schedule if installed
    try:
        paw.aws(["events", "remove-targets", "--rule", f"fort-chaos2-reap-{run_id}", "--ids", "reaper"], region=paw.BOT_REGION)
        paw.aws(["events", "delete-rule", "--name", f"fort-chaos2-reap-{run_id}"], region=paw.BOT_REGION)
    except Exception:
        pass
    try:
        paw.aws(["scheduler", "delete-schedule", "--name", f"fort-chaos2-reap-{run_id}"], region=paw.BOT_REGION)
    except Exception:
        pass
    paw.delete_run_secrets(run_id, region=paw.BOT_REGION)
    for region in paw.ALL_REGIONS:
        try:
            ids = paw.aws([
                "ec2", "describe-instances",
                "--filters", f"Name=tag:RunId,Values={run_id}", "Name=instance-state-name,Values=pending,running,stopping,stopped",
                "--query", "Reservations[*].Instances[*].InstanceId", "--output", "text",
            ], region=region).split()
            if ids:
                paw.aws(["ec2", "terminate-instances", "--instance-ids"] + ids, region=region)
                terminated[region] = ids
        except Exception as e:
            errors.append(f"term {region}: {e}")
    for region, ids in terminated.items():
        try:
            paw.aws(["ec2", "wait", "instance-terminated", "--instance-ids"] + ids, region=region, timeout=240)
        except Exception as e:
            errors.append(f"wait {region}: {e}")
    for region in paw.ALL_REGIONS:
        try:
            sgs = paw.aws([
                "ec2", "describe-security-groups",
                "--filters", f"Name=tag:RunId,Values={run_id}",
                "--query", "SecurityGroups[*].GroupId", "--output", "text",
            ], region=region).split()
            for sg in sgs:
                for _ in range(6):
                    try:
                        paw.aws(["ec2", "delete-security-group", "--group-id", sg], region=region)
                        sgs_deleted.append(f"{region}:{sg}")
                        break
                    except Exception:
                        time.sleep(3)
        except Exception as e:
            errors.append(f"sg {region}: {e}")
    return {"run_id": run_id, "terminated": terminated, "sgs_deleted": sgs_deleted, "errors": errors}


def verify_clean_chaos3(run_id: str) -> dict:
    leftovers: Dict[str, Any] = {"instances": {}, "security_groups": {}}
    for region in paw.ALL_REGIONS:
        ids = paw.aws([
            "ec2", "describe-instances",
            "--filters", f"Name=tag:RunId,Values={run_id}", "Name=instance-state-name,Values=pending,running,stopping,stopped",
            "--query", "Reservations[*].Instances[*].InstanceId", "--output", "text",
        ], region=region).split()
        if ids:
            leftovers["instances"][region] = ids
        sgs = paw.aws([
            "ec2", "describe-security-groups",
            "--filters", f"Name=tag:RunId,Values={run_id}",
            "--query", "SecurityGroups[*].GroupId", "--output", "text",
        ], region=region).split()
        if sgs:
            leftovers["security_groups"][region] = sgs
    clean = not leftovers["instances"] and not leftovers["security_groups"]
    return {"run_id": run_id, "clean": clean, "leftovers": leftovers}


def run_adversarial_v14_probes(rpc_url: str, sample_batch_bytes: Optional[bytes]) -> List[Dict[str, Any]]:
    probes: List[Dict[str, Any]] = []

    # 1. Malformed binary SealedBatch payload (only clean HTTP 4xx counts as rejected!)
    code, body = http_status(f"{rpc_url}/prover/submit-batch", b"\xff\xfe\xfd\x00not-a-valid-batch", content_type="application/octet-stream")
    probes.append({"probe": "malformed_sealed_batch_binary", "http_status": code, "rejected": bm.is_clean_adversarial_rejection(code), "detail": body[:160]})

    # 2. Empty JSON SealedBatch / zero prover_payout
    bad_json = json.dumps({"txs": [], "seal": {"chain_id": CHAIN_ID, "prover_payout": [0]*32}}).encode()
    code, body = http_status(f"{rpc_url}/prover/submit-batch", bad_json, content_type="application/json")
    probes.append({"probe": "empty_zero_payout_sealed_batch", "http_status": code, "rejected": bm.is_clean_adversarial_rejection(code), "detail": body[:160]})

    # 3. Tampered SealedBatch bytes: mutate `context_hash` (giving a fresh unseen `batch_id` so it
    #    cannot hit the fast-path seen-batch dedup cache) AND flip a byte inside the tail FRI STARK seal!
    if sample_batch_bytes and len(sample_batch_bytes) > 256:
        tampered = bytearray(sample_batch_bytes)
        magic_pos = sample_batch_bytes.rfind(b"FTSEAL01")
        if magic_pos > 120:
            tampered[magic_pos - 80] ^= 0xFF  # dead-center inside `seal.context_hash` ([u8; 32])
        tampered[-64] ^= 0xFF
        code, body = http_status(f"{rpc_url}/prover/submit-batch", bytes(tampered), content_type="application/octet-stream")
        probes.append({"probe": "tampered_sealed_batch_flip", "http_status": code, "rejected": bm.is_clean_adversarial_rejection(code), "detail": body[:160]})

        # 4. Replay of an already-finalised SealedBatch (MUST either HTTP 4xx OR return queued=false!)
        code, body = http_status(f"{rpc_url}/prover/submit-batch", sample_batch_bytes, content_type="application/octet-stream")
        replay_dropped = bm.is_clean_adversarial_rejection(code)
        if not replay_dropped and code == 202:
            try:
                replay_dropped = json.loads(body).get("queued") is False
            except Exception:
                replay_dropped = False
        probes.append({"probe": "replayed_finalised_sealed_batch", "http_status": code, "rejected": replay_dropped, "detail": body[:160]})

    # 5. Stripped-witness single shielded tx submitted directly to /tx (MUST be rejected with 4xx!)
    bad_tx = json.dumps({
        "tx": {
            "chain_id": CHAIN_ID,
            "nonce": 0,
            "gas_limit": 100000,
            "gas_price": 1,
            "fee": 65000000000,
            "kind": {
                "Shielded": {
                    "anchor_root": [0]*32,
                    "nullifiers": [[1]*32],
                    "output_commitments": [[2]*32],
                    "encrypted_notes": [],
                    "fee": 65000000000,
                    "caller_tag": [0]*32,
                    "target_contract": None,
                    "deploy_salt": None,
                    "payload": [],
                    "fee_sponsor": None,
                }
            },
        },
        "witness": {"Shielded": {"version": 3, "stark_proof": []}},
    }).encode()
    code, body = http_status(f"{rpc_url}/tx", bad_tx, content_type="application/json")
    probes.append({"probe": "stripped_witness_unsealed_tx", "http_status": code, "rejected": bm.is_clean_adversarial_rejection(code), "detail": body[:160]})

    # 6. Oversized payload (> 8 MiB) to /prover/submit-batch (MUST return clean 413/4xx!)
    code, body = http_status(f"{rpc_url}/prover/submit-batch", b"A" * (9 * 1024 * 1024), content_type="application/octet-stream")
    probes.append({"probe": "oversized_9mib_sealed_batch", "http_status": code, "rejected": bm.is_clean_adversarial_rejection(code), "detail": body[:160]})

    return probes


def collect_rewards_snapshot(
    rpc_url: str,
    start_height: int,
    end_height: int,
    val_map: Dict[str, str],
    prover_map: Dict[str, str],
) -> dict:
    prover = http_json(f"{rpc_url}/prover/status", timeout=15)
    storage = http_json(f"{rpc_url}/storage/status", timeout=15)
    supply = http_json(f"{rpc_url}/supply", timeout=15)

    per_val_tips: Dict[str, int] = {name: 0 for name in val_map.values()}
    per_val_blocks: Dict[str, int] = {name: 0 for name in val_map.values()}
    total_txs = 0
    total_sealed_blocks = 0
    max_txs_in_block = 0
    total_priority_tips = 0
    total_base_burned = 0
    block_times: List[tuple] = []

    for h in range(max(1, start_height), end_height + 2):
        try:
            blk = http_json(f"{rpc_url}/block/{h}?header_only=true", timeout=10)
        except Exception:
            continue
        hdr = blk.get("header") or {}
        ntx = int(blk.get("tx_count", len(blk.get("txs") or [])))
        tips = int(hdr.get("priority_tips", 0) or 0)
        burned = int(hdr.get("base_fee_burned", 0) or 0)
        if h <= end_height:
            total_txs += ntx
            if ntx > max_txs_in_block:
                max_txs_in_block = ntx
            if hdr.get("batch_seal_root") or int(blk.get("seal_count", 0) or 0) > 0:
                total_sealed_blocks += 1
            total_priority_tips += tips
            total_base_burned += burned
            prop = hdr.get("proposer", "")
            vname = val_map.get(prop, prop[:16] if prop else "unknown")
            per_val_tips[vname] = per_val_tips.get(vname, 0) + tips
            per_val_blocks[vname] = per_val_blocks.get(vname, 0) + 1
        block_times.append((h, int(hdr.get("timestamp_ms", 0) or 0), ntx, tips, burned))

    sup_snap = supply.get("snapshot") or supply
    snap_tips = int(sup_snap.get("total_priority_tips_paid", "0") or "0")
    snap_burned = int(sup_snap.get("total_base_fee_burned", "0") or "0")
    if snap_tips > total_priority_tips:
        total_priority_tips = snap_tips
    if snap_burned > total_base_burned:
        total_base_burned = snap_burned

    prover_credits_raw = prover.get("escrow_credits_by_payout") or {}
    per_prover_atomic: Dict[str, int] = {}
    for p_hex, p_name in prover_map.items():
        per_prover_atomic[p_name] = int(prover_credits_raw.get(p_hex, "0") or "0")
    total_prover_paid = int(prover.get("total_escrow_paid", "0") or "0")
    total_storage_emitted = int(sup_snap.get("validator_rewards_emitted", "0") or "0")
    total_storage_pending = int(sup_snap.get("validator_pending_liabilities", "0") or "0")

    return {
        "start_height": start_height,
        "end_height": end_height,
        "total_finalised_txs_in_blocks": total_txs,
        "total_sealed_blocks": total_sealed_blocks,
        "max_txs_in_single_block": max_txs_in_block,
        "validator_rewards": {
            "total_priority_tips_atomic": total_priority_tips,
            "total_priority_tips_fort": total_priority_tips / FORT_ATOMIC,
            "per_validator_tips_atomic": per_val_tips,
            "per_validator_blocks": per_val_blocks,
        },
        "prover_rewards": {
            "total_seals_verified": int(prover.get("total_seals_verified", 0)),
            "total_proof_weight_verified": int(prover.get("total_proof_weight_verified", 0)),
            "total_escrow_paid_atomic": total_prover_paid,
            "total_escrow_paid_fort": total_prover_paid / FORT_ATOMIC,
            "per_prover_atomic": per_prover_atomic,
        },
        "archive_storage_rewards": {
            "validator_rewards_emitted_atomic": total_storage_emitted,
            "validator_pending_liabilities_atomic": total_storage_pending,
            "storage_epoch": storage.get("current_epoch", 0),
        },
        "fees_burned": {
            "total_base_fee_burned_atomic": total_base_burned,
            "total_base_fee_burned_fort": total_base_burned / FORT_ATOMIC,
        },
        "aggregate_distributed_rewards_atomic": total_priority_tips + total_prover_paid + total_storage_emitted + total_storage_pending,
        "aggregate_distributed_rewards_fort": (total_priority_tips + total_prover_paid + total_storage_emitted + total_storage_pending) / FORT_ATOMIC,
        "supply_snapshot": supply,
        "block_series": block_times,
    }


def main():
    ap = argparse.ArgumentParser(description="Fortitude Chaos III 1,000+ TPS Global Orchestrator")
    ap.add_argument("--action", required=True, choices=["run", "teardown", "verify-clean"])
    ap.add_argument("--run-id", default=None)
    ap.add_argument("--image", default="ghcr.io/grexie/fortitude:v0.9.0")
    ap.add_argument("--fort-bin", default="/Users/tim/src/grexie/fort/target/release/fort")
    ap.add_argument("--iam-profile", default=os.environ.get("CHAOS_IAM_PROFILE"))
    ap.add_argument("--reaper-role-arn", default=os.environ.get("CHAOS_REAPER_ROLE_ARN"))
    ap.add_argument("--batches-per-worker", type=int, default=16)
    ap.add_argument("--batch-size", type=int, default=1024)
    ap.add_argument(
        "--broadcast-all",
        action="store_true",
        default=False,
        help="Non-default: fan out every SealedBatch directly to all validators over HTTP instead of single-entry P2P gossip.",
    )
    ap.add_argument(
        "--compact-blocks",
        action="store_true",
        default=False,
        help="Non-default: enable FORT_VALIDATOR_COMPACT_BLOCKS=1 on nodes.",
    )
    ap.add_argument(
        "--allow-world-cidr",
        action="store_true",
        default=False,
        help="Explicit opt-in to widen ephemeral EC2 SG mesh ingress to 0.0.0.0/0 (BENCH-003).",
    )
    ap.add_argument("--out-json", default="/tmp/chaos3-results.json")
    args = ap.parse_args()

    run_id = args.run_id or f"chaos3-{datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"

    if args.action == "teardown":
        print(json.dumps(teardown_chaos3(run_id), indent=2))
        return
    if args.action == "verify-clean":
        print(json.dumps(verify_clean_chaos3(run_id), indent=2))
        return
    if not args.iam_profile:
        raise SystemExit("--iam-profile or CHAOS_IAM_PROFILE is required (AWS-006: Secrets Manager access)")

    print(f"=== Starting Chaos III 1,000+ TPS Global Campaign: {run_id} ===", flush=True)
    t_campaign_start = time.time()
    bulk_seed_hex = secrets.token_hex(32)
    bulk_seed_secret_arn = paw.store_secret(f"fortitude/chaos/{run_id}/bulk-seed", bulk_seed_hex, run_id, paw.BOT_REGION)

    # Install independent AWS EventBridge Reaper Watchdog (90 min hard ceiling!)
    try:
        wd = paw.deploy_aws_reaper_watchdog(run_id, fire_after_mins=90, role_arn=args.reaper_role_arn)
        print(f"[watchdog] Installed AWS EventBridge reaper: {wd}", flush=True)
    except Exception as e:
        print(f"[warn] EventBridge watchdog setup skipped ({e}); relying on on-instance systemd poweroff + finally teardown.", flush=True)

    # Derive 10 independent validator keys + 10 independent shielded proposer reward wallets (stored in Secrets Manager)
    val_seed_secret_arns: List[str] = []
    val_addrs: List[str] = []
    val_shielded_secret_arns: List[str] = []
    val_map: Dict[str, str] = {}
    for i, region in enumerate(paw.GLOBAL_REGIONS):
        seed_hex = secrets.token_hex(32)
        addr = bm.derive_validator_address_env(args.fort_bin, seed_hex)
        prop_seed_hex = secrets.token_hex(32)
        val_seed_secret_arns.append(paw.store_secret(f"fortitude/chaos/{run_id}/val-{i}-seed", seed_hex, run_id, paw.BOT_REGION))
        val_addrs.append(addr)
        val_shielded_secret_arns.append(paw.store_secret(f"fortitude/chaos/{run_id}/val-{i}-proposer-seed", prop_seed_hex, run_id, paw.BOT_REGION))
        val_map[addr] = f"val-{i}-{region}"

    prover_payouts = [hashlib.sha256(f"{run_id}:prover:{i}".encode()).hexdigest() for i in range(4)]
    prover_map = {prover_payouts[i]: f"prover-{i}" for i in range(4)}
    prover_ctrl_token = secrets.token_hex(32)
    prover_auth_hdrs = {"X-Chaos3-Token": prover_ctrl_token}
    controller_cidr = get_controller_cidr(allow_world_cidr=False)
    mesh_cidr = "0.0.0.0/0" if args.allow_world_cidr else controller_cidr
    print(f"[security] Prover controller port 9750 & metrics 9100 locked to {controller_cidr} (mesh={mesh_cidr}) + 256-bit auth token.", flush=True)

    prover_instances: List[tuple] = []
    prover_markets: List[str] = []
    try:
        # 1. Provision Security Groups & AMIs across all 11 regions in parallel
        print("[1/7] Creating SGs & resolving AMIs across 11 regions...", flush=True)
        sgs: Dict[str, str] = {}
        amis_arm: Dict[str, str] = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=11) as ex:
            sg_futs = {r: ex.submit(ensure_chaos3_sg, r, run_id, controller_cidr, mesh_cidr) for r in paw.ALL_REGIONS}
            ami_futs = {r: ex.submit(get_ami, r, "arm64") for r in paw.ALL_REGIONS}
            for r in paw.ALL_REGIONS:
                sgs[r] = sg_futs[r].result()
                amis_arm[r] = ami_futs[r].result()
        prover_regions = ["eu-west-1", "eu-central-1", "us-west-2", "eu-west-1"]
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
            x86_futs = {r: ex.submit(get_ami, r, "x86_64") for r in set(prover_regions)}
            prover_amis = [x86_futs[r].result() for r in prover_regions]

        # 2. Launch 4x c7a.16xlarge Spot Prover Workers across 4 separate regions (separate Spot vCPU quota,
        #    256 AVX-512 Genoa cores, ~$1.50 total for 13m, with dead-prover EC2 state resilience if AWS reclaims 1!).
        total_preseal_txs = 4 * args.batches_per_worker * args.batch_size
        print(f"[2/7] Launching 4x {PROVER_INSTANCE_TYPE} Spot Prover Workers across {prover_regions} ({args.batches_per_worker}x Batch{args.batch_size} each = {total_preseal_txs:,} real STARK txs)...", flush=True)
        for i in range(4):
            pr = prover_regions[i]
            ud = build_prover_userdata(
                image=args.image,
                worker_idx=i,
                chain_id=CHAIN_ID,
                bulk_seed_hex="",
                start_index=i * args.batches_per_worker * args.batch_size,
                batches=args.batches_per_worker,
                batch_size=args.batch_size,
                payout_hex=prover_payouts[i],
                ctrl_token=prover_ctrl_token,
                bulk_seed_secret_id=bulk_seed_secret_arn,
                secrets_region=paw.BOT_REGION,
            )
            iid, market = launch_instance(pr, prover_amis[i], PROVER_INSTANCE_TYPE, sgs[pr], ud, run_id, f"chaos3-prover-{i}", "prover", ebs_gb=35, spot=True, iam_profile=args.iam_profile)
            prover_instances.append((pr, iid, f"prover-{i}"))
            prover_markets.append(market)
        print(f"  Prover fleet markets: {prover_markets}", flush=True)

        # 3. Launch first 2 global validators FIRST as validator-plane P2P seeds (since followers do not
        #    gossip validator-plane PEX for eclipse resistance!), then launch remaining 8 validators + 2 RPCs
        #    pointing at those validator seed IPs for an instant 10-of-10 full validator mesh!
        print("[3/7] Launching 2 seed validators, then remaining 8 global validators + 2 eu-west-1 RPCs (5 continents)...", flush=True)
        val_nodes: List[Dict[str, Any]] = []
        # Step 3a: Launch val-0 (eu-west-2) first so val-1..9 & RPCs all have a live validator-plane seed!
        ud0 = build_node_userdata(
            args.image, "validator", CHAIN_ID, "", BULK_ACCOUNTS,
            val_addrs, [],
            slot_ms=1000,
            compact_blocks=args.compact_blocks,
            bulk_seed_secret_id=bulk_seed_secret_arn,
            validator_seed_secret_id=val_seed_secret_arns[0],
            proposer_seed_secret_id=val_shielded_secret_arns[0],
            secrets_region=paw.BOT_REGION,
        )
        iid0, _ = launch_instance(paw.GLOBAL_REGIONS[0], amis_arm[paw.GLOBAL_REGIONS[0]], "c7g.xlarge", sgs[paw.GLOBAL_REGIONS[0]], ud0, run_id, f"chaos3-val-0-{paw.GLOBAL_REGIONS[0]}", "validator", 35, False, iam_profile=args.iam_profile)
        time.sleep(8)
        ip0 = paw.aws(["ec2", "describe-instances", "--instance-ids", iid0, "--query", "Reservations[0].Instances[0].PublicIpAddress", "--output", "text"], region=paw.GLOBAL_REGIONS[0])
        val_nodes.append({"idx": 0, "region": paw.GLOBAL_REGIONS[0], "instance_id": iid0, "name": f"val-0-{paw.GLOBAL_REGIONS[0]}", "address": val_addrs[0], "ip": ip0, "rpc": f"http://{ip0}:8545"})

        # Step 3b: Launch val-1 (eu-central-1) peering with val-0 so we have 2 redundant validator seeds
        ud1 = build_node_userdata(
            args.image, "validator", CHAIN_ID, "", BULK_ACCOUNTS,
            val_addrs, [f"{ip0}:9665"],
            slot_ms=1000,
            compact_blocks=args.compact_blocks,
            bulk_seed_secret_id=bulk_seed_secret_arn,
            validator_seed_secret_id=val_seed_secret_arns[1],
            proposer_seed_secret_id=val_shielded_secret_arns[1],
            secrets_region=paw.BOT_REGION,
        )
        iid1, _ = launch_instance(paw.GLOBAL_REGIONS[1], amis_arm[paw.GLOBAL_REGIONS[1]], "c7g.xlarge", sgs[paw.GLOBAL_REGIONS[1]], ud1, run_id, f"chaos3-val-1-{paw.GLOBAL_REGIONS[1]}", "validator", 35, False, iam_profile=args.iam_profile)
        time.sleep(8)
        ip1 = paw.aws(["ec2", "describe-instances", "--instance-ids", iid1, "--query", "Reservations[0].Instances[0].PublicIpAddress", "--output", "text"], region=paw.GLOBAL_REGIONS[1])
        val_nodes.append({"idx": 1, "region": paw.GLOBAL_REGIONS[1], "instance_id": iid1, "name": f"val-1-{paw.GLOBAL_REGIONS[1]}", "address": val_addrs[1], "ip": ip1, "rpc": f"http://{ip1}:8545"})

        seed_peers = [f"{ip0}:9665", f"{ip1}:9665"]

        # Step 3c: Launch remaining 8 validators + 2 eu-west-1 archive/bootstrap RPCs in parallel!
        rpc_iids = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
            vfuts = []
            for i in range(2, len(paw.GLOBAL_REGIONS)):
                region = paw.GLOBAL_REGIONS[i]
                ud = build_node_userdata(
                    args.image, "validator", CHAIN_ID, "", BULK_ACCOUNTS,
                    val_addrs, seed_peers,
                    slot_ms=1000,
                    compact_blocks=args.compact_blocks,
                    bulk_seed_secret_id=bulk_seed_secret_arn,
                    validator_seed_secret_id=val_seed_secret_arns[i],
                    proposer_seed_secret_id=val_shielded_secret_arns[i],
                    secrets_region=paw.BOT_REGION,
                )
                vfuts.append((i, region, ex.submit(launch_instance, region, amis_arm[region], "c7g.xlarge", sgs[region], ud, run_id, f"chaos3-val-{i}-{region}", "validator", 35, False, args.iam_profile)))
            rfuts = []
            for i in range(2):
                ud = build_node_userdata(args.image, "rpc", CHAIN_ID, "", BULK_ACCOUNTS, val_addrs, seed_peers, compact_blocks=args.compact_blocks, bulk_seed_secret_id=bulk_seed_secret_arn, secrets_region=paw.BOT_REGION)
                rfuts.append(ex.submit(launch_instance, "eu-west-1", amis_arm["eu-west-1"], "c7g.large", sgs["eu-west-1"], ud, run_id, f"chaos3-rpc-{i}", "rpc", 30, False, args.iam_profile))
            for i, region, f in vfuts:
                iid, _ = f.result()
                val_nodes.append({"idx": i, "region": region, "instance_id": iid, "name": f"val-{i}-{region}", "address": val_addrs[i]})
            for f in rfuts:
                riid, _ = f.result()
                rpc_iids.append(riid)

        time.sleep(10)
        rpc_ips = [
            paw.aws(["ec2", "describe-instances", "--instance-ids", iid, "--query", "Reservations[0].Instances[0].PublicIpAddress", "--output", "text"], region="eu-west-1")
            for iid in rpc_iids
        ]
        for v in val_nodes:
            if "ip" not in v:
                v["ip"] = paw.aws(["ec2", "describe-instances", "--instance-ids", v["instance_id"], "--query", "Reservations[0].Instances[0].PublicIpAddress", "--output", "text"], region=v["region"])
                v["rpc"] = f"http://{v['ip']}:8545"
        seed_peers = seed_peers + [f"{ip}:9665" for ip in rpc_ips]
        prover_urls = []
        for pr, iid, pname in prover_instances:
            ip = paw.aws(["ec2", "describe-instances", "--instance-ids", iid, "--query", "Reservations[0].Instances[0].PublicIpAddress", "--output", "text"], region=pr)
            prover_urls.append(f"http://{ip}:9750")

        # Start continuous 10s-by-10s multi-stage TX + role-component reward + RPC follower lag sampler!
        val_rpcs = [v["rpc"] for v in val_nodes]
        rpc_follower_urls = [f"http://{ip}:8545" for ip in rpc_ips]
        rpc_follower_lag_samples: List[int] = []
        exp_t0 = time.time()
        timeseries: List[Dict[str, Any]] = []
        stop_sampler = [False]
        prover_hourly_total = sum(
            RATES_USD_HR[f"{PROVER_INSTANCE_TYPE}_spot"] if m == "spot" else RATES_USD_HR[f"{PROVER_INSTANCE_TYPE}_od"]
            for m in prover_markets
        )
        all_node_ips = [v["ip"] for v in val_nodes] + list(rpc_ips)
        lag_lock = threading.Lock()
        # Each entry: (fin_ts_epoch, lag_s, tx_count, tier_name)
        fin_lag_events: List[tuple] = []
        # FIFO queue of pending batch submit timestamps (epoch secs) for live queue_drain_lag_s
        pending_submit_ts: List[float] = []
        sampler_state = {
            "phase": "bootstrap_and_proving",
            "provers_alive": True,
            "provers_terminated_at": None,
            "prover_hourly_total": prover_hourly_total,
            "p2p_bytes_tx_peak": 0,
            "soft_cap_warned": False,
            "hard_cap_triggered": False,
            "last_proved": 0,
            "last_submitted": 0,
            "last_accepted": 0,
            "base_weight": None,
            "base_burned": None,
            "base_tips": None,
        }

        def pct(vals: List[float], q: float) -> Optional[float]:
            if not vals:
                return None
            s = sorted(vals)
            idx = min(len(s) - 1, max(0, int(round((len(s) - 1) * q))))
            return round(s[idx], 3)

        def estimate_spend_usd(now_ts: float) -> float:
            hrs_total = max(now_ts - t_campaign_start, 0.0) / 3600.0
            prover_end = sampler_state["provers_terminated_at"] or now_ts
            hrs_prover = max(prover_end - t_campaign_start, 0.0) / 3600.0
            compute = (
                10 * RATES_USD_HR["c7g.xlarge"] * hrs_total
                + 2 * RATES_USD_HR["c7g.large"] * hrs_total
                + 1 * RATES_USD_HR["t4g.medium"] * hrs_total
                + sampler_state["prover_hourly_total"] * hrs_prover
            )
            ipv4_ebs = 17 * (0.005 + 30 * 0.00011) * hrs_total
            # Meter ACTUAL P2P egress bytes across all 10 global validators + 2 RPCs from Prometheus :9100/metrics!
            transfer_gb = sampler_state["p2p_bytes_tx_peak"] / 1_000_000_000.0
            transfer = transfer_gb * 0.02
            return round(compute + ipv4_ebs + transfer, 3)

        def sampler_loop():
            prev_fin = 0
            prev_t = 0.0
            while not stop_sampler[0]:
                now_ts = time.time()
                t_rel = round(now_ts - exp_t0, 2)
                # Poll live P2P TX bytes from Prometheus across all nodes
                tot_p2p_tx = 0
                for nip in all_node_ips:
                    tot_p2p_tx += fetch_p2p_bytes_tx(nip, timeout=1.5)
                if tot_p2p_tx > sampler_state["p2p_bytes_tx_peak"]:
                    sampler_state["p2p_bytes_tx_peak"] = tot_p2p_tx
                spend_now = estimate_spend_usd(now_ts)
                if spend_now >= BUDGET_SOFT_CAP_USD and not sampler_state["soft_cap_warned"]:
                    sampler_state["soft_cap_warned"] = True
                    print(f"[BUDGET SOFT CAP] Estimated AWS spend reached ${spend_now:.2f} (P2P egress={sampler_state['p2p_bytes_tx_peak']/1e9:.2f} GB; soft cap ${BUDGET_SOFT_CAP_USD:.2f}, hard cap ${BUDGET_HARD_CAP_USD:.2f}) — monitoring closely!", flush=True)
                if spend_now >= BUDGET_HARD_CAP_USD:
                    sampler_state["hard_cap_triggered"] = True
                    print(f"[BUDGET HARD CAP] Estimated AWS spend reached ${spend_now:.2f} >= ${BUDGET_HARD_CAP_USD:.2f} — aborting cleanly!", flush=True)
                    break
                # Poll prover fleet for proved / submitted / accepted cumulative txs
                if sampler_state["provers_alive"]:
                    tot_proved = 0
                    tot_sub = 0
                    tot_acc = 0
                    got_any_p = False
                    for pu in prover_urls:
                        try:
                            ps = http_json(f"{pu}/status", timeout=2.5, headers=prover_auth_hdrs)
                            got_any_p = True
                            tot_proved += int(ps.get("proved_txs", 0))
                            tot_sub += int(ps.get("submitted_txs", 0))
                            tot_acc += int(ps.get("accepted_txs", 0))
                        except Exception:
                            pass
                    if got_any_p:
                        sampler_state["last_proved"] = max(sampler_state["last_proved"], tot_proved)
                        sampler_state["last_submitted"] = max(sampler_state["last_submitted"], tot_sub)
                        sampler_state["last_accepted"] = max(sampler_state["last_accepted"], tot_acc)

                # Poll first healthy validator for finalised state, mempool/queue depth & rewards
                st = pr = sup = None
                for vrpc in val_rpcs[:4]:
                    try:
                        st = http_json(f"{vrpc}/status", timeout=3.0)
                        pr = http_json(f"{vrpc}/prover/status", timeout=3.0)
                        sup = http_json(f"{vrpc}/supply", timeout=3.0)
                        break
                    except Exception:
                        continue

                if st and pr and sup:
                    sup_snap = sup.get("snapshot") or sup
                    if sampler_state["base_weight"] is None:
                        sampler_state["base_weight"] = int(pr.get("total_proof_weight_verified", 0))
                        sampler_state["base_burned"] = int(sup_snap.get("total_base_fee_burned", "0") or "0")
                        sampler_state["base_tips"] = int(sup_snap.get("total_priority_tips_paid", "0") or "0")
                    w_now = int(pr.get("total_proof_weight_verified", 0)) - sampler_state["base_weight"]
                    mempool_single = int(st.get("mempool_len", 0) or 0)
                    sealed_q_batches = int(pr.get("sealed_batch_queue_len", 0) or 0)
                    inflight_mempool = mempool_single + sealed_q_batches * args.batch_size
                    cum_mempool = max(sampler_state["last_accepted"], w_now + inflight_mempool)
                    cum_submitted = max(sampler_state["last_submitted"], cum_mempool)
                    cum_proved = max(sampler_state["last_proved"], cum_submitted)

                    prover_paid = int(pr.get("total_escrow_paid", "0") or "0")
                    tips_now = int(sup_snap.get("total_priority_tips_paid", "0") or "0") - (sampler_state["base_tips"] or 0)
                    burned_now = int(sup_snap.get("total_base_fee_burned", "0") or "0") - sampler_state["base_burned"]
                    val_tips = tips_now if tips_now > 0 else (burned_now * 15) // 50
                    val_emitted = int(sup_snap.get("validator_rewards_emitted", "0") or "0")
                    val_pending = int(sup_snap.get("validator_pending_liabilities", "0") or "0")
                    archive_storage = val_emitted + val_pending
                    agg_rewards = prover_paid + val_tips + archive_storage

                    dt = max(t_rel - prev_t, 1e-6)
                    interval_tps = round((w_now - prev_fin) / dt, 2) if t_rel > 0 else 0.0
                    prev_fin = w_now
                    prev_t = t_rel

                    # 10s-by-10s transaction finalization lag metrics
                    win_start_ts = now_ts - 10.0
                    with lag_lock:
                        win_lags = [ev[1] for ev in fin_lag_events if ev[0] > win_start_ts and ev[0] <= now_ts]
                        oldest_pending = pending_submit_ts[0] if pending_submit_ts else None
                    queue_drain_lag_s = round(max(0.0, now_ts - oldest_pending), 3) if oldest_pending is not None else 0.0
                    lag_avg_s = round(sum(win_lags) / len(win_lags), 3) if win_lags else None
                    lag_p50_s = pct(win_lags, 0.50)
                    lag_p95_s = pct(win_lags, 0.95)
                    lag_max_s = round(max(win_lags), 3) if win_lags else None

                    # BENCH-004: Monitor non-validator RPC follower tip lag relative to validators
                    val_height_now = int(st.get("height", 0))
                    follower_heights: List[int] = []
                    for frpc in rpc_follower_urls:
                        try:
                            fst = http_json(f"{frpc}/status", timeout=2.5)
                            follower_heights.append(int(fst.get("height", 0)))
                        except Exception:
                            pass
                    follower_max_lag = (
                        max(max(0, val_height_now - fh) for fh in follower_heights)
                        if follower_heights
                        else None
                    )
                    if follower_max_lag is not None:
                        rpc_follower_lag_samples.append(follower_max_lag)

                    timeseries.append({
                        "elapsed_s": t_rel,
                        "bucket_10s": int(t_rel // 10) * 10,
                        "phase": sampler_state["phase"],
                        "height": val_height_now,
                        "rpc_follower_heights": follower_heights,
                        "rpc_follower_max_lag_blocks": follower_max_lag,
                        "cumulative_proved_txs": cum_proved,
                        "cumulative_submitted_txs": cum_submitted,
                        "cumulative_mempool_txs": cum_mempool,
                        "inflight_mempool_txs": inflight_mempool,
                        "cumulative_finalised_txs": w_now,
                        "interval_finalised_tps": interval_tps,
                        "finalized_batches_in_window": len(win_lags),
                        "finalization_lag_avg_s": lag_avg_s,
                        "finalization_lag_p50_s": lag_p50_s,
                        "finalization_lag_p95_s": lag_p95_s,
                        "finalization_lag_max_s": lag_max_s,
                        "queue_drain_lag_s": queue_drain_lag_s,
                        "rewards_validator_atomic": val_tips,
                        "rewards_validator_fort": val_tips / FORT_ATOMIC,
                        "rewards_prover_atomic": prover_paid,
                        "rewards_prover_fort": prover_paid / FORT_ATOMIC,
                        "rewards_archive_storage_atomic": archive_storage,
                        "rewards_archive_storage_fort": archive_storage / FORT_ATOMIC,
                        "aggregate_cumulative_rewards_atomic": agg_rewards,
                        "aggregate_cumulative_rewards_fort": agg_rewards / FORT_ATOMIC,
                        "seals_verified": int(pr.get("total_seals_verified", 0)),
                        "p2p_egress_gb": round(sampler_state["p2p_bytes_tx_peak"] / 1_000_000_000.0, 4),
                        "estimated_spend_usd": spend_now,
                    })
                time.sleep(10.0)

        sampler_t = threading.Thread(target=sampler_loop, daemon=True)
        sampler_t.start()

        # 4. Wait for all 10 global validators online at V17 + Prover Workers finished folding
        print("[4/7] Waiting for 10/10 global V17 validators & 4/4 AVX-512 Prover Workers...", flush=True)
        deadline = time.time() + 1200
        vals_ready = False
        provers_ready = False
        dead_provers: set = set()
        seen_provers: set = set()
        while time.time() < deadline and not (vals_ready and provers_ready):
            up_vals = 0
            heights = []
            for v in val_nodes:
                try:
                    st = http_json(f"{v['rpc']}/status", timeout=4)
                    if st.get("protocol_version") == 17 and st.get("height", 0) >= 2:
                        up_vals += 1
                        heights.append(st["height"])
                except Exception:
                    pass
            vals_ready = up_vals == 10

            ready_p = 0
            p_states = []
            for idx, pu in enumerate(prover_urls):
                if idx in dead_provers:
                    p_states.append("terminated")
                    continue
                try:
                    ps = http_json(f"{pu}/status", timeout=4, headers=prover_auth_hdrs)
                    seen_provers.add(idx)
                    p_states.append(f"{ps.get('status')}({ps.get('batches_on_disk',0)}/{args.batches_per_worker})")
                    if ps.get("status") == "ready":
                        ready_p += 1
                    elif ps.get("status") == "error":
                        raise RuntimeError(f"Prover worker {pu} error: {ps.get('error')}")
                except urllib.error.URLError:
                    if idx in seen_provers:
                        pr_r, pr_iid, _ = prover_instances[idx]
                        try:
                            ec2_st = paw.aws(["ec2", "describe-instances", "--instance-ids", pr_iid, "--query", "Reservations[0].Instances[0].State.Name", "--output", "text"], region=pr_r)
                        except Exception:
                            ec2_st = "unknown"
                        if ec2_st in ("terminated", "shutting-down", "stopped", "stopping"):
                            dead_provers.add(idx)
                            p_states.append(f"ec2:{ec2_st}")
                            continue
                    p_states.append("booting")
                except RuntimeError:
                    raise
                except Exception:
                    p_states.append("wait")
            alive_count = len(prover_urls) - len(dead_provers)
            if alive_count < 3:
                raise RuntimeError(f"Too many provers lost ({len(dead_provers)} dead): {p_states}")
            provers_ready = ready_p == alive_count
            print(f"  validators={up_vals}/10 (h={heights[:3]})  provers={ready_p}/{alive_count} {p_states}  p2p_gb={sampler_state['p2p_bytes_tx_peak']/1e9:.2f}  est_usd=${estimate_spend_usd(time.time()):.2f}", flush=True)
            if not (vals_ready and provers_ready):
                time.sleep(10)

        if not vals_ready or not provers_ready:
            raise RuntimeError(f"Timeout waiting for readiness: vals_ready={vals_ready}, provers_ready={provers_ready}")

        active_prover_urls = [pu for idx, pu in enumerate(prover_urls) if idx not in dead_provers]
        prover_bench_results = [http_json(f"{pu}/status", timeout=10, headers=prover_auth_hdrs)["seal_result"] for pu in active_prover_urls]
        agg_leaf_tps = sum(r["leaf_prove_tps"] for r in prover_bench_results)
        agg_fold_tps = sum(r["fold_tps"] for r in prover_bench_results)
        print(f"=== {len(active_prover_urls)}x c7a.16xlarge AVX-512 Prover Fleet Ready: aggregate leaf_prove={agg_leaf_tps:.1f} TPS, recursive fold={agg_fold_tps:.1f} TPS ===", flush=True)

        # Grab one raw UNSUBMITTED SealedBatch sample for BOTH:
        #   (a) pre-ramp true Plonky3 FRI-only corruption test (100% valid metadata + unseen batch_id!), AND
        #   (b) post-finalisation adversarial tamper + replay checks!
        sample_batch_bytes = None
        pre_ramp_fri_probe = None
        try:
            sreq = urllib.request.Request(f"{active_prover_urls[0]}/sample-batch", headers=prover_auth_hdrs)
            with urllib.request.urlopen(sreq, timeout=15) as r:
                sample_batch_bytes = r.read()
            if sample_batch_bytes and len(sample_batch_bytes) > 256:
                fri_tampered = bytearray(sample_batch_bytes)
                # Flip ONLY a byte inside the 163 KiB tail Plonky3 FRI STARK proof!
                # All metadata (chain_id, batch_size, statements_root, context_hash, prover_payout, verifier_id)
                # and all 1,024 TxBody payloads remain 100% valid and unseen -> exercises verify_koala_batch_seal directly!
                fri_tampered[-64] ^= 0xFF
                fcode, fbody = http_status(f"{val_rpcs[0]}/prover/submit-batch", bytes(fri_tampered), content_type="application/octet-stream")
                pre_ramp_fri_probe = {
                    "probe": "unseen_valid_metadata_corrupted_fri_stark",
                    "http_status": fcode,
                    "rejected": bm.is_clean_adversarial_rejection(fcode),
                    "detail": fbody[:160],
                }
                print(f"  [adversarial] True Plonky3 FRI-only corruption probe (unseen valid metadata): HTTP {fcode} rejected={pre_ramp_fri_probe['rejected']} detail={fbody[:120]}", flush=True)
        except Exception as e:
            print(f"  [warn] pre-ramp FRI probe skipped: {e}", flush=True)

        start_height = int(http_json(f"{val_rpcs[0]}/status", timeout=5)["height"])

        # 5. Escalating Global 5-Continent Saturation Tiers (260 -> 520 -> 1,200 -> 1,800 TPS!)
        print("[5/7] Executing Global 5-Continent Saturation Ramp (260 -> 520 -> 1,200 -> 1,800 TPS)...", flush=True)
        tiers = [
            ("tier1_250tps", 0, 1, 260.0),
            ("tier2_500tps", 1, 2, 520.0),
            ("tier3_1000tps", 3, 8, 1200.0),
            ("tier4_1500tps", 11, 5, 1800.0),
        ]
        tier_results = []
        for tname, start_b, per_w, total_target_tps in tiers:
            tps_per_w = total_target_tps / max(len(active_prover_urls), 1)
            if start_b + per_w > args.batches_per_worker:
                continue
            if sampler_state["hard_cap_triggered"] or estimate_spend_usd(time.time()) >= BUDGET_HARD_CAP_USD:
                raise RuntimeError(f"Aborted cleanly at ${BUDGET_HARD_CAP_USD:.2f} hard budget cap")
            sampler_state["phase"] = tname
            pre_pr = poll_any_rpc(val_rpcs, "/prover/status", timeout=10.0)
            pre_seals = int(pre_pr.get("total_seals_verified", 0))
            pre_w = int(pre_pr.get("total_proof_weight_verified", 0))
            pre_h = int(poll_any_rpc(val_rpcs, "/status", timeout=10.0)["height"])
            t0 = time.time()

            # Schedule exact paced submission timestamps for every batch across active workers
            # and observe on-chain seal finalisation concurrently at 0.25s resolution for true finality lag!
            scheduled_subs = sorted(
                t0 + (bi * args.batch_size) / max(tps_per_w, 1e-6)
                for _wi in range(len(active_prover_urls))
                for bi in range(per_w)
            )
            with lag_lock:
                pending_submit_ts.extend(scheduled_subs)
            tier_lags: List[float] = []
            stop_tier_obs = [False]
            obs_state = {"seen_seals": pre_seals}

            def tier_finality_observer():
                while not stop_tier_obs[0]:
                    try:
                        pnow = poll_any_rpc(val_rpcs[:4], "/prover/status", timeout=4.0, retries=1)
                        cur_s = int(pnow.get("total_seals_verified", 0))
                        now_f = time.time()
                        delta = cur_s - obs_state["seen_seals"]
                        if delta > 0:
                            obs_state["seen_seals"] = cur_s
                            with lag_lock:
                                for _ in range(delta):
                                    sub_t = pending_submit_ts.pop(0) if pending_submit_ts else t0
                                    lag_val = max(0.0, now_f - sub_t)
                                    fin_lag_events.append((now_f, lag_val, args.batch_size, tname))
                                    tier_lags.append(lag_val)
                    except Exception:
                        pass
                    time.sleep(0.25)

            obs_t = threading.Thread(target=tier_finality_observer, daemon=True)
            obs_t.start()
            try:
                with concurrent.futures.ThreadPoolExecutor(max_workers=len(active_prover_urls)) as ex:
                    wfuts = []
                    for wi, pu in enumerate(active_prover_urls):
                        rotated_rpcs = val_rpcs[wi:] + val_rpcs[:wi]
                        payload = json.dumps({
                            "start_batch": start_b,
                            "count": per_w,
                            "target_tps": tps_per_w,
                            "rpcs": rotated_rpcs if args.broadcast_all else [rotated_rpcs[0]],
                            "broadcast_all": args.broadcast_all,
                            "track_finality": False,
                        }).encode()
                        wfuts.append(ex.submit(http_json, f"{pu}/stream", payload, "POST", 180.0, "application/json", prover_auth_hdrs))
                    w_outs = [f.result() for f in wfuts]
                submit_s = time.time() - t0
                offered_seals = sum(int(o.get("offered_batches", per_w)) for o in w_outs)
                expected_seals = sum(int(o["accepted_batches"]) for o in w_outs)
                expected_txs = sum(int(o["accepted_txs"]) for o in w_outs)
                acct = bm.compute_offered_vs_accepted(offered_seals, expected_seals, args.batch_size)
                fin_deadline = time.time() + 120
                fin_seals = 0
                fin_txs = 0
                fin_s = submit_s
                while time.time() < fin_deadline:
                    try:
                        pr = poll_any_rpc(val_rpcs[:4], "/prover/status", timeout=8.0, retries=1)
                        fin_seals = int(pr.get("total_seals_verified", 0)) - pre_seals
                        fin_txs = int(pr.get("total_proof_weight_verified", 0)) - pre_w
                        fin_s = time.time() - t0
                        if fin_seals >= expected_seals:
                            break
                    except Exception:
                        pass
                    time.sleep(0.25)
            finally:
                time.sleep(0.3)
                stop_tier_obs[0] = True
                obs_t.join(timeout=3)
                with lag_lock:
                    pending_submit_ts.clear()
            post_h = int(poll_any_rpc(val_rpcs, "/status", timeout=10.0)["height"])
            tier_row = {
                "tier": tname,
                "offered_tps": round(tps_per_w * len(active_prover_urls), 1),
                **acct,
                "finalised_seals": fin_seals,
                "finalised_txs": fin_txs,
                "submit_secs": round(submit_s, 3),
                "finalised_secs": round(fin_s, 3),
                "accepted_tps": round(expected_txs / max(submit_s, 1e-6), 2),
                "finalised_tps": round(fin_txs / max(fin_s, 1e-6), 2),
                "finalization_lag_avg_s": round(sum(tier_lags) / len(tier_lags), 3) if tier_lags else None,
                "finalization_lag_p50_s": pct(tier_lags, 0.50),
                "finalization_lag_p95_s": pct(tier_lags, 0.95),
                "finalization_lag_max_s": round(max(tier_lags), 3) if tier_lags else None,
                "start_height": pre_h,
                "end_height": post_h,
                "blocks_spanned": post_h - pre_h,
            }
            tier_results.append(tier_row)
            print(f"  {tname}: finalised {fin_txs:,}/{expected_txs:,} txs in {fin_s:.2f}s => {tier_row['finalised_tps']:.1f} finalised TPS ({post_h - pre_h} blocks; finality lag p50={tier_row['finalization_lag_p50_s']}s p95={tier_row['finalization_lag_p95_s']}s)!", flush=True)
            time.sleep(3)

        # 6. Live real-time prove+fold+submit while killing 1 global validator + Adversarial V14 Probes!
        sampler_state["phase"] = "live_fold_leader_kill_and_adversarial"
        print("[6/7] Live real-time fold under validator kill + Adversarial V14 probes...", flush=True)
        victim = val_nodes[3]
        paw.aws(["ec2", "stop-instances", "--instance-ids", victim["instance_id"]], region=victim["region"])
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(active_prover_urls)) as ex:
            lfuts = []
            for wi, pu in enumerate(active_prover_urls):
                payload = json.dumps({
                    "start_index": 200_000 + wi * 512,
                    "batches": 2,
                    "batch_size": 256,
                    "rpcs": [val_rpcs[0], val_rpcs[1], val_rpcs[2]],
                }).encode()
                lfuts.append(ex.submit(http_json, f"{pu}/live-fold", payload, "POST", 180.0, "application/json", prover_auth_hdrs))
            live_fold_results = [f.result() for f in lfuts]
        paw.aws(["ec2", "start-instances", "--instance-ids", victim["instance_id"]], region=victim["region"])

        # Terminate the 4x c7a.16xlarge Prover Workers IMMEDIATELY to minimize AWS spend!
        sampler_state["provers_alive"] = False
        sampler_state["provers_terminated_at"] = time.time()
        for pr, iid, pname in prover_instances:
            try:
                paw.aws(["ec2", "terminate-instances", "--instance-ids", iid], region=pr)
            except Exception:
                pass
        print("  Terminated 4x c7a.16xlarge Prover Workers early to minimize cost.", flush=True)

        # Run live Adversarial V14 Probes (tampered batch, replayed batch, zero payout, stripped tx, oversized)
        time.sleep(10)
        adv_probes = run_adversarial_v14_probes(val_rpcs[0], sample_batch_bytes)
        if pre_ramp_fri_probe is not None:
            adv_probes.insert(0, pre_ramp_fri_probe)
        adv_rejected = sum(1 for p in adv_probes if p["rejected"])
        print(f"  Adversarial V14 probes: {adv_rejected}/{len(adv_probes)} rejected.", flush=True)

        # 7. Phase 4: True Zero-Genesis `--role rpc` FORTSS02 Cold-Joiner Sync!
        sampler_state["phase"] = "cold_joiner_sync"
        print("[7/7] Launching zero-genesis --role rpc FORTSS02 cold-joiner & collecting exact rewards...", flush=True)
        cj_ud = build_node_userdata(args.image, "rpc", CHAIN_ID, "", 0, val_addrs, seed_peers)
        cj_iid, _ = launch_instance("eu-west-1", amis_arm["eu-west-1"], "t4g.medium", sgs["eu-west-1"], cj_ud, run_id, "chaos3-cold-joiner", "cold-joiner", ebs_gb=25, iam_profile=args.iam_profile)
        time.sleep(10)
        cj_ip = paw.aws(["ec2", "describe-instances", "--instance-ids", cj_iid, "--query", "Reservations[0].Instances[0].PublicIpAddress", "--output", "text"], region="eu-west-1")
        cj_rpc = f"http://{cj_ip}:8545"
        cj_t0 = time.time()
        cj_res: Dict[str, Any] = {"instance_id": cj_iid, "ip": cj_ip, "synced": False}
        def _norm_hex32(val: Any) -> str:
            if isinstance(val, list):
                return bytes(int(x) & 0xFF for x in val).hex()
            if isinstance(val, str):
                s = val.strip().lower()
                return s[2:] if s.startswith("0x") else s
            return str(val or "")

        while time.time() < cj_t0 + 420:
            try:
                code, _ = http_status(f"{cj_rpc}/readyz", method="GET", timeout=4)
                if code == 200:
                    cj_st = http_json(f"{cj_rpc}/status", timeout=5)
                    cj_h = int(cj_st["height"])
                    ref_blk = http_json(f"{val_rpcs[0]}/block/{cj_h}?header_only=true", timeout=5)
                    ref_root = _norm_hex32(ref_blk["header"]["state_root"])
                    cj_root = _norm_hex32(cj_st.get("state_root"))
                    cj_res = {
                        "instance_id": cj_iid,
                        "ip": cj_ip,
                        "synced": True,
                        "sync_secs": round(time.time() - cj_t0, 2),
                        "height": cj_h,
                        "state_root": cj_root,
                        "validator_state_root_at_height": ref_root,
                        "state_root_matches": bool(cj_root) and cj_root == ref_root,
                    }
                    print(f"  Zero-genesis FORTSS02 cold-joiner reached /readyz 200 in {cj_res['sync_secs']}s at h={cj_h} (state_root_matches={cj_res['state_root_matches']})!", flush=True)
                    break
            except Exception:
                pass
            time.sleep(5)

        stop_sampler[0] = True
        sampler_t.join(timeout=5)

        time.sleep(1.5)
        end_st = http_json(f"{val_rpcs[0]}/status", timeout=5)
        end_height = int(end_st["height"])

        # Cross-check certified block_hash, state_root & quorum finality certs across EVERY contiguous
        # height start_height..=common_h across ALL online validators (fail-closed, exact /finality/{h}!).
        val_heights: List[int] = []
        online_vals = 0
        for v in val_nodes:
            try:
                st = http_json(f"{v['rpc']}/status", timeout=5)
                online_vals += 1
                val_heights.append(int(st["height"]))
            except Exception:
                pass
        common_h = min(val_heights) if len(val_heights) >= 2 else 0
        common_height_checks = bm.verify_contiguous_common_heights(
            val_nodes,
            start_height,
            common_h,
            fetch_block_fn=lambda v, h: http_json(f"{v['rpc']}/block/{h}?header_only=true", timeout=5),
            fetch_cert_fn=lambda v, h: http_json(f"{v['rpc']}/finality/{h}", timeout=5),
            min_quorum=7,
        )
        forks = common_height_checks["forks"]

        # Collect EXACT block-by-block reward & transaction accounting!
        rewards = collect_rewards_snapshot(val_rpcs[0], max(1, start_height), end_height, val_map, prover_map)

        # BENCH-001: Strictly non-inflated >= 5.0s sustained on-chain block-window TPS using ts[j + 1] - ts[i]
        # (includes final block execution + consensus + SQLite commit time; never ts[j] - ts[i - 1]!).
        peak_window_tps, peak_window_detail = bm.compute_sustained_block_window_tps(
            rewards["block_series"],
            min_window_secs=5.0,
            min_txs_per_block=1024,
        )

        all_lags = [ev[1] for ev in fin_lag_events]
        finalization_lag_summary = {
            "samples_batches": len(all_lags),
            "samples_txs": sum(ev[2] for ev in fin_lag_events),
            "min_s": round(min(all_lags), 3) if all_lags else None,
            "avg_s": round(sum(all_lags) / len(all_lags), 3) if all_lags else None,
            "p50_s": pct(all_lags, 0.50),
            "p95_s": pct(all_lags, 0.95),
            "p99_s": pct(all_lags, 0.99),
            "max_s": round(max(all_lags), 3) if all_lags else None,
        }

        val_stage_timings: Dict[str, Any] = {}
        for v in val_nodes:
            try:
                pst_v = http_json(f"{v['rpc']}/prover/status", timeout=8.0)
                val_stage_timings[f"val-{v['idx']}-{v['region']}"] = pst_v.get("recent_block_timings") or []
            except Exception:
                pass

        campaign_manifest = bm.build_campaign_manifest(
            campaign="Chaos III — Global 5-Continent Protocol V17 Proof-Network Campaign",
            run_id=run_id,
            image=args.image,
            chain_id=CHAIN_ID,
            protocol_version=17,
            seals_tier=16,
            slot_ms=1000,
            min_quorum=7,
            validator_count=len(val_nodes),
            prover_count=len(active_prover_urls),
            broadcast_all=args.broadcast_all,
            compact_blocks=args.compact_blocks,
            pre_sealed=True,
            workload_profile=f"pre_sealed_shielded_batch{args.batch_size}_plus_live_fold",
        )

        results = {
            "run_id": run_id,
            "campaign_manifest": campaign_manifest,
            "chain_id": CHAIN_ID,
            "protocol_version": 17,
            "image": args.image,
            "validator_stage_timings": val_stage_timings,
            "duration_secs": round(time.time() - t_campaign_start, 2),
            "budget_soft_cap_usd": BUDGET_SOFT_CAP_USD,
            "budget_hard_cap_usd": BUDGET_HARD_CAP_USD,
            "prover_markets": prover_markets,
            "p2p_total_egress_gb": round(sampler_state["p2p_bytes_tx_peak"] / 1_000_000_000.0, 4),
            "estimated_spend_usd": estimate_spend_usd(time.time()),
            "prover_fleet_avx512_bench": {
                "workers": prover_bench_results,
                "aggregate_leaf_prove_tps": round(agg_leaf_tps, 2),
                "aggregate_recursive_fold_tps": round(agg_fold_tps, 2),
            },
            "tiers": tier_results,
            "finalization_lag_summary": finalization_lag_summary,
            "rpc_follower_lag_summary": {
                "samples": len(rpc_follower_lag_samples),
                "max_lag_blocks": max(rpc_follower_lag_samples) if rpc_follower_lag_samples else None,
                "avg_lag_blocks": round(sum(rpc_follower_lag_samples) / len(rpc_follower_lag_samples), 2) if rpc_follower_lag_samples else None,
            },
            "sustained_block_window_tps": peak_window_tps,
            "peak_sustained_block_window_tps": peak_window_tps,
            "peak_window_detail": peak_window_detail,
            "peak_tier_finalised_tps": max((t["finalised_tps"] for t in tier_results), default=0.0),
            "live_fold_under_leader_kill": live_fold_results,
            "adversarial_v14_probes": adv_probes,
            "cold_joiner_fortss02": cj_res,
            "online_validators_at_end": online_vals,
            "common_height_finality_checks": common_height_checks,
            "contiguous_finality_verified_ok": common_height_checks["verified_ok"],
            "forks_detected": forks,
            "rewards_summary": {k: v for k, v in rewards.items() if k != "block_series"},
            "timeseries": timeseries,
        }
        with open(args.out_json, "w") as f:
            json.dump(results, f, indent=2)
        try:
            paw.aws(["s3", "cp", args.out_json, f"s3://{S3_BUCKET}/{S3_PREFIX}/{run_id}/results.json"], region=paw.BOT_REGION)
            print(f"  Uploaded full results to s3://{S3_BUCKET}/{S3_PREFIX}/{run_id}/results.json", flush=True)
        except Exception as e:
            print(f"  [warn] S3 upload failed: {e}", flush=True)

        print(f"=== CHAOS III COMPLETE! Saved full results to {args.out_json} ===", flush=True)
        print(f"  Peak tier finalised TPS: {results['peak_tier_finalised_tps']:.1f} TPS | Peak >=5s block-window TPS: {results['peak_sustained_block_window_tps']:.1f} TPS", flush=True)
        forks_label = bm.format_forks_summary(common_height_checks["verified_ok"], forks)
        print(f"  Total finalised txs: {rewards['total_finalised_txs_in_blocks']:,} | Forks: {forks_label} | Adv rejected: {adv_rejected}/{len(adv_probes)} | Cold-joiner match: {cj_res.get('state_root_matches')}", flush=True)
        print(f"  Aggregate distributed rewards: {rewards['aggregate_distributed_rewards_fort']:.9f} FORT (Validators: {rewards['validator_rewards']['total_priority_tips_fort']:.9f} FORT | Provers: {rewards['prover_rewards']['total_escrow_paid_fort']:.9f} FORT)", flush=True)
        campaign_passed = (
            bool(common_height_checks["verified_ok"])
            and len(forks) == 0
            and adv_rejected == len(adv_probes)
        )
    finally:
        print("=== Running mandatory Chaos III 11-region teardown ===", flush=True)
        td = teardown_chaos3(run_id)
        vc = verify_clean_chaos3(run_id)
        print("Teardown:", json.dumps(td), flush=True)
        print("Verify-clean:", json.dumps(vc), flush=True)
    if not locals().get("campaign_passed", False):
        sys.exit(1)


if __name__ == "__main__":
    main()
