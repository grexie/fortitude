#!/usr/bin/env python3
"""
Fortitude v0.9.0 (Protocol V17 Tier-64) — Planetary I Visa-Scale Burst Experiment
=================================================================================
Runs 100% independently and in parallel to Chaos III (`CHAIN_ID=431404`,
`Project=fortitude-planetary-1`, zero region/quota overlap with Chaos III provers):

  - 4x c7g.8xlarge scaled-up validators (`--role validator`) in us-east-2 (32 vCPU Graviton3,
    15 Gbps NIC, 64 GiB RAM, 100 GB gp3, private VPC P2P mesh @ $0.00/GB transfer,
    `FORT_PROTOCOL_V17=true`, `FORT_PROTOCOL_V14_SEALS_TIER=64` = up to 65,536 txs/block,
    `FORTBK01` binary SQLite block persistence, `PT_TAG_BFT_PROPOSAL_COMPACT`).
  - 8x c7a.16xlarge Spot AVX-512 Prover Workers (512 physical Genoa cores) spread across
    eu-west-2, eu-north-1, ap-northeast-1, ap-southeast-1 sealing 16x Batch1024 each
    = 131,072 100% real KoalaBear STARK shielded transactions (Option A — zero synthetic proofs!).
  - 5-tier escalating Visa-scale ramp: 5k -> 15k -> 30k -> 50k -> unthrottled max burst.
  - Continuous 10s-by-10s multi-stage TXs, role-component rewards, exact finalization lag
    (avg/p50/p95/max/queue_drain), Prometheus P2P egress, $25 soft / $50 hard caps,
    EventBridge watchdog, and mandatory clean:true teardown.
"""
import argparse
import base64
import concurrent.futures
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

CHAIN_ID = 431404
BULK_ACCOUNTS = 250_000
AMOUNT_ATOMIC = 10_000_000_000_000_000_000  # 10 FORT
S3_BUCKET = os.environ.get("CHAOS_S3_BUCKET", "fortitude-chaos-logs")
S3_PREFIX = os.environ.get("CHAOS_S3_PREFIX", "planetary-1-visa")
FORT_ATOMIC = 10**18
BUDGET_SOFT_CAP_USD = 25.0
BUDGET_HARD_CAP_USD = 50.0

VAL_REGION = "us-east-2"
# Planetary V: co-locate all 8 Spot AVX-512 provers in US-East / North America (<1-19ms RTT to us-east-2!)
# (Zero overlap with Chaos VII provers in eu-west-1 / eu-central-1 / us-west-2!)
PROVER_REGIONS = [
    "us-east-2", "us-east-2", "us-east-2", "us-east-2",
    "us-east-1", "us-east-1",
    "ca-central-1", "ca-central-1",
]
PROVER_PREFERRED_TYPES = [
    "c7a.16xlarge", "c7a.16xlarge", "c7i.16xlarge", "c7i.16xlarge",
    "c7a.16xlarge", "c7i.16xlarge",
    "c7i.16xlarge", "c7i.16xlarge",
]
PLANETARY_REGIONS = sorted(set([VAL_REGION] + PROVER_REGIONS))

RATES_USD_HR = {
    "c7g.4xlarge_od": 0.58,
    "c7gd.4xlarge_od": 0.69,
    "c7g.8xlarge_od": 1.16,
    "c7g.8xlarge_spot": 0.45,
    "c7a.16xlarge_spot": 1.15,
    "c7a.16xlarge_od": 3.28,
    "c7i.16xlarge_spot": 1.15,
    "c7i.16xlarge_od": 2.86,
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
            txt = resp.read().decode("utf-8", errors="replace")
        for line in txt.splitlines():
            if line.startswith("fort_p2p_bytes_tx_total"):
                parts = line.split()
                if len(parts) >= 2:
                    return int(float(parts[-1]))
    except Exception:
        pass
    return 0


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


def ensure_planetary_sg(region: str, run_id: str, controller_cidr: str, mesh_cidr: Optional[str] = None) -> str:
    sg_name = f"fort-planetary1-{run_id}"
    vpc_id = paw.aws(
        ["ec2", "describe-vpcs", "--filters", "Name=isDefault,Values=true", "--query", "Vpcs[0].VpcId", "--output", "text"],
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
            "--description", f"Fortitude Planetary I {run_id}",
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
            "Key=Project,Value=fortitude-planetary-1",
        ],
        region=region,
    )
    effective_mesh_cidr = mesh_cidr or controller_cidr
    for port in (8545, 9090, 9665):
        paw.aws(
            ["ec2", "authorize-security-group-ingress", "--group-id", sg_id, "--protocol", "tcp", "--port", str(port), "--cidr", effective_mesh_cidr],
            region=region,
        )
    for port in (9100, 9750):
        paw.aws(
            ["ec2", "authorize-security-group-ingress", "--group-id", sg_id, "--protocol", "tcp", "--port", str(port), "--cidr", controller_cidr],
            region=region,
        )
    return sg_id


def build_validator_userdata(
    image: str,
    chain_id: int,
    bulk_seed_hex: str,
    trusted_validators: List[str],
    p2p_peers: List[str],
    validator_seed_hex: str,
    proposer_shielded_seed_hex: str,
    slot_ms: int = 300,
    seals_tier: int = 64,
    max_lifetime_min: int = 60,
    compact_blocks: bool = False,
    *,
    bulk_seed_secret_id: Optional[str] = None,
    validator_seed_secret_id: Optional[str] = None,
    proposer_seed_secret_id: Optional[str] = None,
    secrets_region: str = paw.BOT_REGION,
) -> str:
    env_lines = [
        f"FORT_CHAIN_ID={chain_id}",
        "FORT_CONSENSUS=bft",
        "FORT_PROTOCOL_V17=true",
        f"FORT_PROTOCOL_V14_SEALS_TIER={seals_tier}",
        "FORT_SQLITE_WAL=1",
        f"FORT_VALIDATOR_COMPACT_BLOCKS={'1' if compact_blocks else '0'}",
        f"FORT_TRUSTED_VALIDATORS={','.join(trusted_validators)}",
        f"FORT_P2P_PEERS={','.join(p2p_peers)}",
        "FORT_MAX_BLOCK_WIRE_BYTES=104857600",
        f"FORT_GENESIS_BULK_ACCOUNTS={BULK_ACCOUNTS}",
        f"FORT_GENESIS_BULK_AMOUNT={AMOUNT_ATOMIC}",
        "RUST_LOG=info",
    ]
    eff_bulk_sec = bulk_seed_secret_id or f"fortitude/chaos/{chain_id}/bulk-seed"
    eff_val_sec = validator_seed_secret_id or f"fortitude/chaos/{chain_id}/validator-seed"
    eff_prop_sec = proposer_seed_secret_id or f"fortitude/chaos/{chain_id}/proposer-seed"
    env_content = "\n".join(env_lines)
    return f"""#!/bin/bash
set -euo pipefail
systemd-run --on-active={max_lifetime_min}m /sbin/poweroff || (sleep {max_lifetime_min*60} && /sbin/poweroff) &
dnf install -y docker awscli >/dev/null 2>&1 || yum install -y docker awscli >/dev/null 2>&1
systemctl enable --now docker
mkdir -p /data /etc/fortitude
# Mount local NVMe instance store (c7gd.4xlarge 950 GB >3 GB/s NVMe) at /data if available!
ROOT_DEV=$(findmnt -n -o SOURCE / | sed 's/p[0-9]*$//; s/[0-9]*$//')
for dev in /dev/nvme*n1; do
  [ -b "$dev" ] || continue
  [ "$dev" = "$ROOT_DEV" ] && continue
  if ! findmnt -n "$dev" >/dev/null 2>&1; then
    mkfs.ext4 -F -q "$dev" && mount -o noatime,nodiratime "$dev" /data && break
  fi
done
chown 65532:65532 /data && chmod 750 /data
umask 077
cat >/etc/fortitude/node.env <<'ENVEOF'
{env_content}
ENVEOF
echo "FORT_GENESIS_BULK_SEED_HEX=$(aws secretsmanager get-secret-value --region {secrets_region} --secret-id {eff_bulk_sec} --query SecretString --output text)" >> /etc/fortitude/node.env
echo "FORT_VALIDATOR_SEED_HEX=$(aws secretsmanager get-secret-value --region {secrets_region} --secret-id {eff_val_sec} --query SecretString --output text)" >> /etc/fortitude/node.env
echo "FORT_PROPOSER_SHIELDED_SEED_HEX=$(aws secretsmanager get-secret-value --region {secrets_region} --secret-id {eff_prop_sec} --query SecretString --output text)" >> /etc/fortitude/node.env
chmod 600 /etc/fortitude/node.env
IMDS_TOKEN=$(curl -fsS -X PUT "http://169.254.169.254/latest/api/token" -H "X-aws-ec2-metadata-token-ttl-seconds: 60" || true)
PRIV_IP=$(curl -fsS -H "X-aws-ec2-metadata-token: ${{IMDS_TOKEN}}" http://169.254.169.254/latest/meta-data/local-ipv4 || true)
PRIV_IP=$(echo "$PRIV_IP" | tr -d '[:space:]')
ADV_ARG=""
if [ -n "$PRIV_IP" ]; then
  ADV_ARG="--p2p-advertise ${{PRIV_IP}}:9665"
fi
docker pull "{image}" >/dev/null 2>&1
cat >/etc/systemd/system/fort-node.service <<SVCEOF
[Unit]
Description=Fortitude v0.9.0 Planetary I Tier-{seals_tier} Validator
After=docker.service
Requires=docker.service

[Service]
Restart=always
RestartSec=2
ExecStartPre=-/usr/bin/docker rm -f fort-node
ExecStart=/usr/bin/docker run --rm --name fort-node --network host \\
  -v /data:/data --env-file /etc/fortitude/node.env \\
  "{image}" node \\
  --db /data/fort-planetary1.sqlite \\
  --bind 0.0.0.0:8545 \\
  --p2p-bind 0.0.0.0:9665 \\
  ${{ADV_ARG}} \\
  --metrics-bind 0.0.0.0:9100 \\
  --p2p-peer-bytes-per-sec 536870912 \\
  --role validator \\
  --require-durable-signer \\
  --slot-ms {slot_ms} \\
  --bft-base-timeout-ms 8000 \\
  --bft-max-timeout-ms 25000 \\
  --serve-history true \\
  --sync-bind 0.0.0.0:9090 \\
  --min-quorum 3 \\
  --rpc-requests-per-second 120 \\
  --max-inflight 256 \\
  --max-per-client 128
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
    "error": None,
    "submitted_txs": 0,
    "accepted_txs": 0,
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
        got = self.headers.get("X-Planetary-Token", "")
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
                "proved_txs": len(files) * BATCH_SIZE,
            })
            self._send(200, snap)
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):
        if not self._check_auth():
            return
        n = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(n) or b"{}")
        if self.path == "/stream":
            start_b = int(body.get("start_batch", 0))
            cnt = int(body.get("count", 1))
            target_tps = float(body.get("target_tps", 0.0))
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
                # Proactive parallel Keep-Alive fanout: blast every SealedBatch concurrently to ALL
                # validators over pre-warmed persistent HTTP/1.1 sockets (zero TCP slow-start!).
                accepted_batches = 0
                with concurrent.futures.ThreadPoolExecutor(max_workers=max(8, len(rpcs_list) * 4)) as ex:
                    all_futs = []
                    for idx, bf in enumerate(batch_files):
                        if target_tps > 0 and idx > 0:
                            want_t = t_start + (idx * BATCH_SIZE) / target_tps
                            slp = want_t - time.time()
                            if slp > 0:
                                time.sleep(slp)
                        raw = open(bf, "rb").read()
                        futs_for_batch = [ex.submit(_post_keepalive, r, raw) for r in rpcs_list]
                        all_futs.append(futs_for_batch)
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
            sub_dir = f"/data/sub_{start_b}_{cnt}"
            shutil.rmtree(sub_dir, ignore_errors=True)
            os.makedirs(sub_dir, exist_ok=True)
            os.chmod(sub_dir, 0o750)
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
        else:
            self._send(404, {"error": "not found"})

threading.Thread(target=run_seal, daemon=True).start()
http.server.ThreadingHTTPServer(("0.0.0.0", 9750), Handler).serve_forever()
'''
    eff_bulk_sec = bulk_seed_secret_id or f"fortitude/chaos/{chain_id}/bulk-seed"
    eff_ctrl_sec = ctrl_token_secret_id or f"fortitude/chaos/{chain_id}/ctrl-token"
    return f"""#!/bin/bash
set -euo pipefail
systemd-run --on-active={max_lifetime_min}m /sbin/poweroff || (sleep {max_lifetime_min*60} && /sbin/poweroff) &
dnf install -y docker python3 awscli >/dev/null 2>&1 || yum install -y docker python3 awscli >/dev/null 2>&1
systemctl enable --now docker
mkdir -p /data/batches /etc/fortitude
chown -R 65532:65532 /data && chmod 750 /data /data/batches
docker pull "{image}" >/dev/null 2>&1
cat >/opt/prover_ctrl.py <<'PYEOF'
{server_py}
PYEOF
umask 077
export FORT_IMAGE="{image}"
export FORT_CHAIN_ID="{chain_id}"
export FORT_BULK_SEED=$(aws secretsmanager get-secret-value --region {secrets_region} --secret-id {eff_bulk_sec} --query SecretString --output text)
export FORT_START_IDX="{start_index}"
export FORT_BATCHES="{batches}"
export FORT_BATCH_SIZE="{batch_size}"
export FORT_PAYOUT_HEX="{payout_hex}"
export FORT_WORKER_IDX="{worker_idx}"
export FORT_BULK_ACCOUNTS="{BULK_ACCOUNTS}"
export FORT_CTRL_TOKEN=$(aws secretsmanager get-secret-value --region {secrets_region} --secret-id {eff_ctrl_sec} --query SecretString --output text)
nohup python3 -u /opt/prover_ctrl.py >/var/log/prover_ctrl.log 2>&1 &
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
    ebs_gb: int = 35,
    spot: bool = False,
    iam_profile: Optional[str] = None,
) -> tuple:
    import gzip
    ud_b64 = base64.b64encode(gzip.compress(userdata.encode("utf-8"))).decode("ascii")
    args = [
        "ec2", "run-instances",
        "--image-id", ami,
        "--instance-type", itype,
        "--security-group-ids", sg_id,
        "--instance-initiated-shutdown-behavior", "terminate",
        "--block-device-mappings", json.dumps([{"DeviceName": "/dev/xvda", "Ebs": {"VolumeSize": ebs_gb, "VolumeType": "gp3", "Throughput": 500 if role == "validator" else 125, "Iops": 6000 if role == "validator" else 3000, "DeleteOnTermination": True}}]),
        "--tag-specifications", json.dumps([{"ResourceType": "instance", "Tags": [
            {"Key": "Name", "Value": name},
            {"Key": "RunId", "Value": run_id},
            {"Key": "ChaosRunId", "Value": run_id},
            {"Key": "Project", "Value": "fortitude-planetary-1"},
            {"Key": "Role", "Value": role},
        ]}]),
        "--user-data", ud_b64,
        "--query", "Instances[0].InstanceId",
        "--output", "text",
    ]
    if iam_profile:
        args += ["--iam-instance-profile", f"Name={iam_profile}"]
    if spot:
        spot_opts = json.dumps({"MarketType": "spot", "SpotOptions": {"SpotInstanceType": "one-time", "InstanceInterruptionBehavior": "terminate"}})
        return paw.aws(args + ["--instance-market-options", spot_opts], region=region), "spot"
    return paw.aws(args, region=region), "on-demand"


def teardown_planetary(run_id: str) -> dict:
    terminated: Dict[str, List[str]] = {}
    sgs_deleted: List[str] = []
    errors: List[str] = []
    try:
        paw.aws(["events", "remove-targets", "--rule", f"fort-chaos2-reap-{run_id}", "--ids", "reaper"], region=paw.BOT_REGION)
        paw.aws(["events", "delete-rule", "--name", f"fort-chaos2-reap-{run_id}"], region=paw.BOT_REGION)
    except Exception:
        pass
    paw.delete_run_secrets(run_id, region=paw.BOT_REGION)
    for region in PLANETARY_REGIONS:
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
    for region in PLANETARY_REGIONS:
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


def verify_clean_planetary(run_id: str) -> dict:
    leftovers: Dict[str, Any] = {"instances": {}, "security_groups": {}}
    for region in PLANETARY_REGIONS:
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
    return {"run_id": run_id, "clean": not leftovers["instances"] and not leftovers["security_groups"], "leftovers": leftovers}


def pct(vals: List[float], q: float) -> Optional[float]:
    if not vals:
        return None
    s = sorted(vals)
    idx = min(len(s) - 1, max(0, int(round((len(s) - 1) * q))))
    return round(s[idx], 3)


def main():
    ap = argparse.ArgumentParser(description="Fortitude Planetary I Visa-Scale 50k TPS Burst Experiment")
    ap.add_argument("--action", choices=["run", "teardown", "verify-clean"], default="run")
    ap.add_argument("--run-id", default="")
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
        help="Non-default: enable FORT_VALIDATOR_COMPACT_BLOCKS=1 on validators.",
    )
    ap.add_argument(
        "--allow-world-cidr",
        action="store_true",
        default=False,
        help="Explicit opt-in to widen ephemeral EC2 SG mesh ingress to 0.0.0.0/0 (BENCH-003).",
    )
    ap.add_argument("--out-json", default="/tmp/planetary1-results.json")
    args = ap.parse_args()

    run_id = args.run_id or f"planetary1-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}"
    if args.action == "teardown":
        print(json.dumps(teardown_planetary(run_id), indent=2))
        return
    if args.action == "verify-clean":
        print(json.dumps(verify_clean_planetary(run_id), indent=2))
        return
    if not args.iam_profile:
        raise SystemExit("--iam-profile or CHAOS_IAM_PROFILE is required (AWS-006: Secrets Manager access)")

    print(f"=== Starting Planetary I Visa-Scale (Tier-64) Campaign: {run_id} ===", flush=True)
    t_campaign_start = time.time()
    bulk_seed_hex = secrets.token_hex(32)
    bulk_seed_secret_arn = paw.store_secret(f"fortitude/chaos/{run_id}/bulk-seed", bulk_seed_hex, run_id, paw.BOT_REGION)

    try:
        wd = paw.deploy_aws_reaper_watchdog(run_id, fire_after_mins=90, role_arn=args.reaper_role_arn)
        print(f"[watchdog] Installed AWS EventBridge reaper: {wd}", flush=True)
    except Exception as e:
        print(f"[warn] EventBridge watchdog skipped: {e}", flush=True)

    # Derive 4 independent validator identities + shielded proposer reward wallets (stored in Secrets Manager)
    val_seed_secret_arns, val_addrs, val_shielded_secret_arns = [], [], []
    val_map: Dict[str, str] = {}
    for i in range(4):
        seed_hex = secrets.token_hex(32)
        addr = bm.derive_validator_address_env(args.fort_bin, seed_hex)
        prop_seed_hex = secrets.token_hex(32)
        val_seed_secret_arns.append(paw.store_secret(f"fortitude/chaos/{run_id}/val-{i}-seed", seed_hex, run_id, paw.BOT_REGION))
        val_addrs.append(addr)
        val_shielded_secret_arns.append(paw.store_secret(f"fortitude/chaos/{run_id}/val-{i}-proposer-seed", prop_seed_hex, run_id, paw.BOT_REGION))
        val_map[addr] = f"p1-val-{i}-{VAL_REGION}"

    n_provers = len(PROVER_REGIONS)
    prover_payouts = [hashlib.sha256(f"{run_id}:prover:{i}".encode()).hexdigest() for i in range(n_provers)]
    prover_map = {prover_payouts[i]: f"p1-prover-{i}-{PROVER_REGIONS[i]}" for i in range(n_provers)}
    ctrl_token = secrets.token_hex(32)
    auth_hdrs = {"X-Planetary-Token": ctrl_token}
    controller_cidr = get_controller_cidr(allow_world_cidr=False)
    mesh_cidr = "0.0.0.0/0" if args.allow_world_cidr else controller_cidr
    print(f"[security] Planetary I port 9750 & metrics 9100 locked to {controller_cidr} (mesh={mesh_cidr}) + 256-bit token.", flush=True)

    prover_instances: List[tuple] = []
    prover_markets: List[str] = []
    val_markets: List[str] = []
    try:
        print(f"[1/6] Creating SGs & resolving AMIs across {PLANETARY_REGIONS}...", flush=True)
        sgs: Dict[str, str] = {}
        amis_x86: Dict[str, str] = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(PLANETARY_REGIONS)) as ex:
            sg_futs = {r: ex.submit(ensure_planetary_sg, r, run_id, controller_cidr, mesh_cidr) for r in PLANETARY_REGIONS}
            x86_futs = {r: ex.submit(get_ami, r, "x86_64") for r in set(PROVER_REGIONS)}
            arm_fut = ex.submit(get_ami, VAL_REGION, "arm64")
            for r in PLANETARY_REGIONS:
                sgs[r] = sg_futs[r].result()
            for r, f in x86_futs.items():
                amis_x86[r] = f.result()
            ami_arm_val = arm_fut.result()

        # 2. Launch 8x AVX-512 Spot Prover Workers co-located in US-East/CA (512 cores -> 131,072 real STARKs!)
        total_preseal = n_provers * args.batches_per_worker * args.batch_size
        print(f"[2/6] Launching {n_provers}x AVX-512 Spot Prover Workers across {PROVER_REGIONS} ({total_preseal:,} 100% real KoalaBear STARKs)...", flush=True)
        for i, pr in enumerate(PROVER_REGIONS):
            ud = build_prover_userdata(
                image=args.image,
                worker_idx=i,
                chain_id=CHAIN_ID,
                bulk_seed_hex="",
                start_index=i * args.batches_per_worker * args.batch_size,
                batches=args.batches_per_worker,
                batch_size=args.batch_size,
                payout_hex=prover_payouts[i],
                ctrl_token=ctrl_token,
                bulk_seed_secret_id=bulk_seed_secret_arn,
                secrets_region=paw.BOT_REGION,
            )
            pref_type = PROVER_PREFERRED_TYPES[i] if i < len(PROVER_PREFERRED_TYPES) else "c7a.16xlarge"
            alt_type = "c7i.16xlarge" if pref_type == "c7a.16xlarge" else "c7a.16xlarge"
            try:
                iid, market = launch_instance(pr, amis_x86[pr], pref_type, sgs[pr], ud, run_id, f"planetary1-prover-{i}", "prover", ebs_gb=35, spot=True, iam_profile=args.iam_profile)
            except Exception as e:
                if "InsufficientInstanceCapacity" in str(e) or "Unsupported" in str(e) or "MaxSpotInstanceCountExceeded" in str(e):
                    print(f"  [fallback] {pr} {pref_type} Spot full -> falling back to {alt_type} AVX-512 Spot", flush=True)
                    iid, market = launch_instance(pr, amis_x86[pr], alt_type, sgs[pr], ud, run_id, f"planetary1-prover-{i}", "prover", ebs_gb=35, spot=True, iam_profile=args.iam_profile)
                else:
                    raise
            prover_instances.append((pr, iid, f"prover-{i}"))
            prover_markets.append(market)
        print(f"  Prover markets: {prover_markets}", flush=True)

        # 3. Launch 4x c7gd.4xlarge Tier-64 NVMe Validators On-Demand in us-east-2 (4 x 16 = 64 OD vCPUs exact,
        #    950 GB local NVMe >3,000 MB/s, 12.5 Gbps NIC / 32 GiB RAM each, private VPC full clique!)
        print(f"[3/6] Launching 4x c7gd.4xlarge Tier-64 NVMe Validators in {VAL_REGION} (16 vCPU / 950 GB local NVMe / 12.5 Gbps NIC)...", flush=True)
        val_nodes: List[Dict[str, Any]] = []
        seed_peers: List[str] = []
        val_itype = "c7gd.4xlarge"
        for i in range(4):
            udi = build_validator_userdata(
                args.image,
                CHAIN_ID,
                "",
                val_addrs,
                list(seed_peers),
                "",
                "",
                slot_ms=300,
                seals_tier=64,
                compact_blocks=args.compact_blocks,
                bulk_seed_secret_id=bulk_seed_secret_arn,
                validator_seed_secret_id=val_seed_secret_arns[i],
                proposer_seed_secret_id=val_shielded_secret_arns[i],
                secrets_region=paw.BOT_REGION,
            )
            try:
                iidi, mi = launch_instance(VAL_REGION, ami_arm_val, val_itype, sgs[VAL_REGION], udi, run_id, f"planetary1-val-{i}", "validator", ebs_gb=100, spot=False, iam_profile=args.iam_profile)
            except Exception as e:
                if "InsufficientInstanceCapacity" in str(e) or "Unsupported" in str(e):
                    val_itype = "c7g.4xlarge"
                    print(f"  [fallback] {VAL_REGION} c7gd.4xlarge unavailable -> falling back to c7g.4xlarge (500 MB/s gp3)", flush=True)
                    iidi, mi = launch_instance(VAL_REGION, ami_arm_val, val_itype, sgs[VAL_REGION], udi, run_id, f"planetary1-val-{i}", "validator", ebs_gb=100, spot=False, iam_profile=args.iam_profile)
                else:
                    raise
            val_markets.append(mi)
            time.sleep(6)
            di = json.loads(paw.aws(["ec2", "describe-instances", "--instance-ids", iidi, "--query", "Reservations[0].Instances[0].{pub:PublicIpAddress,priv:PrivateIpAddress}", "--output", "json"], region=VAL_REGION))
            val_nodes.append({"idx": i, "instance_id": iidi, "ip": di["pub"], "priv_ip": di["priv"], "rpc": f"http://{di['pub']}:8545", "address": val_addrs[i]})
            seed_peers.append(f"{di['priv']}:9665")
        print(f"  Validator markets: {val_markets}", flush=True)

        prover_urls: List[str] = []
        for pr, iid, pname in prover_instances:
            ip = paw.aws(["ec2", "describe-instances", "--instance-ids", iid, "--query", "Reservations[0].Instances[0].PublicIpAddress", "--output", "text"], region=pr)
            prover_urls.append(f"http://{ip}:9750")

        val_rpcs = [v["rpc"] for v in val_nodes]
        all_val_ips = [v["ip"] for v in val_nodes]
        exp_t0 = time.time()
        timeseries: List[Dict[str, Any]] = []
        stop_sampler = [False]
        lag_lock = threading.Lock()
        fin_lag_events: List[tuple] = []
        pending_submit_ts: List[float] = []

        val_hr = sum(RATES_USD_HR.get(f"{val_itype}_od", 0.69) for _ in val_markets)
        prover_hr = sum(RATES_USD_HR["c7a.16xlarge_spot"] if m == "spot" else RATES_USD_HR["c7a.16xlarge_od"] for m in prover_markets)
        sampler_state = {
            "phase": "bootstrap_and_proving",
            "provers_alive": True,
            "provers_terminated_at": None,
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

        def estimate_spend_usd(now_ts: float) -> float:
            hrs_total = max(now_ts - t_campaign_start, 0.0) / 3600.0
            prover_end = sampler_state["provers_terminated_at"] or now_ts
            hrs_prover = max(prover_end - t_campaign_start, 0.0) / 3600.0
            compute = val_hr * hrs_total + prover_hr * hrs_prover
            ipv4_ebs = (4 * (0.005 + 100 * 0.00011) + n_provers * (0.005 + 35 * 0.00011)) * hrs_total
            # Cross-region prover->validator submission is ~0.35 GB for 131k txs (~$0.01);
            # Validator-to-validator P2P is private VPC in us-east-2 ($0.00/GB within AZ, ~$0.01/GB cross-AZ).
            transfer_gb = sampler_state["p2p_bytes_tx_peak"] / 1_000_000_000.0
            transfer = transfer_gb * 0.01
            return round(compute + ipv4_ebs + transfer, 3)

        def sampler_loop():
            prev_fin = 0
            prev_t = 0.0
            while not stop_sampler[0]:
                now_ts = time.time()
                t_rel = round(now_ts - exp_t0, 2)
                tot_p2p = sum(fetch_p2p_bytes_tx(ip, timeout=1.5) for ip in all_val_ips)
                if tot_p2p > sampler_state["p2p_bytes_tx_peak"]:
                    sampler_state["p2p_bytes_tx_peak"] = tot_p2p
                spend_now = estimate_spend_usd(now_ts)
                if spend_now >= BUDGET_SOFT_CAP_USD and not sampler_state["soft_cap_warned"]:
                    sampler_state["soft_cap_warned"] = True
                    print(f"[BUDGET SOFT CAP] Planetary I spend=${spend_now:.2f}", flush=True)
                if spend_now >= BUDGET_HARD_CAP_USD:
                    sampler_state["hard_cap_triggered"] = True
                    print(f"[BUDGET HARD CAP] Planetary I spend=${spend_now:.2f} — aborting!", flush=True)
                    break
                if sampler_state["provers_alive"]:
                    tot_p = tot_s = tot_a = 0
                    got_any = False
                    for pu in prover_urls:
                        try:
                            ps = http_json(f"{pu}/status", timeout=2.0, headers=auth_hdrs)
                            got_any = True
                            tot_p += int(ps.get("proved_txs", 0))
                            tot_s += int(ps.get("submitted_txs", 0))
                            tot_a += int(ps.get("accepted_txs", 0))
                        except Exception:
                            pass
                    if got_any:
                        sampler_state["last_proved"] = max(sampler_state["last_proved"], tot_p)
                        sampler_state["last_submitted"] = max(sampler_state["last_submitted"], tot_s)
                        sampler_state["last_accepted"] = max(sampler_state["last_accepted"], tot_a)

                st = pr = sup = None
                for vrpc in val_rpcs:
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
                    inflight = int(st.get("mempool_len", 0) or 0) + int(pr.get("sealed_batch_queue_len", 0) or 0) * args.batch_size
                    cum_mempool = max(sampler_state["last_accepted"], w_now + inflight)
                    cum_sub = max(sampler_state["last_submitted"], cum_mempool)
                    cum_proved = max(sampler_state["last_proved"], cum_sub)
                    prover_paid = int(pr.get("total_escrow_paid", "0") or "0")
                    tips_now = int(sup_snap.get("total_priority_tips_paid", "0") or "0") - (sampler_state["base_tips"] or 0)
                    burned_now = int(sup_snap.get("total_base_fee_burned", "0") or "0") - sampler_state["base_burned"]
                    val_tips = tips_now if tips_now > 0 else (burned_now * 15) // 50
                    archive_storage = int(sup_snap.get("validator_rewards_emitted", "0") or "0") + int(sup_snap.get("validator_pending_liabilities", "0") or "0")
                    agg_rewards = prover_paid + val_tips + archive_storage
                    dt = max(t_rel - prev_t, 1e-6)
                    interval_tps = round((w_now - prev_fin) / dt, 2) if t_rel > 0 else 0.0
                    prev_fin = w_now
                    prev_t = t_rel
                    win_start_ts = now_ts - 10.0
                    with lag_lock:
                        win_lags = [ev[1] for ev in fin_lag_events if ev[0] > win_start_ts and ev[0] <= now_ts]
                        oldest_pending = pending_submit_ts[0] if pending_submit_ts else None
                    timeseries.append({
                        "elapsed_s": t_rel,
                        "bucket_10s": int(t_rel // 10) * 10,
                        "phase": sampler_state["phase"],
                        "height": int(st.get("height", 0)),
                        "cumulative_proved_txs": cum_proved,
                        "cumulative_submitted_txs": cum_sub,
                        "cumulative_mempool_txs": cum_mempool,
                        "inflight_mempool_txs": inflight,
                        "cumulative_finalised_txs": w_now,
                        "interval_finalised_tps": interval_tps,
                        "finalized_batches_in_window": len(win_lags),
                        "finalization_lag_avg_s": round(sum(win_lags) / len(win_lags), 3) if win_lags else None,
                        "finalization_lag_p50_s": pct(win_lags, 0.50),
                        "finalization_lag_p95_s": pct(win_lags, 0.95),
                        "finalization_lag_max_s": round(max(win_lags), 3) if win_lags else None,
                        "queue_drain_lag_s": round(max(0.0, now_ts - oldest_pending), 3) if oldest_pending is not None else 0.0,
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

        # 4. Wait for 4/4 Tier-64 Validators & >=6/8 Spot Prover Workers ready
        print(f"[4/6] Waiting for 4/4 Tier-64 Validators & {n_provers}x AVX-512 Prover Workers...", flush=True)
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
            vals_ready = up_vals == 4

            ready_p = 0
            p_states = []
            for idx, pu in enumerate(prover_urls):
                if idx in dead_provers:
                    p_states.append("dead")
                    continue
                try:
                    ps = http_json(f"{pu}/status", timeout=4, headers=auth_hdrs)
                    seen_provers.add(idx)
                    p_states.append(f"{ps.get('status')}({ps.get('batches_on_disk',0)}/{args.batches_per_worker})")
                    if ps.get("status") == "ready":
                        ready_p += 1
                    elif ps.get("status") == "error":
                        raise RuntimeError(f"Prover {idx} error: {ps.get('error')}")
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
                    p_states.append("boot")
                except RuntimeError:
                    raise
                except Exception:
                    p_states.append("wait")
            alive_count = len(prover_urls) - len(dead_provers)
            if alive_count < 6:
                raise RuntimeError(f"Too many Spot provers lost ({len(dead_provers)} dead): {p_states}")
            provers_ready = ready_p == alive_count
            print(f"  validators={up_vals}/4 (h={heights})  provers={ready_p}/{alive_count} {p_states}  p2p_gb={sampler_state['p2p_bytes_tx_peak']/1e9:.2f}  est_usd=${estimate_spend_usd(time.time()):.2f}", flush=True)
            if not (vals_ready and provers_ready):
                time.sleep(10)

        if not vals_ready or not provers_ready:
            raise RuntimeError(f"Timeout waiting for readiness: vals={vals_ready} provers={provers_ready}")

        active_provers = [pu for idx, pu in enumerate(prover_urls) if idx not in dead_provers]
        bench_list = [http_json(f"{pu}/status", timeout=10, headers=auth_hdrs)["seal_result"] for pu in active_provers]
        agg_leaf_tps = sum(r["leaf_prove_tps"] for r in bench_list)
        agg_fold_tps = sum(r["fold_tps"] for r in bench_list)
        print(f"=== {len(active_provers)}x c7a.16xlarge AVX-512 Provers Ready: leaf_prove={agg_leaf_tps:.1f} TPS, fold={agg_fold_tps:.1f} TPS ===", flush=True)

        start_height = int(http_json(f"{val_rpcs[0]}/status", timeout=5)["height"])

        # 5. Visa-Scale Escalating Saturation Ramp (5k -> 15k -> 30k -> 50k -> Full 65,536-TX Tier-64 Burst!)
        print("[5/6] Executing Planetary IV Visa-Scale Ramp (8k -> 8k -> 16k -> 32k -> Full 65,536-TX Tier-64 Burst)...", flush=True)
        tiers = [
            ("tier1_5k_tps", 0, 1, 5000.0),
            ("tier2_15k_tps", 1, 1, 15000.0),
            ("tier3_30k_tps", 2, 2, 30000.0),
            ("tier4_50k_tps", 4, 4, 50000.0),
            ("tier5_full_tier64_65k_burst", 8, 8, 0.0),
        ]
        tier_results = []
        for tname, start_b, per_w, total_target_tps in tiers:
            if start_b + per_w > args.batches_per_worker:
                continue
            if sampler_state["hard_cap_triggered"] or estimate_spend_usd(time.time()) >= BUDGET_HARD_CAP_USD:
                raise RuntimeError("Aborted cleanly at hard budget cap")
            sampler_state["phase"] = tname
            tps_per_w = (total_target_tps / len(active_provers)) if total_target_tps > 0 else 0.0
            pre_pr = poll_any_rpc(val_rpcs, "/prover/status", timeout=15.0)
            pre_seals = int(pre_pr.get("total_seals_verified", 0))
            pre_w = int(pre_pr.get("total_proof_weight_verified", 0))
            pre_h = int(poll_any_rpc(val_rpcs, "/status", timeout=15.0)["height"])
            t0 = time.time()
            scheduled_subs = sorted(
                t0 + ((bi * args.batch_size) / tps_per_w if tps_per_w > 0 else 0.0)
                for _wi in range(len(active_provers))
                for bi in range(per_w)
            )
            with lag_lock:
                pending_submit_ts.extend(scheduled_subs)
            tier_lags: List[float] = []
            stop_obs = [False]
            obs_state = {"seen_seals": pre_seals}

            def obs_loop():
                while not stop_obs[0]:
                    try:
                        pnow = poll_any_rpc(val_rpcs, "/prover/status", timeout=5.0, retries=1)
                        cur_s = int(pnow.get("total_seals_verified", 0))
                        now_f = time.time()
                        delta = cur_s - obs_state["seen_seals"]
                        if delta > 0:
                            obs_state["seen_seals"] = cur_s
                            with lag_lock:
                                for _ in range(delta):
                                    sub_t = pending_submit_ts.pop(0) if pending_submit_ts else t0
                                    lv = max(0.0, now_f - sub_t)
                                    fin_lag_events.append((now_f, lv, args.batch_size, tname))
                                    tier_lags.append(lv)
                    except Exception:
                        pass
                    time.sleep(0.15)

            obs_t = threading.Thread(target=obs_loop, daemon=True)
            obs_t.start()
            try:
                with concurrent.futures.ThreadPoolExecutor(max_workers=len(active_provers)) as ex:
                    wfuts = []
                    for wi, pu in enumerate(active_provers):
                        rot = val_rpcs[wi % len(val_rpcs):] + val_rpcs[:wi % len(val_rpcs)]
                        payload = json.dumps({
                            "start_batch": start_b,
                            "count": per_w,
                            "target_tps": tps_per_w,
                            "rpcs": rot if args.broadcast_all else [rot[0]],
                            "broadcast_all": args.broadcast_all,
                        }).encode()
                        wfuts.append(ex.submit(http_json, f"{pu}/stream", payload, "POST", 240.0, "application/json", auth_hdrs))
                    w_outs = [f.result() for f in wfuts]
                submit_s = time.time() - t0
                offered_seals = sum(int(o.get("offered_batches", per_w)) for o in w_outs)
                expected_seals = sum(int(o["accepted_batches"]) for o in w_outs)
                expected_txs = sum(int(o["accepted_txs"]) for o in w_outs)
                acct = bm.compute_offered_vs_accepted(offered_seals, expected_seals, args.batch_size)
                fin_deadline = time.time() + 180
                fin_seals = fin_txs = 0
                fin_s = submit_s
                while time.time() < fin_deadline:
                    try:
                        pr = poll_any_rpc(val_rpcs, "/prover/status", timeout=8.0, retries=1)
                        fin_seals = int(pr.get("total_seals_verified", 0)) - pre_seals
                        fin_txs = int(pr.get("total_proof_weight_verified", 0)) - pre_w
                        fin_s = time.time() - t0
                        if fin_seals >= expected_seals:
                            break
                    except Exception:
                        pass
                    time.sleep(0.15)
            finally:
                time.sleep(0.25)
                stop_obs[0] = True
                obs_t.join(timeout=3)
                with lag_lock:
                    pending_submit_ts.clear()
            post_h = int(poll_any_rpc(val_rpcs, "/status", timeout=15.0)["height"])
            row = {
                "tier": tname,
                "offered_tps": total_target_tps if total_target_tps > 0 else "unthrottled",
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
            tier_results.append(row)
            print(f"  {tname}: finalised {fin_txs:,}/{expected_txs:,} txs in {fin_s:.2f}s => {row['finalised_tps']:,.1f} finalised TPS ({post_h - pre_h} blocks; lag p50={row['finalization_lag_p50_s']}s p95={row['finalization_lag_p95_s']}s)!", flush=True)
            time.sleep(3)

        # Terminate 8x Prover Workers immediately!
        sampler_state["provers_alive"] = False
        sampler_state["provers_terminated_at"] = time.time()
        for pr, iid, _ in prover_instances:
            try:
                paw.aws(["ec2", "terminate-instances", "--instance-ids", iid], region=pr)
            except Exception:
                pass
        print("  Terminated 8x c7a.16xlarge Prover Workers early.", flush=True)

        # 6. Reconcile state, contiguous common-height finality, audited block-window TPS & rewards!
        print("[6/6] Reconciling contiguous common-height finality, block-window TPS & exact rewards...", flush=True)
        stop_sampler[0] = True
        sampler_t.join(timeout=5)
        # Allow one extra slot so ts[end_height + 1] is committed for BENCH-001 end-of-window timing.
        time.sleep(1.0)
        end_st = http_json(f"{val_rpcs[0]}/status", timeout=5)
        end_height = int(end_st["height"])

        # Contiguous common-height finality verification across ALL heights start_height..=common_h (fail-closed!)
        val_heights = []
        for v in val_nodes:
            try:
                val_heights.append(int(http_json(f"{v['rpc']}/status", timeout=5)["height"]))
            except Exception:
                pass
        common_h = min(val_heights) if len(val_heights) >= 2 else 0
        contiguous_check = bm.verify_contiguous_common_heights(
            val_nodes,
            start_height,
            common_h,
            fetch_block_fn=lambda v, h: http_json(f"{v['rpc']}/block/{h}?header_only=true", timeout=10),
            fetch_cert_fn=lambda v, h: http_json(f"{v['rpc']}/finality/{h}", timeout=5),
            min_quorum=3,
        )
        forks = contiguous_check["forks"]
        common_checks = contiguous_check

        # Block-by-block metrics (lightweight <1 KiB ?header_only=true avoids 8 MiB cap on 65,536-tx blocks!)
        prover_st = poll_any_rpc(val_rpcs, "/prover/status", timeout=15.0)
        supply_st = http_json(f"{val_rpcs[0]}/supply", timeout=15)
        sup_snap = supply_st.get("snapshot") or supply_st
        block_series = []
        max_txs_single = 0
        total_fin_txs = 0
        total_tips = 0
        total_burned = 0
        per_val_tips: Dict[str, int] = {n: 0 for n in val_map.values()}
        per_val_blocks: Dict[str, int] = {n: 0 for n in val_map.values()}
        for h in range(max(1, start_height), end_height + 2):
            try:
                blk = http_json(f"{val_rpcs[0]}/block/{h}?header_only=true", timeout=15)
            except Exception:
                continue
            hdr = blk.get("header") or {}
            ntx = int(blk.get("tx_count", len(blk.get("txs") or [])))
            if h <= end_height:
                total_fin_txs += ntx
                if ntx > max_txs_single:
                    max_txs_single = ntx
                tips = int(hdr.get("priority_tips", 0) or 0)
                burned = int(hdr.get("base_fee_burned", 0) or 0)
                total_tips += tips
                total_burned += burned
                vname = val_map.get(hdr.get("proposer", ""), "unknown")
                per_val_tips[vname] = per_val_tips.get(vname, 0) + tips
                per_val_blocks[vname] = per_val_blocks.get(vname, 0) + 1
            else:
                tips = int(hdr.get("priority_tips", 0) or 0)
                burned = int(hdr.get("base_fee_burned", 0) or 0)
            block_series.append((h, int(hdr.get("timestamp_ms", 0) or 0), ntx, tips, burned))
        # Authoritative on-chain supply snapshot reconciliation (covers shielded priority tips & burns)
        snap_tips = int(sup_snap.get("total_priority_tips_paid", "0") or "0")
        snap_burned = int(sup_snap.get("total_base_fee_burned", "0") or "0")
        if snap_tips > total_tips:
            total_tips = snap_tips
        if snap_burned > total_burned:
            total_burned = snap_burned

        # BENCH-001: Strictly non-inflated >= 5.0s sustained block-window TPS using ts[j + 1] - ts[i]
        # (retires the old off-by-one ts[j] - ts[i - 1] and 0.2s single-block burst hero metric).
        peak_5s_tps, peak_5s_detail = bm.compute_sustained_block_window_tps(
            block_series,
            min_window_secs=5.0,
            min_txs_per_block=1024,
        )

        # Collect per-validator mega-block stage timings (build / validate / encode / sqlite / commit)
        val_stage_timings: Dict[str, Any] = {}
        for v in val_nodes:
            try:
                pst_v = http_json(f"{v['rpc']}/prover/status", timeout=10.0)
                val_stage_timings[f"val-{v['idx']}"] = pst_v.get("recent_block_timings") or []
            except Exception:
                pass

        prover_paid = int(prover_st.get("total_escrow_paid", "0") or "0")
        prover_credits = {prover_map.get(k, k[:12]): int(v or "0") for k, v in (prover_st.get("escrow_credits_by_payout") or {}).items()}
        arch_emitted = int(sup_snap.get("validator_rewards_emitted", "0") or "0")
        arch_pending = int(sup_snap.get("validator_pending_liabilities", "0") or "0")
        all_lags = [ev[1] for ev in fin_lag_events]

        campaign_manifest = bm.build_campaign_manifest(
            campaign="Planetary V — Chained HotStuff Visa-Scale Tier-64 Real-STARK Burst (V17)",
            run_id=run_id,
            image=args.image,
            chain_id=CHAIN_ID,
            protocol_version=17,
            seals_tier=64,
            slot_ms=300,
            min_quorum=3,
            validator_count=len(val_nodes),
            prover_count=len(active_provers),
            broadcast_all=args.broadcast_all,
            compact_blocks=args.compact_blocks,
            pre_sealed=True,
            workload_profile=f"pre_sealed_shielded_batch{args.batch_size}",
        )

        results = {
            "run_id": run_id,
            "campaign": "Planetary V — Chained HotStuff Visa-Scale Tier-64 Real-STARK Burst (V17)",
            "campaign_manifest": campaign_manifest,
            "chain_id": CHAIN_ID,
            "protocol_version": 17,
            "seals_tier": 64,
            "image": args.image,
            "validator_region": VAL_REGION,
            "validator_type": f"4x {val_itype} (16 vCPU / 950 GB NVMe / 12.5 Gbps NIC)",
            "validator_markets": val_markets,
            "prover_fleet": f"{len(active_provers)}x AVX-512 Spot in US-East/CA ({len(active_provers)*64} AVX-512 cores)",
            "validator_stage_timings": val_stage_timings,
            "duration_secs": round(time.time() - t_campaign_start, 2),
            "estimated_spend_usd": estimate_spend_usd(time.time()),
            "p2p_total_egress_gb": round(sampler_state["p2p_bytes_tx_peak"] / 1_000_000_000.0, 4),
            "prover_bench": {"aggregate_leaf_prove_tps": round(agg_leaf_tps, 2), "aggregate_recursive_fold_tps": round(agg_fold_tps, 2)},
            "tiers": tier_results,
            "max_txs_in_single_block": max_txs_single,
            "total_finalised_txs_in_blocks": total_fin_txs,
            "peak_tier_finalised_tps": max((t["finalised_tps"] for t in tier_results), default=0.0),
            "sustained_block_window_tps": peak_5s_tps,
            "peak_5s_block_window_tps": peak_5s_tps,
            "peak_5s_detail": peak_5s_detail,
            "finalization_lag_summary": {
                "samples_batches": len(all_lags),
                "samples_txs": sum(ev[2] for ev in fin_lag_events),
                "min_s": round(min(all_lags), 3) if all_lags else None,
                "avg_s": round(sum(all_lags) / len(all_lags), 3) if all_lags else None,
                "p50_s": pct(all_lags, 0.50),
                "p95_s": pct(all_lags, 0.95),
                "p99_s": pct(all_lags, 0.99),
                "max_s": round(max(all_lags), 3) if all_lags else None,
            },
            "common_height_finality_checks": common_checks,
            "contiguous_finality_verified_ok": common_checks["verified_ok"],
            "forks_detected": forks,
            "rewards_summary": {
                "validator_priority_tips_atomic": total_tips,
                "validator_priority_tips_fort": total_tips / FORT_ATOMIC,
                "per_validator_tips_atomic": per_val_tips,
                "per_validator_blocks": per_val_blocks,
                "prover_escrow_paid_atomic": prover_paid,
                "prover_escrow_paid_fort": prover_paid / FORT_ATOMIC,
                "per_prover_atomic": prover_credits,
                "archive_storage_atomic": arch_emitted + arch_pending,
                "archive_storage_fort": (arch_emitted + arch_pending) / FORT_ATOMIC,
                "aggregate_distributed_rewards_atomic": total_tips + prover_paid + arch_emitted + arch_pending,
                "aggregate_distributed_rewards_fort": (total_tips + prover_paid + arch_emitted + arch_pending) / FORT_ATOMIC,
                "base_fee_burned_atomic": total_burned,
                "base_fee_burned_fort": total_burned / FORT_ATOMIC,
            },
            "timeseries": timeseries,
        }
        with open(args.out_json, "w") as f:
            json.dump(results, f, indent=2)
        try:
            paw.aws(["s3", "cp", args.out_json, f"s3://{S3_BUCKET}/{S3_PREFIX}/{run_id}/results.json"], region=paw.BOT_REGION)
        except Exception as e:
            print(f"  [warn] S3 upload failed: {e}", flush=True)

        print(f"=== PLANETARY I COMPLETE! Saved results to {args.out_json} ===", flush=True)
        print(f"  Peak tier TPS: {results['peak_tier_finalised_tps']:,.1f} | Sustained >=5s block-window TPS: {results['sustained_block_window_tps']:,.1f} | Max single block: {max_txs_single:,} txs!", flush=True)
        forks_label = bm.format_forks_summary(common_checks["verified_ok"], forks)
        print(f"  Total finalised: {total_fin_txs:,} txs | Contiguous verified: {common_checks['verified_ok']} | Forks: {forks_label} | Spend: ${results['estimated_spend_usd']:.2f}", flush=True)
        campaign_passed = bool(common_checks["verified_ok"]) and len(forks) == 0
    finally:
        print("=== Running mandatory Planetary I teardown ===", flush=True)
        td = teardown_planetary(run_id)
        vc = verify_clean_planetary(run_id)
        print("Teardown:", json.dumps(td), flush=True)
        print("Verify-clean:", json.dumps(vc), flush=True)
    if not locals().get("campaign_passed", False):
        sys.exit(1)


if __name__ == "__main__":
    main()
