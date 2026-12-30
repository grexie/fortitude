#!/usr/bin/env python3
"""
Deploy the Fortitude v0.9.0 (Protocol V17) 4-Hour Global Ephemeral Chaos & Adversarial Testnet:
  - 250,000 individual shielded genesis accounts (10 FORT each = 10^19 atomic units)
  - 3 root validator nodes (--role validator) in eu-west-1 (with ephemeral EIPs for stable P2P across restarts)
  - 3 regional RPC nodes (--role rpc) in each of 10 global AWS regions outside eu-west-1 (30 regional nodes)
  - 1 Bot controller in eu-west-1 running tools/chaos_4h/bot.py for all 8 phases (4 hours)
  - 10-minute S3 bucket status reports -> s3://<bucket>/chaos-4h-logs/<run_id>/bucket-YYYYMMDD-HHMM.json
  - Hard defense-in-depth automatic teardown at 4h (bot teardown + on-instance 4h15m self-poweroff -> terminate)
"""

import argparse
import concurrent.futures
import datetime
import json
import os
import secrets
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bench_metrics as bm

IMAGE = os.environ.get("CHAOS_IMAGE", "ghcr.io/grexie/fortitude:v0.9.0")
S3_BUCKET = os.environ.get("CHAOS_S3_BUCKET", "fortitude-chaos-logs")
S3_PREFIX = os.environ.get("CHAOS_S3_PREFIX", "chaos-4h-logs")
CHAIN_ID = int(os.environ.get("CHAOS_CHAIN_ID", "431401"))
BULK_ACCOUNTS = int(os.environ.get("CHAOS_BULK_ACCOUNTS", "250000"))
BULK_AMOUNT = int(os.environ.get("CHAOS_BULK_AMOUNT", "10000000000000000000"))
DURATION_SECS = int(os.environ.get("CHAOS_DURATION_SECS", str(4 * 3600)))
ROOT_REGION = "eu-west-1"
GLOBAL_REGIONS = [
    "us-east-1",
    "us-west-2",
    "eu-central-1",
    "eu-north-1",
    "ap-south-1",
    "ap-southeast-1",
    "ap-southeast-2",
    "ap-northeast-1",
    "ca-central-1",
    "sa-east-1",
]
FORT_LOCAL_BIN = os.environ.get("FORT_LOCAL_BIN", "/Users/tim/src/grexie/fort/target/release/fort")
REPO_CHAOS_DIR = "/Users/tim/src/grexie/fort/tools/chaos_4h"


def aws(args, region=None, parse_json=False):
    cmd = ["aws"]
    if region:
        cmd += ["--region", region]
    cmd += args
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"aws {' '.join(args)} (region={region}) failed: {res.stderr.strip()}")
    out = res.stdout.strip()
    return json.loads(out) if parse_json and out else out


def derive_validator_address(seed_hex: str) -> str:
    """Start local fort briefly writing to a temp log file to read its deterministic fort1... validator address."""
    import re
    with tempfile.TemporaryDirectory() as td:
        db = os.path.join(td, "probe.sqlite")
        log_path = os.path.join(td, "fort.log")
        env = os.environ.copy()
        env["FORT_VALIDATOR_SEED_HEX"] = seed_hex
        env["RUST_LOG"] = "info"
        with open(log_path, "w") as lf:
            proc = subprocess.Popen(
                [
                    FORT_LOCAL_BIN, "node",
                    "--role", "validator",
                    "--consensus", "poa",
                    "--chain-id", str(CHAIN_ID),
                    "--db", db,
                    "--bind", "127.0.0.1:0",
                    "--sync-bind", "127.0.0.1:0",
                ],
                env=env,
                stdout=lf,
                stderr=subprocess.STDOUT,
            )
            addr = None
            try:
                for _ in range(40):
                    time.sleep(0.2)
                    with open(log_path, "r", errors="replace") as rf:
                        txt = rf.read()
                    m = re.search(r"validator=(fort1[0-9a-z]{50,})", txt)
                    if m:
                        addr = m.group(1)
                        break
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
        if not addr:
            raise RuntimeError(f"Failed to derive validator address for seed {seed_hex[:8]}...")
        return addr


def ensure_region_infra(region: str, run_id: str, ingress_cidr: str):
    """Discover ARM64 Ubuntu 24.04 AMI, default VPC/subnet, and create tagged chaos Security Group."""
    ami = aws([
        "ssm", "get-parameter",
        "--name", "/aws/service/canonical/ubuntu/server/24.04/stable/current/arm64/hvm/ebs-gp3/ami-id",
        "--query", "Parameter.Value", "--output", "text",
    ], region=region)
    vpc_id = aws([
        "ec2", "describe-vpcs",
        "--filters", "Name=is-default,Values=true",
        "--query", "Vpcs[0].VpcId", "--output", "text",
    ], region=region)
    if not vpc_id or vpc_id == "None":
        vpc_id = aws([
            "ec2", "describe-vpcs",
            "--query", "Vpcs[0].VpcId", "--output", "text",
        ], region=region)
    subnet_id = aws([
        "ec2", "describe-subnets",
        "--filters", f"Name=vpc-id,Values={vpc_id}", "Name=map-public-ip-on-launch,Values=true",
        "--query", "Subnets[0].SubnetId", "--output", "text",
    ], region=region)
    if not subnet_id or subnet_id == "None":
        subnet_id = aws([
            "ec2", "describe-subnets",
            "--filters", f"Name=vpc-id,Values={vpc_id}",
            "--query", "Subnets[0].SubnetId", "--output", "text",
        ], region=region)

    sg_name = f"fort-chaos-4h-{run_id}"
    sg_id = aws([
        "ec2", "create-security-group",
        "--group-name", sg_name,
        "--description", f"Fortitude 4h global chaos testnet ({run_id})",
        "--vpc-id", vpc_id,
        "--tag-specifications", f"ResourceType=security-group,Tags=[{{Key=Project,Value=fortitude-chaos-4h}},{{Key=RunId,Value={run_id}}}]",
        "--query", "GroupId", "--output", "text",
    ], region=region)

    # BENCH-003: Default ephemeral SG ingress (RPC 8545, P2P 9665, metrics 9100) to the
    # orchestrator's public /32 CIDR (only widening to 0.0.0.0/0 with explicit --allow-world-cidr).
    aws([
        "ec2", "authorize-security-group-ingress", "--group-id", sg_id,
        "--ip-permissions", json.dumps([
            {"IpProtocol": "tcp", "FromPort": 8545, "ToPort": 8545, "IpRanges": [{"CidrIp": ingress_cidr}]},
            {"IpProtocol": "tcp", "FromPort": 9665, "ToPort": 9665, "IpRanges": [{"CidrIp": ingress_cidr}]},
            {"IpProtocol": "tcp", "FromPort": 9100, "ToPort": 9100, "IpRanges": [{"CidrIp": ingress_cidr}]},
        ]),
    ], region=region)

    # Replace default all-egress rule with explicit rules so Phase 5 partition can cleanly revoke/restore TCP 9665 egress!
    try:
        aws([
            "ec2", "revoke-security-group-egress", "--group-id", sg_id,
            "--ip-permissions", json.dumps([{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]),
        ], region=region)
        aws([
            "ec2", "authorize-security-group-egress", "--group-id", sg_id,
            "--ip-permissions", json.dumps([
                {"IpProtocol": "tcp", "FromPort": 80, "ToPort": 80, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
                {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
                {"IpProtocol": "udp", "FromPort": 53, "ToPort": 53, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
                {"IpProtocol": "tcp", "FromPort": 53, "ToPort": 53, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
                {"IpProtocol": "tcp", "FromPort": 8545, "ToPort": 8545, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
                {"IpProtocol": "tcp", "FromPort": 9665, "ToPort": 9665, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
            ]),
        ], region=region)
    except Exception as e:
        print(f"[warn] {region} SG egress customization: {e}", file=sys.stderr)

    return {"region": region, "ami": ami, "vpc_id": vpc_id, "subnet_id": subnet_id, "sg_id": sg_id}


def store_secret(secret_name: str, secret_value: str, run_id: str, region: str) -> str:
    """Persist sensitive validator/genesis seeds in AWS Secrets Manager (never in EC2 UserData)."""
    tags = json.dumps([
        {"Key": "Project", "Value": "fortitude-chaos-4h"},
        {"Key": "ChaosRunId", "Value": run_id},
    ])
    try:
        res = aws([
            "secretsmanager", "create-secret",
            "--name", secret_name,
            "--secret-string", secret_value,
            "--tags", tags,
            "--output", "json",
        ], region=region, parse_json=True)
        return res["ARN"]
    except RuntimeError:
        res = aws([
            "secretsmanager", "put-secret-value",
            "--secret-id", secret_name,
            "--secret-string", secret_value,
            "--output", "json",
        ], region=region, parse_json=True)
        return res["ARN"]


def make_root_userdata(
    idx,
    eip,
    other_eips,
    seed_secret_id,
    trusted_vals,
    bulk_seed_secret_id,
    secrets_region=ROOT_REGION,
):
    peers_csv = ",".join(f"{ip}:9665" for ip in other_eips)
    return f"""#!/bin/bash
set -euo pipefail
exec > /var/log/fort-root-init.log 2>&1

# Defense-in-depth hard self-termination at 4h15m (255m)
systemd-run --on-active=255m /sbin/poweroff || (sleep 15300 && /sbin/poweroff) &

export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y docker.io curl ca-certificates unzip
systemctl enable --now docker

if ! command -v aws >/dev/null 2>&1; then
  curl -fsSL "https://awscli.amazonaws.com/awscli-exe-linux-aarch64.zip" -o /tmp/awscliv2.zip
  unzip -q /tmp/awscliv2.zip -d /tmp && /tmp/aws/install && rm -rf /tmp/aws /tmp/awscliv2.zip
fi

mkdir -p /data /etc/fortitude
chown 65532:65532 /data

# Fetch validator and genesis seeds from Secrets Manager using the attached IAM Instance Profile
VAL_SEED=$(aws secretsmanager get-secret-value --region "{secrets_region}" --secret-id "{seed_secret_id}" --query SecretString --output text)
BULK_SEED=$(aws secretsmanager get-secret-value --region "{secrets_region}" --secret-id "{bulk_seed_secret_id}" --query SecretString --output text)
umask 077
cat << ENVEOF > /etc/fortitude/secrets.env
FORT_VALIDATOR_SEED_HEX=${{VAL_SEED}}
FORT_GENESIS_BULK_SEED_HEX=${{BULK_SEED}}
ENVEOF
chmod 600 /etc/fortitude/secrets.env
unset VAL_SEED BULK_SEED

docker pull "{IMAGE}"
docker rm -f fort-root || true
docker run -d --name fort-root --restart unless-stopped \
  --network host \
  --env-file /etc/fortitude/secrets.env \
  -v /data:/data \
  -e RUST_LOG=info \
  -e FORT_CHAIN_ID="{CHAIN_ID}" \
  -e FORT_CONSENSUS=bft \
  -e FORT_PROTOCOL_V17=true \
  -e FORT_TRUSTED_VALIDATORS="{trusted_vals}" \
  -e FORT_MIN_QUORUM=3 \
  -e FORT_SIGNAL_UPGRADE=17 \
  -e FORT_GENESIS_BULK_ACCOUNTS="{BULK_ACCOUNTS}" \
  -e FORT_GENESIS_BULK_AMOUNT="{BULK_AMOUNT}" \
  -e FORT_P2P_PEERS="{peers_csv}" \
  -e FORT_P2P_ADVERTISE="{eip}:9665" \
  -e FORT_P2P_MAX_FOLLOWER_PEERS=128 \
  -e FORT_P2P_MAX_PER_IP=16 \
  "{IMAGE}" \
  node --role validator --consensus bft --chain-id "{CHAIN_ID}" \
  --db /data/fort-chaos-{CHAIN_ID}.sqlite \
  --bind 127.0.0.1:8545 \
  --p2p-bind 0.0.0.0:9665 \
  --metrics-bind 127.0.0.1:9100 \
  --serve-history true \
  --slot-ms 500 \
  --bft-base-timeout-ms 2000 \
  --bft-max-timeout-ms 12000
"""


def make_regional_userdata(region, idx, root_eips, trusted_vals):
    peers_csv = ",".join(f"{ip}:9665" for ip in root_eips)
    return f"""#!/bin/bash
set -euo pipefail
exec > /var/log/fort-rpc-init.log 2>&1

# Defense-in-depth hard self-termination at 4h15m (255m)
systemd-run --on-active=255m /sbin/poweroff || (sleep 15300 && /sbin/poweroff) &

export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y docker.io curl ca-certificates
systemctl enable --now docker

mkdir -p /data
chown 65532:65532 /data

docker pull "{IMAGE}"
docker rm -f fort-rpc || true
docker run -d --name fort-rpc --restart unless-stopped \
  --network host \
  -v /data:/data \
  -e RUST_LOG=info \
  -e FORT_CHAIN_ID="{CHAIN_ID}" \
  -e FORT_CONSENSUS=bft \
  -e FORT_PROTOCOL_V17=true \
  -e FORT_TRUSTED_VALIDATORS="{trusted_vals}" \
  -e FORT_MIN_QUORUM=3 \
  -e FORT_P2P_PEERS="{peers_csv}" \
  -e FORT_P2P_SEEDS="{peers_csv}" \
  -e FORT_P2P_MAX_PER_IP=16 \
  "{IMAGE}" \
  node --role rpc --consensus bft --chain-id "{CHAIN_ID}" \
  --db /data/fort-chaos-rpc-{CHAIN_ID}.sqlite \
  --bind 0.0.0.0:8545 \
  --p2p-bind 0.0.0.0:9665 \
  --metrics-bind 0.0.0.0:9100 \
  --serve-history true \
  --min-quorum 3
"""


def make_bot_userdata(run_id, bundle_s3_prefix):
    return f"""#!/bin/bash
set -euo pipefail
exec > /var/log/fort-bot-init.log 2>&1

# Defense-in-depth hard self-termination at 4h20m (260m)
systemd-run --on-active=260m /sbin/poweroff || (sleep 15600 && /sbin/poweroff) &

export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y docker.io python3 curl unzip ca-certificates
systemctl enable --now docker

curl -fsSL "https://awscli.amazonaws.com/awscli-exe-linux-aarch64.zip" -o /tmp/awscliv2.zip
unzip -q /tmp/awscliv2.zip -d /tmp && /tmp/aws/install && rm -rf /tmp/aws /tmp/awscliv2.zip

mkdir -p /opt/fort-chaos/contracts /etc/fort-chaos
# Uses EC2 IAM Instance Profile credentials automatically (zero static AWS keys in UserData)
cat << 'ENVEOF' > /etc/fort-chaos/aws.env
AWS_DEFAULT_REGION=eu-west-2
CHAOS_RUN_ID={run_id}
CHAOS_S3_BUCKET={S3_BUCKET}
CHAOS_S3_PREFIX={S3_PREFIX}
CHAOS_DURATION_SECS={DURATION_SECS}
CHAOS_REPORT_INTERVAL_SECS=600
CHAOS_TOPOLOGY_JSON=/opt/fort-chaos/topology.json
CHAOS_CONTRACTS_DIR=/opt/fort-chaos/contracts
FORT_BIN=/usr/local/bin/fort
FORC_BIN=/usr/local/bin/forc
ENVEOF
chmod 600 /etc/fort-chaos/aws.env

set -a && source /etc/fort-chaos/aws.env && set +a

# Extract fort & forc binaries from official v0.9.0 multi-arch image
docker pull "{IMAGE}"
CID=$(docker create "{IMAGE}")
docker cp "$CID:/usr/local/bin/fort" /usr/local/bin/fort
docker cp "$CID:/usr/local/bin/forc" /usr/local/bin/forc
docker rm "$CID"
chmod +x /usr/local/bin/fort /usr/local/bin/forc

# Download bot script, topology.json, and compiled chaos contracts from S3
aws s3 cp "{bundle_s3_prefix}/bot.py" /opt/fort-chaos/bot.py --region eu-west-2
aws s3 cp "{bundle_s3_prefix}/topology.json" /opt/fort-chaos/topology.json --region eu-west-2
aws s3 cp "{bundle_s3_prefix}/contracts/counter.wasm" /opt/fort-chaos/contracts/counter.wasm --region eu-west-2
aws s3 cp "{bundle_s3_prefix}/contracts/hostile_oog.wasm" /opt/fort-chaos/contracts/hostile_oog.wasm --region eu-west-2
aws s3 cp "{bundle_s3_prefix}/contracts/hostile_trap.wasm" /opt/fort-chaos/contracts/hostile_trap.wasm --region eu-west-2

# Wait briefly so roots finish 250k genesis seeding & regional nodes cold-sync before phase 1 starts
sleep 45

cat << 'SVCEOF' > /etc/systemd/system/fort-chaos-bot.service
[Unit]
Description=Fortitude v0.9.0 4h Global Chaos & Adversarial Bot
After=network-online.target docker.service

[Service]
Type=simple
EnvironmentFile=/etc/fort-chaos/aws.env
ExecStart=/usr/bin/python3 -u /opt/fort-chaos/bot.py
StandardOutput=append:/var/log/fort-chaos-bot.log
StandardError=append:/var/log/fort-chaos-bot.log
Restart=no

[Install]
WantedBy=multi-user.target
SVCEOF

systemctl daemon-reload
systemctl enable --now fort-chaos-bot.service
"""


def launch_instance(region, ami, itype, subnet_id, sg_id, name, run_id, role, userdata_str, disk_gb=30, iam_profile=None):
    with tempfile.NamedTemporaryFile("w", suffix=".sh", delete=False) as tf:
        tf.write(userdata_str)
        ud_path = tf.name
    try:
        cmd = [
            "ec2", "run-instances",
            "--image-id", ami,
            "--instance-type", itype,
            "--subnet-id", subnet_id,
            "--security-group-ids", sg_id,
            "--associate-public-ip-address",
            "--instance-initiated-shutdown-behavior", "terminate",
            "--block-device-mappings", json.dumps([{"DeviceName": "/dev/sda1", "Ebs": {"VolumeSize": disk_gb, "VolumeType": "gp3", "DeleteOnTermination": True}}]),
            "--tag-specifications", f"ResourceType=instance,Tags=[{{Key=Name,Value={name}}},{{Key=Project,Value=fortitude-chaos-4h}},{{Key=RunId,Value={run_id}}},{{Key=Role,Value={role}}}]",
            "--user-data", f"file://{ud_path}",
            "--query", "Instances[0].InstanceId", "--output", "text",
        ]
        if iam_profile:
            cmd += ["--iam-instance-profile", f"Name={iam_profile}"]
        iid = aws(cmd, region=region)
        return iid
    finally:
        os.unlink(ud_path)


def wait_public_ip(region, iid):
    for _ in range(30):
        ip = aws([
            "ec2", "describe-instances", "--instance-ids", iid,
            "--query", "Reservations[0].Instances[0].PublicIpAddress", "--output", "text",
        ], region=region)
        if ip and ip != "None":
            return ip
        time.sleep(2)
    raise RuntimeError(f"Timed out waiting for public IP on {region}/{iid}")


def main():
    ap = argparse.ArgumentParser(description="Fortitude 4h Global Ephemeral Chaos Testnet Deployer")
    ap.add_argument("--ingress-cidr", default=None, help="Explicit SG ingress CIDR (default: orchestrator public /32)")
    ap.add_argument(
        "--iam-profile",
        default=os.environ.get("CHAOS_IAM_PROFILE"),
        help="IAM Instance Profile name for EC2 nodes/bot to access Secrets Manager & S3 without static AWS keys.",
    )
    ap.add_argument(
        "--allow-world-cidr",
        action="store_true",
        default=False,
        help="Explicit opt-in to widen ephemeral EC2 SG ingress to 0.0.0.0/0 (BENCH-003).",
    )
    args = ap.parse_args()
    if not args.iam_profile:
        raise SystemExit("--iam-profile or CHAOS_IAM_PROFILE is required (AWS-006: no static AWS keys in UserData)")

    ingress_cidr = bm.resolve_ingress_cidr(
        allow_world_cidr=args.allow_world_cidr,
        explicit_cidr=args.ingress_cidr,
    )
    run_id = os.environ.get("CHAOS_RUN_ID", datetime.datetime.utcnow().strftime("run-%Y%m%dT%H%M%SZ"))
    bulk_seed_hex = os.environ.get("CHAOS_BULK_SEED_HEX", secrets.token_hex(32))
    print(f"=== Fortitude v0.9.0 4h Global Chaos Deployment: {run_id} (ingress={ingress_cidr}) ===")
    print(f"Chain ID: {CHAIN_ID} | Bulk Accounts: {BULK_ACCOUNTS} x 10 FORT | Image: {IMAGE}")

    # 1. Generate 3 deterministic root validator seeds, derive fort1... addresses, and store seeds in Secrets Manager
    root_seeds = [secrets.token_hex(32) for _ in range(3)]
    root_addrs = [derive_validator_address(s) for s in root_seeds]
    trusted_vals = ",".join(root_addrs)
    bulk_seed_secret_arn = store_secret(f"fortitude/chaos/{run_id}/bulk-seed", bulk_seed_hex, run_id, ROOT_REGION)
    root_seed_secret_arns = [
        store_secret(f"fortitude/chaos/{run_id}/root-{i+1}-seed", s, run_id, ROOT_REGION)
        for i, s in enumerate(root_seeds)
    ]
    print("Root validators:", root_addrs)

    # 2. Provision VPC/SG/AMI across eu-west-1 + 10 global regions in parallel!
    all_regions = [ROOT_REGION] + GLOBAL_REGIONS
    region_infra = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=11) as ex:
        futs = {ex.submit(ensure_region_infra, r, run_id, ingress_cidr): r for r in all_regions}
        for f in concurrent.futures.as_completed(futs):
            r = futs[f]
            try:
                region_infra[r] = f.result()
                print(f"  [infra ok] {r}: ami={region_infra[r]['ami']} sg={region_infra[r]['sg_id']}")
            except Exception as e:
                print(f"  [infra skip] {r}: {e}", file=sys.stderr)

    if ROOT_REGION not in region_infra:
        raise RuntimeError("Root region eu-west-1 infrastructure setup failed!")

    # 3. Allocate 3 ephemeral EIPs in eu-west-1 so root P2P seeds remain stable across stop/start!
    root_eips = []
    root_allocs = []
    for i in range(3):
        alloc = aws([
            "ec2", "allocate-address", "--domain", "vpc",
            "--tag-specifications", f"ResourceType=elastic-ip,Tags=[{{Key=Project,Value=fortitude-chaos-4h}},{{Key=RunId,Value={run_id}}},{{Key=Name,Value=fort-chaos-root-{i+1}}}]",
            "--output", "json",
        ], region=ROOT_REGION, parse_json=True)
        root_eips.append(alloc["PublicIp"])
        root_allocs.append(alloc["AllocationId"])
    print("Root EIPs (eu-west-1):", root_eips)

    # 4. Launch 3 root validator nodes (--role validator) in eu-west-1 with IAM Instance Profile + Secrets Manager
    r_inf = region_infra[ROOT_REGION]
    root_nodes = []
    for i in range(3):
        other_eips = [ip for j, ip in enumerate(root_eips) if j != i]
        ud = make_root_userdata(
            i + 1, root_eips[i], other_eips,
            root_seed_secret_arns[i], trusted_vals, bulk_seed_secret_arn,
            secrets_region=ROOT_REGION,
        )
        iid = launch_instance(
            ROOT_REGION, r_inf["ami"], "c7g.xlarge", r_inf["subnet_id"], r_inf["sg_id"],
            f"fort-chaos-root-{i+1}", run_id, "validator", ud, disk_gb=40, iam_profile=args.iam_profile,
        )
        root_nodes.append({
            "name": f"root-{i+1}",
            "region": ROOT_REGION,
            "role": "root",
            "instance_id": iid,
            "public_ip": root_eips[i],
            "rpc_url": f"http://{root_eips[i]}:8545",
            "validator_address": root_addrs[i],
        })
        print(f"  Launched root-{i+1} ({iid}) -> will bind EIP {root_eips[i]}")

    # Wait for root instances running & associate EIPs
    aws(["ec2", "wait", "instance-running", "--instance-ids"] + [n["instance_id"] for n in root_nodes], region=ROOT_REGION)
    for i, n in enumerate(root_nodes):
        aws([
            "ec2", "associate-address",
            "--instance-id", n["instance_id"],
            "--allocation-id", root_allocs[i],
        ], region=ROOT_REGION)
    print("All 3 root EIPs associated cleanly!")

    # 5. Launch 3 regional RPC nodes in each of up to 10 global regions in parallel!
    active_global_regions = [r for r in GLOBAL_REGIONS if r in region_infra][:10]
    regional_nodes = []

    def launch_region_trio(reg):
        inf = region_infra[reg]
        nodes = []
        for idx in range(1, 4):
            ud = make_regional_userdata(reg, idx, root_eips, trusted_vals)
            try:
                iid = launch_instance(
                    reg, inf["ami"], "t4g.medium", inf["subnet_id"], inf["sg_id"],
                    f"fort-chaos-{reg}-{idx}", run_id, "regional", ud, disk_gb=25,
                )
                nodes.append((reg, idx, iid))
            except Exception as e:
                print(f"  [regional partial] {reg} node {idx}: {str(e)[:140]}", file=sys.stderr)
                break
        out = []
        for reg_, idx_, iid_ in nodes:
            ip = wait_public_ip(reg_, iid_)
            out.append({
                "name": f"{reg_}-rpc-{idx_}",
                "region": reg_,
                "role": "regional",
                "instance_id": iid_,
                "public_ip": ip,
                "rpc_url": f"http://{ip}:8545",
            })
        return out

    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
        futs = {ex.submit(launch_region_trio, r): r for r in active_global_regions}
        for f in concurrent.futures.as_completed(futs):
            r = futs[f]
            try:
                res_nodes = f.result()
                regional_nodes.extend(res_nodes)
                print(f"  [regional ok] {r}: launched {len(res_nodes)} RPC nodes")
            except Exception as e:
                print(f"  [regional err] {r}: {e}", file=sys.stderr)

    # 6. Upload topology.json + bot.py + compiled contracts to S3 bundle, then launch eu-west-1 Bot controller!
    topology = {
        "run_id": run_id,
        "chain_id": CHAIN_ID,
        "bulk_accounts": BULK_ACCOUNTS,
        "bulk_amount": BULK_AMOUNT,
        "bulk_seed_secret_arn": bulk_seed_secret_arn,
        "trusted_validators": root_addrs,
        "root_nodes": root_nodes,
        "regional_nodes": regional_nodes,
        "region_security_groups": {r: inf["sg_id"] for r, inf in region_infra.items()},
        "root_eip_allocations": root_allocs,
        "bot_region": ROOT_REGION,
        "bot_instance_id": None,
        "s3_logs_prefix": f"s3://{S3_BUCKET}/{S3_PREFIX}/{run_id}/",
    }

    bundle_s3 = f"s3://{S3_BUCKET}/chaos-4h-bundle/{run_id}"
    topo_local = f"/tmp/chaos-topology-{run_id}.json"
    with open(topo_local, "w") as f:
        json.dump(topology, f, indent=2)

    aws(["s3", "cp", f"{REPO_CHAOS_DIR}/bot.py", f"{bundle_s3}/bot.py"], region="eu-west-2")
    for cname in ("counter.wasm", "hostile_oog.wasm", "hostile_trap.wasm"):
        aws(["s3", "cp", f"{REPO_CHAOS_DIR}/contracts/{cname}", f"{bundle_s3}/contracts/{cname}"], region="eu-west-2")
    aws(["s3", "cp", topo_local, f"{bundle_s3}/topology.json"], region="eu-west-2")

    bot_ud = make_bot_userdata(run_id, bundle_s3)
    bot_iid = launch_instance(
        ROOT_REGION, r_inf["ami"], "c7g.2xlarge", r_inf["subnet_id"], r_inf["sg_id"],
        f"fort-chaos-bot-{run_id}", run_id, "bot", bot_ud, disk_gb=30, iam_profile=args.iam_profile,
    )
    bot_ip = wait_public_ip(ROOT_REGION, bot_iid)
    topology["bot_instance_id"] = bot_iid
    topology["bot_public_ip"] = bot_ip
    with open(topo_local, "w") as f:
        json.dump(topology, f, indent=2)
    # Re-upload topology.json with bot_instance_id populated (bot sleeps 45s after pulling or pulls after bot launch)
    aws(["s3", "cp", topo_local, f"{bundle_s3}/topology.json"], region="eu-west-2")

    print("\n=== DEPLOYMENT SUMMARY ===")
    print(json.dumps({
        "run_id": run_id,
        "chain_id": CHAIN_ID,
        "bulk_accounts": BULK_ACCOUNTS,
        "root_nodes": len(root_nodes),
        "regional_nodes": len(regional_nodes),
        "regions": sorted(list({n["region"] for n in regional_nodes})),
        "bot_instance_id": bot_iid,
        "bot_public_ip": bot_ip,
        "s3_logs_prefix": topology["s3_logs_prefix"],
        "topology_file": topo_local,
    }, indent=2))


if __name__ == "__main__":
    main()
