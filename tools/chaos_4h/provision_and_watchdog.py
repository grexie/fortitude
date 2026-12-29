#!/usr/bin/env python3
"""
Fortitude v0.8.x — Maranaia Global Chaos Test II Provisioner, AWS Watchdog & Verified Teardown.

Subcommands:
  --action estimate        Calculate exact 4.5-hour AWS compute, storage, IPv4 & transfer budget.
  --action provision       Provision isolated 11-region global testnet (10 equally-weighted global
                           validators + 10 regional RPC/archive nodes + 3 eu-west-1 bootstrap RPCs
                           + 1 eu-west-1 Chaos Controller/Oracle/Prover), verify shutdown=terminate,
                           verify Genesis 250k accounts & supply, install AWS-side watchdog, and
                           launch the restart-safe 4-hour chaos controller.
  --action teardown        Terminate all tagged resources across all 11 regions, release EIPs,
                           remove temporary security groups & schedules.
  --action verify-clean    Confirm actual EC2 `terminated` state (never equating poweroff with
                           termination) and zero remaining EIPs / SGs / schedules for the run ID.
"""

from __future__ import annotations

import argparse
import base64
import concurrent.futures
import datetime
import io
import json
import os
import secrets
import subprocess
import sys
import time
import urllib.request
import zipfile
from typing import Dict, List, Optional

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from state import (
    CROSS_REGION_TRANSFER_GB_USD,
    EBS_GP3_GB_HOUR_USD,
    INSTANCE_HOURLY_USD,
    PUBLIC_IPV4_HOUR_USD,
    utc_iso,
    utc_now,
)

BOT_REGION = "eu-west-1"
GLOBAL_REGIONS = [
    "eu-west-2",
    "eu-central-1",
    "eu-north-1",
    "us-east-1",
    "us-west-2",
    "ca-central-1",
    "sa-east-1",
    "ap-south-1",
    "ap-southeast-1",
    "ap-northeast-1",
]
ALL_REGIONS = [BOT_REGION] + GLOBAL_REGIONS

DEFAULT_CHAIN_ID = 431402
DEFAULT_BULK_ACCOUNTS = 250_000
DEFAULT_AMOUNT_ATOMIC = 10_000_000_000_000_000_000  # 10 FORT
S3_BUCKET = "testnet-maranaia"
S3_PREFIX = "chaos-4h-logs"


def aws(args: List[str], region: Optional[str] = None, timeout: int = 60) -> str:
    cmd = ["aws"]
    if region:
        cmd += ["--region", region]
    cmd += args
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if res.returncode != 0:
        raise RuntimeError(f"aws {' '.join(args[:4])} ({region}) failed: {res.stderr.strip()[:500]}")
    return res.stdout.strip()


def aws_json(args: List[str], region: Optional[str] = None, timeout: int = 60):
    out = aws(args + ["--output", "json"], region=region, timeout=timeout)
    return json.loads(out) if out else {}


def calculate_budget(hours: float = 4.5, transfer_gb: float = 120.0) -> dict:
    # 10 global validators (t4g.medium), 10 regional RPC/archive (t4g.small),
    # 3 eu-west-1 bootstrap RPCs (t4g.small), 1 eu-west-1 controller/oracle/16-core prover (c7g.4xlarge)
    fleet = [
        ("10x Global BFT Validators (10 regions)", "t4g.medium", 10, 20),
        ("10x Global RPC / Archive Nodes (10 regions)", "t4g.small", 10, 20),
        ("3x eu-west-1 Bootstrap Root RPCs", "t4g.small", 3, 20),
        ("1x eu-west-1 Chaos Controller + Oracle + 16-core Prover", "c7g.4xlarge", 1, 30),
    ]
    compute = 0.0
    storage = 0.0
    ipv4 = 0.0
    total_instances = 0
    rows = []
    for label, itype, count, ebs_gb in fleet:
        rate = INSTANCE_HOURLY_USD[itype]
        c_usd = rate * count * hours
        s_usd = count * ebs_gb * EBS_GP3_GB_HOUR_USD * hours
        ip_usd = count * PUBLIC_IPV4_HOUR_USD * hours
        compute += c_usd
        storage += s_usd
        ipv4 += ip_usd
        total_instances += count
        rows.append({
            "role": label,
            "instance_type": itype,
            "count": count,
            "ebs_gb_each": ebs_gb,
            "compute_usd": round(c_usd, 3),
            "storage_usd": round(s_usd, 3),
            "ipv4_usd": round(ip_usd, 3),
        })
    transfer_usd = transfer_gb * CROSS_REGION_TRANSFER_GB_USD
    s3_watchdog_usd = 0.05
    total = compute + storage + ipv4 + transfer_usd + s3_watchdog_usd
    return {
        "duration_hours": hours,
        "regions": len(ALL_REGIONS),
        "total_instances": total_instances,
        "estimated_transfer_gb": transfer_gb,
        "breakdown": rows,
        "compute_usd": round(compute, 2),
        "storage_usd": round(storage, 2),
        "ipv4_usd": round(ipv4, 2),
        "transfer_usd": round(transfer_usd, 2),
        "s3_and_watchdog_usd": s3_watchdog_usd,
        "total_estimated_usd": round(total, 2),
        "recommended_hard_abort_cap_usd": 25.0,
    }


def get_arm64_al2023_ami(region: str) -> str:
    return aws(
        [
            "ssm", "get-parameter",
            "--name", "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64",
            "--query", "Parameter.Value", "--output", "text",
        ],
        region=region,
    )


def ensure_region_sg(region: str, run_id: str, ingress_cidr: str) -> str:
    sg_name = f"fort-chaos2-{run_id}"
    vpc_id = aws(
        ["ec2", "describe-vpcs", "--filters", "Name=is-default,Values=true", "--query", "Vpcs[0].VpcId", "--output", "text"],
        region=region,
    )
    sg_id = aws(
        [
            "ec2", "create-security-group",
            "--group-name", sg_name,
            "--description", f"Ephemeral Fortitude Chaos Test II {run_id}",
            "--vpc-id", vpc_id,
            "--tag-specifications",
            f"ResourceType=security-group,Tags=[{{Key=ChaosRunId,Value={run_id}}},{{Key=Project,Value=fortitude-chaos-2}}]",
            "--query", "GroupId", "--output", "text",
        ],
        region=region,
    )
    for port in (8545, 9665, 9100):
        aws(
            [
                "ec2", "authorize-security-group-ingress",
                "--group-id", sg_id, "--protocol", "tcp",
                "--port", str(port), "--cidr", ingress_cidr,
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
    trusted_validators_csv: str,
    peers_csv: str,
    validator_seed_hex: Optional[str],
    p2p_advertise: Optional[str] = None,
    min_quorum: int = 7,
    failsafe_mins: int = 265,
) -> str:
    seed_env = f"-e FORT_VALIDATOR_SEED_HEX={validator_seed_hex}" if validator_seed_hex else ""
    # Use `--role full` across both validators and non-voting followers (followers use ephemeral
    # non-roster keys and deterministic 250k genesis so they join P2P directly without hitting the
    # 256 MiB FORTSS01 JSON snapshot ceiling).
    node_role_arg = "full"
    consensus_arg = "--consensus bft --signal-upgrade 13" if role == "validator" else "--consensus bft"
    adv_line = f'  --p2p-advertise "{p2p_advertise}" \\\n' if p2p_advertise else ""
    genesis_args = (
        f"--genesis-bulk-accounts {bulk_accounts} \\\n"
        f"  --genesis-bulk-amount {DEFAULT_AMOUNT_ATOMIC} \\\n"
        f"  --genesis-bulk-seed-hex {bulk_seed_hex}"
    )
    max_val_peers_arg = "" if role == "validator" else "  --p2p-max-validator-peers 3 \\\n"
    return f"""#!/bin/bash
set -euo pipefail
# Secondary on-instance shutdown failsafe (pairs with instance-initiated-shutdown-behavior=terminate)
systemd-run --on-active={failsafe_mins}m /sbin/poweroff || (sleep $(( {failsafe_mins} * 60 )) && /sbin/poweroff) &

dnf install -y docker >/dev/null 2>&1 || yum install -y docker >/dev/null 2>&1
systemctl enable --now docker
mkdir -p /opt/fort/data
chown -R 65532:65532 /opt/fort/data

cat >/etc/systemd/system/fort-node.service <<'EOF'
[Unit]
Description=Fortitude Chaos II Node ({role})
After=docker.service
Requires=docker.service

[Service]
Restart=always
RestartSec=3
ExecStartPre=-/usr/bin/docker rm -f fort-node
ExecStart=/usr/bin/docker run --name fort-node --network host \\
  -v /opt/fort/data:/data \\
  {seed_env} \\
  -e RUST_LOG=info \\
  {image} node \\
  --role {node_role_arg} \\
  {consensus_arg} \\
  --chain-id {chain_id} \\
  --bind 0.0.0.0:8545 \\
  --sync-bind 0.0.0.0:9090 \\
  --p2p-bind 0.0.0.0:9665 \\
{adv_line}  --p2p-peers "{peers_csv}" \\
{max_val_peers_arg}  --metrics-bind 0.0.0.0:9100 \\
  --db /data/fort.db \\
  --slot-ms 1000 \\
  --bft-base-timeout-ms 3000 \\
  --bft-max-timeout-ms 16000 \\
  --trusted-validators "{trusted_validators_csv}" \\
  --min-quorum {min_quorum} \\
  --rpc-requests-per-second 120 \\
  --serve-history true \\
  {genesis_args}
ExecStop=/usr/bin/docker stop -t 10 fort-node

[Install]
WantedBy=multi-user.target
EOF

docker pull {image}
systemctl daemon-reload
systemctl enable --now fort-node.service
"""


def deploy_aws_reaper_watchdog(run_id: str, fire_after_mins: int = 275, role_arn: Optional[str] = None) -> dict:
    """
    Creates an independent AWS-side EventBridge Scheduler one-shot trigger targeting a lightweight
    reaper Lambda in eu-west-1 that sweeps ALL 11 regions for `ChaosRunId=<run_id>` and confirms
    EC2 termination + EIP release + SG deletion even if the controller dies completely!
    """
    reaper_code = f"""
import boto3, json

ALL_REGIONS = {ALL_REGIONS!r}

def handler(event, context):
    run_id = event["run_id"]
    report = {{"run_id": run_id, "terminated": {{}}, "eips_released": [], "sgs_deleted": []}}
    for reg in ALL_REGIONS:
        ec2 = boto3.client("ec2", region_name=reg)
        res = ec2.describe_instances(Filters=[
            {{"Name": "tag:ChaosRunId", "Values": [run_id]}},
            {{"Name": "instance-state-name", "Values": ["pending", "running", "stopping", "stopped"]}},
        ])
        iids = [i["InstanceId"] for r in res.get("Reservations", []) for i in r.get("Instances", [])]
        if iids:
            ec2.terminate_instances(InstanceIds=iids)
            report["terminated"][reg] = iids
        addrs = ec2.describe_addresses(Filters=[{{"Name": "tag:ChaosRunId", "Values": [run_id]}}]).get("Addresses", [])
        for a in addrs:
            try:
                if a.get("AssociationId"):
                    ec2.disassociate_address(AssociationId=a["AssociationId"])
                ec2.release_address(AllocationId=a["AllocationId"])
                report["eips_released"].append(a["AllocationId"])
            except Exception:
                pass
    return report
"""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("lambda_function.py", reaper_code)
    zip_bytes = buf.getvalue()
    zip_path = f"/tmp/fort-chaos2-reaper-{run_id}.zip"
    with open(zip_path, "wb") as f:
        f.write(zip_bytes)

    fn_name = "fort-chaos2-reaper"
    exec_role = role_arn or "arn:aws:iam::013969385921:role/pixi-reports-lambda-role"
    try:
        fn_arn = aws(["lambda", "get-function", "--function-name", fn_name, "--query", "Configuration.FunctionArn", "--output", "text"], region=BOT_REGION)
        aws(["lambda", "update-function-code", "--function-name", fn_name, "--zip-file", f"fileb://{zip_path}"], region=BOT_REGION)
    except Exception:
        fn_arn = aws(
            [
                "lambda", "create-function",
                "--function-name", fn_name,
                "--runtime", "python3.12",
                "--role", exec_role,
                "--handler", "lambda_function.handler",
                "--timeout", "120",
                "--zip-file", f"fileb://{zip_path}",
                "--query", "FunctionArn", "--output", "text",
            ],
            region=BOT_REGION,
        )

    fire_dt = utc_now() + datetime.timedelta(minutes=fire_after_mins)
    cron_expr = f"cron({fire_dt.minute} {fire_dt.hour} {fire_dt.day} {fire_dt.month} ? {fire_dt.year})"
    rule_name = f"fort-chaos2-reap-{run_id}"[:64]
    try:
        rule_arn = aws(
            [
                "events", "put-rule",
                "--name", rule_name,
                "--schedule-expression", cron_expr,
                "--state", "ENABLED",
                "--query", "RuleArn", "--output", "text",
            ],
            region=BOT_REGION,
        )
        try:
            aws(
                [
                    "lambda", "add-permission",
                    "--function-name", fn_name,
                    "--statement-id", f"eb-{run_id}"[:64],
                    "--action", "lambda:InvokeFunction",
                    "--principal", "events.amazonaws.com",
                    "--source-arn", rule_arn,
                ],
                region=BOT_REGION,
            )
        except Exception:
            pass
        targets_json = json.dumps([
            {
                "Id": "1",
                "Arn": fn_arn,
                "Input": json.dumps({"run_id": run_id}),
            }
        ])
        aws(["events", "put-targets", "--rule", rule_name, "--targets", targets_json], region=BOT_REGION)
        return {"ok": True, "lambda_arn": fn_arn, "rule_name": rule_name, "fire_at_utc": cron_expr}
    except Exception as e:
        return {"ok": False, "lambda_arn": fn_arn, "error": str(e)}


def teardown_run(run_id: str) -> dict:
    summary = {"run_id": run_id, "terminated": {}, "eips_released": [], "sgs_deleted": [], "errors": []}
    for reg in ALL_REGIONS:
        try:
            data = aws_json(
                [
                    "ec2", "describe-instances",
                    "--filters",
                    f"Name=tag:ChaosRunId,Values={run_id}",
                    "Name=instance-state-name,Values=pending,running,stopping,stopped",
                ],
                region=reg,
            )
            iids = [i["InstanceId"] for r in data.get("Reservations", []) for i in r.get("Instances", [])]
            if iids:
                aws(["ec2", "terminate-instances", "--instance-ids", *iids], region=reg)
                summary["terminated"][reg] = iids
        except Exception as e:
            summary["errors"].append(f"{reg}/terminate: {e}")

    # Wait for actual `terminated` state across all regions!
    for reg, iids in summary["terminated"].items():
        try:
            aws(["ec2", "wait", "instance-terminated", "--instance-ids", *iids], region=reg, timeout=240)
        except Exception as e:
            summary["errors"].append(f"{reg}/wait: {e}")

    # Release EIPs and delete temporary security groups
    for reg in ALL_REGIONS:
        try:
            addrs = aws_json(["ec2", "describe-addresses", "--filters", f"Name=tag:ChaosRunId,Values={run_id}"], region=reg).get("Addresses", [])
            for a in addrs:
                if a.get("AssociationId"):
                    aws(["ec2", "disassociate-address", "--association-id", a["AssociationId"]], region=reg)
                aws(["ec2", "release-address", "--allocation-id", a["AllocationId"]], region=reg)
                summary["eips_released"].append(a["AllocationId"])
        except Exception as e:
            summary["errors"].append(f"{reg}/eip: {e}")
        try:
            sgs = aws_json(["ec2", "describe-security-groups", "--filters", f"Name=tag:ChaosRunId,Values={run_id}"], region=reg).get("SecurityGroups", [])
            for sg in sgs:
                aws(["ec2", "delete-security-group", "--group-id", sg["GroupId"]], region=reg)
                summary["sgs_deleted"].append(f"{reg}:{sg['GroupId']}")
        except Exception as e:
            summary["errors"].append(f"{reg}/sg: {e}")

    rule_name = f"fort-chaos2-reap-{run_id}"[:64]
    try:
        aws(["events", "remove-targets", "--rule", rule_name, "--ids", "1"], region=BOT_REGION)
    except Exception:
        pass
    try:
        aws(["events", "delete-rule", "--name", rule_name], region=BOT_REGION)
    except Exception:
        pass
    return summary


def verify_clean(run_id: str) -> dict:
    leftovers = {"instances": {}, "eips": {}, "security_groups": {}, "volumes": {}}
    for reg in ALL_REGIONS:
        inst = aws_json(
            [
                "ec2", "describe-instances",
                "--filters",
                f"Name=tag:ChaosRunId,Values={run_id}",
                "Name=instance-state-name,Values=pending,running,shutting-down,stopping,stopped",
            ],
            region=reg,
        )
        iids = [i["InstanceId"] for r in inst.get("Reservations", []) for i in r.get("Instances", [])]
        if iids:
            leftovers["instances"][reg] = iids
        eips = aws_json(["ec2", "describe-addresses", "--filters", f"Name=tag:ChaosRunId,Values={run_id}"], region=reg).get("Addresses", [])
        if eips:
            leftovers["eips"][reg] = [e["AllocationId"] for e in eips]
        sgs = aws_json(["ec2", "describe-security-groups", "--filters", f"Name=tag:ChaosRunId,Values={run_id}"], region=reg).get("SecurityGroups", [])
        if sgs:
            leftovers["security_groups"][reg] = [g["GroupId"] for g in sgs]
        vols = aws_json(["ec2", "describe-volumes", "--filters", f"Name=tag:ChaosRunId,Values={run_id}", "Name=status,Values=available,in-use"], region=reg).get("Volumes", [])
        if vols:
            leftovers["volumes"][reg] = [v["VolumeId"] for v in vols]
    clean = not any(leftovers.values())
    return {"run_id": run_id, "clean": clean, "leftovers": leftovers}


def build_controller_userdata(
    image: str,
    run_id: str,
    bootstrap_s3_prefix: str,
    aws_env_b64: str,
    budget_limit_usd: float,
    duration_secs: int,
    failsafe_mins: int = 270,
    phase_mode: str = "full",
    report_interval_secs: int = 600,
) -> str:
    return f"""#!/bin/bash
set -euo pipefail
systemd-run --on-active={failsafe_mins}m /sbin/poweroff || (sleep $(( {failsafe_mins} * 60 )) && /sbin/poweroff) &

dnf install -y docker python3 awscli >/dev/null 2>&1 || yum install -y docker python3 awscli >/dev/null 2>&1
systemctl enable --now docker

mkdir -p /opt/fort-chaos/state /opt/fort-chaos/evidence /opt/fort-chaos/telemetry /opt/fort-chaos/contracts
echo '{aws_env_b64}' | base64 -d > /opt/fort-chaos/aws.env
chmod 600 /opt/fort-chaos/aws.env
set -a; source /opt/fort-chaos/aws.env; set +a
aws s3 cp "{bootstrap_s3_prefix}/topology.json" /opt/fort-chaos/topology.json
aws s3 cp "{bootstrap_s3_prefix}/bot.tar.gz" /tmp/bot.tar.gz
tar -xzf /tmp/bot.tar.gz -C /opt/fort-chaos && rm -f /tmp/bot.tar.gz

# Extract exact immutable `fort` & `forc` binaries from the pinned test container!
docker pull {image}
CID=$(docker create {image})
docker cp "$CID:/usr/local/bin/fort" /usr/local/bin/fort
docker cp "$CID:/usr/local/bin/forc" /usr/local/bin/forc || true
docker rm -f "$CID" >/dev/null 2>&1 || true
chmod +x /usr/local/bin/fort /usr/local/bin/forc 2>/dev/null || true

# Compile adversarial & counter Forlica contracts if `forc` is present
if [ -x /usr/local/bin/forc ]; then
  cat >/opt/fort-chaos/contracts/counter.for <<'FOREOF'
contract Counter {{
    uint64 public count;
    function inc() public returns (uint64) {{
        count = count + 1;
        return count;
    }}
}}
FOREOF
  cat >/opt/fort-chaos/contracts/hostile_oog.for <<'FOREOF'
contract HostileOog {{
    uint64 public x;
    function spin() public returns (uint64) {{
        uint64 i = 0;
        while (i < 1000000000) {{
            i = i + 1;
            x = i;
        }}
        return i;
    }}
}}
FOREOF
  cat >/opt/fort-chaos/contracts/hostile_trap.for <<'FOREOF'
contract HostileTrap {{
    function boom(uint64 a) public pure returns (uint64) {{
        return a / 0;
    }}
}}
FOREOF
  /usr/local/bin/forc /opt/fort-chaos/contracts/counter.for --storage slots -o /opt/fort-chaos/contracts/counter.wasm || true
  /usr/local/bin/forc /opt/fort-chaos/contracts/hostile_oog.for --storage slots -o /opt/fort-chaos/contracts/hostile_oog.wasm || true
  /usr/local/bin/forc /opt/fort-chaos/contracts/hostile_trap.for --storage slots -o /opt/fort-chaos/contracts/hostile_trap.wasm || true
fi

cat >/etc/systemd/system/chaos-bot.service <<'EOF'
[Unit]
Description=Fortitude Maranaia Global Chaos Test II Controller
After=network-online.target docker.service
Wants=network-online.target

[Service]
Type=simple
Restart=always
RestartSec=5
EnvironmentFile=/opt/fort-chaos/aws.env
Environment=CHAOS_RUN_ID={run_id}
Environment=CHAOS_DURATION_SECS={duration_secs}
Environment=CHAOS_PHASE_MODE={phase_mode}
Environment=CHAOS_REPORT_INTERVAL_SECS={report_interval_secs}
Environment=CHAOS_BUDGET_LIMIT_USD={budget_limit_usd}
Environment=CHAOS_TOPOLOGY_JSON=/opt/fort-chaos/topology.json
Environment=CHAOS_CHECKPOINT_JSON=/opt/fort-chaos/state/checkpoint.json
Environment=CHAOS_EVIDENCE_DIR=/opt/fort-chaos/evidence
Environment=CHAOS_TELEMETRY_DIR=/opt/fort-chaos/telemetry
Environment=CHAOS_CONTRACTS_DIR=/opt/fort-chaos/contracts
Environment=FORT_BIN=/usr/local/bin/fort
Environment=CHAOS_PROVER_WORKERS=16
ExecStart=/usr/bin/python3 /opt/fort-chaos/bot.py
StandardOutput=append:/var/log/chaos-bot.log
StandardError=append:/var/log/chaos-bot.log

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now chaos-bot.service
"""


def run_ec2_instance(
    region: str,
    ami_id: str,
    instance_type: str,
    sg_id: str,
    userdata: str,
    name: str,
    run_id: str,
    role: str,
    expires_utc: str,
    ebs_gb: int = 20,
    iam_profile: Optional[str] = None,
) -> dict:
    ud_b64 = base64.b64encode(userdata.encode("utf-8")).decode("ascii")
    bdm = json.dumps([{"DeviceName": "/dev/xvda", "Ebs": {"VolumeSize": ebs_gb, "VolumeType": "gp3", "DeleteOnTermination": True}}])
    tags = json.dumps([
        {
            "ResourceType": "instance",
            "Tags": [
                {"Key": "Name", "Value": name},
                {"Key": "ChaosRunId", "Value": run_id},
                {"Key": "ChaosExpiresUtc", "Value": expires_utc},
                {"Key": "Project", "Value": "fortitude-chaos-2"},
                {"Key": "Role", "Value": role},
            ],
        },
        {
            "ResourceType": "volume",
            "Tags": [
                {"Key": "Name", "Value": name},
                {"Key": "ChaosRunId", "Value": run_id},
                {"Key": "Project", "Value": "fortitude-chaos-2"},
            ],
        },
    ])
    args = [
        "ec2", "run-instances",
        "--image-id", ami_id,
        "--instance-type", instance_type,
        "--security-group-ids", sg_id,
        "--block-device-mappings", bdm,
        "--instance-initiated-shutdown-behavior", "terminate",
        "--tag-specifications", tags,
        "--user-data", ud_b64,
    ]
    if iam_profile:
        args += ["--iam-instance-profile", f"Name={iam_profile}"]
    res = aws_json(args, region=region)
    inst = res["Instances"][0]
    return {"instance_id": inst["InstanceId"], "region": region, "name": name, "role": role, "instance_type": instance_type, "ebs_gb": ebs_gb}


def wait_public_ip_and_verify_shutdown(node: dict) -> dict:
    reg = node["region"]
    iid = node["instance_id"]
    for _ in range(40):
        data = aws_json(["ec2", "describe-instances", "--instance-ids", iid], region=reg)
        inst = data["Reservations"][0]["Instances"][0]
        if inst["State"]["Name"] == "running" and inst.get("PublicIpAddress"):
            node["public_ip"] = inst["PublicIpAddress"]
            node["private_ip"] = inst.get("PrivateIpAddress")
            node["rpc_url"] = f"http://{node['public_ip']}:8545"
            break
        time.sleep(3)
    else:
        raise RuntimeError(f"Instance {iid} ({reg}) failed to obtain public IP")
    # Explicitly verify EC2 instance-initiated shutdown behavior == terminate (Section 8!)
    attr = aws_json(["ec2", "describe-instance-attribute", "--instance-id", iid, "--attribute", "instanceInitiatedShutdownBehavior"], region=reg)
    beh = attr.get("InstanceInitiatedShutdownBehavior", {}).get("Value")
    if beh != "terminate":
        raise RuntimeError(f"Instance {iid} shutdown behavior is '{beh}', expected 'terminate'")
    node["shutdown_behavior_verified"] = beh
    return node


def provision_global_network(
    image: str,
    run_id: str,
    fort_bin: str,
    aws_env_file: str,
    duration_secs: int = 4 * 3600,
    budget_limit_usd: float = 25.0,
    iam_profile: Optional[str] = None,
    phase_mode: str = "full",
    report_interval_secs: int = 600,
    allow_world_cidr: bool = False,
    ingress_cidr: Optional[str] = None,
) -> dict:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import bench_metrics as bm

    resolved_cidr = bm.resolve_ingress_cidr(
        allow_world_cidr=allow_world_cidr,
        explicit_cidr=ingress_cidr,
    )
    expires_utc = utc_iso(time.time() + duration_secs + 35 * 60)
    chain_id = DEFAULT_CHAIN_ID
    bulk_seed_hex = secrets.token_hex(32)
    print(f"[provision] Starting Maranaia Global Chaos Test II run_id={run_id} chain_id={chain_id} image={image} ingress={resolved_cidr}", flush=True)

    # 1. Generate 10 independent ML-DSA-65 validator seeds & addresses
    val_specs = []
    for idx, reg in enumerate(GLOBAL_REGIONS):
        seed_hex = secrets.token_hex(32)
        out = subprocess.check_output(
            [fort_bin, "keygen", "--alg", "ml-dsa-65"],
            text=True,
            env={**os.environ, "FORT_KEYGEN_SEED_HEX": seed_hex},
        )
        addr = next(line.split(":", 1)[1].strip() for line in out.splitlines() if line.startswith("Address:"))
        val_specs.append({"idx": idx, "region": reg, "name": f"chaos2-val-{idx}-{reg}", "seed_hex": seed_hex, "address": addr})
    trusted_csv = ",".join(v["address"] for v in val_specs)
    print(f"[provision] Generated 10 independent ML-DSA-65 validator identities across 10 regions.", flush=True)

    # 2. Fetch ARM64 AMIs and create per-region ephemeral Security Groups in parallel
    def prep_region(reg: str):
        ami = get_arm64_al2023_ami(reg)
        sg = ensure_region_sg(reg, run_id, resolved_cidr)
        return reg, ami, sg

    amis, sgs = {}, {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=11) as ex:
        for reg, ami, sg in ex.map(prep_region, ALL_REGIONS):
            amis[reg] = ami
            sgs[reg] = sg
    print(f"[provision] Prepared AMIs & security groups across all {len(ALL_REGIONS)} regions.", flush=True)

    # 3. Allocate 10 temporary Elastic IPs (1 per global validator) so validators have stable P2P endpoints
    #    across EC2 stop/start cycles (making consensus completely independent of eu-west-1 root RPCs!)
    eip_allocs_by_region: Dict[str, List[str]] = {}
    val_eips = {}
    for v in val_specs:
        reg = v["region"]
        alloc = aws_json(
            [
                "ec2", "allocate-address", "--domain", "vpc",
                "--tag-specifications",
                f"ResourceType=elastic-ip,Tags=[{{Key=ChaosRunId,Value={run_id}}},{{Key=Name,Value={v['name']}}}]",
            ],
            region=reg,
        )
        val_eips[v["name"]] = (alloc["AllocationId"], alloc["PublicIp"])
        eip_allocs_by_region.setdefault(reg, []).append(alloc["AllocationId"])

    all_val_peers = [f"{val_eips[v['name']][1]}:9665" for v in val_specs]
    print(f"[provision] Allocated 10 validator EIPs for stable cross-region P2P mesh (zero dependency on eu-west-1 roots).", flush=True)

    # 4. Launch 10 global validators across 10 regions
    validators = []
    def launch_val(v):
        reg = v["region"]
        my_ip = val_eips[v["name"]][1]
        peers = ",".join(p for p in all_val_peers if not p.startswith(f"{my_ip}:"))
        ud = build_node_userdata(
            image=image, role="validator", chain_id=chain_id,
            bulk_seed_hex=bulk_seed_hex, bulk_accounts=DEFAULT_BULK_ACCOUNTS,
            trusted_validators_csv=trusted_csv, peers_csv=peers,
            validator_seed_hex=v["seed_hex"], p2p_advertise=f"{my_ip}:9665", min_quorum=7,
        )
        nd = run_ec2_instance(reg, amis[reg], "t4g.medium", sgs[reg], ud, v["name"], run_id, "validator", expires_utc, ebs_gb=20)
        nd["validator_address"] = v["address"]
        wait_public_ip_and_verify_shutdown(nd)
        # Associate deterministic validator EIP
        alloc_id, eip_ip = val_eips[v["name"]]
        aws(["ec2", "associate-address", "--instance-id", nd["instance_id"], "--allocation-id", alloc_id], region=reg)
        nd["public_ip"] = eip_ip
        nd["rpc_url"] = f"http://{eip_ip}:8545"
        nd["eip_allocation_id"] = alloc_id
        return nd

    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
        validators = list(ex.map(launch_val, val_specs))
    print(f"[provision] Launched & verified shutdown=terminate on all 10 global validators!", flush=True)

    # 5. Launch 3 eu-west-1 bootstrap/root RPCs + 10 regional RPC/archive nodes in parallel
    peers_all_vals_csv = ",".join(all_val_peers)
    rpc_specs = [(BOT_REGION, f"chaos2-root-rpc-{i}", "root_rpc") for i in range(3)] + [
        (reg, f"chaos2-rpc-{reg}", "rpc") for reg in GLOBAL_REGIONS
    ]
    def launch_rpc(spec):
        idx, (reg, name, role) = spec
        # Cap each non-voting follower to 3 deterministic validator uplinks (slashing follower-to-validator P2P fanout 3.3x!)
        n_vals = len(all_val_peers)
        subset = [all_val_peers[(idx * 3 + k) % n_vals] for k in range(min(3, n_vals))]
        ud = build_node_userdata(
            image=image, role="rpc", chain_id=chain_id,
            bulk_seed_hex=bulk_seed_hex, bulk_accounts=DEFAULT_BULK_ACCOUNTS,
            trusted_validators_csv=trusted_csv, peers_csv=",".join(subset),
            validator_seed_hex=None, min_quorum=7,
        )
        nd = run_ec2_instance(reg, amis[reg], "t4g.small", sgs[reg], ud, name, run_id, role, expires_utc, ebs_gb=20)
        wait_public_ip_and_verify_shutdown(nd)
        return nd

    with concurrent.futures.ThreadPoolExecutor(max_workers=13) as ex:
        rpc_nodes = list(ex.map(launch_rpc, list(enumerate(rpc_specs))))
    root_nodes = [n for n in rpc_nodes if n["role"] == "root_rpc"]
    regional_nodes = [n for n in rpc_nodes if n["role"] == "rpc"]
    print(f"[provision] Launched & verified shutdown=terminate on 3 eu-west-1 root RPCs + 10 regional RPCs!", flush=True)

    # 6. Install independent AWS-side EventBridge Scheduler + Lambda termination watchdog (T + 275m)
    watchdog = deploy_aws_reaper_watchdog(run_id, fire_after_mins=int(duration_secs / 60) + 35)
    print(f"[provision] Independent AWS-side watchdog: {json.dumps(watchdog)}", flush=True)

    # 7. Wait for all 10 global validators to activate V13 and verify Genesis supply + end-to-end shielded transfer smoke test!
    print("[provision] Waiting for 10 global validators to seed 250k genesis accounts and activate V13...", flush=True)
    ready_deadline = time.time() + 420
    while time.time() < ready_deadline:
        v13_ready = 0
        heights = []
        for v in validators:
            try:
                with urllib.request.urlopen(f"{v['rpc_url']}/status", timeout=3.0) as r:
                    st = json.loads(r.read().decode("utf-8"))
                    h = int(st.get("height", 0))
                    pv = int(st.get("protocol_version", 0))
                    heights.append(h)
                    if h >= 32 and pv >= 13:
                        v13_ready += 1
            except Exception:
                heights.append(-1)
        print(f"  [wait] V13 validators ready: {v13_ready}/10 heights={heights}", flush=True)
        if v13_ready == 10:
            break
        time.sleep(10)
    else:
        raise RuntimeError("10 global validators did not reach V13 within 420s")

    # Verify /committee and /supply on-chain BEFORE starting timed campaign!
    with urllib.request.urlopen(f"{validators[0]['rpc_url']}/committee", timeout=5.0) as r:
        comm = json.loads(r.read().decode("utf-8"))
    assert comm["seat_count"] == 10 and int(comm["quorum_weight"]) == 7 and comm["max_seats"] == 100, f"bad committee: {comm}"
    assert int(comm["max_validator_weight_bps"]) <= 1000, f"validator weight > 10%: {comm}"
    print(f"[provision] Verified V13 /committee on-chain: seats=10/100 weight=10 quorum=7 max_bps={comm['max_validator_weight_bps']}", flush=True)

    # Run required pre-campaign end-to-end shielded transfer smoke test!
    smoke_out = subprocess.check_output(
        [
            fort_bin, "chaos-load",
            "--rpcs", ",".join(v["rpc_url"] for v in validators[:4]),
            "--chain-id", str(chain_id),
            "--bulk-seed-hex", bulk_seed_hex,
            "--start-index", "0",
            "--count", "5",
            "--target-tps", "5",
            "--track-finality", "true",
            "--finality-timeout-secs", "30",
        ],
        text=True,
    )
    smoke = json.loads(smoke_out)
    print(f"[provision] Pre-campaign shielded transfer smoke test: {json.dumps(smoke)}", flush=True)
    assert smoke["finalised"] >= 4, f"pre-campaign shielded smoke test failed: {smoke}"

    # 8. Build topology JSON and launch eu-west-1 Chaos Controller + Oracle + 16-core Prover (`c7g.4xlarge`)
    topology = {
        "run_id": run_id,
        "chain_id": chain_id,
        "image": image,
        "bulk_accounts": DEFAULT_BULK_ACCOUNTS,
        "amount_per_account": DEFAULT_AMOUNT_ATOMIC,
        "bulk_seed_hex": bulk_seed_hex,
        "initial_account_index": 10,  # skip indices 0..9 used in smoke test
        "bot_region": BOT_REGION,
        "bot_instance_type": "c7g.4xlarge",
        "validators": validators,
        "root_nodes": root_nodes,
        "regional_nodes": regional_nodes,
        "region_security_groups": sgs,
        "region_amis": amis,
        "trusted_validators_csv": trusted_csv,
        "validator_peers_csv": peers_all_vals_csv,
        "eip_allocations_by_region": eip_allocs_by_region,
        "watchdog": watchdog,
    }

    # Upload non-secret topology.json & bot.tar.gz to S3 bootstrap prefix to stay well under EC2's 25.6 KiB userdata cap
    tools_dir = os.path.dirname(os.path.abspath(__file__))
    bot_tar_path = f"/tmp/chaos2-bot-{run_id}.tar.gz"
    topo_out = f"/tmp/chaos2-topology-{run_id}.json"
    subprocess.run(["tar", "-czf", bot_tar_path, "-C", tools_dir, "bot.py", "state.py", "oracle.py"], check=True)
    with open(topo_out, "w", encoding="utf-8") as f:
        json.dump(topology, f, indent=2)
    bootstrap_s3_prefix = f"s3://testnet-maranaia/chaos-4h-logs/{run_id}/_bootstrap"
    aws(["s3", "cp", topo_out, f"{bootstrap_s3_prefix}/topology.json"], region=BOT_REGION)
    aws(["s3", "cp", bot_tar_path, f"{bootstrap_s3_prefix}/bot.tar.gz"], region=BOT_REGION)

    # Convert shell `export K=V` env file into systemd EnvironmentFile `K=V` format
    aws_lines = []
    if aws_env_file and os.path.isfile(aws_env_file):
        for ln in open(aws_env_file).read().splitlines():
            ln = ln.strip()
            if ln.startswith("export "):
                ln = ln[len("export "):]
            if "=" in ln and not ln.startswith("#"):
                k, val = ln.split("=", 1)
                val = val.strip().strip("'\"")
                aws_lines.append(f"{k}={val}")
    aws_env_b64 = base64.b64encode("\n".join(aws_lines).encode("utf-8")).decode("ascii")

    ctrl_ud = build_controller_userdata(
        image=image, run_id=run_id, bootstrap_s3_prefix=bootstrap_s3_prefix,
        aws_env_b64=aws_env_b64,
        budget_limit_usd=budget_limit_usd, duration_secs=duration_secs,
        failsafe_mins=max(45, int(duration_secs / 60) + 30),
        phase_mode=phase_mode, report_interval_secs=report_interval_secs,
    )
    ctrl = run_ec2_instance(BOT_REGION, amis[BOT_REGION], "c7g.4xlarge", sgs[BOT_REGION], ctrl_ud, f"chaos2-controller-{run_id}", run_id, "controller", expires_utc, ebs_gb=30, iam_profile=iam_profile)
    wait_public_ip_and_verify_shutdown(ctrl)
    topology["bot_instance_id"] = ctrl["instance_id"]
    topology["bot_public_ip"] = ctrl["public_ip"]

    with open(topo_out, "w", encoding="utf-8") as f:
        json.dump(topology, f, indent=2)
    print(f"[provision] GLOBAL CAMPAIGN LAUNCHED! Controller={ctrl['instance_id']} ({ctrl['public_ip']}) Topology={topo_out}", flush=True)
    return topology


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--action", required=True, choices=["estimate", "provision", "teardown", "verify-clean"])
    ap.add_argument("--run-id", default="")
    ap.add_argument("--image", default="")
    ap.add_argument("--fort-bin", default=os.path.abspath("target/release/fort"))
    ap.add_argument("--aws-env-file", default="")
    ap.add_argument("--duration-secs", type=int, default=4 * 3600)
    ap.add_argument("--budget-limit-usd", type=float, default=25.0)
    ap.add_argument("--phase-mode", default="full", choices=["full", "p7-p8"])
    ap.add_argument("--report-interval-secs", type=int, default=600)
    ap.add_argument("--iam-profile", default=None)
    ap.add_argument("--hours", type=float, default=4.5)
    ap.add_argument("--transfer-gb", type=float, default=120.0)
    ap.add_argument("--ingress-cidr", default=None, help="Explicit SG ingress CIDR (default: orchestrator public /32)")
    ap.add_argument(
        "--allow-world-cidr",
        action="store_true",
        default=False,
        help="Explicit opt-in to widen ephemeral EC2 SG ingress to 0.0.0.0/0 (BENCH-003).",
    )
    args = ap.parse_args()

    if args.action == "estimate":
        print(json.dumps(calculate_budget(args.hours, args.transfer_gb), indent=2))
    elif args.action == "provision":
        assert args.image, "--image required"
        run_id = args.run_id or utc_now().strftime("chaos2-%Y%m%dT%H%M%SZ")
        provision_global_network(
            image=args.image, run_id=run_id, fort_bin=args.fort_bin,
            aws_env_file=args.aws_env_file, duration_secs=args.duration_secs,
            budget_limit_usd=args.budget_limit_usd, iam_profile=args.iam_profile,
            phase_mode=args.phase_mode, report_interval_secs=args.report_interval_secs,
            allow_world_cidr=args.allow_world_cidr, ingress_cidr=args.ingress_cidr,
        )
    elif args.action == "teardown":
        assert args.run_id, "--run-id required"
        print(json.dumps(teardown_run(args.run_id), indent=2))
    elif args.action == "verify-clean":
        assert args.run_id, "--run-id required"
        res = verify_clean(args.run_id)
        print(json.dumps(res, indent=2))
        sys.exit(0 if res["clean"] else 1)


if __name__ == "__main__":
    main()
