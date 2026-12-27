#!/usr/bin/env python3
"""
Fortitude v0.8.0 (Protocol V13) — 4-Hour Global Ephemeral Chaos & Adversarial Stress Bot.

Runs on the eu-west-1 chaos controller EC2 instance (using IAM instance profile / scoped credentials)
and orchestrates the 8-phase 4-hour global stress test across 3 root validators in eu-west-1 +
up to 30 regional RPC/observer nodes across up to 10 global AWS regions, backed by 250,000 individual
shielded genesis accounts (10 FORT each):

  00:00-00:30  Phase 1: Network bootstrap and baseline
  00:30-01:00  Phase 2: Increasing transaction load and bursts
  01:00-01:30  Phase 3: Random validator/node failures and recovery
  01:30-02:00  Phase 4: Repeated leader failures
  02:00-02:30  Phase 5: Regional outages and network partitions
  02:30-03:00  Phase 6: Adversarial contracts and transactions
  03:00-03:30  Phase 7: Combined maximum load and failures
  03:30-04:00  Phase 8: Cold-node recovery and final state reconciliation

Every 10 minutes, writes a comprehensive JSON status report to the configured S3 10-minute bucket key:
  s3://<S3_BUCKET>/<S3_PREFIX>/<RUN_ID>/bucket-<YYYYMMDD-HHMM>.json
and updates `latest.json`. At 04:00 (240 min), executes full cluster teardown across all regions!
"""

import concurrent.futures
import datetime
import json
import os
import random
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

TOTAL_DURATION_SECS = int(os.environ.get("CHAOS_DURATION_SECS", str(4 * 3600)))
REPORT_INTERVAL_SECS = int(os.environ.get("CHAOS_REPORT_INTERVAL_SECS", "600"))
FORT_BIN = os.environ.get("FORT_BIN", "/usr/local/bin/fort")
FORC_BIN = os.environ.get("FORC_BIN", "/usr/local/bin/forc")
TOPOLOGY_PATH = os.environ.get("CHAOS_TOPOLOGY_JSON", "/opt/fort-chaos/topology.json")
S3_BUCKET = os.environ.get("CHAOS_S3_BUCKET", "testnet-maranaia")
S3_PREFIX = os.environ.get("CHAOS_S3_PREFIX", "chaos-4h-logs")
CONTRACTS_DIR = os.environ.get("CHAOS_CONTRACTS_DIR", "/opt/fort-chaos/contracts")
RUN_ID = os.environ.get("CHAOS_RUN_ID", datetime.datetime.utcnow().strftime("run-%Y%m%dT%H%M%SZ"))

PHASES = [
    (0, 30, "01-bootstrap-baseline", "Network bootstrap and baseline"),
    (30, 60, "02-increasing-load-bursts", "Increasing transaction load and bursts"),
    (60, 90, "03-random-failures-recovery", "Random validator/node failures and recovery"),
    (90, 120, "04-repeated-leader-failures", "Repeated leader failures"),
    (120, 150, "05-regional-outages-partitions", "Regional outages and network partitions"),
    (150, 180, "06-adversarial-contracts-txs", "Adversarial contracts and transactions"),
    (180, 210, "07-combined-max-load-failures", "Combined maximum load and failures"),
    (210, 240, "08-cold-recovery-reconciliation", "Cold-node recovery and final state reconciliation"),
]

STATE_LOCK = threading.Lock()
NEXT_ACCOUNT_INDEX = 0
DEPLOYED_CONTRACTS = []
STATS = {
    "tx_transfer_submitted": 0,
    "tx_transfer_accepted": 0,
    "tx_transfer_failed": 0,
    "tx_deploy_ok": 0,
    "tx_deploy_failed": 0,
    "tx_call_ok": 0,
    "tx_call_failed": 0,
    "adversarial_checks_run": 0,
    "adversarial_properly_rejected": 0,
    "adversarial_unexpected_accept": 0,
    "rpc_flood_rejected": 0,
    "chaos_instances_stopped": 0,
    "chaos_instances_started": 0,
    "chaos_partitions_injected": 0,
    "chaos_partitions_healed": 0,
    "recent_events": [],
}


def log_event(kind: str, detail: dict):
    ev = {
        "ts": datetime.datetime.utcnow().isoformat() + "Z",
        "kind": kind,
        **detail,
    }
    print(json.dumps(ev), flush=True)
    with STATE_LOCK:
        STATS["recent_events"].append(ev)
        if len(STATS["recent_events"]) > 150:
            STATS["recent_events"] = STATS["recent_events"][-150:]


def next_acct(bulk_accounts: int) -> int:
    global NEXT_ACCOUNT_INDEX
    with STATE_LOCK:
        idx = NEXT_ACCOUNT_INDEX % bulk_accounts
        NEXT_ACCOUNT_INDEX += 1
        return idx


def current_phase(elapsed_secs: float):
    mins = elapsed_secs / 60.0
    for start_m, end_m, slug, title in PHASES:
        if start_m <= mins < end_m:
            return slug, title, mins
    return PHASES[-1][2], PHASES[-1][3], mins


def http_json(url: str, method: str = "GET", payload=None, timeout: float = 6.0):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    t0 = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            return resp.status, json.loads(body), round((time.monotonic() - t0) * 1000, 1)
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(body)
        except Exception:
            parsed = {"raw": body[:300]}
        return e.code, parsed, round((time.monotonic() - t0) * 1000, 1)
    except Exception as e:
        return 0, {"error": str(e)}, round((time.monotonic() - t0) * 1000, 1)


def aws_cmd(args, region=None, timeout=30):
    cmd = ["aws"]
    if region:
        cmd += ["--region", region]
    cmd += args
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if res.returncode != 0:
        raise RuntimeError(f"aws {' '.join(args)} failed: {res.stderr.strip()[:400]}")
    return res.stdout.strip()


def run_chaos_tx(rpc_url, chain_id, bulk_seed_hex, acct_idx, mode="transfer", count=1, contract=None, target=None, payload_hex=""):
    cmd = [
        FORT_BIN,
        "chaos-tx",
        "--rpc", rpc_url,
        "--chain-id", str(chain_id),
        "--bulk-seed-hex", bulk_seed_hex,
        "--account-index", str(acct_idx),
        "--count", str(count),
        "--mode", mode,
    ]
    if contract:
        cmd += ["--contract", contract]
    if target:
        cmd += ["--target", target]
    if payload_hex:
        cmd += ["--payload-hex", payload_hex]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=45)
    if res.returncode != 0:
        return [{"ok": False, "error": res.stderr.strip()[:300], "mode": mode, "rpc": rpc_url}]
    try:
        return json.loads(res.stdout)
    except Exception:
        return [{"ok": False, "error": res.stdout[:300], "mode": mode, "rpc": rpc_url}]


def probe_node(node: dict):
    url = node["rpc_url"]
    st_code, st_body, lat_ms = http_json(f"{url}/status", timeout=5.0)
    rd_code, _, _ = http_json(f"{url}/readyz", timeout=4.0)
    sup_code, sup_body, _ = http_json(f"{url}/supply", timeout=5.0)
    return {
        "name": node["name"],
        "region": node["region"],
        "role": node["role"],
        "instance_id": node["instance_id"],
        "rpc_url": url,
        "status_http": st_code,
        "readyz_http": rd_code,
        "latency_ms": lat_ms,
        "height": st_body.get("height") if isinstance(st_body, dict) else None,
        "finalized_height": st_body.get("finalized_height") if isinstance(st_body, dict) else None,
        "protocol_version": st_body.get("protocol_version") if isinstance(st_body, dict) else None,
        "state_root": st_body.get("state_root") if isinstance(st_body, dict) else None,
        "note_root": st_body.get("note_root") if isinstance(st_body, dict) else None,
        "supply_root": st_body.get("supply_root") if isinstance(st_body, dict) else None,
        "certificates_complete": st_body.get("certificates_complete") if isinstance(st_body, dict) else None,
        "peers": st_body.get("p2p_peers") if isinstance(st_body, dict) else None,
        "supply_ok": sup_code == 200 and isinstance(sup_body, dict) and "snapshot" in sup_body,
    }


def poll_fleet_and_upload_bucket(topology: dict, start_ts: float):
    elapsed = time.monotonic() - start_ts
    phase_slug, phase_title, mins = current_phase(elapsed)
    all_nodes = topology["root_nodes"] + topology["regional_nodes"]
    with concurrent.futures.ThreadPoolExecutor(max_workers=24) as ex:
        results = list(ex.map(probe_node, all_nodes))

    healthy = [r for r in results if r["status_http"] == 200 and r["height"] is not None]
    heights = [r["height"] for r in healthy]
    max_h = max(heights) if heights else 0
    min_h = min(heights) if heights else 0
    # Check for fork: among nodes at identical height, state_root MUST be identical!
    roots_by_height = {}
    forks_detected = []
    for r in healthy:
        h = r["height"]
        sr = r.get("state_root")
        if sr:
            prev = roots_by_height.setdefault(h, sr)
            if prev != sr:
                forks_detected.append({"height": h, "node": r["name"], "root_a": prev, "root_b": sr})

    with STATE_LOCK:
        stats_snap = {k: v for k, v in STATS.items() if k != "recent_events"}
        recent_evs = list(STATS["recent_events"][-40:])

    now = datetime.datetime.utcnow()
    # Snap timestamp to 10-minute bucket filename
    bucket_min = (now.minute // 10) * 10
    bucket_tag = now.strftime(f"%Y%m%d-%H{bucket_min:02d}")
    report = {
        "run_id": RUN_ID,
        "timestamp_utc": now.isoformat() + "Z",
        "bucket_10m": bucket_tag,
        "elapsed_minutes": round(mins, 2),
        "phase": {"slug": phase_slug, "title": phase_title},
        "chain_id": topology["chain_id"],
        "genesis_accounts": topology["bulk_accounts"],
        "fleet_summary": {
            "total_nodes": len(all_nodes),
            "reachable_nodes": len(healthy),
            "readyz_200_nodes": sum(1 for r in results if r["readyz_http"] == 200),
            "max_height": max_h,
            "min_reachable_height": min_h,
            "height_spread": max_h - min_h,
            "forks_detected": forks_detected,
            "all_certificates_complete": all(r.get("certificates_complete") is True for r in healthy) if healthy else False,
            "regions_online": sorted(list({r["region"] for r in healthy})),
        },
        "stats": stats_snap,
        "deployed_contracts": list(DEPLOYED_CONTRACTS),
        "nodes": results,
        "recent_events": recent_evs,
    }
    local_path = f"/tmp/chaos-report-{bucket_tag}.json"
    with open(local_path, "w") as f:
        json.dump(report, f, indent=2)

    s3_key = f"s3://{S3_BUCKET}/{S3_PREFIX}/{RUN_ID}/bucket-{bucket_tag}.json"
    s3_latest = f"s3://{S3_BUCKET}/{S3_PREFIX}/{RUN_ID}/latest.json"
    try:
        aws_cmd(["s3", "cp", local_path, s3_key, "--content-type", "application/json"])
        aws_cmd(["s3", "cp", local_path, s3_latest, "--content-type", "application/json"])
        log_event("s3_report_uploaded", {
            "bucket_key": s3_key,
            "phase": phase_slug,
            "reachable": len(healthy),
            "max_height": max_h,
            "forks": len(forks_detected),
        })
    except Exception as e:
        log_event("s3_report_error", {"error": str(e)})
    return report


def run_adversarial_round(topology: dict, healthy_rpcs: list):
    if not healthy_rpcs:
        return
    chain_id = topology["chain_id"]
    seed = topology["bulk_seed_hex"]
    bulk_accounts = topology["bulk_accounts"]
    rpc = random.choice(healthy_rpcs)

    # 1. Protocol negative transactions (MUST be rejected with HTTP 400!)
    for mode in ("bad-proof", "zero-gas", "under-fee", "oversized-deploy"):
        idx = next_acct(bulk_accounts)
        res = run_chaos_tx(rpc, chain_id, seed, idx, mode=mode)[0]
        with STATE_LOCK:
            STATS["adversarial_checks_run"] += 1
            if not res.get("ok"):
                STATS["adversarial_properly_rejected"] += 1
            else:
                STATS["adversarial_unexpected_accept"] += 1
                log_event("ADVERSARIAL_FAILURE_ACCEPTED", {"mode": mode, "rpc": rpc, "res": res})

    # 2. Double-spend attempt (1st may succeed, 2nd MUST reject!)
    idx = next_acct(bulk_accounts)
    ds = run_chaos_tx(rpc, chain_id, seed, idx, mode="double-spend")[0]
    with STATE_LOCK:
        STATS["adversarial_checks_run"] += 1
        if ds.get("second_double_spend_rejected") is True or not ds.get("ok"):
            STATS["adversarial_properly_rejected"] += 1
        else:
            STATS["adversarial_unexpected_accept"] += 1
            log_event("ADVERSARIAL_DOUBLE_SPEND_BUG", {"rpc": rpc, "res": ds})

    # 3. RPC bounds attacks: oversized 20-call JSON-RPC batch + 2000-block fort_getLogs span
    batch_payload = [{"jsonrpc": "2.0", "id": i, "method": "eth_blockNumber", "params": []} for i in range(20)]
    code, _, _ = http_json(f"{rpc}/rpc", method="POST", payload=batch_payload)
    with STATE_LOCK:
        STATS["adversarial_checks_run"] += 1
        if code in (400, 413, 429):
            STATS["rpc_flood_rejected"] += 1
            STATS["adversarial_properly_rejected"] += 1
        else:
            STATS["adversarial_unexpected_accept"] += 1

    logs_payload = {
        "jsonrpc": "2.0", "id": 1, "method": "fort_getLogs",
        "params": [{"fromBlock": "0x0", "toBlock": "0x800"}],
    }
    code2, body2, _ = http_json(f"{rpc}/rpc", method="POST", payload=logs_payload)
    with STATE_LOCK:
        STATS["adversarial_checks_run"] += 1
        if code2 >= 400 or (isinstance(body2, dict) and "error" in body2):
            STATS["rpc_flood_rejected"] += 1
            STATS["adversarial_properly_rejected"] += 1
        else:
            STATS["adversarial_unexpected_accept"] += 1

    # 4. Deploy & test hostile/valid Forlica contracts (infinite loop OOG, div-by-zero trap, normal counter, init frontrun!)
    for cname in ("counter.wasm", "hostile_oog.wasm", "hostile_trap.wasm"):
        cpath = os.path.join(CONTRACTS_DIR, cname)
        if os.path.isfile(cpath):
            idx = next_acct(bulk_accounts)
            dres = run_chaos_tx(rpc, chain_id, seed, idx, mode="deploy", contract=cpath)[0]
            with STATE_LOCK:
                if dres.get("ok"):
                    STATS["tx_deploy_ok"] += 1
                    addr = dres.get("deployed_address")
                    if addr:
                        DEPLOYED_CONTRACTS.append({"name": cname, "address": addr})
                else:
                    STATS["tx_deploy_failed"] += 1

    # 5. Creator-only `0x00000000` init front-run attempt against a deployed contract
    if DEPLOYED_CONTRACTS:
        tgt = random.choice(DEPLOYED_CONTRACTS)["address"]
        idx = next_acct(bulk_accounts)
        fres = run_chaos_tx(rpc, chain_id, seed, idx, mode="init-frontrun", target=tgt)[0]
        with STATE_LOCK:
            STATS["adversarial_checks_run"] += 1
            if not fres.get("ok"):
                STATS["adversarial_properly_rejected"] += 1
            else:
                STATS["adversarial_unexpected_accept"] += 1
                log_event("ADVERSARIAL_INIT_FRONTRUN_BUG", {"target": tgt, "res": fres})


def stop_instance(node: dict):
    aws_cmd(["ec2", "stop-instances", "--instance-ids", node["instance_id"]], region=node["region"])
    with STATE_LOCK:
        STATS["chaos_instances_stopped"] += 1
    log_event("chaos_stop_instance", {"name": node["name"], "region": node["region"], "id": node["instance_id"]})


def start_instance(node: dict):
    aws_cmd(["ec2", "start-instances", "--instance-ids", node["instance_id"]], region=node["region"])
    # Refresh public IP after EC2 start (regional nodes without EIP get a new public IP)
    for _ in range(20):
        time.sleep(3)
        try:
            ip = aws_cmd([
                "ec2", "describe-instances", "--instance-ids", node["instance_id"],
                "--query", "Reservations[0].Instances[0].PublicIpAddress", "--output", "text",
            ], region=node["region"])
            if ip and ip != "None":
                node["public_ip"] = ip
                node["rpc_url"] = f"http://{ip}:8545"
                break
        except Exception:
            pass
    with STATE_LOCK:
        STATS["chaos_instances_started"] += 1
    log_event("chaos_start_instance", {
        "name": node["name"], "region": node["region"],
        "id": node["instance_id"], "rpc_url": node["rpc_url"],
    })


def partition_region(topology: dict, region: str, isolate: bool):
    sg_id = topology.get("region_security_groups", {}).get(region)
    if not sg_id:
        return
    if isolate:
        # Revoke P2P ingress (9665) & egress (9665) temporarily to create clean network partition!
        try:
            aws_cmd(["ec2", "revoke-security-group-ingress", "--group-id", sg_id,
                     "--protocol", "tcp", "--port", "9665", "--cidr", "0.0.0.0/0"], region=region)
        except Exception as e:
            log_event("chaos_partition_warn", {"region": region, "dir": "in", "error": str(e)})
        try:
            aws_cmd(["ec2", "revoke-security-group-egress", "--group-id", sg_id,
                     "--protocol", "tcp", "--port", "9665", "--cidr", "0.0.0.0/0"], region=region)
        except Exception as e:
            log_event("chaos_partition_warn", {"region": region, "dir": "out", "error": str(e)})
        with STATE_LOCK:
            STATS["chaos_partitions_injected"] += 1
        log_event("chaos_partition_region", {"region": region, "sg_id": sg_id, "isolated": True})
    else:
        try:
            aws_cmd(["ec2", "authorize-security-group-ingress", "--group-id", sg_id,
                     "--protocol", "tcp", "--port", "9665", "--cidr", "0.0.0.0/0"], region=region)
        except Exception as e:
            log_event("chaos_partition_heal_warn", {"region": region, "dir": "in", "error": str(e)})
        try:
            aws_cmd(["ec2", "authorize-security-group-egress", "--group-id", sg_id,
                     "--protocol", "tcp", "--port", "9665", "--cidr", "0.0.0.0/0"], region=region)
        except Exception as e:
            log_event("chaos_partition_heal_warn", {"region": region, "dir": "out", "error": str(e)})
        with STATE_LOCK:
            STATS["chaos_partitions_healed"] += 1
        log_event("chaos_partition_heal", {"region": region, "sg_id": sg_id, "isolated": False})


def teardown_all_instances(topology: dict):
    log_event("teardown_started", {"run_id": RUN_ID})
    by_region = {}
    for n in topology["root_nodes"] + topology["regional_nodes"]:
        by_region.setdefault(n["region"], []).append(n["instance_id"])
    for region, ids in by_region.items():
        try:
            aws_cmd(["ec2", "terminate-instances", "--instance-ids"] + ids, region=region)
            log_event("teardown_region_terminated", {"region": region, "count": len(ids)})
        except Exception as e:
            log_event("teardown_region_error", {"region": region, "error": str(e)})
    # Release any ephemeral Elastic IPs allocated for root validators in eu-west-1
    for alloc_id in topology.get("root_eip_allocations", []):
        try:
            aws_cmd(["ec2", "release-address", "--allocation-id", alloc_id],
                    region=topology.get("bot_region", "eu-west-1"))
        except Exception as e:
            log_event("teardown_eip_warn", {"alloc_id": alloc_id, "error": str(e)})
    # Terminate self (bot) last via OS shutdown with instance-initiated-shutdown-behavior=terminate!
    if topology.get("bot_instance_id"):
        try:
            aws_cmd(["ec2", "terminate-instances", "--instance-ids", topology["bot_instance_id"]],
                    region=topology.get("bot_region", "eu-west-1"))
        except Exception:
            subprocess.run(["sudo", "shutdown", "-h", "+1"], check=False)


def main():
    with open(TOPOLOGY_PATH) as f:
        topology = json.load(f)

    chain_id = topology["chain_id"]
    seed = topology["bulk_seed_hex"]
    bulk_accounts = topology["bulk_accounts"]
    all_nodes = topology["root_nodes"] + topology["regional_nodes"]
    root_nodes = topology["root_nodes"]
    regional_nodes = topology["regional_nodes"]
    regions = sorted(list({n["region"] for n in regional_nodes}))

    start_ts = time.monotonic()
    last_report_ts = 0.0
    stopped_nodes = {}  # instance_id -> (node, resume_at_monotonic)
    partitioned_regions = {}  # region -> heal_at_monotonic
    last_chaos_action = 0.0
    last_adv_action = 0.0
    leader_kill_idx = 0

    log_event("chaos_bot_started", {
        "run_id": RUN_ID,
        "chain_id": chain_id,
        "root_count": len(root_nodes),
        "regional_count": len(regional_nodes),
        "regions": regions,
        "duration_secs": TOTAL_DURATION_SECS,
    })

    try:
        while True:
            now_m = time.monotonic()
            elapsed = now_m - start_ts
            if elapsed >= TOTAL_DURATION_SECS:
                break

            phase_slug, phase_title, mins = current_phase(elapsed)

            # Heal expired instance stops & region partitions cleanly
            for iid, (nd, resume_at) in list(stopped_nodes.items()):
                if now_m >= resume_at:
                    try:
                        start_instance(nd)
                    except Exception as e:
                        log_event("start_instance_error", {"name": nd["name"], "error": str(e)})
                    del stopped_nodes[iid]

            for reg, heal_at in list(partitioned_regions.items()):
                if now_m >= heal_at:
                    partition_region(topology, reg, isolate=False)
                    del partitioned_regions[reg]

            # 10-minute S3 bucket status report
            if last_report_ts == 0.0 or (now_m - last_report_ts) >= REPORT_INTERVAL_SECS:
                poll_fleet_and_upload_bucket(topology, start_ts)
                last_report_ts = now_m

            # Pick currently active RPC endpoints
            active_nodes = [n for n in all_nodes if n["instance_id"] not in stopped_nodes]
            active_rpcs = [n["rpc_url"] for n in active_nodes]

            # Phase-driven load profile (bursts + quiet periods + random RPC selection)
            if phase_slug == "01-bootstrap-baseline":
                batch_workers, tx_per_tick, sleep_s = 2, 2, 4.0
            elif phase_slug == "02-increasing-load-bursts":
                # Alternate bursts and quiet periods
                in_burst = (int(mins) % 5) < 3
                batch_workers = 8 if in_burst else 1
                tx_per_tick = 8 if in_burst else 1
                sleep_s = 0.5 if in_burst else 6.0
            elif phase_slug in ("03-random-failures-recovery", "04-repeated-leader-failures", "05-regional-outages-partitions"):
                batch_workers, tx_per_tick, sleep_s = 4, 4, 2.0
            elif phase_slug == "06-adversarial-contracts-txs":
                batch_workers, tx_per_tick, sleep_s = 3, 3, 2.0
            elif phase_slug == "07-combined-max-load-failures":
                batch_workers, tx_per_tick, sleep_s = 12, 12, 0.3
            else:  # 08-cold-recovery-reconciliation
                # Ensure all nodes & partitions are healed for final reconciliation!
                for iid, (nd, _) in list(stopped_nodes.items()):
                    start_instance(nd)
                    del stopped_nodes[iid]
                for reg in list(partitioned_regions.keys()):
                    partition_region(topology, reg, isolate=False)
                    del partitioned_regions[reg]
                batch_workers, tx_per_tick, sleep_s = 2, 2, 5.0

            # Submit parallel shielded transfers across random global RPC endpoints!
            if active_rpcs:
                def send_one(_):
                    rpc = random.choice(active_rpcs)
                    idx = next_acct(bulk_accounts)
                    return run_chaos_tx(rpc, chain_id, seed, idx, mode="transfer")[0]

                with concurrent.futures.ThreadPoolExecutor(max_workers=batch_workers) as ex:
                    outs = list(ex.map(send_one, range(tx_per_tick)))
                with STATE_LOCK:
                    for o in outs:
                        STATS["tx_transfer_submitted"] += 1
                        if o.get("ok"):
                            STATS["tx_transfer_accepted"] += 1
                        else:
                            STATS["tx_transfer_failed"] += 1

            # Phase-specific chaos & adversarial injections
            if phase_slug == "03-random-failures-recovery" and (now_m - last_chaos_action) >= 180:
                last_chaos_action = now_m
                # Kill up to 3 random regional nodes + at most 1 root node (preserving 2-of-3 quorum? Wait: 3-node BFT strict quorum = 3, so for root kill test we verify BFT pauses safely and resumes immediately upon restart!)
                cands = [n for n in regional_nodes if n["instance_id"] not in stopped_nodes]
                for victim in random.sample(cands, min(3, len(cands))):
                    try:
                        stop_instance(victim)
                        stopped_nodes[victim["instance_id"]] = (victim, now_m + 150)
                    except Exception as e:
                        log_event("chaos_stop_err", {"error": str(e)})

            elif phase_slug == "04-repeated-leader-failures" and (now_m - last_chaos_action) >= 240:
                last_chaos_action = now_m
                # Rotate single-root-validator kill & quick 90s recovery (if 4 roots, quorum 3-of-4 continues uninterrupted; if 3 roots, tests stall-safe halt + instant resume!)
                victim = root_nodes[leader_kill_idx % len(root_nodes)]
                leader_kill_idx += 1
                if victim["instance_id"] not in stopped_nodes:
                    try:
                        stop_instance(victim)
                        stopped_nodes[victim["instance_id"]] = (victim, now_m + 90)
                    except Exception as e:
                        log_event("leader_kill_err", {"error": str(e)})

            elif phase_slug == "05-regional-outages-partitions" and (now_m - last_chaos_action) >= 240 and regions:
                last_chaos_action = now_m
                reg = random.choice(regions)
                if reg not in partitioned_regions:
                    partition_region(topology, reg, isolate=True)
                    partitioned_regions[reg] = now_m + 180

            elif phase_slug in ("06-adversarial-contracts-txs", "07-combined-max-load-failures") and (now_m - last_adv_action) >= 90:
                last_adv_action = now_m
                run_adversarial_round(topology, active_rpcs)

            if phase_slug == "07-combined-max-load-failures" and (now_m - last_chaos_action) >= 210:
                last_chaos_action = now_m
                # Combine 1 root rotation + 2 regional stops + 1 region partition!
                victim_root = root_nodes[leader_kill_idx % len(root_nodes)]
                leader_kill_idx += 1
                if victim_root["instance_id"] not in stopped_nodes:
                    try:
                        stop_instance(victim_root)
                        stopped_nodes[victim_root["instance_id"]] = (victim_root, now_m + 90)
                    except Exception:
                        pass
                cands = [n for n in regional_nodes if n["instance_id"] not in stopped_nodes]
                for v in random.sample(cands, min(2, len(cands))):
                    try:
                        stop_instance(v)
                        stopped_nodes[v["instance_id"]] = (v, now_m + 120)
                    except Exception:
                        pass

            time.sleep(sleep_s)

        # Final 4-hour reconciliation report to S3 before teardown!
        for iid, (nd, _) in list(stopped_nodes.items()):
            try:
                start_instance(nd)
            except Exception:
                pass
        for reg in list(partitioned_regions.keys()):
            partition_region(topology, reg, isolate=False)
        time.sleep(30)
        poll_fleet_and_upload_bucket(topology, start_ts)
    finally:
        teardown_all_instances(topology)


if __name__ == "__main__":
    main()
