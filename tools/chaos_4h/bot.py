#!/usr/bin/env python3
"""
Fortitude v0.9.0 — Maranaia Global Chaos Test II Controller.

Restart-safe, checkpoint-persisted 4-hour global adversarial orchestrator:
- Persists atomic durable checkpoint (`state.py`) with wall-clock start/deadline timestamps,
  deterministic PRNG state, idempotent chaos actions, stopped-instance recovery deadlines,
  active SG partition backups, tx counters, telemetry queue, and cost/transfer metering.
- On restart: resumes original timeline (NEVER resets to Phase 1), rediscovers live EC2
  states/IPs via AWS APIs, reconciles interrupted actions, and restores overdue instances
  and security-group partitions immediately.
- Runs decoupled high-throughput load via `fort chaos-load` (parallel STARK provers,
  bounded queue, progressive saturation ladder 1 -> 5 -> 10 -> 25 -> 50 -> 100 -> 250 TPS,
  independent finality tracking — NEVER counts RPC acceptance as finalised TPS!).
- Runs independent Correctness Oracle (`oracle.py`) on every telemetry bucket and halts/tears
  down early with preserved forensic evidence if any critical consensus/supply failure occurs
  or if estimated AWS spend exceeds the authorised budget.
"""

from __future__ import annotations

import datetime
import json
import os
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request
from typing import Dict, List, Optional, Tuple

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from oracle import CorrectnessOracle
from state import CheckpointStore, utc_iso, utc_now

TOTAL_DURATION_SECS = int(os.environ.get("CHAOS_DURATION_SECS", str(4 * 3600)))
REPORT_INTERVAL_SECS = int(os.environ.get("CHAOS_REPORT_INTERVAL_SECS", "600"))
FORT_BIN = os.environ.get("FORT_BIN", "/usr/local/bin/fort")
TOPOLOGY_PATH = os.environ.get("CHAOS_TOPOLOGY_JSON", "/opt/fort-chaos/topology.json")
CHECKPOINT_PATH = os.environ.get("CHAOS_CHECKPOINT_JSON", "/opt/fort-chaos/state/checkpoint.json")
EVIDENCE_DIR = os.environ.get("CHAOS_EVIDENCE_DIR", "/opt/fort-chaos/evidence")
TELEMETRY_DIR = os.environ.get("CHAOS_TELEMETRY_DIR", "/opt/fort-chaos/telemetry")
CONTRACTS_DIR = os.environ.get("CHAOS_CONTRACTS_DIR", "/opt/fort-chaos/contracts")
S3_BUCKET = os.environ.get("CHAOS_S3_BUCKET", "testnet-maranaia")
S3_PREFIX = os.environ.get("CHAOS_S3_PREFIX", "chaos-4h-logs")
RUN_ID = os.environ.get("CHAOS_RUN_ID", utc_now().strftime("run-%Y%m%dT%H%M%SZ"))
PRNG_SEED = int(os.environ.get("CHAOS_PRNG_SEED", "431402"))
BUDGET_LIMIT_USD = float(os.environ.get("CHAOS_BUDGET_LIMIT_USD", "45.0"))
DRY_RUN_AWS = os.environ.get("CHAOS_DRY_RUN_AWS", "0") == "1"
ENABLE_SELF_RESTART_TEST = os.environ.get("CHAOS_SELF_RESTART_TEST", "1") == "1"
PROVER_WORKERS = int(os.environ.get("CHAOS_PROVER_WORKERS", "0"))

PHASES = [
    (0, 30, "01-bootstrap-baseline", "Bootstrap validation, baseline throughput and global synchronization"),
    (30, 60, "02-load-bursts-saturation", "Increasing load, bursts, quiet periods and saturation discovery"),
    (60, 90, "03-random-failures-churn", "Random node failures, restarts, churn and peer rediscovery"),
    (90, 120, "04-leader-failures-bot-restart", "Repeated leader failures, view changes and chaos-controller restart"),
    (120, 150, "05-regional-partitions-quorum-loss", "Regional outages, partitions, latency and quorum-loss recovery"),
    (150, 180, "06-adversarial-validation", "Adversarial transactions, contracts, custody and proof validation"),
    (180, 210, "07-combined-load-failures-v13", "Combined high load, failures, storage and proof-network workloads"),
    (210, 240, "08-cold-recovery-reconciliation", "Cold-node reconstruction, backlog drainage and final reconciliation"),
]

SATURATION_TIERS_TPS = [1, 5, 10, 25, 50, 100, 250]


PHASE_MODE = os.environ.get("CHAOS_PHASE_MODE", "full")


def phase_for_elapsed(elapsed_secs: float, total_duration_secs: int = TOTAL_DURATION_SECS) -> Tuple[str, str, float]:
    mins_real = elapsed_secs / 60.0
    if PHASE_MODE == "p7-p8":
        half = max(60.0, total_duration_secs / 2.0)
        if elapsed_secs < half:
            return ("07-combined-load-failures-v13", "Combined high load, failures, storage and proof-network workloads", mins_real)
        return ("08-cold-recovery-reconciliation", "Cold-node reconstruction, backlog drainage and final reconciliation", mins_real)
    # Scale phase boundaries proportionally if running a short rehearsal (< 4h)
    scale = total_duration_secs / float(4 * 3600)
    mins_scaled = mins_real / max(scale, 1e-6)
    for start_m, end_m, slug, title in PHASES:
        if start_m <= mins_scaled < end_m:
            return slug, title, mins_real
    return PHASES[-1][2], PHASES[-1][3], mins_real


def aws_cmd(args: List[str], region: Optional[str] = None, timeout: int = 35) -> str:
    if DRY_RUN_AWS:
        return ""
    cmd = ["aws"]
    if region:
        cmd += ["--region", region]
    cmd += args
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if res.returncode != 0:
        raise RuntimeError(f"aws {' '.join(args[:4])} failed: {res.stderr.strip()[:400]}")
    return res.stdout.strip()


def http_json(url: str, method: str = "GET", payload=None, timeout: float = 6.0):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            return resp.status, json.loads(body)
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", errors="replace")
        try:
            return e.code, json.loads(body)
        except Exception:
            return e.code, {"raw": body[:300]}
    except Exception as e:
        return 0, {"error": str(e)}


def log_ev(store: CheckpointStore, kind: str, detail: dict) -> None:
    ev = store.append_event(kind, detail)
    print(json.dumps(ev), flush=True)


def run_chaos_load(
    store: CheckpointStore,
    rpcs: List[str],
    chain_id: int,
    bulk_seed_hex: str,
    bulk_accounts: int,
    count: int,
    target_tps: float,
    pregen_count: int = 0,
    track_finality: bool = True,
) -> dict:
    if not rpcs or count <= 0:
        return {}
    start_idx = store.reserve_accounts(count, bulk_accounts)
    cmd = [
        FORT_BIN,
        "chaos-load",
        "--rpcs", ",".join(rpcs),
        "--chain-id", str(chain_id),
        "--start-index", str(start_idx),
        "--count", str(count),
        "--target-tps", str(target_tps),
        "--pregen-count", str(pregen_count),
        "--queue-capacity", str(max(256, pregen_count + 32)),
        "--track-finality", "true" if track_finality else "false",
        "--finality-timeout-secs", "60",
    ]
    if PROVER_WORKERS > 0:
        cmd += ["--prover-workers", str(PROVER_WORKERS)]
    sub_env = {**os.environ, "FORT_BULK_SEED_HEX": bulk_seed_hex}
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=180, env=sub_env)
    if res.returncode != 0:
        log_ev(store, "chaos_load_error", {"target_tps": target_tps, "err": res.stderr.strip()[:300]})
        return {}
    data = json.loads(res.stdout)
    c = store.state["tx_counters"]
    c["proof_gen_ok"] += int(data.get("proof_gen_ok", 0))
    c["proof_gen_failed"] += int(data.get("proof_gen_failed", 0))
    c["transport_failed"] += int(data.get("transport_failed", 0))
    c["rpc_rejected"] += int(data.get("rpc_rejected", 0))
    c["mempool_accepted"] += int(data.get("mempool_accepted", 0))
    c["duplicate_submissions"] += int(data.get("duplicate_submissions", 0))
    c["finalised"] += int(data.get("finalised", 0))
    c["expired_unresolved"] += int(data.get("expired_unresolved", 0))
    # Approximate ~60 KB transfer per submitted shielded tx
    store.add_transferred_bytes(int(data.get("submitted", 0)) * 60_000)
    store.save()
    return data


def run_chaos_tx_mode(
    store: CheckpointStore,
    rpc: str,
    chain_id: int,
    bulk_seed_hex: str,
    bulk_accounts: int,
    mode: str,
    contract: Optional[str] = None,
    target: Optional[str] = None,
    payload_hex: str = "",
) -> dict:
    idx = store.reserve_accounts(1, bulk_accounts)
    cmd = [
        FORT_BIN, "chaos-tx",
        "--rpc", rpc,
        "--chain-id", str(chain_id),
        "--account-index", str(idx),
        "--count", "1",
        "--mode", mode,
    ]
    if contract:
        cmd += ["--contract", contract]
    if target:
        cmd += ["--target", target]
    if payload_hex:
        cmd += ["--payload-hex", payload_hex]
    sub_env = {**os.environ, "FORT_BULK_SEED_HEX": bulk_seed_hex}
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=45, env=sub_env)
    if res.returncode != 0:
        return {"ok": False, "error": res.stderr.strip()[:300], "mode": mode, "rpc": rpc}
    try:
        arr = json.loads(res.stdout)
        return arr[0] if isinstance(arr, list) and arr else {"ok": False, "error": "empty output"}
    except Exception:
        return {"ok": False, "error": res.stdout[:300], "mode": mode}


def stop_node_idempotent(store: CheckpointStore, node: dict, duration_secs: int, action_id: str) -> None:
    iid = node["instance_id"]
    if iid in store.state["stopped_instances"]:
        return
    if not store.begin_action(action_id, "stop_instance", {"instance_id": iid, "name": node["name"], "region": node["region"], "duration_secs": duration_secs}):
        return
    try:
        aws_cmd(["ec2", "stop-instances", "--instance-ids", iid], region=node["region"])
        now = time.time()
        store.state["stopped_instances"][iid] = {
            "instance_id": iid,
            "name": node["name"],
            "region": node["region"],
            "role": node.get("role", "rpc"),
            "stopped_epoch": now,
            "resume_epoch": now + duration_secs,
            "action_id": action_id,
        }
        store.finish_action(action_id, {"stopped": True, "resume_utc": utc_iso(now + duration_secs)})
        log_ev(store, "chaos_stop_instance", {"action_id": action_id, "name": node["name"], "role": node.get("role"), "region": node["region"], "duration_secs": duration_secs})
    except Exception as e:
        store.finish_action(action_id, {"stopped": False, "error": str(e)})
        log_ev(store, "chaos_stop_error", {"action_id": action_id, "name": node["name"], "error": str(e)})


def start_node_idempotent(store: CheckpointStore, iid: str, reason: str = "scheduled_resume") -> None:
    nd = store.state["nodes"].get(iid)
    if not nd:
        store.state["stopped_instances"].pop(iid, None)
        store.save()
        return
    action_id = f"start-{iid}-{int(time.time() // 15)}"
    store.begin_action(action_id, "start_instance", {"instance_id": iid, "name": nd["name"], "reason": reason})
    try:
        aws_cmd(["ec2", "start-instances", "--instance-ids", iid], region=nd["region"])
        if not DRY_RUN_AWS:
            for _ in range(25):
                time.sleep(3)
                ip = aws_cmd(
                    [
                        "ec2", "describe-instances", "--instance-ids", iid,
                        "--query", "Reservations[0].Instances[0].PublicIpAddress", "--output", "text",
                    ],
                    region=nd["region"],
                )
                if ip and ip != "None":
                    nd["public_ip"] = ip
                    nd["rpc_url"] = f"http://{ip}:8545"
                    break
        store.state["stopped_instances"].pop(iid, None)
        store.finish_action(action_id, {"started": True, "rpc_url": nd["rpc_url"]})
        log_ev(store, "chaos_start_instance", {"name": nd["name"], "region": nd["region"], "rpc_url": nd["rpc_url"], "reason": reason})
    except Exception as e:
        store.finish_action(action_id, {"started": False, "error": str(e)})
        log_ev(store, "chaos_start_error", {"name": nd["name"], "error": str(e)})


def partition_region_idempotent(store: CheckpointStore, topology: dict, region: str, duration_secs: int, action_id: str) -> None:
    if region in store.state["active_partitions"]:
        return
    sg_id = topology.get("region_security_groups", {}).get(region)
    if not sg_id:
        return
    if not store.begin_action(action_id, "partition_region", {"region": region, "sg_id": sg_id, "duration_secs": duration_secs}):
        return
    # Snapshot original SG rules BEFORE mutation for exact crash-safe restoration (BENCH-001: never widen to world CIDR!).
    orig_sg = {}
    try:
        raw = aws_cmd(["ec2", "describe-security-groups", "--group-ids", sg_id, "--output", "json"], region=region)
        if raw:
            orig_sg = json.loads(raw).get("SecurityGroups", [{}])[0]
    except Exception:
        pass
    p2p_ingress = [
        p for p in orig_sg.get("IpPermissions", [])
        if p.get("IpProtocol") == "tcp" and p.get("FromPort") == 9665 and p.get("ToPort") == 9665
    ]
    p2p_egress = [
        p for p in orig_sg.get("IpPermissionsEgress", [])
        if p.get("IpProtocol") == "tcp" and p.get("FromPort") == 9665 and p.get("ToPort") == 9665
    ]
    for direction, perms in (
        ("revoke-security-group-ingress", p2p_ingress),
        ("revoke-security-group-egress", p2p_egress),
    ):
        if perms:
            try:
                aws_cmd(
                    ["ec2", direction, "--group-id", sg_id, "--ip-permissions", json.dumps(perms)],
                    region=region,
                )
            except Exception:
                pass
    now = time.time()
    store.state["active_partitions"][region] = {
        "region": region,
        "sg_id": sg_id,
        "isolated_epoch": now,
        "heal_epoch": now + duration_secs,
        "original_ingress": p2p_ingress,
        "original_egress": p2p_egress,
        "action_id": action_id,
    }
    store.finish_action(action_id, {"isolated": True, "heal_utc": utc_iso(now + duration_secs)})
    log_ev(store, "chaos_partition_region", {"region": region, "sg_id": sg_id, "duration_secs": duration_secs})


def heal_region_partition(store: CheckpointStore, region: str, reason: str = "scheduled_heal") -> None:
    rec = store.state["active_partitions"].get(region)
    if not rec:
        return
    sg_id = rec["sg_id"]
    # BENCH-001: Restore ONLY the exact pre-partition snapshotted SG rules (never authorize world CIDR!).
    for direction, key in (
        ("authorize-security-group-ingress", "original_ingress"),
        ("authorize-security-group-egress", "original_egress"),
    ):
        perms = rec.get(key) or []
        if perms:
            try:
                aws_cmd(
                    ["ec2", direction, "--group-id", sg_id, "--ip-permissions", json.dumps(perms)],
                    region=region,
                )
            except Exception:
                pass
    store.state["active_partitions"].pop(region, None)
    store.save()
    log_ev(store, "chaos_partition_heal", {"region": region, "sg_id": sg_id, "reason": reason})


def heal_due_or_all(store: CheckpointStore, force_all: bool = False) -> None:
    now = time.time()
    for iid, rec in list(store.state["stopped_instances"].items()):
        if force_all or now >= float(rec.get("resume_epoch", 0)):
            start_node_idempotent(store, iid, reason="forced_heal" if force_all else "scheduled_resume")
    for reg, rec in list(store.state["active_partitions"].items()):
        if force_all or now >= float(rec.get("heal_epoch", 0)):
            heal_region_partition(store, reg, reason="forced_heal" if force_all else "scheduled_heal")


def record_adv(store: CheckpointStore, category: str, properly_rejected: bool, detail: dict) -> None:
    adv = store.state["adversarial_counters"]
    adv["checks_run"] += 1
    cat = adv["by_category"].setdefault(category, {"run": 0, "rejected": 0, "unexpected_accept": 0})
    cat["run"] += 1
    if properly_rejected:
        adv["properly_rejected"] += 1
        cat["rejected"] += 1
    else:
        adv["unexpected_accept"] += 1
        cat["unexpected_accept"] += 1
        store.state["critical_failures"].append({
            "ts": utc_iso(),
            "kind": f"ADVERSARIAL_ACCEPTED_{category}",
            "detail": detail,
        })
        log_ev(store, "CRITICAL_ADVERSARIAL_ACCEPTED", {"category": category, **detail})
    store.save()


def run_adversarial_suite(store: CheckpointStore, topology: dict, healthy_rpcs: List[str]) -> None:
    if not healthy_rpcs:
        return
    chain_id = topology["chain_id"]
    seed = topology["bulk_seed_hex"]
    bulk_accounts = topology["bulk_accounts"]
    rpc = store.rng.choice(healthy_rpcs)

    # 1. Invalid proofs, witnesses, cross-network replay, fees, oversized WASM, invalid System tx (must reject at ingress)
    for mode in (
        "bad-proof",
        "bad-witness",
        "cross-network-replay",
        "zero-gas",
        "under-fee",
        "oversized-deploy",
        "bad-system-tx",
    ):
        res = run_chaos_tx_mode(store, rpc, chain_id, seed, bulk_accounts, mode=mode)
        record_adv(store, mode, not res.get("ok"), {"rpc": rpc, "res": res})

    # 1b. Malformed WASM: must either reject at ingress OR revert cleanly on-chain with zero deployed code
    mw = run_chaos_tx_mode(store, rpc, chain_id, seed, bulk_accounts, mode="malformed-wasm")
    mw_ok_rejected = not mw.get("ok")
    if mw.get("ok") and isinstance(mw.get("response"), dict) and mw["response"].get("tx_hash"):
        txh = mw["response"]["tx_hash"]
        for _ in range(15):
            rc, rbody = http_json(f"{rpc}/receipt/{txh}", timeout=3.0)
            if rc == 200 and isinstance(rbody, dict) and "success" in rbody:
                mw_ok_rejected = rbody.get("success") is False
                break
            time.sleep(1.0)
    record_adv(store, "malformed-wasm", mw_ok_rejected, {"rpc": rpc, "res": mw})

    # 2. Concurrent / sequential double-spend rejection
    ds = run_chaos_tx_mode(store, rpc, chain_id, seed, bulk_accounts, mode="double-spend")
    record_adv(store, "double-spend", bool(ds.get("second_double_spend_rejected") or not ds.get("ok")), {"rpc": rpc, "res": ds})

    # 3. Oversized JSON-RPC batch & fort_getLogs span DoS rejection
    batch_payload = [{"jsonrpc": "2.0", "id": i, "method": "fort_blockNumber", "params": []} for i in range(24)]
    c1, _ = http_json(f"{rpc}/rpc", method="POST", payload=batch_payload)
    if c1 in (400, 413, 429):
        store.state["adversarial_counters"]["rpc_flood_rejected"] += 1
    record_adv(store, "rpc-oversized-batch", c1 in (400, 413, 429), {"rpc": rpc, "http": c1})

    # fort_getLogs clamps toBlock to current chain tip, so a 0..2048 query only exceeds the
    # 1,000-block span cap once chain height > 1,050; on young chains test malformed block tag (-32602).
    cur_h = max((int(n.get("height") or 0) for n in store.all_nodes()), default=0)
    if cur_h > 1050:
        log_params = [{"fromBlock": "0x0", "toBlock": "0x800"}]
    else:
        log_params = [{"fromBlock": "0xZZZZ_INVALID"}]
    c2, b2 = http_json(f"{rpc}/rpc", method="POST", payload={"jsonrpc": "2.0", "id": 1, "method": "fort_getLogs", "params": log_params})
    ok_rej2 = c2 >= 400 or (isinstance(b2, dict) and "error" in b2)
    if ok_rej2:
        store.state["adversarial_counters"]["rpc_flood_rejected"] += 1
    record_adv(store, "rpc-oversized-logs", ok_rej2, {"rpc": rpc, "http": c2, "cur_h": cur_h})

    # 4. Deploy valid + hostile Forlica contracts (OOG loop, trap, counter) & test init-frontrun + custody-unauth
    for cname in ("counter.wasm", "hostile_oog.wasm", "hostile_trap.wasm"):
        cpath = os.path.join(CONTRACTS_DIR, cname)
        if os.path.isfile(cpath):
            dres = run_chaos_tx_mode(store, rpc, chain_id, seed, bulk_accounts, mode="deploy", contract=cpath)
            if dres.get("ok"):
                store.state["tx_counters"]["deploy_ok"] += 1
                if dres.get("deployed_address"):
                    store.state["deployed_contracts"].append({"name": cname, "address": dres["deployed_address"]})
            else:
                store.state["tx_counters"]["deploy_failed"] += 1
            store.save()

    if store.state["deployed_contracts"]:
        tgt = store.rng.choice(store.state["deployed_contracts"])["address"]
        fres = run_chaos_tx_mode(store, rpc, chain_id, seed, bulk_accounts, mode="init-frontrun", target=tgt)
        record_adv(store, "init-frontrun", not fres.get("ok"), {"target": tgt, "res": fres})
        cres = run_chaos_tx_mode(store, rpc, chain_id, seed, bulk_accounts, mode="custody-unauth", target=tgt)
        record_adv(store, "custody-unauth", not cres.get("ok"), {"target": tgt, "res": cres})

    # 5. Query storage, archive, and prover-network health endpoints & verify clean bounds on bogus custody query
    c3, b3 = http_json(f"{rpc}/custody/bucket/not-a-valid-hex-id")
    record_adv(store, "custody-invalid-query", c3 in (400, 404) or (isinstance(b3, dict) and "error" in b3), {"http": c3})


def flush_pending_s3_uploads(store: CheckpointStore) -> None:
    remaining = []
    for item in list(store.state.get("telemetry_pending_uploads", [])):
        try:
            aws_cmd(["s3", "cp", item["local_path"], item["s3_key"], "--content-type", "application/json"])
            if item.get("s3_latest"):
                aws_cmd(["s3", "cp", item["local_path"], item["s3_latest"], "--content-type", "application/json"])
            if item["bucket_tag"] not in store.state["telemetry_buckets_uploaded"]:
                store.state["telemetry_buckets_uploaded"].append(item["bucket_tag"])
        except Exception:
            remaining.append(item)
    store.state["telemetry_pending_uploads"] = remaining
    store.save()


def collect_and_upload_telemetry(store: CheckpointStore, oracle: CorrectnessOracle, label_override: Optional[str] = None) -> dict:
    elapsed = store.elapsed_secs()
    phase_slug, phase_title, mins = phase_for_elapsed(elapsed, store.state["duration_secs"])
    store.state["current_phase_slug"] = phase_slug

    audit = oracle.run_audit_pass(store.all_nodes())
    store.add_transferred_bytes(oracle.total_bytes_read)
    oracle.total_bytes_read = 0
    store.record_fleet_p2p_bytes_tx({
        n["name"]: int(n.get("p2p_bytes_tx", 0))
        for n in audit.get("nodes", [])
        if n.get("p2p_bytes_tx") is not None
    })
    cost = store.update_cost_estimate()

    if audit["critical_failures"]:
        store.state["critical_failures"].extend(audit["critical_failures"])

    now = utc_now()
    bucket_min = (now.minute // 10) * 10
    bucket_tag = label_override or now.strftime(f"%Y%m%d-%H{bucket_min:02d}")
    os.makedirs(TELEMETRY_DIR, exist_ok=True)
    local_path = os.path.join(TELEMETRY_DIR, f"bucket-{bucket_tag}.json")

    report = {
        "schema_version": 2,
        "run_id": store.state["run_id"],
        "timestamp_utc": utc_iso(),
        "bucket_10m": bucket_tag,
        "elapsed_minutes": round(mins, 2),
        "remaining_minutes": round(store.remaining_secs() / 60.0, 2),
        "restart_count": store.state["restart_count"],
        "phase": {"slug": phase_slug, "title": phase_title},
        "chain_id": store.state["chain_id"],
        "fleet_summary": {k: v for k, v in audit.items() if k != "nodes"},
        "tx_counters": dict(store.state["tx_counters"]),
        "adversarial_counters": dict(store.state["adversarial_counters"]),
        "saturation_results": list(store.state["saturation_results"]),
        "stopped_instances": dict(store.state["stopped_instances"]),
        "active_partitions": {k: {kk: vv for kk, vv in v.items() if kk not in ("original_ingress", "original_egress")} for k, v in store.state["active_partitions"].items()},
        "cost_estimate": cost,
        "critical_failures": list(store.state["critical_failures"]),
        "nodes": audit["nodes"],
        "recent_events": list(store.state["recent_events"][-40:]),
    }

    with open(local_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    s3_key = f"s3://{S3_BUCKET}/{S3_PREFIX}/{store.state['run_id']}/bucket-{bucket_tag}.json"
    s3_latest = f"s3://{S3_BUCKET}/{S3_PREFIX}/{store.state['run_id']}/latest.json"
    try:
        aws_cmd(["s3", "cp", local_path, s3_key, "--content-type", "application/json"])
        aws_cmd(["s3", "cp", local_path, s3_latest, "--content-type", "application/json"])
        if bucket_tag not in store.state["telemetry_buckets_uploaded"]:
            store.state["telemetry_buckets_uploaded"].append(bucket_tag)
        log_ev(store, "telemetry_uploaded", {
            "bucket": bucket_tag, "phase": phase_slug,
            "reachable": audit["reachable_nodes"], "validators_online": audit["validators_online"],
            "max_height": audit["max_height"], "spread": audit["height_spread"],
            "forks": len(audit["forks_detected"]), "cost_usd": cost["estimated_total_usd"],
        })
    except Exception as e:
        store.state["telemetry_pending_uploads"].append({
            "bucket_tag": bucket_tag, "local_path": local_path, "s3_key": s3_key, "s3_latest": s3_latest,
        })
        log_ev(store, "telemetry_buffered_locally", {"bucket": bucket_tag, "error": str(e)})
    flush_pending_s3_uploads(store)
    store.state["last_bucket_epoch_utc"] = time.time()
    store.save()
    return report


def teardown_cluster(store: CheckpointStore, topology: dict, reason: str) -> None:
    log_ev(store, "teardown_started", {"run_id": store.state["run_id"], "reason": reason})
    # Always heal SGs first so nothing stays broken before termination
    for reg in list(store.state["active_partitions"].keys()):
        heal_region_partition(store, reg, reason="teardown")

    by_region: Dict[str, List[str]] = {}
    for n in store.all_nodes():
        by_region.setdefault(n["region"], []).append(n["instance_id"])
    for region, ids in by_region.items():
        try:
            aws_cmd(["ec2", "terminate-instances", "--instance-ids", *ids], region=region)
            log_ev(store, "teardown_terminated", {"region": region, "count": len(ids)})
        except Exception as e:
            log_ev(store, "teardown_error", {"region": region, "error": str(e)})

    for reg, alloc_ids in topology.get("eip_allocations_by_region", {}).items():
        for alloc_id in alloc_ids:
            try:
                aws_cmd(["ec2", "release-address", "--allocation-id", alloc_id], region=reg)
            except Exception as e:
                log_ev(store, "teardown_eip_warn", {"region": reg, "alloc_id": alloc_id, "error": str(e)})
    for alloc_id in topology.get("root_eip_allocations", []):
        try:
            aws_cmd(["ec2", "release-address", "--allocation-id", alloc_id], region=topology.get("bot_region", "eu-west-1"))
        except Exception as e:
            log_ev(store, "teardown_eip_warn", {"alloc_id": alloc_id, "error": str(e)})

    store.save()
    if topology.get("bot_instance_id") and not DRY_RUN_AWS:
        try:
            aws_cmd(["ec2", "terminate-instances", "--instance-ids", topology["bot_instance_id"]], region=topology.get("bot_region", "eu-west-1"))
        except Exception:
            subprocess.run(["sudo", "shutdown", "-h", "+1"], check=False)


def main() -> int:
    with open(TOPOLOGY_PATH, "r", encoding="utf-8") as f:
        topology = json.load(f)

    store = CheckpointStore(
        checkpoint_path=CHECKPOINT_PATH,
        topology=topology,
        run_id=RUN_ID,
        duration_secs=TOTAL_DURATION_SECS,
        prng_seed=PRNG_SEED,
        budget_limit_usd=BUDGET_LIMIT_USD,
    )

    val_regions = {
        n["validator_address"]: n["region"]
        for n in store.all_nodes()
        if n.get("validator_address")
    }
    oracle = CorrectnessOracle(
        fort_bin=FORT_BIN,
        evidence_dir=EVIDENCE_DIR,
        expected_chain_id=int(topology["chain_id"]),
        expected_genesis_supply_atomic=int(topology["bulk_accounts"]) * int(topology.get("amount_per_account", 10_000_000_000_000_000_000)),
        validator_regions_by_addr=val_regions,
    )

    if store.resumed:
        interrupted = store.mark_interrupted_on_restart()
        redisc = store.rediscover_aws_nodes(aws_cmd) if not DRY_RUN_AWS else {"dry_run": True}
        log_ev(store, "chaos_bot_resumed", {
            "restart_count": store.state["restart_count"],
            "elapsed_secs": round(store.elapsed_secs(), 1),
            "interrupted_reconciled": len(interrupted),
            "rediscovery": redisc,
        })
        heal_due_or_all(store, force_all=False)
    else:
        log_ev(store, "chaos_bot_started", {
            "run_id": RUN_ID,
            "chain_id": topology["chain_id"],
            "nodes_total": len(store.all_nodes()),
            "validators": len(store.nodes_by_role("validator")),
            "duration_secs": TOTAL_DURATION_SECS,
            "budget_limit_usd": BUDGET_LIMIT_USD,
        })
        collect_and_upload_telemetry(store, oracle, label_override="initial")

    chain_id = int(topology["chain_id"])
    seed = topology["bulk_seed_hex"]
    bulk_accounts = int(topology["bulk_accounts"])
    validators = store.nodes_by_role("validator")
    non_validators = [n for n in store.all_nodes() if n.get("role") != "validator"]
    regions = sorted({n["region"] for n in store.all_nodes()})
    sat_tier_idx = len(store.state["saturation_results"])

    abort_reason: Optional[str] = None
    try:
        while store.remaining_secs() > 0:
            elapsed = store.elapsed_secs()
            phase_slug, _, mins = phase_for_elapsed(elapsed, store.state["duration_secs"])
            store.state["current_phase_slug"] = phase_slug

            # 1. Heal overdue stops & partitions deterministically
            heal_due_or_all(store, force_all=False)

            # 2. Periodic 10-minute telemetry + independent correctness oracle audit
            now = time.time()
            if (now - float(store.state.get("last_bucket_epoch_utc", 0.0))) >= REPORT_INTERVAL_SECS:
                collect_and_upload_telemetry(store, oracle)

            # 3. Budget & critical-safety guardrails (Section 8)
            if store.state["critical_failures"]:
                abort_reason = "CRITICAL_SAFETY_FAILURE"
                log_ev(store, "ABORT_CRITICAL_SAFETY", {"count": len(store.state["critical_failures"])})
                break
            if store.budget_exceeded():
                abort_reason = "BUDGET_EXHAUSTED"
                log_ev(store, "ABORT_BUDGET_EXHAUSTED", store.state["cost_tracker"])
                break

            active_nodes = [n for n in store.all_nodes() if n["instance_id"] not in store.state["stopped_instances"]]
            active_rpcs = [n["rpc_url"] for n in active_nodes if n.get("rpc_url")]

            # 4. Phase-driven workload & fault injection
            if phase_slug == "01-bootstrap-baseline":
                run_chaos_load(store, active_rpcs, chain_id, seed, bulk_accounts, count=10, target_tps=2.0)
                time.sleep(4.0)

            elif phase_slug == "02-load-bursts-saturation":
                # Execute progressive saturation ladder: 1, 5, 10, 25, 50, 100, 250 TPS!
                if sat_tier_idx < len(SATURATION_TIERS_TPS):
                    tier = SATURATION_TIERS_TPS[sat_tier_idx]
                    cnt = min(max(tier * 4, 20), 300)
                    pregen = cnt if tier >= 25 else 0
                    res = run_chaos_load(store, active_rpcs, chain_id, seed, bulk_accounts, count=cnt, target_tps=float(tier), pregen_count=pregen)
                    if res:
                        store.state["saturation_results"].append({"tier_tps": tier, "ts": utc_iso(), **res})
                        store.save()
                    sat_tier_idx += 1
                    time.sleep(15.0)  # quiet period between saturation tiers
                else:
                    in_burst = (int(mins) % 5) < 3
                    run_chaos_load(store, active_rpcs, chain_id, seed, bulk_accounts, count=25 if in_burst else 5, target_tps=25.0 if in_burst else 1.0)
                    time.sleep(3.0 if in_burst else 10.0)

            elif phase_slug == "03-random-failures-churn":
                run_chaos_load(store, active_rpcs, chain_id, seed, bulk_accounts, count=12, target_tps=5.0)
                if (now - float(store.state.get("last_chaos_action_epoch_utc", 0.0))) >= 180:
                    store.state["last_chaos_action_epoch_utc"] = now
                    cands = [n for n in non_validators if n["instance_id"] not in store.state["stopped_instances"]]
                    for v in store.rng.sample(cands, min(2, len(cands))):
                        stop_node_idempotent(store, v, 120, f"p3-stop-{v['instance_id']}-{int(now // 60)}")
                    # Also kill 1 validator (9/10 online, within f=3!)
                    vcands = [n for n in validators if n["instance_id"] not in store.state["stopped_instances"]]
                    if len(vcands) >= 8:
                        v = store.rng.choice(vcands)
                        stop_node_idempotent(store, v, 100, f"p3-vstop-{v['instance_id']}-{int(now // 60)}")
                time.sleep(3.0)

            elif phase_slug == "04-leader-failures-bot-restart":
                run_chaos_load(store, active_rpcs, chain_id, seed, bulk_accounts, count=12, target_tps=5.0)
                # Deliberate self-restart test (systemd Restart=always revives process; checkpoint resumes Phase 4!)
                if ENABLE_SELF_RESTART_TEST and not store.state.get("deliberate_bot_restart_done") and len(store.state["stopped_instances"]) > 0:
                    store.state["deliberate_bot_restart_done"] = True
                    store.save()
                    log_ev(store, "DELIBERATE_CONTROLLER_RESTART_TRIGGERED", {"phase": phase_slug, "stopped_active": list(store.state["stopped_instances"].keys())})
                    os._exit(42)
                if (now - float(store.state.get("last_chaos_action_epoch_utc", 0.0))) >= 210 and validators:
                    store.state["last_chaos_action_epoch_utc"] = now
                    idx = int(store.state.get("leader_kill_idx", 0))
                    store.state["leader_kill_idx"] = idx + 1
                    # Prefer stopping current leader if visible in status, else round-robin validator
                    victim = validators[idx % len(validators)]
                    stop_node_idempotent(store, victim, 90, f"p4-leader-{victim['instance_id']}-{idx}")
                time.sleep(3.0)

            elif phase_slug == "05-regional-partitions-quorum-loss":
                run_chaos_load(store, active_rpcs, chain_id, seed, bulk_accounts, count=10, target_tps=4.0)
                if not store.state.get("quorum_loss_test_done") and len(validators) >= 10:
                    # Deliberate quorum-loss test: stop 4 validators (6/10 online < 7/10 quorum) for 90s -> safe halt -> auto-recover!
                    store.state["quorum_loss_test_done"] = True
                    store.state["last_chaos_action_epoch_utc"] = now
                    victims = store.rng.sample(validators, 4)
                    for v in victims:
                        stop_node_idempotent(store, v, 90, f"p5-qloss-{v['instance_id']}")
                    log_ev(store, "QUORUM_LOSS_SCENARIO_INJECTED", {"victims": [v["name"] for v in victims], "expected": "safe_halt_then_auto_resume"})
                elif (now - float(store.state.get("last_chaos_action_epoch_utc", 0.0))) >= 210 and regions:
                    store.state["last_chaos_action_epoch_utc"] = now
                    reg = store.rng.choice(regions)
                    partition_region_idempotent(store, topology, reg, 150, f"p5-part-{reg}-{int(now // 60)}")
                time.sleep(4.0)

            elif phase_slug == "06-adversarial-validation":
                run_chaos_load(store, active_rpcs, chain_id, seed, bulk_accounts, count=8, target_tps=3.0)
                if (now - float(store.state.get("last_adv_action_epoch_utc", 0.0))) >= 75:
                    store.state["last_adv_action_epoch_utc"] = now
                    run_adversarial_suite(store, topology, active_rpcs)
                time.sleep(4.0)

            elif phase_slug == "07-combined-load-failures-v13":
                run_chaos_load(store, active_rpcs, chain_id, seed, bulk_accounts, count=40, target_tps=25.0, pregen_count=40)
                if (now - float(store.state.get("last_chaos_action_epoch_utc", 0.0))) >= 180:
                    store.state["last_chaos_action_epoch_utc"] = now
                    vcands = [n for n in validators if n["instance_id"] not in store.state["stopped_instances"]]
                    if len(vcands) >= 9:
                        for v in store.rng.sample(vcands, 2):  # 8/10 online (within f=3)
                            stop_node_idempotent(store, v, 90, f"p7-vstop-{v['instance_id']}-{int(now // 60)}")
                    if regions:
                        reg = store.rng.choice(regions)
                        partition_region_idempotent(store, topology, reg, 90, f"p7-part-{reg}-{int(now // 60)}")
                if (now - float(store.state.get("last_adv_action_epoch_utc", 0.0))) >= 120:
                    store.state["last_adv_action_epoch_utc"] = now
                    run_adversarial_suite(store, topology, active_rpcs)
                time.sleep(2.0)

            else:  # 08-cold-recovery-reconciliation
                heal_due_or_all(store, force_all=True)
                # Launch a brand-new cold-joiner RPC node (empty /data, pure P2P FORTSS01+FORTAR01, zero S3)
                # in us-east-1 and verify full cold reconstruction & state-root match!
                if not store.state.get("cold_node_test_done") and not DRY_RUN_AWS and topology.get("region_amis", {}).get("us-east-1"):
                    store.state["cold_node_test_done"] = True
                    store.save()
                    try:
                        import base64
                        cold_reg = "us-east-1"
                        cold_ami = topology["region_amis"][cold_reg]
                        cold_sg = topology["region_security_groups"][cold_reg]
                        # True cold-joiner `--role rpc` (ZERO --genesis-bulk-accounts!): reconstructs all
                        # 250,000 shielded accounts purely via `FORTSS02` compact binary P2P snapshot!
                        cold_ud = f"""#!/bin/bash
set -euo pipefail
systemd-run --on-active=45m /sbin/poweroff || (sleep 2700 && /sbin/poweroff) &
dnf install -y docker >/dev/null 2>&1 || yum install -y docker >/dev/null 2>&1
systemctl enable --now docker
mkdir -p /opt/fort/data && chown -R 65532:65532 /opt/fort/data
docker pull {topology['image']}
docker run -d --name fort-cold --restart always --network host -v /opt/fort/data:/data -e FORT_PROTOCOL_V17=true -e RUST_LOG=info {topology['image']} node \\
  --role rpc --consensus bft --chain-id {chain_id} --bind 0.0.0.0:8545 --sync-bind 0.0.0.0:9090 --p2p-bind 0.0.0.0:9665 \\
  --p2p-peers "{topology.get('validator_peers_csv', '')}" --p2p-max-validator-peers 4 --metrics-bind 0.0.0.0:9100 --db /data/fort.db --slot-ms 1000 \\
  --trusted-validators "{topology.get('trusted_validators_csv', '')}" --min-quorum 7 --rpc-requests-per-second 120 --serve-history false
"""
                        ud_b64 = base64.b64encode(cold_ud.encode("utf-8")).decode("ascii")
                        t_cold = time.time()
                        raw_cold = aws_cmd([
                            "ec2", "run-instances",
                            "--image-id", cold_ami,
                            "--instance-type", "t4g.medium",
                            "--security-group-ids", cold_sg,
                            "--block-device-mappings", '[{"DeviceName":"/dev/xvda","Ebs":{"VolumeSize":30,"VolumeType":"gp3","DeleteOnTermination":true}}]',
                            "--instance-initiated-shutdown-behavior", "terminate",
                            "--tag-specifications", f"ResourceType=instance,Tags=[{{Key=Name,Value=chaos2-cold-joiner}},{{Key=ChaosRunId,Value={store.state['run_id']}}},{{Key=Project,Value=fortitude-chaos-2}},{{Key=Role,Value=cold_joiner}}]",
                            "--user-data", ud_b64,
                            "--query", "Instances[0].InstanceId", "--output", "text",
                        ], region=cold_reg)
                        cold_iid = raw_cold.strip()
                        cold_ip = None
                        for _ in range(30):
                            time.sleep(3)
                            ip = aws_cmd(["ec2", "describe-instances", "--instance-ids", cold_iid, "--query", "Reservations[0].Instances[0].PublicIpAddress", "--output", "text"], region=cold_reg)
                            if ip and ip != "None":
                                cold_ip = ip
                                break
                        if cold_ip:
                            store.state["nodes"][cold_iid] = {
                                "instance_id": cold_iid, "name": "chaos2-cold-joiner", "role": "cold_joiner",
                                "region": cold_reg, "instance_type": "t4g.medium", "ebs_gb": 30,
                                "public_ip": cold_ip, "rpc_url": f"http://{cold_ip}:8545",
                                "launched_epoch": t_cold,
                            }
                            store.save()
                            log_ev(store, "COLD_JOINER_LAUNCHED", {"instance_id": cold_iid, "region": cold_reg, "rpc_url": f"http://{cold_ip}:8545"})
                    except Exception as e:
                        log_ev(store, "COLD_JOINER_ERROR", {"error": str(e)})
                run_chaos_load(store, active_rpcs, chain_id, seed, bulk_accounts, count=10, target_tps=2.0)
                time.sleep(8.0)

        # Final reconciliation: heal everything, allow convergence, run final oracle pass & upload final bucket
        heal_due_or_all(store, force_all=True)
        if not DRY_RUN_AWS:
            time.sleep(30.0)
        collect_and_upload_telemetry(store, oracle, label_override="final")
    finally:
        teardown_cluster(store, topology, reason=abort_reason or "completed_4h")

    return 1 if abort_reason == "CRITICAL_SAFETY_FAILURE" else 0


if __name__ == "__main__":
    sys.exit(main())
