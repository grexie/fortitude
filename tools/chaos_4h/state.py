#!/usr/bin/env python3
"""
Restart-safe durable checkpointing, deterministic PRNG persistence, AWS rediscovery,
and continuous cost/network-transfer metering for Fortitude Maranaia Global Chaos Test II.
"""

from __future__ import annotations

import copy
import datetime
import json
import os
import random
import subprocess
import time
from typing import Any, Dict, List, Optional, Tuple


# On-demand / Spot approximate hourly USD rates (used for continuous budget telemetry & guardrails)
INSTANCE_HOURLY_USD = {
    "t4g.small": 0.0168,
    "t4g.medium": 0.0336,
    "t4g.large": 0.0672,
    "c7g.large": 0.0725,
    "c7g.xlarge": 0.1450,
    "c7g.2xlarge": 0.2900,
    "c7g.4xlarge": 0.5800,
    "c7g.4xlarge:spot": 0.2100,
    "c7a.4xlarge": 0.8211,
    "c7a.4xlarge:spot": 0.3500,
}
EBS_GP3_GB_HOUR_USD = 0.08 / 730.0
PUBLIC_IPV4_HOUR_USD = 0.005
# Conservative AWS public-IPv4 egress ceiling ($0.09/GB) so the budget guardrail never underestimates P2P transfer
CROSS_REGION_TRANSFER_GB_USD = 0.09


def utc_now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def utc_iso(ts: Optional[float] = None) -> str:
    dt = (
        datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc)
        if ts is not None
        else utc_now()
    )
    return dt.isoformat().replace("+00:00", "Z")


def serialize_prng_state(rng: random.Random) -> dict:
    version, internalstate, gauss_next = rng.getstate()
    return {
        "version": version,
        "internalstate": list(internalstate),
        "gauss_next": gauss_next,
    }


def deserialize_prng_state(data: dict) -> random.Random:
    rng = random.Random()
    rng.setstate((data["version"], tuple(data["internalstate"]), data["gauss_next"]))
    return rng


def atomic_write_json(path: str, payload: dict) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    tmp_path = f"{path}.tmp.{os.getpid()}"
    bak_path = f"{path}.bak"
    raw = json.dumps(payload, indent=2, sort_keys=True).encode("utf-8")
    with open(tmp_path, "wb") as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    if os.path.exists(path):
        try:
            with open(path, "rb") as src, open(bak_path, "wb") as dst:
                dst.write(src.read())
                dst.flush()
                os.fsync(dst.fileno())
        except OSError:
            pass
    os.replace(tmp_path, path)
    # Fsync directory entry for crash durability
    dir_fd = os.open(os.path.dirname(os.path.abspath(path)), os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def load_json_with_backup(path: str) -> Optional[dict]:
    for candidate in (path, f"{path}.bak"):
        if os.path.exists(candidate):
            try:
                with open(candidate, "r", encoding="utf-8") as f:
                    return json.load(f)
            except Exception:
                continue
    return None


def default_tx_counters() -> dict:
    return {
        "proof_gen_ok": 0,
        "proof_gen_failed": 0,
        "transport_failed": 0,
        "rpc_rejected": 0,
        "mempool_accepted": 0,
        "duplicate_submissions": 0,
        "finalised": 0,
        "expired_unresolved": 0,
        "deploy_ok": 0,
        "deploy_failed": 0,
        "call_ok": 0,
        "call_failed": 0,
        "system_tx_ok": 0,
        "system_tx_failed": 0,
    }


def default_adversarial_counters() -> dict:
    return {
        "checks_run": 0,
        "properly_rejected": 0,
        "unexpected_accept": 0,
        "rpc_flood_rejected": 0,
        "by_category": {},
    }


class CheckpointStore:
    """
    Crash-safe durable state store for the chaos controller.

    Persists absolute wall-clock start/deadline timestamps, PRNG state, live node addresses,
    idempotent chaos action records, stopped instances with recovery deadlines, active SG
    partitions with original rules, transaction counters, telemetry upload progress, and
    real-time AWS spend estimates.
    """

    def __init__(
        self,
        checkpoint_path: str,
        topology: dict,
        run_id: str,
        duration_secs: int,
        prng_seed: int,
        budget_limit_usd: float = 50.0,
    ):
        self.path = checkpoint_path
        self.topology = copy.deepcopy(topology)
        self.budget_limit_usd = budget_limit_usd
        loaded = load_json_with_backup(checkpoint_path)

        if loaded and loaded.get("run_id") == run_id:
            self.resumed = True
            self.state = loaded
            self.rng = deserialize_prng_state(self.state["prng_state"])
            self.state["restart_count"] = int(self.state.get("restart_count", 0)) + 1
            self.state["last_restart_utc"] = utc_iso()
            self.save()
        else:
            self.resumed = False
            now_epoch = time.time()
            self.rng = random.Random(prng_seed)
            nodes_map: Dict[str, dict] = {}
            for group_key in ("validators", "root_nodes", "regional_nodes", "prover_workers"):
                for n in topology.get(group_key, []):
                    iid = n["instance_id"]
                    if iid not in nodes_map:
                        nodes_map[iid] = copy.deepcopy(n)
            self.state = {
                "schema_version": 2,
                "run_id": run_id,
                "chain_id": topology["chain_id"],
                "start_epoch_utc": now_epoch,
                "deadline_epoch_utc": now_epoch + duration_secs,
                "duration_secs": duration_secs,
                "current_phase_slug": "01-bootstrap-baseline",
                "elapsed_secs": 0.0,
                "restart_count": 0,
                "last_restart_utc": None,
                "prng_seed": prng_seed,
                "prng_state": serialize_prng_state(self.rng),
                "next_account_index": int(topology.get("initial_account_index", 0)),
                "nodes": nodes_map,
                "pending_actions": {},
                "completed_actions": [],
                "interrupted_actions": [],
                "action_id_set": [],
                "stopped_instances": {},
                "active_partitions": {},
                "deployed_contracts": [],
                "tx_counters": default_tx_counters(),
                "adversarial_counters": default_adversarial_counters(),
                "pending_finality_txs": {},
                "submitted_tx_hashes": [],
                "saturation_results": [],
                "telemetry_buckets_uploaded": [],
                "telemetry_pending_uploads": [],
                "last_bucket_epoch_utc": 0.0,
                "last_chaos_action_epoch_utc": 0.0,
                "last_adv_action_epoch_utc": 0.0,
                "deliberate_bot_restart_done": False,
                "quorum_loss_test_done": False,
                "cold_node_test_done": False,
                "leader_kill_idx": 0,
                "cost_tracker": {
                    "budget_limit_usd": budget_limit_usd,
                    "estimated_compute_usd": 0.0,
                    "estimated_storage_usd": 0.0,
                    "estimated_ipv4_usd": 0.0,
                    "estimated_transfer_usd": 0.0,
                    "estimated_total_usd": 0.0,
                    "transferred_bytes": 0,
                },
                "critical_failures": [],
                "recent_events": [],
            }
            self.save()

    @property
    def start_epoch(self) -> float:
        return float(self.state["start_epoch_utc"])

    @property
    def deadline_epoch(self) -> float:
        return float(self.state["deadline_epoch_utc"])

    def elapsed_secs(self, now_epoch: Optional[float] = None) -> float:
        now = time.time() if now_epoch is None else now_epoch
        return max(0.0, now - self.start_epoch)

    def remaining_secs(self, now_epoch: Optional[float] = None) -> float:
        now = time.time() if now_epoch is None else now_epoch
        return max(0.0, self.deadline_epoch - now)

    def save(self) -> None:
        self.state["elapsed_secs"] = round(self.elapsed_secs(), 2)
        self.state["prng_state"] = serialize_prng_state(self.rng)
        self.state["updated_utc"] = utc_iso()
        atomic_write_json(self.path, self.state)

    def has_action(self, action_id: str) -> bool:
        return (
            action_id in self.state["action_id_set"]
            or action_id in self.state["pending_actions"]
        )

    def begin_action(self, action_id: str, kind: str, params: dict) -> bool:
        """Idempotently records a pending action before executing AWS/chaos mutations."""
        if self.has_action(action_id):
            return False
        self.state["pending_actions"][action_id] = {
            "action_id": action_id,
            "kind": kind,
            "params": params,
            "started_utc": utc_iso(),
            "started_epoch": time.time(),
        }
        self.save()
        return True

    def finish_action(self, action_id: str, outcome: dict) -> None:
        rec = self.state["pending_actions"].pop(action_id, {"action_id": action_id})
        rec["completed_utc"] = utc_iso()
        rec["outcome"] = outcome
        self.state["completed_actions"].append(rec)
        if len(self.state["completed_actions"]) > 500:
            self.state["completed_actions"] = self.state["completed_actions"][-500:]
        if action_id not in self.state["action_id_set"]:
            self.state["action_id_set"].append(action_id)
        self.save()

    def mark_interrupted_on_restart(self) -> List[dict]:
        """Moves any in-flight actions from before a crash into `interrupted_actions` for reconciliation."""
        interrupted = []
        for aid, rec in list(self.state["pending_actions"].items()):
            rec["interrupted_detected_utc"] = utc_iso()
            self.state["interrupted_actions"].append(rec)
            interrupted.append(rec)
            del self.state["pending_actions"][aid]
        if interrupted:
            self.save()
        return interrupted

    def reserve_accounts(self, count: int, bulk_accounts: int) -> int:
        start = int(self.state["next_account_index"])
        self.state["next_account_index"] = (start + count) % bulk_accounts
        self.save()
        return start

    def record_submitted_tx(self, tx_hash: str) -> bool:
        """Returns False if `tx_hash` was already recorded (prevents duplicate accounting)."""
        if tx_hash in self.state["submitted_tx_hashes"]:
            self.state["tx_counters"]["duplicate_submissions"] += 1
            return False
        self.state["submitted_tx_hashes"].append(tx_hash)
        if len(self.state["submitted_tx_hashes"]) > 200_000:
            self.state["submitted_tx_hashes"] = self.state["submitted_tx_hashes"][-100_000:]
        return True

    def add_transferred_bytes(self, nbytes: int) -> None:
        self.state["cost_tracker"]["transferred_bytes"] = int(
            self.state["cost_tracker"].get("transferred_bytes", 0)
        ) + max(0, int(nbytes))

    def record_fleet_p2p_bytes_tx(self, per_node_tx: Dict[str, int]) -> None:
        """Accumulates monotonic per-node `fort_p2p_bytes_tx_total` across restarts into real transfer cost."""
        ct = self.state["cost_tracker"]
        prev_map = ct.setdefault("p2p_node_tx_hwm", {})
        delta_total = 0
        for name, val in per_node_tx.items():
            val_i = max(0, int(val))
            prev = int(prev_map.get(name, 0))
            if val_i >= prev:
                delta_total += val_i - prev
            else:
                # Node restarted and counter reset to 0
                delta_total += val_i
            prev_map[name] = val_i
        ct["fleet_p2p_bytes_tx_total"] = int(ct.get("fleet_p2p_bytes_tx_total", 0)) + delta_total
        self.add_transferred_bytes(delta_total)

    def update_cost_estimate(self) -> dict:
        hours = max(0.0, self.elapsed_secs() / 3600.0)
        compute = 0.0
        storage = 0.0
        ipv4 = 0.0
        all_items = list(self.state["nodes"].values())
        bot_type = self.topology.get("bot_instance_type", "t4g.medium")
        all_items.append({"instance_type": bot_type, "ebs_gb": 20, "spot": False})
        for n in all_items:
            itype = n.get("instance_type", "t4g.medium")
            key = f"{itype}:spot" if n.get("spot") and f"{itype}:spot" in INSTANCE_HOURLY_USD else itype
            rate = INSTANCE_HOURLY_USD.get(key, 0.0336)
            compute += rate * hours
            storage += float(n.get("ebs_gb", 20)) * EBS_GP3_GB_HOUR_USD * hours
            ipv4 += PUBLIC_IPV4_HOUR_USD * hours
        gb = self.state["cost_tracker"].get("transferred_bytes", 0) / (1024.0 ** 3)
        transfer = gb * CROSS_REGION_TRANSFER_GB_USD
        total = compute + storage + ipv4 + transfer
        ct = self.state["cost_tracker"]
        ct["estimated_compute_usd"] = round(compute, 4)
        ct["estimated_storage_usd"] = round(storage, 4)
        ct["estimated_ipv4_usd"] = round(ipv4, 4)
        ct["estimated_transfer_usd"] = round(transfer, 4)
        ct["estimated_total_usd"] = round(total, 4)
        return dict(ct)

    def budget_exceeded(self) -> bool:
        ct = self.update_cost_estimate()
        return ct["estimated_total_usd"] > float(ct.get("budget_limit_usd", self.budget_limit_usd))

    def append_event(self, kind: str, detail: dict) -> dict:
        ev = {"ts": utc_iso(), "kind": kind, **detail}
        self.state["recent_events"].append(ev)
        if len(self.state["recent_events"]) > 200:
            self.state["recent_events"] = self.state["recent_events"][-200:]
        return ev

    def all_nodes(self) -> List[dict]:
        return list(self.state["nodes"].values())

    def nodes_by_role(self, role: str) -> List[dict]:
        return [n for n in self.state["nodes"].values() if n.get("role") == role]

    def rediscover_aws_nodes(self, aws_runner) -> dict:
        """
        Queries AWS EC2 across all regions in the checkpoint to refresh live instance states
        and public IP addresses (essential after bot restarts or EC2 stop/start cycles).
        """
        by_region: Dict[str, List[str]] = {}
        for iid, n in self.state["nodes"].items():
            by_region.setdefault(n["region"], []).append(iid)

        summary = {"checked": 0, "updated_ips": 0, "discovered_stopped": [], "discovered_running": []}
        for region, iids in by_region.items():
            try:
                out = aws_runner(
                    [
                        "ec2", "describe-instances",
                        "--instance-ids", *iids,
                        "--query",
                        "Reservations[].Instances[].[InstanceId,State.Name,PublicIpAddress,PrivateIpAddress]",
                        "--output", "json",
                    ],
                    region=region,
                )
                rows = json.loads(out) if out else []
            except Exception:
                continue
            for row in rows:
                iid, st_name, pub_ip, priv_ip = row[0], row[1], row[2], row[3]
                summary["checked"] += 1
                nd = self.state["nodes"].get(iid)
                if not nd:
                    continue
                nd["aws_state"] = st_name
                if pub_ip and pub_ip != nd.get("public_ip"):
                    nd["public_ip"] = pub_ip
                    nd["rpc_url"] = f"http://{pub_ip}:8545"
                    summary["updated_ips"] += 1
                if priv_ip:
                    nd["private_ip"] = priv_ip
                if st_name in ("stopped", "stopping"):
                    summary["discovered_stopped"].append(iid)
                    if iid not in self.state["stopped_instances"]:
                        # Orphans stopped before crash with no record -> heal immediately!
                        self.state["stopped_instances"][iid] = {
                            "instance_id": iid,
                            "name": nd.get("name", iid),
                            "region": region,
                            "role": nd.get("role", "rpc"),
                            "stopped_epoch": time.time(),
                            "resume_epoch": time.time(),  # overdue -> immediate start
                            "action_id": f"rediscovered-{iid}",
                        }
                elif st_name == "running":
                    summary["discovered_running"].append(iid)
                    if iid in self.state["stopped_instances"]:
                        # Already running -> clear stale stopped marker
                        del self.state["stopped_instances"][iid]
        self.save()
        return summary
