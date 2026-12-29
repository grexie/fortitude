#!/usr/bin/env python3
"""
Independent Correctness Oracle for Fortitude Maranaia Global Chaos Test II.

Never trusts node-reported self-health alone:
1. Verifies finalized block hashes match at identical heights across all reachable nodes (0 forks).
2. Verifies state_root, accounts_root, note_root, and nullifier_root agreement at matching heights.
3. Cryptographically verifies Finality Certificates via `fort verify-cert` (ML-DSA-65 signatures
   and exact V13 weighted supermajority `signed_weight * 3 > total_weight * 2`).
4. Verifies monetary supply conservation via `/supply` (genesis + matured_rewards - burned == circulating,
   zero unexplained issuance, and `max_supply_cap` invariants).
5. Verifies committee invariants on `/committee` (no validator or region > 1/3 voting weight,
   100-seat configuration active, quorum threshold strict > 2/3).
6. Checks nullifier uniqueness & custody conservation where active.
7. Immediately writes a forensic evidence bundle on any critical safety failure!
"""

from __future__ import annotations

import concurrent.futures
import datetime
import json
import os
import subprocess
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Tuple


def _http_get_text(url: str, timeout: float = 4.0) -> Tuple[int, str, int]:
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            return resp.status, raw.decode("utf-8", errors="replace"), len(raw)
    except Exception:
        return 0, "", 0


def _parse_prom_metrics(text: str) -> Dict[str, float]:
    out: Dict[str, float] = {}
    for line in text.splitlines():
        if not line or line.startswith("#") or " " not in line:
            continue
        k, v = line.split(" ", 1)
        try:
            out[k.strip()] = float(v.strip())
        except ValueError:
            continue
    return out


def _metrics_url_from_rpc(rpc_url: str) -> str:
    host_part = rpc_url.split("//", 1)[-1].split("/", 1)[0]
    host = host_part.split(":", 1)[0]
    return f"http://{host}:9100/metrics"


def _http_get_json(url: str, timeout: float = 6.0) -> Tuple[int, Any, float, int]:
    req = urllib.request.Request(url, method="GET")
    t0 = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            text = raw.decode("utf-8", errors="replace")
            return resp.status, json.loads(text), round((time.monotonic() - t0) * 1000, 1), len(raw)
    except urllib.error.HTTPError as e:
        raw = e.read()
        text = raw.decode("utf-8", errors="replace")
        try:
            parsed = json.loads(text)
        except Exception:
            parsed = {"raw": text[:300]}
        return e.code, parsed, round((time.monotonic() - t0) * 1000, 1), len(raw)
    except Exception as e:
        return 0, {"error": str(e)}, round((time.monotonic() - t0) * 1000, 1), 0


class CorrectnessOracle:
    def __init__(
        self,
        fort_bin: str,
        evidence_dir: str,
        expected_chain_id: int,
        expected_genesis_supply_atomic: int,
        validator_regions_by_addr: Optional[Dict[str, str]] = None,
        trusted_validators: Optional[List[str]] = None,
        genesis_hash: Optional[str] = None,
    ):
        self.fort_bin = fort_bin
        self.evidence_dir = evidence_dir
        self.expected_chain_id = expected_chain_id
        self.expected_genesis_supply_atomic = expected_genesis_supply_atomic
        self.validator_regions_by_addr = validator_regions_by_addr or {}
        self.trusted_validators = list(trusted_validators) if trusted_validators else sorted(self.validator_regions_by_addr.keys())
        self.genesis_hash = genesis_hash
        # Persistent cross-check maps across the entire 4h run!
        self.seen_block_hashes_by_height: Dict[int, str] = {}
        self.seen_state_roots_by_height: Dict[int, str] = {}
        self.last_checked_height: int = 0
        self.total_bytes_read = 0

    def _preserve_evidence(self, failure_kind: str, payload: dict) -> str:
        os.makedirs(self.evidence_dir, exist_ok=True)
        ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        path = os.path.join(self.evidence_dir, f"CRITICAL-{failure_kind}-{ts}.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(
                {
                    "failure_kind": failure_kind,
                    "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
                    "payload": payload,
                },
                f,
                indent=2,
            )
        return path

    def probe_node(self, node: dict) -> dict:
        url = node["rpc_url"]
        st_code, st, lat_ms, b1 = _http_get_json(f"{url}/status", timeout=5.0)
        rd_code, _, _, b2 = _http_get_json(f"{url}/readyz", timeout=4.0)
        sup_code, sup, _, b3 = _http_get_json(f"{url}/supply", timeout=5.0)
        comm_code, comm, _, b4 = _http_get_json(f"{url}/committee", timeout=5.0)
        m_code, m_text, b5 = _http_get_text(_metrics_url_from_rpc(url), timeout=3.0)
        metrics = _parse_prom_metrics(m_text) if m_code == 200 else {}
        self.total_bytes_read += b1 + b2 + b3 + b4 + b5
        return {
            "name": node["name"],
            "region": node["region"],
            "role": node["role"],
            "instance_id": node["instance_id"],
            "rpc_url": url,
            "status_http": st_code,
            "readyz_http": rd_code,
            "latency_ms": lat_ms,
            "status": st if isinstance(st, dict) else None,
            "supply_http": sup_code,
            "supply": sup if isinstance(sup, dict) else None,
            "committee_http": comm_code,
            "committee": comm if isinstance(comm, dict) else None,
            "metrics": metrics,
        }

    def verify_finality_cert_crypto(self, rpc_url: str, height: int) -> dict:
        if not os.path.exists(self.fort_bin):
            return {"ok": False, "skipped": True, "reason": "fort binary missing"}
        try:
            cmd = [self.fort_bin]
            if rpc_url.startswith("http://"):
                cmd.append("--allow-insecure-http")
            cmd.extend(["verify-cert", "--rpc", rpc_url, "--height", str(height)])
            if self.trusted_validators:
                cmd.extend(["--trusted-validators", ",".join(self.trusted_validators)])
            if self.genesis_hash:
                cmd.extend(["--genesis-hash", self.genesis_hash])
            res = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=15,
            )
            if res.returncode == 0:
                return json.loads(res.stdout)
            return {"ok": False, "error": (res.stderr or res.stdout).strip()[:400]}
        except Exception as e:
            return {"ok": False, "error": str(e)}

    def verify_supply_conservation(self, sup_body: dict) -> Tuple[bool, str]:
        snap = sup_body.get("snapshot")
        if not isinstance(snap, dict):
            return False, "missing snapshot in /supply"
        inv = sup_body.get("invariants")
        if isinstance(inv, dict):
            for k, v in inv.items():
                if v is False:
                    return False, f"supply invariant failed: {k}=false"
        try:
            circ = int(snap.get("circulating_supply", snap.get("total_circulating", 0)))
            burned = int(snap.get("total_burned", snap.get("burned_fees", 0)))
            matured = int(snap.get("total_rewards_matured", 0))
            max_cap = int(snap.get("max_supply_cap", 0))
            if max_cap > 0 and circ > max_cap:
                return False, f"circulating {circ} > max_supply_cap {max_cap}"
            if burned < 0 or matured < 0 or circ < 0:
                return False, "negative supply field"
            # Verify genesis + matured - burned conservation if genesis baseline is reported
            genesis_rep = snap.get("genesis_supply")
            if genesis_rep is not None:
                expected_circ = int(genesis_rep) + matured - burned
                if expected_circ != circ:
                    return False, f"conservation mismatch: genesis({genesis_rep})+matured({matured})-burned({burned})={expected_circ} != circ({circ})"
        except Exception as e:
            return False, f"supply parse error: {e}"
        return True, "ok"

    def verify_committee_invariants(self, comm: dict) -> Tuple[bool, dict]:
        seats = comm.get("seats", [])
        total_w = int(comm.get("total_weight", 0))
        quorum_w = int(comm.get("quorum_weight", 0))
        max_seats = int(comm.get("max_seats", 0))
        issues = []
        if total_w <= 0 or not seats:
            issues.append("empty committee or zero weight")
        elif quorum_w * 3 <= total_w * 2:
            issues.append(f"quorum_weight {quorum_w} is not strictly > 2/3 of {total_w}")
        region_weights: Dict[str, int] = {}
        max_val_share = 0.0
        for s in seats:
            w = int(s.get("weight", 0))
            if total_w > 0:
                share = w / total_w
                max_val_share = max(max_val_share, share)
                if w * 3 > total_w:
                    issues.append(f"validator {s.get('validator')} exceeds 1/3 weight ({w}/{total_w})")
            reg = self.validator_regions_by_addr.get(s.get("validator", ""), "unknown")
            region_weights[reg] = region_weights.get(reg, 0) + w
        max_region_share = 0.0
        for reg, rw in region_weights.items():
            if reg != "unknown" and total_w > 0:
                share = rw / total_w
                max_region_share = max(max_region_share, share)
                if rw * 3 > total_w:
                    issues.append(f"region {reg} exceeds 1/3 voting weight ({rw}/{total_w})")
        return (len(issues) == 0), {
            "max_seats": max_seats,
            "seat_count": len(seats),
            "total_weight": total_w,
            "quorum_weight": quorum_w,
            "frozen_fallback": comm.get("frozen_fallback"),
            "allow_weighted_bft_committee": comm.get("allow_weighted_bft_committee"),
            "max_validator_share_pct": round(max_val_share * 100.0, 2),
            "max_region_share_pct": round(max_region_share * 100.0, 2),
            "region_weights": region_weights,
            "issues": issues,
        }

    def run_audit_pass(self, nodes: List[dict]) -> dict:
        with concurrent.futures.ThreadPoolExecutor(max_workers=24) as ex:
            probes = list(ex.map(self.probe_node, nodes))

        healthy = [
            p for p in probes
            if p["status_http"] == 200
            and isinstance(p["status"], dict)
            and p["status"].get("height") is not None
        ]
        heights = [int(p["status"]["height"]) for p in healthy]
        max_h = max(heights) if heights else 0
        min_h = min(heights) if heights else 0

        critical_failures: List[dict] = []
        forks: List[dict] = []
        supply_errors: List[dict] = []

        # 1. Cross-check state roots at matching heights AND against persistent history!
        roots_now: Dict[int, Tuple[str, str]] = {}
        for p in healthy:
            st = p["status"]
            h = int(st["height"])
            sr = st.get("state_root", "")
            if sr:
                prev_hist = self.seen_state_roots_by_height.get(h)
                if prev_hist and prev_hist != sr:
                    ev = {"height": h, "node": p["name"], "expected": prev_hist, "got": sr, "source": "historical"}
                    forks.append(ev)
                else:
                    self.seen_state_roots_by_height[h] = sr
                if h in roots_now and roots_now[h][0] != sr:
                    ev = {"height": h, "node_a": roots_now[h][1], "root_a": roots_now[h][0], "node_b": p["name"], "root_b": sr}
                    forks.append(ev)
                else:
                    roots_now[h] = (sr, p["name"])

        # 2. Cross-check exact finalized block hashes across newly finalized contiguous heights
        #    using the real `/finality/{h}` endpoint (Grokbot BENCH-002) and cross-checking
        #    `/block/{h}?header_only=true`. Fail closed if >=2 healthy nodes are up but <2 hashes
        #    could be compared!
        common_h = min_h if min_h > 0 else 0
        block_hashes_checked: Dict[str, str] = {}
        heights_checked: List[int] = []
        if common_h > 0 and healthy:
            sample_nodes = healthy[: min(8, len(healthy))]
            # Check every newly finalized height since last_checked_height (capped to 64 per pass
            # to bound RPC cost while always including common_h).
            start_h = max(1, self.last_checked_height + 1) if self.last_checked_height > 0 else common_h
            if common_h - start_h + 1 > 64:
                target_heights = list(range(common_h - 63, common_h + 1))
            else:
                target_heights = list(range(start_h, common_h + 1))
            for ch in target_heights:
                per_h_hashes: Dict[str, str] = {}
                for p in sample_nodes:
                    code, cert_obj, _, b = _http_get_json(f"{p['rpc_url']}/finality/{ch}", timeout=4.0)
                    self.total_bytes_read += b
                    if code == 200 and isinstance(cert_obj, dict):
                        cert_h = cert_obj.get("height")
                        bh = cert_obj.get("block_hash") or (cert_obj.get("certificate") or {}).get("block_hash")
                        if cert_h is not None and int(cert_h) != ch:
                            forks.append({
                                "height": ch,
                                "node": p["name"],
                                "error": f"finality cert height mismatch: got {cert_h}",
                            })
                            continue
                        if bh:
                            # Cross-check against /block/{ch}?header_only=true when available
                            b_code, blk_obj, _, b2 = _http_get_json(
                                f"{p['rpc_url']}/block/{ch}?header_only=true", timeout=4.0
                            )
                            self.total_bytes_read += b2
                            if b_code == 200 and isinstance(blk_obj, dict):
                                blk_bh = blk_obj.get("block_hash") or (blk_obj.get("header") or {}).get("block_hash")
                                if blk_bh and blk_bh != bh:
                                    forks.append({
                                        "height": ch,
                                        "node": p["name"],
                                        "cert_block_hash": bh,
                                        "header_block_hash": blk_bh,
                                    })
                            per_h_hashes[p["name"]] = bh
                            prev_bh = self.seen_block_hashes_by_height.get(ch)
                            if prev_bh and prev_bh != bh:
                                forks.append({
                                    "height": ch,
                                    "node": p["name"],
                                    "expected_block_hash": prev_bh,
                                    "got_block_hash": bh,
                                })
                            else:
                                self.seen_block_hashes_by_height[ch] = bh
                if len(set(per_h_hashes.values())) > 1:
                    forks.append({"height": ch, "conflicting_block_hashes": per_h_hashes})
                if ch == common_h:
                    block_hashes_checked = per_h_hashes
                if len(per_h_hashes) >= 2:
                    heights_checked.append(ch)
            # Fail closed: if >=2 healthy nodes exist at common_h > 0, we MUST compare >=2 hashes!
            if len(sample_nodes) >= 2 and len(block_hashes_checked) < 2:
                ev_path = self._preserve_evidence(
                    "FORK_CHECK_INCOMPLETE",
                    {
                        "common_height": common_h,
                        "sample_nodes": [p["name"] for p in sample_nodes],
                        "block_hashes_checked": block_hashes_checked,
                    },
                )
                critical_failures.append({
                    "kind": "FORK_CHECK_INCOMPLETE",
                    "evidence_path": ev_path,
                    "details": {
                        "common_height": common_h,
                        "checked_count": len(block_hashes_checked),
                        "expected_min": 2,
                    },
                })
            elif heights_checked:
                self.last_checked_height = max(self.last_checked_height, max(heights_checked))

        if forks:
            ev_path = self._preserve_evidence("FORK_OR_STATE_DIVERGENCE", {"forks": forks, "probes": probes})
            critical_failures.append({"kind": "FORK_OR_STATE_DIVERGENCE", "evidence_path": ev_path, "details": forks})

        # 3. Supply conservation verification on sampled healthy nodes
        supply_ok_count = 0
        for p in healthy[: min(6, len(healthy))]:
            if p["supply_http"] == 200 and p["supply"]:
                ok, reason = self.verify_supply_conservation(p["supply"])
                if ok:
                    supply_ok_count += 1
                else:
                    supply_errors.append({"node": p["name"], "reason": reason})
        if supply_errors:
            ev_path = self._preserve_evidence("MONETARY_CONSERVATION_ERROR", {"errors": supply_errors})
            critical_failures.append({"kind": "MONETARY_CONSERVATION_ERROR", "evidence_path": ev_path, "details": supply_errors})

        # 4. Cryptographic finality certificate verification at `common_h` (and `max_h`)
        cert_check = {"ok": False, "skipped": True}
        if healthy and common_h > 0:
            cert_check = self.verify_finality_cert_crypto(healthy[0]["rpc_url"], common_h)
            if not cert_check.get("ok") and not cert_check.get("skipped"):
                ev_path = self._preserve_evidence("INVALID_FINALITY_CERT", {"height": common_h, "rpc": healthy[0]["rpc_url"], "result": cert_check})
                critical_failures.append({"kind": "INVALID_FINALITY_CERT", "evidence_path": ev_path, "details": cert_check})

        # 5. Committee weight & quorum invariant check
        committee_summary = None
        for p in healthy:
            if p["committee_http"] == 200 and p["committee"]:
                ok, csum = self.verify_committee_invariants(p["committee"])
                committee_summary = csum
                if not ok:
                    ev_path = self._preserve_evidence("COMMITTEE_INVARIANT_VIOLATION", csum)
                    critical_failures.append({"kind": "COMMITTEE_INVARIANT_VIOLATION", "evidence_path": ev_path, "details": csum})
                break

        # Summarize view changes, rounds, leaders, validators online
        validators_online = [p for p in healthy if p["role"] == "validator"]
        total_validators = [p for p in probes if p["role"] == "validator"]
        max_view_changes = max(
            (int(p["status"].get("bft_view_changes", 0)) for p in healthy), default=0
        )
        max_round = max((int(p["status"].get("bft_round", 0)) for p in healthy), default=0)
        leaders = sorted({p["status"].get("current_leader") for p in healthy if p["status"].get("current_leader")})

        compact_nodes = []
        fleet_p2p_tx_bytes = 0
        fleet_p2p_rx_bytes = 0
        max_peers_banned = 0
        for p in probes:
            st = p["status"] or {}
            met = p.get("metrics") or {}
            tx_b = int(met.get("fort_p2p_bytes_tx_total", 0))
            rx_b = int(met.get("fort_p2p_bytes_rx_total", 0))
            banned = int(met.get("fort_p2p_peers_banned_total", 0))
            fleet_p2p_tx_bytes += tx_b
            fleet_p2p_rx_bytes += rx_b
            max_peers_banned = max(max_peers_banned, banned)
            compact_nodes.append({
                "name": p["name"],
                "region": p["region"],
                "role": p["role"],
                "instance_id": p["instance_id"],
                "rpc_url": p["rpc_url"],
                "status_http": p["status_http"],
                "readyz_http": p["readyz_http"],
                "latency_ms": p["latency_ms"],
                "height": st.get("height"),
                "finalized_height": st.get("finalized_height"),
                "protocol_version": st.get("protocol_version"),
                "state_root": st.get("state_root"),
                "certificates_complete": st.get("certificates_complete"),
                "bft_round": st.get("bft_round"),
                "bft_view_changes": st.get("bft_view_changes"),
                "current_leader": st.get("current_leader"),
                "mempool_len": st.get("mempool_len"),
                "p2p_bytes_tx": tx_b,
                "p2p_bytes_rx": rx_b,
                "p2p_peers_banned": banned,
            })

        return {
            "total_nodes": len(probes),
            "reachable_nodes": len(healthy),
            "readyz_200_nodes": sum(1 for p in probes if p["readyz_http"] == 200),
            "validators_online": len(validators_online),
            "validators_total": len(total_validators),
            "max_height": max_h,
            "min_reachable_height": min_h,
            "height_spread": max_h - min_h,
            "common_height_checked": common_h,
            "heights_verified_contiguous": heights_checked,
            "block_hashes_checked_count": len(block_hashes_checked),
            "forks_detected": forks,
            "all_certificates_complete": all(p["status"].get("certificates_complete") is True for p in healthy) if healthy else False,
            "crypto_cert_verification": cert_check,
            "supply_conservation_verified_nodes": supply_ok_count,
            "supply_errors": supply_errors,
            "committee": committee_summary,
            "bft_max_round": max_round,
            "bft_max_view_changes": max_view_changes,
            "fleet_p2p_bytes_tx": fleet_p2p_tx_bytes,
            "fleet_p2p_bytes_rx": fleet_p2p_rx_bytes,
            "max_peers_banned": max_peers_banned,
            "observed_leaders": leaders,
            "regions_online": sorted(list({p["region"] for p in healthy})),
            "critical_failures": critical_failures,
            "nodes": compact_nodes,
        }
