#!/usr/bin/env python3
"""Fortitude v0.6.0 Multi-Day Live Soak Monitor.

Polls one or more Fortitude JSON/REST `/status` endpoints and/or internal
Prometheus `/metrics` endpoints, verifies liveness and safety invariants
(monotonic finalized height, contiguous finality certificates, zero Byzantine
equivocations, validator P2P mesh quorum coverage, view-change rate, and
commit latency), appends structured JSONL snapshots, and prints a live soak
summary.

Zero external dependencies (Python 3.9+ stdlib only).

Examples:
  # Single health snapshot against public Chain 4314 testnet RPC:
  python3 tools/soak_monitor.py --rpc https://rpc.testnet-maranaia.fortitude.grexie.com --once

  # 72-hour soak against public RPC + local/tunneled Prometheus endpoints:
  python3 tools/soak_monitor.py \
    --rpc https://rpc.testnet-maranaia.fortitude.grexie.com \
    --metrics http://127.0.0.1:9100/metrics \
    --interval 30 --duration 259200 --out soak-4314.jsonl
"""

from __future__ import annotations

import argparse
import json
import math
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional, Sequence, Tuple


def parse_prometheus_text(body: str) -> Dict[str, float]:
    """Parse unlabelled Prometheus 0.0.4 gauge/counter lines into a dict."""
    metrics: Dict[str, float] = {}
    for raw in body.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        name = parts[0].split("{", 1)[0]
        try:
            metrics[name] = float(parts[1])
        except ValueError:
            continue
    return metrics


def fetch_url(url: str, timeout: float = 10.0) -> Tuple[Optional[str], Optional[str], float]:
    """Fetch URL and return (body, error, elapsed_ms)."""
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "fortitude-soak-monitor/0.6.0",
            "Accept": "application/json, text/plain;q=0.9",
            "Cache-Control": "no-cache",
        },
    )
    t0 = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            elapsed_ms = (time.monotonic() - t0) * 1000.0
            if resp.status != 200:
                return None, f"HTTP {resp.status}", elapsed_ms
            return body, None, elapsed_ms
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        return None, str(exc), elapsed_ms


def percentile(values: Sequence[float], pct: float) -> Optional[float]:
    if not values:
        return None
    s = sorted(values)
    idx = min(len(s) - 1, max(0, int(math.ceil((pct / 100.0) * len(s))) - 1))
    return s[idx]


@dataclass
class EndpointTracker:
    last_height: Optional[int] = None
    last_advance_ts: Optional[float] = None
    first_height: Optional[int] = None
    first_ts: Optional[float] = None
    last_view_changes: Optional[float] = None
    total_view_change_deltas: float = 0.0
    latencies_ms: List[float] = field(default_factory=list)
    http_latencies_ms: List[float] = field(default_factory=list)
    errors: int = 0
    samples: int = 0


def evaluate_rpc_status(
    url: str,
    status: Dict[str, object],
    tracker: EndpointTracker,
    now_ts: float,
    stall_seconds: float,
) -> List[str]:
    alerts: List[str] = []
    fin_h = int(status.get("finalized_height", 0) or 0)
    height = int(status.get("height", fin_h) or 0)
    certs_ok = bool(status.get("certificates_complete", False))
    hist_ok = bool(status.get("history_complete", False))
    active_vals = int(status.get("active_validators", 0) or 0)
    quorum = int(status.get("quorum_threshold", 0) or 0)

    if tracker.first_height is None:
        tracker.first_height = fin_h
        tracker.first_ts = now_ts
        tracker.last_height = fin_h
        tracker.last_advance_ts = now_ts
    else:
        if tracker.last_height is not None and fin_h < tracker.last_height:
            alerts.append(f"CRITICAL [{url}] finalized_height regressed {tracker.last_height} -> {fin_h}")
        if tracker.last_height is not None and fin_h > tracker.last_height:
            tracker.last_height = fin_h
            tracker.last_advance_ts = now_ts
        elif tracker.last_advance_ts is not None and (now_ts - tracker.last_advance_ts) >= stall_seconds:
            stalled_for = int(now_ts - tracker.last_advance_ts)
            alerts.append(f"CRITICAL [{url}] finalized_height stalled at {fin_h} for {stalled_for}s")

    if height - fin_h > 5:
        alerts.append(f"WARN [{url}] finalized_height lagging committed height ({fin_h} vs {height})")
    if not certs_ok:
        alerts.append(f"CRITICAL [{url}] certificates_complete=false at height={fin_h}")
    if not hist_ok:
        alerts.append(f"WARN [{url}] history_complete=false at height={fin_h}")
    if quorum > 0 and active_vals < quorum:
        alerts.append(f"CRITICAL [{url}] active_validators={active_vals} < quorum_threshold={quorum}")
    return alerts


def evaluate_metrics(
    url: str,
    m: Dict[str, float],
    tracker: EndpointTracker,
    now_ts: float,
    stall_seconds: float,
) -> List[str]:
    alerts: List[str] = []
    fin_h = int(m.get("fort_finalized_height", 0))
    if tracker.first_height is None:
        tracker.first_height = fin_h
        tracker.first_ts = now_ts
        tracker.last_height = fin_h
        tracker.last_advance_ts = now_ts
    else:
        if tracker.last_height is not None and fin_h < tracker.last_height:
            alerts.append(f"CRITICAL [{url}] fort_finalized_height regressed {tracker.last_height} -> {fin_h}")
        if tracker.last_height is not None and fin_h > tracker.last_height:
            tracker.last_height = fin_h
            tracker.last_advance_ts = now_ts
        elif tracker.last_advance_ts is not None and (now_ts - tracker.last_advance_ts) >= stall_seconds:
            stalled_for = int(now_ts - tracker.last_advance_ts)
            alerts.append(f"CRITICAL [{url}] fort_finalized_height stalled at {fin_h} for {stalled_for}s")

    if m.get("fort_certificates_complete", 1) == 0:
        alerts.append(f"CRITICAL [{url}] fort_certificates_complete=0")
    if m.get("fort_bft_equivocations_detected_total", 0) > 0:
        alerts.append(
            f"CRITICAL [{url}] equivocations detected: {int(m['fort_bft_equivocations_detected_total'])}"
        )
    if m.get("fort_bft_excluded_validators", 0) > 0:
        alerts.append(
            f"CRITICAL [{url}] excluded validators: {int(m['fort_bft_excluded_validators'])}"
        )

    quorum = m.get("fort_bft_quorum_threshold", 0)
    val_peers = m.get("fort_p2p_validator_peers_connected")
    if val_peers is not None and quorum > 1 and val_peers < (quorum - 1):
        alerts.append(
            f"CRITICAL [{url}] validator P2P peers ({int(val_peers)}) < quorum-1 ({int(quorum - 1)})"
        )

    if "fort_bft_last_commit_latency_ms" in m:
        lat = m["fort_bft_last_commit_latency_ms"]
        tracker.latencies_ms.append(lat)
        if lat > 2000:
            alerts.append(f"WARN [{url}] high commit latency {lat:.0f} ms")

    if "fort_bft_view_changes_total" in m:
        vc = m["fort_bft_view_changes_total"]
        if tracker.last_view_changes is not None and vc > tracker.last_view_changes:
            delta = vc - tracker.last_view_changes
            tracker.total_view_change_deltas += delta
            if delta >= 3:
                alerts.append(f"WARN [{url}] +{int(delta)} BFT view changes in single interval")
        tracker.last_view_changes = vc

    return alerts


def normalize_rpc_status_url(base: str) -> str:
    b = base.rstrip("/")
    return b if b.endswith("/status") else f"{b}/status"


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Fortitude v0.6.0 live multi-day soak monitor")
    parser.add_argument(
        "--rpc",
        action="append",
        default=[],
        help="Fortitude RPC base URL or /status URL (repeatable)",
    )
    parser.add_argument(
        "--metrics",
        action="append",
        default=[],
        help="Internal Prometheus /metrics URL (repeatable)",
    )
    parser.add_argument("--interval", type=float, default=15.0, help="Poll interval in seconds (default 15)")
    parser.add_argument("--duration", type=float, default=0.0, help="Total run duration in seconds (0 = until Ctrl+C)")
    parser.add_argument("--stall-seconds", type=float, default=60.0, help="Height stall alert threshold in seconds (default 60)")
    parser.add_argument("--timeout", type=float, default=10.0, help="HTTP timeout per request in seconds (default 10)")
    parser.add_argument("--once", action="store_true", help="Run a single check and exit")
    parser.add_argument("--out", default="", help="Optional JSONL telemetry output file path")
    args = parser.parse_args(argv)

    if not args.rpc and not args.metrics:
        args.rpc = ["https://rpc.testnet-maranaia.fortitude.grexie.com"]

    rpc_urls = [normalize_rpc_status_url(u) for u in args.rpc]
    metrics_urls = list(args.metrics)
    trackers: Dict[str, EndpointTracker] = {u: EndpointTracker() for u in rpc_urls + metrics_urls}

    start_wall = time.monotonic()
    any_critical = False
    out_fh = open(args.out, "a", encoding="utf-8") if args.out else None

    try:
        while True:
            now_ts = time.time()
            iso = datetime.fromtimestamp(now_ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            record: Dict[str, object] = {"ts": iso, "rpc": {}, "metrics": {}, "alerts": []}
            round_alerts: List[str] = []

            for url in rpc_urls:
                tr = trackers[url]
                tr.samples += 1
                body, err, ms = fetch_url(url, timeout=args.timeout)
                tr.http_latencies_ms.append(ms)
                if err or body is None:
                    tr.errors += 1
                    msg = f"CRITICAL [{url}] fetch failed ({err})"
                    round_alerts.append(msg)
                    record["rpc"][url] = {"error": err, "http_ms": round(ms, 1)}
                    continue
                try:
                    data = json.loads(body)
                except json.JSONDecodeError as exc:
                    tr.errors += 1
                    round_alerts.append(f"CRITICAL [{url}] invalid JSON ({exc})")
                    record["rpc"][url] = {"error": str(exc), "http_ms": round(ms, 1)}
                    continue
                alerts = evaluate_rpc_status(url, data, tr, now_ts, args.stall_seconds)
                round_alerts.extend(alerts)
                bps = None
                if tr.first_ts is not None and now_ts > tr.first_ts and tr.first_height is not None:
                    bps = (int(data.get("finalized_height", 0)) - tr.first_height) / (now_ts - tr.first_ts)
                record["rpc"][url] = {
                    "chain_id": data.get("chain_id"),
                    "protocol_version": data.get("protocol_version"),
                    "height": data.get("height"),
                    "finalized_height": data.get("finalized_height"),
                    "certificates_count": data.get("certificates_count"),
                    "certificates_complete": data.get("certificates_complete"),
                    "history_complete": data.get("history_complete"),
                    "active_validators": data.get("active_validators"),
                    "quorum_threshold": data.get("quorum_threshold"),
                    "mempool_len": data.get("mempool_len"),
                    "http_ms": round(ms, 1),
                    "blocks_per_sec": round(bps, 3) if bps is not None else None,
                }
                print(
                    f"[{iso}] RPC {url} chain={data.get('chain_id')} V{data.get('protocol_version')} "
                    f"fin={data.get('finalized_height')} certs={data.get('certificates_count')} "
                    f"complete={data.get('certificates_complete')} vals={data.get('active_validators')}/{data.get('quorum_threshold')} "
                    f"mempool={data.get('mempool_len')} http={ms:.0f}ms"
                    + (f" rate={bps:.2f} blk/s" if bps is not None else "")
                )

            for url in metrics_urls:
                tr = trackers[url]
                tr.samples += 1
                body, err, ms = fetch_url(url, timeout=args.timeout)
                tr.http_latencies_ms.append(ms)
                if err or body is None:
                    tr.errors += 1
                    round_alerts.append(f"CRITICAL [{url}] scrape failed ({err})")
                    record["metrics"][url] = {"error": err, "http_ms": round(ms, 1)}
                    continue
                m = parse_prometheus_text(body)
                alerts = evaluate_metrics(url, m, tr, now_ts, args.stall_seconds)
                round_alerts.extend(alerts)
                record["metrics"][url] = {
                    "finalized_height": int(m.get("fort_finalized_height", 0)),
                    "certificates_complete": int(m.get("fort_certificates_complete", 0)),
                    "active_validators": int(m.get("fort_bft_active_validators", 0)),
                    "excluded_validators": int(m.get("fort_bft_excluded_validators", 0)),
                    "view_changes_total": int(m.get("fort_bft_view_changes_total", 0)),
                    "equivocations_total": int(m.get("fort_bft_equivocations_detected_total", 0)),
                    "commit_latency_ms": m.get("fort_bft_last_commit_latency_ms"),
                    "validator_peers": m.get("fort_p2p_validator_peers_connected"),
                    "rekeys_total": m.get("fort_p2p_rekeys_completed_total"),
                    "http_ms": round(ms, 1),
                }
                p95 = percentile(tr.latencies_ms[-200:], 95)
                print(
                    f"[{iso}] METRICS {url} fin={int(m.get('fort_finalized_height', 0))} "
                    f"peers={int(m.get('fort_p2p_validator_peers_connected', 0))} "
                    f"vc={int(m.get('fort_bft_view_changes_total', 0))} "
                    f"equiv={int(m.get('fort_bft_equivocations_detected_total', 0))} "
                    f"lat={m.get('fort_bft_last_commit_latency_ms', 0):.0f}ms"
                    + (f" (p95={p95:.0f}ms)" if p95 is not None else "")
                )

            record["alerts"] = round_alerts
            for a in round_alerts:
                if a.startswith("CRITICAL"):
                    any_critical = True
                print(f"  !! {a}", file=sys.stderr)

            if out_fh is not None:
                out_fh.write(json.dumps(record) + "\n")
                out_fh.flush()

            if args.once:
                break
            if args.duration > 0 and (time.monotonic() - start_wall) >= args.duration:
                break
            time.sleep(max(0.5, args.interval))
    except KeyboardInterrupt:
        pass
    finally:
        if out_fh is not None:
            out_fh.close()

    return 1 if any_critical else 0


if __name__ == "__main__":
    raise SystemExit(main())
