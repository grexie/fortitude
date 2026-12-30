"""Shared, audited benchmark metrics & integrity verification helpers for Chaos / Planetary harnesses.

Remediates:
- BENCH-001 (Adv / Astra / Codex BENCH-002): Fixes the off-by-one block-window timestamp
  denominator from `ts[j] - ts[i - 1]` to `ts[j + 1] - ts[i]` (or `commit_completed_ms[j] - ts[i]`)
  so the final block's execution, consensus, and SQLite commit duration are always included, and
  retires the `0.2s` single-block burst hero metric in favor of `>= 5.0s` sustained windows.
- Grokbot BENCH-002: Contiguous height-by-height fork verification (fail-closed on missing
  fetches or zero verified heights), exact `/finality/{h}` endpoint checks, and 4xx-only
  adversarial rejection accounting.
- BENCH-003/004/005: Offered vs. accepted/rejected batch accounting and reproducible
  `campaign_manifest` metadata disclosing `pre_sealed` mode and any non-default flags.
- NETWORK-015/016: Derives validator addresses via `FORT_KEYGEN_SEED_HEX` env var instead of
  leaking `--seed-hex` into process argv.
"""

from __future__ import annotations

import concurrent.futures
import ipaddress
import os
import subprocess
import urllib.request
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple


def norm_hex32(val: Any) -> str:
    if isinstance(val, list):
        return bytes(int(x) & 0xFF for x in val).hex()
    if isinstance(val, str):
        s = val.strip().lower()
        return s[2:] if s.startswith("0x") else s
    return str(val or "")


def compute_sustained_block_window_tps(
    block_series: Sequence[Any],
    min_window_secs: float = 5.0,
    min_txs_per_block: int = 1024,
) -> Tuple[float, Dict[str, Any]]:
    """Computes strictly non-inflated sustained on-chain block-window TPS (`BENCH-001`).

    Each entry in `block_series` may be either:
      - a tuple `(height, timestamp_ms, tx_count, ...)` (3+ elements), OR
      - a dict with keys `height`, `timestamp_ms`, `tx_count`, and optional `commit_completed_ms`.

    Because `header.timestamp_ms` is recorded at proposal *build* time (before execution,
    replication, and SQLite commit), block `j`'s processing duration elapses between
    `ts[j]` and `ts[j + 1]` (or `commit_completed_ms[j]` when recorded explicitly).
    Therefore any window spanning blocks `h_i..=h_j` divides `sum(txs[h_i..=h_j])` by:
        `end_ts_ms - ts[h_i]`
    where `end_ts_ms = commit_completed_ms[h_j]` (if provided and `> ts[h_j]`) else `ts[h_j + 1]`.
    Windows whose end block lacks both `commit_completed_ms[h_j]` and `ts[h_j + 1]` are skipped
    (never falling back to `ts[h_j] - ts[h_i - 1]`).
    """
    if min_window_secs < 1.0:
        raise ValueError(f"min_window_secs must be >= 1.0s (got {min_window_secs})")

    rows: List[Tuple[int, int, int, Optional[int]]] = []
    for item in block_series:
        if isinstance(item, dict):
            h = int(item["height"])
            ts = int(item["timestamp_ms"])
            ntx = int(item["tx_count"])
            cc = item.get("commit_completed_ms")
            cc_i = int(cc) if cc is not None else None
        else:
            h = int(item[0])
            ts = int(item[1])
            ntx = int(item[2])
            cc_i = None
        rows.append((h, ts, ntx, cc_i))

    rows.sort(key=lambda r: r[0])
    ts_by_h: Dict[int, int] = {h: ts for (h, ts, _, _) in rows}
    tx_by_h: Dict[int, int] = {h: ntx for (h, _, ntx, _) in rows}
    commit_by_h: Dict[int, int] = {
        h: cc for (h, ts, _, cc) in rows if cc is not None and cc > ts
    }

    sealed_heights = [h for (h, _, ntx, _) in rows if ntx >= min_txs_per_block]
    peak_tps = 0.0
    peak_detail: Dict[str, Any] = {}

    for i, h_start in enumerate(sealed_heights):
        t_start_ms = ts_by_h.get(h_start)
        if t_start_ms is None:
            continue
        for j in range(i, len(sealed_heights)):
            h_end = sealed_heights[j]
            # Prefer explicit commit completion timestamp of h_end if present, else next block's ts[h_end + 1].
            t_end_ms = commit_by_h.get(h_end)
            end_ts_source = "commit_completed_ms"
            if t_end_ms is None:
                t_end_ms = ts_by_h.get(h_end + 1)
                end_ts_source = "next_block_timestamp_ms"
            if t_end_ms is None or t_end_ms <= t_start_ms:
                continue
            dt_s = (t_end_ms - t_start_ms) / 1000.0
            if dt_s < min_window_secs:
                continue
            # Require contiguous block data across [h_start..=h_end]
            if any(h not in tx_by_h for h in range(h_start, h_end + 1)):
                continue
            acc_tx = sum(tx_by_h[h] for h in range(h_start, h_end + 1))
            tps = acc_tx / dt_s
            if tps > peak_tps:
                peak_tps = tps
                peak_detail = {
                    "from_height": h_start,
                    "to_height": h_end,
                    "start_ts_ms": t_start_ms,
                    "end_ts_ms": t_end_ms,
                    "end_ts_source": end_ts_source,
                    "elapsed_s": round(dt_s, 3),
                    "txs": acc_tx,
                    "tps": round(tps, 2),
                }

    return round(peak_tps, 2), peak_detail


def is_clean_adversarial_rejection(http_status: int) -> bool:
    """Only genuine protocol/payload validation 4xx rejections count (`Grokbot BENCH-002`).
    HTTP 404 (wrong path), 429 (rate-limit), 401/403 (auth), 5xx crashes, 2xx accepts,
    and transport errors (0) are NEVER counted as clean adversarial rejections!
    """
    return int(http_status) in (400, 409, 413, 415, 422)


def format_forks_summary(verified_ok: bool, forks: Sequence[Any]) -> str:
    """Never print `Forks: 0` when contiguous finality verification failed (`Grokbot BENCH-002`)."""
    if forks:
        return f"{len(forks)} (FORK DETECTED)"
    if not verified_ok:
        return "UNVERIFIED (verification failed)"
    return "0 (verified)"


def compute_offered_vs_accepted(
    offered_batches: int,
    accepted_batches: int,
    batch_size: int,
) -> Dict[str, Any]:
    offered_b = max(0, int(offered_batches))
    accepted_b = max(0, min(int(accepted_batches), offered_b)) if offered_b > 0 else max(0, int(accepted_batches))
    rejected_b = max(0, offered_b - accepted_b)
    offered_txs = offered_b * int(batch_size)
    accepted_txs = accepted_b * int(batch_size)
    rejected_txs = rejected_b * int(batch_size)
    rej_pct = round((rejected_b / offered_b) * 100.0, 3) if offered_b > 0 else 0.0
    return {
        "offered_batches": offered_b,
        "offered_txs": offered_txs,
        "accepted_batches": accepted_b,
        "accepted_txs": accepted_txs,
        "rejected_batches": rejected_b,
        "rejected_txs": rejected_txs,
        "rejection_rate_pct": rej_pct,
    }


def verify_contiguous_common_heights(
    val_nodes: Sequence[Dict[str, Any]],
    start_height: int,
    common_h: int,
    fetch_block_fn: Callable[[Dict[str, Any], int], Optional[Dict[str, Any]]],
    fetch_cert_fn: Callable[[Dict[str, Any], int], Optional[Dict[str, Any]]],
    min_quorum: int = 3,
    max_workers: int = 16,
) -> Dict[str, Any]:
    """Fail-closed contiguous common-height finality & fork check across `start_height..=common_h`.

    Every height in `[max(1, start_height), common_h]` is checked across ALL `val_nodes`
    using exact `/finality/{h}` and `/block/{h}?header_only=true` endpoints.
    Never swallows exceptions silently: any missing fetch, zero verified heights,
    block_hash/state_root mismatch, or cert attestation count < `min_quorum` causes
    `verified_ok = False`.
    """
    lo = max(1, int(start_height))
    hi = int(common_h)
    if hi < lo or len(val_nodes) < 2:
        return {
            "start_height": lo,
            "end_height": hi,
            "heights_expected": max(0, hi - lo + 1),
            "heights_verified": 0,
            "missing_fetches": 0,
            "forks": [],
            "quorum_violations": [],
            "verified_ok": False,
            "failure_reason": "insufficient height range or fewer than 2 validators",
            "sample_checks": {},
        }

    heights = list(range(lo, hi + 1))

    def _check_one(ch: int) -> Tuple[int, Dict[str, Any]]:
        bhashes = set()
        sroots = set()
        cert_counts: List[int] = []
        missing = 0
        cert_mismatch = False
        for v in val_nodes:
            try:
                blk = fetch_block_fn(v, ch)
                cert = fetch_cert_fn(v, ch)
            except Exception:
                missing += 1
                continue
            if not isinstance(blk, dict) or not isinstance(cert, dict):
                missing += 1
                continue
            hdr = blk.get("header") or {}
            bh = norm_hex32(blk.get("block_hash") or hdr.get("block_hash"))
            sr = norm_hex32(hdr.get("state_root"))
            cert_h = cert.get("height")
            cert_bh = norm_hex32(cert.get("block_hash") or (cert.get("certificate") or {}).get("block_hash"))
            atts = cert.get("attestations")
            if atts is None and isinstance(cert.get("certificate"), dict):
                atts = cert["certificate"].get("attestations")
            if not bh or not sr or cert_h is None or int(cert_h) != ch or (cert_bh and cert_bh != bh):
                cert_mismatch = True
            if bh:
                bhashes.add(bh)
            if sr:
                sroots.add(sr)
            cert_counts.append(len(atts or []))

        diverged = len(bhashes) > 1 or len(sroots) > 1 or cert_mismatch
        min_atts = min(cert_counts) if cert_counts else 0
        quorum_ok = len(cert_counts) >= 2 and min_atts >= min_quorum
        return ch, {
            "unique_block_hashes": len(bhashes),
            "unique_state_roots": len(sroots),
            "min_cert_attestations": min_atts,
            "validators_checked": len(cert_counts),
            "missing_fetches": missing,
            "cert_mismatch": cert_mismatch,
            "diverged": diverged,
            "quorum_ok": quorum_ok,
        }

    per_height: Dict[int, Dict[str, Any]] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(max_workers, max(1, len(heights)))) as ex:
        for ch, summary in ex.map(_check_one, heights):
            per_height[ch] = summary

    forks = [ch for ch, s in sorted(per_height.items()) if s["diverged"]]
    quorum_violations = [ch for ch, s in sorted(per_height.items()) if not s["quorum_ok"]]
    missing_fetches = sum(s["missing_fetches"] for s in per_height.values())
    heights_verified = sum(
        1
        for s in per_height.values()
        if not s["diverged"] and s["quorum_ok"] and s["missing_fetches"] == 0
    )
    verified_ok = (
        len(heights) > 0
        and heights_verified == len(heights)
        and len(forks) == 0
        and len(quorum_violations) == 0
        and missing_fetches == 0
    )
    mid_h = (lo + hi) // 2
    sample_heights = sorted(set(h for h in (lo, mid_h, hi) if h in per_height))
    return {
        "start_height": lo,
        "end_height": hi,
        "heights_expected": len(heights),
        "heights_verified": heights_verified,
        "missing_fetches": missing_fetches,
        "forks": forks,
        "quorum_violations": quorum_violations,
        "verified_ok": verified_ok,
        "sample_checks": {str(h): per_height[h] for h in sample_heights},
    }


def derive_validator_address_env(fort_bin: str, seed_hex: str) -> str:
    """Derives validator `fort1...` address via `FORT_KEYGEN_SEED_HEX` env var (never argv `--seed-hex`)."""
    env = dict(os.environ)
    env["FORT_KEYGEN_SEED_HEX"] = seed_hex
    res = subprocess.run(
        [fort_bin, "keygen"],
        env=env,
        capture_output=True,
        text=True,
        check=True,
        timeout=15,
    )
    for line in res.stdout.splitlines():
        if line.strip().startswith("Address:"):
            addr = line.split("Address:", 1)[1].strip()
            if addr.startswith("fort1"):
                return addr
    raise RuntimeError(f"Failed parsing fort keygen output: {res.stdout[-200:]}")


def detect_git_sha(repo_dir: Optional[str] = None) -> str:
    cwd = repo_dir or os.path.dirname(os.path.abspath(__file__))
    try:
        res = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=5,
        )
        if res.returncode == 0 and res.stdout.strip():
            return res.stdout.strip()
    except Exception:
        pass
    return "unknown"


def resolve_ingress_cidr(
    allow_world_cidr: bool = False,
    explicit_cidr: Optional[str] = None,
    ip_lookup_fn: Optional[Callable[[], str]] = None,
) -> str:
    """Resolves the ephemeral EC2 Security Group ingress CIDR (`BENCH-003`).

    Defaults strictly to the orchestrator's public `/32` IP (via `checkip.amazonaws.com`),
    failing closed on lookup failure rather than silently widening to `0.0.0.0/0`.
    `0.0.0.0/0` is returned ONLY when `allow_world_cidr=True` is explicitly opted in.
    """
    if explicit_cidr and explicit_cidr.strip():
        net = ipaddress.ip_network(explicit_cidr.strip(), strict=False)
        if net.prefixlen == 0 and not allow_world_cidr:
            raise ValueError(
                "BENCH-003: refusing 0.0.0.0/0 ingress CIDR without explicit --allow-world-cidr"
            )
        return str(net)
    if allow_world_cidr:
        return "0.0.0.0/0"
    try:
        if ip_lookup_fn is not None:
            raw_ip = ip_lookup_fn().strip()
        else:
            with urllib.request.urlopen("https://checkip.amazonaws.com", timeout=5) as resp:
                raw_ip = resp.read().decode("utf-8").strip()
        addr = ipaddress.ip_address(raw_ip)
        suffix = 32 if addr.version == 4 else 128
        return f"{addr}/{suffix}"
    except Exception as e:
        raise RuntimeError(
            f"BENCH-003: failed to resolve orchestrator public /32 CIDR ({e}); "
            "refusing to silently widen EC2 SG ingress to 0.0.0.0/0 "
            "(pass --ingress-cidr <CIDR> or explicit --allow-world-cidr)"
        ) from e


def build_campaign_manifest(
    *,
    campaign: str,
    run_id: str,
    image: str,
    chain_id: int,
    protocol_version: int,
    seals_tier: int,
    slot_ms: int,
    min_quorum: int,
    validator_count: int,
    prover_count: int,
    broadcast_all: bool,
    compact_blocks: bool,
    pre_sealed: bool = True,
    workload_profile: str = "pre_sealed_shielded_batch1024",
    repo_dir: Optional[str] = None,
) -> Dict[str, Any]:
    non_default_flags: List[str] = []
    if broadcast_all:
        non_default_flags.append("--broadcast-all (prover-to-all-validators HTTP fanout)")
    if compact_blocks:
        non_default_flags.append("FORT_VALIDATOR_COMPACT_BLOCKS=1")
    if pre_sealed:
        non_default_flags.append("pre_sealed_batch_replay (proving separated from consensus ramp)")
    return {
        "campaign": campaign,
        "run_id": run_id,
        "git_sha": detect_git_sha(repo_dir),
        "image": image,
        "chain_id": chain_id,
        "protocol_version": protocol_version,
        "seals_tier": seals_tier,
        "slot_ms": slot_ms,
        "min_quorum": min_quorum,
        "validator_count": validator_count,
        "prover_count": prover_count,
        "pre_sealed": pre_sealed,
        "workload_profile": workload_profile,
        "broadcast_all": broadcast_all,
        "compact_blocks": compact_blocks,
        "non_default_flags": non_default_flags,
    }
