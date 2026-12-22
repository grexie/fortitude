"""Offline load planning from growthepie's Base txcount JSON. No release verdict."""
import argparse
import hashlib
import json
from datetime import datetime, timezone
from fractions import Fraction
from pathlib import Path

SOURCE = "https://api.growthepie.com/v1/metrics/chains/base/txcount.json"


def window(details, key, count, seconds, cutoff):
    series = details["timeseries"][key]
    if series["types"] != ["unix", "value"]:
        raise ValueError("unexpected time series")
    rows = series["data"][-count:]
    end = cutoff // seconds * seconds
    if len(rows) != count:
        raise ValueError("incomplete series")
    result = []
    for i, (t, value) in enumerate(rows):
        expected = 1000 * (end - (count - i) * seconds)
        if type(t) is not int or t != expected:
            raise ValueError("missing, duplicate or partial " + key + " bucket")
        if type(value) not in (int, float) or value != int(value) or value < 0:
            raise ValueError("invalid count")
        result.append(int(value))
    return result


def backlog(hours, capacity):
    # Uniform arrivals within each hour, no setup, stalls or queue cap.
    # Unused service in an hour cannot be carried to the next one.
    depth = peak = 0
    for arrivals in hours:
        depth = max(0, depth + arrivals - capacity * 3600)
        peak = max(peak, depth)
    return {"max_hour_end": round(float(peak), 2), "final": round(float(depth), 2)}


def plan(raw, capacities):
    doc = json.loads(raw)
    d = doc["details"]
    if d["metric_id"] != "txcount" or "growthepie" not in d["source"]:
        raise ValueError("expected growthepie transaction counts")
    at = datetime.strptime(doc["last_updated_utc"], "%Y-%m-%d %H:%M:%S")
    cutoff = int(at.replace(tzinfo=timezone.utc).timestamp())
    days = window(d, "daily", 30, 86400, cutoff)
    hours = window(d, "hourly", 168, 3600, cutoff)
    totals = {"last_1h": hours[-1], "last_1d": days[-1],
              "last_7d": sum(days[-7:]), "last_30d": sum(days)}
    for key, value in totals.items():
        if d["summary"][key]["data"] != [value]:
            raise ValueError("inconsistent summary for " + key)
    rank = (95 * len(hours) + 99) // 100
    rates = {
        "two_million_daily": Fraction(2_000_000, 86400),
        "base_30d": Fraction(sum(days), 30 * 86400),
        "base_7d": Fraction(sum(days[-7:]), 7 * 86400),
        "base_hourly_p95": Fraction(sorted(hours)[rank - 1], 3600),
        "base_hourly_max": Fraction(max(hours), 3600),
    }
    if min(rates.values()) <= 0 or any(c <= 0 for c in capacities):
        raise ValueError("positive rates required")
    return {
        "source_expected": SOURCE,
        "source_sha256": hashlib.sha256(raw).hexdigest(),
        "snapshot_utc": doc["last_updated_utc"],
        "completed_counts": totals,
        "targets": {name: {"tps": round(float(rate), 6),
                           "seconds_per_1024": round(float(1024 / rate), 6)}
                    for name, rate in rates.items()},
        "modeled_backlog_payments_over_168h": [
            {"assumed_constant_tps": float(c), **backlog(hours, c)} for c in capacities
        ],
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot", type=Path, help=SOURCE)
    parser.add_argument("capacity", nargs="*", type=Fraction, help="hypothetical TPS")
    args = parser.parse_args()
    print(json.dumps(plan(args.snapshot.read_bytes(), args.capacity), indent=2))
