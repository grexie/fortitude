"""Offline FIP-107 evidence summary. Never changes network policy.

Match ordered sector-hours against an independently captured schedule. The
reviewer must separately establish the schedule's provenance, coverage,
eligibility, loss intersections and independence groups. This tool verifies
the join and counts observations. A numerical pass never authorizes activation.
"""
import argparse
import collections
import itertools
import json
import math
import sys

LOSS = ("node", "region", "contiguous", "dispersed", "shared", "replicas")
OUTCOMES = {"timely", "late", "invalid", "missed", "unassessed"}
FIELDS = ("hour", "sector", "schedule", "class", "group", "case", "hit", "scheduled_indices")


def zero_event_upper(n):
    """Exact one-sided 95% bound for zero events in n independent trials."""
    return -math.expm1(math.log(0.05) / n) if n else None


def indices_ok(indices):
    return (isinstance(indices, list) and len(indices) == 32
            and all(type(i) is int and 0 <= i < 2**23 for i in indices)
            and len(set(indices)) == 32)


def matched(rows, schedule):
    previous = None
    for line, (r, expected) in enumerate(itertools.zip_longest(rows, schedule), start=1):
        if not isinstance(r, dict) or not isinstance(expected, dict):
            raise ValueError(f"missing or unexpected sector-hour at line {line}")
        if set(expected) != set(FIELDS):
            raise ValueError(f"wrong schedule fields at line {line}")
        for k in FIELDS:
            if k not in r or type(r[k]) is not type(expected[k]) or r[k] != expected[k]:
                raise ValueError(f"schedule mismatch at line {line} for {k}")
        if any(not isinstance(r[k], str) or not r[k].strip()
               for k in ("sector", "class", "group", "schedule")):
            raise ValueError("missing sector, class, schedule or independence group")
        if type(r["hour"]) is not int or r["hour"] < 0:
            raise ValueError("expected UTC epoch hour")
        key = r["hour"], r["sector"]
        if previous is not None and key <= previous:
            raise ValueError("duplicate or out-of-order sector-hour")
        previous = key
        if r.get("outcome") not in OUTCOMES or r["case"] not in ("healthy", *LOSS):
            raise ValueError("unknown outcome or case")
        for k in ("valid", "hit", "fault", "outage"):
            if type(r.get(k)) is not bool:
                raise ValueError("boolean required for " + k)
        if r["valid"] != (r["outcome"] != "unassessed") or (r["outage"] and r["valid"]):
            raise ValueError("inconsistent opportunity classification")
        if not r["valid"] and r["fault"]:
            raise ValueError("an unassessed opportunity cannot carry a fault")
        if r["case"] == "healthy" and r["hit"]:
            raise ValueError("healthy sector cannot have a loss hit")
        if expected["scheduled_indices"] is None:
            if r["valid"] or r["hit"]:
                raise ValueError("no challenge can only be unassessed without a hit")
        elif not indices_ok(expected["scheduled_indices"]) or not indices_ok(r["scheduled_indices"]):
            raise ValueError("invalid challenge schedule")
        if r["outcome"] == "timely" and (not indices_ok(r.get("reads"))
                                         or r["reads"] != expected["scheduled_indices"]):
            raise ValueError("invalid read schedule")
        yield r


def new_class():
    return dict(sector_hours=0, valid=0, healthy_sector_hours=0, outages=0, false_faults=0,
                healthy_misses=0, groups=set(), outcomes={k: 0 for k in sorted(OUTCOMES)},
                loss={k: dict(valid_hits=0, timely=0, groups=set()) for k in LOSS})


def summarize(rows, schedule):
    # Retain group identifiers, never the 32-index read arrays for a whole run.
    classes = collections.defaultdict(new_class)
    for r in matched(rows, schedule):
        s = classes[r["class"]]
        s.setdefault("first_hour", r["hour"])
        s["elapsed_hours"] = r["hour"] - s["first_hour"] + 1
        s["sector_hours"] += 1
        s["valid"] += r["valid"]
        s["outages"] += r["outage"]
        s["outcomes"][r["outcome"]] += 1
        if r["case"] == "healthy":
            s["healthy_sector_hours"] += 1
            s["false_faults"] += r["fault"]
            if r["valid"]:
                s["groups"].add(r["group"])
                s["healthy_misses"] += r["outcome"] != "timely"
        elif r["hit"] and r["valid"]:
            loss = s["loss"][r["case"]]
            loss["valid_hits"] += 1
            loss["groups"].add(r["group"])
            loss["timely"] += r["outcome"] == "timely"
    if not classes:
        raise ValueError("no field observations")
    for s in classes.values():
        s["healthy_groups"] = len(s.pop("groups"))
        upper = (None if s["false_faults"] or s["healthy_misses"]
                 else zero_event_upper(s["healthy_groups"]))
        s["upper95"] = upper
        for loss in s["loss"].values():
            loss["groups"] = len(loss["groups"])
            loss["upper95"] = None if loss["timely"] else zero_event_upper(loss["groups"])
        s["zero_event_screen"] = bool(
            upper is not None and upper < 1e-5 and not s["outcomes"]["unassessed"]
            and not s["healthy_misses"]
            and all(v["upper95"] is not None and v["upper95"] <= 0.05 for v in s["loss"].values()))
    return dict(classes)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=argparse.FileType())
    parser.add_argument("--schedule", type=argparse.FileType(), required=True)
    parser.add_argument("--require-class", action="append", required=True)
    args = parser.parse_args()
    try:
        results = summarize(map(json.loads, args.file), map(json.loads, args.schedule))
    except (ValueError, TypeError) as exc:
        parser.error(str(exc))
    missing = sorted(set(args.require_class) - results.keys())
    print(json.dumps({"by_class": results, "activation": False, "missing_classes": missing,
                      "independent_review_required": True}, indent=2, sort_keys=True))
    if missing or not all(r["zero_event_screen"] for r in results.values()):
        sys.exit(1)
