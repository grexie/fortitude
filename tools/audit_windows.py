"""Offline FIP-107 evidence summary. Never changes network policy.

Match ordered sector-hours against an independently captured schedule. The
reviewer must separately establish the schedule's provenance, coverage,
eligibility, measured loss sets and independence groups. This tool verifies
the join and counts observations. A numerical pass never authorizes activation.
"""
import argparse
import collections
import itertools
import hashlib
import re
import struct
import json
import math
import sys

LOSS = ("node", "region", "contiguous", "dispersed", "shared", "replicas")
OUTCOMES = {"timely", "late", "invalid", "missed", "unassessed"}
FIELDS = ("hour", "sector", "schedule", "class", "group", "case", "hit", "scheduled_indices")


def zero_event_upper(n):
    """Exact one-sided 95% bound for zero events in n independent trials."""
    return -math.expm1(math.log(0.05) / n) if n else None


def minimum_groups(target):
    """Smallest independent zero-event group count strictly below target."""
    return math.floor(math.log(0.05)/math.log1p(-target))+1


def read_record(line):
    def unique(pairs):
        obj = dict(pairs)
        if len(obj) != len(pairs):
            raise ValueError("repeated JSON field")
        return obj
    return json.loads(line, object_pairs_hook=unique)


def indices_ok(indices):
    return (isinstance(indices, list) and len(indices) == 32
            and all(type(i) is int and 0 <= i < 2**23 for i in indices)
            and len(set(indices)) == 32)


def region_draw(seed):
    """FIP-107 §3.2. Preserve first-seen order and the 256-word limit."""
    if not isinstance(seed, str) or not re.fullmatch("[a-f0-9]{64}", seed):
        raise ValueError("expected 32-byte lowercase seed")
    xof = hashlib.shake_256(b"fort:post:indices:v2:" + bytes.fromhex(seed))
    words = struct.unpack("<256I", xof.digest(1024))
    result = list(dict.fromkeys(w & ((1 << 23)-1) for w in words))[:32]
    if len(result) != 32:
        raise ValueError("challenge draw exhausted")
    return result


def checked_schedule(entries):
    """Recompute the draw and actual loss intersection before the observation join."""
    fields = set(FIELDS) | {"seed", "lost_bytes"}
    # Each draw binds one provider, registration, epoch and cohort.
    # Counting it again under a fresh group label is not independent evidence.
    seeds = set()
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != fields:
            raise ValueError("field schedule requires seed and lost_bytes")
        ranges = entry["lost_bytes"]
        if not isinstance(ranges, list) or bool(ranges) != (entry["case"] != "healthy"):
            raise ValueError("missing or unexpected loss ranges")
        end = -1
        for pair in ranges:
            if (not isinstance(pair, list) or len(pair) != 2 or any(type(v) is not int for v in pair)
                    or not end < pair[0] < pair[1] <= (1 << 35)):
                raise ValueError("loss ranges must be sorted, coalesced half-open byte intervals")
            end = pair[1]
        case = entry["case"]
        if case in ("node", "region"):
            size = 32 if case == "node" else 4096
            if len(ranges) != 1 or ranges[0][0] % size or ranges[0][1]-ranges[0][0] != size:
                raise ValueError("wrong isolated loss size or alignment")
        if (case == "contiguous" and len(ranges) != 1) or (case == "dispersed" and len(ranges) < 2):
            raise ValueError("loss shape inconsistent with declared case")
        draw = None if entry["seed"] is None else region_draw(entry["seed"])
        if draw is not None:
            key = bytes.fromhex(entry["seed"])
            if key in seeds:
                raise ValueError("repeated challenge seed")
            seeds.add(key)
        if (entry["scheduled_indices"] != draw or
                (draw is not None and not indices_ok(entry["scheduled_indices"]))):
            raise ValueError("challenge differs from scheduled seed")
        hit = any(start < (i+1)*4096 and i*4096 < stop for start, stop in ranges for i in draw or [])
        if entry["hit"] is not hit:
            raise ValueError("declared hit differs from measured loss set")
        yield {k: entry[k] for k in FIELDS}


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
        if r["outcome"] == "timely" and r["fault"]:
            raise ValueError("timely verified response cannot carry a fault")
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
                healthy_misses=0, healthy_unassessed=0, groups=set(), outcomes={k: 0 for k in sorted(OUTCOMES)},
                loss={k: dict(valid_hits=0, timely=0, unassessed=0, groups=set()) for k in LOSS})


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
            if not r["valid"]:
                s["healthy_unassessed"] += 1
            s["false_faults"] += r["fault"]
            if r["valid"]:
                s["groups"].add(r["group"])
                s["healthy_misses"] += r["outcome"] != "timely"
        elif not r["valid"]:
            s["loss"][r["case"]]["unassessed"] += 1
        elif r["hit"]:
            loss = s["loss"][r["case"]]
            loss["valid_hits"] += 1
            loss["groups"].add(r["group"])
            loss["timely"] += r["outcome"] == "timely"
    if not classes:
        raise ValueError("no field observations")
    for s in classes.values():
        s["healthy_groups"] = len(s.pop("groups"))
        upper = (None if s["false_faults"] or s["healthy_misses"] or s["healthy_unassessed"]
                 else zero_event_upper(s["healthy_groups"]))
        s["upper95"] = upper
        s["healthy_group_shortfall"] = max(0, minimum_groups(1e-5) - s["healthy_groups"])
        for loss in s["loss"].values():
            loss["groups"] = len(loss["groups"])
            loss["hit_group_shortfall"] = max(0, minimum_groups(.05) - loss["groups"])
            loss["upper95"] = (None if loss["timely"] or loss["unassessed"]
                               else zero_event_upper(loss["groups"]))
        s["zero_event_screen"] = bool(
            upper is not None and upper < 1e-5 and not s["outcomes"]["unassessed"]
            and not s["healthy_misses"]
            and all(v["upper95"] is not None and v["upper95"] <= 0.05 for v in s["loss"].values()))
    return dict(classes)


def frozen_entries(src, expected):
    """Authenticate exactly the bytes consumed, even if a file changes mid-read."""
    if not re.fullmatch("[a-f0-9]{64}", expected):
        raise ValueError("require lowercase schedule SHA-256")
    digest = hashlib.sha256()
    for raw in src:
        digest.update(raw)
        yield read_record(raw)
    if digest.hexdigest() != expected:
        raise ValueError("schedule digest mismatch")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=argparse.FileType())
    parser.add_argument("--schedule", type=argparse.FileType("rb"), required=True)
    parser.add_argument("--schedule-sha256", required=True)
    parser.add_argument("--require-class", action="append", required=True)
    args = parser.parse_args()
    try:
        results = summarize(map(read_record, args.file), checked_schedule(frozen_entries(args.schedule,args.schedule_sha256)))
    except (ValueError, TypeError) as exc:
        parser.error(str(exc))
    missing = sorted(set(args.require_class) - results.keys())
    print(json.dumps({"by_class": results, "schedule_sha256": args.schedule_sha256, "activation": False, "missing_classes": missing,
                      "independent_review_required": True}, indent=2, sort_keys=True))
    if missing or not all(r["zero_event_screen"] for r in results.values()):
        sys.exit(1)
