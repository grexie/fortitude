"""Offline FIP-107 evidence summary. Never changes network policy.

Input is one JSON object per scheduled one-hour sector obligation. The caller
must supply an independently reviewed schedule and independence groups. This
tool cannot establish statistical independence, missing sectors or omissions
from the supplied schedule. A numerical pass never authorizes activation.
"""
import argparse
import collections
import json
import math
import sys

LOSS = ("node", "region", "contiguous", "dispersed", "shared", "replicas")
OUTCOMES = {"timely", "late", "invalid", "missed", "unassessed"}


def zero_event_upper(n):
    """Exact one-sided 95% bound for zero events in n independent trials."""
    return -math.expm1(math.log(0.05) / n) if n else None


def summarize(rows):
    classes = collections.defaultdict(list)
    seen = set()
    for r in rows:
        if any(not isinstance(r.get(k), str) or not r[k].strip()
               for k in ("sector", "class", "group", "schedule")):
            raise ValueError("missing sector, class, schedule or independence group")
        if type(r["hour"]) is not int or r["hour"] < 0:
            raise ValueError("expected UTC epoch hour")
        key = r["sector"], r["hour"]
        if key in seen:
            raise ValueError("duplicate sector-hour")
        seen.add(key)
        if r["outcome"] not in OUTCOMES or r["case"] not in ("healthy", *LOSS):
            raise ValueError("unknown outcome or case")
        for k in ("valid", "hit", "fault", "outage"):
            if type(r[k]) is not bool:
                raise ValueError("boolean required for " + k)
        if r["valid"] != (r["outcome"] != "unassessed") or (r["outage"] and r["valid"]):
            raise ValueError("inconsistent opportunity classification")
        if r["case"] == "healthy" and r["hit"]:
            raise ValueError("healthy sector cannot have a loss hit")
        if r["outcome"] == "timely" and r["valid"]:
            indices = r["reads"]
            if (not isinstance(indices, list) or len(indices) != 32
                    or any(type(i) is not int or i < 0 or i >= 2**23 for i in indices)
                    or len(set(indices)) != 32 or indices != r["scheduled_indices"]):
                raise ValueError("invalid read schedule")
        classes[r["class"]].append(r)
    if not seen:
        raise ValueError("no field observations")

    summaries = {}
    for name, group in classes.items():
        healthy = [r for r in group if r["case"] == "healthy"]
        units = {r["group"] for r in healthy if r["valid"]}
        false_faults = sum(r["fault"] for r in healthy)
        upper = zero_event_upper(len(units)) if not false_faults else None
        loss = {}
        for case in LOSS:
            hits = [r for r in group if r["case"] == case and r["hit"] and r["valid"]]
            n = len({r["group"] for r in hits})
            passes = sum(r["outcome"] == "timely" for r in hits)
            loss[case] = dict(valid_hits=len(hits), groups=n, timely=passes,
                              upper95=zero_event_upper(n) if not passes else None)
        outcomes = collections.Counter(r["outcome"] for r in group)
        summaries[name] = dict(
            elapsed_hours=max(r["hour"] for r in group) - min(r["hour"] for r in group) + 1,
            sector_hours=len(group), valid=sum(r["valid"] for r in group),
            healthy_sector_hours=len(healthy), healthy_groups=len(units),
            outages=sum(r["outage"] for r in group), false_faults=false_faults,
            outcomes={k: outcomes[k] for k in sorted(OUTCOMES)},
            upper95=upper, loss=loss,
            zero_event_screen=bool(upper is not None and upper < 1e-5
                                   and not outcomes["unassessed"]
                                   and all(v["upper95"] is not None and v["upper95"] <= 0.05
                                           for v in loss.values())))
    return summaries


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=argparse.FileType())
    parser.add_argument("--require-class", action="append", required=True)
    args = parser.parse_args()
    results = summarize(json.loads(line) for line in args.file)
    print(json.dumps({"by_class": results, "activation": False,
                      "independent_review_required": True}, indent=2, sort_keys=True))
    if set(args.require_class) - results.keys() or not all(r["zero_event_screen"] for r in results.values()):
        sys.exit(1)
