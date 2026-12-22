"""Read-only Chain 4080 placement check. Does not change ECS or run drills."""
import argparse
import collections
import json
import os
import subprocess
import sys


def check(roles):
    """Check running tasks and future placement constraints across zones."""
    issues = []
    expected = {"signer-1", "signer-2", "signer-3"}
    if {name for name in roles if not name.startswith("rpc-")} != expected:
        issues.append("require exactly the primary and both attesters")
    zones = set()
    rpc_zones = set()
    for name, role in roles.items():
        running = role["running"]
        allowed = set(role["allowed"])
        if (not allowed or not all(allowed) or not all(running)
                or any(zone not in allowed for zone in running)):
            issues.append(name + " has unknown or inconsistent placement")
        if not role["stable"] or len(running) != 1:
            issues.append(name + " must have one stable task")
        if len(allowed) != 1:
            issues.append(name + " must be pinned to one zone")
        if name.startswith("rpc-"):
            rpc_zones.update(running)
        else:
            zones.update(running)
    if len(zones) != 3:
        issues.append("three independent signer zones required")
    if len(rpc_zones) != 3 or rpc_zones != zones or sum(k.startswith("rpc-") for k in roles) != 3:
        issues.append("require exactly one RPC in each of the three signer zones")
    return issues


def role_name(index):
    """Service order is producer, two attesters, then one or more RPCs."""
    return f"signer-{index + 1}" if index < 3 else f"rpc-{index - 2}"


def stable_zone_loss(roles):
    """Model only confirmed healthy roles, retaining all observed loss zones."""
    return zone_loss({name: role["running"] for name, role in roles.items()},
                     {name for name, role in roles.items() if role["stable"]})


def zone_loss(running, eligible=None):
    """Count distinct roles outside a lost zone. No assumption of task recovery."""
    zones = {z for locations in running.values() for z in locations if z}
    result = {}
    for lost in sorted(zones):
        # A duplicate task cannot be counted as an independent signer.
        survivors = {role for role, locations in running.items()
                     if len(locations) == 1 and locations[0] and locations[0] != lost
                     and (eligible is None or role in eligible)}
        signers = len(survivors & {"signer-1", "signer-2", "signer-3"})
        result[lost] = dict(surviving_signers=signers, quorum_possible=signers >= 2,
                            producer_present="signer-1" in survivors,
                            rpc_services=sum(r.startswith("rpc-") for r in survivors))
    return result


def assessment(roles):
    """Separate static signer placement from RPC placement and observed failover."""
    def pinned(role):
        return (role.get("stable") is True and len(role["running"]) == 1
                and bool(role["running"][0]) and set(role["running"]) == set(role["allowed"]))

    signers = {k for k in roles if not k.startswith("rpc-")}
    readers = [v for k, v in roles.items() if k.startswith("rpc-")]
    signer_ok = (signers == {"signer-1", "signer-2", "signer-3"}
                 and all(pinned(roles[k]) for k in signers)
                 and len({roles[k]["running"][0] for k in signers}) == 3)
    reader_ok = (all(pinned(v) for v in readers)
                 and len({v["running"][0] for v in readers}) >= 2)
    full_pool = (reader_ok and len(readers) == 3 and
                 len({v["running"][0] for v in readers}) == 3 and
                 {v["running"][0] for v in readers} == {z for k in signers for z in roles[k]["running"]})
    losses = stable_zone_loss(roles)
    return dict(roles=roles, issues=check(roles), zone_loss=losses,
                signers_pinned_across_three_zones=signer_ok,
                rpc_pinned_across_multiple_zones=reader_ok,
                rpc_one_per_zone=full_pool,
                producer_recovery_required_in=sorted(
                    z for z, result in losses.items() if not result["producer_present"]),
                failover_verified=False)


def plan(services, subnets, order=None):
    """Return review-only subnet assignments. Preserve all other service settings."""
    if len(services) != 6 or len(set(services)) != len(services):
        raise ValueError("expected three distinct signers and three distinct RPC services")
    if len({s["SubnetId"] for s in subnets}) != len(subnets):
        raise ValueError("duplicate subnet")
    by_zone = collections.defaultdict(list)
    for subnet in subnets:
        if subnet["State"] != "available" or not subnet["AvailabilityZone"]:
            raise ValueError("unavailable subnet")
        by_zone[subnet["AvailabilityZone"]].append(subnet["SubnetId"])
    if len(by_zone) != 3 or len({s["VpcId"] for s in subnets}) != 1:
        raise ValueError("expected three independent zones in one VPC")
    zones = sorted(by_zone) if order is None else order
    if len(zones) != 3 or set(zones) != set(by_zone):
        raise ValueError("zone order must match all three available zones")
    return {name: {"role": role_name(i), "zone": zones[i % 3], "subnets": sorted(by_zone[zones[i % 3]])}
            for i, name in enumerate(services)}


def observe(region, cluster, signers, rpc):
    def aws(service, operation, *flags):
        cmd = ["aws", service, operation, "--region", region, "--output", "json"]
        return json.loads(subprocess.check_output([*cmd, *flags]))

    names = signers + rpc
    if len(set(names)) != len(names) or len(names) > 10:
        raise ValueError("service names must be distinct, maximum ten")
    result = aws("ecs", "describe-services", "--cluster", cluster, "--services", *names)
    services = {s["serviceName"]: s for s in result["services"]}
    if result["failures"] or set(names) != services.keys():
        raise ValueError("incomplete ECS service inventory")
    roles = {}
    for index, name in enumerate(names):
        svc = services[name]
        ids = svc["networkConfiguration"]["awsvpcConfiguration"]["subnets"]
        if (not ids or not all(isinstance(i, str) and i.strip() for i in ids)
                or len(set(ids)) != len(ids)):
            raise ValueError("missing or duplicate configured subnet")
        subnets = aws("ec2", "describe-subnets", "--subnet-ids", *ids)["Subnets"]
        if (len(subnets) != len(ids) or set(ids) != {s["SubnetId"] for s in subnets}
                or any(s.get("State") != "available" or not s.get("AvailabilityZone")
                       for s in subnets)):
            raise ValueError("incomplete subnet inventory")
        arns = aws("ecs", "list-tasks", "--cluster", cluster, "--service-name", name,
                   "--desired-status", "RUNNING")["taskArns"]
        tasks = aws("ecs", "describe-tasks", "--cluster", cluster, "--tasks", *arns) if arns else {}
        live = tasks.get("tasks", [])
        stable = (not tasks.get("failures") and svc["status"] == "ACTIVE"
                  and svc["desiredCount"] == svc["runningCount"] == len(arns) == len(live) == 1
                  and svc["pendingCount"] == 0 and len(svc["deployments"]) == 1
                  and svc["deployments"][0].get("rolloutState") == "COMPLETED"
                  and all(t["lastStatus"] == "RUNNING" and t.get("healthStatus") == "HEALTHY"
                          and t.get("desiredStatus") == "RUNNING" and t.get("group") == "service:" + name
                          and t.get("taskArn") == arns[0]
                          and t["taskDefinitionArn"] == svc["taskDefinition"] for t in live))
        role = role_name(index)
        roles[role] = {"stable": stable, "allowed": sorted({s["AvailabilityZone"] for s in subnets}),
                       "running": sorted(t.get("availabilityZone", "") for t in live)}
    return roles


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--region", default="eu-west-2")
    parser.add_argument("--cluster", required=True)
    parser.add_argument("--signers", nargs=3, required=True)
    parser.add_argument("--rpc", nargs="+", required=True)
    parser.add_argument("--plan-subnets", help="offline EC2 describe-subnets JSON, no AWS calls")
    parser.add_argument("--zone-order", nargs=3, help="preferred signer zones for offline plan")
    args = parser.parse_args()
    # AWS_PAGER is understood by AWS CLI v2 and harmless for v1.
    os.environ["AWS_PAGER"] = ""
    if args.zone_order and not args.plan_subnets:
        parser.error("--zone-order requires --plan-subnets")
    if args.plan_subnets:
        with open(args.plan_subnets) as f:
            print(json.dumps(plan(args.signers + args.rpc, json.load(f)["Subnets"],
                                  args.zone_order), indent=2))
    else:
        roles = observe(args.region, args.cluster, args.signers, args.rpc)
        summary = assessment(roles)
        print(json.dumps(summary, indent=2))
        sys.exit(1 if summary["issues"] else 0)
