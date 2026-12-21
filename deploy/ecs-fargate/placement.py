"""Read-only Chain 4080 placement check. Does not change ECS or run drills."""
import argparse
import collections
import json
import subprocess
import sys


def check(roles):
    """Check running tasks and future placement constraints across zones."""
    issues = []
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
        if name.startswith("rpc"):
            rpc_zones.update(running)
        else:
            zones.update(running)
    if len(zones) != 3:
        issues.append("three independent signer zones required")
    if len(rpc_zones) < 2:
        issues.append("two independent RPC zones required")
    return issues


def plan(services, subnets):
    """Return review-only subnet assignments. Preserve all other service settings."""
    if len(services) < 5 or len(set(services)) != len(services):
        raise ValueError("expected three distinct signers and at least two distinct RPC services")
    by_zone = collections.defaultdict(list)
    for subnet in subnets:
        if subnet["State"] != "available" or not subnet["AvailabilityZone"]:
            raise ValueError("unavailable subnet")
        by_zone[subnet["AvailabilityZone"]].append(subnet["SubnetId"])
    if len(by_zone) != 3 or len({s["VpcId"] for s in subnets}) != 1:
        raise ValueError("expected three independent zones in one VPC")
    zones = sorted(by_zone)
    return {name: {"zone": zones[i % 3], "subnets": sorted(by_zone[zones[i % 3]])}
            for i, name in enumerate(services)}


def observe(region, cluster, signers, rpc):
    def aws(service, operation, *flags):
        cmd = ["aws", service, operation, "--no-cli-pager", "--region", region, "--output", "json"]
        return json.loads(subprocess.check_output([*cmd, *flags]))

    names = signers + rpc
    if len(set(names)) != len(names) or len(names) > 10:
        raise ValueError("service names must be distinct, maximum ten")
    result = aws("ecs", "describe-services", "--cluster", cluster, "--services", *names)
    services = {s["serviceName"]: s for s in result["services"]}
    if result["failures"] or set(names) != services.keys():
        raise ValueError("incomplete ECS service inventory")
    roles = {}
    for name in names:
        svc = services[name]
        ids = svc["networkConfiguration"]["awsvpcConfiguration"]["subnets"]
        subnets = aws("ec2", "describe-subnets", "--subnet-ids", *ids)["Subnets"]
        if set(ids) != {s["SubnetId"] for s in subnets}:
            raise ValueError("incomplete subnet inventory")
        arns = aws("ecs", "list-tasks", "--cluster", cluster, "--service-name", name,
                   "--desired-status", "RUNNING")["taskArns"]
        tasks = aws("ecs", "describe-tasks", "--cluster", cluster, "--tasks", *arns) if arns else {}
        live = tasks.get("tasks", [])
        stable = (not tasks.get("failures") and svc["status"] == "ACTIVE"
                  and svc["desiredCount"] == svc["runningCount"] == len(arns) == len(live) == 1
                  and svc["pendingCount"] == 0 and len(svc["deployments"]) == 1
                  and all(t["lastStatus"] == "RUNNING" and t.get("healthStatus") != "UNHEALTHY"
                          and t["taskDefinitionArn"] == svc["taskDefinition"] for t in live))
        role = ("signer-" + str(signers.index(name) + 1) if name in signers
                else "rpc-" + str(rpc.index(name) + 1))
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
    args = parser.parse_args()
    if args.plan_subnets:
        with open(args.plan_subnets) as f:
            print(json.dumps(plan(args.signers + args.rpc, json.load(f)["Subnets"]), indent=2))
    else:
        roles = observe(args.region, args.cluster, args.signers, args.rpc)
        errors = check(roles)
        print(json.dumps(dict(roles=roles, issues=errors, failover_verified=False), indent=2))
        sys.exit(1 if errors else 0)
