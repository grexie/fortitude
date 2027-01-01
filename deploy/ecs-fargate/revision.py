"""Prepare an ECS revision from describe-task-definition JSON via stdin.
Never registers tasks, fetches credentials or edits the input.
"""
import argparse
import copy
import ipaddress
import json
import re
import sys


def revision(task, image, proxies=(), new_reader=None, reader_role=None):
    if not re.fullmatch(r"[^\s@]+@sha256:[a-f0-9]{64}", image):
        raise ValueError("use an immutable ECR image reference")
    # The caller must send any result containing secret references straight
    # to a protected file. Never emit the definition to a deployment log.
    out = {k: v for k, v in task.items() if k not in {
        "revision", "taskDefinitionArn", "status", "requiresAttributes", "compatibilities",
        "registeredAt", "registeredBy", "deregisteredAt"}}
    c, = out["containerDefinitions"]
    c = dict(c)
    out["containerDefinitions"] = [c]
    cmd = list(c["command"])
    if cmd[:1] != ["node"] or "--role" not in cmd:
        raise ValueError("expected one Fortitude node")
    env = {x["name"]: x["value"] for x in c.get("environment", [])}
    rpc = cmd[cmd.index("--role")+1] == "rpc"
    if new_reader:
        if not rpc or not reader_role or reader_role in (task.get("taskRoleArn"),task.get("executionRoleArn")) or not re.fullmatch(r"[\w-]{1,255}", new_reader):
            raise ValueError("expected RPC source, new family and distinct reader role (or none for ephemeral readers)")
        # Build the new container from a whitelist. No faucet, writer volume,
        # credentials, env files, overrides or archive uploader are inherited.
        def value(flag, name):
            return cmd[cmd.index(flag)+1] if flag in cmd else env[name]
        peers = value("--bootstrap-peers", "FORT_BOOTSTRAP_PEERS")
        roster = value("--trusted-validators", "FORT_TRUSTED_VALIDATORS")
        if any(len(v.split(",")) < 3 or len(set(v.split(","))) != len(v.split(",")) or
               any(not item.strip() for item in v.split(",")) for v in (peers, roster)):
            raise ValueError("expected at least three distinct peers and pinned identities")
        env = {k: v for k, v in env.items() if k in {
            "AWS_REGION", "FORT_ARCHIVE_S3_BUCKET", "FORT_ARCHIVE_S3_PREFIX", "RUST_LOG",
            "FORT_GENESIS_FILE",
            "FORT_RPC_API_KEY_HASHES", "FORT_RPC_API_KEY_RPS",
            "FORT_RPC_API_KEY_MAX_INFLIGHT", "FORT_RPC_API_KEY_MAX_WS"}}
        # AWS-004: Carry forward only non-signer sync-auth Secrets Manager refs (never faucet/validator seeds!).
        reader_secrets = [
            copy.deepcopy(s)
            for s in c.get("secrets", [])
            if s.get("name") == "FORT_SYNC_AUTH_TOKEN"
        ]
        env.update(FORT_TRUSTED_VALIDATORS=roster, FORT_BOOTSTRAP_PEERS=peers)
        env.setdefault("FORT_GENESIS_FILE", "/etc/fortitude/genesis/maranaia-v0.8.10.json")
        out = {k: out[k] for k in ("networkMode", "requiresCompatibilities", "cpu", "memory",
                                    "runtimePlatform", "executionRoleArn")}
        c = {k: copy.deepcopy(c[k]) for k in ("name", "healthCheck", "logConfiguration")}
        if reader_secrets:
            c["secrets"] = reader_secrets
        c["healthCheck"]["startPeriod"] = 300
        log = c["logConfiguration"]
        if log.get("logDriver") == "awslogs":
            log["options"]["awslogs-stream-prefix"] = new_reader
        chain_id = cmd[cmd.index("--chain-id")+1] if "--chain-id" in cmd else env.get("FORT_CHAIN_ID", "4314")
        # Ephemeral readers have no EFS volume and write to image /tmp (mode 1777); Fargate empty
        # bind volumes mount root:root 0755 (unwritable by uid 65532), so keep readonlyRootFilesystem=False
        # while enforcing non-root user 65532:65532 and dropping ALL Linux capabilities (`[RA-06]`).
        c.update(essential=True, user="65532:65532",
                 readonlyRootFilesystem=False,
                 linuxParameters={"capabilities": {"drop": ["ALL"]}},
                 portMappings=[{"containerPort":8545,"protocol":"tcp"}])
        out.update(family=new_reader, containerDefinitions=[c])
        if reader_role == "none":
            # No task credentials for an ephemeral peer-only replica. The
            # execution role is used solely by the ECS agent. Revisit S3 read
            # access before the roots roll past their retained block horizon.
            for key in ("FORT_ARCHIVE_S3_BUCKET","FORT_ARCHIVE_S3_PREFIX"):
                env.pop(key, None)
        else:
            out["taskRoleArn"] = reader_role
        cmd = ["node", "--role", "rpc", "--consensus", "bft",
               "--genesis-file", "/etc/fortitude/genesis/maranaia-v0.8.10.json",
               "--db", "/tmp/reader.sqlite", "--chain-id", chain_id,
               "--min-quorum", "3", "--max-inflight", "128", "--max-per-client", "8",
               "--bind", "0.0.0.0:8545"]
        if chain_id == "4080":
            cmd.extend(["--import-certificates", "/etc/fortitude/historical-certs"])
    if rpc:
        networks = [ipaddress.ip_network(p) for p in proxies]
        if not networks or any(not p.prefixlen for p in networks):
            raise ValueError("name only trusted proxy addresses")
        env["FORT_TRUSTED_PROXY_CIDRS"] = ",".join(map(str, networks))
        if "--require-quorum-readiness" not in cmd:
            cmd.append("--require-quorum-readiness")
        if any(x.startswith("--rpc-requests-per-second=") for x in cmd):
            raise ValueError("normalize the budget flag first")
        if "--rpc-requests-per-second" in cmd:
            cmd[cmd.index("--rpc-requests-per-second")+1] = "40"
        else:
            cmd.extend(["--rpc-requests-per-second", "40"])
    # Never propagate plaintext RPC API keys or sync auth tokens in ECS task definitions (`[DEPLOY-01]`, `AWS-004`).
    env.pop("FORT_RPC_API_KEYS", None)
    env.pop("FORT_SYNC_AUTH_TOKEN", None)
    env["FORT_IMAGE_DIGEST"] = image.split("@")[1]
    c.update(command=cmd, image=image, environment=[dict(name=k, value=v) for k,v in env.items()])
    return out


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--image", required=True)
    p.add_argument("--proxy", action="append", default=[])
    p.add_argument("--new-reader")
    p.add_argument("--reader-role")
    args = p.parse_args()
    task = json.load(sys.stdin)
    json.dump(revision(task.get("taskDefinition", task), args.image, args.proxy,
                       args.new_reader, args.reader_role), sys.stdout, indent=2)
