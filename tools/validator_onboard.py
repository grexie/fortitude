#!/usr/bin/env python3
"""Fortitude v0.6.0 External Validator Onboarding & Roster Manifest Tool.

Helps coordinators and external operators expand a BFT committee (e.g. 4 -> 7
or 10+ validators) safely without ever transmitting private validator seeds:

1. `seed-hex`   — Locally converts a `validator.key.json` (`fort keygen`) seed
                  array to 64 lowercase hex chars for `FORT_VALIDATOR_SEED_HEX`.
2. `render`     — Validates a roster JSON file of operators (`name`, `address`,
                  `p2p`), computes `strict_bft_quorum = floor(2N/3) + 1` and
                  fault tolerance `f = floor((N-1)/3)`, and generates per-node
                  `validator.env` templates + `rpc.env` with zero duplicate keys
                  or endpoints.
3. `preflight`  — Checks a local `validator.env` / `rpc.env` file for `0600`
                  permissions, placeholder secrets, valid `fort1...` roster
                  addresses, and live TCP reachability of configured P2P peers.

Zero external dependencies (Python 3.9+ stdlib only).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import socket
import stat
import sys
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
FORT_ADDR_RE = re.compile(rf"^fort1[{BECH32_CHARSET}]{{50,80}}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def strict_bft_quorum(n: int) -> int:
    if n <= 0:
        raise ValueError("validator count must be >= 1")
    return (2 * n) // 3 + 1


def max_faults(n: int) -> int:
    if n <= 0:
        raise ValueError("validator count must be >= 1")
    return (n - 1) // 3


def validate_fort_address(addr: str) -> bool:
    return bool(FORT_ADDR_RE.match(addr.strip()))


def validate_host_port(hp: str) -> Tuple[str, int]:
    s = hp.strip()
    if ":" not in s:
        raise ValueError(f"invalid host:port '{hp}'")
    host, port_s = s.rsplit(":", 1)
    host = host.strip("[]")
    if not host:
        raise ValueError(f"empty host in '{hp}'")
    port = int(port_s)
    if not (1 <= port <= 65535):
        raise ValueError(f"port out of range in '{hp}'")
    return host, port


def extract_seed_hex(key_json: Dict[str, object]) -> str:
    seed = key_json.get("seed")
    if isinstance(seed, list) and len(seed) == 32 and all(isinstance(x, int) and 0 <= x <= 255 for x in seed):
        return bytes(seed).hex()
    if isinstance(seed, str) and HEX64_RE.match(seed.lower()):
        return seed.lower()
    raise ValueError("validator key JSON missing 32-byte 'seed' array or 64-hex string")


def validate_roster(manifest: Dict[str, object]) -> Tuple[int, int, List[Dict[str, str]]]:
    chain_id = int(manifest.get("chain_id", 4314))
    validators = manifest.get("validators")
    if not isinstance(validators, list) or len(validators) == 0:
        raise ValueError("manifest.validators must be a non-empty list")

    seen_names = set()
    seen_addrs = set()
    seen_p2p = set()
    cleaned: List[Dict[str, str]] = []

    for idx, entry in enumerate(validators):
        if not isinstance(entry, dict):
            raise ValueError(f"validators[{idx}] must be an object")
        name = str(entry.get("name", "")).strip()
        addr = str(entry.get("address", "")).strip()
        p2p = str(entry.get("p2p", "")).strip()
        if not name or not re.match(r"^[a-zA-Z0-9._-]+$", name):
            raise ValueError(f"validators[{idx}] invalid name '{name}'")
        if not validate_fort_address(addr):
            raise ValueError(f"validators[{idx}] invalid fort1 Bech32m address '{addr}'")
        validate_host_port(p2p)
        if name in seen_names:
            raise ValueError(f"duplicate validator name '{name}'")
        if addr in seen_addrs:
            raise ValueError(f"duplicate validator address '{addr}'")
        if p2p in seen_p2p:
            raise ValueError(f"duplicate validator P2P endpoint '{p2p}'")
        seen_names.add(name)
        seen_addrs.add(addr)
        seen_p2p.add(p2p)
        cleaned.append({"name": name, "address": addr, "p2p": p2p})

    quorum = strict_bft_quorum(len(cleaned))
    return chain_id, quorum, cleaned


def render_env_bundle(manifest: Dict[str, object], out_dir: Path) -> Dict[str, object]:
    chain_id, quorum, vals = validate_roster(manifest)
    treasury = str(manifest.get("genesis_treasury_address", "") or "").strip()
    dns_seeds = manifest.get("dns_seeds", []) or []
    roster_csv = ",".join(v["address"] for v in vals)
    all_p2p = [v["p2p"] for v in vals]

    out_dir.mkdir(parents=True, exist_ok=True)

    for v in vals:
        peers = [p for p in all_p2p if p != v["p2p"]]
        lines = [
            f"# Operator bundle for {v['name']} ({v['address']})",
            f"# chmod 0600 {v['name']}.validator.env",
            f"FORT_CHAIN_ID={chain_id}",
            "FORT_CONSENSUS=bft",
            "# Populate locally with `python3 tools/validator_onboard.py seed-hex /etc/fortitude/validator.key.json`",
            "FORT_VALIDATOR_SEED_HEX=replace_with_64_hex_chars",
            f"FORT_TRUSTED_VALIDATORS={roster_csv}",
            f"FORT_P2P_ADVERTISE={v['p2p']}",
            f"FORT_P2P_PEERS={','.join(peers)}",
        ]
        if treasury:
            lines.append(f"FORT_GENESIS_TREASURY_ADDRESS={treasury}")
        if dns_seeds:
            lines.append(f"FORT_P2P_SEEDS={','.join(dns_seeds)}")
        (out_dir / f"{v['name']}.validator.env").write_text("\n".join(lines) + "\n", encoding="utf-8")

    rpc_lines = [
        f"# RPC / Full-node bundle for Chain {chain_id} (N={len(vals)}, quorum={quorum}, f={max_faults(len(vals))})",
        f"FORT_CHAIN_ID={chain_id}",
        "FORT_CONSENSUS=bft",
        f"FORT_TRUSTED_VALIDATORS={roster_csv}",
        f"FORT_MIN_QUORUM={quorum}",
        "FORT_REQUIRE_QUORUM_READINESS=true",
        f"FORT_P2P_PEERS={','.join(all_p2p)}",
    ]
    if dns_seeds:
        rpc_lines.append(f"FORT_P2P_SEEDS={','.join(dns_seeds)}")
    (out_dir / "rpc.env").write_text("\n".join(rpc_lines) + "\n", encoding="utf-8")

    return {
        "chain_id": chain_id,
        "validators": len(vals),
        "strict_bft_quorum": quorum,
        "faults_tolerated": max_faults(len(vals)),
        "out_dir": str(out_dir),
    }


def parse_env_file(path: Path) -> Dict[str, str]:
    env: Dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        env[k.strip()] = v.strip().strip('"').strip("'")
    return env


def run_preflight(env_path: Path, check_tcp: bool, timeout: float) -> Tuple[List[str], List[str]]:
    errors: List[str] = []
    warnings: List[str] = []

    if not env_path.exists():
        return [f"env file not found: {env_path}"], warnings

    mode = stat.S_IMODE(os.stat(env_path).st_mode)
    if mode & 0o077:
        warnings.append(f"{env_path} mode is {oct(mode)}; recommend chmod 0600")

    env = parse_env_file(env_path)
    roster = [x.strip() for x in env.get("FORT_TRUSTED_VALIDATORS", "").split(",") if x.strip()]
    if not roster:
        errors.append("FORT_TRUSTED_VALIDATORS is empty")
    else:
        for addr in roster:
            if not validate_fort_address(addr):
                errors.append(f"invalid validator address in FORT_TRUSTED_VALIDATORS: {addr}")
        if len(set(roster)) != len(roster):
            errors.append("duplicate addresses in FORT_TRUSTED_VALIDATORS")

    seed = env.get("FORT_VALIDATOR_SEED_HEX")
    if seed is not None:
        if "replace_with" in seed or not HEX64_RE.match(seed.lower()):
            errors.append("FORT_VALIDATOR_SEED_HEX must be 64 lowercase hex characters")

    if "FORT_FAUCET_SEED_HEX" in env:
        errors.append("FORT_FAUCET_SEED_HEX must NEVER be placed on validator hosts")

    peers = [x.strip() for x in env.get("FORT_P2P_PEERS", "").split(",") if x.strip()]
    if not peers and not env.get("FORT_P2P_SEEDS"):
        warnings.append("neither FORT_P2P_PEERS nor FORT_P2P_SEEDS is set")

    for p in peers:
        try:
            host, port = validate_host_port(p)
        except ValueError as exc:
            errors.append(str(exc))
            continue
        if check_tcp:
            try:
                with socket.create_connection((host, port), timeout=timeout):
                    pass
            except OSError as exc:
                errors.append(f"TCP reachability check failed for {p}: {exc}")

    return errors, warnings


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Fortitude v0.6.0 external validator onboarding helper")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_seed = sub.add_parser("seed-hex", help="Convert validator.key.json seed array to 64-char hex locally")
    p_seed.add_argument("key_json", type=Path)

    p_render = sub.add_parser("render", help="Validate a multi-operator roster JSON and render env bundles")
    p_render.add_argument("manifest", type=Path)
    p_render.add_argument("--out-dir", type=Path, required=True)

    p_pre = sub.add_parser("preflight", help="Validate a validator.env or rpc.env before starting fort")
    p_pre.add_argument("env_file", type=Path)
    p_pre.add_argument("--check-tcp", action="store_true", help="Verify TCP connectivity to all FORT_P2P_PEERS")
    p_pre.add_argument("--timeout", type=float, default=3.0)

    args = parser.parse_args(argv)
    if args.cmd == "seed-hex":
        data = json.loads(args.key_json.read_text(encoding="utf-8"))
        print(extract_seed_hex(data))
        return 0
    if args.cmd == "render":
        manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
        summary = render_env_bundle(manifest, args.out_dir)
        print(json.dumps(summary, indent=2))
        return 0
    if args.cmd == "preflight":
        errors, warnings = run_preflight(args.env_file, args.check_tcp, args.timeout)
        for w in warnings:
            print(f"WARN: {w}", file=sys.stderr)
        for e in errors:
            print(f"ERROR: {e}", file=sys.stderr)
        if not errors:
            print(f"PREFLIGHT PASS ({args.env_file})")
            return 0
        return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
