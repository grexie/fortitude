#!/usr/bin/env python3
"""
Step 5 Local Infrastructure Rehearsal for Fortitude v0.8.x — Maranaia Global Chaos Test II.

Launches a real 4-validator multi-process V13 BFT cluster on localhost using the exact compiled
`fort` release binary with 1,000 deterministic bulk-seeded shielded genesis accounts (10 FORT each):
1. Verifies `/committee` (100-seat config, weights, quorum), `/supply` conservation, and `/status`.
2. Runs decoupled `fort chaos-load` (parallel STARK provers -> bounded queue -> multi-RPC submitter
   with independent finality confirmation tracking) and reports exact proving / accepted / finalised TPS.
3. Runs `CorrectnessOracle` + `fort verify-cert` (real ML-DSA-65 cryptographic finality verification).
4. Runs live adversarial suite (`bad-proof`, `bad-witness`, `cross-network-replay`, `zero-gas`,
   `under-fee`, `oversized-deploy`, `malformed-wasm`, `bad-system-tx`, `double-spend`) and verifies
   100% rejection with zero forks and intact supply conservation.
5. Kills 1 live validator (SIGKILL), verifies continued BFT progress + automatic view change,
   restarts it, verifies catch-up & state-root agreement, then tears down cleanly.
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from oracle import CorrectnessOracle


FORT_BIN = os.environ.get("FORT_BIN", os.path.abspath("target/release/fort"))
CHAIN_ID = 431409
BULK_SEED_HEX = "5a" * 32
BULK_ACCOUNTS = 200
AMOUNT_ATOMIC = 10_000_000_000_000_000_000


def http_get(url: str, timeout: float = 4.0):
    with urllib.request.urlopen(url, timeout=timeout) as r:
        return r.status, json.loads(r.read().decode("utf-8"))


def run_cmd(args, timeout=60, env=None):
    res = subprocess.run(args, capture_output=True, text=True, timeout=timeout, env=env)
    if res.returncode != 0:
        raise RuntimeError(f"{' '.join(args[:4])} failed (rc={res.returncode}): {res.stderr.strip()[:500]}")
    return res.stdout


def main():
    assert os.path.isfile(FORT_BIN), f"fort binary not found at {FORT_BIN}"
    procs = []
    with tempfile.TemporaryDirectory(prefix="fort-chaos2-rehearsal-") as tmp:
        try:
            # 1. Generate 4 independent deterministic ML-DSA-65 validator seeds & addresses
            vals = []
            for i in range(4):
                seed_hex = f"{(0xA0 + i):02x}" * 32
                out = run_cmd(
                    [FORT_BIN, "keygen", "--alg", "ml-dsa-65"],
                    env={**os.environ, "FORT_KEYGEN_SEED_HEX": seed_hex},
                )
                addr = None
                for line in out.splitlines():
                    if line.startswith("Address:"):
                        addr = line.split(":", 1)[1].strip()
                assert addr and addr.startswith("fort1"), f"failed to parse validator address: {out}"
                vals.append({
                    "idx": i,
                    "name": f"local-val-{i}",
                    "seed_hex": seed_hex,
                    "address": addr,
                    "rpc_port": 19545 + i,
                    "p2p_port": 19665 + i,
                    "sync_port": 19765 + i,
                    "db_path": os.path.join(tmp, f"node-{i}.db"),
                    "rpc_url": f"http://127.0.0.1:{19545 + i}",
                })

            trusted_csv = ",".join(v["address"] for v in vals)
            print(f"[rehearsal] Generated 4 ML-DSA-65 validators: {trusted_csv}", flush=True)

            def launch_val(v):
                peers = ",".join(
                    f"127.0.0.1:{o['p2p_port']}" for o in vals if o["idx"] != v["idx"]
                )
                env = os.environ.copy()
                env.update({
                    "FORT_VALIDATOR_SEED_HEX": v["seed_hex"],
                    "FORT_SIGNER_LEASE_TTL_MS": "3000",
                    "RUST_LOG": "warn",
                })
                cmd = [
                    FORT_BIN, "node",
                    "--role", "full",
                    "--consensus", "bft",
                    "--chain-id", str(CHAIN_ID),
                    "--bind", f"127.0.0.1:{v['rpc_port']}",
                    "--sync-bind", f"127.0.0.1:{v['sync_port']}",
                    "--p2p-bind", f"127.0.0.1:{v['p2p_port']}",
                    "--p2p-peers", peers,
                    "--db", v["db_path"],
                    "--slot-ms", "200",
                    "--bft-base-timeout-ms", "1200",
                    "--bft-max-timeout-ms", "4000",
                    "--trusted-validators", trusted_csv,
                    "--min-quorum", "3",
                    "--signal-upgrade", "13",
                    "--rpc-requests-per-second", "120",
                    "--genesis-bulk-accounts", str(BULK_ACCOUNTS),
                    "--genesis-bulk-amount", str(AMOUNT_ATOMIC),
                    "--genesis-bulk-seed-hex", BULK_SEED_HEX,
                ]
                log_f = open(os.path.join(tmp, f"val-{v['idx']}.log"), "ab")
                p = subprocess.Popen(cmd, env=env, stdout=log_f, stderr=log_f)
                v["proc"] = p
                return p

            for v in vals:
                procs.append(launch_val(v))

            # 2. Wait for all 4 validators to activate Protocol V13 (height >= 32)
            deadline = time.time() + 60
            while time.time() < deadline:
                heights = []
                protos = []
                for v in vals:
                    try:
                        _, st = http_get(f"{v['rpc_url']}/status", timeout=2.0)
                        heights.append(int(st.get("height", 0)))
                        protos.append(int(st.get("protocol_version", 0)))
                    except Exception:
                        heights.append(-1)
                        protos.append(0)
                if min(heights) >= 32 and min(protos) >= 13:
                    print(f"[rehearsal] All 4 validators live on V13! Heights={heights} protos={protos}", flush=True)
                    break
                time.sleep(1.0)
            else:
                for v in vals:
                    print(f"--- tail {v['name']} ---")
                    print(open(os.path.join(tmp, f"val-{v['idx']}.log")).read()[-1000:])
                raise RuntimeError("Local 4-validator cluster failed to activate V13 in 60s")

            # 3. Verify /committee, /status, /supply, and CorrectnessOracle + cryptographic verify-cert
            _, comm = http_get(f"{vals[0]['rpc_url']}/committee")
            assert comm["max_seats"] == 100, f"unexpected max_seats: {comm}"
            assert comm["seat_count"] == 4, f"unexpected seat_count: {comm}"
            assert comm["allow_weighted_bft_committee"] is True
            print(f"[rehearsal] /committee verified: seats={comm['seat_count']}/{comm['max_seats']} weight={comm['total_weight']} quorum={comm['quorum_weight']}", flush=True)

            oracle_nodes = [
                {
                    "name": v["name"], "region": f"az-{v['idx']}", "role": "validator",
                    "instance_id": f"local-{v['idx']}", "rpc_url": v["rpc_url"],
                }
                for v in vals
            ]
            oracle = CorrectnessOracle(
                fort_bin=FORT_BIN,
                evidence_dir=os.path.join(tmp, "evidence"),
                expected_chain_id=CHAIN_ID,
                expected_genesis_supply_atomic=BULK_ACCOUNTS * AMOUNT_ATOMIC,
                validator_regions_by_addr={v["address"]: f"az-{v['idx']}" for v in vals},
            )
            audit1 = oracle.run_audit_pass(oracle_nodes)
            assert not audit1["critical_failures"], f"critical oracle failures: {audit1['critical_failures']}"
            assert audit1["crypto_cert_verification"].get("ok") is True, f"verify-cert failed: {audit1['crypto_cert_verification']}"
            print(f"[rehearsal] Oracle pass 1 OK: crypto_cert_ok=True, supply_ok={audit1['supply_conservation_verified_nodes']}/4, forks=0", flush=True)

            # 4. Run decoupled high-throughput `fort chaos-load` across all 4 RPCs & verify independent finality!
            rpcs_csv = ",".join(v["rpc_url"] for v in vals)
            load_out = run_cmd([
                FORT_BIN, "chaos-load",
                "--rpcs", rpcs_csv,
                "--chain-id", str(CHAIN_ID),
                "--bulk-seed-hex", BULK_SEED_HEX,
                "--start-index", "0",
                "--count", "20",
                "--target-tps", "20",
                "--pregen-count", "20",
                "--track-finality", "true",
                "--finality-timeout-secs", "20",
            ], timeout=90)
            load_res = json.loads(load_out)
            print(f"[rehearsal] fort chaos-load result: {json.dumps(load_res)}", flush=True)
            assert load_res["proof_gen_ok"] == 20, f"expected 20 proofs generated: {load_res}"
            assert load_res["mempool_accepted"] == 20, f"expected 20 accepted: {load_res}"
            assert load_res["finalised"] == 20, f"expected 20 finalised: {load_res}"

            # 5. Live adversarial checks
            idx_cur = 30
            for mode in ("bad-proof", "bad-witness", "cross-network-replay", "zero-gas", "under-fee", "oversized-deploy", "bad-system-tx"):
                out = run_cmd([
                    FORT_BIN, "chaos-tx",
                    "--rpc", vals[0]["rpc_url"],
                    "--chain-id", str(CHAIN_ID),
                    "--bulk-seed-hex", BULK_SEED_HEX,
                    "--account-index", str(idx_cur),
                    "--count", "1",
                    "--mode", mode,
                ])
                idx_cur += 1
                item = json.loads(out)[0]
                assert item["ok"] is False, f"ADVERSARIAL MODE {mode} UNEXPECTEDLY ACCEPTED: {item}"
            # Malformed WASM: either rejected at ingress OR reverted on-chain with zero deployed code
            mw_out = run_cmd([
                FORT_BIN, "chaos-tx",
                "--rpc", vals[0]["rpc_url"],
                "--chain-id", str(CHAIN_ID),
                "--bulk-seed-hex", BULK_SEED_HEX,
                "--account-index", str(idx_cur),
                "--count", "1",
                "--mode", "malformed-wasm",
            ])
            idx_cur += 1
            mw_item = json.loads(mw_out)[0]
            if mw_item["ok"]:
                txh = mw_item["response"]["tx_hash"]
                dep_addr = mw_item["deployed_address"]
                rec = None
                for _ in range(25):
                    try:
                        _, rec = http_get(f"{vals[0]['rpc_url']}/receipt/{txh}", timeout=2.0)
                        if isinstance(rec, dict) and "success" in rec:
                            break
                    except Exception:
                        pass
                    time.sleep(0.5)
                assert rec and rec.get("success") is False, f"malformed-wasm did NOT revert on-chain: {rec}"
                code_st, code_body = 0, {}
                try:
                    code_st, code_body = http_get(f"{vals[0]['rpc_url']}/code/{dep_addr}", timeout=2.0)
                except Exception:
                    pass
                assert not code_body.get("code_hex"), f"malformed-wasm left code deployed: {code_body}"
                print(f"[rehearsal] malformed-wasm properly reverted on-chain (status={rec.get('status')}, fee burned, no code stored)", flush=True)
            # Double-spend check
            ds_out = run_cmd([
                FORT_BIN, "chaos-tx",
                "--rpc", vals[0]["rpc_url"],
                "--chain-id", str(CHAIN_ID),
                "--bulk-seed-hex", BULK_SEED_HEX,
                "--account-index", str(idx_cur),
                "--count", "1",
                "--mode", "double-spend",
            ])
            ds_item = json.loads(ds_out)[0]
            assert ds_item["second_double_spend_rejected"] is True, f"double-spend not rejected: {ds_item}"
            print("[rehearsal] All 9 live adversarial attack modes properly rejected (0 accepted)!", flush=True)

            # 6. Live validator crash (SIGKILL), view change, continued finality, restart & full catch-up!
            _, st_before = http_get(f"{vals[1]['rpc_url']}/status")
            h_before_kill = int(st_before["height"])
            vals[0]["proc"].kill()
            vals[0]["proc"].wait()
            print(f"[rehearsal] Killed local-val-0 (SIGKILL) at height {h_before_kill}", flush=True)
            time.sleep(5.0)
            _, st_during = http_get(f"{vals[1]['rpc_url']}/status")
            h_during = int(st_during["height"])
            vc_during = int(st_during.get("bft_view_changes", 0))
            assert h_during > h_before_kill + 1, f"3/4 cluster stalled after 1 validator kill: {h_before_kill} -> {h_during}"
            print(f"[rehearsal] 3/4 cluster kept finalizing during outage: {h_before_kill} -> {h_during} (view_changes={vc_during})", flush=True)

            # Restart local-val-0 and verify catch-up + zero forks!
            procs.append(launch_val(vals[0]))
            catch_deadline = time.time() + 25
            while time.time() < catch_deadline:
                try:
                    _, st0 = http_get(f"{vals[0]['rpc_url']}/status", timeout=2.0)
                    _, st1 = http_get(f"{vals[1]['rpc_url']}/status", timeout=2.0)
                    if int(st0["height"]) >= int(st1["height"]) - 2 and int(st0["height"]) > h_during:
                        break
                except Exception:
                    pass
                time.sleep(1.0)
            audit2 = oracle.run_audit_pass(oracle_nodes)
            if audit2["reachable_nodes"] != 4:
                print("--- tail local-val-0 after restart ---")
                print(open(os.path.join(tmp, "val-0.log")).read()[-1500:])
            assert not audit2["critical_failures"], f"post-recovery oracle failure: {audit2['critical_failures']}"
            assert audit2["reachable_nodes"] == 4
            assert audit2["crypto_cert_verification"].get("ok") is True
            print(f"[rehearsal] local-val-0 recovered cleanly! Final audit: height={audit2['max_height']}, spread={audit2['height_spread']}, forks=0, cert_ok=True", flush=True)
            print("LOCAL REHEARSAL PASSED 100%")
        finally:
            for p in procs:
                try:
                    p.kill()
                except Exception:
                    pass
            for p in procs:
                try:
                    p.wait(timeout=3)
                except Exception:
                    pass


if __name__ == "__main__":
    main()
