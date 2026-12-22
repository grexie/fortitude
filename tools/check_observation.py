"""Local transport check. Launch three independent disposable Chain 4099 nodes.

Usage: python3 tools/check_observation.py target/release/fort
This measures checkpoint reads on one host. No WAN or finality claim.
"""
import contextlib
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request


def stats(url):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(url + "/sync/post-observe/stats", timeout=2) as response:
        return json.load(response)


@contextlib.contextmanager
def root(binary, work, number, env):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        addr = "127.0.0.1:" + str(sock.getsockname()[1])
    url = "http://" + addr
    command = [binary, "node", "--role", "validator", "--chain-id", "4099",
               "--sync-bind", addr, "--db", str(work / f"root{number}.db")]
    with (work / f"node{number}.log").open("w") as output:
        proc = subprocess.Popen(command, env={**env, "FORT_ENABLE_POST_OBSERVATION": "1"},
                                cwd=work, stdout=output, stderr=subprocess.STDOUT)
        try:
            for _ in range(200):
                if proc.poll() is not None:
                    raise RuntimeError((work / f"node{number}.log").read_text()[-800:])
                try:
                    if stats(url)["enqueued"] == 0:
                        break
                except OSError:
                    pass
                time.sleep(.05)
            else:
                raise RuntimeError("isolated node startup timed out")
            yield url
        finally:
            if proc.poll() is None:
                proc.send_signal(signal.SIGINT)
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()


def run(binary):
    env = {k: os.environ[k] for k in ("PATH", "DYLD_FALLBACK_LIBRARY_PATH", "LD_LIBRARY_PATH")
           if k in os.environ}
    env["RUST_LOG"] = "info"
    with tempfile.TemporaryDirectory(prefix="fort-observe-") as d, contextlib.ExitStack() as stack:
        urls = [stack.enter_context(root(binary, Path(d), i, env)) for i in range(3)]
        subprocess.run([binary, "bench-a10-remote", "--observe-peers", ",".join(urls),
                        "--pairs", "4", "--responses", "24"],
                       env=env, cwd=d, timeout=270, check=True)
        for url in urls:
            result = stats(url)
            if (result["enqueued"] != 32 or result["accepted"] != 32 or
                    result["verification_samples"] != 32 or any(result[k] for k in (
                        "cache_hits", "late_rejected", "invalid", "dropped_full",
                        "unassessed", "in_flight_items", "in_flight_bytes"))):
                raise RuntimeError("unexpected local observation counts")
        print("3/3 loopback nodes each completed 32 fresh observations, queues empty")


if __name__ == "__main__":
    run(Path(sys.argv[1]).resolve(strict=True))
