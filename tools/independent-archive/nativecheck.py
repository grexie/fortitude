"""Verify a nativebench archive after transfer in a separate environment.

Provide the fully qualified executable, an FTNAT001 archive and nativebench
stdout. The log supplies the genesis pin and desired height for this synthetic
experiment. No log entry or prior state is read by the reader itself.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import time


def require(ok, why):
    if not ok:
        raise ValueError(why)


def main():
    exe, src, log = [Path(s).resolve(strict=True) for s in sys.argv[1:]]
    raw = src.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    results = [json.loads(s) for s in log.read_text().splitlines() if s.startswith("{")]
    match, = [row for row in results if row.get("archive_sha256") == digest]
    require(match["same_state"] and match["total_bytes"] == len(raw)+2512, "source")
    pin, height, n = match["pin"], str(match["height"]), match["n"]
    env = dict(os.environ, RAYON_NUM_THREADS="4")
    with tempfile.TemporaryDirectory() as tmp:
        cold = Path(tmp)
        path = cold / "archive"

        def read(data, reject=False, expected=0):
            path.write_bytes(data)
            require(list(cold.iterdir()) == [path], "unexpected side files")
            start = time.perf_counter()
            p = subprocess.run([exe, "replay", pin, height, path], cwd=cold, env=env,
                               text=True, capture_output=True, timeout=180)
            wall = time.perf_counter() - start
            if reject:
                require(p.returncode == 1 and not p.stdout and "panicked" not in p.stderr,
                        "did not reject cleanly")
                return
            require(p.returncode == 0 and p.stdout.strip() == match["state"], "replay")
            require(f"cold n={n} bytes={expected} " in p.stderr, "charges")
            timings = {k: int(v) for k, v in re.findall(r"(\w+_us)=(\d+)", p.stderr)}
            print(json.dumps(dict(n=n, mode=data[:8].decode(), total_bytes=expected,
                                  wall_seconds=wall, same_state=True,
                                  bytes_per_payment=expected/n, **timings)), flush=True)

        read(raw, expected=len(raw)+2512)
        path.unlink()
        subprocess.run([exe, "pack-fast", pin, height, src, path], cwd=cold, env=env,
                       check=True, timeout=180)
        fast = path.read_bytes()
        size = struct.unpack_from("<I", fast, 8)[0]
        require(fast[:8] == b"FTNAT002" and fast[12+size:] == raw and 0 < size <= 4096,
                "envelope")
        read(fast, expected=len(fast)+2512+32)
        for pos in (0, 8, 12, 11+size, 12+size+12+16,
                    12+size+12+struct.unpack_from("<I", raw, 8)[0]-40, -71, -1):
            bad = bytearray(fast)
            bad[pos] ^= 1
            read(bad, reject=True)
        read(fast[:-1], reject=True)
        read(fast+b"\x00", reject=True)
        print("accepted=2 rejected=10")


if __name__ == "__main__":
    main()
