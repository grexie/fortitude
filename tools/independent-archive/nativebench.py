"""One bounded, low-priority run. Only synthetic notes, ephemeral lab keys
and newly created files. Cold replay receives only genesis pin, height and
the complete archive. Total bytes include the reader arguments and index.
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


def require(test, why):
    if not test:
        raise RuntimeError(why)


def run(exe, cwd, deadline, *args, reject=False):
    peak = 0
    start = time.monotonic()
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        with subprocess.Popen([exe, *args], cwd=cwd, stdout=out, stderr=err,
                              env=dict(os.environ, RAYON_NUM_THREADS="4")) as p:
            try:
                while p.poll() is None:
                    rss = subprocess.run(["ps", "-p", str(p.pid), "-o", "rss="],
                                         text=True, capture_output=True, timeout=3)
                    if rss.returncode == 0 and rss.stdout.strip():
                        peak = max(peak, int(rss.stdout.strip()))
                    elif p.poll() is None:
                        raise RuntimeError("RSS monitor unavailable")
                    require(peak < 4800*1024, "RSS limit")
                    require(time.monotonic() < deadline, "deadline")
                    time.sleep(.15)
            finally:
                if p.poll() is None:
                    p.kill()
                    p.wait()
        elapsed = time.monotonic() - start
        out.seek(0)
        err.seek(0)
        data, diag = out.read().decode(), err.read().decode()
    if reject:
        require(p.returncode == 1 and not data and "panicked" not in diag, "failed rejection")
    else:
        print(diag.strip(), flush=True)
        require(p.returncode == 0, "child failed")
    return data.strip().split(), diag, peak, elapsed


def main():
    exe = Path(sys.argv[1]).resolve(strict=True)
    cases = [int(n) for n in sys.argv[2:]]
    require(cases and all(0 < n <= 1024 and n & (n-1) == 0 for n in cases), "shapes")
    start = time.monotonic()
    deadline = start + 1570
    root = Path("result").resolve()
    root.mkdir(mode=0o700)
    for n in cases:
        print("start", n, "elapsed", round(time.monotonic()-start, 2), flush=True)
        cold = root / str(n)
        cold.mkdir(mode=0o700)
        archive = cold / "archive"
        values, diag, peak, wall = run(exe, root, deadline, "produce", str(n), archive)
        pin, h, state = values
        require(len(pin) == len(state) == 64 and int(h) == (n+127)//128, "pin or height")
        raw = archive.read_bytes()
        require(raw[:8] == b"FTNAT001" and raw[12:20] == b"FORTIG01", "format")
        history = struct.unpack_from("<I", raw, 8)[0]
        seal = struct.unpack_from("<I", raw, 12+history)[0]
        require(0 < seal <= 524288 and len(raw) == history+16+seal, "byte charges")
        require(list(cold.iterdir()) == [archive], "cold directory")
        got, checks, rpeak, secs = run(exe, cold, deadline, "replay", pin, h, "archive")
        total = len(raw) + 2512
        require(got == [state] and f"cold n={n} bytes={total} " in checks, "state mismatch")
        if n == cases[0]:
            for blob in (raw[:-seal], raw+b"X", raw[:-1]+bytes([raw[-1]^1]),
                         raw[:12+history+4+200]+bytes([raw[12+history+4+200]^1])+raw[12+history+4+201:]):
                bad = root / "negative"
                bad.write_bytes(blob)
                run(exe, root, deadline, "replay", pin, h, bad, reject=True)
            run(exe, cold, deadline, "replay", "00"*32, h, archive, reject=True)
            run(exe, cold, deadline, "replay", pin, str(int(h)+1), archive, reject=True)
            print("rejected=missing,trailing,public-input,proof,genesis,height", flush=True)
        (root/"best.ftnat").write_bytes(raw)
        print(json.dumps(dict(n=n, height=int(h), same_state=True, state=state, pin=pin,
                              archive_sha256=hashlib.sha256(raw).hexdigest(),
                              history_and_pins=history+2512, seal=seal, frame=16, total_bytes=total,
                              bytes_per_payment=total/n, under_budget=total<5000*n,
                              produce_wall=wall, cold_wall=secs, producer_pps=n/wall,
                              peak_producer_kib=peak, peak_reader_kib=rpeak,
                              wallet_total_us=int(re.search(r"wallet n=.* total_us=(\d+)",diag)[1]),
                              sustained_tps_established=False), sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
