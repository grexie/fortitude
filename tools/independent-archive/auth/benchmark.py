"""Two independent, pre-proved payments on chain 4099. Run in a new directory.

Usage: python3 benchmark.py FORT_DIRECT SOURCE PIN HEIGHT
The cold reader gets only the new archive, pin and height. No load-test pass
can be issued by a microbenchmark. RSS watchdog uses macOS/Linux ps.
"""
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import time


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def emit(**kw):
    print(json.dumps(kw, sort_keys=True), flush=True)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    exe, src = (Path(x).resolve() for x in sys.argv[1:3])
    pin, height = sys.argv[3:]
    cold = Path("scratch").resolve()
    cold.mkdir(mode=0o700)
    bundle = cold / "archive"
    ref = Path("control").resolve()
    start = time.monotonic()
    emit(binary=sha(exe), source=sha(src), host=os.uname().machine)
    peak = 0

    def call(mode, path, *extras, fail=False, root=None, digest=pin, end=height):
        nonlocal peak
        t = time.monotonic()
        cmd = [exe, mode, path, digest, end, *extras]
        with subprocess.Popen(cmd, cwd=root, env=dict(os.environ, RAYON_NUM_THREADS="4"),
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as p:
            try:
                while p.poll() is None:
                    rss = subprocess.run(["ps", "-p", str(p.pid), "-o", "rss="],
                                         capture_output=True, text=True, timeout=3)
                    if rss.returncode == 0 and rss.stdout.strip():
                        peak = max(peak, int(rss.stdout.strip()))
                    require(peak < 6*1024*1024, "RSS watchdog")
                    require(time.monotonic()-start < 330 and time.monotonic()-t < 150, "timeout")
                    time.sleep(.15)
                out, err = p.communicate(timeout=2)
            finally:
                if p.poll() is None:
                    p.kill()
                    p.wait()
        if fail:
            require(p.returncode == 1 and not out and "panicked" not in err, "unexpected rejection result")
            return
        require(p.returncode == 0, err[-500:])
        if err:
            print(err.strip(), flush=True)
        return json.loads(out)

    call("build", src, ref)
    old = call("replay", ref)["measurement"]
    require(old["requires_originals"] and old["payments"] == 2, "reference")
    built = call("auth-build", src, bundle)
    require(list(cold.iterdir()) == [bundle], "unexpected inputs")
    replay = call("auth-replay", bundle.name, root=cold)
    m = replay["measurement"]
    n = m["payments"]
    require(n == 2 and m["state_commitment"] == old["state_commitment"], "reference mismatch")
    require(not m["requires_originals"] and m["pins_frontier_index"] == 2512, "accounting")
    require(m["total_bytes"] == built["control_bytes"] + 2512 == bundle.stat().st_size + 2512
            == sum(m[k] for k in ("receipt_bytes","history_bytes","pins_frontier_index","framing")),
            "size mismatch")
    require(m["budget_met"] == (m["total_bytes"] < n*5000), "wrong cutoff")
    emit(**m, reference_bytes=old["total_bytes"], same_state=True, bundle_sha256=sha(bundle),
         build_us=built["total_us"], replay_us=replay["total_us"], sustained_tps=None,
         preflight_passed=False)
    data = bundle.read_bytes()
    pos = 16 + m["history_bytes"]
    require(data.startswith(b"FTAUTH01") and pos + m["receipt_bytes"] == len(data), "bad frame")
    source = src.read_bytes()
    off = 12 + m["history_bytes"]
    for _ in range(n):
        size, = struct.unpack_from("<I", source, off)
        off += 4
        require(size > 0 and source[off:off+size] not in data, "original retained")
        off += size
    require(off == len(source), "trailing bytes")
    call("auth-replay", bundle, digest="00"*32, fail=True)
    call("auth-replay", bundle, end=str(int(height)+1), fail=True)
    call("auth-replay", src, fail=True)
    call("replay", bundle, fail=True)
    bad = cold/"altered"

    def flip(i):
        return data[:i] + bytes([data[i] ^ 1]) + data[i+1:]

    changes = {
        "truncated": data[:-1], "trailing": data+b"X", "no_seal": data[:pos+472],
        "header_order": data[:pos]+data[pos+236:pos+472]+data[pos:pos+236]+data[pos+472:],
        "history": flip(60), "length": flip(pos), "nonce": flip(pos+4), "trace": flip(pos+12),
        "quotient": flip(pos+44), "fri": flip(pos+76), "ood": flip(pos+204),
        "second_wallet": flip(pos+236+12), "proof": flip(pos+472), "last_byte": flip(len(data)-1),
        "seal_suffix": data[:pos-4]+struct.pack("<I",m["receipt_bytes"]+1)+data[pos:]+b"X",
    }
    for label, changed in changes.items():
        bad.write_bytes(changed)
        try:
            call("auth-replay", bad.name, root=cold, fail=True)
        except Exception as exc:
            raise RuntimeError(label) from exc
    emit(rejections=len(changes)+4, peak_sampled_rss_kib=peak,
         elapsed_s=round(time.monotonic()-start,3), finished=True)


if __name__ == "__main__":
    main()
