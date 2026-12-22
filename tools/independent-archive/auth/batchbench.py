"""Bounded cold replay benchmark. Use fresh synthetic, finalized sources only.

Run in a new directory. Arguments are the executable, the manifest, then
one or more N/WIDTH pairs. Use N/shared for a single FTAUTH03 proof. The manifest maps decimal counts to [pin,height]
and lives alongside N.v6 sources. Repeated payments do not qualify for TPS.
"""
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def emit(**obj):
    print(json.dumps(obj, sort_keys=True), flush=True)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def u32(data, offset):
    return struct.unpack_from("<I", data, offset)[0]


def inspect(source, bundle, n, width, m):
    s, a = source.read_bytes(), bundle.read_bytes()
    shared = width == "shared"
    require(a[:8] == (b"FTAUTH03" if shared else b"FTAUTH02") and s[:8] == b"FTDCTRL1", "magic")
    size = u32(s, 8)
    offset = 12 if shared else 16
    require(shared or u32(a, 8) == width, "width")
    require(u32(a, offset-4) == size == m["history_bytes"], "layout")
    require(a[offset:offset+size] == s[12:12+size], "history mismatch")
    pos = 12 + size
    for _ in range(n):
        length = u32(s, pos)
        pos += 4
        require(0 < length <= 98304 and s[pos:pos+length] not in a, "retained or invalid original")
        pos += length
    require(pos == len(s), "source trailing bytes")
    pos = offset + size
    frames = []
    for _ in range(0, n, n if shared else width):
        end = pos + 4 + u32(a, pos)
        require(end <= len(a), "truncated group")
        frames.append(a[pos:end])
        pos = end
    require(pos == len(a) and len(frames) == m["groups"], "group count")
    require(m["receipt_bytes"] == sum(len(x)-4 for x in frames)
            == m["header_bytes"] + m["seal_bytes"], "receipt size")
    require(m["header_bytes"] == n*236 and m["framing"] == offset + len(frames)*4, "header size")
    require(m["total_bytes"] == len(a) + 2512
            == sum(m[k] for k in ("framing","history_bytes","pins_frontier_index","receipt_bytes")),
            "accounting")
    require(m["budget_met"] == (m["total_bytes"] < 5000*n), "strict budget")
    return a[:offset+size], frames


def main():
    exe, manifest = (Path(x).resolve() for x in sys.argv[1:3])
    pins = json.loads(manifest.read_text())
    deadline = time.monotonic() + 465
    emit(binary=sha(exe), machine=os.uname().machine, threads=4)
    for case in sys.argv[3:]:
        n, width = case.split("/")
        n = int(n)
        shared = width == "shared"
        if shared:
            require(1 <= n <= 16, "shared count")
        else:
            width = int(width)
            require(0 < n <= 1024 and width in (4, 8), "parameters")
        build, read = ("shared-build", "shared-replay") if shared else ("batch-build", "batch-replay")
        rss_limit = 7900 if shared and n > 8 else 5900
        pin, height = pins[str(n)]
        src = manifest.parent / (str(n)+".v6")
        label = f"{n}-{width}"
        work = Path(label).resolve()
        work.mkdir(mode=0o700)
        cold = work/"cold"
        cold.mkdir(mode=0o700)
        bundle = cold/"archive"
        ctrl = work/"reference"
        peaks = {}
        emit(case=case, source=sha(src), height=height, pin=pin)

        def run(mode, path, *extra, root=work, fail=False, digest=pin, h=height):
            require(time.monotonic() < deadline, "overall time limit")
            args = [exe, mode, path, digest, str(h), *extra]
            peak = 0
            with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
                with subprocess.Popen(args, cwd=root, env=dict(os.environ, RAYON_NUM_THREADS="4"),
                                      stdout=out, stderr=err) as p:
                    try:
                        while p.poll() is None:
                            r = subprocess.run(["ps","-p",str(p.pid),"-o","rss="],
                                               text=True,capture_output=True,timeout=3)
                            if r.returncode == 0 and r.stdout.strip():
                                peak = max(peak,int(r.stdout.strip()))
                            require(peak < rss_limit*1024, f"{mode} RSS limit at {peak} KiB")
                            require(time.monotonic() < deadline, f"{mode} time limit")
                            time.sleep(.15)
                    finally:
                        if p.poll() is None:
                            p.kill()
                            p.wait()
                out.seek(0)
                err.seek(0)
                data, diag = out.read(), err.read().decode(errors="replace")
            if fail:
                require(p.returncode == 1 and not data and "panicked" not in diag, "unexpected rejection")
                return
            require(p.returncode == 0, diag[-500:])
            if diag:
                print(diag.strip(), flush=True)
            peaks[mode] = peak
            return json.loads(data)

        run("build", src, ctrl)
        ref = run("replay", ctrl)["measurement"]
        require(ref["payments"] == n and ref["requires_originals"], "reference count")
        built = run(build, src, bundle) if shared else run(build, src, str(width), bundle)
        require(built["archive_bytes"] == bundle.stat().st_size and built["payments"] == n, "writer")
        emit(case=case, build_us=built["total_us"], build_peak=peaks[build])
        require(list(cold.iterdir()) == [bundle], "extra cold files")
        replay = run(read, bundle.name, root=cold)
        m = replay["measurement"]
        require(not m["requires_originals"] and m["state_commitment"] == ref["state_commitment"]
                and m["payments"] == n and (m["groups"] == 1 if shared else m["group_width"] == width),"cold replay mismatch")
        prefix, frames = inspect(src,bundle,n,width,m)
        emit(case=case, **m, same_state=True, archive_sha256=sha(bundle),
             reference_bytes=ref["total_bytes"], reference_source_bytes=src.stat().st_size+2512,
             build_us=built["total_us"], replay_us=replay["total_us"], peak_kib=peaks,
             sustained_tps=None)
        run(read, bundle, digest="00"*32, fail=True)
        run(read, bundle, h=height+1, fail=True)
        run(read, src, fail=True)
        run("auth-replay", bundle, fail=True)
        raw = b"".join(frames)
        changes = [prefix, prefix+raw[:-1], prefix+raw+b"x",
                   prefix+struct.pack("<I",0xffffffff)+raw[4:],
                   prefix+raw+frames[-1]]
        if shared:
            run("batch-replay",bundle,fail=True)
            changes += [prefix[:8]+struct.pack("<I",0xffffffff)+prefix[12:]+raw,
                        prefix+raw[:4]+bytes(4)+raw[8:],
                        prefix+raw[:4+236]+raw[4:4+236]+raw[4+236:]]
            if n >= 2:
                changes.append(prefix+raw[:4]+raw[240:476]+raw[4:240]+raw[476:])
            if n <= 5:
                changes.append(prefix+raw[:-1]+bytes([raw[-1]^1]))
        else:
            changes.append(prefix[:8]+struct.pack("<I",3)+prefix[12:]+raw)
        if len(frames)>1:
            changes += [prefix+b"".join(frames[:-1]),prefix+b"".join(frames[::-1]),
                        prefix+frames[0]+frames[0]+b"".join(frames[2:])]
        if not shared and n==5:
            changes.append(prefix+raw[:-1]+bytes([raw[-1]^1]))
        bad = work/"bad"
        for data in changes:
            bad.write_bytes(data)
            run(read,bad,fail=True)
        emit(case=case, rejections=len(changes)+4+int(shared))
    emit(finished=True)


if __name__=="__main__":
    main()
