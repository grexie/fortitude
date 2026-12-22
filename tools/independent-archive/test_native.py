"""Explicit CLI tests for the process boundary. Pass the compiled executable."""
from pathlib import Path
import os
import subprocess
import sys
import tempfile

def main():
    exe = Path(sys.argv[1]).resolve(strict=True)
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        wallet, builder, reader = [base/s for s in ("wallet", "builder", "reader")]
        for d in (wallet, builder, reader):
            d.mkdir(mode=0o700)

        def invoke(cwd, *args, fail=False):
            p = subprocess.run([exe, *args], cwd=cwd, text=True, capture_output=True,
                               env=dict(os.environ, RAYON_NUM_THREADS="4"), timeout=180)
            if fail:
                if p.returncode != 1 or p.stdout or "panicked" in p.stderr:
                    raise RuntimeError("invalid input did not fail cleanly")
            elif p.returncode:
                raise RuntimeError(p.stderr)
            return p.stdout.strip()

        pin, height, state = invoke(wallet,"issue","2","public").split()
        raw = (wallet/"public").read_bytes()
        offset = 12 + int.from_bytes(raw[8:12],"little")
        size = 135083
        if raw[:8] != b"FTNIN001" or len(raw) != offset+2*size:
            raise RuntimeError("unexpected transport")
        a, b = raw[offset:-size], raw[-size:]
        head = raw[:offset]
        job = builder/"input"
        for bad in (head+b+a, head+a+a, head+a, raw+b, raw[:-1],
                    head+a[:40]+bytes([a[40]^1])+a[41:]+b):
            job.write_bytes(bad)
            invoke(builder,"assemble",pin,height,"input","result",fail=True)
            if (builder/"result").exists():
                raise RuntimeError("wrote after rejection")
        job.write_bytes(raw)
        invoke(builder,"replay",pin,height,"input",fail=True)
        invoke(builder,"assemble",pin,height,"input","result")
        archive = (builder/"result").read_bytes()
        if a in archive or b in archive or not archive.startswith(b"FTNAT001"):
            raise RuntimeError("leaf retained")
        (reader/"archive").write_bytes(archive)
        if invoke(reader,"replay",pin,height,"archive") != state:
            raise RuntimeError("replayed different state")
        print("processes=wallet,builder,reader rejected=7 retained_leaves=0 same_state=true")


if __name__ == "__main__":
    main()
