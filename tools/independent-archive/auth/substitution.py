"""Check cross-format rejection using matching synthetic, known-good archives.

Run after the positive FTAUTH01 and FTAUTH03 cold replays on the same
two-payment source. The 32-wallet input exercises the explicit shared cap.
"""
from pathlib import Path
import os
import subprocess
import sys
import tempfile


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def main():
    if len(sys.argv) != 10:
        raise SystemExit("substitution.py EXE OLD NEW SOURCE PIN HEIGHT SOURCE32 PIN32 HEIGHT32")
    exe, old, new, source, pin, height, large, pin32, height32 = sys.argv[1:]
    exe = Path(exe).resolve()
    old, new, source = (Path(name).read_bytes() for name in (old, new, source))
    size = int.from_bytes(old[8:12], "little")
    start = 16 + size
    require(old[:8] == b"FTAUTH01" and new[:8] == b"FTAUTH03", "wrong archive types")
    require(source[:8] == b"FTDCTRL1" and 0 < size < len(source) - 12, "bad source")
    require(old[8:start-4] == new[8:start-4] == source[8:start-4], "history mismatch")
    require(min(len(old), len(new)) > start + 472 and
            old[start:start+472] == new[start:start+472], "header mismatch")

    def reject(name, command, data, genesis=pin, end=height, reason=None):
        with tempfile.TemporaryDirectory() as wd:
            (Path(wd)/"test").write_bytes(data)
            argv = [exe, command, "test", genesis, end]
            output = Path(wd)/"output"
            if command == "shared-build":
                argv.append("output")
            proc = subprocess.run(argv, cwd=wd, env=dict(os.environ, RAYON_NUM_THREADS="4"),
                                  capture_output=True, timeout=110)
            require(proc.returncode == 1 and not proc.stdout and
                    b"panicked" not in proc.stderr and b"Error:" in proc.stderr, name)
            require(reason is None or reason in proc.stderr, "wrong rejection for " + name)
            require(not output.exists() or output.stat().st_size == 0, "partial output")
            print("Rejected", name, flush=True)

    reject("32 wallets beyond cap", "shared-build", Path(large).read_bytes(),
           pin32, height32, b"shared proof size limit")
    # Flip one byte inside the funded notes, past the length and roster.
    reject("modified funded note", "shared-replay", new[:200]+bytes([new[200]^1])+new[201:],
           reason=b"genesis pin mismatch")
    reject("modified original proof", "shared-build", source[:-1]+bytes([source[-1]^1]),
           reason=b"witness_hash")
    reject("old seal with new framing", "shared-replay", new[:8]+old[8:])
    reject("new seal with old framing", "auth-replay", old[:8]+new[8:])


if __name__ == "__main__":
    main()
