"""Read an immutable 32 GiB file against a separately authenticated SHA-256.
Local integrity only. This never submits a fault or counts a field exposure.
"""
import argparse
import hashlib
import json
import os
import re
import stat
import time

SIZE = 1 << 35
CHUNK = 1 << 20


def inspect_file(path, expected, mib_per_second=32, *, size=SIZE, table=None, table_sha256=None):
    if not re.fullmatch("[0-9a-f]{64}", expected) or not 1 <= mib_per_second <= 1024:
        raise ValueError("require a pinned lowercase digest and rate of 1..1024 MiB/s")
    # An optional, independently pinned table localises a bad MiB without
    # waiting for the full file. A clean result still requires the entire
    # original digest and unchanged file identity.
    if table is not None or table_sha256 is not None:
        if not isinstance(table, bytes) or len(table) != 32*((size+CHUNK-1)//CHUNK):
            raise ValueError("incorrect chunk table length")
        if hashlib.sha256(table).hexdigest() != table_sha256:
            raise ValueError("incorrect chunk table pin")
    start = time.monotonic()
    digest = hashlib.sha256()
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb", buffering=0) as src:
        def identity(s):
            return s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_size != size or before.st_blocks*512 < size:
            raise ValueError("require a complete allocated regular file")
        total = 0
        while total < size:
            buf = src.read(min(CHUNK, size-total))
            if len(buf) != min(CHUNK, size-total):
                raise ValueError(f"short sector read at byte {total}")
            if table is not None:
                pos = 32*(total//CHUNK)
                if hashlib.sha256(buf).digest() != table[pos:pos+32]:
                    raise ValueError(f"bad sector chunk at byte {total}")
            digest.update(buf)
            total += len(buf)
            remaining = total/(CHUNK*mib_per_second) - (time.monotonic()-start)
            if remaining > 0:
                time.sleep(remaining)
        if (src.read(1) or identity(before) != identity(os.fstat(fd))
                or identity(before) != identity(os.stat(path,follow_symlinks=False))):
            raise ValueError("sector changed during scan")
    if digest.hexdigest() != expected:
        raise ValueError("sector digest mismatch")
    return dict(verified_bytes=total, sha256=expected, elapsed_seconds=time.monotonic()-start,
                independent_hours=0, activation=False, pruning=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file")
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--mib-per-second", type=int, default=32)
    parser.add_argument("--chunk-table", help="32768 consecutive SHA-256 digests in file order")
    parser.add_argument("--chunk-table-sha256")
    args = parser.parse_args()
    try:
        table = None
        if args.chunk_table:
            with os.fdopen(os.open(args.chunk_table, os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW), "rb") as src:
                if not stat.S_ISREG(os.fstat(src.fileno()).st_mode):
                    raise ValueError("expected regular chunk table")
                table = src.read(32*(SIZE//CHUNK)+1)
        print(json.dumps(inspect_file(args.file,args.sha256,args.mib_per_second,
                                     table=table,table_sha256=args.chunk_table_sha256)))
    except (OSError,ValueError) as e:
        parser.error(str(e))
