#!/bin/sh
# Use the same network namespace with no external network or published ports.
set -eu
cd "$(dirname "$0")"
python=python:3.12-alpine@sha256:3ed2b2d6f92e4b4fce1ae0ea0e6759f05799626387ec288962e947565ab7d3dc
proxy=haproxy:3.2-alpine@sha256:b0277d2d1dd31051fc74fe5f81b3ed1c9df10046b43a5ec3cf7eb3ce1e7a7d62
origin=$(docker run --rm --network none -d "$python" sleep 180)
edge=""
trap 'if [ -n "$edge" ]; then docker stop -t 1 "$edge" >/dev/null; fi; docker stop -t 1 "$origin" >/dev/null' EXIT
edge=$(docker create --network "container:$origin" "$proxy" haproxy -db -f /tmp/test.cfg)
trap 'docker rm -f "$edge" >/dev/null; docker stop -t 1 "$origin" >/dev/null' EXIT
python3 render.py 127.0.0.1:8541 127.0.0.1:8542 127.0.0.1:8543 | python3 -c 'import sys,tarfile,io; b=sys.stdin.buffer.read(); t=tarfile.open(fileobj=sys.stdout.buffer,mode="w|"); i=tarfile.TarInfo("test.cfg"); i.size=len(b); t.addfile(i,io.BytesIO(b)); t.close()' | docker cp - "$edge":/tmp
docker start "$edge" >/dev/null
docker exec -i "$origin" python -u - <test_pool.py || { docker logs "$edge"; exit 1; }
