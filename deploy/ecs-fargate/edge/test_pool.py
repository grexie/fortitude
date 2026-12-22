"""Run inside isolated container sharing only loopback with HAProxy."""
import http.client
import http.server
import threading
import time

up = [True] * 3
writes = []


class Origin(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        i = self.server.server_port - 8541
        code = 200 if up[i] else 503
        if self.path == '/fail':
            code = 503
        if self.command == "POST":
            writes.append(i)
        self.send_response(code)
        self.end_headers()
        if self.path == '/readyz':
            if code == 200:
                self.wfile.write(b'{"chain_id":4080,"ok":true}')
            return
        self.wfile.write(f"{i},{self.headers.get('X-Forwarded-For')}".encode())

    do_POST = do_GET


def request(path, expected=200, method="GET"):
    c = http.client.HTTPConnection("127.0.0.1", 8080, timeout=2)
    c.request(method, path, headers={"X-Forwarded-For": "203.0.113.54"})
    r = c.getresponse()
    body = r.read().decode()
    c.close()
    if expected is not None:
        assert r.status == expected, (path, r.status, body[:100])
    if r.status in (204, 429, 503):
        assert r.getheader("Access-Control-Allow-Origin") == "*"
        assert r.getheader("Cache-Control") == "no-store"
    if r.status == 204:
        assert 'POST' in r.getheader("Access-Control-Allow-Methods")
        assert 'Content-Type' in r.getheader("Access-Control-Allow-Headers")
    if r.status == 429:
        assert r.getheader("Retry-After") == "1"
    return r.status, body


def await_pool(active):
    for _ in range(32):
        try:
            responses = [request('/status', None) for _ in range(6)]
            if all(r[0] == 200 for r in responses):
                assert all(r[1].endswith(',127.0.0.1') for r in responses)
                if {int(r[1][0]) for r in responses} == active:
                    return
        except OSError:
            pass
        time.sleep(.25)
    raise AssertionError(active)


for port in range(8541, 8544):
    srv = http.server.ThreadingHTTPServer(('127.0.0.1', port), Origin)
    threading.Thread(target=srv.serve_forever, daemon=True).start()

all_nodes = set(range(3))
await_pool(all_nodes)
request('/readyz')
for i in range(3):
    up[i] = False
    # Wait for the active health probe as well as read retry.
    time.sleep(4.5)
    await_pool(all_nodes - {i})
    request('/readyz')
    status, body = request('/faucet/info', 200 if i else 503)
    if status == 200:
        assert body.startswith('0,')
    if not i:
        request('/faucet', 204, "OPTIONS")
        request('/faucet', 503, "POST")
        assert not writes
    up[i] = True
    await_pool(all_nodes)
    print('removed, read through two survivors, restored', i+1)
request('/faucet', 200, "POST")
assert writes == [0]
request('/fail', 503, "POST")
assert len(writes) == 2
time.sleep(2)
codes = [request('/status', None)[0] for _ in range(135)]
assert 429 in codes and codes[0] == 200 and codes[-1] == 429, codes
time.sleep(2)
request('/status')
print('PASS: preflight and 503 CORS, writer isolation, single-attempt POST, sanitized XFF, 429 and recovery', codes.count(429))
