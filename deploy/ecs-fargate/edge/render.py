"""Render an HAProxy edge for Chain 4314. No credentials or AWS access."""
import argparse
import ipaddress
import re


def origin(address):
    host, _, port = address.rpartition(":")
    if not re.fullmatch(r"[1-9][0-9]{0,4}", port) or int(port) > 65535:
        raise ValueError("specify host:port")
    if not host or len(host) > 253 or any(not re.fullmatch(
            r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", part) for part in host.split(".")):
        raise ValueError("invalid origin name")
    return host.lower(), int(port)


def render(origins, trusted=(), tls=False, partner_key_hashes_file=None):
    servers = [origin(value) for value in origins]
    if len(set(servers)) != 3 or len(servers) != 3:
        raise ValueError("three unique origins required, faucet writer first")
    proxies = [ipaddress.ip_network(n) for n in trusted]
    if any(not n.prefixlen for n in proxies):
        raise ValueError("unrestricted proxy trust")
    if partner_key_hashes_file is not None:
        if not partner_key_hashes_file or any(
            ch.isspace() or ch in "(),'\"\r\n;"
            for ch in partner_key_hashes_file
        ):
            raise ValueError("invalid partner key hashes map path")
    conf = """global
    maxconn 2048
    hard-stop-after 60s

defaults
    mode http
    timeout connect 1500ms
    timeout http-request 10s
    timeout client 45s
    timeout server 45s
    timeout tunnel 1h
    timeout check 2s
    timeout queue 1s
    retries 0

resolvers service_dns
    parse-resolv-conf
    resolve_retries 3
    timeout resolve 1s
    timeout retry 1s
    hold valid 5s
    hold obsolete 2s

frontend rpc
    bind :8080
    http-request set-var(txn.client) src
"""
    if proxies:
        conf += "    acl ingress src " + " ".join(map(str, proxies)) + "\n"
        # Only the last address appended by an authenticated proxy.
        conf += """    http-request set-var(txn.client) req.hdr_ip(X-Forwarded-For,-1) if ingress { req.hdr_ip(X-Forwarded-For,-1) -m found }
"""
    conf += """    http-request del-header X-Forwarded-For
    http-request del-header Forwarded
    http-request del-header X-Real-IP
    http-request set-header X-Forwarded-For %[var(txn.client)]
    stick-table type ipv6 size 100k expire 30s store http_req_rate(1s)
    http-request track-sc0 var(txn.client)
"""
    if partner_key_hashes_file:
        # AWS-010 API-key hashing parity note: standard HAProxy provides `sha2(256)` (SHA-256)
        # natively rather than `sha3_256` used by origin `FORT_RPC_API_KEY_HASHES`; operators must
        # populate `partner_key_hashes_file` with lowercase SHA-256 digests paired with SHA3-256
        # origin hashes from the same partner secret provisioning workflow.
        conf += f"""    http-request set-var(txn.api_key) req.hdr(X-API-Key) if {{ req.hdr(X-API-Key) -m found }}
    http-request set-var(txn.api_key) req.hdr(Authorization),regsub('^Bearer\\s+','',i) if !{{ var(txn.api_key) -m found }} {{ req.hdr(Authorization) -m beg -i 'Bearer ' }}
    acl valid_partner_key var(txn.api_key),sha2(256),hex,lower,map_str({partner_key_hashes_file}) -m found
    http-request return status 429 content-type application/json string '{{"error":"rate_limited"}}' hdr Retry-After 1 hdr Cache-Control no-store hdr Access-Control-Allow-Origin '*' hdr Access-Control-Expose-Headers Retry-After if !valid_partner_key {{ sc_http_req_rate(0) gt 120 }}
    http-request return status 429 content-type application/json string '{{"error":"rate_limited"}}' hdr Retry-After 1 hdr Cache-Control no-store hdr Access-Control-Allow-Origin '*' hdr Access-Control-Expose-Headers Retry-After if valid_partner_key {{ sc_http_req_rate(0) gt 600 }}
"""
    else:
        # Never elevate rate limits based on unauthenticated X-API-Key / Authorization header presence (`[EDGE-01]`).
        conf += """    http-request return status 429 content-type application/json string '{"error":"rate_limited"}' hdr Retry-After 1 hdr Cache-Control no-store hdr Access-Control-Allow-Origin '*' hdr Access-Control-Expose-Headers Retry-After if { sc_http_req_rate(0) gt 120 }
"""
    conf += """    http-request return status 204 hdr Access-Control-Allow-Origin '*' hdr Access-Control-Allow-Methods 'GET, POST, OPTIONS' hdr Access-Control-Allow-Headers 'Content-Type, X-API-Key, Authorization' hdr Cache-Control no-store if { method OPTIONS }
    http-request return status 503 content-type application/json string '{"error":"reader_quorum_unavailable"}' hdr Access-Control-Allow-Origin '*' hdr Cache-Control no-store if { path /readyz } { nbsrv(pool) lt 2 }
    http-request return status 200 content-type application/json string '{"ok":true}' if { path /readyz }
    # Also decorate proxy-generated failures during a connection race.
    http-after-response set-header Access-Control-Allow-Origin '*' if { status 503 }
    http-after-response set-header Cache-Control no-store if { status 503 }
    use_backend faucet if { path /faucet /faucet/info }
    use_backend writes if !{ method GET HEAD OPTIONS }
    default_backend pool
"""
    for name in ("pool", "writes", "faucet"):
        conf += f"""
backend {name}
    balance roundrobin
"""
        if name == "pool":
            # The body is never replayed for a write, 429 or upgrade.
            conf += """    retries 2
    option redispatch 1
    retry-on conn-failure empty-response 502 503 504
    http-request disable-l7-retry if { req.hdr(Upgrade) -m found }
    option httpchk
    http-check send meth GET uri /readyz ver HTTP/1.1 hdr host rpc.internal
    http-check expect status 200
    http-check expect string '"chain_id":4314,'
"""
        for idx, (host, port) in enumerate(servers[:1] if name == "faucet" else servers, 1):
            flags = "check inter 2s fastinter 1s downinter 2s fall 2 rise 2 init-state fully-down" if name == "pool" else f"track pool/r{idx}"
            if tls:
                flags += f" ssl verify required ca-file /etc/ssl/certs/ca-certificates.crt verifyhost {host} sni str({host}) check-sni {host}"
            conf += f"    server r{idx} {host}:{port} resolvers service_dns init-addr last,libc,none resolve-prefer ipv4 {flags}\n"
    return conf


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("origins", nargs=3, help="host:port in writer, reader, reader order")
    parser.add_argument("--trusted-ingress", action="append", default=[])
    parser.add_argument("--tls", action="store_true", help="require verified TLS to a stable origin")
    parser.add_argument(
        "--partner-key-hashes-file",
        default=None,
        help="optional HAProxy map file of lowercase SHA-256 partner key digests (paired with SHA3-256 FORT_RPC_API_KEY_HASHES on fort-node origins) for validated 600 RPS tier",
    )
    args = parser.parse_args()
    print(render(args.origins, args.trusted_ingress, args.tls, args.partner_key_hashes_file))
