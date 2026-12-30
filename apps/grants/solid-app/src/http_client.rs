//! Strict SSRF-hardened outgoing HTTP client over WASI Preview 2 `wasi:http/outgoing-handler`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use wasi::http::outgoing_handler;
use wasi::http::types::{Fields, Method, OutgoingBody, OutgoingRequest, RequestOptions, Scheme};
use wasi::io::streams::StreamError;

pub const MAX_HTTP_RESP_BYTES: usize = 4 * 1024 * 1024;

pub struct ParsedUrl<'a> {
    pub authority: &'a str,
    pub path_with_query: String,
    pub is_https: bool,
}

fn is_blocked_ipv4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_documentation()
        || v4.is_unspecified()
        || v4.is_multicast()
        || o[0] == 0 // 0.0.0.0/8 "this network"
        || (o[0] == 100 && (64..=127).contains(&o[1])) // 100.64.0.0/10 CGNAT (RFC 6598)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24 IETF protocol assignments
        || (o[0] == 198 && (18..=19).contains(&o[1])) // 198.18.0.0/15 benchmarking
        || o[0] >= 240 // 240.0.0.0/4 reserved
}

fn is_blocked_ipv6(v6: Ipv6Addr) -> bool {
    if let Some(v4) = v6.to_ipv4_mapped() {
        return is_blocked_ipv4(v4);
    }
    if let Some(v4) = v6.to_ipv4() {
        return is_blocked_ipv4(v4);
    }
    let s = v6.segments();
    // NAT64 well-known prefix 64:ff9b::/96 (RFC 6052)
    if s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0 {
        let v4 = Ipv4Addr::new(
            (s[6] >> 8) as u8,
            (s[6] & 0xff) as u8,
            (s[7] >> 8) as u8,
            (s[7] & 0xff) as u8,
        );
        return is_blocked_ipv4(v4);
    }
    v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_multicast()
        || (s[0] & 0xfe00) == 0xfc00 // fc00::/7 Unique Local Addresses
        || (s[0] & 0xffc0) == 0xfe80 // fe80::/10 Link-Local
        || (s[0] & 0xffc0) == 0xfec0 // fec0::/10 Site-Local (deprecated)
        || (s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0) // 100::/64 Discard-Only
        || (s[0] == 0x2001 && s[1] == 0x0db8) // 2001:db8::/32 Documentation
}

/// Detects non-canonical IPv4 literals accepted by OS resolvers (decimal integer `2130706433`,
/// hex `0x7f000001`, octal `0177.0.0.1`, or 1/2/3-part shorthand `127.1`).
fn looks_like_noncanonical_ipv4(h: &str) -> bool {
    let parts: Vec<&str> = h.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return false;
    }
    let all_numeric_parts = parts.iter().all(|p| {
        if p.is_empty() {
            return false;
        }
        if let Some(hex_part) = p.strip_prefix("0x") {
            !hex_part.is_empty() && hex_part.bytes().all(|b| b.is_ascii_hexdigit())
        } else {
            p.bytes().all(|b| b.is_ascii_digit())
        }
    });
    if !all_numeric_parts {
        return false;
    }
    // Reject any 1/2/3-part numeric host, hex part, or leading-zero octal part.
    parts.len() != 4
        || parts
            .iter()
            .any(|p| p.starts_with("0x") || (p.len() > 1 && p.starts_with('0')))
}

pub(crate) fn is_blocked_host(host: &str) -> bool {
    let raw = host.trim();
    if raw.is_empty() || raw.contains('%') || raw.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return true;
    }
    let h = raw
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if h.is_empty()
        || h == "localhost"
        || h.ends_with(".localhost")
        || h.ends_with(".internal")
        || h.ends_with(".local")
        || h.ends_with(".localdomain")
        || h.ends_with(".home.arpa")
    {
        return true;
    }
    if let Ok(ip) = h.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => is_blocked_ipv4(v4),
            IpAddr::V6(v6) => is_blocked_ipv6(v6),
        };
    }
    if looks_like_noncanonical_ipv4(&h) {
        return true;
    }
    false
}

pub fn parse_url(url: &str) -> Result<ParsedUrl<'_>, String> {
    let (is_https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err("URL must start with https:// or http://".into());
    };
    if url.bytes().any(|b| b <= 0x20 || b >= 0x7f || b == b'\\') {
        return Err("invalid URL control characters".into());
    }
    let (authority, tail) = match rest.find(&['/', '?', '#'][..]) {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err("invalid URL authority".into());
    }
    let host_only = if authority.starts_with('[') {
        authority
            .split(']')
            .next()
            .unwrap_or("")
            .trim_start_matches('[')
    } else {
        authority.split(':').next().unwrap_or("")
    };
    if is_blocked_host(host_only) {
        return Err("blocked upstream host".into());
    }
    let pq = tail.split('#').next().unwrap_or("");
    let path_with_query = if pq.is_empty() {
        "/".to_string()
    } else if pq.starts_with('/') {
        pq.to_string()
    } else {
        format!("/{pq}")
    };
    Ok(ParsedUrl {
        authority,
        path_with_query,
        is_https,
    })
}

pub fn send_request(
    method_str: &str,
    url: &str,
    headers_kv: &[(&str, &str)],
    body: Option<&[u8]>,
    max_resp: usize,
) -> Result<(u16, Vec<u8>), String> {
    send_request_with_timeout(method_str, url, headers_kv, body, max_resp, None)
}

pub fn send_request_with_timeout(
    method_str: &str,
    url: &str,
    headers_kv: &[(&str, &str)],
    body: Option<&[u8]>,
    max_resp: usize,
    timeout_ms: Option<u64>,
) -> Result<(u16, Vec<u8>), String> {
    let parsed = parse_url(url)?;
    let fields = Fields::new();
    let _ = fields.set(
        &"user-agent".to_string(),
        &[b"FortitudeGrants/1.0 (SolidHosted)".to_vec()],
    );
    for (k, v) in headers_kv {
        let _ = fields.set(&k.to_ascii_lowercase(), &[v.as_bytes().to_vec()]);
    }
    if let Some(b) = body {
        let _ = fields.set(
            &"content-length".to_string(),
            &[b.len().to_string().into_bytes()],
        );
    }

    let req = OutgoingRequest::new(fields);
    let m = match method_str {
        "POST" => Method::Post,
        "HEAD" => Method::Head,
        _ => Method::Get,
    };
    req.set_method(&m)
        .map_err(|_| "invalid HTTP method".to_string())?;
    req.set_scheme(Some(if parsed.is_https {
        &Scheme::Https
    } else {
        &Scheme::Http
    }))
    .map_err(|_| "invalid scheme".to_string())?;
    req.set_authority(Some(parsed.authority))
        .map_err(|_| "invalid authority".to_string())?;
    req.set_path_with_query(Some(&parsed.path_with_query))
        .map_err(|_| "invalid path".to_string())?;

    let ob = if body.is_some() {
        Some(
            req.body()
                .map_err(|_| "failed to open outgoing body".to_string())?,
        )
    } else {
        None
    };

    let req_opts = match timeout_ms {
        Some(ms) => {
            let ns = ms.saturating_mul(1_000_000);
            let opts = RequestOptions::new();
            let _ = opts.set_connect_timeout(Some(ns));
            let _ = opts.set_first_byte_timeout(Some(ns));
            let _ = opts.set_between_bytes_timeout(Some(ns));
            Some(opts)
        }
        None => None,
    };

    let fut = outgoing_handler::handle(req, req_opts)
        .map_err(|e| format!("egress tunnel error: {e:?}"))?;

    if let (Some(b), Some(ob)) = (body, ob) {
        {
            let stream = ob
                .write()
                .map_err(|_| "outgoing body stream err".to_string())?;
            for chunk in b.chunks(4096) {
                stream
                    .blocking_write_and_flush(chunk)
                    .map_err(|_| "outgoing body write err".to_string())?;
            }
        }
        OutgoingBody::finish(ob, None)
            .map_err(|_| "outgoing body finish err".to_string())?;
    }

    fut.subscribe().block();
    let incoming = fut
        .get()
        .ok_or_else(|| "missing upstream response".to_string())?
        .map_err(|_| "response already consumed".to_string())?
        .map_err(|e| format!("upstream request failed: {e:?}"))?;

    let status = incoming.status();
    let in_body = incoming
        .consume()
        .map_err(|_| "failed to consume upstream body".to_string())?;
    let stream = in_body
        .stream()
        .map_err(|_| "failed to open upstream stream".to_string())?;

    let mut out = Vec::with_capacity(8192);
    loop {
        match stream.blocking_read(16_384) {
            Ok(chunk) => {
                if !chunk.is_empty() {
                    if out.len().saturating_add(chunk.len()) > max_resp {
                        return Err("upstream response exceeded size cap".into());
                    }
                    out.extend_from_slice(&chunk);
                }
            }
            Err(StreamError::Closed) => break,
            Err(StreamError::LastOperationFailed(_)) => {
                return Err("upstream stream read failed".into());
            }
        }
    }

    Ok((status, out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dao013_blocks_ssrf_bypasses_and_allows_public_hosts() {
        let blocked = [
            "http://[::ffff:127.0.0.1]/health",
            "http://[::ffff:169.254.169.254]/latest/meta-data",
            "http://[::ffff:7f00:1]/health",
            "http://[64:ff9b::127.0.0.1]/health",
            "http://[64:ff9b::169.254.169.254]/",
            "http://[::1]/",
            "http://[fc00::1]/",
            "http://[fd12:3456::1]/",
            "http://[fe80::1]/",
            "http://[fe80::1%25eth0]/",
            "http://100.64.0.1/",
            "http://100.127.255.254/",
            "http://2130706433/",
            "http://0x7f000001/",
            "http://0177.0.0.1/",
            "http://127.1/",
            "http://0.0.0.1/",
            "http://169.254.169.254/",
            "http://10.0.0.1/",
            "http://172.16.0.1/",
            "http://192.168.1.1/",
            "http://localhost./",
            "http://api.localhost/",
            "http://metadata.google.internal/",
            "http://svc.local/",
            "https://user:pass@rpc.fortitude.grexie.com/",
        ];
        for url in blocked {
            assert!(parse_url(url).is_err(), "expected SSRF URL to be blocked: {url}");
        }

        let allowed = [
            "https://rpc.maranaia.fortitude.grexie.com/status",
            "https://1.1.1.1/status",
            "https://[2606:4700:4700::1111]/status",
            "https://100.128.0.1/status",
            "https://172.32.0.1/status",
        ];
        for url in allowed {
            assert!(parse_url(url).is_ok(), "expected public URL to be allowed: {url}");
        }
    }
}
