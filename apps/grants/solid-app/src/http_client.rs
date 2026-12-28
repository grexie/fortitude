//! Strict SSRF-hardened outgoing HTTP client over WASI Preview 2 `wasi:http/outgoing-handler`.

use wasi::http::outgoing_handler;
use wasi::http::types::{Fields, Method, OutgoingBody, OutgoingRequest, Scheme};
use wasi::io::streams::StreamError;

pub const MAX_HTTP_RESP_BYTES: usize = 4 * 1024 * 1024;

pub struct ParsedUrl<'a> {
    pub authority: &'a str,
    pub path_with_query: String,
    pub is_https: bool,
}

fn is_blocked_host(host: &str) -> bool {
    let h = host.trim_matches(|c| c == '[' || c == ']').to_ascii_lowercase();
    if h.is_empty()
        || h == "localhost"
        || h == "127.0.0.1"
        || h == "0.0.0.0"
        || h == "::1"
        || h == "169.254.169.254"
        || h.ends_with(".internal")
        || h.ends_with(".local")
    {
        return true;
    }
    if h.starts_with("10.")
        || h.starts_with("192.168.")
        || h.starts_with("127.")
        || h.starts_with("169.254.")
        || h.starts_with("fc")
        || h.starts_with("fd")
        || h.starts_with("fe80:")
    {
        return true;
    }
    if let Some(rest) = h.strip_prefix("172.") {
        if let Some(oct_str) = rest.split('.').next() {
            if let Ok(oct) = oct_str.parse::<u8>() {
                if (16..=31).contains(&oct) {
                    return true;
                }
            }
        }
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

    let fut = outgoing_handler::handle(req, None)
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
