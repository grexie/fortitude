//! Fortscan REST API & Streamable HTTP MCP client for `forc verify` and `forc fortscan`.
//!
//! Security invariants (`FORTSCAN-011`, `NETWORK-007`, `NETWORK-011`, `PQ-006`):
//! 1. **Zero `curl` subprocesses & zero `/tmp` payload files** (`NETWORK-011`).
//! 2. **Post-quantum hybrid TLS 1.3** via `hyper` + `tokio-rustls` + `aws-lc-rs`, explicitly
//!    prioritizing `X25519MLKEM768` as the #1 key exchange group and strictly disallowing TLS 1.2
//!    downgrades (`PQ-006`).
//! 3. **Strict transport policy:** Only `https://` and loopback `http://` (`localhost`,
//!    `127.0.0.0/8`, `::1`) are allowed by default; non-loopback `http://` is rejected unless
//!    `--allow-insecure-http` or `FORT_ALLOW_INSECURE_HTTP=1` is explicitly set.
//! 4. **Token/comment-aware import collection** via `forc::lexer::lex`, preserving common-root
//!    relative paths and canonical `CompiledForlicaCircuit` `l2_circuits` JSON (`verifier_id_hex`,
//!    `descriptor_hex`, no `0x` prefix).

use anyhow::{anyhow, bail, ensure, Context, Result};
use bytes::Bytes;
use forc::lexer::{tokenize, TokenKind};
use fort_crypto::sha3_256;
use http::{HeaderName, HeaderValue, Method, Request, Uri};
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::rt::TokioIo;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio_rustls::rustls::crypto::aws_lc_rs;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, NamedGroup, RootCertStore};
use tokio_rustls::TlsConnector;

pub const DEFAULT_FORTSCAN_URL: &str = "https://fortscan.grexie.com";
pub const FORTSCAN_HTTP_TIMEOUT: Duration = Duration::from_secs(30);
pub const FORTSCAN_HTTP_MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

static ALLOW_INSECURE_HTTP: AtomicBool = AtomicBool::new(false);
static PQ_TLS_CONNECTOR: OnceLock<TlsConnector> = OnceLock::new();

/// Sets the process-wide `--allow-insecure-http` override for non-loopback `http://` endpoints.
pub fn set_allow_insecure_http(allow: bool) {
    ALLOW_INSECURE_HTTP.store(allow, Ordering::Release);
}

/// Returns whether non-loopback plaintext `http://` is currently permitted.
pub fn is_insecure_http_allowed() -> bool {
    if ALLOW_INSECURE_HTTP.load(Ordering::Acquire) {
        return true;
    }
    matches!(
        std::env::var("FORT_ALLOW_INSECURE_HTTP")
            .ok()
            .as_deref()
            .map(str::trim),
        Some("1" | "true" | "TRUE" | "yes" | "YES")
    )
}

/// Returns `true` iff `host` is a loopback host (`localhost`, `127.0.0.0/8`, or `::1`).
pub fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return ip.is_loopback();
    }
    false
}

/// Rejects control characters (`\r`, `\n`, `\0`) in URLs and HTTP header values (`NETWORK-011`).
pub fn validate_no_control_chars(label: &str, value: &str) -> Result<()> {
    ensure!(
        !value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0),
        "{label} must not contain CR, LF, or NUL control characters"
    );
    Ok(())
}

/// Parsed and policy-validated Fortscan HTTP/HTTPS endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedFortscanUrl {
    pub use_tls: bool,
    pub host: String,
    pub host_header: String,
    pub port: u16,
    pub path_and_query: String,
}

/// Enforces Fortscan transport security policy (`PQ-006`, `NETWORK-006`, `NETWORK-011`).
pub fn validate_fortscan_url(url: &str, allow_insecure_http: bool) -> Result<ParsedFortscanUrl> {
    validate_no_control_chars("URL", url)?;
    let trimmed = url.trim();
    ensure!(!trimmed.is_empty(), "Fortscan URL must not be empty");
    let uri: Uri = trimmed
        .parse()
        .with_context(|| format!("malformed Fortscan URL '{trimmed}'"))?;
    let scheme = uri
        .scheme_str()
        .ok_or_else(|| anyhow!("Fortscan URL '{trimmed}' must use https:// or http:// scheme"))?;
    let use_tls = match scheme.to_ascii_lowercase().as_str() {
        "https" => true,
        "http" => false,
        other => bail!(
            "unsupported URL scheme '{other}://' (only https:// and loopback http:// are allowed)"
        ),
    };
    let authority = uri
        .authority()
        .ok_or_else(|| anyhow!("Fortscan URL '{trimmed}' is missing host"))?;
    let raw_host = authority.host();
    ensure!(!raw_host.is_empty(), "Fortscan URL '{trimmed}' has empty host");
    let clean_host = raw_host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    if !use_tls && !is_loopback_host(&clean_host) && !allow_insecure_http {
        bail!(
            "PQ-006 / NETWORK-011: refusing cleartext http:// to non-loopback host '{clean_host}'; \
             use https:// (TLS 1.3 + X25519MLKEM768) or pass --allow-insecure-http / FORT_ALLOW_INSECURE_HTTP=1 explicitly"
        );
    }
    let port = authority.port_u16().unwrap_or(if use_tls { 443 } else { 80 });
    let is_default_port = (use_tls && port == 443) || (!use_tls && port == 80);
    let host_header = if is_default_port {
        raw_host.to_string()
    } else {
        format!("{raw_host}:{port}")
    };
    let path_and_query = uri
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    Ok(ParsedFortscanUrl {
        use_tls,
        host: clean_host,
        host_header,
        port,
        path_and_query,
    })
}

/// Builds the post-quantum hybrid TLS 1.3 `CryptoProvider` (`aws-lc-rs`) with `X25519MLKEM768`
/// strictly prioritized first (`PQ-006`).
pub fn pq_tls_crypto_provider() -> Arc<tokio_rustls::rustls::crypto::CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    let mut ordered = Vec::with_capacity(provider.kx_groups.len() + 1);
    ordered.push(aws_lc_rs::kx_group::X25519MLKEM768);
    for grp in provider.kx_groups {
        if grp.name() != NamedGroup::X25519MLKEM768 {
            ordered.push(grp);
        }
    }
    provider.kx_groups = ordered;
    Arc::new(provider)
}

/// Builds a TLS 1.3-only `ClientConfig` prioritizing `X25519MLKEM768` with Mozilla `webpki-roots`.
pub fn build_pq_tls_client_config() -> Result<Arc<ClientConfig>> {
    let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let cfg = ClientConfig::builder_with_provider(pq_tls_crypto_provider())
        .with_protocol_versions(&[&tokio_rustls::rustls::version::TLS13])
        .context("failed to configure TLS 1.3 PQ client")?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

fn get_pq_tls_connector() -> Result<TlsConnector> {
    if let Some(c) = PQ_TLS_CONNECTOR.get() {
        return Ok(c.clone());
    }
    let conn = TlsConnector::from(build_pq_tls_client_config()?);
    let _ = PQ_TLS_CONNECTOR.set(conn.clone());
    Ok(conn)
}

pub fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((input.len() + 2) / 3 * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

async fn fortscan_http_json_async(
    method: &str,
    url: &str,
    api_key: Option<&str>,
    body: Option<&Value>,
    allow_insecure_http: bool,
) -> Result<(u16, Value)> {
    validate_no_control_chars("HTTP method", method)?;
    let http_method = Method::from_bytes(method.trim().as_bytes())
        .with_context(|| format!("invalid HTTP method '{method}'"))?;
    let parsed = validate_fortscan_url(url, allow_insecure_http)?;

    let mut headers: Vec<(&str, &str)> = vec![("accept", "application/json")];
    if let Some(key) = api_key.map(str::trim).filter(|k| !k.is_empty()) {
        validate_no_control_chars("X-API-Key", key)?;
        headers.push(("x-api-key", key));
    }
    let body_bytes = if let Some(payload) = body {
        headers.push(("content-type", "application/json"));
        Bytes::from(serde_json::to_vec(payload)?)
    } else {
        Bytes::new()
    };

    let fut = async move {
        let mut req_builder = Request::builder()
            .method(http_method)
            .uri(&parsed.path_and_query)
            .header("host", &parsed.host_header)
            .header("user-agent", concat!("forc/", env!("CARGO_PKG_VERSION")))
            .header("connection", "close");
        for (k, v) in headers {
            let hn = HeaderName::from_bytes(k.as_bytes())
                .with_context(|| format!("invalid HTTP header name '{k}'"))?;
            let hv = HeaderValue::from_str(v)
                .with_context(|| format!("invalid HTTP header value for '{k}'"))?;
            req_builder = req_builder.header(hn, hv);
        }
        let req = req_builder
            .body(Full::new(body_bytes))
            .context("failed to construct Fortscan HTTP request")?;

        let stream = TcpStream::connect((parsed.host.as_str(), parsed.port))
            .await
            .with_context(|| format!("failed to connect to {}:{}", parsed.host, parsed.port))?;

        let resp = if parsed.use_tls {
            let connector = get_pq_tls_connector()?;
            let server_name = ServerName::try_from(parsed.host.clone())
                .map_err(|_| anyhow!("invalid TLS server name '{}'", parsed.host))?;
            let tls_stream = connector
                .connect(server_name, stream)
                .await
                .with_context(|| format!("TLS 1.3 handshake failed for {}", parsed.host))?;
            let (mut sender, conn) =
                hyper::client::conn::http1::handshake(TokioIo::new(tls_stream))
                    .await
                    .context("Fortscan HTTPS HTTP/1.1 handshake failed")?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            sender
                .send_request(req)
                .await
                .context("Fortscan HTTPS request failed")?
        } else {
            let (mut sender, conn) =
                hyper::client::conn::http1::handshake(TokioIo::new(stream))
                    .await
                    .context("Fortscan HTTP/1.1 handshake failed")?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            sender
                .send_request(req)
                .await
                .context("Fortscan HTTP request failed")?
        };

        let status = resp.status().as_u16();
        let collected = Limited::new(resp.into_body(), FORTSCAN_HTTP_MAX_BODY_BYTES)
            .collect()
            .await
            .map_err(|e| anyhow!("Fortscan HTTP response body exceeded limit or failed: {e}"))?
            .to_bytes();
        let trimmed = String::from_utf8_lossy(&collected);
        let parsed_val: Value = serde_json::from_slice(&collected)
            .unwrap_or_else(|_| json!({ "raw": trimmed.trim() }));
        Ok::<(u16, Value), anyhow::Error>((status, parsed_val))
    };

    tokio::time::timeout(FORTSCAN_HTTP_TIMEOUT, fut)
        .await
        .map_err(|_| {
            anyhow!(
                "Fortscan HTTP request to {url} timed out after {}s",
                FORTSCAN_HTTP_TIMEOUT.as_secs()
            )
        })?
}

/// Sends a native Rust HTTPS (TLS 1.3 + `X25519MLKEM768`) or loopback HTTP JSON request to Fortscan
/// without spawning `curl` or writing payload temp files (`PQ-006`, `NETWORK-011`).
pub fn fortscan_http_json(
    method: &str,
    url: &str,
    api_key: Option<&str>,
    body: Option<&Value>,
) -> Result<(u16, Value)> {
    let allow_insecure = is_insecure_http_allowed();
    // Validate policy synchronously up front so invalid URLs/headers fail fast even before runtime creation.
    validate_no_control_chars("HTTP method", method)?;
    let _ = validate_fortscan_url(url, allow_insecure)?;
    if let Some(key) = api_key.map(str::trim).filter(|k| !k.is_empty()) {
        validate_no_control_chars("X-API-Key", key)?;
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("failed to build Tokio runtime for Fortscan HTTP client")?;
    rt.block_on(fortscan_http_json_async(
        method,
        url,
        api_key,
        body,
        allow_insecure,
    ))
}

/// Token- and comment-aware extraction of `import` paths using `forc`'s real lexer (`FORTSCAN-011`).
///
/// Handles all Forlica/Solidity import syntaxes (`import "p";`, `import "p" as X;`,
/// `import * as X from "p";`, multi-line `import { A, B } from "p";`, multiple imports per line)
/// while strictly ignoring `//` line comments, `/* ... */` block comments, and string literals.
pub fn extract_import_paths(source: &str) -> Result<Vec<String>> {
    let tokens = tokenize(source).context("failed to lex source while collecting imports")?;
    let mut paths = Vec::new();
    let mut i = 0usize;
    while i < tokens.len() {
        if tokens[i].kind == TokenKind::Import {
            i += 1;
            // Scan up to `;` (matching parser.rs::parse_import)
            if i < tokens.len() {
                if let TokenKind::StrLit(ref path) = tokens[i].kind {
                    paths.push(path.clone());
                } else {
                    while i < tokens.len() && tokens[i].kind != TokenKind::Semi {
                        if matches!(&tokens[i].kind, TokenKind::Ident(s) if s == "from") {
                            if let Some(tok) = tokens.get(i + 1) {
                                if let TokenKind::StrLit(ref path) = tok.kind {
                                    paths.push(path.clone());
                                    i += 2;
                                    break;
                                }
                            }
                        }
                        i += 1;
                    }
                }
            }
            while i < tokens.len() && tokens[i].kind != TokenKind::Semi {
                i += 1;
            }
        }
        i += 1;
    }
    Ok(paths)
}

/// Computes the longest common ancestor directory shared by `paths`.
fn common_root_dir(paths: &[PathBuf]) -> Option<PathBuf> {
    let mut iter = paths.iter();
    let first = iter.next()?.parent()?.to_path_buf();
    let mut prefix: Vec<std::path::Component<'_>> = first.components().collect();
    for p in iter {
        let Some(parent) = p.parent() else {
            return None;
        };
        let comps: Vec<std::path::Component<'_>> = parent.components().collect();
        let common_len = prefix
            .iter()
            .zip(comps.iter())
            .take_while(|(a, b)| a == b)
            .count();
        prefix.truncate(common_len);
        if prefix.is_empty() {
            return None;
        }
    }
    let mut out = PathBuf::new();
    for c in prefix {
        out.push(c.as_os_str());
    }
    Some(out)
}

fn is_allowed_source_ext(p: &Path) -> bool {
    matches!(
        p.extension().and_then(|e| e.to_str()),
        Some("for") | Some("sol")
    )
}

/// Recursively collects the entry `.for`/`.sol` file and local `import "..."` files while:
/// - Using `forc`'s real lexer (`extract_import_paths`) so comments and string literals are never misparsed,
/// - Enforcing project-root / `-I` include-dir containment and `.for`/`.sol` extension allowlist (`NETWORK-007`), and
/// - Computing a shared common ancestor root so sibling/parent relative imports (`../stdlib/...`) preserve
///   exact relative paths inside `files` instead of collapsing into `src/<basename>` (`FORTSCAN-011`).
pub fn collect_forlica_sources(
    entry_path: &Path,
    include_dirs: &[PathBuf],
) -> Result<(String, BTreeMap<String, String>)> {
    let entry_canon = std::fs::canonicalize(entry_path)
        .with_context(|| format!("failed to canonicalize {}", entry_path.display()))?;
    if !is_allowed_source_ext(&entry_canon) {
        bail!(
            "unsupported entry source extension for {} (expected .for or .sol)",
            entry_canon.display()
        );
    }
    let base_dir = entry_canon
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    let mut allowed_roots: Vec<PathBuf> = vec![base_dir.clone()];
    if let Ok(cwd) = std::env::current_dir().and_then(std::fs::canonicalize) {
        if entry_canon.starts_with(&cwd) {
            allowed_roots.push(cwd);
        }
    }
    for inc in include_dirs {
        if let Ok(c) = std::fs::canonicalize(inc) {
            allowed_roots.push(c);
        }
    }

    let mut visited = HashSet::<PathBuf>::new();
    let mut ordered_paths = Vec::<PathBuf>::new();
    let mut contents = BTreeMap::<PathBuf, String>::new();

    fn visit(
        file_path: &Path,
        base_dir: &Path,
        include_dirs: &[PathBuf],
        allowed_roots: &[PathBuf],
        visited: &mut HashSet<PathBuf>,
        ordered_paths: &mut Vec<PathBuf>,
        contents: &mut BTreeMap<PathBuf, String>,
    ) -> Result<()> {
        let canon = std::fs::canonicalize(file_path)
            .with_context(|| format!("failed to canonicalize {}", file_path.display()))?;
        if !is_allowed_source_ext(&canon) {
            bail!(
                "import target {} must have a .for or .sol extension",
                canon.display()
            );
        }
        if !allowed_roots.iter().any(|root| canon.starts_with(root)) {
            bail!(
                "import target {} escapes allowed project roots (pass explicit -I include dir if intentional)",
                canon.display()
            );
        }
        if !visited.insert(canon.clone()) {
            return Ok(());
        }
        let content = std::fs::read_to_string(&canon)
            .with_context(|| format!("failed to read Forlica/Solidity source {}", canon.display()))?;
        ordered_paths.push(canon.clone());
        contents.insert(canon.clone(), content.clone());

        let dir = canon.parent().unwrap_or(base_dir);
        for imp in extract_import_paths(&content)? {
            if Path::new(&imp).is_absolute() {
                bail!("absolute import path `{imp}` is forbidden");
            }
            let mut candidates = vec![dir.join(&imp)];
            for inc in include_dirs {
                candidates.push(inc.join(&imp));
            }
            if let Some(found) = candidates.into_iter().find(|p| p.is_file()) {
                visit(
                    &found,
                    base_dir,
                    include_dirs,
                    allowed_roots,
                    visited,
                    ordered_paths,
                    contents,
                )?;
            }
        }
        Ok(())
    }

    visit(
        &entry_canon,
        &base_dir,
        include_dirs,
        &allowed_roots,
        &mut visited,
        &mut ordered_paths,
        &mut contents,
    )?;

    let common_root = common_root_dir(&ordered_paths).unwrap_or_else(|| base_dir.clone());
    let mut files = BTreeMap::new();
    let mut entry_key = String::new();
    for canon in &ordered_paths {
        let rel = canon
            .strip_prefix(&common_root)
            .ok()
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_else(|| {
                canon
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| "Main.for".to_string())
            });
        let rel_key = if rel.starts_with("src/") {
            rel
        } else {
            format!("src/{rel}")
        };
        if canon == &entry_canon {
            entry_key = rel_key.clone();
        }
        if let Some(body) = contents.get(canon) {
            files.insert(rel_key, body.clone());
        }
    }
    Ok((entry_key, files))
}

pub struct VerifyArgs {
    pub address: String,
    pub input: PathBuf,
    pub contract: Option<String>,
    pub chain_id: u64,
    pub storage: forc::StorageTarget,
    pub include: Vec<PathBuf>,
    pub name: Option<String>,
    pub symbol: Option<String>,
    pub description: Option<String>,
    pub init_args_hex: Option<String>,
    pub deploy_height: Option<u64>,
    pub deploy_tx: Option<String>,
    pub fortscan_url: String,
    pub api_key: Option<String>,
}

/// Builds the canonical `/api/v1/verify` JSON payload for Fortscan (`FORTSCAN-011`).
///
/// Serializes `compiled.circuits` directly so Fortscan's `validate_l2_circuits_fast` receives
/// canonical `CompiledForlicaCircuit` fields (`verifier_id_hex` and `descriptor_hex` with NO `0x`
/// prefix), and includes the full `compiledWasmBase64` without the legacy 24 KiB truncation cap.
pub fn build_verify_payload(
    args: &VerifyArgs,
    compiled: &forc::CompileOutput,
    entry_file: String,
    files_map: BTreeMap<String, String>,
) -> Result<Value> {
    let code_hash_hex = hex::encode(sha3_256(&compiled.component_wasm));
    let compiled_b64 = encode_base64(&compiled.component_wasm);

    let storage_str = match args.storage {
        forc::StorageTarget::Slots => "slots",
        forc::StorageTarget::Legacy => "legacy",
    };

    let abi_methods: Vec<Value> = compiled
        .abi
        .entries
        .iter()
        .map(|e| {
            json!({
                "name": e.name,
                "inputs": e.inputs,
                "outputs": e.outputs,
                "mutability": e.mutability,
                "selector": e.selector,
                "signature": e.signature,
            })
        })
        .collect();

    let interfaces: Vec<String> = compiled
        .abi
        .interface_ids
        .iter()
        .map(|(k, _)| k.trim_start_matches('I').to_ascii_uppercase())
        .collect();

    let layout_fields: Vec<Value> = compiled
        .layout
        .iter()
        .map(|f| {
            json!({
                "name": f.name,
                "type": f.ty,
                "slot": f.slot.to_string(),
                "offset": f.offset,
            })
        })
        .collect();

    // Serialize canonical `CompiledForlicaCircuit` structs directly (`verifier_id_hex` and
    // `descriptor_hex` without `0x` prefix, matching Fortscan `validate_l2_circuits_fast`).
    let l2_circuits_payload = serde_json::to_value(&compiled.circuits)?;

    let mut payload = json!({
        "chainId": args.chain_id,
        "address": args.address.trim().to_ascii_lowercase(),
        "forcVersion": format!("v{}", env!("CARGO_PKG_VERSION")),
        "storageTarget": storage_str,
        "entryFile": entry_file,
        "files": files_map,
        "codeHash": code_hash_hex,
        "codeSize": compiled.component_wasm.len(),
        "compiledWasmBase64": compiled_b64,
        "name": args.name.clone().unwrap_or_else(|| compiled.contract_name.clone()),
        "interfaces": interfaces,
        "abi": abi_methods,
        "layout": {
            "version": "forlica-slots-v1",
            "contract": compiled.contract_name,
            "fields": layout_fields,
            "deferred_opcodes": compiled.abi.deferred_opcodes,
        },
        "l2_circuits": l2_circuits_payload,
    });

    if let Some(ref sym) = args.symbol {
        payload["symbol"] = json!(sym);
    }
    if let Some(ref desc) = args.description {
        payload["description"] = json!(desc);
    }
    if let Some(ref ia) = args.init_args_hex {
        payload["initArgsHex"] = json!(ia);
    }
    if let Some(dh) = args.deploy_height {
        payload["deployHeight"] = json!(dh);
    }
    if let Some(ref dtx) = args.deploy_tx {
        payload["deployTx"] = json!(dtx);
    }
    Ok(payload)
}

pub fn run_verify(args: VerifyArgs) -> Result<()> {
    let api_key = args
        .api_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            anyhow!(
                "missing Fortscan API key: pass --api-key <fs_live_...> or set FORTSCAN_API_KEY"
            )
        })?;

    let src = std::fs::read_to_string(&args.input)
        .with_context(|| format!("failed to read {}", args.input.display()))?;
    let compiled = forc::compile_for_with_imports(
        &src,
        Some(&args.input),
        &args.include,
        args.contract.as_deref(),
        args.storage,
    )?;

    let (entry_file, files_map) = collect_forlica_sources(&args.input, &args.include)?;
    let payload = build_verify_payload(&args, &compiled, entry_file, files_map)?;

    let url = format!("{}/api/v1/verify", args.fortscan_url.trim_end_matches('/'));
    let (status, resp) = fortscan_http_json("POST", &url, Some(api_key), Some(&payload))?;
    println!("{}", serde_json::to_string_pretty(&resp)?);
    if !(200..300).contains(&status) || resp["verified"].as_bool() != Some(true) {
        bail!(
            "Fortscan verification failed (HTTP {status}): {}",
            resp["error"].as_str().unwrap_or("unknown error")
        );
    }
    Ok(())
}

pub fn run_mcp_tool(
    fortscan_url: &str,
    api_key: Option<&str>,
    tool_name: &str,
    arguments: Value,
) -> Result<Value> {
    let url = format!("{}/mcp", fortscan_url.trim_end_matches('/'));
    let rpc_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": tool_name,
            "arguments": arguments
        }
    });
    let (status, resp) = fortscan_http_json("POST", &url, api_key, Some(&rpc_req))?;
    if !(200..300).contains(&status) {
        bail!("Fortscan MCP HTTP {status}: {resp}");
    }
    if let Some(err) = resp.get("error") {
        bail!("Fortscan MCP error: {err}");
    }
    if let Some(structured) = resp.pointer("/result/structuredContent") {
        return Ok(structured.clone());
    }
    Ok(resp)
}

pub fn write_verified_files_to_dir(bundle: &Value, out_dir: &Path) -> Result<usize> {
    let files: &Map<String, Value> = bundle
        .get("files")
        .and_then(|v| v.as_object())
        .ok_or_else(|| anyhow!("verified bundle contains no `files` map"))?;
    let mut written = 0usize;
    for (rel, content_val) in files {
        let Some(content) = content_val.as_str() else {
            continue;
        };
        if rel.contains("..") || rel.starts_with('/') || rel.contains('\\') {
            continue;
        }
        let dest = out_dir.join(rel);
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&dest, content)?;
        written += 1;
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fortscan011_collect_sources_preserves_parent_relative_paths_and_ignores_comments() {
        let base = std::env::temp_dir().join(format!(
            "forc-fortscan011-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let sub_a = base.join("contracts");
        let sub_b = base.join("lib");
        std::fs::create_dir_all(&sub_a).unwrap();
        std::fs::create_dir_all(&sub_b).unwrap();
        std::fs::write(
            sub_b.join("Shared.for"),
            "pragma forlica ^0.8.0;\nlibrary Shared { function one() internal pure returns (uint64) { return 1; } }\n",
        )
        .unwrap();
        std::fs::write(
            sub_b.join("Multi.for"),
            "pragma forlica ^0.8.0;\nlibrary Multi { function two() internal pure returns (uint64) { return 2; } }\n",
        )
        .unwrap();
        // Decoy file outside import graph referenced only in comments / string literals
        std::fs::write(base.join("decoy.txt"), "not a real import").unwrap();

        let entry = sub_a.join("App.for");
        std::fs::write(
            &entry,
            r#"pragma forlica ^0.8.0;
// import "../decoy.txt";
/*
   import "../decoy.txt";
*/
import "../lib/Shared.for";
import {
    Multi
} from "../lib/Multi.for";
contract App {
    function msgText() external pure returns (string memory) {
        return "import \"../decoy.txt\";";
    }
    function f() external pure returns (uint64) { return Shared.one() + Multi.two(); }
}
"#,
        )
        .unwrap();

        let (entry_rel, files) =
            collect_forlica_sources(&entry, &[base.clone()]).expect("collect relative multi-file");
        assert_eq!(entry_rel, "src/contracts/App.for");
        assert!(files.contains_key("src/contracts/App.for"));
        assert!(files.contains_key("src/lib/Shared.for"));
        assert!(files.contains_key("src/lib/Multi.for"));
        assert_eq!(files.len(), 3, "comments and string literals must not trigger imports");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn fortscan011_verify_payload_serializes_canonical_l2_circuits_without_0x_prefix() {
        let src = r#"
pragma forlica ^0.8.0;
contract ShieldedVerifySample {
    function prove(private bytes32 sk, bytes32 pk, bytes memory zkProof) external shielded returns (bool) {
        circuit {
            require(poseidon2(DOM_SPEND_PK, sk) == pk);
        }
        return true;
    }
}
"#;
        let compiled =
            forc::compile_for(src, Some("ShieldedVerifySample"), forc::StorageTarget::Slots)
                .expect("compile shielded sample");
        assert_eq!(compiled.circuits.len(), 1);
        let args = VerifyArgs {
            address: "fort1test".into(),
            input: PathBuf::from("ShieldedVerifySample.for"),
            contract: Some("ShieldedVerifySample".into()),
            chain_id: 4314,
            storage: forc::StorageTarget::Slots,
            include: vec![],
            name: None,
            symbol: None,
            description: None,
            init_args_hex: None,
            deploy_height: None,
            deploy_tx: None,
            fortscan_url: DEFAULT_FORTSCAN_URL.into(),
            api_key: Some("fs_live_test".into()),
        };
        let mut files = BTreeMap::new();
        files.insert("src/ShieldedVerifySample.for".into(), src.to_string());
        let payload = build_verify_payload(&args, &compiled, "src/ShieldedVerifySample.for".into(), files)
            .expect("build verify payload");

        let circuits = payload["l2_circuits"].as_array().expect("l2_circuits array");
        assert_eq!(circuits.len(), 1);
        let c0 = &circuits[0];
        let vid = c0["verifier_id_hex"].as_str().expect("verifier_id_hex string");
        let desc = c0["descriptor_hex"].as_str().expect("descriptor_hex string");
        assert!(c0.get("verifier_id").is_none(), "must use canonical verifier_id_hex, not verifier_id");
        assert!(!vid.starts_with("0x"), "verifier_id_hex must NOT have 0x prefix");
        assert!(!desc.starts_with("0x"), "descriptor_hex must NOT have 0x prefix");
        assert_eq!(vid.len(), 64);
        assert_eq!(vid, compiled.circuits[0].verifier_id_hex);
        assert_eq!(desc, compiled.circuits[0].descriptor_hex);
        // Round-trip deserialization back into CompiledForlicaCircuit (matching Fortscan validate_l2_circuits_fast)
        let roundtrip: Vec<forc::circuit::CompiledForlicaCircuit> =
            serde_json::from_value(payload["l2_circuits"].clone()).expect("canonical roundtrip");
        assert_eq!(roundtrip[0].verifier_id_hex, vid);
    }

    #[test]
    fn network007_collect_sources_blocks_root_escape_and_non_source_extensions() {
        let base = std::env::temp_dir().join(format!(
            "forc-net007-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let project = base.join("proj");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::write(base.join("secret.txt"), "top-secret").unwrap();
        std::fs::write(base.join("outside.for"), "contract Outside {}").unwrap();

        let bad_escape = project.join("BadEscape.for");
        std::fs::write(&bad_escape, "import \"../outside.for\";\ncontract Bad {}\n").unwrap();
        let err = collect_forlica_sources(&bad_escape, &[]).expect_err("root escape must fail");
        assert!(format!("{err:#}").contains("escapes"));

        std::fs::write(project.join("creds.env"), "KEY=123").unwrap();
        let bad_ext = project.join("BadExt.for");
        std::fs::write(&bad_ext, "import \"./creds.env\";\ncontract Bad {}\n").unwrap();
        let err = collect_forlica_sources(&bad_ext, &[]).expect_err("non-source ext must fail");
        assert!(format!("{err:#}").contains(".for") || format!("{err:#}").contains("extension"));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn pq006_and_network011_native_pq_tls13_and_strict_transport_policy() {
        // PQ-006: X25519MLKEM768 MUST be the #1 preferred TLS 1.3 key exchange group.
        let groups: Vec<NamedGroup> = pq_tls_crypto_provider()
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect();
        assert_eq!(groups.first().copied(), Some(NamedGroup::X25519MLKEM768));
        assert!(build_pq_tls_client_config().is_ok());

        // Non-loopback http:// MUST be rejected by default, permitted only with explicit opt-in.
        assert!(validate_fortscan_url("http://fortscan.grexie.com/api/v1/verify", false).is_err());
        assert!(validate_fortscan_url("http://203.0.113.10:8080/mcp", false).is_err());
        assert!(validate_fortscan_url("http://203.0.113.10:8080/mcp", true).is_ok());

        // Loopback http:// and https:// are permitted.
        assert!(validate_fortscan_url("http://127.0.0.1:8080/mcp", false).is_ok());
        assert!(validate_fortscan_url("http://localhost:8080/mcp", false).is_ok());
        assert!(validate_fortscan_url("http://[::1]:8080/mcp", false).is_ok());
        let tls = validate_fortscan_url("https://fortscan.grexie.com/api/v1/verify", false).unwrap();
        assert!(tls.use_tls && tls.port == 443);

        // NETWORK-011: Reject non-HTTP(S) schemes and CR/LF/NUL injection in URLs and headers.
        assert!(validate_fortscan_url("file:///etc/passwd", true).is_err());
        assert!(validate_fortscan_url("https://example.com\nfoo", false).is_err());
        assert!(validate_no_control_chars("X-API-Key", "bad\nheader").is_err());
        assert!(validate_no_control_chars("X-API-Key", "bad\rheader").is_err());
        assert!(validate_no_control_chars("X-API-Key", "bad\0nul").is_err());
        assert!(fortscan_http_json("GET", "file:///etc/passwd", None, None).is_err());
        assert!(fortscan_http_json("GET", "http://fortscan.grexie.com/mcp", None, None).is_err());
        assert!(fortscan_http_json("GET", "https://example.com", Some("k\nX-Evil: 1"), None).is_err());
    }
}
