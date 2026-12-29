//! Fortscan REST API & Streamable HTTP MCP client for `forc verify` and `forc fortscan`.
//!
//! Uses `curl --config -` over stdin so `X-API-Key` credentials never appear on process `argv`.

use anyhow::{anyhow, bail, Context, Result};
use fort_crypto::sha3_256;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub const DEFAULT_FORTSCAN_URL: &str = "https://fortscan.grexie.com";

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

fn escape_curl_value(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Sends an HTTP GET or POST JSON request to Fortscan via `curl --config -` (hides `X-API-Key` from argv).
pub fn fortscan_http_json(
    method: &str,
    url: &str,
    api_key: Option<&str>,
    body: Option<&Value>,
) -> Result<(u16, Value)> {
    let mut tmp_body_path: Option<PathBuf> = None;
    let mut config = format!(
        "silent\nshow-error\nmax-time = 30\nrequest = \"{}\"\nurl = \"{}\"\nheader = \"Accept: application/json\"\nwrite-out = \"\\n%{{http_code}}\"\n",
        method,
        escape_curl_value(url)
    );
    if let Some(key) = api_key.map(|k| k.trim()).filter(|k| !k.is_empty()) {
        config.push_str(&format!(
            "header = \"X-API-Key: {}\"\n",
            escape_curl_value(key)
        ));
    }
    if let Some(payload) = body {
        let bytes = serde_json::to_vec(payload)?;
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "fortscan-req-{}-{}.json",
            std::process::id(),
            ts
        ));
        std::fs::write(&path, bytes)?;
        config.push_str("header = \"Content-Type: application/json\"\n");
        config.push_str(&format!(
            "data-binary = \"@{}\"\n",
            escape_curl_value(&path.to_string_lossy())
        ));
        tmp_body_path = Some(path);
    }

    let mut child = Command::new("curl")
        .args(["--config", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("failed to spawn `curl` to contact Fortscan")?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(config.as_bytes())?;
    }
    let output = child.wait_with_output()?;
    if let Some(p) = tmp_body_path {
        let _ = std::fs::remove_file(p);
    }

    if !output.status.success() {
        bail!(
            "Fortscan HTTP request failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }

    let raw = String::from_utf8_lossy(&output.stdout);
    let (body_str, code_str) = raw
        .rsplit_once('\n')
        .ok_or_else(|| anyhow!("unexpected curl response framing"))?;
    let status: u16 = code_str.trim().parse().unwrap_or(0);
    let parsed: Value = serde_json::from_str(body_str.trim())
        .unwrap_or_else(|_| json!({ "raw": body_str.trim() }));
    Ok((status, parsed))
}

/// Recursively collects the entry `.for` file and any local `import "..."` files.
pub fn collect_forlica_sources(
    entry_path: &Path,
    include_dirs: &[PathBuf],
) -> Result<(String, BTreeMap<String, String>)> {
    let mut files = BTreeMap::new();
    let mut visited = HashSet::new();
    let entry_canon = std::fs::canonicalize(entry_path).unwrap_or_else(|_| entry_path.to_path_buf());
    let base_dir = entry_canon
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));

    fn visit(
        file_path: &Path,
        base_dir: &Path,
        include_dirs: &[PathBuf],
        visited: &mut HashSet<PathBuf>,
        files: &mut BTreeMap<String, String>,
    ) -> Result<String> {
        let canon = std::fs::canonicalize(file_path).unwrap_or_else(|_| file_path.to_path_buf());
        let rel_key = canon
            .strip_prefix(base_dir)
            .ok()
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_else(|| {
                file_path
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| "Main.for".to_string())
            });
        let rel_key = if rel_key.starts_with("src/") {
            rel_key
        } else {
            format!("src/{rel_key}")
        };
        if !visited.insert(canon.clone()) {
            return Ok(rel_key);
        }
        let content = std::fs::read_to_string(&canon)
            .with_context(|| format!("failed to read Forlica/Solidity source {}", canon.display()))?;
        files.insert(rel_key.clone(), content.clone());

        let dir = canon.parent().unwrap_or(base_dir);
        for line in content.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("import") {
                let imp_opt = rest
                    .find('"')
                    .and_then(|s| rest[s + 1..].find('"').map(|e| &rest[s + 1..s + 1 + e]))
                    .or_else(|| {
                        rest.find('\'')
                            .and_then(|s| rest[s + 1..].find('\'').map(|e| &rest[s + 1..s + 1 + e]))
                    });
                if let Some(imp) = imp_opt {
                    let mut candidates = vec![dir.join(imp)];
                    for inc in include_dirs {
                        candidates.push(inc.join(imp));
                    }
                    if let Some(found) = candidates.into_iter().find(|p| p.is_file()) {
                        let _ = visit(&found, base_dir, include_dirs, visited, files);
                    }
                }
            }
        }
        Ok(rel_key)
    }

    let entry_key = visit(&entry_canon, &base_dir, include_dirs, &mut visited, &mut files)?;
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

pub fn run_verify(args: VerifyArgs) -> Result<()> {
    let api_key = args
        .api_key
        .as_deref()
        .map(|s| s.trim())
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

    let mut payload = json!({
        "chainId": args.chain_id,
        "address": args.address.trim().to_ascii_lowercase(),
        "forcVersion": format!("v{}", env!("CARGO_PKG_VERSION")),
        "storageTarget": storage_str,
        "entryFile": entry_file,
        "files": files_map,
        "codeHash": code_hash_hex,
        "codeSize": compiled.component_wasm.len(),
        "name": args.name.unwrap_or_else(|| compiled.contract_name.clone()),
        "interfaces": interfaces,
        "abi": abi_methods,
        "layout": {
            "version": "forlica-slots-v1",
            "contract": compiled.contract_name,
            "fields": layout_fields,
        },
        "l2_circuits": compiled.abi.circuits,
    });
    if compiled.component_wasm.len() <= 24 * 1024 {
        payload["compiledWasmBase64"] = json!(compiled_b64);
    }

    if let Some(sym) = args.symbol {
        payload["symbol"] = json!(sym);
    }
    if let Some(desc) = args.description {
        payload["description"] = json!(desc);
    }
    if let Some(ia) = args.init_args_hex {
        payload["initArgsHex"] = json!(ia);
    }
    if let Some(dh) = args.deploy_height {
        payload["deployHeight"] = json!(dh);
    }
    if let Some(dtx) = args.deploy_tx {
        payload["deployTx"] = json!(dtx);
    }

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
