//! Fortscan API & Streamable HTTP MCP client integrated into `fort deploy --verify`,
//! `fort verify`, and `fort fortscan`.

use anyhow::{anyhow, bail, Context, Result};
use fort_crypto::sha3_256;
use serde_json::{json, Value};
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
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn escape_curl_value(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

pub fn http_json(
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
            "fort-fortscan-{}-{}.json",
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
        .context("failed to spawn `curl` for Fortscan request")?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(config.as_bytes())?;
    }
    let output = child.wait_with_output()?;
    if let Some(p) = tmp_body_path {
        let _ = std::fs::remove_file(p);
    }

    if !output.status.success() {
        bail!(
            "Fortscan request failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let raw = String::from_utf8_lossy(&output.stdout);
    let (body_str, code_str) = raw
        .rsplit_once('\n')
        .ok_or_else(|| anyhow!("unexpected curl framing"))?;
    let status: u16 = code_str.trim().parse().unwrap_or(0);
    let parsed: Value = serde_json::from_str(body_str.trim())
        .unwrap_or_else(|_| json!({ "raw": body_str.trim() }));
    Ok((status, parsed))
}

fn collect_sources(entry_path: &Path) -> Result<(String, BTreeMap<String, String>)> {
    let mut files = BTreeMap::new();
    let mut visited = HashSet::new();
    let entry_canon = std::fs::canonicalize(entry_path).unwrap_or_else(|_| entry_path.to_path_buf());
    let base_dir = entry_canon
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));

    fn walk(
        path: &Path,
        base_dir: &Path,
        visited: &mut HashSet<PathBuf>,
        files: &mut BTreeMap<String, String>,
    ) -> Result<String> {
        let canon = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let rel = canon
            .strip_prefix(base_dir)
            .ok()
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_else(|| {
                path.file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| "Main.for".to_string())
            });
        let rel_key = if rel.starts_with("src/") {
            rel
        } else {
            format!("src/{rel}")
        };
        if !visited.insert(canon.clone()) {
            return Ok(rel_key);
        }
        let content = std::fs::read_to_string(&canon)
            .with_context(|| format!("failed to read source file {}", canon.display()))?;
        files.insert(rel_key.clone(), content.clone());
        let dir = canon.parent().unwrap_or(base_dir);
        for line in content.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("import") {
                if let Some(s) = rest.find('"') {
                    let after = &rest[s + 1..];
                    if let Some(e) = after.find('"') {
                        let cand = dir.join(&after[..e]);
                        if cand.is_file() {
                            let _ = walk(&cand, base_dir, visited, files);
                        }
                    }
                }
            }
        }
        Ok(rel_key)
    }

    let entry = walk(&entry_canon, &base_dir, &mut visited, &mut files)?;
    Ok((entry, files))
}

pub struct PublishParams<'a> {
    pub fortscan_url: &'a str,
    pub api_key: &'a str,
    pub chain_id: u64,
    pub address: &'a str,
    pub contract_artifact_path: Option<&'a Path>,
    pub component_bytes: Option<&'a [u8]>,
    pub source_path: Option<&'a Path>,
    pub abi_path: Option<&'a Path>,
    pub layout_path: Option<&'a Path>,
    pub circuits_path: Option<&'a Path>,
    pub storage_target: &'a str,
    pub name: Option<&'a str>,
    pub symbol: Option<&'a str>,
    pub description: Option<&'a str>,
    pub init_args_hex: Option<&'a str>,
    pub deploy_height: Option<u64>,
    pub deploy_tx: Option<&'a str>,
}

pub fn publish_verified_contract(p: PublishParams<'_>) -> Result<Value> {
    // Auto-discover sibling `.for`, `.abi.json`, `.layout.json` if contract path is known
    let auto_source = p
        .contract_artifact_path
        .map(|cp| cp.with_extension("for"))
        .filter(|path| path.is_file());
    let src_path = p
        .source_path
        .map(|s| s.to_path_buf())
        .or(auto_source)
        .ok_or_else(|| {
            anyhow!(
                "missing --source <path.for> (no sibling .for source found next to contract artifact)"
            )
        })?;

    let (entry_file, files) = collect_sources(&src_path)?;

    let auto_abi = p
        .contract_artifact_path
        .map(|cp| cp.with_extension("abi.json"))
        .filter(|path| path.is_file());
    let abi_file = p.abi_path.map(|a| a.to_path_buf()).or(auto_abi);
    let mut abi_val = json!([]);
    let mut interfaces: Vec<String> = Vec::new();
    let mut inferred_name: Option<String> = None;

    if let Some(af) = abi_file {
        if let Ok(raw) = std::fs::read_to_string(&af) {
            if let Ok(parsed) = serde_json::from_str::<Value>(&raw) {
                if let Some(cn) = parsed.get("contract").and_then(|v| v.as_str()) {
                    inferred_name = Some(cn.to_string());
                }
                if let Some(ids) = parsed.get("interface_ids").and_then(|v| v.as_object()) {
                    for k in ids.keys() {
                        interfaces.push(k.trim_start_matches('I').to_ascii_uppercase());
                    }
                } else if let Some(ids) = parsed.get("interface_ids").and_then(|v| v.as_array()) {
                    for pair in ids {
                        if let Some(k) = pair.get(0).and_then(|v| v.as_str()) {
                            interfaces.push(k.trim_start_matches('I').to_ascii_uppercase());
                        }
                    }
                }
                if let Some(entries) = parsed.get("entries") {
                    abi_val = entries.clone();
                } else if parsed.is_array() {
                    abi_val = parsed;
                }
            }
        }
    }

    let auto_layout = p
        .contract_artifact_path
        .map(|cp| cp.with_extension("layout.json"))
        .filter(|path| path.is_file());
    let layout_file = p.layout_path.map(|l| l.to_path_buf()).or(auto_layout);
    let mut layout_val: Option<Value> = None;
    if let Some(lf) = layout_file {
        if let Ok(raw) = std::fs::read_to_string(&lf) {
            if let Ok(parsed) = serde_json::from_str::<Value>(&raw) {
                if let Some(storage) = parsed.get("storage").and_then(|v| v.as_array()) {
                    let fields: Vec<Value> = storage
                        .iter()
                        .map(|f| {
                            json!({
                                "name": f["name"],
                                "type": f.get("ty").or_else(|| f.get("type")).cloned().unwrap_or(json!("uint256")),
                                "slot": f["slot"].to_string().trim_matches('"'),
                                "offset": f.get("offset").cloned().unwrap_or(json!(0)),
                            })
                        })
                        .collect();
                    layout_val = Some(json!({
                        "version": parsed.get("format").and_then(|v| v.as_str()).unwrap_or("forlica-slots-v1"),
                        "fields": fields,
                    }));
                } else {
                    layout_val = Some(parsed);
                }
            }
        }
    }

    let auto_circuits = p
        .contract_artifact_path
        .map(|cp| cp.with_extension("circuits.json"))
        .filter(|path| path.is_file());
    let circuits_file = p.circuits_path.map(|c| c.to_path_buf()).or(auto_circuits);
    let mut circuits_val: Option<Value> = None;
    if let Some(cf) = circuits_file {
        if let Ok(raw) = std::fs::read_to_string(&cf) {
            if let Ok(parsed) = serde_json::from_str::<Value>(&raw) {
                if parsed.is_array() {
                    circuits_val = Some(parsed);
                }
            }
        }
    }

    let mut payload = json!({
        "chainId": p.chain_id,
        "address": p.address.trim().to_ascii_lowercase(),
        "forcVersion": format!("v{}", env!("CARGO_PKG_VERSION")),
        "storageTarget": p.storage_target,
        "entryFile": entry_file,
        "files": files,
        "abi": abi_val,
    });

    if let Some(bytes) = p.component_bytes {
        payload["codeHash"] = json!(hex::encode(sha3_256(bytes)));
        payload["codeSize"] = json!(bytes.len());
        if bytes.len() <= 256 * 1024 {
            payload["compiledWasmBase64"] = json!(encode_base64(bytes));
        }
    }
    if let Some(lay) = layout_val {
        payload["layout"] = lay;
    }
    if let Some(circs) = circuits_val {
        payload["l2_circuits"] = circs;
    }
    if !interfaces.is_empty() {
        payload["interfaces"] = json!(interfaces);
    }
    if let Some(name) = p.name.map(|s| s.to_string()).or(inferred_name) {
        payload["name"] = json!(name);
    }
    if let Some(sym) = p.symbol {
        payload["symbol"] = json!(sym);
    }
    if let Some(desc) = p.description {
        payload["description"] = json!(desc);
    }
    if let Some(ia) = p.init_args_hex {
        payload["initArgsHex"] = json!(ia);
    }
    if let Some(dh) = p.deploy_height {
        payload["deployHeight"] = json!(dh);
    }
    if let Some(dtx) = p.deploy_tx {
        payload["deployTx"] = json!(dtx);
    }

    let url = format!("{}/api/v1/verify", p.fortscan_url.trim_end_matches('/'));
    let (status, resp) = http_json("POST", &url, Some(p.api_key), Some(&payload))?;
    if !(200..300).contains(&status) || resp["verified"].as_bool() != Some(true) {
        bail!(
            "Fortscan verify failed (HTTP {status}): {}",
            resp["error"].as_str().unwrap_or("unknown error")
        );
    }
    Ok(resp)
}

pub fn call_mcp_tool(
    fortscan_url: &str,
    api_key: Option<&str>,
    tool_name: &str,
    arguments: Value,
) -> Result<Value> {
    let url = format!("{}/mcp", fortscan_url.trim_end_matches('/'));
    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": tool_name,
            "arguments": arguments
        }
    });
    let (status, resp) = http_json("POST", &url, api_key, Some(&req))?;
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
