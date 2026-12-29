//! Fortscan API & Streamable HTTP MCP client integrated into `fort deploy --verify`,
//! `fort verify`, and `fort fortscan`.
//!
//! Security hardening (`NETWORK-006`, `NETWORK-007`, `NETWORK-011`, `PQ-006`):
//! - Uses native Rust HTTPS (`tokio-rustls` + `aws-lc-rs` TLS 1.3 prioritizing `X25519MLKEM768`)
//!   with ZERO `curl` subprocesses and ZERO world-readable `/tmp` files.
//! - Rejects CR/LF/NUL control characters, non-HTTP(S) schemes (`file://`), and non-loopback `http://`.
//! - Confines `collect_sources` strictly within the canonicalized project root, rejecting absolute
//!   imports, `..` traversal, escaping symlinks, and non-`.for`/`.sol` extensions (`NETWORK-007`).

use crate::cli_http::{http_json_with_headers, validate_no_control_chars};
use anyhow::{anyhow, bail, ensure, Context, Result};
use fort_crypto::sha3_256;
use http::Method;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

pub const DEFAULT_FORTSCAN_URL: &str = "https://fortscan.grexie.com";

const MAX_SOURCE_FILE_BYTES: u64 = 2 * 1024 * 1024; // 2 MiB per source file
const MAX_TOTAL_SOURCE_BYTES: usize = 16 * 1024 * 1024; // 16 MiB total bundle
const MAX_SOURCE_FILES: usize = 256;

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

pub async fn http_json(
    method: &str,
    url: &str,
    api_key: Option<&str>,
    body: Option<&Value>,
) -> Result<(u16, Value)> {
    validate_no_control_chars("Fortscan URL", url)?;
    let parsed_method = Method::from_bytes(method.as_bytes())
        .with_context(|| format!("invalid HTTP method '{method}'"))?;
    let mut headers: Vec<(&str, &str)> = Vec::new();
    if let Some(key) = api_key.map(|k| k.trim()).filter(|k| !k.is_empty()) {
        validate_no_control_chars("Fortscan API key", key)?;
        headers.push(("x-api-key", key));
    }
    http_json_with_headers(parsed_method, url, &headers, body).await
}

fn is_allowed_source_extension(path: &Path) -> bool {
    matches!(
        path.extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .as_deref(),
        Some("for" | "sol")
    )
}

fn detect_project_root(entry_canon: &Path) -> PathBuf {
    let start_dir = entry_canon
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let mut cur = start_dir.as_path();
    loop {
        if cur.join("forlica.toml").is_file()
            || cur.join("foundry.toml").is_file()
            || cur.join("Cargo.toml").is_file()
            || cur.join(".git").exists()
        {
            return cur.to_path_buf();
        }
        match cur.parent() {
            Some(p) => cur = p,
            None => return start_dir,
        }
    }
}

/// Extracts quoted import paths from a line (supports multiple `import "...";` statements per line).
fn extract_import_targets(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let trimmed = line.trim();
    if trimmed.starts_with("//") || trimmed.starts_with('*') || trimmed.starts_with("/*") {
        return out;
    }
    let mut rest = trimmed;
    while let Some(pos) = rest.find("import") {
        let before_ok = pos == 0
            || !rest[..pos]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        let after_kw = &rest[pos + "import".len()..];
        let after_ok = after_kw
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_whitespace() || c == '"' || c == '\'' || c == '{');
        if !before_ok || !after_ok {
            rest = after_kw;
            continue;
        }
        let stmt_end = after_kw.find(';').unwrap_or(after_kw.len());
        let stmt = &after_kw[..stmt_end];
        if let Some(q_idx) = stmt.find(['"', '\'']) {
            let quote = stmt.as_bytes()[q_idx] as char;
            let after_q = &stmt[q_idx + 1..];
            if let Some(end_q) = after_q.find(quote) {
                out.push(after_q[..end_q].to_string());
            }
        }
        rest = if stmt_end < after_kw.len() {
            &after_kw[stmt_end + 1..]
        } else {
            ""
        };
    }
    out
}

/// Collects a contract's Forlica/Solidity source closure strictly confined to the canonical project root
/// (`NETWORK-007`). Rejects absolute paths, path traversal (`..`), escaping symlinks, and disallowed
/// file extensions BEFORE reading file contents off disk!
pub fn collect_sources(entry_path: &Path) -> Result<(String, BTreeMap<String, String>)> {
    let entry_canon = std::fs::canonicalize(entry_path)
        .with_context(|| format!("failed to canonicalize entry source {}", entry_path.display()))?;
    ensure!(
        entry_canon.is_file(),
        "NETWORK-007: entry source {} is not a regular file",
        entry_canon.display()
    );
    ensure!(
        is_allowed_source_extension(&entry_canon),
        "NETWORK-007: entry source {} must have a .for or .sol extension",
        entry_canon.display()
    );
    let project_root = std::fs::canonicalize(detect_project_root(&entry_canon))
        .unwrap_or_else(|_| detect_project_root(&entry_canon));
    ensure!(
        entry_canon.starts_with(&project_root),
        "NETWORK-007: entry source {} escapes project root {}",
        entry_canon.display(),
        project_root.display()
    );

    let mut files = BTreeMap::new();
    let mut visited = HashSet::new();
    let mut total_bytes: usize = 0;

    fn walk(
        path: &Path,
        project_root: &Path,
        visited: &mut HashSet<PathBuf>,
        files: &mut BTreeMap<String, String>,
        total_bytes: &mut usize,
    ) -> Result<String> {
        let canon = std::fs::canonicalize(path)
            .with_context(|| format!("failed to canonicalize source {}", path.display()))?;
        ensure!(
            canon.starts_with(project_root),
            "NETWORK-007: import {} resolves outside project root {}",
            path.display(),
            project_root.display()
        );
        ensure!(
            is_allowed_source_extension(&canon),
            "NETWORK-007: refusing to include non-.for/.sol file {}",
            canon.display()
        );
        let meta = std::fs::metadata(&canon)
            .with_context(|| format!("failed to stat {}", canon.display()))?;
        ensure!(
            meta.is_file(),
            "NETWORK-007: source {} is not a regular file",
            canon.display()
        );
        ensure!(
            meta.len() <= MAX_SOURCE_FILE_BYTES,
            "NETWORK-007: source {} exceeds max size {} bytes",
            canon.display(),
            MAX_SOURCE_FILE_BYTES
        );

        let rel = canon
            .strip_prefix(project_root)
            .map_err(|_| anyhow!("NETWORK-007: path escaped project root"))?
            .to_string_lossy()
            .replace('\\', "/");
        let rel_key = if rel.starts_with("src/") {
            rel
        } else {
            format!("src/{rel}")
        };
        if !visited.insert(canon.clone()) {
            return Ok(rel_key);
        }
        ensure!(
            files.len() < MAX_SOURCE_FILES,
            "NETWORK-007: source closure exceeded max {MAX_SOURCE_FILES} files"
        );
        let content = std::fs::read_to_string(&canon)
            .with_context(|| format!("failed to read source file {}", canon.display()))?;
        *total_bytes = total_bytes.saturating_add(content.len());
        ensure!(
            *total_bytes <= MAX_TOTAL_SOURCE_BYTES,
            "NETWORK-007: total source bundle size exceeded {MAX_TOTAL_SOURCE_BYTES} bytes"
        );
        files.insert(rel_key.clone(), content.clone());

        let dir = canon.parent().unwrap_or(project_root);
        for line in content.lines() {
            for raw_import in extract_import_targets(line) {
                ensure!(
                    !raw_import.contains('\0'),
                    "NETWORK-007: import path contains NUL byte"
                );
                let imp_path = Path::new(&raw_import);
                ensure!(
                    !imp_path.is_absolute()
                        && !raw_import.starts_with('/')
                        && !raw_import.starts_with('\\')
                        && !(raw_import.len() >= 2 && raw_import.as_bytes()[1] == b':'),
                    "NETWORK-007: refusing absolute import path '{raw_import}'"
                );
                let mut cand = dir.join(imp_path);
                if !cand.exists() && cand.extension().is_none() {
                    let with_for = cand.with_extension("for");
                    if with_for.exists() {
                        cand = with_for;
                    }
                }
                if !cand.exists() {
                    // Check traversal attempts even when target does not exist!
                    if raw_import.contains("..") {
                        bail!(
                            "NETWORK-007: unresolved parent-traversal import '{raw_import}' rejected"
                        );
                    }
                    continue;
                }
                // Canonicalize BEFORE reading and enforce root containment + extension allowlist.
                let cand_canon = std::fs::canonicalize(&cand).with_context(|| {
                    format!("NETWORK-007: failed to canonicalize import '{raw_import}'")
                })?;
                ensure!(
                    cand_canon.starts_with(project_root),
                    "NETWORK-007: import '{raw_import}' escapes project root {}",
                    project_root.display()
                );
                ensure!(
                    is_allowed_source_extension(&cand_canon),
                    "NETWORK-007: import '{raw_import}' targets disallowed non-.for/.sol file {}",
                    cand_canon.display()
                );
                walk(&cand_canon, project_root, visited, files, total_bytes)?;
            }
        }
        Ok(rel_key)
    }

    let entry = walk(&entry_canon, &project_root, &mut visited, &mut files, &mut total_bytes)?;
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

pub async fn publish_verified_contract(p: PublishParams<'_>) -> Result<Value> {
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
    let (status, resp) = http_json("POST", &url, Some(p.api_key), Some(&payload)).await?;
    if !(200..300).contains(&status) || resp["verified"].as_bool() != Some(true) {
        bail!(
            "Fortscan verify failed (HTTP {status}): {}",
            resp["error"].as_str().unwrap_or("unknown error")
        );
    }
    Ok(resp)
}

pub async fn call_mcp_tool(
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
    let (status, resp) = http_json("POST", &url, api_key, Some(&req)).await?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use fort_crypto::random_bytes;

    #[test]
    fn network007_collect_sources_blocks_absolute_traversal_symlink_and_non_source_extensions() {
        let base = std::env::temp_dir().join(format!(
            "fort-fortscan-net007-{}",
            hex::encode(random_bytes::<8>().unwrap())
        ));
        let proj = base.join("project");
        let src = proj.join("src");
        std::fs::create_dir_all(&src).unwrap();
        // Pin project root with forlica.toml
        std::fs::write(proj.join("forlica.toml"), "[project]\nname = \"demo\"\n").unwrap();
        // Outside secret file that MUST NOT be readable via traversal or symlink!
        let outside_secret = base.join("secret.for");
        std::fs::write(&outside_secret, "SECRET_KEY=topsecret\n").unwrap();
        let outside_txt = base.join("secret.txt");
        std::fs::write(&outside_txt, "SECRET_TXT\n").unwrap();

        // 1. Valid in-project import succeeds (including multiple imports on one line).
        std::fs::write(src.join("LibA.for"), "contract LibA {}\n").unwrap();
        std::fs::write(src.join("LibB.for"), "contract LibB {}\n").unwrap();
        let good = src.join("Good.for");
        std::fs::write(
            &good,
            "import \"./LibA.for\"; import \"./LibB.for\";\ncontract Good {}\n",
        )
        .unwrap();
        let (_entry, files) = collect_sources(&good).unwrap();
        assert_eq!(files.len(), 3);

        // 2. Absolute import MUST be rejected!
        let abs_for = src.join("Abs.for");
        std::fs::write(&abs_for, "import \"/etc/hosts\";\ncontract Abs {}\n").unwrap();
        assert!(
            collect_sources(&abs_for).is_err(),
            "NETWORK-007: absolute import /etc/hosts MUST be rejected"
        );

        // 3. Relative parent traversal outside project root MUST be rejected!
        let trav_for = src.join("Trav.for");
        std::fs::write(&trav_for, "import \"../../secret.for\";\ncontract Trav {}\n").unwrap();
        assert!(
            collect_sources(&trav_for).is_err(),
            "NETWORK-007: parent traversal outside project root MUST be rejected"
        );

        // 4. Disallowed extension (.json / .txt) even inside project root MUST be rejected!
        std::fs::write(src.join("wallet.json"), "{\"spend_key\":\"deadbeef\"}\n").unwrap();
        let ext_for = src.join("Ext.for");
        std::fs::write(&ext_for, "import \"./wallet.json\";\ncontract Ext {}\n").unwrap();
        assert!(
            collect_sources(&ext_for).is_err(),
            "NETWORK-007: non-.for/.sol import MUST be rejected"
        );

        // 5. Escaping symlink inside project pointing to outside .for file MUST be rejected!
        #[cfg(unix)]
        {
            let link = src.join("Escape.for");
            std::os::unix::fs::symlink(&outside_secret, &link).unwrap();
            let sym_for = src.join("Sym.for");
            std::fs::write(&sym_for, "import \"./Escape.for\";\ncontract Sym {}\n").unwrap();
            assert!(
                collect_sources(&sym_for).is_err(),
                "NETWORK-007: symlink escaping project root MUST be rejected"
            );
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn network011_http_json_rejects_control_chars_file_scheme_and_cleartext_remote() {
        assert!(http_json("GET", "file:///etc/passwd", None, None).await.is_err());
        assert!(http_json("GET", "http://fortscan.grexie.com/api", None, None).await.is_err());
        assert!(
            http_json("POST", "https://fortscan.grexie.com/api", Some("key\noutput=/tmp/x"), None)
                .await
                .is_err()
        );
        assert!(
            http_json("POST", "https://fortscan.grexie.com/api\r\nEvil: 1", Some("ok"), None)
                .await
                .is_err()
        );
    }
}
