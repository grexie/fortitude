use std::env;
use std::fs;
use std::path::{Path, PathBuf};

fn collect_files(base: &Path, dir: &Path, out: &mut Vec<String>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            println!("cargo:rerun-if-changed={}", path.display());
            collect_files(base, &path, out);
        } else if path.is_file() {
            println!("cargo:rerun-if-changed={}", path.display());
            let rel = path
                .strip_prefix(base)
                .expect("relative dist path")
                .to_string_lossy()
                .replace('\\', "/");
            if rel
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'-' | b'_'))
            {
                out.push(rel);
            }
        }
    }
}

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let dist_dir = manifest_dir.join("../web/dist");
    println!("cargo:rerun-if-changed={}", dist_dir.display());
    println!("cargo:rerun-if-changed={}", dist_dir.join("assets").display());

    let mut files = Vec::new();
    collect_files(&dist_dir, &dist_dir, &mut files);
    files.sort();

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let gz_dir = out_dir.join("gz");
    let _ = fs::create_dir_all(&gz_dir);

    let has_index = files.iter().any(|f| f == "index.html");
    let mut code = String::new();
    if has_index {
        code.push_str(
            "pub const INDEX_HTML: &[u8] = include_bytes!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/../web/dist/index.html\"));\n\n",
        );
    } else {
        code.push_str(
            "pub const INDEX_HTML: &[u8] = b\"<!doctype html><html lang=\\\"en\\\"><head><meta charset=\\\"UTF-8\\\" /><title>Fortitude Bug Bounty</title></head><body><div id=\\\"root\\\">Build web/dist first</div></body></html>\";\n\n",
        );
    }

    code.push_str(
        "pub fn lookup_embedded_dist(rel_path: &str) -> Option<&'static [u8]> {\n    match rel_path {\n",
    );
    let mut gz_code = String::from(
        "pub fn lookup_embedded_dist_gz(rel_path: &str) -> Option<&'static [u8]> {\n    match rel_path {\n",
    );

    for rel in &files {
        if rel == "index.html" {
            continue;
        }
        code.push_str(&format!(
            "        \"{rel}\" => Some(include_bytes!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/../web/dist/{rel}\"))),\n"
        ));
        if rel.ends_with(".js")
            || rel.ends_with(".mjs")
            || rel.ends_with(".css")
            || rel.ends_with(".svg")
            || rel.ends_with(".json")
            || rel.ends_with(".wasm")
        {
            let src_path = dist_dir.join(rel);
            let safe_name = rel.replace('/', "__") + ".gz";
            let dst_path = gz_dir.join(&safe_name);
            if let Ok(raw) = fs::read(&src_path) {
                if let Ok(out) = std::process::Command::new("gzip")
                    .args(["-9", "-n", "-c"])
                    .arg(&src_path)
                    .output()
                {
                    if out.status.success() && out.stdout.len() * 10 < raw.len() * 9 {
                        fs::write(&dst_path, &out.stdout).expect("write gz asset");
                        gz_code.push_str(&format!(
                            "        \"{rel}\" => Some(include_bytes!(concat!(env!(\"OUT_DIR\"), \"/gz/{safe_name}\"))),\n"
                        ));
                    }
                }
            }
        }
    }

    code.push_str("        _ => None,\n    }\n}\n\n");
    gz_code.push_str("        _ => None,\n    }\n}\n");
    code.push_str(&gz_code);

    fs::write(out_dir.join("embedded_dist.rs"), code).expect("write embedded_dist.rs");
}
